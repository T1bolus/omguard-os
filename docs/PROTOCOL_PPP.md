# PPPP / PPCS P2P Wire Protocol (`libPPCS_API.so`)

Reverse-engineered from `apk/lib/arm64-v8a/libPPCS_API.so` (AARCH64, Ghidra program `/OMGuard/libPPCS_API.so`).
Pure static analysis — no traffic capture. All addresses below are file/image addresses in that binary.

Related docs: `PROTOCOL_JSW_IOCTRL.md` (upper-layer JSW framing carried on PPPP channels),
`CLOUD_API.md`.

---

## 1. Overview

`libPPCS_API.so` implements the **PPPP** P2P session protocol (exported as the **PPCS_** API)
used by the app (`com.p2p.pppp_api.PPPP_APIs` JNI wrappers, `com.jsw.sdk.p2p.device.P2PDev`).
Properties:

- **Transport: UDP only.** One socket per session; client binds an ephemeral port
  (random 10000–29999) or a user port; device binds the port given to `PPPP_Listen`.
- Every packet starts with flag byte **0xF1** (session/protocol layer); DRW data packets carry a
  second, inner header with flag **0xD1**.
- Max packet size **0x5A0 (1440)** bytes. The 16-bit header field is the **payload length** (BE),
  not a session id: `Recv_ALL` requires `recvlen == payloadLen + 4`.
- All multi-byte integers in payloads are **big-endian**; `sockaddr_in` fields are serialized
  fully byte-swapped (family, port, address — `htonAddr`/`ntohAddr`), 16 bytes per address.
- API version sent in login messages: **{3, 1, 4}**.
- `PPPP_QueryDID` is a stub ("not supported since Version 3.0.0").

### Deployment constants for this app

- Server string passed to `PPPP_Initialize`:
  `ECGBFFBJKAIEGHJAEBHLFGEMHLNBHCNIGEFCBNCIBIJALMLFCFAPCHODHOLCJNKIBIMCLDCNOBMOAKDMJGNMIJBJML`
  → decodes (see §8.1) to **`23.21.195.143,122.248.232.207,176.34.104.236`**, UDP port **32100**.
- The string contains **no `:`** → `gP2PKeyString` is empty → the packet-level proprietary
  encryption (§8.3) is **disabled** for this deployment (raw payloads on the wire).
- The app calls `PPPP_Connect(did, cMode=1, 0)` (client role). `PPPP_Listen` (device role) is
  exported but the app-side listener path is not exercised by `P2PDev`.

---

## 2. API surface (as used / implemented)

| API | Behavior |
|---|---|
| `PPPP_Initialize(char* serverString)` | Decode + resolve server list (§4); parse optional `:key`; init 256 session slots (`fd=-1`) |
| `PPPP_Connect(did, cMode, port)` / `PPPP_ConnectByServer` | Client session; core in `FUN_0010d7f8` (`PPPP_Connect_Do`) |
| `PPPP_Listen(did, timeout≥60, port, cMode, license)` | Device session; core in `PPPP_Listen_Do`; license `"code:key"` sets `gCRCKey` |
| `PPPP_Read(h, ch, buf, size, timeoutMs)` | Drain per-channel receive queue/ring; 5 s sequence-gap timeout |
| `PPPP_Write(h, ch, buf, len≤0x200000)` | Stream into 1 KB per-channel ring → PSR packets |
| `PPPP_Write_Block(h, ch, buf, len)` | Queue into DRW send SLL (reliable, sequenced) |
| `PPPP_Check(h, st*)` / `PPPP_Check_Buffer(h, ch, wr[], rd[])` | Session status / queue occupancy |
| `PPPP_Close(h)` / `PPPP_ForceClose(h)` / `PPPP_Connect_Break` | Graceful close (waits for queues, sends Close) / immediate |
| `PPPP_LoginStatus_Check()` | True if `gLastSuccessLoginTime` within 60 s |

Return-code constants (Java side, `PPPP_APIs.java`): `-1` NOT_INITIALIZED, `-2` ALREADY_INITIALIZED,
`-3` INVALID_PREFIX?, `-4` INVALID_ID, `-5` INVALID_PARAMETER, `-6` DEVICE_NOT_ONLINE,
`-7` FAIL_TO_RESOLVE_NAME, `-8` INVALID_PREFIX, `-9` ID_OUT_OF_DATE, `-10` NO_RELAY_SERVER_AVAILABLE,
`-11` INVALID_SESSION_HANDLE, `-12` SESSION_CLOSED_REMOTE, `-13` SESSION_CLOSED_TIMEOUT,
`-14` SESSION_CLOSED_CALLED, `-15` REMOTE_SITE_BUFFER_FULL, `-17` MAX_SESSION.
`PPPP_Connect_Do` can return: -3, -4, -7, -8, -0xB, -0xC, -0xD, -0xE, -0x11, -0x12, -0x13, -0x14.

### `cMode` semantics (client)

| cMode | Meaning |
|---|---|
| `0x7F` | Probe only: send P2PReq to all servers, no relay/LAN attempts. Result from P2PReqAck status: 0 → online P2P; else mapped via errtable1 `{-8,-6,-4}` (client table @0x114fd0) → returns -4/-8/-6; -3 if unreachable. |
| `0x7E` | Full connect: LAN search (10 s) + P2P + full relay FSM. |
| generic bitmask | bit0 = do LAN search first; bits1–4 = `(cMode>>1)&0xF` phase length ×10 iterations; bit5 = flag; bit6 → session flag @slot+0x59 (=0x1291a9). |

---

## 3. DID (device ID) format

- User-visible / on-wire-string form: **`XXXXXXXX-NNNNNN-XXXXXXXX`**
  (`PPPP__DIDFormat` inserts dashes between letter-runs and digit-runs, uppercases;
  `ProbeDID` formats `"%s-%06d-%s"` = letters, 6-digit decimal session, letters).
- `CheckValidDID` requires exactly 2 dashes.
- **On the wire inside packet payloads the DID fields are plain ASCII**, `strncpy`'d with
  7 chars + NUL (8 bytes), no dashes. The session number is a **big-endian u32** in packets and a
  6-digit decimal in the display string.
- LAN-search probe: broadcast `F1 30` to `ip:32108`; a live device answers `F1 41` len 0x14
  (PunchPkt), from which DID/session are read.

---

## 4. Initialization & server list

`PPPP_Initialize(serverString)`:

1. `gServerString` (@0x5ea180) = copy of input.
2. `PPPP_DecodeString` (§8.1) decodes the part before `:` into
   `gP2PServerName` (@0x5ea280, 768 B), then **splits on `,` → up to 3 hostnames**.
3. Each hostname is resolved → `gP2PServerAddr` (@0x5ea580, 3 × `sockaddr_in`), **UDP port 32100**
   (bytes `7D 64`).
4. `gP2PKeyString` (@0x1290b0) = characters after `:` (≤20, printable 0x21–0x7E) — the key for
   `_P2P_Proprietary_Enc/Decrypt`, applied transparently in `SendMessage`/`over_time_receive`
   when non-empty.
5. Session slots zeroed (`fd=-1`); `gNetInfo`[36] (@0x5ea150: +4 = local IP string,
   +0x14 = public IP string); IPv6 support detected (`gbUseIPv6`).

`PPPP_Listen` license string **`"<code>:<key>"`**: `DO_APILicenseCheck_PPPP` (@0x110a54) sets
**`gCRCKey` (@0x1290c8) = part after `:`** (empty if no colon). The code part is validated via
`APILicenseMatrix_PPPP`[25] (@0x129030) with `APILicensePickOne`/`Calculate` producing 6 A–Z
letters (index 0xE → 'Z'). `gCRCKey` keys the CRC encryption of `DevLgn_CRC` (§8.2).

---

## 5. Packet framing

```
outer header (4 bytes):  F1 | msgType (u8) | payloadLen (u16, big-endian)
DRW/PSR payload (8+ bytes):
    inner header:           D1 | channel (u8) | seq (u16, big-endian)
    followed by payload bytes
```

- `Recv_ALL` validates `recvlen == payloadLen + 4`; max packet 0x5A0.
- Addresses in payloads are 16-byte serialized `sockaddr_in` (§1).

---

## 6. Message table

Legend: **C** = sent by client (`PPPP_Connect_Do`/client threads), **D** = sent by device
(`PPPP_Listen_Do`/`recv_Proto`/`recv_LanSearch`/`recv_DRW`), **S** = relay server.
Payload lengths are exact.

| Type | Name | Len | Payload layout | Dir |
|---|---|---|---|---|
| 0x00 | Hello | 4 | empty | C→S, D→S |
| 0x01 | HelloAck | 20 | 16 B sockaddr (server tells sender its public addr; slot marked =2) | S→ |
| 0x02 | HelloTo | 0x24 | 2 × 16 B sockaddr | S→ |
| 0x03 | HelloToAck | 4 | empty | →S |
| 0x08 | QueryDID | 0x44 | 64 B DID string | (stub API) |
| 0x09 | QueryDIDAck | 0x44 | 64 B DID string | |
| 0x10 | DevLgn | 0x2C | `st_PPPP_DevLgn` 40 B (§7.1) | D→S (plain, unused in this build) |
| 0x11 | DevLgnAck | 8 | status u32 BE | S→D |
| 0x12 | DevLgn_CRC | 0x30 | 44 B = `PPPP_CRCEnc(gCRCKey, 40 B DevLgn struct)` | D→S |
| 0x13 | DevLgn1_CRC | 0x30 | 44 B CRC-enc 40 B struct | (no callers in this build) |
| — | DevLgnAck_CRC | 0xC | 8 B = CRC-enc status u32 | S→D |
| 0x20 | P2PReq | 0x28 | did1[8], sess u32 BE, did2[8], addr16 | C→S |
| 0x21 | P2PReqAck | 8 | status u32 BE | S→C |
| 0x30 | LanSearch | 4 | empty; broadcast to UDP **32108** | C→LAN |
| 0x40 | PunchTo | 0x14 | addr16 | (helper, no direct callers) |
| 0x41 | PunchPkt | 0x18 | did1[8], sess u32 BE, did2[8] | D→C (recv_LanSearch, recv_Proto) |
| 0x42 | P2PRdy | 0x18 | did1[8], sess u32 BE, did2[8] | D→C |
| 0x60 | RSLgn | 0x20 | relay-server login | S-relay |
| 0x61 | RSLgnAck | 8 | status | |
| 0x62 | RSLgn1 | 0x30 | | |
| 0x63 | RSLgn1Ack | | | |
| 0x67 | ListReq1 | 0x18 | DID+session struct (§7.2) | C→S (relay discovery) |
| 0x68 | ListReq | 4 | empty | |
| 0x69 | ListReqAck | 8+16n | count u8, 3×0x00, n × 16 B sockaddr (relay candidates) | S→C |
| 0x70 | RlyHello | 4 | empty | C→R |
| 0x71 | RlyHelloAck | 4 | empty | R→C |
| 0x72 | RlyPort | 4 | empty | C→R |
| 0x73 | RlyPortAck | 0xC | sess u32 BE, port u16 BE, 2 pad | R→C |
| 0x78 | ByteCount | 8 | u32 BE | accounting |
| 0x80 | RlyReq | 0x2C | did1[8], sess BE, did2[8], addr16, u32 BE (§7.3) | C→R |
| 0x81 | RlyReqAck | 8 | status u32 BE | R→C |
| 0x82 | RlyTo | 0x18 | addr16, u32 BE | R→D |
| 0x83 | RlyPkt | 0x20 | u32 BE, did1[8], u32 BE, did2[8], u8 flag, 3 pad | R→D (recv_Proto) |
| 0x84 | RlyRdy | 0x18 | DID/session struct | D→R→C |
| 0x90 | SDevRun | 4 | empty | (no callers) |
| 0x91 | SDevLgn | 0x18 | DID+session (§7.4) | D→S |
| — | SDevLgnAck | 0x14 | addr16 | S→D |
| 0x92 | SDevLgn_CRC | 0x1C | CRC-enc 0x14 B | D→S |
| — | SDevLgnAck_CRC | 0x18 | CRC-enc incl. addr16 | S→D |
| 0xD0 | DRW data | 8+len | inner `D1 ch seq` + ≤1024 B segment | both |
| 0xD1 | DRWAck | 8+2n | inner `D1 ch count(u16 BE)` + n × u16 BE seqs | both |
| 0xD8 | PSR | 8+len | inner `D1 ch seq` + ≤0x4D8 B block | both |
| 0xE0 | Alive | 0 | empty | both (every ~1 s) |
| 0xE1 | AliveAck | 0 | empty | both |
| 0xF0 | Close | 0 | empty | both |
| 0xF4/0xF5 | MGMDumpLoginDID(Detail) | var | management dump | mgmt |
| 0xF6 | MGMDumpLoginDID1 | 0x18 | | mgmt |
| 0xF7 | MGMLogControl | 8 | | mgmt |
| 0xF8 | MGMRemoteManagement | 0x4F4 chunks | inner 8 B: `F1 mode ch ? idx cnt len(u16 BE)` + data | mgmt |

Sender verification (caller analysis): `P2PReq`, `ListReq1`, `RlyReq`, `Hello` ← `PPPP_Connect_Do`;
`PunchPkt` ← `PPPP_thread_recv_LanSearch` + `PPPP_thread_recv_Proto` (device);
`RlyPort`, `RlyPkt` ← `PPPP_thread_recv_Proto`; `DRW_Send` ← `PPPP_thread_send_DRW`;
`DRWAck_Send` ← `PPPP_thread_recv_DRW` + `PPPP_thread_send_DRW`; `PSR_Send` ← `PPPP_PktSend`;
`Alive` ← `PPPP_thread_recv_DRW`. Plain `DevLgn`/`DevLgn1_CRC`/`PunchTo`/`SDevRun` have **no
callers** in this build (legacy paths).

---

## 7. Payload structs (C, sizes exact)

### 7.1 `st_PPPP_DevLgn` (40 B) — device login (types 0x10 / CRC-wrapped 0x12/0x13)

```c
struct st_PPPP_DevLgn {            // 40 bytes
    char  did1[8];                 // +0x00 local DID, ASCII
    uint32_t session_be;           // +0x08 big-endian session
    char  did2[8];                 // +0x0C remote/server DID, ASCII
    char  mode;                    // +0x14 login mode char
    uint8_t version[3];            // +0x15..0x17 = {3,1,4}
    uint8_t addr[16];              // +0x18 sockaddr_in (htohAddr serialization)
};
```

### 7.2 `ListReq1` / `PunchPkt` / `P2PRdy` / `RlyRdy` (16–24 B DID+session structs)

Common shape: `did1[8] | sess u32 BE | did2[8]` (PunchPkt/P2PRdy/RlyRdy = 0x18 incl. header
padding; ListReq1 payload 0x18).

### 7.3 `RlyReq` (0x2C payload)

```c
struct st_PPPP_RlyReq {            // 44 bytes
    char  did1[8];  uint32_t sess_be;  char did2[8];   // +0x00..0x13
    uint8_t addr[16];              // +0x14 target sockaddr
    uint32_t extra_be;             // +0x24
};
```

### 7.4 `SDevLgn` (0x18) / `SDevLgnAck` (0x14 = addr16)

`did1[8] | sess BE | did2[8]` (+pad).

### 7.5 DRW inner header

```c
struct st_PPPP_DRWHeader {         // 4 bytes, flag 0xD1
    uint8_t  flag;    // 0xD1
    uint8_t  channel; // 0..7
    uint16_t seq_be;  // wraps mod 0x10000
};
```

### 7.6 SLL queue element (malloc 0x20)

```c
struct __the_SLL_Element { uint32_t index; uint32_t size; void* data; uint32_t pad; };
```

Per session, **5 SLL lists per channel** (list k at `slotBase + 0xF8 + k*0x100 + ch*0x20`;
bases 0x129248 / 0x129348 / 0x129448 / 0x129548 and +0x46B0), each capped at **0x10000 bytes**.
Sequence comparison uses `IndexCompare`/`IndexDistance` (u16 wrap, mod 0x10000).

### 7.7 Session slot (256 slots, stride 0x4C10, base `gSession` @0x129150)

| Offset (from slot) | Field |
|---|---|
| +0x04 | peer sockaddr (16 B) |
| +0x14 / +0x24 | local / public sockaddr (public learned from HelloAck 0x01, marked =2) |
| +0x18 / +0x28 | resolved peer / local IPs |
| +0x34 | alive timestamp (absolute; slot 0 = 0x129184) |
| +0x38 | session string `"%s-%06d-%s"` |
| +0x50..+0x5A | flags: +0x50 punch sent, +0x52 connected, +0x53 threads exit, +0x54 established, +0x55 alive timeout, +0x56 closed, +0x57 closing, +0x58 mem err, +0x59 flag (cMode bit6), +0x5A no-punch |
| +0x5C | keyString copy (≤20 B) |
| +0x98..+0xC7 | 3 × 16 B server sockaddrs |
| +0xC8 | relay addr (16 B) |
| +0xD8 / +0xD9 / +0xDA | P2PReqAck status / DevLgnAck status / relay FSM state |
| +0xDB / +0xE3 | local DID[8] / remote DID[8] |
| +0xEC | session u32 (BE) |
| +0xF0 | relay session u32 (BE) |
| +0x3F8 + ch*0x20 | per-channel receive SLL queues (§7.6) |
| +0x2518 + ch*0x400 | per-channel 1 KB receive byte-ring (slot 0 base = 0x12b668) |

---

## 8. Crypto layer

### 8.1 `PPPP_DecodeString(in, out, max)` — server-string / DID-string obfuscation

Truncates input at `:`. Decodes **hex-looking pairs** (each output char from 2 input chars):

```
chk = 0x39
for i in 0..:
    b = ((in[2i] - '0')*16 + (in[2i+1] - '0') + 0xAF) & 0xFF
    b ^= TBL54[i % 54] ^ chk
    out[i] = b
    chk = 0x39 ^ XOR(out[0..i])
```

`TBL54` (54 bytes, referenced by `PPPP_DecodeString` @0x106f38):

```
49 59 43 3D B5 BF 6D A3 47 53 4F 61 65 E3 71 E9
67 7F 02 03 0B AD B3 89 2B 2F 35 C1 6B 8B 95 97
11 E5 A7 0D EF F1 05 07 83 FB 9D 3B C5 C7 13 17
1D 1F 25 29 D3 DF
```

Verified: the app's server string decodes to `23.21.195.143,122.248.232.207,176.34.104.236`.

### 8.2 CRC key schedule + `PPPP_CRCEnc` / `PPPP_CRCDec` (DevLgn_CRC family)

`CRCSelect4Key(a,b,c,d,e,&o1,&o2,&o3,&o4)` using table `T8` (8×8 @0x114d30):

```
o1 = T8[(a%b + c) % 8][(d%e + a) % 8]
o2 = T8[(a%c + d) % 8][(e%b + a) % 8]
o3 = T8[(a%d + e) % 8][(b%c + a) % 8]
o4 = T8[(a%e + b) % 8][(c%d + a) % 8]
```

`T8` (8×8, row-major, 64 bytes):

```
95 e5 61 97 83 0d a7 f1
d3 05 95 8b df 13 6d ef
07 61 0d 6d 7f 67 17 2b
c1 b5 13 0b df 8b 49 3b
7f 07 d3 02 6d 2f 13 c5
6d 3d fb 0d 0b 29 e9 4f
89 2f e3 e9 0d 83 6d e5
07 53 8b 25 95 47 1f 29
```

`PPPP_CRCEnc(in, inLen, out, outCap, key)` (requires `inLen + 4 ≤ outCap`):

```
k = (1,3,5,7)
for each key byte c:  k = CRCSelect4Key(c, k0,k1,k2,k3)   // key schedule
for i in 0..inLen-1:
    out[i] = in[i] ^ k0 ^ k1 ^ k2 ^ k3
    k = CRCSelect4Key(out[i], k0,k1,k2,k3)                // cipher-feedback on ciphertext
append enc(0x43) as 4-byte trailer (same algorithm, continuing state)
```

`PPPP_CRCDec` mirrors with the ciphertext byte as feedback; verifies the last 4 decoded bytes
equal `0x43`; outputs the first `inLen-4` bytes. Used for `DevLgn_CRC` (0x12), `DevLgnAck_CRC`
(0xC), `SDevLgn_CRC` (0x92), `SDevLgnAck_CRC` (0x18) with `gCRCKey` (license suffix) or a
caller-provided key. `CRCDec` @0x10f2e0 wraps `PPPP_CRCDec` with `gCRCKey`.

### 8.3 `_P2P_Proprietary_Encrypt/Decrypt(key, in, out, len)` — packet-body cipher

Key = `gP2PKeyString` (from the server string after `:`; empty ⇒ cipher disabled). State
`T[4] = {0,0,0,0}`; for each key char `c` (≤20, printable 0x21–0x7E):
`T0 += c; T1 -= c; T2 += c/3; T3 ^= c;`

```
Encrypt: out[0]   = in[0] ^ S256[T0 & 0xFF]
         out[i]   = in[i] ^ S256[(out[i-1] + T[out[i-1] & 3]) & 0xFF]     // cipher-feedback (plaintext)
Decrypt: mirrors, feedback uses previous ciphertext byte
```

`S256` substitution box (256 bytes @0x114d70):

```
7c 9c e8 4a 13 de dc b2 2f 21 23 e4 30 7b 3d 8c
bc 0b 27 0c 3c f7 9a e7 08 71 96 00 97 85 ef c1
1f c4 db a1 c2 eb d9 01 fa ba 3b 05 b8 15 87 83
28 72 d1 8b 5a d6 da 93 58 fe aa cc 6e 1b f0 a3
88 ab 43 c0 0d b5 45 38 4f 50 22 66 20 7f 07 5b
14 98 1d 9b a7 2a b9 a8 cb f1 fc 49 47 06 3e b1
0e 04 3a 94 5e ee 54 11 34 dd 4d f9 ec c7 c9 e3
78 1a 6f 70 6b a4 bd a9 5d d5 f8 e5 bb 26 af 42
37 d8 e1 02 0a ae 5f 1c c5 73 09 4e 69 24 90 6d
12 b3 19 ad 74 8a 29 40 f5 2d be a5 59 e0 f4 79
d2 4b ce 89 82 48 82 5c 69 12 ba 2f b8 fe 9a 6b
09 e3 f6 5f 60 33 12 ea c0 f9 52 c5 ce d3 9b 73
36 c5 67 eb 4a 0f d7 a8 15 35 18 68 d9 f7 7f f6
a8 0d fe 2b f1 0d 77 56 45 77 6f 35 5c dd 0c 81
8e 63 64 16 2c f9 9f 23 24 c6 76 06 19 2c ad 3e
a6 37 d1 6b 68 ed 46 83 5c 35 29 d4 64 41 e1 17
```

**For this app the key is empty ⇒ no proprietary encryption is applied.**

### 8.4 Status-mapping error tables

- Client table @0x114fd0: `{-8, -6, -4}` indexed by `(status+3)&0xFF`.
- Device table @0x114fe0: `{-8, -9, -4}` (e.g. DevLgnAck_CRC status → PPPP error code).

---

## 9. Session establishment flows

### 9.1 Client (`PPPP_Connect` / `PPPP_ConnectByServer` → `PPPP_Connect_Do` @0x10d7f8)

1. Allocate session slot; copy key string; create UDP socket; `TryBind` (ephemeral random
   10000–29999 if port 0); copy the 3 server addresses into the slot.
2. Send **Hello (0x00)** to all servers; **HelloAck (0x01)** returns the client's public
   sockaddr (stored at slot+0x24, marked =2) and the server's view of reachability.
3. `cMode` branching (§2). For normal connects:
   - **P2P (0x20 P2PReq → 0x21 P2PReqAck)** — status 0 = device registered on server; then
     **PunchTo (0x40)** / **PunchPkt (0x41)** / **P2PRdy (0x42)** NAT hole-punching with the peer.
   - **Relay fallback FSM** (states 0xFB..0xFF in slot+0xDA): **ListReq1 (0x67)** → ListReqAck
     (relay candidates) → **RlyHello (0x70)/RlyHelloAck (0x71)** → **RlyPort (0x72)/RlyPortAck
     (0x73)** (gets relay port + relay session) → **RlyReq (0x80)/RlyReqAck (0x81)** → relay
     tells device **RlyTo (0x82)/RlyPkt (0x83)** → device answers **RlyRdy (0x84)**.
4. On success: init 8 channels × 5 SLL lists (cap 0x10000), spawn `PPPP_thread_recv_DRW` +
   `PPPP_thread_send_DRW`, return session handle. Failure codes: -3, -4, -7, -8, -0xB, -0xC,
   -0xD, -0xE, -0x11, -0x12, -0x13, -0x14.

### 9.2 Device (`PPPP_Listen` → `PPPP_Listen_Do`)

1. Bind the given port; spawn `PPPP_thread_recv_Proto` + `PPPP_thread_recv_LanSearch`.
2. Loop while `cMode != 0`: send **Hello**, then **DevLgn_CRC (0x12)** to all servers with
   `{did1, session, did2, mode, {3,1,4}, localAddr}` CRC-encrypted with `gCRCKey`.
   Retransmit every ~3 s (30 iterations) and every 40 s (iteration % 400).
3. **DevLgnAck_CRC (0x11/0xC)** status → device errtable `{-8,-9,-4}`; 0 = registered.
4. Punch/relay handshakes handled in `recv_Proto` (0x41/0x42/0x71/0x73/0x81/0x82/0x83/0x84/0x90...).
5. On success spawn the DRW threads (same data plane as client).

### 9.3 Keep-alive / teardown

- **Alive (0xE0)** sent every 25 DRW receive-loop iterations (~1 s); **AliveAck (0xE1)** expected;
  **6 missed AliveAcks → session alive-timeout flag** (→ -13 SESSION_CLOSED_TIMEOUT).
- **Close (0xF0)**: graceful — wait until send/recv queues drain, send Close, join threads,
  deinit 8×5 SLLs, close socket. Remote Close → -12 SESSION_CLOSED_REMOTE.

---

## 10. DRW data channel (reliable sequenced streams)

- **8 channels** (`PPPP_Read/Write` channel byte < 8). App usage (`P2PDev.java`):
  ch0 = IOCTRL, ch1 = AV data device→client (default), ch2 = AV data client→device,
  ch3 = playback/download.
- `PPPP_Write_Block` pushes `{seq, size, data}` elements into the per-channel send SLL
  (slot+0xF8+ch*0x20). Per-channel u16 counters are addressed from base 0x129158 as
  `(ch + handle*0x2608 + K) * 2` bytes (the ×2 is `sizeof(u16)`, i.e. slot_base + 8 + 2K + ch*2):
  K=0x278 send-queue next-seq (Write_Block), K=0x280 recv-queue expected-seq (incremented per
  element), K=0x2280/0x2290/0x2298 ring "delivered"/read-cursor/fill cursors
  (available bytes = fill − read). All seqs wrap mod 0x10000.
  PSR seq counter is separate @0x12dd08.
- `PPPP_thread_send_DRW`: 10 ms loop; per-channel pacing counter initialized to **0x6E (110)** —
  the in-flight window; moves elements send-queue → in-flight; `PPPP_DRW_Send` =
  `F1 D0 | len(8+n) | D1 ch seq | data ≤ 1024 B`. Sends queued `DRWAck`s when pending ack count
  exceeds 16 (batch). Also flushes `PPPP_Write_Block` ring remainders.
- `PPPP_thread_recv_DRW`: 40 ms recv timeout.
  - **0xD0**: accept if `seq ≥ expected` (wrap compare mod 0x10000), up to **82 pending acks**;
    ack batch flushed when >16; payload queued into per-channel SLL recv queue.
  - **0xD1 (DRWAck)**: remove acked seqs from the two send lists.
  - **0xD8 (PSR)**: ≤ 0x21 pending; per-channel PSR recv queue (datagram-style, used by
    `PPPP_PktSend`, block ≤ 0x4D8 = 1240 B).
  - **0xE0** → send AliveAck; **0xE1** ignore; **0xF0** → close.
  - Retransmit pass every 1 s: ≤ 3 resend attempts per channel, interval halving.
- `PPPP_Read`: drains the SLL recv queue (element seq compared to expected) into a per-channel
  1 KB byte-ring at slot_base + 0x2518 + ch*0x400 (Ghidra folds the slot-0 base into the
  constant 0x12b668) and copies out to the caller; **5 s sequence-gap timeout** — a stalled gap
  sets the alive-timeout flag (slot+0x55) and the read returns -13.

---

## 11. Ports

| Port | Use |
|---|---|
| **32100** (0x7D64) | P2P registration/relay servers (decoded list, all UDP) |
| **32108** (0x7D6C) | LAN search broadcast (`F1 30`) / device answer (`F1 41`) |
| 10000–29999 | client ephemeral bind range (when port param 0) |
| user port | device listen port (param to `PPPP_Listen`) |
| relay port | learned from `RlyPortAck (0x73)` per session |

---

## 12. Globals reference

| Symbol | Address | Meaning |
|---|---|---|
| `gSession` | 0x129150 | 256 session slots × 0x4C10 |
| `gP2PKeyString` | 0x1290b0 | proprietary packet key (empty here) |
| `gCRCKey` | 0x1290c8 | CRC key from Listen license suffix |
| `gSDevInfo` | 0x1290d8 | device-side info |
| `gLastHandle` | 0x1290d0 | last session handle |
| `APILicenseMatrix_PPPP` | 0x129030 | license validation matrix (25 B) |
| `gServerString` | 0x5ea180 | raw initialize string |
| `gNetInfo` | 0x5ea150 | 36 B net info (+4 local IP, +0x14 public IP) |
| `gP2PServerName` / `gP2PServerAddr` | 0x5ea280 / 0x5ea580 | decoded hosts / resolved addrs (port 32100) |
| `gListenTimeOut` | 0x5ea5b0 | listen timeout |
| `T8` / `S256` | 0x114d30 / 0x114d70 | CRC key-schedule table / proprietary S-box (§8) |
| errtable1 / errtable2 | 0x114fd0 / 0x114fe0 | status→error maps {-8,-6,-4} / {-8,-9,-4} |

---

## 13. Unresolved / low-confidence

- Exact semantics of 0x60/0x62 RSLgn* payloads (relay-server self-login) — inferred, not fully
  decompiled; device firmware side not available.
- MGM* (0xF4–0xF8) remote-management framing is chunked and only partially traced.
- `PunchTo` (0x40) has no callers in this build — likely a client helper used by other builds.
- The 8×8 indexing orientation of `T8` (row vs column major) is as decompiled; both encrypt/decrypt
  use the same function so the spec is self-consistent.
- Java layer calls `PPPP_Connect(did, cMode=1, 0)`; the bitmask interpretation of cMode=1
  (bit0 LAN-search-first) was derived from `PPPP_Connect_Do` decompilation.
