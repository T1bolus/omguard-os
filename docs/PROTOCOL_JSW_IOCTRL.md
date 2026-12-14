# OMGuard HD / JSW protocol over PPCS/PPPP — full wire specification

**App:** OMGuard HD (`com.p2pcamera.app02hd`), device family GM8126 (model string `GMAPP4` → `DEV_MODE_GMAPP4 = 10`).
**Sources:** jadx output `com.jsw.sdk.p2p.*`, `com.p2p.pppp_api.*`, `com.p2pcamera.*`; native libs `libPPCS_API.so` / `libAESCodec.so` (Ghidra-verified where noted).
Everything below is derived from static analysis only — no traffic was generated.

Protocol stack:

```
UDP/TCP  ←  PPPP session layer (libPPCS_API.so, "DRW" data packets)
         ←  JSW application framing (AVStreamIOHead, 4 bytes)
         ←  per-packet head: AVIOCtrlHead / AVFrameHead / Ex_AuthHead (16 bytes, AES-encrypted)
         ←  payload (XOR-obfuscated) = IOCTRL command structs or H264/ADPCM/PCM data
```

---

## 1. Transport: PPPP / PPCS layer (`com.p2p.pppp_api.PPPP_APIs`, libPPCS_API.so)

### 1.1 JNI surface

```java
public static native int PPPP_Initialize(byte[] bArr);          // license string
public static native int PPPP_Connect(String str, byte b2, int i2); // DID, cMode, convID
public static native int PPPP_Read(int i2, byte b2, byte[] bArr, int[] iArr, int i3);
public static native int PPPP_Write(int i2, byte b2, byte[] bArr, int i3);
public static native int PPPP_Check(int i2, st_PPPP_Session st);
public static native int PPPP_Check_Buffer(int i2, byte b2, int[] write, int[] read);
public static native int PPPP_Close(int i2);      PPPP_ForceClose(int i2);
public static native int PPPP_Connect_Break();    PPPP_DeInitialize();
public static native int PPPP_GetAPIVersion();    PPPP_Listen(String,int,int,byte);
public static native int PPPP_LoginStatus_Check(byte[]); PPPP_NetworkDetect(st_PPPP_NetInfo,int);
public static native int PPPP_Share_Bandwidth(byte b2);
```

Initialization (exact string, obfuscated, decoded inside the lib — `P2PDev.initAll()`):

```java
PPPP_APIs.PPPP_Initialize("ECGBFFBJKAIEGHJAEBHLFGEMHLNBHCNIGEFCBNCIBIJALMLFCFAPCHODHOLCJNKIBIMCLDCNOBMOAKDMJGNMIJBJML".getBytes());
```

Error codes (`PPPP_APIs`): `0` OK, `-1` NOT_INITIALIZED, `-2` ALREADY_INITIALIZED, `-3` TIME_OUT, `-4` INVALID_ID,
`-5` INVALID_PARAMETER, `-6` DEVICE_NOT_ONLINE, `-7` FAIL_TO_RESOLVE_NAME, `-8` INVALID_PREFIX, `-9` ID_OUT_OF_DATE,
`-10` NO_RELAY_SERVER_AVAILABLE, `-11` INVALID_SESSION_HANDLE, `-12` SESSION_CLOSED_REMOTE, `-13` SESSION_CLOSED_TIMEOUT,
`-14` SESSION_CLOSED_CALLED, `-15` REMOTE_SITE_BUFFER_FULL, `-16` USER_LISTEN_BREAK, `-17` MAX_SESSION,
`-18` UDP_PORT_BIND_FAILED, `-19` USER_CONNECT_BREAK.

### 1.2 Session handle / channels

`PPPP_Connect(DID, cMode, convID)` → session handle ≥ 0 or negative error. The app **always** calls it as:

```java
m_handleSession = PPPP_APIs.PPPP_Connect(m_devID, (byte) 1, 0);   // P2PDev.ThreadConnect
```

* `DID` = 17-char device ID `AAAA-NNNNNN-AAAAA` (regex used by the app: `[a-zA-Z]{4}-[0-9]{6}-[a-zA-Z]{5}`, `P2PDev.findDidInStringArrays`).
* `cMode = 1`. In the lib, `cMode == '?'` (0x3F) selects the built-in server table; other values run `PPPP__DoNetWorkDetect` and use the license-configured server list (decoded by `PPPP_DecodeString`, resolved on port `0x647D` = **25725**). The app always passes `1`.
* `convID = 0`.
* After connect, `PPPP_Check(handle, st_PPPP_Session)` returns `bMode` → `CONN_MODE_P2P = 0`, `CONN_MODE_RLY = 1`.

`st_PPPP_Session` fields (native filled): `Skt, RemoteIP[16], RemotePort, MyLocalIP[16], MyLocalPort, MyWanIP[16], MyWanPort, ConnectTime, DID[24], bCorD, bMode`.

### 1.3 Logical channels (JSW constants in `P2PDev`)

| channel (byte in PPPP_Read/Write) | name | use |
|---|---|---|
| `0` | `CHANNEL_IOCTRL` | all IOCTRL + AUTH traffic (bidirectional) |
| `1` | `CHANNEL_AVDATA_DtoC` | device→client AV stream; **also** file/firmware streaming to device (`sendFirmwareFile`, OV intercom audio) |
| `2` | `CHANNEL_AVDATA_CtoD` | client→device audio (speaker / intercom, GM series) |
| `3` | `CHANNEL_PLAYBACK_DtoC` | SD-card playback stream |
| `4` | `CHANNEL_DOWNLOAD_DtoC` | record download stream |

### 1.4 On-wire PPPP data packet (DRW), from decompiled `PPPP_DRW_Write_Header` / `PPPP_DRW_Read_Header`:

```c
// st_PPPP_DRWHeader: 4 bytes
void PPPP_DRW_Write_Header(st_PPPP_DRWHeader *h, uchar channel, ushort session) {
    *h        = 0xd1;                          // flag
    h[1]      = channel;                       // logical channel
    *(ushort*)(h+2) = bswap16(session);        // session id, BIG-endian on wire
}
```

So each PPPP DRW data packet = `D1 | channel(1) | sessionID(2, BE) | payload`. (The lib also implements PSR/Hello/Alive/Rly* control packets and `PPPP_CRCEnc/PPPP_CRCDec`; those are handled transparently by the SDK.)

### 1.5 Read/write loop semantics (JSW usage)

```java
// two-phase read: 4-byte AVStreamIOHead, then head.getDataSize() more bytes
int[] size = {4};
PPPP_Read(handle, channel, buf, size, timeoutMs);        // returns nRet, size[0] = bytes read
AVStreamIOHead h; h.setData(buf);
size[0] = h.getDataSize();
PPPP_Read(handle, channel, buf, size, timeoutMs);        // second read OVERWRITES buf from index 0
```

Flow control: `PPPP_Check_Buffer(handle, channel, writeSize[1], readSize[1])`; firmware upload waits until `readSize < 10240`.

---

## 2. JSW framing headers

### 2.1 `AVStreamIOHead` — 4 bytes, **plaintext**, every packet on every channel

From `AVStreamIOHead.getDataSize()/getStreamIOType()`:

```java
size = (b[0] & 0xFF) | ((b[1] & 0xFF) << 8) | ((b[2] & 0xFF) << 16);  // 24-bit LITTLE-endian
type = b[3] & 0xFF;                                                   // SIO type
```

| offset | size | field |
|---|---|---|
| 0–2 | 3 | total packet length **after** this header (= 16-byte head + payload), LE24 |
| 3 | 1 | `streamIOType` |

`streamIOType` (SIO_TYPE_* in `AUTH_AV_IO_Proto`):

| value | name | meaning |
|---|---|---|
| 0 | SIO_TYPE_UNKN | — |
| 1 | SIO_TYPE_AUTH | auth packets (challenge/response), **never encrypted** |
| 2 | SIO_TYPE_VIDEO | video frame |
| 3 | SIO_TYPE_AUDIO | audio frame (both directions) |
| 4 | SIO_TYPE_IOCTRL | IOCTRL command |
| 5 | SIO_TYPE_FILE | file/firmware frame (playback download & OTA) |
| 6 | SIO_TYPE_AUTH_REQ | auth request (client asks device to start auth), never encrypted |

### 2.2 `AVIOCtrlHead` — 16 bytes (offsets relative to the 16-byte head; `+4` inside a full TX packet)

```java
// AVIOCtrlHead.setData(bArr, i2):
this.nIOCtrlType     = ((b[i2+1]&0xFF) << 8) | (b[i2+0]&0xFF);   // u16 LE
this.nIOCtrlDataSize = ((b[i2+3]&0xFF) << 8) | (b[i2+2]&0xFF);   // u16 LE
this.XorKey          = b[i2+4];                                  // payload XOR key
```

| head offset | size | field |
|---|---|---|
| 0–1 | 2 | `nIOCtrlType` (command code, u16 LE — codes > 255 allowed) |
| 2–3 | 2 | `nIOCtrlDataSize` (payload bytes, u16 LE) |
| 4 | 1 | `XorKey` (payload obfuscation key) |
| 5–15 | 11 | zero / unused (declared `LEN_HEAD = 16`) |

### 2.3 `AVFrameHead` — 16 bytes (used for video/audio/file frames)

```java
// AVFrameHead.setData(bArr, i2):
nCodecID   = ((b[i2+1]&0xFF)<<8) | (b[i2+0]&0xFF);          // u16 LE
nOnlineNum = b[i2+2] & 0x0F;                                 // low nibble
status     = (b[i2+2] & 0xF0) >>> 4;                         // high nibble (SD/record status)
flag       = b[i2+3];                                        // frame flag
XorKey     = b[i2+4];
codecPara1 = b[i2+5];                                        // ADPCM audio index
codecPara2 = ((b[i2+7]&0xFF)<<8) | (b[i2+6]&0xFF);           // u16 LE, ADPCM pre-sample
nDataSize  = LE32 @ i2+8;                                    // payload length
nTimeStamp = (b[i2+12]&0xFF) | (b[i2+13]&0xFF)<<8 | (b[i2+14]&0xFF)<<16 | (b[i2+15]&0xFF)<<24; // u32 LE, ms
```

| head offset | size | field |
|---|---|---|
| 0–1 | 2 | `nCodecID` u16 LE (see §7) |
| 2 | 1 | low nibble `nOnlineNum` (connected client count), high nibble `status` (device recording/SD status, see §7.4) |
| 3 | 1 | `flag`: video `0`=I, `1`=P, `2`=B (`VFRAME_FLAG_*`); for download it is also used as "percentage+1" (`getPercentage() = flag+1`); audio TX flag from app = `2` |
| 4 | 1 | `XorKey` |
| 5 | 1 | `codecPara1` = ADPCM index |
| 6–7 | 2 | `codecPara2` = ADPCM pre-sample (u16 LE) |
| 8–11 | 4 | `nDataSize` u32 LE |
| 12–15 | 4 | `nTimeStamp` u32 LE (milliseconds) |

For SIO_TYPE_FILE frames the tail of the head is reused: `nDataSize` = chunk length, `nTimeStamp` = **file offset** (`sendFirmwareFile`: `bArr2[12..15] = offset`).

### 2.4 Full TX packet construction — `P2PDev.sendIOCtrl(session, ioCtrlType, payload, payloadLen, streamIOType)`

```java
int i6 = payloadLen + 20;                       // 4 (stream head) + 16 (head) + payload
byte[] pkt = new byte[i6]; Arrays.fill(pkt, (byte)0);
System.arraycopy(Packet.intToByteArray_Little(payloadLen + 16), 0, pkt, 0, 4); // LE32 (only 3 bytes matter)
pkt[3]    = (byte) streamIOType;                // 4 = IOCTRL, 6 = AUTH_REQ, 1 = AUTH
pkt[4]    = (byte) ioCtrlType;                  // nIOCtrlType low
pkt[5]    = (byte)(ioCtrlType >>> 8);           // nIOCtrlType high
if (payload != null) {
    pkt[6] = (byte) payloadLen;                 // nIOCtrlDataSize low
    pkt[7] = (byte)(payloadLen >>> 8);          // nIOCtrlDataSize high
    System.arraycopy(payload, 0, pkt, 20, payloadLen);
}
if (enableAES && streamIOType != 1 && streamIOType != 6) encryptPacket(pkt, i6);
PPPP_Write(session, (byte) 0, pkt, i6);         // IOCTRL channel = 0
```

### 2.5 Encryption / obfuscation (`encryptPacket` TX, `decryptPacket` RX)

AES primitive (`com.decoder.util.AESCodec`, libAESCodec.so — verified by decompiling the x86_64 lib):

```
AES_Encrypt(bits, in[], inLen, key[], keyLen, out[32])
AES_Decrypt(bits, in[], inLen, key[], keyLen, out[32])
```

* `bits ∈ {128, 192, 256}`; anything else returns `0xFFFFFFFF`. Invalid args return `0xFFFFFFFE` (-2). Return value = number of input bytes consumed (`min(inLen, 32)`).
* **Single-block ECB, no IV, no padding**: only the first 16 bytes of `in` are processed; result written to `out[0..15]`.
* Key schedule uses `Nk = bits>>5`, `Nr = bits>>5 + 6` (AES-128 ⇒ Nk=4, Nr=10). The context is zeroed first, then `min(keyLen, 32)` bytes of key material are copied; for AES-128 KeyExpansion always consumes 16 bytes — i.e. **the effective AES-128 key is the key material zero-padded to 16 bytes** (verified: `KeyExpansion` copies key buffer → round-key area regardless of the original key length; short passwords are zero-extended).
* `AES_Init()/AES_Deinit()` only toggle an initialized flag — no keys are stored globally.

TX side (`encryptPacket(byte[] pkt, int totalLen)` — pkt = `[4B stream head][16B head][payload]`):

```java
AVStreamIOHead sh; sh.setData(pkt);              // reads pkt[0..3]
switch (sh.getStreamIOType()) {
  case 3: // audio frame TX (XorKey = 0 → payload untouched)
      AVFrameHead fh; fh.setData(pkt, 4);
      if (fh.getDataSize() > 0) { pkt[8] = 0; for (i=20; i < 20+fh.getDataSize(); i++) pkt[i] ^= pkt[8]; }
      break;
  case 4: // IOCTRL
      AVIOCtrlHead ih; ih.setData(pkt, 4);
      pkt[8] = m_nextXorKeyForIO;                       // starts at 2
      m_nextXorKeyForIO = (byte)(pkt[0] ^ (pkt[8]&0xFF)); // chain: next key = sizeLow ^ curKey
      for (i=20; i < 20+ih.getDataSize(); i++) pkt[i] ^= pkt[8]&0xFF;
      break;
  case 5: // file frame: XorKey = 0, payload left untouched
      AVFrameHead fh2; fh2.setData(pkt, 4); if (fh2.getDataSize() > 0) pkt[8] = 0;
      break;
}
byte[] blk = copy(pkt, 4, 16);                   // bytes 4..19 = the 16-byte head
AES_Encrypt(128, blk, 16, m_bytSessionKey, 16, out32);
copy(out32[0..15] → pkt[4..19]);                 // head is now AES-encrypted
```

RX side (`decryptPacket(streamIOType, buf, len)` — buf has **already had the 4-byte stream head stripped** by the receive threads):

```java
if (type == 2 || type == 3) {          // video / audio frame
    AES_Decrypt(128, buf[0..15], 16, m_bytSessionKey, 16, out32);
    copy(out32[0..15] → buf[0..15]);   // = AVFrameHead
    fh.setData(out32, 0);
    if (fh.getDataSize() + 16 != len) return -2;
    for (i=16; i<len; i++) buf[i] ^= (fh.getXorKey() & 0xFF);
} else if (type == 4) {                // IOCTRL
    AES_Decrypt(128, buf[0..15], 16, m_bytSessionKey, 16, out32);
    ih.setData(out32, 0);
    if (ih.getDataSize() + 16 != len) return -2;
    for (i=16; i<len; i++) buf[i] ^= ih.getXorKey();
} else return -1;
```

So the **wire format of an encrypted JSW packet** (both directions) is:

```
[4B  AVStreamIOHead  — plain: size LE24 | streamIOType]
[16B head            — AES-128-ECB(sessionKey) single block]
[payload             — XOR with head's XorKey byte]
```

with two exceptions: SIO_TYPE_AUTH (1) and SIO_TYPE_AUTH_REQ (6) packets are sent completely in the clear, and auth traffic never touches `m_bytSessionKey`.

---

## 3. Login / authentication handshake

### 3.1 `Ex_AuthHead` — 16 bytes, same slot as `AVIOCtrlHead`

```java
// Ex_AuthHead.setData(bArr):  requires bArr.length >= 16
AuthType      = ((b[1]&0xFF)<<8) | (b[0]&0xFF);   // u16 LE
nAuthDataSize = (b[2]&0xFF) | ((b[3]&0xFF)<<8);   // u16 LE
// auth data starts at bArr[16]
```

`AuthType` (com.jsw.sdk.p2p.device.auth.AuthType): `0` UNKNOWN, `1` REQ (device challenge), `2` RESP (client answer), `3` OK (session key delivery), `4` FAILED.

### 3.2 Sequence (implemented in `P2PDevBaseOpt.myDoAuth`; OV variant `P2PDevOVSeriesOpt` identical except trigger + post-auth actions)

```
client                                    device
  │  PPPP_Connect(DID, cMode=1, 0)          │
  │─────────────────────────────────────────>
  │                                          │
  │ [size=0x10][type=0x0000]                 │   only OV series: sendAuthRequest_outer()
  │  streamIOType = 6 (SIO_TYPE_AUTH_REQ)    │   = sendIOCtrl(session, 0, null, 0, 6), plaintext
  │─────────────────────────────────────────>│   (GM series: device pushes the challenge
  │                                          │    by itself — P2PDevBaseOpt.myDoConnectAfterConnected() is empty)
  │ [size=0x20][streamIOType=1]              │
  │ [AuthType=0x0001][size=0x0010]           │
  │ [16-byte random challenge]               │
  │<─────────────────────────────────────────│   plaintext, no AES
  │                                          │
  │ AES-128-ECB(key = view_pwd bytes         │
  │   zero-padded to 16, block = challenge)  │
  │ [size=0x20][streamIOType=1]              │
  │ [AuthType=0x0002][size=0x0010]           │
  │ [cipher[0..15]]                          │
  │─────────────────────────────────────────>│   plaintext transport
  │                                          │
  │ [AuthType=0x0003][size=0x0010]           │
  │ [AES-128-ECB(key = pwd, block =          │
  │   sessionKey16)]                         │
  │<─────────────────────────────────────────│   AUTH_TYPE_OK
  │      OR [AuthType=0x0004] → wrong pwd    │   AUTH_TYPE_FAILED
  │                                          │
  m_bytSessionKey = AES_Decrypt(128, blob16, key=pwd) → first 16 bytes (Java zeroes the 32-byte buffer first)
  m_bSessionKeyOk = true → connection is "authorized"
```

Exact client code (`P2PDevBaseOpt.myDoAuth`):

```java
if (authType == 1) {                                  // challenge
    byte[] nonce = new byte[16];
    System.arraycopy(bArr, 16, nonce, 0, 16);
    byte[] pwd = p2pDev.view_pwd.getBytes();
    byte[] out = new byte[32];
    if (AESCodec.AES_Encrypt(128, nonce, 16, pwd, pwd.length, out) > 0)
        p2pDev.sendAuthCtrl_outer(2, out, 16);         // → sendIOCtrl(session, 2, out, 16, 1)
}
if (authType == 3 && ex_AuthHead.getDataSize() >= 16) { // session key
    byte[] blob = new byte[16];
    System.arraycopy(bArr, 16, blob, 0, 16);
    byte[] pwd = p2pDev.view_pwd.getBytes();
    if (AESCodec.AES_Decrypt(128, blob, 16, pwd, pwd.length, p2pDev.m_bytSessionKey) > 0) {
        p2pDev.m_bSessionKeyOk = true;
        p2pDev.fetchDeviceInfo();                      // → IOCTRL 17, then IOCTRL 5
    }
}
if (authType == 4) → CONN_INFO_CONNECT_WRONG_PWD (5004)
```

Notes:
* `view_pwd` is the device access password from the app database (`DatabaseHelper.decodeString` = Base64-decode of the reversed stored string).
* Key length passed to AES = `pwd.length` — anything from 1..32; the lib zero-pads/truncates to the 16-byte AES-128 key (see §2.5).
* **Backdoor / admin unlock:** `snedAuthenticateAdminPasswordUnlock()` sends IOCTRL 47 (AUTH_ADMIN_PASSWORD_REQ) with the magic password `"rick@jswpac.com"` (40-byte payload, §4.2) — the device treats this as admin-login without knowing the real password (used when leaving the settings activity). OV devices instead use IOCTRL 182 (AUTH_ADMIN_PASSWORD_UNLOCK_REQ, empty).

### 3.3 What happens right after authorization (GM series)

1. `fetchDeviceInfo()` → IOCTRL `17` GET_ON_OFF_VALUE_REQ (no payload).
2. On resp 18: build `DeviceInfo` from the 8-byte on/off struct, then IOCTRL `5` DEVINFO_REQ (4 zero bytes).
3. On resp 6: parse `Ex_IOCTRLDeviceInfoResp` (model → `GMAPP4` etc.), `b_new_firmware = version >= 1.5.0`.
4. App then calls `startAV(...)` → `IOCTRL 1 VIDEO_START` (+ `IOCTRL 3 AUDIO_START` if audio enabled).

---

## 4. IOCTRL command codes

Numeric command code as found in `AUTH_AV_IO_Proto.java` (`IOCTRL_TYPE_*`), `ControlType.java` (same values, Kotlin constants), plus extension classes. All are transmitted as **u16 LE** in the AVIOCtrlHead. `REQ` goes client→device; `RESP` device→client. Collisions marked ⚠ are intentional overloads (the payload decides the meaning).

| Code (dec) | Hex | Name | Notes |
|---:|---:|---|---|
| 0 | 0x0000 | `PUSH_CAM_INDEX` / auth request slot | resp-style: 4-byte LE cam index pushed by device; type 0 + SIO_TYPE_AUTH_REQ(6) = "start auth" |
| 1 | 0x0001 | `VIDEO_START` | payload 8B `Ex_IOCTRLAVStream` |
| 1 | 0x0001 | `DOWNLOAD_EVENT_RESP` ⚠ | OV-sensor-cam alias (download chunk ack) |
| 2 | 0x0002 | `VIDEO_STOP` | 8B AVStream |
| 3 | 0x0003 | `AUDIO_START` | 8B AVStream |
| 4 | 0x0004 | `AUDIO_STOP` | 8B AVStream |
| 5 | 0x0005 | `GET_DEVINFO_REQ` (DEVINFO_REQ) | 4 zero bytes |
| 6 | 0x0006 | `GET_DEVINFO_RESP` | 56 or 88 bytes, §6.2 |
| 7 | 0x0007 | `RECORD_PLAYCONTROL_REQ` | 24B, §6.6 |
| 8 | 0x0008 | `RECORD_PLAYCONTROL_RESP` | 12B `Ex_IOCTRLPlayRecordResp` |
| 9 | 0x0009 | `PTZ_COMMAND` | 8B: [0]=cmd [1]=param, §6.5 |
| 10 | 0x000A | `LISTEVENT_REQ` | 24B, §6.7 |
| 11 | 0x000B | `LISTEVENT_RESP` | 12B header + N×12B events, §6.7 |
| 12 | 0x000C | `EVENT_NOTIFY` | 24B push, §6.7 |
| 13/14 | 0x000D/E | `EMAIL_ON_OFF_REQ/RESP` | 4B: [0]=enable, [1]=attachJpeg |
| 15/16 | 0x000F/10 | `EVENT_NOTIFY_ON_OFF_REQ/RESP` | 4B: [0]=enable |
| 17/18 | 0x0011/12 | `GET_ON_OFF_VALUE_REQ/RESP` | req: no payload; resp 8B `Ex_IOCTRLOnOffValue`, §6.3 |
| 19 | 0x0013 | `SPEAKER_START` (intercom) | 8B AVStream |
| 20 | 0x0014 | `SPEAKER_STOP` | 8B AVStream |
| 21/22 | 0x0015/16 | `SETPASSWORD_REQ/RESP` | req 64B: old[32]+new[32] (plain text, zero-padded) |
| 23/24 | 0x0017/18 | `SET_VIDEO_PARAMETER_REQ/RESP` | 8B quality/orientation/environment |
| 25/26 | 0x0019/1A | `GET_VIDEO_PARAMETER_REQ/RESP` | resp 8B `Ex_IOCTRLGetVideoParameterResp` |
| 27/28 | 0x001B/1C | `LISTWIFIAP_REQ/RESP` | req 8B [0]=refresh; resp 4B count + N×36B `Ex_SWifiAp` |
| 29/30 | 0x001D/1E | `SETWIFI_REQ/RESP` | req 72B, §6.4; resp ≥4B result |
| 31/32 | 0x001F/20 | `SETMOTIONDETECT_REQ/RESP` | 8B |
| 33/34 | 0x0021/22 | `GETMOTIONDETECT_REQ/RESP` | resp ≥8B |
| 39/40 | 0x0027/28 | `FORMATEXTSTORAGE_REQ/RESP` | resp 8B `Ex_IOCTRLFormatExtStorageResp` |
| 41/42 | 0x0029/2A | `MANU_REC_START / MANU_REC_STOP` | 8B AVStream |
| 43/44 | 0x002B/2C | `SET_EMAIL_REQ/RESP` | 264B `Ex_IOCTRLEmailSetting` |
| 45/46 | 0x002D/2E | `GET_EMAIL_REQ/RESP` | resp ≥264B |
| 47 | 0x002F | `AUTH_ADMIN_PASSWORD_REQ` | 40B, §6.1 |
| 48 | 0x0030 | `AUTH_ADMIN_PASSWORD_RESP` | ≥8B, result |
| 49/50 | 0x0031/32 | `SET_ADMIN_PASSWORD_REQ/RESP` | 64B old[32]+new[32]; resp[0]: 0=ok,1=fail |
| 51/52 | 0x0033/34 | `GETWIFI_REQ/RESP` | resp `Ex_SWifiAp` list |
| 53 | 0x0035 | `PUSH_APP_UTC_TIME` | device → app epoch seconds |
| 54/55 | 0x0036/37 | `SET_TIMEZONE_REQ/RESP` | |
| 56/57 | 0x0038/39 | `GET_TIMEZONE_REQ/RESP` | resp ≥16B |
| 65/66 | 0x0041/42 | `SET_DETECT_MODE_REQ/RESP` | object-detect mode (0=off,1=PIR,3=SW) |
| 67/68 | 0x0043/44 | `GET_DETECT_MODE_REQ/RESP` | resp ≥8B |
| 69–72 | 0x0045–48 | `SET/GET_APNS_SERVER_PUSH` | push token |
| 73/74 | 0x0049/4A | `SET_RVDP_MELODY_VOLUME_REQ/RESP` | |
| 75/78 | 0x004B/4E | `SET/GET_MOTION_SENSITIVITY` | |
| 77 | 0x004D | `GET_MOTION_SENSITIVITY_REQ` | resp ≥2B |
| 79 | 0x004F | `SET_SYSTEM_REBOOT_REQ` | |
| 81/82 | 0x0051/52 | `SET_DEVICE_CUSTOM_INFO_REQ/RESP` | |
| 83/84 | 0x0053/54 | `GET_DEVICE_CUSTOM_INFO_REQ/RESP(+COMPENSATE)` | |
| 85 | 0x0055 | `SEND_FIRMWARE_IMAGE_STATUS_REQ` | 40B, §6.8 |
| 86 | 0x0056 | `SEND_FIRMWARE_IMAGE_STATUS_RESP` | ≥40B |
| 87 | 0x0057 | `SEND_FIRMWARE_IMAGE_REQ` | 1028B chunks, §6.8 |
| 97/98 | 0x0061/62 | `SET_RVDP_DOOR_BELL_REQ/RESP` | door-chime ringtone (SET payload 8B) |
| 100/101 | 0x0064/65 | `GET_ONET_DEVINFO_REQ/RESP` | resp 32B, §6.9 |
| 102/103 | 0x0066/67 | `SET_ONET_DEVINFO_REQ/RESP` | |
| 104/105 | 0x0068/69 | `SET_ONET_STATUS_REQ/RESP` | |
| 106/107 | 0x006A/6B | `REMOVE_EVENTLIST_REQ/RESP` | req 24B (2×DayTime) |
| 108/109 | 0x006C/6D | `REMOVE_EVENT_REQ/RESP` | req 16B, §6.7 |
| 110/111 | 0x006E/6F | `UPGRADE_FIRMWARE_REQ/RESP` | req 256 zero bytes (reboot-to-upgrade); resp ≥8B |
| 112/113 | 0x0070/71 | `SET_TIMESTAMP_SWITCH_REQ/RESP` | 8B OSD struct `Ex_IOCTRLTimestamp` |
| 114/115 | 0x0072/73 | `GET_TIMESTAMP_SWITCH_REQ/RESP` | resp ≥8B |
| 128/129 | 0x0080/81 | `GET_VIDEO_BRIGHTNESS_REQ/RESP` | req 8B [0]=camIndex |
| 130/131 | 0x0082/83 | `SET_VIDEO_BRIGHTNESS_REQ/RESP` | |
| 132/133 | 0x0084/85 | `GET_VIDEO_CONTRAST_REQ/RESP` | |
| 134/135 | 0x0086/87 | `SET_VIDEO_CONTRAST_REQ/RESP` | |
| 142/143 | 0x008E/8F | `SET_RVDP_GATE_DOOR_REQ/RESP` | req 24B: [0]=lock 1|2, [8..23]=admin pwd (≤16 chars) |
| 148/149 | 0x0094/95 | `SET_VIDEO_RESOLUTION_REQ/RESP` | |
| 150/151 | 0x0096/97 | `SET_VIDEO_FRAME_RATE_REQ/RESP` | (value 150 also used as OTA file-offset marker) |
| 152/153 | 0x0098/99 | `SET_VIDEO_BITRATE_REQ/RESP`, `GET_RVDP_DOOR_BELL_REQ/RESP` ⚠ | |
| 154/155 | 0x009A/9B | `SET_RVDP_MELODY_TRACK_REQ/RESP` | |
| 156/157 | 0x009C/9D | `GET_RVDP_SWITCH_STATUS_REQ/RESP` | resp ≥8B |
| 158/159 | 0x009E/9F | `SET_RVDP_SWITCH_TYPE_REQ`, `SET_RVDP_SWITCH_ENABLE_REQ` | |
| 160/161 | 0x00A0/A1 | `SET_MOTION_MASK_REQ/RESP` | resp ≥16B |
| 162/163 | 0x00A2/A3 | `GET_MOTION_MASK_REQ/RESP` | resp ≥16B |
| 164/165 | 0x00A4/A5 | `SET_CLOUD_SERVICE_REQ/RESP` (= `SET_VIDEO_RECORD_MODE_REQ`) ⚠ | req 512B |
| 166/167 | 0x00A6/A7 | `GET_CLOUD_SERVICE_REQ/RESP` (= `SET_VIDEO_RECORD_CYCLE_TIME_REQ`) ⚠ | |
| 168/169 | 0x00A8/A9 | `SET_CLOUD_SN_REQ/RESP` | 256B, AES-encrypted SN, §6.10 |
| 170/171 | 0x00AA/AB | `GET_CLOUD_LIMIT_REQ/RESP` | resp ≥8B |
| 172/173 | 0x00AC/AD | `SET_CLOUD_PARM_REQ`, `GET_PICTURE_RESP` ⚠ | 173 = JPEG push |
| 174 | 0x00AE | `SET_DID_REQ` / `GET_CLOUD_PARM_REQ` ⚠ | |
| 175 | 0x00AF | `GET_CLOUD_PARM_RESP` | |
| 176/177 | 0x00B0/B1 | `SET_STA_SSID_REQ/RESP` (= `SET_RF_PAIRING_REQ/RESP`) ⚠ | |
| 178/179 | 0x00B2/B3 | `SET_STA_PASSWORD_REQ/RESP` (= `SET_RF_ADD_DEVICE_REQ/RESP`) ⚠ | |
| 180/181 | 0x00B4/B5 | `RECORD_START/STOP`, `GET_RF_DEVICE_LIST_REQ/RESP` ⚠ | |
| 182/183 | 0x00B6/B7 | `AUTH_ADMIN_PASSWORD_UNLOCK_REQ/RESP` | OV admin unlock |
| 186/187 | 0x00BA/BB | `SET_ARM_REQ/RESP`, `SET_WHITE_LED_REQ/RESP` ⚠ | 44B `Ex_IOCTRL_ArmSetting` |
| 188 | 0x00BC | `DOWNLOAD_EVENT_REQ` / `GET_ARM_REQ` ⚠ | 24B sensor-cam download; 188 as arm-query |
| 189 | 0x00BD | `GET_ARM_RESP` | ≥44B |
| 190/191 | 0x00BE/BF | `SET_RING_REQ/RESP` | |
| 192 | 0x00C0 | `VIDEO_START_RESP` (= `EXTERN_GPIO_CTRL_REQ`) ⚠ | ≥8B |
| 193 | 0x00C1 | `VIDEO_STOP_RESP` (= `EXTERN_GPIO_CTRL_RESP`) ⚠ | ≥8B |
| 194/195 | 0x00C2/C3 | `AUDIO_START_RESP/STOP_RESP` (= `SET_RVDP_EXTERN_RELAY_REQ/RESP`) ⚠ | |
| 196/197 | 0x00C4/C5 | `SPEAKER_START_RESP/STOP_RESP` (= `GET_RVDP_EXTERN_RELAY_REQ/RESP`) ⚠ | |
| 198/199 | 0x00C6/C7 | `SET_AUDIO_SETTING_REQ/RESP` | 16B audio params, §7.3 |
| 200/201 | 0x00C8/C9 | `GET_AUDIO_SETTING_REQ/RESP` | req 16B; resp 16B |
| 202/203 | 0x00CA/CB | `SET_WIFI_EXTERN_REQ/RESP` | |
| 204 | 0x00CC | `VIDEO_BUSY_RESP` (= `GET_WIFI_EXTERN_REQ`) ⚠ | 8B "camera busy" |
| 205 | 0x00CD | `AUDIO_BUSY_RESP` | 8B |
| 206/207 | 0x00CE/CF | `SENSOR_FREQ_REQ/RESP` | |
| 208/209 | 0x00D0/D1 | `DOOR_OPEN_REQ/RESP` (= `SET_LIGHTING_SETTING_REQ/RESP`) ⚠ | |
| 210/211 | 0x00D2/D3 | `DOOR_OPEN_WITHOUT_POWER_REQ/RESP` (= `GET_LIGHTING_SETTING_REQ/RESP`) ⚠ | |
| 212 | 0x00D4 | `SIREN_SING` (instant alarm) | 8B [0]=0|1 |
| 213/214 | 0x00D5/D6 | `SIREN_GET_STATUS_REQ/RESP` | req 8B |
| 220/221 | 0x00DC/DD | `SET_LED_REQ/RESP` | |
| 222/223 | 0x00DE/DF | `APP_LINK_REQ/RESP` | OV wake-up handshake |
| 224/225 | 0x00E0/E1 | `POWER_TYPE_REQ/RESP` | battery/PSU |
| 226–233 | 0x00E2–E9 | sensor setup / PIR / doorbell / wakeup setting pairs | |
| 234/235 | 0x00EA/EB | `GET_EXT_SETTING_REQ/RESP` | req no payload |
| 236/237 | 0x00EC/ED | `SET_SYSTEM_SETTING_REQ/RESP` | |
| 238–245 | 0x00EE–F5 | `UPLOAD_FILE_START/TRANSFER/STOP`, `UPLOAD_START_FW_UPGRADE` req/resp pairs | upload path |
| 246/247 | 0x00F6/F7 | `DOWNLOAD_FILE_REQ/RESP` | |
| 248/249 | 0x00F8/F9 | `DOWNLOAD_FILE_STOP_REQ/RESP` | |
| 250/251 | 0x00FA/FB | `GET_EVENT_FILE_LIST_REQ/RESP` | |
| 252/253 | 0x00FC/FD | `SET_CLOUD_BLINDED_REQ/RESP` | req 1B |
| 254/255 | 0x00FE/FF | `SET_RELAY_TIME_REQ/RESP` | 8B relay1/2/3 |
| 256/257 | 0x0100/01 | `SET_RF433_DOOR_CHIME_TRACK_REQ/RESP` | req 1B track+1 |
| 258/259 | 0x0102/03 | `SET_WIFI_WAKE_UP_SWITCH_REQ/RESP` | |
| 260–275 | 0x0104–113 | `OPTEX_RF_*` (door-chime RF pairing/delete/lock) | |
| 516–523 | 0x0204–20B | `Ex_IOCTRL_Schedule` CREATE/READ/UPDATE/DELETE REQ/RESP | resp ≥8B |
| 536/537 | 0x0218/19 | `SET_WK_LIGHTING_SETTING_REQ/RESP` | |
| 538/539 | 0x021A/1B | `GET_WK_LIGHTING_SETTING_REQ/RESP` | resp ≥16B |
| 34304 | 0x8600 | `Ex_IOCTRLRecorder.GET_DURATION` | req 8–16B; resp ≥16B, [0..3]=duration LE32 |
| 34305 | 0x8601 | `Ex_IOCTRLRecorder.SET_DURATION` | 16B [0]=duration |
| 38400 | 0x9600 | `FW_CHECK_INFO` (`Ex_IOCTRLFwCheckInfo`) | req 8B; resp ≥4B, [0]=0 none/1 downloading/2 ready |
| 38402 | 0x9602 | `FW_UPGRADE_BY_URL` (`Ex_IOCTRLFwUpgrade`) | 128B URL string (device pulls from `https://fw.omguard.com/download/`) |
| 40448 | 0x9E00 | `REMOTE_CAMERA_BATTERY_INFO` | resp ≥16B |
| 40962 | 0xA002 | `MULTI_DEVICE_GET_LIST` (hub cameras) | resp ≥64B |
| 40964 | 0xA004 | `MULTI_DEVICE_GET_PARAMETER` | resp ≥256B |
| 40965 | 0xA005 | `MULTI_DEVICE_GET_NEW_FW_INFO` | resp ≥16B |
| 41472 | 0xA200 | `Ex_IOCTRLVoiceGetSwitch.GET_STATUS` | req 8B; resp 16B [0]=status [1]=result |
| 41473 | 0xA201 | `Ex_IOCTRLVoiceGetSwitch.SET_STATUS` | 16B [0]=status |

### 4.1 Send-guard

```java
// sendIOCtrl(...)
if (streamIOType != 1 && streamIOType != 6 && !isAuthorized()) return ER_ANDROID_WRONG_PWD;
// sendIOCtrl_outer(...) → always streamIOType = 4
if (m_handleSession < 0 || !isAuthorized()) return -5000;
```

OV-series sends additionally rate-limit IOCTRL writes to ≥ 30 ms apart.

---

## 5. AV start / PTZ / audio command payloads

### 5.1 `Ex_IOCTRLAVStream` — 8 bytes (VIDEO_START/STOP, AUDIO_START/STOP, SPEAKER_START/STOP, MANU_REC_*)

```java
public byte[] getBytes() {
    byte[] b = new byte[8]; Arrays.fill(b, (byte)0);
    b[0] = (byte) channel;        // camera index (0 for single cam)
    b[4] = (byte) resolution;     // quality value
    b[5] = (byte) audioNotify;    // doorbell "call answer" notification
    return b;
}
```

Quality values used by GMAPP4 (`bytesSupportVideoQualityValue = {2,4,6,5}`) map to `IOCTRL_QUALITY_*`:
`2` = QVGA-HIGH, `4` = VGA-HIGH (GM), `6` = HD-HIGH, `5` = HD-LOW. Other families: 1=QVGA-LOW, 3=VGA-LOW, 0=by-setting, 4=automatic.

### 5.2 PTZ (IOCTRL 9, `EX_IOCTRL_PTAction`)

```java
byte[] b = new byte[8]; Arrays.fill(b, (byte)0);
b[0] = (byte) action;   // IOCTRL_PTZ_*: 0 STOP, 1 UP, 2 DOWN, 3 LEFT, 4 RIGHT,
                        // 5 LEFT_UP, 6 LEFT_DOWN, 7 RIGHT_UP, 8 RIGHT_DOWN,
                        // 9 LENS_ZOOM_IN, 10 LENS_ZOOM_OUT, 11 AUTO_SCAN,
                        // 12 PRESET_POINT, 13 SET_PRESET_POINT, 16 CALIBRATION
b[1] = (byte) param;    // step count for movement, preset index for 12/13
sendIOCtrl_outer(9, b, 8);
```

---

## 6. Detailed payload structs

All offsets below are relative to the IOCTRL payload (i.e. after the 16-byte decrypted AVIOCtrlHead). Multi-byte ints are **little-endian** (`Packet.intToByteArray_Little`, `byteArrayToShort_Little`).

### 6.1 Passwords / login

**47 AUTH_ADMIN_PASSWORD_REQ** — 40 bytes:

```java
byte[] b = new byte[40]; Arrays.fill(b, (byte)0);
copy(pwd.getBytes(), 0, b, 0, min(pwd.length, 32));   // password, zero-padded
sendIOCtrl_outer(47, b, 40);
```

Resp 48 (≥8 bytes, forwarded to listeners); used to verify admin password before door-open etc.

**21 SETPASSWORD_REQ** ("security code", view password) and **49 SET_ADMIN_PASSWORD_REQ** — 64 bytes: `[0..31] old password`, `[32..63] new password` (plain, zero-padded). Resp 22/50: `[0]` result (0 ok / 1 fail → app maps to `-2` wrong-password).

**182 AUTH_ADMIN_PASSWORD_UNLOCK_REQ** — no payload (OV only).

### 6.2 GET_DEVINFO_REQ (5) / RESP (6)

Req: 4 zero bytes. Resp (`Ex_IOCTRLDeviceInfoResp`, 56 or 88 bytes):

| off | size | field |
|---:|---:|---|
| 0 | 16 | model string (zero-terminated, e.g. `GMAPP4`) |
| 16 | 16 | vendor string |
| 32 | 4 | fw_version — 4 nibble-packed BCD-ish bytes; displayed reversed (`P2PDataHelper.getFirmwareVersion`), `FirmwareIsSupportMultiHD` computes `b[3]*1000+b[2]*100+b[1]*10+b[0] ≥ 1037` |
| 36 | 4 | api_version u32 LE |
| 40 | 4 | SD total (u32 LE) |
| 44 | 4 | SD free (u32 LE) |
| 48 | 1 | sd_card_status: 0 normal, 32 busy, 48 no-card, 64 slow, 240 error |
| 49 | 1 | need_upgrade (1 = firmware upgrade available) |
| 52/54 | 2/4 | (88-byte layout: 2B padding @52, remote_version @54, MCU_version[16] @58; 56-byte layout: remote_version @52) |

### 6.3 GET_ON_OFF_VALUE (17/18) — 8 bytes

`Ex_IOCTRLOnOffValue(bArr, 16)`: `[0] emailAlert`, `[1] eventNotify`, `[3] autoDelRec`, `[4] softAP`, `[6] wifiCtrl`, `[7] emailWithJPEG`.
Req 17 has **no payload**; the device pushes cam index (0) and this struct right after auth.

### 6.4 WiFi setup

**LISTWIFIAP_REQ (27)** — 8 bytes, `[0]` = refresh flag.
**LISTWIFIAP_RESP (28)**: `4B count LE32` + count × 36B entries. Entry = `ssid[31] | mode | enctype | signal | status` (`Ex_SWifiAp`).
**SETWIFI_REQ (29)** — 72 bytes:

```java
// Ex_IOCTRLSetWifiReq.toBytes(ssid, mode, enctype, password)
byte[] b = new byte[72];
copy(ssid, 0, b, 0, min(ssid.length, 31));  // [0..30] SSID
b[32] = mode;                               // 1=managed, 2=adhoc (IOCTRL_WIFIAPMODE_*)
b[33] = enctype;                            // 1 none, 2 WEP, 3 WPA-TKIP, 4 WPA-AES, 5 WPA2-TKIP, 6 WPA2-AES
copy(pwd,  0, b, 36, min(pwd.length, 31));  // [36..66] passphrase
sendIOCtrl_outer(29, b, 72);
```

**SETWIFI_RESP (30)** — ≥4 bytes (result). `GETWIFI_REQ/RESP` (51/52) uses the same 36-byte AP struct.

### 6.5 Event list / event notify / remove

**LISTEVENT_REQ (10)** — 24 bytes:

```java
// Ex_IOCTRLListEventReq.parseConent(channel, startUTCms, endUTCms, eventType, param)
b[0..3]  = channel (LE32)
b[4]     = eventType  (IOCTRL_EVENT_*: 0 ALL, 1 MD, 2 IOALARM, 3 VIDEOLOST, 4 VIDEORESUME, 5 SD_EXCEP)
b[5]     = param
b[6]     = 1          // UTC flag
b[8..15] = Ex_DayTime_t(start)
b[16..23]= Ex_DayTime_t(end)
```

`Ex_DayTime_t` (8 bytes): `year u16 LE, month, day, wday, hour, minute, second` (month as sent is 1-based; app subtracts 1 for `Calendar`).

**LISTEVENT_RESP (11)** — header 12 bytes + N × 12-byte records:

| off | field |
|---:|---|
| 0–3 | channel LE32 |
| 8 | (OV path uses as running counter) |
| 9 | endFlag: `0xFF` = more responses follow, anything else = last |
| 10 | number of event records in this packet |
| 11 | 1 = timestamps are UTC |
| 12+ | records: `[0..7] Ex_DayTime_t`, `[8] eventType`, `[9] status`, `[10..11] reserved` |

Pagination (OV implementation, same layout): while `[9]==1`, app re-queries with a shrunk `end` time; when the accumulated record list exceeds ~1200 bytes it flushes and continues.

**EVENT_NOTIFY (12)** — 24 bytes (device push): `[0..3] channel LE32`, `[4..7] eventType LE32` (e.g. 65 `'A'` = siren start, 66 `'B'` = siren stop per `Ex_IOCTRL_InstantAlarm.setData_BeNotified`), `[8..15] Ex_DayTime_t`, `[16..23]` reserved.

**REMOVE_EVENT_REQ (108)** — 16 bytes: `[0..3] channel LE32`, `[5] utc flag`, `[6..7] count u16 LE`, `[8..15] Ex_DayTime_t`.
**REMOVE_EVENTLIST_REQ (106)** — 24 bytes: channel + 2×DayTime range.

### 6.5b Playback / download

**RECORD_PLAYCONTROL_REQ (7)** — 24 bytes (`Ex_IOCTRLPlayRecord.parseConent(camIndex, camIndex, cmd, utcMs)`):

| off | field |
|---:|---|
| 0–3 | camIndex LE32 |
| 4–7 | playbackCmd LE32: 0 PLAY_START, 1 PAUSE, 2 RESUME, 3 STOP, 4 END; download commands 15 UPDATE_STATE, 16 DL_START, 17 PAUSE, 18 RESUME, 19 CANCEL, 20 DL_END, 21 DL_FAILURE, 22 INTEGRITY_FAILURE |
| 12–19 | `Ex_DayTime_t` of the requested UTC time |
| 20 | 1 (flag) |
| 21 | camIndex again |

Sensor-cam variant `parseSensorConent`: `[9]=1, [10]=1, [11]=0, [12..19]=DayTime, [20]=i3, [21]=0, [22]=i4, [23]=0`, sent as IOCTRL 188 (DOWNLOAD_EVENT_REQ).

**RECORD_PLAYCONTROL_RESP (8)** — 12 bytes `Ex_IOCTRLPlayRecordResp`:
`[0..1] cmd u16 LE`, `[2..3] percentage u16 LE`, `[4] result`, `[6..7] file_packet u16 LE`, `[8..11] file_size / available_size u32 LE`.
Device→client only; `file_size` drives `ThreadDownload` (preallocates file, writes frames from `m_fifoFile` until `videoCacheSize == TOTAL_SIZE`).

### 6.6 Playback AV channel

Playback (AV channel 3) and download (channel 4) deliver the same AVStreamIOHead + AVFrameHead framing (§2.3). For `.mp4` devices the demuxed MP4 comes as SIO_TYPE_FILE (5) frames that `unpackVideoPackageAndNotify()` appends raw to `m_fifoFile` (progress reported as synthetic IOCTRL 8 messages with percentage/byte-count). For `.avi` devices frames come as type 2 (video) and are played/recorded directly.

### 6.6b Firmware upgrade

Three paths:

**(a) Legacy push (GM8126):**
1. `85` SEND_FIRMWARE_IMAGE_STATUS_REQ — 40 bytes: `[0..3]` new fw version u32 LE, `[4..35]` MD5 ASCII (32 chars), `[36]` = 1 (start) / 2 (finish).
2. `87` SEND_FIRMWARE_IMAGE_REQ — 1028 bytes per chunk: `[0..3]` chunk length LE32 (1024 or tail), `[4..1027]` firmware bytes. All chunks sent back-to-back.
3. `85` again with `[36]=2` (finish).
4. `110` UPGRADE_FIRMWARE_REQ — 256 zero bytes; device reboots. Resp 111 (≥8B).

**(b) URL-based (newer):** `38400` FW_CHECK_INFO (req 8B → resp `[0]` result), then `38402` with a 128-byte server URL — device downloads `https://fw.omguard.com/download/<file>` itself.

**(c) OTA file stream (OV / ActivityScAdvancedSetting):** `P2PDev.sendFirmwareFile(offset, chunk, chunkLen, retry)` sends SIO_TYPE_FILE frames on PPPP channel 1:

```java
pkt[0..3] = LE32(chunkLen + 16);  pkt[3] = 5;   // SIO_TYPE_FILE
pkt[8..11] = LE32(chunkLen);                     // AVFrameHead.nDataSize
pkt[12..15] = LE32(fileOffset);                  // AVFrameHead.nTimeStamp slot = offset
pkt[20..]  = chunk;
encryptPacket(pkt, len); PPPP_Write(handle, 1, pkt, len);
```

### 6.7 ONET dev-info (100/101) — 32 bytes

`[0] user_login`, `[1] user_active` (≥3 ⇒ "session full" in app), `[2..7] user_reserve`,
`[8] device_CPU_used`, `[9] device_IO_used`, `[10..11] mem_used u16`, `[12..13] mem_free u16`,
`[14..15] reserve`, `[16..17] SD_file_count u16`, `[18..19] SD_overwrite_count u16`, `[20..23] SD_reserve u32`,
`[24..27] LAN IP`, `[28..31] WAN IP`.

### 6.8 Cloud SN (168) — AES-encrypted SN

```java
in32  = prepareInputPlainText(sn.getBytes());          // zero-padded to 32
key32 = prepareAesKey(dev_id1.getBytes());             // DID repeated/padded to 32
for each 16-byte block: AES_Encrypt(128, in[i..i+15], 16, key[i..i+15], 16, out);
payload = Base64(cipher) inside a 256-byte Ex_IOCTRLSetCloudSnReq
```

(Uses `AESCodec.AES_Encrypt` directly, not the session key.)

### 6.9 Misc fixed-size structs

* **SET/GET_TIMESTAMP (112/115)** — 8 bytes: `[0] enable, [1] position (0..6), [2] boardColor, [3] fontColor, [4] osdFormat (0..3)`.
* **SET/GET_VIDEO_PARAMETER (23/26)** — 8 bytes: `[0] camIndex, [1] bit_field, [2] quality, [3] orientation, [4] environment`.
* **SET/GET_AUDIO_SETTING (198/201)** — 16 bytes: out `[0]CODECID [1]SAMPLERATE [2]DATABITS [3]CHANNEL [4]VOLUME [5]ECC [6]MUTE`, in `[8..15]` same (`Ex_IOCTRLDoorbellSpeakerVolume`).
* **SET/GET_ARM (186/188 resp 187/189)** — 44 bytes (`Ex_IOCTRL_ArmSetting`): arm enable/schedule/siren volume/duration + admin password.
* **SET_EMAIL (43/46)** — 264 bytes: `smtp_svr[64]`, port LE32 @64, encForm @68, user @72[80], pwd @152[32], receiver @184[80].
* **SET_RVDP_GATE_DOOR (142)** — 24 bytes: `[0] lock (1|2)`, `[8..23]` admin password (≤16).
* **SET_CLOUD_SERVICE (164)** — 512 bytes: `[0] service, [1] oAuth, [2..129] key0, [130..257] key1, [258..385] key2`.
* **SIREN / instant alarm (212/213)** — 8 bytes, `[0]` value.
* **GET_ON_OFF (17)** — no payload (sent with `sendIOCtrl(..., null, 0, 4)`).

---

## 7. Video / audio formats

### 7.1 Video

* Codec: `CODECID_V_H264 = 3` (also `CODECID_V_MJPEG = 1`, `CODECID_V_MPEG4 = 2` in the enum; live video is always H264 — `myDoVideoData` returns unless `codecID == 3`).
* Frame head (§2.3): `flag` 0 = I-frame ( IDR ), 1 = P, 2 = B. Decoder requires the first frame to be an I-frame (`bFirstFrame_video && flag != 0 → drop`).
* `nTimeStamp` is a free-running device millisecond counter (u32); used only for pacing (`getDiffTimeStamp`), playback gap of 45 ms is inserted when identical stamps repeat.
* `status` high nibble = remote SD/record status (`SD_CARD_STATUS_*`: 0 available, 1 recording, 2 formatting, 3 no card, 15 fault) → surfaced as `STATUS_INFO_REMOTE_RECORDING`.
* Decoded via `H264Codec` (software) or `HwH264Decoder` (MediaCodec surface); output RGB565.

### 7.2 Audio (device → client)

* `CODECID_A_PCM = 1279` (0x04FF) — raw PCM.
* `CODECID_A_ADPCM = 1280` (0x0500) — IMA-ADPCM.
* Others defined: `CODECID_A_SPEEX = 1281`, `CODECID_A_AMR = 1282`, `CODECID_A_AAC = 1283` (0x0503).
* Playback: `initAudioDev(8000, mono, 16-bit)` for GM8126 family (16 kHz for OV788). ADPCM: 160-byte blocks → 640 bytes PCM, decoder reset with `(preSample = codecPara2, index = codecPara1)`; first frame head is used for `AdpcmCodec.resetDecoder`.
* Audio frames on channel 1 arrive as `[16B AVFrameHead][payload]` after decrypt; `codecPara1/2` only meaningful for ADPCM.

### 7.3 Audio (client → device)

* GM8126 (base): PCM 8 kHz, 16-bit, mono, 640-byte chunks — `sendPCMAudioDataToDevice`:

```java
pkt[0..3] = LE32(len+16); pkt[3] = 3;            // SIO_TYPE_AUDIO
pkt[4..5] = 0xFF, 0x04;                          // codecID = 1279 PCM
pkt[7]    = flag;                                // 2
pkt[9..11]= adpcmIndex/preSample (=0)
pkt[12..15] = LE32(len)
pkt[16..19] = timestamp (0)
pkt[20..] = PCM data
encryptPacket(pkt); PPPP_Write(handle, (byte)2, pkt, len);   // channel 2
```

* OV series: IMA-ADPCM, 16 kHz, 768-byte blocks — `sendAudioDataToDevice` (codec bytes `0x00,0x05` = 1280) written to PPPP channel 1.
* Speaker (one-way talk on doorbells): IOCTRL 19 SPEAKER_START / 20 SPEAKER_STOP with the 8-byte AVStream payload; device answers 196/197, or 205 AUDIO_BUSY.

### 7.4 Channel status byte

`AVFrameHead[2]`: high nibble = recording/SD status, low nibble = `nOnlineNum` (number of connected clients) — used by the app to show "recording" badge and connection count.

---

## 8. LAN discovery (Java side, `LanSearchManager`)

* UDP socket bound to local IP, port **7200**, broadcast to `255.255.255.255:7200`, SO_TIMEOUT default **850 ms**, max response length 124 bytes.
* 32-byte discovery request (exact bytes):

```
57 41 49 30 00 20 00 00 00 00 00 00 00 00 00 00
00 00 00 00 00 00 00 00 A8 9E B6 CF 00 00 00 00
```

= ASCII `"WAI0"`, `0x20` at offset 5, zeros, and the 4-byte trailer `A8 9E B6 CF` at offset 24.
* Responses whose first 4 bytes are `"WAI1"` (57 41 49 31) are accepted; the 17-char DID is read at offset **16** (`bytes 16..32`), sender IP from the datagram. Deduplicated by DID.
* The native lib has an equivalent `PPPP_Proto_Send_LanSerch`.

---

## 9. Connection glue (app → P2PDev)

```java
P2PDev.initAll();                       // PPPP_Initialize(license) + AES_Init + H264Codec.InitCodec
P2PDev.setNetworkAvailable(true);
P2PDev dev = new P2PDev();
dev.setCam_name(name);
dev.setDev_id1(did);                    // "ABCD-123456-EFGHI"
dev.setView_pwd(DatabaseHelper.decodeString(pwd)); // Base64(reverse(stored))
dev.assembleUID();                      // m_devID = dev_id1
dev.startConn(delayMs);                 // ThreadConnect → PPPP_Connect(m_devID, (byte)1, 0)
```

* Wrong DID (-4/-8) → `CONN_INFO_CONNECT_WRONG_DID`; wrong password → device AuthType 4 → `CONN_INFO_CONNECT_WRONG_PWD` (5004); `ER_ANDROID_WRONG_PWD = -5001`.
* DID prefixes decide the family: `CO`/`DO` = OV788 doorbell (`P2PDevOVSeriesOpt`, `.mp4`), `DDV`/`RVDP` = recorder family, everything else = GM8126 family (`P2PDevBaseOpt`).
* RVDP/OV wake-up: `POST https://apigw.omguard.com/cgi-bin/wakeup.cgi` with JSON `{prefix, sn, mac}` (prefix = DID chars 0–3, sn = DID chars 5–10).

### Not encryption-related but useful
* `86710851@#jswpac` / `jswpac@#5250` / `86710851@#alcweb` are the **cloud REST API** AES-128-CBC/PKCS5 key+IV (`JswOmgWebController` + `MagicCrypt`, Base64-encoded) — they are *not* used in the P2P/JSW path.
* The only P2P-relevant magic string is `"rick@jswpac.com"` (admin unlock, §3.2).

---

## 10. Re-implementation checklist

1. PPPP transport: implement or reuse a PPCS-compatible session (DRW `D1 | ch | sessionBE`); `PPPP_Read/Write` per channel with the two-phase length-prefixed reads.
2. After connect: if device family GM — wait for plaintext auth challenge; OV — send SIO_AUTH_REQ first.
3. Derive `sessionKey16 = AES-128-ECB-decrypt(key = pwd ‖ 0x00*16, blob)[0..15]`.
4. All subsequent IOCTRL/AV packets: build `[4B stream head][16B head][payload]`, XOR payload with `XorKey`, AES-encrypt head with session key, write to channel 0/1/2/3/4.
5. Maintain TX XorKey chain for IOCTRL: start `2`, next = `(size & 0xFF) ^ current`.
6. Decode: strip 4B head, AES-decrypt 16B, verify `head.size + 16 == packetLen`, XOR payload.
7. Send IOCTRL 17 → 5 after auth; then IOCTRL 1 (+3) to start live video/audio on channel 1.

### Unresolved / lib-internal
* Exact PPPP cMode semantics inside libPPCS (app always passes `1`; `cMode == '?'` is a special internal value) — only observable results: session `bMode` 0 = P2P, 1 = Relay.
* The scrambled `PPPP_Initialize` license string is decoded by `PPPP_DecodeString` inside the lib; pass it verbatim.
* `sAlt` does not appear in the dex or in libAESCodec.so; it is presumably inside `libPPCS_API.so` (its `_P2P_Proprietary_Encrypt/Decrypt` / `CRCSelect4Key` internals), i.e. transport-layer, not JSW-layer.
* Per-IOCTRL payload structs beyond the ones documented above (hub cameras 40962+, OPTEX RF 260–275, schedule 516–523, WK lighting 536–539) follow the same 8/16/…-byte patterns; classes exist under `com.jsw.sdk.p2p.device.extend` for each.
