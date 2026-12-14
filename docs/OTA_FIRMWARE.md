# OTA / Firmware — OMGuard HD (JSW SDK): exact URL structure, CDN probing, backup

Subagent report, 2026-12-13. Companion to `CLOUD_API.md` §5 (which it corrects/extends).

Reference camera: model `GMAPP4` (devModel 10), vendor `JSW`, DID prefix `CGSN`
(GM8126 family), FW `1.0.8.12` (live-verified via P2P DevInfo).

---

## 0. TL;DR

1. The SDK has **two** OTA mechanisms. The `OTAManager`/`fw.omguard.com/download/OV788/...`
   flow documented in `CLOUD_API.md` §5.1 is **only used for OV-series devices (DID prefix
   `CO`/`DO`, `P2PDev.OV_PREFIX_LIST`)**. CGSN-prefixed cameras (GM8126 family) never build
   those URLs — for it the SDK's `deviceType` stays `null` and `OTAManager` is dead code.
2. GMAPP4-class cameras use the **camera-pull OTA** ("FirmwareAutoUpgrade", devModel 10): the app only
   tells the camera to reboot into upgrade mode (IOCTRL 79) / to fetch from a URL (IOCTRL 38402);
   the **camera itself** downloads from the vendor CDN.
3. The production camera-pull URL layout was **discovered and verified live** (Silvercrest camera
   capture in `ant-thomas/zsgx1hacks#115` + server probing):
   ```
   https://fw.omguard.com/download/IPCAM/{DID[0:4]}/{deviceType}/version.xml
   https://fw.omguard.com/download/IPCAM/{DID[0:4]}/{deviceType}/{image_file}      // e.g. GM8136-1.2.1.14.zip
   https://fw.omguard.com/download/IPCAM/{DID[0:4]}/{deviceType}/{image_md5}       // "<md5hex>  <name>\n"
   https://fw.omguard.com/download/IPCAM/{DID[0:4]}/{deviceType}/{image_sha256}    // 512-byte BINARY signature, not text!
   https://fw.omguard.com/download/IPCAM/{DID[0:4]}/{deviceType}/release-rootfs-cpio.txt
   ```
   `{DID[0:4]}` = camera DID prefix (`CGAG`=Silvercrest, `CGBG`=Blaupunkt, `CGME`=Smartwares,
   **`CGSN`=ABUS/OMGuard**), `{deviceType}` = the camera's model string.
4. **The firmware for our camera is gone from the CDN.** The expected
   `…/download/IPCAM/CGSN/GMAPP4/version.xml` (and every other GMAPP\*/1.0.x variant probed)
   returns **404**. The vendor has been emptying these trees (same happened to
   `OV788/CGBG/WAPP-LSEA` and `IPCAM/CGBG/WAPP-LSEA` — documented by others).
5. What *is* still live under our camera's DID group (`/download/IPCAM/CGSN/`) is WAPP-family
   firmware — **all of it has been downloaded and verified** into `analysis/firmware/vendor/`
   (GM8136-1.2.1.14 and GM8136-2.0.0.28), plus the same-SoC Silvercrest set (GM8136-1.1.1.66,
   GM8136-1.2.2.18) as cross-reference. These are the only remaining vendor-side firmware
   backups for CGSN-prefixed devices.

---

## 1. Mechanism A — app-side download + push over P2P (OV788 devices only)

Class `sources/com/jsw/sdk/p2p/device/ovseries/OTAManager.java`; URL builders in
`sources/com/jsw/sdk/p2p/device/P2PDev.java` (FIRMWARE_DOWNLOAD_URL `:142`,
`getFirmwareVersionFileUrl :3200-3210`, `getFirmwareFileUrl :3170-3179`,
`getFirmwareMD5FileUrl :3185-3194`).

Gating: `P2PDev.isOvSerial()` = `dev_id1.startsWith("CO") || startsWith("DO")`
(`checkSensorCam :2396` / `checkDdv :2344`, `OV_PREFIX_LIST :196`). Only then
`setModelOfDevInfo()` sets `deviceType = <model string>` (`:4459-4470`); otherwise it only runs
`mParam.parseModel(model)` and **`deviceType` stays null** → OTAManager URLs would contain the
literal `null` (→ 404). The app routes live-view/settings to `ActivitySc*` classes only for
`isOvSerial()` cameras (`ActivityMain.java:1658`), so CGSN cameras never use any of this.

### 1.1 Exact URL branches (`getFirmwareVersionFileUrl`, same shape for image/md5)

```
deviceType == "SAPP-ES"  →  https://fw.omguard.com/download/OV788/{DID[0:4]}/SAPPES/version.xml
!isRFSupported()         →  https://fw.omguard.com/download/OV788/{DID[0:4]}/{deviceType}/version.xml
isRFSupported()          →  https://fw.omguard.com/download/OV788/{DID[0:4]}/{deviceType}/{mcuVersionInt/1000}/version.xml
```

* `DID[0:4]` = `getDev_id1().substring(0,4)` — for OV devices the DID prefix (e.g. `COFA`).
* `isRFSupported()` (`P2PDev.java:3620`): `deviceType` ∈ {`SAPP-GSR`, `SAPP-HSR`, `RVDP-OASR`,
  `RVDP-OASPR`, `RVDP-OCSRA`, `RVDP-OCSRO`, `RVDP-OCSR`} — those get the extra
  `{mcuVersionInt/1000}` path segment (`TimerRefresh.TIMESPAN1 = 1000`; `mcuVersionInt` comes
  from the sensor-MCU info IOCTRL 96 resp, set in `P2PDevOVSeriesOpt.java:759`).
* Note the string rewrite: device `SAPP-ES` is served from directory **`SAPPES`**.
* Image/md5 file names are **taken from the downloaded version.xml** (`parseXMLTag(file,"image_file")`,
  `parseXMLTag(file,"image_md5")`, `P2PDev.java:3831-3842`).

### 1.2 version.xml (app-side) semantics

Parsed with `parseXMLTag()`; used tags: `<version>` (integer), `<image_file>`, `<image_md5>`.

* New-version test: `Integer.parseInt(<version>) % 10000 > fwVersionInt`
  (`isFileVersionGreater :3527-3529`) — i.e. `<version>` is an **integer** like `10812` =
  FW "1.0.8.12" (`getVersionCodeFromFile :3325-3328` formats `version % 10000` as `d.d.d.d`
  via `/1000 %10`, `/100 %10`, `/10 %10`, `%10`).
* Download results → `HAS_NEW_VERSION=1`, `NO_NEW_VERSION=2`, `FAIL_404=FAIL_DOWNLOAD_IMAGE=-4`,
  `FAIL_MKDIR=-3`, `FAIL_FIRMWARE_UPDATE=-5`, `RESULT_SUCCESSFUL=0` (`OTAManager.java:40-48`).
* Files saved to `getFirmwareFolderPath()` = `<external-storage>/record/{DID[0:11]}/firmware/`
  → `fw.bin` + `version.xml` (`:3166-3198`).
* MD5 check: the `.md5` file's **first 32 chars** are compared via `VerifyMD5.checkMD5()`
  (`OTAManager.java:105-144`).
* TLS certificate validation is **disabled** for OTA (`TrustAllHostSSLSocketFactory`,
  `setTrustAllHosts(true)` at `OTAManager.java:85-86,175`).

### 1.3 Transfer of `fw.bin` into the camera (startUpgrade)

`OTAManager.startUpgrade()` → `sendFirmwareFileInfo()` (`:392-413`):

* **IOCTRL 238** `UPLOAD_FILE_START_REQ`, 36 bytes: `"FW.BIN"` @0..5, zeros, **LE32 file size** @32.
* **IOCTRL 240** `UPLOAD_FILE_TRANSFER_REQ`: `fw.bin` in **1004-byte chunks** (constant
  `COMMAND_RESP_DELETE_OPTEX_DI_DEVICE = 1004` reused as chunk size), sent by
  `P2PDev.sendFirmwareFile(offset, buf, len, …)` (`P2PDev.java:3957-4008`) on PPPP channel 1 with a
  20-byte AV-style header: `[0..3] = chunkLen+16` (LE, byte[3]=5), `[12..15] = chunkLen` LE,
  `[16..19] = chunkOffset` LE, then data.
* **IOCTRL 244** `UPLOAD_START_FW_UPGRADE_REQ` (empty) starts flashing (DDV devices: 1 s delay
  first, `OTAManager.java:372-384`).
* Progress/status arrive as IOCTRL **239** (`UPLOAD_FILE_START_RESP`) and **245**
  (`UPLOAD_START_FW_UPGRADE_RESP` = success).
* Flow is triggered from `ActivityScLiveView` (checkServer → startDownload → startUpgrade,
  `ActivityScLiveView.java:1306-1314, 2233, 2269`) — again, OV-series cameras only.

---

## 2. Mechanism B — camera-pull OTA (GM8126/"IPCAM" family — **GMAPP4**)

The camera downloads the firmware itself. The app only triggers/polls:

### 2.1 App-side triggers (GM8126 family, incl. devModel 10 = GMAPP4)

Firmware-update button (`ActivitySettingAdvanced.j3() :3880-3887`):

* If `isSupportFirmwareUpgradeAutomatically()` (`P2PDev.java:3682-3695`) — true for GMAPP4
  (`ModelHelperSDK` case 10 sets `bSupportFirmwareAutoUpgraid`, `:413`) **and** the camera's
  DevInfo `need_upgrade == 1` (`Ex_IOCTRLDeviceInfoResp.firmwareNeedUpgrade :66-67`) →
  `D3()` dialog ("NewVersion {remote_version}") → OK → `p3()` →
  **`rebootSystemFwUpgrade()` = IOCTRL 79**, 8-byte payload `[0]=0, [1]=1`
  (sub-camera of a hub: `[1]=2, [2]=camIndex`; plain reboot = `[0]=1,[1]=0`;
  `SettingAdvancedHelper.java:301-324`). The camera reboots into upgrade mode and
  **pulls the firmware from the vendor server by itself**.
* Else (no auto-upgrade): **IOCTRL 38400** `sendIOCtrl_fetchFwCheckInfo()` — 8 zero bytes
  (`P2PDev.java:4177-4181`); camera answers with `Ex_IOCTRLFwCheckInfo`, 4-byte payload:
  `0 = none`, `1 = downloading`, `2 = ready`, `-1 = network error`
  (`Ex_IOCTRLFwCheckInfo.java:9-12`). UI mapping in `ActivitySettingAdvanced:1112-1128`.

The "server firmware version" the dialog shows is `Ex_IOCTRLDeviceInfoResp.getServerFwVersion()`
= `remote_version` from the **IOCTRL 5 (DevInfo) response** — i.e. the camera learns the
available version from its own cloud connection, not from the app:

`Ex_IOCTRLDeviceInfoResp` layout (56-byte payload; 88-byte variant adds MCU fields):

| offset | size | field |
|---|---|---|
| 0..15 | 16 | model string (e.g. `GMAPP4`) |
| 16..31 | 16 | vendor string (`JSW`) |
| 32..35 | 4 | fw_version — printed **reversed, dot-separated**: `b[3].b[2].b[1].b[0]` (`P2PDataHelper.getFirmwareVersion`) → raw `[12,8,0,1]` = "1.0.8.12" |
| 36..39 | 4 | api_version LE32 |
| 40..43 | 4 | sd total |
| 44..47 | 4 | sd free |
| 48 | 1 | sd_card_status |
| 49 | 1 | **need_upgrade** (1 = firmware update available) |
| 50..53 (len 56) / 52..55 (len 88) | 4 | **remote_version** (same reversed-digit format) |
| 56..71 (len 88 only) | 16 | MCU_version string |

Version gating in the app (`isSupportFirmwareUpgradeByApp :3697-3726`): GMAPP-family
(devModels 4..11) require FW `> 1.0.6.2`; the upgrade dialog hardcodes the advertised new
version **"1.0.9.6"** for GMAPP4 (`ActivitySettingAdvanced.C3() :2589`).

### 2.2 Engineering/test OTA — IOCTRL 38402 / 38400

* **IOCTRL 38402** `Ex_IOCTRLFwUpgrade` (`extend/Ex_IOCTRLFwUpgrade.java`): request payload =
  **128-byte NUL-padded server URL** (`setStringToBytes(bArr, url, 128, 0)`), sent by
  `P2PDev.sendIOCtrl_testFwUpgrade()` (`P2PDev.java:4355-4359`). The camera fetches the
  firmware from that URL **itself**. The app sends `https://fw.omguard.com/TEST/IPCAM`
  (`res/values/strings.xml:764`, triggered from the hidden engineering mode:
  9 fast clicks on the FW-update button, `ActivitySettingAdvanced.t :2158-2174`, toast
  `tip_engineering_ota_mode`).
* **IOCTRL 38400** = the camera's own OTA status poll (see 2.1).
* Probe results: `https://fw.omguard.com/TEST/IPCAM` → 301 → `/TEST/IPCAM/` → **403** (directory
  exists, listing disabled), but **no `version.xml`** (or any other guessed file) is present —
  the engineering directory is empty; engineers apparently drop `version.xml`+image there ad hoc.
  The camera evidently appends `version.xml`/`<image_file>` to whatever base URL it is given
  (38402 or its burned-in production base).

### 2.3 Production camera-pull URL layout (VERIFIED)

Public capture of a real camera OTA request (Silvercrest S-K 1920, DID prefix `CGAG`,
model `WAPP-CS` — `github.com/ant-thomas/zsgx1hacks` issue #115, comment 2020-04-26) plus
live probing of `fw.omguard.com` confirm the layout:

```
https://fw.omguard.com/download/IPCAM/{DID[0:4]}/{deviceType}/version.xml
```

* `{DID[0:4]}` = the **camera's own DID prefix** (product code): `CGAG` (Silvercrest),
  `CGBG` (Blaupunkt), `CGME` (Smartwares), **`CGSN` (ABUS OMGuard HD)**.
* `{deviceType}` = the camera's model string (the same string reported in DevInfo; for the
  Silvercrest/Smartwares models these are the `ModelHelperSDK` devNames `WAPP-*`).
* The **`.md5` file format**: ASCII `<32 hex md5>␠␠<filename>\n` (BSD `md5` style), e.g.
  `65ac6efb83ef00eb6626682b3713ef27  GM8136-1.2.1.14.zip`.
* The **`.sha256` file is NOT text**: it is a **512-byte binary blob** (no ASCII hex found —
  looks like a 4096-bit signature / two 256-byte blocks). Treat it as opaque and back it up.
* `version.xml` format (camera-pull, root tag `<upgrade_info>` — note the app-side parser only
  matches tag *names*, so the same tags work there):

```xml
<?xml version="1.0"?>
<upgrade_info>
<version>1.2.1.14</version>
<release_date>Mon Dec 2 08:01:14 UTC 2019</release_date>
<image_file>GM8136-1.2.1.14.zip</image_file>
<image_md5>GM8136-1.2.1.14.zip.md5</image_md5>
<image_sha256>GM8136-1.2.1.14.zip.sha256</image_sha256>
<release_note>release-rootfs-cpio.txt</release_note>
</upgrade_info>
```

* The image is a **ZIP** named `GM8136-{version}.zip` (SoC name) containing
  `rootfs-cpio_master.squashfs.img` + `rootfs-cpio_master.squashfs.md5` (inner ASCII md5).

### 2.4 Manual/SD-card push path (GM8126, non-model-3) — IOCTRL 85/86

`ActivitySettingAdvanced`: reads `/mnt/sdcard/DCIM/mbootpImage` from the **phone** SD card
(`r2() :3213-3230`, `o3() :3937-3947`), then `e() :3120-3135` sends:

* **IOCTRL 85** `SEND_FIRMWARE_IMAGE_STATUS_REQ`, 40 bytes: `[0..3]` = LE32 file size,
  `[4..35]` = file name ("mbootpImage"), `[36] = 1`.
* Camera answers **IOCTRL 86** (40 bytes), status byte at `[36]`:
  `1` = ready → progress dialog + wait-for-reboot; `3` = IO/file error or no SD card;
  `4` = timeout; `5` = **MD5 mismatch**; `2` = (failed, generic) (`:867-938`).
* **IOCTRL 87** `SEND_FIRMWARE_IMAGE_REQ` exists as a constant but is **never sent** by this
  app build (no `case 87` receiver either).

### 2.5 "Upgrade now" for model 3 (WAPP) — IOCTRL 110/111

`ActivitySettingAdvanced.d() :3087-3104`: **IOCTRL 110** `UPGRADE_FIRMWARE_REQ` with a
**256-byte all-zero payload** → camera fetches + flashes itself; response **IOCTRL 111**,
`[0]` = result (`P2PDevBaseOpt.java:508-516`). Only used when `mParam.getModel() == 3` (WAPP);
all other GM-family cameras take the 79-reboot path or the 85-push path.

---

## 3. Server tree of `fw.omguard.com` (probe results, 2026-12-13)

Host: `fw.omguard.com` = 174.138.102.232 (nginx). `fw2.omguard.com` resolves (54.88.3.221) but
does not answer on 80/443 (timeouts). Wayback Machine holds no archived OTA paths (only the
root). `403` = directory exists (autoindex off), `404` = missing.

| path | status | meaning |
|---|---|---|
| `/`, `/download/` | 200 (empty body) | empty index page |
| `/download/OV788/` | 403 | exists — app-side OV788 OTA tree |
| `/download/OV788/CGSN/`, `/OV788/CGAG/`, `/OV788/CGBG/` | 404 | OV788 tree empty for these prefixes |
| `/download/IPCAM/` | 403 | exists — **production camera-pull tree** |
| `/download/IPCAM/CGAG/`, `/CGME/`, `/CGBG/`, `/CGSN/` | 403 | DID4 groups (Silvercrest/Smartwares/Blaupunkt/ABUS); `COPG` and all `DG*`/`CO*` prefixes probed → 404 |
| `/download/IPCAM/CGSN/` | 403 | **the CGSN group** |
| `/download/IPCAM/CGSN/{WAPP-CS,ES,ESR,EI2,EI2R,EHS,JS,JSR,LS,LSEA}/` | 403 | deviceType dirs; **no `GMAPP*` dir exists** |
| `/download/IPCAM/CGSN/{WAPP-CS,ES,ESR,JS,JSR}/version.xml` | 200 | **v1.2.1.14** → `GM8136-1.2.1.14.zip` (identical md5 in all five) |
| `/download/IPCAM/CGSN/WAPP-LSEA/version.xml` | 200 | **v2.0.0.28** → `GM8136-2.0.0.28.zip` |
| `/download/IPCAM/CGSN/{WAPP-EHS,EI2,EI2R,LS}/version.xml` | 404 | dirs exist but emptied |
| `/download/IPCAM/CGSN/GMAPP4/…`, `/CGSN/GMAPP…`, `/CGSN/{ABUS,OMGUARD,TVAC*}/…` | 404 | **our camera's expected path is gone** (as is any 1.0.x image name under CGSN) |
| `/download/IPCAM/CGAG/WAPP-CS/`, `/CGAG/WAPP-ES/`, `/CGAG/WAPP-JS/` | 200 | Silvercrest firmware still live (1.1.1.66 / 1.2.2.18 / 1.1.1.66) |
| `/download/IPCAM/CGBG/WAPP-LSEA/version.xml`, `/download/OV788/CGBG/WAPP-LSEA/version.xml` | 404 | Blaupunkt tree emptied (matches public report) |
| `/TEST/`, `/TEST/IPCAM/` | 403 | engineering dirs exist, empty (`/TEST/IPCAM` → 301 → `/TEST/IPCAM/` → 403) |

DeviceTypes seen **live** on the server under `/download/IPCAM/{DID4}/`: `WAPP-CS`, `WAPP-ES`,
`WAPP-ESR`, `WAPP-JS`, `WAPP-JSR`, `WAPP-LSEA` (+ emptied `WAPP-EHS`, `WAPP-EI2`, `WAPP-EI2R`,
`WAPP-LS`). `GMAPP4` is absent everywhere (all 13 sibling DID4 groups probed).

**Conclusion for CGSN/GMAPP4-class cameras:** the GMAPP4/1.0.x firmware series has been **removed** from
`fw.omguard.com` — the camera's OTA for `CGSN/GMAPP4` is dead on the vendor side (404), and the
still-present `WAPP-*` sets belong to other models in the same DID group (FW series 1.2.x/2.0.x,
not our 1.0.8.12).

---

## 4. Downloaded backup — `analysis/firmware/vendor/`

All files fetched over HTTPS from `fw.omguard.com` (TLS cert validation disabled for the probe
only; downloads are byte-stable — the 2.0.0.28 image was downloaded twice and is identical).

### 4.1 CGSN group (the CGSN DID group — primary vendor backup)

| file | size | md5 (verified) | source URL |
|---|---|---|---|
| `CGSN_WAPP-CS/version.xml` | 339 | 2a91fc0614dcdcaf2f607276566f29d8 | `/download/IPCAM/CGSN/WAPP-CS/version.xml` (v1.2.1.14) |
| `CGSN_WAPP-CS/GM8136-1.2.1.14.zip` | 6,895,269 | **65ac6efb83ef00eb6626682b3713ef27** ✅ = server `.md5` | `/download/IPCAM/CGSN/WAPP-CS/GM8136-1.2.1.14.zip` |
| `CGSN_WAPP-CS/GM8136-1.2.1.14.zip.md5` | 54 | — | same dir |
| `CGSN_WAPP-{ES,ESR,JS,JSR}/GM8136-1.2.1.14.zip.md5` | 54 each | identical content → same image served under all five deviceTypes | |
| `CGSN_WAPP-LSEA/version.xml` | 340 | a819968dd13b7aa1264a257ef9df35a3 | `/download/IPCAM/CGSN/WAPP-LSEA/version.xml` (v2.0.0.28) |
| `CGSN_WAPP-LSEA/GM8136-2.0.0.28.zip` | 6,799,796 | **f32a436482c6baec4f262fc52485b18d** ⚠️ ≠ server `.md5` (says `adbacc40885b393ff0dc9ea35f73e91e`) | `/download/IPCAM/CGSN/WAPP-LSEA/GM8136-2.0.0.28.zip` |

* `GM8136-1.2.1.14.zip` (LM 2019-12-03) → inner `rootfs-cpio_master.squashfs.img`
  (6,897,664 B) md5 `de6c64f4fb66f5671c82826cedb626fd` = inner `.md5` ✅
* `GM8136-2.0.0.28.zip` (LM 2022-05-17) → inner `rootfs-cpio_master.squashfs.img`
  (6,799,360 B) md5 `f0f16fe37ab0a1a42e2200d24dc863a7` = inner `.md5` ✅. The outer
  `.md5` mismatch is a **vendor-side inconsistency** (zip evidently rebuilt without updating
  the checksum; two independent downloads are byte-identical, so our copy is intact). A camera
  checking that `.md5` would reject this image — another sign the vendor let this tree rot.
* No `.sha256` files exist under CGSN (404).

### 4.2 CGAG cross-reference (Silvercrest, same GM8136 platform, still fully live)

| file | size | md5 | verified |
|---|---|---|---|
| `CGAG_WAPP-CS/GM8136-1.1.1.66.zip` | 6,567,061 | bfe415897edda02f016714b547449a1e | ✅ + 512-byte binary `.sha256` saved |
| `CGAG_WAPP-ES/GM8136-1.2.2.18.zip` | 6,964,035 | 825be0ff07a68e52057c8d5da8a53a46 | ✅ + 512-byte binary `.sha256` saved |
| `CGAG_WAPP-{CS,ES}/version.xml`, `.zip.md5`, `.zip.sha256` | — | — | saved alongside |

Inner rootfs images (all verified against their inner `.md5`):
`GM8136-1.1.1.66` → `a2e9ed0e8fce4f083f4b2694802d8e7d`; `GM8136-1.2.2.18` →
`4742837b62a73c466f012b3b7cba15a0`; `GM8136-1.2.1.14` → `de6c64f4fb66f5671c82826cedb626fd`;
`GM8136-2.0.0.28` → `f0f16fe37ab0a1a42e2200d24dc863a7`.

`manifest.json` in `vendor/` lists every saved file with URL, size and local md5.
Probe scripts: `analysis/firmware/{probe,map…,enum_cgsn,fetch_*,download_firmware,reverify}.py`.

---

## 5. What is still missing and how to get it

* The **exact FW 1.0.8.12 image for GMAPP4** (`…/download/IPCAM/CGSN/GMAPP4/*`) is not on the
  CDN anymore, and no public mirror was found (Wayback has no captures of
  `fw.omguard.com/download/*`).
* Options to recover it:
  1. **Ask the camera itself**: the parent session has a live PPPP connection. Send
     **IOCTRL 38402** with a URL on a *controlled* HTTP server (e.g. LAN host running a small
     HTTP daemon with logging) — the camera will fetch `{url}/…` and the access log reveals the
     exact path convention it uses (confirms whether it requests `{DID4}/{model}/version.xml`
     or something else). Same trick documents the response/flash behavior.
     (Requires user consent — it reboots/updates the camera; do NOT point 38402 at the vendor
     URL unless you intend an actual upgrade.)
  2. **ABUS support pages** for the corresponding product (PPIC32xxx/TVAC19xxx line) — abus.com
     is bot-protected (403); try a real browser or the support downloads of sibling brands
     (Smartwares C731IP etc. — the same GM8136 platform).
  3. Check vendor mirrors of sibling brands (`fw.alcwireless.com`, `fw.smartwares…`) — not
     probed here.
* The four **emptied** CGSN dirs (`WAPP-EHS`, `WAPP-EI2`, `WAPP-EI2R`, `WAPP-LS`) and the
  engineering `/TEST/IPCAM/` dir show the server once hosted more content — nothing recoverable
  from the CDN today.

---

## 6. Code reference index (jadx_out/sources)

| what | where |
|---|---|
| OTA URL builders (OV788, all 3 branches) | `com/jsw/sdk/p2p/device/P2PDev.java:3170-3210` |
| `FIRMWARE_DOWNLOAD_URL` ("https://fw.omguard.com/download/") | `P2PDev.java:142` (unused otherwise) |
| OV-series detection (`CO`/`DO`) | `P2PDev.java:196, 2344-2363, 3594-3596`; `setModelOfDevInfo :4459-4470` |
| `isRFSupported()` deviceType list | `P2PDev.java:3620-3623` |
| `parseXMLTag` (version.xml parsing) | `P2PDev.java:3831-3842` |
| version compare / format | `P2PDev.java:3325-3333` (`getVersionCodeFromFile`), `:3527-3529` (`isFileVersionGreater`) |
| OTAManager flows + result codes | `com/jsw/sdk/p2p/device/ovseries/OTAManager.java` (checkServer :493, startDownload :593, startUpgrade :643, codes :40-48) |
| fw.bin transfer header/chunking | `P2PDev.sendFirmwareFile :3957-4008` (20-byte header, PPPP ch1), OTAManager `sendFirmwareFileInfo :392-413` (IOCTRL 238), `sendFirmwareFile :341-390` (IOCTRL 240, 1004-byte chunks) |
| camera-pull FW check (38400) | `P2PDev.java:4177-4181`; `com/jsw/sdk/p2p/device/extend/Ex_IOCTRLFwCheckInfo.java` |
| camera-pull URL push (38402, 128-byte URL) | `P2PDev.java:4355-4359`; `extend/Ex_IOCTRLFwUpgrade.java`; app call `ActivitySettingAdvanced.java:2170` with `res/values/strings.xml:764` |
| reboot-into-upgrade (79) / upgrade-now (110, model 3) | `com/jsw/sdk/activity/helper/SettingAdvancedHelper.java:309-324`; `ActivitySettingAdvanced.java:3087-3104, 4091-4103` |
| SD-image push (85) + status (86) | `ActivitySettingAdvanced.java:3119-3135` (85), `:867-938` (86), `:3212-3230, 3937-3947` (mbootpImage) |
| DevInfo layout incl. `remote_version`/`need_upgrade` | `com/jsw/sdk/p2p/device/extend/Ex_IOCTRLDeviceInfoResp.java:127-162`; version digit order `com/jsw/sdk/utils/P2PDataHelper.java:8-20` |
| GMAPP4 capabilities / FW gates | `com/jsw/sdk/p2p/device/model/ModelHelperSDK.java:410-432` (case 10), `:1369-1370`; `P2PDev.isSupportFirmwareUpgradeByApp :3697-3726`; dialog "1.0.9.6" `ActivitySettingAdvanced.java:2589` |
| MCU version branch source | `com/jsw/sdk/p2p/device/P2PDevOVSeriesOpt.java:759` (IOCTRL 96 resp) |
