# OMGuard HD — Cloud / Internet-side documentation

Static analysis of `com.p2pcamera.app02hd` ("OMGuard HD" / ABUS TVAC/PPIC series), JSW SDK
(`com.jsw.sdk.*`), PPCS P2P stack (`com.p2p.pppp_api` + `libPPCS_API.so`).

Sources: `analysis/jadx_out/sources/`, `analysis/apk/` (resources, native libs).
All paths below are relative to `analysis/jadx_out/` unless prefixed `res/`.
No network traffic was sent; everything is from decompiled code (Java via jadx, native via Ghidra).

---

## 1. Server inventory

| Endpoint | Purpose | Source |
|---|---|---|
| `https://web.omguard.com` | Account/device/cloud-storage web portal + XML/ASHX API (also used by KODAK, INTCOMEX, SMARTWAVES_VIEW brands) | `sources/com/jsw/sdk/cloud/web/JswOmgWebController.java:66` (`OMGUARD_DOMAIN_NAME`) |
| `https://web.alcwireless.com` | Same portal for the "ALC" brand variant (different AES keys/OAuth client) | `JswOmgWebController.java:46` (`ALC_DOMAIN_NAME`) |
| `https://apns01.omguard.com` | Push registration server ("APNS" server), serves `/apns.php` | `sources/com/p2pcamera/main/ActivityMain.java:1860` — `this.E.regGCM("https://apns01.omguard.com")` |
| `https://fw.omguard.com/download/` | Firmware OTA base URL (device firmware for OV788-based cameras) | `sources/com/jsw/sdk/p2p/device/P2PDev.java:142` (`FIRMWARE_DOWNLOAD_URL`) |
| `https://fw.omguard.com/TEST/IPCAM` | Test/dev firmware server handed to the camera itself | `res/values/strings.xml:764` (`test_fw_upgrade_url`), used at `sources/com/p2pcamera/main/ActivitySettingAdvanced.java:2170` |
| `https://apigw.omguard.com/cgi-bin/wakeup.cgi` | Wake-on-LAN style HTTP wake-up for battery cameras (OV series) | `sources/com/jsw/sdk/p2p/device/P2PDev.java:181` (`WAKE_UP_URL`) |
| `23.21.195.143`, `122.248.232.207`, `176.34.104.236` (UDP **25725**) | P2P login/relay servers (PPPS/PPCS "P2PServer"), decoded from the hardcoded PPPP init string | `P2PDev.java:2635` + `libPPCS_API.so` (see §4) |
| Google Firebase (FCM) | Push transport. Project `api-project-707978130871` | `res/values/strings.xml:234,315,321,331` |
| Google Drive / Dropbox OAuth (user-linked, device uploads events) | `https://www.googleapis.com/oauth2/v3/token`, `https://www.googleapis.com/drive/v2/files...`, `https://api.dropboxapi.com/2/...`, `https://content.dropboxapi.com/2/...` | `sources/com/jsw/sdk/cloud/drive/JswGoogleDriveModule.java:61,224,284,323`, `JswDropboxModule.java:142-259` |
| `http://192.168.2.101/setsta` | **Local** SoftAP setup endpoint of the camera during pairing (not cloud) | `sources/com/jsw/sdk/p2p/device/ovseries/HttpCommand.java:26` |
| `http://www.abus.com/...`, `https://www.abus.com/...` | Marketing/product/privacy links only | `sources/com/p2pcamera/main/p5.java:83-95`, `s4.java:50`, `ActivityMain.java:1622` |

Contact strings: feedback e-mail `iris@jswpac.com` (`sources/com/jsw/sdk/activity/helper/MainHelper.java:141-142`), OSS offer contact `service@omguard.com` (`res/assets/Written Offer ... EN.html:510`).

---

## 2. Account / device web API — `web.omguard.com`

### 2.1 Brand/project selection

`JswOmgWebController.getWebController(context, projectString)` → `setProjectPara()`
(`JswOmgWebController.java:405-472`). The app passes `getString(R.string.config_cloud_server_domain)`
which is **`OMGUARD`** (`res/values/strings.xml:228`). Note: `ActivityWizard.java:171,199` passes
`"ABUS"` which matches **no** case → leaves parameters unset (latent bug; those code paths then use
the last-configured values).

| Project | Domain | AES key | AES IV | Google OAuth client id / secret | dpMode |
|---|---|---|---|---|---|
| `OMGUARD` (also KODAK, INTCOMEX) | `https://web.omguard.com` | `86710851@#jswpac` | `jswpac@#5250` | `175603791192-1flh135oa8f2obf69osqs24n9nk5heht.apps.googleusercontent.com` / `REDACTED` | `0` = Google Drive **and** Dropbox |
| `SMARTWAVES_VIEW` | `https://web.omguard.com` | same | same | same | `2` = Google Drive only |
| `ALC` | `https://web.alcwireless.com` | `86710851@#alcweb` | `alc@#web0851` | `175603791192-h64r7oia5e44lkml99te6i6utk73uqdp.apps.googleusercontent.com` / `REDACTED` | `2` = Google Drive only |

> **Note on credentials:** OAuth client *secrets* are redacted in this public
> document. Installed-app client secrets are not treated as confidential by
> Google's own OAuth flow, but this project chooses not to redistribute the
> vendor's third-party service credentials. The protocol's own shared secrets
> (AES MagicCrypt keys/IVs, the admin-unlock backdoor string) **are** documented
> because they are required for interoperability with the devices. Extract the
> redacted values from your own APK copy (`res/values/strings.xml`,
> `JswOmgWebController.java`) if you need them.

### 2.2 Parameter crypto — `com/jsw/sdk/general/MagicCrypt.java`

All sensitive query parameters are AES-CBC encrypted, then URL-safe-base64'd:

- Algorithm: `AES/CBC/PKCS5Padding`, 256-bit when key string is hashed with **SHA-256**,
  else MD5 (128-bit). Key = `SHA-256(keyString)`, IV = `MD5(ivString)` (`MagicCrypt.java:107-118`).
- URL-safe token encoding `urlTokenEncode/Decode` (`MagicCrypt.java:73-101`):
  standard base64url, then **trailing `=` padding chars are stripped and replaced by one ASCII
  digit** at the end = number of stripped `=` (i.e. `48 + padCount`).
- So for OMGUARD: `AES_KEY = SHA-256("86710851@#jswpac")`, `AES_IV = MD5("jswpac@#5250")`.

`encryptUrlString()` = `urlEncrypt` (AES→base64url→pad-digit), `decryptUrlString()` = inverse
(`JswOmgWebController.java:189-205`). The web server must implement the exact same scheme.

### 2.3 Endpoints (all `GET`, responses are small XML documents)

Paths (`JswOmgWebController.java:36-75`):

| Constant | Path | Purpose |
|---|---|---|
| `LOGIN_URL` | `/AppAPI/APImLogin.ashx` | (defined, not called in this build) |
| `REFRESH_OTP_URL` | `/AppAPI/APImRefreshOtp.ashx` | **Login / session token ("OTP") request** |
| `EDIT_DID_URL` | `/AppAPI/APImEditDID.ashx` | Bind / edit / unbind a DID to the account |
| `GET_DID_LIST_URL` | `/AppAPI/APImGetDIDList.ashx` | List DIDs of account (+drive binding flags) |
| `GET_DID_STATUS_URL` | `/AppAPI/APImGetDIDStatus.ashx` | Per-DID cloud-drive authorization state + tokens |
| `GET_GOOGLEDRIVE_TOKEN_URL` | `/AppAPI/APImGetGoogleDriveToken.ashx` | Get stored Google Drive refresh token |
| `GET_DROPBOX_TOKEN_URL` | `/AppAPI/APImGetDropboxToken.ashx` | Get stored Dropbox token |
| `ACCOUNT_URL` | `/Omguard/OmguardUpdateMemberData.aspx` | WebView "my account" page |
| `ADV_SETTING_LOGIN_URL` | `/Omguard/OmguardLogin.aspx` | WebView advanced-setting login page |
| `ADV_SETTING_WAPP_LOGIN_URL` | `/WAPP/WAPPLogin.aspx` | WAPP (web app) variant |
| `CLOUD_SERVICE_LOGIN_URL` | `/omguard/OmguardLoginNew.aspx` | WebView cloud-service setup login |
| `CLOUD_SETUP_DONE_URL` | `/Omguard/OmguardCloudSetUpDone.aspx` | Redirect marker = cloud setup finished |
| `CLOUD_SETUP_LATER_URL` | `/SetUpLater.aspx` | "Set up later" marker |
| `DEVLIST_URL` | `/Omguard/OmguardUserDIDList.aspx` | WebView device list (also passes `did`, `code`, `name`, `dpmode`) |
| `WAPP_DEVLIST_URL` | `/WAPP/WAPPUserDIDList.aspx` | WAPP device list |
| `CLOSE_WEBVIEW_URL` | `/CloseWebView.aspx` | WebView close marker |

#### Login (`loginWeb`, `JswOmgWebController.java:334-375`)

```
GET {domain}/AppAPI/APImRefreshOtp.ashx?uid={urlEncrypt(account)}
```
* the URL builder does `.replace("+", "")` on the encoded query string (`:340`).
* Response XML root element: `<CodeNo>` and `<OTP>`.
  - `CodeNo = 1` → success, `<OTP>` is the session token kept for all later calls.
  - `-1/-2` → wrong id/password, `-3` → `EXPIRED_ACCOUNT`, `-4` → wrong id/password.
* Token is kept in RAM and persisted: SharedPreferences `"Preference"`, keys
  `webaccount` / `webpassword` (the "password" key actually stores the OTP) (`loadAccountOtp/saveAccountOtp`, `:328-331,396-401`).

#### Auth pattern for all other endpoints

`uid` = `urlEncrypt(webAccount)` (already encrypted at login), `otp` = token from login.

```
GET /AppAPI/APImEditDID.ashx?uid=...&otp=...&did=...&pwd={urlEncrypt(securityCode)}&name={urlencoded}
GET /AppAPI/APImGetDIDList.ashx?uid=...&otp=...
GET /AppAPI/APImGetDIDStatus.ashx?uid=...&otp=...&did=...
GET /AppAPI/APImGetGoogleDriveToken.ashx?uid=...&otp=...
GET /AppAPI/APImGetDropboxToken.ashx?uid=...&otp=...&did=...
```

Response tags:
* `APImEditDID`: `<CodeNo>` (`1` = success, else `FAIL`).
* `APImGetDIDList`: root with repeated `<DID>` elements containing `<ID>`, `<IsGoogleAuthorized>`, `<IsDropboxAuthorized>`.
* `APImGetDIDStatus`: `<CodeNo>` (`1`→mapped to 0=ok), `<IsCloudAuthorized>` (`"Google Drive"` / `"Dropbox"` / other), `<AccessToken>`, `<RefreshToken>`, `<ExpireDate>` (AES-encrypted).
* `APImGetGoogleDriveToken`: `<GoogleDriveRefresh>`; `APImGetDropboxToken`: `<DropboxToken>`.

`CodeNo` mapping: `1` = OK (`JswOmgWebFailEnum.SUCCESS=0`); `WRONG_ID_OR_PASSWORD=1`,
`EXPIRED_ACCOUNT=2`, `HTTP_FAIL=3`, `FAIL=10000` (`sources/com/jsw/sdk/cloud/web/JswOmgWebFailEnum.java`).

#### WebView flow (cloud storage setup)

1. App loads `getCloudServiceLoginUrl()` =
   `{domain}/omguard/OmguardLoginNew.aspx?did={did}&code={urlEncrypt(securityCode)}&name={name}&dpmode={dpMode}&lang={locale}`
   (`:522-524`) into a WebView (`sources/com/sensorcam/wizard/CloudSettingWeb.java:243`,
   `GuideStorageActivity.java:43`).
2. When the portal finishes, it redirects to a URL of the shape
   `uid={encrypted}&otp={otp}&did=...` (or `...&otp=...` only). The WebViewClient detects
   `isCloudSetupDoneUrl()` and calls `saveWebInfoAndLogin(url)` →
   `parseAccountOtp()` (`:377-394`) splits on the literal prefixes `"uid="`, `"&otp="`, `"&did="`,
   AES-decrypts the account part, and stores account+OTP. `isCloseWebViewUrl()` closes the page.
3. Account page URLs built by the app:
   `getAccountUrl()` = `/Omguard/OmguardUpdateMemberData.aspx?uid={enc}&otp={otp}&lang={lang}`
   (`:514-516`); `getDevListUrl()` adds `&did=&code=&name=&dpmode=` (`:618-620`).

Language code: `en`/`zh` → `en-US`/`zh-CN` style with country, else ISO language (`getLocaleCode`, `:284-290`).

---

## 3. Push notifications

### 3.1 Transport = Firebase Cloud Messaging (FCM)

Firebase config in the APK (`res/values/strings.xml`):

```xml
<string name="gcm_defaultSenderId">707978130871</string>              (line 321)
<string name="google_app_id">1:707978130871:android:686de9a4de9e0bf8</string>  (line 331)
<string name="firebase_database_url">https://api-project-707978130871.firebaseio.com</string> (315)
<string name="default_web_client_id">707978130871-eehus3ie1osgt9fmku3ans1r36qf58bg.apps.googleusercontent.com</string> (234)
```

Receiver: `sources/com/p2pcamera/app02hd/FcmService.java` (`FirebaseMessagingService.onMessageReceived` → `r(q)`, `:141-157`).

### 3.2 Registration against the vendor push server (`https://apns01.omguard.com`)

Flow (`MainHelper.regGCM` → `PushServerRegistration.registerGCM`, `sources/com/jsw/sdk/push/PushServerRegistration.java:28-90`; HTTP in `sources/com/jsw/sdk/push/ServerUtilities.java`):

1. Get FCM InstanceID token via `FirebaseInstanceId` (`ServerUtilities.getRegID`, `:142-149`).
2. `registClient()` (`:151-181`) — GET:
   ```
   GET https://apns01.omguard.com/apns.php?cmd=reg_client&token={FCMtoken}&appid={package}&alias=0&pst=gcm&cuid={uniqueID}
   ```
   `cuid` = URL-encoded device-unique-id: IMEI (if readable) else WiFi MAC
   (`sources/com/jsw/sdk/push/DeviceUniqueID.java:75-98`, pref file `omg_preference`, keys
   `key_unique_id`/`key_unique_id_type`). Success marker in response text:
   `"Success to register"`.
3. `registerAllDevice(dids, names)` (`:183-235`) — maps every locally stored camera DID to the
   phone token; `dids` = comma-joined DIDs, `alias` = URL-encoded comma-joined camera names
   (names read from local DB via `DatabaseHelper`):
   ```
   GET https://apns01.omguard.com/apns.php?cmd=reg_mapping&token={FCMtoken}&did={did1,did2,...}&appid={package}&alias={name1,name2,...}&pst=gcm&cuid={cuid}
   ```
   Response contains `[service]`-separated lines; lines with `mapping is OK` and `Device(DID)`
   are parsed to rebuild the local "didListOnServer" cache.
4. Both states cached in SharedPreferences `"com.jsw.gcm"` with 24 h expiry (`:237-253`).
   HTTP client: plain `HttpGet` via Apache `DefaultHttpClient` (`RequestTask`, `:43-77`).

So the **only** push-registration endpoint is `apns01.omguard.com/apns.php` with `cmd=reg_client`
and `cmd=reg_mapping` (app is the *client*; the camera side triggers the actual message, see 3.4).

### 3.3 FCM message payload

Parsed in `sources/com/p2pcamera/main/n5.java:39-62`:

| Key | Meaning |
|---|---|
| `msg` | notification text; contains the DID (matched by regex, see §7) |
| `did` | fallback DID if `msg` doesn't match the DID regex |
| `device_type` | e.g. "unknown camera" default |
| `cam_index` | camera index (int, default `0`) |
| `event_type` | string event code; `"94"` = cancel/clear audio notification (`ActivityNotificationDialog.a()`), `"44"` = calling/doorbell (starts ringing dialog) |
| `google.sent_time` | FCM timestamp (message older than 60 s is treated as stale, `FcmService.z()`, `:131-133`) |

### 3.4 Camera-side push switch — `EX_IOCTRL_APNS_SERVER_PUSH`

`sources/com/jsw/sdk/p2p/device/extend/EX_IOCTRL_APNS_SERVER_PUSH.java` (IOCTRL over the P2P
channel, i.e. the camera must be told to push events to the vendor push backend):

- `SET_APNS_SERVER_PUSH_REQ/RESP = 69/70`: 8-byte payload, `[0]` = enable flag,
  `[1]` = notification-language index (`setNotification`, `:41-48`).
- `GET_APNS_SERVER_PUSH_REQ/RESP = 71/72`: same layout on read (`getNotification`, `:22-26`).
- Used from `ActivitySettingAdvanced.java:2842-2844, 3020-3022, 4028`.
- Related IOCTRL: `PUSH_APP_UTC_TIME = 53` (app pushes its UTC clock to the camera so push
  timestamps align; `ControlType.java:108`).

Camera → cloud event flow (reimplementation hint): when a motion/PIR event fires, the camera
sends the event to the JSW push backend, which fans out to FCM with the payload keys above.

---

## 4. P2P (PPCS/PPPP) server configuration — the "server string"

### 4.1 Where it is set

`sources/com/jsw/sdk/p2p/device/P2PDev.java:2634-2640`:

```java
public static int initAll() {
    int iPPPP_Initialize = PPPP_APIs.PPPP_Initialize(
        "ECGBFFBJKAIEGHJAEBHLFGEMHLNBHCNIGEFCBNCIBIJALMLFCFAPCHODHOLCJNKIBIMCLDCNOBMOAKDMJGNMIJBJML".getBytes());
    ppppInitialized = iPPPP_Initialize == 0;
    AESCodec.AES_Init();
    H264Codec.InitCodec((byte) 1);
    return iPPPP_Initialize;
}
```

The native lib `libPPCS_API.so` (JNI `Java_com_p2p_pppp_1api_PPPP_1APIs_*`, loaded via
`System.loadLibrary("PPCS_API")`, `sources/com/p2p/pppp_api/PPPP_APIs.java:27-35`) decodes the
string in `PPPP_Initialize(char*)` (arm64 offset `0x10eb90`):

1. `strncpy(gServerString, param, 0x100)` — keeps raw string.
2. `PPPP_DecodeString(param, buf, 0x400)` → plaintext.
3. Splits plaintext on `','` into `gP2PServerName[i]` (comma-separated server list).
4. Pre-fills `gP2PServerAddr[]` sockaddr entries with **family = AF_INET (2) and port = 0x647D =
   25725** (the SDK's built-in default P2P/relay UDP port) — visible in the decompiled loop:
   `*(undefined2 *)((long)puVar7 + 2) = 0x647d;`
5. If the raw string contains `':'`, the part after the colon becomes `gP2PKeyString` (license
   key). The OMGuard string contains no `':'` → no license section.

### 4.2 Decoder algorithm (`PPPP_DecodeString(char *in, char *out, int max)`, arm64 `0x106f38`)

```
table[54] = {0x49,0x59,0x43,0x3D,0xB5,0xBF,0x6D,0xA3,0x47,0x53,0x4F,0x61,0x65,0xE3,0x71,0xE9,
             0x67,0x7F,0x02,0x03,0x0B,0xAD,0xB3,0x89,0x2B,0x2F,0x35,0xC1,0x6B,0x8B,0x95,0x97,
             0x11,0xE5,0xA7,0x0D,0xEF,0xF1,0x05,0x07,0x83,0xFB,0x9D,0x3B,0xC5,0xC7,0x13,0x17,
             0x1D,0x1F,0x25,0x29,0xD3,0xDF}

1. copy `in` to a local buffer; if it contains ':' truncate there (license split)
2. for i in 0..len/2-1:
     key   = 0x39 XOR (XOR of all previously decoded output bytes out[0..i-1])   // 0x39 when i==0
     c1    = enc[2*i], c2 = enc[2*i+1]                                          // ASCII chars
     X     = (c2 + c1*16 + 0xAF) & 0xFF
     out[i] = key ^ X ^ table[i % 54]
```
Encoder (inverse, verified round-trip in this analysis): pick letters `A..'P'` with
`(c2 + c1*16 + 0xAF) ≡ key ^ out[i] ^ table[i%54] (mod 256)`.

### 4.3 Decoded configuration (round-trip verified)

```
"ECGBFF...IJML"  →  "23.21.195.143,122.248.232.207,176.34.104.236,"
```

* P2P servers (comma list, trailing comma kept by the parser):
  **23.21.195.143** (AWS us-east-1), **122.248.232.207**, **176.34.104.236** (AWS eu-west-1)
* UDP port: **25725** (0x647D, SDK default — the app never overrides it; there is no
  `PPPP_ConnectByServer` usage in Java)
* No license-key section.

### 4.4 Connection usage

- `PPPP_Connect(m_devID, (byte)1, 0)` — DID + mode byte 1 (`P2PDev.java:376,442`); session
  result via `PPPP_Check(handle, st_PPPP_Session)`. `st_PPPP_Session.bMode` reports
  `CONN_MODE_P2P = 0` vs `CONN_MODE_RLY = 1` (relay fallback), `bCorD` = client/device side
  (`sources/com/p2p/pppp_api/st_PPPP_Session.java:17-18`; constants at `P2PDev.java:131-134`).
- `PPPP_NetworkDetect(st_PPPP_NetInfo, timeout)` reports `bFlagInternet / bFlagHostResolved /
  bFlagServerHello / NAT_Type` (`sources/com/p2p/pppp_api/st_PPPP_NetInfo.java`).
- DID validity (native `PPPP__CheckValidDID`, arm64 `0x10d048`): ≤ 64 chars, alphanumeric with
  **exactly two** `-` separators → `<4 letters>-<6 digits>-<5 letters>`.
- DID max length in the app UI: `cfg_device_id_max = 20` (`res/values/integers.xml:11`).

### 4.5 Encoding notes for OMGuard OS

To talk to the same P2P network an implementation can simply use the decoded server list
(`23.21.195.143`, `122.248.232.207`, `176.34.104.236`) + UDP port 25725; the encoded string is
only the SDK's bootstrap format. If a new init string must be generated, use the encode scheme
in §4.2 (alphabet `'A'..'P'`, no `:` → no license).

---

## 5. Firmware OTA

Two independent mechanisms. **Update (2026-12-13):** the `/download/OV788/…` URLs below are
only built for OV-series devices (DID prefix `CO`/`DO`, `P2PDev.OV_PREFIX_LIST:196`); for
GM8126-family cameras (DID prefix `CGSN`, e.g. model `GMAPP4`) the production camera-pull tree is
`https://fw.omguard.com/download/IPCAM/{DID[0:4]}/{deviceType}/…` — full details, server-tree
probe results and the downloaded backup: **`docs/OTA_FIRMWARE.md`**.

### 5.1 App-side download + upload over P2P (OV series: DID prefix `CO`/`DO`, `P2PDev.OV_PREFIX_LIST:196`)

Class `sources/com/jsw/sdk/p2p/device/ovseries/OTAManager.java` (+ `DownloadFileAsyncTask`,
`TrustAllHostSSLSocketFactory` — **TLS cert validation is disabled** for OTA, `:85-86,175`).

1. **Version check** — `checkServer()` (`:493-548`): download `version.xml` from
   `getFirmwareVersionFileUrl()` (`P2PDev.java:3200-3210`):

   ```
   https://fw.omguard.com/download/OV788/{DID[0..4]}/{deviceType}/version.xml
   https://fw.omguard.com/download/OV788/{DID[0..4]}/SAPPES/version.xml              // deviceType == "SAPP-ES"
   https://fw.omguard.com/download/OV788/{DID[0..4]}/{deviceType}/{mcuVersionInt/1000}/version.xml   // RF-supported devices
   ```
   (`TimerRefresh.TIMESPAN1 = 1000`, `sources/com/jsw/sdk/general/TimerRefresh.java:10`.)

   `version.xml` is parsed with `parseXMLTag()` (`P2PDev.java:3831-3842`); used tags:
   `<version>` (int, compared as `version % 10000 > fwVersionInt`, `isFileVersionGreater()`
   `P2PDev.java:3527-3529`), `<image_file>` (binary name), `<image_md5>` (MD5 file name).
   `getVersionCodeFromFile()` returns `version % 10000` (`P2PDev.java:3325-3328`).

2. **Download** — `startDownload()` (`:593-641`):
   ```
   https://fw.omguard.com/download/OV788/{DID[0..4]}/{deviceType}[/{mcuVersionInt/1000}]/{image_file}
   https://fw.omguard.com/download/OV788/{DID[0..4]}/{deviceType}[/{mcuVersionInt/1000}]/{image_md5}
   ```
   Saved to `<external-storage>/record/{DID[0..11]}/firmware/fw.bin` and
   `.../firmware/version.xml` (`getFirmwareFolderPath/FileUrl`, `P2PDev.java:3181-3197`).
   The MD5 file's first 32 chars are compared via `VerifyMD5.checkMD5()`; result codes
   `HAS_NEW_VERSION=1`, `NO_NEW_VERSION=2`, `FAIL_404=-4`, `FAIL_MKDIR=-3`, `FAIL_DOWNLOAD_IMAGE=-4`,
   `FAIL_FIRMWARE_UPDATE=-5`, `RESULT_SUCCESSFUL=0` (`OTAManager.java:40-48`).

3. **Transfer to camera** (`startUpgrade` → `sendFirmwareFileInfo` `:392-413`):
   - IOCTRL `238` UPLOAD_FILE_START_REQ: 36 bytes = `"FW.BIN"` + 26 pad + LE32 file size.
   - IOCTRL `240` UPLOAD_FILE_TRANSFER_REQ in 1004-byte chunks (`COMMAND_RESP_DELETE_OPTEX_DI_DEVICE
     = 1004` is reused as the chunk size, `P2PDev.java:344-349`), via
     `sendFirmwareFile(offset, buf, len, 150)` (`P2PDev.java:3957`).
   - IOCTRL `244` UPLOAD_START_FW_UPGRADE_REQ starts the flash (DDV devices get a 1 s delay first).
   - Progress messages `239/245`; status codes `FIRMWARE_IMAGE_SEND_*` in `AUTH_AV_IO_Proto.java:37-43`.

### 5.2 Camera-side download ("test firmware upgrade", non-OV/GM8126 devices)

- `P2PDev.sendIOCtrl_testFwUpgrade(String url)` (`P2PDev.java:4355-4359`): IOCTRL `38402`
  (`Ex_IOCTRLFwUpgrade.CODE_REQ`), payload = 128-byte server URL. The **camera** fetches the
  firmware itself from that URL. App sends `https://fw.omguard.com/TEST/IPCAM`
  (`ActivitySettingAdvanced.java:2170`, engineering mode). **Production equivalent
  (verified): `https://fw.omguard.com/download/IPCAM/{DID[0:4]}/{deviceType}/version.xml`**
  with `<upgrade_info>` XML, `GM8136-{ver}.zip` images, ASCII `.md5` and a **512-byte binary**
  `.sha256` signature file — see `docs/OTA_FIRMWARE.md` §2.3/§4.
- Check status: `sendIOCtrl_fetchFwCheckInfo()` = IOCTRL `38400` (`P2PDev.java:4177-4181`);
  `Ex_IOCTRLFwCheckInfo.getResult()`: `0 = none`, `1 = downloading`, `2 = ready`, `-1 = network error`.
- Generic IOCTRL 110 `UPGRADE_FIRMWARE_REQ/RESP` is handled in `P2PDevBaseOpt.java:509`.

---

## 6. Camera wake-up (battery cameras)

`P2PDev.c(String)` (`P2PDev.java:2932-2958`, called via `wakeUp()` `:4982-4992` and the retry
wrapper `WakeUpModel` `sources/com/jsw/sdk/p2p/device/ovseries/WakeUpModel.java` — retries up to
3 times on `CONN_INFO_CONNECT_FAIL (5005)`):

```
POST https://apigw.omguard.com/cgi-bin/wakeup.cgi
Content-Type: application/json
{"prefix": "<DID chars 0-3>", "sn": <int(DID chars 5-10)>, "mac": "<lower MAC last 3 octets>"}
```
* `prefix`/`sn` are parsed from `dev_id1.substring(0,4)` / `substring(5,11)` (`:2938-2943`).
* `mac` = camera MAC last three octets `"XX:XX:XX"`, from
  `Ex_IOCTRLSensorCamDeviceInfoResp.getLowerMac()` (`bytes[3..5]` formatted `%02X:%02X:%02X`,
  `sources/com/jsw/sdk/p2p/device/extend/Ex_IOCTRLSensorCamDeviceInfoResp.java:302`), stored in
  the local DB column `wakeup_pattern` (`ActivityMain.java:1551`), read back via
  `queryWakeupPattern()` in `ActivityScLiveView.java:553-563`.
* 5 s connect/read timeouts (`CONN_INFO_UNKNOWN = 5000` used as the ms value).

---

## 7. Device registration / binding, DID & QR formats

### 7.1 DID format

* Regex used to extract the DID from strings (`n5.java:64-72`): `[a-zA-Z]{4}-[0-9]{6}-[a-zA-Z]{5}`
  → 17 chars, e.g. `COFA-012345-ABCDE`. Native check (§4.4): ≤64 alnum chars, exactly 2 dashes.
* Internally: `dev_id1` = full DID string (`P2PDev.dev_id1`, `assembleUID()` simply copies it to
  `m_devID` used for `PPPP_Connect`), sub-strings: `[0..4)` = model/prefix, `[5..11)` = serial
  number, `[0..11)` = folder key (`getRootFolderPath()`, `getCloudFolderPath()` etc.).
* Local DB (`DatabaseHelper.sql_create_tabcamera`, `sources/com/jsw/sdk/database/DatabaseHelper.java:12`):
  `TabCameras(_id, cam_name, dev_id1, dev_id2, dev_id3, view_pwd, dev_id, snapshot, reserv1..4,
  system_type_num, wakeup_pattern, intercom_amp, talking_volume_switch, door_chime_unlock_index,
  four_quad_view_index)`; `view_pwd`/`dev_id1` obfuscated with reversed-base64
  (`encodeString`/`decodeString`, `:79-117`). `TabPara` stores an app PIN code.

### 7.2 QR code

`sources/com/jsw/sdk/p2p/device/data/ScanCode.java` — QR content is:

```
{DID}[,{model}]
```
(comma-separated; scanned in `ActivitySetting.java:980-992` via zxing `IntentIntegrator`,
DID length ≤ 20.)

### 7.3 Binding to the cloud account

1. App logs into the portal (§2.3) — OTP token cached.
2. `webController.setDid(dev_id1)`, `setPassword(securityCode)` (AES-encrypted), `setName(name)`.
3. `editDid()` → `GET /AppAPI/APImEditDID.ashx?uid&otp&did&pwd&name` — this registers/unbinds the
   camera under the web account (used from `ActivityScSettingAdvanced.java:2060`,
   `ActivityScAdvancedSetting.java:144`).
4. The push server gets the DID→phone mapping via `cmd=reg_mapping` (§3.2).
5. Default credentials used during setup: `device_default_security_psw = 123456`,
   `device_default_wifi_direct_ap_psw = 12345678` (`res/values/strings.xml:241-242`).

### 7.4 Cloud storage (Google Drive / Dropbox) binding to a *camera*

- Status query: `GET /AppAPI/APImGetDIDStatus.ashx` → `IsCloudAuthorized` ∈ {"Google Drive",
  "Dropbox"}, plus `AccessToken`, `RefreshToken`, AES-encrypted `ExpireDate`.
- The tokens are pushed to the camera over P2P:
  `sendIOCtrl_setCloudService(driveType, 2, clientId, clientSecret, refreshToken)` →
  IOCTRL `164` `SET_CLOUD_SERVICE_REQ`, 512-byte payload
  (`sources/com/jsw/sdk/p2p/device/extend/Ex_IOCTRLSetCloudServiceReq.java`):
  `[0]=service(1=Google,2=Dropbox), [1]=oAuth, [2..129]=key0, [130..257]=key1, [258..385]=key2`
  (call site `ActivitySettingAdvanced.java:3930`).
- `sendIOCtrl_setCloudSn(expireDate)` → IOCTRL `168` `SET_CLOUD_SN_REQ`, 256-byte payload =
  base64(AES-128-ECB(expireDate)) with key = DID bytes zero-padded to 32, 16-byte blocks
  (`P2PDev.java:4295-4325`).
- Camera-side settings queried with IOCTRL `174/175` (`GET/GET_CLOUD_PARM`):
  `[0]=cloudCategory (0 off, 1 Google, 2 Dropbox, 3 iCloud, 4 OneDrive, 5 Baidu)`,
  `[1]=reserveEvent (30/40/50)`, `[2]=overwrite`, `[3]=enable`;
  set via `172` (`sources/com/jsw/sdk/cloud/Ex_IOCTRL_CloudStorage.java`,
  `CloudStorageHelper.java:94-119`).
- The camera then uploads event clips straight to the bound drive account; the app can fetch
  event files over P2P (`IOCTRL_TYPE_DOWNLOAD_FILE_REQ 246` etc.).

---

## 8. Misc / hardcoded secrets & quirks

* Web-API AES: key string `86710851@#jswpac`, IV string `jswpac@#5250` (OMGuard);
  `86710851@#alcweb` / `alc@#web0851` (ALC). 256-bit AES-CBC, key=SHA-256(str), IV=MD5(str)
  (`MagicCrypt.java:103-118`).
* Google OAuth client secrets embedded in the app (see §2.1) — usable to refresh Drive tokens
  (`com.jsw.sdk.cloud.drive.JswGoogleDriveModule.java:323` posts to
  `https://www.googleapis.com/oauth2/v3/token` with `client_id`/`client_secret`).
* Master admin-password unlock string `"rick@jswpac.com"` sent as IOCTRL `47`
  `AUTH_ADMIN_PASSWORD_REQ` payload (40 bytes, zero-padded) — unlocks admin auth on GM8126-type
  devices and is also sent on leaving advanced settings
  (`ActivitySettingAdvanced.java:3846-3857`, `P2PDev.snedAuthenticateAdminPasswordUnlock()`
  `P2PDev.java:4527-4535`).
* Debug/feedback: `/record/jsw.txt` on external storage (`ActivityMain.java:88`) — local log
  file, mailed via `iris@jswpac.com`.
* Local camera setup over SoftAP: `POST http://192.168.2.101/setsta` with body
  `name="ssid_name"\r\n\r\n{ssid}\r\n name="password"\r\n\r\n{pwd}\r\n`; response must contain
  `SUCCESS` and not `PASSWORD ERROR` (`HttpCommand.java:19-64`).
* Login response codes → `JswOmgWebFailEnum` mapping: `CodeNo -1/-2` and `-4` =
  wrong id/password, `-3` = expired account, `1` = ok (`JswOmgWebController.java:356-366`).
* Preferences files: `"Preference"` (webaccount/webpassword=OTP), `"com.jsw.gcm"` (push
  registration state), `"omg_preference"` (device unique id).
* Push registration uses legacy Apache `DefaultHttpClient` and plain HTTP GET over HTTPS with no
  extra auth — the server trusts the `token` (FCM id) alone.
* `FcmService.t(String)` (`onNewToken`) only logs — re-registration relies on the 24 h expiry
  logic in `ServerUtilities`.
* `ActivityWizard` passes `"ABUS"` (not `"OMGUARD"`) to `getWebController()` → `setProjectPara`
  falls through, leaving the static domain/AES config whatever it was set to previously
  (`ActivityWizard.java:171,199`).

---

## 9. Open questions / unresolved

* Exact semantics of `PPPP_Connect(did, 1, 0)` mode byte and the P2P protocol handshake details
  live in `libPPCS_API.so` (PPCS v3.x, `PPPP_GetAPIVersion()`). Relay fallback (`CONN_MODE_RLY`)
  is negotiated by the SDK against the three servers in §4.3; per-connection relay port was not
  observed (SDK default 0x647D used for server addressing).
* `web.omguard.com` .aspx pages (`OmguardLoginNew.aspx`, `OmguardUserDIDList.aspx`,
  `OmguardCloudSetUpDone.aspx`, WAPP pages) are rendered in a WebView; their server-side behavior
  (what exact redirect URL shape is produced) was not captured — only the client-side parsing
  (`uid=`, `&otp=`, `&did=` prefixes) is known.
* Whether the camera uploads events to Google Drive/Dropbox directly with the pushed tokens
  (strongly implied by §7.4) and which folder naming the camera uses server-side is not visible
  in the app.
* `APImLogin.ashx` is referenced but never invoked in this build (legacy?).
* Exact push payload fan-out on the vendor backend (what `apns01.omguard.com` sends to FCM for
  each `event_type`) is not observable from the client.

---

## 10. Client implementation notes (OMGuard OS cloud client)

Added after re-reading the request-building code line by line and running live probes against
`apigw.omguard.com` (2026-12-13; 3 requests total). Reference implementation:
`omguard_os/omguard/cloud.py` (`MagicCrypt`, `OMGuardCloud`) on top of the AES-256-CBC added to
`omguard_os/omguard/crypto.py`. Self-tests: `python omguard/crypto.py` and
`python -m omguard.cloud` (from `omguard_os/`).

### 10.1 MagicCrypt — byte-exact parameter crypto

Key/IV derivation (`MagicCrypt.java:103-118`), all strings UTF-8:

| bits | AES key | IV |
|---|---|---|
| 256 | `SHA-256(keyString)` (32 B) | `MD5(ivString)` (16 B) |
| else | `MD5(keyString)` (16 B → AES-128) | `MD5(ivString)` (16 B) |

For OMGUARD (`JswOmgWebController.java:62-63`): key string `86710851@#jswpac`,
IV string `jswpac@#5250` → AES-256-CBC/PKCS7. `urlEncrypt(url)` =
`urlTokenEncode(Base64.getUrlEncoder().encode(AES(data)))`
(`MagicCrypt.java:149-156`): base64url, strip trailing `=`, append **one ASCII digit** =
number of stripped `=` (0–2). `urlDecrypt` drops that digit and re-appends `=` × n
(`urlTokenDecode:73-84` — note it rebuilds padding from the *last byte*, so the token
always ends in a digit `0`..`2`).

Worked examples (encrypted with the OMGUARD constants; cross-checked byte-exact against
.NET `AesCryptoServiceProvider` CBC/PKCS7 — identical output):

| plaintext | padded base64url (`url_token_decode(token)`) | `urlEncrypt()` token |
|---|---|---|
| `x` | `mRCFbZtxU4Hi9LYafXWwHQ==` | `mRCFbZtxU4Hi9LYafXWwHQ2` |
| `sp ace` | `shM66MypIL8SDG6vUsaolg==` | `shM66MypIL8SDG6vUsaolg2` |
| `CGSN-test@example.com` | `Vdh5MKCcZfv1XAr89Ixbj0ARMziP4jTPhfnqMR5EFEY=` | `…FEY1` (44 chars) |

Encryption is deterministic (fixed key/IV, no salt), so the `uid` token for an account is a
stable value that can be precomputed.

### 10.2 Portal requests — exact wire formats

All endpoints are **GET** (Apache `DefaultHttpClient`, standard TLS validation, 10 s
connect/read timeouts, gzip handled by `AndroidHttpClient.getUngzippedContent`) and return a
small XML document. `uid` is **always the MagicCrypt-encrypted account name** (same ciphertext
as used at login); `otp` is the plain session token.

| Endpoint | Query parameters (E = MagicCrypt-encrypted, P = plain) | Response tags |
|---|---|---|
| `APImRefreshOtp.ashx` | `uid` (E: account, spaces stripped by `login()` first) | `<CodeNo>`, `<OTP>` |
| `APImEditDID.ashx` | `uid` (E) · `otp` (P) · `did` (P) · `pwd` (E: camera security code) · `name` (P, **double** URL-encoded — `URLEncoder.encode(name)` + `URLEncodedUtils.format`, `editDid():474-503`) | `<CodeNo>` |
| `APImGetDIDList.ashx` | `uid` (E) · `otp` (P) | repeated `<DID>` with `<ID>`, `<IsGoogleAuthorized>`, `<IsDropboxAuthorized>` (`Yes`) |
| `APImGetDIDStatus.ashx` | `uid` (E) · `otp` (P) · `did` (P) | `<CodeNo>`, `<IsCloudAuthorized>` (`Google Drive`/`Dropbox`), `<AccessToken>`, `<RefreshToken>`, `<ExpireDate>` (E: MagicCrypt token) |
| `APImGetGoogleDriveToken.ashx` | `uid` (E) · `otp` (P) | `<GoogleDriveRefresh>` |
| `APImGetDropboxToken.ashx` | `uid` (E) · `otp` (P) · `did` (P) | `<DropboxToken>` |

Query-string details that matter:

* Java `URLEncoder.encode` semantics (space→`+`, keeps `A–Z a–z 0–9 . - _ *`; `~` → `%7E`).
  The base64url token alphabet survives unchanged.
* `loginWeb()` strips every `+` from the formatted query (`.replace("+", "")`, `:340`) — a
  no-op for the token, replicated for safety.
* Quirk: `login()` encrypts the space-stripped account into `encryptedWebAccount` (the `uid`
  reused by all later calls), but the login thread encrypts the **raw** argument for the
  RefreshOtp request (`ThreadLoginWeb(str, str2)` at `:822` vs `:820`). Identical unless the
  account contains spaces.
* XML parsing = first descendant match of the tag (`getElementsByTagName`), missing tag → `""`.

**Login security model (as shipped):** `APImRefreshOtp` receives **only the encrypted account
name** — the password never leaves the WebView flow (`loginWeb` ignores its `pwd` argument,
`:334-344`). The OTP is re-issuable by anyone who can compute the MagicCrypt token for an
account name, because the AES key/IV are public app constants. Error codes: `1` = OK,
`-1/-2/-4` = wrong id/password, `-3` = expired account, anything else = HTTP_FAIL
(`loginWeb():356-366` + `JswOmgWebFailEnum`). `EditDID` returns `CodeNo 1` on success, any
other value = FAIL.

**What a reimplementation needs from the user:**

* the **web account name (e-mail)** — `uid = MagicCrypt.url_encrypt(account)` (no password is
  transmitted by the client for RefreshOtp; whether the server also accepts unknown accounts is
  a server-side question — the client would show whatever `<CodeNo>` comes back);
* an **OTP token** — either from `APImRefreshOtp` (uid-only) or captured from the
  `OmguardLoginNew.aspx` WebView redirect (`uid=…&otp=…&did=…`), which is how a *real* login
  (with password) happens;
* the camera **security code** (default `123456`) for `APImEditDID` (`pwd=` MagicCrypt token of
  the code). No credentials were invented or tested here.

### 10.3 `wakeup.cgi` — exact request + live test results

Canonical request (`P2PDev.c(String)`, `P2PDev.java:2932-2958`):

```
POST https://apigw.omguard.com/cgi-bin/wakeup.cgi
Content-Type: application/json
User-Agent: <Apache DefaultHttpClient default, unset by the app>
{"prefix": "CGSN", "sn": 123456, "mac": "AA:BB:CC"}
```

* `prefix` = `dev_id1.substring(0,4)` (uppercase as in the DID), `sn` = `Integer.parseInt(substring(5,11))`
  → **JSON number, leading zeros dropped**, `mac` = `Ex_IOCTRLSensorCamDeviceInfoResp.getLowerMac()`
  = `String.format("%02X:%02X:%02X", mac[3..5])` → **uppercase hex with colons**
  (`Ex_IOCTRLSensorCamDeviceInfoResp.java:302`); stored in DB column `wakeup_pattern`
  (`ActivityMain.java:1551`). Connection/read timeout 5000 ms; the app never reads the status
  code, it just logs the body. `WakeUpModel` re-sends up to 3 more times while
  `CONN_INFO_CONNECT_FAIL (5005)` fires (`WakeUpModel.java:53-60`).

**Live test, 2026-12-13** (an unregistered CGSN/GMAPP4 camera awake; 3 requests):

| # | body | HTTP | response |
|---|---|---|---|
| 1 | `{"prefix": "CGSN", "sn": 123456, "mac": "AA:BB:CC"}` | 200 | `{"error": 5}` |
| 2 | `{"prefix": "CGSN", "sn": 123456, "mac": "aabbcc"}` | 200 | `{"error": 5}` |
| 3 | `{"prefix": "CGSN", "sn": "123456", "mac": "AA:BB:CC"}` | 200 | `{"error": 3}` |

Response headers: `Content-Type: application/json`, `Server: Apache/2.4.7 (Ubuntu)`,
`transfer-encoding: chunked`, `Connection: Close`.

Reading:

* The gateway is alive and parses the JSON strictly — `sn` as a string gives a *different*
  error (3) than the canonical number form (5), so **error 3 ≈ invalid parameter type/format**.
* The canonical app-format request (row 1) is accepted syntactically but rejected with
  **error 5 — device lookup/registration miss**: the gateway knows no wake record for
  (prefix, sn, mac). It is not a MAC spelling problem (row 2 same result).
  Likely causes: the camera was never cloud-registered/bound (the DB is populated by the app's
  setup flow), the gateway stores a different MAC (upper vs lower octets), or the OV788-era
  wake service was sunset for this model. Needs an account-bound camera (or traffic capture
  from the official app) to disambiguate.
* JSON never failed at the HTTP level, so the form-encoded fallback
  (`application/x-www-form-urlencoded`) was not exercised.

### 10.4 Push registration — corrections to §3.2

Re-checked against `PushServerRegistration.java`: `cuid` = `URLEncoder.encode(uniqueID, "utf-8")`
(`:31`); in `cmd=reg_mapping` the **DID list** is URL-encoded (`:64`) while **alias** (comma-joined
camera names) is passed **raw** (`:71-73`) — §3.2 has these swapped. Everything else in §3.2
stands (`cmd=reg_client` success marker `"Success to register"`; reg_mapping response split on
`[service]`, DIDs parsed from `mapping is OK` + `Device(...)`, 24 h cache in `"com.jsw.gcm"`).

### 10.5 OMGuard OS client API

`omguard_os/omguard/cloud.py`:

* `MagicCrypt(keyString, bits, ivString)` — `encrypt/decrypt` (standard base64) and
  `url_encrypt/url_decrypt` (vendor token codec), pure-Python AES-256-CBC from
  `crypto.py` (`aes_cbc_encrypt/decrypt`, PKCS#7; `_expand_key` now supports 128/192/256-bit keys).
* `OMGuardCloud(portal_url=..., aes_key_string=..., aes_iv_string=..., timeout=10.0,
  wakeup_timeout=5.0, verify_tls=False)` — all endpoints take explicit parameters, no state,
  no embedded credentials. Methods: `encrypt_account`, `refresh_otp`, `get_did_list`,
  `edit_did`, `get_did_status`, `get_google_drive_token`, `get_dropbox_token`,
  `wakeup_camera(prefix, sn, mac, encoding="json"|"form")`, `register_push_client`,
  `register_push_mapping`. Transport errors raise `CloudError` (portal) or return a
  `WakeupResult` (wake-up never raises, mirroring the app's swallow-and-log behaviour).
* TLS: `verify_tls` defaults to False for interop testing. Note the *app itself* validates TLS
  on these endpoints (plain `DefaultHttpClient`); only firmware OTA disables validation
  (`TrustAllHostSSLSocketFactory`).
