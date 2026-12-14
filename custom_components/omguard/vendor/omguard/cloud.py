"""
OMGuard OS — cloud-side client
Implements the vendor cloud APIs used by the OMGuard HD app (JSW SDK):

  * MagicCrypt parameter crypto   (com.jsw.sdk.general.MagicCrypt)
  * Portal XML API                (https://web.omguard.com/AppAPI/APIm*.ashx)
  * Battery-camera wake-up        (https://apigw.omguard.com/cgi-bin/wakeup.cgi)
  * Push registration             (https://apns01.omguard.com/apns.php)

Spec: docs/CLOUD_API.md (§2, §3, §6 + "Client implementation notes").
Only the vendor's public app constants (URLs, AES key/IV strings) are baked in;
accounts, OTPs and device security codes must be supplied by the caller.

TLS verification is OFF by default for interop testing — the vendor endpoints
sit behind changing certificates and the app itself bypasses validation for
OTA (TrustAllHostSSLSocketFactory). Pass verify_tls=True to enforce checks.
"""
from __future__ import annotations

import base64
import hashlib
import json
import ssl
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from dataclasses import dataclass

from .crypto import aes_cbc_decrypt, aes_cbc_encrypt

# --- public app constants (JswOmgWebController.java:62-66, P2PDev.java:181) ---
OMGUARD_AES_KEY_STRING = "86710851@#jswpac"       # AES key = SHA-256 of this
OMGUARD_AES_IV_STRING = "jswpac@#5250"            # AES IV  = MD5 of this
PORTAL_URL = "https://web.omguard.com"            # OMGUARD_DOMAIN_NAME
WAKEUP_URL = "https://apigw.omguard.com/cgi-bin/wakeup.cgi"  # WAKE_UP_URL
APNS_URL = "https://apns01.omguard.com/apns.php"  # push registration server
APP_ID = "com.p2pcamera.app02hd"                  # package name sent to apns.php

# portal paths (JswOmgWebController.java:55-72)
REFRESH_OTP_PATH = "/AppAPI/APImRefreshOtp.ashx"
EDIT_DID_PATH = "/AppAPI/APImEditDID.ashx"
GET_DID_LIST_PATH = "/AppAPI/APImGetDIDList.ashx"
GET_DID_STATUS_PATH = "/AppAPI/APImGetDIDStatus.ashx"
GET_GOOGLEDRIVE_TOKEN_PATH = "/AppAPI/APImGetGoogleDriveToken.ashx"
GET_DROPBOX_TOKEN_PATH = "/AppAPI/APImGetDropboxToken.ashx"

# portal response <CodeNo> values as interpreted by the app (loginWeb:356-366)
CODE_OK = 1
CODE_MEANING = {
    1: "ok",
    -1: "wrong id or password",
    -2: "wrong id or password",
    -3: "expired account",
    -4: "wrong id or password",
}

USER_AGENT = "OMGuardOS/0.1 (+https://github.com/omguard-os)"


class CloudError(RuntimeError):
    """Transport or XML failure of a portal request (app-side HTTP_FAIL)."""


class MagicCrypt:
    """Port of com.jsw.sdk.general.MagicCrypt (AES/CBC/PKCS5Padding).

    bits=256 derives the AES key as SHA-256(keyString), otherwise MD5(keyString)
    (AES-128). ivString is hashed with MD5 to a 16-byte IV (zeros when None).

    url_encrypt/url_decrypt additionally apply the vendor's URL-safe token
    codec (urlTokenEncode/Decode, MagicCrypt.java:73-101): base64url with all
    trailing '=' stripped, one ASCII digit appended = number of stripped '='.
    """

    def __init__(self, key_string: str, bits: int = 256, iv_string: str | None = None):
        digest = hashlib.sha256 if bits == 256 else hashlib.md5
        self.key = digest(key_string.encode("utf-8")).digest()
        self.iv = (hashlib.md5(iv_string.encode("utf-8")).digest()
                   if iv_string else b"\x00" * 16)

    # -- standard base64 ---------------------------------------------------
    def encrypt(self, plaintext: str) -> str:
        """AES-CBC encrypt, standard base64 with '=' padding."""
        data = aes_cbc_encrypt(plaintext.encode("utf-8"), self.key, self.iv)
        return base64.b64encode(data).decode("ascii")

    def decrypt(self, token: str) -> str:
        raw = base64.b64decode(token)
        return aes_cbc_decrypt(raw, self.key, self.iv).decode("utf-8")

    # -- vendor URL-safe token codec ---------------------------------------
    @staticmethod
    def url_token_encode(b64: str) -> str:
        """Strip trailing '=' and append their count as one ASCII digit."""
        stripped = b64.rstrip("=")
        return stripped + str(len(b64) - len(stripped))

    @staticmethod
    def url_token_decode(token: str) -> str:
        """Drop the trailing pad-count digit and re-append '=' * count."""
        if not token:
            return token
        pad = ord(token[-1]) - ord("0")
        return token[:-1] + "=" * pad

    def url_encrypt(self, plaintext: str) -> str:
        """encryptUrlString(): AES -> base64url -> pad-digit token."""
        data = aes_cbc_encrypt(plaintext.encode("utf-8"), self.key, self.iv)
        return self.url_token_encode(base64.urlsafe_b64encode(data).decode("ascii"))

    def url_decrypt(self, token: str) -> str:
        """decryptUrlString(): inverse of url_encrypt."""
        raw = base64.urlsafe_b64decode(self.url_token_decode(token))
        return aes_cbc_decrypt(raw, self.key, self.iv).decode("utf-8")


@dataclass
class DIDEntry:
    """One <DID> element of APImGetDIDList."""
    did: str
    is_google_authorized: bool = False
    is_dropbox_authorized: bool = False


@dataclass
class DIDStatus:
    """Response fields of APImGetDIDStatus."""
    code_no: int
    is_cloud_authorized: str = ""   # "Google Drive" / "Dropbox" / ""
    access_token: str = ""
    refresh_token: str = ""
    expire_date: str = ""           # MagicCrypt-decrypted


@dataclass
class WakeupResult:
    """Outcome of one wakeup.cgi POST (no exception raised)."""
    ok: bool
    status: int = 0
    body: str = ""
    error: str = ""


class OMGuardCloud:
    """Client for the OMGuard (JSW) cloud backend.

    Usage:
        cloud = OMGuardCloud()
        uid = cloud.encrypt_account("me@example.com")     # MagicCrypt uid token
        code, otp = cloud.refresh_otp(uid)                # 1 = session issued
        cloud.get_did_list(uid, otp)
        cloud.wakeup_camera("CGSN", 123456, "AA:BB:CC")
    """

    def __init__(self, portal_url: str = PORTAL_URL,
                 aes_key_string: str = OMGUARD_AES_KEY_STRING,
                 aes_iv_string: str = OMGUARD_AES_IV_STRING,
                 timeout: float = 10.0, wakeup_timeout: float = 5.0,
                 verify_tls: bool = False,
                 user_agent: str = USER_AGENT) -> None:
        self.portal_url = portal_url.rstrip("/")
        self.timeout = timeout                # app uses 10 s for portal GETs
        self.wakeup_timeout = wakeup_timeout  # app uses 5 s for wakeup.cgi
        self.verify_tls = verify_tls
        self.user_agent = user_agent
        self.magic = MagicCrypt(aes_key_string, 256, aes_iv_string)
        self._opener = self._build_opener(verify_tls)

    @staticmethod
    def _build_opener(verify_tls: bool) -> urllib.request.OpenerDirector:
        ctx = ssl.create_default_context()
        if not verify_tls:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        return urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx))

    # -- URL helpers (faithful to the Java client) --------------------------
    @staticmethod
    def _urlencoder(value: str) -> str:
        """java.net.URLEncoder semantics: space->'+', keeps A-Za-z0-9._-* only."""
        quoted = urllib.parse.quote_plus(value, safe="*")
        return quoted.replace("~", "%7E")  # Java encodes '~', urllib keeps it

    def _portal_get(self, path: str, params: list[tuple[str, str]]) -> str:
        """GET {portal}{path}?k=v&... with URLEncoder-formatted pairs."""
        query = "&".join(f"{self._urlencoder(k)}={self._urlencoder(v)}"
                         for k, v in params)
        return self._http_get_text(f"{self.portal_url}{path}?{query}")

    def _http_get_text(self, url: str) -> str:
        req = urllib.request.Request(url, headers={"User-Agent": self.user_agent})
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                return resp.read().decode("utf-8", "replace")
        except (urllib.error.URLError, OSError) as exc:
            raise CloudError(f"GET {url} failed: {exc}") from exc

    # -- XML helpers (mirror findNodeString) ---------------------------------
    @staticmethod
    def _parse_xml(text: str) -> ET.Element:
        try:
            return ET.fromstring(text)
        except ET.ParseError as exc:
            raise CloudError(f"bad XML response: {text[:200]!r} ({exc})") from exc

    @staticmethod
    def _find_text(root: ET.Element, tag: str) -> str:
        """First descendant <tag>'s text; '' when absent (findNodeString)."""
        node = root.find(f".//{tag}")
        return (node.text or "") if node is not None else ""

    # -- portal endpoints ----------------------------------------------------
    def encrypt_account(self, account: str) -> str:
        """MagicCrypt-encrypt the account name for the uid parameter.

        Mirrors login(): spaces are stripped before encryption and the
        ciphertext is deterministic (fixed key/IV), so the uid token can be
        reused across calls.
        """
        return self.magic.url_encrypt(account.replace(" ", ""))

    def refresh_otp(self, uid_encrypted: str) -> tuple[int, str]:
        """GET /AppAPI/APImRefreshOtp.ashx?uid=...

        NOTE: the app sends only the encrypted account name — no password
        parameter exists on this endpoint (loginWeb, :334-375).
        Returns (code_no, otp); code_no == 1 means the OTP is usable.
        The app additionally strips '+' from the query string (:340).
        """
        query = f"uid={self._urlencoder(uid_encrypted)}".replace("+", "")
        text = self._http_get_text(f"{self.portal_url}{REFRESH_OTP_PATH}?{query}")
        root = self._parse_xml(text)
        code = self._find_text(root, "CodeNo")
        if not code:
            raise CloudError(f"no <CodeNo> in response: {text[:200]!r}")
        return int(code), self._find_text(root, "OTP")

    def get_did_list(self, uid_encrypted: str, otp: str) -> list[DIDEntry]:
        """GET /AppAPI/APImGetDIDList.ashx?uid=&otp= -> device list."""
        text = self._portal_get(GET_DID_LIST_PATH,
                                [("uid", uid_encrypted), ("otp", otp)])
        root = self._parse_xml(text)
        return [DIDEntry(
            did=self._find_text(el, "ID"),
            is_google_authorized=self._find_text(el, "IsGoogleAuthorized") == "Yes",
            is_dropbox_authorized=self._find_text(el, "IsDropboxAuthorized") == "Yes",
        ) for el in root.findall(".//DID")]

    def edit_did(self, uid_encrypted: str, otp: str, did: str,
                 security_code: str = "", name: str = "") -> int:
        """Bind/modify/unbind a camera on the account (APImEditDID.ashx).

        security_code is the camera security code, MagicCrypt-encrypted here
        exactly like the app's setPassword(); the portal default is "123456".
        Returns the raw <CodeNo> (1 = success). The app double-URL-encodes the
        camera name (URLEncoder.encode + URLEncodedUtils.format), reproduced.
        """
        params = [("uid", uid_encrypted), ("otp", otp), ("did", did),
                  ("pwd", self.magic.url_encrypt(security_code))]
        # the app always sends name (URLEncoder.encode'd), so double-encode
        params.append(("name", self._urlencoder(self._urlencoder(name))))
        text = self._portal_get(EDIT_DID_PATH, params)
        code = self._find_text(self._parse_xml(text), "CodeNo")
        if not code:
            raise CloudError("no <CodeNo> in APImEditDID response")
        return int(code)

    def get_did_status(self, uid_encrypted: str, otp: str, did: str) -> DIDStatus:
        """GET /AppAPI/APImGetDIDStatus.ashx?uid=&otp=&did= -> drive binding."""
        text = self._portal_get(GET_DID_STATUS_PATH,
                                [("uid", uid_encrypted), ("otp", otp), ("did", did)])
        root = self._parse_xml(text)
        code = self._find_text(root, "CodeNo")
        if not code:
            raise CloudError("no <CodeNo> in APImGetDIDStatus response")
        code_no = int(code)
        # the app only reads the token fields when CodeNo maps to >= 0
        authorized = self._find_text(root, "IsCloudAuthorized") if code_no == 1 else ""
        expire = self._find_text(root, "ExpireDate")
        return DIDStatus(
            code_no=code_no,
            is_cloud_authorized=authorized,
            access_token=self._find_text(root, "AccessToken"),
            refresh_token=self._find_text(root, "RefreshToken"),
            expire_date=self.magic.url_decrypt(expire) if expire else "",
        )

    def get_google_drive_token(self, uid_encrypted: str, otp: str) -> str:
        """GET /AppAPI/APImGetGoogleDriveToken.ashx -> <GoogleDriveRefresh>."""
        text = self._portal_get(GET_GOOGLEDRIVE_TOKEN_PATH,
                                [("uid", uid_encrypted), ("otp", otp)])
        return self._find_text(self._parse_xml(text), "GoogleDriveRefresh")

    def get_dropbox_token(self, uid_encrypted: str, otp: str, did: str) -> str:
        """GET /AppAPI/APImGetDropboxToken.ashx?uid=&otp=&did= -> <DropboxToken>."""
        text = self._portal_get(GET_DROPBOX_TOKEN_PATH,
                                [("uid", uid_encrypted), ("otp", otp), ("did", did)])
        return self._find_text(self._parse_xml(text), "DropboxToken")

    # -- wake-up --------------------------------------------------------------
    def wakeup_camera(self, prefix: str, sn: int, mac: str,
                      url: str = WAKEUP_URL, encoding: str = "json") -> WakeupResult:
        """POST one wake-up request for a battery camera.

        Mirrors P2PDev.c(String) (P2PDev.java:2932-2958): Content-Type
        application/json, body {"prefix": "...", "sn": <int>, "mac": "..."}.
        prefix = DID chars 0-3, sn = int(DID chars 5-10), mac = last three MAC
        octets as the app stores them ("XX:XX:XX", uppercase, colon-separated —
        Ex_IOCTRLSensorCamDeviceInfoResp.getLowerMac()); other spellings are
        accepted for experimentation. 5 s timeout (app uses 5000 ms).
        encoding="form" sends application/x-www-form-urlencoded instead.
        """
        payload = {"prefix": prefix, "sn": int(sn), "mac": mac}
        if encoding == "json":
            body = json.dumps(payload).encode("utf-8")
            content_type = "application/json"
        elif encoding == "form":
            body = urllib.parse.urlencode(payload).encode("ascii")
            content_type = "application/x-www-form-urlencoded"
        else:
            raise ValueError(f"unknown encoding {encoding!r}")
        req = urllib.request.Request(
            url, data=body, method="POST",
            headers={"Content-Type": content_type, "User-Agent": self.user_agent})
        try:
            with self._opener.open(req, timeout=self.wakeup_timeout) as resp:
                return WakeupResult(ok=200 <= resp.status < 300,
                                    status=resp.status,
                                    body=resp.read().decode("utf-8", "replace"))
        except urllib.error.HTTPError as exc:
            return WakeupResult(ok=False, status=exc.code,
                                body=exc.read().decode("utf-8", "replace"),
                                error=str(exc))
        except (urllib.error.URLError, OSError) as exc:
            return WakeupResult(ok=False, error=f"{type(exc).__name__}: {exc}")

    # -- push registration (apns01.omguard.com) ------------------------------
    def register_push_client(self, token: str, cuid: str,
                             app_id: str = APP_ID, alias: str = "0",
                             apns_url: str = APNS_URL) -> str:
        """GET apns.php?cmd=reg_client — register this phone with the push server.

        token = FCM InstanceID token, cuid = device-unique id (IMEI or WiFi MAC,
        URL-encoded). Success marker in the response: "Success to register".
        """
        query = (f"cmd=reg_client&token={self._urlencoder(token)}"
                 f"&appid={self._urlencoder(app_id)}&alias={self._urlencoder(alias)}"
                 f"&pst=gcm&cuid={self._urlencoder(cuid)}")
        return self._http_get_text(f"{apns_url}?{query}")

    def register_push_mapping(self, token: str, dids: str, alias: str,
                              cuid: str, app_id: str = APP_ID,
                              apns_url: str = APNS_URL) -> list[str]:
        """GET apns.php?cmd=reg_mapping — map camera DIDs to the push token.

        dids/alias are comma-joined strings exactly as the app builds them.
        Faithful to the app (PushServerRegistration.java:64-73): the DID list is
        URL-encoded here, but alias (camera names) is sent RAW — spaces and
        other special characters are not escaped by the vendor client.
        The response is split on the literal "[service]"; entries containing
        "mapping is OK" and "Device(DID)" yield the DIDs registered server-side.
        """
        query = (f"cmd=reg_mapping&token={self._urlencoder(token)}"
                 f"&did={self._urlencoder(dids)}&appid={self._urlencoder(app_id)}"
                 f"&alias={alias}&pst=gcm&cuid={self._urlencoder(cuid)}")
        text = self._http_get_text(f"{apns_url}?{query}")
        out = []
        for part in text.split("[service]")[1:]:
            if "mapping is OK" in part and "Device(" in part:
                start = part.index("Device(") + len("Device(")
                out.append(part[start:part.index(")", start)])
        return out


# self-test: MagicCrypt round trips + pad-digit codec
if __name__ == "__main__":
    mc = MagicCrypt(OMGUARD_AES_KEY_STRING, 256, OMGUARD_AES_IV_STRING)
    for sample in ["me@example.com", "a", "x" * 64, "sp ace", "üñí@code"]:
        tok = mc.url_encrypt(sample)
        assert mc.url_decrypt(tok) == sample, (sample, tok)
        assert mc.decrypt(mc.encrypt(sample)) == sample
    assert MagicCrypt.url_token_decode("abc3") == "abc==="
    assert MagicCrypt.url_token_encode("abc===") == "abc3"
    assert MagicCrypt.url_token_decode("abcd0") == "abcd"
    print("MagicCrypt self-test OK")
