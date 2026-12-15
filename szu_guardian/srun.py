"""SRun (深澜) authentication used by SZU teaching/office networks.

The protocol implementation is a Python port of the MIT-licensed
Sleepstars/SZU-login and vidar-team/srun-login projects. See
THIRD_PARTY_NOTICES.md for attribution.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import re
from dataclasses import dataclass
from typing import Any, Callable
from urllib.parse import urlsplit

import requests


SRUN_BASE_URL = "https://net.szu.edu.cn"
SRUN_ALPHA = "LVoJPiCN2R8G90yg+hmFHuacZ1OWMnrsSTXkYpUq/3dlbfKwv6xztjI7DeBE45QA"
STANDARD_ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
UINT32_MASK = 0xFFFFFFFF


def _words(content: bytes, include_length: bool) -> list[int]:
    values = [
        sum(
            (content[index + offset] if index + offset < len(content) else 0)
            << (offset * 8)
            for offset in range(4)
        )
        for index in range(0, len(content), 4)
    ]
    if include_length:
        values.append(len(content))
    return values


def xencode(content: str, key: str) -> bytes:
    """Encode SRun user information with the XXTEA-compatible routine."""
    if not content:
        return b""

    values = _words(content.encode("utf-8"), True)
    key_values = _words(key.encode("utf-8"), False)
    key_values.extend([0] * (4 - len(key_values)))

    n = len(values) - 1
    z = values[n]
    y = values[0]
    delta = 0x9E3779B9
    total = 0
    rounds = 6 + 52 // (n + 1)

    while rounds > 0:
        total = (total + delta) & UINT32_MASK
        e = (total >> 2) & 3
        for p in range(n):
            y = values[p + 1]
            mixed = ((z >> 5) ^ ((y << 2) & UINT32_MASK)) & UINT32_MASK
            mixed = (
                mixed
                + (((y >> 3) ^ ((z << 4) & UINT32_MASK)) ^ (total ^ y))
            ) & UINT32_MASK
            mixed = (mixed + (key_values[(p & 3) ^ e] ^ z)) & UINT32_MASK
            values[p] = (values[p] + mixed) & UINT32_MASK
            z = values[p]

        y = values[0]
        mixed = ((z >> 5) ^ ((y << 2) & UINT32_MASK)) & UINT32_MASK
        mixed = (
            mixed
            + (((y >> 3) ^ ((z << 4) & UINT32_MASK)) ^ (total ^ y))
        ) & UINT32_MASK
        mixed = (mixed + (key_values[(n & 3) ^ e] ^ z)) & UINT32_MASK
        values[n] = (values[n] + mixed) & UINT32_MASK
        z = values[n]
        rounds -= 1

    output = bytearray()
    for value in values:
        output.extend(
            (
                value & 0xFF,
                (value >> 8) & 0xFF,
                (value >> 16) & 0xFF,
                (value >> 24) & 0xFF,
            )
        )
    return bytes(output)


def srun_base64(value: bytes) -> str:
    encoded = base64.b64encode(value).decode("ascii")
    return encoded.translate(str.maketrans(STANDARD_ALPHA, SRUN_ALPHA))


def hmac_md5(password: str, challenge: str) -> str:
    return hmac.new(
        challenge.encode("utf-8"),
        password.encode("utf-8"),
        hashlib.md5,
    ).hexdigest()


def _parse_jsonp(text: str, expected_callback: str = "_") -> dict[str, Any]:
    match = re.fullmatch(
        r"([A-Za-z_$][\w$]*)\((.*)\)\s*;?\s*",
        text.strip(),
        re.DOTALL,
    )
    if not match or match.group(1) != expected_callback:
        raise ConnectionError("认证服务器返回了无法识别或来源不符的 JSONP")
    try:
        payload = json.loads(match.group(2))
    except json.JSONDecodeError as exc:
        raise ConnectionError("认证服务器返回了无效 JSON") from exc
    if not isinstance(payload, dict):
        raise ConnectionError("认证服务器响应格式不正确")
    return payload


class LoginCancelled(Exception):
    """调用方撤销本轮认证，不可当作门户故障触发其他协议。"""


def check_login_cancelled(cancel_check: Callable[[], bool] | None) -> None:
    if cancel_check is not None and cancel_check():
        raise LoginCancelled("本轮校园认证已取消")


@dataclass(frozen=True, slots=True)
class SrunLoginResult:
    success: bool
    message: str
    client_ip: str = ""
    rejected: bool = False


_TRANSIENT_AUTH_FAILURES = (
    "timeout",
    "timed out",
    "超时",
    "temporarily unavailable",
    "server busy",
)
_PERMANENT_AUTH_FAILURES = (
    "wrong password",
    "incorrect password",
    "invalid password",
    "bad password",
    "password error",
    "password incorrect",
    "password wrong",
    "password expired",
    "invalid credentials",
    "invalid username or password",
    "incorrect username or password",
    "user not found",
    "account not found",
    "user does not exist",
    "account does not exist",
    "account disabled",
    "account locked",
    "account expired",
    "user locked",
    "user disabled",
    "密码错误",
    "密码不正确",
    "密码有误",
    "密码过期",
    "密码已过期",
    "账号不存在",
    "用户不存在",
    "账号锁定",
    "账号已锁定",
    "账号被锁定",
    "账号已禁用",
    "账号已过期",
    "欠费",
    "余额不足",
    "流量用尽",
    "套餐到期",
    "套餐已过期",
)


def _is_permanent_auth_rejection(message: str) -> bool:
    """只有明确的账号或凭据错误才拒绝；单独的 Authentication failed 不提供原因。"""
    normalized = message.strip().casefold().replace("_", " ").replace(" is ", " ")
    normalized = normalized.replace("帐号", "账号").replace("账户", "账号")
    if any(marker in normalized for marker in _TRANSIENT_AUTH_FAILURES):
        return False
    return any(marker in normalized for marker in _PERMANENT_AUTH_FAILURES)


def _login_failure(payload: dict[str, Any], client_ip: str = "") -> SrunLoginResult:
    # 门户可能把账号、查询串或认证材料原样带回，错误只输出本地生成的说明。
    message = " ".join(str(payload.get(key) or "") for key in ("error_msg", "error", "res"))
    if _is_permanent_auth_rejection(message):
        return SrunLoginResult(False, "请检查账号状态、密码及套餐", client_ip, rejected=True)
    return SrunLoginResult(False, "认证服务器未明确接受或拒绝本次认证", client_ip)


class SrunClient:
    def __init__(
        self,
        username: str,
        password: str,
        session: requests.Session | None = None,
        base_url: str = SRUN_BASE_URL,
        expected_client_ip: str = "",
    ):
        self.username = username
        self.password = password
        self.base_url = base_url.rstrip("/")
        self.expected_client_ip = expected_client_ip
        self.session = session or requests.Session()
        self.session.trust_env = False
        self.session.headers.update(
            {
                "User-Agent": (
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                    "AppleWebKit/537.36 Chrome/124 Safari/537.36"
                )
            }
        )

    def _validate_origin(self, response: requests.Response) -> None:
        expected = urlsplit(self.base_url)
        actual = urlsplit(response.url or self.base_url)
        if (actual.scheme, actual.netloc) != (expected.scheme, expected.netloc):
            raise ConnectionError("认证响应来自非预期服务器")

    def _get_jsonp(self, path: str, params: dict[str, str]) -> dict[str, Any]:
        try:
            response = self.session.get(
                f"{self.base_url}{path}",
                params=params,
                timeout=(4, 10),
                verify=True,
                allow_redirects=False,
            )
            response.raise_for_status()
            self._validate_origin(response)
        except (requests.RequestException, OSError, ValueError):
            # requests 的异常文本可能包含完整的认证 URL。
            raise ConnectionError("校园认证请求失败或响应来源不符") from None
        return _parse_jsonp(response.text, expected_callback="_")

    def discover_ac_id(self) -> str:
        errors: list[str] = []
        for path in ("/", "/index_1.html"):
            try:
                response = self.session.get(
                    f"{self.base_url}{path}",
                    timeout=(3, 7),
                    verify=True,
                    allow_redirects=False,
                )
                response.raise_for_status()
                self._validate_origin(response)
                match = re.search(r"ac_id=(\d+)", response.text)
                if match:
                    return match.group(1)
                errors.append(f"{path} 未包含 ac_id")
            except (requests.RequestException, OSError, ValueError):
                errors.append(f"{path} 无法取得可信响应")
        raise ConnectionError(
            "无法从校园门户确定 ac_id，未使用未经证实的默认值（"
            + "；".join(errors)
            + "）"
        )

    def is_online(self) -> bool | None:
        """只报告校园会话状态；与公共互联网是否可达无关。"""
        status_data = self._get_jsonp(
            "/cgi-bin/rad_user_info",
            {"callback": "_"},
        )
        error = str(status_data.get("error") or "").strip().lower()
        res = str(status_data.get("res") or "").strip().lower()
        values = [value for value in (error, res) if value]
        if values and all(value == "ok" for value in values):
            returned_user = str(status_data.get("user_name") or "")
            returned_ip = str(status_data.get("client_ip") or status_data.get("online_ip") or "")
            if returned_user and returned_user != self.username:
                return None
            if self.expected_client_ip and returned_ip and returned_ip != self.expected_client_ip:
                return None
            return True
        if values and all(value == "not_online_error" for value in values):
            return False
        return None

    def login(self, *, cancel_check: Callable[[], bool] | None = None) -> SrunLoginResult:
        check_login_cancelled(cancel_check)
        ac_id = self.discover_ac_id()
        check_login_cancelled(cancel_check)
        challenge_data = self._get_jsonp(
            "/cgi-bin/get_challenge",
            {"callback": "_", "username": self.username, "ip": ""},
        )
        challenge_error = str(challenge_data.get("error") or "").strip().lower()
        challenge_res = str(challenge_data.get("res") or "").strip().lower()
        if challenge_error != "ok" or challenge_res not in ("", "ok"):
            return _login_failure(challenge_data)

        challenge = str(challenge_data.get("challenge") or "")
        client_ip = str(challenge_data.get("client_ip") or "")
        if not challenge or not client_ip:
            return SrunLoginResult(False, "认证服务器未返回 challenge 或客户端 IP")
        try:
            ipaddress.IPv4Address(client_ip)
        except ValueError:
            return SrunLoginResult(False, "认证服务器返回了无效的客户端 IP")
        if self.expected_client_ip and client_ip != self.expected_client_ip:
            return SrunLoginResult(False, "认证服务器识别的客户端 IP 与当前直连接口不一致")

        password_md5 = hmac_md5(self.password, challenge)
        info_json = json.dumps(
            {
                "username": self.username,
                "password": self.password,
                "ip": client_ip,
                "acid": ac_id,
                "enc_ver": "srun_bx1",
            },
            ensure_ascii=False,
            separators=(",", ":"),
        )
        info = "{SRBX1}" + srun_base64(xencode(info_json, challenge))
        checksum_source = "".join(
            challenge + field
            for field in (
                self.username,
                password_md5,
                ac_id,
                client_ip,
                "200",
                "1",
                info,
            )
        )
        checksum = hashlib.sha1(checksum_source.encode("utf-8")).hexdigest()

        # 获取挑战期间接口、源地址或本轮任务都可能已改变，提交凭据前最后复核。
        check_login_cancelled(cancel_check)
        portal_data = self._get_jsonp(
            "/cgi-bin/srun_portal",
            {
                "callback": "_",
                "action": "login",
                "username": self.username,
                "password": "{MD5}" + password_md5,
                "os": "Windows",
                "name": "Windows",
                "double_stack": "0",
                "info": info,
                "chksum": checksum,
                "ac_id": ac_id,
                "ip": client_ip,
                "n": "200",
                "type": "1",
            },
        )
        error = str(portal_data.get("error") or "").strip().lower()
        res = str(portal_data.get("res") or "").strip().lower()
        st = portal_data.get("st")
        success = (
            error == "ok"
            and res in ("", "ok")
            and st in (None, "", 1, "1")
        )
        if success:
            return SrunLoginResult(True, "教学 / 办公区认证成功", client_ip)

        return _login_failure(portal_data, client_ip)
