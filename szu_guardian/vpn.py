"""macOS NetworkExtension 适配：暂时关闭 / 重新开启 Shadowrocket 隧道。

恢复校园网之前先关闭 Shadowrocket，避免它的代理 / TUN / DNS 状态干扰重连和
判定；校园网恢复之后再重新开启。只操作系统里已有的同一条 VPN 配置，不杀
进程、不删节点、不改规则。VPN 显示已连接仍不等于公网已恢复，需由上层复测。
"""

from __future__ import annotations

import math
import re
import subprocess
import sys
import time
from dataclasses import dataclass
from typing import Callable

from .safety import refuse_in_tests


SHADOWROCKET_BUNDLE_ID = "com.liguangming.Shadowrocket"
CommandRunner = Callable[[list[str]], subprocess.CompletedProcess]
_RUNNER_ERRORS = (OSError, subprocess.SubprocessError, RuntimeError, UnicodeError)


@dataclass(frozen=True, slots=True)
class VpnService:
    service_id: str
    bundle_id: str
    connected: bool | None
    """只有明确的 Connected / Disconnected 才有布尔值，过渡或未知状态为 None。"""


@dataclass(frozen=True, slots=True)
class VpnActionResult:
    ok: bool
    """仅在确认目标状态后为 True。"""
    message: str
    service_id: str = ""
    changed: bool = False
    """停止命令一经接受就欠一次恢复，即使 ok=False；启动则以确认连接为准。"""


def _default_runner(args: list[str]) -> subprocess.CompletedProcess:
    refuse_in_tests("scutil --nc " + " ".join(args[2:]))
    return subprocess.run(args, capture_output=True, text=True, timeout=20)


def _parse_service_list(output: str) -> list[VpnService]:
    services: list[VpnService] = []
    pattern = re.compile(
        r"^\s*\*?\s*\((?P<state>[^)]+)\)\s+"
        r"(?P<service>[0-9A-Fa-f-]{36})\s+VPN\s+"
        r"\((?P<bundle>[^)]+)\)",
    )
    for line in output.splitlines():
        match = pattern.match(line)
        if not match:
            continue
        services.append(
            VpnService(
                service_id=match.group("service"),
                bundle_id=match.group("bundle"),
                connected={"connected": True, "disconnected": False}.get(
                    match.group("state").strip().casefold()
                ),
            )
        )
    return services


def find_shadowrocket_service(
    runner: CommandRunner = _default_runner,
    *,
    service_id: str = "",
) -> VpnService | None:
    result = runner(["scutil", "--nc", "list"])
    if result.returncode != 0:
        return None
    services = [
        service
        for service in _parse_service_list(result.stdout or "")
        if service.bundle_id == SHADOWROCKET_BUNDLE_ID
        and (not service_id or service.service_id.casefold() == service_id.casefold())
    ]
    # 另一个配置仍在切换时，不能凭第一条 Disconnected 判定隧道已退出。
    connected = next((service for service in services if service.connected), None)
    uncertain = next((service for service in services if service.connected is None), None)
    return connected or uncertain or (services[0] if services else None)


def _detail(result: subprocess.CompletedProcess) -> str:
    return (result.stderr or "").strip() or (result.stdout or "").strip() or str(result.returncode)


def _wait_for_connection_state(
    service_id: str,
    connected: bool,
    *,
    runner: CommandRunner,
    sleeper: Callable[[float], None],
    timeout: float,
) -> bool:
    deadline = time.monotonic() + timeout
    for _ in range(math.ceil(timeout)):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        service = find_shadowrocket_service(runner, service_id=service_id)
        if service is None:  # 查询失败、配置消失或换了提供方均不构成确认。
            return False
        if service.connected is connected:
            return True
        sleeper(min(1.0, remaining))
    return False


def _unsupported_or_service(
    platform: str | None,
    runner: CommandRunner,
    service_id: str = "",
) -> VpnService | VpnActionResult:
    """非 macOS 或无法确认指定配置时不发送开关命令。"""
    if (platform or sys.platform) != "darwin":
        return VpnActionResult(False, "自动开关 Shadowrocket 仅支持 macOS", service_id)
    try:
        service = find_shadowrocket_service(runner, service_id=service_id)
    except _RUNNER_ERRORS:
        return VpnActionResult(False, "查询 Shadowrocket 状态失败", service_id)
    if service is None:
        return VpnActionResult(False, "无法确认 Shadowrocket VPN 配置", service_id)
    return service


def stop_shadowrocket(
    *,
    runner: CommandRunner = _default_runner,
    sleeper: Callable[[float], None] = time.sleep,
    platform: str | None = None,
) -> VpnActionResult:
    """只有确认原配置已断开才允许继续；命令被接受后无论如何都要恢复。"""
    service = _unsupported_or_service(platform, runner)
    if isinstance(service, VpnActionResult):
        return service
    if service.connected is False:
        return VpnActionResult(True, "Shadowrocket 本来就未连接", service.service_id)
    if service.connected is None:
        return VpnActionResult(False, "Shadowrocket 连接状态未确定", service.service_id)

    try:
        stopped = runner(["scutil", "--nc", "stop", service.service_id])
    except _RUNNER_ERRORS:
        return VpnActionResult(False, "停止 Shadowrocket 命令失败", service.service_id)
    if stopped.returncode != 0:
        return VpnActionResult(
            False,
            f"无法停止 Shadowrocket：{_detail(stopped)}",
            service.service_id,
        )
    try:
        confirmed = _wait_for_connection_state(
            service.service_id,
            False,
            runner=runner,
            sleeper=sleeper,
            timeout=10.0,
        )
    except _RUNNER_ERRORS:
        confirmed = False
    return VpnActionResult(
        confirmed,
        "Shadowrocket 已暂时关闭" if confirmed else "已请求关闭 Shadowrocket，但未确认隧道退出",
        service.service_id,
        changed=True,
    )


def start_shadowrocket(
    *,
    runner: CommandRunner = _default_runner,
    sleeper: Callable[[float], None] = time.sleep,
    platform: str | None = None,
    service_id: str = "",
) -> VpnActionResult:
    """重新开启并确认连接；指定原配置时绝不选择其他配置代替。"""
    service = _unsupported_or_service(platform, runner, service_id)
    if isinstance(service, VpnActionResult):
        return service
    if service.connected:
        return VpnActionResult(True, "Shadowrocket 已处于连接状态", service.service_id)

    try:
        started = runner(["scutil", "--nc", "start", service.service_id])
    except _RUNNER_ERRORS:
        return VpnActionResult(False, "启动 Shadowrocket 命令失败，请手动打开连接", service.service_id)
    if started.returncode != 0:
        return VpnActionResult(
            False,
            f"系统拒绝了启动命令（{_detail(started)}），请手动打开 Shadowrocket 连接",
            service.service_id,
        )
    try:
        confirmed = _wait_for_connection_state(
            service.service_id,
            True,
            runner=runner,
            sleeper=sleeper,
            timeout=20.0,
        )
    except _RUNNER_ERRORS:
        confirmed = False
    if not confirmed:
        return VpnActionResult(
            False,
            "已请求开启，但隧道未确认连接，请手动检查 Shadowrocket",
            service.service_id,
        )
    return VpnActionResult(True, "Shadowrocket 已重新开启", service.service_id, changed=True)
