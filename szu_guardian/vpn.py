"""macOS NetworkExtension 适配：暂时关闭 / 重新开启 Shadowrocket 隧道。

恢复校园网之前先关闭 Shadowrocket，避免它的代理 / TUN / DNS 状态干扰重连和
判定；校园网恢复之后再重新开启。只操作系统里已有的同一条 VPN 配置，不杀
进程、不删节点、不改规则。VPN 显示已连接仍不等于公网已恢复，需由上层复测。
"""

from __future__ import annotations

import re
import subprocess
import sys
import time
from dataclasses import dataclass
from typing import Callable

from .safety import refuse_in_tests


SHADOWROCKET_BUNDLE_ID = "com.liguangming.Shadowrocket"
CommandRunner = Callable[[list[str]], subprocess.CompletedProcess]


@dataclass(frozen=True, slots=True)
class VpnService:
    service_id: str
    bundle_id: str
    connected: bool


@dataclass(frozen=True, slots=True)
class VpnActionResult:
    ok: bool
    """目标状态是否已达成（或目标命令已被系统接受）。"""
    message: str
    service_id: str = ""
    changed: bool = False
    """本次是否真的改变了 VPN 状态；调用方据此决定是否欠一次恢复。"""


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
                connected=match.group("state").strip().casefold() == "connected",
            )
        )
    return services


def find_shadowrocket_service(
    runner: CommandRunner = _default_runner,
) -> VpnService | None:
    result = runner(["scutil", "--nc", "list"])
    if result.returncode != 0:
        return None
    services = [
        service
        for service in _parse_service_list(result.stdout)
        if service.bundle_id == SHADOWROCKET_BUNDLE_ID
    ]
    connected = next((service for service in services if service.connected), None)
    return connected or (services[0] if services else None)


def _detail(result: subprocess.CompletedProcess) -> str:
    return result.stderr.strip() or result.stdout.strip() or str(result.returncode)


def _wait_for_connection_state(
    service_id: str,
    connected: bool,
    *,
    runner: CommandRunner,
    sleeper: Callable[[float], None],
    timeout: float,
) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        listed = runner(["scutil", "--nc", "list"])
        if listed.returncode == 0:
            service = next(
                (
                    item
                    for item in _parse_service_list(listed.stdout)
                    if item.service_id == service_id
                ),
                None,
            )
            if service is None:
                if not connected:
                    return True
            elif service.connected == connected:
                return True
        sleeper(1.0)
    return False


def _unsupported_or_service(
    platform: str | None,
    runner: CommandRunner,
) -> VpnService | VpnActionResult:
    """非 macOS 或找不到 Shadowrocket 配置时，返回不执行任何命令的说明。"""
    if (platform or sys.platform) != "darwin":
        return VpnActionResult(False, "自动开关 Shadowrocket 仅支持 macOS")
    service = find_shadowrocket_service(runner)
    if service is None:
        return VpnActionResult(False, "未找到 Shadowrocket VPN 配置")
    return service


def stop_shadowrocket(
    *,
    runner: CommandRunner = _default_runner,
    sleeper: Callable[[float], None] = time.sleep,
    platform: str | None = None,
) -> VpnActionResult:
    """暂时关闭 Shadowrocket。未连接时无事可做；停止命令被接受即算达成。"""
    try:
        found = _unsupported_or_service(platform, runner)
    except (OSError, subprocess.SubprocessError) as exc:
        return VpnActionResult(False, f"查询 Shadowrocket 状态失败：{exc}")
    if isinstance(found, VpnActionResult):
        return found
    service = found
    if not service.connected:
        return VpnActionResult(True, "Shadowrocket 本来就未连接", service.service_id)

    stopped = runner(["scutil", "--nc", "stop", service.service_id])
    if stopped.returncode != 0:
        return VpnActionResult(
            False,
            f"无法停止 Shadowrocket：{_detail(stopped)}",
            service.service_id,
        )
    confirmed = _wait_for_connection_state(
        service.service_id,
        False,
        runner=runner,
        sleeper=sleeper,
        timeout=10.0,
    )
    return VpnActionResult(
        True,
        "Shadowrocket 已暂时关闭" if confirmed else "已请求关闭 Shadowrocket，但未确认隧道退出",
        service.service_id,
        changed=True,
    )


def start_shadowrocket(
    *,
    runner: CommandRunner = _default_runner,
    sleeper: Callable[[float], None] = time.sleep,
    platform: str | None = None,
) -> VpnActionResult:
    """重新开启 Shadowrocket，并确认隧道确实回到连接状态。"""
    try:
        found = _unsupported_or_service(platform, runner)
    except (OSError, subprocess.SubprocessError) as exc:
        return VpnActionResult(False, f"查询 Shadowrocket 状态失败：{exc}")
    if isinstance(found, VpnActionResult):
        return found
    service = found
    if service.connected:
        return VpnActionResult(True, "Shadowrocket 已处于连接状态", service.service_id)

    started = runner(["scutil", "--nc", "start", service.service_id])
    if started.returncode != 0:
        return VpnActionResult(
            False,
            f"系统拒绝了启动命令（{_detail(started)}），请手动打开 Shadowrocket 连接",
            service.service_id,
        )
    if not _wait_for_connection_state(
        service.service_id,
        True,
        runner=runner,
        sleeper=sleeper,
        timeout=20.0,
    ):
        return VpnActionResult(
            False,
            "已请求开启，但隧道未确认连接，请手动检查 Shadowrocket",
            service.service_id,
        )
    return VpnActionResult(True, "Shadowrocket 已重新开启", service.service_id, changed=True)
