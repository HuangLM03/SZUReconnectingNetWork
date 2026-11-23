"""macOS NetworkExtension 恢复，目前仅用于 Shadowrocket DNS 僵局。

只操作系统已存在的 VPN 配置，不杀进程、不删节点、不改代理规则。
停止成功后必须重新启动同一配置；VPN 已连接本身仍不等于公网恢复。
"""

from __future__ import annotations

import re
import subprocess
import sys
import time
from dataclasses import dataclass
from typing import Callable


SHADOWROCKET_BUNDLE_ID = "com.liguangming.Shadowrocket"
CommandRunner = Callable[[list[str]], subprocess.CompletedProcess]


@dataclass(frozen=True, slots=True)
class VpnService:
    service_id: str
    bundle_id: str
    connected: bool


@dataclass(frozen=True, slots=True)
class VpnRestartResult:
    restarted: bool
    message: str
    service_id: str = ""


def _default_runner(args: list[str]) -> subprocess.CompletedProcess:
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


def restart_shadowrocket(
    *,
    runner: CommandRunner = _default_runner,
    sleeper: Callable[[float], None] = time.sleep,
    platform: str | None = None,
) -> VpnRestartResult:
    """对同一 Shadowrocket 配置执行 stop/start，并确认连接状态。"""
    if (platform or sys.platform) != "darwin":
        return VpnRestartResult(False, "自动重建 Shadowrocket 仅支持 macOS")

    try:
        service = find_shadowrocket_service(runner)
        if service is None:
            return VpnRestartResult(False, "未找到 Shadowrocket VPN 配置")

        stopped = runner(["scutil", "--nc", "stop", service.service_id])
        if stopped.returncode != 0:
            detail = stopped.stderr.strip() or stopped.stdout.strip() or stopped.returncode
            return VpnRestartResult(
                False,
                f"无法停止 Shadowrocket 网络扩展：{detail}",
                service.service_id,
            )
        if not _wait_for_connection_state(
            service.service_id,
            False,
            runner=runner,
            sleeper=sleeper,
            timeout=10.0,
        ):
            return VpnRestartResult(
                False,
                "Shadowrocket 停止命令已执行，但旧隧道未确认退出",
                service.service_id,
            )

        # 已确认停止后无论后续是否失败都明确报告，不让用户误以为 VPN 仍开启。
        started = runner(["scutil", "--nc", "start", service.service_id])
        if started.returncode != 0:
            detail = started.stderr.strip() or started.stdout.strip() or started.returncode
            return VpnRestartResult(
                False,
                f"Shadowrocket 已停止，但重新启动失败：{detail}；请手动打开连接",
                service.service_id,
            )
        if not _wait_for_connection_state(
            service.service_id,
            True,
            runner=runner,
            sleeper=sleeper,
            timeout=20.0,
        ):
            return VpnRestartResult(
                False,
                "Shadowrocket 已发出启动命令，但隧道未确认连接；请手动检查",
                service.service_id,
            )
        return VpnRestartResult(
            True,
            "Shadowrocket 网络扩展已停止并重新连接",
            service.service_id,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return VpnRestartResult(False, f"Shadowrocket 重建命令异常：{exc}")
