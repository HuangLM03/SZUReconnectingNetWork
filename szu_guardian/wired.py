"""有线（网线）链路管理（macOS + Windows）。

与 wifi.py 一样，本模块只回答「有线接口是否有校园网 IPv4、链路是否实际重建」，
不提供互联网在线证据。任何 ready=True 都必须再由 NetworkClient 的公网探针
重新验证。

「可管理的有线链路」按「校园有线 > 校园无线 > 其他」判定：

- 有线设备已持有校园网 IPv4 → 按有线方式管理（最常见：深澜会话过期，IP 还在）
- 有线设备链路在位但完全没有 IPv4，且 Wi-Fi 也没有校园网 IPv4 →
  按有线方式管理（重启网络服务修复 DHCP）
- 有线设备持有非校园 IPv4（如 iPhone USB 共享网络的 172.20.10.x）不管理；
  Wi-Fi 已有校园网 IPv4 时让位给 Wi-Fi 逻辑

Windows 分支（netsh）沿同一判定，但尚未实机验证。
"""

from __future__ import annotations

import re
import subprocess
import sys
import time
from dataclasses import dataclass
from typing import Callable

from .direct_network import (
    _parse_ifconfig,
    discover_adapter_configs,
    is_campus_ipv4,
)
from .safety import refuse_in_tests
from .wifi import _wait_for_ipv4_absence, find_wifi_interface


CommandRunner = Callable[[list[str]], subprocess.CompletedProcess]
CancelCheck = Callable[[], bool]

# 只读查询（ifconfig、-listallhardwareports 等）在测试里无害；
# 只有会改变链路 / 服务状态的命令需要拒绝。
_MUTATING_ARGUMENTS = ("-setnetworkserviceenabled",)
_WIN_MUTATING_PREFIX = ["netsh", "interface", "set", "interface"]


@dataclass(frozen=True, slots=True)
class WiredResult:
    ready: bool
    changed: bool
    interface: str = ""
    message: str = ""


@dataclass(frozen=True, slots=True)
class WiredLink:
    """monitor 用来分派恢复动作的有线链路快照。"""

    interface: str
    has_campus_ipv4: bool
    link_active: bool
    campus_ip: str = ""


def _default_runner(args: list[str]) -> subprocess.CompletedProcess:
    if any(argument in args for argument in _MUTATING_ARGUMENTS):
        refuse_in_tests(" ".join(args))
    if args[: len(_WIN_MUTATING_PREFIX)] == _WIN_MUTATING_PREFIX:
        refuse_in_tests(" ".join(args))
    return subprocess.run(args, capture_output=True, text=True, timeout=15)


def find_wired_interfaces(runner: CommandRunner = _default_runner) -> list[str]:
    """所有非 Wi-Fi 的以太设备名；不要求已插线或已有 IP。"""
    if sys.platform == "win32":
        return [config.interface for config in discover_adapter_configs() if not config.is_wlan]
    result = runner(["networksetup", "-listallhardwareports"])
    if result.returncode != 0:
        return []
    devices: list[str] = []
    current_is_wifi = False
    for line in result.stdout.splitlines():
        stripped = line.strip()
        if stripped.startswith("Hardware Port:"):
            current_is_wifi = stripped.endswith("Wi-Fi")
        elif stripped.startswith("Device:") and not current_is_wifi:
            device = stripped.split(":", 1)[1].strip()
            if device.startswith("en"):
                devices.append(device)
    return devices


def _interface_state(
    interface: str,
    runner: CommandRunner = _default_runner,
) -> tuple[str | None, bool, bool]:
    """返回 (校园网 IPv4 或 None, 是否有任意 IPv4, 链路是否 active)。"""
    if sys.platform == "win32":
        for config in discover_adapter_configs():
            if config.interface == interface:
                campus_ip = (
                    config.source_ip if is_campus_ipv4(config.source_ip) else None
                )
                return campus_ip, True, True
        return None, False, False
    result = runner(["ifconfig", interface])
    if result.returncode != 0:
        return None, False, False
    campus_ip = next(
        (ip for _, ip in _parse_ifconfig(result.stdout) if is_campus_ipv4(ip)),
        None,
    )
    has_ipv4 = any(name == interface for name, _ in _parse_ifconfig(result.stdout))
    status = ""
    for line in result.stdout.splitlines():
        stripped = line.strip()
        if stripped.startswith("status:"):
            status = stripped.split(":", 1)[1].strip()
    return campus_ip, has_ipv4, status == "active"


def link_is_active(interface: str, runner: CommandRunner = _default_runner) -> bool:
    return _interface_state(interface, runner)[2]


def _wifi_has_campus_ipv4(runner: CommandRunner = _default_runner) -> bool:
    wifi_interface = find_wifi_interface(runner)
    if not wifi_interface:
        return False
    campus_ip, _, _ = _interface_state(wifi_interface, runner)
    return campus_ip is not None


def managed_wired_link(runner: CommandRunner = _default_runner) -> WiredLink | None:
    """返回本周期应按有线方式管理的链路；None 表示回退 Wi-Fi 逻辑。"""
    needs_dhcp: WiredLink | None = None
    for device in find_wired_interfaces(runner):
        campus_ip, has_ipv4, active = _interface_state(device, runner)
        if campus_ip:
            return WiredLink(device, True, True, campus_ip)
        # 链路在但一个 IP 都没有才是 DHCP 问题；非校园 IP 说明链路本身
        # 是通的（如 iPhone USB 共享），不属于我们要修复的对象。
        if needs_dhcp is None and active and not has_ipv4:
            needs_dhcp = WiredLink(device, False, True)
    if needs_dhcp is not None and not _wifi_has_campus_ipv4(runner):
        return needs_dhcp
    return None


def find_wired_service(interface: str, runner: CommandRunner = _default_runner) -> str | None:
    """设备名 → 网络服务名；`networksetup -setnetworkserviceenabled` 操作的是服务名。"""
    if sys.platform == "win32":
        return interface
    result = runner(["networksetup", "-listnetworkserviceorder"])
    if result.returncode != 0:
        return None
    service = ""
    for line in result.stdout.splitlines():
        stripped = line.strip()
        match = re.match(r"^\(\d+\)\s+(.+)$", stripped)
        if match:
            service = match.group(1)
        elif service and "Device:" in stripped:
            device = stripped.split("Device:", 1)[1].rstrip(")").strip()
            if device == interface:
                return service
    return None


def _set_service_enabled(service: str, enabled: bool, runner: CommandRunner) -> bool:
    if sys.platform == "win32":
        result = runner(
            [
                "netsh",
                "interface",
                "set",
                "interface",
                service,
                "enabled" if enabled else "disabled",
            ]
        )
    else:
        result = runner(
            [
                "networksetup",
                "-setnetworkserviceenabled",
                service,
                "on" if enabled else "off",
            ]
        )
    return result.returncode == 0


def _wait_for_campus_ipv4(
    interface: str,
    timeout: float = 30.0,
    poll_interval: float = 2.0,
    sleeper: Callable[[float], None] = time.sleep,
    runner: CommandRunner = _default_runner,
    cancel_check: CancelCheck | None = None,
) -> str | None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if cancel_check and cancel_check():
            return None
        campus_ip, _, _ = _interface_state(interface, runner)
        if campus_ip:
            return campus_ip
        sleeper(poll_interval)
    return None


def recover_wired_link(
    progress_callback: Callable[[str], None] | None = None,
    runner: CommandRunner = _default_runner,
    sleeper: Callable[[float], None] = time.sleep,
    cancel_check: CancelCheck | None = None,
) -> WiredResult:
    """有线接口缺 IPv4 时重启有线网络服务；已有校园网 IPv4 时不做任何变更。"""

    def report(message: str) -> None:
        if progress_callback:
            progress_callback(message)

    link = managed_wired_link(runner)
    if link is None:
        return WiredResult(False, False, "", "没有可管理的有线链路（网线未插或链路不在位）")
    if link.has_campus_ipv4:
        return WiredResult(True, False, link.interface, "有线接口已有校园网 IPv4，无需重建链路")

    service = find_wired_service(link.interface, runner)
    if not service:
        message = f"未找到 {link.interface} 对应的网络服务，无法自动恢复有线链路"
        report(message)
        return WiredResult(False, False, link.interface, message)

    report(f"有线接口 {link.interface} 没有 IPv4，正在重启网络服务「{service}」…")
    if not _set_service_enabled(service, False, runner):
        report("关闭有线网络服务失败")
        return WiredResult(False, False, link.interface, "关闭服务失败")
    sleeper(2)
    # 无论等待结果如何都恢复服务，避免把用户的有线网络留在关闭状态。
    if not _set_service_enabled(service, True, runner):
        report("有线网络服务未能重新开启，请手动检查")
        return WiredResult(False, False, link.interface, "服务未恢复")
    ip = _wait_for_campus_ipv4(
        link.interface,
        sleeper=sleeper,
        runner=runner,
        cancel_check=cancel_check,
    )
    if ip:
        report("有线接口已重新获得校园网 IPv4；这不代表互联网已恢复，正在重新验证…")
        return WiredResult(True, True, link.interface, "有线链路已重新获得 IPv4")
    report("有线服务已重启但未在 30 秒内获得 IPv4")
    return WiredResult(False, False, link.interface, "重启后未获得 IPv4")


def reset_wired_interface(
    progress_callback: Callable[[str], None] | None = None,
    runner: CommandRunner = _default_runner,
    sleeper: Callable[[float], None] = time.sleep,
    cancel_check: CancelCheck | None = None,
) -> WiredResult:
    """强制重建有线链路；必须观察到旧 IPv4 离开并重新获得校园网 IPv4 才算 changed。"""

    def report(message: str) -> None:
        if progress_callback:
            progress_callback(message)

    link = managed_wired_link(runner)
    if link is None or not link.has_campus_ipv4:
        message = "有线链路没有可重置的校园网 IPv4，取消本次有线服务重置"
        report(message)
        return WiredResult(False, False, link.interface if link else "", message)

    service = find_wired_service(link.interface, runner)
    if not service:
        message = f"未找到 {link.interface} 对应的网络服务，无法重置有线链路"
        report(message)
        return WiredResult(False, False, link.interface, message)

    report(f"正在重启有线网络服务「{service}」以重建 DHCP/网关绑定；重置本身不代表互联网恢复…")
    if not _set_service_enabled(service, False, runner):
        report("关闭有线网络服务失败，未对链路进行重置")
        return WiredResult(False, False, link.interface, "关闭服务失败")
    disappeared = _wait_for_ipv4_absence(
        link.interface,
        sleeper=sleeper,
        runner=runner,
        cancel_check=cancel_check,
    )
    # 无论等待结果如何都恢复服务，避免把用户的有线网络留在关闭状态。
    if not _set_service_enabled(service, True, runner):
        report("有线网络服务未能重新开启，请手动检查")
        return WiredResult(False, False, link.interface, "服务未恢复")
    if not disappeared:
        report("旧 IPv4 未离开，不能声称链路已重置")
        return WiredResult(False, False, link.interface, "旧链路未离开")
    sleeper(3)
    ip = _wait_for_campus_ipv4(
        link.interface,
        sleeper=sleeper,
        runner=runner,
        cancel_check=cancel_check,
    )
    if ip:
        report("有线接口已重新获得校园网 IPv4，立即重新验证公共互联网…")
        return WiredResult(True, True, link.interface, "链路已重建")
    report("有线服务已重启但未在 30 秒内重新获得校园网 IPv4")
    return WiredResult(False, False, link.interface, "重置后未获得校园网 IPv4")
