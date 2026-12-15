"""只对确认在位的目标以太网卡重建 DHCP；链路就绪不等于互联网在线。"""

from __future__ import annotations

import re
import subprocess
import sys
import time
from dataclasses import dataclass
from typing import Callable

from .direct_network import is_campus_ipv4
from .links import (
    CancelCheck,
    CommandRunner,
    _default_runner,
    restore_with_retry,
    target_link,
    wait_for_ip,
)


@dataclass(frozen=True, slots=True)
class WiredResult:
    ready: bool
    changed: bool
    interface: str = ""
    message: str = ""


def find_wired_service(interface: str, runner: CommandRunner = _default_runner) -> str | None:
    """只返回唯一、明确启用的服务。服务可改名，不能用硬件端口名猜测。"""
    if sys.platform == "win32":
        # 调用方已从 GetAdaptersAddresses 的在位设备确认过目标。
        return interface
    if sys.platform != "darwin":
        return None
    result = runner(["networksetup", "-listnetworkserviceorder"])
    if result.returncode:
        return None
    services = []
    service = ""
    for line in result.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        if service and re.search(rf",\s*Device:\s*{re.escape(interface)}\s*\)$", line):
            services.append(service)
        # (*) 是禁用的服务。每一行都清除上一个服务名，绝不跨服务配对。
        match = re.fullmatch(r"\(\d+\)\s+(.+)", line)
        service = match.group(1) if match else ""
    if len(services) != 1 or services[0].startswith("*"):
        return None
    service = services[0]
    enabled = runner(["networksetup", "-getnetworkserviceenabled", service])
    if enabled.returncode or enabled.stdout.strip().casefold() != "enabled":
        return None
    return service


def _set_service_enabled(service: str, enabled: bool, runner: CommandRunner) -> bool:
    if sys.platform == "win32":
        args = ["netsh", "interface", "set", "interface", service, "enabled" if enabled else "disabled"]
    elif sys.platform == "darwin":
        args = ["networksetup", "-setnetworkserviceenabled", service, "on" if enabled else "off"]
    else:
        return False
    return runner(args).returncode == 0


def _recover(
    interface: str | None,
    reset: bool,
    progress_callback: Callable[[str], None] | None,
    runner: CommandRunner,
    sleeper: Callable[[float], None],
    cancel_check: CancelCheck | None,
) -> WiredResult:
    device = interface or ""

    def finish(message: str, *, ready: bool = False, changed: bool = False) -> WiredResult:
        if progress_callback:
            progress_callback(message)
        return WiredResult(ready, changed, device, message)

    def cancelled() -> bool:
        return bool(cancel_check and cancel_check())

    try:
        if cancelled():
            return finish("已取消有线链路恢复")
        link = target_link(interface, wifi=False, runner=runner)
        if not link or not link.active:
            return finish("目标有线设备不存在或网线未插入")
        device = link.interface
        if link.ip and not is_campus_ipv4(link.ip):
            return finish("有线接口已有非校园 IPv4，保留当前网络")
        if not reset and link.ip:
            return finish("有线接口已有校园网 IPv4，无需重建链路", ready=True)
        if reset and not link.ip:
            return finish("有线接口没有可重置的校园网 IPv4")

        if progress_callback:
            progress_callback(f"正在检查有线接口 {device}，准备重启网络服务…")
        service = find_wired_service(device, runner)
        if not service:
            return finish(f"未找到 {device} 唯一且已启用的网络服务，取消重启")
        # 回调、读取服务列表期间，可能已拔线、DHCP 已完成或设备已切换网络。
        current = target_link(device, wifi=False, runner=runner)
        if cancelled():
            return finish("已取消有线链路恢复")
        if current != link:
            if not reset and current and is_campus_ipv4(current.ip):
                return finish("有线接口已自行获得校园网 IPv4", ready=True)
            return finish("目标有线网络已变化，取消重启")

        wait_args = dict(runner=runner, sleeper=sleeper, cancel_check=cancel_check)
        disappeared = False
        try:
            # 关闭命令本身也可能在系统已执行后超时，必须放在 try 内。
            disabled = _set_service_enabled(service, False, runner)
            if disabled and not cancelled():
                if reset:
                    disappeared = wait_for_ip(device, present=False, timeout=8, **wait_args) is not None
                else:
                    sleeper(2)
        finally:
            restored = restore_with_retry(lambda: _set_service_enabled(service, True, runner))
        if not restored:
            return finish("有线网络服务未能重新开启，请手动检查")
        if cancelled():
            return finish("已取消有线链路恢复")
        if not disabled:
            return finish("关闭有线网络服务失败")
        if reset and not disappeared:
            return finish("未观察到旧 IPv4 离开，无法确认链路重建")
        renewed = wait_for_ip(device, present=True, timeout=30, **wait_args)
        if not renewed or not is_campus_ipv4(renewed.ip) or cancelled():
            return finish("有线服务已重启，但未确认重新获得校园网 IPv4")
        return finish("有线接口已重新获得校园网 IPv4，仍需验证互联网", ready=True, changed=True)
    except (OSError, subprocess.SubprocessError) as exc:
        return finish(f"无法确认有线链路或服务状态，请检查网络服务（{type(exc).__name__}）")


def recover_wired_link(
    progress_callback: Callable[[str], None] | None = None,
    runner: CommandRunner = _default_runner,
    sleeper: Callable[[float], None] = time.sleep,
    cancel_check: CancelCheck | None = None,
    *,
    interface: str | None = None,
) -> WiredResult:
    """仅在网线在位且缺少 IPv4 时重启指定设备的网络服务。"""
    return _recover(interface, False, progress_callback, runner, sleeper, cancel_check)


def reset_wired_interface(
    progress_callback: Callable[[str], None] | None = None,
    runner: CommandRunner = _default_runner,
    sleeper: Callable[[float], None] = time.sleep,
    cancel_check: CancelCheck | None = None,
    *,
    interface: str | None = None,
) -> WiredResult:
    """只有观察到旧地址离开并重获校园地址才确认重建，允许重新获得同一 IP。"""
    return _recover(interface, True, progress_callback, runner, sleeper, cancel_check)
