"""恢复指定 Wi-Fi 接口；只报告链路证据，不把 IPv4 当成互联网在线。"""

from __future__ import annotations

import subprocess
import sys
import time
from dataclasses import dataclass
from typing import Callable

from .direct_network import is_campus_ipv4
from .links import (
    CancelCheck,
    CommandRunner,
    Link,
    _default_runner,
    discover_links,
    read_link,
    restore_with_retry,
    target_link,
    wait_for_ip,
)


@dataclass(frozen=True, slots=True)
class WifiResult:
    ready: bool
    changed: bool
    interface: str = ""
    message: str = ""


def find_wifi_interface(runner: CommandRunner = _default_runner) -> str | None:
    link = discover_links(runner).wifi
    return link.interface if link else None


def current_ssid(interface: str, runner: CommandRunner = _default_runner) -> str | None:
    """只在恢复时查询。系统可能隐藏 SSID，不能把不可读当成已断开。"""
    try:
        if sys.platform == "win32":
            result = runner(["netsh", "wlan", "show", "interfaces"])
            if result.returncode:
                return None
            name = ""
            for line in result.stdout.splitlines():
                key, _, value = line.replace("：", ":", 1).partition(":")
                if key.strip().casefold() in ("name", "名称", "名稱"):
                    name = value.strip()
                elif name == interface and key.strip() == "SSID":
                    return value.strip() or None
        elif sys.platform == "darwin":
            result = runner(["networksetup", "-getairportnetwork", interface])
            if result.returncode:
                return None
            for line in result.stdout.splitlines():
                for prefix in ("Current Wi-Fi Network:", "当前 Wi-Fi 网络：", "当前 Wi-Fi 网络:"):
                    if line.strip().startswith(prefix):
                        ssid = line.strip()[len(prefix):].strip()
                        return None if ssid.casefold() in ("", "<redacted>", "<unknown>") else ssid
    except (OSError, subprocess.SubprocessError):
        return None
    return None


def interface_has_ipv4(interface: str, runner: CommandRunner = _default_runner) -> bool:
    return bool(read_link(interface, runner).ip)


def wifi_power_is_on(interface: str, runner: CommandRunner = _default_runner) -> bool:
    if sys.platform == "win32":
        return True  # 不在 Windows 上开关无线电源。
    if sys.platform != "darwin":
        raise OSError("不支持读取 Wi-Fi 电源状态")
    result = runner(["networksetup", "-getairportpower", interface])
    state = (result.stdout or "").rsplit(":", 1)[-1].strip().casefold()
    if result.returncode or state not in ("on", "off"):
        raise OSError("无法确认 Wi-Fi 电源状态")
    return state == "on"


def join_network(interface: str, ssid: str, runner: CommandRunner = _default_runner) -> bool:
    if sys.platform == "win32":
        args = ["netsh", "wlan", "connect", f"name={ssid}", f"interface={interface}"]
    elif sys.platform == "darwin":
        args = ["networksetup", "-setairportnetwork", interface, ssid]
    else:
        return False
    return runner(args).returncode == 0


def set_wifi_power(interface: str, on: bool, runner: CommandRunner = _default_runner) -> bool:
    if sys.platform != "darwin":
        return False
    args = ["networksetup", "-setairportpower", interface, "on" if on else "off"]
    return runner(args).returncode == 0


def _cycle(
    interface: str,
    ssid: str,
    *,
    reset: bool,
    runner: CommandRunner,
    sleeper: Callable[[float], None],
    cancel_check: CancelCheck | None,
) -> str:
    """重置或首次加入失败后的电源重启。返回空串表示可以继续验证。"""
    windows = sys.platform == "win32"

    def restore() -> bool:
        if not windows:
            return set_wifi_power(interface, True, runner)
        # 断开命令也可能已经执行才超时。恢复时仍不得抢走期间手动连接的网络。
        connected = current_ssid(interface, runner)
        if connected and connected != ssid:
            return False
        return interface_has_ipv4(interface, runner) or join_network(interface, ssid, runner)

    disappeared = False
    try:
        if windows:
            args = ["netsh", "wlan", "disconnect", f"interface={interface}"]
            disabled = runner(args).returncode == 0
        else:
            disabled = set_wifi_power(interface, False, runner)
        if disabled and not (cancel_check and cancel_check()):
            if reset:
                disappeared = wait_for_ip(
                    interface, present=False, timeout=8, runner=runner,
                    sleeper=sleeper, cancel_check=cancel_check,
                ) is not None
            else:
                sleeper(2)
    finally:
        restored = restore_with_retry(restore)
    if not restored:
        return "未能恢复 Wi-Fi，请手动检查电源或连接状态"
    if not disabled:
        return "Wi-Fi 关闭命令失败，无法确认重置"
    if reset and not disappeared:
        return "未观察到旧 IPv4 离开，无法确认链路重建"
    return ""


def _recover(
    ssid: str,
    interface: str | None,
    reset: bool,
    progress_callback: Callable[[str], None] | None,
    runner: CommandRunner,
    sleeper: Callable[[float], None],
    cancel_check: CancelCheck | None,
) -> WifiResult:
    device = interface or ""
    acted = False

    def cancelled() -> bool:
        return bool(cancel_check and cancel_check())

    def finish(message: str, *, ready: bool = False) -> WifiResult:
        if progress_callback:
            progress_callback(message)
        return WifiResult(ready, ready and acted, device, message)

    def inspect(link: Link) -> WifiResult | None:
        """已连接其他网络（包括仍在等 DHCP）或已有地址时，不再发加入命令。"""
        connected = current_ssid(device, runner)
        if connected and connected != ssid:
            return finish("Wi-Fi 正在使用其他网络，保留当前连接")
        if not link.ip:
            return None
        if not is_campus_ipv4(link.ip):
            return finish("Wi-Fi 接口已有非校园 IPv4，保留当前网络")
        return finish("Wi-Fi 接口已有校园网 IPv4；这不代表互联网已恢复", ready=True)

    def refresh() -> Link:
        current = target_link(device, wifi=True, runner=runner)
        if not current:
            raise OSError("目标 Wi-Fi 设备不再可用")
        return current

    def wait(seconds: int) -> Link | None:
        return wait_for_ip(device, present=True, timeout=seconds, runner=runner,
                           sleeper=sleeper, cancel_check=cancel_check)

    def cycle(*, require_loss: bool) -> str:
        return _cycle(device, ssid, reset=require_loss, runner=runner,
                      sleeper=sleeper, cancel_check=cancel_check)

    if not ssid:
        return finish("未配置受管 Wi-Fi SSID")
    if cancelled():
        return finish("已取消 Wi-Fi 恢复")
    try:
        link = target_link(interface, wifi=True, runner=runner)
        if not link:
            return finish("未找到指定的 Wi-Fi 网卡")
        device = link.interface
        if reset:
            if not is_campus_ipv4(link.ip):
                return finish("目标 Wi-Fi 没有可重置的校园网 IPv4")
            if progress_callback:
                progress_callback(f"正在检查 Wi-Fi 接口 {device}，准备重置…")
            if not wifi_power_is_on(device, runner) or refresh() != link:
                return finish("Wi-Fi 已关闭或链路发生变化，取消重置")
            connected = current_ssid(device, runner)
            if connected and connected != ssid:
                return finish("Wi-Fi 正在使用其他网络，取消重置")
            if cancelled():
                return finish("已取消 Wi-Fi 恢复")
            error = cycle(require_loss=True)
            if error:
                return finish(error)
            acted = True
        else:
            result = inspect(link)
            if result:
                return result
            if not wifi_power_is_on(device, runner):
                if cancelled():
                    return finish("已取消 Wi-Fi 恢复")
                if not restore_with_retry(lambda: set_wifi_power(device, True, runner)):
                    return finish("无法开启 Wi-Fi 电源")
                acted = True

        # Windows 重置已经在 finally 中重连。macOS 先给系统自动关联的机会，
        # 再检查是否已连入用户的其他网络，避免开机/重启后无条件切换 SSID。
        if sys.platform == "win32" and reset:
            attempts = 0
        else:
            attempts = 1 if reset else 2
            if acted and not cancelled():
                sleeper(2)
        for attempt in range(attempts):
            if cancelled():
                return finish("已取消 Wi-Fi 恢复")
            if progress_callback:
                progress_callback(f"正在检查 Wi-Fi 接口 {device}，准备加入 {ssid}…")
            if not wifi_power_is_on(device, runner):
                return finish("Wi-Fi 已关闭，取消加入网络")
            current = refresh()
            result = inspect(current)
            if result:
                return result
            if current.active:
                # macOS 隐私限制下可能读不到 SSID。先给 DHCP 一小段时间，
                # 若仍无地址且没有发现其他 SSID，才明确加入配置的网络。
                wait(3)
                if cancelled():
                    return finish("已取消 Wi-Fi 恢复")
                result = inspect(refresh())
                if result:
                    return result
            if cancelled():
                return finish("已取消 Wi-Fi 恢复")
            if join_network(device, ssid, runner):
                acted = True
                break
            if attempt + 1 == attempts:
                return finish("无法加入配置的 Wi-Fi，请检查系统是否已保存该网络")
            if sys.platform == "darwin":
                # 失败返回不代表没有关联；重启前必须重新确认 IP、SSID 和电源。
                if not wifi_power_is_on(device, runner):
                    return finish("Wi-Fi 已关闭，取消重启")
                result = inspect(refresh())
                if result:
                    return result
                if cancelled():
                    return finish("已取消 Wi-Fi 恢复")
                error = cycle(require_loss=False)
                if error:
                    return finish(error)
                acted = True
            if not cancelled():
                sleeper(2)

        renewed = wait(20)
        if cancelled():
            return finish("已取消 Wi-Fi 恢复")
        if renewed:
            return inspect(renewed)
        return finish("Wi-Fi 未在限定时间内获得 IPv4")
    except (OSError, subprocess.SubprocessError) as exc:
        return finish(f"无法确认 Wi-Fi 接口或电源状态，请检查连接（{type(exc).__name__}）")


def recover_wifi(
    ssid: str,
    progress_callback: Callable[[str], None] | None = None,
    interface: str | None = None,
    runner: CommandRunner = _default_runner,
    sleeper: Callable[[float], None] = time.sleep,
    cancel_check: CancelCheck | None = None,
) -> WifiResult:
    return _recover(ssid, interface, False, progress_callback, runner, sleeper, cancel_check)


def reset_wifi_interface(
    ssid: str = "",
    progress_callback: Callable[[str], None] | None = None,
    interface: str | None = None,
    runner: CommandRunner = _default_runner,
    sleeper: Callable[[float], None] = time.sleep,
    cancel_check: CancelCheck | None = None,
) -> WifiResult:
    return _recover(ssid, interface, True, progress_callback, runner, sleeper, cancel_check)
