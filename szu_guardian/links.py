"""物理链路快照。设备存在、链路在位、持有 IPv4 是三个独立的判断。"""

from __future__ import annotations

import ipaddress
import re
import subprocess
import sys
import time
from dataclasses import dataclass
from typing import Callable

from .direct_network import FAKE_IP_NETWORK, discover_adapter_configs, is_campus_ipv4
from .safety import refuse_in_tests


CommandRunner = Callable[[list[str]], subprocess.CompletedProcess]
CancelCheck = Callable[[], bool]


@dataclass(frozen=True, slots=True)
class Link:
    interface: str
    ip: str = ""
    active: bool = False


@dataclass(frozen=True, slots=True)
class Links:
    wired: Link | None = None
    wifi: Link | None = None


def _default_runner(args: list[str]) -> subprocess.CompletedProcess:
    mutating = (
        any(arg in args for arg in ("-setnetworkserviceenabled", "-setairportpower", "-setairportnetwork"))
        or args[:3] in (["netsh", "wlan", "connect"], ["netsh", "wlan", "disconnect"])
        or args[:4] == ["netsh", "interface", "set", "interface"]
    )
    if mutating:
        refuse_in_tests(" ".join(args))
    return subprocess.run(args, capture_output=True, text=True, timeout=15 if mutating else 5)


def _output(runner: CommandRunner, args: list[str]) -> str:
    try:
        result = runner(args)
    except (subprocess.SubprocessError, UnicodeError) as exc:
        raise OSError(f"{' '.join(args)} 执行失败") from exc
    if result.returncode or not isinstance(result.stdout, str) or not result.stdout.strip():
        raise OSError(f"{' '.join(args)} 未返回有效的网卡信息")
    return result.stdout


def _mac_ports(runner: CommandRunner) -> dict[str, bool]:
    """仅按硬件端口识别物理设备；值为是否无线，不能把所有 en* 都当作网线。"""
    output = _output(runner, ["networksetup", "-listallhardwareports"])
    ports = {}
    port = ""
    found_device = False
    for line in output.splitlines():
        key, _, value = line.strip().partition(":")
        if key == "Hardware Port":
            if port:
                raise OSError("硬件端口缺少设备名")
            port = value.strip().casefold()
        elif key == "Device" and port:
            device = value.strip()
            if not device or device in ports:
                raise OSError("硬件端口设备名为空或重复")
            found_device = True
            if re.fullmatch(r"en\d+", device):
                if port in ("wi-fi", "wi‑fi", "airport"):
                    ports[device] = True
                elif not re.search(r"bridge|iphone|ipad|bluetooth|virtual|tun|vpn", port) and re.search(
                    r"ethernet|\blan\b|\bgbe\b", port
                ):
                    ports[device] = False
            port = ""
    if port or not found_device:
        raise OSError("无法解析硬件端口列表")
    return ports


def _preferred_ip(previous: str, address: str) -> str:
    # 直连 DNS 的源地址筛选会丢掉公网 IPv4，不能用于判断接口是否缺 DHCP。
    try:
        ip = ipaddress.IPv4Address(address)
    except ipaddress.AddressValueError as exc:
        if not address:
            return previous
        raise OSError("无法解析接口 IPv4 地址") from exc
    if (ip.is_unspecified or ip.is_loopback or ip.is_link_local or ip.is_multicast
            or ip.is_reserved or ip in FAKE_IP_NETWORK):
        return previous
    if not previous or (is_campus_ipv4(address) and not is_campus_ipv4(previous)):
        return address
    return previous


def _mac_states(output: str, devices: set[str]) -> dict[str, Link]:
    """按块一次读取，最后的 status 优先于 RUNNING 和残留的 inet 行。"""
    states = {}
    blocks = re.split(r"(?m)(?=^[^\s:]+:\s*flags=)", output)
    if len(blocks) < 2:
        raise OSError("无法解析 ifconfig 网卡状态")
    for block in blocks[1:]:
        interface = block.partition(":")[0]
        if interface not in devices:
            continue
        header, *lines = block.splitlines()
        ip = ""
        active = "RUNNING" in header
        for line in lines:
            fields = line.split()
            if fields[:1] == ["status:"]:
                if fields[1:] not in (["active"], ["inactive"]):
                    raise OSError(f"无法确认 {interface} 链路是否在位")
                active = fields[1] == "active"
            elif fields[:1] == ["inet"]:
                if len(fields) < 2:
                    raise OSError(f"无法解析 {interface} 的 IPv4 地址")
                ip = _preferred_ip(ip, fields[1])
        states[interface] = Link(interface, ip if active else "", active)
    return states


def _windows_links() -> dict[str, tuple[bool, Link]]:
    # GetAdaptersAddresses 适配层目前只报告在位且有源地址的网卡。不能凭空
    # 补一个名为 Ethernet 或 WLAN 的设备，更不能在枚举失败时改用 netsh 猜测。
    devices = {}
    for config in discover_adapter_configs():
        name = config.interface
        if not name or re.search(
            r"vethernet|virtual|vmware|loopback|bridge|iphone|bluetooth|vpn|\b(tun|tap)\d*\b",
            name, re.I,
        ):
            continue
        previous = devices[name][1].ip if name in devices else ""
        ip = _preferred_ip(previous, config.source_ip)
        devices[name] = (config.is_wlan, Link(name, ip, True))
    return devices


def _inventory(runner: CommandRunner) -> dict[str, tuple[bool, Link]]:
    if sys.platform == "win32":
        return _windows_links()
    if sys.platform != "darwin":
        raise OSError("当前系统不支持物理网卡枚举")
    ports = _mac_ports(runner)
    states = _mac_states(_output(runner, ["ifconfig", "-a"]), set(ports))
    return {name: (wifi, states.get(name, Link(name))) for name, wifi in ports.items()}


def _select(devices: dict[str, tuple[bool, Link]], wifi: bool) -> Link | None:
    def priority(link: Link) -> int:
        if not link.active:
            return 3
        if is_campus_ipv4(link.ip):
            return 0
        # 网线优先修复在位但缺地址的设备；无线优先保留用户正在使用的网络。
        return 1 if bool(link.ip) == wifi else 2

    return min((link for wlan, link in devices.values() if wlan == wifi), key=priority, default=None)


def discover_links(runner: CommandRunner = _default_runner) -> Links:
    """只读一次硬件列表和一次 ifconfig -a，不查询 SSID、DNS 或服务状态。

    ip 可以是非校园地址。读取失败抛出 OSError，不把未知状态当成拔线。
    """
    devices = _inventory(runner)
    return Links(wired=_select(devices, False), wifi=_select(devices, True))


def target_link(interface: str | None, *, wifi: bool, runner: CommandRunner) -> Link | None:
    """只在调用方未指定接口时才选择设备；指定的接口必须仍属于相应硬件类型。"""
    if interface is None:
        return _select(_inventory(runner), wifi)
    if sys.platform == "darwin":
        if _mac_ports(runner).get(interface) != wifi:
            return None
        return read_link(interface, runner)
    entry = _inventory(runner).get(interface)
    return entry[1] if entry and entry[0] == wifi else None


def read_link(interface: str, runner: CommandRunner) -> Link:
    """刷新已确认过的目标，不在重启或轮询中切到别的网卡。"""
    if sys.platform == "win32":
        entry = _windows_links().get(interface)
        return entry[1] if entry else Link(interface)
    if sys.platform != "darwin" or not re.fullmatch(r"en\d+", interface):
        raise OSError("不支持的网卡接口")
    states = _mac_states(_output(runner, ["ifconfig", interface]), {interface})
    if interface not in states:
        raise OSError(f"无法确认 {interface} 的链路状态")
    return states[interface]


def wait_for_ip(
    interface: str, *, present: bool, timeout: int, runner: CommandRunner,
    sleeper: Callable[[float], None], cancel_check: CancelCheck | None,
) -> Link | None:
    """等待地址出现或离开；既限定时间又限定次数，外网地址也立即结束等待。"""
    deadline = time.monotonic() + timeout
    for attempt in range(timeout + 1):
        if cancel_check and cancel_check():
            break
        link = read_link(interface, runner)
        if bool(link.ip) == present:
            return link
        remaining = deadline - time.monotonic()
        if remaining <= 0 or attempt == timeout:
            break
        sleeper(min(1, remaining))
    return None


def restore_with_retry(restore: Callable[[], bool]) -> bool:
    """关闭命令可能已生效才超时；恢复不受取消信号影响，失败后再试一次。"""
    try:
        if restore():
            return True
    except Exception:
        pass
    return restore()
