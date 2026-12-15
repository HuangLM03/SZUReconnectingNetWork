"""读取并修复 macOS 对「当前是否有可用网络」的认定。

脚本登录校园门户不会通知 macOS 自带的门户登录窗口（Captive Network
Assistant）。它仍在等人于弹窗里登录，期间把物理网卡降级为「不作默认网络」：
系统没有默认路由和解析器，应用上不了网，VPN 也无法开启（系统回复
No network available）。关掉这个窗口或让链路重新关联，都会让它重新检测。
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Callable, NamedTuple

from .safety import refuse_in_tests


CAPTIVE_ASSISTANT = (
    "/System/Library/CoreServices/Captive Network Assistant.app/"
    "Contents/MacOS/Captive Network Assistant"
)
# 仅用于让内核选一次默认路由的 UDP connect；不会发出任何数据包。
ROUTE_PROBE = ("223.5.5.5", 53)

Runner = Callable[..., subprocess.CompletedProcess]


def _run(args: list[str], *, input: str | None = None) -> subprocess.CompletedProcess:
    refuse_in_tests(" ".join(args))
    # pytest 收集用例时还没有 PYTEST_CURRENT_TEST，也不允许触碰真实网络。
    if "pytest" in sys.modules:
        raise RuntimeError("测试期间必须注入假的系统命令执行器")
    return subprocess.run(args, input=input, capture_output=True, text=True, timeout=8)


def _output(runner: Runner, args: list[str], **kwargs) -> str | None:
    try:
        result = runner(args, **kwargs)
    except (OSError, subprocess.SubprocessError, RuntimeError, ValueError):
        return None
    if result.returncode != 0 or (result.stderr or "").strip() or not isinstance(result.stdout, str):
        return None
    return result.stdout


def _global_ipv4(runner: Runner) -> dict[str, str] | None:
    text = _output(runner, ["scutil"], input="show State:/Network/Global/IPv4\n")
    if text is None or not re.fullmatch(r"\s*<dictionary>\s*\{[^{}]*}\s*", text):
        return None
    fields = {}
    for line in text.split("{", 1)[1].split("}", 1)[0].splitlines():
        if line.strip():
            key, separator, value = line.partition(":")
            if not separator or key.strip() in fields:
                return None
            fields[key.strip()] = value.strip()
    return fields


def _configured_router(runner: Runner) -> str | None:
    """configd 选出的默认网关；None 表示查询失败，空串表示没有网关。"""
    fields = _global_ipv4(runner)
    return fields.get("Router", "") if fields is not None else None


def _kernel_default_route() -> bool:
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.connect(ROUTE_PROBE)
        return bool(probe.getsockname()[0])
    except OSError:
        return False
    finally:
        probe.close()


def has_default_network(runner: Runner = _run) -> bool:
    """macOS 是否选出了默认网络（物理网卡或 VPN 隧道）。

    configd 选出了默认网关、且内核确有默认路由才算有。无法判断时按「有」处理：
    宁可不去打扰系统，也不因一次查询失败而关闭窗口或重启链路。
    """
    try:
        router = _configured_router(runner)
        if router is None:
            return True
        return bool(router) and _kernel_default_route()
    except Exception:
        return True


def captive_assistant_pids(runner: Runner = _run) -> list[int]:
    """正在运行的「Captive Network Assistant」进程。"""
    try:
        listing = runner(["ps", "-axo", "pid=,comm="])
    except (OSError, subprocess.SubprocessError):
        return []
    if listing.returncode != 0:
        return []
    pids: list[int] = []
    for line in listing.stdout.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2 and parts[1].strip() == CAPTIVE_ASSISTANT:
            try:
                pids.append(int(parts[0]))
            except ValueError:
                continue
    return pids


def quit_captive_assistant(
    runner: Runner = _run,
    kill: Callable[[int, int], None] = os.kill,
) -> bool:
    """关掉 macOS 自带的门户登录窗口。只有它正在运行时才需要关。

    等价于用户手动关闭那个弹窗；关闭后系统会立即重新检测校园网登录状态。
    """
    pids = captive_assistant_pids(runner)
    for pid in pids:
        try:
            kill(pid, signal.SIGTERM)
        except OSError:
            continue
    return bool(pids)


class _Service(NamedTuple):
    name: str
    port: str
    device: str
    disabled: bool


_Order = tuple[_Service, ...]
_EN = re.compile(r"en[0-9]+")


def _service_order(text: str | None) -> _Order:
    """必须能无损提交整个列表。保留无 Device 的 VPN、禁用项及非活动服务。"""
    lines = [line.strip() for line in (text or "").splitlines() if line.strip()]
    if lines and lines[0].startswith("An asterisk (*) denotes"):
        lines.pop(0)
    if not lines or len(lines) % 2:
        return ()
    services = []
    names = set()
    numbered = 0
    for i in range(0, len(lines), 2):
        header = re.fullmatch(r"\(([0-9]+|\*)\)\s+(.+)", lines[i])
        detail = re.fullmatch(r"\(Hardware Port:\s*(.*),\s*Device:\s*([^()]*)\)", lines[i + 1])
        if not header or not detail:
            return ()
        number, name = header.groups()
        # 禁用项有的标作 (*)，有的占用一个序号；缺行时不要提交残缺列表。
        if number != "*":
            numbered += 1
            if number not in (str(len(services) + 1), str(numbered)):
                return ()
        disabled = number == "*" or name.startswith("*")
        if name.startswith("*"):
            name = name[1:].lstrip()
        if not name or name.startswith(("-", "*")) or name.casefold() in names:
            return ()
        names.add(name.casefold())
        port, device = detail.groups()
        services.append(_Service(name, port.strip(), device.strip(), disabled))
    return tuple(services)


def _managed_pair(order: _Order, target: str, other: str) -> bool:
    if target == other or not _EN.fullmatch(target) or not _EN.fullmatch(other):
        return False
    pair = [s for s in order if s.device in (target, other)]
    if len(pair) != 2 or pair[0].device == pair[1].device or any(s.disabled for s in pair):
        return False
    # enN 也可能是手机共享；只认硬件端口，不按用户可改的服务名猜测。
    ports = [s.port.casefold() for s in pair if s.port.casefold() not in ("wi-fi", "airport")]
    return (len(ports) == 1 and not re.search(r"iphone|ipad|tether|rndis", ports[0])
            and bool(re.search(r"ethernet|\blan\b|gbe\b", ports[0])))


class _Change(NamedTuple):
    before: _Order
    after: _Order
    record: dict[str, str]
    restore: bool


def _record(original: _Order, promoted: str, displaced: str) -> dict[str, str]:
    # 只保存设备和原始完整快照的指纹。恢复时从实况反交换两项并验算；
    # 即使记录损坏，也绝不把文件里的服务名称交给 networksetup。
    digest = hashlib.sha256(json.dumps(original).encode()).hexdigest()
    return {"original": digest, "promoted": promoted, "displaced": displaced}


class _UnsafeOrder(Exception):
    pass


class SystemRoutes:
    """只在调用方已确认暂停 VPN、验证目标链路之后，才可调用 select。

    path 是独立的交换记录；None 仅在此实例内记忆。绝不提升到列表首位，
    只交换两个已知服务的槽位。实况与上次写入不符时保留记录，重启也不覆盖用户调整。
    """

    def __init__(self, path: Path | None, *, runner: Runner = _run, platform: str | None = None):
        self._mac = (platform or sys.platform) == "darwin"
        self._runner = runner
        self._path = path
        self._memory: dict[str, str] | None = None
        self._observed: _Order = ()
        self._retry_after = 0.0

    def _interfaces(self) -> list[str]:
        text = _output(self._runner, ["scutil", "--nwi"]) or ""
        lines = re.findall(r"(?m)^[ \t]*Network interfaces:[ \t]*(.*)$", text)
        devices = lines[0].split() if len(lines) == 1 else []
        return devices if all(re.fullmatch(r"[a-zA-Z][a-zA-Z0-9.]*[0-9]", d) for d in devices) else []

    def _primary(self, *, allow_tunnel: bool) -> str | None:
        if not self._mac:
            return None
        fields = _global_ipv4(self._runner)
        if fields is None:
            return None
        device = fields.get("PrimaryInterface", "")
        if not device and not fields.get("Router") and not fields.get("PrimaryService"):
            return ""
        if _EN.fullmatch(device):
            return device
        if allow_tunnel and re.fullmatch(r"utun[0-9]+", device):
            return next((d for d in self._interfaces() if _EN.fullmatch(d)), None)
        return None

    def primary(self) -> str | None:
        """物理出口；VPN 下仅作提示。空串表示无默认网络，None 表示未知。"""
        return self._primary(allow_tunnel=True)

    def _order(self) -> _Order:
        return _service_order(_output(self._runner, ["networksetup", "-listnetworkserviceorder"]))

    def _saved(self) -> dict[str, str] | None:
        if self._path is None:
            return self._memory
        try:
            data = json.loads(self._path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return None
        if (not isinstance(data, dict) or set(data) != {"original", "promoted", "displaced"}
                or not all(isinstance(v, str) for v in data.values())):
            raise _UnsafeOrder("网络服务顺序记录异常，已跳过调整")
        return data

    def _remember(self, record: dict[str, str]) -> None:
        if self._path is None:
            self._memory = record
            return
        self._path.parent.mkdir(parents=True, exist_ok=True)
        # 先独占创建并落盘，再改变系统。中途退出留下的残缺记录也会阻止覆盖。
        with self._path.open("x", encoding="utf-8") as stream:
            json.dump(record, stream)
            stream.flush()
            os.fsync(stream.fileno())

    def _forget(self, record: dict[str, str]) -> None:
        if self._saved() != record:
            raise _UnsafeOrder("网络服务顺序记录已改变，请检查系统设置")
        if self._path is not None:
            self._path.unlink()
        self._memory = None

    def _plan(self, target: str, other: str, current: str) -> _Change | None:
        saved = self._saved()
        missing_peer = not other
        if saved:
            devices = (saved["promoted"], saved["displaced"])
            if target not in devices:
                return None
            if not other:
                other = devices[1] if target == devices[0] else devices[0]
            if {target, other} != set(devices):
                return None
        elif current == target or not other:
            return None
        if current not in (target, other):
            return None
        order = self._order()
        if not _managed_pair(order, target, other):
            raise _UnsafeOrder("无法确认可用的有线和 Wi-Fi 服务，已跳过调整")
        if self._observed and self._observed != order:
            raise _UnsafeOrder("网络服务顺序已被外部修改，已跳过调整")
        self._observed = order
        names = [s.device for s in order]
        i, j = names.index(target), names.index(other)
        swapped = list(order)
        swapped[i], swapped[j] = swapped[j], swapped[i]
        after = tuple(swapped)
        if saved:
            first, second = (target, other) if i < j else (other, target)
            if saved != _record(after, first, second):
                raise _UnsafeOrder("网络服务已被外部修改，未覆盖当前设置")
            if i < j or missing_peer:
                # 仍在使用上次提升的目标，或调用方没给出可管理的另一接口：
                # 只有明确看到竞争接口离线才撤销，不能把用户的热点当成离线。
                active = self._interfaces()
                if current != target or target not in active or other in active:
                    return None
        elif i < j:
            return None  # 本来就排在前面，再写顺序也不能修好出口。
        if time.monotonic() < self._retry_after:
            raise _UnsafeOrder("上次调整网络服务顺序失败，暂不重复调整")
        return _Change(order, after, saved or _record(order, target, other), bool(saved))

    def needs_change(self, target: str, other: str) -> bool:
        """只读预判；允许用 VPN 下的物理出口提示，真正调整前另行核实。"""
        current = self.primary()
        if not current or not _EN.fullmatch(target):
            return False
        try:
            return self._plan(target, other, current) is not None
        except (OSError, ValueError, _UnsafeOrder):
            return False

    def _set_order(self, order: _Order) -> bool:
        args = ["networksetup", "-ordernetworkservices", *(s.name for s in order)]
        # networksetup 可能只在标准输出报告失败，却返回 0；正常写入无输出。
        text = _output(self._runner, args)
        return text is not None and not text.strip()

    def _apply(self, change: _Change, target: str, sleeper: Callable[[float], bool | None]) -> str:
        before, after, record, restore = change
        if not restore:
            self._remember(record)
        if self._saved() != record:
            raise _UnsafeOrder("网络服务顺序记录已改变，取消本次调整")
        # 查询列表和写入记录期间，系统可能已自行切换，或用户接入了其他出口。
        current = self._primary(allow_tunnel=False)
        if self._order() != before:
            if not restore:  # 尚未发命令，不能把碰巧相同的手动调整认领为自己的。
                self._forget(record)
            raise _UnsafeOrder("网络服务顺序已改变，取消本次调整")
        if not restore and current != record["displaced"]:
            self._forget(record)
            return "" if current == target else "默认出口已变化，取消本次调整"
        if current not in (record["displaced"], record["promoted"]):
            return "默认出口已变化，取消本次调整"
        applied = self._set_order(after)
        verified = False
        if applied:
            for attempt in range(5):
                if attempt and sleeper(0.5) is True:  # Event.wait 被停止信号唤醒，按未验证回滚。
                    break
                if self._primary(allow_tunnel=False) == target:
                    verified = True
                    break
        actual = self._order()
        if self._saved() != record:
            raise _UnsafeOrder("网络服务顺序记录已改变，未继续调整")
        if verified and actual == after:
            self._observed = after
            if restore:
                self._forget(record)
            return ""

        # 即使超时或返回非零，命令也可能已生效。只撤销本次完整写入，不碰第三种顺序。
        self._retry_after = time.monotonic() + 300
        if actual == after:
            self._set_order(before)
            actual = self._order()
        if actual != before:
            return "无法安全恢复网络服务顺序，请检查系统设置"
        if not restore:
            self._forget(record)
        if not applied:
            return "无法调整网络服务顺序，请检查系统权限"
        return "未能确认目标出口，已保留原网络服务顺序"

    def select(
        self, target: str, other: str, *, sleeper: Callable[[float], bool | None] = time.sleep,
    ) -> str:
        """暂停 VPN 后核实出口，必要时临时交换或恢复。空串表示成功或不支持。"""
        if not self._mac:
            return ""
        if not _EN.fullmatch(target):
            return "无法确认目标网络接口"
        try:
            current = self._primary(allow_tunnel=False)
            if current and current == other and current != target:
                # DHCP / VPN 退出后 configd 可能正自行切换，先给它一次收敛机会。
                if sleeper(0.5) is True:
                    return "已取消网络服务顺序调整"
                current = self._primary(allow_tunnel=False)
            if not current:
                return "无法确认 macOS 默认物理出口，未调整网络服务顺序"
            change = self._plan(target, other, current)
            if not change:
                return "" if current == target else "macOS 默认出口不是目标接口，未调整网络服务顺序"
            return self._apply(change, target, sleeper)
        except _UnsafeOrder as exc:
            return str(exc)
        except (OSError, ValueError):
            return "无法读写网络服务顺序记录，请检查文件及权限"
