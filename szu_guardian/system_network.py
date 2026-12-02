"""读取并修复 macOS 对「当前是否有可用网络」的认定。

脚本登录校园门户不会通知 macOS 自带的门户登录窗口（Captive Network
Assistant）。它仍在等人于弹窗里登录，期间把物理网卡降级为「不作默认网络」：
系统没有默认路由和解析器，应用上不了网，VPN 也无法开启（系统回复
No network available）。关掉这个窗口或让链路重新关联，都会让它重新检测。
"""

from __future__ import annotations

import os
import signal
import socket
import subprocess
from typing import Callable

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
    return subprocess.run(args, input=input, capture_output=True, text=True, timeout=8)


def _configured_router(runner: Runner) -> str | None:
    """configd 选出的默认网络网关。

    返回 None 表示查询失败、无法判断；空串表示系统确实没有默认网络。
    """
    try:
        result = runner(["scutil"], input="show State:/Network/Global/IPv4\n")
    except (OSError, subprocess.SubprocessError):
        return None
    if result.returncode != 0 or "<dictionary>" not in result.stdout:
        return None
    for line in result.stdout.splitlines():
        key, separator, value = line.partition(":")
        if separator and key.strip() == "Router":
            return value.strip()
    return ""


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
