"""测试必须使用假网卡、假执行器和假 HTTP。护栏本身不能被 patch.stopall 撤销。"""

import os
import socket
import subprocess

import pytest
import requests


REAL_WORLD_ENTRY_POINTS = (
    "szu_guardian.vpn.stop_shadowrocket",
    "szu_guardian.vpn.start_shadowrocket",
    "szu_guardian.system_network.quit_captive_assistant",
    "szu_guardian.wifi.reset_wifi_interface",
    "szu_guardian.wifi.recover_wifi",
    "szu_guardian.wired.reset_wired_interface",
    "szu_guardian.wired.recover_wired_link",
)


@pytest.fixture(autouse=True)
def _block_real_world_side_effects(monkeypatch):
    attempts = []

    def refuse(target):
        def blocked(*_args, **_kwargs):
            attempts.append(target)
            raise AssertionError(f"测试必须模拟 {target}")

        return blocked

    for target in REAL_WORLD_ENTRY_POINTS:
        monkeypatch.setattr(target, refuse(target))
    # 也拦截绕过模块入口的调用（如新建真实 NetworkClient 或调用 launchctl）。
    for owner, name in (
        (subprocess, "Popen"), (os, "kill"), (socket, "getaddrinfo"),
        (socket.socket, "connect"), (socket.socket, "connect_ex"),
        (socket.socket, "sendto"), (requests.Session, "send"),
    ):
        monkeypatch.setattr(owner, name, refuse(name))
    yield
    # 即使被测代码捕获了异常，也不能把访问真实环境的测试误报为通过。
    assert not attempts, f"未模拟的真实操作：{attempts}"
