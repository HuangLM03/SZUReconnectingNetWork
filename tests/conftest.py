"""测试套件的安全护栏。

任何测试都不得触碰真实的 VPN、Wi-Fi 或系统代理。监控代码在函数内部延迟导入
这些入口，这里默认把它们换成「一调用就失败」的桩；需要验证这些路径的用例必须
自己 patch 成可控的假实现（内层 patch 会覆盖这里）。

2026-12-01 曾有一个用例忘记替换「关闭 Shadowrocket」，导致运行测试时真的关掉了
用户正在使用的 VPN。各模块的默认命令执行函数另有一道底层拦截（见 safety.py）。
"""

from unittest.mock import patch

import pytest


REAL_WORLD_ENTRY_POINTS = (
    "szu_guardian.vpn.stop_shadowrocket",
    "szu_guardian.vpn.start_shadowrocket",
    "szu_guardian.system_network.quit_captive_assistant",
    "szu_guardian.wifi.reset_wifi_interface",
    "szu_guardian.wifi.recover_wifi",
    "szu_guardian.wired.reset_wired_interface",
    "szu_guardian.wired.recover_wired_link",
)

# 这些函数只读，不会改变网络状态；但结果依赖本机网卡（比如插着校园网线时
# 监控会分派到有线分支），不拦会让测试在不同机器上跑出不同结论。
MACHINE_DEPENDENT_ENTRY_POINTS = (
    "szu_guardian.wired.managed_wired_link",
)


@pytest.fixture(autouse=True)
def _block_real_world_side_effects():
    def refuse(target, reason):
        def side_effect(*_args, **_kwargs):
            raise AssertionError(f"测试没有模拟 {target}；{reason}，必须 patch 成假实现")

        return side_effect

    patches = [
        patch(target, side_effect=refuse(target, "该操作会改变真实网络状态"))
        for target in REAL_WORLD_ENTRY_POINTS
    ] + [
        patch(target, side_effect=refuse(target, "其真实结果依赖本机网卡状态"))
        for target in MACHINE_DEPENDENT_ENTRY_POINTS
    ]
    for patcher in patches:
        patcher.start()
    try:
        yield
    finally:
        for patcher in reversed(patches):
            patcher.stop()
