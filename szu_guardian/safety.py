"""防止测试进程误改真实网络状态。

关闭 VPN、开关 Wi-Fi 这类命令只能由守护进程本人执行。所有真实命令都经由
各模块的默认执行函数发出，因此在那里统一拦截：pytest 运行测试期间一旦有
用例忘记注入假执行器，立即报错，而不是去动用户正在使用的网络。
"""

from __future__ import annotations

import os


def refuse_in_tests(action: str) -> None:
    """pytest 运行测试期间，拒绝执行会改变真实网络状态的系统命令。"""
    if "PYTEST_CURRENT_TEST" in os.environ:
        raise RuntimeError(f"测试期间拒绝执行真实操作：{action}")
