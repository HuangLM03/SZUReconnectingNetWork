import os
import subprocess
import unittest
from unittest.mock import patch

import szu_guardian.system_network as system_network
import szu_guardian.vpn as vpn
import szu_guardian.wifi as wifi


# 2026-12-01：一个用例忘记替换「关闭 Shadowrocket」，运行测试时真的关掉了
# 用户正在使用的 VPN。这些护栏保证同样的事不可能再发生。
UNDER_PYTEST = {"PYTEST_CURRENT_TEST": "tests/test_safety.py::guard"}


class RealCommandsAreRefusedDuringTests(unittest.TestCase):
    def test_mutating_system_commands_never_reach_the_real_system(self):
        cases = (
            (vpn._default_runner, ["scutil", "--nc", "stop", "9D477E6C"]),
            (vpn._default_runner, ["scutil", "--nc", "start", "9D477E6C"]),
            (system_network._run, ["ps", "-axo", "pid=,comm="]),
            (wifi._default_runner, ["networksetup", "-setairportpower", "en0", "off"]),
            (wifi._default_runner, ["networksetup", "-setairportnetwork", "en0", "SZU_WLAN"]),
            (wifi._default_runner, ["netsh", "wlan", "connect", "name=SZU_WLAN"]),
        )
        with patch.dict(os.environ, UNDER_PYTEST), patch("subprocess.run") as run:
            for runner, args in cases:
                with self.subTest(args=args):
                    with self.assertRaises(RuntimeError):
                        runner(args)
            run.assert_not_called()

    def test_guard_is_inactive_outside_test_runs(self):
        # 护栏只在 pytest 运行测试期间生效，守护进程本身不受影响。
        with patch.dict(os.environ), patch("subprocess.run") as run:
            os.environ.pop("PYTEST_CURRENT_TEST", None)
            run.return_value = subprocess.CompletedProcess([], 0, "", "")
            vpn._default_runner(["scutil", "--nc", "list"])
        run.assert_called_once()


if __name__ == "__main__":
    unittest.main()
