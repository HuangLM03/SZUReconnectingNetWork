import subprocess
import unittest
from unittest.mock import Mock, patch

import szu_guardian.system_network as system_network
# 这些单元测试全程注入假的命令执行器 / 信号函数，直接引用真函数来验证其逻辑；
# conftest 的全局护栏只拦截「通过模块属性调用、且没有注入假实现」的路径。
from szu_guardian.system_network import quit_captive_assistant


CAPTIVE = system_network.CAPTIVE_ASSISTANT
ROUTER_OUTPUT = (
    "<dictionary> {\n"
    "  PrimaryInterface : en0\n"
    "  PrimaryService : EE34F4F7-3111-4632-B6F6-5918F97BDDDA\n"
    "  Router : 172.28.160.1\n"
    "}\n"
)
NO_DEFAULT_OUTPUT = "<dictionary> {\n}\n"
PS_OUTPUT = (
    " 501 /usr/libexec/logd\n"
    f" 81851 {CAPTIVE}\n"
    " 81852 /Applications/Captive Network Assistant Helper.app/Contents/MacOS/Captive Network\n"
    f" 81853 {CAPTIVE}2\n"
)


def completed(returncode=0, stdout="", stderr=""):
    return subprocess.CompletedProcess([], returncode, stdout, stderr)


def scutil_reply(stdout):
    def runner(args, **kwargs):
        assert args == ["scutil"], args
        assert "State:/Network/Global/IPv4" in kwargs["input"]
        return completed(stdout=stdout)

    return runner


class FakeSocket:
    def __init__(self, reachable=True):
        self.reachable = reachable
        self.closed = False

    def connect(self, address):
        if not self.reachable:
            raise OSError(51, "Network is unreachable")

    def getsockname(self):
        return ("172.28.161.248", 0)

    def close(self):
        self.closed = True


def kernel_route(reachable=True):
    socket = FakeSocket(reachable)
    return patch.object(system_network.socket, "socket", return_value=socket), socket


class DefaultNetworkTests(unittest.TestCase):
    def test_configured_router_and_kernel_route_mean_default_network_exists(self):
        patcher, socket = kernel_route(reachable=True)
        with patcher:
            self.assertTrue(system_network.has_default_network(scutil_reply(ROUTER_OUTPUT)))
        self.assertTrue(socket.closed)

    def test_no_default_gateway_is_the_stuck_captive_state(self):
        # macOS 的门户登录窗口卡住时：物理网卡被降级，configd 选不出默认网络。
        with kernel_route(reachable=False)[0]:
            self.assertFalse(
                system_network.has_default_network(scutil_reply(NO_DEFAULT_OUTPUT))
            )

    def test_gateway_without_kernel_route_is_not_usable(self):
        with kernel_route(reachable=False)[0]:
            self.assertFalse(system_network.has_default_network(scutil_reply(ROUTER_OUTPUT)))

    def test_kernel_route_without_gateway_is_not_usable(self):
        with kernel_route(reachable=True)[0]:
            self.assertFalse(
                system_network.has_default_network(scutil_reply(NO_DEFAULT_OUTPUT))
            )

    def test_failed_query_is_unknown_not_stuck(self):
        # 查询失败不能被当成「系统卡住」而触发关闭窗口 / 重启链路。
        with kernel_route(reachable=True)[0]:
            self.assertTrue(
                system_network.has_default_network(lambda args, **_kw: completed(returncode=1))
            )
            self.assertTrue(system_network.has_default_network(scutil_reply("garbage")))

    def test_unexpected_error_is_unknown_not_stuck(self):
        def explode(args, **_kwargs):
            raise RuntimeError("scutil exploded")

        with kernel_route(reachable=True)[0]:
            self.assertTrue(system_network.has_default_network(explode))

    def test_scutil_itself_failing_is_unknown_not_stuck(self):
        with kernel_route(reachable=True)[0]:
            self.assertTrue(
                system_network.has_default_network(
                    lambda args, **_kw: (_ for _ in ()).throw(subprocess.TimeoutExpired("scutil", 8))
                )
            )


class CaptiveAssistantTests(unittest.TestCase):
    def test_only_the_exact_system_assistant_is_matched(self):
        def runner(args):
            assert args == ["ps", "-axo", "pid=,comm="], args
            return completed(stdout=PS_OUTPUT)

        self.assertEqual(system_network.captive_assistant_pids(runner), [81851])

    def test_listing_failure_means_nothing_to_close(self):
        self.assertEqual(
            system_network.captive_assistant_pids(lambda args: completed(returncode=1)), []
        )

    def test_quit_terminates_the_assistant_and_reports_it_was_running(self):
        kill = Mock()
        result = quit_captive_assistant(
            lambda args: completed(stdout=PS_OUTPUT), kill=kill
        )

        self.assertTrue(result)
        kill.assert_called_once_with(81851, system_network.signal.SIGTERM)

    def test_nothing_running_needs_no_signal(self):
        kill = Mock()
        result = quit_captive_assistant(
            lambda args: completed(stdout=" 501 /usr/libexec/logd\n"), kill=kill
        )

        self.assertFalse(result)
        kill.assert_not_called()

    def test_one_unkillable_process_does_not_stop_the_others(self):
        kill = Mock(side_effect=[OSError("gone"), None])
        stdout = PS_OUTPUT + f" 81854 {CAPTIVE}\n"
        result = quit_captive_assistant(
            lambda args: completed(stdout=stdout), kill=kill
        )

        self.assertTrue(result)
        self.assertEqual(kill.call_count, 2)


if __name__ == "__main__":
    unittest.main()
