import subprocess
import unittest
from unittest.mock import Mock, call, patch

from szu_guardian.vpn import (
    SHADOWROCKET_BUNDLE_ID,
    find_shadowrocket_service,
    start_shadowrocket,
    stop_shadowrocket,
)


SERVICE_ID = "9D477E6C-E28C-4F53-ACDC-8F6122F4266A"
OTHER_ID = "12345678-ABCD-ABCD-ABCD-0123456789AB"


def completed(returncode=0, stdout="", stderr=""):
    return subprocess.CompletedProcess([], returncode, stdout, stderr)


def service_list(connected=True, bundle=SHADOWROCKET_BUNDLE_ID, *, state="", service_id=SERVICE_ID):
    state = state or ("Connected" if connected else "Disconnected")
    return (
        "Available network connection services in the current set:\n"
        f'* ({state}) {service_id} VPN ({bundle}) "Shadowrocket" [VPN:{bundle}]\n'
    )


class FakeVpn:
    """用内存状态模拟 scutil：stop/start 成功时才切换连接状态。"""

    def __init__(self, *, connected=True, stop_code=0, start_code=0, present=True, list_code=0):
        self.connected = connected
        self.present = present
        self.list_code = list_code
        self.stop_code = stop_code
        self.start_code = start_code
        self.commands = []

    def __call__(self, args):
        self.commands.append(args)
        if args[:3] == ["scutil", "--nc", "list"]:
            return completed(
                self.list_code,
                stdout=service_list(self.connected) if self.present else "",
            )
        if args[:3] == ["scutil", "--nc", "stop"]:
            if self.stop_code == 0:
                self.connected = False
            return completed(self.stop_code, stderr="stop failed")
        if args[:3] == ["scutil", "--nc", "start"]:
            if self.start_code == 0:
                self.connected = True
            return completed(self.start_code, stderr="start failed")
        raise AssertionError(f"unexpected command: {args}")

    def actions(self):
        return [call[2] for call in self.commands if call[2] != "list"]


def run(action, vpn):
    return action(runner=vpn, sleeper=lambda _: None, platform="darwin")


class VpnServiceTests(unittest.TestCase):
    def test_finds_only_shadowrocket_service_and_its_state(self):
        self.assertTrue(find_shadowrocket_service(FakeVpn(connected=True)).connected)
        self.assertFalse(find_shadowrocket_service(FakeVpn(connected=False)).connected)
        self.assertIsNone(find_shadowrocket_service(FakeVpn(present=False)))
        self.assertIsNone(find_shadowrocket_service(FakeVpn(list_code=1)))

    def test_list_failure_is_not_mistaken_for_a_missing_service(self):
        # scutil --nc list 失败时不能当成「没有 Shadowrocket」而放心地什么都不做。
        vpn = FakeVpn(list_code=1)
        self.assertFalse(run(stop_shadowrocket, vpn).ok)
        self.assertEqual(vpn.actions(), [])


class StopTests(unittest.TestCase):
    def test_stop_confirms_tunnel_exit(self):
        vpn = FakeVpn(connected=True)
        result = run(stop_shadowrocket, vpn)
        self.assertTrue(result.ok)
        self.assertTrue(result.changed)
        self.assertEqual(vpn.actions(), ["stop"])
        self.assertFalse(vpn.connected)

    def test_already_disconnected_means_nothing_to_restore(self):
        vpn = FakeVpn(connected=False)
        result = run(stop_shadowrocket, vpn)
        self.assertTrue(result.ok)
        self.assertFalse(result.changed)  # 不是守护关的，之后不欠一次恢复
        self.assertEqual(vpn.actions(), [])

    def test_rejected_stop_is_failure_and_never_reported_as_changed(self):
        vpn = FakeVpn(stop_code=1)
        result = run(stop_shadowrocket, vpn)
        self.assertFalse(result.ok)
        self.assertFalse(result.changed)
        self.assertTrue(vpn.connected)

    def test_accepted_stop_without_confirmation_still_owes_a_restore(self):
        # 停止命令已被系统接受：隧道可能正在退出，必须记为「欠一次恢复」。
        vpn = FakeVpn()
        with patch("szu_guardian.vpn._wait_for_connection_state", return_value=False):
            result = run(stop_shadowrocket, vpn)
        self.assertFalse(result.ok)
        self.assertTrue(result.changed)
        self.assertEqual(result.service_id, SERVICE_ID)

    def test_indeterminate_initial_state_is_not_disconnected(self):
        for state in ("Connecting", "Disconnecting", "Unknown", "Suspended"):
            with self.subTest(state=state):
                vpn = Mock(return_value=completed(stdout=service_list(state=state)))
                result = run(stop_shadowrocket, vpn)
                self.assertFalse(result.ok)
                self.assertFalse(result.changed)
                vpn.assert_called_once_with(["scutil", "--nc", "list"])

    def test_only_positive_confirmation_of_original_profile_counts(self):
        for last in (
            completed(stdout=service_list(state="Connecting")),
            completed(stdout=service_list(state="Disconnecting")),
            completed(stdout=service_list(state="Unknown")),
            completed(stdout=service_list(False, service_id=OTHER_ID)),
            completed(stdout=service_list(False, bundle="com.example.other")),
            completed(),
            completed(1, stdout=service_list(False)),
            subprocess.TimeoutExpired("scutil", 1),
            OSError("list failed"),
        ):
            with self.subTest(last=last):
                vpn = Mock(side_effect=[completed(stdout=service_list()), completed()] + [last] * 10)
                result = run(stop_shadowrocket, vpn)
                self.assertFalse(result.ok)
                self.assertTrue(result.changed)
                self.assertEqual(result.service_id, SERVICE_ID)

    def test_poll_allows_transition_before_confirmed_disconnect(self):
        vpn = Mock(side_effect=[
            completed(stdout=service_list()), completed(),
            completed(stdout=service_list(state="Disconnecting")),
            completed(stdout=service_list(False)),
        ])
        result = run(stop_shadowrocket, vpn)
        self.assertTrue(result.ok)
        self.assertTrue(result.changed)
        self.assertEqual(vpn.call_count, 4)

    def test_status_query_failure_never_confirms_tunnel_exit(self):
        from szu_guardian.vpn import _wait_for_connection_state

        vpn = FakeVpn(list_code=1)
        with patch("szu_guardian.vpn.time.monotonic", side_effect=[0, 0, 2]):
            confirmed = _wait_for_connection_state(
                SERVICE_ID, False, runner=vpn, sleeper=lambda _: None, timeout=1
            )
        self.assertFalse(confirmed)


class StartTests(unittest.TestCase):
    def test_restore_uses_original_profile_even_if_another_is_connected(self):
        other = service_list(service_id=OTHER_ID)
        vpn = Mock(side_effect=[
            completed(stdout=other + service_list(False)), completed(),
            completed(stdout=other + service_list(False)),
            completed(stdout=other + service_list()),
        ])
        result = start_shadowrocket(
            service_id=SERVICE_ID, runner=vpn, platform="darwin", sleeper=lambda _: None
        )
        self.assertTrue(result.ok)
        self.assertEqual(result.service_id, SERVICE_ID)
        self.assertEqual(vpn.call_args_list[1], call(["scutil", "--nc", "start", SERVICE_ID]))
        self.assertEqual(vpn.call_count, 4)

    def test_missing_original_profile_never_starts_another(self):
        output = service_list(False, service_id=OTHER_ID) + service_list(False, bundle="other")
        vpn = Mock(return_value=completed(stdout=output))
        result = start_shadowrocket(service_id=SERVICE_ID, runner=vpn, platform="darwin")
        self.assertFalse(result.ok)
        self.assertEqual(result.service_id, SERVICE_ID)
        vpn.assert_called_once_with(["scutil", "--nc", "list"])

    def test_start_poll_error_is_not_success(self):
        vpn = Mock(side_effect=[completed(stdout=service_list(False)), completed(), OSError()])
        result = run(start_shadowrocket, vpn)
        self.assertFalse(result.ok)
        self.assertFalse(result.changed)
        self.assertEqual(result.service_id, SERVICE_ID)

    def test_start_confirms_tunnel_is_connected(self):
        vpn = FakeVpn(connected=False)
        result = run(start_shadowrocket, vpn)
        self.assertTrue(result.ok)
        self.assertTrue(result.changed)
        self.assertEqual(vpn.actions(), ["start"])
        self.assertTrue(vpn.connected)

    def test_already_connected_needs_no_command(self):
        vpn = FakeVpn(connected=True)
        result = run(start_shadowrocket, vpn)
        self.assertTrue(result.ok)
        self.assertFalse(result.changed)
        self.assertEqual(vpn.actions(), [])

    def test_rejected_start_tells_user_to_reconnect_manually(self):
        vpn = FakeVpn(connected=False, start_code=1)
        result = run(start_shadowrocket, vpn)
        self.assertFalse(result.ok)
        self.assertFalse(vpn.connected)
        self.assertIn("请手动打开", result.message)

    def test_unconfirmed_start_is_not_reported_as_success(self):
        vpn = FakeVpn(connected=False)
        with patch("szu_guardian.vpn._wait_for_connection_state", return_value=False):
            result = run(start_shadowrocket, vpn)
        self.assertFalse(result.ok)
        self.assertFalse(result.changed)
        self.assertIn("未确认连接", result.message)


class SafetyTests(unittest.TestCase):
    def test_other_vpn_services_are_never_controlled(self):
        calls = []

        def other_only(args):
            calls.append(args)
            return completed(stdout=service_list(bundle="com.example.other"))

        for action in (stop_shadowrocket, start_shadowrocket):
            result = action(runner=other_only, sleeper=lambda _: None, platform="darwin")
            self.assertFalse(result.ok)
            self.assertFalse(result.changed)
        self.assertTrue(calls)
        self.assertTrue(all(call[2] == "list" for call in calls))

    def test_non_macos_and_missing_service_are_safe_noops(self):
        vpn = FakeVpn()
        for action in (stop_shadowrocket, start_shadowrocket):
            result = action(runner=vpn, platform="win32")
            self.assertFalse(result.ok)
            self.assertFalse(result.changed)
        self.assertEqual(vpn.commands, [])

        missing = FakeVpn(present=False)
        for action in (stop_shadowrocket, start_shadowrocket):
            result = run(action, missing)
            self.assertFalse(result.ok)
            self.assertFalse(result.changed)
        self.assertEqual(missing.actions(), [])

    def test_action_runner_errors_do_not_create_restore_debt(self):
        for action in (stop_shadowrocket, start_shadowrocket):
            with self.subTest(action=action):
                vpn = Mock(side_effect=[
                    completed(stdout=service_list(action is stop_shadowrocket)),
                    subprocess.TimeoutExpired("scutil", 1),
                ])
                result = run(action, vpn)
                self.assertFalse(result.ok)
                self.assertFalse(result.changed)
                self.assertEqual(result.service_id, SERVICE_ID)

    def test_command_errors_are_returned_not_raised(self):
        def explode(_args):
            raise OSError("scutil missing")

        for action in (stop_shadowrocket, start_shadowrocket):
            result = action(runner=explode, platform="darwin")
            self.assertFalse(result.ok)
            self.assertFalse(result.changed)


if __name__ == "__main__":
    unittest.main()
