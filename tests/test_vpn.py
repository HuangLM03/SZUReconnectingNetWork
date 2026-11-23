import subprocess
import unittest
from unittest.mock import Mock, patch

from szu_guardian.vpn import (
    SHADOWROCKET_BUNDLE_ID,
    find_shadowrocket_service,
    restart_shadowrocket,
)


SERVICE_ID = "9D477E6C-E28C-4F53-ACDC-8F6122F4266A"


def completed(returncode=0, stdout="", stderr=""):
    return subprocess.CompletedProcess([], returncode, stdout, stderr)


def service_list(connected=True):
    state = "Connected" if connected else "Disconnected"
    return (
        "Available network connection services in the current set:\n"
        f"* ({state}) {SERVICE_ID} VPN ({SHADOWROCKET_BUNDLE_ID}) "
        '"Shadowrocket" [VPN:com.liguangming.Shadowrocket]\n'
    )


class FakeVpn:
    def __init__(self, *, stop_code=0, start_code=0, present=True, list_code=0):
        self.connected = True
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
                stderr="list failed",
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


class VpnServiceTests(unittest.TestCase):
    def test_finds_only_connected_shadowrocket_service(self):
        vpn = FakeVpn()
        service = find_shadowrocket_service(vpn)
        self.assertEqual(service.service_id, SERVICE_ID)
        self.assertTrue(service.connected)

    def test_restart_stops_and_starts_same_service(self):
        vpn = FakeVpn()
        result = restart_shadowrocket(runner=vpn, sleeper=lambda _: None, platform="darwin")

        self.assertTrue(result.restarted)
        actions = [call[2] for call in vpn.commands if call[2] != "list"]
        self.assertEqual(actions, ["stop", "start"])
        self.assertTrue(all(call[3] == SERVICE_ID for call in vpn.commands if call[2] != "list"))

    def test_stop_failure_never_issues_start(self):
        vpn = FakeVpn(stop_code=1)
        result = restart_shadowrocket(runner=vpn, sleeper=lambda _: None, platform="darwin")
        self.assertFalse(result.restarted)
        self.assertNotIn("start", [call[2] for call in vpn.commands])

    def test_start_failure_clearly_reports_vpn_is_stopped(self):
        vpn = FakeVpn(start_code=1)
        result = restart_shadowrocket(runner=vpn, sleeper=lambda _: None, platform="darwin")
        self.assertFalse(result.restarted)
        self.assertFalse(vpn.connected)
        self.assertIn("请手动打开连接", result.message)

    def test_unconfirmed_stop_does_not_start_over_old_tunnel(self):
        vpn = FakeVpn()
        with patch("szu_guardian.vpn._wait_for_connection_state", return_value=False):
            result = restart_shadowrocket(runner=vpn, sleeper=lambda _: None, platform="darwin")
        self.assertFalse(result.restarted)
        self.assertNotIn("start", [call[2] for call in vpn.commands])

    def test_status_query_failure_does_not_confirm_tunnel_exit(self):
        from szu_guardian.vpn import _wait_for_connection_state

        vpn = FakeVpn(list_code=1)
        with patch("szu_guardian.vpn.time.monotonic", side_effect=[0, 0, 2]):
            confirmed = _wait_for_connection_state(
                SERVICE_ID,
                False,
                runner=vpn,
                sleeper=lambda _: None,
                timeout=1,
            )
        self.assertFalse(confirmed)

    def test_unconfirmed_start_is_not_reported_as_success(self):
        vpn = FakeVpn()
        with patch(
            "szu_guardian.vpn._wait_for_connection_state",
            side_effect=[True, False],
        ):
            result = restart_shadowrocket(runner=vpn, sleeper=lambda _: None, platform="darwin")
        self.assertFalse(result.restarted)
        self.assertIn("未确认连接", result.message)

    def test_non_macos_and_missing_service_are_safe_noops(self):
        vpn = FakeVpn()
        self.assertFalse(restart_shadowrocket(runner=vpn, platform="win32").restarted)
        self.assertEqual(vpn.commands, [])

        missing = FakeVpn(present=False)
        result = restart_shadowrocket(runner=missing, platform="darwin")
        self.assertFalse(result.restarted)
        self.assertEqual(missing.commands, [["scutil", "--nc", "list"]])


if __name__ == "__main__":
    unittest.main()
