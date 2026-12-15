import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

from main import run_headless_check
from szu_guardian.connectivity import InternetStatus
from szu_guardian.models import AppConfig
from szu_guardian.network import ConnectionResult
from szu_guardian.recovery import Selection


class HeadlessEntryTests(unittest.TestCase):
    def setUp(self):
        self.store = Mock(path=Path("/not-used/config.json"))
        self.config = AppConfig(username="u", password="p", direct_mode=True)
        self.store.load.return_value = self.config

    def test_detect_uses_selector_readonly_and_names_actual_interface(self):
        output = io.StringIO()
        with patch("szu_guardian.recovery.LinkSelector") as factory, redirect_stdout(output):
            engine = factory.return_value
            engine.run.return_value = Selection(
                ConnectionResult(InternetStatus.ONLINE, "互联网连接正常"), "有线", "en6"
            )
            self.assertEqual(run_headless_check(self.store, detect_only=True), 0)
        engine.run.assert_called_once()
        self.assertTrue(engine.run.call_args.kwargs["readonly"])
        self.assertIs(engine.run.call_args.args[0], self.config)
        payload = json.loads(output.getvalue())
        self.assertEqual(payload["interface"], "en6")
        self.assertNotIn("password", payload)

    def test_check_runs_real_policy_not_raw_login(self):
        with patch("szu_guardian.recovery.LinkSelector") as factory, redirect_stdout(io.StringIO()):
            engine = factory.return_value
            engine.run.return_value = Selection(ConnectionResult(InternetStatus.UNKNOWN, "未知"))
            self.assertEqual(run_headless_check(self.store, detect_only=False), 1)
            self.assertFalse(engine.run.call_args.kwargs["readonly"])

    def test_missing_credentials_do_not_start_check(self):
        self.config.password = ""
        with patch("szu_guardian.recovery.LinkSelector") as factory, redirect_stderr(io.StringIO()):
            self.assertEqual(run_headless_check(self.store, detect_only=False), 2)
            factory.assert_not_called()
