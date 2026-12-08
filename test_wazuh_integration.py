# test_wazuh_integration.py
"""
Tests for integrations/custom-sentinelhub, the script the Wazuh manager
runs for each alert.
"""

import contextlib
import importlib.machinery
import importlib.util
import io
import json
import os
import subprocess
import sys
import unittest
from unittest import mock

from test_wazuh_response import WazuhAwsTestCase, policy_with

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "integrations", "custom-sentinelhub")


def load_script(home, policy):
    """Import the script (it has no .py extension) with its two settings."""
    loader = importlib.machinery.SourceFileLoader("custom_sentinelhub", SCRIPT)
    module = importlib.util.module_from_spec(
        importlib.util.spec_from_loader(loader.name, loader))
    environment = {"SENTINELHUB_HOME": home, "SENTINELHUB_WAZUH_POLICY": policy}
    with mock.patch.dict(os.environ, environment):
        loader.exec_module(module)
    return module


class TestIntegrationScriptFile(unittest.TestCase):
    """Things wazuh-integratord needs from the file itself."""

    def test_name_and_interpreter_line(self):
        # The manager only runs custom integrations whose name starts with
        # "custom-", and it executes the file directly.
        self.assertTrue(os.path.basename(SCRIPT).startswith("custom-"))
        with open(SCRIPT, "rb") as handle:
            content = handle.read()
        self.assertTrue(content.startswith(b"#!/usr/bin/env python3\n"))
        # A carriage return after the interpreter name stops Linux from
        # finding it; .gitattributes keeps this file on LF everywhere.
        self.assertNotIn(b"\r", content)

    def test_defaults(self):
        with mock.patch.dict(os.environ):
            os.environ.pop("SENTINELHUB_HOME", None)
            os.environ.pop("SENTINELHUB_WAZUH_POLICY", None)
            loader = importlib.machinery.SourceFileLoader("custom_sentinelhub_defaults", SCRIPT)
            module = importlib.util.module_from_spec(
                importlib.util.spec_from_loader(loader.name, loader))
            loader.exec_module(module)
        self.assertEqual(module.SENTINELHUB_HOME, "/opt/sentinelhub")
        self.assertEqual(module.SENTINELHUB_WAZUH_POLICY,
                         "/var/ossec/etc/sentinelhub-policy.json")

    def test_usage_error_when_run_without_an_alert(self):
        result = subprocess.run([sys.executable, SCRIPT], capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn("usage: custom-sentinelhub", result.stderr)

    def test_sentinelhub_not_installed_where_expected(self):
        environment = dict(os.environ, SENTINELHUB_HOME=os.path.join(HERE, "no-such-dir"))
        # -S -E -I style isolation is not used on purpose: the script must
        # fail cleanly with a normal interpreter too.
        result = subprocess.run([sys.executable, SCRIPT, "alert.json"], cwd=os.path.dirname(HERE),
                                env=environment, capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn("cannot load SentinelHub", result.stderr)

    def test_bad_alert_file_exits_with_error(self):
        environment = dict(os.environ, SENTINELHUB_HOME=HERE,
                           SENTINELHUB_WAZUH_POLICY=os.path.join(HERE, "wazuh-policy.example.json"))
        result = subprocess.run([sys.executable, SCRIPT, os.path.join(HERE, "README.md")],
                                env=environment, capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn("not valid JSON", result.stderr)


class TestIntegrationScript(WazuhAwsTestCase):
    """Run the script the way wazuh-integratord does, against mocked AWS."""

    def setUp(self):
        super().setUp()
        data = policy_with()
        data["aws"]["sns_topic_arn"] = self.topic_arn
        self.policy_path = self.write("policy.json", data)
        self.alert_path = self.write("alert.json", self.alert().raw)

    def write(self, name, data):
        path = os.path.join(self.workdir, name)
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(data, handle)
        return path

    def call(self, script, *arguments):
        output = io.StringIO()
        with mock.patch("sys.argv", ["custom-sentinelhub", *arguments]), \
                contextlib.redirect_stdout(output):
            return script.main(), output.getvalue()

    def test_alert_is_processed(self):
        script = load_script(HERE, self.policy_path)
        # integratord passes: alert file, api key, hook url and, depending
        # on the version, further arguments. Only the first one matters.
        code, output = self.call(script, self.alert_path, "", "", "debug")
        self.assertEqual(code, 0)
        report = json.loads(output)
        self.assertEqual(report["actions"]["isolate"]["status"], "done")
        self.assertIsolated()
        ((subject, _),) = self.notifications()
        self.assertIn("CVE-2024-3094", subject)

    def test_failed_action_is_reported_through_the_exit_code(self):
        data = self.alert().raw
        del data["agent"]["labels"]
        script = load_script(HERE, self.policy_path)
        code, _ = self.call(script, self.write("unmapped.json", data))
        self.assertEqual(code, 1)
        self.assertNotIsolated()

    def test_missing_policy_file(self):
        script = load_script(HERE, os.path.join(self.workdir, "missing.json"))
        code, _ = self.call(script, self.alert_path)
        self.assertEqual(code, 1)
        self.assertNotIsolated()


if __name__ == "__main__":
    unittest.main()
