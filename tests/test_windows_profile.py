import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
import xml.etree.ElementTree as ET

from scripts.windows_profile import GOOGLE, fresh_profile, rule, stage


class ProfileTests(unittest.TestCase):
    def test_single_domain_rule_covers_browser_and_app(self):
        p = fresh_profile()
        stage(p, "Google + Antigravity", GOOGLE, "127.0.0.1", 7897,
              ["verge-mihomo.exe", "Test Proxy.exe"])
        rules = list(p.find("RuleList"))
        self.assertEqual([r.findtext("Name") for r in rules],
                         ["Proxifier upstream direct", "Localhost", "Google + Antigravity", "Default"])
        self.assertIn('"Test Proxy.exe"', rules[0].findtext("Applications"))
        self.assertIsNone(rules[2].find("Applications"))
        targets = rules[2].findtext("Targets").split("; ")
        for domain in ("*.antigravity.google", "*.google.com", "*.googleapis.com", "gstatic.com"):
            self.assertIn(domain, targets)
        self.assertEqual(rules[-1].find("Action").get("type"), "Direct")
        self.assertEqual(p.findtext("./ProxyList/Proxy/Port"), "7897")

    def test_only_explicitly_selected_rules_are_replaced(self):
        p = fresh_profile()
        rs = p.find("RuleList")
        rs.insert(1, rule("Keep", "Block", targets="elsewhere.example"))
        rs.insert(2, rule("Old App", "Proxy", apps="Antigravity.exe", proxy="100"))
        rs.insert(3, rule("Old Google", "Direct", targets="google.com"))
        rs[-1].find("Action").set("type", "Block")
        stage(p, "Combined", ["google.com", "GOOGLE.COM."], "localhost", 1080,
              replace=["Old App", "Old Google"])
        self.assertEqual([r.findtext("Name") for r in rs], ["Localhost", "Keep", "Combined", "Default"])
        self.assertEqual(rs[1].find("Action").get("type"), "Block")
        self.assertEqual(rs[-1].find("Action").get("type"), "Block")
        self.assertEqual(rs[2].findtext("Targets"), "google.com; *.google.com")

    def test_existing_proxy_is_reused(self):
        p = fresh_profile()
        stage(p, "First", ["google.com"], "localhost", 1080)
        stage(p, "Second", ["antigravity.google"], "localhost", 1080)
        self.assertEqual(len(p.find("ProxyList")), 1)
        self.assertEqual(len(set(p.findall("./RuleList/Rule/Action")[i].text
                                 for i in (1, 2))), 1)

    def test_reject_protected_or_invalid_inputs(self):
        for args in (
            {"replace": ["Default"]}, {"replace": ["missing"]},
            {"upstream_apps": [r"C:\tools\clash.exe"]},
        ):
            with self.assertRaises(ValueError):
                stage(fresh_profile(), "Combined", ["google.com"], "localhost", 1080, **args)
        with self.assertRaises(ValueError):
            stage(fresh_profile(), "Combined", ["https://google.com/"], "localhost", 1080)
        p = fresh_profile()
        p.set("platform", "Mac")
        with self.assertRaises(ValueError):
            stage(p, "Combined", ["google.com"], "localhost", 1080)

    def test_cli_combines_google_openai_and_github_presets(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, "new.ppx")
            command = [sys.executable, "scripts/windows_profile.py", "--output", str(p),
                       "--preset", "google-antigravity", "--preset", "openai", "--preset", "github", "--port", "7897"]
            subprocess.run(command, check=True, capture_output=True)
            rules = ET.parse(p).findall("./RuleList/Rule[Action]")
            proxy = [r for r in rules if r.find("Action").get("type") == "Proxy"]
            self.assertEqual(len(proxy), 1)
            self.assertIsNone(proxy[0].find("Applications"))
            targets = proxy[0].findtext("Targets").split("; ")
            for domain in ("*.chatgpt.com", "*.openai.com", "*.oaiusercontent.com", "*.antigravity.google"):
                self.assertIn(domain, targets)
            for domain in ("github.com", "*.githubusercontent.com", "*.githubcopilot.com",
                           "*.ghcr.io", "npmregistryv2prod.blob.core.windows.net"):
                self.assertIn(domain, targets)
            self.assertNotIn("*.auth0.com", targets)
            self.assertNotIn("*.windows.net", targets)
            self.assertNotIn("*.npmregistryv2prod.blob.core.windows.net", targets)

    def test_cli_stages_and_never_overwrites(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, "new.ppx")
            command = [sys.executable, "scripts/windows_profile.py", "--output", str(p),
                       "--domain", "google.com", "--port", "7897"]
            subprocess.run(command, check=True, capture_output=True)
            old = p.read_bytes()
            self.assertEqual(ET.parse(p).getroot().get("version"), "102")
            result = subprocess.run(command, capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(old, p.read_bytes())


if __name__ == "__main__":
    unittest.main()
