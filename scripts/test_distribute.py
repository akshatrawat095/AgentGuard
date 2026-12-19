"""Offline release checks. No GitHub calls or package uploads."""
import unittest
from unittest.mock import patch

import distribute as d


class DistributionTests(unittest.TestCase):
    def test_tap_checksums_and_retry(self):
        text = '  version "0.1.3"\n'
        assets = {}
        for prefix, digit in (("macos-aarch64", "1"), ("cli-linux-x86_64", "2")):
            name = f"agentguard-{prefix}.tar.gz"
            assets[name] = "sha256:" + digit * 64
            text += f'    url "https://example.org/{name}"\n    sha256 "{"0"*64}"\n'
        updated = d.formula(text, "0.1.4", assets)
        self.assertIn('version "0.1.4"', updated)
        self.assertLess(updated.index("1"*64), updated.index("2"*64))
        self.assertEqual(updated, d.formula(updated, "0.1.4", assets))
        with self.assertRaises(ValueError):
            d.formula(updated, "0.1.3", assets)
        with self.assertRaises(ValueError):
            d.formula(text, "0.1.4", {})

    def test_windows_architectures(self):
        text = "PackageVersion: 0.1.3\nReleaseDate: 2026-12-01\nManifestType: installer\n"
        assets = {}
        for arch, suffix, digit in (("x64", "x86_64", "a"), ("arm64", "aarch64", "b")):
            name = f"agentguard-windows-{suffix}.zip"
            assets[name] = "sha256:" + digit * 64
            text += (f"- Architecture: {arch}\n  InstallerUrl: https://github.com/"
                     f"{d.PROJECT}/releases/download/v0.1.3/{name}\n  InstallerSha256: {'0'*64}\n")
        result = d.manifest(text, "0.1.3", "0.1.4", assets, "2026-12-14")
        self.assertNotIn("0.1.3", result)
        self.assertIn("ReleaseDate: 2026-12-14", result)
        self.assertLess(result.index("A"*64), result.index("B"*64))
        with self.assertRaises(ValueError):
            d.manifest(text.replace("arm64", "x64"), "0.1.3", "0.1.4", assets, "2026-12-14")

    @patch("distribute.api")
    def test_wait_for_initial_merge(self, api):
        api.return_value = {"merged": False}
        with self.assertRaises(SystemExit):
            d.winget("0.1.4", {}, "", True)
        api.assert_called_once_with(d.UPSTREAM, "pulls/506182")

    @patch("distribute.api")
    def test_duplicate_submission(self, api):
        api.side_effect = [{"merged": True}, [{"name": "0.1.3"}], [{"number": 123}]]
        d.winget("0.1.4", {}, "", True)
        self.assertEqual(api.call_count, 3)
        self.assertTrue(all(len(call.args) == 2 for call in api.call_args_list))

    @patch("distribute.read_file")
    @patch("distribute.api")
    def test_new_submission(self, api, read):
        read.return_value = ("sha", "PackageVersion: 0.1.3\n")
        api.side_effect = [
            {"merged": True}, [{"name": "0.1.3"}], [], [],
            {"sha": "parent", "commit": {"tree": {"sha": "tree"}}},
            {"sha": "updated"}, {"sha": "commit"}, {}, {"html_url": "test PR"},
        ]
        d.winget("0.1.4", {}, "2026-12-14", True)
        tree = api.call_args_list[5].kwargs["tree"]
        self.assertEqual(len(tree), 3)
        self.assertTrue(all("/0.1.4/" in f["path"] for f in tree))
        self.assertEqual(api.call_args.args, (d.UPSTREAM, "pulls", "POST"))
        self.assertEqual(api.call_args.kwargs["head"], d.OWNER + ":agentguard-0.1.4")
