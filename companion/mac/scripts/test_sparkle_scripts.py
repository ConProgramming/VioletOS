#!/usr/bin/env python3
"""Unit tests for companion/mac/scripts/sparkle_framework.py and generate_appcast.py."""
from __future__ import annotations

import base64
import json
import plistlib
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS_DIR))

import generate_appcast  # noqa: E402
import sparkle_framework  # noqa: E402


class SparkleScriptsTest(unittest.TestCase):
    def test_beta_is_explicit_and_stable_is_untagged(self) -> None:
        fields = dict(title="Violet", version="1.5", build="25", min_macos="15.0",
                      enclosure_url="https://downloads.tellviolet.com/mac/app.dmg",
                      ed_signature="test", length=10, pub_date="today")
        self.assertNotIn("sparkle:channel", generate_appcast.render_appcast_xml(**fields))
        self.assertIn("<sparkle:channel>beta</sparkle:channel>",
                      generate_appcast.render_appcast_xml(**fields, beta=True))

    def test_lockfile_valid(self) -> None:
        lock = sparkle_framework.load_lock()
        self.assertEqual(lock["version"], "2.10.1")
        self.assertEqual(len(lock["sha256"]), 64)
        self.assertEqual(lock["archive"].format(version=lock["version"]), "Sparkle-2.10.1.tar.xz")

    def test_public_key_validation(self) -> None:
        good = base64.b64encode(b"\x11" * 32).decode("ascii")
        short = base64.b64encode(b"\x11" * 16).decode("ascii")
        self.assertTrue(sparkle_framework.public_key_ok(good))
        self.assertFalse(sparkle_framework.public_key_ok(short))
        self.assertFalse(sparkle_framework.public_key_ok("not-base64"))
        self.assertFalse(sparkle_framework.public_key_ok(""))

    def test_feed_and_enclosure_url_validation(self) -> None:
        self.assertTrue(sparkle_framework.feed_url_ok("https://downloads.tellviolet.com/mac/appcast.xml"))
        self.assertFalse(sparkle_framework.feed_url_ok("http://downloads.tellviolet.com/mac/appcast.xml"))
        self.assertFalse(sparkle_framework.feed_url_ok("http://127.0.0.1:8080/appcast.xml"))
        self.assertTrue(sparkle_framework.feed_url_ok("http://127.0.0.1:8080/appcast.xml", allow_staging=True))

        generate_appcast.validate_enclosure_url("https://downloads.tellviolet.com/mac/Violet-Agent-1.2-macos-arm64.dmg")
        with self.assertRaises(SystemExit):
            generate_appcast.validate_enclosure_url("https://downloads.tellviolet.com/mac/Violet-Agent-1.2.pkg")
        with self.assertRaises(SystemExit):
            generate_appcast.validate_enclosure_url("https://evil.example/mac/Violet-Agent-1.2-macos-arm64.dmg")
        with self.assertRaises(SystemExit):
            generate_appcast.validate_enclosure_url("https://downloads.tellviolet.com/Violet-Agent-1.2-macos-arm64.dmg")

    def test_validate_app_bundle_and_staging_gate(self) -> None:
        key = base64.b64encode(b"\x22" * 32).decode("ascii")
        with tempfile.TemporaryDirectory() as tmp:
            app = Path(tmp) / "Violet Agent.app"
            (app / "Contents" / "Frameworks" / "Sparkle.framework").mkdir(parents=True)
            (app / "Contents" / "Resources").mkdir(parents=True)
            (app / "Contents" / "Resources" / "LICENSE-Sparkle.txt").write_text("MIT\n", encoding="utf-8")
            info = {
                "CFBundleIdentifier": "com.immortal.violet.agent",
                "CFBundleShortVersionString": "1.1",
                "CFBundleVersion": "2",
            }
            (app / "Contents" / "Info.plist").write_bytes(plistlib.dumps(info))

            sparkle_framework.configure_info_plist(app, public_ed_key=key)
            self.assertEqual(sparkle_framework.validate_app_bundle(app, allow_staging=False), [])

            # Staging plist must be rejected in release verification mode
            sparkle_framework.configure_info_plist(
                app,
                public_ed_key=key,
                feed_url="http://127.0.0.1:8123/appcast.xml",
                allow_staging=True,
            )
            release_problems = sparkle_framework.validate_app_bundle(app, allow_staging=False)
            self.assertTrue(any("VioletAllowStagingFeed" in p for p in release_problems))
            self.assertEqual(sparkle_framework.validate_app_bundle(app, allow_staging=True), [])

            # XPC service must be rejected
            (app / "Contents" / "Frameworks" / "Sparkle.framework" / "Downloader.xpc").mkdir()
            xpc_problems = sparkle_framework.validate_app_bundle(app, allow_staging=True)
            self.assertTrue(any("XPCServices" in p for p in xpc_problems))

    def test_generate_appcast_signs_and_verifies_with_sparkle_cli(self) -> None:
        sparkle_bin = SCRIPTS_DIR.parents[2] / "build" / "sparkle" / "bin"
        sign_update = sparkle_bin / "sign_update"
        if not sign_update.is_file():
            self.skipTest("Sparkle CLI tools not staged in build/sparkle/bin")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            priv_key = tmp_path / "staging-ed-key"
            # Generate an ephemeral 32-byte Ed25519 seed (Sparkle 2.x --ed-key-file format) without touching Keychain.
            seed_b64 = base64.b64encode(b"\x5a" * 32).decode("ascii")
            priv_key.write_text(seed_b64 + "\n", encoding="utf-8")
            priv_key.chmod(0o600)
            dmg = tmp_path / "Violet-Agent-1.2-macos-arm64.dmg"
            dmg.write_bytes(b"fake-dmg-payload-for-signing-test" * 100)
            meta = tmp_path / "release-metadata.json"
            meta.write_text(
                json.dumps(
                    {
                        "product": "Violet Agent",
                        "bundle_id": "com.immortal.violet.agent",
                        "version": "1.2",
                        "build": "3",
                        "min_macos": "15.0",
                        "filename": dmg.name,
                        "published_at": "2026-12-08T21:00:00Z",
                    }
                ),
                encoding="utf-8",
            )
            out_xml = tmp_path / "appcast.xml"
            rc = generate_appcast.main(
                [
                    "--artifact",
                    str(dmg),
                    "--metadata",
                    str(meta),
                    "--output",
                    str(out_xml),
                    "--sign-update",
                    str(sign_update),
                    "--ed-key-file",
                    str(priv_key),
                ]
            )
            self.assertEqual(rc, 0)
            xml_text = out_xml.read_text(encoding="utf-8")
            self.assertIn("<sparkle:version>3</sparkle:version>", xml_text)
            self.assertIn("<sparkle:shortVersionString>1.2</sparkle:shortVersionString>", xml_text)
            self.assertIn("https://downloads.tellviolet.com/mac/Violet-Agent-1.2-macos-arm64.dmg", xml_text)
            self.assertIn("sparkle:edSignature=", xml_text)
            self.assertNotIn("releaseNotesLink", xml_text)
            self.assertNotIn("informationalUpdate", xml_text)

            # Tampering with the signed feed must fail verification
            tampered = tmp_path / "tampered.xml"
            tampered.write_text(xml_text.replace("1.2", "1.9"), encoding="utf-8")
            verify = subprocess.run(
                [str(sign_update), "--ed-key-file", str(priv_key), "--verify", str(tampered)],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(verify.returncode, 0)


if __name__ == "__main__":
    unittest.main()
