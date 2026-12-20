#!/usr/bin/env python3
"""Unit & mock-S3 integration tests for companion/mac/scripts/publish_r2.py."""
from __future__ import annotations

import base64
import hashlib
import http.server
import json
import sys
import tempfile
import threading
import unittest
import urllib.parse
import xml.etree.ElementTree as ET
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS_DIR))

import generate_appcast  # noqa: E402
import publish_r2  # noqa: E402


class MockR2Server:
    def __init__(self, *, fail_part_once: int | None = None, abort_on_complete: bool = False) -> None:
        self.objects: dict[str, bytes] = {}
        self.headers: dict[str, dict[str, str]] = {}
        self.uploads: dict[str, dict] = {}
        self.events: list[tuple[str, str]] = []
        self.fail_part_once = fail_part_once
        self.abort_on_complete = abort_on_complete
        self._lock = threading.Lock()
        self._next_upload = 1
        srv = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                parsed = urllib.parse.urlsplit(self.path)
                qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
                key = parsed.path.lstrip("/")
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length) if length else b""
                with srv._lock:
                    if "uploads" in qs:
                        uid = f"upload-{srv._next_upload}"
                        srv._next_upload += 1
                        srv.uploads[uid] = {
                            "key": key,
                            "parts": {},
                            "headers": {
                                "content-type": self.headers.get("Content-Type", ""),
                                "cache-control": self.headers.get("Cache-Control", ""),
                            },
                        }
                        srv.events.append(("INIT_MPU", key))
                        xml = f'<InitiateMultipartUploadResult><UploadId>{uid}</UploadId></InitiateMultipartUploadResult>'.encode()
                        self.send_response(200)
                        self.send_header("Content-Length", str(len(xml)))
                        self.end_headers()
                        self.wfile.write(xml)
                        return
                    if "uploadId" in qs:
                        uid = qs["uploadId"][0]
                        if srv.abort_on_complete:
                            self.send_response(500)
                            self.end_headers()
                            return
                        up = srv.uploads.pop(uid)
                        root = ET.fromstring(body)
                        assembled = bytearray()
                        for part_el in root.findall("Part"):
                            pno = int(part_el.findtext("PartNumber"))
                            assembled.extend(up["parts"][pno])
                        srv.objects[up["key"]] = bytes(assembled)
                        srv.headers[up["key"]] = up["headers"]
                        srv.events.append(("COMPLETE_MPU", up["key"]))
                        etag = hashlib.md5(assembled).hexdigest()
                        xml = f'<CompleteMultipartUploadResult><ETag>"{etag}"</ETag></CompleteMultipartUploadResult>'.encode()
                        self.send_response(200)
                        self.send_header("Content-Length", str(len(xml)))
                        self.end_headers()
                        self.wfile.write(xml)
                        return
                self.send_response(400)
                self.end_headers()

            def do_PUT(self):
                parsed = urllib.parse.urlsplit(self.path)
                qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
                key = parsed.path.lstrip("/")
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length) if length else b""
                auth = self.headers.get("Authorization", "")
                if not auth.startswith("AWS4-HMAC-SHA256 "):
                    self.send_response(403)
                    self.end_headers()
                    return
                with srv._lock:
                    if "uploadId" in qs and "partNumber" in qs:
                        uid = qs["uploadId"][0]
                        pno = int(qs["partNumber"][0])
                        if srv.fail_part_once == pno:
                            srv.fail_part_once = None
                            self.send_response(503)
                            self.end_headers()
                            return
                        srv.uploads[uid]["parts"][pno] = body
                        srv.events.append((f"PART_{pno}", key))
                        etag = hashlib.md5(body).hexdigest()
                        self.send_response(200)
                        self.send_header("ETag", f'"{etag}"')
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return
                    if "If-Match" in self.headers:
                        etag = hashlib.md5(srv.objects[key]).hexdigest()
                        if self.headers["If-Match"] != f'"{etag}"':
                            self.send_response(412)
                            self.end_headers()
                            return
                    srv.objects[key] = body
                    srv.headers[key] = {
                        "content-type": self.headers.get("Content-Type", ""),
                        "cache-control": self.headers.get("Cache-Control", ""),
                    }
                    srv.events.append(("PUT", key))
                    etag = hashlib.md5(body).hexdigest()
                    self.send_response(200)
                    self.send_header("ETag", f'"{etag}"')
                    self.send_header("Content-Length", "0")
                    self.end_headers()

            def do_HEAD(self):
                parsed = urllib.parse.urlsplit(self.path)
                key = parsed.path.lstrip("/")
                with srv._lock:
                    if key not in srv.objects:
                        self.send_response(404)
                        self.end_headers()
                        return
                    srv.events.append(("HEAD", key))
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(srv.objects[key])))
                    self.end_headers()

            def do_GET(self):
                parsed = urllib.parse.urlsplit(self.path)
                key = parsed.path.lstrip("/")
                with srv._lock:
                    if key not in srv.objects:
                        self.send_response(404)
                        self.end_headers()
                        return
                    srv.events.append(("GET", key))
                    data = srv.objects[key]
                    self.send_response(200)
                    self.send_header("ETag", f'"{hashlib.md5(data).hexdigest()}"')
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)

            def do_DELETE(self):
                parsed = urllib.parse.urlsplit(self.path)
                qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
                key = parsed.path.lstrip("/")
                with srv._lock:
                    uid = qs.get("uploadId", [""])[0]
                    srv.uploads.pop(uid, None)
                    srv.events.append(("ABORT_MPU", key))
                self.send_response(204)
                self.end_headers()

            def log_message(self, format, *args):
                pass

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.httpd.server_port}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


class PublishR2Tests(unittest.TestCase):
    def _make_release_bundle(self, root: Path, *, dmg_size_bytes: int = 350_000, notary_id: str | None = "notary-dmg-1"):
        sign_update = SCRIPTS_DIR.parents[2] / "build" / "sparkle" / "bin" / "sign_update"
        if not sign_update.is_file():
            self.skipTest("Sparkle sign_update not staged in build/sparkle/bin")

        priv_key = root / "ed.key"
        priv_key.write_text(base64.b64encode(b"\x5a" * 32).decode("ascii") + "\n", encoding="utf-8")
        priv_key.chmod(0o600)

        dmg = root / "Violet-Agent-1.3.0-macos-arm64.dmg"
        dmg.write_bytes((b"VIOLET_DMG_PAYLOAD_" * ((dmg_size_bytes // 19) + 1))[:dmg_size_bytes])
        sha_hex = hashlib.sha256(dmg.read_bytes()).hexdigest()
        sha_path = root / f"{dmg.name}.sha256"
        sha_path.write_text(f"{sha_hex}  {dmg.name}\n", encoding="utf-8")

        meta_path = root / "release-metadata.json"
        meta_path.write_text(
            json.dumps(
                {
                    "product": "Violet Agent",
                    "bundle_id": "com.immortal.violet.agent",
                    "version": "1.3.0",
                    "build": "8",
                    "platform": "macos",
                    "arch": "arm64",
                    "min_macos": "15.0",
                    "source_commit": "deadbeef",
                    "filename": dmg.name,
                    "sha256": sha_hex,
                    "size_bytes": len(dmg.read_bytes()),
                    "notarization_id": notary_id,
                    "notary_app_id": "notary-app-1" if notary_id else None,
                    "notary_dmg_id": notary_id,
                    "team_id": "3UGCLFLDJ6",
                    "published_at": "2026-12-09T10:00:00Z",
                }
            ),
            encoding="utf-8",
        )
        appcast = root / "appcast.xml"
        generate_appcast.main(
            [
                "--artifact",
                str(dmg),
                "--metadata",
                str(meta_path),
                "--output",
                str(appcast),
                "--sign-update",
                str(sign_update),
                "--ed-key-file",
                str(priv_key),
            ]
        )
        return dmg, sha_path, meta_path, appcast, sign_update, priv_key

    def test_atomic_multipart_publish_order_and_headers(self) -> None:
        srv = MockR2Server(fail_part_once=2)
        self.addCleanup(srv.close)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            dmg, sha_path, meta_path, appcast, sign_update, priv_key = self._make_release_bundle(root, dmg_size_bytes=350_000)
            client = publish_r2.S3Client(endpoint_url=srv.url, access_key="AKTEST", secret_key="SKTEST")
            summary = publish_r2.publish_release(
                client=client,
                bucket="violet-downloads",
                key_prefix="mac",
                public_base_url=publish_r2.DEFAULT_PUBLIC_BASE,
                dmg_path=dmg,
                sha_path=sha_path,
                meta_path=meta_path,
                appcast_path=appcast,
                sign_update=sign_update,
                ed_key_file=priv_key,
                part_size=100_000,
                max_workers=4,
            )
            self.assertEqual(summary["dmg_size"], 350_000)
            obj_dmg = srv.objects["violet-downloads/mac/Violet-Agent-1.3.0-macos-arm64.dmg"]
            self.assertEqual(obj_dmg, dmg.read_bytes())
            self.assertEqual(srv.headers["violet-downloads/mac/Violet-Agent-1.3.0-macos-arm64.dmg"]["cache-control"], publish_r2.IMMUTABLE_CACHE_CONTROL)
            self.assertEqual(srv.headers["violet-downloads/mac/appcast.xml"]["cache-control"], publish_r2.FEED_CACHE_CONTROL)
            self.assertEqual(srv.headers["violet-downloads/mac/appcast.xml"]["content-type"], "application/xml; charset=utf-8")

            # Verify strict atomic ordering: DMG complete + HEAD precede latest.json and appcast.xml
            idx_complete = srv.events.index(("COMPLETE_MPU", "violet-downloads/mac/Violet-Agent-1.3.0-macos-arm64.dmg"))
            idx_head = srv.events.index(("HEAD", "violet-downloads/mac/Violet-Agent-1.3.0-macos-arm64.dmg"))
            idx_latest = srv.events.index(("PUT", "violet-downloads/mac/latest.json"))
            idx_appcast = srv.events.index(("PUT", "violet-downloads/mac/appcast.xml"))
            self.assertLess(idx_complete, idx_head)
            self.assertLess(idx_head, idx_latest)
            self.assertLess(idx_latest, idx_appcast)

    def test_signed_beta_preserves_stable_and_replaces_only_previous_beta(self) -> None:
        srv = MockR2Server()
        self.addCleanup(srv.close)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            dmg, sha, meta, appcast, signer, key = self._make_release_bundle(root)
            client = publish_r2.S3Client(endpoint_url=srv.url, access_key="AKTEST", secret_key="SKTEST")
            def publish():
                return publish_r2.publish_release(
                    client=client, bucket="downloads", key_prefix="mac",
                    public_base_url=publish_r2.DEFAULT_PUBLIC_BASE, dmg_path=dmg, sha_path=sha,
                    meta_path=meta, appcast_path=appcast, sign_update=signer, ed_key_file=key)

            publish()
            stable = srv.objects["downloads/mac/latest.json"]
            feed = "downloads/mac/appcast.xml"
            first = ET.fromstring(srv.objects[feed]).find("./channel/item/enclosure").attrib
            for build in ("9", "10"):
                data = json.loads(meta.read_text())
                data["build"] = build
                meta.write_text(json.dumps(data))
                generate_appcast.main(["--channel", "beta", "--artifact", str(dmg),
                                       "--metadata", str(meta), "--output", str(appcast),
                                       "--sign-update", str(signer), "--ed-key-file", str(key)])
                result = publish()
                self.assertEqual(result["dmg_key"], f"mac/beta/{build}/{dmg.name}")
                self.assertEqual(srv.objects["downloads/mac/latest.json"], stable)
                self.assertEqual(json.loads(srv.objects["downloads/mac/beta/latest.json"])["build"], build)
                items = ET.fromstring(srv.objects[feed]).findall("./channel/item")
                self.assertEqual([i.findtext(publish_r2.CHANNEL) for i in items], [None, "beta"])
                self.assertEqual(items[0].find("enclosure").attrib, first)
                self.assertEqual(items[1].findtext(publish_r2.VERSION), build)
            with self.assertRaisesRegex(SystemExit, "newer"):
                publish()

    def test_aborts_multipart_and_never_touches_appcast_on_failure(self) -> None:
        srv = MockR2Server(abort_on_complete=True)
        self.addCleanup(srv.close)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            dmg, sha_path, meta_path, appcast, sign_update, priv_key = self._make_release_bundle(root, dmg_size_bytes=250_000)
            client = publish_r2.S3Client(endpoint_url=srv.url, access_key="AKTEST", secret_key="SKTEST")
            with self.assertRaises(RuntimeError):
                publish_r2.publish_release(
                    client=client,
                    bucket="violet-downloads",
                    key_prefix="mac",
                    public_base_url=publish_r2.DEFAULT_PUBLIC_BASE,
                    dmg_path=dmg,
                    sha_path=sha_path,
                    meta_path=meta_path,
                    appcast_path=appcast,
                    sign_update=sign_update,
                    ed_key_file=priv_key,
                    part_size=100_000,
                    max_workers=2,
                )
            self.assertIn(("ABORT_MPU", "violet-downloads/mac/Violet-Agent-1.3.0-macos-arm64.dmg"), srv.events)
            self.assertNotIn("violet-downloads/mac/latest.json", srv.objects)
            self.assertNotIn("violet-downloads/mac/appcast.xml", srv.objects)

    def test_refuses_unnotarized_release_by_default(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            dmg, sha_path, meta_path, appcast, sign_update, priv_key = self._make_release_bundle(root, notary_id=None)
            with self.assertRaises(SystemExit):
                publish_r2.preflight_validate(
                    dmg_path=dmg,
                    sha_path=sha_path,
                    meta_path=meta_path,
                    appcast_path=appcast,
                    sign_update=sign_update,
                    account=None,
                    ed_key_file=priv_key,
                    public_base_url=publish_r2.DEFAULT_PUBLIC_BASE,
                )


if __name__ == "__main__":
    unittest.main()
