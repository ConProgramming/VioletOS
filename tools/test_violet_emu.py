#!/usr/bin/env python3
"""Unit tests for tools/violet_emu.py CLI parsing, control.json PID liveness,
sibling token lookup, timeouts, and HTTP Bearer auth header injection.
"""
from __future__ import annotations

import http.server
import io
import json
import os
from pathlib import Path
import socketserver
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import violet_emu  # noqa: E402


class _UnixHTTPServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


class VioletEmuTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="violet-emu-py-")
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _dead_pid(self) -> int:
        proc = subprocess.Popen([sys.executable, "-c", "pass"])
        proc.wait()
        return proc.pid

    def test_semantic_ui_commands(self) -> None:
        parser = violet_emu.build_parser()
        with mock.patch.object(violet_emu, "_resolve_control_target", return_value=(self.root / "control.sock", "test-token")), \
             mock.patch.object(violet_emu, "_ctl_json", return_value={"ok": True}) as request, \
             mock.patch("sys.stdout", new_callable=io.StringIO):
            self.assertEqual(violet_emu.cmd_ctl(parser.parse_args(["ctl", "ui", "tree"])), 0)
            request.assert_called_once_with(self.root / "control.sock", "GET", "/v1/ui/tree", auth_token="test-token")
            request.reset_mock()
            self.assertEqual(violet_emu.cmd_ctl(parser.parse_args(["ctl", "ui", "tap", "--element", "task.save", "--hold-ms", "100"])), 0)
            request.assert_called_once_with(self.root / "control.sock", "POST", "/v1/ui/tap", {"element": "task.save", "holdMs": 100}, auth_token="test-token")
        self.assertEqual(parser.parse_args(["ctl", "ui", "tap", "--id", "task.save"]).element, "task.save")
        with mock.patch("sys.stderr", new_callable=io.StringIO), self.assertRaises(SystemExit):
            parser.parse_args(["ctl", "ui", "tap"])

    def test_parser_new_subcommands(self) -> None:
        parser = violet_emu.build_parser()

        args_cap = parser.parse_args(["ctl", "--token", "tok123", "capabilities"])
        self.assertEqual(args_cap.ctl_cmd, "capabilities")
        self.assertEqual(args_cap.token, "tok123")

        args_list = parser.parse_args(["ctl", "os", "initfs-list", "--base", "stock"])
        self.assertEqual(args_list.ctl_cmd, "os")
        self.assertEqual(args_list.os_cmd, "initfs-list")
        self.assertEqual(args_list.base, "stock")

        args_obuild = parser.parse_args([
            "ctl", "os", "build-app", "home",
            "--arch", "aarch64", "--no-offline", "--no-patch", "--title", "Home2", "--no-reboot",
        ])
        self.assertEqual(args_obuild.os_cmd, "build-app")
        self.assertEqual(args_obuild.name, "home")
        self.assertEqual(args_obuild.arch, "aarch64")
        self.assertTrue(args_obuild.no_offline)
        self.assertTrue(args_obuild.no_patch)
        self.assertEqual(args_obuild.title, "Home2")
        self.assertTrue(args_obuild.no_reboot)

        args_abuild = parser.parse_args([
            "ctl", "apps", "build", "notes",
            "--title", "Notes", "--language", "python", "--workspace", "/tmp/ws",
        ])
        self.assertEqual(args_abuild.apps_cmd, "build")
        self.assertEqual(args_abuild.name, "notes")
        self.assertEqual(args_abuild.title, "Notes")
        self.assertEqual(args_abuild.language, "python")
        self.assertEqual(args_abuild.workspace, "/tmp/ws")

    def test_control_json_pid_liveness(self) -> None:
        support = self.root / "support"
        emu_dir = support / "emulator"
        emu_dir.mkdir(parents=True)
        sock = emu_dir / "control.sock"
        sock.touch()
        ctl_json = emu_dir / "control.json"

        # Dead PID must be rejected.
        dead = self._dead_pid()
        ctl_json.write_text(json.dumps({
            "pid": dead,
            "socketPath": str(sock),
            "authToken": "dead-token",
        }))
        parser = violet_emu.build_parser()
        args = parser.parse_args(["ctl", "--support-dir", str(support), "status"])
        with self.assertRaises(SystemExit) as ctx:
            violet_emu._resolve_control_target(args)
        self.assertIn("Stale control manifest", str(ctx.exception))

        # Live PID returns recorded socketPath and authToken.
        ctl_json.write_text(json.dumps({
            "pid": os.getpid(),
            "socketPath": str(sock),
            "authToken": "live-secret-token",
        }))
        resolved_sock, resolved_token = violet_emu._resolve_control_target(args)
        self.assertEqual(resolved_sock, sock)
        self.assertEqual(resolved_token, "live-secret-token")

    def test_socket_flag_reads_live_sibling_control_json_and_token_precedence(self) -> None:
        emu_dir = self.root / "sockdir"
        emu_dir.mkdir(parents=True)
        sock = emu_dir / "control.sock"
        sock.touch()
        ctl_json = emu_dir / "control.json"
        parser = violet_emu.build_parser()

        # Dead sibling control.json is ignored.
        ctl_json.write_text(json.dumps({
            "pid": self._dead_pid(),
            "socketPath": str(sock),
            "authToken": "stale-token",
        }))
        args = parser.parse_args(["ctl", "--socket", str(sock), "status"])
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("VIOLET_CONTROL_TOKEN", None)
            _, tok = violet_emu._resolve_control_target(args)
            self.assertIsNone(tok)

        # Live sibling control.json provides authToken.
        ctl_json.write_text(json.dumps({
            "pid": os.getpid(),
            "socketPath": str(sock),
            "authToken": "sibling-token",
        }))
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("VIOLET_CONTROL_TOKEN", None)
            resolved_sock, tok = violet_emu._resolve_control_target(args)
            self.assertEqual(resolved_sock, sock.resolve())
            self.assertEqual(tok, "sibling-token")

        # VIOLET_CONTROL_TOKEN overrides sibling control.json.
        with mock.patch.dict(os.environ, {"VIOLET_CONTROL_TOKEN": "env-token"}):
            _, tok = violet_emu._resolve_control_target(args)
            self.assertEqual(tok, "env-token")

        # --token overrides both env and sibling control.json.
        args_tok = parser.parse_args(["ctl", "--socket", str(sock), "--token", "cli-token", "status"])
        with mock.patch.dict(os.environ, {"VIOLET_CONTROL_TOKEN": "env-token"}):
            _, tok = violet_emu._resolve_control_target(args_tok)
            self.assertEqual(tok, "cli-token")

    def test_live_unix_socket_auth_headers_and_new_routes(self) -> None:
        support = self.root / "live-support"
        emu_dir = support / "emulator"
        emu_dir.mkdir(parents=True)
        sock_path = Path(tempfile.mktemp(prefix="vemu-", suffix=".sock", dir="/tmp"))
        expected_token = "unit-test-bearer-token-99"
        recorded: list[tuple[str, str, str | None, dict | None]] = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def address_string(self) -> str:
                return "unix"

            def log_message(self, format: str, *args: object) -> None:
                pass

            def _handle(self) -> None:
                auth = self.headers.get("Authorization")
                length = int(self.headers.get("Content-Length") or "0")
                raw_body = self.rfile.read(length) if length > 0 else b""
                body_obj = json.loads(raw_body.decode("utf-8")) if raw_body else None
                recorded.append((self.command, self.path, auth, body_obj))

                if auth != f"Bearer {expected_token}":
                    payload = json.dumps({"ok": False, "errorCode": "forbidden", "error": "Unauthorized"}).encode()
                    self.send_response(403)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                    return

                payload = json.dumps({"ok": True, "path": self.path, "body": body_obj}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def do_GET(self) -> None:
                self._handle()

            def do_POST(self) -> None:
                self._handle()

        server = _UnixHTTPServer(str(sock_path), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            ctl_json = emu_dir / "control.json"
            ctl_json.write_text(json.dumps({
                "pid": os.getpid(),
                "socketPath": str(sock_path),
                "authToken": expected_token,
            }))

            ws_dir = self.root / "ws"
            ws_dir.mkdir()

            with mock.patch("sys.stdout", new_callable=io.StringIO):
                rc1 = violet_emu.main(["ctl", "--support-dir", str(support), "capabilities"])
                rc2 = violet_emu.main(["ctl", "--support-dir", str(support), "os", "initfs-list", "--base", "stock"])
                rc3 = violet_emu.main([
                    "ctl", "--support-dir", str(support),
                    "os", "build-app", "home", "--no-offline", "--no-reboot", "--title", "Home",
                ])
                rc4 = violet_emu.main([
                    "ctl", "--support-dir", str(support),
                    "apps", "build", "notes", "--language", "python", "--workspace", str(ws_dir),
                ])

            self.assertEqual((rc1, rc2, rc3, rc4), (0, 0, 0, 0))
            self.assertEqual(recorded[0][:3], ("GET", "/v1/capabilities", f"Bearer {expected_token}"))
            self.assertEqual(recorded[1][:3], ("GET", "/v1/os/initfs/list?base=stock", f"Bearer {expected_token}"))
            self.assertEqual(recorded[2][:3], ("POST", "/v1/os/build-app", f"Bearer {expected_token}"))
            self.assertEqual(recorded[2][3], {
                "name": "home",
                "arch": "aarch64",
                "offline": False,
                "patchInitfs": True,
                "reboot": False,
                "title": "Home",
            })
            self.assertEqual(recorded[3][:3], ("POST", "/v1/apps/build", f"Bearer {expected_token}"))
            self.assertEqual(recorded[3][3], {
                "name": "notes",
                "language": "python",
                "workspacePath": str(ws_dir.resolve()),
            })

            # Wrong token must fail with SystemExit(1).
            with mock.patch("sys.stderr", new_callable=io.StringIO):
                with self.assertRaises(SystemExit) as ctx:
                    violet_emu.main([
                        "ctl", "--socket", str(sock_path), "--token", "wrong-token", "capabilities",
                    ])
                self.assertEqual(ctx.exception.code, 1)
        finally:
            server.shutdown()
            server.server_close()
            if sock_path.exists():
                sock_path.unlink()

    def test_long_build_and_os_routes_use_300s_timeout(self) -> None:
        sock = self.root / "dummy.sock"
        sock.touch()
        ctl_json = self.root / "control.json"
        ctl_json.write_text(json.dumps({
            "pid": os.getpid(),
            "socketPath": str(sock),
            "authToken": "tok",
        }))
        seen_timeouts: list[tuple[str, float]] = []

        def fake_ctl_json(sock_path, method, path, body_obj=None, *, timeout=120.0, auth_token=None):
            seen_timeouts.append((path, timeout))
            return {"ok": True}

        with mock.patch.object(violet_emu, "_ctl_json", side_effect=fake_ctl_json):
            with mock.patch("sys.stdout", new_callable=io.StringIO):
                violet_emu.main(["ctl", "--socket", str(sock), "os", "build-app", "home"])
                violet_emu.main(["ctl", "--socket", str(sock), "apps", "build", "notes"])
                violet_emu.main(["ctl", "--socket", str(sock), "os", "patch-initfs", "--remove", "apps/foo"])
                violet_emu.main(["ctl", "--socket", str(sock), "os", "apply", "--no-reboot"])
                violet_emu.main(["ctl", "--socket", str(sock), "status"])

        timeouts = dict(seen_timeouts)
        self.assertEqual(timeouts["/v1/os/build-app"], 300.0)
        self.assertEqual(timeouts["/v1/apps/build"], 300.0)
        self.assertEqual(timeouts["/v1/os/initfs/patch"], 300.0)
        self.assertEqual(timeouts["/v1/os/apply"], 300.0)
        self.assertEqual(timeouts["/v1/status"], 120.0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
