"""Unit tests for the Claude Code stream-json voice bridge and host integration."""
from __future__ import annotations

import os
import queue
import stat
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

VOICE_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(VOICE_ROOT))

from violet_voice.codex_client import CodexClient
from violet_voice.host import Bridge, VoiceServer, startup_failure


FAKE_CLAUDE = Path(__file__).resolve().parent / "fake_claude_cli.py"


class ClaudeBridgeTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmpdir.cleanup)
        FAKE_CLAUDE.chmod(FAKE_CLAUDE.stat().st_mode | stat.S_IXUSR)
        self.events = queue.Queue()

    def _spawn(self, extra_env=None):
        env = dict(os.environ)
        env["VIOLET_CLAUDE_BIN"] = str(FAKE_CLAUDE)
        env.pop("FAKE_CLAUDE_SIGNED_OUT", None)
        env.pop("ANTHROPIC_API_KEY", None)
        if extra_env:
            env.update(extra_env)
        patcher = mock.patch.dict(os.environ, env, clear=True)
        patcher.start()
        self.addCleanup(patcher.stop)
        client = CodexClient(self.events.put, provider="claude")
        self.addCleanup(client.close)
        return client

    def _wait_event(self, kind, timeout=10.0):
        seen = []
        deadline = __import__("time").monotonic() + timeout
        while True:
            rem = deadline - __import__("time").monotonic()
            if rem <= 0:
                self.fail(f"Timed out waiting for event {kind!r}; saw {seen}")
            ev = self.events.get(timeout=rem)
            seen.append(ev)
            if ev.get("event") == kind:
                return ev, seen

    def test_open_submit_stream_and_per_turn_model_switch(self):
        client = self._spawn()
        opened = client.request(
            "open",
            "conversation",
            cwd=self.tmpdir.name,
            model="sonnet",
            modelPerTurn=True,
            instructions="Speak plainly.",
            tools=[],
        )
        self.assertEqual(opened["threadId"], "fake-claude-session-1")
        self.assertEqual(opened["authMode"], "claude.ai")
        self.assertTrue(opened["client"].startswith("claude-code"))
        self.assertIsInstance(opened["account"], list)

        with self.assertRaises(RuntimeError) as ctx:
            client.request("submit", "conversation", text="hello")
        self.assertEqual(str(ctx.exception), "model_required")

        with self.assertRaises(RuntimeError) as ctx:
            client.request("submit", "conversation", text="hello", route={"model": "nonexistent", "effort": "low"})
        self.assertEqual(str(ctx.exception), "model_unavailable")

        with self.assertRaises(RuntimeError) as ctx:
            client.request("submit", "conversation", text="hello", route={"model": "haiku", "effort": "max"})
        self.assertEqual(str(ctx.exception), "effort_unavailable")

        client.request("submit", "conversation", text="hi there", route={"model": "sonnet", "effort": "high"})
        done, seen = self._wait_event("done")
        self.assertEqual(done["turn"]["status"], "completed")
        deltas = "".join(e["delta"] for e in seen if e.get("event") == "delta")
        self.assertEqual(deltas, "[sonnet:high] echo: hi there")

        client.request("submit", "conversation", text="second", route={"model": "opus", "effort": "low"})
        done2, seen2 = self._wait_event("done")
        self.assertEqual(done2["turn"]["status"], "completed")
        deltas2 = "".join(e["delta"] for e in seen2 if e.get("event") == "delta")
        self.assertEqual(deltas2, "[opus:low] echo: second")

    def test_signed_out_rejected(self):
        client = self._spawn({"FAKE_CLAUDE_SIGNED_OUT": "1"})
        with self.assertRaises(RuntimeError) as ctx:
            client.request("open", "conversation", cwd=self.tmpdir.name, model="sonnet", instructions="", tools=[])
        self.assertEqual(str(ctx.exception), "claude_login_required")

    def test_missing_binary_classified_distinctly(self):
        client = self._spawn({"VIOLET_CLAUDE_BIN": "/nonexistent/path/to/claude"})
        with self.assertRaises(RuntimeError) as ctx:
            client.request("open", "conversation", cwd=self.tmpdir.name, model="sonnet", instructions="", tools=[])
        self.assertEqual(str(ctx.exception), "claude_missing")

    def test_reopen_account_switch_refused(self):
        email_file = Path(self.tmpdir.name) / "email.txt"
        email_file.write_text("alice@example.com\n")
        wrapper = Path(self.tmpdir.name) / "dyn_claude.py"
        wrapper.write_text(
            "#!/usr/bin/env python3\n"
            "import os, pathlib, sys\n"
            f"os.environ['FAKE_CLAUDE_EMAIL'] = pathlib.Path({str(email_file)!r}).read_text().strip()\n"
            f"os.execv({str(FAKE_CLAUDE)!r}, [{str(FAKE_CLAUDE)!r}] + sys.argv[1:])\n"
        )
        wrapper.chmod(0o755)
        client = self._spawn({"VIOLET_CLAUDE_BIN": str(wrapper)})
        client.request("open", "conversation", cwd=self.tmpdir.name, model="sonnet", modelPerTurn=True, instructions="", tools=[])
        client.request("submit", "conversation", text="TRIGGER_EXIT", route={"model": "sonnet", "effort": "low"})
        self._wait_event("failure")
        email_file.write_text("bob@example.com\n")
        with self.assertRaises(RuntimeError) as ctx:
            client.request("open", "conversation", cwd=self.tmpdir.name, model="sonnet", modelPerTurn=True, instructions="", tools=[], reopen=True)
        self.assertEqual(str(ctx.exception), "account_changed")

    def test_mcp_rejects_bad_bearer_token(self):
        client = self._spawn()
        tools = [{"name": "find_apps", "description": "Search", "inputSchema": {"type": "object", "properties": {}}}]
        client.request("open", "conversation", cwd=self.tmpdir.name, model="sonnet", modelPerTurn=True, instructions="", tools=tools)
        client.request("submit", "conversation", text="TRIGGER_UNAUTHORIZED_MCP", route={"model": "sonnet", "effort": "low"})
        done, seen = self._wait_event("done")
        self.assertEqual(done["turn"]["status"], "completed")
        deltas = "".join(e["delta"] for e in seen if e.get("event") == "delta")
        self.assertEqual(deltas, "MCP_AUTH:401")

    def test_dynamic_tool_round_trip(self):
        client = self._spawn()
        tools = [{
            "name": "find_apps",
            "description": "Search apps",
            "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}}, "required": ["query"]},
        }]
        client.request("open", "conversation", cwd=self.tmpdir.name, model="sonnet", modelPerTurn=True, instructions="", tools=tools)
        client.request("submit", "conversation", text="TRIGGER_TOOL", route={"model": "sonnet", "effort": "low"})
        tool_ev, _ = self._wait_event("tool")
        self.assertEqual(tool_ev["params"]["tool"], "find_apps")
        self.assertEqual(tool_ev["params"]["arguments"], {"query": "chess"})
        client.send({
            "op": "tool_result",
            "callId": tool_ev["callId"],
            "result": {"success": True, "contentItems": [{"type": "inputText", "text": '{"apps":["chess"]}'}]},
        })
        done, seen = self._wait_event("done")
        self.assertEqual(done["turn"]["status"], "completed")
        deltas = "".join(e["delta"] for e in seen if e.get("event") == "delta")
        self.assertIn('TOOL:{"apps":["chess"]}', deltas)

    def test_mcp_auth_not_in_cli_args_and_unregistered_tools_denied(self):
        client = self._spawn()
        tools = [{
            "name": "find_apps",
            "description": "Search apps",
            "inputSchema": {"type": "object", "properties": {}},
        }]
        client.request("open", "conversation", cwd=self.tmpdir.name, model="sonnet", modelPerTurn=True, instructions="", tools=tools)

        client.request("submit", "conversation", text="TRIGGER_ARGV_CHECK", route={"model": "sonnet", "effort": "low"})
        done, seen = self._wait_event("done")
        self.assertEqual(done["turn"]["status"], "completed")
        deltas = "".join(e["delta"] for e in seen if e.get("event") == "delta")
        self.assertEqual(deltas, "ARGV_CLEAN:true")

        client.request("submit", "conversation", text="TRIGGER_DENIED_TOOLS", route={"model": "sonnet", "effort": "low"})
        done2, seen2 = self._wait_event("done")
        self.assertEqual(done2["turn"]["status"], "completed")
        deltas2 = "".join(e["delta"] for e in seen2 if e.get("event") == "delta")
        self.assertEqual(deltas2, "DENY_CHECK:mcp__violet__unregistered_tool=deny,Read=deny")

    def test_voice_server_wires_claude_assistant(self):
        stub = types.ModuleType("violet_voice.transport")
        stub.PhoneTransport = type("PhoneTransport", (), {"__init__": lambda self, *a, **kw: None})
        with mock.patch.dict(sys.modules, {"violet_voice.transport": stub}):
            srv = VoiceServer(
                Path(self.tmpdir.name),
                voice="zoey",
                local_only=False,
                nano_port=0,
                phone_control=False,
                bridge=Bridge(),
                assistant="claude",
            )
            self.addCleanup(srv.transcripts.close)
            self.assertEqual(srv.assistant, "claude")
            self.assertFalse(srv.local_only)
            srv.set_chat_model("opus", "high", seq=1)
            self.assertEqual(srv.chat_route(), {"model": "opus", "effort": "high"})
            msg = startup_failure(RuntimeError("boom"), local_only=False, assistant="claude")
            self.assertIn("Claude Code", msg)


if __name__ == "__main__":
    unittest.main()
