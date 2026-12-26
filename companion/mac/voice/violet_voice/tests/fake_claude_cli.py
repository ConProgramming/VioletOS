#!/usr/bin/env python3
"""Minimal fake `claude` CLI for host unit tests (auth status + stream-json + loopback HTTP MCP)."""
import json
import os
import sys
import urllib.error
import urllib.request


def emit(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()


def parse_arg(flag, default=None):
    if flag in sys.argv:
        i = sys.argv.index(flag)
        if i + 1 < len(sys.argv):
            return sys.argv[i + 1]
    return default


def main():
    if sys.argv[1:3] == ["auth", "status"]:
        if os.environ.get("FAKE_CLAUDE_SIGNED_OUT") == "1":
            print(json.dumps({"loggedIn": False, "authMethod": "none", "apiProvider": "firstParty"}))
            sys.exit(1)
        email = os.environ.get("FAKE_CLAUDE_EMAIL", "tester@example.com")
        print(json.dumps({"loggedIn": True, "email": email, "authMethod": "claude.ai", "apiProvider": "firstParty"}))
        sys.exit(0)

    if sys.argv[1:3] == ["auth", "logout"]:
        sys.exit(0)

    current_model = parse_arg("--model", "sonnet")
    current_effort = parse_arg("--effort", "medium")
    mcp_raw = parse_arg("--mcp-config", "{}")
    try:
        mcp_servers = json.loads(mcp_raw).get("mcpServers", {})
    except Exception:
        mcp_servers = {}
    violet_mcp = mcp_servers.get("violet")
    turn_count = 0

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except Exception:
            continue
        mtype = msg.get("type")
        if mtype == "control_request":
            req_id = msg.get("request_id")
            req = msg.get("request") or {}
            sub = req.get("subtype")
            if sub == "initialize":
                emit({"type": "system", "subtype": "init", "session_id": "fake-claude-session-1"})
                emit({
                    "type": "control_response",
                    "response": {
                        "subtype": "success",
                        "request_id": req_id,
                        "response": {
                            "session_id": "fake-claude-session-1",
                            "claude_code_version": "2.1.351-fake",
                            "models": [
                                {"value": "default", "displayName": "Default", "supportedEffortLevels": ["low", "medium", "high", "xhigh", "max"]},
                                {"value": "opus", "displayName": "Opus", "description": "Opus 5.5", "supportedEffortLevels": ["low", "medium", "high", "xhigh", "max"]},
                                {"value": "sonnet", "displayName": "Sonnet", "description": "Sonnet 5.5", "supportedEffortLevels": ["low", "medium", "high", "xhigh", "max"]},
                                {"value": "haiku", "displayName": "Haiku", "description": "Haiku 5.5", "supportedEffortLevels": ["low", "medium", "high"]},
                            ],
                            "account": {"email": os.environ.get("FAKE_CLAUDE_EMAIL", "tester@example.com")},
                        },
                    },
                })
            elif sub == "mcp_set_servers":
                servers = req.get("servers") or {}
                violet_mcp = servers.get("violet")
                emit({
                    "type": "control_response",
                    "response": {
                        "subtype": "success",
                        "request_id": req_id,
                        "response": {"added": list(servers.keys()), "removed": [], "errors": {}},
                    },
                })
            elif sub == "set_model":
                current_model = req.get("model") or current_model
                emit({"type": "control_response", "response": {"subtype": "success", "request_id": req_id, "response": {"model": current_model}}})
            elif sub == "apply_flag_settings":
                settings = req.get("settings") or {}
                if settings.get("effortLevel"):
                    current_effort = settings["effortLevel"]
                emit({"type": "control_response", "response": {"subtype": "success", "request_id": req_id, "response": {}}})
            elif sub == "interrupt":
                emit({"type": "control_response", "response": {"subtype": "success", "request_id": req_id, "response": {}}})
            else:
                emit({"type": "control_response", "response": {"subtype": "error", "request_id": req_id, "error": f"Unknown subtype {sub}"}})
        elif mtype == "user":
            turn_count += 1
            content = ((msg.get("message") or {}).get("content")) or []
            text = " ".join(b.get("text", "") for b in content if isinstance(b, dict) and b.get("type") == "text")
            if "TRIGGER_EXIT" in text:
                sys.exit(1)
            if "TRIGGER_ARGV_CHECK" in text:
                leaked = any("bearer" in a.lower() or "authorization" in a.lower() for a in sys.argv[1:])
                reply = f"ARGV_CLEAN:{'false' if leaked else 'true'}"
                emit({"type": "stream_event", "event": {"type": "content_block_delta", "delta": {"type": "text_delta", "text": reply}}})
                emit({"type": "result", "subtype": "success", "is_error": False, "result": reply})
                continue
            if "TRIGGER_PID" in text:
                reply = f"PID:{os.getpid()} TURNS:{turn_count} TEXT:{text}"
                emit({"type": "stream_event", "event": {"type": "content_block_delta", "delta": {"type": "text_delta", "text": reply}}})
                emit({"type": "result", "subtype": "success", "is_error": False, "result": reply})
                continue
            if "TRIGGER_SLOW_REPLY" in text:
                marker = os.environ.get("FAKE_CLAUDE_SLOW_MARKER")
                if marker:
                    with open(marker, "w") as f:
                        f.write(str(os.getpid()))
                __import__("time").sleep(0.5)
                reply = "LATE_CANCELLED_REPLY"
                emit({"type": "stream_event", "event": {"type": "content_block_delta", "delta": {"type": "text_delta", "text": reply}}})
                emit({"type": "result", "subtype": "success", "is_error": False, "result": reply})
                continue
            if "TRIGGER_DENIED_TOOLS" in text:
                results = []
                for idx, (tname, tinput) in enumerate([
                    ("mcp__violet__unregistered_tool", {}),
                    ("Read", {"file_path": "/etc/passwd"}),
                ]):
                    emit({
                        "type": "control_request",
                        "request_id": f"deny-{idx}",
                        "request": {"subtype": "can_use_tool", "tool_name": tname, "input": tinput},
                    })
                    perm_line = sys.stdin.readline()
                    perm = json.loads(perm_line) if perm_line else {}
                    behavior = (((perm.get("response") or {}).get("response")) or {}).get("behavior")
                    results.append(f"{tname}={behavior}")
                reply = "DENY_CHECK:" + ",".join(results)
                emit({"type": "stream_event", "event": {"type": "content_block_delta", "delta": {"type": "text_delta", "text": reply}}})
                emit({"type": "result", "subtype": "success", "is_error": False, "result": reply})
                continue
            if "TRIGGER_UNAUTHORIZED_MCP" in text and violet_mcp:
                req = urllib.request.Request(
                    violet_mcp["url"],
                    data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}).encode(),
                    headers={"Content-Type": "application/json", "Authorization": "Bearer wrong-token"},
                    method="POST",
                )
                code = 0
                try:
                    with urllib.request.urlopen(req, timeout=5) as resp:
                        code = resp.status
                except urllib.error.HTTPError as err:
                    code = err.code
                reply = f"MCP_AUTH:{code}"
                emit({"type": "stream_event", "event": {"type": "content_block_delta", "delta": {"type": "text_delta", "text": reply}}})
                emit({"type": "result", "subtype": "success", "is_error": False, "result": reply})
                continue
            if "TRIGGER_TOOL" in text and violet_mcp:
                emit({"type": "stream_event", "event": {"type": "content_block_start", "content_block": {"type": "tool_use", "name": "mcp__violet__find_apps"}}})
                # Ask host permission via can_use_tool
                emit({
                    "type": "control_request",
                    "request_id": "perm-1",
                    "request": {"subtype": "can_use_tool", "tool_name": "mcp__violet__find_apps", "input": {"query": "chess"}},
                })
                perm_line = sys.stdin.readline()
                perm = json.loads(perm_line) if perm_line else {}
                behavior = (((perm.get("response") or {}).get("response")) or {}).get("behavior")
                if behavior != "allow":
                    emit({"type": "result", "subtype": "error_during_execution", "is_error": True, "errors": ["Tool denied"]})
                    continue
                headers = {"Content-Type": "application/json", **(violet_mcp.get("headers") or {})}
                req = urllib.request.Request(
                    violet_mcp["url"],
                    data=json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "find_apps", "arguments": {"query": "chess"}}}).encode(),
                    headers=headers,
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=5) as resp:
                    payload = json.loads(resp.read().decode())
                tool_text = payload["result"]["content"][0]["text"]
                reply = f"TOOL:{tool_text}"
                emit({"type": "stream_event", "event": {"type": "content_block_delta", "delta": {"type": "text_delta", "text": reply}}})
                emit({"type": "result", "subtype": "success", "is_error": False, "result": reply})
                continue
            reply = f"[{current_model}:{current_effort}] echo: {text}"
            emit({"type": "stream_event", "event": {"type": "content_block_delta", "delta": {"type": "text_delta", "text": reply}}})
            emit({"type": "result", "subtype": "success", "is_error": False, "result": reply})


if __name__ == "__main__":
    main()
