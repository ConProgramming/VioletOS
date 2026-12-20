"""The violet Python module against its fake screen (make test-unit; no phone needed)."""
import json
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

os.environ["VIOLET_FAKE"] = "1"
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import violet  # noqa: E402


def pixel(s, x, y):
    at = (y * violet.W + x) * 4
    b, g, r, _ = s.fb[at:at + 4]
    return (r << 16) | (g << 8) | b


class Violet(unittest.TestCase):
    def setUp(self):
        self.data = tempfile.TemporaryDirectory()
        os.environ["VIOLET_FAKE_DATA"] = self.data.name
        os.environ["VIOLET_FAKE_EVENTS"] = ""
        violet._swallow = False

    def tearDown(self):
        self.data.cleanup()

    def test_shapes(self):
        s = violet.Screen()
        s.fill(violet.BACKGROUND)
        s.rect(100, 100, 200, 100, violet.ACCENT, radius=30)
        self.assertEqual(pixel(s, 200, 150), violet.ACCENT & 0xFFFFFF)
        self.assertEqual(pixel(s, 101, 101), violet.BACKGROUND & 0xFFFFFF)  # a rounded corner
        s.circle(500, 500, 40, violet.GREEN)
        self.assertEqual(pixel(s, 500, 500), violet.GREEN & 0xFFFFFF)
        self.assertEqual(pixel(s, 545, 500), violet.BACKGROUND & 0xFFFFFF)
        s.rect(-50, 1590, 100, 50, violet.RED)  # clipped, no error
        self.assertEqual(pixel(s, 0, 1599), violet.RED & 0xFFFFFF)

    def test_text_draws_and_measures(self):
        s = violet.Screen()
        s.fill(violet.BACKGROUND)
        w = s.text(40, 300, "Hello", size=48, bold=True)
        self.assertGreater(w, 60)
        self.assertEqual(w, violet.text_width("Hello", 48, True))
        if violet._load_faces():
            inked = sum(pixel(s, x, y) != violet.BACKGROUND & 0xFFFFFF for x in range(40, 40 + w) for y in range(300, 360))
            self.assertGreater(inked, 100)

    def test_events_and_home_taps(self):
        os.environ["VIOLET_FAKE_EVENTS"] = "100,113;300,700"
        s = violet.Screen()
        s.header("Test")
        kinds = [(e.kind, e.x, e.y) for e in violet.events()]
        # The Home button's press and lift are not the app's; the other tap is.
        self.assertEqual(kinds, [("focus", 0, 0), ("down", 300, 700), ("up", 300, 700)])

    def test_lifecycle_values(self):
        # EVENT_LIFECYCLE (7): LOW_MEMORY (4) is not a focus event, nor is an unknown value.
        raw = lambda value: violet._EVENT.pack(0, 7, 0, 0, 0, value)
        kinds = [violet._decode(raw(v)).kind for v in (1, 2, 3, 4, 9)]
        self.assertEqual(kinds, ["focus", "blur", "quit", "lowmemory", "other"])
        self.assertFalse(violet._decode(raw(4)).focus)

    def test_timeout_ticks(self):
        ticks = [e for e in violet.events(timeout=0.01) if e is None]
        self.assertGreaterEqual(len(ticks), 3)

    def test_save_and_load(self):
        self.assertEqual(violet.load("score", 0), 0)
        violet.save("score", {"home": 3})
        self.assertEqual(violet.load("score"), {"home": 3})

    def test_publish_ui_tree_validated_and_atomic(self):
        elements = [{"id": "count", "role": "button", "label": "Count — now", "rect": (40, 300, 600, 130),
                     "color": violet.ACCENT, "value": "17"},
                    {"id": "hidden", "role": "label", "label": "Hidden", "rect": [40, 1600, 600, 130], "enabled": False}]
        path = violet.publish_ui_tree(elements, app="test", scroll_y=10, editing=True)
        self.assertEqual(path, os.path.join(self.data.name, f".ui-tree-test-{os.getpid()}.json"))
        with open(path) as file:
            tree = json.load(file)
        self.assertEqual(tree["schema"], "violet.ui_tree.v1")
        self.assertEqual(tree["app"], "test")
        self.assertEqual(tree["screen"], [720, 1600])
        self.assertEqual(tree["scroll_y"], 10)
        self.assertTrue(tree["editing"])
        self.assertEqual(tree["elements"][0], {"id": "count", "role": "button", "label": "Count — now",
                                               "rect": [40, 300, 600, 130], "visible": True, "enabled": True, "running": False,
                                               "lead": False, "color": "#E68CC8", "value": "17"})
        self.assertFalse(tree["elements"][1]["visible"])
        self.assertFalse(tree["elements"][1]["enabled"])
        self.assertFalse(os.path.exists(path + ".next"))
        with self.assertRaises(ValueError):
            violet.publish_ui_tree([elements[0], elements[0]], app="test")
        with self.assertRaises(ValueError):
            violet.publish_ui_tree([dict(elements[0], label="🚀" * 5000)], app="test")
        with self.assertRaises(ValueError):
            violet.publish_ui_tree(elements, app="../outside")
        with patch.object(violet.os, "replace", side_effect=OSError("full")):
            with self.assertRaises(OSError):
                violet.publish_ui_tree([], app="test")
        self.assertFalse(os.path.exists(path + ".next"))
        with open(path) as file:
            self.assertEqual(json.load(file), tree)

    def test_live_tree_app_cannot_impersonate_another(self):
        with patch.object(violet, "FAKE", False), patch.object(sys, "argv", ["/apps/demo/main.py"]):
            with self.assertRaises(ValueError):
                violet.publish_ui_tree([], app="other")

    def test_declarative_widgets_publish_stable_semantics_after_a_tap(self):
        os.environ["VIOLET_FAKE_EVENTS"] = "100,300"
        state = {"count": 0}

        def increment():
            state["count"] += 1

        def view(data):
            return violet.ui.Column(violet.ui.Button("Increment", increment, id="increment"),
                                    violet.ui.BigNumber(data["count"], id="count"))

        violet.ui.run("Test", state, view, tick=0.1)
        self.assertEqual(state["count"], 1)
        path = os.path.join(self.data.name, f".ui-tree-python-{os.getpid()}.json")
        with open(path) as file:
            elements = {el["id"]: el for el in json.load(file)["elements"]}
        self.assertEqual(elements["increment"]["rect"], [40, 260, 640, 130])
        self.assertTrue(elements["increment"]["enabled"])
        self.assertEqual(elements["count"]["value"], "1")

    def test_disabled_button_does_not_activate(self):
        tapped = []
        os.environ["VIOLET_FAKE_EVENTS"] = "100,300"
        violet.ui.run("Test", {}, lambda _: violet.ui.Button("Unavailable", lambda: tapped.append(True), enabled=False))
        self.assertEqual(tapped, [])
        path = os.path.join(self.data.name, f".ui-tree-python-{os.getpid()}.json")
        with open(path) as file:
            self.assertFalse(json.load(file)["elements"][1]["enabled"])

    def test_ui_tree_publication_retries_if_the_previous_write_failed(self):
        with patch.object(violet, "publish_ui_tree", side_effect=[OSError("test write failure"), None]) as publish:
            violet.ui.run("Test", {}, lambda _: violet.ui.Label("Test label", id="label"))
            self.assertEqual(publish.call_count, 2)
            self.assertEqual(publish.call_args_list[0], publish.call_args_list[1])

    def test_long_labels_fit_and_publish_full_text(self):
        label = "An extraordinarily long title " * 8
        displayed = violet._ellipsize(label, 100, 24, False)
        self.assertLessEqual(violet.text_width(displayed, 24), 100)
        self.assertTrue(displayed.endswith("..."))
        violet.ui.run("Test", {}, lambda _: violet.ui.Label(label, id="title"))
        path = os.path.join(self.data.name, f".ui-tree-python-{os.getpid()}.json")
        with open(path) as file:
            self.assertEqual(json.load(file)["elements"][1]["label"], label)

    def test_data_names_on_the_phone(self):
        # As on the phone: /data/APP or /data/APP.KEY, never over 16 characters,
        # never a name another app owns, and two keys never share a file.
        fake, argv = violet.FAKE, sys.argv
        try:
            violet.FAKE = False
            sys.argv = ["/apps/scorekeeper"]
            self.assertEqual(violet._file("scorekeeper"), "scorekeeper")
            self.assertEqual(violet._file("best"), "scorekeeper.best")
            self.assertEqual(violet._file("scorekeeper.best"), "scorekeeper.best")
            a, b = violet._file("highscore"), violet._file("highscore2")
            self.assertNotEqual(a, b)
            for n in (a, b):
                self.assertTrue(n.startswith("scorekeeper.") and len(n) <= 16, n)
            sys.argv = ["/bin/python3", "/apps/weatherforec/main.py"][1:]
            for key in ("city", "forecast-cache", "x" * 40):
                n = violet._file(key)
                self.assertTrue(n.startswith("weatherforec.") and len(n) <= 16, n)
            sys.argv = ["/apps/neighbourhoodw"]
            with self.assertRaises(ValueError):
                violet._file("longer-key")
        finally:
            violet.FAKE, sys.argv = fake, argv


class Llm(unittest.TestCase):
    """violet.llm against a stand-in Agent on a socket pair."""

    def agent(self, replies):
        import socket
        import threading
        app, agent = socket.socketpair()
        self.seen = {}

        def serve():
            def frame():
                n = int.from_bytes(agent.recv(4, socket.MSG_WAITALL), "little")
                return agent.recv(n, socket.MSG_WAITALL)
            self.seen["header"] = json.loads(frame())
            self.seen["images"] = [frame() for _ in self.seen["header"]["images"]]
            for r in replies:
                b = json.dumps(r).encode()
                agent.sendall(len(b).to_bytes(4, "little") + b)
            agent.close()
        threading.Thread(target=serve, daemon=True).start()
        fd = os.dup(app.fileno())
        app.close()
        violet._agent_open = lambda: fd

    def tearDown(self):
        violet._agent_open = self.real

    def setUp(self):
        self.real = violet._agent_open

    def test_text_and_status(self):
        heard = []
        self.agent([{"t": "status", "message": "Asking Codex"}, {"t": "done", "text": "Hello"}])
        self.assertEqual(violet.llm("hi", system="be brief", on_status=heard.append), "Hello")
        self.assertEqual(heard, ["Asking Codex"])
        self.assertEqual(self.seen["header"], {"prompt": "hi", "system": "be brief", "images": []})

    def test_schema_answers_json_and_images_follow(self):
        schema = {"type": "object", "properties": {"kcal": {"type": "number"}}}
        self.agent([{"t": "done", "text": "{\"kcal\": 210}", "json": {"kcal": 210}}])
        jpeg = b"\xff\xd8\xff\xe0rest"
        got = violet.llm("eggs", images=[jpeg, (2, 1, bytes(6))], schema=schema)
        self.assertEqual(got, {"kcal": 210})
        self.assertEqual(self.seen["header"]["images"], [{"type": "jpeg", "width": 0, "height": 0, "bytes": 8},
                                                         {"type": "rgb", "width": 2, "height": 1, "bytes": 6}])
        self.assertEqual(self.seen["images"], [jpeg, bytes(6)])

    def test_errors(self):
        self.agent([{"t": "error", "code": "offline", "message": "not connected"}])
        with self.assertRaises(violet.AgentError) as e:
            violet.llm("hi")
        self.assertEqual(e.exception.code, "offline")
        with self.assertRaises(ValueError):
            violet.llm("hi", images=[b"GIF89a"])
        violet._agent_open = self.real
        with self.assertRaises(violet.AgentError) as e:
            violet.llm("hi")
        self.assertEqual(e.exception.code, "unavailable", "the fake screen has no Agent")


if __name__ == "__main__":
    unittest.main()
