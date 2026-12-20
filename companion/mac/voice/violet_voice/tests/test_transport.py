"""PhoneTransport unit tests: python3 -m unittest companion/mac/voice/violet_voice/tests/test_transport.py"""
import sys
import threading
import unittest
from pathlib import Path
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
try:  # numpy comes with the voice server's packages, not with a bare Python (CI)
    import numpy as np
except ImportError:
    np = None
if np:  # transport needs numpy; any other failure to import it is a failure, not a skip
    from violet_voice import frames, transport  # noqa: E402


@unittest.skipUnless(np, "needs numpy")
class PhoneTransportTest(unittest.TestCase):
    def setUp(self):
        self.sent = []
        frames.put = lambda kind, data: self.sent.append(kind)
        frames.event = lambda **e: self.sent.append(e)
        self.t = transport.PhoneTransport()
        self.reports = []
        self.t.on_client = self.reports.append

    def test_offline_speech_counts_as_played(self):
        self.t.send_audio(3, np.zeros(480, dtype=np.float32))
        self.assertEqual(self.reports, [{"type": "played", "seg": 3, "samples": 480, "done": True, "dropped": True}])

    def test_a_stop_answered_in_time_reaches_server(self):
        self.t.set_online(True)
        self.t.send_audio(1, np.zeros(480, dtype=np.float32))
        self.t.send_control({"type": "stop"})
        self.t.report({"type": "stopped", "seg": 1, "samples": 100})
        self.assertEqual(self.reports, [{"type": "stopped", "seg": 1, "samples": 100}])

    def test_a_late_stop_never_cuts_the_next_reply(self):
        self.t.set_online(True)
        self.t.send_audio(1, np.zeros(480, dtype=np.float32))
        self.t.send_control({"type": "stop"})
        self.t.send_audio(2, np.zeros(480, dtype=np.float32))
        self.t.report({"type": "stopped", "seg": -1, "samples": 0})
        self.assertEqual(self.reports, [])
        self.t.report({"type": "played", "seg": 2, "samples": 480, "done": True})
        self.assertEqual(self.reports, [{"type": "played", "seg": 2, "samples": 480, "done": True}])

    def test_a_slow_link_gets_its_stops_answered_here(self):
        self.t.set_online(True)
        self.t.send_audio(1, np.zeros(480, dtype=np.float32))
        self.t.send_control({"type": "stop"})
        transport.time.monotonic, real = (lambda: real() + 2.5), transport.time.monotonic
        try:
            self.t.report({"type": "stopped", "seg": 1, "samples": 100})
        finally:
            transport.time.monotonic = real
        self.assertEqual(self.reports, [{"type": "stopped", "seg": 1, "samples": 100}])
        self.assertGreater(self.t.stop_s, transport.SLOW_STOP_S)
        self.reports.clear()
        self.t.send_audio(2, np.zeros(480, dtype=np.float32))
        self.t.send_control({"type": "stop"})
        self.assertEqual(self.reports, [{"type": "stopped", "seg": -1, "samples": 0, "local": True}])
        self.t.report({"type": "stopped", "seg": 2, "samples": 50})
        self.assertEqual(len(self.reports), 1)
        self.assertLess(self.t.stop_s, transport.SLOW_STOP_S)
        self.reports.clear()
        self.t.send_control({"type": "stop"})
        self.assertEqual(self.reports, [])

    def test_microphone_arrives_in_listener_frames(self):
        got = []
        self.t.on_mic = got.append
        self.t.mic((np.ones(700, dtype="<i2") * 1000).tobytes())
        self.t.mic((np.ones(400, dtype="<i2") * 1000).tobytes())
        self.assertEqual([len(f) for f in got], [512, 512])

    def test_mic_frames_do_not_span_a_reconnect(self):
        received = []
        self.t.on_mic = received.append
        self.t.set_online(True)
        self.t.mic(np.full(256, 12345, dtype="<i2").tobytes())
        self.t.set_online(False)
        self.t.set_online(True)
        self.t.mic(np.zeros(512, dtype="<i2").tobytes())
        self.assertEqual(len(received), 1)
        self.assertFalse(received[0].any())

    def test_dropping_the_phone_stops_what_was_playing(self):
        self.t.set_online(True)
        self.t.set_online(False)
        self.assertEqual(self.reports, [{"type": "stopped", "seg": -1, "samples": 0, "reason": "disconnected"}])


@unittest.skipUnless(np, "needs numpy")
class ListenerConnectionTest(unittest.TestCase):
    def test_silence_needs_no_gpu_and_a_disconnect_releases_the_active_stream(self):
        from violet_voice.bus import Bus
        from violet_voice.listener import FRAME, Listener
        from violet_voice.runtime import Runtime

        runtime = Runtime(gpu=False)
        models, stream_started = Mock(), threading.Event()
        def call(command, **args):
            if command == "stream_reset" and args["active"]:
                stream_started.set()
            return {"deltas": [], "pending": False, "queued": 0}
        models.call.side_effect = call
        listener = Listener(runtime, Bus(), lambda event: None, models)
        listener._vad = Mock(side_effect=lambda frame: float(frame.max()))
        try:
            listener.start()
            listener._consume(np.zeros(20 * FRAME, dtype=np.float32))
            models.call.assert_not_called()
            self.assertIsNone(listener._job)
            listener._consume(np.ones(3 * FRAME, dtype=np.float32))
            self.assertTrue(stream_started.wait(2))
            listener.stop()
            models.call.assert_called_with("stream_reset", active=False)
            self.assertFalse(listener.in_speech)
            models.reset_mock()
            listener.start()
            listener._consume(np.zeros(20 * FRAME, dtype=np.float32))
            models.call.assert_not_called()
        finally:
            listener.stop()
            runtime.stop()


@unittest.skipUnless(np, "needs numpy")
class SelfEchoWiringTest(unittest.TestCase):
    """The listener says which speech began under Violet's voice. It needs arrays; the speaker's side and
    the window itself are tested without numpy (test_mac_typed_audio.py, test_selfecho.py)."""

    def _listener(self):
        from violet_voice.bus import Bus
        from violet_voice.listener import Listener
        from violet_voice.runtime import Runtime

        runtime = Runtime(gpu=False)
        self.addCleanup(runtime.stop)
        models = Mock()
        models.call.return_value = {"deltas": [], "pending": False, "queued": 0, "text": "", "probability": 0.0}
        events = []
        listener = Listener(runtime, Bus(), events.append, models)
        listener._vad = Mock(side_effect=lambda frame: float(frame.max()))
        return listener, events

    def _start(self, listener, events, quiet_frames=0):
        from violet_voice.listener import FRAME

        del events[:]
        listener._consume(np.zeros(quiet_frames * FRAME, dtype=np.float32))
        listener._consume(np.ones(4 * FRAME, dtype=np.float32))
        starts = [e for e in events if e.kind == "speech_start"]
        listener._end(listener._utt)
        return (starts[0].data["live"], starts[0].data["under"]) if starts else None

    def test_speech_start_is_live_under_violets_voice_and_just_after(self):
        from violet_voice.listener import FRAME

        listener, events = self._listener()
        self.assertEqual(self._start(listener, events), (False, False))
        listener.set_assistant_audible(True)
        self.assertEqual(self._start(listener, events), (True, True))
        # She stops with a second of microphone audio still queued: it was recorded under her voice.
        listener._pushed = listener.heard_samples + 32 * FRAME
        listener.set_assistant_audible(False)
        self.assertEqual(self._start(listener, events, quiet_frames=20), (True, True))
        self.assertEqual(self._start(listener, events, quiet_frames=20), (True, False))   # the 0.8 s tail
        self.assertEqual(self._start(listener, events, quiet_frames=30), (False, False))

    def test_push_counts_samples_and_a_restart_forgets_the_queue(self):
        listener, _ = self._listener()
        listener.push(np.zeros(700, dtype=np.float32))
        listener.push(np.zeros(0, dtype=np.float32))
        self.assertEqual(listener._pushed, 700)
        listener.set_assistant_audible(True)
        listener.set_assistant_audible(False)
        self.assertTrue(listener._echo.live(listener.heard_samples))
        listener.stop()  # the queued audio is dropped, and the tail with it
        self.assertEqual(listener._pushed, listener.heard_samples)
        self.assertFalse(listener._echo.live(listener.heard_samples))

    def test_live_goes_out_with_partials_and_the_turn_end(self):
        from violet_voice.listener import FRAME

        listener, events = self._listener()
        listener.set_assistant_audible(True)
        listener._consume(np.ones(4 * FRAME, dtype=np.float32))
        u = listener._utt
        listener._asr_text = (u.id, "the weather")
        listener._partial_at = 0.0
        listener._flush_partial()
        u.text = "the weather"
        listener._commit(u, "silence")
        for flag in ("live", "under"):
            seen = {e.kind: e.data.get(flag) for e in events}
            self.assertEqual((seen["speech_start"], seen["partial"], seen["turn_end"]), (True, True, True))


if __name__ == "__main__":
    unittest.main()
