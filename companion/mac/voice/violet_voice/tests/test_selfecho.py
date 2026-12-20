"""Violet's own speech in the phone's microphone: the text test and the audio-clock window."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from violet_voice.selfecho import SR, EchoWindow, is_self_echo, owner_spoke, words

SPOKEN = ["I set your alarm for 6:30 tomorrow morning.",
          "Do you want me to text Sam that you'll be late, or wait until later?"]


QUESTION = ["Should I send it to Mom or Dad?", "Say yes to confirm, or no to cancel."]
ALARM = ["Should I set the alarm for six or seven?"]


class SelfEchoTextTests(unittest.TestCase):
    def _table(self, spoken, cases):
        """Rows of (transcript, echo when it began under her voice, echo when it began just after)."""
        for text, under, tail in cases:
            with self.subTest(text=text, began="under"):
                self.assertEqual(is_self_echo(text, spoken, under=True), under)
            with self.subTest(text=text, began="tail"):
                self.assertEqual(is_self_echo(text, spoken, under=False), tail)

    def test_final_transcripts(self):
        self._table(SPOKEN, [
            # Her own sentence, as the recognizer writes it.
            ("I set your alarm for six thirty tomorrow morning.", True, False),
            ("i set your alarm for 6:30 tomorrow morning", True, False),
            ("Do you want me to text Sam that you'll be late?", True, False),
            # Across two chunks.
            ("tomorrow morning do you want me to text Sam", True, False),
            # One word garbled, one dropped.
            ("I set your alarm for six thirty tomorrow warning.", True, False),
            ("Do you want me to text Pam that you'll be late?", True, False),
            ("Do you want me to text Sam you'll be late?", True, False),
            # The end of the reply, still on its way when she stopped.
            ("be late, or wait until later", True, True),
            ("or wait until later", True, True),
            # The owner's own sentence.
            ("What's the score of the Giants game?", False, False),
            ("Please call my sister instead.", False, False),
            # The owner, using her words in another order or with a few of their own.
            ("Do you know what time it is?", False, False),
            ("I want you to cancel the alarm for me.", False, False),
            ("Text Sam that I already left the house.", False, False),
            ("Set your alarm, text Sam.", False, False),
            ("later tomorrow morning", False, False),
            # Stop and hold words she did not say are the owner's.
            ("your alarm for six thirty stop", False, False),
            ("I set your alarm for six thirty tomorrow, no, actually", False, False),
            ("Hold on.", False, False),
            ("Stop.", False, False),
            ("Wait.", False, False),  # even though she said "wait"
            ("wait until", False, False),
            ("stop stop", False, False),
            # One or two words: hers exactly and in order, and only under her voice.
            ("Tomorrow morning.", True, False),
            ("Alarm.", True, False),
            ("until later", True, False),  # the tail never drops so few
            ("Later.", True, False),
            ("morning tomorrow", False, False),
            ("alarm morning", False, False),
            ("Thanks.", False, False),
            ("Yes please.", False, False),
            ("", False, False),
            ("...", False, False),
        ])

    def test_an_answer_to_her_question_is_the_owners(self):
        self._table(QUESTION, [
            ("yes", False, False),
            ("Yes.", False, False),
            ("no", False, False),
            ("Mom", True, False),      # one of her words while she is still talking; after she stops, an answer
            ("to Mom", True, False),
            ("send it to Dad", False, False),
            ("Send it to Mom.", True, False),
            ("Should I send it to mom?", True, False),  # hers word for word: only her voice says it under her voice
            ("Okay.", False, False),
            ("Sure, Dad.", False, False),
            ("no to cancel", True, True),  # the last of the reply
            ("or no to cancel", True, True),
            ("Cancel.", True, False),
            ("No, cancel.", False, False),
        ])
        self._table(ALARM, [
            ("Seven.", True, False),
            ("Set the alarm for seven.", False, False),
            ("Six.", True, False),
            ("for six", True, False),
            ("the alarm for six or seven", True, True),
            ("Set the alarm for six or seven.", True, True),
            ("Should I set the alarm", True, False),
            ("Set the alarm for eight.", False, False),
        ])

    def test_a_long_transcript_may_lose_a_few_words_and_no_more(self):
        spoken = ["The first train leaves at nine from platform four and the second one leaves at noon from "
                  "platform two, so you could take either and still be home before dinner tonight."]
        heard = ("the first train leaves at nine from platform for and the second one leaves at new from "
                 "platform two so you could take either and still be home before dinner")
        self.assertTrue(is_self_echo(heard, spoken))
        self.assertFalse(is_self_echo(heard.replace("so you could take either", "but I would rather drive"), spoken))

    def test_nothing_spoken_is_never_echo(self):
        self.assertFalse(is_self_echo("I set your alarm for six thirty.", []))
        self.assertFalse(is_self_echo("Alarm.", [""]))

    def test_words_compare_as_spoken(self):
        self.assertEqual(words("It's 6:30 — you'll be late!"), words("it's six thirty, you'll be late"))

    def test_transcript_so_far(self):
        cases = [
            ("I set your", False),
            ("I set your alarm for six thirty", False),
            ("I set your alarm for sex thirty", False),  # one garbled word
            ("I set your alarm what about", True),
            ("what time", True),
            ("stop", True),
            ("hold on", True),
            ("wait", True),  # short, though she said it
            ("text Sam or wait until later", False),  # her own "wait" inside her own sentence
            ("your alarm no", True),
            ("", False),
        ]
        for text, owner in cases:
            with self.subTest(text=text):
                self.assertEqual(owner_spoke(text, SPOKEN), owner)
        self.assertTrue(owner_spoke("set your", []))


class EchoWindowTests(unittest.TestCase):
    def test_quiet_until_violet_speaks(self):
        w = EchoWindow()
        self.assertFalse(w.live(0))
        self.assertFalse(w.under(0))
        w.mark(False, 5 * SR)  # no tail without speech before it
        self.assertFalse(w.live(5 * SR))

    def test_live_while_audible_and_for_the_tail(self):
        w = EchoWindow()
        w.mark(True, 10 * SR)
        self.assertTrue(w.live(10 * SR))
        self.assertTrue(w.live(60 * SR))
        w.mark(False, 20 * SR)
        self.assertTrue(w.live(20 * SR))
        self.assertTrue(w.live(20 * SR + int(0.8 * SR) - 1))
        self.assertFalse(w.live(20 * SR + int(0.8 * SR)))

    def test_under_ends_where_the_reply_stopped(self):
        w = EchoWindow()
        w.mark(True, 10 * SR)
        self.assertTrue(w.under(30 * SR))
        w.mark(False, 20 * SR)
        self.assertTrue(w.under(20 * SR - 1))  # still queued: recorded under her voice
        self.assertFalse(w.under(20 * SR))     # the tail: live, not under
        self.assertTrue(w.live(20 * SR))
        w.mark(True, 25 * SR)
        self.assertTrue(w.under(25 * SR))

    def test_queued_audio_is_judged_where_it_was_recorded(self):
        # The listener is 3 s behind when the reply stops: all of that backlog was recorded under it.
        w = EchoWindow()
        w.mark(True, 10 * SR)
        w.mark(False, 20 * SR)
        for heard in (17 * SR, 19 * SR, 20 * SR + SR // 2):
            self.assertTrue(w.live(heard))
        self.assertFalse(w.live(21 * SR))

    def test_repeated_reports_do_not_move_the_tail(self):
        w = EchoWindow()
        w.mark(True, 0)
        w.mark(False, SR)
        w.mark(False, 10 * SR)
        self.assertFalse(w.live(2 * SR))
        w.mark(True, 11 * SR)
        w.mark(False, 12 * SR)
        self.assertTrue(w.live(12 * SR + SR // 2))


if __name__ == "__main__":
    unittest.main()
