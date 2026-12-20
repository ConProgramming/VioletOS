"""Violet's own voice, heard back through the phone's microphone.

The phone plays the reply on its loudspeaker while its microphone streams to
the Mac, so some of the reply returns as "speech". Two cheap tests tell it
from the owner, with no change to the phone:

- ``EchoWindow``: was the reply audible on the phone when the speech began
  (``under``), or had it only just ended (``live``)? Counted on the
  microphone's sample clock, so audio still queued when the reply ended is
  judged as it was recorded.
- ``is_self_echo``: is the transcript a run of what Violet just said?
- ``owner_spoke``: does a transcript so far already hold words that are not hers?

No numpy here: the conductor and the unit tests import this without it.
"""

from __future__ import annotations

import difflib
import re

from .textnorm import speakable

SR = 16_000
TAIL_S = 0.8  # the room and the phone's player ring on after the last report

TAIL_WORDS = 8  # of a reply that has ended, only this much can still be on its way
# One-word answers to a question Violet has just asked: hers too, but never dropped.
_ANSWERS = frozenset("yes yeah yep no nope okay ok sure".split())

_WORD = re.compile(r"[a-z]+(?:'[a-z]+)*")


def words(text: str) -> list[str]:
    """Lower-case words as spoken: "6:30" and "six thirty" compare equal."""

    return _WORD.findall(speakable(text).lower())


def _commands(text: str) -> tuple[set[str], set[str]]:
    """(stop and hold words, hold keys) in ``text``, in the conductor's own spelling."""

    from .codex_conductor import _HOLD_KEYS, _STOP_WORDS, _words  # not at import: it imports this module

    said = set(_words(text))
    return said & (_STOP_WORDS | _HOLD_KEYS), said & _HOLD_KEYS


def _spoken(spoken_texts) -> list[str]:
    return [w for text in spoken_texts for w in words(text)]


def _garbled(a: str, b: str) -> bool:
    """One word misheard as the other ("Sam" / "Pam", "morning" / "warning"), not another word ("mom" / "dad")."""

    return difflib.SequenceMatcher(None, a, b).ratio() >= 0.6


def _slack(n: int) -> int:
    """Words of an ``n``-word transcript the recognizer may garble or drop (see ``_run_cost``)."""

    return 1 if n < 6 else max(2, n // 6)


def _run_cost(said: list[str], spoken: list[str]) -> int:
    """How far ``said`` is from one in-order run of ``spoken`` (the run may
    start and end anywhere): 1 for each word of hers garbled or dropped, 2 for
    each word she did not say, so 3 for another word in place of hers. An
    answer made of her words ("send it to Dad") is then never a short run."""

    row = [0] * (len(spoken) + 1)
    for i, w in enumerate(said, 1):
        new = [2 * i]
        for j, s in enumerate(spoken, 1):
            swap = 0 if w == s else 1 if _garbled(w, s) else 3
            new.append(min(row[j - 1] + swap, row[j] + 2, new[j - 1] + 1))
        row = new
    return min(row)


def is_self_echo(text: str, spoken_texts, under: bool = True) -> bool:
    """A final transcript that is Violet's recent speech and not the owner's.

    ``under``: the speech began while her reply was audible. Then three or
    more words are echo when they are one run of what she said, in order,
    less a word or two the recognizer garbled; one or two words when they
    are hers exactly and are no answer or command. Speech that began just
    after she stopped can only be the end of the reply: three or more words
    from its last ``TAIL_WORDS``, never one or two (that is how the owner
    answers a question). A stop or hold word she did not say is the owner's.
    """

    said = words(text)
    spoken = _spoken(spoken_texts)
    if not under:
        spoken = spoken[-TAIL_WORDS:]
    if not said or not spoken:
        return False
    commands, _ = _commands(text)
    if len(said) < 3:
        if not under or commands or _ANSWERS & set(said):
            return False
        return said[0] in spoken if len(said) == 1 else tuple(said) in set(zip(spoken, spoken[1:]))
    if any(w not in spoken for w in commands):
        return False
    return _run_cost(said, spoken) <= _slack(len(said))


def owner_spoke(text: str, spoken_texts) -> bool:
    """A transcript so far that already shows the owner: two words Violet did
    not say, a stop or hold word she did not say, or a short "stop" / "hold on"."""

    said = words(text)
    known = set(_spoken(spoken_texts))
    commands, hold = _commands(text)
    if any(w not in known for w in commands) or (hold and len(said) < 3):
        return True
    return sum(w not in known for w in said) >= 2


class EchoWindow:
    """Where the reply stands on the microphone's sample clock. ``mark`` takes
    the samples pushed to the listener so far, ``under`` and ``live`` the
    samples it has processed: a frame queued before the reply stopped still
    counts as recorded under it. ``under``: the reply was audible on the
    phone. ``live``: that, or it stopped less than ``TAIL_S`` of audio ago."""

    def __init__(self, tail_s: float = TAIL_S, rate: int = SR):
        self.tail = int(tail_s * rate)
        self._state = (False, -self.tail)  # (audible, sample at which it last stopped); replaced whole

    def mark(self, audible: bool, pushed_samples: int) -> None:
        was, end = self._state
        if bool(audible) != was:
            self._state = (bool(audible), end if audible else pushed_samples)

    def under(self, heard_samples: int) -> bool:
        audible, end = self._state
        return audible or heard_samples < end

    def live(self, heard_samples: int) -> bool:
        audible, end = self._state
        return audible or heard_samples < end + self.tail
