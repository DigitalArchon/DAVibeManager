"""The price nano-gpt takes out of a TEE/ reply, put back (llm/tee_price.py). DA Assistant's tests,
ported (Dec 2026).

The replies here are made up, in the shapes RedPill's gateway sends (live, Dec 26 2026): a
stream with one `usage` at its end, one with the usage so far in every piece, and a whole
reply. Each is signed as RedPill returned it, and arrives as nano-gpt passes it on.
"""

import hashlib
import json
import os
import threading
import time
import tracemalloc
import unittest
from unittest import mock

from davibemanager.llm import tee_price


def still():
    """A clock that never moves: every price is tried, however slow the machine."""
    return 0


GLM = (1400, 4400, 260)                 # RedPill's for GLM 5.3, per million: $1.40, $4.40


def compact(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


def usage(sent, answered, cached=0):
    return {"prompt_tokens": sent, "total_tokens": sent + answered,
            "completion_tokens": answered,
            "prompt_tokens_details": {"cached_tokens": cached}}


def cost(sent, answered, rates, cached=0):
    in_, out, kept = rates
    return tee_price.written((sent - cached) * in_ + cached * (kept or 0) + answered * out)


def piece(delta=None, used=None, price=None):
    """One event of a stream, with the price its gateway wrote where one is given."""
    body = {"id": "req_1", "object": "chat.completion.chunk", "model": "z-ai/glm-5.3",
            "choices": [] if delta is None else [{"index": 0, "delta": delta}]}
    if used is not None:
        body["usage"] = {**used, **({"cost": "PRICE"} if price else {})}
    return "data: " + compact(body).replace('"PRICE"', price or "") + "\n\n"


def at_its_end(text="Zwölf Flüsse 🌊, a \"quoted\" word", sent=19, answered=38, cached=0,
               rates=GLM, **other):
    """(as signed, as it arrives): a stream with one usage, in its last event."""
    price = cost(sent, answered, rates, cached)
    start = piece({"role": "assistant", "content": ""}) + piece({"content": text})
    used = usage(sent, answered, cached)
    return tuple((start + piece(None, used, p) + "data: [DONE]\n\n").encode()
                 for p in (price, other.get("left")))


def in_each(rates, words=("One", " two", " three"), sent=74):
    """The same for a stream with the usage so far in every event."""
    def made(priced):
        return ("".join(piece({"content": word}, usage(sent, n),
                              cost(sent, n, rates) if priced else None)
                        for n, word in enumerate(words, 1)) + "data: [DONE]\n\n").encode()
    return made(True), made(False)


def carried(data, rates=None):
    kept = tee_price.Carried(rates)
    for at in range(0, len(data), 7):
        kept.update(data[at:at + 7])
    return kept


def restored(signed, came, rates=None, **more):
    return tee_price.restored(carried(came, rates), hashlib.sha256(signed).hexdigest(),
                              **more)


class PutBack(unittest.TestCase):
    def test_a_price_at_a_listed_rate_makes_the_reply_the_one_signed(self):
        signed, came = at_its_end()
        self.assertNotEqual(signed, came)
        self.assertEqual(restored(signed, came), "0.0001938")

    def test_a_price_at_no_listed_rate_is_found_too(self):
        signed, came = at_its_end(rates=(1730, 9990, None))
        with mock.patch.object(tee_price, "LISTED", ()):
            self.assertEqual(restored(signed, came), cost(19, 38, (1730, 9990, None)))

    def test_and_in_a_long_reply(self):
        signed, came = at_its_end(sent=2311, answered=6005, rates=(120, 370, None))
        with mock.patch.object(tee_price, "LISTED", ()):
            self.assertEqual(restored(signed, came), cost(2311, 6005, (120, 370, None)))

    def test_what_was_cached_is_charged_at_its_own_rate(self):
        signed, came = at_its_end(sent=900, cached=832)
        self.assertEqual(restored(signed, came), cost(900, 38, GLM, 832))
        signed, came = at_its_end(sent=30, answered=4, cached=20, rates=(420, 60, 7))
        self.assertEqual(restored(signed, came), cost(30, 4, (420, 60, 7), 20),
                         "a rate finer than a cent, and not listed")

    def test_a_reply_with_the_usage_so_far_in_every_piece_has_a_price_in_each(self):
        signed, came = in_each((150, 600, None))
        self.assertEqual(restored(signed, came), cost(74, 3, (150, 600, None)))

    def test_there_what_nano_gpt_charges_is_tried_as_well(self):
        signed, came = in_each((970, 1310, None))
        self.assertEqual(restored(signed, came), tee_price.UNTOLD)
        self.assertEqual(restored(signed, came, rates=(970, 1310, None)),
                         cost(74, 3, (970, 1310, None)))

    def test_a_whole_reply(self):
        body = {"id": "req_1", "choices": [{"index": 0, "message": {"content": "ok"}}],
                "usage": usage(19, 38)}
        came = compact(body)
        signed = came[:-2] + ',"cost":0.0001938}}'
        self.assertEqual(restored(signed.encode(), came.encode()), "0.0001938")

    def test_a_price_is_written_out_as_the_gateway_writes_it(self):
        for price, text in ((193800, "0.0001938"), (11350, "0.00001135"), (0, "0.0"),
                            (26475200, "0.0264752"), (2 * 10 ** 9, "2.0"),
                            (10000, "0.00001"), (9999, "9.999e-6"), (4050, "4.05e-6"),
                            (9000, "9e-6"), (300, "3e-7"), (6, "6e-9")):
            self.assertEqual(tee_price.written(price), text)

    def test_a_short_replys_price_is_written_with_an_exponent(self):
        """Live (Dec 26 2026): 26 of 36 replies of TEE/glm-5.3-flash, the short ones."""
        came = at_its_end("ok", sent=17, answered=3)[1]
        signed = came.replace(b'"cached_tokens":0}}', b'"cached_tokens":0},"cost":4.05e-6}')
        self.assertNotEqual(signed, came)
        self.assertEqual(restored(signed, came), "4.05e-6")

    def test_a_price_between_whole_cents_is_found_too(self):
        """Only whole cents were tried with nothing cached: a model listed at $0.285 and
        $1.145 would have had every reply called changed (Dec 30 2026)."""
        signed, came = at_its_end(rates=(285, 1145, None))
        self.assertEqual(restored(signed, came, clock=still),
                         cost(19, 38, (285, 1145, None)))

    def test_and_one_dearer_than_most_where_nano_gpt_lists_the_model_so(self):
        signed, came = at_its_end(sent=3, answered=2, rates=(6000, 30_000, None))
        self.assertEqual(restored(signed, came, clock=still), tee_price.MORE)
        self.assertEqual(restored(signed, came, rates=(6300, 31_500, 600), clock=still),
                         cost(3, 2, (6000, 30_000, None)))

    def test_a_reply_that_cost_nothing(self):
        for nothing in ("0.0", "0"):
            came = at_its_end(rates=(0, 0, None))[1]
            signed = came.replace(b'"cached_tokens":0}}',
                                  b'"cached_tokens":0},"cost":' + nothing.encode() + b"}")
            self.assertNotEqual(signed, came)
            self.assertEqual(restored(signed, came), nothing)


class NothingElse(unittest.TestCase):
    """No other change is taken for a price that was taken out."""

    def test_a_changed_word_is_more(self):
        signed, came = at_its_end()
        for old, new in (("quoted", "quotes"), ("🌊", ""), ("[DONE]\n\n", "[DONE]\n")):
            changed = came.decode().replace(old, new).encode()
            self.assertEqual(restored(signed, changed, clock=still), tee_price.MORE, old)

    def test_so_are_changed_token_counts_and_an_added_piece(self):
        signed, came = at_its_end()
        for changed in (came.replace(b'"total_tokens":57', b'"total_tokens":58'),
                        came.replace(b"data: [DONE]", piece({"content": "!"}).encode()
                                     + b"data: [DONE]")):
            self.assertNotEqual(changed, came)
            self.assertEqual(restored(signed, changed, clock=still), tee_price.MORE)

    def test_a_reply_with_no_usage_or_with_a_price_has_none_missing(self):
        signed, came = at_its_end()
        self.assertEqual(restored(signed, came.replace(b'"usage"', b'"used"')),
                         tee_price.MORE)
        self.assertEqual(restored(signed, at_its_end(left="0.5")[1]), tee_price.MORE)

    def test_the_word_in_the_answer_is_not_its_usage(self):
        text = 'data: {"usage":{"prompt_tokens":1}}'
        signed, came = at_its_end(text=text)
        self.assertEqual(restored(signed, came), "0.0001938")
        _signed, came = at_its_end(text=text)
        self.assertEqual(restored(b"other", came.replace(b'"usage":{"p', b'"used":{"p')),
                         tee_price.MORE)

    def test_a_usage_that_cannot_be_read_is_more(self):
        signed, _came = at_its_end()
        for broken in (b'{"usage":{"prompt_tokens":', b'{"usage":{"prompt_tokens":-1}}',
                       b'{"usage":{"prompt_tokens":true,"completion_tokens":1}}',
                       b'{"usage":{}}', b'{"usage":{"a":"\xff"}}',
                       b'{"usage":' + b'{"a":' * 10_000):
            self.assertEqual(restored(signed, broken), tee_price.MORE, broken[:50])


class Limits(unittest.TestCase):
    def test_the_search_ends_in_time_and_says_it_could_not_tell(self):
        signed, came = at_its_end(sent=90_000, answered=30_000, cached=1000,
                                  rates=(4990, 24990, 13))
        ticks = iter([0, *[tee_price.SEARCH_SECONDS + 1] * 9])
        self.assertEqual(restored(signed, came, clock=lambda: next(ticks)),
                         tee_price.UNTOLD)

    def test_whole_cents_alone_are_not_every_price(self):
        """Once they had all been tried, a long reply priced between them was said to be
        changed by more than its price, which nobody had found out."""
        signed, came = at_its_end(sent=500, answered=2000, rates=(285, 1145, None))
        with mock.patch.multiple(tee_price, DEAREST_SENT=100, DEAREST_ANSWERED=100):
            began, looks = time.monotonic(), iter(range(10 ** 9))
            self.assertEqual(restored(signed, came, clock=lambda: next(looks)),
                             tee_price.UNTOLD)
            self.assertLess(time.monotonic() - began, 20)

    def test_a_reply_sent_two_bytes_at_a_time_takes_about_its_own_size(self):
        """Each piece kept as an object of its own took 28 times the reply: 900 MB for
        the longest one kept (Dec 30 2026)."""
        kept, size = tee_price.Carried(), 400_000
        data = os.urandom(size)
        tracemalloc.start()
        try:
            for at in range(0, size, 2):
                kept.update(data[at:at + 2])
            held = tracemalloc.get_traced_memory()[0]
        finally:
            tracemalloc.stop()
        self.assertEqual(kept.data, data)
        self.assertLess(held, 2 * size)

    def test_a_line_full_of_usages_is_not_read_over_and_over(self):
        """Each is read with the rest of its line: 32 MB of them on one line was hours of
        copying, on the thread the reply came on (SealedLore, Dec 29 2026)."""
        one = b'"usage":{"prompt_tokens":1,"completion_tokens":1},'
        for data in (b"data: {" + one * 20_000 + b'"a":1}\n\n',
                     (b"data: {" + one * 1000 + b'"a":1}\n\n') * 700):
            with mock.patch.object(tee_price, "_places", side_effect=AssertionError):
                self.assertEqual(restored(b"other", data), tee_price.UNTOLD)

    def test_nor_is_what_follows_a_lone_one_hashed_for_each_price(self):
        """With 30 MB after it, looking at the clock every 2,048 prices was an hour
        between looks."""
        signed, came = at_its_end()
        after = b": " + b"x" * tee_price.AFTER_USAGE_MOST_BYTES + b"\n\n"
        with mock.patch.object(tee_price, "_places", side_effect=AssertionError):
            self.assertEqual(restored(signed + after, came + after), tee_price.UNTOLD)
        # A guard: with a usage in every piece there is as much after the first of any
        # long reply, and its prices are tried.
        signed, came = in_each((150, 600, None), words=("The", " tide") * 400)
        self.assertGreater(len(came), tee_price.AFTER_USAGE_MOST_BYTES)
        self.assertNotIn(restored(signed, came), (tee_price.MORE, tee_price.UNTOLD))

    def test_a_stop_ends_the_search(self):
        _signed, came = at_its_end(sent=90_000, answered=30_000, cached=1000)
        stop = threading.Event()
        with mock.patch.object(tee_price, "SEARCH_SECONDS", 60):
            timer = threading.Timer(0.2, stop.set)
            timer.start()
            began = time.monotonic()
            self.assertEqual(restored(b"other", came, stop=stop), tee_price.UNTOLD)
            self.assertTrue(stop.is_set())
            # Pressed before it began, it is over at its first look.
            self.assertEqual(restored(b"other", came, stop=stop), tee_price.UNTOLD)
            self.assertLess(time.monotonic() - began, 20)

    def test_bytes_that_were_not_kept_cannot_be_told(self):
        self.assertEqual(tee_price.restored(None, "0" * 64), tee_price.UNTOLD)

    def test_a_reply_too_long_to_keep_is_hashed_all_the_same(self):
        signed, came = at_its_end()
        with mock.patch.object(tee_price, "MAX_KEPT_BYTES", 100):
            kept = carried(came)
            self.assertIsNone(kept.data)
            self.assertEqual(kept.hexdigest(), hashlib.sha256(came).hexdigest())
            self.assertEqual(tee_price.restored(kept, hashlib.sha256(signed).hexdigest()),
                             tee_price.UNTOLD)
