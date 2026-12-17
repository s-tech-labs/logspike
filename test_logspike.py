#!/usr/bin/env python3
# Tests for logspike: normalising, timestamps, spike detection, every flag, help and version.
#
# Copyright (c) 2026 S-Tech Solutions — https://stech-sol.com
# SPDX-License-Identifier: MIT

"""These tests double as usage examples.

Run from the repository root:  python3 -m unittest -v
"""

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import logspike

TOOL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "logspike.py")
BASE = datetime(2026, 12, 17, 10, 0, 0, tzinfo=timezone.utc)


def stamp(seconds):
    """An ISO 8601 UTC timestamp `seconds` after BASE, as apps usually log it."""
    return (BASE + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def burst_log():
    """Ten minutes of log: a steady health check, then a database error burst.

    - "GET /health" every 6 s for 10 minutes (10 per minute, steady)
    - "db timeout" once every 10 s for 5 minutes, then silence
    - "db timeout" 60 times in 30 s starting at minute 6 (the burst)
    """
    events = []
    for s in range(0, 600, 6):
        events.append((s, "INFO GET /health 200 in %dms" % (s % 9 + 1)))
    for s in range(0, 300, 10):
        events.append((s, "ERROR db timeout after %dms conn=0x%x" % (100 + s, s + 1)))
    for i in range(60):
        events.append((360 + i * 0.5, "ERROR db timeout after %dms conn=0x%x" % (200 + i, i + 7)))
    events.sort()
    return "".join("%s %s\n" % (stamp(s), msg) for s, msg in events)


def run_main(argv, stdin_text=None):
    """Run logspike.main(argv); return (exit code, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    code = 0
    with patch("sys.stdout", out), patch("sys.stderr", err):
        with patch("sys.stdin", io.StringIO(stdin_text or "")):
            try:
                logspike.main(argv)
            except SystemExit as exc:
                code = exc.code
    return code, out.getvalue(), err.getvalue()


class TempLogMixin:
    def write_log(self, text):
        fd, path = tempfile.mkstemp(suffix=".log")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        self.addCleanup(os.unlink, path)
        return path


class TestNormalizeLine(unittest.TestCase):
    """Variable parts of a line are replaced so similar lines group together."""

    def test_normalize_timestamp_iso(self):
        result = logspike.normalize_line("2024-01-15 10:30:45 error connecting to database")
        self.assertEqual(result, "{TIMESTAMP} error connecting to database")

    def test_normalize_timestamp_iso_t(self):
        result = logspike.normalize_line("2024-01-15T10:30:45.123Z error")
        self.assertEqual(result, "{TIMESTAMP} error")

    def test_normalize_timestamp_apache(self):
        result = logspike.normalize_line("10/Jan/2024:10:30:45 error")
        self.assertIn("{TIMESTAMP}", result)

    def test_normalize_unix_timestamp(self):
        result = logspike.normalize_line("1705311045 error connecting")
        self.assertEqual(result, "{UNIX_TIMESTAMP} error connecting")

    def test_normalize_uuid(self):
        line = "user 550e8400-e29b-41d4-a716-446655440000 logged in"
        self.assertEqual(logspike.normalize_line(line), "user {UUID} logged in")

    def test_normalize_ip(self):
        result = logspike.normalize_line("connection from 192.168.1.1 rejected")
        self.assertEqual(result, "connection from {IP} rejected")

    def test_normalize_hex(self):
        self.assertEqual(logspike.normalize_line("memory at 0x7ffe12345678"), "memory at {HEX}")

    def test_normalize_numbers(self):
        result = logspike.normalize_line("processed 42 items in 5 seconds")
        self.assertEqual(result, "processed {N} items in {N} seconds")

    def test_numbers_with_units_are_normalized(self):
        self.assertEqual(
            logspike.normalize_line("query took 523ms, retry in 1.5s"),
            "query took {N}ms, retry in {N}s",
        )

    def test_digits_inside_identifiers_are_kept(self):
        self.assertEqual(logspike.normalize_line("error E1001 from sha256"), "error E1001 from sha256")

    def test_normalize_combined(self):
        line = "2024-01-15 10:30:45 [192.168.1.1] user 550e8400-e29b-41d4-a716-446655440000: error code 500"
        self.assertEqual(
            logspike.normalize_line(line),
            "{TIMESTAMP} [{IP}] user {UUID}: error code {N}",
        )

    def test_same_error_different_values_group_together(self):
        a = logspike.normalize_line("2026-12-17T10:00:01Z ERROR timeout after 120ms from 10.0.0.1")
        b = logspike.normalize_line("2026-12-17T10:07:59Z ERROR timeout after 9000ms from 10.0.0.2")
        self.assertEqual(a, b)

    def test_normalize_no_change(self):
        line = "this is a static log message with no variables"
        self.assertEqual(logspike.normalize_line(line), line)

    def test_custom_group_regex(self):
        result = logspike.normalize_line("ERROR: disk full on /dev/sda1", r"ERROR: (.+)")
        self.assertEqual(result, "disk full on /dev/sda1")

    def test_custom_group_regex_no_groups(self):
        result = logspike.normalize_line("everything is fine", r"everything is fine")
        self.assertEqual(result, "everything is fine")

    def test_custom_group_regex_no_match_falls_back(self):
        result = logspike.normalize_line("WARN retry 3", r"ERROR: (.+)")
        self.assertEqual(result, "WARN retry {N}")

    def test_empty_line(self):
        self.assertEqual(logspike.normalize_line(""), "")

    def test_normalize_only_num(self):
        self.assertEqual(logspike.normalize_line("count: 9999"), "count: {N}")

    def test_ip_not_replaced_in_hex(self):
        self.assertIn("{IP}", logspike.normalize_line("addr 255.255.255.0 mask"))


class TestParseLogTime(unittest.TestCase):
    """The event time is read from the timestamp near the start of a line."""

    def test_iso_utc(self):
        ts = logspike.parse_log_time("2026-12-17T10:00:00Z ERROR x")
        self.assertEqual(ts, BASE.timestamp())

    def test_iso_with_fraction_and_offset(self):
        ts = logspike.parse_log_time("2026-12-17T12:00:00.250+02:00 ERROR x")
        self.assertEqual(ts, BASE.timestamp() + 0.25)

    def test_iso_offset_without_colon(self):
        ts = logspike.parse_log_time("2026-12-17 12:00:00+0200 ERROR x")
        self.assertEqual(ts, BASE.timestamp())

    def test_iso_without_zone_is_local_time(self):
        ts = logspike.parse_log_time("2026-12-17 10:00:00 ERROR x")
        self.assertEqual(ts, datetime(2026, 12, 17, 10, 0, 0).timestamp())

    def test_apache_access_log(self):
        line = '127.0.0.1 - - [17/Dec/2026:12:00:00 +0200] "GET / HTTP/1.1" 500 12'
        self.assertEqual(logspike.parse_log_time(line), BASE.timestamp())

    def test_no_timestamp(self):
        self.assertIsNone(logspike.parse_log_time("Traceback (most recent call last):"))

    def test_invalid_date_is_ignored(self):
        self.assertIsNone(logspike.parse_log_time("2026-13-45T99:00:00Z bogus"))

    def test_timestamp_far_into_line_is_ignored(self):
        line = "x" * 200 + " 2026-12-17T10:00:00Z"
        self.assertIsNone(logspike.parse_log_time(line))


class TestSlidingWindowCounter(unittest.TestCase):
    """Counts per pattern for the current window and the one before it."""

    def setUp(self):
        self.counter = logspike.SlidingWindowCounter(window_seconds=60)
        self.now = 1_000_000.0

    def test_add_and_count(self):
        self.counter.add("normalized line", "original line", self.now)
        counts, originals = self.counter.get_counts()
        self.assertEqual(counts["normalized line"], 1)
        self.assertEqual(originals["normalized line"], "original line")

    def test_multiple_identical_lines(self):
        for _ in range(5):
            self.counter.add("same", "same original", self.now)
        self.assertEqual(self.counter.count("same"), 5)

    def test_multiple_different_lines(self):
        self.counter.add("first", "first orig", self.now)
        self.counter.add("second", "second orig", self.now)
        counts, _ = self.counter.get_counts()
        self.assertEqual(counts, {"first": 1, "second": 1})

    def test_keeps_first_original(self):
        self.counter.add("same", "first original", self.now)
        self.counter.add("same", "second original", self.now + 1)
        _, originals = self.counter.get_counts()
        self.assertEqual(originals["same"], "first original")

    def test_purge_old_events(self):
        self.counter.add("old", "old line", self.now - 120)
        self.counter.add("new", "new line", self.now)
        self.counter.purge_old(self.now)
        counts, _ = self.counter.get_counts()
        self.assertNotIn("old", counts)
        self.assertIn("new", counts)

    def test_add_auto_purge(self):
        self.counter.add("old", "old line", self.now - 120)
        self.counter.add("new", "new line", self.now)
        counts, originals = self.counter.get_counts()
        self.assertEqual(counts, {"new": 1})
        self.assertEqual(originals, {"new": "new line"})

    def test_expired_events_move_to_previous_window(self):
        for offset in (0, 10, 20):
            self.counter.add("err", "err", self.now + offset)
        self.counter.purge_old(self.now + 75)
        self.assertEqual(self.counter.count("err"), 1)          # only +20 is within 60 s
        self.assertEqual(self.counter.previous_count("err"), 2)  # +0 and +10

    def test_previous_window_expires_too(self):
        self.counter.add("err", "err", self.now)
        self.counter.purge_old(self.now + 121)
        self.assertEqual(self.counter.count("err"), 0)
        self.assertEqual(self.counter.previous_count("err"), 0)

    def test_purge_reports_patterns_that_dropped(self):
        self.counter.add("a", "a", self.now)
        self.counter.add("b", "b", self.now + 30)
        self.assertEqual(self.counter.purge_old(self.now + 61), {"a"})

    def test_empty_counter(self):
        self.assertEqual(self.counter.get_counts(), ({}, {}))

    def test_zero_window(self):
        counter = logspike.SlidingWindowCounter(window_seconds=0)
        counter.add("test", "test", self.now)
        counter.add("test", "test", self.now + 1)
        self.assertEqual(counter.count("test"), 1)


class TestSpikeDetector(unittest.TestCase):
    """How lines turn into surface (warning), spike and receding events."""

    def feed(self, detector, timed_lines):
        events = []
        for seconds, text in timed_lines:
            events.extend(detector.process("%s %s" % (stamp(seconds), text)))
        return events

    def test_pattern_is_surfaced_once_it_reaches_the_threshold(self):
        detector = logspike.SpikeDetector(window=60, threshold=3, spike_ratio=200)
        events = self.feed(detector, [(i, "ERROR disk full") for i in range(5)])
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["count"], 3)
        self.assertFalse(events[0]["spike"])

    def test_surfaced_pattern_is_reported_again_each_window(self):
        detector = logspike.SpikeDetector(window=60, threshold=8, spike_ratio=200)
        events = self.feed(detector, [(i * 5, "ERROR disk full") for i in range(40)])
        times = [e["time"] - BASE.timestamp() for e in events]
        self.assertEqual(times, [35, 95, 155])

    def test_count_doubling_is_reported_without_waiting(self):
        detector = logspike.SpikeDetector(window=60, threshold=2, spike_ratio=200)
        events = self.feed(detector, [(i, "ERROR x") for i in range(8)])
        self.assertEqual([e["count"] for e in events], [2, 4, 8])

    def test_burst_after_quiet_period_is_a_spike(self):
        detector = logspike.SpikeDetector(window=60, threshold=5, spike_ratio=200)
        steady = [(s, "ERROR db timeout") for s in range(0, 180, 20)]  # 3 per minute
        burst = [(180 + i, "ERROR db timeout") for i in range(20)]
        events = self.feed(detector, steady + burst)
        spikes = [e for e in events if e["spike"]]
        self.assertTrue(spikes)
        first = spikes[0]
        self.assertGreaterEqual((first["count"] - first["previous"]) / first["previous"] * 100, 200)

    def test_spike_ratio_controls_sensitivity(self):
        steady = [(s, "ERROR db timeout") for s in range(0, 180, 10)]  # 6 per minute
        burst = [(180 + i, "ERROR db timeout") for i in range(15)]
        relaxed = logspike.SpikeDetector(window=60, threshold=5, spike_ratio=50)
        strict = logspike.SpikeDetector(window=60, threshold=5, spike_ratio=1000)
        self.assertTrue(any(e["spike"] for e in self.feed(relaxed, steady + burst)))
        self.assertFalse(any(e["spike"] for e in self.feed(strict, steady + burst)))

    def test_new_pattern_bursting_is_a_spike(self):
        detector = logspike.SpikeDetector(window=60, threshold=5, spike_ratio=200)
        background = [(s, "INFO heartbeat") for s in range(0, 200, 10)]
        burst = [(200 + i, "ERROR out of memory") for i in range(5)]
        events = self.feed(detector, sorted(background + burst))
        oom = [e for e in events if "out of memory" in e["line"]]
        self.assertTrue(oom and oom[0]["spike"])

    def test_no_spike_before_a_full_previous_window_exists(self):
        detector = logspike.SpikeDetector(window=60, threshold=5, spike_ratio=200)
        events = self.feed(detector, [(i, "ERROR startup burst") for i in range(50)])
        self.assertFalse(any(e["spike"] for e in events))

    def test_pattern_recedes_when_it_drops_below_threshold(self):
        detector = logspike.SpikeDetector(window=60, threshold=3, spike_ratio=200)
        lines = [(i, "ERROR disk full") for i in range(3)]
        lines += [(s, "INFO heartbeat") for s in range(70, 100, 10)]
        events = self.feed(detector, lines)
        receding = [e for e in events if e["receding"]]
        self.assertEqual(len(receding), 1)
        self.assertIn("disk full", receding[0]["line"])

    def test_periodic_report_flags_falling_counts_as_receding(self):
        detector = logspike.SpikeDetector(window=60, threshold=3, spike_ratio=200)
        busy = [(i * 2, "ERROR db timeout") for i in range(30)]       # 30 in the first minute
        calmer = [(60 + i * 12, "ERROR db timeout") for i in range(5)]  # 5 in the next
        events = self.feed(detector, busy + calmer)
        self.assertTrue(events[-1]["receding"])
        self.assertLess(events[-1]["count"], events[-1]["previous"])

    def test_lines_without_timestamps_use_the_wall_clock(self):
        detector = logspike.SpikeDetector(window=60, threshold=2, spike_ratio=200)
        detector.process("ERROR no timestamp here", wall_time=1000.0)
        events = detector.process("ERROR no timestamp here", wall_time=1001.0)
        self.assertEqual(events[0]["time"], 1001.0)
        self.assertEqual(detector.clock, None)  # still probing the first lines

    def test_log_clock_ignores_wall_time(self):
        detector = logspike.SpikeDetector(window=60, threshold=1, spike_ratio=200)
        events = detector.process(stamp(0) + " ERROR x", wall_time=5.0)
        self.assertEqual(detector.clock, "log")
        self.assertEqual(events[0]["time"], BASE.timestamp())

    def test_continuation_lines_take_the_previous_time(self):
        detector = logspike.SpikeDetector(window=60, threshold=1, spike_ratio=200)
        detector.process(stamp(30) + " ERROR crash", wall_time=5.0)
        events = detector.process("    at handler (app.js:10)", wall_time=9999.0)
        self.assertEqual(events[0]["time"], BASE.timestamp() + 30)

    def test_header_lines_before_the_first_timestamp_join_the_log_clock(self):
        detector = logspike.SpikeDetector(window=60, threshold=1, spike_ratio=200)
        detector.process("#Fields: date time status", wall_time=9_999_999_999.0)
        detector.process(stamp(0) + " ERROR x", wall_time=9_999_999_999.0)
        self.assertEqual(detector.counter.count("#Fields: date time status"), 1)

    def test_stream_without_timestamps_settles_on_wall_clock(self):
        detector = logspike.SpikeDetector(window=60, threshold=1, spike_ratio=200)
        for i in range(logspike.CLOCK_PROBE_LINES):
            detector.process("plain line", wall_time=float(i))
        self.assertEqual(detector.clock, "wall")
        events = detector.process("retry at 2026-12-17T10:00:00Z", wall_time=100.0)
        self.assertEqual(events[-1]["time"], 100.0)

    def test_log_jumping_back_starts_afresh(self):
        detector = logspike.SpikeDetector(window=60, threshold=1, spike_ratio=200)
        detector.process(stamp(3600) + " ERROR a")
        detector.process(stamp(0) + " ERROR a")
        self.assertEqual(detector.counter.count(logspike.normalize_line(stamp(0) + " ERROR a")), 1)

    def test_blank_lines_are_ignored(self):
        detector = logspike.SpikeDetector(window=60, threshold=1, spike_ratio=200)
        self.assertEqual(detector.process("   "), [])


class TestOutputFormatting(unittest.TestCase):
    def event(self, **kw):
        event = {"time": BASE.timestamp(), "count": 12, "previous": 3, "window": 60,
                 "line": "ERROR db timeout", "normalized": "ERROR db timeout",
                 "spike": False, "receding": False}
        event.update(kw)
        return event

    def test_surface_line(self):
        text = logspike.format_event(self.event())
        self.assertRegex(text, r"^\[\d\d:\d\d:\d\d\] \u26a0 12x in 60s \| ERROR db timeout$")

    def test_spike_line(self):
        text = logspike.format_event(self.event(spike=True))
        self.assertIn("\u25b2 12x in 60s", text)
        self.assertTrue(text.endswith("spike detected!"))

    def test_spike_line_in_quiet_mode_has_no_suffix(self):
        self.assertNotIn("spike detected", logspike.format_event(self.event(spike=True), quiet=True))

    def test_receding_line(self):
        text = logspike.format_event(self.event(receding=True, count=2))
        self.assertIn("\u25bc 2x in 60s", text)
        self.assertTrue(text.endswith("receding"))

    def test_long_lines_are_shortened(self):
        text = logspike.format_event(self.event(line="E" * 300))
        self.assertTrue(text.endswith("E" * 97 + "..."))

    def test_terminal_escape_sequences_are_neutralised(self):
        text = logspike.format_event(self.event(line="evil \x1b[2J\x1b]0;title\x07 line"))
        self.assertNotIn("\x1b", text)
        self.assertNotIn("\x07", text)

    def test_json_event(self):
        data = json.loads(logspike.event_json(self.event(spike=True)))
        self.assertEqual(data["count"], 12)
        self.assertEqual(data["previous"], 3)
        self.assertTrue(data["spike"])
        self.assertRegex(data["timestamp"], r"^\d\d:\d\d:\d\d$")

    def test_json_escapes_control_characters(self):
        self.assertNotIn("\x1b", logspike.event_json(self.event(line="a\x1b[31mb")))


class TestReadLines(unittest.TestCase):
    def test_strips_newlines_and_carriage_returns(self):
        lines = list(logspike.read_lines(io.StringIO("one\r\ntwo\nthree")))
        self.assertEqual(lines, ["one", "two", "three"])

    def test_overlong_lines_are_cut_and_the_rest_skipped(self):
        stream = io.StringIO("x" * 50 + "\nnext\n")
        self.assertEqual(list(logspike.read_lines(stream, max_length=10)), ["x" * 10, "next"])


BANNER = (
    "==> S-Tech Labs / logspike v0.4.1 <==\n"
    "\n"
    "  Description:  Streaming log frequency analyser. Detects error bursts by counting "
    "repeating patterns in real-time.\n"
    "  Repo:         https://github.com/s-tech-labs/logspike\n"
    "  License:      MIT\n"
    "  Copyright:    (c) 2026 S-Tech Solutions \u2014 https://stech-sol.com\n"
    "\n"
    "  Part of S-Tech Labs \u2014 https://labs.stech-sol.com\n"
)

# Every flag the website documents, as the help lists it (short and long form).
WEBSITE_FLAGS = ("-f, --file", "-w, --window", "-t, --threshold", "-r, --spike-ratio",
                 "-j, --json", "-q, --quiet", "-g, --group", "-V, --version")

WEBSITE_EXAMPLES = (
    "tail -f app.log | logspike",
    "logspike --file app.log --window 120 --threshold 5 --spike-ratio 300",
)

USAGE_HINT = "Run 'logspike --help' for usage.\n"


class TestHelpAndVersion(unittest.TestCase):
    """logspike --help, logspike --version and what a bad option prints."""

    def test_version_prints_the_banner(self):
        for flag in ("--version", "-V"):
            code, out, err = run_main([flag])
            self.assertEqual(code, 0)
            self.assertEqual(out, BANNER)
            self.assertEqual(err, "")

    def test_version_constant(self):
        self.assertEqual(logspike.VERSION, "0.4.1")

    def test_help_starts_with_name_version_and_description(self):
        for flag in ("--help", "-h"):
            code, out, err = run_main([flag])
            self.assertEqual(code, 0)
            self.assertEqual(err, "")
            self.assertTrue(out.startswith(
                "logspike v0.4.1 \u2014 Streaming log frequency analyser. Detects error bursts "
                "by counting repeating patterns in real-time.\n\n"), out)

    def test_help_lists_every_website_flag_with_its_short_form(self):
        _, out, _ = run_main(["--help"])
        for flag in WEBSITE_FLAGS + ("-h, --help",):
            self.assertIn("\n  " + flag + " ", out)
        self.assertIn("PCT% or more", out)

    def test_help_sections_and_manual_link(self):
        _, out, _ = run_main(["--help"])
        positions = [out.index("\n%s\n  " % heading)
                     for heading in ("Usage:", "Options:", "Examples:", "Exit status:")]
        self.assertEqual(positions, sorted(positions))
        self.assertIn("\n  2  Usage error (bad option or argument)\n", out)
        self.assertTrue(out.endswith("\n\nManual: https://labs.stech-sol.com/tools/logspike\n"))

    def test_help_shows_the_website_examples(self):
        _, out, _ = run_main(["--help"])
        for example in WEBSITE_EXAMPLES:
            self.assertIn("\n  " + example + "\n", out)

    def test_help_fits_80_columns(self):
        _, out, _ = run_main(["--help"])
        for line in out.splitlines()[1:]:
            self.assertLessEqual(len(line), 80, line)

    def test_unknown_option_is_a_usage_error(self):
        code, out, err = run_main(["--bogus"])
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertEqual(err, "logspike: unrecognized arguments: --bogus\n" + USAGE_HINT)

    def test_bad_value_is_a_usage_error(self):
        code, _, err = run_main(["--threshold", "lots"])
        self.assertEqual(code, 2)
        self.assertTrue(err.startswith("logspike: argument --threshold/-t: invalid integer"), err)
        self.assertTrue(err.endswith(USAGE_HINT))


class TestCommandLine(TempLogMixin, unittest.TestCase):
    """Every documented flag, driven through main()."""

    def test_defaults(self):
        args = logspike.build_parser().parse_args([])
        self.assertEqual((args.window, args.threshold, args.spike_ratio), (60, 10, 200.0))
        self.assertFalse(args.json or args.quiet)

    def test_file_not_found(self):
        code, _, err = run_main(["--file", "/nonexistent/dir/app.log"])
        self.assertEqual(code, 1)
        self.assertIn("file not found", err)

    def test_file_is_a_directory(self):
        code, _, err = run_main(["--file", tempfile.gettempdir()])
        self.assertEqual(code, 1)
        self.assertIn("cannot read", err)

    def test_invalid_group_regex(self):
        code, _, err = run_main(["--group", "("])
        self.assertEqual(code, 2)
        self.assertTrue(err.startswith("logspike: invalid --group regex"), err)
        self.assertTrue(err.endswith(USAGE_HINT))

    def test_window_must_be_positive(self):
        code, _, err = run_main(["--window", "0"])
        self.assertEqual(code, 2)
        self.assertIn("must be 1 or more", err)

    def test_threshold_must_be_a_number(self):
        code, _, _ = run_main(["--threshold", "lots"])
        self.assertEqual(code, 2)

    def test_website_file_example(self):
        """logspike --file app.log --window 120 --threshold 5 --spike-ratio 300"""
        path = self.write_log(burst_log())
        code, out, err = run_main(["--file", path, "--window", "120", "--threshold", "5",
                                   "--spike-ratio", "300"])
        self.assertEqual(code, 0)
        self.assertIn("monitoring %s for patterns" % path, out)
        self.assertIn("spike detected!", out)
        self.assertIn("db timeout", out)
        self.assertIn("[summary]", err)

    def test_stdin_example(self):
        """tail -f app.log | logspike  (here: the log arrives on stdin)"""
        code, out, _ = run_main([], stdin_text=burst_log())
        self.assertEqual(code, 0)
        self.assertIn("monitoring stdin for patterns", out)
        self.assertIn("\u26a0", out)
        self.assertIn("GET /health", out)

    def test_short_flags(self):
        path = self.write_log(burst_log())
        code, out, _ = run_main(["-f", path, "-w", "60", "-t", "5", "-r", "300", "-q"])
        self.assertEqual(code, 0)
        self.assertTrue(out.strip())

    def test_quiet_shows_only_spikes(self):
        path = self.write_log(burst_log())
        _, out, err = run_main(["--file", path, "--threshold", "5", "--quiet"])
        lines = out.strip().splitlines()
        self.assertTrue(lines)
        self.assertTrue(all("\u25b2" in line for line in lines))
        self.assertNotIn("monitoring", out)
        self.assertEqual(err, "")

    def test_quiet_with_nothing_to_report_prints_nothing(self):
        code, out, _ = run_main(["--quiet", "--threshold", "1"], stdin_text="line one\n")
        self.assertEqual(code, 0)
        self.assertEqual(out, "")

    def test_json_lines(self):
        path = self.write_log(burst_log())
        _, out, _ = run_main(["--file", path, "--threshold", "5", "--json"])
        records = [json.loads(line) for line in out.splitlines()]
        self.assertTrue(records)
        self.assertEqual(set(records[0]), {"timestamp", "time", "count", "previous", "window",
                                           "line", "normalized", "spike", "receding"})
        self.assertTrue(any(r["spike"] for r in records))

    def test_json_with_quiet_emits_only_spikes(self):
        path = self.write_log(burst_log())
        _, out, _ = run_main(["--file", path, "-t", "5", "-j", "-q"])
        records = [json.loads(line) for line in out.splitlines()]
        self.assertTrue(records and all(r["spike"] for r in records))

    def test_group_regex_groups_by_capture(self):
        log = "".join("%s ERROR [req-%d] disk full on /dev/sda%d\n" % (stamp(i), i, i % 3)
                      for i in range(4))
        path = self.write_log(log)
        _, out, _ = run_main(["-f", path, "-t", "4", "-j", "-g", r".*ERROR \[[^]]+\] (disk full)"])
        records = [json.loads(line) for line in out.splitlines()]
        self.assertEqual(records[0]["normalized"], "disk full")
        self.assertEqual(records[0]["count"], 4)

    def test_invalid_utf8_does_not_crash(self):
        fd, path = tempfile.mkstemp(suffix=".log")
        with os.fdopen(fd, "wb") as fh:
            fh.write(b"ok line\n\xff\xfe broken bytes\n" * 3)
        self.addCleanup(os.unlink, path)
        code, out, _ = run_main(["-f", path, "-t", "3"])
        self.assertEqual(code, 0)
        self.assertIn("broken bytes", out)


class TestInstalledScript(unittest.TestCase):
    """The website installs the script as a symlink in /usr/local/bin."""

    def test_runs_through_a_symlink_from_another_directory(self):
        if not os.access(TOOL, os.X_OK):
            self.skipTest("logspike.py is not executable")
        with tempfile.TemporaryDirectory() as tmp:
            link = os.path.join(tmp, "logspike")
            os.symlink(TOOL, link)
            result = subprocess.run([link, "--version"], cwd=tmp, capture_output=True,
                                    text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, BANNER)

    def test_help_through_a_symlink_names_the_tool(self):
        if not os.access(TOOL, os.X_OK):
            self.skipTest("logspike.py is not executable")
        with tempfile.TemporaryDirectory() as tmp:
            link = os.path.join(tmp, "logspike")
            os.symlink(TOOL, link)
            result = subprocess.run([link, "--help"], cwd=tmp, capture_output=True,
                                    text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(result.stdout.startswith("logspike v0.4.1 \u2014 "))

    def test_errors_name_the_tool_not_the_file(self):
        """Run as logspike.py, messages still say logspike."""
        result = subprocess.run([sys.executable, TOOL, "--bogus"], capture_output=True,
                                text=True, timeout=30)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertEqual(result.stderr, "logspike: unrecognized arguments: --bogus\n" + USAGE_HINT)

    def test_output_piped_into_head_exits_cleanly(self):
        """logspike -f big.log -t 1 | head -1"""
        fd, path = tempfile.mkstemp(suffix=".log")
        with os.fdopen(fd, "w") as fh:
            fh.write("".join("unique line %d x\n" % i for i in range(1, 50000)).replace("1", "a"))
        self.addCleanup(os.unlink, path)
        proc = subprocess.Popen([sys.executable, TOOL, "-t", "1", "-f", path],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        proc.stdout.readline()
        proc.stdout.close()
        err = proc.stderr.read().decode()
        proc.stderr.close()
        self.assertEqual(proc.wait(timeout=60), 0)
        self.assertNotIn("Traceback", err)


if __name__ == "__main__":
    unittest.main()
