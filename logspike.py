#!/usr/bin/env python3
# logspike — Streaming log frequency analyser. Detects error bursts by counting repeating patterns in real-time.
#
# Copyright (c) 2026 S-Tech Solutions — https://stech-sol.com
# SPDX-License-Identifier: MIT
# https://github.com/s-tech-labs/logspike · https://labs.stech-sol.com/tools/logspike

"""Reads log lines from stdin or a file, uses a sliding time window to
count line frequencies, and surfaces lines that appear more than N
times in the window. Detects spikes by comparing the current window
with the previous one, and reports patterns as they recede.

If the first lines of the input carry timestamps (ISO 8601 or
Apache/nginx format), event times are read from the lines, so a saved
log file is analysed on its own timeline; lines without one take the
time of the line before. Otherwise the wall clock is used.
"""

import argparse
import json
import re
import sys
import time
from collections import deque
from datetime import datetime, timedelta, timezone

PROG = "logspike"
VERSION = "0.4.1"
DESCRIPTION = (
    "Streaming log frequency analyser. Detects error bursts by counting "
    "repeating patterns in real-time."
)
REPO_URL = "https://github.com/s-tech-labs/logspike"

VERSION_TEXT = (
    f"==> S-Tech Labs / {PROG} v{VERSION} <==\n"
    "\n"
    f"  Description:  {DESCRIPTION}\n"
    f"  Repo:         {REPO_URL}\n"
    "  License:      MIT\n"
    "  Copyright:    (c) 2026 S-Tech Solutions \u2014 https://stech-sol.com\n"
    "\n"
    "  Part of S-Tech Labs \u2014 https://labs.stech-sol.com\n"
)

HELP_TEXT = f"{PROG} v{VERSION} \u2014 {DESCRIPTION}\n" + """
Usage:
  <command> | logspike [options]
  logspike [options] --file <FILE>

Options:
  -f, --file <FILE>         Read from file instead of stdin
  -w, --window <SECONDS>    Time window in seconds (default: 60)
  -t, --threshold <N>       Min occurrences to surface a pattern (default: 10)
  -r, --spike-ratio <PCT>   Spike when a pattern's count grows by PCT% or more
                            over the previous window (default: 200)
  -j, --json                Output JSON lines
  -q, --quiet               Only show spikes, not regular events
  -g, --group <REGEX>       Group lines by the first capture group of this regex
  -h, --help                Show this help and exit
  -V, --version             Show version and licence and exit

Examples:
  tail -f app.log | logspike
  logspike --file app.log --window 120 --threshold 5 --spike-ratio 300
  logspike -f app.log -t 5 --quiet --json
  logspike -f app.log -g '.*(timeout|refused)'

Notes:
  Event times are read from ISO 8601 or Apache-style timestamps near the start
  of each line, so a saved log is analysed on its own timeline; input without
  timestamps uses the wall clock.

Exit status:
  0  Input read to the end (or stopped with Ctrl-C)
  1  The --file could not be read
  2  Usage error (bad option or argument)

Manual: https://labs.stech-sol.com/tools/logspike
"""

# Longest line kept, in characters; the rest of a longer line is dropped.
MAX_LINE_LENGTH = 8192
# Characters at the start of a line searched for its timestamp.
TIMESTAMP_SEARCH_SPAN = 128
# Longest line shown in text output.
DISPLAY_WIDTH = 100
# Seconds between progress summaries on stderr.
SUMMARY_INTERVAL = 60
# Non-empty lines read before choosing between the log clock and the wall clock.
CLOCK_PROBE_LINES = 5

# Patterns to normalize common variable data
TIMESTAMP_PATTERNS = [
    (re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b"), "{TIMESTAMP}"),
    (re.compile(r"\b\d{2}/\w{3}/\d{4}:\d{2}:\d{2}:\d{2}\b"), "{TIMESTAMP}"),
    (re.compile(r"\b\d{10,}\b"), "{UNIX_TIMESTAMP}"),  # Unix timestamps
]

UUID_PATTERN = (re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
), "{UUID}")

IP_PATTERN = (re.compile(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b"), "{IP}")

HEX_PATTERN = (re.compile(r"\b0x[0-9a-fA-F]+\b"), "{HEX}")

# Numbers, including those with a unit attached ("523ms", "1.5s"), but not
# digits inside identifiers ("E1001", "sha256").
NUM_PATTERN = (re.compile(r"(?<![\w.])\d+(?:\.\d+)?"), "{N}")

# Patterns used to read the event time of a line
ISO_TIME = re.compile(
    r"(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(\.\d+)?"
    r"(Z|[+-]\d{2}:?\d{2})?"
)
CLF_TIME = re.compile(
    r"(\d{2})/([A-Za-z]{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2})(?: ([+-]\d{4}))?"
)
MONTHS = {
    name: number
    for number, name in enumerate(
        ("jan", "feb", "mar", "apr", "may", "jun",
         "jul", "aug", "sep", "oct", "nov", "dec"),
        start=1,
    )
}

# C0 and C1 control characters (tab excepted), which could drive the terminal
CONTROL_CHARS = re.compile(r"[\x00-\x08\x0a-\x1f\x7f-\x9f]")


def normalize_line(line, custom_group_regex=None):
    """Normalize a log line by replacing common variable patterns."""
    if custom_group_regex:
        match = re.match(custom_group_regex, line)
        if match:
            # Use the matched group if there are groups, otherwise use the full match
            groups = match.groups()
            if groups:
                return groups[0]
            return match.group(0)

    # UUIDs first: their last group is 12 digits long and would
    # otherwise be taken for a Unix timestamp.
    result = UUID_PATTERN[0].sub(UUID_PATTERN[1], line)
    for pattern, replacement in TIMESTAMP_PATTERNS:
        result = pattern.sub(replacement, result)
    result = IP_PATTERN[0].sub(IP_PATTERN[1], result)
    result = HEX_PATTERN[0].sub(HEX_PATTERN[1], result)
    result = NUM_PATTERN[0].sub(NUM_PATTERN[1], result)
    return result


def _parse_offset(text):
    """Turn 'Z', '+02:00' or '-0700' into a timezone, or None if absent."""
    if not text:
        return None
    if text == "Z":
        return timezone.utc
    sign = -1 if text[0] == "-" else 1
    digits = text[1:].replace(":", "")
    return timezone(sign * timedelta(hours=int(digits[:2]), minutes=int(digits[2:])))


def parse_log_time(line):
    """Return the epoch time of the timestamp near the start of a line, or None.

    Timestamps without a zone are read as local time.
    """
    head = line[:TIMESTAMP_SEARCH_SPAN]
    try:
        m = ISO_TIME.search(head)
        if m:
            year, month, day, hour, minute, second = (int(g) for g in m.groups()[:6])
            micro = int((m.group(7) or ".0")[1:7].ljust(6, "0"))
            tz = _parse_offset(m.group(8))
            return datetime(year, month, day, hour, minute, second, micro, tzinfo=tz).timestamp()
        m = CLF_TIME.search(head)
        if m:
            month = MONTHS.get(m.group(2).lower())
            if month is None:
                return None
            tz = _parse_offset(m.group(7))
            return datetime(
                int(m.group(3)), month, int(m.group(1)),
                int(m.group(4)), int(m.group(5)), int(m.group(6)), tzinfo=tz,
            ).timestamp()
    except (ValueError, OverflowError, OSError):
        return None
    return None


def sanitize(text):
    """Replace control characters so log content cannot drive the terminal."""
    return CONTROL_CHARS.sub("?", text)


def read_lines(fh, max_length=MAX_LINE_LENGTH):
    """Yield lines from a text stream, without the newline, capped in length.

    A line longer than max_length is cut short and the rest of it skipped,
    so a stream without newlines cannot exhaust memory.
    """
    while True:
        chunk = fh.readline(max_length)
        if not chunk:
            return
        if chunk.endswith("\n") or len(chunk) < max_length:
            yield chunk.rstrip("\n").rstrip("\r")
            continue
        # Over-long line: keep the first part, discard the remainder.
        while True:
            rest = fh.readline(max_length)
            if not rest or rest.endswith("\n"):
                break
        yield chunk.rstrip("\r")


class SlidingWindowCounter:
    """Count occurrences within a sliding time window.

    The current window holds events no older than ``window_seconds``; the
    previous window holds the events in the ``window_seconds`` before that.
    Events are expected in time order.
    """

    def __init__(self, window_seconds):
        self.window_seconds = window_seconds
        self._current = deque()  # (timestamp, normalized_line)
        self._previous = deque()
        self._counts = {}
        self._prev_counts = {}
        self._originals = {}

    def add(self, normalized, original, timestamp=None):
        if timestamp is None:
            timestamp = time.time()
        self.purge_old(timestamp)
        self._current.append((timestamp, normalized))
        count = self._counts.get(normalized, 0)
        if count == 0:
            self._originals[normalized] = original
        self._counts[normalized] = count + 1

    def count(self, normalized):
        """Occurrences of a pattern in the current window."""
        return self._counts.get(normalized, 0)

    def previous_count(self, normalized):
        """Occurrences of a pattern in the window before the current one."""
        return self._prev_counts.get(normalized, 0)

    def original(self, normalized):
        """The first raw line seen for a pattern in the current window."""
        return self._originals.get(normalized, normalized)

    def get_counts(self):
        """Return dict of normalized_line -> count in current window."""
        return dict(self._counts), dict(self._originals)

    def purge_old(self, timestamp=None):
        """Slide the windows forward to ``timestamp``.

        Returns the set of patterns whose current-window count went down.
        """
        if timestamp is None:
            timestamp = time.time()
        cutoff = timestamp - self.window_seconds
        prev_cutoff = cutoff - self.window_seconds
        changed = set()
        while self._current and self._current[0][0] < cutoff:
            ts, norm = self._current.popleft()
            changed.add(norm)
            remaining = self._counts[norm] - 1
            if remaining:
                self._counts[norm] = remaining
            else:
                del self._counts[norm]
                del self._originals[norm]
            self._previous.append((ts, norm))
            self._prev_counts[norm] = self._prev_counts.get(norm, 0) + 1
        while self._previous and self._previous[0][0] < prev_cutoff:
            _, norm = self._previous.popleft()
            remaining = self._prev_counts[norm] - 1
            if remaining:
                self._prev_counts[norm] = remaining
            else:
                del self._prev_counts[norm]
        return changed

    def rebase(self, timestamp):
        """Move every stored event to ``timestamp`` (used when the clock changes)."""
        self._current = deque((timestamp, norm) for _, norm in self._current)
        self._previous = deque((timestamp, norm) for _, norm in self._previous)

    def active_patterns(self, threshold):
        """Number of patterns at or above ``threshold`` in the current window."""
        return sum(1 for c in self._counts.values() if c >= threshold)

    def unique_patterns(self):
        return len(self._counts)


class SpikeDetector:
    """Turn a stream of log lines into surface, spike and receding events.

    A pattern is surfaced when its count in the current window reaches the
    threshold, and reported again once per window while it stays there, or
    sooner if its count doubles.
    Once the stream covers a full previous window, it is a spike when its
    count has grown by at least ``spike_ratio`` percent over that window
    (or it was absent from it). It recedes when its count falls below the
    previous window's, or below the threshold.
    """

    def __init__(self, window, threshold, spike_ratio, group=None):
        self.window = window
        self.threshold = threshold
        self.spike_ratio = spike_ratio
        self.group = group
        self.counter = SlidingWindowCounter(window)
        self.surfaced = {}  # normalized -> {"reported": ts, "count": n, "spiking": bool, "line": str}
        self.start = None
        self.last_time = None
        self.clock = None  # "log" or "wall" once chosen
        self.probed = 0

    def reset(self):
        self.counter = SlidingWindowCounter(self.window)
        self.surfaced = {}
        self.start = None
        self.last_time = None

    def event_time(self, line, wall_time):
        """Pick the time of a line and keep the stream clock moving forward."""
        ts = parse_log_time(line) if self.clock != "wall" else None
        if self.clock is None:
            self.probed += 1
            if ts is not None:
                # The log carries its own times: move any earlier lines onto them.
                self.clock = "log"
                if self.start is not None:
                    self.counter.rebase(ts)
                    for state in self.surfaced.values():
                        state["reported"] = ts
                    self.start = self.last_time = ts
            elif self.probed >= CLOCK_PROBE_LINES:
                self.clock = "wall"
        if ts is None:
            ts = self.last_time if self.clock == "log" else wall_time
        elif self.last_time is not None and ts < self.last_time - self.window:
            # The log jumped back by more than a window (another file, or
            # rotated logs read out of order): start counting afresh.
            self.reset()
        if self.last_time is not None and ts < self.last_time:
            ts = self.last_time  # small reorderings are folded forward
        if self.start is None:
            self.start = ts
        self.last_time = ts
        return ts

    def _event(self, norm, line, ts, count, previous, spike, receding):
        return {
            "time": ts,
            "count": count,
            "previous": previous,
            "window": self.window,
            "line": line,
            "normalized": norm,
            "spike": spike,
            "receding": receding,
        }

    def process(self, line, wall_time=None):
        """Feed one line; return the list of events it triggers."""
        if not line.strip():
            return []
        if wall_time is None:
            wall_time = time.time()
        ts = self.event_time(line, wall_time)
        norm = normalize_line(line, self.group)
        events = []

        # Patterns that slid out of the window may have dropped below the threshold.
        for other in sorted(self.counter.purge_old(ts)):
            state = self.surfaced.get(other)
            if other == norm or state is None:
                continue
            count = self.counter.count(other)
            if count < self.threshold:
                del self.surfaced[other]
                events.append(self._event(
                    other, state["line"], ts, count,
                    self.counter.previous_count(other), spike=False, receding=True,
                ))

        self.counter.add(norm, line, ts)
        count = self.counter.count(norm)
        if count < self.threshold:
            return events

        previous = self.counter.previous_count(norm)
        if ts - self.start < 2 * self.window:
            # The previous window is not fully observed yet: no comparison.
            spike = False
        elif previous > 0:
            spike = (count - previous) / previous * 100 >= self.spike_ratio
        else:
            spike = True  # absent from the previous window, now over threshold
        receding = not spike and count < previous

        state = self.surfaced.get(norm)
        if (state is None
                or (spike and not state["spiking"])
                or count >= 2 * state["count"]
                or ts - state["reported"] >= self.window):
            self.surfaced[norm] = {"reported": ts, "count": count, "spiking": spike, "line": line}
            events.append(self._event(norm, line, ts, count, previous, spike, receding))
        else:
            state["line"] = line
        return events


def format_event(event, quiet=False):
    """Render an event as one line of text output."""
    time_str = datetime.fromtimestamp(event["time"]).strftime("%H:%M:%S")
    display_line = sanitize(event["line"])
    if len(display_line) > DISPLAY_WIDTH:
        display_line = display_line[:DISPLAY_WIDTH - 3] + "..."
    head = f"[{time_str}]"
    body = f"{event['count']}x in {event['window']}s | {display_line}"
    if event["spike"]:
        if quiet:
            return f"{head} \u25b2 {body}"
        return f"{head} \u25b2 {body}  \u2190 spike detected!"
    if event["receding"]:
        return f"{head} \u25bc {body}  \u2190 receding"
    return f"{head} \u26a0 {body}"


def event_json(event):
    """Render an event as a JSON line."""
    return json.dumps({
        "timestamp": datetime.fromtimestamp(event["time"]).strftime("%H:%M:%S"),
        "time": datetime.fromtimestamp(event["time"]).astimezone().isoformat(timespec="seconds"),
        "count": event["count"],
        "previous": event["previous"],
        "window": event["window"],
        "line": event["line"],
        "normalized": event["normalized"],
        "spike": event["spike"],
        "receding": event["receding"],
    })


class Parser(argparse.ArgumentParser):
    """argparse with the house usage-error format: "logspike: <message>", exit 2."""

    def error(self, message):
        self.exit(2, f"{PROG}: {message}\nRun '{PROG} --help' for usage.\n")


class TextAction(argparse.Action):
    """Print a fixed text to stdout and exit 0."""

    text = ""

    def __init__(self, option_strings, dest=argparse.SUPPRESS, default=argparse.SUPPRESS, help=None):
        super().__init__(option_strings, dest=dest, default=default, nargs=0, help=help)

    def __call__(self, parser, namespace, values, option_string=None):
        sys.stdout.write(self.text)
        parser.exit(0)


class HelpAction(TextAction):
    """Print the help text and exit."""

    text = HELP_TEXT


class VersionAction(TextAction):
    """Print the version banner and exit."""

    text = VERSION_TEXT


def _positive_int(text):
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid integer: {text!r}")
    if value < 1:
        raise argparse.ArgumentTypeError(f"must be 1 or more: {value}")
    return value


def _non_negative_float(text):
    try:
        value = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid number: {text!r}")
    if not value >= 0:
        raise argparse.ArgumentTypeError(f"must be 0 or more: {text}")
    return value


def build_parser():
    # The help text is HELP_TEXT; argparse's own help and usage are not used.
    parser = Parser(prog=PROG, add_help=False)
    parser.add_argument("--file", "-f")
    parser.add_argument("--window", "-w", type=_positive_int, default=60)
    parser.add_argument("--threshold", "-t", type=_positive_int, default=10)
    parser.add_argument("--group", "-g")
    parser.add_argument("--spike-ratio", "-r", type=_non_negative_float, default=200.0)
    parser.add_argument("--json", "-j", action="store_true")
    parser.add_argument("--quiet", "-q", action="store_true")
    parser.add_argument("--help", "-h", action=HelpAction)
    parser.add_argument("--version", "-V", action=VersionAction)
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)

    custom_group = None
    if args.group:
        try:
            custom_group = re.compile(args.group)
        except re.error as exc:
            parser.error(f"invalid --group regex: {exc}")

    detector = SpikeDetector(args.window, args.threshold, args.spike_ratio, custom_group)

    source = args.file
    if source:
        try:
            fh = open(source, "r", encoding="utf-8", errors="replace")
        except FileNotFoundError:
            print(f"Error: file not found: {source}", file=sys.stderr)
            sys.exit(1)
        except OSError as exc:
            print(f"Error: cannot read {source}: {exc.strerror}", file=sys.stderr)
            sys.exit(1)
    else:
        fh = sys.stdin
        if hasattr(fh, "reconfigure"):
            fh.reconfigure(errors="replace")

    show_summary = not args.quiet and not args.json
    if show_summary:
        print(f"logspike \u2014 monitoring {sanitize(source or 'stdin')} for patterns")
        print("\u2500" * 60, flush=True)

    line_count = 0
    last_summary = time.monotonic()

    def summary():
        print(
            f"  [summary] {line_count} lines processed, "
            f"{detector.counter.active_patterns(args.threshold)} active patterns "
            f"({detector.counter.unique_patterns()} total unique)",
            file=sys.stderr,
            flush=True,
        )

    try:
        for line in read_lines(fh):
            line_count += 1
            for event in detector.process(line):
                if args.quiet and not event["spike"]:
                    continue
                if args.json:
                    print(event_json(event), flush=True)
                else:
                    print(format_event(event, quiet=args.quiet), flush=True)

            if show_summary and time.monotonic() - last_summary >= SUMMARY_INTERVAL:
                summary()
                last_summary = time.monotonic()
        if show_summary:
            summary()
    except KeyboardInterrupt:
        pass
    finally:
        if source:
            fh.close()


def run():
    try:
        main()
    except BrokenPipeError:
        # The reader went away (e.g. piped into head); exit quietly.
        try:
            sys.stdout = open("/dev/null", "w")
        except OSError:
            pass
        sys.exit(0)


if __name__ == "__main__":
    run()
