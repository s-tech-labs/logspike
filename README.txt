logspike 0.4.1
Streaming log frequency analyser. Detects error bursts by counting repeating
patterns in real-time.

Reads a log stream (stdin or file) and uses a sliding time window to count how
often each line pattern appears. When frequency exceeds a configurable
threshold, it surfaces the pattern. Detects spikes by comparing current window
count to the previous window. Normalises common patterns (timestamps, UUIDs,
IPs) for better grouping. Event times are read from ISO 8601 or Apache-style
timestamps, so saved log files are analysed on their own timeline. Essential
for spotting error bursts during incidents without staring at the firehose.

  Version:   0.4.1
  Language:  Python
  Platform:  Linux, with Python 3.10 or newer
  Licence:   MIT
  Manual:    https://labs.stech-sol.com/tools/logspike
  Source:    https://github.com/s-tech-labs/logspike

FEATURES
  - Sliding time window frequency counting
  - Spike detection: ratio-based alert when count spikes
  - Pattern normalisation (timestamps, UUIDs, IPs)
  - File mode and stdin streaming mode
  - Configurable window size, threshold, and spike ratio

INSTALL
  curl -LO https://labs.stech-sol.com/downloads/logspike/0.4.1/logspike_0.4.1.tar.gz
  tar xzf logspike_0.4.1.tar.gz
  chmod +x logspike/logspike.py
  sudo ln -s $PWD/logspike/logspike.py /usr/local/bin/logspike

  Check the download against the published SHA-256 checksums:
    curl -LO https://labs.stech-sol.com/downloads/logspike/0.4.1/logspike_0.4.1_checksums.txt
    sha256sum --check --ignore-missing logspike_0.4.1_checksums.txt

USAGE
  logspike v0.4.1 — Streaming log frequency analyser. Detects error bursts by counting repeating patterns in real-time.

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

REQUIREMENTS
  - Python 3.10 or newer, standard library only.
  - Dependencies: stdlib only — sys, re, collections, time

BUILD FROM SOURCE
  git clone https://github.com/s-tech-labs/logspike.git
  cd logspike
  chmod +x logspike.py
  ./logspike.py --version

TEST
  python3 -m unittest -v

LICENCE
  MIT. Copyright (c) 2026 S-Tech Solutions. See LICENSE.

---
Part of S-Tech Labs (https://labs.stech-sol.com), the open source side of
S-Tech Solutions (https://stech-sol.com). For work bigger than a small tool,
Corporate IO (https://corporate-io.com) is S-Tech's custom software house.
