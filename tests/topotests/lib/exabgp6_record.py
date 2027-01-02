#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The API process of an ExaBGP 6 receiver (lib/exabgp6_peer.py): ExaBGP
writes one JSON object per line to its standard input for every message
the process subscribed to, this program appends each line to a file and
flushes it, so a test reads every message as soon as ExaBGP handed it on.

Usage (from the ExaBGP configuration's process block):

    exabgp6_record.py <file>

It ends when ExaBGP closes its standard input.
"""

import sys


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: exabgp6_record.py <file>")
    with open(sys.argv[1], "a", encoding="utf-8") as out:
        for line in sys.stdin:
            out.write(line)
            out.flush()


if __name__ == "__main__":
    main()
