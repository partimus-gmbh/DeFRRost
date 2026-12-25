#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Read the sign that bgpd publishes for zebra (lib/evpn_lease_file.h), as zebra
does: from another process, by the memory of the file and the lock on it.

A line of JSON for each change and each 0.2 s until the program is ended:
"at" and "until" in ms of CLOCK_BOOTTIME, "file" is the inode or null,
"alive" says that a process holds the lock.
"""

import fcntl
import json
import os
import struct
import sys
import time

TIME_BITS = 44
FOREVER = (1 << TIME_BITS) - 1


def now():
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1000000


def look(path):
    "One reading. Another process holds the lock, or nobody."
    try:
        with open(path, "rb") as sign:
            inode = os.fstat(sign.fileno()).st_ino
            ask = struct.pack("hhqqi4x", fcntl.F_WRLCK, os.SEEK_SET, 0, 0, 0)
            lock = fcntl.fcntl(sign.fileno(), fcntl.F_GETLK, ask)
            alive = struct.unpack("hhqqi4x", lock)[0] != fcntl.F_UNLCK
            (number,) = struct.unpack("=Q", sign.read(8))
    except FileNotFoundError:
        return {"at": now(), "file": None, "alive": False, "breaks": 0, "until": 0}
    return {
        "at": now(),
        "file": inode,
        "alive": alive,
        "breaks": number >> TIME_BITS,
        "until": number & FOREVER,
    }


def held(reading):
    return reading["alive"] and reading["until"] > reading["at"]


def main():
    path = sys.argv[1]
    last = None
    while True:
        reading = look(path)
        state = [held(reading)] + [reading[k] for k in ("file", "alive", "breaks")]
        if state != last or reading["at"] - said >= 200:
            print(json.dumps(reading), flush=True)
            last, said = state, reading["at"]
        time.sleep(0.02)


if __name__ == "__main__":
    main()
