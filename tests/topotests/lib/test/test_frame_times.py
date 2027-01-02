#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A process that reads frames for a test may be held for seconds, by the disk or by the
machine. Its frames wait for it, and each keeps the time at which it came: what a test
takes for a silence is one of the wire.
"""

import json
import os
import signal
import struct
import subprocess
import sys
import time

import pytest

TOPOTESTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
RULER = os.path.join(TOPOTESTS, "bgp_evpn_es_downstream_bridge", "numbered_frames.py")
CAPTURES = ("bfd_demand_poll", "ospf_live_retransmit")
sys.path.append(os.path.join(TOPOTESTS, "bgp_evpn_irb_vrrp"))

# pylint: disable=C0413
from flap_common import SENT  # noqa: E402

HELD = 6
EVERY_MS = 10
UDP = "17"


def of_ruler(path):
    with open(path, encoding="utf-8") as seen:
        (flow,) = json.load(seen)["flows"]
    return flow["frames"], flow["gap"]


def of_times(times):
    return len(times), max(b - a for a, b in zip(times, times[1:]))


def of_capture(path):
    with open(path, "rb") as capture:
        data = capture.read()
    at, times = 24, []
    while at < len(data):
        seconds, fraction, size, _ = struct.unpack_from("<IIII", data, at)
        times.append(seconds + fraction / 1e6)
        at += 16 + size
    return of_times(times)


def of_sent(path):
    with open(path, encoding="utf-8") as lines:
        return of_times([float(l.split()[0]) for l in lines if l != "ready\n"])


@pytest.fixture(scope="module", name="seen")
def fixture_seen(tmp_path_factory):
    "By reader: the frames it had, and the longest time in seconds between two."
    path = tmp_path_factory.mktemp("frames")
    net = "frames-%d" % os.getpid()
    inside = ["ip", "netns", "exec", net]
    commands = {
        "ruler": [RULER, "watch", "--dev", "far", "--events", path / "events"]
        + ["--out", path / "seen"],
        "sent": ["-I", "-S", "-c", SENT, "near"],
    }
    for name in CAPTURES:
        script = os.path.join(TOPOTESTS, name, "packet_capture.py")
        commands[name] = [script, "far", UDP]
    readers = {}
    subprocess.run(["ip", "netns", "add", net], check=True)
    try:
        for args in (
            "link add near type veth peer name far",
            "link set near up",
            "link set far up",
        ):
            subprocess.run(["ip", "-n", net] + args.split(), check=True)
        for name, command in commands.items():
            with open(path / name, "wb") as out:
                readers[name] = subprocess.Popen(
                    inside + ["python3"] + command, stdin=subprocess.PIPE, stdout=out
                )
        time.sleep(2)
        # two frames in three are IPv4, which is what the captures take
        sender = [RULER, "send", "--dev", "near", "--sender", "1", "--untagged"]
        sender += ["--mac", "00:00:5e:00:53:01", "--vlans", "1"]
        sender += ["--interval", str(EVERY_MS), "--out", path / "sent.json"]
        with subprocess.Popen(inside + ["python3"] + sender) as mouth:
            time.sleep(1)
            for reader in readers.values():
                reader.send_signal(signal.SIGSTOP)
            time.sleep(HELD)
            for reader in readers.values():
                reader.send_signal(signal.SIGCONT)
            time.sleep(1)
            mouth.terminate()
        time.sleep(1)
        for name, reader in readers.items():
            if name == "sent":
                reader.stdin.close()
            else:
                reader.terminate()
            assert reader.wait(timeout=20) == 0, name
    finally:
        for reader in readers.values():
            reader.kill()
        subprocess.run(["ip", "netns", "del", net], check=True)
    seen = {name: of_capture(path / name) for name in CAPTURES}
    return dict(seen, ruler=of_ruler(path / "seen"), sent=of_sent(path / "sent"))


@pytest.mark.skipif(os.geteuid() != 0, reason="a network namespace needs root")
@pytest.mark.parametrize("reader", ("ruler", "sent") + CAPTURES)
def test_a_reader_that_is_held(seen, reader):
    frames, gap = seen[reader]
    # it has read those of the time in which it was held
    share = 2 / 3 if reader in CAPTURES else 1
    assert frames > HELD * 1000 / EVERY_MS * share, seen
    assert gap < HELD / 2, "silent for %.2f s: %s" % (gap, seen)
