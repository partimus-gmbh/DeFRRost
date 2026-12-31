#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The tools that a test waits for write in memory (lib/in_memory.py), and their files are
in the log directory when they have ended. No topology: the node notes what it is asked to
run and does nothing.
"""

import os
import re
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../../"))

# pylint: disable=C0413
from lib import exabgp6_peer, scapy_capture
from lib.in_memory import InMemory


class Process:
    "One that runs until it is told to end."

    def __init__(self, ends=lambda: None):
        self.ends = ends

    def poll(self):
        return None

    running = poll

    def terminate(self):
        self.ends()

    def stop(self, timeout=None):
        self.ends()

    def wait(self, timeout=None):
        return 0

    def close(self):
        pass


def read(path):
    with open(path, encoding="utf-8") as text:
        return text.read()


def put(path, text):
    with open(path, "a", encoding="utf-8") as out:
        out.write(text)


def on_disk(tmp_path, words):
    "The files of the log directory that are among the words."
    return [word for word in words if str(tmp_path) in word]


def test_files_are_kept(tmp_path):
    files = InMemory(str(tmp_path))
    put(files.path("a"), "one")
    was = files.path("a")
    assert not on_disk(tmp_path, [was])
    files.keep()
    assert files.path("a") == str(tmp_path / "a")
    assert read(files.path("a")) == "one"
    assert not os.path.exists(os.path.dirname(was))
    # behind that nothing happens any more
    files.keep()
    assert read(files.path("a")) == "one"


def test_a_file_goes_on(tmp_path):
    "The log of a tool that runs twice has both runs, its other files the last one."
    for text in ("one", "two"):
        files = InMemory(str(tmp_path), ["log", "is not there"])
        assert not os.path.exists(files.path("other"))
        put(files.path("log"), text)
        put(files.path("other"), text)
        files.keep()
    assert read(str(tmp_path / "log")) == "onetwo"
    assert read(str(tmp_path / "other")) == "two"


def test_exabgp_writes_in_memory(tmp_path):
    class Node:
        words = []

        def popen(self, words, stdout, stderr):
            self.words = words + [stdout.name, stderr.name]
            stdout.write("a run\n")
            return Process()

    node = Node()
    peer = exabgp6_peer.Peer(node, str(tmp_path), "exa", "192.0.2.1", ["192.0.2.2"])
    for runs in (1, 2):
        peer.start([{"a": "route"}])
        assert peer.conf in node.words and peer.routes in node.words
        assert not on_disk(tmp_path, node.words)
        # ExaBGP reads there which file its recorder writes
        assert peer.record in read(peer.conf)
        assert not on_disk(tmp_path, [read(peer.conf)])
        put(peer.record, "{}\n")
        peer.stop()
        assert len(on_disk(tmp_path, [peer.conf, peer.record, peer.log])) == 3
        assert read(peer.log) == "a run\n" * runs
        assert read(peer.record) == "{}\n"
        assert read(peer.routes) == '[{"a": "route"}]'


def test_a_capture_writes_in_memory(tmp_path):
    path = str(tmp_path / "wire.pcap")

    class Router:
        name = "r1"
        words = []

        def cmd(self, line):
            if "scapy_capture.py" not in line:
                return ""
            self.words = line.split()
            put(re.search(r"--ready-file (\S+)", line).group(1), "ready")
            return "123\n"

        def claim_process(self, *_):
            pcap = re.search(r"--pcap (\S+)", " ".join(self.words)).group(1)
            return Process(ends=lambda: put(pcap, "packets" * 10))

    router = Router()
    process = scapy_capture.start_capture(router, "eth0", path)
    assert not on_disk(tmp_path, router.words)
    scapy_capture.stop_capture(router, process, path)
    assert read(path) == "packets" * 10


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
