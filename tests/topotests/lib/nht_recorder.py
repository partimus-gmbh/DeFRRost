#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A ZAPI client that asks zebra about next hops and writes down every answer.

Recorder runs this file as a process on a router and has what it wrote down.

usage: nht_recorder.py SOCKET VERSION HEADER HELLO REGISTER UPDATE PROTOCOL

HEADER is the size of the header of an answer in bytes. HELLO, REGISTER and
UPDATE are the numbers of the three messages. Each line on stdin is a question,
"PREFIX VRF DEFAULT": an address or a prefix, the number of a VRF, and 1 when the
default route may answer. Each answer is a line of JSON on stdout, in the order
zebra sent them: {"address": PREFIX, "vrf": VRF, "nexthops": N, "after": SECONDS},
the time counted from the question.
"""

import ipaddress
import json
import os
import re
import socket
import struct
import subprocess
import sys
import threading
import time

HEADER_MARKER = 254
HEADER = "!HBBIH"
HEADER_SIZE = struct.calcsize(HEADER)

FAMILY = {4: socket.AF_INET, 6: socket.AF_INET6}

ZCLIENT_H = os.path.join(
    os.path.dirname(os.path.realpath(__file__)), "../../../lib/zclient.h"
)
ZAPI_SOCKET = "/var/run/frr/zserv.api"
ROUTE_SHARP = 24
# zebra hears one daemon of each instance: a sharpd beside this client is the first one
INSTANCE = 99


def numbers():
    """The ZAPI version of this tree, the size of the header of an answer, and the
    numbers of the messages by name"""
    with open(ZCLIENT_H, encoding="utf-8") as header:
        text = header.read()
    version = int(re.search(r"#define ZSERV_VERSION\s+(\d+)", text).group(1))
    size = re.search(r"#define ZAPI_NHT_ANSWER_HEADER_SIZE\s+(\d+)", text).group(1)
    enum = re.search(r"typedef enum \{(.*?)\} zebra_message_types_t;", text, re.S)
    body = re.sub(r"/\*.*?\*/", "", enum.group(1), flags=re.S)
    commands = {}
    number = -1
    for entry in (entry.strip() for entry in body.split(",") if entry.strip()):
        match = re.fullmatch(r"(ZEBRA_\w+)(?:\s*=\s*(\d+))?", entry)
        assert match, entry
        number = int(match.group(2)) if match.group(2) else number + 1
        commands[match.group(1)] = number
    return version, int(size), commands


class Recorder:
    "A client of zebra on a router, that notes every answer"

    # no route covers these
    NOWHERE = "203.0.113.%u"

    def __init__(self, router):
        version, header, commands = numbers()
        cmd = [sys.executable, os.path.realpath(__file__), ZAPI_SOCKET]
        cmd += [str(version), str(header)]
        cmd += [
            str(commands["ZEBRA_" + name])
            for name in ("HELLO", "NEXTHOP_REGISTER", "NEXTHOP_UPDATE")
        ]
        self.process = router.popen(
            cmd + [str(ROUTE_SHARP)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            universal_newlines=True,
        )
        self.answers = []
        self.fences = 0
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()

    def _read(self):
        for line in self.process.stdout:
            self.answers.append(json.loads(line))

    def ask(self, address, vrf=0, default=False):
        "About an address or a prefix. default: the default route may answer."
        self.process.stdin.write("%s %u %u\n" % (address, vrf, default))
        self.process.stdin.flush()

    def of(self, address, vrf=0):
        "The answers about the address so far"
        return [
            answer
            for answer in self.answers
            if answer["address"] == address and answer["vrf"] == vrf
        ]

    def wait(self, address, vrf=0, seconds=30):
        "The answers about the address, one at least"
        end = time.monotonic() + seconds
        while not self.of(address, vrf) and time.monotonic() < end:
            self.reader.join(0.2)
        assert self.of(address, vrf), "no answer about %s" % address
        return self.of(address, vrf)

    def fence(self):
        "What zebra had to say so far is here: an answer comes behind the ones before"
        self.fences += 1
        address = self.NOWHERE % self.fences
        self.ask(address)
        return self.wait(address)[0]

    def end(self):
        "No more questions"
        self.process.terminate()
        self.process.wait()
        self.reader.join()


def read_exact(sock, size):
    "size bytes, None when zebra closed the session"
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            return None
        data += chunk
    return data


def text_of(network):
    "An address without the length of its prefix"
    return str(network[0] if network.num_addresses == 1 else network)


def prefix_at(body, at):
    "The prefix by its family, length and address at a place, and what follows"
    family, length = struct.unpack_from("!HB", body, at)
    size = 4 if family == socket.AF_INET else 16
    at += 3
    return ipaddress.ip_network((body[at : at + size], length)), at + size


def main():
    "Ask and write down until zebra closes the session"
    path = sys.argv[1]
    version, answer_header, hello, register, update, proto = map(int, sys.argv[2:8])
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.connect(path)
    asked = {}

    def send(command, vrf, body):
        size = HEADER_SIZE + len(body)
        header = struct.pack(HEADER, size, HEADER_MARKER, version, vrf, command)
        sock.sendall(header + body)

    def ask():
        for line in sys.stdin:
            prefix, vrf, default = line.split()
            network, vrf = ipaddress.ip_network(prefix), int(vrf)
            asked[(text_of(network), vrf)] = time.monotonic()
            # not connected, by the default route or not, SAFI unicast, id 0
            body = struct.pack(
                "!BBHHB",
                0,
                int(default),
                1,
                FAMILY[network.version],
                network.prefixlen,
            )
            body += network.network_address.packed + struct.pack("!Q", 0)
            send(register, vrf, body)

    send(hello, 0, struct.pack("!BHIB", proto, INSTANCE, 0, 0))
    threading.Thread(target=ask, daemon=True).start()

    while True:
        header = read_exact(sock, HEADER_SIZE)
        if header is None:
            return
        size, _, _, vrf, command = struct.unpack(HEADER, header)
        body = read_exact(sock, size - HEADER_SIZE)
        if body is None:
            return
        if command != update:
            continue
        # message flags and SAFI, what was asked, what matched, the header of
        # the answer, then type, instance, distance and metric
        network, at = prefix_at(body, 6)
        _, at = prefix_at(body, at)
        assert body[at + answer_header - 1] == 0, "an address in a bridge domain"
        nexthops = struct.unpack_from("!H", body, at + answer_header + 8)[0]
        address = text_of(network)
        after = time.monotonic() - asked[(address, vrf)]
        answer = {"address": address, "vrf": vrf, "nexthops": nexthops, "after": after}
        print(json.dumps(answer), flush=True)


if __name__ == "__main__":
    main()
