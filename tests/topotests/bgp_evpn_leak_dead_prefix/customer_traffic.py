#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The customer routers' addresses that answer, and hosts that ask them (customers.py).

  answer NAME DEVICE ADDRESS [NAME DEVICE ADDRESS ...]
      Answer each datagram to port 7000 of an address with the name and the hops
      that the datagram had left.
  flows DEVICE ADDRESS COUNT
      One datagram from each of COUNT source ports, two more tries for a port
      without an answer. Prints who answered how many, the flows without an
      answer, and how many routers were on the way there and back.
  stream DEVICE ADDRESS
      A datagram every 20 ms, each from the next of 200 ports, until stdin ends.
      Prints the runs of equal outcomes: who answered (null for nobody), when the
      first and the last of the run were sent (the monotonic clock), and how many.
"""

import collections
import json
import select
import socket
import struct
import sys
import time

PORT = 7000
FIRST_PORT = 20000
TTL = 64
PORTS = 200
EVERY = 0.02
# an answer behind this has waited in a queue for a way to come back: none for a stream
LATE = 0.2
# linux/in.h, not in every version of the module socket
IP_RECVTTL = 12


def opened(device, address, port):
    "A socket in the VRF device that tells the hop limit of what it receives."
    six = ":" in address
    sock = socket.socket(socket.AF_INET6 if six else socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, device.encode())
    if six:
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_RECVHOPLIMIT, 1)
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, TTL)
    else:
        sock.setsockopt(socket.IPPROTO_IP, IP_RECVTTL, 1)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, TTL)
    sock.bind((address if port == PORT else "", port))
    sock.setblocking(False)
    return sock


def received(sock):
    "Payload, hops left and sender of one datagram, None without one."
    try:
        data, control, _, sender = sock.recvmsg(256, 256)
    except OSError:
        return None
    left = None
    for _, kind, value in control:
        if kind in (socket.IP_TTL, socket.IPV6_HOPLIMIT):
            left = struct.unpack("i", value[:4])[0]
    return data.decode(), left, sender


def answer(args):
    names = {}
    for name, device, address in zip(args[::3], args[1::3], args[2::3]):
        names[opened(device, address, PORT)] = name
    print("ready", flush=True)
    while True:
        for sock in select.select(list(names), [], [])[0]:
            got = received(sock)
            if got:
                text = "%s %d %s" % (names[sock], got[1], got[0])
                try:
                    sock.sendto(text.encode(), got[2])
                except OSError:
                    pass


def ask(sock, address, number):
    try:
        sock.sendto(b"%d" % number, (address, PORT))
    except OSError:
        # no route: a datagram without an answer
        pass


def collect(socks, until, found):
    "Put the answers that come until then into found, by the number asked with."
    while True:
        wait = until - time.monotonic()
        if wait <= 0:
            return
        for sock in select.select(socks, [], [], wait)[0]:
            got = received(sock)
            if got:
                name, left, number = got[0].split()
                hops = (TTL - int(left), TTL - got[1])
                found[int(number)] = (name, *hops, time.monotonic())


def flows(device, address, count):
    socks = [opened(device, address, FIRST_PORT + n) for n in range(count)]
    found = {}
    tries = sent = 0
    while len(found) < count and tries < 3:
        tries += 1
        for n, sock in enumerate(socks):
            if n not in found:
                ask(sock, address, n)
                sent += 1
                collect(socks, time.monotonic() + 0.001, found)
        end = time.monotonic() + 1
        while len(found) < count and time.monotonic() < end:
            collect(socks, time.monotonic() + 0.05, found)
    out = {"lost": count - len(found), "tries": tries, "sent": sent}
    for place, key in enumerate(("by", "there", "back")):
        out[key] = collections.Counter(row[place] for row in found.values())
    print(json.dumps(out))


def stream(device, address):
    socks = [opened(device, address, FIRST_PORT + PORTS + n) for n in range(PORTS)]
    found = {}
    sent = []
    while not select.select([sys.stdin], [], [], 0)[0]:
        sent.append(time.monotonic())
        ask(socks[len(sent) % PORTS], address, len(sent) - 1)
        collect(socks, sent[-1] + EVERY, found)
    collect(socks, time.monotonic() + 1, found)
    runs = []
    for number, when in enumerate(sent):
        name, _, _, answered = found.get(number, (None, 0, 0, when))
        if answered - when > LATE:
            name = None
        if not runs or runs[-1][0] != name:
            runs.append([name, when, when, 0])
        runs[-1][2] = when
        runs[-1][3] += 1
    print(json.dumps(runs))


def main():
    what, args = sys.argv[1], sys.argv[2:]
    if what == "answer":
        answer(args)
    elif what == "flows":
        flows(args[0], args[1], int(args[2]))
    else:
        stream(*args)


if __name__ == "__main__":
    main()
