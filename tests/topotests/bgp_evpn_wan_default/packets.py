# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The packets that the tests count.

    packets.py echo IPV4 IPV6 PORT
        sends each UDP datagram to PORT of the two addresses back and writes a
        line "RUN FAMILY NUMBER SOURCE" for it. An answer has the address that
        was asked as its source.

    packets.py send RUN IPV4 IPV6 PORT INTERVAL
        sends numbered datagrams to PORT of both addresses, one of each every
        INTERVAL seconds, until its input ends, and waits a second for the last
        answers. It writes {family: {"sent": count, "answered": [number, ...]}}.
"""

import json
import select
import socket
import sys
import time

FAMILIES = {"ipv4": socket.AF_INET, "ipv6": socket.AF_INET6}
LAST_ANSWERS = 1.0


def echo(addresses, port):
    "The host in the WAN."
    names = {}
    for name, address in addresses.items():
        sock = socket.socket(FAMILIES[name], socket.SOCK_DGRAM)
        sock.bind((address, port))
        names[sock] = name
    while True:
        for sock in select.select(list(names), [], [])[0]:
            data, source = sock.recvfrom(256)
            run, number = data.decode().split()
            print(run, names[sock], number, source[0], flush=True)
            try:
                sock.sendto(data, source)
            except OSError as error:
                # the firewall that sent it has gone
                print("no answer to", source[0], error, file=sys.stderr, flush=True)


def send(run, addresses, port, interval):
    "The host in the tenant."
    socks = {}
    out = {}
    for name, address in addresses.items():
        sock = socket.socket(FAMILIES[name], socket.SOCK_DGRAM)
        sock.setblocking(False)
        socks[sock] = (name, (address, port))
        out[name] = {"sent": 0, "answered": []}
    start = time.monotonic()
    number, end = 0, None
    while end is None or time.monotonic() < end:
        due = start + number * interval
        if end is None and time.monotonic() >= due:
            for sock, (name, target) in socks.items():
                try:
                    sock.sendto("{} {}".format(run, number).encode(), target)
                except OSError:
                    # no route at this moment: the packet counts as sent and lost
                    pass
                out[name]["sent"] += 1
            number += 1
            continue
        wait = max(0, (due if end is None else end) - time.monotonic())
        readers = list(socks) + ([sys.stdin] if end is None else [])
        for reader in select.select(readers, [], [], wait)[0]:
            if reader is sys.stdin:
                end = time.monotonic() + LAST_ANSWERS
                continue
            try:
                data = reader.recv(256)
            except OSError:
                # an ICMP error of a router on the way
                continue
            got_run, got = data.decode().split()
            if got_run == run:
                out[socks[reader][0]]["answered"].append(int(got))
    json.dump(out, sys.stdout)


if __name__ == "__main__":
    if sys.argv[1] == "echo":
        echo({"ipv4": sys.argv[2], "ipv6": sys.argv[3]}, int(sys.argv[4]))
    else:
        send(
            sys.argv[2],
            {"ipv4": sys.argv[3], "ipv6": sys.argv[4]},
            int(sys.argv[5]),
            float(sys.argv[6]),
        )
