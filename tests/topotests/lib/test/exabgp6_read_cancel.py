#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Does a read deadline cost ExaBGP 6 bytes of the stream?

ExaBGP reads every message under a deadline of 0.1 s and cancels the read
when it expires (Peer._read_message_or_none). This program runs ExaBGP's
own Connection.reader_async() on one end of a socket pair and lets the
peer's bytes and the deadline arrive in the same event loop iteration:
asyncio runs the socket's reader callback first, which takes the bytes out
of the kernel, and the expired timer second, which cancels the read. Then
it reads on, as ExaBGP's session loop does, and reports what it got.

It reads with lib/exabgp6_reader.py installed, as lib/exabgp6_evpn.py
runs ExaBGP. Run it with ExaBGP 6's Python (/opt/exabgp6/bin/python),
with --unpatched for ExaBGP's own reader. Prints one JSON
object: how many of the rounds lost bytes, and the first round's messages
or the notification ExaBGP would have sent instead.
"""

import asyncio
import json
import os
import socket
import struct
import sys

# pylint: disable=C0413
from exabgp.protocol.family import AFI
from exabgp.reactor.network.connection import Connection

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.realpath(__file__))))
import exabgp6_reader

MARKER = b"\xff" * 16


def message(kind, body=b""):
    "A BGP message (RFC 4271 4.1) of type kind."
    return MARKER + struct.pack("!HB", 19 + len(body), kind) + body


# An UPDATE as a leaf sends it (RFC 4271 4.3): 40 octets of path
# attributes, longer than a header, so a lost header leaves a body that is
# read as one
UPDATE = message(2, struct.pack("!HH", 0, 40) + bytes(range(40)))
KEEPALIVE = message(4)


async def settle():
    "Let the read reach the event loop's selector."
    for _ in range(5):
        await asyncio.sleep(0)


async def one_round():
    """A read cancelled in the iteration its bytes arrive in, then the
    reads that follow. Returns the message types read, or the error."""
    loop = asyncio.get_running_loop()
    ours, theirs = socket.socketpair()
    ours.setblocking(False)
    theirs.setblocking(False)
    conn = Connection(AFI.ipv4, "peer", "local")
    conn.io = ours
    try:
        first = asyncio.ensure_future(conn.reader_async())
        await settle()
        theirs.send(UPDATE + KEEPALIVE)
        # due now: the loop runs it after the reader callback of the
        # socket, in the same iteration
        loop.call_at(loop.time(), first.cancel)
        try:
            got = [await first]
        except asyncio.CancelledError:
            got = []
        while len(got) < 2:
            got.append(await asyncio.wait_for(conn.reader_async(), 1))
        out = []
        for length, msg, header, body, notify in got:
            if notify is not None:
                return {"error": str(notify), "header": bytes(header).hex()}
            out.append([int(msg), length])
        return {"messages": out}
    except TimeoutError:
        return {"error": "stream stalled: bytes lost, nothing more to read"}
    finally:
        conn.io = None
        ours.close()
        theirs.close()


async def run(rounds):
    return [await one_round() for _ in range(rounds)]


def main():
    if "--unpatched" not in sys.argv[1:]:
        exabgp6_reader.install()
    results = asyncio.run(run(20))
    lost = [r for r in results if "error" in r]
    print(
        json.dumps(
            {
                "rounds": len(results),
                "lost": len(lost),
                "first": results[0],
                "first_lost": lost[0] if lost else None,
            }
        )
    )


if __name__ == "__main__":
    main()
