#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A ZAPI client that runs a script of raw messages and reports what zebra
answers. It can send what no FRR daemon can send.

usage: zapi_script_client.py SOCKET VERSION SCRIPT

SCRIPT is JSON: {"steps": [...], "hold": bool}. A step is
["send", COMMAND, HEX_BODY] or ["recv", COMMAND, SECONDS]. A recv step
reads messages until one of the command arrives and skips the others.

The client prints one JSON line with a list that has one entry for each
recv step: {"body": HEX}, {"error": "closed"} or {"error": "timeout"}.
An entry also has "skipped", the commands of the messages the step
skipped, in the order zebra sent them.
A step after a closed session gives {"error": "closed"} as well. With
hold the client then keeps the session open until it is terminated,
because zebra removes the state of a client that goes away.
"""

import json
import socket
import struct
import sys

HEADER_MARKER = 254
HEADER_SIZE = 10


def message(version, command, body):
    "One ZAPI message for the default VRF"
    return (
        struct.pack(
            "!HBBIH", HEADER_SIZE + len(body), HEADER_MARKER, version, 0, command
        )
        + body
    )


def read_exact(sock, size):
    "size bytes, None when zebra closed the session"
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            return None
        data += chunk
    return data


def receive(sock, command, seconds):
    "The body of the next message of the command and what came before it"
    skipped = []
    sock.settimeout(seconds)
    try:
        while True:
            header = read_exact(sock, HEADER_SIZE)
            if header is None:
                return {"error": "closed", "skipped": skipped}
            size, _, _, _, got = struct.unpack("!HBBIH", header)
            body = read_exact(sock, size - HEADER_SIZE)
            if body is None:
                return {"error": "closed", "skipped": skipped}
            if got == command:
                return {"body": body.hex(), "skipped": skipped}
            skipped.append(got)
    except socket.timeout:
        return {"error": "timeout", "skipped": skipped}
    except OSError:
        return {"error": "closed", "skipped": skipped}
    finally:
        sock.settimeout(None)


def main():
    path, version, script = sys.argv[1], int(sys.argv[2]), json.loads(sys.argv[3])

    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.connect(path)

    results = []
    closed = False
    for step in script["steps"]:
        if step[0] == "send":
            if closed:
                continue
            try:
                sock.sendall(message(version, step[1], bytes.fromhex(step[2])))
            except OSError:
                closed = True
        else:
            result = {"error": "closed"} if closed else receive(sock, step[1], step[2])
            closed = closed or result.get("error") == "closed"
            results.append(result)

    print(json.dumps(results), flush=True)

    if script.get("hold") and not closed:
        try:
            while sock.recv(65536):
                pass
        except OSError:
            pass


if __name__ == "__main__":
    main()
