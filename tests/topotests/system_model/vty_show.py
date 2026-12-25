#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Run one command in a daemon over its vty socket and print its answer.

vtysh answers some commands itself ('show version' among them): this asks
the daemon.

Usage: vty_show.py <socket> <command>
"""

import socket
import sys


def main():
    path, command = sys.argv[1], sys.argv[2]

    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(10)
    sock.connect(path)
    sock.sendall(command.encode() + b"\0")

    # the answer ends with 3 NUL bytes followed by the command's return code
    data = b""
    end = -1
    while end < 0 or len(data) < end + 4:
        chunk = sock.recv(4096)
        if not chunk:
            break
        data += chunk
        end = data.find(b"\0\0\0")
    sock.close()
    if end < 0 or len(data) < end + 4 or data[end + 3]:
        return 1
    sys.stdout.write(data[:end].decode(errors="replace"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
