#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
# BMP collector that accepts one connection and never reads from it. Its
# receive buffer is small from the start, so the sender's table sync stops as
# soon as the socket buffers are full and stays where it stopped. The
# collector ends on SIGTERM.
import argparse
import os
import signal
import socket


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-a", "--address", default="0.0.0.0")
    ap.add_argument("-p", "--port", type=int, default=1789)
    ap.add_argument("-r", "--pidfile", default="/var/run/bmphold.pid")
    ap.add_argument("--rcvbuf", type=int, default=4096)
    args = ap.parse_args()

    with open(args.pidfile, "w") as f:
        f.write("%d\n" % os.getpid())

    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    # set on the listening socket: the accepted one inherits it, and the
    # window it announces is small from the handshake on
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, args.rcvbuf)
    s.bind((args.address, args.port))
    s.listen(1)
    conn, _peer = s.accept()

    # hold the connection open, unread, until SIGTERM ends the process
    while conn:
        signal.pause()


if __name__ == "__main__":
    main()
