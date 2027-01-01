#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A backend client of mgmtd that sends what a test tells it, well formed or
not: it subscribes under a name of its own, takes no configuration, and
then sends one message. It prints SENT and ends.

Messages:
  --txn-reply: a TXN_REPLY, which no backend sends.
  --no-modules COUNT: nothing but the SUBSCRIBE of COUNT clients, NAME-0 and
    so on, that name no YANG module: mgmtd closes the connection of each.
  --notify XPATH: a NOTIFY at XPATH, with --notify-data TEXT of
    --notify-format and the session-id --refer-id (0: to every session
    that selected it).
"""

import argparse
import socket
import struct
import sys

MARKER_NATIVE = b"\001###"
FMT_HDR = "=H2xIQQ"
FMT_SUBSCRIBE = "=HHHHBBH4x"
FMT_NOTIFY = "=BB6x"
CODE_NOTIFY = 4
CODE_SUBSCRIBE = 12
CODE_TXN_REPLY = 14
FMT_TXN_REPLY = "=B7x"
FORMATS = {"xml": 1, "json": 2}
NOTIFY_OP_NOTIFICATION = 0


def send(sock, mdata):
    "One native message, framed as lib/mgmt_msg.c reads it."
    size = int.to_bytes(len(mdata) + 8, byteorder=sys.byteorder, length=4)
    sock.sendall(MARKER_NATIVE + size + mdata)


def subscribe(sock, name, module):
    "SUBSCRIBE as name, implementing module (None: naming none), with no path."
    strings = name.encode() + b"\0"
    if module is not None:
        strings += module.encode() + b"\0"
    mdata = struct.pack(FMT_HDR, CODE_SUBSCRIBE, 0, 0, 0)
    mdata += struct.pack(FMT_SUBSCRIBE, 0, 0, 0, 0, 0, 0, module is not None)
    send(sock, mdata + strings)


def turned_away(server, name):
    "Subscribe as name without a module: mgmtd closes the connection."
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(30)
        sock.connect(server)
        subscribe(sock, name, None)
        while sock.recv(4096):
            pass


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--server", default="/var/run/frr/mgmtd_be.sock")
    parser.add_argument("--name", default="test-backend")
    parser.add_argument("--module", default="frr-interface")
    parser.add_argument("--txn-reply", action="store_true")
    parser.add_argument("--no-modules", type=int, metavar="COUNT")
    parser.add_argument("--notify", metavar="XPATH")
    parser.add_argument("--notify-data", default="")
    parser.add_argument("--notify-format", choices=list(FORMATS), default="json")
    parser.add_argument("--refer-id", type=int, default=0)
    args = parser.parse_args()

    if args.no_modules is not None:
        for n in range(args.no_modules):
            turned_away(args.server, "%s-%d" % (args.name, n))
        print("SENT", flush=True)
        return

    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.connect(args.server)
    subscribe(sock, args.name, args.module)
    if args.txn_reply:
        mdata = struct.pack(FMT_HDR, CODE_TXN_REPLY, 0, 0, 0)
        send(sock, mdata + struct.pack(FMT_TXN_REPLY, 0))
    if args.notify is not None:
        xpath = args.notify.encode() + b"\0"
        mdata = struct.pack(FMT_HDR, CODE_NOTIFY, len(xpath), args.refer_id, 0)
        mdata += struct.pack(
            FMT_NOTIFY, FORMATS[args.notify_format], NOTIFY_OP_NOTIFICATION
        )
        mdata += xpath + args.notify_data.encode() + b"\0"
        send(sock, mdata)
    print("SENT", flush=True)
    sock.close()


if __name__ == "__main__":
    main()
