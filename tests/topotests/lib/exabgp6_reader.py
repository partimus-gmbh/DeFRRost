# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A socket read for ExaBGP 6 that a cancellation cannot take bytes from.

ExaBGP reads each message under a deadline of 0.1 s and cancels the read
when it expires (Peer._read_message_or_none). Its read awaits
loop.sock_recv_into() in a Task of its own. The event loop's reader
callback takes the bytes out of the kernel and completes the inner future,
the Task resumes one loop iteration later. A deadline that expires in
between finds the inner future done and makes the Task throw
CancelledError into the coroutine instead of handing it the byte count.
The bytes are gone: the next read takes the body of the message as its
header and ExaBGP ends the session with "does not contain a BGP marker"
(lib/test/exabgp6_read_cancel.py shows it every time). ExaBGP keeps a
cancelled read's progress only when the Task itself has finished.

Here the await only waits for the socket to become readable, a future
that carries no data, and recv_into runs after it without an await point.
A cancellation at the await leaves the bytes in the kernel for the next
read. lib/exabgp6_evpn.py installs it before ExaBGP starts.
"""

import asyncio

from exabgp.reactor.network.connection import Connection


async def readable(sock):
    "Wait until sock has data or end of stream, without reading it."
    loop = asyncio.get_running_loop()
    ready = loop.create_future()
    fd = sock.fileno()

    def wake():
        if not ready.done():
            ready.set_result(None)

    loop.add_reader(fd, wake)
    try:
        await ready
    finally:
        loop.remove_reader(fd)


async def recv_with_progress(self, view):
    """Connection._recv_with_progress: read what the socket has into view
    behind the bytes already read, waiting until it has some."""
    assert (
        self.io is not None
    ), "recv is only reached after the caller checked the socket"
    while True:
        try:
            return self.io.recv_into(view[self._read_offset_bytes :])
        except (BlockingIOError, InterruptedError):
            await readable(self.io)


def install():
    "Make ExaBGP's Connection read through recv_with_progress()."
    Connection._recv_with_progress = recv_with_progress
