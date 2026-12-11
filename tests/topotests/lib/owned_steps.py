# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""Steps of a test on a router that the test takes back itself (devices of
the kernel that a table needs), and only those it made."""

import contextlib


@contextlib.contextmanager
def owned_steps(router, steps):
    """Give the steps to the router one after the other and take them back
    on the way out, in the reversed order. steps: pairs of a command and
    the command that takes it back (None: nothing to take back by itself).

    What is taken back is what THIS call did: the command that takes a
    step back is registered only when the step succeeded, so a step that
    fails (the device was there already) takes nothing of somebody else's
    away. Every command is checked. One that fails to take a step back
    does not stop the others, and its error leaves this block."""
    with contextlib.ExitStack() as owned:
        for line, undo in steps:
            router.cmd_raises(line)
            if undo:
                owned.callback(router.cmd_raises, undo)
        yield
