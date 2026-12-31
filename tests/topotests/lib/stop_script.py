# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A stop of all daemons on a node of a topotest by the script that does it on a router
(tools/frrcommon.sh.in). In front of the first signal it asks zebra to give up what another
node serves too, and waits until bgpd had the time to tell the others.
zebra/zebra_evpn_mh_leave.h has what the file and the signal say.
"""

import re
import shlex
import signal

from lib import topotest

FILE = "/var/run/frr/evpn-served"
PIDFILE = "/var/run/frr/zebra.pid"

GIVEN_UP = re.compile(r"zebra has given its Ethernet segments up in (\d+) ms")
KEPT = "zebra did not give its Ethernet segments up"


def is_there(node):
    "zebra has something to give up, or did not give it up yet."
    return node.cmd("test -e %s && echo yes" % FILE).strip() == "yes"


def file_is(node, there, limit=10):
    topotest.expect_within(
        lambda: is_there(node),
        there,
        limit,
        "%s: zebra has something to give up: %s" % (node.name, there),
    )


def ask(node):
    "The request alone, and no script waits. The file is that of the zebra that runs."
    text = node.cmd_raises("cat " + FILE)
    pid = node.cmd_raises("cat " + PIDFILE).strip()
    assert re.fullmatch(r"# process %s \d+\n?" % pid, text), text
    assert node.signal_locked_pidfile(PIDFILE, signal.SIGUSR2)


def _script(node, words):
    "What the script says. It does nothing without its configuration."
    node.cmd_raises("test -r /etc/frr/daemons || echo bgpd=yes > /etc/frr/daemons")
    logs = "".join(
        'log_%s_msg() { echo "$@"; }; ' % kind
        for kind in ("success", "warning", "failure")
    )
    command = logs + ". /usr/lib/frr/frrcommon.sh; " + words
    said = node.cmd_raises("bash -c %s 2>&1" % shlex.quote(command))
    topotest.logger.info("%s: %s: %s", node.name, words, said)
    return said


def _given_up(said):
    "None: nobody was asked. Else after how many ms the file was gone, or 'never'."
    found = GIVEN_UP.search(said)
    if found:
        return int(found.group(1))
    return "never" if KEPT in said else None


def segments_leave(node):
    "What the script does in front of its first signal, and no stop comes."
    return _given_up(_script(node, "evpn_segments_leave"))


def stop_all(node):
    """
    All daemons end, as systemctl stop ends them. A daemon that does not end, or a port that
    may still be open, fails the call. What the segments came to is that of segments_leave().
    """
    daemons = [name for name, _ in node.net.listDaemons()]
    said = _script(node, "stop_daemons")
    node.net.daemonsEndedByTest(daemons)
    errors = node.net.checkRouterCores(reportOnce=True)
    assert not errors, errors
    return _given_up(said)
