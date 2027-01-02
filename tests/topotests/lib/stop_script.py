# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What a script does in front of a stop of all daemons on a node of a topotest: zebra is asked
to give up what another node serves too, and the first signal comes when bgpd had the time to
tell the others. zebra/zebra_evpn_mh_leave.h has what the file and the signal say.
"""

import re
import signal

from lib import topotest

FILE = "/var/run/frr/evpn-served"
PIDFILE = "/var/run/frr/zebra.pid"

# In 1/100 s: 2 s behind the request, 1.5 s behind the end of the file, whichever is later,
# and 3 s behind the request in any case
WAIT = """
now() { local up; read -r up _ < /proc/uptime; echo $((10#${up/./})); }
asked=$(now) told=
until=$((asked + 300))
while at=$(now); [ $at -lt $until ]; do
	if [ -z "$told" ] && [ ! -e %s ]; then
		told=$((at - asked))
		until=$((at + 150))
		[ $until -ge $((asked + 200)) ] || until=$((asked + 200))
		[ $until -le $((asked + 300)) ] || until=$((asked + 300))
	fi
	sleep .05
done
echo ${told:-never}
"""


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
    "The request alone. The file is that of the zebra that runs."
    text = node.cmd_raises("cat " + FILE)
    pid = node.cmd_raises("cat " + PIDFILE).strip()
    assert re.fullmatch(r"# process %s \d+\n?" % pid, text), text
    assert node.signal_locked_pidfile(PIDFILE, signal.SIGUSR2)


def segments_leave(node):
    "None: nobody was asked. Else after how many ms the file was gone, or 'never'."
    if not is_there(node):
        return None
    ask(node)
    told = node.cmd_raises(["bash", "-c", WAIT % FILE]).strip()
    topotest.logger.info("%s: given up after %s0 ms", node.name, told)
    return told if told == "never" else 10 * int(told)
