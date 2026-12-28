# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestEvpnPortStep(frrtest.TestMultiOut):
    program = "./test_evpn_port_step"


# The lines are matched in the order the program prints them.
for line in (
    "say: what closes comes first, free is said when all is heard",
    "word: it counts for the mode it names, and at a locked port nowhere",
    "word: who is elected opens by the mode, where all say the same",
    "step: every three events, a closed port opens by the newest answer alone",
    "step: a word counts from the number with which bgpd was told of the segment",
    "nodes: every two events, the second behind each step of the first, and long orders",
    "failure: bgpd ends and starts: never two open",
    "failure: bgpd restarts gracefully: never two open",
    "failure: bgpd restarts gracefully, for longer than its neighbors wait: never two open",
    "failure: bgpd restarts gracefully, beside a node that forgets it at once: never two open",
    "failure: zebra starts anew beside its bgpd: never two open",
    "failure: the uplinks fail, and the port goes down with them: never two open",
    "failure: the segment comes to one more node: never two open",
    "failure: bgpd stands: two are open, what is missing is the lease (lib/evpn_lease.h), not in here",
    "failure: all sessions are lost, and the other node sees it first: two are open, what is missing is the lease (lib/evpn_lease.h), not in here",
    "failure: all daemons are stopped, or zebra is killed: two are open, what is missing is zebra before it ends, or the stop script (zebra/zebra_evpn_lease_fsm.h), not in here",
    "failure: the session between two nodes that both hear a third one: two are open, what is missing is the same reflectors for both, nothing in here",
    "planted: an EVI that is ready no more draws no number",
    "planted: the word of one EVI frees the port",
    "planted: time frees the port",
    "planted: a word that frees counts with an older number",
    "planted: the port is freed before zebra has told all its EVIs",
    "planted: the port is freed before the first routes",
    "planted: the first routes start no wait",
    "planted: a new number frees the port",
    "planted: the word that locks overtakes the queue",
    "planted: a disabled segment keeps the routes of its EVIs",
    "planted: a word for all-active opens a single-active port",
    "planted: the end of an EVI does not tell the newest number",
    "planted: an EVI that waits for its import counts as decided",
    "planted: bgpd locks for two modes alone",
    "planted: the hosts are local by the entry alone",
    "planted: the difference of an EVI outlives it",
    "planted: the segment tells its own number alone",
    "planted: the end of an EVI marks nothing",
    "planted: a new zebra forgets that the port was closed",
    "planted: zebra is not told that this node is no member any more",
    "planted: bgpd takes the port for free because it said so",
    "planted: zebra does not tell that the port was locked or freed",
    "planted: a word for the port counts from before the segment was away",
    "planted: a segment that returns to bgpd draws no number",
    "planted: the end of the last session that gave its routes wakes nobody",
    "planted: the first routes count without a session that gave them",
    "planted: a neighbor that is new is not waited for",
    "planted: what bgpd said of the port outlives the segment",
    "planted: what bgpd opened stays over its graceful restart",
    "planted: a word of a session that ended opens",
):
    TestEvpnPortStep.okfail(line)
TestEvpnPortStep.exit_cleanly()
