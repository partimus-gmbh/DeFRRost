# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraGrSweep(frrtest.TestMultiOut):
    program = "./test_zebra_gr_sweep"


# the cases of test_zebra_gr_sweep.c, in the order it runs them
CASES = [
    "the numbers tell old from new in every order of two clients' events",
    "nothing is stale for a client that never ended",
    "the start of zebra makes stale what the kernel told alone",
    "the kernel takes no route from a session, a session takes any",
    "a client's cut never falls",
    "a route sent in the second of the session's end and not again goes",
    "a route the next session sent in the second of the end stays",
    "a client that does not come back loses the route of its last second",
    "a second end before the first sweep: the routes of both sessions go",
    "a second end before the first sweep: what only the second session sent goes",
    "a second end before the first sweep: what the third session sent stays",
    "graceful restart switched off in a restart: what was not sent again goes",
    "graceful restart switched off in a restart: what was sent again stays",
    "the stale time runs on behind the end of one family of two",
    "an older session may end behind the newer one that is kept",
    "an instance's restart sweeps its own routes",
    "an instance's restart keeps the routes of another one",
    "the other instance's restart goes by its own end",
    "the restart of an instance above 255 sweeps its routes",
    "the end of an instance above 255 takes its routes",
    "the end of an instance above 255 keeps those of another one",
    "a route read at zebra's start and not sent goes when its client is complete",
    "a route read at zebra's start and sent again stays",
    "the start of zebra sweeps a route it read then",
    "the start of zebra sweeps a route only the kernel named later",
    "the start of zebra keeps a route zebra made",
    "the kernel's word on a route takes the place of its entry",
    "a route the kernel names again and nobody sent goes",
    "a route the kernel names again stays its session's",
    "a route the kernel names after its session's end is not sent again",
    "the start of zebra leaves the kernel the route a client sent again",
    "the start of zebra leaves the kernel the route it is about to get",
    "the start of zebra deletes its old route below one that waits",
    "the start of zebra deletes its old route below one the kernel refused",
    "the start of zebra deletes its old route beside one of another protocol",
    "in every order of two sessions a live one keeps its routes, an ended one loses them",
    "in every order of two sessions another instance keeps its routes",
    "a remote MAC read back from the kernel is there",
    "a remote MAC read back from the kernel and not sent goes",
    "a remote MAC sent after the start stays",
    "bgpd's restart sweeps what it imported from the default VRF",
    "the same where EVPN went off while bgpd was away",
    "bgpd's restart sweeps what it imported from another underlay",
    "not where EVPN went off while bgpd was away: the sweep of that VRF does nothing",
    "the stale time is over in a VRF: the client waits for the queue",
    "the VRF ends before that: nothing is left of the client",
    "the end of a stale time leaves what the client said anew",
    "that goes with its own time",
    "the routes are in the tables of their numbers",
    "a route in a table of no VRF goes with the restart",
    "a route in a table of no VRF that is sent again stays",
    "the end of a VRF's restart takes its routes",
    "it leaves those of another VRF in its table",
    "a route in the table of another VRF goes with the restart of its own",
    "a route in the table of another VRF that is sent again stays",
    "a route goes with its VRF's restart when its table is another VRF's by then",
    "an import in a table of no VRF goes with the EVPN VRF's restart",
    "not one of a VRF with graceful restart of its own",
    "a multicast route is there",
    "graceful restart keeps a unicast route",
    "graceful restart keeps no multicast route",
    "an old session that closes last takes its routes",
    "an old session that closes last leaves the routes of the new one",
    "its routes that wait in the queue go with it",
    "a route of the new session that waits in the queue stays",
    "the last session takes the rest",
    "in every order of sessions the end of a stale time ends its own restart alone",
]

for case in CASES:
    TestZebraGrSweep.okfail(case)
