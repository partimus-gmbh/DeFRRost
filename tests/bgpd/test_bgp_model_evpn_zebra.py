# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpModelEvpnZebra(frrtest.TestMultiOut):
    program = "./test_bgp_model_evpn_zebra"


# The cases in the order the program prints them.
for case in [
    "the first commit asks the full replay, bd100 is not live",
    "zebra's add in RED makes bd100 live, nothing is asked",
    "an add in another VRF takes bd100 down with wrong VRF",
    "what zebra was told of bd100 ends behind it, once",
    "an add in RED after it makes bd100 live and asks its replay",
    "zebra's delete takes bd100 down without a reason",
    "what zebra was told of bd100 ends behind the delete too",
    "an add after the delete makes bd100 live, nothing is asked",
    "and ends nothing",
    "an add in RED while zebra is away makes bd100 live, nothing is asked",
    "the next add in RED with zebra back asks the replay bd100 missed",
    "zebra connected again asks the full replay, bd100 stays live",
    "zebra's add and the echo of its replay keep bd100 live",
    "the peers of the segments go at the connect, and in front of the SYNC once more",
    "the echo of a replay without bd100's add takes bd100 down",
    "RED gone, a commit takes bd100 down with wrong VRF",
    "RED known again asks bd100's replay, the reason is gone",
    "zebra's add in RED then makes bd100 live, nothing more is asked",
    "the DONE of another request leaves bd100's replay pending",
    "the DONE of its request ends it",
    "an add and a delete of no instance change nothing",
    "zebra connected again ends bd200's wrong VRF at once",
    "RED's enable then asks nothing of bd200",
    "an add naming a VRF bgpd does not know is wrong VRF",
    "RED made with that id asks bd100's replay",
    "RED gone again, a commit finds no reason in bd100",
    "the default instance made again, a commit asks the full replay",
    "the default instance made again, a commit finds no reason in bd100",
    "the default instance made again, an add in RED before a commit makes bd100 live and asks its replay",
    "zebra's delete then takes bd100 down",
    "the default instance made again under a live bd100, what zebra was told of it ends in front of its next add",
    "a commit without bd100 ends what zebra was told of it",
    "a commit ends bd100 with wrong VRF",
    "bd100's end logs nothing of its reason",
    "zebra debugging on, the echo without bd100's add logs that it went",
    "zebra debugging of a prefix, the echo without bd100's add takes it down",
    "zebra debugging of a prefix, the echo logs nothing of bd100",
    "two segments in service have both routes in bd100",
    "bd100 out of service: EAD per ES of a segment in bd200 too has bd200's route target alone",
    "bd100 out of service: no EAD per ES of a segment in no other bridge domain",
    "a port that left while bd100 was out of service: no EAD per EVI of its segment",
    "an echo without bd100 that marked nothing: bd100 has no membership",
    "a membership of a segment that only a peer has is refused",
    "the segment goes with the peer's route",
    "the local half of an ES-EVI ends with its marks, the peer's half stays",
    "bd100 out of service: no peer is active on a segment through it",
    "bd100 out of service with an active peer: neither half of the ES-EVI is left",
    "a segment in LACP bypass gets a membership",
    "a segment in LACP bypass has it again with bd100 back in service",
    "bd100 out of service: a route target bd200 exports too stays in EAD per ES",
    "after each sequence a membership has a live bridge domain and a local segment",
    "after each sequence and zebra's answers bgpd's memberships are zebra's",
    "after each sequence EAD per EVI is there exactly for each live membership",
    "after each sequence EAD per ES has the route targets of the live memberships",
    "after each sequence an ES-EVI that is not local has nothing of a local one",
]:
    TestBgpModelEvpnZebra.okfail(case)
