# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpInstanceCli(frrtest.TestMultiOut):
    program = "./test_bgp_instance_cli"


# The cases in the order the program prints them.
STARTS = ["all clear", "all set"]

COMMANDS = [
    "bgp default show-hostname",
    "no bgp default show-hostname",
    "bgp default show-nexthop-hostname",
    "no bgp default show-nexthop-hostname",
    "bgp ebgp-requires-policy",
    "no bgp ebgp-requires-policy",
    "bgp fast-external-failover",
    "no bgp fast-external-failover",
    "bgp graceful-restart disable-eor",
    "no bgp graceful-restart disable-eor",
    "bgp log-neighbor-changes",
    "no bgp log-neighbor-changes",
    "bgp always-compare-med",
    "no bgp always-compare-med",
    "bgp bestpath as-path confed",
    "no bgp bestpath as-path confed",
    "bgp bestpath as-path ignore",
    "no bgp bestpath as-path ignore",
    "bgp bestpath compare-routerid",
    "no bgp bestpath compare-routerid",
    "bgp bestpath peer-type multipath-relax",
    "no bgp bestpath peer-type multipath-relax",
    "no bgp bestpath as-path multipath-relax",
    "no bgp bestpath as-path multipath-relax as-set",
    "no bgp bestpath as-path multipath-relax no-as-set",
    "bgp deterministic-med",
    "bgp fast-convergence",
    "no bgp fast-convergence",
    "no bgp minimum-holdtime",
    "no bgp minimum-holdtime 99",
    "bgp minimum-holdtime 45",
    "bgp minimum-holdtime 65535",
    "bgp bestpath as-path multipath-relax",
    "bgp bestpath as-path multipath-relax as-set",
    "bgp bestpath as-path multipath-relax no-as-set",
]

RIB_STALE_TIME = "no bgp graceful-restart rib-stale-time"
RIB_STALE_TIME_SET = "bgp graceful-restart rib-stale-time 600"
NO_DMED = "no bgp deterministic-med"

REJECT_AS_SETS = [
    "bgp reject-as-sets, peers without a session",
    "bgp reject-as-sets, peers with a session",
    "no bgp reject-as-sets, peers without a session",
    "no bgp reject-as-sets, peers with a session",
]

# Every command runs in the default instance and in the one of a VRF.
INSTANCES = ["", ", vrf RED"]

for instance in INSTANCES:
    for command in COMMANDS:
        for start in STARTS:
            TestBgpInstanceCli.okfail("%s%s, %s" % (command, instance, start))

for zebra in ["zebra takes it", "zebra fails"]:
    for start in STARTS:
        for instance in INSTANCES:
            for command in [
                RIB_STALE_TIME,
                RIB_STALE_TIME + " 120",
                RIB_STALE_TIME_SET,
            ]:
                TestBgpInstanceCli.okfail(
                    "%s%s, %s, %s" % (command, instance, zebra, start)
                )

TestBgpInstanceCli.okfail(RIB_STALE_TIME + ", no instance")
TestBgpInstanceCli.okfail(RIB_STALE_TIME_SET + ", no instance")

for instance in INSTANCES:
    for start in STARTS:
        TestBgpInstanceCli.okfail("%s%s, %s" % (NO_DMED, instance, start))

for start in STARTS:
    TestBgpInstanceCli.okfail(
        "%s, a peer sends the best path per AS, %s" % (NO_DMED, start)
    )

for start in STARTS:
    for case in REJECT_AS_SETS:
        TestBgpInstanceCli.okfail("%s, %s" % (case, start))

for command in ["bgp reject-as-sets", "no bgp reject-as-sets"]:
    for start in STARTS:
        TestBgpInstanceCli.okfail("%s, vrf RED without peers, %s" % (command, start))

TestBgpInstanceCli.okfail("the frame for further groups, one best path run")
TestBgpInstanceCli.okfail(
    "the frame for further groups, a clear and the message to zebra"
)

# The commands that end with a soft clear, in an instance that carries the
# mark of one that EVPN made itself.
NAMED_CLEAR = [
    "bgp cluster-id 10.0.0.1",
    "no bgp cluster-id",
    "no bgp client-to-client reflection",
    "bgp client-to-client reflection",
    "bgp default local-preference 200",
    "no bgp default local-preference",
    "bgp disable-ebgp-connected-route-check",
    "no bgp disable-ebgp-connected-route-check",
    "bgp route-reflector allow-outbound-policy",
    "no bgp route-reflector allow-outbound-policy",
]

for start in ["no other instance of its name", "another instance of its name"]:
    for command in NAMED_CLEAR:
        TestBgpInstanceCli.okfail(
            "the instance of the clear, %s, %s" % (command, start)
        )
