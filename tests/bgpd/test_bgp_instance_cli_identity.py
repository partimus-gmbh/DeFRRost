# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases that test_bgp_instance_cli_identity.c adds to the program, in the
# order the program prints them.
class TestBgpInstanceCliIdentity(frrtest.TestMultiOut):
    program = "./test_bgp_instance_cli"


STARTS = ["all clear", "all set"]

# Every command runs in the default instance and in the one of a VRF.
INSTANCES = ["", ", vrf RED"]

NO_ROUTER_ID = "no bgp router-id"

CONFED = [
    "bgp confederation identifier 65010",
    "bgp confederation identifier 1.5",
    "bgp confederation identifier 4294967295",
    "bgp confederation peers 65020",
    "bgp confederation peers 65021 1.5 65021 4294967295",
    "no bgp confederation peers 65020",
    "no bgp confederation peers 65021 1.5 65021 4294967295",
]

MAXMED = [
    "bgp max-med administrative",
    "bgp max-med administrative 0",
    "bgp max-med administrative 4294967295",
    "no bgp max-med administrative",
    "no bgp max-med administrative 55",
    "bgp max-med on-startup 5",
    "bgp max-med on-startup 600 0",
    "bgp max-med on-startup 86400 4294967295",
    "no bgp max-med on-startup",
    "no bgp max-med on-startup 5",
    "no bgp max-med on-startup 5 99",
]

MAXMED_TIMER = ["no bgp max-med on-startup", "no bgp max-med on-startup 5 99"]

NO_ADV_DELAY = "no advertisement-delay"

# How the removal of the advertisement delay finds the instance.
WAYS = [
    before + hold
    for hold in ["", ", zebra holds"]
    for delay in ["", ", update delay"]
    for before in [
        "not started" + delay,
        "started" + delay,
        "over" + delay,
        "started and over" + delay,
    ]
]

for instance in INSTANCES:
    for line, start in [
        (NO_ROUTER_ID, "all clear"),
        (NO_ROUTER_ID + " 0.0.0.0", "all clear"),
        (NO_ROUTER_ID + " 10.9.9.9%s, another address", "all clear"),
        (NO_ROUTER_ID, "all set"),
        (NO_ROUTER_ID + " 10.9.9.9", "all set"),
        (NO_ROUTER_ID + " 10.9.9.8%s, another address", "all set"),
        (NO_ROUTER_ID + " 0.0.0.0%s, another address", "all set"),
    ]:
        if "%s" in line:
            line = line % instance
        else:
            line = line + instance
        TestBgpInstanceCliIdentity.okfail("%s, %s" % (line, start))

    for start in STARTS:
        for line in CONFED + MAXMED:
            TestBgpInstanceCliIdentity.okfail("%s%s, %s" % (line, instance, start))
        for line in MAXMED_TIMER:
            TestBgpInstanceCliIdentity.okfail(
                "%s%s, its timer waits, %s" % (line, instance, start)
            )
        for way in WAYS:
            TestBgpInstanceCliIdentity.okfail(
                "%s%s, %s, %s" % (NO_ADV_DELAY, instance, way, start)
            )
        TestBgpInstanceCliIdentity.okfail(
            "%s 99%s, started, %s" % (NO_ADV_DELAY, instance, start)
        )
        for line in ["bgp enforce-first-as", "no bgp enforce-first-as"]:
            TestBgpInstanceCliIdentity.okfail("%s%s, %s" % (line, instance, start))
