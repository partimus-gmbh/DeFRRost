# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnBdBind(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_bd_bind"


# The rules in the order the program prints them.
for rule in [
    "every answer is the table's",
    "the VNI is live exactly while the binding is present or stale",
    "dropped is cleared exactly by a request sent, set exactly by the make, zebra's connect and an add for another VRF",
    "the replay is asked exactly where the binding goes present from absent with dropped set",
    "the replay is wanted exactly at the make",
    "exactly an add publishes, a reinstall only from stale and right before the publish",
    "a publication is withdrawn exactly where the binding leaves present or stale, but for a new VNI",
    "a request does nothing, a new VNI changes only the binding and withdraws nothing",
    "zebra's connect leaves absent or stale with dropped set, the sweep comes exactly from the echo in present",
    "nothing follows the end",
    "the make comes only to the zero value, a refused input changes nothing",
    "every binding with dropped set and clear is reached, and the end",
    "what zebra was told is recalled exactly where the binding leaves present or stale, a new VNI among them",
    "a recall stands behind the unpublish and before the free, never with a publish, an ask or a want",
    "joined: nothing under way and not published, zebra has nothing of the VNI",
    "joined: nothing under way and published in this zebra, zebra has what bgpd selected",
    "joined: no install leaves bgpd while the VNI is not live",
    "joined: a recall met each address in zebra, behind an install zebra had still to read, in a VNI made again",
    "whole: nothing under way, published exactly with both at one commit and a VNI that has no SVI, one in the tenant's VRF, or one in default while that is missing or its time runs",
    "whole: the time runs only while the SVI is in default beside the tenant's VRF, and no longer than it is",
    "whole: a publication ends only by zebra's word, for the device, an SVI elsewhere, the end of the time or another VRF, or by a commit of bgpd",
    "whole: a bridge domain that did not serve never does with its SVI outside",
    "whole: without zebra no publication ends or starts",
    "whole: at rest linked exactly while the SVI is in the tenant's VRF, and never by the VRF before",
    "whole: a time that runs, its end, a VRF back under another number, a zebra that starts and an add for another VRF are met",
    "whole: nothing is published by an add for another VRF than the tenant's as bgpd has it",
    "whole: nothing under way and published, bgpd has zebra's hosts",
    "whole: nothing under way and published, bgpd shows of the SVI what the kernel has",
]:
    TestBgpEvpnBdBind.okfail("bd binding, %s" % rule)

# Each part of the wiring that is wrong once, found by its rule.
for fault in [
    "zebra does not look when the VRF ends",
    "zebra does not look when the VRF is back",
    "an SVI outside gets no time",
    "each look starts the time again",
    "a bridge domain that did not serve gets the time",
    "the end of the time is not told",
    "another word for the SVI is not told to the VNI",
    "a link does not ask for the word for the SVI",
    "zebra's delete ends no publication",
    "an add for another VRF publishes",
    "an add for another VRF ends no publication",
    "the hosts behind an add for another VRF are not asked again",
    "zebra does not tell another VRF alone",
]:
    TestBgpEvpnBdBind.okfail("bd binding, fault found: %s" % fault)
