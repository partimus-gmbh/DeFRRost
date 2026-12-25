# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnEsElect(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_es_elect"


# The cases in the order the program prints them.
for case in [
    "the route by default",
    "the route by the entry and not by zebra",
    "the route by the algorithm",
    "no route without an entry",
    "the entry comes after the segment",
    "the entries of several segments",
    "ranges are taken and not said",
    "ranges are refused",
    "a policy takes the community out",
    "two communities say what none does",
    "the members are shown",
    "what keeps our route in",
    "nothing differs",
    "a bit differs",
    "a bit without a name differs",
    "the algorithm differs",
    "an algorithm nobody knows",
    "a difference is told once",
    "a difference changes and ends",
    "a difference ends with the node",
    "a difference ends by our commit",
    "a difference is in the list",
    "the EVIs of a segment alone",
    "the EVIs by preference",
    "the EVIs by do not preempt",
    "the EVIs by modulo",
    "the EVIs in a range",
    "the EVIs without a number",
    "the EVIs by their VLAN",
]:
    TestBgpEvpnEsElect.okfail(case)
