# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnLinkBind(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_link_bind"


# The rules in the order the program prints them.
for rule in [
    "the value is what bgpd holds: an observation where zebra's add is bound, a publication where the instance holds the L3VNI, an old one where it is marked, missing where zebra answered without it",
    "the actions are the calls and the debug lines bgpd makes of the event",
    "the echo, its withdrawal and the delete after it leave what the echo's walk leaves",
    "missing stands only without an observation, set only by the end of a replay, cleared only by an add, zebra's connect and the end",
    "the publication changes only by an outcome, zebra's connect, the echo, a new instance and the end",
    "a publish needs an observation, an unpublish a publication, a new instance and the end of a replay do neither",
    "an input that cannot come is refused and changes nothing, every other is taken",
    "nothing follows the end",
    "a new instance found before or after zebra's connect or the end of a replay is the same",
    "11 states are reached, 54 of their 165 inputs refused",
]:
    TestBgpEvpnLinkBind.okfail("link binding, %s" % rule)
