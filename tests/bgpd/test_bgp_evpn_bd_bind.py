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
    "the VNI is live exactly while the binding is present, held or stale",
    "dropped is cleared exactly by a request sent, set exactly by the make, zebra's connect and what leaves or finds the binding incompatible",
    "the replay is asked exactly where the binding goes present from absent or incompatible with dropped set",
    "the replay is wanted exactly at the make and where an incompatible observation turns compatible",
    "exactly a compatible add publishes, and one in doubt what is published already, a reinstall only from stale and right before the publish",
    "a publication is withdrawn exactly where the binding leaves present, held or stale, but for a new VNI",
    "a request does nothing, a new VNI changes only the binding and withdraws nothing",
    "zebra's connect leaves absent or stale with dropped set, the sweep comes exactly from the echo in present or held",
    "nothing follows the end",
    "the make comes only to the zero value, a refused input changes nothing",
    "every binding with dropped set and clear is reached, and the end",
    "what zebra was told is recalled exactly where the binding leaves present, held or stale, a new VNI among them",
    "a recall stands behind the unpublish and before the free, never with a publish, an ask or a want",
    "joined: nothing under way and not published, zebra has nothing of the VNI",
    "joined: nothing under way and published in this zebra, zebra has what bgpd selected",
    "joined: no install leaves bgpd while the VNI is not live",
    "joined: a recall met each address in zebra, behind an install zebra had still to read, in a VNI made again",
    "a doubt starts no publication and ends none, the end of the time ends exactly a held one",
    "the time starts exactly on the way into held and stops exactly on the way out",
]:
    TestBgpEvpnBdBind.okfail("bd binding, %s" % rule)
