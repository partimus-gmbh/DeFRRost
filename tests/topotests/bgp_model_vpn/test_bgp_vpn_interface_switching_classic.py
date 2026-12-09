#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The classic side of a fault of both modes: switching off
(`no mpls bgp l3vpn-multi-domain-switching`) took the local label binding
of a path away (and its swap out of zebra) without sending the route again,
so a peer kept the local label r1 no longer swaps
(bgp_mplsvpn_path_nh_label_bind_unlink()).

The topology of test_bgp_model_interface_flags.py with classic bgpds
(ifflags/classic/): r3 announces 10.3.1.0/24, RD 65003:1,
label 3333, r1 sends it on to r2 over eBGP. Switching on r1-eth1, the
interface toward r3: r2 gets r1's own label, r1's zebra swaps it to 3333
where the kernel has MPLS. Off: r2 gets 3333 again, the swap is gone.

The flags of a classic bgpd (r2) live on the interface the `interface`
command configured, which lib keeps through the deletion of the device:
pinned here as the reason the store by name is the model's only.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.mgmt_edit import config
from lib.topogen import Topogen
from tenant_lib import established, wait_for

# the readers of the model module, not its tests
from test_bgp_model_interface_flags import (
    LINES,
    TOPOLOGY,
    has_mpls,
    interface_flags,
    r2_label_is_r1s,
    r2_labels,
    swap_in_zebra,
)

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.skip(
        reason="its subject is a classic bgpd: a classic bgpd's interface switching"
    ),
]


@pytest.fixture(scope="module")
def tgen(request):
    "r1, r2 and r3 with a classic bgpd."
    tgen = Topogen({"s1": ("r1", "r2"), "s2": ("r1", "r3")}, request.module.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        conf = os.path.join(CWD, TOPOLOGY, "classic", name, "frr.conf")
        router.load_frr_config(conf, extra_daemons=["bgpd"])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def switching(r1, on):
    config(
        r1,
        "configure terminal\n"
        "interface r1-eth1\n"
        " %smpls bgp l3vpn-multi-domain-switching\n" % ("" if on else "no "),
    )


def test_switching_off_sends_the_received_label_again(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = (tgen.gears[name] for name in ("r1", "r2", "r3"))
    wait_for(established(r2, "192.0.2.1"), "r2 never reached r1")
    wait_for(established(r3, "192.0.3.1"), "r3 never reached r1")
    wait_for(r2_label_is_r1s(r2, False), "r3's route at r2 with r3's label")
    # zebra's state must show: no pass without MPLS
    assert has_mpls(r1), "r1's kernel has no MPLS: zebra's swaps cannot be seen"

    for _ in range(2):
        switching(r1, True)
        wait_for(r2_label_is_r1s(r2, True), "r2 with r1's label")
        label = r2_labels(r2)[0][0]
        wait_for(swap_in_zebra(r1, label), "r1's zebra swaps %d" % label)
        switching(r1, False)
        wait_for(r2_label_is_r1s(r2, False), "r2 with r3's label after off")
        wait_for(swap_in_zebra(r1, label, False), "r1's zebra swaps %d" % label)


def test_the_classic_bgpd_keeps_the_flags_of_a_configured_interface(tgen):
    """r2's classic bgpd: flags given to an interface before its device
    exists stay through the device's creation, deletion and creation
    again (lib keeps a configured interface)."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r2 = tgen.gears["r2"]
    late = "r2-late"

    def classic_flags_are(want):
        def check():
            got = interface_flags(r2.vtysh_cmd("show running-config bgpd")).get(
                late, []
            )
            if got == sorted(want):
                return None
            return "r2's bgpd has %s with %s, not %s" % (late, got, want)

        return check

    config(
        r2,
        "configure terminal\n"
        "interface %s\n"
        " mpls bgp forwarding\n"
        " mpls bgp l3vpn-multi-domain-switching\n" % late,
    )
    wait_for(
        classic_flags_are(sorted(LINES.values())),
        "r2-late configured before its device",
    )
    r2.cmd_raises("ip link add %s type dummy" % late)
    r2.cmd_raises("ip link set %s up" % late)
    wait_for(classic_flags_are(sorted(LINES.values())), "r2-late made")
    r2.cmd_raises("ip link del %s" % late)
    wait_for(classic_flags_are(sorted(LINES.values())), "r2-late deleted")
    r2.cmd_raises("ip link add %s type dummy" % late)
    wait_for(classic_flags_are(sorted(LINES.values())), "r2-late made again")
    r2.cmd_raises("ip link del %s" % late)
    config(
        r2,
        "configure terminal\n"
        "interface %s\n"
        " no mpls bgp forwarding\n"
        " no mpls bgp l3vpn-multi-domain-switching\n" % late,
    )
    wait_for(classic_flags_are([]), "r2-late without flags")
