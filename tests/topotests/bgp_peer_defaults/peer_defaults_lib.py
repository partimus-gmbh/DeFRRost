# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What the tests of bgp_peer_defaults share: routers r1, r2 and r3 on one
switch (192.0.2.1 to 192.0.2.3, r1/frr.conf and the others hold the
addresses only), each test file configures BGP itself through the model,
and the readers of bgpd's answers. A test file that needs more routers names them: rN holds
192.0.2.N, r4 to r13 also debug bgp neighbor-events.
"""

import json

from lib import topotest
from lib.mgmt_edit import config_loads_ok, datastore, edit_ok
from lib.topogen import Topogen

R1 = "192.0.2.1"
R2 = "192.0.2.2"
R3 = "192.0.2.3"

ROUTERS = ("r1", "r2", "r3")


def address(name):
    "The address of router name (rN: 192.0.2.N)."
    return "192.0.2.%d" % int(name[1:])


def start(request, names=ROUTERS):
    "The routers names on one switch, each with bgpd."
    tgen = Topogen({"s1": tuple(names)}, request.module.__name__)
    tgen.start_topology()
    for name in names:
        tgen.gears[name].load_frr_config(extra_daemons=["bgpd"])
    tgen.start_router()
    return tgen


def loads_ok(tgen, names=ROUTERS):
    "Every router's frr.conf loaded with exit 0 (lib.mgmt_edit.config_loads_ok)."
    for name in names:
        config_loads_ok(tgen.gears[name])


def neighbor(router, address):
    "bgpd's answer about one neighbor (show bgp neighbors X json), {} if none."
    reply = json.loads(router.vtysh_cmd("show bgp neighbors %s json" % address))
    return reply.get(address, {})


def wait_for(check, what, count=60, wait=1):
    """Run check until it answers None, at most count times wait seconds
    apart (topotest.run_and_expect()). Fail with what and its last answer."""
    _, result = topotest.run_and_expect(check, None, count=count, wait=wait)
    assert result is None, "%s: %s" % (what, result)


def established(router, address):
    "A check: router's session to address is Established."

    def check():
        got = neighbor(router, address).get("bgpState")
        if got == "Established":
            return None
        return "%s: the session to %s is %s" % (router.name, address, got)

    return check


BGP = "/frr-services:services/l3vpn[name='default']/frr-bgp:bgp"


def bgp_merge(router, bgp):
    "Merges bgp, the data of the default instance, into router's model."
    edit_ok(
        router,
        "merge",
        "/frr-services:services",
        {"frr-services:services": {"l3vpn": [{"name": "default", "frr-bgp:bgp": bgp}]}},
    )


def bgp_remove(router, path=""):
    'Removes path below the default instance of router (all of it: "").'
    edit_ok(router, "remove", BGP + path)


def running_bgp(router):
    "The default instance in router's running data ({}: none)."
    out = datastore(router, "running", BGP)
    assert out == {} or "frr-bgp:bgp" in out, "%s: no BGP in running data: %s" % (
        router.name,
        out,
    )
    return out.get("frr-bgp:bgp", {})
