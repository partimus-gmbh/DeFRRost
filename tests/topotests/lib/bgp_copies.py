# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The record of copies of bgpd ("show bgp copies json"): for each path that
copies in other tables hold (a VRF route exported to the VPN RIB, a VPN or
EVPN route imported into a VRF, a VNI or an Ethernet segment), the list of
those copies, and an audit of that list against the references the copies
hold. check() asserts, on every router that runs bgpd, that the audit finds
no error and that no copy was set twice and no source freed while copies
held it since bgpd started. The record agrees with the references whenever
bgpd answers a show, so one read is due, no wait.
"""

import json

from lib.topogen import get_topogen

COPIES = "show bgp copies json"


def copies(router):
    "The JSON of the show on router, parsed strictly."
    text = router.vtysh_cmd(COPIES)
    try:
        output = json.loads(text)
    except ValueError:
        output = None
    assert isinstance(output, dict), "%s: %s gave no JSON object: %r" % (
        router.name,
        COPIES,
        (text or "")[:300],
    )
    return output


def check_router(router, step):
    "The audit of router after step: no error, no event."
    output = copies(router)
    for part in ("errors", "events"):
        found = output.get(part)
        assert isinstance(found, dict), "%s, %s: %s has no %s: %r" % (
            router.name,
            step,
            COPIES,
            part,
            output,
        )
        bad = {name: value for name, value in found.items() if value != 0}
        assert not bad, "%s, %s: %s of the record of copies: %r" % (
            router.name,
            step,
            part,
            bad,
        )


def check(step, tgen=None):
    "The audit of every router that runs bgpd, after step."
    tgen = tgen or get_topogen()
    for router in tgen.routers().values():
        if router.net.daemons.get("bgpd") == 1:
            check_router(router, step)
