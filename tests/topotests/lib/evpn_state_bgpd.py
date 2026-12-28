# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
bgpd's EVPN state for lib/evpn_state.py: its instances (the VNIs of
"show bgp l2vpn evpn vni", the domain's settings beside them), the routes of
its EVPN table, the copies of its routes in other tables and its next-hop
registrations. The EVPN table is the
domain's: a route is an entry of the domain keyed "RD prefix", its owners
are its paths ("local" for one this node originates, "peer P" for one a
peer sent). A copy is an entry of the instance whose vrf holds it, keyed
"TABLE RD PREFIX", owned by the peers of its sources; the show does not tell
the tables of two VNIs apart, so what stands under one key is a list. A
next-hop registration is an entry of the instance whose vrf
holds it ("", "vrf", NAME for a vrf EVPN does not use), keyed by what the
show names it, owned by the peer it tracks or by the paths that use it.
"""

from lib.evpn_state import BGPD, InventoryError, Source, show, stripped

VNIS = "show bgp l2vpn evpn vni json"
ROUTES = "show bgp l2vpn evpn route detail json"
COPIES = "show bgp copies detail json"
NEXTHOPS = "show bgp vrf all nexthop json"
ROUTE = "route"
COPY = "copy"
NEXTHOP = "nexthop registration"


def path_owner(path):
    "The owner of an EVPN path: local, or the peer that sent it."
    if path.get("local"):
        return "local"
    peer = path.get("peer", {}).get("peerId")
    if peer is None:
        raise InventoryError("bgpd: a path without a peer: %r" % path)
    return "peer " + peer


def _domain(intent):
    "The key of the domain bgpd's EVPN table belongs to."
    return intent.domain()


def _place(place):
    "A destination of a copy or of its source, without its vrf."
    return " ".join(place[k] for k in ("table", "rd", "prefix") if k in place)


def _read_copies(router, intent, src):
    "The copies that bgpd's tables hold, each with where it comes from."
    output = show(router, COPIES)
    if not isinstance(output, dict) or not isinstance(output.get("copies"), list):
        raise InventoryError("%s: %s has no list of copies" % (router.name, COPIES))
    found = {}
    for row in output["copies"]:
        if "source" not in row:
            raise InventoryError("%s: a copy without a source: %r" % (router.name, row))
        vrf = row["copy"]["vrf"].replace("VRF ", "", 1)
        key = intent.vrf_instance(vrf) or ("", "vrf", vrf)
        source = row["source"]
        text = "%s of %s %s" % (row["kind"], source["vrf"], _place(source))
        found.setdefault((key, _place(row["copy"])), []).append(
            (row.get("sourcePeer"), text)
        )
    for (key, place), sources in found.items():
        value = {"sources": sorted("%s by %s" % (text, peer) for peer, text in sources)}
        src.put(key, COPY, place, ["peer %s" % peer for peer, _ in sources], value)


def read(router, intent):
    "bgpd's EVPN state of router, the source of lib/evpn_state.py read()."
    src = Source(BGPD)
    output = show(router, VNIS)
    if not isinstance(output, dict):
        raise InventoryError("%s: %s is not an object" % (router.name, VNIS))
    settings = {}
    for name, value in output.items():
        if name.isdigit():
            row = dict(value)
            if row.pop("vni") != name:
                raise InventoryError(
                    "%s: %s %s names another VNI" % (router.name, VNIS, name)
                )
            src.instance(intent.instance(name), row)
        else:
            settings[name] = value

    output = show(router, ROUTES)
    if not isinstance(output, dict):
        raise InventoryError("%s: %s is not an object" % (router.name, ROUTES))
    counts = settings["routes"] = {}
    for rd, routes in output.items():
        if not isinstance(routes, dict):
            counts[rd] = routes
            continue
        for prefix, route in routes.items():
            if not isinstance(route, dict):
                counts["%s %s" % (rd, prefix)] = route
                continue
            route = dict(route)
            paths = [path for group in route.pop("paths") for path in group]
            route["paths"] = sorted((stripped(path) for path in paths), key=repr)
            src.put(
                _domain(intent),
                ROUTE,
                "%s %s" % (rd, prefix),
                [path_owner(path) for path in paths],
                route,
            )
    src.instance(_domain(intent), settings)

    _read_copies(router, intent, src)

    output = show(router, NEXTHOPS)
    if not isinstance(output, dict):
        raise InventoryError("%s: %s is not an object" % (router.name, NEXTHOPS))
    for vrf, families in output.items():
        key = intent.vrf_instance(vrf) or ("", "vrf", vrf)
        for family, nexthops in families.items():
            for address, entry in nexthops.items():
                entry = dict(entry)
                found = []
                if "peer" in entry:
                    found.append("peer " + entry.pop("peer"))
                if entry.get("pathCount"):
                    found.append("paths")
                src.put(key, NEXTHOP, "%s %s" % (family, address), found, entry)
    return src.result()
