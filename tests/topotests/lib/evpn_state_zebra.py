# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
zebra's EVPN state for lib/evpn_state.py: its instances with their remote
VTEPs, MACs, MAC/IP bindings, router MACs, next-hop neighbors and Ethernet
segments. zebra shows owners as flags: owners() maps them, "unknown" where a
show lists no owners at all (router MACs and next-hop neighbors keep a host
list that no show prints).
"""

from lib.evpn_state import (
    MAC,
    MACIP,
    NH,
    RMAC,
    VTEP,
    ZEBRA,
    InventoryError,
    Source,
    show,
)

VNIS = "show evpn vni detail json"
MACS = "show evpn mac vni all detail json"
NEIGHS = "show evpn arp-cache vni all detail json"
RMACS = "show evpn rmac vni all json"
NEXTHOPS = "show evpn next-hops vni all json"
# the next hops zebra keeps on each VXLAN device for many VNIs, one per VTEP
# for all L3 instances on it: the domain's
DOMAIN_NEXTHOPS = "show evpn next-hops svd json"
SEGMENTS = "show evpn es detail json"
ES = "Ethernet segment"


def owners(entry):
    """The owners of a MAC or MAC/IP entry from its flags, which it takes out
    of entry: "local" (with "static" for a sticky local MAC, "inactive" for
    one an ES peer claims and this node has not seen), "bgpd vtep V" or
    "bgpd es E" (with "sticky" and "default-gateway" for the route's
    flags), "auto" (made for a neighbor), "intent irb" (an IRB address set,
    with "anycast"), "sync active" and "sync proxy" (an ES peer's route)."""
    found = []
    kind = entry.pop("type", None)
    sticky = entry.pop("stickyMac", False)
    inactive = entry.pop("localInactive", False)
    if kind == "local":
        found.append(
            "local" + (" static" if sticky else "") + (" inactive" if inactive else "")
        )
    elif kind == "remote":
        if "remoteVtep" in entry:
            owner = "bgpd vtep " + entry.pop("remoteVtep")
        else:
            owner = "bgpd es " + entry.pop("remoteEs")
        if sticky:
            owner += " sticky"
        if entry.pop("remoteGatewayMac", False):
            owner += " default-gateway"
        found.append(owner)
    elif kind == "auto":
        found.append("auto")
    elif kind is not None:
        raise InventoryError("zebra: unknown entry type %r: %r" % (kind, entry))
    else:
        if sticky:
            entry["stickyMac"] = sticky
        if inactive:
            found.append("local inactive")
    if entry.pop("irb", False):
        found.append(
            "intent irb" + (" anycast" if entry.pop("irbAnycast", False) else "")
        )
    if entry.pop("peerActive", False):
        found.append("sync active")
    if entry.pop("peerProxy", False):
        found.append("sync proxy")
    return found


def _per_vni(router, intent, cmd, count):
    """The entries of each VNI of the show cmd, {vni: {key: entry}}, with
    the count field count taken out of each VNI's object."""
    output = show(router, cmd)
    if not isinstance(output, dict):
        raise InventoryError("%s: %s is not an object" % (router.name, cmd))
    result = {}
    for vni, block in output.items():
        block = dict(block)
        if count not in block:
            raise InventoryError(
                "%s: %s VNI %s has no %s" % (router.name, cmd, vni, count)
            )
        del block[count]
        result[intent.instance(vni)] = block
    return result


def read(router, intent):
    "zebra's EVPN state of router, the source of lib/evpn_state.py read()."
    src = Source(ZEBRA)
    rows = show(router, VNIS)
    if not isinstance(rows, list):
        raise InventoryError("%s: %s is not a list" % (router.name, VNIS))
    for row in rows:
        row = dict(row)
        # a declared VNI that has no instance is in no other source
        if not row.pop("instance"):
            continue
        key = intent.instance(row.pop("vni"))
        if row.get("type") != {"vpls": "L2", "vrf": "L3"}[key[1]]:
            raise InventoryError(
                "%s: VNI of %r is of type %r" % (router.name, key, row.get("type"))
            )
        for vtep in row.pop("remoteVteps", []):
            vtep = dict(vtep)
            src.put(key, VTEP, vtep.pop("ip"), ["bgpd"], vtep)
        src.instance(key, row)

    for key, block in _per_vni(router, intent, MACS, "numMacs").items():
        for mac, entry in block.pop("macs", {}).items():
            entry = dict(entry)
            src.put(key, MAC, mac, owners(entry), entry)
        if block:
            raise InventoryError("%s: %s %r has %r" % (router.name, MACS, key, block))

    for key, block in _per_vni(router, intent, NEIGHS, "numArpNd").items():
        for ip, entry in block.items():
            entry = dict(entry)
            if entry.pop("ip", ip) != ip:
                raise InventoryError(
                    "%s: %s %s names another IP" % (router.name, NEIGHS, ip)
                )
            src.put(key, MACIP, ip, owners(entry), entry)

    for key, block in _per_vni(router, intent, RMACS, "numRmacs").items():
        for mac, entry in block.items():
            entry = dict(entry)
            if entry.pop("routerMac") != mac:
                raise InventoryError(
                    "%s: %s %s names another MAC" % (router.name, RMACS, mac)
                )
            src.put(key, RMAC, mac, [], entry)

    for key, block in _per_vni(router, intent, NEXTHOPS, "numNextHops").items():
        for ip, entry in block.items():
            entry = dict(entry)
            if entry.pop("nexthopIp") != ip:
                raise InventoryError(
                    "%s: %s %s names another IP" % (router.name, NEXTHOPS, ip)
                )
            src.put(key, NH, ip, [], entry)

    output = show(router, DOMAIN_NEXTHOPS)
    if not isinstance(output, dict):
        raise InventoryError("%s: %s is not an object" % (router.name, DOMAIN_NEXTHOPS))
    output = dict(output)
    output.pop("numNextHops", None)
    for nexthops in output.values():
        for ip, entry in nexthops.items():
            entry = dict(entry)
            if entry.pop("nexthopIp") != ip:
                raise InventoryError(
                    "%s: %s %s names another IP" % (router.name, DOMAIN_NEXTHOPS, ip)
                )
            src.put(intent.domain(), NH, ip, [], entry)

    segments = show(router, SEGMENTS)
    if not isinstance(segments, list):
        raise InventoryError("%s: %s is not a list" % (router.name, SEGMENTS))
    for segment in segments:
        segment = dict(segment)
        flags = segment.pop("flags", [])
        found = [flag for flag in flags if flag in ("local", "remote")]
        segment["flags"] = [flag for flag in flags if flag not in found]
        src.put(intent.domain(), ES, segment.pop("esi"), found, segment)
    return src.result()
