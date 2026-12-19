# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The kernel's EVPN state for lib/evpn_state.py: per instance the FDB rows of
its VXLAN device and its bridge, the neighbors of its SVI and, for an L3
instance, the routes of its VRF. An instance is found through its VXLAN
device's VNI, its bridge (the VXLAN device's master), its SVI (the bridge,
or on a VLAN-aware bridge the VLAN device of the VXLAN port's PVID) and its
VRF (the SVI's master). A VNI no bridge domain or vrf declares is kept as
the instance ("", "vni", VNI).

The owner of a row is what its flags say: "zebra" for one zebra installed
(extern_learn), "static" for a permanent or static row, "learned" for one
the kernel learned. Rows of devices no instance uses are not EVPN state and
not read, nor are the multicast filter rows a device keeps of itself
("self" without a destination).

A VXLAN device in external mode (one device for many VNIs) is refused:
the reader does not map its rows to VNIs yet.
"""

from lib.evpn_state import (
    KERNEL,
    MAC,
    MACIP,
    NH,
    RMAC,
    VTEP,
    InventoryError,
    Source,
    shell,
    stripped,
)

LINKS = "ip -j -d link show"
VLANS = "bridge -j -d vlan show"
FDB = "bridge -j fdb show"
NEIGHS = "ip -j neigh show"
ROUTES = ("ip -j route show vrf %s", "ip -j -6 route show vrf %s")
ROUTE = "route"
ZERO_MAC = "00:00:00:00:00:00"


def row_owner(row):
    "The owner of a kernel FDB or neighbor row, from its flags and state."
    flags = row.get("flags", [])
    if "extern_learn" in flags or "extern_learn" in row:
        return "zebra"
    state = row.get("state")
    states = state if isinstance(state, list) else [state]
    if "permanent" in states or "static" in states or "PERMANENT" in states:
        return "static"
    return "learned"


def _pvid(vlans, port):
    "The PVID of the bridge port port: InventoryError if it has none."
    for entry in vlans:
        if entry.get("ifname") == port:
            for vlan in entry.get("vlans", []):
                if "PVID" in vlan.get("flags", []):
                    return vlan["vlan"]
    raise InventoryError("kernel: bridge port %s has no PVID" % port)


def instances(router, intent, links):
    """{key: devices} for every VXLAN device: devices holds vxlan, vni,
    bridge, vlan (None on a bridge without VLAN filtering), svi and vrf."""
    by_name = {link["ifname"]: link for link in links}
    vlans = None
    found = {}
    for link in links:
        info = link.get("linkinfo", {})
        if info.get("info_kind") != "vxlan":
            continue
        data = info.get("info_data", {})
        if data.get("external"):
            raise InventoryError(
                "%s: %s is a VXLAN device in external mode"
                % (router.name, link["ifname"])
            )
        vni = data["id"]
        if vni in intent.l2 or vni in intent.l3:
            key = intent.instance(vni)
        else:
            key = ("", "vni", str(vni))
        bridge = link.get("master")
        vlan = None
        svi = bridge
        if bridge is not None:
            binfo = by_name[bridge].get("linkinfo", {}).get("info_data", {})
            if binfo.get("vlan_filtering"):
                if vlans is None:
                    vlans = shell(router, VLANS)
                vlan = _pvid(vlans, link["ifname"])
                svi = None
                for other in links:
                    oinfo = other.get("linkinfo", {})
                    if (
                        oinfo.get("info_kind") == "vlan"
                        and other.get("link") == bridge
                        and oinfo.get("info_data", {}).get("id") == vlan
                    ):
                        svi = other["ifname"]
        devices = {
            "vxlan": link["ifname"],
            "vni": vni,
            "local": data.get("local"),
            "bridge": bridge,
            "vlan": vlan,
            "svi": svi,
            "vrf": by_name[svi].get("master") if svi in by_name else None,
        }
        if key in found:
            raise InventoryError(
                "%s: %r has two VXLAN devices, %s and %s"
                % (router.name, key, found[key]["vxlan"], link["ifname"])
            )
        found[key] = devices
    return found


def _fdb_instance(row, devices_of):
    "The instance an FDB row belongs to, None for none."
    if "self" in row.get("flags", []) and "dst" not in row:
        if row["ifname"] not in [d["vxlan"] for d in devices_of.values()]:
            return None
    for key, devices in devices_of.items():
        if row["ifname"] == devices["vxlan"]:
            return key
        if devices["bridge"] is not None and (
            row.get("master") == devices["bridge"] or row["ifname"] == devices["bridge"]
        ):
            if devices["vlan"] is None or row.get("vlan") in (None, devices["vlan"]):
                return key
    return None


def read(router, intent):
    "The kernel's EVPN state of router, the source of lib/evpn_state.py read()."
    src = Source(KERNEL)
    devices_of = instances(router, intent, shell(router, LINKS))
    for key, devices in devices_of.items():
        src.instance(key, devices)

    groups = {}
    for row in shell(router, FDB):
        key = _fdb_instance(row, devices_of)
        if key is not None:
            groups.setdefault((key, row["mac"]), []).append(row)
    for (key, mac), rows in groups.items():
        if mac == ZERO_MAC:
            for row in rows:
                if "dst" not in row:
                    raise InventoryError(
                        "%s: flood row without a VTEP: %r" % (router.name, row)
                    )
                row = dict(row)
                src.put(key, VTEP, row.pop("dst"), [row_owner(row)], row)
            continue
        kind = MAC
        if key[1] == "vrf" and any("dst" in row for row in rows):
            kind = RMAC
        rows = [stripped({k: v for k, v in row.items() if k != "mac"}) for row in rows]
        src.put(
            key,
            kind,
            mac,
            [row_owner(row) for row in rows],
            {"rows": sorted(rows, key=repr)},
        )

    svis = {
        devices["svi"]: key for key, devices in devices_of.items() if devices["svi"]
    }
    for row in shell(router, NEIGHS):
        key = svis.get(row.get("dev"))
        if key is None:
            continue
        row = dict(row)
        ip = row.pop("dst")
        del row["dev"]
        src.put(key, MACIP if key[1] != "vrf" else NH, ip, [row_owner(row)], row)

    for key, devices in devices_of.items():
        if key[1] != "vrf" or devices["vrf"] is None:
            continue
        routes = {}
        for cmd in ROUTES:
            for row in shell(router, cmd % devices["vrf"]):
                routes.setdefault(row["dst"], []).append(
                    stripped({k: v for k, v in row.items() if k != "dst"})
                )
        for dst, rows in routes.items():
            src.put(
                key,
                ROUTE,
                dst,
                [row.get("protocol", "boot") for row in rows],
                {"rows": sorted(rows, key=repr)},
            )
    return src.result()
