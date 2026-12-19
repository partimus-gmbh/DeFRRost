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

A VXLAN device in external mode carries many VNIs: its VLAN to VNI map
(bridge vlan tunnelshow) gives an instance per VLAN, its SVI the VLAN
device of that VLAN. Its rows to a VTEP carry their VNI (src_vni), its
rows on the bridge their VLAN. The neighbors zebra keeps on such a device,
one per VTEP for all L3 instances, are next hops of the domain. A device
in VNI filter mode is refused: its VNIs are not mapped by VLAN.

The owner of a row is what its flags say: "zebra" for one zebra installed
(extern_learn), "static" for a permanent or static row, "learned" for one
the kernel learned. Rows of devices no instance uses are not EVPN state and
not read, nor are the multicast filter rows a device keeps of itself
("self" without a destination), nor the rows of a VLAN-aware bridge
outside the VLANs of its instances (the ports' own addresses).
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
TUNNELS = "bridge -j vlan tunnelshow"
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


def tunnels(entries, device):
    """{VLAN: VNI} of the VXLAN device device, from the JSON of bridge vlan
    tunnelshow: a range (vlanEnd, tunidEnd) maps VLAN by VLAN."""
    result = {}
    for entry in entries:
        if entry.get("ifname") != device:
            continue
        for tunnel in entry.get("tunnels", []):
            vlan, vni = tunnel["vlan"], tunnel["tunid"]
            last = tunnel.get("vlanEnd", vlan)
            if tunnel.get("tunidEnd", vni) - vni != last - vlan:
                raise InventoryError(
                    "%s: uneven VLAN to VNI range %r" % (device, tunnel)
                )
            for step in range(last - vlan + 1):
                result[vlan + step] = vni + step
    return result


def _vlan_svi(links, bridge, vlan):
    "The VLAN device of VLAN vlan on the bridge, None for none."
    for link in links:
        info = link.get("linkinfo", {})
        if (
            info.get("info_kind") == "vlan"
            and link.get("link") == bridge
            and info.get("info_data", {}).get("id") == vlan
        ):
            return link["ifname"]
    return None


def instances(router, intent, links):
    """{key: devices} for every VNI of a VXLAN device: devices holds vxlan,
    vni, external (one device for many VNIs), local, bridge, vlan (None on
    a bridge without VLAN filtering), svi and vrf."""
    by_name = {link["ifname"]: link for link in links}
    shown = {}
    found = {}

    def _shell(cmd):
        if cmd not in shown:
            shown[cmd] = shell(router, cmd)
        return shown[cmd]

    for link in links:
        info = link.get("linkinfo", {})
        if info.get("info_kind") != "vxlan":
            continue
        data = info.get("info_data", {})
        name = link["ifname"]
        bridge = link.get("master")
        filtering = bridge is not None and (
            by_name[bridge]
            .get("linkinfo", {})
            .get("info_data", {})
            .get("vlan_filtering")
        )
        if data.get("vnifilter"):
            raise InventoryError(
                "%s: %s is a VXLAN device in VNI filter mode" % (router.name, name)
            )
        if data.get("external"):
            if not filtering:
                raise InventoryError(
                    "%s: %s is in external mode on no VLAN-aware bridge"
                    % (router.name, name)
                )
            vlans = sorted(tunnels(_shell(TUNNELS), name).items())
        elif filtering:
            vlans = [(_pvid(_shell(VLANS), name), data["id"])]
        else:
            vlans = [(None, data["id"])]
        for vlan, vni in vlans:
            if vni in intent.l2 or vni in intent.l3:
                key = intent.instance(vni)
            else:
                key = ("", "vni", str(vni))
            svi = bridge if vlan is None else _vlan_svi(links, bridge, vlan)
            devices = {
                "vxlan": name,
                "vni": vni,
                "external": bool(data.get("external")),
                "local": data.get("local"),
                "bridge": bridge,
                "vlan": vlan,
                "svi": svi,
                "vrf": by_name[svi].get("master") if svi in by_name else None,
            }
            if key in found:
                raise InventoryError(
                    "%s: %r is on two VXLAN devices or VLANs, %s VLAN %s and %s "
                    "VLAN %s"
                    % (
                        router.name,
                        key,
                        found[key]["vxlan"],
                        found[key]["vlan"],
                        name,
                        vlan,
                    )
                )
            found[key] = devices
    return found


class _Index:
    "Which instance a kernel row belongs to."

    def __init__(self, devices_of):
        self.by_device = {}
        self.by_vni = {}
        self.by_vlan = {}
        self.external = set()
        for key, devices in devices_of.items():
            if devices["external"]:
                self.external.add(devices["vxlan"])
                self.by_vni[(devices["vxlan"], devices["vni"])] = key
            else:
                self.by_device[devices["vxlan"]] = key
            if devices["bridge"] is not None:
                self.by_vlan[(devices["bridge"], devices["vlan"])] = key

    def fdb(self, row):
        "The instance an FDB row belongs to, None for none."
        name = row["ifname"]
        if name in self.by_device:
            return self.by_device[name]
        if "self" in row.get("flags", []) and "dst" not in row:
            return None
        if name in self.external and "src_vni" in row:
            # a row of a VNI no VLAN maps is kept: zebra may have left it
            vni = row["src_vni"]
            return self.by_vni.get((name, vni), ("", "vni", str(vni)))
        return self.by_vlan.get((row.get("master"), row.get("vlan")))


def read(router, intent):
    "The kernel's EVPN state of router, the source of lib/evpn_state.py read()."
    src = Source(KERNEL)
    devices_of = instances(router, intent, shell(router, LINKS))
    for key, devices in devices_of.items():
        src.instance(key, devices)
    index = _Index(devices_of)

    groups = {}
    for row in shell(router, FDB):
        key = index.fdb(row)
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
        if row.get("dev") in index.external:
            key, kind = intent.domain(), NH
        elif row.get("dev") in svis:
            key = svis[row["dev"]]
            kind = MACIP if key[1] != "vrf" else NH
        else:
            continue
        row = dict(row)
        ip = row.pop("dst")
        del row["dev"]
        src.put(key, kind, ip, [row_owner(row)], row)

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
