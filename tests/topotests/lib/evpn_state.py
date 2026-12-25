# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The EVPN state of one router, from zebra, from bgpd and from the kernel,
as one canonical dict keyed by intent identity: read(router).

    {"zebra": SOURCE, "bgpd": SOURCE, "kernel": SOURCE}
    SOURCE = {"instances": {INSTANCE: VALUE},
              "entries": {(INSTANCE, KIND, KEY): {"owners": OWNERS,
                                                  "value": VALUE}}}

An instance is keyed (domain, "vpls", bridge domain) for an L2 instance,
(domain, "vrf", vrf entry) for an L3 instance and (domain, "domain",
domain) for what belongs to the domain as a whole (bgpd's EVPN routes and
next hops of the underlay, the Ethernet segments). OWNERS is a sorted tuple
of strings: who wants the entry ("bgpd vtep 10.0.0.2", "local", ...), and
"unknown" where today's shows cannot tell. VALUE is a dict: what the entry
is, every field of the show except the ones IGNORED lists.

The daemons show instances by VNI and owners as flags. The VNI is mapped to
the key from the running configuration (Intent, read from mgmtd), each
owner from the flags. Every show is parsed strictly: a show that fails or
does not parse fails the test (InventoryError), it never reads as empty.

One module per source behind read(): lib/evpn_state_zebra.py,
lib/evpn_state_bgpd.py and lib/evpn_state_kernel.py, each with read(router,
intent). The packages that give zebra its domain object, its instances and
its owner sets extend the zebra reader, the ones that give bgpd its domain
object extend the bgpd reader: a new key, owner kind or show per domain
goes into the module of its source, and a field that differs between two
equal states into IGNORED, with its reason.
"""

import json

from lib import mgmt_edit


class InventoryError(AssertionError):
    "A show failed, did not parse, or did not fit the configuration."


# The fields that differ between two equal states: the only fields the
# reader drops. A field name alone is dropped at any depth of every show, a
# (source, kind, field) only from the entries of that kind of that source.
# Nothing else is dropped.
IGNORED = {
    "ifindex": "the kernel's number of a device, not its identity",
    "vxlanIfindex": "the kernel's number of a device, not its identity",
    "sviIfindex": "the kernel's number of a device, not its identity",
    "nhid": "the number of a kernel next-hop object, not its content",
    "nexthopId": "the number of a kernel next-hop object, not its content",
    "nexthopGroup": "the number of a kernel next-hop group, not its content",
    "uptime": "time since the entry was made",
    "lastUpdate": "time of the last change",
    "lastUpdateStr": "time since the last change",
    "updated": "seconds since the kernel last changed the row",
    "used": "seconds since the kernel last used the row",
    "answeredSecondsAgo": "seconds since the kernel answered a write of the row",
    "peerActiveHold": "a running timer",
    "portNumber": "the last number that zebra drew for a segment",
    "portWordNumber": "the number that bgpd's word for the port names",
    "seenFrom": "when zebra last began to look at a segment's tc filters",
    "seenTo": "when zebra last had looked at a segment's tc filters",
    "detectionCount": "moves seen inside the detection window, a counter",
    "version": "the BGP table's change counter at the path's last change",
    ("kernel", "MAC/IP", "state"): "the kernel's reachability state ages with time",
    ("kernel", "next hop", "state"): "the kernel's reachability state ages with time",
}

ZEBRA, BGPD, KERNEL = "zebra", "bgpd", "kernel"
SOURCES = (ZEBRA, BGPD, KERNEL)
MAC, MACIP, VTEP, RMAC, NH = "MAC", "MAC/IP", "remote VTEP", "router MAC", "next hop"
UNKNOWN = "unknown"


def stripped(value, where=None):
    """value without the fields IGNORED lists, at any depth. where is the
    (source, kind) of an entry, for the fields only such entries drop."""
    if isinstance(value, dict):
        return {
            k: stripped(v)
            for k, v in value.items()
            if k not in IGNORED and (where is None or where + (k,) not in IGNORED)
        }
    if isinstance(value, list):
        return [stripped(v) for v in value]
    return value


def parse(router, what, text):
    "text, the output of what on router, as JSON: InventoryError if it is not."
    if text is None or not text.strip():
        raise InventoryError("%s: %s gave no output" % (router.name, what))
    try:
        return json.loads(text)
    except ValueError as err:
        raise InventoryError(
            "%s: %s does not parse (%s): %s" % (router.name, what, err, text[:300])
        ) from None


def show(router, cmd):
    "The JSON of the vtysh show cmd on router, parsed strictly."
    return parse(router, cmd, router.vtysh_cmd(cmd))


def shell(router, cmd):
    """The JSON a shell command (ip -j, bridge -j) prints on router: an
    exit status other than 0 fails."""
    return parse(router, cmd, router.cmd_raises(cmd))


class Source:
    "The instances and entries of one source as read() returns them."

    def __init__(self, name):
        self.name = name
        self.instances = {}
        self.entries = {}

    def instance(self, key, value):
        "Add the instance key: InventoryError if a show names it twice."
        if key in self.instances:
            raise InventoryError("%s: instance %r shown twice" % (self.name, key))
        self.instances[key] = stripped(value)

    def put(self, instance, kind, key, owners, value):
        """Add the entry (instance, kind, key): InventoryError if a show
        names it twice."""
        ident = (instance, kind, key)
        if ident in self.entries:
            raise InventoryError("%s: entry %r shown twice" % (self.name, ident))
        self.entries[ident] = {
            "owners": tuple(sorted(set(owners))) or (UNKNOWN,),
            "value": stripped(value, (self.name, kind)),
        }

    def result(self):
        "The source as a plain dict."
        return {"instances": self.instances, "entries": self.entries}


class Intent:
    """The instances the running configuration declares and the VNIs that
    name them: l2[vni] and l3[l3vni] are instance keys, tenant[key] the
    vrf a bridge domain names ("" for none), underlay[vrf] the domains whose
    underlay-vrf it is. Built from the RFC 7951 JSON of
    /frr-services:services and of /frr-vrf:vrf.

    The daemons' shows name no domain, so a bridge domain or vrf entry with
    VNIs in two domains, and a VNI that names two of them, are refused: the
    reader could not tell their entries apart."""

    def __init__(self, services, vrfs):
        services = services.get("frr-services:services", {})
        self.domains = {d["name"]: d for d in services.get("domain", [])}
        self.l2, self.l3, self.tenant, self.underlay = {}, {}, {}, {}
        for name, domain in self.domains.items():
            vrf = domain.get("underlay-vrf")
            if vrf is not None:
                self.underlay.setdefault(vrf, []).append(name)
        for vpls in services.get("vpls", []):
            self._declare(self.l2, "vpls", vpls["name"], vpls.get("domain", []), "vni")
        for vrf in vrfs.get("frr-vrf:vrf", []):
            l3vpn = vrf.get("frr-services:l3vpn", {})
            self._declare(self.l3, "vrf", vrf["name"], l3vpn.get("domain", []), "l3vni")
        for key in self.l2.values():
            vpls = [v for v in services.get("vpls", []) if v["name"] == key[2]][0]
            self.tenant[key] = vpls.get("vrf", "")

    def _declare(self, table, kind, name, domains, leaf):
        found = [
            (d["name"], d["evpn"][leaf]) for d in domains if leaf in d.get("evpn", {})
        ]
        if len(found) > 1:
            raise InventoryError(
                "%s %s has VNIs in more than one domain %r: the shows name no "
                "domain" % (kind, name, found)
            )
        for domain, vni in found:
            key = (domain, kind, name)
            if vni in self.l2 or vni in self.l3:
                raise InventoryError(
                    "VNI %d names %r and %r"
                    % (vni, self.l2.get(vni) or self.l3.get(vni), key)
                )
            table[vni] = key

    def instance(self, vni):
        "The key of the instance VNI vni names: InventoryError if none."
        vni = int(vni)
        key = self.l2.get(vni) or self.l3.get(vni)
        if key is None:
            raise InventoryError("VNI %d is declared by no bridge domain or vrf" % vni)
        return key

    def vrf_instance(self, vrf):
        """The instance whose routes vrf holds: its domain's for an underlay
        vrf, its L3 instance for a tenant, None for a vrf EVPN does not
        use."""
        if vrf in self.underlay:
            if len(self.underlay[vrf]) > 1:
                raise InventoryError(
                    "vrf %s is the underlay of domains %r" % (vrf, self.underlay[vrf])
                )
            domain = self.underlay[vrf][0]
            return (domain, "domain", domain)
        for key in self.l3.values():
            if key[2] == vrf:
                return key
        return None

    def domain(self):
        "The key of the one domain: InventoryError for none or several."
        if len(self.domains) != 1:
            raise InventoryError("not one domain: %r" % sorted(self.domains))
        name = list(self.domains)[0]
        return (name, "domain", name)


def intent(router):
    """The Intent of router's running configuration: InventoryError if
    mgmtd's answer does not parse."""
    trees = []
    for xpath in ("/frr-services:services", "/frr-vrf:vrf"):
        try:
            trees.append(mgmt_edit.datastore(router, "running", xpath))
        except ValueError as err:
            raise InventoryError(
                "%s: the running configuration of %s does not parse (%s)"
                % (router.name, xpath, err)
            ) from None
    return Intent(*trees)


def read(router):
    """The EVPN state of router: {"zebra": ..., "bgpd": ..., "kernel": ...},
    see the module's docstring."""
    # pylint: disable=import-outside-toplevel
    from lib import evpn_state_bgpd, evpn_state_kernel, evpn_state_zebra

    declared = intent(router)
    return {
        ZEBRA: evpn_state_zebra.read(router, declared),
        BGPD: evpn_state_bgpd.read(router, declared),
        KERNEL: evpn_state_kernel.read(router, declared),
    }
