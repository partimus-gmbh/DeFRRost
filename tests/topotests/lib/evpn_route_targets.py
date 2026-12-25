# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The route targets of an EVPN instance, for a router with a model bgpd: the
IP-VRF of a tenant (the domain entry of its vrf entry's l3vpn block) or a
bridge domain (the domain entry of a services/vpls entry).

RouteTargets holds the route-target container of one instance as the
tree has it and commits every change as the whole container: the old one
removed and the new one merged in one commit. So a change of a test reads
as the state it leaves (the lists and the leaves that differ), whatever
the commands that made it in the classic configuration.
"""

import copy

from lib.mgmt_edit import edits_ok

SERVICES = "/frr-services:services"
VRF = "/frr-vrf:vrf"

# the keyword arguments of RouteTargets.commit() and the state they change
_ARGS = {
    "import_rts": "import",
    "export_rts": "export",
    "import_auto": "import-auto",
    "export_auto": "export-auto",
    "import_format": "import-format",
    "export_format": "export-format",
}


def rt_entry(text):
    """The list of a route target set and its entry for the route target
    text, as bgpd parses the classic text: '*:N' matches any global
    administrator (import only), 'a.b.c.d:N' is IPv4 address specific,
    'A:N' is 2-octet AS specific for A up to 65535 (a 4-octet local
    administrator) and 4-octet AS specific above."""
    admin, local = text.rsplit(":", 1)
    if admin == "*":
        return "any-global-admin", {"local-admin": int(local)}
    if "." in admin:
        return "ipv4", {"global-admin": admin, "local-admin": int(local)}
    asn = int(admin)
    return "as2" if asn <= 65535 else "as4", {
        "global-admin": asn,
        "local-admin": int(local),
    }


class RouteTargets:
    """The route targets of one EVPN instance of router: the IP-VRF of the
    tenant vrf (vpls None) or the bridge domain vpls, in the domain domain.
    vrf is not read for a bridge domain: its entry names its vrf already. evpn holds the leaves of the instance's evpn container that a
    merge must carry (the mandatory vni of a bridge domain). The instance
    starts without a route-target container, as frr.conf has it."""

    def __init__(self, router, vrf, vpls=None, evpn=None, domain="dc"):
        self.router = router
        self.vrf = vrf
        self.vpls = vpls
        self.evpn = dict(evpn or {})
        self.domain = domain
        self.state = {key: None for key in _ARGS.values()}
        self.state["import"] = []
        self.state["export"] = []

    def path(self):
        "The xpath of the instance's evpn container."
        if self.vpls:
            path = SERVICES + "/vpls[name='%s']" % self.vpls
        else:
            path = VRF + "[name='%s']/frr-services:l3vpn" % self.vrf
        return path + "/domain[name='%s']/evpn" % self.domain

    def container(self):
        "The route-target container of the state now, {} if it is empty."
        container = {}
        for direction in ("import", "export"):
            node = {}
            for text in self.state[direction]:
                name, entry = rt_entry(text)
                assert direction == "import" or name != "any-global-admin", (
                    "%s: an export route target needs a global administrator" % text
                )
                node.setdefault(name, []).append(entry)
            if self.state[direction + "-auto"]:
                node["auto-route-target"] = self.state[direction + "-auto"]
            if self.state[direction + "-format"]:
                node["auto-route-target-format"] = self.state[direction + "-format"]
            if node:
                container[direction] = node
        return container

    def evpn_data(self):
        "The instance's evpn container with the route targets of the state now."
        evpn = copy.deepcopy(self.evpn)
        container = self.container()
        if container:
            evpn["route-target"] = container
        return evpn

    def data(self, evpn):
        "The tree from the module's top down to the instance's evpn container evpn."
        entry = {"name": self.domain, "evpn": evpn}
        if self.vpls:
            vpls = {"name": self.vpls, "domain": [entry]}
            return {"frr-services:services": {"vpls": [vpls]}}
        tenant = {"name": self.vrf, "frr-services:l3vpn": {"domain": [entry]}}
        return {"frr-vrf:vrf": [tenant]}

    def top(self):
        "The xpath a merge of data() goes to: the bridge domain's services or the vrf entry."
        return SERVICES if self.vpls else VRF + "[name='%s']" % self.vrf

    def commit(self, **change):
        """Change the state and commit the route-target container: one
        commit, which must succeed. The arguments set a part of the state,
        the others stay: import_rts and export_rts the whole list of the
        manual route targets (texts as rt_entry() takes them), import_auto
        and export_auto the auto-route-target leaf (always, never,
        if-no-manual; None removes it), import_format and export_format the
        auto-route-target-format leaf (as-vni, rfc8365; None removes it)."""
        for arg, value in change.items():
            key = _ARGS[arg]
            self.state[key] = list(value) if key in ("import", "export") else value
        edits = [("remove", self.path() + "/route-target", None)]
        if self.container():
            edits.append(("merge", self.top(), self.data(self.evpn_data())))
        edits_ok(self.router, edits)
