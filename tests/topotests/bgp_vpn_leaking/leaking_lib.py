# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Edits of the BGP instances of the bgp_vpn_leaking modules in mgmtd's
model: data merged into an instance, a node of an instance removed.
"""

from lib.mgmt_edit import edit_ok, edits_ok

SERVICES = "/frr-services:services"


def bgp_xpath(l3vpn="default"):
    "The xpath of the BGP instance of l3vpn."
    return "%s/l3vpn[name='%s']/frr-bgp:bgp" % (SERVICES, l3vpn)


def bgp_merge(router, l3vpn, bgp):
    "Merge bgp, data of l3vpn's BGP instance, into router's model."
    edit_ok(
        router,
        "merge",
        SERVICES,
        {"frr-services:services": {"l3vpn": [{"name": l3vpn, "frr-bgp:bgp": bgp}]}},
    )


def bgp_remove(router, l3vpn, path=""):
    "Remove path below l3vpn's BGP instance (the instance itself without path)."
    edit_ok(router, "remove", bgp_xpath(l3vpn) + path)


def leaking(router, l3vpn, data, family="ipv4-unicast"):
    "Merge data into the vpn-leaking container of family of l3vpn."
    bgp_merge(router, l3vpn, {"address-family": {family: {"vpn-leaking": data}}})


def leaking_remove(router, l3vpn, path, family="ipv4-unicast"):
    "Remove path below the vpn-leaking container of family of l3vpn."
    bgp_remove(router, l3vpn, "/address-family/%s/vpn-leaking/%s" % (family, path))


def retain_all(router, on):
    "The default instance keeps every received IPv4 VPN route (on) or not."
    bgp_merge(
        router,
        "default",
        {"address-family": {"ipv4-vpn": {"retain-all-vpn-routes": on}}},
    )


def rt(value):
    "The as2 route-target of value, AS:NN."
    admin, local = value.split(":")
    return {"global-admin": int(admin), "local-admin": int(local)}


def rts(values):
    "The route-target container of the as2 route-targets values."
    return {"as2": [rt(v) for v in values]}


def rd(value):
    "The as2 route distinguisher of value, AS:NN."
    admin, local = value.split(":")
    return {"as2": {"administrator": int(admin), "assigned-number": int(local)}}


def export_rts(router, l3vpn, values, family="ipv4-unicast"):
    "l3vpn exports exactly the route-targets values, in one commit."
    replace_rts(router, l3vpn, "export-route-target", values, family)


def import_rts(router, l3vpn, values, family="ipv4-unicast"):
    "l3vpn imports exactly the route-targets values, in one commit."
    replace_rts(router, l3vpn, "import-route-target", values, family)


def replace_rts(router, l3vpn, leaf, values, family):
    "The route-target container leaf of l3vpn holds exactly values, in one commit."
    xpath = bgp_xpath(l3vpn) + "/address-family/%s/vpn-leaking" % family
    data = {"address-family": {family: {"vpn-leaking": {leaf: rts(values)}}}}
    edits_ok(
        router,
        [
            ("remove", xpath + "/" + leaf, None),
            (
                "merge",
                SERVICES,
                {
                    "frr-services:services": {
                        "l3vpn": [{"name": l3vpn, "frr-bgp:bgp": data}]
                    }
                },
            ),
        ],
    )
