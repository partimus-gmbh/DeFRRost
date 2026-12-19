# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Edits of the BGP instances of the bgp_vpn_leaking modules in mgmtd's
model: data merged into an instance, a node of an instance removed.
"""

from lib.mgmt_edit import (
    edit_ok,
    edits_ok,
    vrf_xpath,
)


def bgp_xpath(vrf="default"):
    "The xpath of the BGP instance of vrf."
    return vrf_xpath(vrf, "/frr-bgp:bgp")


def bgp_merge(router, vrf, bgp):
    "Merge bgp, data of vrf's BGP instance, into router's model."
    edit_ok(
        router,
        "merge",
        vrf_xpath(vrf),
        {"frr-vrf:vrf": [{"name": vrf, "frr-bgp:bgp": bgp}]},
    )


def bgp_remove(router, vrf, path=""):
    "Remove path below vrf's BGP instance (the instance itself without path)."
    edit_ok(router, "remove", bgp_xpath(vrf) + path)


def leaking(router, vrf, data, family="ipv4-unicast"):
    "Merge data into the vpn-leaking container of family of vrf."
    bgp_merge(router, vrf, {"address-family": {family: {"vpn-leaking": data}}})


def leaking_remove(router, vrf, path, family="ipv4-unicast"):
    "Remove path below the vpn-leaking container of family of vrf."
    bgp_remove(router, vrf, "/address-family/%s/vpn-leaking/%s" % (family, path))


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


def export_rts(router, vrf, values, family="ipv4-unicast"):
    "vrf exports exactly the route-targets values, in one commit."
    replace_rts(router, vrf, "export-route-target", values, family)


def import_rts(router, vrf, values, family="ipv4-unicast"):
    "vrf imports exactly the route-targets values, in one commit."
    replace_rts(router, vrf, "import-route-target", values, family)


def replace_rts(router, vrf, leaf, values, family):
    "The route-target container leaf of vrf holds exactly values, in one commit."
    xpath = bgp_xpath(vrf) + "/address-family/%s/vpn-leaking" % family
    data = {"address-family": {family: {"vpn-leaking": {leaf: rts(values)}}}}
    edits_ok(
        router,
        [
            ("remove", xpath + "/" + leaf, None),
            (
                "merge",
                vrf_xpath(vrf),
                {"frr-vrf:vrf": [{"name": vrf, "frr-bgp:bgp": data}]},
            ),
        ],
    )
