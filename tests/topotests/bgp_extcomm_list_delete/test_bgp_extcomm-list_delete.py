#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright 2023 6WIND S.A.
# Authored by Farid Mihoub <farid.mihoub@6wind.com>
#

"""
bgp_extcomm_list-delete.py:

Test the following commands:
route-map test permit 10
  set extended-comm-list delete <arg>
"""

import functools
import json
import os
import pytest
import re
import sys

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib import topotest
from lib.topolog import logger
from lib.mgmt_edit import edits_ok


pytestmark = [pytest.mark.bgpd]


def build_topo(tgen):
    for routern in range(1, 3):
        tgen.add_router("r{}".format(routern))

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    router_list = tgen.routers()

    for _, (rname, router) in enumerate(router_list.items(), 1):
        router.load_config(
            TopoRouter.RD_ZEBRA, os.path.join(CWD, "{}/zebra.conf".format(rname))
        )
        router.load_config(
            TopoRouter.RD_BGP,
            os.path.join(CWD, "{}/bgpd.conf".format(rname)),
            "--model",
        )

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def test_bgp_convergence():
    tgen = get_topogen()
    r2 = tgen.gears["r2"]

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    def _bgp_converge():
        output = json.loads(r2.vtysh_cmd("show ip bgp neighbor 192.168.255.1 json"))
        expected = {
            "192.168.255.1": {
                "bgpState": "Established",
                "addressFamilyInfo": {
                    "ipv4Unicast": {
                        "acceptedPrefixCounter": 6,
                    }
                },
            }
        }
        return topotest.json_cmp(output, expected)

    test_func = functools.partial(_bgp_converge)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "Can't converge initially"


def _delete_with_list(gear, ecom_list):
    "Merge ecom_list and make r1-in delete the extended communities it matches."
    edits_ok(
        gear,
        [
            (
                "merge",
                "/frr-bgp-policy:bgp-policy",
                {"frr-bgp-policy:bgp-policy": {"extended-community-list": [ecom_list]}},
            ),
            (
                "merge",
                "/frr-route-map:lib",
                {
                    "frr-route-map:lib": {
                        "route-map": [
                            {
                                "name": "r1-in",
                                "entry": [
                                    {
                                        "sequence": 10,
                                        "set-action": [
                                            {
                                                "action": "frr-bgp-route-map:extended-comm-list-delete",
                                                "rmap-set-action": {
                                                    "frr-bgp-route-map:comm-list-name": ecom_list[
                                                        "name"
                                                    ]
                                                },
                                            }
                                        ],
                                    }
                                ],
                            }
                        ]
                    }
                },
            ),
        ],
    )


def _set_extcomm_list(gear, ecom_t, ecom):
    """Set the extended community for deletion: a standard list of a route
    target or a route origin (an IPv4 global administrator)."""
    admin, local = ecom.split(":")
    container = {"rt": "route-target", "soo": "route-origin"}[ecom_t]
    _delete_with_list(
        gear,
        {
            "name": f"r1-{ecom_t}",
            "type": "standard",
            "entry": [
                {
                    "sequence": 5,
                    "action": "permit",
                    container: {
                        "ipv4": [{"global-admin": admin, "local-admin": int(local)}]
                    },
                }
            ],
        },
    )


def _set_expanded_extcomm_list_entries(gear, name, regexes):
    "Set expanded extended community-list entries for deletion."
    _delete_with_list(
        gear,
        {
            "name": name,
            "type": "expanded",
            "entry": [
                {"sequence": seq * 5, "action": "permit", "regex": regex}
                for seq, regex in enumerate(regexes, 1)
            ],
        },
    )


def _get_route_extcomm_string(gear, prefix):
    """Return extendedCommunity.string for the best path of prefix."""
    output = json.loads(gear.vtysh_cmd(f"show ip bgp {prefix} json"))
    paths = output.get("paths", [])
    if not paths:
        return None
    return paths[0].get("extendedCommunity", {}).get("string")


def _bgp_extcomm_list_del_check(gear, prefix, ecom):
    """
    Check the non-presense of the extended community for the given prefix.
    """
    ecoms = _get_route_extcomm_string(gear, prefix)

    # ecoms might be None at the first time
    if not ecoms:
        logger.debug("%s: no extendedCommunity yet", prefix)
        return False
    if re.search(ecom, ecoms) is not None:
        logger.debug(
            "%s: extended community %r still present in %r", prefix, ecom, ecoms
        )
        return False

    logger.debug(
        "%s: extended community %r stripped, remaining %r", prefix, ecom, ecoms
    )
    return True


def _bgp_extcomm_deleted_and_preserved_check(gear, prefix, deleted, preserved):
    """
    Check one extended community was deleted while another one remains.
    """
    ecoms = _get_route_extcomm_string(gear, prefix)

    if not ecoms:
        logger.debug("%s: no extendedCommunity yet", prefix)
        return False
    if re.search(deleted, ecoms) is not None:
        logger.debug(
            "%s: extended community %r still present in %r", prefix, deleted, ecoms
        )
        return False
    if re.search(preserved, ecoms) is None:
        logger.debug(
            "%s: extended community %r was stripped but %r was not preserved (%r)",
            prefix,
            deleted,
            preserved,
            ecoms,
        )
        return False

    logger.debug(
        "%s: extended community %r stripped, %r preserved in %r",
        prefix,
        deleted,
        preserved,
        ecoms,
    )
    return True


def _bgp_extcomm_list_all_del_check(gear, prefix, ecoms):
    """
    Check the absence of all listed extended communities for the given prefix.
    """
    route_ecoms = _get_route_extcomm_string(gear, prefix)

    if not route_ecoms:
        logger.debug("%s: all extended communities stripped", prefix)
        return True

    still_present = [ecom for ecom in ecoms if re.search(ecom, route_ecoms)]
    if still_present:
        logger.debug(
            "%s: extended communit%s %r still present in %r",
            prefix,
            "y" if len(still_present) == 1 else "ies",
            still_present,
            route_ecoms,
        )
        return False

    logger.debug("%s: extended communities %r stripped", prefix, ecoms)
    return True


def _assert_extcomm_stripped(test_func, err_msg):
    """Poll test_func and log an error if the extended community was not stripped."""
    ok, result = topotest.run_and_expect(test_func, True, count=60, wait=0.5)
    if not ok:
        logger.error(err_msg)
    assert result, err_msg


def test_rt_extcomm_list_delete():
    tgen = get_topogen()
    r2 = tgen.gears["r2"]

    # set the extended community for deletion
    _set_extcomm_list(r2, "rt", "1.1.1.1:1")

    # check for the deletion of the extended community
    _assert_extcomm_stripped(
        functools.partial(
            _bgp_extcomm_list_del_check, r2, "10.10.10.1/32", r"1.1.1.1:1"
        ),
        "RT extended community 1.1.1.1:1 was not stripped.",
    )


def test_soo_extcomm_list_delete():
    tgen = get_topogen()
    r2 = tgen.gears["r2"]

    # set the extended community for deletion
    _set_extcomm_list(r2, "soo", "2.2.2.2:2")

    # check for the deletion of the extended community
    _assert_extcomm_stripped(
        functools.partial(
            _bgp_extcomm_list_del_check, r2, "10.10.10.2/32", r"2.2.2.2:2"
        ),
        "SoO extended community 2.2.2.2:2 was not stripped.",
    )


def test_nt_extcomm_list_delete():
    tgen = get_topogen()
    r2 = tgen.gears["r2"]

    # set the extended community for deletion
    # The model's standard lists hold route targets and route origins
    # only: the node target is matched by an expanded list.
    _set_expanded_extcomm_list_entries(r2, "r1-nt", [r"NT:3\.3\.3\.3"])

    # check for the deletion of the extended community
    _assert_extcomm_stripped(
        functools.partial(_bgp_extcomm_list_del_check, r2, "10.10.10.3/32", r"3.3.3.3"),
        "NT extended community 3.3.3.3:0 was not stripped.",
    )


def test_rt_extcomm_list_expanded_delete():
    tgen = get_topogen()
    r2 = tgen.gears["r2"]

    # replace the standard list of the RT test by an expanded one and set
    # the extended community with regex for deletion
    edits_ok(
        r2,
        [
            (
                "delete",
                "/frr-bgp-policy:bgp-policy/extended-community-list[name='r1-rt']",
                None,
            ),
            (
                "merge",
                "/frr-bgp-policy:bgp-policy",
                {
                    "frr-bgp-policy:bgp-policy": {
                        "extended-community-list": [
                            {
                                "name": "r1-rt",
                                "type": "expanded",
                                "entry": [
                                    {
                                        "sequence": 5,
                                        "action": "permit",
                                        "regex": "1.1.1.[1-2]:1",
                                    }
                                ],
                            }
                        ]
                    }
                },
            ),
            (
                "merge",
                "/frr-route-map:lib",
                {
                    "frr-route-map:lib": {
                        "route-map": [
                            {
                                "name": "r1-in",
                                "entry": [
                                    {
                                        "sequence": 10,
                                        "set-action": [
                                            {
                                                "action": "frr-bgp-route-map:extended-comm-list-delete",
                                                "rmap-set-action": {
                                                    "frr-bgp-route-map:comm-list-name": "r1-rt"
                                                },
                                            }
                                        ],
                                    }
                                ],
                            }
                        ]
                    }
                },
            ),
        ],
    )

    # check for the deletion of the extended community
    _assert_extcomm_stripped(
        functools.partial(
            _bgp_extcomm_list_del_check, r2, "10.10.10.1/32", r"1.1.1.1:1"
        ),
        "RT extended community 1.1.1.1:1 was not stripped.",
    )


def test_expanded_soo_extcomm_list_delete_preserves_lb():
    tgen = get_topogen()
    r2 = tgen.gears["r2"]

    # Delete the matching SoO with an expanded regex. Other extended
    # communities on the same route, such as link-bandwidth, must remain.
    _set_expanded_extcomm_list_entries(
        r2, "r1-expanded-soo", [r"SoO:51\.1\.1\.1:[0-9]+"]
    )

    _assert_extcomm_stripped(
        functools.partial(
            _bgp_extcomm_deleted_and_preserved_check,
            r2,
            "10.10.10.4/32",
            r"SoO:51\.1\.1\.1:11",
            r"LB:",
        ),
        "Expanded SoO delete stripped LB or left the matching SoO.",
    )


def test_expanded_soo_and_lb_extcomm_list_delete():
    tgen = get_topogen()
    r2 = tgen.gears["r2"]

    _set_expanded_extcomm_list_entries(
        r2,
        "r1-expanded-soo-lb",
        [r"LB:.*", r"SoO:([0-9]{1,3}[.]){3}[0-9]{1,3}:[0-9]+"],
    )

    _assert_extcomm_stripped(
        functools.partial(
            _bgp_extcomm_list_all_del_check,
            r2,
            "10.10.10.5/32",
            [r"LB:", r"SoO:51\.1\.1\.1:11"],
        ),
        "Expanded wildcard delete left LB or the matching SoO.",
    )


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
