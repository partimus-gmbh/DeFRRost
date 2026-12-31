# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The redistribution of the IPv4 unicast family of r1's default instance, as
edits for edit_ok() and edits_ok() of lib/mgmt_edit.py.
"""

from lib.mgmt_edit import vrf_xpath

UNICAST = vrf_xpath("default", "/frr-bgp:bgp/address-family/ipv4-unicast")


def _at(protocol):
    return UNICAST + "/redistribute[protocol='%s']" % protocol


def redistributed(protocol, **options):
    """The edit that redistributes protocol with these options alone,
    whatever it had before: metric, and policy, the names of a chain."""
    return (
        "replace",
        _at(protocol),
        {"frr-bgp:redistribute": [dict(options, protocol=protocol)]},
    )


def not_redistributed(protocol):
    "The edit that ends the redistribution of protocol."
    return ("delete", _at(protocol), None)
