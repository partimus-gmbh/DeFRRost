# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


def dev_build():
    """Whether this is a development build: the hidden `test es` commands
    exist there only (DEV_BUILD, which the program reads, and the
    conditional of the same choice)."""
    with open("../config.status") as status:
        return 'S["DEV_BUILD_TRUE"]=""\n' in status.readlines()


class TestBgpEvpnCliIpvrf(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_cli_ipvrf"


# The cases, in the order the program prints them.
CASES = [
    "advertise-all-vni, in the default instance",
    "advertise-all-vni, given again",
    "no advertise-all-vni, in the default instance",
    "advertise-all-vni, in RED",
    "advertise-all-vni, refused in the default instance while RED has EVPN on",
    "no advertise-all-vni, in the default instance while RED has EVPN on",
    "no advertise-all-vni, in RED",
    "rd, a new RD",
    "rd, the same RD again",
    "no rd, another RD",
    "no rd, the configured RD",
    "no rd, none configured",
    "no rd, without a value, in the instance node",
    "no rd, without a value, none configured",
    "route-target, import, two new",
    "route-target, import, one configured already",
    "route-target, both, configured for import",
    "route-target, import, all configured already",
    "route-target, export, a wildcard",
    "no route-target, import, one not configured",
    "no route-target, both, configured for both",
    "no route-target, export, not configured",
    "auto-route-target, both add-never",
    "auto-route-target, import rfc8365-compatible",
    "auto-route-target, import rfc8365-compatible, given again",
    "no auto-route-target, export rfc8365-compatible, not configured",
    "no auto-route-target, export add-always, another mode",
    "no auto-route-target, import add-never",
    "no auto-route-target, without a direction",
    "no auto-route-target, nothing configured",
    "route-target auto, both",
    "no route-target auto, import",
    "no route-target auto, import, not configured",
]

TEST_ES_CASES = [
    "test es, up",
    "test es, without a state",
    "test es, down, in RED's node",
    "test es, the add failing",
    "no test es, the removal failing",
    "test es vni, the add failing",
    "no test es vni, the removal failing",
    "no test es, the ES",
    "test es vni, the ES-VNI",
    "no test es vni, the ES-VNI",
    "test es, a malformed ESI",
    "test es vni, no EVPN instance",
    "no test es, no EVPN instance",
]

for case in CASES + (TEST_ES_CASES if dev_build() else []):
    TestBgpEvpnCliIpvrf.okfail(case)
