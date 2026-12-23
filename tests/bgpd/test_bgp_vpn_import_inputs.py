# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpVpnImportInputs(frrtest.TestMultiOut):
    program = "./test_bgp_vpn_import_inputs"


for case in [
    "RPKI answers, each pair of events, each state of the maps",
    "RPKI answers, the planted faults",
    "the selection of the VPN table asks no import",
    "a route of a neighbor while the loopback is down",
    "an accept-own route loses its instance while the loopback is down",
    "a route of vrf default while the loopback is down",
    "the label of an export while only the import is asked",
    "the label of an export that is installed again",
]:
    TestBgpVpnImportInputs.okfail(case)
