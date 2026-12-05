# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpVpnCli(frrtest.TestMultiOut):
    program = "./test_bgp_vpn_cli"


# The cases, in the order the program prints them.
for case in [
    "rt vpn, both, while RED leaks",
    "rt vpn, no export, while RED leaks",
    "rt vpn, refused while BLUE imports from a VRF, with a malformed list",
    "rt vpn, a malformed list",
    "route-map vpn, import with a route-map, while RED leaks",
    "route-map vpn, no import, while RED leaks",
    "route-map vpn, export with a route-map that does not exist",
    "route-map vpn, refused while RED exports to a VRF",
    "import vrf route-map, a route-map",
    "import vrf route-map, no route-map, while BLUE imports a VRF",
    "import vrf route-map, no route-map, while BLUE imports no VRF",
    "import vrf route-map, a route-map that does not exist",
    "import vrf route-map, refused while RED exports to the VPN",
    "import vrf, RED",
    "import vrf, no RED",
    "import vrf, a VRF without an instance, IPv6",
    "import vrf, the default instance",
    "import vrf, RED imported already",
    "import vrf, the default instance into itself",
    "import vrf, no BLUE in BLUE",
    "import vrf, RED into itself while RED exports to the VPN",
    "import vrf, the name route-map",
    "export vpn, with an RD",
    "export vpn, given again",
    "export vpn, no export, with an RD",
    "import vpn, while the default instance does not retain",
    "import vpn, no import, while the default instance does not retain",
    "export vpn, in a view",
    "import vpn, no import, in a view",
    "export vpn, refused while BLUE imports from a VRF",
    "export vpn, no export while BLUE imports from a VRF",
    "bgp retain route-target all, set already",
    "bgp retain route-target all, no retain",
    "bgp retain route-target all, no retain again",
    "bgp retain route-target all, retain, the clears failing",
    "bgp retain route-target all, IPv6, set already",
]:
    TestBgpVpnCli.okfail(case)
