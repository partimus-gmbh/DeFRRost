# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases that test_bgp_af_cli_flags.c adds to the program, in the order the
# program prints them.
class TestBgpAfCliFlags(frrtest.TestMultiOut):
    program = "./test_bgp_af_cli"


for case in [
    "route-reflector-client of an external neighbor cached as internal",
    "route-reflector-client removed from an external neighbor",
    "route-reflector-client of the group cached as internal",
    "remove-private-AS of an internal neighbor cached as external",
    "remove-private-AS removed from an internal neighbor",
    "as-override of an internal neighbor cached as external",
    "as-override removed from an internal neighbor",
    "route-reflector-client of an internal neighbor cached as external",
    "as-override of an external neighbor cached as internal",
    "upa set on a session",
    "upa removed on a session in RED",
    "accept-own on a session",
    "soft-reconfiguration removed on a session",
    "soft-reconfiguration set on a session that can refresh",
    "route-server-client set on a session",
    "route-server-client removed on a session",
    "next-hop-self of the group with a member on a session",
]:
    TestBgpAfCliFlags.okfail("flags, %s" % case)
