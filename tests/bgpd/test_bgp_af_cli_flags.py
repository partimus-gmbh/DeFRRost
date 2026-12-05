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
    "orf send set on a session",
    "orf both set on a session",
    "orf both removed on a session",
    "orf both set again on a session",
    "orf receive removed on a session with the dynamic capability",
    "orf of an unknown neighbor",
    "orf of the dynamic neighbor",
    "orf both of the group",
    "paths-limit set on a session, and again",
    "paths-limit removed on a session with another limit typed",
    "paths-limit of an unknown neighbor",
    "paths-limit in the node of the instance",
    "attribute-unchanged as-path on a session with all three",
    "attribute-unchanged med on a session with none",
    "attribute-unchanged removed on a session",
    "attribute-unchanged set on a session",
    "attribute-unchanged of an unknown neighbor",
    "encapsulation-srv6 while relax is set",
    "encapsulation-srv6-relax removed when not set",
    "encapsulation-srv6 set again",
    "encapsulation-srv6-relax set on a session",
    "encapsulation-srv6 removed on a session",
    "encapsulation-srv6 removed on a member that holds the group's",
    "encapsulation-srv6 of an unknown neighbor",
]:
    TestBgpAfCliFlags.okfail("flags, %s" % case)
