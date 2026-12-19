# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraBdTenant(frrtest.TestMultiOut):
    program = "./test_zebra_bd_tenant"


# the cases of test_zebra_bd_tenant.c, in the order it runs them
CASES = [
    "created without vrf",
    "created with vrf T",
    "vrf set to T",
    "vrf changed from T to U",
    "vrf unset",
    "other leaves change without a tenant",
    "other leaves change with a tenant",
    "deleted without a tenant",
    "deleted with a tenant",
    "deleted while absent",
    "the tenant's entry ends while held",
    "the tenant's Linux VRF changes",
    "another tenant's Linux VRF changes",
    "the tenant is declared",
    "a tenant is declared, none held",
    "another tenant is declared",
    "the commit ends without the tenant",
    "every commit from every tree keeps the invariants",
    "every sequence of two commits keeps the invariants",
]

for case in CASES:
    TestZebraBdTenant.okfail(case)
