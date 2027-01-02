# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestVrfModelYang(frrtest.TestMultiOut):
    program = "./test_vrf_model_yang"


TestVrfModelYang.okfail("files: every document of valid has a case")
TestVrfModelYang.okfail("files: every document of invalid has a case")
TestVrfModelYang.okfail("valid: ex01-plain-core")
TestVrfModelYang.okfail("valid: ex02-dc-leaf")
TestVrfModelYang.okfail("valid: ex03-global-table-evpn")
TestVrfModelYang.okfail("valid: ex04-isolated-underlay")
TestVrfModelYang.okfail("valid: ex05-steering")
TestVrfModelYang.okfail("valid: ex06-dc-gateway")
TestVrfModelYang.okfail("valid: ex07-option-a")
TestVrfModelYang.okfail("valid: ex08-option-b")
TestVrfModelYang.okfail("valid: ex09-option-c")
TestVrfModelYang.okfail("valid: ex10-shared-nested")
TestVrfModelYang.okfail("valid: bgp-import-from-instance")
TestVrfModelYang.okfail("valid: bmp-monitor-other")
TestVrfModelYang.okfail("valid: rt2-irb-model-in-tenant")
TestVrfModelYang.okfail("valid: static-gateway-vrf")
TestVrfModelYang.okfail("valid: static-table-in-default")
TestVrfModelYang.okfail("valid: subnet-route-disabled-without-vrf")
TestVrfModelYang.okfail("valid: subnet-route-in-default")
TestVrfModelYang.okfail("valid: view-name-free")
TestVrfModelYang.okfail("valid: vpls-shared-vrf")
TestVrfModelYang.okfail("valid: vrf-key-only")
TestVrfModelYang.okfail("valid: vrf-long-name-with-linux-vrf")
TestVrfModelYang.okfail("invalid: bgp-import-from-instance-missing")
TestVrfModelYang.okfail("invalid: bmp-monitor-missing")
TestVrfModelYang.okfail("invalid: bmp-monitor-own")
TestVrfModelYang.okfail("invalid: default-with-linux-vrf")
TestVrfModelYang.okfail("invalid: domain-underlay-missing")
TestVrfModelYang.okfail("invalid: domain-underlay-plain")
TestVrfModelYang.okfail("invalid: domain-underlay-tenant")
TestVrfModelYang.okfail("invalid: domain-without-underlay-vrf")
TestVrfModelYang.okfail("invalid: irb-without-vrf")
TestVrfModelYang.okfail("invalid: l3vpn-domain-in-plain")
TestVrfModelYang.okfail("invalid: l3vpn-domain-in-underlay")
TestVrfModelYang.okfail("invalid: l3vpn-domain-missing")
TestVrfModelYang.okfail("invalid: linux-vrf-default")
TestVrfModelYang.okfail("invalid: rt2-irb-model-in-plain")
TestVrfModelYang.okfail("invalid: static-gateway-vrf-missing")
TestVrfModelYang.okfail("invalid: static-table-in-other-vrf")
TestVrfModelYang.okfail("invalid: subnet-route-without-vrf")
TestVrfModelYang.okfail("invalid: view-named-like-linux-vrf")
TestVrfModelYang.okfail("invalid: view-named-like-vrf")
TestVrfModelYang.okfail("invalid: vpls-domain-missing")
TestVrfModelYang.okfail("invalid: vpls-vrf-missing")
TestVrfModelYang.okfail("invalid: vpls-vrf-plain")
TestVrfModelYang.okfail("invalid: vpls-vrf-underlay")
TestVrfModelYang.okfail("invalid: vrf-long-name")
TestVrfModelYang.okfail("invalid: vrf-type-unknown")
