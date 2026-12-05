# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpModelEvpnRules(frrtest.TestMultiOut):
    program = "./test_bgp_model_evpn_rules"


CASES = [
    "tenant BGP: an IP-VRF entry without an l3vni gives no BGP",
    "tenant BGP: an l3vni gives BGP, the node with its defaults",
    "tenant BGP: a leaf of frr-bgp:bgp gives BGP",
    "tenant BGP: the iterator yields the tenants with BGP in the order of the tree",
    "tenant BGP: the tenant of a VRF finds an l3vni-only tenant",
    "tenant BGP: an l3vni-only tenant beside the base instance",
    "tenant AS: an l3vni-only tenant without an AS",
    "tenant AS: an l3vni-only tenant beside a base instance without an AS",
    "tenant BGP: the name base is refused for a tenant without BGP (the walk of every service)",
    "tenant BGP: the name base is refused for an l3vni-only tenant",
    "base instance: a domain setting only bgpd applies, no base instance",
    "base instance: the same beside a base instance without an AS",
    "base instance: the same with the base instance's AS",
    "base instance: the node's rt2-irb-model send written with its default value",
    "base instance: the default of the node's rt2-irb-model send needs nothing",
    "base instance: a domain and a bridge domain's VNI, owned by zebra too",
    "base instance: flooding of the domain and of a bridge domain, owned by zebra too",
    "base instance: a bridge domain's flooding",
    "base instance: a bridge domain's route target entry, named by its keys",
    "base instance: a bridge domain's rd auto-index",
    "base instance: a multihoming knob",
    "base instance: refused before the rule of the l3vni",
    "l3vni: an IP-VRF's rd without the l3vni",
    "l3vni: the same with the l3vni",
    "l3vni: an IP-VRF's route target setting without the l3vni",
    "l3vni: advertise of IP prefix routes without the l3vni",
    "l3vni: advertise-primary-ip without the l3vni",
    "l3vni: a bare IP-VRF entry",
    "l3vni: the tenant's rt2-irb-model without an l3vni",
    "l3vni: the tenant's rt2-irb-model with an l3vni",
    "l3vni: subnet routes of a bridge domain without an IP-VRF",
    "l3vni: subnet routes of a bridge domain, the IP-VRF without the l3vni",
    "l3vni: subnet routes without the base instance (no other rule before)",
    "l3vni: subnet routes of a bridge domain with the tenant's l3vni",
    "l3vni: subnet routes disable without an IP-VRF",
    "advertise: gateway-ip enable without advertise",
    "advertise: gateway-ip disable written without advertise",
    "advertise: readvertise-evpn-routes with advertise disable",
    "advertise: gateway-ip and readvertise with advertise enable",
    "advertise: originate-default-route without advertise",
    "advertise: the family without advertise is named, the other has it",
    "RD: an automatic RD of a VNI above 65535 without an index",
    "RD: the same of an L3VNI",
    "RD: a VNI above 65535 with rd auto-index",
    "RD: a VNI above 65535 with an RD",
    "RD: a VNI above 65535 without the base instance's AS (no EVPN of bgpd)",
    "RD: two bridge domains with one RD",
    "RD: an IP-VRF and a bridge domain with one RD",
    "RD: as2 65000:7 and as4 65000:7 are two RDs",
    "RD: an auto-index equal to another bridge domain's VNI",
    "RD: two equal auto-indexes",
    "RD: an L3VNI equal to a bridge domain's auto-index",
    "RD: two bridge domains with their indexes swapped",
    "RD: an RD as2 equal in number to an index is another RD",
    "RD: with the base instance's router-id, a configured RD equal to an automatic one",
    "RD: the same without a router-id written (bgpd's at runtime)",
    "RD: the same with another router-id",
    "RD: with the router-id, an RD equal to an auto-index",
    "RD: an IP-VRF entry without an l3vni has no RD to compare",
]

for case in CASES:
    TestBgpModelEvpnRules.okfail(case)
