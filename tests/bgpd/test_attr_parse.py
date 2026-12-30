# SPDX-License-Identifier: GPL-2.0-or-later
import frrtest


class TestAttrParse(frrtest.TestMultiOut):
    program = "./test_attr_parse"


TestAttrParse.okfail("baseline-ebgp: well-formed ORIGIN + AS_PATH + NEXT_HOP, eBGP")
TestAttrParse.okfail(
    "short-attr-header-ebgp: two trailing octets, too few for an attribute header, eBGP"
)
TestAttrParse.okfail(
    "short-attr-header-ibgp: two trailing octets, too few for an attribute header, iBGP"
)
TestAttrParse.okfail(
    "extlen-underflow-ebgp: three trailing octets with Extended Length set, eBGP"
)
TestAttrParse.okfail(
    "extlen-underflow-ibgp: three trailing octets with Extended Length set, iBGP"
)
TestAttrParse.okfail("repeated-attr-ebgp: MULTI_EXIT_DISC twice, eBGP")
TestAttrParse.okfail("repeated-attr-ibgp: MULTI_EXIT_DISC twice, iBGP")
TestAttrParse.okfail(
    "repeated-mp-reach-ibgp: MP_REACH_NLRI twice must still notify, iBGP"
)
TestAttrParse.okfail(
    "prefix-sid-bad-label-index-ebgp: PREFIX_SID with a malformed Label-Index TLV, eBGP"
)
TestAttrParse.okfail("aigp-bad-flags-ibgp: AIGP with the transitive bit set, iBGP")
TestAttrParse.okfail(
    "community-partial-ebgp: COMMUNITIES received with Partial is re-advertised with Partial, eBGP"
)
TestAttrParse.okfail(
    "community-complete-ebgp: COMMUNITIES received without Partial is re-advertised without it, eBGP"
)
TestAttrParse.okfail(
    "as4-aggregator-partial-ebgp: partial AS4_AGGREGATOR re-advertised as a partial AGGREGATOR, eBGP"
)
TestAttrParse.okfail(
    "nexthop-flag-optional-ebgp: NEXT_HOP with the optional bit set, eBGP"
)
TestAttrParse.okfail("nexthop-len-3-ebgp: NEXT_HOP with length 3, eBGP")
TestAttrParse.okfail("nexthop-len-5-ebgp: NEXT_HOP with length 5, eBGP")
TestAttrParse.okfail("nexthop-len-0-ebgp: NEXT_HOP with length 0, eBGP")
TestAttrParse.okfail(
    "local-pref-len-3-ebgp: LOCAL_PREF length 3 from a plain eBGP peer is discarded"
)
TestAttrParse.okfail(
    "local-pref-len-3-ebgp-oad: LOCAL_PREF length 3 over an OAD session is treat-as-withdraw"
)
TestAttrParse.okfail(
    "local-pref-len-0-ebgp-oad: LOCAL_PREF length 0 over an OAD session is treat-as-withdraw"
)
for neighbor in ("internal", "external", "OAD", "confederation"):
    for case in (
        "no AS 0",
        "AS_PATH",
        "AS_PATH in the middle",
        "AGGREGATOR",
        "two octets, no AS 0",
        "two octets, AS_PATH",
        "two octets, AS_PATH where AS4_PATH takes its place",
        "two octets, AGGREGATOR",
        "two octets, AS4_PATH",
        "two octets, AS4_AGGREGATOR",
    ):
        TestAttrParse.okfail(f"AS 0, {neighbor} neighbor, {case}")
    for case in (
        "AS_CONFED_SEQUENCE in front",
        "AS_CONFED_SET in front",
        "AS_CONFED_SEQUENCE in the middle",
        "AS_CONFED_SET at the end",
        "AS_CONFED_SET with reject-as-sets",
        "nothing but AS_CONFED_SEQUENCE",
        "AS_CONFED_SEQUENCE with AS 0",
    ):
        TestAttrParse.okfail(f"AS4_PATH, {neighbor} neighbor, {case}")
for case in (
    "AGGREGATOR with AS 0",
    "AGGREGATOR with AS 0 in two octets",
    "AS4_AGGREGATOR with AS 0",
    "AGGREGATOR with a wrong length",
    "ATOMIC_AGGREGATE with a value",
    "PREFIX_SID with one malformed TLV",
    "PREFIX_SID, malformed behind a label index",
    "PREFIX_SID, malformed in front of a label index",
    "PREFIX_SID, cut off behind a label index",
    "PREFIX_SID with two VPN SIDs",
    "PREFIX_SID, malformed behind an L3 service",
    "PREFIX_SID, malformed behind an L2 service",
    "NHC, malformed behind a good TLV",
    "AIGP with a wrong length",
    "LINK_STATE, malformed behind a good TLV",
):
    TestAttrParse.okfail(f"discarded, {case}")
TestAttrParse.okfail("AS4_AGGREGATOR alone")
TestAttrParse.okfail("AS4_AGGREGATOR beside an AGGREGATOR with AS 0")
