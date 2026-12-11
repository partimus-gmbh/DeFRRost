# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Tests of snippet.py: a start configuration, a run-time snippet, and the
edits that take the model from one to the other. python3 -m pytest.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import snippet  # noqa: E402

TOP = "/frr-bgp:bgp"
BGP = "/frr-services:services/l3vpn[name='default']/frr-bgp:bgp"
START = (
    "router bgp 65001\n"
    " no bgp ebgp-requires-policy\n"
    " neighbor PG peer-group\n"
    " neighbor PG remote-as external\n"
    " neighbor 10.0.0.2 remote-as 65002\n"
    " neighbor 10.0.0.2 timers 3 10\n"
    " neighbor 10.0.0.3 peer-group PG\n"
    " address-family ipv4 unicast\n"
    "  network 10.0.0.0/24\n"
    " exit-address-family\n"
    "exit\n"
)


def apply(start, *snippets):
    """The edits of the last snippet after the others."""
    state = snippet.State(start)
    change = None
    for text in snippets:
        change = state.apply(["configure terminal"] + text.strip().split("\n"))
    return change


def merge(tree):
    """The merge of tree into the base instance, the bgp of l3vpn default."""
    return (
        "merge",
        "/frr-services:services",
        {
            "frr-services:services": {
                "l3vpn": [{"name": "default", "frr-bgp:bgp": tree}]
            }
        },
    )


def test_a_new_setting_is_a_merge_of_it_alone():
    change = apply(START, "router bgp 65001\n neighbor 10.0.0.2 shutdown")
    assert change.edits == [
        merge({"neighbor": [{"address": "10.0.0.2", "admin-state": "disable"}]})
    ]


def test_a_no_form_with_values_removes_the_setting():
    change = apply(START, "router bgp 65001\n no neighbor 10.0.0.2 timers 3 10")
    assert change.edits == [
        ("delete", BGP + "/neighbor[address='10.0.0.2']/timers", None)
    ]


def test_a_no_form_without_the_values_removes_the_setting():
    change = apply(START, "router bgp 65001\n no neighbor 10.0.0.2 timers")
    assert change.edits == [
        ("delete", BGP + "/neighbor[address='10.0.0.2']/timers", None)
    ]


def test_a_list_entry_goes_and_another_comes_in_one_change():
    change = apply(
        START,
        "router bgp 65001\n"
        " address-family ipv4 unicast\n"
        "  no network 10.0.0.0/24\n"
        "  network 10.9.0.0/16",
    )
    assert change.edits == [
        (
            "delete",
            BGP + "/address-family/ipv4-unicast/network[prefix='10.0.0.0/24']",
            None,
        ),
        merge(
            {
                "address-family": {
                    "ipv4-unicast": {"network": [{"prefix": "10.9.0.0/16"}]}
                }
            }
        ),
    ]


def test_a_neighbor_removed_goes_with_all_its_settings():
    change = apply(START, "router bgp 65001\n no neighbor 10.0.0.2")
    assert change.edits == [("delete", BGP + "/neighbor[address='10.0.0.2']", None)]


def test_an_ipv6_neighbor_is_one_however_it_is_spelled():
    start = "router bgp 1\n neighbor 2001:db8::0002 remote-as 2\n"
    change = apply(start, "router bgp 1\n no neighbor 2001:DB8::2")
    assert change.edits == [("delete", BGP + "/neighbor[address='2001:db8::2']", None)]


def test_a_no_form_of_something_absent_changes_nothing():
    change = apply(
        START,
        "router bgp 65001\n no neighbor 10.0.0.9\n no neighbor 10.0.0.2 passive",
    )
    assert change.edits == []
    assert len(change.notes) == 1


def test_a_setting_that_changes_nothing_is_refused():
    with pytest.raises(snippet.Refused) as err:
        apply(START, "router bgp 65001\n neighbor 10.0.0.2 remote-as 65002")
    assert "changes nothing" in err.value.reason


def test_a_later_snippet_sees_what_an_earlier_one_made():
    change = apply(
        START,
        "router bgp 65001\n neighbor 10.0.0.4 remote-as 65004",
        "router bgp 65001\n no neighbor 10.0.0.4 remote-as 65004",
    )
    assert change.edits == [("delete", BGP + "/neighbor[address='10.0.0.4']", None)]


def test_a_member_unsetting_a_flag_follows_its_group_again():
    change = apply(
        START,
        "router bgp 65001\n neighbor 10.0.0.3 graceful-shutdown",
        "router bgp 65001\n neighbor PG graceful-shutdown",
        "router bgp 65001\n no neighbor 10.0.0.3 graceful-shutdown",
    )
    assert change.edits == [
        ("delete", BGP + "/neighbor[address='10.0.0.3']/graceful-shutdown", None)
    ]


def test_a_member_moved_to_another_group():
    change = apply(
        START,
        "router bgp 65001\n neighbor PG2 peer-group\n neighbor PG2 remote-as internal",
        "router bgp 65001\n"
        " no neighbor 10.0.0.3 peer-group PG\n"
        " neighbor 10.0.0.3 peer-group PG2",
    )
    assert change.edits == [
        merge({"neighbor": [{"address": "10.0.0.3", "group": "PG2"}]})
    ]


def test_a_group_with_members_is_not_removed():
    with pytest.raises(snippet.Refused) as err:
        apply(START, "router bgp 65001\n no neighbor PG peer-group")
    assert err.value.reason == "a peer-group with members removed"


def test_turning_off_a_default_family_writes_the_peers_it_leaves():
    # existing peers keep ipv4-unicast, as classic made them in it
    change = apply(START, "router bgp 65001\n no bgp default ipv4-unicast")
    on = {"address-family": {"ipv4-unicast": {"admin-state": "enable"}}}
    assert change.edits == [
        merge(
            {
                "neighbor-defaults": {
                    "address-family": {"ipv4-unicast": {"admin-state": "disable"}}
                },
                "group": [dict({"name": "PG"}, **on)],
                "neighbor": [dict({"address": "10.0.0.2"}, **on)],
            }
        )
    ]


def test_the_instance_of_a_vrf_is_placed_by_the_emitter():
    change = apply(START, "router bgp 65001 vrf RED\n neighbor 10.1.0.2 remote-as 3")
    assert change.edits == [
        (
            "merge",
            "/frr-services:services",
            {
                "frr-services:services": {
                    "l3vpn": [
                        {
                            "name": "RED",
                            "frr-bgp:bgp": {
                                "autonomous-system": 65001,
                                "neighbor": [{"address": "10.1.0.2", "remote-as": 3}],
                            },
                        }
                    ]
                }
            },
        )
    ]


def test_an_instance_removed_is_one_delete_and_the_l3vpn_stays():
    start = START + "router bgp 65001 vrf RED\n neighbor 10.1.0.2 remote-as 3\n"
    change = apply(start, "no router bgp 65001 vrf RED")
    assert change.edits == [
        ("delete", "/frr-services:services/l3vpn[name='RED']/frr-bgp:bgp", None)
    ]


def test_the_base_instance_removed_is_the_bgp_of_l3vpn_default():
    change = apply(START, "no router bgp 65001")
    assert change.edits == [("delete", BGP, None)]


def test_a_change_of_the_base_and_of_all_instances_is_one_merge_each():
    change = apply(
        "router bgp 65001\n neighbor 10.0.0.2 remote-as 65002\n",
        "bgp advertisement-delay 30\nrouter bgp 65001\n bgp router-id 1.1.1.1",
    )
    assert sorted(change.edits) == sorted(
        [
            (
                "merge",
                TOP,
                {"frr-bgp:bgp": {"all-instances": {"advertisement-delay": 30}}},
            ),
            merge({"router-id": "1.1.1.1"}),
        ]
    )


def test_the_base_instance_is_not_removed_before_the_others():
    start = START + "router bgp 65001 vrf RED\n"
    with pytest.raises(snippet.Refused):
        apply(start, "no router bgp 65001")


def test_router_bgp_without_an_as_enters_the_existing_instance():
    change = apply(START, "router bgp\n bgp router-id 1.1.1.1")
    assert change.edits == [merge({"router-id": "1.1.1.1"})]


def test_other_lines_are_split_at_the_first_bgp_line():
    change = apply(
        START,
        "ip route 10.5.0.0/16 Null0\n"
        "router bgp 65001\n"
        " address-family ipv4 unicast\n"
        "  redistribute static\n"
        " exit-address-family\n"
        "exit\n"
        "interface lo\n"
        " ip address 10.5.0.1/32\n"
        "exit\n"
        "end\n"
        "clear bgp *",
    )
    assert change.before == ["configure terminal", "ip route 10.5.0.0/16 Null0"]
    assert change.after == [
        "interface lo",
        "ip address 10.5.0.1/32",
        "exit",
        "end",
        "clear bgp *",
    ]
    assert change.after_config is True


def test_a_line_the_reader_does_not_map_refuses_the_snippet():
    with pytest.raises(snippet.Refused) as err:
        apply(START, "router bgp 65001\n bgp frobnicate")
    assert err.value.line == "bgp frobnicate"


def test_the_start_of_a_router_without_bgp_is_empty():
    change = apply("", "router bgp 7\n neighbor 10.0.0.2 remote-as 8")
    assert change.edits == [
        merge(
            {
                "autonomous-system": 7,
                "neighbor": [{"address": "10.0.0.2", "remote-as": 8}],
            }
        )
    ]


VRF = (
    "router bgp 1\n"
    "!\n"
    "router bgp 1 vrf RED\n"
    " address-family ipv4 unicast\n"
    "  rd vpn export 1:1\n"
    "  rt vpn both 1:1 1:2\n"
    "  label vpn export 100\n"
    "  export vpn\n"
    "  import vpn\n"
    " exit-address-family\n"
)
LEAK = (
    "/frr-services:services/l3vpn[name='RED']/frr-bgp:bgp"
    "/address-family/ipv4-unicast/vpn-leaking/"
)


def test_lists_of_imported_groupings_have_their_keys():
    change = apply(
        VRF, "router bgp 1 vrf RED\n address-family ipv4 unicast\n  rt vpn import 1:3"
    )
    leaking = change.edits[0][2]["frr-services:services"]["l3vpn"][0]["frr-bgp:bgp"]
    assert leaking["address-family"]["ipv4-unicast"]["vpn-leaking"] == {
        "import-route-target": {"as2": [{"global-admin": 1, "local-admin": 3}]}
    }


def test_a_no_form_of_a_value_already_set_undoes_the_line():
    change = apply(
        VRF.replace("  export vpn\n  import vpn\n", ""),
        "router bgp 1 vrf RED\n address-family ipv4 unicast\n  no rt vpn both 1:1 1:2",
    )
    assert change.edits == [
        ("delete", LEAK + "export-route-target", None),
        ("delete", LEAK + "import-route-target", None),
    ]


def test_a_no_form_that_undoes_a_line_in_part_is_refused():
    with pytest.raises(snippet.Refused) as err:
        apply(
            VRF,
            "router bgp 1 vrf RED\n address-family ipv4 unicast\n  no rt vpn both 1:2",
        )
    assert err.value.reason == "a no form that undoes a line in part"


def test_a_no_form_undoes_every_line_that_set_the_setting():
    change = apply(
        START,
        "router bgp 65001\n neighbor 10.0.0.2 timers 5 15",
        "router bgp 65001\n no neighbor 10.0.0.2 timers 5 15",
    )
    assert change.edits == [
        ("delete", BGP + "/neighbor[address='10.0.0.2']/timers", None)
    ]


def test_a_no_form_of_a_top_level_line_undoes_it():
    change = apply(
        "bgp advertisement-delay 30\nrouter bgp 1\n", "no bgp advertisement-delay"
    )
    assert change.edits == [("delete", TOP + "/all-instances", None)]


def test_a_top_level_line_after_a_family_of_the_instance():
    # START ends inside the ipv4 unicast family of the base instance
    change = apply(START, "bgp advertisement-delay 30")
    assert change.edits == [
        ("merge", TOP, {"frr-bgp:bgp": {"all-instances": {"advertisement-delay": 30}}})
    ]


DYN = START + "router bgp 65001\n bgp listen range 10.1.0.0/16 peer-group PG\nexit\n"


def test_a_listen_range_given_at_run_time_is_a_merge():
    change = apply(
        START, "router bgp 65001\n bgp listen range 10.1.0.0/16 peer-group PG"
    )
    assert change.edits == [
        merge(
            {"dynamic-neighbors": {"range": [{"prefix": "10.1.0.0/16", "group": "PG"}]}}
        )
    ]


def test_a_listen_range_removed_is_a_delete_of_its_entry():
    change = apply(
        DYN,
        "router bgp 65001\n bgp listen range 10.2.0.0/16 peer-group PG",
        "router bgp 65001\n no bgp listen range 10.1.0.0/16 peer-group PG",
    )
    assert change.edits == [
        ("delete", BGP + "/dynamic-neighbors/range[prefix='10.1.0.0/16']", None)
    ]


def test_a_listen_limit_removed_is_a_delete_of_the_maximum():
    change = apply(
        DYN,
        "router bgp 65001\n bgp listen limit 5",
        "router bgp 65001\n no bgp listen limit",
    )
    assert change.edits == [("delete", BGP + "/dynamic-neighbors/maximum", None)]


def test_the_last_listen_setting_removed_takes_the_container():
    change = apply(
        DYN, "router bgp 65001\n no bgp listen range 10.1.0.0/16 peer-group PG"
    )
    assert change.edits == [("delete", BGP + "/dynamic-neighbors", None)]


# ------------------------------------------------ the RD of an import source

VRFS = (
    "router bgp 1\n bgp router-id 10.0.0.1\nexit\n"
    "router bgp 1 vrf a\nexit\n"
    "router bgp 1 vrf b\nexit\n"
    "router bgp 1 vrf m\nexit\n"
)
IMPORT_B = "router bgp 1 vrf a\n address-family ipv4 unicast\n  import vrf b"
NO_IMPORT_B = "router bgp 1 vrf a\n address-family ipv4 unicast\n  no import vrf b"


def _rd_num(state, name, family="ipv4-unicast"):
    for entry in state.doc["frr-services:services"]["l3vpn"]:
        if entry["name"] == name:
            afs = entry["frr-bgp:bgp"].get("address-family", {})
            rd = afs.get(family, {}).get("vpn-leaking", {})
            rd = rd.get("export-route-distinguisher")
            return rd and rd["ipv4"]["assigned-number"]
    return None


def _l3vpn_merge(entries):
    return (
        "merge",
        "/frr-services:services",
        {"frr-services:services": {"l3vpn": entries}},
    )


def test_an_import_at_run_time_writes_the_rd_of_its_source_in_the_same_edit():
    state = snippet.State(VRFS)
    change = state.apply(["configure terminal"] + IMPORT_B.split("\n"))
    rd = {"ipv4": {"administrator": "10.0.0.1", "assigned-number": 1}}
    assert change.edits == [
        _l3vpn_merge(
            [
                {
                    "name": "a",
                    "frr-bgp:bgp": {
                        "address-family": {
                            "ipv4-unicast": {
                                "vpn-leaking": {
                                    "import-from-instance": [{"instance": "b"}]
                                }
                            }
                        }
                    },
                },
                {
                    "name": "b",
                    "frr-bgp:bgp": {
                        "address-family": {
                            "ipv4-unicast": {
                                "vpn-leaking": {"export-route-distinguisher": rd}
                            }
                        }
                    },
                },
            ]
        )
    ]
    assert change.notes == [
        "RD 10.0.0.1:1 written on l3vpn b (ipv4-unicast), which another"
        " instance imports"
    ]


def test_an_import_removed_at_run_time_leaves_the_rd_of_its_source():
    state = snippet.State(VRFS)
    state.apply(["configure terminal"] + IMPORT_B.split("\n"))
    change = state.apply(["configure terminal"] + NO_IMPORT_B.split("\n"))
    path = "/frr-services:services/l3vpn[name='a']/frr-bgp:bgp/address-family"
    assert [e[:2] for e in change.edits] == [("delete", path)]
    assert _rd_num(state, "b") == 1
    # imported again: the same RD, no edit of it
    change = state.apply(["configure terminal"] + IMPORT_B.split("\n"))
    assert "export-route-distinguisher" not in repr(change.edits)
    assert _rd_num(state, "b") == 1


def test_the_rd_of_a_source_stays_when_another_source_comes():
    # m has its RD from the start: a source that sorts before it does not
    # take it
    start = VRFS + "router bgp 1 vrf a\n address-family ipv4 unicast\n  import vrf m\n"
    state = snippet.State(start)
    assert _rd_num(state, "m") == 1
    state.apply(["configure terminal"] + IMPORT_B.split("\n"))
    assert (_rd_num(state, "m"), _rd_num(state, "b")) == (1, 2)


def test_the_rd_left_on_a_family_that_imports_goes():
    # a family that imports and is no source writes no RD
    state = snippet.State(VRFS)
    state.apply(["configure terminal"] + IMPORT_B.split("\n"))
    state.apply(["configure terminal"] + NO_IMPORT_B.split("\n"))
    change = state.apply(
        [
            "configure terminal",
            "router bgp 1 vrf b",
            " address-family ipv4 unicast",
            "  import vrf m",
        ]
    )
    assert _rd_num(state, "b") is None
    assert _rd_num(state, "m") == 2
    assert (
        "delete",
        "/frr-services:services/l3vpn[name='b']/frr-bgp:bgp/address-family"
        "/ipv4-unicast/vpn-leaking/export-route-distinguisher",
        None,
    ) in change.edits
