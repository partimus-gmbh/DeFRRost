#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# Copyright (c) 2019 by VMware, Inc. ("VMware")
# Used Copyright (c) 2018 by Network Device Education Foundation,
# Inc. ("NetDEF") in this file.
#

"""Following tests are covered to test policy functionality.
TC_57:
    Create policy to match prefix-list and permit inbound
    and outbound prefixes and set criteria on match
TC_52:
    Test modify set/match clauses in a policy to see
    if it takes immediate effect.
TC_61:
    Delete the policies.
TC_50_1:
    Test modify/remove prefix-lists referenced by a
    policy for match statement.
TC_50_2:
    Remove prefix-list referencec by policy match cluase
    and verifying it reflecting as intended
TC_51:
    Add and remove community-list referencec by policy match cluase
    and verifying it reflecting as intended
TC_45:
    Test multiple match statements as part of a policy"s single
    sequence number. (Logical OR-ed of multiple match statements)
TC_44:
    Test multiple match statements as part of a policy"s single
    sequence number. (Logical AND of multiple match statements)
TC_41:
    Test add/remove policies to specific neighbor and see if
    it takes effect as intended
TC_56:
    Test clear BGP sessions and interface flaps to see if
    policy properties are intact.
TC_46:
    Verify if a blank sequence number can be create(without any
    match/set clause) and check if it allows all the traffic/prefixes
TC_48:
    Create policy setting local preference and weight to eBGP peeer
    and metric to ibgp peer and verifying it should not get advertised
TC_43:
    Test multiple set statements as part of a policy"s
    single sequence number.
TC_54:
    Verify policies continue clause functionality.
TC_55:
    Verify policies goto clause functionality.
TC_53:
    Verify policies call clause functionality.
TC_58:
    Create policy deny inbound and outbound prefixes on
    match prefix list and set criteria on match
TC_59:
    Create policy to permit inbound prefixes with filter
    match tag and set criteria
TC_60
    Create policy to deny outbound prefixes with filter match tag,
    and set criteria

#################################
# TOPOLOGY
#################################

                    +-------+
         +--------- |  R2   |
         |          +-------+
         |iBGP           |
     +-------+           |
     |  R1   |           |iBGP
     +-------+           |
         |               |
         |    iBGP   +-------+   eBGP   +-------+
         +---------- |  R3   |----------|  R4   |
                     +-------+          +-------+
                        |
                        |eBGP
                        |
                    +-------+
                    |  R5   |
                    +-------+


"""

import sys
import time
import pytest
import inspect
import os
from time import sleep

# Save the Current Working Directory to find configuration files.
CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
# Import topogen and topotest helpers
from lib.topogen import Topogen, get_topogen

# Required to instantiate the topology builder class.
from lib.common_config import (
    start_topology,
    write_test_header,
    write_test_footer,
    create_static_routes,
    verify_rib,
    delete_policy,
    check_address_types,
    verify_bgp_community,
    shutdown_bringup_interface,
    verify_policy,
    reset_config_on_routers,
    create_policy,
)
from lib.policy_statements import (
    entry,
    large_communities,
    large_community_list,
    prefix_list,
    statement,
)
from lib.topolog import logger
from lib.bgp import (
    verify_bgp_convergence,
    create_router_bgp,
    clear_bgp_and_verify,
    verify_bgp_attributes,
)
from lib.topojson import build_config_from_json


pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.staticd,
]

# Global variables
# Global variables
bgp_convergence = False
NETWORK = {"ipv4": ["11.0.20.1/32", "11.0.20.2/32"], "ipv6": ["2::1/128", "2::2/128"]}

bgp_convergence = False
BGP_CONVERGENCE = False
ADDR_TYPES = check_address_types()


def setup_module(mod):
    """setup_module.

    Set up the pytest environment
    * `mod`: module name
    """
    testsuite_run_time = time.asctime(time.localtime(time.time()))
    logger.info("Testsuite start time: {}".format(testsuite_run_time))
    logger.info("=" * 40)

    logger.info("Running setup_module to create topology")

    # This function initiates the topology build with Topogen...
    json_file = "{}/bgp_route_map_topo2.json".format(CWD)
    tgen = Topogen(json_file, mod.__name__)
    global topo
    topo = tgen.json_topo
    # ... and here it calls Mininet initialization functions.

    # Starting topology, create tmp files which are loaded to routers
    #  to start daemons and then start routers
    start_topology(tgen, bgp_model=True)

    # Creating configuration from JSON
    build_config_from_json(tgen, topo)

    # Checking BGP convergence
    global bgp_convergence
    global ADDR_TYPES

    # Don"t run this test if we have any failure.
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    # Api call verify whether BGP is converged
    bgp_convergence = verify_bgp_convergence(tgen, topo)
    assert bgp_convergence is True, "setup_module :Failed \n Error:" " {}".format(
        bgp_convergence
    )
    logger.info("Running setup_module() done")


def teardown_module(mod):
    """teardown_module.

    Teardown the pytest environment.
    * `mod`: module name
    """
    logger.info("Running teardown_module to delete topology")
    tgen = get_topogen()

    # Stop toplogy and Remove tmp files
    tgen.stop_topology()

    logger.info(
        "Testsuite end time: {}".format(time.asctime(time.localtime(time.time())))
    )
    logger.info("=" * 40)


#####################################################
# Tests starting
#####################################################


def test_rmap_match_prefix_list_permit_in_and_outbound_prefixes_p0():
    """
    TC: 57
    Create policy to match prefix-list and permit inbound
    and outbound prefixes and set criteria on match
    """
    tgen = get_topogen()
    global bgp_convergence

    if bgp_convergence is not True:
        pytest.skip("skipped because of BGP Convergence failure")

    # test case name
    tc_name = inspect.stack()[0][3]
    write_test_header(tc_name)
    reset_config_on_routers(tgen)

    # Create ip prefix list
    input_dict_2 = {
        "r3": {
            "policy": {
                "prefix-list": [
                    prefix_list("pf_list_1_ipv4", ("0.0.0.0/0", "orlonger")),
                    prefix_list("pf_list_1_ipv6", ("::/0", "orlonger")),
                ]
            }
        }
    }

    result = create_policy(tgen, input_dict_2)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)
    for addr_type in ADDR_TYPES:
        # Create policy
        input_dict_3 = {
            "r3": {
                "policy": {
                    "policy-statement": [
                        statement(
                            "rmap_match_pf_1_{}".format(addr_type),
                            entry(
                                5,
                                {"prefix-list": "pf_list_1_" + addr_type},
                                {"local-preference": {"set": 150}, "weight": 100},
                            ),
                        ),
                        statement(
                            "rmap_match_pf_2_{}".format(addr_type),
                            entry(
                                5,
                                {"prefix-list": "pf_list_1_" + addr_type},
                                {"metric": {"set": 50}},
                            ),
                        ),
                    ]
                }
            }
        }
        result = create_policy(tgen, input_dict_3)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    # Configure neighbor for policy
    input_dict_4 = {
        "r3": {
            "bgp": {
                "address_family": {
                    "ipv4": {
                        "unicast": {
                            "neighbor": {
                                "r1": {
                                    "dest_link": {
                                        "r3": {
                                            "import-policy": ["rmap_match_pf_1_ipv4"]
                                        }
                                    }
                                },
                                "r4": {
                                    "dest_link": {
                                        "r3": {
                                            "export-policy": ["rmap_match_pf_2_ipv4"]
                                        }
                                    }
                                },
                            }
                        }
                    },
                    "ipv6": {
                        "unicast": {
                            "neighbor": {
                                "r1": {
                                    "dest_link": {
                                        "r3": {
                                            "import-policy": ["rmap_match_pf_1_ipv6"]
                                        }
                                    }
                                },
                                "r4": {
                                    "dest_link": {
                                        "r3": {
                                            "export-policy": ["rmap_match_pf_2_ipv6"]
                                        }
                                    }
                                },
                            }
                        }
                    },
                }
            }
        }
    }

    result = create_router_bgp(tgen, topo, input_dict_4)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    # Verifying RIB routes
    dut = "r3"
    protocol = "bgp"
    input_dict = topo["routers"]

    # dual stack changes
    for addr_type in ADDR_TYPES:
        result4 = verify_rib(tgen, addr_type, dut, input_dict, protocol=protocol)
        assert result4 is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result4
        )

    # Verifying BGP set attributes
    dut = "r3"
    routes = {
        "ipv4": ["10.0.20.1/32", "10.0.20.2/32"],
        "ipv6": ["1::1/128", "1::2/128"],
    }
    # dual stack changes
    for addr_type in ADDR_TYPES:
        result4 = verify_bgp_attributes(
            tgen, addr_type, dut, routes[addr_type], {"locPrf": 150, "weight": 100}
        )
        assert result4 is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result4
        )

    # Verifying RIB routes
    dut = "r4"
    protocol = "bgp"
    # dual stack changes
    for addr_type in ADDR_TYPES:
        result4 = verify_rib(tgen, addr_type, dut, input_dict, protocol=protocol)
        assert result4 is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result4
        )

    # Verifying BGP set attributes
    dut = "r4"
    routes = {
        "ipv4": ["10.0.20.1/32", "10.0.20.2/32"],
        "ipv6": ["1::1/128", "1::2/128"],
    }
    # dual stack changes
    for addr_type in ADDR_TYPES:
        result = verify_bgp_attributes(
            tgen, addr_type, dut, routes[addr_type], {"metric": 50}
        )
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )
    write_test_footer(tc_name)

    # Uncomment next line for debugging
    # tgen.mininet_cli()


def test_modify_set_match_clauses_in_rmap_p0():
    """
    TC_52:
    Test modify set/match clauses in a policy to see
    if it takes immediate effect.
    """

    tgen = get_topogen()
    global bgp_convergence

    if bgp_convergence is not True:
        pytest.skip("skipped because of BGP Convergence failure")

    # test case name
    tc_name = inspect.stack()[0][3]
    write_test_header(tc_name)
    reset_config_on_routers(tgen)

    # Create ip prefix list

    input_dict_2 = {
        "r3": {
            "policy": {
                "prefix-list": [
                    prefix_list("pf_list_1_ipv4", ("0.0.0.0/0", "orlonger")),
                    prefix_list("pf_list_2_ipv4", ("0.0.0.0/0", "orlonger")),
                    prefix_list("pf_list_1_ipv6", ("::/0", "orlonger")),
                    prefix_list("pf_list_2_ipv6", ("::/0", "orlonger")),
                ]
            }
        }
    }
    result = create_policy(tgen, input_dict_2)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    # Create policy
    for addr_type in ADDR_TYPES:
        input_dict_3 = {
            "r3": {
                "policy": {
                    "policy-statement": [
                        statement(
                            "rmap_match_pf_1_{}".format(addr_type),
                            entry(
                                5,
                                {"prefix-list": "pf_list_1_{}".format(addr_type)},
                                {"local-preference": {"set": 150}},
                            ),
                        ),
                        statement(
                            "rmap_match_pf_2_{}".format(addr_type),
                            entry(
                                5,
                                {"prefix-list": "pf_list_1_{}".format(addr_type)},
                                {"metric": {"set": 50}},
                            ),
                        ),
                    ]
                }
            }
        }
        result = create_policy(tgen, input_dict_3)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    # Configure neighbor for policy
    input_dict_4 = {
        "r3": {
            "bgp": {
                "address_family": {
                    "ipv4": {
                        "unicast": {
                            "neighbor": {
                                "r1": {
                                    "dest_link": {
                                        "r3": {
                                            "import-policy": ["rmap_match_pf_1_ipv4"]
                                        }
                                    }
                                },
                                "r4": {
                                    "dest_link": {
                                        "r3": {
                                            "export-policy": ["rmap_match_pf_2_ipv4"]
                                        }
                                    }
                                },
                            }
                        }
                    },
                    "ipv6": {
                        "unicast": {
                            "neighbor": {
                                "r1": {
                                    "dest_link": {
                                        "r3": {
                                            "import-policy": ["rmap_match_pf_1_ipv6"]
                                        }
                                    }
                                },
                                "r4": {
                                    "dest_link": {
                                        "r3": {
                                            "export-policy": ["rmap_match_pf_2_ipv6"]
                                        }
                                    }
                                },
                            }
                        }
                    },
                }
            }
        }
    }
    result = create_router_bgp(tgen, topo, input_dict_4)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    # Verifying RIB routes
    dut = "r3"
    protocol = "bgp"
    input_dict = topo["routers"]
    for addr_type in ADDR_TYPES:
        result = verify_rib(tgen, addr_type, dut, input_dict, protocol=protocol)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    # Verifying BGP set attributes
    dut = "r3"
    routes = {
        "ipv4": ["10.0.20.1/32", "10.0.20.2/32"],
        "ipv6": ["1::1/128", "1::2/128"],
    }
    # dual stack changes
    for addr_type in ADDR_TYPES:
        result4 = verify_bgp_attributes(
            tgen, addr_type, dut, routes[addr_type], {"locPrf": 150}
        )
        assert result4 is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result4
        )

    # Verifying RIB routes
    dut = "r4"
    protocol = "bgp"
    # dual stack changes
    for addr_type in ADDR_TYPES:
        result4 = verify_rib(tgen, addr_type, dut, input_dict, protocol=protocol)
        assert result4 is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result4
        )

    # Verifying BGP set attributes
    dut = "r4"
    routes = {
        "ipv4": ["10.0.20.1/32", "10.0.20.2/32"],
        "ipv6": ["1::1/128", "1::2/128"],
    }
    for addr_type in ADDR_TYPES:
        result = verify_bgp_attributes(
            tgen, addr_type, dut, routes[addr_type], {"metric": 50}
        )
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    # Modify set/match clause of in-used policy
    for addr_type in ADDR_TYPES:
        input_dict_3 = {
            "r3": {
                "policy": {
                    "policy-statement": [
                        statement(
                            "rmap_match_pf_1_{}".format(addr_type),
                            entry(
                                5,
                                {"prefix-list": "pf_list_1_{}".format(addr_type)},
                                {"local-preference": {"set": 1000}},
                            ),
                        ),
                        statement(
                            "rmap_match_pf_2_{}".format(addr_type),
                            entry(
                                5,
                                {"prefix-list": "pf_list_1_{}".format(addr_type)},
                                {"metric": {"set": 2000}},
                            ),
                        ),
                    ]
                }
            }
        }
        result = create_policy(tgen, input_dict_3)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    # Verifying RIB routes
    dut = "r3"
    protocol = "bgp"
    for addr_type in ADDR_TYPES:
        result = verify_rib(tgen, addr_type, dut, input_dict, protocol=protocol)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    # Verifying BGP set attributes
    dut = "r3"
    routes = {
        "ipv4": ["10.0.20.1/32", "10.0.20.2/32"],
        "ipv6": ["1::1/128", "1::2/128"],
    }
    for addr_type in ADDR_TYPES:
        result = verify_bgp_attributes(
            tgen, addr_type, dut, routes[addr_type], {"locPrf": 1000}
        )
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    # Verifying RIB routes
    dut = "r4"
    protocol = "bgp"
    for addr_type in ADDR_TYPES:
        result = verify_rib(tgen, addr_type, dut, input_dict, protocol=protocol)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    # Verifying BGP set attributes
    dut = "r4"
    routes = {
        "ipv4": ["10.0.20.1/32", "10.0.20.2/32"],
        "ipv6": ["1::1/128", "1::2/128"],
    }
    for addr_type in ADDR_TYPES:
        result = verify_bgp_attributes(
            tgen, addr_type, dut, routes[addr_type], {"metric": 2000}
        )
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    write_test_footer(tc_name)

    # Uncomment next line for debugging
    # tgen.mininet_cli()


def test_delete_route_maps_p1():
    """
    TC_61:
    Delete the policies.
    """

    tgen = get_topogen()
    global bgp_convergence

    if bgp_convergence is not True:
        pytest.skip("skipped because of BGP Convergence failure")

    # test case name
    tc_name = inspect.stack()[0][3]
    write_test_header(tc_name)
    reset_config_on_routers(tgen)

    # Create policy
    for addr_type in ADDR_TYPES:
        input_dict_3 = {
            "r3": {
                "policy": {
                    "policy-statement": [
                        statement(
                            "rmap_match_tag_1_{}".format(addr_type),
                            entry(10, {"tag": 4001}, "reject"),
                        )
                    ]
                }
            }
        }
        result = create_policy(tgen, input_dict_3)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    # Delete policies
    names = ["rmap_match_tag_1_{}".format(addr_type) for addr_type in ADDR_TYPES]
    input_dict = {"r3": {"policy-statement": names}}
    result = verify_policy(tgen, input_dict)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    result = delete_policy(tgen, input_dict)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    result = verify_policy(tgen, input_dict, deleted=True)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)
    write_test_footer(tc_name)

    # Uncomment next line for debugging
    # tgen.mininet_cli()


def test_modify_prefix_list_referenced_by_rmap_p0():
    """
    TC_50_1:
    Test modify/remove prefix-lists referenced by a
    policy for match statement.
    """

    tgen = get_topogen()
    global bgp_convergence

    if bgp_convergence is not True:
        pytest.skip("skipped because of BGP Convergence failure")

    # test case name
    tc_name = inspect.stack()[0][3]
    write_test_header(tc_name)
    reset_config_on_routers(tgen)

    # Create ip prefix list
    input_dict_2 = {
        "r3": {
            "policy": {
                "prefix-list": [
                    prefix_list("pf_list_1_ipv4", ("0.0.0.0/0", "orlonger")),
                    prefix_list("pf_list_1_ipv6", ("::/0", "orlonger")),
                ]
            }
        }
    }
    result = create_policy(tgen, input_dict_2)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    # Create policy
    for addr_type in ADDR_TYPES:
        input_dict_3 = {
            "r3": {
                "policy": {
                    "policy-statement": [
                        statement(
                            "rmap_match_pf_1_{}".format(addr_type),
                            entry(
                                5,
                                {"prefix-list": "pf_list_1_{}".format(addr_type)},
                                {"local-preference": {"set": 150}, "weight": 100},
                            ),
                        ),
                        statement(
                            "rmap_match_pf_2_{}".format(addr_type),
                            entry(
                                5,
                                {"prefix-list": "pf_list_1_{}".format(addr_type)},
                                {"metric": {"set": 50}},
                            ),
                        ),
                    ]
                }
            }
        }
        result = create_policy(tgen, input_dict_3)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    # Configure neighbor for policy
    input_dict_4 = {
        "r3": {
            "bgp": {
                "address_family": {
                    "ipv4": {
                        "unicast": {
                            "neighbor": {
                                "r1": {
                                    "dest_link": {
                                        "r3": {
                                            "import-policy": ["rmap_match_pf_1_ipv4"]
                                        }
                                    }
                                },
                                "r4": {
                                    "dest_link": {
                                        "r3": {
                                            "export-policy": ["rmap_match_pf_2_ipv4"]
                                        }
                                    }
                                },
                            }
                        }
                    },
                    "ipv6": {
                        "unicast": {
                            "neighbor": {
                                "r1": {
                                    "dest_link": {
                                        "r3": {
                                            "import-policy": ["rmap_match_pf_1_ipv6"]
                                        }
                                    }
                                },
                                "r4": {
                                    "dest_link": {
                                        "r3": {
                                            "export-policy": ["rmap_match_pf_2_ipv6"]
                                        }
                                    }
                                },
                            }
                        }
                    },
                }
            }
        }
    }

    result = create_router_bgp(tgen, topo, input_dict_4)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    # Verifying RIB routes
    dut = "r3"
    protocol = "bgp"
    input_dict = topo["routers"]
    for addr_type in ADDR_TYPES:
        result = verify_rib(tgen, addr_type, dut, input_dict, protocol=protocol)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    # Verifying BGP set attributes
    dut = "r3"
    routes = {
        "ipv4": ["10.0.20.1/32", "10.0.20.2/32"],
        "ipv6": ["1::1/128", "1::2/128"],
    }
    for addr_type in ADDR_TYPES:
        result = verify_bgp_attributes(
            tgen, addr_type, dut, routes[addr_type], {"locPrf": 150, "weight": 100}
        )
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    # Verifying RIB routes
    dut = "r4"
    protocol = "bgp"
    for addr_type in ADDR_TYPES:
        result = verify_rib(tgen, addr_type, dut, input_dict, protocol=protocol)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    # Verifying BGP set attributes
    dut = "r4"
    routes = {
        "ipv4": ["10.0.20.1/32", "10.0.20.2/32"],
        "ipv6": ["1::1/128", "1::2/128"],
    }

    for addr_type in ADDR_TYPES:
        result = verify_bgp_attributes(
            tgen, addr_type, dut, routes[addr_type], {"metric": 50}
        )
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    # The lists take no route any more
    input_dict_2 = {
        "r3": {
            "policy": {
                "prefix-list": [
                    prefix_list("pf_list_1_ipv4"),
                    prefix_list("pf_list_1_ipv6"),
                ]
            }
        }
    }
    result = create_policy(tgen, input_dict_2)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    sleep(5)
    # Verifying RIB routes
    dut = "r3"
    protocol = "bgp"
    for addr_type in ADDR_TYPES:
        result = verify_rib(
            tgen, addr_type, dut, input_dict, protocol=protocol, expected=False
        )
        assert result is not True, (
            "Testcase {} : Failed \n "
            "Expected: Routes should not be present in {} FIB \n "
            "Found: {}".format(tc_name, dut, result)
        )

    # Verifying RIB routes
    dut = "r4"
    protocol = "bgp"
    for addr_type in ADDR_TYPES:
        result = verify_rib(
            tgen, addr_type, dut, input_dict, protocol=protocol, expected=False
        )
        assert result is not True, (
            "Testcase {} : Failed \n "
            "Expected: Routes should not be present in {} FIB \n "
            "Found: {}".format(tc_name, dut, result)
        )

    write_test_footer(tc_name)

    # Uncomment next line for debugging
    # tgen.mininet_cli()


def test_remove_prefix_list_referenced_by_rmap_p0():
    """
    TC_50_2:
    Remove prefix-list referencec by policy match cluase
    and verifying it reflecting as intended
    """
    tgen = get_topogen()
    global bgp_convergence

    if bgp_convergence is not True:
        pytest.skip("skipped because of BGP Convergence failure")

    # test case name
    tc_name = inspect.stack()[0][3]
    write_test_header(tc_name)
    reset_config_on_routers(tgen)

    # Create ip prefix list
    input_dict_2 = {
        "r3": {
            "policy": {
                "prefix-list": [
                    prefix_list("pf_list_1_ipv4", ("0.0.0.0/0", "orlonger")),
                    prefix_list("pf_list_1_ipv6", ("::/0", "orlonger")),
                ]
            }
        }
    }
    result = create_policy(tgen, input_dict_2)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    # Create policy
    for addr_type in ADDR_TYPES:
        input_dict_3 = {
            "r3": {
                "policy": {
                    "policy-statement": [
                        statement(
                            "rmap_match_pf_1_{}".format(addr_type),
                            entry(
                                5,
                                {"prefix-list": "pf_list_1_{}".format(addr_type)},
                                {"local-preference": {"set": 150}},
                            ),
                        ),
                        statement(
                            "rmap_match_pf_2_{}".format(addr_type),
                            entry(
                                5,
                                {"prefix-list": "pf_list_1_{}".format(addr_type)},
                                {"metric": {"set": 50}},
                            ),
                        ),
                    ]
                }
            }
        }
        result = create_policy(tgen, input_dict_3)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    # Configure neighbor for policy
    for addr_type in ADDR_TYPES:
        input_dict_4 = {
            "r3": {
                "bgp": {
                    "address_family": {
                        "ipv4": {
                            "unicast": {
                                "neighbor": {
                                    "r1": {
                                        "dest_link": {
                                            "r3": {
                                                "import-policy": [
                                                    "rmap_match_pf_1_ipv4"
                                                ]
                                            }
                                        }
                                    },
                                    "r4": {
                                        "dest_link": {
                                            "r3": {
                                                "export-policy": [
                                                    "rmap_match_pf_2_ipv4"
                                                ]
                                            }
                                        }
                                    },
                                }
                            }
                        },
                        "ipv6": {
                            "unicast": {
                                "neighbor": {
                                    "r1": {
                                        "dest_link": {
                                            "r3": {
                                                "import-policy": [
                                                    "rmap_match_pf_1_ipv6"
                                                ]
                                            }
                                        }
                                    },
                                    "r4": {
                                        "dest_link": {
                                            "r3": {
                                                "export-policy": [
                                                    "rmap_match_pf_2_ipv6"
                                                ]
                                            }
                                        }
                                    },
                                }
                            }
                        },
                    }
                }
            }
        }
        result = create_router_bgp(tgen, topo, input_dict_4)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    # Verifying RIB routes
    dut = "r3"
    protocol = "bgp"
    input_dict = topo["routers"]
    for addr_type in ADDR_TYPES:
        result = verify_rib(tgen, addr_type, dut, input_dict, protocol=protocol)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    # Verifying BGP set attributes
    dut = "r3"
    routes = {
        "ipv4": ["10.0.20.1/32", "10.0.20.2/32"],
        "ipv6": ["1::1/128", "1::2/128"],
    }
    for addr_type in ADDR_TYPES:
        result = verify_bgp_attributes(
            tgen, addr_type, dut, routes[addr_type], {"locPrf": 150}
        )
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    # Verifying RIB routes
    dut = "r4"
    protocol = "bgp"
    for addr_type in ADDR_TYPES:
        result = verify_rib(tgen, addr_type, dut, input_dict, protocol=protocol)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    # Verifying BGP set attributes
    dut = "r4"
    routes = {
        "ipv4": ["10.0.20.1/32", "10.0.20.2/32"],
        "ipv6": ["1::1/128", "1::2/128"],
    }
    for addr_type in ADDR_TYPES:
        result = verify_bgp_attributes(
            tgen, addr_type, dut, routes[addr_type], {"metric": 50}
        )
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    # A list that a policy names cannot be deleted
    input_dict_3 = {"r3": {"prefix-list": ["pf_list_1_ipv4", "pf_list_1_ipv6"]}}
    result = delete_policy(tgen, input_dict_3)
    assert result is not True, "Testcase {} : Failed \n Error: {}".format(
        tc_name, "the lists of a policy are deleted"
    )

    result = verify_policy(tgen, input_dict_3)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    # Verifying RIB routes
    protocol = "bgp"
    for dut in ("r3", "r4"):
        for addr_type in ADDR_TYPES:
            result = verify_rib(tgen, addr_type, dut, input_dict, protocol=protocol)
            assert result is True, "Testcase {} : Failed \n Error: {}".format(
                tc_name, result
            )

    write_test_footer(tc_name)

    # Uncomment next line for debugging
    # tgen.mininet_cli()


def test_add_and_remove_community_list_referenced_by_rmap_p0():
    """
    TC_51:
    Add and remove community-list referencec by policy match cluase
    and verifying it reflecting as intended
    """
    tgen = get_topogen()
    global bgp_convergence

    if bgp_convergence is not True:
        pytest.skip("skipped because of BGP Convergence failure")

    # test case name
    tc_name = inspect.stack()[0][3]
    write_test_header(tc_name)
    reset_config_on_routers(tgen)

    # Creating configuration from JSON
    # build_config_from_json(tgen, topo)

    # Create policy
    for addr_type in ADDR_TYPES:
        input_dict_5 = {
            "r1": {
                "policy": {
                    "policy-statement": [
                        statement(
                            "rm_r1_out_{}".format(addr_type),
                            entry(
                                10,
                                {},
                                {
                                    "large-community": {
                                        "set": large_communities(
                                            "1:1:1 1:2:3 2:1:1 2:2:2"
                                        )
                                    }
                                },
                            ),
                        )
                    ]
                }
            }
        }
        result = create_policy(tgen, input_dict_5)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    # Configure neighbor for policy
    input_dict_6 = {
        "r1": {
            "bgp": {
                "address_family": {
                    "ipv4": {
                        "unicast": {
                            "neighbor": {
                                "r3": {
                                    "dest_link": {
                                        "r1": {"export-policy": ["rm_r1_out_ipv4"]}
                                    }
                                }
                            }
                        }
                    },
                    "ipv6": {
                        "unicast": {
                            "neighbor": {
                                "r3": {
                                    "dest_link": {
                                        "r1": {"export-policy": ["rm_r1_out_ipv6"]}
                                    }
                                }
                            }
                        }
                    },
                }
            }
        }
    }

    result = create_router_bgp(tgen, topo, input_dict_6)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    for addr_type in ADDR_TYPES:
        # Create standard large commumity-list
        input_dict_1 = {
            "r3": {
                "policy": {
                    "large-community-list": [
                        large_community_list(
                            "rmap_lcomm_{}".format(addr_type), "1:1:1 1:2:3 2:1:1 2:2:2"
                        )
                    ]
                }
            }
        }
        result = create_policy(tgen, input_dict_1)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    # Verify BGP large community is created
    names = ["rmap_lcomm_{}".format(addr_type) for addr_type in ADDR_TYPES]
    result = verify_policy(tgen, {"r3": {"large-community-list": names}})
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    for addr_type in ADDR_TYPES:
        # Create policy
        members = {"list": "rmap_lcomm_" + addr_type, "match": "all-members"}
        input_dict_2 = {
            "r3": {
                "policy": {
                    "policy-statement": [
                        statement(
                            "rm_r3_in_{}".format(addr_type),
                            entry(10, {"large-community": members}),
                        )
                    ]
                }
            }
        }
        result = create_policy(tgen, input_dict_2)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    # Configure neighbor for policy
    input_dict_3 = {
        "r3": {
            "bgp": {
                "address_family": {
                    "ipv4": {
                        "unicast": {
                            "neighbor": {
                                "r1": {
                                    "dest_link": {
                                        "r3": {"import-policy": ["rm_r3_in_ipv4"]}
                                    }
                                }
                            }
                        }
                    },
                    "ipv6": {
                        "unicast": {
                            "neighbor": {
                                "r1": {
                                    "dest_link": {
                                        "r3": {"import-policy": ["rm_r3_in_ipv6"]}
                                    }
                                }
                            }
                        }
                    },
                }
            }
        }
    }
    result = create_router_bgp(tgen, topo, input_dict_3)

    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    sleep(5)
    # Verifying RIB routes
    dut = "r3"
    protocol = "bgp"
    input_dict = topo["routers"]
    for addr_type in ADDR_TYPES:
        result = verify_rib(tgen, addr_type, dut, input_dict, protocol=protocol)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    # Verify large-community-list
    dut = "r3"
    networks = {
        "ipv4": ["10.0.20.1/32", "10.0.20.2/32"],
        "ipv6": ["1::1/128", "1::2/128"],
    }
    input_dict_4 = {"largeCommunity": "1:1:1 1:2:3 2:1:1 2:2:2"}
    for addr_type in ADDR_TYPES:
        result = verify_bgp_community(
            tgen, addr_type, dut, networks[addr_type], input_dict_4
        )
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )
    write_test_footer(tc_name)

    # Uncomment next line for debugging
    # tgen.mininet_cli()


def test_multiple_match_statement_in_route_map_logical_ORed_p0():
    """
    TC_45:
    Test multiple match statements as part of a policy"s single
    sequence number. (Logical OR-ed of multiple match statements)
    """
    tgen = get_topogen()
    global bgp_convergence

    if bgp_convergence is not True:
        pytest.skip("skipped because of BGP Convergence failure")

    # test case name
    tc_name = inspect.stack()[0][3]
    write_test_header(tc_name)
    reset_config_on_routers(tgen)

    # Api call to advertise networks
    input_dict_nw1 = {
        "r1": {
            "bgp": {
                "address_family": {
                    "ipv4": {
                        "unicast": {"advertise_networks": [{"network": "10.0.30.1/32"}]}
                    },
                    "ipv6": {
                        "unicast": {"advertise_networks": [{"network": "1::1/128"}]}
                    },
                }
            }
        }
    }

    result = create_router_bgp(tgen, topo, input_dict_nw1)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    # Api call to advertise networks
    input_dict_nw2 = {
        "r1": {
            "bgp": {
                "address_family": {
                    "ipv4": {
                        "unicast": {"advertise_networks": [{"network": "20.0.30.1/32"}]}
                    },
                    "ipv6": {
                        "unicast": {"advertise_networks": [{"network": "2::1/128"}]}
                    },
                }
            }
        }
    }

    result = create_router_bgp(tgen, topo, input_dict_nw2)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    # Create ip prefix list
    input_dict_2 = {
        "r3": {
            "policy": {
                "prefix-list": [
                    prefix_list("pf_list_1_ipv4", "10.0.30.1/32"),
                    prefix_list("pf_list_1_ipv6", "1::1/128"),
                ]
            }
        }
    }
    result = create_policy(tgen, input_dict_2)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    # Create ip prefix list
    input_dict_2 = {
        "r3": {
            "policy": {
                "prefix-list": [
                    prefix_list("pf_list_2_ipv4", ("0.0.0.0/0", "orlonger")),
                    prefix_list("pf_list_2_ipv6", ("::/0", "orlonger")),
                ]
            }
        }
    }
    result = create_policy(tgen, input_dict_2)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    # A route is taken by the first entry that is true for it
    for addr_type in ADDR_TYPES:
        input_dict_3 = {
            "r3": {
                "policy": {
                    "policy-statement": [
                        statement(
                            "rmap_match_pf_1_{}".format(addr_type),
                            entry(
                                5,
                                {"prefix-list": "pf_list_1_{}".format(addr_type)},
                                {"local-preference": {"set": 150}},
                            ),
                            entry(
                                10,
                                {"prefix-list": "pf_list_2_{}".format(addr_type)},
                                {"local-preference": {"set": 200}},
                            ),
                        )
                    ]
                }
            }
        }
        result = create_policy(tgen, input_dict_3)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    # Configure neighbor for policy
    input_dict_6 = {
        "r3": {
            "bgp": {
                "address_family": {
                    "ipv4": {
                        "unicast": {
                            "neighbor": {
                                "r1": {
                                    "dest_link": {
                                        "r3": {
                                            "import-policy": ["rmap_match_pf_1_ipv4"]
                                        }
                                    }
                                }
                            }
                        }
                    },
                    "ipv6": {
                        "unicast": {
                            "neighbor": {
                                "r1": {
                                    "dest_link": {
                                        "r3": {
                                            "import-policy": ["rmap_match_pf_1_ipv6"]
                                        }
                                    }
                                }
                            }
                        }
                    },
                }
            }
        }
    }

    result = create_router_bgp(tgen, topo, input_dict_6)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    # Verifying RIB routes
    dut = "r3"
    protocol = "bgp"
    input_dict = topo["routers"]
    for addr_type in ADDR_TYPES:
        result = verify_rib(tgen, addr_type, dut, input_dict, protocol=protocol)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    # Verifying BGP set attributes
    dut = "r3"
    routes = {"ipv4": ["10.0.30.1/32"], "ipv6": ["1::1/128"]}
    for addr_type in ADDR_TYPES:
        result = verify_bgp_attributes(
            tgen,
            addr_type,
            dut,
            routes[addr_type],
            {"locPrf": 150},
        )
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    # Verifying BGP set attributes
    routes = {"ipv4": ["20.0.30.1/32"], "ipv6": ["2::1/128"]}
    for addr_type in ADDR_TYPES:
        result = verify_bgp_attributes(
            tgen, addr_type, dut, routes[addr_type], {"locPrf": 200}
        )
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    write_test_footer(tc_name)

    # Uncomment next line for debugging
    # tgen.mininet_cli()


def test_multiple_match_statement_in_route_map_logical_ANDed_p1():
    """
    TC_44:
    Test multiple match statements as part of a policy"s single
    sequence number. (Logical AND of multiple match statements)
    """
    tgen = get_topogen()
    global bgp_convergence

    if bgp_convergence is not True:
        pytest.skip("skipped because of BGP Convergence failure")

    # test case name
    tc_name = inspect.stack()[0][3]
    write_test_header(tc_name)
    reset_config_on_routers(tgen)

    # Create policy
    for addr_type in ADDR_TYPES:
        input_dict_5 = {
            "r1": {
                "policy": {
                    "policy-statement": [
                        statement(
                            "rm_r1_out_{}".format(addr_type),
                            entry(
                                10,
                                {},
                                {
                                    "large-community": {
                                        "set": large_communities(
                                            "1:1:1 1:2:3 2:1:1 2:2:2"
                                        )
                                    }
                                },
                            ),
                        )
                    ]
                }
            }
        }
        result = create_policy(tgen, input_dict_5)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    # Configure neighbor for policy
    for addr_type in ADDR_TYPES:
        input_dict_6 = {
            "r1": {
                "bgp": {
                    "address_family": {
                        addr_type: {
                            "unicast": {
                                "neighbor": {
                                    "r3": {
                                        "dest_link": {
                                            "r1": {
                                                "export-policy": [
                                                    "rm_r1_out_{}".format(addr_type)
                                                ]
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        result = create_router_bgp(tgen, topo, input_dict_6)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    # Create ip prefix list
    input_dict_2 = {
        "r3": {
            "policy": {
                "prefix-list": [
                    prefix_list("pf_list_1_ipv4", ("0.0.0.0/0", "orlonger")),
                    prefix_list("pf_list_1_ipv6", ("::/0", "orlonger")),
                ]
            }
        }
    }
    result = create_policy(tgen, input_dict_2)

    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    for addr_type in ADDR_TYPES:
        # Create standard large commumity-list
        input_dict_1 = {
            "r3": {
                "policy": {
                    "large-community-list": [
                        large_community_list(
                            "rmap_lcomm_{}".format(addr_type), "1:1:1 1:2:3 2:1:1 2:2:2"
                        )
                    ]
                }
            }
        }
        result = create_policy(tgen, input_dict_1)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    # Verify BGP large community is created
    names = ["rmap_lcomm_{}".format(addr_type) for addr_type in ADDR_TYPES]
    result = verify_policy(tgen, {"r3": {"large-community-list": names}})
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    # Create policy
    for addr_type in ADDR_TYPES:
        input_dict_3 = {
            "r3": {
                "policy": {
                    "policy-statement": [
                        statement(
                            "rmap_match_pf_1_{}".format(addr_type),
                            entry(
                                5,
                                {"prefix-list": "pf_list_1_{}".format(addr_type)},
                                {"local-preference": {"set": 150}},
                            ),
                        )
                    ]
                }
            }
        }
        result = create_policy(tgen, input_dict_3)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    for addr_type in ADDR_TYPES:
        # Create policy
        members = {"list": "rmap_lcomm_" + addr_type, "match": "all-members"}
        input_dict_3 = {
            "r3": {
                "policy": {
                    "policy-statement": [
                        statement(
                            "rmap_match_pf_1_{}".format(addr_type),
                            entry(
                                5,
                                {
                                    "prefix-list": "pf_list_1_{}".format(addr_type),
                                    "large-community": members,
                                },
                                {"local-preference": {"set": 150}},
                            ),
                        )
                    ]
                }
            }
        }
        result = create_policy(tgen, input_dict_3)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )
    # Configure neighbor for policy
    for addr_type in ADDR_TYPES:
        input_dict_4 = {
            "r3": {
                "bgp": {
                    "address_family": {
                        addr_type: {
                            "unicast": {
                                "neighbor": {
                                    "r1": {
                                        "dest_link": {
                                            "r3": {
                                                "import-policy": [
                                                    "rmap_match_pf_1_{}".format(
                                                        addr_type
                                                    )
                                                ]
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        result = create_router_bgp(tgen, topo, input_dict_4)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )
    # sleep(10)
    # Verifying RIB routes
    dut = "r3"
    protocol = "bgp"
    input_dict = topo["routers"]
    for addr_type in ADDR_TYPES:
        result = verify_rib(tgen, addr_type, dut, input_dict, protocol=protocol)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    # Verifying BGP set attributes
    dut = "r3"
    routes = {
        "ipv4": ["10.0.20.1/32", "10.0.20.2/32"],
        "ipv6": ["1::1/128", "1::2/128"],
    }
    for addr_type in ADDR_TYPES:
        result = verify_bgp_attributes(
            tgen, addr_type, dut, routes[addr_type], {"locPrf": 150}
        )
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    write_test_footer(tc_name)

    # Uncomment next line for debugging
    # tgen.mininet_cli()


def test_add_remove_rmap_to_specific_neighbor_p0():
    """
    TC_41:
    Test add/remove policies to specific neighbor and see if
    it takes effect as intended
    """
    tgen = get_topogen()
    global bgp_convergence

    if bgp_convergence is not True:
        pytest.skip("skipped because of BGP Convergence failure")

    # test case name
    tc_name = inspect.stack()[0][3]
    write_test_header(tc_name)
    reset_config_on_routers(tgen)

    # Create ip prefix list
    input_dict_2 = {
        "r3": {
            "policy": {
                "prefix-list": [
                    prefix_list("pf_list_1_ipv4"),
                    prefix_list("pf_list_1_ipv6"),
                ]
            }
        }
    }
    result = create_policy(tgen, input_dict_2)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    # Create policy
    for addr_type in ADDR_TYPES:
        input_dict_3 = {
            "r3": {
                "policy": {
                    "policy-statement": [
                        statement(
                            "rmap_match_pf_1_{}".format(addr_type),
                            entry(
                                5,
                                {"prefix-list": "pf_list_1_{}".format(addr_type)},
                                {"local-preference": {"set": 150}},
                            ),
                        )
                    ]
                }
            }
        }
        result = create_policy(tgen, input_dict_3)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    # Configure neighbor for policy
    input_dict_4 = {
        "r3": {
            "bgp": {
                "address_family": {
                    "ipv4": {
                        "unicast": {
                            "neighbor": {
                                "r1": {
                                    "dest_link": {
                                        "r3": {
                                            "import-policy": ["rmap_match_pf_1_ipv4"]
                                        }
                                    }
                                }
                            }
                        }
                    },
                    "ipv6": {
                        "unicast": {
                            "neighbor": {
                                "r1": {
                                    "dest_link": {
                                        "r3": {
                                            "import-policy": ["rmap_match_pf_1_ipv6"]
                                        }
                                    }
                                }
                            }
                        }
                    },
                }
            }
        }
    }

    result = create_router_bgp(tgen, topo, input_dict_4)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    # Verifying RIB routes
    dut = "r3"
    protocol = "bgp"
    input_dict = topo["routers"]
    for addr_type in ADDR_TYPES:
        result = verify_rib(
            tgen, addr_type, dut, input_dict, protocol=protocol, expected=False
        )
        assert result is not True, (
            "Testcase {} : Failed \n "
            "Expected: Routes should not be present in {} FIB \n "
            "Found: {}".format(tc_name, dut, result)
        )

    # Remove applied rmap from neighbor
    input_dict_4 = {
        "r3": {
            "bgp": {
                "address_family": {
                    "ipv4": {
                        "unicast": {
                            "neighbor": {
                                "r1": {"dest_link": {"r3": {"import-policy": []}}}
                            }
                        }
                    },
                    "ipv6": {
                        "unicast": {
                            "neighbor": {
                                "r1": {"dest_link": {"r3": {"import-policy": []}}}
                            }
                        }
                    },
                }
            }
        }
    }

    result = create_router_bgp(tgen, topo, input_dict_4)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    # Verifying RIB routes
    dut = "r3"
    protocol = "bgp"
    input_dict = topo["routers"]
    for addr_type in ADDR_TYPES:
        result = verify_rib(tgen, addr_type, dut, input_dict, protocol=protocol)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    write_test_footer(tc_name)

    # Uncomment next line for debugging
    # tgen.mininet_cli()


def test_clear_bgp_and_flap_interface_to_verify_rmap_properties_p0():
    """
    TC_56:
    Test clear BGP sessions and interface flaps to see if
    policy properties are intact.
    """
    tgen = get_topogen()
    global bgp_convergence

    if bgp_convergence is not True:
        pytest.skip("skipped because of BGP Convergence failure")

    # test case name
    tc_name = inspect.stack()[0][3]
    write_test_header(tc_name)
    reset_config_on_routers(tgen)

    # Create ip prefix list
    input_dict_2 = {
        "r3": {
            "policy": {
                "prefix-list": [
                    prefix_list("pf_list_1_ipv4", ("0.0.0.0/0", "orlonger")),
                    prefix_list("pf_list_1_ipv6", ("::/0", "orlonger")),
                ]
            }
        }
    }
    result = create_policy(tgen, input_dict_2)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    # Create policy
    for addr_type in ADDR_TYPES:
        input_dict_3 = {
            "r3": {
                "policy": {
                    "policy-statement": [
                        statement(
                            "rmap_match_pf_1_{}".format(addr_type),
                            entry(
                                5,
                                {"prefix-list": "pf_list_1_{}".format(addr_type)},
                                {"local-preference": {"set": 150}, "weight": 100},
                            ),
                        )
                    ]
                }
            }
        }
        result = create_policy(tgen, input_dict_3)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    # Configure neighbor for policy
    input_dict_4 = {
        "r3": {
            "bgp": {
                "address_family": {
                    "ipv4": {
                        "unicast": {
                            "neighbor": {
                                "r1": {
                                    "dest_link": {
                                        "r3": {
                                            "import-policy": ["rmap_match_pf_1_ipv4"]
                                        }
                                    }
                                }
                            }
                        }
                    },
                    "ipv6": {
                        "unicast": {
                            "neighbor": {
                                "r1": {
                                    "dest_link": {
                                        "r3": {
                                            "import-policy": ["rmap_match_pf_1_ipv6"]
                                        }
                                    }
                                }
                            }
                        }
                    },
                }
            }
        }
    }

    result = create_router_bgp(tgen, topo, input_dict_4)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    # Verifying RIB routes
    dut = "r3"
    protocol = "bgp"
    input_dict = topo["routers"]
    for addr_type in ADDR_TYPES:
        result = verify_rib(tgen, addr_type, dut, input_dict, protocol=protocol)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    # Verifying BGP set attributes
    dut = "r3"
    routes = {
        "ipv4": ["10.0.20.1/32", "10.0.20.2/32"],
        "ipv6": ["1::1/128", "1::2/128"],
    }
    for addr_type in ADDR_TYPES:
        result = verify_bgp_attributes(
            tgen, addr_type, dut, routes[addr_type], {"locPrf": 150, "weight": 100}
        )
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    # clear bgp, so config changes would be reflected
    dut = "r3"
    result = clear_bgp_and_verify(tgen, topo, dut)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    # Verifying RIB routes
    dut = "r3"
    protocol = "bgp"
    input_dict = topo["routers"]
    for addr_type in ADDR_TYPES:
        result = verify_rib(tgen, addr_type, dut, input_dict, protocol=protocol)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    # Verifying BGP set attributes
    dut = "r3"
    routes = {
        "ipv4": ["10.0.20.1/32", "10.0.20.2/32"],
        "ipv6": ["1::1/128", "1::2/128"],
    }
    for addr_type in ADDR_TYPES:
        result = verify_bgp_attributes(
            tgen, addr_type, dut, routes[addr_type], {"locPrf": 150, "weight": 100}
        )
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    # Flap interface to see if policy properties are intact
    # Shutdown interface
    dut = "r3"
    intf = "r3-r1-eth0"
    shutdown_bringup_interface(tgen, dut, intf, False)

    sleep(5)

    # Bringup interface
    dut = "r3"
    intf = "r3-r1-eth0"
    shutdown_bringup_interface(tgen, dut, intf, True)

    # Verify BGP convergence once interface is up
    result = verify_bgp_convergence(tgen, topo)
    assert result is True, "setup_module :Failed \n Error:" " {}".format(result)

    # Verifying RIB routes
    dut = "r3"
    protocol = "bgp"
    input_dict = topo["routers"]
    for addr_type in ADDR_TYPES:
        result = verify_rib(tgen, addr_type, dut, input_dict, protocol=protocol)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    # Verifying BGP set attributes
    dut = "r3"
    routes = {
        "ipv4": ["10.0.20.1/32", "10.0.20.2/32"],
        "ipv6": ["1::1/128", "1::2/128"],
    }
    for addr_type in ADDR_TYPES:
        result = verify_bgp_attributes(
            tgen, addr_type, dut, routes[addr_type], {"locPrf": 150, "weight": 100}
        )
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    write_test_footer(tc_name)

    # Uncomment next line for debugging
    # tgen.mininet_cli()


def test_rmap_without_match_and_set_clause_p0():
    """
    TC_46:
    Verify if a blank sequence number can be create(without any
    match/set clause) and check if it allows all the traffic/prefixes
    """
    tgen = get_topogen()
    global bgp_convergence

    if bgp_convergence is not True:
        pytest.skip("skipped because of BGP Convergence failure")

    # test case name
    tc_name = inspect.stack()[0][3]
    write_test_header(tc_name)
    reset_config_on_routers(tgen)

    # Create policy
    for addr_type in ADDR_TYPES:
        input_dict_3 = {
            "r3": {
                "policy": {
                    "policy-statement": [
                        statement(
                            "rmap_no_match_set_1_{}".format(addr_type), entry(5, {})
                        ),
                        statement(
                            "rmap_no_match_set_2_{}".format(addr_type),
                            entry(5, {}, "reject"),
                        ),
                    ]
                }
            }
        }
        result = create_policy(tgen, input_dict_3)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    # Configure neighbor for policy
    input_dict_4 = {
        "r3": {
            "bgp": {
                "address_family": {
                    "ipv4": {
                        "unicast": {
                            "neighbor": {
                                "r1": {
                                    "dest_link": {
                                        "r3": {
                                            "import-policy": [
                                                "rmap_no_match_set_1_ipv4"
                                            ]
                                        }
                                    }
                                },
                                "r4": {
                                    "dest_link": {
                                        "r3": {
                                            "export-policy": [
                                                "rmap_no_match_set_2_ipv4"
                                            ]
                                        }
                                    }
                                },
                            }
                        }
                    },
                    "ipv6": {
                        "unicast": {
                            "neighbor": {
                                "r1": {
                                    "dest_link": {
                                        "r3": {
                                            "import-policy": [
                                                "rmap_no_match_set_1_ipv6"
                                            ]
                                        }
                                    }
                                },
                                "r4": {
                                    "dest_link": {
                                        "r3": {
                                            "export-policy": [
                                                "rmap_no_match_set_2_ipv6"
                                            ]
                                        }
                                    }
                                },
                            }
                        }
                    },
                }
            }
        }
    }

    result = create_router_bgp(tgen, topo, input_dict_4)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    # Verifying RIB routes
    dut = "r3"
    protocol = "bgp"
    input_dict = topo["routers"]
    for addr_type in ADDR_TYPES:
        result = verify_rib(tgen, addr_type, dut, input_dict, protocol=protocol)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    # Verifying RIB routes
    dut = "r4"
    protocol = "bgp"
    for addr_type in ADDR_TYPES:
        result = verify_rib(
            tgen, addr_type, dut, input_dict, protocol=protocol, expected=False
        )
        assert result is not True, (
            "Testcase {} : Failed \n "
            "Expected: Routes should not be present in {} FIB \n "
            "Found: {}".format(tc_name, dut, result)
        )

    write_test_footer(tc_name)
    # Uncomment next line for debugging
    # tgen.mininet_cli()


def test_set_localpref_weight_to_ebgp_and_med_to_ibgp_peers_p0():
    """
    TC_48:
    A policy that sets the local preference or the weight is refused
    towards an eBGP peer, one that sets the metric is taken from an iBGP peer
    """
    tgen = get_topogen()
    global bgp_convergence

    if bgp_convergence is not True:
        pytest.skip("skipped because of BGP Convergence failure")

    # test case name
    tc_name = inspect.stack()[0][3]
    write_test_header(tc_name)
    reset_config_on_routers(tgen)

    # Create ip prefix list
    input_dict_2 = {
        "r3": {
            "policy": {
                "prefix-list": [
                    prefix_list("pf_list_1_ipv4", ("0.0.0.0/0", "orlonger")),
                    prefix_list("pf_list_1_ipv6", ("::/0", "orlonger")),
                ]
            }
        }
    }
    result = create_policy(tgen, input_dict_2)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    # Create policy
    for addr_type in ADDR_TYPES:
        input_dict_3 = {
            "r3": {
                "policy": {
                    "policy-statement": [
                        statement(
                            "rmap_match_pf_1_{}".format(addr_type),
                            entry(
                                10,
                                {"prefix-list": "pf_list_1_{}".format(addr_type)},
                                {"metric": {"set": 50}},
                            ),
                        ),
                        statement(
                            "rmap_match_pf_2_{}".format(addr_type),
                            entry(
                                10,
                                {"prefix-list": "pf_list_1_{}".format(addr_type)},
                                {"local-preference": {"set": 150}},
                            ),
                        ),
                        statement(
                            "rmap_match_pf_3_{}".format(addr_type),
                            entry(
                                10,
                                {"prefix-list": "pf_list_1_{}".format(addr_type)},
                                {"weight": 1000},
                            ),
                        ),
                    ]
                }
            }
        }
        result = create_policy(tgen, input_dict_3)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    # Configure neighbor for policy
    input_dict_4 = {
        "r3": {
            "bgp": {
                "address_family": {
                    "ipv4": {
                        "unicast": {
                            "neighbor": {
                                "r1": {
                                    "dest_link": {
                                        "r3": {
                                            "import-policy": ["rmap_match_pf_1_ipv4"]
                                        }
                                    }
                                },
                            }
                        }
                    },
                    "ipv6": {
                        "unicast": {
                            "neighbor": {
                                "r1": {
                                    "dest_link": {
                                        "r3": {
                                            "import-policy": ["rmap_match_pf_1_ipv6"]
                                        }
                                    }
                                },
                            }
                        }
                    },
                }
            }
        }
    }

    result = create_router_bgp(tgen, topo, input_dict_4)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    # Verifying RIB routes
    dut = "r3"
    protocol = "bgp"
    input_dict = topo["routers"]
    for addr_type in ADDR_TYPES:
        result = verify_rib(tgen, addr_type, dut, input_dict, protocol=protocol)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    # Verifying BGP set attributes
    dut = "r3"
    routes = {
        "ipv4": ["10.0.20.1/32", "10.0.20.2/32"],
        "ipv6": ["1::1/128", "1::2/128"],
    }
    for addr_type in ADDR_TYPES:
        result = verify_bgp_attributes(
            tgen, addr_type, dut, routes[addr_type], {"metric": 50}
        )
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    # The attributes stay on this router, so no export to these peers takes them
    for peer, name in (("r4", "rmap_match_pf_2"), ("r5", "rmap_match_pf_3")):
        for addr_type in ADDR_TYPES:
            bound = {"export-policy": ["{}_{}".format(name, addr_type)]}
            neighbor = {peer: {"dest_link": {"r3": bound}}}
            input_dict_5 = {
                "r3": {
                    "bgp": {
                        "address_family": {
                            addr_type: {"unicast": {"neighbor": neighbor}}
                        }
                    }
                }
            }
            result = create_router_bgp(tgen, topo, input_dict_5)
            assert result is not True, "Testcase {} : Failed \n Error: {}".format(
                tc_name, "{} is bound to {}".format(bound, peer)
            )

    # Verifying RIB routes
    for dut in ("r4", "r5"):
        for addr_type in ADDR_TYPES:
            result = verify_rib(tgen, addr_type, dut, input_dict, protocol=protocol)
            assert result is True, "Testcase {} : Failed \n Error: {}".format(
                tc_name, result
            )

    write_test_footer(tc_name)

    # Uncomment next line for debugging
    # tgen.mininet_cli()


def test_multiple_set_on_single_sequence_in_rmap_p0():
    """
    TC_43:
    Test multiple set statements as part of a policy"s
    single sequence number.
    """
    tgen = get_topogen()
    global bgp_convergence

    if bgp_convergence is not True:
        pytest.skip("skipped because of BGP Convergence failure")

    # test case name
    tc_name = inspect.stack()[0][3]
    write_test_header(tc_name)
    reset_config_on_routers(tgen)

    # Create ip prefix list
    input_dict_2 = {
        "r3": {
            "policy": {
                "prefix-list": [
                    prefix_list("pf_list_1_ipv4", ("0.0.0.0/0", "orlonger")),
                    prefix_list("pf_list_1_ipv6", ("::/0", "orlonger")),
                ]
            }
        }
    }
    result = create_policy(tgen, input_dict_2)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    # Create policy
    for addr_type in ADDR_TYPES:
        input_dict_3 = {
            "r3": {
                "policy": {
                    "policy-statement": [
                        statement(
                            "rmap_match_pf_1_{}".format(addr_type),
                            entry(
                                10,
                                {"prefix-list": "pf_list_1_{}".format(addr_type)},
                                {
                                    "local-preference": {"set": 150},
                                    "weight": 100,
                                    "metric": {"set": 50},
                                },
                            ),
                        )
                    ]
                }
            }
        }
        result = create_policy(tgen, input_dict_3)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    # Configure neighbor for policy
    input_dict_4 = {
        "r3": {
            "bgp": {
                "address_family": {
                    "ipv4": {
                        "unicast": {
                            "neighbor": {
                                "r1": {
                                    "dest_link": {
                                        "r3": {
                                            "import-policy": ["rmap_match_pf_1_ipv4"]
                                        }
                                    }
                                }
                            }
                        }
                    },
                    "ipv6": {
                        "unicast": {
                            "neighbor": {
                                "r1": {
                                    "dest_link": {
                                        "r3": {
                                            "import-policy": ["rmap_match_pf_1_ipv6"]
                                        }
                                    }
                                }
                            }
                        }
                    },
                }
            }
        }
    }
    result = create_router_bgp(tgen, topo, input_dict_4)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    # Verifying RIB routes
    dut = "r3"
    protocol = "bgp"
    input_dict = topo["routers"]
    for addr_type in ADDR_TYPES:
        result = verify_rib(tgen, addr_type, dut, input_dict, protocol=protocol)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    # Verifying BGP set attributes
    dut = "r3"
    routes = {
        "ipv4": ["10.0.20.1/32", "10.0.20.2/32"],
        "ipv6": ["1::1/128", "1::2/128"],
    }

    for addr_type in ADDR_TYPES:
        result = verify_bgp_attributes(
            tgen,
            addr_type,
            dut,
            routes[addr_type],
            {"locPrf": 150, "weight": 100, "metric": 50},
        )
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    write_test_footer(tc_name)

    # Uncomment next line for debugging
    # tgen.mininet_cli()


def test_route_maps_with_continue_clause_p0():
    """
    TC_54:
    A route that an entry has changed goes on to the next entry.
    """
    tgen = get_topogen()
    global bgp_convergence

    if bgp_convergence is not True:
        pytest.skip("skipped because of BGP Convergence failure")

    # test case name
    tc_name = inspect.stack()[0][3]
    write_test_header(tc_name)
    reset_config_on_routers(tgen)

    # Create ip prefix list
    input_dict_2 = {
        "r3": {
            "policy": {
                "prefix-list": [
                    prefix_list("pf_list_1_ipv4", ("0.0.0.0/0", "orlonger")),
                    prefix_list("pf_list_1_ipv6", ("::/0", "orlonger")),
                ]
            }
        }
    }
    result = create_policy(tgen, input_dict_2)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    # Create policy
    for addr_type in ADDR_TYPES:
        taken = {"prefix-list": "pf_list_1_{}".format(addr_type)}
        input_dict_3 = {
            "r3": {
                "policy": {
                    "policy-statement": [
                        statement(
                            "rmap_match_pf_1_{}".format(addr_type),
                            entry(
                                10,
                                taken,
                                {
                                    "type": "next-entry",
                                    "local-preference": {"set": 150},
                                },
                            ),
                            entry(30, taken, {"metric": {"set": 100}}),
                            entry(20, taken, {"metric": {"set": 200}}),
                        )
                    ]
                }
            }
        }
        result = create_policy(tgen, input_dict_3)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    # Configure neighbor for policy
    input_dict_4 = {
        "r3": {
            "bgp": {
                "address_family": {
                    "ipv4": {
                        "unicast": {
                            "neighbor": {
                                "r1": {
                                    "dest_link": {
                                        "r3": {
                                            "import-policy": ["rmap_match_pf_1_ipv4"]
                                        }
                                    }
                                }
                            }
                        }
                    },
                    "ipv6": {
                        "unicast": {
                            "neighbor": {
                                "r1": {
                                    "dest_link": {
                                        "r3": {
                                            "import-policy": ["rmap_match_pf_1_ipv6"]
                                        }
                                    }
                                }
                            }
                        }
                    },
                }
            }
        }
    }
    result = create_router_bgp(tgen, topo, input_dict_4)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    # Verifying RIB routes
    dut = "r3"
    protocol = "bgp"
    input_dict = topo["routers"]
    for addr_type in ADDR_TYPES:
        result = verify_rib(tgen, addr_type, dut, input_dict, protocol=protocol)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    # Verifying BGP set attributes
    dut = "r3"
    routes = {
        "ipv4": ["10.0.20.1/32", "10.0.20.2/32"],
        "ipv6": ["1::1/128", "1::2/128"],
    }
    for addr_type in ADDR_TYPES:
        result = verify_bgp_attributes(
            tgen,
            addr_type,
            dut,
            routes[addr_type],
            {"locPrf": 150, "metric": 100},
        )
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    write_test_footer(tc_name)

    # Uncomment next line for debugging
    # tgen.mininet_cli()


def test_route_maps_with_goto_clause_p0():
    """
    TC_55:
    Verify policies goto clause functionality.
    """
    tgen = get_topogen()
    global bgp_convergence

    if bgp_convergence is not True:
        pytest.skip("skipped because of BGP Convergence failure")

    # test case name
    tc_name = inspect.stack()[0][3]
    write_test_header(tc_name)
    reset_config_on_routers(tgen)

    # Create ip prefix list
    input_dict_2 = {
        "r3": {
            "policy": {
                "prefix-list": [
                    prefix_list("pf_list_1_ipv4", ("0.0.0.0/0", "orlonger")),
                    prefix_list("pf_list_1_ipv6", ("::/0", "orlonger")),
                ]
            }
        }
    }
    result = create_policy(tgen, input_dict_2)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    # Create policy
    for addr_type in ADDR_TYPES:
        taken = {"prefix-list": "pf_list_1_{}".format(addr_type)}
        input_dict_3 = {
            "r3": {
                "policy": {
                    "policy-statement": [
                        statement(
                            "rmap_match_pf_1_{}".format(addr_type),
                            entry(10, taken, "next-entry"),
                            entry(30, taken, {"metric": {"set": 200}}),
                            entry(20, taken, {"metric": {"set": 100}}),
                        )
                    ]
                }
            }
        }
        result = create_policy(tgen, input_dict_3)
        # tgen.mininet_cli()
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    # Configure neighbor for policy
    input_dict_4 = {
        "r3": {
            "bgp": {
                "address_family": {
                    "ipv4": {
                        "unicast": {
                            "neighbor": {
                                "r1": {
                                    "dest_link": {
                                        "r3": {
                                            "import-policy": ["rmap_match_pf_1_ipv4"]
                                        }
                                    }
                                }
                            }
                        }
                    },
                    "ipv6": {
                        "unicast": {
                            "neighbor": {
                                "r1": {
                                    "dest_link": {
                                        "r3": {
                                            "import-policy": ["rmap_match_pf_1_ipv6"]
                                        }
                                    }
                                }
                            }
                        }
                    },
                }
            }
        }
    }
    result = create_router_bgp(tgen, topo, input_dict_4)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    # Verifying RIB routes
    dut = "r3"
    protocol = "bgp"
    input_dict = topo["routers"]
    for addr_type in ADDR_TYPES:
        result = verify_rib(tgen, addr_type, dut, input_dict, protocol=protocol)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    # Verifying BGP set attributes
    dut = "r3"
    routes = {
        "ipv4": ["10.0.20.1/32", "10.0.20.2/32"],
        "ipv6": ["1::1/128", "1::2/128"],
    }
    for addr_type in ADDR_TYPES:
        result = verify_bgp_attributes(
            tgen,
            addr_type,
            dut,
            routes[addr_type],
            {"metric": 200},
        )
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    write_test_footer(tc_name)

    # Uncomment next line for debugging
    # tgen.mininet_cli()


def test_route_maps_with_call_clause_p0():
    """
    TC_53:
    Verify policies call clause functionality.
    """
    tgen = get_topogen()
    global bgp_convergence

    if bgp_convergence is not True:
        pytest.skip("skipped because of BGP Convergence failure")

    # test case name
    tc_name = inspect.stack()[0][3]
    write_test_header(tc_name)
    reset_config_on_routers(tgen)

    # Create ip prefix list
    input_dict_2 = {
        "r3": {
            "policy": {
                "prefix-list": [
                    prefix_list("pf_list_1_ipv4", ("0.0.0.0/0", "orlonger")),
                    prefix_list("pf_list_1_ipv6", ("::/0", "orlonger")),
                ]
            }
        }
    }
    result = create_policy(tgen, input_dict_2)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    # Create policy
    for addr_type in ADDR_TYPES:
        taken = {"prefix-list": "pf_list_1_{}".format(addr_type)}
        called = "rmap_match_pf_2_{}".format(addr_type)
        input_dict_3 = {
            "r3": {
                "policy": {
                    "policy-statement": [
                        statement(
                            "rmap_match_pf_1_{}".format(addr_type),
                            entry(
                                10,
                                {**taken, "policy": called},
                                {"local-preference": {"set": 150}},
                            ),
                        ),
                        statement(called, entry(10, taken, {"metric": {"set": 200}})),
                    ]
                }
            }
        }
        result = create_policy(tgen, input_dict_3)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    # Configure neighbor for policy
    input_dict_4 = {
        "r3": {
            "bgp": {
                "address_family": {
                    "ipv4": {
                        "unicast": {
                            "neighbor": {
                                "r1": {
                                    "dest_link": {
                                        "r3": {
                                            "import-policy": ["rmap_match_pf_1_ipv4"]
                                        }
                                    }
                                }
                            }
                        }
                    },
                    "ipv6": {
                        "unicast": {
                            "neighbor": {
                                "r1": {
                                    "dest_link": {
                                        "r3": {
                                            "import-policy": ["rmap_match_pf_1_ipv6"]
                                        }
                                    }
                                }
                            }
                        }
                    },
                }
            }
        }
    }
    result = create_router_bgp(tgen, topo, input_dict_4)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    # Verifying RIB routes
    dut = "r3"
    protocol = "bgp"
    input_dict = topo["routers"]
    for addr_type in ADDR_TYPES:
        result = verify_rib(tgen, addr_type, dut, input_dict, protocol=protocol)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    # Verifying BGP set attributes
    dut = "r3"
    routes = {
        "ipv4": ["10.0.20.1/32", "10.0.20.2/32"],
        "ipv6": ["1::1/128", "1::2/128"],
    }
    for addr_type in ADDR_TYPES:
        result = verify_bgp_attributes(
            tgen, addr_type, dut, routes[addr_type], {"locPrf": 150}
        )
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    for addr_type in ADDR_TYPES:
        result = verify_bgp_attributes(
            tgen, addr_type, dut, routes[addr_type], {"metric": 200}
        )
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    write_test_footer(tc_name)

    # Uncomment next line for debugging
    # tgen.mininet_cli()


def test_create_rmap_match_prefix_list_to_deny_in_and_outbound_prefixes_p0():
    """
    TC_58:
    Create policy deny inbound and outbound prefixes on
    match prefix list and set criteria on match
    """
    tgen = get_topogen()
    global bgp_convergence

    if bgp_convergence is not True:
        pytest.skip("skipped because of BGP Convergence failure")

    # test case name
    tc_name = inspect.stack()[0][3]
    write_test_header(tc_name)
    reset_config_on_routers(tgen)

    # Create ip prefix list
    input_dict_2 = {
        "r3": {
            "policy": {
                "prefix-list": [
                    prefix_list("pf_list_1_ipv4", ("0.0.0.0/0", "orlonger")),
                    prefix_list("pf_list_1_ipv6", ("::/0", "orlonger")),
                ]
            }
        }
    }
    result = create_policy(tgen, input_dict_2)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    # Create policy
    for addr_type in ADDR_TYPES:
        input_dict_3 = {
            "r3": {
                "policy": {
                    "policy-statement": [
                        statement(
                            "rmap_match_pf_1_{}".format(addr_type),
                            entry(
                                10,
                                {"prefix-list": "pf_list_1_{}".format(addr_type)},
                                "reject",
                            ),
                        ),
                        statement(
                            "rmap_match_pf_2_{}".format(addr_type),
                            entry(
                                10,
                                {"prefix-list": "pf_list_1_{}".format(addr_type)},
                                "reject",
                            ),
                        ),
                    ]
                }
            }
        }
        result = create_policy(tgen, input_dict_3)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    # Configure neighbor for policy
    input_dict_4 = {
        "r3": {
            "bgp": {
                "address_family": {
                    "ipv4": {
                        "unicast": {
                            "neighbor": {
                                "r1": {
                                    "dest_link": {
                                        "r3": {
                                            "import-policy": ["rmap_match_pf_1_ipv4"]
                                        }
                                    }
                                },
                                "r4": {
                                    "dest_link": {
                                        "r3": {
                                            "export-policy": ["rmap_match_pf_2_ipv6"]
                                        }
                                    }
                                },
                            }
                        }
                    },
                    "ipv6": {
                        "unicast": {
                            "neighbor": {
                                "r1": {
                                    "dest_link": {
                                        "r3": {
                                            "import-policy": ["rmap_match_pf_1_ipv4"]
                                        }
                                    }
                                },
                                "r4": {
                                    "dest_link": {
                                        "r3": {
                                            "export-policy": ["rmap_match_pf_2_ipv6"]
                                        }
                                    }
                                },
                            }
                        }
                    },
                }
            }
        }
    }
    result = create_router_bgp(tgen, topo, input_dict_4)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    # Verifying RIB routes
    dut = "r3"
    protocol = "bgp"
    input_dict = topo["routers"]
    for addr_type in ADDR_TYPES:
        result = verify_rib(
            tgen, addr_type, dut, input_dict, protocol=protocol, expected=False
        )
        assert result is not True, (
            "Testcase {} : Failed \n "
            "Expected: Routes should not be present in {} FIB \n "
            "Found: {}".format(tc_name, dut, result)
        )

    # Verifying RIB routes
    dut = "r4"
    protocol = "bgp"
    for addr_type in ADDR_TYPES:
        result = verify_rib(
            tgen, addr_type, dut, input_dict, protocol=protocol, expected=False
        )
        assert result is not True, (
            "Testcase {} : Failed \n "
            "Expected: Routes should not be present in {} FIB \n "
            "Found: {}".format(tc_name, dut, result)
        )

    write_test_footer(tc_name)

    # Uncomment next line for debugging
    # tgen.mininet_cli()


def test_create_rmap_to_match_tag_permit_inbound_prefixes_p0():
    """
    TC_59:
    Create policy to permit inbound prefixes with filter
    match tag and set criteria
    """
    tgen = get_topogen()
    global bgp_convergence

    if bgp_convergence is not True:
        pytest.skip("skipped because of BGP Convergence failure")

    # test case name
    tc_name = inspect.stack()[0][3]
    write_test_header(tc_name)
    reset_config_on_routers(tgen)

    for addr_type in ADDR_TYPES:
        # Create Static routes
        input_dict = {
            "r1": {
                "static_routes": [
                    {"network": NETWORK[addr_type], "next_hop": "Null0", "tag": 4001}
                ]
            }
        }

        result = create_static_routes(tgen, input_dict)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

        # Api call to redistribute static routes
        input_dict_1 = {
            "r1": {
                "bgp": {
                    "local_as": 100,
                    "address_family": {
                        "ipv4": {
                            "unicast": {
                                "redistribute": [
                                    {"redist_type": "static"},
                                    {"redist_type": "connected"},
                                ]
                            }
                        },
                        "ipv6": {
                            "unicast": {
                                "redistribute": [
                                    {"redist_type": "static"},
                                    {"redist_type": "connected"},
                                ]
                            }
                        },
                    },
                }
            }
        }

        result = create_router_bgp(tgen, topo, input_dict_1)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

        # Create policy
        input_dict_3 = {
            "r1": {
                "policy": {
                    "policy-statement": [
                        statement(
                            "rmap_match_tag_1_{}".format(addr_type),
                            entry(10, {"tag": 4001}),
                        )
                    ]
                }
            }
        }
        result = create_policy(tgen, input_dict_3)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    # Configure neighbor for policy
    input_dict_4 = {
        "r1": {
            "bgp": {
                "address_family": {
                    "ipv4": {
                        "unicast": {
                            "neighbor": {
                                "r3": {
                                    "dest_link": {
                                        "r1": {
                                            "export-policy": ["rmap_match_tag_1_ipv4"]
                                        }
                                    }
                                }
                            }
                        }
                    },
                    "ipv6": {
                        "unicast": {
                            "neighbor": {
                                "r3": {
                                    "dest_link": {
                                        "r1": {
                                            "export-policy": ["rmap_match_tag_1_ipv6"]
                                        }
                                    }
                                }
                            }
                        }
                    },
                }
            }
        }
    }
    result = create_router_bgp(tgen, topo, input_dict_4)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    # Verifying RIB routes
    dut = "r3"
    protocol = "bgp"

    for addr_type in ADDR_TYPES:
        input_dict = {
            "r1": {
                "static_routes": [
                    {"network": NETWORK[addr_type], "next_hop": "Null0", "tag": 4001}
                ]
            }
        }
        result = verify_rib(tgen, addr_type, dut, input_dict, protocol=protocol)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    write_test_footer(tc_name)

    # Uncomment next line for debugging
    # tgen.mininet_cli()


def test_create_rmap_to_match_tag_deny_outbound_prefixes_p0():
    """
    TC_60
    Create policy to deny outbound prefixes with filter match tag,
    and set criteria
    """
    tgen = get_topogen()
    global bgp_convergence

    if bgp_convergence is not True:
        pytest.skip("skipped because of BGP Convergence failure")

    # test case name
    tc_name = inspect.stack()[0][3]
    write_test_header(tc_name)
    reset_config_on_routers(tgen)

    for addr_type in ADDR_TYPES:
        # Create Static routes
        input_dict = {
            "r1": {
                "static_routes": [
                    {"network": NETWORK[addr_type], "next_hop": "Null0", "tag": 4001}
                ]
            }
        }

        result = create_static_routes(tgen, input_dict)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

        # Api call to redistribute static routes
        input_dict_1 = {
            "r1": {
                "bgp": {
                    "local_as": 100,
                    "address_family": {
                        "ipv4": {
                            "unicast": {
                                "redistribute": [
                                    {"redist_type": "static"},
                                    {"redist_type": "connected"},
                                ]
                            }
                        },
                        "ipv6": {
                            "unicast": {
                                "redistribute": [
                                    {"redist_type": "static"},
                                    {"redist_type": "connected"},
                                ]
                            }
                        },
                    },
                }
            }
        }

        result = create_router_bgp(tgen, topo, input_dict_1)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

        # Create policy
        input_dict_3 = {
            "r1": {
                "policy": {
                    "policy-statement": [
                        statement(
                            "rmap_match_tag_1_{}".format(addr_type),
                            entry(10, {"tag": 4001}, "reject"),
                        )
                    ]
                }
            }
        }
        result = create_policy(tgen, input_dict_3)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    # Configure neighbor for policy
    input_dict_4 = {
        "r1": {
            "bgp": {
                "address_family": {
                    "ipv4": {
                        "unicast": {
                            "neighbor": {
                                "r3": {
                                    "dest_link": {
                                        "r1": {
                                            "export-policy": ["rmap_match_tag_1_ipv4"]
                                        }
                                    }
                                }
                            }
                        }
                    },
                    "ipv6": {
                        "unicast": {
                            "neighbor": {
                                "r3": {
                                    "dest_link": {
                                        "r1": {
                                            "export-policy": ["rmap_match_tag_1_ipv6"]
                                        }
                                    }
                                }
                            }
                        }
                    },
                }
            }
        }
    }
    result = create_router_bgp(tgen, topo, input_dict_4)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    # Verifying RIB routes
    dut = "r3"
    protocol = "bgp"

    for addr_type in ADDR_TYPES:
        input_dict = {
            "r1": {
                "static_routes": [
                    {"network": NETWORK[addr_type], "next_hop": "Null0", "tag": 4001}
                ]
            }
        }
        result = verify_rib(
            tgen, addr_type, dut, input_dict, protocol=protocol, expected=False
        )
        assert result is not True, (
            "Testcase {} : Failed \n "
            "Expected: Routes should not be present in {} FIB \n "
            "Found: {}".format(tc_name, dut, result)
        )

    write_test_footer(tc_name)

    # Uncomment next line for debugging
    # tgen.mininet_cli()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
