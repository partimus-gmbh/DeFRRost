#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# Copyright (c) 2019 by VMware, Inc. ("VMware")
# Used Copyright (c) 2018 by Network Device Education Foundation,
# Inc. ("NetDEF") in this file.
#

"""
test_bgp_large_community_topo_1.py: Test BGP large community.

Following tests are covered:
1. Verify the standard large-community-lists can permit or deny
   large community attribute only in the correct canonical format.
2. Verify the expanded large-community-lists can permit or deny
   large community attribute both in the correct canonical format
   as well as REG_EX.
3. Verify that we can modify a large-community-list is in use,
   to add/remove attribute value and it takes immediate effect.
4. Verify that large community attribute gets advertised when
   policy is applied to a neighbor and cleared when policy
   is removed.
5. Verify that duplicate BGP Large Community values are NOT be transmitted.
6. Verify if we want to remove all the large-community attributes from a
   set of prefix we can set the value as NONE.
7. Redistribute connected and static routes in BGP process with a policy
   appending/removing L-comm attributes.
8. Verify if we want to remove specific large-community values from
   a set of prefix we can make use of DELETE operation based on L-comm list.
9. Verify that if community values are NOT be advertised to a specific
   neighbour, we negate send-community command.
   (Send-community all is enabled by default for all neighbors)
10. Verify that large-community lists can not be configured without providing
    specific L-community values(for match/delete operation in a policy).
11. Verify that Match_EXACT clause should pass only if all of the L-comm
    values configured (horizontally) in the community list is present in
    the prefix.  There must be no additional L-communities in the prefix.
12. Verify that Match_ALL clause should pass only if ALL of the L-comm values
    configured (horizontally) in the community list is present in the prefix.
    There could be additional L-communities in the prefix that are not present
    in the L-comm list.
13. Verify that Match_ANY clause should pass only if at-least any one L-comm
    value configured(vertically) in large-community list, is present in prefixes.
14. Verify large-community lists operation in a policy with match RegEx
    statements.
"""

import json
import os
import sys
import pytest
import time

# Save the Current Working Directory to find configuration files.
CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(os.path.join(CWD, "../lib/"))

# pylint: disable=C0413
# Import topogen and topotest helpers
# Import topoJson from lib, to create topology and initial configuration
from lib.topogen import Topogen, get_topogen

from lib.common_config import (
    start_topology,
    write_test_header,
    write_test_footer,
    reset_config_on_routers,
    verify_bgp_community,
    step,
    verify_policy,
    delete_policy,
    create_static_routes,
    check_address_types,
    required_linux_kernel_version,
    create_policy,
)
from lib.policy_statements import (
    communities,
    entry,
    large_communities,
    large_community_list,
    listed,
    regex_list,
    statement,
)
from lib.topolog import logger
from lib.bgp import verify_bgp_convergence, create_router_bgp, clear_bgp_and_verify
from lib.topojson import build_config_from_json


pytestmark = [
    pytest.mark.bgpd,
]


# Global variables
bgp_convergence = False

NETWORKS = {"ipv4": ["200.50.2.0/32"], "ipv6": ["1::1/128"]}


def setup_module(mod):
    """
    Sets up the pytest environment

    * `mod`: module name
    """

    # Required linux kernel version for this suite to run.
    result = required_linux_kernel_version("4.15")
    if result is not True:
        pytest.skip("Kernel requirements are not met")

    testsuite_run_time = time.asctime(time.localtime(time.time()))
    logger.info("Testsuite start time: {}".format(testsuite_run_time))
    logger.info("=" * 40)

    logger.info("Running setup_module to create topology")

    # This function initiates the topology build with Topogen...
    json_file = "{}/bgp_large_community_topo_2.json".format(CWD)
    tgen = Topogen(json_file, mod.__name__)
    global topo
    topo = tgen.json_topo
    # ... and here it calls Mininet initialization functions.

    # Starting topology, create tmp files which are loaded to routers
    #  to start daemons and then start routers
    start_topology(tgen)

    # Creating configuration from JSON
    build_config_from_json(tgen, topo)

    # Checking BGP convergence
    global bgp_convergence, ADDR_TYPES

    # Don"t run this test if we have any failure.
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    # Api call verify whether BGP is converged
    # Ipv4
    bgp_convergence = verify_bgp_convergence(tgen, topo)
    assert bgp_convergence is True, "setup_module :Failed \n Error:" " {}".format(
        bgp_convergence
    )
    ADDR_TYPES = check_address_types()

    logger.info("Running setup_module() done")


def teardown_module(mod):
    """
    Teardown the pytest environment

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
#
#   Testcases
#
#####################################################


def test_create_bgp_standard_large_community_list(request):
    """
    Create standard large-community-list and verify it can permit
    or deny large community attribute only in the correct canonical
    format.
    """

    tgen = get_topogen()
    tc_name = request.node.name
    write_test_header(tc_name)

    # Don"t run this test if we have any failure.
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    reset_config_on_routers(tgen)

    step("Create srtandard large community list")
    input_dict = {
        "r4": {
            "policy": {
                "large-community-list": [
                    large_community_list("LC_1_STD", "2:1:1 2:1:2 1:2:3"),
                    large_community_list("LC_2_STD", "3:1:1 3:1:2"),
                ]
            }
        }
    }
    result = create_policy(tgen, input_dict)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    step("Verify BGP large community is created")
    made = {"r4": {"large-community-list": ["LC_1_STD", "LC_2_STD"]}}
    result = verify_policy(tgen, made)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    step("Create srtandard large community list with in-correct values")
    input_dict = {
        "r4": {
            "policy": {
                "large-community-list": [large_community_list("LC_1_STD_ERR", "0:0:0")]
            }
        }
    }
    result = create_policy(tgen, input_dict)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    ## TODO should fail
    step("Verify BGP large community is created")
    made = {"r4": {"large-community-list": ["LC_1_STD_ERR"]}}
    result = verify_policy(tgen, made)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    write_test_footer(tc_name)


def test_create_bgp_expanded_large_community_list(request):
    """
    Create expanded large-community-list and verify it can permit
    or deny large community attribute both in the correct canonical
    format as well as REG_EX
    """

    tgen = get_topogen()
    tc_name = request.node.name
    write_test_header(tc_name)

    # Don"t run this test if we have any failure.
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    # Creating configuration from JSON
    reset_config_on_routers(tgen)

    step("Create expanded large community list")
    input_dict = {
        "r4": {
            "policy": {
                "large-community-regex-list": [
                    regex_list(
                        "large-community-regex-list",
                        "LC_1_EXP",
                        "1:1:200",
                        "1:2:.*",
                        "3:2:1",
                    )
                ]
            }
        }
    }
    result = create_policy(tgen, input_dict)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    step("Verify BGP large community is created")
    made = {"r4": {"large-community-regex-list": ["LC_1_EXP"]}}
    result = verify_policy(tgen, made)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    write_test_footer(tc_name)


def test_modify_large_community_lists_referenced_by_rmap(request):
    """
    This test is to verify that we can modify a large-community-list
    is in use, add/remove attribute value and it takes immediate effect.
    """

    tgen = get_topogen()
    tc_name = request.node.name
    write_test_header(tc_name)

    # Don"t run this test if we have any failure.
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    # Creating configuration from JSON
    reset_config_on_routers(tgen)

    step("Create standard large community list")
    input_dict_1 = {
        "r4": {
            "policy": {
                "large-community-list": [
                    large_community_list("LC_DEL", "1:2:1 1:3:1 2:1:1 2:2:2 3:3:3")
                ]
            }
        }
    }
    result = create_policy(tgen, input_dict_1)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    step("Create policy")
    input_dict_2 = {
        "r1": {
            "policy": {
                "policy-statement": [
                    statement(
                        "RM_R2_OUT",
                        entry(
                            10,
                            {},
                            {
                                "large-community": {
                                    "add": large_communities(
                                        "1:2:1 1:3:1 2:10:1 3:3:3 4:4:4 5:5:5"
                                    )
                                }
                            },
                        ),
                    )
                ]
            }
        },
        "r4": {
            "policy": {
                "policy-statement": [
                    statement(
                        "RM_R4_IN",
                        entry(
                            10, {}, {"large-community": {"remove": {"list": "LC_DEL"}}}
                        ),
                    )
                ]
            }
        },
    }
    result = create_policy(tgen, input_dict_2)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    step("Configure neighbor for policy and advertise networks")
    input_dict_3 = {
        "r1": {
            "bgp": {
                "address_family": {
                    "ipv4": {
                        "unicast": {
                            "advertise_networks": [{"network": "200.50.2.0/32"}],
                            "neighbor": {
                                "r2": {
                                    "dest_link": {
                                        "r1": {"export-policy": ["RM_R2_OUT"]}
                                    }
                                }
                            },
                        }
                    },
                    "ipv6": {
                        "unicast": {
                            "advertise_networks": [{"network": "1::1/128"}],
                            "neighbor": {
                                "r2": {
                                    "dest_link": {
                                        "r1": {"export-policy": ["RM_R2_OUT"]}
                                    }
                                }
                            },
                        }
                    },
                }
            }
        },
        "r4": {
            "bgp": {
                "address_family": {
                    "ipv4": {
                        "unicast": {
                            "neighbor": {
                                "r2": {
                                    "dest_link": {"r4": {"import-policy": ["RM_R4_IN"]}}
                                }
                            }
                        }
                    },
                    "ipv6": {
                        "unicast": {
                            "neighbor": {
                                "r2": {
                                    "dest_link": {"r4": {"import-policy": ["RM_R4_IN"]}}
                                }
                            }
                        }
                    },
                }
            }
        },
    }
    result = create_router_bgp(tgen, topo, input_dict_3)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    step("Verify Community-list")
    dut = "r4"
    input_dict_4 = {"largeCommunity": "2:10:1 4:4:4 5:5:5"}

    for adt in ADDR_TYPES:
        result = verify_bgp_community(tgen, adt, dut, NETWORKS[adt], input_dict_4)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    write_test_footer(tc_name)


def test_large_community_lists_with_rmap_apply_and_remove(request):
    """
    This test is to verify that large community attribute gets advertised when
    policy is applied to a neighbor and cleared when policy is removed
    """

    tgen = get_topogen()
    tc_name = request.node.name
    write_test_header(tc_name)

    # Don"t run this test if we have any failure.
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    # Creating configuration from JSON
    reset_config_on_routers(tgen)

    step("Create policy")
    input_dict_1 = {
        "r4": {
            "policy": {
                "policy-statement": [
                    statement(
                        "RM_LC1",
                        entry(
                            10,
                            {},
                            {
                                "large-community": {
                                    "add": large_communities(
                                        "200:200:1 200:200:10 200:200:20000"
                                    )
                                }
                            },
                        ),
                    )
                ]
            }
        }
    }
    result = create_policy(tgen, input_dict_1)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    step("Configure neighbor for policy and advertise networks")
    input_dict_2 = {
        "r1": {
            "bgp": {
                "address_family": {
                    "ipv4": {
                        "unicast": {
                            "advertise_networks": [{"network": "200.50.2.0/32"}]
                        }
                    },
                    "ipv6": {
                        "unicast": {"advertise_networks": [{"network": "1::1/128"}]}
                    },
                }
            }
        },
        "r4": {
            "bgp": {
                "address_family": {
                    "ipv4": {
                        "unicast": {
                            "neighbor": {
                                "r6": {
                                    "dest_link": {"r4": {"export-policy": ["RM_LC1"]}}
                                }
                            }
                        }
                    },
                    "ipv6": {
                        "unicast": {
                            "neighbor": {
                                "r6": {
                                    "dest_link": {"r4": {"export-policy": ["RM_LC1"]}}
                                }
                            }
                        }
                    },
                }
            }
        },
    }
    result = create_router_bgp(tgen, topo, input_dict_2)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    step("Verify large-community-list")
    dut = "r6"
    input_dict_4 = {"largeCommunity": "200:200:1 200:200:10 200:200:20000"}

    for adt in ADDR_TYPES:
        result = verify_bgp_community(tgen, adt, dut, NETWORKS[adt], input_dict_4)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    step("A policy that a neighbor names cannot be deleted")
    made = {"r4": {"policy-statement": ["RM_LC1"]}}
    result = delete_policy(tgen, made)
    assert result is not True, "Testcase {} : Failed \n Error: {}".format(
        tc_name, "RM_LC1 is deleted"
    )
    for adt in ADDR_TYPES:
        result = verify_bgp_community(tgen, adt, dut, NETWORKS[adt], input_dict_4)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    step("Take the policy off the neighbor and delete it")
    neighbor = {"r6": {"dest_link": {"r4": {"export-policy": []}}}}
    input_dict_3 = {
        "r4": {
            "bgp": {
                "address_family": {
                    adt: {"unicast": {"neighbor": neighbor}} for adt in ADDR_TYPES
                }
            }
        }
    }
    result = create_router_bgp(tgen, topo, input_dict_3)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    result = delete_policy(tgen, made)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    result = verify_policy(tgen, made, deleted=True)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    step("Verify large-community-list")
    for adt in ADDR_TYPES:
        result = verify_bgp_community(
            tgen, adt, dut, NETWORKS[adt], input_dict_4, expected=False
        )
        assert result is not True, (
            "Testcase {} : Failed \n "
            "largeCommunity is still present after deleting policy \n Error: {}".format(
                tc_name, result
            )
        )

    write_test_footer(tc_name)


def test_duplicate_large_community_list_attributes_not_transitive(request):
    """
    This test is to verify that duplicate BGP Large Community values
    are NOT be transmitted.
    """

    tgen = get_topogen()
    tc_name = request.node.name
    write_test_header(tc_name)

    # Don"t run this test if we have any failure.
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    # Creating configuration from JSON
    reset_config_on_routers(tgen)

    step("Create policy")
    input_dict_1 = {
        "r4": {
            "policy": {
                "policy-statement": [
                    statement(
                        "RM_R4_IN",
                        entry(
                            10,
                            {},
                            {
                                "large-community": {
                                    "add": large_communities(
                                        "0:0:1 0:0:10 0:0:100 2:0:1 2:0:2 2:0:3"
                                        " 2:0:4 2:0:5"
                                    )
                                }
                            },
                        ),
                    ),
                    statement(
                        "RM_R4_OUT",
                        entry(
                            10,
                            {},
                            {
                                "large-community": {
                                    "add": large_communities(
                                        "0:0:1 0:0:10 0:0:10000 2:0:1 2:0:2"
                                    )
                                }
                            },
                        ),
                    ),
                ]
            }
        }
    }
    result = create_policy(tgen, input_dict_1)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    step("Configure neighbor for policy and advertise networks")
    input_dict_2 = {
        "r1": {
            "bgp": {
                "address_family": {
                    "ipv4": {
                        "unicast": {
                            "advertise_networks": [{"network": "200.50.2.0/32"}]
                        }
                    },
                    "ipv6": {
                        "unicast": {"advertise_networks": [{"network": "1::1/128"}]}
                    },
                }
            }
        },
        "r4": {
            "bgp": {
                "address_family": {
                    "ipv4": {
                        "unicast": {
                            "neighbor": {
                                "r2": {
                                    "dest_link": {"r4": {"import-policy": ["RM_R4_IN"]}}
                                },
                                "r6": {
                                    "dest_link": {
                                        "r4": {"export-policy": ["RM_R4_OUT"]}
                                    }
                                },
                            }
                        }
                    },
                    "ipv6": {
                        "unicast": {
                            "neighbor": {
                                "r2": {
                                    "dest_link": {"r4": {"import-policy": ["RM_R4_IN"]}}
                                },
                                "r6": {
                                    "dest_link": {
                                        "r4": {"export-policy": ["RM_R4_OUT"]}
                                    }
                                },
                            }
                        }
                    },
                }
            }
        },
    }
    result = create_router_bgp(tgen, topo, input_dict_2)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    step("Verify large-community-list")
    dut = "r6"
    input_dict_4 = {
        "largeCommunity": "0:0:1 0:0:10 0:0:100 0:0:10000 2:0:1 2:0:2 2:0:3 2:0:4 2:0:5"
    }
    for adt in ADDR_TYPES:
        result = verify_bgp_community(tgen, adt, dut, NETWORKS[adt], input_dict_4)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    write_test_footer(tc_name)


def test_large_community_lists_with_rmap_set_none(request):
    """
    This test is to verify if we want to remove all the large-community
    attributes from a set of prefix we can set the value as NONE.
    """

    tgen = get_topogen()
    tc_name = request.node.name
    write_test_header(tc_name)

    # Don"t run this test if we have any failure.
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    # Creating configuration from JSON
    reset_config_on_routers(tgen)

    step("Create policy")
    input_dict_1 = {
        "r4": {
            "policy": {
                "policy-statement": [
                    statement(
                        "RM_R4_IN",
                        entry(
                            10,
                            {},
                            {
                                "large-community": {
                                    "add": large_communities(
                                        "0:0:1 0:0:10 0:0:100 2:0:1 2:0:2 2:0:3"
                                        " 2:0:4"
                                    )
                                }
                            },
                        ),
                    )
                ]
            }
        },
        "r6": {
            "policy": {
                "policy-statement": [
                    statement(
                        "RM_R6_IN",
                        entry(10, {}, {"large-community": {"remove": {"all": [None]}}}),
                    )
                ]
            }
        },
    }
    result = create_policy(tgen, input_dict_1)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    step("Configure neighbor for policy")
    input_dict_2 = {
        "r1": {
            "bgp": {
                "address_family": {
                    "ipv4": {
                        "unicast": {
                            "advertise_networks": [{"network": "200.50.2.0/32"}]
                        }
                    },
                    "ipv6": {
                        "unicast": {"advertise_networks": [{"network": "1::1/128"}]}
                    },
                }
            }
        },
        "r4": {
            "bgp": {
                "address_family": {
                    "ipv4": {
                        "unicast": {
                            "neighbor": {
                                "r2": {
                                    "dest_link": {"r4": {"import-policy": ["RM_R4_IN"]}}
                                }
                            }
                        }
                    },
                    "ipv6": {
                        "unicast": {
                            "neighbor": {
                                "r2": {
                                    "dest_link": {"r4": {"import-policy": ["RM_R4_IN"]}}
                                }
                            }
                        }
                    },
                }
            }
        },
        "r6": {
            "bgp": {
                "address_family": {
                    "ipv4": {
                        "unicast": {
                            "neighbor": {
                                "r4": {
                                    "dest_link": {"r6": {"import-policy": ["RM_R6_IN"]}}
                                }
                            }
                        }
                    },
                    "ipv6": {
                        "unicast": {
                            "neighbor": {
                                "r4": {
                                    "dest_link": {"r6": {"import-policy": ["RM_R6_IN"]}}
                                }
                            }
                        }
                    },
                }
            }
        },
    }
    result = create_router_bgp(tgen, topo, input_dict_2)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    step("Verify Community-list")
    dut = "r6"
    for adt in ADDR_TYPES:
        result = verify_bgp_community(tgen, adt, dut, NETWORKS[adt], expected=False)
        assert result is not True, (
            "Testcase {} : Failed \n "
            "Community-list is still present \n Error: {}".format(tc_name, result)
        )

    write_test_footer(tc_name)


def test_lcomm_lists_with_redistribute_static_connected_rmap(request):
    """
    This test is to verify redistribute connected and static ipv4 routes
    in BGP process with a policy appending/removing L-comm attributes.
    """

    tgen = get_topogen()
    tc_name = request.node.name
    write_test_header(tc_name)

    # Don"t run this test if we have any failure.
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    # Creating configuration from JSON
    reset_config_on_routers(tgen)

    step("create static routes")
    input_dict = {
        "r1": {
            "static_routes": [
                {"network": "200.50.2.0/32", "next_hop": "10.0.0.6"},
                {"network": "1::1/128", "next_hop": "fd00:0:0:1::2"},
            ]
        }
    }
    result = create_static_routes(tgen, input_dict)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    step("Create policy")
    input_dict_3 = {
        "r1": {
            "policy": {
                "policy-statement": [
                    statement(
                        "RM_R2_OUT",
                        entry(
                            10,
                            {},
                            {
                                "large-community": {
                                    "set": large_communities("55:55:55 555:555:555")
                                }
                            },
                        ),
                    )
                ]
            }
        }
    }
    result = create_policy(tgen, input_dict_3)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    step("redistribute static routes")
    input_dict_1 = {
        "r1": {
            "bgp": {
                "address_family": {
                    "ipv4": {
                        "unicast": {
                            "redistribute": [
                                {
                                    "redist_type": "static",
                                    "attribute": {"policy": ["RM_R2_OUT"]},
                                },
                                {
                                    "redist_type": "connected",
                                    "attribute": {"policy": ["RM_R2_OUT"]},
                                },
                            ]
                        }
                    },
                    "ipv6": {
                        "unicast": {
                            "redistribute": [
                                {
                                    "redist_type": "static",
                                    "attribute": {"policy": ["RM_R2_OUT"]},
                                },
                                {
                                    "redist_type": "connected",
                                    "attribute": {"policy": ["RM_R2_OUT"]},
                                },
                            ]
                        }
                    },
                }
            }
        }
    }
    result = create_router_bgp(tgen, topo, input_dict_1)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    step("Verify large-community-list for static and connected ipv4 route on" " r2")

    input_dict_5 = {"largeCommunity": "55:55:55 555:555:555"}

    if "ipv4" in ADDR_TYPES:
        dut = "r2"
        networks = ["200.50.2.0/32", "1.0.1.17/32"]
        result = verify_bgp_community(tgen, "ipv4", dut, networks, input_dict_5)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

        step("Verify large-community-list for static and connected ipv4 route" " on r4")
        dut = "r4"
        networks = ["200.50.2.0/32", "1.0.1.17/32"]
        result = verify_bgp_community(tgen, "ipv4", dut, networks, input_dict_5)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    if "ipv6" in ADDR_TYPES:
        step("Verify large-community-list for static and connected ipv6 route" " on r2")
        dut = "r2"
        networks = ["1::1/128", "2001:db8:f::1:17/128"]
        result = verify_bgp_community(tgen, "ipv6", dut, networks, input_dict_5)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

        step("Verify large-community-list for static and connected ipv6 route" " on r4")
        dut = "r4"
        networks = ["1::1/128", "2001:db8:f::1:17/128"]
        result = verify_bgp_community(tgen, "ipv6", dut, networks, input_dict_5)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    write_test_footer(tc_name)


def test_large_community_lists_with_rmap_set_delete(request):
    """
    This test is to verify if we want to remove specific large-community
    values from a set of prefix we can make use of DELETE operation based
    on L-comm list
    """

    tgen = get_topogen()
    tc_name = request.node.name
    write_test_header(tc_name)

    # Don"t run this test if we have any failure.
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    # Creating configuration from JSON
    reset_config_on_routers(tgen)

    step("configure route_map")
    input_dict_2 = {
        "r6": {
            "policy": {
                "large-community-list": [
                    large_community_list("Test", "1:2:1 1:1:10 1:3:100")
                ]
            }
        }
    }
    result = create_policy(tgen, input_dict_2)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    step("Create policy")
    input_dict_3 = {
        "r6": {
            "policy": {
                "policy-statement": [
                    statement(
                        "RM_R6_IN",
                        entry(
                            10, {}, {"large-community": {"remove": {"list": "Test"}}}
                        ),
                    )
                ]
            }
        },
        "r4": {
            "policy": {
                "policy-statement": [
                    statement(
                        "RM_R4_IN",
                        entry(
                            10,
                            {},
                            {
                                "large-community": {
                                    "add": large_communities(
                                        "1:2:1 1:1:10 1:3:100 2:1:1 2:2:2 2:3:3"
                                        " 2:4:4 2:5:5"
                                    )
                                }
                            },
                        ),
                    )
                ]
            }
        },
    }
    result = create_policy(tgen, input_dict_3)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    step("Configure neighbor for policy and advertise networks")
    input_dict_4 = {
        "r1": {
            "bgp": {
                "address_family": {
                    "ipv4": {
                        "unicast": {
                            "advertise_networks": [{"network": "200.50.2.0/32"}]
                        }
                    },
                    "ipv6": {
                        "unicast": {"advertise_networks": [{"network": "1::1/128"}]}
                    },
                }
            }
        },
        "r4": {
            "bgp": {
                "address_family": {
                    "ipv4": {
                        "unicast": {
                            "neighbor": {
                                "r2": {
                                    "dest_link": {"r4": {"import-policy": ["RM_R4_IN"]}}
                                }
                            }
                        }
                    },
                    "ipv6": {
                        "unicast": {
                            "neighbor": {
                                "r2": {
                                    "dest_link": {"r4": {"import-policy": ["RM_R4_IN"]}}
                                }
                            }
                        }
                    },
                }
            }
        },
        "r6": {
            "bgp": {
                "address_family": {
                    "ipv4": {
                        "unicast": {
                            "neighbor": {
                                "r4": {
                                    "dest_link": {"r6": {"import-policy": ["RM_R6_IN"]}}
                                }
                            }
                        }
                    },
                    "ipv6": {
                        "unicast": {
                            "neighbor": {
                                "r4": {
                                    "dest_link": {"r6": {"import-policy": ["RM_R6_IN"]}}
                                }
                            }
                        }
                    },
                }
            }
        },
    }
    result = create_router_bgp(tgen, topo, input_dict_4)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    step("Verify large-community-list")
    dut = "r6"
    input_dict_5 = {"largeCommunity": "2:1:1 2:2:2 2:3:3 2:4:4 2:5:5"}
    for adt in ADDR_TYPES:
        result = verify_bgp_community(tgen, adt, dut, NETWORKS[adt], input_dict_5)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    write_test_footer(tc_name)


def test_large_community_lists_with_no_send_community(request):
    """
    This test is to verify if we want to remove specific large-community
    values from a set of prefix we can make use of DELETE operation based
    on L-comm list
    """

    tgen = get_topogen()
    tc_name = request.node.name
    write_test_header(tc_name)

    # Don"t run this test if we have any failure.
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    # Creating configuration from JSON
    reset_config_on_routers(tgen)

    step("Create policy")
    input_dict_2 = {
        "r5": {
            "policy": {
                "policy-statement": [
                    statement(
                        "RM_R6_OUT",
                        entry(
                            10,
                            {},
                            {
                                "large-community": {
                                    "set": large_communities(
                                        "2:1:1 2:2:2 2:3:3 2:4:4 2:5:5"
                                    )
                                }
                            },
                        ),
                    )
                ]
            }
        }
    }
    result = create_policy(tgen, input_dict_2)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    step("Configure neighbor for policy and advertise networks")
    input_dict_3 = {
        "r1": {
            "bgp": {
                "address_family": {
                    "ipv4": {
                        "unicast": {
                            "advertise_networks": [{"network": "200.50.2.0/32"}]
                        }
                    },
                    "ipv6": {
                        "unicast": {"advertise_networks": [{"network": "1::1/128"}]}
                    },
                }
            }
        },
        "r5": {
            "bgp": {
                "address_family": {
                    "ipv4": {
                        "unicast": {
                            "neighbor": {
                                "r6": {
                                    "dest_link": {
                                        "r5": {"export-policy": ["RM_R6_OUT"]}
                                    }
                                }
                            }
                        }
                    },
                    "ipv6": {
                        "unicast": {
                            "neighbor": {
                                "r6": {
                                    "dest_link": {
                                        "r5": {"export-policy": ["RM_R6_OUT"]}
                                    }
                                }
                            }
                        }
                    },
                }
            }
        },
    }
    result = create_router_bgp(tgen, topo, input_dict_3)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    step("Verify large-community-list")
    dut = "r6"
    input_dict_4 = {"largeCommunity": "2:1:1 2:2:2 2:3:3 2:4:4 2:5:5"}
    for adt in ADDR_TYPES:
        result = verify_bgp_community(tgen, adt, dut, NETWORKS[adt], input_dict_4)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    step("Configure neighbor for no-send-community")
    input_dict_5 = {
        "r5": {
            "bgp": {
                "address_family": {
                    "ipv4": {
                        "unicast": {
                            "neighbor": {
                                "r6": {
                                    "dest_link": {"r5": {"no_send_community": "large"}}
                                }
                            }
                        }
                    },
                    "ipv6": {
                        "unicast": {
                            "neighbor": {
                                "r6": {
                                    "dest_link": {"r5": {"no_send_community": "large"}}
                                }
                            }
                        }
                    },
                }
            }
        }
    }
    result = create_router_bgp(tgen, topo, input_dict_5)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    step("Verify Community-list")
    for adt in ADDR_TYPES:
        result = verify_bgp_community(
            tgen, adt, dut, NETWORKS[adt], input_dict_4, expected=False
        )
        assert result is not True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    write_test_footer(tc_name)


def test_create_large_community_lists_with_no_attribute_values(request):
    """
    This test is to verify that large-community lists can not be
    configured without providing specific L-community values
    (for match/delete operation in a policy).
    """

    tgen = get_topogen()
    tc_name = request.node.name
    write_test_header(tc_name)

    # Don"t run this test if we have any failure.
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    # Creating configuration from JSON
    reset_config_on_routers(tgen)

    step("Create standard large commumity-list")
    input_dict_1 = {
        "r5": {
            "policy": {
                "large-community-list": [listed("large-community-list", "Test1")]
            }
        }
    }
    result = create_policy(tgen, input_dict_1)
    assert result is not True, "Testcase {} : Failed \n Error: {}".format(
        tc_name, result
    )

    write_test_footer(tc_name)


def test_large_community_lists_with_rmap_match_exact(request):
    """
    This test is to verify that Match_EXACT clause should pass
    only if all of the L-comm values configured (horizontally)
    in the community list is present in the prefix. There must
    be no additional L-communities in the prefix.
    """

    tgen = get_topogen()
    tc_name = request.node.name
    write_test_header(tc_name)

    # Don"t run this test if we have any failure.
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    # Creating configuration from JSON
    reset_config_on_routers(tgen)

    step("Create policy")
    input_dict_2 = {
        "r2": {
            "policy": {
                "policy-statement": [
                    statement(
                        "RM_R4_OUT",
                        entry(
                            10,
                            {},
                            {
                                "large-community": {
                                    "set": large_communities(
                                        "2:1:1 2:2:2 2:3:3 2:4:4 2:5:5"
                                    )
                                }
                            },
                        ),
                    )
                ]
            }
        }
    }
    result = create_policy(tgen, input_dict_2)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    step("Configure neighbor for policy and advertise networks")
    input_dict_3 = {
        "r1": {
            "bgp": {
                "address_family": {
                    "ipv4": {
                        "unicast": {
                            "advertise_networks": [{"network": "200.50.2.0/32"}]
                        }
                    },
                    "ipv6": {
                        "unicast": {"advertise_networks": [{"network": "1::1/128"}]}
                    },
                }
            }
        },
        "r2": {
            "bgp": {
                "address_family": {
                    "ipv4": {
                        "unicast": {
                            "neighbor": {
                                "r4": {
                                    "dest_link": {
                                        "r2": {"export-policy": ["RM_R4_OUT"]}
                                    }
                                }
                            }
                        }
                    },
                    "ipv6": {
                        "unicast": {
                            "neighbor": {
                                "r4": {
                                    "dest_link": {
                                        "r2": {"export-policy": ["RM_R4_OUT"]}
                                    }
                                }
                            }
                        }
                    },
                }
            }
        },
    }

    result = create_router_bgp(tgen, topo, input_dict_3)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    step("Create standard large commumity-list")
    input_dict_4 = {
        "r4": {
            "policy": {
                "large-community-list": [
                    large_community_list("EXACT", "2:1:1 2:2:2 2:3:3 2:4:4 2:5:5")
                ]
            }
        }
    }
    result = create_policy(tgen, input_dict_4)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    step("Verify BGP large community is created")
    made = {"r4": {"large-community-list": ["EXACT"]}}
    result = verify_policy(tgen, made)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    step("Create policy")
    input_dict_5 = {
        "r4": {
            "policy": {
                "policy-statement": [
                    statement(
                        "RM_R4_IN",
                        entry(
                            10,
                            {
                                "large-community": {
                                    "list": "EXACT",
                                    "match": "exactly-these",
                                }
                            },
                        ),
                    )
                ]
            }
        }
    }
    result = create_policy(tgen, input_dict_5)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    step("Configure neighbor for policy")
    input_dict_6 = {
        "r4": {
            "bgp": {
                "address_family": {
                    "ipv4": {
                        "unicast": {
                            "neighbor": {
                                "r2": {
                                    "dest_link": {"r4": {"import-policy": ["RM_R4_IN"]}}
                                }
                            }
                        }
                    },
                    "ipv6": {
                        "unicast": {
                            "neighbor": {
                                "r2": {
                                    "dest_link": {"r4": {"import-policy": ["RM_R4_IN"]}}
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

    step("Verify large-community-list")
    dut = "r4"
    input_dict_4 = {"largeCommunity": "2:1:1 2:2:2 2:3:3 2:4:4 2:5:5"}
    for adt in ADDR_TYPES:
        result = verify_bgp_community(tgen, adt, dut, NETWORKS[adt], input_dict_4)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    write_test_footer(tc_name)


def test_large_community_lists_with_rmap_match_all(request):
    """
    This test is to verify that Match_ALL clause should pass
    only if ALL of the L-comm values configured (horizontally)
    in the community list are present in the prefix. There
    could be additional L-communities in the prefix that are
    not present in the L-comm list.
    """

    tgen = get_topogen()
    tc_name = request.node.name
    write_test_header(tc_name)

    # Don"t run this test if we have any failure.
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    # Creating configuration from JSON
    reset_config_on_routers(tgen)

    step("Create policy")
    input_dict_2 = {
        "r2": {
            "policy": {
                "policy-statement": [
                    statement(
                        "RM_R4_OUT",
                        entry(
                            10,
                            {},
                            {
                                "large-community": {
                                    "set": large_communities(
                                        "1:1:1 1:2:3 2:1:1 2:2:2 2:3:3 2:4:4 2:5:5"
                                    )
                                }
                            },
                        ),
                    )
                ]
            }
        }
    }
    result = create_policy(tgen, input_dict_2)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    step("Configure neighbor for policy")
    input_dict_3 = {
        "r1": {
            "bgp": {
                "address_family": {
                    "ipv4": {
                        "unicast": {
                            "advertise_networks": [{"network": "200.50.2.0/32"}]
                        }
                    },
                    "ipv6": {
                        "unicast": {"advertise_networks": [{"network": "1::1/128"}]}
                    },
                }
            }
        },
        "r2": {
            "bgp": {
                "address_family": {
                    "ipv4": {
                        "unicast": {
                            "neighbor": {
                                "r4": {
                                    "dest_link": {
                                        "r2": {"export-policy": ["RM_R4_OUT"]}
                                    }
                                }
                            }
                        }
                    },
                    "ipv6": {
                        "unicast": {
                            "neighbor": {
                                "r4": {
                                    "dest_link": {
                                        "r2": {"export-policy": ["RM_R4_OUT"]}
                                    }
                                }
                            }
                        }
                    },
                }
            }
        },
    }
    result = create_router_bgp(tgen, topo, input_dict_3)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    step("Create standard large commumity-list")
    input_dict_4 = {
        "r4": {
            "policy": {
                "large-community-list": [
                    large_community_list("ALL", "2:1:1 2:2:2 2:3:3 2:4:4 2:5:5")
                ]
            }
        }
    }
    result = create_policy(tgen, input_dict_4)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    step("Verify BGP large community is created")
    made = {"r4": {"large-community-list": ["ALL"]}}
    result = verify_policy(tgen, made)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    step("Create policy")
    input_dict_5 = {
        "r4": {
            "policy": {
                "policy-statement": [
                    statement(
                        "RM_R4_IN",
                        entry(
                            10,
                            {
                                "large-community": {
                                    "list": "ALL",
                                    "match": "all-members",
                                }
                            },
                        ),
                    )
                ]
            }
        }
    }
    result = create_policy(tgen, input_dict_5)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    step("Configure neighbor for policy")
    input_dict_6 = {
        "r4": {
            "bgp": {
                "address_family": {
                    "ipv4": {
                        "unicast": {
                            "neighbor": {
                                "r2": {
                                    "dest_link": {"r4": {"import-policy": ["RM_R4_IN"]}}
                                }
                            }
                        }
                    },
                    "ipv6": {
                        "unicast": {
                            "neighbor": {
                                "r2": {
                                    "dest_link": {"r4": {"import-policy": ["RM_R4_IN"]}}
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

    step("Verify large-community-list")
    dut = "r4"
    input_dict_4 = {"largeCommunity": "1:1:1 1:2:3 2:1:1 2:2:2 2:3:3 2:4:4 2:5:5"}
    for adt in ADDR_TYPES:
        result = verify_bgp_community(tgen, adt, dut, NETWORKS[adt], input_dict_4)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    write_test_footer(tc_name)


def test_large_community_lists_with_rmap_match_any(request):
    """
    This test is to verify that Match_ANY clause should pass
    only if at-least any one L-comm value configured(vertically)
    in large-community list, is present in prefixes.
    """

    tgen = get_topogen()
    tc_name = request.node.name
    write_test_header(tc_name)

    # Don"t run this test if we have any failure.
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    # Creating configuration from JSON
    reset_config_on_routers(tgen)

    step("Create policy")
    input_dict_2 = {
        "r2": {
            "policy": {
                "policy-statement": [
                    statement(
                        "RM_R4_OUT",
                        entry(
                            10,
                            {},
                            {
                                "large-community": {
                                    "set": large_communities(
                                        "2:1:1 2:2:2 2:3:3 2:4:4 2:5:5"
                                    )
                                }
                            },
                        ),
                    )
                ]
            }
        }
    }
    result = create_policy(tgen, input_dict_2)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    step("Configure neighbor for policy")
    input_dict_3 = {
        "r1": {
            "bgp": {
                "address_family": {
                    "ipv4": {
                        "unicast": {
                            "advertise_networks": [{"network": "200.50.2.0/32"}]
                        }
                    },
                    "ipv6": {
                        "unicast": {"advertise_networks": [{"network": "1::1/128"}]}
                    },
                }
            }
        },
        "r2": {
            "bgp": {
                "address_family": {
                    "ipv4": {
                        "unicast": {
                            "neighbor": {
                                "r4": {
                                    "dest_link": {
                                        "r2": {"export-policy": ["RM_R4_OUT"]}
                                    }
                                }
                            }
                        }
                    },
                    "ipv6": {
                        "unicast": {
                            "neighbor": {
                                "r4": {
                                    "dest_link": {
                                        "r2": {"export-policy": ["RM_R4_OUT"]}
                                    }
                                }
                            }
                        }
                    },
                }
            }
        },
    }
    result = create_router_bgp(tgen, topo, input_dict_3)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    step("Create standard large commumity-list")
    input_dict_4 = {
        "r4": {
            "policy": {
                "large-community-list": [
                    large_community_list("ANY", "2:1:1 2:2:1 2:3:1 2:4:1")
                ]
            }
        }
    }
    result = create_policy(tgen, input_dict_4)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    step("Verify BGP large community is created")
    made = {"r4": {"large-community-list": ["ANY"]}}
    result = verify_policy(tgen, made)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    step("Create policy")
    input_dict_5 = {
        "r4": {
            "policy": {
                "policy-statement": [
                    statement(
                        "RM_R4_IN",
                        entry(
                            10,
                            {"large-community": {"list": "ANY", "match": "any-member"}},
                        ),
                    )
                ]
            }
        }
    }
    result = create_policy(tgen, input_dict_5)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    step("Configure neighbor for policy")
    input_dict_6 = {
        "r4": {
            "bgp": {
                "address_family": {
                    "ipv4": {
                        "unicast": {
                            "neighbor": {
                                "r2": {
                                    "dest_link": {"r4": {"import-policy": ["RM_R4_IN"]}}
                                }
                            }
                        }
                    },
                    "ipv6": {
                        "unicast": {
                            "neighbor": {
                                "r2": {
                                    "dest_link": {"r4": {"import-policy": ["RM_R4_IN"]}}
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

    step("Verify large-community-list")
    dut = "r4"
    input_dict_7 = {"largeCommunity": "2:1:1 2:2:2 2:3:3 2:4:4 2:5:5"}
    for adt in ADDR_TYPES:
        result = verify_bgp_community(tgen, adt, dut, NETWORKS[adt], input_dict_7)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    write_test_footer(tc_name)


def test_large_community_lists_with_rmap_match_regex(request):
    """
    This test is to verify large-community lists" operation in a policy
    with match RegEx statements. Match clause should pass only if the
    complete string of L-comm values are matched
    """

    tgen = get_topogen()
    tc_name = request.node.name
    write_test_header(tc_name)

    # Don"t run this test if we have any failure.
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    # Creating configuration from JSON
    reset_config_on_routers(tgen)

    step("Create policy")
    input_dict_2 = {
        "r2": {
            "policy": {
                "policy-statement": [
                    statement(
                        "RM_R4_OUT",
                        entry(
                            10,
                            {},
                            {
                                "large-community": {
                                    "set": large_communities(
                                        "1:1:1 1:1:2 2:1:3 2:1:4 2:1:5"
                                    )
                                },
                                "community": {
                                    "set": communities("1:1 1:2 1:3 1:4 1:5")
                                },
                            },
                        ),
                    )
                ]
            }
        }
    }
    result = create_policy(tgen, input_dict_2)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    step("Configure neighbor for policy")
    input_dict_3 = {
        "r1": {
            "bgp": {
                "address_family": {
                    "ipv4": {
                        "unicast": {
                            "advertise_networks": [{"network": "200.50.2.0/32"}]
                        }
                    },
                    "ipv6": {
                        "unicast": {"advertise_networks": [{"network": "1::1/128"}]}
                    },
                }
            }
        },
        "r2": {
            "bgp": {
                "address_family": {
                    "ipv4": {
                        "unicast": {
                            "neighbor": {
                                "r4": {
                                    "dest_link": {
                                        "r2": {"export-policy": ["RM_R4_OUT"]}
                                    }
                                }
                            }
                        }
                    },
                    "ipv6": {
                        "unicast": {
                            "neighbor": {
                                "r4": {
                                    "dest_link": {
                                        "r2": {"export-policy": ["RM_R4_OUT"]}
                                    }
                                }
                            }
                        }
                    },
                }
            }
        },
    }
    result = create_router_bgp(tgen, topo, input_dict_3)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    step("Create standard large commumity-list")
    input_dict_4 = {
        "r4": {
            "policy": {
                "large-community-list": [
                    large_community_list("ALL", "1:1:1 2:1:3 2:1:4 2:1:5")
                ],
                "large-community-regex-list": [
                    regex_list(
                        "large-community-regex-list", "EXP_ALL", "1:1:1", "2:1:[3-5]"
                    ),
                    regex_list(
                        "large-community-regex-list", "EXP_ONE", "1:1:1", "2:1:[6-9]"
                    ),
                ],
            }
        }
    }
    result = create_policy(tgen, input_dict_4)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    step("Verify BGP large community is created")
    made = {
        "r4": {
            "large-community-list": ["ALL"],
            "large-community-regex-list": ["EXP_ALL", "EXP_ONE"],
        }
    }
    result = verify_policy(tgen, made)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    step("Create policy")
    input_dict_5 = {
        "r4": {
            "policy": {
                "policy-statement": [
                    statement(
                        "RM_R4_IN",
                        entry(
                            10,
                            {
                                "large-community": {
                                    "list": "ALL",
                                    "match": "all-members",
                                }
                            },
                        ),
                    )
                ]
            }
        }
    }
    result = create_policy(tgen, input_dict_5)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    step("Configure neighbor for policy")
    input_dict_6 = {
        "r4": {
            "bgp": {
                "address_family": {
                    "ipv4": {
                        "unicast": {
                            "neighbor": {
                                "r2": {
                                    "dest_link": {"r4": {"import-policy": ["RM_R4_IN"]}}
                                }
                            }
                        }
                    },
                    "ipv6": {
                        "unicast": {
                            "neighbor": {
                                "r2": {
                                    "dest_link": {"r4": {"import-policy": ["RM_R4_IN"]}}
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

    step("Verify large-community-list")
    dut = "r4"
    input_dict_7 = {"largeCommunity": "1:1:1 1:1:2 2:1:3 2:1:4 2:1:5"}
    for adt in ADDR_TYPES:
        result = verify_bgp_community(tgen, adt, dut, NETWORKS[adt], input_dict_7)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    step("Take the routes that every pattern of EXP_ALL is true for")
    members = {"regex-list": "EXP_ALL", "match": "all-patterns"}
    input_dict_5 = {
        "r4": {
            "policy": {
                "policy-statement": [
                    statement("RM_R4_IN", entry(20, {"large-community": members}))
                ]
            }
        }
    }
    result = create_policy(tgen, input_dict_5)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    step("clear ip bgp")
    result = clear_bgp_and_verify(tgen, topo, "r4")
    assert result is True, "Testcase {} :Failed \n Error: {}".format(tc_name, result)

    step("Verify large-community-list")
    dut = "r4"
    input_dict_7 = {"largeCommunity": "1:1:1 1:1:2 2:1:3 2:1:4 2:1:5"}
    for adt in ADDR_TYPES:
        result = verify_bgp_community(tgen, adt, dut, NETWORKS[adt], input_dict_7)
        assert result is True, "Testcase {} : Failed \n Error: {}".format(
            tc_name, result
        )

    step("Take the routes that every pattern of EXP_ONE is true for")
    members = {"regex-list": "EXP_ONE", "match": "all-patterns"}
    input_dict_5 = {
        "r4": {
            "policy": {
                "policy-statement": [
                    statement("RM_R4_IN", entry(20, {"large-community": members}))
                ]
            }
        }
    }
    result = create_policy(tgen, input_dict_5)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    step("clear ip bgp")
    result = clear_bgp_and_verify(tgen, topo, "r4")
    assert result is True, "Testcase {} :Failed \n Error: {}".format(tc_name, result)

    step("Verify large-community-list")
    dut = "r4"
    input_dict_7 = {"largeCommunity": "1:1:1 1:1:2 2:1:3 2:1:4 2:1:5"}
    for adt in ADDR_TYPES:
        result = verify_bgp_community(
            tgen, adt, dut, NETWORKS[adt], input_dict_7, expected=False
        )
        assert result is not True, (
            "Testcase {} : Failed \n "
            "largeCommunity is still present \n Error: {}".format(tc_name, result)
        )

    write_test_footer(tc_name)


def test_comm_attri_sent_to_nbr_includes_large(request):
    """
    Test that commAttriSentToNbr JSON field in 'show bgp neighbors json'
    correctly includes 'large' when send-community large is enabled (default).

    By default, send-community large is ON for all neighbors.
    The JSON output should reflect this in the commAttriSentToNbr field.

    Bug: commAttriSentToNbr only shows 'extendedAndStandard' (missing 'large')
    Expected: commAttriSentToNbr should contain 'large'
    """

    tgen = get_topogen()
    tc_name = request.node.name
    write_test_header(tc_name)

    # Don't run this test if we have any failure.
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    # Creating configuration from JSON
    reset_config_on_routers(tgen)

    step("Verify BGP convergence")
    result = verify_bgp_convergence(tgen, topo)
    assert result is True, "Testcase {} : Failed \n Error: {}".format(tc_name, result)

    step("Get neighbor IP for r1's connection to r2")
    # Get the neighbor IP address from topology
    r1_r2_link = topo["routers"]["r1"]["links"]["r2"]
    r2_r1_link = topo["routers"]["r2"]["links"]["r1"]
    neighbor_ip = r2_r1_link["ipv4"].split("/")[0]

    step("Check commAttriSentToNbr in show bgp neighbors json output")
    router = tgen.gears["r1"]
    output = router.vtysh_cmd(f"show bgp neighbors {neighbor_ip} json")
    neighbor_json = json.loads(output)

    # Get address family info
    neighbor_info = neighbor_json.get(neighbor_ip, {})
    addr_family_info = neighbor_info.get("addressFamilyInfo", {})
    ipv4_info = addr_family_info.get("ipv4Unicast", {})
    comm_attri = ipv4_info.get("commAttriSentToNbr", "")

    step(f"Verify commAttriSentToNbr contains 'large': got '{comm_attri}'")

    # Verify that 'large' is present in commAttriSentToNbr
    # Default config has send-community large ON
    assert "large" in comm_attri.lower(), (
        "Testcase {} : Failed \n"
        "commAttriSentToNbr should include 'large' community but got: '{}'. "
        "This indicates the bug where large community is not shown in JSON output "
        "even though send-community large is enabled by default.".format(
            tc_name, comm_attri
        )
    )

    # Also verify standard and extended are present (they are also on by default)
    assert "standard" in comm_attri.lower(), (
        "Testcase {} : Failed \n"
        "commAttriSentToNbr should include 'standard' but got: '{}'".format(
            tc_name, comm_attri
        )
    )
    assert "extended" in comm_attri.lower(), (
        "Testcase {} : Failed \n"
        "commAttriSentToNbr should include 'extended' but got: '{}'".format(
            tc_name, comm_attri
        )
    )

    write_test_footer(tc_name)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
