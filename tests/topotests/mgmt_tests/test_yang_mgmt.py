#!/usr/bin/python

#
# Copyright (c) 2021 by VMware, Inc. ("VMware")
# Used Copyright (c) 2018 by Network Device Education Foundation,
# Inc. ("NetDEF") in this file.
#
# Permission to use, copy, modify, and/or distribute this software
# for any purpose with or without fee is hereby granted, provided
# that the above copyright notice and this permission notice appear
# in all copies.
#
# THE SOFTWARE IS PROVIDED "AS IS" AND VMWARE DISCLAIMS ALL WARRANTIES
# WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
# MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL VMWARE BE LIABLE FOR
# ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY
# DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS,
# WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS
# ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE
# OF THIS SOFTWARE.
#
"""

1. Verify validate of the MD-CLI.
2. Verify a static route configured with a legacy command.
3. Verify discard of the MD-CLI.
4. Verify the delete of a static route with a legacy command.
5. Kill mgmtd - verify that static routes are intact.
6. Kill mgmtd - verify that watch frr restarts.
7. Show and CLI - Execute all the newly introduced commands of mgmtd.
8. Verify mgmt rollback functionality.

"""
import json
import os
import platform
import sys
import time

import pytest

# Import topoJson from lib, to create topology and initial configuration
from lib.common_config import (
    apply_raw_config,
    check_address_types,
    create_static_routes,
    kill_router_daemons,
    reset_config_on_routers,
    shutdown_bringup_interface,
    start_router,
    start_router_daemons,
    start_topology,
    step,
    stop_router,
    verify_rib,
    write_test_footer,
    write_test_header,
)

# pylint: disable=C0413
# Import topogen and topotest helpers
from lib.mgmt_edit import _edit_status, datastore, edit_ok, vtysh_lines, vtysh_ok
from lib.topogen import Topogen, get_topogen
from lib.topojson import build_config_from_json
from lib.topolog import logger
from lib.topotest import router_json_cmp, version_cmp

# Save the Current Working Directory to find configuration files.
CWD = os.path.dirname(os.path.realpath(__file__))

pytestmark = [pytest.mark.bgpd, pytest.mark.staticd, pytest.mark.mgmtd]

# Global variables
ADDR_TYPES = check_address_types()
NETWORK = {"ipv4": ["11.0.20.1/32", "11.0.20.2/32"], "ipv6": ["2::1/128", "2::2/128"]}
NETWORK2 = {"ipv4": "11.0.20.1/32", "ipv6": "2::1/128"}
PREFIX1 = {"ipv4": "110.0.20.1/32", "ipv6": "20::1/128"}


def setup_module(mod):
    """
    Sets up the pytest environment.

    * `mod`: module name
    """

    testsuite_run_time = time.asctime(time.localtime(time.time()))
    logger.info("Testsuite start time: {}".format(testsuite_run_time))
    logger.info("=" * 40)

    logger.info("Running setup_module to create topology")

    # This function initiates the topology build with Topogen...
    json_file = "{}/yang_mgmt.json".format(CWD)
    tgen = Topogen(json_file, mod.__name__)
    global topo
    topo = tgen.json_topo
    # ... and here it calls Mininet initialization functions.

    # Starting topology, create tmp files which are loaded to routers
    #  to start daemons and then start routers
    start_topology(tgen, bgp_model=True)

    # Creating configuration from JSON
    build_config_from_json(tgen, topo)

    if version_cmp(platform.release(), "4.19") < 0:
        error_msg = (
            'These tests will not run. (have kernel "{}", '
            "requires kernel >= 4.19)".format(platform.release())
        )
        pytest.skip(error_msg)

    # Don't run this test if we have any failure.
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("Running setup_module() done")


def teardown_module(mod):
    """
    Teardown the pytest environment.

    * `mod`: module name
    """

    logger.info("Running teardown_module to delete topology: %s", mod)

    tgen = get_topogen()

    # Stop toplogy and Remove tmp files
    tgen.stop_topology()

    logger.info(
        "Testsuite end time: {}".format(time.asctime(time.localtime(time.time())))
    )
    logger.info("=" * 40)


def populate_nh():
    """
    Populate nexthops.
    """

    next_hop_ip = {
        "nh1": {
            "ipv4": topo["routers"]["r1"]["links"]["r2-link0"]["ipv4"].split("/")[0],
            "ipv6": topo["routers"]["r1"]["links"]["r2-link0"]["ipv6"].split("/")[0],
        },
        "nh2": {
            "ipv4": topo["routers"]["r1"]["links"]["r2-link1"]["ipv4"].split("/")[0],
            "ipv6": topo["routers"]["r1"]["links"]["r2-link1"]["ipv6"].split("/")[0],
        },
    }
    return next_hop_ip


TEST_ROOT = "/frr-test-config:frr-test-config"

#####################################################
#
#   Testcases
#
#####################################################


def test_mgmt_commit_check(request):
    """
    Verify validate in the MD-CLI: it checks the candidate and leaves running
    as it is. frr-test-config is model-driven.
    """
    tc_name = request.node.name
    write_test_header(tc_name)
    tgen = get_topogen()
    # Don't run this test if we have any failure.
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    reset_config_on_routers(tgen)
    r1 = tgen.gears["r1"]

    step("MD-CLI validate")
    status, out = vtysh_lines(
        r1,
        [
            "/!md-cli",
            "edit-config exclusive",
            "/configure frr-test-config test-value check",
            "validate",
            "quit-config",
        ],
    )
    vtysh_ok(r1, "validate", status, out)

    step("verify that running is unchanged, as there was no commit")
    assert "check" not in json.dumps(datastore(r1, "running", TEST_ROOT))

    write_test_footer(tc_name)


def test_mgmt_commit_apply(request):
    """
    Verify mgmt commit apply.

    """
    tc_name = request.node.name
    write_test_header(tc_name)
    tgen = get_topogen()
    # Don't run this test if we have any failure.
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    reset_config_on_routers(tgen)

    r1 = tgen.gears["r1"]
    r1.vtysh_cmd("debug mgmt backend datastore frontend transaction")
    r1.vtysh_cmd("debug northbound callbacks")
    r1.vtysh_cmd("debug northbound events")
    r1.vtysh_cmd("debug northbound transaction")

    step("Mgmt Commit apply with Valid Configuration")
    raw_config = {
        "r1": {
            "raw_config": [
                "ip route 192.1.1.20/32 blackhole",
            ]
        }
    }

    result = apply_raw_config(tgen, raw_config)
    assert result is True, "Testcase {} : Failed Error: {}".format(tc_name, result)

    step("Mgmt Commit apply with Invalid Configuration")
    raw_config = {"r1": {"raw_config": ["ip route 192.1.1.20/32 blackhole 256"]}}

    result = apply_raw_config(tgen, raw_config)
    assert result is not True, "Testcase {} : Failed Error: {}".format(tc_name, result)

    step("verify that the route is configured")

    dut = "r1"
    protocol = "static"
    input_dict_4 = {"r2": {"static_routes": [{"network": "192.1.1.20/32"}]}}
    result = verify_rib(tgen, "ipv4", dut, input_dict_4, protocol=protocol)
    assert (
        result is True
    ), "Testcase {} : Failed" "Error: Routes is missing in RIB".format(tc_name)

    write_test_footer(tc_name)


def test_mgmt_commit_abort(request):
    """
    Verify discard in the MD-CLI: the change is dropped and never reaches
    running. frr-test-config is model-driven.
    """
    tc_name = request.node.name
    write_test_header(tc_name)
    tgen = get_topogen()
    # Don't run this test if we have any failure.
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    reset_config_on_routers(tgen)
    r1 = tgen.gears["r1"]

    step("MD-CLI discard")
    status, out = vtysh_lines(
        r1,
        [
            "/!md-cli",
            "edit-config global",
            "/configure frr-test-config test-value abort",
            "discard",
            "commit",
            "quit-config",
        ],
    )
    vtysh_ok(r1, "discard", status, out)

    step("verify that the value is neither in running nor in the candidate")
    for name in ("running", "candidate"):
        assert "abort" not in json.dumps(datastore(r1, name, TEST_ROOT)), name

    write_test_footer(tc_name)


def test_mgmt_delete_config(request):
    """
    Verify mgmt delete config.

    """
    tc_name = request.node.name
    write_test_header(tc_name)
    tgen = get_topogen()
    # Don't run this test if we have any failure.
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    reset_config_on_routers(tgen)

    step("Mgmt - Configure a static route using commit apply")

    raw_config = {
        "r1": {
            "raw_config": [
                "ip route 192.168.1.3/32 blackhole",
            ]
        }
    }

    result = apply_raw_config(tgen, raw_config)
    assert result is True, "Testcase {} : Failed Error: {}".format(tc_name, result)

    step("Verify that the route is added to RIB")
    dut = "r1"
    protocol = "static"
    input_dict_4 = {
        "r2": {
            "static_routes": [
                {
                    "network": "192.168.1.3/32",
                    "next_hop": "Null0",
                }
            ]
        }
    }
    result = verify_rib(tgen, "ipv4", dut, input_dict_4, protocol=protocol)
    assert (
        result is True
    ), "Testcase {} : Failed" "Error: Routes is missing in RIB".format(tc_name)

    step("Mgmt delete config")
    raw_config = {
        "r1": {
            "raw_config": [
                "no ip route 192.168.1.3/32 blackhole",
            ]
        }
    }

    result = apply_raw_config(tgen, raw_config)
    assert result is True, "Testcase {} : Failed Error: {}".format(tc_name, result)

    step("Verify that the route is deleted from RIB")
    result = verify_rib(
        tgen, "ipv4", dut, input_dict_4, protocol=protocol, expected=False
    )
    assert (
        result is not True
    ), "Testcase {} : Failed" "Error: Routes is still present in RIB".format(tc_name)

    write_test_footer(tc_name)


def test_mgmt_edit_config(request):
    """
    Verify the edit command of the MD-CLI on frr-test-config, which is
    model-driven: every operation and its errors.
    """
    tc_name = request.node.name
    write_test_header(tc_name)
    tgen = get_topogen()
    # Don't run this test if we have any failure.
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    reset_config_on_routers(tgen)

    r1 = tgen.gears["r1"]
    obj = TEST_ROOT + "/test-object[name='o1']"

    def edit(op, xpath, data=None):
        return _edit_status(r1, op, xpath, data)[1]

    def objects(expected):
        assert (
            router_json_cmp(
                r1,
                "show mgmt get-data %s/test-object only-config exact" % TEST_ROOT,
                expected,
                exact=True,
            )
            == None
        )

    # check "create" operation
    data = {"frr-test-config:test-object": [{"name": "o1", "value": "v1"}]}
    edit_ok(r1, "create", TEST_ROOT, data)
    objects(data)

    # check error on "create" for an existing object
    assert "Data already exists" in edit("create", TEST_ROOT, data)

    # check adding a leaf to an existing object using "merge"
    data = {
        "frr-test-config:test-object": [
            {"name": "o1", "child": [{"id": 1, "value": "c1"}]}
        ]
    }
    edit_ok(r1, "merge", obj, data)
    objects(
        {
            "frr-test-config:test-object": [
                {"name": "o1", "value": "v1", "child": [{"id": 1, "value": "c1"}]}
            ]
        }
    )

    # check replacing an existing object using "replace"
    data = {"frr-test-config:test-object": [{"name": "o1", "value": "v2"}]}
    edit_ok(r1, "replace", obj, data)
    objects(data)

    # check error on "replace" when keys in xpath and data are different
    data = {"frr-test-config:test-object": [{"name": "o2", "value": "v3"}]}
    out = edit("replace", obj, data)
    assert "List keys in xpath and data tree are different" in out

    # check error on replace when xpath names a schema node that does not exist
    out = edit("replace", TEST_ROOT + "/test-objec[name='o1']", data)
    assert "Unknown schema node in xpath" in out

    # check deleting an existing object using "delete"
    edit_ok(r1, "delete", obj)
    objects({})

    # check error on "delete" for a non-existing object
    assert "Data missing" in edit("delete", obj)

    # check no error on "remove" for a non-existing object
    edit_ok(r1, "remove", obj)

    # check "remove" for an existing object
    data = {"frr-test-config:test-object": [{"name": "o1", "value": "v1"}]}
    edit_ok(r1, "create", TEST_ROOT, data)
    edit_ok(r1, "remove", obj)
    objects({})

    # check "replace" and "delete" of the top-level node
    data = {"frr-test-config:frr-test-config": {"test-value": "top"}}
    edit_ok(r1, "replace", TEST_ROOT, data)
    assert datastore(r1, "running", TEST_ROOT) == data
    edit_ok(r1, "delete", TEST_ROOT)
    assert "top" not in json.dumps(datastore(r1, "running", TEST_ROOT))

    # the legacy modules and the root are not the MD-CLI's
    data = {"frr-interface:interface": [{"name": "eth0", "description": "d"}]}
    out = edit("create", "/frr-interface:lib", data)
    assert "frr-interface:lib is not model-driven" in out
    out = edit("merge", "/", {"frr-vrf:lib": {"vrf": [{"name": "vrf4"}]}})
    assert "edit needs the xpath of a node below a model-driven root" in out


def test_mgmt_edit_config_with_lock(request):
    """
    Verify several edits in one exclusive session of the MD-CLI, committed
    together.
    """
    tc_name = request.node.name
    write_test_header(tc_name)
    tgen = get_topogen()
    # Don't run this test if we have any failure.
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    reset_config_on_routers(tgen)

    r1 = tgen.gears["r1"]

    data1 = {"frr-test-config:test-object": [{"name": "o5", "value": "v5"}]}
    data2 = {
        "frr-test-config:test-object": [
            {"name": "o5", "child": [{"id": 7, "value": "c7"}]}
        ]
    }
    status, out = vtysh_lines(
        r1,
        [
            "/!md-cli",
            "edit-config exclusive",
            "edit create %s %s" % (TEST_ROOT, json.dumps(data1, separators=(",", ":"))),
            "edit merge %s/test-object[name='o5'] %s"
            % (TEST_ROOT, json.dumps(data2, separators=(",", ":"))),
            "commit",
            "quit-config",
        ],
    )
    vtysh_ok(r1, "edits", status, out)
    data_out = {
        "frr-test-config:test-object": [
            {"name": "o5", "value": "v5", "child": [{"id": 7, "value": "c7"}]}
        ]
    }
    assert (
        router_json_cmp(
            r1,
            "show mgmt get-data %s/test-object[name='o5'] only-config exact"
            % TEST_ROOT,
            data_out,
            exact=True,
        )
        == None
    )
    edit_ok(r1, "remove", TEST_ROOT + "/test-object[name='o5']")


def test_mgmt_chaos_stop_start_frr(request):
    """
    Kill mgmtd - verify that watch frr restarts.

    """
    tc_name = request.node.name
    write_test_header(tc_name)
    tgen = get_topogen()
    # Don't run this test if we have any failure.
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    reset_config_on_routers(tgen)
    next_hop_ip = populate_nh()

    step("Configure Static route with next hop null 0")

    raw_config = {
        "r1": {
            "raw_config": [
                "ip route 192.1.11.200/32 blackhole",
            ]
        }
    }

    result = apply_raw_config(tgen, raw_config)
    assert result is True, "Testcase {} : Failed Error: {}".format(tc_name, result)

    step("verify that the route is configured and present in the zebra")

    dut = "r1"
    protocol = "static"
    input_dict_4 = {"r2": {"static_routes": [{"network": "192.1.11.200/32"}]}}
    result = verify_rib(tgen, "ipv4", dut, input_dict_4, protocol=protocol)
    assert (
        result is True
    ), "Testcase {} : Failed" "Error: Routes is missing in RIB".format(tc_name)

    step("Restart frr")
    stop_router(tgen, "r1")
    start_router(tgen, "r1")
    step("Verify routes are intact in zebra.")
    result = verify_rib(tgen, "ipv4", dut, input_dict_4, protocol=protocol)
    assert (
        result is True
    ), "Testcase {} : Failed" "Error: Routes is missing in RIB".format(tc_name)

    step("delete the configured route and ")
    raw_config = {
        "r1": {
            "raw_config": [
                "no ip route 192.1.11.200/32 blackhole",
            ]
        }
    }

    result = apply_raw_config(tgen, raw_config)
    assert result is True, "Testcase {} : Failed Error: {}".format(tc_name, result)

    step("verify that the route is deleted and deleted from zebra")

    dut = "r1"
    protocol = "static"
    input_dict_4 = {"r1": {"static_routes": [{"network": "192.1.11.200/32"}]}}
    result = verify_rib(
        tgen, "ipv4", dut, input_dict_4, protocol=protocol, expected=False
    )
    assert (
        result is not True
    ), "Testcase {} : Failed" "Error: Routes still present in RIB".format(tc_name)

    write_test_footer(tc_name)


def test_mgmt_chaos_kill_daemon(request):
    """
    Kill mgmtd - verify that static routes are intact

    """
    tc_name = request.node.name
    write_test_header(tc_name)
    tgen = get_topogen()
    # Don't run this test if we have any failure.
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    reset_config_on_routers(tgen)
    next_hop_ip = populate_nh()

    step("Configure Static route with next hop null 0")

    raw_config = {
        "r1": {
            "raw_config": [
                "ip route 192.1.11.200/32 blackhole",
            ]
        }
    }

    result = apply_raw_config(tgen, raw_config)
    assert result is True, "Testcase {} : Failed Error: {}".format(tc_name, result)

    step("verify that the route is configured and present in the zebra")

    dut = "r1"
    protocol = "static"
    input_dict_4 = {"r2": {"static_routes": [{"network": "192.1.11.200/32"}]}}
    result = verify_rib(tgen, "ipv4", dut, input_dict_4, protocol=protocol)
    assert (
        result is True
    ), "Testcase {} : Failed" "Error: Routes is missing in RIB".format(tc_name)

    step("Kill static daemon on R2.")
    kill_router_daemons(tgen, "r1", ["staticd"])

    step("Bring up staticd daemon on R2.")
    start_router_daemons(tgen, "r1", ["staticd"])

    step("Verify routes are intact in zebra.")
    result = verify_rib(tgen, "ipv4", dut, input_dict_4, protocol=protocol)
    assert (
        result is True
    ), "Testcase {} : Failed" "Error: Routes is missing in RIB".format(tc_name)

    step("Kill mgmt daemon on R2.")
    kill_router_daemons(tgen, "r1", ["mgmtd"])

    step("Bring up zebra daemon on R2.")
    start_router_daemons(tgen, "r1", ["mgmtd"])

    step("Verify routes are intact in zebra.")
    result = verify_rib(tgen, "ipv4", dut, input_dict_4, protocol=protocol)
    assert (
        result is True
    ), "Testcase {} : Failed" "Error: Routes is missing in RIB".format(tc_name)

    write_test_footer(tc_name)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
