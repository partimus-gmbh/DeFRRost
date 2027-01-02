#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# test_zebra_import.py
#
# Copyright (c) 2024 ATCorp
# Nathan Bahr
#

import os
import sys
from functools import partial
import pytest
import json
import platform

# pylint: disable=C0413
# Import topogen and topotest helpers
from lib import static_model
from lib import topotest
from lib.topogen import Topogen, get_topogen
from lib.mgmt_edit import edit_ok, edit_refused
from lib.policy_model import running
from lib.router_model import (
    TOP,
    check_table_imports,
    table_import,
    table_import_delete,
)
from lib.topolog import logger
from lib.common_config import step, write_test_header

"""
test_zebra_import.py: Test zebra table import functionality
"""

TOPOLOGY = """
    Single router zebra functionality

                 +---+---+
    10.0.0.1/24  |       |  10.10.0.1/24
            <--->+  R1   +<--->
                 |       |
                 +---+---+
"""

# Save the Current Working Directory to find configuration files.
CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

pytestmark = [pytest.mark.sharpd, pytest.mark.staticd]
krel = platform.release()


def _route_missing(route_output, prefix):
    return prefix not in route_output or route_output[prefix] is None


def _check_route_present_in_table_only(router, prefix, table_id):
    source_output = json.loads(
        router.vtysh_cmd(f"show ip route table {table_id} {prefix} json")
    )
    if _route_missing(source_output, prefix):
        return (
            f"Route {prefix} is missing from source table {table_id}: {source_output}"
        )

    imported_output = json.loads(router.vtysh_cmd(f"show ip route {prefix} json"))
    if not _route_missing(imported_output, prefix):
        return f"Route {prefix} was imported unexpectedly: {imported_output}"

    return None


def _check_imported_route_nexthop(router, prefix, nexthop_ip, ifname, distance):
    output = json.loads(router.vtysh_cmd(f"show ip route {prefix} json"))
    if _route_missing(output, prefix):
        return f"Route {prefix} is missing from imported table: {output}"

    routes = output[prefix]
    if len(routes) != 1:
        return f"Route {prefix} should have exactly one path: {output}"

    route = routes[0]
    if route.get("protocol") != "table" or route.get("instance") != 10:
        return f"Route {prefix} is not the imported table route: {output}"
    if not route.get("installed") or route.get("distance") != distance:
        return f"Route {prefix} has unexpected install state or distance: {output}"

    nexthops = route.get("nexthops", [])
    if len(nexthops) != 1:
        return f"Route {prefix} should have exactly one nexthop: {output}"

    nexthop = nexthops[0]
    if (
        nexthop.get("ip") != nexthop_ip
        or nexthop.get("interfaceName") != ifname
        or not nexthop.get("active")
        or not nexthop.get("fib")
    ):
        return f"Route {prefix} has unexpected nexthop state: {output}"

    return None


def _check_source_route_nexthop(router, prefix, table_id, protocol, nexthop_ip, ifname):
    output = json.loads(
        router.vtysh_cmd(f"show ip route table {table_id} {prefix} json")
    )
    if _route_missing(output, prefix):
        return f"Route {prefix} is missing from source table {table_id}: {output}"

    for route in output[prefix]:
        if route.get("protocol") != protocol:
            continue

        nexthops = route.get("nexthops", [])
        if len(nexthops) != 1:
            return f"Route {prefix} should have exactly one nexthop: {output}"

        nexthop = nexthops[0]
        if (
            route.get("installed")
            and route.get("selected")
            and route.get("destSelected")
            and nexthop.get("ip") == nexthop_ip
            and nexthop.get("interfaceName") == ifname
            and nexthop.get("active")
            and nexthop.get("fib")
        ):
            return None

    return f"Route {prefix} is not selected via {protocol} {nexthop_ip}: {output}"


def _show_route(router, afi, prefix, table_id=None):
    table = f" table {table_id}" if table_id else ""
    return json.loads(router.vtysh_cmd(f"show {afi} route{table} {prefix} json"))


def _check_kernel_route_imported(router, afi, prefix, table_id):
    source_output = _show_route(router, afi, prefix, table_id)
    if _route_missing(source_output, prefix) or not any(
        route.get("protocol") == "kernel" and route.get("selected")
        for route in source_output[prefix]
    ):
        return f"Kernel route {prefix} is not selected in table {table_id}: {source_output}"

    imported_output = _show_route(router, afi, prefix)
    if _route_missing(imported_output, prefix) or not any(
        route.get("protocol") == "table"
        and route.get("instance") == table_id
        and route.get("selected")
        for route in imported_output[prefix]
    ):
        return f"Kernel route {prefix} was not imported: {imported_output}"

    return None


def _check_route_withdrawn(router, afi, prefix, table_id):
    source_output = _show_route(router, afi, prefix, table_id)
    if not _route_missing(source_output, prefix):
        return f"Route {prefix} is still in table {table_id}: {source_output}"

    imported_output = _show_route(router, afi, prefix)
    if not _route_missing(imported_output, prefix):
        return f"Imported route {prefix} was not withdrawn: {imported_output}"

    return None


def _cleanup_added_import_test_routes(router):
    router.run(
        "vtysh -c 'sharp remove routes 10.21.0.0 1 table 10' >/dev/null 2>&1 || true"
    )
    router.run(
        "vtysh -c 'sharp remove routes 10.50.50.50 1 table 10' >/dev/null 2>&1 || true"
    )
    router.run(
        "ip route del table 10 10.22.0.0/24 via 10.10.0.2 dev r1-eth1 >/dev/null 2>&1 || true"
    )
    router.run(
        "ip route del table 10 10.22.0.0/24 via 10.0.0.2 dev r1-eth0 >/dev/null 2>&1 || true"
    )
    router.run(
        "ip route del table 10 10.50.50.50/32 via 10.0.0.2 dev r1-eth0 >/dev/null 2>&1 || true"
    )


def build_topo(tgen):
    "Build function"

    tgen.add_router("r1")
    sw1 = tgen.add_switch("sw1")
    sw2 = tgen.add_switch("sw2")
    sw1.add_link(tgen.gears["r1"], "r1-eth0")
    sw2.add_link(tgen.gears["r1"], "r1-eth1")


def setup_module(mod):
    "Sets up the pytest environment"

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    router_list = tgen.routers()
    for router in router_list.values():
        router.load_frr_config(
            "frr-import.conf",
            extra_daemons=["sharpd"],
        )

    # Initialize all routers.
    tgen.start_router()
    for router in router_list.values():
        if router.has_version("<", "4.0"):
            tgen.set_error("unsupported version")


def teardown_module():
    "Teardown the pytest environment"
    tgen = get_topogen()
    tgen.stop_topology()


def route_maps(r1):
    "The names of the route-maps in mgmtd's running data."
    return [m["name"] for m in running(r1, "frr-route-map:lib").get("route-map", [])]


def test_zebra_urib_import(request):
    "Verify router starts with the initial URIB"
    tgen = get_topogen()
    tc_name = request.node.name
    write_test_header(tc_name)

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    step("Verify initial main routing table")
    initial_json_file = "{}/r1/import_init_table.json".format(CWD)
    expected = json.loads(open(initial_json_file).read())
    test_func = partial(topotest.router_json_cmp, r1, "show ip route json", expected)
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result is None, '"r1" JSON output mismatches'

    table_import(r1, "ipv4-unicast", 10)

    import_json_file = "{}/r1/import_table_2.json".format(CWD)
    expected = json.loads(open(import_json_file).read())
    test_func = partial(topotest.router_json_cmp, r1, "show ip route json", expected)
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result is None, '"r1" JSON output mismatches'

    test_func = partial(
        check_table_imports, r1, present=[("ipv4-unicast", 10, None, None)]
    )
    _, result = topotest.run_and_expect(test_func, None)
    assert result is None, result

    step("Add a new static route and verify it gets added")
    static_model.vtysh_cmd(
        r1,
        """
        conf term
         ip route 10.20.0.0/24 10.10.0.2 table 10
        """,
    )

    sync_json_file = "{}/r1/import_table_3.json".format(CWD)
    expected = json.loads(open(sync_json_file).read())
    test_func = partial(topotest.router_json_cmp, r1, "show ip route json", expected)
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result is None, '"r1" JSON output mismatches'

    step("Remove the static route and verify it gets removed")
    static_model.vtysh_cmd(
        r1,
        """
        conf term
         no ip route 10.20.0.0/24 10.10.0.2 table 10
        """,
    )

    expected = json.loads(open(import_json_file).read())
    test_func = partial(topotest.router_json_cmp, r1, "show ip route json", expected)
    _, result = topotest.run_and_expect(test_func, None)
    assert result is None, '"r1" JSON output mismatches'

    step("Disable table import and verify it goes back to the initial table")
    table_import_delete(r1, "ipv4-unicast", 10)

    expected = json.loads(open(initial_json_file).read())
    test_func = partial(topotest.router_json_cmp, r1, "show ip route json", expected)
    _, result = topotest.run_and_expect(test_func, None)
    assert result is None, '"r1" JSON output mismatches'

    test_func = partial(check_table_imports, r1, absent=[("ipv4-unicast", 10)])
    _, result = topotest.run_and_expect(test_func, None)
    assert result is None, result

    step("Re-import with distance and verify correct distance")
    table_import(r1, "ipv4-unicast", 10, distance=123)

    import_json_file = "{}/r1/import_table_4.json".format(CWD)
    expected = json.loads(open(import_json_file).read())
    test_func = partial(topotest.router_json_cmp, r1, "show ip route json", expected)
    _, result = topotest.run_and_expect(test_func, None)
    assert result is None, '"r1" JSON output mismatches'

    step("Add a sharp route that fails installation and verify it is not imported")
    failed_prefix_start = "10.21.0.0"
    failed_prefix = "10.21.0.0/32"
    r1.vtysh_cmd(
        f"sharp install routes {failed_prefix_start} nexthop 192.0.2.1 1 table 10"
    )

    test_func = partial(_check_route_present_in_table_only, r1, failed_prefix, 10)
    _, result = topotest.run_and_expect(test_func, None)
    assert result is None, result

    r1.vtysh_cmd(f"sharp remove routes {failed_prefix_start} 1 table 10")

    step("Replace an installed source-table route and verify imported nexthop updates")
    replace_prefix = "10.22.0.0/24"
    r1.run(f"ip route add table 10 {replace_prefix} via 10.10.0.2 dev r1-eth1")

    test_func = partial(
        _check_imported_route_nexthop, r1, replace_prefix, "10.10.0.2", "r1-eth1", 123
    )
    _, result = topotest.run_and_expect(test_func, None)
    assert result is None, result

    r1.run(f"ip route replace table 10 {replace_prefix} via 10.0.0.2 dev r1-eth0")

    test_func = partial(
        _check_imported_route_nexthop, r1, replace_prefix, "10.0.0.2", "r1-eth0", 123
    )
    _, result = topotest.run_and_expect(test_func, None)
    assert result is None, result

    r1.run(f"ip route del table 10 {replace_prefix} via 10.0.0.2 dev r1-eth0")

    test_func = partial(
        check_table_imports, r1, present=[("ipv4-unicast", 10, 123, None)]
    )
    _, result = topotest.run_and_expect(test_func, None)
    assert result is None, result

    step("Re-import with route-map and verify show running")
    table_import_delete(r1, "ipv4-unicast", 10)
    edit_ok(
        r1,
        "merge",
        "/frr-route-map:lib",
        {
            "frr-route-map:lib": {
                "route-map": [
                    {
                        "name": "IMPORT-FILTER",
                        "entry": [{"sequence": 10, "action": "permit"}],
                    }
                ]
            }
        },
    )
    table_import(r1, "ipv4-unicast", 10, distance=123, route_map="IMPORT-FILTER")

    expected = json.loads(open(import_json_file).read())
    test_func = partial(topotest.router_json_cmp, r1, "show ip route json", expected)
    _, result = topotest.run_and_expect(test_func, None)
    assert result is None, '"r1" JSON output mismatches'

    test_func = partial(
        check_table_imports,
        r1,
        present=[("ipv4-unicast", 10, 123, "IMPORT-FILTER")],
    )
    _, result = topotest.run_and_expect(test_func, None)
    assert result is None, result
    assert "IMPORT-FILTER" in route_maps(
        r1
    ), "route-map IMPORT-FILTER not in mgmtd's running data"

    table_import_delete(r1, "ipv4-unicast", 10)
    edit_ok(r1, "delete", "/frr-route-map:lib/route-map[name='IMPORT-FILTER']")

    test_func = partial(
        check_table_imports,
        r1,
        absent=[("ipv4-unicast", 10)],
    )
    _, result = topotest.run_and_expect(test_func, None)
    assert result is None, result
    assert "IMPORT-FILTER" not in route_maps(
        r1
    ), "route-map IMPORT-FILTER in mgmtd's running data"


def test_zebra_static_route_preferred_over_sharp_import(request):
    "Verify a static route remains the imported winner when sharp adds the same prefix"
    tgen = get_topogen()
    tc_name = request.node.name
    write_test_header(tc_name)

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    _cleanup_added_import_test_routes(r1)

    prefix = "10.50.50.50/32"
    prefix_start = "10.50.50.50"

    table_import(r1, "ipv4-unicast", 10, distance=123)

    step("Install a static route into table 10")
    static_model.vtysh_cmd(
        r1,
        f"""
        conf term
         ip route {prefix} 10.0.0.2 table 10
        """,
    )

    step(
        "Verify the static route is installed in table 10 and imported into the main table"
    )
    test_func = partial(
        _check_source_route_nexthop, r1, prefix, 10, "static", "10.0.0.2", "r1-eth0"
    )
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result is None, result

    test_func = partial(
        _check_imported_route_nexthop, r1, prefix, "10.0.0.2", "r1-eth0", 123
    )
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result is None, result

    step("Install a sharp route for the same prefix into table 10")
    r1.vtysh_cmd(f"sharp install routes {prefix_start} nexthop 10.0.0.3 1 table 10")

    step("Verify the static route still wins in table 10")
    test_func = partial(
        _check_source_route_nexthop, r1, prefix, 10, "static", "10.0.0.2", "r1-eth0"
    )
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result is None, result

    step("Verify the imported main-table route still uses the static nexthop")
    test_func = partial(
        _check_imported_route_nexthop, r1, prefix, "10.0.0.2", "r1-eth0", 123
    )
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result is None, result

    _cleanup_added_import_test_routes(r1)


def test_zebra_import_kernel_route_removed(request):
    "Verify a kernel route that leaves an imported table is withdrawn from the main table"
    tgen = get_topogen()
    tc_name = request.node.name
    write_test_header(tc_name)

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    _cleanup_added_import_test_routes(r1)

    table_import(r1, "ipv4-unicast", 10, distance=123)
    table_import(r1, "ipv6-unicast", 10)
    r1.run("ip link add imp0 type dummy")
    r1.run("ip link set imp0 up")

    routes = [("ip", "-4", "10.23.0.0/24"), ("ipv6", "-6", "2001:db8:23::/64")]
    for afi, family, prefix in routes:
        step(f"Add kernel route {prefix} to table 10 and verify it is imported")
        r1.run(f"ip {family} route add table 10 {prefix} dev imp0")

        test_func = partial(_check_kernel_route_imported, r1, afi, prefix, 10)
        _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
        assert result is None, result

        step(f"Delete kernel route {prefix} from table 10 and verify it is withdrawn")
        r1.run(f"ip {family} route del table 10 {prefix} dev imp0")

        test_func = partial(_check_route_withdrawn, r1, afi, prefix, 10)
        _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
        assert result is None, result

    prefix = "10.24.0.0/24"
    step(f"Add kernel route {prefix} to table 10 and verify it is imported")
    r1.run(f"ip route add table 10 {prefix} dev imp0")

    test_func = partial(_check_kernel_route_imported, r1, "ip", prefix, 10)
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result is None, result

    step(f"Shut imp0 so the kernel drops {prefix} and verify it is withdrawn")
    r1.run("ip link set imp0 down")

    test_func = partial(_check_route_withdrawn, r1, "ip", prefix, 10)
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result is None, result

    r1.run("ip link del imp0")
    table_import_delete(r1, "ipv6-unicast", 10)


def test_zebra_mrib_import(request):
    "Verify router starts with the initial MRIB"
    tgen = get_topogen()
    tc_name = request.node.name
    write_test_header(tc_name)

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    _cleanup_added_import_test_routes(r1)

    step("Verify initial main MRIB routing table")
    initial_json_file = "{}/r1/import_init_mrib_table.json".format(CWD)
    expected = json.loads(open(initial_json_file).read())
    test_func = partial(topotest.router_json_cmp, r1, "show ip rpf json", expected)
    _, result = topotest.run_and_expect(test_func, None)
    assert result is None, '"r1" JSON output mismatches'

    table_import(r1, "ipv4-multicast", 10)

    import_json_file = "{}/r1/import_mrib_table_2.json".format(CWD)
    expected = json.loads(open(import_json_file).read())
    test_func = partial(topotest.router_json_cmp, r1, "show ip rpf json", expected)
    _, result = topotest.run_and_expect(test_func, None)
    assert result is None, '"r1" JSON output mismatches'

    test_func = partial(
        check_table_imports, r1, present=[("ipv4-multicast", 10, None, None)]
    )
    _, result = topotest.run_and_expect(test_func, None)
    assert result is None, result

    step("Add a new static route and verify it gets added")
    static_model.vtysh_cmd(
        r1,
        """
        conf term
         ip route 10.20.0.0/24 10.10.0.2 table 10
        """,
    )

    sync_json_file = "{}/r1/import_mrib_table_3.json".format(CWD)
    expected = json.loads(open(sync_json_file).read())
    test_func = partial(topotest.router_json_cmp, r1, "show ip rpf json", expected)
    _, result = topotest.run_and_expect(test_func, None)
    assert result is None, '"r1" JSON output mismatches'

    step("Remove the static route and verify it gets removed")
    static_model.vtysh_cmd(
        r1,
        """
        conf term
         no ip route 10.20.0.0/24 10.10.0.2 table 10
        """,
    )

    expected = json.loads(open(import_json_file).read())
    test_func = partial(topotest.router_json_cmp, r1, "show ip rpf json", expected)
    _, result = topotest.run_and_expect(test_func, None)
    assert result is None, '"r1" JSON output mismatches'

    step("Disable table import and verify it goes back to the initial table")
    table_import_delete(r1, "ipv4-multicast", 10)

    expected = json.loads(open(initial_json_file).read())
    test_func = partial(topotest.router_json_cmp, r1, "show ip rpf json", expected)
    _, result = topotest.run_and_expect(test_func, None)
    assert result is None, '"r1" JSON output mismatches'

    test_func = partial(check_table_imports, r1, absent=[("ipv4-multicast", 10)])
    _, result = topotest.run_and_expect(test_func, None)
    assert result is None, result

    step("Re-import with distance and verify correct distance")
    table_import(r1, "ipv4-multicast", 10, distance=123)

    import_json_file = "{}/r1/import_mrib_table_4.json".format(CWD)
    expected = json.loads(open(import_json_file).read())
    test_func = partial(topotest.router_json_cmp, r1, "show ip rpf json", expected)
    _, result = topotest.run_and_expect(test_func, None)
    assert result is None, '"r1" JSON output mismatches'

    test_func = partial(
        check_table_imports, r1, present=[("ipv4-multicast", 10, 123, None)]
    )
    _, result = topotest.run_and_expect(test_func, None)
    assert result is None, result


def test_zebra_import_bad_values(request):
    "Verify router starts with the initial MRIB"
    tgen = get_topogen()
    tc_name = request.node.name
    write_test_header(tc_name)

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    _cleanup_added_import_test_routes(r1)

    # 0 is no table, 252 to 255 are the kernel's reserved tables (compat,
    # default, main, local)
    invids = [0, 252, 253, 254, 255]
    step("Verify invalid table IDs are rejected")
    for tid in invids:
        edit_refused(
            r1,
            "merge",
            TOP,
            {
                "frr-router:router": {
                    "rib": {
                        "kernel-table-import": [
                            {"afi-safi": "ipv4-unicast", "table-id": tid}
                        ]
                    }
                }
            },
            "out of the allowed range",
            TOP,
        )

    valids = [1, 251]
    step("Verify valid table IDs are accepted")
    for tid in valids:
        table_import(r1, "ipv4-unicast", tid)
        assert (
            check_table_imports(r1, present=[("ipv4-unicast", tid, None, None)]) is None
        )
        table_import_delete(r1, "ipv4-unicast", tid)


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
