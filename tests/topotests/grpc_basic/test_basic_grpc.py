# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: GPL-2.0-or-later
#
# February 21 2022, Christian Hopps <chopps@labn.net>
#
# Copyright (c) 2022, LabN Consulting, L.L.C.
#
"""
test_basic_grpc.py: Test Basic gRPC.
"""

import glob
import json
import logging
import os
import re
import sys

import pytest
from lib.common_config import step
from lib.mgmt_edit import edit_ok
from lib.topogen import Topogen, TopoRouter
from lib.topotest import json_cmp
from munet.testing.util import retry

CWD = os.path.dirname(os.path.realpath(__file__))

GRPCP_ZEBRA = 50051
GRPCP_STATICD = 50052
GRPCP_BFDD = 50053
GRPCP_ISISD = 50054
GRPCP_OSPFD = 50055
GRPCP_PIMD = 50056
GRPCP_MGMTD = 50057

pytestmark = [
    pytest.mark.mgmtd,
    # pytest.mark.bfdd,
    # pytest.mark.isisd,
    # pytest.mark.ospfd,
    # pytest.mark.pimd,
    pytest.mark.staticd,
]

script_path = os.path.realpath(os.path.join(CWD, "../lib/grpc-query.py"))


def _frr_grpc_module_available():
    """True when the FRR northbound gRPC module (grpc.so) is installed."""
    patterns = (
        "/usr/lib/*/frr/modules/grpc.so",
        "/usr/lib/frr/modules/grpc.so",
        "/usr/lib64/*/frr/modules/grpc.so",
        "/usr/lib64/frr/modules/grpc.so",
        "/usr/local/lib/*/frr/modules/grpc.so",
        "/usr/local/lib/frr/modules/grpc.so",
    )
    for pattern in patterns:
        for path in glob.glob(pattern):
            if os.path.isfile(path):
                return True

    frr_root = os.path.realpath(os.path.join(CWD, "../../.."))
    for base in (frr_root, os.environ.get("FRR_BUILD_DIR")):
        if not base:
            continue
        for rel in ("lib/.libs/grpc.so", "lib/grpc.so"):
            if os.path.isfile(os.path.join(base, rel)):
                return True
    return False


try:
    import grpc  # noqa: F401
    import grpc_tools  # noqa: F401
except ImportError:
    pytest.skip("skipping; gRPC modules not installed", allow_module_level=True)

if not _frr_grpc_module_available():
    pytest.skip(
        "skipping; FRR gRPC northbound module not installed "
        "(install frr-grpc or build with --enable-grpc)",
        allow_module_level=True,
    )


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    topodef = {"s1": ("r1", "r2")}
    tgen = Topogen(topodef, request.module.__name__)

    tgen.start_topology()
    router_list = tgen.routers()

    for router in router_list.values():
        router.load_config(TopoRouter.RD_ZEBRA, "zebra.conf", f"-M grpc:{GRPCP_ZEBRA}")
        router.load_config(TopoRouter.RD_STATIC, "", f"-M grpc:{GRPCP_STATICD}")
        # router.load_config(TopoRouter.RD_BFDD, "", f"-M grpc:{GRPCP_BFDD}")
        # router.load_config(TopoRouter.RD_ISIS, None, f"-M grpc:{GRPCP_ISISD}")
        # router.load_config(TopoRouter.RD_OSPF, None, f"-M grpc:{GRPCP_OSPFD}")
        # router.load_config(TopoRouter.RD_PIM, None, f"-M grpc:{GRPCP_PIMD}")

        # This doesn't work yet...
        # router.load_config(TopoRouter.RD_MGMTD, "", f"-M grpc:{GRPCP_MGMTD}")

    tgen.start_router()
    yield tgen

    logging.info("Stopping all routers (no assert on error)")
    tgen.stop_topology()


# Let's not do this so we catch errors
# Fixture that executes before each test
@pytest.fixture(autouse=True)
def skip_on_failure(tgen):
    if tgen.routers_have_failure():
        pytest.skip("skipped because of previous test failure")


# ===================
# The tests functions
# ===================


def run_grpc_client(r, port, commands):
    if not isinstance(commands, str):
        commands = "\n".join(commands) + "\n"
    if not commands.endswith("\n"):
        commands += "\n"
    return r.cmd_raises([script_path, f"--port={port}"], stdin=commands)


def test_connectivity(tgen):
    tgen.gears["r1"].cmd_raises("ping -c1 192.168.1.2")


def test_capabilities(tgen):
    r1 = tgen.gears["r1"]
    output = run_grpc_client(r1, GRPCP_STATICD, "GETCAP")
    logging.debug("grpc output: %s", output)

    modules = sorted(re.findall('name: "([^"]+)"', output))
    expected = [
        "frr-backend",
        "frr-bgp-filter",
        "frr-defaults",
        "frr-filter",
        "frr-host",
        "frr-interface",
        "frr-logging",
        "frr-routing",
        "frr-staticd",
        "frr-vrf",
        "ietf-srv6-types",
        "ietf-syslog-types",
    ]
    assert modules == expected

    encodings = sorted(re.findall("supported_encodings: (.*)", output))
    expected = ["JSON", "XML"]
    assert encodings == expected


def test_health_check(tgen):
    """Test gRPC health check service.

    Verifies that the health check service reports SERVING status for
    the "gRPC-handler" service after handlers are registered.
    """
    r1 = tgen.gears["r1"]

    step("Check health status of 'gRPC-handler' service")
    output = run_grpc_client(r1, GRPCP_ZEBRA, "HEALTH,gRPC-handler")
    logging.info("grpc health check output: %s", output)
    # Check for ": SERVING" to avoid matching "NOT_SERVING"
    assert ": SERVING" in output, f"Expected SERVING status, got: {output}"

    step("Check health status of default (empty) service")
    output = run_grpc_client(r1, GRPCP_ZEBRA, "HEALTH")
    logging.info("grpc health check (default) output: %s", output)
    # Default service should also be SERVING or SERVICE_UNKNOWN
    # Check for ": SERVING" to avoid matching "NOT_SERVING"
    assert (
        ": SERVING" in output or ": SERVICE_UNKNOWN" in output
    ), f"Unexpected health status: {output}"


def test_health_check_no_grpc(tgen):
    """Test health check against a port with no gRPC server.

    Verifies that the client handles connection failures gracefully
    when querying a port where no gRPC server is listening.
    """
    r1 = tgen.gears["r1"]

    step("Check health status against non-existent gRPC server (port 50099)")
    output = run_grpc_client(r1, 50099, "HEALTH,gRPC-handler")
    logging.info("grpc health check (no server) output: %s", output)
    # Should return UNAVAILABLE (connection failed), not SERVING
    assert "UNAVAILABLE" in output, f"Expected UNAVAILABLE, got: {output}"


def test_get_config(tgen):
    nrepeat = 5
    r1 = tgen.gears["r1"]

    step("'GET' interface config and state 10 times, once per invocation")

    for i in range(0, nrepeat):
        output = run_grpc_client(r1, GRPCP_ZEBRA, "GET-CONFIG,/frr-interface:lib")
        logging.debug("[iteration %s]: grpc GET output: %s", i, output)

    step(f"'GET' YANG {nrepeat} times in one invocation")
    commands = ["GET-CONFIG,/frr-interface:lib" for _ in range(0, 10)]
    output = run_grpc_client(r1, GRPCP_ZEBRA, commands)
    logging.debug("grpc GET*{%d} output: %s", nrepeat, output)

    output = run_grpc_client(r1, GRPCP_ZEBRA, commands[0])
    out_json = json.loads(output)
    expect = json.loads(
        """{
  "frr-interface:lib": {
    "interface": [
      {
        "name": "r1-eth0",
        "frr-zebra:zebra": {
          "ipv4-addrs": [
            {
              "ip": "192.168.1.1",
              "prefix-length": 24
            }
          ]
        }
      }
    ]
  },
  "frr-logging:logging": {
    "record-priority": true,
    "timestamp-precision": 6
  }
} """
    )
    result = json_cmp(out_json, expect, exact=False)
    assert result is None


def test_get_vrf_config(tgen):
    r1 = tgen.gears["r1"]

    step("'GET' VRF config and state")

    output = run_grpc_client(r1, GRPCP_STATICD, "GET,/frr-vrf:lib")
    logging.debug("grpc GET /frr-vrf:lib output: %s", output)
    out_json = json.loads(output)
    expect = json.loads(
        """{
  "frr-vrf:lib": {
    "vrf": [
      {
        "name": "default",
        "state": {
          "id": 0,
          "active": true
        }
      }
    ]
  }
}
    """
    )
    result = json_cmp(out_json, expect, exact=True)
    assert result is None


RED = "/frr-vrf:lib/vrf[name='red']"
ZEBRA = RED + "/frr-zebra:zebra"
RESOLVE = {"traditional": True, "datacenter": False}


class Members(list):
    "The members of a JSON object in order, two of one name included."


def _find(data, key):
    "The value of the first member named key (any module prefix), else None."
    if isinstance(data, Members):
        for name, value in data:
            if name.split(":")[-1] == key:
                return value
            found = _find(value, key)
            if found is not None:
                return found
    if isinstance(data, list):
        for value in data:
            found = _find(value, key)
            if found is not None:
                return found
    return None


def get_with_defaults(router, xpath):
    "The configuration data of zebra's gRPC Get with defaults, None if refused."
    status, out, err = router.net.cmd_status(
        [script_path, f"--port={GRPCP_ZEBRA}"],
        stdin=f"GET-CONFIG-DEFAULTS,{xpath}\n",
    )
    logging.debug("grpc GET with defaults %s: %s %s %s", xpath, status, out, err)
    if status:
        return None
    # a Get of a nested node answers it beside the top-level containers
    # that validation adds, which may have its name: every member counts
    return json.loads(out, object_pairs_hook=Members)


def resolve_shown(router, xpath, profile, ipv4=None):
    """Both resolve-via-default leaves of VRF red in a Get with defaults of
    xpath: the value set (ipv4) or else the profile's."""

    @retry(retry_timeout=30)
    def shown():
        data = get_with_defaults(router, xpath)
        got = (
            _find(data, "resolve-via-default"),
            _find(data, "ipv6-resolve-via-default"),
        )
        want = (RESOLVE[profile] if ipv4 is None else ipv4, RESOLVE[profile])
        if xpath.endswith("/resolve-via-default"):
            got, want = got[0], want[0]
        return None if got == want else "Get %s gave %s, not %s" % (xpath, got, want)

    assert shown() is None


def test_get_config_with_defaults(tgen):
    """A Get with defaults shows an unset leaf with profile blocks with the
    value of the running profile, for the leaf itself and inside a nested
    path, as mgmtd does; a leaf that is set shows its value."""
    r1 = tgen.gears["r1"]
    leaf = ZEBRA + "/resolve-via-default"

    step("an unset leaf under the profile traditional")
    r1.vtysh_cmd("configure terminal\nvrf red\nexit-vrf")
    resolve_shown(r1, leaf, "traditional")
    resolve_shown(r1, ZEBRA, "traditional")

    step("the same under the profile datacenter")
    edit_ok(
        r1,
        "merge",
        "/frr-defaults:defaults",
        {"frr-defaults:defaults": {"profile": "frr-defaults:datacenter"}},
    )
    resolve_shown(r1, leaf, "datacenter")
    resolve_shown(r1, ZEBRA, "datacenter")

    step("the leaf set against the profile shows its value")
    r1.vtysh_cmd("configure terminal\nvrf red\nip nht resolve-via-default\nexit-vrf")
    resolve_shown(r1, leaf, "datacenter", ipv4=True)
    resolve_shown(r1, ZEBRA, "datacenter", ipv4=True)

    step("back to traditional: the unset leaf follows, the set one stays")
    # the no form writes false
    r1.vtysh_cmd("configure terminal\nvrf red\nno ip nht resolve-via-default\nexit-vrf")
    edit_ok(r1, "delete", "/frr-defaults:defaults/profile")
    resolve_shown(r1, leaf, "traditional", ipv4=False)
    resolve_shown(r1, ZEBRA, "traditional", ipv4=False)
    r1.vtysh_cmd("configure terminal\nno vrf red")


def test_get_config_empty_path(tgen):
    """A Get of the configuration with an empty path answers the whole
    tree, with and without the defaults, and the daemon stays up."""
    r1 = tgen.gears["r1"]
    for action in ("GET-CONFIG,", "GET-CONFIG-DEFAULTS,"):
        output = run_grpc_client(r1, GRPCP_ZEBRA, action)
        out_json = json.loads(output)
        assert "frr-interface:lib" in out_json, (action, output)
        assert "frr-logging:logging" in out_json, (action, output)
    assert not tgen.routers_have_failure()


def test_get_path_of_several_nodes(tgen):
    """A Get of a path that selects several nodes of the configuration
    answers INVALID_ARGUMENT, for the configuration with and without the
    defaults and for all data, and the daemon stays up."""
    r1 = tgen.gears["r1"]
    r1.vtysh_cmd("configure terminal\ninterface lo\ndescription loopback\nexit")
    path = "/frr-interface:lib/interface"
    for action in ("GET-CONFIG,", "GET-CONFIG-DEFAULTS,", "GET,"):
        status, out, err = r1.net.cmd_status(
            [script_path, f"--port={GRPCP_ZEBRA}"],
            stdin=action + path + "\n",
            warn=False,
        )
        assert status != 0, (action, out, err)
        assert "INVALID_ARGUMENT" in err, (action, err)
        assert not tgen.routers_have_failure(), action
    output = run_grpc_client(r1, GRPCP_ZEBRA, "GET-CONFIG,/frr-interface:lib")
    names = [i["name"] for i in json.loads(output)["frr-interface:lib"]["interface"]]
    assert sorted(names) == ["lo", "r1-eth0"], output


LOCAL_ENTRY = (
    "/frr-routing:routing/control-plane-protocols/control-plane-protocol"
    "[type='frr-routing:routing-protocol'][name='%s'][vrf='default']"
)
PROFILE_LOAD = 'LOAD,{"frr-defaults:defaults":{"profile":"frr-defaults:datacenter"}}'


def candidate_codes(router, actions):
    "The status code of each action of one gRPC client of zebra, in order."
    output = run_grpc_client(router, GRPCP_ZEBRA, actions)
    return [line.split(": ", 1)[1] for line in output.splitlines() if ": " in line]


def test_prepared_candidate_is_frozen(tgen):
    """A candidate with a prepared transaction takes no change until the
    transaction ends: neither an edit nor a load nor an update. The profile
    is mgmtd's, so a transaction holding it does not prepare, and a load
    after the prepare cannot bring it in past that check."""
    r1 = tgen.gears["r1"]
    codes = candidate_codes(r1, ["CANDIDATE", PROFILE_LOAD, "COMMIT,prepare"])
    assert codes[:2] == ["OK", "OK"] and codes[2] != "OK", codes

    codes = candidate_codes(
        r1,
        [
            "CANDIDATE",
            "EDIT,%s," % (LOCAL_ENTRY % "first"),
            "COMMIT,prepare",
            PROFILE_LOAD,
            "EDIT,%s," % (LOCAL_ENTRY % "second"),
            "UPDATE",
            "COMMIT,abort",
            "UPDATE",
        ],
    )
    refused = "FAILED_PRECONDITION"
    assert codes == ["OK", "OK", "OK", refused, refused, refused, "OK", "OK"], codes
    profile = r1.vtysh_cmd("show mgmt get-data /frr-defaults:defaults json")
    assert "datacenter" not in profile, profile


def test_applied_candidate_takes_changes(tgen):
    """A transaction ends with its abort or its apply: the candidate then
    takes changes again, and a new transaction prepares."""
    r1 = tgen.gears["r1"]
    codes = candidate_codes(
        r1,
        [
            "CANDIDATE",
            "EDIT,%s," % (LOCAL_ENTRY % "third"),
            "COMMIT,prepare",
            "COMMIT,apply",
            "UPDATE",
            "EDIT,%s," % (LOCAL_ENTRY % "fourth"),
            "COMMIT,prepare",
            "COMMIT,abort",
        ],
    )
    assert codes == ["OK"] * 8, codes


def test_shutdown_checks(tgen):
    # Start a process rnuning that will fetch bunches of data then shut the routers down
    # and check for cores.
    nrepeat = 100
    r1 = tgen.gears["r1"]
    commands = ["GET,/frr-interface:lib" for _ in range(0, nrepeat)]
    p = r1.popen([script_path, f"--port={GRPCP_ZEBRA}"] + commands)
    import time

    time.sleep(1)
    try:
        for r in tgen.routers().values():
            r.net.stopRouter(False)
            r.net.checkRouterCores()
    finally:
        if p:
            p.terminate()
            p.wait()


# Memory leak test template
# Not compatible with the shutdown check above
def _test_memory_leak(tgen):
    "Run the memory leak test and report results."

    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
