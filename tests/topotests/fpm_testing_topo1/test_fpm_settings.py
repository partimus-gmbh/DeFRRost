#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The settings of zebra's FPM (module dplane_fpm_nl) held by mgmtd under
/frr-router:router/fpm: the server (address and port), the next hop groups
and the route replace semantics.

r1's zebra runs with the module and an FPM listener on 127.0.0.1:2620. Each
setting is set, changed and deleted in the MD-CLI, and each state is
checked two ways: mgmtd's running datastore and the module's own "show fpm
status". A change of the server makes zebra connect again once
("user-configures" of "show fpm counters"), a deleted server disconnects it.
A mgmtd restarted alone with a frr.conf whose frr-router holds other
settings replaces the settings zebra holds, in both directions.

A zebra without the module refuses the settings: the suite router_model
tests it.

The tests run in order and each starts from the state the one before left.
"""

import json
import os
import re
import time

import pytest
from lib.mgmt_edit import config_loads_ok, datastore, edit_ok
from lib.topogen import Topogen
from lib.topotest import write_daemon_file
from munet.testing.util import retry

CWD = os.path.dirname(os.path.realpath(__file__))

pytestmark = [pytest.mark.fpm, pytest.mark.mgmtd]

FPM = "/frr-router:router/fpm"
FRR_CONF = "/etc/frr/frr.conf"
YANG_SECTION = "yang-config json\n"
DEFAULT_PORT = 2620

# the state of the settings: the server as (address, port) or None, the
# next hop groups and the route replace semantics
DEFAULTS = {"server": None, "nhg": True, "replace": True}

# the state r1's frr.conf starts with
START = {"r1": {"server": ("127.0.0.1", DEFAULT_PORT), "nhg": True, "replace": False}}


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(
        os.path.join(CWD, "settings/r1/frr.conf"),
        extra_daemons=[("zebra", "-M dplane_fpm_nl"), ("fpm_listener", "")],
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@pytest.fixture(scope="module")
def r1(tgen):
    return tgen.gears["r1"]


def held(router):
    """The settings in mgmtd's running datastore, as a state. ValueError
    when mgmtd shows no tree for them."""
    data = datastore(router, "running", FPM)
    # mgmtd shows the tree from the node the path selects
    fpm = data.get("frr-router:fpm", {})
    server = fpm.get("server")
    if server is not None:
        server = (server.get("address"), server.get("port", DEFAULT_PORT))
    return {
        "server": server,
        "nhg": fpm.get("use-next-hop-groups", True),
        "replace": fpm.get("use-route-replace", True),
    }


def fpm_data(state):
    "frr-router's fpm holding state."
    data = {}
    if state["server"]:
        address, port = state["server"]
        data["server"] = {"address": address}
        if port != DEFAULT_PORT:
            data["server"]["port"] = port
    if not state["nhg"]:
        data["use-next-hop-groups"] = False
    if not state["replace"]:
        data["use-route-replace"] = False
    return data


def fpm_status(router):
    "The module's 'show fpm status json'."
    return json.loads(router.vtysh_cmd("show fpm status json"))


def status_wrong(router, state):
    """What the module's status shows against state: a list of texts. The
    listener on 127.0.0.1:2620 is the only server that answers."""
    status = fpm_status(router)
    wrong = []
    want = {
        "useNHG": state["nhg"],
        "useRouteReplace": state["replace"],
        "disabled": state["server"] is None,
        "connected": state["server"] == ("127.0.0.1", DEFAULT_PORT),
    }
    if state["server"]:
        want["address"], want["port"] = state["server"]
    for key, value in want.items():
        if status.get(key) != value:
            wrong.append(
                "show fpm status %s: %s, not %s" % (key, status.get(key), value)
            )
    return wrong


def held_wrong(router, state):
    "What mgmtd holds against state: a list of texts."
    wrong = []
    try:
        have = held(router)
    except ValueError as error:
        return ["mgmtd's running datastore has no tree of %s: %s" % (FPM, error)]
    for key in DEFAULTS:
        if have[key] != state[key]:
            wrong.append("datastore %s: %s, not %s" % (key, have[key], state[key]))
    return wrong


@retry(retry_timeout=30)
def wait_state(router, state, module=True):
    """mgmtd's running datastore holds state, and so does the module's
    status where zebra runs with the module."""
    wrong = held_wrong(router, state)
    if module:
        wrong += status_wrong(router, state)
    return None if not wrong else "; ".join(wrong)


def state_ok(router, state, module=True):
    wrong = wait_state(router, state, module=module)
    assert wrong is None, "%s: %s" % (router.name, wrong)


def counters(router):
    return json.loads(router.vtysh_cmd("show fpm counters json"))


def set_server(router, address, port=DEFAULT_PORT):
    "The FPM server address at port, one commit."
    server = {"address": address}
    if port != DEFAULT_PORT:
        server["port"] = port
    edit_ok(router, "replace", FPM + "/server", {"frr-router:server": server})


def delete_server(router):
    edit_ok(router, "delete", FPM + "/server")


def set_flag(router, leaf, value):
    edit_ok(router, "merge", FPM, {"frr-router:fpm": {leaf: value}})


def config_subscribed(router):
    """Whether mgmtd sends the FPM settings to router's zebra, by
    'show mgmt yang-xpath-subscription' of a leaf below the augment."""
    out = router.vtysh_cmd(
        "show mgmt yang-xpath-subscription %s/use-route-replace" % FPM
    )
    match = re.search(r"Client: zebra\s+config:(\d)", out)
    return bool(match and match.group(1) == "1")


def zebra_log(router):
    with open(os.path.join(router.gearlogdir, "zebra.log")) as log:
        return log.read()


def test_start(r1):
    """frr.conf's settings hold at the start. r1's zebra takes them and
    connects to the listener."""
    state_ok(r1, START["r1"])
    assert config_subscribed(r1), "r1: mgmtd does not send the FPM settings to zebra"
    config_loads_ok(r1)


def test_server_port(r1):
    """Another port: zebra connects to it once and is not connected (no
    listener there). The default port again: connected."""
    before = counters(r1)["user-configures"]
    state = dict(START["r1"], server=("127.0.0.1", 2621))
    set_server(r1, "127.0.0.1", 2621)
    state_ok(r1, state)
    assert counters(r1)["user-configures"] == before + 1
    state = dict(START["r1"])
    set_server(r1, "127.0.0.1")
    state_ok(r1, state)
    assert counters(r1)["user-configures"] == before + 2


def test_server_ipv6(r1):
    "An IPv6 server, and back to the listener."
    state = dict(START["r1"], server=("::1", 2622))
    set_server(r1, "::1", 2622)
    state_ok(r1, state)
    set_server(r1, "127.0.0.1")
    state_ok(r1, START["r1"])


def test_next_hop_groups(r1):
    """Off and on again: zebra connects again with each change, the server
    is not configured again."""
    before = counters(r1)["user-configures"]
    set_flag(r1, "use-next-hop-groups", False)
    state_ok(r1, dict(START["r1"], nhg=False))
    set_flag(r1, "use-next-hop-groups", True)
    state_ok(r1, START["r1"])
    assert counters(r1)["user-configures"] == before


def test_route_replace(r1):
    "On and off again."
    set_flag(r1, "use-route-replace", True)
    state_ok(r1, dict(START["r1"], replace=True))
    set_flag(r1, "use-route-replace", False)
    state_ok(r1, START["r1"])


def test_server_delete(r1):
    """No server: zebra disconnects and connects to none. The server again:
    connected."""
    before = counters(r1)["user-disables"]
    delete_server(r1)
    state_ok(r1, dict(START["r1"], server=None))
    assert counters(r1)["user-disables"] == before + 1
    set_server(r1, "127.0.0.1")
    state_ok(r1, START["r1"])


# zebra's log lines of a connect attempt that failed
CONNECT_FAILED = ("fpm socket failed", "fpm connection failed")


@retry(retry_timeout=15)
def no_connect_attempt(router, since, start, seconds):
    """zebra's log has no line of a failed connect attempt after since, and
    seconds have passed since start: two of zebra's 3 second connect
    retries, observed. A connect attempt is not something zebra reports
    otherwise."""
    log = zebra_log(router)[since:]
    for line in CONNECT_FAILED:
        if line in log:
            return "zebra tried to connect: %s" % line
    if time.monotonic() - start < seconds:
        return "watching"
    return None


def test_server_delete_before_connect(r1):
    """A server configured and deleted before zebra's first connect attempt
    to it: zebra makes no attempt afterwards."""
    since = len(zebra_log(r1))
    set_server(r1, "127.0.0.1", 2799)
    delete_server(r1)
    start = time.monotonic()
    state_ok(r1, dict(START["r1"], server=None))
    wrong = no_connect_attempt(r1, since, start, 7)
    assert wrong is None, "%s: %s" % (r1.name, wrong)

    set_server(r1, "127.0.0.1")
    state_ok(r1, START["r1"])


def restart_mgmtd_with(router, state):
    """mgmtd restarts alone with a frr.conf whose frr-router holds state's
    settings (the saved file's YANG section otherwise kept). Its first
    configuration of zebra replaces the settings zebra holds."""
    router.vtysh_cmd("write memory")
    saved = router.cmd_raises("cat " + FRR_CONF)
    head, _, section = saved.partition(YANG_SECTION)
    data = json.loads(section) if section.strip() else {}
    router_tree = data.setdefault("frr-router:router", {})
    router_tree.pop("fpm", None)
    if fpm_data(state):
        router_tree["fpm"] = fpm_data(state)
    if not router_tree:
        del data["frr-router:router"]
    conf = head + YANG_SECTION + json.dumps(data, indent=2) + "\n"
    write_daemon_file(router, FRR_CONF, conf)
    router.net.killRouterDaemons(["mgmtd"])
    error = router.net.startRouterDaemons(["mgmtd"])
    assert error == "", error
    config_loads_ok(router)


def test_restart_mgmtd_drops_settings(r1):
    """zebra holds a server and the route replace off. mgmtd restarts with a
    file without FPM lines: zebra disconnects and holds the defaults."""
    restart_mgmtd_with(r1, DEFAULTS)
    state_ok(r1, DEFAULTS)


def test_restart_mgmtd_sets_settings(r1):
    """zebra holds the defaults. mgmtd restarts with a file that sets every
    setting away from its default: zebra holds them."""
    state = {"server": ("127.0.0.1", 2621), "nhg": False, "replace": False}
    restart_mgmtd_with(r1, state)
    state_ok(r1, state)


def test_restart_mgmtd_changes_settings(r1):
    """zebra holds the file's settings before. mgmtd restarts with another
    port and the next hop groups at their default: zebra connects to the
    listener."""
    state = {"server": ("127.0.0.1", DEFAULT_PORT), "nhg": True, "replace": False}
    restart_mgmtd_with(r1, state)
    state_ok(r1, state)


if __name__ == "__main__":
    import sys

    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
