#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The settings of zebra's FPM (module dplane_fpm_nl) held by mgmtd under
/frr-zebra:zebra/frr-zebra-fpm:fpm: the server (address and port), the next
hop groups and the route replace semantics.

r1's zebra runs with the module and an FPM listener on 127.0.0.1:2620. Each
setting is set, changed and deleted, and each state is checked three ways:
mgmtd's running datastore, the running configuration and the module's own
"show fpm status". A change of the server makes zebra connect again once
("user-configures" of "show fpm counters"), a deleted server disconnects it.
A mgmtd restarted alone with a changed frr.conf replaces the settings zebra
holds, in both directions.

r2's zebra runs without the module. mgmtd holds r2's settings and sends
them to no daemon: r2's zebra never sees a node of frr-zebra-fpm, also
across a restart of its own, and starts clean.

The tests run in order and each starts from the state the one before left.
"""

import json
import os
import re
import time

import pytest
from lib.mgmt_edit import config, config_loads_ok, datastore
from lib.topogen import Topogen
from lib.topotest import write_daemon_file
from munet.testing.util import retry

CWD = os.path.dirname(os.path.realpath(__file__))

pytestmark = [pytest.mark.fpm, pytest.mark.mgmtd]

FPM = "/frr-zebra:zebra/frr-zebra-fpm:fpm"
FRR_CONF = "/etc/frr/frr.conf"
DEFAULT_PORT = 2620

# the state of the settings: the server as (address, port) or None, the
# next hop groups and the route replace semantics
DEFAULTS = {"server": None, "nhg": True, "replace": True}

# the states the routers' frr.conf start with
START = {
    "r1": {"server": ("127.0.0.1", DEFAULT_PORT), "nhg": True, "replace": False},
    "r2": {"server": ("127.0.0.1", 2700), "nhg": False, "replace": True},
}


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = Topogen({"s1": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(
        os.path.join(CWD, "settings/r1/frr.conf"),
        extra_daemons=[("zebra", "-M dplane_fpm_nl"), ("fpm_listener", "")],
    )
    tgen.gears["r2"].load_frr_config(os.path.join(CWD, "settings/r2/frr.conf"))
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@pytest.fixture(scope="module")
def r1(tgen):
    return tgen.gears["r1"]


@pytest.fixture(scope="module")
def r2(tgen):
    return tgen.gears["r2"]


def held(router):
    """The settings in mgmtd's running datastore, as a state. ValueError
    when mgmtd shows no tree for them."""
    data = datastore(router, "running", FPM)
    # mgmtd shows the tree from the node the path selects
    fpm = data.get("frr-zebra-fpm:fpm", {})
    server = fpm.get("server")
    if server is not None:
        server = (server.get("address"), server.get("port", DEFAULT_PORT))
    return {
        "server": server,
        "nhg": fpm.get("use-next-hop-groups", True),
        "replace": fpm.get("use-route-replace", True),
    }


def lines_of(state):
    "The lines of the running configuration for state."
    lines = []
    if state["server"]:
        address, port = state["server"]
        line = "fpm address %s" % address
        if port != DEFAULT_PORT:
            line += " port %d" % port
        lines.append(line)
    if not state["nhg"]:
        lines.append("no fpm use-next-hop-groups")
    if not state["replace"]:
        lines.append("no fpm use-route-replace")
    return lines


def written(router):
    "The FPM lines of the running configuration."
    return [
        line.strip()
        for line in router.vtysh_cmd("show running-config").splitlines()
        if re.match(r"(no )?fpm ", line.strip())
    ]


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
    "What mgmtd holds and writes against state: a list of texts."
    wrong = []
    try:
        have = held(router)
    except ValueError as error:
        return ["mgmtd's running datastore has no tree of %s: %s" % (FPM, error)]
    for key in DEFAULTS:
        if have[key] != state[key]:
            wrong.append("datastore %s: %s, not %s" % (key, have[key], state[key]))
    lines = written(router)
    if lines != lines_of(state):
        wrong.append("running configuration: %s, not %s" % (lines, lines_of(state)))
    return wrong


@retry(retry_timeout=30)
def wait_state(router, state, module=True):
    """mgmtd's running datastore and the running configuration hold state,
    and so does the module's status where zebra runs with the module."""
    wrong = held_wrong(router, state)
    if module:
        wrong += status_wrong(router, state)
    return None if not wrong else "; ".join(wrong)


def state_ok(router, state, module=True):
    wrong = wait_state(router, state, module=module)
    assert wrong is None, "%s: %s" % (router.name, wrong)


def counters(router):
    return json.loads(router.vtysh_cmd("show fpm counters json"))


def configure(router, *lines):
    config(router, "configure terminal\n%s\nend\n" % "\n".join(lines))


def set_state(router, state):
    "Configure state through vtysh."
    lines = []
    if state["server"]:
        lines += lines_of({"server": state["server"], "nhg": True, "replace": True})
    else:
        lines.append("no fpm address")
    lines.append(("" if state["nhg"] else "no ") + "fpm use-next-hop-groups")
    lines.append(("" if state["replace"] else "no ") + "fpm use-route-replace")
    configure(router, *lines)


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


def zebra_ignores(router):
    """router's zebra, without the module, takes no FPM setting: mgmtd sends
    it none and its log names no node of frr-zebra-fpm."""
    assert not config_subscribed(
        router
    ), "%s: mgmtd sends the FPM settings to zebra" % (router.name)
    log = zebra_log(router)
    assert "frr-zebra-fpm" not in log, "%s: zebra's log names frr-zebra-fpm:\n%s" % (
        router.name,
        "\n".join(line for line in log.splitlines() if "frr-zebra-fpm" in line),
    )


def test_start(r1, r2):
    """frr.conf's settings hold at the start. r1's zebra takes them and
    connects to the listener, r2's zebra (without the module) takes none and
    mgmtd holds them."""
    state_ok(r1, START["r1"])
    state_ok(r2, START["r2"], module=False)
    assert config_subscribed(r1), "r1: mgmtd does not send the FPM settings to zebra"
    zebra_ignores(r2)
    config_loads_ok(r1)
    config_loads_ok(r2)


def test_server_port(r1):
    """Another port: zebra connects to it once and is not connected (no
    listener there). The default port again: connected."""
    before = counters(r1)["user-configures"]
    state = dict(START["r1"], server=("127.0.0.1", 2621))
    configure(r1, "fpm address 127.0.0.1 port 2621")
    state_ok(r1, state)
    assert counters(r1)["user-configures"] == before + 1
    state = dict(START["r1"])
    configure(r1, "fpm address 127.0.0.1")
    state_ok(r1, state)
    assert counters(r1)["user-configures"] == before + 2


def test_server_ipv6(r1):
    "An IPv6 server, and back to the listener."
    state = dict(START["r1"], server=("::1", 2622))
    configure(r1, "fpm address ::1 port 2622")
    state_ok(r1, state)
    configure(r1, "fpm address 127.0.0.1")
    state_ok(r1, START["r1"])


def test_next_hop_groups(r1):
    """Off and on again: zebra connects again with each change, the server
    is not configured again."""
    before = counters(r1)["user-configures"]
    configure(r1, "no fpm use-next-hop-groups")
    state_ok(r1, dict(START["r1"], nhg=False))
    configure(r1, "fpm use-next-hop-groups")
    state_ok(r1, START["r1"])
    assert counters(r1)["user-configures"] == before


def test_route_replace(r1):
    "On and off again."
    configure(r1, "fpm use-route-replace")
    state_ok(r1, dict(START["r1"], replace=True))
    configure(r1, "no fpm use-route-replace")
    state_ok(r1, START["r1"])


def test_server_delete(r1):
    """No server: zebra disconnects and connects to none. The server again:
    connected."""
    before = counters(r1)["user-disables"]
    configure(r1, "no fpm address")
    state_ok(r1, dict(START["r1"], server=None))
    assert counters(r1)["user-disables"] == before + 1
    configure(r1, "fpm address 127.0.0.1")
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
    configure(r1, "fpm address 127.0.0.1 port 2799")
    configure(r1, "no fpm address")
    start = time.monotonic()
    state_ok(r1, dict(START["r1"], server=None))
    wrong = no_connect_attempt(r1, since, start, 7)
    assert wrong is None, "%s: %s" % (r1.name, wrong)

    configure(r1, "fpm address 127.0.0.1")
    state_ok(r1, START["r1"])


def restart_mgmtd_with(router, state):
    """mgmtd restarts alone with a frr.conf whose FPM lines are state's (the
    saved file's other lines kept). Its first configuration of zebra
    replaces the settings zebra holds."""
    router.vtysh_cmd("write memory")
    saved = router.cmd_raises("cat " + FRR_CONF)
    lines = [line for line in saved.splitlines() if not re.match(r"(no )?fpm ", line)]
    at = next((i for i, line in enumerate(lines) if line == "end"), len(lines))
    conf = "\n".join(lines[:at] + lines_of(state) + lines[at:]) + "\n"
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


def test_without_module_changes(r2):
    """Changes of r2's settings: mgmtd holds them, r2's zebra takes none."""
    state = {"server": ("::1", 2701), "nhg": True, "replace": False}
    set_state(r2, state)
    state_ok(r2, state, module=False)
    zebra_ignores(r2)
    set_state(r2, DEFAULTS)
    state_ok(r2, DEFAULTS, module=False)
    set_state(r2, START["r2"])
    state_ok(r2, START["r2"], module=False)
    zebra_ignores(r2)


@retry(retry_timeout=30)
def wait_zebra_ready(router, address):
    """zebra is a backend of mgmtd again, has its first configuration and
    holds the address of its interface."""
    out = router.vtysh_cmd("show mgmt backend-adapter all json", isjson=True)
    states = {a["name"]: a["initialConfig"] for a in out.get("adapters", [])}
    if states.get("zebra") != "sent":
        return "zebra's first configuration: %s" % states.get("zebra")
    ifname = "%s-eth0" % router.name
    out = json.loads(router.vtysh_cmd("show interface %s json" % ifname))
    addresses = [a.get("address") for a in out.get(ifname, {}).get("ipAddresses", [])]
    if address not in addresses:
        return "%s has %s, not %s" % (ifname, addresses, address)
    return None


def test_without_module_zebra_restart(r2):
    """r2's zebra restarts while mgmtd holds FPM settings: it starts clean,
    takes its other configuration and none of the FPM settings."""
    r2.net.killRouterDaemons(["zebra"])
    error = r2.net.startRouterDaemons(["zebra"])
    assert error == "", error
    config_loads_ok(r2)
    wrong = wait_zebra_ready(r2, "192.0.2.2/24")
    assert wrong is None, "r2: %s" % wrong
    state_ok(r2, START["r2"], module=False)
    zebra_ignores(r2)


if __name__ == "__main__":
    import sys

    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
