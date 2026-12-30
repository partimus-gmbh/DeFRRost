# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
mgmtd's startup configuration and the first configuration of its backends.

mgmtd sends a backend that connects its first configuration only once its
startup configuration is complete: at once when /etc/frr/frr.conf is
absent at its start, else when a load request has ended (vtysh -b or -f),
at the latest 60 s after mgmtd's start.
`show mgmt backend-adapter all` tells the state (Startup-Config), whether
running holds a whole startup configuration (Running-Config), and for each
backend whether it holds configuration (Holds-Config) and whether its first
configuration is held, not in sync or sent (Initial-Config). A backend that
holds configuration gets its first configuration only once running is
whole: a load of a file that was applied. A backend tells by `mgmt backend test apply-state` whether it is connected
and has its first configuration (initialConfig).

r1 runs mgmtd, zebra and staticd. r1/frr.conf holds a static SID of
staticd, the profile datacenter, an access list, and a policy with the prefix
list that it asks.
"""

import json
import os
import re

from lib import topotest
from lib.policy_statements import ACCESS
from lib.mgmt_apply_order import apply_state
from lib.static_sids import has_sid, staticd_sids

BACKENDS = ["zebra", "staticd"]
FRR_CONF = "/etc/frr/frr.conf"
BOUND = 60
# the static SID of the configuration
SID = "fcbb:bbbb:1:fe09::/64"
DEBUG = "debug northbound callbacks configuration"

LOADED = "complete: a configuration load ended"
NO_FILE = "complete: there is no integrated configuration file"
TIMED_OUT = "complete: no configuration load ended within %d s" % BOUND
WAITING = "waiting for a load of %s" % FRR_CONF

NOT_IN_SYNC = "not in sync"
WHOLE = "whole"
NOT_WHOLE = "not whole"

# the roots of zebra and staticd the callbacks are looked for in. A policy has
# none, a daemon builds it from the whole tree.
ROOTS = ("frr-defaults:defaults", ACCESS)


def adapters_text(router):
    return router.vtysh_cmd("show mgmt backend-adapter all")


def startup_config(router):
    "mgmtd's Startup-Config line, None without one."
    found = re.search(r"^\s*Startup-Config:\s*(.*?)\s*$", adapters_text(router), re.M)
    return found.group(1) if found else None


def running_config(router):
    "mgmtd's Running-Config line, None without one."
    found = re.search(r"^\s*Running-Config:\s*(.*?)\s*$", adapters_text(router), re.M)
    return found.group(1) if found else None


def adapter_lines(router, field):
    "{backend name: its line field} of mgmtd's backend adapters."
    got = {}
    name = None
    for line in adapters_text(router).splitlines():
        words = line.split(":", 1)
        if len(words) != 2:
            continue
        key, value = words[0].strip(), words[1].strip()
        if key == "Client":
            name = value
        elif key == field and name:
            got[name] = value
    return got


def initial_configs(router):
    "{backend name: its Initial-Config line} of mgmtd's backend adapters."
    return adapter_lines(router, "Initial-Config")


def adapters_json(router):
    "`show mgmt backend-adapter all json`, parsed."
    out = router.vtysh_cmd("show mgmt backend-adapter all json")
    try:
        return json.loads(out)
    except ValueError as error:
        raise AssertionError("no JSON from mgmtd (%s):\n%s" % (error, out))


def not_in_sync_ok(router, daemons=BACKENDS):
    """Every daemon of daemons is connected, holds configuration, and mgmtd
    keeps its first configuration from it: running is not whole."""
    wait_connected(router, daemons)
    states = initial_configs(router)
    holds = adapter_lines(router, "Holds-Config")
    wrong = {
        d: (states.get(d), holds.get(d))
        for d in daemons
        if states.get(d) != NOT_IN_SYNC or holds.get(d) != "yes"
    }
    assert not wrong, "mgmtd does not show these as not in sync: %s\n%s" % (
        wrong,
        adapters_text(router),
    )
    state = running_config(router)
    assert state and state.startswith(NOT_WHOLE), state
    got = [d for d in daemons if apply_state(router, d).get("initialConfig")]
    assert not got, "%s got a first configuration on this connection" % got


def in_sync_ok(router, daemons=BACKENDS):
    "Every daemon of daemons has its first configuration and running is whole."
    wait_first_config(router, daemons)
    states = initial_configs(router)
    wrong = {d: states.get(d) for d in daemons if states.get(d) != "sent"}
    assert not wrong, "mgmtd shows these not sent: %s" % wrong
    assert running_config(router) == WHOLE, adapters_text(router)


def wait_connected(router, daemons):
    "Every daemon of daemons is connected to mgmtd, within 30 s."

    def check():
        down = [d for d in daemons if not apply_state(router, d).get("connected")]
        return None if not down else "not connected to mgmtd: %s" % down

    ok, why = topotest.run_and_expect(check, None, count=60, wait=0.5)
    assert ok, why


def held_ok(router, daemons=BACKENDS):
    """Every daemon of daemons is connected to mgmtd and has no first
    configuration from it, and mgmtd says it holds it."""
    wait_connected(router, daemons)
    # a backend's first configuration follows its subscription by 50 ms
    got = [d for d in daemons if apply_state(router, d).get("initialConfig")]
    assert not got, (
        "%s got the first configuration before mgmtd's startup configuration "
        "is complete" % got
    )
    states = initial_configs(router)
    wrong = {d: states.get(d) for d in daemons if states.get(d) != "held"}
    assert not wrong, "mgmtd does not show these as held: %s\n%s" % (
        wrong,
        adapters_text(router),
    )


def wait_first_config(router, daemons=BACKENDS, timeout=30):
    "Every daemon of daemons has its first configuration within timeout s."

    def check():
        missing = [
            d for d in daemons if not apply_state(router, d).get("initialConfig")
        ]
        return None if not missing else "no first configuration: %s" % missing

    ok, why = topotest.run_and_expect(check, None, count=int(timeout * 2), wait=0.5)
    assert ok, why


def log_size(router, daemon):
    return os.path.getsize(os.path.join(router.gearlogdir, daemon + ".log"))


def debug_on(router, daemons=BACKENDS):
    "Log the callbacks of daemons. Returns the size of each one's log."
    offsets = {}
    for daemon in daemons:
        router.vtysh_cmd(DEBUG, daemon=daemon)
        offsets[daemon] = log_size(router, daemon)
    return offsets


def debug_off(router, daemons=BACKENDS):
    for daemon in daemons:
        router.vtysh_cmd("no " + DEBUG, daemon=daemon)


def root_callbacks(router, daemon, offset):
    """The callbacks daemon logged after offset of its log for a node under
    one of ROOTS, as (event, op, xpath, value)."""
    with open(os.path.join(router.gearlogdir, daemon + ".log"), "rb") as log:
        log.seek(offset)
        text = log.read().decode("utf-8", "replace")
    return re.findall(
        r"northbound callback: event \[(\w+)\] op \[(\w+)\] "
        r"xpath \[(/(?:%s).*?)\] value \[(.*)\]$" % "|".join(ROOTS),
        text,
        re.M,
    )


def no_root_callbacks(router, offsets, event=None):
    """None of the daemons of offsets ran a callback under ROOTS since, of
    the event event if given (apply: what changes the daemon)."""
    found = {}
    for daemon, offset in offsets.items():
        got = [
            cb
            for cb in root_callbacks(router, daemon, offset)
            if event in (None, cb[0])
        ]
        if got:
            found[daemon] = got
    assert not found, "callbacks under the replaced roots: %s" % found


def applied_once(router, offsets):
    """Since offsets, zebra applied the profile datacenter once and deleted
    nothing under ROOTS: its first configuration was complete."""
    got = root_callbacks(router, "zebra", offsets["zebra"])
    applied = [
        value.split(":")[-1]
        for event, op, xpath, value in got
        if event == "apply" and xpath == "/frr-defaults:defaults/profile"
    ]
    assert applied == ["datacenter"], "zebra applied the profiles %s" % applied
    deleted = [xpath for event, op, xpath, value in got if op == "destroy"]
    assert not deleted, "zebra deleted %s" % deleted


def sid_ok(router):
    "staticd runs the static SID of the configuration."

    def check():
        if has_sid(router, SID):
            return None
        return "no SID %s: %s" % (SID, staticd_sids(router))

    ok, why = topotest.run_and_expect(check, None, count=60, wait=0.5)
    assert ok, why


def run_ok(router, command):
    "Run command on router, it must exit 0. Returns its output."
    status, out, err = router.net.cmd_status(command, warn=False)
    assert status == 0, "%s exited %s\n%s%s" % (command, status, out, err)
    return out


def restart_mgmtd(router):
    """Stop mgmtd alone and start it again, the other daemons keep running.
    It loads no frr.conf of its own accord."""
    router.net.killRouterDaemons(["mgmtd"])
    error = router.net.startRouterDaemons(["mgmtd"], replay_config=False)
    assert error == "", "starting mgmtd: %s" % error
