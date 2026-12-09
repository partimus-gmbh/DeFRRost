#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
RPKI configured through the model (frr-bgp-rpki), bgpd --model -M rpki.

r2 starts with the tree of r2/frr.conf: l3vpn default with the cache of
preference 1 at r1 (port 15432), the tenant red (VRF vrf10) with the cache
at r3. r1 runs RTR caches on ports 15432 and 15433 of both its addresses,
r3 one on port 15432 (the rtrd.py of bgp_rpki_topo1: each logs the
connections it takes, from and to which address, and the queries).

- Both VRFs connect from the section at the start.
- A commit that leaves rpki alone touches no connection. A change of a
  timer restarts the connection of its VRF only: one new connection.
- polling-period, retry-interval, expire-interval: created, changed and
  deleted at run time, each with one restart, the value in show rpki
  configuration; a short polling period brings Serial Queries.
- cache: host and tcp/port changed move the connection; source-address
  created, changed and deleted: the cache sees the connection come from
  that address, then from the interface's again; a second cache
  is added beside a running one and takes over when the first goes; an
  ssh cache is created, changed (its known-hosts-file deleted too: the
  show forms leave it out) and deleted; the last cache deleted ends
  the connection, the rpki of a VRF deleted ends it too.
- Refused, running and candidate unchanged: expire shorter than polling,
  an ssh cache by host name, a source-address of the other family.
- A bgpd started with the tree (cold start) connects as before.
- r4 runs bgpd --model without the rpki module: a commit with rpki is
  refused while it runs. Committed while it is stopped, its start takes
  the tree, runs BGP and says in its log that rpki is not applied.
"""

import json
import os
import re
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import config_loads_ok, datastore, edit_ok, edit_refused
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

SERVICES = "/frr-services:services"
BASE = SERVICES + "/l3vpn[name='default']/frr-bgp:bgp"
RPKI = BASE + "/frr-bgp-rpki:rpki"
RED = SERVICES + "/l3vpn[name='red']/frr-bgp:bgp"
RED_RPKI = RED + "/frr-bgp-rpki:rpki"
MODULE = "frr-bgp-rpki:rpki"

# the texts of the refusals: yang/frr-bgp-rpki.yang, bgpd/bgp_model_rpki.h
EXPIRE = "expire-interval must not be shorter than polling-period."
SSH_NAME = "bgpd reaches an ssh cache by its address only, host must be an IP address"
SOURCE_FAMILY = "source-address and host are addresses of different families"
NO_MODULE = (
    "bgpd runs without its rpki module (-M rpki), remove the RPKI configuration "
    "or start bgpd with the module"
)

# the RTR server of bgp_rpki_topo1, with its table vrps.csv
RTRD = os.path.join(CWD, "../bgp_rpki_topo1/r1/rtrd.py")
# the caches: (router, port) of each rtrd.py
CACHES = (("r1", 15432), ("r1", 15433), ("r3", 15432))
CONNECTION = re.compile(
    r"New connection from: \('([^']+)', \d+\) to: \('([^']+)', (\d+)\)"
)


def build_topo(tgen):
    for name in ("r1", "r2", "r3", "r4"):
        tgen.add_router(name)
    tgen.add_switch("s1").add_link(tgen.gears["r1"])
    tgen.gears["s1"].add_link(tgen.gears["r2"])
    tgen.add_switch("s2").add_link(tgen.gears["r2"])
    tgen.gears["s2"].add_link(tgen.gears["r3"])
    tgen.add_switch("s3").add_link(tgen.gears["r4"])


@pytest.fixture(scope="module")
def tgen(request):
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    r2 = tgen.gears["r2"]
    # the VRF of the tenant red, before bgpd starts with the tree
    r2.cmd_raises("ip link add vrf10 type vrf table 10")
    r2.cmd_raises("ip link set vrf10 up")
    r2.cmd_raises("ip link set r2-eth1 master vrf10")
    tgen.gears["r1"].load_frr_config(daemons=["zebra"])
    tgen.gears["r3"].load_frr_config()
    r2.load_frr_config(extra_daemons=[("bgpd", "--model -M rpki")])
    tgen.gears["r4"].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    servers = []
    for name, port in CACHES:
        router = tgen.gears[name]
        servers.append(
            router.popen(
                [
                    "python3",
                    RTRD,
                    log_file(tgen, name, port),
                    str(port),
                ]
            )
        )
    yield tgen
    for server in servers:
        server.kill()
        server.wait()
    tgen.stop_topology()


def log_file(tgen, name, port):
    return os.path.join(tgen.logdir, name, "rtrd-%d.log" % port)


def wait_for(check, what, count=60, wait=1):
    """Run check until it answers None, at most count times wait seconds
    apart. Fail with what and its last answer."""
    _, result = topotest.run_and_expect(check, None, count=count, wait=wait)
    assert result is None, "%s: %s" % (what, result)


def log_lines(tgen, name, port):
    path = log_file(tgen, name, port)
    return tgen.gears[name].cmd_raises("cat %s" % path).splitlines()


def connections(tgen, name, port):
    "The connections the cache of name on port took: (from, to) addresses, oldest first."
    found = [CONNECTION.search(line) for line in log_lines(tgen, name, port)]
    return [(m.group(1), m.group(2)) for m in found if m]


def queries_since_last_connection(tgen, name, port):
    "The Serial Queries the cache got on its last connection."
    lines = log_lines(tgen, name, port)
    last = max(i for i, line in enumerate(lines) if CONNECTION.search(line))
    return len([line for line in lines[last:] if ">Serial query" in line])


def show(router, cmd):
    out = router.vtysh_cmd(cmd)
    assert out.strip(), "%s: no answer to %s" % (router.name, cmd)
    return json.loads(out)


def vrf_arg(vrf):
    return " vrf %s" % vrf if vrf else ""


def configuration(router, vrf=None):
    return show(router, "show rpki configuration%s json" % vrf_arg(vrf))


def servers(router, vrf=None):
    "The caches of the VRF by preference."
    got = show(router, "show rpki cache-server%s json" % vrf_arg(vrf))
    assert "servers" in got, got
    return {server["preference"]: server for server in got["servers"]}


def synced(router, host, port, group=1, vrf=None):
    """A check: the VRF's connection is in sync with group, whose cache at
    host and port is connected."""

    def check():
        got = show(router, "show rpki cache-connection%s json" % vrf_arg(vrf))
        if got.get("connectedGroup") != group:
            return "not connected to group %d: %s" % (group, got)
        for conn in got.get("connections", []):
            if (
                conn["preference"] == group
                and conn["host"] == host
                and str(conn["port"]) == str(port)
                and conn["state"] == "connected"
            ):
                return None
        return "no connected cache %s port %s: %s" % (host, port, got)

    return check


def no_connection(router, vrf=None):
    def check():
        got = show(router, "show rpki cache-connection%s json" % vrf_arg(vrf))
        if got.get("error") == "No connection to RPKI cache server.":
            return None
        return "still connected: %s" % got

    return check


def one_more_connection(tgen, name, port, before, want_from=None, want_to=None):
    """A check: the cache of name on port took exactly one connection more
    than before, from want_from and to want_to where given."""

    def check():
        got = connections(tgen, name, port)
        if len(got) != len(before) + 1:
            return "%d connections where %d were due: %s" % (
                len(got),
                len(before) + 1,
                got,
            )
        last_from, last_to = got[-1]
        if want_from and last_from != want_from:
            return "the last connection came from %s, not %s" % (last_from, want_from)
        if want_to and last_to != want_to:
            return "the last connection went to %s, not %s" % (last_to, want_to)
        return None

    return check


def restarted(tgen, change, what, name="r1", port=15432, host="192.0.2.1", vrf=None):
    """Apply change (a callable): the cache of name on port takes one new
    connection, which comes to sync. Then the count is still one more."""
    r2 = tgen.gears["r2"]
    before = connections(tgen, name, port)
    change()
    wait_for(one_more_connection(tgen, name, port, before), what)
    wait_for(synced(r2, host, port, vrf=vrf), what + ": not in sync")
    assert len(connections(tgen, name, port)) == len(before) + 1, (
        "%s: more than one new connection" % what
    )


def rpki_merge(router, data, xpath=RPKI):
    edit_ok(router, "merge", xpath, {MODULE: data})


def cache(preference=1, host="192.0.2.1", port=15432, **leaves):
    entry = {"preference": preference, "host": host, "tcp": {"port": port}}
    entry.update(leaves)
    return entry


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    for name in ("r1", "r2", "r3", "r4"):
        config_loads_ok(tgen.gears[name])


def test_both_vrfs_connect_from_the_section(tgen):
    r2 = tgen.gears["r2"]
    wait_for(synced(r2, "192.0.2.1", 15432), "l3vpn default", count=90)
    wait_for(synced(r2, "192.0.3.3", 15432, vrf="vrf10"), "red", count=90)
    for vrf in (None, "vrf10"):
        got = configuration(r2, vrf)
        assert got["enabled"] is True and got["serversCount"] == 1, got
        assert got["retryIntervalSeconds"] == 5, got
        assert got["pollingPeriodSeconds"] == 3600, got
        assert got["expireIntervalSeconds"] == 7200, got

    def prefixes():
        got = show(r2, "show rpki prefix-table json")
        if got.get("ipv4PrefixCount") != 3 or got.get("ipv6PrefixCount") != 1:
            return "prefix table: %s" % got
        return None

    wait_for(prefixes, "the prefixes of r1's cache")
    assert connections(tgen, "r1", 15432)[-1] == ("192.0.2.2", "192.0.2.1")


def test_a_commit_without_rpki_touches_no_connection(tgen):
    """A commit of another leaf of the instance, then a change of a timer:
    one new connection, the timer's."""
    r2 = tgen.gears["r2"]
    red = connections(tgen, "r3", 15432)

    def change():
        edit_ok(
            r2, "merge", BASE, {"frr-bgp:bgp": {"log-neighbor-state-changes": True}}
        )
        rpki_merge(r2, {"retry-interval": 6})

    restarted(tgen, change, "the timer after a commit of another leaf")
    assert configuration(r2)["retryIntervalSeconds"] == 6
    # red's connection stays as it is
    assert connections(tgen, "r3", 15432) == red


def test_polling_period(tgen):
    r2 = tgen.gears["r2"]
    restarted(
        tgen, lambda: rpki_merge(r2, {"polling-period": 2}), "polling-period created"
    )
    assert configuration(r2)["pollingPeriodSeconds"] == 2

    def polls():
        count = queries_since_last_connection(tgen, "r1", 15432)
        return None if count >= 2 else "%d Serial Queries" % count

    wait_for(polls, "the Serial Queries of a polling period of 2 s")
    restarted(
        tgen, lambda: rpki_merge(r2, {"polling-period": 3}), "polling-period changed"
    )
    assert configuration(r2)["pollingPeriodSeconds"] == 3
    restarted(
        tgen,
        lambda: edit_ok(r2, "delete", RPKI + "/polling-period"),
        "polling-period deleted",
    )
    assert configuration(r2)["pollingPeriodSeconds"] == 3600


def test_retry_interval(tgen):
    r2 = tgen.gears["r2"]
    restarted(
        tgen,
        lambda: edit_ok(r2, "delete", RPKI + "/retry-interval"),
        "retry-interval deleted",
    )
    assert configuration(r2)["retryIntervalSeconds"] == 600
    restarted(
        tgen, lambda: rpki_merge(r2, {"retry-interval": 4}), "retry-interval created"
    )
    assert configuration(r2)["retryIntervalSeconds"] == 4
    # back to the value of r2/frr.conf, which a start of bgpd loads again
    restarted(
        tgen, lambda: rpki_merge(r2, {"retry-interval": 5}), "retry-interval changed"
    )
    assert configuration(r2)["retryIntervalSeconds"] == 5


def test_expire_interval(tgen):
    r2 = tgen.gears["r2"]
    restarted(
        tgen,
        lambda: rpki_merge(r2, {"expire-interval": 4000}),
        "expire-interval created",
    )
    assert configuration(r2)["expireIntervalSeconds"] == 4000
    restarted(
        tgen,
        lambda: rpki_merge(r2, {"expire-interval": 5000}),
        "expire-interval changed",
    )
    assert configuration(r2)["expireIntervalSeconds"] == 5000
    restarted(
        tgen,
        lambda: edit_ok(r2, "delete", RPKI + "/expire-interval"),
        "expire-interval deleted",
    )
    assert configuration(r2)["expireIntervalSeconds"] == 7200


def test_refusals(tgen):
    r2 = tgen.gears["r2"]
    before = connections(tgen, "r1", 15432)
    edit_refused(
        r2, "merge", RPKI, {MODULE: {"expire-interval": 1000}}, EXPIRE, SERVICES
    )
    edit_refused(
        r2,
        "merge",
        RPKI,
        {MODULE: {"polling-period": 7201}},
        EXPIRE,
        SERVICES,
    )
    ssh = {
        "preference": 3,
        "host": "cache.example",
        "ssh": {"port": 22, "user": "rpki", "private-key-file": "/etc/frr/rpki"},
    }
    edit_refused(r2, "merge", RPKI, {MODULE: {"cache": [ssh]}}, SSH_NAME, SERVICES)
    edit_refused(
        r2,
        "merge",
        RPKI,
        {MODULE: {"cache": [cache(preference=4, **{"source-address": "2001:db8::2"})]}},
        SOURCE_FAMILY,
        SERVICES,
    )
    wait_for(synced(r2, "192.0.2.1", 15432), "the connection after the refusals")
    assert connections(tgen, "r1", 15432) == before


def test_cache_host_and_port(tgen):
    r2 = tgen.gears["r2"]
    before = connections(tgen, "r1", 15432)
    rpki_merge(r2, {"cache": [cache(host="192.0.2.11")]})
    wait_for(
        one_more_connection(tgen, "r1", 15432, before, want_to="192.0.2.11"),
        "host changed",
    )
    wait_for(synced(r2, "192.0.2.11", 15432), "host changed: not in sync")
    before = connections(tgen, "r1", 15433)
    rpki_merge(r2, {"cache": [cache(host="192.0.2.11", port=15433)]})
    wait_for(
        one_more_connection(tgen, "r1", 15433, before, want_to="192.0.2.11"),
        "tcp/port changed",
    )
    wait_for(synced(r2, "192.0.2.11", 15433), "tcp/port changed: not in sync")
    got = servers(r2)
    assert list(got) == [1], got
    assert got[1]["mode"] == "tcp" and got[1]["host"] == "192.0.2.11", got
    assert got[1]["port"] == "15433", got
    restarted(
        tgen,
        lambda: rpki_merge(r2, {"cache": [cache()]}),
        "the cache back at its start",
    )


def test_source_address(tgen):
    """source-address created, changed and deleted: each time one new
    connection, which r1's cache sees coming from that address."""
    r2 = tgen.gears["r2"]
    for source, want_from in (
        ("192.0.2.22", "192.0.2.22"),
        ("192.0.2.23", "192.0.2.23"),
        (None, "192.0.2.2"),
    ):
        before = connections(tgen, "r1", 15432)
        if source:
            rpki_merge(r2, {"cache": [cache(**{"source-address": source})]})
        else:
            edit_ok(r2, "delete", RPKI + "/cache[preference='1']/source-address")
        what = "source-address %s" % (source or "deleted")
        wait_for(
            one_more_connection(tgen, "r1", 15432, before, want_from=want_from), what
        )
        wait_for(synced(r2, "192.0.2.1", 15432), what + ": not in sync")
        got = servers(r2)[1]
        if source:
            assert got.get("source") == source, got
        else:
            assert "source" not in got, got


def test_a_second_cache(tgen):
    """Preference 2 beside 1: the connection stays with 1. Without 1 it
    moves to 2, with 1 again back to 1."""
    r2 = tgen.gears["r2"]
    rpki_merge(r2, {"cache": [cache(preference=2, port=15433)]})
    assert sorted(servers(r2)) == [1, 2]
    wait_for(synced(r2, "192.0.2.1", 15432, group=1), "the first cache")
    edit_ok(r2, "delete", RPKI + "/cache[preference='1']")
    wait_for(synced(r2, "192.0.2.1", 15433, group=2), "the second cache alone")
    assert sorted(servers(r2)) == [2]
    rpki_merge(r2, {"cache": [cache()]})
    wait_for(synced(r2, "192.0.2.1", 15432, group=1), "the first cache again")
    edit_ok(r2, "delete", RPKI + "/cache[preference='2']")
    assert sorted(servers(r2)) == [1]


def test_an_ssh_cache(tgen):
    "An ssh cache of preference 3 beside the tcp one: created, changed, deleted."
    r2 = tgen.gears["r2"]
    ssh = {
        "preference": 3,
        "host": "192.0.2.1",
        "ssh": {
            "port": 22,
            "user": "rpki",
            "private-key-file": "/etc/frr/rpki",
            "known-hosts-file": "/etc/frr/known",
        },
    }
    rpki_merge(r2, {"cache": [ssh]})
    got = servers(r2)[3]
    assert (
        got["mode"] == "ssh" and got["host"] == "192.0.2.1" and got["port"] == 22
    ), got
    assert got["username"] == "rpki", got
    assert got["clientPrivkeyPath"] == "/etc/frr/rpki", got
    assert got["serverHostkeyPath"] == "/etc/frr/known", got
    ssh["ssh"]["user"] = "rtr"
    ssh["ssh"]["known-hosts-file"] = "/etc/frr/known2"
    rpki_merge(r2, {"cache": [ssh]})
    got = servers(r2)[3]
    assert (
        got["username"] == "rtr" and got["serverHostkeyPath"] == "/etc/frr/known2"
    ), got
    # known-hosts-file is optional: without it no key in json, none in text
    edit_ok(r2, "delete", RPKI + "/cache[preference='3']/ssh/known-hosts-file")
    got = servers(r2)[3]
    assert got["username"] == "rtr" and "serverHostkeyPath" not in got, got
    text = r2.vtysh_cmd("show rpki cache-server")
    line = [line for line in text.splitlines() if "protocol: ssh" in line]
    assert len(line) == 1, text
    assert "username: rtr" in line[0], text
    assert "server_hostkey_path" not in line[0] and "null" not in line[0], text
    edit_ok(r2, "delete", RPKI + "/cache[preference='3']")
    assert sorted(servers(r2)) == [1]
    wait_for(synced(r2, "192.0.2.1", 15432), "the tcp cache beside the ssh one")


def test_the_last_cache_and_the_rpki_of_a_vrf(tgen):
    r2 = tgen.gears["r2"]
    edit_ok(r2, "delete", RPKI + "/cache[preference='1']")
    wait_for(no_connection(r2), "without a cache")
    assert configuration(r2)["enabled"] is False
    restarted(tgen, lambda: rpki_merge(r2, {"cache": [cache()]}), "the cache again")
    # the rpki of red: deleted ends its connection, the default VRF's stays
    edit_ok(r2, "delete", RED_RPKI)
    wait_for(no_connection(r2, "vrf10"), "red without rpki")
    got = configuration(r2, "vrf10")
    assert got["enabled"] is False and got["retryIntervalSeconds"] == 600, got
    wait_for(synced(r2, "192.0.2.1", 15432), "l3vpn default beside red")
    restarted(
        tgen,
        lambda: rpki_merge(
            r2, {"retry-interval": 5, "cache": [cache(host="192.0.3.3")]}, RED_RPKI
        ),
        "red's rpki again",
        name="r3",
        host="192.0.3.3",
        vrf="vrf10",
    )
    # a timer of red restarts red's connection, not the default VRF's
    before = connections(tgen, "r1", 15432)
    restarted(
        tgen,
        lambda: rpki_merge(r2, {"polling-period": 1000}, RED_RPKI),
        "red's polling-period",
        name="r3",
        host="192.0.3.3",
        vrf="vrf10",
    )
    assert configuration(r2, "vrf10")["pollingPeriodSeconds"] == 1000
    assert configuration(r2)["pollingPeriodSeconds"] == 3600
    assert connections(tgen, "r1", 15432) == before


def test_cold_start(tgen):
    "bgpd started with the running tree connects both VRFs with their settings."
    r2 = tgen.gears["r2"]
    want = {vrf: (configuration(r2, vrf), servers(r2, vrf)) for vrf in (None, "vrf10")}
    r2.net.killRouterDaemons(["bgpd"])
    r2.net.startRouterDaemons(["bgpd"])
    config_loads_ok(r2)
    wait_for(synced(r2, "192.0.2.1", 15432), "l3vpn default after the start", count=90)
    wait_for(
        synced(r2, "192.0.3.3", 15432, vrf="vrf10"), "red after the start", count=90
    )
    for vrf, (config, caches) in want.items():
        assert configuration(r2, vrf) == config
        assert servers(r2, vrf) == caches


def backend(router, present=True):
    def check():
        out = router.vtysh_cmd("show mgmt backend-adapter all")
        if ("bgpd" in out) == present:
            return None
        return "bgpd %s a backend of mgmtd: %s" % (
            "is not" if present else "is still",
            out,
        )

    return check


def test_without_the_module(tgen):
    r4 = tgen.gears["r4"]
    xpath = SERVICES + "/l3vpn[name='default']/frr-bgp:bgp/frr-bgp-rpki:rpki"
    data = {MODULE: {"cache": [cache(host="192.0.4.1")]}}
    wait_for(backend(r4), "r4's bgpd is no backend of mgmtd")
    edit_refused(r4, "merge", xpath, data, NO_MODULE, SERVICES)

    r4.net.killRouterDaemons(["bgpd"])
    wait_for(backend(r4, present=False), "r4's bgpd did not stop")
    edit_ok(r4, "merge", xpath, data)
    r4.net.startRouterDaemons(["bgpd"])
    config_loads_ok(r4)
    wait_for(backend(r4), "r4's bgpd did not come back")

    def runs():
        out = r4.vtysh_cmd("show bgp state-text")
        if "router bgp 65004" not in out:
            return "r4 runs no instance of AS 65004: %s" % out
        return None

    wait_for(runs, "r4's BGP after its start")
    log = r4.cmd_raises("cat %s/bgpd.log" % r4.gearlogdir)
    assert "the RPKI configuration is not applied" in log, log[-2000:]
    assert datastore(r4, "running", xpath), "the rpki of r4 is not in running"


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
