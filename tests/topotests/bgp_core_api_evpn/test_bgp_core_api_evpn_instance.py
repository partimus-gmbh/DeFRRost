# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What the commands of the l2vpn evpn node of an instance answer and change,
command by command: the exact bytes and the result code of every answer, taken
from bgpd's vty socket, and the complete change of bgpd's running configuration
(lib/vty_recorder.py).

The commands: [no] flooding, [no] autort rfc8365-compatible (hidden,
deprecated), [no] default-originate, dup-addr-detection in its three forms,
[no] mac-vrf soo, [no] advertise <afi> <safi>, [no] use-es-l3nhg, [no]
disable-ead-evi-rx and -tx, [no] ead-es-frag evi-limit, [no]
enable-resolve-overlay-index, [no] advertise-pip, [no] ead-es-route-target
export. All are installed in the l2vpn evpn node only, and are given in
the default instance and in VRF RED. `advertise-all-vni` is given
as a step where a command needs EVPN on, and taken back.

Each table is a list of steps (context, command), each command in a
session of its own after the lines of its context. What is due is the
recorded table of the same name under vty_rows_instance/, taken from the code
before the commands were moved (pytest option --vty-record) and never
written by a comparing run. Each table ends with the configuration it
started from, so the tables pass alone and in any order. The multihoming
settings and the EAD-ES route-targets are the process's: only the EVPN
instance of the process sets them, another instance's command is refused,
and they show in the l2vpn evpn node of the EVPN instance only.

Seen in the tables: a
removal that names another value than the one in place (`no flooding
<mode>`, `no mac-vrf soo X`, `no ead-es-frag evi-limit N`) changes nothing
and answers "% Value does not match with config" with CMD_SUCCESS;
`no mac-vrf soo` in RED is refused as the set is; `no
dup-addr-detection max-moves N time T` with a matching N and another T
resets nothing; `advertise-pip ip A mac M` with the IP in place
stores the MAC. Kept: `advertise-pip` is accepted in the default
instance without EVPN on (nothing printed). A table sees no route: the
calls out are the probe's (tests/bgpd/test_bgp_evpn_cli_instance.c).
"""

import os

import pytest
from lib import vty_recorder
from lib.topogen import Topogen

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.skip(
        reason="tests a classic BGP command that is gone: the recorded vty answers of the classic EVPN commands"
    ),
]

CWD = os.path.dirname(os.path.realpath(__file__))

DEF = ["router bgp 65001", "address-family l2vpn evpn"]
RED = ["router bgp 65001 vrf RED", "address-family l2vpn evpn"]

FLOODING = [
    (DEF, "flooding disable"),
    (DEF, "flooding disable"),
    (DEF, "flooding head-end-replication"),
    (DEF, "flooding disable"),
    (DEF, "no flooding head-end-replication"),
    (DEF, "no flooding disable"),
    (RED, "flooding disable"),
    (RED, "no flooding disable"),
]

AUTORT = [
    (DEF, "autort rfc8365-compatible"),
    (DEF, "autort rfc8365-compatible"),
    (DEF, "no autort rfc8365-compatible"),
    (DEF, "no autort rfc8365-compatible"),
    (RED, "autort rfc8365-compatible"),
    (RED, "no autort rfc8365-compatible"),
]

DEFAULT_ORIGINATE = [
    (RED, "default-originate ipv4"),
    (RED, "default-originate ipv4"),
    (RED, "default-originate ipv6"),
    (RED, "no default-originate ipv4"),
    (RED, "no default-originate ipv4"),
    (RED, "no default-originate ipv6"),
    (DEF, "default-originate ipv4"),
    (DEF, "no default-originate ipv4"),
]

DAD = [
    (RED, "dup-addr-detection"),
    (RED, "dup-addr-detection freeze permanent"),
    (RED, "no dup-addr-detection"),
    (DEF, "dup-addr-detection"),
    (DEF, "advertise-all-vni"),
    (DEF, "dup-addr-detection max-moves 7 time 30"),
    (DEF, "dup-addr-detection freeze 60"),
    (DEF, "no dup-addr-detection max-moves 8 time 30"),
    (DEF, "no dup-addr-detection max-moves 7 time 31"),
    (DEF, "dup-addr-detection max-moves 7 time 30"),
    (DEF, "no dup-addr-detection max-moves 7 time 30"),
    (DEF, "no dup-addr-detection freeze 61"),
    (DEF, "no dup-addr-detection freeze permanent"),
    (DEF, "no dup-addr-detection freeze 60"),
    (DEF, "dup-addr-detection freeze permanent"),
    (DEF, "no dup-addr-detection freeze permanent"),
    (DEF, "no dup-addr-detection"),
    (DEF, "no dup-addr-detection"),
    (DEF, "dup-addr-detection"),
    (DEF, "no advertise-all-vni"),
]

MACVRF_SOO = [
    (RED, "mac-vrf soo 65001:5"),
    (RED, "mac-vrf soo foo"),
    (DEF, "mac-vrf soo foo"),
    (DEF, "mac-vrf soo 65001:5"),
    (DEF, "mac-vrf soo 65001:5"),
    (DEF, "mac-vrf soo 10.0.0.1:6"),
    (RED, "no mac-vrf soo"),
    (DEF, "mac-vrf soo 65001:5"),
    (DEF, "no mac-vrf soo 65001:9"),
    (DEF, "no mac-vrf soo"),
]

ADVERTISE = [
    (RED, "advertise ipv4 unicast"),
    (RED, "advertise ipv4 unicast"),
    (RED, "advertise ipv4 unicast gateway-ip"),
    (RED, "advertise ipv4 unicast"),
    (RED, "advertise ipv4 unicast route-map RM1"),
    (RED, "advertise ipv4 unicast route-map NOPE"),
    (RED, "advertise ipv4 unicast skip-evpn-imported"),
    (RED, "no advertise ipv4 unicast skip-evpn-imported"),
    (RED, "no advertise ipv4 unicast route-map RM1"),
    (RED, "no advertise ipv4 unicast route-map NOPE"),
    (RED, "no advertise ipv4 unicast gateway-ip"),
    (RED, "no advertise ipv4 unicast"),
    (RED, "no advertise ipv4 unicast"),
    (RED, "advertise ipv6 unicast gateway-ip route-map RM1 skip-evpn-imported"),
    (RED, "no advertise ipv6 unicast"),
    (RED, "advertise ipv4 vpn"),
    (RED, "advertise ipv4 vpn route-map RM1"),
    (RED, "no advertise ipv4 vpn"),
    (RED, "advertise ipv6 vpn"),
    (RED, "no advertise ipv6 vpn"),
    (RED, "advertise ipv4 multicast"),
    (RED, "advertise ipv4 vpn gateway-ip skip-evpn-imported"),
    (RED, "advertise ipv6 vpn skip-evpn-imported"),
    (RED, "no advertise ipv6 multicast"),
    (RED, "no advertise ipv4 vpn gateway-ip skip-evpn-imported"),
    (RED, "no advertise ipv4 vpn gateway-ip"),
    (DEF, "advertise ipv4 unicast"),
    (DEF, "no advertise ipv4 unicast"),
]

MULTIHOMING = [
    (DEF, "use-es-l3nhg"),
    (DEF, "no use-es-l3nhg"),
    (RED, "use-es-l3nhg"),
    (DEF, "use-es-l3nhg"),
    (DEF, "disable-ead-evi-rx"),
    (DEF, "disable-ead-evi-rx"),
    (RED, "no disable-ead-evi-rx"),
    (DEF, "no disable-ead-evi-rx"),
    (RED, "disable-ead-evi-tx"),
    (DEF, "disable-ead-evi-tx"),
    (DEF, "no disable-ead-evi-tx"),
    (DEF, "ead-es-frag evi-limit 10"),
    (RED, "ead-es-frag evi-limit 20"),
    (DEF, "no ead-es-frag evi-limit 99"),
    (DEF, "no ead-es-frag evi-limit 10"),
]

RESOLVE = [
    (RED, "enable-resolve-overlay-index"),
    (DEF, "enable-resolve-overlay-index"),
    (DEF, "enable-resolve-overlay-index"),
    (RED, "no enable-resolve-overlay-index"),
    (DEF, "no enable-resolve-overlay-index"),
    (DEF, "no enable-resolve-overlay-index"),
]

ADVERTISE_PIP = [
    (DEF, "advertise-pip"),
    (DEF, "no advertise-pip"),
    (RED, "advertise-pip"),
    (RED, "advertise-pip ip 10.0.0.9"),
    (RED, "advertise-pip ip 10.0.0.9 mac 00:00:00:00:00:aa"),
    (RED, "advertise-pip ip 10.0.0.8 mac 00:00:00:00:00:aa"),
    (RED, "advertise-pip ip 10.0.0.7 mac 00:00:00:00:00:aa"),
    (RED, "no advertise-pip ip 10.0.0.1"),
    (RED, "no advertise-pip ip 10.0.0.7 mac 00:00:00:00:00:bb"),
    (RED, "no advertise-pip ip 10.0.0.7 mac 00:00:00:00:00:aa"),
    (RED, "no advertise-pip"),
    (RED, "no advertise-pip"),
    (RED, "advertise-pip ip 0.0.0.0"),
    (RED, "advertise-pip"),
    (DEF, "advertise-all-vni"),
    (DEF, "advertise-pip"),
    (DEF, "no advertise-pip ip 10.0.0.1"),
    (DEF, "no advertise-all-vni"),
]

EAD_ES_RT = [
    (DEF, "ead-es-route-target export 65001:10"),
    (DEF, "advertise-all-vni"),
    (RED, "ead-es-route-target export 65001:10"),
    (DEF, "ead-es-route-target export foo"),
    (DEF, "ead-es-route-target export 65001:10"),
    (DEF, "ead-es-route-target export 65001:10"),
    (DEF, "ead-es-route-target export 10.0.0.1:11"),
    (DEF, "no ead-es-route-target export 65001:12"),
    (RED, "no ead-es-route-target export 65001:10"),
    (DEF, "no ead-es-route-target export 65001:10"),
    (DEF, "no ead-es-route-target export 10.0.0.1:11"),
    (DEF, "no advertise-all-vni"),
]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"

    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    for router in tgen.routers().values():
        router.load_frr_config()
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def check(tgen, name, steps):
    "The steps answer and change what the recorded table of name says."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    bad = vty_recorder.check_table(
        tgen.gears["r1"],
        steps,
        os.path.join(CWD, "vty_rows_instance", name + ".json"),
        tgen.logdir,
        vty_recorder.recording(),
    )
    assert not bad, "\n".join(bad)


def test_flooding(tgen):
    check(tgen, "flooding", FLOODING)


def test_autort_rfc8365(tgen):
    check(tgen, "autort", AUTORT)


def test_default_originate(tgen):
    check(tgen, "default_originate", DEFAULT_ORIGINATE)


def test_dup_addr_detection(tgen):
    check(tgen, "dad", DAD)


def test_macvrf_soo(tgen):
    check(tgen, "macvrf_soo", MACVRF_SOO)


def test_advertise_type5(tgen):
    check(tgen, "advertise", ADVERTISE)


def test_multihoming_settings(tgen):
    check(tgen, "multihoming", MULTIHOMING)


def test_resolve_overlay_index(tgen):
    check(tgen, "resolve", RESOLVE)


def test_advertise_pip(tgen):
    check(tgen, "advertise_pip", ADVERTISE_PIP)


def test_ead_es_route_target(tgen):
    check(tgen, "ead_es_rt", EAD_ES_RT)
