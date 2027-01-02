# SPDX-License-Identifier: ISC
# Copyright (c) 2026 Robin Christ for partimus GmbH
"""
What a new TCP connection of a peer does to the session that is there
(RFC 4724 section 5, RFC 4271 section 6.8).

A live one means that the peer restarted, when graceful restart is on: the
session ends without a NOTIFICATION, its routes stay as stale, and the new
connection becomes the session, although the old one is still being cleared.
One that the peer has closed before r1 accepts it, as the loser of a connection
collision, means nothing. r1's bgpd is held while such a connection is opened
and closed, so that it finds it closed.

While a connection of the peer comes up, r1 opens none beside it: the peer would
take the late one for a restart. When the peer's ends before it is the session,
r1 opens its own at once, and when the peer says no more, after half of its
connect-retry time.

r1 has a neighbor for each graceful restart mode, one with a long connect-retry
time and a passive one, all of them at h1, whose speaker opens and closes the
connections.
"""

import functools
import json
import os
import signal
import subprocess

import pytest
from lib import topotest
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]
CWD = os.path.dirname(os.path.realpath(__file__))
R1 = "192.0.2.1"
UNSET, HELPER, RESTARTER, DISABLED = ("192.0.2.%d" % n for n in (2, 3, 4, 5))
GRACEFUL = {"unset": UNSET, "helper": HELPER, "restarter": RESTARTER}
MODES = dict(GRACEFUL, disable=DISABLED)
# connect-retry of 20 s
DIALLED, PASSIVE = "192.0.2.6", "192.0.2.7"
ROUTES = 1500


def build_topo(tgen):
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.add_router("r1"))
    switch.add_link(tgen.add_host("h1", "192.0.2.2/24", "via 192.0.2.1"))


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    for address in (HELPER, RESTARTER, DISABLED, DIALLED, PASSIVE):
        tgen.gears["h1"].cmd_raises("ip addr add %s/24 dev h1-eth0" % address)
    for name, router in tgen.routers().items():
        router.load_frr_config(
            os.path.join(CWD, name, "frr.conf"), extra_daemons=[("bgpd", "--model")]
        )
    tgen.start_router()


def teardown_module(_mod):
    get_topogen().stop_topology()


@pytest.fixture(name="speak")
def _speak():
    """The speaker at h1: speak(REQUEST, key=value...) gives its answer"""
    h1 = get_topogen().gears["h1"]
    speaker = h1.popen(
        ["python3", os.path.join(CWD, "speaker.py")],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        universal_newlines=True,
    )

    def speak(what, **request):
        # "from" is a word of Python
        request = {key.rstrip("_"): value for key, value in request.items()}
        speaker.stdin.write(json.dumps(dict(request, do=what)) + "\n")
        speaker.stdin.flush()
        answer = json.loads(speaker.stdout.readline())
        assert "error" not in answer, answer
        return answer

    yield speak
    speaker.stdin.close()
    speaker.wait(timeout=10)


class _Held:
    """bgpd of r1 does nothing while this is entered"""

    def __enter__(self):
        r1 = get_topogen().gears["r1"]
        self.daemon = r1.claim_locked_pidfile("/var/run/frr/bgpd.pid")
        assert self.daemon.signal(signal.SIGSTOP), "bgpd is not there"

    def __exit__(self, *_):
        assert self.daemon.signal(signal.SIGCONT), "bgpd is gone"


def _expect(func, what, desc):
    _, result = topotest.run_and_expect(func, what, count=60, wait=0.5)
    assert result == what, "%s: %s, not %s" % (desc, result, what)


def _neighbor(address):
    r1 = get_topogen().gears["r1"]
    shown = r1.vtysh_cmd("show bgp neighbors %s json" % address, isjson=True)
    return shown[address]


def _session(address):
    shown = _neighbor(address)
    return (
        shown["bgpState"],
        shown["connectionsEstablished"],
        shown["connectionsDropped"],
    )


def _routes(address):
    """How many routes r1 has of the neighbor, and how many of them are stale"""
    r1 = get_topogen().gears["r1"]
    shown = r1.vtysh_cmd("show bgp ipv4 unicast json", isjson=True)
    paths = [
        path
        for paths in shown.get("routes", {}).values()
        for path in paths
        if path["peerId"] == address
    ]
    return len(paths), len([path for path in paths if path.get("stale")])


def _ready(address):
    """r1 takes a connection of the neighbor: it has read its configuration,
    and the session before is over. Gives how often a session was up"""
    _expect(
        lambda: _neighbor(address)["bgpState"] in ("Active", "Connect"),
        True,
        "%s ready for a session" % address,
    )
    return _neighbor(address)["connectionsEstablished"]


def _established(speak, address, opener="peer"):
    """The session is up on the connection "first", with its routes. Gives
    its state and its counts"""
    before = _ready(address)
    if opener == "peer":
        speak("dial", name="first", from_=address, to=R1)
    else:
        # r1 does not dial while it waits for a peer that restarts: end with a
        # NOTIFICATION what an earlier case left
        speak("dial", name="before", from_=address, to=R1)
        _expect(lambda: _session(address)[0], "Established", "a session before")
        speak("leave", name="before", how="refused")
        before = _ready(address)
        speak("listen", from_=address)
        speak("take", name="first", from_=address)
    _expect(
        lambda: _session(address)[:2], ("Established", before + 1), "the first session"
    )
    speak("announce", name="first", count=ROUTES)
    _expect(functools.partial(_routes, address), (ROUTES, 0), "routes of the peer")
    return _session(address)


def _still_there(speak, address, session):
    """bgpd reads what the peer says on "first" after it was held, and the
    session is the one from before"""
    speak("announce", name="first", count=ROUTES + 1)
    _expect(
        lambda: (_session(address), _routes(address)),
        (session, (ROUTES + 1, 0)),
        "the session of before and one more route",
    )
    seen = speak("seen", name="first")
    assert (seen["notification"], seen["end"]) == (None, False), seen


def _over(speak, address):
    speak("leave", name="first", how="refused")
    _expect(lambda: _session(address)[0] != "Established", True, "the session is over")


@pytest.mark.parametrize("how", ["refused", "closed", "reset"])
@pytest.mark.parametrize("opener", ["peer", "r1"])
@pytest.mark.parametrize("mode", MODES)
def test_a_closed_connection_leaves_the_session(speak, mode, opener, how):
    """The peer opened a second connection and closed it again before bgpd
    accepts it: the session stays, with its routes"""
    address = MODES[mode]
    session = _established(speak, address, opener)
    with _Held():
        speak("dial", name="second", from_=address, to=R1)
        speak("leave", name="second", how=how)
    _still_there(speak, address, session)
    _over(speak, address)


@pytest.mark.parametrize("mode", MODES)
def test_a_closed_connection_leaves_one_that_comes_up(speak, mode):
    """The same while the first connection waits for the peer's KEEPALIVE: it
    becomes the session"""
    address = MODES[mode]
    before = _ready(address)
    speak("dial", name="first", from_=address, to=R1, slow=True)
    _expect(lambda: speak("seen", name="first")["keepalive"], 1, "r1's KEEPALIVE")
    with _Held():
        speak("dial", name="second", from_=address, to=R1)
        speak("leave", name="second", how="refused")
    # an answer of bgpd: it runs again
    _neighbor(address)
    speak("confirm", name="first")
    _expect(
        lambda: _session(address)[:2], ("Established", before + 1), "the first session"
    )
    seen = speak("seen", name="first")
    assert (seen["notification"], seen["end"]) == (None, False), seen
    _over(speak, address)


@pytest.mark.parametrize("restarted", [True, False], ids=["r-bit", "no-r-bit"])
@pytest.mark.parametrize("opener", ["peer", "r1"])
@pytest.mark.parametrize("mode", GRACEFUL)
def test_a_new_connection_is_a_restart(speak, mode, opener, restarted):
    """The peer lost its power, so r1 heard no end of the session, and opens a
    connection: the session ends without a NOTIFICATION and the new connection,
    the only one the peer opens, takes its place. The routes stay"""
    address = GRACEFUL[mode]
    _, ups, downs = _established(speak, address, opener)
    speak("dial", name="second", from_=address, to=R1, restarted=restarted)
    _expect(lambda: speak("seen", name="first")["end"], True, "the old session's end")
    assert speak("seen", name="first")["notification"] is None
    _expect(
        lambda: (_session(address), speak("seen", name="second")["notification"]),
        (("Established", ups + 1, downs + 1), None),
        "the session on the new connection",
    )
    assert not speak("seen", name="second")["end"]
    assert _routes(address) == (ROUTES, ROUTES), "the routes of before are stale"
    speak("announce", name="second", count=ROUTES)
    _expect(functools.partial(_routes, address), (ROUTES, 0), "routes told again")
    speak("leave", name="second", how="refused")
    _expect(lambda: _session(address)[0] != "Established", True, "the session is over")


def test_a_new_connection_without_graceful_restart(speak):
    """Without graceful restart the session stays and the new connection is
    refused, as a collision with an established one"""
    session = _established(speak, DISABLED)
    speak("dial", name="second", from_=DISABLED, to=R1)
    _expect(
        lambda: speak("seen", name="second")["notification"], [6, 7], "r1's refusal"
    )
    _still_there(speak, DISABLED, session)
    _over(speak, DISABLED)


def _coming_up(speak, address):
    """The connection "first" waits at r1 for the peer's KEEPALIVE, and the
    peer takes connections of r1 from now on. Gives how often a session was up"""
    before = _ready(address)
    if address == DIALLED:
        # _connect_timer_ends() has to see the timer before its end: behind it,
        # the next end is the one at which r1 dials
        _expect(
            lambda: (_connect_timer(address) or 0) >= 5000,
            True,
            "%s: the connect timer has some seconds left" % address,
        )
    speak("dial", name="first", from_=address, to=R1, slow=True)
    _expect(lambda: speak("seen", name="first")["keepalive"], 1, "r1's KEEPALIVE")
    speak("listen", from_=address)
    return before


def _connect_timer(address):
    return _neighbor(address).get("nextConnectTimerDueInMsecs")


def _connect_timer_ends(address):
    """r1's connect timer ran out: it is off, or it runs anew"""
    due = [None]

    def ended():
        last, due[0] = due[0], _connect_timer(address)
        return last is not None and (due[0] is None or due[0] > last)

    _, result = topotest.run_and_expect(ended, True, count=300, wait=0.2)
    assert result, "%s: the connect timer never ended, %s ms left" % (address, due)


def _no_dial(speak, address, within=2):
    assert speak("called", from_=address, within=within) == {
        "called": False
    }, "r1 opened a connection of its own"


def _is_the_session(speak, address, name, before):
    _expect(
        lambda: _session(address)[:2], ("Established", before + 1), "session on " + name
    )
    seen = speak("seen", name=name)
    assert (seen["notification"], seen["end"]) == (None, False), seen


def test_no_dial_beside_one_that_comes_up(speak):
    """r1's connect timer ends while the peer's connection is in OpenConfirm:
    r1 opens none, and that connection becomes the session"""
    before = _coming_up(speak, DIALLED)
    _connect_timer_ends(DIALLED)
    _no_dial(speak, DIALLED)
    speak("confirm", name="first")
    _is_the_session(speak, DIALLED, "first", before)
    _no_dial(speak, DIALLED)
    _over(speak, DIALLED)


@pytest.mark.parametrize("how", ["refused", "closed", "reset"])
def test_a_dial_when_the_other_ends(speak, how):
    """The peer's connection ends before it is the session: r1 opens its own at
    once, not at the next end of its connect timer"""
    before = _coming_up(speak, DIALLED)
    _connect_timer_ends(DIALLED)
    _no_dial(speak, DIALLED)
    speak("leave", name="first", how=how)
    assert speak("called", from_=DIALLED, within=3)["called"], "r1 does not dial"
    speak("take", name="own", from_=DIALLED)
    _is_the_session(speak, DIALLED, "own", before)
    speak("leave", name="own", how="refused")
    _expect(lambda: _session(DIALLED)[0] != "Established", True, "the session is over")


def test_a_dial_beside_a_silent_one(speak):
    """The peer says no more on its connection: r1 waits for half of its
    connect-retry time and opens its own. The peer's still wins the collision"""
    before = _coming_up(speak, DIALLED)
    _connect_timer_ends(DIALLED)
    _no_dial(speak, DIALLED)
    assert speak("called", from_=DIALLED, within=15)["called"], "r1 does not dial"
    assert not speak("seen", name="first")["end"]
    speak("take", name="own", from_=DIALLED)
    _expect(lambda: speak("seen", name="own")["notification"], [6, 7], "r1's refusal")
    speak("confirm", name="first")
    _is_the_session(speak, DIALLED, "first", before)
    _over(speak, DIALLED)


def test_a_passive_neighbor_never_dials(speak):
    """r1 is passive: it waits for the next connection of the peer"""
    before = _coming_up(speak, PASSIVE)
    speak("leave", name="first", how="closed")
    _no_dial(speak, PASSIVE, within=5)
    speak("dial", name="second", from_=PASSIVE, to=R1)
    _is_the_session(speak, PASSIVE, "second", before)
    speak("leave", name="second", how="refused")
    _expect(lambda: _session(PASSIVE)[0] != "Established", True, "the session is over")
