# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
ExaBGP 6 as an independent EVPN peer of FRR in a topotest.

It records every message a neighbor sends: the octets as they came off the
wire and ExaBGP's own decoding of them, one JSON object per message
(lib/exabgp6_record.py is the ExaBGP API process that writes them). A test
decodes the octets with lib/evpn_wire.py, which follows the RFC text, and
checks that ExaBGP decoded the same routes. It can also announce routes,
the same JSON file as lib/exabgp6_evpn.py takes, which is the program it
runs: ExaBGP's own reactor, the routes added to its static routes.

ExaBGP runs in a namespace of the topology from a spare address and
connects to each neighbor. The FRR side configures it as a passive
neighbor. It listens on no port (the namespace's bgpd may have 179).
"""

import json
import os
import subprocess

from lib import evpn_wire
from lib.in_memory import InMemory

EXABGP6 = "/opt/exabgp6/bin/python"
LIB = os.path.dirname(os.path.realpath(__file__))
LAUNCHER = os.path.join(LIB, "exabgp6_evpn.py")
RECORDER = os.path.join(LIB, "exabgp6_record.py")

# The hold time of a session with ExaBGP, for both ends: the session takes
# the lower of the two. A test that counts what a session carried counts
# from one OPEN, so the session must outlive a stall of the runner, which
# can last longer than half a minute. A test that wants a session down
# stops ExaBGP or sends a NOTIFICATION: the connection closes, no hold
# time runs out.
HOLD = 180
KEEPALIVE = HOLD // 3

# root in the namespace, no command line socket (its helper would run the
# launcher again), no listener
ENV = [
    "exabgp_daemon_user=root",
    "exabgp_daemon_drop=false",
    "exabgp_api_cli=false",
    "exabgp_tcp_bind=",
]

NEIGHBOR = """neighbor %(peer)s {
	router-id %(local)s;
	local-address %(local)s;
	local-as %(local_as)d;
	peer-as %(peer_as)d;
	hold-time %(hold)d;
%(restart)s	family {
		l2vpn evpn;
	}
	api {
		processes [ record ];
		neighbor-changes;
		receive {
			parsed;
			packets;
			consolidate;
			open;
			update;
			notification;
		}
		send {
			notification;
		}
	}
}
"""

# a neighbor that restarts gracefully (RFC 4724, Restart Time 120 s) and sends
# no End-of-RIB of its own
RESTART = """	manual-eor true;
	capability {
		graceful-restart 120;
	}
"""

PROCESS = """process record {
	run %s %s %s;
	encoder json;
}
"""


def installed():
    return os.path.exists(EXABGP6)


class Peer:
    """One ExaBGP 6 in node's namespace at address local, a BGP neighbor of
    each address of peers (iBGP in local_as unless peer_as says
    otherwise). With manual_eor it has the Graceful Restart capability and
    sends the End-of-RIB only when the test calls end_of_rib(). The first
    OPEN after start() says that ExaBGP restarted (RFC 4724 3, Restart
    State): a bgpd that restarts waits for its End-of-RIB only when ExaBGP
    stayed up and connects again."""

    def __init__(
        self,
        node,
        logdir,
        name,
        local,
        peers,
        local_as=65000,
        peer_as=None,
        manual_eor=False,
    ):
        self.node = node
        self.local = local
        self.peers = list(peers)
        self.local_as = local_as
        self.peer_as = peer_as or local_as
        self.manual_eor = manual_eor
        self.name = name
        self.logdir = logdir
        # where ExaBGP reads and writes while it runs: a disk that holds a write
        # up would hold up the session and all that a test waits for
        self.files = None
        self.proc = None

    def _path(self, form):
        name = form % self.name
        if self.files is None:
            return os.path.join(self.logdir, name)
        return self.files.path(name)

    @property
    def conf(self):
        return self._path("%s.conf")

    @property
    def routes(self):
        return self._path("%s-routes.json")

    @property
    def record(self):
        return self._path("%s-messages.jsonl")

    @property
    def log(self):
        return self._path("%s.log")

    def start(self, routes=()):
        """Start ExaBGP with a new record, announcing routes (see
        lib/exabgp6_evpn.py for their form) to every neighbor."""
        self.stop()
        self.files = InMemory(self.logdir, ["%s.log" % self.name])
        text = PROCESS % (EXABGP6, RECORDER, self.record)
        for peer in self.peers:
            text += NEIGHBOR % {
                "peer": peer,
                "local": self.local,
                "local_as": self.local_as,
                "peer_as": self.peer_as,
                "hold": HOLD,
                "restart": RESTART if self.manual_eor else "",
            }
        with open(self.conf, "w") as f:
            f.write(text)
        with open(self.routes, "w") as f:
            json.dump(list(routes), f)
        with open(self.record, "w"):
            pass
        with open(self.log, "a") as log:
            self.proc = self.node.popen(
                ["env"] + ENV + [EXABGP6, LAUNCHER, self.conf, self.routes],
                stdout=log,
                stderr=log,
            )

    def end_of_rib(self):
        """Send the End-of-RIB of L2VPN EVPN on each established session: an
        UPDATE with an MP_UNREACH_NLRI (RFC 4760) without a route."""
        raw = self.routes + ".raw"
        attribute = bytes([0x80, 15, 3, 0, 25, 70])
        body = bytes([0, 0, 0, len(attribute)]) + attribute
        message = b"\xff" * 16 + bytes([0, 19 + len(body), 2]) + body
        with open(raw + ".new", "w", encoding="utf-8") as f:
            f.write(message.hex() + "\n")
        os.rename(raw + ".new", raw)

    def running(self):
        """None while ExaBGP runs, else why not: its exit status and the end
        of its log (a configuration it refused ends it at once)."""
        if self.proc is None:
            return "ExaBGP not started"
        if self.proc.poll() is None:
            return None
        with open(self.log, encoding="utf-8", errors="replace") as f:
            tail = f.read()[-2000:]
        return "ExaBGP exited with %s: %s" % (self.proc.returncode, tail)

    def stop(self):
        "End ExaBGP. Its files are in the log directory then, under the same names."
        proc, self.proc = self.proc, None
        if proc is None:
            return
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            # ExaBGP may lose SIGTERM in its own signal handler
            proc.kill()
            proc.wait()
        self.files.keep()

    def messages(self, peer=None, kind=None):
        """The recorded messages in order, of one neighbor and one type
        (open, update, notification) if given. A line ExaBGP has not
        finished writing is left for the next call."""
        out = []
        with open(self.record, encoding="utf-8") as f:
            for line in f:
                if not line.endswith("\n"):
                    break
                m = json.loads(line)
                n = m.get("neighbor", {})
                if peer and n.get("address", {}).get("peer") != peer:
                    continue
                if kind and m.get("type") != kind:
                    continue
                out.append(m)
        return out

    def mark(self, peer):
        """The position of peer's recording now: updates(peer, since=mark)
        are the UPDATE messages peer sent after it."""
        return len(self.messages(peer))

    def updates(self, peer, since=0):
        """The UPDATE messages peer sent (after the mark since, see mark()),
        each as (decoded, exabgp): the octets decoded by lib/evpn_wire.py
        and ExaBGP's message as it gave it. A message the RFC layout does
        not allow raises WireError."""
        out = []
        for m in self.messages(peer)[since:]:
            n = m["neighbor"]
            if m.get("type") != "update" or n.get("direction") != "receive":
                continue
            if "header" not in m:
                # ExaBGP's own, see rib()
                continue
            raw = bytes.fromhex(m["header"][2:] + m["body"][2:])
            out.append((evpn_wire.update(evpn_wire.message(raw)), m))
        return out

    def check_session_kept(self, peer, since):
        """None when peer's session lasted from the mark since (see mark())
        on, else what ended it. A session end removes every route without
        a withdrawal, so a check of the UPDATEs alone misses it."""
        for m in self.messages(peer)[since:]:
            if session_ended(m):
                return "%s: the session ended after the mark: %s" % (
                    peer,
                    m.get("type"),
                )
            n = m.get("neighbor", {})
            if m.get("type") == "open" and n.get("direction") == "receive":
                return "%s: a new session started after the mark" % peer
        return None

    def check_no_announcement(self, peer, since, rtype):
        """None when peer announced no route of type rtype after the mark
        since (see mark()), else the routes it announced. The RIB cannot
        show this: a route announced and withdrawn again is not in it."""
        found = [
            evpn_wire.route_key(r)
            for u, _ in self.updates(peer, since)
            for r in u["announce"]
            if r["type"] == rtype
        ]
        if found:
            return "%s announced %s" % (peer, found)
        return None

    def rib(self, peer):
        """{route key: route} of what peer advertises now: its UPDATE
        messages replayed in order. A route carries its attributes, next
        hop and the ExaBGP decoding of the message that announced it."""
        rib = {}
        for m in self.messages(peer):
            n = m["neighbor"]
            if session_ended(m):
                # the routes of a closed session are gone, whether a
                # NOTIFICATION or the transport ended it
                rib = {}
                continue
            if n.get("direction") != "receive":
                continue
            if m.get("type") == "open":
                # a new session: the routes of an earlier one are gone
                rib = {}
                continue
            if m.get("type") != "update" or "header" not in m:
                # without octets it is no message of the peer: ExaBGP drops the
                # routes of the session before at End-of-RIB, and tells of it
                continue
            raw = bytes.fromhex(m["header"][2:] + m["body"][2:])
            u = evpn_wire.update(evpn_wire.message(raw))
            for r in u["withdraw"]:
                rib.pop(evpn_wire.route_key(r), None)
            for r in u["announce"]:
                r = dict(
                    r,
                    attrs=u["attrs"],
                    nexthop=u["nexthop"],
                    mp_reach=u.get("mp_reach"),
                    exabgp=m,
                )
                rib[evpn_wire.route_key(r)] = r
        return rib

    def notifications(self, peer=None):
        """NOTIFICATION messages exchanged with peer, either direction, since
        the current session's OPEN: an earlier one ended an earlier
        session."""
        out = []
        for m in self.messages(peer):
            if m.get("type") == "open":
                if m["neighbor"].get("direction") == "receive":
                    out = []
            elif m.get("type") == "notification":
                out.append(m)
        return out


def session_ended(m):
    """True for a recorded message that ends the session: a NOTIFICATION
    either way, or ExaBGP's note that the session went down (the API's
    neighbor-changes, also when the transport closed without one)."""
    if m.get("type") == "notification":
        return True
    return m.get("type") == "state" and m["neighbor"].get("state") == "down"


def exabgp_routes(m):
    """ExaBGP's decoding of the EVPN routes an UPDATE message announced:
    [(next hop, route)] in the order of the message."""
    update = m["neighbor"]["message"].get("update", {})
    out = []
    for nh, routes in update.get("announce", {}).get("l2vpn evpn", {}).items():
        for r in routes:
            out.append((nh, r))
    return out


def exabgp_communities(m):
    "ExaBGP's decoding of the extended communities of an UPDATE message."
    attr = m["neighbor"]["message"].get("update", {}).get("attribute", {})
    return attr.get("extended-community", [])
