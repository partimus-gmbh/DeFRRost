# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraClientSession(frrtest.TestMultiOut):
    program = "./test_zebra_client_session"


# the cases of test_zebra_client_session.c, in the order it runs them
CASES = [
    "another protocol's graceful restart keeps bgpd's remote MACs",
    "bgpd's own graceful restart sweeps its remote MACs it did not refresh",
    "a late word of the old life leaves a MAC of the new one",
    "a restart handed over sweeps the remote MACs the old life left",
    "a restart handed over keeps the remote MACs the new life sent",
    "a restart handed over sweeps the remote VTEPs the old life left",
    "a restart handed over keeps a VTEP sent in the second of the close",
    "bgpd said a host, a segment's peer and a gateway's path",
    "what it did not say again behind its restart goes",
    "what it said again stays",
    "a session that closes last takes what it said",
    "a session that closes last leaves what the new one said",
    "the length of a full buffer can be said",
    "zebra reads each word of a full buffer",
    "a route with all next hops and labels is made",
    "zebra reads each of its next hops",
    "a route that no message has room for is refused",
    "also into a buffer that grows",
    "a sweep in turns leaves what bgpd says between two of them",
    "a sweep in turns takes nothing of a session that closes between two of them",
    "a sweep in turns goes on with the next restart that completes",
    "an ES route behind a restart leaves the next hop",
    "so does an ES route that goes and comes again",
    "the end of the restart takes the next hop that was not said again",
    "a next hop taken back goes, also when its session ends first",
    "a word that waits is done for a session that is kept",
    "a word that waits goes where a tenant alone is kept",
    "a word that waits goes with a session without graceful restart",
    "a next hop goes with a bgpd without graceful restart",
    "a next hop goes with the stale time",
    "a new session's word of graceful restart holds for the end of the old one",
    "a second close under the inherited timer goes when the timer fires",
    "a lookup of a protocol and instance finds the newest session",
    "a label manager session that connects first has the lower number",
    "a lookup finds the highest number, the label manager first",
    "each life has its two sessions, the label manager first",
    "a label manager session that connects last has the higher number",
    "a lookup finds the highest number, the label manager last",
    "each life has its two sessions, the label manager last",
    "each of three lives has its two sessions",
    "the synchronous session takes no graceful restart state",
    "the next asynchronous session takes the graceful restart state as its client",
    "the remote EVPN adds a session queued go with its close",
    "the remote EVPN deletes a session queued stay after its close",
    "the next session's queued EVPN work stays at the old one's close",
    "a replay waits for the words of the session before",
    "it goes on when that session closes and takes them",
    "the labels a session queued go with its graceful end",
    "the labels a session queued go with its end",
    "the label manager session's close closes the ordinary session first",
    "the ordinary session's close closes the label manager session after it",
    "an old life's close leaves the sessions of the new life",
    "the new life's sessions share fate with each other",
    "a VRF label goes with its protocol's session, another protocol's stays",
    "a session is heard until its successor says HELLO",
    "an older session is not heard about routes, groups and EVPN",
    "the newest session is heard",
    "a session is not heard again when its successor is gone",
    "an older session is not heard behind the end of the newer one",
    "an older session does not end the wait of a restart",
    "an older session asks for nothing and takes nothing back",
    "the newest session gives graceful restart up",
    "pimd and pim6d are both there",
    "pim6d outlives pimd",
    "vrrpd wants its device up",
    "a late up of the older vrrpd is dropped",
    "neither its leave nor its end takes the new one's word",
    "the new one leaves the device, it is held once more",
    "its end takes its word",
]

for case in CASES:
    TestZebraClientSession.okfail(case)
