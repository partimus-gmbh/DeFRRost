# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraEvpnFull(frrtest.TestMultiOut):
    program = "./test_zebra_evpn_full"


# the cases of test_zebra_evpn_full.c, in the order it runs them
CASES = [
    "a request after the read sent its adds: one more read, its DONE after it",
    "a request received before the read sent its adds joins it",
    "a request with no read running starts one",
    "a request while a read for another client runs: one more read",
    "a request during the extra read: one more read again",
    "a request under a steady stream of requests gets its DONE after its read",
    "the requests kept while EVPN was off join the read when it goes on",
    "EVPN off while a read runs: the waiting requests parked",
    "the client of the running read goes: its requests go",
    "a client closes during its read: the request of the next one gets the following read",
    "a parked request of a session gone since is answered to nobody",
    "a request kept before the configuration was read, its session gone: no answer",
    "a request kept before the configuration was read, a new session at the flush: no answer to it",
    "the kernel reads of an aborted read end unseen in the next read",
    "only the running read's own kernel reads count, with their retries",
    "the echo of a SYNC carries the id of its session's last SYNC",
    "a SYNC of a session gone since is echoed to nobody",
    "EVPN off: the SYNC waiting for its echo is dropped",
    "a DONE names the VRF of the read that answered it",
    'a "not ready" DONE names the VRF it answers for',
    "every order: a commit, a VRF event, the start and an ALL leave the underlay asked for selected",
    "every order: at rest the tables were read for the selection and no request waits",
    "every order: no read while EVPN is off, before the start is over, before the configuration is read or once zebra ends",
    "every order: an ALL gets ready once, from a read begun after it, and not ready each time EVPN is off with it",
    "every order: each full read has a cause of its own when it begins",
    "every order: a session gets nothing another one asked for",
    "every order: a session that is there when a new selection is read gets a ready of that read",
    "every order: no answer is kept for nobody",
    "every order: no bridge domain is read alone while a full read is still to begin",
    "every order: no bridge domain is told while a full read is still to begin",
    "every order: a ready names the VRF its read was for and says whether that was complete",
]

for case in CASES:
    TestZebraEvpnFull.okfail(case)
