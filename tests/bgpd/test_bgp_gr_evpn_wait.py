# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpGrEvpnWait(frrtest.TestMultiOut):
    program = "./test_bgp_gr_evpn_wait"


# The cases in the order the program prints them.
for case in [
    "no EVPN instance holds no table",
    "an EVPN instance that does not restart holds no table",
    "an EVPN wait still to open holds the tables with an L3VNI",
    "an EVPN instance in helper mode holds no table",
    "the restart of bgpd waits for the load and for the open tables",
    "a load whose time is up is a load that is over",
    "the restart of bgpd waits for a second load too",
    "the restart of bgpd looks again by itself",
    "no wait opens because the rest of bgpd restarts",
    "a table without a wait has no second tier",
    "an unopened table with a neighbor to wait for can still open",
    "a table done while the EVPN wait is open is not complete",
    "the end of the EVPN wait completes the tables it held",
    "the end of the EVPN wait leaves a table whose own wait is open",
    "an EVPN wait that never opened has not ended",
    "a peerless instance holds its tables until the EVPN wait ends",
    "a later load opens no wait again, no neighbor",
    "a load ends the wait for neighbors that are shut now",
    "a route that goes in an open wait leaves its timer",
    "a route that goes in an open wait leaves its timer, fib suppress",
    "a route the kernel got in an open wait leaves its timer",
    "the last route the kernel got completes a wait that ended",
    "the end of the EVPN wait selects the imports",
    "the end of the EVPN wait selects the imports, fib suppress",
    "an open wait can end in every order of events",
    "a tenant with a route completes in every order of events",
    "a tenant whose neighbor sent nothing completes in every order",
    "a tenant without neighbors completes in every order",
    "a tenant that ended its wait unopened completes in every order",
    "imports are selected before their table is complete",
    "imports are selected before their table is complete, fib suppress",
    "imports do not end the wait of a tenant for its neighbor",
    "imports do not end the wait of a tenant for its neighbor, fib suppress",
    "imports are selected behind the startup window without a load",
    "the end of the EVPN wait leaves a tenant still to open",
    "the end of the EVPN wait leaves a tenant being deleted",
    "a commit in the wait gives the domain to an instance",
    "a commit gives the domain to an instance when no import waits",
    "a commit in the wait takes a tenant out of EVPN",
    "a commit in the wait takes a tenant with a route out of EVPN",
    "a commit gives the domain to an instance that opened no wait",
    "a commit gives the domain to an instance without a wait or a neighbor",
    "a commit about something else leaves the selection alone",
    "a table waits for the answer for a route zebra got",
    "a table waits for no answer for a route its table map denies",
    "a route waits for an answer where zebra gives one",
    "a flowspec rule waits for no answer",
    "a table is complete when nothing holds it",
    "a table waits for the open questions of a tenant",
    "a table waits for the open questions of the EVPN instance",
    "a table waits for the judgment of a gateway IP",
    "every route of a bridge domain is selected before EVPN is complete",
    "a table ends in every order, no neighbor",
    "a table ends in every order, no neighbor, fib suppress",
    "a table ends in every order, a neighbor",
    "a table ends in every order, a neighbor, fib suppress",
    "the domain leaves in its wait and is attached nowhere",
    "the domain leaves behind its wait and is attached nowhere",
    "the domain leaves in its wait and is attached again",
    "the domain leaves behind its wait and is attached again",
]:
    TestBgpGrEvpnWait.okfail("gr evpn wait, %s" % case)
