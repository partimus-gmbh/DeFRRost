# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpVpnLeak(frrtest.TestMultiOut):
    program = "./test_bgp_vpn_leak"


# The cases, in the order the program prints them. After each group of
# cases, the audit of the record of copies.
for case in [
    "the RD by its bytes, removed, no bytes left",
    "the copy record, the RD by its bytes",
    "the RD of an importer, 65001:7 to 65001:8 while RED imports",
    "the copy record, the RD of an importer",
    "the prune, the last import vrf removed, the VPN table not retaining",
    "the copy record, the prune of the last import vrf",
    "the prune, one of two import vrf removed, the VPN table not retaining",
    "the copy record, the prune of one of two import vrf",
    "the leak hold, one network, the instance does not export",
    "the leak hold, one network, the instance exports",
    "the copy record, the leak hold",
    "one replay, rt vpn both, import soft clear and accept-own",
    "the copy record, one replay",
    "the interest kept, a route-target staged where nothing imports",
    "the interest kept, an import route-target removed, interest shrinks",
    "the interest grows, the import route-target back",
    "the copy record, the interest kept",
    "accept-own, admitted",
    "accept-own, the loss of eligibility at the release",
    "accept-own, the replay after the loss of eligibility",
    "accept-own, withdrawn by the peer",
    "accept-own, admitted, then a route that is not our own",
    "the copy record, accept-own",
    "a changed subtype, received, accepted, withdrawn before the reap",
    "a changed subtype, received, accepted, accepted again before the reap",
    "a changed subtype, received, accepted, received again before the reap",
    "the copy record, a changed subtype",
    "an UPDATE, without its last extended community",
    "an UPDATE, with an extended community again",
    "the copy record, an UPDATE without its last extended community",
    "an RD edit elsewhere, no accept-own path of the old or the new RD",
    "an RD edit elsewhere, the RD of a reflected route, its source now BLUE",
    "the copy record, an RD edit elsewhere",
    "the route target of an RD, AS4 65001:7, an AS below 65536",
    "the route target of an RD, AS 0 in asdot+",
    "the copy record, the route target of an RD",
    "two VPN paths of two transports, one withdrawn, the other keeps its import",
    "a VPN path replaced by another transport, the old transport's import kept until the withdrawal",
    "the copy record, two VPN paths of two transports",
    "a contributor of a summary-only aggregate, withdrawn, not exported",
    "a contributor of a summary-only aggregate, replaced, not exported",
    "the copy record, a contributor of a summary-only aggregate",
    "a path kept as history, exported by the walk",
    "a path kept as history, imported by the walk",
    "the copy record, a path kept as history",
    "two sources of one prefix, the denied one exported after the waiting one",
    "two sources of one prefix, the denied one exported before the waiting one",
    "the copy record, two sources of one prefix",
    "an import refused, an AS loop after a change of transport",
    "the copy record, an import refused",
    "a projection of an EVPN route, kept at an export route-target edit",
    "a projection of an EVPN route, a VPN route of the same peer, RD and prefix",
    "a projection of an EVPN route, a VPN-only enhanced route refresh",
    "the copy record, a projection of an EVPN route",
    "the VRF of an RD's owner, late, the default instance imports",
    "an import refused, the VRF of its source gone",
    "the copy record, the VRF of an RD's owner",
    "the end of an importer, BLUE, the only importer of GREEN, ends",
    "the end of an importer, GREEN may export to the VPN afterwards",
    "the copy record, the end of an importer",
]:
    TestBgpVpnLeak.okfail(case)
