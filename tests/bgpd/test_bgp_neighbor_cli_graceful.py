# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases that test_bgp_neighbor_cli_graceful.c adds to the program, in the
# order the program prints them.
class TestBgpNeighborCliGraceful(frrtest.TestMultiOut):
    program = "./test_bgp_neighbor_cli"


for case in [
    # graceful restart
    "graceful-restart from the inherited mode",
    "graceful-restart, the message fails",
    "graceful-restart in place",
    "no graceful-restart from the restarting mode",
    "no graceful-restart, the message fails",
    "no graceful-restart with nothing to do",
    "no graceful-restart keeps the helper mode",
    "graceful-restart-helper from the inherited mode, the message fails",
    "graceful-restart-helper from the restarting mode",
    "graceful-restart-helper in place",
    "no graceful-restart-helper from the helper mode",
    "no graceful-restart-helper keeps the restarting mode",
    "graceful-restart-disable from the inherited mode",
    "graceful-restart-disable, the message fails",
    "no graceful-restart-disable from the disabled mode",
    "no graceful-restart-disable with nothing to do",
    "graceful-restart on the group",
    # graceful shutdown
    "graceful-shutdown of a neighbor",
    "graceful-shutdown removed from a neighbor",
    "graceful-shutdown refused by the flag check",
    "graceful-shutdown of the interface neighbor",
    "graceful-shutdown of the group, every clear fails",
    "graceful-shutdown of a group without members",
    # the role
    "local-role of a neighbor, the clears fail",
    "local-role strict-mode on a session without a role from the peer",
    "no local-role naming another role",
    "no local-role without a role",
    "local-role refused on the internal neighbor",
    "local-role of the group",
    "local-role of the group refused for an internal member",
]:
    TestBgpNeighborCliGraceful.okfail("graceful, %s" % case)

# The setters of graceful restart called directly (they come with the move).
for case in [
    "restarter set, the message fails",
    "restarter removed, the message fails",
    "helper set, the message fails",
    "helper removed, the message fails",
    "disabled set, the message fails",
    "disabled removed, the message fails",
]:
    TestBgpNeighborCliGraceful.okfail("graceful, direct, %s" % case)
