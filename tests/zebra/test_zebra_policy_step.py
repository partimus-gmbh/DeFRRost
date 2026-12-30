# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraPolicyStep(frrtest.TestMultiOut):
    program = "./test_zebra_policy_step"


for case in (
    "a protocol's map is one pass of its routes",
    "the maps of two protocols are one pass for each",
    "a map of two VRFs is one evaluation in each",
    "two maps of a VRF are one evaluation",
    "the maps of IPv6 are asked for IPv6",
    "the map of a table import is asked again, no other",
    "the map of an import into the multicast table too",
    "beside the map of a protocol it is asked once",
    "a map of a protocol asks no import",
    "the map of an import that is over asks nothing",
    "a changed map that sets something is one warning for each use",
    "two of them are one for each map and use",
    "another map warns of nothing",
    "the name that a binding has evaluates nothing",
    "another name evaluates once",
    "the end of a name that it has not is none",
    "the end of its name evaluates once",
    "each change starts the delay again",
    "then both maps are asked",
    "nothing goes through them again before the delay is over",
    "a delay set to zero evaluates nothing inside its commit",
    "behind it what waits goes once",
    "and never again",
    "the second policy of all protocols is one pass of all routes",
    "both policies of all protocols are one pass",
    "and none behind it",
    "a policy that nothing names is no pass",
    "the list that a binding has is no pass",
    "the same names in another order are one",
    "the end of the binding is one",
    "and nothing follows behind its end",
    "a filter of next hops evaluates them",
    "its second policy evaluates them in each VRF that names it",
    "both policies evaluate them once",
    "a policy without a binding in the end is not evaluated again",
    "the second policy of a table import is asked again",
    "another policy asks no import again",
    "the policies of an import that is over ask nothing",
    "each change of a policy starts the delay again",
    "then what both changes are about is evaluated",
    "a policy that nothing names does not start the delay again",
    "a policy waits for the delay",
    "no delay evaluates nothing inside of its commit",
    "behind that commit what waits is evaluated",
    "without a binding a route is installed, with no source",
    "the first policy of all protocols accepts",
    "a route that it leaves open gets the source of a later one",
    "a reject behind a source gives none",
    "a route that no policy decides is rejected",
    "a protocol with a list of its own is not asked that of all protocols",
    "the second policy of all protocols decides about a next hop",
    "the own list of a client decides alone",
    "a table import asks its own list",
    "without its policy no route of a protocol is installed",
    "a filter of next hops without its policy is none",
    "then that of all protocols is asked",
):
    TestZebraPolicyStep.okfail(case)
TestZebraPolicyStep.exit_cleanly()
