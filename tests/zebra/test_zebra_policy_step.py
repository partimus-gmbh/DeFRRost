# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraPolicyStep(frrtest.TestMultiOut):
    program = "./test_zebra_policy_step"


for case in (
    "the policy of a protocol is one pass of its routes",
    "the policies of two protocols are one pass for each",
    "a policy of two VRFs is one evaluation in each",
    "two policies of a VRF are one evaluation",
    "the policies of IPv6 are asked for IPv6",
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
    "a table import takes the route that its policy accepts",
    "a change of its policy waits for the delay",
    "then one route comes in and one goes",
    "a change of the second policy of the multicast import too",
    "another policy asks no import again",
    "a route is asked of the policy that the commit made",
    "without a policy a table import takes every route",
    "the policies of an import that is over ask nothing",
    "both VRFs have the table",
    "a VRF imports its own route of the table",
    "and no other VRF imports it with that",
    "the other VRF imports its own one, with its own distance",
    "a policy of its import asks that one alone",
    "and that of the first import the first one",
    "the end of one import leaves the other",
    "and its policy",
    "the end of both leaves none",
    "a table that gets an owner takes the copies of its routes back",
    "and the import of before takes none of the owner's",
    "a table of none again gives its routes to the import",
    "the end of the import leaves no copy, also of a route that has gone",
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
    "no filter and no import changed the next hop",
):
    TestZebraPolicyStep.okfail(case)
TestZebraPolicyStep.exit_cleanly()
