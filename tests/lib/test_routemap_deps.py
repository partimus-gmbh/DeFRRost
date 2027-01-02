# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestRoutemapDeps(frrtest.TestMultiOut):
    program = "./test_routemap_deps"


TestRoutemapDeps.okfail("a set rule that names a list registers it")
TestRoutemapDeps.okfail("the other sequence keeps its own use of the list")
TestRoutemapDeps.okfail("a deleted sequence takes back the list of its set rule")
TestRoutemapDeps.okfail("a deleted sequence takes back the map it calls")
TestRoutemapDeps.okfail("a deleted sequence takes back the list of its match")
TestRoutemapDeps.okfail("a replaced match takes back the list of its key")
TestRoutemapDeps.okfail("the replacing match registers its list")
TestRoutemapDeps.okfail("a match deleted without its argument takes back its list")
TestRoutemapDeps.okfail("a replaced set rule takes back its list")
TestRoutemapDeps.okfail("a deleted map takes back the lists of its rules")
TestRoutemapDeps.okfail("a set rule that names a long list registers the whole name")
TestRoutemapDeps.okfail("a deleted set rule takes back the long name")
TestRoutemapDeps.okfail("a match that names a long list registers the whole name")
TestRoutemapDeps.exit_cleanly()
