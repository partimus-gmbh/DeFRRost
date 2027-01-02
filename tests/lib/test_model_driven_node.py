# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestModelDrivenNode(frrtest.TestMultiOut):
    program = "./test_model_driven_node"


CASES = [
    "the data parses",
    "engine: an entry of the root list is model-driven",
    "engine: a nested entry and an augmented node of the root list are model-driven",
    "engine: the classic container of the same module stays classic, its augment too",
    "engine: a module of one kind gives its kind to its roots",
    "engine: a schema node below the root list is model-driven",
    "engine: a schema node below the classic container is classic",
    "xpath: the root list without keys is model-driven",
    "xpath: an entry and a node below it are model-driven",
    "xpath: the classic container of the same module is classic",
    "xpath: an unknown root of a module with both kinds belongs to no engine",
    "xpath: a module of one kind decides for every root, an unknown one too",
    "xpath: the root and a module that is not loaded belong to no engine",
    "top name: an xpath names its first node with its module",
    "split: the model-driven copy holds the entries and not the classic container",
    "split: the classic copy holds the classic containers and not the entries",
    "replace: emptying the model-driven engine keeps the classic containers",
    "differ: a change of an entry differs in the model-driven engine only",
    "differ: a change of the classic container differs in the classic engine too",
    "copy: a datastore with 100 entries more",
    "copy: no entry is asked for its defaults again",
    "copy: the model-driven engine is that of the source",
    "copy: a node keeps its flags",
    "copy: the classic engine is what it was",
    "copy: into nothing, the engine alone",
    "copy: of nothing, the engine is empty",
    "replace: an entry without its defaults",
    "replace: the entry has them",
    "select: a list path without keys selects every entry, the key-only one too",
    "select: a keyed path selects its entry alone",
    "select: nothing selected is no tree and no error",
    "select: a nested list without keys selects its entries below their one parent",
    "select: an xpath that does not parse is an error",
    "get: an xpath that selects several nodes still finds none",
]

for case in CASES:
    TestModelDrivenNode.okfail(case)
