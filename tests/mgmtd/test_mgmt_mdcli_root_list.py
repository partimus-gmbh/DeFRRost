# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestMgmtMdcliRootList(frrtest.TestMultiOut):
    program = "./test_mgmt_mdcli_root_list"


CASES = [
    "configure: the root list is offered, the classic container is not",
    "enter the global mode",
    "navigation: the list without its key is refused, the place stays",
    "delete: the list without its key is refused, nothing is deleted",
    "delete: a nested list without its key is refused, nothing is deleted",
    "discard: the list without its key is refused",
    "the classic container is no element of /configure",
    "leave the global mode",
    "completion: the list without its key offers the keys the candidate has",
    "quotes: enter the global mode",
    "quotes: a key with both is refused, nothing is created, the place stays",
    "quotes: delete, discard and info refuse a key with both",
    "quotes: a leaf-list value with both is refused, nothing is created",
    "quotes: a leaf has a value with both",
    "quotes: a leaf-list value with one kind is set and deleted",
    "quotes: a leaf-list that has a value with both is not replaced",
    "quotes: a leaf-list that has a value with both is not deleted as a whole",
    "quotes: nor one that has several among others, none of them goes",
    "quotes: the entry with such a leaf-list is deleted, the others stay",
    "quotes: leave the global mode",
    "info: three entries in text",
    "info: three entries flat",
    "info: three entries in full context",
    "info: three entries in JSON, the key-only one included",
    "info: three entries in XML",
    "info: an entry by its key shows what is below it",
    "info: a nested list without its key shows its entries",
    "info: a nested list in JSON",
    "info: one entry in text, flat and full context",
    "info: one entry in JSON and XML",
    "info: no entry in text, flat and full context",
    "info: no entry in JSON and XML",
    "dump: a list path without keys shows every entry, the key-only one too",
    "dump: a path of one node shows that node alone",
    "exact: one node is the node itself, no copy",
    "exact: several nodes are one copy of all of them with their parents",
    "exact: no node is nothing",
    "exact: the entries of a nested list come below their one parent",
    "edit: enter the global mode",
    "edit create: a list path without keys creates the entry of its payload",
    "edit create: a key-only entry is created",
    "edit create: an entry that exists is refused, nothing changes",
    "edit create: a payload of another root is refused, nothing changes",
    "edit create: a payload with two entries is refused, nothing changes",
    "edit create: an entry beside another root is refused, nothing changes",
    "edit create: a payload that does not parse is refused, nothing changes",
    "edit create: a nested list path without keys creates one entry below its parent",
    "edit create: a nested payload of two entries is refused, nothing changes",
    "edit create: a keyed path is the parent of the data, as before",
    "edit: the classic container of the module is refused by its root",
    "edit: a root the module does not have is refused",
    "edit: leave the global mode",
    "state: info of the list without its key asks for the list's path",
    "state: a reply shows every entry",
    "state: a partial reply shows its data and that the state is incomplete",
    "state: an empty partial reply shows that the state is incomplete",
]

for case in CASES:
    TestMgmtMdcliRootList.okfail(case)
