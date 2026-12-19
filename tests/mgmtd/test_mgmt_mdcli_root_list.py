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
]

for case in CASES:
    TestMgmtMdcliRootList.okfail(case)
