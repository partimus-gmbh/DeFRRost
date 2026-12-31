# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestMgmtMdcliCompact(frrtest.TestMultiOut):
    program = "./test_mgmt_mdcli_compact"


CASES = [
    "community: typed, shown and read back",
    "community, the highest value: typed, shown and read back",
    "large community: typed, shown and read back",
    "route target with a small AS: typed, shown and read back",
    "route target with a small AS and a large number: typed, shown and read back",
    "route target with a small AS as four octets: typed, shown and read back",
    "route target with a large AS: typed, shown and read back",
    "route origin with an address: typed, shown and read back",
    "imported route target of any AS: typed, shown and read back",
    "exported route target: typed, shown and read back",
    "route distinguisher with an address: typed, shown and read back",
    "route distinguisher with a small AS: typed, shown and read back",
    "route distinguisher with a small AS as four octets: typed, shown and read back",
    "route distinguisher in a container with presence: typed, shown and read back",
    "domain path id: typed, shown and read back",
    'refused: /configure policy community-list "C" community 64500:65536',
    'refused: /configure policy community-list "C" community 65536:1',
    'refused: /configure policy community-list "C" community 64500:1:2',
    'refused: /configure policy community-list "C" community 64500:',
    'refused: /configure policy community-list "C" community :100',
    'refused: /configure policy community-list "C" community 064500:100',
    'refused: /configure policy community-list "C" community "64500: 100"',
    'refused: /configure policy community-list "C" community 64500',
    'refused: /configure policy community-list "C" community no-export',
    'refused: /configure policy community-list "C" community',
    'refused: delete /configure policy community-list "C" community',
    'refused: /configure policy extended-community-list "E" route-target 70000:70000',
    'refused: /configure policy extended-community-list "E" route-target 192.0.2.1:70000',
    'refused: /configure policy extended-community-list "E" route-target *:100',
    'refused: /configure policy extended-community-list "E" route-target 64500',
    'refused: /configure policy extended-community-list "E" route-target as2 70000:1',
    'refused: /configure services vpls "A" domain "dc" evpn rd 70000:70000',
    'refused: /configure services vpls "A" domain "dc" evpn rd 64500:100 7',
    'refused: /configure services vpls "A" domain "dc" evpn rd nothing',
    'refused: delete /configure services vpls "A" domain "dc" evpn rd 64500:100',
    "info: the tree has a value in a line of its own",
    "info json: the parts",
    "pwd: the word of an entry, however it was typed",
    "pwd: an entry below the names of its types is one level",
    "a word is taken in the container of its value",
    "a value of several leafs moves nobody, like a leaf",
    "info: a tree of a value of several leafs and of types",
    "info: the place of a value itself",
    "delete: a value of several leafs goes whole",
    "delete: an entry by its word",
    "info: a value with a part missing is shown part by part",
    "info: with its last part it is a word",
    "another type takes the place of the one before",
    "info: a node beside the types is shown as before",
    "compare: values as words, a changed one as the old and the new",
    "compare summary: a changed value counts once",
    "compare: a value of another type is a changed value",
    "discard: a value of several leafs comes back whole",
    "completion: the form and the words the candidate has",
    "completion: a half word",
    "completion: a half word that is not there yet",
    "completion: a half word that becomes no value",
    "completion: the names of the types, a form for each and the words",
    "completion: a half word of one type alone",
    "completion: behind the name of a type",
    "completion: a value of several leafs",
    "completion: nothing follows a whole value",
]

for case in CASES:
    TestMgmtMdcliCompact.okfail(case)
