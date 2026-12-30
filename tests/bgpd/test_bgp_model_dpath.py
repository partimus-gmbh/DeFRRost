# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpModelDpath(frrtest.TestMultiOut):
    program = "./test_bgp_model_dpath"


for line in [
    "schema: 65000:101: ",
    "schema: the highest id: ",
    "schema: 0:1: ",
    "schema: 1:0: ",
    "schema: 0:0: ",
    "schema: the first number alone: ",
    "schema: the second number alone: ",
    "schema: 65000:65536: ",
    "schema: made ids with 0: ",
    "schema: made ids with 65535: ",
    "schema: made ids with 65536: ",
    "every tree: the id of each tenant: ",
    "every tree: what is refused, and for what: ",
    "vrf default without id, t without: ",
    "vrf default with an id, t without: ",
    "vrf default without id, t with one: ",
    "vrf default with an id, t with one: ",
    "words: one id written twice: ",
    "words: a written id and a made one: ",
    "words: the importer has none: ",
    "words: the source has none: ",
    "words: a tenant with an id gives to the VPN table: ",
    "words: a tenant with an id takes from the VPN table: ",
    "commit: one id twice is refused: ",
    "commit: an id each is taken: ",
    "commit: no tree: ",
    "cost: 3 tenants: ",
    "cost: 300 tenants: ",
]:
    TestBgpModelDpath.okfail(line)
