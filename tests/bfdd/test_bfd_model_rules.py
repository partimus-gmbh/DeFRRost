# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBfdModelRules(frrtest.TestMultiOut):
    program = "./test_bfd_model_rules"


TestBfdModelRules.okfail(
    "yang: every kind of session, a profile with a key chain, a reflector entry"
)
TestBfdModelRules.okfail("yang: the segments keep the order they were given in")
TestBfdModelRules.okfail("yang: meticulous without key-chain")
TestBfdModelRules.okfail("yang: meticulous without key-chain on a session")
TestBfdModelRules.okfail("yang: multi-hop address and source of two families")
TestBfdModelRules.okfail("yang: single-hop address and source of two families")
TestBfdModelRules.okfail("yang: S-BFD initiator IPv4 address from an IPv6 source")
TestBfdModelRules.okfail("yang: S-BFD initiator IPv6 address from an IPv4 source")
TestBfdModelRules.okfail("yang: S-BFD echo without srv6")
TestBfdModelRules.okfail("yang: a profile that does not exist")
TestBfdModelRules.okfail("yang: a key chain that does not exist")
TestBfdModelRules.okfail("yang: the key chain a profile names deleted")
TestBfdModelRules.okfail("yang: the profile a session names deleted")
TestBfdModelRules.okfail("yang: minimum-ttl on a single hop S-BFD session")
TestBfdModelRules.okfail("yang: minimum-ttl on an S-BFD session with multi-hop false")
TestBfdModelRules.okfail("yang: a reflector entry with last below first")
TestBfdModelRules.okfail("yang: an S-BFD session without mode")
TestBfdModelRules.okfail("yang: an S-BFD session without source-address")
TestBfdModelRules.okfail("yang: a zoned address")
TestBfdModelRules.okfail("yang: a profile name of 64 characters")
TestBfdModelRules.okfail("yang: a profile name of 63 characters")
TestBfdModelRules.okfail("yang: a profile name with a space")
TestBfdModelRules.okfail("yang: seven segments")
TestBfdModelRules.okfail("yang: an interface name of 15 characters")
TestBfdModelRules.okfail("yang: an interface name of 16 characters")
TestBfdModelRules.okfail("yang: an interface name with a space")
TestBfdModelRules.okfail("yang: an S-BFD name of 127 characters")
TestBfdModelRules.okfail("yang: an S-BFD name of 128 characters")
TestBfdModelRules.okfail("rules: a link-local address on a multi-hop session")
TestBfdModelRules.okfail("rules: a link-local source on a multi-hop session")
TestBfdModelRules.okfail("rules: a multi-hop S-BFD session of global addresses")
TestBfdModelRules.okfail(
    "rules: a link-local initiator address on a multi-hop S-BFD session"
)
TestBfdModelRules.okfail("rules: a link-local source on a multi-hop S-BFD session")
TestBfdModelRules.okfail("rules: a link-local source on a multi-hop S-BFD echo session")
TestBfdModelRules.okfail(
    "rules: link-local addresses on S-BFD sessions with multi-hop unset and false"
)
TestBfdModelRules.okfail("rules: a link-local multi-hop session in another l3vpn")
TestBfdModelRules.okfail("rules: an IPv4 link-local address on a multi-hop session")
TestBfdModelRules.okfail("rules: an IPv4 link-local source on a multi-hop session")
TestBfdModelRules.okfail(
    "rules: IPv4 addresses beside the link-local range on a multi-hop session"
)
TestBfdModelRules.okfail(
    "rules: an IPv4 link-local initiator address on a multi-hop S-BFD session"
)
TestBfdModelRules.okfail("rules: one S-BFD name in two l3vpns")
TestBfdModelRules.okfail("rules: two S-BFD names in two l3vpns")
TestBfdModelRules.okfail("rules: two reflector entries that overlap")
TestBfdModelRules.okfail("rules: a single discriminator inside a reflector range")
TestBfdModelRules.okfail("rules: two reflector entries side by side")
TestBfdModelRules.okfail("one model: a frr-bfdd profile beside frr-bfd")
TestBfdModelRules.okfail("one model: a frr-bfdd peer beside frr-bfd")
TestBfdModelRules.okfail("one model: a frr-bfdd reflector entry beside frr-bfd")
TestBfdModelRules.okfail("one model: a frr-bfd profile beside frr-bfdd")
TestBfdModelRules.okfail("one model: a frr-bfd reflector entry beside frr-bfdd")
TestBfdModelRules.okfail("one model: a frr-bfd session beside frr-bfdd")
TestBfdModelRules.okfail("one model: frr-bfdd's empty bfd node beside frr-bfd")
TestBfdModelRules.okfail("one model: frr-bfd's empty node of an l3vpn beside frr-bfdd")
TestBfdModelRules.okfail("one model: frr-bfdd alone")
TestBfdModelRules.okfail("one model: one commit moves a peer from frr-bfdd to frr-bfd")
TestBfdModelRules.okfail("yang: a multi-hop source 0.0.0.0")
TestBfdModelRules.okfail("yang: a multi-hop source ::")
TestBfdModelRules.okfail("yang: a multi-hop source written 0::0")
TestBfdModelRules.okfail("yang: a multi-hop peer 0.0.0.0")
TestBfdModelRules.okfail("yang: a single-hop peer ::")
TestBfdModelRules.okfail("yang: a single-hop source 0.0.0.0")
TestBfdModelRules.okfail("yang: an S-BFD initiator's source ::")
TestBfdModelRules.okfail("yang: an S-BFD initiator's peer ::")
TestBfdModelRules.okfail("yang: an S-BFD echo source ::")
TestBfdModelRules.okfail("yang: an SRv6 source ::")
TestBfdModelRules.okfail("yang: a mapped multi-hop peer")
TestBfdModelRules.okfail("yang: a mapped multi-hop source written in hexadecimal")
TestBfdModelRules.okfail("yang: a mapped single-hop peer")
TestBfdModelRules.okfail("yang: a mapped single-hop source")
TestBfdModelRules.okfail("yang: a mapped S-BFD source")
TestBfdModelRules.okfail("yang: a mapped S-BFD initiator peer")
TestBfdModelRules.okfail("yang: a mapped SRv6 source")
TestBfdModelRules.okfail("yang: authentication on an S-BFD initiator")
TestBfdModelRules.okfail("yang: authentication on an S-BFD echo session")
TestBfdModelRules.okfail("yang: receive-interval on an S-BFD initiator")
TestBfdModelRules.okfail("yang: an IPv4 S-BFD initiator without srv6")
TestBfdModelRules.okfail("yang: receive-interval on an S-BFD echo session")
TestBfdModelRules.okfail("yang: a multi-hop S-BFD echo session")
TestBfdModelRules.okfail("yang: minimum-ttl on a multi-hop S-BFD echo session")
TestBfdModelRules.okfail("yang: a reflector entry without source-address")
TestBfdModelRules.okfail("yang: a reflector entry takes no source-address")
TestBfdModelRules.okfail(
    "rules: no two entries the rules accept are one session at run time"
)
