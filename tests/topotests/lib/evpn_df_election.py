#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The election of the designated forwarder of an Ethernet segment, written from
the text of the RFCs and independent of the daemons.

elect() names the forwarder and the backup for one number V. A member is
(address, say): its Originating Router's IP address, and the DF Election
communities of its Ethernet Segment route as a list of 8 octets each.

- RFC 7432 8.5 and draft-ietf-bess-rfc7432bis-14 8.5: modulo, the order of the
  addresses, the backup.
- RFC 8584 2.2: the community, and what the members have to agree about. 3.2:
  highest random weight (HRW).
- RFC 9785 3, 4.1, 4.2: highest and lowest preference, their tie breakers, the
  ranges of tags for which another algorithm is in use locally.

Called as a program it writes the vectors of tests/lib/test_evpn_df_election.tbl.
"""

import ipaddress
import itertools

MODULO, HRW, HIGHEST, LOWEST = range(4)
DONT_PREEMPT, AC_DF, PORT_MODE = 0x8000, 0x4000, 0x0400


#
# the community
#


def say(alg, bitmap=0, preference=0):
    "RFC 8584 2.2, RFC 9785 3. The preference is only there for 2 and 3."
    value = preference if alg in (HIGHEST, LOWEST) else 0
    return (
        bytes([0x06, 0x06, alg])
        + bitmap.to_bytes(2, "big")
        + b"\0"
        + value.to_bytes(2, "big")
    )


def heard(communities):
    """(algorithm, bitmap, preference) of a route. None or several of them are
    algorithm 0 without capabilities, the three bits before the algorithm are
    not part of it (RFC 8584 2.2)."""
    if len(communities) != 1:
        return MODULO, 0, None
    octets = communities[0]
    alg = octets[2] % 32
    preference = (
        int.from_bytes(octets[6:8], "big") if alg in (HIGHEST, LOWEST) else None
    )
    return alg, int.from_bytes(octets[3:5], "big"), preference


#
# the algorithms
#


def ordered(addresses):
    "IPv4 before IPv6, each as numbers (bis 8.5 step 3)."

    def key(address):
        ip = ipaddress.ip_address(address)
        return ip.version, int(ip)

    return sorted(addresses, key=key)


def crc32(octets):
    "The CRC of Ethernet, bit by bit. RFC 8584 3.2 says no more than CRC-32."
    rest = 0xFFFFFFFF
    for octet in octets:
        rest ^= octet
        for _ in range(8):
            rest = rest >> 1 ^ (0xEDB88320 if rest & 1 else 0)
    return rest ^ 0xFFFFFFFF


def digest(esi, v):
    """D(V, Es): 4 octets of V and the 10 of the ESI, without the highest bit. v None:
    D(Es), the segment alone (RFC 9786 3.3)."""
    tag = b"" if v is None else v.to_bytes(4, "big")
    return crc32(tag + bytes.fromhex(esi.replace(":", ""))) % 2**31


def weight(esi, v, address):
    "Wrand(V, Es, Si)."
    low = int(ipaddress.ip_address(address)) % 2**31
    return (
        1103515245 * ((1103515245 * low + 12345) ^ digest(esi, v)) + 12345
    ) % 2**31


def by_modulo(addresses, v):
    "The PE with ordinal V mod N. The backup: the same without that one."
    order = ordered(addresses)
    forwarder = order.pop(v % len(order))
    return forwarder, order[v % len(order)] if order else None


def first_two(addresses, rank):
    "The two with the highest rank, of equal ones the numerically lower address."
    order = sorted(ordered(addresses), key=rank, reverse=True)
    return order[0], order[1] if len(order) > 1 else None


def in_use(members):
    """The algorithm all routes name (RFC 9785 4.1 c), for 1 with the same bitmap
    as well (RFC 8584 2.2), else 0. An algorithm above 3 is left to the local
    policy or not assigned, it is 0 here."""
    says = [heard(communities) for _, communities in members]
    if len({alg for alg, _, _ in says}) > 1 or says[0][0] > LOWEST:
        return MODULO
    if says[0][0] == HRW and bitmaps_differ(members):
        return MODULO
    return says[0][0]


def bitmaps_differ(members):
    return len({heard(communities)[1] for _, communities in members}) > 1


def port_mode(members):
    "One node for the whole port: each route says so (RFC 9786 3.1)."
    return all(heard(communities)[1] & PORT_MODE for _, communities in members)


def elect(members, esi, v, lowest_here=False):
    """(algorithm in use, forwarder, backup). lowest_here: V is in a range that
    has the lowest preference in place of the highest (RFC 9785 4.2). In port mode
    V has no part: modulo takes the bytes 3 to 6 of the ESI (RFC 9786 3.2 to 3.4)."""
    alg = in_use(members)
    number = v
    if port_mode(members):
        number = int(esi.replace(":", "")[6:14], 16)
        v, lowest_here = None, False
    addresses = [address for address, _ in members]
    assert len(set(addresses)) == len(addresses), "an address twice"
    if alg == MODULO:
        return (alg,) + by_modulo(addresses, number)
    if alg == HRW:
        return (alg,) + first_two(addresses, lambda a: weight(esi, v, a))
    says = {address: heard(communities) for address, communities in members}
    sign = -1 if alg == LOWEST or lowest_here else 1

    def rank(address):
        "The preference, then who says do not preempt (RFC 9785 4.1 e)."
        _, bitmap, preference = says[address]
        return sign * preference, bool(bitmap & DONT_PREEMPT)

    return (alg,) + first_two(addresses, rank)


#
# the vectors
#

HEAD = """\
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
# The election of the forwarder of an Ethernet segment: inputs beside the answers
# of the RFCs. Written by tests/topotests/lib/evpn_df_election.py, which has the
# rules from the text. A "table" line names the columns, "->" stands before the
# answers. "-" is: there is none.
"""

ESI_1 = "03:44:38:39:ff:ff:01:00:00:01"
ESI_2 = "00:22:22:22:22:22:22:22:22:02"
ESI_3 = "03:44:38:39:ff:ff:02:00:00:01"
A1, A2, A3 = "192.0.2.1", "192.0.2.2", "192.0.2.10"
LOW, LOW_TWIN = "10.0.0.1", "138.0.0.1"
SIX, SIX_TWIN = "2001:db8:1::1", "2001:db8:2::1"
TAGS = (0, 1, 2, 3, 10, 12, 101, 4094, 16777215)
RECORDED = (
    "0606004000000000",
    "0606024000000064",
    "060602c000000064",
    "0606020000000064",
    "0606028000000064",
    "060602400000012c",
    "060602c0000001f4",
)


def said(communities):
    return "+".join(octets.hex() for octets in communities) or "none"


def row(section, members, v, esi=ESI_1, lowest_here=False):
    alg, forwarder, backup = elect(members, esi, v, lowest_here)
    return "%-16s %s %8d %-3s %s -> %d %s %s" % (
        section,
        esi,
        v,
        "yes" if lowest_here else "no",
        ",".join(
            "%s=%s" % (address, said(communities)) for address, communities in members
        ),
        alg,
        forwarder,
        backup or "-",
    )


def alike(addresses, *community):
    return [(address, [say(*community)]) for address in addresses]


def elections():
    "The rows of the table elect."
    groups = (
        (A1,),
        (A2, A1),
        (A3, A2, A1),
        (SIX, A3, LOW_TWIN),
        (SIX_TWIN, SIX),
        (SIX_TWIN, A3, SIX, LOW),
    )
    yield "# modulo: the order is numbers and not text, IPv4 first, the backup is by"
    yield "# ordinal in the list without the forwarder"
    for addresses, v in itertools.product(groups, TAGS):
        yield row("7432/bis-8.5", alike(addresses, MODULO), v)
    yield "# modulo as measured on SR OS, V is its EVI"
    for v in (100, 101):
        yield row("7432/bis-8.5", alike((A1, A2), MODULO, AC_DF), v, ESI_2)
        yield row("7432/bis-8.5", alike((A1, A2, A3), MODULO, AC_DF), v, ESI_2)
    yield "# highest random weight, also with equal weights: the lower address"
    for addresses, v in itertools.product(
        groups + ((LOW_TWIN, LOW), (LOW_TWIN, LOW, A1)), TAGS
    ):
        yield row("8584-3.2", alike(addresses, HRW), v)
    for v in TAGS:
        yield row("8584-3.2", alike((A1, A2, A3), HRW, AC_DF), v, ESI_2)
    yield "# the examples of the text: (preference, do not preempt, algorithm)"
    one = [(A1, [say(HIGHEST, 0, 500)]), (A2, [say(HIGHEST, 0, 255)])]
    three = [(a, [say(HIGHEST, 0, p)]) for a, p in ((A1, 100), (A2, 200), (A3, 300))]
    for members in (one, three):
        yield row("9785-4.1-c", members, 1)
        turned = [(a, [say(LOWEST, 0, heard(c)[2])]) for a, c in members]
        yield row("9785-4.1-c", turned, 1)
    for alg in (HIGHEST, LOWEST):
        yield row(
            "9785-4.1-e",
            [(A1, [say(alg, 0, 500)]), (A2, [say(alg, DONT_PREEMPT, 500)])],
            1,
        )
        yield row("9785-4.1-e", [(A2, [say(alg, 0, 500)]), (A1, [say(alg, 0, 500)])], 1)
    yield "# two and three members, preference before do not preempt before address"
    points = list(itertools.product((0, 32767, 65535), (0, DONT_PREEMPT)))
    for alg, low, high in itertools.product((HIGHEST, LOWEST), points, points):
        members = [(A3, [say(alg, high[1], high[0])]), (A2, [say(alg, low[1], low[0])])]
        yield row("9785-4.1-e", members, 1)
    for alg, bits in itertools.product(
        (HIGHEST, LOWEST), itertools.product((0, DONT_PREEMPT), repeat=3)
    ):
        members = [(a, [say(alg, b, 100)]) for a, b in zip((SIX, A3, LOW), bits)]
        yield row("9785-4.1-e", members, 2)
    yield "# a capability is no reason to fall back, the algorithm alone is"
    for bits in (AC_DF, AC_DF | DONT_PREEMPT, 0x1000, 0x0400, 0xFFFF):
        for own, other in ((100, 300), (300, 100), (100, 100)):
            members = [(LOW, [say(HIGHEST, 0, own)]), (A1, [say(HIGHEST, bits, other)])]
            yield row("9785-4.1-c", members, 1)
    yield "# a range has the lowest preference, the community still says the highest"
    for v, lowest_here in ((2000, False), (2001, True)):
        members = [(A1, [say(HIGHEST, 0, 500)]), (A2, [say(HIGHEST, 0, 100)])]
        yield row("9785-4.2", members, v, lowest_here=lowest_here)
        yield row("9785-4.2", three, v, lowest_here=lowest_here)
        equal = [(A2, [say(HIGHEST, DONT_PREEMPT, 7)]), (A1, [say(HIGHEST, 0, 7)])]
        yield row("9785-4.2", equal, v, lowest_here=lowest_here)
    yield "# the members name two algorithms: modulo for all, and a range has no part"
    says = [[say(a, 0, 100)] for a in (MODULO, HRW, HIGHEST, LOWEST, 5, 31)] + [
        [],
        [say(HIGHEST, 0, 100), say(HIGHEST, 0, 100)],
    ]
    for own, other in itertools.product(says[:4], says):
        if own != other:
            for v in (100, 101):
                yield row("8584-2.2", [(A1, own), (A2, other)], v, lowest_here=v == 101)
    for v in (99, 100, 101):
        yield row(
            "8584-2.2",
            [(A1, [say(HIGHEST, 0, 9)]), (A3, []), (A2, [say(HIGHEST, 0, 8)])],
            v,
        )
    yield "# no community and one with algorithm 0 say the same"
    for v in (100, 101):
        yield row("8584-2.2", [(A2, [say(MODULO, AC_DF)]), (A1, [])], v)
    yield "# port mode, said by all, by one of two, and beside other bits: V has no part"
    for alg, bits, v, esi in itertools.product(
        (MODULO, HRW, HIGHEST, LOWEST),
        (PORT_MODE, PORT_MODE | DONT_PREEMPT, PORT_MODE | AC_DF),
        (0, 1, 101),
        (ESI_1, ESI_2, ESI_3),
    ):
        members = [(a, [say(alg, bits, 7)]) for a in (A3, A1, SIX)]
        for some in (members, members[:2]):
            yield row("9786-3", some, v, esi, lowest_here=v == 101)
    for alg, v in itertools.product((MODULO, HRW, HIGHEST), (0, 1, 101)):
        members = [(A1, [say(alg, PORT_MODE, 7)]), (A2, [say(alg, 0, 7)])]
        yield row("9786-3.1", members, v, ESI_3, lowest_here=v == 101)
    yield "# the same algorithm 1 and two bitmaps"
    for v in (100, 101):
        yield row("8584-2.2", [(A1, [say(HRW)]), (A2, [say(HRW, AC_DF)])], v)


def weights():
    "The rows of the table weight."
    addresses = (A1, A2, A3, LOW, LOW_TWIN, SIX, SIX_TWIN, "2001:db8::ffff:ffff")
    for esi, v, address in itertools.product((ESI_1, ESI_2), TAGS, addresses):
        yield "%s %8d %-19s -> %10d %10d" % (
            esi,
            v,
            address,
            digest(esi, v),
            weight(esi, v, address),
        )


def communities():
    "The rows of the table hear: the recorded ones of SR OS first."
    strange = (
        "0606e24000000064",
        "0606024000ff0064",
        "060600c000000064",
        "0606011000000000",
    )
    more = ("0606034000007fff", "06061f0000000000", "060602ffff00ffff")
    for octets in RECORDED + strange + more:
        alg, bitmap, preference = heard([bytes.fromhex(octets)])
        yield "%s -> %2d %04x %s" % (
            octets,
            alg,
            bitmap,
            "-" if preference is None else preference,
        )


def own():
    "The rows of the table say."
    for alg, bitmap in itertools.product(range(4), (0, AC_DF, DONT_PREEMPT, 0xC000)):
        for preference in (0, 100, 32767, 65535):
            yield "%d %04x %5d -> %s" % (
                alg,
                bitmap,
                preference,
                say(alg, bitmap, preference).hex(),
            )


def main():
    print(HEAD)
    print("# Who forwards. in_range: V has the lowest preference by a local range.")
    print(
        "# members: address=community in no order, two communities of a route with +."
    )
    print("table elect: section esi v in_range members -> algorithm forwarder backup")
    print("\n".join(elections()))
    print("\n# RFC 8584 3.2: the digest of (V, ESI) and the weight of an address.")
    print("table weight: esi v address -> digest weight")
    print("\n".join(weights()))
    print("\n# What a community says. Reserved bits and octets are ignored.")
    print("table hear: community -> algorithm bitmap preference")
    print("\n".join(communities()))
    print("\n# The community for a setting. Reserved ones and, with 0 and 1, the")
    print("# preference are 0 (RFC 8584 2.2, RFC 9785 3).")
    print("table say: algorithm bitmap preference -> community")
    print("\n".join(own()))


if __name__ == "__main__":
    main()
