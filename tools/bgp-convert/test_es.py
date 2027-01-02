# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
"""
The lines of an Ethernet segment at its interface: classic text in, entries
of frr-services or a refusal out. No FRR, no daemon.

    python3 -m pytest -q tools/bgp-convert/test_es.py
"""

import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import classic  # noqa: E402
import conffile  # noqa: E402
import convert as program  # noqa: E402
import es  # noqa: E402

MAC = "44:38:39:ff:ff:01"
ESI = "03:44:38:39:ff:ff:01:00:00:01"
TYPE0 = "00:11:22:33:44:55:66:77:88:99"
PAIR = [" evpn mh es-id 1", " evpn mh es-sys-mac " + MAC]


def block(name, *lines):
    return "\n".join(["interface " + name, *lines, "exit", "!"]) + "\n"


def convert(text):
    "(the text converted, its section, the notes) of a file that is taken."
    new, fres = conffile.convert_text(text)
    assert fres.refusals == [], fres.refusals
    assert new is not None
    section = conffile.split_section(new)[1]
    # nothing is left to do
    again, fres2 = conffile.convert_text(new)
    assert again is None and fres2.ok and not fres2.notes
    return new, section, fres.notes


def entries(text):
    "The entries of a file whose lines all come back in them."
    _, section, notes = convert(text)
    assert notes == []
    return section[es.TOP][es.LIST]


def refused(text):
    "[(line number, reason)] of a file that is refused, with its lines named."
    new, fres = conffile.convert_text(text)
    assert new is None
    lines = text.splitlines()
    for lineno, line, _, _ in fres.refusals:
        assert lines[lineno - 1].strip().startswith(line.split()[0])
    return [(lineno, reason) for lineno, _, reason, _ in fres.refusals]


def with_entries(text, *held, **more):
    doc = {es.TOP: dict(more, **{es.LIST: list(held)})}
    return conffile.with_section(text, doc)


# ---------------------------------------------------------------- the entry


@pytest.mark.parametrize(
    "lines, esi",
    [
        (PAIR, ESI),
        (PAIR[::-1], ESI),
        (
            [" evpn mh es-id 3883244", " evpn mh es-sys-mac 02:00:5E:9E:E2:0D"],
            "03:02:00:5e:9e:e2:0d:3b:40:ec",
        ),
        (
            [" evpn mh es-id 16777215", " evpn mh es-sys-mac " + MAC],
            "03:44:38:39:ff:ff:01:ff:ff:ff",
        ),
        ([" evpn mh es-id " + TYPE0], TYPE0),
        (
            [" evpn mh es-id 00:AA:BB:CC:DD:EE:FF:01:02:03"],
            "00:aa:bb:cc:dd:ee:ff:01:02:03",
        ),
    ],
)
def test_the_esi_is_the_one_zebra_made(lines, esi):
    assert entries(block("bond1", *lines)) == [
        {"name": "bond1", "esi": esi, "interface": "bond1"}
    ]


@pytest.mark.parametrize("pref", [1, 32767, 50000, 65535])
def test_a_preference_of_the_file_is_written(pref):
    (entry,) = entries(block("bond1", *PAIR, " evpn mh es-df-pref %d" % pref))
    assert entry["df-election"] == {"preference": pref}


def test_the_other_lines_stay_byte_for_byte():
    text = (
        "hostname r1\n!\n\n"
        "interface bond1\n"
        " description  two  spaces \n"
        " evpn mh es-id 1\n"
        " evpn mh bypass\n"
        " evpn mh es-sys-mac 44:38:39:ff:ff:01\n"
        " evpn mh uplink\n"
        "exit\n"
        "evpn mh startup-delay 5\n"
        "ip route 10.0.0.0/8 blackhole"
    )
    new, _, _ = convert(text)
    kept = "".join(
        l for l in text.splitlines(True) if "es-id" not in l and "sys-mac" not in l
    )
    assert new.startswith(kept + "\n" + conffile.SERVICES_NOTE + conffile.DIVIDER)


@pytest.mark.parametrize(
    "text",
    [
        "",
        "hostname r1\ninterface eth0\n evpn mh uplink\n",
        conffile.with_section("hostname r1\n", {es.TOP: {"vpls": [{"name": "a"}]}}),
    ],
)
def test_a_file_without_the_lines_is_not_changed(text):
    new, fres = conffile.convert_text(text)
    assert new is None and fres.ok and fres.notes == []


# ------------------------------------------------- what an interface has


def test_two_blocks_are_one_interface():
    text = (
        block("bond1", PAIR[0])
        + block("eth0", " mtu 9000")
        + block("bond1 vrf RED", PAIR[1])
    )
    assert entries(text) == [{"name": "bond1", "esi": ESI, "interface": "bond1"}]


@pytest.mark.parametrize(
    "lines, esi, notes",
    [
        # a later line replaces an earlier one
        ([" evpn mh es-id 7", *PAIR], ESI, [(2, es.REPLACED % 3)]),
        # the whole ESI ends the pair, and a part of the pair the whole ESI
        (
            [*PAIR, " evpn mh es-id " + TYPE0],
            TYPE0,
            [(2, es.REPLACED % 4), (3, es.REPLACED % 4)],
        ),
        ([" evpn mh es-id " + TYPE0, *PAIR], ESI, [(2, es.REPLACED % 3)]),
        # a no takes away what is there, with a value or without one
        (
            [*PAIR, " no evpn mh es-id", " evpn mh es-id 1"],
            ESI,
            [(2, es.REPLACED % 4), (4, es.TAKEN_AWAY)],
        ),
        (
            [" evpn mh es-id " + TYPE0, " no evpn mh es-sys-mac 00:00:00:00:00:01"],
            TYPE0,
            [(3, es.TAKEN_AWAY)],
        ),
        (
            [*PAIR, " evpn mh es-df-pref 5", " no evpn mh es-df-pref 5"],
            ESI,
            [(4, es.REPLACED % 5), (5, es.TAKEN_AWAY)],
        ),
    ],
)
def test_the_lines_in_their_order(lines, esi, notes):
    text = block("bond1", *lines)
    _, section, got = convert(text)
    assert section[es.TOP][es.LIST] == [
        {"name": "bond1", "esi": esi, "interface": "bond1"}
    ]
    raw = text.splitlines()
    assert got == ["%d: %s: %s" % (n, raw[n - 1].strip(), why) for n, why in notes]


# --------------------------------------------------------- lines without entry


@pytest.mark.parametrize(
    "name, lines, note",
    [
        ("bond1", [PAIR[0]], es.NO_SEGMENT % es.WHY_HALF),
        ("bond1", [PAIR[1]], es.NO_SEGMENT % es.WHY_HALF),
        ("bond1", [PAIR[0], " evpn mh es-df-pref 5"], es.NO_SEGMENT % es.WHY_HALF),
        ("bond1", [" evpn mh es-df-pref 5"], es.NO_SEGMENT % es.WHY_NO_ID),
        ("bond1", [" evpn mh es-id " + es.ZERO], es.NO_SEGMENT % es.WHY_ZERO),
        (
            "bond1",
            [PAIR[0], " evpn mh es-sys-mac 00:00:00:00:00:00"],
            es.NO_SEGMENT % es.WHY_ZERO,
        ),
        ("a/b", PAIR, es.NO_SEGMENT % es.WHY_IFNAME),
        ("..", PAIR, es.NO_SEGMENT % es.WHY_IFNAME),
        ("bond567890123456", PAIR, es.NO_SEGMENT % es.WHY_IFNAME),
        ("bönd567890123456", PAIR, es.NO_SEGMENT % es.WHY_IFNAME),
    ],
)
def test_lines_that_make_no_entry_are_dropped_with_a_note(name, lines, note):
    text = block(name, *lines)
    new, section, notes = convert(text)
    assert section is None
    assert new == block(name)
    assert notes == [
        "%d: %s: %s" % (n, line.strip(), note) for n, line in enumerate(lines, 2)
    ]


def test_fifteen_characters_are_a_device():
    (entry,) = entries(block("bond56789012345", *PAIR))
    assert entry["interface"] == "bond56789012345"


# --------------------------------------------- a segment that cannot be carried

ALL_ONES = " evpn mh es-id " + es.ONES.upper()
INVALID = [
    pytest.param("bönd1", PAIR, 2, es.WHY_ASCII, id="name"),
    pytest.param(
        "bond1", [" evpn mh es-df-pref 5", ALL_ONES], 3, es.WHY_ONES, id="esi"
    ),
]
OPTION = "--skip-invalid-segments"
VALID = block("bond7", " evpn mh es-id " + TYPE0)


def run_file(monkeypatch, capsys, path, *options):
    "(exit status, standard output, lines of standard error) of convert.py file."
    monkeypatch.setattr(sys, "argv", ["convert.py", "file", *options, str(path)])
    status = program.main()
    out, err = capsys.readouterr()
    return status, out, err.splitlines()


@pytest.mark.parametrize("name, lines, at, why", INVALID)
def test_an_invalid_segment_refuses_the_file(name, lines, at, why):
    ((lineno, reason),) = refused(block(name, *lines))
    assert lineno == at
    for word in ("interface " + name, why, OPTION):
        assert word in reason
    # a valid one beside it changes nothing
    assert refused(VALID + block(name, *lines)) == [(at + 4, reason)]


@pytest.mark.parametrize("name, lines, at, why", INVALID)
def test_the_file_command_says_what_to_do_and_prints_no_file(
    name, lines, at, why, tmp_path, monkeypatch, capsys
):
    path = tmp_path / "frr.conf"
    path.write_text(VALID + block(name, *lines), encoding="utf-8")
    status, out, err = run_file(monkeypatch, capsys, path)
    assert status == 1
    assert out == ""
    (line,) = err
    assert line.startswith("%s:%d: %s: " % (path, at + 4, lines[at - 2].strip()))
    for word in ("interface " + name, why, OPTION):
        assert word in line


@pytest.mark.parametrize("name, lines, at, why", INVALID)
def test_an_invalid_segment_is_skipped_on_request(
    name, lines, at, why, tmp_path, monkeypatch, capsys
):
    path = tmp_path / "frr.conf"
    path.write_text(VALID + block(name, *lines), encoding="utf-8")
    status, out, err = run_file(monkeypatch, capsys, path, OPTION)
    assert status == 0
    head, section = conffile.split_section(out)
    assert head == block("bond7") + block(name)
    assert section == {
        es.TOP: {es.LIST: [{"name": "bond7", "esi": TYPE0, "interface": "bond7"}]}
    }
    assert err == [
        "%s:%d: %s: %s" % (path, n, line.strip(), es.HAD_SEGMENT % why)
        for n, line in enumerate(lines, 6)
    ] + ["%s: segments skipped: 1" % path]


def test_every_invalid_segment_is_refused_and_counted(tmp_path, monkeypatch, capsys):
    path = tmp_path / "frr.conf"
    # one ESI at two interfaces is no conflict when it is none
    path.write_text(
        block("bond1", ALL_ONES) + block("bond2", ALL_ONES) + block("bönd3", *PAIR),
        encoding="utf-8",
    )
    status, out, err = run_file(monkeypatch, capsys, path)
    assert (status, out) == (1, "")
    assert [line.split(":")[1] for line in err] == ["2", "6", "10"]
    status, out, err = run_file(monkeypatch, capsys, path, OPTION)
    assert status == 0
    assert out == block("bond1") + block("bond2") + block("bönd3")
    assert err[-1] == "%s: segments skipped: 3" % path


@pytest.mark.parametrize("ports", [("bönd1", "bond1"), ("bond1", "bönd1")])
@pytest.mark.parametrize("options", [[], [OPTION]])
def test_an_esi_at_two_interfaces_is_refused_also_if_one_would_be_skipped(
    ports, options, tmp_path, monkeypatch, capsys
):
    path = tmp_path / "frr.conf"
    path.write_text("".join(block(name, *PAIR) for name in ports), encoding="utf-8")
    status, out, err = run_file(monkeypatch, capsys, path, *options)
    assert (status, out) == (1, "")
    for at, name, other in ((2, ports[0], 7), (7, ports[1], 2)):
        (two,) = [n for n in ports if n != name]
        reason = es.TWO_PORTS % ("interface " + two, ESI, other)
        assert "%s:%d: evpn mh es-id 1: %s" % (path, at, reason) in err
    # and without the option that an entry cannot hold the one
    assert len([line for line in err if es.WHY_ASCII in line]) == (not options)


@pytest.mark.parametrize("options", [[], [OPTION]])
def test_an_entry_with_the_esi_of_a_segment_that_would_be_skipped_is_refused(
    options, tmp_path, monkeypatch, capsys
):
    held = {"name": "x", "esi": ESI, "interface": "bond1"}
    path = tmp_path / "frr.conf"
    path.write_text(with_entries(block("bönd1", *PAIR), held), encoding="utf-8")
    status, out, err = run_file(monkeypatch, capsys, path, *options)
    assert (status, out) == (1, "")
    reason = es.IN_SECTION % ("x", "ESI", "interface")
    assert "%s:2: evpn mh es-id 1: %s" % (path, reason) in err


BGP_REFUSED = "router bgp 65001\n no such command\nexit\n!\n"


@pytest.mark.parametrize("name, lines, at, why", INVALID)
def test_a_refusal_of_bgp_hides_none_of_a_segment(name, lines, at, why):
    alone = refused(BGP_REFUSED)
    assert alone
    both = refused(BGP_REFUSED + block(name, *lines))
    assert both[: len(alone)] == alone
    ((lineno, reason),) = both[len(alone) :]
    assert lineno == at + BGP_REFUSED.count("\n")
    assert why in reason


@pytest.mark.parametrize("options", [[], [OPTION]])
def test_lines_that_made_no_segment_are_notes_with_and_without_the_option(
    options, tmp_path, monkeypatch, capsys
):
    path = tmp_path / "frr.conf"
    path.write_text(block("bond1", PAIR[0]) + block("a/b", *PAIR))
    status, out, err = run_file(monkeypatch, capsys, path, *options)
    assert status == 0
    assert out == block("bond1") + block("a/b")
    assert err[0] == "%s:2: evpn mh es-id 1: %s" % (path, es.NO_SEGMENT % es.WHY_HALF)
    assert err[3:] == (["%s: segments skipped: 0" % path] if options else [])


@pytest.mark.parametrize("options", [[], [OPTION]])
def test_another_refusal_stays_one_with_the_option(
    options, tmp_path, monkeypatch, capsys
):
    path = tmp_path / "frr.conf"
    path.write_text(block("bond1", ALL_ONES) + block("bond2", " evpn mh es-id 0"))
    status, out, err = run_file(monkeypatch, capsys, path, *options)
    assert (status, out) == (1, "")
    assert err[-1] == "%s:6: evpn mh es-id 0: %s" % (path, es.NO_VALUE)
    assert len(err) == (1 if options else 2)


def test_a_file_that_is_not_utf_8_is_refused_with_the_line(
    tmp_path, monkeypatch, capsys
):
    path = tmp_path / "frr.conf"
    path.write_bytes(block("bönd1", *PAIR).encode("latin-1"))
    status, out, err = run_file(monkeypatch, capsys, path)
    assert (status, out) == (1, "")
    assert err == ["%s:1: a line that is not UTF-8" % path]


# ------------------------------------------------------------------- refusals


def test_one_esi_at_two_interfaces_is_refused_with_both():
    text = block("bond1", *PAIR) + block("bond2", " evpn mh es-id " + ESI.upper())
    assert refused(text) == [
        (2, es.TWO_PORTS % ("interface bond2", ESI, 7)),
        (7, es.TWO_PORTS % ("interface bond1", ESI, 2)),
    ]


@pytest.mark.parametrize(
    "line",
    [
        " evpn mh es-id 0",
        " evpn mh es-id 16777216",
        " evpn mh es-id 00:11",
        " evpn mh es-id",
        " evpn mh es-id 1 2",
        " evpn mh es-sys-mac 44:38:39",
        " evpn mh es-df-pref 0",
        " evpn mh es-df-pref 65536",
        " evpn mh es-df-pref x",
    ],
)
def test_a_value_that_no_command_took_is_refused(line):
    assert refused(block("bond1", line)) == [(2, es.NO_VALUE)]


def test_a_line_outside_of_an_interface_is_refused():
    assert refused(block("bond1") + PAIR[0] + "\n") == [(4, es.OUTSIDE)]


@pytest.mark.parametrize(
    "line",
    [
        "hostname r1",
        "log syslog informational",
        "password x",
        "service integrated-vtysh-config",
        "username x nopassword",
        "banner motd line x",
        "domainname example.com",
        "agentx",
        "fpm address 127.0.0.1",
        "zebra nexthop kernel enable",
        "access-list a seq 5 permit any",
        "bgp as-path access-list a seq 5 permit ^1_",
        "allow-reserved-ranges",
        "router bgp 65000",
        "vrf red",
        "bfd",
    ],
)
def test_a_line_of_the_configuration_ends_a_block_without_an_exit(line):
    "FRR leaves the interface for such a line, and takes no segment behind it."
    for start in (["interface bond1"], ["interface bond1", *PAIR]):
        text = "\n".join([*start, line, " evpn mh es-df-pref 7"]) + "\n"
        assert es.read(text).refusals == [
            (len(start) + 2, "evpn mh es-df-pref 7", es.OUTSIDE)
        ]
        bgp = "\n".join([*start, line, " mpls bgp forwarding"]) + "\n"
        assert (
            len(start) + 2,
            "mpls bgp outside an interface",
        ) in [(r[0], r[2]) for r in classic.read(bgp).refusals]


@pytest.mark.parametrize(
    "line",
    [
        " ip address 10.0.0.1/24",
        " ipv6 nd suppress-ra",
        " evpn mh uplink",
        " mpls enable",
        " no shutdown",
        " description hostname r1",
        " link-params",
        "  enable",
        "  neighbor 10.0.0.2 as 65000",
        "!",
    ],
)
def test_a_line_that_an_interface_takes_ends_no_block(line):
    text = "\n".join(["interface bond1", line, *PAIR]) + "\n"
    res = es.read(text)
    assert res.refusals == [] and list(res.ports) == ["bond1"]


# ---------------------------------------------------------------- the section


HELD = {"name": "x", "esi": TYPE0, "interface": "bond9"}


def test_the_entries_join_the_services_of_the_section():
    more = {
        "evpn": {"rt2-irb-model": {"send": "symmetric"}},
        "domain": [{"name": "dc"}],
        "vpls": [{"name": "a"}, {"name": "b"}],
    }
    text = with_entries(block("bond1", *PAIR), HELD, **more)
    _, section, notes = convert(text)
    assert notes == []
    services = section[es.TOP]
    assert services.pop(es.LIST) == [
        HELD,
        {"name": "bond1", "esi": ESI, "interface": "bond1"},
    ]
    assert services == more
    # in the order they had
    assert list(services) == ["evpn", "domain", "vpls"]


@pytest.mark.parametrize("body", ["", "{}", "{ }\n"])
def test_an_empty_section_gets_the_services(body):
    text = block("bond1", *PAIR) + conffile.DIVIDER + "\n" + body
    _, section, _ = convert(text)
    assert list(section) == [es.TOP]


def test_the_other_members_of_the_section_stay_byte_for_byte():
    members = '{ "frr-vrf:vrf" :[ {"name":"default"} ],\n\n "frr-bfd:bfdd":{}'
    text = block("bond1", *PAIR) + conffile.DIVIDER + "\n" + members + " }\n"
    new, section, _ = convert(text)
    assert members + "," in new
    assert list(section) == ["frr-vrf:vrf", "frr-bfd:bfdd", es.TOP]
    # and with the services between them
    members = [' "frr-vrf:vrf" :[ {"name":"default"} ]', ' "frr-bfd:bfdd":{}\n}\n']
    text = (
        block("bond1", *PAIR)
        + conffile.DIVIDER
        + "\n{%s, %s: {}, %s" % (members[0], json.dumps(es.TOP), members[1])
    )
    new, section, _ = convert(text)
    assert members[0] in new and new.endswith("," + " " + members[1])
    assert list(section) == ["frr-vrf:vrf", es.TOP, "frr-bfd:bfdd"]


def test_an_entry_of_the_section_that_is_the_segment():
    held = {"name": "x", "esi": ESI.upper(), "interface": "bond1"}
    text = with_entries(block("bond1", *PAIR), held)
    _, section, notes = convert(text)
    assert section[es.TOP][es.LIST] == [held]
    assert [n.split(": ", 2)[2] for n in notes] == [es.SAME % "x"] * 2


@pytest.mark.parametrize(
    "held, words",
    [
        ({"name": "x", "esi": ESI, "interface": "bond2"}, ("ESI", "interface")),
        ({"name": "x", "esi": ESI}, ("ESI", "interface")),
        ({"name": "x", "esi": TYPE0, "interface": "bond1"}, ("interface", "ESI")),
    ],
)
def test_an_entry_of_the_section_that_contradicts_the_lines_is_refused(held, words):
    text = with_entries(block("bond1", *PAIR), held)
    assert refused(text) == [(2, es.IN_SECTION % (("x",) + words))]


@pytest.mark.parametrize("services", [[], {es.LIST: {}}, {es.LIST: [1]}])
def test_a_section_without_room_for_the_list_is_refused(services):
    text = conffile.with_section(block("bond1", *PAIR), {es.TOP: services, "a:b": {}})
    assert refused(text) == [(2, es.NOT_A_LIST)]


def test_a_section_that_is_no_json_is_refused():
    text = block("bond1", *PAIR) + conffile.DIVIDER + "\n{ nothing\n"
    assert refused(text) == [(6, classic.SECTION_NOT_JSON)]


# ------------------------------------------------------------------ the names


def named(*ports, held=()):
    "{interface: name of its entry} of a file with a segment at each port."
    text = "".join(
        block(port, " evpn mh es-id 00:11:22:33:44:55:66:77:88:%02x" % n)
        for n, port in enumerate(ports, 1)
    )
    held = [
        {"name": name, "esi": "00:%s:%02x" % (":".join(["22"] * 8), n)}
        for n, name in enumerate(held)
    ]
    got = entries(with_entries(text, *held) if held else text)
    return {e["interface"]: e["name"] for e in got if "interface" in e}


@pytest.mark.parametrize(
    "ports, held, names",
    [
        (["bond1"], [], ["bond1"]),
        (["bond@1"], [], ["bond-1"]),
        (["_b"], [], ["es_b"]),
        (["@b"], [], ["es-b"]),
        (["bond1.10"], [], ["bond1.10"]),
        # the valid name keeps it, wherever it is in the file
        (["bond@1", "bond-1"], [], ["bond-1-2", "bond-1"]),
        (["bond-1", "bond@1"], [], ["bond-1", "bond-1-2"]),
        (["bond@1", "bond+1", "bond-1"], [], ["bond-1-2", "bond-1-3", "bond-1"]),
        (["bond@1", "bond-1", "bond-1-2"], [], ["bond-1-3", "bond-1", "bond-1-2"]),
        # an entry of the section has its name already
        (["bond1"], ["bond1"], ["bond1-2"]),
        (["bond1", "bond1-2"], ["bond1"], ["bond1-3", "bond1-2"]),
        (["bond@1"], ["bond-1", "bond-1-2"], ["bond-1-3"]),
    ],
)
def test_the_name_of_an_entry(ports, held, names):
    assert named(*ports, held=held) == dict(zip(ports, names))
