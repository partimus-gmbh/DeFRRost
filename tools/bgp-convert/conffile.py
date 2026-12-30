# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A configuration file before and after: the lines of the other daemons
stay as they are, the BGP lines leave the text and come back as the YANG
section at the end of the file (lib/model_driven.h, "yang-config json").
A file whose section holds route-maps, lists and services already gets one
section with those and its BGP, as if both had been converted together.
Then the lines of Ethernet segments join the services (es.py), and those of
VRRP groups the virtual routers (groups.py), also in a file without BGP.
"""

import json

import classic
import es
import groups
import model
import policy

DIVIDER = classic.DIVIDER
SECTION_NOT_JSON = classic.SECTION_NOT_JSON
SECTION_NOT_POLICY = (
    "the YANG section of the file holds more than route-maps, lists and services"
)
SECTION_NOTE = "!\n! BGP is the tree below (bgpd --model).\n!\n"
# the profile of defaults: a leaf of the section, no line of the text
PROFILE_TOP = "frr-defaults:defaults"
# the leaf in the container, with or without its module
PROFILE_LEAF = {"profile", "frr-defaults:profile"}
# what a section may hold that a conversion joins: the profile, policy, and
# the services and the virtual routers, which no line of BGP makes
BESIDE_BGP = (es.TOP, groups.TOP)
JOINS = policy.MODULES | {PROFILE_TOP} | set(BESIDE_BGP)
PROFILE_SECTION_NOTE = "dropped, the YANG section after it sets the profile"
POLICY_NOTE = "!\n! Route-maps and lists are the tree below.\n!\n"
STATEMENT_NOTE = "!\n! Policies and lists are the tree below.\n!\n"
SERVICES_NOTE = "!\n! The services are the tree below.\n!\n"
VRRP_NOTE = "!\n! The virtual routers are the tree below.\n!\n"


class FileResult:
    """One file read: the classic Result, the model document, and the text
    the other daemons keep. Policy objects leave the text of a file with
    BGP. An integrated file is its router: its policy goes into its own
    document. With per_daemon, the file is bgpd's own, its router's policy
    is read from all its daemon files (suite.py)."""

    def __init__(self, path, text, per_daemon=False):
        self.path = path
        self.refusals = []
        self.doc = {}
        # what the file's model data has that its text does not say
        self.notes = []
        # Ethernet segments left out on request
        self.skipped_segments = 0
        self.kept_text = text
        self.result = classic.read(text)
        self.refusals = list(self.result.refusals)
        self.policy = policy.read(text, path)
        try:
            head, section = split_section(text)
        except classic.SectionError as err:
            # the section is refused alone, as mgmtd refuses it
            self.refusals.append((err.lineno, DIVIDER, SECTION_NOT_JSON, False))
            return
        if self.result.bgp_lines:
            if set(section or {}) - JOINS:
                self.refusals.append(
                    (len(head.splitlines()) + 1, DIVIDER, SECTION_NOT_POLICY, False)
                )
            self.doc, _, self.notes = model.document_rds(self.result)
            self.notes += self.result.notes
            # the note before a section goes with it
            last = len(head.splitlines())
            kept = [
                k
                for k in self.result.kept
                if k[0] <= last and k[0] not in self.policy.lines
            ]
            self.refusals += [r + (False,) for r in self.policy.refusals]
            if not per_daemon:
                self.refusals += [
                    r + (False,)
                    for r in policy.undefined(self.policy.objects, self.result.refs)
                ]
                self.doc.update(policy.modules(self.policy.objects))
            for name in BESIDE_BGP:
                if name in (section or {}):
                    self.doc[name] = section[name]
            self.kept_text = _kept_text(kept)
        elif self.result.frr_lines:
            # no daemon takes the frr lines, a file without BGP loses them
            # as well: the rest of the file stays as it is
            self.doc = dict(section or {})
            self.notes += self.result.notes
            last = len(head.splitlines())
            self.kept_text = _kept_text([k for k in self.result.kept if k[0] <= last])
        if self.converts:
            self._profile(section)

    def _profile(self, section):
        """The profile of the file: the section follows every line of the
        file, so its leaf is the later word over an frr defaults line."""
        chosen = self.result.profile_line
        container = section_profile(section)
        if container is not None:
            self.doc[PROFILE_TOP] = container
            if chosen:
                self.notes.append("%d: %s: %s" % (chosen + (PROFILE_SECTION_NOTE,)))
        elif self.result.profile:
            self.doc[PROFILE_TOP] = {"profile": "frr-defaults:" + self.result.profile}

    @property
    def has_bgp(self):
        return bool(self.result and self.result.bgp_lines)

    @property
    def converts(self):
        "The file changes: it has BGP or frr lines."
        return self.has_bgp or bool(self.result and self.result.frr_lines)

    @property
    def ok(self):
        return not self.refusals


def section_profile(section):
    """The defaults container of a section's document where it sets the
    profile, None where it does not: a container without the leaf sets
    nothing, as for mgmtd."""
    container = (section or {}).get(PROFILE_TOP)
    if isinstance(container, dict) and set(container) & PROFILE_LEAF:
        return container
    return None


def profile_name(container):
    """The profile a defaults container sets: the identity, without the
    module where it is frr-defaults'."""
    for name in PROFILE_LEAF:
        if name in container:
            value = str(container[name])
            return (
                value[len("frr-defaults:") :]
                if value.startswith("frr-defaults:")
                else value
            )
    return None


def _kept_text(kept):
    """The kept lines, runs of comment-only "!" lines folded into one."""
    out = []
    for _, raw in kept:
        if raw.strip() == "!" and out and out[-1].strip() == "!":
            continue
        out.append(raw)
    while out and not out[-1].strip():
        out.pop()
    return "\n".join(out) + "\n" if out else ""


def with_section(text, doc):
    """A file's text with the section of doc appended."""
    if not doc:
        return text
    body = text
    if body and not body.endswith("\n"):
        body += "\n"
    # the profile alone needs no note
    modules = set(doc) - {PROFILE_TOP}
    if not modules:
        note = "!\n"
    elif modules <= policy.MODULES:
        note = POLICY_NOTE
    elif "frr-policy:policy" in modules and not any(
        "frr-bgp:bgp" in entry for entry in doc.get("frr-vrf:vrf", [])
    ):
        note = STATEMENT_NOTE
    elif modules == {es.TOP}:
        note = SERVICES_NOTE
    elif modules == {groups.TOP}:
        note = VRRP_NOTE
    else:
        note = SECTION_NOTE
    if body.endswith("!\n"):
        note = note[2:]
    return body + note + DIVIDER + "\n" + model.dumps(doc) + "\n"


def _top_members(body):
    """The members of the JSON object a section's text holds: (name, the
    offset its key starts at, the offsets its value starts and ends at),
    and the offset after the object's "{". The text is valid JSON."""
    decoder = json.JSONDecoder()
    pos = body.index("{") + 1
    opened = pos
    members = []
    while True:
        while body[pos] in " \t\r\n,":
            pos += 1
        if body[pos] == "}":
            return members, opened
        name, end = decoder.raw_decode(body, pos)
        start = body.index(":", end) + 1
        while body[start] in " \t\r\n":
            start += 1
        _, value_end = decoder.raw_decode(body, start)
        members.append((name, pos, start, value_end))
        pos = value_end


def with_profile_in_place(text, container):
    """A file's text whose section gets the defaults container, the rest
    of the file as it is, byte for byte: the value of the section's
    container is replaced, or the member is put first. A file without a
    section gets one with the container alone."""
    if container is None:
        return text
    head, body, lineno = split_text(text)
    if body is None:
        return with_section(text, {PROFILE_TOP: container})
    if section_profile(classic.section_data(body, lineno)) == container:
        return text
    prefix = "".join(text.splitlines(True)[:lineno])
    if not body.strip():
        return prefix + model.dumps({PROFILE_TOP: container}) + "\n"
    members, opened = _top_members(body)
    value = json.dumps(container)
    for name, _, start, end in members:
        if name == PROFILE_TOP:
            return prefix + body[:start] + value + body[end:]
    member = "\n  %s: %s%s" % (json.dumps(PROFILE_TOP), value, "," if members else "\n")
    return prefix + body[:opened] + member + body[opened:]


def with_member(text, name, data):
    """A file's text whose section has data as its top-level member name.
    The rest of the section stays as it is, byte for byte. A file without a
    section gets one."""
    _, body, lineno = split_text(text)
    if body is None:
        return with_section(text, {name: data})
    prefix = "".join(text.splitlines(True)[:lineno])
    if not body.strip():
        return prefix + model.dumps({name: data}) + "\n" + body
    classic.section_data(body, lineno)
    value = model.dumps(data).replace("\n", "\n  ")
    members, opened = _top_members(body)
    if not members:
        end = "" if body[opened] == "\n" else "\n"
        added = "\n  %s: %s%s" % (json.dumps(name), value, end)
        return prefix + body[:opened] + added + body[opened:]
    for member, _, start, end in members:
        if member == name:
            return prefix + body[:start] + value + body[end:]
    end = members[-1][3]
    added = ",\n  %s: %s" % (json.dumps(name), value)
    return prefix + body[:end] + added + body[end:]


def with_segments(text, entries):
    """A file's text whose section has entries as its Ethernet segments. Of
    the section the services alone are written again."""
    _, body, lineno = split_text(text)
    section = classic.section_data(body, lineno) if body is not None else {}
    services = dict(section.get(es.TOP, {}))
    held = "frr-services:" + es.LIST
    services[held if held in services else es.LIST] = entries
    return with_member(text, es.TOP, services)


def split_text(text):
    """(the text before the section and its note, the text of the section,
    the line of its divider), or (text, None, None) for a file without a
    section."""
    lines = text.splitlines(True)
    for i, line in enumerate(lines):
        if classic.is_divider(line):
            head = "".join(lines[:i])
            for note in (
                SECTION_NOTE,
                POLICY_NOTE,
                STATEMENT_NOTE,
                SERVICES_NOTE,
                VRRP_NOTE,
            ):
                if head.endswith(note[2:]):
                    head = head[: -len(note[2:])]
                    break
            return head, "".join(lines[i + 1 :]), i + 1
    return text, None, None


def split_section(text):
    """(the text before the section and its note, the section's document),
    or (text, None) for a file without a section. with_section() of the
    two gives the file again. classic.SectionError for a section that is
    no configuration."""
    head, body, lineno = split_text(text)
    if body is None:
        return head, None
    return head, classic.section_data(body, lineno)


def frr_lines(text):
    """The lines of a file's classic text no daemon takes:
    [(lineno, text, the profile it chooses or None, note, refusal)]
    (classic.frr_line())."""
    out = []
    for lineno, raw in enumerate(classic.text_lines(text), 1):
        line = classic.frr_line(raw.strip())
        if line is not None:
            out.append((lineno, raw.strip()) + line)
    return out


def take_groups(text, home):
    """The VRRP groups in the lines of a file's text, for the section of the
    text home, which is the file's own or that of its router: (groups.Lines
    with the notes and the refusals, the value of the section's member for
    with_groups() or None where no line makes a group)."""
    found = groups.tree(text)
    try:
        section = split_section(home)[1] or {}
    except classic.SectionError:
        if found.entries:
            found.refuse(found.entries[0][0], SECTION_NOT_JSON)
        return found, None
    return found, groups.join(found, section)


def with_groups(text, routers):
    "A file's text whose section has the groups of take_groups()."
    return text if routers is None else with_member(text, groups.TOP, routers)


def convert_text(text, path="<text>", skip_invalid_segments=False):
    """Convert one integrated file: (new text or None, FileResult). None
    when the file was refused or has no line to convert: BGP, frr lines,
    those of an Ethernet segment or of a VRRP group on an interface. The
    line numbers of all notes and refusals are those of text: the segments
    and the groups are read there and join the section that the BGP lines
    leave. One that no entry can hold refuses the file, a segment is left out
    with skip_invalid_segments."""
    fres = FileResult(path, text)
    try:
        section = split_section(text)[1] or {}
    except classic.SectionError:
        # refused already, the other lines are looked at without it
        section = {}
    segments = es.read(text)
    entries = None
    if segments.taken:
        entries = es.join(segments, section, skip_invalid_segments)
    fres.skipped_segments = segments.skipped
    vrrp = groups.tree(text)
    routers = groups.join(vrrp, section)
    fres.refusals += [r + (False,) for r in sorted(segments.refusals + vrrp.refusals)]
    notes = [(n, segments.taken[n].strip(), why) for n, why in segments.notes]
    notes = sorted(notes + vrrp.notes, key=lambda note: note[0])
    fres.notes += ["%d: %s: %s" % note for note in notes]
    if not fres.ok:
        return None, fres
    new = with_section(fres.kept_text, fres.doc) if fres.converts else None
    if segments.taken:
        new = es.without_lines(text if new is None else new)
    if entries is not None:
        new = with_segments(new, entries)
    if vrrp.taken:
        new = groups.without_lines(text if new is None else new, vrrp)
    return with_groups(new, routers), fres
