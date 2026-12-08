# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A configuration file before and after: the lines of the other daemons
stay as they are, the BGP lines leave the text and come back as the YANG
section at the end of the file (lib/model_driven.h, "yang-config json").
"""

import classic
import model
import policy

DIVIDER = "yang-config json"
SECTION_NOTE = "!\n! BGP is the tree below (bgpd --model).\n!\n"


INTEGRATED_POLICY = (
    "policy in an integrated file: not converted yet "
    "(vtysh sends its text to every daemon, a model bgpd refuses it)"
)


class FileResult:
    """One file read: the classic Result, the model document, and the text
    the other daemons keep. With per_daemon, the file is bgpd's own: its
    policy objects leave the text (policy holds them), else policy in a
    file with BGP is refused."""

    def __init__(self, path, text, per_daemon=False):
        self.path = path
        self.refusals = []
        self.doc = {}
        self.kept_text = text
        lines = text.splitlines()
        if any(classic_divider(line) for line in lines):
            self.result = None
            self.refusals.append(
                (0, DIVIDER, "the file has a YANG section already", False)
            )
            return
        self.result = classic.read(text)
        self.refusals = list(self.result.refusals)
        self.policy = policy.read(text, path)
        if self.result.bgp_lines and not per_daemon:
            if self.policy.objects or self.result.map_refs:
                self.refusals.append((0, "", INTEGRATED_POLICY, False))
        if self.result.bgp_lines:
            self.doc = model.document(self.result)
            kept = self.result.kept
            if per_daemon:
                kept = [k for k in kept if k[0] not in self.policy.lines]
                self.refusals += [r + (False,) for r in self.policy.refusals]
            self.kept_text = _kept_text(kept)

    @property
    def has_bgp(self):
        return bool(self.result and self.result.bgp_lines)

    @property
    def ok(self):
        return not self.refusals


def classic_divider(line):
    words = line.split()
    return words[:2] == ["yang-config", "json"]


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
    note = SECTION_NOTE
    if body.endswith("!\n"):
        note = note[2:]
    return body + note + DIVIDER + "\n" + model.dumps(doc) + "\n"


def convert_text(text, path="<text>"):
    """Convert one integrated file: (new text or None, FileResult). None
    when the file was refused or has no BGP."""
    fres = FileResult(path, text)
    if not fres.ok or not fres.has_bgp:
        return None, fres
    return with_section(fres.kept_text, fres.doc), fres
