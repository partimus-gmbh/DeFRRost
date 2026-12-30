#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Convert classic BGP configuration of topotest suites to the fork's model.

A one-off tool: it rewrites the files of a suite, and the converted text
is what is committed and reviewed. Nothing of it runs in a test. A line it
cannot map refuses the whole file, with the line and the reason, and a
suite with a refused file is left as it is.

  convert.py file [--skip-invalid-segments] FILE
                                      print FILE converted, its BGP and its
                                      Ethernet segments, and on standard
                                      error what was dropped
  convert.py bfd [--write] [--report FILE] [--validate YANGDIR[:YANGDIR...]]
                 TOPOTESTS [SUITE...]
  convert.py suites [-o DIR] [--write] [--report FILE] [--list FILE]
                    [--validate YANGDIR[:YANGDIR...]] TOPOTESTS [SUITE...]

  convert.py policy [--check] [--unchecked] [--yang DIR] FILE

suites converts the named suites (every suite with a .conf file when none
are named, or the names in --list). A suite whose BGP is not converted
gets its policy converted alone ("policy only"), its BGP and its test
programs left as they are. -o DIR writes the converted files
under DIR/SUITE/, --write writes them into the suites. --validate checks
every section with yanglint against the YANG modules in the given
directories (the modules the section names and what they import). --black BLACK
formats the test programs written with that black (the edits the
run-time stage writes are one line each).

policy turns the route-maps and lists of FILE, a stored configuration of
this fork, into /policy and the bindings into chains. It converts what gives
the same result for every route and refuses the rest, each with its line and
the reason, and writes nothing then. The old file stays beside the new one
as FILE.before-policy. yanglint checks the file before and after. --check
writes nothing at all.

file refuses a file with an Ethernet segment that no entry of the services
can hold: its ESI is all ones, or its interface has a name that is not
ASCII. With --skip-invalid-segments it leaves such a segment out, says so
for each of its lines, and prints how many it left out.
"""

import argparse
import collections
import json
import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import bfd  # noqa: E402
import classic  # noqa: E402
import conffile  # noqa: E402
import model  # noqa: E402
import oldformat  # noqa: E402
import policyforms  # noqa: E402
import suite  # noqa: E402
import topolicy  # noqa: E402

SECTION_SPLIT = "\n" + conffile.DIVIDER + "\n"
NOT_UTF_8 = "a line that is not UTF-8"
SKIPPED = "segments skipped: %d"
BACKUP = ".before-policy"
YANG = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), os.pardir, os.pardir, "yang"
)


def cmd_file(args):
    try:
        with open(args.file, encoding="utf-8") as f:
            text = f.read()
    except UnicodeDecodeError as err:
        lineno = err.object.count(b"\n", 0, err.start) + 1
        print("%s:%d: %s" % (args.file, lineno, NOT_UTF_8), file=sys.stderr)
        return 1
    new, fres = conffile.convert_text(text, args.file, args.skip_invalid_segments)
    for lineno, line, reason, follows in fres.refusals:
        if not follows:
            print("%s:%d: %s: %s" % (args.file, lineno, line, reason), file=sys.stderr)
    if fres.refusals:
        return 1
    for note in fres.notes:
        print("%s:%s" % (args.file, note), file=sys.stderr)
    if args.skip_invalid_segments:
        print("%s: %s" % (args.file, SKIPPED % fres.skipped_segments), file=sys.stderr)
    sys.stdout.write(new if new is not None else text)
    return 0


def cmd_policy(args):
    """The route-maps and lists of a file to /policy. The file is written
    when nothing of it is refused, and the old one kept beside it."""

    def complain(line, reason):
        print("%s:%d: %s" % (args.file, line, reason), file=sys.stderr)

    try:
        with open(args.file, encoding="utf-8") as f:
            text = f.read()
    except UnicodeDecodeError as err:
        complain(err.object.count(b"\n", 0, err.start) + 1, NOT_UTF_8)
        return 1
    if not args.unchecked and shutil.which("yanglint") is None:
        print(
            "yanglint is not here: it checks the file before and after. "
            "--unchecked goes on without it",
            file=sys.stderr,
        )
        return 1
    if not args.unchecked and SECTION_SPLIT in text:
        error = validate(text, [oldformat.YANG] + modules(args.yang))
        if error:
            complain(0, "the file is not valid as it is: %s" % error)
            return 1
    try:
        new, result = topolicy.convert_text(text)
    except classic.SectionError as err:
        complain(0, "%s" % err)
        return 1
    for line, note in result.notes:
        complain(line, "note: " + note)
    for line, reason in sorted(result.refusals):
        complain(line, reason)
    if new is None:
        return 1
    if new == text:
        print("%s: nothing to convert" % args.file, file=sys.stderr)
        return 0
    if not args.unchecked and SECTION_SPLIT in new:
        error = validate(new, modules(args.yang, policyforms.FORMS))
        if error:
            complain(0, "the converted file is not valid: %s" % error)
            return 1
    if args.check:
        return 0
    if os.path.exists(args.file + BACKUP):
        print("%s is there already" % (args.file + BACKUP), file=sys.stderr)
        return 1
    try:
        replace(args.file, new, args.file + BACKUP)
    except OSError as err:
        print("%s: not written: %s" % (args.file, err), file=sys.stderr)
        return 1
    return 0


def modules(yang, *before):
    "The directories below yang that are there, those named before first."
    dirs = [os.path.join(yang, name) for name in before]
    dirs += [yang, os.path.join(yang, "ietf")]
    return [d for d in dirs if os.path.isdir(d)]


def replace(path, text, backup):
    """Write text to path in one step, with the owner and the mode it has,
    and keep what it held as backup. When a step fails path is as it was,
    and neither the backup nor the new file stays."""
    held = os.stat(path)
    handle, made = tempfile.mkstemp(
        prefix=os.path.basename(path), dir=os.path.dirname(os.path.abspath(path))
    )
    leftover = [made]
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        shutil.copystat(path, made)
        if (held.st_uid, held.st_gid) != (os.geteuid(), os.getegid()):
            os.chown(made, held.st_uid, held.st_gid)
        leftover.append(backup)
        shutil.copy2(path, backup)
        os.replace(made, path)
    except BaseException:
        for name in leftover:
            if os.path.exists(name):
                os.unlink(name)
        raise


def validate(text, yang_dirs):
    """yanglint's complaint about a section, or None when it validates. A
    section that holds a top-level node that is not model-driven is
    refused before, as mgmtd refuses it, whatever the schema says."""
    doc = text.split(SECTION_SPLIT, 1)[1]
    data = json.loads(doc)
    legacy = sorted(top for top in data if not model.model_driven(top, yang_dirs))
    if legacy:
        return "the section holds configuration of %s, not model-driven" % ", ".join(
            legacy
        )
    paths = []
    for d in yang_dirs:
        paths += ["-p", d]
    mods = model.module_files(data, yang_dirs)
    with tempfile.NamedTemporaryFile("w", suffix=".json") as tmp:
        tmp.write(doc)
        tmp.flush()
        proc = subprocess.run(
            ["yanglint"] + paths + ["-t", "config"] + mods + [tmp.name],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            universal_newlines=True,
        )
    if proc.returncode:
        return proc.stdout.strip().replace(tmp.name, "<section>")
    return None


def suite_names(args):
    if args.suite:
        return args.suite
    if args.list:
        with open(args.list) as f:
            return [
                line.split()[0]
                for line in f
                if line.strip() and not line.startswith("#")
            ]
    names = []
    for name in sorted(os.listdir(args.topotests)):
        path = os.path.join(args.topotests, name)
        if not os.path.isdir(path) or name == "lib":
            continue
        if any(True for _ in suite.conf_files(path)):
            names.append(name)
    return names


def cmd_suites(args):
    yang_dirs = args.validate.split(":") if args.validate else None
    results = []
    for name in suite_names(args):
        sres = suite.convert_suite(os.path.join(args.topotests, name))
        if yang_dirs:
            # the refusal goes to the conversion that wrote the section
            res = sres if sres.ok else sres.policy_only
            for rel, text in sres.written.items():
                if SECTION_SPLIT in text:
                    err = validate(text, yang_dirs)
                    if err:
                        res.refuse(rel, 0, "", "yanglint: " + err.splitlines()[0])
        results.append(sres)
        if sres.written and (args.output or args.write):
            base = (
                os.path.join(args.output, name)
                if args.output
                else os.path.join(args.topotests, name)
            )
            written = []
            for rel, text in sres.written.items():
                path = os.path.join(base, rel)
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "w") as f:
                    f.write(text)
                written.append(path)
            programs = [p for p in written if p.endswith(".py")]
            if args.black and programs:
                subprocess.run([args.black, "-q"] + programs, check=True)
    if args.report:
        with open(args.report, "w") as f:
            f.write(report(results, args))
    if args.json:
        with open(args.json, "w") as f:
            json.dump([summary(s) for s in results], f, indent=1)
    states = collections.Counter(s.state for s in results)
    print(
        "%d suites, %d converted, %d policy only, %d refused, %d unchanged"
        % (
            len(results),
            states["converted"],
            states["policy only"],
            states["refused"],
            states["unchanged"],
        )
    )
    return 0


def summary(sres):
    pres = sres.policy_only
    return {
        "suite": sres.name,
        "state": sres.state,
        "ok": sres.ok,
        "files": sres.files,
        "runtime_lines": sres.runtime_lines,
        "sites": [list(x) for x in sres.sites],
        "notes": sres.notes,
        "refusals": [list(r) for r in sres.refusals],
        "policy_refusals": [list(r) for r in pres.refusals] if pres else [],
        "policy_sites": [list(x) for x in pres.sites] if pres else [],
        "policy_notes": pres.notes if pres else [],
    }


def report(results, args):
    with_bgp = [s for s in results if s.has_bgp]
    ok = [s for s in with_bgp if s.ok]
    files = sum(len(s.files) for s in with_bgp)
    files_ok = sum(len(s.files) for s in ok)
    reasons = collections.Counter()
    reason_suites = collections.defaultdict(set)
    blocking = collections.Counter()
    for s in with_bgp:
        mine = {r[3] for r in s.refusals if not r[4]}
        for r in s.refusals:
            if not r[4]:
                reasons[r[3]] += 1
                reason_suites[r[3]].add(s.name)
        if len(mine) == 1:
            blocking[next(iter(mine))] += 1
    states = collections.Counter(s.state for s in results)
    lines = [
        "# Converter report",
        "",
        "Suites read: %d, with BGP in a config file: %d."
        % (len(results), len(with_bgp)),
        "Converted: %d. Policy only: %d. Refused: %d. Unchanged: %d."
        % (
            states["converted"],
            states["policy only"],
            states["refused"],
            states["unchanged"],
        ),
        "Suites converted completely (files and bgpd start): %d. Refused: %d."
        % (len(ok), len(with_bgp) - len(ok)),
        "Config files with BGP: %d, in converted suites: %d." % (files, files_ok),
        "Of the converted suites, %d have run-time BGP configuration, converted"
        " to edits, %d have none."
        % (
            sum(1 for s in ok if _edits(s)),
            sum(1 for s in ok if not _edits(s)),
        ),
        "",
        "## Refusal reasons (lines, suites, suites refused for this reason alone)",
        "",
    ]
    for reason, n in reasons.most_common():
        lines.append(
            "- %d lines, %d suites, %d alone: %s"
            % (n, len(reason_suites[reason]), blocking[reason], reason)
        )
    lines += _policy_report(results)
    lines += _runtime_report(with_bgp)
    lines += ["", "## Suites", ""]
    for s in results:
        if s.state == "unchanged":
            continue
        done = sum(1 for site in s.sites if site[3] == "converted")
        extra = " (run-time sites converted: %d)" % done if done and s.ok else ""
        lines.append("- %s: %s%s" % (s.name, s.state, extra))
        for note in s.notes:
            lines.append("  - note: %s" % note)
        lines += _refusal_lines(s.refusals, "BGP: " if s.policy_only else "")
        if s.policy_only:
            lines += _refusal_lines(s.policy_only.refusals, "policy: ")
    return "\n".join(lines) + "\n"


def _refusal_lines(refusals, label):
    lines = []
    for path, lineno, text, reason, follows in refusals:
        if follows:
            continue
        where = "%s:%d" % (path, lineno) if lineno else path
        lines.append(
            "  - %s%s: `%s`: %s" % (label, where, text, reason)
            if text
            else "  - %s%s: %s" % (label, where, reason)
        )
    return lines


def _policy_report(results):
    """Why the policy of a suite whose BGP is not converted is refused."""
    reasons = collections.Counter()
    reason_suites = collections.defaultdict(set)
    for s in results:
        if s.policy_only is None:
            continue
        for r in s.policy_only.refusals:
            reasons[r[3]] += 1
            reason_suites[r[3]].add(s.name)
    lines = [
        "",
        "## Policy-only refusal reasons (lines, suites)",
        "",
    ]
    for reason, n in reasons.most_common():
        lines.append(
            "- %d lines, %d suites: %s" % (n, len(reason_suites[reason]), reason)
        )
    return lines


def _edits(sres):
    return any(site[3] == "converted" for site in sres.sites)


def _runtime_report(with_bgp):
    """The run-time part: the call forms found and what became of them."""
    forms = collections.defaultdict(collections.Counter)
    form_suites = collections.defaultdict(set)
    for s in with_bgp:
        for _, form, _, state in s.sites:
            forms[form][state] += 1
            form_suites[form].add(s.name)
    ok = [s for s in with_bgp if s.ok]
    converted = [s for s in ok if _edits(s)]
    lines = [
        "",
        "## Run-time configuration",
        "",
        "Converted suites with run-time BGP configuration converted to edits: %d."
        % len(converted),
        "",
        "Call forms (sites: converted, without BGP, refused, held in a program"
        " refused for another reason; suites):",
        "",
    ]
    for form, counts in sorted(forms.items(), key=lambda f: -sum(f[1].values())):
        lines.append(
            "- %s: %d sites: %d converted, %d without BGP, %d refused, %d held; %d suites"
            % (
                form,
                sum(counts.values()),
                counts["converted"],
                counts["no-bgp"],
                counts["refused"],
                counts["held"],
                len(form_suites[form]),
            )
        )
    return lines


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    sub = parser.add_subparsers(dest="cmd")
    p = sub.add_parser("file")
    p.add_argument(
        "--skip-invalid-segments",
        action="store_true",
        help="leave out Ethernet segments that no entry can hold",
    )
    p.add_argument("file")
    p = sub.add_parser("suites")
    p.add_argument("topotests")
    p.add_argument("suite", nargs="*")
    p.add_argument("--list")
    p.add_argument("-o", "--output")
    p.add_argument("--write", action="store_true")
    p.add_argument("--report")
    p.add_argument("--json")
    p.add_argument("--validate")
    p.add_argument("--black", help="black to format the test programs written")
    p = sub.add_parser("bfd")
    p.add_argument("topotests")
    p.add_argument("suite", nargs="*")
    p.add_argument("--write", action="store_true")
    p.add_argument("--report")
    p.add_argument("--validate")
    p = sub.add_parser("policy")
    p.add_argument("--check", action="store_true", help="write nothing")
    p.add_argument(
        "--unchecked", action="store_true", help="do not ask yanglint before and after"
    )
    p.add_argument("--yang", default=YANG, help="the YANG modules of the tree")
    p.add_argument("file")
    args = parser.parse_args()
    if args.cmd == "policy":
        return cmd_policy(args)
    if args.cmd == "file":
        return cmd_file(args)
    if args.cmd == "suites":
        return cmd_suites(args)
    if args.cmd == "bfd":
        return bfd.cmd(args)
    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
