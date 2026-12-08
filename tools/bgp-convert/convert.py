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

  convert.py file FILE                print FILE converted
  convert.py suites [-o DIR] [--write] [--report FILE] [--list FILE]
                    [--validate YANGDIR[:YANGDIR...]] TOPOTESTS [SUITE...]

suites converts the named suites (all with BGP in a .conf file when none
are named, or the names in --list). -o DIR writes the converted files
under DIR/SUITE/, --write writes them into the suites. --validate checks
every section with yanglint against the YANG modules in the given
directories (frr-bgp, frr-services and what they import).
"""

import argparse
import collections
import json
import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import conffile  # noqa: E402
import suite  # noqa: E402

SECTION_SPLIT = "\n" + conffile.DIVIDER + "\n"


def cmd_file(args):
    with open(args.file) as f:
        text = f.read()
    new, fres = conffile.convert_text(text, args.file)
    for lineno, line, reason, follows in fres.refusals:
        if not follows:
            print("%s:%d: %s: %s" % (args.file, lineno, line, reason), file=sys.stderr)
    if fres.refusals:
        return 1
    sys.stdout.write(new if new is not None else text)
    return 0


def validate(text, yang_dirs):
    """yanglint's complaint about a section, or None when it validates."""
    doc = text.split(SECTION_SPLIT, 1)[1]
    paths = []
    for d in yang_dirs:
        paths += ["-p", d]
    mods = []
    for name in ("frr-bgp.yang", "frr-services.yang"):
        for d in yang_dirs:
            if os.path.exists(os.path.join(d, name)):
                mods.append(os.path.join(d, name))
                break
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
        if any(
            "router bgp" in open(p, errors="replace").read()
            for p in suite.conf_files(path)
        ):
            names.append(name)
    return names


def cmd_suites(args):
    yang_dirs = args.validate.split(":") if args.validate else None
    results = []
    for name in suite_names(args):
        sres = suite.convert_suite(os.path.join(args.topotests, name))
        if yang_dirs and sres.ok:
            for rel, text in sres.outputs.items():
                if SECTION_SPLIT in text:
                    err = validate(text, yang_dirs)
                    if err:
                        sres.refuse(rel, 0, "", "yanglint: " + err.splitlines()[0])
        results.append(sres)
        if sres.ok and (args.output or args.write):
            base = (
                os.path.join(args.output, name)
                if args.output
                else os.path.join(args.topotests, name)
            )
            for rel, text in sres.outputs.items():
                path = os.path.join(base, rel)
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "w") as f:
                    f.write(text)
    if args.report:
        with open(args.report, "w") as f:
            f.write(report(results, args))
    if args.json:
        with open(args.json, "w") as f:
            json.dump([summary(s) for s in results], f, indent=1)
    done = sum(1 for s in results if s.ok)
    print(
        "%d suites, %d converted, %d refused"
        % (len(results), done, len(results) - done)
    )
    return 0


def summary(sres):
    return {
        "suite": sres.name,
        "ok": sres.ok,
        "files": sres.files,
        "runtime_lines": sres.runtime_lines,
        "refusals": [list(r) for r in sres.refusals],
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
    lines = [
        "# Converter report",
        "",
        "Suites read: %d, with BGP in a config file: %d."
        % (len(results), len(with_bgp)),
        "Suites converted completely (files and bgpd start): %d. Refused: %d."
        % (len(ok), len(with_bgp) - len(ok)),
        "Config files with BGP: %d, in converted suites: %d." % (files, files_ok),
        "Of the converted suites, %d have test programs with strings that look like"
        " BGP configuration (run-time sites, not converted), %d have none."
        % (
            sum(1 for s in ok if s.runtime_lines),
            sum(1 for s in ok if not s.runtime_lines),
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
    lines += ["", "## Suites", ""]
    for s in with_bgp:
        state = "converted" if s.ok else "refused"
        extra = (
            " (run-time BGP strings: %d)" % s.runtime_lines if s.runtime_lines else ""
        )
        lines.append("- %s: %s%s" % (s.name, state, extra))
        for path, lineno, text, reason, follows in s.refusals:
            if follows:
                continue
            where = "%s:%d" % (path, lineno) if lineno else path
            lines.append(
                "  - %s: `%s`: %s" % (where, text, reason)
                if text
                else "  - %s: %s" % (where, reason)
            )
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    sub = parser.add_subparsers(dest="cmd")
    p = sub.add_parser("file")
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
    args = parser.parse_args()
    if args.cmd == "file":
        return cmd_file(args)
    if args.cmd == "suites":
        return cmd_suites(args)
    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
