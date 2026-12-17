#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Merge the per-daemon configuration files of topotest suites into one
frr.conf per router, and rewrite the test programs to load it.

A one-off tool: the merged files and the rewritten programs are what is
committed and reviewed. A suite the script cannot convert whole is left as
it is and listed with the reason: it is converted by hand.

  merge.py [--write] [--report FILE] [--black BLACK] [--yang DIR]
           TOPOTESTS [SUITE...]

Without --write the script prints what it would do. A second run over
converted suites changes nothing.

The files of a router are the DAEMON.conf files the test programs load
(conffiles.py has the rules of the merge, testloads.py the rules of the
rewrite). A suite started by lib/ltemplate.py loads every DAEMON.conf of
each router. Files no program loads stay and are listed.
"""

import argparse
import glob
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import conffiles  # noqa: E402
import testloads  # noqa: E402

ALL = testloads.ALL


class SuiteResult:
    def __init__(self, name):
        self.name = name
        self.problems = []
        self.programs = {}  # path -> new text
        self.merged = {}  # router directory -> (frr.conf text or None, [files])
        self.left = []  # per-daemon files that stay


def _routers(sdir):
    return sorted(
        d
        for d in os.listdir(sdir)
        if os.path.isdir(os.path.join(sdir, d))
        and not os.path.islink(os.path.join(sdir, d))
    )


# a daemon's file, also under another name (bgpd_vrf.conf), not frr.conf
_VARIANT = re.compile(r"^(%s)([._-].*)?\.conf$" % "|".join(conffiles.ORDER))


def _per_daemon(rdir):
    return sorted(
        f
        for f in os.listdir(rdir)
        if _VARIANT.match(f) and not re.search(r"[_-]frr\.conf$", f)
    )


def convert_suite(sdir, keys):
    res = SuiteResult(os.path.basename(sdir))
    routers = _routers(sdir)

    def exists(router, daemon):
        return os.path.isfile(os.path.join(sdir, router, daemon + ".conf"))

    files = {}
    names = {}
    for path in sorted(glob.glob(os.path.join(sdir, "*.py"))):
        if os.path.islink(path):
            continue
        with open(path) as f:
            src = f.read()
        try:
            out = testloads.rewrite(src, routers, exists)
        except SyntaxError as err:
            res.problems.append("%s: %s" % (os.path.basename(path), err))
            continue
        for problem in out.problems:
            res.problems.append("%s: %s" % (os.path.basename(path), problem))
        for daemon in out.names:
            names.setdefault(daemon, os.path.basename(path))
        for router, daemons in out.files.items():
            files.setdefault(router, set()).update(daemons)
        if out.text != src:
            res.programs[path] = out.text
        if "ltemplate" in src and "import" in src:
            files.setdefault(ALL, set()).update(conffiles.ORDER)
    for router in routers:
        rdir = os.path.join(sdir, router)
        daemons = files.get(router, set()) | files.get(ALL, set())
        present = {
            d: os.path.join(rdir, d + ".conf") for d in daemons if exists(router, d)
        }
        if present:
            if os.path.exists(os.path.join(rdir, "frr.conf")):
                res.problems.append("%s: frr.conf beside per-daemon files" % router)
                continue
            texts = {}
            for d, p in present.items():
                with open(p) as f:
                    texts[d] = f.read()
            try:
                text = conffiles.merge(texts, keys)
            except conffiles.Refused as err:
                res.problems.append("%s: %s" % (router, err))
                continue
            res.merged[rdir] = (text, sorted(present.values()))
        for d in present:
            if d in names:
                res.problems.append(
                    "%s: names %s.conf, which the merge removes" % (names[d], d)
                )
        for f in _per_daemon(rdir):
            if os.path.join(rdir, f) not in present.values():
                res.left.append(os.path.join(router, f))
    return res


def write(res, black):
    for path, text in res.programs.items():
        with open(path, "w") as f:
            f.write(text)
    for rdir, (text, paths) in res.merged.items():
        if text is not None:
            with open(os.path.join(rdir, "frr.conf"), "w") as f:
                f.write(text)
        for p in paths:
            os.unlink(p)
    if black and res.programs:
        subprocess.run([black, "-q"] + sorted(res.programs), check=True)


def yang_texts(yangdir):
    for p in sorted(glob.glob(os.path.join(yangdir, "**", "*.yang"), recursive=True)):
        with open(p) as f:
            yield f.read()


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--report")
    ap.add_argument("--black")
    ap.add_argument("--yang")
    ap.add_argument("topotests")
    ap.add_argument("suites", nargs="*")
    args = ap.parse_args(argv)
    top = args.topotests
    yangdir = args.yang or os.path.join(top, "..", "..", "yang")
    keys = conffiles.yang_keys(yang_texts(yangdir))
    names = args.suites or sorted(
        d
        for d in os.listdir(top)
        if os.path.isdir(os.path.join(top, d))
        and not os.path.islink(os.path.join(top, d))
        and d not in ("lib", "munet")
    )
    report = []
    converted = 0
    for name in names:
        res = convert_suite(os.path.join(top, name), keys)
        if res.problems:
            report.append("refused %s" % name)
            report.extend("  " + p for p in res.problems)
            continue
        if res.merged or res.programs:
            converted += 1
            report.append(
                "converted %s: %d routers, %d programs"
                % (name, len(res.merged), len(res.programs))
            )
            if args.write:
                write(res, args.black)
        for f in res.left:
            report.append("left %s/%s" % (name, f))
    report.append("suites converted: %d" % converted)
    text = "\n".join(report) + "\n"
    if args.report:
        with open(args.report, "w") as f:
            f.write(text)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
