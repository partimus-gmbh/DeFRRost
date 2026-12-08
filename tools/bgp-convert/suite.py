# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A topotest suite before and after: its configuration files with BGP and
the lines of its test programs that start bgpd.

An integrated file (frr.conf and its variants) gets its section at its
end. A per-daemon bgpd.conf gives its BGP lines to the section at the end
of the zebra.conf beside it, the file the test library hands to mgmtd as
its own (tests/topotests/lib/topotest.py, loadConf()). bgpd is started with
--model where the test program starts it.
"""

import ast
import os
import re

import conffile
import classic
import policy
import runtime
import sites

START_REASON = "the start of bgpd in the test program is not recognized"


class SuiteResult:
    def __init__(self, name):
        self.name = name
        self.outputs = {}
        self.files = []
        self.refusals = []
        self.notes = []
        self.runtime_lines = 0
        self.sites = []  # (program, form, lineno, state)
        self.loadable = {}  # files emptied by the conversion -> classic text
        self.loaded = {}  # program -> lines of loads converted to edits

    @property
    def has_bgp(self):
        return bool(self.files)

    @property
    def ok(self):
        return self.has_bgp and not self.refusals

    def refuse(self, path, lineno, text, reason, follows=False):
        self.refusals.append((path, lineno, text, reason, follows))


def conf_files(suite_dir):
    for root, dirs, files in os.walk(suite_dir):
        dirs[:] = sorted(d for d in dirs if d != "__pycache__")
        for name in sorted(files):
            if name.endswith(".conf"):
                yield os.path.join(root, name)


def test_programs(suite_dir):
    return sorted(
        os.path.join(suite_dir, n)
        for n in os.listdir(suite_dir)
        if n.startswith("test_") and n.endswith(".py")
    )


def convert_suite(suite_dir):
    """Convert one suite: a SuiteResult with the new text of each changed
    file (paths relative to suite_dir)."""
    sres = SuiteResult(os.path.basename(os.path.normpath(suite_dir)))
    per_daemon = []
    classic_texts = {}
    for path in conf_files(suite_dir):
        rel = os.path.relpath(path, suite_dir)
        with open(path, errors="replace") as f:
            text = f.read()
        classic_texts[rel] = text
        fres = conffile.FileResult(
            rel, text, per_daemon=os.path.basename(rel) == "bgpd.conf"
        )
        if not fres.has_bgp and fres.ok:
            continue
        if fres.result is None and "router bgp" not in text:
            continue
        sres.files.append(rel)
        for lineno, line, reason, follows in fres.refusals:
            sres.refuse(rel, lineno, line, reason, follows)
        if not fres.ok:
            continue
        name = os.path.basename(rel)
        if name == "bgpd.conf":
            per_daemon.append((rel, fres))
        elif (
            name.startswith("bgpd")
            or re.fullmatch(r"[a-z0-9]+d\.conf", name)
            or name == "zebra.conf"
        ):
            sres.refuse(
                rel,
                0,
                "",
                "BGP in a per-daemon file whose pairing with mgmtd's file is not known",
            )
        else:
            sres.outputs[rel] = conffile.with_section(fres.kept_text, fres.doc)
    for rel, fres in per_daemon:
        zrel = os.path.join(os.path.dirname(rel), "zebra.conf")
        zpath = os.path.join(suite_dir, zrel)
        if not os.path.exists(zpath):
            sres.refuse(
                rel,
                0,
                "",
                "per-daemon bgpd.conf without a zebra.conf beside it for the section",
            )
            continue
        with open(zpath, errors="replace") as f:
            ztext = f.read()
        if any(conffile.classic_divider(line) for line in ztext.splitlines()):
            sres.refuse(zrel, 0, "", "zebra.conf has a YANG section already")
            continue
        doc, texts = _router_policy(sres, rel, fres, classic_texts)
        sres.outputs[rel] = (
            fres.kept_text or "! BGP: the YANG section of zebra.conf (bgpd --model)\n"
        )
        sres.outputs.update(texts)
        sres.outputs[zrel] = conffile.with_section(texts.get(zrel, ztext), doc)
    if not sres.has_bgp:
        return sres
    starts, start_problems = runtime.start_texts(suite_dir, classic_texts)
    # files the conversion empties of everything but comments: loading one
    # at run time is its BGP lines as edits
    sres.loadable = {
        rel: classic_texts[rel]
        for rel, text in sres.outputs.items()
        if rel.endswith(".conf")
        and all(
            not line.strip() or line.lstrip().startswith("!")
            for line in text.splitlines()
        )
    }
    for path in test_programs(suite_dir):
        rel = os.path.relpath(path, suite_dir)
        with open(path) as f:
            src = f.read()
        sres.runtime_lines += runtime_bgp_lines(src)
        new, problems = model_start(src, bool(per_daemon))
        for lineno, reason in problems:
            sres.refuse(rel, lineno, "", reason)
        started = new
        pstarts, pproblems = _program_starts(src, starts, start_problems, classic_texts)
        new = _runtime(sres, rel, new, pstarts, pproblems)
        # the lines of the program the run-time stage read
        _config_loads(sres, suite_dir, rel, started, pstarts, pproblems)
        try:
            checks = sites.running_config_checks(src)
        except SyntaxError:
            checks = []
        for lineno, text in checks:
            sres.refuse(rel, lineno, text.strip(), RUNNING_CONFIG_REASON)
        if new != src:
            sres.outputs[rel] = new
    if not any(p.endswith(".py") for p in sres.outputs) and not any(
        r[0].endswith(".py") for r in sres.refusals
    ):
        sres.refuse("test_*.py", 0, "", START_REASON)
    return sres


def _router_policy(sres, rel, fres, classic_texts):
    """The policy of the router of the per-daemon bgpd.conf rel, read from
    all its daemon files: (the document of its section, the new text of
    the files of the daemons that take policy from mgmtd)."""
    folder = os.path.dirname(rel)
    reads, held, texts = [], [], {}
    for other in sorted(classic_texts):
        name = os.path.basename(other)
        if os.path.dirname(other) != folder or not re.fullmatch(
            r"([a-z0-9]+d|zebra)\.conf", name
        ):
            continue
        read = fres.policy if other == rel else policy.read(classic_texts[other], other)
        reads.append(read)
        if name[: -len(".conf")] not in policy.FROM_MGMTD:
            continue
        held.append(read)
        if other != rel:
            for lineno, text, reason in read.refusals:
                sres.refuse(other, lineno, text, reason)
            if read.lines:
                texts[other] = policy.without_lines(classic_texts[other], read.lines)
    _, differ = policy.collect(reads)
    for refusal in differ:
        sres.refuse(*refusal)
    objects, _ = policy.collect(held)
    lines = {}
    for lineno, text, name in fres.result.map_refs:
        lines.setdefault(name, (lineno, text))
    for kind, key in policy.unresolved(objects, list(lines)):
        name = key if isinstance(key, str) else " ".join(key)
        lineno, text = lines.get(key, (0, "")) if kind == "route-map" else (0, "")
        sres.refuse(rel, lineno, text, policy.UNDEFINED % (kind, name))
    doc = dict(fres.doc)
    doc.update(policy.modules(objects))
    return doc, texts


# --------------------------------------------------------------------------
# The test program


def _program_starts(src, starts, start_problems, classic_texts):
    """The start texts of the routers for one test program: a router with
    BGP in several files starts from the one whose name the program's start
    calls give, when they give exactly one. (starts, problems left)."""
    if not start_problems:
        return starts, start_problems
    names = set()
    for m in re.finditer(r"\.(load_frr_config|load_config|loadConf)\(", src):
        call = src[m.end() - 1 : _call_end(src, m.end() - 1)]
        for lit in re.findall(r"[\"']([^\"'\n]*)[\"']", call):
            names.add(os.path.basename(lit))
    starts = dict(starts)
    left = []
    for router in sorted({path.split("/")[0] for path, _ in start_problems}):
        files = [
            path
            for path, text in classic_texts.items()
            if path.split("/")[0] == router
            and len(path.split("/")) == 2
            and classic.read(text).bgp_lines
        ]
        named = [path for path in files if os.path.basename(path) in names]
        if len(named) == 1:
            starts[router] = classic_texts[named[0]]
        else:
            left += [p for p in start_problems if p[0].split("/")[0] == router]
    return starts, left


def _runtime(sres, rel, src, starts, start_problems):
    """The program with its run-time BGP configuration as model edits."""
    try:
        pres = runtime.convert_program(src, starts, sres.loadable)
    except SyntaxError as err:
        sres.refuse(rel, err.lineno or 0, "", "the test program does not parse")
        return src
    for form, lineno, state in pres.sites:
        sres.sites.append((rel, form, lineno, state))
    sres.notes += ["%s:%s" % (rel, note) for note in pres.notes]
    converted = any(s[2] == "converted" for s in pres.sites)
    if converted and start_problems:
        for path, reason in start_problems:
            sres.refuse(path, 0, "", reason)
    for lineno, text, reason in pres.refusals:
        sres.refuse(rel, lineno, text, reason)
    sres.loaded.setdefault(rel, set()).update(pres.loaded)
    return pres.src


RUNNING_CONFIG_REASON = (
    "the test looks for BGP text in the running configuration, "
    "which a model bgpd does not write"
)
LOAD_UNKNOWN = (
    "a config file loaded by vtysh at run time, the file not known from the source"
)
LOAD_BGP = "a config file with BGP loaded by vtysh at run time"


def _config_loads(sres, suite_dir, rel, src, starts, start_problems):
    """Refuse a program whose vtysh reads a file with BGP at run time: the
    file the tool rewrote loads its section into mgmtd, one it did not
    rewrite sends classic BGP to a model bgpd. A file the source does not
    name could be either. The start file of a router, loaded by a program
    that changes no BGP at run time, is kept: the model holds its section
    then, so the load changes nothing, as its classic lines change nothing."""
    try:
        loads = sites.config_loads(src)
    except SyntaxError:
        return
    found = {}
    for root, dirs, files in os.walk(suite_dir):
        dirs[:] = [d for d in dirs if d != "__pycache__"]
        for name in files:
            found.setdefault(name, []).append(
                os.path.relpath(os.path.join(root, name), suite_dir)
            )
    changes_bgp = any(site[0] == rel and site[3] != "no-bgp" for site in sres.sites)
    strings = [
        node.value
        for node in ast.walk(ast.parse(src))
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    ]
    unknown_starts = {path.split("/")[0] for path, _ in start_problems}
    for lineno, names in loads:
        if lineno in sres.loaded.get(rel, ()):
            continue
        files = [f for name in names for f in found.get(name, [])]
        if not files:
            sres.refuse(rel, lineno, "", LOAD_UNKNOWN)
            continue
        for frel in files:
            with open(os.path.join(suite_dir, frel), errors="replace") as f:
                text = f.read()
            router = frel.split("/")[0]
            if (
                not changes_bgp
                and not _rewritten(strings, os.path.basename(frel))
                and frel in sres.outputs
                and router not in unknown_starts
                and starts.get(router) == text
            ):
                continue
            if frel in sres.outputs or re.search(r"^\s*router bgp\b", text, re.M):
                sres.refuse(rel, lineno, frel, LOAD_BGP)
                break


def _rewritten(strings, name):
    """True when a string of the program is a shell command that changes the
    file name: in place (sed -i, perl -i), by tee, cp or mv, or a redirection
    into it."""
    edit = re.compile(r"\bsed\b[^\n]*\s-i|\bperl\b[^\n]*\s-p?i|\btee\b|\bcp\b|\bmv\b")
    into = re.compile(r">>?\s*\S*" + re.escape(name) + r"\b")
    return any(
        name in text and (edit.search(text) or into.search(text)) for text in strings
    )


def _call_end(src, start):
    """Index after the parenthesis that closes the call opened at start
    (the index of its "("), strings and nesting respected."""
    depth, i, quote = 0, start, None
    while i < len(src):
        c = src[i]
        if quote:
            if c == "\\":
                i += 1
            elif src.startswith(quote, i):
                i += len(quote) - 1
                quote = None
        elif c in "\"'":
            quote = src[i : i + 3] if src[i : i + 3] in ('"""', "'''") else c
            i += len(quote) - 1
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth == 0:
                return i + 1
        elif c == "#":
            while i < len(src) and src[i] != "\n":
                i += 1
        i += 1
    raise ValueError("unbalanced call")


def split_args(text):
    """The top-level arguments of a call's argument text."""
    args, depth, cur, quote, i = [], 0, "", None, 0
    while i < len(text):
        c = text[i]
        if quote:
            cur += c
            if c == "\\" and i + 1 < len(text):
                cur += text[i + 1]
                i += 1
            elif c == quote:
                quote = None
        elif c in "\"'":
            quote = c
            cur += c
        elif c in "([{":
            depth += 1
            cur += c
        elif c in ")]}":
            depth -= 1
            cur += c
        elif c == "," and depth == 0:
            args.append(cur.strip())
            cur = ""
        else:
            cur += c
        i += 1
    if cur.strip():
        args.append(cur.strip())
    return args


MODEL_ARG = '("bgpd", "--model")'


def model_start(src, per_daemon):
    """The test program with bgpd started in model mode: (new source,
    [(line, reason)] for starts it cannot rewrite)."""
    out, pos, problems, found = [], 0, [], False
    for m in re.finditer(r"\.(load_frr_config|load_config|loadConf)\(", src):
        if m.start() < pos:
            continue
        lineno = src.count("\n", 0, m.start()) + 1
        open_at = m.end() - 1
        end = _call_end(src, open_at)
        inner = src[open_at + 1 : end - 1]
        args = split_args(inner)
        new_inner = None
        if m.group(1) == "load_frr_config":
            # the daemons to start: the keyword or the second positional argument
            positional = [a for a in args if not re.match(r"\w+\s*=", a)]
            daemons = [a for a in args if re.match(r"daemons\s*=", a)]
            daemons = daemons or positional[1:2]
            # daemons started beside those the file names, when none are given
            extra = [a for a in args if re.match(r"extra_daemons\s*=", a)]
            if not daemons and extra:
                listed, problem = _daemons_with_model(extra[0])
                if problem:
                    problem = problem.replace("daemons not", "extra_daemons not")
                    problems.append((lineno, START_REASON + ": " + problem))
                    continue
                if listed is None:
                    value = re.sub(r"^extra_daemons\s*=", "", extra[0]).strip()
                    entries = value[1:-1].strip().rstrip(",").strip()
                    listed = "extra_daemons=[%s%s]" % (
                        entries + ", " if entries else "",
                        MODEL_ARG,
                    )
                at = inner.index(extra[0])
                new_inner = inner[:at] + listed + inner[at + len(extra[0]) :]
            elif daemons:
                listed, problem = _daemons_with_model(daemons[0])
                if problem:
                    problems.append((lineno, START_REASON + ": " + problem))
                    continue
                if listed is None:
                    continue
                at = inner.index(daemons[0])
                new_inner = inner[:at] + listed + inner[at + len(daemons[0]) :]
            else:
                sep = ", " if inner.strip() else ""
                trail = inner.rstrip()
                if trail.endswith(","):
                    trail, sep = trail[:-1], ", "
                new_inner = trail + sep + "extra_daemons=[%s]" % MODEL_ARG
            found = True
        elif m.group(1) == "loadConf":
            # loadConf(daemon, source=None, param=None): the per-daemon start
            # of lib/topotest.py
            if not args or args[0] not in BGPD_NAMES:
                continue
            if len(args) == 1:
                new_inner = inner.rstrip().rstrip(",") + ', None, "--model"'
            elif len(args) == 2 and "=" not in args[1]:
                new_inner = inner.rstrip().rstrip(",") + ', "--model"'
            else:
                problems.append(
                    (lineno, START_REASON + ": loadConf of bgpd with options")
                )
                continue
            found = True
        else:
            if not args or "RD_BGP" not in args[0]:
                if args and not args[0].startswith("TopoRouter.RD_") and per_daemon:
                    problems.append(
                        (lineno, START_REASON + ": daemon chosen by a variable")
                    )
                continue
            if len(args) == 2:
                trail = inner.rstrip()
                if trail.endswith(","):
                    trail = trail[:-1]
                new_inner = trail + ', "--model"'
            elif len(args) == 3 and re.fullmatch(r'"[^"\\]*"', args[2]):
                options = args[2]
                at = inner.rindex(options)
                new_inner = (
                    inner[:at] + options[:-1] + ' --model"' + inner[at + len(options) :]
                )
            else:
                problems.append(
                    (lineno, START_REASON + ": bgpd start options not a string")
                )
                continue
            found = True
        out.append(src[pos : open_at + 1])
        out.append(new_inner)
        out.append(")")
        pos = end
    out.append(src[pos:])
    if not found and not problems:
        return src, []
    return "".join(out), problems


BGPD_NAMES = ('"bgpd"', "TopoRouter.RD_BGP")


def _daemons_with_model(arg):
    """The daemons argument of load_frr_config() with bgpd's entry given
    --model: (new text, None), (None, None) when bgpd is not in it, or
    (None, problem). An entry is a name or a (name, options) tuple, the name
    "bgpd" or TopoRouter.RD_BGP (lib/topogen.py, load_frr_config())."""
    value = re.sub(r"^(extra_)?daemons\s*=", "", arg).strip()
    if not (value.startswith("[") and value.endswith("]")):
        return None, "daemons not a list"
    entries = split_args(value[1:-1])
    for entry in entries:
        if entry in BGPD_NAMES:
            new = "(%s, %s)" % (entry, '"--model"')
            break
        if entry.startswith("(") and entry.endswith(")"):
            parts = split_args(entry[1:-1])
            if len(parts) == 2 and parts[0] in BGPD_NAMES:
                if parts[1] == "None":
                    options = '"--model"'
                elif re.fullmatch(r'"[^"\\]*"', parts[1]):
                    if "--model" in parts[1][1:-1].split():
                        return arg, None
                    options = parts[1][:-1] + ' --model"'
                else:
                    return None, "bgpd start options not a string"
                new = "(%s, %s)" % (parts[0], options)
                break
    else:
        return None, None
    at = arg.index(entry, arg.index("["))
    return arg[:at] + new + arg[at + len(entry) :], None


RUNTIME = re.compile(
    r"""["'][^"'\n]*\b(router bgp|neighbor \S+ \S|address-family |"""
    r"""no bgp |bgp [a-z]+[ -]|dump bgp|redistribute |network )"""
)


def runtime_bgp_lines(src):
    """Lines of a test program whose strings look like BGP configuration
    (run-time sites, not converted), show commands left out."""
    count = 0
    for line in src.splitlines():
        if "show " in line or line.lstrip().startswith("#"):
            continue
        if RUNTIME.search(line):
            count += 1
    return count
