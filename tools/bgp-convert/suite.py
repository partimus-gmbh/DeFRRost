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
--model where the test program starts it. The VRRP groups in the files of a
router go into the same section.
"""

import ast
import os
import re

import conffile
import classic
import groups
import policy
import runtime
import sites

_place = runtime.place

START_REASON = "the start of bgpd in the test program is not recognized"
NO_ZEBRA_CONF = (
    "a per-daemon router with policy or a profile and no zebra.conf for the section"
)
UNPAIRED_POLICY = (
    "policy in a per-daemon file whose pairing with mgmtd's file is not known"
)
UNPAIRED_PROFILE = (
    "frr lines in a per-daemon file whose pairing with mgmtd's file is not known"
)
NO_SECTION = "a VRRP group of a per-daemon router and no zebra.conf for the section"
UNPAIRED_GROUP = (
    "a VRRP group in a per-daemon file whose pairing with mgmtd's file is not known"
)
PROFILES_DIFFER = (
    "the daemon files of the router run with different profiles of defaults"
)
POLICY_START = "router %s has policy in two files: its start policy is not known"
PROGRAM_PARSE = "the test program does not parse"
MIXED_MODES = (
    "programs of the suite start bgpd classic and in model mode: the lists "
    "of BGP cannot be read by both"
)
MODEL_START = "router %s has BGP in the sections of two files: its start is not known"

# A daemon's own file, and the daemons whose name in a file name makes it
# a per-daemon file of another name.
DAEMON_FILE = re.compile(r"([a-z0-9]+d|zebra)\.conf")
DAEMON_WORD = re.compile(
    r"(?:^|[^a-z0-9])(zebra|mgmtd|bgpd|ospfd|ospf6d|isisd|fabricd|"
    r"pimd|pim6d|ldpd|staticd|bfdd|sharpd|pbrd|vrrpd|pathd)"
    r"(?:[^a-z0-9]|$)"
)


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
        # the conversion of the policy alone, when the BGP is not converted
        self.policy_only = None
        # router -> {folder of its files: the policy modules' data of its
        # start}, and the routers whose start policy is not known as (path,
        # reason)
        self.policy_starts = {}
        self.policy_start_problems = []
        self.zebra_maps = {}
        # files with policy that name no router
        self.unplaced = []

    @property
    def has_bgp(self):
        return bool(self.files)

    @property
    def ok(self):
        return self.has_bgp and not self.refusals

    @property
    def state(self):
        """converted, policy only, refused or unchanged."""
        if self.ok:
            return "converted"
        pres = self.policy_only
        if pres is not None and pres.refusals:
            return "refused"
        if pres is not None and pres.outputs:
            return "policy only"
        return "refused" if self.has_bgp else "unchanged"

    @property
    def written(self):
        """The new text of each file the state changes."""
        if self.ok:
            return self.outputs
        if self.state == "policy only":
            return self.policy_only.outputs
        return {}

    def refuse(self, path, lineno, text, reason, follows=False):
        self.refusals.append((path, lineno, text, reason, follows))


class PolicyResult:
    """The policy of every router of a suite converted, its BGP and its
    test programs left as they are: the new text of each changed file."""

    def __init__(self):
        self.outputs = {}
        self.refusals = []
        self.sites = []  # (program, form, lineno, state)
        self.notes = []
        self.policy_starts = {}
        self.policy_start_problems = []
        # router -> {folder: the model data of the BGP a model bgpd starts
        # from}
        self.model_starts = {}
        self.zebra_maps = {}
        self.unplaced = []

    @property
    def ok(self):
        return not self.refusals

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


def read_texts(suite_dir):
    """The text of each configuration file of a suite, by relative path."""
    texts = {}
    for path in conf_files(suite_dir):
        with open(path, errors="replace") as f:
            texts[os.path.relpath(path, suite_dir)] = f.read()
    return texts


def routers(texts):
    """The routers of a suite's files: ([(the file of its section, its
    files)], the per-daemon files of other names). An integrated file is a
    router, the daemon files of one folder are one, with the section in
    its zebra.conf, which the test library hands to mgmtd as its own."""
    out, folders, unpaired = [], {}, []
    for rel in sorted(texts):
        name = os.path.basename(rel)
        if DAEMON_FILE.fullmatch(name):
            folders.setdefault(os.path.dirname(rel), []).append(rel)
        elif DAEMON_WORD.search(name[: -len(".conf")]):
            unpaired.append(rel)
        else:
            out.append((rel, [rel]))
    for folder, files in sorted(folders.items()):
        out.append((os.path.join(folder, "zebra.conf"), files))
    return out, unpaired


def convert_suite(suite_dir):
    """Convert one suite: a SuiteResult with the new text of each changed
    file (paths relative to suite_dir). A suite whose BGP is not converted
    gets the conversion of its policy alone (policy_only)."""
    texts = read_texts(suite_dir)
    sres = _convert_model(suite_dir, texts)
    if not sres.ok:
        modes = {}
        for path in test_programs(suite_dir):
            with open(path, errors="replace") as f:
                modes[path] = starts_model(f.read())
        model_suite = True in modes.values()
        sres.policy_only = convert_policy(texts, model_suite)
        if model_suite and False in modes.values():
            for router, docs in sorted(sres.policy_only.policy_starts.items()):
                if any(policy.BGP_POLICY in doc for doc in docs.values()):
                    sres.policy_only.refuse(router, 0, "", MIXED_MODES)
        _policy_programs(suite_dir, sres.policy_only, modes, model_suite)
    _vrrp_groups(sres if sres.ok else sres.policy_only, texts)
    return sres


def _vrrp_groups(res, texts):
    """The VRRP groups in the files of each router moved into its section,
    of the new texts that the rest of the conversion made."""
    found, unpaired = routers(texts)
    found = [(section, rel) for section, files in found for rel in files]
    for section, rel in found + [(None, rel) for rel in unpaired]:
        home = res.outputs.get(section, texts.get(section))
        lines, value = conffile.take_groups(texts[rel], home or "")
        if not lines.taken:
            continue
        if value is not None and home is None:
            lines.refuse(lines.entries[0][0], NO_SECTION if section else UNPAIRED_GROUP)
        for lineno, line, why in lines.refusals:
            res.refuse(rel, lineno, line, why)
        res.notes += ["%s: %d: %s: %s" % ((rel,) + note) for note in lines.notes]
        if lines.refusals:
            continue
        res.outputs[rel] = groups.without_lines(res.outputs.get(rel, texts[rel]), lines)
        if value is not None:
            home = res.outputs.get(section, texts[section])
            res.outputs[section] = conffile.with_groups(home, value)


def convert_policy(texts, model_bgp=False):
    """The policy of every router moved into its section, every other line
    left. For a classic bgpd, BGP, the lists of BGP and every binding stay
    as text. A suite whose bgpd runs in model mode already has its BGP in
    the sections: the lists of BGP move there too."""
    pres = PolicyResult()
    pres.zebra_maps = zebra_maps(texts)
    found, unpaired = routers(texts)
    for section, files in found:
        _policy_router(pres, section, files, texts, bgp_lists=model_bgp)
    _unpaired_policy(pres, unpaired, texts, bgp_lists=model_bgp)
    if model_bgp:
        for rel, text in sorted(texts.items()):
            _, doc = _split(pres, rel, text)
            bgp = {k: v for k, v in (doc or {}).items() if k not in conffile.JOINS}
            place = _place(rel)
            if not bgp:
                continue
            if place is None:
                pres.unplaced.append(rel)
                continue
            folders = pres.model_starts.setdefault(place[0], {})
            if place[1] in folders:
                pres.policy_start_problems.append((rel, MODEL_START % place[0]))
            folders[place[1]] = bgp
    return pres


def zebra_maps(texts):
    """Router -> the route-maps its files bind in zebra."""
    out = {}
    for rel, text in texts.items():
        place = _place(rel)
        if place is not None:
            out.setdefault(place[0], set()).update(policy.read(text, rel).zebra_maps)
    return out


def program_starts(starts, src):
    """The start of each router for one test program, of starts (router ->
    {folder: start}): the start all its folders agree on, else that of the
    one folder the program names, else None (not known)."""
    try:
        strings = [
            node.value
            for node in ast.walk(ast.parse(src))
            if isinstance(node, ast.Constant) and isinstance(node.value, str)
        ]
    except SyntaxError:
        strings = []
    named = {
        folder
        for docs in starts.values()
        for folder in docs
        if runtime.folder_named(folder, strings)
    }
    out = {}
    for router, docs in starts.items():
        values = list(docs.values())
        if all(v == values[0] for v in values):
            out[router] = values[0]
            continue
        chosen = [f for f in docs if f in named]
        out[router] = docs[chosen[0]] if len(chosen) == 1 else None
    return out


def starts_model(src):
    """Whether a test program starts bgpd in model mode: True when a start
    call of it gives --model, False when it starts daemons without it,
    None when it starts none itself."""
    found = None
    for m in re.finditer(r"\.(load_frr_config|load_config|loadConf)\(", src):
        call = src[m.end() - 1 : _call_end(src, m.end() - 1)]
        if "--model" in call:
            return True
        found = False
    return found


def _policy_programs(suite_dir, pres, modes, model_suite):
    """The run-time policy of the test programs of a policy-only suite as
    edits: the new programs, their sites and refusals to pres. A program
    that starts no daemon itself runs bgpd as the suite's other programs
    do."""
    for path in test_programs(suite_dir):
        rel = os.path.relpath(path, suite_dir)
        with open(path, errors="replace") as f:
            src = f.read()
        mode = modes.get(path)
        classic_bgp = not (mode or (mode is None and model_suite))
        try:
            prog = runtime.convert_program(
                src,
                {},
                None,
                classic_bgp=classic_bgp,
                policy_starts=program_starts(pres.policy_starts, src),
                model_starts=(
                    None if classic_bgp else program_starts(pres.model_starts, src)
                ),
                zebra_maps=pres.zebra_maps,
                starts_closed=not pres.unplaced,
            )
        except SyntaxError as err:
            if sites.POLICY_TEXT.search(src):
                pres.refuse(rel, err.lineno or 0, "", PROGRAM_PARSE)
            continue
        _program_result(pres, rel, prog)
        if prog.src != src:
            pres.outputs[rel] = prog.src


def _program_result(res, rel, prog):
    """The sites, notes and refusals of a program's run-time stage to res
    (a SuiteResult or a PolicyResult). A converted policy site needs the
    start policy of the routers known."""
    for form, lineno, state in prog.sites:
        res.sites.append((rel, form, lineno, state))
    res.notes += ["%s:%s" % (rel, note) for note in prog.notes]
    if any(s[2] == "converted" and s[1] in prog.policy for s in prog.sites):
        for path, reason in res.policy_start_problems:
            res.refuse(path, 0, "", reason)
    for lineno, text, reason in prog.refusals:
        res.refuse(rel, lineno, text, reason)


def _start_policy(res, section, objects):
    """Record the start policy of the router whose section is section: the
    router is the directory a test program names it by."""
    place = _place(section)
    doc = policy.modules(objects)
    if place is None:
        if doc:
            res.unplaced.append(section)
        return
    router, folder = place
    known = res.policy_starts.setdefault(router, {}).setdefault(folder, doc)
    if known != doc:
        res.policy_start_problems.append((section, POLICY_START % router))


def _unpaired_policy(res, unpaired, texts, bgp_lists):
    for rel in unpaired:
        if policy.read(texts[rel], rel, bgp_lists).lines:
            res.refuse(rel, 0, "", UNPAIRED_POLICY)
        elif conffile.frr_lines(texts[rel]):
            res.refuse(rel, 0, "", UNPAIRED_PROFILE)


def _split(res, rel, text):
    """conffile.split_section() of the file rel: a section that is no
    configuration is refused, once, and read as no data."""
    try:
        return conffile.split_section(text)
    except classic.SectionError as err:
        refusal = (rel, err.lineno, classic.DIVIDER, conffile.SECTION_NOT_JSON, False)
        if refusal not in res.refusals:
            res.refusals.append(refusal)
        return conffile.split_text(text)[0], {}


def _read_router(res, files, texts, bgp_lists, reads=()):
    """The policy and the profile of a router's files: (objects, the new
    text of the files that held policy or frr lines, the profile they
    choose: (its name, the defaults container of the section) or None,
    whether a file has policy lines to convert), the refusals to res. A file chooses by its section's leaf, which
    follows the file's lines, else by its last frr defaults line. A
    classic daemon runs with the profile of its own file, traditional
    where the file chooses none, and the router gets one profile: every
    file must run with the same one. reads holds files read already."""
    known = {r.path: r for r in reads}
    reads = [known.get(rel) or policy.read(texts[rel], rel, bgp_lists) for rel in files]
    for read in reads:
        for lineno, text, reason in read.refusals:
            if read.path not in known:
                res.refuse(read.path, lineno, text, reason)
    objects, differ = policy.collect(reads)
    for refusal in differ:
        res.refuse(*refusal)
    drop = {r.path: set(r.lines) for r in reads}
    profile = None
    runs = {}
    for rel in files:
        chosen = None
        for lineno, text, choice, note, refusal in conffile.frr_lines(texts[rel]):
            drop[rel].add(lineno)
            # a file read already told its notes and refusals
            if note and rel not in known:
                res.notes.append("%s: %d: %s: %s" % (rel, lineno, text, note))
            if refusal and rel not in known:
                res.refuse(rel, lineno, text, refusal)
            if choice:
                chosen = (lineno, text, (choice, _line_container(choice)))
        head, doc = _split(res, rel, texts[rel])
        container = conffile.section_profile(doc)
        if container is not None:
            if chosen and rel not in known:
                res.notes.append(
                    "%s: %d: %s: %s"
                    % (rel, chosen[0], chosen[1], conffile.PROFILE_SECTION_NOTE)
                )
            divider = len(head.splitlines()) + 1
            chosen = (
                divider,
                classic.DIVIDER,
                (conffile.profile_name(container), container),
            )
        runs[rel] = (chosen, chosen[2][0] if chosen else "traditional")
        if chosen:
            profile = chosen[2]
    if len(set(run for _, run in runs.values())) > 1:
        order = sorted(runs)
        rel = next(r for r in order if runs[r][1] != runs[order[0]][1])
        chosen = runs[rel][0]
        res.refuse(
            rel,
            chosen[0] if chosen else 0,
            chosen[1] if chosen else "",
            "%s: %s"
            % (PROFILES_DIFFER, ", ".join("%s %s" % (r, runs[r][1]) for r in order)),
        )
    new = {
        rel: policy.without_lines(texts[rel], lines)
        for rel, lines in drop.items()
        if lines
    }
    return objects, new, profile, any(read.lines for read in reads)


def _line_container(name):
    """The defaults container of the section for an frr defaults line:
    traditional is no leaf, the profile without a choice."""
    if name == "datacenter":
        return {"profile": "frr-defaults:datacenter"}
    return None


def _with_profile(doc, profile):
    """doc with the profile the files chose (_read_router())."""
    if profile and profile[1] is not None:
        doc[conffile.PROFILE_TOP] = profile[1]


def _policy_router(res, section, files, texts, bgp_lists):
    """A router without BGP to convert: its policy and its profile into
    its section."""
    objects, new, profile, converts = _read_router(res, files, texts, bgp_lists)
    _start_policy(res, section, objects)
    if not new:
        return
    if section not in texts:
        if objects or (profile and profile[1] is not None):
            res.refuse(sorted(new)[0], 0, "", NO_ZEBRA_CONF)
        else:
            res.outputs.update(new)
        return
    # no policy line to convert: the section stays as it is but for the
    # profile, what it holds is not read back through the policy reader
    if not converts:
        res.outputs.update(new)
        res.outputs[section] = conffile.with_profile_in_place(
            new.get(section, texts[section]), profile[1] if profile else None
        )
        return
    # the objects hold those of the section already
    head, doc = _split(res, section, new.get(section, texts[section]))
    doc = {k: v for k, v in (doc or {}).items() if k not in policy.MODULES}
    doc.update(policy.modules(objects))
    _with_profile(doc, profile)
    res.outputs.update(new)
    res.outputs[section] = conffile.with_section(head, doc)


def _convert_model(suite_dir, classic_texts):
    """The suite with a model bgpd: its BGP and its policy into the
    sections, its programs starting bgpd --model."""
    sres = SuiteResult(os.path.basename(os.path.normpath(suite_dir)))
    sres.zebra_maps = zebra_maps(classic_texts)
    per_daemon = []
    for rel, text in classic_texts.items():
        fres = conffile.FileResult(
            rel, text, per_daemon=os.path.basename(rel) == "bgpd.conf"
        )
        if not fres.has_bgp and fres.ok:
            # a router without BGP: the pass below takes its policy and its
            # frr lines, as it does in a suite without BGP
            continue
        sres.files.append(rel)
        for lineno, line, reason, follows in fres.refusals:
            sres.refuse(rel, lineno, line, reason, follows)
        if not fres.ok:
            continue
        sres.notes += ["%s: %s" % (rel, note) for note in fres.notes]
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
            _start_policy(sres, rel, fres.policy.objects)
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
        _, zdoc = _split(sres, zrel, ztext)
        if set(zdoc or {}) - conffile.JOINS:
            sres.refuse(zrel, 0, "", conffile.SECTION_NOT_POLICY)
            continue
        # the objects hold those of the section of zebra.conf already
        doc, texts, objects = _router_policy(sres, rel, fres, classic_texts)
        for beside in conffile.BESIDE_BGP:
            if beside in (zdoc or {}):
                doc[beside] = zdoc[beside]
        _start_policy(sres, zrel, objects)
        sres.outputs[rel] = (
            fres.kept_text or "! BGP: the YANG section of zebra.conf (bgpd --model)\n"
        )
        sres.outputs.update(texts)
        zhead, _ = _split(sres, zrel, texts.get(zrel, ztext))
        sres.outputs[zrel] = conffile.with_section(zhead, doc)
    if not sres.has_bgp:
        return sres
    # the routers without BGP: their policy alone
    folders = {os.path.dirname(rel) for rel, _ in per_daemon}
    found, unpaired = routers(classic_texts)
    for section, files in found:
        if section in sres.files or (
            DAEMON_FILE.fullmatch(os.path.basename(section))
            and os.path.dirname(section) in folders
        ):
            continue
        _policy_router(sres, section, files, classic_texts, bgp_lists=True)
    _unpaired_policy(sres, unpaired, classic_texts, bgp_lists=True)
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
    """The policy and the profile of the router of the per-daemon bgpd.conf
    rel, read from all its daemon files: (the document of its section, the
    new text of the daemon files that held policy or frr lines, the policy
    objects)."""
    folder = os.path.dirname(rel)
    files = [
        other
        for other in sorted(classic_texts)
        if os.path.dirname(other) == folder
        and DAEMON_FILE.fullmatch(os.path.basename(other))
    ]
    objects, texts, profile, _ = _read_router(
        sres, files, classic_texts, True, [fres.policy]
    )
    # bgpd.conf's kept text is its FileResult's
    texts.pop(rel, None)
    for lineno, text, reason in policy.undefined(objects, fres.result.refs):
        sres.refuse(rel, lineno, text, reason)
    doc = dict(fres.doc)
    doc.update(policy.modules(objects))
    # the profile of every file of the router, bgpd.conf's among them
    doc.pop(conffile.PROFILE_TOP, None)
    _with_profile(doc, profile)
    return doc, texts, objects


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
    try:
        strings = [
            node.value
            for node in ast.walk(ast.parse(src))
            if isinstance(node, ast.Constant) and isinstance(node.value, str)
        ]
    except SyntaxError:
        strings = []

    def router_of(path):
        return (_place(path) or (None,))[0]

    starts = dict(starts)
    left = [p for p in start_problems if router_of(p[0]) is None]
    for router in sorted({router_of(p[0]) for p in start_problems} - {None}):
        files = [
            path
            for path, text in classic_texts.items()
            if router_of(path) == router and classic.read(text).bgp_lines
        ]
        named = [path for path in files if os.path.basename(path) in names]
        if len(named) > 1:
            named = [p for p in named if runtime.folder_named(_place(p)[1], strings)]
        if len(named) == 1:
            starts[router] = classic_texts[named[0]]
        else:
            left += [p for p in start_problems if router_of(p[0]) == router]
    return starts, left


def _runtime(sres, rel, src, starts, start_problems):
    """The program with its run-time BGP configuration as model edits."""
    try:
        pres = runtime.convert_program(
            src,
            starts,
            sres.loadable,
            policy_starts=program_starts(sres.policy_starts, src),
            zebra_maps=sres.zebra_maps,
            starts_closed=not sres.unplaced
            and all(_place(path) for path, _ in start_problems),
        )
    except SyntaxError as err:
        sres.refuse(rel, err.lineno or 0, "", PROGRAM_PARSE)
        return src
    converted = any(s[2] == "converted" for s in pres.sites)
    if converted and start_problems:
        for path, reason in start_problems:
            sres.refuse(path, 0, "", reason)
    _program_result(sres, rel, pres)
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
