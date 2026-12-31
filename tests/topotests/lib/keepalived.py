# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
keepalived as the VRRP speaker of a topotest node.

The binary is the one in PATH, else /usr/local/sbin (the root image of the
runner VMs has it there, built by vm/builder/customize.sh, the docker
image has none). A run without it fails at find_keepalived() with that
said: nothing is skipped, so a run in an image without it cannot pass. At
its first use with a binary the helper checks with `keepalived -t` that
the binary accepts the configuration keywords FEATURES, and fails naming
the one it refuses.

A Keepalived runs one keepalived on one node, in the foreground of a
process of ours (node.popen(), so a signal reaches it or nobody), with
its configuration, pid files, log and dump files in a directory of its
own under the node's run directory. Its VRRP child is held by its pid
file (node.claim_pidfile()). The configuration is written from Instance
objects. A changed instance takes effect by a reload (SIGHUP), which is
how set_priority() moves the election.

The state of an instance comes from keepalived's own state dump (SIGUSR1,
the "VRRP Topology" part of the dump file), its counters from its stats
dump (SIGUSR2). Both are the structured output of a build without DBus,
SNMP and JSON. The device an instance uses (its vmac, or the interface
without use_vmac) is read from the kernel: name, MAC, macvlan mode, up or
down, addresses. snapshot() takes both and keeps them in a list per
instance, so that a test can show what each state looked like.
"""

import json
import os
import shutil
import signal
import subprocess
import time
from dataclasses import dataclass, field

from lib.in_memory import InMemory
from lib.topolog import logger

PROGRAM = "keepalived"
SEARCH = ("/usr/local/sbin", "/usr/sbin", "/sbin")

# The configuration keywords the tests rely on, each with an instance
# that uses it and nothing else a binary might lack. %(ifname)s is an
# interface of the node (keepalived -t refuses lo).
FEATURES = {
    "native_ipv6": """vrrp_instance probe {
    interface %(ifname)s
    virtual_router_id 1
    version 3
    native_ipv6
    virtual_ipaddress {
        fe80::1
    }
}
""",
    "no_virtual_ipaddress": """vrrp_instance probe {
    interface %(ifname)s
    virtual_router_id 1
    no_virtual_ipaddress
}
""",
    "virtual_ipaddress_excluded": """vrrp_instance probe {
    interface %(ifname)s
    virtual_router_id 1
    virtual_ipaddress {
        192.0.2.1/24
    }
    virtual_ipaddress_excluded {
        192.0.2.2/24
    }
}
""",
}

# binary path -> None when it passed the check, else the failure text
_checked = {}

STATES = ("INIT", "BACKUP", "MASTER", "FAULT", "STOP")


def find_keepalived():
    """The path of the keepalived binary. Fails when there is none."""
    path = shutil.which(PROGRAM)
    if path is None:
        path = shutil.which(PROGRAM, path=os.pathsep.join(SEARCH))
    assert path is not None, (
        "keepalived not found in PATH (%s) nor in %s: the root image of this "
        "runner lacks the build of vm/builder/customize.sh"
        % (os.environ.get("PATH", ""), ", ".join(SEARCH))
    )
    return path


def check_features(node, ifname, binary=None):
    """Check once per binary that keepalived accepts each keyword of
    FEATURES (`keepalived -t` of a file that uses it, run on node, which
    has the interface ifname). Fails naming the first keyword it refuses
    and quoting keepalived's answer."""
    binary = binary or find_keepalived()
    if binary not in _checked:
        _checked[binary] = _probe(node, ifname, binary)
    assert _checked[binary] is None, _checked[binary]
    return binary


def _probe(node, ifname, binary):
    workdir = os.path.join(str(node.net.rundir), "keepalived-probe")
    os.makedirs(workdir, exist_ok=True)
    for feature, text in FEATURES.items():
        conf = os.path.join(workdir, "%s.conf" % feature)
        with open(conf, "w") as f:
            f.write(text % {"ifname": ifname})
        rc, out, err = node.net.cmd_status(
            ["env", "TMPDIR=%s" % workdir, binary, "-t", "-l", "-f", conf],
            warn=False,
        )
        logger.info("%s: keepalived -t of %s: rc %s", node.name, feature, rc)
        if rc != 0:
            return "keepalived %s refuses the keyword %s (keepalived -t rc %s): %s" % (
                binary,
                feature,
                rc,
                (out + err).strip()[-1500:],
            )
    return None


@dataclass
class Instance:
    """One vrrp_instance. vips and excluded are addresses with a prefix
    length ("10.0.1.254/24", "fe80::1"), either family. use_vmac is
    False, True (keepalived's name, vrrp.VRID) or the vmac's name, vmac_mac
    the MAC of a named vmac (None: the VRRP MAC of vrid and family)."""

    name: str
    interface: str
    vrid: int
    priority: int = 100
    version: int = 3
    advert_int: float = 1
    vips: list = field(default_factory=list)
    excluded: list = field(default_factory=list)
    use_vmac: object = False
    vmac_mac: str = None
    vmac_xmit_base: bool = False
    preempt: bool = True
    native_ipv6: bool = False
    no_virtual_ipaddress: bool = False
    vrf: str = None

    def render(self):
        lines = [
            "vrrp_instance %s {" % self.name,
            "    state BACKUP",
            "    interface %s" % self.interface,
            "    virtual_router_id %d" % self.vrid,
            "    priority %d" % self.priority,
            "    version %d" % self.version,
            "    advert_int %s" % self.advert_int,
        ]
        if not self.preempt:
            lines.append("    nopreempt")
        if self.native_ipv6:
            lines.append("    native_ipv6")
        if self.use_vmac is True:
            lines.append("    use_vmac")
        elif self.use_vmac:
            mac = " %s" % self.vmac_mac if self.vmac_mac else ""
            lines.append("    use_vmac %s%s" % (self.use_vmac, mac))
        if self.vmac_xmit_base:
            lines.append("    vmac_xmit_base")
        if self.vrf:
            lines.append("    vrf %s" % self.vrf)
        if self.no_virtual_ipaddress:
            lines.append("    no_virtual_ipaddress")
        for keyword, addresses in (
            ("virtual_ipaddress", self.vips),
            ("virtual_ipaddress_excluded", self.excluded),
        ):
            if addresses:
                lines.append("    %s {" % keyword)
                lines.extend("        %s" % a for a in addresses)
                lines.append("    }")
        lines.append("}")
        return "\n".join(lines) + "\n"


def render_config(router_id, instances, groups=None):
    """The keepalived.conf text of instances and of the sync groups groups
    ({name: [instance name, ...]}): the instances of a group change state
    together."""
    text = "global_defs {\n    router_id %s\n}\n" % router_id
    for name, members in sorted((groups or {}).items()):
        text += "vrrp_sync_group %s {\n    group {\n" % name
        text += "".join("        %s\n" % m for m in members)
        text += "    }\n}\n"
    return text + "".join(i.render() for i in instances)


def parse_state_dump(text):
    """The instances of a state dump (keepalived.data) as {name: {key:
    value}}, the "   Key = value" lines of each " VRRP Instance = name"
    block, the first value of a key. None while the dump is incomplete:
    keepalived creates the file before it writes it, and its VRRP part is
    complete once a later section starts."""
    out = {}
    current = None
    in_topology = False
    for line in text.split("\n"):
        if line.startswith("------<"):
            if in_topology:
                return out
            in_topology = line.startswith("------< VRRP Topology >")
            continue
        if not in_topology:
            continue
        if line.startswith(" VRRP Instance = "):
            current = out.setdefault(line.split(" = ", 1)[1].strip(), {})
        elif current is None or not line.startswith("   ") or line[3] == " ":
            continue
        elif line.startswith("   Use VMAC, "):
            current.setdefault("Use VMAC", line.strip()[len("Use VMAC, ") :])
        elif " = " in line:
            key, value = line.strip().split(" = ", 1)
            current.setdefault(key, value.strip())
    return None


def parse_stats_dump(text):
    """The counters of a stats dump (keepalived.stats) as {name: {"Received
    Advertisements": n, ...}}: the counter's name after the group it is
    in. None while an instance's last line is missing."""
    out = {}
    current = group = None
    complete = True
    for line in text.split("\n")[:-1]:
        if line.startswith("VRRP Instance: "):
            if current is not None and not complete:
                return None
            current = out.setdefault(line.split(": ", 1)[1].strip(), {})
            complete = False
            continue
        key, _, value = line.strip().partition(":")
        value = value.strip()
        if not value:
            group = key
            continue
        name = "%s %s" % (key, group) if line.startswith("    ") else key
        current[name] = int(value)
        complete = name == "Sent Priority Zero"
    if current is None or not complete:
        return None
    return out


def device(node, ifname):
    """The kernel's view of interface ifname on node: name, mac, kind,
    macvlan mode, master, up (administratively), operstate and the
    addresses, or None when there is no such interface."""
    rc, out, _ = node.net.cmd_status(
        ["ip", "-j", "-d", "addr", "show", "dev", ifname], warn=False
    )
    if rc:
        return None
    link = json.loads(out)[0]
    info = link.get("linkinfo", {})
    return {
        "name": link["ifname"],
        "mac": link.get("address"),
        "kind": info.get("info_kind"),
        "mode": info.get("info_data", {}).get("mode"),
        "master": link.get("master"),
        "up": "UP" in link.get("flags", []),
        "operstate": link.get("operstate"),
        "addresses": sorted(
            "%s/%s" % (a["local"], a["prefixlen"]) for a in link.get("addr_info", [])
        ),
    }


def devices_with_mac(node, mac):
    "The names of node's interfaces whose MAC is mac."
    out = node.net.cmd_raises(["ip", "-j", "link", "show"])
    return sorted(
        link["ifname"]
        for link in json.loads(out)
        if link.get("address", "").lower() == mac.lower()
    )


def vrrp_mac(vrid, family):
    "The VRRP virtual MAC of vrid for family 4 or 6 (RFC 5798 7.3)."
    return "00:00:5e:00:%02x:%02x" % (1 if family == 4 else 2, vrid)


def where_it_is(pid):
    "What the kernel says of process pid and its children: state and stack."
    said = []
    try:
        with open("/proc/%d/task/%d/children" % (pid, pid), encoding="ascii") as f:
            pids = [pid] + [int(child) for child in f.read().split()]
    except OSError:
        pids = [pid]
    for p in pids:
        for name in ("stat", "stack"):
            try:
                with open("/proc/%d/%s" % (p, name), encoding="utf-8") as f:
                    text = f.read()
            except OSError as error:
                text = str(error)
            said.append(" ".join(text.split()[: 3 if name == "stat" else None]))
    return "; ".join(said)


class Keepalived:
    """keepalived on node with the instances it is started with. Its files are in
    memory while it runs, and in the log directory of node behind that: it
    removes its pid files when it stops, and a busy disk holds it there."""

    def __init__(self, node, name="keepalived"):
        self.node = node
        self.name = name
        self.files = None
        self.logdir = os.path.join(str(node.net.rundir), name)
        self._place(self.logdir)
        self.instances = []
        self.groups = {}
        self.proc = None
        self.history = {}

    def _place(self, directory):
        "The files are in directory."
        self.dir = directory
        self.conf = os.path.join(directory, "keepalived.conf")
        self.pidfile = os.path.join(directory, "keepalived.pid")
        self.vrrp_pidfile = os.path.join(directory, "vrrp.pid")
        self.log = os.path.join(directory, "keepalived.log")
        self.data = os.path.join(directory, "keepalived.data")
        self.stats_file = os.path.join(directory, "keepalived.stats")

    def _keep(self):
        "It has ended: the files go to the log directory."
        self.files.keep()
        self._place(self.logdir)

    def __repr__(self):
        return "Keepalived(%s)" % self.node.name

    # configuration

    def instance(self, name):
        for i in self.instances:
            if i.name == name:
                return i
        raise KeyError("%s has no instance %s" % (self, name))

    def write_config(self):
        with open(self.conf, "w") as f:
            f.write(render_config(self.node.name, self.instances, self.groups))

    # the process

    def start(self, instances=None, groups=None):
        """Start keepalived with instances and the sync groups groups
        (render_config(); default: those of the last start) and wait for its
        VRRP child. Fails with keepalived's log when it exits instead."""
        assert self.proc is None, "%s runs already" % self
        if instances is not None:
            self.instances = list(instances)
            self.groups = dict(groups or {})
        assert self.instances, "%s: no instance to run" % self
        binary = check_features(self.node, self.instances[0].interface)
        os.makedirs(self.logdir, exist_ok=True)
        self.files = InMemory(self.logdir, ["keepalived.log"])
        self._place(self.files.dir)
        self.write_config()
        log = open(self.log, "a")
        log.write("=== start %s\n" % time.strftime("%H:%M:%S"))
        log.flush()
        # -n: the parent stays in front of us, -l -D -G: a detailed log to
        # its stderr and none to syslog. TMPDIR: the dumps go to the
        # node's own directory.
        self.proc = self.node.popen(
            [
                "env",
                "TMPDIR=%s" % self.dir,
                binary,
                "-n",
                "-l",
                "-D",
                "-G",
                "-f",
                self.conf,
                "-p",
                self.pidfile,
                "-r",
                self.vrrp_pidfile,
            ],
            stdout=log,
            stderr=subprocess.STDOUT,
        )
        log.close()
        self.wait(
            lambda: self._vrrp_child() is not None,
            30,
            "the VRRP child to start",
        )
        logger.info("%s started: %s", self, [i.name for i in self.instances])

    def running(self):
        "Whether the keepalived parent of the last start runs."
        return self.proc is not None and self.proc.poll() is None

    def _vrrp_child(self):
        "The VRRP child, held, or None."
        if not os.path.exists(self.vrrp_pidfile):
            return None
        return self.node.claim_pidfile(self.vrrp_pidfile, PROGRAM)

    def wait(self, func, timeout, what):
        """Wait up to timeout seconds for func() to be true, in steps that
        wait on the parent's exit. Fails when the parent exits first or at
        the timeout, with the end of the log."""
        end = time.monotonic() + timeout
        while True:
            value = func()
            if value:
                return value
            assert self.running(), "%s exited (rc %s) while waiting for %s: %s" % (
                self,
                self.proc and self.proc.returncode,
                what,
                self.log_tail(),
            )
            assert time.monotonic() < end, "%s: no %s after %ss: %s" % (
                self,
                what,
                timeout,
                self.log_tail(),
            )
            try:
                self.proc.wait(timeout=0.1)
            except subprocess.TimeoutExpired:
                pass

    def log_tail(self, size=2000):
        try:
            with open(self.log, encoding="utf-8", errors="replace") as f:
                return f.read()[-size:]
        except OSError:
            return "(no log)"

    def _signal(self, sig):
        assert self.running(), "%s does not run: %s" % (self, self.log_tail())
        self.proc.send_signal(sig)

    def stop(self, timeout=15):
        """Stop keepalived (SIGTERM): a master sends priority 0 and gives
        up its addresses, keepalived removes the vmacs it made."""
        proc, self.proc = self.proc, None
        if proc is None:
            return
        if proc.poll() is None:
            proc.send_signal(signal.SIGTERM)
            try:
                proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                where = where_it_is(proc.pid)
                proc.kill()
                proc.wait()
                self._keep()
                assert False, "%s did not stop on SIGTERM (%s): %s" % (
                    self,
                    where,
                    self.log_tail(),
                )
        self._keep()
        logger.info("%s stopped, rc %s", self, proc.returncode)

    def kill(self):
        """Kill keepalived without a goodbye (SIGKILL): no priority 0, the
        addresses and vmacs stay as they were. The parent is stopped
        first, so it neither respawns the child nor passes it a SIGTERM
        on its death."""
        assert self.running(), "%s does not run" % self
        self.proc.send_signal(signal.SIGSTOP)
        child = self._vrrp_child()
        if child is not None:
            self.node.signal_process(child, signal.SIGKILL)
        proc, self.proc = self.proc, None
        proc.kill()
        proc.wait()
        self._keep()
        logger.info("%s killed", self)

    def restart(self):
        "stop(), then start() with the same instances."
        self.stop()
        self.start()

    def reload(self):
        """Write the configuration of self.instances and have keepalived
        read it again (SIGHUP)."""
        self.write_config()
        self._signal(signal.SIGHUP)
        logger.info("%s reloaded", self)

    def set_priority(self, name, priority):
        """Change the priority of instance name, or of every instance with
        name None, by a reload."""
        for i in self.instances:
            if name is None or i.name == name:
                i.priority = priority
        if name is not None:
            self.instance(name)
        self.reload()

    # state

    def _dump(self, path, sig, parse, what):
        """Have keepalived write a dump file (sig) and parse it, sending sig
        again each second until a complete dump is there."""
        last = [0.0]

        def ready():
            now = time.monotonic()
            if now - last[0] >= 1:
                if os.path.exists(path):
                    os.unlink(path)
                self._signal(sig)
                last[0] = now
            try:
                with open(path, encoding="utf-8", errors="replace") as f:
                    return parse(f.read())
            except OSError:
                return None

        return self.wait(ready, 20, what)

    def dump(self):
        "Every instance's state dump, {name: {key: value}}."
        return self._dump(self.data, signal.SIGUSR1, parse_state_dump, "state dump")

    def stats(self):
        "Every instance's counters, {name: {counter: n}} (parse_stats_dump())."
        return self._dump(
            self.stats_file, signal.SIGUSR2, parse_stats_dump, "stats dump"
        )

    def state(self, name):
        "Instance name's state, one of STATES."
        return self.dump()[name]["State"]

    def vmac_name(self, name):
        """The name of the vmac of instance name as keepalived reports it,
        None without use_vmac."""
        vmac = self.dump()[name].get("Use VMAC")
        if vmac is None:
            return None
        return vmac.split("i/f name ", 1)[1].split(",", 1)[0].strip()

    def device_of(self, name):
        """The device instance name puts its addresses on (device()): its
        vmac, else its interface."""
        return device(self.node, self.vmac_name(name) or self.instance(name).interface)

    def snapshot(self, name):
        """State and device of instance name, also appended to
        self.history[name] and logged."""
        record = {
            "state": self.state(name),
            "device": self.device_of(name),
            "interface": device(self.node, self.instance(name).interface),
        }
        self.history.setdefault(name, []).append(record)
        logger.info("%s %s: %s", self, name, json.dumps(record, sort_keys=True))
        return record

    def wait_state(self, name, state, timeout=30):
        """Wait until instance name is in state, return its snapshot()."""
        self.wait(lambda: self.state(name) == state, timeout, "%s %s" % (name, state))
        return self.snapshot(name)


def stop_all(*speakers):
    "Stop each Keepalived of speakers that runs, for a teardown."
    for k in speakers:
        if k is not None:
            k.stop()
