# util_pcap.py
import re
import shlex
import signal
import time
from pathlib import Path

from lib.topolog import logger

OSPFV2_FILTER = "ip proto 89"


class PerInterfacePcapManager:
    def __init__(self, outdir="pcaps", tag="ospf4"):
        self.outdir = Path(outdir)
        self.tag = tag
        # (router, ifname) -> the tcpdump process, held
        self.procs = {}

    def _list_ifaces(self, router):
        txt = router.cmd("ip -o link show")
        # Lines like: "3: r1-eth0@if4: <BROADCAST,MULTICAST,UP,LOWER_UP> ..."
        ifaces = []
        seen = set()
        for ln in txt.splitlines():
            m = re.match(r"\d+:\s+([^:]+):\s+<([^>]*)>", ln)
            if not m:
                continue
            ifn = m.group(1).split("@")[0]
            flags = m.group(2).split(",")
            up = "UP" in flags
            if ifn not in seen:
                seen.add(ifn)
                ifaces.append((ifn, up))
        return ifaces

    @staticmethod
    def _claim_tcpdump(router, pid):
        "The tcpdump of pid on router, held, or None when it did not start."
        # the background shell has to exec nohup, which execs tcpdump
        for _ in range(100):
            proc = router.claim_process(pid, "tcpdump")
            if proc is not None:
                return proc
            time.sleep(0.05)
        return None

    def start_all(self, tgen, only=None):
        """Capture on every interface but lo of the routers named in only, or
        of every router."""
        if tgen is None or not tgen.routers():
            raise RuntimeError("Call start_all() only after tgen.start_router()")

        self.outdir = self.outdir.resolve()
        self.outdir.mkdir(parents=True, exist_ok=True)
        # Clean previous captures for a fresh run
        for old in self.outdir.glob("*.pcap*"):
            try:
                old.unlink()
            except OSError:
                pass
        for old in self.outdir.glob("*.csv*"):
            try:
                old.unlink()
            except OSError:
                pass

        for rname, router in tgen.routers().items():
            if only is not None and rname not in only:
                continue
            for ifn, up in self._list_ifaces(router):
                if ifn == "lo":
                    continue

                pcap_path = self.outdir / f"{rname}-{ifn}-{self.tag}.pcap"
                cmd = (
                    f"nohup tcpdump -i {shlex.quote(ifn)} -U -s 0 "
                    f"-w {shlex.quote(str(pcap_path))}"
                    f">/dev/null 2>&1 & echo $!"
                )
                pid = router.cmd(cmd).strip()
                proc = self._claim_tcpdump(router, pid)
                if proc is None:
                    # tcpdump is missing in some images, the captures only
                    # help to debug
                    out = router.cmd("which tcpdump || true")
                    logger.warning(
                        "no capture on %s:%s, tcpdump (pid %r) did not start, "
                        "tcpdump path: %s",
                        rname,
                        ifn,
                        pid,
                        out.strip(),
                    )
                    continue
                self.procs[(rname, ifn)] = proc

        # Small settle to ensure files are created
        time.sleep(0.3)

    def stop_all(self):
        "Stop every capture: SIGTERM, then SIGKILL what has not exited."
        for proc in self.procs.values():
            proc.signal(signal.SIGTERM)
        for proc in self.procs.values():
            if not proc.wait(0.3):
                proc.signal(signal.SIGKILL)
            proc.close()
        self.procs.clear()
