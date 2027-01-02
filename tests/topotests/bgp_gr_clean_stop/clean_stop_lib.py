# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"The two ends of a bgpd, and traffic over them."

import re
import signal
import subprocess
import time
from functools import partial

from lib.common_config import kill_router_daemons, stop_router_daemons

# a kill that saves the configuration would keep what a case has changed for later ones
ENDS = (partial(kill_router_daemons, save_config=False), stop_router_daemons)
# seconds between two pings
GAP = 0.02


def stays(func, want, seconds):
    """What func() returns at the end of seconds, or the first time it is not want
    (run_and_expect() makes a minute of a short time)."""
    until = time.monotonic() + seconds
    got = func()
    while got == want and time.monotonic() < until:
        time.sleep(0.5)
        got = func()
    return got


class Pings:
    "host pings each of targets until stop()."

    def __init__(self, host, targets):
        self.procs = [
            host.popen(
                ["ping", "-n", "-q", "-i", str(GAP), target],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            for target in targets
        ]

    def stop(self):
        "The seconds without an answer, for each target."
        lost = []
        for proc in self.procs:
            proc.send_signal(signal.SIGINT)
            out, err = proc.communicate(timeout=30)
            found = re.search(r"(\d+) packets transmitted, (\d+) received", out)
            assert found, out + err
            lost.append(round((int(found.group(1)) - int(found.group(2))) * GAP, 2))
        return lost
