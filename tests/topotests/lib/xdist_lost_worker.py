# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A pytest plugin: a parallel run ends when one of its workers is lost.

A worker that is killed (by the kernel for memory, for example) is replaced
by xdist. Two things are added here, both in the controller:

- The schedulers that keep a file or a scope on one worker give the whole
  history of a lost worker out again. A file that had ended is then handed to
  a worker as an empty list of cases: the worker reports nothing, so it is
  never given another file, and the run waits for ever. Here only the files
  with cases that have not run are given out again.

- Whatever else leaves the run without results after a worker was lost: when
  no result has come for lost_worker_limit seconds the run ends, with a text
  that names the files without a result.
"""

import threading
import time

import pytest

try:
    from xdist.dsession import Interrupted
    from xdist.scheduler import LoadFileScheduling, LoadScopeScheduling
except ImportError:
    SCHEDULERS = {}
else:

    class _UnfinishedOnly:
        "A lost worker leaves the files that it has not finished, no other."

        def remove_node(self, node):
            if node in self.assigned_work:
                work = self.assigned_work[node]
                for scope in [s for s, cases in work.items() if all(cases.values())]:
                    del work[scope]
            return super().remove_node(node)

    class _LoadFile(_UnfinishedOnly, LoadFileScheduling):
        pass

    class _LoadScope(_UnfinishedOnly, LoadScopeScheduling):
        pass

    SCHEDULERS = {"loadfile": _LoadFile, "loadscope": _LoadScope}


def files_without_result(sched):
    "The files, or scopes, with cases that have not run."
    left = dict(getattr(sched, "workqueue", {}))
    for work in getattr(sched, "assigned_work", {}).values():
        left.update(work)
    return sorted(scope for scope, cases in left.items() if not all(cases.values()))


class LostWorker:
    "Watches the results of the run from the first lost worker on."

    def __init__(self, session, limit):
        self.session = session
        self.limit = limit
        self.lost = []
        self.last = time.monotonic()
        self.ended = threading.Event()
        self.thread = None

    def pytest_runtest_logstart(self):
        self.last = time.monotonic()

    def pytest_runtest_logreport(self):
        self.last = time.monotonic()

    @pytest.hookimpl(optionalhook=True)
    def pytest_testnodedown(self, node, error):
        if not error:
            return
        self.last = time.monotonic()
        self.lost.append(node.gateway.id)
        if self.thread is None:
            # the controller's loop calls worker_<name> for each entry of its queue
            self.session.worker_no_results = self.end_run
            self.thread = threading.Thread(target=self.watch, daemon=True)
            self.thread.start()

    def pytest_sessionfinish(self):
        self.ended.set()

    def watch(self):
        "Its own thread: the controller's loop sleeps until a worker reports."
        while not self.ended.wait(min(5, self.limit)):
            if time.monotonic() - self.last > self.limit:
                self.session.queue.put(("no_results", {}))
                return

    def end_run(self):
        files = files_without_result(self.session.sched)
        raise Interrupted(
            "no result for %d seconds after a worker was lost (%s), the run is ended.\n"
            "%d files without a result: %s"
            % (self.limit, ", ".join(self.lost), len(files), " ".join(files))
        )


def pytest_addoption(parser):
    parser.addini(
        "lost_worker_limit",
        "seconds without a result after which a parallel run that lost a worker ends",
        default="1200",
    )


@pytest.hookimpl(optionalhook=True)
def pytest_xdist_make_scheduler(config, log):
    scheduler = SCHEDULERS.get(config.getvalue("dist"))
    return scheduler(config, log) if scheduler else None


def pytest_sessionstart(session):
    # xdist registers its session while pytest is configured, after this plugin
    dsession = session.config.pluginmanager.getplugin("dsession")
    if dsession is not None and SCHEDULERS:
        limit = int(session.config.getini("lost_worker_limit"))
        watch = LostWorker(dsession, limit)
        session.config.pluginmanager.register(watch, "lost-worker")
