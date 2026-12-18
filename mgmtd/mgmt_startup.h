// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * mgmtd's startup configuration and the first configuration of backends.
 *
 * A backend replaces what it holds under what it subscribed by the first
 * configuration of every connection to mgmtd (lib/mgmt_be_client.h,
 * config_xpaths), and a new backend runs on its first configuration. Read
 * from a running datastore that the startup configuration has not filled
 * yet, it would empty a backend that outlived mgmtd and fill it again with
 * the load, and start a new backend on less than its configuration. So
 * mgmtd sends no backend its first configuration (mgmtd/mgmt_be_adapter.c)
 * before its startup configuration is complete:
 *
 * - mgmtd has read its own files (mgmtd/mgmt_vty_frontend.c), and
 * - when the integrated file exists at mgmtd's start (or a stat() of it
 *   fails for another cause than its absence), the test by which the
 *   service script runs `vtysh -b` (tools/frrcommon.sh.in, vtysh_b), a load
 *   of a configuration file has ended: the first session that entered the
 *   configuration mode with file-lock (vtysh -b, vtysh -f, frr-reload.py)
 *   has left it, for any cause: the end of the file, a refused commit,
 *   its vtysh gone; or a load request ended in any way but busy.
 *
 * It is complete at the latest MGMTD_STARTUP_WAIT_SEC after mgmtd's start,
 * whatever came: a backend that holds nothing never waits longer.
 *
 * Running is whole only on positive evidence that a complete configuration
 * was applied:
 *
 * - no integrated file exists (a stat() that proves it absent), and mgmtd
 *   opened, read to its end and committed every one of its own files that
 *   exists, the YANG sections and every batch committed during the read
 *   included, or
 * - the loader of the startup configuration (`vtysh -b`) declared its load
 *   complete in the load's own locked session (XFRR_load_complete), after it
 *   read the whole file without an error of its own and every command and
 *   commit succeeded, and ended the session with the next command. mgmtd
 *   takes the word once per load, only while no command or commit of the
 *   session failed and nothing of it is left uncommitted, never as a line
 *   of a file, and any command after it but the end of the session
 *   withdraws it, or
 * - a load request committed a replace, also one that changed nothing or
 *   committed with problems (mgmtd/mgmt_load.h, the gate's events).
 *
 * A session that ends without the word or is lost after it, a failure that
 * only the loader saw, a read that stops early (`exit` or `quit` at the top
 * level with lines behind it), a load of a part (`vtysh -f`), frr-reload.py,
 * a load that never came and a command outside a load never supply it. The
 * bound does not either way: a complete read or load after it still makes
 * running whole. The decisions are those of the gate (struct mgmt_gate),
 * which both kinds of load drive; after mgmtd's end it releases nothing.
 *
 * What the word does not cover: a complete load adds to what running holds,
 * so what an earlier failed load committed stays; it speaks for mgmtd's
 * share of the file, another daemon's part of the same load may still fail;
 * another writer between the load and the word, and a loader that says it
 * falsely.
 *
 * A backend that holds configuration (struct mgmt_msg_subscribe,
 * holds_config) gets its first configuration only from a whole running:
 * from a partial one it would lose what the startup configuration was to
 * give it again. Until then it keeps what it holds and forwards on it, and
 * `show mgmt backend-adapter all` shows it not in sync. Once whole, running
 * stays whole.
 *
 * A held backend still validates each commit made meanwhile that changes a
 * path it subscribed to, as the full configuration the commit would give
 * it, and nothing of it is applied (mgmtd/mgmt_txn_cfg.c,
 * txn_cfg_add_proposed(), which says what it has no say in).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_MGMTD_STARTUP_H_
#define _FRR_MGMTD_STARTUP_H_

#include "vty.h"
#include "mgmtd/mgmt_load.h"

#ifdef __cplusplus
extern "C" {
#endif

struct event_loop;
struct json_object;

/*
 * The bound of the startup configuration. A backend waits as long for its
 * first configuration from its own start (lib/libfrr.c,
 * frr_config_read_late(), lib/vty.c, vtysh_nb_wait()), and every backend
 * starts after mgmtd: the startup configuration is complete before any
 * backend goes on without it. The service script starts all daemons
 * within it before it runs `vtysh -b`.
 */
#define MGMTD_STARTUP_WAIT_SEC VTY_NB_WAIT_SEC

/* At mgmtd's start, before the backend server listens. */
extern void mgmt_startup_init(struct event_loop *loop);
extern void mgmt_startup_terminate(void);

/*
 * mgmtd has read its own files, whether there were any or not. complete:
 * every file that exists was opened, read and committed without an error.
 */
extern void mgmt_startup_files_read(bool complete);

/*
 * The load of a file by a frontend session (configure terminal file-lock)
 * ended: its exit from the configuration mode, once per load. complete:
 * the loader declared the load complete and nothing of it failed. mgmt_owner
 * admits one such load at a time.
 */
extern void mgmt_startup_file_load_end(bool complete);

/*
 * A load request ended, once per request, with the gate event of its
 * outcome (struct mgmt_load_outcome, gate): before its answer goes.
 */
extern void mgmt_startup_load_ended(enum mgmt_gate_event event);

/* Whether the backends that hold nothing may get their first configuration. */
extern bool mgmt_startup_complete(void);

/* Whether the backends that hold configuration may get their first one. */
extern bool mgmt_startup_running_whole(void);

/* The state for `show mgmt backend-adapter all`, into json if not NULL. */
extern void mgmt_startup_status_write(struct vty *vty, struct json_object *json);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_MGMTD_STARTUP_H_ */
