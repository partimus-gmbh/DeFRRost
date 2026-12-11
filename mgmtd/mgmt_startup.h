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
 * - when the integrated file exists at mgmtd's start, the test by which the
 *   service script runs `vtysh -b` (tools/frrcommon.sh.in, vtysh_b), a load
 *   of a configuration file has ended: the first session that entered the
 *   configuration mode with file-lock (vtysh -b, vtysh -f, frr-reload.py)
 *   has left it, for any cause: the end of the file, a refused commit,
 *   its vtysh gone.
 *
 * It is complete at the latest MGMTD_STARTUP_WAIT_SEC after mgmtd's start,
 * whatever came: a backend that holds nothing never waits longer.
 *
 * Running is whole once it holds a startup configuration that was applied
 * as a whole: mgmtd's own files when no integrated file exists, or a load
 * of a file (configuration mode with file-lock) in which every command and
 * commit succeeded, the first load or any later one. A load that failed, a
 * load that never came and a command outside a load leave running as it
 * was. A backend that holds configuration (struct mgmt_msg_subscribe,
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

/* mgmtd has read its own files, whether there were any or not. */
extern void mgmt_startup_files_read(void);

/*
 * vty entered the configuration mode with file-lock, or left it: applied,
 * every command and commit of the load succeeded.
 */
extern void mgmt_startup_load_begin(struct vty *vty);
extern void mgmt_startup_load_end(struct vty *vty, bool applied);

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
