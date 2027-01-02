// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * mgmtd's startup configuration and the first configuration of backends.
 *
 * A backend replaces what it holds under some roots (the profile of
 * defaults, the lists and the route-maps, lib/mgmt_be_policy.h) by the
 * first configuration of every connection to mgmtd, and a new backend runs
 * on its first configuration. Read from a running datastore that the
 * startup configuration has not filled yet, it would empty those roots in a
 * backend that outlived mgmtd and fill them again with the load, and start
 * a new backend on less than its configuration. So mgmtd sends no backend
 * its first configuration (mgmtd/mgmt_be_adapter.c) before its startup
 * configuration is complete:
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
 * whatever came: a backend never waits longer.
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

/* vty entered the configuration mode with file-lock, or left it. */
extern void mgmt_startup_load_begin(struct vty *vty);
extern void mgmt_startup_load_end(struct vty *vty);

/* Whether the backends may get their first configuration. */
extern bool mgmt_startup_complete(void);

/* The state for `show mgmt backend-adapter all`. */
extern void mgmt_startup_status_write(struct vty *vty);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_MGMTD_STARTUP_H_ */
