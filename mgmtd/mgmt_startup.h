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
 * before its startup configuration is complete: at once when a stat() at
 * mgmtd's start proves the integrated file absent, else when the first load
 * request ends in any way but busy (`vtysh -b`, which the service script
 * runs when the file exists, tools/frrcommon.sh.in, vtysh_b). mgmtd reads
 * no configuration file itself.
 *
 * It is complete at the latest MGMTD_STARTUP_WAIT_SEC after mgmtd's start,
 * whatever came: a backend that holds nothing never waits longer.
 *
 * Running is whole only when a load request committed a replace, also one
 * that changed nothing or committed with problems (mgmtd/mgmt_load.h, the
 * gate's events), also after the bound. A refused or dropped request, a
 * merge (`vtysh -f`), an absent file and the bound never make it whole. The
 * decisions are those of the gate (struct mgmt_gate); after mgmtd's end it
 * releases nothing.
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
