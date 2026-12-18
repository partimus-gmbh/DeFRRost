// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The one client of mgmtd of a daemon's process.
 *
 * frr_init() builds it from the daemon's description
 * (frr_daemon_info.mgmt_backend), a struct mgmt_be_client_cbs with the
 * daemon's own configuration, operational, notification and RPC paths and
 * its callbacks, and creates it when the daemon has a description or sets
 * FRR_POLICY_BACKEND (lib/libfrr.h). A daemon creates no client of its own.
 *
 * Every such client subscribes to the policy roots: the route-maps and
 * the access- and prefix-lists (/frr-route-map:lib, /frr-filter:lib) and
 * the profile of defaults, each where the process loaded its module. Then
 * to the daemon's own configuration paths that are not among them. mgmtd
 * owns these subtrees: the daemon installs no commands for the policy
 * objects (route_map_init_new() and access_list_init_new() in a backend).
 *
 * A daemon without a description has no paths of its own: it takes the
 * policy roots alone, asks for its full configuration first and forwards
 * none of its YANG notifications, whose modules are not in mgmtd's schema.
 *
 * As with every client of mgmtd, mgmtd's configuration replaces what it
 * holds under what it subscribed on every connection (lib/mgmt_be_client.h,
 * config_xpaths), so a daemon that outlives mgmtd drops what mgmtd deleted
 * meanwhile, also the last object.
 *
 * A client that asks for its full configuration first (config_first)
 * holds the daemon's own configuration file until that configuration is
 * applied (frr_config_fork()), bounded by VTY_NB_WAIT_SEC. A binding to
 * an object that is absent, before that or after it, denies (an
 * access-class refuses TCP connections, lib/vty.c), and the transaction
 * that brings the object tells its consumers once (lib/policy_hold.h).
 *
 * The client is named by the daemon and its instance ("ospfd", "ospfd-2"):
 * mgmtd tells a reconnect from a new process by the name.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_MGMT_BE_DAEMON_H
#define _FRR_MGMT_BE_DAEMON_H

#ifdef __cplusplus
extern "C" {
#endif

struct event_loop;
struct mgmt_be_client;
struct mgmt_be_client_cbs;

/*
 * Create the process's client for daemon and its instance from own, the
 * daemon's description, NULL for none (frr_init()). The client starts to
 * connect once the event loop runs. NULL when the process has one already.
 */
extern struct mgmt_be_client *mgmt_be_daemon_client_create(struct event_loop *loop,
							   const char *daemon,
							   unsigned short instance,
							   const struct mgmt_be_client_cbs *own);

/*
 * Whether mgmtd owns the host and logging configuration of daemon
 * (python/mgmt_backends.py, "owned"). The daemon then installs no host or
 * logging commands (frr_init()), and its client subscribes to them, takes
 * the logging RPCs and installs the client's debug command.
 */
extern bool mgmt_be_daemon_owned(const char *daemon);

/*
 * Destroy it, if there is one. A daemon that must close it before its
 * other state ends calls it from its own end, frr_fini() calls it in any
 * case.
 */
extern void mgmt_be_daemon_client_destroy(void);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_MGMT_BE_DAEMON_H */
