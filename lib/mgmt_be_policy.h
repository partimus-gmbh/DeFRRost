// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * A process that gets its policy objects from mgmtd.
 *
 * A daemon that sets FRR_POLICY_BACKEND (lib/libfrr.h) and has no client
 * of mgmtd of its own gets one from frr_init() that subscribes to the
 * route-maps and the access- and prefix-lists (/frr-route-map:lib,
 * /frr-filter:lib, each where the process loaded its module) and nothing
 * else: mgmtd owns these subtrees, the
 * daemon installs no commands for them (route_map_init_new() and
 * access_list_init_new() in a backend) and keeps its own text
 * configuration in its vty.
 *
 * The client asks for the full configuration first and lets it replace
 * what it holds at the two roots on every connection
 * (mgmt_be_client_cbs.config_first, replace_xpaths): a daemon that
 * outlives mgmtd drops what mgmtd deleted meanwhile, also the last object.
 * The roots are the policy client's alone: zebra, ripd, ripngd and staticd
 * subscribe to their own xpaths, these roots among them for zebra, ripd
 * and ripngd, without replace_xpaths, and merge mgmtd's configuration on a
 * reconnect as before.
 *
 * Until the first configuration is applied, the daemon's own
 * configuration file is not read (frr_config_fork()), bounded by
 * VTY_NB_WAIT_SEC. A binding to an object that is absent, before that or
 * after it, denies (an access-class refuses TCP connections, lib/vty.c),
 * and the transaction that brings the object tells its consumers once
 * (lib/policy_hold.h).
 *
 * The client is named by the daemon and its instance ("ospfd", "ospfd-2"):
 * mgmtd tells a reconnect from a new process by the name.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_MGMT_BE_POLICY_H
#define _FRR_MGMT_BE_POLICY_H

#ifdef __cplusplus
extern "C" {
#endif

struct event_loop;

/* Create the process's policy client (frr_init()). */
extern void mgmt_be_policy_client_create(struct event_loop *loop, const char *daemon,
					 unsigned short instance);
/* Destroy it, if there is one (frr_fini()). */
extern void mgmt_be_policy_client_destroy(void);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_MGMT_BE_POLICY_H */
