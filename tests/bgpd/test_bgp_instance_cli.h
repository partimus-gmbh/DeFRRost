// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The call probe of the commands of a BGP instance: its stand-ins, and the
 * frame that the case files of further groups of commands use
 * (test_bgp_instance_cli_<group>.c). The linker option --wrap=NAME sends
 * every call of NAME from another object file to __wrap_NAME and gives the
 * function itself the name __real_NAME.
 *
 * The generic half of the frame (the cases, the sessions, the log of the
 * calls, and the stand-ins of the cancellation of a timer, of the soft
 * clear and of the graceful restart message to zebra) is in
 * test_bgp_cli_probe.h, which this header includes.
 */

#ifndef _FRR_TEST_BGP_INSTANCE_CLI_H
#define _FRR_TEST_BGP_INSTANCE_CLI_H

#include "bgpd/bgpd.h"

#include "tests/bgpd/test_bgp_cli_probe.h"

extern void __wrap_bgp_recalculate_all_bestpaths(struct bgp *bgp);
extern void __real_bgp_recalculate_all_bestpaths(struct bgp *bgp);
extern int __wrap_bgp_zebra_stale_timer_update(struct bgp *bgp);
extern int __real_bgp_zebra_stale_timer_update(struct bgp *bgp);
extern bool __wrap_peer_notify_config_change(struct peer_connection *connection);
extern bool __real_peer_notify_config_change(struct peer_connection *connection);

/*
 * The frame. The program has one default instance (AS 65001) with two
 * peers and the instance of VRF RED without peers, made by their commands.
 * A case leaves the instances as it found them.
 */

/* The calls of the stand-ins above during the last probe_command(). */
extern int probe_best_path_runs(void);
extern int probe_zebra_messages(void);
extern int probe_notifications(void);
/*
 * What every notification of a peer answers from now on (the function
 * itself answers true after it notified a session. Some of its callers
 * reset the session when it answers false, others do not look). The answers stay until they are set
 * again: a case that sets them sets them back to false. The frame's record
 * of a notification holds the two peers of the DEFAULT instance, whatever
 * instance the call is for, and reads those two peers at each of the first
 * four calls of a command (later calls are counted and logged only): a
 * case for another instance reads the call from the log below, and no
 * case removes the default instance, its two peers or VRF RED. A case that
 * creates or deletes an instance uses one of its own.
 */
extern void probe_notification_answers(bool notified);

/* The two peers of the default instance, in the order of its peer list. */
extern struct peer *probe_peer(int i);

/* The cases of further groups of commands, each in a file of its own. */
extern void instance_cli_cases_identity(struct bgp *bgp, struct bgp *red);
extern void instance_cli_cases_restart_notes(struct bgp *bgp, struct bgp *red);
extern void instance_cli_cases_soft_clear(struct bgp *bgp, struct bgp *red);
extern void instance_cli_cases_graceful(struct bgp *bgp, struct bgp *red);
extern void instance_cli_cases_timers(struct bgp *bgp, struct bgp *red);
extern void instance_cli_cases_process(struct bgp *bgp, struct bgp *red);
extern void instance_cli_cases_lifecycle(struct bgp *bgp, struct bgp *red);

#endif /* _FRR_TEST_BGP_INSTANCE_CLI_H */
