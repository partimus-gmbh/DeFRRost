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
 */

#ifndef _FRR_TEST_BGP_INSTANCE_CLI_H
#define _FRR_TEST_BGP_INSTANCE_CLI_H

#include "bgpd/bgpd.h"

extern void __wrap_bgp_recalculate_all_bestpaths(struct bgp *bgp);
extern void __real_bgp_recalculate_all_bestpaths(struct bgp *bgp);
extern int __wrap_bgp_zebra_stale_timer_update(struct bgp *bgp);
extern int __real_bgp_zebra_stale_timer_update(struct bgp *bgp);
extern bool __wrap_peer_notify_config_change(struct peer_connection *connection);
extern bool __real_peer_notify_config_change(struct peer_connection *connection);

/*
 * The frame. The program has one default instance (AS 65001) with two
 * peers and the instance of VRF RED without peers, made by their commands.
 *
 * A case names the call it is at (probe_call), gives a command
 * (probe_command), compares what it finds with what is due (probe_due) and
 * ends (probe_end_case), which prints "<name>, <start>: OK" or the lines
 * of what was not as due. A case leaves the instances as it found them.
 */

/*
 * Give line in a new session after `enter` (NULL: in the configuration
 * mode, outside any instance) with the stand-ins recording, and return the
 * result code. The counts below start at zero with each command.
 */
extern int probe_command(const char *enter, const char *line);
/* The same without recording: for what a case needs before its command. */
extern int probe_setup(const char *enter, const char *line);
/* A command under test runs: a stand-in of a case file records only then. */
extern bool probe_running(void);

/* The calls of the three stand-ins above during the last probe_command(). */
extern int probe_best_path_runs(void);
extern int probe_zebra_messages(void);
extern int probe_notifications(void);
/*
 * Called by each of the three stand-ins above at every call while a command
 * under test runs, with the name of the function and the instance, so that
 * a case can take what the instance holds AT THE CALL. NULL: nobody.
 */
extern void (*probe_at_call)(const char *callee, struct bgp *bgp);

extern void probe_call(const char *call);
extern void probe_due(const char *when, const char *what, uint64_t got, uint64_t want);
extern void probe_end_case(const char *name, const char *start);

/* The two peers of the default instance, in the order of its peer list. */
extern struct peer *probe_peer(int i);

/* The cases of further groups of commands, each in a file of its own. */
extern void instance_cli_cases_identity(struct bgp *bgp, struct bgp *red);
extern void instance_cli_cases_restart_notes(struct bgp *bgp, struct bgp *red);
extern void instance_cli_cases_soft_clear(struct bgp *bgp, struct bgp *red);

#endif /* _FRR_TEST_BGP_INSTANCE_CLI_H */
