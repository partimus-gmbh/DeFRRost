// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Cases of the call probe of the commands of a BGP instance
 * (test_bgp_instance_cli.c, whose frame test_bgp_instance_cli.h describes)
 * for one further group of commands: the ones of graceful restart notes,
 * the long-lived stale time, the remaining best path knobs, import-check,
 * the shutdown message and two timers that call a function after they
 * found their instance.
 *
 * Five functions these commands call have a stand-in here (see
 * test_bgp_instance_cli_wraps_restart_notes in tests/bgpd/subdir.am): the capability
 * message to a peer, the announcement of a table to zebra, the import
 * check of the static routes, the shutdown of an instance and the change
 * of the period of the conditional advertisement. While a command under
 * test runs, a stand-in records its arguments, tells the frame and does
 * NOTHING else, so what the function itself would store is not stored
 * (the shutdown flag, the period). Outside of that it passes the call on.
 *
 * Each case gives one command twice in one instance. After each of the
 * two calls it compares the result code, the fields of `struct snap`, the
 * number of calls of EVERY stand-in (the four of the frame and the five
 * here, none where none is due, and the total of the program), the
 * arguments of each call and the fields of `struct snap` AT each call.
 * What is due is typed here, command by command, from what the commands
 * did before any of them was touched. The VRF that is due, the session a
 * capability message is due for and the timer a cancellation is due for
 * are the ones from before the command ran.
 *
 * All of it holds for the inputs given here and for no others: two
 * starting states (every probed value clear, every probed value set), the
 * default instance with two peers and the instance of VRF RED without
 * peers. The probe does not see what a command prints: the recorded
 * tables (tests/topotests/bgp_core_api_instance/vty_rows_restart_notes) hold it.
 *
 * Not seen here: a call of a function without a stand-in, what the
 * functions do when they run, any field outside `struct snap`, a
 * dependency between two knobs that only a mixed starting state shows,
 * and a command that runs its code twice where the second run calls
 * nothing.
 */

#include <zebra.h>

#include "command.h"
#include "linklist.h"
#include "printfrr.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_conditional_adv.h"
#include "bgpd/bgp_open.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_zebra.h"

#include "tests/bgpd/test_bgp_instance_cli.h"
#include "tests/bgpd/test_bgp_instance_cli_restart_notes.h"

/* The flags of an instance that the commands under test write. */
#define PROBED_FLAGS                                                                              \
	(BGP_FLAG_GRACEFUL_NOTIFICATION | BGP_FLAG_COMPARE_AIGP |                                 \
	 BGP_FLAG_BESTPATH_USE_IMPORTED_ATTRS | BGP_FLAG_BESTPATH_PREFER_MPLS_OVER_SRV6 |         \
	 BGP_FLAG_MED_CONFED | BGP_FLAG_MED_MISSING_AS_WORST | BGP_FLAG_IMPORT_CHECK)

/* The most calls of all stand-ins that the record of a command keeps. */
#define SEEN_MAX 40

/*
 * What the commands under test store in an instance, its VRF, which none
 * of them may change, and the status flags of the two peers of the default
 * instance, where one command clears a flag.
 */
struct snap {
	vrf_id_t vrf_id;
	uint64_t flags;
	uint32_t llgr_stale_time;
	enum bgp_link_bw_handling lb_handling;
	uint32_t condition_check_period;
	uint16_t def_originate_timer;
	uint16_t sflags[2];
};

static struct snap snap_of(const struct bgp *bgp)
{
	struct snap snap = {
		.vrf_id = bgp->vrf_id,
		.flags = bgp->flags,
		.llgr_stale_time = bgp->llgr_stale_time,
		.lb_handling = bgp->lb_handling,
		.condition_check_period = bgp->condition_check_period,
		.def_originate_timer = bgp->rmap_def_originate_eval_timer,
		.sflags = { probe_peer(0)->sflags, probe_peer(1)->sflags },
	};

	return snap;
}

/* The VRF is written back too, as the frame does it and for its reason. */
static void snap_to(struct bgp *bgp, const struct snap *snap)
{
	bgp->vrf_id = snap->vrf_id;
	bgp->flags = snap->flags;
	bgp->llgr_stale_time = snap->llgr_stale_time;
	bgp->lb_handling = snap->lb_handling;
	bgp->condition_check_period = snap->condition_check_period;
	bgp->rmap_def_originate_eval_timer = snap->def_originate_timer;
	probe_peer(0)->sflags = snap->sflags[0];
	probe_peer(1)->sflags = snap->sflags[1];
}

static void snap_due(const char *when, const struct snap *got, const struct snap *want)
{
	probe_due(when, "the VRF", got->vrf_id, want->vrf_id);
	probe_due(when, "the flags", got->flags, want->flags);
	probe_due(when, "the long-lived stale time", got->llgr_stale_time, want->llgr_stale_time);
	probe_due(when, "the handling of the link bandwidth", got->lb_handling, want->lb_handling);
	probe_due(when, "the period of the conditional advertisement", got->condition_check_period,
		  want->condition_check_period);
	probe_due(when, "the default-originate timer", got->def_originate_timer,
		  want->def_originate_timer);
	probe_due(when, "the status flags of the first peer", got->sflags[0], want->sflags[0]);
	probe_due(when, "the status flags of the second peer", got->sflags[1], want->sflags[1]);
}

/* The state every case starts from: all of it clear, or all of it set. */
static struct snap start_snap(const struct bgp *bgp, bool set)
{
	struct snap snap = snap_of(bgp);

	if (set) {
		snap.flags |= PROBED_FLAGS;
		snap.llgr_stale_time = 30;
		snap.lb_handling = BGP_LINK_BW_SKIP_MISSING;
		snap.condition_check_period = 30;
		snap.def_originate_timer = 10;
		snap.sflags[0] |= PEER_STATUS_COND_ADV_PENDING;
		snap.sflags[1] |= PEER_STATUS_COND_ADV_PENDING;
	} else {
		snap.flags &= ~PROBED_FLAGS;
		snap.llgr_stale_time = BGP_DEFAULT_LLGR_STALE_TIME;
		snap.lb_handling = BGP_LINK_BW_ECMP;
		snap.condition_check_period = DEFAULT_CONDITIONAL_ROUTES_POLL_TIME;
		snap.def_originate_timer = 0;
		snap.sflags[0] &= ~PEER_STATUS_COND_ADV_PENDING;
		snap.sflags[1] &= ~PEER_STATUS_COND_ADV_PENDING;
	}
	return snap;
}

/*
 * Every call of a stand-in of the program during the command under test,
 * in order: the function, the instance it was told to the frame with and
 * what the instance of the case held then.
 */
static struct bgp *case_bgp;

static struct {
	int calls;
	struct {
		const char *callee;
		struct bgp *bgp;
		struct snap snap;
	} call[SEEN_MAX];
} seen;

static void at_call(const char *callee, struct bgp *bgp)
{
	if (seen.calls < SEEN_MAX) {
		seen.call[seen.calls].callee = callee;
		seen.call[seen.calls].bgp = bgp;
		seen.call[seen.calls].snap = snap_of(case_bgp);
	}
	seen.calls++;
}

/* Stand-in for the capability message to a peer. */
static struct {
	int calls;
	struct {
		struct peer_connection *connection;
		afi_t afi;
		safi_t safi;
		int code;
		int action;
	} arg[4];
} capability;

void __wrap_bgp_capability_send(struct peer_connection *connection, afi_t afi, safi_t safi,
				int capability_code, int action)
{
	if (!probe_running()) {
		__real_bgp_capability_send(connection, afi, safi, capability_code, action);
		return;
	}
	if (capability.calls < (int)array_size(capability.arg)) {
		capability.arg[capability.calls].connection = connection;
		capability.arg[capability.calls].afi = afi;
		capability.arg[capability.calls].safi = safi;
		capability.arg[capability.calls].code = capability_code;
		capability.arg[capability.calls].action = action;
	}
	capability.calls++;
	probe_note_call_args("bgp_capability_send", connection->peer->bgp, (uintptr_t)connection,
			     afi, safi, capability_code, action);
}

/* Stand-in for the announcement of a table of an instance to zebra. */
static struct {
	int calls;
	struct {
		afi_t afi;
		safi_t safi;
	} arg[SEEN_MAX];
} announce;

void __wrap_bgp_zebra_announce_table(struct bgp *bgp, afi_t afi, safi_t safi)
{
	if (!probe_running()) {
		__real_bgp_zebra_announce_table(bgp, afi, safi);
		return;
	}
	if (announce.calls < (int)array_size(announce.arg)) {
		announce.arg[announce.calls].afi = afi;
		announce.arg[announce.calls].safi = safi;
	}
	announce.calls++;
	probe_note_call_args("bgp_zebra_announce_table", bgp, afi, safi, 0, 0, 0);
}

/* Stand-in for the import check of the static routes of an instance. */
static struct {
	int calls;
} import_check;

void __wrap_bgp_static_redo_import_check(struct bgp *bgp)
{
	if (!probe_running()) {
		__real_bgp_static_redo_import_check(bgp);
		return;
	}
	import_check.calls++;
	probe_note_call("bgp_static_redo_import_check", bgp);
}

/* Stand-in for the shutdown of an instance: the message is copied. */
static struct {
	int calls;
	bool has_msg;
	char msg[600];
	bool send_notify;
} shutdown_enable;

void __wrap_bgp_shutdown_enable(struct bgp *bgp, const char *msg, bool send_notify)
{
	if (!probe_running()) {
		__real_bgp_shutdown_enable(bgp, msg, send_notify);
		return;
	}
	shutdown_enable.has_msg = msg != NULL;
	strlcpy(shutdown_enable.msg, msg ? msg : "", sizeof(shutdown_enable.msg));
	shutdown_enable.send_notify = send_notify;
	shutdown_enable.calls++;
	probe_note_call_args("bgp_shutdown_enable", bgp, (uintptr_t)msg, send_notify, 0, 0, 0);
}

/* Stand-in for the change of the period of the conditional advertisement. */
static struct {
	int calls;
	uint32_t period;
} period_set;

void __wrap_bgp_conditional_adv_period_set(struct bgp *bgp, uint32_t period)
{
	if (!probe_running()) {
		__real_bgp_conditional_adv_period_set(bgp, period);
		return;
	}
	period_set.period = period;
	period_set.calls++;
	probe_note_call_args("bgp_conditional_adv_period_set", bgp, period, 0, 0, 0, 0);
}

/*
 * Give the command under test in the instance bgp, which `enter` enters,
 * with every record of this file empty before it: the result code.
 */
static int give(struct bgp *bgp, const char *enter, const char *line)
{
	int ret;

	case_bgp = bgp;
	memset(&seen, 0, sizeof(seen));
	memset(&capability, 0, sizeof(capability));
	memset(&announce, 0, sizeof(announce));
	memset(&import_check, 0, sizeof(import_check));
	memset(&shutdown_enable, 0, sizeof(shutdown_enable));
	memset(&period_set, 0, sizeof(period_set));
	probe_at_call = at_call;
	ret = probe_command(enter, line);
	probe_at_call = NULL;
	return ret;
}

/* The calls of every stand-in of the program that a command is due. */
struct counts {
	int best_path_runs;
	int zebra_messages;
	int notifications;
	int event_cancels;
	int capabilities;
	int announces;
	int import_checks;
	int shutdowns;
	int period_sets;
};

/*
 * The number of calls of each stand-in, and of all of them. Every call
 * was told to the frame with the instance `told` and found the instance of
 * the case holding want.
 */
static void calls_due(const struct counts *counts, const struct bgp *told, const struct snap *want)
{
	int total = counts->best_path_runs + counts->zebra_messages + counts->notifications +
		    counts->event_cancels + counts->capabilities + counts->announces +
		    counts->import_checks + counts->shutdowns + counts->period_sets;
	int i;

	probe_due("after it", "the number of best path runs", probe_best_path_runs(),
		  counts->best_path_runs);
	probe_due("after it", "the number of messages to zebra", probe_zebra_messages(),
		  counts->zebra_messages);
	probe_due("after it", "the number of notifications", probe_notifications(),
		  counts->notifications);
	probe_due("after it", "the number of cancelled timers", probe_event_cancels(),
		  counts->event_cancels);
	probe_due("after it", "the number of capability messages", capability.calls,
		  counts->capabilities);
	probe_due("after it", "the number of announced tables", announce.calls, counts->announces);
	probe_due("after it", "the number of import checks", import_check.calls,
		  counts->import_checks);
	probe_due("after it", "the number of shutdowns", shutdown_enable.calls, counts->shutdowns);
	probe_due("after it", "the number of period changes", period_set.calls,
		  counts->period_sets);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), total);
	probe_due("after it", "the number of calls seen at the call", seen.calls, total);
	for (i = 0; i < seen.calls && i < SEEN_MAX; i++) {
		probe_due("at the call", "another instance", seen.call[i].bgp != told, false);
		snap_due("at the call", &seen.call[i].snap, want);
	}
}

static const char *const calls[] = { "first call", "second call" };

/*
 * A command that stores a flag or a number and then sends every peer of
 * the instance, in the order of its list, one capability message for IPv4
 * unicast, whether the value changed or not.
 */
struct capability_command {
	const char *line;
	uint64_t sets;
	uint64_t clears;
	/* the long-lived stale time it stores, with has_time */
	bool has_time;
	uint32_t time;
	int code;
	int action;
};

static const struct capability_command capability_commands[] = {
	/* the removal announces the capability as a set too */
	{ .line = "bgp graceful-restart notification",
	  .sets = BGP_FLAG_GRACEFUL_NOTIFICATION,
	  .code = CAPABILITY_CODE_RESTART,
	  .action = CAPABILITY_ACTION_SET },
	{ .line = "no bgp graceful-restart notification",
	  .clears = BGP_FLAG_GRACEFUL_NOTIFICATION,
	  .code = CAPABILITY_CODE_RESTART,
	  .action = CAPABILITY_ACTION_SET },
	{ .line = "bgp long-lived-graceful-restart stale-time 20",
	  .has_time = true,
	  .time = 20,
	  .code = CAPABILITY_CODE_LLGR,
	  .action = CAPABILITY_ACTION_SET },
	{ .line = "bgp long-lived-graceful-restart stale-time 16777215",
	  .has_time = true,
	  .time = 16777215,
	  .code = CAPABILITY_CODE_LLGR,
	  .action = CAPABILITY_ACTION_SET },
	/* the default, whatever number is given, and the capability goes */
	{ .line = "no bgp long-lived-graceful-restart stale-time",
	  .has_time = true,
	  .time = 0,
	  .code = CAPABILITY_CODE_LLGR,
	  .action = CAPABILITY_ACTION_UNSET },
	{ .line = "no bgp long-lived-graceful-restart stale-time 99",
	  .has_time = true,
	  .time = 0,
	  .code = CAPABILITY_CODE_LLGR,
	  .action = CAPABILITY_ACTION_UNSET },
};

/* npeers: the peers of bgp, which are the first npeers of the program. */
static void capability_case(struct bgp *bgp, const char *enter,
			    const struct capability_command *command, bool set, int npeers,
			    const char *name)
{
	struct snap start = start_snap(bgp, set);
	struct snap kept = snap_of(bgp);
	struct snap want = start;
	struct snap got;
	struct peer_connection *connection[2] = { probe_peer(0)->connection,
						  probe_peer(1)->connection };
	struct counts counts = { .capabilities = npeers };
	int call, i;

	want.flags |= command->sets;
	want.flags &= ~command->clears;
	if (command->has_time)
		want.llgr_stale_time = command->time;

	snap_to(bgp, &start);
	for (call = 0; call < 2; call++) {
		probe_call(calls[call]);
		probe_due("after it", "the result", give(bgp, enter, command->line), CMD_SUCCESS);
		got = snap_of(bgp);
		snap_due("after it", &got, &want);
		calls_due(&counts, bgp, &want);
		for (i = 0; i < capability.calls && i < npeers; i++) {
			probe_due("at the capability message", "another session",
				  capability.arg[i].connection != connection[i], false);
			probe_due("at the capability message", "the address family",
				  capability.arg[i].afi, AFI_IP);
			probe_due("at the capability message", "the subsequent address family",
				  capability.arg[i].safi, SAFI_UNICAST);
			probe_due("at the capability message", "the capability",
				  capability.arg[i].code, command->code);
			probe_due("at the capability message", "the action",
				  capability.arg[i].action, command->action);
		}
		for (i = 0; i < 2; i++)
			probe_due("after it", "the session of a peer being another",
				  probe_peer(i)->connection != connection[i], false);
	}
	/* the sessions the case found, so that a swap fails this case only */
	for (i = 0; i < 2; i++)
		probe_peer(i)->connection = connection[i];
	snap_to(bgp, &kept);
	probe_end_case(name, set ? "all set" : "all clear");
}

/*
 * A command that writes flags and then calls one function with the
 * instance: the best path run or the import check of the static routes.
 * The calls are per starting state (all clear, all set) and per call
 * (first, second).
 */
struct flag_command {
	const char *line;
	uint64_t sets;
	uint64_t clears;
	bool import_check;
	int calls[2][2];
};

#define ONCE_EACH { { 1, 1 }, { 1, 1 } }
/* only when the flag was clear, only when it was set */
#define WHEN_CLEAR { { 1, 0 }, { 0, 0 } }
#define WHEN_SET   { { 0, 0 }, { 1, 0 } }

static const struct flag_command flag_commands[] = {
	/* the flag, then one best path run, whether the flag changed or not */
	{ .line = "bgp bestpath aigp", .sets = BGP_FLAG_COMPARE_AIGP, .calls = ONCE_EACH },
	{ .line = "no bgp bestpath aigp", .clears = BGP_FLAG_COMPARE_AIGP, .calls = ONCE_EACH },

	/* the flag and one best path run, both only when the flag changes */
	{ .line = "bgp bestpath use-imported-attributes",
	  .sets = BGP_FLAG_BESTPATH_USE_IMPORTED_ATTRS,
	  .calls = WHEN_CLEAR },
	{ .line = "no bgp bestpath use-imported-attributes",
	  .clears = BGP_FLAG_BESTPATH_USE_IMPORTED_ATTRS,
	  .calls = WHEN_SET },
	{ .line = "bgp bestpath prefer-mpls-over-srv6",
	  .sets = BGP_FLAG_BESTPATH_PREFER_MPLS_OVER_SRV6,
	  .calls = WHEN_CLEAR },
	{ .line = "no bgp bestpath prefer-mpls-over-srv6",
	  .clears = BGP_FLAG_BESTPATH_PREFER_MPLS_OVER_SRV6,
	  .calls = WHEN_SET },

	/*
	 * the flags of the keywords that are given and no other, then one
	 * best path run, whether a flag changed or not
	 */
	{ .line = "bgp bestpath med confed", .sets = BGP_FLAG_MED_CONFED, .calls = ONCE_EACH },
	{ .line = "bgp bestpath med missing-as-worst",
	  .sets = BGP_FLAG_MED_MISSING_AS_WORST,
	  .calls = ONCE_EACH },
	{ .line = "bgp bestpath med confed missing-as-worst",
	  .sets = BGP_FLAG_MED_CONFED | BGP_FLAG_MED_MISSING_AS_WORST,
	  .calls = ONCE_EACH },
	{ .line = "bgp bestpath med missing-as-worst confed",
	  .sets = BGP_FLAG_MED_CONFED | BGP_FLAG_MED_MISSING_AS_WORST,
	  .calls = ONCE_EACH },
	{ .line = "no bgp bestpath med confed", .clears = BGP_FLAG_MED_CONFED, .calls = ONCE_EACH },
	{ .line = "no bgp bestpath med missing-as-worst",
	  .clears = BGP_FLAG_MED_MISSING_AS_WORST,
	  .calls = ONCE_EACH },
	{ .line = "no bgp bestpath med confed missing-as-worst",
	  .clears = BGP_FLAG_MED_CONFED | BGP_FLAG_MED_MISSING_AS_WORST,
	  .calls = ONCE_EACH },
	{ .line = "no bgp bestpath med missing-as-worst confed",
	  .clears = BGP_FLAG_MED_CONFED | BGP_FLAG_MED_MISSING_AS_WORST,
	  .calls = ONCE_EACH },

	/* the flag and one import check, both only when the flag changes */
	{ .line = "bgp network import-check",
	  .sets = BGP_FLAG_IMPORT_CHECK,
	  .import_check = true,
	  .calls = WHEN_CLEAR },
	{ .line = "no bgp network import-check",
	  .clears = BGP_FLAG_IMPORT_CHECK,
	  .import_check = true,
	  .calls = WHEN_SET },
};

static void flag_case(struct bgp *bgp, const char *enter, const struct flag_command *command,
		      bool set, const char *name)
{
	struct snap start = start_snap(bgp, set);
	struct snap kept = snap_of(bgp);
	struct snap want = start;
	struct snap got;
	int call;

	want.flags |= command->sets;
	want.flags &= ~command->clears;

	snap_to(bgp, &start);
	for (call = 0; call < 2; call++) {
		struct counts counts = {};

		if (command->import_check)
			counts.import_checks = command->calls[set][call];
		else
			counts.best_path_runs = command->calls[set][call];
		probe_call(calls[call]);
		probe_due("after it", "the result", give(bgp, enter, command->line), CMD_SUCCESS);
		got = snap_of(bgp);
		snap_due("after it", &got, &want);
		calls_due(&counts, bgp, &want);
	}
	snap_to(bgp, &kept);
	probe_end_case(name, set ? "all set" : "all clear");
}

/*
 * `bgp bestpath bandwidth` and its `no` form: the handling of the keyword
 * (the removal: the default, whatever keyword is given), then every table
 * of the instance that goes to the FIB is announced to zebra, in the order
 * of the address families, whether the handling changed or not.
 */
struct bandwidth_command {
	const char *line;
	enum bgp_link_bw_handling handling;
};

static const struct bandwidth_command bandwidth_commands[] = {
	{ "bgp bestpath bandwidth ignore", BGP_LINK_BW_IGNORE_BW },
	{ "bgp bestpath bandwidth skip-missing", BGP_LINK_BW_SKIP_MISSING },
	{ "bgp bestpath bandwidth default-weight-for-missing", BGP_LINK_BW_DEFWT_4_MISSING },
	{ "no bgp bestpath bandwidth", BGP_LINK_BW_ECMP },
	{ "no bgp bestpath bandwidth ignore", BGP_LINK_BW_ECMP },
	{ "no bgp bestpath bandwidth default-weight-for-missing", BGP_LINK_BW_ECMP },
};

static void bandwidth_case(struct bgp *bgp, const char *enter,
			   const struct bandwidth_command *command, bool set, const char *name)
{
	/* the tables that are announced, in the order of the calls */
	static const struct {
		afi_t afi;
		safi_t safi;
	} tables[] = {
		{ AFI_IP, SAFI_UNICAST },
		{ AFI_IP, SAFI_MULTICAST },
		{ AFI_IP, SAFI_LABELED_UNICAST },
		{ AFI_IP, SAFI_FLOWSPEC },
		{ AFI_IP6, SAFI_UNICAST },
		{ AFI_IP6, SAFI_MULTICAST },
		{ AFI_IP6, SAFI_LABELED_UNICAST },
		{ AFI_IP6, SAFI_FLOWSPEC },
		{ AFI_L2VPN, SAFI_UNICAST },
		{ AFI_L2VPN, SAFI_MULTICAST },
		{ AFI_L2VPN, SAFI_LABELED_UNICAST },
		{ AFI_L2VPN, SAFI_FLOWSPEC },
		{ AFI_BGP_LS, SAFI_UNICAST },
		{ AFI_BGP_LS, SAFI_MULTICAST },
		{ AFI_BGP_LS, SAFI_LABELED_UNICAST },
		{ AFI_BGP_LS, SAFI_FLOWSPEC },
	};
	struct snap start = start_snap(bgp, set);
	struct snap kept = snap_of(bgp);
	struct snap want = start;
	struct snap got;
	struct counts counts = { .announces = array_size(tables) };
	int call, i;

	want.lb_handling = command->handling;

	snap_to(bgp, &start);
	for (call = 0; call < 2; call++) {
		probe_call(calls[call]);
		probe_due("after it", "the result", give(bgp, enter, command->line), CMD_SUCCESS);
		got = snap_of(bgp);
		snap_due("after it", &got, &want);
		calls_due(&counts, bgp, &want);
		for (i = 0; i < announce.calls && i < (int)array_size(tables); i++) {
			probe_due("at the announcement", "the address family", announce.arg[i].afi,
				  tables[i].afi);
			probe_due("at the announcement", "the subsequent address family",
				  announce.arg[i].safi, tables[i].safi);
		}
	}
	snap_to(bgp, &kept);
	probe_end_case(name, set ? "all set" : "all clear");
}

/*
 * `bgp shutdown message MSG...` with a message of at most 255 bytes: the
 * instance is shut down with the words of the message joined by one space
 * each, and with a notification. The command itself stores nothing.
 *
 * A longer message is refused. The refusal keeps the memory of the
 * message, which the leak check at the end of this program reports, so no
 * case gives it.
 */
static void shutdown_message_case(struct bgp *bgp, const char *enter, const char *line,
				  const char *msg, bool set, const char *name)
{
	struct snap start = start_snap(bgp, set);
	struct snap kept = snap_of(bgp);
	struct snap got;
	struct counts counts = { .shutdowns = 1 };
	int call;

	snap_to(bgp, &start);
	for (call = 0; call < 2; call++) {
		probe_call(calls[call]);
		probe_due("after it", "the result", give(bgp, enter, line), CMD_SUCCESS);
		got = snap_of(bgp);
		snap_due("after it", &got, &start);
		calls_due(&counts, bgp, &start);
		if (shutdown_enable.calls) {
			probe_due("at the shutdown", "the presence of a message",
				  shutdown_enable.has_msg, true);
			probe_due("at the shutdown", "the message being another",
				  strcmp(shutdown_enable.msg, msg) != 0, false);
			probe_due("at the shutdown", "the notification",
				  shutdown_enable.send_notify, true);
		}
	}
	snap_to(bgp, &kept);
	probe_end_case(name, set ? "all set" : "all clear");
}

/*
 * `bgp conditional-advertisement timer (5-240)`: one change of the period
 * to the number, whatever the period is. The stand-in does not store the
 * period, so the second call finds what the first found.
 *
 * Its `no` form, which takes a number too: nothing at all while the period
 * is the default (all clear). Else (all set) every peer of the instance
 * loses its pending flag, and then one change of the period to the
 * default, whatever the number is. The peers of the default instance keep
 * the flag when the command runs in another instance.
 */
struct period_command {
	const char *line;
	bool no;
	uint32_t period;
};

static const struct period_command period_commands[] = {
	{ "bgp conditional-advertisement timer 100", false, 100 },
	{ "bgp conditional-advertisement timer 60", false, 60 },
	{ "bgp conditional-advertisement timer 240", false, 240 },
	{ "no bgp conditional-advertisement timer 100", true,
	  DEFAULT_CONDITIONAL_ROUTES_POLL_TIME },
	{ "no bgp conditional-advertisement timer 30", true, DEFAULT_CONDITIONAL_ROUTES_POLL_TIME },
};

/* has_peers: the two peers of the program are the peers of bgp. */
static void period_case(struct bgp *bgp, const char *enter, const struct period_command *command,
			bool set, bool has_peers, const char *name)
{
	struct snap start = start_snap(bgp, set);
	struct snap kept = snap_of(bgp);
	struct snap want = start;
	struct snap got;
	struct counts counts = { .period_sets = command->no ? set : 1 };
	int call;

	if (command->no && set && has_peers) {
		want.sflags[0] &= ~PEER_STATUS_COND_ADV_PENDING;
		want.sflags[1] &= ~PEER_STATUS_COND_ADV_PENDING;
	}

	snap_to(bgp, &start);
	for (call = 0; call < 2; call++) {
		probe_call(calls[call]);
		probe_due("after it", "the result", give(bgp, enter, command->line), CMD_SUCCESS);
		got = snap_of(bgp);
		snap_due("after it", &got, &want);
		calls_due(&counts, bgp, &want);
		if (period_set.calls)
			probe_due("at the period change", "the period", period_set.period,
				  command->period);
	}
	snap_to(bgp, &kept);
	probe_end_case(name, set ? "all set" : "all clear");
}

/*
 * The removal at the default period while both peers wait for the scanner,
 * which marks them at any period: nothing happens, the peers keep waiting
 * and the period is not set. The peers are the ones of the default
 * instance.
 */
static void period_default_pending_case(struct bgp *bgp, const char *enter, const char *name)
{
	struct snap start = start_snap(bgp, false);
	struct snap kept = snap_of(bgp);
	struct snap want;
	struct snap got;
	struct counts counts = {};
	int call;

	start.sflags[0] |= PEER_STATUS_COND_ADV_PENDING;
	start.sflags[1] |= PEER_STATUS_COND_ADV_PENDING;
	want = start;

	snap_to(bgp, &start);
	for (call = 0; call < 2; call++) {
		probe_call(calls[call]);
		probe_due("after it", "the result",
			  give(bgp, enter, "no bgp conditional-advertisement timer 100"),
			  CMD_SUCCESS);
		got = snap_of(bgp);
		snap_due("after it", &got, &want);
		calls_due(&counts, bgp, &want);
	}
	snap_to(bgp, &kept);
	probe_end_case(name, "the default period");
}

/*
 * `bgp default-originate timer (0-65535)` and its `no` form, which takes a
 * number too and stores 0 whatever it is: the timer value, then the
 * running timer of the instance is cancelled, whether the value changed or
 * not. The cancellation names no instance to the frame.
 */
struct timer_command {
	const char *line;
	uint16_t timer;
};

static const struct timer_command timer_commands[] = {
	{ "bgp default-originate timer 20", 20 },	{ "bgp default-originate timer 0", 0 },
	{ "bgp default-originate timer 65535", 65535 }, { "no bgp default-originate timer 20", 0 },
	{ "no bgp default-originate timer 10", 0 },
};

static void timer_case(struct bgp *bgp, const char *enter, const struct timer_command *command,
		       bool set, const char *name)
{
	struct snap start = start_snap(bgp, set);
	struct snap kept = snap_of(bgp);
	struct snap want = start;
	struct snap got;
	struct event **timer = &bgp->t_rmap_def_originate_eval;
	struct counts counts = { .event_cancels = 1 };
	int call;

	want.def_originate_timer = command->timer;

	snap_to(bgp, &start);
	for (call = 0; call < 2; call++) {
		probe_call(calls[call]);
		probe_due("after it", "the result", give(bgp, enter, command->line), CMD_SUCCESS);
		got = snap_of(bgp);
		snap_due("after it", &got, &want);
		calls_due(&counts, NULL, &want);
		probe_due("at the cancellation", "another timer",
			  probe_event_cancel_arg(0) != timer, false);
	}
	snap_to(bgp, &kept);
	probe_end_case(name, set ? "all set" : "all clear");
}

void instance_cli_cases_restart_notes(struct bgp *bgp, struct bgp *red)
{
	/* every command runs in both: the session enters the one it names */
	static const struct {
		const char *enter;
		const char *suffix;
		int npeers;
	} instances[] = {
		{ "router bgp 65001", "", 2 },
		{ "router bgp 65001 vrf RED", ", vrf RED", 0 },
	};
	struct bgp *bgps[2] = { bgp, red };
	char word[256];
	char line[600];
	char name[160];
	size_t i, in;
	int set;

	for (in = 0; in < array_size(instances); in++) {
		for (i = 0; i < array_size(capability_commands); i++)
			for (set = 0; set < 2; set++) {
				snprintfrr(name, sizeof(name), "%s%s", capability_commands[i].line,
					   instances[in].suffix);
				capability_case(bgps[in], instances[in].enter,
						&capability_commands[i], set, instances[in].npeers,
						name);
			}
		for (i = 0; i < array_size(flag_commands); i++)
			for (set = 0; set < 2; set++) {
				snprintfrr(name, sizeof(name), "%s%s", flag_commands[i].line,
					   instances[in].suffix);
				flag_case(bgps[in], instances[in].enter, &flag_commands[i], set,
					  name);
			}
		for (i = 0; i < array_size(bandwidth_commands); i++)
			for (set = 0; set < 2; set++) {
				snprintfrr(name, sizeof(name), "%s%s", bandwidth_commands[i].line,
					   instances[in].suffix);
				bandwidth_case(bgps[in], instances[in].enter,
					       &bandwidth_commands[i], set, name);
			}
		for (i = 0; i < array_size(period_commands); i++)
			for (set = 0; set < 2; set++) {
				snprintfrr(name, sizeof(name), "%s%s", period_commands[i].line,
					   instances[in].suffix);
				period_case(bgps[in], instances[in].enter, &period_commands[i],
					    set, instances[in].npeers == 2, name);
			}
		for (i = 0; i < array_size(timer_commands); i++)
			for (set = 0; set < 2; set++) {
				snprintfrr(name, sizeof(name), "%s%s", timer_commands[i].line,
					   instances[in].suffix);
				timer_case(bgps[in], instances[in].enter, &timer_commands[i], set,
					   name);
			}

		for (set = 0; set < 2; set++) {
			snprintfrr(name, sizeof(name), "bgp shutdown message, three words%s",
				   instances[in].suffix);
			shutdown_message_case(bgps[in], instances[in].enter,
					      "bgp shutdown message going  down now",
					      "going down now", set, name);

			/* the longest message: one word of 255 bytes */
			memset(word, 'm', 255);
			word[255] = '\0';
			snprintfrr(line, sizeof(line), "bgp shutdown message %s", word);
			snprintfrr(name, sizeof(name), "bgp shutdown message, 255 bytes%s",
				   instances[in].suffix);
			shutdown_message_case(bgps[in], instances[in].enter, line, word, set, name);
		}
	}

	period_default_pending_case(bgps[0], instances[0].enter,
				    "no bgp conditional-advertisement timer 100, peers wait");
}
