// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What the simplest commands of a BGP instance call out to, observed
 * through the classic CLI: every command line is parsed and run by
 * cmd_execute_command() in a session that entered the instance, as a vty
 * session does it. Nothing here names a handler or a function behind one,
 * so the program is the same before and after the code behind a command
 * moves.
 *
 * Functions the commands call are replaced by stand-ins (linker option
 * --wrap, see tests/bgpd/subdir.am). The frame's own: the best path run
 * over an instance, the timer message to zebra, the notification of a
 * peer, the cancellation of a timer, the soft clear of a peer and the
 * graceful restart message to zebra (test_bgp_instance_cli.h says what
 * each records and which of them answer what a case chooses). The case
 * files of the groups add theirs. While a command under test runs, a
 * stand-in records the call, most of them with what the instance holds AT
 * THE CALL, and the cancellation then cancels for real. Outside of that a
 * stand-in passes the call on.
 *
 * The cases of the commands in this file (not the two cases of the frame
 * for further groups, which say what they do themselves) each give one
 * command twice, in the default instance and in the instance of a VRF.
 * After each of the two calls such a case compares the result
 * code, the fields of `struct state` (the VRF of the instance and what the
 * commands store), the number of calls of EVERY stand-in (none where none
 * is due) and the same fields at each call. The peer walk is observed in
 * the default instance with two peers, on the fields of `struct cause`.
 * What is due is typed here, command by command, from what the commands
 * did before any of them was touched. The VRF that is due and the session
 * a notification is due for are the ones from before the command ran.
 *
 * All of it holds for the inputs given here and for no others: two
 * starting states (every probed value clear, every probed value set), a
 * default instance with two peers that never were up or that had a
 * session, and a VRF instance without peers whose VRF has no ID yet. The
 * fields of `struct cause` are compared in the cases of the peer walk only.
 * For `no bgp deterministic-med` the peer that needs it is the second one,
 * in IPv6 unicast. The cases of the commands in this file do not compare
 * what a command prints. The frame can (probe_answer()), its two own cases
 * and later groups do.
 *
 * Not seen here: a call of a function without a stand-in, what the
 * replaced functions do when they run, any field outside the two structures, a
 * write to a peer by a command that walks none, a dependency between two
 * knobs that only a mixed starting state shows, and a handler that runs
 * its code twice where the second run calls nothing (a plain flag or
 * field, and `bgp deterministic-med`, whose second run finds the flag
 * set).
 */

#include <zebra.h>

#include "buffer.h"
#include "command.h"
#include "debug.h"
#include "filter.h"
#include "frr_pthread.h"
#include "linklist.h"
#include "memory.h"
#include "northbound.h"
#include "plist.h"
#include "printfrr.h"
#include "privs.h"
#include "vrf.h"
#include "vty.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_addpath.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_clist.h"
#include "bgpd/bgp_dump.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_filter.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_labelpool.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_vty.h"
#include "bgpd/bgp_zebra.h"

#include "tests/bgpd/test_bgp_cli_process.h"
#include "tests/bgpd/test_bgp_instance_cli.h"

/* The most calls of one stand-in that a command's record keeps. */
#define CALLS_MAX 4

/* A reset cause no command of this program writes. */
#define CAUSE_BEFORE 0xee

/* A time of the reset cause while down that the clock never gives. */
#define TIME_BEFORE ((time_t)-1)

/* The flags of an instance that the commands under test write. */
#define PROBED_FLAGS                                                                              \
	(BGP_FLAG_SHOW_HOSTNAME | BGP_FLAG_SHOW_NEXTHOP_HOSTNAME |                                \
	 BGP_FLAG_EBGP_REQUIRES_POLICY | BGP_FLAG_NO_FAST_EXT_FAILOVER |                          \
	 BGP_FLAG_GR_DISABLE_EOR | BGP_FLAG_LOG_NEIGHBOR_CHANGES | BGP_FLAG_ALWAYS_COMPARE_MED |  \
	 BGP_FLAG_ASPATH_CONFED | BGP_FLAG_ASPATH_IGNORE | BGP_FLAG_COMPARE_ROUTER_ID |           \
	 BGP_FLAG_PEERTYPE_MULTIPATH_RELAX | BGP_FLAG_ASPATH_MULTIPATH_RELAX |                    \
	 BGP_FLAG_MULTIPATH_RELAX_AS_SET | BGP_FLAG_DETERMINISTIC_MED)

/*
 * What the commands under test store in an instance, and its VRF, which
 * none of them may change and which the message to zebra carries.
 */
struct state {
	vrf_id_t vrf_id;
	uint64_t flags;
	uint16_t min_holdtime;
	bool fast_convergence;
	uint32_t rib_stale_time;
	bool reject_as_sets;
};

/* What a peer holds about its last reset. */
struct cause {
	uint8_t last_reset;
	uint8_t down_last_reset;
	uint32_t reset_established;
	/* the time of the reset cause while down is no longer TIME_BEFORE */
	bool down_time_written;
};

static int failed;

/* The two peers of the default instance, in the order of its peer list. */
static struct peer *peers[2];

/* One case: its name, the call it is at, and what was not as due. */
static const char *case_call;
static char case_bad[8192];

static void due(const char *when, const char *what, uint64_t got, uint64_t want)
{
	char line[256];

	if (got == want)
		return;
	snprintfrr(line, sizeof(line),
		   "  %s, %s: %s is 0x%" PRIx64 " where 0x%" PRIx64 " was due\n", case_call, when,
		   what, got, want);
	strlcat(case_bad, line, sizeof(case_bad));
}

static void end_case(const char *name, const char *start)
{
	if (!case_bad[0]) {
		printf("%s, %s: OK\n", name, start);
	} else {
		printf("%s, %s: failed\n%s", name, start, case_bad);
		failed = 1;
	}
	/* a whole line at once: the log lines of the library come in between */
	fflush(stdout);
	case_bad[0] = '\0';
}

static struct state state_of(const struct bgp *bgp)
{
	struct state state = {
		.vrf_id = bgp->vrf_id,
		.flags = bgp->flags,
		.min_holdtime = bgp->default_min_holdtime,
		.fast_convergence = bgp->fast_convergence,
		.rib_stale_time = bgp->rib_stale_time,
		.reject_as_sets = bgp->reject_as_sets,
	};

	return state;
}

/*
 * No case sets the VRF of an instance to another one. It is written back
 * all the same, so that a command that changed it fails its own case and
 * not the start of every case after it.
 */
static void state_to(struct bgp *bgp, const struct state *state)
{
	bgp->vrf_id = state->vrf_id;
	bgp->flags = state->flags;
	bgp->default_min_holdtime = state->min_holdtime;
	bgp->fast_convergence = state->fast_convergence;
	bgp->rib_stale_time = state->rib_stale_time;
	bgp->reject_as_sets = state->reject_as_sets;
}

static void state_due(const char *when, const struct state *got, const struct state *want)
{
	due(when, "the VRF", got->vrf_id, want->vrf_id);
	due(when, "the flags", got->flags, want->flags);
	due(when, "the minimum holdtime", got->min_holdtime, want->min_holdtime);
	due(when, "fast convergence", got->fast_convergence, want->fast_convergence);
	due(when, "the rib stale time", got->rib_stale_time, want->rib_stale_time);
	due(when, "reject-as-sets", got->reject_as_sets, want->reject_as_sets);
}

static struct cause cause_of(const struct peer *peer)
{
	struct cause cause = {
		.last_reset = peer->last_reset,
		.down_last_reset = peer->down_last_reset,
		.reset_established = peer->reset_established,
		.down_time_written = peer->down_resettime != TIME_BEFORE,
	};

	return cause;
}

static void cause_due(const char *when, const struct cause *got, const struct cause *want)
{
	due(when, "the reset cause", got->last_reset, want->last_reset);
	due(when, "the reset cause while down", got->down_last_reset, want->down_last_reset);
	due(when, "the session count of the reset cause", got->reset_established,
	    want->reset_established);
	due(when, "the time of the reset cause while down being written", got->down_time_written,
	    want->down_time_written);
}

/* Whether a command under test runs: the stand-ins record and answer. */
static bool armed;

void (*probe_at_call)(const char *callee, struct bgp *bgp);

/* The calls that any stand-in of the program recorded during a command. */
static int calls_total;
static struct probe_logged logged[PROBE_CALLS_KEPT];

void probe_note_call_args(const char *callee, struct bgp *bgp, uintptr_t a0, uintptr_t a1,
			  uintptr_t a2, uintptr_t a3, uintptr_t a4)
{
	if (calls_total < PROBE_CALLS_KEPT)
		logged[calls_total] = (struct probe_logged){ callee, bgp, { a0, a1, a2, a3, a4 } };
	calls_total++;
	if (probe_at_call)
		probe_at_call(callee, bgp);
}

void probe_note_call(const char *callee, struct bgp *bgp)
{
	probe_note_call_args(callee, bgp, 0, 0, 0, 0, 0);
}

const struct probe_logged *probe_logged(int i)
{
	return i >= 0 && i < calls_total && i < PROBE_CALLS_KEPT ? &logged[i] : NULL;
}

int probe_calls_total(void)
{
	return calls_total;
}

/*
 * Stand-in for the cancellation of a timer: the timer it is given, and
 * then the cancellation itself, so that the command goes on as it does in
 * the daemon.
 */
static struct {
	int calls;
	struct event **arg[8];
} cancel;

void __wrap_event_cancel(struct event **event)
{
	if (armed) {
		if (cancel.calls < (int)array_size(cancel.arg))
			cancel.arg[cancel.calls] = event;
		cancel.calls++;
		probe_note_call_args("event_cancel", NULL, (uintptr_t)event, 0, 0, 0, 0);
	}
	__real_event_cancel(event);
}

int probe_event_cancels(void)
{
	return cancel.calls;
}

/* Stand-in for the soft clear of one peer in one address family. */
static struct {
	int answer;
	int calls;
	struct probe_clear call[PROBE_CALLS_KEPT];
} clear;

int __wrap_peer_clear_soft(struct peer *peer, afi_t afi, safi_t safi, enum bgp_clear_type stype)
{
	if (!armed)
		return __real_peer_clear_soft(peer, afi, safi, stype);
	if (clear.calls < PROBE_CALLS_KEPT)
		clear.call[clear.calls] = (struct probe_clear){ peer, afi, safi, stype };
	clear.calls++;
	probe_note_call_args("peer_clear_soft", peer->bgp, (uintptr_t)peer, afi, safi, stype, 0);
	return clear.answer;
}

int probe_clears(void)
{
	return clear.calls;
}

const struct probe_clear *probe_clear(int i)
{
	return i >= 0 && i < clear.calls && i < PROBE_CALLS_KEPT ? &clear.call[i] : NULL;
}

void probe_clear_answers(int answer)
{
	clear.answer = answer;
}

/* Stand-in for the message to zebra about graceful restart. */
static struct {
	int answer;
	bool writes_down;
	int calls;
	struct probe_gr_message call[PROBE_CALLS_KEPT];
} gr_message = { .answer = BGP_GR_SUCCESS };

int __wrap_bgp_zebra_send_capabilities(struct bgp *bgp, bool disable)
{
	if (!armed)
		return __real_bgp_zebra_send_capabilities(bgp, disable);
	if (gr_message.calls < PROBE_CALLS_KEPT)
		gr_message.call[gr_message.calls] = (struct probe_gr_message){ bgp, disable };
	gr_message.calls++;
	probe_note_call_args("bgp_zebra_send_capabilities", bgp, disable, 0, 0, 0, 0);
	if (gr_message.answer == BGP_GR_SUCCESS && gr_message.writes_down)
		bgp->present_zebra_gr_state = disable ? ZEBRA_GR_DISABLE : ZEBRA_GR_ENABLE;
	return gr_message.answer;
}

int probe_gr_messages(void)
{
	return gr_message.calls;
}

const struct probe_gr_message *probe_gr_message(int i)
{
	return i >= 0 && i < gr_message.calls && i < PROBE_CALLS_KEPT ? &gr_message.call[i] : NULL;
}

void probe_gr_message_answers(int answer, bool writes_down)
{
	gr_message.answer = answer;
	gr_message.writes_down = writes_down;
}

struct event **probe_event_cancel_arg(int i)
{
	if (i < 0 || i >= cancel.calls || i >= (int)array_size(cancel.arg))
		return NULL;
	return cancel.arg[i];
}

/* Stand-in for the best path run of an instance. */
static struct {
	int calls;
	struct bgp *bgp[CALLS_MAX];
	struct state state[CALLS_MAX];
} recalc;

void __wrap_bgp_recalculate_all_bestpaths(struct bgp *bgp)
{
	if (!armed) {
		__real_bgp_recalculate_all_bestpaths(bgp);
		return;
	}
	if (recalc.calls < CALLS_MAX) {
		recalc.bgp[recalc.calls] = bgp;
		recalc.state[recalc.calls] = state_of(bgp);
	}
	recalc.calls++;
	probe_note_call("bgp_recalculate_all_bestpaths", bgp);
}

/* Stand-in for the timer message to zebra, which answers as it is told. */
static struct {
	int answer;
	int calls;
	struct bgp *bgp[CALLS_MAX];
	vrf_id_t vrf_id[CALLS_MAX];
	struct state state[CALLS_MAX];
} zebra;

int __wrap_bgp_zebra_stale_timer_update(struct bgp *bgp)
{
	if (!armed)
		return __real_bgp_zebra_stale_timer_update(bgp);
	if (zebra.calls < CALLS_MAX) {
		zebra.bgp[zebra.calls] = bgp;
		zebra.vrf_id[zebra.calls] = bgp->vrf_id;
		zebra.state[zebra.calls] = state_of(bgp);
	}
	zebra.calls++;
	probe_note_call("bgp_zebra_stale_timer_update", bgp);
	return zebra.answer;
}

/*
 * Stand-in for the notification of a peer about a changed configuration.
 * It answers per call as it is told: the function itself says true after
 * it notified a session in OpenSent, OpenConfirm or Established.
 */
static struct {
	bool answer[CALLS_MAX];
	/* the answer of every call beyond the first CALLS_MAX */
	bool answer_beyond;
	int calls;
	struct peer_connection *connection[CALLS_MAX];
	struct state state[CALLS_MAX];
	struct cause cause[CALLS_MAX][2];
} notify;

bool __wrap_peer_notify_config_change(struct peer_connection *connection)
{
	int call = notify.calls;

	if (!armed)
		return __real_peer_notify_config_change(connection);
	notify.calls++;
	probe_note_call_args("peer_notify_config_change", connection->peer->bgp,
			     (uintptr_t)connection, 0, 0, 0, 0);
	if (call >= CALLS_MAX)
		return notify.answer_beyond;
	notify.connection[call] = connection;
	notify.state[call] = state_of(connection->peer->bgp);
	notify.cause[call][0] = cause_of(peers[0]);
	notify.cause[call][1] = cause_of(peers[1]);
	return notify.answer[call];
}

/* The session of the command under test while it runs, and what it printed. */
static struct vty *probe_vty;
static char *answer;
/* The node of that session when its last command had run. */
static int node_after;
/* The step of a case behind the entry of the next session, with its argument. */
static void (*after_enter)(void *arg);
static void *after_enter_arg;

static int execute(struct vty *vty, const char *line)
{
	vector vline = cmd_make_strvec(line);
	int ret = cmd_execute_command(vline, vty, NULL, 0);

	cmd_free_strvec(vline);
	return ret;
}

/*
 * Give line in a new session after `enter` (NULL: in the configuration
 * mode, outside any instance), with the stand-ins recording: the result.
 */
static int probe_lines(const char *enter, const char *const *lines, int n, int *results)
{
	struct vty *vty = vty_new();
	int ret = CMD_SUCCESS;
	int i;

	vty->type = VTY_TERM;
	vty->node = CONFIG_NODE;
	if (enter)
		assert(execute(vty, enter) == CMD_SUCCESS);
	/* what entering the node printed is not the command's */
	buffer_reset(vty->obuf);
	if (after_enter) {
		after_enter(after_enter_arg);
		after_enter = NULL;
	}

	recalc.calls = 0;
	zebra.calls = 0;
	notify.calls = 0;
	cancel.calls = 0;
	clear.calls = 0;
	gr_message.calls = 0;
	calls_total = 0;
	armed = true;
	probe_vty = vty;
	for (i = 0; i < n; i++) {
		ret = execute(vty, lines[i]);
		if (results)
			results[i] = ret;
	}
	/* what the commands printed stays for probe_answer() */
	probe_answer();
	node_after = vty->node;
	probe_vty = NULL;
	armed = false;

	vty_close(vty);
	return ret;
}

static int probe(const char *enter, const char *line)
{
	return probe_lines(enter, &line, 1, NULL);
}

int probe_session(const char *enter, const char *const *lines, int n, int *results)
{
	return probe_lines(enter, lines, n, results);
}

int probe_node(void)
{
	return node_after;
}

void probe_after_enter(void (*step)(void *arg), void *arg)
{
	after_enter = step;
	after_enter_arg = arg;
}

/*
 * The session is one of a terminal: it puts a carriage return in front of
 * every line feed a command gives (buffer_put_crlf()). Exactly that one is
 * taken out again, so the answer has the bytes the command gave, a
 * carriage return of its own included. What the command that entered the
 * node printed is not in it: the buffer is emptied before the command
 * under test.
 */
const char *probe_answer(void)
{
	char *from, *to;

	if (!probe_vty)
		return answer ? answer : "";
	XFREE(MTYPE_TMP, answer);
	answer = buffer_getstr(probe_vty->obuf);
	for (from = to = answer; *from; from++) {
		if (from[0] == '\r' && from[1] == '\n')
			continue;
		*to++ = *from;
	}
	*to = '\0';
	return answer;
}

/* The frame for the case files of further groups (test_bgp_instance_cli.h). */

int probe_command(const char *enter, const char *line)
{
	return probe(enter, line);
}

int probe_setup(const char *enter, const char *line)
{
	struct vty *vty = vty_new();
	int ret;

	vty->type = VTY_TERM;
	vty->node = CONFIG_NODE;
	if (enter)
		assert(execute(vty, enter) == CMD_SUCCESS);
	ret = execute(vty, line);
	vty_close(vty);
	return ret;
}

bool probe_running(void)
{
	return armed;
}

int probe_best_path_runs(void)
{
	return recalc.calls;
}

int probe_zebra_messages(void)
{
	return zebra.calls;
}

int probe_notifications(void)
{
	return notify.calls;
}

void probe_notification_answers(bool notified)
{
	int i;

	for (i = 0; i < CALLS_MAX; i++)
		notify.answer[i] = notified;
	notify.answer_beyond = notified;
}

void probe_call(const char *call)
{
	case_call = call;
}

void probe_due(const char *when, const char *what, uint64_t got, uint64_t want)
{
	due(when, what, got, want);
}

void probe_end_case(const char *name, const char *start)
{
	end_case(name, start);
}

struct peer *probe_peer(int i)
{
	return peers[i];
}

/* What the callback of frame_case() saw. */
static struct {
	int calls;
	const char *callee;
	struct bgp *bgp;
	uint64_t flags;
} seen;

static void frame_at_call(const char *callee, struct bgp *bgp)
{
	seen.calls++;
	seen.callee = callee;
	seen.bgp = bgp;
	seen.flags = bgp ? bgp->flags : 0;
}

/*
 * The frame itself, through the entry points the case files use: a command
 * with one best path run reaches the callback once, with the name of the
 * function, its instance and the flag already set, and counts once. The
 * same command given for setup reaches no stand-in.
 */
static void frame_case(struct bgp *bgp)
{
	uint64_t kept = bgp->flags;

	UNSET_FLAG(bgp->flags, BGP_FLAG_ALWAYS_COMPARE_MED);
	memset(&seen, 0, sizeof(seen));
	probe_call("the command");
	probe_at_call = frame_at_call;
	probe_due("after it", "the result",
		  probe_command("router bgp 65001", "bgp always-compare-med"), CMD_SUCCESS);
	probe_at_call = NULL;
	probe_due("after it", "the number of best path runs", probe_best_path_runs(), 1);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 1);
	probe_due("after it", "the number of callbacks", seen.calls, 1);
	probe_due("at the call", "another function",
		  !seen.callee || strcmp(seen.callee, "bgp_recalculate_all_bestpaths") != 0, false);
	/* what the callback saw is the best path run's only when it was that function */
	if (seen.callee && !strcmp(seen.callee, "bgp_recalculate_all_bestpaths")) {
		probe_due("at the call", "another instance", seen.bgp != bgp, false);
		probe_due("at the call", "the flag",
			  CHECK_FLAG(seen.flags, BGP_FLAG_ALWAYS_COMPARE_MED),
			  BGP_FLAG_ALWAYS_COMPARE_MED);
	}
	probe_due("after it", "the flag", CHECK_FLAG(bgp->flags, BGP_FLAG_ALWAYS_COMPARE_MED),
		  BGP_FLAG_ALWAYS_COMPARE_MED);

	/* the removal runs the best paths too, for real: nothing is recorded */
	probe_call("the command for setup");
	probe_at_call = frame_at_call;
	probe_due("after it", "the result",
		  probe_setup("router bgp 65001", "no bgp always-compare-med"), CMD_SUCCESS);
	probe_at_call = NULL;
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 1);
	probe_due("after it", "the number of callbacks", seen.calls, 1);
	probe_due("after it", "the flag", CHECK_FLAG(bgp->flags, BGP_FLAG_ALWAYS_COMPARE_MED), 0);

	bgp->flags = kept;
	probe_end_case("the frame for further groups", "one best path run");
}

/*
 * The stand-ins of the clear and of the message to zebra about graceful
 * restart, with each answer a case can choose. A command that clears
 * inbound walks 36 address families. The two peers are in the first one.
 * Zebra was told that BGP restarts gracefully while no peer does, so the
 * walk of an address family ends with the message that takes that back,
 * as long as the instance does not hold that zebra was told.
 */
static void frame_clear_case(struct bgp *bgp)
{
	static const char line[] = "bgp default local-preference 150";
	uint32_t kept_pref = bgp->default_local_pref;
	enum zebra_gr_mode kept_told = bgp->present_zebra_gr_state;
	struct peer saved[2] = { *peers[0], *peers[1] };
	int i;

	bgp->present_zebra_gr_state = ZEBRA_GR_ENABLE;

	probe_call("the answers the program starts with");
	probe_due("after it", "the result", probe_command("router bgp 65001", line), CMD_SUCCESS);
	probe_due("after it", "the number of clears", probe_clears(), 2);
	probe_due("after it", "the number of messages", probe_gr_messages(), 36);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 38);
	probe_due("after it", "what zebra was told", bgp->present_zebra_gr_state, ZEBRA_GR_ENABLE);
	for (i = 0; i < 2; i++) {
		probe_due("at a clear", "the record missing", probe_clear(i) == NULL, false);
		if (!probe_clear(i))
			continue;
		probe_due("at a clear", "another peer", probe_clear(i)->peer != peers[i], false);
		probe_due("at a clear", "the address family", probe_clear(i)->afi, AFI_IP);
		probe_due("at a clear", "the subsequent address family", probe_clear(i)->safi,
			  SAFI_UNICAST);
		probe_due("at a clear", "the kind of clear", probe_clear(i)->stype,
			  BGP_CLEAR_SOFT_IN);
	}
	probe_due("after it", "a clear beyond the calls", probe_clear(2) != NULL, false);
	/* the log of all stand-ins: two clears, then the first message */
	for (i = 0; i < 2; i++) {
		probe_due("in the log", "the record missing", probe_logged(i) == NULL, false);
		if (!probe_logged(i))
			continue;
		probe_due("in the log", "another function",
			  strcmp(probe_logged(i)->callee, "peer_clear_soft") != 0, false);
		/* the arguments of a record are those of its own function */
		if (strcmp(probe_logged(i)->callee, "peer_clear_soft") != 0)
			continue;
		probe_due("in the log", "another instance", probe_logged(i)->bgp != bgp, false);
		probe_due("in the log", "another peer",
			  probe_logged(i)->arg[0] != (uintptr_t)peers[i], false);
		probe_due("in the log", "the kind of clear", probe_logged(i)->arg[3],
			  BGP_CLEAR_SOFT_IN);
	}
	probe_due("in the log", "the third call missing", probe_logged(2) == NULL, false);
	if (probe_logged(2)) {
		probe_due("in the log", "another function",
			  strcmp(probe_logged(2)->callee, "bgp_zebra_send_capabilities") != 0,
			  false);
		if (!strcmp(probe_logged(2)->callee, "bgp_zebra_send_capabilities"))
			probe_due("in the log", "graceful restart being disabled",
				  probe_logged(2)->arg[0], true);
	}
	probe_due("in the log", "a call beyond the calls", probe_logged(38) != NULL, false);
	for (i = 0; i < 36; i++) {
		probe_due("at a message", "the record missing", probe_gr_message(i) == NULL, false);
		if (!probe_gr_message(i))
			continue;
		probe_due("at a message", "another instance", probe_gr_message(i)->bgp != bgp,
			  false);
		probe_due("at a message", "graceful restart being disabled",
			  probe_gr_message(i)->disable, true);
		/* every message is in the log too, behind the two clears */
		probe_due("in the log", "the record missing", probe_logged(2 + i) == NULL, false);
		if (probe_logged(2 + i))
			probe_due("in the log", "another function",
				  strcmp(probe_logged(2 + i)->callee,
					 "bgp_zebra_send_capabilities") != 0,
				  false);
	}
	probe_due("after it", "what the command printed being another",
		  strcmp(probe_answer(), "") != 0, false);

	probe_call("the message succeeds and writes down what zebra was told");
	bgp->default_local_pref = kept_pref;
	probe_gr_message_answers(BGP_GR_SUCCESS, true);
	probe_due("after it", "the result", probe_command("router bgp 65001", line), CMD_SUCCESS);
	probe_due("after it", "the number of clears", probe_clears(), 2);
	probe_due("after it", "the number of messages", probe_gr_messages(), 1);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 3);
	probe_due("after it", "what zebra was told", bgp->present_zebra_gr_state, ZEBRA_GR_DISABLE);

	probe_call("the message fails");
	bgp->default_local_pref = kept_pref;
	bgp->present_zebra_gr_state = ZEBRA_GR_ENABLE;
	probe_gr_message_answers(BGP_GR_FAILURE, true);
	probe_due("after it", "the result", probe_command("router bgp 65001", line), CMD_SUCCESS);
	probe_due("after it", "the number of messages", probe_gr_messages(), 36);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 38);
	probe_due("after it", "what zebra was told", bgp->present_zebra_gr_state, ZEBRA_GR_ENABLE);
	probe_gr_message_answers(BGP_GR_SUCCESS, false);

	probe_call("the clear of a peer fails");
	bgp->default_local_pref = kept_pref;
	probe_clear_answers(BGP_ERR_AF_UNCONFIGURED);
	probe_due("after it", "the result", probe_command("router bgp 65001", line), CMD_SUCCESS);
	probe_due("after it", "the number of clears", probe_clears(), 2);
	probe_due("after it", "the number of messages", probe_gr_messages(), 36);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 38);
	probe_due("after it", "what the command printed being another",
		  strcmp(probe_answer(),
			 "% BGP: Enable IPv4 Unicast address family for the neighbor 192.0.2.2\n"
			 "% BGP: Enable IPv4 Unicast address family for the neighbor 192.0.2.3\n") !=
			  0,
		  false);
	probe_clear_answers(0);

	/*
	 * What the two stand-ins ANSWER, asked directly: the command above
	 * does not look at the answer of the message, so it cannot tell a
	 * stand-in that answers failure from one that does not.
	 */
	probe_call("the stand-ins asked directly");
	armed = true;
	bgp->present_zebra_gr_state = ZEBRA_GR_DISABLE;
	probe_gr_message_answers(BGP_GR_FAILURE, true);
	probe_due("a message that fails", "the answer",
		  __wrap_bgp_zebra_send_capabilities(bgp, false), BGP_GR_FAILURE);
	probe_due("a message that fails", "what zebra was told", bgp->present_zebra_gr_state,
		  ZEBRA_GR_DISABLE);
	probe_gr_message_answers(BGP_GR_SUCCESS, true);
	probe_due("a message that enables", "the answer",
		  __wrap_bgp_zebra_send_capabilities(bgp, false), BGP_GR_SUCCESS);
	probe_due("a message that enables", "what zebra was told", bgp->present_zebra_gr_state,
		  ZEBRA_GR_ENABLE);
	probe_due("a message that disables", "the answer",
		  __wrap_bgp_zebra_send_capabilities(bgp, true), BGP_GR_SUCCESS);
	probe_due("a message that disables", "what zebra was told", bgp->present_zebra_gr_state,
		  ZEBRA_GR_DISABLE);
	probe_gr_message_answers(BGP_GR_SUCCESS, false);
	probe_due("a message that does not write down", "the answer",
		  __wrap_bgp_zebra_send_capabilities(bgp, false), BGP_GR_SUCCESS);
	probe_due("a message that does not write down", "what zebra was told",
		  bgp->present_zebra_gr_state, ZEBRA_GR_DISABLE);
	probe_clear_answers(BGP_ERR_SOFT_RECONFIG_UNCONFIGURED);
	probe_due("a clear that fails", "the answer",
		  __wrap_peer_clear_soft(peers[0], AFI_IP, SAFI_UNICAST, BGP_CLEAR_SOFT_IN),
		  (uint64_t)BGP_ERR_SOFT_RECONFIG_UNCONFIGURED);
	probe_clear_answers(0);
	probe_due("a clear that succeeds", "the answer",
		  __wrap_peer_clear_soft(peers[0], AFI_IP, SAFI_UNICAST, BGP_CLEAR_SOFT_IN), 0);
	probe_notification_answers(true);
	probe_due("a notification that is told to answer true", "the answer",
		  __wrap_peer_notify_config_change(peers[0]->connection), true);
	probe_notification_answers(false);
	probe_due("a notification that is told to answer false", "the answer",
		  __wrap_peer_notify_config_change(peers[0]->connection), false);
	armed = false;

	/*
	 * Four lines in ONE session: the first enters the instance of VRF
	 * RED, the second sets a flag there and runs the best paths of that
	 * instance, the third and the fourth are refused with a text each.
	 * Were the lines given in sessions of their own, none behind the
	 * first would be in RED.
	 */
	probe_call("four commands in one session");
	{
		static const char *const lines[] = { "router bgp 65001 vrf RED",
						     "bgp always-compare-med", "bgp cluster-id +1",
						     "no bgp router-id 9.9.9.9" };
		struct bgp *red = bgp_lookup_by_name("RED");
		uint64_t red_kept = red->flags;
		uint64_t def_kept = bgp->flags;
		int results[4] = { -1, -1, -1, -1 };

		UNSET_FLAG(red->flags, BGP_FLAG_ALWAYS_COMPARE_MED);
		UNSET_FLAG(bgp->flags, BGP_FLAG_ALWAYS_COMPARE_MED);
		probe_due("after it", "the result of the last line",
			  probe_session(NULL, lines, 4, results), CMD_WARNING_CONFIG_FAILED);
		probe_due("after it", "the result of the first line", results[0], CMD_SUCCESS);
		probe_due("after it", "the result of the second line", results[1], CMD_SUCCESS);
		probe_due("after it", "the result of the third line", results[2],
			  CMD_WARNING_CONFIG_FAILED);
		probe_due("after it", "the result of the fourth line", results[3],
			  CMD_WARNING_CONFIG_FAILED);
		probe_due("after it", "the node of the session", probe_node(), BGP_NODE);
		probe_due("after it", "the flag of VRF RED",
			  CHECK_FLAG(red->flags, BGP_FLAG_ALWAYS_COMPARE_MED),
			  BGP_FLAG_ALWAYS_COMPARE_MED);
		probe_due("after it", "the flag of the default instance",
			  CHECK_FLAG(bgp->flags, BGP_FLAG_ALWAYS_COMPARE_MED), 0);
		probe_due("after it", "the number of best path runs", probe_best_path_runs(), 1);
		probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(),
			  1);
		probe_due("in the log", "the record missing", probe_logged(0) == NULL, false);
		if (probe_logged(0)) {
			probe_due("in the log", "another function than the best path run",
				  strcmp(probe_logged(0)->callee,
					 "bgp_recalculate_all_bestpaths") != 0,
				  false);
			if (!strcmp(probe_logged(0)->callee, "bgp_recalculate_all_bestpaths"))
				probe_due("in the log", "another instance than VRF RED",
					  probe_logged(0)->bgp != red, false);
		}
		/* the texts of two lines, one behind the other */
		probe_due("after it", "what the commands printed being another",
			  strcmp(probe_answer(), "% Malformed bgp cluster identifier\n"
						 "% BGP router-id doesn't match\n") != 0,
			  false);
		red->flags = red_kept;
		bgp->flags = def_kept;
	}
	probe_due("after one command", "the result",
		  probe_command("router bgp 65001", "address-family ipv4 unicast"), CMD_SUCCESS);
	probe_due("after one command", "the node of the session", probe_node(), BGP_IPV4_NODE);
	probe_due("after one command", "the number of calls of all stand-ins", probe_calls_total(),
		  0);

	/* the walk refreshes the graceful restart flags of the peers for real */
	for (i = 0; i < 2; i++) {
		peers[i]->flags = saved[i].flags;
		peers[i]->sflags = saved[i].sflags;
		peers[i]->peer_gr_new_status_flag = saved[i].peer_gr_new_status_flag;
		peers[i]->last_reset = saved[i].last_reset;
	}
	bgp->default_local_pref = kept_pref;
	bgp->present_zebra_gr_state = kept_told;
	probe_end_case("the frame for further groups", "a clear and the message to zebra");
}

/*
 * The calls of the best path run and of the message to zebra, as due. want
 * comes from the state taken before the command ran, its VRF included.
 */
static void calls_due(const struct bgp *bgp, int runs, int messages, const struct state *want)
{
	int i;

	due("after it", "the number of best path runs", recalc.calls, runs);
	for (i = 0; i < recalc.calls && i < CALLS_MAX; i++) {
		due("at the best path run", "another instance", recalc.bgp[i] != bgp, false);
		state_due("at the best path run", &recalc.state[i], want);
	}
	due("after it", "the number of messages to zebra", zebra.calls, messages);
	/* no stand-in of the program was called besides the ones a case names */
	due("after it", "the number of calls of all stand-ins", calls_total,
	    recalc.calls + zebra.calls + notify.calls);
	for (i = 0; i < zebra.calls && i < CALLS_MAX; i++) {
		due("at the message to zebra", "another instance", zebra.bgp[i] != bgp, false);
		due("at the message to zebra", "the VRF of the message", zebra.vrf_id[i],
		    want->vrf_id);
		state_due("at the message to zebra", &zebra.state[i], want);
	}
}

/* The state every case starts from: all of it clear, or all of it set. */
static struct state start_state(const struct bgp *bgp, bool set)
{
	struct state state = state_of(bgp);

	if (set) {
		state.flags |= PROBED_FLAGS;
		state.min_holdtime = 30;
		state.fast_convergence = true;
		state.rib_stale_time = 120;
		state.reject_as_sets = true;
	} else {
		state.flags &= ~PROBED_FLAGS;
		state.min_holdtime = 0;
		state.fast_convergence = false;
		state.rib_stale_time = BGP_DEFAULT_RIB_STALE_TIME;
		state.reject_as_sets = false;
	}
	return state;
}

/*
 * A command that walks no peer, and what is due for it. The best path
 * runs are per starting state (all clear, all set) and per call (first,
 * second).
 */
struct command {
	const char *line;
	/* flags of the instance the command sets and clears */
	uint64_t sets;
	uint64_t clears;
	/* the fields the command stores, NULL: none */
	void (*stores)(struct state *state);
	int runs[2][2];
	/* messages to zebra per call */
	int messages;
};

static void stores_fast_convergence(struct state *state)
{
	state->fast_convergence = true;
}

static void stores_no_fast_convergence(struct state *state)
{
	state->fast_convergence = false;
}

static void stores_no_min_holdtime(struct state *state)
{
	state->min_holdtime = 0;
}

static void stores_default_rib_stale_time(struct state *state)
{
	state->rib_stale_time = 500;
}

static void stores_min_holdtime_45(struct state *state)
{
	state->min_holdtime = 45;
}

static void stores_min_holdtime_65535(struct state *state)
{
	state->min_holdtime = 65535;
}

static void stores_rib_stale_time_600(struct state *state)
{
	state->rib_stale_time = 600;
}

#define ONCE_EACH { { 1, 1 }, { 1, 1 } }

static const struct command commands[] = {
	/* a flag, no call */
	{ .line = "bgp default show-hostname", .sets = BGP_FLAG_SHOW_HOSTNAME },
	{ .line = "no bgp default show-hostname", .clears = BGP_FLAG_SHOW_HOSTNAME },
	{ .line = "bgp default show-nexthop-hostname", .sets = BGP_FLAG_SHOW_NEXTHOP_HOSTNAME },
	{ .line = "no bgp default show-nexthop-hostname",
	  .clears = BGP_FLAG_SHOW_NEXTHOP_HOSTNAME },
	{ .line = "bgp ebgp-requires-policy", .sets = BGP_FLAG_EBGP_REQUIRES_POLICY },
	{ .line = "no bgp ebgp-requires-policy", .clears = BGP_FLAG_EBGP_REQUIRES_POLICY },
	/* the flag says "no": the command clears it */
	{ .line = "bgp fast-external-failover", .clears = BGP_FLAG_NO_FAST_EXT_FAILOVER },
	{ .line = "no bgp fast-external-failover", .sets = BGP_FLAG_NO_FAST_EXT_FAILOVER },
	{ .line = "bgp graceful-restart disable-eor", .sets = BGP_FLAG_GR_DISABLE_EOR },
	{ .line = "no bgp graceful-restart disable-eor", .clears = BGP_FLAG_GR_DISABLE_EOR },
	{ .line = "bgp log-neighbor-changes", .sets = BGP_FLAG_LOG_NEIGHBOR_CHANGES },
	{ .line = "no bgp log-neighbor-changes", .clears = BGP_FLAG_LOG_NEIGHBOR_CHANGES },

	/* a flag, then one best path run, whether the flag changed or not */
	{ .line = "bgp always-compare-med", .sets = BGP_FLAG_ALWAYS_COMPARE_MED, .runs = ONCE_EACH },
	{ .line = "no bgp always-compare-med",
	  .clears = BGP_FLAG_ALWAYS_COMPARE_MED,
	  .runs = ONCE_EACH },
	{ .line = "bgp bestpath as-path confed", .sets = BGP_FLAG_ASPATH_CONFED, .runs = ONCE_EACH },
	{ .line = "no bgp bestpath as-path confed",
	  .clears = BGP_FLAG_ASPATH_CONFED,
	  .runs = ONCE_EACH },
	{ .line = "bgp bestpath as-path ignore", .sets = BGP_FLAG_ASPATH_IGNORE, .runs = ONCE_EACH },
	{ .line = "no bgp bestpath as-path ignore",
	  .clears = BGP_FLAG_ASPATH_IGNORE,
	  .runs = ONCE_EACH },
	{ .line = "bgp bestpath compare-routerid",
	  .sets = BGP_FLAG_COMPARE_ROUTER_ID,
	  .runs = ONCE_EACH },
	{ .line = "no bgp bestpath compare-routerid",
	  .clears = BGP_FLAG_COMPARE_ROUTER_ID,
	  .runs = ONCE_EACH },
	{ .line = "bgp bestpath peer-type multipath-relax",
	  .sets = BGP_FLAG_PEERTYPE_MULTIPATH_RELAX,
	  .runs = ONCE_EACH },
	{ .line = "no bgp bestpath peer-type multipath-relax",
	  .clears = BGP_FLAG_PEERTYPE_MULTIPATH_RELAX,
	  .runs = ONCE_EACH },
	/* both flags go, whichever keyword is given */
	{ .line = "no bgp bestpath as-path multipath-relax",
	  .clears = BGP_FLAG_ASPATH_MULTIPATH_RELAX | BGP_FLAG_MULTIPATH_RELAX_AS_SET,
	  .runs = ONCE_EACH },
	{ .line = "no bgp bestpath as-path multipath-relax as-set",
	  .clears = BGP_FLAG_ASPATH_MULTIPATH_RELAX | BGP_FLAG_MULTIPATH_RELAX_AS_SET,
	  .runs = ONCE_EACH },
	{ .line = "no bgp bestpath as-path multipath-relax no-as-set",
	  .clears = BGP_FLAG_ASPATH_MULTIPATH_RELAX | BGP_FLAG_MULTIPATH_RELAX_AS_SET,
	  .runs = ONCE_EACH },

	/* a flag, and one best path run only when the flag was clear */
	{ .line = "bgp deterministic-med",
	  .sets = BGP_FLAG_DETERMINISTIC_MED,
	  .runs = { { 1, 0 }, { 0, 0 } } },

	/* a field, no call */
	{ .line = "bgp fast-convergence", .stores = stores_fast_convergence },
	{ .line = "no bgp fast-convergence", .stores = stores_no_fast_convergence },
	{ .line = "no bgp minimum-holdtime", .stores = stores_no_min_holdtime },
	{ .line = "no bgp minimum-holdtime 99", .stores = stores_no_min_holdtime },

	/* the field takes the number of the command, no call */
	{ .line = "bgp minimum-holdtime 45", .stores = stores_min_holdtime_45 },
	{ .line = "bgp minimum-holdtime 65535", .stores = stores_min_holdtime_65535 },

	/*
	 * one flag goes on and the other is as the keyword says, then one
	 * best path run, whether a flag changed or not
	 */
	{ .line = "bgp bestpath as-path multipath-relax",
	  .sets = BGP_FLAG_ASPATH_MULTIPATH_RELAX,
	  .clears = BGP_FLAG_MULTIPATH_RELAX_AS_SET,
	  .runs = ONCE_EACH },
	{ .line = "bgp bestpath as-path multipath-relax as-set",
	  .sets = BGP_FLAG_ASPATH_MULTIPATH_RELAX | BGP_FLAG_MULTIPATH_RELAX_AS_SET,
	  .runs = ONCE_EACH },
	{ .line = "bgp bestpath as-path multipath-relax no-as-set",
	  .sets = BGP_FLAG_ASPATH_MULTIPATH_RELAX,
	  .clears = BGP_FLAG_MULTIPATH_RELAX_AS_SET,
	  .runs = ONCE_EACH },
};

/* The default timer, then one message to zebra, whatever the timer was. */
static const struct command rib_stale_time = {
	.line = "no bgp graceful-restart rib-stale-time",
	.stores = stores_default_rib_stale_time,
	.messages = 1,
};

static const struct command rib_stale_time_number = {
	.line = "no bgp graceful-restart rib-stale-time 120",
	.stores = stores_default_rib_stale_time,
	.messages = 1,
};

/* The timer of the command, then one message to zebra with it. */
static const struct command rib_stale_time_set = {
	.line = "bgp graceful-restart rib-stale-time 600",
	.stores = stores_rib_stale_time_600,
	.messages = 1,
};

/* The three commands of the timer, each with both answers of zebra. */
static const struct command *const rib_stale_time_commands[] = {
	&rib_stale_time,
	&rib_stale_time_number,
	&rib_stale_time_set,
};

static void stores_reject_as_sets(struct state *state)
{
	state->reject_as_sets = true;
}

static void stores_no_reject_as_sets(struct state *state)
{
	state->reject_as_sets = false;
}

/* In an instance without peers: the value, and nobody to notify. */
static const struct command reject_as_sets_alone[] = {
	{ .line = "bgp reject-as-sets", .stores = stores_reject_as_sets },
	{ .line = "no bgp reject-as-sets", .stores = stores_no_reject_as_sets },
};

/*
 * One command from one starting state, given twice in the instance bgp
 * that `enter` enters. ret is the result due for both calls.
 */
static void command_case(struct bgp *bgp, const char *enter, const struct command *command,
			 bool set, int ret, const char *name)
{
	static const char *const calls[] = { "first call", "second call" };
	struct state start = start_state(bgp, set);
	struct state kept = state_of(bgp);
	struct state want = start;
	struct state got;
	int call;

	want.flags |= command->sets;
	want.flags &= ~command->clears;
	if (command->stores)
		command->stores(&want);

	state_to(bgp, &start);
	for (call = 0; call < 2; call++) {
		case_call = calls[call];
		due("after it", "the result", probe(enter, command->line), ret);
		got = state_of(bgp);
		state_due("after it", &got, &want);
		calls_due(bgp, command->runs[set][call], command->messages, &want);
		due("after it", "the number of notifications", notify.calls, 0);
	}
	state_to(bgp, &kept);
	end_case(name ? name : command->line, set ? "all set" : "all clear");
}

/*
 * The command outside an instance: it has no object, warns and does
 * nothing. The state of the default instance is compared.
 */
static void no_instance_case(struct bgp *bgp, const char *line)
{
	static const char *const calls[] = { "first call", "second call" };
	struct state start = start_state(bgp, true);
	struct state kept = state_of(bgp);
	struct state got;
	int call;

	state_to(bgp, &start);
	for (call = 0; call < 2; call++) {
		case_call = calls[call];
		due("after it", "the result", probe(NULL, line), CMD_WARNING);
		got = state_of(bgp);
		state_due("after it", &got, &start);
		calls_due(bgp, 0, 0, &start);
		due("after it", "the number of notifications", notify.calls, 0);
	}
	state_to(bgp, &kept);
	end_case(line, "no instance");
}

/*
 * `no bgp deterministic-med`. While a peer of the instance sends the best
 * path per AS in an address family and the flag is set: refused, the flag
 * stays and no best path runs. Else the flag goes, with one best path run
 * when it was set and none when it was not.
 *
 * The peer that sends it is the second of the list, in the address family
 * IPv6 unicast, so the first peer and the first address family do not
 * answer the question. The text of the refusal is not seen here, the
 * recorded table deterministic_med_addpath holds it.
 */
static void no_deterministic_med_case(struct bgp *bgp, const char *enter, bool set, bool in_use,
				      const char *name)
{
	static const char *const calls[] = { "first call", "second call" };
	struct state start = start_state(bgp, set);
	struct state kept = state_of(bgp);
	struct state want = start;
	struct state got;
	enum bgp_addpath_strat saved = BGP_ADDPATH_NONE;
	bool refused = set && in_use;
	int call;

	if (!refused)
		want.flags &= ~BGP_FLAG_DETERMINISTIC_MED;

	state_to(bgp, &start);
	if (in_use) {
		saved = peers[1]->addpath_type[AFI_IP6][SAFI_UNICAST];
		peers[1]->addpath_type[AFI_IP6][SAFI_UNICAST] = BGP_ADDPATH_BEST_PER_AS;
	}
	for (call = 0; call < 2; call++) {
		case_call = calls[call];
		due("after it", "the result", probe(enter, "no bgp deterministic-med"),
		    refused ? CMD_WARNING_CONFIG_FAILED : CMD_SUCCESS);
		got = state_of(bgp);
		state_due("after it", &got, &want);
		calls_due(bgp, set && !in_use && call == 0, 0, &want);
		due("after it", "the number of notifications", notify.calls, 0);
	}
	if (in_use)
		peers[1]->addpath_type[AFI_IP6][SAFI_UNICAST] = saved;
	state_to(bgp, &kept);
	end_case(name, set ? "all set" : "all clear");
}

/*
 * `bgp reject-as-sets` and its `no` form: the value, then every peer of
 * the instance in the order of its list gets the reset cause and the
 * notification, whether the value changed or not and whatever the
 * notification of the peer before answered.
 *
 * Peers that never had a session: the cause is the reset cause of the
 * peer. Peers that had one: the first is in Established and takes the
 * cause as its reset cause once per session, so the second call leaves
 * it alone. The second is down and takes the cause as its reset cause
 * while down, with the time of it. The stand-in answers true for the peer
 * in Established, as the function does.
 *
 * Before each of the two calls both cause fields and the time are set to
 * values no command writes, so each call shows its own writes.
 */
static void reject_as_sets_case(struct bgp *bgp, const char *line, bool value, bool set,
				bool had_session, const char *name)
{
	static const char *const calls[] = { "first call", "second call" };
	static const char *const at[] = { "at the first notification",
					  "at the second notification" };
	const struct cause before = { CAUSE_BEFORE, CAUSE_BEFORE, 0 };
	/* [had a session][call][peer]: the causes after the peer's turn */
	const struct cause after[2][2][2] = {
		{
			{ { PEER_DOWN_AS_SETS_REJECT, CAUSE_BEFORE, 0 },
			  { PEER_DOWN_AS_SETS_REJECT, CAUSE_BEFORE, 0 } },
			{ { PEER_DOWN_AS_SETS_REJECT, CAUSE_BEFORE, 0 },
			  { PEER_DOWN_AS_SETS_REJECT, CAUSE_BEFORE, 0 } },
		},
		{
			{ { PEER_DOWN_AS_SETS_REJECT, CAUSE_BEFORE, 1 },
			  { CAUSE_BEFORE, PEER_DOWN_AS_SETS_REJECT, 0, true } },
			{ { CAUSE_BEFORE, CAUSE_BEFORE, 1 },
			  { CAUSE_BEFORE, PEER_DOWN_AS_SETS_REJECT, 0, true } },
		},
	};
	/* [call][peer]: the causes before the peer's turn */
	struct cause ahead[2][2] = { { before, before }, { before, before } };
	struct state start = start_state(bgp, set);
	struct state kept = state_of(bgp);
	struct state want = start;
	struct state got;
	struct peer saved[2] = { *peers[0], *peers[1] };
	enum bgp_fsm_status status = peers[0]->connection->status;
	struct cause cause;
	int call, i;

	/* the first peer keeps the session count of its cause over the calls */
	ahead[1][0].reset_established = after[had_session][0][0].reset_established;
	want.reject_as_sets = value;

	state_to(bgp, &start);
	for (i = 0; i < 2; i++) {
		peers[i]->established = had_session;
		peers[i]->reset_established = 0;
	}
	if (had_session)
		peers[0]->connection->status = Established;
	notify.answer[0] = had_session;
	notify.answer[1] = false;

	for (call = 0; call < 2; call++) {
		case_call = calls[call];
		for (i = 0; i < 2; i++) {
			peers[i]->last_reset = CAUSE_BEFORE;
			peers[i]->down_last_reset = CAUSE_BEFORE;
			peers[i]->down_resettime = TIME_BEFORE;
		}
		due("after it", "the result", probe("router bgp 65001", line), CMD_SUCCESS);
		got = state_of(bgp);
		state_due("after it", &got, &want);
		calls_due(bgp, 0, 0, &want);
		due("after it", "the number of notifications", notify.calls, 2);
		for (i = 0; i < notify.calls && i < 2; i++) {
			due(at[i], "another session", notify.connection[i] != saved[i].connection,
			    false);
			state_due(at[i], &notify.state[i], &want);
			cause_due(at[i], &notify.cause[i][0], &after[had_session][call][0]);
			cause_due(at[i], &notify.cause[i][1],
				  i ? &after[had_session][call][1] : &ahead[call][1]);
		}
		for (i = 0; i < 2; i++) {
			due("after it", "the session of a peer being another",
			    peers[i]->connection != saved[i].connection, false);
			cause = cause_of(peers[i]);
			cause_due("after it", &cause, &after[had_session][call][i]);
		}
	}

	for (i = 0; i < 2; i++)
		peers[i]->connection = saved[i].connection;
	peers[0]->connection->status = status;
	for (i = 0; i < 2; i++) {
		peers[i]->established = saved[i].established;
		peers[i]->last_reset = saved[i].last_reset;
		peers[i]->down_last_reset = saved[i].down_last_reset;
		peers[i]->reset_established = saved[i].reset_established;
		peers[i]->down_resettime = saved[i].down_resettime;
	}
	state_to(bgp, &kept);
	end_case(name, set ? "all set" : "all clear");
}

/*
 * The commands that end with a soft clear hand the clear the NAME of
 * their instance, and the clear looks the instance up again. The lookup
 * passes over an instance that carries the mark of one that EVPN made
 * itself. `router bgp` takes the mark away when a session enters, so the
 * case puts it back behind the entry.
 *
 * Two views of the case's own, each with one external peer that is
 * activated in IPv4 unicast alone: the session is in the view MARKED.
 * - alone: the lookup finds no instance of that name. The command stores
 *   its value in MARKED, clears no peer, says so once per address family
 *   (36 lines) and succeeds.
 * - a twin: MARKED has the name of the view VISIBLE for the command. The
 *   command stores its value in MARKED and clears the peer of VISIBLE.
 */
struct named_clear_command {
	const char *line;
	enum bgp_clear_type stype;
	/* a call of a stand-in in front of the clear (the announcement) */
	int calls_before;
	uint64_t value_after;
};

/*
 * What the commands of the case store, as one number each. The cluster-id
 * in host order, with the mark of a configured one above it: none and a
 * configured one of all zero are two states.
 */
static uint64_t named_clear_value(const struct bgp *bgp, size_t pair)
{
	switch (pair) {
	case 0:
		return ((uint64_t)!!CHECK_FLAG(bgp->config, BGP_CONFIG_CLUSTER_ID) << 32) |
		       ntohl(bgp->cluster_id.s_addr);
	case 1:
		return !!CHECK_FLAG(bgp->flags, BGP_FLAG_NO_CLIENT_TO_CLIENT);
	case 2:
		return bgp->default_local_pref;
	case 3:
		return !!CHECK_FLAG(bgp->flags, BGP_FLAG_DISABLE_NH_CONNECTED_CHK);
	default:
		return !!CHECK_FLAG(bgp->flags, BGP_FLAG_RR_ALLOW_OUTBOUND_POLICY);
	}
}

struct named_clear_step {
	struct bgp *marked;
	char *name;
};

static void named_clear_mark(void *arg)
{
	struct named_clear_step *step = arg;

	SET_FLAG(step->marked->vrf_flags, BGP_VRF_AUTO);
	if (step->name)
		step->marked->name = step->name;
}

static void frame_named_clear_case(void)
{
	/* in pairs: the command that sets and the one that removes */
	static const struct named_clear_command lines[] = {
		{ "bgp cluster-id 10.0.0.1", BGP_CLEAR_SOFT_OUT, 0,
		  (UINT64_C(1) << 32) | 0x0a000001 },
		{ "no bgp cluster-id", BGP_CLEAR_SOFT_OUT, 0, 0 },
		{ "no bgp client-to-client reflection", BGP_CLEAR_SOFT_OUT, 0, 1 },
		{ "bgp client-to-client reflection", BGP_CLEAR_SOFT_OUT, 0, 0 },
		{ "bgp default local-preference 200", BGP_CLEAR_SOFT_IN, 0, 200 },
		{ "no bgp default local-preference", BGP_CLEAR_SOFT_IN, 0, 100 },
		{ "bgp disable-ebgp-connected-route-check", BGP_CLEAR_SOFT_IN, 0, 1 },
		{ "no bgp disable-ebgp-connected-route-check", BGP_CLEAR_SOFT_IN, 0, 0 },
		{ "bgp route-reflector allow-outbound-policy", BGP_CLEAR_SOFT_OUT, 1, 1 },
		{ "no bgp route-reflector allow-outbound-policy", BGP_CLEAR_SOFT_OUT, 1, 0 },
	};
	static const char *const starts[] = { "no other instance of its name",
					      "another instance of its name" };
	static const char enter[] = "router bgp 65022 view MARKED";
	/* 36 address families, one line each */
	static const char not_found[] = "Can't find BGP instance MARKED\n";
	char none[36 * sizeof(not_found)];
	struct bgp *marked, *visible;
	struct peer *marked_peer, *visible_peer;
	/* the two names as the case found them: the pointers and, apart from them, the bytes */
	char *kept_name, *visible_name;
	char kept_bytes[16], visible_bytes[16];
	char name[128];
	size_t i, twin;
	int n;

	assert(probe_setup(NULL, "router bgp 65020 view VISIBLE") == CMD_SUCCESS);
	assert(probe_setup("router bgp 65020 view VISIBLE",
			   "neighbor 192.0.2.20 remote-as 65021") == CMD_SUCCESS);
	assert(probe_setup(NULL, enter) == CMD_SUCCESS);
	assert(probe_setup(enter, "neighbor 192.0.2.22 remote-as 65023") == CMD_SUCCESS);
	visible = bgp_lookup_by_name("VISIBLE");
	marked = bgp_lookup_by_name("MARKED");
	assert(visible && marked && visible != marked);
	assert(listcount(visible->peer) == 1 && listcount(marked->peer) == 1);
	visible_peer = listgetdata(listhead(visible->peer));
	marked_peer = listgetdata(listhead(marked->peer));
	kept_name = marked->name;
	visible_name = visible->name;
	assert(strlcpy(kept_bytes, kept_name, sizeof(kept_bytes)) < sizeof(kept_bytes));
	assert(strlcpy(visible_bytes, visible_name, sizeof(visible_bytes)) < sizeof(visible_bytes));
	none[0] = '\0';
	for (n = 0; n < 36; n++)
		strlcat(none, not_found, sizeof(none));

	for (twin = 0; twin < 2; twin++)
		for (i = 0; i < array_size(lines); i++) {
			struct named_clear_step step = { .marked = marked,
							 .name = twin ? visible_name : NULL };
			uint64_t visible_before = named_clear_value(visible, i / 2);
			int clears = twin ? 1 : 0;

			probe_clear_answers(0);
			probe_after_enter(named_clear_mark, &step);
			probe_call("after it");
			probe_due("after it", "the result", probe_command(enter, lines[i].line),
				  CMD_SUCCESS);
			/*
			 * what the command left of the mark and of the name,
			 * then the instance as `router bgp` leaves it, for the
			 * next entry
			 */
			probe_due("after it", "the mark of an instance that EVPN made",
				  !!CHECK_FLAG(marked->vrf_flags, BGP_VRF_AUTO), true);
			probe_due("after it", "the name of the instance being another pointer",
				  marked->name != (twin ? visible_name : kept_name), false);
			probe_due("after it",
				  "the name of the other instance being another pointer",
				  visible->name != visible_name, false);
			/* the bytes of both names, read where they were before the command */
			probe_due("after it",
				  "the bytes of the name of the instance of the session",
				  strcmp(kept_name, kept_bytes) != 0, false);
			probe_due("after it", "the bytes of the name of the other instance",
				  strcmp(visible_name, visible_bytes) != 0, false);
			UNSET_FLAG(marked->vrf_flags, BGP_VRF_AUTO);
			marked->name = kept_name;
			visible->name = visible_name;
			/* the bytes that were there, the end included, and no more */
			memcpy(kept_name, kept_bytes, strlen(kept_bytes) + 1);
			memcpy(visible_name, visible_bytes, strlen(visible_bytes) + 1);

			probe_due("after it", "the value of the instance of the session",
				  named_clear_value(marked, i / 2), lines[i].value_after);
			probe_due("after it", "the value of the other instance",
				  named_clear_value(visible, i / 2), visible_before);
			probe_due("after it", "the number of clears", probe_clears(), clears);
			probe_due("after it", "the number of calls of all stand-ins",
				  probe_calls_total(), clears + lines[i].calls_before);
			/*
			 * The calls in their order, each record only when it is
			 * there: the announcement to the clients of a route
			 * reflector for the instance of the SESSION, and behind
			 * it the one clear that is due, of the peer of the
			 * other instance.
			 */
			if (lines[i].calls_before) {
				const struct probe_logged *call = probe_logged(0);

				probe_due("in the log", "the record of the first call missing",
					  call == NULL, false);
				if (call) {
					probe_due("at the first call",
						  "another callee than the announcement",
						  strcmp(call->callee,
							 "update_group_announce_rrclients") != 0,
						  false);
					if (!strcmp(call->callee,
						    "update_group_announce_rrclients"))
						probe_due("at the first call",
							  "another instance than the one of the session",
							  call->bgp != marked, false);
				}
			}
			if (clears) {
				const struct probe_logged *record =
					probe_logged(lines[i].calls_before);
				const struct probe_clear *call = probe_clears() ? probe_clear(0)
										: NULL;

				probe_due("in the log", "the record of the clear missing",
					  record == NULL, false);
				if (record) {
					probe_due("in the log",
						  "another callee than the clear behind the calls before it",
						  strcmp(record->callee, "peer_clear_soft") != 0,
						  false);
					/* the instance of a record of another function is not the clear's */
					if (!strcmp(record->callee, "peer_clear_soft"))
						probe_due("in the log",
							  "the clear for another instance than the other one",
							  record->bgp != visible, false);
				}
				probe_due("at the clear", "the record missing", call == NULL,
					  false);
				if (call) {
					probe_due("at the clear",
						  "a peer of the instance of the session",
						  call->peer == marked_peer, false);
					probe_due("at the clear",
						  "another peer than the one of the other instance",
						  call->peer != visible_peer, false);
					probe_due("at the clear", "the address family",
						  call->afi == AFI_IP && call->safi == SAFI_UNICAST,
						  true);
					probe_due("at the clear", "the kind of clear", call->stype,
						  lines[i].stype);
				}
			}
			probe_due("after it", "what the command printed being another",
				  strcmp(probe_answer(), twin ? "" : none) != 0, false);
			snprintfrr(name, sizeof(name), "the instance of the clear, %s",
				   lines[i].line);
			probe_end_case(name, starts[twin]);
		}

	assert(probe_setup(NULL, "no router bgp 65020 view VISIBLE") == CMD_SUCCESS);
	assert(probe_setup(NULL, "no router bgp 65022 view MARKED") == CMD_SUCCESS);
	assert(!bgp_lookup_by_name("VISIBLE") && !bgp_lookup_by_name("MARKED"));
}

/* The instances and the peers the cases work on, made by their commands. */
static void configure(void)
{
	static const char *const lines[] = {
		"router bgp 65001",
		"neighbor 192.0.2.2 remote-as 65002",
		"neighbor 192.0.2.3 remote-as 65002",
		"router bgp 65001 vrf RED",
	};
	struct vty *vty = vty_new();
	size_t i;

	vty->type = VTY_TERM;
	vty->node = CONFIG_NODE;
	for (i = 0; i < array_size(lines); i++) {
		if (execute(vty, lines[i]) == CMD_SUCCESS)
			continue;
		printf("%s: no success\n", lines[i]);
		exit(2);
	}
	vty_close(vty);
}

int main(void)
{
	static const int answers[] = { BGP_GR_SUCCESS, BGP_GR_FAILURE };
	/* every command runs in both: the session enters the one it names */
	static const struct {
		const char *enter;
		const char *suffix;
	} instances[] = {
		{ "router bgp 65001", "" },
		{ "router bgp 65001 vrf RED", ", vrf RED" },
	};
	struct bgp *bgps[2];
	struct bgp *bgp, *red;
	struct listnode *node;
	struct peer *peer;
	char name[160];
	size_t i, in, c;
	int set, n = 0;

	cli_process_startup();
	configure();

	bgp = bgp_get_default();
	red = bgp_lookup_by_name("RED");
	assert(bgp && red && bgp != red);
	assert(bgp->vrf_id != red->vrf_id);
	bgps[0] = bgp;
	bgps[1] = red;
	for (ALL_LIST_ELEMENTS_RO(bgp->peer, node, peer)) {
		assert(n < 2);
		peers[n++] = peer;
	}
	assert(n == 2);
	assert(list_isempty(red->peer));

	for (in = 0; in < array_size(instances); in++)
		for (i = 0; i < array_size(commands); i++)
			for (set = 0; set < 2; set++) {
				snprintfrr(name, sizeof(name), "%s%s", commands[i].line,
					   instances[in].suffix);
				command_case(bgps[in], instances[in].enter, &commands[i], set,
					     CMD_SUCCESS, name);
			}

	/* the result is the answer of zebra, the timer is stored either way */
	for (i = 0; i < array_size(answers); i++) {
		const char *zebra_says = answers[i] ? ", zebra fails" : ", zebra takes it";
		int ret = answers[i] ? CMD_WARNING : CMD_SUCCESS;

		zebra.answer = answers[i];
		for (set = 0; set < 2; set++)
			for (in = 0; in < array_size(instances); in++)
				for (c = 0; c < array_size(rib_stale_time_commands); c++) {
					snprintfrr(name, sizeof(name), "%s%s%s",
						   rib_stale_time_commands[c]->line,
						   instances[in].suffix, zebra_says);
					command_case(bgps[in], instances[in].enter,
						     rib_stale_time_commands[c], set, ret, name);
				}
	}
	zebra.answer = BGP_GR_SUCCESS;
	no_instance_case(bgp, "no bgp graceful-restart rib-stale-time");
	no_instance_case(bgp, "bgp graceful-restart rib-stale-time 600");

	for (in = 0; in < array_size(instances); in++)
		for (set = 0; set < 2; set++) {
			snprintfrr(name, sizeof(name), "no bgp deterministic-med%s",
				   instances[in].suffix);
			no_deterministic_med_case(bgps[in], instances[in].enter, set, false, name);
		}
	for (set = 0; set < 2; set++)
		no_deterministic_med_case(bgp, instances[0].enter, set, true,
					  "no bgp deterministic-med, a peer sends the best path per AS");

	for (set = 0; set < 2; set++) {
		reject_as_sets_case(bgp, "bgp reject-as-sets", true, set, false,
				    "bgp reject-as-sets, peers without a session");
		reject_as_sets_case(bgp, "bgp reject-as-sets", true, set, true,
				    "bgp reject-as-sets, peers with a session");
		reject_as_sets_case(bgp, "no bgp reject-as-sets", false, set, false,
				    "no bgp reject-as-sets, peers without a session");
		reject_as_sets_case(bgp, "no bgp reject-as-sets", false, set, true,
				    "no bgp reject-as-sets, peers with a session");
	}
	for (i = 0; i < array_size(reject_as_sets_alone); i++)
		for (set = 0; set < 2; set++) {
			snprintfrr(name, sizeof(name), "%s, vrf RED without peers",
				   reject_as_sets_alone[i].line);
			command_case(red, instances[1].enter, &reject_as_sets_alone[i], set,
				     CMD_SUCCESS, name);
		}

	/* the cases of further groups of commands, each in a file of its own */
	frame_case(bgp);
	frame_clear_case(bgp);
	frame_named_clear_case();
	instance_cli_cases_identity(bgp, red);
	instance_cli_cases_restart_notes(bgp, red);
	instance_cli_cases_soft_clear(bgp, red);
	instance_cli_cases_graceful(bgp, red);
	instance_cli_cases_timers(bgp, red);
	instance_cli_cases_process(bgp, red);
	instance_cli_cases_lifecycle(bgp, red);

	cli_process_shutdown();
	return failed;
}
