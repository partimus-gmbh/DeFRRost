// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Cases of the call probe of the commands of a BGP instance
 * (test_bgp_instance_cli.c, whose frame test_bgp_instance_cli.h describes)
 * for the commands about the identity and the advertisement of an
 * instance: the removal of the router-id, the confederation, max-med, the
 * removal of the advertisement delay and enforce-first-as.
 *
 * Seven functions these commands call are replaced by stand-ins of this
 * file (the list test_bgp_instance_cli_wraps_identity in tests/bgpd/subdir.am):
 * bgp_router_id_static_set, bgp_confederation_id_set,
 * bgp_confederation_peers_add, bgp_confederation_peers_remove,
 * bgp_maxmed_update, bgp_start_routeadv and peer_on_policy_change. While a
 * command under test runs, a stand-in records the call in one list for all
 * seven, in the order of the calls: its arguments and the fields of
 * `struct state` AT THE CALL. It does nothing else, so what the function
 * would store is not stored. Outside of that it passes the call on.
 *
 * Every case gives its command twice and compares after each call: the
 * result code, the fields of `struct state` (the VRF of the instance, all
 * flags, the configured router-id, the confederation identifier and the
 * number of its members, the five fields of max-med and whether its timer
 * waits, the advertisement delay with its two marks, whether its timer
 * waits, and the hold of the updates to peers), the calls of this file's
 * stand-ins with their arguments and the state at each, the number of
 * cancelled timers and which timer it was, and that no other stand-in of
 * the program was called. What is due is typed here, command by command,
 * from what the commands did before any of them was touched. The instance
 * and the VRF that are due come from before the command.
 *
 * All of it holds for the inputs given here and for no others: the two
 * instances of the frame (the default one with two peers, the one of VRF
 * RED without peers), two starting states (every probed value clear, every
 * probed value set), and per command what its case says. The timers that
 * wait are timers of this file that never run.
 *
 * Not seen here: what a command prints, what the seven functions do when
 * they run, the order between a cancelled timer and a call other than by
 * the state at the call, a field outside `struct state`, and the commands
 * of this group that only write a flag or a field
 * (`advertisement-delay (1-3600)`, `use-underlays-nexthop-weight`,
 * `bgp labeled-unicast ...`, `bgp default-originate
 * set-only-unconditional`): their recorded tables hold them.
 */

#include <zebra.h>

#include "command.h"
#include "frrevent.h"
#include "linklist.h"
#include "printfrr.h"

#include "bgpd/bgpd.h"

#include "tests/bgpd/test_bgp_instance_cli.h"
#include "tests/bgpd/test_bgp_instance_cli_identity.h"

/* The most calls of this file's stand-ins that a command's record keeps. */
#define CALLS_MAX 128

/* The router-id of the starting state with every value set: 10.9.9.9. */
#define ROUTER_ID_SET htonl(0x0a090909)

/* What the commands of this file store in an instance, and its VRF. */
struct state {
	vrf_id_t vrf_id;
	uint64_t flags;
	in_addr_t router_id_static;
	as_t confed_id;
	int confed_peers;
	bool maxmed_admin;
	uint32_t maxmed_admin_value;
	uint32_t maxmed_onstartup;
	uint32_t maxmed_onstartup_value;
	uint8_t maxmed_onstartup_over;
	/* the timer of max-med on startup waits */
	bool maxmed_onstartup_timer;
	uint16_t adv_delay;
	bool adv_delay_started;
	bool adv_delay_over;
	/* the timer of the advertisement delay waits */
	bool adv_delay_timer;
	uint8_t peers_update_hold;
};

static struct state state_of(const struct bgp *bgp)
{
	struct state state = {
		.vrf_id = bgp->vrf_id,
		.flags = bgp->flags,
		.router_id_static = bgp->router_id_static.s_addr,
		.confed_id = bgp->confed_id,
		.confed_peers = bgp->confed_peers_cnt,
		.maxmed_admin = bgp->v_maxmed_admin,
		.maxmed_admin_value = bgp->maxmed_admin_value,
		.maxmed_onstartup = bgp->v_maxmed_onstartup,
		.maxmed_onstartup_value = bgp->maxmed_onstartup_value,
		.maxmed_onstartup_over = bgp->maxmed_onstartup_over,
		.maxmed_onstartup_timer = event_is_scheduled(bgp->t_maxmed_onstartup),
		.adv_delay = bgp->v_advertisement_delay,
		.adv_delay_started = bgp->advertisement_delay_started,
		.adv_delay_over = bgp->advertisement_delay_over,
		.adv_delay_timer = event_is_scheduled(bgp->t_advertisement_delay),
		.peers_update_hold = bgp->main_peers_update_hold,
	};

	return state;
}

/* A timer of a case waits for this, and is cancelled before it runs. */
static void timer_never(struct event *event)
{
}

/* Let the timer wait or not, without a stand-in recording it. */
static void timer_to(struct event **timer, bool waits)
{
	if (waits && !event_is_scheduled(*timer))
		event_add_timer(bm->master, timer_never, NULL, 3600, timer);
	else if (!waits)
		event_cancel(timer);
}

/*
 * No case gives an instance another VRF, identifier or number of members.
 * All three are written back all the same, so that a command that changed
 * one fails its own case and not the cases after it. The members themselves
 * are behind a stand-in and never change.
 */
static void state_to(struct bgp *bgp, const struct state *state)
{
	bgp->vrf_id = state->vrf_id;
	bgp->flags = state->flags;
	bgp->router_id_static.s_addr = state->router_id_static;
	bgp->confed_id = state->confed_id;
	bgp->confed_peers_cnt = state->confed_peers;
	bgp->v_maxmed_admin = state->maxmed_admin;
	bgp->maxmed_admin_value = state->maxmed_admin_value;
	bgp->v_maxmed_onstartup = state->maxmed_onstartup;
	bgp->maxmed_onstartup_value = state->maxmed_onstartup_value;
	bgp->maxmed_onstartup_over = state->maxmed_onstartup_over;
	timer_to(&bgp->t_maxmed_onstartup, state->maxmed_onstartup_timer);
	bgp->v_advertisement_delay = state->adv_delay;
	bgp->advertisement_delay_started = state->adv_delay_started;
	bgp->advertisement_delay_over = state->adv_delay_over;
	timer_to(&bgp->t_advertisement_delay, state->adv_delay_timer);
	bgp->main_peers_update_hold = state->peers_update_hold;
}

static void state_due(const char *when, const struct state *got, const struct state *want)
{
	probe_due(when, "the VRF", got->vrf_id, want->vrf_id);
	probe_due(when, "the flags", got->flags, want->flags);
	probe_due(when, "the configured router-id", got->router_id_static, want->router_id_static);
	probe_due(when, "the confederation identifier", got->confed_id, want->confed_id);
	probe_due(when, "the number of confederation members", got->confed_peers,
		  want->confed_peers);
	probe_due(when, "max-med administrative", got->maxmed_admin, want->maxmed_admin);
	probe_due(when, "the value of max-med administrative", got->maxmed_admin_value,
		  want->maxmed_admin_value);
	probe_due(when, "the time of max-med on startup", got->maxmed_onstartup,
		  want->maxmed_onstartup);
	probe_due(when, "the value of max-med on startup", got->maxmed_onstartup_value,
		  want->maxmed_onstartup_value);
	probe_due(when, "max-med on startup being over", got->maxmed_onstartup_over,
		  want->maxmed_onstartup_over);
	probe_due(when, "the timer of max-med on startup waiting", got->maxmed_onstartup_timer,
		  want->maxmed_onstartup_timer);
	probe_due(when, "the advertisement delay", got->adv_delay, want->adv_delay);
	probe_due(when, "the advertisement delay having started", got->adv_delay_started,
		  want->adv_delay_started);
	probe_due(when, "the advertisement delay being over", got->adv_delay_over,
		  want->adv_delay_over);
	probe_due(when, "the timer of the advertisement delay waiting", got->adv_delay_timer,
		  want->adv_delay_timer);
	probe_due(when, "the hold of the updates to peers", got->peers_update_hold,
		  want->peers_update_hold);
}

/* The state every case starts from: all of it clear, or all of it set. */
static struct state start_state(const struct bgp *bgp, bool set)
{
	struct state state = state_of(bgp);

	if (set) {
		state.flags |= BGP_FLAG_ENFORCE_FIRST_AS;
		state.router_id_static = ROUTER_ID_SET;
		state.maxmed_admin = true;
		state.maxmed_admin_value = 7;
		state.maxmed_onstartup = 300;
		state.maxmed_onstartup_value = 9;
		state.maxmed_onstartup_over = 1;
		state.adv_delay = 30;
		state.peers_update_hold = 1;
	} else {
		state.flags &= ~BGP_FLAG_ENFORCE_FIRST_AS;
		state.router_id_static = INADDR_ANY;
		state.maxmed_admin = false;
		state.maxmed_admin_value = BGP_MAXMED_VALUE_DEFAULT;
		state.maxmed_onstartup = BGP_MAXMED_ONSTARTUP_UNCONFIGURED;
		state.maxmed_onstartup_value = BGP_MAXMED_VALUE_DEFAULT;
		state.maxmed_onstartup_over = 0;
		state.adv_delay = BGP_ADVERTISEMENT_DELAY_DEFAULT;
		state.peers_update_hold = 0;
	}
	state.maxmed_onstartup_timer = false;
	state.adv_delay_started = false;
	state.adv_delay_over = false;
	state.adv_delay_timer = false;
	return state;
}

/* One call of a stand-in of this file: its arguments and the state then. */
struct call {
	const char *callee;
	struct bgp *bgp;
	struct state state;
	/* the arguments beyond the instance, as far as the function has them */
	struct peer *peer;
	afi_t afi;
	safi_t safi;
	int outbound;
	as_t as;
	char as_str[32];
	in_addr_t id;
};

/* The calls during the last command, in their order. */
static struct {
	int calls;
	struct call call[CALLS_MAX];
} rec;

static struct call *record(const char *callee, struct bgp *bgp, uintptr_t a0, uintptr_t a1,
			   uintptr_t a2, uintptr_t a3)
{
	static struct call beyond;
	struct call *call = rec.calls < CALLS_MAX ? &rec.call[rec.calls] : &beyond;

	memset(call, 0, sizeof(*call));
	call->callee = callee;
	call->bgp = bgp;
	call->state = state_of(bgp);
	rec.calls++;
	probe_note_call_args(callee, bgp, a0, a1, a2, a3, 0);
	return call;
}

void __wrap_bgp_router_id_static_set(struct bgp *bgp, struct in_addr id)
{
	if (!probe_running()) {
		__real_bgp_router_id_static_set(bgp, id);
		return;
	}
	record("bgp_router_id_static_set", bgp, id.s_addr, 0, 0, 0)->id = id.s_addr;
}

void __wrap_bgp_confederation_id_set(struct bgp *bgp, as_t as, const char *as_str)
{
	struct call *call;

	if (!probe_running()) {
		__real_bgp_confederation_id_set(bgp, as, as_str);
		return;
	}
	call = record("bgp_confederation_id_set", bgp, as, (uintptr_t)as_str, 0, 0);
	call->as = as;
	strlcpy(call->as_str, as_str ? as_str : "(null)", sizeof(call->as_str));
}

void __wrap_bgp_confederation_peers_add(struct bgp *bgp, as_t as, const char *as_str)
{
	struct call *call;

	if (!probe_running()) {
		__real_bgp_confederation_peers_add(bgp, as, as_str);
		return;
	}
	call = record("bgp_confederation_peers_add", bgp, as, (uintptr_t)as_str, 0, 0);
	call->as = as;
	strlcpy(call->as_str, as_str ? as_str : "(null)", sizeof(call->as_str));
}

void __wrap_bgp_confederation_peers_remove(struct bgp *bgp, as_t as)
{
	if (!probe_running()) {
		__real_bgp_confederation_peers_remove(bgp, as);
		return;
	}
	record("bgp_confederation_peers_remove", bgp, as, 0, 0, 0)->as = as;
}

void __wrap_bgp_maxmed_update(struct bgp *bgp)
{
	if (!probe_running()) {
		__real_bgp_maxmed_update(bgp);
		return;
	}
	record("bgp_maxmed_update", bgp, 0, 0, 0, 0);
}

void __wrap_bgp_start_routeadv(struct bgp *bgp)
{
	if (!probe_running()) {
		__real_bgp_start_routeadv(bgp);
		return;
	}
	record("bgp_start_routeadv", bgp, 0, 0, 0, 0);
}

void __wrap_peer_on_policy_change(struct peer *peer, afi_t afi, safi_t safi, int outbound)
{
	struct call *call;

	if (!probe_running()) {
		__real_peer_on_policy_change(peer, afi, safi, outbound);
		return;
	}
	call = record("peer_on_policy_change", peer->bgp, (uintptr_t)peer, afi, safi, outbound);
	call->peer = peer;
	call->afi = afi;
	call->safi = safi;
	call->outbound = outbound;
}

static const char *const call_names[] = { "first call", "second call" };

/* An instance of the frame and how a session enters it. */
struct instance {
	struct bgp *bgp;
	const char *enter;
	const char *suffix;
};

/* Give the command of a case: the result. The record starts anew. */
/*
 * What the instance of the command holds at each cancellation of a timer:
 * the stand-in of event_cancel() is the frame's, which tells every call
 * before it cancels.
 */
static struct {
	struct bgp *bgp;
	int calls;
	struct state state[2];
} at_cancel;

static void note_cancel(const char *callee, struct bgp *bgp)
{
	if (strcmp(callee, "event_cancel") != 0)
		return;
	if (at_cancel.calls < (int)array_size(at_cancel.state))
		at_cancel.state[at_cancel.calls] = state_of(at_cancel.bgp);
	at_cancel.calls++;
}

static int command(const struct instance *in, const char *line)
{
	int ret;

	rec.calls = 0;
	at_cancel.bgp = in->bgp;
	at_cancel.calls = 0;
	probe_at_call = note_cancel;
	ret = probe_command(in->enter, line);
	probe_at_call = NULL;
	return ret;
}

/*
 * The counts after a command: `calls` of this file's stand-ins, `cancels`
 * cancelled timers, and no call of any other stand-in of the program.
 */
static void counts_due(int calls, int cancels)
{
	probe_due("after it", "the number of calls of this group's stand-ins", rec.calls, calls);
	probe_due("after it", "the number of cancelled timers", probe_event_cancels(), cancels);
	probe_due("after it", "the number of best path runs", probe_best_path_runs(), 0);
	probe_due("after it", "the number of messages to zebra", probe_zebra_messages(), 0);
	probe_due("after it", "the number of notifications", probe_notifications(), 0);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(),
		  calls + cancels);
}

/* Call i of the record: the function, the instance and the state then. */
static const struct call *call_due(int i, const char *callee, const struct bgp *bgp,
				   const struct state *want)
{
	static const struct call none;
	const struct call *call;
	char when[80];

	if (i >= rec.calls || i >= CALLS_MAX)
		return &none;
	call = &rec.call[i];
	snprintfrr(when, sizeof(when), "at call %d of the stand-ins", i + 1);
	probe_due(when, "another function", strcmp(call->callee, callee) != 0, false);
	probe_due(when, "another instance", call->bgp != bgp, false);
	state_due(when, &call->state, want);
	return call;
}

static void name_of(char *name, size_t size, const char *line, const struct instance *in,
		    const char *what)
{
	snprintfrr(name, size, "%s%s%s%s", line, in->suffix, what ? ", " : "", what ? what : "");
}

/*
 * `no bgp router-id [A.B.C.D]`, accepted: one call that sets the router-id
 * 0.0.0.0, whatever is configured. The stand-in stores nothing, so the
 * second call meets the same state.
 */
static void router_id_unset_case(const struct instance *in, bool set, const char *line)
{
	struct bgp *bgp = in->bgp;
	struct state start = start_state(bgp, set);
	struct state kept = state_of(bgp);
	struct state got;
	const struct call *call;
	char name[160];
	int i;

	state_to(bgp, &start);
	for (i = 0; i < 2; i++) {
		probe_call(call_names[i]);
		probe_due("after it", "the result", command(in, line), CMD_SUCCESS);
		got = state_of(bgp);
		state_due("after it", &got, &start);
		counts_due(1, 0);
		call = call_due(0, "bgp_router_id_static_set", bgp, &start);
		probe_due("at the call", "the router-id that is set", call->id, INADDR_ANY);
	}
	state_to(bgp, &kept);
	name_of(name, sizeof(name), line, in, NULL);
	probe_end_case(name, set ? "all set" : "all clear");
}

/*
 * `no bgp router-id A.B.C.D` with an address that is not the configured
 * one: refused, nothing changes and nothing is called.
 */
static void router_id_unset_refused_case(const struct instance *in, bool set, const char *line)
{
	struct bgp *bgp = in->bgp;
	struct state start = start_state(bgp, set);
	struct state kept = state_of(bgp);
	struct state got;
	char name[160];
	int i;

	state_to(bgp, &start);
	for (i = 0; i < 2; i++) {
		probe_call(call_names[i]);
		probe_due("after it", "the result", command(in, line), CMD_WARNING_CONFIG_FAILED);
		got = state_of(bgp);
		state_due("after it", &got, &start);
		counts_due(0, 0);
	}
	state_to(bgp, &kept);
	name_of(name, sizeof(name), line, in, "another address");
	probe_end_case(name, set ? "all set" : "all clear");
}

/*
 * `bgp confederation identifier ASNUM`: one call with the number and with
 * the text as it was typed.
 */
static void confed_id_case(const struct instance *in, bool set, const char *line, as_t as,
			   const char *as_str)
{
	struct bgp *bgp = in->bgp;
	struct state start = start_state(bgp, set);
	struct state kept = state_of(bgp);
	struct state got;
	const struct call *call;
	char name[160];
	int i;

	state_to(bgp, &start);
	for (i = 0; i < 2; i++) {
		probe_call(call_names[i]);
		probe_due("after it", "the result", command(in, line), CMD_SUCCESS);
		got = state_of(bgp);
		state_due("after it", &got, &start);
		counts_due(1, 0);
		call = call_due(0, "bgp_confederation_id_set", bgp, &start);
		probe_due("at the call", "the AS", call->as, as);
		probe_due("at the call", "another text of the AS",
			  strcmp(call->as_str, as_str) != 0, false);
	}
	state_to(bgp, &kept);
	name_of(name, sizeof(name), line, in, NULL);
	probe_end_case(name, set ? "all set" : "all clear");
}

/* The members of a line of `[no] bgp confederation peers ASNUM...`. */
struct members {
	const char *line;
	/* the removal */
	bool no;
	int count;
	as_t as[4];
	const char *as_str[4];
};

/*
 * `bgp confederation peers ASNUM...` and its `no` form: one call per AS in
 * the order of the line, the addition with the text as it was typed, the
 * removal with the number alone.
 */
static void confed_peers_case(const struct instance *in, bool set, const struct members *members)
{
	struct bgp *bgp = in->bgp;
	struct state start = start_state(bgp, set);
	struct state kept = state_of(bgp);
	struct state got;
	const struct call *call;
	char name[160];
	int i, n;

	state_to(bgp, &start);
	for (i = 0; i < 2; i++) {
		probe_call(call_names[i]);
		probe_due("after it", "the result", command(in, members->line), CMD_SUCCESS);
		got = state_of(bgp);
		state_due("after it", &got, &start);
		counts_due(members->count, 0);
		for (n = 0; n < members->count; n++) {
			call = call_due(n,
					members->no ? "bgp_confederation_peers_remove"
						    : "bgp_confederation_peers_add",
					bgp, &start);
			probe_due("at the call", "the AS", call->as, members->as[n]);
			probe_due("at the call", "another text of the AS",
				  strcmp(call->as_str, members->no ? "" : members->as_str[n]) != 0,
				  false);
		}
	}
	state_to(bgp, &kept);
	name_of(name, sizeof(name), members->line, in, NULL);
	probe_end_case(name, set ? "all set" : "all clear");
}

/* A command of max-med and the fields it stores. */
struct maxmed {
	const char *line;
	void (*stores)(struct state *state);
};

static void stores_admin(struct state *state)
{
	state->maxmed_admin = true;
	state->maxmed_admin_value = BGP_MAXMED_VALUE_DEFAULT;
}

static void stores_admin_0(struct state *state)
{
	state->maxmed_admin = true;
	state->maxmed_admin_value = 0;
}

static void stores_admin_4294967295(struct state *state)
{
	state->maxmed_admin = true;
	state->maxmed_admin_value = 4294967295;
}

static void stores_no_admin(struct state *state)
{
	state->maxmed_admin = false;
	state->maxmed_admin_value = BGP_MAXMED_VALUE_DEFAULT;
}

static void stores_onstartup_5(struct state *state)
{
	state->maxmed_onstartup = 5;
	state->maxmed_onstartup_value = BGP_MAXMED_VALUE_DEFAULT;
}

static void stores_onstartup_600_0(struct state *state)
{
	state->maxmed_onstartup = 600;
	state->maxmed_onstartup_value = 0;
}

static void stores_onstartup_86400_4294967295(struct state *state)
{
	state->maxmed_onstartup = 86400;
	state->maxmed_onstartup_value = 4294967295;
}

/* without a waiting timer: whether it is over stays as it was */
static void stores_no_onstartup(struct state *state)
{
	state->maxmed_onstartup = BGP_MAXMED_ONSTARTUP_UNCONFIGURED;
	state->maxmed_onstartup_value = BGP_MAXMED_VALUE_DEFAULT;
}

static const struct maxmed maxmed_commands[] = {
	{ "bgp max-med administrative", stores_admin },
	{ "bgp max-med administrative 0", stores_admin_0 },
	{ "bgp max-med administrative 4294967295", stores_admin_4294967295 },
	{ "no bgp max-med administrative", stores_no_admin },
	{ "no bgp max-med administrative 55", stores_no_admin },
	{ "bgp max-med on-startup 5", stores_onstartup_5 },
	{ "bgp max-med on-startup 600 0", stores_onstartup_600_0 },
	{ "bgp max-med on-startup 86400 4294967295", stores_onstartup_86400_4294967295 },
	{ "no bgp max-med on-startup", stores_no_onstartup },
	{ "no bgp max-med on-startup 5", stores_no_onstartup },
	{ "no bgp max-med on-startup 5 99", stores_no_onstartup },
};

/*
 * A command of max-med while no timer of it waits: its fields, then one
 * update of max-med that finds them stored. No timer is cancelled.
 */
static void maxmed_case(const struct instance *in, bool set, const struct maxmed *maxmed)
{
	struct bgp *bgp = in->bgp;
	struct state start = start_state(bgp, set);
	struct state kept = state_of(bgp);
	struct state want = start;
	struct state got;
	char name[160];
	int i;

	maxmed->stores(&want);
	state_to(bgp, &start);
	for (i = 0; i < 2; i++) {
		probe_call(call_names[i]);
		probe_due("after it", "the result", command(in, maxmed->line), CMD_SUCCESS);
		got = state_of(bgp);
		state_due("after it", &got, &want);
		counts_due(1, 0);
		call_due(0, "bgp_maxmed_update", bgp, &want);
	}
	state_to(bgp, &kept);
	name_of(name, sizeof(name), maxmed->line, in, NULL);
	probe_end_case(name, set ? "all set" : "all clear");
}

/*
 * `no bgp max-med on-startup` while its timer waits and it is not over:
 * the timer is cancelled and max-med on startup is over, then the fields,
 * then the update of max-med, which finds the timer gone. The second call
 * finds no timer: it cancels none and leaves "over" as it is.
 */
static void maxmed_onstartup_timer_case(const struct instance *in, bool set, const char *line)
{
	struct bgp *bgp = in->bgp;
	struct state start = start_state(bgp, set);
	struct state kept = state_of(bgp);
	struct state want;
	struct state got;
	struct event **timer = &bgp->t_maxmed_onstartup;
	char name[160];
	int i;

	start.maxmed_onstartup_timer = true;
	start.maxmed_onstartup_over = 0;
	want = start;
	stores_no_onstartup(&want);
	want.maxmed_onstartup_timer = false;
	want.maxmed_onstartup_over = 1;

	state_to(bgp, &start);
	for (i = 0; i < 2; i++) {
		probe_call(call_names[i]);
		probe_due("after it", "the result", command(in, line), CMD_SUCCESS);
		got = state_of(bgp);
		state_due("after it", &got, &want);
		counts_due(1, i == 0);
		if (i == 0) {
			probe_due("after it", "another timer being cancelled",
				  probe_event_cancel_arg(0) != timer, false);
			/* the timer waits and nothing is written yet */
			state_due("at the cancellation", &at_cancel.state[0], &start);
		}
		call_due(0, "bgp_maxmed_update", bgp, &want);
	}
	state_to(bgp, &kept);
	name_of(name, sizeof(name), line, in, "its timer waits");
	probe_end_case(name, set ? "all set" : "all clear");
}

/*
 * `no advertisement-delay [(1-3600)]`: the default delay, the timer of the
 * delay cancelled (also when none waits) and both marks cleared. Only when
 * the delay had started and was not over, no update delay runs and zebra
 * does not hold the updates: the hold of the updates to peers is cleared
 * and the advertisement to the peers is started, which finds all of that
 * stored. Every case starts with the hold of the updates to peers set. The
 * second call finds the delay not started.
 *
 * way: bit 0 the delay had started, bit 1 it was over, bit 2 an update
 * delay runs, bit 3 zebra holds the updates.
 */
static void no_adv_delay_case(const struct instance *in, bool set, const char *line, int way)
{
	static const char *const ways[16] = {
		"not started",
		"started",
		"over",
		"started and over",
		"not started, update delay",
		"started, update delay",
		"over, update delay",
		"started and over, update delay",
		"not started, zebra holds",
		"started, zebra holds",
		"over, zebra holds",
		"started and over, zebra holds",
		"not started, update delay, zebra holds",
		"started, update delay, zebra holds",
		"over, update delay, zebra holds",
		"started and over, update delay, zebra holds",
	};
	struct bgp *bgp = in->bgp;
	bool started = way & 1;
	bool over = way & 2;
	bool update_delay = way & 4;
	bool zebra_holds = way & 8;
	bool advertises = started && !over && !update_delay && !zebra_holds;
	struct state start = start_state(bgp, set);
	struct state kept = state_of(bgp);
	uint8_t kept_zebra_hold = bgp->main_zebra_update_hold;
	struct state want;
	struct state got;
	struct event **timer = &bgp->t_advertisement_delay;
	char name[160];
	int i;

	start.adv_delay_started = started;
	start.adv_delay_over = over;
	start.adv_delay_timer = started && !over;
	start.peers_update_hold = 1;
	want = start;
	want.adv_delay = BGP_ADVERTISEMENT_DELAY_DEFAULT;
	want.adv_delay_started = false;
	want.adv_delay_over = false;
	want.adv_delay_timer = false;
	if (advertises)
		want.peers_update_hold = 0;

	state_to(bgp, &start);
	bgp->main_zebra_update_hold = zebra_holds;
	timer_to(&bgp->t_update_delay, update_delay);
	for (i = 0; i < 2; i++) {
		int calls = advertises && i == 0;
		/* at the cancellation: the default is stored, nothing else yet */
		struct state at = i == 0 ? start : want;

		at.adv_delay = BGP_ADVERTISEMENT_DELAY_DEFAULT;
		probe_call(call_names[i]);
		probe_due("after it", "the result", command(in, line), CMD_SUCCESS);
		got = state_of(bgp);
		state_due("after it", &got, &want);
		counts_due(calls, 1);
		probe_due("after it", "another timer being cancelled",
			  probe_event_cancel_arg(0) != timer, false);
		state_due("at the cancellation", &at_cancel.state[0], &at);
		if (calls)
			call_due(0, "bgp_start_routeadv", bgp, &want);
		probe_due("after it", "zebra's hold of the updates", bgp->main_zebra_update_hold,
			  zebra_holds);
		probe_due("after it", "the update delay running",
			  event_is_scheduled(bgp->t_update_delay), update_delay);
	}
	timer_to(&bgp->t_update_delay, false);
	bgp->main_zebra_update_hold = kept_zebra_hold;
	state_to(bgp, &kept);
	name_of(name, sizeof(name), line, in, ways[way]);
	probe_end_case(name, set ? "all set" : "all clear");
}

/*
 * `[no] bgp enforce-first-as`. Where the flag changes: the flag, then for
 * every peer of the instance in the order of its list and for every
 * address family of it one call of the inbound policy change, each of
 * which finds the flag stored. Where the flag is as the command wants it:
 * nothing, which is what the second call meets.
 */
static void enforce_first_as_case(const struct instance *in, bool set, const char *line, bool no,
				  int peers)
{
	struct bgp *bgp = in->bgp;
	struct state start = start_state(bgp, set);
	struct state kept = state_of(bgp);
	struct state want = start;
	struct state got;
	struct peer *peer[2] = { probe_peer(0), probe_peer(1) };
	const struct call *call;
	bool changes = no == set;
	char name[160];
	afi_t afi;
	safi_t safi;
	int i, p, n, calls;

	if (no)
		want.flags &= ~BGP_FLAG_ENFORCE_FIRST_AS;
	else
		want.flags |= BGP_FLAG_ENFORCE_FIRST_AS;

	state_to(bgp, &start);
	for (i = 0; i < 2; i++) {
		probe_call(call_names[i]);
		probe_due("after it", "the result", command(in, line), CMD_SUCCESS);
		got = state_of(bgp);
		state_due("after it", &got, &want);
		calls = 0;
		if (changes && i == 0)
			for (p = 0; p < peers; p++)
				FOREACH_AFI_SAFI (afi, safi)
					calls++;
		counts_due(calls, 0);
		n = 0;
		for (p = 0; p < peers && n < calls; p++)
			FOREACH_AFI_SAFI (afi, safi) {
				call = call_due(n++, "peer_on_policy_change", bgp, &want);
				probe_due("at the call", "another peer", call->peer != peer[p],
					  false);
				probe_due("at the call", "the address family", call->afi, afi);
				probe_due("at the call", "the sub-address family", call->safi,
					  safi);
				probe_due("at the call", "the direction being outbound",
					  call->outbound, 0);
			}
	}
	state_to(bgp, &kept);
	name_of(name, sizeof(name), line, in, NULL);
	probe_end_case(name, set ? "all set" : "all clear");
}

static const struct members members_lines[] = {
	{ .line = "bgp confederation peers 65020",
	  .count = 1,
	  .as = { 65020 },
	  .as_str = { "65020" } },
	{ .line = "bgp confederation peers 65021 1.5 65021 4294967295",
	  .count = 4,
	  .as = { 65021, 65541, 65021, 4294967295 },
	  .as_str = { "65021", "1.5", "65021", "4294967295" } },
	{ .line = "no bgp confederation peers 65020", .no = true, .count = 1, .as = { 65020 } },
	{ .line = "no bgp confederation peers 65021 1.5 65021 4294967295",
	  .no = true,
	  .count = 4,
	  .as = { 65021, 65541, 65021, 4294967295 } },
};

void instance_cli_cases_identity(struct bgp *bgp, struct bgp *red)
{
	const struct instance instances[] = {
		{ bgp, "router bgp 65001", "" },
		{ red, "router bgp 65001 vrf RED", ", vrf RED" },
	};
	const struct instance *in;
	size_t n, c;
	int set, way;

	for (n = 0; n < array_size(instances); n++) {
		in = &instances[n];

		/* all clear: no router-id is configured, which is 0.0.0.0 */
		router_id_unset_case(in, false, "no bgp router-id");
		router_id_unset_case(in, false, "no bgp router-id 0.0.0.0");
		router_id_unset_refused_case(in, false, "no bgp router-id 10.9.9.9");
		/* all set: 10.9.9.9 is configured */
		router_id_unset_case(in, true, "no bgp router-id");
		router_id_unset_case(in, true, "no bgp router-id 10.9.9.9");
		router_id_unset_refused_case(in, true, "no bgp router-id 10.9.9.8");
		router_id_unset_refused_case(in, true, "no bgp router-id 0.0.0.0");

		for (set = 0; set < 2; set++) {
			confed_id_case(in, set, "bgp confederation identifier 65010", 65010,
				       "65010");
			confed_id_case(in, set, "bgp confederation identifier 1.5", 65541, "1.5");
			confed_id_case(in, set, "bgp confederation identifier 4294967295",
				       4294967295, "4294967295");
			for (c = 0; c < array_size(members_lines); c++)
				confed_peers_case(in, set, &members_lines[c]);

			for (c = 0; c < array_size(maxmed_commands); c++)
				maxmed_case(in, set, &maxmed_commands[c]);
			maxmed_onstartup_timer_case(in, set, "no bgp max-med on-startup");
			maxmed_onstartup_timer_case(in, set, "no bgp max-med on-startup 5 99");

			for (way = 0; way < 16; way++)
				no_adv_delay_case(in, set, "no advertisement-delay", way);
			no_adv_delay_case(in, set, "no advertisement-delay 99", 1);

			enforce_first_as_case(in, set, "bgp enforce-first-as", false,
					      n == 0 ? 2 : 0);
			enforce_first_as_case(in, set, "no bgp enforce-first-as", true,
					      n == 0 ? 2 : 0);
		}
	}
}
