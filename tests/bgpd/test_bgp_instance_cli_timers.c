// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Cases of the call probe of the commands of a BGP instance
 * (test_bgp_instance_cli.c, whose frame test_bgp_instance_cli.h describes)
 * for the update delay, the timers and further commands of an instance.
 * Each kind of command has a part of this file with a comment of its own,
 * which names its commands and its inputs.
 *
 * One stand-in is this file's: the announcement to the clients of a route
 * reflector (update_group_announce_rrclients). While a command under test
 * runs it records the call and does nothing else. Two stand-ins of the
 * frame are met here: the soft clear of one peer in one address family
 * (peer_clear_soft), which answers what the case tells it to, and the
 * message that tells zebra whether BGP restarts gracefully
 * (bgp_zebra_send_capabilities), which answers success and does not write
 * down what zebra was told.
 *
 * Every case gives one command twice. After each of the two calls it
 * compares the result code, the bytes the command printed, the fields of
 * `struct held` of the instance (its VRF, its flags, what zebra was told
 * last about graceful restart and what the commands of this file store),
 * and the number of calls of the stand-in here, of the frame's six and of
 * all stand-ins of the program together. What is due is typed here,
 * command by command, from what the commands did before any of them was
 * touched. The instance, the peers and the VRF that are due are the ones
 * from before the command ran.
 *
 * All of it holds for the inputs given here and for no others. The
 * instances are the default instance with two peers that never were up,
 * the second of them also in IPv6 unicast, the instance of VRF RED and a
 * view of this file's own, each with two peers that the cases add and
 * remove.
 *
 * Not seen here: a call of a function without a stand-in, what the
 * replaced functions do when they run, any field outside the structure,
 * when a text reaches the session that has no call of a stand-in behind
 * it, and a handler that runs its code twice where the second run calls
 * nothing.
 */

#include <zebra.h>

#include "command.h"
#include "linklist.h"
#include "printfrr.h"

#include "bgpd/bgpd.h"

#include "tests/bgpd/test_bgp_instance_cli.h"
#include "tests/bgpd/test_bgp_instance_cli_timers.h"

/* The most calls that a command's record keeps. */
#define CALLS_MAX PROBE_CALLS_KEPT

/* The most bytes that are kept of what a command had printed at a call. */
#define SAID_MAX 512

/* A reset cause no command of this file writes. */
#define CAUSE_BEFORE 0xee

/*
 * What the commands of this file store in an instance, with its VRF, its
 * other flags and what zebra was told last, which none of them may change.
 */
struct held {
	vrf_id_t vrf_id;
	uint64_t flags;
	enum zebra_gr_mode zebra_gr;
	uint32_t keepalive;
	uint32_t holdtime;
	uint32_t connect_retry;
	uint32_t delayopen;
	uint16_t update_delay;
	uint16_t establish_wait;
	uint16_t default_af[AFI_MAX][SAFI_MAX];
};

static struct held held_of(const struct bgp *bgp)
{
	struct held held = {
		.vrf_id = bgp->vrf_id,
		.flags = bgp->flags,
		.zebra_gr = bgp->present_zebra_gr_state,
		.keepalive = bgp->default_keepalive,
		.holdtime = bgp->default_holdtime,
		.connect_retry = bgp->default_connect_retry,
		.delayopen = bgp->default_delayopen,
		.update_delay = bgp->v_update_delay,
		.establish_wait = bgp->v_establish_wait,
	};

	memcpy(held.default_af, bgp->default_af, sizeof(held.default_af));
	return held;
}

static void held_to(struct bgp *bgp, const struct held *held)
{
	bgp->vrf_id = held->vrf_id;
	bgp->flags = held->flags;
	bgp->present_zebra_gr_state = held->zebra_gr;
	bgp->default_keepalive = held->keepalive;
	bgp->default_holdtime = held->holdtime;
	bgp->default_connect_retry = held->connect_retry;
	bgp->default_delayopen = held->delayopen;
	bgp->v_update_delay = held->update_delay;
	bgp->v_establish_wait = held->establish_wait;
	memcpy(bgp->default_af, held->default_af, sizeof(bgp->default_af));
}

static void held_due(const char *when, const struct held *got, const struct held *want)
{
	char what[80];
	afi_t afi;
	safi_t safi;

	probe_due(when, "the VRF", got->vrf_id, want->vrf_id);
	probe_due(when, "the flags", got->flags, want->flags);
	probe_due(when, "what zebra was told about graceful restart", got->zebra_gr,
		  want->zebra_gr);
	probe_due(when, "the keepalive", got->keepalive, want->keepalive);
	probe_due(when, "the holdtime", got->holdtime, want->holdtime);
	probe_due(when, "the connect retry time", got->connect_retry, want->connect_retry);
	probe_due(when, "the delay of the open message", got->delayopen, want->delayopen);
	probe_due(when, "the update delay", got->update_delay, want->update_delay);
	probe_due(when, "the establish wait", got->establish_wait, want->establish_wait);
	for (afi = AFI_UNSPEC; afi < AFI_MAX; afi++)
		for (safi = SAFI_UNSPEC; safi < SAFI_MAX; safi++) {
			snprintfrr(what, sizeof(what),
				   "a neighbor being in address family %u/%u by default", afi,
				   safi);
			probe_due(when, what, got->default_af[afi][safi],
				  want->default_af[afi][safi]);
		}
}

/* The calls of the stand-in of this file during the last command. */
static struct {
	int calls;
	struct bgp *bgp[4];
} announce;

/*
 * Stand-in for the announcement to the clients of a route reflector: the
 * instance it is given.
 */
void __wrap_update_group_announce_rrclients(struct bgp *bgp)
{
	if (!probe_running()) {
		__real_update_group_announce_rrclients(bgp);
		return;
	}
	if (announce.calls < (int)array_size(announce.bgp))
		announce.bgp[announce.calls] = bgp;
	announce.calls++;
	probe_note_call("update_group_announce_rrclients", bgp);
}

/*
 * One command that is due to call no stand-in: its result, the bytes it
 * printed, and that no stand-in of the program was called.
 */
static void plain_give(const char *enter, const char *line, int ret, const char *text)
{
	announce.calls = 0;
	probe_due("after it", "the result", probe_command(enter, line), ret);
	probe_due("after it", "what the command printed being another",
		  strcmp(probe_answer(), text) != 0, false);
	probe_due("after it", "the number of announcements to the clients of a route reflector",
		  announce.calls, 0);
	probe_due("after it", "the number of clears of a peer", probe_clears(), 0);
	probe_due("after it", "the number of messages to zebra about graceful restart",
		  probe_gr_messages(), 0);
	probe_due("after it", "the number of notifications", probe_notifications(), 0);
	probe_due("after it", "the number of best path runs", probe_best_path_runs(), 0);
	probe_due("after it", "the number of messages to zebra about the stale timer",
		  probe_zebra_messages(), 0);
	probe_due("after it", "the number of cancelled timers", probe_event_cancels(), 0);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 0);
}

/*
 * The outbound policy of a route reflector:
 * `bgp route-reflector allow-outbound-policy` and its `no` form.
 *
 * A command that changes the flag stores it, then announces to the clients
 * of a route reflector, then clears every peer of the instance outbound in
 * each of its address families: the address families in their order, and
 * in each the peers in the order of the list. The walk goes to its end and
 * the command succeeds whatever the clear of a peer answers. A command
 * that finds the flag as it wants it calls nothing and prints nothing.
 *
 * The classic commands hand the instance to the clear by its NAME. That
 * the clear works on the instance of the command is seen at every clear:
 * the peer of the clear is a peer of that instance, taken before the
 * command, in the default instance, in the instance of VRF RED and in a
 * view.
 *
 * Compared besides what every case of this file compares: the order of
 * all calls, the fields of `struct held` AT each call, the instance each
 * call works on, the peer, the address family and the kind of every
 * clear, the argument of every message to zebra, the reset cause of both
 * peers at each call and afterwards, and what the command had printed AT
 * each call: for a clear that fails the text of each failed clear before
 * it, because the classic commands print a text when its clear has failed
 * and not when the walk has ended.
 *
 * The inputs: the flag clear or set, the three instances, the clear of a
 * peer answering success or one of the two failures that the clear of an
 * instance has a text for, and for the message to zebra the instance once
 * told that BGP restarts gracefully while no peer does, and once not while
 * a peer does.
 */

/* A clear of one peer in one address family. */
struct clear_call {
	struct peer *peer;
	afi_t afi;
	safi_t safi;
};

/* An instance the cases run in, taken before any command of this file. */
struct instance {
	struct bgp *bgp;
	const char *enter;
	const char *suffix;
	struct peer *peer[2];
	/* the clears of a command that clears, in their order */
	struct clear_call clears[3];
	int n_clears;
	/*
	 * the calls of a command that changes the policy: a the
	 * announcement, c a clear of a peer
	 */
	const char *order;
};

/*
 * Every call of a stand-in of the program during a command, in order: a
 * the announcement to the clients of a route reflector, c a clear of a
 * peer, z the message to zebra about graceful restart, n the notification
 * of a peer, ? any other. With its instance and what the instance held at
 * the call.
 */
static struct {
	int calls;
	char order[CALLS_MAX + 1];
	struct bgp *bgp[CALLS_MAX];
	struct held held[CALLS_MAX];
	/* the reset causes of the two peers of the instance of the command */
	uint8_t cause[CALLS_MAX][2];
	/* what the command had printed, and whether all of it fit here */
	char said[CALLS_MAX][SAID_MAX];
	bool said_cut[CALLS_MAX];
} seen;

/* The instance the command under test runs in. */
static const struct instance *given;

static void at_call(const char *callee, struct bgp *bgp)
{
	char kind = '?';

	if (!strcmp(callee, "update_group_announce_rrclients"))
		kind = 'a';
	else if (!strcmp(callee, "peer_clear_soft"))
		kind = 'c';
	else if (!strcmp(callee, "bgp_zebra_send_capabilities"))
		kind = 'z';
	else if (!strcmp(callee, "peer_notify_config_change"))
		kind = 'n';
	if (seen.calls < CALLS_MAX) {
		seen.order[seen.calls] = kind;
		seen.order[seen.calls + 1] = '\0';
		seen.bgp[seen.calls] = bgp;
		if (bgp)
			seen.held[seen.calls] = held_of(bgp);
		else
			memset(&seen.held[seen.calls], 0, sizeof(seen.held[0]));
		seen.cause[seen.calls][0] = given->peer[0]->last_reset;
		seen.cause[seen.calls][1] = given->peer[1]->last_reset;
		seen.said_cut[seen.calls] = strlcpy(seen.said[seen.calls], probe_answer(),
						    SAID_MAX) >= SAID_MAX;
	}
	seen.calls++;
}

/*
 * The text that is due for each clear of the command under test when the
 * clear fails, in the order of the clears. None: no clear fails.
 */
static const char *const *due_text;
/* How many such texts there are: the clears of the instance. */
static int due_texts;

/*
 * The texts of the first n clears that are due, as one answer. Never more
 * texts than there are. cut says that the answer did not fit, which fails
 * the case that asks.
 */
static const char *texts_of(int n, bool *cut)
{
	static char texts[SAID_MAX];
	int i;

	texts[0] = '\0';
	*cut = false;
	for (i = 0; due_text && i < n && i < due_texts; i++)
		if (strlcat(texts, due_text[i], sizeof(texts)) >= sizeof(texts))
			*cut = true;
	return texts;
}

/* The clears among the first n calls that are due. */
static int clears_due_before(const char *order, int n)
{
	int clears = 0;
	int i;

	for (i = 0; i < n && order[i]; i++)
		if (order[i] == 'c')
			clears++;
	return clears;
}

static int count(const char *order, char kind)
{
	int n = 0;

	for (; *order; order++)
		if (*order == kind)
			n++;
	return n;
}

/*
 * Give line once in the instance in and compare everything a case
 * observes. want is what the instance holds from the first call on. order
 * are the calls that are due, "" for none. disable is the argument due for
 * every message to zebra.
 */
static void rr_give(const struct instance *in, const char *line, const struct held *want,
		    const char *order, bool disable)
{
	int due_calls = strlen(order);
	int in_order = 0;
	uint8_t before[2];
	struct held got;
	const char *texts;
	bool cut;
	int i, ret;

	for (i = 0; i < 2; i++) {
		in->peer[i]->last_reset = CAUSE_BEFORE;
		before[i] = in->peer[i]->last_reset;
	}
	seen.calls = 0;
	seen.order[0] = '\0';
	announce.calls = 0;

	given = in;
	probe_at_call = at_call;
	ret = probe_command(in->enter, line);
	probe_at_call = NULL;

	probe_due("after it", "the result", ret, CMD_SUCCESS);
	texts = texts_of(count(order, 'c'), &cut);
	probe_due("after it", "what the command printed being another",
		  strcmp(probe_answer(), texts) != 0, false);
	probe_due("after it", "the texts that are due not fitting the record", cut, false);
	got = held_of(in->bgp);
	held_due("after it", &got, want);

	probe_due("after it", "the number of announcements to the clients of a route reflector",
		  announce.calls, count(order, 'a'));
	probe_due("after it", "the number of clears of a peer", probe_clears(), count(order, 'c'));
	probe_due("after it", "the number of messages to zebra about graceful restart",
		  probe_gr_messages(), count(order, 'z'));
	probe_due("after it", "the number of notifications", probe_notifications(), 0);
	probe_due("after it", "the number of best path runs", probe_best_path_runs(), 0);
	probe_due("after it", "the number of messages to zebra about the stale timer",
		  probe_zebra_messages(), 0);
	probe_due("after it", "the number of cancelled timers", probe_event_cancels(), 0);
	/* no stand-in of the program was called besides the ones named here */
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(),
		  due_calls);
	probe_due("after it", "the number of calls seen", seen.calls, due_calls);
	while (in_order < due_calls && in_order < seen.calls && in_order < CALLS_MAX &&
	       seen.order[in_order] == order[in_order])
		in_order++;
	probe_due("after it", "the number of calls that came in the due order", in_order,
		  due_calls);

	for (i = 0; i < seen.calls && i < CALLS_MAX; i++) {
		probe_due("at a call", "another instance", seen.bgp[i] != in->bgp, false);
		held_due("at a call", &seen.held[i], want);
		probe_due("at a call", "the reset cause of the first peer", seen.cause[i][0],
			  before[0]);
		probe_due("at a call", "the reset cause of the second peer", seen.cause[i][1],
			  before[1]);
		/*
		 * The texts of the clears that are due before this call,
		 * and no other. A call beyond the due ones has all of them.
		 */
		texts = texts_of(clears_due_before(order, i), &cut);
		probe_due("at a call", "what the command had printed being another",
			  strcmp(seen.said[i], texts) != 0, false);
		probe_due("at a call", "what the command had printed not fitting the record",
			  seen.said_cut[i] || cut, false);
	}
	for (i = 0; i < announce.calls && i < (int)array_size(announce.bgp); i++)
		probe_due("at the announcement", "another instance", announce.bgp[i] != in->bgp,
			  false);
	for (i = 0; i < probe_clears() && i < CALLS_MAX && i < in->n_clears; i++) {
		probe_due("at a clear", "another peer", probe_clear(i)->peer != in->clears[i].peer,
			  false);
		probe_due("at a clear", "the address family", probe_clear(i)->afi,
			  in->clears[i].afi);
		probe_due("at a clear", "the subsequent address family", probe_clear(i)->safi,
			  in->clears[i].safi);
		probe_due("at a clear", "the kind of clear", probe_clear(i)->stype,
			  BGP_CLEAR_SOFT_OUT);
	}
	for (i = 0; i < probe_gr_messages() && i < CALLS_MAX; i++)
		probe_due("at a message to zebra", "graceful restart being disabled",
			  probe_gr_message(i)->disable, disable);
	for (i = 0; i < 2; i++)
		probe_due("after it",
			  i ? "the reset cause of the second peer"
			    : "the reset cause of the first peer",
			  in->peer[i]->last_reset, before[i]);
}

/* One of the two commands, and whether it sets the flag. */
struct rr_command {
	const char *line;
	bool on;
};

static const struct rr_command rr_commands[] = {
	{ "bgp route-reflector allow-outbound-policy", true },
	{ "no bgp route-reflector allow-outbound-policy", false },
};

static const char *rr_start(bool set)
{
	return set ? "the policy on" : "the policy off";
}

/* What a case of the policy changes in the peers, to put it back. */
struct rr_saved {
	struct peer peer[2];
};

static void rr_save(const struct instance *in, struct rr_saved *saved)
{
	saved->peer[0] = *in->peer[0];
	saved->peer[1] = *in->peer[1];
}

/*
 * The peers as the case found them. The walk refreshes their graceful
 * restart flags for real. Each peer has the session it had.
 */
static void rr_restore(const struct instance *in, const struct rr_saved *saved)
{
	int i;

	for (i = 0; i < 2; i++) {
		probe_due("after the case", "the session of a peer being another",
			  in->peer[i]->connection != saved->peer[i].connection, false);
		in->peer[i]->connection = saved->peer[i].connection;
		in->peer[i]->flags = saved->peer[i].flags;
		in->peer[i]->sflags = saved->peer[i].sflags;
		in->peer[i]->peer_gr_new_status_flag = saved->peer[i].peer_gr_new_status_flag;
		in->peer[i]->last_reset = saved->peer[i].last_reset;
	}
}

/*
 * One command from one starting state (set: the flag is set), given twice
 * in the instance in. texts is what the command prints for each clear when
 * the clear fails, NULL when none fails.
 */
static void rr_case(const struct instance *in, const struct rr_command *command, bool set,
		    int answer, const char *const *texts, const char *name)
{
	static const char *const calls[] = { "first call", "second call" };
	struct held kept = held_of(in->bgp);
	struct held start = kept;
	struct held want;
	struct rr_saved saved;
	int call;

	rr_save(in, &saved);
	COND_FLAG(start.flags, BGP_FLAG_RR_ALLOW_OUTBOUND_POLICY, set);
	want = start;
	COND_FLAG(want.flags, BGP_FLAG_RR_ALLOW_OUTBOUND_POLICY, command->on);
	held_to(in->bgp, &start);
	probe_clear_answers(answer);
	due_text = texts;
	due_texts = texts ? in->n_clears : 0;
	for (call = 0; call < 2; call++) {
		probe_call(calls[call]);
		rr_give(in, command->line, &want, call == 0 && set != command->on ? in->order : "",
			false);
	}
	due_text = NULL;
	due_texts = 0;
	probe_clear_answers(0);
	rr_restore(in, &saved);
	held_to(in->bgp, &kept);
	probe_end_case(name, rr_start(set));
}

/*
 * The message to zebra about graceful restart, which the clear of an
 * instance sends after the walk of an address family when what zebra was
 * told last differs from what the peers say: told that BGP restarts
 * gracefully while no peer does, zebra is told to disable it. Told nothing
 * while a peer does, zebra is told to enable it. The stand-in does not
 * write down what zebra was told, so the message repeats for every address
 * family, the ones without a peer included: 36 of them, behind the
 * announcement and with the three clears among them. The command starts
 * from the flag that it changes. The second call does nothing. With a
 * clear that fails, the messages are the calls that come behind a text:
 * the text of the last clear of the command is there at the message that
 * follows it.
 */
static void rr_zebra_case(const struct instance *in, const struct rr_command *command,
			  bool peer_restarts, int answer, const char *const *texts,
			  const char *name)
{
	static const char *const calls[] = { "first call", "second call" };
	/*
	 * The announcement. IPv4: unicast with both peers and its message,
	 * then eight more messages. IPv6: the same with the second peer.
	 * Then two address families of nine messages each.
	 */
	static const char order[] = "acczzzzzzzzzczzzzzzzzzzzzzzzzzzzzzzzzzzz";
	struct held kept = held_of(in->bgp);
	struct held start = kept;
	struct held want;
	struct rr_saved saved;
	int call;

	rr_save(in, &saved);
	COND_FLAG(start.flags, BGP_FLAG_RR_ALLOW_OUTBOUND_POLICY, !command->on);
	start.zebra_gr = peer_restarts ? ZEBRA_GR_DISABLE : ZEBRA_GR_ENABLE;
	want = start;
	COND_FLAG(want.flags, BGP_FLAG_RR_ALLOW_OUTBOUND_POLICY, command->on);
	held_to(in->bgp, &start);
	if (peer_restarts)
		in->peer[0]->peer_gr_new_status_flag = PEER_GRACEFUL_RESTART_NEW_STATE_RESTART;
	probe_clear_answers(answer);
	due_text = texts;
	due_texts = texts ? in->n_clears : 0;
	for (call = 0; call < 2; call++) {
		probe_call(calls[call]);
		rr_give(in, command->line, &want, call == 0 ? order : "", !peer_restarts);
	}
	due_text = NULL;
	due_texts = 0;
	probe_clear_answers(0);
	rr_restore(in, &saved);
	held_to(in->bgp, &kept);
	probe_end_case(name, rr_start(!command->on));
}

/* The peers of bgp in the order of its list, which are two. */
static void peers_of(struct bgp *bgp, struct peer *peer[2])
{
	struct listnode *node;
	struct peer *member;
	int n = 0;

	for (ALL_LIST_ELEMENTS_RO(bgp->peer, node, member)) {
		assert(n < 2);
		peer[n++] = member;
	}
	assert(n == 2);
}

static void rr_cases(struct bgp *bgp, struct bgp *red)
{
	/*
	 * The three clears of the default instance: its first peer, then its
	 * second peer in IPv4 unicast and in IPv6 unicast. The text for a
	 * peer that cannot clear inbound does not name the address family.
	 */
	static const struct {
		int answer;
		const char *says;
		const char *texts[3];
	} answers[] = {
		{ BGP_ERR_SOFT_RECONFIG_UNCONFIGURED,
		  "the clear of a peer cannot clear inbound",
		  { "% BGP: Inbound soft reconfig for 192.0.2.2 not possible as it\n"
		    "      has neither refresh capability, nor inbound soft reconfig\n",
		    "% BGP: Inbound soft reconfig for 192.0.2.3 not possible as it\n"
		    "      has neither refresh capability, nor inbound soft reconfig\n",
		    "% BGP: Inbound soft reconfig for 192.0.2.3 not possible as it\n"
		    "      has neither refresh capability, nor inbound soft reconfig\n" } },
		{ BGP_ERR_AF_UNCONFIGURED,
		  "the clear of a peer has no such address family",
		  { "% BGP: Enable IPv4 Unicast address family for the neighbor 192.0.2.2\n",
		    "% BGP: Enable IPv4 Unicast address family for the neighbor 192.0.2.3\n",
		    "% BGP: Enable IPv6 Unicast address family for the neighbor 192.0.2.3\n" } },
	};
	static const char told[] = "zebra was told that BGP restarts gracefully";
	struct instance instances[3] = {
		{ .bgp = bgp, .enter = "router bgp 65001", .suffix = "", .order = "accc" },
		{ .bgp = red,
		  .enter = "router bgp 65001 vrf RED",
		  .suffix = ", vrf RED",
		  .order = "acc" },
		{ .enter = "router bgp 65003 view BLUE", .suffix = ", view BLUE", .order = "acc" },
	};
	struct instance *def = &instances[0];
	struct instance *vrf = &instances[1];
	struct instance *view = &instances[2];
	uint8_t kept_afc;
	char name[200];
	size_t in, i, a;
	int set, restarts;

	/* the VRF's instance gets two peers for these cases */
	assert(list_isempty(red->peer));
	assert(probe_setup(vrf->enter, "neighbor 192.0.2.17 remote-as 65002") == CMD_SUCCESS);
	assert(probe_setup(vrf->enter, "neighbor 192.0.2.18 remote-as 65002") == CMD_SUCCESS);
	/* a view of this file's own, with two peers */
	assert(listcount(bm->bgp) == 2);
	assert(probe_setup(NULL, view->enter) == CMD_SUCCESS);
	view->bgp = bgp_lookup_by_name("BLUE");
	assert(view->bgp && view->bgp != bgp && view->bgp != red);
	assert(view->bgp->inst_type == BGP_INSTANCE_TYPE_VIEW);
	assert(probe_setup(view->enter, "neighbor 192.0.2.20 remote-as 65002") == CMD_SUCCESS);
	assert(probe_setup(view->enter, "neighbor 192.0.2.21 remote-as 65002") == CMD_SUCCESS);
	peers_of(bgp, def->peer);
	peers_of(red, vrf->peer);
	peers_of(view->bgp, view->peer);
	assert(def->peer[0] == probe_peer(0) && def->peer[1] == probe_peer(1));

	/* the second peer of the default instance is in IPv6 unicast too */
	kept_afc = def->peer[1]->afc[AFI_IP6][SAFI_UNICAST];
	def->peer[1]->afc[AFI_IP6][SAFI_UNICAST] = 1;
	def->clears[0] = (struct clear_call){ def->peer[0], AFI_IP, SAFI_UNICAST };
	def->clears[1] = (struct clear_call){ def->peer[1], AFI_IP, SAFI_UNICAST };
	def->clears[2] = (struct clear_call){ def->peer[1], AFI_IP6, SAFI_UNICAST };
	def->n_clears = 3;
	for (in = 1; in < array_size(instances); in++) {
		instances[in].clears[0] = (struct clear_call){ instances[in].peer[0], AFI_IP,
							       SAFI_UNICAST };
		instances[in].clears[1] = (struct clear_call){ instances[in].peer[1], AFI_IP,
							       SAFI_UNICAST };
		instances[in].n_clears = 2;
	}

	for (in = 0; in < array_size(instances); in++)
		for (i = 0; i < array_size(rr_commands); i++)
			for (set = 0; set < 2; set++) {
				snprintfrr(name, sizeof(name), "%s%s", rr_commands[i].line,
					   instances[in].suffix);
				rr_case(&instances[in], &rr_commands[i], set, 0, NULL, name);
			}

	/*
	 * Each command once more while the clear of a peer fails, so that
	 * each handler's own output is the one that has to print in time:
	 * first with nothing to tell zebra, so that the clears are the last
	 * calls.
	 */
	for (a = 0; a < array_size(answers); a++)
		for (i = 0; i < array_size(rr_commands); i++)
			for (set = 0; set < 2; set++) {
				snprintfrr(name, sizeof(name), "%s, %s", rr_commands[i].line,
					   answers[a].says);
				rr_case(def, &rr_commands[i], set, answers[a].answer,
					answers[a].texts, name);
			}

	/*
	 * And with zebra told that BGP restarts gracefully, so the walk of
	 * every address family ends with a message: calls follow each text,
	 * the last one of the command included.
	 */
	for (a = 0; a < array_size(answers); a++)
		for (i = 0; i < array_size(rr_commands); i++) {
			snprintfrr(name, sizeof(name), "%s, %s, %s", rr_commands[i].line,
				   answers[a].says, told);
			rr_zebra_case(def, &rr_commands[i], false, answers[a].answer,
				      answers[a].texts, name);
		}

	for (i = 0; i < array_size(rr_commands); i++)
		for (restarts = 0; restarts < 2; restarts++) {
			snprintfrr(name, sizeof(name), "%s, %s", rr_commands[i].line,
				   restarts ? "a peer restarts gracefully" : told);
			rr_zebra_case(def, &rr_commands[i], restarts, 0, NULL, name);
		}

	def->peer[1]->afc[AFI_IP6][SAFI_UNICAST] = kept_afc;
	assert(probe_setup(NULL, "no router bgp 65003 view BLUE") == CMD_SUCCESS);
	assert(listcount(bm->bgp) == 2);
	assert(probe_setup(vrf->enter, "no neighbor 192.0.2.17") == CMD_SUCCESS);
	assert(probe_setup(vrf->enter, "no neighbor 192.0.2.18") == CMD_SUCCESS);
	assert(list_isempty(red->peer));
}

/*
 * The timers of an instance: `timers bgp` and its `no` form.
 *
 * An accepted command stores the keepalive and the holdtime, and with them
 * the connect retry time and the delay of the open message that an
 * instance starts with, whatever they were. A keepalive above a third of
 * the holdtime is stored as that third, with a text and success. A
 * holdtime of 1 or 2 is refused: the text, the result of a refusal,
 * nothing stored. A holdtime of 3 is taken although the text says greater
 * than 3. The removal stores what an instance starts with and looks at
 * none of its numbers. No command of the two calls a stand-in.
 *
 * The inputs: the default instance and the instance of VRF RED, each from
 * the timers an instance starts with and from four timers that no command
 * here gives. The program runs with the defaults of the profile
 * "traditional": 60, 180 and 30.
 */
struct timers_command {
	const char *line;
	int ret;
	const char *text;
	/* what an accepted command stores */
	uint32_t keepalive;
	uint32_t holdtime;
};

#define HOLDTIME_REFUSED "% hold time value must be either 0 or greater than 3\n"

static const struct timers_command timers_commands[] = {
	{ "timers bgp 10 30", CMD_SUCCESS, "", 10, 30 },
	{ "timers bgp 20 60", CMD_SUCCESS, "", 20, 60 },
	{ "timers bgp 0 0", CMD_SUCCESS, "", 0, 0 },
	{ "timers bgp 21845 65535", CMD_SUCCESS, "", 21845, 65535 },
	{ "timers bgp 11 30", CMD_SUCCESS,
	  "% keepalive value 11 is larger than 1/3 of the holdtime, setting to 10\n", 10, 30 },
	{ "timers bgp 65535 65535", CMD_SUCCESS,
	  "% keepalive value 65535 is larger than 1/3 of the holdtime, setting to 21845\n", 21845,
	  65535 },
	{ "timers bgp 10 0", CMD_SUCCESS,
	  "% keepalive value 10 is larger than 1/3 of the holdtime, setting to 0\n", 0, 0 },
	/* a holdtime of 3 is taken */
	{ "timers bgp 1 3", CMD_SUCCESS, "", 1, 3 },
	{ "timers bgp 2 3", CMD_SUCCESS,
	  "% keepalive value 2 is larger than 1/3 of the holdtime, setting to 1\n", 1, 3 },
	{ "timers bgp 10 1", CMD_WARNING_CONFIG_FAILED, HOLDTIME_REFUSED, 0, 0 },
	{ "timers bgp 10 2", CMD_WARNING_CONFIG_FAILED, HOLDTIME_REFUSED, 0, 0 },
	{ "timers bgp 0 2", CMD_WARNING_CONFIG_FAILED, HOLDTIME_REFUSED, 0, 0 },
	/* the removal asks nothing about its numbers */
	{ "no timers bgp", CMD_SUCCESS, "", BGP_DEFAULT_KEEPALIVE, BGP_DEFAULT_HOLDTIME },
	{ "no timers bgp 10 30", CMD_SUCCESS, "", BGP_DEFAULT_KEEPALIVE, BGP_DEFAULT_HOLDTIME },
	{ "no timers bgp 10 1", CMD_SUCCESS, "", BGP_DEFAULT_KEEPALIVE, BGP_DEFAULT_HOLDTIME },
};

static void timers_case(struct bgp *bgp, const char *enter, const char *suffix,
			const struct timers_command *command, bool set)
{
	static const char *const calls[] = { "first call", "second call" };
	struct held kept = held_of(bgp);
	struct held start = kept;
	struct held want, got;
	char name[160];
	int call;

	if (set) {
		start.keepalive = 7;
		start.holdtime = 21;
		start.connect_retry = 33;
		start.delayopen = 44;
	} else {
		start.keepalive = BGP_DEFAULT_KEEPALIVE;
		start.holdtime = BGP_DEFAULT_HOLDTIME;
		start.connect_retry = BGP_DEFAULT_CONNECT_RETRY;
		start.delayopen = BGP_DEFAULT_DELAYOPEN;
	}
	want = start;
	if (command->ret == CMD_SUCCESS) {
		want.keepalive = command->keepalive;
		want.holdtime = command->holdtime;
		want.connect_retry = BGP_DEFAULT_CONNECT_RETRY;
		want.delayopen = BGP_DEFAULT_DELAYOPEN;
	}

	held_to(bgp, &start);
	for (call = 0; call < 2; call++) {
		probe_call(calls[call]);
		plain_give(enter, command->line, command->ret, command->text);
		got = held_of(bgp);
		held_due("after it", &got, &want);
	}
	held_to(bgp, &kept);
	snprintfrr(name, sizeof(name), "%s%s", command->line, suffix);
	probe_end_case(name, set ? "other timers" : "the timers an instance starts with");
}

/*
 * The update delay: `update-delay` and its `no` form in an instance, and
 * `bgp update-delay` outside an instance.
 *
 * An instance takes no update delay of its own and gives none up while the
 * process has one. The process takes its first update delay only while no
 * instance has one of its own: each such instance gets a line, in the
 * order of the instances, then the final text, with the result of a
 * warning. Every form with an establish wait above the update delay is
 * refused, and that is asked behind the two questions above. Every
 * refusal stores nothing, in the process and in both instances. An
 * accepted command outside an instance stores its values in the process
 * and in every instance, and looks at no instance when the process had an
 * update delay. No command of these calls a stand-in. `no bgp
 * update-delay` only stores and has no case here.
 *
 * Each case has the update delay and the establish wait of the process, of
 * the default instance and of the instance of VRF RED before the command,
 * and what is due for all six afterwards.
 */
struct delays {
	uint16_t delay;
	uint16_t wait;
};

/* Where a command is given. */
enum { IN_TOP, IN_DEF, IN_RED };

struct delay_case {
	int in;
	const char *line;
	const char *start_says;
	/* the process, the default instance, the instance of VRF RED */
	struct delays start[3];
	int ret;
	const char *text;
	struct delays want[3];
};

#define NOT_WITH_GLOBAL                                                                           \
	"%Failed: per-vrf update-delay config not permitted with global update-delay\n"
#define WAIT_LONGER "%Failed: update-delay less than the establish-wait!\n"
#define GLOBAL_STAYS                                                                              \
	"%Failed: bgp update-delay configured globally. Delete per-vrf not permitted\n"
#define FOUND_DEFAULT "% update-delay configuration found in vrf default\n"
#define FOUND_RED     "% update-delay configuration found in vrf RED\n"
#define NOT_PERMITTED "%Failed: global update-delay config not permitted\n"

#define NONE	    { 0, 0 }
#define NOWHERE	    "no update delay"
#define OF_INSTANCE "an update delay of the instance"
#define OF_PROCESS  "an update delay of the process"
#define OF_BOTH	    "an update delay of both instances"
#define REFUSED	    CMD_WARNING_CONFIG_FAILED

static const struct delay_case delay_cases[] = {
	/* in an instance, while the process has none: the other instance keeps its own */
	{ IN_DEF,
	  "update-delay 30",
	  NOWHERE,
	  { NONE, NONE, { 7, 5 } },
	  CMD_SUCCESS,
	  "",
	  { NONE, { 30, 30 }, { 7, 5 } } },
	{ IN_DEF,
	  "update-delay 30 20",
	  NOWHERE,
	  { NONE, NONE, { 7, 5 } },
	  CMD_SUCCESS,
	  "",
	  { NONE, { 30, 20 }, { 7, 5 } } },
	{ IN_DEF,
	  "update-delay 3600 1",
	  NOWHERE,
	  { NONE, NONE, { 7, 5 } },
	  CMD_SUCCESS,
	  "",
	  { NONE, { 3600, 1 }, { 7, 5 } } },
	{ IN_DEF,
	  "update-delay 30 30",
	  OF_INSTANCE,
	  { NONE, { 50, 40 }, { 7, 5 } },
	  CMD_SUCCESS,
	  "",
	  { NONE, { 30, 30 }, { 7, 5 } } },
	{ IN_DEF,
	  "update-delay 0",
	  OF_INSTANCE,
	  { NONE, { 50, 40 }, { 7, 5 } },
	  CMD_SUCCESS,
	  "",
	  { NONE, NONE, { 7, 5 } } },
	{ IN_DEF,
	  "update-delay 30 31",
	  OF_INSTANCE,
	  { NONE, { 50, 40 }, { 7, 5 } },
	  REFUSED,
	  WAIT_LONGER,
	  { NONE, { 50, 40 }, { 7, 5 } } },
	{ IN_DEF,
	  "update-delay 0 1",
	  NOWHERE,
	  { NONE, NONE, { 7, 5 } },
	  REFUSED,
	  WAIT_LONGER,
	  { NONE, NONE, { 7, 5 } } },
	{ IN_RED,
	  "update-delay 30 20",
	  NOWHERE,
	  { NONE, { 7, 5 }, NONE },
	  CMD_SUCCESS,
	  "",
	  { NONE, { 7, 5 }, { 30, 20 } } },
	{ IN_RED,
	  "update-delay 30 31",
	  NOWHERE,
	  { NONE, { 7, 5 }, NONE },
	  REFUSED,
	  WAIT_LONGER,
	  { NONE, { 7, 5 }, NONE } },
	/* in an instance, while the process has one: that is asked first */
	{ IN_DEF,
	  "update-delay 30",
	  OF_PROCESS,
	  { { 60, 60 }, { 60, 60 }, { 60, 60 } },
	  REFUSED,
	  NOT_WITH_GLOBAL,
	  { { 60, 60 }, { 60, 60 }, { 60, 60 } } },
	{ IN_DEF,
	  "update-delay 30 31",
	  OF_PROCESS,
	  { { 60, 45 }, { 60, 45 }, { 60, 45 } },
	  REFUSED,
	  NOT_WITH_GLOBAL,
	  { { 60, 45 }, { 60, 45 }, { 60, 45 } } },
	{ IN_RED,
	  "update-delay 30",
	  OF_PROCESS,
	  { { 60, 60 }, { 60, 60 }, { 60, 60 } },
	  REFUSED,
	  NOT_WITH_GLOBAL,
	  { { 60, 60 }, { 60, 60 }, { 60, 60 } } },

	/* the removal in an instance */
	{ IN_DEF,
	  "no update-delay",
	  OF_INSTANCE,
	  { NONE, { 50, 40 }, { 7, 5 } },
	  CMD_SUCCESS,
	  "",
	  { NONE, NONE, { 7, 5 } } },
	{ IN_DEF,
	  "no update-delay 99 77",
	  OF_INSTANCE,
	  { NONE, { 50, 40 }, { 7, 5 } },
	  CMD_SUCCESS,
	  "",
	  { NONE, NONE, { 7, 5 } } },
	{ IN_DEF,
	  "no update-delay",
	  NOWHERE,
	  { NONE, NONE, { 7, 5 } },
	  CMD_SUCCESS,
	  "",
	  { NONE, NONE, { 7, 5 } } },
	{ IN_RED,
	  "no update-delay",
	  OF_INSTANCE,
	  { NONE, { 7, 5 }, { 50, 40 } },
	  CMD_SUCCESS,
	  "",
	  { NONE, { 7, 5 }, NONE } },
	{ IN_DEF,
	  "no update-delay",
	  OF_PROCESS,
	  { { 60, 45 }, { 60, 45 }, { 60, 45 } },
	  REFUSED,
	  GLOBAL_STAYS,
	  { { 60, 45 }, { 60, 45 }, { 60, 45 } } },
	{ IN_RED,
	  "no update-delay 30",
	  OF_PROCESS,
	  { { 60, 45 }, { 60, 45 }, { 60, 45 } },
	  REFUSED,
	  GLOBAL_STAYS,
	  { { 60, 45 }, { 60, 45 }, { 60, 45 } } },

	/* outside an instance: the process and every instance */
	{ IN_TOP,
	  "bgp update-delay 30",
	  NOWHERE,
	  { NONE, NONE, NONE },
	  CMD_SUCCESS,
	  "",
	  { { 30, 30 }, { 30, 30 }, { 30, 30 } } },
	{ IN_TOP,
	  "bgp update-delay 30 20",
	  NOWHERE,
	  { NONE, NONE, NONE },
	  CMD_SUCCESS,
	  "",
	  { { 30, 20 }, { 30, 20 }, { 30, 20 } } },
	{ IN_TOP,
	  "bgp update-delay 30 30",
	  NOWHERE,
	  { NONE, NONE, NONE },
	  CMD_SUCCESS,
	  "",
	  { { 30, 30 }, { 30, 30 }, { 30, 30 } } },
	{ IN_TOP,
	  "bgp update-delay 0",
	  NOWHERE,
	  { NONE, NONE, NONE },
	  CMD_SUCCESS,
	  "",
	  { NONE, NONE, NONE } },
	{ IN_TOP,
	  "bgp update-delay 30 20",
	  OF_PROCESS,
	  { { 60, 45 }, { 60, 45 }, { 60, 45 } },
	  CMD_SUCCESS,
	  "",
	  { { 30, 20 }, { 30, 20 }, { 30, 20 } } },
	/* the process has one: no instance is asked, and each takes the new one */
	{ IN_TOP,
	  "bgp update-delay 30",
	  "an update delay of the process and another of an instance",
	  { { 60, 60 }, { 7, 5 }, { 60, 60 } },
	  CMD_SUCCESS,
	  "",
	  { { 30, 30 }, { 30, 30 }, { 30, 30 } } },
	{ IN_TOP,
	  "bgp update-delay 30 31",
	  NOWHERE,
	  { NONE, NONE, NONE },
	  REFUSED,
	  WAIT_LONGER,
	  { NONE, NONE, NONE } },
	{ IN_TOP,
	  "bgp update-delay 0 1",
	  NOWHERE,
	  { NONE, NONE, NONE },
	  REFUSED,
	  WAIT_LONGER,
	  { NONE, NONE, NONE } },
	{ IN_TOP,
	  "bgp update-delay 30 31",
	  OF_PROCESS,
	  { { 60, 45 }, { 60, 45 }, { 60, 45 } },
	  REFUSED,
	  WAIT_LONGER,
	  { { 60, 45 }, { 60, 45 }, { 60, 45 } } },
	/* the first one of the process, while an instance has its own */
	{ IN_TOP,
	  "bgp update-delay 30",
	  "an update delay of the default instance",
	  { NONE, { 10, 10 }, NONE },
	  CMD_WARNING,
	  FOUND_DEFAULT NOT_PERMITTED,
	  { NONE, { 10, 10 }, NONE } },
	{ IN_TOP,
	  "bgp update-delay 30",
	  "an update delay of VRF RED",
	  { NONE, NONE, { 20, 5 } },
	  CMD_WARNING,
	  FOUND_RED NOT_PERMITTED,
	  { NONE, NONE, { 20, 5 } } },
	{ IN_TOP,
	  "bgp update-delay 30",
	  OF_BOTH,
	  { NONE, { 10, 10 }, { 20, 5 } },
	  CMD_WARNING,
	  FOUND_DEFAULT FOUND_RED NOT_PERMITTED,
	  { NONE, { 10, 10 }, { 20, 5 } } },
	/* that is asked before the establish wait, and for an update delay of 0 too */
	{ IN_TOP,
	  "bgp update-delay 30 31",
	  OF_BOTH,
	  { NONE, { 10, 10 }, { 20, 5 } },
	  CMD_WARNING,
	  FOUND_DEFAULT FOUND_RED NOT_PERMITTED,
	  { NONE, { 10, 10 }, { 20, 5 } } },
	{ IN_TOP,
	  "bgp update-delay 0",
	  OF_BOTH,
	  { NONE, { 10, 10 }, { 20, 5 } },
	  CMD_WARNING,
	  FOUND_DEFAULT FOUND_RED NOT_PERMITTED,
	  { NONE, { 10, 10 }, { 20, 5 } } },
};

static void delay_case(struct bgp *bgp, struct bgp *red, const struct delay_case *c)
{
	static const char *const calls[] = { "first call", "second call" };
	static const char *const enter[] = { NULL, "router bgp 65001", "router bgp 65001 vrf RED" };
	static const char *const suffix[] = { "", "", ", vrf RED" };
	static const char *const delay_of[] = { "the update delay of the process",
						"the default instance", "the instance of VRF RED" };
	static const char *const wait_of[] = { "the establish wait of the process",
					       "the default instance", "the instance of VRF RED" };
	struct bgp *const instance[2] = { bgp, red };
	struct held kept[2] = { held_of(bgp), held_of(red) };
	struct delays kept_process = { bm->v_update_delay, bm->v_establish_wait };
	struct held want[2], got;
	char name[160];
	int call, i;

	bm->v_update_delay = c->start[0].delay;
	bm->v_establish_wait = c->start[0].wait;
	for (i = 0; i < 2; i++) {
		instance[i]->v_update_delay = c->start[i + 1].delay;
		instance[i]->v_establish_wait = c->start[i + 1].wait;
		want[i] = kept[i];
		want[i].update_delay = c->want[i + 1].delay;
		want[i].establish_wait = c->want[i + 1].wait;
	}

	for (call = 0; call < 2; call++) {
		probe_call(calls[call]);
		plain_give(enter[c->in], c->line, c->ret, c->text);
		probe_due("after it", delay_of[0], bm->v_update_delay, c->want[0].delay);
		probe_due("after it", wait_of[0], bm->v_establish_wait, c->want[0].wait);
		for (i = 0; i < 2; i++) {
			got = held_of(instance[i]);
			held_due(delay_of[i + 1], &got, &want[i]);
		}
	}

	bm->v_update_delay = kept_process.delay;
	bm->v_establish_wait = kept_process.wait;
	for (i = 0; i < 2; i++)
		held_to(instance[i], &kept[i]);
	snprintfrr(name, sizeof(name), "%s%s", c->line, suffix[c->in]);
	probe_end_case(name, c->start_says);
}

/*
 * The address families a neighbor is in by default: `bgp default` with an
 * address family, and its `no` form.
 *
 * Unicast and labeled unicast of one address family do not go together:
 * the second of the two is answered with the text of that conflict, which
 * names IPv4 for IPv6 too, and with success, and is not stored. Every
 * other command stores its one value. The removal asks nothing. No command
 * calls a stand-in.
 *
 * The inputs: the default instance and the instance of VRF RED, each from
 * three states: a neighbor in no address family by default, in unicast of
 * IPv4 and of IPv6, and in labeled unicast of both.
 */
struct af_command {
	const char *line;
	afi_t afi;
	safi_t safi;
	bool on;
	/* per starting state: the command meets the conflict */
	bool conflict[3];
};

#define AF_CONFLICT "% Cannot activate peer for both 'ipv4 unicast' and 'ipv4 labeled-unicast'\n"

static const char *const af_starts[] = {
	"no address family",
	"unicast of IPv4 and IPv6",
	"labeled unicast of IPv4 and IPv6",
};

static const struct af_command af_commands[] = {
	{ "bgp default ipv4-unicast", AFI_IP, SAFI_UNICAST, true, { false, false, true } },
	{ "bgp default ipv4-multicast", AFI_IP, SAFI_MULTICAST, true, {} },
	{ "bgp default ipv4-vpn", AFI_IP, SAFI_MPLS_VPN, true, {} },
	{ "bgp default ipv4-labeled-unicast",
	  AFI_IP,
	  SAFI_LABELED_UNICAST,
	  true,
	  { false, true, false } },
	{ "bgp default ipv4-flowspec", AFI_IP, SAFI_FLOWSPEC, true, {} },
	{ "bgp default ipv6-unicast", AFI_IP6, SAFI_UNICAST, true, { false, false, true } },
	{ "bgp default ipv6-multicast", AFI_IP6, SAFI_MULTICAST, true, {} },
	{ "bgp default ipv6-vpn", AFI_IP6, SAFI_MPLS_VPN, true, {} },
	{ "bgp default ipv6-labeled-unicast",
	  AFI_IP6,
	  SAFI_LABELED_UNICAST,
	  true,
	  { false, true, false } },
	{ "bgp default ipv6-flowspec", AFI_IP6, SAFI_FLOWSPEC, true, {} },
	{ "bgp default l2vpn-evpn", AFI_L2VPN, SAFI_EVPN, true, {} },
	{ "no bgp default ipv4-unicast", AFI_IP, SAFI_UNICAST, false, {} },
	{ "no bgp default ipv4-multicast", AFI_IP, SAFI_MULTICAST, false, {} },
	{ "no bgp default ipv4-vpn", AFI_IP, SAFI_MPLS_VPN, false, {} },
	{ "no bgp default ipv4-labeled-unicast", AFI_IP, SAFI_LABELED_UNICAST, false, {} },
	{ "no bgp default ipv4-flowspec", AFI_IP, SAFI_FLOWSPEC, false, {} },
	{ "no bgp default ipv6-unicast", AFI_IP6, SAFI_UNICAST, false, {} },
	{ "no bgp default ipv6-multicast", AFI_IP6, SAFI_MULTICAST, false, {} },
	{ "no bgp default ipv6-vpn", AFI_IP6, SAFI_MPLS_VPN, false, {} },
	{ "no bgp default ipv6-labeled-unicast", AFI_IP6, SAFI_LABELED_UNICAST, false, {} },
	{ "no bgp default ipv6-flowspec", AFI_IP6, SAFI_FLOWSPEC, false, {} },
	{ "no bgp default l2vpn-evpn", AFI_L2VPN, SAFI_EVPN, false, {} },
};

static void af_case(struct bgp *bgp, const char *enter, const char *suffix,
		    const struct af_command *command, int start_state)
{
	static const char *const calls[] = { "first call", "second call" };
	struct held kept = held_of(bgp);
	struct held start = kept;
	struct held want, got;
	bool conflict = command->conflict[start_state];
	char name[160];
	int call;

	memset(start.default_af, 0, sizeof(start.default_af));
	if (start_state == 1) {
		start.default_af[AFI_IP][SAFI_UNICAST] = 1;
		start.default_af[AFI_IP6][SAFI_UNICAST] = 1;
	} else if (start_state == 2) {
		start.default_af[AFI_IP][SAFI_LABELED_UNICAST] = 1;
		start.default_af[AFI_IP6][SAFI_LABELED_UNICAST] = 1;
	}
	want = start;
	if (!conflict)
		want.default_af[command->afi][command->safi] = command->on;

	held_to(bgp, &start);
	for (call = 0; call < 2; call++) {
		probe_call(calls[call]);
		plain_give(enter, command->line, CMD_SUCCESS, conflict ? AF_CONFLICT : "");
		got = held_of(bgp);
		held_due("after it", &got, &want);
	}
	held_to(bgp, &kept);
	snprintfrr(name, sizeof(name), "%s%s", command->line, suffix);
	probe_end_case(name, af_starts[start_state]);
}

void instance_cli_cases_timers(struct bgp *bgp, struct bgp *red)
{
	/* every command of an instance runs in both: the session enters the one it names */
	const struct {
		struct bgp *bgp;
		const char *enter;
		const char *suffix;
	} instances[] = {
		{ bgp, "router bgp 65001", "" },
		{ red, "router bgp 65001 vrf RED", ", vrf RED" },
	};
	size_t in, i;
	int start;

	rr_cases(bgp, red);

	for (in = 0; in < array_size(instances); in++)
		for (i = 0; i < array_size(timers_commands); i++)
			for (start = 0; start < 2; start++)
				timers_case(instances[in].bgp, instances[in].enter,
					    instances[in].suffix, &timers_commands[i], start);

	for (i = 0; i < array_size(delay_cases); i++)
		delay_case(bgp, red, &delay_cases[i]);

	for (in = 0; in < array_size(instances); in++)
		for (i = 0; i < array_size(af_commands); i++)
			for (start = 0; start < 3; start++)
				af_case(instances[in].bgp, instances[in].enter,
					instances[in].suffix, &af_commands[i], start);
}
