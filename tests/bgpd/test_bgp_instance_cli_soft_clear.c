// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Cases of the call probe of the commands of a BGP instance
 * (test_bgp_instance_cli.c, whose frame test_bgp_instance_cli.h describes)
 * for the commands that store a value and then clear every peer of the
 * instance softly, in every address family: the cluster-id,
 * client-to-client reflection, the default local preference and the
 * connected check of eBGP.
 *
 * Two stand-ins of the frame are met here: the soft clear of one peer in
 * one address family (peer_clear_soft) and the message that tells zebra
 * whether BGP restarts gracefully (bgp_zebra_send_capabilities), which the
 * clear of an instance sends after the walk of an address family. While a
 * command under test runs they record the call and do nothing else. The
 * clear of a peer answers what the case tells it to. The message answers
 * success and does not write down what zebra was told.
 *
 * Each case gives one command twice. After each of the two calls it
 * compares: the result code, the fields of `struct held` (the VRF of the
 * instance, its flags, its configured marks, the cluster-id, the default
 * local preference and what zebra was told last about graceful restart),
 * the number of calls of both stand-ins here and of the frame's four, the
 * order of all calls, the same fields AT each call, the instance each call
 * works on, the peer, the address family and the kind of every clear, the
 * argument of every message, and the reset cause of both peers of the
 * instance at each call and afterwards. What is due is typed here, command by command, from what the
 * commands did before any of them was touched. The instance, the peers and
 * the VRF that are due are the ones from before the command ran.
 *
 * All of it holds for the inputs given here and for no others: two
 * starting states (every value of `struct held` that the commands store
 * clear, or set), the default instance with two peers that never were up,
 * the second of them also in IPv6 unicast, and the instance of VRF RED
 * with two peers of its own, which the cases add and remove. The clear of
 * a peer answers success, or one of the two failures that the clear of an
 * instance has a text for. For the cluster-id the first peer is once an
 * internal one. For the message to zebra the instance was once told that
 * BGP restarts gracefully while no peer does, and once not while a peer
 * does. Every case compares what its command printed: nothing, or for a
 * clear that fails the text of each failed clear in the order of the
 * clears, and at each call of a stand-in the texts of the clears before
 * it, because the classic commands print a text when its clear has failed
 * and not when the walk has ended.
 *
 * Not seen here: a call of a function without a stand-in (the walk of the
 * peers itself, the graceful restart flags it refreshes per peer), what
 * the two functions do when they run, any field outside the structure, and
 * a handler that runs its code twice where the second run calls nothing.
 */

#include <zebra.h>

#include "command.h"
#include "linklist.h"

#include "bgpd/bgpd.h"

#include "tests/bgpd/test_bgp_instance_cli.h"

/* The most calls that a command's record keeps. */
#define CALLS_MAX PROBE_CALLS_KEPT

/* The most bytes that are kept of what a command had printed at a call. */
#define SAID_MAX 512

/* A reset cause no command of this file writes. */
#define CAUSE_BEFORE 0xee

/* The flags of an instance that the commands of this file write. */
#define PROBED_FLAGS (BGP_FLAG_NO_CLIENT_TO_CLIENT | BGP_FLAG_DISABLE_NH_CONNECTED_CHK)

/*
 * What the commands of this file store in an instance, with its VRF and
 * what zebra was told last, which none of them may change.
 */
struct held {
	vrf_id_t vrf_id;
	uint64_t flags;
	uint16_t config;
	in_addr_t cluster_id;
	uint32_t local_pref;
	enum zebra_gr_mode zebra_gr;
};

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
	/* the calls of a command that clears: c is a clear of a peer */
	const char *order;
};

static struct held held_of(const struct bgp *bgp)
{
	struct held held = {
		.vrf_id = bgp->vrf_id,
		.flags = bgp->flags,
		.config = bgp->config,
		.cluster_id = bgp->cluster_id.s_addr,
		.local_pref = bgp->default_local_pref,
		.zebra_gr = bgp->present_zebra_gr_state,
	};

	return held;
}

static void held_to(struct bgp *bgp, const struct held *held)
{
	bgp->vrf_id = held->vrf_id;
	bgp->flags = held->flags;
	bgp->config = held->config;
	bgp->cluster_id.s_addr = held->cluster_id;
	bgp->default_local_pref = held->local_pref;
	bgp->present_zebra_gr_state = held->zebra_gr;
}

static void held_due(const char *when, const struct held *got, const struct held *want)
{
	probe_due(when, "the VRF", got->vrf_id, want->vrf_id);
	probe_due(when, "the flags", got->flags, want->flags);
	probe_due(when, "the configured marks", got->config, want->config);
	probe_due(when, "the cluster-id", ntohl(got->cluster_id), ntohl(want->cluster_id));
	probe_due(when, "the default local preference", got->local_pref, want->local_pref);
	probe_due(when, "what zebra was told about graceful restart", got->zebra_gr,
		  want->zebra_gr);
}

/* The state every case starts from: all of it clear, or all of it set. */
static struct held start_held(const struct bgp *bgp, bool set)
{
	struct held held = held_of(bgp);

	if (set) {
		held.flags |= PROBED_FLAGS;
		held.config |= BGP_CONFIG_CLUSTER_ID;
		held.cluster_id = htonl(0x0a000009);
		held.local_pref = 200;
	} else {
		held.flags &= ~PROBED_FLAGS;
		held.config &= ~BGP_CONFIG_CLUSTER_ID;
		held.cluster_id = 0;
		held.local_pref = BGP_DEFAULT_LOCAL_PREF;
	}
	return held;
}

/*
 * Every call of a stand-in of the program during a command, in order: c a
 * clear of a peer, z the message to zebra about graceful restart, n the
 * notification of a peer, ? any other. With its instance and what the
 * instance held at the call.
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

	if (!strcmp(callee, "peer_clear_soft"))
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
 * Set: the reset causes of the peers stay as the command before left
 * them, and are due to stay. Else every command starts from CAUSE_BEFORE.
 */
static bool keep_causes;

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
 * are the calls that are due, "" for none, and stype the kind of the
 * clears among them. disable is the argument due for every message to
 * zebra. reset is the peer that is due to take the change of the
 * cluster-id as its reset cause, NULL for none.
 */
static void give(const struct instance *in, const char *line, const struct held *want,
		 const char *order, enum bgp_clear_type stype, bool disable,
		 const struct peer *reset)
{
	int due_calls = strlen(order);
	int in_order = 0;
	uint8_t before[2];
	struct held got;
	const char *texts;
	bool cut;
	int i, ret;

	for (i = 0; i < 2; i++) {
		if (!keep_causes)
			in->peer[i]->last_reset = CAUSE_BEFORE;
		before[i] = in->peer[i]->last_reset;
	}
	seen.calls = 0;
	seen.order[0] = '\0';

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

	probe_due("after it", "the number of clears of a peer", probe_clears(), count(order, 'c'));
	probe_due("after it", "the number of messages to zebra about graceful restart",
		  probe_gr_messages(), count(order, 'z'));
	probe_due("after it", "the number of notifications", probe_notifications(),
		  count(order, 'n'));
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
			  in->peer[0] == reset ? PEER_DOWN_CLID_CHANGE : before[0]);
		probe_due("at a call", "the reset cause of the second peer", seen.cause[i][1],
			  in->peer[1] == reset ? PEER_DOWN_CLID_CHANGE : before[1]);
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
	for (i = 0; i < probe_clears() && i < CALLS_MAX && i < in->n_clears; i++) {
		probe_due("at a clear", "another peer", probe_clear(i)->peer != in->clears[i].peer,
			  false);
		probe_due("at a clear", "the address family", probe_clear(i)->afi,
			  in->clears[i].afi);
		probe_due("at a clear", "the subsequent address family", probe_clear(i)->safi,
			  in->clears[i].safi);
		probe_due("at a clear", "the kind of clear", probe_clear(i)->stype, stype);
	}
	for (i = 0; i < probe_gr_messages() && i < CALLS_MAX; i++)
		probe_due("at a message to zebra", "graceful restart being disabled",
			  probe_gr_message(i)->disable, disable);
	for (i = 0; i < 2; i++)
		probe_due("after it",
			  i ? "the reset cause of the second peer"
			    : "the reset cause of the first peer",
			  in->peer[i]->last_reset,
			  in->peer[i] == reset ? PEER_DOWN_CLID_CHANGE : before[i]);
}

/* A command, the kind of its clear and what is due for it. */
struct command {
	const char *line;
	enum bgp_clear_type stype;
	void (*stores)(struct held *held);
	/*
	 * Per starting state (all clear, all set): the first call changes
	 * the value and clears. The second call finds the value and does
	 * nothing.
	 */
	bool clears[2];
};

static void stores_cluster_id_9(struct held *held)
{
	held->config |= BGP_CONFIG_CLUSTER_ID;
	held->cluster_id = htonl(0x0a000009);
}

static void stores_cluster_id_10(struct held *held)
{
	held->config |= BGP_CONFIG_CLUSTER_ID;
	held->cluster_id = htonl(0x0a00000a);
}

static void stores_cluster_id_number_1(struct held *held)
{
	held->config |= BGP_CONFIG_CLUSTER_ID;
	held->cluster_id = htonl(1);
}

static void stores_cluster_id_number_max(struct held *held)
{
	held->config |= BGP_CONFIG_CLUSTER_ID;
	held->cluster_id = htonl(0xffffffff);
}

/* all zero and configured: not the same as no cluster-id */
static void stores_cluster_id_zero(struct held *held)
{
	held->config |= BGP_CONFIG_CLUSTER_ID;
	held->cluster_id = 0;
}

static void stores_no_cluster_id(struct held *held)
{
	held->config &= ~BGP_CONFIG_CLUSTER_ID;
	held->cluster_id = 0;
}

/* the flag says "no": the command clears it */
static void stores_reflection(struct held *held)
{
	held->flags &= ~BGP_FLAG_NO_CLIENT_TO_CLIENT;
}

static void stores_no_reflection(struct held *held)
{
	held->flags |= BGP_FLAG_NO_CLIENT_TO_CLIENT;
}

static void stores_local_pref_200(struct held *held)
{
	held->local_pref = 200;
}

static void stores_local_pref_300(struct held *held)
{
	held->local_pref = 300;
}

static void stores_local_pref_0(struct held *held)
{
	held->local_pref = 0;
}

static void stores_local_pref_max(struct held *held)
{
	held->local_pref = 4294967295;
}

static void stores_local_pref_100(struct held *held)
{
	held->local_pref = 100;
}

static void stores_no_connected_check(struct held *held)
{
	held->flags |= BGP_FLAG_DISABLE_NH_CONNECTED_CHK;
}

static void stores_connected_check(struct held *held)
{
	held->flags &= ~BGP_FLAG_DISABLE_NH_CONNECTED_CHK;
}

static const struct command commands[] = {
	/* the cluster-id and its mark, then a clear outbound */
	{ "bgp cluster-id 10.0.0.9", BGP_CLEAR_SOFT_OUT, stores_cluster_id_9, { true, false } },
	{ "bgp cluster-id 10.0.0.10", BGP_CLEAR_SOFT_OUT, stores_cluster_id_10, { true, true } },
	{ "bgp cluster-id 1", BGP_CLEAR_SOFT_OUT, stores_cluster_id_number_1, { true, true } },
	{ "bgp cluster-id 4294967295",
	  BGP_CLEAR_SOFT_OUT,
	  stores_cluster_id_number_max,
	  { true, true } },
	/*
	 * From all clear the value is the one that is there and only the
	 * mark is new: the command clears all the same.
	 */
	{ "bgp cluster-id 0.0.0.0", BGP_CLEAR_SOFT_OUT, stores_cluster_id_zero, { true, true } },
	/* whatever the value of the command, the one that is set goes */
	{ "no bgp cluster-id", BGP_CLEAR_SOFT_OUT, stores_no_cluster_id, { false, true } },
	{ "no bgp cluster-id 10.0.0.10", BGP_CLEAR_SOFT_OUT, stores_no_cluster_id, { false, true } },

	/* a flag, then a clear outbound */
	{ "bgp client-to-client reflection", BGP_CLEAR_SOFT_OUT, stores_reflection, { false, true } },
	{ "no bgp client-to-client reflection",
	  BGP_CLEAR_SOFT_OUT,
	  stores_no_reflection,
	  { true, false } },

	/* the local preference, then a clear inbound. 100 is the default */
	{ "bgp default local-preference 200",
	  BGP_CLEAR_SOFT_IN,
	  stores_local_pref_200,
	  { true, false } },
	{ "bgp default local-preference 300",
	  BGP_CLEAR_SOFT_IN,
	  stores_local_pref_300,
	  { true, true } },
	{ "bgp default local-preference 0", BGP_CLEAR_SOFT_IN, stores_local_pref_0, { true, true } },
	{ "bgp default local-preference 4294967295",
	  BGP_CLEAR_SOFT_IN,
	  stores_local_pref_max,
	  { true, true } },
	{ "bgp default local-preference 100",
	  BGP_CLEAR_SOFT_IN,
	  stores_local_pref_100,
	  { false, true } },
	{ "no bgp default local-preference",
	  BGP_CLEAR_SOFT_IN,
	  stores_local_pref_100,
	  { false, true } },
	{ "no bgp default local-preference 300",
	  BGP_CLEAR_SOFT_IN,
	  stores_local_pref_100,
	  { false, true } },

	/* a flag, then a clear inbound */
	{ "bgp disable-ebgp-connected-route-check",
	  BGP_CLEAR_SOFT_IN,
	  stores_no_connected_check,
	  { true, false } },
	{ "no bgp disable-ebgp-connected-route-check",
	  BGP_CLEAR_SOFT_IN,
	  stores_connected_check,
	  { false, true } },
};

/* One command that clears inbound and one that clears outbound. */
static const struct command clears_in = { "bgp default local-preference 300",
					  BGP_CLEAR_SOFT_IN,
					  stores_local_pref_300,
					  { true, true } };
static const struct command removes_cluster_id = { "no bgp cluster-id",
						   BGP_CLEAR_SOFT_OUT,
						   stores_no_cluster_id,
						   { false, true } };
static const struct command clears_out = { "bgp cluster-id 10.0.0.10",
					   BGP_CLEAR_SOFT_OUT,
					   stores_cluster_id_10,
					   { true, true } };

/*
 * One command from one starting state, given twice in the instance in.
 * When the first call changes the value, every peer of the instance is
 * cleared in each of its address families: the address families in their
 * order, and in each the peers in the order of the list. The value is
 * stored before the first clear. The walk goes to its end and the command
 * succeeds whatever the clear of a peer answers. texts is what the command
 * prints for each clear when the clear fails, NULL when none fails.
 * Without a change, and on the second call, nothing is called and nothing
 * is printed.
 */
static void clear_case(const struct instance *in, const struct command *command, bool set,
		       int answer, const char *const *texts, const char *name)
{
	static const char *const calls[] = { "first call", "second call" };
	struct held start = start_held(in->bgp, set);
	struct held kept = held_of(in->bgp);
	struct held want = start;
	uint8_t causes[2] = { in->peer[0]->last_reset, in->peer[1]->last_reset };
	int call;

	command->stores(&want);
	held_to(in->bgp, &start);
	probe_clear_answers(answer);
	due_text = texts;
	due_texts = texts ? in->n_clears : 0;
	for (call = 0; call < 2; call++) {
		probe_call(calls[call]);
		give(in, command->line, &want, call == 0 && command->clears[set] ? in->order : "",
		     command->stype, false, NULL);
	}
	due_text = NULL;
	due_texts = 0;
	probe_clear_answers(0);
	in->peer[0]->last_reset = causes[0];
	in->peer[1]->last_reset = causes[1];
	held_to(in->bgp, &kept);
	probe_end_case(name, set ? "all set" : "all clear");
}

/*
 * The cluster-id while the first peer of the instance is an internal one:
 * the peer has taken the change as its reset cause when the first clear
 * comes. The second peer, an external one, is left alone. The second call
 * does nothing while the cause of the first call is still there, the third
 * does nothing from a cause that no command writes. The notification of
 * the internal peer is not seen here: it
 * is called from the file that defines it, where no stand-in gets in
 * front, and does nothing for a peer that never was up.
 */
static void cluster_id_internal_peer_case(const struct instance *in, const struct command *command,
					  bool set, const char *name)
{
	static const char *const calls[] = { "first call",
					     "second call, the cause of the first is there",
					     "third call" };
	struct held start = start_held(in->bgp, set);
	struct held kept = held_of(in->bgp);
	struct held want = start;
	struct peer saved[2] = { *in->peer[0], *in->peer[1] };
	int call, i;

	command->stores(&want);
	held_to(in->bgp, &start);
	in->peer[0]->sort = BGP_PEER_IBGP;
	for (call = 0; call < 3; call++) {
		probe_call(calls[call]);
		keep_causes = call == 1;
		if (call == 0)
			give(in, command->line, &want, "ccc", command->stype, false, in->peer[0]);
		else
			give(in, command->line, &want, "", command->stype, false, NULL);
		keep_causes = false;
		for (i = 0; i < 2; i++)
			probe_due("after it", "the session of a peer being another",
				  in->peer[i]->connection != saved[i].connection, false);
	}
	for (i = 0; i < 2; i++) {
		/* the session the case found, so that a swap fails this case only */
		in->peer[i]->connection = saved[i].connection;
		in->peer[i]->sort = saved[i].sort;
		in->peer[i]->last_reset = saved[i].last_reset;
		in->peer[i]->down_last_reset = saved[i].down_last_reset;
		in->peer[i]->reset_established = saved[i].reset_established;
		in->peer[i]->down_resettime = saved[i].down_resettime;
	}
	held_to(in->bgp, &kept);
	probe_end_case(name, set ? "all set" : "all clear");
}

/*
 * The message to zebra about graceful restart. The clear of an instance
 * sends it after the walk of an address family when what zebra was told
 * last differs from what the peers say: told that BGP restarts gracefully
 * while no peer does, zebra is told to disable it. Told nothing while a
 * peer does, zebra is told to enable it. The stand-in does not write down
 * what zebra was told, so the message repeats for every address family,
 * the ones without a peer included: 36 of them, and the three clears among
 * them. The second call does nothing. With a clear that fails, the
 * messages are the calls that come behind a text: the text of the last
 * clear of an address family is there at the message that follows it.
 */
static void zebra_case(const struct instance *in, const struct command *command, bool set,
		       bool peer_restarts, int answer, const char *const *texts, const char *name)
{
	static const char *const calls[] = { "first call", "second call" };
	/*
	 * IPv4: unicast with both peers and its message, then eight more
	 * messages. IPv6: the same with the second peer. Then two address
	 * families of nine messages each.
	 */
	static const char order[] = "cczzzzzzzzzczzzzzzzzzzzzzzzzzzzzzzzzzzz";
	struct held start = start_held(in->bgp, set);
	struct held kept = held_of(in->bgp);
	struct held want;
	struct peer saved[2] = { *in->peer[0], *in->peer[1] };
	/* a command that finds its value in place walks nothing */
	const char *first = command->clears[set] ? order : "";
	int call, i;

	start.zebra_gr = peer_restarts ? ZEBRA_GR_DISABLE : ZEBRA_GR_ENABLE;
	want = start;
	command->stores(&want);
	held_to(in->bgp, &start);
	if (peer_restarts)
		in->peer[0]->peer_gr_new_status_flag = PEER_GRACEFUL_RESTART_NEW_STATE_RESTART;
	probe_clear_answers(answer);
	due_text = texts;
	due_texts = texts ? in->n_clears : 0;
	for (call = 0; call < 2; call++) {
		probe_call(calls[call]);
		give(in, command->line, &want, call == 0 ? first : "", command->stype,
		     !peer_restarts, NULL);
	}
	due_text = NULL;
	due_texts = 0;
	probe_clear_answers(0);
	for (i = 0; i < 2; i++) {
		in->peer[i]->peer_gr_new_status_flag = saved[i].peer_gr_new_status_flag;
		in->peer[i]->flags = saved[i].flags;
		in->peer[i]->sflags = saved[i].sflags;
		in->peer[i]->last_reset = saved[i].last_reset;
	}
	held_to(in->bgp, &kept);
	probe_end_case(name, peer_restarts ? "a peer restarts gracefully"
					   : "zebra was told that BGP restarts gracefully");
}

/*
 * A number that the parser takes and the command refuses: the text, the
 * result of a refusal, nothing stored and nothing called, also when the
 * instance has a cluster-id.
 */
static void malformed_case(const struct instance *in, const char *line, bool set)
{
	struct held start = start_held(in->bgp, set);
	struct held kept = held_of(in->bgp);
	struct held got;
	int ret;

	held_to(in->bgp, &start);
	probe_call("the call");
	ret = probe_command(in->enter, line);
	probe_due("after it", "the result", ret, CMD_WARNING_CONFIG_FAILED);
	probe_due("after it", "what the command printed being another",
		  strcmp(probe_answer(), "% Malformed bgp cluster identifier\n") != 0, false);
	got = held_of(in->bgp);
	held_due("after it", &got, &start);
	probe_due("after it", "the number of clears of a peer", probe_clears(), 0);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 0);
	held_to(in->bgp, &kept);
	probe_end_case(line, set ? "all set" : "all clear");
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

void instance_cli_cases_soft_clear(struct bgp *bgp, struct bgp *red)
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
	static const struct command *const directions[] = { &clears_in, &clears_out };
	struct instance instances[2] = {
		{ .bgp = bgp, .enter = "router bgp 65001", .suffix = "", .order = "ccc" },
		{ .bgp = red,
		  .enter = "router bgp 65001 vrf RED",
		  .suffix = ", vrf RED",
		  .order = "cc" },
	};
	struct instance *def = &instances[0];
	struct instance *vrf = &instances[1];
	uint8_t kept_afc;
	char name[160];
	size_t in, i, d, a;
	int set, restarts;

	/* the VRF's instance gets two peers for these cases */
	assert(list_isempty(red->peer));
	assert(probe_setup(vrf->enter, "neighbor 192.0.2.7 remote-as 65002") == CMD_SUCCESS);
	assert(probe_setup(vrf->enter, "neighbor 192.0.2.8 remote-as 65002") == CMD_SUCCESS);
	peers_of(bgp, def->peer);
	peers_of(red, vrf->peer);
	assert(def->peer[0] == probe_peer(0) && def->peer[1] == probe_peer(1));

	/* the second peer of the default instance is in IPv6 unicast too */
	kept_afc = def->peer[1]->afc[AFI_IP6][SAFI_UNICAST];
	def->peer[1]->afc[AFI_IP6][SAFI_UNICAST] = 1;
	def->clears[0] = (struct clear_call){ def->peer[0], AFI_IP, SAFI_UNICAST };
	def->clears[1] = (struct clear_call){ def->peer[1], AFI_IP, SAFI_UNICAST };
	def->clears[2] = (struct clear_call){ def->peer[1], AFI_IP6, SAFI_UNICAST };
	def->n_clears = 3;
	vrf->clears[0] = (struct clear_call){ vrf->peer[0], AFI_IP, SAFI_UNICAST };
	vrf->clears[1] = (struct clear_call){ vrf->peer[1], AFI_IP, SAFI_UNICAST };
	vrf->n_clears = 2;

	for (in = 0; in < array_size(instances); in++)
		for (i = 0; i < array_size(commands); i++)
			for (set = 0; set < 2; set++) {
				snprintfrr(name, sizeof(name), "%s%s", commands[i].line,
					   instances[in].suffix);
				clear_case(&instances[in], &commands[i], set, 0, NULL, name);
			}

	/*
	 * Every command once more while the clear of a peer fails, so that
	 * each handler's own output is the one that has to print in time:
	 * first with nothing to tell zebra, so that the clears are the only
	 * calls.
	 */
	for (a = 0; a < array_size(answers); a++)
		for (i = 0; i < array_size(commands); i++)
			for (set = 0; set < 2; set++) {
				snprintfrr(name, sizeof(name), "%s, %s", commands[i].line,
					   answers[a].says);
				clear_case(def, &commands[i], set, answers[a].answer,
					   answers[a].texts, name);
			}

	/*
	 * And with zebra told that BGP restarts gracefully, so the walk of
	 * every address family ends with a message: calls follow each text,
	 * the last one of the command included.
	 */
	for (a = 0; a < array_size(answers); a++)
		for (i = 0; i < array_size(commands); i++)
			for (set = 0; set < 2; set++) {
				snprintfrr(name, sizeof(name), "%s, %s, %s", commands[i].line,
					   answers[a].says, set ? "all set" : "all clear");
				zebra_case(def, &commands[i], set, false, answers[a].answer,
					   answers[a].texts, name);
			}

	for (set = 0; set < 2; set++) {
		malformed_case(def, "bgp cluster-id +1", set);
		malformed_case(def, "bgp cluster-id 08", set);
	}

	cluster_id_internal_peer_case(def, &clears_out, false,
				      "bgp cluster-id 10.0.0.10, the first peer is internal");
	cluster_id_internal_peer_case(def, &removes_cluster_id, true,
				      "no bgp cluster-id, the first peer is internal");

	for (d = 0; d < array_size(directions); d++)
		for (restarts = 0; restarts < 2; restarts++)
			zebra_case(def, directions[d], false, restarts, 0, NULL,
				   directions[d]->line);

	def->peer[1]->afc[AFI_IP6][SAFI_UNICAST] = kept_afc;
	assert(probe_setup(vrf->enter, "no neighbor 192.0.2.7") == CMD_SUCCESS);
	assert(probe_setup(vrf->enter, "no neighbor 192.0.2.8") == CMD_SUCCESS);
	assert(list_isempty(red->peer));
}
