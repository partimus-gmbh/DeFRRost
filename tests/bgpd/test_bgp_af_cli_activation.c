// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Cases of the call probe of the address-family commands (test_bgp_af_cli.c,
 * whose frame test_bgp_af_cli.h describes) for the
 * activation of a neighbor, its dampening and its maximum-prefix-out. A case
 * gives its command with af_probe_command() (or probe_command() in the
 * instance's node), compares what the frame and the stand-ins of
 * test_bgp_af_cli_activation.h recorded, and leaves the fixture as it found it: the
 * steps before and behind a command are lines in a session of their own
 * whose results are dues of the case, and the reset causes that those lines
 * and the command write are put back by hand.
 *
 * What the cases name, and what they observe:
 * - the activation: a conflict of unicast and labeled-unicast refused with
 *   nothing written and no call (a neighbor, a group); the conflict of a
 *   member found after the group's activation was written (the group and
 *   the other member active, the member in conflict not, the labels of the
 *   instance not allocated); link-state with the registration answering
 *   false (refused after the activation, and a second command that finds it
 *   in place and calls nothing) and true; the call of the table manager of
 *   flowspec; bgp_timer_set() for a neighbor that becomes active by it.
 * - the removal of an activation: the two timers that peer_af_delete()
 *   cancels (event_cancel()), and nothing on a second removal.
 * - maximum-prefix-out: update_group_adjust_peer() per neighbor whose value
 *   is written, bgp_announce_route() for an Established session, a NULL
 *   family structure for a family the neighbor is not active in, given in
 *   the instance's node (IPv4 unicast).
 * - dampening: the values bgp_peer_damp_enable() gets AT the call (seconds,
 *   the defaults of the handler), the cancellation of the old values' timer
 *   when they change, the removal with any words, the refusal of a suppress
 *   value below reuse, a group in the instance's node (only the group's
 *   conf gets values).
 * Every case compares probe_calls_total() with the sum of the calls it
 * expects. The sessions of the fixture are Idle unless a case sets one.
 */

#include <zebra.h>

#include "command.h"
#include "frrevent.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_damp.h"

#include "tests/bgpd/test_bgp_af_cli.h"
#include "tests/bgpd/test_bgp_af_cli_activation.h"

#define ACTIVATION_CONFLICT                                                                       \
	"% Cannot activate peer for both 'ipv4 unicast' and 'ipv4 labeled-unicast'\n"
#define ACTIVATION_INVALID  "% Invalid value\n"
#define ACTIVATION_SUPPRESS "Suppress value cannot be less than reuse value\n"

/* What bgp_ls_register() answers while a command runs. */
static bool ls_register_answer;

/* The typed record of a call of the two dampening stand-ins, by log index. */
struct activation_damp_call {
	struct peer *peer;
	afi_t afi;
	safi_t safi;
	time_t half;
	unsigned int reuse;
	unsigned int suppress;
	time_t max;
};
static struct activation_damp_call damp_calls[PROBE_CALLS_KEPT];

bool __wrap_bgp_ls_register(struct bgp *bgp)
{
	if (!probe_running())
		return __real_bgp_ls_register(bgp);
	probe_note_call_args("bgp_ls_register", bgp, 0, 0, 0, 0, 0);
	return ls_register_answer;
}

void __wrap_bgp_zebra_init_tm_connect(struct bgp *bgp)
{
	if (probe_running())
		probe_note_call_args("bgp_zebra_init_tm_connect", bgp, 0, 0, 0, 0, 0);
	__real_bgp_zebra_init_tm_connect(bgp);
}

void __wrap_bgp_timer_set(struct peer_connection *connection)
{
	if (!probe_running()) {
		__real_bgp_timer_set(connection);
		return;
	}
	probe_note_call_args("bgp_timer_set", connection->peer->bgp, (uintptr_t)connection, 0, 0,
			     0, 0);
}

static void damp_record(const char *callee, struct peer *peer, afi_t afi, safi_t safi, time_t half,
			unsigned int reuse, unsigned int suppress, time_t max)
{
	int at = probe_calls_total();

	if (at >= 0 && at < PROBE_CALLS_KEPT) {
		damp_calls[at].peer = peer;
		damp_calls[at].afi = afi;
		damp_calls[at].safi = safi;
		damp_calls[at].half = half;
		damp_calls[at].reuse = reuse;
		damp_calls[at].suppress = suppress;
		damp_calls[at].max = max;
	}
	probe_note_call_args(callee, peer->bgp, (uintptr_t)peer, afi, safi, 0, 0);
}

void __wrap_bgp_peer_damp_enable(struct peer *peer, afi_t afi, safi_t safi, time_t half,
				 unsigned int reuse, unsigned int suppress, time_t max)
{
	if (probe_running())
		damp_record("bgp_peer_damp_enable", peer, afi, safi, half, reuse, suppress, max);
	__real_bgp_peer_damp_enable(peer, afi, safi, half, reuse, suppress, max);
}

void __wrap_bgp_peer_damp_disable(struct peer *peer, afi_t afi, safi_t safi)
{
	if (probe_running())
		damp_record("bgp_peer_damp_disable", peer, afi, safi, 0, 0, 0, 0);
	__real_bgp_peer_damp_disable(peer, afi, safi);
}

/* Record i of the log is of callee, for the instance bgp, with a0 first. */
static const struct probe_logged *activation_logged_due(const char *when, int i, const char *callee,
							struct bgp *bgp, uintptr_t a0)
{
	const struct probe_logged *record = probe_logged(i);

	probe_due(when, "the record missing", record == NULL, false);
	if (!record)
		return NULL;
	probe_due(when, "another function", strcmp(record->callee, callee) != 0, false);
	if (strcmp(record->callee, callee) != 0)
		return NULL;
	probe_due(when, "another instance", record->bgp != bgp, false);
	probe_due(when, "another first argument", record->arg[0] != a0, false);
	return record;
}

/* Record i of the log is the dampening call due, with these values. */
static void activation_damp_due(const char *when, int i, const char *callee, struct peer *peer,
				afi_t afi, safi_t safi, time_t half, unsigned int reuse,
				unsigned int suppress, time_t max)
{
	const struct activation_damp_call *call;

	if (!activation_logged_due(when, i, callee, peer->bgp, (uintptr_t)peer))
		return;
	call = &damp_calls[i];
	probe_due(when, "another afi", call->afi, afi);
	probe_due(when, "another safi", call->safi, safi);
	probe_due(when, "another half-life", call->half, half);
	probe_due(when, "another reuse value", call->reuse, reuse);
	probe_due(when, "another suppress value", call->suppress, suppress);
	probe_due(when, "another maximum", call->max, max);
}

/* Record i of the log is the cancellation of the timer at t. */
static void activation_cancel_due(const char *when, int i, struct event **t)
{
	activation_logged_due(when, i, "event_cancel", NULL, (uintptr_t)t);
}

/* Lines in the node of family in a session of their own: each succeeds. */
static void activation_steps(const char *instance, enum af_probe_family_id family,
			     const char *const *lines, int n)
{
	const char *all[8];
	int results[8];
	int i;

	assert(n >= 0 && n < (int)array_size(all));
	all[0] = af_probe_family_of(family)->enter;
	for (i = 0; i < n; i++)
		all[i + 1] = lines[i];
	probe_session(instance, all, n + 1, results);
	for (i = 0; i <= n; i++)
		probe_due(all[i], "the result of a step", results[i], CMD_SUCCESS);
}

/* The reset cause a command writes, put back by the case. */
struct activation_kept {
	struct peer *peer;
	uint8_t last_reset;
	uint32_t reset_established;
};

static struct activation_kept activation_keep(struct peer *peer)
{
	struct activation_kept kept = {
		.peer = peer,
		.last_reset = peer->last_reset,
		.reset_established = peer->reset_established,
	};

	return kept;
}

static void activation_put_back(const struct activation_kept *kept)
{
	kept->peer->last_reset = kept->last_reset;
	kept->peer->reset_established = kept->reset_established;
}

static void activation_answer_due(const char *when, const char *want)
{
	probe_due(when, "what the command printed being another",
		  strcmp(probe_answer(), want) != 0, false);
}

/* A neighbor active in IPv4 unicast, activated in IPv4 labeled-unicast. */
static void activation_conflict_neighbor_case(void)
{
	struct peer *peer = af_probe_neighbor(AF_PROBE_EBGP);
	struct activation_kept kept = activation_keep(peer);

	probe_call("neighbor 192.0.2.2 activate");
	probe_due("before it", "active in unicast", peer->afc[AFI_IP][SAFI_UNICAST], 1);
	probe_due("after it", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4L, "neighbor 192.0.2.2 activate"),
		  CMD_WARNING_CONFIG_FAILED);
	activation_answer_due("after it", ACTIVATION_CONFLICT);
	probe_due("after it", "active in labeled-unicast", peer->afc[AFI_IP][SAFI_LABELED_UNICAST],
		  0);
	probe_due("after it", "the reset cause", peer->last_reset, kept.last_reset);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 0);
	activation_put_back(&kept);
	probe_end_case("activation", "activate: a neighbor in unicast, in labeled-unicast");
}

/*
 * The group PG, active in IPv6 unicast, activated in IPv6 labeled-unicast:
 * refused on the group before its write. The text names IPv4 (kept).
 */
static void activation_conflict_group_case(void)
{
	struct peer_group *group = af_probe_group();
	struct peer *member = af_probe_neighbor(AF_PROBE_MEMBER);
	struct peer *dynamic = af_probe_neighbor(AF_PROBE_DYNAMIC);

	probe_call("neighbor PG activate");
	probe_due("after it", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_6L, "neighbor PG activate"),
		  CMD_WARNING_CONFIG_FAILED);
	activation_answer_due("after it", ACTIVATION_CONFLICT);
	probe_due("after it", "PG active", group->conf->afc[AFI_IP6][SAFI_LABELED_UNICAST], 0);
	probe_due("after it", "192.0.2.3 active", member->afc[AFI_IP6][SAFI_LABELED_UNICAST], 0);
	probe_due("after it", "192.0.2.130 active", dynamic->afc[AFI_IP6][SAFI_LABELED_UNICAST], 0);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 0);
	probe_end_case("activation", "activate: a group in unicast, in labeled-unicast");
}

/*
 * PG out of IPv6 unicast, its member 192.0.2.3 in it on its own, and
 * 192.0.2.5 and PGL out of IPv6 labeled-unicast, so that no neighbor of the
 * instance is active there and its labels are freed. Then PG in IPv6
 * labeled-unicast: the group's activation is written, 192.0.2.3 is refused,
 * 192.0.2.130 is activated, the command answers the conflict, and the
 * labels stay unallocated although two are active now (kept).
 */
static void activation_conflict_member_case(struct bgp *bgp)
{
	static const char *const out_of_6u[] = { "no neighbor PG activate",
						 "neighbor 192.0.2.3 activate" };
	static const char *const out_of_6l[] = { "no neighbor 192.0.2.5 activate",
						 "no neighbor PGL activate" };
	static const char *const back_6l[] = { "no neighbor PG activate",
					       "neighbor 192.0.2.5 activate",
					       "neighbor PGL activate" };
	static const char *const back_6u[] = { "no neighbor 192.0.2.3 activate",
					       "neighbor PG activate" };
	struct peer_group *group = af_probe_group();
	struct peer *member = af_probe_neighbor(AF_PROBE_MEMBER);
	struct peer *dynamic = af_probe_neighbor(AF_PROBE_DYNAMIC);
	struct activation_kept kept[] = { activation_keep(member), activation_keep(dynamic),
					  activation_keep(af_probe_neighbor(AF_PROBE_LABELED)) };
	uint8_t labels = bgp->allocate_mpls_labels[AFI_IP6][SAFI_UNICAST];
	size_t i;

	probe_call("neighbor PG activate");
	probe_due("before it", "the labels", labels, 1);
	activation_steps(AF_PROBE_DEF, AF_PROBE_6U, out_of_6u, array_size(out_of_6u));
	activation_steps(AF_PROBE_DEF, AF_PROBE_6L, out_of_6l, array_size(out_of_6l));
	probe_due("before it", "the labels after the steps",
		  bgp->allocate_mpls_labels[AFI_IP6][SAFI_UNICAST], 0);
	probe_due("before it", "192.0.2.3 in unicast", member->afc[AFI_IP6][SAFI_UNICAST], 1);
	probe_due("before it", "192.0.2.130 in unicast", dynamic->afc[AFI_IP6][SAFI_UNICAST], 0);

	probe_due("after it", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_6L, "neighbor PG activate"),
		  CMD_WARNING_CONFIG_FAILED);
	activation_answer_due("after it", ACTIVATION_CONFLICT);
	probe_due("after it", "PG active", group->conf->afc[AFI_IP6][SAFI_LABELED_UNICAST], 1);
	probe_due("after it", "192.0.2.3 active", member->afc[AFI_IP6][SAFI_LABELED_UNICAST], 0);
	probe_due("after it", "192.0.2.130 active", dynamic->afc[AFI_IP6][SAFI_LABELED_UNICAST], 1);
	probe_due("after it", "the labels", bgp->allocate_mpls_labels[AFI_IP6][SAFI_UNICAST], 0);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 0);

	/* the same again: active already, nothing done, success */
	probe_due("given again", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_6L, "neighbor PG activate"), CMD_SUCCESS);
	activation_answer_due("given again", "");
	probe_due("given again", "192.0.2.3 active", member->afc[AFI_IP6][SAFI_LABELED_UNICAST], 0);
	probe_due("given again", "the number of calls of all stand-ins", probe_calls_total(), 0);

	activation_steps(AF_PROBE_DEF, AF_PROBE_6L, back_6l, array_size(back_6l));
	activation_steps(AF_PROBE_DEF, AF_PROBE_6U, back_6u, array_size(back_6u));
	probe_due("behind it", "the labels", bgp->allocate_mpls_labels[AFI_IP6][SAFI_UNICAST],
		  labels);
	probe_due("behind it", "192.0.2.130 in unicast", dynamic->afc[AFI_IP6][SAFI_UNICAST], 1);
	for (i = 0; i < array_size(kept); i++)
		activation_put_back(&kept[i]);
	probe_end_case("activation", "activate: a group whose member is in the other family");
}

/*
 * Link-state on 192.0.2.2 with the registration answering false: the
 * activation is written, then the command answers "% Invalid value". Given
 * again it finds the activation in place and calls nothing.
 */
static void activation_link_state_fails_case(struct bgp *bgp)
{
	static const char *const back[] = { "no neighbor 192.0.2.2 activate" };
	struct peer *peer = af_probe_neighbor(AF_PROBE_EBGP);
	struct activation_kept kept = activation_keep(peer);

	probe_call("neighbor 192.0.2.2 activate");
	probe_due("before it", "active", peer->afc[AFI_BGP_LS][SAFI_BGP_LS], 0);
	ls_register_answer = false;
	probe_due("after it", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_LS, "neighbor 192.0.2.2 activate"),
		  CMD_WARNING_CONFIG_FAILED);
	activation_answer_due("after it", ACTIVATION_INVALID);
	probe_due("after it", "active", peer->afc[AFI_BGP_LS][SAFI_BGP_LS], 1);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 1);
	activation_logged_due("call 0", 0, "bgp_ls_register", bgp, 0);

	probe_due("given again", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_LS, "neighbor 192.0.2.2 activate"),
		  CMD_SUCCESS);
	activation_answer_due("given again", "");
	probe_due("given again", "the number of calls of all stand-ins", probe_calls_total(), 0);

	activation_steps(AF_PROBE_DEF, AF_PROBE_LS, back, array_size(back));
	probe_due("behind it", "active", peer->afc[AFI_BGP_LS][SAFI_BGP_LS], 0);
	activation_put_back(&kept);
	probe_end_case("activation", "activate: link-state, the registration fails");
}

/* Link-state on PG with the registration answering true: the members too. */
static void activation_link_state_group_case(struct bgp *bgp)
{
	static const char *const back[] = { "no neighbor PG activate" };
	struct peer_group *group = af_probe_group();
	struct peer *member = af_probe_neighbor(AF_PROBE_MEMBER);
	struct peer *dynamic = af_probe_neighbor(AF_PROBE_DYNAMIC);
	struct activation_kept kept[] = { activation_keep(member), activation_keep(dynamic) };
	size_t i;

	probe_call("neighbor PG activate");
	ls_register_answer = true;
	probe_due("after it", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_LS, "neighbor PG activate"), CMD_SUCCESS);
	activation_answer_due("after it", "");
	probe_due("after it", "PG active", group->conf->afc[AFI_BGP_LS][SAFI_BGP_LS], 1);
	probe_due("after it", "192.0.2.3 active", member->afc[AFI_BGP_LS][SAFI_BGP_LS], 1);
	probe_due("after it", "192.0.2.130 active", dynamic->afc[AFI_BGP_LS][SAFI_BGP_LS], 1);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 1);
	activation_logged_due("call 0", 0, "bgp_ls_register", bgp, 0);
	ls_register_answer = false;

	activation_steps(AF_PROBE_DEF, AF_PROBE_LS, back, array_size(back));
	probe_due("behind it", "192.0.2.3 active", member->afc[AFI_BGP_LS][SAFI_BGP_LS], 0);
	for (i = 0; i < array_size(kept); i++)
		activation_put_back(&kept[i]);
	probe_end_case("activation", "activate: link-state of a group, the registration succeeds");
}

/* Flowspec: the table manager is asked behind the activation, once. */
static void activation_flowspec_case(struct bgp *bgp)
{
	static const char *const out[] = { "no neighbor 192.0.2.4 activate" };
	struct peer *peer = af_probe_neighbor(AF_PROBE_IBGP);
	struct activation_kept kept = activation_keep(peer);

	probe_call("neighbor 192.0.2.4 activate");
	activation_steps(AF_PROBE_DEF, AF_PROBE_4F, out, array_size(out));
	probe_due("before it", "active", peer->afc[AFI_IP][SAFI_FLOWSPEC], 0);
	probe_due("after it", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4F, "neighbor 192.0.2.4 activate"),
		  CMD_SUCCESS);
	activation_answer_due("after it", "");
	probe_due("after it", "active", peer->afc[AFI_IP][SAFI_FLOWSPEC], 1);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 1);
	activation_logged_due("call 0", 0, "bgp_zebra_init_tm_connect", bgp, 0);

	probe_due("given again", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4F, "neighbor 192.0.2.4 activate"),
		  CMD_SUCCESS);
	probe_due("given again", "the number of calls of all stand-ins", probe_calls_total(), 0);
	activation_put_back(&kept);
	probe_end_case("activation", "activate: flowspec");
}

/*
 * 192.0.2.5 out of both labeled-unicast families is active in none: its
 * activation in IPv4 labeled-unicast makes it active and calls
 * bgp_timer_set() with its session.
 */
static void activation_becomes_active_case(struct bgp *bgp)
{
	static const char *const out[] = { "no neighbor 192.0.2.5 activate" };
	static const char *const back[] = { "neighbor 192.0.2.5 activate" };
	struct peer *peer = af_probe_neighbor(AF_PROBE_LABELED);
	struct activation_kept kept = activation_keep(peer);

	probe_call("neighbor 192.0.2.5 activate");
	activation_steps(AF_PROBE_DEF, AF_PROBE_4L, out, array_size(out));
	activation_steps(AF_PROBE_DEF, AF_PROBE_6L, out, array_size(out));
	probe_due("before it", "active anywhere", peer_active(peer->connection),
		  BGP_PEER_AF_UNCONFIGURED);
	probe_due("after it", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4L, "neighbor 192.0.2.5 activate"),
		  CMD_SUCCESS);
	activation_answer_due("after it", "");
	probe_due("after it", "active", peer->afc[AFI_IP][SAFI_LABELED_UNICAST], 1);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 1);
	activation_logged_due("call 0", 0, "bgp_timer_set", bgp, (uintptr_t)peer->connection);
	activation_steps(AF_PROBE_DEF, AF_PROBE_6L, back, array_size(back));
	activation_put_back(&kept);
	probe_end_case("activation", "activate: a neighbor that becomes active");
}

/*
 * The removal from IPv4 unreachability of an Idle neighbor that has no
 * update group: peer_af_delete() cancels the stale path timer and the
 * long-lived stale timer of the family. Given again: nothing.
 */
static void activation_deactivate_case(void)
{
	static const char *const back[] = { "neighbor 192.0.2.2 activate" };
	struct peer *peer = af_probe_neighbor(AF_PROBE_EBGP);
	struct peer_af *paf = peer_af_find(peer, AFI_IP, SAFI_UNREACH);
	struct activation_kept kept = activation_keep(peer);
	struct event **stalepath;
	struct event **llgr_stale;

	probe_call("no neighbor 192.0.2.2 activate");
	probe_due("before it", "the family missing", paf == NULL, false);
	if (!paf) {
		probe_end_case("activation", "deactivate: an idle neighbor");
		return;
	}
	probe_due("before it", "an update group", paf->subgroup != NULL, false);
	stalepath = &paf->t_refresh_stalepath;
	llgr_stale = &paf->t_llgr_stale;
	probe_due("after it", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4X, "no neighbor 192.0.2.2 activate"),
		  CMD_SUCCESS);
	activation_answer_due("after it", "");
	probe_due("after it", "active", peer->afc[AFI_IP][SAFI_UNREACH], 0);
	probe_due("after it", "the family", peer_af_find(peer, AFI_IP, SAFI_UNREACH) != NULL,
		  false);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 2);
	activation_cancel_due("call 0", 0, stalepath);
	activation_cancel_due("call 1", 1, llgr_stale);

	probe_due("given again", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4X, "no neighbor 192.0.2.2 activate"),
		  CMD_SUCCESS);
	probe_due("given again", "the number of calls of all stand-ins", probe_calls_total(), 0);
	activation_steps(AF_PROBE_DEF, AF_PROBE_4X, back, array_size(back));
	activation_put_back(&kept);
	probe_end_case("activation", "deactivate: an idle neighbor");
}

/* What maximum-prefix-out writes of a peer in one family, put back. */
struct activation_kept_out {
	struct peer *peer;
	uint64_t af_flags;
	uint64_t af_flags_override;
	uint32_t pmax_out;
};

static struct activation_kept_out activation_keep_out(struct peer *peer, afi_t afi, safi_t safi)
{
	struct activation_kept_out kept = {
		.peer = peer,
		.af_flags = peer->af_flags[afi][safi],
		.af_flags_override = peer->af_flags_override[afi][safi],
		.pmax_out = peer->pmax_out[afi][safi],
	};

	return kept;
}

static void activation_put_back_out(const struct activation_kept_out *kept, afi_t afi, safi_t safi)
{
	kept->peer->af_flags[afi][safi] = kept->af_flags;
	kept->peer->af_flags_override[afi][safi] = kept->af_flags_override;
	kept->peer->pmax_out[afi][safi] = kept->pmax_out;
}

/*
 * 192.0.2.2 in IPv4 multicast, Idle and then Established: the value, and
 * update_group_adjust_peer() of its family, behind it bgp_announce_route()
 * for the Established session. The removal does not look at its number.
 */
static void activation_out_neighbor_case(struct bgp *bgp, bool established)
{
	struct peer *peer = af_probe_neighbor(AF_PROBE_EBGP);
	struct peer_af *paf = peer_af_find(peer, AFI_IP, SAFI_MULTICAST);
	struct activation_kept_out kept = activation_keep_out(peer, AFI_IP, SAFI_MULTICAST);
	enum bgp_fsm_status status = peer->connection->status;
	const struct probe_logged *record;
	int calls = established ? 2 : 1;
	const char *const when[] = { "set", "removed" };
	int i;

	probe_call("neighbor 192.0.2.2 maximum-prefix-out 10");
	probe_due("before it", "the family missing", paf == NULL, false);
	probe_due("before it", "the flag", CHECK_FLAG(kept.af_flags, PEER_FLAG_MAX_PREFIX_OUT), 0);
	if (established)
		peer->connection->status = Established;
	for (i = 0; i < 2; i++) {
		probe_due(when[i], "the result",
			  af_probe_command(AF_PROBE_DEF, AF_PROBE_4M,
					   i == 0 ? "neighbor 192.0.2.2 maximum-prefix-out 10"
						  : "no neighbor 192.0.2.2 maximum-prefix-out 99"),
			  CMD_SUCCESS);
		activation_answer_due(when[i], "");
		probe_due(when[i], "the value", peer->pmax_out[AFI_IP][SAFI_MULTICAST],
			  i == 0 ? 10 : 0);
		probe_due(when[i], "the flag",
			  CHECK_FLAG(peer->af_flags[AFI_IP][SAFI_MULTICAST],
				     PEER_FLAG_MAX_PREFIX_OUT),
			  i == 0 ? PEER_FLAG_MAX_PREFIX_OUT : 0);
		probe_due(when[i], "the number of calls of all stand-ins", probe_calls_total(),
			  calls);
		activation_logged_due(when[i], 0, "update_group_adjust_peer", bgp, (uintptr_t)paf);
		if (!established)
			continue;
		record = activation_logged_due(when[i], 1, "bgp_announce_route", bgp,
					       (uintptr_t)peer);
		if (record) {
			probe_due(when[i], "another afi", record->arg[1], AFI_IP);
			probe_due(when[i], "another safi", record->arg[2], SAFI_MULTICAST);
			probe_due(when[i], "another force", record->arg[3], false);
		}
	}
	peer->connection->status = status;
	activation_put_back_out(&kept, AFI_IP, SAFI_MULTICAST);
	probe_end_case("activation", established ? "maximum-prefix-out: an established neighbor"
						 : "maximum-prefix-out: an idle neighbor");
}

/* PG in IPv4 multicast: each member in the order of the group's list. */
static void activation_out_group_case(struct bgp *bgp)
{
	struct peer_group *group = af_probe_group();
	struct peer *member = af_probe_neighbor(AF_PROBE_MEMBER);
	struct peer *dynamic = af_probe_neighbor(AF_PROBE_DYNAMIC);
	struct activation_kept_out kept[] = {
		activation_keep_out(group->conf, AFI_IP, SAFI_MULTICAST),
		activation_keep_out(member, AFI_IP, SAFI_MULTICAST),
		activation_keep_out(dynamic, AFI_IP, SAFI_MULTICAST)
	};
	struct peer_af *member_paf = peer_af_find(member, AFI_IP, SAFI_MULTICAST);
	struct peer_af *dynamic_paf = peer_af_find(dynamic, AFI_IP, SAFI_MULTICAST);
	const char *const when[] = { "set", "removed" };
	size_t k;
	int i;

	probe_call("neighbor PG maximum-prefix-out 10");
	probe_due("before it", "a family missing", member_paf == NULL || dynamic_paf == NULL,
		  false);
	for (i = 0; i < 2; i++) {
		probe_due(when[i], "the result",
			  af_probe_command(AF_PROBE_DEF, AF_PROBE_4M,
					   i == 0 ? "neighbor PG maximum-prefix-out 10"
						  : "no neighbor PG maximum-prefix-out"),
			  CMD_SUCCESS);
		activation_answer_due(when[i], "");
		probe_due(when[i], "the value of PG",
			  group->conf->pmax_out[AFI_IP][SAFI_MULTICAST], i == 0 ? 10 : 0);
		probe_due(when[i], "the value of 192.0.2.3",
			  member->pmax_out[AFI_IP][SAFI_MULTICAST], i == 0 ? 10 : 0);
		probe_due(when[i], "the value of 192.0.2.130",
			  dynamic->pmax_out[AFI_IP][SAFI_MULTICAST], i == 0 ? 10 : 0);
		probe_due(when[i], "the number of calls of all stand-ins", probe_calls_total(), 2);
		activation_logged_due(when[i], 0, "update_group_adjust_peer", bgp,
				      (uintptr_t)member_paf);
		activation_logged_due(when[i], 1, "update_group_adjust_peer", bgp,
				      (uintptr_t)dynamic_paf);
	}
	for (k = 0; k < array_size(kept); k++)
		activation_put_back_out(&kept[k], AFI_IP, SAFI_MULTICAST);
	probe_end_case("activation", "maximum-prefix-out: a group");
}

/*
 * 192.0.2.5 in the instance's node (IPv4 unicast), where it is not active:
 * the value is written and update_group_adjust_peer() gets no family.
 */
static void activation_out_inactive_case(void)
{
	struct peer *peer = af_probe_neighbor(AF_PROBE_LABELED);
	struct activation_kept_out kept = activation_keep_out(peer, AFI_IP, SAFI_UNICAST);

	probe_call("neighbor 192.0.2.5 maximum-prefix-out 10");
	probe_due("before it", "active", peer->afc[AFI_IP][SAFI_UNICAST], 0);
	probe_due("after it", "the result",
		  probe_command(AF_PROBE_DEF, "neighbor 192.0.2.5 maximum-prefix-out 10"),
		  CMD_SUCCESS);
	activation_answer_due("after it", "");
	probe_due("after it", "the value", peer->pmax_out[AFI_IP][SAFI_UNICAST], 10);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 1);
	activation_logged_due("call 0", 0, "update_group_adjust_peer", NULL, 0);
	activation_put_back_out(&kept, AFI_IP, SAFI_UNICAST);
	probe_end_case("activation", "maximum-prefix-out: a family the neighbor is not in");
}

/*
 * 192.0.2.2 in IPv4 multicast: the defaults, the same again, other values
 * (the old values' timer is cancelled), half-life only (the maximum is four
 * times it), the removal with any words, and the removal of nothing.
 */
static void activation_damp_case(void)
{
	struct peer *peer = af_probe_neighbor(AF_PROBE_EBGP);
	struct bgp_damp_config *old;

	probe_call("neighbor 192.0.2.2 dampening");
	probe_due("before it", "values", peer->damp[AFI_IP][SAFI_MULTICAST] != NULL, false);

	probe_due("defaults", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4M, "neighbor 192.0.2.2 dampening"),
		  CMD_SUCCESS);
	activation_answer_due("defaults", "");
	probe_due("defaults", "the number of calls of all stand-ins", probe_calls_total(), 1);
	activation_damp_due("defaults", 0, "bgp_peer_damp_enable", peer, AFI_IP, SAFI_MULTICAST,
			    900, 750, 2000, 3600);
	probe_due("defaults", "values", peer->damp[AFI_IP][SAFI_MULTICAST] != NULL, true);

	probe_due("again", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4M, "neighbor 192.0.2.2 dampening"),
		  CMD_SUCCESS);
	probe_due("again", "the number of calls of all stand-ins", probe_calls_total(), 1);
	activation_damp_due("again", 0, "bgp_peer_damp_enable", peer, AFI_IP, SAFI_MULTICAST, 900,
			    750, 2000, 3600);

	old = peer->damp[AFI_IP][SAFI_MULTICAST];
	probe_due("other values", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4M,
				   "neighbor 192.0.2.2 dampening 10 500 1000 20"),
		  CMD_SUCCESS);
	probe_due("other values", "the number of calls of all stand-ins", probe_calls_total(), 2);
	activation_damp_due("other values", 0, "bgp_peer_damp_enable", peer, AFI_IP,
			    SAFI_MULTICAST, 600, 500, 1000, 1200);
	activation_cancel_due("other values", 1, &old->t_reuse);

	old = peer->damp[AFI_IP][SAFI_MULTICAST];
	probe_due("half-life only", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4M, "neighbor 192.0.2.2 dampening 20"),
		  CMD_SUCCESS);
	probe_due("half-life only", "the number of calls of all stand-ins", probe_calls_total(), 2);
	activation_damp_due("half-life only", 0, "bgp_peer_damp_enable", peer, AFI_IP,
			    SAFI_MULTICAST, 1200, 750, 2000, 4800);
	activation_cancel_due("half-life only", 1, &old->t_reuse);

	old = peer->damp[AFI_IP][SAFI_MULTICAST];
	probe_due("removed", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4M,
				   "no neighbor 192.0.2.2 dampening 1 2 3 4"),
		  CMD_SUCCESS);
	activation_answer_due("removed", "");
	probe_due("removed", "the number of calls of all stand-ins", probe_calls_total(), 2);
	activation_damp_due("removed", 0, "bgp_peer_damp_disable", peer, AFI_IP, SAFI_MULTICAST, 0,
			    0, 0, 0);
	activation_cancel_due("removed", 1, &old->t_reuse);
	probe_due("removed", "values", peer->damp[AFI_IP][SAFI_MULTICAST] != NULL, false);

	probe_due("removed again", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4M, "no neighbor 192.0.2.2 dampening"),
		  CMD_SUCCESS);
	probe_due("removed again", "the number of calls of all stand-ins", probe_calls_total(), 1);
	activation_damp_due("removed again", 0, "bgp_peer_damp_disable", peer, AFI_IP,
			    SAFI_MULTICAST, 0, 0, 0, 0);
	probe_end_case("activation", "dampening: set, again, other values, removed");
}

/* Suppress below reuse is refused before any call; equal is accepted. */
static void activation_damp_refused_case(void)
{
	static const char *const back[] = { "no neighbor 192.0.2.2 dampening" };
	struct peer *peer = af_probe_neighbor(AF_PROBE_EBGP);

	probe_call("neighbor 192.0.2.2 dampening 10 2000 1000 20");
	probe_due("refused", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4M,
				   "neighbor 192.0.2.2 dampening 10 2000 1000 20"),
		  CMD_WARNING_CONFIG_FAILED);
	activation_answer_due("refused", ACTIVATION_SUPPRESS);
	probe_due("refused", "the number of calls of all stand-ins", probe_calls_total(), 0);
	probe_due("refused", "values", peer->damp[AFI_IP][SAFI_MULTICAST] != NULL, false);

	probe_due("equal", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4M,
				   "neighbor 192.0.2.2 dampening 10 1000 1000 20"),
		  CMD_SUCCESS);
	activation_answer_due("equal", "");
	probe_due("equal", "the number of calls of all stand-ins", probe_calls_total(), 1);
	activation_damp_due("equal", 0, "bgp_peer_damp_enable", peer, AFI_IP, SAFI_MULTICAST, 600,
			    1000, 1000, 1200);
	activation_steps(AF_PROBE_DEF, AF_PROBE_4M, back, array_size(back));
	probe_due("behind it", "values", peer->damp[AFI_IP][SAFI_MULTICAST] != NULL, false);
	probe_end_case("activation", "dampening: suppress below reuse");
}

/*
 * PG in the instance's node: IPv4 unicast, the group's conf only, its
 * members get no values (kept).
 */
static void activation_damp_group_case(void)
{
	struct peer_group *group = af_probe_group();
	struct peer *member = af_probe_neighbor(AF_PROBE_MEMBER);

	probe_call("neighbor PG dampening");
	probe_due("after it", "the result", probe_command(AF_PROBE_DEF, "neighbor PG dampening"),
		  CMD_SUCCESS);
	activation_answer_due("after it", "");
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 1);
	activation_damp_due("after it", 0, "bgp_peer_damp_enable", group->conf, AFI_IP,
			    SAFI_UNICAST, 900, 750, 2000, 3600);
	probe_due("after it", "values of PG", group->conf->damp[AFI_IP][SAFI_UNICAST] != NULL,
		  true);
	probe_due("after it", "values of 192.0.2.3", member->damp[AFI_IP][SAFI_UNICAST] != NULL,
		  false);
	probe_due("removed", "the result", probe_command(AF_PROBE_DEF, "no neighbor PG dampening"),
		  CMD_SUCCESS);
	probe_due("removed", "values of PG", group->conf->damp[AFI_IP][SAFI_UNICAST] != NULL,
		  false);
	probe_end_case("activation", "dampening: a group in the instance's node");
}

void af_cli_cases_activation(struct bgp *bgp, struct bgp *red)
{
	activation_conflict_neighbor_case();
	activation_conflict_group_case();
	activation_conflict_member_case(bgp);
	activation_link_state_fails_case(bgp);
	activation_link_state_group_case(bgp);
	activation_flowspec_case(bgp);
	activation_becomes_active_case(bgp);
	activation_deactivate_case();
	activation_out_neighbor_case(bgp, false);
	activation_out_neighbor_case(bgp, true);
	activation_out_group_case(bgp);
	activation_out_inactive_case();
	activation_damp_case();
	activation_damp_refused_case();
	activation_damp_group_case();
}
