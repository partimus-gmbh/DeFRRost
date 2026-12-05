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
 *   instance not allocated); link-state with zebra's link-state database
 *   refusing the registration (the activation stands and succeeds, the
 *   instance is not registered, the registration is left to the next
 *   connection to zebra; a second command finds it in place and calls
 *   nothing) and taking it (registered; the removal of the last activation
 *   takes it back); the call of the table manager of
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
 * - maximum-prefix: bgp_maximum_prefix_overflow() for an Established
 *   neighbor active in the family, with the maximum it holds AT the call;
 *   nothing for one not active there and for a removal; for a neighbor over
 *   its limit the cancelled restart timer (a timer the case arms) and the
 *   event BGP_Start, on the set and on the removal; a group: the values of
 *   its members, the event for the member over its limit, a member's
 *   removal that takes the group's values again.
 * - the addpath-tx commands: what bgp_addpath_set_peer_type() is handed
 *   (the family as the node gives it, labeled-unicast included, the type
 *   and the number), the notification behind it for an Established
 *   neighbor, the refusals of the removals with their texts (no newline)
 *   and no call, the number 0 that the removal of best-selected hands over
 *   with the type kept, a member's removal handed over as none that keeps
 *   the group's type, deterministic-med turned on by bestpath-per-AS, a
 *   group's second number of best-selected that its members get too.
 *   What bgp_addpath_set_peer_type() does for the members of a group is a
 *   call inside bgp_addpath.c: not seen, its result is compared.
 * Every case compares probe_calls_total() with the sum of the calls it
 * expects. The sessions of the fixture are Idle unless a case sets one.
 */

#include <zebra.h>

#include "command.h"
#include "frrevent.h"
/* as bgpd/bgp_ls.c: link_state.h and bgpd.h both have an enumerator UNKNOWN */
#define UNKNOWN LS_UNKNOWN
#include "link_state.h"
#undef UNKNOWN
#include "printfrr.h"
#include "zclient.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_addpath_types.h"
#include "bgpd/bgp_damp.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_ls.h"
#include "bgpd/bgp_zebra.h"

#include "tests/bgpd/test_bgp_af_cli.h"
#include "tests/bgpd/test_bgp_af_cli_activation.h"

#define ACTIVATION_CONFLICT                                                                       \
	"% Cannot activate peer for both 'ipv4 unicast' and 'ipv4 labeled-unicast'\n"
#define ACTIVATION_SUPPRESS "Suppress value cannot be less than reuse value\n"

/*
 * Whether zebra's link-state database takes the registration while a
 * command runs: ls_register() answers 0 (true) or -1 (false).
 */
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

int __wrap_ls_register(struct zclient *zclient, bool server)
{
	if (!probe_running())
		return __real_ls_register(zclient, server);
	probe_note_call_args("ls_register", NULL, (uintptr_t)zclient, server, 0, 0, 0);
	return ls_register_answer ? 0 : -1;
}

enum zclient_send_status __wrap_zclient_opaque_request_notify(struct zclient *zclient,
							      uint32_t msgtype)
{
	if (!probe_running())
		return __real_zclient_opaque_request_notify(zclient, msgtype);
	probe_note_call_args("zclient_opaque_request_notify", NULL, (uintptr_t)zclient, msgtype, 0,
			     0, 0);
	return ZCLIENT_SEND_SUCCESS;
}

void __wrap_bgp_zebra_init_tm_connect(void)
{
	if (probe_running())
		probe_note_call_args("bgp_zebra_init_tm_connect", NULL, 0, 0, 0, 0, 0);
	__real_bgp_zebra_init_tm_connect();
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

bool __wrap_bgp_maximum_prefix_overflow(struct peer *peer, afi_t afi, safi_t safi, int always)
{
	if (!probe_running())
		return __real_bgp_maximum_prefix_overflow(peer, afi, safi, always);
	probe_note_call_args("bgp_maximum_prefix_overflow", peer->bgp, (uintptr_t)peer, afi, safi,
			     always, peer->pmax[afi][safi]);
	return false;
}

void __wrap_bgp_addpath_set_peer_type(struct peer *peer, afi_t afi, safi_t safi,
				      enum bgp_addpath_strat addpath_type, uint16_t paths)
{
	if (probe_running())
		probe_note_call_args("bgp_addpath_set_peer_type", peer->bgp, (uintptr_t)peer, afi,
				     safi, addpath_type, paths);
	__real_bgp_addpath_set_peer_type(peer, afi, safi, addpath_type, paths);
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

/* Record i of the log is ls_register() of the process's zclient as a client. */
static void activation_ls_register_due(const char *when, int i)
{
	const struct probe_logged *record = activation_logged_due(when, i, "ls_register", NULL,
								  (uintptr_t)bgp_zclient);

	if (record)
		probe_due(when, "another second argument", record->arg[1], false);
}

/*
 * Link-state on 192.0.2.2 with zebra's link-state database refusing the
 * registration (ls_register() answers -1; bgp_ls_register() runs, in
 * bgp_ls_registration_update()): the activation is written, the command
 * succeeds and the instance is not registered (the registration is tried
 * again at the next connection to zebra). Given again it finds the
 * activation in place and calls nothing.
 */
static void activation_link_state_fails_case(struct bgp *bgp)
{
	static const char *const back[] = { "no neighbor 192.0.2.2 activate" };
	struct peer *peer = af_probe_neighbor(AF_PROBE_EBGP);
	struct activation_kept kept = activation_keep(peer);

	probe_call("neighbor 192.0.2.2 activate");
	probe_due("before it", "active", peer->afc[AFI_BGP_LS][SAFI_BGP_LS], 0);
	probe_due("before it", "registered", bgp_ls_is_registered(bgp), false);
	ls_register_answer = false;
	probe_due("after it", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_LS, "neighbor 192.0.2.2 activate"),
		  CMD_SUCCESS);
	activation_answer_due("after it", "");
	probe_due("after it", "active", peer->afc[AFI_BGP_LS][SAFI_BGP_LS], 1);
	probe_due("after it", "registered", bgp_ls_is_registered(bgp), false);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 1);
	activation_ls_register_due("call 0", 0);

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

/*
 * Link-state on PG with zebra's link-state database taking the
 * registration (ls_register() answers 0, the request of the producers'
 * notifications succeeds): the members are active too and the instance is
 * registered. The removal behind it, the last activation out, takes the
 * registration back (the real calls to zebra fail on the socket of -1).
 */
static void activation_link_state_group_case(struct bgp *bgp)
{
	const struct probe_logged *record;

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
	probe_due("after it", "registered", bgp_ls_is_registered(bgp), true);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 2);
	activation_ls_register_due("call 0", 0);
	record = activation_logged_due("call 1", 1, "zclient_opaque_request_notify", NULL,
				       (uintptr_t)bgp_zclient);
	if (record)
		probe_due("call 1", "another message type", record->arg[1], LINK_STATE_SYNC);
	ls_register_answer = false;

	activation_steps(AF_PROBE_DEF, AF_PROBE_LS, back, array_size(back));
	probe_due("behind it", "192.0.2.3 active", member->afc[AFI_BGP_LS][SAFI_BGP_LS], 0);
	probe_due("behind it", "registered", bgp_ls_is_registered(bgp), false);
	for (i = 0; i < array_size(kept); i++)
		activation_put_back(&kept[i]);
	probe_end_case("activation", "activate: link-state of a group, the registration succeeds");
}

/* Flowspec: the table manager is asked behind the activation, once. */
static void activation_flowspec_case(void)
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
	activation_logged_due("call 0", 0, "bgp_zebra_init_tm_connect", NULL, 0);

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

/* Maximum-prefix and the addpath-tx commands. */

/* What maximum-prefix writes of a peer in one family, put back. */
struct activation_kept_max {
	struct peer *peer;
	uint64_t af_flags;
	uint64_t af_flags_override;
	uint32_t pmax;
	uint8_t threshold;
	uint16_t restart;
	uint16_t sflags;
};

static struct activation_kept_max activation_keep_max(struct peer *peer, afi_t afi, safi_t safi)
{
	struct activation_kept_max kept = {
		.peer = peer,
		.af_flags = peer->af_flags[afi][safi],
		.af_flags_override = peer->af_flags_override[afi][safi],
		.pmax = peer->pmax[afi][safi],
		.threshold = peer->pmax_threshold[afi][safi],
		.restart = peer->pmax_restart[afi][safi],
		.sflags = peer->sflags,
	};

	return kept;
}

static void activation_put_back_max(const struct activation_kept_max *kept, afi_t afi, safi_t safi)
{
	kept->peer->af_flags[afi][safi] = kept->af_flags;
	kept->peer->af_flags_override[afi][safi] = kept->af_flags_override;
	kept->peer->pmax[afi][safi] = kept->pmax;
	kept->peer->pmax_threshold[afi][safi] = kept->threshold;
	kept->peer->pmax_restart[afi][safi] = kept->restart;
	kept->peer->sflags = kept->sflags;
}

/* The values of maximum-prefix that peer holds in family are these. */
static void activation_max_due(const char *when, const char *who, struct peer *peer, afi_t afi,
			       safi_t safi, uint32_t max, uint8_t threshold, uint16_t restart,
			       uint64_t flags)
{
	const uint64_t all = PEER_FLAG_MAX_PREFIX | PEER_FLAG_MAX_PREFIX_WARNING |
			     PEER_FLAG_MAX_PREFIX_FORCE;
	char what[64];

	snprintfrr(what, sizeof(what), "the maximum of %s", who);
	probe_due(when, what, peer->pmax[afi][safi], max);
	snprintfrr(what, sizeof(what), "the threshold of %s", who);
	probe_due(when, what, peer->pmax_threshold[afi][safi], threshold);
	snprintfrr(what, sizeof(what), "the restart of %s", who);
	probe_due(when, what, peer->pmax_restart[afi][safi], restart);
	snprintfrr(what, sizeof(what), "the flags of %s", who);
	probe_due(when, what, peer->af_flags[afi][safi] & all, flags);
}

/*
 * Record i of the log is the event BGP_Start for the session of peer, the
 * one that peer_maximum_prefix_clear_overflow() (bgpd.c) adds, and it is
 * event e of the command (af_probe_event_add()).
 */
static void activation_start_due(const char *when, int i, int e, struct peer *peer)
{
	const struct probe_logged *record = probe_logged(i);
	const struct af_probe_event_add *event = af_probe_event_add(e);

	probe_due(when, "the record missing", record == NULL, false);
	if (record) {
		probe_due(when, "another function",
			  strcmp(record->callee, "_event_add_event") != 0, false);
		if (!strcmp(record->callee, "_event_add_event"))
			probe_due(when, "another instance", record->bgp != peer->bgp, false);
	}
	probe_due(when, "the event missing", event == NULL, false);
	if (!event)
		return;
	probe_due(when, "another event function", event->func != bgp_event, false);
	probe_due(when, "another session", event->arg != peer->connection, false);
	probe_due(when, "another event", event->val, BGP_Start);
}

/* A timer that never runs: nothing runs the queue of the program. */
static void activation_never(struct event *event)
{
}

/*
 * 192.0.2.2 Established in IPv4 multicast: the values are written, then
 * bgp_maximum_prefix_overflow() is asked with always set and sees the new
 * maximum. The removal of an Established neighbor that is not over its
 * limit calls nothing. 192.0.2.5 Established in IPv4 unicast, where it is
 * not active (the instance's node): the values are written, nothing is
 * called.
 */
static void activation_max_established_case(struct bgp *bgp)
{
	struct peer *peer = af_probe_neighbor(AF_PROBE_EBGP);
	struct peer *labeled = af_probe_neighbor(AF_PROBE_LABELED);
	struct activation_kept_max kept = activation_keep_max(peer, AFI_IP, SAFI_MULTICAST);
	struct activation_kept_max kept_labeled = activation_keep_max(labeled, AFI_IP,
								      SAFI_UNICAST);
	enum bgp_fsm_status status = peer->connection->status;
	enum bgp_fsm_status status_labeled = labeled->connection->status;
	const struct probe_logged *record;

	probe_call("neighbor 192.0.2.2 maximum-prefix 10 50 restart 5 force");
	probe_due("before it", "the flag", CHECK_FLAG(kept.af_flags, PEER_FLAG_MAX_PREFIX), 0);
	probe_due("before it", "active", peer->afc[AFI_IP][SAFI_MULTICAST], 1);
	peer->connection->status = Established;
	probe_due("set", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4M,
				   "neighbor 192.0.2.2 maximum-prefix 10 50 restart 5 force"),
		  CMD_SUCCESS);
	activation_answer_due("set", "");
	activation_max_due("set", "192.0.2.2", peer, AFI_IP, SAFI_MULTICAST, 10, 50, 5,
			   PEER_FLAG_MAX_PREFIX | PEER_FLAG_MAX_PREFIX_FORCE);
	probe_due("set", "the number of calls of all stand-ins", probe_calls_total(), 1);
	record = activation_logged_due("set", 0, "bgp_maximum_prefix_overflow", bgp,
				       (uintptr_t)peer);
	if (record) {
		probe_due("set", "another afi", record->arg[1], AFI_IP);
		probe_due("set", "another safi", record->arg[2], SAFI_MULTICAST);
		probe_due("set", "another always", record->arg[3], 1);
		probe_due("set", "another maximum at the call", record->arg[4], 10);
	}

	probe_due("removed", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4M,
				   "no neighbor 192.0.2.2 maximum-prefix 99 warning-only"),
		  CMD_SUCCESS);
	activation_answer_due("removed", "");
	activation_max_due("removed", "192.0.2.2", peer, AFI_IP, SAFI_MULTICAST, 0, 0, 0, 0);
	probe_due("removed", "the number of calls of all stand-ins", probe_calls_total(), 0);
	peer->connection->status = status;
	activation_put_back_max(&kept, AFI_IP, SAFI_MULTICAST);

	probe_due("not active", "active", labeled->afc[AFI_IP][SAFI_UNICAST], 0);
	labeled->connection->status = Established;
	probe_due("not active", "the result",
		  probe_command(AF_PROBE_DEF, "neighbor 192.0.2.5 maximum-prefix 10"), CMD_SUCCESS);
	activation_answer_due("not active", "");
	activation_max_due("not active", "192.0.2.5", labeled, AFI_IP, SAFI_UNICAST, 10,
			   MAXIMUM_PREFIX_THRESHOLD_DEFAULT, 0, PEER_FLAG_MAX_PREFIX);
	probe_due("not active", "the number of calls of all stand-ins", probe_calls_total(), 0);
	labeled->connection->status = status_labeled;
	activation_put_back_max(&kept_labeled, AFI_IP, SAFI_UNICAST);
	probe_end_case("activation", "maximum-prefix: an established neighbor");
}

/*
 * peer over its limit in IPv4 multicast, the family of the cases: only a
 * change of that family's limit ends the overflow (its owner, bgpd.h).
 */
static void activation_overflow_set(struct peer *peer)
{
	SET_FLAG(peer->sflags, PEER_STATUS_PREFIX_OVERFLOW);
	peer->pmax_overflow_afi = AFI_IP;
	peer->pmax_overflow_safi = SAFI_MULTICAST;
}

/*
 * 192.0.2.2 Idle and over its limit, with the restart timer waiting: the
 * set and the removal each clear the mark, cancel the timer and add the
 * event BGP_Start for the session, in that order.
 */
static void activation_max_overflow_case(void)
{
	struct peer *peer = af_probe_neighbor(AF_PROBE_EBGP);
	struct activation_kept_max kept = activation_keep_max(peer, AFI_IP, SAFI_MULTICAST);
	const char *const when[] = { "set", "removed" };
	int i;

	probe_call("neighbor 192.0.2.2 maximum-prefix 10");
	probe_due("before it", "over the limit",
		  CHECK_FLAG(kept.sflags, PEER_STATUS_PREFIX_OVERFLOW), 0);
	probe_due("before it", "a restart timer", peer->connection->t_pmax_restart != NULL, false);
	for (i = 0; i < 2; i++) {
		activation_overflow_set(peer);
		event_add_timer(bm->master, activation_never, peer->connection, 3600,
				&peer->connection->t_pmax_restart);
		probe_due(when[i], "the result",
			  af_probe_command(AF_PROBE_DEF, AF_PROBE_4M,
					   i == 0 ? "neighbor 192.0.2.2 maximum-prefix 10"
						  : "no neighbor 192.0.2.2 maximum-prefix 10"),
			  CMD_SUCCESS);
		activation_answer_due(when[i], "");
		activation_max_due(when[i], "192.0.2.2", peer, AFI_IP, SAFI_MULTICAST,
				   i == 0 ? 10 : 0, i == 0 ? MAXIMUM_PREFIX_THRESHOLD_DEFAULT : 0,
				   0, i == 0 ? PEER_FLAG_MAX_PREFIX : 0);
		probe_due(when[i], "over the limit",
			  CHECK_FLAG(peer->sflags, PEER_STATUS_PREFIX_OVERFLOW), 0);
		probe_due(when[i], "the restart timer", peer->connection->t_pmax_restart != NULL,
			  false);
		probe_due(when[i], "the number of calls of all stand-ins", probe_calls_total(), 2);
		activation_cancel_due(when[i], 0, &peer->connection->t_pmax_restart);
		activation_start_due(when[i], 1, 0, peer);
	}
	event_cancel(&peer->connection->t_pmax_restart);
	activation_put_back_max(&kept, AFI_IP, SAFI_MULTICAST);
	probe_end_case("activation", "maximum-prefix: an idle neighbor over its limit");
}

/*
 * PG in IPv4 multicast: its members get the values, and the one over its
 * limit gets the event BGP_Start (no timer waits). The member's removal
 * takes the group's values again and clears its mark; the group's removal
 * clears the values of both members and the mark of the dynamic one.
 */
static void activation_max_group_case(void)
{
	struct peer_group *group = af_probe_group();
	struct peer *member = af_probe_neighbor(AF_PROBE_MEMBER);
	struct peer *dynamic = af_probe_neighbor(AF_PROBE_DYNAMIC);
	struct activation_kept_max kept[] = {
		activation_keep_max(group->conf, AFI_IP, SAFI_MULTICAST),
		activation_keep_max(member, AFI_IP, SAFI_MULTICAST),
		activation_keep_max(dynamic, AFI_IP, SAFI_MULTICAST)
	};
	const uint64_t flags = PEER_FLAG_MAX_PREFIX | PEER_FLAG_MAX_PREFIX_WARNING;
	size_t k;

	probe_call("neighbor PG maximum-prefix 10 warning-only");
	activation_overflow_set(member);
	probe_due("set", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4M,
				   "neighbor PG maximum-prefix 10 warning-only"),
		  CMD_SUCCESS);
	activation_answer_due("set", "");
	activation_max_due("set", "PG", group->conf, AFI_IP, SAFI_MULTICAST, 10,
			   MAXIMUM_PREFIX_THRESHOLD_DEFAULT, 0, flags);
	activation_max_due("set", "192.0.2.3", member, AFI_IP, SAFI_MULTICAST, 10,
			   MAXIMUM_PREFIX_THRESHOLD_DEFAULT, 0, flags);
	activation_max_due("set", "192.0.2.130", dynamic, AFI_IP, SAFI_MULTICAST, 10,
			   MAXIMUM_PREFIX_THRESHOLD_DEFAULT, 0, flags);
	probe_due("set", "192.0.2.3 over the limit",
		  CHECK_FLAG(member->sflags, PEER_STATUS_PREFIX_OVERFLOW), 0);
	probe_due("set", "the number of calls of all stand-ins", probe_calls_total(), 1);
	activation_start_due("set", 0, 0, member);

	activation_overflow_set(member);
	probe_due("the member removed", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4M,
				   "no neighbor 192.0.2.3 maximum-prefix"),
		  CMD_SUCCESS);
	activation_answer_due("the member removed", "");
	activation_max_due("the member removed", "192.0.2.3", member, AFI_IP, SAFI_MULTICAST, 10,
			   MAXIMUM_PREFIX_THRESHOLD_DEFAULT, 0, flags);
	probe_due("the member removed", "192.0.2.3 over the limit",
		  CHECK_FLAG(member->sflags, PEER_STATUS_PREFIX_OVERFLOW), 0);
	probe_due("the member removed", "the number of calls of all stand-ins",
		  probe_calls_total(), 1);
	activation_start_due("the member removed", 0, 0, member);

	activation_overflow_set(dynamic);
	probe_due("removed", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4M, "no neighbor PG maximum-prefix"),
		  CMD_SUCCESS);
	activation_answer_due("removed", "");
	activation_max_due("removed", "PG", group->conf, AFI_IP, SAFI_MULTICAST, 0, 0, 0, 0);
	activation_max_due("removed", "192.0.2.3", member, AFI_IP, SAFI_MULTICAST, 0, 0, 0, 0);
	activation_max_due("removed", "192.0.2.130", dynamic, AFI_IP, SAFI_MULTICAST, 0, 0, 0, 0);
	probe_due("removed", "192.0.2.130 over the limit",
		  CHECK_FLAG(dynamic->sflags, PEER_STATUS_PREFIX_OVERFLOW), 0);
	probe_due("removed", "the number of calls of all stand-ins", probe_calls_total(), 1);
	activation_start_due("removed", 0, 0, dynamic);
	for (k = 0; k < array_size(kept); k++)
		activation_put_back_max(&kept[k], AFI_IP, SAFI_MULTICAST);
	probe_end_case("activation", "maximum-prefix: a group, members over their limit");
}

#define ACTIVATION_NOT_ALL    "% Peer not currently configured to transmit all paths."
#define ACTIVATION_NOT_PER_AS "% Peer not currently configured to transmit all best path per as."

/* Record i of the log is bgp_addpath_set_peer_type() with these arguments. */
static void activation_addpath_due(const char *when, int i, struct peer *peer, afi_t afi,
				   safi_t safi, enum bgp_addpath_strat type, uint16_t paths)
{
	const struct probe_logged *record;

	record = activation_logged_due(when, i, "bgp_addpath_set_peer_type", peer->bgp,
				       (uintptr_t)peer);
	if (!record)
		return;
	probe_due(when, "another afi", record->arg[1], afi);
	probe_due(when, "another safi", record->arg[2], safi);
	probe_due(when, "another type", record->arg[3], type);
	probe_due(when, "another number of paths", record->arg[4], paths);
}

/* peer holds type and paths in family. */
static void activation_type_due(const char *when, const char *who, struct peer *peer, afi_t afi,
				safi_t safi, enum bgp_addpath_strat type, uint8_t paths)
{
	char what[64];

	snprintfrr(what, sizeof(what), "the type of %s", who);
	probe_due(when, what, peer->addpath_type[afi][safi], type);
	snprintfrr(what, sizeof(what), "the paths of %s", who);
	probe_due(when, what, peer->addpath_best_selected[afi][safi], paths);
}

/*
 * 192.0.2.2 Established in IPv4 multicast: all-paths set and removed, each
 * with the call and the notification behind it that resets the session; the
 * removal again is refused before any call, with its text without a newline.
 */
static void activation_all_paths_established_case(struct bgp *bgp)
{
	struct peer *peer = af_probe_neighbor(AF_PROBE_EBGP);
	struct activation_kept kept = activation_keep(peer);
	enum bgp_fsm_status status = peer->connection->status;
	const char *const when[] = { "set", "removed" };
	const struct probe_logged *record;
	int i;

	probe_call("neighbor 192.0.2.2 addpath-tx-all-paths");
	activation_type_due("before it", "192.0.2.2", peer, AFI_IP, SAFI_MULTICAST,
			    BGP_ADDPATH_NONE, 0);
	peer->connection->status = Established;
	for (i = 0; i < 2; i++) {
		probe_due(when[i], "the result",
			  af_probe_command(AF_PROBE_DEF, AF_PROBE_4M,
					   i == 0 ? "neighbor 192.0.2.2 addpath-tx-all-paths"
						  : "no neighbor 192.0.2.2 addpath-tx-all-paths"),
			  CMD_SUCCESS);
		activation_answer_due(when[i], "");
		activation_type_due(when[i], "192.0.2.2", peer, AFI_IP, SAFI_MULTICAST,
				    i == 0 ? BGP_ADDPATH_ALL : BGP_ADDPATH_NONE, 0);
		probe_due(when[i], "the number of calls of all stand-ins", probe_calls_total(), 2);
		activation_addpath_due(when[i], 0, peer, AFI_IP, SAFI_MULTICAST,
				       i == 0 ? BGP_ADDPATH_ALL : BGP_ADDPATH_NONE, 0);
		record = activation_logged_due(when[i], 1, "bgp_notify_send", bgp,
					       (uintptr_t)peer->connection);
		if (record) {
			probe_due(when[i], "another code", record->arg[1], BGP_NOTIFY_CEASE);
			probe_due(when[i], "another subcode", record->arg[2],
				  BGP_NOTIFY_CEASE_CONFIG_CHANGE);
		}
	}

	probe_due("removed again", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4M,
				   "no neighbor 192.0.2.2 addpath-tx-all-paths"),
		  CMD_WARNING_CONFIG_FAILED);
	activation_answer_due("removed again", ACTIVATION_NOT_ALL);
	probe_due("removed again", "the number of calls of all stand-ins", probe_calls_total(), 0);
	activation_type_due("removed again", "192.0.2.2", peer, AFI_IP, SAFI_MULTICAST,
			    BGP_ADDPATH_NONE, 0);
	peer->connection->status = status;
	activation_put_back(&kept);
	probe_end_case("activation", "addpath-tx-all-paths: an established neighbor");
}

/*
 * 192.0.2.5 in IPv4 labeled-unicast: best-selected is handed over with
 * labeled-unicast and stored in unicast. Its removal keeps the type with
 * the number 0, and the removal of all-paths behind it is refused (reading
 * unicast). Put back through all-paths and its removal.
 */
static void activation_best_selected_labeled_case(void)
{
	static const char *const back[] = { "neighbor 192.0.2.5 addpath-tx-all-paths",
					    "no neighbor 192.0.2.5 addpath-tx-all-paths" };
	struct peer *peer = af_probe_neighbor(AF_PROBE_LABELED);
	struct activation_kept kept = activation_keep(peer);

	probe_call("neighbor 192.0.2.5 addpath-tx-best-selected 3");
	activation_type_due("before it", "192.0.2.5", peer, AFI_IP, SAFI_UNICAST, BGP_ADDPATH_NONE,
			    0);
	probe_due("set", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4L,
				   "neighbor 192.0.2.5 addpath-tx-best-selected 3"),
		  CMD_SUCCESS);
	activation_answer_due("set", "");
	activation_type_due("set", "192.0.2.5 in unicast", peer, AFI_IP, SAFI_UNICAST,
			    BGP_ADDPATH_BEST_SELECTED, 3);
	activation_type_due("set", "192.0.2.5 in labeled-unicast", peer, AFI_IP,
			    SAFI_LABELED_UNICAST, BGP_ADDPATH_NONE, 0);
	probe_due("set", "the number of calls of all stand-ins", probe_calls_total(), 1);
	activation_addpath_due("set", 0, peer, AFI_IP, SAFI_LABELED_UNICAST,
			       BGP_ADDPATH_BEST_SELECTED, 3);

	probe_due("removed", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4L,
				   "no neighbor 192.0.2.5 addpath-tx-best-selected 5"),
		  CMD_SUCCESS);
	activation_answer_due("removed", "");
	activation_type_due("removed", "192.0.2.5 in unicast", peer, AFI_IP, SAFI_UNICAST,
			    BGP_ADDPATH_BEST_SELECTED, 0);
	probe_due("removed", "the number of calls of all stand-ins", probe_calls_total(), 1);
	activation_addpath_due("removed", 0, peer, AFI_IP, SAFI_LABELED_UNICAST,
			       BGP_ADDPATH_BEST_SELECTED, 0);

	probe_due("all-paths removed", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4L,
				   "no neighbor 192.0.2.5 addpath-tx-all-paths"),
		  CMD_WARNING_CONFIG_FAILED);
	activation_answer_due("all-paths removed", ACTIVATION_NOT_ALL);
	probe_due("all-paths removed", "the number of calls of all stand-ins", probe_calls_total(),
		  0);
	activation_type_due("all-paths removed", "192.0.2.5 in unicast", peer, AFI_IP,
			    SAFI_UNICAST, BGP_ADDPATH_BEST_SELECTED, 0);

	activation_steps(AF_PROBE_DEF, AF_PROBE_4L, back, array_size(back));
	activation_type_due("behind it", "192.0.2.5 in unicast", peer, AFI_IP, SAFI_UNICAST,
			    BGP_ADDPATH_NONE, 0);
	activation_put_back(&kept);
	probe_end_case("activation", "addpath-tx-best-selected: labeled-unicast, the removal");
}

/*
 * PG in IPv4 multicast with deterministic-med off: bestpath-per-AS is
 * handed over for the group only (its members follow inside bgp_addpath.c,
 * not seen) and turns deterministic-med on. The member's removal is handed
 * over with none and keeps the group's type. The group's removal takes it
 * from both members, deterministic-med stays on, and the removal again is
 * refused before any call.
 */
static void activation_per_as_group_case(struct bgp *bgp)
{
	struct peer_group *group = af_probe_group();
	struct peer *member = af_probe_neighbor(AF_PROBE_MEMBER);
	struct peer *dynamic = af_probe_neighbor(AF_PROBE_DYNAMIC);
	struct activation_kept kept[] = { activation_keep(member), activation_keep(dynamic) };
	bool dmed = CHECK_FLAG(bgp->flags, BGP_FLAG_DETERMINISTIC_MED);
	size_t i;

	probe_call("neighbor PG addpath-tx-bestpath-per-AS");
	UNSET_FLAG(bgp->flags, BGP_FLAG_DETERMINISTIC_MED);
	probe_due("set", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4M,
				   "neighbor PG addpath-tx-bestpath-per-AS"),
		  CMD_SUCCESS);
	activation_answer_due("set", "");
	activation_type_due("set", "PG", group->conf, AFI_IP, SAFI_MULTICAST,
			    BGP_ADDPATH_BEST_PER_AS, 0);
	activation_type_due("set", "192.0.2.3", member, AFI_IP, SAFI_MULTICAST,
			    BGP_ADDPATH_BEST_PER_AS, 0);
	activation_type_due("set", "192.0.2.130", dynamic, AFI_IP, SAFI_MULTICAST,
			    BGP_ADDPATH_BEST_PER_AS, 0);
	probe_due("set", "deterministic-med", !!CHECK_FLAG(bgp->flags, BGP_FLAG_DETERMINISTIC_MED),
		  true);
	/* the type call and the recalculation of deterministic-med (a stand-in of test_bgp_af_cli_redistribute.c) */
	probe_due("set", "the number of calls of all stand-ins", probe_calls_total(), 2);
	activation_addpath_due("set", 0, group->conf, AFI_IP, SAFI_MULTICAST,
			       BGP_ADDPATH_BEST_PER_AS, 0);

	probe_due("the member removed", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4M,
				   "no neighbor 192.0.2.3 addpath-tx-bestpath-per-AS"),
		  CMD_SUCCESS);
	activation_answer_due("the member removed", "");
	activation_type_due("the member removed", "192.0.2.3", member, AFI_IP, SAFI_MULTICAST,
			    BGP_ADDPATH_BEST_PER_AS, 0);
	probe_due("the member removed", "the number of calls of all stand-ins",
		  probe_calls_total(), 1);
	activation_addpath_due("the member removed", 0, member, AFI_IP, SAFI_MULTICAST,
			       BGP_ADDPATH_NONE, 0);

	probe_due("removed", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4M,
				   "no neighbor PG addpath-tx-bestpath-per-AS"),
		  CMD_SUCCESS);
	activation_answer_due("removed", "");
	activation_type_due("removed", "PG", group->conf, AFI_IP, SAFI_MULTICAST, BGP_ADDPATH_NONE,
			    0);
	activation_type_due("removed", "192.0.2.3", member, AFI_IP, SAFI_MULTICAST,
			    BGP_ADDPATH_NONE, 0);
	activation_type_due("removed", "192.0.2.130", dynamic, AFI_IP, SAFI_MULTICAST,
			    BGP_ADDPATH_NONE, 0);
	probe_due("removed", "deterministic-med",
		  !!CHECK_FLAG(bgp->flags, BGP_FLAG_DETERMINISTIC_MED), true);
	probe_due("removed", "the number of calls of all stand-ins", probe_calls_total(), 1);
	activation_addpath_due("removed", 0, group->conf, AFI_IP, SAFI_MULTICAST, BGP_ADDPATH_NONE,
			       0);

	probe_due("removed again", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4M,
				   "no neighbor PG addpath-tx-bestpath-per-AS"),
		  CMD_WARNING_CONFIG_FAILED);
	activation_answer_due("removed again", ACTIVATION_NOT_PER_AS);
	probe_due("removed again", "the number of calls of all stand-ins", probe_calls_total(), 0);

	COND_FLAG(bgp->flags, BGP_FLAG_DETERMINISTIC_MED, dmed);
	for (i = 0; i < array_size(kept); i++)
		activation_put_back(&kept[i]);
	probe_end_case("activation", "addpath-tx-bestpath-per-AS: a group, deterministic-med");
}

/*
 * PG in IPv4 multicast: best-selected 2 reaches its members, best-selected
 * 4 reaches them too: they held the group's number (bgp_addpath.c, a
 * changed number of the same type). Put back
 * through all-paths and its removal, which take the number to 0.
 */
static void activation_best_selected_group_case(void)
{
	static const char *const back[] = { "neighbor PG addpath-tx-all-paths",
					    "no neighbor PG addpath-tx-all-paths" };
	struct peer_group *group = af_probe_group();
	struct peer *member = af_probe_neighbor(AF_PROBE_MEMBER);
	struct peer *dynamic = af_probe_neighbor(AF_PROBE_DYNAMIC);
	struct activation_kept kept[] = { activation_keep(member), activation_keep(dynamic) };
	size_t i;

	probe_call("neighbor PG addpath-tx-best-selected 4");
	probe_due("first", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4M,
				   "neighbor PG addpath-tx-best-selected 2"),
		  CMD_SUCCESS);
	activation_answer_due("first", "");
	activation_type_due("first", "PG", group->conf, AFI_IP, SAFI_MULTICAST,
			    BGP_ADDPATH_BEST_SELECTED, 2);
	activation_type_due("first", "192.0.2.3", member, AFI_IP, SAFI_MULTICAST,
			    BGP_ADDPATH_BEST_SELECTED, 2);
	activation_type_due("first", "192.0.2.130", dynamic, AFI_IP, SAFI_MULTICAST,
			    BGP_ADDPATH_BEST_SELECTED, 2);
	probe_due("first", "the number of calls of all stand-ins", probe_calls_total(), 1);
	activation_addpath_due("first", 0, group->conf, AFI_IP, SAFI_MULTICAST,
			       BGP_ADDPATH_BEST_SELECTED, 2);

	probe_due("after it", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4M,
				   "neighbor PG addpath-tx-best-selected 4"),
		  CMD_SUCCESS);
	activation_answer_due("after it", "");
	activation_type_due("after it", "PG", group->conf, AFI_IP, SAFI_MULTICAST,
			    BGP_ADDPATH_BEST_SELECTED, 4);
	activation_type_due("after it", "192.0.2.3", member, AFI_IP, SAFI_MULTICAST,
			    BGP_ADDPATH_BEST_SELECTED, 4);
	activation_type_due("after it", "192.0.2.130", dynamic, AFI_IP, SAFI_MULTICAST,
			    BGP_ADDPATH_BEST_SELECTED, 4);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 1);
	activation_addpath_due("after it", 0, group->conf, AFI_IP, SAFI_MULTICAST,
			       BGP_ADDPATH_BEST_SELECTED, 4);

	activation_steps(AF_PROBE_DEF, AF_PROBE_4M, back, array_size(back));
	activation_type_due("behind it", "PG", group->conf, AFI_IP, SAFI_MULTICAST,
			    BGP_ADDPATH_NONE, 0);
	activation_type_due("behind it", "192.0.2.3", member, AFI_IP, SAFI_MULTICAST,
			    BGP_ADDPATH_NONE, 0);
	activation_type_due("behind it", "192.0.2.130", dynamic, AFI_IP, SAFI_MULTICAST,
			    BGP_ADDPATH_NONE, 0);
	for (i = 0; i < array_size(kept); i++)
		activation_put_back(&kept[i]);
	probe_end_case("activation", "addpath-tx-best-selected: a group, a second number");
}

void af_cli_cases_activation(struct bgp *bgp, struct bgp *red)
{
	activation_conflict_neighbor_case();
	activation_conflict_group_case();
	activation_conflict_member_case(bgp);
	activation_link_state_fails_case(bgp);
	activation_link_state_group_case(bgp);
	activation_flowspec_case();
	activation_becomes_active_case(bgp);
	activation_deactivate_case();
	activation_out_neighbor_case(bgp, false);
	activation_out_neighbor_case(bgp, true);
	activation_out_group_case(bgp);
	activation_out_inactive_case();
	activation_damp_case();
	activation_damp_refused_case();
	activation_damp_group_case();
	activation_max_established_case(bgp);
	activation_max_overflow_case();
	activation_max_group_case();
	activation_all_paths_established_case(bgp);
	activation_best_selected_labeled_case();
	activation_per_as_group_case(bgp);
	activation_best_selected_group_case();
}
