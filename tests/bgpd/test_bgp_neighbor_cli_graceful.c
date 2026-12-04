// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Cases of the call probe of the neighbor commands (test_bgp_neighbor_cli.c,
 * whose frame test_bgp_neighbor_cli.h describes) for graceful restart,
 * graceful shutdown and the role of a neighbor.
 *
 * What a case compares: the result, the bytes the command printed, the
 * number of calls of all stand-ins, each call in its order with its
 * function and the arguments named at the case, and the state of the
 * peers it names. At each call it takes (probe_at_call) what the command
 * had printed so far, the mode of graceful restart and one watched flag of
 * one peer. The neighbors: the external neighbor 192.0.2.2, the internal
 * one 192.0.2.4, the neighbor on the interface r1-eth0, the group PG with
 * its members 192.0.2.3 and 192.0.2.130 (the dynamic one), and a group
 * EMPTY without members that one case makes and removes, all of the
 * default instance. A case sets the start it needs by hand (a mode of
 * graceful restart through bgp_peer_move_to_gr_mode() outside the
 * command, flags, the role, the sort, what zebra was told last, what the
 * stand-ins answer) and puts back what it compares and what the command
 * writes.
 *
 * The inputs of the graceful restart cases: the instance's own mode is the
 * helper mode (checked before each case), and no other peer of the
 * instance has the restarting flag (checked too), so a message to zebra is
 * due exactly when the neighbor ends in the restarting mode and zebra was
 * told that BGP does not restart gracefully, or the other way round.
 *
 * Not seen: the calls inside bgpd.c of functions of bgpd.c (the session
 * reset of a strict role shows as the BGP_Stop event), what the
 * announcement behind the clear of graceful shutdown does (no stand-in:
 * update_group_adjust_peer() and bgp_announce_route() return early for a
 * session that is not established, which no neighbor here has), the
 * second bgp_peer_gr_flags_update() of graceful-restart-disable (no call
 * of a stand-in), and the paths that no input of the classic CLI reaches
 * (an error of the state machine of graceful restart, an unknown role
 * name, a failed lookup inside the clear).
 */

#include <zebra.h>

#include "bgpd/bgpd.h"
#include "bgpd/bgp_cfg.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_neighbor_cfg.h"
#include "bgpd/bgp_open.h"
#include "bgpd/bgp_packet.h"

#include "tests/bgpd/test_bgp_neighbor_cli.h"
#include "tests/bgpd/test_bgp_neighbor_cli_graceful.h"

#define DEF	 "router bgp 65001"
#define NOTE	 "Graceful restart configuration changed, reset this peer to take effect\n"
#define INVALID	 "% Invalid value\n"
#define CONFLICT "% Can't set override-capability and strict-capability-match at the same time\n"
#define SOFT(host)                                                                                \
	"% BGP: Inbound soft reconfig for " host " not possible as it\n"                          \
	"      has neither refresh capability, nor inbound soft reconfig\n"
#define NO_MEMBER(group)  "% BGP: No Unknown peer belonging to peer-group " group " is configured\n"
#define INTERNAL	  "% External roles can be set only on eBGP session\n"
#define GRACEFUL_AT_MAX	  8
#define GRACEFUL_TEXT_MAX 512

/* What a case puts back of a peer. */
struct graceful_kept {
	struct peer *peer;
	uint64_t flags;
	uint64_t flags_override;
	uint16_t sflags;
	uint8_t last_reset;
	uint32_t reset_established;
	enum peer_mode mode;
	uint8_t gr_status;
	uint8_t local_role;
	enum bgp_peer_sort sort;
};

static struct graceful_kept graceful_kept_of(struct peer *peer)
{
	struct graceful_kept kept = {
		.peer = peer,
		.flags = peer->flags,
		.flags_override = peer->flags_override,
		.sflags = peer->sflags,
		.last_reset = peer->last_reset,
		.reset_established = peer->reset_established,
		.mode = peer->peer_gr_present_state,
		.gr_status = peer->peer_gr_new_status_flag,
		.local_role = peer->local_role,
		.sort = peer->sort,
	};

	return kept;
}

static void graceful_kept_to(const struct graceful_kept *kept)
{
	struct peer *peer = kept->peer;

	peer->flags = kept->flags;
	peer->flags_override = kept->flags_override;
	peer->sflags = kept->sflags;
	peer->last_reset = kept->last_reset;
	peer->reset_established = kept->reset_established;
	peer->peer_gr_present_state = kept->mode;
	peer->peer_gr_new_status_flag = kept->gr_status;
	peer->local_role = kept->local_role;
	peer->sort = kept->sort;
}

/* What a case puts back of the instance. */
struct graceful_instance_kept {
	enum zebra_gr_mode told;
	bool defer_evaluated;
};

static struct graceful_instance_kept graceful_instance_kept_of(struct bgp *bgp)
{
	struct graceful_instance_kept kept = {
		.told = bgp->present_zebra_gr_state,
		.defer_evaluated = bgp->gr_select_defer_evaluated,
	};

	return kept;
}

static void graceful_instance_kept_to(struct bgp *bgp, const struct graceful_instance_kept *kept)
{
	bgp->present_zebra_gr_state = kept->told;
	bgp->gr_select_defer_evaluated = kept->defer_evaluated;
}

/* What the case takes at each call (index of the call in the command). */
static struct {
	struct peer *peer;
	uint64_t flag;
	uint64_t flag_at[GRACEFUL_AT_MAX];
	enum peer_mode mode_at[GRACEFUL_AT_MAX];
	char answer_at[GRACEFUL_AT_MAX][GRACEFUL_TEXT_MAX];
	bool answer_fits[GRACEFUL_AT_MAX];
} at;

static void graceful_at_call(const char *callee, struct bgp *bgp)
{
	int i = probe_calls_total() - 1;

	if (i < 0 || i >= GRACEFUL_AT_MAX)
		return;
	at.flag_at[i] = at.peer ? CHECK_FLAG(at.peer->flags, at.flag) : 0;
	at.mode_at[i] = at.peer ? at.peer->peer_gr_present_state : PEER_INVALID;
	at.answer_fits[i] = strlcpy(at.answer_at[i], probe_answer(), GRACEFUL_TEXT_MAX) <
			    GRACEFUL_TEXT_MAX;
}

static void graceful_watch(struct peer *peer, uint64_t flag)
{
	memset(&at, 0, sizeof(at));
	at.peer = peer;
	at.flag = flag;
	probe_at_call = graceful_at_call;
}

static void graceful_unwatch(void)
{
	probe_at_call = NULL;
	memset(&at, 0, sizeof(at));
}

/* What the command had printed at call i was want. */
static void graceful_printed_at_due(const char *when, int i, const char *want)
{
	probe_due(when, "the record of what was printed missing",
		  i < 0 || i >= GRACEFUL_AT_MAX || !at.answer_fits[i], false);
	if (i < 0 || i >= GRACEFUL_AT_MAX || !at.answer_fits[i])
		return;
	probe_due(when, "what was printed at the call being another",
		  strcmp(at.answer_at[i], want) != 0, false);
}

static void graceful_answer_due(const char *want)
{
	probe_due("after it", "what the command printed being another",
		  strcmp(probe_answer(), want) != 0, false);
}

/* Record i of the log is a call of callee with a0 first. */
static bool graceful_logged_due(const char *when, int i, const char *callee, uintptr_t a0)
{
	const struct probe_logged *record = probe_logged(i);

	probe_due(when, "the record missing", record == NULL, false);
	if (!record)
		return false;
	probe_due(when, "another function", strcmp(record->callee, callee) != 0, false);
	/* the arguments of a record are those of its own function */
	if (strcmp(record->callee, callee) != 0)
		return false;
	probe_due(when, "another first argument", record->arg[0] != a0, false);
	return true;
}

/* Record i is the message to zebra for bgp, saying disable. */
static void graceful_message_due(const char *when, int i, struct bgp *bgp, bool disable)
{
	if (!graceful_logged_due(when, i, "bgp_zebra_send_capabilities", disable))
		return;
	probe_due(when, "another instance", probe_logged(i)->bgp != bgp, false);
}

/* Record i is the soft clear of peer in one address family and direction. */
static void graceful_clear_due(const char *when, int i, struct peer *peer, afi_t afi, safi_t safi,
			       enum bgp_clear_type stype)
{
	const struct probe_logged *record = probe_logged(i);

	if (!graceful_logged_due(when, i, "peer_clear_soft", (uintptr_t)peer))
		return;
	probe_due(when, "another instance", record->bgp != peer->bgp, false);
	probe_due(when, "another address family", record->arg[1], afi);
	probe_due(when, "another sub-address family", record->arg[2], safi);
	probe_due(when, "another direction", record->arg[3], stype);
}

/* Record i is the role capability with action to the session of peer. */
static void graceful_capability_due(const char *when, int i, struct peer *peer, int action)
{
	const struct probe_logged *record = probe_logged(i);

	if (!graceful_logged_due(when, i, "bgp_capability_send", (uintptr_t)peer->connection))
		return;
	probe_due(when, "another instance", record->bgp != peer->bgp, false);
	probe_due(when, "another address family", record->arg[1], AFI_IP);
	probe_due(when, "another sub-address family", record->arg[2], SAFI_UNICAST);
	probe_due(when, "another capability", record->arg[3], CAPABILITY_CODE_ROLE);
	probe_due(when, "another action", record->arg[4], action);
}

/* Record i is event k of the command: BGP_Stop of the session of peer. */
static void graceful_event_due(const char *when, int i, int k, struct peer *peer)
{
	const struct probe_event_add *event = probe_event_add(k);
	const struct probe_logged *record = probe_logged(i);

	probe_due(when, "the record missing", record == NULL, false);
	if (record)
		probe_due(when, "another function than an event",
			  strcmp(record->callee, "_event_add_event") != 0, false);
	probe_due(when, "the event missing", event == NULL, false);
	if (!event)
		return;
	probe_due(when, "another function", event->func != bgp_event, false);
	probe_due(when, "another session", event->arg != peer->connection, false);
	probe_due(when, "another event", event->val, BGP_Stop);
}

/* The neighbor is activated in IPv4 unicast and in no other address family. */
static void graceful_ipv4_unicast_only_due(struct peer *peer)
{
	afi_t afi;
	safi_t safi;

	FOREACH_AFI_SAFI (afi, safi)
		probe_due("before it", "an address family of the fixture", peer->afc[afi][safi],
			  afi == AFI_IP && safi == SAFI_UNICAST);
}

/* ---- graceful restart: the six commands, through the classic CLI ---- */

/*
 * The inputs of the graceful restart cases (see the head of the file): the
 * mode of the instance, no other peer with the restarting flag.
 */
static void graceful_gr_inputs_due(struct bgp *bgp, const struct peer *except)
{
	struct listnode *node;
	struct peer *other;

	probe_due("before it", "the mode of the instance", bgp->global_gr_present_state,
		  GLOBAL_HELPER);
	for (ALL_LIST_ELEMENTS_RO(bgp->peer, node, other))
		if (other != except)
			probe_due("before it", "another peer with the restarting flag",
				  CHECK_FLAG(other->flags, PEER_FLAG_GRACEFUL_RESTART), 0);
}

/*
 * A command of the mode on the external neighbor: its start, what zebra
 * was told last and what the message answers, then what is due: the mode,
 * whether the session is reset (the notification of the configuration
 * change, which answers false, and the reset, both from bgp_fsm.c),
 * whether a message to zebra is tried and with which argument, the bytes,
 * the result.
 */
static const struct graceful_gr_form {
	const char *start;
	const char *line;
	enum peer_mode from;
	enum zebra_gr_mode told;
	int answer;
	enum peer_mode to;
	bool reset;
	bool message;
	bool disable;
	const char *text;
	int result;
} graceful_gr_forms[] = {
	{ "graceful-restart from the inherited mode", "neighbor 192.0.2.2 graceful-restart",
	  PEER_GLOBAL_INHERIT, ZEBRA_GR_DISABLE, BGP_GR_SUCCESS, PEER_GR, true, true, false, NOTE,
	  CMD_SUCCESS },
	{ "graceful-restart, the message fails", "neighbor 192.0.2.2 graceful-restart",
	  PEER_GLOBAL_INHERIT, ZEBRA_GR_DISABLE, BGP_GR_FAILURE, PEER_GR, true, true, false,
	  NOTE INVALID, CMD_WARNING_CONFIG_FAILED },
	/* nothing to do: no message, although one would be due */
	{ "graceful-restart in place", "neighbor 192.0.2.2 graceful-restart", PEER_GR,
	  ZEBRA_GR_DISABLE, BGP_GR_SUCCESS, PEER_GR, false, false, false, "", CMD_SUCCESS },
	{ "no graceful-restart from the restarting mode", "no neighbor 192.0.2.2 graceful-restart",
	  PEER_GR, ZEBRA_GR_ENABLE, BGP_GR_SUCCESS, PEER_GLOBAL_INHERIT, true, true, true, NOTE,
	  CMD_SUCCESS },
	/* kept: the failed message is not looked at */
	{ "no graceful-restart, the message fails", "no neighbor 192.0.2.2 graceful-restart",
	  PEER_GR, ZEBRA_GR_ENABLE, BGP_GR_FAILURE, PEER_GLOBAL_INHERIT, true, true, true, NOTE,
	  CMD_SUCCESS },
	/* kept: the message and the note also where the step has nothing to do */
	{ "no graceful-restart with nothing to do", "no neighbor 192.0.2.2 graceful-restart",
	  PEER_GLOBAL_INHERIT, ZEBRA_GR_ENABLE, BGP_GR_SUCCESS, PEER_GLOBAL_INHERIT, false, true,
	  true, NOTE, CMD_SUCCESS },
	{ "no graceful-restart keeps the helper mode", "no neighbor 192.0.2.2 graceful-restart",
	  PEER_HELPER, ZEBRA_GR_DISABLE, BGP_GR_SUCCESS, PEER_HELPER, false, false, false, NOTE,
	  CMD_SUCCESS },
	/* the helper mode is the instance's: no session reset */
	{ "graceful-restart-helper from the inherited mode, the message fails",
	  "neighbor 192.0.2.2 graceful-restart-helper", PEER_GLOBAL_INHERIT, ZEBRA_GR_ENABLE,
	  BGP_GR_FAILURE, PEER_HELPER, false, true, true, NOTE INVALID, CMD_WARNING_CONFIG_FAILED },
	{ "graceful-restart-helper from the restarting mode",
	  "neighbor 192.0.2.2 graceful-restart-helper", PEER_GR, ZEBRA_GR_ENABLE, BGP_GR_SUCCESS,
	  PEER_HELPER, true, true, true, NOTE, CMD_SUCCESS },
	{ "graceful-restart-helper in place", "neighbor 192.0.2.2 graceful-restart-helper",
	  PEER_HELPER, ZEBRA_GR_ENABLE, BGP_GR_SUCCESS, PEER_HELPER, false, false, false, "",
	  CMD_SUCCESS },
	{ "no graceful-restart-helper from the helper mode",
	  "no neighbor 192.0.2.2 graceful-restart-helper", PEER_HELPER, ZEBRA_GR_DISABLE,
	  BGP_GR_SUCCESS, PEER_GLOBAL_INHERIT, false, false, false, NOTE, CMD_SUCCESS },
	{ "no graceful-restart-helper keeps the restarting mode",
	  "no neighbor 192.0.2.2 graceful-restart-helper", PEER_GR, ZEBRA_GR_DISABLE,
	  BGP_GR_SUCCESS, PEER_GR, false, false, false, "", CMD_SUCCESS },
	{ "graceful-restart-disable from the inherited mode",
	  "neighbor 192.0.2.2 graceful-restart-disable", PEER_GLOBAL_INHERIT, ZEBRA_GR_ENABLE,
	  BGP_GR_SUCCESS, PEER_DISABLE, true, true, true, "", CMD_SUCCESS },
	{ "graceful-restart-disable, the message fails",
	  "neighbor 192.0.2.2 graceful-restart-disable", PEER_GLOBAL_INHERIT, ZEBRA_GR_ENABLE,
	  BGP_GR_FAILURE, PEER_DISABLE, true, true, true, INVALID, CMD_WARNING_CONFIG_FAILED },
	{ "no graceful-restart-disable from the disabled mode",
	  "no neighbor 192.0.2.2 graceful-restart-disable", PEER_DISABLE, ZEBRA_GR_DISABLE,
	  BGP_GR_SUCCESS, PEER_GLOBAL_INHERIT, true, false, false, "", CMD_SUCCESS },
	{ "no graceful-restart-disable with nothing to do",
	  "no neighbor 192.0.2.2 graceful-restart-disable", PEER_GLOBAL_INHERIT, ZEBRA_GR_ENABLE,
	  BGP_GR_SUCCESS, PEER_GLOBAL_INHERIT, false, false, false, "", CMD_SUCCESS },
};

static void graceful_gr_case(const struct graceful_gr_form *f)
{
	struct peer *peer = probe_neighbor(PROBE_EBGP);
	struct bgp *bgp = peer->bgp;
	struct graceful_kept kept = graceful_kept_of(peer);
	struct graceful_instance_kept instance = graceful_instance_kept_of(bgp);
	int calls = (f->reset ? 2 : 0) + (f->message ? 1 : 0);

	probe_call(f->line);
	graceful_gr_inputs_due(bgp, peer);
	bgp_peer_move_to_gr_mode(peer, f->from);
	peer->last_reset = PEER_DOWN_NONE;
	bgp->present_zebra_gr_state = f->told;
	probe_gr_message_answers(f->answer, false);
	graceful_watch(peer, PEER_FLAG_GRACEFUL_RESTART);
	probe_due("after it", "the result", probe_command(DEF, f->line), f->result);
	graceful_answer_due(f->text);
	probe_due("after it", "the mode", peer->peer_gr_present_state, f->to);
	probe_due("after it", "the restarting flag",
		  CHECK_FLAG(peer->flags, PEER_FLAG_GRACEFUL_RESTART),
		  f->to == PEER_GR ? PEER_FLAG_GRACEFUL_RESTART : 0);
	probe_due("after it", "the reset cause", peer->last_reset,
		  f->reset ? PEER_DOWN_CAPABILITY_CHANGE : PEER_DOWN_NONE);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), calls);
	probe_due("after it", "the number of messages to zebra", probe_gr_messages(), f->message);
	if (f->reset) {
		graceful_logged_due("first", 0, "peer_notify_config_change",
				    (uintptr_t)peer->connection);
		graceful_logged_due("second", 1, "bgp_session_reset", (uintptr_t)peer);
		probe_due("at the reset", "the mode", at.mode_at[1], f->to);
	}
	if (f->message) {
		graceful_message_due("at the message", calls - 1, bgp, f->disable);
		probe_due("at the message", "the mode", at.mode_at[calls - 1], f->to);
		/* the note and the text of a failure come behind the message */
		graceful_printed_at_due("at the message", calls - 1, "");
	}
	probe_gr_message_answers(BGP_GR_SUCCESS, false);
	graceful_unwatch();
	graceful_kept_to(&kept);
	graceful_instance_kept_to(bgp, &instance);
	probe_end_case("graceful", f->start);
}

/*
 * graceful-restart on the group: the group's mode, then per member in the
 * order of the list its mode, the notification and the session reset,
 * then the message to zebra (the members now restart) and the note.
 */
static void graceful_gr_group_case(void)
{
	struct peer *conf = probe_group()->conf;
	struct peer *members[2] = { probe_neighbor(PROBE_MEMBER), probe_neighbor(PROBE_DYNAMIC) };
	struct bgp *bgp = conf->bgp;
	struct graceful_kept kept_conf = graceful_kept_of(conf);
	struct graceful_kept kept[2] = { graceful_kept_of(members[0]),
					 graceful_kept_of(members[1]) };
	struct graceful_instance_kept instance = graceful_instance_kept_of(bgp);
	int i;

	probe_call("neighbor PG graceful-restart");
	graceful_gr_inputs_due(bgp, NULL);
	bgp_peer_move_to_gr_mode(conf, PEER_GLOBAL_INHERIT);
	for (i = 0; i < 2; i++) {
		bgp_peer_move_to_gr_mode(members[i], PEER_GLOBAL_INHERIT);
		members[i]->last_reset = PEER_DOWN_NONE;
	}
	bgp->present_zebra_gr_state = ZEBRA_GR_DISABLE;
	graceful_watch(members[1], PEER_FLAG_GRACEFUL_RESTART);
	probe_due("after it", "the result", probe_command(DEF, "neighbor PG graceful-restart"),
		  CMD_SUCCESS);
	graceful_answer_due(NOTE);
	probe_due("after it", "the mode of the group", conf->peer_gr_present_state, PEER_GR);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 5);
	for (i = 0; i < 2; i++) {
		probe_due("after it", "the mode of a member", members[i]->peer_gr_present_state,
			  PEER_GR);
		probe_due("after it", "the reset cause of a member", members[i]->last_reset,
			  PEER_DOWN_CAPABILITY_CHANGE);
		graceful_logged_due("a notification", 2 * i, "peer_notify_config_change",
				    (uintptr_t)members[i]->connection);
		graceful_logged_due("a session reset", 2 * i + 1, "bgp_session_reset",
				    (uintptr_t)members[i]);
	}
	/* the second member takes its mode before its own notification */
	probe_due("at the first member's reset", "the mode of the second member", at.mode_at[1],
		  PEER_GLOBAL_INHERIT);
	probe_due("at the second member's notification", "its mode", at.mode_at[2], PEER_GR);
	graceful_message_due("at the message", 4, bgp, false);
	graceful_printed_at_due("at the message", 4, "");
	graceful_unwatch();
	graceful_kept_to(&kept_conf);
	for (i = 0; i < 2; i++)
		graceful_kept_to(&kept[i]);
	graceful_instance_kept_to(bgp, &instance);
	probe_end_case("graceful", "graceful-restart on the group");
}

static void graceful_gr_cases(void)
{
	size_t i;

	for (i = 0; i < array_size(graceful_gr_forms); i++)
		graceful_gr_case(&graceful_gr_forms[i]);
	graceful_gr_group_case();
}

/* ---- graceful shutdown ---- */

/*
 * The batch of clears that the clear of a group opens and whose end it
 * schedules as a timer: what the timer would do, so that the next case
 * finds the instance as before (no timer, no open batch, no lock).
 */
static void graceful_clearing_batch_done(struct bgp *bgp)
{
	struct event done = {};
	void (*func)(struct event *event);

	if (!event_is_scheduled(bgp->clearing_end))
		return;
	func = bgp->clearing_end->func;
	event_cancel(&bgp->clearing_end);
	done.arg = bgp;
	func(&done);
}

/*
 * graceful-shutdown of a neighbor: the flag, then the update of the
 * graceful restart flags, the message to zebra when due, the inbound clear
 * in IPv4 unicast with the flag set, and the text of a failed clear behind
 * it.
 */
static void graceful_gs_peer_case(void)
{
	struct peer *peer = probe_neighbor(PROBE_EBGP);
	struct bgp *bgp = peer->bgp;
	struct graceful_kept kept = graceful_kept_of(peer);
	struct graceful_instance_kept instance = graceful_instance_kept_of(bgp);

	probe_call("neighbor 192.0.2.2 graceful-shutdown");
	graceful_ipv4_unicast_only_due(peer);
	graceful_gr_inputs_due(bgp, NULL);
	UNSET_FLAG(peer->flags, PEER_FLAG_GRACEFUL_SHUTDOWN);
	/* no peer restarts: a message is due */
	bgp->present_zebra_gr_state = ZEBRA_GR_ENABLE;
	probe_clear_answers(BGP_ERR_SOFT_RECONFIG_UNCONFIGURED);
	graceful_watch(peer, PEER_FLAG_GRACEFUL_SHUTDOWN);
	probe_due("after it", "the result",
		  probe_command(DEF, "neighbor 192.0.2.2 graceful-shutdown"), CMD_SUCCESS);
	graceful_answer_due(SOFT("192.0.2.2"));
	probe_due("after it", "the flag", CHECK_FLAG(peer->flags, PEER_FLAG_GRACEFUL_SHUTDOWN),
		  PEER_FLAG_GRACEFUL_SHUTDOWN);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 2);
	graceful_message_due("first", 0, bgp, true);
	probe_due("at the message", "the flag", at.flag_at[0], PEER_FLAG_GRACEFUL_SHUTDOWN);
	graceful_clear_due("second", 1, peer, AFI_IP, SAFI_UNICAST, BGP_CLEAR_SOFT_IN);
	probe_due("at the clear", "the flag", at.flag_at[1], PEER_FLAG_GRACEFUL_SHUTDOWN);
	graceful_printed_at_due("at the clear", 1, "");
	probe_clear_answers(0);
	graceful_unwatch();
	graceful_kept_to(&kept);
	graceful_instance_kept_to(bgp, &instance);
	probe_end_case("graceful", "graceful-shutdown of a neighbor");

	kept = graceful_kept_of(peer);
	probe_call("no neighbor 192.0.2.2 graceful-shutdown");
	SET_FLAG(peer->flags, PEER_FLAG_GRACEFUL_SHUTDOWN);
	bgp->present_zebra_gr_state = ZEBRA_GR_DISABLE;
	graceful_watch(peer, PEER_FLAG_GRACEFUL_SHUTDOWN);
	probe_due("after it", "the result",
		  probe_command(DEF, "no neighbor 192.0.2.2 graceful-shutdown"), CMD_SUCCESS);
	graceful_answer_due("");
	probe_due("after it", "the flag", CHECK_FLAG(peer->flags, PEER_FLAG_GRACEFUL_SHUTDOWN), 0);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 1);
	graceful_clear_due("first", 0, peer, AFI_IP, SAFI_UNICAST, BGP_CLEAR_SOFT_IN);
	probe_due("at the clear", "the flag", at.flag_at[0], 0);
	graceful_unwatch();
	graceful_kept_to(&kept);
	graceful_instance_kept_to(bgp, &instance);
	probe_end_case("graceful", "graceful-shutdown removed from a neighbor");

	/* the check of the flag helper refuses: no clear */
	kept = graceful_kept_of(peer);
	probe_call("neighbor 192.0.2.2 graceful-shutdown");
	SET_FLAG(peer->flags, PEER_FLAG_STRICT_CAP_MATCH | PEER_FLAG_OVERRIDE_CAPABILITY);
	UNSET_FLAG(peer->flags, PEER_FLAG_GRACEFUL_SHUTDOWN);
	bgp->present_zebra_gr_state = ZEBRA_GR_ENABLE;
	probe_due("after it", "the result",
		  probe_command(DEF, "neighbor 192.0.2.2 graceful-shutdown"),
		  CMD_WARNING_CONFIG_FAILED);
	graceful_answer_due(CONFLICT);
	probe_due("after it", "the flag", CHECK_FLAG(peer->flags, PEER_FLAG_GRACEFUL_SHUTDOWN), 0);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 0);
	graceful_kept_to(&kept);
	graceful_instance_kept_to(bgp, &instance);
	probe_end_case("graceful", "graceful-shutdown refused by the flag check");
}

/* The neighbor on an interface is cleared by the name of its interface. */
static void graceful_gs_interface_case(void)
{
	struct peer *peer = probe_neighbor(PROBE_INTERFACE);
	struct bgp *bgp = peer->bgp;
	struct graceful_kept kept = graceful_kept_of(peer);
	struct graceful_instance_kept instance = graceful_instance_kept_of(bgp);

	probe_call("neighbor r1-eth0 graceful-shutdown");
	graceful_ipv4_unicast_only_due(peer);
	graceful_gr_inputs_due(bgp, NULL);
	UNSET_FLAG(peer->flags, PEER_FLAG_GRACEFUL_SHUTDOWN);
	bgp->present_zebra_gr_state = ZEBRA_GR_DISABLE;
	probe_due("after it", "the result",
		  probe_command(DEF, "neighbor r1-eth0 graceful-shutdown"), CMD_SUCCESS);
	graceful_answer_due("");
	probe_due("after it", "the flag", CHECK_FLAG(peer->flags, PEER_FLAG_GRACEFUL_SHUTDOWN),
		  PEER_FLAG_GRACEFUL_SHUTDOWN);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 1);
	graceful_clear_due("first", 0, peer, AFI_IP, SAFI_UNICAST, BGP_CLEAR_SOFT_IN);
	graceful_kept_to(&kept);
	graceful_instance_kept_to(bgp, &instance);
	probe_end_case("graceful", "graceful-shutdown of the interface neighbor");
}

/*
 * graceful-shutdown of the group with every clear failing: per member in
 * the order of the list the inbound clear in IPv4 unicast and its text,
 * then the end of the batch (its timer cancelled before it is scheduled
 * anew) and the line that no member was cleared. No message to zebra on
 * this path, also where one would be due.
 */
static void graceful_gs_group_case(void)
{
	struct peer *conf = probe_group()->conf;
	struct peer *members[2] = { probe_neighbor(PROBE_MEMBER), probe_neighbor(PROBE_DYNAMIC) };
	struct bgp *bgp = conf->bgp;
	struct graceful_kept kept_conf = graceful_kept_of(conf);
	struct graceful_kept kept[2] = { graceful_kept_of(members[0]),
					 graceful_kept_of(members[1]) };
	struct graceful_instance_kept instance = graceful_instance_kept_of(bgp);
	int i;

	probe_call("neighbor PG graceful-shutdown");
	probe_due("before it", "the end of a batch of clears scheduled",
		  event_is_scheduled(bgp->clearing_end), false);
	graceful_gr_inputs_due(bgp, NULL);
	UNSET_FLAG(conf->flags, PEER_FLAG_GRACEFUL_SHUTDOWN);
	for (i = 0; i < 2; i++) {
		graceful_ipv4_unicast_only_due(members[i]);
		UNSET_FLAG(members[i]->flags, PEER_FLAG_GRACEFUL_SHUTDOWN);
		UNSET_FLAG(members[i]->flags_override, PEER_FLAG_GRACEFUL_SHUTDOWN);
	}
	bgp->present_zebra_gr_state = ZEBRA_GR_ENABLE;
	probe_clear_answers(BGP_ERR_SOFT_RECONFIG_UNCONFIGURED);
	graceful_watch(members[1], PEER_FLAG_GRACEFUL_SHUTDOWN);
	probe_due("after it", "the result", probe_command(DEF, "neighbor PG graceful-shutdown"),
		  CMD_SUCCESS);
	graceful_answer_due(SOFT("192.0.2.3") SOFT("192.0.2.130") NO_MEMBER("PG"));
	probe_due("after it", "the flag of the group",
		  CHECK_FLAG(conf->flags, PEER_FLAG_GRACEFUL_SHUTDOWN),
		  PEER_FLAG_GRACEFUL_SHUTDOWN);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 3);
	for (i = 0; i < 2; i++) {
		probe_due("after it", "the flag of a member",
			  CHECK_FLAG(members[i]->flags, PEER_FLAG_GRACEFUL_SHUTDOWN),
			  PEER_FLAG_GRACEFUL_SHUTDOWN);
		graceful_clear_due("a clear", i, members[i], AFI_IP, SAFI_UNICAST,
				   BGP_CLEAR_SOFT_IN);
	}
	probe_due("at the first clear", "the flag of the second member", at.flag_at[0],
		  PEER_FLAG_GRACEFUL_SHUTDOWN);
	graceful_printed_at_due("at the first clear", 0, "");
	graceful_printed_at_due("at the second clear", 1, SOFT("192.0.2.3"));
	graceful_logged_due("third", 2, "event_cancel", (uintptr_t)&bgp->clearing_end);
	graceful_printed_at_due("at the end of the batch", 2,
				SOFT("192.0.2.3") SOFT("192.0.2.130"));
	probe_clear_answers(0);
	graceful_unwatch();
	graceful_clearing_batch_done(bgp);
	graceful_kept_to(&kept_conf);
	for (i = 0; i < 2; i++)
		graceful_kept_to(&kept[i]);
	graceful_instance_kept_to(bgp, &instance);
	probe_end_case("graceful", "graceful-shutdown of the group, every clear fails");
}

/* A group without members: the line that no member was cleared, success. */
static void graceful_gs_empty_group_case(struct bgp *bgp)
{
	probe_call("neighbor EMPTY graceful-shutdown");
	probe_due("before it", "the group made",
		  probe_setup(DEF, "neighbor EMPTY peer-group") != CMD_SUCCESS, false);
	probe_due("after it", "the result", probe_command(DEF, "neighbor EMPTY graceful-shutdown"),
		  CMD_SUCCESS);
	graceful_answer_due(NO_MEMBER("EMPTY"));
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 1);
	graceful_logged_due("first", 0, "event_cancel", (uintptr_t)&bgp->clearing_end);
	graceful_clearing_batch_done(bgp);
	probe_due("after it", "the group removed",
		  probe_setup(DEF, "no neighbor EMPTY peer-group") != CMD_SUCCESS, false);
	probe_end_case("graceful", "graceful-shutdown of a group without members");
}

/* ---- the role ---- */

/*
 * The role of the external neighbor: the flags and the role, then the
 * capability with the flag set and the clears in both directions in IPv4
 * and IPv6 unicast. The clears all fail and nothing is printed.
 */
static void graceful_role_peer_cases(void)
{
	struct peer *peer = probe_neighbor(PROBE_EBGP);
	struct graceful_kept kept = graceful_kept_of(peer);

	probe_call("neighbor 192.0.2.2 local-role customer");
	UNSET_FLAG(peer->flags, PEER_FLAG_ROLE | PEER_FLAG_ROLE_STRICT_MODE);
	peer->local_role = ROLE_PROVIDER;
	probe_clear_answers(BGP_ERR_AF_UNCONFIGURED);
	graceful_watch(peer, PEER_FLAG_ROLE);
	probe_due("after it", "the result",
		  probe_command(DEF, "neighbor 192.0.2.2 local-role customer"), CMD_SUCCESS);
	graceful_answer_due("");
	probe_due("after it", "the flags",
		  CHECK_FLAG(peer->flags, PEER_FLAG_ROLE | PEER_FLAG_ROLE_STRICT_MODE),
		  PEER_FLAG_ROLE);
	probe_due("after it", "the role", peer->local_role, ROLE_CUSTOMER);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 3);
	graceful_capability_due("first", 0, peer, CAPABILITY_ACTION_SET);
	probe_due("at the capability", "the flag", at.flag_at[0], PEER_FLAG_ROLE);
	graceful_clear_due("second", 1, peer, AFI_IP, SAFI_UNICAST, BGP_CLEAR_SOFT_BOTH);
	graceful_clear_due("third", 2, peer, AFI_IP6, SAFI_UNICAST, BGP_CLEAR_SOFT_BOTH);
	probe_clear_answers(0);
	graceful_unwatch();
	graceful_kept_to(&kept);
	probe_end_case("graceful", "local-role of a neighbor, the clears fail");

	/* strict mode turned on, the peer sent no role: the session is reset first */
	kept = graceful_kept_of(peer);
	probe_call("neighbor 192.0.2.2 local-role peer strict-mode");
	UNSET_FLAG(peer->flags, PEER_FLAG_ROLE | PEER_FLAG_ROLE_STRICT_MODE);
	probe_due("before it", "the role capability received",
		  CHECK_FLAG(peer->cap, PEER_CAP_ROLE_RCV), 0);
	graceful_watch(peer, PEER_FLAG_ROLE_STRICT_MODE);
	probe_due("after it", "the result",
		  probe_command(DEF, "neighbor 192.0.2.2 local-role peer strict-mode"),
		  CMD_SUCCESS);
	graceful_answer_due("");
	probe_due("after it", "the flags",
		  CHECK_FLAG(peer->flags, PEER_FLAG_ROLE | PEER_FLAG_ROLE_STRICT_MODE),
		  PEER_FLAG_ROLE | PEER_FLAG_ROLE_STRICT_MODE);
	probe_due("after it", "the role", peer->local_role, ROLE_PEER);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 4);
	graceful_event_due("first", 0, 0, peer);
	probe_due("at the event", "the strict flag", at.flag_at[0], 0);
	graceful_capability_due("second", 1, peer, CAPABILITY_ACTION_SET);
	probe_due("at the capability", "the strict flag", at.flag_at[1],
		  PEER_FLAG_ROLE_STRICT_MODE);
	graceful_clear_due("third", 2, peer, AFI_IP, SAFI_UNICAST, BGP_CLEAR_SOFT_BOTH);
	graceful_clear_due("fourth", 3, peer, AFI_IP6, SAFI_UNICAST, BGP_CLEAR_SOFT_BOTH);
	graceful_unwatch();
	graceful_kept_to(&kept);
	probe_end_case("graceful",
		       "local-role strict-mode on a session without a role from the peer");

	/* the removal: the role it names is not looked at, the role value stays */
	kept = graceful_kept_of(peer);
	probe_call("no neighbor 192.0.2.2 local-role provider");
	SET_FLAG(peer->flags, PEER_FLAG_ROLE | PEER_FLAG_ROLE_STRICT_MODE);
	peer->local_role = ROLE_CUSTOMER;
	graceful_watch(peer, PEER_FLAG_ROLE);
	probe_due("after it", "the result",
		  probe_command(DEF, "no neighbor 192.0.2.2 local-role provider"), CMD_SUCCESS);
	graceful_answer_due("");
	probe_due("after it", "the flags",
		  CHECK_FLAG(peer->flags, PEER_FLAG_ROLE | PEER_FLAG_ROLE_STRICT_MODE), 0);
	probe_due("after it", "the role", peer->local_role, ROLE_CUSTOMER);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 3);
	graceful_capability_due("first", 0, peer, CAPABILITY_ACTION_UNSET);
	probe_due("at the capability", "the flag", at.flag_at[0], 0);
	graceful_clear_due("second", 1, peer, AFI_IP, SAFI_UNICAST, BGP_CLEAR_SOFT_BOTH);
	graceful_clear_due("third", 2, peer, AFI_IP6, SAFI_UNICAST, BGP_CLEAR_SOFT_BOTH);
	graceful_unwatch();
	graceful_kept_to(&kept);
	probe_end_case("graceful", "no local-role naming another role");

	/* the removal without a role calls all the same */
	kept = graceful_kept_of(peer);
	probe_call("no neighbor 192.0.2.2 local-role peer strict-mode");
	UNSET_FLAG(peer->flags, PEER_FLAG_ROLE | PEER_FLAG_ROLE_STRICT_MODE);
	probe_due("after it", "the result",
		  probe_command(DEF, "no neighbor 192.0.2.2 local-role peer strict-mode"),
		  CMD_SUCCESS);
	graceful_answer_due("");
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 3);
	graceful_capability_due("first", 0, peer, CAPABILITY_ACTION_UNSET);
	graceful_clear_due("second", 1, peer, AFI_IP, SAFI_UNICAST, BGP_CLEAR_SOFT_BOTH);
	graceful_clear_due("third", 2, peer, AFI_IP6, SAFI_UNICAST, BGP_CLEAR_SOFT_BOTH);
	graceful_kept_to(&kept);
	probe_end_case("graceful", "no local-role without a role");

	/* the internal neighbor is refused: text, nothing stored, no call */
	peer = probe_neighbor(PROBE_IBGP);
	kept = graceful_kept_of(peer);
	probe_call("neighbor 192.0.2.4 local-role provider");
	probe_due("after it", "the result",
		  probe_command(DEF, "neighbor 192.0.2.4 local-role provider"),
		  CMD_WARNING_CONFIG_FAILED);
	graceful_answer_due(INTERNAL);
	probe_due("after it", "the flags", peer->flags, kept.flags);
	probe_due("after it", "the role", peer->local_role, kept.local_role);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 0);
	graceful_kept_to(&kept);
	probe_end_case("graceful", "local-role refused on the internal neighbor");
}

/*
 * The role of the group: the role of each member and of the group, then
 * the capability to each member, then each member's clears.
 */
static void graceful_role_group_cases(void)
{
	struct peer *conf = probe_group()->conf;
	struct peer *members[2] = { probe_neighbor(PROBE_MEMBER), probe_neighbor(PROBE_DYNAMIC) };
	struct graceful_kept kept_conf = graceful_kept_of(conf);
	struct graceful_kept kept[2] = { graceful_kept_of(members[0]),
					 graceful_kept_of(members[1]) };
	int i;

	probe_call("neighbor PG local-role rs-server");
	UNSET_FLAG(conf->flags, PEER_FLAG_ROLE | PEER_FLAG_ROLE_STRICT_MODE);
	for (i = 0; i < 2; i++) {
		probe_due("before it", "the sort of a member", members[i]->sort, BGP_PEER_EBGP);
		members[i]->local_role = ROLE_PROVIDER;
	}
	probe_due("after it", "the result", probe_command(DEF, "neighbor PG local-role rs-server"),
		  CMD_SUCCESS);
	graceful_answer_due("");
	probe_due("after it", "the flag of the group", CHECK_FLAG(conf->flags, PEER_FLAG_ROLE),
		  PEER_FLAG_ROLE);
	probe_due("after it", "the role of the group", conf->local_role, ROLE_RS_SERVER);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 6);
	for (i = 0; i < 2; i++) {
		probe_due("after it", "the role of a member", members[i]->local_role,
			  ROLE_RS_SERVER);
		graceful_capability_due("a capability", i, members[i], CAPABILITY_ACTION_SET);
		graceful_clear_due("a clear in IPv4", 2 + 2 * i, members[i], AFI_IP, SAFI_UNICAST,
				   BGP_CLEAR_SOFT_BOTH);
		graceful_clear_due("a clear in IPv6", 3 + 2 * i, members[i], AFI_IP6, SAFI_UNICAST,
				   BGP_CLEAR_SOFT_BOTH);
	}
	graceful_kept_to(&kept_conf);
	for (i = 0; i < 2; i++)
		graceful_kept_to(&kept[i]);
	probe_end_case("graceful", "local-role of the group");

	/* one internal member refuses the group: text, nothing stored, no call */
	kept_conf = graceful_kept_of(conf);
	kept[0] = graceful_kept_of(members[0]);
	kept[1] = graceful_kept_of(members[1]);
	probe_call("neighbor PG local-role rs-server");
	members[1]->sort = BGP_PEER_IBGP;
	probe_due("after it", "the result", probe_command(DEF, "neighbor PG local-role rs-server"),
		  CMD_WARNING_CONFIG_FAILED);
	graceful_answer_due(INTERNAL);
	probe_due("after it", "the flags of the group", conf->flags, kept_conf.flags);
	probe_due("after it", "the role of the group", conf->local_role, kept_conf.local_role);
	for (i = 0; i < 2; i++)
		probe_due("after it", "the role of a member", members[i]->local_role,
			  kept[i].local_role);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 0);
	graceful_kept_to(&kept_conf);
	for (i = 0; i < 2; i++)
		graceful_kept_to(&kept[i]);
	probe_end_case("graceful", "local-role of the group refused for an internal member");
}

/* ---- direct cases of the setters of graceful restart (with the move) ---- */

/*
 * The raw result of a setter of the mode on the external neighbor, called
 * directly with the stand-ins answering as during a command, where the
 * message to zebra fails: the classic CLI gives a stored and a plain
 * refusal one code. Compared: the result, the texts, the mode, the number
 * of messages tried.
 */
static const struct graceful_gr_direct {
	const char *start;
	enum bgp_cfg_result (*setter)(struct peer *peer, struct bgp_cfg_out *out);
	enum peer_mode from;
	enum zebra_gr_mode told;
	enum peer_mode to;
	enum bgp_cfg_result want;
	const char *text;
} graceful_gr_directs[] = {
	{ "restarter set, the message fails", bgp_neighbor_gr_restarter_set, PEER_GLOBAL_INHERIT,
	  ZEBRA_GR_DISABLE, PEER_GR, BGP_CFG_STORED_REFUSED, NOTE INVALID },
	/* kept: the failure is not looked at */
	{ "restarter removed, the message fails", bgp_neighbor_gr_restarter_unset, PEER_GR,
	  ZEBRA_GR_ENABLE, PEER_GLOBAL_INHERIT, BGP_CFG_OK, NOTE },
	{ "helper set, the message fails", bgp_neighbor_gr_helper_set, PEER_GLOBAL_INHERIT,
	  ZEBRA_GR_ENABLE, PEER_HELPER, BGP_CFG_STORED_REFUSED, NOTE INVALID },
	{ "helper removed, the message fails", bgp_neighbor_gr_helper_unset, PEER_HELPER,
	  ZEBRA_GR_ENABLE, PEER_GLOBAL_INHERIT, BGP_CFG_STORED_REFUSED, NOTE INVALID },
	{ "disabled set, the message fails", bgp_neighbor_gr_disabled_set, PEER_GLOBAL_INHERIT,
	  ZEBRA_GR_ENABLE, PEER_DISABLE, BGP_CFG_STORED_REFUSED, INVALID },
	{ "disabled removed, the message fails", bgp_neighbor_gr_disabled_unset, PEER_DISABLE,
	  ZEBRA_GR_ENABLE, PEER_GLOBAL_INHERIT, BGP_CFG_STORED_REFUSED, INVALID },
};

/* Every text of out in order is want. out ends. */
static void graceful_texts_due(struct bgp_cfg_out *out, const char *want)
{
	const struct bgp_cfg_out_chunk *chunk;
	char texts[GRACEFUL_TEXT_MAX] = "";

	for (chunk = out->first; chunk; chunk = chunk->next)
		probe_due("after it", "the texts not fitting the case",
			  strlcat(texts, chunk->text, sizeof(texts)) >= sizeof(texts), false);
	probe_due("after it", "the texts being others", strcmp(texts, want) != 0, false);
	bgp_cfg_out_fini(out);
}

static void graceful_gr_direct_case(const struct graceful_gr_direct *d)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct peer *peer = probe_neighbor(PROBE_EBGP);
	struct bgp *bgp = peer->bgp;
	struct graceful_kept kept = graceful_kept_of(peer);
	struct graceful_instance_kept instance = graceful_instance_kept_of(bgp);
	int messages = probe_gr_messages();

	probe_call(d->start);
	graceful_gr_inputs_due(bgp, peer);
	bgp_peer_move_to_gr_mode(peer, d->from);
	bgp->present_zebra_gr_state = d->told;
	probe_gr_message_answers(BGP_GR_FAILURE, false);
	probe_set_running(true);
	probe_due("after it", "the result", d->setter(peer, &out), d->want);
	probe_set_running(false);
	graceful_texts_due(&out, d->text);
	probe_due("after it", "the mode", peer->peer_gr_present_state, d->to);
	probe_due("after it", "the number of messages tried", probe_gr_messages() - messages, 1);
	probe_gr_message_answers(BGP_GR_SUCCESS, false);
	graceful_kept_to(&kept);
	graceful_instance_kept_to(bgp, &instance);
	probe_end_case("graceful, direct", d->start);
}

static void graceful_gr_direct_cases(void)
{
	size_t i;

	for (i = 0; i < array_size(graceful_gr_directs); i++)
		graceful_gr_direct_case(&graceful_gr_directs[i]);
}

void neighbor_cli_cases_graceful(struct bgp *bgp, struct bgp *red)
{
	/* graceful restart */
	graceful_gr_cases();
	/* graceful shutdown */
	graceful_gs_peer_case();
	graceful_gs_interface_case();
	graceful_gs_group_case();
	graceful_gs_empty_group_case(bgp);
	/* the role */
	graceful_role_peer_cases();
	graceful_role_group_cases();
	/* the setters of graceful restart, directly */
	graceful_gr_direct_cases();
}
