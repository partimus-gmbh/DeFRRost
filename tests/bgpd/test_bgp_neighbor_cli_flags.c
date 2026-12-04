// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Cases of the call probe of the neighbor commands (test_bgp_neighbor_cli.c,
 * whose frame test_bgp_neighbor_cli.h describes) for the flags of a
 * neighbor: the commands whose path has a refusal, a text or a call out.
 * The commands that only write a flag whose action is none (shutdown rtt,
 * rpki strict) have no case here, their evidence is the recorded tables.
 *
 * What a case compares: the result, the bytes the command printed, the
 * number of calls of all stand-ins, each call in its order with its
 * function and the arguments named at the case, and the flags of the
 * peers it names. At a call it takes (probe_at_call) the watched flag of
 * up to two peers, whether the first has a shutdown message, and the data
 * of a notification with data. The neighbors: the external neighbor
 * 192.0.2.2, the neighbor on the interface r1-eth0, the group PG with its
 * members 192.0.2.3 and 192.0.2.130 (the dynamic one), from the default
 * instance only. A case sets the start it needs by hand (flags, a
 * message, the state of a session) and puts back what it compares and
 * what the command writes (flags, override, reset cause, sflags, start
 * timer, state, message).
 *
 * Not seen: the calls inside bgpd.c of functions of bgpd.c (the
 * notification of a configuration change and the session reset show as
 * the BGP_Stop event), and the refusals that only a callee of bgpd.c
 * gives behind the checks (none is reachable from these commands).
 */

#include <zebra.h>

#include "bgpd/bgpd.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_open.h"

#include "tests/bgpd/test_bgp_neighbor_cli.h"
#include "tests/bgpd/test_bgp_neighbor_cli_flags.h"

#define DEF	     "router bgp 65001"
#define FLAGS_AT_MAX 8
#define CONFLICT     "% Can't set override-capability and strict-capability-match at the same time\n"

/* What a case puts back. */
struct flags_kept {
	struct peer *peer;
	uint64_t flags;
	uint64_t flags_override;
	uint16_t sflags;
	uint8_t last_reset;
	uint32_t reset_established;
	uint32_t v_start;
	int rtt_expected;
	uint8_t rtt_keepalive_conf;
	enum bgp_fsm_status status;
};

static struct flags_kept flags_kept_of(struct peer *peer)
{
	struct flags_kept kept = {
		.peer = peer,
		.flags = peer->flags,
		.flags_override = peer->flags_override,
		.sflags = peer->sflags,
		.last_reset = peer->last_reset,
		.reset_established = peer->reset_established,
		.v_start = peer->v_start,
		.rtt_expected = peer->rtt_expected,
		.rtt_keepalive_conf = peer->rtt_keepalive_conf,
		.status = peer->connection->status,
	};

	/* no peer of the fixture has a shutdown message */
	probe_due("before it", "a shutdown message", peer->tx_shutdown_message != NULL, false);
	return kept;
}

static void flags_kept_to(const struct flags_kept *kept)
{
	struct peer *peer = kept->peer;

	peer->flags = kept->flags;
	peer->flags_override = kept->flags_override;
	peer->sflags = kept->sflags;
	peer->last_reset = kept->last_reset;
	peer->reset_established = kept->reset_established;
	peer->v_start = kept->v_start;
	peer->rtt_expected = kept->rtt_expected;
	peer->rtt_keepalive_conf = kept->rtt_keepalive_conf;
	peer->connection->status = kept->status;
	peer_tx_shutdown_message_unset(peer);
}

/* What the case takes at each call (index of the call in the command). */
static struct {
	struct peer *peer[2];
	uint64_t flag;
	uint64_t flag_at[FLAGS_AT_MAX][2];
	bool message_at[FLAGS_AT_MAX];
	uint8_t data[BGP_ADMIN_SHUTDOWN_MSG_LEN + 1];
	size_t data_len;
	bool data_seen;
} at;

static void flags_at_call(const char *callee, struct bgp *bgp)
{
	const struct probe_logged *record;
	int i = probe_calls_total() - 1;
	int j;

	if (i < 0 || i >= FLAGS_AT_MAX)
		return;
	for (j = 0; j < 2; j++)
		at.flag_at[i][j] = at.peer[j] ? CHECK_FLAG(at.peer[j]->flags, at.flag) : 0;
	at.message_at[i] = at.peer[0] && at.peer[0]->tx_shutdown_message;
	if (strcmp(callee, "bgp_notify_send_with_data") != 0)
		return;
	record = probe_logged(i);
	if (!record || record->arg[4] > sizeof(at.data))
		return;
	memcpy(at.data, (const void *)record->arg[3], record->arg[4]);
	at.data_len = record->arg[4];
	at.data_seen = true;
}

static void flags_watch(struct peer *first, struct peer *second, uint64_t flag)
{
	memset(&at, 0, sizeof(at));
	at.peer[0] = first;
	at.peer[1] = second;
	at.flag = flag;
	probe_at_call = flags_at_call;
}

static void flags_unwatch(void)
{
	probe_at_call = NULL;
	memset(&at, 0, sizeof(at));
}

/* Record i of the log is a call of callee with a0 first. */
static bool flags_logged_due(const char *when, int i, const char *callee, uintptr_t a0)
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

/* Record i is the capability code with action to the session of peer. */
static void flags_capability_due(const char *when, int i, struct peer *peer, int code, int action)
{
	const struct probe_logged *record = probe_logged(i);

	if (!flags_logged_due(when, i, "bgp_capability_send", (uintptr_t)peer->connection))
		return;
	probe_due(when, "another instance", record->bgp != peer->bgp, false);
	probe_due(when, "another address family", record->arg[1], AFI_IP);
	probe_due(when, "another sub-address family", record->arg[2], SAFI_UNICAST);
	probe_due(when, "another capability", record->arg[3], code);
	probe_due(when, "another action", record->arg[4], action);
}

/* Record i is event k of the command: BGP_Stop of the session of peer. */
static void flags_event_due(const char *when, int i, int k, struct peer *peer)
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

static void flags_answer_due(const char *want)
{
	probe_due("after it", "what the command printed being another",
		  strcmp(probe_answer(), want) != 0, false);
}

/*
 * A refusal: the result, the text, no call, the flags and the override of
 * peer as they were.
 */
static void flags_refused_case(const char *start, struct peer *peer, uint64_t set_before,
			       const char *line, const char *text)
{
	struct flags_kept kept = flags_kept_of(peer);
	uint64_t flags, flags_override;

	probe_call(line);
	SET_FLAG(peer->flags, set_before);
	flags = peer->flags;
	flags_override = peer->flags_override;
	probe_due("after it", "the result", probe_command(DEF, line), CMD_WARNING_CONFIG_FAILED);
	flags_answer_due(text);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 0);
	probe_due("after it", "the flags", peer->flags, flags);
	probe_due("after it", "the override", peer->flags_override, flags_override);
	flags_kept_to(&kept);
	probe_end_case("flags", start);
}

/* The helper of the flag commands: its refusals. */
static void flags_helper_refusals(void)
{
	struct peer *ebgp = probe_neighbor(PROBE_EBGP);
	struct peer *ifp = probe_neighbor(PROBE_INTERFACE);

	flags_refused_case("disable-connected-check on the interface neighbor", ifp, 0,
			   "neighbor r1-eth0 disable-connected-check",
			   "r1-eth0 is directly connected peer, cannot accept disable-connected-check\n");
	flags_refused_case("its removal on the interface neighbor", ifp, 0,
			   "no neighbor r1-eth0 enforce-multihop",
			   "r1-eth0 is directly connected peer, cannot accept disable-connected-check\n");
	flags_refused_case("strict-capability-match beside override-capability", ebgp,
			   PEER_FLAG_OVERRIDE_CAPABILITY,
			   "neighbor 192.0.2.2 strict-capability-match", CONFLICT);
	flags_refused_case("override-capability beside strict-capability-match", ebgp,
			   PEER_FLAG_STRICT_CAP_MATCH, "neighbor 192.0.2.2 override-capability",
			   CONFLICT);
}

/*
 * The removal of shutdown frees the message, also when the flag is not
 * set (the flag step then changes nothing and calls nothing), and before
 * the flag step when it is (the message is gone at the BGP_Stop event).
 */
static void flags_shutdown_removal_cases(void)
{
	struct peer *peer = probe_neighbor(PROBE_EBGP);
	struct flags_kept kept = flags_kept_of(peer);

	probe_call("no neighbor 192.0.2.2 shutdown");
	UNSET_FLAG(peer->flags, PEER_FLAG_SHUTDOWN);
	peer_tx_shutdown_message_set(peer, "m");
	probe_due("after it", "the result", probe_command(DEF, "no neighbor 192.0.2.2 shutdown"),
		  CMD_SUCCESS);
	flags_answer_due("");
	probe_due("after it", "the message", peer->tx_shutdown_message != NULL, false);
	probe_due("after it", "the flag", CHECK_FLAG(peer->flags, PEER_FLAG_SHUTDOWN), 0);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 0);
	flags_kept_to(&kept);
	probe_end_case("flags", "removal of shutdown without the flag frees the message");

	kept = flags_kept_of(peer);
	probe_call("no neighbor 192.0.2.2 shutdown message m");
	SET_FLAG(peer->flags, PEER_FLAG_SHUTDOWN);
	peer_tx_shutdown_message_set(peer, "m");
	flags_watch(peer, NULL, PEER_FLAG_SHUTDOWN);
	probe_due("after it", "the result",
		  probe_command(DEF, "no neighbor 192.0.2.2 shutdown message m"), CMD_SUCCESS);
	flags_answer_due("");
	probe_due("after it", "the message", peer->tx_shutdown_message != NULL, false);
	probe_due("after it", "the flag", CHECK_FLAG(peer->flags, PEER_FLAG_SHUTDOWN), 0);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 1);
	probe_due("after it", "the number of events", probe_event_adds(), 1);
	flags_event_due("at the event", 0, 0, peer);
	probe_due("at the event", "the message still there", at.message_at[0], false);
	probe_due("at the event", "the flag still set", at.flag_at[0][0], 0);
	flags_unwatch();
	flags_kept_to(&kept);
	probe_end_case("flags", "removal of shutdown with the flag frees the message first");
}

/*
 * Shutdown with a message on a session that can be notified: the message
 * is stored before the flag step, which sends it in the notification.
 */
static void flags_shutdown_message_case(void)
{
	static const char message[] = "going down";
	struct peer *peer = probe_neighbor(PROBE_EBGP);
	struct flags_kept kept = flags_kept_of(peer);
	const struct probe_logged *record;
	size_t len = strlen(message);

	probe_call("neighbor 192.0.2.2 shutdown message going down");
	UNSET_FLAG(peer->flags, PEER_FLAG_SHUTDOWN);
	peer->connection->status = Established;
	flags_watch(peer, NULL, PEER_FLAG_SHUTDOWN);
	probe_due("after it", "the result",
		  probe_command(DEF, "neighbor 192.0.2.2 shutdown message going down"),
		  CMD_SUCCESS);
	flags_answer_due("");
	probe_due("after it", "the message",
		  !peer->tx_shutdown_message || strcmp(peer->tx_shutdown_message, message) != 0,
		  false);
	probe_due("after it", "the flag", CHECK_FLAG(peer->flags, PEER_FLAG_SHUTDOWN),
		  PEER_FLAG_SHUTDOWN);
	probe_due("after it", "the reset cause", peer->last_reset, PEER_DOWN_USER_SHUTDOWN);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 1);
	probe_due("after it", "the number of notifications sent", probe_notify_sends(), 1);
	if (flags_logged_due("at the notification", 0, "bgp_notify_send_with_data",
			     (uintptr_t)peer->connection)) {
		record = probe_logged(0);
		probe_due("at the notification", "another code", record->arg[1], BGP_NOTIFY_CEASE);
		probe_due("at the notification", "another subcode", record->arg[2],
			  BGP_NOTIFY_CEASE_ADMIN_SHUTDOWN);
		probe_due("at the notification", "another length", record->arg[4], len + 1);
	}
	probe_due("at the notification", "the data not taken", at.data_seen, true);
	if (at.data_seen && at.data_len == len + 1) {
		probe_due("at the notification", "the length byte", at.data[0], len);
		probe_due("at the notification", "another message",
			  memcmp(at.data + 1, message, len) != 0, false);
	}
	flags_unwatch();
	flags_kept_to(&kept);
	probe_end_case("flags", "shutdown with a message on a session");
}

/*
 * A capability command whose flag action is none: the flag step, then
 * one capability to the session of target (the neighbor, or the conf of
 * the group), the flag of target already as due at that call. For the
 * group (group true) the members take the flag too and get no capability.
 */
static void flags_capability_case(const char *start, struct peer *target, bool group,
				  const char *line, uint64_t flag, bool set, int code)
{
	struct peer *members[2] = { probe_neighbor(PROBE_MEMBER), probe_neighbor(PROBE_DYNAMIC) };
	struct flags_kept kept = flags_kept_of(target);
	struct flags_kept kept_members[2] = { flags_kept_of(members[0]),
					      flags_kept_of(members[1]) };
	uint64_t want = set ? flag : 0;
	int i;

	probe_call(line);
	COND_FLAG(target->flags, flag, !set);
	if (group) {
		for (i = 0; i < 2; i++) {
			COND_FLAG(members[i]->flags, flag, !set);
			UNSET_FLAG(members[i]->flags_override, flag);
		}
	}
	flags_watch(target, NULL, flag);
	probe_due("after it", "the result", probe_command(DEF, line), CMD_SUCCESS);
	flags_answer_due("");
	probe_due("after it", "the flag", CHECK_FLAG(target->flags, flag), want);
	for (i = 0; group && i < 2; i++)
		probe_due("after it", "the flag of a member", CHECK_FLAG(members[i]->flags, flag),
			  want);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 1);
	flags_capability_due("at the capability", 0, target, code,
			     set ? CAPABILITY_ACTION_SET : CAPABILITY_ACTION_UNSET);
	probe_due("at the capability", "the flag", at.flag_at[0][0], want);
	flags_unwatch();
	for (i = 0; i < 2; i++)
		flags_kept_to(&kept_members[i]);
	flags_kept_to(&kept);
	probe_end_case("flags", start);
}

static void flags_capability_cases(void)
{
	struct peer *ebgp = probe_neighbor(PROBE_EBGP);
	struct peer *conf = probe_group()->conf;

	flags_capability_case("fqdn removed", ebgp, false, "no neighbor 192.0.2.2 capability fqdn",
			      PEER_FLAG_CAPABILITY_FQDN, false, CAPABILITY_CODE_FQDN);
	flags_capability_case("fqdn set", ebgp, false, "neighbor 192.0.2.2 capability fqdn",
			      PEER_FLAG_CAPABILITY_FQDN, true, CAPABILITY_CODE_FQDN);
	/* once, to the session of the group's conf, not to its members */
	flags_capability_case("fqdn removed on the group", conf, true,
			      "no neighbor PG capability fqdn", PEER_FLAG_CAPABILITY_FQDN, false,
			      CAPABILITY_CODE_FQDN);
	flags_capability_case("software-version latest-encoding set", ebgp, false,
			      "neighbor 192.0.2.2 capability software-version latest-encoding",
			      PEER_FLAG_CAPABILITY_SOFT_VERSION_NEW, true,
			      CAPABILITY_CODE_SOFT_VERSION);
	flags_capability_case("software-version removed", ebgp, false,
			      "no neighbor 192.0.2.2 capability software-version",
			      PEER_FLAG_CAPABILITY_SOFT_VERSION_OLD, false,
			      CAPABILITY_CODE_SOFT_VERSION);
	flags_capability_case("link-local set", ebgp, false,
			      "neighbor 192.0.2.2 capability link-local",
			      PEER_FLAG_CAPABILITY_LINK_LOCAL, true, CAPABILITY_CODE_LINK_LOCAL);
	flags_capability_case("link-local removed", ebgp, false,
			      "no neighbor 192.0.2.2 capability link-local",
			      PEER_FLAG_CAPABILITY_LINK_LOCAL, false, CAPABILITY_CODE_LINK_LOCAL);
}

/*
 * Extended next-hop of one neighbor. Set: the start of router
 * advertisements, the session reset (its event), then the capability with
 * the flag set. Removed: the capability with the flag still set, then the
 * end of router advertisements and the session reset.
 */
static void flags_enhe_cases(void)
{
	struct peer *peer = probe_neighbor(PROBE_EBGP);
	struct flags_kept kept = flags_kept_of(peer);

	probe_call("neighbor 192.0.2.2 capability extended-nexthop");
	UNSET_FLAG(peer->flags, PEER_FLAG_CAPABILITY_ENHE);
	flags_watch(peer, NULL, PEER_FLAG_CAPABILITY_ENHE);
	probe_due("after it", "the result",
		  probe_command(DEF, "neighbor 192.0.2.2 capability extended-nexthop"),
		  CMD_SUCCESS);
	flags_answer_due("");
	probe_due("after it", "the flag", CHECK_FLAG(peer->flags, PEER_FLAG_CAPABILITY_ENHE),
		  PEER_FLAG_CAPABILITY_ENHE);
	probe_due("after it", "the reset cause", peer->last_reset, PEER_DOWN_CAPABILITY_CHANGE);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 3);
	flags_logged_due("first", 0, "bgp_zebra_initiate_radv", (uintptr_t)peer);
	flags_event_due("second", 1, 0, peer);
	flags_capability_due("third", 2, peer, CAPABILITY_CODE_ENHE, CAPABILITY_ACTION_SET);
	probe_due("at the capability", "the flag", at.flag_at[2][0], PEER_FLAG_CAPABILITY_ENHE);
	flags_unwatch();
	flags_kept_to(&kept);
	probe_end_case("flags", "extended-nexthop set");

	kept = flags_kept_of(peer);
	probe_call("no neighbor 192.0.2.2 capability extended-nexthop");
	SET_FLAG(peer->flags, PEER_FLAG_CAPABILITY_ENHE);
	flags_watch(peer, NULL, PEER_FLAG_CAPABILITY_ENHE);
	probe_due("after it", "the result",
		  probe_command(DEF, "no neighbor 192.0.2.2 capability extended-nexthop"),
		  CMD_SUCCESS);
	flags_answer_due("");
	probe_due("after it", "the flag", CHECK_FLAG(peer->flags, PEER_FLAG_CAPABILITY_ENHE), 0);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 3);
	flags_capability_due("first", 0, peer, CAPABILITY_CODE_ENHE, CAPABILITY_ACTION_UNSET);
	probe_due("at the capability", "the flag", at.flag_at[0][0], PEER_FLAG_CAPABILITY_ENHE);
	flags_logged_due("second", 1, "bgp_zebra_terminate_radv", (uintptr_t)peer);
	flags_event_due("third", 2, 0, peer);
	flags_unwatch();
	flags_kept_to(&kept);
	probe_end_case("flags", "extended-nexthop removed");
}

/*
 * Extended next-hop on the interface neighbor: the command does nothing
 * and succeeds, its removal is refused with a text.
 */
static void flags_enhe_interface_cases(void)
{
	struct peer *peer = probe_neighbor(PROBE_INTERFACE);
	struct flags_kept kept = flags_kept_of(peer);

	probe_call("neighbor r1-eth0 capability extended-nexthop");
	probe_due("after it", "the result",
		  probe_command(DEF, "neighbor r1-eth0 capability extended-nexthop"), CMD_SUCCESS);
	flags_answer_due("");
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 0);
	probe_due("after it", "the flags", peer->flags, kept.flags);
	probe_due("after it", "the override", peer->flags_override, kept.flags_override);
	flags_kept_to(&kept);
	probe_end_case("flags", "extended-nexthop on the interface neighbor does nothing");

	flags_refused_case("extended-nexthop removal on the interface neighbor", peer, 0,
			   "no neighbor r1-eth0 capability extended-nexthop",
			   "Peer r1-eth0 cannot have capability extended-nexthop turned off\n");
}

/*
 * Extended next-hop on the group: per member in the order of the list the
 * start of router advertisements and the session reset, then the
 * capability to each member, each with its flag set.
 */
static void flags_enhe_group_case(void)
{
	struct peer *conf = probe_group()->conf;
	struct peer *members[2] = { probe_neighbor(PROBE_MEMBER), probe_neighbor(PROBE_DYNAMIC) };
	struct flags_kept kept_conf = flags_kept_of(conf);
	struct flags_kept kept[2] = { flags_kept_of(members[0]), flags_kept_of(members[1]) };
	int i;

	probe_call("neighbor PG capability extended-nexthop");
	UNSET_FLAG(conf->flags, PEER_FLAG_CAPABILITY_ENHE);
	for (i = 0; i < 2; i++) {
		UNSET_FLAG(members[i]->flags, PEER_FLAG_CAPABILITY_ENHE);
		UNSET_FLAG(members[i]->flags_override, PEER_FLAG_CAPABILITY_ENHE);
	}
	flags_watch(members[0], members[1], PEER_FLAG_CAPABILITY_ENHE);
	probe_due("after it", "the result",
		  probe_command(DEF, "neighbor PG capability extended-nexthop"), CMD_SUCCESS);
	flags_answer_due("");
	probe_due("after it", "the flag of the group",
		  CHECK_FLAG(conf->flags, PEER_FLAG_CAPABILITY_ENHE), PEER_FLAG_CAPABILITY_ENHE);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 6);
	probe_due("after it", "the number of events", probe_event_adds(), 2);
	for (i = 0; i < 2; i++) {
		probe_due("after it", "the flag of a member",
			  CHECK_FLAG(members[i]->flags, PEER_FLAG_CAPABILITY_ENHE),
			  PEER_FLAG_CAPABILITY_ENHE);
		flags_logged_due("a start of advertisements", 2 * i, "bgp_zebra_initiate_radv",
				 (uintptr_t)members[i]);
		flags_event_due("an event", 2 * i + 1, i, members[i]);
		flags_capability_due("a capability", 4 + i, members[i], CAPABILITY_CODE_ENHE,
				     CAPABILITY_ACTION_SET);
		probe_due("at a capability", "the flag of its member", at.flag_at[4 + i][i],
			  PEER_FLAG_CAPABILITY_ENHE);
	}
	flags_unwatch();
	flags_kept_to(&kept_conf);
	for (i = 0; i < 2; i++)
		flags_kept_to(&kept[i]);
	probe_end_case("flags", "extended-nexthop set on the group");
}

/*
 * ip-transparent: refused without an update-source, with one (the flag
 * set by hand) the flag and the session reset; the removal needs none.
 */
static void flags_ip_transparent_cases(void)
{
	struct peer *peer = probe_neighbor(PROBE_EBGP);
	struct flags_kept kept;

	flags_refused_case("ip-transparent without update-source", peer, 0,
			   "neighbor 192.0.2.2 ip-transparent", "% Missing update-source\n");

	kept = flags_kept_of(peer);
	probe_call("neighbor 192.0.2.2 ip-transparent");
	SET_FLAG(peer->flags, PEER_FLAG_UPDATE_SOURCE);
	UNSET_FLAG(peer->flags, PEER_FLAG_IP_TRANSPARENT);
	probe_due("after it", "the result",
		  probe_command(DEF, "neighbor 192.0.2.2 ip-transparent"), CMD_SUCCESS);
	flags_answer_due("");
	probe_due("after it", "the flag", CHECK_FLAG(peer->flags, PEER_FLAG_IP_TRANSPARENT),
		  PEER_FLAG_IP_TRANSPARENT);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 1);
	flags_event_due("at the event", 0, 0, peer);
	flags_kept_to(&kept);
	probe_end_case("flags", "ip-transparent with update-source");

	kept = flags_kept_of(peer);
	probe_call("no neighbor 192.0.2.2 ip-transparent");
	UNSET_FLAG(peer->flags, PEER_FLAG_UPDATE_SOURCE);
	SET_FLAG(peer->flags, PEER_FLAG_IP_TRANSPARENT);
	probe_due("after it", "the result",
		  probe_command(DEF, "no neighbor 192.0.2.2 ip-transparent"), CMD_SUCCESS);
	flags_answer_due("");
	probe_due("after it", "the flag", CHECK_FLAG(peer->flags, PEER_FLAG_IP_TRANSPARENT), 0);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 1);
	flags_event_due("at the event", 0, 0, peer);
	flags_kept_to(&kept);
	probe_end_case("flags", "ip-transparent removed without update-source");
}

void neighbor_cli_cases_flags(struct bgp *bgp, struct bgp *red)
{
	/* the helper of the flag commands */
	flags_helper_refusals();
	flags_shutdown_removal_cases();
	/* the handlers with logic of their own */
	flags_shutdown_message_case();
	flags_capability_cases();
	flags_enhe_cases();
	flags_enhe_interface_cases();
	flags_enhe_group_case();
	flags_ip_transparent_cases();
}
