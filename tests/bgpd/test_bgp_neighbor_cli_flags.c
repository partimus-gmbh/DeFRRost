// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Cases of the call probe of the neighbor commands (test_bgp_neighbor_cli.c,
 * whose frame test_bgp_neighbor_cli.h describes) for the flags of a
 * neighbor: the commands whose path has a refusal, a text or a call out.
 * The BFD commands have a block of their own further down, with its own
 * description.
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

#include "printfrr.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_bfd.h"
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

/*
 * The BFD commands of a neighbor (bgp_bfd.c), every one of which calls out
 * to the BFD session of lib/bfd.c (the stand-ins of
 * test_bgp_neighbor_cli_flags.h). Neighbors: the external neighbor 192.0.2.2
 * and the group PG with its members 192.0.2.3 and 192.0.2.130, in the
 * order of the group's list. None of them has BFD in the fixture, no
 * interface of the program has an address, so no session finds an egress
 * interface or a source: an install is held back (install_pending) unless
 * strict mode is set. A case that needs BFD before its command gives it
 * with probe_setup(), which records nothing. A case takes at each call
 * (bfd_at_call) the BFD configuration of up to two peers, its hold time
 * and the strict flag. It removes the BFD it made and puts back the flags
 * (flags_kept). The expectations are read from bgp_bfd.c, bgpd.c and
 * lib/bfd.c: they were not observed before they were written.
 */

#define BFD_NEW	    "bfd_sess_new"
#define BFD_FREE    "bfd_sess_free"
#define BFD_INSTALL "bfd_sess_install"
#define BFD_IPV4    "bfd_sess_set_ipv4_addrs"
#define BFD_IPV6    "bfd_sess_set_ipv6_addrs"
#define BFD_IFNAME  "bfd_sess_set_interface"
#define BFD_VRF	    "bfd_sess_set_vrf"
#define BFD_HOPS    "bfd_sess_set_hop_count"
#define BFD_TIMERS  "bfd_sess_set_timers"
#define BFD_CBIT    "bfd_sess_set_cbit"
#define BFD_PROFILE "bfd_sess_set_profile"
#define BFD_MAX	    16

/* What the stand-ins and the case take, by the index of the call. */
static struct {
	struct peer *peer[2];
	struct {
		struct bfd_session_config *config;
		uint32_t hold_time;
		bool cbit;
		bool strict;
	} at[BFD_MAX][2];
	struct bfd_session_params *made[BFD_MAX];
	char profile[BFD_MAX][BFD_PROFILE_NAME_LEN];
} bfd;

static int bfd_index(void)
{
	int i = probe_calls_total() - 1;

	return i >= 0 && i < BFD_MAX ? i : -1;
}

/* Record a call while a command runs, and turn the recording off. */
static bool bfd_note(const char *callee, uintptr_t a0, uintptr_t a1, uintptr_t a2, uintptr_t a3)
{
	if (!probe_running())
		return false;
	probe_note_call_args(callee, NULL, a0, a1, a2, a3, 0);
	probe_set_running(false);
	return true;
}

static void bfd_noted(bool noted)
{
	if (noted)
		probe_set_running(true);
}

struct bfd_session_params *__wrap_bfd_sess_new(bsp_status_update updatecb, void *args)
{
	bool noted = bfd_note(BFD_NEW, (uintptr_t)args, 0, 0, 0);
	int i = noted ? bfd_index() : -1;
	struct bfd_session_params *bsp = __real_bfd_sess_new(updatecb, args);

	if (i >= 0)
		bfd.made[i] = bsp;
	bfd_noted(noted);
	return bsp;
}

void __wrap_bfd_sess_free(struct bfd_session_params **bsp)
{
	bool noted = bfd_note(BFD_FREE, (uintptr_t)*bsp, 0, 0, 0);

	__real_bfd_sess_free(bsp);
	bfd_noted(noted);
}

void __wrap_bfd_sess_install(struct bfd_session_params *bsp)
{
	bool noted = bfd_note(BFD_INSTALL, (uintptr_t)bsp, 0, 0, 0);

	__real_bfd_sess_install(bsp);
	bfd_noted(noted);
}

void __wrap_bfd_sess_set_ipv4_addrs(struct bfd_session_params *bsp, const struct in_addr *src,
				    const struct in_addr *dst)
{
	bool noted = bfd_note(BFD_IPV4, (uintptr_t)bsp, src != NULL, src ? ntohl(src->s_addr) : 0,
			      ntohl(dst->s_addr));

	__real_bfd_sess_set_ipv4_addrs(bsp, src, dst);
	bfd_noted(noted);
}

void __wrap_bfd_sess_set_ipv6_addrs(struct bfd_session_params *bsp, const struct in6_addr *src,
				    const struct in6_addr *dst)
{
	bool noted = bfd_note(BFD_IPV6, (uintptr_t)bsp, src != NULL, 0, 0);

	__real_bfd_sess_set_ipv6_addrs(bsp, src, dst);
	bfd_noted(noted);
}

void __wrap_bfd_sess_set_interface(struct bfd_session_params *bsp, const char *ifname)
{
	bool noted = bfd_note(BFD_IFNAME, (uintptr_t)bsp, (uintptr_t)ifname, 0, 0);

	__real_bfd_sess_set_interface(bsp, ifname);
	bfd_noted(noted);
}

void __wrap_bfd_sess_set_vrf(struct bfd_session_params *bsp, vrf_id_t vrf_id)
{
	bool noted = bfd_note(BFD_VRF, (uintptr_t)bsp, vrf_id, 0, 0);

	__real_bfd_sess_set_vrf(bsp, vrf_id);
	bfd_noted(noted);
}

void __wrap_bfd_sess_set_hop_count(struct bfd_session_params *bsp, uint8_t hops)
{
	bool noted = bfd_note(BFD_HOPS, (uintptr_t)bsp, hops, 0, 0);

	__real_bfd_sess_set_hop_count(bsp, hops);
	bfd_noted(noted);
}

void __wrap_bfd_sess_set_timers(struct bfd_session_params *bsp, uint8_t detection_multiplier,
				uint32_t min_rx, uint32_t min_tx)
{
	bool noted = bfd_note(BFD_TIMERS, (uintptr_t)bsp, detection_multiplier, min_rx, min_tx);

	__real_bfd_sess_set_timers(bsp, detection_multiplier, min_rx, min_tx);
	bfd_noted(noted);
}

void __wrap_bfd_sess_set_cbit(struct bfd_session_params *bsp, bool enable)
{
	bool noted = bfd_note(BFD_CBIT, (uintptr_t)bsp, enable, 0, 0);

	__real_bfd_sess_set_cbit(bsp, enable);
	bfd_noted(noted);
}

void __wrap_bfd_sess_set_profile(struct bfd_session_params *bsp, const char *profile)
{
	bool noted = bfd_note(BFD_PROFILE, (uintptr_t)bsp, profile != NULL, 0, 0);
	int i = noted ? bfd_index() : -1;

	if (i >= 0 && profile)
		strlcpy(bfd.profile[i], profile, sizeof(bfd.profile[i]));
	__real_bfd_sess_set_profile(bsp, profile);
	bfd_noted(noted);
}

static void bfd_at_call(const char *callee, struct bgp *bgp)
{
	int i = bfd_index();
	struct peer *peer;
	int j;

	if (i < 0)
		return;
	for (j = 0; j < 2; j++) {
		peer = bfd.peer[j];
		if (!peer)
			continue;
		bfd.at[i][j].config = peer->bfd_config;
		bfd.at[i][j].hold_time = peer->bfd_config ? peer->bfd_config->hold_time : 0;
		bfd.at[i][j].cbit = peer->bfd_config && peer->bfd_config->cbit;
		bfd.at[i][j].strict = CHECK_FLAG(peer->flags, PEER_FLAG_BFD_STRICT);
	}
}

static void bfd_watch(struct peer *first, struct peer *second)
{
	memset(&bfd, 0, sizeof(bfd));
	bfd.peer[0] = first;
	bfd.peer[1] = second;
	probe_at_call = bfd_at_call;
}

static void bfd_unwatch(void)
{
	probe_at_call = NULL;
	memset(&bfd, 0, sizeof(bfd));
}

/* Record i is a call of callee on the session bsp: the record, else NULL. */
static const struct probe_logged *bfd_call_due(const char *when, int i, const char *callee,
					       const void *bsp)
{
	if (!flags_logged_due(when, i, callee, (uintptr_t)bsp))
		return NULL;
	return probe_logged(i);
}

/*
 * Records i to i + 3: bgp_peer_configure_bfd() making the session of peer
 * (an external neighbor of the default instance without a local address
 * and without an interface): the new session, its addresses (no source,
 * dst in host order), VRF 0 and one hop. Returns the session made.
 */
static struct bfd_session_params *bfd_made_due(const char *when, int i, struct peer *peer,
					       uint32_t dst)
{
	struct bfd_session_params *bsp = NULL;
	const struct probe_logged *record;

	if (flags_logged_due(when, i, BFD_NEW, (uintptr_t)peer) && i < BFD_MAX)
		bsp = bfd.made[i];
	probe_due(when, "no session made", bsp == NULL, false);
	record = bfd_call_due(when, i + 1, BFD_IPV4, bsp);
	if (record) {
		probe_due(when, "a source given", record->arg[1], false);
		probe_due(when, "another destination", record->arg[3], dst);
	}
	record = bfd_call_due(when, i + 2, BFD_VRF, bsp);
	if (record)
		probe_due(when, "another VRF", record->arg[1], VRF_DEFAULT);
	record = bfd_call_due(when, i + 3, BFD_HOPS, bsp);
	if (record)
		probe_due(when, "another hop count", record->arg[1], 1);
	return bsp;
}

/* Record i is bfd_sess_set_timers() on bsp with these timers. */
static void bfd_timers_due(const char *when, int i, const void *bsp, uint8_t mult, uint32_t rx,
			   uint32_t tx)
{
	const struct probe_logged *record = bfd_call_due(when, i, BFD_TIMERS, bsp);

	if (!record)
		return;
	probe_due(when, "another detection multiplier", record->arg[1], mult);
	probe_due(when, "another minimum receive interval", record->arg[2], rx);
	probe_due(when, "another minimum transmit interval", record->arg[3], tx);
}

static void bfd_cbit_due(const char *when, int i, const void *bsp, bool cbit)
{
	const struct probe_logged *record = bfd_call_due(when, i, BFD_CBIT, bsp);

	if (record)
		probe_due(when, "another control plane bit", record->arg[1], cbit);
}

static void bfd_profile_due(const char *when, int i, const void *bsp, const char *profile)
{
	const struct probe_logged *record = bfd_call_due(when, i, BFD_PROFILE, bsp);

	if (!record)
		return;
	probe_due(when, "no profile given", record->arg[1], true);
	if (i < BFD_MAX)
		probe_due(when, "another profile", strcmp(bfd.profile[i], profile) != 0, false);
}

/*
 * Records i to i + 2: bgp_peer_config_apply() of a neighbor without a
 * group: the timers, the control plane bit and the profile, in this order.
 */
static void bfd_applied_due(const char *when, int i, const void *bsp, uint8_t mult, uint32_t rx,
			    uint32_t tx, bool cbit, const char *profile)
{
	bfd_timers_due(when, i, bsp, mult, rx, tx);
	bfd_cbit_due(when, i + 1, bsp, cbit);
	bfd_profile_due(when, i + 2, bsp, profile);
}

/*
 * Records i to i + 2: bgp_peer_config_apply() of a member whose group has
 * BFD: the control plane bit, the profile and the timers, in this order.
 */
static void bfd_group_applied_due(const char *when, int i, const void *bsp, uint8_t mult,
				  uint32_t rx, uint32_t tx, bool cbit, const char *profile)
{
	bfd_cbit_due(when, i, bsp, cbit);
	bfd_profile_due(when, i + 1, bsp, profile);
	bfd_timers_due(when, i + 2, bsp, mult, rx, tx);
}

/* Give BFD to the neighbor before the command, recording nothing. */
static void bfd_given(const char *neighbor)
{
	char line[64];

	snprintfrr(line, sizeof(line), "neighbor %s bfd", neighbor);
	probe_due("before it", "BFD refused", probe_setup(DEF, line), CMD_SUCCESS);
}

/* Take the BFD of the group and of the peers away, outside of a command. */
static void bfd_taken(struct peer *conf, struct peer *first, struct peer *second)
{
	if (conf && conf->bfd_config)
		bgp_peer_remove_bfd_config(conf);
	if (first && first->bfd_config)
		bgp_peer_remove_bfd_config(first);
	if (second && second->bfd_config)
		bgp_peer_remove_bfd_config(second);
}

#define IP_2 0xc0000202 /* 192.0.2.2 */
#define IP_3 0xc0000203 /* 192.0.2.3 */
#define IP_D 0xc0000282 /* 192.0.2.130 */

/*
 * neighbor X bfd on a neighbor without BFD: the session is made, then
 * configured with the defaults; the install is held back. Given again:
 * only the configuration of the session.
 */
static void flags_bfd_set_cases(void)
{
	struct peer *peer = probe_neighbor(PROBE_EBGP);
	struct flags_kept kept = flags_kept_of(peer);
	struct bfd_session_params *bsp;

	probe_call("neighbor 192.0.2.2 bfd");
	probe_due("before it", "BFD there", peer->bfd_config != NULL, false);
	bfd_watch(peer, NULL);
	probe_due("after it", "the result", probe_command(DEF, "neighbor 192.0.2.2 bfd"),
		  CMD_SUCCESS);
	flags_answer_due("");
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 7);
	bsp = bfd_made_due("making the session", 0, peer, IP_2);
	bfd_applied_due("configuring it", 4, bsp, BFD_DEF_DETECT_MULT, BFD_DEF_MIN_RX,
			BFD_DEF_MIN_TX, false, "");
	/* the configuration is allocated before the session is made */
	probe_due("at the session", "no configuration", bfd.at[0][0].config != NULL, true);
	probe_due("after it", "no configuration", peer->bfd_config != NULL, true);
	if (peer->bfd_config) {
		probe_due("after it", "another session", peer->bfd_config->session != bsp, false);
		probe_due("after it", "not manual", peer->bfd_config->manual, true);
		probe_due("after it", "the install not held", peer->bfd_config->install_pending,
			  true);
	}
	probe_end_case("flags", "bfd set");

	probe_call("neighbor 192.0.2.2 bfd, given again");
	bsp = peer->bfd_config ? peer->bfd_config->session : NULL;
	bfd_watch(peer, NULL);
	probe_due("after it", "the result", probe_command(DEF, "neighbor 192.0.2.2 bfd"),
		  CMD_SUCCESS);
	flags_answer_due("");
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 3);
	bfd_applied_due("configuring it", 0, bsp, BFD_DEF_DETECT_MULT, BFD_DEF_MIN_RX,
			BFD_DEF_MIN_TX, false, "");
	bfd_unwatch();
	bfd_taken(NULL, peer, NULL);
	flags_kept_to(&kept);
	probe_end_case("flags", "bfd set again");
}

/*
 * no neighbor X bfd: the hold timer cancelled, then the session freed;
 * without BFD nothing.
 */
static void flags_bfd_unset_cases(void)
{
	struct peer *peer = probe_neighbor(PROBE_EBGP);
	struct flags_kept kept = flags_kept_of(peer);
	struct bfd_session_config *config;
	struct bfd_session_params *bsp;

	probe_call("no neighbor 192.0.2.2 bfd");
	bfd_given("192.0.2.2");
	config = peer->bfd_config;
	bsp = config ? config->session : NULL;
	bfd_watch(peer, NULL);
	probe_due("after it", "the result", probe_command(DEF, "no neighbor 192.0.2.2 bfd"),
		  CMD_SUCCESS);
	flags_answer_due("");
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 2);
	bfd_call_due("first", 0, "event_cancel", config ? &config->t_hold_timer : NULL);
	bfd_call_due("second", 1, BFD_FREE, bsp);
	probe_due("at the free", "the configuration gone", bfd.at[1][0].config != config, false);
	probe_due("after it", "the configuration there", peer->bfd_config != NULL, false);
	bfd_unwatch();
	probe_end_case("flags", "bfd removed");

	probe_call("no neighbor 192.0.2.2 bfd, without BFD");
	probe_due("after it", "the result", probe_command(DEF, "no neighbor 192.0.2.2 bfd"),
		  CMD_SUCCESS);
	flags_answer_due("");
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 0);
	probe_due("after it", "the configuration there", peer->bfd_config != NULL, false);
	bfd_taken(NULL, peer, NULL);
	flags_kept_to(&kept);
	probe_end_case("flags", "bfd removed without BFD");
}

/*
 * neighbor PG bfd: a session made for each member in the order of the
 * list, then each member configured from the group. no neighbor 192.0.2.3
 * bfd then keeps the member's session: the hold timer cancelled and the
 * member configured from the group again.
 */
static void flags_bfd_group_cases(void)
{
	struct peer *conf = probe_group()->conf;
	struct peer *members[2] = { probe_neighbor(PROBE_MEMBER), probe_neighbor(PROBE_DYNAMIC) };
	uint32_t dst[2] = { IP_3, IP_D };
	struct flags_kept kept_conf = flags_kept_of(conf);
	struct flags_kept kept[2] = { flags_kept_of(members[0]), flags_kept_of(members[1]) };
	struct bfd_session_params *bsp[2];
	struct bfd_session_config *config;
	int i;

	probe_call("neighbor PG bfd");
	bfd_watch(members[0], members[1]);
	probe_due("after it", "the result", probe_command(DEF, "neighbor PG bfd"), CMD_SUCCESS);
	flags_answer_due("");
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 14);
	for (i = 0; i < 2; i++)
		bsp[i] = bfd_made_due("making a member's session", 4 * i, members[i], dst[i]);
	for (i = 0; i < 2; i++)
		bfd_group_applied_due("configuring a member", 8 + 3 * i, bsp[i],
				      BFD_DEF_DETECT_MULT, BFD_DEF_MIN_RX, BFD_DEF_MIN_TX, false,
				      "");
	probe_due("after it", "no configuration of the group", conf->bfd_config != NULL, true);
	for (i = 0; i < 2; i++) {
		probe_due("after it", "no configuration of a member",
			  members[i]->bfd_config != NULL, true);
		if (members[i]->bfd_config)
			probe_due("after it", "a member manual", members[i]->bfd_config->manual,
				  false);
	}
	bfd_unwatch();
	probe_end_case("flags", "bfd set on the group");

	probe_call("no neighbor 192.0.2.3 bfd, its group with BFD");
	config = members[0]->bfd_config;
	bfd_watch(members[0], NULL);
	probe_due("after it", "the result", probe_command(DEF, "no neighbor 192.0.2.3 bfd"),
		  CMD_SUCCESS);
	flags_answer_due("");
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 4);
	bfd_call_due("first", 0, "event_cancel", config ? &config->t_hold_timer : NULL);
	bfd_group_applied_due("configuring it from the group", 1, bsp[0], BFD_DEF_DETECT_MULT,
			      BFD_DEF_MIN_RX, BFD_DEF_MIN_TX, false, "");
	probe_due("after it", "another configuration", members[0]->bfd_config != config, false);
	bfd_unwatch();
	bfd_taken(conf, members[0], members[1]);
	flags_kept_to(&kept_conf);
	for (i = 0; i < 2; i++)
		flags_kept_to(&kept[i]);
	probe_end_case("flags", "bfd removed on a member of a group with BFD");
}

/*
 * bfd strict: the flag, then the update of the session's source, which
 * installs the held session now that strict mode is set (the flag set at
 * the install). Without BFD the flag only. Its removal: the flag only.
 */
static void flags_bfd_strict_cases(void)
{
	struct peer *peer = probe_neighbor(PROBE_EBGP);
	struct flags_kept kept = flags_kept_of(peer);
	struct bfd_session_params *bsp;

	probe_call("neighbor 192.0.2.2 bfd strict");
	bfd_given("192.0.2.2");
	bsp = peer->bfd_config ? peer->bfd_config->session : NULL;
	bfd_watch(peer, NULL);
	probe_due("after it", "the result", probe_command(DEF, "neighbor 192.0.2.2 bfd strict"),
		  CMD_SUCCESS);
	flags_answer_due("");
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 1);
	bfd_call_due("at the install", 0, BFD_INSTALL, bsp);
	probe_due("at the install", "the flag", bfd.at[0][0].strict, true);
	probe_due("after it", "the flag", CHECK_FLAG(peer->flags, PEER_FLAG_BFD_STRICT),
		  PEER_FLAG_BFD_STRICT);
	bfd_unwatch();
	probe_end_case("flags", "bfd strict set");

	probe_call("no neighbor 192.0.2.2 bfd strict");
	probe_due("after it", "the result", probe_command(DEF, "no neighbor 192.0.2.2 bfd strict"),
		  CMD_SUCCESS);
	flags_answer_due("");
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 0);
	probe_due("after it", "the flag", CHECK_FLAG(peer->flags, PEER_FLAG_BFD_STRICT), 0);
	probe_due("after it", "the configuration gone", peer->bfd_config != NULL, true);
	bfd_taken(NULL, peer, NULL);
	flags_kept_to(&kept);
	probe_end_case("flags", "bfd strict removed");

	kept = flags_kept_of(peer);
	probe_call("neighbor 192.0.2.2 bfd strict, without BFD");
	probe_due("after it", "the result", probe_command(DEF, "neighbor 192.0.2.2 bfd strict"),
		  CMD_SUCCESS);
	flags_answer_due("");
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 0);
	probe_due("after it", "the flag", CHECK_FLAG(peer->flags, PEER_FLAG_BFD_STRICT),
		  PEER_FLAG_BFD_STRICT);
	probe_due("after it", "a configuration made", peer->bfd_config != NULL, false);
	bfd_taken(NULL, peer, NULL);
	flags_kept_to(&kept);
	probe_end_case("flags", "bfd strict set without BFD");
}

/* bfd strict on the group: the flag on every member, then each installed. */
static void flags_bfd_strict_group_case(void)
{
	struct peer *conf = probe_group()->conf;
	struct peer *members[2] = { probe_neighbor(PROBE_MEMBER), probe_neighbor(PROBE_DYNAMIC) };
	struct flags_kept kept_conf = flags_kept_of(conf);
	struct flags_kept kept[2] = { flags_kept_of(members[0]), flags_kept_of(members[1]) };
	struct bfd_session_params *bsp[2];
	int i;

	probe_call("neighbor PG bfd strict");
	bfd_given("PG");
	for (i = 0; i < 2; i++)
		bsp[i] = members[i]->bfd_config ? members[i]->bfd_config->session : NULL;
	bfd_watch(members[0], members[1]);
	probe_due("after it", "the result", probe_command(DEF, "neighbor PG bfd strict"),
		  CMD_SUCCESS);
	flags_answer_due("");
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 2);
	for (i = 0; i < 2; i++) {
		bfd_call_due("at an install", i, BFD_INSTALL, bsp[i]);
		probe_due("at an install", "the flag of the first member", bfd.at[i][0].strict,
			  true);
		probe_due("at an install", "the flag of the second member", bfd.at[i][1].strict,
			  true);
	}
	probe_due("after it", "the flag of the group",
		  CHECK_FLAG(conf->flags, PEER_FLAG_BFD_STRICT), PEER_FLAG_BFD_STRICT);
	bfd_unwatch();
	bfd_taken(conf, members[0], members[1]);
	flags_kept_to(&kept_conf);
	for (i = 0; i < 2; i++)
		flags_kept_to(&kept[i]);
	probe_end_case("flags", "bfd strict set on the group");
}

/*
 * bfd strict hold-time: the hold timer cancelled with the old hold time
 * and flag in place, then the new hold time and the flag, then the
 * configuration of the session, then (strict set) the install. The
 * removal: the same with the default hold time and the flag cleared; the
 * install is held back again. On a neighbor without BFD the removal makes
 * the session first.
 */
static void flags_bfd_hold_time_cases(void)
{
	struct peer *peer = probe_neighbor(PROBE_EBGP);
	struct flags_kept kept = flags_kept_of(peer);
	struct bfd_session_config *config;
	struct bfd_session_params *bsp;
	int i;

	probe_call("neighbor 192.0.2.2 bfd strict hold-time 10");
	bfd_given("192.0.2.2");
	config = peer->bfd_config;
	bsp = config ? config->session : NULL;
	bfd_watch(peer, NULL);
	probe_due("after it", "the result",
		  probe_command(DEF, "neighbor 192.0.2.2 bfd strict hold-time 10"), CMD_SUCCESS);
	flags_answer_due("");
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 5);
	bfd_call_due("first", 0, "event_cancel", config ? &config->t_hold_timer : NULL);
	probe_due("at the cancellation", "the hold time", bfd.at[0][0].hold_time,
		  BFD_DEF_STRICT_HOLD_TIME);
	probe_due("at the cancellation", "the flag", bfd.at[0][0].strict, false);
	bfd_applied_due("configuring it", 1, bsp, BFD_DEF_DETECT_MULT, BFD_DEF_MIN_RX,
			BFD_DEF_MIN_TX, false, "");
	for (i = 1; i < 5; i++) {
		probe_due("at a session call", "the hold time", bfd.at[i][0].hold_time, 10);
		probe_due("at a session call", "the flag", bfd.at[i][0].strict, true);
	}
	bfd_call_due("fifth", 4, BFD_INSTALL, bsp);
	probe_due("after it", "the configuration gone", peer->bfd_config != NULL, true);
	bfd_unwatch();
	probe_end_case("flags", "bfd strict hold-time set");

	probe_call("no neighbor 192.0.2.2 bfd strict hold-time");
	bfd_watch(peer, NULL);
	probe_due("after it", "the result",
		  probe_command(DEF, "no neighbor 192.0.2.2 bfd strict hold-time"), CMD_SUCCESS);
	flags_answer_due("");
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 4);
	bfd_call_due("first", 0, "event_cancel", config ? &config->t_hold_timer : NULL);
	probe_due("at the cancellation", "the hold time", bfd.at[0][0].hold_time, 10);
	probe_due("at the cancellation", "the flag", bfd.at[0][0].strict, true);
	bfd_applied_due("configuring it", 1, bsp, BFD_DEF_DETECT_MULT, BFD_DEF_MIN_RX,
			BFD_DEF_MIN_TX, false, "");
	for (i = 1; i < 4; i++) {
		probe_due("at a session call", "the hold time", bfd.at[i][0].hold_time,
			  BFD_DEF_STRICT_HOLD_TIME);
		probe_due("at a session call", "the flag", bfd.at[i][0].strict, false);
	}
	if (peer->bfd_config)
		probe_due("after it", "the install not held", peer->bfd_config->install_pending,
			  true);
	bfd_unwatch();
	bfd_taken(NULL, peer, NULL);
	flags_kept_to(&kept);
	probe_end_case("flags", "bfd strict hold-time removed");

	kept = flags_kept_of(peer);
	probe_call("no neighbor 192.0.2.2 bfd strict hold-time, without BFD");
	bfd_watch(peer, NULL);
	probe_due("after it", "the result",
		  probe_command(DEF, "no neighbor 192.0.2.2 bfd strict hold-time"), CMD_SUCCESS);
	flags_answer_due("");
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 8);
	bsp = bfd_made_due("making the session", 0, peer, IP_2);
	config = bfd.at[4][0].config;
	probe_due("at the cancellation", "no configuration", config != NULL, true);
	bfd_call_due("fifth", 4, "event_cancel", config ? &config->t_hold_timer : NULL);
	bfd_applied_due("configuring it", 5, bsp, BFD_DEF_DETECT_MULT, BFD_DEF_MIN_RX,
			BFD_DEF_MIN_TX, false, "");
	probe_due("after it", "no configuration", peer->bfd_config != NULL, true);
	if (peer->bfd_config)
		probe_due("after it", "not manual", peer->bfd_config->manual, true);
	probe_due("after it", "the flag", CHECK_FLAG(peer->flags, PEER_FLAG_BFD_STRICT), 0);
	bfd_unwatch();
	bfd_taken(NULL, peer, NULL);
	flags_kept_to(&kept);
	probe_end_case("flags", "bfd strict hold-time removed without BFD makes BFD");
}

/*
 * bfd check-control-plane-failure: the bit stored before the configuration
 * of the session, which gets it. Its removal on a neighbor without BFD
 * makes the session first.
 */
static void flags_bfd_cbit_cases(void)
{
	struct peer *peer = probe_neighbor(PROBE_EBGP);
	struct flags_kept kept = flags_kept_of(peer);
	struct bfd_session_params *bsp;
	int i;

	probe_call("neighbor 192.0.2.2 bfd check-control-plane-failure");
	bfd_given("192.0.2.2");
	bsp = peer->bfd_config ? peer->bfd_config->session : NULL;
	bfd_watch(peer, NULL);
	probe_due("after it", "the result",
		  probe_command(DEF, "neighbor 192.0.2.2 bfd check-control-plane-failure"),
		  CMD_SUCCESS);
	flags_answer_due("");
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 3);
	bfd_applied_due("configuring it", 0, bsp, BFD_DEF_DETECT_MULT, BFD_DEF_MIN_RX,
			BFD_DEF_MIN_TX, true, "");
	for (i = 0; i < 3; i++)
		probe_due("at a session call", "the bit", bfd.at[i][0].cbit, true);
	bfd_unwatch();
	probe_end_case("flags", "bfd check-control-plane-failure set");

	probe_call("no neighbor 192.0.2.2 bfd check-control-plane-failure");
	bfd_watch(peer, NULL);
	probe_due("after it", "the result",
		  probe_command(DEF, "no neighbor 192.0.2.2 bfd check-control-plane-failure"),
		  CMD_SUCCESS);
	flags_answer_due("");
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 3);
	bfd_applied_due("configuring it", 0, bsp, BFD_DEF_DETECT_MULT, BFD_DEF_MIN_RX,
			BFD_DEF_MIN_TX, false, "");
	for (i = 0; i < 3; i++)
		probe_due("at a session call", "the bit", bfd.at[i][0].cbit, false);
	bfd_unwatch();
	bfd_taken(NULL, peer, NULL);
	flags_kept_to(&kept);
	probe_end_case("flags", "bfd check-control-plane-failure removed");

	kept = flags_kept_of(peer);
	probe_call("no neighbor 192.0.2.2 bfd check-control-plane-failure, without BFD");
	bfd_watch(peer, NULL);
	probe_due("after it", "the result",
		  probe_command(DEF, "no neighbor 192.0.2.2 bfd check-control-plane-failure"),
		  CMD_SUCCESS);
	flags_answer_due("");
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 7);
	bsp = bfd_made_due("making the session", 0, peer, IP_2);
	bfd_applied_due("configuring it", 4, bsp, BFD_DEF_DETECT_MULT, BFD_DEF_MIN_RX,
			BFD_DEF_MIN_TX, false, "");
	probe_due("after it", "no configuration", peer->bfd_config != NULL, true);
	if (peer->bfd_config)
		probe_due("after it", "not manual", peer->bfd_config->manual, true);
	bfd_unwatch();
	bfd_taken(NULL, peer, NULL);
	flags_kept_to(&kept);
	probe_end_case("flags", "bfd check-control-plane-failure removed without BFD makes BFD");
}

/*
 * The hidden form with timers on a neighbor without BFD: the session made
 * with the defaults, then the timers stored, then configured with them.
 */
static void flags_bfd_param_case(void)
{
	struct peer *peer = probe_neighbor(PROBE_EBGP);
	struct flags_kept kept = flags_kept_of(peer);
	struct bfd_session_params *bsp;

	probe_call("neighbor 192.0.2.2 bfd 5 100 200");
	bfd_watch(peer, NULL);
	probe_due("after it", "the result", probe_command(DEF, "neighbor 192.0.2.2 bfd 5 100 200"),
		  CMD_SUCCESS);
	flags_answer_due("");
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 7);
	bsp = bfd_made_due("making the session", 0, peer, IP_2);
	bfd_applied_due("configuring it", 4, bsp, 5, 100, 200, false, "");
	probe_due("after it", "no configuration", peer->bfd_config != NULL, true);
	if (peer->bfd_config)
		probe_due("after it", "not manual", peer->bfd_config->manual, true);
	bfd_unwatch();
	bfd_taken(NULL, peer, NULL);
	flags_kept_to(&kept);
	probe_end_case("flags", "bfd with timers set");
}

#if HAVE_BFDD > 0
/*
 * bfd profile: the name stored, then the configuration of the session
 * with it. The removal: the configuration with no name. The removal on a
 * neighbor without BFD does nothing.
 */
static void flags_bfd_profile_cases(void)
{
	struct peer *peer = probe_neighbor(PROBE_EBGP);
	struct flags_kept kept = flags_kept_of(peer);
	struct bfd_session_params *bsp;

	probe_call("neighbor 192.0.2.2 bfd profile fast");
	bfd_given("192.0.2.2");
	bsp = peer->bfd_config ? peer->bfd_config->session : NULL;
	bfd_watch(peer, NULL);
	probe_due("after it", "the result",
		  probe_command(DEF, "neighbor 192.0.2.2 bfd profile fast"), CMD_SUCCESS);
	flags_answer_due("");
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 3);
	bfd_applied_due("configuring it", 0, bsp, BFD_DEF_DETECT_MULT, BFD_DEF_MIN_RX,
			BFD_DEF_MIN_TX, false, "fast");
	bfd_unwatch();
	probe_end_case("flags", "bfd profile set");

	probe_call("no neighbor 192.0.2.2 bfd profile");
	bfd_watch(peer, NULL);
	probe_due("after it", "the result",
		  probe_command(DEF, "no neighbor 192.0.2.2 bfd profile"), CMD_SUCCESS);
	flags_answer_due("");
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 3);
	bfd_applied_due("configuring it", 0, bsp, BFD_DEF_DETECT_MULT, BFD_DEF_MIN_RX,
			BFD_DEF_MIN_TX, false, "");
	bfd_unwatch();
	bfd_taken(NULL, peer, NULL);
	flags_kept_to(&kept);
	probe_end_case("flags", "bfd profile removed");

	kept = flags_kept_of(peer);
	probe_call("no neighbor 192.0.2.2 bfd profile, without BFD");
	probe_due("after it", "the result",
		  probe_command(DEF, "no neighbor 192.0.2.2 bfd profile"), CMD_SUCCESS);
	flags_answer_due("");
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 0);
	probe_due("after it", "a configuration made", peer->bfd_config != NULL, false);
	bfd_taken(NULL, peer, NULL);
	flags_kept_to(&kept);
	probe_end_case("flags", "bfd profile removed without BFD does nothing");
}
#endif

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
	/* the BFD commands */
	flags_bfd_set_cases();
	flags_bfd_unset_cases();
	flags_bfd_group_cases();
	flags_bfd_strict_cases();
	flags_bfd_strict_group_case();
	flags_bfd_hold_time_cases();
	flags_bfd_cbit_cases();
	flags_bfd_param_case();
#if HAVE_BFDD > 0
	flags_bfd_profile_cases();
#endif
}
