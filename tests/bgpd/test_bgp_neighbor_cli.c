// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What the neighbor and peer-group commands call out to, observed through
 * the classic CLI: every command line is parsed and run by
 * cmd_execute_command() in a session that entered the instance, as a vty
 * session does it. Nothing here names a handler or a function behind one,
 * so the program is the same before and after the code behind a command
 * moves.
 *
 * test_bgp_neighbor_cli.h says what the fixture is, what each stand-in
 * records and answers, and what the stand-ins can and cannot see. The
 * frame's own cases here show the fixture and the stand-ins: each stand-in
 * asked directly, a flag of one neighbor and of the group (whose session
 * reset is seen as its BGP_Stop event, not as a call of
 * peer_notify_config_change() or bgp_session_reset(), which are inside
 * bgpd.c there), and the refusal for the dynamic neighbor. The case files
 * of the groups of commands add theirs (test_bgp_neighbor_cli_<group>.c).
 */

#include <zebra.h>

#include "command.h"
#include "frrevent.h"
#include "linklist.h"
#include "printfrr.h"
#include "sockunion.h"
#include "vty.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_open.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_zebra.h"

#include "tests/bgpd/test_bgp_cli_process.h"
#include "tests/bgpd/test_bgp_neighbor_cli.h"

static struct peer *neighbors[PROBE_NEIGHBORS];
static struct peer_group *group;

struct peer *probe_neighbor(enum probe_neighbor which)
{
	return neighbors[which];
}

struct peer_group *probe_group(void)
{
	return group;
}

/* The counts of the stand-ins of this file during the last command. */
static struct {
	int capability_sends;
	int radv_initiations;
	int radv_terminations;
	int notifications;
	int unconfig_notifications;
	int session_resets;
	int notify_sends;
	int event_adds;
} calls;

/* What every peer_notify_config_change() answers. */
static bool notified;

/* The events of the last command. */
static struct probe_event_add event_adds[PROBE_CALLS_KEPT];

static void counts_reset(void)
{
	memset(&calls, 0, sizeof(calls));
}

void __wrap_bgp_capability_send(struct peer_connection *connection, afi_t afi, safi_t safi,
				int capability_code, int action)
{
	if (!probe_running()) {
		__real_bgp_capability_send(connection, afi, safi, capability_code, action);
		return;
	}
	calls.capability_sends++;
	probe_note_call_args("bgp_capability_send", connection->peer->bgp, (uintptr_t)connection,
			     afi, safi, capability_code, action);
}

void __wrap_bgp_zebra_initiate_radv(struct bgp *bgp, struct peer *peer)
{
	if (!probe_running()) {
		__real_bgp_zebra_initiate_radv(bgp, peer);
		return;
	}
	calls.radv_initiations++;
	probe_note_call_args("bgp_zebra_initiate_radv", bgp, (uintptr_t)peer, 0, 0, 0, 0);
}

void __wrap_bgp_zebra_terminate_radv(struct bgp *bgp, struct peer *peer)
{
	if (!probe_running()) {
		__real_bgp_zebra_terminate_radv(bgp, peer);
		return;
	}
	calls.radv_terminations++;
	probe_note_call_args("bgp_zebra_terminate_radv", bgp, (uintptr_t)peer, 0, 0, 0, 0);
}

bool __wrap_peer_notify_config_change(struct peer_connection *connection)
{
	if (!probe_running())
		return __real_peer_notify_config_change(connection);
	calls.notifications++;
	probe_note_call_args("peer_notify_config_change", connection->peer->bgp,
			     (uintptr_t)connection, 0, 0, 0, 0);
	return notified;
}

void __wrap_peer_notify_unconfig(struct peer_connection *connection)
{
	if (!probe_running()) {
		__real_peer_notify_unconfig(connection);
		return;
	}
	calls.unconfig_notifications++;
	probe_note_call_args("peer_notify_unconfig", connection->peer->bgp, (uintptr_t)connection,
			     0, 0, 0, 0);
}

void __wrap_bgp_session_reset(struct peer *peer)
{
	if (!probe_running()) {
		__real_bgp_session_reset(peer);
		return;
	}
	calls.session_resets++;
	probe_note_call_args("bgp_session_reset", peer->bgp, (uintptr_t)peer, 0, 0, 0, 0);
}

void __wrap_bgp_notify_send(struct peer_connection *connection, uint8_t code, uint8_t sub_code)
{
	if (!probe_running()) {
		__real_bgp_notify_send(connection, code, sub_code);
		return;
	}
	calls.notify_sends++;
	probe_note_call_args("bgp_notify_send", connection->peer->bgp, (uintptr_t)connection, code,
			     sub_code, 0, 0);
}

void __wrap_bgp_notify_send_with_data(struct peer_connection *connection, uint8_t code,
				      uint8_t sub_code, uint8_t *data, size_t datalen)
{
	if (!probe_running()) {
		__real_bgp_notify_send_with_data(connection, code, sub_code, data, datalen);
		return;
	}
	calls.notify_sends++;
	probe_note_call_args("bgp_notify_send_with_data", connection->peer->bgp,
			     (uintptr_t)connection, code, sub_code, (uintptr_t)data, datalen);
}

void __wrap__event_add_event(const struct xref_eventsched *xref, struct event_loop *m,
			     void (*func)(struct event *), void *arg, int val, struct event **t_ptr)
{
	struct bgp *bgp = NULL;

	if (probe_running()) {
		if (func == bgp_event)
			bgp = ((struct peer_connection *)arg)->peer->bgp;
		if (calls.event_adds < PROBE_CALLS_KEPT)
			event_adds[calls.event_adds] = (struct probe_event_add){ func, arg, val };
		calls.event_adds++;
		probe_note_call_args("_event_add_event", bgp, (uintptr_t)xref, (uintptr_t)m,
				     (uintptr_t)func, (uintptr_t)arg, val);
	}
	__real__event_add_event(xref, m, func, arg, val, t_ptr);
}

int probe_capability_sends(void)
{
	return calls.capability_sends;
}

int probe_radv_initiations(void)
{
	return calls.radv_initiations;
}

int probe_radv_terminations(void)
{
	return calls.radv_terminations;
}

int probe_notifications(void)
{
	return calls.notifications;
}

int probe_unconfig_notifications(void)
{
	return calls.unconfig_notifications;
}

int probe_session_resets(void)
{
	return calls.session_resets;
}

int probe_notify_sends(void)
{
	return calls.notify_sends;
}

int probe_event_adds(void)
{
	return calls.event_adds;
}

void probe_notification_answers(bool answer)
{
	notified = answer;
}

const struct probe_event_add *probe_event_add(int i)
{
	return i >= 0 && i < calls.event_adds && i < PROBE_CALLS_KEPT ? &event_adds[i] : NULL;
}

/* What a case changes of a peer and puts back. */
struct kept_peer {
	uint64_t flags;
	uint64_t flags_override;
	uint8_t last_reset;
	uint32_t reset_established;
};

static struct kept_peer kept_of(const struct peer *peer)
{
	struct kept_peer kept = {
		.flags = peer->flags,
		.flags_override = peer->flags_override,
		.last_reset = peer->last_reset,
		.reset_established = peer->reset_established,
	};

	return kept;
}

static void kept_to(struct peer *peer, const struct kept_peer *kept)
{
	peer->flags = kept->flags;
	peer->flags_override = kept->flags_override;
	peer->last_reset = kept->last_reset;
	peer->reset_established = kept->reset_established;
}

/* Record i of the log is of callee, for the instance bgp, with a0 first. */
static void logged_due(const char *when, int i, const char *callee, struct bgp *bgp, uintptr_t a0)
{
	const struct probe_logged *record = probe_logged(i);

	probe_due(when, "the record missing", record == NULL, false);
	if (!record)
		return;
	probe_due(when, "another function", strcmp(record->callee, callee) != 0, false);
	/* the arguments of a record are those of its own function */
	if (strcmp(record->callee, callee) != 0)
		return;
	probe_due(when, "another instance", record->bgp != bgp, false);
	probe_due(when, "another first argument", record->arg[0] != a0, false);
}

/*
 * Each stand-in of this file asked directly: what it answers, its count
 * and its record in the log. The calls of the log are counted on from the
 * last command, so each record is read at the count taken before the call.
 */
static void frame_asked_case(struct bgp *bgp)
{
	struct peer *peer = neighbors[PROBE_EBGP];
	struct peer_connection *connection = peer->connection;
	const struct probe_event_add *event;
	const struct probe_logged *record;
	uint8_t data[1] = { 0 };
	int at;

	probe_call("the stand-ins asked directly");
	counts_reset();
	probe_set_running(true);

	probe_notification_answers(true);
	at = probe_calls_total();
	probe_due("a notification told to answer true", "the answer",
		  __wrap_peer_notify_config_change(connection), true);
	logged_due("a notification told to answer true", at, "peer_notify_config_change", bgp,
		   (uintptr_t)connection);
	probe_notification_answers(false);
	at = probe_calls_total();
	probe_due("a notification told to answer false", "the answer",
		  __wrap_peer_notify_config_change(connection), false);
	logged_due("a notification told to answer false", at, "peer_notify_config_change", bgp,
		   (uintptr_t)connection);
	probe_due("after both", "the number of notifications", probe_notifications(), 2);

	at = probe_calls_total();
	__wrap_bgp_capability_send(connection, AFI_IP, SAFI_UNICAST, CAPABILITY_CODE_ENHE,
				   CAPABILITY_ACTION_SET);
	logged_due("a capability", at, "bgp_capability_send", bgp, (uintptr_t)connection);
	probe_due("a capability", "the number of capabilities", probe_capability_sends(), 1);

	at = probe_calls_total();
	__wrap_bgp_zebra_initiate_radv(bgp, peer);
	logged_due("the start of router advertisements", at, "bgp_zebra_initiate_radv", bgp,
		   (uintptr_t)peer);
	at = probe_calls_total();
	__wrap_bgp_zebra_terminate_radv(bgp, peer);
	logged_due("the end of router advertisements", at, "bgp_zebra_terminate_radv", bgp,
		   (uintptr_t)peer);
	probe_due("router advertisements", "the number of starts", probe_radv_initiations(), 1);
	probe_due("router advertisements", "the number of ends", probe_radv_terminations(), 1);

	at = probe_calls_total();
	__wrap_peer_notify_unconfig(connection);
	logged_due("a notification of the removal", at, "peer_notify_unconfig", bgp,
		   (uintptr_t)connection);
	at = probe_calls_total();
	__wrap_bgp_session_reset(peer);
	logged_due("a session reset", at, "bgp_session_reset", bgp, (uintptr_t)peer);
	at = probe_calls_total();
	__wrap_bgp_notify_send(connection, BGP_NOTIFY_CEASE, BGP_NOTIFY_CEASE_CONFIG_CHANGE);
	logged_due("a notification sent", at, "bgp_notify_send", bgp, (uintptr_t)connection);
	at = probe_calls_total();
	__wrap_bgp_notify_send_with_data(connection, BGP_NOTIFY_CEASE,
					 BGP_NOTIFY_CEASE_ADMIN_SHUTDOWN, data, sizeof(data));
	logged_due("a notification sent with data", at, "bgp_notify_send_with_data", bgp,
		   (uintptr_t)connection);
	probe_due("after them", "the number of notifications of the removal",
		  probe_unconfig_notifications(), 1);
	probe_due("after them", "the number of session resets", probe_session_resets(), 1);
	probe_due("after them", "the number of notifications sent", probe_notify_sends(), 2);
	/* no session of the fixture went anywhere */
	probe_due("after them", "the state of the session", connection->status, Idle);

	/* the event is queued for real: nothing runs the queue */
	at = probe_calls_total();
	event_add_event(bm->master, bgp_event, connection, BGP_Stop, NULL);
	probe_due("an event", "the number of events", probe_event_adds(), 1);
	event = probe_event_add(0);
	probe_due("an event", "the record missing", event == NULL, false);
	if (event) {
		probe_due("an event", "another function", event->func != bgp_event, false);
		probe_due("an event", "another argument", event->arg != connection, false);
		probe_due("an event", "another value", event->val, BGP_Stop);
	}
	probe_due("an event", "a record beyond the events", probe_event_add(1) != NULL, false);
	/* the log keeps xref and the loop first: the function and the session follow */
	record = probe_logged(at);
	probe_due("an event in the log", "the record missing", record == NULL, false);
	if (record) {
		probe_due("an event in the log", "another function",
			  strcmp(record->callee, "_event_add_event") != 0, false);
		if (!strcmp(record->callee, "_event_add_event")) {
			probe_due("an event in the log", "another instance", record->bgp != bgp,
				  false);
			probe_due("an event in the log", "another loop",
				  record->arg[1] != (uintptr_t)bm->master, false);
			probe_due("an event in the log", "another function",
				  record->arg[2] != (uintptr_t)bgp_event, false);
			probe_due("an event in the log", "another session",
				  record->arg[3] != (uintptr_t)connection, false);
			probe_due("an event in the log", "another value", record->arg[4], BGP_Stop);
		}
	}

	probe_set_running(false);
	counts_reset();
	probe_end_case("the frame", "the stand-ins asked directly");
}

/*
 * A flag whose action is a reset, on the external neighbor: the flag, the
 * reset cause of a peer that never had a session, and its session reset
 * as the BGP_Stop event of its connection. The notification and the
 * reset are calls inside bgpd.c, which their stand-ins do not see.
 */
static void frame_flag_case(void)
{
	struct peer *peer = neighbors[PROBE_EBGP];
	struct kept_peer kept = kept_of(peer);
	const struct probe_event_add *event;

	probe_call("neighbor 192.0.2.2 passive");
	UNSET_FLAG(peer->flags, PEER_FLAG_PASSIVE);
	probe_due("after it", "the result",
		  probe_command("router bgp 65001", "neighbor 192.0.2.2 passive"), CMD_SUCCESS);
	probe_due("after it", "the flag", CHECK_FLAG(peer->flags, PEER_FLAG_PASSIVE),
		  PEER_FLAG_PASSIVE);
	probe_due("after it", "the reset cause", peer->last_reset, PEER_DOWN_PASSIVE_CHANGE);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 1);
	probe_due("after it", "the number of notifications seen", probe_notifications(), 0);
	probe_due("after it", "the number of session resets seen", probe_session_resets(), 0);
	probe_due("after it", "the number of events", probe_event_adds(), 1);
	event = probe_event_add(0);
	probe_due("at the event", "the record missing", event == NULL, false);
	if (event) {
		probe_due("at the event", "another function", event->func != bgp_event, false);
		probe_due("at the event", "another session", event->arg != peer->connection, false);
		probe_due("at the event", "another event", event->val, BGP_Stop);
	}
	probe_due("after it", "what the command printed being another",
		  strcmp(probe_answer(), "") != 0, false);
	kept_to(peer, &kept);
	probe_end_case("the frame", "a flag of one neighbor");
}

/* The same flag on the group: every member, the dynamic neighbor last. */
static void frame_group_case(void)
{
	struct peer *conf = group->conf;
	struct peer *members[2] = { neighbors[PROBE_MEMBER], neighbors[PROBE_DYNAMIC] };
	struct kept_peer kept_conf = kept_of(conf);
	struct kept_peer kept[2] = { kept_of(members[0]), kept_of(members[1]) };
	const struct probe_event_add *event;
	int i;

	probe_call("neighbor PG passive");
	probe_due("before it", "the flag of the group", CHECK_FLAG(conf->flags, PEER_FLAG_PASSIVE),
		  0);
	probe_due("after it", "the result",
		  probe_command("router bgp 65001", "neighbor PG passive"), CMD_SUCCESS);
	probe_due("after it", "the flag of the group", CHECK_FLAG(conf->flags, PEER_FLAG_PASSIVE),
		  PEER_FLAG_PASSIVE);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 2);
	probe_due("after it", "the number of events", probe_event_adds(), 2);
	for (i = 0; i < 2; i++) {
		probe_due("after it", "the flag of a member",
			  CHECK_FLAG(members[i]->flags, PEER_FLAG_PASSIVE), PEER_FLAG_PASSIVE);
		probe_due("after it", "the reset cause of a member", members[i]->last_reset,
			  PEER_DOWN_PASSIVE_CHANGE);
		event = probe_event_add(i);
		probe_due("at an event", "the record missing", event == NULL, false);
		if (!event)
			continue;
		probe_due("at an event", "another function", event->func != bgp_event, false);
		probe_due("at an event", "another member or order",
			  event->arg != members[i]->connection, false);
		probe_due("at an event", "another event", event->val, BGP_Stop);
	}
	kept_to(conf, &kept_conf);
	for (i = 0; i < 2; i++)
		kept_to(members[i], &kept[i]);
	probe_end_case("the frame", "a flag of the group");
}

/* The dynamic neighbor is refused by the lookup of the command. */
static void frame_dynamic_case(void)
{
	struct peer *peer = neighbors[PROBE_DYNAMIC];
	struct kept_peer kept = kept_of(peer);

	probe_call("neighbor 192.0.2.130 passive");
	probe_due("after it", "the result",
		  probe_command("router bgp 65001", "neighbor 192.0.2.130 passive"),
		  CMD_WARNING_CONFIG_FAILED);
	probe_due("after it", "what the command printed being another",
		  strcmp(probe_answer(), "% Operation not allowed on a dynamic neighbor\n") != 0,
		  false);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 0);
	probe_due("after it", "the flags", peer->flags, kept.flags);
	kept_to(peer, &kept);
	probe_end_case("the frame", "the dynamic neighbor");
}

/* The instances, the group and the neighbors, made by their commands. */
static void configure(void)
{
	static const char *const lines[] = {
		"router bgp 65001",
		"neighbor 192.0.2.2 remote-as 65002",
		"neighbor 192.0.2.4 remote-as 65001",
		"neighbor PG peer-group",
		"neighbor PG remote-as 65003",
		"neighbor 192.0.2.3 peer-group PG",
		"neighbor r1-eth0 interface remote-as external",
		"bgp listen range 192.0.2.128/25 peer-group PG",
		"router bgp 65001 vrf RED",
		"neighbor 192.0.2.6 remote-as 65002",
	};
	struct vty *vty = vty_new();
	size_t i;

	vty->type = VTY_TERM;
	vty->node = CONFIG_NODE;
	for (i = 0; i < array_size(lines); i++) {
		if (probe_execute(vty, lines[i]) == CMD_SUCCESS)
			continue;
		printf("%s: no success\n", lines[i]);
		exit(2);
	}
	vty_close(vty);
}

static struct peer *lookup(struct bgp *bgp, const char *address)
{
	union sockunion su;

	assert(str2sockunion(address, &su) == 0);
	return peer_lookup(bgp, &su);
}

int main(void)
{
	struct bgp *bgp, *red;
	union sockunion su;
	size_t i;

	cli_process_startup();
	probe_on_command = counts_reset;
	configure();

	bgp = bgp_get_default();
	red = bgp_lookup_by_name("RED");
	assert(bgp && red && bgp != red);
	group = peer_group_lookup(bgp, "PG");
	assert(group);

	/* the dynamic neighbor, as the acceptance of a connection makes it */
	assert(str2sockunion("192.0.2.130", &su) == 0);
	neighbors[PROBE_DYNAMIC] = peer_lookup_dynamic_neighbor(bgp, &su);

	neighbors[PROBE_EBGP] = lookup(bgp, "192.0.2.2");
	neighbors[PROBE_IBGP] = lookup(bgp, "192.0.2.4");
	neighbors[PROBE_MEMBER] = lookup(bgp, "192.0.2.3");
	neighbors[PROBE_INTERFACE] = peer_lookup_by_conf_if(bgp, "r1-eth0");
	neighbors[PROBE_RED] = lookup(red, "192.0.2.6");
	for (i = 0; i < PROBE_NEIGHBORS; i++)
		assert(neighbors[i]);
	assert(peer_dynamic_neighbor(neighbors[PROBE_DYNAMIC]));
	assert(lookup(bgp, "192.0.2.130") == neighbors[PROBE_DYNAMIC]);
	assert(neighbors[PROBE_EBGP]->sort == BGP_PEER_EBGP);
	assert(neighbors[PROBE_IBGP]->sort == BGP_PEER_IBGP);
	assert(neighbors[PROBE_INTERFACE]->conf_if && !neighbors[PROBE_INTERFACE]->ifp);
	assert(listcount(bgp->peer) == 5 && listcount(red->peer) == 1);
	/* the members of the group in the order of its list */
	assert(listcount(group->peer) == 2);
	assert(listgetdata(listhead(group->peer)) == neighbors[PROBE_MEMBER]);
	assert(listgetdata(listtail(group->peer)) == neighbors[PROBE_DYNAMIC]);
	for (i = 0; i < PROBE_NEIGHBORS; i++)
		assert(neighbors[i]->connection->status == Idle);

	frame_asked_case(bgp);
	frame_flag_case();
	frame_group_case();
	frame_dynamic_case();

	/* the cases of the groups of commands, each in a file of its own */
	neighbor_cli_cases_flags(bgp, red);
	neighbor_cli_cases_transport(bgp, red);
	neighbor_cli_cases_lifecycle(bgp, red);
	neighbor_cli_cases_graceful(bgp, red);

	cli_process_shutdown();
	return probe_failed();
}
