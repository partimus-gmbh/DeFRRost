// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The hold of session actions (bgpd/bgp_session_hold.h): while held, each
 * path that acts on a session because of a configuration call records the
 * action on the peer, and the release gives each peer one action.
 *
 * The fixture, made by its commands: the default instance, AS 65001, with
 * the neighbors 192.0.2.2 (AS 65002) and 192.0.2.3 (AS 65003). No neighbor
 * ever had a session. A case that needs a session which may get a
 * NOTIFICATION sets the state Established and puts Idle back; a case puts
 * back every flag and field it changed.
 *
 * The stand-ins, while a case records (probe_set_running(true)):
 * - bgp_notify_send(connection, code, subcode) and
 *   bgp_notify_send_with_data(connection, code, subcode, data, datalen),
 *   bgp_packet.c: recorded with the data, nothing sent;
 * - _event_add_event(), lib/event.c, for bgp_event(): recorded with the
 *   connection and the event, NOT queued. Other events are queued.
 * Outside a case the functions themselves run. The calls inside bgpd.c of
 * functions of bgpd.c are not seen (bgp_session_reset(),
 * peer_notify_config_change()): what they do is seen where it leaves
 * bgpd.c, as the NOTIFICATION or the BGP_Stop event.
 */

#include <zebra.h>

#include "frrevent.h"
#include "linklist.h"
#include "sockunion.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_session_hold.h"

#include "tests/bgpd/test_bgp_cli_probe.h"
#include "tests/bgpd/test_bgp_cli_process.h"

extern void __wrap_bgp_notify_send(struct peer_connection *connection, uint8_t code,
				   uint8_t sub_code);
extern void __real_bgp_notify_send(struct peer_connection *connection, uint8_t code,
				   uint8_t sub_code);
extern void __wrap_bgp_notify_send_with_data(struct peer_connection *connection, uint8_t code,
					     uint8_t sub_code, uint8_t *data, size_t datalen);
extern void __real_bgp_notify_send_with_data(struct peer_connection *connection, uint8_t code,
					     uint8_t sub_code, uint8_t *data, size_t datalen);
extern void __wrap__event_add_event(const struct xref_eventsched *xref, struct event_loop *m,
				    void (*func)(struct event *), void *arg, int val,
				    struct event **t_ptr);
extern void __real__event_add_event(const struct xref_eventsched *xref, struct event_loop *m,
				    void (*func)(struct event *), void *arg, int val,
				    struct event **t_ptr);

#define KEPT 8

/* One NOTIFICATION or one event of bgp_event(), in the order of the calls. */
struct seen {
	struct peer_connection *connection;
	uint8_t code;
	uint8_t sub_code;
	/* the data of a NOTIFICATION, as a string (the length octet left out) */
	char text[300];
	int event;
};

static struct {
	int sends;
	struct seen send[KEPT];
	int events;
	struct seen event[KEPT];
} seen;

static void seen_reset(void)
{
	memset(&seen, 0, sizeof(seen));
}

static void send_note(struct peer_connection *connection, uint8_t code, uint8_t sub_code,
		      const uint8_t *data, size_t datalen)
{
	struct seen *s;

	probe_note_call_args("bgp_notify_send", connection->peer->bgp, (uintptr_t)connection, code,
			     sub_code, datalen, 0);
	if (seen.sends < KEPT) {
		s = &seen.send[seen.sends];
		s->connection = connection;
		s->code = code;
		s->sub_code = sub_code;
		/* an admin shutdown carries its length first */
		if (data && datalen > 1 && datalen - 1 < sizeof(s->text))
			memcpy(s->text, data + 1, datalen - 1);
	}
	seen.sends++;
}

void __wrap_bgp_notify_send(struct peer_connection *connection, uint8_t code, uint8_t sub_code)
{
	if (!probe_running()) {
		__real_bgp_notify_send(connection, code, sub_code);
		return;
	}
	send_note(connection, code, sub_code, NULL, 0);
}

void __wrap_bgp_notify_send_with_data(struct peer_connection *connection, uint8_t code,
				      uint8_t sub_code, uint8_t *data, size_t datalen)
{
	if (!probe_running()) {
		__real_bgp_notify_send_with_data(connection, code, sub_code, data, datalen);
		return;
	}
	send_note(connection, code, sub_code, data, datalen);
}

void __wrap__event_add_event(const struct xref_eventsched *xref, struct event_loop *m,
			     void (*func)(struct event *), void *arg, int val, struct event **t_ptr)
{
	struct peer_connection *connection = arg;

	if (!probe_running() || func != bgp_event) {
		__real__event_add_event(xref, m, func, arg, val, t_ptr);
		return;
	}
	probe_note_call_args("_event_add_event", connection->peer->bgp, (uintptr_t)func,
			     (uintptr_t)arg, val, 0, 0);
	if (seen.events < KEPT) {
		seen.event[seen.events].connection = connection;
		seen.event[seen.events].event = val;
	}
	seen.events++;
}

static struct bgp *bgp;
static struct peer *peer_a, *peer_b;

/* What a case changes of a peer and puts back. */
struct kept_peer {
	uint64_t flags;
	uint64_t flags_override;
	uint8_t last_reset;
	uint32_t reset_established;
	uint32_t v_start;
	uint32_t connect;
	uint32_t v_connect;
	enum bgp_fsm_status status;
};

static struct kept_peer kept_of(const struct peer *peer)
{
	struct kept_peer kept = {
		.flags = peer->flags,
		.flags_override = peer->flags_override,
		.last_reset = peer->last_reset,
		.reset_established = peer->reset_established,
		.v_start = peer->v_start,
		.connect = peer->connect,
		.v_connect = peer->v_connect,
		.status = peer->connection->status,
	};

	return kept;
}

static void kept_to(struct peer *peer, const struct kept_peer *kept)
{
	peer->flags = kept->flags;
	peer->flags_override = kept->flags_override;
	peer->last_reset = kept->last_reset;
	peer->reset_established = kept->reset_established;
	peer->v_start = kept->v_start;
	peer->connect = kept->connect;
	peer->v_connect = kept->v_connect;
	peer->connection->status = kept->status;
	peer_tx_shutdown_message_unset(peer);
}

/* A case starts: the stand-ins record from here on, with counts at zero. */
static void case_start(const char *call)
{
	probe_call(call);
	seen_reset();
	probe_set_running(true);
}

static void case_end(const char *name)
{
	probe_set_running(false);
	probe_due("at the end", "the hold still open", bgp_session_held(), false);
	probe_end_case("session hold", name);
}

/* Due: nothing sent, no event, at when. */
static void nothing_due(const char *when)
{
	probe_due(when, "the number of NOTIFICATIONs", seen.sends, 0);
	probe_due(when, "the number of events", seen.events, 0);
}

/* Due: NOTIFICATION i went to peer with code, subcode and text. */
static void send_due(const char *when, int i, struct peer *peer, uint8_t sub_code, const char *text)
{
	const struct seen *s = &seen.send[i];

	if (i >= seen.sends || i >= KEPT) {
		probe_due(when, "the NOTIFICATION missing", true, false);
		return;
	}
	probe_due(when, "the session of the NOTIFICATION being another",
		  s->connection != peer->connection, false);
	probe_due(when, "the code", s->code, BGP_NOTIFY_CEASE);
	probe_due(when, "the subcode", s->sub_code, sub_code);
	probe_due(when, "the text being another", strcmp(s->text, text) != 0, false);
}

/* Due: event i is BGP_Stop of peer. */
static void stop_due(const char *when, int i, struct peer *peer)
{
	const struct seen *s = &seen.event[i];

	if (i >= seen.events || i >= KEPT) {
		probe_due(when, "the event missing", true, false);
		return;
	}
	probe_due(when, "the session of the event being another",
		  s->connection != peer->connection, false);
	probe_due(when, "the event", s->event, BGP_Stop);
}

/* Without a hold the admin shutdown acts at once, as it always did. */
static void classic_case(void)
{
	struct kept_peer kept = kept_of(peer_a);

	case_start("a shutdown without a hold");
	peer_a->connection->status = Established;
	peer_tx_shutdown_message_set(peer_a, "now");
	peer_flag_set(peer_a, PEER_FLAG_SHUTDOWN);
	probe_due("after the setter", "the number of NOTIFICATIONs", seen.sends, 1);
	send_due("after the setter", 0, peer_a, BGP_NOTIFY_CEASE_ADMIN_SHUTDOWN, "now");
	probe_due("after the setter", "the number of events", seen.events, 0);
	probe_due("after the setter", "a record", bgp_session_recorded(peer_a), BGP_SESSION_NONE);
	kept_to(peer_a, &kept);
	case_end("without a hold the shutdown acts at once");
}

/* The admin shutdown of a neighbor, held: one Cease with its text at the release. */
static void shutdown_case(void)
{
	struct kept_peer kept = kept_of(peer_a);

	case_start("a shutdown held");
	peer_a->connection->status = Established;
	peer_a->v_start = 8;
	bgp_session_hold();
	probe_due("at the hold", "the hold", bgp_session_held(), true);
	peer_tx_shutdown_message_set(peer_a, "maintenance");
	peer_flag_set(peer_a, PEER_FLAG_SHUTDOWN);
	nothing_due("while held");
	probe_due("while held", "the record", bgp_session_recorded(peer_a), BGP_SESSION_SHUTDOWN);
	probe_due("while held", "the flag", CHECK_FLAG(peer_a->flags, PEER_FLAG_SHUTDOWN),
		  PEER_FLAG_SHUTDOWN);
	bgp_session_release();
	probe_due("after the release", "the number of NOTIFICATIONs", seen.sends, 1);
	send_due("after the release", 0, peer_a, BGP_NOTIFY_CEASE_ADMIN_SHUTDOWN, "maintenance");
	probe_due("after the release", "the number of events", seen.events, 0);
	probe_due("after the release", "the reset cause", peer_a->last_reset,
		  PEER_DOWN_USER_SHUTDOWN);
	probe_due("after the release", "the start timer", peer_a->v_start, BGP_INIT_START_TIMER);
	probe_due("after the release", "the record", bgp_session_recorded(peer_a),
		  BGP_SESSION_NONE);
	kept_to(peer_a, &kept);
	case_end("a held shutdown is one Cease at the release");
}

/* A flag whose action is a reset, held: one Cease "configuration change". */
static void flag_reset_case(void)
{
	struct kept_peer kept = kept_of(peer_a);

	case_start("a flag with a reset held");
	peer_a->connection->status = Established;
	bgp_session_hold();
	peer_flag_set(peer_a, PEER_FLAG_PASSIVE);
	nothing_due("while held");
	probe_due("while held", "the record", bgp_session_recorded(peer_a), BGP_SESSION_RESET);
	bgp_session_release();
	probe_due("after the release", "the number of NOTIFICATIONs", seen.sends, 1);
	send_due("after the release", 0, peer_a, BGP_NOTIFY_CEASE_CONFIG_CHANGE, "");
	probe_due("after the release", "the number of events", seen.events, 0);
	probe_due("after the release", "the reset cause", peer_a->last_reset,
		  PEER_DOWN_PASSIVE_CHANGE);
	kept_to(peer_a, &kept);
	case_end("a held flag reset is one Cease at the release");
}

/* bgp_session_reset() and bgp_session_reset_safe() of a session without a NOTIFICATION. */
static void session_reset_case(bool safe)
{
	struct kept_peer kept = kept_of(peer_b);

	case_start(safe ? "bgp_session_reset_safe() held" : "bgp_session_reset() held");
	bgp_session_hold();
	if (safe)
		bgp_session_reset_safe(peer_b, NULL);
	else
		bgp_session_reset(peer_b);
	nothing_due("while held");
	probe_due("while held", "the record", bgp_session_recorded(peer_b), BGP_SESSION_RESET);
	bgp_session_release();
	probe_due("after the release", "the number of NOTIFICATIONs", seen.sends, 0);
	probe_due("after the release", "the number of events", seen.events, 1);
	stop_due("after the release", 0, peer_b);
	kept_to(peer_b, &kept);
	case_end(safe ? "a held safe reset is one stop at the release"
		      : "a held reset is one stop at the release");
}

/* peer_notify_config_change(): recorded where a NOTIFICATION may go, else nothing. */
static void notify_case(void)
{
	struct kept_peer kept_a = kept_of(peer_a);
	struct kept_peer kept_b = kept_of(peer_b);

	case_start("peer_notify_config_change() held");
	peer_a->connection->status = Established;
	bgp_session_hold();
	probe_due("while held", "the answer for a session in Established",
		  peer_notify_config_change(peer_a->connection), true);
	probe_due("while held", "the answer for a session in Idle",
		  peer_notify_config_change(peer_b->connection), false);
	nothing_due("while held");
	probe_due("while held", "the record of Established", bgp_session_recorded(peer_a),
		  BGP_SESSION_RESET);
	probe_due("while held", "the record of Idle", bgp_session_recorded(peer_b),
		  BGP_SESSION_NONE);
	bgp_session_release();
	probe_due("after the release", "the number of NOTIFICATIONs", seen.sends, 1);
	send_due("after the release", 0, peer_a, BGP_NOTIFY_CEASE_CONFIG_CHANGE, "");
	probe_due("after the release", "the number of events", seen.events, 0);
	kept_to(peer_a, &kept_a);
	kept_to(peer_b, &kept_b);
	case_end("a held notification is sent at the release, none where none may go");
}

/* The end of an admin shutdown, held: one start at the release. */
static void start_case(void)
{
	struct kept_peer kept = kept_of(peer_b);

	case_start("the end of a shutdown held");
	/* the flag without its action: the case is about the end */
	SET_FLAG(peer_b->flags, PEER_FLAG_SHUTDOWN);
	peer_b->v_start = 8;
	bgp_session_hold();
	peer_flag_unset(peer_b, PEER_FLAG_SHUTDOWN);
	nothing_due("while held");
	probe_due("while held", "the record", bgp_session_recorded(peer_b), BGP_SESSION_START);
	probe_due("while held", "the start timer", peer_b->v_start, 8);
	bgp_session_release();
	probe_due("after the release", "the number of NOTIFICATIONs", seen.sends, 0);
	probe_due("after the release", "the number of events", seen.events, 1);
	stop_due("after the release", 0, peer_b);
	probe_due("after the release", "the start timer", peer_b->v_start, BGP_INIT_START_TIMER);
	kept_to(peer_b, &kept);
	case_end("a held end of a shutdown is one start at the release");
}

/* The restart of a session that a new connect timer asks for, held: a start. */
static void connect_retry_case(void)
{
	struct kept_peer kept = kept_of(peer_b);

	case_start("a connect timer held");
	bgp_session_hold();
	peer_timers_connect_set(peer_b, 10);
	nothing_due("while held");
	probe_due("while held", "the record", bgp_session_recorded(peer_b), BGP_SESSION_START);
	bgp_session_release();
	probe_due("after the release", "the number of events", seen.events, 1);
	stop_due("after the release", 0, peer_b);
	kept_to(peer_b, &kept);
	case_end("a held connect timer is one start at the release");
}

/* The shutdown of the instance, held: per peer one Cease with the text or one stop. */
static void instance_shutdown_case(bool notify)
{
	struct kept_peer kept_a = kept_of(peer_a);
	struct kept_peer kept_b = kept_of(peer_b);
	uint64_t flags = bgp->flags;

	case_start(notify ? "bgp shutdown message bye, held"
			  : "bgp shutdown without notification, held");
	peer_a->connection->status = Established;
	bgp_session_hold();
	bgp_shutdown_enable(bgp, "bye", notify);
	nothing_due("while held");
	probe_due("while held", "the record of Established", bgp_session_recorded(peer_a),
		  BGP_SESSION_SHUTDOWN);
	probe_due("while held", "the record of Idle", bgp_session_recorded(peer_b),
		  BGP_SESSION_SHUTDOWN);
	probe_due("while held", "the shutdown of the instance",
		  CHECK_FLAG(bgp->flags, BGP_FLAG_SHUTDOWN), BGP_FLAG_SHUTDOWN);
	bgp_session_release();
	if (notify) {
		probe_due("after the release", "the number of NOTIFICATIONs", seen.sends, 1);
		send_due("after the release", 0, peer_a, BGP_NOTIFY_CEASE_ADMIN_SHUTDOWN, "bye");
		probe_due("after the release", "the number of events", seen.events, 1);
		stop_due("after the release", 0, peer_b);
	} else {
		probe_due("after the release", "the number of NOTIFICATIONs", seen.sends, 0);
		probe_due("after the release", "the number of events", seen.events, 2);
		stop_due("after the release", 0, peer_a);
		stop_due("after the release", 1, peer_b);
	}
	probe_due("after the release", "the reset cause", peer_b->last_reset,
		  PEER_DOWN_USER_SHUTDOWN);
	bgp->flags = flags;
	kept_to(peer_a, &kept_a);
	kept_to(peer_b, &kept_b);
	case_end(notify ? "a held instance shutdown is one Cease or stop per peer"
			: "a held silent instance shutdown is one stop per peer");
}

/* A reset and a shutdown of one peer: the shutdown wins, one Cease. */
static void two_case(void)
{
	struct kept_peer kept = kept_of(peer_a);

	case_start("a reset and a shutdown held");
	peer_a->connection->status = Established;
	bgp_session_hold();
	peer_flag_set(peer_a, PEER_FLAG_PASSIVE);
	peer_tx_shutdown_message_set(peer_a, "maintenance");
	peer_flag_set(peer_a, PEER_FLAG_SHUTDOWN);
	nothing_due("while held");
	probe_due("while held", "the record", bgp_session_recorded(peer_a), BGP_SESSION_SHUTDOWN);
	bgp_session_release();
	probe_due("after the release", "the number of NOTIFICATIONs", seen.sends, 1);
	send_due("after the release", 0, peer_a, BGP_NOTIFY_CEASE_ADMIN_SHUTDOWN, "maintenance");
	probe_due("after the release", "the number of events", seen.events, 0);
	kept_to(peer_a, &kept);
	case_end("the higher action wins, one Cease");
}

/* A plan before the setters: its text and its reason are the ones that count. */
static void plan_case(void)
{
	struct kept_peer kept = kept_of(peer_a);

	case_start("a planned shutdown and a setter's text");
	peer_a->connection->status = Established;
	bgp_session_hold();
	bgp_session_plan(peer_a, BGP_SESSION_SHUTDOWN, PEER_DOWN_NONE, "planned");
	peer_tx_shutdown_message_set(peer_a, "setter");
	peer_flag_set(peer_a, PEER_FLAG_SHUTDOWN);
	nothing_due("while held");
	bgp_session_release();
	probe_due("after the release", "the number of NOTIFICATIONs", seen.sends, 1);
	send_due("after the release", 0, peer_a, BGP_NOTIFY_CEASE_ADMIN_SHUTDOWN, "planned");
	kept_to(peer_a, &kept);
	case_end("the plan's text");

	case_start("a planned reset and a setter's reset");
	peer_a->connection->status = Established;
	bgp_session_hold();
	bgp_session_plan(peer_a, BGP_SESSION_RESET, PEER_DOWN_REMOTE_AS_CHANGE, NULL);
	peer_flag_set(peer_a, PEER_FLAG_PASSIVE);
	nothing_due("while held");
	bgp_session_release();
	probe_due("after the release", "the number of NOTIFICATIONs", seen.sends, 1);
	send_due("after the release", 0, peer_a, BGP_NOTIFY_CEASE_CONFIG_CHANGE, "");
	probe_due("after the release", "the reset cause", peer_a->last_reset,
		  PEER_DOWN_REMOTE_AS_CHANGE);
	kept_to(peer_a, &kept);
	case_end("the plan's reason");

	case_start("a planned reset and a setter's shutdown");
	peer_a->connection->status = Established;
	bgp_session_hold();
	bgp_session_plan(peer_a, BGP_SESSION_RESET, PEER_DOWN_REMOTE_AS_CHANGE, NULL);
	peer_flag_set(peer_a, PEER_FLAG_SHUTDOWN);
	bgp_session_release();
	probe_due("after the release", "the number of NOTIFICATIONs", seen.sends, 1);
	send_due("after the release", 0, peer_a, BGP_NOTIFY_CEASE_ADMIN_SHUTDOWN, "");
	kept_to(peer_a, &kept);
	case_end("a setter beyond the plan is carried out");
}

static void empty_case(void)
{
	case_start("a release with nothing recorded");
	bgp_session_hold();
	bgp_session_release();
	nothing_due("after the release");
	case_end("nothing recorded, nothing done");
}

/* A peer deleted while held: its deletion acted, the release does nothing for it. */
static void deleted_case(void)
{
	union sockunion su;
	struct peer *peer;

	assert(probe_setup("router bgp 65001", "neighbor 192.0.2.9 remote-as 65009") ==
	       CMD_SUCCESS);
	assert(str2sockunion("192.0.2.9", &su) == 0);
	peer = peer_lookup(bgp, &su);
	assert(peer);

	case_start("a peer deleted while held");
	bgp_session_hold();
	bgp_session_reset(peer);
	probe_due("while held", "the record", bgp_session_recorded(peer), BGP_SESSION_RESET);
	probe_set_running(false);
	assert(probe_setup("router bgp 65001", "no neighbor 192.0.2.9") == CMD_SUCCESS);
	probe_due("after the deletion", "the peer still found", peer_lookup(bgp, &su) != NULL,
		  false);
	seen_reset();
	probe_set_running(true);
	bgp_session_release();
	nothing_due("after the release");
	case_end("a peer deleted while held gets nothing");
}

/* Holds nest: the inner release does nothing, the outer one acts. */
static void nested_case(void)
{
	struct kept_peer kept = kept_of(peer_b);

	case_start("two holds, one inside the other");
	bgp_session_hold();
	bgp_session_hold();
	bgp_session_reset(peer_b);
	bgp_session_release();
	nothing_due("after the inner release");
	probe_due("after the inner release", "the hold", bgp_session_held(), true);
	probe_due("after the inner release", "the record", bgp_session_recorded(peer_b),
		  BGP_SESSION_RESET);
	bgp_session_release();
	probe_due("after the outer release", "the number of events", seen.events, 1);
	stop_due("after the outer release", 0, peer_b);
	kept_to(peer_b, &kept);
	case_end("nested holds act at the outer release");

	case_start("two holds, one after the other");
	bgp_session_hold();
	bgp_session_reset(peer_b);
	bgp_session_release();
	probe_due("after the first release", "the number of events", seen.events, 1);
	bgp_session_hold();
	bgp_session_reset(peer_b);
	/* the event of the first release is counted, the held reset adds none */
	probe_due("while held again", "the number of events", seen.events, 1);
	bgp_session_release();
	probe_due("after the second release", "the number of events", seen.events, 2);
	stop_due("after the second release", 1, peer_b);
	kept_to(peer_b, &kept);
	case_end("each hold acts at its own release");
}

/* The scope form: the release runs when the function returns. */
static int scoped_reset(struct peer *peer)
{
	bgp_session_hold_scope();

	bgp_session_reset(peer);
	if (bgp_session_held())
		return 1;
	return 0;
}

static void scope_case(void)
{
	struct kept_peer kept = kept_of(peer_b);

	case_start("a hold for the scope of a function");
	probe_due("at the return", "the answer", scoped_reset(peer_b), 1);
	probe_due("after the return", "the hold", bgp_session_held(), false);
	probe_due("after the return", "the number of events", seen.events, 1);
	stop_due("after the return", 0, peer_b);
	kept_to(peer_b, &kept);
	case_end("a scoped hold is released on return");
}

static struct peer *lookup(const char *address)
{
	union sockunion su;

	assert(str2sockunion(address, &su) == 0);
	return peer_lookup(bgp, &su);
}

int main(void)
{
	static const char *const lines[] = {
		"neighbor 192.0.2.2 remote-as 65002",
		"neighbor 192.0.2.3 remote-as 65003",
	};
	size_t i;

	cli_process_startup();
	assert(probe_setup(NULL, "router bgp 65001") == CMD_SUCCESS);
	for (i = 0; i < array_size(lines); i++)
		assert(probe_setup("router bgp 65001", lines[i]) == CMD_SUCCESS);
	bgp = bgp_get_default();
	assert(bgp);
	peer_a = lookup("192.0.2.2");
	peer_b = lookup("192.0.2.3");
	assert(peer_a && peer_b);
	assert(peer_a->connection->status == Idle && peer_b->connection->status == Idle);

	classic_case();
	shutdown_case();
	flag_reset_case();
	session_reset_case(false);
	session_reset_case(true);
	notify_case();
	start_case();
	connect_retry_case();
	instance_shutdown_case(true);
	instance_shutdown_case(false);
	two_case();
	plan_case();
	empty_case();
	deleted_case();
	nested_case();
	scope_case();

	cli_process_shutdown();
	return probe_failed();
}
