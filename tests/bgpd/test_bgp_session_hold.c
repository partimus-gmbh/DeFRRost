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
 * back every flag and field it changed. A case with an incoming connection
 * makes its peer as bgp_accept() does (incoming_make()) and deletes what
 * is left of it at its end. Sessions held in OpenSent or OpenConfirm, two
 * connections of one neighbor and their collision cannot be driven in a
 * topotest with a classic router at the other end: they are driven here.
 *
 * The stand-ins, while a case records (probe_set_running(true)):
 * - bgp_notify_send(connection, code, subcode) and
 *   bgp_notify_send_with_data(connection, code, subcode, data, datalen),
 *   bgp_packet.c: recorded with the data, nothing sent; the reset cause
 *   of the Cease the release sends is written as bgp_notify_send_internal()
 *   writes it, so a case sees what the release leaves after its send;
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
#include "bgpd/bgp_cfg.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_neighbor_cfg.h"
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

/*
 * The reset cause bgp_notify_send_internal() writes for the Ceases the
 * release sends (bgp_cease_to_reset_cause[], bgp_packet.c).
 */
static void send_cause_write(struct peer *peer, uint8_t code, uint8_t sub_code)
{
	if (code != BGP_NOTIFY_CEASE)
		return;
	if (sub_code == BGP_NOTIFY_CEASE_ADMIN_SHUTDOWN)
		peer_set_last_reset(peer, PEER_DOWN_USER_SHUTDOWN);
	else if (sub_code == BGP_NOTIFY_CEASE_CONFIG_CHANGE)
		peer_set_last_reset(peer, PEER_DOWN_CEASE_CONFIG_CHANGE);
	else if (sub_code == BGP_NOTIFY_CEASE_PEER_UNCONFIG)
		peer_set_last_reset(peer, PEER_DOWN_CEASE_PEER_UNCONFIG);
}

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
	send_cause_write(connection->peer, code, sub_code);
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
	uint8_t down_last_reset;
	uint32_t reset_established;
	uint32_t established;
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
		.down_last_reset = peer->down_last_reset,
		.reset_established = peer->reset_established,
		.established = peer->established,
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
	peer->down_last_reset = kept->down_last_reset;
	peer->reset_established = kept->reset_established;
	peer->established = kept->established;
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

/*
 * Due: NOTIFICATION i went to connection (compared, not read: its peer may
 * be deleted) with code, subcode and text.
 */
static void send_on_due(const char *when, int i, const struct peer_connection *connection,
			uint8_t sub_code, const char *text)
{
	const struct seen *s = &seen.send[i];

	if (i >= seen.sends || i >= KEPT) {
		probe_due(when, "the NOTIFICATION missing", true, false);
		return;
	}
	probe_due(when, "the session of the NOTIFICATION being another",
		  s->connection != connection, false);
	probe_due(when, "the code", s->code, BGP_NOTIFY_CEASE);
	probe_due(when, "the subcode", s->sub_code, sub_code);
	probe_due(when, "the text being another", strcmp(s->text, text) != 0, false);
}

/* Due: NOTIFICATION i went to peer with code, subcode and text. */
static void send_due(const char *when, int i, struct peer *peer, uint8_t sub_code, const char *text)
{
	send_on_due(when, i, peer->connection, sub_code, text);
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

/*
 * The peer of an incoming connection of configured, as bgp_accept() makes
 * it (configured's values copied, the two paired), its connection in
 * status. Made outside a case.
 */
static struct peer *incoming_make(struct peer *configured, enum bgp_fsm_status status)
{
	struct peer *other;

	other = peer_create(&configured->connection->su, NULL, bgp, configured->local_as,
			    configured->as, configured->as_type, NULL, false, NULL,
			    CONNECTION_INCOMING);
	peer_xfer_config(other, configured);
	other->doppelganger = configured;
	configured->doppelganger = other;
	other->connection->status = status;
	return other;
}

/* The incoming peer of configured that a case left, deleted; outside a case. */
static void incoming_end(struct peer *configured)
{
	struct peer *other = peer_incoming(configured);

	if (!other)
		return;
	other->connection->status = Idle;
	peer_delete(other);
}

/*
 * The neighbor disabled with a text while its configured connection is in
 * Active (passive) and its incoming one in OpenSent: the incoming one
 * carries the Cease with the text, the configured one stops.
 */
static void incoming_shutdown_case(void)
{
	struct kept_peer kept = kept_of(peer_a);
	struct peer *other = incoming_make(peer_a, OpenSent);

	case_start("a shutdown of a neighbor in Active with an incoming connection in OpenSent");
	peer_a->connection->status = Active;
	bgp_session_hold();
	peer_tx_shutdown_message_set(peer_a, "maintenance");
	peer_flag_set(peer_a, PEER_FLAG_SHUTDOWN);
	nothing_due("while held");
	bgp_session_release();
	probe_due("after the release", "the number of NOTIFICATIONs", seen.sends, 1);
	send_due("after the release", 0, other, BGP_NOTIFY_CEASE_ADMIN_SHUTDOWN, "maintenance");
	probe_due("after the release", "the number of events", seen.events, 1);
	stop_due("after the release", 0, peer_a);
	probe_due("after the release", "the incoming peer gone", peer_incoming(peer_a) == NULL,
		  false);
	probe_set_running(false);
	incoming_end(peer_a);
	kept_to(peer_a, &kept);
	case_end("the incoming connection in OpenSent carries the shutdown's Cease");
}

/*
 * A new router-id (a reset recorded on both objects) and the neighbor
 * disabled with a text, both connections in OpenSent: one decision, the
 * same Cease with the text on each connection, once each.
 */
static void both_connections_case(void)
{
	struct kept_peer kept_a = kept_of(peer_a);
	struct kept_peer kept_b = kept_of(peer_b);
	struct peer *other = incoming_make(peer_a, OpenSent);
	struct in_addr id = bgp->router_id_static;
	struct in_addr new_id;

	assert(inet_pton(AF_INET, "198.51.100.1", &new_id) == 1);
	case_start("a new router-id and a shutdown with both connections in OpenSent");
	peer_a->connection->status = OpenSent;
	bgp_session_hold();
	bgp_router_id_static_set(bgp, new_id);
	probe_due("while held", "the record of the incoming peer", bgp_session_recorded(other),
		  BGP_SESSION_RESET);
	peer_tx_shutdown_message_set(peer_a, "maintenance");
	peer_flag_set(peer_a, PEER_FLAG_SHUTDOWN);
	nothing_due("while held");
	probe_due("while held", "the record of the incoming peer", bgp_session_recorded(other),
		  BGP_SESSION_SHUTDOWN);
	bgp_session_release();
	probe_due("after the release", "the number of NOTIFICATIONs", seen.sends, 2);
	send_due("after the release", 0, other, BGP_NOTIFY_CEASE_ADMIN_SHUTDOWN, "maintenance");
	send_due("after the release", 1, peer_a, BGP_NOTIFY_CEASE_ADMIN_SHUTDOWN, "maintenance");
	probe_due("after the release", "the number of events", seen.events, 0);
	probe_set_running(false);
	incoming_end(peer_a);
	/* the router-id back while no session may get a NOTIFICATION */
	peer_a->connection->status = Idle;
	bgp_router_id_static_set(bgp, id);
	kept_to(peer_a, &kept_a);
	kept_to(peer_b, &kept_b);
	case_end("one decision, the same Cease on each connection once");
}

/*
 * The removal of a neighbor while held, with both connections in OpenSent:
 * each is told "peer de-configured" once, at the removal; under a silent
 * shutdown of the instance recorded before, none is told. The release
 * adds nothing.
 */
static void removal_case(bool silent)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct kept_peer kept_a = kept_of(peer_a);
	struct kept_peer kept_b = kept_of(peer_b);
	uint64_t flags = bgp->flags;
	struct peer_connection *configured, *incoming;
	union sockunion su;
	struct peer *peer, *other;

	assert(probe_setup("router bgp 65001", "neighbor 192.0.2.9 remote-as 65009") ==
	       CMD_SUCCESS);
	assert(str2sockunion("192.0.2.9", &su) == 0);
	peer = peer_lookup(bgp, &su);
	assert(peer);
	other = incoming_make(peer, OpenSent);
	peer->connection->status = OpenSent;
	configured = peer->connection;
	incoming = other->connection;

	case_start(silent ? "a removal under a silent shutdown of the instance"
			  : "a removal with both connections in OpenSent");
	bgp_session_hold();
	if (silent)
		bgp_shutdown_enable(bgp, NULL, false);
	assert(bgp_neighbor_address_unset(bgp, su, &out) == BGP_CFG_OK);
	if (silent) {
		probe_due("at the removal", "the number of NOTIFICATIONs", seen.sends, 0);
	} else {
		probe_due("at the removal", "the number of NOTIFICATIONs", seen.sends, 2);
		send_on_due("at the removal", 0, incoming, BGP_NOTIFY_CEASE_PEER_UNCONFIG, "");
		send_on_due("at the removal", 1, configured, BGP_NOTIFY_CEASE_PEER_UNCONFIG, "");
	}
	probe_due("at the removal", "the peer still found", peer_lookup(bgp, &su) != NULL, false);
	seen_reset();
	bgp_session_release();
	probe_due("after the release", "the number of NOTIFICATIONs", seen.sends, 0);
	if (silent) {
		/* the other neighbors, in Idle, stop */
		probe_due("after the release", "the number of events", seen.events, 2);
		stop_due("after the release", 0, peer_a);
		stop_due("after the release", 1, peer_b);
	} else {
		probe_due("after the release", "the number of events", seen.events, 0);
	}
	probe_set_running(false);
	bgp_cfg_out_fini(&out);
	bgp->flags = flags;
	kept_to(peer_a, &kept_a);
	kept_to(peer_b, &kept_b);
	case_end(silent ? "a silent shutdown of the instance governs a removed neighbor"
			: "a removal tells each connection once");
}

/*
 * A neighbor disabled before and after, once established: a new remote AS
 * and passive record a reset on it, the release gives it no action and it
 * keeps its diagnostic.
 */
static void down_before_and_after_case(void)
{
	struct kept_peer kept = kept_of(peer_b);
	as_t as = 65013;

	SET_FLAG(peer_b->flags, PEER_FLAG_SHUTDOWN);
	peer_b->established = 1;
	peer_b->last_reset = PEER_DOWN_USER_SHUTDOWN;
	peer_b->reset_established = 1;
	peer_b->down_last_reset = PEER_DOWN_NONE;

	case_start("a neighbor disabled before and after, its AS and passive changed");
	bgp_session_hold();
	assert(peer_remote_as(bgp, &peer_b->connection->su, NULL, &as, AS_SPECIFIED, NULL) == 0);
	peer_flag_set(peer_b, PEER_FLAG_PASSIVE);
	bgp_session_release();
	nothing_due("after the release");
	probe_due("after the release", "the reset cause", peer_b->last_reset,
		  PEER_DOWN_USER_SHUTDOWN);
	probe_due("after the release", "the reset cause while down", peer_b->down_last_reset,
		  PEER_DOWN_NONE);
	probe_set_running(false);
	/* the AS back as peer_as_change() wrote it: same sort, no text */
	peer_b->as = 65003;
	kept_to(peer_b, &kept);
	case_end("a neighbor down before and after gets nothing and keeps its diagnostic");
}

/*
 * A new remote AS of a session in OpenSent: the release's reason is the
 * last word, after the sender wrote the Cease's, for a peer never
 * established (last_reset) and for one established before (down_last_reset).
 */
static void reason_case(bool was_established)
{
	struct kept_peer kept = kept_of(peer_b);
	as_t as = 65013;

	peer_b->established = was_established ? 1 : 0;
	peer_b->connection->status = OpenSent;

	case_start(was_established ? "a new remote AS in OpenSent, established before"
				   : "a new remote AS in a first OpenSent");
	bgp_session_hold();
	bgp_session_plan(peer_b, BGP_SESSION_RESET, PEER_DOWN_REMOTE_AS_CHANGE, NULL);
	assert(peer_remote_as(bgp, &peer_b->connection->su, NULL, &as, AS_SPECIFIED, NULL) == 0);
	bgp_session_release();
	probe_due("after the release", "the number of NOTIFICATIONs", seen.sends, 1);
	send_due("after the release", 0, peer_b, BGP_NOTIFY_CEASE_CONFIG_CHANGE, "");
	if (was_established)
		probe_due("after the release", "the reset cause while down",
			  peer_b->down_last_reset, PEER_DOWN_REMOTE_AS_CHANGE);
	else
		probe_due("after the release", "the reset cause", peer_b->last_reset,
			  PEER_DOWN_REMOTE_AS_CHANGE);
	probe_set_running(false);
	peer_b->as = 65003;
	kept_to(peer_b, &kept);
	case_end(was_established ? "the release's reason stays, established before"
				 : "the release's reason stays, never established");
}

/*
 * The sole family removed while the OPENs are exchanged (OpenConfirm): one
 * Cease "configuration change", so the next KEEPALIVE cannot bring the
 * session up with the family.
 */
static void family_opened_case(void)
{
	struct kept_peer kept = kept_of(peer_a);

	case_start("the sole family removed in OpenConfirm");
	peer_a->connection->status = OpenConfirm;
	bgp_session_hold();
	peer_deactivate(peer_a, AFI_IP, SAFI_UNICAST);
	nothing_due("while held");
	probe_due("while held", "the record", bgp_session_recorded(peer_a), BGP_SESSION_RESET);
	bgp_session_release();
	probe_due("after the release", "the number of NOTIFICATIONs", seen.sends, 1);
	send_due("after the release", 0, peer_a, BGP_NOTIFY_CEASE_CONFIG_CHANGE, "");
	probe_due("after the release", "the reset cause", peer_a->last_reset,
		  PEER_DOWN_NEIGHBOR_DELETE);
	probe_set_running(false);
	peer_a->connection->status = Idle;
	peer_activate(peer_a, AFI_IP, SAFI_UNICAST);
	/* the start timer of the first family (bgp_timer_set()) is not the case's */
	event_cancel(&peer_a->connection->t_start);
	kept_to(peer_a, &kept);
	case_end("a family removed in OpenConfirm resets the session");
}

/*
 * A family added while the incoming connection has not sent its OPEN yet
 * (Active, the configured one in Active too): it would announce the
 * families it copied at accept. It is stopped (deleted), the configured
 * connection stops.
 */
static void family_incoming_case(void)
{
	struct kept_peer kept = kept_of(peer_a);

	incoming_make(peer_a, Active);
	case_start("a family added with an incoming connection in Active");
	peer_a->connection->status = Active;
	bgp_session_hold();
	peer_activate(peer_a, AFI_IP6, SAFI_UNICAST);
	nothing_due("while held");
	probe_due("while held", "the record", bgp_session_recorded(peer_a), BGP_SESSION_RESET);
	bgp_session_release();
	probe_due("after the release", "the number of NOTIFICATIONs", seen.sends, 0);
	probe_due("after the release", "the number of events", seen.events, 1);
	stop_due("after the release", 0, peer_a);
	probe_due("after the release", "the incoming peer left", peer_incoming(peer_a) != NULL,
		  false);
	probe_set_running(false);
	incoming_end(peer_a);
	peer_a->connection->status = Idle;
	peer_deactivate(peer_a, AFI_IP6, SAFI_UNICAST);
	kept_to(peer_a, &kept);
	case_end("a family change stops an incoming connection that will send the old ones");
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
	incoming_shutdown_case();
	both_connections_case();
	removal_case(false);
	removal_case(true);
	down_before_and_after_case();
	reason_case(false);
	reason_case(true);
	family_opened_case();
	family_incoming_case();

	cli_process_shutdown();
	return probe_failed();
}
