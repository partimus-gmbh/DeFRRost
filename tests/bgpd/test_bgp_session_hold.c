// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The hold of session actions (bgpd/bgp_session_hold.h): while held, each
 * path that acts on a session because of a configuration call records the
 * action on the peer, and the release gives each peer one action.
 *
 * The fixture, a model bgpd made by a commit: the default instance, AS 65001, with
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
 * - bgp_capability_send(), bgp_packet.c: while held it runs (and records
 *   in the hold); not held, recorded with the family active then in IPv6
 *   unicast, nothing sent, except the extended next hop's message, which
 *   is built after the record (bgp_writes_on() below);
 * - bgp_route_refresh_send(), bgp_packet.c, update_group_adjust_peer(),
 *   bgp_updgrp.c, bgp_announce_route() and bgp_announce_route_all(),
 *   bgp_route.c: recorded, nothing done;
 * - bgp_writes_on(), bgp_io.c: nothing, the message stays queued.
 * Outside a case the functions themselves run. The calls inside bgpd.c of
 * functions of bgpd.c are not seen (bgp_session_reset(),
 * peer_notify_config_change(), peer_clear_soft()): what they do is seen
 * where it leaves bgpd.c, as the NOTIFICATION, the BGP_Stop event or the
 * route refresh.
 *
 * The family acts (the second half): one inbound replay, one outbound
 * redo, one message per capability and the check of the prefix limit per
 * neighbor and family at the release; the owner of an overflow; a setting
 * the OPEN carries changed while the OPENs are exchanged; unreachability
 * as a family of its own.
 *
 * The hold of a new peer (bgp_session_hold_new()): it takes that peer
 * alone, and the release gives it nothing. The last case makes 1000 more
 * neighbors and prints what one take and release of each kind of hold
 * costs beside them.
 */

#include <zebra.h>

#include "frrevent.h"
#include "linklist.h"
#include "monotime.h"
#include "sockunion.h"
#include "stream.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_advertise.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_cfg.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_rd.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_neighbor_cfg.h"
#include "bgpd/bgp_open.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_session_hold.h"
#include "bgpd/bgp_updgrp.h"

#include "tests/bgpd/test_bgp_policies.h"
#include "tests/bgpd/test_bgp_cli_probe.h"
#include "tests/bgpd/test_bgp_model_process.h"

/* A neighbor of AS remote. */
#define NEIGHBOR(address, remote) "{\"address\":\"" address "\",\"remote-as\":" remote "}"
/*
 * The default instance, AS 65001, with the neighbors of the fixture and
 * more neighbors in front of them (each with its comma).
 */
#define FIXTURE(more)                                                                             \
	"{\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"shared\",\"frr-bgp:bgp\":{"           \
	"\"autonomous-system\":65001,\"neighbor\":[" more                                         \
		NEIGHBOR("192.0.2.2", "65002") "," NEIGHBOR("192.0.2.3", "65003") "]}}]}"
#include "tests/bgpd/test_bgp_session_hold.h"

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

/* One act on a family's session: a capability message, a refresh, an adjust, an announcement. */
struct seen_act {
	const char *what;
	struct peer_connection *connection;
	afi_t afi;
	safi_t safi;
	int code;
	int action;
	/* IPv6 unicast active when the act was done */
	bool ipv6;
};

static struct {
	int sends;
	struct seen send[KEPT];
	int events;
	struct seen event[KEPT];
	int acts;
	struct seen_act act[KEPT];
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

static void act_note(const char *what, struct peer_connection *connection, afi_t afi, safi_t safi,
		     int code, int action)
{
	struct seen_act *a;

	probe_note_call_args(what, connection->peer->bgp, (uintptr_t)connection, afi, safi, code,
			     action);
	if (seen.acts < KEPT) {
		a = &seen.act[seen.acts];
		a->what = what;
		a->connection = connection;
		a->afi = afi;
		a->safi = safi;
		a->code = code;
		a->action = action;
		a->ipv6 = connection->peer->afc[AFI_IP6][SAFI_UNICAST];
	}
	seen.acts++;
}

void __wrap_bgp_capability_send(struct peer_connection *connection, afi_t afi, safi_t safi,
				int capability_code, int action)
{
	if (!probe_running() || bgp_session_held()) {
		__real_bgp_capability_send(connection, afi, safi, capability_code, action);
		return;
	}
	act_note("bgp_capability_send", connection, afi, safi, capability_code, action);
	/* the extended next hop's message is built too: its family acts are seen as they are done */
	if (capability_code == CAPABILITY_CODE_ENHE)
		__real_bgp_capability_send(connection, afi, safi, capability_code, action);
}

void __wrap_bgp_route_refresh_send(struct peer_connection *connection, afi_t afi, safi_t safi,
				   uint8_t orf_type, uint8_t when_to_refresh, int remove,
				   uint8_t subtype)
{
	if (!probe_running()) {
		__real_bgp_route_refresh_send(connection, afi, safi, orf_type, when_to_refresh,
					      remove, subtype);
		return;
	}
	act_note("bgp_route_refresh_send", connection, afi, safi, orf_type, subtype);
}

void __wrap_update_group_adjust_peer(struct peer_af *paf)
{
	if (!probe_running() || !paf) {
		__real_update_group_adjust_peer(paf);
		return;
	}
	act_note("update_group_adjust_peer", paf->peer->connection, paf->afi, paf->safi, 0, 0);
}

void __wrap_bgp_announce_route(struct peer *peer, afi_t afi, safi_t safi, bool force)
{
	if (!probe_running()) {
		__real_bgp_announce_route(peer, afi, safi, force);
		return;
	}
	act_note("bgp_announce_route", peer->connection, afi, safi, 0, force);
}

void __wrap_bgp_announce_route_all(struct peer *peer)
{
	if (!probe_running()) {
		__real_bgp_announce_route_all(peer);
		return;
	}
	act_note("bgp_announce_route_all", peer->connection, AFI_UNSPEC, SAFI_UNSPEC, 0, 0);
}

/* A message built while a case records stays in the output queue: the case empties it. */
void __wrap_bgp_writes_on(struct peer_connection *connection)
{
	if (!probe_running())
		__real_bgp_writes_on(connection);
}

static struct bgp *bgp;
static struct peer *peer_a, *peer_b;
static const struct own_as_allowance three = { .kind = OWN_AS_COUNT, .number = 3 };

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

	assert(model_committed(FIXTURE(NEIGHBOR("192.0.2.9", "65009") ",")));
	assert(str2sockunion("192.0.2.9", &su) == 0);
	peer = peer_lookup(bgp, &su);
	assert(peer);

	case_start("a peer deleted while held");
	bgp_session_hold();
	bgp_session_reset(peer);
	probe_due("while held", "the record", bgp_session_recorded(peer), BGP_SESSION_RESET);
	probe_set_running(false);
	assert(model_committed(FIXTURE("")));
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

	other = peer_create(&configured->connection->su, NULL, bgp, configured->as,
			    configured->as_type, NULL, false, NULL, CONNECTION_INCOMING);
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

	assert(model_committed(FIXTURE(NEIGHBOR("192.0.2.9", "65009") ",")));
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
	/* the tree without the neighbor the case removed behind its back */
	assert(model_committed(FIXTURE("")));
}

/*
 * A neighbor disabled before and after: a new remote AS and passive record
 * a reset on it, the release gives it no action and its last reset stays
 * the shutdown. One that was established once has the setters' last cause
 * as its cause while down, as without a hold (peer_set_last_reset()). One
 * never established has none: there the setters write the last reset,
 * which the release puts back.
 */
static void down_before_and_after_case(bool was_established)
{
	struct kept_peer kept = kept_of(peer_b);
	as_t as = 65013;

	SET_FLAG(peer_b->flags, PEER_FLAG_SHUTDOWN);
	peer_b->established = was_established ? 1 : 0;
	peer_b->last_reset = PEER_DOWN_USER_SHUTDOWN;
	peer_b->reset_established = peer_b->established;
	peer_b->down_last_reset = PEER_DOWN_NONE;

	case_start(
		was_established
			? "a neighbor disabled before and after, its AS and passive changed"
			: "a neighbor never up, disabled before and after, AS and passive changed");
	bgp_session_hold();
	assert(peer_remote_as(bgp, &peer_b->connection->su, NULL, &as, AS_SPECIFIED, NULL) == 0);
	peer_flag_set(peer_b, PEER_FLAG_PASSIVE);
	bgp_session_release();
	nothing_due("after the release");
	probe_due("after the release", "the reset cause", peer_b->last_reset,
		  PEER_DOWN_USER_SHUTDOWN);
	probe_due("after the release", "the reset cause while down", peer_b->down_last_reset,
		  was_established ? PEER_DOWN_PASSIVE_CHANGE : PEER_DOWN_NONE);
	probe_set_running(false);
	/* the AS back as peer_as_change() wrote it: same sort, no text */
	peer_b->as = 65003;
	kept_to(peer_b, &kept);
	case_end(was_established
			 ? "a neighbor down before and after gets nothing and keeps the setters' cause while down"
			 : "a neighbor never up, down before and after, keeps its last reset");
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

/* Due: act i is what on peer in afi, safi. */
static const struct seen_act *act_due(const char *when, int i, const char *what,
				      const struct peer *peer, afi_t afi, safi_t safi)
{
	const struct seen_act *a = &seen.act[i];

	if (i >= seen.acts || i >= KEPT) {
		probe_due(when, "the act missing", true, false);
		return NULL;
	}
	probe_due(when, "another act", strcmp(a->what, what) != 0, false);
	probe_due(when, "the session of the act being another", a->connection != peer->connection,
		  false);
	probe_due(when, "the afi", a->afi, afi);
	probe_due(when, "the safi", a->safi, safi);
	return a;
}

/* Due: act i is the capability message code with action on peer. */
static const struct seen_act *cap_due(const char *when, int i, const struct peer *peer, afi_t afi,
				      safi_t safi, int code, int action)
{
	const struct seen_act *a = act_due(when, i, "bgp_capability_send", peer, afi, safi);

	if (!a)
		return NULL;
	probe_due(when, "the capability", a->code, code);
	probe_due(when, "the action", a->action, action);
	return a;
}

/* Due: event i is BGP_Start of peer. */
static void start_due(const char *when, int i, struct peer *peer)
{
	const struct seen *s = &seen.event[i];

	if (i >= seen.events || i >= KEPT) {
		probe_due(when, "the event missing", true, false);
		return;
	}
	probe_due(when, "the session of the event being another",
		  s->connection != peer->connection, false);
	probe_due(when, "the event", s->event, BGP_Start);
}

/* What a case of the family acts changes of peer_a besides kept_peer. */
struct kept_session {
	struct kept_peer kept;
	uint64_t cap;
	uint32_t rtt;
	uint8_t afc_nego[AFI_MAX][SAFI_MAX];
};

/*
 * The session negotiated the families active at its start: an inbound
 * replay acts only in a negotiated family.
 */
static struct kept_session session_up(struct peer *peer, uint64_t cap)
{
	struct kept_session kept = { .kept = kept_of(peer), .cap = peer->cap, .rtt = peer->rtt };

	peer->connection->status = Established;
	SET_FLAG(peer->cap, cap);
	memcpy(kept.afc_nego, peer->afc_nego, sizeof(kept.afc_nego));
	memcpy(peer->afc_nego, peer->afc, sizeof(peer->afc_nego));
	return kept;
}

static void session_down(struct peer *peer, const struct kept_session *kept)
{
	peer->connection->status = Idle;
	peer->cap = kept->cap;
	peer->rtt = kept->rtt;
	memcpy(peer->afc_nego, kept->afc_nego, sizeof(peer->afc_nego));
}

/* peer_a active in IPv6 unicast too, outside a case (its start timer is not the case's). */
static void ipv6_on(void)
{
	assert(peer_activate(peer_a, AFI_IP6, SAFI_UNICAST) == 0);
	event_cancel(&peer_a->connection->t_start);
}

static void ipv6_off(void)
{
	peer_deactivate(peer_a, AFI_IP6, SAFI_UNICAST);
	peer_a->afc_adv[AFI_IP6][SAFI_UNICAST] = 0;
	event_cancel(&peer_a->connection->t_start);
}

/*
 * Weight twice and allowas-in in IPv4 unicast, weight in IPv6 unicast, one
 * commit toward a peer of route refresh: one ROUTE-REFRESH per family at
 * the release, nothing while held.
 */
static void af_in_case(void)
{
	struct kept_session kept;

	ipv6_on();
	case_start("weight and allowas-in in two families, held");
	kept = session_up(peer_a, PEER_CAP_REFRESH_RCV);
	bgp_session_hold();
	peer_weight_set(peer_a, AFI_IP, SAFI_UNICAST, 100);
	peer_weight_set(peer_a, AFI_IP, SAFI_UNICAST, 200);
	peer_allowas_in_set(peer_a, AFI_IP, SAFI_UNICAST, &three, NULL);
	peer_weight_set(peer_a, AFI_IP6, SAFI_UNICAST, 5);
	nothing_due("while held");
	probe_due("while held", "the number of acts", seen.acts, 0);
	bgp_session_release();
	nothing_due("after the release");
	probe_due("after the release", "the number of acts", seen.acts, 2);
	act_due("after the release", 0, "bgp_route_refresh_send", peer_a, AFI_IP, SAFI_UNICAST);
	act_due("after the release", 1, "bgp_route_refresh_send", peer_a, AFI_IP6, SAFI_UNICAST);
	probe_set_running(false);
	session_down(peer_a, &kept);
	peer_weight_unset(peer_a, AFI_IP, SAFI_UNICAST);
	peer_allowas_in_unset(peer_a, AFI_IP, SAFI_UNICAST);
	peer_weight_unset(peer_a, AFI_IP6, SAFI_UNICAST);
	ipv6_off();
	kept_to(peer_a, &kept.kept);
	case_end("one inbound replay per family at the release");
}

/*
 * A peer that was told a filter, whose routes are stored. The store holds what
 * that filter let through: another prefix list, or none, asks the peer again,
 * with the end of the old filter. A weight is applied to what is stored.
 */
static void af_filter_case(bool held, bool list, bool told)
{
	struct kept_session kept;
	const struct seen_act *act;
	bool asked = list && told;

	case_start(told ? list ? "the list of a filter that the peer was told"
			       : "a weight for a peer that was told a filter"
			: "an import list that the peer was not told");
	kept = session_up(peer_a, PEER_CAP_REFRESH_RCV);
	SET_FLAG(peer_a->af_flags[AFI_IP][SAFI_UNICAST], PEER_FLAG_SOFT_RECONFIG);
	if (told) {
		SET_FLAG(peer_a->af_cap[AFI_IP][SAFI_UNICAST],
			 PEER_CAP_ORF_PREFIX_SM_ADV | PEER_CAP_ORF_PREFIX_RM_RCV);
		SET_FLAG(peer_a->af_sflags[AFI_IP][SAFI_UNICAST], PEER_STATUS_ORF_PREFIX_SEND);
	}
	if (held)
		bgp_session_hold();
	if (list)
		peer_prefix_list_set(peer_a, AFI_IP, SAFI_UNICAST, FILTER_IN, "missing");
	peer_weight_set(peer_a, AFI_IP, SAFI_UNICAST, 100);
	if (held) {
		probe_due("while held", "the number of acts", seen.acts, 0);
		bgp_session_release();
	}
	probe_due("after it", "the number of acts", seen.acts, asked ? 1 : 0);
	if (asked) {
		act = act_due("after it", 0, "bgp_route_refresh_send", peer_a, AFI_IP,
			      SAFI_UNICAST);
		if (act)
			probe_due("after it", "the kind of the filter", act->code, ORF_TYPE_PREFIX);
	}
	/* what is stored is walked for every other cause */
	probe_due("after it", "the walk of the stored routes",
		  bgp->rib[AFI_IP][SAFI_UNICAST]->soft_reconfig_peers != NULL, !(asked && held));
	probe_set_running(false);
	bgp_soft_reconfig_table_task_cancel(bgp, NULL, peer_a);
	UNSET_FLAG(peer_a->af_cap[AFI_IP][SAFI_UNICAST],
		   PEER_CAP_ORF_PREFIX_SM_ADV | PEER_CAP_ORF_PREFIX_RM_RCV);
	UNSET_FLAG(peer_a->af_sflags[AFI_IP][SAFI_UNICAST], PEER_STATUS_ORF_PREFIX_SEND);
	UNSET_FLAG(peer_a->af_flags[AFI_IP][SAFI_UNICAST], PEER_FLAG_SOFT_RECONFIG);
	session_down(peer_a, &kept);
	if (list)
		peer_prefix_list_unset(peer_a, AFI_IP, SAFI_UNICAST, FILTER_IN);
	peer_weight_unset(peer_a, AFI_IP, SAFI_UNICAST);
	kept_to(peer_a, &kept.kept);
	case_end(!told	 ? held ? "an import list is applied to what is stored, held"
				: "an import list is applied to what is stored"
		 : !list ? held ? "a weight does not send the filter again, held"
				: "a weight does not send the filter again"
		 : held	 ? "a changed filter is sent once and the routes asked for, held"
			 : "a changed filter is sent and the routes asked for");
}

/*
 * A new weight toward a peer of neither route refresh nor storage: one
 * Cease "configuration change", without a hold and held (two weights).
 */
static void af_in_reset_case(bool held)
{
	struct kept_session kept;

	peer_weight_set(peer_a, AFI_IP, SAFI_UNICAST, 100);
	case_start(held ? "two weights held toward a peer without refresh"
			: "a weight toward a peer without refresh");
	kept = session_up(peer_a, 0);
	if (held)
		bgp_session_hold();
	peer_weight_set(peer_a, AFI_IP, SAFI_UNICAST, 200);
	if (held) {
		peer_weight_set(peer_a, AFI_IP, SAFI_UNICAST, 300);
		nothing_due("while held");
		bgp_session_release();
	}
	probe_due("after it", "the number of NOTIFICATIONs", seen.sends, 1);
	send_due("after it", 0, peer_a, BGP_NOTIFY_CEASE_CONFIG_CHANGE, "");
	probe_due("after it", "the number of events", seen.events, 0);
	probe_due("after it", "the number of acts", seen.acts, 0);
	probe_set_running(false);
	session_down(peer_a, &kept);
	peer_weight_unset(peer_a, AFI_IP, SAFI_UNICAST);
	kept_to(peer_a, &kept.kept);
	case_end(held ? "an inbound change held without refresh is one reset"
		      : "an inbound change without refresh resets");
}

/*
 * A new weight in IPv6 unicast, active but not negotiated by the session,
 * toward a peer of neither route refresh nor storage: nothing, without a
 * hold and held; no route of IPv6 unicast can come from the peer, and it
 * ignores a ROUTE-REFRESH of it.
 */
static void af_in_not_negotiated_case(bool held)
{
	struct kept_session kept;

	ipv6_on();
	case_start(held ? "a weight held in a family not negotiated, toward a peer without refresh"
			: "a weight in a family not negotiated, toward a peer without refresh");
	kept = session_up(peer_a, 0);
	peer_a->afc_nego[AFI_IP6][SAFI_UNICAST] = 0;
	if (held)
		bgp_session_hold();
	peer_weight_set(peer_a, AFI_IP6, SAFI_UNICAST, 100);
	if (held) {
		nothing_due("while held");
		bgp_session_release();
	}
	nothing_due("after it");
	probe_due("after it", "the number of acts", seen.acts, 0);
	probe_set_running(false);
	session_down(peer_a, &kept);
	peer_weight_unset(peer_a, AFI_IP6, SAFI_UNICAST);
	ipv6_off();
	kept_to(peer_a, &kept.kept);
	case_end(held ? "an inbound change held in a family not negotiated resets nothing"
		      : "an inbound change in a family not negotiated resets nothing");
}

/*
 * allowas-in in IPv4 unicast toward a peer without refresh whose session
 * negotiated IPv4 labeled unicast but not IPv4 unicast: one Cease, as for
 * a negotiated family. bgp_update() takes the labeled routes under the
 * allowas-in of unicast (BGP_CFG_RX_PATH).
 */
static void af_in_labeled_case(void)
{
	struct kept_session kept;

	case_start("allowas-in of unicast toward a session of labeled unicast only");
	kept = session_up(peer_a, 0);
	peer_a->afc[AFI_IP][SAFI_UNICAST] = 0;
	peer_a->afc[AFI_IP][SAFI_LABELED_UNICAST] = 1;
	peer_a->afc_nego[AFI_IP][SAFI_UNICAST] = 0;
	peer_a->afc_nego[AFI_IP][SAFI_LABELED_UNICAST] = 1;
	peer_allowas_in_set(peer_a, AFI_IP, SAFI_UNICAST, &three, NULL);
	probe_due("after it", "the number of NOTIFICATIONs", seen.sends, 1);
	send_due("after it", 0, peer_a, BGP_NOTIFY_CEASE_CONFIG_CHANGE, "");
	probe_due("after it", "the number of acts", seen.acts, 0);
	probe_set_running(false);
	session_down(peer_a, &kept);
	peer_allowas_in_unset(peer_a, AFI_IP, SAFI_UNICAST);
	peer_a->afc[AFI_IP][SAFI_UNICAST] = 1;
	peer_a->afc[AFI_IP][SAFI_LABELED_UNICAST] = 0;
	kept_to(peer_a, &kept.kept);
	case_end("an inbound change of unicast reaches a session of labeled unicast");
}

/*
 * The weight of the dormant IPv4 unicast of such a peer: labeled unicast has a
 * weight of its own. No reset, nothing asked, held or not.
 */
static void af_weight_labeled_case(bool held)
{
	struct kept_session kept;

	case_start("weight of a dormant unicast toward a session of labeled unicast only");
	kept = session_up(peer_a, 0);
	peer_a->afc[AFI_IP][SAFI_UNICAST] = 0;
	peer_a->afc[AFI_IP][SAFI_LABELED_UNICAST] = 1;
	peer_a->afc_nego[AFI_IP][SAFI_UNICAST] = 0;
	peer_a->afc_nego[AFI_IP][SAFI_LABELED_UNICAST] = 1;
	if (held)
		bgp_session_hold();
	peer_weight_set(peer_a, AFI_IP, SAFI_UNICAST, 5);
	if (held)
		bgp_session_release();
	nothing_due("after it");
	probe_due("after it", "the number of acts", seen.acts, 0);
	probe_set_running(false);
	session_down(peer_a, &kept);
	peer_weight_unset(peer_a, AFI_IP, SAFI_UNICAST);
	peer_a->afc[AFI_IP][SAFI_UNICAST] = 1;
	peer_a->afc[AFI_IP][SAFI_LABELED_UNICAST] = 0;
	kept_to(peer_a, &kept.kept);
	case_end(held ? "a held weight of a dormant unicast leaves labeled unicast alone"
		      : "a weight of a dormant unicast leaves labeled unicast alone");
}

/*
 * keep-pre-policy-routes turned on in the dormant IPv4 unicast of a peer
 * whose session has IPv4 labeled unicast only, without route refresh:
 * labeled unicast's routes in the unicast RIB are stored by its own
 * setting, unicast has no input to ask for again. No reset, nothing asked.
 */
static void af_store_labeled_case(void)
{
	struct kept_session kept;
	uint64_t flags = peer_a->af_flags[AFI_IP][SAFI_UNICAST];

	case_start("storage of a dormant unicast toward a session of labeled unicast only");
	kept = session_up(peer_a, 0);
	peer_a->afc[AFI_IP][SAFI_UNICAST] = 0;
	peer_a->afc[AFI_IP][SAFI_LABELED_UNICAST] = 1;
	peer_a->afc_nego[AFI_IP][SAFI_UNICAST] = 0;
	peer_a->afc_nego[AFI_IP][SAFI_LABELED_UNICAST] = 1;
	assert(peer_af_flag_set(peer_a, AFI_IP, SAFI_UNICAST, PEER_FLAG_SOFT_RECONFIG) == 0);
	nothing_due("after it");
	probe_due("after it", "the number of acts", seen.acts, 0);
	probe_set_running(false);
	session_down(peer_a, &kept);
	peer_a->afc[AFI_IP][SAFI_UNICAST] = 1;
	peer_a->afc[AFI_IP][SAFI_LABELED_UNICAST] = 0;
	peer_a->af_flags[AFI_IP][SAFI_UNICAST] = flags;
	kept_to(peer_a, &kept.kept);
	case_end("storage of a dormant unicast does not reset labeled unicast");
}

/*
 * The paths limit of IPv4 unicast set, removed, set again in one commit on
 * a session of dynamic capability: one UNSET and one SET at the release
 * (the receiver clears all limits at the UNSET); set twice: one SET.
 */
static void af_paths_limit_case(bool removed)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct kept_session kept;

	case_start(removed ? "a paths limit set, removed and set again, held"
			   : "a paths limit set twice, held");
	kept = session_up(peer_a, PEER_CAP_DYNAMIC_RCV | PEER_CAP_DYNAMIC_ADV);
	bgp_session_hold();
	bgp_neighbor_af_paths_limit_set(peer_a, AFI_IP, SAFI_UNICAST, 2, &out);
	if (removed)
		bgp_neighbor_af_paths_limit_unset(peer_a, AFI_IP, SAFI_UNICAST, &out);
	bgp_neighbor_af_paths_limit_set(peer_a, AFI_IP, SAFI_UNICAST, 3, &out);
	nothing_due("while held");
	probe_due("while held", "the number of acts", seen.acts, 0);
	bgp_session_release();
	nothing_due("after the release");
	probe_due("after the release", "the number of acts", seen.acts, removed ? 2 : 1);
	if (removed)
		cap_due("after the release", 0, peer_a, AFI_IP, SAFI_UNICAST,
			CAPABILITY_CODE_PATHS_LIMIT, CAPABILITY_ACTION_UNSET);
	cap_due("after the release", removed ? 1 : 0, peer_a, AFI_IP, SAFI_UNICAST,
		CAPABILITY_CODE_PATHS_LIMIT, CAPABILITY_ACTION_SET);
	probe_due("after the release", "the limit",
		  peer_a->addpath_paths_limit[AFI_IP][SAFI_UNICAST].send, 3);
	probe_set_running(false);
	session_down(peer_a, &kept);
	bgp_neighbor_af_paths_limit_unset(peer_a, AFI_IP, SAFI_UNICAST, &out);
	bgp_cfg_out_fini(&out);
	kept_to(peer_a, &kept.kept);
	case_end(removed ? "a paths limit removed and set again is one UNSET and one SET"
			 : "a paths limit set twice is one SET");
}

/*
 * The paths limit of IPv6 unicast set and removed on a session of dynamic
 * capability that has IPv4 unicast alone, IPv6 active but not negotiated
 * (active) or not active: no capability message, also where the set and
 * the removal are each one held commit (held). The limit goes in the OPEN
 * that brings IPv6, a capability message of it would only make the peer
 * regroup and announce again.
 */
static void af_paths_limit_not_negotiated_case(bool active, bool held)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct kept_session kept;
	char call[96], name[96];

	if (active)
		ipv6_on();
	snprintfrr(call, sizeof(call), "a paths limit of a family not %s%s",
		   active ? "negotiated" : "active", held ? ", held" : "");
	case_start(call);
	kept = session_up(peer_a, PEER_CAP_DYNAMIC_RCV | PEER_CAP_DYNAMIC_ADV);
	peer_a->afc_nego[AFI_IP6][SAFI_UNICAST] = 0;
	if (held)
		bgp_session_hold();
	bgp_neighbor_af_paths_limit_set(peer_a, AFI_IP6, SAFI_UNICAST, 4, &out);
	if (held)
		bgp_session_release();
	probe_due("after the set", "the number of acts", seen.acts, 0);
	if (held)
		bgp_session_hold();
	bgp_neighbor_af_paths_limit_unset(peer_a, AFI_IP6, SAFI_UNICAST, &out);
	if (held)
		bgp_session_release();
	probe_due("after the removal", "the number of acts", seen.acts, 0);
	nothing_due("after the removal");
	probe_set_running(false);
	session_down(peer_a, &kept);
	bgp_cfg_out_fini(&out);
	if (active)
		ipv6_off();
	kept_to(peer_a, &kept.kept);
	snprintfrr(name, sizeof(name), "a paths limit of a family not %s%s sends nothing",
		   active ? "negotiated" : "active", held ? ", held," : "");
	case_end(name);
}

/* The capability messages among the acts seen. */
static int cap_acts(void)
{
	int i, n = 0;

	for (i = 0; i < seen.acts && i < KEPT; i++)
		if (strcmp(seen.act[i].what, "bgp_capability_send") == 0)
			n++;
	return n;
}

/*
 * IPv6 unicast activated (the peer's OPEN listed it) or deactivated (IPv4
 * unicast stays) on an Established session, with and without the dynamic
 * capability, alone or in one commit with a paths limit of IPv4 unicast
 * (more): one Cease "configuration change" and no capability message.
 * The families of a session are those its OPEN negotiated: IPv6's state
 * is left as it was for the reset.
 */
static void af_family_reset_case(bool activate, bool dynamic, bool held, bool more)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct kept_session kept;
	char call[160];

	if (!activate)
		ipv6_on();
	snprintfrr(call, sizeof(call), "IPv6 %s on a session %s the dynamic capability%s%s",
		   activate ? "activated" : "deactivated", dynamic ? "of" : "without",
		   more ? ", with a paths limit" : "", held ? ", held" : "");
	case_start(call);
	kept = session_up(peer_a, dynamic ? PEER_CAP_DYNAMIC_RCV | PEER_CAP_DYNAMIC_ADV : 0);
	peer_a->afc_recv[AFI_IP6][SAFI_UNICAST] = 1;
	if (held)
		bgp_session_hold();
	if (more)
		bgp_neighbor_af_paths_limit_set(peer_a, AFI_IP, SAFI_UNICAST, 2, &out);
	if (activate)
		assert(peer_activate(peer_a, AFI_IP6, SAFI_UNICAST) == 0);
	else
		peer_deactivate(peer_a, AFI_IP6, SAFI_UNICAST);
	if (held) {
		nothing_due("while held");
		probe_due("while held", "the record", bgp_session_recorded(peer_a),
			  BGP_SESSION_RESET);
		bgp_session_release();
	}
	probe_due("after the change", "the number of NOTIFICATIONs", seen.sends, 1);
	send_due("after the change", 0, peer_a, BGP_NOTIFY_CEASE_CONFIG_CHANGE, "");
	probe_due("after the change", "the number of capability messages", cap_acts(), 0);
	probe_due("after the change", "IPv6 negotiated", peer_a->afc_nego[AFI_IP6][SAFI_UNICAST],
		  !activate);
	probe_set_running(false);
	stream_fifo_clean(peer_a->connection->obuf);
	session_down(peer_a, &kept);
	peer_a->afc_recv[AFI_IP6][SAFI_UNICAST] = 0;
	if (more)
		bgp_neighbor_af_paths_limit_unset(peer_a, AFI_IP, SAFI_UNICAST, &out);
	bgp_cfg_out_fini(&out);
	if (activate) {
		ipv6_off();
	} else {
		peer_a->afc_adv[AFI_IP6][SAFI_UNICAST] = 0;
		event_cancel(&peer_a->connection->t_start);
	}
	kept_to(peer_a, &kept.kept);
	snprintfrr(call, sizeof(call),
		   "IPv6 %s on a session %s the dynamic capability%s%s resets it",
		   activate ? "activated" : "deactivated", dynamic ? "of" : "without",
		   more ? ", with a paths limit" : "", held ? ", held," : "");
	case_end(call);
}

/*
 * A lowered limit and a new weight in one commit toward a peer that stores
 * its routes: the check of the limit waits for the end of the replay. A
 * count above the limit meanwhile passes the per-UPDATE check; the end
 * checks once and sends the Cease "maximum number of prefixes reached".
 */
static void af_pmax_deferred_case(void)
{
	struct kept_session kept;
	uint64_t flags = peer_a->af_flags[AFI_IP][SAFI_UNICAST];

	case_start("a lowered limit and a replay from storage, held");
	kept = session_up(peer_a, 0);
	SET_FLAG(peer_a->af_flags[AFI_IP][SAFI_UNICAST], PEER_FLAG_SOFT_RECONFIG);
	peer_a->pcount[AFI_IP][SAFI_UNICAST] = 20;
	bgp_session_hold();
	peer_maximum_prefix_set(peer_a, AFI_IP, SAFI_UNICAST, 10, MAXIMUM_PREFIX_THRESHOLD_DEFAULT,
				0, 0, false);
	peer_weight_set(peer_a, AFI_IP, SAFI_UNICAST, 7);
	bgp_session_release();
	nothing_due("after the release");
	probe_due("after the release", "the check waiting",
		  CHECK_FLAG(peer_a->af_sflags[AFI_IP][SAFI_UNICAST], PEER_STATUS_PREFIX_DEFERRED),
		  PEER_STATUS_PREFIX_DEFERRED);
	probe_due("during the replay", "the per-UPDATE check tripping",
		  bgp_maximum_prefix_overflow(peer_a, AFI_IP, SAFI_UNICAST, 0), false);
	nothing_due("during the replay");
	bgp_maximum_prefix_defer_end(peer_a, AFI_IP, SAFI_UNICAST);
	probe_due("at the end of the replay", "the number of NOTIFICATIONs", seen.sends, 1);
	if (seen.sends > 0)
		probe_due("at the end of the replay", "the subcode", seen.send[0].sub_code,
			  BGP_NOTIFY_CEASE_MAX_PREFIX);
	probe_due("at the end of the replay", "the check waiting",
		  CHECK_FLAG(peer_a->af_sflags[AFI_IP][SAFI_UNICAST], PEER_STATUS_PREFIX_DEFERRED),
		  0);
	probe_due("at the end of the replay", "the owner's afi", peer_a->pmax_overflow_afi, AFI_IP);
	probe_due("at the end of the replay", "the owner's safi", peer_a->pmax_overflow_safi,
		  SAFI_UNICAST);
	probe_set_running(false);
	bgp_soft_reconfig_table_task_cancel(bgp, NULL, peer_a);
	session_down(peer_a, &kept);
	UNSET_FLAG(peer_a->sflags, PEER_STATUS_PREFIX_OVERFLOW);
	peer_a->af_sflags[AFI_IP][SAFI_UNICAST] = 0;
	peer_a->pcount[AFI_IP][SAFI_UNICAST] = 0;
	peer_maximum_prefix_unset(peer_a, AFI_IP, SAFI_UNICAST);
	peer_weight_unset(peer_a, AFI_IP, SAFI_UNICAST);
	peer_a->af_flags[AFI_IP][SAFI_UNICAST] = flags;
	kept_to(peer_a, &kept.kept);
	case_end("the limit check waits for the end of the replay from storage");
}

/*
 * The stored routes of a family go through the policies again. A condition of
 * another neighbor reads every path, also one whose change announces nothing:
 * the end of the walk marks the neighbor for the scanner, not its start.
 */
static void af_replay_mark_case(void)
{
	struct bgp_table *table = bgp->rib[AFI_IP][SAFI_UNICAST];
	struct kept_session kept;
	struct event event;
	int calls = 0;

	case_start("a weight for a peer whose routes are stored");
	kept = session_up(peer_a, 0);
	SET_FLAG(peer_a->af_flags[AFI_IP][SAFI_UNICAST], PEER_FLAG_SOFT_RECONFIG);
	peer_a->advmap_table_change = false;
	bgp_session_hold();
	peer_weight_set(peer_a, AFI_IP, SAFI_UNICAST, 7);
	bgp_session_release();
	probe_due("at the start of the walk", "the mark", peer_a->advmap_table_change, false);
	probe_set_running(false);
	while (table->soft_reconfig_peers && calls++ < 100 && event_fetch(bm->master, &event))
		event_call(&event);
	probe_due("at its end", "a walk that goes on", table->soft_reconfig_peers != NULL, false);
	probe_due("at its end", "the mark", peer_a->advmap_table_change, true);
	UNSET_FLAG(peer_a->af_flags[AFI_IP][SAFI_UNICAST], PEER_FLAG_SOFT_RECONFIG);
	peer_weight_unset(peer_a, AFI_IP, SAFI_UNICAST);

	/* the tables of an RD are walked at once */
	SET_FLAG(peer_a->af_flags[AFI_L2VPN][SAFI_EVPN], PEER_FLAG_SOFT_RECONFIG);
	peer_a->advmap_table_change = false;
	bgp_soft_reconfig_in(peer_a, AFI_L2VPN, SAFI_EVPN);
	probe_due("behind the walk of EVPN", "the mark", peer_a->advmap_table_change, true);
	UNSET_FLAG(peer_a->af_flags[AFI_L2VPN][SAFI_EVPN], PEER_FLAG_SOFT_RECONFIG);
	peer_a->advmap_table_change = false;
	session_down(peer_a, &kept);
	kept_to(peer_a, &kept.kept);
	case_end("the end of a replay from storage marks the neighbor for the scanner");
}

/*
 * A lowered limit and a replay from storage, held, as in
 * af_pmax_deferred_case(), then a second commit that changes only the
 * limit while the replay still runs: the check keeps waiting for the
 * replay (the old routes are still counted), and the check at its end
 * reads the newest limit.
 */
static void af_pmax_second_limit_case(void)
{
	struct kept_session kept;
	uint64_t flags = peer_a->af_flags[AFI_IP][SAFI_UNICAST];

	case_start("a limit changed alone while the replay of an earlier commit runs");
	kept = session_up(peer_a, 0);
	SET_FLAG(peer_a->af_flags[AFI_IP][SAFI_UNICAST], PEER_FLAG_SOFT_RECONFIG);
	peer_a->pcount[AFI_IP][SAFI_UNICAST] = 20;
	bgp_session_hold();
	peer_maximum_prefix_set(peer_a, AFI_IP, SAFI_UNICAST, 30, MAXIMUM_PREFIX_THRESHOLD_DEFAULT,
				0, 0, false);
	peer_weight_set(peer_a, AFI_IP, SAFI_UNICAST, 7);
	bgp_session_release();
	probe_due("after the first release", "the check waiting",
		  CHECK_FLAG(peer_a->af_sflags[AFI_IP][SAFI_UNICAST], PEER_STATUS_PREFIX_DEFERRED),
		  PEER_STATUS_PREFIX_DEFERRED);
	bgp_session_hold();
	peer_maximum_prefix_set(peer_a, AFI_IP, SAFI_UNICAST, 15, MAXIMUM_PREFIX_THRESHOLD_DEFAULT,
				0, 0, false);
	bgp_session_release();
	nothing_due("after the second release");
	probe_due("after the second release", "the check waiting",
		  CHECK_FLAG(peer_a->af_sflags[AFI_IP][SAFI_UNICAST], PEER_STATUS_PREFIX_DEFERRED),
		  PEER_STATUS_PREFIX_DEFERRED);
	bgp_maximum_prefix_defer_end(peer_a, AFI_IP, SAFI_UNICAST);
	probe_due("at the end of the replay", "the number of NOTIFICATIONs", seen.sends, 1);
	if (seen.sends > 0)
		probe_due("at the end of the replay", "the subcode", seen.send[0].sub_code,
			  BGP_NOTIFY_CEASE_MAX_PREFIX);
	probe_set_running(false);
	bgp_soft_reconfig_table_task_cancel(bgp, NULL, peer_a);
	session_down(peer_a, &kept);
	UNSET_FLAG(peer_a->sflags, PEER_STATUS_PREFIX_OVERFLOW);
	peer_a->af_sflags[AFI_IP][SAFI_UNICAST] = 0;
	peer_a->pcount[AFI_IP][SAFI_UNICAST] = 0;
	peer_maximum_prefix_unset(peer_a, AFI_IP, SAFI_UNICAST);
	peer_weight_unset(peer_a, AFI_IP, SAFI_UNICAST);
	peer_a->af_flags[AFI_IP][SAFI_UNICAST] = flags;
	kept_to(peer_a, &kept.kept);
	case_end("a limit changed during a replay is checked at the replay's end");
}

/*
 * A lowered limit and a new weight in IPv4 unicast or labeled unicast, one
 * commit toward a peer that stores its routes, on a session of dynamic
 * capability with IPv6 unicast besides: the replay from storage runs on
 * the unicast RIB (bgp_rib_safi()) and the limit check waits for it. The
 * family deactivated before the replay ended: the session is reset (Cease
 * "configuration change"), the replay of the peer is cancelled at once and
 * the wait ends with the family, so that a later activation checks its
 * limit at every UPDATE again.
 */
static void af_pmax_cancel_case(safi_t safi)
{
	struct bgp_table *table = bgp->rib[AFI_IP][SAFI_UNICAST];
	struct kept_session kept;
	uint64_t flags;

	if (safi == SAFI_LABELED_UNICAST) {
		peer_deactivate(peer_a, AFI_IP, SAFI_UNICAST);
		assert(peer_activate(peer_a, AFI_IP, SAFI_LABELED_UNICAST) == 0);
		event_cancel(&peer_a->connection->t_start);
	}
	ipv6_on();
	flags = peer_a->af_flags[AFI_IP][safi];
	case_start(safi == SAFI_UNICAST
			   ? "a replay of unicast with a waiting limit check, deactivated"
			   : "a replay of labeled unicast with a waiting limit check, deactivated");
	kept = session_up(peer_a, PEER_CAP_DYNAMIC_RCV | PEER_CAP_DYNAMIC_ADV);
	SET_FLAG(peer_a->af_flags[AFI_IP][safi], PEER_FLAG_SOFT_RECONFIG);
	bgp_session_hold();
	peer_maximum_prefix_set(peer_a, AFI_IP, safi, 10, MAXIMUM_PREFIX_THRESHOLD_DEFAULT, 0, 0,
				false);
	peer_weight_set(peer_a, AFI_IP, safi, 7);
	bgp_session_release();
	probe_due("after the release", "the check waiting",
		  CHECK_FLAG(peer_a->af_sflags[AFI_IP][safi], PEER_STATUS_PREFIX_DEFERRED),
		  PEER_STATUS_PREFIX_DEFERRED);
	probe_due("after the release", "the replay of the peer on the unicast RIB",
		  table->soft_reconfig_peers &&
			  listnode_lookup(table->soft_reconfig_peers, peer_a) != NULL,
		  true);
	peer_deactivate(peer_a, AFI_IP, safi);
	probe_due("after the deactivation", "the number of NOTIFICATIONs", seen.sends, 1);
	send_due("after the deactivation", 0, peer_a, BGP_NOTIFY_CEASE_CONFIG_CHANGE, "");
	probe_due("after the deactivation", "the check waiting",
		  CHECK_FLAG(peer_a->af_sflags[AFI_IP][safi], PEER_STATUS_PREFIX_DEFERRED), 0);
	probe_due("after the deactivation", "the replay of the peer on the unicast RIB",
		  table->soft_reconfig_peers &&
			  listnode_lookup(table->soft_reconfig_peers, peer_a) != NULL,
		  false);
	probe_set_running(false);
	bgp_soft_reconfig_table_task_cancel(bgp, NULL, peer_a);
	stream_fifo_clean(peer_a->connection->obuf);
	session_down(peer_a, &kept);
	peer_a->af_sflags[AFI_IP][safi] = 0;
	peer_maximum_prefix_unset(peer_a, AFI_IP, safi);
	peer_weight_unset(peer_a, AFI_IP, safi);
	peer_a->af_flags[AFI_IP][safi] = flags;
	assert(peer_activate(peer_a, AFI_IP, SAFI_UNICAST) == 0);
	event_cancel(&peer_a->connection->t_start);
	ipv6_off();
	kept_to(peer_a, &kept.kept);
	case_end(safi == SAFI_UNICAST
			 ? "a cancelled replay of unicast ends the wait of the limit check"
			 : "a cancelled replay of labeled unicast ends the wait of the limit check");
}

/*
 * Two EVPN routes of r2 stored in the table of their RD 65002:1, which the
 * inbound route-map permits by "match evpn rd" (and denies the rest): both are
 * accepted. The limit of 2 that counts the rejected routes (force) holds
 * them: the recount of the rejected ones gives the route-map the
 * destination of each, as their arrival did, and finds none rejected.
 */
static void af_pmax_evpn_rd_case(void)
{
	static const char *const prefixes[] = { "203.0.113.0/24", "198.51.100.0/24" };
	struct prefix_evpn evp;
	struct prefix_rd prd;
	struct bgp_dest *dest;
	struct prefix ip;
	struct attr attr;
	size_t i;

	assert(peer_activate(peer_a, AFI_L2VPN, SAFI_EVPN) == 0);
	event_cancel(&peer_a->connection->t_start);
	policy_put("BY-RD", "accept rd 65002:1");
	assert(peer_route_map_set(peer_a, AFI_L2VPN, SAFI_EVPN, RMAP_IN, "BY-RD") == 0);
	assert(str2prefix_rd("65002:1", &prd));
	bgp_attr_default_set(&attr, bgp, BGP_ORIGIN_IGP);
	for (i = 0; i < array_size(prefixes); i++) {
		assert(str2prefix(prefixes[i], &ip));
		build_type5_prefix_from_ip_prefix(&evp, &ip);
		dest = bgp_afi_node_get(bgp->rib[AFI_L2VPN][SAFI_EVPN], AFI_L2VPN, SAFI_EVPN,
					(struct prefix *)&evp, &prd);
		bgp_adj_in_set(dest, peer_a, &attr, 0, NULL);
		bgp_dest_unlock_node(dest);
	}
	peer_a->pcount[AFI_L2VPN][SAFI_EVPN] = 2;
	peer_maximum_prefix_set(peer_a, AFI_L2VPN, SAFI_EVPN, 2, MAXIMUM_PREFIX_THRESHOLD_DEFAULT,
				0, 0, true);

	case_start("two EVPN routes the route-map accepts by their RD, the rejected counted");
	probe_due("at the check", "over the limit",
		  bgp_maximum_prefix_overflow(peer_a, AFI_L2VPN, SAFI_EVPN, 1), false);
	nothing_due("at the check");
	probe_set_running(false);
	bgp_clear_adj_in(peer_a, AFI_L2VPN, SAFI_EVPN);
	UNSET_FLAG(peer_a->sflags, PEER_STATUS_PREFIX_OVERFLOW);
	peer_a->af_sflags[AFI_L2VPN][SAFI_EVPN] = 0;
	peer_a->pcount[AFI_L2VPN][SAFI_EVPN] = 0;
	peer_maximum_prefix_unset(peer_a, AFI_L2VPN, SAFI_EVPN);
	peer_route_map_unset(peer_a, AFI_L2VPN, SAFI_EVPN, RMAP_IN);
	peer_deactivate(peer_a, AFI_L2VPN, SAFI_EVPN);
	event_cancel(&peer_a->connection->t_start);
	case_end("an EVPN route its RD admits is not counted as rejected");
}

/*
 * One route of r2 with ADD-PATH, 203.0.113.0/24 under the IDs 1 and 2,
 * stored as it came, with an inbound route-map that rejects everything.
 * ID 1 was accepted before and is still counted in the RIB: its new
 * attributes, which the route-map rejects, are stored, and the old path
 * goes only after the check, as bgp_update() leaves it at its check of a
 * rejected arrival. ID 2 is rejected and has no path. Two routes: the
 * limit of 2 that counts rejected routes holds them, the limit of 1 does
 * not (warning only, the flag of the limit reached is what the check
 * leaves).
 */
static void af_pmax_replaced_case(void)
{
	struct bgp_path_info *pi;
	struct bgp_dest *dest;
	struct prefix p;
	struct attr attr;

	policy_put("NONE-IN", "reject");
	assert(peer_route_map_set(peer_a, AFI_IP, SAFI_UNICAST, RMAP_IN, "NONE-IN") == 0);
	assert(str2prefix("203.0.113.0/24", &p));
	bgp_attr_default_set(&attr, bgp, BGP_ORIGIN_IGP);
	dest = bgp_afi_node_get(bgp->rib[AFI_IP][SAFI_UNICAST], AFI_IP, SAFI_UNICAST, &p, NULL);
	bgp_adj_in_set(dest, peer_a, &attr, 1, NULL);
	bgp_adj_in_set(dest, peer_a, &attr, 2, NULL);
	pi = info_make(ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, 0, peer_a, bgp_attr_intern(&attr), dest);
	pi->addpath_rx_id = 1;
	bgp_path_info_add(dest, pi);
	bgp_path_info_set_flag(dest, pi, BGP_PATH_VALID);
	assert(peer_a->pcount[AFI_IP][SAFI_UNICAST] == 1);

	case_start("an accepted route replaced by a rejected one, the rejected counted");
	peer_maximum_prefix_set(peer_a, AFI_IP, SAFI_UNICAST, 2, MAXIMUM_PREFIX_THRESHOLD_DEFAULT,
				1, 0, true);
	bgp_maximum_prefix_overflow(peer_a, AFI_IP, SAFI_UNICAST, 1);
	probe_due("at the check with the limit 2", "the limit reached",
		  CHECK_FLAG(peer_a->af_sflags[AFI_IP][SAFI_UNICAST], PEER_STATUS_PREFIX_LIMIT), 0);
	peer_maximum_prefix_set(peer_a, AFI_IP, SAFI_UNICAST, 1, MAXIMUM_PREFIX_THRESHOLD_DEFAULT,
				1, 0, true);
	bgp_maximum_prefix_overflow(peer_a, AFI_IP, SAFI_UNICAST, 1);
	probe_due("at the check with the limit 1", "the limit reached",
		  CHECK_FLAG(peer_a->af_sflags[AFI_IP][SAFI_UNICAST], PEER_STATUS_PREFIX_LIMIT),
		  PEER_STATUS_PREFIX_LIMIT);
	nothing_due("at the checks");
	probe_set_running(false);
	bgp_path_info_set_flag(dest, pi, BGP_PATH_REMOVED);
	bgp_path_info_reap(dest, pi);
	bgp_clear_adj_in(peer_a, AFI_IP, SAFI_UNICAST);
	bgp_dest_unlock_node(dest);
	peer_a->af_sflags[AFI_IP][SAFI_UNICAST] = 0;
	peer_maximum_prefix_unset(peer_a, AFI_IP, SAFI_UNICAST);
	peer_route_map_unset(peer_a, AFI_IP, SAFI_UNICAST, RMAP_IN);
	case_end("a route counted in the RIB is not counted again as rejected");
}

/*
 * One EVPN route of r2 stored with its label, which carries the VNI 100
 * (VXLAN), and an inbound route-map that permits "match evpn vni 100" and
 * denies the rest: accepted, one route counted. The limit of 1 that counts
 * the rejected routes holds it: the recount gives the route-map the
 * labels, as its arrival did, and finds it not rejected.
 */
static void af_pmax_evpn_vni_case(void)
{
	struct bgp_labels labels = { .num_labels = 1 };
	struct prefix_evpn evp;
	struct prefix_rd prd;
	struct bgp_dest *dest;
	struct prefix ip;
	struct attr attr;

	assert(peer_activate(peer_a, AFI_L2VPN, SAFI_EVPN) == 0);
	event_cancel(&peer_a->connection->t_start);
	policy_put("BY-VNI", "accept l3vni 100");
	assert(peer_route_map_set(peer_a, AFI_L2VPN, SAFI_EVPN, RMAP_IN, "BY-VNI") == 0);
	assert(str2prefix_rd("65002:1", &prd));
	bgp_attr_default_set(&attr, bgp, BGP_ORIGIN_IGP);
	attr.encap_tunneltype = BGP_ENCAP_TYPE_VXLAN;
	vni2label(100, &labels.label[0]);
	assert(str2prefix("203.0.113.0/24", &ip));
	build_type5_prefix_from_ip_prefix(&evp, &ip);
	dest = bgp_afi_node_get(bgp->rib[AFI_L2VPN][SAFI_EVPN], AFI_L2VPN, SAFI_EVPN,
				(struct prefix *)&evp, &prd);
	bgp_adj_in_set(dest, peer_a, &attr, 0, &labels);
	bgp_dest_unlock_node(dest);
	peer_a->pcount[AFI_L2VPN][SAFI_EVPN] = 1;
	peer_maximum_prefix_set(peer_a, AFI_L2VPN, SAFI_EVPN, 1, MAXIMUM_PREFIX_THRESHOLD_DEFAULT,
				0, 0, true);

	case_start("an EVPN route the route-map accepts by the VNI of its label, rejected counted");
	probe_due("at the check", "over the limit",
		  bgp_maximum_prefix_overflow(peer_a, AFI_L2VPN, SAFI_EVPN, 1), false);
	nothing_due("at the check");
	probe_set_running(false);
	bgp_clear_adj_in(peer_a, AFI_L2VPN, SAFI_EVPN);
	UNSET_FLAG(peer_a->sflags, PEER_STATUS_PREFIX_OVERFLOW);
	peer_a->af_sflags[AFI_L2VPN][SAFI_EVPN] = 0;
	peer_a->pcount[AFI_L2VPN][SAFI_EVPN] = 0;
	peer_maximum_prefix_unset(peer_a, AFI_L2VPN, SAFI_EVPN);
	peer_route_map_unset(peer_a, AFI_L2VPN, SAFI_EVPN, RMAP_IN);
	peer_deactivate(peer_a, AFI_L2VPN, SAFI_EVPN);
	event_cancel(&peer_a->connection->t_start);
	case_end("an EVPN route its label's VNI admits is not counted as rejected");
}

/* A lowered limit alone, held: no replay to wait for, the check runs at the release. */
static void af_pmax_now_case(void)
{
	struct kept_session kept;

	case_start("a lowered limit alone, held");
	kept = session_up(peer_a, 0);
	peer_a->pcount[AFI_IP][SAFI_UNICAST] = 20;
	bgp_session_hold();
	peer_maximum_prefix_set(peer_a, AFI_IP, SAFI_UNICAST, 10, MAXIMUM_PREFIX_THRESHOLD_DEFAULT,
				0, 0, false);
	nothing_due("while held");
	bgp_session_release();
	probe_due("after the release", "the number of NOTIFICATIONs", seen.sends, 1);
	if (seen.sends > 0)
		probe_due("after the release", "the subcode", seen.send[0].sub_code,
			  BGP_NOTIFY_CEASE_MAX_PREFIX);
	probe_set_running(false);
	session_down(peer_a, &kept);
	UNSET_FLAG(peer_a->sflags, PEER_STATUS_PREFIX_OVERFLOW);
	peer_a->af_sflags[AFI_IP][SAFI_UNICAST] = 0;
	peer_a->pcount[AFI_IP][SAFI_UNICAST] = 0;
	peer_maximum_prefix_unset(peer_a, AFI_IP, SAFI_UNICAST);
	kept_to(peer_a, &kept.kept);
	case_end("a limit check without a replay runs at the release");
}

/* peer_b over its limit of IPv4 unicast, Idle. */
static void overflow_set(struct peer *peer)
{
	SET_FLAG(peer->sflags, PEER_STATUS_PREFIX_OVERFLOW);
	peer->pmax_overflow_afi = AFI_IP;
	peer->pmax_overflow_safi = SAFI_UNICAST;
}

/*
 * The limit of the overflowing family changed while held: the overflow
 * ends, its BGP_Start comes at the release (as the classic end of an
 * overflow), not the hold's start (BGP_Stop).
 */
static void af_pmax_clear_case(void)
{
	struct kept_session kept = { .kept = kept_of(peer_b) };

	overflow_set(peer_b);
	case_start("the overflowing family's limit raised, held");
	bgp_session_hold();
	peer_maximum_prefix_set(peer_b, AFI_IP, SAFI_UNICAST, 100,
				MAXIMUM_PREFIX_THRESHOLD_DEFAULT, 0, 0, false);
	nothing_due("while held");
	probe_due("while held", "over the limit",
		  CHECK_FLAG(peer_b->sflags, PEER_STATUS_PREFIX_OVERFLOW), 0);
	bgp_session_release();
	probe_due("after the release", "the number of NOTIFICATIONs", seen.sends, 0);
	probe_due("after the release", "the number of events", seen.events, 1);
	start_due("after the release", 0, peer_b);
	probe_set_running(false);
	peer_maximum_prefix_unset(peer_b, AFI_IP, SAFI_UNICAST);
	kept_to(peer_b, &kept.kept);
	case_end("a cleared overflow starts the session at the release");
}

/*
 * IPv4 unicast overflowed: a limit of IPv4 multicast set and removed
 * leaves the overflow (no start, the session would trip again); the limit
 * of IPv4 unicast ends it, with one BGP_Start.
 */
static void af_pmax_owner_case(void)
{
	struct kept_session kept = { .kept = kept_of(peer_b) };

	overflow_set(peer_b);
	case_start("another family's limit while overflowed");
	peer_maximum_prefix_set(peer_b, AFI_IP, SAFI_MULTICAST, 100,
				MAXIMUM_PREFIX_THRESHOLD_DEFAULT, 0, 0, false);
	peer_maximum_prefix_unset(peer_b, AFI_IP, SAFI_MULTICAST);
	nothing_due("after another family's limit");
	probe_due("after another family's limit", "over the limit",
		  CHECK_FLAG(peer_b->sflags, PEER_STATUS_PREFIX_OVERFLOW),
		  PEER_STATUS_PREFIX_OVERFLOW);
	peer_maximum_prefix_set(peer_b, AFI_IP, SAFI_UNICAST, 100,
				MAXIMUM_PREFIX_THRESHOLD_DEFAULT, 0, 0, false);
	probe_due("after its own limit", "over the limit",
		  CHECK_FLAG(peer_b->sflags, PEER_STATUS_PREFIX_OVERFLOW), 0);
	probe_due("after its own limit", "the number of events", seen.events, 1);
	start_due("after its own limit", 0, peer_b);
	probe_set_running(false);
	peer_maximum_prefix_unset(peer_b, AFI_IP, SAFI_UNICAST);
	kept_to(peer_b, &kept.kept);
	case_end("only the overflowing family's limit ends the overflow");
}

/*
 * The paths limit 2 copied by the incoming connection at accept, 5
 * committed while the OPENs are exchanged: passive (the configured
 * connection in Active, the incoming one in OpenSent) and simultaneous
 * (both in OpenConfirm). Each connection that sent or will send 2 gets
 * the Cease "configuration change" at the release; the configured peer
 * holds 5.
 */
static void af_open_carried_case(bool simultaneous)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct kept_peer kept;
	struct peer *other;

	bgp_neighbor_af_paths_limit_set(peer_a, AFI_IP, SAFI_UNICAST, 2, &out);
	kept = kept_of(peer_a);
	other = incoming_make(peer_a, simultaneous ? OpenConfirm : OpenSent);
	case_start(simultaneous ? "a paths limit committed, both connections in OpenConfirm"
				: "a paths limit committed, the incoming connection in OpenSent");
	peer_a->connection->status = simultaneous ? OpenConfirm : Active;
	bgp_session_hold();
	bgp_neighbor_af_paths_limit_set(peer_a, AFI_IP, SAFI_UNICAST, 5, &out);
	nothing_due("while held");
	bgp_session_release();
	probe_due("after the release", "the number of NOTIFICATIONs", seen.sends,
		  simultaneous ? 2 : 1);
	send_due("after the release", 0, other, BGP_NOTIFY_CEASE_CONFIG_CHANGE, "");
	if (simultaneous) {
		send_due("after the release", 1, peer_a, BGP_NOTIFY_CEASE_CONFIG_CHANGE, "");
		probe_due("after the release", "the number of events", seen.events, 0);
	} else {
		/* the configured connection in Active may not get one: it stops */
		probe_due("after the release", "the number of events", seen.events, 1);
		stop_due("after the release", 0, peer_a);
	}
	probe_due("after the release", "the configured limit",
		  peer_a->addpath_paths_limit[AFI_IP][SAFI_UNICAST].send, 5);
	probe_due("after the release", "the incoming one's copy",
		  other->addpath_paths_limit[AFI_IP][SAFI_UNICAST].send, 2);
	probe_set_running(false);
	incoming_end(peer_a);
	peer_a->connection->status = Idle;
	bgp_neighbor_af_paths_limit_unset(peer_a, AFI_IP, SAFI_UNICAST, &out);
	bgp_cfg_out_fini(&out);
	kept_to(peer_a, &kept);
	case_end(simultaneous
			 ? "a paths limit committed in OpenConfirm resets both connections"
			 : "a paths limit committed resets the incoming connection in OpenSent");
}

/*
 * A neighbor whose sole family is IPv4 unreachability is active, and one
 * that negotiated only it is negotiated.
 */
static void unreach_case(void)
{
	struct kept_peer kept = kept_of(peer_b);

	peer_deactivate(peer_b, AFI_IP, SAFI_UNICAST);
	assert(peer_activate(peer_b, AFI_IP, SAFI_UNREACH) == 0);
	event_cancel(&peer_b->connection->t_start);
	case_start("unreachability alone");
	probe_due("configured", "the answer of peer_active()", peer_active(peer_b->connection),
		  BGP_PEER_ACTIVE);
	probe_due("not negotiated", "the answer of peer_active_nego()", peer_active_nego(peer_b),
		  false);
	peer_b->afc_nego[AFI_IP][SAFI_UNREACH] = 1;
	probe_due("negotiated", "the answer of peer_active_nego()", peer_active_nego(peer_b), true);
	peer_b->afc_nego[AFI_IP][SAFI_UNREACH] = 0;
	probe_set_running(false);
	peer_deactivate(peer_b, AFI_IP, SAFI_UNREACH);
	assert(peer_activate(peer_b, AFI_IP, SAFI_UNICAST) == 0);
	event_cancel(&peer_b->connection->t_start);
	kept_to(peer_b, &kept);
	case_end("unreachability alone is a family of the session");
}

/*
 * The community (8) moves from discard to treat-as-withdraw toward a peer
 * of route refresh that stores its routes: one ROUTE-REFRESH of IPv4
 * unicast, held (two calls, one commit) at the release and nothing while
 * held; without a hold one per call, each call its own hold. The stored
 * routes are not replayed: their parse dropped 8.
 */
static void af_attributes_case(bool held)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	uint64_t flags = peer_a->af_flags[AFI_IP][SAFI_UNICAST];
	struct kept_session kept;
	uint8_t code = BGP_ATTR_COMMUNITIES;

	peer_a->discard_attrs[code] = true;
	case_start(held ? "the community moved to treat-as-withdraw, held"
			: "the community moved to treat-as-withdraw, two commands");
	kept = session_up(peer_a, PEER_CAP_REFRESH_RCV);
	SET_FLAG(peer_a->af_flags[AFI_IP][SAFI_UNICAST], PEER_FLAG_SOFT_RECONFIG);
	if (held)
		bgp_session_hold();
	bgp_neighbor_path_attribute_discard_unset(peer_a, &code, 1, &out);
	bgp_neighbor_path_attribute_treat_as_withdraw_set(peer_a, &code, 1, &out);
	if (held) {
		probe_due("while held", "the number of acts", seen.acts, 0);
		bgp_session_release();
	}
	nothing_due("after it");
	probe_due("after it", "the number of acts", seen.acts, held ? 1 : 2);
	act_due("after it", 0, "bgp_route_refresh_send", peer_a, AFI_IP, SAFI_UNICAST);
	if (!held)
		act_due("after it", 1, "bgp_route_refresh_send", peer_a, AFI_IP, SAFI_UNICAST);
	probe_set_running(false);
	session_down(peer_a, &kept);
	peer_a->discard_attrs[code] = false;
	peer_a->withdraw_attrs[code] = false;
	peer_a->af_flags[AFI_IP][SAFI_UNICAST] = flags;
	bgp_cfg_out_fini(&out);
	kept_to(peer_a, &kept.kept);
	case_end(held ? "an attribute list change held is one ROUTE-REFRESH per family"
		      : "each attribute list command is one ROUTE-REFRESH per family");
}

/*
 * The same move toward a peer of neither route refresh nor a reset of its
 * own: one Cease "configuration change" at the release, the storage
 * notwithstanding.
 */
static void af_attributes_reset_case(void)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	uint64_t flags = peer_a->af_flags[AFI_IP][SAFI_UNICAST];
	struct kept_session kept;
	uint8_t code = BGP_ATTR_COMMUNITIES;

	peer_a->discard_attrs[code] = true;
	case_start("the community moved to treat-as-withdraw, held, toward a peer without refresh");
	kept = session_up(peer_a, 0);
	SET_FLAG(peer_a->af_flags[AFI_IP][SAFI_UNICAST], PEER_FLAG_SOFT_RECONFIG);
	bgp_session_hold();
	bgp_neighbor_path_attribute_discard_unset(peer_a, &code, 1, &out);
	bgp_neighbor_path_attribute_treat_as_withdraw_set(peer_a, &code, 1, &out);
	nothing_due("while held");
	bgp_session_release();
	probe_due("after the release", "the number of NOTIFICATIONs", seen.sends, 1);
	send_due("after the release", 0, peer_a, BGP_NOTIFY_CEASE_CONFIG_CHANGE, "");
	probe_due("after the release", "the number of acts", seen.acts, 0);
	probe_set_running(false);
	session_down(peer_a, &kept);
	peer_a->discard_attrs[code] = false;
	peer_a->withdraw_attrs[code] = false;
	peer_a->af_flags[AFI_IP][SAFI_UNICAST] = flags;
	bgp_cfg_out_fini(&out);
	kept_to(peer_a, &kept.kept);
	case_end("an attribute list change toward a peer without refresh is one reset");
}

/*
 * route-server-client of IPv6 unicast, active but not negotiated by the
 * session: no Cease (the flag's action is a reset, peer_change_action()).
 */
static void af_reset_not_negotiated_case(void)
{
	uint64_t flags = peer_a->af_flags[AFI_IP6][SAFI_UNICAST];
	uint64_t overrides = peer_a->af_flags_override[AFI_IP6][SAFI_UNICAST];
	struct kept_session kept;

	ipv6_on();
	case_start("route-server-client in a family not negotiated");
	kept = session_up(peer_a, PEER_CAP_REFRESH_RCV);
	peer_a->afc_nego[AFI_IP6][SAFI_UNICAST] = 0;
	assert(peer_af_flag_set(peer_a, AFI_IP6, SAFI_UNICAST, PEER_FLAG_RSERVER_CLIENT) == 0);
	nothing_due("after it");
	probe_due("after it", "the number of acts", seen.acts, 0);
	probe_set_running(false);
	session_down(peer_a, &kept);
	peer_a->af_flags[AFI_IP6][SAFI_UNICAST] = flags;
	peer_a->af_flags_override[AFI_IP6][SAFI_UNICAST] = overrides;
	ipv6_off();
	kept_to(peer_a, &kept.kept);
	case_end("a reset for a family not negotiated does not happen");
}

/*
 * A lowered limit and a new weight of IPv4 VPN in one commit toward a peer
 * that stores its routes: the walk of the stored routes of VPN ends before
 * the replay returns, the check runs once at its end (the Cease "maximum
 * number of prefixes reached") and nothing waits after the release.
 */
static void af_pmax_vpn_case(void)
{
	struct kept_session kept;
	uint64_t flags;

	assert(peer_activate(peer_a, AFI_IP, SAFI_MPLS_VPN) == 0);
	event_cancel(&peer_a->connection->t_start);
	flags = peer_a->af_flags[AFI_IP][SAFI_MPLS_VPN];
	case_start("a lowered limit and a replay from the stored routes of VPN, held");
	kept = session_up(peer_a, 0);
	SET_FLAG(peer_a->af_flags[AFI_IP][SAFI_MPLS_VPN], PEER_FLAG_SOFT_RECONFIG);
	peer_a->pcount[AFI_IP][SAFI_MPLS_VPN] = 20;
	bgp_session_hold();
	peer_maximum_prefix_set(peer_a, AFI_IP, SAFI_MPLS_VPN, 10,
				MAXIMUM_PREFIX_THRESHOLD_DEFAULT, 0, 0, false);
	peer_weight_set(peer_a, AFI_IP, SAFI_MPLS_VPN, 7);
	nothing_due("while held");
	bgp_session_release();
	probe_due("after the release", "the number of NOTIFICATIONs", seen.sends, 1);
	if (seen.sends > 0)
		probe_due("after the release", "the subcode", seen.send[0].sub_code,
			  BGP_NOTIFY_CEASE_MAX_PREFIX);
	probe_due("after the release", "the check waiting",
		  CHECK_FLAG(peer_a->af_sflags[AFI_IP][SAFI_MPLS_VPN], PEER_STATUS_PREFIX_DEFERRED),
		  0);
	probe_set_running(false);
	session_down(peer_a, &kept);
	UNSET_FLAG(peer_a->sflags, PEER_STATUS_PREFIX_OVERFLOW);
	peer_a->af_sflags[AFI_IP][SAFI_MPLS_VPN] = 0;
	peer_a->pcount[AFI_IP][SAFI_MPLS_VPN] = 0;
	peer_maximum_prefix_unset(peer_a, AFI_IP, SAFI_MPLS_VPN);
	peer_weight_unset(peer_a, AFI_IP, SAFI_MPLS_VPN);
	peer_a->af_flags[AFI_IP][SAFI_MPLS_VPN] = flags;
	peer_deactivate(peer_a, AFI_IP, SAFI_MPLS_VPN);
	event_cancel(&peer_a->connection->t_start);
	kept_to(peer_a, &kept.kept);
	case_end("a limit check after a replay that ended at once waits for nothing");
}

/*
 * The extended next hop and an outbound flag of IPv4 unicast in one commit
 * on a session of dynamic capability: at the release one Cease
 * "configuration change", no capability and no outbound work (the next hops
 * of every family change, which only an OPEN gives).
 */
static void af_enhe_out_case(void)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	uint64_t af_flags = peer_a->af_flags[AFI_IP][SAFI_UNICAST];
	uint64_t af_overrides = peer_a->af_flags_override[AFI_IP][SAFI_UNICAST];
	uint64_t af_cap = peer_a->af_cap[AFI_IP][SAFI_UNICAST];
	struct kept_session kept;

	case_start("the extended next hop and an outbound flag, held");
	kept = session_up(peer_a, PEER_CAP_DYNAMIC_RCV | PEER_CAP_DYNAMIC_ADV);
	bgp_session_hold();
	bgp_neighbor_capability_enhe_set(peer_a, &out);
	assert(peer_af_flag_set(peer_a, AFI_IP, SAFI_UNICAST, PEER_FLAG_AS_PATH_UNCHANGED) == 0);
	nothing_due("while held");
	probe_due("while held", "the number of acts", seen.acts, 0);
	bgp_session_release();
	probe_due("after the release", "the number of NOTIFICATIONs", seen.sends, 1);
	if (seen.sends > 0)
		probe_due("after the release", "the subcode", seen.send[0].sub_code,
			  BGP_NOTIFY_CEASE_CONFIG_CHANGE);
	probe_due("after the release", "the number of acts", seen.acts, 0);
	probe_set_running(false);
	stream_fifo_clean(peer_a->connection->obuf);
	session_down(peer_a, &kept);
	peer_a->af_flags[AFI_IP][SAFI_UNICAST] = af_flags;
	peer_a->af_flags_override[AFI_IP][SAFI_UNICAST] = af_overrides;
	peer_a->af_cap[AFI_IP][SAFI_UNICAST] = af_cap;
	bgp_cfg_out_fini(&out);
	kept_to(peer_a, &kept.kept);
	case_end("the extended next hop's change is one reset, dynamic capability or not");
}

/*
 * A peer made while it has no session yet, as a dynamic neighbor at its
 * accept: its maker sets it inside bgp_session_hold_new(). Made and
 * deleted outside a case.
 */
static struct peer *new_peer_make(void)
{
	union sockunion su;
	struct peer *peer;

	assert(str2sockunion("192.0.2.9", &su) == 0);
	peer = peer_create(&su, NULL, bgp, 65009, AS_SPECIFIED, NULL, true, NULL,
			   CONNECTION_INCOMING);
	SET_FLAG(peer->flags, PEER_FLAG_DYNAMIC_NEIGHBOR);
	return peer;
}

static void new_peer_case(void)
{
	struct kept_peer kept = kept_of(peer_b);
	struct peer *peer = new_peer_make();
	uint8_t last_reset = peer->last_reset;

	case_start("the hold of a new peer");
	bgp_session_hold_new(peer);
	probe_due("while held", "the hold", bgp_session_held(), true);
	probe_due("while held", "another peer taken", peer_a->session_plan != NULL, false);
	bgp_session_reset(peer);
	peer_set_last_reset(peer, PEER_DOWN_PASSWORD_CHANGE);
	probe_due("while held", "the record", bgp_session_recorded(peer), BGP_SESSION_RESET);
	probe_due("while held", "a family act recorded",
		  bgp_session_record_af(peer, AFI_IP, SAFI_UNICAST, BGP_SESSION_AF_OUT), true);
	bgp_session_release();
	nothing_due("after the release");
	probe_due("after the release", "the diagnostic", peer->last_reset, last_reset);
	case_end("a new peer gets no action and no family act at the release");

	case_start("the hold of a new peer inside a hold");
	bgp_session_hold();
	bgp_session_hold_new(peer);
	bgp_session_reset(peer);
	bgp_session_reset(peer_b);
	bgp_session_release();
	probe_due("after the inner release", "the hold", bgp_session_held(), true);
	bgp_session_release();
	probe_due("after the outer release", "the number of events", seen.events, 1);
	stop_due("after the outer release", 0, peer_b);
	probe_due("after the outer release", "the number of NOTIFICATIONs", seen.sends, 0);
	kept_to(peer_b, &kept);
	case_end("inside a hold the new peer gets nothing, the others their action");

	peer_delete(peer);
}

/*
 * The cost of the hold with many configured peers: the outermost take
 * makes a plan for every one of them and the release walks them all.
 * Printed, not judged: the number is the machine's and the build's.
 */
#define MANY_PEERS  1000
#define MANY_ROUNDS 100

static void many_peers_case(void)
{
	struct timeval start;
	struct peer *peer;
	char line[64];
	char *more, *tree;
	int64_t usecs;
	unsigned int i;

	more = XCALLOC(MTYPE_TMP, MANY_PEERS * 64);
	for (i = 0; i < MANY_PEERS; i++) {
		snprintfrr(line, sizeof(line),
			   "{\"address\":\"198.18.%u.%u\",\"remote-as\":65010},", i / 250,
			   i % 250 + 1);
		strlcat(more, line, MANY_PEERS * 64);
	}
	tree = XCALLOC(MTYPE_TMP, MANY_PEERS * 64 + 512);
	snprintfrr(tree, MANY_PEERS * 64 + 512, FIXTURE("%s"), more);
	assert(model_committed(tree));
	XFREE(MTYPE_TMP, tree);
	XFREE(MTYPE_TMP, more);
	case_start("one take and release of the hold over many peers");
	monotime(&start);
	for (i = 0; i < MANY_ROUNDS; i++) {
		bgp_session_hold();
		bgp_session_release();
	}
	usecs = monotime_since(&start, NULL);
	nothing_due("after the releases");
	case_end("a hold over many peers does nothing");
	printf("session hold: one take and release over %u peers: %lld us\n", listcount(bgp->peer),
	       (long long)(usecs / MANY_ROUNDS));

	peer = new_peer_make();
	case_start("one hold of a new peer beside many peers");
	monotime(&start);
	for (i = 0; i < MANY_ROUNDS; i++) {
		bgp_session_hold_new(peer);
		bgp_session_release();
	}
	usecs = monotime_since(&start, NULL);
	nothing_due("after the releases");
	case_end("the hold of a new peer beside many peers does nothing");
	printf("session hold: one take and release of a new peer beside %u peers: %lld us\n",
	       listcount(bgp->peer) - 1, (long long)(usecs / MANY_ROUNDS));
	peer_delete(peer);
}

static struct peer *lookup(const char *address)
{
	union sockunion su;

	assert(str2sockunion(address, &su) == 0);
	return peer_lookup(bgp, &su);
}

int main(void)
{
	model_process_startup();
	assert(model_committed(FIXTURE("")));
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
	down_before_and_after_case(true);
	down_before_and_after_case(false);
	reason_case(false);
	reason_case(true);
	family_opened_case();
	family_incoming_case();
	af_in_case();
	af_filter_case(true, true, true);
	af_filter_case(false, true, true);
	af_filter_case(true, false, true);
	af_filter_case(false, false, true);
	af_filter_case(true, true, false);
	af_filter_case(false, true, false);
	af_in_reset_case(false);
	af_in_reset_case(true);
	af_in_not_negotiated_case(false);
	af_in_not_negotiated_case(true);
	af_in_labeled_case();
	af_weight_labeled_case(false);
	af_weight_labeled_case(true);
	af_store_labeled_case();
	af_paths_limit_case(true);
	af_paths_limit_case(false);
	af_paths_limit_not_negotiated_case(true, false);
	af_paths_limit_not_negotiated_case(false, false);
	af_paths_limit_not_negotiated_case(true, true);
	af_paths_limit_not_negotiated_case(false, true);
	af_family_reset_case(true, true, false, false);
	af_family_reset_case(true, true, true, false);
	af_family_reset_case(true, true, true, true);
	af_family_reset_case(true, false, false, false);
	af_family_reset_case(true, false, true, true);
	af_family_reset_case(false, true, false, false);
	af_family_reset_case(false, true, true, false);
	af_family_reset_case(false, true, true, true);
	af_family_reset_case(false, false, false, false);
	af_family_reset_case(false, false, true, true);
	af_replay_mark_case();
	af_pmax_deferred_case();
	af_pmax_second_limit_case();
	af_pmax_cancel_case(SAFI_UNICAST);
	af_pmax_cancel_case(SAFI_LABELED_UNICAST);
	af_pmax_evpn_rd_case();
	af_pmax_evpn_vni_case();
	af_pmax_replaced_case();
	af_pmax_now_case();
	af_pmax_clear_case();
	af_pmax_owner_case();
	af_open_carried_case(false);
	af_open_carried_case(true);
	unreach_case();
	af_attributes_case(true);
	af_attributes_case(false);
	af_attributes_reset_case();
	af_reset_not_negotiated_case();
	af_pmax_vpn_case();
	af_enhe_out_case();
	new_peer_case();
	many_peers_case();

	model_process_shutdown();
	return probe_failed();
}
