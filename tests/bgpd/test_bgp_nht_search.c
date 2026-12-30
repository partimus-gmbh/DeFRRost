// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Breadth first through what can happen to a neighbor and its next hop, on
 * bgpd's own entries, requests, starts and stops: which entry the neighbor
 * holds, what it is told, to which of its connections, and when it dials: with
 * a good next hop, and beside an incoming connection only after a wait.
 *
 * The process is a model bgpd (test_bgp_model_process.h). Zebra is a table of
 * questions, whose answers come when the search gives them. The events of
 * both connections are one queue, in the order of the event loop, and an
 * answer may be read before any of them. A sequence of acts is run from its
 * beginning each time, a state that was seen is not followed again. Every
 * search runs with each combination of: a dial that fails at once or later,
 * zebra seen or never.
 *
 * A model, not seen by this program: sockets, the OPEN and all that follows
 * (a connection goes from Connect to OpenSent and on by its status), the
 * routes of the neighbor, timers (a start and a retry of a timer are acts),
 * link-local addresses, a dynamic neighbor. A takeover is that of bgpd, by the
 * KEEPALIVE that establishes the incoming connection.
 */

#include <zebra.h>

#include <fcntl.h>

#include "frrevent.h"
#include "jhash.h"
#include "network.h"
#include "printfrr.h"
#include "sockunion.h"
#include "vrf.h"
#include "zclient.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_nexthop.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_zebra.h"
#include "bgpd/bgp_zebra_assoc.h"

#include "tests/bgpd/test_bgp_model_process.h"
#include "tests/bgpd/test_bgp_nht_search.h"

#define RED_ID 42
#define DEPTH  5
#define STATES (1 << 20)

/* the neighbor's two addresses, and who sends the path through the first */
static const char *const addresses[] = { "192.0.2.2", "192.0.2.3" };
#define INTERNAL "192.0.2.4"

static struct bgp *red;
static struct peer *peer;
static struct bgp_path_info *path;
static int zebra_sock;

static bool bad;
static char acts_so_far[128];

static void check(const char *rule, bool holds)
{
	if (holds)
		return;
	if (!bad)
		printf("  broken: %s, after%s\n", rule, acts_so_far);
	bad = true;
}

/* ------------------------------------------------------------------ */
/* zebra                                                              */
/* ------------------------------------------------------------------ */

enum reach { NO_ROUTE, ROUTE, BLACKHOLE_ROUTE };

struct question {
	int address;
	bool connected;
	bool due;
};

static struct question questions[4];
static unsigned int nquestions;
static enum reach reach[2];
static bool zebra_up, zebra_seen, vrf_there;

enum zclient_send_status __wrap_zclient_send_rnh_id(struct zclient *zclient, int command,
						    const struct prefix *p, safi_t safi,
						    bool connected, bool resolve_via_default,
						    vrf_id_t vrf_id, uint64_t id)
{
	struct prefix second;
	unsigned int i;
	int address;

	if (vrf_id != RED_ID)
		return ZCLIENT_SEND_SUCCESS;
	assert(str2prefix(addresses[1], &second));
	address = prefix_same(p, &second);
	for (i = 0; i < nquestions; i++)
		if (questions[i].address == address && questions[i].connected == connected)
			break;
	if (command == ZEBRA_NEXTHOP_UNREGISTER) {
		if (i < nquestions)
			questions[i] = questions[--nquestions];
		return ZCLIENT_SEND_SUCCESS;
	}
	if (i == nquestions) {
		assert(nquestions < array_size(questions));
		questions[nquestions++] = (struct question){ address, connected };
	}
	questions[i].due = true;
	return ZCLIENT_SEND_SUCCESS;
}

int __wrap_bgp_zebra_num_connects(void)
{
	return zebra_seen;
}

static void answer(struct question *q)
{
	struct zapi_nht_answer header = { .producer = ZAPI_NHT_PRODUCER_RIB };
	struct zapi_route nhr = { .safi = SAFI_UNICAST, .type = ZEBRA_ROUTE_OSPF };
	enum reach how = reach[q->address];
	struct prefix match;

	q->due = false;
	header.id = red->zassoc.id;
	header.flags = q->connected ? ZAPI_NHT_CONNECTED : 0;
	assert(str2prefix(addresses[q->address], &match));
	nhr.prefix = match;
	/* the route is of a protocol, no connected one */
	if (how != NO_ROUTE && !q->connected) {
		nhr.nexthop_num = 1;
		nhr.nexthops[0].vrf_id = RED_ID;
		nhr.nexthops[0].type = how == ROUTE ? NEXTHOP_TYPE_IFINDEX : NEXTHOP_TYPE_BLACKHOLE;
		nhr.nexthops[0].ifindex = how == ROUTE ? 5 : 0;
	}
	bgp_nexthop_update(vrf_lookup_by_id(RED_ID), &match, &nhr, &header);
}

/* ------------------------------------------------------------------ */
/* the event loop and the socket                                      */
/* ------------------------------------------------------------------ */

static bool searching;

/*
 * An event of a connection, or the end of what its dial waits for, or without
 * a connection the request of the neighbor.
 */
static struct queued {
	struct peer_connection *connection;
	int event;
	struct event **ref;
	void (*fn)(struct event *event);
} queue[16];
static unsigned int nqueue;
static struct event scheduled;

void __wrap__event_add_event(const struct xref_eventsched *xref, struct event_loop *master,
			     void (*fn)(struct event *event), void *arg, int val,
			     struct event **ref)
{
	struct peer_connection *connection = fn == bgp_event ? arg : NULL;

	if (!searching) {
		__real__event_add_event(xref, master, fn, arg, val, ref);
		return;
	}
	/* the end of what the dial waits for */
	if (!connection && arg == peer->connection && peer->connection->dial_waits)
		connection = arg;
	if ((!connection && arg != peer) || (ref && *ref))
		return;
	if (ref)
		*ref = &scheduled;
	if (fn == bgp_event && val == ConnectRetry_timer_expired)
		check("no retry for a connection with a socket", connection->fd < 0);
	assert(nqueue < array_size(queue));
	queue[nqueue++] = (struct queued){ connection, val, ref, fn == bgp_event ? NULL : fn };
}

void __wrap__event_add_read_write(const struct xref_eventsched *xref, struct event_loop *master,
				  void (*fn)(struct event *event), void *arg, int fd,
				  struct event **ref)
{
	if (!searching)
		__real__event_add_read_write(xref, master, fn, arg, fd, ref);
}

/*
 * The io thread gets nothing to do in the search. A cancel at it waits for the
 * thread to wake up and answer, twice for each connection that stops.
 */
void __wrap_event_cancel_async(struct event_loop *master, struct event **event, void *arg)
{
	if (!searching || !event || *event)
		__real_event_cancel_async(master, event, arg);
}

static void unqueue(unsigned int i)
{
	if (queue[i].ref)
		*queue[i].ref = NULL;
	nqueue--;
	memmove(&queue[i], &queue[i + 1], (nqueue - i) * sizeof(queue[0]));
}

void __wrap_event_cancel(struct event **event)
{
	if (!event || *event != &scheduled) {
		__real_event_cancel(event);
		return;
	}
	for (unsigned int i = 0; i < nqueue; i++)
		if (queue[i].ref == event) {
			unqueue(i);
			return;
		}
	assert(!"the event is in the queue");
}

void __wrap_event_cancel_event_ready(struct event_loop *master, void *arg)
{
	for (unsigned int i = 0; i < nqueue;)
		if (queue[i].connection == arg)
			unqueue(i);
		else
			i++;
	__real_event_cancel_event_ready(master, arg);
}

/* no address of a socket is known, and no next hop to derive from it */
int __wrap_bgp_getsockname(struct peer_connection *connection)
{
	return 0;
}

/* and none has a hop limit */
int __wrap_bgp_set_socket_ttl(struct peer_connection *connection)
{
	return 0;
}

static bool dial_fails_at_once;
static unsigned int ndials;

static void socket_opens(struct peer_connection *connection)
{
	connection->fd = open("/dev/null", O_RDWR);
	assert(connection->fd >= 0);
}

enum connect_result __wrap_bgp_connect(struct peer_connection *connection)
{
	ndials++;
	if (dial_fails_at_once)
		return connect_error;
	socket_opens(connection);
	return connect_in_progress;
}

static struct told {
	const struct peer_connection *connection;
	bool up;
} told[8];
static unsigned int ntold;

void __wrap_bgp_fsm_nht_update(struct peer_connection *connection, struct peer *to,
			       bool has_valid_nexthops, bool was_up)
{
	assert(ntold < array_size(told));
	told[ntold++] = (struct told){ connection, has_valid_nexthops };
	__real_bgp_fsm_nht_update(connection, to, has_valid_nexthops, was_up);
}

static unsigned int told_of(const struct peer_connection *connection, bool up)
{
	unsigned int n = 0;

	for (unsigned int i = 0; i < ntold; i++)
		n += told[i].connection == connection && told[i].up == up;
	return n;
}

/* ------------------------------------------------------------------ */
/* the acts                                                           */
/* ------------------------------------------------------------------ */

enum act {
	TIMER, /* of a start or a retry */
	RUN,   /* the next event of the queue */
	DIAL_SUCCEEDS,
	DIAL_FAILS,
	SESSION_ENDS,
	ACCEPT,
	INCOMING_OPENS,
	INCOMING_ENDS,
	TAKEOVER,
	ANSWER,
	ANSWER_SECOND,
	NO_ROUTE_TO,
	ROUTE_TO,
	BLACKHOLE_TO,
	ROUTE_TO_SECOND,
	ADDRESS_FIRST,
	ADDRESS_SECOND,
	ADDRESS_NONE,
	RULE_TURNS, /* the neighbor needs a connected route, or takes any */
	PATH_COMES, /* through the first address, by a connected route */
	PATH_COMES_BY_ANY,
	PATH_GOES,
	VRF_TURNS,
	ZEBRA_TURNS,
	ACTS,
};

/* the attempt that runs began without a good next hop, or its neighbor moved */
static bool owed;
/* the last word of its entry was that the next hop is up, whatever is known now */
static bool was_up;

static enum bgp_nht_known known(void)
{
	const struct bgp_nexthop_cache *bnc = peer->nht_entry;

	if (!bnc || !CHECK_FLAG(bnc->flags, BGP_NEXTHOP_ANSWERED))
		return BGP_NHT_UNKNOWN;
	if (CHECK_FLAG(bnc->flags, BGP_NEXTHOP_VALID) &&
	    bnc->nexthop->type != NEXTHOP_TYPE_BLACKHOLE)
		return BGP_NHT_UP;
	return BGP_NHT_DOWN;
}

static struct peer *incoming_of(void)
{
	return peer_incoming(peer);
}

static void accept_one(void)
{
	union sockunion su = peer->connection->su;
	struct peer *incoming;

	if (peer->doppelganger)
		peer_delete(peer->doppelganger);
	incoming = peer_create(&su, NULL, red, peer->as, peer->as_type, NULL, false, NULL,
			       CONNECTION_INCOMING);
	peer_xfer_config(incoming, peer);
	incoming->doppelganger = peer;
	peer->doppelganger = incoming;
	socket_opens(incoming->connection);
	event_cancel(&incoming->connection->t_start);
	incoming->connection->status = Active;
}

/* as bgp_peer_conf_if_to_su_update(): the address is the key of the connection */
static void address_set(int i)
{
	union sockunion su = { .sa.sa_family = AF_UNSPEC };

	if (i >= 0)
		assert(str2sockunion(addresses[i], &su) == 0);
	bgp_connection_hash_del(peer->connection);
	peer->connection->su = su;
	bgp_connection_hash_add(peer->connection);
}

static void address(int i)
{
	address_set(i);
	if (peer->nht_entry)
		bgp_peer_nht_sync(peer, BGP_PEER_NHT_ATTACHED);
}

static bool is_at(int i)
{
	union sockunion su;

	if (i < 0)
		return peer->connection->su.sa.sa_family == AF_UNSPEC;
	assert(str2sockunion(addresses[i], &su) == 0);
	return sockunion_same(&su, &peer->connection->su);
}

static bool needs_connected(void)
{
	return peer->ttl == BGP_DEFAULT_TTL;
}

/* its entry asks by its rule: seen only right after it asked, a path changes it too */
static bool asks_by_rule(void)
{
	return !peer->nht_entry ||
	       !!CHECK_FLAG(peer->nht_entry->flags, BGP_NEXTHOP_CONNECTED) == needs_connected();
}

static void route(int i, enum reach how)
{
	reach[i] = how;
	for (unsigned int q = 0; q < nquestions; q++)
		if (questions[q].address == i)
			questions[q].due = true;
}

static void registers(void)
{
	bgp_nht_assoc_open(red);
	bgp_nht_register_nexthops(red);
}

/* The path asks for its next hop, as one of a neighbor that needs it connected or not */
static void path_asks(bool connected)
{
	enum bgp_peer_sort sort = path->peer->sort;
	int ttl = path->peer->ttl;

	if (connected) {
		path->peer->sort = BGP_PEER_EBGP;
		path->peer->ttl = BGP_DEFAULT_TTL;
	}
	bgp_path_nht_sync(path);
	path->peer->sort = sort;
	path->peer->ttl = ttl;
}

/* false: nothing to do, the act does not fit the state */
static bool perform(enum act act)
{
	struct peer_connection *own = peer->connection;
	struct peer *incoming = incoming_of();
	struct queued next;
	int to;

	switch (act) {
	case TIMER:
		/* where bgp_timer_set() has one that runs out before the queue is empty */
		if (own->status == Idle && vrf_there && peer_active(own) == BGP_PEER_ACTIVE)
			bgp_event_update(own, BGP_Start);
		else if (own->status == Active && own->fd < 0 && !own->t_nht_retry)
			bgp_event_update(own, ConnectRetry_timer_expired);
		else
			return false;
		return true;
	case RUN:
		if (!nqueue)
			return false;
		next = queue[0];
		unqueue(0);
		if (next.fn) {
			struct event event = { .arg = next.connection };

			if (!next.connection)
				event.arg = peer;
			next.fn(&event);
			if (!next.connection)
				check("the request asks by the rule of now", asks_by_rule());
			return true;
		}
		if (next.event == ConnectRetry_timer_expired)
			check("a retry finds a connection that waits",
			      next.connection->status == Active);
		bgp_event_update(next.connection, next.event);
		return true;
	case DIAL_SUCCEEDS:
	case DIAL_FAILS:
		if (own->status != Connect || own->fd < 0)
			return false;
		if (act == DIAL_SUCCEEDS)
			own->status = OpenSent;
		else
			BGP_EVENT_ADD(own, TCP_connection_open_failed);
		return true;
	case SESSION_ENDS:
		if (own->status < OpenSent || own->status > Established)
			return false;
		bgp_event_update(own, TCP_connection_closed);
		return true;
	case ACCEPT:
		/* none while an established session is cleared, as bgp_accept() */
		if (own->status >= Established || is_at(-1))
			return false;
		accept_one();
		return true;
	case INCOMING_OPENS:
		if (!incoming || incoming->connection->status != Active)
			return false;
		incoming->connection->status = OpenConfirm;
		return true;
	case INCOMING_ENDS:
		if (!incoming)
			return false;
		bgp_event_update(incoming->connection, TCP_connection_closed);
		return true;
	case TAKEOVER:
		if (!incoming || incoming->connection->status != OpenConfirm ||
		    own->status >= Established)
			return false;
		bgp_event_update(incoming->connection, Receive_KEEPALIVE_message);
		return true;
	case ANSWER:
	case ANSWER_SECOND:
		if (nquestions <= act - ANSWER || !questions[act - ANSWER].due || !zebra_up ||
		    !vrf_there)
			return false;
		answer(&questions[act - ANSWER]);
		return true;
	case NO_ROUTE_TO:
	case ROUTE_TO:
	case BLACKHOLE_TO:
		if (reach[0] == act - NO_ROUTE_TO)
			return false;
		route(0, act - NO_ROUTE_TO);
		return true;
	case ROUTE_TO_SECOND:
		route(1, reach[1] == ROUTE ? NO_ROUTE : ROUTE);
		return true;
	case ADDRESS_FIRST:
	case ADDRESS_SECOND:
	case ADDRESS_NONE:
		/* the acts of the addresses follow each other, none is -1 */
		to = act == ADDRESS_NONE ? -1 : (int)act - (int)ADDRESS_FIRST;
		if (is_at(to))
			return false;
		address(to);
		return true;
	case RULE_TURNS:
		/* as the writers of the hop limit do */
		peer->ttl = needs_connected() ? 5 : BGP_DEFAULT_TTL;
		bgp_peer_nht_request(peer);
		check("a neighbor with an entry has a request",
		      !peer->nht_entry == !peer->t_nht_request);
		return true;
	case PATH_COMES:
	case PATH_COMES_BY_ANY:
		path_asks(act == PATH_COMES);
		return true;
	case PATH_GOES:
		if (!path->nexthop)
			return false;
		bgp_unlink_nexthop(path);
		return true;
	case VRF_TURNS:
		if (vrf_there) {
			bgp_nht_assoc_end(red, BGP_ZA_ID_CHANGE);
			bgp_cleanup_nexthops(red);
			nquestions = 0;
			red->vrf_id = VRF_UNKNOWN;
		} else {
			red->vrf_id = RED_ID;
			registers();
		}
		vrf_there = !vrf_there;
		return true;
	case ZEBRA_TURNS:
		zebra_up = !zebra_up;
		bgp_zclient->sock = zebra_up ? zebra_sock : -1;
		if (zebra_up) {
			zebra_seen = true;
			bgp_nht_assoc_conn(red, BGP_ZA_CONN_UP);
			if (vrf_there)
				registers();
		} else {
			nquestions = 0;
			bgp_nht_registrations_lost(red);
			bgp_nht_assoc_conn(red, BGP_ZA_CONN_DOWN);
		}
		return true;
	case ACTS:
		break;
	}
	return false;
}

/* ------------------------------------------------------------------ */
/* the rules                                                          */
/* ------------------------------------------------------------------ */

static void entries_check(void)
{
	struct bgp_nexthop_cache *bnc;
	unsigned int holds = 0;
	struct peer *holder;

	frr_each (bgp_nexthop_cache, &red->nexthop_cache_table[AFI_IP], bnc) {
		check("an entry has a path or a neighbor",
		      !LIST_EMPTY(&bnc->paths) || !LIST_EMPTY(&bnc->peers));
		LIST_FOREACH (holder, &bnc->peers, nht_thread) {
			check("only the neighbor holds an entry",
			      holder == peer && peer->nht_entry == bnc);
			holds++;
		}
	}
	check("the neighbor is in the list of its entry alone", holds == !!peer->nht_entry);
	if (peer->nht_entry) {
		struct prefix p;

		check("the entry it holds is that of its address",
		      sockunion2hostprefix(&peer->connection->su, &p) &&
			      prefix_same(&p, &peer->nht_entry->prefix));
		check("an entry of a living VRF asks", !vrf_there || peer->nht_entry->request);
	}
}

static void queue_check(void)
{
	unsigned int retries = 0, requests = 0;

	for (unsigned int i = 0; i < nqueue; i++)
		retries += queue[i].connection == peer->connection &&
			   queue[i].event == ConnectRetry_timer_expired;
	for (unsigned int i = 0; i < nqueue; i++)
		requests += queue[i].fn && !queue[i].connection;
	check("at most one request is queued", requests <= 1);
	check("the slot of the request says so", requests == !!peer->t_nht_request);
	check("a neighbor with a request holds an entry", !requests || peer->nht_entry);
	check("at most one retry is queued", retries <= 1);
	check("the slot of the retry says so", retries == !!peer->connection->t_nht_retry);
	check("a connection with a retry waits", !retries || peer->connection->status == Active);
	if (peer->connection->dial_waits)
		check("a dial that waits has no socket, no retry and a time",
		      peer->connection->status == Active && peer->connection->fd < 0 && !retries &&
			      event_is_scheduled(peer->connection->t_connect));
}

/* what the act did is what is due, before being the neighbor's state before it */
static void step_check(enum act act, const struct bgp_nexthop_cache *entry_before,
		       enum bgp_nht_known told_before, struct peer_connection *own_before,
		       struct peer_connection *incoming_before, unsigned int dials_before,
		       bool starts, bool waits, bool requested, bool settles)
{
	enum bgp_nht_known now = known();
	bool took = act == TAKEOVER;
	/* an answer passes a neighbor with a request over */
	bool answered = (act == ANSWER || act == ANSWER_SECOND) && !requested;
	bool heard = answered || settles || (took && entry_before);
	bool reads = starts || act == ADDRESS_FIRST || act == ADDRESS_SECOND;
	bool is_new = now != BGP_NHT_UNKNOWN &&
		      (now != told_before || peer->nht_entry != entry_before);
	unsigned int own = told_of(peer->connection, true) + told_of(peer->connection, false);
	unsigned int all = ntold;

	check("what the neighbor was told is what is known",
	      now == BGP_NHT_UNKNOWN || peer->nht_told == now || peer->t_nht_request);
	if (starts || took)
		check("a start and a takeover ask by the rule of now",
		      asks_by_rule() && !peer->t_nht_request);
	check("its connection is told each change once", own == (heard && is_new));
	if (heard && is_new)
		check("as it is", told_of(peer->connection, now == BGP_NHT_UP) == 1);
	if (took) {
		check("the connection a takeover ends is told nothing", all == own);
		check("a takeover keeps the incoming one", peer->connection == incoming_before);
		return;
	}
	if (incoming_before && incoming_of() && is_new && now == BGP_NHT_DOWN && (heard || reads))
		check("a loss is told to the incoming connection",
		      told_of(incoming_before, false) == 1 && all == own + 1);
	else
		check("nobody else is told", all == own);
	/* a start that found the entry unknown or down does not dial */
	if (starts && zebra_seen && peer->connection == own_before) {
		check("a start dials with a good next hop and only then",
		      ndials - dials_before == (now == BGP_NHT_UP && !waits));
		check("a dial waits with a good next hop beside an incoming connection",
		      own_before->dial_waits == (now == BGP_NHT_UP && waits));
	}
}

static unsigned int starts_queued(const struct peer_connection *connection)
{
	unsigned int n = 0;

	for (unsigned int i = 0; i < nqueue; i++)
		n += queue[i].connection == connection && queue[i].event == BGP_Start;
	return n;
}

/* an event of the neighbor's connection is queued. Its request is no part of an attempt */
static bool attempt_goes_on(void)
{
	for (unsigned int i = 0; i < nqueue; i++)
		if (queue[i].connection == peer->connection)
			return true;
	return false;
}

/* the neighbor was dialled for a next hop that came: for the next one it is due by timer */
static bool later(const struct event *timer)
{
	return peer->dial_back.made && event_is_scheduled((struct event *)timer) &&
	       event_timer_remain_msec((struct event *)timer) <=
		       peer_cfg_connect_retry(peer) * 1000UL;
}

/* an attempt that is owed another one does not end in Active with a good next hop */
static void quiet_check(void)
{
	struct peer_connection *own = peer->connection;

	if (!nqueue && own->status == Active && own->fd < 0 && owed)
		check("a good next hop is not missed while an attempt runs",
		      known() != BGP_NHT_UP || later(own->t_connect));
}

/* ------------------------------------------------------------------ */
/* the search                                                         */
/* ------------------------------------------------------------------ */

static void world_begins(bool seen)
{
	struct peer_connection *own;

	if (peer->doppelganger)
		peer_delete(peer->doppelganger);
	own = peer->connection;
	if (own->status != Idle)
		bgp_stop(own);
	bgp_fsm_change_status(own, Idle);
	__wrap_event_cancel_event_ready(bm->master, own);
	__wrap_event_cancel(&peer->t_nht_request);
	assert(nqueue == 0);
	event_cancel(&own->t_start);
	own->dir = CONNECTION_OUTGOING;
	own->nht_ask_again = false;
	own->nht_back = false;
	peer->dial_back = (struct bgp_dial_back){};
	if (path->nexthop)
		bgp_unlink_nexthop(path);
	bgp_nht_peer_release(peer);
	assert(bgp_nexthop_cache_count(&red->nexthop_cache_table[AFI_IP]) == 0);
	address_set(0);
	peer->ttl = 5;
	/* the instance is there, zebra too unless it was never seen */
	if (!vrf_there)
		perform(VRF_TURNS);
	if (zebra_up != seen)
		perform(ZEBRA_TURNS);
	zebra_seen = seen;
	nquestions = 0;
	reach[0] = NO_ROUTE;
	reach[1] = ROUTE;
	ntold = 0;
	owed = false;
	was_up = false;
}

static uint32_t signature(uint32_t seed)
{
	struct peer *incoming = incoming_of();
	const struct peer_connection *own = peer->connection;
	struct bgp_nexthop_cache *bnc;
	uint32_t words[64] = {};
	unsigned int n = 0;

	words[n++] = own->dial_waits << 17 | own->status << 8 | (own->fd >= 0) << 4 |
		     own->nht_back << 18 | !!peer->dial_back.made << 19 |
		     peer->dial_back.pending << 20 | own->nht_ask_again << 3 |
		     !!own->t_nht_retry << 2 | owed << 1 | !!path->nexthop |
		     needs_connected() << 16;
	words[n++] = incoming ? incoming->connection->status : 0;
	words[n++] = peer->nht_told << 8 | peer->nht_was_up << 2 | is_at(0) << 1 | is_at(1);
	words[n++] = zebra_up << 3 | zebra_seen << 2 | vrf_there << 1 | !!peer->nht_entry;
	words[n++] = reach[0] << 4 | reach[1];
	frr_each (bgp_nexthop_cache, &red->nexthop_cache_table[AFI_IP], bnc) {
		words[n++] = bnc->prefix.u.prefix4.s_addr;
		words[n++] = bnc->flags << 8 | (peer->nht_entry == bnc) << 4 |
			     (bnc->nexthop ? bnc->nexthop->type : 0xf);
	}
	words[n++] = nquestions;
	for (unsigned int i = 0; i < nquestions; i++)
		words[n++] = questions[i].address << 2 | questions[i].connected << 1 |
			     questions[i].due;
	for (unsigned int i = 0; i < nqueue; i++)
		words[n++] = queue[i].event << 2 | !!queue[i].fn << 1 |
			     (queue[i].connection == own);
	return jhash2(words, n, seed);
}

/* the neighbor tracks another address than before. The same one by another rule is none. */
static bool another_hop(const struct prefix *before)
{
	if (!before || !peer->nht_entry)
		return before || peer->nht_entry;
	return !prefix_same(before, &peer->nht_entry->prefix);
}

/* checked: false on the way to a state, whose acts were checked when it was found */
static void step(enum act act, bool checked, bool *fits)
{
	struct bgp_nexthop_cache *entry_before = peer->nht_entry;
	struct prefix hop_before = {};
	enum bgp_nht_known told_before = peer->nht_told;
	struct peer_connection *own = peer->connection;
	struct peer *incoming = incoming_of();
	struct peer_connection *in = incoming ? incoming->connection : NULL;
	enum bgp_fsm_status status = own->status;
	unsigned int dials = ndials;
	unsigned int starts_before = starts_queued(own);
	/* the incoming one can be the session, or none is there */
	bool beside = in && (in->status == Active || in->status == OpenConfirm);
	bool waits = beside && !own->dial_waits;
	bool released = act == RUN && nqueue && queue[0].connection == own && queue[0].fn;
	bool next_starts = act == TIMER || (released && own->dial_waits && !beside) ||
			   (act == RUN && nqueue && queue[0].connection == own && !released &&
			    ((queue[0].event == BGP_Start && status == Idle) ||
			     (queue[0].event == ConnectRetry_timer_expired && status == Active)));
	bool starts = next_starts && !is_at(-1) && vrf_there;
	bool requested = peer->t_nht_request;
	bool dialled = peer->dial_back.made;
	bool settles = act == RUN && nqueue && queue[0].fn && !queue[0].connection;

	if (entry_before)
		prefix_copy(&hop_before, &entry_before->prefix);
	snprintfrr(acts_so_far + strlen(acts_so_far), sizeof(acts_so_far) - strlen(acts_so_far),
		   " %d", act);
	ntold = 0;
	*fits = perform(act);
	if (!*fits)
		return;
	if (starts)
		owed = known() != BGP_NHT_UP;
	else if (peer->connection != own)
		/* the other one can be gone */
		owed = false;
	else if (another_hop(entry_before ? &hop_before : NULL) && status == Connect &&
		 own->status == Connect)
		owed = true;
	else if (own->status == Idle || own->status > Active)
		owed = false;
	if (checked)
		step_check(act, entry_before, told_before, own, in, dials, starts, waits,
			   requested, settles);
	if (another_hop(entry_before ? &hop_before : NULL))
		was_up = false;
	/* a new question */
	if (peer->nht_entry != entry_before || requested)
		dialled = false;
	/* a word to an idle connection, whose start timer runs */
	if (checked && peer->connection == own && status == Idle && own->status == Idle &&
	    told_of(own, true)) {
		check("only a next hop that comes passes the start timer",
		      starts_queued(own) == starts_before + (!was_up && !dialled));
		check("it is not missed either, a moment after the last one",
		      was_up || !dialled || later(own->t_start));
	}
	if (peer->nht_told != BGP_NHT_UNKNOWN)
		was_up = peer->nht_told == BGP_NHT_UP;
	if (checked) {
		entries_check();
		queue_check();
		quiet_check();
	}
	/* a retry was made or was not due: the attempt that was owed one is over */
	if (!attempt_goes_on() && peer->connection->status == Active)
		owed = false;
}

/*
 * Where a search begins, each with DEPTH acts to follow. An act that does not
 * fit, where a dial fails at once, is left out.
 */
static const enum act beginnings[][12] = {
	{ ACTS },
	/* the neighbor dials */
	{ ROUTE_TO, TIMER, ANSWER, RUN, RUN, ACTS },
	/* and an incoming connection opens beside it */
	{ ROUTE_TO, TIMER, ANSWER, RUN, RUN, DIAL_SUCCEEDS, ACCEPT, INCOMING_OPENS, ACTS },
	/* and has become the session */
	{ ROUTE_TO, TIMER, ANSWER, RUN, RUN, DIAL_SUCCEEDS, ACCEPT, INCOMING_OPENS, TAKEOVER, RUN,
	  ACTS },
	/* it waits with its dial for an incoming connection */
	{ ROUTE_TO, ACCEPT, INCOMING_OPENS, TIMER, ANSWER, RUN, RUN, ACTS },
	/* it asks at its second address, and a path knows the first, both without a route */
	{ PATH_COMES_BY_ANY, ANSWER, ROUTE_TO_SECOND, TIMER, ADDRESS_SECOND, ACTS },
	/* it dials while zebra was never seen, and the first answer is a loss */
	{ TIMER, ZEBRA_TURNS, ANSWER, ACTS },
	/*
	 * Its rule has changed while it waits, and while it dials beside an
	 * incoming one. Only from these two on it turns again, one act less deep:
	 * from everywhere the search takes three times as long.
	 */
	{ ROUTE_TO, RULE_TURNS, TIMER, ANSWER, RUN, RULE_TURNS, ACTS },
	{ ROUTE_TO, TIMER, ANSWER, RUN, RUN, ACCEPT, INCOMING_OPENS, RULE_TURNS, ACTS },
};

#define FIRST_TURN 7

struct found {
	uint8_t beginning;
	uint8_t depth;
	uint8_t acts[DEPTH];
};

static struct found *found;
static uint64_t *seen_states;

static bool state_is_new(uint64_t state)
{
	uint32_t at = state % (2 * STATES);

	state |= 1;
	while (seen_states[at]) {
		if (seen_states[at] == state)
			return false;
		at = (at + 1) % (2 * STATES);
	}
	seen_states[at] = state;
	return true;
}

static void search(bool fails_at_once, bool seen)
{
	unsigned int nfound = array_size(beginnings), steps = 0, replays = 0;
	size_t acts_len = 0;
	char name[80];
	bool fits;

	bad = false;
	dial_fails_at_once = fails_at_once;
	memset(seen_states, 0, 2 * STATES * sizeof(*seen_states));
	for (unsigned int i = 0; i < nfound; i++)
		found[i] = (struct found){ .beginning = i };
	for (unsigned int at = 0; at < nfound && !bad; at++) {
		bool turns = found[at].beginning >= FIRST_TURN;

		if (found[at].depth == DEPTH - turns)
			continue;
		fits = true;
		for (int act = 0; act < ACTS && !bad; act++) {
			if (act == RULE_TURNS && !turns)
				continue;
			/* an act that did not fit did nothing: the world still stands there */
			if (fits) {
				acts_so_far[0] = '\0';
				world_begins(seen);
				for (const enum act *first = beginnings[found[at].beginning];
				     *first != ACTS; first++)
					step(*first, !found[at].depth, &fits);
				for (int i = 0; i < found[at].depth; i++)
					step(found[at].acts[i], false, &fits);
				acts_len = strlen(acts_so_far);
				replays++;
			}
			acts_so_far[acts_len] = '\0';
			step(act, true, &fits);
			steps++;
			if (!fits || !state_is_new((uint64_t)signature(1) << 32 | signature(2)))
				continue;
			assert(nfound < STATES);
			found[nfound] = found[at];
			found[nfound].acts[found[nfound].depth++] = act;
			nfound++;
		}
	}
	printf("  %d acts deep: %u states, %u steps, %u times there\n", DEPTH, nfound, steps,
	       replays);
	snprintfrr(name, sizeof(name), "a dial that fails %s, zebra %s",
		   fails_at_once ? "at once" : "later", seen ? "connected" : "never seen");
	printf("%s: %s\n", name, bad ? "failed" : "OK");
	fflush(stdout);
}

/* ------------------------------------------------------------------ */
/* the tree                                                           */
/* ------------------------------------------------------------------ */

#define FAMILY ",\"address-family\":{\"ipv4-unicast\":{\"admin-state\":\"enable\"}}}"
#define TREE                                                                                      \
	"{\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"shared\",\"frr-bgp:bgp\":{"           \
	"\"autonomous-system\":65001}},{\"name\":\"RED\",\"type\":\"tenant\","                    \
	"\"linux-vrf\":\"RED\",\"frr-bgp:bgp\":{\"autonomous-system\":65001,"                     \
	"\"ebgp-requires-policy\":false,\"neighbor\":[{\"address\":\"192.0.2.2\","                \
	"\"remote-as\":65002,\"ebgp-multihop\":5" FAMILY ",{\"address\":\"" INTERNAL "\","        \
	"\"remote-as\":65001" FAMILY "]}}]}"

static struct peer *neighbor(const char *at)
{
	union sockunion su;
	struct peer *found_peer;

	assert(str2sockunion(at, &su) == 0);
	found_peer = peer_lookup(red, &su);
	assert(found_peer);
	event_cancel(&found_peer->connection->t_start);
	return found_peer;
}

/* a route of INTERNAL through the first address */
static void path_arrives(void)
{
	struct peer *from = neighbor(INTERNAL);
	struct bgp_attr_section section;
	struct bgp_dest *dest;
	struct attr attr;
	struct prefix p;

	from->connection->status = Established;
	assert(str2prefix("172.16.1.0/24", &p));
	bgp_attr_default_set(&attr, red, BGP_ORIGIN_IGP);
	assert(inet_pton(AF_INET, addresses[0], &attr.nexthop) == 1);
	bgp_attr_set(&attr, BGP_ATTR_NEXT_HOP);
	attr.mp_nexthop_len = 0;
	bgp_attr_section_begin(&section, &attr);
	bgp_update(from, &p, 0, &attr, AFI_IP, SAFI_UNICAST, ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL,
		   NULL, NULL, 0, 0, NULL, NULL);
	bgp_attr_section_end(&section, &attr);
	bgp_attr_unintern_sub(&attr);
	dest = bgp_node_lookup(red->rib[AFI_IP][SAFI_UNICAST], &p);
	assert(dest);
	path = bgp_dest_get_bgp_path_info(dest);
	assert(path);
	bgp_dest_unlock_node(dest);
}

int main(void)
{
	bool failed = false;
	int sv[2];

	model_process_startup();
	assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
	set_nonblocking(sv[0]);
	set_nonblocking(sv[1]);
	bgp_zclient = zclient_new(bm->master, &zclient_options_default, NULL, 0);
	zebra_sock = bgp_zclient->sock = sv[0];
	zebra_up = zebra_seen = vrf_there = true;
	vrf_get(RED_ID, "RED");
	assert(model_committed(TREE));
	red = bgp_lookup_by_name("RED");
	assert(red && red->vrf_id == RED_ID);
	peer = neighbor(addresses[0]);
	path_arrives();

	found = calloc(STATES, sizeof(*found));
	seen_states = calloc(2 * STATES, sizeof(*seen_states));
	assert(found && seen_states);
	searching = true;
	for (int mode = 0; mode < 4; mode++) {
		search(mode & 1, !(mode & 2));
		failed |= bad;
	}
	world_begins(true);
	searching = false;
	free(found);
	free(seen_states);

	model_process_shutdown();
	close(sv[1]);
	return failed;
}
