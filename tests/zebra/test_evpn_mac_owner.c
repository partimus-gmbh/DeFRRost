// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Who has a MAC, in every order of what the kernel, bgpd and the timers say
 *
 * One MAC in a small world: a plain port and two segments of this node, one
 * route that bgpd says and zebra keeps, and a bgpd that knows nothing but the
 * messages. From the empty world every event is taken in every state that is
 * reached, until no new one comes. The rules are asked behind each event.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <assert.h>
#include <stddef.h>
#include <string.h>

#include "zebra/zebra_evpn_mac_owner.h"

/* the numbers go up to here: nothing is asked above it */
#define SEQ_TOP	   5
#define ROUTE_SEQS 3

enum where { PORT, SEG_1, SEG_2 };
enum said { SAID_NOTHING, SAID_REMOTE, SAID_PEER };

/* what bgpd says of the MAC, kept until bgpd or the end of its session takes it */
struct route {
	uint8_t said;
	uint8_t where; /* a peer's: the segment */
	uint8_t seq;
	bool proxy;
	bool is_static;
	bool old;     /* its session has ended, bgpd is in the wait of its restart */
	bool applied; /* zebra was told of it, in force or lost */
};

struct world {
	uint8_t host, remote, remote_seq, seq;
	bool host_static, peer_active, peer_proxy, route_sticky, gateway, gateway_route;
	bool addresses, frozen, told;

	uint8_t where; /* of a MAC that is here */
	bool hold;
	bool needed;	/* neighbors behind the network */
	bool announced; /* bgpd has the instance */
	/*
	 * A route is kept and need not be in force: a silent row took the MAC, the
	 * port forgot a peer's word that bgpd says again, or the MAC of an address
	 * stays on its segment while the port is away.
	 */
	bool excused;
	/* the last time the route was put in force it got the MAC, and has it since */
	bool took;
	struct route route;

	/* bgpd */
	bool b_said, b_proxy, b_static;
	uint8_t b_seq, b_where;
};

static struct world w;
static unsigned int adds, dels;
static bool stale_came; /* a route of an ended session was put in force anew */
static const char *event;
static struct world before;

static void show(const char *name, const struct world *s)
{
	printf("  %s: host %u%s peer %s%s%s remote %u/%u%s gw %u%u addr %u frozen %u seq %u told %u where %u needed %u announced %u | route %u at %u seq %u%s%s%s%s | bgpd %u seq %u%s%s at %u\n",
	       name, s->host, s->host_static ? "s" : "", s->peer_active ? "A" : "",
	       s->peer_proxy ? "P" : "", s->hold ? "h" : "", s->remote, s->remote_seq,
	       s->route_sticky ? "s" : "", s->gateway, s->gateway_route, s->addresses, s->frozen,
	       s->seq, s->told, s->where, s->needed, s->announced, s->route.said, s->route.where,
	       s->route.seq, s->route.proxy ? " proxy" : "", s->route.is_static ? " static" : "",
	       s->route.old ? " old" : "", s->route.applied ? " applied" : "", s->b_said, s->b_seq,
	       s->b_proxy ? " proxy" : "", s->b_static ? " static" : "", s->b_where);
}

static unsigned int failures;

#define CHECK(cond, text)                                                                         \
	do {                                                                                      \
		if (!(cond)) {                                                                    \
			if (failures++ < 20) {                                                    \
				printf("FAIL behind \"%s\": %s\n", event, text);                  \
				show("before", &before);                                          \
				show("after ", &w);                                               \
			}                                                                         \
		}                                                                                 \
	} while (0)

static struct zevpn_mac_owners owners(void)
{
	return (struct zevpn_mac_owners){
		.host = w.host,
		.host_static = w.host_static,
		.peer_active = w.peer_active,
		.peer_proxy = w.peer_proxy,
		.remote = w.remote,
		.route_sticky = w.route_sticky,
		.remote_seq = w.remote_seq,
		.gateway = w.gateway,
		.gateway_route = w.gateway_route,
		.seq = w.seq,
	};
}

static struct zevpn_mac_facts facts(void)
{
	return (struct zevpn_mac_facts){
		.remote_static = w.remote == ZEVPN_MAC_REMOTE_SAID && w.route_sticky,
		.addresses = w.addresses,
		.frozen = w.frozen,
	};
}

static struct zevpn_mac_word word_now(void)
{
	const struct zevpn_mac_owners own = owners();
	const struct zevpn_mac_facts asked = facts();

	return zevpn_mac_word(&own, &asked);
}

static void take(const struct zevpn_mac_owners *own)
{
	w.host = own->host;
	w.host_static = own->host_static;
	w.peer_active = own->peer_active;
	w.peer_proxy = own->peer_proxy;
	w.remote = own->remote;
	w.route_sticky = own->route_sticky;
	w.remote_seq = own->remote_seq;
	w.gateway = own->gateway;
	w.gateway_route = own->gateway_route;
	w.seq = own->seq;
}

/* zebra's word to bgpd, lost while bgpd does not have the instance */
static void tell(const struct zevpn_mac_word *was, bool elsewhere)
{
	const struct zevpn_mac_word now = word_now();

	switch (zevpn_mac_tell(&now, w.told, was, elsewhere)) {
	case ZEVPN_MAC_TELL_NOTHING:
		return;
	case ZEVPN_MAC_TELL_ADD:
		if (!w.announced)
			return;
		adds++;
		w.told = true;
		w.b_said = true;
		w.b_proxy = now.proxy;
		w.b_static = now.is_static;
		w.b_seq = now.seq;
		w.b_where = w.gateway ? PORT : w.where;
		return;
	case ZEVPN_MAC_TELL_DEL:
		dels++;
		CHECK(w.b_said, "a DEL for a path that bgpd does not have");
		w.told = false;
		w.b_said = w.b_proxy = w.b_static = false;
		w.b_seq = w.b_where = 0;
		return;
	}
}

static uint32_t run(struct zevpn_mac_event ev, uint8_t where);

/* The route that is kept, where what it lost against has ended */
static void in_force(bool remote_alone)
{
	struct route *r = &w.route;
	uint32_t todo;

	if (remote_alone && r->said == SAID_PEER) {
		w.excused = true;
		return;
	}
	/* the instance refuses it for its gateway, and it is not synced if static */
	if (r->said == SAID_NOTHING || r->old || w.gateway ||
	    (r->said == SAID_PEER && r->is_static))
		return;
	r->applied = true;
	w.excused = false;
	todo = run((struct zevpn_mac_event){ .type = r->said == SAID_PEER ? ZEVPN_MAC_PEER_SAYS
									  : ZEVPN_MAC_REMOTE_SAYS,
					     .is_static = r->is_static,
					     .sticky = r->said == SAID_REMOTE && r->is_static,
					     .proxy = r->proxy,
					     .seq = r->seq },
		   r->where);
	w.took = !(todo & (ZEVPN_MAC_REFUSED | ZEVPN_MAC_LOST));
}

static uint32_t run(struct zevpn_mac_event ev, uint8_t where)
{
	const struct zevpn_mac_word was = word_now();
	const struct zevpn_mac_facts asked = facts();
	struct zevpn_mac_owners own = owners();
	bool elsewhere = false;
	uint32_t todo;

	if (ev.type == ZEVPN_MAC_HOST_SPEAKS || ev.type == ZEVPN_MAC_PEER_SAYS ||
	    ev.type == ZEVPN_MAC_PEER_ADDRESS_SAID)
		elsewhere = w.host == ZEVPN_MAC_HOST_NONE || where != w.where;
	ev.elsewhere = elsewhere;
	ev.needed = w.needed;
	todo = zevpn_mac_step(&own, &asked, &ev);
	take(&own);
	if (elsewhere && !(todo & (ZEVPN_MAC_REFUSED | ZEVPN_MAC_LOST)))
		w.where = where;
	else
		elsewhere = false;
	if (todo & ZEVPN_MAC_HOLD)
		w.hold = true;
	if (todo & ZEVPN_MAC_UNHOLD)
		w.hold = false;
	tell(&was, elsewhere);
	if (todo & (ZEVPN_MAC_ASK | ZEVPN_MAC_ASK_REMOTE))
		in_force(!(todo & ZEVPN_MAC_ASK));
	if (w.host == ZEVPN_MAC_HOST_NONE)
		w.where = PORT;
	return todo;
}

/* zebra_evpn_rcv_route_apply() */
static void route_comes(struct route r)
{
	uint8_t old = w.route.applied ? w.route.said : SAID_NOTHING;
	uint8_t now = r.said == SAID_PEER && r.is_static ? SAID_NOTHING : r.said;

	if (w.gateway)
		now = SAID_NOTHING;
	if (old != SAID_NOTHING && old != now)
		run((struct zevpn_mac_event){ .type = ZEVPN_MAC_ROUTE_ENDS }, 0);
	w.route = r;
	w.excused = w.took = false;
	if (now != SAID_NOTHING)
		in_force(false);
	/* on the MAC's own segment the numbers do not decide */
	if (now == SAID_PEER && before.host != ZEVPN_MAC_HOST_NONE && before.where == r.where)
		CHECK(w.where == r.where &&
			      (r.proxy ? w.peer_proxy : w.peer_active && !w.peer_proxy && !w.hold),
		      "a peer of the MAC's segment is not heard");
	if (before.host == ZEVPN_MAC_HOST_HEARD && r.seq < before.seq &&
	    !(r.said == SAID_REMOTE && r.is_static))
		CHECK(w.host == ZEVPN_MAC_HOST_HEARD && w.where == before.where,
		      "a route took the MAC from a host with a higher number");
	if (before.host != ZEVPN_MAC_HOST_NONE && w.host != ZEVPN_MAC_HOST_NONE &&
	    w.where != before.where)
		CHECK(w.host == ZEVPN_MAC_HOST_SILENT && w.peer_active == !r.proxy && !w.hold,
		      "what was heard at one segment counts at another one");
}

static void route_goes(void)
{
	bool applied = w.route.applied;

	memset(&w.route, 0, sizeof(w.route));
	w.excused = w.took = false;
	if (applied)
		run((struct zevpn_mac_event){ .type = ZEVPN_MAC_ROUTE_ENDS }, 0);
}

static void rules(void)
{
	struct zevpn_mac_owners own = owners();
	struct zevpn_mac_word word = word_now();
	const struct route *r = &w.route;
	bool here = zevpn_mac_is_here(&own), ready = zevpn_mac_is_ready(&own);
	bool beaten = ready && r->seq < w.seq && !(r->said == SAID_REMOTE && r->is_static);
	/* bgpd has what the MAC's word is, from the messages alone */
	CHECK(w.told == w.b_said, "whether bgpd was told is not what bgpd has");
	if (w.announced) {
		CHECK(word.said == w.b_said, word.said
						     ? "bgpd was not told of a host"
						     : "bgpd still has a host that zebra gave up");
		if (word.said && w.b_said)
			CHECK(word.proxy == w.b_proxy && word.is_static == w.b_static &&
				      word.seq == w.b_seq && (w.gateway || w.b_where == w.where),
			      "bgpd has an older word of the host");
	}
	CHECK(!w.frozen || !w.b_said, "bgpd has a MAC that is frozen");
	CHECK(w.gateway || w.seq >= before.seq ||
		      (before.host != ZEVPN_MAC_HOST_NONE && !before.needed &&
		       (w.host == ZEVPN_MAC_HOST_NONE || w.peer_active || w.peer_proxy)),
	      "this node's number fell");
	CHECK(dels <= 1, "more than one DEL for one event");
	if (before.b_said && !w.b_said && w.announced)
		CHECK(dels == 1, "a host went without a DEL");

	/* the parts do not contradict each other */
	CHECK(!(w.host != ZEVPN_MAC_HOST_NONE && w.remote != ZEVPN_MAC_REMOTE_NONE),
	      "the MAC is here and behind the network");
	CHECK(!w.gateway || (w.host == ZEVPN_MAC_HOST_NONE && w.remote == ZEVPN_MAC_REMOTE_NONE &&
			     !w.peer_active && !w.peer_proxy),
	      "someone else has a part in the MAC of a set");
	CHECK(!w.host_static || w.host != ZEVPN_MAC_HOST_NONE, "the mark of a host that is gone");
	CHECK(!w.route_sticky || w.remote == ZEVPN_MAC_REMOTE_SAID,
	      "the mark of a route that is gone");
	CHECK(!w.gateway_route || w.gateway, "a route of a set that has no part in the MAC");
	CHECK(!w.hold || (w.peer_active && here), "a timer for a peer that is not there");
	CHECK(!(w.peer_active || w.peer_proxy) || here, "a peer of no segment");
	CHECK(!word.said || !word.proxy || !word.is_static, "a proxy with the mark of a host");

	/* the word of a route ends with the route */
	CHECK((w.remote != ZEVPN_MAC_REMOTE_SAID) || (r->said == SAID_REMOTE && r->applied),
	      "a remote route is in force that nobody says");
	CHECK(!w.peer_proxy || (r->said == SAID_PEER && r->proxy),
	      "a peer's proxy that nobody says");
	CHECK(!w.peer_active || w.hold || (r->said == SAID_PEER && !r->proxy),
	      "a peer is active that nobody says, and no timer ends it");
	CHECK(!stale_came, "a route of an ended session was put in force");
	CHECK(zevpn_mac_route_has(&own, w.hold) == w.took,
	      w.took ? "the route has the MAC, and it is said that it does not"
		     : "it is said that the route has the MAC, and it does not");

	/* a route that is kept is in force, or there is what it lost against */
	if (r->said == SAID_NOTHING || w.gateway || r->old || w.excused)
		return;
	if (r->said == SAID_REMOTE)
		CHECK(w.remote == ZEVPN_MAC_REMOTE_SAID || beaten,
		      "a remote route is kept, and nothing stands against it");
	else if (!r->is_static)
		CHECK((w.where == r->where && here && (r->proxy ? w.peer_proxy : w.peer_active)) ||
			      beaten,
		      "a peer's route is kept, and nothing stands against it");
}

/* A route is in force: it was put there by this event if it was not before */
static bool forced(const struct world *s)
{
	return s->route.old && (s->remote == ZEVPN_MAC_REMOTE_SAID || s->peer_proxy ||
				(s->peer_active && !s->hold));
}

static struct world *states;
static size_t count, room;
static uint32_t *table;
static size_t slots = 1 << 24;

static void found(void)
{
	const uint8_t *p = (const uint8_t *)&w;
	uint32_t h = 2166136261u;

	if (w.seq > SEQ_TOP)
		return;
	for (size_t i = 0; i < sizeof(w); i++)
		h = (h ^ p[i]) * 16777619u;
	h ^= h >> 15;
	for (size_t i = h % slots;; i = (i + 1) % slots) {
		if (!table[i]) {
			if (count == room) {
				room = room ? room * 2 : 4096;
				states = realloc(states, room * sizeof(*states));
			}
			states[count++] = w;
			table[i] = count;
			assert(count < slots / 2);
			return;
		}
		if (!memcmp(&states[table[i] - 1], &w, sizeof(w)))
			return;
	}
}

static size_t steps;

#define TRY(name, ...)                                                                            \
	do {                                                                                      \
		event = name;                                                                     \
		w = before = *s;                                                                  \
		adds = dels = 0;                                                                  \
		stale_came = false;                                                               \
		__VA_ARGS__;                                                                      \
		stale_came = before.route.old && forced(&w) && !forced(&before);                  \
		rules();                                                                          \
		found();                                                                          \
		steps++;                                                                          \
	} while (0)

static void host_speaks(uint8_t where, bool silent, bool is_static)
{
	uint32_t todo = run((struct zevpn_mac_event){ .type = ZEVPN_MAC_HOST_SPEAKS,
						      .silent = silent,
						      .is_static = is_static },
			    where);

	if (w.gateway)
		return;
	if (todo & ZEVPN_MAC_REFUSED) {
		CHECK(before.remote == ZEVPN_MAC_REMOTE_SAID && before.route_sticky,
		      "a host is refused, and no static route has the MAC");
		CHECK(!memcmp(&w, &before, sizeof(w)), "a refused host has changed something");
		return;
	}
	/* one at the segment of the peer that says the MAC takes nothing from it */
	if (before.host == ZEVPN_MAC_HOST_NONE || before.where != where)
		w.took = false;
	if (silent) {
		w.excused = !zevpn_mac_is_ready(&(struct zevpn_mac_owners){
				    .host = w.host, .peer_active = w.peer_active }) &&
			    w.route.said != SAID_NOTHING;
		return;
	}
	CHECK(w.host == ZEVPN_MAC_HOST_HEARD && w.where == where, "a host spoke and is not there");
	CHECK(before.remote != ZEVPN_MAC_REMOTE_SAID || w.seq > before.route.seq,
	      "a host that moved here has no higher number than the route");
	CHECK(before.host == ZEVPN_MAC_HOST_NONE || before.where == where ||
		      w.seq == before.seq + 1,
	      "a host moved between places of this node without a new number");
}

/*
 * A peer of a segment says an address of the MAC. That gives a place to a MAC
 * that nobody has, and says nothing about one that somebody has: neither that it
 * is at that segment, nor its number.
 */
static void address_said(uint8_t where, uint8_t seq)
{
	struct world want = w;
	bool nobodys = w.host == ZEVPN_MAC_HOST_NONE && w.remote == ZEVPN_MAC_REMOTE_NONE &&
		       !w.gateway;

	want.addresses = w.addresses = true;
	if (nobodys) {
		want.host = ZEVPN_MAC_HOST_SILENT;
		want.where = where;
		want.seq = MAX(w.seq, seq);
	}
	run((struct zevpn_mac_event){ .type = ZEVPN_MAC_PEER_ADDRESS_SAID, .seq = seq }, where);
	CHECK(!memcmp(&w, &want, sizeof(w)),
	      nobodys ? "an address says more or less of its MAC than its place"
		      : "an address changed a MAC that somebody has");
}

/* The MAC's port gets no frames any more, or leaves the bridge */
static void port_away(void)
{
	run((struct zevpn_mac_event){ .type = ZEVPN_MAC_PORT_AWAY }, 0);
	w.excused = w.route.said != SAID_NOTHING;
	CHECK(w.host == (before.host == ZEVPN_MAC_HOST_HEARD ? ZEVPN_MAC_HOST_SILENT
							     : before.host) &&
		      w.where == before.where && w.remote == before.remote,
	      "a host is heard at a port that is away, or has left it");
}

static void host_ends(void)
{
	run((struct zevpn_mac_event){ .type = ZEVPN_MAC_HOST_ENDS }, 0);
	CHECK(!w.host_static, "a host left its static mark behind");
	CHECK(before.needed || before.addresses || before.peer_active || before.peer_proxy ||
		      before.host == ZEVPN_MAC_HOST_NONE || w.host != ZEVPN_MAC_HOST_NONE ||
		      w.seq == 0,
	      "the number of a host is there without the host");
	CHECK(!before.peer_active || w.peer_active, "a host's end took a peer's word with it");
	CHECK(!before.peer_proxy || w.peer_proxy || w.peer_active,
	      "a host's end took a peer's proxy with it");
	CHECK(!memcmp(&w.route, &before.route, offsetof(struct route, old)),
	      "a host's end took bgpd's route with it");
}

/* The port's row goes with what the peers of its segment said. A remote route is not there */
static void port_forgets(void)
{
	if (w.host != ZEVPN_MAC_HOST_NONE)
		w.took = false;
	run((struct zevpn_mac_event){ .type = ZEVPN_MAC_HOST_FLUSHED }, 0);
}

static void withdrawn(void)
{
	route_goes();
	CHECK(w.host == before.host && w.host_static == before.host_static && w.seq == before.seq,
	      "a route's end changed the host");
}

/* The routes are dropped without a word, then the MAC goes. Nothing of them comes back */
static void instance_ends(void)
{
	memset(&w.route, 0, sizeof(w.route));
	w.excused = w.took = false;
	run((struct zevpn_mac_event){ .type = ZEVPN_MAC_HOST_FLUSHED }, 0);
	w.needed = false;
	run((struct zevpn_mac_event){ .type = ZEVPN_MAC_ROUTE_ENDS }, 0);
	CHECK(w.host == ZEVPN_MAC_HOST_NONE && w.remote == ZEVPN_MAC_REMOTE_NONE && !w.hold &&
		      (w.gateway || !w.b_said),
	      "something of the MAC is left behind the end of the instance");
}

/* They come, or the last of them goes and the row that they needed with it */
static void neighbors_behind_the_network(void)
{
	w.needed = !w.needed;
	if (!w.needed && w.remote == ZEVPN_MAC_REMOTE_NEEDED)
		run((struct zevpn_mac_event){ .type = ZEVPN_MAC_ROUTE_ENDS }, 0);
}

/* The neighbors on the MAC go first, and the route that is kept is not in force any more */
static void set_takes(void)
{
	w.route.applied = false;
	w.needed = false;
	w.excused = w.took = false;
	run((struct zevpn_mac_event){ .type = ZEVPN_MAC_GATEWAY_TAKES }, 0);
	CHECK(w.gateway && !w.gateway_route && w.seq == 0, "a set took the MAC and has it not");
}

/* Another address of the set, or its device is made again */
static void set_takes_again(void)
{
	CHECK(run((struct zevpn_mac_event){ .type = ZEVPN_MAC_GATEWAY_TAKES }, 0) == 0 &&
		      !memcmp(&w, &before, sizeof(w)),
	      "a set that has the MAC changed it when it took it again");
}

static void set_gives(void)
{
	uint32_t todo = run((struct zevpn_mac_event){ .type = ZEVPN_MAC_GATEWAY_GIVES }, 0);

	CHECK(todo & ZEVPN_MAC_ASK, "the route that is kept is not asked for behind a set");
	CHECK(!w.gateway && !w.gateway_route, "a set gave the MAC back and has it");
	CHECK(!memcmp(&w.route, &before.route, offsetof(struct route, applied)),
	      "a set took bgpd's route with it");
}

static void explore(const struct world *from)
{
	struct world copy = *from;
	const struct world *s = &copy;

	/* the kernel */
	for (uint8_t at = PORT; at <= SEG_2; at++)
		for (int i = 0; i < 4; i++)
			TRY(i & 1 ? "a silent row" : "a host speaks",
			    host_speaks(at, i & 1, i & 2));
	TRY("a host ends", host_ends());
	TRY("a port forgets", port_forgets());
	TRY("the port is away", port_away());

	/* bgpd */
	for (uint8_t seq = 0; seq <= ROUTE_SEQS; seq++) {
		for (int st = 0; st < 2; st++)
			TRY("a remote route",
			    route_comes((struct route){
				    .said = SAID_REMOTE, .seq = seq, .is_static = st }));
		for (uint8_t at = SEG_1; at <= SEG_2; at++)
			for (int i = 0; i < 3; i++)
				TRY("a peer's route",
				    route_comes((struct route){ .said = SAID_PEER,
								.where = at,
								.seq = seq,
								.proxy = i == 1,
								.is_static = i == 2 }));
	}
	if (s->route.said != SAID_NOTHING) {
		TRY("a withdrawal", withdrawn());
		TRY("a session ends without a restart", withdrawn());
		TRY("a session ends, bgpd restarts", w.route.old = true);
		if (s->route.old) {
			TRY("the wait of the restart ends", withdrawn());
			TRY("the restarted bgpd says it again", struct route r = w.route;
			    r.old = false; r.applied = false; w.route.old = false; route_comes(r));
		}
	}
	TRY("the instance ends", instance_ends());
	TRY("the instance is not announced any more", w.announced = false; w.told = false;
	    w.b_said = w.b_proxy = w.b_static = false; w.b_seq = w.b_where = 0);
	if (!s->announced) {
		/* the replay: what is to be told, whatever was */
		TRY("the instance is announced", w.announced = true;
		    tell(&(struct zevpn_mac_word){}, false));
	}

	/* time, neighbors, duplicates */
	if (s->hold)
		TRY("the hold ends", w.hold = false;
		    run((struct zevpn_mac_event){ .type = ZEVPN_MAC_HOLD_ENDS }, 0));
	TRY("neighbors behind the network", neighbors_behind_the_network());
	for (uint8_t seq = 0; seq <= ROUTE_SEQS; seq++)
		for (uint8_t at = SEG_1; at <= SEG_2; at++)
			TRY("an address of a peer", address_said(at, seq));
	if (s->addresses)
		TRY("the last address of a peer goes", w.addresses = false);
	TRY("a freeze or its end", {
		const struct zevpn_mac_word was = word_now();

		w.frozen = !w.frozen;
		tell(&was, false);
	});

	/* a set of this node */
	if (!s->gateway) {
		TRY("a set takes the MAC", set_takes());
	} else {
		TRY("a set announces the MAC, or no more",
		    run((struct zevpn_mac_event){ .type = ZEVPN_MAC_GATEWAY_ROUTE,
						  .announced = !w.gateway_route },
			0);
		    CHECK(w.gateway_route == !before.gateway_route,
			  "a set's route does not come or go"));
		TRY("a set takes the MAC again", set_takes_again());
		TRY("a set gives the MAC back", set_gives());
	}
}

/*
 * At the port of a segment whose form is closed: every owner, asked without a history. A
 * host's number is counted by all routes that are kept, a route of the segment gives way
 * to a host that was heard, and the peers' part ends without a hold.
 */
static void closed_form(void)
{
	static const uint32_t numbers[] = { 0, 3, UINT32_MAX };

	for (unsigned int i = 0; i < 3 * 2 * 2 * 2 * 3 * 3 * 3 * 3 * 2 * 2; i++) {
		unsigned int rest = i;
		const uint8_t host = rest % 3, remote = (rest /= 3) % 3;
		const uint32_t seq = numbers[(rest /= 3) % 3],
			       remote_seq = numbers[(rest /= 3) % 3],
			       said = numbers[(rest /= 3) % 3];
		const bool mark = (rest /= 3) % 2, active = (rest /= 2) % 2,
			   proxy = (rest /= 2) % 2, is_static = (rest /= 2) % 2,
			   silent = (rest /= 2) % 2;
		const struct zevpn_mac_facts none = {};
		struct zevpn_mac_owners was = { .host = host, .seq = seq }, own;
		uint32_t todo;
		bool ready;

		if (host != ZEVPN_MAC_HOST_NONE) {
			was.host_static = mark;
			was.peer_active = active;
			was.peer_proxy = proxy;
		} else if (remote != ZEVPN_MAC_REMOTE_NONE) {
			was.remote = remote;
			was.remote_seq = remote_seq;
		}
		ready = zevpn_mac_is_ready(&was);

		event = "a route that gives way";
		own = was;
		todo = zevpn_mac_step(&own, &none,
				      &(struct zevpn_mac_event){ .type = ZEVPN_MAC_REMOTE_SAYS,
								 .gives_way = true,
								 .is_static = is_static,
								 .seq = said });
		CHECK(!!(todo & ZEVPN_MAC_LOST) == (ready && !is_static),
		      "a host that was heard is taken away, or a route is lost without one");
		CHECK(!(todo & ZEVPN_MAC_LOST) || !memcmp(&own, &was, sizeof(own)),
		      "a route that is lost changed the owner");

		event = "a host whose number is counted";
		own = was;
		zevpn_mac_step(&own, &none,
			       &(struct zevpn_mac_event){ .type = ZEVPN_MAC_HOST_SPEAKS,
							  .counted = true,
							  .silent = silent,
							  .seq = said });
		CHECK(own.seq == MAX(seq, said), "the route in force counts beside the others");
		CHECK(own.remote == ZEVPN_MAC_REMOTE_NONE && zevpn_mac_is_here(&own),
		      "a host speaks and has not the MAC");

		event = "the peers' part ends";
		own = was;
		todo = zevpn_mac_step(&own, &none,
				      &(struct zevpn_mac_event){ .type = ZEVPN_MAC_PEERS_END });
		CHECK(todo == ZEVPN_MAC_UNHOLD && !own.peer_active && !own.peer_proxy,
		      "something of a peer is left, or held");
		CHECK(own.host == was.host && own.host_static == was.host_static &&
			      own.seq == was.seq && own.remote == was.remote,
		      "the end of the peers' part changed the host");
	}
}

/* A number that cannot rise any more: it stays, and nothing starts again at 0 */
static void last_number(void)
{
	struct zevpn_mac_owners own = { .remote = ZEVPN_MAC_REMOTE_SAID, .remote_seq = UINT32_MAX };
	const struct zevpn_mac_facts none = {};

	event = "a host speaks at the last number";
	zevpn_mac_step(&own, &none,
		       &(struct zevpn_mac_event){ .type = ZEVPN_MAC_HOST_SPEAKS,
						  .elsewhere = true });
	CHECK(own.seq == UINT32_MAX, "the number wrapped");
	zevpn_mac_step(&own, &none,
		       &(struct zevpn_mac_event){ .type = ZEVPN_MAC_HOST_SPEAKS,
						  .elsewhere = true });
	CHECK(own.seq == UINT32_MAX, "the number wrapped");
}

/* The set's mark goes with it, and a set that has no MAC announces none */
static void set_marks(void)
{
	const struct zevpn_mac_facts none = {};
	struct zevpn_mac_owners own = {};
	uint32_t todo;

	event = "the marks of a set";
	todo = zevpn_mac_step(&own, &none,
			      &(struct zevpn_mac_event){ .type = ZEVPN_MAC_GATEWAY_ROUTE,
							 .announced = true });
	CHECK(todo == ZEVPN_MAC_REFUSED && !own.gateway_route, "a set announces a MAC it has not");
	zevpn_mac_step(&own, &none,
		       &(struct zevpn_mac_event){ .type = ZEVPN_MAC_GATEWAY_TAKES,
						  .anycast = true });
	CHECK(own.gateway && own.gateway_anycast, "an anycast set is not known as one");
	zevpn_mac_step(&own, &none, &(struct zevpn_mac_event){ .type = ZEVPN_MAC_GATEWAY_TAKES });
	CHECK(own.gateway && !own.gateway_anycast, "a set that is anycast no more is known as one");
	zevpn_mac_step(&own, &none,
		       &(struct zevpn_mac_event){ .type = ZEVPN_MAC_GATEWAY_TAKES,
						  .anycast = true });
	zevpn_mac_step(&own, &none, &(struct zevpn_mac_event){ .type = ZEVPN_MAC_GATEWAY_GIVES });
	CHECK(!own.gateway && !own.gateway_anycast, "the mark of a set is there without it");
	CHECK(zevpn_mac_step(&own, &none,
			     &(struct zevpn_mac_event){ .type = ZEVPN_MAC_GATEWAY_GIVES }) == 0,
	      "a set gave a MAC back that it has not");
}

/* Each part of who has a MAC makes a difference, the numbers do not */
static void differences(void)
{
	const struct zevpn_mac_owners nobody = {};
	const struct zevpn_mac_owners one[] = {
		{ .host = ZEVPN_MAC_HOST_SILENT },
		{ .host_static = true },
		{ .peer_active = true },
		{ .peer_proxy = true },
		{ .remote = ZEVPN_MAC_REMOTE_NEEDED },
		{ .route_sticky = true },
		{ .route_gateway = true },
		{ .gateway = true },
		{ .gateway_anycast = true },
		{ .gateway_route = true },
	};
	const struct zevpn_mac_owners numbers = { .remote_seq = 1, .seq = 1 };

	event = "two that have a MAC";
	for (size_t i = 0; i < array_size(one); i++) {
		CHECK(zevpn_mac_owners_differ(&one[i], &nobody), "a difference is not seen");
		CHECK(!zevpn_mac_owners_differ(&one[i], &one[i]), "one differs from itself");
	}
	CHECK(!zevpn_mac_owners_differ(&numbers, &nobody), "a number is a difference");
}

int main(int argc, char **argv)
{
	table = calloc(slots, sizeof(*table));
	assert(table);
	memset(&w, 0, sizeof(w));
	w.announced = true;
	found();
	for (size_t i = 0; i < count && !failures; i++)
		explore(&states[i]);
	printf("%zu states, %zu events\n", count, steps);
	if (!failures && count > 1000)
		printf("every event in every state: OK\n");
	closed_form();
	if (!failures)
		printf("the port of a segment whose form is closed: OK\n");
	last_number();
	if (!failures)
		printf("the last number does not wrap: OK\n");
	set_marks();
	if (!failures)
		printf("the marks of a set go with it: OK\n");
	differences();
	if (!failures)
		printf("who has a MAC is compared part by part: OK\n");
	free(states);
	free(table);
	return failures ? 1 : 0;
}
