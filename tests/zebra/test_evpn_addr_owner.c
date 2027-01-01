// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Who has the IP address of a host, in every order of what the kernel, bgpd, the ports
 * and the timers say
 *
 * One address and two MACs in a small world: a port of one segment, one of another, two
 * ordinary ones, another node. From the empty world every event is taken in every
 * state that is reached, until no new one comes. An account of its own says behind each
 * event what is to be true, it asks nothing of zaddr_judge(). Then the world is walked
 * again with one mistake at a time in what is around that function, and each of them
 * has to be found.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <string.h>

#include "jhash.h"
#include "memory.h"
#include "printfrr.h"

#include "zebra/zebra_evpn_addr_owner.h"
#include "zebra/zebra_evpn_neigh_ask.h"

/* the second MAC is at the first four alone */
enum place { NOWHERE, SEG_1, PLAIN, AWAY, SEG_2, PLAIN_2, N_PLACES };
#define N_MACS 2

/* what can be forgotten around the function */
enum fault {
	NO_FAULT,
	PORT_DOWN_NOT_TOLD,
	MOVE_BETWEEN_PORTS_NOT_TOLD,
	SEGMENT_READY_NOT_TOLD,
	ROUTE_NOT_TRIED_AGAIN,
	SWITCH_NOT_NOTED,
	SESSION_NOT_NOTED,
	SAME_PORT_FRAME_NOT_TOLD,
	FRAME_NOTED_TOO_EARLY,
	QUESTION_NOT_NOTED,
	HOLD_NOT_ENDED,
	HOLD_ENDS_WITH_THE_TURN,
	EVENT_IN_FRONT_OF_THE_TURN,
	SET_GIVES_WITHOUT_A_LOOK,
	ROW_GOES_WITHOUT_A_LOOK,
	UNAPPLIED_ROUTE_COUNTS,
	CLAIM_OUTLIVES_THE_PEER,
	PLACE_WITHOUT_A_NUMBER,
	WORD_WITHOUT_A_PLACE_LOST,
	READ_IS_AN_ANSWER,
	FORM_OPENS_UNHEARD,
	FOUND_IS_A_CLAIM,
	FOUND_RAISES_THE_NUMBER,
	FOUND_ANSWERS_WITH_ITS_NUMBER,
	FOUND_OUTLIVES_THE_QUESTION,
	FOUND_OUTLIVES_THE_PEER,
	N_FAULTS,
};

static const char *const fault_names[N_FAULTS] = {
	[PORT_DOWN_NOT_TOLD] = "a port goes and nobody is told",
	[MOVE_BETWEEN_PORTS_NOT_TOLD] = "a move between two ports is not told",
	[SEGMENT_READY_NOT_TOLD] = "bgpd loses a segment and its routes are not looked at",
	[ROUTE_NOT_TRIED_AGAIN] = "a route that lost is not put in force when it has won",
	[SWITCH_NOT_NOTED] = "the switch withdraws and what was told stays noted",
	[SESSION_NOT_NOTED] = "a session ends and what was told stays noted",
	[SAME_PORT_FRAME_NOT_TOLD] = "the same port learns the MAC again and nobody is told",
	[FRAME_NOTED_TOO_EARLY] = "the frame is noted in front of the new place",
	[QUESTION_NOT_NOTED] = "the question is not noted",
	[HOLD_NOT_ENDED] = "the timer of a held word stays when the word has ended",
	[HOLD_ENDS_WITH_THE_TURN] = "a held word whose MAC has moved ends with the turn",
	[EVENT_IN_FRONT_OF_THE_TURN] = "an event overtakes the turn of its address",
	[SET_GIVES_WITHOUT_A_LOOK] = "a set gives the address back and nobody looks",
	[ROW_GOES_WITHOUT_A_LOOK] = "the row goes and nobody looks",
	[UNAPPLIED_ROUTE_COUNTS] = "a route counts that is not applied",
	[CLAIM_OUTLIVES_THE_PEER] = "a claim stays one when a peer has heard the host",
	[PLACE_WITHOUT_A_NUMBER] = "a new place gives the MAC no number",
	[WORD_WITHOUT_A_PLACE_LOST] = "a word in front of the MAC does not count at its port",
	[READ_IS_AN_ANSWER] = "the old row of a host whose MAC has moved is read as its answer",
	[FORM_OPENS_UNHEARD] = "a port is shared again, and only its routes are looked at",
	[FOUND_IS_A_CLAIM] = "a row that zebra finds at its start is taken for a claim",
	[FOUND_RAISES_THE_NUMBER] = "a row that zebra has found goes above a route by itself",
	[FOUND_ANSWERS_WITH_ITS_NUMBER] = "its host answers and does not go above the route",
	[FOUND_OUTLIVES_THE_QUESTION] = "its host has not answered and keeps the address",
	[FOUND_OUTLIVES_THE_PEER] = "its host is asked though a peer has heard it",
};

static enum fault fault;

struct world {
	/* zebra's tables */
	uint8_t place[N_MACS], heard[N_MACS];
	uint8_t seg_port, plain_port; /* the one of segment 1, the first ordinary one */
	uint8_t ready;		      /* bgpd has segment 1 */
	uint8_t alone;		      /* no other node can speak for a host of segment 1 */

	/* the words on the address */
	uint8_t host, host_mac, since, near, asked;
	uint8_t route, route_mac, route_seg, proxy, wins;
	uint8_t equal; /* the route has the number of the host */
	uint8_t refused, applied;
	uint8_t held, held_mac, held_seg;
	uint8_t gateway;

	/* what was made of them */
	uint8_t who, mac, active, said, said_proxy, peer_active;
	uint8_t installed; /* the entry of the route from another node */
	uint8_t told;	   /* what bgpd has, as zebra has noted it: 0, or 1 + MAC * 2 + proxy */
	uint8_t due;	   /* a turn is ahead */

	/* the account */
	uint8_t t_place[N_MACS], t_up[N_MACS], t_heard[N_MACS];
	uint8_t t_bgpd; /* what bgpd has */
	uint8_t t_answer, t_spoke, t_since, t_near, t_claim, t_contest, t_asks, t_idle, t_robbed;
	uint8_t t_held, t_held_mac, t_held_seg;
	uint8_t t_found;  /* the row is from before the start, and its question is ahead or out */
	uint8_t t_raised; /* a route was contested by such a row alone */
	uint8_t t_beside; /* the judge has asked its host at a segment */
};

static struct world w;
/* a frame of the MAC was read at its place in this event */
static bool frame[N_MACS];

static uint8_t segment_of(uint8_t place)
{
	return place == SEG_1 ? !w.alone : place == SEG_2 ? 2 : 0;
}

/* a frame of a host says that it is there with its addresses */
static bool is_plain(uint8_t place)
{
	return place == PLAIN || place == PLAIN_2 || (place == SEG_1 && w.alone);
}

static bool at_node(uint8_t place)
{
	return place != NOWHERE && place != AWAY;
}

static bool port_up(uint8_t place)
{
	if (place == SEG_1)
		return w.seg_port;
	if (place == PLAIN)
		return w.plain_port;
	return at_node(place);
}

static bool is_ready(uint8_t segment)
{
	return segment == 2 || (segment == 1 && w.ready && !w.alone);
}

static struct zaddr_place place_of(uint8_t mac)
{
	const uint8_t place = w.place[mac];

	return (struct zaddr_place){
		.nowhere = place == NOWHERE,
		.at_node = at_node(place),
		.port_up = port_up(place),
		.heard = w.heard[mac],
		.segment = segment_of(place),
		.segment_ready = is_ready(segment_of(place)),
	};
}

/* As zneigh_route_takes(): of two equal ones the route has it, unless the host is to be asked */
static bool route_wins(void)
{
	const uint8_t place = w.place[w.host_mac];
	const bool asked = w.host == ZADDR_HOST_CLAIMED || w.host == ZADDR_HOST_CONTESTS ||
			   w.host == ZADDR_HOST_FOUND;

	if (place == NOWHERE || (asked && (place == SEG_1 || place == SEG_2)))
		return w.wins;
	return w.wins || w.equal;
}

static struct zaddr_verdict judge(void)
{
	const struct zaddr_facts facts = {
		.gateway = w.gateway,
		.host = w.host,
		.host_since = w.since,
		.host_near = w.near,
		.host_asked = w.asked,
		.host_at = place_of(w.host_mac),
		.route = w.applied || fault == UNAPPLIED_ROUTE_COUNTS ? w.route : ZADDR_ROUTE_NONE,
		.proxy = w.proxy,
		.route_segment = w.route_seg,
		.route_wins = route_wins(),
		.route_hosts_mac = w.route_mac == w.host_mac,
		.route_helds_mac = w.route_mac == w.held_mac,
		.route_at = place_of(w.route_mac),
		.held = w.held,
		.held_hosts_mac = w.held_mac == w.host_mac,
		.held_segment = w.held_seg,
		.held_at = place_of(w.held_mac),
	};

	return zaddr_judge(&facts);
}

static void no_host(void)
{
	w.host = ZADDR_HOST_NONE;
	w.host_mac = w.since = w.near = w.asked = 0;
}

static void no_hold(void)
{
	w.held = w.held_mac = w.held_seg = 0;
}

/* ---- the account ---- */

static bool t_on(uint8_t mac, uint8_t segment)
{
	return segment && segment_of(w.place[mac]) == segment && is_ready(segment);
}

/* a claim to an address that a route from another node had, and nobody has answered */
static bool is_contested(void)
{
	return w.t_contest && w.t_claim && w.route == ZADDR_ROUTE_REMOTE &&
	       w.route_mac != w.host_mac;
}

/*
 * A host has the address with a MAC that nobody knows a place of, and a route that is not
 * newer says another one: nobody can tell who is right but the host
 */
static bool waits(void)
{
	return w.t_spoke && w.place[w.host_mac] == NOWHERE && w.route != ZADDR_ROUTE_NONE &&
	       (w.route == ZADDR_ROUTE_REMOTE || (!w.refused && t_on(w.route_mac, w.route_seg))) &&
	       w.route_mac != w.host_mac && !route_wins();
}

/*
 * It had answered, its MAC is at a segment since, and nobody hears it there for sure: it is
 * said on while it is asked, but beside a peer that has the same host as active
 */
static bool moves(void)
{
	const uint8_t place = w.place[w.host_mac];
	const bool peer_active = w.route == ZADDR_ROUTE_PEER && !w.refused && !w.proxy &&
				 t_on(w.route_mac, w.route_seg);

	return port_up(place) && segment_of(place) && w.host == ZADDR_HOST_ANSWERED && w.t_near &&
	       !w.t_answer && !(peer_active && w.route_mac == w.host_mac) &&
	       !(w.t_held && t_on(w.t_held_mac, w.t_held_seg) && w.t_held_mac == w.host_mac);
}

/* nobody knew where the MAC was, that is no other place than an ordinary port */
static bool words_stay(uint8_t was, uint8_t place)
{
	return was == NOWHERE && (place == PLAIN || place == PLAIN_2) && port_up(place);
}

static void account(void)
{
	for (uint8_t mac = 0; mac < N_MACS; mac++) {
		const bool up = port_up(w.place[mac]);

		if (w.t_place[mac] != w.place[mac] || (w.t_up[mac] && !up)) {
			w.t_heard[mac] = 0;
			if (w.host_mac == mac) {
				w.t_since &= words_stay(w.t_place[mac], w.place[mac]);
				w.t_answer = w.t_asks = 0;
			}
		}
		if (frame[mac])
			w.t_heard[mac] = 1;
		frame[mac] = false;
		w.t_place[mac] = w.place[mac];
		w.t_up[mac] = up;
	}
	if (w.host == ZADDR_HOST_NONE || w.host == ZADDR_HOST_WRITTEN)
		w.t_answer = w.t_spoke = w.t_since = w.t_near = w.t_claim = w.t_asks = 0;
	if (w.peer_active)
		w.t_claim = 0;
	if (w.host == ZADDR_HOST_NONE || w.host == ZADDR_HOST_WRITTEN || w.peer_active)
		w.t_found = 0;
	if (!w.t_claim)
		w.t_contest = 0;
	if (w.t_held && w.place[w.t_held_mac] != NOWHERE &&
	    segment_of(w.place[w.t_held_mac]) != w.t_held_seg)
		w.t_held = 0;
	if (w.t_held && (w.who == ZADDR_REMOTE || w.who == ZADDR_GATEWAY ||
			 (w.who != ZADDR_NOBODY && w.mac != w.t_held_mac)))
		w.t_held = 0;
	if (!w.t_held)
		w.t_held_mac = w.t_held_seg = 0;
}

static uint8_t for_bgpd(void)
{
	return w.said ? 1 + w.mac * 2 + w.said_proxy : 0;
}

static void settle(void);

static const char *is_wrong(void)
{
	const struct world now = w;
	const uint8_t place = w.place[w.host_mac];
	const bool up = port_up(place);
	const bool peer = w.route == ZADDR_ROUTE_PEER && !w.refused &&
			  t_on(w.route_mac, w.route_seg);
	const bool peer_active = peer && !w.proxy;
	const bool remote = w.route == ZADDR_ROUTE_REMOTE;
	const bool held = w.t_held && t_on(w.t_held_mac, w.t_held_seg);
	const bool own = up && w.t_spoke && !is_contested() &&
			 (is_plain(place) ? w.t_heard[w.host_mac] || w.t_since
					  : w.t_answer || moves());
	/* a claim that nobody has answered, against an older route */
	const bool claim = waits() ||
			   (w.t_claim && up && (segment_of(place) || is_contested()) &&
			    !route_wins()) ||
			   (w.t_found && up && segment_of(place) && !route_wins() &&
			    (remote || w.route_mac != w.host_mac));
	bool again;

	/* what a turn that is ahead will change is no fault yet */
	if (w.due)
		return NULL;

	if (w.t_bgpd != for_bgpd())
		return "bgpd has something else than what is to be said";
	if ((w.who == ZADDR_REMOTE) != w.installed)
		return "the route has the address, and its entry is not installed";
	if (w.t_asks > 1)
		return "asked twice for one word at one place";
	if (w.t_idle)
		return "asked, and the host had only aged";
	if (w.t_raised)
		return "a row that zebra has found took a higher number, and nobody has answered";
	if (w.t_beside)
		return "a host that zebra has found is asked beside its turn";
	if (w.t_found && w.peer_active)
		return "a peer has heard the host, and its question is not dropped";
	if (w.gateway)
		return w.who == ZADDR_GATEWAY ? NULL : "a set has it, the entry is another's";
	if (w.who == ZADDR_GATEWAY)
		return "the set gave it back, the entry is still the set's";

	if (w.said && !w.said_proxy && !(own && w.mac == w.host_mac))
		return "said as heard here, and no host was";
	if (w.said && w.said_proxy && !(peer_active && w.mac == w.route_mac) &&
	    !(held && w.mac == w.t_held_mac))
		return "said for a peer, and no active peer's word stands there";
	if (own && !w.said && !(remote && route_wins()) &&
	    !(peer && route_wins() && w.route_mac != w.host_mac))
		return "a host here answers, and is not said";
	if (w.t_robbed)
		return "an older route has taken the address from a host";
	if (peer_active && !own && !w.said && !claim)
		return "an active peer's word stands, and is not said";
	if (held && w.mac == w.t_held_mac && w.who != ZADDR_REMOTE && !w.said)
		return "a held word stands, and is not said";
	if (w.who == ZADDR_NOBODY && (peer || remote || w.t_spoke || w.t_held))
		return "somebody wants the address, and there is no entry";
	if (w.who != ZADDR_NOBODY && !peer && !remote && !w.t_held && !w.t_spoke)
		return "nobody wants the address, and there is an entry";
	if (w.who == ZADDR_REMOTE && !remote)
		return "remote without a route";
	if (remote && !own && w.who != ZADDR_REMOTE && !claim)
		return "a route stands against nobody, and is not in force";
	if (w.who == ZADDR_HOST && !w.said && up && !w.t_asks &&
	    ((w.t_claim && (segment_of(place) || is_contested())) ||
	     (!peer && !w.t_since && !(w.t_found && segment_of(place)))))
		return "nobody knows whether the host answers, and it was not asked";
	if (moves() && w.who == ZADDR_HOST && !w.t_asks && !(peer && w.route_mac == w.host_mac))
		return "a host is said on at its new place, and it was not asked";
	if (waits() && w.who == ZADDR_HOST && !w.t_asks &&
	    !(w.host == ZADDR_HOST_ANSWERED && w.t_since))
		return "a host without a place holds the address, and it was not asked";

	settle();
	again = !!memcmp(&now, &w, sizeof(w));
	w = now;
	return again ? "one more look changes the entry" : NULL;
}

/* ---- what zebra does around the function ---- */

static void noted(void)
{
	const struct zaddr_place at = place_of(w.held_mac);

	if (w.held && fault != HOLD_ENDS_WITH_THE_TURN && zaddr_held_ends(&at, w.held_seg))
		no_hold();
	w.due = 1;
}

/* the MAC gets a new number, the words before it have lower ones */
static void numbered(uint8_t mac, bool heard, bool words)
{
	w.heard[mac] = heard;
	if (w.host_mac != mac || fault == PLACE_WITHOUT_A_NUMBER)
		return;
	w.since &= words;
	w.asked = 0;
}

static bool is_named(uint8_t mac)
{
	return (w.who != ZADDR_NOBODY && w.who != ZADDR_GATEWAY && w.mac == mac) ||
	       (w.route != ZADDR_ROUTE_NONE && w.route_mac == mac);
}

/* learned: by a frame of the host, else it is written there */
static void mac_placed(uint8_t mac, uint8_t place, bool learned)
{
	const uint8_t old = w.place[mac];
	const bool heard = learned && (is_plain(place) || place == SEG_1) && port_up(place);
	bool told = true;

	frame[mac] = heard;
	w.place[mac] = place;
	if (old != place) {
		told = fault != MOVE_BETWEEN_PORTS_NOT_TOLD || !is_plain(old) || !is_plain(place);
		if (told)
			numbered(mac, heard && fault != FRAME_NOTED_TOO_EARLY,
				 words_stay(old, place) && fault != WORD_WITHOUT_A_PLACE_LOST);
	} else if (heard) {
		w.heard[mac] = 1;
		told = fault != SAME_PORT_FRAME_NOT_TOLD;
	}
	account();
	if (told && is_named(mac))
		noted();
}

/*
 * An address gives a place to a MAC that has none. A word for the same host by proxy or at
 * another segment leaves the held one, any other word ends it
 */
static void route_applied(void)
{
	w.applied = 1;
	if (w.route != ZADDR_ROUTE_PEER || w.route_mac != w.t_held_mac ||
	    (!w.proxy && w.route_seg == w.t_held_seg))
		w.t_held = 0;
	if (w.route == ZADDR_ROUTE_PEER && w.place[w.route_mac] == NOWHERE)
		mac_placed(w.route_mac, w.route_seg == 1 ? SEG_1 : SEG_2, false);
}

static bool may_apply(void)
{
	return !w.refused && (w.route != ZADDR_ROUTE_PEER || is_ready(w.route_seg));
}

static void settle(void)
{
	struct zaddr_verdict verdict;
	uint8_t want;

	if (w.route != ZADDR_ROUTE_NONE && !w.applied && may_apply())
		route_applied();
	else if (!may_apply())
		w.applied = 0;
	w.due = 0;

	verdict = judge();
	/* an older route against a claim: it has to be seen here, the claim is gone behind it */
	if ((waits() || (w.t_claim && port_up(w.place[w.host_mac]) &&
			 (segment_of(w.place[w.host_mac]) || is_contested()))) &&
	    !w.gateway && !route_wins() &&
	    (verdict.who == ZADDR_PEER || verdict.who == ZADDR_REMOTE ||
	     (verdict.peer_active && !verdict.held)))
		w.t_robbed = 1;
	/* the same of a host that is on its way, whoever says another MAC */
	if (moves() && !w.gateway && !route_wins() &&
	    (verdict.who == ZADDR_PEER || verdict.who == ZADDR_REMOTE))
		w.t_robbed = 1;
	/* that an active peer has heard the host is as good as an answer to its claim */
	if (verdict.peer_active &&
	    (w.host == ZADDR_HOST_CLAIMED || w.host == ZADDR_HOST_CONTESTS) &&
	    fault != CLAIM_OUTLIVES_THE_PEER)
		w.host = ZADDR_HOST_OLD;
	if (verdict.peer_active && w.host == ZADDR_HOST_FOUND && fault != FOUND_OUTLIVES_THE_PEER)
		w.host = ZADDR_HOST_OLD;
	/* the host gets the number above that of the route, and bgpd hears of it */
	if (w.route != ZADDR_ROUTE_NONE && w.applied && w.route_mac != w.host_mac &&
	    verdict.who == ZADDR_HOST && (verdict.newer || fault == FOUND_RAISES_THE_NUMBER)) {
		w.t_raised |= w.t_found && !verdict.active;
		w.equal = 0;
	}
	if (verdict.ask) {
		w.asked = fault != QUESTION_NOT_NOTED;
		w.t_idle |= w.t_since && !w.t_claim && !waits();
		w.t_beside |= w.t_found && segment_of(w.place[w.host_mac]);
		w.t_asks += w.t_asks < 2;
	}
	if (verdict.who != ZADDR_REMOTE)
		w.installed = 0;
	else if (fault != ROUTE_NOT_TRIED_AGAIN)
		w.installed = 1;

	w.who = verdict.who;
	w.mac = 0;
	if (w.who == ZADDR_HOST)
		w.mac = w.host_mac;
	else if (w.who == ZADDR_HELD)
		w.mac = w.held_mac;
	else if (w.who == ZADDR_PEER || w.who == ZADDR_REMOTE)
		w.mac = w.route_mac;
	w.active = verdict.active;
	w.said = verdict.said;
	w.said_proxy = verdict.said_proxy;
	w.peer_active = verdict.peer_active;

	want = for_bgpd();
	if (w.told != want)
		w.told = w.t_bgpd = want;

	if (!verdict.held && fault != HOLD_NOT_ENDED)
		no_hold();
	if (w.who == ZADDR_REMOTE || w.who == ZADDR_GATEWAY || w.who == ZADDR_NOBODY)
		no_host();
	if ((w.who == ZADDR_PEER || w.who == ZADDR_HELD) &&
	    (w.host == ZADDR_HOST_NONE || w.host_mac != w.mac)) {
		no_host();
		w.host = ZADDR_HOST_WRITTEN;
		w.host_mac = w.mac;
	}
}

/* follows: a word that leaves the held one comes in its place, or none */
static void route_ends(bool follows)
{
	const bool active = w.route == ZADDR_ROUTE_PEER && w.applied && !w.proxy;

	if (follows && active && w.mac == w.route_mac && t_on(w.route_mac, w.route_seg)) {
		if (w.peer_active) {
			w.held = 1;
			w.held_mac = w.route_mac;
			w.held_seg = w.route_seg;
		}
		/* what is older than a claim was not believed */
		if (!w.gateway && !(w.t_claim && !route_wins() && w.host_mac == w.route_mac &&
				    port_up(w.place[w.host_mac]))) {
			w.t_held = 1;
			w.t_held_mac = w.route_mac;
			w.t_held_seg = w.route_seg;
		}
	}
	w.route = w.applied = w.refused = w.route_mac = w.route_seg = w.proxy = w.wins = 0;
	w.equal = 0;
}

enum number { LOWER, HIGHER, EQUAL };

static void route_comes(enum zaddr_route route, uint8_t mac, uint8_t segment, bool proxy,
			enum number number, bool refused)
{
	const bool same = route == ZADDR_ROUTE_PEER && w.route == ZADDR_ROUTE_PEER &&
			  w.route_mac == mac;

	route_ends(refused || (same && (proxy || w.route_seg != segment)));
	w.route = route;
	w.route_mac = mac;
	w.route_seg = segment;
	w.proxy = proxy;
	w.wins = number == HIGHER;
	w.equal = number == EQUAL;
	w.refused = refused;
	/* what stands in the entry refuses it by its number */
	if (route == ZADDR_ROUTE_REMOTE && !(w.said && !route_wins()))
		w.installed = 1;
	if (may_apply())
		route_applied();
	settle();
}

static void host_says(uint8_t mac, bool answer)
{
	const bool up = port_up(w.place[mac]);
	/* by the network it is no word of here, and without a place it can be one */
	const bool counts = up || w.place[mac] == NOWHERE;
	/* the address is a host's elsewhere, and nobody here has answered for it */
	const bool contests = w.who == ZADDR_REMOTE || w.host == ZADDR_HOST_CONTESTS;
	/* the row that zebra has found stood against the route, and its host answers now */
	const bool stood = w.t_found && answer && up && w.host_mac == mac && !route_wins();

	if (w.gateway)
		return;
	/* the row of a host that is elsewhere: an answer or another MAC says something */
	if (w.who == ZADDR_REMOTE && (answer && up ? false : !counts || w.route_mac == mac))
		return;
	/* the word of a host with another MAC is newer than the route that is there */
	if (w.host_mac != mac || w.who == ZADDR_REMOTE)
		w.wins = w.equal = 0;
	if (stood && w.host == ZADDR_HOST_FOUND && fault != FOUND_ANSWERS_WITH_ITS_NUMBER)
		w.equal = 0;
	if (answer) {
		w.t_found = 0;
		w.host = ZADDR_HOST_ANSWERED;
		w.asked = 0;
		w.since = w.t_since = w.near = w.t_near = counts;
		w.t_answer = up;
		w.t_spoke = 1;
		w.t_claim = w.t_asks = 0;
	} else if (w.host == ZADDR_HOST_NONE || w.host_mac != mac) {
		w.host = contests ? ZADDR_HOST_CONTESTS : ZADDR_HOST_CLAIMED;
		w.t_found = 0;
		w.asked = 0;
		w.since = w.t_since = counts;
		w.near = w.t_near = 0;
		w.t_spoke = w.t_claim = 1;
		w.t_contest = w.who == ZADDR_REMOTE || w.t_contest;
		w.t_answer = w.t_asks = 0;
	} else if (w.host == ZADDR_HOST_ANSWERED) {
		/* it ages, that is no word */
		w.host = ZADDR_HOST_OLD;
		w.t_answer = w.near = w.t_near = 0;
	}
	w.host_mac = mac;
	settle();
	if (stood && (w.who == ZADDR_PEER || w.who == ZADDR_REMOTE))
		w.t_robbed = 1;
}

/* The question to a host that zebra has found ends without an answer, and its row stays */
static void nobody_answers(void)
{
	static const struct zask_do none;
	const uint8_t place = w.place[w.host_mac];

	if (w.gateway || !w.t_found || !segment_of(place) || !port_up(place))
		return;
	w.t_found = 0;
	if (fault != FOUND_OUTLIVES_THE_QUESTION)
		w.host = zask_host(w.host, ZASK_EV_NO_ANSWER, true, &none);
	settle();
}

static void row_goes(void)
{
	if (w.gateway || w.who == ZADDR_REMOTE)
		return;
	no_host();
	w.t_answer = w.t_spoke = w.t_since = w.t_near = w.t_claim = 0;
	if (fault == ROW_GOES_WITHOUT_A_LOOK && !w.held && w.route != ZADDR_ROUTE_PEER) {
		w.who = w.mac = w.active = w.said = w.said_proxy = w.peer_active = 0;
		return;
	}
	settle();
}

/* The kernel has the row of the last answer as it was, wherever the MAC is since */
static void row_is_read(void)
{
	const uint8_t place = w.place[w.host_mac];

	if (w.gateway || w.host != ZADDR_HOST_ANSWERED || (!w.since && fault != READ_IS_AN_ANSWER))
		return;
	w.since = w.near = port_up(place) || place == NOWHERE;
	w.asked = 0;
	settle();
}

static void port_turns(uint8_t *up, uint8_t place)
{
	*up = !*up;
	if (fault == PORT_DOWN_NOT_TOLD)
		return;
	for (uint8_t mac = 0; mac < N_MACS; mac++) {
		if (w.place[mac] != place)
			continue;
		if (!*up)
			numbered(mac, false, false);
		if (is_named(mac))
			noted();
	}
}

static void zebra_restarts(void)
{
	const struct world old = w;

	w.route = w.applied = w.refused = w.route_mac = w.route_seg = w.proxy = w.wins = 0;
	w.equal = w.t_found = 0;
	no_hold();
	no_host();
	w.t_held = 0;
	w.t_answer = w.t_spoke = w.t_since = w.t_near = w.t_claim = w.t_contest = w.t_asks = 0;
	w.told = w.t_bgpd = w.installed = w.peer_active = 0;
	w.who = w.mac = w.active = w.said = w.said_proxy = 0;
	if (old.host != ZADDR_HOST_NONE && old.host != ZADDR_HOST_WRITTEN) {
		/* the row is read. An answer is one of now, anything else is only a row */
		w.host = old.host == ZADDR_HOST_ANSWERED ? ZADDR_HOST_ANSWERED : ZADDR_HOST_FOUND;
		w.t_found = w.host == ZADDR_HOST_FOUND;
		if (w.t_found && fault == FOUND_IS_A_CLAIM)
			w.host = ZADDR_HOST_CLAIMED;
		w.host_mac = old.host_mac;
		w.since = w.t_since = port_up(w.place[w.host_mac]) ||
				      w.place[w.host_mac] == NOWHERE;
		w.near = w.t_near = w.since && w.host == ZADDR_HOST_ANSWERED;
		w.t_spoke = 1;
		w.t_answer = w.host == ZADDR_HOST_ANSWERED && port_up(w.place[w.host_mac]);
	}
	settle();
}

/* ---- the events ---- */

enum {
	EV_CLAIM,
	EV_ANSWER = EV_CLAIM + N_MACS,
	EV_ROW_GOES = EV_ANSWER + N_MACS,
	EV_READ,
	EV_NO_ANSWER,
	EV_PEER,
	EV_PEER_REFUSED = EV_PEER + 16,
	EV_PEER_EQUAL = EV_PEER_REFUSED + 4,
	EV_REMOTE = EV_PEER_EQUAL + 4,
	EV_ROUTE_ENDS = EV_REMOTE + 6,
	EV_ROUTE_REFUSED,
	EV_HOLD_ENDS,
	EV_SET,
	EV_BGPD,
	EV_SWITCH,
	/* of a MAC, a port or a segment from here: these note a turn */
	EV_PLACE,
	EV_WRITTEN = EV_PLACE + N_MACS * N_PLACES,
	EV_SEG_PORT = EV_WRITTEN + N_MACS,
	EV_PLAIN_PORT,
	EV_READY,
	EV_ALONE,
	EV_ZEBRA,
	EV_TURN,
	N_EVENTS,
};

static void step(uint8_t ev)
{
	/* the word before counted or not, that must not depend on when the turn comes */
	if (ev < EV_PLACE && w.due && fault != EVENT_IN_FRONT_OF_THE_TURN) {
		settle();
		account();
	}

	if (ev < EV_ANSWER) {
		host_says(ev - EV_CLAIM, false);
	} else if (ev < EV_ROW_GOES) {
		host_says(ev - EV_ANSWER, true);
	} else if (ev == EV_ROW_GOES) {
		row_goes();
	} else if (ev == EV_READ) {
		row_is_read();
	} else if (ev == EV_NO_ANSWER) {
		nobody_answers();
	} else if (ev < EV_PEER_REFUSED) {
		const uint8_t kind = ev - EV_PEER;

		route_comes(ZADDR_ROUTE_PEER, kind & 1, kind & 2 ? 2 : 1, kind & 4,
			    kind & 8 ? HIGHER : LOWER, false);
	} else if (ev < EV_PEER_EQUAL) {
		const uint8_t kind = ev - EV_PEER_REFUSED;

		route_comes(ZADDR_ROUTE_PEER, kind & 1, kind & 2 ? 2 : 1, false, HIGHER, true);
	} else if (ev < EV_REMOTE) {
		const uint8_t kind = ev - EV_PEER_EQUAL;

		route_comes(ZADDR_ROUTE_PEER, kind & 1, kind & 2 ? 2 : 1, false, EQUAL, false);
	} else if (ev < EV_ROUTE_ENDS) {
		const uint8_t kind = ev - EV_REMOTE;

		route_comes(ZADDR_ROUTE_REMOTE, kind & 1, 0, false, kind / 2, false);
	} else if (ev == EV_ROUTE_ENDS) {
		route_ends(true);
		settle();
	} else if (ev == EV_ROUTE_REFUSED) {
		if (w.route == ZADDR_ROUTE_PEER)
			route_comes(w.route, w.route_mac, w.route_seg, w.proxy,
				    w.wins    ? HIGHER
				    : w.equal ? EQUAL
					      : LOWER,
				    !w.refused);
	} else if (ev == EV_HOLD_ENDS) {
		no_hold();
		w.t_held = 0;
		settle();
	} else if (ev == EV_SET) {
		w.gateway = !w.gateway;
		if (w.gateway || fault != SET_GIVES_WITHOUT_A_LOOK)
			settle();
	} else if (ev == EV_BGPD) {
		w.t_bgpd = 0;
		if (fault != SESSION_NOT_NOTED)
			w.told = 0;
		route_ends(true);
		settle();
	} else if (ev == EV_SWITCH) {
		w.t_bgpd = 0;
		if (fault != SWITCH_NOT_NOTED)
			w.told = 0;
		settle();
	} else if (ev < EV_WRITTEN) {
		if (ev >= EV_PLACE + N_PLACES + SEG_2)
			return;
		mac_placed((ev - EV_PLACE) / N_PLACES, (ev - EV_PLACE) % N_PLACES, true);
	} else if (ev < EV_SEG_PORT) {
		if (w.place[ev - EV_WRITTEN] != PLAIN)
			mac_placed(ev - EV_WRITTEN, PLAIN, false);
	} else if (ev == EV_SEG_PORT) {
		port_turns(&w.seg_port, SEG_1);
	} else if (ev == EV_PLAIN_PORT) {
		port_turns(&w.plain_port, PLAIN);
	} else if (ev == EV_READY) {
		w.ready = !w.ready;
		if (fault != SEGMENT_READY_NOT_TOLD && (w.route_seg == 1 || w.held_seg == 1))
			noted();
	} else if (ev == EV_ALONE) {
		w.alone = !w.alone;
		if (w.route_seg == 1 || w.held_seg == 1 ||
		    ((w.alone || fault != FORM_OPENS_UNHEARD) &&
		     ((w.place[0] == SEG_1 && is_named(0)) || (w.place[1] == SEG_1 && is_named(1)))))
			noted();
	} else if (ev == EV_ZEBRA) {
		zebra_restarts();
	} else if (ev == EV_TURN) {
		if (w.due)
			settle();
	}
	account();
}

static void event_name(char *buf, size_t len, uint8_t ev)
{
	static const char *const places[N_PLACES] = {
		"nowhere",	"segment 1", "an ordinary port",
		"another node", "segment 2", "another ordinary port",
	};
	static const char *const rest[] = {
		[EV_ROUTE_ENDS] = "the route ends",
		[EV_ROUTE_REFUSED] = "the route is refused, or no more",
		[EV_HOLD_ENDS] = "the hold ends",
		[EV_SET] = "a set takes the address, or gives it back",
		[EV_BGPD] = "bgpd restarts",
		[EV_SEG_PORT] = "the port of segment 1 goes, or comes",
		[EV_PLAIN_PORT] = "the ordinary port goes, or comes",
		[EV_READY] = "bgpd has segment 1, or no more",
		[EV_ALONE] = "this node alone speaks for the hosts of segment 1, or no more",
		[EV_SWITCH] = "the operator turns the advertisement off and on",
		[EV_ZEBRA] = "zebra restarts",
		[EV_TURN] = "the turn",
	};

	if (ev < EV_ANSWER)
		snprintfrr(buf, len, "MAC %u in a row that is not answered", ev - EV_CLAIM);
	else if (ev < EV_ROW_GOES)
		snprintfrr(buf, len, "MAC %u answers", ev - EV_ANSWER);
	else if (ev == EV_ROW_GOES)
		snprintfrr(buf, len, "the row goes");
	else if (ev == EV_READ)
		snprintfrr(buf, len, "the row is read");
	else if (ev == EV_NO_ANSWER)
		snprintfrr(buf, len, "the host of the row that zebra has found does not answer");
	else if (ev < EV_PEER_REFUSED)
		snprintfrr(buf, len, "a peer of segment %u says MAC %u%s%s",
			   (ev - EV_PEER) & 2 ? 2 : 1, (ev - EV_PEER) & 1,
			   (ev - EV_PEER) & 4 ? " by proxy" : "",
			   (ev - EV_PEER) & 8 ? ", higher" : "");
	else if (ev < EV_PEER_EQUAL)
		snprintfrr(buf, len, "a peer of segment %u says MAC %u, refused",
			   (ev - EV_PEER_REFUSED) & 2 ? 2 : 1, (ev - EV_PEER_REFUSED) & 1);
	else if (ev < EV_REMOTE)
		snprintfrr(buf, len, "a peer of segment %u says MAC %u, equal",
			   (ev - EV_PEER_EQUAL) & 2 ? 2 : 1, (ev - EV_PEER_EQUAL) & 1);
	else if (ev < EV_ROUTE_ENDS)
		snprintfrr(buf, len, "another node says MAC %u%s", (ev - EV_REMOTE) & 1,
			   ev - EV_REMOTE < 2	? ""
			   : ev - EV_REMOTE < 4 ? ", higher"
						: ", equal");
	else if (ev >= EV_PLACE && ev < EV_WRITTEN)
		snprintfrr(buf, len, "MAC %u is at %s", (ev - EV_PLACE) / N_PLACES,
			   places[(ev - EV_PLACE) % N_PLACES]);
	else if (ev >= EV_WRITTEN && ev < EV_SEG_PORT)
		snprintfrr(buf, len, "MAC %u is written at the ordinary port", ev - EV_WRITTEN);
	else
		snprintfrr(buf, len, "%s", rest[ev]);
}

/* ---- the walk ---- */

DEFINE_MTYPE_STATIC(LIB, TEST_NODES, "states of the test");
DEFINE_MTYPE_STATIC(LIB, TEST_SLOTS, "slots of the test");

struct node {
	struct world w;
	uint32_t from;
	uint8_t ev;
};

static struct node *nodes;
static uint32_t *slots, n_nodes;
#define N_SLOTS	  (1U << 23)
#define MAX_NODES (N_SLOTS / 2)

static bool is_new(uint32_t from, uint8_t ev)
{
	uint32_t i = jhash(&w, sizeof(w), 0x5ca1ab1e) & (N_SLOTS - 1);

	for (; slots[i]; i = (i + 1) & (N_SLOTS - 1))
		if (!memcmp(&nodes[slots[i] - 1].w, &w, sizeof(w)))
			return false;
	if (n_nodes == MAX_NODES) {
		printf("more than %u states\n", MAX_NODES);
		exit(1);
	}
	nodes[n_nodes] = (struct node){ .w = w, .from = from, .ev = ev };
	slots[i] = ++n_nodes;
	return true;
}

static void show_way(uint32_t i, uint8_t last)
{
	uint8_t way[64];
	size_t n = 0;
	char name[96];

	way[n++] = last;
	for (; i && n < array_size(way); i = nodes[i].from)
		way[n++] = nodes[i].ev;
	while (n) {
		event_name(name, sizeof(name), way[--n]);
		printf("    %s\n", name);
	}
}

/* What is wrong, or NULL. loud: say behind which events */
static const char *walk(bool loud)
{
	n_nodes = 0;
	memset(slots, 0, N_SLOTS * sizeof(*slots));
	memset(&w, 0, sizeof(w));
	w.seg_port = w.plain_port = w.ready = 1;
	is_new(0, 0);
	for (uint32_t i = 0; i < n_nodes; i++) {
		for (uint8_t ev = 0; ev < N_EVENTS; ev++) {
			const char *wrong;

			w = nodes[i].w;
			step(ev);
			wrong = is_wrong();
			if (wrong) {
				if (loud) {
					printf("%s, behind\n", wrong);
					show_way(i, ev);
				}
				return wrong;
			}
			is_new(i, ev);
		}
	}
	return NULL;
}

/*
 * Two words of a peer in one burst and a move of the MAC that is read before, between or
 * behind them, with the turn at every place: none ends with a claim that no word carries.
 */
static bool bursts(void)
{
	bool good = true;

	/* the first ones are the shortest ways, from the empty world on */
	for (uint32_t i = 0; i < MIN(n_nodes, 20000U) && good; i++) {
		if (nodes[i].w.due || nodes[i].w.gateway)
			continue;
		for (uint32_t kind = 0; kind < 16 * N_PLACES; kind++) {
			/* the MAC, the segment, the number, and which of the two is by proxy */
			const uint8_t word = EV_PEER + (kind & 3) + (kind & 4 ? 8 : 0);
			const uint8_t first = word + (kind & 8 ? 0 : 4);
			const uint8_t second = word + (kind & 8 ? 4 : 0);
			const uint8_t move = EV_PLACE + (kind & 1) * N_PLACES + kind / 16;

			for (uint8_t order = 0; order < 9; order++) {
				const uint8_t at = order % 3, turn = order / 3;
				const char *wrong;

				if (turn < at)
					continue;
				w = nodes[i].w;
				for (uint8_t pos = 0; pos < 3; pos++) {
					if (pos == at)
						step(move);
					if (pos == turn)
						step(EV_TURN);
					if (pos < 2)
						step(pos ? second : first);
				}
				step(EV_TURN);
				wrong = is_wrong();
				if (wrong) {
					printf("a burst: %s, behind\n", wrong);
					show_way(i, move);
					good = false;
				}
			}
		}
	}
	return good;
}

static void result(const char *name, bool good)
{
	printf("%s: %s\n", name, good ? "OK" : "failed");
}

int main(void)
{
	bool all = true;

	nodes = XCALLOC(MTYPE_TEST_NODES, MAX_NODES * sizeof(*nodes));
	slots = XCALLOC(MTYPE_TEST_SLOTS, N_SLOTS * sizeof(*slots));

	result("every event in every state", !walk(true));
	printf("%u states\n", n_nodes);
	result("two words in one burst with a move", bursts());

	for (fault = NO_FAULT + 1; fault < N_FAULTS; fault++) {
		if (!walk(false)) {
			printf("not found: %s\n", fault_names[fault]);
			all = false;
		}
	}
	result("each planted mistake is found", all);

	XFREE(MTYPE_TEST_NODES, nodes);
	XFREE(MTYPE_TEST_SLOTS, slots);
	return 0;
}
