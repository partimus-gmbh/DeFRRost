// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The look at the IP address of a host: what the entry is now, and what bgpd is told
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/neighbour.h>

#include "lib/darr.h"
#include "lib/frrevent.h"
#include "lib/memory.h"

#include "zebra/debug.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_addr_look.h"
#include "zebra/zebra_evpn_domain.h"
#include "zebra/zebra_evpn_mac.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_evpn_mh_hosts_wire.h"
#include "zebra/zebra_evpn_neigh.h"
#include "zebra/zebra_evpn_neigh_ask.h"
#include "zebra/zebra_evpn_neigh_wire.h"
#include "zebra/zebra_evpn_rcv.h"
#include "zebra/zebra_ns.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_services.h"
#include "zebra/zebra_vxlan_private.h"

/* How long one instance looks at its noted addresses before others have their turn */
#define ZADDR_TURN_USEC 10000

DEFINE_MTYPE_STATIC(ZEBRA, ZADDR_NOTED, "EVPN address noted for a look");

struct zaddr_noted {
	struct zaddr_noted_item item;
	struct ipaddr ip;
};

static int zaddr_noted_cmp(const struct zaddr_noted *a, const struct zaddr_noted *b)
{
	return ipaddr_cmp(&a->ip, &b->ip);
}

DECLARE_RBTREE_UNIQ(zaddr_noted, struct zaddr_noted, item, zaddr_noted_cmp);

/* The segments that bgpd got or lost since the last turn */
static struct {
	esi_t *esis; /* darr */
	struct event *turn;
} segments;

/* ---- the door to bgpd ---- */

/*
 * The ARP/ND community of a local neighbor's route (RFC 9047 3.1): an IRB
 * address's as frr-services decided it for its set. A learned host's
 * IPv6 routes carry one with evpn/arp-nd-community/send always: R as its
 * neighbor advertisements say (the kernel's router flag, or the ES
 * peer's for a proxy route), O 1, I 0. Its IPv4 routes carry none, an
 * IPv4 binding has no R or O. The proxy flag of a proxy route is bgpd's
 * to add.
 */
static uint8_t arp_nd_of(const struct zebra_neigh *n)
{
	uint8_t arp_nd;

	if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_IRB))
		return n->irb_arp_nd;
	if (!IS_IPADDR_V6(&n->ip) || !zsvc_vni_arp_nd_hosts(n->zevpn->vni))
		return 0;
	arp_nd = ZEBRA_MACIP_ARP_ND_SEND | ZEBRA_MACIP_ARP_ND_OVERRIDE;
	if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_ROUTER_FLAG))
		SET_FLAG(arp_nd, ZEBRA_MACIP_ARP_ND_ROUTER);
	return arp_nd;
}

/* What bgpd is to have of n */
static struct zaddr_told wanted(struct zebra_neigh *n)
{
	struct zaddr_told want = {};

	/* bgpd takes no host before its VNI, whose announcement replays the hosts */
	if (!zebra_evpn_send_to_client_ok(n->zevpn) || !zsvc_vni_mac_ip_advertise(n->zevpn->vni))
		return want;
	/* the freeze keeps a duplicate out of BGP, whichever update wants it there */
	if (!n->now.said || !n->mac || zebra_evpn_neigh_frozen(n))
		return want;
	/* held, not exported: the node owns the address, BGP does not get it */
	if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_IRB_HELD))
		return want;

	want.there = true;
	want.session = zebra_evpn_bgpd_session();
	want.publication = n->zevpn->publication;
	want.mac = n->emac;
	if (n->mac->es)
		want.esi = n->mac->es->esi;
	/* the peers of its segment hear the host, this node does not */
	if (zebra_evpn_neigh_is_silent(n))
		SET_FLAG(want.flags, ZEBRA_MACIP_TYPE_PROXY_ADVERT);
	/*
	 * An IRB address is configured: advertised with the static flag, and
	 * bgpd reports the peers' paths for its MAC (bgp_evpn_irb.h).
	 */
	if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_IRB))
		SET_FLAG(want.flags, ZEBRA_MACIP_TYPE_STICKY | ZEBRA_MACIP_TYPE_IRB);
	if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_SVI_IP))
		SET_FLAG(want.flags, ZEBRA_MACIP_TYPE_SVI_IP);
	want.arp_nd = arp_nd_of(n);
	want.seq = n->loc_seq;
	return want;
}

static bool told_is_of_now(const struct zebra_neigh *n)
{
	return n->told.there && zebra_evpn_send_to_client_ok(n->zevpn) &&
	       n->told.session == zebra_evpn_bgpd_session() &&
	       n->told.publication == n->zevpn->publication;
}

static bool told_same(const struct zaddr_told *a, const struct zaddr_told *b)
{
	return !memcmp(&a->mac, &b->mac, sizeof(a->mac)) &&
	       !memcmp(&a->esi, &b->esi, sizeof(a->esi)) && a->flags == b->flags &&
	       a->arp_nd == b->arp_nd && a->seq == b->seq;
}

static void withdraw(struct zebra_neigh *n)
{
	const bool taken = zebra_evpn_neigh_is_remote(n);
	const struct ethaddr mac = n->told.mac;
	const bool there = told_is_of_now(n);

	n->told = (struct zaddr_told){};
	if (there)
		zebra_evpn_macip_send_msg_to_client(n->zevpn, &mac, &n->ip, 0, 0, 0,
						    taken ? ZEBRA_NEIGH_TAKEN : ZEBRA_NEIGH_ACTIVE,
						    NULL, ZEBRA_MACIP_DEL);
}

void zaddr_tell(struct zebra_neigh *n)
{
	const struct zaddr_told want = wanted(n);

	/* another MAC is another route */
	if (!want.there || memcmp(&want.mac, &n->told.mac, sizeof(want.mac)))
		withdraw(n);
	if (!want.there || (told_is_of_now(n) && told_same(&want, &n->told)))
		return;
	/* one that is not there hears of it at the replay */
	if (!zserv_find_client(ZEBRA_ROUTE_BGP, 0))
		return;
	n->told = want;
	zebra_evpn_macip_send_msg_to_client(n->zevpn, &want.mac, &n->ip, want.flags, want.arp_nd,
					    want.seq, ZEBRA_NEIGH_ACTIVE, n->mac->es,
					    ZEBRA_MACIP_ADD);
}

/* ---- the facts ---- */

/* The segments that the words on one address name, numbered as they are met. 0 is none */
struct numbers {
	const esi_t *esis[4];
	uint32_t count;
};

/* The last number that a stay, a word or a question got */
static uint64_t last_number;

static struct zaddr_stay stay_now(const struct zebra_mac *mac)
{
	struct zaddr_stay stay = {};
	const struct interface *port;

	if (mac->own.gateway) {
		stay.at = ZADDR_AT_A_SET;
		stay.port_up = true;
	} else if (!zevpn_mac_at_node(&mac->own)) {
		if (mac->own.remote != ZEVPN_MAC_REMOTE_NONE)
			stay.at = ZADDR_AT_ANOTHER_NODE;
	} else if (mac->es && CHECK_FLAG(mac->es->flags, ZEBRA_EVPNES_LOCAL)) {
		stay.at = ZADDR_AT_SEGMENT;
		stay.esi = mac->es->esi;
		stay.port_up = CHECK_FLAG(mac->es->flags, ZEBRA_EVPNES_OPER_UP);
		/* its row says when the host is silent, also one that a peer has a part in */
		stay.heard = stay.port_up && mac->own.host == ZEVPN_MAC_HOST_HEARD;
	} else if (!mac->es && mac->fwd_info.local.ifindex) {
		stay.at = ZADDR_AT_PORT;
		stay.ifindex = mac->fwd_info.local.ifindex;
		stay.vid = mac->fwd_info.local.vid;
		port = if_lookup_by_index_per_ns(zebra_ns_get(), stay.ifindex);
		stay.port_up = port && if_is_operative(port);
	}
	return stay;
}

static void hold_times_of_mac(const struct zebra_mac *mac);

void zaddr_mac_placed(struct zebra_mac *mac)
{
	struct zaddr_stay now = stay_now(mac);
	const struct zaddr_stay *was = &mac->stay;

	if (now.at == was->at && now.ifindex == was->ifindex && now.vid == was->vid &&
	    now.port_up == was->port_up && !memcmp(&now.esi, &was->esi, sizeof(now.esi))) {
		if (now.at != ZADDR_AT_SEGMENT || now.heard == was->heard)
			return;
		mac->stay.heard = now.heard;
		if (zevpn_hosts_alone(mac))
			zaddr_mac_changed(mac);
		return;
	}
	now.since = ++last_number;
	now.words_since = now.since;
	if (now.at == ZADDR_AT_PORT && now.port_up && was->at == ZADDR_AT_NOWHERE)
		now.words_since = was->since;
	mac->stay = now;
	/* one that is made or ends has no neighbors */
	if (!mac->neigh_list)
		return;
	/* while it was at no place, nobody has found it by its segment */
	if (now.at == ZADDR_AT_SEGMENT)
		hold_times_of_mac(mac);
	zaddr_mac_changed(mac);
}

void zaddr_mac_heard(struct zebra_mac *mac)
{
	if (mac->stay.at != ZADDR_AT_PORT || !mac->stay.port_up || mac->stay.heard)
		return;
	mac->stay.heard = true;
	zaddr_mac_changed(mac);
}

void zaddr_host_spoke(struct zebra_neigh *n)
{
	const struct zaddr_stay stay = n->mac ? stay_now(n->mac) : (struct zaddr_stay){};

	/* one that is heard while its port is away has spoken by the network */
	n->spoken = stay.port_up || stay.at == ZADDR_AT_NOWHERE ? ++last_number : 0;
}

/* Its last word is of the place where its MAC is */
static bool spoke_there(const struct zebra_neigh *n)
{
	return n->mac && (n->host_permanent || n->spoken > n->mac->stay.words_since);
}

bool zaddr_host_answers(const struct zebra_neigh *n)
{
	return n->host == ZADDR_HOST_ANSWERED && spoke_there(n);
}

bool zaddr_host_in_reach(const struct zebra_neigh *n)
{
	const struct zaddr_stay stay = n->mac ? stay_now(n->mac) : (struct zaddr_stay){};

	return stay.port_up;
}

/* For what it said last, and at the place where it is */
static bool host_asked(const struct zebra_neigh *n)
{
	return n->mac && n->asked > n->spoken && n->asked > n->mac->stay.since;
}

bool zaddr_host_unheard(const struct zebra_neigh *n)
{
	return host_asked(n) && (!spoke_there(n) || n->mac->stay.at == ZADDR_AT_NOWHERE);
}

static uint32_t number_of(struct numbers *numbers, const esi_t *esi)
{
	for (uint32_t i = 0; i < numbers->count; i++)
		if (!memcmp(numbers->esis[i], esi, sizeof(*esi)))
			return i + 1;
	numbers->esis[numbers->count++] = esi;
	return numbers->count;
}

static struct zaddr_place place_of(const struct zebra_mac *mac, struct numbers *numbers)
{
	const struct zaddr_stay stay = mac ? stay_now(mac) : (struct zaddr_stay){};
	struct zaddr_place at = {
		.nowhere = stay.at == ZADDR_AT_NOWHERE,
		.at_node = stay.at != ZADDR_AT_NOWHERE && stay.at != ZADDR_AT_ANOTHER_NODE,
		.port_up = stay.port_up,
		.heard = mac && mac->stay.heard,
	};

	/* where this node alone can speak for the hosts the port is as an ordinary one */
	if (stay.at == ZADDR_AT_SEGMENT && !zevpn_hosts_alone(mac)) {
		at.segment = number_of(numbers, &mac->es->esi);
		at.segment_ready = CHECK_FLAG(mac->es->flags, ZEBRA_EVPNES_READY_FOR_BGP) &&
				   !zebra_evpn_es_dp_closed(mac->es);
	}
	return at;
}

/*
 * Of two that want the address the newer one has the higher number: that of a host is
 * above that of the one it took the address from
 */
static bool route_wins(const struct zebra_neigh *n, const struct zebra_evpn_rcv_route *r)
{
	/* a host whose MAC nobody knows has to answer, as one that has only claimed or was found */
	const bool nowhere = !n->mac || stay_now(n->mac).at == ZADDR_AT_NOWHERE;
	const struct zneigh_facts facts = {
		.kind = ZNEIGH_KIND_LOCAL,
		.mac = n->emac,
		.announced = nowhere || n->host == ZADDR_HOST_CLAIMED ||
			     n->host == ZADDR_HOST_CONTESTS || n->host == ZADDR_HOST_FOUND,
		.at_segment = nowhere || zebra_evpn_mac_is_es_local(n->mac),
	};

	/* a peer's static address beats a host whatever the number, as in bgpd (RFC 7432 15.2) */
	if (r->applied == ZEBRA_EVPN_RCV_REMOTE && zebra_evpn_rcv_flags_static(n->zevpn, r->flags))
		return true;
	/* the numbers are of one MAC's moves, the address is bound to the other */
	if (memcmp(&n->emac, &r->mac, ETH_ALEN) && zebra_evpn_rcv_immutable(&n->ip, r->arp_nd))
		return true;
	return zneigh_route_takes(&facts, n->loc_seq, true, &r->mac, r->seq);
}

/* n: NULL without an entry, r: NULL without a route for the address */
static struct zaddr_verdict judge(struct zebra_evpn *zevpn, const struct zebra_neigh *n,
				  const struct zebra_evpn_rcv_route *r)
{
	struct zaddr_facts facts = {};
	struct numbers numbers = {};
	const struct zebra_mac *mac;

	if (n) {
		facts.host = n->host;
		facts.host_since = spoke_there(n);
		facts.host_near = !!n->spoken;
		facts.host_asked = host_asked(n);
		facts.host_at = place_of(n->mac, &numbers);
		facts.held = n->held;
		if (n->held) {
			facts.held_hosts_mac = true;
			facts.held_segment = number_of(&numbers, &n->held_esi);
			facts.held_at = facts.host_at;
		}
	}
	if (r && r->applied != ZEBRA_EVPN_RCV_NONE) {
		const bool same = n && !memcmp(&n->emac, &r->mac, ETH_ALEN);

		facts.route = r->applied == ZEBRA_EVPN_RCV_SYNC ? ZADDR_ROUTE_PEER
								: ZADDR_ROUTE_REMOTE;
		facts.proxy = CHECK_FLAG(r->flags, ZEBRA_MACIP_TYPE_PROXY_ADVERT);
		facts.route_hosts_mac = same;
		facts.route_helds_mac = same;
		facts.route_wins = !n || route_wins(n, r);
		if (facts.route == ZADDR_ROUTE_PEER) {
			facts.route_segment = number_of(&numbers, &r->esi);
			mac = same ? n->mac : zebra_evpn_mac_lookup(zevpn, &r->mac);
			facts.route_at = place_of(mac, &numbers);
		}
	}
	return zaddr_judge(&facts);
}

bool zaddr_is_judged(const struct zebra_neigh *n)
{
	return zebra_evpn_neigh_is_local(n) && n->now.who != ZADDR_GATEWAY;
}

bool zaddr_remote_takes(const struct zebra_neigh *n)
{
	const struct zebra_evpn_rcv_route *r = zebra_evpn_rcv_of_address(n->zevpn, &n->ip);

	return judge(n->zevpn, n, r).who == ZADDR_REMOTE;
}

bool zaddr_same_row(const struct zaddr_verdict *a, const struct zaddr_verdict *b)
{
	return a->peer_active == b->peer_active && a->peer_proxy == b->peer_proxy &&
	       (a->who == ZADDR_NOBODY) == (b->who == ZADDR_NOBODY) &&
	       (a->who == ZADDR_REMOTE) == (b->who == ZADDR_REMOTE);
}

const char *zaddr_text(const struct zaddr_verdict *verdict, struct zaddr_text_buf *buf)
{
	static const char *const who[] = {
		[ZADDR_NOBODY] = "nobody", [ZADDR_GATEWAY] = "gateway", [ZADDR_HOST] = "host",
		[ZADDR_PEER] = "peer",	   [ZADDR_HELD] = "held",	[ZADDR_REMOTE] = "remote",
	};

	snprintfrr(buf->text, sizeof(buf->text), "%s%s%s%s", who[verdict->who],
		   verdict->active ? "/active" : "", verdict->peer_active ? "/peer-active" : "",
		   verdict->peer_proxy ? "/peer-proxy" : "");
	return buf->text;
}

/* ---- the held word ---- */

void zaddr_hold_ends(struct zebra_neigh *n)
{
	if (n->held && IS_ZEBRA_DEBUG_EVPN_MH_NEIGH)
		zlog_debug("sync-neigh vni %u ip %pIA mac %pEA %s hold stop", n->zevpn->vni,
			   &n->ip, &n->emac, ZADDR_TEXT(n));
	n->held = false;
	event_cancel(&n->hold_timer);
}

static bool ask_event(struct zebra_neigh *n, enum zask_event event, uint32_t number, bool there);

int64_t zaddr_msec_now(void)
{
	struct timeval now;

	monotime(&now);
	return now.tv_sec * 1000LL + now.tv_usec / 1000;
}

/* By now the word of n is held until then. Its MAC can have no segment for a moment */
static int64_t hold_until(const struct zebra_neigh *n)
{
	const struct zebra_evpn_es *es = zebra_evpn_es_find(&n->held_esi);
	const struct zask_other *others = es ? es->others.nodes : NULL;

	return zask_hold_until(n->held_msec, others, darr_len(others),
			       zmh_info->unanswered_hold_time * 1000LL,
			       zmh_info->neigh_hold_time * 1000LL);
}

static void hold_expired(struct event *event);

static void hold_plan(struct zebra_neigh *n)
{
	const int64_t left = hold_until(n) - zaddr_msec_now();

	event_cancel(&n->hold_timer);
	event_add_timer_msec(zrouter.master, hold_expired, n, left > 0 ? left : 0, &n->hold_timer);
}

static void hold_expired(struct event *event)
{
	struct zebra_neigh *n = EVENT_ARG(event);
	struct zebra_evpn *zevpn = n->zevpn;
	const struct ipaddr ip = n->ip;

	if (IS_ZEBRA_DEBUG_EVPN_MH_NEIGH)
		zlog_debug("sync-neigh vni %u ip %pIA mac %pEA %s hold expired", zevpn->vni, &ip,
			   &n->emac, ZADDR_TEXT(n));
	zaddr_take_turn(zevpn, &ip);
	n = zebra_evpn_neigh_lookup(zevpn, &ip);
	if (!n || !n->held)
		return;
	/* it is another word since the turn, or a node went while the MAC had no segment */
	if (hold_until(n) > zaddr_msec_now()) {
		hold_plan(n);
		return;
	}
	/* the host is asked once more, and the word stays until it has not answered */
	ask_event(n, ZASK_EV_HOLD_OVER, 0, true);
	zaddr_look(zevpn, &ip);
}

/* What a peer of the segment says of the neighbor itself, for the time when its route is gone */
static void hold_marks(struct zebra_neigh *n, const struct zebra_evpn_rcv_route *r)
{
	n->held_arp_nd = r->arp_nd;
	n->held_router = zebra_evpn_rcv_router(n->zevpn, &n->ip, r->flags, r->arp_nd);
}

/* The route of a peer of the segment counts for n, else it is a held word that does */
static bool route_counts(const struct zaddr_verdict *verdict)
{
	return verdict->peer_proxy || (verdict->peer_active && !verdict->held);
}

uint8_t zaddr_peers_arp_nd(const struct zebra_neigh *n)
{
	const struct zebra_evpn_rcv_route *r = zebra_evpn_rcv_of_neigh(n);

	if (zebra_evpn_neigh_is_remote(n) || route_counts(&n->now))
		return r ? r->arp_nd : 0;
	return zebra_evpn_neigh_is_static(n) ? n->held_arp_nd : 0;
}

static void hold_begins(struct zebra_neigh *n, const esi_t *esi)
{
	n->held = true;
	n->held_msec = zaddr_msec_now();
	n->held_esi = *esi;
	if (IS_ZEBRA_DEBUG_EVPN_MH_NEIGH)
		zlog_debug("sync-neigh vni %u ip %pIA mac %pEA %s hold start", n->zevpn->vni,
			   &n->ip, &n->emac, ZADDR_TEXT(n));
	hold_plan(n);
}

void zaddr_peer_ends(struct zebra_evpn *zevpn, const struct zebra_evpn_rcv_route *was)
{
	struct zebra_neigh *n = zebra_evpn_neigh_lookup(zevpn, &was->ip);
	const struct zebra_evpn_es *es;

	if (!n || !n->now.peer_active || n->held || was->applied != ZEBRA_EVPN_RCV_SYNC ||
	    CHECK_FLAG(was->flags, ZEBRA_MACIP_TYPE_PROXY_ADVERT) ||
	    memcmp(&n->emac, &was->mac, ETH_ALEN))
		return;
	/* the MAC can have left the segment since the last look */
	es = n->mac && zevpn_mac_at_node(&n->mac->own) ? n->mac->es : NULL;
	if (!es || memcmp(&es->esi, &was->esi, sizeof(es->esi)) ||
	    !CHECK_FLAG(es->flags, ZEBRA_EVPNES_READY_FOR_BGP))
		return;
	hold_marks(n, was);
	n->ask.own = false;
	hold_begins(n, &was->esi);
}

/* ---- the questions to silent hosts ---- */

static int ask_queue_cmp(const struct zebra_neigh *a, const struct zebra_neigh *b)
{
	int ret = numcmp(a->ask_at, b->ask_at);

	return ret ? ret : numcmp(a->ask.number, b->ask.number);
}

DECLARE_RBTREE_UNIQ(zask_queue, struct zebra_neigh, ask_item, ask_queue_cmp);
DECLARE_DLIST(zask_turns, struct zebra_neigh, turn_item);

static struct {
	/* the addresses whose question is due, by the time from which on it is */
	struct zask_queue_head queue;
	/* those whose question has its turn, and those whose host the kernel asks: the oldest first */
	struct zask_turns_head turns;
	struct zask_turns_head out;
	/* what the operations of the questions leave for others, whatever became of the entries */
	struct zask_pace pace;
	struct event *turn;
	struct event *late;
	int64_t last_turn;
	uint32_t last_number;
} asks = { .queue = INIT_RBTREE_UNIQ(asks.queue),
	   .turns = INIT_DLIST(asks.turns),
	   .out = INIT_DLIST(asks.out) };

static int64_t usec_now(void)
{
	struct timeval now;

	monotime(&now);
	return (int64_t)now.tv_sec * 1000000 + now.tv_usec;
}

static void ask_turn(struct event *event);

static void ask_plan_turn(void)
{
	int64_t left = asks.last_turn + ZASK_TURN_MSEC * 1000 - usec_now();

	if (event_is_scheduled(asks.turn) || zebra_router_in_shutdown() ||
	    (!zask_queue_count(&asks.queue) && !zask_turns_count(&asks.turns)))
		return;
	event_add_timer_msec(zrouter.master, ask_turn, NULL, left > 0 ? left / 1000 + 1 : 0,
			     &asks.turn);
}

static bool ask_is_late(const struct zebra_neigh *n, int64_t now)
{
	return now - n->ask_at >= ZASK_LATE_MSEC * 1000LL;
}

static void ask_late(struct event *event);

static void ask_plan_late(void)
{
	const struct zebra_neigh *n = zask_turns_const_first(&asks.out);
	int64_t left;

	if (!n || event_is_scheduled(asks.late) || zebra_router_in_shutdown())
		return;
	left = n->ask_at + ZASK_LATE_MSEC * 1000LL - usec_now();
	event_add_timer_msec(zrouter.master, ask_late, NULL, left > 0 ? left / 1000 + 1 : 0,
			     &asks.late);
}

static void ask_leaves(struct zebra_neigh *n)
{
	switch (n->ask_in) {
	case ZASK_NONE:
		break;
	case ZASK_DUE:
		zask_queue_del(&asks.queue, n);
		break;
	case ZASK_TURN:
		zask_turns_del(&asks.turns, n);
		zask_pace_no_turn(&asks.pace, n->ask_turn);
		break;
	case ZASK_OUT:
	case ZASK_WAITS:
		zask_turns_del(&asks.out, n);
		break;
	}
	n->ask_in = ZASK_NONE;
}

/* later: not at once, see struct zask_do */
static void ask_enters(struct zebra_neigh *n, bool later)
{
	n->ask_in = n->ask.state;
	n->ask_at = usec_now();
	switch (n->ask_in) {
	case ZASK_NONE:
		break;
	case ZASK_DUE:
		n->ask_at += later ? ZASK_PAUSE_MSEC * 1000 : 0;
		zask_queue_add(&asks.queue, n);
		break;
	case ZASK_TURN:
		zask_turns_add_tail(&asks.turns, n);
		n->ask_turn = n->ask.number;
		zask_pace_turn(&asks.pace, n->ask_turn);
		break;
	case ZASK_OUT:
	case ZASK_WAITS:
		zask_turns_add_tail(&asks.out, n);
		break;
	}
	ask_plan_turn();
	ask_plan_late();
}

void zaddr_ask_ends(struct zebra_neigh *n)
{
	ask_leaves(n);
	n->ask = (struct zask){};
}

bool zaddr_host_is_shared(const struct zebra_neigh *n)
{
	struct numbers numbers = {};

	return place_of(n->mac, &numbers).segment != 0;
}

static struct zask_facts ask_facts(const struct zebra_neigh *n)
{
	const struct interface *svi = zebra_evpn_svi(n->zevpn);
	/* one that has only claimed the address is asked for that already */
	const bool claims = n->host == ZADDR_HOST_CLAIMED || n->host == ZADDR_HOST_CONTESTS;

	return (struct zask_facts){
		.shared = zaddr_host_is_shared(n),
		.in_reach = zaddr_host_in_reach(n) && svi && if_is_operative(svi),
		.silent = zneigh_row_silent(&n->heard, &n->emac) &&
			  !(claims && !zebra_evpn_neigh_is_static(n)),
		.peer_active = n->now.peer_active && !n->now.held,
		.active = n->now.active &&
			  (n->host == ZADDR_HOST_ANSWERED || n->host == ZADDR_HOST_SILENT),
		.held = n->held,
		.hold_over = n->held && hold_until(n) <= zaddr_msec_now(),
		.fresh = asks.last_number == UINT32_MAX ? 1 : asks.last_number + 1,
	};
}

/* True: what is said of the address is another word now, and a look is needed */
static bool ask_event(struct zebra_neigh *n, enum zask_event event, uint32_t number, bool there)
{
	const struct zask_facts facts = ask_facts(n);
	const struct zask_do todo = zask_step(&n->ask, &facts, event, number);

	if (n->ask.number == facts.fresh)
		asks.last_number = facts.fresh;
	n->host = zask_host(n->host, event, there, &todo);
	if (todo.hold) {
		n->held_arp_nd = arp_nd_of(n);
		n->held_router = n->host_router;
		hold_begins(n, &n->mac->es->esi);
	}
	if (todo.hold_ends)
		zaddr_hold_ends(n);

	if (todo.queue || n->ask_in != n->ask.state) {
		ask_leaves(n);
		ask_enters(n, todo.later);
	}
	return todo.own_ends || todo.hold || todo.hold_ends;
}

static void ask_turn(struct event *event)
{
	const int64_t now = usec_now();
	struct zebra_neigh *n;
	uint32_t room;

	asks.last_turn = now;
	/* nobody hears of these: they are due again, and their operations keep their place */
	while ((n = zask_turns_first(&asks.turns)) && ask_is_late(n, now))
		ask_event(n, ZASK_EV_FAILED, n->ask.number, true);
	room = zask_pace_room(&asks.pace, now / 1000);
	while (room && (n = zask_queue_first(&asks.queue)) && n->ask_at <= now) {
		const struct ipaddr ip = n->ip;
		struct zebra_evpn *zevpn = n->zevpn;

		if (ask_event(n, ZASK_EV_TURN, 0, true)) {
			zaddr_look(zevpn, &ip);
			continue;
		}
		if (n->ask.state != ZASK_TURN)
			continue;
		room--;
		if (IS_ZEBRA_DEBUG_EVPN_MH_NEIGH)
			zlog_debug("silent host vni %u ip %pIA mac %pEA is asked%s", zevpn->vni,
				   &ip, &n->emac, n->ask.decides ? ", the hold time is over" : "");
		zneigh_kick(zevpn->binding, &ip);
	}
	ask_plan_turn();
}

/* The kernel has more to tell than its socket holds, or a question has got lost otherwise */
static void ask_late(struct event *event)
{
	const int64_t now = usec_now();
	struct zebra_neigh *n;

	while ((n = zask_turns_first(&asks.out)) && ask_is_late(n, now)) {
		const struct ipaddr ip = n->ip;
		struct zebra_evpn *zevpn = n->zevpn;

		if (IS_ZEBRA_DEBUG_EVPN_MH_NEIGH)
			zlog_debug("silent host vni %u ip %pIA mac %pEA: nothing has come of the question",
				   zevpn->vni, &ip, &n->emac);
		/* the kernel can be at something else by now than it told last */
		n->heard.state = NUD_STALE;
		if (ask_event(n, ZASK_EV_LATE, 0, true))
			zaddr_look(zevpn, &ip);
	}
	ask_plan_late();
}

void zaddr_question_sent(uint32_t question)
{
	zask_pace_sent(&asks.pace, question, usec_now() / 1000);
}

void zaddr_question_ended(uint32_t question)
{
	zask_pace_ended(&asks.pace, question);
}

void zaddr_question_over(struct zebra_evpn *zevpn, const struct ipaddr *addr, uint32_t question,
			 enum zask_event event)
{
	const struct ipaddr ip = *addr;
	struct zebra_neigh *n = zebra_evpn_neigh_lookup(zevpn, &ip);

	if (n && zaddr_is_judged(n) && ask_event(n, event, question, true))
		zaddr_look(zevpn, &ip);
}

void zaddr_host_answered(struct zebra_neigh *n)
{
	ask_event(n, ZASK_EV_ANSWERED, 0, true);
}

void zaddr_host_answers_not(struct zebra_evpn *zevpn, const struct ipaddr *addr, bool there)
{
	const struct ipaddr ip = *addr;
	struct zebra_neigh *n = zebra_evpn_neigh_lookup(zevpn, &ip);

	if (!n || !zaddr_is_judged(n))
		return;
	if (IS_ZEBRA_DEBUG_EVPN_MH_NEIGH)
		zlog_debug("silent host vni %u ip %pIA mac %pEA %s has not answered%s", zevpn->vni,
			   &ip, &n->emac, ZADDR_TEXT(n), there ? "" : ", its row has failed");
	ask_event(n, ZASK_EV_NO_ANSWER, 0, there);
	zaddr_look(zevpn, &ip);
}

void zaddr_row_ended(struct zebra_neigh *n)
{
	ask_event(n, ZASK_EV_ENDED, 0, false);
}

/* The words that are held of the addresses of mac can end at another time now */
static void hold_times_of_mac(const struct zebra_mac *mac)
{
	struct listnode *node;
	struct zebra_neigh *n;

	for (ALL_LIST_ELEMENTS_RO(mac->neigh_list, node, n)) {
		if (!n->held || !zaddr_is_judged(n))
			continue;
		if (ask_event(n, ZASK_EV_TIMES, 0, true))
			zaddr_note(n->zevpn, &n->ip);
		/* where the time is over the last question is on its way */
		if (n->held && !n->ask.over)
			hold_plan(n);
	}
}

void zaddr_hold_times_of_segment(const struct zebra_evpn_es *es)
{
	const struct zebra_mac *mac;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(es->mac_list, node, mac))
		hold_times_of_mac(mac);
}

void zaddr_hold_times_changed(void)
{
	const struct zebra_evpn_es *es;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(zmh_info->local_es_list, node, es))
		zaddr_hold_times_of_segment(es);
}

/* How much the route of a peer says of the host. A held word is none */
static int peer_rank(const struct zaddr_verdict *verdict)
{
	if (verdict->peer_active && !verdict->held)
		return 2;
	return verdict->peer_proxy ? 1 : 0;
}

/* ---- the look ---- */

/* Nobody wants the address any more */
static void entry_ends(struct zebra_neigh *n)
{
	struct zebra_evpn *zevpn = n->zevpn;
	struct zebra_mac *mac = n->mac;

	if (zebra_evpn_neigh_frozen(n))
		zaddr_ask_for_route(n);
	zebra_evpn_neigh_del(zevpn, n);
	/* a MAC held for its neighbors alone goes with the last, and its rows with it */
	if (mac)
		zebra_evpn_deref_ip2mac(zevpn, mac);
}

/*
 * The number of the peer's route, and the R of the neighbor (RFC 9047 3.1). A host
 * that is heard here has its own R. One that this node has from the peer alone takes the
 * peer's, as its route is sent as a proxy then.
 */
static void take_route(struct zebra_neigh *n, const struct zaddr_verdict *verdict,
		       const struct zebra_evpn_rcv_route *r)
{
	bool router = n->host_router;

	if (route_counts(verdict)) {
		n->loc_seq = MAX(n->loc_seq, r->seq);
		if (!verdict->active)
			router = zebra_evpn_rcv_router(n->zevpn, &n->ip, r->flags, r->arp_nd);
	} else if (!verdict->active && zebra_evpn_neigh_is_static(n)) {
		router = n->held_router;
	}
	COND_FLAG(n->flags, ZEBRA_NEIGH_ROUTER_FLAG, router);
}

/*
 * A host that has the address against a route is newer than that one, and gets the higher
 * number for the time when it has answered: with an equal one the route would take the
 * address from it then
 */
static void number_above(struct zebra_neigh *n, const struct zebra_evpn_rcv_route *r)
{
	struct zebra_mac *mac = n->mac;

	if (r->seq < n->loc_seq)
		return;
	n->loc_seq = zebra_evpn_neigh_seq_above(r->seq);
	if (!mac || mac->own.seq >= n->loc_seq)
		return;
	zebra_evpn_mac_seq_set(mac, n->loc_seq);
	if (!zevpn_mac_at_node(&mac->own))
		return;
	zebra_evpn_mac_send_add_to_client(mac);
	zebra_evpn_process_neigh_on_local_mac_change(n->zevpn, mac, true, false);
}

/*
 * The row of n was there when zebra started, and its host answers now: that is newer than a
 * route that has not taken the address from the row meanwhile. With the number that the host
 * has so far an equal one would
 */
void zaddr_found_answers(struct zebra_neigh *n)
{
	const struct zebra_evpn_rcv_route *r = zebra_evpn_rcv_of_address(n->zevpn, &n->ip);

	if (n->host == ZADDR_HOST_FOUND && r && r->applied != ZEBRA_EVPN_RCV_NONE &&
	    memcmp(&n->emac, &r->mac, ETH_ALEN) && !route_wins(n, r))
		number_above(n, r);
}

/*
 * n is a local neighbor with the MAC of the word that has the address. True: what follows
 * for the question to its host is another word, and it is looked at again
 */
static bool take_verdict(struct zebra_neigh *n, const struct zaddr_verdict *verdict,
			 const struct zebra_evpn_rcv_route *r)
{
	const struct zaddr_verdict was = n->now;
	const uint32_t old_flags = n->flags;
	const bool was_static = zebra_evpn_neigh_is_static(n);

	n->now = *verdict;
	/* no route goes in while the VXLAN device is away: the entry is that of the one before */
	if (verdict->who == ZADDR_REMOTE)
		n->now.who = was.who;

	take_route(n, verdict, r);
	if (verdict->newer)
		number_above(n, r);
	if (!verdict->held)
		zaddr_hold_ends(n);
	/* that an active peer has heard the host is as good as an answer here */
	if (verdict->peer_active && (n->host == ZADDR_HOST_CLAIMED ||
				     n->host == ZADDR_HOST_CONTESTS || n->host == ZADDR_HOST_FOUND))
		n->host = ZADDR_HOST_OLD;
	/* a peer hears it, or no port here can: with that its word is over */
	if (n->host == ZADDR_HOST_SILENT && !verdict->active)
		n->host = ZADDR_HOST_OLD;
	if (verdict->ask)
		n->asked = ++last_number;
	zebra_evpn_sync_neigh_static_chg(n, was_static, zebra_evpn_neigh_is_static(n), __func__);
	/* that the host has answered or has not lately is no reason to write its row */
	if (n->flags != old_flags || !zaddr_same_row(&was, &n->now) ||
	    (verdict->ask && ((n->host != ZADDR_HOST_CLAIMED && n->host != ZADDR_HOST_CONTESTS) ||
			      n->mac->stay.at == ZADDR_AT_NOWHERE)) ||
	    (!verdict->active && zebra_evpn_neigh_is_static(n) && n->host == ZADDR_HOST_ANSWERED))
		zneigh_kick(n->zevpn->binding, &n->ip);
	if (IS_ZEBRA_DEBUG_EVPN_MH_NEIGH && (n->flags != old_flags || was.active != n->now.active ||
					     !zaddr_same_row(&was, &n->now)))
		zlog_debug("neigh vni %u ip %pIA mac %pEA was %s now %s seq %u%s", n->zevpn->vni,
			   &n->ip, &n->emac, zaddr_text(&was, &(struct zaddr_text_buf){}),
			   ZADDR_TEXT(n), n->loc_seq, verdict->held ? " held" : "");
	zaddr_tell(n);
	/* a host that was learned here is static now, its port may be away since */
	if (!was_static && zebra_evpn_neigh_is_static(n))
		zebra_evpn_mac_not_here(n->mac);
	if (peer_rank(&n->now) < peer_rank(&was) && ask_event(n, ZASK_EV_PEER_LESS, 0, true))
		return true;
	return ask_event(n, ZASK_EV_FACTS, 0, true);
}

static bool drop_note(struct zebra_evpn *zevpn, const struct ipaddr *ip)
{
	struct zaddr_noted ref = { .ip = *ip }, *noted;

	noted = zaddr_noted_find(&zevpn->addr_notes.addresses, &ref);
	if (!noted)
		return false;
	zaddr_noted_del(&zevpn->addr_notes.addresses, noted);
	XFREE(MTYPE_ZADDR_NOTED, noted);
	return true;
}

void zaddr_look(struct zebra_evpn *zevpn, const struct ipaddr *addr)
{
	const struct ipaddr ip = *addr;
	const struct zebra_evpn_rcv_route *r = zebra_evpn_rcv_of_address(zevpn, &ip);
	struct zebra_neigh *n = zebra_evpn_neigh_lookup(zevpn, &ip);
	struct zaddr_verdict verdict;

	drop_note(zevpn, &ip);
	if (!n && !r)
		return;
	/* a set's entry is the set's, and a remote one its route's */
	if (n && !zaddr_is_judged(n)) {
		zaddr_ask_ends(n);
		zaddr_tell(n);
		return;
	}
	verdict = judge(zevpn, n, r);
	switch (verdict.who) {
	case ZADDR_NOBODY:
		if (n)
			entry_ends(n);
		return;
	case ZADDR_REMOTE:
		/* with no host here there is none that moves away, the route begins anew */
		if (n && n->host == ZADDR_HOST_NONE)
			entry_ends(n);
		zebra_evpn_rcv_in_force(zevpn, r);
		/* while the VXLAN device is away no route goes in */
		n = zebra_evpn_neigh_lookup(zevpn, &ip);
		if (n && zaddr_is_judged(n) && take_verdict(n, &verdict, r))
			zaddr_look(zevpn, &ip);
		return;
	case ZADDR_PEER:
		n = zebra_evpn_neigh_of_peer(zevpn, n, r);
		break;
	case ZADDR_GATEWAY:
	case ZADDR_HOST:
	case ZADDR_HELD:
		break;
	}
	if (take_verdict(n, &verdict, r))
		zaddr_look(zevpn, &ip);
}

/* ---- the turns ---- */

void zaddr_notes_init(struct zaddr_notes *notes)
{
	zaddr_noted_init(&notes->addresses);
}

void zaddr_notes_fini(struct zaddr_notes *notes)
{
	struct zaddr_noted *noted;

	notes->over = true;
	event_cancel(&notes->turn);
	while ((noted = zaddr_noted_pop(&notes->addresses)))
		XFREE(MTYPE_ZADDR_NOTED, noted);
	zaddr_noted_fini(&notes->addresses);
}

static bool take_first(struct zebra_evpn *zevpn)
{
	struct zaddr_noted *noted = zaddr_noted_pop(&zevpn->addr_notes.addresses);
	struct ipaddr ip;

	if (!noted)
		return false;
	ip = noted->ip;
	XFREE(MTYPE_ZADDR_NOTED, noted);
	zaddr_look(zevpn, &ip);
	return true;
}

void zaddr_take_all_turns(struct zebra_evpn *zevpn)
{
	while (take_first(zevpn))
		;
}

static void take_turns(struct event *event)
{
	struct zebra_evpn *zevpn = EVENT_ARG(event);
	struct timeval began;

	monotime(&began);
	while (take_first(zevpn))
		if (monotime_since(&began, NULL) > ZADDR_TURN_USEC)
			break;
	if (zaddr_waits(zevpn))
		event_add_event(zrouter.master, take_turns, zevpn, 0, &zevpn->addr_notes.turn);
	else
		zevpn_hosts_addresses_looked(zevpn);
}

bool zaddr_waits(const struct zebra_evpn *zevpn)
{
	return zaddr_noted_count(&zevpn->addr_notes.addresses) != 0;
}

void zaddr_note(struct zebra_evpn *zevpn, const struct ipaddr *ip)
{
	struct zebra_neigh *n = zebra_evpn_neigh_lookup(zevpn, ip);
	struct zaddr_noted ref = { .ip = *ip }, *noted;
	struct numbers numbers = {};
	struct zaddr_place at;

	if (zevpn->addr_notes.over)
		return;
	/* the MAC can be back before the turn, and that is a new stay */
	if (n && n->held) {
		at = place_of(n->mac, &numbers);
		if (zaddr_held_ends(&at, number_of(&numbers, &n->held_esi)))
			zaddr_hold_ends(n);
	}
	if (zaddr_noted_find(&zevpn->addr_notes.addresses, &ref))
		return;
	noted = XCALLOC(MTYPE_ZADDR_NOTED, sizeof(*noted));
	noted->ip = *ip;
	zaddr_noted_add(&zevpn->addr_notes.addresses, noted);
	event_add_event(zrouter.master, take_turns, zevpn, 0, &zevpn->addr_notes.turn);
}

void zaddr_take_turn(struct zebra_evpn *zevpn, const struct ipaddr *ip)
{
	if (drop_note(zevpn, ip))
		zaddr_look(zevpn, ip);
}

void zaddr_mac_changed(const struct zebra_mac *mac)
{
	struct listnode *node;
	struct zebra_neigh *n;

	for (ALL_LIST_ELEMENTS_RO(mac->neigh_list, node, n))
		if (zaddr_is_judged(n))
			zaddr_note(mac->zevpn, &n->ip);
	/* a route can have lost its entry to another place of the MAC, and gets it again */
	zebra_evpn_rcv_note_addresses(mac->zevpn, &mac->macaddr);
}

static void segments_turn(struct event *event)
{
	esi_t *esis = segments.esis, *esi;

	segments.esis = NULL;
	darr_foreach_p (esis, esi)
		zebra_evpn_rcv_segment_changed(esi);
	darr_free(esis);
}

void zaddr_segment_changed(const struct zebra_evpn_es *es)
{
	const struct zebra_mac *mac;
	struct listnode *node;

	/* an address can be held for the segment without a route */
	for (ALL_LIST_ELEMENTS_RO(es->mac_list, node, mac))
		zaddr_mac_changed(mac);
	*darr_append(segments.esis) = es->esi;
	event_add_event(zrouter.master, segments_turn, NULL, 0, &segments.turn);
}

void zaddr_terminate(void)
{
	struct zebra_neigh *n;

	event_cancel(&segments.turn);
	darr_free(segments.esis);
	event_cancel(&asks.turn);
	event_cancel(&asks.late);
	while ((n = zask_queue_first(&asks.queue)) || (n = zask_turns_first(&asks.turns)) ||
	       (n = zask_turns_first(&asks.out)))
		zaddr_ask_ends(n);
	asks.pace = (struct zask_pace){};
}

/* ---- all addresses of an instance ---- */

void zaddr_ends(struct zebra_neigh *n)
{
	withdraw(n);
}

void zaddr_replay(struct zebra_evpn *zevpn)
{
	struct zebra_neigh *n;

	frr_each (zebra_neigh_db, zevpn->neigh_table, n) {
		/* bgpd asks for what it may have too */
		n->told = (struct zaddr_told){};
		if (!CHECK_FLAG(n->flags, ZEBRA_NEIGH_IRB))
			zaddr_tell(n);
	}
}

void zaddr_withdraw_all(struct zebra_evpn *zevpn)
{
	struct zebra_neigh *n;

	frr_each (zebra_neigh_db, zevpn->neigh_table, n)
		withdraw(n);
}

void zaddr_ask_for_route(const struct zebra_neigh *n)
{
	if (zebra_evpn_send_to_client_ok(n->zevpn))
		zebra_evpn_macip_send_msg_to_client(n->zevpn, &n->emac, &n->ip, 0, 0, 0,
						    ZEBRA_NEIGH_INACTIVE, NULL, ZEBRA_MACIP_DEL);
}
