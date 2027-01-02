// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Who has a host, when this node and a peer both say so: bgpd's selection in
 * the tables of bd100 beside a zebra of this test's own. bgpd reads the peer's
 * routes from the wire. What it tells zebra changes the row of that zebra, and
 * what that zebra tells it back comes in as zebra's messages do.
 *
 * The zebra has the rules of zebra's MAC table: a route with a lower number
 * does not take the row of a host that is announced, a peer's static route
 * elsewhere takes it whatever its number, a static one on a segment of this
 * node changes nothing, a peer's route on a segment of this node makes a row
 * here that is announced as proxy, and that row is held for a while when the
 * peer's word ends. When a row that bgpd was told of goes to a peer, or ends,
 * bgpd is told so.
 *
 * Some orders of events are written down, then every order of ORDER events
 * runs. The peer's address is above or below the one of this node, and what the
 * two daemons say arrives at once or crosses the next event. When all is at
 * rest, this holds:
 *
 * - it comes to a rest;
 * - a host that is here, and that no peer has, is announced;
 * - bgpd has nothing of a host that zebra took back;
 * - a host that only a peer has is behind that peer in zebra;
 * - a route is a proxy's if the host was not heard here, and only then;
 * - a host that a peer's static route beats is not announced;
 * - of a host on a segment that a peer of the segment has too, bgpd's path and
 *   zebra know it;
 * - a route that took the row of the host was not told again for that.
 */

#include <zebra.h>

#include "frrevent.h"
#include "ipaddr.h"
#include "prefix.h"
#include "printfrr.h"
#include "sockunion.h"
#include "stream.h"
#include "vrf.h"
#include "vxlan.h"
#include "workqueue.h"
#include "zclient.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_attr_evpn.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_model_evpn.h"
#include "bgpd/bgp_nexthop.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_path.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_zebra.h"

#include "tests/bgpd/test_bgp_evpn_attached.h"
#include "tests/bgpd/test_bgp_evpn_local_deferred.h"
#include "tests/bgpd/test_bgp_model_evpn_zebra.h"
#include "tests/bgpd/test_bgp_model_process.h"

#include "test_evpn_said.h"

#define ORDER 4
#define VNI   100
/* the holds that end behind one event, before it counts as a circle */
#define HOLDS_MAX 6

enum kind { K_MAC, K_ADDRESS, K_SEGMENT_MAC, K_SEGMENT_ADDRESS, K_COUNT };

static const char *const kind_names[K_COUNT] = {
	"a MAC",
	"an address",
	"a MAC on a segment",
	"an address on a segment",
};

enum step {
	S_END,
	/* the host here says something, or its row ends */
	S_SPEAKS,
	S_LEAVES,
	/* a row that nobody speaks for any more ends */
	S_AGES,
	/* the peer has the host at another place than this node */
	S_AWAY_0,
	S_AWAY_2,
	S_AWAY_STATIC,
	/* the peer has it on the segment both are on, only there */
	S_SEGMENT_0,
	S_SEGMENT_2,
	S_SEGMENT_STATIC,
	S_WITHDRAWN,
	/* the RD of bd100 changes: its routes leave the global table and come again */
	S_RD,
	/* the routes of bd100 are built again, as with another router MAC or tunnel address */
	S_BUILT,
	S_COUNT
};

static const struct {
	const char *name;
	uint32_t number;
	bool segment, sticky;
} steps[S_COUNT] = {
	[S_SPEAKS] = { "host speaks" },
	[S_LEAVES] = { "host leaves" },
	[S_AGES] = { "row ages" },
	[S_AWAY_0] = { "peer elsewhere, number 0" },
	[S_AWAY_2] = { "peer elsewhere, number 2", 2 },
	[S_AWAY_STATIC] = { "peer elsewhere, static", 0, false, true },
	[S_SEGMENT_0] = { "peer on the segment, number 0", 0, true },
	[S_SEGMENT_2] = { "peer on the segment, number 2", 2, true },
	[S_SEGMENT_STATIC] = { "peer on the segment, static", 0, true, true },
	[S_WITHDRAWN] = { "peer withdraws" },
	[S_RD] = { "RD changes" },
	[S_BUILT] = { "routes built again" },
};

static struct bgp *bgp;
static struct peer *from;
static struct evpn_bd *bd100;
static esi_t segment;
static struct ethaddr host_mac = { .octet = { 0x02, 0, 0, 0, 4, 1 } };
static int failed;

/* How the events of a sequence run. */
static struct {
	enum kind kind;
	/* the peer's address is below this node's */
	bool below;
	/* what the daemons say crosses the next event */
	bool crossing;
	/* the host is configured here: static, and its row is nobody else's */
	bool configured;
} way;

/* What the peer says: a step, S_END for nothing. */
static enum step said;

enum outcome { O_NONE, O_REMOTE, O_SYNC };

struct word {
	bool add, proxy;
	/* not add: a peer's route has the row now */
	bool taken;
	uint32_t number;
};

/* zebra: its row of the host, and what it has told. */
static struct {
	enum { R_NONE, R_HERE, R_REMOTE } row;
	/* R_HERE: the host was heard, a peer of the segment has it, or proxies for it */
	bool active, peer_active, peer_proxy;
	/* the time a peer's host is held for runs */
	bool hold;
	uint32_t number, remote_number;
	bool remote_static;
	/* what became of the route bgpd told last */
	enum outcome applied;
	/* bgpd was told of the host */
	bool told;
	/* the times a route came that has the row already, and whether one did by a word "taken" */
	unsigned int again;
	bool told_again;
	struct word words[16];
	unsigned int n_words;
} zebra;

bool __wrap_bgp_zebra_evpn_connected(void)
{
	return true;
}

void __wrap_bgp_zebra_evpn_replay_request(enum zapi_evpn_replay_scope scope,
					  const struct zapi_evpn_name *name, uint32_t id)
{
}

bool __wrap_bgp_nht_peer_ask(struct peer *asking)
{
	return true;
}

struct bgp_path_nht_result __wrap_bgp_path_nht_sync(struct bgp_path_info *pi)
{
	return (struct bgp_path_nht_result){ .says = true, .valid = true };
}

static void given(const char *what, bool holds)
{
	if (holds)
		return;
	printf("setup failed: %s\n", what);
	exit(2);
}

static bool on_segment(void)
{
	return way.kind == K_SEGMENT_MAC || way.kind == K_SEGMENT_ADDRESS;
}

static bool mac_only(void)
{
	return way.kind == K_MAC || way.kind == K_SEGMENT_MAC;
}

static struct ipaddr host_ip(void)
{
	struct ipaddr ip = {};

	if (!mac_only())
		str2ipaddr("10.1.1.5", &ip);
	return ip;
}

/* zebra. */

static bool zebra_announces(void)
{
	return zebra.row == R_HERE && (zebra.active || zebra.peer_active);
}

static void zebra_tells(bool add)
{
	given("the words of zebra fit", zebra.n_words < array_size(zebra.words));
	zebra.words[zebra.n_words++] = (struct word){ .add = add,
						      .proxy = !zebra.active,
						      .taken = zebra.row == R_REMOTE,
						      .number = zebra.number };
	zebra.told = add;
}

static void zebra_row_ends(void)
{
	zebra.row = R_NONE;
	zebra.active = zebra.peer_active = zebra.peer_proxy = zebra.hold = false;
	zebra.number = zebra.remote_number = 0;
	zebra.remote_static = false;
}

/* A peer of the segment has the host too, or proxies for one that has it. */
static void zebra_sync(uint32_t number, bool proxy)
{
	bool announced = zebra_announces(), here = zebra.row == R_HERE;

	if (announced && number < zebra.number)
		return;
	if (!here) {
		zebra.row = R_HERE;
		zebra.active = zebra.peer_active = false;
	}
	zebra.peer_proxy = proxy;
	if (proxy) {
		zebra.hold = zebra.peer_active;
	} else {
		zebra.peer_active = true;
		zebra.hold = false;
	}
	if (here && announced == zebra_announces() && number <= zebra.number)
		return;
	zebra.number = MAX(zebra.number, number);
	if (zebra_announces())
		zebra_tells(true);
}

static void zebra_remote(uint32_t number, bool sticky)
{
	if (zebra.row == R_REMOTE && zebra.remote_number == number && zebra.remote_static == sticky)
		zebra.again++;
	if (zebra.row == R_HERE) {
		if (way.configured && zebra.active)
			return;
		if (!sticky && zebra_announces() && number < zebra.number)
			return;
	}
	zebra.row = R_REMOTE;
	zebra.active = zebra.peer_active = zebra.peer_proxy = zebra.hold = false;
	zebra.remote_number = number;
	zebra.remote_static = sticky;
	if (zebra.told)
		zebra_tells(false);
}

static void zebra_takes_back(void)
{
	if (zebra.applied == O_REMOTE && zebra.row == R_REMOTE)
		zebra_row_ends();
	if (zebra.applied == O_SYNC && zebra.row == R_HERE) {
		zebra.peer_proxy = false;
		zebra.hold = zebra.peer_active;
	}
	zebra.applied = O_NONE;
}

/* The time a peer's host is held for is over. The row and its number stay until the row ages. */
static void zebra_hold_ends(void)
{
	zebra.hold = zebra.peer_active = false;
	if (!zebra.active)
		zebra_tells(false);
}

static void zebra_hears(void)
{
	if (zebra.row == R_REMOTE) {
		if (zebra.remote_static)
			return;
		zebra.number = MAX(zebra.remote_number + 1, zebra.number);
	} else if (zebra.active) {
		return;
	}
	zebra.row = R_HERE;
	zebra.active = true;
	zebra_tells(true);
}

static void zebra_loses_host(void)
{
	zebra.active = false;
	if (zebra.peer_active) {
		zebra_tells(true);
		return;
	}
	zebra_tells(false);
	if (!zebra.peer_proxy)
		zebra_row_ends();
}

/*
 * A route with an address is one for the MAC too, in its own table: only the
 * host's own row counts here.
 */
static bool of_the_host(const struct prefix_evpn *p)
{
	return p->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE &&
	       is_evpn_prefix_ipaddr_none(p) == mac_only();
}

enum zclient_send_status __wrap_evpn_zebra_install(struct bgp *of, struct evpn_bd *vpn,
						   const struct prefix_evpn *p,
						   struct bgp_path_info *pi)
{
	bool here = bgp_evpn_es_answers_local(of, bgp_evpn_attr_get_esi(pi->attr));
	enum outcome outcome = O_REMOTE;
	uint32_t number;
	bool sticky, proxy;

	if (!of_the_host(p))
		return ZCLIENT_SEND_SUCCESS;
	if (pi->sub_type == BGP_ROUTE_IMPORTED) {
		number = bgp_attr_get_mm_seqnum(pi->attr);
		sticky = CHECK_FLAG(bgp_attr_get_evpn_flags(pi->attr), ATTR_EVPN_FLAG_STICKY);
		proxy = bgp_evpn_attr_is_proxy(pi->attr);
	} else {
		if (!bgp_evpn_attr_is_sync(pi->attr))
			return ZCLIENT_SEND_SUCCESS;
		number = bgp_evpn_attr_get_sync_seq(pi->attr);
		sticky = CHECK_FLAG(bgp_attr_get_es_flags(pi->attr), ATTR_ES_PEER_STICKY);
		proxy = !CHECK_FLAG(bgp_attr_get_es_flags(pi->attr), ATTR_ES_PEER_ACTIVE);
	}
	if (here)
		outcome = sticky ? O_NONE : O_SYNC;
	if (zebra.applied != outcome)
		zebra_takes_back();
	zebra.applied = outcome;
	if (outcome == O_SYNC)
		zebra_sync(number, proxy);
	else if (outcome == O_REMOTE)
		zebra_remote(number, sticky);
	return ZCLIENT_SEND_SUCCESS;
}

enum zclient_send_status __wrap_evpn_zebra_uninstall(struct bgp *of, struct evpn_bd *vpn,
						     const struct prefix_evpn *p,
						     struct bgp_path_info *pi, bool is_sync)
{
	if (of_the_host(p))
		zebra_takes_back();
	return ZCLIENT_SEND_SUCCESS;
}

/* The wire. */

static void put_nlri(struct stream *s, bool here)
{
	struct ipaddr ip = host_ip();
	size_t bytes = mac_only() ? 0 : 4;

	stream_putc(s, BGP_EVPN_MAC_IP_ROUTE);
	stream_putc(s, 8 + 10 + 4 + 1 + 6 + 1 + bytes + 3);
	/* the RD 65002:1 */
	stream_putw(s, 0);
	stream_putw(s, 65002);
	stream_putl(s, 1);
	stream_put(s, here ? &segment : zero_esi, ESI_BYTES);
	stream_putl(s, 0);
	stream_putc(s, 48);
	stream_put(s, &host_mac, ETH_ALEN);
	stream_putc(s, bytes * 8);
	stream_put(s, &ip.ipaddr_v4, bytes);
	stream_put3(s, VNI);
}

static void put_attributes(struct stream *s, enum step step)
{
	struct in_addr nexthop;
	size_t at, start;

	stream_putc(s, BGP_ATTR_FLAG_TRANS);
	stream_putc(s, BGP_ATTR_ORIGIN);
	stream_putc(s, 1);
	stream_putc(s, BGP_ORIGIN_IGP);

	stream_putc(s, BGP_ATTR_FLAG_TRANS);
	stream_putc(s, BGP_ATTR_AS_PATH);
	stream_putc(s, 0);

	stream_putc(s, BGP_ATTR_FLAG_TRANS);
	stream_putc(s, BGP_ATTR_LOCAL_PREF);
	stream_putc(s, 4);
	stream_putl(s, 100);

	stream_putc(s, BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANS);
	stream_putc(s, BGP_ATTR_EXT_COMMUNITIES);
	stream_putc(s, 3 * ECOMMUNITY_SIZE);
	stream_putc(s, ECOMMUNITY_ENCODE_AS);
	stream_putc(s, ECOMMUNITY_ROUTE_TARGET);
	stream_putw(s, 65001);
	stream_putl(s, VNI);
	stream_putc(s, ECOMMUNITY_ENCODE_OPAQUE);
	stream_putc(s, ECOMMUNITY_OPAQUE_SUBTYPE_ENCAP);
	stream_putl(s, 0);
	stream_putw(s, BGP_ENCAP_TYPE_VXLAN);
	stream_putc(s, ECOMMUNITY_ENCODE_EVPN);
	stream_putc(s, ECOMMUNITY_EVPN_SUBTYPE_MACMOBILITY);
	stream_putc(s, steps[step].sticky ? ECOMMUNITY_EVPN_SUBTYPE_MACMOBILITY_FLAG_STICKY : 0);
	stream_putc(s, 0);
	stream_putl(s, steps[step].number);

	stream_putc(s, BGP_ATTR_FLAG_OPTIONAL);
	stream_putc(s, BGP_ATTR_MP_REACH_NLRI);
	at = stream_get_endp(s);
	stream_putc(s, 0);
	start = stream_get_endp(s);
	stream_putw(s, IANA_AFI_L2VPN);
	stream_putc(s, IANA_SAFI_EVPN);
	inet_pton(AF_INET, way.below ? "192.0.2.2" : "192.0.2.9", &nexthop);
	stream_putc(s, 4);
	stream_put_in_addr(s, &nexthop);
	stream_putc(s, 0);
	put_nlri(s, steps[step].segment);
	stream_putc_at(s, at, stream_get_endp(s) - start);
}

static void peer_says(enum step step)
{
	struct stream *s = from->connection->curr;
	struct bgp_nlri update = {}, withdraw = {};
	struct attr attr = {};

	said = step;
	stream_reset(s);
	put_attributes(s, step);
	given("the attributes of an UPDATE parse",
	      bgp_attr_parse(from->connection, &attr, stream_get_endp(s), &update, &withdraw,
			     false) == BGP_ATTR_PARSE_PROCEED);
	given("the EVPN NLRI of an UPDATE parses",
	      update.length && bgp_nlri_parse(from, &attr, &update, false) == BGP_NLRI_PARSE_OK);
	bgp_attr_unintern_sub(&attr);
}

static void peer_withdraws(void)
{
	struct stream *s = from->connection->curr;
	struct bgp_nlri nlri = { .afi = AFI_L2VPN, .safi = SAFI_EVPN };

	said = S_END;
	stream_reset(s);
	put_nlri(s, false);
	nlri.nlri = STREAM_DATA(s);
	nlri.length = stream_get_endp(s);
	given("the EVPN NLRI of a withdrawal parses",
	      bgp_nlri_parse(from, NULL, &nlri, true) == BGP_NLRI_PARSE_OK);
}

static void rd_changes(void)
{
	bgp_evpn_handle_rd_change(bgp, bd100, 1);
	bgp_evpn_handle_rd_change(bgp, bd100, 0);
}

/* bgpd works, its queue to zebra goes out, and zebra's words come in. */

static void drain(void)
{
	struct event ev = { .arg = bgp->process_queue, .master = bm->master };

	while (bgp->process_queue && !work_queue_empty(bgp->process_queue)) {
		event_cancel(&bgp->process_queue->event);
		work_queue_run(&ev);
	}
}

static void queue_out(void)
{
	while (bm->t_bgp_zebra_route) {
		void (*serve)(struct event *event) = bm->t_bgp_zebra_route->func;

		event_cancel(&bm->t_bgp_zebra_route);
		serve(NULL);
	}
}

static void word_in(void)
{
	struct word word = zebra.words[0];
	struct ipaddr ip = host_ip();
	esi_t esi = on_segment() ? segment : *zero_esi;
	uint8_t flags = 0;

	memmove(zebra.words, zebra.words + 1, --zebra.n_words * sizeof(word));
	if (!word.add) {
		bgp_evpn_local_macip_del(bgp, VNI, &host_mac, &ip,
					 word.taken ? ZEBRA_NEIGH_TAKEN : ZEBRA_NEIGH_ACTIVE);
		return;
	}
	if (word.proxy)
		SET_FLAG(flags, ZEBRA_MACIP_TYPE_PROXY_ADVERT);
	if (way.configured)
		SET_FLAG(flags, ZEBRA_MACIP_TYPE_STICKY);
	bgp_evpn_local_macip_add(bgp, VNI, &host_mac, &ip, flags, 0, word.number, &esi);
}

/* Until nobody has something to say. Whether that came. */
static bool rest(void)
{
	unsigned int holds = 0, again;
	bool taken;

	for (;;) {
		drain();
		queue_out();
		if (zebra.n_words) {
			taken = !zebra.words[0].add && zebra.words[0].taken;
			again = zebra.again;
			word_in();
			if (!taken)
				continue;
			drain();
			queue_out();
			zebra.told_again |= zebra.again != again;
		} else if (zebra.hold) {
			if (++holds > HOLDS_MAX)
				return false;
			zebra_hold_ends();
		} else {
			return true;
		}
	}
}

/* Whether the event is one of this kind of host and changes something. */
static bool step_possible(enum step step)
{
	switch (step) {
	case S_SPEAKS:
		return !zebra.active;
	case S_LEAVES:
		return zebra.active;
	case S_AGES:
		return zebra.row == R_HERE && !zebra_announces() && !zebra.peer_proxy;
	case S_AWAY_0:
	case S_AWAY_2:
	case S_AWAY_STATIC:
		return said != step;
	case S_SEGMENT_0:
	case S_SEGMENT_2:
	case S_SEGMENT_STATIC:
		return on_segment() && said != step;
	case S_WITHDRAWN:
		return said != S_END;
	case S_RD:
	case S_BUILT:
		return true;
	case S_END:
	case S_COUNT:
		break;
	}
	return false;
}

static void step_do(enum step step)
{
	if (step == S_SPEAKS)
		zebra_hears();
	else if (step == S_LEAVES)
		zebra_loses_host();
	else if (step == S_AGES)
		zebra_row_ends();
	else if (step == S_WITHDRAWN)
		peer_withdraws();
	else if (step == S_RD)
		rd_changes();
	else if (step == S_BUILT)
		update_routes_for_vni(bgp, bd100);
	else
		peer_says(step);
	drain();
}

/* The tables. */

static struct bgp_path_info *local_path(struct bgp_dest *dest)
{
	struct bgp_path_info *pi;

	if (!dest)
		return NULL;
	pi = bgp_evpn_published_path(bgp, dest, bgp_evpn_publisher_bd(bd100));
	bgp_dest_unlock_node(dest);
	return pi && !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED) ? pi : NULL;
}

static struct prefix_evpn host_key(void)
{
	struct ipaddr ip = host_ip();
	struct prefix_evpn p;

	build_evpn_type2_prefix(&p, bd100->eth_tag, &host_mac, &ip);
	return p;
}

/* the path of the host that bgpd has from zebra */
static struct bgp_path_info *own_path(void)
{
	struct prefix_evpn p = host_key();

	return local_path(evpn_bd_node_lookup(bd100, &p, NULL));
}

static bool known(void)
{
	return !!own_path();
}

/* and announces it: its route in the global table */
static struct bgp_path_info *announced(void)
{
	struct prefix_evpn p = host_key();

	return local_path(bgp_evpn_global_node_lookup(bgp->rib[AFI_L2VPN][SAFI_EVPN], SAFI_EVPN,
						      &p, evpn_bd_held_rd(bd100), NULL));
}

/* What holds at rest. */

enum rule {
	RULE_REST,
	RULE_ANNOUNCED,
	RULE_GONE,
	RULE_FOLLOWS,
	RULE_PROXY,
	RULE_BEATEN,
	RULE_SYNC,
	RULE_ONCE,
	RULE_COUNT
};

static const char *const rule_names[RULE_COUNT] = {
	[RULE_REST] = "it comes to a rest",
	[RULE_ANNOUNCED] = "a host that no peer has is announced",
	[RULE_GONE] = "bgpd has nothing of a host zebra took back",
	[RULE_FOLLOWS] = "a host only a peer has is behind that peer",
	[RULE_PROXY] = "a proxy's route is one of a host not heard here",
	[RULE_BEATEN] = "a host that a static route beats is not announced",
	[RULE_SYNC] = "the path and zebra know that a peer of the segment has the host",
	[RULE_ONCE] = "a route that took the host is not told again for it",
};

/* What a peer of the segment says is in the attributes of the path, and zebra was told it. */
static bool peer_is_known(void)
{
	bool peer = said != S_END && steps[said].segment;
	struct bgp_path_info *own = own_path();

	if (!own || !on_segment())
		return true;
	if (bgp_evpn_attr_is_sync(own->attr) != peer)
		return false;
	if (!peer)
		return !bgp_evpn_attr_get_sync_seq(own->attr) && zebra.applied != O_SYNC;
	return bgp_evpn_attr_get_sync_seq(own->attr) ==
		       MAX(bgp_attr_get_mm_seqnum(own->attr), steps[said].number) &&
	       CHECK_FLAG(bgp_attr_get_es_flags(own->attr), ATTR_ES_PEER_ACTIVE) &&
	       (steps[said].sticky || (zebra.applied == O_SYNC && zebra.peer_active));
}

static bool rule_holds(enum rule rule)
{
	struct bgp_path_info *pi = announced();

	switch (rule) {
	case RULE_ANNOUNCED:
		return !zebra.active || said != S_END || pi;
	case RULE_GONE:
		return zebra.told || (!pi && !known());
	case RULE_FOLLOWS:
		if (zebra.active || said == S_END || said == S_SEGMENT_STATIC)
			return true;
		if (steps[said].segment)
			return zebra.row == R_HERE && zebra.peer_active;
		return zebra.row == R_REMOTE;
	case RULE_PROXY:
		return !pi || bgp_evpn_attr_is_proxy(pi->attr) == !zebra.active;
	case RULE_BEATEN:
		return !pi || said == S_END || !steps[said].sticky || way.configured;
	case RULE_SYNC:
		return peer_is_known();
	case RULE_ONCE:
		return !zebra.told_again;
	case RULE_REST:
	case RULE_COUNT:
		break;
	}
	return true;
}

/* A state in words, for a failure */
static const char *state_text(void)
{
	static const char *const row_names[] = { "none", "here", "remote" };
	static char buf[256];
	struct bgp_path_info *pi = announced();

	snprintfrr(buf, sizeof(buf), "zebra: row %s%s%s%s, number %u; bgpd: %s, %s",
		   row_names[zebra.row], zebra.active ? ", heard" : "",
		   zebra.peer_active ? ", peer has it" : "",
		   zebra.peer_proxy ? ", peer proxies" : "", zebra.number,
		   known() ? "knows it" : "does not know it",
		   !pi				      ? "announces nothing"
		   : bgp_evpn_attr_is_proxy(pi->attr) ? "announces it as proxy"
						      : "announces it");
	return buf;
}

static void clean_up(void)
{
	if (said != S_END)
		peer_withdraws();
	/* also behind a circle */
	rest();
	if (zebra.active)
		zebra_loses_host();
	given("a sequence ends", rest());
	/* a path that zebra took back and that bgpd kept is no part of the next sequence */
	if (known() || announced()) {
		zebra_tells(false);
		given("a leftover ends", rest() && !known() && !announced());
	}
	memset(&zebra, 0, sizeof(zebra));
}

static void order_text(const enum step *order, size_t n, char *buf, size_t size)
{
	size_t i;

	buf[0] = '\0';
	for (i = 0; i < n && order[i] != S_END; i++) {
		if (i)
			strlcat(buf, ", ", size);
		strlcat(buf, steps[order[i]].name, size);
	}
	if (way.below)
		strlcat(buf, " (the peer's address is the lower one)", size);
	if (way.crossing)
		strlcat(buf, " (words cross)", size);
}

/* Orders that are written down */

struct story {
	const char *name;
	enum step order[ORDER];
	/* how it is at the end */
	bool announced, proxy;
	/* of a host that is on no segment, else of one that is */
	bool plain;
	bool crossing, configured;
	/* the peer's address is below this node's */
	bool below;
};

static const struct story stories[] = {
	{ .name = "a peer's static route comes and goes, the host is announced again",
	  .order = { S_SPEAKS, S_SEGMENT_STATIC, S_WITHDRAWN },
	  .announced = true },
	{ .name = "a peer's route is static no more, the host is announced again",
	  .order = { S_SPEAKS, S_SEGMENT_STATIC, S_SEGMENT_0 },
	  .announced = true },
	{ .name = "a peer of the segment goes to a lower number, it is a proxy's route still",
	  .order = { S_SEGMENT_2, S_SEGMENT_0 },
	  .announced = true,
	  .proxy = true },
	{ .name = "the host leaves this node, a peer of the segment has it with a lower number",
	  .order = { S_SEGMENT_2, S_SPEAKS, S_SEGMENT_0, S_LEAVES },
	  .announced = true,
	  .proxy = true },
	{ .name = "a proxy's route meets the word that the host is elsewhere",
	  .order = { S_SEGMENT_0, S_AWAY_0 },
	  .crossing = true },
	{ .name = "the RD changes while a peer's static route is there, the host is announced behind it",
	  .order = { S_SPEAKS, S_SEGMENT_STATIC, S_RD, S_WITHDRAWN },
	  .announced = true },
	{ .name = "the routes are built again while a peer's static route is there, the host is announced behind it",
	  .order = { S_SPEAKS, S_SEGMENT_STATIC, S_BUILT, S_WITHDRAWN },
	  .announced = true },
	{ .name = "a peer of the segment has the host too, and its route changes",
	  .order = { S_SPEAKS, S_SEGMENT_0, S_SEGMENT_2, S_BUILT },
	  .announced = true },
	{ .name = "the host of a peer of the segment speaks here too",
	  .order = { S_SEGMENT_2, S_SPEAKS, S_RD },
	  .announced = true },
	/* these hold with a path that is kept and with one that is not */
	{ .name = "the RD changes while a peer's static route is there, the host is not announced",
	  .order = { S_SPEAKS, S_SEGMENT_STATIC, S_RD } },
	{ .name = "a host that moved away stays unannounced when the peer's route goes",
	  .order = { S_SPEAKS, S_AWAY_2, S_WITHDRAWN },
	  .plain = true },
	{ .name = "a host that moved away from the segment stays unannounced",
	  .order = { S_SPEAKS, S_AWAY_2, S_WITHDRAWN } },
	{ .name = "a host that moved away and came back is announced",
	  .order = { S_SPEAKS, S_AWAY_2, S_SPEAKS },
	  .announced = true,
	  .plain = true },
	{ .name = "a peer's static route elsewhere takes the host",
	  .order = { S_SPEAKS, S_AWAY_STATIC },
	  .plain = true },
	{ .name = "a static host of this node stays beside a peer's higher number",
	  .order = { S_SPEAKS, S_AWAY_2 },
	  .announced = true,
	  .plain = true,
	  .configured = true },
	{ .name = "a static host of this node stays beside a peer's static one",
	  .order = { S_SPEAKS, S_AWAY_STATIC, S_WITHDRAWN },
	  .announced = true,
	  .plain = true,
	  .configured = true },
	/* zebra has declined that route, and hears of it when its own host is gone */
	{ .name = "a static host of this node goes, a peer's static route has it",
	  .order = { S_SPEAKS, S_AWAY_STATIC, S_LEAVES },
	  .plain = true,
	  .configured = true,
	  .below = true },
	{ .name = "a static host of this node goes, a peer's static route has it, words cross",
	  .order = { S_SPEAKS, S_AWAY_STATIC, S_LEAVES },
	  .plain = true,
	  .crossing = true,
	  .configured = true,
	  .below = true },
	{ .name = "a proxy's route ends when the hold does",
	  .order = { S_SEGMENT_0, S_WITHDRAWN } },
	{ .name = "a host here is announced also when the peer of the segment goes",
	  .order = { S_SEGMENT_0, S_SPEAKS, S_WITHDRAWN },
	  .announced = true },
};

static void story_run(const struct story *story)
{
	struct bgp_path_info *pi;
	enum rule rule;
	char name[160];
	bool ok = true;
	size_t i;

	snprintfrr(name, sizeof(name), "evpn local kept, %s, %s",
		   mac_only() ? "a MAC" : "an address", story->name);
	for (i = 0; i < ORDER && story->order[i] != S_END; i++) {
		step_do(story->order[i]);
		/* the last word of all arrives in both ways */
		if (!way.crossing || i + 1 == ORDER || story->order[i + 1] == S_END)
			ok = rest() && ok;
	}
	pi = announced();
	ok = ok && !!pi == story->announced &&
	     (!pi || bgp_evpn_attr_is_proxy(pi->attr) == story->proxy);
	for (rule = 0; rule < RULE_COUNT; rule++)
		ok = ok && rule_holds(rule);
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok) {
		printf("  %s\n", state_text());
		failed = 1;
	}
	clean_up();
}

static void stories_run(void)
{
	size_t i;

	for (way.kind = 0; way.kind < K_COUNT; way.kind++)
		for (i = 0; i < array_size(stories); i++) {
			if (stories[i].plain == on_segment())
				continue;
			way.crossing = stories[i].crossing;
			way.configured = stories[i].configured;
			way.below = stories[i].below;
			story_run(&stories[i]);
		}
	way.crossing = way.configured = way.below = false;
}

/* Every order */

static struct {
	unsigned long bad;
	char first[640];
} broken[RULE_COUNT];

static void rule_broken(enum rule rule, const enum step *order, size_t n)
{
	char text[320];

	if (broken[rule].bad++)
		return;
	order_text(order, n, text, sizeof(text));
	snprintfrr(broken[rule].first, sizeof(broken[rule].first), "%s\n    %s", text,
		   state_text());
}

/*
 * Runs the order up to the first state that is wrong, or to its first event
 * that cannot happen. The number of events that ran, an event that cannot
 * happen among them.
 */
static size_t order_run(const enum step *order)
{
	bool wrong = false;
	enum rule rule;
	size_t i;

	for (i = 0; i < ORDER && !wrong; i++) {
		if (!step_possible(order[i])) {
			i++;
			break;
		}
		step_do(order[i]);
		if (way.crossing && i % 2 == 0)
			continue;
		if (!rest()) {
			rule_broken(RULE_REST, order, i + 1);
			wrong = true;
			continue;
		}
		for (rule = 0; rule < RULE_COUNT; rule++)
			if (!rule_holds(rule)) {
				rule_broken(rule, order, i + 1);
				wrong = true;
			}
	}
	clean_up();
	return i;
}

/* The next order that differs in the first n events, false: there is none. */
static bool order_next(enum step *order, size_t n)
{
	size_t i;

	for (i = n; i < ORDER; i++)
		order[i] = S_COUNT - 1;
	for (i = ORDER; i-- > 0;) {
		if (++order[i] < S_COUNT)
			return true;
		order[i] = S_END + 1;
	}
	return false;
}

static void every_order(void)
{
	enum step order[ORDER];
	unsigned long orders;
	unsigned int v;
	enum rule rule;
	size_t i;

	for (way.kind = 0; way.kind < K_COUNT; way.kind++) {
		memset(broken, 0, sizeof(broken));
		orders = 0;
		for (v = 0; v < 4; v++) {
			way.below = v & 1;
			way.crossing = v & 2;
			for (i = 0; i < ORDER; i++)
				order[i] = S_END + 1;
			do {
				orders++;
			} while (order_next(order, order_run(order)));
		}
		for (rule = 0; rule < RULE_COUNT; rule++) {
			printf("evpn local kept, every order of events, %s: %s: %s\n",
			       kind_names[way.kind], rule_names[rule],
			       broken[rule].bad ? "failed" : "OK");
			if (broken[rule].bad) {
				printf("  %lu of %lu orders, the first: %s\n", broken[rule].bad,
				       orders, broken[rule].first);
				failed = 1;
			}
		}
	}
}

/* The end of the instance */

/* routes of the host that came into the global table of an instance that ends */
static unsigned int into_the_end;

void __wrap_bgp_process(struct bgp *of, struct bgp_dest *dest, struct bgp_path_info *pi, afi_t afi,
			safi_t safi)
{
	const struct prefix_evpn *p = (const struct prefix_evpn *)bgp_dest_get_prefix(dest);

	if (CHECK_FLAG(of->flags, BGP_FLAG_DELETE_IN_PROGRESS) && afi == AFI_L2VPN &&
	    safi == SAFI_EVPN && p->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE && pi &&
	    pi->peer == of->peer_self && !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
		into_the_end++;
	__real_bgp_process(of, dest, pi, afi, safi);
}

/* The routes of the peer go first, and the host of this node wins again by that. */
static void end_run(void)
{
	bool ok;

	way.kind = K_SEGMENT_MAC;
	step_do(S_SPEAKS);
	given("the host rests here", rest() && announced());
	step_do(S_SEGMENT_STATIC);
	given("the peer's route beats it", rest() && known() && !announced());
	/* bgpd is stopped just behind the end of the session: the routes go within its own end */
	bgp_clear_route_all(from);
	bm->terminating = true;
	model_process_shutdown();
	ok = !into_the_end;
	printf("evpn local kept, the instance ends, the host is not announced: %s\n",
	       ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

static void start(void)
{
	static const char *const tree[] = {
		"{\"frr-services:services\":{\"domain\":[{",
		"\"name\":\"dc\",\"underlay-vrf\":\"default\",\"transport\":{\"vxlan\":{}}}],",
		"\"vpls\":[{\"name\":\"bd100\",\"domain\":[{\"name\":\"dc\",\"evpn\":{\"vni\":100}}]}]},",
		"\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"underlay\",\"frr-bgp:bgp\":{",
		"\"autonomous-system\":65001,\"router-id\":\"192.0.2.5\",\"neighbor\":[{",
		"\"address\":\"192.0.2.2\",\"remote-as\":65001,\"address-family\":{\"l2vpn-evpn\":{",
		"\"admin-state\":\"enable\"}}}]}}]}",
	};
	char text[1024] = "";
	struct zapi_evpn_name name;
	struct in_addr mcast = {};
	struct ipaddr vtep;
	union sockunion su;

	for (size_t i = 0; i < array_size(tree); i++)
		strlcat(text, tree[i], sizeof(text));
	if (!model_committed(text)) {
		printf("refused: %s\n", model_refusal());
		exit(2);
	}
	bgp = bgp_get_default();
	given("the default instance", !!bgp);
	str2ipaddr("192.0.2.5", &vtep);
	zapi_evpn_name_l2(&name, "dc", "bd100", "", VNI);
	bgp_model_evpn_vni_add(bgp, &name, l2_said(&name, &vtep, VRF_DEFAULT, mcast, 1100));
	bd100 = evpn_bd_lookup(bgp, VNI);
	given("bd100 live", bd100 && evpn_bd_is_live(bd100) && evpn_bd_held_rd(bd100));
	str_to_esi("03:00:00:5e:00:53:00:00:00:01", &segment);
	bgp_evpn_local_es_add(bgp, &segment, vtep, true, 32767, false, false, 0);
	given("a local segment", !!test_evpn_segment(&segment));

	str2sockunion("192.0.2.2", &su);
	from = peer_lookup(bgp, &su);
	given("the neighbor", !!from);
	from->connection->status = Established;
	from->connection->curr = stream_new(BGP_MAX_PACKET_SIZE);
	from->afc_nego[AFI_L2VPN][SAFI_EVPN] = 1;
	SET_FLAG(from->cap, PEER_CAP_AS4_RCV | PEER_CAP_AS4_ADV);
	drain();
	queue_out();
}

int main(int argc, char **argv)
{
	/* each line out at once, also before an abort */
	setvbuf(stdout, NULL, _IOLBF, 0);
	model_process_startup();
	start();

	stories_run();
	every_order();

	end_run();
	return failed;
}
