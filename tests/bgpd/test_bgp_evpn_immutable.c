// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The immutable flag (I) of the ARP/ND extended community (RFC 9047) where
 * bgpd chooses the MAC of an address in a bridge domain, and what zebra is
 * told of it.
 *
 * bd100 with VNI 100 is a bridge domain of the tenant RED. The leaves' routes
 * come as UPDATEs: those of leaf 2 to 4 from a route reflector, those of leaf
 * 5 and 6 from two external neighbors that name one next hop. A host of this
 * node comes as zebra's word. A binding with I holds its address for its MAC:
 * a route of another MAC does not take it, whatever its number, and where the
 * MAC is, its number says. Under ignore I is not read.
 *
 * Judged is the MAC and the leaf that have the address, or the messages to
 * zebra, as "+MAC NUMBER WORDS" and "-MAC". The words are the ARP/ND octet: C
 * the route had the community, I the binding is immutable here.
 */

#include <zebra.h>

#include <fcntl.h>

#include "frrevent.h"
#include "ipaddr.h"
#include "prefix.h"
#include "printfrr.h"
#include "sockunion.h"
#include "stream.h"
#include "vrf.h"
#include "vxlan.h"
#include "workqueue.h"
#include "zapi_evpn.h"
#include "zclient.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_attr_evpn.h"
#include "bgpd/bgp_community.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_model_evpn.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_path.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_zebra.h"

#include "tests/bgpd/test_bgp_evpn_immutable.h"
#include "tests/bgpd/test_bgp_model_evpn_zebra.h"
#include "tests/bgpd/test_bgp_model_process.h"

#include "test_evpn_said.h"

#define L2VNI  100
#define RED_ID 10
#define LEAVES 7
#define ROUTES 3
/* the first leaf that is an external neighbor */
#define OUTSIDE 5

/* A route of a leaf for the address of the case. */
struct route {
	/* 0: no route */
	uint8_t leaf;
	/* 1 to 3: the MACs 02:00:00:00:04:0N */
	uint8_t mac;
	bool immutable;
	/* the MAC mobility sequence number */
	uint32_t number;
	bool fixed;
	bool stale;
};

static struct bgp *base;
/* the neighbor that sends the routes of a leaf */
static struct peer *from[LEAVES];
static struct evpn_bd *bd100;
static const char *address;
static char told[512];
static int failed;
static bool sends_fail;

static void given(const char *what, bool holds)
{
	if (holds)
		return;
	printf("setup failed: %s\n", what);
	exit(2);
}

static struct ethaddr mac_of(uint8_t number)
{
	struct ethaddr mac = { .octet = { 0x02, 0, 0, 0, 4, number } };

	return mac;
}

static struct ipaddr the_address(void)
{
	struct ipaddr ip = {};

	given("an address", !str2ipaddr(address, &ip));
	return ip;
}

/* What zebra hears. */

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

enum zclient_send_status __wrap_zclient_send_message(struct zclient *zclient)
{
	struct stream *s = zclient->obuf;
	struct zapi_evpn_name name;
	struct ipaddr vtep;
	struct zmsghdr hdr;
	struct ethaddr mac;
	size_t len = strlen(told);
	uint8_t arp_nd;
	uint16_t bytes;
	uint32_t number;

	if (sends_fail)
		return ZCLIENT_SEND_FAILURE;
	bool add;

	if (!zapi_parse_header(s, &hdr) ||
	    (hdr.command != ZEBRA_REMOTE_MACIP_ADD && hdr.command != ZEBRA_REMOTE_MACIP_DEL))
		return ZCLIENT_SEND_SUCCESS;
	add = hdr.command == ZEBRA_REMOTE_MACIP_ADD;
	given("the name of the bridge domain", zapi_evpn_name_decode(s, &name));
	stream_get(&mac, s, ETH_ALEN);
	bytes = stream_getw(s);
	/* the route of the MAC alone */
	if (!bytes)
		return ZCLIENT_SEND_SUCCESS;
	stream_forward_getp(s, bytes);
	given("the VTEP of a message", stream_get_ipaddr(s, &vtep));
	if (!add) {
		snprintfrr(told + len, sizeof(told) - len, "%s-%u", len ? ", " : "", mac.octet[5]);
		return ZCLIENT_SEND_SUCCESS;
	}
	stream_getc(s);
	number = stream_getl(s);
	stream_forward_getp(s, ESI_BYTES);
	arp_nd = stream_getc(s);
	snprintfrr(told + len, sizeof(told) - len, "%s+%u %u%s%s%s", len ? ", " : "", mac.octet[5],
		   number, arp_nd ? " " : "",
		   CHECK_FLAG(arp_nd, ZEBRA_MACIP_ARP_ND_SEND) ? "C" : "",
		   CHECK_FLAG(arp_nd, ZEBRA_MACIP_ARP_ND_IMMUTABLE) ? "I" : "");
	return ZCLIENT_SEND_SUCCESS;
}

/* The queue to zebra goes out. */
static void turn(void)
{
	while (bm->t_bgp_zebra_route) {
		void (*serve)(struct event *event) = bm->t_bgp_zebra_route->func;

		event_cancel(&bm->t_bgp_zebra_route);
		serve(NULL);
	}
}

/* The wire. */

/* the Ethernet tag of the routes and of the address, 0 is the bridge domain's own */
static uint32_t tag;

static void put_nlri(struct stream *s, const struct route *r)
{
	struct ipaddr ip = the_address();
	size_t bytes = IS_IPADDR_V4(&ip) ? IPV4_MAX_BYTELEN : IPV6_MAX_BYTELEN;
	struct ethaddr mac = mac_of(r->mac);

	stream_putc(s, BGP_EVPN_MAC_IP_ROUTE);
	stream_putc(s, 8 + 10 + 4 + 1 + 6 + 1 + bytes + 3);
	stream_putw(s, 0);
	stream_putw(s, 65002);
	stream_putl(s, r->leaf);
	stream_put(s, zero_esi, ESI_BYTES);
	stream_putl(s, tag);
	stream_putc(s, 48);
	stream_put(s, &mac, ETH_ALEN);
	stream_putc(s, bytes * 8);
	stream_put(s, &ip.ip.addr, bytes);
	stream_put3(s, L2VNI);
}

static void put_communities(struct stream *s, const struct route *r)
{
	stream_putc(s, BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANS);
	stream_putc(s, BGP_ATTR_EXT_COMMUNITIES);
	stream_putc(s, (r->immutable ? 4 : 3) * ECOMMUNITY_SIZE);
	stream_putc(s, ECOMMUNITY_ENCODE_AS);
	stream_putc(s, ECOMMUNITY_ROUTE_TARGET);
	stream_putw(s, 65001);
	stream_putl(s, L2VNI);
	stream_putc(s, ECOMMUNITY_ENCODE_OPAQUE);
	stream_putc(s, ECOMMUNITY_OPAQUE_SUBTYPE_ENCAP);
	stream_putl(s, 0);
	stream_putw(s, BGP_ENCAP_TYPE_VXLAN);
	stream_putc(s, ECOMMUNITY_ENCODE_EVPN);
	stream_putc(s, ECOMMUNITY_EVPN_SUBTYPE_MACMOBILITY);
	stream_putc(s, r->fixed ? ECOMMUNITY_EVPN_SUBTYPE_MACMOBILITY_FLAG_STICKY : 0);
	stream_putc(s, 0);
	stream_putl(s, r->number);
	if (r->immutable) {
		stream_putc(s, ECOMMUNITY_ENCODE_EVPN);
		stream_putc(s, ECOMMUNITY_EVPN_SUBTYPE_ND);
		stream_putc(s, ECOMMUNITY_EVPN_SUBTYPE_ND_IMMUTABLE_FLAG);
		stream_put(s, NULL, 5);
	}
	if (r->stale) {
		stream_putc(s, BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANS);
		stream_putc(s, BGP_ATTR_COMMUNITIES);
		stream_putc(s, 4);
		stream_putl(s, COMMUNITY_LLGR_STALE);
	}
}

static void put_attributes(struct stream *s, const struct route *r)
{
	bool outside = r->leaf >= OUTSIDE;
	size_t at, start;

	stream_putc(s, BGP_ATTR_FLAG_TRANS);
	stream_putc(s, BGP_ATTR_ORIGIN);
	stream_putc(s, 1);
	stream_putc(s, BGP_ORIGIN_IGP);

	stream_putc(s, BGP_ATTR_FLAG_TRANS);
	stream_putc(s, BGP_ATTR_AS_PATH);
	stream_putc(s, outside ? 6 : 0);
	if (outside) {
		stream_putc(s, AS_SEQUENCE);
		stream_putc(s, 1);
		stream_putl(s, 65000 + r->leaf);
	} else {
		stream_putc(s, BGP_ATTR_FLAG_TRANS);
		stream_putc(s, BGP_ATTR_LOCAL_PREF);
		stream_putc(s, 4);
		stream_putl(s, 100);
	}
	put_communities(s, r);

	stream_putc(s, BGP_ATTR_FLAG_OPTIONAL);
	stream_putc(s, BGP_ATTR_MP_REACH_NLRI);
	at = stream_get_endp(s);
	stream_putc(s, 0);
	start = stream_get_endp(s);
	stream_putw(s, IANA_AFI_L2VPN);
	stream_putc(s, IANA_SAFI_EVPN);
	stream_putc(s, 4);
	stream_putl(s, 0xc0000200 | (outside ? OUTSIDE : r->leaf));
	stream_putc(s, 0);
	put_nlri(s, r);
	stream_putc_at(s, at, stream_get_endp(s) - start);
}

static void receive(const struct route *r)
{
	struct peer *peer = from[r->leaf];
	struct stream *s = peer->connection->curr;
	struct bgp_nlri update = {}, withdraw = {};
	struct attr attr = {};

	stream_reset(s);
	put_attributes(s, r);
	given("the attributes of an UPDATE parse",
	      bgp_attr_parse(peer->connection, &attr, stream_get_endp(s), &update, &withdraw,
			     false) == BGP_ATTR_PARSE_PROCEED);
	given("the EVPN NLRI of an UPDATE parses",
	      update.length && bgp_nlri_parse(peer, &attr, &update, false) == BGP_NLRI_PARSE_OK);
	bgp_attr_unintern_sub(&attr);
}

static void withdraw(const struct route *r)
{
	struct peer *peer = from[r->leaf];
	struct stream *s = peer->connection->curr;
	struct bgp_nlri nlri = { .afi = AFI_L2VPN, .safi = SAFI_EVPN };

	stream_reset(s);
	put_nlri(s, r);
	nlri.nlri = STREAM_DATA(s);
	nlri.length = stream_get_endp(s);
	given("the EVPN NLRI of a withdrawal parses",
	      bgp_nlri_parse(peer, NULL, &nlri, true) == BGP_NLRI_PARSE_OK);
}

/* The address in the table of bd100, NULL without a path. */
static struct bgp_dest *the_entry(void)
{
	struct ethaddr no_mac = {};
	struct ipaddr ip = the_address();
	struct prefix_evpn p;
	struct bgp_dest *dest;

	build_evpn_type2_prefix(&p, tag, &no_mac, &ip);
	dest = evpn_bd_node_lookup(bd100, &p, NULL);
	if (dest)
		bgp_dest_unlock_node(dest);
	return dest;
}

/* Whether bgpd has a path of this node for the address, selected or not. */
static bool has_own_path(void)
{
	struct bgp_dest *dest = the_entry();
	const struct bgp_path_info *pi = dest ? bgp_dest_get_bgp_path_info(dest) : NULL;

	for (; pi; pi = pi->next)
		if (pi->sub_type != BGP_ROUTE_IMPORTED && !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
			return true;
	return false;
}

/* zebra's word of a host of this node, or of an address of its own gateway. */
static void is_here(uint8_t number_of_mac, uint32_t number, uint8_t flags)
{
	struct ethaddr mac = mac_of(number_of_mac);
	struct ipaddr ip = the_address(), no_ip = {};

	bgp_evpn_local_macip_add(base, L2VNI, &mac, &no_ip, flags, 0, number, zero_esi);
	bgp_evpn_local_macip_add(base, L2VNI, &mac, &ip, flags, 0, number, zero_esi);
}

static void is_not_here(uint8_t number_of_mac)
{
	struct ethaddr mac = mac_of(number_of_mac);
	struct ipaddr ip = the_address(), no_ip = {};

	bgp_evpn_local_macip_del(base, L2VNI, &mac, &ip, ZEBRA_NEIGH_ACTIVE);
	bgp_evpn_local_macip_del(base, L2VNI, &mac, &no_ip, ZEBRA_NEIGH_ACTIVE);
}

/* The wait of a graceful restart. */

static void never(struct event *event)
{
}

static void wait_open(void)
{
	struct graceful_restart_info *evpn = &base->gr_info[AFI_L2VPN][SAFI_EVPN];

	event_add_timer(bm->master, never, NULL, 3600, &evpn->t_select_deferral);
	evpn->af_enabled = true;
	evpn->route_sync_tier2 = false;
}

static void wait_end(void)
{
	struct graceful_restart_info *evpn = &base->gr_info[AFI_L2VPN][SAFI_EVPN];

	event_cancel(&evpn->t_select_deferral);
	evpn->route_sync_tier2 = true;
	bgp_do_deferred_path_selection(base, AFI_L2VPN, SAFI_EVPN);
	turn();
}

/* The configuration, with receive-immutable-flag of bd100, NULL: unset. */
static void commit(const char *immutable)
{
	static const char tree[] =
		"{\"frr-services:services\":{\"domain\":[{"
		"\"name\":\"dc\",\"underlay-vrf\":\"default\",\"transport\":{\"vxlan\":{"
		"}}}],\"vpls\":[{"
		"\"name\":\"bd100\",\"vrf\":\"RED\",\"domain\":[{"
		"\"name\":\"dc\",\"evpn\":{\"vni\":100%s%s%s}}]}]},\"frr-vrf:vrf\":[{"
		"\"name\":\"default\",\"type\":\"underlay\",\"frr-bgp:bgp\":{"
		"\"autonomous-system\":65001,\"ebgp-requires-policy\":false,\"neighbor\":[{"
		"\"address\":\"192.0.2.2\",\"remote-as\":65001,\"address-family\":{"
		"\"l2vpn-evpn\":{\"admin-state\":\"enable\"}}},{"
		"\"address\":\"192.0.2.15\",\"remote-as\":65005,\"address-family\":{"
		"\"l2vpn-evpn\":{\"admin-state\":\"enable\"}}},{"
		"\"address\":\"192.0.2.16\",\"remote-as\":65006,\"address-family\":{"
		"\"l2vpn-evpn\":{\"admin-state\":\"enable\"}}}],\"router-id\":\"192.0.2.1\"}},{"
		"\"name\":\"RED\",\"linux-vrf\":\"RED\",\"type\":\"tenant\"}]}";
	char json[4096];

	snprintfrr(json, sizeof(json), tree,
		   immutable ? ",\"arp-nd-community\":{\"receive-immutable-flag\":\"" : "",
		   immutable ? immutable : "", immutable ? "\"}" : "");
	if (!model_committed(json)) {
		printf("refused: %s\n", model_refusal());
		exit(2);
	}
}

static void given_a_wait(void)
{
	struct bgp_dest *dest = the_entry();

	given("an address whose choice waits",
	      dest && CHECK_FLAG(dest->flags, BGP_NODE_SELECT_DEFER));
}

/* Who has the address: "MAC of LEAF", "MAC here" or "nobody". */
static const char *owner(void)
{
	static char text[64];
	struct bgp_dest *dest = the_entry();
	struct bgp_path_info *best = dest ? bgp_dest_selected(dest) : NULL;
	uint8_t mac;

	if (!best || CHECK_FLAG(best->flags, BGP_PATH_REMOVED))
		return "nobody";
	mac = evpn_type2_path_info_get_mac(best)->octet[5];
	if (best->sub_type != BGP_ROUTE_IMPORTED)
		snprintfrr(text, sizeof(text), "%u here", mac);
	else
		snprintfrr(text, sizeof(text), "%u of %u", mac,
			   ntohl(best->attr->mp_nexthop_global_in.s_addr) & 0xff);
	return text;
}

static void check(const char *title, const char *got, const char *want)
{
	if (strmatch(got, want)) {
		printf("%s, %s: OK\n", strchr(address, ':') ? "IPv6" : "IPv4", title);
		return;
	}
	printf("%s, %s: failed\n  got:  %s\n  want: %s\n", strchr(address, ':') ? "IPv6" : "IPv4",
	       title, got, want);
	failed = 1;
}

/* No route and no host is left, and honor is what counts. */
static void clean_up(void)
{
	for (uint8_t mac = 1; mac <= 3; mac++) {
		is_not_here(mac);
		for (uint8_t leaf = 2; leaf < LEAVES; leaf++) {
			const struct route r = { .leaf = leaf, .mac = mac };

			withdraw(&r);
		}
	}
	turn();
	commit(NULL);
	turn();
	given("an address without a route", strmatch(owner(), "nobody"));
	told[0] = '\0';
}

/* The routes of a case, which have the same answer in every order. NULL: the one that came first. */
static const struct {
	const char *name;
	struct route routes[ROUTES];
	const char *honor;
	const char *ignore;
} choices[] = {
	{
		"a binding with I and a higher number without",
		{ { 2, 1, true, 0 }, { 3, 2, false, 5 } },
		"1 of 2",
		"2 of 3",
	},
	{
		"a binding with I and a static route without",
		{ { 2, 1, true, 0 }, { 3, 2, false, 0, true } },
		"1 of 2",
		"2 of 3",
	},
	{
		"one MAC of two leaves, I with the lower number",
		{ { 2, 1, true, 0 }, { 3, 1, false, 2 } },
		"1 of 3",
		"1 of 3",
	},
	{
		"one MAC of two leaves, I with the lower number, another MAC with the highest",
		{ { 2, 1, true, 0 }, { 3, 1, false, 2 }, { 4, 2, false, 3 } },
		"1 of 3",
		"2 of 4",
	},
	{
		"two MACs with I, two numbers",
		{ { 2, 1, true, 0 }, { 3, 2, true, 5 } },
		"2 of 3",
		"2 of 3",
	},
	{
		"two MACs with I, one number",
		{ { 3, 1, true, 1 }, { 2, 2, true, 1 } },
		"2 of 2",
		"2 of 2",
	},
	{
		"two MACs with I, one number and one next hop",
		{ { 5, 2, true, 1 }, { 6, 1, true, 1 } },
		"1 of 5",
		NULL,
	},
	{
		"two MACs without I, one number and one next hop",
		{ { 5, 2, false, 1 }, { 6, 1, false, 1 } },
		NULL,
		NULL,
	},
	{
		"a stale binding with I and one without",
		{ { 2, 1, true, 5, false, true }, { 3, 2, false, 0 } },
		"2 of 3",
		"2 of 3",
	},
	{
		"a stale binding with I, its MAC without at another leaf, another MAC with the highest",
		{ { 2, 1, true, 0, false, true }, { 3, 1, false, 2 }, { 4, 2, false, 3 } },
		"2 of 4",
		"2 of 4",
	},
};

static void choice_cases(void)
{
	static const uint8_t orders[][ROUTES] = {
		{ 0, 1, 2 }, { 1, 0, 2 }, { 0, 2, 1 }, { 1, 2, 0 }, { 2, 0, 1 }, { 2, 1, 0 },
	};
	const char *want;
	char title[160], first[32];

	for (size_t i = 0; i < array_size(choices); i++) {
		size_t n_orders = choices[i].routes[2].leaf ? 6 : 2;

		for (size_t o = 0; o < n_orders * 2; o++) {
			bool honor = o < n_orders;

			commit(honor ? NULL : "ignore");
			for (size_t k = 0; k < ROUTES; k++) {
				const struct route *r = &choices[i].routes[orders[o % n_orders][k]];

				if (r->leaf)
					receive(r);
			}
			snprintfrr(title, sizeof(title), "%s, %s, order %zu", choices[i].name,
				   honor ? "honor" : "ignore", o % n_orders + 1);
			want = honor ? choices[i].honor : choices[i].ignore;
			/* two leaves that name the next hop of leaf 5 */
			snprintfrr(first, sizeof(first), "%u of 5",
				   choices[i].routes[orders[o % n_orders][0]].mac);
			check(title, owner(), want ? want : first);
			clean_up();
		}
	}
}

static const struct route binding = { .leaf = 2, .mac = 1, .immutable = true };
static const struct route plain = { .leaf = 2, .mac = 1 };
/* the binding's MAC on another leaf, that has it by its number */
static const struct route moved = { .leaf = 3, .mac = 1, .number = 2 };
static const struct route other_mac = { .leaf = 4, .mac = 2, .number = 5 };

static void host_cases(void)
{
	is_here(3, 4, 0);
	receive(&binding);
	check("a host here with a higher number, a binding with I comes", owner(), "1 of 2");
	clean_up();

	receive(&binding);
	is_here(3, 4, 0);
	check("a binding with I, a host here comes with a higher number", owner(), "1 of 2");
	clean_up();

	is_here(3, 4, 0);
	receive(&plain);
	check("a host here with a higher number, a route without I comes", owner(), "3 here");
	clean_up();

	commit("ignore");
	is_here(3, 4, 0);
	receive(&binding);
	check("a host here with a higher number, I comes under ignore", owner(), "3 here");
	clean_up();

	is_here(1, 4, 0);
	receive(&binding);
	check("the host of the binding is here with a higher number", owner(), "1 here");
	clean_up();

	is_here(3, 0, ZEBRA_MACIP_TYPE_STICKY | ZEBRA_MACIP_TYPE_IRB);
	receive(&binding);
	check("the own gateway's address, a binding with I comes", owner(), "3 here");
	clean_up();

	receive(&binding);
	receive(&other_mac);
	withdraw(&binding);
	check("the binding with I is withdrawn", owner(), "2 of 4");
	clean_up();
}

/* zebra hears of what comes now alone */
static void now(void)
{
	turn();
	told[0] = '\0';
}

static void word_cases(void)
{
	receive(&binding);
	turn();
	check("zebra hears of a binding with I", told, "+1 0 CI");
	clean_up();

	receive(&binding);
	receive(&moved);
	turn();
	check("zebra hears of a MAC that another leaf binds with I", told, "+1 2 I");
	clean_up();

	receive(&moved);
	now();
	receive(&binding);
	turn();
	check("another leaf binds the MAC with I, the choice stays", told, "+1 2 I");
	clean_up();

	receive(&moved);
	receive(&binding);
	now();
	withdraw(&binding);
	turn();
	check("the leaf that binds the MAC with I goes, the choice stays", told, "+1 2");
	clean_up();

	/* zebra can have declined the binding while its word about the host was on the way */
	receive(&binding);
	now();
	is_here(3, 4, 0);
	turn();
	check("a host here comes beside a binding with I, the words", told, "+1 0 CI");
	clean_up();

	/*
	 * The queue to zebra keeps no mark of a path that waits in it. That is
	 * right only as long as the host's path outlives the binding that beats it.
	 */
	is_here(3, 4, 0);
	receive(&binding);
	turn();
	check("the path of a host stays beside a binding with I",
	      has_own_path() ? "there" : "gone", "there");
	clean_up();

	is_here(3, 4, 0);
	now();
	receive(&binding);
	withdraw(&binding);
	turn();
	check("a binding with I takes a host's address and goes at once", owner(), "3 here");
	check("a binding with I that takes a host's address and goes, the words", told, "-1");
	clean_up();

	is_here(3, 4, 0);
	now();
	receive(&binding);
	receive(&moved);
	turn();
	check("a binding with I takes a host's address and moves at once", told, "+1 0 CI, +1 2 I");
	clean_up();

	is_here(3, 4, 0);
	now();
	receive(&binding);
	commit("ignore");
	turn();
	check("a binding with I takes a host's address, then ignore", owner(), "3 here");
	check("a binding with I that takes a host's address, then ignore, the words", told, "-1");
	clean_up();
}

/* What goes wrong for a moment alone: a later event would put it right. */
static void moment_cases(void)
{
	static const struct route away = { .leaf = 5, .mac = 1, .immutable = true };
	static const struct route same_mac = { .leaf = 2, .mac = 1 };
	static const struct route higher = { .leaf = 4, .mac = 2, .number = 6 };
	struct bgp_dest *dest;

	receive(&away);
	receive(&same_mac);
	receive(&other_mac);
	from[5]->connection->status = Idle;
	receive(&higher);
	check("the session of the leaf that binds the MAC is down", owner(), "2 of 4");
	from[5]->connection->status = Established;
	clean_up();

	sends_fail = true;
	receive(&binding);
	turn();
	sends_fail = false;
	dest = the_entry();
	given("the address", !!dest);
	check("a send to zebra that fails", dest->za_told ? "remembered" : "not remembered",
	      "not remembered");
	clean_up();
}

static void setting_cases(void)
{
	commit("ignore");
	receive(&binding);
	turn();
	check("under ignore zebra hears of no I", told, "+1 0 C");
	clean_up();

	receive(&binding);
	now();
	commit("ignore");
	turn();
	check("a commit of ignore, the choice stays", told, "+1 0 C");
	clean_up();

	commit("ignore");
	receive(&binding);
	now();
	commit("honor");
	turn();
	check("a commit of honor, the choice stays", told, "+1 0 CI");
	clean_up();

	commit("ignore");
	receive(&binding);
	receive(&other_mac);
	now();
	commit("honor");
	turn();
	check("a commit of honor changes the choice", told, "+1 0 CI");
	clean_up();

	receive(&binding);
	receive(&other_mac);
	now();
	commit("ignore");
	turn();
	check("a commit of ignore changes the choice", told, "+2 5");
	clean_up();

	receive(&binding);
	now();
	commit(NULL);
	turn();
	check("a commit that changes nothing says nothing", told, "");
	clean_up();
}

static void wait_cases(void)
{
	static const struct route third = { .leaf = 3, .mac = 1 };

	receive(&binding);
	now();
	wait_open();
	receive(&third);
	given_a_wait();
	commit("ignore");
	turn();
	check("a commit of ignore in the wait says nothing yet", told, "");
	wait_end();
	check("a commit of ignore in the wait, the wait ends", told, "+1 0 C");
	clean_up();

	commit("ignore");
	receive(&binding);
	now();
	wait_open();
	receive(&third);
	given_a_wait();
	commit("honor");
	turn();
	check("a commit of honor in the wait says nothing yet", told, "");
	wait_end();
	check("a commit of honor in the wait, the wait ends", told, "+1 0 CI");
	clean_up();
}

/* The lines of conflicts that bd100 has written since the last question. */
static const char *lines(void)
{
	static char text[16];

	turn();
	if (bd100->immutable.t_look) {
		void (*look)(struct event *event) = bd100->immutable.t_look->func;
		struct event now = { .arg = bd100 };

		event_cancel(&bd100->immutable.t_look);
		look(&now);
	}
	snprintfrr(text, sizeof(text), "%u", bd100->immutable.log.lines);
	bd100->immutable.log = (struct bgp_evpn_binding_log){};
	return text;
}

static const char *json_text(json_object *json, const char *key)
{
	json_object *value;

	given("a field in the show", json_object_object_get_ex(json, key, &value));
	return json_object_get_string(value);
}

/* The conflict of the address as it is shown: "MAC of VTEP" of each, + before the one in use. */
static const char *shown(void)
{
	static char text[128];
	json_object *json = json_object_new_object(), *all, *one, *bindings = NULL, *mac;
	size_t len = 0;

	bgp_evpn_immutable_show(NULL, json, bd100);
	json_object_object_get_ex(json, "immutableConflicts", &all);
	for (size_t i = 0; i < json_object_array_length(all); i++) {
		one = json_object_array_get_idx(all, i);
		if (strmatch(json_text(one, "ip"), address))
			json_object_object_get_ex(one, "bindings", &bindings);
	}
	snprintfrr(text, sizeof(text), "nothing");
	for (size_t i = 0; bindings && i < json_object_array_length(bindings); i++) {
		mac = json_object_array_get_idx(bindings, i);
		len += snprintfrr(text + len, sizeof(text) - len, "%s%s%s of %s", i ? ", " : "",
				  strmatch(json_text(mac, "selected"), "true") ? "+" : "",
				  strrchr(json_text(mac, "mac"), ':') + 2,
				  strrchr(json_text(mac, "vtep"), '.') + 1);
	}
	json_object_free(json);
	return text;
}

static void conflict_cases(void)
{
	static const struct route second = { .leaf = 3, .mac = 2, .immutable = true, .number = 1 };
	static const struct route again = { .leaf = 3, .mac = 2, .immutable = true, .number = 4 };
	static const struct route third = { .leaf = 4, .mac = 3, .immutable = true };
	static const struct route weaker = { .leaf = 3, .mac = 2, .number = 1 };
	static const struct route fixed = { 2, 1, true, 5, true };
	static const struct route behind = { .leaf = 4, .mac = 2, .immutable = true };

	lines();
	receive(&binding);
	check("one MAC with I, lines", lines(), "0");
	receive(&second);
	check("a second MAC with I, lines", lines(), "1");
	receive(&again);
	receive(&third);
	withdraw(&binding);
	check("other routes with I in a conflict, lines", lines(), "0");
	withdraw(&third);
	check("the second MAC with I goes, lines", lines(), "1");
	receive(&binding);
	withdraw(&binding);
	check("a conflict that is over in the same turn, lines", lines(), "0");
	receive(&binding);
	check("the conflict again, lines", lines(), "1");
	receive(&weaker);
	check("an update without I ends the conflict, lines", lines(), "1");
	receive(&second);
	lines();
	commit("ignore");
	check("ignore ends the conflict, lines", lines(), "1");
	commit("honor");
	check("honor begins it, lines", lines(), "1");
	clean_up();
	check("the routes go, lines", lines(), "1");

	/* a conflict that was noted and not looked at when the wait begins */
	receive(&binding);
	receive(&second);
	wait_open();
	receive(&third);
	given_a_wait();
	commit("ignore");
	check("a conflict in a wait and ignore, lines", lines(), "0");
	wait_end();
	check("a conflict in a wait and ignore, the wait ends, lines", lines(), "0");
	clean_up();

	receive(&binding);
	wait_open();
	receive(&second);
	given_a_wait();
	check("a conflict that comes in a wait, lines", lines(), "0");
	wait_end();
	check("a conflict that comes in a wait, the wait ends, lines", lines(), "1");
	clean_up();
	lines();

	/* each Ethernet tag has its own entry in the table of the bridge domain */
	tag = 7;
	receive(&binding);
	receive(&second);
	check("a conflict under another Ethernet tag, lines", lines(), "1");
	check("a conflict under another Ethernet tag, the show", shown(), "+2 of 3, 1 of 2");
	tag = 0;
	receive(&binding);
	receive(&second);
	check("the conflict under the own Ethernet tag as well, lines", lines(), "1");
	clean_up();
	check("the routes under the own Ethernet tag go, lines", lines(), "1");
	tag = 7;
	check("the conflict under the other Ethernet tag stays, the show", shown(),
	      "+2 of 3, 1 of 2");
	clean_up();
	check("the routes under the other Ethernet tag go, lines", lines(), "1");
	tag = 0;

	/* the own gateway has its address beside a binding with I, and loses to a static one */
	is_here(3, 0, ZEBRA_MACIP_TYPE_STICKY | ZEBRA_MACIP_TYPE_IRB);
	receive(&fixed);
	receive(&behind);
	lines();
	check("the own gateway beside two bindings with I, a static one wins", owner(), "1 of 2");
	check("the own gateway beside two bindings with I, the show", shown(),
	      "+1 of 2, 3 of 1, 2 of 4");
	clean_up();
	lines();
}

static struct peer *neighbor(const char *text)
{
	union sockunion su;
	struct peer *peer;

	str2sockunion(text, &su);
	peer = peer_lookup(base, &su);
	given("a peer", !!peer);
	peer->connection->curr = stream_new(BGP_MAX_PACKET_SIZE);
	peer->afc_nego[AFI_L2VPN][SAFI_EVPN] = 1;
	peer->connection->status = Established;
	SET_FLAG(peer->flags, PEER_FLAG_GRACEFUL_RESTART);
	SET_FLAG(peer->cap, PEER_CAP_AS4_RCV | PEER_CAP_AS4_ADV | PEER_CAP_RESTART_ADV |
				    PEER_CAP_RESTART_RCV | PEER_CAP_GRACEFUL_RESTART_R_BIT_ADV);
	SET_FLAG(peer->af_sflags[AFI_L2VPN][SAFI_EVPN], PEER_STATUS_EOR_RECEIVED);
	return peer;
}

static void start(void)
{
	struct zapi_evpn_name name;
	struct in_addr mcast = {};
	struct ipaddr vtep;

	vrf_enable(vrf_get(RED_ID, "RED"));
	commit(NULL);
	base = bgp_get_default();
	given("the instance", !!base);
	if (!bgp_zclient)
		bgp_zclient = zclient_new(bm->master, &zclient_options_default, NULL, 0);
	bgp_zclient->sock = open("/dev/null", O_WRONLY | O_CLOEXEC);
	str2ipaddr("192.0.2.1", &vtep);
	zapi_evpn_name_l2(&name, "dc", "bd100", "RED", L2VNI);
	bgp_model_evpn_vni_add(base, &name, l2_said(&name, &vtep, RED_ID, mcast, 1100), RED_ID,
			       1100);
	bd100 = evpn_bd_lookup(base, L2VNI);
	given("bd100 live", bd100 && evpn_bd_is_live(bd100));

	from[2] = from[3] = from[4] = neighbor("192.0.2.2");
	from[5] = neighbor("192.0.2.15");
	from[6] = neighbor("192.0.2.16");
	turn();
	told[0] = '\0';
}

int main(int argc, char **argv)
{
	static const char *const addresses[] = { "10.1.1.5", "2001:db8:1::5" };
	struct vrf *vrf;

	/* each line out at once, also before an abort */
	setvbuf(stdout, NULL, _IOLBF, 0);
	model_process_startup();
	address = addresses[0];
	start();

	for (size_t i = 0; i < array_size(addresses); i++) {
		address = addresses[i];
		choice_cases();
		host_cases();
		word_cases();
		moment_cases();
		setting_cases();
		wait_cases();
		conflict_cases();
	}

	for (size_t leaf = 4; leaf < LEAVES; leaf++) {
		from[leaf]->connection->status = Idle;
		from[leaf]->afc_nego[AFI_L2VPN][SAFI_EVPN] = 0;
	}
	close(bgp_zclient->sock);
	bgp_zclient->sock = -1;
	turn();
	model_committed(NULL);
	vrf = vrf_lookup_by_name("RED");
	if (vrf) {
		struct bgp *held = vrf->info;

		vrf_delete(vrf);
		if (held)
			bgp_unlock(held);
	}
	printf("end.\n");
	model_process_shutdown();
	return failed;
}
