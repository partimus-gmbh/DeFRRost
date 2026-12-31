// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 *
 * The next hop of an EVPN route in an UPDATE as one peer receives it: built
 * by the update group, formatted for the peer. The next hop of an EVPN route
 * is the tunnel endpoint for the receiver: its family is the family of the
 * route's own next hop, whatever the family of the session. A next hop left
 * unspecified for this node (next-hop-self, a static route) becomes this
 * node's address of that family on the session.
 */
#ifdef NDEBUG
#undef NDEBUG
#endif
#include <zebra.h>
#include "hash.h"
#include "qobj.h"
#include "stream.h"
#include "privs.h"
#include "sockunion.h"
#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_advertise.h"
#include "bgpd/bgp_updgrp.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_rd.h"
#include "bgpd/bgp_zebra.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_evpn_private.h"

struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

static int failed;

struct evpn_nh_case {
	const char *name;
	/* the session's addresses: this node's and the peer's */
	const char *local;
	const char *remote;
	/* the path's next hop */
	const char *nexthop;
	uint8_t mp_nexthop_len;
	enum {
		/* received, announced with next-hop-self */
		RECEIVED_SELF,
		/* received, announced with its next hop */
		RECEIVED_KEPT,
		/* this node's static route, as bgp_static_update() makes it */
		STATIC,
		/* the next hop left unspecified, handed to the encoder as it is */
		UNSPECIFIED,
	} kind;
	/* the next hop the peer must receive */
	const char *want;
};

/* this node's addresses on the session, as the peer sees them */
#define SELF_V4 "203.0.113.9"
#define SELF_V6 "2001:db8:ff::9"

#define V4_SESSION "203.0.113.9", "203.0.113.1"
#define V6_SESSION "2001:db8:ff::9", "2001:db8:ff::1"
#define UNNUMBERED "fe80::9", "fe80::1"

static const struct evpn_nh_case cases[] = {
	{ "ipv4-vtep-next-hop-self-on-ipv6-session", V6_SESSION, "192.0.2.7", BGP_ATTR_NHLEN_IPV4,
	  RECEIVED_SELF, SELF_V4 },
	{ "ipv4-vtep-next-hop-self-on-ipv4-session", V4_SESSION, "192.0.2.7", BGP_ATTR_NHLEN_IPV4,
	  RECEIVED_SELF, SELF_V4 },
	{ "ipv6-vtep-next-hop-self-on-ipv4-session", V4_SESSION, "2001:db8::7",
	  BGP_ATTR_NHLEN_IPV6_GLOBAL, RECEIVED_SELF, "2001:db8::7" },
	{ "ipv4-vtep-kept-on-ipv6-session", V6_SESSION, "192.0.2.7", BGP_ATTR_NHLEN_IPV4,
	  RECEIVED_KEPT, "192.0.2.7" },
	{ "ipv6-vtep-kept-on-ipv4-session", V4_SESSION, "2001:db8::7", BGP_ATTR_NHLEN_IPV6_GLOBAL,
	  RECEIVED_KEPT, "2001:db8::7" },
	{ "unspecified-ipv4-on-ipv6-session", V6_SESSION, "0.0.0.0", BGP_ATTR_NHLEN_IPV4,
	  UNSPECIFIED, SELF_V4 },
	{ "unspecified-ipv6-on-ipv4-session", V4_SESSION, "::", BGP_ATTR_NHLEN_IPV6_GLOBAL,
	  UNSPECIFIED, SELF_V6 },
	{ "unspecified-ipv6-on-unnumbered-session", UNNUMBERED, "::", BGP_ATTR_NHLEN_IPV6_GLOBAL,
	  UNSPECIFIED, SELF_V6 },
	{ "static-on-ipv4-session", V4_SESSION, "0.0.0.0", BGP_ATTR_NHLEN_IPV4, STATIC, SELF_V4 },
	{ "static-on-unnumbered-session", UNNUMBERED, "0.0.0.0", BGP_ATTR_NHLEN_IPV4, STATIC,
	  SELF_V4 },
	{ "static-on-ipv6-session", V6_SESSION, "0.0.0.0", BGP_ATTR_NHLEN_IPV4, STATIC, SELF_V6 },
	{ NULL },
};

/*
 * The value of the first path attribute of type in the UPDATE s, or NULL.
 */
static const uint8_t *find_attr(struct stream *s, uint8_t type, uint16_t *lenp)
{
	const uint8_t *data = STREAM_DATA(s);
	size_t pos = BGP_HEADER_SIZE;
	size_t end;

	pos += 2 + stream_getw_from(s, pos);
	end = pos + 2 + stream_getw_from(s, pos);
	pos += 2;
	while (pos + 3 <= end) {
		uint8_t flags = data[pos];
		uint8_t code = data[pos + 1];
		uint16_t len;

		if (CHECK_FLAG(flags, BGP_ATTR_FLAG_EXTLEN)) {
			len = stream_getw_from(s, pos + 2);
			pos += 4;
		} else {
			len = data[pos + 2];
			pos += 3;
		}
		if (code == type) {
			*lenp = len;
			return data + pos;
		}
		pos += len;
	}
	return NULL;
}

static void run_case(const struct evpn_nh_case *c)
{
	struct bgp bgp = {};
	struct peer conf = {};
	struct peer receiver = {};
	struct peer_connection conf_connection = {};
	struct peer_connection connection = {};
	struct peer_af paf = {};
	struct update_group group = {};
	struct update_subgroup subgroup = {};
	struct bgp_synchronize sync = {};
	struct bgp_path_info path = {};
	struct peer from = {};
	struct peer self = {};
	struct attr attr = {};
	struct attr announced = {};
	struct attr *stored, *interned;
	struct prefix_rd prd = {};
	struct prefix_evpn prefix = {};
	struct bgp_dest *dest;
	struct bgp_table *rd_table, *table;
	struct bpacket *packet;
	struct stream *out;
	union sockunion local, remote;
	const uint8_t *mp;
	uint16_t mp_len = 0;
	uint8_t want[IPV6_MAX_BYTELEN] = {};
	bool v6_want = strchr(c->want, ':') != NULL;
	size_t nh_len = v6_want ? IPV6_MAX_BYTELEN : IPV4_MAX_BYTELEN;
	bool ok;
	char host[] = "evpn-nh-unit";

	bgp.as = 65010;
	bgp.default_subgroup_pkt_queue_max = 100;
	inet_pton(AF_INET, "192.0.2.254", &bgp.router_id);
	conf.bgp = &bgp;
	conf.connection = &conf_connection;
	conf_connection.peer = &conf;
	/* an iBGP session: the next hop is never reset for a shared network */
	conf.as = 65010;
	conf.local_as = 65010;
	conf.sort = BGP_PEER_IBGP;
	conf.host = host;
	conf.max_packet_size = BGP_STANDARD_MESSAGE_MAX_PACKET_SIZE;
	SET_FLAG(conf.cap, PEER_CAP_AS4_ADV | PEER_CAP_AS4_RCV);

	/* the session's next hops, as the connection sets them */
	assert(str2sockunion(c->local, &local) == 0);
	assert(str2sockunion(c->remote, &remote) == 0);
	assert(bgp_nexthop_derive(&conf, &local, &remote, NULL, &conf.nexthop));
	assert(inet_pton(AF_INET, SELF_V4, &conf.nexthop.v4) == 1);
	assert(inet_pton(AF_INET6, SELF_V6, &conf.nexthop.v6_global) == 1);
	receiver = conf;
	receiver.connection = &connection;
	connection.peer = &receiver;

	group.bgp = &bgp;
	group.conf = &conf;
	group.afi = AFI_L2VPN;
	group.safi = SAFI_EVPN;
	subgroup.update_group = &group;
	LIST_INSERT_HEAD(&subgroup.peers, &paf, subgrp_train);
	subgroup.peer_count = 1;
	subgroup.sync = &sync;
	subgroup.work = stream_new(BGP_MAX_PACKET_SIZE + BGP_MAX_PACKET_SIZE_OVERFLOW);
	subgroup.scratch = stream_new(BGP_MAX_PACKET_SIZE);
	subgroup.hash = hash_create(bgp_advertise_attr_hash_key, bgp_advertise_attr_hash_cmp,
				    "evpn nh unit");
	TAILQ_INIT(&subgroup.adjq);
	bgp_adv_fifo_init(&sync.update);
	bgp_adv_fifo_init(&sync.withdraw);
	bpacket_queue_init(&subgroup.pkt_queue);
	bpacket_queue_add(&subgroup.pkt_queue, NULL, NULL);
	paf.peer = &receiver;
	paf.subgroup = &subgroup;
	paf.afi = AFI_L2VPN;
	paf.safi = SAFI_EVPN;

	/* an IP prefix route under its RD */
	prd.family = AF_UNSPEC;
	prd.prefixlen = 64;
	prd.val[1] = RD_TYPE_AS;
	prd.val[3] = 7;
	prd.val[7] = 7;
	rd_table = bgp_rd_root_init(&bgp, AFI_L2VPN, SAFI_EVPN);
	table = bgp_rd_table_get(rd_table, &prd);
	prefix.family = AF_EVPN;
	prefix.prefixlen = EVPN_ROUTE_PREFIXLEN;
	prefix.prefix.route_type = BGP_EVPN_IP_PREFIX_ROUTE;
	prefix.prefix.prefix_addr.ip.ipa_type = IPADDR_V4;
	assert(inet_pton(AF_INET, "10.71.1.0", &prefix.prefix.prefix_addr.ip.ipaddr_v4) == 1);
	prefix.prefix.prefix_addr.ip_prefix_length = 24;
	dest = bgp_node_get(table, (struct prefix *)&prefix);

	from = conf;
	from.as = 65020;
	from.sort = BGP_PEER_EBGP;
	inet_pton(AF_INET, "192.0.2.61", &from.remote_id);
	self = conf;
	self.sort = BGP_PEER_UNSPECIFIED;
	bgp.peer_self = &self;
	path.lock = 1;
	path.peer = c->kind == STATIC ? &self : &from;
	path.net = dest;
	path.type = ZEBRA_ROUTE_BGP;
	path.sub_type = c->kind == STATIC ? BGP_ROUTE_STATIC : BGP_ROUTE_NORMAL;
	bgp_path_info_flags_init(&path, BGP_PATH_VALID);
	if (c->kind == RECEIVED_SELF) {
		SET_FLAG(conf.af_flags[AFI_L2VPN][SAFI_EVPN], PEER_FLAG_NEXTHOP_SELF);
		SET_FLAG(receiver.af_flags[AFI_L2VPN][SAFI_EVPN], PEER_FLAG_NEXTHOP_SELF);
	}

	attr.origin = BGP_ORIGIN_IGP;
	attr.aspath = aspath_str2aspath("65030", ASNOTATION_PLAIN);
	bgp_attr_set(&attr, BGP_ATTR_ORIGIN);
	bgp_attr_set(&attr, BGP_ATTR_AS_PATH);
	if (c->mp_nexthop_len == BGP_ATTR_NHLEN_IPV4)
		assert(inet_pton(AF_INET, c->nexthop, &attr.mp_nexthop_global_in) == 1);
	else
		assert(inet_pton(AF_INET6, c->nexthop, &attr.mp_nexthop_global) == 1);
	attr.mp_nexthop_len = c->mp_nexthop_len;
	stored = bgp_attr_intern(&attr);
	bgp_path_info_attr_init(&path, stored);

	/* the attribute as the update group announces the path */
	if (c->kind == UNSPECIFIED) {
		interned = bgp_attr_intern(stored);
	} else {
		assert(subgroup_announce_check(dest, &path, &subgroup, (struct prefix *)&prefix,
					       &announced));
		interned = bgp_attr_intern(&announced);
	}

	assert(bgp_adj_out_set_subgroup(dest, &subgroup, interned, &path));
	packet = subgroup_update_packet(&subgroup);
	assert(packet && packet->buffer);
	out = bpacket_reformat_for_peer(packet, &paf);

	if (v6_want)
		assert(inet_pton(AF_INET6, c->want, want) == 1);
	else
		assert(inet_pton(AF_INET, c->want, want) == 1);

	/* AFI(2), SAFI(1), next hop length(1), then the next hop */
	mp = out ? find_attr(out, BGP_ATTR_MP_REACH_NLRI, &mp_len) : NULL;
	ok = mp && mp_len >= 4 + nh_len;
	printf("%s: next hop sent: %s\n", c->name, ok ? "found" : "missing");
	if (ok && mp[3] != nh_len) {
		printf("%s: next hop of %u octets, not %zu\n", c->name, mp[3], nh_len);
		ok = false;
	}
	ok = ok && !memcmp(mp + 4, want, nh_len);
	if (!ok)
		failed++;
	printf("%s: next hop is %s: %s\n", c->name, c->want, ok ? "OK" : "failed!");

	if (out)
		stream_free(out);
	bgp_adj_out_unset_subgroup(dest, &subgroup, 0);
	assert(subgroup_withdraw_packet(&subgroup));
	bgp_attr_unintern(&interned);
	bgp_attr_unintern(&stored);
	bpacket_queue_cleanup(&subgroup.pkt_queue);
	hash_clean_and_free(&subgroup.hash, NULL);
	stream_free(subgroup.work);
	stream_free(subgroup.scratch);
	bgp_dest_unlock_node(dest);
	/* the instance ends: the table of the RD leaves its root and goes */
	SET_FLAG(bgp.flags, BGP_FLAG_DELETE_IN_PROGRESS);
	bgp_rd_table_release(table);
	bgp_rd_tables_teardown(rd_table, NULL, NULL);
	bgp_table_finish(&rd_table);
}

int main(void)
{
	qobj_init();
	bgp_attr_init();
	master = event_master_create(NULL);
	bgp_master_init(master, BGP_SOCKET_SNDBUF_SIZE, list_new());
	for (const struct evpn_nh_case *c = cases; c->name; c++)
		run_case(c);
	printf("failures: %d\n", failed);
	if (!failed)
		puts("EVPN next hop keeps the family of the route's next hop: OK");
	return failed;
}
