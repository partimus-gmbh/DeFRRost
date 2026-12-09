// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 *
 * The next hop of the Next Hop Dependent Characteristics attribute in an
 * UPDATE as one peer receives it: built by the update group, formatted for
 * the peer, it must be the next hop the same UPDATE carries in NEXT_HOP or
 * MP_REACH_NLRI.
 */
#ifdef NDEBUG
#undef NDEBUG
#endif
#include <zebra.h>
#include "hash.h"
#include "qobj.h"
#include "stream.h"
#include "privs.h"
#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_advertise.h"
#include "bgpd/bgp_updgrp.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_nhc.h"
#include "bgpd/bgp_ls_nlri.h"

struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

static int failed;

struct nhc_case {
	const char *name;
	afi_t afi;
	safi_t safi;
	enum bgp_peer_sort sort;
	/* the next hops of the path as the update group encodes it */
	const char *nexthop;
	const char *mp_nexthop_global_in;
	const char *mp_nexthop_global;
	uint8_t mp_nexthop_len;
	/* the next hop the peer must receive in both attributes */
	const char *want;
};

static const struct nhc_case cases[] = {
	{ "ipv4-unicast-next-hop-self", AFI_IP, SAFI_UNICAST, BGP_PEER_EBGP, "0.0.0.0", NULL, NULL,
	  0, "203.0.113.9" },
	{ "ipv6-unicast-next-hop-self", AFI_IP6, SAFI_UNICAST, BGP_PEER_EBGP, NULL, NULL,
	  "::", BGP_ATTR_NHLEN_IPV6_GLOBAL, "2001:db8:ff::9" },
	{ "ipv6-unicast-kept", AFI_IP6, SAFI_UNICAST, BGP_PEER_IBGP, NULL, NULL, "2001:db8::7",
	  BGP_ATTR_NHLEN_IPV6_GLOBAL, "2001:db8::7" },
	{ "link-state-v4-session-learned-over-v6", AFI_BGP_LS, SAFI_BGP_LS, BGP_PEER_IBGP, NULL,
	  NULL, "2001:db8::7", BGP_ATTR_NHLEN_IPV6_GLOBAL, "203.0.113.9" },
	{ "link-state-v4-session-kept", AFI_BGP_LS, SAFI_BGP_LS, BGP_PEER_IBGP, NULL, "192.0.2.7",
	  NULL, BGP_ATTR_NHLEN_IPV4, "192.0.2.7" },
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

static void ls_node_nlri(struct bgp_ls_nlri *nlri)
{
	static const uint8_t sysid[BGP_LS_IGP_ROUTER_ID_ISIS_LEN] = { 0, 0, 0, 0, 0, 1 };

	memset(nlri, 0, sizeof(*nlri));
	nlri->nlri_type = BGP_LS_NLRI_TYPE_NODE;
	nlri->nlri_data.node.protocol_id = BGP_LS_PROTO_ISIS_L2;
	nlri->nlri_data.node.local_node.present_tlvs = BGP_LS_NODE_DESC_AS_BIT |
						       BGP_LS_NODE_DESC_IGP_ROUTER_BIT;
	nlri->nlri_data.node.local_node.asn = 65010;
	nlri->nlri_data.node.local_node.igp_router_id_len = BGP_LS_IGP_ROUTER_ID_ISIS_LEN;
	memcpy(nlri->nlri_data.node.local_node.igp_router_id.raw, sysid, sizeof(sysid));
}

static void run_case(const struct nhc_case *c)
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
	struct bgp_ls_nlri ls_nlri;
	struct attr attr = {};
	struct attr *interned;
	struct prefix prefix = {};
	struct bgp_dest *dest;
	struct bgp_table *table;
	struct bpacket *packet;
	struct stream *out;
	const uint8_t *mp, *nhc;
	uint16_t mp_len = 0, nhc_len = 0;
	uint8_t sent[IPV6_MAX_BYTELEN] = {}, want[IPV6_MAX_BYTELEN] = {};
	size_t nh_len = 0;
	bool v6_want = strchr(c->want, ':') != NULL;
	bool ok = true;
	char host[] = "nhc-unit";

	bgp.as = 65010;
	bgp.default_subgroup_pkt_queue_max = 100;
	inet_pton(AF_INET, "192.0.2.254", &bgp.router_id);
	conf.bgp = &bgp;
	conf.connection = &conf_connection;
	conf_connection.peer = &conf;
	conf.as = c->sort == BGP_PEER_EBGP ? 65020 : 65010;
	conf.local_as = 65010;
	conf.sort = c->sort;
	conf.host = host;
	conf.max_packet_size = BGP_STANDARD_MESSAGE_MAX_PACKET_SIZE;
	SET_FLAG(conf.cap, PEER_CAP_AS4_ADV | PEER_CAP_AS4_RCV);
	SET_FLAG(conf.flags, PEER_FLAG_SEND_NHC_ATTRIBUTE);
	SET_FLAG(conf.af_flags[AFI_BGP_LS][SAFI_BGP_LS], PEER_FLAG_BGP_LS_IPV4);
	receiver = conf;
	receiver.connection = &connection;
	connection.peer = &receiver;
	inet_pton(AF_INET, "203.0.113.9", &receiver.nexthop.v4);
	inet_pton(AF_INET6, "2001:db8:ff::9", &receiver.nexthop.v6_global);

	group.bgp = &bgp;
	group.conf = &conf;
	group.afi = c->afi;
	group.safi = c->safi;
	subgroup.update_group = &group;
	subgroup.sync = &sync;
	subgroup.work = stream_new(BGP_MAX_PACKET_SIZE + BGP_MAX_PACKET_SIZE_OVERFLOW);
	subgroup.scratch = stream_new(BGP_MAX_PACKET_SIZE);
	subgroup.hash = hash_create(bgp_advertise_attr_hash_key, bgp_advertise_attr_hash_cmp,
				    "nhc unit");
	TAILQ_INIT(&subgroup.adjq);
	bgp_adv_fifo_init(&sync.update);
	bgp_adv_fifo_init(&sync.withdraw);
	bpacket_queue_init(&subgroup.pkt_queue);
	bpacket_queue_add(&subgroup.pkt_queue, NULL, NULL);
	paf.peer = &receiver;
	paf.subgroup = &subgroup;
	paf.afi = c->afi;
	paf.safi = c->safi;

	table = bgp_table_init(&bgp, c->afi, c->safi);
	if (c->afi == AFI_IP)
		assert(str2prefix("198.51.100.60/32", &prefix) == 1);
	else if (c->afi == AFI_IP6)
		assert(str2prefix("2001:db8:60::/64", &prefix) == 1);
	else {
		prefix.family = AF_UNSPEC;
		prefix.prefixlen = 32;
		prefix.u.val32[0] = 1;
	}
	dest = bgp_node_get(table, &prefix);
	if (c->afi == AFI_BGP_LS) {
		ls_node_nlri(&ls_nlri);
		dest->ls_nlri = &ls_nlri;
	}
	path.lock = 1;
	path.peer = &conf;
	path.net = dest;

	attr.origin = BGP_ORIGIN_IGP;
	attr.aspath = aspath_str2aspath("65030", ASNOTATION_PLAIN);
	bgp_attr_set(&attr, BGP_ATTR_ORIGIN);
	bgp_attr_set(&attr, BGP_ATTR_AS_PATH);
	if (c->nexthop) {
		assert(inet_pton(AF_INET, c->nexthop, &attr.nexthop) == 1);
		bgp_attr_set(&attr, BGP_ATTR_NEXT_HOP);
	}
	if (c->mp_nexthop_global_in)
		assert(inet_pton(AF_INET, c->mp_nexthop_global_in, &attr.mp_nexthop_global_in) ==
		       1);
	if (c->mp_nexthop_global)
		assert(inet_pton(AF_INET6, c->mp_nexthop_global, &attr.mp_nexthop_global) == 1);
	attr.mp_nexthop_len = c->mp_nexthop_len;
	bgp_nhc_add_bgpid_tlv(&bgp, &attr, c->afi, c->safi,
			      v6_want ? IPV6_MAX_BYTELEN : IPV4_MAX_BYTELEN);
	bgp_attr_set(&attr, BGP_ATTR_NHC);
	interned = bgp_attr_intern(&attr);

	assert(bgp_adj_out_set_subgroup(dest, &subgroup, interned, &path));
	packet = subgroup_update_packet(&subgroup);
	assert(packet && packet->buffer);
	out = bpacket_reformat_for_peer(packet, &paf);
	assert(out);

	if (v6_want) {
		assert(inet_pton(AF_INET6, c->want, want) == 1);
		nh_len = IPV6_MAX_BYTELEN;
	} else {
		assert(inet_pton(AF_INET, c->want, want) == 1);
		nh_len = IPV4_MAX_BYTELEN;
	}

	/* AFI(2), SAFI(1), next hop length(1), then the next hop */
	if (c->afi == AFI_IP && c->safi == SAFI_UNICAST) {
		mp = find_attr(out, BGP_ATTR_NEXT_HOP, &mp_len);
		ok = mp && mp_len == IPV4_MAX_BYTELEN;
		if (ok)
			memcpy(sent, mp, IPV4_MAX_BYTELEN);
	} else {
		mp = find_attr(out, BGP_ATTR_MP_REACH_NLRI, &mp_len);
		ok = mp && mp_len >= 4 + nh_len && mp[3] >= nh_len;
		if (ok)
			memcpy(sent, mp + 4, nh_len);
	}
	printf("%s: next hop sent %s\n", c->name, ok ? "found" : "missing");
	ok = ok && !memcmp(sent, want, nh_len);
	printf("%s: next hop is the receiver's next hop: %s\n", c->name, ok ? "yes" : "no");

	nhc = find_attr(out, BGP_ATTR_NHC, &nhc_len);
	if (!nhc || nhc_len < 4 + nh_len || nhc[3] != nh_len) {
		printf("%s: NHC missing or of the wrong length\n", c->name);
		ok = false;
	} else {
		bool same = !memcmp(nhc + 4, sent, nh_len);

		printf("%s: NHC next hop is the sent next hop: %s\n", c->name, same ? "yes" : "no");
		ok = ok && same;
	}

	if (!ok)
		failed++;
	printf("%s: %s\n", c->name, ok ? "OK" : "failed!");

	stream_free(out);
	bgp_adj_out_unset_subgroup(dest, &subgroup, 0);
	assert(subgroup_withdraw_packet(&subgroup));
	bgp_attr_unintern(&interned);
	bpacket_queue_cleanup(&subgroup.pkt_queue);
	hash_clean_and_free(&subgroup.hash, NULL);
	stream_free(subgroup.work);
	stream_free(subgroup.scratch);
	dest->ls_nlri = NULL;
	bgp_dest_unlock_node(dest);
	bgp_table_finish(&table);
}

int main(void)
{
	qobj_init();
	bgp_attr_init();
	master = event_master_create(NULL);
	bgp_master_init(master, BGP_SOCKET_SNDBUF_SIZE, list_new());
	for (const struct nhc_case *c = cases; c->name; c++)
		run_case(c);
	printf("failures: %d\n", failed);
	if (!failed)
		puts("NHC next hop agrees with the sent next hop: OK");
	return failed;
}
