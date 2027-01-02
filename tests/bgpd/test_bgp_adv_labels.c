// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The labels of a queued update are those it was queued with: the attributes
 * the outbound route-map left and the labels it decided on go out together,
 * and the Adj-RIB-Out records what went out. The path the update was queued
 * for may have other labels by the time the packet is built, a path of its
 * own prefix may have taken its place with an equal result, and a local label
 * may have been replaced.
 *
 * The queue, the packer and the Adj-RIB-Out are bgpd's own. A case holds one
 * update group with one subgroup, whose peer is in no list of an instance,
 * and announces a route as the walk of the update groups does: the map runs
 * on a copy of the attributes, then the route is queued.
 */

#include <zebra.h>

#include "command.h"
#include "hash.h"
#include "json.h"
#include "mpls.h"
#include "prefix.h"
#include "privs.h"
#include "qobj.h"
#include "stream.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_advertise.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_encap_types.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_nexthop.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_policy_ask.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_updgrp.h"

#include "tests/bgpd/test_bgp_policies.h"

/* need these to link in libbgp */
struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* the sender: an instance that selects nothing, one subgroup, a table */
static struct bgp bgp;
static struct peer from, to;
static struct update_group group;
static struct update_subgroup subgroup;
static struct bgp_synchronize sync_queues;
static struct bgp_table *table;
static struct bgp_dest *dest;
static struct prefix_rd prd = { .family = AF_UNSPEC, .prefixlen = 64 };

struct route {
	struct attr *attr;
	struct bgp_path_info_extra extra;
	struct bgp_path_info path;
};

/* label values as a route has them, 0 for none */
struct values {
	uint32_t value[2];
};

static struct bgp_labels labels_coded(struct values values)
{
	struct bgp_labels labels = {};
	unsigned int i;

	for (i = 0; i < array_size(values.value) && values.value[i]; i++) {
		if (group.safi == SAFI_EVPN)
			vni2label(values.value[i], &labels.label[i]);
		else
			encode_label(values.value[i], &labels.label[i]);
		labels.num_labels++;
	}
	return labels;
}

static void sender_start(afi_t afi, safi_t safi, const char *prefix)
{
	struct prefix_evpn evp = {
		.family = AF_EVPN,
		.prefixlen = EVPN_ROUTE_PREFIXLEN,
		.prefix.route_type = BGP_EVPN_MAC_IP_ROUTE,
		.prefix.macip_addr.mac.octet = { 0x02, 0, 0, 0, 0, 0x01 },
	};
	struct prefix p;

	memset(&bgp, 0, sizeof(bgp));
	memset(&from, 0, sizeof(from));
	memset(&group, 0, sizeof(group));
	memset(&subgroup, 0, sizeof(subgroup));
	memset(&sync_queues, 0, sizeof(sync_queues));

	bgp.as = 65010;
	bgp.default_subgroup_pkt_queue_max = 100;
	SET_FLAG(bgp.flags, BGP_FLAG_SUPPRESS_DUPLICATES | BGP_FLAG_DELETE_IN_PROGRESS);
	bgp_address_init(&bgp);
	bgp_tip_hash_init(&bgp);
	from.bgp = &bgp;
	from.as = 65001;
	from.local_as = 65010;
	from.sort = BGP_PEER_EBGP;
	from.host = (char *)"sender";
	from.max_packet_size = BGP_STANDARD_MESSAGE_MAX_PACKET_SIZE;
	SET_FLAG(from.cap, PEER_CAP_AS4_ADV | PEER_CAP_AS4_RCV);
	to = from;
	to.as = 65020;
	to.host = (char *)"receiver";
	/* the label of a VPN route goes with its own next hop */
	if (safi == SAFI_MPLS_VPN)
		SET_FLAG(to.af_flags[afi][safi], PEER_FLAG_NEXTHOP_UNCHANGED);

	group.bgp = &bgp;
	group.conf = &to;
	group.afi = afi;
	group.safi = safi;
	subgroup.update_group = &group;
	subgroup.sync = &sync_queues;
	subgroup.work = stream_new(to.max_packet_size + BGP_MAX_PACKET_SIZE_OVERFLOW);
	subgroup.scratch = stream_new(to.max_packet_size);
	subgroup.hash = hash_create(bgp_advertise_attr_hash_key, bgp_advertise_attr_hash_cmp,
				    "advertised labels");
	TAILQ_INIT(&subgroup.adjq);
	bgp_adv_fifo_init(&sync_queues.update);
	bgp_adv_fifo_init(&sync_queues.withdraw);
	bpacket_queue_init(&subgroup.pkt_queue);
	bpacket_queue_add(&subgroup.pkt_queue, NULL, NULL);

	if (safi == SAFI_LABELED_UNICAST)
		table = bgp_table_init(&bgp, afi, safi);
	else
		table = bgp_rd_root_init(&bgp, afi, safi);
	if (safi == SAFI_EVPN)
		prefix_copy(&p, &evp);
	else
		assert(str2prefix(prefix, &p));
	dest = bgp_afi_node_get(table, afi, safi, &p, &prd);
}

static void sender_end(void)
{
	struct bgp_table *rd_table;

	bgp_adj_out_unset_subgroup(dest, &subgroup, 0);
	subgroup_withdraw_packet(&subgroup);
	assert(!TAILQ_FIRST(&subgroup.adjq));
	bpacket_queue_cleanup(&subgroup.pkt_queue);
	hash_clean_and_free(&subgroup.hash, NULL);
	stream_free(subgroup.work);
	stream_free(subgroup.scratch);
	bgp_dest_unlock_node(dest);
	if (bgp_table_rd_root(table)) {
		rd_table = bgp_rd_table_lookup(table, &prd);
		if (rd_table)
			bgp_rd_table_detach(rd_table);
	}
	bgp_table_finish(&table);
	bgp_tip_hash_destroy(&bgp);
	bgp_address_destroy(&bgp);
}

static void route_labels_set(struct route *route, struct values values)
{
	struct bgp_labels labels = labels_coded(values);

	bgp_labels_unintern(&route->extra.labels);
	route->extra.labels = bgp_labels_intern(&labels);
}

/* A route of dest as received, with labels. */
static void route_start(struct route *route, struct values values)
{
	struct attr attr = {};

	memset(route, 0, sizeof(*route));
	attr.origin = BGP_ORIGIN_IGP;
	bgp_attr_set(&attr, BGP_ATTR_ORIGIN);
	attr.aspath = aspath_str2aspath("65001", ASNOTATION_PLAIN);
	bgp_attr_set(&attr, BGP_ATTR_AS_PATH);
	assert(inet_pton(AF_INET, "192.0.2.1", &attr.mp_nexthop_global_in) == 1);
	attr.mp_nexthop_len = BGP_ATTR_NHLEN_IPV4;
	if (group.safi == SAFI_EVPN)
		attr.encap_tunneltype = BGP_ENCAP_TYPE_VXLAN;
	route->attr = bgp_attr_intern(&attr);

	route->path.lock = 1;
	route->path.net = dest;
	route->path.peer = &from;
	route->path.type = ZEBRA_ROUTE_BGP;
	route->path.sub_type = BGP_ROUTE_NORMAL;
	route->path.extra = &route->extra;
	bgp_path_info_attr_init(&route->path, route->attr);
	route_labels_set(route, values);
}

static void route_end(struct route *route)
{
	assert(route->path.lock == 1);
	bgp_labels_unintern(&route->extra.labels);
	bgp_attr_unintern(&route->attr);
}

enum announced {
	REFUSED,
	SUPPRESSED,
	QUEUED,
};

/* Announce route through the policies, NULL for none. */
static enum announced announce(struct route *route, const struct policy_chain *chain)
{
	struct attr attr;
	enum announced result = REFUSED;

	bgp_attr_dup_into(&attr, route->attr);
	if (!chain || bgp_policy_ask_export(chain, SUBGRP_AFI(&subgroup), SUBGRP_SAFI(&subgroup),
					    &to, &from, dest, &route->path, false, &attr)) {
		if (bgp_adj_out_set_subgroup(dest, &subgroup, &attr, &route->path))
			result = QUEUED;
		else
			result = SUPPRESSED;
	}
	bgp_attr_extra_discard(&attr);
	return result;
}

/* The labels of the one route of an UPDATE: MP_REACH_NLRI is its first attribute. */
static struct values wire_values(struct bpacket *packet)
{
	/* RD, ESI, Ethernet Tag, MAC length and MAC, IP length */
	const size_t rt2_key = 8 + 10 + 4 + 1 + 6 + 1;
	const uint8_t *pnt = STREAM_DATA(packet->buffer) + BGP_HEADER_SIZE + 2 + 2;
	struct values values = {};
	size_t num, i;

	assert(pnt[1] == BGP_ATTR_MP_REACH_NLRI);
	pnt += CHECK_FLAG(pnt[0], BGP_ATTR_FLAG_EXTLEN) ? 4 : 3;
	/* AFI, SAFI, the next hop with its length, a reserved octet */
	pnt += 3;
	pnt += 1 + pnt[0] + 1;
	if (group.safi == SAFI_EVPN) {
		num = (pnt[1] - rt2_key) / BGP_LABEL_BYTES;
		pnt += 2 + rt2_key;
	} else {
		num = pnt[0] - bgp_dest_get_prefix(dest)->prefixlen;
		if (group.safi == SAFI_MPLS_VPN)
			num -= 64;
		num /= BGP_LABEL_BYTES * 8;
		pnt += 1;
	}
	for (i = 0; i < num && i < array_size(values.value); i++, pnt += BGP_LABEL_BYTES) {
		mpls_label_t label = 0;

		memcpy(&label, pnt, BGP_LABEL_BYTES);
		values.value[i] = group.safi == SAFI_EVPN ? label2vni(&label)
							  : decode_label(&label);
	}
	return values;
}

/* The labels the Adj-RIB-Out has for the update sent last. */
static struct values record_values(void)
{
	struct bgp_adj_out *adj = TAILQ_FIRST(&subgroup.adjq);
	struct values values = {};
	unsigned int i;

	for (i = 0; adj && adj->labels && i < adj->labels->num_labels; i++)
		values.value[i] = group.safi == SAFI_EVPN ? label2vni(&adj->labels->label[i])
							  : decode_label(&adj->labels->label[i]);
	return values;
}

static bool values_due(const char *where, struct values got, struct values want)
{
	if (!memcmp(&got, &want, sizeof(got)))
		return true;
	printf("   %s: labels %u/%u, %u/%u are due\n", where, got.value[0], got.value[1],
	       want.value[0], want.value[1]);
	return false;
}

/* Build the packet: it and the record have want. */
static bool sent_due(struct values want)
{
	struct bpacket *packet = subgroup_update_packet(&subgroup);
	bool ok;

	if (!packet) {
		printf("   no UPDATE is sent\n");
		return false;
	}
	ok = values_due("sent", wire_values(packet), want);
	return values_due("recorded", record_values(), want) && ok;
}

static bool announced_due(const char *what, enum announced got, enum announced want)
{
	static const char *const names[] = {
		[REFUSED] = "refused",
		[SUPPRESSED] = "suppressed as a duplicate",
		[QUEUED] = "queued",
	};

	if (got == want)
		return true;
	printf("   %s is %s, %s is due\n", what, names[got], names[want]);
	return false;
}

/* A policy that accepts L2VNI 100 (every one, any) and sets L3VNI 900. */
static struct policy_chain *policy_get(bool any)
{
	policy_put("LABELS-OUT", any ? "accept set-l3vni 900" : "accept l2vni 100 set-l3vni 900");
	return bgp_policy_shown("LABELS-OUT");
}

/* The path gets an L2VNI the map refuses while its update is queued. */
static void evpn_path_changes_case(void)
{
	struct policy_chain *chain;
	struct route route;
	bool ok;

	sender_start(AFI_L2VPN, SAFI_EVPN, NULL);
	chain = policy_get(false);
	route_start(&route, (struct values){ { 100, 200 } });
	ok = announced_due("the route", announce(&route, chain), QUEUED);
	route_labels_set(&route, (struct values){ { 101, 200 } });
	ok = sent_due((struct values){ { 100, 900 } }) && ok;
	ok = announced_due("the changed route", announce(&route, chain), REFUSED) && ok;
	check("EVPN: a path that changes behind a queued update changes nothing of it", ok);
	sender_end();
	route_end(&route);
	policy_chain_release(chain);
}

/* Another path takes over with an equal update, then the first one changes. */
static void evpn_path_replaced_case(void)
{
	struct policy_chain *chain;
	struct route first, second;
	bool ok;

	sender_start(AFI_L2VPN, SAFI_EVPN, NULL);
	chain = policy_get(false);
	route_start(&first, (struct values){ { 100, 200 } });
	route_start(&second, (struct values){ { 100, 300 } });
	ok = announced_due("the first path", announce(&first, chain), QUEUED);
	ok = announced_due("the second path", announce(&second, chain), SUPPRESSED) && ok;
	route_labels_set(&first, (struct values){ { 101, 200 } });
	ok = sent_due((struct values){ { 100, 900 } }) && ok;
	ok = announced_due("the second path, sent", announce(&second, chain), SUPPRESSED) && ok;
	check("EVPN: a path replaced with an equal result changes nothing of the queued update",
	      ok);
	sender_end();
	route_end(&first);
	route_end(&second);
	policy_chain_release(chain);
}

/* The change is an update of its own, whatever was built in between. */
static void change_follows_case(const char *name, safi_t safi, bool with_map)
{
	const uint32_t second = with_map ? 900 : 0;
	struct policy_chain *chain = NULL;
	struct route route;
	bool ok;

	sender_start(safi == SAFI_EVPN ? AFI_L2VPN : AFI_IP, safi, "10.1.0.0/24");
	if (with_map)
		chain = policy_get(true);
	route_start(&route, (struct values){ { 100 } });
	ok = announced_due("the route", announce(&route, chain), QUEUED);
	route_labels_set(&route, (struct values){ { 101 } });
	ok = sent_due((struct values){ { 100, second } }) && ok;
	ok = announced_due("the changed route", announce(&route, chain), QUEUED) && ok;
	ok = sent_due((struct values){ { 101, second } }) && ok;
	check(name, ok);
	sender_end();
	route_end(&route);
	policy_chain_release(chain);
}

static void local_label_set(uint32_t value)
{
	dest->local_label = mpls_lse_encode(value, 0, 0, 1);
	bgp_set_valid_label(&dest->local_label);
}

/* The local label of a labeled unicast route is replaced while its update is queued. */
static void local_label_case(void)
{
	struct route route;
	bool ok;

	sender_start(AFI_IP, SAFI_LABELED_UNICAST, "10.1.0.0/24");
	route_start(&route, (struct values){ { 100 } });
	local_label_set(500);
	ok = announced_due("the route", announce(&route, NULL), QUEUED);
	local_label_set(501);
	ok = sent_due((struct values){ { 500 } }) && ok;
	ok = announced_due("the route with its new label", announce(&route, NULL), QUEUED) && ok;
	ok = sent_due((struct values){ { 501 } }) && ok;
	check("labeled unicast: a new local label is an update of its own", ok);
	sender_end();
	route_end(&route);
}

/*
 * The labels of a route towards a neighbor of labeled unicast: the local label where the
 * next hop is this router, else those of the path. A path that forwards by EVPN has none:
 * its label field holds a VNI.
 */
static void vni_case(void)
{
	static const struct {
		const char *name;
		enum bgp_peer_sort sort;
		uint32_t flag;
		bool stays;
	} peers[] = {
		{ "external", BGP_PEER_EBGP, 0, false },
		{ "external, next hop unchanged", BGP_PEER_EBGP, PEER_FLAG_NEXTHOP_UNCHANGED,
		  true },
		{ "internal", BGP_PEER_IBGP, 0, true },
		{ "internal, next hop self", BGP_PEER_IBGP, PEER_FLAG_FORCE_NEXTHOP_SELF, false },
	};
	static const char *const paths[] = { "received", "imported", "forwards by EVPN" };
	struct bgp_path_info_extra_vrfleak leak = {};
	struct bgp_labels received;
	struct route parent, route;
	bool ok = true;

	sender_start(AFI_IP, SAFI_LABELED_UNICAST, "10.1.0.0/24");
	from.sort = BGP_PEER_IBGP;
	local_label_set(500);
	route_start(&parent, (struct values){ { 100 } });
	for (size_t kind = 0; kind < array_size(paths); kind++) {
		const bool evpn = kind == 2;

		route_start(&route, (struct values){ { 100 } });
		received = *route.extra.labels;
		bgp_set_valid_label(&received.label[0]);
		bgp_labels_unintern(&route.extra.labels);
		route.extra.labels = bgp_labels_intern(&received);
		if (kind) {
			leak.parent = &parent.path;
			leak.evpn_forwarding = evpn;
			route.path.sub_type = BGP_ROUTE_IMPORTED;
			route.extra.vrfleak = &leak;
		}
		if (evpn) {
			struct bgp_labels vni = { .num_labels = 1 };

			/* one with the bit that says of a label that it is one */
			vni2label(2234, &vni.label[0]);
			assert(bgp_is_valid_label(&vni.label[0]));
			bgp_labels_unintern(&route.extra.labels);
			route.extra.labels = bgp_labels_intern(&vni);
		}
		for (size_t i = 0; i < array_size(peers); i++) {
			const uint32_t want = !peers[i].stays ? 500 : evpn ? 0 : 100;
			mpls_label_t labels[BGP_MAX_LABELS] = {};
			struct attr sent = *route.path.attr;
			uint8_t num = 0;
			uint32_t got;

			sent.nexthop.s_addr = peers[i].stays ? htonl(0xc0000207) : INADDR_ANY;
			to.sort = peers[i].sort;
			to.af_flags[AFI_IP][SAFI_LABELED_UNICAST] = peers[i].flag;
			bgp_path_adv_labels(dest, &route.path, &to, AFI_IP, SAFI_LABELED_UNICAST,
					    &sent, labels, &num);
			got = bgp_is_valid_label(&labels[0]) ? decode_label(&labels[0]) : 0;
			if (got == want && num == (want ? 1 : 0))
				continue;
			printf("   %s, to %s: %u labels, the first is %u, %u is due\n",
			       paths[kind], peers[i].name, num, got, want);
			ok = false;
		}
		to.af_flags[AFI_IP][SAFI_LABELED_UNICAST] = 0;
		route_end(&route);
	}
	route_end(&parent);
	check("labeled unicast: a VNI is never sent as a label", ok);
	sender_end();
}

/* Each path has its place in the shows of an EVPN table, and its label field its name. */
static void shows_case(void)
{
	static const struct {
		const char *name;
		bool bare, srv6;
		struct values values;
		const char *key, *text;
	} paths[] = {
		{ "a path with nothing beside its attributes", .bare = true },
		{ "a path without a label" },
		{ "one VNI", .values = { { 100 } }, .key = "vni", .text = "100" },
		{ "two VNIs", .values = { { 100, 200 } }, .key = "vni", .text = "100/200" },
		{ "an SRv6 service", .srv6 = true, .values = { { 16 * 100 } }, .key = "label",
		  .text = "100" },
	};
	static const char *const keys[] = { "vni", "label", "notag" };
	bool ok = true;

	sender_start(AFI_L2VPN, SAFI_EVPN, NULL);
	for (size_t i = 0; i < array_size(paths); i++) {
		struct json_object *tags = json_object_new_array();
		struct json_object *overlays = json_object_new_array();
		struct bgp_attr_srv6_service service = {};
		struct route route;
		struct attr attr;
		struct bgp_path_info path = {
			.net = dest,
			.peer = &from,
			.type = ZEBRA_ROUTE_BGP,
			.sub_type = BGP_ROUTE_NORMAL,
			.extra = paths[i].bare ? NULL : &route.extra,
		};

		route_start(&route, paths[i].values);
		bgp_attr_dup_into(&attr, route.attr);
		if (paths[i].srv6)
			bgp_attr_set_srv6_l3service(&attr, &service);
		bgp_path_info_attr_init(&path, &attr);

		route_vty_out_tag(NULL, bgp_dest_get_prefix(dest), &path, 0, SAFI_EVPN, tags);
		route_vty_out_overlay(NULL, bgp_dest_get_prefix(dest), &path, 0, overlays);
		if (json_object_array_length(tags) != 1 ||
		    json_object_array_length(overlays) != 1) {
			printf("   %s: %zu times in the tags, %zu times in the overlays\n",
			       paths[i].name, json_object_array_length(tags),
			       json_object_array_length(overlays));
			ok = false;
		}
		for (size_t k = 0; json_object_array_length(tags) && k < array_size(keys); k++) {
			struct json_object *shown = NULL;
			const char *want = paths[i].key && strmatch(paths[i].key, keys[k])
						   ? paths[i].text
						   : NULL;

			json_object_object_get_ex(json_object_array_get_idx(tags, 0), keys[k],
						  &shown);
			if (want ? shown && strmatch(json_object_get_string(shown), want) : !shown)
				continue;
			printf("   %s: %s is %s, %s is due\n", paths[i].name, keys[k],
			       shown ? json_object_get_string(shown) : "not there",
			       want ? want : "nothing");
			ok = false;
		}

		json_object_put(tags);
		json_object_put(overlays);
		if (paths[i].srv6)
			bgp_attr_set_srv6_l3service(&attr, NULL);
		bgp_attr_extra_discard(&attr);
		route_end(&route);
	}
	check("EVPN: the tags and the overlays show each path, a label is no VNI", ok);
	sender_end();
}

int main(void)
{
	qobj_init();
	cmd_init(1);
	master = event_master_create("test bgp adv labels");
	bgp_master_init(master, BGP_SOCKET_SNDBUF_SIZE, list_new());
	bgp_attr_init();
	bgp_labels_init();

	evpn_path_changes_case();
	evpn_path_replaced_case();
	change_follows_case("EVPN: a new label below the map is an update of its own", SAFI_EVPN,
			    true);
	change_follows_case("EVPN: a new label without a map is an update of its own", SAFI_EVPN,
			    false);
	change_follows_case("VPN: a new label is an update of its own", SAFI_MPLS_VPN, false);
	local_label_case();
	vni_case();
	shows_case();

	printf("failures: %d\n", failed);
	return failed;
}
