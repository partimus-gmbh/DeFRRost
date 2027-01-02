// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The label of a route and the next hop beside it, as one neighbor gets them:
 * a label says something to the router that gave it out alone, so both are of
 * this router or both are of the route.
 *
 * Every route goes the whole way, from the announcement to the octets for the
 * neighbor: IPv4 and IPv6, from and to neighbors of both sorts, over each form
 * of a session's next hop, with each setting of the neighbor and each word of a
 * policy, each next hop of a route, with and without a label of this router.
 * What the octets say is compared, and nothing that the code decided on the way.
 *
 * An EVPN route has no label of this router. Its next hop is the end of a
 * tunnel, which stays the route's.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "hash.h"
#include "ipaddr.h"
#include "memory.h"
#include "prefix.h"
#include "qobj.h"
#include "routemap.h"
#include "sockunion.h"
#include "stream.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_advertise.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_nexthop.h"
#include "bgpd/bgp_policy_clauses.h"
#include "bgpd/bgp_policy_object.h"
#include "bgpd/bgp_rd.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_updgrp.h"

struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

#define SELF_V4	       "203.0.113.9"
#define SELF_V6	       "2001:db8:ff::9"
#define SELF_LOCAL     "fe80::9"
#define OWN_LABEL      1000
#define RECEIVED_LABEL 2000

enum sender { FROM_IBGP, FROM_EBGP, FROM_SELF, SENDERS };

/* The next hop that the session gives, and what the neighbor takes. */
static const struct {
	const char *name;
	bool link_local;
	bool link_local_alone;
	bool extended;
	/*
	 * The next hops of the routes are on the link of the neighbor that the
	 * update group was made for, or on that of the neighbor asked, one of
	 * the group too.
	 */
	bool link_of_first, link_of_receiver;
} sessions[] = {
	{ "numbered" },
	{ "shared link", true },
	{ "link-local alone", true, true },
	{ "next hops on the first one's link", true, false, false, true, false },
	{ "next hops on the receiver's link", true, false, false, false, true },
	{ "extended", false, false, true },
	{ "extended, shared link", true, false, true },
	{ "extended, link-local alone", true, true, true },
	{ "extended, next hops on the first one's link", true, false, true, true, false },
	{ "extended, next hops on the receiver's link", true, false, true, false, true },
};

static const struct {
	const char *name;
	uint64_t flag;
} settings[] = {
	{ "no setting", 0 },
	{ "next-hop-self", PEER_FLAG_NEXTHOP_SELF },
	{ "next-hop-self force", PEER_FLAG_FORCE_NEXTHOP_SELF },
	{ "next-hop-unchanged", PEER_FLAG_NEXTHOP_UNCHANGED },
};

#define POLICY_WORD "word of a policy"

/* The words of a route-map or of a policy on the way out, none for no map. */
static const struct {
	const char *name;
	const char *rule;
	const char *value;
	const struct policy_action_type *action;
} words[] = {
	{ "no policy" },
	{ "peer-address", "ip next-hop", "peer-address" },
	{ "unchanged", "ip next-hop", "unchanged" },
	{ "192.0.2.77", "ip next-hop", "192.0.2.77" },
	{ "2001:db8:77::1", "ipv6 next-hop global", "2001:db8:77::1" },
	{ "ipv6 peer-address", "ipv6 next-hop peer-address", "true" },
	{ "a policy: self", POLICY_WORD, NULL, &bgp_policy_set_next_hop_self },
	{ "a policy: unchanged", POLICY_WORD, NULL, &bgp_policy_set_next_hop_unchanged },
	{ "a policy: 192.0.2.77 and its label", POLICY_WORD, "192.0.2.77",
	  &bgp_policy_set_next_hop_keep_label },
	{ "a policy: 2001:db8:77::1 and its label", POLICY_WORD, "2001:db8:77::1",
	  &bgp_policy_set_next_hop_keep_label },
};

/* The action of a policy as a rule of a route-map: its value is the number of the word. */
static enum route_map_cmd_result_t action_apply(void *rule, const struct prefix *prefix,
						void *object)
{
	struct bgp_policy_object *obj = container_of(object, struct bgp_policy_object, path);
	const size_t word = *(const size_t *)rule;
	struct ipaddr address = {};

	if (words[word].value)
		assert(str2ipaddr(words[word].value, &address) == 0);
	words[word].action->change(&address, prefix, obj);
	return RMAP_OKAY;
}

static void *action_compile(const char *arg)
{
	size_t *word = XCALLOC(MTYPE_TMP, sizeof(*word));

	*word = strtoul(arg, NULL, 10);
	return word;
}

static void action_free(void *rule)
{
	XFREE(MTYPE_TMP, rule);
}

static const struct route_map_rule_cmd action_cmd = { POLICY_WORD, action_apply, action_compile,
						      action_free };

/* The next hop that the route came with. */
static const struct {
	const char *name;
	const char *v4;
	const char *global;
	const char *local;
} hops[] = {
	{ "none" },
	{ "IPv4", "192.0.2.7" },
	{ "IPv6", NULL, "2001:db8::7" },
	{ "IPv6 and link-local", NULL, "2001:db8::7", "fe80::7" },
	{ "link-local alone", NULL, "fe80::7" },
};

struct test_case {
	afi_t afi;
	safi_t safi;
	enum sender from;
	bool to_ibgp;
	unsigned int session, setting, hop, word;
	bool has_own_label;
};

/* What the octets for the neighbor have. */
struct seen {
	bool sent;
	unsigned int own_hops, foreign_hops;
	unsigned int labels;
	uint32_t label;
	uint8_t hop[2 * IPV6_MAX_BYTELEN];
	uint8_t hop_length;
};

static bool is_own(const uint8_t *octets, size_t length)
{
	struct in6_addr own;
	struct in_addr own_v4;

	assert(inet_pton(AF_INET, SELF_V4, &own_v4) == 1);
	if (length == IPV4_MAX_BYTELEN)
		return !memcmp(octets, &own_v4, length);
	ipv4_to_ipv4_mapped_ipv6(&own, own_v4);
	if (!memcmp(octets, &own, length))
		return true;
	assert(inet_pton(AF_INET6, SELF_V6, &own) == 1);
	if (!memcmp(octets, &own, length))
		return true;
	assert(inet_pton(AF_INET6, SELF_LOCAL, &own) == 1);
	return !memcmp(octets, &own, length);
}

/* The one MP_REACH_NLRI of the UPDATE, whose first attribute it is. */
static void octets_read(struct stream *s, const struct test_case *c, struct seen *seen)
{
	const uint8_t *pnt = STREAM_DATA(s) + BGP_HEADER_SIZE + 2 + 2;
	mpls_label_t label = 0;
	size_t each;

	assert(pnt[1] == BGP_ATTR_MP_REACH_NLRI);
	pnt += CHECK_FLAG(pnt[0], BGP_ATTR_FLAG_EXTLEN) ? 4 : 3;
	pnt += 3;
	seen->sent = true;
	seen->hop_length = *pnt++;
	assert(seen->hop_length <= sizeof(seen->hop));
	memcpy(seen->hop, pnt, seen->hop_length);
	each = MIN(seen->hop_length, IPV6_MAX_BYTELEN);
	for (size_t i = 0; each && i < seen->hop_length; i += each)
		if (is_own(pnt + i, each))
			seen->own_hops++;
		else
			seen->foreign_hops++;
	pnt += seen->hop_length + 1;
	if (c->safi != SAFI_LABELED_UNICAST)
		return;
	seen->labels = (pnt[0] - (c->afi == AFI_IP ? 24 : 48)) / (BGP_LABEL_BYTES * 8);
	if (seen->labels) {
		memcpy(&label, pnt + 1, BGP_LABEL_BYTES);
		seen->label = decode_label(&label);
	}
}

static void neighbor(struct peer *peer, struct bgp *bgp, bool ibgp, as_t as, const char *host)
{
	memset(peer, 0, sizeof(*peer));
	peer->bgp = bgp;
	peer->as = ibgp ? bgp->as : as;
	peer->local_as = bgp->as;
	peer->sort = ibgp ? BGP_PEER_IBGP : BGP_PEER_EBGP;
	peer->host = (char *)host;
	peer->max_packet_size = BGP_STANDARD_MESSAGE_MAX_PACKET_SIZE;
	SET_FLAG(peer->cap, PEER_CAP_AS4_ADV | PEER_CAP_AS4_RCV);
}

static struct bgp_dest *entry_of(struct bgp *bgp, const struct test_case *c,
				 struct bgp_table **table)
{
	struct prefix_rd prd = { .family = AF_UNSPEC,
				 .prefixlen = 64,
				 .val = { 0, 0, 0, 7, 0, 0, 0, 7 } };
	struct prefix p = {};
	struct prefix_evpn *evp = (struct prefix_evpn *)&p;

	if (c->safi == SAFI_LABELED_UNICAST) {
		*table = bgp_table_init(bgp, c->afi, c->safi);
		assert(str2prefix(c->afi == AFI_IP ? "198.51.100.0/24" : "2001:db8:c::/48", &p));
	} else {
		*table = bgp_rd_root_init(bgp, c->afi, c->safi);
		evp->family = AF_EVPN;
		evp->prefixlen = EVPN_ROUTE_PREFIXLEN;
		evp->prefix.route_type = BGP_EVPN_MAC_IP_ROUTE;
		evp->prefix.macip_addr.mac.octet[0] = 0x02;
	}
	return bgp_afi_node_get(*table, c->afi, c->safi, &p, &prd);
}

static void table_end(struct bgp *bgp, const struct test_case *c, struct bgp_table *table)
{
	struct prefix_rd prd = { .family = AF_UNSPEC,
				 .prefixlen = 64,
				 .val = { 0, 0, 0, 7, 0, 0, 0, 7 } };

	if (c->safi == SAFI_EVPN)
		bgp_rd_table_detach(bgp_rd_table_lookup(table, &prd));
	bgp_table_finish(&table);
}

static struct attr *attr_of(const struct test_case *c, struct bgp *bgp)
{
	const bool labeled_v4 = c->afi == AFI_IP;
	struct attr attr = {};

	attr.origin = BGP_ORIGIN_IGP;
	bgp_attr_set(&attr, BGP_ATTR_ORIGIN);
	attr.aspath = aspath_str2aspath(c->from == FROM_SELF ? "" : "65040", ASNOTATION_PLAIN);
	bgp_attr_set(&attr, BGP_ATTR_AS_PATH);
	if (hops[c->hop].v4) {
		assert(inet_pton(AF_INET, hops[c->hop].v4, &attr.mp_nexthop_global_in) == 1);
		attr.mp_nexthop_len = BGP_ATTR_NHLEN_IPV4;
		if (labeled_v4) {
			attr.nexthop = attr.mp_nexthop_global_in;
			bgp_attr_set(&attr, BGP_ATTR_NEXT_HOP);
		}
	}
	if (hops[c->hop].global) {
		assert(inet_pton(AF_INET6, hops[c->hop].global, &attr.mp_nexthop_global) == 1);
		attr.mp_nexthop_len = BGP_ATTR_NHLEN_IPV6_GLOBAL;
	}
	if (hops[c->hop].local) {
		assert(inet_pton(AF_INET6, hops[c->hop].local, &attr.mp_nexthop_local) == 1);
		attr.mp_nexthop_len = BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL;
	}
	if (!attr.mp_nexthop_len)
		attr.mp_nexthop_len = c->safi == SAFI_EVPN ? BGP_ATTR_NHLEN_IPV4
							   : BGP_ATTR_NHLEN_IPV6_GLOBAL;
	if (c->safi == SAFI_EVPN)
		attr.encap_tunneltype = BGP_ENCAP_TYPE_VXLAN;
	return bgp_attr_intern(&attr);
}

/* Announce the route of the case and read what the neighbor gets. */
static struct seen run(const struct test_case *c)
{
	const bool other = c->safi == SAFI_EVPN;
	struct bgp bgp = { .as = 65010, .default_subgroup_pkt_queue_max = 100 };
	struct peer from, to, receiver;
	struct peer_connection connection = {};
	struct update_group group = { .bgp = &bgp, .conf = &to, .afi = c->afi, .safi = c->safi };
	struct bgp_synchronize sync = {};
	struct update_subgroup subgroup = { .update_group = &group, .sync = &sync };
	struct peer_af paf = {
		.peer = &receiver, .subgroup = &subgroup, .afi = c->afi, .safi = c->safi
	};
	struct bgp_path_info_extra extra = {};
	struct bgp_path_info path = { .lock = 1 };
	struct bgp_labels labels = { .num_labels = 1 };
	struct attr announced = {};
	struct attr *stored = attr_of(c, &bgp), *interned;
	struct bgp_filter *filter;
	struct seen seen = {};
	struct bpacket *packet;
	struct bgp_table *table;
	struct bgp_dest *dest, *link_dest;
	struct prefix link;
	struct stream *out;

	assert(inet_pton(AF_INET, "192.0.2.254", &bgp.router_id) == 1);
	SET_FLAG(bgp.flags, BGP_FLAG_DELETE_IN_PROGRESS | BGP_FLAG_RR_ALLOW_OUTBOUND_POLICY);
	for (afi_t afi = AFI_IP; afi <= AFI_IP6; afi++)
		bgp.connected_table[afi] = bgp_table_init(&bgp, afi, SAFI_UNICAST);
	assert(str2prefix(hops[c->hop].v4 ? "192.0.2.0/24" : "2001:db8::/64", &link));
	link_dest = bgp_node_get(bgp.connected_table[family2afi(link.family)], &link);
	neighbor(&from, &bgp, c->from != FROM_EBGP, 65020, "sender");
	if (c->from == FROM_IBGP)
		SET_FLAG(from.af_flags[c->afi][c->safi], PEER_FLAG_REFLECTOR_CLIENT);
	if (c->from == FROM_SELF) {
		from.sort = BGP_PEER_UNSPECIFIED;
		bgp.peer_self = &from;
	}

	neighbor(&to, &bgp, c->to_ibgp, 65030, "receiver");
	to.connection = &connection;
	connection.peer = &to;
	assert(inet_pton(AF_INET, SELF_V4, &to.nexthop.v4) == 1);
	assert(inet_pton(AF_INET6, SELF_V6, &to.nexthop.v6_global) == 1);
	if (sessions[c->session].link_local) {
		assert(inet_pton(AF_INET6, SELF_LOCAL, &to.nexthop.v6_local) == 1);
		to.nexthop.shared_network = true;
	}
	if (sessions[c->session].link_local_alone) {
		SET_FLAG(to.flags, PEER_FLAG_CAPABILITY_LINK_LOCAL);
		SET_FLAG(to.cap, PEER_CAP_LINK_LOCAL_ADV | PEER_CAP_LINK_LOCAL_RCV);
	}
	if (sessions[c->session].extended)
		SET_FLAG(to.af_cap[c->afi][c->safi], PEER_CAP_ENHE_AF_NEGO);
	if (sessions[c->session].link_of_first)
		to.nexthop.link = link;
	SET_FLAG(to.af_flags[c->afi][c->safi], settings[c->setting].flag);
	filter = &to.filter[c->afi][c->safi];
	if (words[c->word].rule)
		bgp_rmap_bind(&filter->map[RMAP_OUT], words[c->word].name);
	receiver = to;
	memset(&receiver.nexthop.link, 0, sizeof(receiver.nexthop.link));
	if (sessions[c->session].link_of_receiver)
		receiver.nexthop.link = link;

	subgroup.work = stream_new(BGP_MAX_PACKET_SIZE + BGP_MAX_PACKET_SIZE_OVERFLOW);
	subgroup.scratch = stream_new(BGP_MAX_PACKET_SIZE);
	subgroup.hash = hash_create(bgp_advertise_attr_hash_key, bgp_advertise_attr_hash_cmp,
				    "label and next hop");
	TAILQ_INIT(&subgroup.adjq);
	LIST_INIT(&subgroup.peers);
	LIST_INSERT_HEAD(&subgroup.peers, &paf, subgrp_train);
	bgp_adv_fifo_init(&sync.update);
	bgp_adv_fifo_init(&sync.withdraw);
	bpacket_queue_init(&subgroup.pkt_queue);
	bpacket_queue_add(&subgroup.pkt_queue, NULL, NULL);

	dest = entry_of(&bgp, c, &table);
	if (c->has_own_label) {
		/* the label of a route without a received one is a null label */
		encode_label(c->from == FROM_SELF ? MPLS_LABEL_IMPLICIT_NULL : OWN_LABEL,
			     &dest->local_label);
		bgp_set_valid_label(&dest->local_label);
	} else {
		dest->local_label = MPLS_INVALID_LABEL;
	}
	path.net = dest;
	path.peer = &from;
	path.type = ZEBRA_ROUTE_BGP;
	path.sub_type = c->from == FROM_SELF && !other ? BGP_ROUTE_STATIC : BGP_ROUTE_NORMAL;
	path.extra = &extra;
	bgp_path_info_flags_init(&path, BGP_PATH_VALID);
	bgp_path_info_attr_init(&path, stored);
	if (c->from != FROM_SELF) {
		if (other)
			vni2label(RECEIVED_LABEL, &labels.label[0]);
		else
			encode_label(RECEIVED_LABEL, &labels.label[0]);
		/* as the receipt marks it */
		bgp_set_valid_label(&labels.label[0]);
		extra.labels = bgp_labels_intern(&labels);
	}

	if (subgroup_announce_check(dest, &path, &subgroup, bgp_dest_get_prefix(dest), &announced)) {
		interned = bgp_attr_intern(&announced);
		assert(bgp_adj_out_set_subgroup(dest, &subgroup, interned, &path));
		packet = subgroup_update_packet(&subgroup);
		assert(packet && packet->buffer);
		out = bpacket_reformat_for_peer(packet, &paf);
		assert(out);
		octets_read(out, c, &seen);
		stream_free(out);
		bgp_adj_out_unset_subgroup(dest, &subgroup, 0);
		subgroup_withdraw_packet(&subgroup);
		bgp_attr_unintern(&interned);
	} else {
		bgp_attr_flush(&announced);
	}

	if (words[c->word].rule)
		bgp_rmap_bind(&filter->map[RMAP_OUT], NULL);
	bgp_labels_unintern(&extra.labels);
	bgp_attr_unintern(&stored);
	bpacket_queue_cleanup(&subgroup.pkt_queue);
	hash_clean_and_free(&subgroup.hash, NULL);
	stream_free(subgroup.work);
	stream_free(subgroup.scratch);
	bgp_dest_unlock_node(dest);
	bgp_dest_unlock_node(link_dest);
	table_end(&bgp, c, table);
	for (afi_t afi = AFI_IP; afi <= AFI_IP6; afi++)
		bgp_table_finish(&bgp.connected_table[afi]);
	return seen;
}

/* one defect fails a lot of cells: how many of them are written */
static unsigned int said;

static bool case_fault(const struct test_case *c, const struct seen *seen, const char *what)
{
	static const char *const senders[SENDERS] = { "iBGP", "eBGP", "this router" };
	char text[3 * sizeof(seen->hop) + 1] = "";

	for (size_t i = 0; i < seen->hop_length; i++)
		snprintfrr(text + 2 * i, sizeof(text) - 2 * i, "%02x", seen->hop[i]);
	if (said++ < 12)
		printf("   %s %s from %s to %s, %s, %s, %s, next hop %s%s: %s (next hop %s, %u labels, %u)\n",
		       afi2str(c->afi), safi2str(c->safi), senders[c->from],
		       c->to_ibgp ? "iBGP" : "eBGP", sessions[c->session].name,
		       settings[c->setting].name, words[c->word].name, hops[c->hop].name,
		       c->has_own_label ? "" : ", no label of this router", what, text,
		       seen->labels, seen->label);
	return false;
}

/* A route of a labeled table. */
static bool labeled_due(const struct test_case *c, const struct seen *seen, unsigned int *sent)
{
	/* with both labels at hand no next hop has to wait */
	if (!seen->sent)
		return !c->has_own_label || case_fault(c, seen, "not sent");
	(*sent)++;
	if (seen->labels != 1)
		return case_fault(c, seen, "not one label");
	/* a null label is no label: it is right for any next hop */
	if (c->from == FROM_SELF)
		return seen->label == MPLS_LABEL_IMPLICIT_NULL ||
		       case_fault(c, seen, "a label for a route without one");
	if (seen->own_hops && seen->foreign_hops)
		return case_fault(c, seen, "an address of this router beside a foreign one");
	if (seen->own_hops)
		return seen->label == OWN_LABEL ||
		       case_fault(c, seen, "a foreign label beside this router's address");
	return seen->label == RECEIVED_LABEL ||
	       case_fault(c, seen, "this router's label beside a foreign address");
}

/* Case number of the labeled tables: false behind the last one. */
static bool labeled_case(unsigned int number, struct test_case *c)
{
	*c = (struct test_case){ .safi = SAFI_LABELED_UNICAST };
	c->has_own_label = number % 2;
	number /= 2;
	c->hop = number % array_size(hops);
	number /= array_size(hops);
	c->word = number % array_size(words);
	number /= array_size(words);
	c->setting = number % array_size(settings);
	number /= array_size(settings);
	c->session = number % array_size(sessions);
	number /= array_size(sessions);
	c->to_ibgp = number % 2;
	number /= 2;
	c->from = number % SENDERS;
	number /= SENDERS;
	c->afi = number ? AFI_IP6 : AFI_IP;
	return number < 2;
}

static bool labeled(void)
{
	unsigned int cells = 0, sent = 0, bad = 0, plain = 0;
	struct test_case c;
	struct seen seen;

	for (unsigned int number = 0; labeled_case(number, &c); number++) {
		/*
		 * No IPv6 route has an IPv4 next hop, nor a session of IPv6
		 * routes the extension.
		 */
		if (c.afi == AFI_IP6 && (hops[c.hop].v4 || sessions[c.session].extended))
			continue;
		cells++;
		seen = run(&c);
		if (labeled_due(&c, &seen, &sent))
			continue;
		bad++;
		plain += !words[c.word].rule;
	}
	printf("%u cells, %u sent, %u bad, %u of them without a policy\n", cells, sent, bad, plain);
	return sent && !bad;
}

/* The end of the tunnel, as it was received, over every session. */
static bool evpn(void)
{
	struct test_case c = { .afi = AFI_L2VPN, .safi = SAFI_EVPN };
	struct seen seen;
	bool ok = true;

	said = 0;
	for (c.from = 0; c.from < FROM_SELF; c.from++)
		for (int to = 0; to < 2; to++)
			/* the extension is for IPv4 routes alone */
			for (c.session = 0; !sessions[c.session].extended; c.session++)
				for (c.hop = 1; c.hop <= 2; c.hop++) {
					c.to_ibgp = to;
					/* as an EVPN neighbor has it when nothing is said */
					c.setting = 3;
					seen = run(&c);
					if (!seen.sent || seen.own_hops || seen.foreign_hops != 1)
						ok = case_fault(&c, &seen,
								"not the tunnel's end alone");
				}
	return ok;
}

static int failures;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	failures += !ok;
}

int main(void)
{
	struct route_map_index *index;
	char number[8];

	setvbuf(stdout, NULL, _IOLBF, 0);
	qobj_init();
	cmd_init(1);
	bgp_attr_init();
	bgp_labels_init();
	master = event_master_create(NULL);
	bgp_master_init(master, BGP_SOCKET_SNDBUF_SIZE, list_new());
	bgp_route_map_init();
	route_map_install_set(&action_cmd);
	for (size_t i = 0; i < array_size(words); i++) {
		if (!words[i].rule)
			continue;
		index = route_map_index_get(route_map_get(words[i].name), RMAP_PERMIT, 10);
		snprintfrr(number, sizeof(number), "%zu", i);
		assert(route_map_add_set(index, words[i].rule,
					 words[i].action ? number : words[i].value) ==
		       RMAP_COMPILE_SUCCESS);
	}

	check("a label goes with the next hop of the router that gave it out", labeled());
	check("the next hop of an EVPN route stays the end of its tunnel", evpn());
	return failures;
}
