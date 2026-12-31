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
 * A VPN route of another router has no label of this router: it goes out with
 * its own next hop or not at all. One that this router made has its label.
 *
 * An EVPN route has no label of this router. Its next hop is the end of a
 * tunnel, which stays the route's.
 *
 * An address becomes one of this router, or is one no more, and no route changes:
 * the routes of the family go out again where one of them has the address, and
 * nowhere else.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "hash.h"
#include "if.h"
#include "ipaddr.h"
#include "json.h"
#include "memory.h"
#include "prefix.h"
#include "qobj.h"
#include "sockunion.h"
#include "stream.h"
#include "vty.h"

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

#include "tests/bgpd/test_bgp_policies.h"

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

/* The words of a policy on the way out, none for no policy. */
static const struct {
	const char *name;
	const char *value;
	const struct policy_action_type *action;
} words[] = {
	{ "no policy" },
	{ "peer-address", NULL, &bgp_policy_set_next_hop_peer_address },
	{ "192.0.2.77", "192.0.2.77", &bgp_policy_set_next_hop },
	{ "2001:db8:77::1", "2001:db8:77::1", &bgp_policy_set_next_hop },
	{ "self", NULL, &bgp_policy_set_next_hop_self },
	{ "unchanged", NULL, &bgp_policy_set_next_hop_unchanged },
	{ "192.0.2.77 and its label", "192.0.2.77", &bgp_policy_set_next_hop_keep_label },
	{ "2001:db8:77::1 and its label", "2001:db8:77::1", &bgp_policy_set_next_hop_keep_label },
	{ "an address of this router", SELF_V4, &bgp_policy_set_next_hop_keep_label },
};

enum { WORD_NONE, WORD_SELF = 4, WORD_UNCHANGED, WORD_KEEP_V4, WORD_KEEP_V6, WORD_THIS_ROUTER };
enum { SETTING_NONE, SETTING_SELF, SETTING_UNCHANGED = 3 };
enum { SESSION_EXTENDED = 5 };
enum { HOP_NONE, HOP_V4, HOP_V6 };

/* The policy of a word. */
static const char *policy_of(size_t word)
{
	static char name[16];

	snprintfrr(name, sizeof(name), "WORD-%zu", word);
	return name;
}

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
	/* the route came without a label, this router's is this one */
	bool unlabeled;
	uint32_t null_label;
	/* the address that comes and goes behind the announcement, NULL: none does */
	const char *address;
	/* the entry of next-hop tracking that the path is on has this color */
	uint32_t color;
	/* what goes out hangs on whether address is one of this router */
	bool hangs_on_address;
	/* the details of the route are shown before it is announced */
	bool shown;
	/* it is not announced */
	bool not_announced;
	/* an external neighbor gets nothing without a policy */
	bool requires_policy;
};

/* What the octets for the neighbor have. */
struct seen {
	bool sent;
	unsigned int own_hops, foreign_hops;
	unsigned int labels;
	uint32_t label;
	/* of the address that came and went */
	unsigned int address_faults;
	/* a policy is missing: written to the log by the show, and by the announcement */
	bool show_warned, warned;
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
	if (c->safi == SAFI_MPLS_VPN) {
		/* each address behind an RD of zeros */
		each = seen->hop_length / (RD_BYTES + IPV6_MAX_BYTELEN);
		pnt += RD_BYTES;
		seen->hop_length -= RD_BYTES;
		if (each == 2) {
			seen->hop_length -= RD_BYTES;
			memcpy(seen->hop, pnt, IPV6_MAX_BYTELEN);
			memcpy(seen->hop + IPV6_MAX_BYTELEN, pnt + IPV6_MAX_BYTELEN + RD_BYTES,
			       IPV6_MAX_BYTELEN);
			pnt += RD_BYTES;
		} else {
			memcpy(seen->hop, pnt, seen->hop_length);
		}
	} else {
		assert(seen->hop_length <= sizeof(seen->hop));
		memcpy(seen->hop, pnt, seen->hop_length);
	}
	assert(seen->hop_length <= sizeof(seen->hop));
	each = MIN(seen->hop_length, IPV6_MAX_BYTELEN);
	for (size_t i = 0; each && i < seen->hop_length; i += each)
		if (is_own(seen->hop + i, each))
			seen->own_hops++;
		else
			seen->foreign_hops++;
	pnt += seen->hop_length + 1;
	if (c->safi == SAFI_EVPN)
		return;
	seen->labels = (pnt[0] - (c->afi == AFI_IP ? 24 : 48) -
			(c->safi == SAFI_MPLS_VPN ? RD_BYTES * 8 : 0)) /
		       (BGP_LABEL_BYTES * 8);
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

	if (c->safi != SAFI_EVPN) {
		*table = c->safi == SAFI_MPLS_VPN ? bgp_rd_root_init(bgp, c->afi, c->safi)
						  : bgp_table_init(bgp, c->afi, c->safi);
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

	if (c->safi != SAFI_LABELED_UNICAST)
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

/* What the interfaces and the tunnels of this router say of the address of a case. */
enum address_event {
	EVENT_ON_FIRST,
	EVENT_OFF_FIRST,
	EVENT_ON_SECOND,
	EVENT_OFF_SECOND,
	EVENT_TUNNEL,
	EVENT_NO_TUNNEL,
	/* the VRF goes, with all that is on its interfaces */
	EVENT_NO_VRF,
};

struct address_step {
	enum address_event event;
	/* the address becomes one of this router by it, or is one no more */
	bool turns;
	/* for an address that a tunnel can have */
	bool of_tunnels;
};

static const struct address_step address_steps[] = {
	{ EVENT_ON_FIRST, true },	  { EVENT_ON_SECOND, false },
	{ EVENT_OFF_FIRST, false },	  { EVENT_OFF_SECOND, true },
	{ EVENT_TUNNEL, true, true },	  { EVENT_ON_FIRST, false, true },
	{ EVENT_NO_TUNNEL, false, true }, { EVENT_OFF_FIRST, true, true },
	{ EVENT_ON_FIRST, true, true },	  { EVENT_TUNNEL, false, true },
	{ EVENT_OFF_FIRST, false, true }, { EVENT_NO_TUNNEL, true, true },
	{ EVENT_ON_SECOND, true },	  { EVENT_NO_VRF, true },
	{ EVENT_ON_FIRST, true },	  { EVENT_OFF_FIRST, true },
};

static void address_happens(struct bgp *bgp, enum address_event event, const char *address)
{
	const bool second = event == EVENT_ON_SECOND || event == EVENT_OFF_SECOND;
	struct interface link = { .name = "" };
	struct prefix p;
	struct connected on = { .ifp = &link, .address = &p };
	struct ipaddr tunnel = {};

	strlcpy(link.name, second ? "second" : "first", sizeof(link.name));
	assert(str2prefix(address, &p));
	assert(!str2ipaddr(address, &tunnel));
	switch (event) {
	case EVENT_ON_FIRST:
	case EVENT_ON_SECOND:
		bgp_connected_add(bgp, &on);
		break;
	case EVENT_OFF_FIRST:
	case EVENT_OFF_SECOND:
		bgp_connected_delete(bgp, &on);
		break;
	case EVENT_TUNNEL:
		bgp_tip_add(bgp, &tunnel);
		break;
	case EVENT_NO_TUNNEL:
		bgp_tip_del(bgp, &tunnel);
		break;
	case EVENT_NO_VRF:
		bgp_connected_drop(bgp);
		break;
	}
}

/*
 * The address of the case comes and goes. How often the routes were asked for though
 * the answer is the same, or not though it is another one.
 */
static unsigned int address_faults(const struct test_case *c, struct bgp *bgp, struct peer_af *paf,
				   struct bgp_path_info *path)
{
	const struct prefix *p = bgp_dest_get_prefix(path->net);
	const bool tunnels = !strchr(c->address, ':');
	unsigned int faults = 0;

	for (size_t i = 0; i < array_size(address_steps); i++) {
		const struct address_step *step = &address_steps[i];
		struct attr attr = {};
		bool asked;

		if (step->of_tunnels && !tunnels)
			continue;
		address_happens(bgp, step->event, c->address);
		asked = event_is_scheduled(paf->t_announce_route);
		if (asked != (c->hangs_on_address && step->turns)) {
			faults++;
			printf("   step %zu: %s\n", i, asked ? "asked" : "not asked");
		}
		bgp_announce_route_end(paf);
		/* what the walk of the table does */
		if (asked)
			subgroup_announce_check(path->net, path, paf->subgroup, p, &attr);
		bgp_attr_flush(&attr);
	}
	return faults;
}

/* The path is on the entry of its next hop, as next-hop tracking has it. */
static void path_tracked(struct bgp *bgp, struct bgp_path_info *path, const char *address,
			 uint32_t color)
{
	struct prefix p;
	afi_t afi;

	assert(str2prefix(address, &p));
	afi = family2afi(p.family);
	bgp_nexthop_cache_init(&bgp->nexthop_cache_table[afi]);
	/* one of another color, without a path */
	bnc_new(&bgp->nexthop_cache_table[afi], &p, color + 1, 0, false, false)->bgp = bgp;
	path->nexthop = bnc_new(&bgp->nexthop_cache_table[afi], &p, color, 0, false, color == 0);
	path->nexthop->bgp = bgp;
	LIST_INSERT_HEAD(&path->nexthop->paths, path, nh_thread);
}

static void path_untracked(struct bgp *bgp, struct bgp_path_info *path)
{
	struct bgp_nexthop_cache_head *tree = path->nexthop->tree;
	struct bgp_nexthop_cache *bnc;

	LIST_REMOVE(path, nh_thread);
	path->nexthop = NULL;
	frr_each_safe (bgp_nexthop_cache, tree, bnc)
		bnc_free(bnc);
	bgp_nexthop_cache_fini(tree);
}

/* What an operator asks for: the details of the route, with who does not get it and why. */
static void details_shown(struct bgp *bgp, const struct test_case *c, struct bgp_path_info *path)
{
	json_object *json = json_object_new_object();
	struct vty *vty = vty_new();
	size_t length;
	char *text;

	vty->type = VTY_SHELL;
	vty->of = open_memstream(&text, &length);
	bgp_dest_set_bgp_path_info(path->net, path);
	path->net->selected = path;
	if (c->safi == SAFI_LABELED_UNICAST)
		bgp->rib[c->afi][c->safi] = bgp_dest_table(path->net);
	route_vty_out_detail_header(vty, bgp, path->net, bgp_dest_get_prefix(path->net), NULL,
				    c->afi, c->safi, json, false, false);
	fclose(vty->of);
	vty->of = NULL;
	vty_close(vty);
	free(text);
	bgp->rib[c->afi][c->safi] = NULL;
	path->net->selected = NULL;
	bgp_dest_set_bgp_path_info(path->net, NULL);
	json_object_free(json);
}

/* Announce the route of the case and read what the neighbor gets. */
static struct seen run(const struct test_case *c)
{
	const bool other = c->safi == SAFI_EVPN;
	const bool vpn = c->safi == SAFI_MPLS_VPN;
	struct interface loopback = { .name = "lo" };
	struct prefix own;
	struct connected own_address = { .ifp = &loopback, .address = &own };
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
	for (afi_t afi = AFI_IP; afi < AFI_MAX; afi++)
		bgp.connected_table[afi] = bgp_table_init(&bgp, afi, SAFI_UNICAST);
	bgp_address_init(&bgp);
	bgp_tip_hash_init(&bgp);
	assert(str2prefix(SELF_V4 "/32", &own));
	bgp_connected_add(&bgp, &own_address);
	assert(str2prefix(hops[c->hop].v4 ? "192.0.2.0/24" : "2001:db8::/64", &link));
	link_dest = bgp_node_get(bgp.connected_table[family2afi(link.family)], &link);
	neighbor(&from, &bgp, c->from != FROM_EBGP, 65020, "sender");
	/* the family that the route came in, its settings count there */
	from.afc[c->afi][c->safi] = c->from != FROM_SELF;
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
	if (words[c->word].action)
		bgp_rmap_bind(&filter->map[RMAP_OUT], policy_of(c->word));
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
		encode_label(c->unlabeled	    ? c->null_label
			     : c->from == FROM_SELF ? MPLS_LABEL_IMPLICIT_NULL
						    : OWN_LABEL,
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
	if (!c->unlabeled && (vpn || c->from != FROM_SELF)) {
		if (other)
			vni2label(RECEIVED_LABEL, &labels.label[0]);
		else
			encode_label(c->from == FROM_SELF ? OWN_LABEL : RECEIVED_LABEL,
				     &labels.label[0]);
		/* as the receipt marks it */
		bgp_set_valid_label(&labels.label[0]);
		extra.labels = bgp_labels_intern(&labels);
	}

	bgp.peer = list_new();
	listnode_add(bgp.peer, &receiver);
	receiver.peer_af_array[afindex(c->afi, c->safi)] = &paf;
	if (c->address && c->from != FROM_SELF && (hops[c->hop].v4 || hops[c->hop].global))
		path_tracked(&bgp, &path, hops[c->hop].v4 ? hops[c->hop].v4 : hops[c->hop].global,
			     c->color);

	if (c->requires_policy)
		SET_FLAG(bgp.flags, BGP_FLAG_EBGP_REQUIRES_POLICY);
	if (c->shown)
		details_shown(&bgp, c, &path);
	seen.show_warned = bgp.ebgprequirespolicywarning.tv_sec;

	if (c->not_announced) {
		/* the address is asked for by the show alone */
	} else if (subgroup_announce_check(dest, &path, &subgroup, bgp_dest_get_prefix(dest),
					   &announced)) {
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

	seen.warned = bgp.ebgprequirespolicywarning.tv_sec;
	if (c->address)
		seen.address_faults = address_faults(c, &bgp, &paf, &path);
	list_delete(&bgp.peer);
	if (path.nexthop)
		path_untracked(&bgp, &path);

	if (words[c->word].action)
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
	bgp_connected_delete(&bgp, &own_address);
	for (afi_t afi = AFI_IP; afi < AFI_MAX; afi++)
		bgp_table_finish(&bgp.connected_table[afi]);
	bgp_tip_hash_destroy(&bgp);
	bgp_address_destroy(&bgp);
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
		plain += !words[c.word].action;
	}
	printf("%u cells, %u sent, %u bad, %u of them without a policy\n", cells, sent, bad, plain);
	return sent && !bad;
}

/*
 * A route that another router announced without a label. No label stands beside
 * its next hop: this router's number is this router's, and an explicit null
 * asks for a router that takes labels.
 */
static bool unlabeled(void)
{
	static const uint32_t bound[] = { MPLS_LABEL_IMPLICIT_NULL, MPLS_LABEL_IPV4_EXPLICIT_NULL,
					  OWN_LABEL };
	unsigned int sent[array_size(bound)] = {}, here[array_size(bound)] = {}, bad = 0;
	struct test_case c;
	struct seen seen;

	said = 0;
	for (unsigned int number = 0; labeled_case(number, &c); number++) {
		if (c.from == FROM_SELF || !c.has_own_label ||
		    (c.afi == AFI_IP6 && (hops[c.hop].v4 || sessions[c.session].extended)))
			continue;
		c.unlabeled = true;
		for (size_t i = 0; i < array_size(bound); i++) {
			c.null_label = bound[i];
			seen = run(&c);
			if (!seen.sent)
				continue;
			sent[i]++;
			here[i] += !seen.foreign_hops;
			if (seen.labels == 1 && seen.label == bound[i] &&
			    (!seen.foreign_hops || bound[i] == MPLS_LABEL_IMPLICIT_NULL))
				continue;
			bad++;
			case_fault(&c, &seen, "this router's label beside a foreign address");
		}
	}
	printf("%u, %u and %u sent, %u bad\n", sent[0], sent[1], sent[2], bad);
	/* an address of this router takes each of them */
	return !bad && here[0] && here[0] == here[1] && here[0] == here[2] && sent[0] > here[0];
}

/* Whether the neighbor gets the next hop that the route has, or that a policy names. */
static bool vpn_keeps_next_hop(const struct test_case *c)
{
	if (c->word == WORD_KEEP_V4 || c->word == WORD_KEEP_V6)
		return true;
	if (c->word != WORD_NONE)
		return c->word == WORD_UNCHANGED;
	/* a reflected route keeps it unless next-hop-self is forced */
	return c->setting == SETTING_UNCHANGED ||
	       (c->to_ibgp && (c->setting == SETTING_NONE ||
			       (c->setting == SETTING_SELF && c->from == FROM_IBGP)));
}

/*
 * A VPN route, over a session that has what the next hops of its family need.
 * One of another router has the next hop of the route and its label, or is not
 * sent. One of this router goes out, with its label.
 */
static bool vpn(void)
{
	static const size_t asked[] = { WORD_NONE,    WORD_SELF,    WORD_UNCHANGED,
					WORD_KEEP_V4, WORD_KEEP_V6, WORD_THIS_ROUTER };
	struct test_case c = { .safi = SAFI_MPLS_VPN };
	unsigned int cells = 0, sent = 0, bad = 0;
	const int cells_of_vpn = 2 * SENDERS * 2 * array_size(settings) * 3 * array_size(asked) *
				 array_size(sessions);
	bool third_party, due;
	struct seen seen;

	said = 0;
	for (int number = 0; number < cells_of_vpn; number++) {
		int rest = number;

		c.afi = rest % 2 ? AFI_IP6 : AFI_IP;
		rest /= 2;
		c.from = rest % SENDERS;
		rest /= SENDERS;
		c.to_ibgp = rest % 2;
		rest /= 2;
		c.setting = rest % array_size(settings);
		rest /= array_size(settings);
		c.hop = HOP_V4 + rest % 3;
		rest /= 3;
		c.word = asked[rest % array_size(asked)];
		c.session = rest / array_size(asked);
		if (c.afi == AFI_IP6 && (hops[c.hop].v4 || sessions[c.session].extended))
			continue;
		cells++;
		seen = run(&c);
		sent += seen.sent;
		if (c.from == FROM_SELF) {
			if (!seen.sent)
				bad += !case_fault(&c, &seen, "a route of this router is not sent");
			else if (seen.labels != 1 || seen.label != OWN_LABEL)
				bad += !case_fault(&c, &seen, "not this router's label");
			continue;
		}
		if (seen.sent && seen.own_hops)
			bad += !case_fault(&c, &seen,
					   "a foreign label beside this router's address");
		else if (seen.sent && (seen.labels != 1 || seen.label != RECEIVED_LABEL))
			bad += !case_fault(&c, &seen, "not the route's label");
		/* one that the neighbor reaches itself stays, on a link that they share */
		third_party = !c.to_ibgp && c.word == WORD_NONE && c.setting == SETTING_NONE &&
			      sessions[c.session].link_of_receiver &&
			      (c.afi == AFI_IP6 || !sessions[c.session].extended);
		if (third_party && !seen.sent && (c.afi == AFI_IP6 || c.hop == HOP_V4))
			bad += !case_fault(&c, &seen, "not sent with a next hop on the link");
		/* the family of the next hop is that of the session's */
		due = vpn_keeps_next_hop(&c) &&
		      (c.word == WORD_KEEP_V4 || c.word == WORD_KEEP_V6 || c.afi == AFI_IP6 ||
		       sessions[c.session].extended == (c.hop != HOP_V4));
		if (due && c.word != WORD_KEEP_V6 && c.word != WORD_KEEP_V4 && !seen.sent)
			bad += !case_fault(&c, &seen, "not sent with its own next hop");
		if (!vpn_keeps_next_hop(&c) && !third_party && seen.sent)
			bad += !case_fault(&c, &seen, "sent though this router is the next hop");
	}
	printf("%u cells, %u sent, %u bad\n", cells, sent, bad);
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

/*
 * The addresses that a labeled unicast and a VPN route can go out beside, and others.
 * Without a policy, or with the word unchanged, it is that of the route.
 */
static bool addresses(void)
{
	static const struct {
		unsigned int word, setting, hop;
		uint32_t color;
		const char *address;
		bool hangs;
	} asked[] = {
		{ WORD_KEEP_V4, SETTING_NONE, HOP_V4, 0, "192.0.2.77", true },
		{ WORD_KEEP_V4, SETTING_NONE, HOP_V4, 0, "192.0.2.78", false },
		/* the next hop of the path, though a policy names another one: asked too often */
		{ WORD_KEEP_V4, SETTING_NONE, HOP_V4, 0, "192.0.2.7", true },
		{ WORD_KEEP_V6, SETTING_NONE, HOP_V6, 0, "2001:db8:77::1", true },
		{ WORD_KEEP_V6, SETTING_NONE, HOP_V6, 0, "2001:db8:77::2", false },
		{ WORD_UNCHANGED, SETTING_NONE, HOP_V4, 0, "192.0.2.7", true },
		{ WORD_NONE, SETTING_UNCHANGED, HOP_V4, 0, "192.0.2.7", true },
		{ WORD_NONE, SETTING_UNCHANGED, HOP_V4, 7, "192.0.2.7", true },
		{ WORD_NONE, SETTING_UNCHANGED, HOP_V6, 0, "2001:db8::7", true },
		{ WORD_NONE, SETTING_UNCHANGED, HOP_V6, 7, "2001:db8::7", true },
		{ WORD_NONE, SETTING_UNCHANGED, HOP_V6, 0, "2001:db8::8", false },
		{ WORD_NONE, SETTING_UNCHANGED, HOP_V4, 0, "192.0.2.77", false },
		{ WORD_NONE, SETTING_NONE, HOP_V4, 0, "192.0.2.77", false },
	};
	struct test_case c = { .has_own_label = true };
	unsigned int cells = 0, bad = 0;
	struct seen seen;

	said = 0;
	for (size_t i = 0; i < array_size(asked); i++)
		for (int number = 0; number < 2 * 2 * 2 * 2; number++) {
			c.afi = number & 1 ? AFI_IP6 : AFI_IP;
			c.safi = number & 2 ? SAFI_MPLS_VPN : SAFI_LABELED_UNICAST;
			c.to_ibgp = number & 4;
			c.from = number & 8 ? FROM_SELF : FROM_EBGP;
			c.word = asked[i].word;
			c.setting = asked[i].setting;
			c.hop = asked[i].hop;
			c.color = asked[i].color;
			c.address = asked[i].address;
			/* an IPv4 route has an IPv6 next hop over such a session alone */
			c.session = c.afi == AFI_IP && hops[c.hop].global ? SESSION_EXTENDED : 0;
			if (c.afi == AFI_IP6 && hops[c.hop].v4)
				continue;
			/* a route that is made here has its label beside every next hop */
			c.hangs_on_address = asked[i].hangs && c.from != FROM_SELF;
			cells++;
			seen = run(&c);
			if (!seen.address_faults)
				continue;
			bad++;
			case_fault(&c, &seen, asked[i].address);
		}
	printf("%u cells, %u bad\n", cells, bad);
	return !bad;
}

/*
 * A show asks what the announcement asked, and has no effect. The warning about a missing
 * policy, written once in a while, is left to the next announcement, and an address that
 * nobody but the show asked for calls for no routes.
 */
static bool shows(void)
{
	struct test_case c = {
		.to_ibgp = false,
		.from = FROM_EBGP,
		.hop = HOP_V4,
		.has_own_label = true,
		.shown = true,
	};
	bool ok = true;
	struct seen seen;

	said = 0;
	for (int vpn = 0; vpn < 2; vpn++) {
		c.afi = AFI_IP;
		c.safi = vpn ? SAFI_MPLS_VPN : SAFI_LABELED_UNICAST;
		c.requires_policy = true;
		seen = run(&c);
		if (seen.show_warned)
			ok = case_fault(&c, &seen, "the show warns");
		if (!seen.warned || seen.sent)
			ok = case_fault(&c, &seen, "sent without a policy, or nobody warns");
		c.requires_policy = false;
		c.word = WORD_KEEP_V4;
		c.address = "192.0.2.77";
		c.not_announced = true;
		seen = run(&c);
		if (seen.address_faults)
			ok = case_fault(&c, &seen, "the show asks for an address");
		c.word = WORD_NONE;
		c.address = NULL;
		c.not_announced = false;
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
	struct policy_builder *builder;
	void *value;

	setvbuf(stdout, NULL, _IOLBF, 0);
	qobj_init();
	cmd_init(1);
	bgp_attr_init();
	bgp_labels_init();
	master = event_master_create(NULL);
	bgp_master_init(master, BGP_SOCKET_SNDBUF_SIZE, list_new());
	for (size_t i = 0; i < array_size(words); i++) {
		if (!words[i].action)
			continue;
		value = !words[i].value ? NULL
			: words[i].action == &bgp_policy_set_next_hop
				? policy_word_next_hop(words[i].value)
				: policy_word_address(words[i].value);
		builder = policy_builder_new();
		policy_builder_entry(builder, "10", POLICY_ACCEPT);
		assert(policy_builder_action(builder, words[i].action, value));
		policy_config_statement_set(policy_config_define(POLICY_STATEMENT, policy_of(i)),
					    policy_builder_finish(builder), NULL);
	}
	policy_config_settle();

	check("a label goes with the next hop of the router that gave it out", labeled());
	check("a route without a label gets none beside a foreign next hop", unlabeled());
	check("a VPN route of another router goes out with its own next hop or not at all", vpn());
	check("the next hop of an EVPN route stays the end of its tunnel", evpn());
	check("an address that comes or goes asks for the routes beside it alone", addresses());
	check("a show has no effect on what is announced and warned about", shows());
	return failures;
}
