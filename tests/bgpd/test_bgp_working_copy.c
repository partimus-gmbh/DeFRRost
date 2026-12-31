// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The attribute that a policy writes into (bgp_attr_working_copy()) against
 * the one it was made of.
 *
 * An attribute names parts. An interned part is shared by its count, a part
 * with the count zero belongs to the one attribute that names it, and the
 * actions free such a part where they put another in its place. So a copy
 * names the interned parts of its original and has its own of each private
 * one.
 *
 * Every action of bgpd runs over a copy of a full attribute, for a route of each
 * kind that an action asks for. Then the policy accepts, a later entry or the
 * next policy of the chain rejects, or the policy with the action is one that
 * another one asks, whose changes go with its reject. Behind both ends of the
 * copy the original is the same octet by octet, each interned part has the count
 * from before, and nothing is left in memory.
 *
 * Every case runs in a process of its own: one that reads freed memory is
 * ended by AddressSanitizer and fails, and the others still run.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <sys/wait.h>

#include "command.h"
#include "defaults_yang.h"
#include "jhash.h"
#include "policy_chain.h"
#include "prefix.h"
#include "printfrr.h"
#include "privs.h"
#include "qobj.h"
#include "sockunion.h"
#include "vty.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_attr_evpn.h"
#include "bgpd/bgp_attr_srv6.h"
#include "bgpd/bgp_community.h"
#include "bgpd/bgp_dpath_wire.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_encap_tlv.h"
#include "bgpd/bgp_encap_types.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_lcommunity.h"
#include "bgpd/bgp_ls_nlri.h"
#include "bgpd/bgp_memory.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_nhc.h"
#include "bgpd/bgp_policy_object.h"
#include "bgpd/bgp_policy_render.h"
#include "bgpd/bgp_rd.h"
#include "bgpd/bgp_route.h"

#include "tests/lib/policy_render_test.h"
#include "tests/helpers/c/fork_alone.h"

/* need these to link in libbgp */
struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

static struct bgp *bgp;
static struct peer *peer;
/* an entry of the table of each family, which the actions on the next hop ask */
static struct bgp_dest *entries[AFI_MAX];
static bool case_failed;

/* The parts of an attribute that have a count of their own. */
enum part {
	PART_ASPATH,
	PART_COMMUNITY,
	PART_LCOMMUNITY,
	PART_ECOMMUNITY,
	PART_IPV6_ECOMMUNITY,
	PART_CLUSTER,
	PART_TRANSIT,
	PART_ENCAP,
	PART_NHC,
	PART_OVERLAY,
	PART_LS,
	PART_SRV6_VPN,
	PART_SRV6_L2,
	PART_SRV6_L3,
	PART_AIGP,
	PART_DPATH,
	PARTS,
};

static const char *const part_names[PARTS] = {
	[PART_ASPATH] = "AS path",
	[PART_COMMUNITY] = "communities",
	[PART_LCOMMUNITY] = "large communities",
	[PART_ECOMMUNITY] = "extended communities",
	[PART_IPV6_ECOMMUNITY] = "IPv6 extended communities",
	[PART_CLUSTER] = "cluster list",
	[PART_TRANSIT] = "unknown attributes",
	[PART_ENCAP] = "encapsulation TLVs",
	[PART_NHC] = "next hop characteristics",
	[PART_OVERLAY] = "EVPN overlay index",
	[PART_LS] = "link-state attribute",
	[PART_SRV6_VPN] = "SRv6 VPN SID",
	[PART_SRV6_L2] = "SRv6 L2 service",
	[PART_SRV6_L3] = "SRv6 L3 service",
	[PART_AIGP] = "AIGP TLVs",
	[PART_DPATH] = "D-PATH",
};

/* A part: where it is, its count, and a sum over all that it owns. */
struct part_view {
	const void *at;
	unsigned long refcnt;
	uint32_t sum;
};

/* An attribute: its own octets, those of the wrapper, and its parts. */
struct view {
	struct attr attr;
	struct attr_extra extra;
	struct part_view parts[PARTS];
};

#define SEE(member, part_at, contents)                                                            \
	do {                                                                                      \
		if (part_at) {                                                                    \
			uint32_t sum = 0;                                                         \
			contents;                                                                 \
			view->parts[member] = (struct part_view){ (part_at), (part_at)->refcnt,   \
								  sum };                          \
		}                                                                                 \
	} while (0)
#define ADD(octets, len) (sum = jhash((octets), (len), sum + 1))

static void see(struct view *view, const struct attr *attr)
{
	const struct bgp_attr_srv6_service *l2 = bgp_attr_get_srv6_l2service(attr);
	const struct bgp_attr_srv6_service *l3 = bgp_attr_get_srv6_l3service(attr);
	const struct bgp_attr_srv6_vpn *vpn = bgp_attr_get_srv6_vpn(attr);
	const struct bgp_route_evpn *overlay = bgp_attr_get_evpn_overlay(attr);
	const struct ecommunity *ecom6 = bgp_attr_get_ipv6_ecommunity(attr);
	const struct bgp_aigp_tlvs *aigp = bgp_attr_get_aigp_tlvs(attr);
	const struct lcommunity *lcom = bgp_attr_get_lcommunity(attr);
	const struct ecommunity *ecom = bgp_attr_get_ecommunity(attr);
	const struct cluster_list *cluster = bgp_attr_get_cluster(attr);
	const struct community *com = bgp_attr_get_community(attr);
	const struct transit *transit = bgp_attr_get_transit(attr);
	const struct bgp_ls_attr *ls = bgp_attr_get_ls_attr(attr);
	const struct bgp_attr_encap_subtlv *tlv;
	const struct bgp_dpath_wire *dpath = bgp_attr_get_dpath(attr);
	const struct bgp_nhc *nhc = bgp_attr_get_nhc(attr);
	const struct bgp_nhc_tlv *nhc_tlv;

	memset(view, 0, sizeof(*view));
	memcpy(&view->attr, attr, sizeof(*attr));
	if (attr->extra)
		memcpy(&view->extra, attr->extra, sizeof(view->extra));

	SEE(PART_ASPATH, attr->aspath,
	    ADD(aspath_print(attr->aspath), strlen(aspath_print(attr->aspath))));
	SEE(PART_COMMUNITY, com, ADD(com->val, com->size * COMMUNITY_SIZE));
	SEE(PART_LCOMMUNITY, lcom, ADD(lcom->val, lcom->size * LCOMMUNITY_SIZE));
	SEE(PART_ECOMMUNITY, ecom, ADD(ecom->val, ecom->size * ecom->unit_size));
	SEE(PART_IPV6_ECOMMUNITY, ecom6, ADD(ecom6->val, ecom6->size * ecom6->unit_size));
	SEE(PART_CLUSTER, cluster, ADD(cluster->list, cluster->length));
	SEE(PART_TRANSIT, transit, ADD(transit->val, transit->length));
	SEE(PART_ENCAP, attr->encap_subtlvs, {
		for (tlv = attr->encap_subtlvs; tlv; tlv = tlv->next)
			ADD(tlv->value, tlv->length);
	});
	SEE(PART_NHC, nhc, {
		for (nhc_tlv = nhc->tlvs; nhc_tlv; nhc_tlv = nhc_tlv->next)
			ADD(nhc_tlv->value, nhc_tlv->length);
	});
	SEE(PART_OVERLAY, overlay, ADD(&overlay->gw_ip, sizeof(overlay->gw_ip)));
	SEE(PART_LS, ls, ADD(ls->node_name, strlen(ls->node_name)));
	SEE(PART_SRV6_VPN, vpn, ADD(&vpn->sid, sizeof(vpn->sid)));
	SEE(PART_SRV6_L2, l2, ADD(&l2->sid, sizeof(l2->sid)));
	SEE(PART_SRV6_L3, l3, ADD(&l3->sid, sizeof(l3->sid)));
	SEE(PART_AIGP, aigp, ADD(aigp->metric, aigp->count * sizeof(aigp->metric[0])));
	SEE(PART_DPATH, dpath, ADD(dpath->octets, dpath->size));
}

/* The first thing that differs between two looks at one attribute, NULL for none. */
static const char *differs(const struct view *was, const struct view *now)
{
	unsigned int i;

	for (i = 0; i < PARTS; i++)
		if (memcmp(&was->parts[i], &now->parts[i], sizeof(was->parts[i])))
			return part_names[i];
	if (memcmp(&was->attr, &now->attr, sizeof(was->attr)))
		return "octets of the attribute";
	if (memcmp(&was->extra, &now->extra, sizeof(was->extra)))
		return "octets of its extra part";
	return NULL;
}

/* An attribute with all parts, each its own. */
static void full_attr(struct attr *attr)
{
	static const uint8_t transit[] = { 0xe0, 99, 2, 1, 2 };
	static const uint8_t ecom6[IPV6_ECOMMUNITY_SIZE] = { 0x00, 0x02, 0x20, 0x01, 0x0d, 0xb8 };
	/* two segments of one domain */
	static const uint8_t dpath[] = { 1, 0, 0, 0xfd, 0xe8, 0, 101, 70,
					 1, 0, 0, 0xfd, 0xe8, 0, 102, 0 };
	struct bgp_encap_type_vxlan vxlan = { .vnid = 100 };
	struct bgp_attr_srv6_service *service;
	struct bgp_attr_srv6_vpn *vpn;
	struct bgp_route_evpn *overlay;
	struct cluster_list *cluster;
	struct bgp_ls_attr *ls;
	struct ecommunity *ecom;
	struct transit *unknown;
	struct bgp_nhc *nhc;

	memset(attr, 0, sizeof(*attr));
	bgp_attr_set(attr, BGP_ATTR_ORIGIN);
	attr->aspath = aspath_str2aspath("65001 65002", ASNOTATION_PLAIN);
	bgp_attr_set(attr, BGP_ATTR_AS_PATH);
	assert(inet_pton(AF_INET, "192.0.2.61", &attr->nexthop) == 1);
	bgp_attr_set(attr, BGP_ATTR_NEXT_HOP);
	bgp_attr_set_med(attr, 100);
	attr->local_pref = 100;
	bgp_attr_set(attr, BGP_ATTR_LOCAL_PREF);
	attr->label_index = BGP_INVALID_LABEL_INDEX;
	attr->label = MPLS_INVALID_LABEL;
	attr->mp_nexthop_len = BGP_ATTR_NHLEN_IPV6_GLOBAL;
	attr->encap_tunneltype = BGP_ENCAP_TYPE_VXLAN;

	bgp_attr_set_community(attr, community_str2com("65001:1 65001:7"));
	bgp_attr_set_lcommunity(attr, lcommunity_str2com("1:2:3 4:5:6"));
	bgp_attr_set_ecommunity(attr, ecommunity_str2com("rt 65001:9 soo 65001:8", 0, 1));
	ecom = ecommunity_new();
	ecom->unit_size = IPV6_ECOMMUNITY_SIZE;
	ecom->size = 1;
	ecom->val = XMALLOC(MTYPE_ECOMMUNITY_VAL, IPV6_ECOMMUNITY_SIZE);
	memcpy(ecom->val, ecom6, sizeof(ecom6));
	bgp_attr_set_ipv6_ecommunity(attr, ecom);

	cluster = XCALLOC(MTYPE_CLUSTER, sizeof(*cluster));
	cluster->length = sizeof(struct in_addr);
	cluster->list = XCALLOC(MTYPE_CLUSTER_VAL, cluster->length);
	cluster->list[0].s_addr = htonl(0xc0000207);
	bgp_attr_set_cluster(attr, cluster);

	unknown = XCALLOC(MTYPE_TRANSIT, sizeof(*unknown));
	unknown->length = sizeof(transit);
	unknown->val = XMALLOC(MTYPE_TRANSIT_VAL, sizeof(transit));
	memcpy(unknown->val, transit, sizeof(transit));
	bgp_attr_set_transit(attr, unknown);

	bgp_encap_type_vxlan_to_tlv(&vxlan, attr);

	nhc = XCALLOC(MTYPE_BGP_NHC, sizeof(*nhc));
	bgp_nhc_tlv_add(nhc, bgp_nhc_tlv_new(BGP_ATTR_NHC_TLV_BGPID, 4, "\300\0\2\1"));
	bgp_nhc_tlv_add(nhc, bgp_nhc_tlv_new(BGP_ATTR_NHC_TLV_NNHN, 8, "\300\0\2\1\300\0\2\2"));
	bgp_attr_set_nhc(attr, nhc);

	overlay = XCALLOC(MTYPE_BGP_EVPN_OVERLAY, sizeof(*overlay));
	overlay->type = OVERLAY_INDEX_GATEWAY_IP;
	assert(str2ipaddr("192.0.2.77", &overlay->gw_ip) == 0);
	bgp_attr_set_evpn_overlay(attr, overlay);

	ls = bgp_ls_attr_alloc();
	ls->node_name = XSTRDUP(MTYPE_BGP_LS_ATTR, "leaf");
	bgp_attr_set_ls_attr(attr, ls);

	vpn = XCALLOC(MTYPE_BGP_SRV6_VPN, sizeof(*vpn));
	assert(inet_pton(AF_INET6, "2001:db8:1::", &vpn->sid) == 1);
	bgp_attr_set_srv6_vpn(attr, vpn);
	service = XCALLOC(MTYPE_BGP_SRV6_SERVICE, sizeof(*service));
	assert(inet_pton(AF_INET6, "2001:db8:2::", &service->sid) == 1);
	bgp_attr_set_srv6_l2service(attr, service);
	service = XCALLOC(MTYPE_BGP_SRV6_SERVICE, sizeof(*service));
	assert(inet_pton(AF_INET6, "2001:db8:3::", &service->sid) == 1);
	bgp_attr_set_srv6_l3service(attr, service);

	bgp_attr_set_aigp_metric(attr, 77);
	bgp_attr_set_dpath(attr, bgp_dpath_wire_read(dpath, sizeof(dpath)));
}

/* How the walk goes on behind the entry with the action. */
enum end {
	END_ACCEPT,
	/* the next entry rejects */
	END_LATER_REJECT,
	/* the next policy of the chain rejects */
	END_CHAIN_REJECT,
	/* another policy asks this one, whose next entry rejects, and accepts */
	END_ASKED_REJECT,
	ENDS,
};

static const char *const end_names[ENDS] = {
	[END_ACCEPT] = "an accept",
	[END_LATER_REJECT] = "a reject of a later entry",
	[END_CHAIN_REJECT] = "a reject of the next policy",
	[END_ASKED_REJECT] = "a reject of a policy that is asked",
};

/* What the copy is made of. */
enum original {
	/* an attribute in the making, whose parts are its own */
	ORIGINAL_PRIVATE,
	/* one received: it names interned parts, and is not interned itself */
	ORIGINAL_NAMES_INTERNED,
	/* the attribute of a path */
	ORIGINAL_INTERNED,
	ORIGINALS,
};

static const char *const original_names[ORIGINALS] = {
	[ORIGINAL_PRIVATE] = "with parts of its own",
	[ORIGINAL_NAMES_INTERNED] = "that names interned parts",
	[ORIGINAL_INTERNED] = "that is interned",
};

struct owner {
	struct attr made;
	struct attr *stored;
	const struct attr *original;
};

static void owner_make(struct owner *owner, enum original kind)
{
	struct bgp_ls_attr *ls;

	*owner = (struct owner){ .original = &owner->made };
	full_attr(&owner->made);
	if (kind == ORIGINAL_PRIVATE)
		return;
	/* the only part that is not taken over but copied where it is interned */
	ls = bgp_attr_get_ls_attr(&owner->made);
	owner->stored = bgp_attr_intern(&owner->made);
	bgp_ls_attr_free(ls);
	if (kind == ORIGINAL_NAMES_INTERNED)
		bgp_attr_dup_into(&owner->made, owner->stored);
	else
		owner->original = owner->stored;
}

static void owner_end(struct owner *owner, enum original kind)
{
	if (owner->original == &owner->made)
		bgp_attr_flush(&owner->made);
	if (kind != ORIGINAL_PRIVATE)
		bgp_attr_unintern(&owner->stored);
}

/* All that an attribute and its parts are made of. */
static size_t memory_held(void)
{
	struct memtype *types[] = {
		MTYPE_ATTR,	      MTYPE_ATTR_EXTRA,	     MTYPE_AS_PATH,
		MTYPE_COMMUNITY,      MTYPE_COMMUNITY_VAL,   MTYPE_LCOMMUNITY,
		MTYPE_LCOMMUNITY_VAL, MTYPE_ECOMMUNITY,	     MTYPE_ECOMMUNITY_VAL,
		MTYPE_CLUSTER,	      MTYPE_CLUSTER_VAL,     MTYPE_TRANSIT,
		MTYPE_TRANSIT_VAL,    MTYPE_ENCAP_TLV,	     MTYPE_BGP_NHC,
		MTYPE_BGP_NHC_TLV,    MTYPE_BGP_NHC_TLV_VAL, MTYPE_BGP_EVPN_OVERLAY,
		MTYPE_BGP_LS_ATTR,    MTYPE_BGP_SRV6_VPN,    MTYPE_BGP_SRV6_SERVICE,
		MTYPE_BGP_AIGP_TLVS,  MTYPE_BGP_ROUTE_EXTRA, MTYPE_BGP_ROUTE_EXTRA_EVPN,
		MTYPE_BGP_DPATH,
	};
	size_t held = 0;
	unsigned int i;

	for (i = 0; i < array_size(types); i++)
		held += types[i]->n_alloc;
	return held;
}

/*
 * A value for every action, one that changes full_attr(): its path below action,
 * and what stands there.
 */
static const struct sample {
	const char *path;
	const char *value;
} samples[] = {
	{ "aggregator", "{\"as-number\":65003,\"address\":\"192.0.2.7\"}" },
	{ "aigp-metric/add", "\"6\"" },
	{ "aigp-metric/remove", "[null]" },
	{ "aigp-metric/set", "\"55\"" },
	{ "allow-own-as", "{\"occurrences\":2}" },
	{ "as-path/exclude", "{\"as-number\":[65002]}" },
	{ "as-path/prepend", "{\"as-number\":65010}" },
	{ "as-path/replace", "{\"as-number\":65002,\"with\":65011}" },
	{ "atomic-aggregate", "[null]" },
	{ "color", "100" },
	{ "community/add", "{\"community\":[{\"global-admin\":65001,\"local-admin\":3}]}" },
	{ "community/remove", "{\"list\":\"FIRST\"}" },
	{ "community/set", "{\"list\":\"OTHER\"}" },
	{ "distance", "30" },
	{ "evpn/gateway-ip", "\"192.0.2.8\"" },
	{ "evpn/l2vni", "2001" },
	{ "evpn/l3vni", "2002" },
	{ "evpn/router-mac", "\"02:00:00:00:00:01\"" },
	{ "evpn/rt2-mpls-label1", "2003" },
	{ "evpn/rt2-mpls-label2", "2004" },
	{ "evpn/rt5-mpls-label", "2005" },
	{ "extended-community/add",
	  "{\"route-target\":{\"as2\":[{\"global-admin\":65001,\"local-admin\":4}]}}" },
	{ "extended-community/link-bandwidth", "{\"type\":\"value\",\"bandwidth\":100}" },
	{ "extended-community/remove", "{\"all\":[null]}" },
	{ "extended-community/set", "{\"color\":[70]}" },
	{ "l3vpn-encapsulation", "\"gre\"" },
	{ "label-index", "3" },
	{ "large-community/add",
	  "{\"large-community\":[{\"global-admin\":7,\"local-data-1\":8,\"local-data-2\":9}]}" },
	{ "large-community/remove", "{\"list\":\"LARGE\"}" },
	{ "large-community/set",
	  "{\"large-community\":[{\"global-admin\":7,\"local-data-1\":8,\"local-data-2\":9}]}" },
	{ "local-preference/add", "20" },
	{ "local-preference/set", "21" },
	{ "local-preference/subtract", "22" },
	{ "metric/add", "11" },
	{ "metric/set", "12" },
	{ "metric/subtract", "1" },
	{ "next-hop", "{\"ipv4-address\":\"192.0.2.1\",\"ipv6-global\":\"2001:db8::5\"}" },
	{ "next-hop/override-keep-label", "\"192.0.2.40\"" },
	{ "next-hop/peer-address", "[null]" },
	{ "next-hop/self", "[null]" },
	{ "next-hop/unchanged", "[null]" },
	{ "origin", "\"incomplete\"" },
	{ "originator-id", "\"192.0.2.6\"" },
	{ "table", "50" },
	{ "tag", "9" },
	{ "vpn-export-next-hop", "\"192.0.2.5\"" },
	{ "weight", "40" },
};

/* The entry NAME with the action of the sample. */
static char *entry_add(char *json, const char *name, const char *type, const struct sample *sample)
{
	const char *slash = strchr(sample->path, '/');

	darr_in_strcatf(json, "{\"name\":\"%s\",\"action\":{\"type\":\"%s\",", name, type);
	if (slash)
		darr_in_strcatf(json, "\"%.*s\":{\"%s\":%s}}}", (int)(slash - sample->path),
				sample->path, slash + 1, sample->value);
	else
		darr_in_strcatf(json, "\"%s\":%s}}", sample->path, sample->value);
	return json;
}

/*
 * The policies of each sample, by its number: ACCEPT, LATER that rejects behind
 * it, NEXT that leaves the route to the next policy, ASKS that asks LATER.
 */
static void policies_commit(void)
{
	struct lyd_node *tree;
	char *json = NULL;
	unsigned int i;

	darr_in_strcat(json,
		       "{\"frr-policy:policy\":{\"community-list\":["
		       "{\"name\":\"FIRST\",\"community\":[{\"global-admin\":65001,\"local-admin\":1}]},"
		       "{\"name\":\"OTHER\",\"community\":[{\"global-admin\":65001,\"local-admin\":99}]}],"
		       "\"large-community-list\":[{\"name\":\"LARGE\",\"large-community\":["
		       "{\"global-admin\":1,\"local-data-1\":2,\"local-data-2\":3}]}],"
		       "\"policy-statement\":[{\"name\":\"REJECT\","
		       "\"default-action\":{\"type\":\"reject\"}}");
	for (i = 0; i < array_size(samples); i++) {
		darr_in_strcatf(json, ",{\"name\":\"ACCEPT%u\",\"entry\":[", i);
		json = entry_add(json, "10", "accept", &samples[i]);
		darr_in_strcatf(json, "]},{\"name\":\"LATER%u\",\"entry\":[", i);
		json = entry_add(json, "10", "next-entry", &samples[i]);
		darr_in_strcatf(json,
				",{\"name\":\"20\",\"action\":{\"type\":\"reject\"}}"
				"]},{\"name\":\"NEXT%u\",\"entry\":[",
				i);
		json = entry_add(json, "10", "next-policy", &samples[i]);
		darr_in_strcatf(json,
				"]},{\"name\":\"ASKS%u\",\"entry\":["
				"{\"name\":\"10\",\"from\":{\"policy\":\"LATER%u\"},"
				"\"action\":{\"type\":\"reject\"}},"
				"{\"name\":\"20\",\"action\":{\"type\":\"accept\"}}]}",
				i, i);
	}
	darr_in_strcat(json, "]}}");
	if (lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON, LYD_PARSE_STRICT,
			       LYD_VALIDATE_NO_STATE, &tree) != LY_SUCCESS) {
		printf("%s\n", ly_errmsg(ly_native_ctx));
		exit(1);
	}
	assert(render_commit(tree));
	lyd_free_all(tree);
	darr_free(json);
}

static struct policy_chain *chain_of(unsigned int sample, enum end end)
{
	static const char *const names[ENDS] = {
		[END_ACCEPT] = "ACCEPT",
		[END_LATER_REJECT] = "LATER",
		[END_CHAIN_REJECT] = "NEXT",
		[END_ASKED_REJECT] = "ASKS",
	};
	char name[32];
	const char *const chain[] = { name, "REJECT" };

	snprintfrr(name, sizeof(name), "%s%u", names[end], sample);
	return policy_chain_hold_names(POLICY_STATEMENT, chain, end == END_CHAIN_REJECT ? 2 : 1);
}

static bool has_sample(const char *path)
{
	unsigned int i;

	for (i = 0; i < array_size(samples); i++)
		if (strmatch(samples[i].path, path))
			return true;
	return false;
}

static const char *const prefixes[] = { "10.1.0.0/24", "2001:db8:9::/64", "RT2", "RT5-4", "RT5-6" };

static void prefix_of(struct prefix *p, const char *text)
{
	struct prefix_evpn *evp = (struct prefix_evpn *)p;

	memset(p, 0, sizeof(*p));
	if (strncmp(text, "RT", 2)) {
		assert(str2prefix(text, p));
		return;
	}
	evp->family = AF_EVPN;
	evp->prefixlen = EVPN_ROUTE_PREFIXLEN;
	if (!strcmp(text, "RT2")) {
		evp->prefix.route_type = BGP_EVPN_MAC_IP_ROUTE;
		assert(str2ipaddr("10.1.0.1", &evp->prefix.macip_addr.ip) == 0);
		return;
	}
	evp->prefix.route_type = BGP_EVPN_IP_PREFIX_ROUTE;
	evp->prefix.prefix_addr.ip_prefix_length = 24;
	assert(str2ipaddr(strcmp(text, "RT5-4") ? "2001:db8:9::" : "10.1.0.0",
			  &evp->prefix.prefix_addr.ip) == 0);
}

/*
 * One walk of the chain over a copy, and the end that the answer asks for.
 * Whether the copy had something else than the original behind the walk.
 */
static bool walk(const struct policy_chain *chain, const char *path_name, enum end end,
		 const char *text, const struct attr *original, struct attr *taken)
{
	struct bgp_path_info_extra extra = {};
	struct bgp_path_info path = {};
	struct bgp_labels labels = { .num_labels = 2 };
	struct bgp_policy_object asked;
	struct policy_route route = {
		.match = &asked,
		.set = &asked,
		.ops = &bgp_policy_route_ops,
	};
	struct view before, behind;
	struct prefix p;
	bool changed, accepted;

	prefix_of(&p, text);
	vni2label(20, &labels.label[0]);
	vni2label(10, &labels.label[1]);
	if (!strncmp(text, "RT5", 3))
		labels.num_labels = 1;
	extra.labels = &labels;
	path.extra = &extra;
	path.net = entries[p.family == AF_INET	  ? AFI_IP
			   : p.family == AF_INET6 ? AFI_IP6
						  : AFI_L2VPN];
	path.peer = peer;
	path.type = ZEBRA_ROUTE_BGP;
	route.family = p.family == AF_INET    ? POLICY_FAMILY_IPV4_UNICAST
		       : p.family == AF_INET6 ? POLICY_FAMILY_IPV6_UNICAST
					      : POLICY_FAMILY_EVPN;
	route.prefix = &p;

	bgp_policy_object_make(&asked, path.net, &path, peer, NULL, original);
	asked.sent_to = peer;
	see(&before, &asked.attr);
	accepted = policy_chain_apply(chain, &route, NULL);
	see(&behind, &asked.attr);
	/* the color and what is allowed stand beside the attribute */
	changed = differs(&before, &behind) || asked.extra.srte_color || asked.own_as_grant;

	if (accepted != (end == END_ACCEPT || end == END_ASKED_REJECT)) {
		printf("  %s, %s: the answer is %d\n", path_name, end_names[end], accepted);
		case_failed = true;
	}
	if (accepted)
		bgp_policy_object_take(&asked, taken);
	else
		bgp_policy_object_drop(&asked);
	return changed;
}

/* Every action and route of one end over one kind of original. */
static void walks(enum original kind, enum end end)
{
	struct view was, now;
	struct policy_chain *chain;
	struct owner owner;
	struct attr taken;
	const char *what;
	unsigned int i, k;
	bool changed;
	size_t held;

	for (i = 0; i < array_size(samples); i++) {
		changed = false;
		chain = chain_of(i, end);
		for (k = 0; k < array_size(prefixes); k++) {
			held = memory_held();
			owner_make(&owner, kind);
			see(&was, owner.original);

			/* the caller's attribute has parts too, which end with a take */
			full_attr(&taken);
			changed |= walk(chain, samples[i].path, end, prefixes[k], owner.original,
					&taken);
			bgp_attr_working_copy_drop(&taken);

			see(&now, owner.original);
			what = differs(&was, &now);
			owner_end(&owner, kind);
			if (what) {
				printf("  %s of %s, %s: the %s of the original changed\n",
				       samples[i].path, prefixes[k], end_names[end], what);
				case_failed = true;
			}
			if (memory_held() != held) {
				printf("  %s of %s, %s: %zd pieces of memory left\n",
				       samples[i].path, prefixes[k], end_names[end],
				       (ssize_t)(memory_held() - held));
				case_failed = true;
			}
		}
		policy_chain_release(chain);
		if (changed == (end == END_ASKED_REJECT)) {
			printf(changed ? "  %s is kept of a policy that rejected\n"
				       : "  %s changed no route: a sample that shows nothing\n",
			       samples[i].path);
			case_failed = true;
		}
	}
}

/* Which parts a copy names, before any policy runs. */
static void parts_named(enum original kind, enum end end)
{
	struct view original, copied;
	struct owner owner;
	struct attr copy;
	unsigned int i;

	owner_make(&owner, kind);
	see(&original, owner.original);
	bgp_attr_working_copy(&copy, owner.original);
	see(&copied, &copy);
	for (i = 0; i < PARTS; i++) {
		assert(original.parts[i].at);
		if ((original.parts[i].at == copied.parts[i].at) != (kind != ORIGINAL_PRIVATE)) {
			printf("  the copy %s the %s of its original\n",
			       kind == ORIGINAL_PRIVATE ? "names" : "does not name", part_names[i]);
			case_failed = true;
		}
		if (original.parts[i].sum != copied.parts[i].sum) {
			printf("  the %s of the copy are not those of its original\n",
			       part_names[i]);
			case_failed = true;
		}
	}
	if (copy.extra == owner.original->extra) {
		printf("  the copy has the extra part of its original\n");
		case_failed = true;
	}
}

/* An action without a sample is one that nobody asked. */
static void samples_complete(enum original kind, enum end end)
{
	const struct policy_render_row *row;

	for (row = bgp_policy_daemon.rows; row->condition || row->action; row++) {
		if (!row->action || has_sample(row->action->name))
			continue;
		printf("  no sample of %s\n", row->action->name);
		case_failed = true;
	}
}

static int run(void (*func)(enum original kind, enum end end), enum original kind, enum end end,
	       const char *name)
{
	int status = 0;
	bool ok;
	pid_t pid;

	fflush(stdout);
	pid = fork_alone();
	assert(pid >= 0);
	if (!pid) {
		func(kind, end);
		fflush(stdout);
		_exit(case_failed);
	}
	assert(waitpid(pid, &status, 0) == pid);
	ok = WIFEXITED(status) && !WEXITSTATUS(status);
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	return !ok;
}

/* The defaults that bgpd registers name leaves of it. */
static const struct frr_yang_module_info bgp_schema = {
	.name = "frr-bgp",
	.ignore_cfg_cbs = true,
	.nodes = { { .xpath = NULL } },
};

int main(void)
{
	static struct peer_connection connection;
	static struct peer conf;
	union sockunion remote;
	char host[] = "neighbor";
	enum end end;
	enum original kind;
	as_t asn = 65000;
	char name[128];
	struct prefix_rd prd = { .family = AF_UNSPEC, .prefixlen = 64 };
	struct prefix p;
	int failed = 0;

	qobj_init();
	master = event_master_create("test bgp working copy");
	render_begin(master, &bgp_policy_daemon, &bgp_schema);
	assert(!frr_profile_load(NULL, NULL));
	bgp_master_init(master, BGP_SOCKET_SNDBUF_SIZE, list_new());
	vrf_init(NULL, NULL, NULL, NULL);
	bgp_option_set(BGP_OPT_NO_LISTEN);
	bgp_attr_init();
	assert(bgp_get(&bgp, &asn, NULL, BGP_INSTANCE_TYPE_DEFAULT, NULL, ASNOTATION_PLAIN) >= 0);

	policies_commit();

	assert(str2sockunion("2001:db8::61", &remote) == 0);
	peer = &conf;
	peer->bgp = bgp;
	peer->connection = &connection;
	connection.peer = peer;
	connection.su_remote = &remote;
	peer->as = 65001;
	peer->local_as = 65000;
	peer->sort = BGP_PEER_EBGP;
	peer->host = host;

	prefix_of(&p, "10.1.0.0/24");
	entries[AFI_IP] = bgp_node_get(bgp->rib[AFI_IP][SAFI_UNICAST], &p);
	prefix_of(&p, "2001:db8:9::/64");
	entries[AFI_IP6] = bgp_node_get(bgp->rib[AFI_IP6][SAFI_UNICAST], &p);
	prefix_of(&p, "RT2");
	assert(str2prefix_rd("192.0.2.1:1", &prd));
	entries[AFI_L2VPN] = bgp_afi_node_get(bgp->rib[AFI_L2VPN][SAFI_EVPN], AFI_L2VPN, SAFI_EVPN,
					      &p, &prd);

	failed += run(samples_complete, 0, 0, "every action of bgpd has a sample");
	for (kind = 0; kind < ORIGINALS; kind++) {
		snprintfrr(name, sizeof(name), "the parts that a copy of an attribute %s names",
			   original_names[kind]);
		failed += run(parts_named, kind, 0, name);
		for (end = 0; end < ENDS; end++) {
			snprintfrr(name, sizeof(name), "every action over an attribute %s, %s",
				   original_names[kind], end_names[end]);
			failed += run(walks, kind, end, name);
		}
	}

	printf("failures: %d\n", failed);
	return failed;
}
