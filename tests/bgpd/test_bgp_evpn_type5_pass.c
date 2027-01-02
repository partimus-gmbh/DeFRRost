// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The IP prefix routes of the tenants, on real tables: a model bgpd
 * (test_bgp_model_process.h) with vrf default 65001, which has the EVPN
 * instance, a second underlay OTHER that can take it over, and the tenants RED
 * (L3VNI 4000) and BLUE (L3VNI 4001), which imports RED's routes. RED has two
 * external neighbors. Every event acts on both address families.
 *
 * The promise, after each event once the queues have run, in either mode:
 * - each path of a tenant's unicast tables has the route that a second
 *   question, written here from what the case did, says is due: one or none,
 *   under the RD the tenant has now, with its VNI, the metric and the gateway
 *   that are due, in the table of the instance that has the role. So have a
 *   prefix of zebra and default-originate, and no other route is there;
 * - the audit of the copies finds nothing (bgp_copy_audit());
 * - a rebuild, all routes removed and all made again, gives the same routes
 *   with the same attributes, labels and path ids.
 * Before the queues have run, and in a hold, the audit alone, which leaves
 * out what a selection that waits will decide.
 *
 * With domain ids of D-PATH BLUE's copy of a route of RED says that it was in RED, a
 * route that was there before does not leave RED again, and BLUE announces of
 * these copies only the one it uses, and none that was in BLUE before.
 *
 * Every event and then every event: with the queues run in between, without,
 * and both in one hold; from a start whose selections have run, and from one
 * where a graceful restart defers those of RED's neighbors. Then cases that
 * take more than two events, with what is due after each step, and random
 * sequences.
 */

#include <zebra.h>

#include "command.h"
#include "darr.h"
#include "frrevent.h"
#include "linklist.h"
#include "printfrr.h"
#include "vrf.h"
#include "workqueue.h"
#include "zapi_evpn.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_af_cfg.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_attr_evpn.h"
#include "bgpd/bgp_commit_hold.h"
#include "bgpd/bgp_copy.h"
#include "bgpd/bgp_damp.h"
#include "bgpd/bgp_dpath_path.h"
#include "bgpd/bgp_dpath_wire.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_attach.h"
#include "bgpd/bgp_evpn_cfg.h"
#include "bgpd/bgp_evpn_hold.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_model_evpn.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_rd.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_vpn_cfg.h"
#include "bgpd/bgp_zebra.h"

#include "tests/bgpd/test_bgp_evpn_type5_pass.h"
#include "tests/bgpd/test_bgp_model_evpn_zebra.h"
#include "tests/bgpd/test_bgp_model_process.h"
#include "tests/bgpd/test_bgp_policies.h"

#define RED_ID	   10
#define BLUE_ID	   20
#define OTHER_ID   30
#define RED_L3VNI  4000
#define RED_VNI	   100
#define BLUE_L3VNI 4001
#define N_FAMILIES 2

/* the prefixes: one that every event of a path is about, one beside it */
enum prefix_name { P_ONE, P_BESIDE, P_SUMMARY, P_ZEBRA, P_DEFAULT, P_EVPN, P_VPN, N_PREFIXES };
static const char *const prefixes[N_PREFIXES][N_FAMILIES] = {
	[P_ONE] = { "10.1.1.0/24", "2001:db8:1:1::/64" },
	[P_BESIDE] = { "10.1.2.0/24", "2001:db8:1:2::/64" },
	[P_SUMMARY] = { "10.1.0.0/16", "2001:db8:1::/48" },
	[P_ZEBRA] = { "10.9.9.0/24", "2001:db8:9:9::/64" },
	[P_DEFAULT] = { "0.0.0.0/0", "::/0" },
	[P_EVPN] = { "10.5.5.0/24", "2001:db8:5:5::/64" },
	[P_VPN] = { "10.7.7.0/24", "2001:db8:7:7::/64" },
};
static const afi_t afis[N_FAMILIES] = { AFI_IP, AFI_IP6 };

enum mode { M_OFF, M_BEST, M_GATEWAY };
static const char *const
	mode_names[] = { [M_OFF] = "off", [M_BEST] = "best path", [M_GATEWAY] = "gateway IP" };
enum map { MAP_NONE, MAP_METRIC, MAP_DENY, MAP_DENY_ZERO, MAP_NEXTHOP, MAP_GATEWAY };
/* what the last one sets */
static const char *const map_gateways[N_FAMILIES] = { "10.0.0.99", "2001:db8::99" };

static struct bgp *base, *other, *red, *blue;
static struct peer *first, *second, *leaf;
static int failed;
/* the attributes made for IP prefix routes: with the encapsulation of a tenant's route */
static unsigned int attrs_made;

/* What the case did, and so what is due. */
static struct {
	enum mode mode;
	enum map map;
	uint32_t map_metric;
	bool l3vni;
	/* readvertise-evpn-routes disable of BLUE, and of RED */
	bool skip, red_skip;
	bool dflt;
	bool zebra;
	bool deferred;
	bool held;
	struct prefix_rd rd;
	/* the domain ids 65000:N of RED and BLUE, 0: neither of them has one */
	uint16_t red_domain, blue_domain;
	/* the EVPN route of the leaf has passed the domain 65000:N, 0: none */
	uint16_t leaf_domain;
} now;

/* The stand-ins. */

bool __wrap_bgp_nht_peer_ask(struct peer *asking)
{
	return true;
}

struct bgp_path_nht_result __wrap_bgp_path_nht_sync(struct bgp_path_info *pi)
{
	return (struct bgp_path_nht_result){ .says = true, .valid = true };
}

bool __wrap_bgp_zebra_evpn_connected(void)
{
	return true;
}

void __wrap_bgp_zebra_evpn_replay_request(enum zapi_evpn_replay_scope scope,
					  const struct zapi_evpn_name *name, uint32_t id)
{
}

struct attr *__wrap_bgp_attr_intern(struct attr *attr)
{
	if (attr->encap_tunneltype == BGP_ENCAP_TYPE_VXLAN)
		attrs_made++;
	return __real_bgp_attr_intern(attr);
}

/* The frame. */

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* What a case stands on, not under test: without it the case says nothing. */
static void given(const char *what, bool holds)
{
	if (holds)
		return;
	printf("setup failed: %s\n", what);
	exit(2);
}

static struct prefix prefix_of(enum prefix_name name, unsigned int f)
{
	struct prefix p;

	given("a prefix", str2prefix(prefixes[name][f], &p) == 1);
	return p;
}

/* The work queue of one instance to its end: best paths, and removed paths reaped. */
static bool drain(struct bgp *bgp)
{
	struct event ev = { .arg = bgp->process_queue, .master = bm->master };
	bool ran = false;

	while (bgp->process_queue && !work_queue_empty(bgp->process_queue)) {
		event_cancel(&bgp->process_queue->event);
		work_queue_run(&ev);
		ran = true;
	}
	return ran;
}

static void drain_all(void)
{
	bool ran;

	do {
		ran = drain(red);
		ran = drain(blue) || ran;
		ran = drain(base) || ran;
		ran = drain(other) || ran;
	} while (ran);
}

/* The routes that are there. */

struct found {
	struct prefix_evpn evp;
	struct prefix_rd rd;
	uint32_t id;
	struct attr *attr;
	mpls_label_t label;
	/* NULL for a route without a path */
	const struct bgp_path_info *source;
};

static const struct bgp_path_info *source_of(const struct bgp_path_info *route)
{
	const struct bgp_path_info_extra_type5 *type5 = route->extra->evpn->type5;

	return type5->from_path && type5->link.record ? type5->link.record->source : NULL;
}

static bool route_live(const struct bgp_path_info *pi)
{
	return pi->extra && pi->extra->evpn && pi->extra->evpn->type5 &&
	       !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED);
}

/*
 * The live routes of tenant in the tables of both EVPN instances, a darr of
 * them: strays counts those in the table that has not the role.
 */
static struct found *routes_of(const struct bgp *tenant, unsigned int *strays)
{
	struct bgp *instances[] = { base, other };
	struct found *found = NULL;
	struct bgp_path_info *pi;
	struct bgp_rib_iter it;
	struct bgp_dest *dest;
	unsigned int i;

	*strays = 0;
	for (i = 0; i < array_size(instances); i++) {
		struct bgp_table *rib = instances[i]->rib[AFI_L2VPN][SAFI_EVPN];

		for (dest = bgp_rib_first(&it, rib); dest; dest = bgp_rib_next(&it))
			for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
				if (!route_live(pi) ||
				    pi->extra->evpn->publisher.number != tenant->generation)
					continue;
				*strays += instances[i] != model_evpn_instance();
				*darr_append(found) = (struct found){
					.evp = *(const struct prefix_evpn *)bgp_dest_get_prefix(
						dest),
					.rd = *bgp_dest_rd(dest),
					.id = pi->addpath_rx_id,
					.attr = pi->attr,
					.label = pi->extra->labels->label[0],
					.source = source_of(pi),
				};
				if (pi->extra->evpn->type5->from_path && !source_of(pi))
					(*strays)++;
			}
	}
	return found;
}

/* The second question, from what the case did. */

/* RED's export map denies a route of the metric. */
static bool map_denies(uint32_t metric)
{
	return (now.map == MAP_DENY && metric == 10) || (now.map == MAP_DENY_ZERO && !metric);
}

/* BLUE's own domain at first */
#define BLUE_DOMAIN 102

/* The octets of the D-PATH that is due for BLUE's copy of a route of RED, and how many */
static size_t dpath_due(uint8_t octets[16], bool from_evpn)
{
	const uint16_t domains[2] = { now.red_domain, from_evpn ? now.leaf_domain : 0 };
	const uint8_t red_said[2] = { from_evpn ? 70 : 0, 70 };
	uint8_t count = 0;

	/* the leaf's segment gets the domain of RED in front */
	for (unsigned int i = 0; i < 2; i++) {
		uint8_t *at = octets + 1 + count * 7;

		if (!domains[i])
			continue;
		at[0] = at[1] = 0;
		at[2] = 65000 >> 8;
		at[3] = 65000 & 0xff;
		at[4] = domains[i] >> 8;
		at[5] = domains[i] & 0xff;
		at[6] = red_said[i];
		count++;
	}
	octets[0] = count;
	return count ? 1 + count * 7 : 0;
}

/* pi is the route of a summary that is configured, or no summary's */
static bool summary_there(const struct bgp *tenant, const struct bgp_path_info *pi, unsigned int f)
{
	struct bgp_dest *dest;
	bool there;

	if (pi->sub_type != BGP_ROUTE_AGGREGATE || CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
		return true;
	dest = bgp_node_lookup(tenant->aggregate[afis[f]][SAFI_UNICAST],
			       bgp_dest_get_prefix(pi->net));
	there = dest && bgp_dest_get_bgp_aggregate_info(dest);
	if (dest)
		bgp_dest_unlock_node(dest);
	return there;
}

static bool path_due(const struct bgp *tenant, const struct bgp_path_info *pi, unsigned int f)
{
	struct prefix evpn = prefix_of(P_EVPN, f), vpn_form = prefix_of(P_VPN, f);
	bool from_evpn = prefix_same(bgp_dest_get_prefix(pi->net), &evpn);
	bool from_vpn_form = prefix_same(bgp_dest_get_prefix(pi->net), &vpn_form);

	if (tenant == red && !now.l3vni)
		return false;
	if (now.mode == M_OFF || CHECK_FLAG(pi->flags, BGP_PATH_REMOVED | BGP_PATH_HISTORY |
							       BGP_PATH_DAMPED | BGP_PATH_UPA))
		return false;
	if (pi->extra && pi->extra->aggr_suppressors && listcount(pi->extra->aggr_suppressors))
		return false;
	if (now.mode == M_BEST && pi->net->selected != pi)
		return false;
	/* RED has it from EVPN itself, BLUE from RED */
	if (from_evpn && (tenant == red || now.skip))
		return false;
	/* RED has it from the VPN table, where the EVPN route has a copy */
	if (from_vpn_form && (tenant == red ? now.red_skip : now.skip))
		return false;
	/* what BLUE has of another tenant: the one in use, and not what BLUE's fabric had already */
	if (tenant == blue && now.red_domain &&
	    (pi->net->selected != pi || (from_evpn && now.leaf_domain == now.blue_domain)))
		return false;
	return !(tenant == red && map_denies(pi->attr->med));
}

/*
 * RFC 9136 Table 1: a route leads to its gateway IP or to the router MAC of the
 * tenant, never to both. The attribute and its communities say the same.
 */
static const char *router_mac_wrong(struct bgp *tenant, struct attr *attr, bool gateway)
{
	const bool shared = bgp_evpn_primary_not_used(tenant, &tenant->originator_ip);
	const struct ethaddr own = shared ? bgp_evpn_vrf_rmac(tenant) : tenant->evpn_info->pip_rmac;
	const struct ethaddr due = gateway ? (struct ethaddr){} : own;
	const struct ecommunity *ecom = bgp_attr_get_ecommunity(attr);
	struct ethaddr said = {};

	given("the router MAC of the tenant", !is_zero_mac(&own));
	bgp_attr_rmac(attr, &said);
	if (memcmp(&said, &due, sizeof(due)))
		return gateway ? "a router MAC beside the gateway IP" : "another router MAC";
	if (memcmp(bgp_attr_get_rmac(attr), &due, sizeof(due)))
		return "a router MAC in the attribute that its communities have not";
	if (!ecom ||
	    !ecommunity_lookup(ecom, ECOMMUNITY_ENCODE_OPAQUE, ECOMMUNITY_OPAQUE_SUBTYPE_ENCAP))
		return "no encapsulation";
	return NULL;
}

/* The route has what is due: its place, its VNI, its metric, its gateway and its MAC. */
static const char *route_wrong(struct bgp *tenant, const struct found *r, unsigned int f)
{
	const struct bgp_route_evpn *index = bgp_attr_get_evpn_overlay(r->attr);
	const struct prefix_rd *rd = tenant == red ? &now.rd : &tenant->vrf_prd;
	mpls_label_t label = {};
	struct ipaddr gateway = {};
	bool gateway_due = r->source && now.mode == M_GATEWAY;
	const struct prefix vpn_form = prefix_of(P_VPN, f);
	uint32_t metric;

	if (memcmp(r->rd.val, rd->val, sizeof(rd->val)))
		return "another RD";
	vni2label(tenant == red ? RED_L3VNI : BLUE_L3VNI, &label);
	if (r->label != label)
		return "another label";
	/* by its number a route differs from those of the other paths of the prefix */
	if (r->id != (gateway_due ? r->source->tx_addpath.addpath_tx_id[BGP_ADDPATH_ALL] : 0) ||
	    (gateway_due && !r->id))
		return "another number";
	/* a neighbor gets the domains that the source has, those written here too */
	if (r->source && bgp_attr_get_dpath(r->attr) != bgp_attr_get_dpath(r->source->attr))
		return "another D-PATH";
	metric = r->source ? r->source->attr->med : 0;
	if (tenant == red && now.map == MAP_METRIC)
		metric = now.map_metric;
	else if (tenant == red && now.map == MAP_NEXTHOP)
		metric = r->source ? bgp_path_igp_metric(r->source) : 0;
	if (r->attr->med != metric)
		return "another metric";
	if (tenant == red && now.map == MAP_GATEWAY) {
		gateway_due = true;
		str2ipaddr(map_gateways[f], &gateway);
	} else if (gateway_due && f == 0 && r->source->attr->nexthop.s_addr)
		ipaddr_set_v4(&gateway, r->source->attr->nexthop);
	else if (gateway_due && f == 1 &&
		 !IN6_IS_ADDR_UNSPECIFIED(&r->source->attr->mp_nexthop_global))
		ipaddr_set_v6(&gateway, &r->source->attr->mp_nexthop_global);
	else if (gateway_due && prefix_same(bgp_dest_get_prefix(r->source->net), &vpn_form)) {
		/* the leaf has an IPv4 address, an IPv6 route carries it mapped */
		gateway.ipa_type = IPADDR_V6;
		ipv4_to_ipv4_mapped_ipv6(&gateway.ipaddr_v6, leaf->connection->su.sin.sin_addr);
	} else
		gateway_due = false;
	if (gateway_due != (index && index->type == OVERLAY_INDEX_GATEWAY_IP))
		return gateway_due ? "no gateway IP" : "a gateway IP";
	if (gateway_due && ipaddr_cmp(&index->gw_ip, &gateway))
		return "another gateway IP";
	return router_mac_wrong(tenant, r->attr, gateway_due);
}

static bool unsourced_due(const struct bgp *tenant, enum prefix_name name)
{
	return tenant == red && now.l3vni && !map_denies(0) &&
	       (name == P_ZEBRA ? now.zebra : now.dflt);
}

/* The routes of source, or those of name without one, how many in n. */
static const struct found *route_of(const struct found *found, const struct bgp_path_info *source,
				    enum prefix_name name, unsigned int f, unsigned int *n)
{
	const struct found *hit = NULL;
	struct prefix p = prefix_of(name, f), of;

	*n = 0;
	for (unsigned int i = 0; i < darr_len(found); i++) {
		ip_prefix_from_type5_prefix(&found[i].evp, &of);
		if (found[i].source != source || (!source && !prefix_same(&p, &of)))
			continue;
		hit = &found[i];
		(*n)++;
	}
	return hit;
}

static bool say(const char *what, const char *wrong, const struct bgp *tenant,
		const struct prefix *p)
{
	printfrr("  %s: %s of %s, %pFX\n", what, wrong, tenant->name_pretty, p);
	return false;
}

/* The routes of tenant are what is due. A deferred destination of best path mode waits. */
static bool tenant_as_due(const char *what, struct bgp *tenant)
{
	static const enum prefix_name unsourced[] = { P_ZEBRA, P_DEFAULT };
	unsigned int f, n, i, strays, due, sum = 0;
	struct found *found = routes_of(tenant, &strays);
	const struct found *r;
	struct bgp_path_info *pi;
	struct bgp_rib_iter it;
	struct bgp_dest *dest;
	struct prefix p;
	const char *wrong;
	bool ok = !strays;

	if (strays)
		printf("  %s: %u routes of %s in no place or of no source\n", what, strays,
		       tenant->name_pretty);
	for (f = 0; f < N_FAMILIES; f++) {
		struct bgp_table *table = tenant->rib[afis[f]][SAFI_UNICAST];

		for (dest = bgp_rib_first(&it, table); dest; dest = bgp_rib_next(&it))
			for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
				r = route_of(found, pi, P_ONE, f, &n);
				sum += n;
				if (!summary_there(tenant, pi, f))
					ok = say(what, "the route of a summary that is gone",
						 tenant, bgp_dest_get_prefix(dest));
				if (now.mode == M_BEST &&
				    CHECK_FLAG(dest->flags, BGP_NODE_SELECT_DEFER))
					continue;
				due = path_due(tenant, pi, f);
				wrong = n != due ? (n ? "a route too many" : "no route")
					: r	 ? route_wrong(tenant, r, f)
						 : NULL;
				if (wrong)
					ok = say(what, wrong, tenant, bgp_dest_get_prefix(dest));
			}
		for (i = 0; i < array_size(unsourced); i++) {
			r = route_of(found, NULL, unsourced[i], f, &n);
			sum += n;
			due = unsourced_due(tenant, unsourced[i]);
			wrong = n != due
					? (n ? "a route without a path" : "no route without a path")
				: r ? route_wrong(tenant, r, f)
				    : NULL;
			p = prefix_of(unsourced[i], f);
			if (wrong)
				ok = say(what, wrong, tenant, &p);
		}
	}
	if (sum != darr_len(found)) {
		printf("  %s: %u routes of %s, %u of a source\n", what, darr_len(found),
		       tenant->name_pretty, sum);
		ok = false;
	}
	darr_free(found);
	return ok;
}

/* A neighbor sent pi in the family of its table: no route of this node and no copy of one. */
static bool hash_due(const struct bgp_path_info *pi)
{
	return pi->peer != pi->peer->bgp->peer_self && pi->sub_type != BGP_ROUTE_IMPORTED;
}

/*
 * The hash of paths is for what a neighbor says again or withdraws: it finds
 * each path of a neighbor and has no other, as routes that bgpd makes can have
 * the same key.
 */
static bool hashed(const char *what, struct bgp_table *table)
{
	struct bgp_path_info *pi;
	struct bgp_rib_iter it;
	struct bgp_dest *dest;
	size_t own = 0;

	for (dest = bgp_rib_first(&it, table); dest; dest = bgp_rib_next(&it))
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
			struct bgp_path_info *found =
				bgp_pi_hash_find(&bgp_dest_table(dest)->pi_hash, pi);

			own += !hash_due(pi) && found;
			if (hash_due(pi) && !found)
				return say(what, "a path that the hash does not find", red,
					   bgp_dest_get_prefix(dest));
		}
	if (own)
		printf("  %s: %zu paths of bgpd's own in the hash\n", what, own);
	return !own;
}

static bool audited(const char *what)
{
	struct bgp_copy_audit audit;

	bgp_copy_audit(&audit, NULL, NULL);
	if (!bgp_copy_audit_errors(&audit))
		return true;
	printf("  %s: the audit: twice %u, instance %u, RD %u, sourceless %u, unpublished %u, not as due %u, all %u\n",
	       what, audit.type5_twice, audit.type5_instance, audit.type5_rd,
	       audit.type5_sourceless, audit.type5_unsourced, audit.type5_not_as_due,
	       bgp_copy_audit_errors(&audit));
	return false;
}

/* What BLUE has of RED's routes: with the D-PATH that is due, and none that was in RED before */
static bool domains_as_due(const char *what)
{
	const struct bgp_path_info *pi, *source;
	struct bgp_rib_iter it;
	struct bgp_dest *dest;
	uint8_t octets[16];
	struct prefix evpn;
	size_t size;
	bool ok = true;

	for (unsigned int f = 0; f < N_FAMILIES; f++) {
		struct bgp_table *table = blue->rib[afis[f]][SAFI_UNICAST];

		evpn = prefix_of(P_EVPN, f);
		for (dest = bgp_rib_first(&it, table); dest; dest = bgp_rib_next(&it))
			for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
				const bool of_leaf = prefix_same(bgp_dest_get_prefix(dest), &evpn);
				const struct bgp_dpath_wire *has = bgp_attr_get_dpath(pi->attr);

				source = pi->extra && pi->extra->vrfleak
						 ? pi->extra->vrfleak->parent
						 : NULL;
				if (!source || CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
					continue;
				if (of_leaf && now.red_domain && now.red_domain == now.leaf_domain)
					ok = say(what, "a route that was in RED before", blue,
						 bgp_dest_get_prefix(dest));
				size = dpath_due(octets, of_leaf);
				if (has ? has->size != size || memcmp(has->octets, octets, size)
					: size != 0)
					ok = say(what, "another D-PATH than is due", blue,
						 bgp_dest_get_prefix(dest));
				if (bgp_dpath_of(has)->written != (now.red_domain ? 1 : 0))
					ok = say(what, "another number of domains written here",
						 blue, bgp_dest_get_prefix(dest));
				if (!has != !bgp_attr_exists(pi->attr, BGP_ATTR_D_PATH))
					ok = say(what, "a D-PATH without its flag", blue,
						 bgp_dest_get_prefix(dest));
			}
	}
	return ok;
}

static bool as_due(const char *what)
{
	bool ok = audited(what);

	ok = domains_as_due(what) && ok;
	ok = hashed(what, base->rib[AFI_L2VPN][SAFI_EVPN]) && ok;
	for (unsigned int f = 0; f < N_FAMILIES; f++) {
		ok = hashed(what, red->rib[afis[f]][SAFI_UNICAST]) && ok;
		ok = hashed(what, blue->rib[afis[f]][SAFI_UNICAST]) && ok;
	}
	ok = tenant_as_due(what, red) && ok;
	return tenant_as_due(what, blue) && ok;
}

static bool found_same(const struct found *a, const struct found *b)
{
	return prefix_same((const struct prefix *)&a->evp, (const struct prefix *)&b->evp) &&
	       !memcmp(a->rd.val, b->rd.val, sizeof(a->rd.val)) && a->id == b->id &&
	       a->attr == b->attr && a->label == b->label && a->source == b->source;
}

/* All routes of tenant removed and made again are the routes that were there. */
static bool rebuilt(const char *what, struct bgp *tenant)
{
	unsigned int i, j, strays;
	struct found *was = routes_of(tenant, &strays), *is;
	bool ok;

	for (i = 0; i < darr_len(was); i++)
		was[i].attr = bgp_attr_intern(was[i].attr);
	bgp_evpn_handle_vrf_rd_change(tenant, 1);
	drain_all();
	is = routes_of(tenant, &strays);
	ok = !darr_len(is);
	if (!ok)
		printf("  %s: %u routes of %s behind the removal\n", what, darr_len(is),
		       tenant->name_pretty);
	darr_free(is);
	bgp_evpn_handle_vrf_rd_change(tenant, 0);
	drain_all();
	is = routes_of(tenant, &strays);
	for (i = 0; i < darr_len(was); i++) {
		for (j = 0; j < darr_len(is); j++)
			if (found_same(&was[i], &is[j]))
				break;
		if (j == darr_len(is))
			ok = say(what, "a route that a rebuild does not give", tenant,
				 (const struct prefix *)&was[i].evp);
	}
	if (darr_len(was) != darr_len(is)) {
		printf("  %s: %u routes of %s, %u after a rebuild\n", what, darr_len(was),
		       tenant->name_pretty, darr_len(is));
		ok = false;
	}
	for (i = 0; i < darr_len(was); i++)
		bgp_attr_unintern(&was[i].attr);
	darr_free(was);
	darr_free(is);
	return ok;
}

/* The routes of RED for name that are live, of a path or without one. */
static unsigned int live(enum prefix_name name, unsigned int f)
{
	unsigned int n = 0, strays;
	struct found *found = routes_of(red, &strays);
	struct prefix p = prefix_of(name, f), of;

	for (unsigned int i = 0; i < darr_len(found); i++) {
		ip_prefix_from_type5_prefix(&found[i].evp, &of);
		n += prefix_same(&p, &of);
	}
	darr_free(found);
	return n;
}

/* The same, n in each family. */
static bool live_is(enum prefix_name name, unsigned int n)
{
	return live(name, 0) == n && live(name, 1) == n;
}

static unsigned int live_all(const struct bgp *tenant)
{
	unsigned int strays, n;
	struct found *found = routes_of(tenant, &strays);

	n = darr_len(found);
	darr_free(found);
	return n;
}

/* What the neighbors say. */

static void attr_make(struct attr *attr, const struct peer *from, unsigned int f, uint32_t med,
		      bool unreachable)
{
	struct ecommunity_val val;
	struct ecommunity *ecom;
	struct in_addr id;

	memset(attr, 0, sizeof(*attr));
	attr->origin = BGP_ORIGIN_IGP;
	bgp_attr_set(attr, BGP_ATTR_ORIGIN);
	attr->aspath = aspath_intern(aspath_str2aspath("65010", ASNOTATION_PLAIN));
	bgp_attr_set(attr, BGP_ATTR_AS_PATH);
	bgp_attr_set_med(attr, med);
	attr->label_index = BGP_INVALID_LABEL_INDEX;
	attr->label = MPLS_INVALID_LABEL;
	if (f == 0) {
		attr->nexthop = from->connection->su.sin.sin_addr;
		bgp_attr_set(attr, BGP_ATTR_NEXT_HOP);
	} else {
		inet_pton(AF_INET6, from == first ? "2001:db8::1" : "2001:db8::2",
			  &attr->mp_nexthop_global);
		attr->mp_nexthop_len = BGP_ATTR_NHLEN_IPV6_GLOBAL;
	}
	if (unreachable) {
		inet_aton("192.0.2.77", &id);
		bgp_upa_extcom_new(id, 0, &val);
		ecom = ecommunity_new();
		ecommunity_add_val(ecom, &val, true, true);
		bgp_attr_set_ecommunity(attr, ecommunity_intern(ecom));
	}
}

static void announce_with(struct peer *from, enum prefix_name name, uint32_t med, bool unreachable)
{
	struct bgp_attr_section section;
	struct attr attr;
	struct prefix p;

	for (unsigned int f = 0; f < N_FAMILIES; f++) {
		p = prefix_of(name, f);
		attr_make(&attr, from, f, med, unreachable);
		bgp_attr_section_begin(&section, &attr);
		bgp_update(from, &p, 0, &attr, afis[f], SAFI_UNICAST, ZEBRA_ROUTE_BGP,
			   BGP_ROUTE_NORMAL, NULL, NULL, 0, 0, NULL, NULL);
		bgp_attr_section_end(&section, &attr);
		bgp_attr_unintern_sub(&attr);
	}
}

static void announce(struct peer *from, enum prefix_name name, uint32_t med)
{
	announce_with(from, name, med, false);
}

static void withdraw(struct peer *from, enum prefix_name name)
{
	struct prefix p;

	for (unsigned int f = 0; f < N_FAMILIES; f++) {
		p = prefix_of(name, f);
		bgp_withdraw(from, &p, 0, afis[f], SAFI_UNICAST, ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL,
			     NULL, NULL, 0);
	}
}

/* The path of from for name, NULL for none that is not removed. */
static struct bgp_path_info *path_of(const struct peer *from, enum prefix_name name, unsigned int f)
{
	struct prefix p = prefix_of(name, f);
	struct bgp_dest *dest = bgp_node_lookup(red->rib[afis[f]][SAFI_UNICAST], &p);
	struct bgp_path_info *pi = NULL;

	if (!dest)
		return NULL;
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (pi->peer == from && !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
			break;
	bgp_dest_unlock_node(dest);
	return pi;
}

/* An IP prefix route of the EVPN neighbor for name, in the table of its RD. */
static void leaf_says(enum prefix_name name, const struct prefix_rd *prd, const char *rt,
		      bool there)
{
	/* the encapsulation VXLAN */
	struct ecommunity_val vxlan = { .val = { ECOMMUNITY_ENCODE_OPAQUE,
						 ECOMMUNITY_OPAQUE_SUBTYPE_ENCAP, 0, 0, 0, 0, 0,
						 BGP_ENCAP_TYPE_VXLAN } };
	struct ecommunity_val router_mac = { .val = { ECOMMUNITY_ENCODE_EVPN,
						      ECOMMUNITY_EVPN_SUBTYPE_ROUTERMAC, 0x02, 0,
						      0, 0, 9, 1 } };
	/* without an encapsulation and with an MPLS label it is a route in VPN form */
	const bool vpn_form = name == P_VPN;
	struct bgp_attr_section section;
	struct prefix_rd rd = *prd;
	mpls_label_t label = {};
	struct ecommunity *ecom;
	struct prefix_evpn evp;
	struct attr attr;
	struct prefix p;

	if (vpn_form) {
		encode_label(1007, &label);
		bgp_set_valid_label(&label);
	} else {
		vni2label(RED_L3VNI, &label);
	}
	for (unsigned int f = 0; f < N_FAMILIES; f++) {
		p = prefix_of(name, f);
		build_type5_prefix_from_ip_prefix(&evp, &p);
		if (!there) {
			bgp_withdraw(leaf, (struct prefix *)&evp, 0, AFI_L2VPN, SAFI_EVPN,
				     ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, &rd, NULL, 0);
			continue;
		}
		attr_make(&attr, leaf, 0, 0, false);
		attr.mp_nexthop_global_in = attr.nexthop;
		attr.mp_nexthop_len = BGP_ATTR_NHLEN_IPV4;
		ecom = ecommunity_str2com(rt, ECOMMUNITY_ROUTE_TARGET, 0);
		given("a route target", !!ecom);
		if (!vpn_form) {
			ecommunity_add_val(ecom, &vxlan, true, true);
			ecommunity_add_val(ecom, &router_mac, true, true);
		}
		bgp_attr_set_ecommunity(&attr, ecommunity_intern(ecom));
		if (name == P_EVPN && now.leaf_domain) {
			const struct bgp_dpath_domain domain = {
				{ 65000, now.leaf_domain },
				BGP_DPATH_ISF_EVPN,
			};
			struct bgp_dpath_wire *of_leaf = bgp_dpath_wire_prepend(NULL, &domain);

			/* it comes as octets */
			bgp_attr_set_dpath(&attr, bgp_dpath_wire_intern(
							  bgp_dpath_wire_read(of_leaf->octets,
									      of_leaf->size)));
			bgp_dpath_wire_unintern(&of_leaf);
		}
		bgp_attr_section_begin(&section, &attr);
		bgp_update(leaf, (struct prefix *)&evp, 0, &attr, AFI_L2VPN, SAFI_EVPN,
			   ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, &rd, &label, 1, 0, NULL, NULL);
		bgp_attr_section_end(&section, &attr);
		bgp_attr_unintern_sub(&attr);
	}
}

/*
 * A MAC/IP route of a host behind another VTEP, which RED imports, by its number of MAC
 * Mobility. fixed: with the static flag.
 */
static const char *const moving[N_FAMILIES] = { "10.6.6.6/32", "2001:db8:6::6/128" };

static void vtep_says(const char *rd, uint32_t number, bool fixed, bool there)
{
	struct ecommunity_val vxlan = { .val = { ECOMMUNITY_ENCODE_OPAQUE,
						 ECOMMUNITY_OPAQUE_SUBTYPE_ENCAP, 0, 0, 0, 0, 0,
						 BGP_ENCAP_TYPE_VXLAN } };
	struct ecommunity_val router_mac = { .val = { ECOMMUNITY_ENCODE_EVPN,
						      ECOMMUNITY_EVPN_SUBTYPE_ROUTERMAC, 0x02, 0,
						      0, 0, 9, 2 } };
	struct ethaddr mac = { .octet = { 2, 0, 0, 0, 6, 6 } };
	struct ecommunity_val mobility = {};
	struct bgp_attr_section section;
	mpls_label_t labels[2] = {};
	struct ecommunity *ecom;
	struct prefix_evpn evp;
	struct ipaddr ip = {};
	struct prefix_rd prd;
	struct attr attr;
	struct prefix p;

	given("an RD", str2prefix_rd(rd, &prd) == 1);
	vni2label(RED_VNI, &labels[0]);
	vni2label(RED_L3VNI, &labels[1]);
	for (unsigned int f = 0; f < N_FAMILIES; f++) {
		given("the address", str2prefix(moving[f], &p));
		if (p.family == AF_INET) {
			SET_IPADDR_V4(&ip);
			ip.ipaddr_v4 = p.u.prefix4;
		} else {
			SET_IPADDR_V6(&ip);
			ip.ipaddr_v6 = p.u.prefix6;
		}
		build_evpn_type2_prefix(&evp, 0, &mac, &ip);
		if (!there) {
			bgp_withdraw(leaf, (struct prefix *)&evp, 0, AFI_L2VPN, SAFI_EVPN,
				     ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, &prd, NULL, 0);
			continue;
		}
		attr_make(&attr, leaf, 0, 0, false);
		attr.mp_nexthop_global_in = attr.nexthop;
		attr.mp_nexthop_len = BGP_ATTR_NHLEN_IPV4;
		bgp_attr_set_mm_seqnum(&attr, number);
		ecom = ecommunity_str2com("65001:4000", ECOMMUNITY_ROUTE_TARGET, 0);
		given("a route target", !!ecom);
		ecommunity_add_val(ecom, &vxlan, true, true);
		ecommunity_add_val(ecom, &router_mac, true, true);
		if (fixed) {
			encode_mac_mobility_extcomm(1, number, &mobility);
			ecommunity_add_val(ecom, &mobility, true, true);
			bgp_attr_set_evpn_flags(&attr, ATTR_EVPN_FLAG_STICKY);
		}
		bgp_attr_set_ecommunity(&attr, ecommunity_intern(ecom));
		bgp_attr_section_begin(&section, &attr);
		bgp_update(leaf, (struct prefix *)&evp, 0, &attr, AFI_L2VPN, SAFI_EVPN,
			   ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, &prd, labels, 2, 0, NULL, NULL);
		bgp_attr_section_end(&section, &attr);
		bgp_attr_unintern_sub(&attr);
	}
}

/* The events. */

static void path_comes(void)
{
	announce(first, P_ONE, 10);
}

static void path_changes(void)
{
	announce(first, P_ONE, 30);
}

static void path_goes(void)
{
	withdraw(first, P_ONE);
}

static void path_back(void)
{
	withdraw(first, P_ONE);
	announce(first, P_ONE, 10);
}

static void other_path_comes(void)
{
	announce(second, P_ONE, 20);
}

static void other_path_changes(void)
{
	announce(second, P_ONE, 25);
}

/*
 * As evaluate_paths() acts on another metric of the next hop. The stand-in for
 * next-hop tracking gives no path an entry: this one is of the path alone.
 */
static void path_metric(void)
{
	struct bgp_nexthop_cache *bnc;
	struct bgp_path_info *pi;
	struct prefix p;

	for (unsigned int f = 0; f < N_FAMILIES; f++) {
		pi = path_of(first, P_ONE, f);
		if (!pi)
			continue;
		if (!pi->nexthop) {
			p = (struct prefix){ .family = f == 0 ? AF_INET : AF_INET6,
					     .prefixlen = f == 0 ? IPV4_MAX_BITLEN
								 : IPV6_MAX_BITLEN };
			if (f == 0)
				p.u.prefix4 = pi->attr->nexthop;
			else
				p.u.prefix6 = pi->attr->mp_nexthop_global;
			bnc = bnc_new(&red->nexthop_cache_table[afis[f]], &p, 0, 0, false, false);
			bnc->bgp = red;
			SET_FLAG(bnc->flags, BGP_NEXTHOP_VALID);
			bnc->nexthop_num = 1;
			path_nh_map(pi, bnc, true);
		}
		pi->nexthop->metric = pi->nexthop->metric == 7 ? 9 : 7;
		bgp_path_info_set_flag(pi->net, pi, BGP_PATH_IGP_CHANGED);
		bgp_process(red, pi->net, pi, afis[f], SAFI_UNICAST);
	}
}

static void other_path_goes(void)
{
	withdraw(second, P_ONE);
}

static void beside_changes(void)
{
	announce(first, P_BESIDE, 20);
}

static void beside_matches(void)
{
	announce(first, P_BESIDE, 10);
}

static void beside_goes(void)
{
	withdraw(first, P_BESIDE);
}

static void damped(void)
{
	for (unsigned int f = 0; f < N_FAMILIES; f++)
		if (!CHECK_FLAG(red->af_flags[afis[f]][SAFI_UNICAST], BGP_CONFIG_DAMPENING))
			bgp_damp_enable(red, afis[f], SAFI_UNICAST, 900, 750, 2000, 3600);
	for (unsigned int i = 0; i < 3; i++)
		path_back();
}

static void reused(void)
{
	for (unsigned int f = 0; f < N_FAMILIES; f++)
		if (CHECK_FLAG(red->af_flags[afis[f]][SAFI_UNICAST], BGP_CONFIG_DAMPENING))
			bgp_damp_info_clear(red, &red->damp[afis[f]][SAFI_UNICAST], afis[f],
					    SAFI_UNICAST);
}

static void unreachable(void)
{
	announce_with(first, P_ONE, 10, true);
}

static void summary_set(bool one_med, const char *suppress_map)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct prefix p;

	for (unsigned int f = 0; f < N_FAMILIES; f++) {
		p = prefix_of(P_SUMMARY, f);
		(void)bgp_af_aggregate_set(red, afis[f], SAFI_UNICAST, &p, NULL, !suppress_map,
					   AGGREGATE_AS_UNSET, BGP_ORIGIN_UNSPECIFIED, one_med,
					   suppress_map, false, false, 0, &out);
	}
	bgp_cfg_out_fini(&out);
}

static void summary_only(void)
{
	summary_set(false, NULL);
}

static void summary_one_med(void)
{
	summary_set(true, NULL);
}

/* The summary does not stand alone, its map takes every path. */
static void summary_map(void)
{
	summary_set(false, "SUPPRESS");
}

static void summary_goes(void)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct bgp_dest *dest;
	struct prefix p;

	for (unsigned int f = 0; f < N_FAMILIES; f++) {
		p = prefix_of(P_SUMMARY, f);
		dest = bgp_node_lookup(red->aggregate[afis[f]][SAFI_UNICAST], &p);
		if (!dest)
			continue;
		bgp_dest_unlock_node(dest);
		(void)bgp_af_aggregate_unset(red, afis[f], SAFI_UNICAST, &p, &out);
	}
	bgp_cfg_out_fini(&out);
}

/* the last byte of the MACs that zebra says of RED */
static uint8_t router_mac = 1;

static void red_l3vni_add(void)
{
	struct ethaddr svi = { .octet = { 0x02, 0, 0, 0, 1, router_mac } };
	struct ethaddr vrr = { .octet = { 0x02, 0, 0, 0, 2, router_mac } };
	struct zapi_evpn_name name;
	struct ipaddr vtep;

	zapi_evpn_name_l3(&name, "dc", "RED", RED_L3VNI);
	str2ipaddr("192.0.2.1", &vtep);
	/* the MAC is one of several nodes, so the primary IP and MAC are used */
	bgp_model_evpn_l3vni_add(&name, RED_ID,
				 &(const struct zapi_evpn_l3_said){ .source = vtep,
								    .own = svi,
								    .has_shared = true,
								    .shared = vrr });
	now.l3vni = true;
}

static void red_l3vni_del(void)
{
	struct zapi_evpn_name name;

	zapi_evpn_name_l3(&name, "dc", "RED", RED_L3VNI);
	bgp_model_evpn_l3vni_del(&name, RED_ID);
	now.l3vni = false;
}

static void rd_set(const char *rd)
{
	struct bgp_evpn_vrf_want want;

	bgp_evpn_vrf_want_get(red, &want);
	want.rd_cfgd = true;
	want.rd_pretty = rd;
	given("an RD", str2prefix_rd(rd, &want.prd) == 1);
	bgp_evpn_vrf_policy_apply(red, &want);
	now.rd = want.prd;
}

static void rd_new(void)
{
	rd_set("65001:99");
}

static void rd_first(void)
{
	rd_set("65001:4000");
}

static void mode_set_of(struct bgp *tenant, enum mode mode)
{
	for (unsigned int f = 0; f < N_FAMILIES; f++) {
		if (mode == M_OFF) {
			bgp_evpn_advertise_type5_unset(tenant, afis[f], SAFI_UNICAST, false, NULL,
						       false);
			continue;
		}
		if (mode == M_BEST)
			bgp_evpn_advertise_type5_unset(tenant, afis[f], SAFI_UNICAST, true, NULL,
						       false);
		bgp_evpn_advertise_type5_set(tenant, afis[f], SAFI_UNICAST, mode == M_GATEWAY,
					     NULL, false);
	}
}

/* An export that goes off takes skip-evpn-imported along, its map stays. */
static void mode_set(enum mode mode)
{
	mode_set_of(red, mode);
	mode_set_of(blue, mode);
	if (mode == M_OFF)
		now.skip = false;
	now.mode = mode;
}

static void mode_off(void)
{
	mode_set(M_OFF);
}

static void mode_best(void)
{
	mode_set(M_BEST);
}

static void mode_gateway(void)
{
	mode_set(M_GATEWAY);
}

static void map_set(const char *name, enum map map)
{
	for (unsigned int f = 0; f < N_FAMILIES; f++)
		bgp_evpn_export_map_set(red, afis[f], SAFI_UNICAST, name);
	now.map = map;
}

static void map_metric(void)
{
	map_set("METRIC", MAP_METRIC);
}

static void map_deny(void)
{
	map_set("DENY", MAP_DENY);
}

static void map_deny_zero(void)
{
	map_set("DENY0", MAP_DENY_ZERO);
}

static void map_nexthop(void)
{
	map_set("NEXTHOP", MAP_NEXTHOP);
}

static void map_gateway(void)
{
	map_set("GATEWAY", MAP_GATEWAY);
}

static void map_edited(void)
{
	now.map_metric = now.map_metric == 77 ? 78 : 77;
	policy_changed("METRIC",
		       now.map_metric == 77 ? "accept set-metric 77" : "accept set-metric 78");
}

static void map_goes_of(unsigned int f)
{
	bgp_evpn_export_map_set(red, afis[f], SAFI_UNICAST, NULL);
}

static void map_goes(void)
{
	for (unsigned int f = 0; f < N_FAMILIES; f++)
		map_goes_of(f);
	now.map = MAP_NONE;
}

static void skip_on(void)
{
	if (now.mode == M_OFF)
		return;
	for (unsigned int f = 0; f < N_FAMILIES; f++)
		bgp_evpn_advertise_type5_set(blue, afis[f], SAFI_UNICAST, false, NULL, true);
	now.skip = true;
}

static void skip_off(void)
{
	for (unsigned int f = 0; now.skip && f < N_FAMILIES; f++)
		bgp_evpn_advertise_type5_unset(blue, afis[f], SAFI_UNICAST, false, NULL, true);
	now.skip = false;
}

static void domains_set(uint16_t of_red, uint16_t of_blue)
{
	const struct bgp_dpath_tenant none = {}, red_id = { true, { 65000, of_red } },
				      blue_id = { true, { 65000, of_blue } };

	bgp_dpath_tenant_set(red, of_red ? &red_id : &none);
	bgp_dpath_tenant_set(blue, of_blue ? &blue_id : &none);
	now.red_domain = of_red;
	now.blue_domain = of_blue;
}

static void domains_on(void)
{
	domains_set(101, BLUE_DOMAIN);
}

static void domain_moves(void)
{
	domains_set(201, BLUE_DOMAIN);
}

/* BLUE's alone, where they have one: nothing leaks anew */
static void blue_domain_moves(void)
{
	domains_set(now.red_domain ? now.red_domain : 101, 202);
}

static void domains_off(void)
{
	domains_set(0, 0);
}

static void leaf_domain_set(uint16_t domain)
{
	struct prefix_rd prd;

	if (now.leaf_domain == domain)
		return;
	now.leaf_domain = domain;
	given("an RD", str2prefix_rd("192.0.2.2:4", &prd) == 1);
	leaf_says(P_EVPN, &prd, "65001:4000", true);
}

static void leaf_from_red(void)
{
	leaf_domain_set(101);
}

static void leaf_from_blue(void)
{
	leaf_domain_set(BLUE_DOMAIN);
}

static void leaf_at_home(void)
{
	leaf_domain_set(0);
}

static void default_on(void)
{
	for (unsigned int f = 0; f < N_FAMILIES; f++)
		bgp_evpn_default_originate_set(red, afis[f]);
	now.dflt = true;
}

static void default_off(void)
{
	for (unsigned int f = 0; f < N_FAMILIES; f++)
		bgp_evpn_default_originate_unset(red, afis[f]);
	now.dflt = false;
}

/* as bgp_zebra_process_local_ip_prefix() acts on the message */
static void zebra_prefix(bool add)
{
	struct zapi_evpn_name name;
	struct prefix p;

	zapi_evpn_name_l2(&name, "dc", "bd100", "RED", RED_VNI);
	for (unsigned int f = 0; f < N_FAMILIES; f++) {
		p = prefix_of(P_ZEBRA, f);
		bgp_model_evpn_subnet(&name, &p, add);
	}
	now.zebra = add;
}

static void zebra_comes(void)
{
	zebra_prefix(true);
}

static void zebra_goes(void)
{
	zebra_prefix(false);
}

/*
 * A commit ends each L3VNI before the domain moves, and with it the routes
 * without a path. Those of the paths are left here, for the L3VNI in the other one.
 */
static void role_move(struct bgp *to)
{
	struct bgp_evpn_attachment *att = model_evpn_instance()->evpn_attachment;
	struct bgp_evpn_domain *dom = att->domain;

	if (att->transport == to)
		return;
	default_off();
	zebra_goes();
	bgp_commit_hold_take();
	bgp_evpn_attach_leaves(att, BGP_EVPN_ATTACH_LEAVE_STAYING);
	bgp_evpn_bds_end(att->transport);
	bgp_evpn_unmap_vrf_from_its_rts(red);
	bgp_evpn_unmap_vrf_from_its_rts(blue);
	bgp_evpn_attach_left(att);
	bgp_evpn_attach_take(dom, to);
	bgp_evpn_map_vrf_to_its_rts(red);
	bgp_evpn_map_vrf_to_its_rts(blue);
	/* as each L3VNI does that comes */
	bgp_evpn_type5_vrf_pass(red);
	bgp_evpn_type5_vrf_pass(blue);
	bgp_commit_hold_release();
}

static void role_other(void)
{
	role_move(other);
}

static void role_back(void)
{
	role_move(base);
}

/* Settings of RED that its routes carry, each call gives another value. */

static void export_target_moves(void)
{
	static bool second_one;
	struct bgp_evpn_rt_config *want = bgp_evpn_rt_config_new();
	struct bgp_evpn_cfgd_rt rt = { .type = BGP_EVPN_CFGD_RT_TYPE_AS2 };

	second_one = !second_one;
	rt.payload.as2_rt.as = 65001;
	rt.payload.as2_rt.local_admin = second_one ? 301 : 302;
	bgp_evpn_cfgd_rt_slu_add(&want->cfgd_export, bgp_evpn_cfgd_rt_dup(&rt));
	bgp_evpn_vrf_rt_policy_apply(red, want, false, false);
	bgp_evpn_rt_config_free(want);
}

static void primary_set(bool on, const char *ip, uint8_t mac)
{
	struct bgp_evpn_vrf_want want;

	bgp_evpn_vrf_want_get(red, &want);
	want.advertise_pip = on;
	if (ip)
		str2ipaddr(ip, &want.pip_ip);
	if (mac)
		want.pip_mac = (struct ethaddr){ .octet = { 0x02, 0, 0, 0, 3, mac } };
	bgp_evpn_vrf_policy_apply(red, &want);
}

static void primary_ip_moves(void)
{
	static bool second_one;

	second_one = !second_one;
	primary_set(true, second_one ? "192.0.2.11" : "192.0.2.12", 0);
}

static void primary_mac_moves(void)
{
	static bool second_one;

	second_one = !second_one;
	primary_set(true, NULL, second_one ? 1 : 2);
}

static void router_mac_moves(void)
{
	router_mac = 3 - router_mac;
	red_l3vni_add();
}

static void primary_off(void)
{
	primary_set(false, NULL, 0);
}

static void primary_on(void)
{
	primary_set(true, NULL, 0);
}

struct happening {
	const char *name;
	void (*act)(void);
};

static const struct happening events[] = {
	{ "a path comes", path_comes },
	{ "a path changes", path_changes },
	{ "a path goes", path_goes },
	{ "a path goes and is back", path_back },
	{ "another path of the prefix comes", other_path_comes },
	{ "another path of the prefix changes", other_path_changes },
	{ "another path of the prefix goes", other_path_goes },
	{ "the next hop of a path has another metric", path_metric },
	{ "the metric of another prefix changes", beside_changes },
	{ "the metric of another prefix matches", beside_matches },
	{ "a path of another prefix goes", beside_goes },
	{ "a path is damped", damped },
	{ "the dampening lets go", reused },
	{ "a path announces its prefix as unreachable", unreachable },
	{ "a summary alone", summary_only },
	{ "a summary alone where the metrics match", summary_one_med },
	{ "a summary with a suppress map", summary_map },
	{ "the summary goes", summary_goes },
	{ "the L3VNI ends", red_l3vni_del },
	{ "the L3VNI is there", red_l3vni_add },
	{ "a new RD", rd_new },
	{ "the first RD", rd_first },
	{ "the export off", mode_off },
	{ "the export in best path mode", mode_best },
	{ "the export with the gateway IP", mode_gateway },
	{ "an export map that sets the metric", map_metric },
	{ "an export map that denies", map_deny },
	{ "an export map that denies what has no metric", map_deny_zero },
	{ "an export map that sets the metric of the next hop", map_nexthop },
	{ "an export map that sets the gateway IP", map_gateway },
	{ "the export map edited", map_edited },
	{ "no export map", map_goes },
	{ "imports of EVPN skipped", skip_on },
	{ "imports of EVPN not skipped", skip_off },
	{ "default-originate", default_on },
	{ "no default-originate", default_off },
	{ "a prefix of zebra", zebra_comes },
	{ "no prefix of zebra", zebra_goes },
	{ "another export route target", export_target_moves },
	{ "another primary IP", primary_ip_moves },
	{ "the domain moves", role_other },
	{ "the domain is back", role_back },
	{ "domain ids of D-PATH", domains_on },
	{ "another domain id for RED", domain_moves },
	{ "another domain id for BLUE", blue_domain_moves },
	{ "no domain ids", domains_off },
	{ "the route of the leaf was in RED before", leaf_from_red },
	{ "the route of the leaf was in BLUE before", leaf_from_blue },
	{ "the route of the leaf was in no other tenant", leaf_at_home },
};

/* The start of a sequence. */

static void never(struct event *event)
{
}

/* A graceful restart defers what the neighbors of RED bring, or lets go. */
static void defer(bool on)
{
	struct peer *from[] = { first, second };
	unsigned int f, i;

	for (i = 0; i < array_size(from); i++) {
		if (on) {
			SET_FLAG(from[i]->cap, PEER_CAP_RESTART_ADV | PEER_CAP_RESTART_RCV |
						       PEER_CAP_GRACEFUL_RESTART_R_BIT_ADV);
			SET_FLAG(from[i]->flags, PEER_FLAG_GRACEFUL_RESTART);
		} else {
			UNSET_FLAG(from[i]->cap, PEER_CAP_RESTART_ADV | PEER_CAP_RESTART_RCV |
							 PEER_CAP_GRACEFUL_RESTART_R_BIT_ADV);
			UNSET_FLAG(from[i]->flags, PEER_FLAG_GRACEFUL_RESTART);
		}
	}
	for (f = 0; f < N_FAMILIES; f++) {
		struct event **timer = &red->gr_info[afis[f]][SAFI_UNICAST].t_select_deferral;

		if (on && !*timer)
			event_add_timer(bm->master, never, NULL, 36000, timer);
		if (on)
			continue;
		event_cancel(timer);
	}
	now.deferred = on;
}

/* The deferral ends: every destination that waited is selected. */
static void defer_end(void)
{
	struct bgp_rib_iter it;
	struct bgp_dest *dest;

	if (!now.deferred)
		return;
	defer(false);
	for (unsigned int f = 0; f < N_FAMILIES; f++) {
		struct bgp_table *table = red->rib[afis[f]][SAFI_UNICAST];

		for (dest = bgp_rib_first(&it, table); dest; dest = bgp_rib_next(&it))
			if (CHECK_FLAG(dest->flags, BGP_NODE_SELECT_DEFER)) {
				bgp_dest_defer_end(dest);
				bgp_process(red, dest, bgp_dest_get_bgp_path_info(dest), afis[f],
					    SAFI_UNICAST);
			}
	}
}

static void restart(enum mode mode, bool deferred)
{
	defer_end();
	role_back();
	mode_off();
	domains_off();
	leaf_at_home();
	map_goes();
	default_off();
	zebra_goes();
	summary_goes();
	for (unsigned int f = 0; f < N_FAMILIES; f++)
		if (CHECK_FLAG(red->af_flags[afis[f]][SAFI_UNICAST], BGP_CONFIG_DAMPENING))
			bgp_damp_disable(red, afis[f], SAFI_UNICAST);
	path_goes();
	other_path_goes();
	beside_goes();
	if (!now.l3vni)
		red_l3vni_add();
	rd_first();
	drain_all();
	given("no path and no route at the start",
	      !path_of(first, P_ONE, 0) && !live_all(red) && !live_all(blue));

	if (deferred)
		defer(true);
	mode_set(mode);
	path_comes();
	beside_matches();
	if (!deferred)
		drain_all();
}

/* One event and then another. */

enum between { RUN, WAITING, HELD };
static const char *const
	between_names[] = { [RUN] = "", [WAITING] = ", the queue waiting", [HELD] = ", in one hold" };

static bool ends_as_due(const char *what)
{
	bool ok = as_due(what);

	if (now.deferred) {
		defer_end();
		drain_all();
		ok = as_due(what) && ok;
	}
	ok = rebuilt(what, red) && ok;
	return rebuilt(what, blue) && ok;
}

static bool pair(const struct happening *a, const struct happening *b, enum between gap,
		 const char *what)
{
	bool ok = true;

	if (gap == HELD)
		bgp_evpn_hold_take();
	a->act();
	ok = audited(what) && ok;
	if (gap == RUN) {
		drain_all();
		ok = as_due(what) && ok;
	}
	b->act();
	ok = audited(what) && ok;
	if (gap == HELD) {
		bgp_evpn_hold_release();
		ok = audited(what) && ok;
	}
	drain_all();
	return ends_as_due(what) && ok;
}

static void pair_cases(void)
{
	char name[200], what[400];
	bool ok;

	for (enum mode mode = M_BEST; mode <= M_GATEWAY; mode++)
		for (int deferred = 0; deferred < 2; deferred++)
			for (enum between gap = RUN; gap <= HELD; gap++)
				for (size_t i = 0; i < array_size(events); i++) {
					snprintfrr(name, sizeof(name), "%s%s%s: %s",
						   mode_names[mode], deferred ? ", deferred" : "",
						   between_names[gap], events[i].name);
					ok = true;
					for (size_t j = 0; j < array_size(events); j++) {
						snprintfrr(what, sizeof(what), "%s, then %s", name,
							   events[j].name);
						restart(mode, deferred);
						ok = pair(&events[i], &events[j], gap, what) && ok;
					}
					check(name, ok);
				}
}

/* In a hold what takes a route away acts at once, whatever waits. */

static void hold_take(void)
{
	bgp_evpn_hold_take();
	now.held = true;
}

static void hold_release(void)
{
	bgp_evpn_hold_release();
	now.held = false;
}

static void check_mode(enum mode mode, const char *name, bool ok)
{
	char full[200];

	snprintfrr(full, sizeof(full), "%s: %s", mode_names[mode], name);
	check(full, ok);
}

static void at_once_cases(void)
{
	const struct prefix dflt = prefix_of(P_DEFAULT, 0);
	bool ok;

	for (enum mode mode = M_BEST; mode <= M_GATEWAY; mode++) {
		for (int held = 0; held < 2; held++) {
			const char *when = held ? "in a hold" : "while the queue waits";
			char name[200];

			/* each with a change of a path that waits in the queue */
			restart(mode, false);
			if (held)
				hold_take();
			path_changes();
			red_l3vni_del();
			ok = live_is(P_ONE, 0) && live_is(P_BESIDE, 0) && audited("the L3VNI ends");
			if (held)
				hold_release();
			drain_all();
			snprintfrr(name, sizeof(name), "%s the end of the L3VNI takes every route",
				   when);
			check_mode(mode, name, ends_as_due(name) && ok);

			restart(mode, false);
			if (held)
				hold_take();
			path_changes();
			mode_off();
			ok = live_is(P_ONE, 0) && live_is(P_BESIDE, 0) && audited("the export off");
			if (held)
				hold_release();
			drain_all();
			snprintfrr(name, sizeof(name),
				   "%s an export that goes off takes every route", when);
			check_mode(mode, name, ends_as_due(name) && ok);

			/* the selected path is removed, its successor not chosen */
			restart(mode, false);
			other_path_comes();
			drain_all();
			if (held)
				hold_take();
			path_goes();
			rd_new();
			ok = audited("a new RD");
			if (mode == M_BEST || held)
				ok = live_is(P_ONE, 0) && ok;
			if (held)
				hold_release();
			drain_all();
			snprintfrr(name, sizeof(name),
				   "%s a new RD leaves no route under the old one", when);
			check_mode(mode, name, ends_as_due(name) && live_is(P_ONE, 1) && ok);
		}

		restart(mode, false);
		hold_take();
		path_goes();
		/* the removed path is reaped here, the pass behind it is held */
		drain_all();
		ok = live_is(P_ONE, 0) && live_is(P_BESIDE, 1);
		hold_release();
		drain_all();
		check_mode(mode, "in a hold a path that goes takes its route along",
			   ends_as_due("a path goes in a hold") && ok);

		restart(mode, false);
		default_on();
		zebra_comes();
		ok = live_is(P_DEFAULT, 1) && live_is(P_ZEBRA, 1);
		hold_take();
		default_off();
		zebra_goes();
		ok = live_is(P_DEFAULT, 0) && live_is(P_ZEBRA, 0) && ok;
		hold_release();
		drain_all();
		check_mode(mode, "in a hold a route without a path goes with what published it",
			   ends_as_due("the sources without a path go in a hold") && ok);

		restart(mode, false);
		hold_take();
		default_on();
		zebra_comes();
		ok = live_is(P_DEFAULT, 0) && live_is(P_ZEBRA, 0);
		hold_release();
		ok = live_is(P_DEFAULT, 1) && live_is(P_ZEBRA, 1) && ok;
		check_mode(mode, "a route without a path comes with the release",
			   ends_as_due("the sources without a path come in a hold") && ok);

		/* the map of the end of the hold judges, no other one before it */
		restart(mode, false);
		default_on();
		zebra_comes();
		drain_all();
		hold_take();
		map_deny_zero();
		default_on();
		zebra_comes();
		bgp_evpn_type5_unsourced_ask(red, AFI_IP, &dflt);
		ok = live_is(P_DEFAULT, 1) && live_is(P_ZEBRA, 1);
		map_goes();
		hold_release();
		check_mode(mode, "a map that denies for a moment of a hold takes no route",
			   ends_as_due("a map that denies in a hold and goes") && ok);
	}
}

/* What the release exports of a prefix whose paths the hold changed. */

static uint32_t metric_of(enum prefix_name name, unsigned int f)
{
	unsigned int strays;
	struct found *found = routes_of(red, &strays);
	struct prefix p = prefix_of(name, f), of;
	uint32_t metric = 0;

	for (unsigned int i = 0; i < darr_len(found); i++) {
		ip_prefix_from_type5_prefix(&found[i].evp, &of);
		if (prefix_same(&p, &of))
			metric = found[i].attr->med;
	}
	darr_free(found);
	return metric;
}

/* The attribute of the route without a path of name, interned here, or NULL. */
static struct attr *unsourced_attr(enum prefix_name name, unsigned int f)
{
	unsigned int n, strays;
	struct found *found = routes_of(red, &strays);
	const struct found *r = route_of(found, NULL, name, f, &n);
	struct attr *attr = n == 1 ? bgp_attr_intern(r->attr) : NULL;

	darr_free(found);
	return attr;
}

/* A tenant's map says of a route without a path what it says of one with a path. */
static void unsourced_map_cases(void)
{
	bool ok;

	for (enum mode mode = M_BEST; mode <= M_GATEWAY; mode++) {
		restart(mode, false);
		default_on();
		zebra_comes();
		map_deny_zero();
		ok = live_is(P_DEFAULT, 0) && live_is(P_ZEBRA, 0);
		map_metric();
		ok = metric_of(P_DEFAULT, 0) == now.map_metric &&
		     metric_of(P_ZEBRA, 1) == now.map_metric && ok;
		map_edited();
		ok = metric_of(P_DEFAULT, 1) == now.map_metric &&
		     metric_of(P_ZEBRA, 0) == now.map_metric && ok;
		map_goes();
		ok = metric_of(P_DEFAULT, 0) == 0 && live_is(P_DEFAULT, 1) && ok;
		check_mode(mode, "the export map decides over a route without a path",
			   ends_as_due("a map and the sources without a path") && ok);

		/* as at a start: one commit has the L3VNI, the default route and its map */
		for (int denied = 0; denied <= 1; denied++) {
			restart(mode, false);
			red_l3vni_del();
			drain_all();
			hold_take();
			attrs_made = 0;
			red_l3vni_add();
			default_on();
			zebra_comes();
			if (denied)
				map_deny_zero();
			else
				map_metric();
			ok = live_is(P_DEFAULT, 0) && live_is(P_ZEBRA, 0) && !attrs_made;
			hold_release();
			ok = live_is(P_DEFAULT, !denied) && live_is(P_ZEBRA, !denied) && ok;
			if (!denied)
				ok = metric_of(P_DEFAULT, 0) == now.map_metric &&
				     metric_of(P_DEFAULT, 1) == now.map_metric && ok;
			drain_all();
			check_mode(mode,
				   denied ? "the release of a start makes no route that the map denies"
					  : "the release of a start makes the route that the map gives",
				   ends_as_due("a start with a map and a default route") && ok);
		}
	}
}

/* Each setting that a route without a path carries reaches both kinds of them. */
static void unsourced_setting_cases(void)
{
	static const struct happening settings[] = {
		{ "another export route target", export_target_moves },
		{ "another primary IP", primary_ip_moves },
		{ "another primary MAC", primary_mac_moves },
		{ "another router MAC", router_mac_moves },
		{ "no primary IP and MAC", primary_off },
		{ "the primary IP and MAC again", primary_on },
	};
	static const enum prefix_name names[] = { P_ZEBRA, P_DEFAULT };
	struct attr *was, *is;
	char name[200];
	bool ok;

	primary_ip_moves();
	primary_mac_moves();
	for (unsigned int i = 0; i < 2 * array_size(settings); i++) {
		const struct happening *setting = &settings[i / 2];
		bool held = i % 2;

		/* the routes of a hold are those of the setting before it */
		restart(M_OFF, false);
		if (setting->act == primary_on || setting->act == router_mac_moves)
			primary_off();
		else
			primary_on();
		default_on();
		zebra_comes();
		drain_all();
		ok = as_due("the routes without a path");
		for (unsigned int n = 0; n < array_size(names); n++)
			for (unsigned int f = 0; f < N_FAMILIES; f++) {
				was = unsourced_attr(names[n], f);
				given("a route without a path", was);
				if (held)
					hold_take();
				setting->act();
				if (held)
					hold_release();
				drain_all();
				is = unsourced_attr(names[n], f);
				if (!is || is == was) {
					printf("  %s, %s: the attribute is the old one\n",
					       setting->name, prefixes[names[n]][f]);
					ok = false;
				}
				ok = as_due(setting->name) && ok;
				if (is)
					bgp_attr_unintern(&is);
				bgp_attr_unintern(&was);
				/* the values that alternate move again, the others go back */
				if (setting->act == primary_off)
					primary_on();
				else if (setting->act == primary_on)
					primary_off();
				drain_all();
			}
		snprintfrr(name, sizeof(name), "routes without a path: %s%s", setting->name,
			   held ? ", in a hold" : "");
		check(name, ends_as_due(name) && ok);
	}
	primary_on();
}

/* Two bridge domains have a prefix, the tenant has one route of it: the audit counts one. */
static void subnet_twice_case(void)
{
	struct bgp_copy_audit audit;
	struct zapi_evpn_name name;
	struct ipaddr ip;
	bool ok;

	restart(M_OFF, false);
	primary_on();
	zebra_comes();
	zapi_evpn_name_l2(&name, "dc", "bd200", "RED", 200);
	for (unsigned int f = 0; f < N_FAMILIES; f++) {
		struct prefix p = prefix_of(P_ZEBRA, f);

		bgp_model_evpn_subnet(&name, &p, true);
	}
	drain_all();
	ok = as_due("a prefix of two bridge domains");

	/* another primary IP that nobody was asked for: each route is another one then */
	ip = red->evpn_info->pip_ip;
	str2ipaddr("192.0.2.99", &red->evpn_info->pip_ip);
	bgp_copy_audit(&audit, NULL, NULL);
	red->evpn_info->pip_ip = ip;
	if (audit.type5_not_as_due != N_FAMILIES)
		printf("  counted %u\n", audit.type5_not_as_due);
	check("a prefix of two bridge domains: the audit counts its route once",
	      ok && audit.type5_not_as_due == N_FAMILIES);

	zebra_goes();
	now.zebra = true;
	ok = as_due("one of them has it");
	for (unsigned int f = 0; f < N_FAMILIES; f++) {
		struct prefix p = prefix_of(P_ZEBRA, f);

		bgp_model_evpn_subnet(&name, &p, false);
	}
	now.zebra = false;
	check("a prefix of two bridge domains: the last one takes the route along",
	      ends_as_due("none of them has it") && ok);
}

static void release_cases(void)
{
	bool ok;

	for (enum mode mode = M_BEST; mode <= M_GATEWAY; mode++) {
		restart(mode, false);
		path_goes();
		drain_all();
		hold_take();
		other_path_comes();
		path_comes();
		drain_all();
		ok = live_is(P_ONE, 0);
		hold_release();
		ok = live_is(P_ONE, mode == M_BEST ? 1 : 2) && ok;
		if (mode == M_BEST)
			ok = metric_of(P_ONE, 0) == 10 && metric_of(P_ONE, 1) == 10 && ok;
		check_mode(mode, "two paths that came in a hold: the selected one, or both",
			   ends_as_due("two paths come in a hold") && ok);

		restart(mode, false);
		other_path_comes();
		drain_all();
		hold_take();
		path_changes();
		drain_all();
		hold_release();
		ok = live_is(P_ONE, mode == M_BEST ? 1 : 2);
		if (mode == M_BEST)
			ok = metric_of(P_ONE, 0) == 20 && metric_of(P_ONE, 1) == 20 && ok;
		check_mode(mode, "the selected path moved in a hold: the new one, or both",
			   ends_as_due("the selected path moves in a hold") && ok);

		restart(mode, false);
		damped();
		reused();
		drain_all();
		ok = live_is(P_ONE, 1);
		hold_take();
		path_goes();
		drain_all();
		given("a path kept as history",
		      path_of(first, P_ONE, 0) &&
			      CHECK_FLAG(path_of(first, P_ONE, 0)->flags, BGP_PATH_HISTORY));
		hold_release();
		ok = live_is(P_ONE, 0) && ok;
		check_mode(mode, "a path kept as history has no route at the release",
			   ends_as_due("a path becomes history in a hold") && ok);

		restart(mode, false);
		hold_take();
		other_path_comes();
		mode_off();
		drain_all();
		hold_release();
		ok = !live_all(red);
		check_mode(mode, "a path that came in a hold that turned the export off has none",
			   ends_as_due("the export off in a hold") && ok);

		restart(mode, false);
		hold_take();
		map_deny();
		hold_release();
		ok = live_is(P_ONE, 0) && live_is(P_BESIDE, 0);
		check_mode(mode, "a map that denies, set in a hold: the route goes at the release",
			   ends_as_due("a map that denies in a hold") && ok);
	}
}

/*
 * Behind a graceful restart. What an event does is there before any queue
 * runs in gateway mode, and at the end of the deferral in best path mode.
 */
static void deferred_cases(void)
{
	struct work_queue *queue = red->process_queue;
	struct bgp_path_info *pi;
	bool ok;

	restart(M_GATEWAY, true);
	given("the prefix is deferred",
	      CHECK_FLAG(path_of(first, P_ONE, 0)->net->flags, BGP_NODE_SELECT_DEFER));
	ok = live_is(P_ONE, 1);
	path_goes();
	ok = live_is(P_ONE, 0) && ok;
	path_comes();
	ok = live_is(P_ONE, 1) && ok;
	/* the copies of BLUE, whose table waits for nobody */
	drain_all();
	check("gateway IP, deferred: a path has its route at once, and none once it goes",
	      ends_as_due("a deferred path") && ok);

	restart(M_BEST, true);
	ok = live_is(P_ONE, 0);
	defer_end();
	drain_all();
	ok = live_is(P_ONE, 1) && ok;
	check("best path, deferred: the route comes with the end of the deferral",
	      ends_as_due("a deferred path") && ok);

	restart(M_GATEWAY, true);
	announce(first, P_ONE, 20);
	summary_one_med();
	pi = path_of(first, P_ONE, 0);
	given("a path that changed before", CHECK_FLAG(pi->flags, BGP_PATH_ATTR_CHANGED));
	ok = live_is(P_ONE, 1) && live_is(P_BESIDE, 1);
	beside_changes();
	ok = live_is(P_ONE, 0) && live_is(P_BESIDE, 0) && ok;
	beside_matches();
	ok = live_is(P_ONE, 1) && live_is(P_BESIDE, 1) && ok;
	drain_all();
	check("gateway IP, deferred: another prefix's metric starts and ends the suppression",
	      ends_as_due("a deferred path suppressed and let go") && ok);

	restart(M_GATEWAY, true);
	other_path_comes();
	summary_only();
	ok = live_is(P_ONE, 0);
	/* without a queue the clear reaps at once, paths that nothing marked before */
	red->process_queue = NULL;
	for (unsigned int f = 0; f < N_FAMILIES; f++)
		bgp_clear_route_remove(first, afis[f], SAFI_UNICAST);
	red->process_queue = queue;
	given("the clear has reaped", !path_of(first, P_ONE, 0));
	drain_all();
	check("gateway IP, deferred: the neighbor of a suppressed path is cleared",
	      ends_as_due("a clear of a suppressed path") && live_is(P_ONE, 0) && ok);
}

/* The routes of RED that no neighbor sends, beside the paths of its neighbors. */

static void network_set(uint32_t metric)
{
	struct bgp_static *network = bgp_static_new();
	struct prefix p;

	network->igpmetric = metric;
	network->label_index = BGP_INVALID_LABEL_INDEX;
	for (unsigned int f = 0; f < N_FAMILIES; f++) {
		p = prefix_of(P_ONE, f);
		bgp_static_update(red, &p, network, afis[f], SAFI_UNICAST);
	}
	bgp_static_free(network);
}

static void network_comes(void)
{
	network_set(40);
}

static void network_changes(void)
{
	network_set(41);
}

static void network_goes(void)
{
	struct prefix p;

	for (unsigned int f = 0; f < N_FAMILIES; f++) {
		p = prefix_of(P_ONE, f);
		bgp_static_withdraw(red, &p, afis[f], SAFI_UNICAST, NULL);
	}
}

static void redistributed(uint32_t metric)
{
	static const union g_addr nowhere;
	struct prefix p;

	for (unsigned int f = 0; f < N_FAMILIES; f++) {
		p = prefix_of(P_ONE, f);
		bgp_redist_add(red, afis[f], ZEBRA_ROUTE_STATIC, 0);
		bgp_redistribute_add(red, &p, &nowhere, 0, NEXTHOP_TYPE_IFINDEX, 0,
				     BLACKHOLE_UNSPEC, metric, ZEBRA_ROUTE_STATIC, 0, 0, 0, NULL);
	}
}

static void redistributed_comes(void)
{
	redistributed(50);
}

static void redistributed_changes(void)
{
	redistributed(51);
}

static void redistributed_goes(void)
{
	struct prefix p;

	for (unsigned int f = 0; f < N_FAMILIES; f++) {
		p = prefix_of(P_ONE, f);
		bgp_redistribute_delete(red, &p, ZEBRA_ROUTE_STATIC, 0);
	}
}

/* A path of a neighbor that defers the selection of the summary's prefix. */
static void beside_the_summary_comes(void)
{
	announce(second, P_SUMMARY, 5);
}

/* It suppresses nothing. Its origin is the worst one of its contributors. */
static void summary_beside_all(void)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct prefix p;

	for (unsigned int f = 0; f < N_FAMILIES; f++) {
		p = prefix_of(P_SUMMARY, f);
		(void)bgp_af_aggregate_set(red, afis[f], SAFI_UNICAST, &p, NULL, false,
					   AGGREGATE_AS_UNSET, BGP_ORIGIN_UNSPECIFIED, false, NULL,
					   false, false, 0, &out);
	}
	bgp_cfg_out_fini(&out);
}

/* Withdrawn once, a path with dampening is not suppressed. */
static void dampening_on(void)
{
	for (unsigned int f = 0; f < N_FAMILIES; f++)
		bgp_damp_enable(red, afis[f], SAFI_UNICAST, 900, 750, 2000, 3600);
}

/* The destination of P_ONE in BLUE, which has the imports of RED's paths. */
static struct bgp_dest *blue_dest(unsigned int f)
{
	struct prefix p = prefix_of(P_ONE, f);
	struct bgp_dest *dest = bgp_node_lookup(blue->rib[afis[f]][SAFI_UNICAST], &p);

	given("BLUE has imports of the prefix", dest && bgp_dest_get_bgp_path_info(dest));
	bgp_dest_unlock_node(dest);
	return dest;
}

/*
 * In a deferral an event asks for the path that it names and no other. So each
 * writer of a path is to name the one it wrote, in RED and as an import in BLUE.
 */
static void deferred_writer_cases(void)
{
	static const struct happening writers[] = {
		{ "a network comes", network_comes },
		{ "a path changes", path_changes },
		{ "a redistributed route comes", redistributed_comes },
		{ "a network changes", network_changes },
		{ "another path of the prefix changes", other_path_changes },
		{ "a redistributed route changes", redistributed_changes },
		{ "a path goes", path_goes },
		{ "a network goes", network_goes },
		{ "a path comes", path_comes },
		{ "a redistributed route goes", redistributed_goes },
		{ "another path of the prefix goes", other_path_goes },
		{ "a path beside the summary comes", beside_the_summary_comes },
		{ "a summary comes", summary_beside_all },
		{ "the origin of the summary changes", redistributed_comes },
		{ "the summary goes", summary_goes },
		{ "dampening comes", dampening_on },
		{ "a path goes and dampening keeps it", path_goes },
		{ "a path that dampening kept is back", path_comes },
	};
	char name[200];
	bool ok;

	restart(M_GATEWAY, true);
	other_path_comes();
	drain_all();
	for (unsigned int f = 0; f < N_FAMILIES; f++) {
		given("the prefix is deferred",
		      CHECK_FLAG(path_of(first, P_ONE, f)->net->flags, BGP_NODE_SELECT_DEFER));
		bgp_dest_defer(blue_dest(f));
	}
	for (size_t i = 0; i < array_size(writers); i++) {
		writers[i].act();
		ok = tenant_as_due(writers[i].name, red);
		drain_all();
		snprintfrr(name, sizeof(name), "gateway IP, deferred in both tenants: %s",
			   writers[i].name);
		check(name, as_due(writers[i].name) && ok);
	}
	for (unsigned int f = 0; f < N_FAMILIES; f++) {
		struct bgp_dest *dest = blue_dest(f);

		bgp_dest_defer_end(dest);
		bgp_process(blue, dest, NULL, afis[f], SAFI_UNICAST);
	}
	withdraw(second, P_SUMMARY);
	redistributed_goes();
	for (unsigned int f = 0; f < N_FAMILIES; f++)
		bgp_redistribute_unset(red, afis[f], ZEBRA_ROUTE_STATIC, 0);
	drain_all();
	check("gateway IP, deferred in both tenants: the deferral ends",
	      ends_as_due("the end of both deferrals"));
}

/*
 * Another PE uses RED's RD: its path defers the selection of the destination
 * of RED's route, so a removed route is not reaped.
 */
static void foreign_path_case(void)
{
	struct event **timer = &base->gr_info[AFI_L2VPN][SAFI_EVPN].t_select_deferral;
	static const char *const rds[] = { "65001:4000", "65001:99" };
	static const char foreign[] = "65001:7";
	struct bgp_rib_iter it;
	struct prefix_rd prd;
	struct bgp_dest *dest;
	unsigned int i;
	bool ok = true;

	restart(M_GATEWAY, false);
	path_goes();
	drain_all();
	SET_FLAG(leaf->cap, PEER_CAP_RESTART_ADV | PEER_CAP_RESTART_RCV |
				    PEER_CAP_GRACEFUL_RESTART_R_BIT_ADV);
	SET_FLAG(leaf->flags, PEER_FLAG_GRACEFUL_RESTART);
	event_add_timer(bm->master, never, NULL, 36000, timer);
	for (i = 0; i < array_size(rds); i++) {
		given("an RD", str2prefix_rd(rds[i], &prd) == 1);
		leaf_says(P_ONE, &prd, foreign, true);
	}
	path_comes();
	drain_all();
	for (i = 0; i < 3; i++) {
		rd_new();
		drain_all();
		ok = as_due("a new RD") && live_is(P_ONE, 1) && ok;
		rd_first();
		drain_all();
		ok = as_due("the first RD") && live_is(P_ONE, 1) && ok;
	}
	check("another PE's path defers the route: one is live after each new RD", ok);
	path_goes();
	drain_all();
	ok = as_due("the path goes") && live_is(P_ONE, 0);
	path_comes();
	drain_all();
	ok = as_due("the path is back") && live_is(P_ONE, 1) && ok;
	rd_new();
	path_goes();
	drain_all();
	ok = as_due("the path goes behind a new RD") && live_is(P_ONE, 0) && ok;
	/*
	 * A path that is not the selected one is reaped before the pass runs.
	 * Its live route is the older one of two, then the newer one.
	 */
	path_comes();
	for (i = 0; i < 2; i++) {
		rd_first();
		other_path_comes();
		drain_all();
		rd_new();
		drain_all();
		if (i == 0)
			rd_first();
		drain_all();
		other_path_goes();
		drain_all();
		ok = as_due("the path goes with two routes") && live_is(P_ONE, 1) && ok;
	}
	path_goes();
	drain_all();
	check("another PE's path defers the route: none is live once the path goes", ok);

	event_cancel(timer);
	UNSET_FLAG(leaf->cap, PEER_CAP_RESTART_ADV | PEER_CAP_RESTART_RCV |
				      PEER_CAP_GRACEFUL_RESTART_R_BIT_ADV);
	UNSET_FLAG(leaf->flags, PEER_FLAG_GRACEFUL_RESTART);
	for (dest = bgp_rib_first(&it, base->rib[AFI_L2VPN][SAFI_EVPN]); dest;
	     dest = bgp_rib_next(&it))
		if (CHECK_FLAG(dest->flags, BGP_NODE_SELECT_DEFER)) {
			bgp_dest_defer_end(dest);
			bgp_process(base, dest, bgp_dest_get_bgp_path_info(dest), AFI_L2VPN,
				    SAFI_EVPN);
		}
	drain_all();
	for (i = 0; i < array_size(rds); i++) {
		(void)str2prefix_rd(rds[i], &prd);
		leaf_says(P_ONE, &prd, foreign, false);
	}
	drain_all();
	check("another PE's path defers the route: the end of it", ends_as_due("the end"));
}

/*
 * The host of a MAC/IP route moves from one VTEP to another, whose route has a higher
 * number, and the old one is not withdrawn. BLUE has a copy of both behind RED.
 */
static bool moving_has(const char *what, unsigned int paths, unsigned int routes)
{
	unsigned int n[2][N_FAMILIES] = {}, strays;
	struct found *found = routes_of(blue, &strays);
	struct bgp_path_info *pi;
	struct bgp_dest *dest;
	struct prefix p, of;
	bool ok = true;

	for (unsigned int f = 0; f < N_FAMILIES; f++) {
		(void)str2prefix(moving[f], &p);
		dest = bgp_node_lookup(blue->rib[afis[f]][SAFI_UNICAST], &p);
		for (pi = dest ? bgp_dest_get_bgp_path_info(dest) : NULL; pi; pi = pi->next)
			n[0][f] += !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED);
		if (dest)
			bgp_dest_unlock_node(dest);
		for (unsigned int i = 0; i < darr_len(found); i++) {
			ip_prefix_from_type5_prefix(&found[i].evp, &of);
			n[1][f] += prefix_same(&p, &of);
		}
		if (n[0][f] != paths || n[1][f] != routes) {
			printf("  %s: %u paths and %u routes of %s, not %u and %u\n", what,
			       n[0][f], n[1][f], moving[f], paths, routes);
			ok = false;
		}
	}
	darr_free(found);
	return ok;
}

static void moved_host_cases(void)
{
	static const char *const rds[] = { "192.0.2.2:5", "192.0.2.3:5" };
	bool ok;

	for (enum mode mode = M_BEST; mode <= M_GATEWAY; mode++) {
		restart(mode, false);
		vtep_says(rds[0], 1, false, true);
		drain_all();
		ok = moving_has("one VTEP", 1, 1);
		vtep_says(rds[1], 1, false, true);
		drain_all();
		ok = moving_has("two VTEPs with one number", 2, mode == M_BEST ? 1 : 2) && ok;
		vtep_says(rds[1], 2, false, true);
		drain_all();
		ok = moving_has("it has moved to the second", 2, 1) && ok;
		vtep_says(rds[0], 3, false, true);
		drain_all();
		ok = moving_has("it has moved back", 2, 1) && ok;
		vtep_says(rds[0], 3, false, false);
		drain_all();
		ok = moving_has("the first one withdraws", 1, 1) && ok;
		vtep_says(rds[1], 2, false, false);
		drain_all();
		ok = moving_has("both have withdrawn", 0, 0) && ok;
		check_mode(mode, "a host moves behind a leak", ok);
	}

	/* the copy of the second one follows a change of the flag alone */
	restart(M_GATEWAY, false);
	vtep_says(rds[0], 0, true, true);
	vtep_says(rds[1], 0, false, true);
	drain_all();
	ok = moving_has("the first one is static", 2, 1);
	vtep_says(rds[1], 0, true, true);
	drain_all();
	ok = moving_has("both are static", 2, 2) && ok;
	vtep_says(rds[0], 0, false, true);
	drain_all();
	ok = moving_has("the second one is static", 2, 1) && ok;
	vtep_says(rds[0], 0, false, false);
	vtep_says(rds[1], 0, false, false);
	drain_all();
	check_mode(M_GATEWAY, "a route becomes static behind a leak",
		   moving_has("both have withdrawn", 0, 0) && ok);
}

/*
 * Random sequences, a hold open now and then. The numbers are the same in each
 * run. No path is damped: what ends with a damped path that a copy still holds
 * is not a question of its IP prefix route.
 */
static uint32_t random_state;

static uint32_t random_below(uint32_t n)
{
	random_state = random_state * 1664525 + 1013904223;
	return (random_state >> 16) % n;
}

static bool random_sequence(uint32_t seed)
{
	const struct happening *e;
	unsigned int held = 0;
	char what[200];
	bool ok = true;

	random_state = seed;
	restart(seed % 2 ? M_BEST : M_GATEWAY, random_below(3) == 0);
	for (unsigned int i = 0; ok && i < 60; i++) {
		if (!held && random_below(8) == 0) {
			hold_take();
			held = 1 + random_below(4);
		}
		do
			e = &events[random_below(array_size(events))];
		while (e->act == damped);
		e->act();
		snprintfrr(what, sizeof(what), "seed %u, step %u: %s", seed, i, e->name);
		ok = audited(what);
		if (held && --held == 0) {
			hold_release();
			ok = audited(what) && ok;
		}
		if (!held && random_below(3) == 0) {
			drain_all();
			ok = as_due(what) && ok;
		}
	}
	if (now.held)
		hold_release();
	drain_all();
	return ends_as_due("the end of a sequence") && ok;
}

static void random_cases(void)
{
	bool ok = true;

	for (uint32_t seed = 1; seed <= 200; seed++)
		ok = random_sequence(seed) && ok;
	check("random sequences", ok);
}

/* The instances. */

#define NEIGHBOR(address)                                                                         \
	"{\"address\":\"" address "\",\"remote-as\":65010,\"address-family\":{"                   \
	"\"ipv4-unicast\":{\"admin-state\":\"enable\"},"                                          \
	"\"ipv6-unicast\":{\"admin-state\":\"enable\"}}}"
#define EXPORT_RD                                                                                 \
	"{\"vpn-leaking\":{\"export-route-distinguisher\":{\"as2\":{\"administrator\":65001,"     \
	"\"assigned-number\":10}}}}"
#define FROM_RED "{\"vpn-leaking\":{\"import-from-instance\":[{\"instance\":\"RED\"}]}}"
#define RED_TENANT                                                                                \
	",{\"name\":\"RED\",\"linux-vrf\":\"RED\",\"type\":\"tenant\",\"frr-bgp:bgp\":{"          \
	"\"autonomous-system\":65001,\"address-family\":{\"ipv4-unicast\":" EXPORT_RD             \
	",\"ipv6-unicast\":" EXPORT_RD "},\"neighbor\":[" NEIGHBOR("10.0.1.1") "," NEIGHBOR(      \
		"10.0.1.2") "]},\"frr-services:l3vpn\":{\"domain\":[{\"name\":\"dc\",\"evpn\":{"  \
			    "\"l3vni\":4000"
#define RED_TENANT_END "}}]}}"
/* it has the subnet that zebra names */
#define RED_BRIDGE_DOMAIN                                                                         \
	",\"vpls\":[{\"name\":\"bd100\",\"vrf\":\"RED\",\"domain\":[{\"name\":\"dc\",\"evpn\":{"  \
	"\"vni\":100}}]},{\"name\":\"bd200\",\"vrf\":\"RED\",\"domain\":[{\"name\":\"dc\","       \
	"\"evpn\":{\"vni\":200}}]}]"

/* What the tree says of the export of a tenant in both families. */
static const char *exported_json(char *json, size_t size, enum mode mode, bool dflt)
{
	const char *gateway = mode == M_GATEWAY ? ",\"gateway-ip\":\"enable\"" : "";
	const char *originate = dflt ? ",\"originate-default-route\":\"enable\"" : "";

	json[0] = '\0';
	if (mode != M_OFF)
		snprintfrr(json, size,
			   ",\"ip-prefix-routes\":{"
			   "\"ipv4\":{\"advertise\":\"enable\"%s%s},\"ipv6\":{\"advertise\":\"enable\"%s%s}}",
			   gateway, originate, gateway, originate);
	return json;
}

#define EVPN_FAMILY ",\"address-family\":{\"l2vpn-evpn\":{\"admin-state\":\"enable\"}}"

static bool tree_committed(bool with_red, const char *underlay, enum mode exported)
{
	static const char tree[] =
		"{\"frr-services:services\":{\"domain\":[{"
		"\"name\":\"dc\",\"underlay-vrf\":\"%s\",\"transport\":{"
		"\"vxlan\":{}}}]%s},\"frr-vrf:vrf\":[{"
		"\"name\":\"default\",\"type\":\"underlay\",\"frr-bgp:bgp\":{"
		"\"autonomous-system\":65001,\"router-id\":\"192.0.2.1\",\"neighbor\":[{"
		"\"address\":\"192.0.2.2\",\"remote-as\":65001%s}]}},{"
		"\"name\":\"OTHER\",\"linux-vrf\":\"OTHER\",\"type\":\"underlay\",\"frr-bgp:bgp\":{"
		"\"autonomous-system\":65001,\"router-id\":\"192.0.2.3\"}},{"
		"\"name\":\"BLUE\",\"linux-vrf\":\"BLUE\",\"type\":\"tenant\",\"frr-bgp:bgp\":{"
		"\"autonomous-system\":65001,\"address-family\":{"
		"\"ipv4-unicast\":%s,\"ipv6-unicast\":%s}},\"frr-services:l3vpn\":{"
		"\"domain\":[{\"name\":\"dc\",\"evpn\":{\"l3vni\":4001%s}}]}}%s%s%s]}";
	const char *from = with_red ? FROM_RED : "{}";
	/* only the instance with the role has the family */
	const char *family = strcmp(underlay, "default") ? "" : EVPN_FAMILY;
	char red_exports[400], blue_exports[400];
	char json[4096];

	snprintfrr(json, sizeof(json), tree, underlay, with_red ? RED_BRIDGE_DOMAIN : "", family,
		   from, from, exported_json(blue_exports, sizeof(blue_exports), exported, false),
		   with_red ? RED_TENANT : "",
		   with_red ? exported_json(red_exports, sizeof(red_exports), exported, true) : "",
		   with_red ? RED_TENANT_END : "");
	return model_committed(json);
}

static struct peer *neighbor(struct bgp *bgp, const char *address, afi_t afi, safi_t safi)
{
	union sockunion su;
	struct peer *peer;

	str2sockunion(address, &su);
	peer = peer_lookup(bgp, &su);
	given("a peer of the instance", !!peer);
	/* what its session would have brought */
	peer->connection->status = Established;
	peer->afc_nego[afi][safi] = 1;
	peer->remote_id = su.sin.sin_addr;
	return peer;
}

/* The neighbors of RED have no policy. Each commit asks for one. */
static void red_open(void)
{
	UNSET_FLAG(red->flags, BGP_FLAG_EBGP_REQUIRES_POLICY);
}

static void red_found(void)
{
	red = bgp_lookup_by_vrf_id(RED_ID);
	given("RED", !!red);
	red_open();
	first = neighbor(red, "10.0.1.1", AFI_IP, SAFI_UNICAST);
	second = neighbor(red, "10.0.1.2", AFI_IP, SAFI_UNICAST);
	first->afc_nego[AFI_IP6][SAFI_UNICAST] = second->afc_nego[AFI_IP6][SAFI_UNICAST] = 1;
	red_l3vni_add();
	given("RED holds its L3VNI", red->l3vni == RED_L3VNI);
}

static void blue_l3vni_add(void)
{
	struct ethaddr vrr = { .octet = { 0x02, 0, 0, 0, 2, 2 } };
	struct zapi_evpn_name name;
	struct ipaddr vtep;

	zapi_evpn_name_l3(&name, "dc", "BLUE", BLUE_L3VNI);
	str2ipaddr("192.0.2.1", &vtep);
	bgp_model_evpn_l3vni_add(&name, BLUE_ID,
				 &(const struct zapi_evpn_l3_said){ .source = vtep, .own = vrr });
	given("BLUE holds its L3VNI", blue->l3vni == BLUE_L3VNI);
}

/* The EVPN neighbor and its route, which RED imports. */
static void leaf_found(void)
{
	struct prefix_rd prd;

	leaf = neighbor(base, "192.0.2.2", AFI_L2VPN, SAFI_EVPN);
	given("an RD", str2prefix_rd("192.0.2.2:4", &prd) == 1);
	leaf_says(P_EVPN, &prd, "65001:4000", true);
	drain_all();
}

static void start(void)
{
	char gateways[100];
	struct prefix evpn;

	vrf_enable(vrf_get(RED_ID, "RED"));
	vrf_enable(vrf_get(BLUE_ID, "BLUE"));
	vrf_enable(vrf_get(OTHER_ID, "OTHER"));
	if (!tree_committed(true, "default", M_OFF)) {
		printf("refused: %s\n", model_refusal());
		exit(2);
	}
	base = bgp_get_default();
	blue = bgp_lookup_by_vrf_id(BLUE_ID);
	other = bgp_lookup_by_vrf_id(OTHER_ID);
	given("the instances", base && blue && other && model_evpn_instance() == base);
	red_found();
	blue_l3vni_add();

	now.map_metric = 78;
	map_edited();
	policy_put("DENY", "reject metric 10 accept");
	policy_put("DENY0", "reject metric 0 accept");
	policy_put("NEXTHOP", "accept set-metric igp");
	/* each is written into the routes of its own family */
	snprintfrr(gateways, sizeof(gateways),
		   "next-entry set-gateway-ip %s accept set-gateway-ip %s", map_gateways[0],
		   map_gateways[1]);
	policy_put("GATEWAY", gateways);
	policy_put("HOP6", "accept set-next-hop 2001:db8::9");
	policy_put("SUPPRESS", "accept");

	leaf_found();
	for (unsigned int f = 0; f < N_FAMILIES; f++) {
		struct bgp_dest *dest;

		evpn = prefix_of(P_EVPN, f);
		dest = bgp_node_lookup(red->rib[afis[f]][SAFI_UNICAST], &evpn);
		given("RED has an import of EVPN", dest && bgp_dest_get_bgp_path_info(dest));
		bgp_dest_unlock_node(dest);
		dest = bgp_node_lookup(blue->rib[afis[f]][SAFI_UNICAST], &evpn);
		given("BLUE has RED's import of EVPN", dest && bgp_dest_get_bgp_path_info(dest));
		bgp_dest_unlock_node(dest);
	}
}

/* RED imports from the VPN table by a route target, or no more. */
static void red_imports_vpn(bool on)
{
	struct ecommunity *rt = ecommunity_str2com("65001:70", ECOMMUNITY_ROUTE_TARGET, 0);
	struct bgp_vpn_policy_want want;

	for (unsigned int f = 0; f < N_FAMILIES; f++) {
		bgp_vpn_policy_get(red, afis[f], &want);
		want.import_vpn = on;
		want.rt[BGP_VPN_POLICY_DIR_FROMVPN] = on ? rt : NULL;
		bgp_vpn_policy_apply(red, afis[f], &want, NULL);
	}
	ecommunity_free(&rt);
}

static void red_skips(bool on)
{
	for (unsigned int f = 0; f < N_FAMILIES; f++) {
		if (on)
			bgp_evpn_advertise_type5_set(red, afis[f], SAFI_UNICAST, false, NULL, true);
		else
			bgp_evpn_advertise_type5_unset(red, afis[f], SAFI_UNICAST, false, NULL,
						       true);
	}
	now.red_skip = on;
	drain_all();
}

/*
 * A route in VPN form of the EVPN neighbor has a copy in the VPN table, and RED
 * imports that one. It came from EVPN like one with the encapsulation VXLAN:
 * readvertise-evpn-routes disable holds it back, else RED announces it.
 */
static void vpn_form_case(void)
{
	struct prefix_rd prd;

	given("an RD", str2prefix_rd("192.0.2.2:7", &prd) == 1);
	for (enum mode mode = M_BEST; mode <= M_GATEWAY; mode++) {
		restart(mode, false);
		red_imports_vpn(true);
		leaf_says(P_VPN, &prd, "65001:70", true);
		drain_all();
		check_mode(mode, "a route in VPN form is announced again",
			   as_due("a route in VPN form") && live_is(P_VPN, 1));
		red_skips(true);
		check_mode(mode, "a route in VPN form is held back by disable",
			   as_due("disable") && live_is(P_VPN, 0) && live_is(P_ONE, 1));
		leaf_says(P_VPN, &prd, "65001:70", false);
		drain_all();
		leaf_says(P_VPN, &prd, "65001:70", true);
		drain_all();
		check_mode(mode, "a new route in VPN form is held back by disable",
			   as_due("a new route in VPN form") && live_is(P_VPN, 0));
		red_skips(false);
		check_mode(mode, "a route in VPN form is announced again behind disable",
			   as_due("enable") && live_is(P_VPN, 1));
		leaf_says(P_VPN, &prd, "65001:70", false);
		red_imports_vpn(false);
		drain_all();
		check_mode(mode, "a route in VPN form goes", ends_as_due("the end"));
	}
}

/* One commit takes RED away while it has routes of paths and without one. */
static void tenant_end_case(void)
{
	uint64_t generation;
	bool ok;

	for (enum mode mode = M_BEST; mode <= M_GATEWAY; mode++) {
		static struct bgp gone;
		unsigned int strays;
		struct found *found;

		restart(mode, false);
		default_on();
		zebra_comes();
		ok = live_is(P_DEFAULT, 1) && live_is(P_ZEBRA, 1) && live_is(P_ONE, 1);
		generation = red->generation;
		first->connection->status = second->connection->status = Idle;
		given("a tree without RED", tree_committed(false, "default", M_OFF));
		/* only the number and the name are read */
		gone.generation = generation;
		gone.name_pretty = (char *)"RED";
		found = routes_of(&gone, &strays);
		ok = !darr_len(found) && !strays && audited("RED ends") && ok;
		darr_free(found);
		drain(base);
		drain(blue);
		check_mode(mode, "the tenant ends in one commit with every kind of route", ok);

		given("RED again", tree_committed(true, "default", M_OFF));
		now.dflt = now.zebra = false;
		now.l3vni = false;
		red_found();
		mode_set_of(blue, M_OFF);
		rd_first();
		drain_all();
	}
}

/*
 * A commit gives the domain another underlay, while the tenants have routes of
 * paths and without one: no route is left in the table of the instance it ran
 * over, and the other one has them once zebra names the L3VNIs and the
 * subnet of RED's bridge domain again.
 */
static bool role_committed(struct bgp *to, const char *what)
{
	struct bgp *from = model_evpn_instance();
	struct bgp_path_info *pi;
	struct bgp_rib_iter it;
	struct bgp_dest *dest;
	bool ok = true;

	/* no session stands over a change of its families */
	leaf->connection->status = Idle;
	given("another underlay", tree_committed(true, to == base ? "default" : "OTHER", now.mode));
	red_open();
	/* the tree names none */
	now.rd = red->vrf_prd;
	given("the domain moved", model_evpn_instance() == to);
	for (dest = bgp_rib_first(&it, from->rib[AFI_L2VPN][SAFI_EVPN]); dest;
	     dest = bgp_rib_next(&it))
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
			ok = ok && !(route_live(pi) && pi->extra->evpn && pi->extra->evpn->type5);
	ok = audited(what) && ok;
	red_l3vni_add();
	blue_l3vni_add();
	zebra_comes();
	if (to == base)
		leaf_found();
	drain_all();
	return as_due(what) && live_is(P_DEFAULT, 1) && live_is(P_ZEBRA, 1) &&
	       (now.deferred && now.mode == M_BEST ? live_is(P_ONE, 0) : live_is(P_ONE, 1)) && ok;
}

static void role_case(void)
{
	bool ok;

	for (enum mode mode = M_BEST; mode <= M_GATEWAY; mode++)
		for (int deferred = 0; deferred < 2; deferred++) {
			restart(mode, deferred);
			default_on();
			zebra_comes();
			drain_all();
			ok = role_committed(other, "a commit moves the domain");
			/* a path that changed waits for its selection */
			path_changes();
			ok = role_committed(base, "a commit moves the domain back") && ok;
			ok = ends_as_due("the domain moved twice") && ok;
			default_off();
			mode_off();
			given("a tree without an export", tree_committed(true, "default", M_OFF));
			red_open();
			check_mode(mode,
				   deferred ? "a commit moves the domain and back, paths deferred"
					    : "a commit moves the domain and back",
				   ok);
		}
}

/* The live route made from source. */
static struct bgp_path_info *route_from(const struct bgp_path_info *source)
{
	struct bgp_copy_link *link;

	frr_each (bgp_copy_links, &source->copies->links, link)
		if (link->kind == BGP_COPY_TYPE5_EXPORT &&
		    !CHECK_FLAG(link->copy->flags, BGP_PATH_REMOVED))
			return link->copy;
	given("a route of the path", false);
	return NULL;
}

/* The source gets a link-local next hop, or none, of which nobody is told yet */
static void source_hop(struct bgp_path_info *pi, const char *link_local)
{
	struct attr attr;

	bgp_attr_dup_into(&attr, pi->attr);
	bgp_attr_unset(&attr, BGP_ATTR_NEXT_HOP);
	attr.nexthop.s_addr = INADDR_ANY;
	attr.mp_nexthop_len = link_local ? BGP_ATTR_NHLEN_IPV6_GLOBAL : 0;
	memset(&attr.mp_nexthop_global, 0, sizeof(attr.mp_nexthop_global));
	if (link_local)
		given("an address", inet_pton(AF_INET6, link_local, &attr.mp_nexthop_global) == 1);
	bgp_path_attr_set(pi->net, pi, bgp_attr_intern(&attr), BGP_PATH_ATTR_SET_ROUTE);
}

static void source_asked(struct bgp_path_info *pi)
{
	bgp_process(red, pi->net, pi, AFI_IP, SAFI_UNICAST);
	drain_all();
}

static bool says(const struct bgp_path_info *pi, const char *reason)
{
	const char *why = bgp_evpn_type5_no_gateway(route_from(pi));

	if (why && !strcmp(why, reason))
		return true;
	printf("  no gateway IP: %s, not %s\n", why ? why : "no reason", reason);
	return false;
}

/* A route without a gateway IP says why, as it was made. */
static void no_gateway_cases(void)
{
	struct bgp_path_info *pi;
	bool ok;

	restart(M_GATEWAY, false);
	pi = path_of(first, P_ONE, 0);
	source_hop(pi, NULL);
	source_asked(pi);
	ok = says(pi, "noNextHop");
	source_hop(pi, "fe80::9");
	ok = says(pi, "noNextHop") && ok;
	source_asked(pi);
	check("gateway IP: the reason for none waits for the route to be made again",
	      says(pi, "linkLocal") && ok);

	source_hop(pi, NULL);
	source_asked(pi);
	bgp_evpn_advertise_type5_set(red, AFI_IP, SAFI_UNICAST, false, "HOP6", false);
	drain_all();
	ok = says(pi, "otherFamily");
	bgp_evpn_advertise_type5_unset(red, AFI_IP, SAFI_UNICAST, false, "HOP6", false);
	drain_all();
	check("gateway IP: the reason for none is the next hop that the export map gave",
	      says(pi, "noNextHop") && ok);
}

/* The path descends from a received route with a gateway IP, which its attribute still names. */
static void source_index(struct bgp_path_info *pi)
{
	struct bgp_route_evpn *index = XCALLOC(MTYPE_BGP_EVPN_OVERLAY, sizeof(*index));
	struct attr attr;

	index->type = OVERLAY_INDEX_GATEWAY_IP;
	str2ipaddr("192.0.2.77", &index->gw_ip);
	bgp_attr_dup_into(&attr, pi->attr);
	bgp_attr_set_evpn_overlay(&attr, index);
	bgp_path_attr_set(pi->net, pi, bgp_attr_intern(&attr), BGP_PATH_ATTR_SET_ROUTE);
}

/* The gateway IP of a route is none that its source came with. */
static void source_index_cases(void)
{
	static void (*const maps[])(void) = { map_goes, map_metric, map_gateway };
	bool ok;

	for (enum mode mode = M_BEST; mode <= M_GATEWAY; mode++) {
		ok = true;
		for (unsigned int i = 0; i < array_size(maps); i++) {
			struct bgp_path_info *pi;

			restart(mode, false);
			maps[i]();
			pi = path_of(first, P_ONE, 0);
			source_index(pi);
			source_asked(pi);
			ok = as_due("a source with a gateway IP") && ok;
		}
		check_mode(mode, "a route gives up the gateway IP that its source came with", ok);
	}
}

/* The neighbor of the tenant sends a router MAC beside the prefix, as nothing keeps it from. */
static void source_router_mac(struct bgp_path_info *pi)
{
	struct ecommunity_val said = { .val = { ECOMMUNITY_ENCODE_EVPN,
						ECOMMUNITY_EVPN_SUBTYPE_ROUTERMAC, 0x02, 0, 0, 0,
						9, 9 } };
	struct ethaddr mac;
	struct ecommunity *ecom;
	struct attr attr;

	memcpy(&mac, &said.val[2], sizeof(mac));
	bgp_attr_dup_into(&attr, pi->attr);
	ecom = bgp_attr_get_ecommunity(&attr);
	ecom = ecom ? ecommunity_dup(ecom) : ecommunity_new();
	ecommunity_add_val(ecom, &said, true, true);
	bgp_attr_set_ecommunity(&attr, ecom);
	bgp_attr_set_rmac(&attr, &mac);
	bgp_path_attr_set(pi->net, pi, bgp_attr_intern(&attr), BGP_PATH_ATTR_SET_ROUTE);
}

/* The router MAC of a route is the tenant's or none, never that of its source. */
static void source_router_mac_cases(void)
{
	static void (*const maps[])(void) = { map_goes, map_metric, map_gateway };
	bool ok;

	for (enum mode mode = M_BEST; mode <= M_GATEWAY; mode++) {
		ok = true;
		for (unsigned int i = 0; i < array_size(maps); i++) {
			struct bgp_path_info *pi;

			restart(mode, false);
			maps[i]();
			pi = path_of(first, P_ONE, 0);
			source_router_mac(pi);
			source_asked(pi);
			ok = as_due("a source with a router MAC") && ok;
		}
		check_mode(mode, "a route gives up the router MAC that its source came with", ok);
	}
}

/* What a source says for this node alone, no neighbor of the route is told of it */
enum local {
	L_LINK,
	L_LINK_LOCAL,
	L_PREFER_GLOBAL,
	L_NEXT_HOP,
	L_KIND,
	L_DISTANCE,
	L_TABLE,
	L_LABEL_INDEX,
	N_LOCAL,
};
static const char *const locals[N_LOCAL] = {
	[L_LINK] = "the link of the next hop",
	[L_LINK_LOCAL] = "the link-local next hop",
	[L_PREFER_GLOBAL] = "which of its two next hops is used",
	[L_NEXT_HOP] = "the next hop",
	[L_KIND] = "the kind of next hop",
	[L_DISTANCE] = "the distance",
	[L_TABLE] = "the table of zebra",
	[L_LABEL_INDEX] = "the label index",
};

/* pi gets another value of the field, of which nobody is told yet */
static void source_local(struct bgp_path_info *pi, enum local local, unsigned int f)
{
	struct attr attr;

	bgp_attr_dup_into(&attr, pi->attr);
	switch (local) {
	case L_LINK:
		attr.nh_ifindex = 77;
		break;
	case L_LINK_LOCAL:
		inet_pton(AF_INET6, "fe80::77", &attr.mp_nexthop_local);
		attr.nh_lla_ifindex = 77;
		break;
	case L_PREFER_GLOBAL:
		SET_FLAG(attr.nh_flags, BGP_ATTR_NH_MP_PREFER_GLOBAL);
		break;
	case L_NEXT_HOP:
		if (f == 0)
			inet_aton("10.0.0.77", &attr.nexthop);
		else
			inet_pton(AF_INET6, "2001:db8::77", &attr.mp_nexthop_global);
		break;
	case L_KIND:
		attr.nh_type = NEXTHOP_TYPE_BLACKHOLE;
		attr.bh_type = BLACKHOLE_REJECT;
		break;
	case L_DISTANCE:
		attr.distance = 77;
		break;
	case L_TABLE:
		attr.rmap_table_id = 77;
		break;
	case L_LABEL_INDEX:
		attr.label_index = 77;
		break;
	case N_LOCAL:
		break;
	}
	bgp_path_attr_set(pi->net, pi, bgp_attr_intern(&attr), BGP_PATH_ATTR_SET_ROUTE);
}

/*
 * A route is the same as long as what its neighbors are told is: a source that says
 * something else to this node alone makes no update. The next hop is told as the
 * gateway IP, where the mode asks for one.
 */
static void source_local_cases(void)
{
	char name[128];

	for (enum mode mode = M_BEST; mode <= M_GATEWAY; mode++) {
		for (enum local local = 0; local < N_LOCAL; local++) {
			bool ok = true;

			restart(mode, false);
			for (unsigned int f = 0; f < N_FAMILIES; f++) {
				struct bgp_path_info *pi = path_of(first, P_ONE, f), *route;
				const struct attr *before;

				route = route_from(pi);
				before = route->attr;
				source_local(pi, local, f);
				bgp_process(red, pi->net, pi, afis[f], SAFI_UNICAST);
				drain_all();
				ok = route_from(pi) == route &&
				     (route->attr == before) !=
					     (local == L_NEXT_HOP && mode == M_GATEWAY) &&
				     ok;
			}
			snprintfrr(name, sizeof(name), "%s of a source is not told", locals[local]);
			check_mode(mode, name, ok);
		}
	}
}

/* A route is made again where something of it can have changed, and only there. */
static void made_cases(void)
{
	struct bgp_labels labels = { .num_labels = 1 };
	struct bgp_path_info *pi;
	bool ok;

	for (enum mode mode = M_BEST; mode <= M_GATEWAY; mode++) {
		restart(mode, false);
		other_path_comes();
		drain_all();
		attrs_made = 0;
		path_metric();
		drain_all();
		ok = !attrs_made;
		other_path_changes();
		drain_all();
		/* a change of a path that has a route does */
		ok = !attrs_made == (mode == M_BEST) && ok;
		check_mode(mode, "the metric of a next hop makes no route again",
			   ends_as_due("a metric of a next hop") && ok);

		restart(mode, false);
		map_nexthop();
		drain_all();
		path_metric();
		drain_all();
		check_mode(mode, "a map that reads the metric of the next hop is asked again",
			   ends_as_due("a metric that a map reads"));

		/* the walk leaves a selected path that is removed to its selection */
		restart(mode, false);
		map_metric();
		drain_all();
		for (unsigned int f = 0; f < N_FAMILIES; f++) {
			pi = path_of(first, P_ONE, f);
			bgp_path_info_mark_for_delete(pi->net, pi);
			map_goes_of(f);
			bgp_path_info_restore(pi->net, pi);
		}
		now.map = MAP_NONE;
		drain_all();
		check_mode(mode, "a setting changes while the path is gone for a moment",
			   ends_as_due("a path that is back") && live_is(P_ONE, 1));
	}

	/* the numbers of the paths are there whichever comes first, and stay */
	for (int l3vni_first = 0; l3vni_first <= 1; l3vni_first++) {
		restart(M_OFF, false);
		other_path_comes();
		drain_all();
		if (!l3vni_first)
			red_l3vni_del();
		mode_gateway();
		drain_all();
		if (!l3vni_first)
			red_l3vni_add();
		ok = live_is(P_ONE, 2);
		drain_all();
		ok = as_due("the gateway IP mode is set") && live_is(P_ONE, 2) && ok;
		red_l3vni_del();
		drain_all();
		red_l3vni_add();
		drain_all();
		check(l3vni_first
			      ? "gateway IP: the mode behind the L3VNI, each path has its number"
			      : "gateway IP: the mode before the L3VNI, each path has its number",
		      ends_as_due("the L3VNI is back") && live_is(P_ONE, 2) && ok);
	}

	/* a default route of a neighbor beside the one of default-originate */
	restart(M_GATEWAY, false);
	default_on();
	announce(first, P_DEFAULT, 10);
	drain_all();
	ok = as_due("two default routes") && live_is(P_DEFAULT, 2);
	mode_best();
	drain_all();
	ok = as_due("two default routes in best path mode") && live_is(P_DEFAULT, 2) && ok;
	mode_gateway();
	drain_all();
	ok = ends_as_due("two default routes in gateway IP mode") && live_is(P_DEFAULT, 2) && ok;
	mode_best();
	withdraw(first, P_DEFAULT);
	drain_all();
	check("default-originate and a default route of a neighbor in both modes",
	      ends_as_due("a default route withdrawn") && live_is(P_DEFAULT, 1) && ok);

	/* a route that something still holds when it is reaped is not taken back */
	restart(M_GATEWAY, false);
	pi = bgp_path_info_lock(route_from(path_of(first, P_ONE, 0)));
	summary_only();
	drain_all();
	ok = live_is(P_ONE, 0);
	summary_goes();
	drain_all();
	ok = live_is(P_ONE, 1) && route_from(path_of(first, P_ONE, 0)) != pi && ok;
	bgp_path_info_unlock(pi);
	check("gateway IP: a reaped route that is still held is not taken back",
	      ends_as_due("a route that is held") && ok);

	restart(M_GATEWAY, false);
	pi = route_from(path_of(first, P_ONE, 0));
	vni2label(RED_L3VNI + 1, &labels.label[0]);
	bgp_path_labels_set(pi->net, pi, &labels);
	bgp_evpn_type5_vrf_pass(red);
	drain_all();
	check("gateway IP: a walk writes a route again that has another label",
	      ends_as_due("another label"));

	no_gateway_cases();

	restart(M_GATEWAY, true);
	other_path_comes();
	attrs_made = 0;
	path_metric();
	check("gateway IP, deferred: the metric of a next hop makes no route again", !attrs_made);
	drain_all();
	check("gateway IP, deferred: the metric of a next hop",
	      ends_as_due("a metric of a deferred path"));

	/* the first change of the metric leaves a mark, the second finds it there */
	restart(M_GATEWAY, true);
	other_path_comes();
	map_nexthop();
	path_metric();
	path_metric();
	drain_all();
	check("gateway IP, deferred: a map reads each new metric of the next hop",
	      ends_as_due("a metric of a deferred path that a map reads"));

	/* two paths with the mark of a change, which no selection takes */
	restart(M_GATEWAY, true);
	other_path_comes();
	path_changes();
	other_path_changes();
	path_metric();
	attrs_made = 0;
	path_metric();
	check("gateway IP, deferred: a change of one path makes no route of another again",
	      attrs_made == N_FAMILIES);
	attrs_made = 0;
	for (unsigned int f = 0; f < N_FAMILIES; f++)
		bgp_process(red, path_of(first, P_ONE, f)->net, NULL, afis[f], SAFI_UNICAST);
	check("gateway IP, deferred: an event that names no path asks for each",
	      attrs_made == 2 * N_FAMILIES);
	drain_all();
	check("gateway IP, deferred: two paths that changed",
	      ends_as_due("two paths of a deferred prefix"));
}

static void vrf_end(const char *name)
{
	struct vrf *vrf = vrf_lookup_by_name(name);
	struct bgp *held = vrf->info;

	vrf_delete(vrf);
	if (held)
		bgp_unlock(held);
}

int main(int argc, char **argv)
{
	model_process_startup();
	start();

	at_once_cases();
	unsourced_map_cases();
	unsourced_setting_cases();
	subnet_twice_case();
	release_cases();
	deferred_cases();
	deferred_writer_cases();
	foreign_path_case();
	moved_host_cases();
	vpn_form_case();
	tenant_end_case();
	role_case();
	source_index_cases();
	source_router_mac_cases();
	source_local_cases();
	made_cases();
	pair_cases();
	random_cases();

	restart(M_GATEWAY, false);
	default_on();
	zebra_comes();
	first->connection->status = second->connection->status = leaf->connection->status = Idle;
	model_committed(NULL);
	vrf_end("OTHER");
	vrf_end("BLUE");
	vrf_end("RED");
	check("the EVPN instance ends with its tenants", !model_evpn_instance());
	printf("end.\n");
	model_process_shutdown();
	return failed;
}
