// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */
/*
 * What the end, the refresh and the stale mark of one family of a neighbor
 * do to the copies of its EVPN routes in the RIB of that family: a model
 * bgpd (test_bgp_model_process.h) whose vrf default 65001 is the underlay
 * and a tenant with the L3VNI 4000, and its neighbor 192.0.2.2. A copy has
 * the neighbor of its route:
 * - an IP prefix route with a VXLAN encapsulation is imported into the
 *   unicast RIB of the default VRF;
 * - one with a label and no encapsulation is projected into the VPN RIB;
 * - a MAC/IP route with a second label is a host route of the unicast RIB. The
 *   unicast cases run again with hosts in the place of the prefixes.
 * In each of the four RIBs (IPv4 and IPv6, unicast and VPN) the neighbor has
 * one prefix by EVPN alone, one by EVPN and by the family itself, and one by
 * the family alone. What the family ends is what the neighbor sent in it.
 * The copies follow the EVPN routes, and the neighbor's prefix count of the
 * family is without them. The default VRF imports the VPN paths,
 * received and copies, and each import follows its path.
 */

#include <zebra.h>

#include "sockunion.h"
#include "vrf.h"
#include "workqueue.h"
#include "zapi_evpn.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_community.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_model_evpn.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_path.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"

#include "tests/bgpd/test_bgp_evpn_rt2_receive.h"
#include "tests/bgpd/test_bgp_model_process.h"

/* the batches of clearing of an instance, as bgpd.c declares their list */
DECLARE_DLIST(bgp_clearing_info, struct bgp_clearing_info, link);

#define L3VNI 4000

/* How the neighbor sends the prefixes of a RIB. */
enum sent_by { BY_EVPN, BY_BOTH, BY_FAMILY, SENT_BY_MAX };

struct rib {
	const char *name;
	afi_t afi;
	safi_t safi;
	const char *prefixes[SENT_BY_MAX];
	/* the EVPN routes are those of hosts, MAC/IP routes */
	bool hosts;
};

static const struct rib prefix_ribs[] = {
	{ "IPv4 unicast", AFI_IP, SAFI_UNICAST, { "10.1.1.0/24", "10.1.2.0/24", "10.1.3.0/24" } },
	{ "IPv6 unicast",
	  AFI_IP6,
	  SAFI_UNICAST,
	  { "2001:db8:1:1::/64", "2001:db8:1:2::/64", "2001:db8:1:3::/64" } },
	{ "IPv4 VPN", AFI_IP, SAFI_MPLS_VPN, { "10.2.1.0/24", "10.2.2.0/24", "10.2.3.0/24" } },
	{ "IPv6 VPN",
	  AFI_IP6,
	  SAFI_MPLS_VPN,
	  { "2001:db8:2:1::/64", "2001:db8:2:2::/64", "2001:db8:2:3::/64" } },
};

static const struct rib host_ribs[] = {
	{ "IPv4 hosts",
	  AFI_IP,
	  SAFI_UNICAST,
	  { "10.3.1.1/32", "10.3.1.2/32", "10.3.1.3/32" },
	  .hosts = true },
	{ "IPv6 hosts",
	  AFI_IP6,
	  SAFI_UNICAST,
	  { "2001:db8:3::1/128", "2001:db8:3::2/128", "2001:db8:3::3/128" },
	  .hosts = true },
};

/* the RIBs of the cases that run */
static const struct rib *ribs = prefix_ribs;
static size_t ribs_count = array_size(prefix_ribs);

static struct bgp *base;
static struct peer *from;
static struct prefix_rd rd;
static int failed;

/* The stand-in: every next hop is reachable. */
bool __wrap_bgp_nht_peer_ask(struct peer *asking)
{
	return true;
}

struct bgp_path_nht_result __wrap_bgp_path_nht_sync(struct bgp_path_info *pi)
{
	return (struct bgp_path_nht_result){ .says = true, .valid = true };
}

static void check(const struct rib *rib, const char *name, bool ok)
{
	printf("%s: %s: %s\n", rib->name, name, ok ? "OK" : "failed");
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

static void queue_run(struct work_queue *queue)
{
	struct event ev = { .arg = queue, .master = bm->master };

	while (queue && !work_queue_empty(queue)) {
		event_cancel(&queue->event);
		work_queue_run(&ev);
	}
}

/* The clearing of the neighbor, then the best paths, and the removed paths reaped. */
static void drain(void)
{
	queue_run(from->clear_node_queue);
	queue_run(base->process_queue);
}

/*
 * The attributes of a route of the neighbor. An EVPN route goes into the
 * RIB it is for by its encapsulation and its route target.
 */
static void route_attr(struct attr *attr, const struct rib *rib, bool evpn)
{
	static const struct ecommunity_val vxlan = {
		.val = { ECOMMUNITY_ENCODE_OPAQUE, ECOMMUNITY_OPAQUE_SUBTYPE_ENCAP, 0, 0, 0, 0, 0,
			 BGP_ENCAP_TYPE_VXLAN },
	};
	/* the router MAC, without which an IP-VRF imports nothing over VXLAN */
	static const struct ecommunity_val router_mac = {
		.val = { ECOMMUNITY_ENCODE_EVPN, ECOMMUNITY_EVPN_SUBTYPE_ROUTERMAC, 0x02, 0, 0, 0,
			 3, 1 },
	};
	bool unicast = rib->safi == SAFI_UNICAST;
	struct ecommunity_val val = vxlan, mac = router_mac;
	struct ecommunity *ecom;

	bgp_attr_default_set(attr, base, BGP_ORIGIN_IGP);
	inet_pton(AF_INET, "192.0.2.2", &attr->nexthop);
	attr->mp_nexthop_global_in = attr->nexthop;
	attr->mp_nexthop_len = BGP_ATTR_NHLEN_IPV4;
	if (!evpn && rib->afi == AFI_IP6) {
		inet_pton(AF_INET6, "2001:db8::2", &attr->mp_nexthop_global);
		attr->mp_nexthop_len = BGP_ATTR_NHLEN_IPV6_GLOBAL;
	}
	if (!evpn && unicast)
		return;
	ecom = ecommunity_str2com(unicast ? "65001:4000" : "65001:9", ECOMMUNITY_ROUTE_TARGET, 0);
	if (unicast) {
		ecommunity_add_val(ecom, &val, false, false);
		ecommunity_add_val(ecom, &mac, false, false);
		attr->encap_tunneltype = BGP_ENCAP_TYPE_VXLAN;
	}
	bgp_attr_set_ecommunity(attr, ecommunity_intern(ecom));
}

static void prefix_of(const struct rib *rib, enum sent_by by, struct prefix *p)
{
	given("a prefix", str2prefix(rib->prefixes[by], p));
}

static void evpn_prefix_of(const struct rib *rib, enum sent_by by, struct prefix_evpn *evp)
{
	struct prefix p;

	prefix_of(rib, by, &p);
	memset(evp, 0, sizeof(*evp));
	evp->family = AF_EVPN;
	evp->prefixlen = EVPN_ROUTE_PREFIXLEN;
	if (rib->hosts) {
		struct ipaddr *ip = &evp->prefix.macip_addr.ip;

		evp->prefix.route_type = BGP_EVPN_MAC_IP_ROUTE;
		evp->prefix.macip_addr.mac =
			(struct ethaddr){ .octet = { 0x02, 0, 0, rib->afi, 4, by } };
		if (rib->afi == AFI_IP)
			ipaddr_set_v4(ip, p.u.prefix4);
		else
			ipaddr_set_v6(ip, &p.u.prefix6);
		return;
	}
	evp->prefix.route_type = BGP_EVPN_IP_PREFIX_ROUTE;
	evp->prefix.prefix_addr.ip_prefix_length = p.prefixlen;
	if (rib->afi == AFI_IP) {
		evp->prefix.prefix_addr.ip.ipa_type = IPADDR_V4;
		evp->prefix.prefix_addr.ip.ipaddr_v4 = p.u.prefix4;
	} else {
		evp->prefix.prefix_addr.ip.ipa_type = IPADDR_V6;
		evp->prefix.prefix_addr.ip.ipaddr_v6 = p.u.prefix6;
	}
}

static void evpn_receive(const struct rib *rib, enum sent_by by)
{
	/* a MAC/IP route has that of the bridge domain first */
	mpls_label_t labels[2] = { MPLS_INVALID_LABEL, MPLS_INVALID_LABEL };
	struct prefix_evpn evp;
	struct attr attr;

	evpn_prefix_of(rib, by, &evp);
	route_attr(&attr, rib, true);
	vni2label(rib->hosts ? 100 : L3VNI, &labels[0]);
	vni2label(L3VNI, &labels[1]);
	bgp_update(from, (struct prefix *)&evp, 0, &attr, AFI_L2VPN, SAFI_EVPN, ZEBRA_ROUTE_BGP,
		   BGP_ROUTE_NORMAL, &rd, labels, rib->hosts ? 2 : 1, 0, NULL, NULL);
	bgp_attr_unintern_sub(&attr);
}

static void evpn_withdraw(const struct rib *rib, enum sent_by by)
{
	struct prefix_evpn evp;

	evpn_prefix_of(rib, by, &evp);
	bgp_withdraw(from, (struct prefix *)&evp, 0, AFI_L2VPN, SAFI_EVPN, ZEBRA_ROUTE_BGP,
		     BGP_ROUTE_NORMAL, &rd, NULL, 0);
}

static void family_receive(const struct rib *rib, enum sent_by by)
{
	bool vpn = rib->safi == SAFI_MPLS_VPN;
	mpls_label_t label = MPLS_INVALID_LABEL;
	struct attr attr;
	struct prefix p;

	prefix_of(rib, by, &p);
	route_attr(&attr, rib, false);
	encode_label(100, &label);
	bgp_update(from, &p, 0, &attr, rib->afi, rib->safi, ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL,
		   vpn ? &rd : NULL, vpn ? &label : NULL, vpn ? 1 : 0, 0, NULL, NULL);
	bgp_attr_unintern_sub(&attr);
}

static void family_withdraw(const struct rib *rib, enum sent_by by)
{
	struct prefix p;

	prefix_of(rib, by, &p);
	bgp_withdraw(from, &p, 0, rib->afi, rib->safi, ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL,
		     rib->safi == SAFI_MPLS_VPN ? &rd : NULL, NULL, 0);
}

/* The live path of the prefix in rib that was imported (a copy) or received. */
static struct bgp_path_info *path_of(const struct rib *rib, enum sent_by by, bool copy)
{
	struct bgp_path_info *pi, *found = NULL;
	struct bgp_dest *dest;
	struct prefix p;

	prefix_of(rib, by, &p);
	dest = bgp_safi_node_lookup(base->rib[rib->afi][rib->safi], rib->safi, &p,
				    rib->safi == SAFI_MPLS_VPN ? &rd : NULL);
	if (!dest)
		return NULL;
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (pi->peer == from && (pi->sub_type == BGP_ROUTE_IMPORTED) == copy &&
		    !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
			found = pi;
	bgp_dest_unlock_node(dest);
	return found;
}

static bool copies_live(const struct rib *rib)
{
	return path_of(rib, BY_EVPN, true) && path_of(rib, BY_BOTH, true);
}

static bool copies_gone(const struct rib *rib)
{
	return !path_of(rib, BY_EVPN, true) && !path_of(rib, BY_BOTH, true);
}

static bool received_live(const struct rib *rib)
{
	return path_of(rib, BY_BOTH, false) && path_of(rib, BY_FAMILY, false);
}

static bool received_gone(const struct rib *rib)
{
	return !path_of(rib, BY_BOTH, false) && !path_of(rib, BY_FAMILY, false);
}

static bool is_stale(const struct bgp_path_info *pi)
{
	return pi && CHECK_FLAG(pi->flags, BGP_PATH_STALE);
}

static bool is_long_lived_stale(const struct bgp_path_info *pi)
{
	struct community *com = pi ? bgp_attr_get_community(pi->attr) : NULL;

	return com && community_include(com, COMMUNITY_LLGR_STALE);
}

/* The two paths of rib, the copies or the received ones, that are marked. */
static unsigned int marked(const struct rib *rib, bool copy,
			   bool (*mark)(const struct bgp_path_info *pi))
{
	return mark(path_of(rib, copy ? BY_EVPN : BY_FAMILY, copy)) +
	       mark(path_of(rib, BY_BOTH, copy));
}

/* The state every case starts from: all routes of the neighbor there, none stale. */
static void all_received(void)
{
	for (size_t i = 0; i < ribs_count; i++) {
		evpn_withdraw(&ribs[i], BY_EVPN);
		evpn_withdraw(&ribs[i], BY_BOTH);
		family_withdraw(&ribs[i], BY_BOTH);
		family_withdraw(&ribs[i], BY_FAMILY);
	}
	drain();
	for (size_t i = 0; i < ribs_count; i++) {
		evpn_receive(&ribs[i], BY_EVPN);
		evpn_receive(&ribs[i], BY_BOTH);
		family_receive(&ribs[i], BY_BOTH);
		family_receive(&ribs[i], BY_FAMILY);
	}
	drain();
	for (size_t i = 0; i < ribs_count; i++) {
		given("the copies", copies_live(&ribs[i]) && !marked(&ribs[i], true, is_stale) &&
					    !marked(&ribs[i], true, is_long_lived_stale));
		given("the received routes",
		      received_live(&ribs[i]) && !marked(&ribs[i], false, is_stale) &&
			      !marked(&ribs[i], false, is_long_lived_stale));
	}
}

/* The other RIBs, which the family of rib has no part in, are as they were. */
static bool others_live(const struct rib *rib)
{
	for (size_t i = 0; i < ribs_count; i++)
		if (&ribs[i] != rib && !(copies_live(&ribs[i]) && received_live(&ribs[i])))
			return false;
	return true;
}

/* A route refresh of a family between its two marks (RFC 7313), nothing sent. */
static void refresh_begin(afi_t afi, safi_t safi)
{
	SET_FLAG(from->af_sflags[afi][safi], PEER_STATUS_ENHANCED_REFRESH);
	bgp_set_stale_route(from, afi, safi);
}

static void refresh_end(afi_t afi, safi_t safi)
{
	UNSET_FLAG(from->af_sflags[afi][safi], PEER_STATUS_ENHANCED_REFRESH);
	bgp_clear_stale_route(from, afi, safi);
	drain();
}

static void refresh_case(const struct rib *rib)
{
	all_received();
	refresh_begin(rib->afi, rib->safi);
	check(rib, "the begin of a refresh marks what was received",
	      marked(rib, false, is_stale) == 2);
	check(rib, "the begin of a refresh leaves the copies", marked(rib, true, is_stale) == 0);
	refresh_end(rib->afi, rib->safi);
	check(rib, "the end of a refresh removes what was not sent again", received_gone(rib));
	check(rib, "the end of a refresh leaves the copies", copies_live(rib));
	check(rib, "a refresh leaves the other families", others_live(rib));
}

/* The session ends under graceful restart, which keeps the families of kept. */
static void session_lost(const struct rib *rib, bool family_kept, bool batch)
{
	SET_FLAG(from->sflags, PEER_STATUS_NSF_WAIT);
	from->nsf[AFI_L2VPN][SAFI_EVPN] = 1;
	from->nsf[rib->afi][rib->safi] = family_kept;
	from->connection->status = Clearing;
	if (batch) {
		struct bgp_clearing_info *cinfo;

		bgp_clearing_batch_begin(base);
		given("a batch", bgp_clearing_batch_add_peer(base, from));
		cinfo = bgp_clearing_info_first(&base->clearing_list);
		UNSET_FLAG(cinfo->flags, BGP_CLEARING_INFO_FLAG_OPEN);
		bgp_clear_route_batch(cinfo);
		given("the batch done", !bgp_clearing_info_count(&base->clearing_list));
	} else {
		bgp_clear_route_all(from);
	}
	drain();
}

/* The session is back, each kept family ends with its End-of-RIB, nothing sent. */
static void session_back(const struct rib *rib)
{
	from->connection->status = Established;
	UNSET_FLAG(from->sflags, PEER_STATUS_NSF_WAIT);
	bgp_clear_stale_route(from, rib->afi, rib->safi);
	drain();
	from->nsf[AFI_L2VPN][SAFI_EVPN] = 0;
	from->nsf[rib->afi][rib->safi] = 0;
}

static void restart_cases(const struct rib *rib, bool batch)
{
	const char *how = batch ? "in a batch" : "alone";
	char name[120];

	all_received();
	session_lost(rib, true, batch);
	snprintfrr(name, sizeof(name), "a restart, cleared %s, marks what was received", how);
	check(rib, name, marked(rib, false, is_stale) == 2);
	snprintfrr(name, sizeof(name), "a restart, cleared %s, leaves the copies", how);
	check(rib, name, copies_live(rib) && marked(rib, true, is_stale) == 0);
	session_back(rib);
	snprintfrr(name, sizeof(name),
		   "the End-of-RIB after a restart, cleared %s, removes what was received", how);
	check(rib, name, received_gone(rib));
	snprintfrr(name, sizeof(name),
		   "the End-of-RIB after a restart, cleared %s, leaves the copies", how);
	check(rib, name, copies_live(rib));

	all_received();
	session_lost(rib, false, batch);
	snprintfrr(name, sizeof(name),
		   "a restart that keeps EVPN alone, cleared %s, removes what was received", how);
	check(rib, name, received_gone(rib));
	snprintfrr(name, sizeof(name),
		   "a restart that keeps EVPN alone, cleared %s, leaves the copies", how);
	check(rib, name, copies_live(rib));
	session_back(rib);
}

/* The family alone is ended on a session that stays. */
static void family_ended_case(const struct rib *rib)
{
	all_received();
	bgp_clear_route_remove(from, rib->afi, rib->safi);
	drain();
	check(rib, "the end of the family removes what was received", received_gone(rib));
	check(rib, "the end of the family leaves the copies", copies_live(rib));
	check(rib, "the end of the family leaves the other families", others_live(rib));
}

/* The restart time ends, the long-lived one begins (RFC 9494). */
static void long_lived_case(const struct rib *rib)
{
	all_received();
	bgp_set_llgr_stale(from, rib->afi, rib->safi);
	drain();
	check(rib, "the long-lived mark is on what was received",
	      marked(rib, false, is_long_lived_stale) == 2);
	check(rib, "the long-lived mark of the family is on no copy",
	      copies_live(rib) && marked(rib, true, is_long_lived_stale) == 0);

	all_received();
	bgp_set_llgr_stale(from, AFI_L2VPN, SAFI_EVPN);
	drain();
	check(rib, "the long-lived mark of the EVPN routes is on their copies",
	      marked(rib, true, is_long_lived_stale) == 2);
	check(rib, "the long-lived mark of the EVPN routes is on nothing received",
	      received_live(rib) && marked(rib, false, is_long_lived_stale) == 0);
}

/* The imports of the VPN prefix into the unicast RIB of the default VRF, live. */
static unsigned int imports_of(const struct rib *rib, enum sent_by by)
{
	struct bgp_path_info *pi;
	struct bgp_dest *dest;
	struct prefix p;
	unsigned int n = 0;

	prefix_of(rib, by, &p);
	dest = bgp_node_lookup(base->rib[rib->afi][SAFI_UNICAST], &p);
	if (!dest)
		return 0;
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (pi->sub_type == BGP_ROUTE_IMPORTED && !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
			n++;
	bgp_dest_unlock_node(dest);
	return n;
}

static bool imports_are(const struct rib *rib, unsigned int evpn, unsigned int both,
			unsigned int family)
{
	return imports_of(rib, BY_EVPN) == evpn && imports_of(rib, BY_BOTH) == both &&
	       imports_of(rib, BY_FAMILY) == family;
}

/*
 * The default VRF imports each path of the VPN RIB into its unicast RIB. The
 * imports go with their VPN paths, whatever becomes of the unicast family.
 */
static void vpn_import_case(const struct rib *rib)
{
	all_received();
	given("the imports", imports_are(rib, 1, 2, 1));
	refresh_begin(rib->afi, SAFI_UNICAST);
	refresh_end(rib->afi, SAFI_UNICAST);
	check(rib, "a refresh of the unicast family leaves the imports", imports_are(rib, 1, 2, 1));
	bgp_clear_route_remove(from, rib->afi, SAFI_UNICAST);
	drain();
	check(rib, "the end of the unicast family leaves the imports", imports_are(rib, 1, 2, 1));
	bgp_clear_route_remove(from, rib->afi, SAFI_MPLS_VPN);
	drain();
	check(rib, "the end of the VPN family leaves the imports of the copies",
	      imports_are(rib, 1, 1, 0));
}

/* The copies follow the EVPN routes. */
static void evpn_cases(const struct rib *rib)
{
	all_received();
	refresh_begin(AFI_L2VPN, SAFI_EVPN);
	refresh_end(AFI_L2VPN, SAFI_EVPN);
	check(rib, "the end of an EVPN refresh removes the copies", copies_gone(rib));
	check(rib, "the end of an EVPN refresh leaves what was received", received_live(rib));

	all_received();
	bgp_clear_route_remove(from, AFI_L2VPN, SAFI_EVPN);
	drain();
	check(rib, "the end of the EVPN family removes the copies", copies_gone(rib));
	check(rib, "the end of the EVPN family leaves what was received", received_live(rib));

	all_received();
	bgp_clear_route_all(from);
	drain();
	check(rib, "the end of the session removes both", copies_gone(rib) && received_gone(rib));
}

/* The paths of the neighbor in rib, copies and received, lose their next hop or have it again. */
static void next_hops(const struct rib *rib, bool valid)
{
	for (enum sent_by by = BY_EVPN; by < SENT_BY_MAX; by++)
		for (unsigned int copy = 0; copy < 2; copy++) {
			struct bgp_path_info *pi = path_of(rib, by, copy);

			if (pi && valid)
				bgp_path_info_set_flag(pi->net, pi, BGP_PATH_VALID);
			else if (pi)
				bgp_path_info_unset_flag(pi->net, pi, BGP_PATH_VALID);
		}
}

/* The prefix count of the neighbor, which its limit asks, is what it sent in the family. */
static void count_case(const struct rib *rib)
{
	const uint32_t *count = &from->pcount[rib->afi][rib->safi];

	all_received();
	check(rib, "the prefix count has what was received", *count == 2);
	next_hops(rib, false);
	check(rib, "the prefix count stays without a next hop", *count == 2);
	next_hops(rib, true);
	drain();
	check(rib, "the prefix count stays with the next hop back", *count == 2);
	family_withdraw(rib, BY_BOTH);
	drain();
	check(rib, "the prefix count is without a route withdrawn beside a copy", *count == 1);
	bgp_clear_route_remove(from, rib->afi, rib->safi);
	drain();
	check(rib, "the prefix count has nothing after the end of the family", *count == 0);

	all_received();
	evpn_withdraw(rib, BY_EVPN);
	evpn_withdraw(rib, BY_BOTH);
	drain();
	check(rib, "the prefix count stays when the EVPN routes go", *count == 2);
}

#define VPN_IMPORT                                                                                \
	"\"vpn-leaking\":{\"import-from-vpn\":true,\"import-route-target\":{\"as2\":[{"           \
	"\"global-admin\":65001,\"local-admin\":9}]}}"

static void start(void)
{
	static const char tree[] =
		"{\"frr-services:services\":{"
		"\"domain\":[{\"name\":\"dc\",\"underlay-vrf\":\"default\",\"transport\":{"
		"\"vxlan\":{}}}]},\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"shared\",\"frr-services:l3vpn\":{"
		"\"domain\":[{\"name\":\"dc\",\"evpn\":{\"l3vni\":4000}}]},\"frr-bgp:bgp\":{"
		"\"autonomous-system\":65001,\"router-id\":\"192.0.2.1\",\"address-family\":{"
		"\"ipv4-unicast\":{" VPN_IMPORT "},\"ipv6-unicast\":{" VPN_IMPORT
		"}},\"neighbor\":[{"
		"\"address\":\"192.0.2.2\",\"remote-as\":65001,\"address-family\":{"
		"\"ipv4-unicast\":{\"admin-state\":\"enable\"},\"ipv6-unicast\":{"
		"\"admin-state\":\"enable\"},\"l2vpn-evpn\":{\"admin-state\":\"enable\"}}}]}}]}";
	static const uint8_t rd_octets[] = { 0, 0, 0xfd, 0xe9, 0, 0, 0x0f, 0xa1 };
	struct ethaddr mac = { .octet = { 0x02, 0, 0, 0, 1, 1 } };
	struct zapi_evpn_name name;
	struct ipaddr originator;
	union sockunion su;

	given("the commit", model_committed(tree));
	base = bgp_get_default();
	given("the instance", !!base);
	str2ipaddr("192.0.2.1", &originator);
	zapi_evpn_name_l3(&name, "dc", "default", L3VNI);
	bgp_model_evpn_l3vni_add(&name, VRF_DEFAULT,
				 &(const struct zapi_evpn_l3_said){ .source = originator,
								    .own = mac },
				 1000);
	given("the L3VNI of the default VRF", base->l3vni == L3VNI);
	str2sockunion("192.0.2.2", &su);
	from = peer_lookup(base, &su);
	given("the neighbor", !!from);
	/* what its session would have brought */
	from->connection->status = Established;
	from->afc_nego[AFI_L2VPN][SAFI_EVPN] = 1;
	for (size_t i = 0; i < ribs_count; i++)
		from->afc_nego[ribs[i].afi][ribs[i].safi] = 1;

	rd.family = AF_UNSPEC;
	rd.prefixlen = 64;
	memcpy(rd.val, rd_octets, sizeof(rd_octets));
}

static void cases_run(void)
{
	for (size_t i = 0; i < ribs_count; i++) {
		refresh_case(&ribs[i]);
		restart_cases(&ribs[i], false);
		restart_cases(&ribs[i], true);
		family_ended_case(&ribs[i]);
		long_lived_case(&ribs[i]);
		evpn_cases(&ribs[i]);
		count_case(&ribs[i]);
		if (ribs[i].safi == SAFI_MPLS_VPN)
			vpn_import_case(&ribs[i]);
	}
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	model_process_startup();
	start();

	cases_run();
	bgp_clear_route_all(from);
	drain();
	ribs = host_ribs;
	ribs_count = array_size(host_ribs);
	cases_run();

	/* the instance ends with every route and copy there */
	all_received();
	from->connection->status = Idle;
	from->afc_nego[AFI_L2VPN][SAFI_EVPN] = 0;
	for (size_t i = 0; i < array_size(prefix_ribs); i++)
		from->afc_nego[prefix_ribs[i].afi][prefix_ribs[i].safi] = 0;
	model_committed(NULL);
	printf("end.\n");
	model_process_shutdown();
	return failed;
}
