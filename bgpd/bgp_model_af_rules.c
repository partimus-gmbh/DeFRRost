// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The address families of the instances of the BGP model (frr-bgp): of
 * each node below the address-family of an instance, whether bgpd builds
 * it, does not build it yet, or has no such setting in that family or
 * kind of instance, and the rules on the values bgpd takes there.
 *
 * mgmtd and bgpd compile this file: bgp_model_instance_rules()
 * (bgpd/bgp_model_rules.c) checks the families of every instance with it,
 * so mgmtd refuses at the commit what bgpd would not apply, also while
 * bgpd is away.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#ifdef GNU_LINUX
#include <linux/rtnetlink.h> /* RT_TABLE_MAIN, RT_TABLE_LOCAL */
#endif

#include "northbound.h"
#include "prefix.h"
#include "printfrr.h"
#include "yang.h"
#include "yang_wrappers.h"

#include "bgpd/bgp_model.h"

/* every list has the families of af-unicast-common, in every kind of instance */
#define IN_ALL_LISTS                                                                              \
	(BGP_MODEL_FAM_IN_INSTANCE | BGP_MODEL_FAM_IN_NEIGHBOR | BGP_MODEL_FAM_IN_DEFAULTS)

/*
 * the families that the schema augments into the instance of every l3vpn
 * and that bgpd takes in l3vpn default only (base_only): no view has them
 */
#define IN_L3VPN (BGP_MODEL_AF_IN_BASE | BGP_MODEL_AF_IN_TENANT)

/*
 * The address families of the model (bgp_model.h): the containers of the
 * schema, the kinds of instance whose schema has them (the instance of
 * every l3vpn only for all but the six of af-unicast-common), the lists
 * that have them, and what bgpd does with them.
 */
static const struct bgp_model_fam_row fams[BGP_MODEL_FAM_COUNT + 1] = {
	[BGP_MODEL_FAM_IPV4_UNICAST] = {
		.name = "ipv4-unicast",
		.afi = AFI_IP,
		.safi = SAFI_UNICAST,
		.rib_safi = SAFI_UNICAST,
		.af = BGP_MODEL_AF_IPV4_UNICAST,
		.lists = IN_ALL_LISTS,
		.kinds = BGP_MODEL_AF_IN_ALL,
		.defaults_enable = true,
		.leaves = BGP_MODEL_FAM_LEAVES_UNICAST,
	},
	[BGP_MODEL_FAM_IPV4_MULTICAST] = {
		.name = "ipv4-multicast",
		.afi = AFI_IP,
		.safi = SAFI_MULTICAST,
		.rib_safi = SAFI_MULTICAST,
		.af = BGP_MODEL_AF_IPV4_MULTICAST,
		.lists = IN_ALL_LISTS,
		.kinds = BGP_MODEL_AF_IN_ALL,
		.leaves = BGP_MODEL_FAM_LEAVES_UNICAST,
	},
	[BGP_MODEL_FAM_IPV4_LABELED_UNICAST] = {
		.name = "ipv4-labeled-unicast",
		.afi = AFI_IP,
		.safi = SAFI_LABELED_UNICAST,
		.rib_safi = SAFI_UNICAST,
		.af = BGP_MODEL_AF_IPV4_LABELED_UNICAST,
		.lists = IN_ALL_LISTS,
		.kinds = BGP_MODEL_AF_IN_ALL,
		.base_only = true,
		.leaves = BGP_MODEL_FAM_LEAVES_UNICAST,
	},
	[BGP_MODEL_FAM_IPV6_UNICAST] = {
		.name = "ipv6-unicast",
		.afi = AFI_IP6,
		.safi = SAFI_UNICAST,
		.rib_safi = SAFI_UNICAST,
		.af = BGP_MODEL_AF_IPV6_UNICAST,
		.lists = IN_ALL_LISTS,
		.kinds = BGP_MODEL_AF_IN_ALL,
		.leaves = BGP_MODEL_FAM_LEAVES_UNICAST | BGP_MODEL_FAM_LEAVES_V6U,
	},
	[BGP_MODEL_FAM_IPV6_MULTICAST] = {
		.name = "ipv6-multicast",
		.afi = AFI_IP6,
		.safi = SAFI_MULTICAST,
		.rib_safi = SAFI_MULTICAST,
		.af = BGP_MODEL_AF_IPV6_MULTICAST,
		.lists = IN_ALL_LISTS,
		.kinds = BGP_MODEL_AF_IN_ALL,
		.leaves = BGP_MODEL_FAM_LEAVES_UNICAST,
	},
	[BGP_MODEL_FAM_IPV6_LABELED_UNICAST] = {
		.name = "ipv6-labeled-unicast",
		.afi = AFI_IP6,
		.safi = SAFI_LABELED_UNICAST,
		.rib_safi = SAFI_UNICAST,
		.af = BGP_MODEL_AF_IPV6_LABELED_UNICAST,
		.lists = IN_ALL_LISTS,
		.kinds = BGP_MODEL_AF_IN_ALL,
		.base_only = true,
		.leaves = BGP_MODEL_FAM_LEAVES_UNICAST,
	},
	[BGP_MODEL_FAM_IPV4_VPN] = {
		.name = "ipv4-vpn",
		.afi = AFI_IP,
		.safi = SAFI_MPLS_VPN,
		.rib_safi = SAFI_MPLS_VPN,
		.af = BGP_MODEL_AF_IPV4_VPN,
		.lists = IN_ALL_LISTS,
		.kinds = IN_L3VPN,
		.base_only = true,
		.leaves = BGP_MODEL_FAM_LEAVES_VPN,
	},
	[BGP_MODEL_FAM_IPV6_VPN] = {
		.name = "ipv6-vpn",
		.afi = AFI_IP6,
		.safi = SAFI_MPLS_VPN,
		.rib_safi = SAFI_MPLS_VPN,
		.af = BGP_MODEL_AF_IPV6_VPN,
		.lists = IN_ALL_LISTS,
		.kinds = IN_L3VPN,
		.base_only = true,
		.leaves = BGP_MODEL_FAM_LEAVES_VPN,
	},
	[BGP_MODEL_FAM_IPV4_FLOWSPEC] = {
		.name = "ipv4-flowspec",
		.afi = AFI_IP,
		.safi = SAFI_FLOWSPEC,
		.rib_safi = SAFI_FLOWSPEC,
		.af = BGP_MODEL_AF_IPV4_FLOWSPEC,
		.lists = IN_ALL_LISTS,
		.kinds = IN_L3VPN,
		.base_only = true,
		.leaves = BGP_MODEL_FAM_LEAVES_FLOWSPEC,
	},
	[BGP_MODEL_FAM_IPV6_FLOWSPEC] = {
		.name = "ipv6-flowspec",
		.afi = AFI_IP6,
		.safi = SAFI_FLOWSPEC,
		.rib_safi = SAFI_FLOWSPEC,
		.af = BGP_MODEL_AF_IPV6_FLOWSPEC,
		.lists = IN_ALL_LISTS,
		.kinds = IN_L3VPN,
		.base_only = true,
		.leaves = BGP_MODEL_FAM_LEAVES_FLOWSPEC,
	},
	[BGP_MODEL_FAM_L2VPN_EVPN] = {
		.name = "l2vpn-evpn",
		.afi = AFI_L2VPN,
		.safi = SAFI_EVPN,
		.rib_safi = SAFI_EVPN,
		.af = BGP_MODEL_AF_L2VPN_EVPN,
		.lists = IN_ALL_LISTS,
		.kinds = IN_L3VPN,
		.base_only = true,
		.underlay_only = true,
		.leaves = BGP_MODEL_FAM_LEAVES_EVPN,
	},
	/* of the neighbors only */
	[BGP_MODEL_FAM_IPV4_UNREACHABILITY] = {
		.name = "ipv4-unreachability",
		.afi = AFI_IP,
		.safi = SAFI_UNREACH,
		.rib_safi = SAFI_UNREACH,
		.af = BGP_MODEL_AF_COUNT,
		.lists = BGP_MODEL_FAM_IN_NEIGHBOR,
		.kinds = IN_L3VPN,
		.base_only = true,
		.leaves = BGP_MODEL_FAM_LEAVES_UNREACH,
	},
	[BGP_MODEL_FAM_IPV6_UNREACHABILITY] = {
		.name = "ipv6-unreachability",
		.afi = AFI_IP6,
		.safi = SAFI_UNREACH,
		.rib_safi = SAFI_UNREACH,
		.af = BGP_MODEL_AF_COUNT,
		.lists = BGP_MODEL_FAM_IN_NEIGHBOR,
		.kinds = IN_L3VPN,
		.base_only = true,
		.leaves = BGP_MODEL_FAM_LEAVES_UNREACH,
	},
	/* of the instance and the neighbors, not of neighbor-defaults */
	[BGP_MODEL_FAM_LINK_STATE] = {
		.name = "link-state",
		.afi = AFI_BGP_LS,
		.safi = SAFI_BGP_LS,
		.rib_safi = SAFI_BGP_LS,
		.af = BGP_MODEL_AF_LINK_STATE,
		.lists = BGP_MODEL_FAM_IN_INSTANCE | BGP_MODEL_FAM_IN_NEIGHBOR,
		.kinds = IN_L3VPN,
		.base_only = true,
		.leaves = BGP_MODEL_FAM_LEAVES_LS,
	},
	/* no family: the answer of every lookup that finds none */
	[BGP_MODEL_FAM_COUNT] = {
		.name = NULL,
		.afi = AFI_UNSPEC,
		.safi = SAFI_UNSPEC,
		.rib_safi = SAFI_UNSPEC,
		.af = BGP_MODEL_AF_COUNT,
	},
};

const struct bgp_model_fam_row *bgp_model_fam(enum bgp_model_fam fam)
{
	if ((unsigned int)fam >= BGP_MODEL_FAM_COUNT)
		return &fams[BGP_MODEL_FAM_COUNT];
	return &fams[fam];
}

enum bgp_model_fam bgp_model_fam_by_name(const char *name)
{
	enum bgp_model_fam fam;

	if (!name)
		return BGP_MODEL_FAM_COUNT;
	for (fam = 0; fam < BGP_MODEL_FAM_COUNT; fam++)
		if (!strcmp(fams[fam].name, name))
			break;
	return fam;
}

enum bgp_model_fam bgp_model_fam_by_pair(afi_t afi, safi_t safi)
{
	enum bgp_model_fam fam;

	for (fam = 0; fam < BGP_MODEL_FAM_COUNT; fam++)
		if (fams[fam].afi == afi && fams[fam].safi == safi)
			break;
	return fam;
}

enum bgp_model_fam bgp_model_fam_of_af(enum bgp_model_af af)
{
	enum bgp_model_fam fam;

	if ((unsigned int)af >= BGP_MODEL_AF_COUNT)
		return BGP_MODEL_FAM_COUNT;
	for (fam = 0; fam < BGP_MODEL_FAM_COUNT; fam++)
		if (fams[fam].af == af)
			break;
	return fam;
}

enum bgp_model_fam bgp_model_fam_labeled(enum bgp_model_fam fam)
{
	const struct bgp_model_fam_row *row = bgp_model_fam(fam);
	enum bgp_model_fam other;

	/* only a family that is its own RIB receives another's routes */
	if (!row->name || row->rib_safi != row->safi)
		return BGP_MODEL_FAM_COUNT;
	for (other = 0; other < BGP_MODEL_FAM_COUNT; other++)
		if (other != fam && fams[other].afi == row->afi &&
		    fams[other].rib_safi == row->safi)
			break;
	return other;
}

bool bgp_model_fam_of_kind(enum bgp_model_fam fam, unsigned int kind)
{
	return !bgp_model_fam(fam)->base_only || kind == BGP_MODEL_AF_IN_BASE;
}

const char *bgp_model_af_name(enum bgp_model_af af)
{
	return bgp_model_fam(bgp_model_fam_of_af(af))->name;
}

/* The family of a container below address-family, BGP_MODEL_AF_COUNT for none. */
static enum bgp_model_af af_of(const char *name)
{
	return bgp_model_fam(bgp_model_fam_by_name(name))->af;
}

#define FAM(name) (1u << BGP_MODEL_AF_##name)
#define FAM_V4U	  FAM(IPV4_UNICAST)
#define FAM_V4M	  FAM(IPV4_MULTICAST)
#define FAM_V4LU  FAM(IPV4_LABELED_UNICAST)
#define FAM_V6U	  FAM(IPV6_UNICAST)
#define FAM_V6M	  FAM(IPV6_MULTICAST)
#define FAM_V6LU  FAM(IPV6_LABELED_UNICAST)
/* the families of an instance of any kind: af-unicast-common */
#define FAM_UNI (FAM_V4U | FAM_V4M | FAM_V4LU | FAM_V6U | FAM_V6M | FAM_V6LU)
#define FAM_VPN (FAM(IPV4_VPN) | FAM(IPV6_VPN))
#define FAM_FS	(FAM(IPV4_FLOWSPEC) | FAM(IPV6_FLOWSPEC))
#define FAM_LS	FAM(LINK_STATE)
#define FAM_EVPN FAM(L2VPN_EVPN)

/* a row in every kind of instance that has the families */
#define ROW(p, f) { .path = (p), .families = (f), .instances = BGP_MODEL_AF_IN_ALL }
/* a row in some kinds of instance only */
#define ROW_IN(p, f, i) { .path = (p), .families = (f), .instances = (i) }
#define ROWS_END	{ .path = NULL }

#define IN_NOT_VIEW (BGP_MODEL_AF_IN_BASE | BGP_MODEL_AF_IN_TENANT)
/*
 * the instances whose families bgpd applies: every
 * kind, the BGP of a tenant with the code of the default instance and the
 * views, the instance a parameter (bgp_model_af_apply())
 */
#define IN_RUNS BGP_MODEL_AF_IN_ALL

/*
 * The families of each setting: where classic installs the command and
 * bgpd reads what it sets.
 */
/*
 * maximum-paths: not in multicast and VPN, and not in labeled unicast: its
 * received routes are selected in the unicast RIB (bgp_rib_safi()), with
 * the maximum of unicast
 */
#define FAM_MPATH (FAM_V4U | FAM_V6U)
/* dampening: not in labeled unicast (its routes are dampened as unicast) and VPN */
#define FAM_DAMP (FAM_V4U | FAM_V4M | FAM_V6U | FAM_V6M)
/* distance: not in labeled unicast and VPN */
#define FAM_DIST (FAM_V4U | FAM_V4M | FAM_V6U | FAM_V6M)
/* aggregate: not in IPv6 multicast */
#define FAM_AGGR (FAM_UNI & ~FAM_V6M)
/*
 * backdoor: IPv4 only, and not in labeled unicast: zebra installs the
 * routes received in it from the unicast RIB, with the backdoor of a
 * network of unicast
 */
#define FAM_BACKDOOR (FAM_V4U | FAM_V4M)
/* the redistribute lists of IPv4 only */
#define FAM_REDIST_V4 FAM_V4U
#define FAM_REDIST    (FAM_V4U | FAM_V6U)
/* the global UPA: IPv4 and IPv6 unicast */
#define FAM_UPA (FAM_V4U | FAM_V6U)
/* prefer-global-next-hop: IPv6 unicast and multicast */
#define FAM_PREFER_GLOBAL (FAM_V6U | FAM_V6M)
/*
 * rib-route-map: classic table-map, of IPv4 unicast and multicast and IPv6
 * unicast
 */
#define FAM_RIB_MAP (FAM_V4U | FAM_V4M | FAM_V6U)
/* distance-by-source: unicast and multicast */
#define FAM_DBS (FAM_V4U | FAM_V4M | FAM_V6U | FAM_V6M)
/*
 * redistribution: the default instance and the BGP of a tenant, each
 * registered with zebra for its own VRF; a view takes no zebra routes
 */
#define IN_REDIST IN_NOT_VIEW
/* vpn-leaking: IPv4 and IPv6 unicast (af-vpn-leaking) */
#define FAM_VPN_LEAK (FAM_V4U | FAM_V6U)

/*
 * What bgpd applies. A setting bgpd builds has its rows here, not in
 * bgp_model_af_not_built.
 */
const struct bgp_model_af_row bgp_model_af_built[] = {
	/* the lists, of every kind of instance (bgpd/bgp_model_af.c) */
	ROW_IN("network", FAM_UNI, IN_RUNS),
	ROW_IN("network/label-index", FAM_UNI, IN_RUNS),
	ROW_IN("network/backdoor", FAM_BACKDOOR, IN_RUNS),
	ROW_IN("network/route-map", FAM_UNI, IN_RUNS),
	ROW_IN("aggregate", FAM_AGGR, IN_RUNS),
	ROW_IN("aggregate/as-set", FAM_AGGR, IN_RUNS),
	ROW_IN("aggregate/summary-only", FAM_AGGR, IN_RUNS),
	ROW_IN("aggregate/origin", FAM_AGGR, IN_RUNS),
	ROW_IN("aggregate/matching-med-only", FAM_AGGR, IN_RUNS),
	ROW_IN("aggregate/route-map", FAM_AGGR, IN_RUNS),
	ROW_IN("aggregate/suppress-route-map", FAM_AGGR, IN_RUNS),
	ROW_IN("aggregate/unreachable-prefix-announcement/enabled", FAM_AGGR, IN_RUNS),
	ROW_IN("aggregate/unreachable-prefix-announcement/drop", FAM_AGGR, IN_RUNS),
	ROW_IN("aggregate/unreachable-prefix-announcement/maximum-routes", FAM_AGGR, IN_RUNS),
	ROW_IN("redistribute", FAM_REDIST, IN_REDIST),
	ROW_IN("redistribute/metric", FAM_REDIST, IN_REDIST),
	ROW_IN("redistribute-ospf-instance", FAM_REDIST_V4, IN_REDIST),
	ROW_IN("redistribute-ospf-instance/metric", FAM_REDIST_V4, IN_REDIST),
	ROW_IN("redistribute-table", FAM_REDIST_V4, IN_REDIST),
	ROW_IN("redistribute-table/metric", FAM_REDIST_V4, IN_REDIST),
	ROW_IN("redistribute-table-direct", FAM_REDIST, IN_REDIST),
	ROW_IN("redistribute-table-direct/metric", FAM_REDIST, IN_REDIST),
	ROW_IN("redistribute/route-map", FAM_REDIST, IN_REDIST),
	ROW_IN("redistribute-ospf-instance/route-map", FAM_REDIST_V4, IN_REDIST),
	ROW_IN("redistribute-table/route-map", FAM_REDIST_V4, IN_REDIST),
	ROW_IN("redistribute-table-direct/route-map", FAM_REDIST, IN_REDIST),
	ROW_IN("distance-by-source", FAM_DBS, IN_RUNS),
	ROW_IN("distance-by-source/distance", FAM_DBS, IN_RUNS),
	/*
	 * the VPN families are of the default instance alone, EVPN of the
	 * underlay's BGP, read as the default instance (bgp_model_af_rows_kind())
	 */
	ROW_IN("network/rd-as2", FAM_VPN | FAM_EVPN, BGP_MODEL_AF_IN_BASE),
	ROW_IN("network/rd-as2/label", FAM_VPN | FAM_EVPN, BGP_MODEL_AF_IN_BASE),
	ROW_IN("network/rd-as2/esi", FAM_EVPN, BGP_MODEL_AF_IN_BASE),
	ROW_IN("network/rd-as2/gateway-ip", FAM_EVPN, BGP_MODEL_AF_IN_BASE),
	ROW_IN("network/rd-as2/router-mac", FAM_EVPN, BGP_MODEL_AF_IN_BASE),
	ROW_IN("network/rd-ipv4", FAM_VPN | FAM_EVPN, BGP_MODEL_AF_IN_BASE),
	ROW_IN("network/rd-ipv4/label", FAM_VPN | FAM_EVPN, BGP_MODEL_AF_IN_BASE),
	ROW_IN("network/rd-ipv4/esi", FAM_EVPN, BGP_MODEL_AF_IN_BASE),
	ROW_IN("network/rd-ipv4/gateway-ip", FAM_EVPN, BGP_MODEL_AF_IN_BASE),
	ROW_IN("network/rd-ipv4/router-mac", FAM_EVPN, BGP_MODEL_AF_IN_BASE),
	ROW_IN("network/rd-as4", FAM_VPN | FAM_EVPN, BGP_MODEL_AF_IN_BASE),
	ROW_IN("network/rd-as4/label", FAM_VPN | FAM_EVPN, BGP_MODEL_AF_IN_BASE),
	ROW_IN("network/rd-as4/esi", FAM_EVPN, BGP_MODEL_AF_IN_BASE),
	ROW_IN("network/rd-as4/gateway-ip", FAM_EVPN, BGP_MODEL_AF_IN_BASE),
	ROW_IN("network/rd-as4/router-mac", FAM_EVPN, BGP_MODEL_AF_IN_BASE),
	ROW_IN("network/rd-as2/route-map", FAM_VPN, BGP_MODEL_AF_IN_BASE),
	ROW_IN("network/rd-ipv4/route-map", FAM_VPN, BGP_MODEL_AF_IN_BASE),
	ROW_IN("network/rd-as4/route-map", FAM_VPN, BGP_MODEL_AF_IN_BASE),
	/* the scalars, of every kind of instance */
	ROW_IN("maximum-paths/ebgp", FAM_MPATH, IN_RUNS),
	ROW_IN("maximum-paths/ibgp", FAM_MPATH, IN_RUNS),
	ROW_IN("maximum-paths/ibgp-equal-cluster-length", FAM_MPATH, IN_RUNS),
	ROW_IN("dampening/enabled", FAM_DAMP, IN_RUNS),
	ROW_IN("dampening/half-life", FAM_DAMP, IN_RUNS),
	ROW_IN("dampening/reuse-threshold", FAM_DAMP, IN_RUNS),
	ROW_IN("dampening/suppress-threshold", FAM_DAMP, IN_RUNS),
	ROW_IN("dampening/max-suppress-time", FAM_DAMP, IN_RUNS),
	ROW_IN("distance/external", FAM_DIST, IN_RUNS),
	ROW_IN("distance/internal", FAM_DIST, IN_RUNS),
	ROW_IN("distance/local", FAM_DIST, IN_RUNS),
	ROW_IN("unreachable-prefix-announcement/originate-for-all-prefixes", FAM_UPA, IN_RUNS),
	ROW_IN("unreachable-prefix-announcement/maximum-routes", FAM_UPA, IN_RUNS),
	ROW_IN("unreachable-prefix-announcement/drop", FAM_UPA, IN_RUNS),
	ROW_IN("prefer-global-next-hop", FAM_PREFER_GLOBAL, IN_RUNS),
	ROW_IN("rib-route-map", FAM_RIB_MAP, IN_RUNS),
	/*
	 * the VPN leaking of the default instance and the BGP of a tenant
	 * (bgpd/bgp_model_vpn.c), with its rules (vpn_leaking_validate() in
	 * bgpd/bgp_model_rules.c)
	 */
	ROW_IN("vpn-leaking/export-to-vpn", FAM_VPN_LEAK, IN_NOT_VIEW),
	ROW_IN("vpn-leaking/import-from-vpn", FAM_VPN_LEAK, IN_NOT_VIEW),
	ROW_IN("vpn-leaking/export-route-distinguisher/as2/administrator", FAM_VPN_LEAK,
	       IN_NOT_VIEW),
	ROW_IN("vpn-leaking/export-route-distinguisher/as2/assigned-number", FAM_VPN_LEAK,
	       IN_NOT_VIEW),
	ROW_IN("vpn-leaking/export-route-distinguisher/ipv4/administrator", FAM_VPN_LEAK,
	       IN_NOT_VIEW),
	ROW_IN("vpn-leaking/export-route-distinguisher/ipv4/assigned-number", FAM_VPN_LEAK,
	       IN_NOT_VIEW),
	ROW_IN("vpn-leaking/export-route-distinguisher/as4/administrator", FAM_VPN_LEAK,
	       IN_NOT_VIEW),
	ROW_IN("vpn-leaking/export-route-distinguisher/as4/assigned-number", FAM_VPN_LEAK,
	       IN_NOT_VIEW),
	ROW_IN("vpn-leaking/export-route-target/as2", FAM_VPN_LEAK, IN_NOT_VIEW),
	ROW_IN("vpn-leaking/export-route-target/ipv4", FAM_VPN_LEAK, IN_NOT_VIEW),
	ROW_IN("vpn-leaking/export-route-target/as4", FAM_VPN_LEAK, IN_NOT_VIEW),
	ROW_IN("vpn-leaking/import-route-target/as2", FAM_VPN_LEAK, IN_NOT_VIEW),
	ROW_IN("vpn-leaking/import-route-target/ipv4", FAM_VPN_LEAK, IN_NOT_VIEW),
	ROW_IN("vpn-leaking/import-route-target/as4", FAM_VPN_LEAK, IN_NOT_VIEW),
	ROW_IN("vpn-leaking/export-next-hop", FAM_VPN_LEAK, IN_NOT_VIEW),
	ROW_IN("vpn-leaking/export-label", FAM_VPN_LEAK, IN_NOT_VIEW),
	ROW_IN("vpn-leaking/export-label-allocation", FAM_VPN_LEAK, IN_NOT_VIEW),
	ROW_IN("vpn-leaking/export-route-map", FAM_VPN_LEAK, IN_NOT_VIEW),
	ROW_IN("vpn-leaking/import-route-map", FAM_VPN_LEAK, IN_NOT_VIEW),
	/*
	 * the import between instances (bgpd/bgp_model_vpn.c), with its rules
	 * (vpn_import_validate() in bgpd/bgp_model_rules.c)
	 */
	ROW_IN("vpn-leaking/import-from-instance", FAM_VPN_LEAK, IN_NOT_VIEW),
	ROW_IN("vpn-leaking/import-from-instance/evpn-route-next-hop", FAM_VPN_LEAK, IN_NOT_VIEW),
	ROW_IN("vpn-leaking/evpn-route-next-hop", FAM_VPN_LEAK, IN_NOT_VIEW),
	/* of the VPN families, which l3vpn default alone takes (base_only) */
	ROW_IN("retain-all-vpn-routes", FAM_VPN, BGP_MODEL_AF_IN_BASE),
	/* the interfaces of the flowspec rules, of l3vpn default alone */
	ROW_IN("install-interface", FAM_FS, BGP_MODEL_AF_IN_BASE),
	/* the BGP-LS fabric topology, of l3vpn default alone (base_only) */
	ROW_IN("distribute-fabric-topology/enabled", FAM_LS, BGP_MODEL_AF_IN_BASE),
	ROW_IN("distribute-fabric-topology/instance-id", FAM_LS, BGP_MODEL_AF_IN_BASE),
	ROWS_END,
};

/* What bgpd does not build yet. */
const struct bgp_model_af_row bgp_model_af_not_built[] = {
	/* not built in any kind of instance */
	/* af-distance-by-source; the access-list names a policy object, not built */
	ROW("distance-by-source/access-list", FAM_DBS),
	/*
	 * af-vpn-leaking, not of a view (bgp_model_af_not_of_family): the
	 * SRv6 SID and flowspec redirect are not built
	 */
	ROW_IN("vpn-leaking/export-srv6-sid", FAM_VPN_LEAK, IN_NOT_VIEW),
	ROW_IN("vpn-leaking/flowspec-redirect-import-route-target/as2", FAM_VPN_LEAK, IN_NOT_VIEW),
	ROW_IN("vpn-leaking/flowspec-redirect-import-route-target/ipv4", FAM_VPN_LEAK, IN_NOT_VIEW),
	ROW_IN("vpn-leaking/flowspec-redirect-import-route-target/as4", FAM_VPN_LEAK, IN_NOT_VIEW),
	/* af-srv6-sid-export, of l3vpn default (bgp_model_af_not_of_family) */
	ROW_IN("srv6-sid-export/sid", FAM_V4U | FAM_V6U, BGP_MODEL_AF_IN_BASE),
	ROW_IN("srv6-sid-export/behavior-dt46", FAM_V4U | FAM_V6U, BGP_MODEL_AF_IN_BASE),
	ROW_IN("srv6-sid-export/route-map", FAM_V4U | FAM_V6U, BGP_MODEL_AF_IN_BASE),
	ROWS_END,
};

/* What bgpd has not in a family, or not in a kind of instance. */
const struct bgp_model_af_row bgp_model_af_not_of_family[] = {
	/* classic has no table-map there */
	ROW("rib-route-map", (FAM_UNI | FAM_VPN) & ~FAM_RIB_MAP),
	/* IPv4 only; labeled unicast reads the one of unicast (FAM_BACKDOOR) */
	ROW("network/backdoor", FAM_V6U | FAM_V6M | FAM_V4LU | FAM_V6LU),
	/* classic has no aggregate in IPv6 multicast */
	ROW("aggregate", FAM_V6M),
	ROW("aggregate/as-set", FAM_V6M),
	ROW("aggregate/summary-only", FAM_V6M),
	ROW("aggregate/suppress-route-map", FAM_V6M),
	ROW("aggregate/route-map", FAM_V6M),
	ROW("aggregate/origin", FAM_V6M),
	ROW("aggregate/matching-med-only", FAM_V6M),
	ROW("aggregate/unreachable-prefix-announcement/enabled", FAM_V6M),
	ROW("aggregate/unreachable-prefix-announcement/drop", FAM_V6M),
	ROW("aggregate/unreachable-prefix-announcement/maximum-routes", FAM_V6M),
	/*
	 * classic has no maximum-paths in multicast and VPN; labeled unicast
	 * reads the one of unicast (FAM_MPATH)
	 */
	ROW("maximum-paths/ebgp", FAM_V4M | FAM_V6M | FAM_V4LU | FAM_V6LU | FAM_VPN),
	ROW("maximum-paths/ibgp", FAM_V4M | FAM_V6M | FAM_V4LU | FAM_V6LU | FAM_VPN),
	ROW("maximum-paths/ibgp-equal-cluster-length",
	    FAM_V4M | FAM_V6M | FAM_V4LU | FAM_V6LU | FAM_VPN),
	/* bgpd reads no dampening of labeled unicast and of VPN */
	ROW("dampening/enabled", FAM_V4LU | FAM_V6LU | FAM_VPN),
	ROW("dampening/half-life", FAM_V4LU | FAM_V6LU | FAM_VPN),
	ROW("dampening/reuse-threshold", FAM_V4LU | FAM_V6LU | FAM_VPN),
	ROW("dampening/suppress-threshold", FAM_V4LU | FAM_V6LU | FAM_VPN),
	ROW("dampening/max-suppress-time", FAM_V4LU | FAM_V6LU | FAM_VPN),
	/* classic has no distance in labeled unicast and VPN */
	ROW("distance/external", FAM_V4LU | FAM_V6LU | FAM_VPN),
	ROW("distance/internal", FAM_V4LU | FAM_V6LU | FAM_VPN),
	ROW("distance/local", FAM_V4LU | FAM_V6LU | FAM_VPN),
	/*
	 * A view takes no zebra routes and redistributes nothing (the
	 * registration is the one of VRF 0); IPv6 has no numbered OSPF and no
	 * redistribute-table.
	 */
	ROW_IN("redistribute", FAM_REDIST, BGP_MODEL_AF_IN_VIEW),
	ROW_IN("redistribute/metric", FAM_REDIST, BGP_MODEL_AF_IN_VIEW),
	ROW_IN("redistribute/route-map", FAM_REDIST, BGP_MODEL_AF_IN_VIEW),
	ROW_IN("redistribute-ospf-instance", FAM_REDIST_V4, BGP_MODEL_AF_IN_VIEW),
	ROW_IN("redistribute-ospf-instance/metric", FAM_REDIST_V4, BGP_MODEL_AF_IN_VIEW),
	ROW_IN("redistribute-ospf-instance/route-map", FAM_REDIST_V4, BGP_MODEL_AF_IN_VIEW),
	ROW("redistribute-ospf-instance", FAM_V6U),
	ROW("redistribute-ospf-instance/metric", FAM_V6U),
	ROW("redistribute-ospf-instance/route-map", FAM_V6U),
	ROW_IN("redistribute-table", FAM_REDIST_V4, BGP_MODEL_AF_IN_VIEW),
	ROW_IN("redistribute-table/metric", FAM_REDIST_V4, BGP_MODEL_AF_IN_VIEW),
	ROW_IN("redistribute-table/route-map", FAM_REDIST_V4, BGP_MODEL_AF_IN_VIEW),
	ROW("redistribute-table", FAM_V6U),
	ROW("redistribute-table/metric", FAM_V6U),
	ROW("redistribute-table/route-map", FAM_V6U),
	ROW_IN("redistribute-table-direct", FAM_REDIST, BGP_MODEL_AF_IN_VIEW),
	ROW_IN("redistribute-table-direct/metric", FAM_REDIST, BGP_MODEL_AF_IN_VIEW),
	ROW_IN("redistribute-table-direct/route-map", FAM_REDIST, BGP_MODEL_AF_IN_VIEW),
	/*
	 * a view leaks nothing (classic refuses
	 * `import|export vpn` there, and a view installs no routes)
	 */
	ROW_IN("vpn-leaking/export-to-vpn", FAM_VPN_LEAK, BGP_MODEL_AF_IN_VIEW),
	ROW_IN("vpn-leaking/import-from-vpn", FAM_VPN_LEAK, BGP_MODEL_AF_IN_VIEW),
	ROW_IN("vpn-leaking/export-route-distinguisher/as2/administrator", FAM_VPN_LEAK,
	       BGP_MODEL_AF_IN_VIEW),
	ROW_IN("vpn-leaking/export-route-distinguisher/as2/assigned-number", FAM_VPN_LEAK,
	       BGP_MODEL_AF_IN_VIEW),
	ROW_IN("vpn-leaking/export-route-distinguisher/ipv4/administrator", FAM_VPN_LEAK,
	       BGP_MODEL_AF_IN_VIEW),
	ROW_IN("vpn-leaking/export-route-distinguisher/ipv4/assigned-number", FAM_VPN_LEAK,
	       BGP_MODEL_AF_IN_VIEW),
	ROW_IN("vpn-leaking/export-route-distinguisher/as4/administrator", FAM_VPN_LEAK,
	       BGP_MODEL_AF_IN_VIEW),
	ROW_IN("vpn-leaking/export-route-distinguisher/as4/assigned-number", FAM_VPN_LEAK,
	       BGP_MODEL_AF_IN_VIEW),
	ROW_IN("vpn-leaking/export-route-target/as2", FAM_VPN_LEAK, BGP_MODEL_AF_IN_VIEW),
	ROW_IN("vpn-leaking/export-route-target/ipv4", FAM_VPN_LEAK, BGP_MODEL_AF_IN_VIEW),
	ROW_IN("vpn-leaking/export-route-target/as4", FAM_VPN_LEAK, BGP_MODEL_AF_IN_VIEW),
	ROW_IN("vpn-leaking/import-route-target/as2", FAM_VPN_LEAK, BGP_MODEL_AF_IN_VIEW),
	ROW_IN("vpn-leaking/import-route-target/ipv4", FAM_VPN_LEAK, BGP_MODEL_AF_IN_VIEW),
	ROW_IN("vpn-leaking/import-route-target/as4", FAM_VPN_LEAK, BGP_MODEL_AF_IN_VIEW),
	ROW_IN("vpn-leaking/export-route-map", FAM_VPN_LEAK, BGP_MODEL_AF_IN_VIEW),
	ROW_IN("vpn-leaking/import-route-map", FAM_VPN_LEAK, BGP_MODEL_AF_IN_VIEW),
	ROW_IN("vpn-leaking/export-next-hop", FAM_VPN_LEAK, BGP_MODEL_AF_IN_VIEW),
	ROW_IN("vpn-leaking/export-label", FAM_VPN_LEAK, BGP_MODEL_AF_IN_VIEW),
	ROW_IN("vpn-leaking/export-label-allocation", FAM_VPN_LEAK, BGP_MODEL_AF_IN_VIEW),
	ROW_IN("vpn-leaking/export-srv6-sid", FAM_VPN_LEAK, BGP_MODEL_AF_IN_VIEW),
	ROW_IN("vpn-leaking/flowspec-redirect-import-route-target/as2", FAM_VPN_LEAK,
	       BGP_MODEL_AF_IN_VIEW),
	ROW_IN("vpn-leaking/flowspec-redirect-import-route-target/ipv4", FAM_VPN_LEAK,
	       BGP_MODEL_AF_IN_VIEW),
	ROW_IN("vpn-leaking/flowspec-redirect-import-route-target/as4", FAM_VPN_LEAK,
	       BGP_MODEL_AF_IN_VIEW),
	ROW_IN("vpn-leaking/import-from-instance", FAM_VPN_LEAK, BGP_MODEL_AF_IN_VIEW),
	ROW_IN("vpn-leaking/import-from-instance/evpn-route-next-hop", FAM_VPN_LEAK,
	       BGP_MODEL_AF_IN_VIEW),
	ROW_IN("vpn-leaking/evpn-route-next-hop", FAM_VPN_LEAK, BGP_MODEL_AF_IN_VIEW),
	/*
	 * the SRv6 SID of the global table: the schema has it in every l3vpn,
	 * the global table is the one of l3vpn default
	 */
	ROW_IN("srv6-sid-export/sid", FAM_V4U | FAM_V6U, BGP_MODEL_AF_IN_TENANT),
	ROW_IN("srv6-sid-export/behavior-dt46", FAM_V4U | FAM_V6U, BGP_MODEL_AF_IN_TENANT),
	ROW_IN("srv6-sid-export/route-map", FAM_V4U | FAM_V6U, BGP_MODEL_AF_IN_TENANT),
	ROWS_END,
};

bool bgp_model_af_of_kind(enum bgp_model_af af, unsigned int kind)
{
	/* base_only of the family's row */
	return bgp_model_fam_of_kind(bgp_model_fam_of_af(af), kind);
}

bool bgp_model_af_row_has(const struct bgp_model_af_row *row, const char *path,
			  enum bgp_model_af af, unsigned int kind)
{
	return af < BGP_MODEL_AF_COUNT && CHECK_FLAG(row->families, 1u << af) &&
	       CHECK_FLAG(row->instances, kind) && !strcmp(row->path, path) &&
	       /* no row of a family the kind has not */
	       bgp_model_af_of_kind(af, kind);
}

/* The row of path in af of an instance of kind in table, NULL where table has none. */
static const struct bgp_model_af_row *af_row(const struct bgp_model_af_row *table, const char *path,
					     enum bgp_model_af af, unsigned int kind)
{
	for (; table->path; table++)
		if (bgp_model_af_row_has(table, path, af, kind))
			return table;
	return NULL;
}

/* The data path of node below family, without keys: "aggregate/origin". */
static void af_path(const struct lyd_node *family, const struct lyd_node *node, char *path,
		    size_t size)
{
	char below[XPATH_MAXLEN];
	const struct lyd_node *at;

	path[0] = '\0';
	for (at = node; at && at != family; at = lyd_parent(at)) {
		strlcpy(below, path, sizeof(below));
		snprintfrr(path, size, "%s%s%s", at->schema->name, below[0] ? "/" : "", below);
	}
}

/*
 * The first node below family (the container of af) that bgpd does not
 * take: an entry of a list, whatever it writes, or a leaf the tree writes
 * itself, without a row in the built table. *of_family: its row is in the
 * table of what bgpd has not there, or the kind of instance has not the
 * family (bgp_model_af_of_kind()); else bgpd does not build it
 * yet, also where no table has its row.
 */
static const struct lyd_node *af_not_taken(const struct lyd_node *family, enum bgp_model_af af,
					   unsigned int kind, bool *of_family)
{
	char path[XPATH_MAXLEN];
	struct lyd_node *at;
	bool entry, written;

	LYD_TREE_DFS_BEGIN (family, at) {
		entry = at->schema->nodetype == LYS_LIST;
		written = CHECK_FLAG(at->schema->nodetype, LYS_LEAF | LYS_LEAFLIST) &&
			  !CHECK_FLAG(at->flags, LYD_DEFAULT) && !lysc_is_key(at->schema);
		if (entry || written) {
			af_path(family, at, path, sizeof(path));
			if (!af_row(bgp_model_af_built, path, af, kind)) {
				*of_family = af_row(bgp_model_af_not_of_family, path, af, kind) !=
						     NULL ||
					     !bgp_model_af_of_kind(af, kind);
				return at;
			}
		}
		LYD_TREE_DFS_END(family, at);
	}
	return NULL;
}

/* The refusal of entry with text, after the path of the entry. */
static int entry_refused(const struct lyd_node *entry, const char *text, char *errmsg,
			 size_t errmsg_len)
{
	char xpath[XPATH_MAXLEN];

	yang_dnode_get_path(entry, xpath, sizeof(xpath));
	snprintfrr(errmsg, errmsg_len, "%s: %s", xpath, text);
	return NB_ERR_VALIDATION;
}

/*
 * The rules on the values of a family whose nodes bgpd takes, on the final
 * tree alone:
 * - export-label-allocation per-next-hop is not built (per-vrf, written or
 *   not, is);
 * - dampening with a suppress-threshold below its reuse-threshold, each
 *   resolved (unset: 2000 and 750), whether enabled is true or not: bgpd
 *   would refuse the pair (bgp_af_dampening_set_rule()) when the family is
 *   dampened.
 */
static int af_values_validate(const struct lyd_node *family, enum bgp_model_af af,
			      unsigned int kind, char *errmsg, size_t errmsg_len)
{
	const struct lyd_node *damp, *vpn;
	char xpath[XPATH_MAXLEN];
	uint32_t reuse, suppress;

	if (af_row(bgp_model_af_built, "vpn-leaking/export-label-allocation", af, kind)) {
		vpn = yang_dnode_get(family, "vpn-leaking");
		if (vpn && bgp_model_value_is(vpn, "export-label-allocation", "per-next-hop"))
			return entry_refused(yang_dnode_get(vpn, "export-label-allocation"),
					     BGP_MODEL_NOT_BUILT, errmsg, errmsg_len);
	}
	if (!af_row(bgp_model_af_built, "dampening/enabled", af, kind))
		return NB_OK;
	damp = yang_dnode_get(family, "dampening");
	if (!damp)
		return NB_OK;
	reuse = bgp_model_leaf_number(damp, "reuse-threshold", BGP_MODEL_DAMP_REUSE);
	suppress = bgp_model_leaf_number(damp, "suppress-threshold", BGP_MODEL_DAMP_SUPPRESS);
	if (suppress >= reuse)
		return NB_OK;
	yang_dnode_get_path(damp, xpath, sizeof(xpath));
	snprintfrr(errmsg, errmsg_len, "%s: " BGP_MODEL_DAMP_REFUSED, xpath, suppress, reuse);
	return NB_ERR_VALIDATION;
}

/* Whether af is a family of IPv6 prefixes (the AFI of its row). */
static bool af_is_ipv6(enum bgp_model_af af)
{
	return bgp_model_fam(bgp_model_fam_of_af(af))->afi == AFI_IP6;
}


/*
 * The prefix of an entry of network, aggregate, distance-by-source or an
 * rd list: of the family's AFI, and for what is originated (originated)
 * no IPv6 link-local prefix, as the classic network command refuses
 * (bgp_static_set()). libyang holds the prefix with its host bits zeroed.
 */
static int prefix_validate(const struct lyd_node *entry, enum bgp_model_af af, bool originated,
			   char *errmsg, size_t errmsg_len)
{
	struct prefix p;

	yang_dnode_get_prefix(&p, entry, "prefix");
	if (p.family != (af_is_ipv6(af) ? AF_INET6 : AF_INET))
		return entry_refused(entry, BGP_MODEL_PREFIX_NOT_OF_FAMILY, errmsg, errmsg_len);
	if (originated && p.family == AF_INET6 && IN6_IS_ADDR_LINKLOCAL(&p.u.prefix6))
		return entry_refused(entry, BGP_MODEL_PREFIX_LINK_LOCAL, errmsg, errmsg_len);
	return NB_OK;
}

/*
 * An entry of an rd list of EVPN: a prefix of either family, no IPv6
 * link-local prefix and a gateway IP of the family of the prefix, as the
 * classic network command of EVPN refuses (bgp_static_set()); and no route
 * its receivers treat as withdrawn (RFC 9136 section 3.2, the parse of
 * bgpd in process_type5_route()): a group router MAC, or label, ESI,
 * gateway IP and router MAC all zero.
 */
static int evpn_network_validate(const struct lyd_node *entry, char *errmsg, size_t errmsg_len)
{
	struct prefix p;
	struct ipaddr gw = {};
	struct ethaddr mac = {};
	static const esi_t no_esi;
	esi_t esi = {};

	yang_dnode_get_prefix(&p, entry, "prefix");
	if (p.family == AF_INET6 && IN6_IS_ADDR_LINKLOCAL(&p.u.prefix6))
		return entry_refused(entry, BGP_MODEL_PREFIX_LINK_LOCAL, errmsg, errmsg_len);
	if (bgp_model_written(entry, "gateway-ip")) {
		yang_dnode_get_ip(&gw, entry, "gateway-ip");
		if ((gw.ipa_type == IPADDR_V6) != (p.family == AF_INET6))
			return entry_refused(entry, BGP_MODEL_GATEWAY_NOT_OF_PREFIX, errmsg,
					     errmsg_len);
	}
	if (bgp_model_written(entry, "router-mac")) {
		yang_dnode_get_mac(&mac, entry, "router-mac");
		if (mac.octet[0] & 0x01)
			return entry_refused(entry, BGP_MODEL_EVPN_ROUTER_MAC_GROUP, errmsg,
					     errmsg_len);
	}
	if (bgp_model_written(entry, "esi"))
		str_to_esi(yang_dnode_get_string(entry, "esi"), &esi);
	if (bgp_model_leaf_number(entry, "label", 0) == 0 && is_zero_mac(&mac) &&
	    !memcmp(&esi, &no_esi, sizeof(esi)) && ipaddr_is_zero(&gw))
		return entry_refused(entry, BGP_MODEL_EVPN_ROUTE_EMPTY, errmsg, errmsg_len);
	return NB_OK;
}

/*
 * The rules on the entries of the lists of a family, on the final tree
 * alone; the walk refused before every entry of a list
 * bgpd does not build there.
 */
static int af_lists_validate(const struct lyd_node *family, enum bgp_model_af af, char *errmsg,
			     size_t errmsg_len)
{
	const struct lyd_node *entry, *rd_entry, *networks;
	const char *name;
	char text[128];
	uint32_t table;
	struct prefix p;
	int ret = NB_OK;
	size_t len;

	LY_LIST_FOR (lyd_child(family), entry) {
		name = entry->schema->name;
		if (!strcmp(name, "network") && entry->schema->nodetype == LYS_LIST) {
			ret = prefix_validate(entry, af, true, errmsg, errmsg_len);
			if (ret == NB_OK && bgp_model_written(entry, "label-index") &&
			    bgp_model_leaf_number(entry, "label-index", 1) == 0)
				ret = entry_refused(entry, BGP_MODEL_LABEL_INDEX_ZERO, errmsg,
						    errmsg_len);
		} else if (!strcmp(name, "network")) {
			/* the container of the rd lists of VPN and EVPN */
			networks = entry;
			LY_LIST_FOR (lyd_child(networks), rd_entry) {
				if (af == BGP_MODEL_AF_L2VPN_EVPN)
					ret = evpn_network_validate(rd_entry, errmsg, errmsg_len);
				else
					ret = prefix_validate(rd_entry, af, true, errmsg,
							      errmsg_len);
				if (ret != NB_OK)
					return ret;
			}
		} else if (!strcmp(name, "aggregate")) {
			ret = prefix_validate(entry, af, false, errmsg, errmsg_len);
			if (ret == NB_OK) {
				yang_dnode_get_prefix(&p, entry, "prefix");
				/* bgp_af_aggregate_prefix_rule(), in bits */
				if (is_host_route(&p))
					ret = entry_refused(entry, BGP_MODEL_AGGREGATE_HOST,
							    errmsg, errmsg_len);
			}
		} else if (!strcmp(name, "distance-by-source")) {
			ret = prefix_validate(entry, af, false, errmsg, errmsg_len);
		} else if (!strcmp(name, "redistribute")) {
			/* EIGRP routes are IPv4 only (lib/route_types.txt) */
			if (af_is_ipv6(af) && bgp_model_value_is(entry, "protocol", "eigrp"))
				ret = entry_refused(entry, BGP_MODEL_NOT_OF_FAMILY, errmsg,
						    errmsg_len);
		} else if (!strcmp(name, "install-interface")) {
			/* bgp_pbr_interfaces_set() keeps the name in IFNAMSIZ bytes */
			len = strlen(yang_dnode_get_string(entry, NULL));
			if (len < 1 || len >= IFNAMSIZ) {
				snprintfrr(text, sizeof(text), BGP_MODEL_IFNAME_REFUSED,
					   IFNAMSIZ - 1);
				ret = entry_refused(entry, text, errmsg, errmsg_len);
			}
		} else if (!strcmp(name, "redistribute-table-direct")) {
			/* bgp_af_redistribute_table_direct_rule() */
			table = bgp_model_leaf_number(entry, "table-id", 0);
			if (table == RT_TABLE_MAIN || table == RT_TABLE_LOCAL) {
				snprintfrr(text, sizeof(text), BGP_MODEL_TABLE_DIRECT_REFUSED,
					   table);
				ret = entry_refused(entry, text, errmsg, errmsg_len);
			}
		}
		if (ret != NB_OK)
			return ret;
	}
	return NB_OK;
}

int bgp_model_af_validate(const struct lyd_node *inst, char *errmsg, size_t errmsg_len)
{
	const struct lyd_node *families = yang_dnode_get(inst, "address-family");
	const struct lyd_node *family, *node = NULL;
	enum bgp_model_af af;
	char xpath[XPATH_MAXLEN];
	bool of_family = false;
	int ret;

	if (!families)
		return NB_OK;
	LY_LIST_FOR (lyd_child(families), family) {
		af = af_of(family->schema->name);
		node = af_not_taken(family, af, bgp_model_af_rows_kind(af, inst), &of_family);
		if (node)
			break;
	}
	if (node) {
		yang_dnode_get_path(node, xpath, sizeof(xpath));
		snprintfrr(errmsg, errmsg_len, "%s: %s", xpath,
			   of_family ? BGP_MODEL_NOT_OF_FAMILY : BGP_MODEL_NOT_BUILT);
		return NB_ERR_VALIDATION;
	}
	LY_LIST_FOR (lyd_child(families), family) {
		af = af_of(family->schema->name);
		ret = af_values_validate(family, af, bgp_model_af_rows_kind(af, inst), errmsg,
					 errmsg_len);
		if (ret != NB_OK)
			return ret;
		ret = af_lists_validate(family, af, errmsg, errmsg_len);
		if (ret != NB_OK)
			return ret;
	}
	return NB_OK;
}
