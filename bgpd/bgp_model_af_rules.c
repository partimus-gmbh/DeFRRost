// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The address families of the instances of the BGP model (frr-bgp): of
 * each node below the address-family of an instance, whether bgpd builds
 * it, does not build it yet, or has no such setting in that family or
 * kind of instance.
 *
 * mgmtd and bgpd compile this file: bgp_model_instance_rules()
 * (bgpd/bgp_model_rules.c) checks the families of every instance with it,
 * so mgmtd refuses at the commit what bgpd would not apply, also while
 * bgpd is away.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "northbound.h"
#include "printfrr.h"
#include "yang.h"

#include "bgpd/bgp_model.h"

static const char *const af_names[] = {
	[BGP_MODEL_AF_IPV4_UNICAST] = "ipv4-unicast",
	[BGP_MODEL_AF_IPV4_MULTICAST] = "ipv4-multicast",
	[BGP_MODEL_AF_IPV4_LABELED_UNICAST] = "ipv4-labeled-unicast",
	[BGP_MODEL_AF_IPV6_UNICAST] = "ipv6-unicast",
	[BGP_MODEL_AF_IPV6_MULTICAST] = "ipv6-multicast",
	[BGP_MODEL_AF_IPV6_LABELED_UNICAST] = "ipv6-labeled-unicast",
	[BGP_MODEL_AF_IPV4_VPN] = "ipv4-vpn",
	[BGP_MODEL_AF_IPV6_VPN] = "ipv6-vpn",
	[BGP_MODEL_AF_IPV4_FLOWSPEC] = "ipv4-flowspec",
	[BGP_MODEL_AF_IPV6_FLOWSPEC] = "ipv6-flowspec",
	[BGP_MODEL_AF_LINK_STATE] = "link-state",
};

const char *bgp_model_af_name(enum bgp_model_af af)
{
	return af_names[af];
}

/* The family of a container below address-family, BGP_MODEL_AF_COUNT for none. */
static enum bgp_model_af af_of(const char *name)
{
	enum bgp_model_af af;

	for (af = 0; af < BGP_MODEL_AF_COUNT; af++)
		if (!strcmp(af_names[af], name))
			break;
	return af;
}

unsigned int bgp_model_af_kind(const struct lyd_node *inst)
{
	if (!strcmp(inst->schema->name, "view"))
		return BGP_MODEL_AF_IN_VIEW;
	/* the base instance is a top-level node, the BGP of a tenant is below its l3vpn */
	return lyd_parent(inst) ? BGP_MODEL_AF_IN_TENANT : BGP_MODEL_AF_IN_BASE;
}

/* clang-format off */
#define FAM(name) (1u << BGP_MODEL_AF_##name)
#define FAM_V4U	  FAM(IPV4_UNICAST)
#define FAM_V4M	  FAM(IPV4_MULTICAST)
#define FAM_V4LU  FAM(IPV4_LABELED_UNICAST)
#define FAM_V6U	  FAM(IPV6_UNICAST)
#define FAM_V6M	  FAM(IPV6_MULTICAST)
#define FAM_V6LU  FAM(IPV6_LABELED_UNICAST)
/* the families of an instance of any kind: af-unicast-common */
#define FAM_UNI	  (FAM_V4U | FAM_V4M | FAM_V4LU | FAM_V6U | FAM_V6M | FAM_V6LU)
#define FAM_VPN	  (FAM(IPV4_VPN) | FAM(IPV6_VPN))
#define FAM_FS	  (FAM(IPV4_FLOWSPEC) | FAM(IPV6_FLOWSPEC))
#define FAM_LS	  FAM(LINK_STATE)

/* a row in every kind of instance that has the families */
#define ROW(p, f)	  { .path = (p), .families = (f), .instances = BGP_MODEL_AF_IN_ALL }
/* a row in some kinds of instance only */
#define ROW_IN(p, f, i) { .path = (p), .families = (f), .instances = (i) }
#define ROWS_END	  { .path = NULL }

#define IN_NOT_VIEW (BGP_MODEL_AF_IN_BASE | BGP_MODEL_AF_IN_TENANT)

/*
 * The families of each setting: where classic installs the command and
 * bgpd reads what it sets.
 */
/* maximum-paths: not in multicast and VPN */
#define FAM_MPATH (FAM_V4U | FAM_V4LU | FAM_V6U | FAM_V6LU)
/* dampening: not in labeled unicast (its routes are dampened as unicast) and VPN */
#define FAM_DAMP  (FAM_V4U | FAM_V4M | FAM_V6U | FAM_V6M)
/* distance: not in labeled unicast and VPN */
#define FAM_DIST  (FAM_V4U | FAM_V4M | FAM_V6U | FAM_V6M)
/* aggregate: not in IPv6 multicast */
#define FAM_AGGR  (FAM_UNI & ~FAM_V6M)
/* backdoor: IPv4 only */
#define FAM_BACKDOOR (FAM_V4U | FAM_V4M | FAM_V4LU)
/* the redistribute lists of IPv4 only */
#define FAM_REDIST_V4 FAM_V4U
#define FAM_REDIST    (FAM_V4U | FAM_V6U)

/*
 * What bgpd applies. A setting bgpd builds has its rows here, not in
 * bgp_model_af_not_built.
 */
const struct bgp_model_af_row bgp_model_af_built[] = {
	ROWS_END,
};

/* What bgpd does not build yet. */
const struct bgp_model_af_row bgp_model_af_not_built[] = {
	/* af-networks */
	ROW("network", FAM_UNI),
	ROW("network/route-map", FAM_UNI),
	ROW("network/label-index", FAM_UNI),
	ROW("network/backdoor", FAM_BACKDOOR),
	/* af-aggregates */
	ROW("aggregate", FAM_AGGR),
	ROW("aggregate/as-set", FAM_AGGR),
	ROW("aggregate/summary-only", FAM_AGGR),
	ROW("aggregate/suppress-route-map", FAM_AGGR),
	ROW("aggregate/route-map", FAM_AGGR),
	ROW("aggregate/origin", FAM_AGGR),
	ROW("aggregate/matching-med-only", FAM_AGGR),
	ROW("aggregate/unreachable-prefix-announcement/enabled", FAM_AGGR),
	ROW("aggregate/unreachable-prefix-announcement/drop", FAM_AGGR),
	ROW("aggregate/unreachable-prefix-announcement/maximum-routes", FAM_AGGR),
	/* af-best-path */
	ROW("maximum-paths/ebgp", FAM_MPATH),
	ROW("maximum-paths/ibgp", FAM_MPATH),
	ROW("maximum-paths/ibgp-equal-cluster-length", FAM_MPATH),
	ROW("rib-route-map", FAM_UNI | FAM_VPN),
	ROW("dampening/enabled", FAM_DAMP),
	ROW("dampening/half-life", FAM_DAMP),
	ROW("dampening/reuse-threshold", FAM_DAMP),
	ROW("dampening/suppress-threshold", FAM_DAMP),
	ROW("dampening/max-suppress-time", FAM_DAMP),
	/* af-distance */
	ROW("distance/external", FAM_DIST),
	ROW("distance/internal", FAM_DIST),
	ROW("distance/local", FAM_DIST),
	/* af-redistribute, not in a view */
	ROW_IN("redistribute", FAM_REDIST, IN_NOT_VIEW),
	ROW_IN("redistribute/metric", FAM_REDIST, IN_NOT_VIEW),
	ROW_IN("redistribute/route-map", FAM_REDIST, IN_NOT_VIEW),
	ROW_IN("redistribute-ospf-instance", FAM_REDIST_V4, IN_NOT_VIEW),
	ROW_IN("redistribute-ospf-instance/metric", FAM_REDIST_V4, IN_NOT_VIEW),
	ROW_IN("redistribute-ospf-instance/route-map", FAM_REDIST_V4, IN_NOT_VIEW),
	ROW_IN("redistribute-table", FAM_REDIST_V4, IN_NOT_VIEW),
	ROW_IN("redistribute-table/metric", FAM_REDIST_V4, IN_NOT_VIEW),
	ROW_IN("redistribute-table/route-map", FAM_REDIST_V4, IN_NOT_VIEW),
	ROW_IN("redistribute-table-direct", FAM_REDIST, IN_NOT_VIEW),
	ROW_IN("redistribute-table-direct/metric", FAM_REDIST, IN_NOT_VIEW),
	ROW_IN("redistribute-table-direct/route-map", FAM_REDIST, IN_NOT_VIEW),
	/* af-distance-by-source */
	ROW("distance-by-source", FAM_V4U | FAM_V4M | FAM_V6U | FAM_V6M),
	ROW("distance-by-source/distance", FAM_V4U | FAM_V4M | FAM_V6U | FAM_V6M),
	ROW("distance-by-source/access-list", FAM_V4U | FAM_V4M | FAM_V6U | FAM_V6M),
	/* af-vpn-leaking */
	ROW("vpn-leaking/export-to-vpn", FAM_V4U | FAM_V6U),
	ROW("vpn-leaking/import-from-vpn", FAM_V4U | FAM_V6U),
	ROW("vpn-leaking/export-route-distinguisher/as2/administrator", FAM_V4U | FAM_V6U),
	ROW("vpn-leaking/export-route-distinguisher/as2/assigned-number", FAM_V4U | FAM_V6U),
	ROW("vpn-leaking/export-route-distinguisher/ipv4/administrator", FAM_V4U | FAM_V6U),
	ROW("vpn-leaking/export-route-distinguisher/ipv4/assigned-number", FAM_V4U | FAM_V6U),
	ROW("vpn-leaking/export-route-distinguisher/as4/administrator", FAM_V4U | FAM_V6U),
	ROW("vpn-leaking/export-route-distinguisher/as4/assigned-number", FAM_V4U | FAM_V6U),
	ROW("vpn-leaking/export-route-target/as2", FAM_V4U | FAM_V6U),
	ROW("vpn-leaking/export-route-target/ipv4", FAM_V4U | FAM_V6U),
	ROW("vpn-leaking/export-route-target/as4", FAM_V4U | FAM_V6U),
	ROW("vpn-leaking/import-route-target/as2", FAM_V4U | FAM_V6U),
	ROW("vpn-leaking/import-route-target/ipv4", FAM_V4U | FAM_V6U),
	ROW("vpn-leaking/import-route-target/as4", FAM_V4U | FAM_V6U),
	ROW("vpn-leaking/export-route-map", FAM_V4U | FAM_V6U),
	ROW("vpn-leaking/import-route-map", FAM_V4U | FAM_V6U),
	ROW("vpn-leaking/export-next-hop", FAM_V4U | FAM_V6U),
	ROW("vpn-leaking/export-label", FAM_V4U | FAM_V6U),
	ROW("vpn-leaking/export-label-allocation", FAM_V4U | FAM_V6U),
	ROW("vpn-leaking/export-srv6-sid", FAM_V4U | FAM_V6U),
	ROW("vpn-leaking/flowspec-redirect-import-route-target/as2", FAM_V4U | FAM_V6U),
	ROW("vpn-leaking/flowspec-redirect-import-route-target/ipv4", FAM_V4U | FAM_V6U),
	ROW("vpn-leaking/flowspec-redirect-import-route-target/as4", FAM_V4U | FAM_V6U),
	ROW("vpn-leaking/import-from-instance", FAM_V4U | FAM_V6U),
	/* af-unreachable-prefix-announcement */
	ROW("unreachable-prefix-announcement/originate-for-all-prefixes", FAM_V4U | FAM_V6U),
	ROW("unreachable-prefix-announcement/maximum-routes", FAM_V4U | FAM_V6U),
	ROW("unreachable-prefix-announcement/drop", FAM_V4U | FAM_V6U),
	/* af-ipv6-next-hop */
	ROW("prefer-global-next-hop", FAM_V6U | FAM_V6M),
	/* af-srv6-sid-export, of the base instance */
	ROW_IN("srv6-sid-export/sid", FAM_V4U | FAM_V6U, BGP_MODEL_AF_IN_BASE),
	ROW_IN("srv6-sid-export/behavior-dt46", FAM_V4U | FAM_V6U, BGP_MODEL_AF_IN_BASE),
	ROW_IN("srv6-sid-export/route-map", FAM_V4U | FAM_V6U, BGP_MODEL_AF_IN_BASE),
	/* vpn-af */
	ROW("network/rd-as2", FAM_VPN),
	ROW("network/rd-as2/label", FAM_VPN),
	ROW("network/rd-as2/route-map", FAM_VPN),
	ROW("network/rd-ipv4", FAM_VPN),
	ROW("network/rd-ipv4/label", FAM_VPN),
	ROW("network/rd-ipv4/route-map", FAM_VPN),
	ROW("network/rd-as4", FAM_VPN),
	ROW("network/rd-as4/label", FAM_VPN),
	ROW("network/rd-as4/route-map", FAM_VPN),
	ROW("retain-all-vpn-routes", FAM_VPN),
	/* flowspec-af */
	ROW("install-interface", FAM_FS),
	/* link-state */
	ROW("distribute-fabric-topology/enabled", FAM_LS),
	ROW("distribute-fabric-topology/instance-id", FAM_LS),
	ROWS_END,
};

/* What bgpd has not in a family, or not in a kind of instance. */
const struct bgp_model_af_row bgp_model_af_not_of_family[] = {
	/* IPv4 only */
	ROW("network/backdoor", FAM_V6U | FAM_V6M | FAM_V6LU),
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
	/* classic has no maximum-paths in multicast and VPN */
	ROW("maximum-paths/ebgp", FAM_V4M | FAM_V6M | FAM_VPN),
	ROW("maximum-paths/ibgp", FAM_V4M | FAM_V6M | FAM_VPN),
	ROW("maximum-paths/ibgp-equal-cluster-length", FAM_V4M | FAM_V6M | FAM_VPN),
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
	ROWS_END,
};
/* clang-format on */

bool bgp_model_af_row_has(const struct bgp_model_af_row *row, const char *path,
			  enum bgp_model_af af, unsigned int kind)
{
	return af < BGP_MODEL_AF_COUNT && CHECK_FLAG(row->families, 1u << af) &&
	       CHECK_FLAG(row->instances, kind) && !strcmp(row->path, path);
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
 * table of what bgpd has not there; else bgpd does not build it yet, also
 * where no table has its row.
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
					     NULL;
				return at;
			}
		}
		LYD_TREE_DFS_END(family, at);
	}
	return NULL;
}

int bgp_model_af_validate(const struct lyd_node *inst, char *errmsg, size_t errmsg_len)
{
	const struct lyd_node *families = yang_dnode_get(inst, "address-family");
	const struct lyd_node *family, *node = NULL;
	unsigned int kind = bgp_model_af_kind(inst);
	char xpath[XPATH_MAXLEN];
	bool of_family = false;

	if (!families)
		return NB_OK;
	LY_LIST_FOR (lyd_child(families), family) {
		node = af_not_taken(family, af_of(family->schema->name), kind, &of_family);
		if (node)
			break;
	}
	if (!node)
		return NB_OK;
	yang_dnode_get_path(node, xpath, sizeof(xpath));
	snprintfrr(errmsg, errmsg_len, "%s: %s", xpath,
		   of_family ? BGP_MODEL_NOT_OF_FAMILY : BGP_MODEL_NOT_BUILT);
	return NB_ERR_VALIDATION;
}
