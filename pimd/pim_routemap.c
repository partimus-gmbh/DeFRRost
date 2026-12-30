// SPDX-License-Identifier: GPL-2.0-or-later
/* PIM Route-map Code
 * Copyright (C) 2021  David Lamparter for NetDEF, Inc.
 * Copyright (C) 2016 Cumulus Networks <sharpd@cumulusnetworks.com>
 * Copyright (C) 1999 Kunihiro Ishiguro <kunihiro@zebra.org>
 *
 * This file is part of Quagga
 */
#include <zebra.h>

#include "if.h"
#include "plist.h"
#include "vty.h"
#include "routemap.h"
#include "routemap_clauses.h"
#include "lib/command.h"
#include "lib/northbound_cli.h"
#include "pimd/pim_addr.h"
#include "pimd/pim_nb.h"
#include "pimd/pim_util.h"

#include "pimd.h"

#define MULTICAST_IPV4_SOURCE	   "multicast-source"
#define MULTICAST_IPV4_SOURCE_LIST "multicast-source prefix-list"
#define MULTICAST_IPV6_SOURCE	   "multicast-source-v6"
#define MULTICAST_IPV6_SOURCE_LIST "multicast-source-v6 prefix-list"
#define MULTICAST_IPV4_GROUP	   "multicast-group"
#define MULTICAST_IPV4_GROUP_LIST  "multicast-group prefix-list"
#define MULTICAST_IPV6_GROUP	   "multicast-group-v6"
#define MULTICAST_IPV6_GROUP_LIST  "multicast-group-v6 prefix-list"
#define MULTICAST_INTERFACE	   "multicast-interface"
#define MULTICAST_SOURCE_INTERFACE "multicast-source-interface"

struct pim_rmap_info {
	const struct prefix_sg *sg;
	struct interface *interface;
	/*
	 * Multicast source interface for this route-map evaluation
	 * (`match multicast-source-interface` matches this):
	 *   - may differ from `interface` when membership or control traffic
	 *     arrived on a different interface than the filter evaluation context
	 *   - otherwise same as `interface`
	 *
	 * Always populated by callers; never NULL in current code paths.
	 */
	struct interface *source_interface;
};

/*
 * PIM route map
 */
#include "pim_util.h"

static void *route_map_rule_str_compile(const char *arg)
{
	return XSTRDUP(MTYPE_ROUTE_MAP_COMPILED, arg);
}

static void route_map_rule_str_free(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

static enum route_map_cmd_result_t route_match_source(void *rule, const struct prefix *prefix,
						      void *object)
{
	struct pim_rmap_info *info = object;
	struct in_addr addr;
	int ret;

	/* the addresses of pim6d are none of IPv4 */
	if (PIM_AF != AF_INET)
		return RMAP_NOMATCH;

	ret = inet_pton(AF_INET, rule, &addr);
	if (ret != 1)
		return RMAP_NOMATCH;

	if (addr.s_addr != info->sg->src.ipaddr_v4.s_addr)
		return RMAP_NOMATCH;

	return RMAP_MATCH;
}

static const struct route_map_rule_cmd route_match_source_cmd = {
	MULTICAST_IPV4_SOURCE,
	route_match_source,
	route_map_rule_str_compile,
	route_map_rule_str_free,
};

static enum route_map_cmd_result_t route_match_source_v6(void *rule, const struct prefix *prefix,
							 void *object)
{
	struct pim_rmap_info *info = object;
	struct in6_addr addr;
	int ret;

	/* the addresses of pimd are none of IPv6 */
	if (PIM_AF != AF_INET6)
		return RMAP_NOMATCH;

	ret = inet_pton(AF_INET6, rule, &addr);
	if (ret != 1)
		return RMAP_NOMATCH;

	if (memcmp(&addr, &info->sg->src.ipaddr_v6, sizeof(addr)) != 0)
		return RMAP_NOMATCH;

	return RMAP_MATCH;
}

static const struct route_map_rule_cmd route_match_source_v6_cmd = {
	MULTICAST_IPV6_SOURCE,
	route_match_source_v6,
	route_map_rule_str_compile,
	route_map_rule_str_free,
};

static enum route_map_cmd_result_t route_match_group(void *rule, const struct prefix *prefix,
						     void *object)
{
	struct pim_rmap_info *info = object;
	struct in_addr addr;
	int ret;

	/* the addresses of pim6d are none of IPv4 */
	if (PIM_AF != AF_INET)
		return RMAP_NOMATCH;

	ret = inet_pton(AF_INET, rule, &addr);
	if (ret != 1)
		return RMAP_NOMATCH;

	if (addr.s_addr != info->sg->grp.ipaddr_v4.s_addr)
		return RMAP_NOMATCH;

	return RMAP_MATCH;
}

static const struct route_map_rule_cmd route_match_group_cmd = {
	MULTICAST_IPV4_GROUP,
	route_match_group,
	route_map_rule_str_compile,
	route_map_rule_str_free,
};

static enum route_map_cmd_result_t route_match_group_v6(void *rule, const struct prefix *prefix,
							void *object)
{
	struct pim_rmap_info *info = object;
	struct in6_addr addr;
	int ret;

	/* the addresses of pimd are none of IPv6 */
	if (PIM_AF != AF_INET6)
		return RMAP_NOMATCH;

	ret = inet_pton(AF_INET6, rule, &addr);
	if (ret != 1)
		return RMAP_NOMATCH;

	if (memcmp(&addr, &info->sg->grp.ipaddr_v6, sizeof(addr)) != 0)
		return RMAP_NOMATCH;

	return RMAP_MATCH;
}

static const struct route_map_rule_cmd route_match_group_v6_cmd = {
	MULTICAST_IPV6_GROUP,
	route_match_group_v6,
	route_map_rule_str_compile,
	route_map_rule_str_free,
};

/* A (*,G) has the source zero, a list tells it from an (S,G) by that. */
static enum route_map_cmd_result_t
route_match_source_prefix_list(void *rule, const struct prefix *prefix, void *object)
{
	struct pim_rmap_info *info = object;
	struct prefix p = { .family = AF_INET, .prefixlen = IPV4_MAX_BITLEN };

	/* the addresses of pim6d are none of IPv4 */
	if (PIM_AF != AF_INET)
		return RMAP_NOMATCH;

	p.u.prefix4 = info->sg->src.ipaddr_v4;
	return route_map_match_prefix_list(AFI_IP, rule, &p, true);
}

static const struct route_map_rule_cmd route_match_source_prefix_list_cmd = {
	MULTICAST_IPV4_SOURCE_LIST,
	route_match_source_prefix_list,
	route_map_rule_str_compile,
	route_map_rule_str_free,
};

static enum route_map_cmd_result_t
route_match_source_v6_prefix_list(void *rule, const struct prefix *prefix, void *object)
{
	struct pim_rmap_info *info = object;
	struct prefix p = { .family = AF_INET6, .prefixlen = IPV6_MAX_BITLEN };

	/* the addresses of pimd are none of IPv6 */
	if (PIM_AF != AF_INET6)
		return RMAP_NOMATCH;

	p.u.prefix6 = info->sg->src.ipaddr_v6;
	return route_map_match_prefix_list(AFI_IP6, rule, &p, true);
}

static const struct route_map_rule_cmd route_match_source_v6_prefix_list_cmd = {
	MULTICAST_IPV6_SOURCE_LIST,
	route_match_source_v6_prefix_list,
	route_map_rule_str_compile,
	route_map_rule_str_free,
};

static enum route_map_cmd_result_t
route_match_group_prefix_list(void *rule, const struct prefix *prefix, void *object)
{
	struct pim_rmap_info *info = object;
	struct prefix p = { .family = AF_INET, .prefixlen = IPV4_MAX_BITLEN };

	/* the addresses of pim6d are none of IPv4 */
	if (PIM_AF != AF_INET)
		return RMAP_NOMATCH;

	p.u.prefix4 = info->sg->grp.ipaddr_v4;
	return route_map_match_prefix_list(AFI_IP, rule, &p, true);
}

static const struct route_map_rule_cmd route_match_group_prefix_list_cmd = {
	MULTICAST_IPV4_GROUP_LIST,
	route_match_group_prefix_list,
	route_map_rule_str_compile,
	route_map_rule_str_free,
};

static enum route_map_cmd_result_t
route_match_group_v6_prefix_list(void *rule, const struct prefix *prefix, void *object)
{
	struct pim_rmap_info *info = object;
	struct prefix p = { .family = AF_INET6, .prefixlen = IPV6_MAX_BITLEN };

	/* the addresses of pimd are none of IPv6 */
	if (PIM_AF != AF_INET6)
		return RMAP_NOMATCH;

	p.u.prefix6 = info->sg->grp.ipaddr_v6;
	return route_map_match_prefix_list(AFI_IP6, rule, &p, true);
}

static const struct route_map_rule_cmd route_match_group_v6_prefix_list_cmd = {
	MULTICAST_IPV6_GROUP_LIST,
	route_match_group_v6_prefix_list,
	route_map_rule_str_compile,
	route_map_rule_str_free,
};

static enum route_map_cmd_result_t route_match_interface(void *rule, const struct prefix *prefix,
							 void *object)
{
	struct pim_rmap_info *info = object;
	struct interface *ifp = NULL;
	struct vrf *vrf;

	if (!info->interface)
		return RMAP_NOMATCH;

	RB_FOREACH (vrf, vrf_id_head, &vrfs_by_id) {
		ifp = if_lookup_by_name(rule, vrf->vrf_id);
		if (ifp)
			break;
	}
	if (ifp == NULL || ifp != info->interface)
		return RMAP_NOMATCH;

	return RMAP_MATCH;
}

static const struct route_map_rule_cmd route_match_interface_cmd = {
	MULTICAST_INTERFACE,
	route_match_interface,
	route_map_rule_str_compile,
	route_map_rule_str_free,
};

static enum route_map_cmd_result_t
route_match_source_interface(void *rule, const struct prefix *prefix, void *object)
{
	struct pim_rmap_info *info = object;
	struct interface *ifp;

	if (!info->source_interface)
		return RMAP_NOMATCH;

	ifp = if_lookup_by_name(rule, info->source_interface->vrf->vrf_id);
	if (ifp == NULL || ifp != info->source_interface)
		return RMAP_NOMATCH;

	return RMAP_MATCH;
}

static const struct route_map_rule_cmd route_match_source_interface_cmd = {
	MULTICAST_SOURCE_INTERFACE,
	route_match_source_interface,
	route_map_rule_str_compile,
	route_map_rule_str_free,
};

void pim_route_map_init(void)
{
	/* mgmtd owns the route-maps: no commands of its own (FRR_POLICY_BACKEND) */
	route_map_init_new(true);
	routemap_clauses_daemon_set(PIM_IPV == 4 ? ROUTEMAP_DAEMON_PIMD : ROUTEMAP_DAEMON_PIM6D);

	/*
	 * No rule for `match interface` of frr-route-map, which pimd does not
	 * apply: the interface a join or report arrives on is its own clause,
	 * multicast-interface.
	 */
	route_map_install_match(&route_match_source_cmd);
	route_map_install_match(&route_match_source_v6_cmd);
	route_map_install_match(&route_match_group_cmd);
	route_map_install_match(&route_match_group_v6_cmd);
	route_map_install_match(&route_match_source_prefix_list_cmd);
	route_map_install_match(&route_match_source_v6_prefix_list_cmd);
	route_map_install_match(&route_match_group_prefix_list_cmd);
	route_map_install_match(&route_match_group_v6_prefix_list_cmd);
	route_map_install_match(&route_match_interface_cmd);
	route_map_install_match(&route_match_source_interface_cmd);
}

void pim_route_map_terminate(void)
{
	route_map_finish();
}
