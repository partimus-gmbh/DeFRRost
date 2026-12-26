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
#include "vty.h"
#include "routemap.h"
#include "lib/command.h"
#include "lib/northbound_cli.h"
#include "pimd/pim_addr.h"
#include "pimd/pim_nb.h"
#include "pimd/pim_routemap.h"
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

DEFINE_MTYPE_STATIC(PIMD, PIM_ACL_REF, "PIM filter name");

DECLARE_DLIST(pim_filter_refs, struct pim_filter_ref, itm);
static struct pim_filter_refs_head refs[1] = { INIT_DLIST(refs[0]) };

void pim_filter_ref_init(struct pim_filter_ref *ref)
{
	memset(ref, 0, sizeof(*ref));
	pim_filter_refs_add_tail(refs, ref);
}

void pim_filter_ref_fini(struct pim_filter_ref *ref)
{
	pim_filter_refs_del(refs, ref);

	XFREE(MTYPE_PIM_ACL_REF, ref->alistname);
	XFREE(MTYPE_PIM_ACL_REF, ref->rmapname);
}

void pim_filter_ref_set_rmap(struct pim_filter_ref *ref, const char *rmapname)
{
	XFREE(MTYPE_PIM_ACL_REF, ref->rmapname);
	ref->rmap = NULL;

	if (rmapname) {
		ref->rmapname = XSTRDUP(MTYPE_PIM_ACL_REF, rmapname);
		ref->rmap = route_map_lookup_by_name(ref->rmapname);
	}
}

void pim_filter_ref_set_alist(struct pim_filter_ref *ref, const char *alistname)
{
	XFREE(MTYPE_PIM_ACL_REF, ref->alistname);
	ref->alist = NULL;

	if (alistname) {
		ref->alistname = XSTRDUP(MTYPE_PIM_ACL_REF, alistname);
		ref->alist = access_list_lookup(PIM_AFI, ref->alistname);
	}
}

void pim_filter_ref_update(void)
{
	struct pim_filter_ref *ref;

	frr_each (pim_filter_refs, refs, ref) {
		ref->alist = access_list_lookup(PIM_AFI, ref->alistname);
		ref->rmap = route_map_lookup_by_name(ref->rmapname);
	}
}

void pim_sg_to_prefix(const pim_sgaddr *sg, struct prefix_sg *prefix)
{
	prefix->family = PIM_AF;

#if PIM_IPV == 4
	prefix->prefixlen = IPV4_MAX_BITLEN;
	prefix->src.ipa_type = IPADDR_V4;
	prefix->src.ipaddr_v4 = sg->src;
	prefix->grp.ipa_type = IPADDR_V4;
	prefix->grp.ipaddr_v4 = sg->grp;
#else
	prefix->prefixlen = IPV6_MAX_BITLEN;
	prefix->src.ipa_type = IPADDR_V6;
	prefix->src.ipaddr_v6 = sg->src;
	prefix->grp.ipa_type = IPADDR_V6;
	prefix->grp.ipaddr_v6 = sg->grp;
#endif
}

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

bool pim_filter_match(const struct pim_filter_ref *ref, const struct prefix_sg *sg,
		      struct interface *interface, struct interface *source_interface)
{
#if PIM_IPV == 4
	if (sg->grp.ipaddr_v4.s_addr && !pim_is_group_224_4(sg->grp.ipaddr_v4))
		return false;
	if (sg->src.ipaddr_v4.s_addr && IPV4_CLASS_DE(ntohl(sg->src.ipaddr_v4.s_addr)))
		return false;
#else
	if (sg->grp.ipaddr_v6.s6_addr[0] && !pim_addr_is_multicast(sg->grp.ipaddr_v6))
		return false;
	if (sg->src.ipaddr_v6.s6_addr[0] && pim_addr_is_multicast(sg->src.ipaddr_v6))
		return false;
#endif

	if (ref->alistname) {
		enum filter_type result;
		struct prefix src, dst;

		if (!ref->alist)
			return false;

		src.family = dst.family = PIM_AF;
		src.prefixlen = dst.prefixlen = PIM_MAX_BITLEN;
#if PIM_IPV == 4
		src.u.prefix4 = sg->src.ipaddr_v4;
		dst.u.prefix4 = sg->grp.ipaddr_v4;
#else
		src.u.prefix6 = sg->src.ipaddr_v6;
		dst.u.prefix6 = sg->grp.ipaddr_v6;
#endif
		result = access_list_apply_sadr(ref->alist, &src, &dst, NULL);
		if (result != FILTER_PERMIT)
			return false;
	}

	if (ref->rmapname) {
		route_map_result_t result;
		struct prefix dummy_prefix = { .family = PIM_AF };
		struct pim_rmap_info info = {
			.sg = sg,
			.interface = interface,
			.source_interface = source_interface,
		};

		if (!ref->rmap)
			return false;

		result = route_map_apply(ref->rmap, &dummy_prefix, &info);
		if (result != RMAP_PERMITMATCH)
			return false;
	}

	return true;
}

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

static void pim_route_map_add(const char *rmap_name)
{
	pim_filter_ref_update();
	route_map_notify_dependencies(rmap_name, RMAP_EVENT_MATCH_ADDED);
}

static void pim_route_map_delete(const char *rmap_name)
{
	pim_filter_ref_update();
	route_map_notify_dependencies(rmap_name, RMAP_EVENT_MATCH_DELETED);
}

static void pim_route_map_event(const char *rmap_name)
{
	route_map_notify_dependencies(rmap_name, RMAP_EVENT_MATCH_ADDED);
}

void pim_route_map_init(void)
{
	/* mgmtd owns the route-maps: no commands of its own (FRR_POLICY_BACKEND) */
	route_map_init_new(true);

	route_map_add_hook(pim_route_map_add);
	route_map_delete_hook(pim_route_map_delete);
	route_map_event_hook(pim_route_map_event);

	/*
	 * No hook for `match interface` of frr-route-map: pimd installs no
	 * rule "interface", so every such clause would fail in APPLY. The
	 * interface a join or report arrives on is its own clause,
	 * multicast-interface. Without the hook the common clause is one
	 * pimd does not apply, as in the other daemons that lack it.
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


/*
 * Northbound
 */

/*
 * A match clause whose value names a list registers the dependency of the
 * route-map on that list with the event of the list's kind (added, and
 * deleted for its destroy), as lib's and bgpd's list matches do. With
 * RMAP_EVENT_MATCH_ADDED a prefix-list match would register nothing, and
 * an edit of the list would never reach the maps that name it (nor the maps
 * that call those). Clauses that name no list pass the MATCH events.
 */
static int pim_route_map_match_modify(struct nb_cb_modify_args *args, const char *rulename,
				      route_map_event_t added, route_map_event_t deleted)
{
	struct routemap_hook_context *rhc;
	const char *addr;
	int rv;

	if (args->event != NB_EV_APPLY)
		return NB_OK;

	/* Add configuration. */
	rhc = nb_running_get_entry(args->dnode, NULL, true);
	addr = yang_dnode_get_string(args->dnode, NULL);

	/* Set destroy information. */
	rhc->rhc_mhook = generic_match_delete;
	rhc->rhc_rule = rulename;
	rhc->rhc_event = deleted;

	rv = generic_match_add(rhc->rhc_rmi, rhc->rhc_rule, addr, added, args->errmsg,
			       args->errmsg_len);
	if (rv != CMD_SUCCESS) {
		rhc->rhc_mhook = NULL;
		return NB_ERR_INCONSISTENCY;
	}

	return NB_OK;
}

static int pim_route_map_match_item_modify(struct nb_cb_modify_args *args, const char *rulename)
{
	return pim_route_map_match_modify(args, rulename, RMAP_EVENT_MATCH_ADDED,
					  RMAP_EVENT_MATCH_DELETED);
}

static int pim_route_map_match_plist_modify(struct nb_cb_modify_args *args, const char *rulename)
{
	return pim_route_map_match_modify(args, rulename, RMAP_EVENT_PLIST_ADDED,
					  RMAP_EVENT_PLIST_DELETED);
}

int pim_route_map_match_source_modify(struct nb_cb_modify_args *args)
{
	return pim_route_map_match_item_modify(args, MULTICAST_IPV4_SOURCE);
}

int pim_route_map_match_source_v6_modify(struct nb_cb_modify_args *args)
{
	return pim_route_map_match_item_modify(args, MULTICAST_IPV6_SOURCE);
}

int pim_route_map_match_group_modify(struct nb_cb_modify_args *args)
{
	return pim_route_map_match_item_modify(args, MULTICAST_IPV4_GROUP);
}

int pim_route_map_match_group_v6_modify(struct nb_cb_modify_args *args)
{
	return pim_route_map_match_item_modify(args, MULTICAST_IPV6_GROUP);
}

int pim_route_map_match_interface_modify(struct nb_cb_modify_args *args)
{
	return pim_route_map_match_item_modify(args, MULTICAST_INTERFACE);
}

int pim_route_map_match_source_interface_modify(struct nb_cb_modify_args *args)
{
	return pim_route_map_match_item_modify(args, MULTICAST_SOURCE_INTERFACE);
}

int pim_route_map_match_list_name_modify(struct nb_cb_modify_args *args)
{
	const char *condition = yang_dnode_get_string(args->dnode, "../../condition");

	if (IS_MATCH_IPV4_MULTICAST_SOURCE_PREFIX_LIST(condition))
		return pim_route_map_match_plist_modify(args, MULTICAST_IPV4_SOURCE_LIST);
	else if (IS_MATCH_IPV6_MULTICAST_SOURCE_PREFIX_LIST(condition))
		return pim_route_map_match_plist_modify(args, MULTICAST_IPV6_SOURCE_LIST);
	else if (IS_MATCH_IPV4_MULTICAST_GROUP_PREFIX_LIST(condition))
		return pim_route_map_match_plist_modify(args, MULTICAST_IPV4_GROUP_LIST);
	else if (IS_MATCH_IPV6_MULTICAST_GROUP_PREFIX_LIST(condition))
		return pim_route_map_match_plist_modify(args, MULTICAST_IPV6_GROUP_LIST);

	assertf(0, "unknown YANG condition %s", condition);
}
