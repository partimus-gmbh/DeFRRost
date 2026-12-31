// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra connect library for OSPFd
 * Copyright (C) 1997, 98, 99, 2000 Kunihiro Ishiguro, Toshiaki Takada
 */

#include <zebra.h>

#include "frrevent.h"
#include "command.h"
#include "network.h"
#include "prefix.h"
#include "table.h"
#include "stream.h"
#include "memory.h"
#include "zclient.h"
#include "darr.h"
#include "filter.h"
#include "policy_chain.h"
#include "policy_check.h"
#include "policy_config.h"
#include "policy_hold.h"
#include "policy_release.h"
#include "log.h"
#include "route_opaque.h"
#include "lib/bfd.h"
#include "lib/lib_errors.h"
#include "nexthop.h"

#include "ospfd/ospfd.h"
#include "ospfd/ospf_interface.h"
#include "ospfd/ospf_ism.h"
#include "ospfd/ospf_asbr.h"
#include "ospfd/ospf_asbr.h"
#include "ospfd/ospf_abr.h"
#include "ospfd/ospf_lsa.h"
#include "ospfd/ospf_dump.h"
#include "ospfd/ospf_route.h"
#include "ospfd/ospf_lsdb.h"
#include "ospfd/ospf_neighbor.h"
#include "ospfd/ospf_policy_clauses.h"
#include "ospfd/ospf_nsm.h"
#include "ospfd/ospf_redist_source.h"
#include "ospfd/ospf_zebra.h"
#include "ospfd/ospf_te.h"
#include "ospfd/ospf_sr.h"
#include "ospfd/ospf_ldp_sync.h"
#include "ospfd/ospf_vty.h"

DEFINE_MTYPE_STATIC(OSPFD, OSPF_EXTERNAL, "OSPF External route table");
DEFINE_MTYPE_STATIC(OSPFD, OSPF_REDISTRIBUTE, "OSPF Redistriute");


/* Zebra structure to hold current status. */
struct zclient *ospf_zclient;
/* and for the Synchronous connection to the Label Manager */
struct zclient *zclient_sync;

/* For registering threads. */
extern struct event_loop *master;

/* Router-id update message from zebra. */
static int ospf_router_id_update_zebra(ZAPI_CALLBACK_ARGS)
{
	struct ospf *ospf = NULL;
	struct prefix router_id;
	zebra_router_id_update_read(zclient->ibuf, &router_id);

	if (IS_DEBUG_OSPF(zebra, ZEBRA_INTERFACE))
		zlog_debug("Zebra rcvd: router id update (%s:%u:%u)%pFX",
			   OSPF_DEBUG_VRF_ID(vrf_id), &router_id);

	ospf = ospf_lookup_by_vrf_id(vrf_id);

	if (ospf != NULL) {
		ospf->router_id_zebra = router_id.u.prefix4;
		ospf_router_id_update(ospf);
	} else {
		if (IS_DEBUG_OSPF_EVENT)
			zlog_debug("%s: ospf instance not found for router_id (%s:%u:%u)%pFX",
				   __func__, OSPF_DEBUG_VRF_ID(vrf_id), &router_id);
	}
	return 0;
}

static int ospf_interface_address_add(ZAPI_CALLBACK_ARGS)
{
	struct connected *c;
	struct ospf *ospf = NULL;


	c = zebra_interface_address_read(cmd, zclient->ibuf, vrf_id);

	if (c == NULL)
		return 0;

	if (IS_DEBUG_OSPF(zebra, ZEBRA_INTERFACE))
		zlog_debug("Zebra: interface %s address add (%s:%u:%u)%pFX", c->ifp->name,
			   OSPF_DEBUG_VRF_ID(vrf_id), c->address);

	ospf = ospf_lookup_by_vrf_id(vrf_id);
	if (!ospf)
		return 0;

	ospf_if_update(ospf, c->ifp);

	ospf_if_interface(c->ifp);

	return 0;
}

static int ospf_interface_address_delete(ZAPI_CALLBACK_ARGS)
{
	struct connected *c;
	struct interface *ifp;
	struct ospf_interface *oi;
	struct route_node *rn;
	struct prefix p;

	c = zebra_interface_address_read(cmd, zclient->ibuf, vrf_id);

	if (c == NULL)
		return 0;

	if (IS_DEBUG_OSPF(zebra, ZEBRA_INTERFACE))
		zlog_debug("Zebra: interface %s address delete (%s:%u:%u)%pFX", c->ifp->name,
			   OSPF_DEBUG_VRF_ID(vrf_id), c->address);

	ifp = c->ifp;
	p = *c->address;
	p.prefixlen = IPV4_MAX_BITLEN;

	rn = route_node_lookup(IF_OIFS(ifp), &p);
	if (!rn) {
		connected_free(&c);
		return 0;
	}

	assert(rn->info);
	oi = rn->info;
	route_unlock_node(rn);

	/* Call interface hook functions to clean up */
	ospf_if_free(oi);

	ospf_if_interface(c->ifp);

	connected_free(&c);

	return 0;
}

static int ospf_interface_link_params(ZAPI_CALLBACK_ARGS)
{
	struct interface *ifp;
	bool changed = false;

	ifp = zebra_interface_link_params_read(zclient->ibuf, vrf_id, &changed);

	if (ifp == NULL || !changed)
		return 0;

	/* Update TE TLV */
	ospf_mpls_te_update_if(ifp);

	return 0;
}

/* Nexthop, ifindex, distance and metric information. */
static void ospf_zebra_add_nexthop(struct ospf *ospf, struct ospf_path *path,
				   struct zapi_route *api)
{
	struct zapi_nexthop *api_nh;
	struct zapi_nexthop *api_nh_backup;

	/* TI-LFA backup path label stack comes first, if present */
	if (path->srni.backup_label_stack) {
		api_nh_backup = &api->backup_nexthops[api->backup_nexthop_num];
		zapi_nexthop_init(api_nh_backup);

		api_nh_backup->vrf_id = ospf->vrf_id;

		api_nh_backup->type = NEXTHOP_TYPE_IPV4;
		api_nh_backup->gate.ipv4 = path->srni.backup_nexthop;

		api_nh_backup->label_num =
			path->srni.backup_label_stack->num_labels;
		memcpy(api_nh_backup->labels,
		       path->srni.backup_label_stack->label,
		       sizeof(mpls_label_t) * api_nh_backup->label_num);

		api->backup_nexthop_num++;
	}

	/* And here comes the primary nexthop */
	api_nh = &api->nexthops[api->nexthop_num];
	zapi_nexthop_init(api_nh);
	if (path->unnumbered || (path->nexthop.s_addr != INADDR_ANY && path->ifindex != 0)) {
		api_nh->gate.ipv4 = path->nexthop;
		api_nh->ifindex = path->ifindex;
		api_nh->type = NEXTHOP_TYPE_IPV4_IFINDEX;
	} else if (path->nexthop.s_addr != INADDR_ANY) {
		api_nh->gate.ipv4 = path->nexthop;
		api_nh->type = NEXTHOP_TYPE_IPV4;
	} else {
		api_nh->ifindex = path->ifindex;
		api_nh->type = NEXTHOP_TYPE_IFINDEX;
	}
	api_nh->vrf_id = ospf->vrf_id;

	/* Set TI-LFA backup nexthop info if present */
	if (path->srni.backup_label_stack) {
		SET_FLAG(api->message, ZAPI_MESSAGE_BACKUP_NEXTHOPS);
		SET_FLAG(api_nh->flags, ZAPI_NEXTHOP_FLAG_HAS_BACKUP);

		/* Just care about a single TI-LFA backup path for now */
		api_nh->backup_num = 1;
		api_nh->backup_idx[0] = api->backup_nexthop_num - 1;
	}

	api->nexthop_num++;
}

static void ospf_zebra_append_opaque_attr(struct ospf_route *or,
					  struct zapi_route *api)
{
	struct ospf_zebra_opaque ospf_opaque = {};

	/* OSPF path type */
	snprintf(ospf_opaque.path_type, sizeof(ospf_opaque.path_type), "%s",
		 ospf_path_type_name(or->path_type));

	switch (or->path_type) {
	case OSPF_PATH_INTRA_AREA:
	case OSPF_PATH_INTER_AREA:
		/* OSPF area ID */
		(void)inet_ntop(AF_INET, &or->u.std.area_id,
				ospf_opaque.area_id,
				sizeof(ospf_opaque.area_id));
		break;
	case OSPF_PATH_TYPE1_EXTERNAL:
	case OSPF_PATH_TYPE2_EXTERNAL:
		/* OSPF route tag */
		snprintf(ospf_opaque.tag, sizeof(ospf_opaque.tag), "%u",
			 or->u.ext.tag);
		break;
	default:
		break;
	}

	SET_FLAG(api->message, ZAPI_MESSAGE_OPAQUE);
	api->opaque.length = sizeof(struct ospf_zebra_opaque);
	memcpy(api->opaque.data, &ospf_opaque, api->opaque.length);
}

void ospf_zebra_add(struct ospf *ospf, struct prefix_ipv4 *p,
		    struct ospf_route * or)
{
	struct zapi_route api;
	uint8_t distance;
	struct ospf_path *path;
	struct listnode *node;

	/* Do not install connected routes. */
	if (or->connected)
		return;

	if (ospf->gr_info.restart_in_progress) {
		if (IS_DEBUG_OSPF_GR)
			zlog_debug("Zebra: Graceful Restart in progress -- not installing (%s:%u:%u)%pFX",
				   OSPF_DEBUG_VRF(ospf), p);
		return;
	}

	zapi_route_init(&api);
	api.vrf_id = ospf->vrf_id;
	api.type = ZEBRA_ROUTE_OSPF;
	api.instance = ospf->instance;
	api.safi = SAFI_UNICAST;

	memcpy(&api.prefix, p, sizeof(*p));
	SET_FLAG(api.message, ZAPI_MESSAGE_NEXTHOP);

	/* Metric value. */
	SET_FLAG(api.message, ZAPI_MESSAGE_METRIC);
	if (or->path_type == OSPF_PATH_TYPE1_EXTERNAL)
		api.metric = or->cost + or->u.ext.type2_cost;
	else if (or->path_type == OSPF_PATH_TYPE2_EXTERNAL)
		api.metric = or->u.ext.type2_cost;
	else
		api.metric = or->cost;

	/* Check if path type is ASE */
	if (((or->path_type == OSPF_PATH_TYPE1_EXTERNAL)
	     || (or->path_type == OSPF_PATH_TYPE2_EXTERNAL))
	    && (or->u.ext.tag > 0) && (or->u.ext.tag <= ROUTE_TAG_MAX)) {
		SET_FLAG(api.message, ZAPI_MESSAGE_TAG);
		api.tag = or->u.ext.tag;
	}

	/* Distance value. */
	distance = ospf_distance_apply(ospf, p, or);
	if (distance) {
		SET_FLAG(api.message, ZAPI_MESSAGE_DISTANCE);
		api.distance = distance;
	}

	for (ALL_LIST_ELEMENTS_RO(or->paths, node, path)) {
		if (api.nexthop_num >= ospf->max_multipath)
			break;

		/*
		 * Prune duplicate next-hops from the route that is
		 * installed in the zebra IP route table. OSPF Intra-Area
		 * routes never have duplicates.
		 */
		if (or->path_type != OSPF_PATH_INTRA_AREA) {
			struct zapi_nexthop *api_nh = &api.nexthops[0];
			unsigned int nh_index;
			bool duplicate_next_hop = false;

			for (nh_index = 0; nh_index < api.nexthop_num; api_nh++, nh_index++) {
				if (IPV4_ADDR_SAME(&api_nh->gate.ipv4, &path->nexthop) &&
				    (api_nh->ifindex == path->ifindex)) {
					duplicate_next_hop = true;
					break;
				}
			}
			if (duplicate_next_hop)
				continue;
		}

		ospf_zebra_add_nexthop(ospf, path, &api);

		if (IS_DEBUG_OSPF(zebra, ZEBRA_REDISTRIBUTE)) {
			struct interface *ifp;

			ifp = if_lookup_by_index(path->ifindex, ospf->vrf_id);

			zlog_debug("Zebra: Route add (%s:%u:%u)%pFX nexthop %pI4, ifindex=%d %s",
				   OSPF_DEBUG_VRF(ospf), p, &path->nexthop, path->ifindex,
				   ifp ? ifp->name : " ");
		}
	}

	if (CHECK_FLAG(ospf->config, OSPF_SEND_EXTRA_DATA_TO_ZEBRA))
		ospf_zebra_append_opaque_attr(or, &api);

	zclient_route_send(ZEBRA_ROUTE_ADD, ospf_zclient, &api);
}

void ospf_zebra_delete(struct ospf *ospf, struct prefix_ipv4 *p,
		       struct ospf_route * or)
{
	struct zapi_route api;

	if (ospf->gr_info.restart_in_progress) {
		if (IS_DEBUG_OSPF_GR)
			zlog_debug("Zebra: Graceful Restart in progress -- not uninstalling (%s:%u:%u)%pFX",
				   OSPF_DEBUG_VRF(ospf), p);
		return;
	}

	zapi_route_init(&api);
	api.vrf_id = ospf->vrf_id;
	api.type = ZEBRA_ROUTE_OSPF;
	api.instance = ospf->instance;
	api.safi = SAFI_UNICAST;
	memcpy(&api.prefix, p, sizeof(*p));

	if (IS_DEBUG_OSPF(zebra, ZEBRA_REDISTRIBUTE))
		zlog_debug("Zebra: Route delete (%s:%u:%u)%pFX", OSPF_DEBUG_VRF(ospf), p);

	zclient_route_send(ZEBRA_ROUTE_DELETE, ospf_zclient, &api);
}

void ospf_zebra_add_discard(struct ospf *ospf, struct prefix_ipv4 *p)
{
	struct zapi_route api;

	if (ospf->gr_info.restart_in_progress) {
		if (IS_DEBUG_OSPF_GR)
			zlog_debug("Zebra: Graceful Restart in progress -- not installing (%s:%u:%u)%pFX",
				   OSPF_DEBUG_VRF(ospf), p);
		return;
	}

	zapi_route_init(&api);
	api.vrf_id = ospf->vrf_id;
	api.type = ZEBRA_ROUTE_OSPF;
	api.instance = ospf->instance;
	api.safi = SAFI_UNICAST;
	memcpy(&api.prefix, p, sizeof(*p));
	zapi_route_set_blackhole(&api, BLACKHOLE_NULL);

	zclient_route_send(ZEBRA_ROUTE_ADD, ospf_zclient, &api);

	if (IS_DEBUG_OSPF(zebra, ZEBRA_REDISTRIBUTE))
		zlog_debug("Zebra: Route add discard (%s:%u:%u)%pFX", OSPF_DEBUG_VRF(ospf), p);
}

void ospf_zebra_delete_discard(struct ospf *ospf, struct prefix_ipv4 *p)
{
	struct zapi_route api;

	if (ospf->gr_info.restart_in_progress) {
		if (IS_DEBUG_OSPF_GR)
			zlog_debug("Zebra: Graceful Restart in progress -- not uninstalling (%s:%u:%u)%pFX",
				   OSPF_DEBUG_VRF(ospf), p);
		return;
	}

	zapi_route_init(&api);
	api.vrf_id = ospf->vrf_id;
	api.type = ZEBRA_ROUTE_OSPF;
	api.instance = ospf->instance;
	api.safi = SAFI_UNICAST;
	memcpy(&api.prefix, p, sizeof(*p));
	zapi_route_set_blackhole(&api, BLACKHOLE_NULL);

	zclient_route_send(ZEBRA_ROUTE_DELETE, ospf_zclient, &api);

	if (IS_DEBUG_OSPF(zebra, ZEBRA_REDISTRIBUTE))
		zlog_debug("Zebra: Route delete discard (%s:%u:%u)%pFX", OSPF_DEBUG_VRF(ospf), p);
}

struct ospf_external *ospf_external_lookup(struct ospf *ospf, uint8_t type,
					   unsigned short instance)
{
	struct list *ext_list;
	struct listnode *node;
	struct ospf_external *ext;

	ext_list = ospf->external[type];
	if (!ext_list)
		return (NULL);

	for (ALL_LIST_ELEMENTS_RO(ext_list, node, ext))
		if (ext->instance == instance)
			return ext;

	return NULL;
}

struct ospf_external *ospf_external_add(struct ospf *ospf, uint8_t type,
					unsigned short instance)
{
	struct list *ext_list;
	struct ospf_external *ext;

	ext = ospf_external_lookup(ospf, type, instance);
	if (ext)
		return ext;

	if (!ospf->external[type])
		ospf->external[type] = list_new();

	ext_list = ospf->external[type];
	ext = XCALLOC(MTYPE_OSPF_EXTERNAL, sizeof(struct ospf_external));
	ext->instance = instance;
	EXTERNAL_INFO(ext) = route_table_init();

	listnode_add(ext_list, ext);

	return ext;
}

/*
 * Whether the policy of the default route accepts a route of a type: one of any
 * instance is enough.
 */
bool ospf_external_default_routemap_apply_walk(struct ospf *ospf, struct list *ext_list,
					       struct external_info *default_ei)
{
	struct listnode *node;
	struct ospf_external *ext;
	struct route_node *rn;
	struct external_info *ei;

	for (ALL_LIST_ELEMENTS_RO(ext_list, node, ext)) {
		if (!ext->external_info)
			continue;

		for (rn = route_top(ext->external_info); rn; rn = route_next(rn)) {
			ei = rn->info;
			if (!ei || !ospf_external_info_apply_default_routemap(ospf, ei, default_ei))
				continue;
			if (IS_DEBUG_OSPF_DEFAULT_INFO)
				zlog_debug("Default originate routemap permit ei: %pI4(%s)",
					   &ei->p.prefix, ospf_vrf_id_to_name(ospf->vrf_id));
			route_unlock_node(rn);
			return true;
		}
	}

	return false;
}

/* Whether the policy of the default route accepts one of the routes that zebra gave. */
bool ospf_default_is_let(struct ospf *ospf, struct external_info *default_ei)
{
	for (int type = 0; type <= ZEBRA_ROUTE_MAX; type++) {
		if (!ospf->external[type] || type == ZEBRA_ROUTE_OSPF)
			continue;
		if (ospf_external_default_routemap_apply_walk(ospf, ospf->external[type],
							      default_ei))
			return true;
	}
	return ospf_redist_source_waiting_lets_default(ospf, default_ei);
}

/*
 * Function to originate or flush default after applying
 * route-map on all ei.
 */
static void ospf_external_lsa_default_routemap_timer(struct event *event)
{
	struct ospf *ospf = EVENT_ARG(event);
	struct prefix_ipv4 p;
	bool ret;
	struct ospf_lsa *lsa;
	struct external_info *default_ei;

	p.family = AF_INET;
	p.prefixlen = 0;
	p.prefix.s_addr = INADDR_ANY;

	/* Get the default external info. */
	default_ei = ospf_external_info_default_lookup(ospf);
	if (!default_ei) {
		/* Nothing to be done here. */
		if (IS_DEBUG_OSPF_DEFAULT_INFO)
			zlog_debug("Default originate info not present(%s)",
				   ospf_vrf_id_to_name(ospf->vrf_id));
		return;
	}

	ret = ospf_default_is_let(ospf, default_ei);

	/* Get the default LSA. */
	lsa = ospf_external_info_find_lsa(ospf, &p);

	/* If permit then originate default. */
	if (ret && !lsa)
		ospf_external_lsa_originate(ospf, default_ei);
	else if (ret && lsa && IS_LSA_MAXAGE(lsa))
		ospf_external_lsa_refresh(ospf, lsa, default_ei, true, false);
	else if (!ret && lsa)
		ospf_external_lsa_flush(ospf, DEFAULT_ROUTE, &default_ei->p, 0);
}

/* The routes that the policy of the default route is a condition on are others now. */
void ospf_default_ask_again(struct ospf *ospf)
{
	const struct ospf_redist *red = ospf_redist_lookup(ospf, DEFAULT_ROUTE, 0);

	if (red && red->policy)
		event_add_event(master, ospf_external_lsa_default_routemap_timer, ospf, 0,
				&ospf->t_default_routemap_timer);
}

void ospf_external_del(struct ospf *ospf, uint8_t type, unsigned short instance)
{
	struct ospf_external *ext;

	ext = ospf_external_lookup(ospf, type, instance);

	if (ext) {
		if (EXTERNAL_INFO(ext))
			route_table_finish(EXTERNAL_INFO(ext));

		listnode_delete(ospf->external[type], ext);

		if (!ospf->external[type]->count)
			list_delete(&ospf->external[type]);

		XFREE(MTYPE_OSPF_EXTERNAL, ext);
	}

	/*
	 * Check if default needs to be flushed too.
	 */
	event_add_event(master, ospf_external_lsa_default_routemap_timer, ospf,
			0, &ospf->t_default_routemap_timer);
}

/* Update NHLFE for Prefix SID */
void ospf_zebra_update_prefix_sid(const struct sr_prefix *srp)
{
	struct zapi_labels zl;
	struct zapi_nexthop *znh;
	struct zapi_nexthop *znh_backup;
	struct listnode *node;
	struct ospf_path *path;

	/* Prepare message. */
	memset(&zl, 0, sizeof(zl));
	zl.type = ZEBRA_LSP_OSPF_SR;
	zl.local_label = srp->label_in;

	switch (srp->type) {
	case LOCAL_SID:
		/* Set Label for local Prefix */
		znh = &zl.nexthops[zl.nexthop_num++];
		znh->type = NEXTHOP_TYPE_IFINDEX;
		znh->ifindex = srp->nhlfe.ifindex;
		znh->label_num = 1;
		znh->labels[0] = srp->nhlfe.label_out;

		osr_debug("SR (%s): Configure Prefix (%s:%u:%u)%pFX with labels %u/%u", __func__,
			  OSPF_DEBUG_VRF_ID(VRF_DEFAULT), (struct prefix *)&srp->prefv4,
			  srp->label_in, srp->nhlfe.label_out);

		break;

	case PREF_SID:
		/* Update route in the RIB too. */
		SET_FLAG(zl.message, ZAPI_LABELS_FTN);
		zl.route.prefix.u.prefix4 = srp->prefv4.prefix;
		zl.route.prefix.prefixlen = srp->prefv4.prefixlen;
		zl.route.prefix.family = srp->prefv4.family;
		zl.route.type = ZEBRA_ROUTE_OSPF;
		zl.route.instance = 0;

		/* Check that SRP contains at least one valid path */
		if (srp->route == NULL) {
			return;
		}

		osr_debug("SR (%s): Configure Prefix (%s:%u:%u)%pFX with", __func__,
			  OSPF_DEBUG_VRF_ID(VRF_DEFAULT), (struct prefix *)&srp->prefv4);

		for (ALL_LIST_ELEMENTS_RO(srp->route->paths, node, path)) {
			if (path->srni.label_out == MPLS_INVALID_LABEL)
				continue;

			if (zl.nexthop_num >= MULTIPATH_NUM)
				break;

			/*
			 * TI-LFA backup path label stack comes first, if
			 * present.
			 */
			if (path->srni.backup_label_stack) {
				znh_backup = &zl.backup_nexthops
						      [zl.backup_nexthop_num++];
				znh_backup->type = NEXTHOP_TYPE_IPV4;
				znh_backup->gate.ipv4 =
					path->srni.backup_nexthop;

				memcpy(znh_backup->labels,
				       path->srni.backup_label_stack->label,
				       sizeof(mpls_label_t)
					       * path->srni.backup_label_stack
							 ->num_labels);

				znh_backup->label_num =
					path->srni.backup_label_stack
						->num_labels;
				if (path->srni.label_out
					    != MPLS_LABEL_IPV4_EXPLICIT_NULL
				    && path->srni.label_out
					       != MPLS_LABEL_IMPLICIT_NULL)
					znh_backup->labels
						[znh_backup->label_num++] =
						path->srni.label_out;
			}

			znh = &zl.nexthops[zl.nexthop_num++];
			znh->type = NEXTHOP_TYPE_IPV4_IFINDEX;
			znh->gate.ipv4 = path->nexthop;
			znh->ifindex = path->ifindex;
			znh->label_num = 1;
			znh->labels[0] = path->srni.label_out;

			osr_debug("  |- labels %u/%u", srp->label_in,
				  path->srni.label_out);

			/* Set TI-LFA backup nexthop info if present */
			if (path->srni.backup_label_stack) {
				SET_FLAG(zl.message, ZAPI_LABELS_HAS_BACKUPS);
				SET_FLAG(znh->flags,
					 ZAPI_NEXTHOP_FLAG_HAS_BACKUP);

				/* Just care about a single TI-LFA backup path
				 * for now */
				znh->backup_num = 1;
				znh->backup_idx[0] = zl.backup_nexthop_num - 1;
			}
		}
		break;
	case ADJ_SID:
	case LAN_ADJ_SID:
		return;
	}

	/* Finally, send message to zebra. */
	(void)zebra_send_mpls_labels(ospf_zclient, ZEBRA_MPLS_LABELS_REPLACE, &zl);
}

/* Remove NHLFE for Prefix-SID */
void ospf_zebra_delete_prefix_sid(const struct sr_prefix *srp)
{
	struct zapi_labels zl;

	osr_debug("SR (%s): Delete Labels %u for Prefix (%s:%u:%u)%pFX", __func__, srp->label_in,
		  OSPF_DEBUG_VRF_ID(VRF_DEFAULT), (struct prefix *)&srp->prefv4);

	/* Prepare message. */
	memset(&zl, 0, sizeof(zl));
	zl.type = ZEBRA_LSP_OSPF_SR;
	zl.local_label = srp->label_in;

	if (srp->type == PREF_SID) {
		/* Update route in the RIB too */
		SET_FLAG(zl.message, ZAPI_LABELS_FTN);
		zl.route.prefix.u.prefix4 = srp->prefv4.prefix;
		zl.route.prefix.prefixlen = srp->prefv4.prefixlen;
		zl.route.prefix.family = srp->prefv4.family;
		zl.route.type = ZEBRA_ROUTE_OSPF;
		zl.route.instance = 0;
	}

	/* Send message to zebra. */
	(void)zebra_send_mpls_labels(ospf_zclient, ZEBRA_MPLS_LABELS_DELETE, &zl);
}

/* Send MPLS Label entry to Zebra for installation or deletion */
void ospf_zebra_send_adjacency_sid(int cmd, struct sr_nhlfe nhlfe)
{
	struct zapi_labels zl;
	struct zapi_nexthop *znh;

	osr_debug("SR (%s): %s Labels %u/%u for Adjacency via %u", __func__,
		  cmd == ZEBRA_MPLS_LABELS_ADD ? "Add" : "Delete",
		  nhlfe.label_in, nhlfe.label_out, nhlfe.ifindex);

	memset(&zl, 0, sizeof(zl));
	zl.type = ZEBRA_LSP_OSPF_SR;
	zl.local_label = nhlfe.label_in;
	zl.nexthop_num = 1;
	znh = &zl.nexthops[0];
	znh->type = NEXTHOP_TYPE_IPV4_IFINDEX;
	znh->gate.ipv4 = nhlfe.nexthop;
	znh->ifindex = nhlfe.ifindex;
	znh->label_num = 1;
	znh->labels[0] = nhlfe.label_out;

	(void)zebra_send_mpls_labels(ospf_zclient, cmd, &zl);
}

struct ospf_redist *ospf_redist_lookup(struct ospf *ospf, uint8_t type,
				       unsigned short instance)
{
	struct list *red_list;
	struct listnode *node;
	struct ospf_redist *red;

	red_list = ospf->redist[type];
	if (!red_list)
		return (NULL);

	for (ALL_LIST_ELEMENTS_RO(red_list, node, red))
		if (red->instance == instance)
			return red;

	return NULL;
}

struct ospf_redist *ospf_redist_add(struct ospf *ospf, uint8_t type,
				    unsigned short instance)
{
	struct list *red_list;
	struct ospf_redist *red;

	red = ospf_redist_lookup(ospf, type, instance);
	if (red)
		return red;

	if (!ospf->redist[type])
		ospf->redist[type] = list_new();

	red_list = ospf->redist[type];
	red = XCALLOC(MTYPE_OSPF_REDISTRIBUTE, sizeof(struct ospf_redist));
	red->instance = instance;
	red->dmetric.type = -1;
	red->dmetric.value = -1;

	listnode_add(red_list, red);

	return red;
}

void ospf_redist_del(struct ospf *ospf, uint8_t type, unsigned short instance)
{
	struct ospf_redist *red;

	red = ospf_redist_lookup(ospf, type, instance);

	if (red) {
		listnode_delete(ospf->redist[type], red);
		if (!ospf->redist[type]->count) {
			list_delete(&ospf->redist[type]);
		}
		policy_chain_release(red->policy);
		XFREE(MTYPE_OSPF_REDISTRIBUTE, red);
	}
}


int ospf_is_type_redistributed(struct ospf *ospf, int type,
			       unsigned short instance)
{
	return (DEFAULT_ROUTE_TYPE(type)
			? vrf_bitmap_check(&ospf_zclient->default_information[AFI_IP], ospf->vrf_id)
			: ((instance &&
			    /* registered per VRF */
			    redist_check_instance(&ospf_zclient->mi_redist[AFI_IP][type],
						  ospf->vrf_id, instance)) ||
			   (!instance &&
			    vrf_bitmap_check(&ospf_zclient->redist[AFI_IP][type], ospf->vrf_id))));
}

int ospf_redistribute_update(struct ospf *ospf, struct ospf_redist *red,
			     int type, unsigned short instance, int mtype,
			     int mvalue)
{
	int force = 0;

	if (mtype != red->dmetric.type) {
		red->dmetric.type = mtype;
		force = LSA_REFRESH_FORCE;
	}
	if (mvalue != red->dmetric.value) {
		red->dmetric.value = mvalue;
		force = LSA_REFRESH_FORCE;
	}

	ospf_redist_source_again(ospf);
	ospf_external_lsa_refresh_type(ospf, type, instance, force);

	if (IS_DEBUG_OSPF(zebra, ZEBRA_REDISTRIBUTE))
		zlog_debug("Redistribute[%s][%d][%s]: Refresh  Type[%d], Metric[%d]",
			   ospf_redist_string(type), instance,
			   ospf_vrf_id_to_name(ospf->vrf_id),
			   metric_type(ospf, type, instance),
			   metric_value(ospf, type, instance));

	return CMD_SUCCESS;
}

int ospf_redistribute_set(struct ospf *ospf, struct ospf_redist *red, int type,
			  unsigned short instance, int mtype, int mvalue)
{
	red->dmetric.type = mtype;
	red->dmetric.value = mvalue;

	ospf_external_add(ospf, type, instance);

	zclient_redistribute(ZEBRA_REDISTRIBUTE_ADD, ospf_zclient, AFI_IP, type,
			     instance, ospf->vrf_id);

	if (IS_DEBUG_OSPF(zebra, ZEBRA_REDISTRIBUTE))
		zlog_debug("Redistribute[%s][%d][%s]: Start  Type[%d], Metric[%d]",
			   ospf_redist_string(type), instance,
			   ospf_vrf_id_to_name(ospf->vrf_id),
			   metric_type(ospf, type, instance),
			   metric_value(ospf, type, instance));

	ospf_asbr_status_update(ospf, ++ospf->redistribute);

	return CMD_SUCCESS;
}

int ospf_redistribute_unset(struct ospf *ospf, int type,
			    unsigned short instance)
{
	if (type == ospf_zclient->redist_default && instance == ospf_zclient->instance)
		return CMD_SUCCESS;

	zclient_redistribute(ZEBRA_REDISTRIBUTE_DELETE, ospf_zclient, AFI_IP, type,
			     instance, ospf->vrf_id);

	if (IS_DEBUG_OSPF(zebra, ZEBRA_REDISTRIBUTE))
		zlog_debug("Redistribute[%s][%d][%s]: Stop",
			   ospf_redist_string(type), instance,
			   ospf_vrf_id_to_name(ospf->vrf_id));

	/* Remove the routes from OSPF table. */
	ospf_redistribute_withdraw(ospf, type, instance);

	ospf_external_del(ospf, type, instance);

	ospf_asbr_status_update(ospf, --ospf->redistribute);

	return CMD_SUCCESS;
}

/*
 * With always there is a default route to announce without one in the table: it
 * is there as long as the setting asks for it and zebra told of none. The one of
 * the table is never marked as that of the setting, so it goes when zebra says
 * so, and the setting takes over in the same step.
 */
static void ospf_default_always_update(struct ospf *ospf)
{
	const struct prefix_ipv4 p = { .family = AF_INET };
	const struct in_addr nexthop = { .s_addr = INADDR_ANY };
	bool always = ospf->default_originate == DEFAULT_ORIGINATE_ALWAYS;
	struct external_info *ei = ospf_external_info_default_lookup(ospf);

	if (!ei && always) {
		ospf_external_add(ospf, DEFAULT_ROUTE, 0);
		ei = ospf_external_info_add(ospf, DEFAULT_ROUTE, 0, p, 0, nexthop, 0,
					    metric_value(ospf, DEFAULT_ROUTE, 0));
		if (ei)
			ei->default_always = true;
	} else if (ei && ei->default_always && !always) {
		ospf_external_info_delete(ospf, DEFAULT_ROUTE, 0, p);
		ospf_external_del(ospf, DEFAULT_ROUTE, 0);
	}
}

int ospf_redistribute_default_set(struct ospf *ospf, int originate)
{
	struct prefix_ipv4 p;
	int cur_originate = ospf->default_originate;
	const char *type_str = NULL;
	struct external_info *ei;

	p.family = AF_INET;
	p.prefix.s_addr = INADDR_ANY;
	p.prefixlen = 0;

	ospf->default_originate = originate;

	if (cur_originate == originate) {
		/* Refresh the lsa since metric might different */
		if (IS_DEBUG_OSPF(zebra, ZEBRA_REDISTRIBUTE))
			zlog_debug("Redistribute[%s][%s]: Refresh  Type[%d], Metric[%d]",
				   ospf_redist_string(DEFAULT_ROUTE),
				   ospf_vrf_id_to_name(ospf->vrf_id),
				   metric_type(ospf, DEFAULT_ROUTE, 0),
				   metric_value(ospf, DEFAULT_ROUTE, 0));

		ospf_external_lsa_refresh_default(ospf);
		return CMD_SUCCESS;
	}

	/* Update zebra default route redistribution. */
	if (cur_originate == DEFAULT_ORIGINATE_NONE) {
		zclient_redistribute_default(ZEBRA_REDISTRIBUTE_DEFAULT_ADD, ospf_zclient, AFI_IP,
					     ospf->vrf_id);
		ospf->redistribute++;
	}
	if (originate == DEFAULT_ORIGINATE_NONE) {
		zclient_redistribute_default(ZEBRA_REDISTRIBUTE_DEFAULT_DELETE,
					     ospf_zclient, AFI_IP, ospf->vrf_id);
		ospf->redistribute--;
	}

	/*
	 * Check if a new default route needs to be originated, or an existing
	 * one removed.
	 */
	if (cur_originate == DEFAULT_ORIGINATE_NONE || originate == DEFAULT_ORIGINATE_NONE) {
		/*
		 * zebra tells of the route of the table again when it is asked
		 * for. What a redistribution left can have gone since.
		 */
		ei = ospf_external_info_lookup(ospf, DEFAULT_ROUTE, 0, &p);
		if (ei) {
			ospf_external_info_delete(ospf, DEFAULT_ROUTE, 0, p);
			ospf_external_del(ospf, DEFAULT_ROUTE, 0);
		}
	}
	ospf_default_always_update(ospf);

	switch (originate) {
	case DEFAULT_ORIGINATE_NONE:
		type_str = "none";
		break;
	case DEFAULT_ORIGINATE_ZEBRA:
		type_str = "normal";
		break;
	case DEFAULT_ORIGINATE_ALWAYS:
		type_str = "always";
		break;
	}

	if (IS_DEBUG_OSPF(zebra, ZEBRA_REDISTRIBUTE))
		zlog_debug("Redistribute[DEFAULT][%s]: %s Type[%d], Metric[%d]",
			   ospf_vrf_id_to_name(ospf->vrf_id), type_str,
			   metric_type(ospf, DEFAULT_ROUTE, 0),
			   metric_value(ospf, DEFAULT_ROUTE, 0));

	ospf_external_lsa_refresh_default(ospf);
	ospf_asbr_status_update(ospf, ospf->redistribute);
	return CMD_SUCCESS;
}

static int ospf_external_lsa_originate_check(struct ospf *ospf, const struct external_info *ei)
{
	/* If prefix is multicast, then do not originate LSA. */
	if (IN_MULTICAST(ntohl(ei->p.prefix.s_addr))) {
		zlog_info(
			"LSA[Type5:%pI4]: Not originate AS-external-LSA, Prefix belongs multicast",
			&ei->p.prefix);
		return 0;
	}

	/* Take care of default-originate. */
	if (is_default_prefix4(&ei->p))
		if (ospf->default_originate == DEFAULT_ORIGINATE_NONE) {
			zlog_info(
				"LSA[Type5:0.0.0.0]: Not originate AS-external-LSA for default");
			return 0;
		}

	return 1;
}

/* If connected prefix is OSPF enable interface, then do not announce. */
int ospf_distribute_check_connected(struct ospf *ospf, struct external_info *ei)
{
	struct listnode *node;
	struct ospf_interface *oi;

	for (ALL_LIST_ELEMENTS_RO(ospf->oiflist, node, oi)) {
		struct prefix address;

		/* Clean up the address by removing the mask part */
		prefix_copy(&address, oi->address);
		apply_mask(&address);

		if (prefix_same(&address, (struct prefix *)&ei->p))
			return 0;
	}

	return 1;
}


/* The policies of a chain about ei, whose tag is the one that a condition reads. */
static bool ospf_policy_ask(const struct policy_chain *chain, const struct external_info *ei,
			    route_tag_t tag, struct ospf_policy_object *object,
			    struct policy_result *result)
{
	struct policy_route route = {
		.family = POLICY_FAMILY_IPV4_UNICAST,
		.prefix = (const struct prefix *)&ei->p,
		.match = object,
		.set = object,
		.ops = &ospf_policy_route_ops,
	};

	*object = (struct ospf_policy_object){
		.vrf_id = ei->ospf->vrf_id,
		.ifindex = ei->ifindex,
		.blackhole = ei->nexthop.s_addr == INADDR_ANY && !ei->ifindex,
		.table_metric = ei->metric,
		.default_metric = metric_value(ei->ospf, ei->type, ei->instance),
		.tag = tag,
	};
	if (ei->nexthop.s_addr != INADDR_ANY) {
		SET_IPADDR_V4(&object->next_hop);
		object->next_hop.ipaddr_v4 = ei->nexthop;
	}
	return policy_chain_apply(chain, &route, result);
}

bool ospf_redistribute_policy(const struct policy_chain *chain, const struct external_info *ei,
			      struct route_map_set_values *set, route_tag_t *tag,
			      struct policy_result *result)
{
	struct ospf_policy_object object;

	/* the route as zebra gave it, whatever an earlier walk set */
	if (!ospf_policy_ask(chain, ei, ei->orig_tag, &object, result))
		return false;
	set->metric = object.has_metric ? (int32_t)object.metric : -1;
	/* EXTERNAL_METRIC_TYPE_1 is 0 */
	set->metric_type = object.metric_type ? object.metric_type - 1 : -1;
	*tag = object.tag;
	return true;
}

bool ospf_default_originate_policy(const struct policy_chain *chain,
				   const struct external_info *ei, struct policy_result *result)
{
	struct ospf_policy_object object;

	return ospf_policy_ask(chain, ei, ei->tag, &object, result);
}

/*
 * Whether the route ei lets the default route be originated. The policy is
 * a condition on ei: what it changes goes neither to ei, which has the
 * values of its own redistribution, nor to the default route, which has
 * those of its configuration.
 */
int ospf_external_info_apply_default_routemap(struct ospf *ospf, const struct external_info *ei,
					      const struct external_info *default_ei)
{
	struct ospf_redist *red;

	if (!ospf_external_lsa_originate_check(ospf, default_ei))
		return 0;

	/* held under 0, also in an ospfd that has an instance of its own */
	red = ospf_redist_lookup(ospf, DEFAULT_ROUTE, 0);
	return !red || !red->policy || ospf_default_originate_policy(red->policy, ei, NULL);
}


/*
 * Default originated is based on route-map condition then
 * apply route-map on received external info. Originate or
 * flush based on route-map condition.
 */
static bool ospf_external_lsa_default_routemap_apply(struct ospf *ospf,
						     struct external_info *ei,
						     int cmd)
{
	struct external_info *default_ei;
	struct prefix_ipv4 p;
	struct ospf_lsa *lsa;
	int ret;

	p.family = AF_INET;
	p.prefixlen = 0;
	p.prefix.s_addr = INADDR_ANY;


	/* Get the default external info. */
	default_ei = ospf_external_info_default_lookup(ospf);
	if (!default_ei) {
		/* Nothing to be done here. */
		return false;
	}

	if (IS_DEBUG_OSPF_DEFAULT_INFO)
		zlog_debug("Apply default originate routemap on ei: %pI4(%s) cmd: %d",
			   &ei->p.prefix, ospf_vrf_id_to_name(ospf->vrf_id),
			   cmd);

	ret = ospf_external_info_apply_default_routemap(ospf, ei, default_ei);

	/* If deny then nothing to be done both in add and del case. */
	if (!ret) {
		if (IS_DEBUG_OSPF_DEFAULT_INFO)
			zlog_debug("Default originte routemap deny for ei: %pI4(%s)",
				   &ei->p.prefix,
				   ospf_vrf_id_to_name(ospf->vrf_id));
		return false;
	}

	/* Get the default LSA. */
	lsa = ospf_external_info_find_lsa(ospf, &p);

	/* If this is add route and permit then ooriginate default. */
	if (cmd == ZEBRA_REDISTRIBUTE_ROUTE_ADD) {
		/* If permit and default already advertise then return. */
		if (lsa && !IS_LSA_MAXAGE(lsa)) {
			if (IS_DEBUG_OSPF_DEFAULT_INFO)
				zlog_debug("Default lsa already originated(%s)",
					   ospf_vrf_id_to_name(ospf->vrf_id));
			return true;
		}

		if (IS_DEBUG_OSPF_DEFAULT_INFO)
			zlog_debug("Originating/Refreshing default lsa(%s)",
				   ospf_vrf_id_to_name(ospf->vrf_id));

		if (lsa && IS_LSA_MAXAGE(lsa))
			/* Refresh lsa.*/
			ospf_external_lsa_refresh(ospf, lsa, default_ei, true,
						  false);
		else
			/* If permit and default not advertised then advertise.
			 */
			ospf_external_lsa_originate(ospf, default_ei);

	} else if (cmd == ZEBRA_REDISTRIBUTE_ROUTE_DEL) {
		/* If deny and lsa is not originated then nothing to be done.*/
		if (!lsa) {
			if (IS_DEBUG_OSPF_DEFAULT_INFO)
				zlog_debug("Default lsa not originated, not flushing(%s)",
					   ospf_vrf_id_to_name(ospf->vrf_id));
			return true;
		}

		if (IS_DEBUG_OSPF_DEFAULT_INFO)
			zlog_debug("Running default route-map again as ei: %pI4(%s) deleted",
				   &ei->p.prefix,
				   ospf_vrf_id_to_name(ospf->vrf_id));
		/*
		 * if this route delete was permitted then we need to check
		 * there are any other external info which can still trigger
		 * default route origination else flush it.
		 */
		event_add_event(master,
				ospf_external_lsa_default_routemap_timer, ospf,
				0, &ospf->t_default_routemap_timer);
	}

	return true;
}

/* return 1 if external LSA must be originated, 0 otherwise */
int ospf_redistribute_check(struct ospf *ospf, struct external_info *ei,
			    int *changed)
{
	/* without a policy the route has its own values, as zebra gave it */
	struct route_map_set_values set = { .metric = -1, .metric_type = -1 };
	route_tag_t tag = ei->orig_tag;
	struct prefix_ipv4 *p = &ei->p;
	struct ospf_redist *red;
	uint8_t type = is_default_prefix4(&ei->p) ? DEFAULT_ROUTE : ei->type;
	unsigned short instance = is_default_prefix4(&ei->p) ? 0 : ei->instance;

	/* Default is handled differently. */
	if (type == DEFAULT_ROUTE)
		return 1;

	if (changed)
		*changed = 0;

	if (!ospf_external_lsa_originate_check(ospf, ei))
		return 0;

	/* Take care connected route. */
	if (type == ZEBRA_ROUTE_CONNECT
	    && !ospf_distribute_check_connected(ospf, ei))
		return 0;

	/*
	 * A distribute-list that nothing defines denies every route, and so
	 * does a policy that nothing defines: it may not have arrived yet, and
	 * ospf_filter_update() or ospf_policy_step() applies it when it does.
	 */
	if (!DEFAULT_ROUTE_TYPE(type) && ospf->distribute_list[type] &&
	    access_list_apply(ospf->distribute_list[type], p) == FILTER_DENY) {
		if (IS_DEBUG_OSPF(zebra, ZEBRA_REDISTRIBUTE))
			zlog_debug("Redistribute[%s]: (%s:%u:%u)%pFX filtered by distribute-list.",
				   ospf_redist_string(type), OSPF_DEBUG_VRF(ospf), p);
		return 0;
	}

	red = ospf_redist_lookup(ospf, type, instance);
	if (red && red->policy && !ospf_redistribute_policy(red->policy, ei, &set, &tag, NULL)) {
		if (IS_DEBUG_OSPF(zebra, ZEBRA_REDISTRIBUTE))
			zlog_debug("Redistribute[%s]: (%s:%u:%u)%pFX rejected by policy %s.",
				   ospf_redist_string(type), OSPF_DEBUG_VRF(ospf), p,
				   red->policy->text);
		return 0;
	}

	/* also without a policy: the route may have the values of one that is gone */
	if (changed)
		*changed = !ospf_route_map_set_compare(&ei->route_map_set, &set) || ei->tag != tag;
	ei->route_map_set = set;
	ei->tag = tag;

	return 1;
}

static int ospf_zebra_gr_update(struct ospf *ospf, int command,
				uint32_t stale_time)
{
	struct zapi_cap api;

	if (!ospf_zclient || ospf_zclient->sock < 0 || !ospf)
		return 1;

	memset(&api, 0, sizeof(api));
	api.cap = command;
	api.stale_removal_time = stale_time;
	api.vrf_id = ospf->vrf_id;

	(void)zclient_capabilities_send(ZEBRA_CLIENT_CAPABILITIES, ospf_zclient,
					&api);

	return 0;
}

int ospf_zebra_gr_enable(struct ospf *ospf, uint32_t stale_time)
{
	if (IS_DEBUG_OSPF_GR)
		zlog_debug("Zebra enable GR [stale time %u] vrf %s", stale_time,
			   ospf_vrf_id_to_name(ospf->vrf_id));

	return ospf_zebra_gr_update(ospf, ZEBRA_CLIENT_GR_CAPABILITIES,
				    stale_time);
}

int ospf_zebra_gr_disable(struct ospf *ospf)
{
	if (IS_DEBUG_OSPF_GR)
		zlog_debug("Zebra disable GR vrf: %s",
			   ospf_vrf_id_to_name(ospf->vrf_id));

	return ospf_zebra_gr_update(ospf, ZEBRA_CLIENT_GR_DISABLE, 0);
}

/*
 * A route is about to replace every one that there is for its prefix. The
 * default route can be there for one of them alone, as when it is withdrawn.
 */
static void default_route_ask_replaced(struct ospf *ospf, struct prefix_ipv4 *p)
{
	struct external_info *ei;
	struct ospf_external *ext;
	struct listnode *node;

	if (is_default_prefix4(p))
		return;
	for (int type = 0; type <= ZEBRA_ROUTE_MAX; type++) {
		if (!ospf->external[type])
			continue;
		for (ALL_LIST_ELEMENTS_RO(ospf->external[type], node, ext)) {
			ei = ospf_external_info_lookup(ospf, type, ext->instance, p);
			if (ei)
				ospf_external_lsa_default_routemap_apply(ospf, ei,
									 ZEBRA_REDISTRIBUTE_ROUTE_DEL);
		}
	}
}

/* zebra took back a route that it gave for redistribution. */
static void ospf_redistributed_route_ends(struct ospf *ospf, struct prefix_ipv4 p,
					  const struct ospf_given_route *route)
{
	const unsigned short instance = route->instance;
	const uint8_t type = route->type;
	struct ospf_external_aggr_rt *aggr;
	struct external_info *ei;
	ifindex_t ifindex;

	if (ospf_redist_source_ended(ospf, p, route))
		return;

	ei = ospf_external_info_lookup(ospf, type, instance, &p);
	if (ei == NULL)
		return;

	/* Do not remove persistent default route. */
	if (type == DEFAULT_ROUTE && ei->default_always)
		return;

	/*
	 * Check if default-information originate i
	 * with some routemap prefix/access list match.
	 * Apply before ei is deleted.
	 */
	ospf_external_lsa_default_routemap_apply(ospf, ei, ZEBRA_REDISTRIBUTE_ROUTE_DEL);

	aggr = ei->aggr_route;
	ifindex = ei->ifindex;

	if (aggr) {
		ospf_unlink_ei_from_aggr(ospf, ei);

		ospf_external_info_delete(ospf, type, instance, p);
	} else {
		ospf_external_info_delete(ospf, type, instance, p);
		ospf_default_always_update(ospf);

		if (is_default_prefix4(&p))
			ospf_external_lsa_refresh_default(ospf);
		else
			ospf_external_lsa_flush(ospf, type, &p, ifindex /*, nexthop */);
	}
}

void ospf_redistributed_default_ends(struct ospf *ospf, unsigned short table)
{
	const struct ospf_given_route route = {
		.type = DEFAULT_ROUTE,
		.instance = table,
		.numbered_table = true,
	};
	struct prefix_ipv4 p = { .family = AF_INET };
	const struct external_info *ei;

	/* the same number can be the instance of one of the VRF's own table */
	ei = ospf_external_info_lookup(ospf, DEFAULT_ROUTE, table, &p);
	if (ei && ei->numbered_table)
		ospf_redistributed_route_ends(ospf, p, &route);
}

struct ospf_redistributed {
	struct prefix_ipv4 p;
	struct ospf_given_route route;
};

/* A zebra that came back gave everything: what it did not give went while it was away. */
static void ospf_zebra_redistribute_given(vrf_id_t vrf_id, afi_t afi)
{
	struct ospf_redistributed *gone = NULL;
	const struct ospf_redistributed *each;
	struct ospf *ospf = ospf_lookup_by_vrf_id(vrf_id);
	const struct external_info *ei;
	const struct ospf_external *ext;
	struct listnode *node;
	struct route_node *rn;

	if (!ospf || afi != AFI_IP)
		return;

	/* before one of them follows another one that is gone */
	ospf_redist_source_forget_old(ospf);

	for (int type = 0; type <= ZEBRA_ROUTE_MAX; type++) {
		if (!ospf->external[type])
			continue;
		for (ALL_LIST_ELEMENTS_RO(ospf->external[type], node, ext)) {
			for (rn = route_top(EXTERNAL_INFO(ext)); rn; rn = route_next(rn)) {
				ei = rn->info;
				if (!ei || !zclient_told_before(ei->told))
					continue;
				*darr_append(gone) = (struct ospf_redistributed){
					.p = ei->p,
					.route = {
						.type = type,
						.instance = ext->instance,
						.numbered_table = ei->numbered_table,
					},
				};
			}
		}
	}

	if (IS_DEBUG_OSPF(zebra, ZEBRA_REDISTRIBUTE))
		zlog_debug("%s: vrf %s: %u routes went while zebra was away", __func__,
			   ospf_vrf_id_to_name(vrf_id), darr_len(gone));
	darr_foreach_p (gone, each)
		ospf_redistributed_route_ends(ospf, each->p, &each->route);
	darr_free(gone);
}

/* Zebra route add and delete treatment. */
/*
 * The route is the source of its prefix now. It replaces the one that there is of
 * another type or instance, and it can be refused: then nothing is announced.
 */
void ospf_redistributed_route_set(struct ospf *ospf, struct prefix_ipv4 p,
				  const struct ospf_given_route *route)
{
	struct external_info *ei;
	struct external_info *told_ei;

	default_route_ask_replaced(ospf, &p);

	for (int i = 0; i <= ZEBRA_ROUTE_MAX; i++) {
		unsigned long preserve_instance;

		preserve_instance = (i == route->type) ? route->instance : OSPF_DELETE_ANY_INSTANCE;
		ospf_external_info_delete_multi_instance(ospf, i, p, preserve_instance);
	}

	ei = ospf_external_info_add(ospf, route->type, route->instance, p, route->ifindex,
				    route->nexthop, route->tag, route->metric);

	/* also one that is as it was before */
	told_ei = ospf_external_info_lookup(ospf, route->type, route->instance, &p);
	if (told_ei) {
		told_ei->told = route->told;
		told_ei->numbered_table = route->numbered_table;
	}

	if (is_default_prefix4(&p)) {
		/* that of the table, also when it looks like the one of the setting */
		if (told_ei)
			told_ei->default_always = false;
		/* the implicit delete can have removed the one of the setting */
		ospf_default_always_update(ospf);
	}

	if (ei == NULL) {
		/* Nothing has changed, so nothing to do; return */
		return;
	}
	if (ospf->router_id.s_addr != INADDR_ANY && !CHECK_FLAG(ospf->config, OSPF_SHUTDOWN)) {
		if (is_default_prefix4(&p)) {
			ospf_external_lsa_refresh_default(ospf);
		} else {
			struct ospf_external_aggr_rt *aggr;
			struct as_external_lsa *al;
			struct ospf_lsa *lsa = NULL;
			struct in_addr mask;

			aggr = ospf_external_aggr_match(ospf, &ei->p);

			if (aggr) {
				/* Check the AS-external-LSA
				 * should be originated.
				 */
				if (!ospf_redistribute_check(ospf, ei, NULL))
					return;

				if (IS_DEBUG_OSPF(lsa, EXTNL_LSA_AGGR))
					zlog_debug("%s: Send Aggreate LSA (%pI4/%d)(%s)", __func__,
						   &aggr->p.prefix, aggr->p.prefixlen,
						   ospf_vrf_id_to_name(ospf->vrf_id));

				ospf_originate_summary_lsa(ospf, aggr, ei);

				/* Handling the case where the
				 * external route prefix
				 * and aggregate prefix is same
				 * If same don't flush the
				 * originated
				 * external LSA.
				 */
				if (prefix_same((struct prefix *)&aggr->p, (struct prefix *)&ei->p))
					return;

				lsa = ospf_external_info_find_lsa(ospf, &ei->p);

				if (lsa) {
					al = (struct as_external_lsa *)lsa->data;
					masklen2ip(ei->p.prefixlen, &mask);

					if (mask.s_addr != al->mask.s_addr)
						return;

					ospf_external_lsa_flush(ospf, ei->type, &ei->p, 0);
				}
			} else {
				struct ospf_lsa *current;

				current = ospf_external_info_find_lsa(ospf, &ei->p);
				if (!current) {
					/* Check the
					 * AS-external-LSA
					 * should be
					 * originated.
					 */
					if (!ospf_redistribute_check(ospf, ei, NULL))
						return;

					ospf_external_lsa_originate(ospf, ei);
				} else {
					if (IS_DEBUG_OSPF(zebra, ZEBRA_REDISTRIBUTE))
						zlog_debug("%s: %pI4(%s) refreshing LSA", __func__,
							   &p.prefix,
							   ospf_vrf_id_to_name(ospf->vrf_id));
					ospf_external_lsa_refresh(ospf, current, ei,
								  LSA_REFRESH_FORCE, false);
				}
			}
		}
	}

	/*
	 * Check if default-information originate is
	 * with some routemap prefix/access list match.
	 */
	ospf_external_lsa_default_routemap_apply(ospf, ei, ZEBRA_REDISTRIBUTE_ROUTE_ADD);
}

static int ospf_zebra_read_route(ZAPI_CALLBACK_ARGS)
{
	struct zapi_route api;
	struct prefix_ipv4 p;
	struct prefix pgen = {};
	unsigned long ifindex = 0;
	struct in_addr nexthop = {};
	struct ospf_given_route route;
	struct ospf_given_route before;
	struct ospf *ospf;
	uint8_t rt_type;

	ospf = ospf_lookup_by_vrf_id(vrf_id);
	if (ospf == NULL)
		return 0;

	if (zapi_route_decode(zclient->ibuf, &api) < 0)
		return -1;

	if (api.nexthop_num > 0) {
		ifindex = api.nexthops[0].ifindex;
		if (api.nexthops[0].type == NEXTHOP_TYPE_IPV4 ||
		    api.nexthops[0].type == NEXTHOP_TYPE_IPV4_IFINDEX)
			nexthop = api.nexthops[0].gate.ipv4;
	}
	rt_type = api.type;

	memcpy(&p, &api.prefix, sizeof(p));
	if (IPV4_NET127(ntohl(p.prefix.s_addr)))
		return 0;

	pgen.family = p.family;
	pgen.prefixlen = p.prefixlen;
	pgen.u.prefix4 = p.prefix;

	/* Re-destributed route is default route.
	 * Here, route type is used as 'ZEBRA_ROUTE_KERNEL' for
	 * updating ex-info. But in resetting (no default-info
	 * originate)ZEBRA_ROUTE_MAX is used to delete the ex-info.
	 * Resolved this inconsistency by maintaining same route type.
	 */
	if ((is_default_prefix(&pgen)) &&
	    ((api.type != ZEBRA_ROUTE_OSPF) || (api.instance != ospf->instance)))
		rt_type = DEFAULT_ROUTE;

	if (IS_DEBUG_OSPF(zebra, ZEBRA_REDISTRIBUTE))
		zlog_debug("%s: cmd %s from client %s-%d: (%s:%u:%u)%pFX, metric %d", __func__,
			   zserv_command_string(cmd), zebra_route_string(api.type), api.instance,
			   OSPF_DEBUG_VRF_ID(vrf_id), &api.prefix, api.metric);

	if (cmd == ZEBRA_REDISTRIBUTE_ROUTE_ADD) {
		/* XXX|HACK|TODO|FIXME:
		 * Maybe we should ignore reject/blackhole routes? Testing
		 * shows that there is no problems though and this is only way
		 * to "summarize" routes in ASBR at the moment. Maybe we need
		 * just a better generalised solution for these types?
		 */

		/* Protocol tag overwrites all other tag value sent by zebra */
		if (ospf->dtag[rt_type] > 0)
			api.tag = ospf->dtag[rt_type];
	}

	route = (struct ospf_given_route){
		.type = rt_type,
		.instance = api.instance,
		.numbered_table = api.type == ZEBRA_ROUTE_TABLE_DIRECT,
		.ifindex = ifindex,
		.nexthop = nexthop,
		.tag = api.tag,
		.metric = api.metric,
		.told = zclient_told_now(),
	};
	if (cmd == ZEBRA_REDISTRIBUTE_ROUTE_DEL)
		ospf_redistributed_route_ends(ospf, p, &route);
	else if (rt_type == DEFAULT_ROUTE || ospf_redist_lookup(ospf, rt_type, api.instance))
		ospf_redist_source_given(ospf, p, &route);
	else if (ospf_redist_source_in_place_of(ospf, p, &route, &before))
		/* under way when its redistribution ended, but it took the place of another one */
		ospf_redistributed_route_ends(ospf, p, &before);

	return 0;
}

void ospf_zebra_import_default_route(struct ospf *ospf, bool unreg)
{
	struct prefix prefix = {};
	int command;

	if (ospf_zclient->sock < 0) {
		if (IS_DEBUG_OSPF(zebra, ZEBRA))
			zlog_debug("  Not connected to Zebra vrf: %s",
				   ospf_vrf_id_to_name(ospf->vrf_id));
		return;
	}

	prefix.family = AF_INET;
	prefix.prefixlen = 0;

	if (unreg)
		command = ZEBRA_NEXTHOP_UNREGISTER;
	else
		command = ZEBRA_NEXTHOP_REGISTER;

	if (IS_DEBUG_OSPF(zebra, ZEBRA))
		zlog_debug("%s: sending cmd %s for (%s:%u:%u)%pFX", __func__,
			   zserv_command_string(command), OSPF_DEBUG_VRF(ospf), &prefix);

	if (zclient_send_rnh(ospf_zclient, command, &prefix, SAFI_UNICAST, false,
			     true, ospf->vrf_id) == ZCLIENT_SEND_FAILURE)
		flog_err(EC_LIB_ZAPI_SOCKET, "%s(%s): zclient_send_rnh() failed",
			 __func__, ospf_vrf_id_to_name(ospf->vrf_id));
}

static void ospf_zebra_import_check_update(struct vrf *vrf, struct prefix *match,
					   struct zapi_route *nhr,
					   const struct zapi_nht_answer *answer)
{
	struct ospf *ospf = vrf->info;

	if (ospf == NULL || !IS_OSPF_ASBR(ospf))
		return;

	if (match->family != AF_INET || match->prefixlen != 0 ||
	    nhr->type == ZEBRA_ROUTE_OSPF)
		return;

	ospf->nssa_default_import_check.status = !!nhr->nexthop_num;
	ospf_abr_nssa_type7_defaults(ospf);
}

int ospf_distribute_list_out_set(struct ospf *ospf, int type, const char *name)
{
	access_list_bind(&ospf->distribute_list[type], AFI_IP, name);

	/* An absent list denies too: the routes of type change either way. */
	ospf_distribute_list_update(ospf, type, 0);

	return CMD_SUCCESS;
}

int ospf_distribute_list_out_unset(struct ospf *ospf, int type,
				   const char *name)
{
	/* Schedule update timer. */
	ospf_distribute_list_update(ospf, type, 0);

	access_list_bind(&ospf->distribute_list[type], AFI_IP, NULL);

	return CMD_SUCCESS;
}

/* distribute-list update timer. */
static void ospf_distribute_list_update_timer(struct event *event)
{
	struct route_node *rn;
	struct external_info *ei;
	struct route_table *rt;
	struct ospf_lsa *lsa;
	int type, default_refresh = 0;
	struct ospf *ospf = EVENT_ARG(event);

	if (ospf == NULL)
		return;

	zlog_info("Zebra[Redistribute]: vrf: %s distribute-list update timer fired!",
		  ospf_vrf_id_to_name(ospf->vrf_id));

	if (IS_DEBUG_OSPF_EVENT) {
		zlog_debug("%s: ospf distribute-list update vrf %s id %d",
			   __func__, ospf_vrf_id_to_name(ospf->vrf_id),
			   ospf->vrf_id);
	}

	ospf_redist_source_again(ospf);

	/* foreach all external info. */
	for (type = 0; type <= ZEBRA_ROUTE_MAX; type++) {
		struct list *ext_list;
		struct listnode *node;
		struct ospf_external *ext;

		ext_list = ospf->external[type];
		if (!ext_list)
			continue;

		for (ALL_LIST_ELEMENTS_RO(ext_list, node, ext)) {
			rt = ext->external_info;
			if (!rt)
				continue;
			for (rn = route_top(rt); rn; rn = route_next(rn)) {
				ei = rn->info;
				if (!ei)
					continue;

				if (is_default_prefix4(&ei->p))
					default_refresh = 1;
				else {
					struct ospf_external_aggr_rt *aggr;

					aggr = ospf_external_aggr_match(ospf,
									&ei->p);
					if (aggr) {
						/* Check the
						 * AS-external-LSA
						 * should be originated.
						 */
						if (!ospf_redistribute_check(
							    ospf, ei, NULL)) {
							ospf_unlink_ei_from_aggr(ospf, ei);
							continue;
						}

						if (IS_DEBUG_OSPF(
							    lsa,
							    EXTNL_LSA_AGGR))
							zlog_debug(
								"%s: Send Aggregate LSA (%pI4/%d)(%s)",
								__func__,
								&aggr->p.prefix,
								aggr->p.prefixlen,
								ospf_vrf_id_to_name(
									ospf->vrf_id));

						/* Originate Aggregate
						 * LSA
						 */
						ospf_originate_summary_lsa(
							ospf, aggr, ei);
					} else if (
						(lsa = ospf_external_info_find_lsa(
							 ospf, &ei->p))) {
						int force =
							LSA_REFRESH_IF_CHANGED;
						/* If this is a MaxAge
						 * LSA, we need to
						 * force refresh it
						 * because distribute
						 * settings might have
						 * changed and now,
						 * this LSA needs to be
						 * originated, not be
						 * removed.
						 * If we don't force
						 * refresh it, it will
						 * remain a MaxAge LSA
						 * because it will look
						 * like it hasn't
						 * changed. Neighbors
						 * will not receive
						 * updates for this LSA.
						 */
						if (IS_LSA_MAXAGE(lsa))
							force = LSA_REFRESH_FORCE;

						ospf_external_lsa_refresh(
							ospf, lsa, ei, force,
							false);
					} else {
						if (!ospf_redistribute_check(
							    ospf, ei, NULL))
							continue;
						ospf_external_lsa_originate(
							ospf, ei);
					}
				}
			}
		}
	}
	if (default_refresh)
		ospf_external_lsa_refresh_default(ospf);
}

/* Update distribute-list and set timer to apply access-list. */
void ospf_distribute_list_update(struct ospf *ospf, int type,
				 unsigned short instance)
{
	struct ospf_external *ext;

	/* External info does not exist. The default route can be one of any instance. */
	if (type == DEFAULT_ROUTE) {
		if (!ospf_external_info_default_lookup(ospf))
			return;
	} else {
		ext = ospf_external_lookup(ospf, type, instance);
		if (!ext || !EXTERNAL_INFO(ext))
			return;
	}

	/* Set timer. If timer is already started, this call does nothing. */
	event_add_timer_msec(master, ospf_distribute_list_update_timer, ospf,
			     ospf->min_ls_interval, &ospf->t_distribute_update);
}

/* If access-list is updated, apply some check. */
static void ospf_filter_update(struct access_list *access)
{
	struct ospf *ospf;
	int type;
	struct ospf_area *area;
	struct listnode *node, *n1;

	/* Iterate all ospf [VRF] instances */
	for (ALL_LIST_ELEMENTS_RO(om->ospf, n1, ospf)) {
		bool named = false;

		for (type = 0; type < ZEBRA_ROUTE_MAX; type++)
			if (ospf->distribute_list[type] == access)
				ospf_distribute_list_update(ospf, type, 0);

		for (ALL_LIST_ELEMENTS_RO(ospf->areas, node, area))
			if (area->export_list == access || area->import_list == access)
				named = true;

		/* Schedule ABR tasks -- this will be changed -- takada. */
		if (IS_OSPF_ABR(ospf) && named)
			ospf_schedule_abr_task(ospf);
	}
}

static bool prefixes_touched(const struct policy_config *prefixes)
{
	return prefixes && policy_release_touched(&prefixes->obj);
}

/*
 * The policies that a commit changed, arrived and gone ones too, once for all
 * of them: the routes of a redistribution whose policy is one of them, the
 * areas that filter with one, the neighbors of an interface that does.
 */
static void ospf_policy_step(void)
{
	struct ospf *ospf;
	struct ospf_area *area;
	struct ospf_interface *oi;
	struct ospf_redist *red;
	struct listnode *n1, *node;
	int type;

	for (ALL_LIST_ELEMENTS_RO(om->ospf, n1, ospf)) {
		bool named = false;

		for (type = 0; type <= ZEBRA_ROUTE_MAX; type++) {
			if (!ospf->redist[type])
				continue;
			for (ALL_LIST_ELEMENTS_RO(ospf->redist[type], node, red))
				if (policy_chain_any(red->policy, policy_release_touched))
					ospf_distribute_list_update(ospf, type, red->instance);
		}

		for (ALL_LIST_ELEMENTS_RO(ospf->areas, node, area))
			if (prefixes_touched(area->prefixes_in) ||
			    prefixes_touched(area->prefixes_out))
				named = true;

		/* a list that is gone admits no neighbor */
		for (ALL_LIST_ELEMENTS_RO(ospf->oiflist, node, oi))
			if (prefixes_touched(OSPF_IF_PARAM(oi, nbr_filter)))
				ospf_intf_neighbor_filter_apply(oi);

		if (IS_OSPF_ABR(ospf) && named)
			ospf_schedule_abr_task(ospf);
	}
}

static void ospf_distance_free(struct ospf_distance *odistance)
{
	XFREE(MTYPE_OSPF_DISTANCE, odistance);
}

void ospf_distance_reset(struct ospf *ospf)
{
	struct route_node *rn;
	struct ospf_distance *odistance;

	for (rn = route_top(ospf->distance_table); rn; rn = route_next(rn)) {
		odistance = rn->info;
		if (!odistance)
			continue;

		if (odistance->access_list)
			free(odistance->access_list);
		ospf_distance_free(odistance);
		rn->info = NULL;
		route_unlock_node(rn);
	}
}

uint8_t ospf_distance_apply(struct ospf *ospf, struct prefix_ipv4 *p,
			    struct ospf_route * or)
{

	if (ospf == NULL)
		return 0;

	if (ospf->distance_intra && or->path_type == OSPF_PATH_INTRA_AREA)
		return ospf->distance_intra;

	if (ospf->distance_inter && or->path_type == OSPF_PATH_INTER_AREA)
		return ospf->distance_inter;

	if (ospf->distance_external
	    && (or->path_type == OSPF_PATH_TYPE1_EXTERNAL ||
		or->path_type == OSPF_PATH_TYPE2_EXTERNAL))
		return ospf->distance_external;

	if (ospf->distance_all)
		return ospf->distance_all;

	return 0;
}

void ospf_zebra_vrf_register(struct ospf *ospf)
{
	if (!ospf_zclient || ospf_zclient->sock < 0 || !ospf)
		return;

	if (ospf->vrf_id != VRF_UNKNOWN) {
		if (IS_DEBUG_OSPF_EVENT)
			zlog_debug("%s: Register VRF %s id %u", __func__,
				   ospf_vrf_id_to_name(ospf->vrf_id),
				   ospf->vrf_id);
		zclient_send_reg_requests(ospf_zclient, ospf->vrf_id);
	}
}

void ospf_zebra_vrf_deregister(struct ospf *ospf)
{
	if (!ospf_zclient || ospf_zclient->sock < 0 || !ospf)
		return;

	if (ospf->vrf_id != VRF_DEFAULT && ospf->vrf_id != VRF_UNKNOWN) {
		if (IS_DEBUG_OSPF_EVENT)
			zlog_debug("%s: De-Register VRF %s id %u to Zebra.",
				   __func__, ospf_vrf_id_to_name(ospf->vrf_id),
				   ospf->vrf_id);
		/* Deregister for router-id, interfaces,
		 * redistributed routes. */
		zclient_send_dereg_requests(ospf_zclient, ospf->vrf_id);
	}
}

/* Label Manager Functions */

/**
 * Check if Label Manager is Ready or not.
 *
 * @return	True if Label Manager is ready, False otherwise
 */
bool ospf_zebra_label_manager_ready(void)
{
	return (zclient_sync->sock > 0);
}

/**
 * Request Label Range to the Label Manager.
 *
 * @param base		base label of the label range to request
 * @param chunk_size	size of the label range to request
 *
 * @return 	0 on success, -1 on failure
 */
int ospf_zebra_request_label_range(uint32_t base, uint32_t chunk_size)
{
	int ret;
	uint32_t start, end;

	if (zclient_sync->sock < 0)
		return -1;

	ret = lm_get_label_chunk(zclient_sync, 0, base, chunk_size, &start,
				 &end);
	if (ret < 0) {
		zlog_warn("%s: error getting label range!", __func__);
		return -1;
	}

	return 0;
}

/**
 * Release Label Range to the Label Manager.
 *
 * @param start		start of label range to release
 * @param end		end of label range to release
 *
 * @return		0 on success, -1 otherwise
 */
int ospf_zebra_release_label_range(uint32_t start, uint32_t end)
{
	int ret;

	if (zclient_sync->sock < 0)
		return -1;

	ret = lm_release_label_chunk(zclient_sync, start, end);
	if (ret < 0) {
		zlog_warn("%s: error releasing label range!", __func__);
		return -1;
	}

	return 0;
}

/**
 * Connect to the Label Manager.
 *
 * @return	0 on success, -1 otherwise
 */
int ospf_zebra_label_manager_connect(void)
{
	/* Connect to label manager. */
	if (zclient_socket_connect(zclient_sync) < 0) {
		zlog_warn("%s: failed connecting synchronous zclient!",
			  __func__);
		return -1;
	}
	/* make socket non-blocking */
	set_nonblocking(zclient_sync->sock);

	/* Send hello to notify zebra this is a synchronous client */
	if (zclient_send_hello(zclient_sync) == ZCLIENT_SEND_FAILURE) {
		zlog_warn("%s: failed sending hello for synchronous zclient!",
			  __func__);
		close(zclient_sync->sock);
		zclient_sync->sock = -1;
		return -1;
	}

	/* Connect to label manager */
	if (lm_label_manager_connect(zclient_sync, 0) != 0) {
		zlog_warn("%s: failed connecting to label manager!", __func__);
		if (zclient_sync->sock > 0) {
			close(zclient_sync->sock);
			zclient_sync->sock = -1;
		}
		return -1;
	}

	osr_debug("SR (%s): Successfully connected to the Label Manager",
		  __func__);

	return 0;
}

static void ospf_zebra_connected(struct zclient *zclient)
{
	struct ospf *ospf;
	struct listnode *node;

	/* Send the client registration */
	bfd_client_sendmsg(zclient, ZEBRA_BFD_CLIENT_REGISTER, VRF_DEFAULT);

	zclient_send_reg_requests(zclient, VRF_DEFAULT);

	for (ALL_LIST_ELEMENTS_RO(om->ospf, node, ospf)) {
		if (ospf->vrf_id != VRF_DEFAULT)
			ospf_zebra_vrf_register(ospf);

		/* Replay existing OSPF routes to the (re)connected Zebra so a
		 * restarted Zebra rebuilds its OSPF RIB state.
		 */
		ospf_reinstall_routes(ospf);

		/* Activate graceful restart if configured. */
		if (!ospf->gr_info.restart_support)
			continue;
		(void)ospf_zebra_gr_enable(ospf, ospf->gr_info.grace_period);
	}
}

/*
 * opaque messages between processes
 */
static int ospf_opaque_msg_handler(ZAPI_CALLBACK_ARGS)
{
	struct stream *s;
	struct zapi_opaque_msg info;
	struct ldp_igp_sync_if_state state;
	struct ldp_igp_sync_announce announce;
	struct zapi_opaque_reg_info dst;
	int ret = 0;

	s = zclient->ibuf;

	if (zclient_opaque_decode(s, &info) != 0)
		return -1;

	switch (info.type) {
	case LINK_STATE_SYNC:
		dst.proto = info.src_proto;
		dst.instance = info.src_instance;
		dst.session_id = info.src_session_id;
		dst.type = LINK_STATE_SYNC;
		ret = ospf_te_sync_ted(dst);
		break;
	case LDP_IGP_SYNC_IF_STATE_UPDATE:
		STREAM_GET(&state, s, sizeof(state));
		ret = ospf_ldp_sync_state_update(state);
		break;
	case LDP_IGP_SYNC_ANNOUNCE_UPDATE:
		STREAM_GET(&announce, s, sizeof(announce));
		ret = ospf_ldp_sync_announce_update(announce);
		break;
	default:
		break;
	}

stream_failure:

	return ret;
}

static int ospf_zebra_client_close_notify(ZAPI_CALLBACK_ARGS)
{
	int ret = 0;

	struct zapi_client_close_info info;

	if (zapi_client_close_notify_decode(zclient->ibuf, &info) < 0)
		return -1;

	ospf_ldp_sync_handle_client_close(&info);

	return ret;
}

static zclient_handler *const ospf_handlers[] = {
	[ZEBRA_ROUTER_ID_UPDATE] = ospf_router_id_update_zebra,
	[ZEBRA_INTERFACE_ADDRESS_ADD] = ospf_interface_address_add,
	[ZEBRA_INTERFACE_ADDRESS_DELETE] = ospf_interface_address_delete,
	[ZEBRA_INTERFACE_LINK_PARAMS] = ospf_interface_link_params,

	[ZEBRA_REDISTRIBUTE_ROUTE_ADD] = ospf_zebra_read_route,
	[ZEBRA_REDISTRIBUTE_ROUTE_DEL] = ospf_zebra_read_route,

	[ZEBRA_OPAQUE_MESSAGE] = ospf_opaque_msg_handler,

	[ZEBRA_CLIENT_CLOSE_NOTIFY] = ospf_zebra_client_close_notify,
};

void ospf_zebra_init(struct event_loop *mst, unsigned short instance)
{
	/* Allocate zebra structure. */
	ospf_zclient = zclient_new(mst, &zclient_options_vrf_state, ospf_handlers,
				   array_size(ospf_handlers));
	zclient_init(ospf_zclient, ZEBRA_ROUTE_OSPF, instance, &ospfd_privs);
	ospf_zclient->zebra_connected = ospf_zebra_connected;
	ospf_zclient->redistribute_given = ospf_zebra_redistribute_given;
	ospf_zclient->nexthop_update = ospf_zebra_import_check_update;

	/* Initialize special zclient for synchronous message exchanges. */
	zclient_sync = zclient_new(mst, &zclient_options_sync, NULL, 0);
	zclient_sync->sock = -1;
	zclient_sync->redist_default = ZEBRA_ROUTE_OSPF;
	zclient_sync->instance = instance;
	/*
	 * session_id must be different from default value (0) to distinguish
	 * the asynchronous socket from the synchronous one
	 */
	zclient_sync->session_id = 1;
	zclient_sync->privs = &ospfd_privs;

	access_list_add_hook(ospf_filter_update);
	access_list_delete_hook(ospf_filter_update);
	policy_hold_step_set(ospf_policy_step);
}

void ospf_zebra_send_arp(const struct interface *ifp, const struct prefix *p)
{
	zclient_send_neigh_discovery_req(ospf_zclient, ifp, p);
}
