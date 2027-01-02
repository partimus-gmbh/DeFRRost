// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (C) 2018        Vmware
 *                           Vishal Dhingra
 */
#include <zebra.h>

#include "northbound.h"
#include "libfrr.h"
#include "log.h"
#include "lib_errors.h"
#include "prefix.h"
#include "table.h"
#include "vrf.h"
#include "nexthop.h"
#include "srcdest_table.h"

#include "static_vrf.h"
#include "static_routes.h"
#include "static_nb.h"
#include "static_zebra.h"

#include "static_srv6.h"
#include "static_debug.h"

int routing_control_plane_protocols_name_validate(
	struct nb_cb_create_args *args)
{
	const char *name;

	name = yang_dnode_get_string(args->dnode, "name");
	if (!strmatch(name, "staticd")) {
		snprintf(args->errmsg, args->errmsg_len,
			"static routing supports only one instance with name staticd");
		return NB_ERR_VALIDATION;
	}
	return NB_OK;
}

/*
 * Withdraw the SID from zebra before a part of it changes: the apply_finish
 * of the SID requests it again with what the SID then holds.
 */
static void static_srv6_sid_withdraw(struct static_srv6_sid *sid)
{
	if (CHECK_FLAG(sid->flags, STATIC_FLAG_SRV6_SID_VALID)) {
		static_zebra_release_srv6_sid(sid);
		UNSET_FLAG(sid->flags, STATIC_FLAG_SRV6_SID_VALID);
	}
	if (CHECK_FLAG(sid->flags, STATIC_FLAG_SRV6_SID_SENT_TO_ZEBRA))
		static_zebra_srv6_sid_uninstall(sid);
}

#define SID_PART_BEHAVIOR 0x01
#define SID_PART_LOCATOR  0x02
#define SID_PART_VRF	  0x04
#define SID_PART_IFNAME	  0x08
#define SID_PART_NEXTHOP  0x10

/*
 * A part of the SID is deleted: the SID is withdrawn and the part gets the
 * value of a SID created without it, so the SID's apply_finish requests it
 * as such a SID (one that needs the part is then not requested).
 */
static int static_srv6_sid_part_destroy(struct nb_cb_destroy_args *args, unsigned int parts)
{
	struct static_srv6_sid *sid;

	if (args->event != NB_EV_APPLY)
		return NB_OK;

	sid = nb_running_get_entry(args->dnode, NULL, true);
	static_srv6_sid_withdraw(sid);

	if (CHECK_FLAG(parts, SID_PART_BEHAVIOR))
		sid->behavior = SRV6_ENDPOINT_BEHAVIOR_RESERVED;
	if (CHECK_FLAG(parts, SID_PART_LOCATOR)) {
		sid->locator_name[0] = '\0';
		sid->locator = NULL;
	}
	if (CHECK_FLAG(parts, SID_PART_VRF))
		sid->attributes.vrf_name[0] = '\0';
	if (CHECK_FLAG(parts, SID_PART_IFNAME))
		sid->attributes.ifname[0] = '\0';
	if (CHECK_FLAG(parts, SID_PART_NEXTHOP))
		sid->attributes.nh6 = in6addr_any;

	return NB_OK;
}

/*
 * XPath:
 * /frr-routing:routing/control-plane-protocols/control-plane-protocol
 */
int routing_control_plane_protocols_staticd_create(struct nb_cb_create_args *args)
{
	struct static_vrf *svrf;
	const char *vrf;

	vrf = yang_dnode_get_string(args->dnode, "vrf");
	svrf = static_vrf_get(vrf);
	nb_running_set_entry(args->dnode, svrf);

	return NB_OK;
}

/*
 * The SIDs of the entry are gone by now: the northbound layer
 * calls their own destroy callbacks first (lib/routing_nb.c).
 */
int routing_control_plane_protocols_staticd_destroy(
	struct nb_cb_destroy_args *args)
{
	struct static_vrf *svrf;

	svrf = nb_running_unset_entry(args->dnode);
	static_vrf_put(svrf);

	return NB_OK;
}

/*
 * XPath:
 * /frr-routing:routing/control-plane-protocols/control-plane-protocol/frr-staticd:staticd/segment-routing
 */
int routing_control_plane_protocols_control_plane_protocol_staticd_segment_routing_create(
	struct nb_cb_create_args *args)
{
	return NB_OK;
}

int routing_control_plane_protocols_control_plane_protocol_staticd_segment_routing_destroy(
	struct nb_cb_destroy_args *args)
{
	return NB_OK;
}

/*
 * XPath:
 * /frr-routing:routing/control-plane-protocols/control-plane-protocol/frr-staticd:staticd/segment-routing/srv6
 */
int routing_control_plane_protocols_control_plane_protocol_staticd_segment_routing_srv6_create(
	struct nb_cb_create_args *args)
{
	return NB_OK;
}

int routing_control_plane_protocols_control_plane_protocol_staticd_segment_routing_srv6_destroy(
	struct nb_cb_destroy_args *args)
{
	return NB_OK;
}

/*
 * XPath:
 * /frr-routing:routing/control-plane-protocols/control-plane-protocol/frr-staticd:staticd/segment-routing/srv6/static-sids
 */
int routing_control_plane_protocols_control_plane_protocol_staticd_segment_routing_srv6_local_sids_create(
	struct nb_cb_create_args *args)
{
	return NB_OK;
}

int routing_control_plane_protocols_control_plane_protocol_staticd_segment_routing_srv6_local_sids_destroy(
	struct nb_cb_destroy_args *args)
{
	return NB_OK;
}

/*
 * XPath:
 * /frr-routing:routing/control-plane-protocols/control-plane-protocol/frr-staticd:staticd/segment-routing/srv6/locators/locator/static-sids/sid
 */
int routing_control_plane_protocols_control_plane_protocol_staticd_segment_routing_srv6_local_sids_sid_create(
	struct nb_cb_create_args *args)
{
	struct static_srv6_sid *sid;
	struct prefix_ipv6 sid_value;

	if (args->event != NB_EV_APPLY)
		return NB_OK;

	yang_dnode_get_ipv6p(&sid_value, args->dnode, "sid");
	sid = static_srv6_sid_alloc(&sid_value);
	nb_running_set_entry(args->dnode, sid);
	listnode_add(srv6_sids, sid);

	return NB_OK;
}

int routing_control_plane_protocols_control_plane_protocol_staticd_segment_routing_srv6_local_sids_sid_destroy(
	struct nb_cb_destroy_args *args)
{
	struct static_srv6_sid *sid;

	if (args->event != NB_EV_APPLY)
		return NB_OK;

	sid = nb_running_unset_entry(args->dnode);
	listnode_delete(srv6_sids, sid);
	static_srv6_sid_del(sid);

	return NB_OK;
}

void routing_control_plane_protocols_control_plane_protocol_staticd_segment_routing_srv6_local_sids_sid_apply_finish(
	struct nb_cb_apply_finish_args *args)
{
	struct static_srv6_sid *sid;
	struct static_srv6_locator *locator;
	bool is_ua, has_interface, has_nexthop;

	sid = nb_running_get_entry(args->dnode, NULL, true);

	locator = static_srv6_locator_lookup(sid->locator_name);
	if (!locator) {
		DEBUGD(&static_dbg_srv6,
		       "%s: Locator %s not found, trying to get locator information from zebra",
		       __func__, sid->locator_name);
		static_zebra_srv6_manager_get_locator(sid->locator_name);
		return;
	}

	sid->locator = locator;

	/* Determine if this is a SID that requires nexthop resolution */

	/* Check if SID is uA or End.X that may require nexthop resolution */
	is_ua = (sid->behavior == SRV6_ENDPOINT_BEHAVIOR_END_X ||
		 sid->behavior == SRV6_ENDPOINT_BEHAVIOR_END_X_NEXT_CSID);

	/* Check if interface is configured */
	has_interface = (sid->attributes.ifname[0] != '\0');

	/* Check if nexthop is configured (not all zeros) */
	has_nexthop = !IN6_IS_ADDR_UNSPECIFIED(&sid->attributes.nh6);

	if (is_ua && has_interface && !has_nexthop) {
		/* This is a uA SID with interface but no explicit nexthop - enable nexthop resolution */
		if (!CHECK_FLAG(sid->flags, STATIC_FLAG_SRV6_SID_NEEDS_NH_RESOLUTION)) {
			DEBUGD(&static_dbg_srv6,
			       "%s: Enabling nexthop resolution for SID %pFX on interface %s",
			       __func__, &sid->addr, sid->attributes.ifname);

			/* Set nexthop resolution flag and register for neighbor notifications */
			SET_FLAG(sid->flags, STATIC_FLAG_SRV6_SID_NEEDS_NH_RESOLUTION);
			static_srv6_neigh_register_if_needed();
		}
	} else {
		/* This is a SID that does not require nexthop resolution - disable nexthop resolution */
		if (CHECK_FLAG(sid->flags, STATIC_FLAG_SRV6_SID_NEEDS_NH_RESOLUTION)) {
			DEBUGD(&static_dbg_srv6, "%s: Disabling nexthop resolution for SID %pFX",
			       __func__, &sid->addr);

			/*
			 * Clear the nexthop resolution flag and unregister from neighbor notifications
			 * if there are no other SIDs requiring nexthop resolution.
			 */
			UNSET_FLAG(sid->flags, STATIC_FLAG_SRV6_SID_NEEDS_NH_RESOLUTION);
			static_srv6_neigh_unregister_if_needed();
		}
	}

	static_zebra_request_srv6_sid(sid);
}

/*
 * XPath:
 * /frr-routing:routing/control-plane-protocols/control-plane-protocol/frr-staticd:staticd/segment-routing/srv6/locators/locator/static-sids/sid/behavior
 */
int routing_control_plane_protocols_control_plane_protocol_staticd_segment_routing_srv6_local_sids_sid_behavior_modify(
	struct nb_cb_modify_args *args)
{
	struct static_srv6_sid *sid;

	if (args->event != NB_EV_APPLY)
		return NB_OK;

	sid = nb_running_get_entry(args->dnode, NULL, true);

	static_srv6_sid_withdraw(sid);

	sid->behavior = yang_dnode_get_enum(args->dnode, "../behavior");

	return NB_OK;
}

int routing_control_plane_protocols_control_plane_protocol_staticd_segment_routing_srv6_local_sids_sid_behavior_destroy(
	struct nb_cb_destroy_args *args)
{
	return static_srv6_sid_part_destroy(args, SID_PART_BEHAVIOR);
}

/*
 * XPath:
 * /frr-routing:routing/control-plane-protocols/control-plane-protocol/frr-staticd:staticd/segment-routing/srv6/locators/locator/static-sids/sid/vrf-name
 */
int routing_control_plane_protocols_control_plane_protocol_staticd_segment_routing_srv6_local_sids_sid_vrf_name_modify(
	struct nb_cb_modify_args *args)
{
	struct static_srv6_sid *sid;
	const char *vrf_name;

	if (args->event != NB_EV_APPLY)
		return NB_OK;

	sid = nb_running_get_entry(args->dnode, NULL, true);

	static_srv6_sid_withdraw(sid);

	vrf_name = yang_dnode_get_string(args->dnode, "../vrf-name");
	snprintf(sid->attributes.vrf_name, sizeof(sid->attributes.vrf_name), "%s", vrf_name);

	return NB_OK;
}

int routing_control_plane_protocols_control_plane_protocol_staticd_segment_routing_srv6_local_sids_sid_vrf_name_destroy(
	struct nb_cb_destroy_args *args)
{
	return static_srv6_sid_part_destroy(args, SID_PART_VRF);
}

/*
 * XPath:
 * /frr-routing:routing/control-plane-protocols/control-plane-protocol/frr-staticd:staticd/segment-routing/srv6/locators/locator/static-sids/sid/paths
 */
int routing_control_plane_protocols_control_plane_protocol_staticd_segment_routing_srv6_local_sids_sid_paths_create(
	struct nb_cb_create_args *args)
{
	/* Actual setting is done in apply_finish */
	return NB_OK;
}

int routing_control_plane_protocols_control_plane_protocol_staticd_segment_routing_srv6_local_sids_sid_paths_destroy(
	struct nb_cb_destroy_args *args)
{
	return static_srv6_sid_part_destroy(args, SID_PART_IFNAME | SID_PART_NEXTHOP);
}

/*
 * XPath:
 * /frr-routing:routing/control-plane-protocols/control-plane-protocol/frr-staticd:staticd/segment-routing/srv6/locators/locator/static-sids/sid/paths/interface
 */
int routing_control_plane_protocols_control_plane_protocol_staticd_segment_routing_srv6_local_sids_sid_paths_interface_modify(
	struct nb_cb_modify_args *args)
{
	struct static_srv6_sid *sid;
	const char *ifname;

	if (args->event != NB_EV_APPLY)
		return NB_OK;

	sid = nb_running_get_entry(args->dnode, NULL, true);

	static_srv6_sid_withdraw(sid);

	ifname = yang_dnode_get_string(args->dnode, "../interface");
	snprintf(sid->attributes.ifname, sizeof(sid->attributes.ifname), "%s", ifname);

	return NB_OK;
}

int routing_control_plane_protocols_control_plane_protocol_staticd_segment_routing_srv6_local_sids_sid_paths_interface_destroy(
	struct nb_cb_destroy_args *args)
{
	return static_srv6_sid_part_destroy(args, SID_PART_IFNAME);
}

/*
 * XPath:
 * /frr-routing:routing/control-plane-protocols/control-plane-protocol/frr-staticd:staticd/segment-routing/srv6/locators/locator/static-sids/sid/paths/next-hop
 */
int routing_control_plane_protocols_control_plane_protocol_staticd_segment_routing_srv6_local_sids_sid_paths_next_hop_modify(
	struct nb_cb_modify_args *args)
{
	struct static_srv6_sid *sid;
	struct ipaddr nexthop;

	switch (args->event) {
	case NB_EV_VALIDATE:
		yang_dnode_get_ip(&nexthop, args->dnode, "../next-hop");
		if (!IS_IPADDR_V6(&nexthop)) {
			snprintf(args->errmsg, args->errmsg_len,
				 "%% Nexthop must be an IPv6 address");
			return NB_ERR_VALIDATION;
		}
		break;
	case NB_EV_ABORT:
	case NB_EV_PREPARE:
		break;
	case NB_EV_APPLY:
		sid = nb_running_get_entry(args->dnode, NULL, true);

		static_srv6_sid_withdraw(sid);

		yang_dnode_get_ip(&nexthop, args->dnode, "../next-hop");
		sid->attributes.nh6 = nexthop.ipaddr_v6;

		break;
	}

	return NB_OK;
}

int routing_control_plane_protocols_control_plane_protocol_staticd_segment_routing_srv6_local_sids_sid_paths_next_hop_destroy(
	struct nb_cb_destroy_args *args)
{
	return static_srv6_sid_part_destroy(args, SID_PART_NEXTHOP);
}

/*
 * XPath:
 * /frr-routing:routing/control-plane-protocols/control-plane-protocol/frr-staticd:staticd/segment-routing/srv6/locators/locator/static-sids/sid/vrf-name
 */
int routing_control_plane_protocols_control_plane_protocol_staticd_segment_routing_srv6_local_sids_sid_locator_name_modify(
	struct nb_cb_modify_args *args)
{
	struct static_srv6_sid *sid;
	const char *loc_name;

	if (args->event != NB_EV_APPLY)
		return NB_OK;

	sid = nb_running_get_entry(args->dnode, NULL, true);

	static_srv6_sid_withdraw(sid);

	loc_name = yang_dnode_get_string(args->dnode, "../locator-name");
	snprintf(sid->locator_name, sizeof(sid->locator_name), "%s", loc_name);

	return NB_OK;
}

int routing_control_plane_protocols_control_plane_protocol_staticd_segment_routing_srv6_local_sids_sid_locator_name_destroy(
	struct nb_cb_destroy_args *args)
{
	return static_srv6_sid_part_destroy(args, SID_PART_LOCATOR);
}
