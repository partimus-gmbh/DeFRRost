// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * STATICd - vty code
 * Copyright (C) 2018 Cumulus Networks, Inc.
 *               Donald Sharp
 */
#include <zebra.h>

#include "command.h"
#include "vty.h"
#include "vrf.h"
#include "prefix.h"
#include "nexthop.h"
#include "table.h"
#include "srcdest_table.h"
#include "mpls.h"
#include "northbound.h"
#include "libfrr.h"
#include "routing_nb.h"
#include "northbound_cli.h"
#include "frrdistance.h"
#include "lib/json.h"

#include "static_vrf.h"
#include "static_vty.h"
#include "static_routes.h"
#include "static_debug.h"
#include "staticd/static_vty_clippy.c"
#include "static_nb.h"
#include "static_srv6.h"
#include "static_zebra.h"

#define STATICD_STR "Static route daemon\n"

DEFUN_NOSH (static_segment_routing, static_segment_routing_cmd,
      "segment-routing",
      "Segment Routing\n")
{
	VTY_PUSH_CONTEXT_NULL(SEGMENT_ROUTING_NODE);
	return CMD_SUCCESS;
}

DEFUN_NOSH (static_srv6, static_srv6_cmd,
      "srv6",
      "Segment Routing SRv6\n")
{
	VTY_PUSH_CONTEXT_NULL(SRV6_NODE);
	return CMD_SUCCESS;
}

DEFUN_YANG (no_static_srv6, no_static_srv6_cmd,
      "no srv6",
      NO_STR
      "Segment Routing SRv6\n")
{
	char xpath[XPATH_MAXLEN];

	snprintf(xpath, sizeof(xpath), FRR_STATIC_SRV6_INFO_KEY_XPATH, "frr-staticd:staticd",
		 "staticd", VRF_DEFAULT_NAME);

	nb_cli_enqueue_change(vty, xpath, NB_OP_DESTROY, NULL);

	return nb_cli_apply_changes(vty, "%s", xpath);
}

DEFPY_YANG_NOSH (static_srv6_sids, static_srv6_sids_cmd,
      "[no] static-sids",
	  NO_STR
      "Segment Routing SRv6 SIDs\n")
{
	char xpath[XPATH_MAXLEN];

	if (no) {
		snprintf(xpath, sizeof(xpath), FRR_STATIC_SRV6_STATIC_SIDS_XPATH,
			 "frr-staticd:staticd", "staticd", VRF_DEFAULT_NAME);

		nb_cli_enqueue_change(vty, xpath, NB_OP_DESTROY, NULL);

		return nb_cli_apply_changes(vty, "%s", xpath);
	}

	VTY_PUSH_CONTEXT_NULL(SRV6_SIDS_NODE);
	return CMD_SUCCESS;
}

DEFPY_YANG(srv6_sid, srv6_sid_cmd,
      "sid X:X::X:X/M locator NAME$locator_name behavior <uN | uA interface INTERFACE$interface [nexthop X:X::X:X$nh6] | uDT6 vrf VIEWVRFNAME | uDT4 vrf VIEWVRFNAME | uDT46 vrf VIEWVRFNAME>",
	  "Configure SRv6 SID\n"
      "Specify SRv6 SID\n"
	  "Locator name\n"
      "Specify Locator name\n"
      "Specify SRv6 SID behavior\n"
      "Apply the code to a uN SID\n"
      "Behavior uA\n"
      "Configure the interface\n"
      "Interface name\n"
      "Configure the nexthop\n"
      "IPv6 address of the nexthop\n"
      "Apply the code to an uDT6 SID\n"
      "Configure VRF name\n"
      "Specify VRF name\n"
      "Apply the code to an uDT4 SID\n"
      "Configure VRF name\n"
      "Specify VRF name\n"
      "Apply the code to an uDT46 SID\n"
      "Configure VRF name\n"
      "Specify VRF name\n")
{
	enum srv6_endpoint_behavior_codepoint behavior = SRV6_ENDPOINT_BEHAVIOR_RESERVED;
	int idx = 0;
	const char *vrf_name = NULL;
	char xpath_srv6[XPATH_MAXLEN];
	char xpath_sid[XPATH_MAXLEN];
	char xpath_behavior[XPATH_MAXLEN];
	char xpath_vrf_name[XPATH_MAXLEN];
	char xpath_ifname[XPATH_MAXLEN];
	char xpath_nexthop[XPATH_MAXLEN];
	char xpath_locator_name[XPATH_MAXLEN];
	char ab_xpath[XPATH_MAXLEN];

	if (argv_find(argv, argc, "uN", &idx)) {
		behavior = SRV6_ENDPOINT_BEHAVIOR_END_NEXT_CSID;
	} else if (argv_find(argv, argc, "uDT6", &idx)) {
		behavior = SRV6_ENDPOINT_BEHAVIOR_END_DT6_USID;
		vrf_name = argv[idx + 2]->arg;
	} else if (argv_find(argv, argc, "uDT4", &idx)) {
		behavior = SRV6_ENDPOINT_BEHAVIOR_END_DT4_USID;
		vrf_name = argv[idx + 2]->arg;
	} else if (argv_find(argv, argc, "uDT46", &idx)) {
		behavior = SRV6_ENDPOINT_BEHAVIOR_END_DT46_USID;
		vrf_name = argv[idx + 2]->arg;
	} else if (argv_find(argv, argc, "uA", &idx)) {
		behavior = SRV6_ENDPOINT_BEHAVIOR_END_X_NEXT_CSID;
	}

	snprintf(xpath_srv6, sizeof(xpath_srv6), FRR_STATIC_SRV6_INFO_KEY_XPATH,
		 "frr-staticd:staticd", "staticd", VRF_DEFAULT_NAME);

	snprintf(xpath_sid, sizeof(xpath_sid), FRR_STATIC_SRV6_SID_KEY_XPATH, "frr-staticd:staticd",
		 "staticd", VRF_DEFAULT_NAME, sid_str);

	strlcpy(xpath_behavior, xpath_sid, sizeof(xpath_behavior));
	strlcat(xpath_behavior, FRR_STATIC_SRV6_SID_BEHAVIOR_XPATH, sizeof(xpath_behavior));

	nb_cli_enqueue_change(vty, xpath_sid, NB_OP_CREATE, sid_str);

	nb_cli_enqueue_change(vty, xpath_behavior, NB_OP_MODIFY,
			      srv6_endpoint_behavior_codepoint2str(behavior));

	if (vrf_name) {
		strlcpy(xpath_vrf_name, xpath_sid, sizeof(xpath_vrf_name));
		strlcat(xpath_vrf_name, FRR_STATIC_SRV6_SID_VRF_NAME_XPATH, sizeof(xpath_vrf_name));

		nb_cli_enqueue_change(vty, xpath_vrf_name, NB_OP_MODIFY, vrf_name);
	}

	if (interface) {
		snprintf(ab_xpath, sizeof(ab_xpath), FRR_STATIC_SRV6_SID_INTERFACE_XPATH, 0);
		strlcpy(xpath_ifname, xpath_sid, sizeof(xpath_ifname));
		strlcat(xpath_ifname, ab_xpath, sizeof(xpath_ifname));

		nb_cli_enqueue_change(vty, xpath_ifname, NB_OP_MODIFY, interface);
	}

	if (nh6_str) {
		snprintf(ab_xpath, sizeof(ab_xpath), FRR_STATIC_SRV6_SID_NEXTHOP_XPATH, 0);
		strlcpy(xpath_nexthop, xpath_sid, sizeof(xpath_nexthop));
		strlcat(xpath_nexthop, ab_xpath, sizeof(xpath_nexthop));

		nb_cli_enqueue_change(vty, xpath_nexthop, NB_OP_MODIFY, nh6_str);
	}

	strlcpy(xpath_locator_name, xpath_sid, sizeof(xpath_locator_name));
	strlcat(xpath_locator_name, FRR_STATIC_SRV6_SID_LOCATOR_NAME_XPATH,
		sizeof(xpath_locator_name));

	nb_cli_enqueue_change(vty, xpath_locator_name, NB_OP_MODIFY, locator_name);

	return nb_cli_apply_changes(vty, "%s", xpath_sid);
}

DEFPY_YANG(no_srv6_sid, no_srv6_sid_cmd,
      "no sid X:X::X:X/M [locator NAME$locator_name] [behavior <uN | uA interface INTERFACE$interface [nexthop X:X::X:X$nh6] | uDT6 vrf VIEWVRFNAME | uDT4 vrf VIEWVRFNAME | uDT46 vrf VIEWVRFNAME>]",
      NO_STR
	  "Configure SRv6 SID\n"
      "Specify SRv6 SID\n"
	  "Locator name\n"
      "Specify Locator name\n"
      "Specify SRv6 SID behavior\n"
      "Apply the code to a uN SID\n"
      "Behavior uA\n"
      "Configure the interface\n"
      "Interface name\n"
      "Configure the nexthop\n"
      "IPv6 address of the nexthop\n"
      "Apply the code to an uDT6 SID\n"
      "Configure VRF name\n"
      "Specify VRF name\n"
      "Apply the code to an uDT4 SID\n"
      "Configure VRF name\n"
      "Specify VRF name\n"
      "Apply the code to an uDT46 SID\n"
      "Configure VRF name\n"
      "Specify VRF name\n")
{
	char xpath[XPATH_MAXLEN + 37];

	snprintf(xpath, sizeof(xpath), FRR_STATIC_SRV6_SID_KEY_XPATH, "frr-staticd:staticd",
		 "staticd", VRF_DEFAULT_NAME, sid_str);

	nb_cli_enqueue_change(vty, xpath, NB_OP_DESTROY, NULL);

	return nb_cli_apply_changes(vty, NULL);
}

#ifdef INCLUDE_MGMTD_CMDDEFS_ONLY

static struct cmd_node sr_node = {
	.name = "sr",
	.node = SEGMENT_ROUTING_NODE,
	.parent_node = CONFIG_NODE,
	.prompt = "%s(config-sr)# ",
};

static struct cmd_node srv6_node = {
	.name = "srv6",
	.node = SRV6_NODE,
	.parent_node = SEGMENT_ROUTING_NODE,
	.prompt = "%s(config-srv6)# ",
};

static struct cmd_node srv6_sids_node = {
	.name = "srv6-sids",
	.node = SRV6_SIDS_NODE,
	.parent_node = SRV6_NODE,
	.prompt = "%s(config-srv6-sids)# ",
};

static void static_cli_show(struct vty *vty, const struct lyd_node *dnode,
			    bool show_defaults)
{
	const char *vrf;

	vrf = yang_dnode_get_string(dnode, "../vrf");
	if (strcmp(vrf, VRF_DEFAULT_NAME))
		vty_out(vty, "vrf %s\n", vrf);
}

static void static_cli_show_end(struct vty *vty, const struct lyd_node *dnode)
{
	const char *vrf;

	vrf = yang_dnode_get_string(dnode, "../vrf");
	if (strcmp(vrf, VRF_DEFAULT_NAME))
		vty_out(vty, "exit-vrf\n");
}

static void static_segment_routing_cli_show(struct vty *vty, const struct lyd_node *dnode,
					    bool show_defaults)
{
	vty_out(vty, "segment-routing\n");
}

static void static_segment_routing_cli_show_end(struct vty *vty, const struct lyd_node *dnode)
{
	vty_out(vty, "exit\n");
	vty_out(vty, "!\n");
}

static void static_srv6_cli_show(struct vty *vty, const struct lyd_node *dnode, bool show_defaults)
{
	vty_out(vty, " srv6\n");
}

static void static_srv6_cli_show_end(struct vty *vty, const struct lyd_node *dnode)
{
	vty_out(vty, " exit\n");
	vty_out(vty, " !\n");
}

static void static_sids_cli_show(struct vty *vty, const struct lyd_node *dnode, bool show_defaults)
{
	vty_out(vty, "  static-sids\n");
}

static void static_sids_cli_show_end(struct vty *vty, const struct lyd_node *dnode)
{
	vty_out(vty, "  exit\n");
	vty_out(vty, "  !\n");
}

static void srv6_sid_cli_show(struct vty *vty, const struct lyd_node *sid, bool show_defaults)
{
	enum srv6_endpoint_behavior_codepoint srv6_behavior;
	struct prefix_ipv6 sid_value;
	struct ipaddr nexthop;

	yang_dnode_get_ipv6p(&sid_value, sid, "sid");

	vty_out(vty, "   sid %pFX", &sid_value);
	vty_out(vty, " locator %s", yang_dnode_get_string(sid, "locator-name"));

	srv6_behavior = yang_dnode_get_enum(sid, "behavior");
	switch (srv6_behavior) {
	case SRV6_ENDPOINT_BEHAVIOR_END:
		vty_out(vty, " behavior End");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_END_PSP:
		vty_out(vty, " behavior End PSP");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_END_PSP_USD:
		vty_out(vty, " behavior End PSP/USD");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_END_X:
		vty_out(vty, " behavior End.X");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_END_X_PSP:
		vty_out(vty, " behavior End.X PSP");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_END_B6_ENCAPS:
		vty_out(vty, " behavior End.B6.Encaps");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_END_X_PSP_USD:
		vty_out(vty, " behavior End.X PSP/USD");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_END_DT6:
		vty_out(vty, " behavior End.DT6");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_END_DT4:
		vty_out(vty, " behavior End.DT4");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_END_DT46:
		vty_out(vty, " behavior End.DT46");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_END_DX2:
		vty_out(vty, " behavior End.DX2");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_END_DX2V:
		vty_out(vty, " behavior End.DX2V");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_END_DT2U:
		vty_out(vty, " behavior End.DT2U");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_END_DT2M:
		vty_out(vty, " behavior End.DT2M");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_END_B6_ENCAPS_RED:
		vty_out(vty, " behavior End.B6.Encaps.Red");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_END_NEXT_CSID:
		vty_out(vty, " behavior uN");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_END_NEXT_CSID_PSP:
		vty_out(vty, " behavior uN PSP");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_END_NEXT_CSID_PSP_USD:
		vty_out(vty, " behavior uN PSP/USD");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_END_X_NEXT_CSID:
		vty_out(vty, " behavior uA");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_END_X_NEXT_CSID_PSP:
		vty_out(vty, " behavior uA PSP");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_END_X_NEXT_CSID_PSP_USD:
		vty_out(vty, " behavior uA PSP/USD");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_END_DT6_USID:
		vty_out(vty, " behavior uDT6");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_END_DT4_USID:
		vty_out(vty, " behavior uDT4");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_END_DT46_USID:
		vty_out(vty, " behavior uDT46");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_UDX2:
		vty_out(vty, " behavior uDX2");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_UDX2V:
		vty_out(vty, " behavior uDX2V");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_UDT2U:
		vty_out(vty, " behavior uDT2U");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_UDT2M:
		vty_out(vty, " behavior uDT2M");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_END_B6_ENCAPS_NEXT_CSID:
		vty_out(vty, " behavior uB6.Encaps");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_END_B6_ENCAPS_RED_NEXT_CSID:
		vty_out(vty, " behavior uB6.Encaps.Red");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_RESERVED:
	case SRV6_ENDPOINT_BEHAVIOR_OPAQUE:
		vty_out(vty, " behavior unknown");
		break;
	}

	if (yang_dnode_exists(sid, "vrf-name"))
		vty_out(vty, " vrf %s", yang_dnode_get_string(sid, "vrf-name"));

	if (yang_dnode_exists(sid, "paths[path-index=0]/interface")) {
		vty_out(vty, " interface %s",
			yang_dnode_get_string(sid, "paths[path-index=0]/interface"));

		if (yang_dnode_exists(sid, "paths[path-index=0]/next-hop")) {
			yang_dnode_get_ip(&nexthop, sid, "paths[path-index=0]/next-hop");
			vty_out(vty, " nexthop %pI6", &nexthop.ipaddr_v6);
		}
	}

	vty_out(vty, "\n");
}

static void static_srv6_sid_cli_show(struct vty *vty, const struct lyd_node *dnode,
				     bool show_defaults)
{
	srv6_sid_cli_show(vty, dnode, show_defaults);
}

const struct frr_yang_module_info frr_staticd_cli_info = {
	.name = "frr-staticd",
	.ignore_cfg_cbs = true,
	.nodes = {
		{
			.xpath = "/frr-routing:routing/control-plane-protocols/control-plane-protocol/frr-staticd:staticd",
			.cbs = {
				.cli_show = static_cli_show,
				.cli_show_end = static_cli_show_end,
			}
		},
		{
			.xpath = "/frr-routing:routing/control-plane-protocols/control-plane-protocol/frr-staticd:staticd/segment-routing",
			.cbs = {
				.cli_show = static_segment_routing_cli_show,
				.cli_show_end = static_segment_routing_cli_show_end,
			}
		},
		{
			.xpath = "/frr-routing:routing/control-plane-protocols/control-plane-protocol/frr-staticd:staticd/segment-routing/srv6",
			.cbs = {
				.cli_show = static_srv6_cli_show,
				.cli_show_end = static_srv6_cli_show_end,
			}
		},
		{
			.xpath = "/frr-routing:routing/control-plane-protocols/control-plane-protocol/frr-staticd:staticd/segment-routing/srv6/static-sids",
			.cbs = {
				.cli_show = static_sids_cli_show,
				.cli_show_end = static_sids_cli_show_end,
			}
		},
		{
			.xpath = "/frr-routing:routing/control-plane-protocols/control-plane-protocol/frr-staticd:staticd/segment-routing/srv6/static-sids/sid",
			.cbs = {
				.cli_show = static_srv6_sid_cli_show,
			}
		},
		{
			.xpath = NULL,
		},
	}
};

#else /* ifdef INCLUDE_MGMTD_CMDDEFS_ONLY */

DEFPY_YANG(debug_staticd, debug_staticd_cmd,
	   "[no] debug static [{events$events|route$route|bfd$bfd|srv6$srv6}]",
	   NO_STR DEBUG_STR STATICD_STR
	   "Debug events\n"
	   "Debug route\n"
	   "Debug bfd\n"
	   "Debug srv6\n")
{
	/* If no specific category, change all */
	if (strmatch(argv[argc - 1]->text, "static"))
		static_debug_set(vty->node, !no, true, true, true, true);
	else
		static_debug_set(vty->node, !no, !!events, !!route, !!bfd, !!srv6);

	return CMD_SUCCESS;
}

DEFPY(staticd_show_bfd_routes, staticd_show_bfd_routes_cmd,
      "show bfd static route [json]$isjson",
      SHOW_STR
      BFD_INTEGRATION_STR
      STATICD_STR
      ROUTE_STR
      JSON_STR)
{
	static_bfd_show(vty, !!isjson);
	return CMD_SUCCESS;
}

DEFUN_NOSH (show_debugging_static,
	    show_debugging_static_cmd,
	    "show debugging [static]",
	    SHOW_STR
	    DEBUG_STR
	    "Static Information\n")
{
	vty_out(vty, "StaticD debugging status:\n");

	cmd_show_lib_debugs(vty);

	return CMD_SUCCESS;
}

static const char *static_nh_state_str(enum static_install_states state)
{
	switch (state) {
	case STATIC_START:
		return "pending";
	case STATIC_SENT_TO_ZEBRA:
		return "sent-to-zebra";
	case STATIC_INSTALLED:
		return "installed";
	case STATIC_NOT_INSTALLED:
		return "not-installed";
	}
	return "unknown";
}

static const char *static_nh_type_str(enum static_nh_type type)
{
	switch (type) {
	case STATIC_IFNAME:
		return "interface";
	case STATIC_IPV4_GATEWAY:
		return "ipv4-gateway";
	case STATIC_IPV4_GATEWAY_IFNAME:
		return "ipv4-gateway-ifname";
	case STATIC_IPV6_GATEWAY:
		return "ipv6-gateway";
	case STATIC_IPV6_GATEWAY_IFNAME:
		return "ipv6-gateway-ifname";
	case STATIC_BLACKHOLE:
		return "blackhole";
	}
	return "unknown";
}

static const char *static_bh_type_str(enum static_blackhole_type bh_type)
{
	switch (bh_type) {
	case STATIC_BLACKHOLE_DROP:
		return "drop";
	case STATIC_BLACKHOLE_NULL:
		return "null0";
	case STATIC_BLACKHOLE_REJECT:
		return "reject";
	}
	return "unknown";
}

/*
 * Determine whether a specific nexthop is "active", i.e. whether it
 * would actually be included when sending the route to zebra.
 * This mirrors the skip-logic in static_zebra_route_add().
 *
 * Note: route_notify_owner sets nh->state on ALL nexthops in a path
 * (via static_nht_mark_state), so an inactive/skipped nexthop can
 * still show STATIC_INSTALLED if other nexthops in the same path
 * were successfully installed.
 */
static bool static_nexthop_is_active(const struct static_nexthop *nh)
{
	if (nh->nh_vrf_id == VRF_UNKNOWN)
		return false;

	if (nh->path_down)
		return false;

	switch (nh->type) {
	case STATIC_IFNAME:
		if (nh->ifindex == IFINDEX_INTERNAL)
			return false;
		break;
	case STATIC_IPV4_GATEWAY:
	case STATIC_IPV6_GATEWAY:
		if (!static_nexthop_nht_routes(nh))
			return false;
		break;
	case STATIC_IPV4_GATEWAY_IFNAME:
	case STATIC_IPV6_GATEWAY_IFNAME:
		if (nh->ifindex == IFINDEX_INTERNAL)
			return false;
		break;
	case STATIC_BLACKHOLE:
		break;
	}

	return true;
}

/*
 * Determine the reason why a nexthop is not active / not installed.
 * Returns a human-readable string describing why the nexthop
 * cannot be used.
 */
static const char *static_nh_reason_inactive(const struct static_nexthop *nh)
{
	struct interface *ifp;

	if (static_nexthop_is_active(nh))
		return NULL;

	/* Check for unknown VRF */
	if (nh->nh_vrf_id == VRF_UNKNOWN)
		return "nexthop vrf is not active/known";

	/* BFD path down */
	if (nh->path_down)
		return "BFD session is down";

	/* Check nexthop validity for gateway types */
	switch (nh->type) {
	case STATIC_IPV4_GATEWAY:
	case STATIC_IPV6_GATEWAY:
		if (!nh->nh_registered)
			return "nexthop not yet registered with zebra";
		if (!static_nexthop_nht_routes(nh))
			return "nexthop is not reachable (no route to nexthop)";
		break;
	case STATIC_IPV4_GATEWAY_IFNAME:
	case STATIC_IPV6_GATEWAY_IFNAME:
		if (nh->ifindex == IFINDEX_INTERNAL) {
			ifp = if_lookup_by_name(nh->ifname, nh->nh_vrf_id);
			if (!ifp)
				return "interface does not exist in specified vrf";
			return "interface is not active";
		}
		break;
	case STATIC_IFNAME:
		if (nh->ifindex == IFINDEX_INTERNAL) {
			ifp = if_lookup_by_name(nh->ifname, nh->nh_vrf_id);
			if (!ifp)
				return "interface does not exist in specified vrf";
			return "interface is not active";
		}
		break;
	case STATIC_BLACKHOLE:
		break;
	}

	/*
	 * If the route-level state is NOT_INSTALLED, zebra rejected the
	 * whole route (e.g. a lower-distance route from another protocol).
	 */
	if (nh->state == STATIC_NOT_INSTALLED)
		return "rejected by zebra (e.g. another route with lower distance exists)";

	if (nh->state == STATIC_START)
		return "waiting for initial processing";

	if (nh->state == STATIC_SENT_TO_ZEBRA)
		return "awaiting response from zebra";

	return "unknown";
}

static void static_show_nh(struct vty *vty, const struct static_nexthop *nh, const char *vrf_name,
			   struct json_object *jo_nh)
{
	const char *reason;
	bool active = static_nexthop_is_active(nh);

	if (jo_nh) {
		json_object_string_add(jo_nh, "type", static_nh_type_str(nh->type));
		json_object_boolean_add(jo_nh, "active", active);
		json_object_string_add(jo_nh, "routeState", static_nh_state_str(nh->state));
		json_object_string_add(jo_nh, "nexthopVrf", nh->nh_vrfname);
		json_object_int_add(jo_nh, "nexthopVrfId", nh->nh_vrf_id);
	} else {
		vty_out(vty, "        nexthop");
	}

	switch (nh->type) {
	case STATIC_IPV4_GATEWAY:
		if (jo_nh) {
			json_object_string_addf(jo_nh, "gateway", "%pI4", &nh->addr.ipv4);
			json_object_boolean_add(jo_nh, "nhRegistered", nh->nh_registered);
			json_object_boolean_add(jo_nh, "nhValid", static_nexthop_nht_routes(nh));
		} else {
			vty_out(vty, " via %pI4", &nh->addr.ipv4);
		}
		break;
	case STATIC_IPV6_GATEWAY:
		if (jo_nh) {
			json_object_string_addf(jo_nh, "gateway", "%pI6", &nh->addr.ipv6);
			json_object_boolean_add(jo_nh, "nhRegistered", nh->nh_registered);
			json_object_boolean_add(jo_nh, "nhValid", static_nexthop_nht_routes(nh));
		} else {
			vty_out(vty, " via %pI6", &nh->addr.ipv6);
		}
		break;
	case STATIC_IPV4_GATEWAY_IFNAME:
		if (jo_nh) {
			json_object_string_addf(jo_nh, "gateway", "%pI4", &nh->addr.ipv4);
			json_object_string_add(jo_nh, "interface", nh->ifname);
			json_object_int_add(jo_nh, "interfaceIndex", nh->ifindex);
			json_object_boolean_add(jo_nh, "nhRegistered", nh->nh_registered);
			json_object_boolean_add(jo_nh, "nhValid", static_nexthop_nht_routes(nh));
			json_object_boolean_add(jo_nh, "onlink", nh->onlink);
		} else {
			vty_out(vty, " via %pI4 dev %s", &nh->addr.ipv4, nh->ifname);
		}
		break;
	case STATIC_IPV6_GATEWAY_IFNAME:
		if (jo_nh) {
			json_object_string_addf(jo_nh, "gateway", "%pI6", &nh->addr.ipv6);
			json_object_string_add(jo_nh, "interface", nh->ifname);
			json_object_int_add(jo_nh, "interfaceIndex", nh->ifindex);
			json_object_boolean_add(jo_nh, "nhRegistered", nh->nh_registered);
			json_object_boolean_add(jo_nh, "nhValid", static_nexthop_nht_routes(nh));
			json_object_boolean_add(jo_nh, "onlink", nh->onlink);
		} else {
			vty_out(vty, " via %pI6 dev %s", &nh->addr.ipv6, nh->ifname);
		}
		break;
	case STATIC_IFNAME:
		if (jo_nh) {
			json_object_string_add(jo_nh, "interface", nh->ifname);
			json_object_int_add(jo_nh, "interfaceIndex", nh->ifindex);
		} else {
			vty_out(vty, " dev %s", nh->ifname);
		}
		break;
	case STATIC_BLACKHOLE:
		if (jo_nh)
			json_object_string_add(jo_nh, "blackholeType",
					       static_bh_type_str(nh->bh_type));
		else
			vty_out(vty, " %s", static_bh_type_str(nh->bh_type));
		break;
	}

	if (jo_nh) {
		if (nh->color)
			json_object_int_add(jo_nh, "color", nh->color);
		if (nh->weight)
			json_object_int_add(jo_nh, "weight", nh->weight);
		if (nh->snh_label.num_labels) {
			struct json_object *jo_labels = json_object_new_array();

			for (uint8_t i = 0; i < nh->snh_label.num_labels; i++)
				json_object_array_add(jo_labels,
						      json_object_new_int(nh->snh_label.label[i]));
			json_object_object_add(jo_nh, "labels", jo_labels);
		}

		json_object_boolean_add(jo_nh, "bfdMonitored", nh->bsp != NULL);
		if (nh->bsp)
			json_object_boolean_add(jo_nh, "bfdPathDown", nh->path_down);
	} else {
		if (strcmp(nh->nh_vrfname, vrf_name))
			vty_out(vty, " nexthop-vrf %s", nh->nh_vrfname);

		if (nh->onlink)
			vty_out(vty, " onlink");

		if (nh->color)
			vty_out(vty, " color %" PRIu32, nh->color);

		if (nh->weight)
			vty_out(vty, " weight %u", nh->weight);

		if (nh->snh_label.num_labels) {
			vty_out(vty, " label");
			for (uint8_t i = 0; i < nh->snh_label.num_labels; i++)
				vty_out(vty, "%s%u", i ? "/" : " ", nh->snh_label.label[i]);
		}

		if (nh->bsp)
			vty_out(vty, " (bfd %s)", nh->path_down ? "down" : "up");

		vty_out(vty, "\n");

		/* Show active/inactive and detailed status */
		vty_out(vty, "          %s", active ? "active" : "inactive");

		switch (nh->type) {
		case STATIC_IPV4_GATEWAY:
		case STATIC_IPV6_GATEWAY:
		case STATIC_IPV4_GATEWAY_IFNAME:
		case STATIC_IPV6_GATEWAY_IFNAME:
			vty_out(vty, ", nh-registered: %s, nh-valid: %s",
				nh->nh_registered ? "yes" : "no",
				static_nexthop_nht_routes(nh) ? "yes" : "no");
			break;
		case STATIC_IFNAME:
			vty_out(vty, ", ifindex: %u", nh->ifindex);
			break;
		case STATIC_BLACKHOLE:
			break;
		}

		if (nh->nh_vrf_id == VRF_UNKNOWN)
			vty_out(vty, ", nh-vrf: UNKNOWN");

		vty_out(vty, "\n");
	}

	/* Show reason if nexthop is not active */
	if (!active) {
		reason = static_nh_reason_inactive(nh);
		if (reason) {
			if (jo_nh)
				json_object_string_add(jo_nh, "reasonInactive", reason);
			else
				vty_out(vty, "          inactive reason: %s\n", reason);
		}
	}
}

static void static_show_route_table(struct vty *vty, struct route_table *stable,
				    const char *vrf_name, const char *afi_str,
				    const char *safi_str, struct json_object *jo_routes)
{
	struct route_node *rn;
	struct static_route_info *si;
	struct static_path *pn;
	struct static_nexthop *nh;
	const struct prefix *dst_p, *src_p;
	bool header_shown = false;

	for (rn = route_top(stable); rn; rn = srcdest_route_next(rn)) {
		si = static_route_info_from_rnode(rn);
		if (!si)
			continue;

		srcdest_rnode_prefixes(rn, &dst_p, &src_p);

		if (jo_routes) {
			struct json_object *jo_route = json_object_new_object();

			json_object_string_addf(jo_route, "prefix", "%pFX", dst_p);
			if (src_p && src_p->prefixlen)
				json_object_string_addf(jo_route, "sourcePrefix", "%pFX", src_p);
			json_object_string_add(jo_route, "vrf", vrf_name);
			json_object_string_add(jo_route, "afi", afi_str);
			json_object_string_add(jo_route, "safi", safi_str);

			struct json_object *jo_paths = json_object_new_array();

			frr_each (static_path_list, &si->path_list, pn) {
				struct json_object *jo_path = json_object_new_object();

				json_object_int_add(jo_path, "distance", pn->distance);
				json_object_int_add(jo_path, "tag", static_path_tag(pn));
				json_object_int_add(jo_path, "tableId", pn->table_id);

				struct json_object *jo_nhs = json_object_new_array();

				frr_each (static_nexthop_list, &pn->nexthop_list, nh) {
					struct json_object *jo_nh = json_object_new_object();

					static_show_nh(vty, nh, vrf_name, jo_nh);
					json_object_array_add(jo_nhs, jo_nh);
				}
				json_object_object_add(jo_path, "nexthops", jo_nhs);
				json_object_array_add(jo_paths, jo_path);
			}
			json_object_object_add(jo_route, "paths", jo_paths);
			json_object_array_add(jo_routes, jo_route);
		} else {
			if (!header_shown) {
				vty_out(vty, "  %s:\n", afi_str);
				header_shown = true;
			}

			if (src_p && src_p->prefixlen)
				vty_out(vty, "    %pFX (from %pFX)\n", dst_p, src_p);
			else
				vty_out(vty, "    %pFX\n", dst_p);

			frr_each (static_path_list, &si->path_list, pn) {
				vty_out(vty, "      distance %u, tag %" PRIu32, pn->distance,
					static_path_tag(pn));
				if (pn->table_id)
					vty_out(vty, ", table %" PRIu32, pn->table_id);
				vty_out(vty, "\n");

				frr_each (static_nexthop_list, &pn->nexthop_list, nh)
					static_show_nh(vty, nh, vrf_name, NULL);
			}
		}
	}
}

static void static_show_routes_vrf(struct vty *vty, struct static_vrf *svrf, bool json,
				   struct json_object *jo)
{
	struct route_table *stable;
	const char *vrf_name;

	vrf_name = svrf->vrf ? svrf->vrf->name : "unknown";

	if (json) {
		struct json_object *jo_vrf = json_object_new_object();
		struct json_object *jo_routes = json_object_new_array();

		stable = static_vrf_static_table(AFI_IP, SAFI_UNICAST, svrf);
		if (stable)
			static_show_route_table(vty, stable, vrf_name, "ipv4", "unicast",
						jo_routes);

		stable = static_vrf_static_table(AFI_IP, SAFI_MULTICAST, svrf);
		if (stable)
			static_show_route_table(vty, stable, vrf_name, "ipv4", "multicast",
						jo_routes);

		stable = static_vrf_static_table(AFI_IP6, SAFI_UNICAST, svrf);
		if (stable)
			static_show_route_table(vty, stable, vrf_name, "ipv6", "unicast",
						jo_routes);

		stable = static_vrf_static_table(AFI_IP6, SAFI_MULTICAST, svrf);
		if (stable)
			static_show_route_table(vty, stable, vrf_name, "ipv6", "multicast",
						jo_routes);

		json_object_object_add(jo_vrf, "routes", jo_routes);
		json_object_object_add(jo, vrf_name, jo_vrf);
	} else {
		vty_out(vty, "VRF %s:\n", vrf_name);

		stable = static_vrf_static_table(AFI_IP, SAFI_UNICAST, svrf);
		if (stable)
			static_show_route_table(vty, stable, vrf_name, "IPv4 Unicast", NULL, NULL);

		stable = static_vrf_static_table(AFI_IP, SAFI_MULTICAST, svrf);
		if (stable)
			static_show_route_table(vty, stable, vrf_name, "IPv4 Multicast", NULL,
						NULL);

		stable = static_vrf_static_table(AFI_IP6, SAFI_UNICAST, svrf);
		if (stable)
			static_show_route_table(vty, stable, vrf_name, "IPv6 Unicast", NULL, NULL);

		stable = static_vrf_static_table(AFI_IP6, SAFI_MULTICAST, svrf);
		if (stable)
			static_show_route_table(vty, stable, vrf_name, "IPv6 Multicast", NULL,
						NULL);

		vty_out(vty, "\n");
	}
}

DEFPY(show_static_routes, show_static_routes_cmd,
      "show static routes [vrf NAME$vrf_name] [json]$isjson",
      SHOW_STR
      STATICD_STR
      "Configured static routes\n"
      VRF_CMD_HELP_STR
      JSON_STR)
{
	struct static_vrf *svrf;
	bool json = !!isjson;
	struct json_object *jo = NULL;

	if (json)
		jo = json_object_new_object();

	if (vrf_name) {
		bool found = false;

		RB_FOREACH (svrf, svrf_name_head, &svrfs) {
			if (svrf->vrf && strmatch(svrf->vrf->name, vrf_name)) {
				static_show_routes_vrf(vty, svrf, json, jo);
				found = true;
				break;
			}
		}
		if (!found) {
			if (json) {
				vty_out(vty, "%s\n",
					json_object_to_json_string_ext(jo,
								       JSON_C_TO_STRING_PRETTY));
				json_object_free(jo);
			} else {
				vty_out(vty, "%% VRF %s not found\n", vrf_name);
			}
			return CMD_WARNING;
		}
	} else {
		RB_FOREACH (svrf, svrf_name_head, &svrfs)
			static_show_routes_vrf(vty, svrf, json, jo);
	}

	if (json) {
		vty_out(vty, "%s\n", json_object_to_json_string_ext(jo, JSON_C_TO_STRING_PRETTY));
		json_object_free(jo);
	}

	return CMD_SUCCESS;
}

#endif /* ifndef INCLUDE_MGMTD_CMDDEFS_ONLY */

void static_vty_init(void)
{
#ifndef INCLUDE_MGMTD_CMDDEFS_ONLY
	install_element(ENABLE_NODE, &debug_staticd_cmd);
	install_element(CONFIG_NODE, &debug_staticd_cmd);
	install_element(ENABLE_NODE, &show_debugging_static_cmd);
	install_element(ENABLE_NODE, &staticd_show_bfd_routes_cmd);
	install_element(VIEW_NODE, &show_static_routes_cmd);
#else /* else INCLUDE_MGMTD_CMDDEFS_ONLY */
	install_node(&sr_node);
	install_node(&srv6_node);
	install_node(&srv6_sids_node);
	install_default(SEGMENT_ROUTING_NODE);
	install_default(SRV6_NODE);
	install_default(SRV6_SIDS_NODE);

	install_element(CONFIG_NODE, &static_segment_routing_cmd);
	install_element(SEGMENT_ROUTING_NODE, &static_srv6_cmd);
	install_element(SEGMENT_ROUTING_NODE, &no_static_srv6_cmd);
	install_element(SRV6_NODE, &static_srv6_sids_cmd);
	install_element(SRV6_SIDS_NODE, &srv6_sid_cmd);
	install_element(SRV6_SIDS_NODE, &no_srv6_sid_cmd);

#endif /* ifndef INCLUDE_MGMTD_CMDDEFS_ONLY */
}
