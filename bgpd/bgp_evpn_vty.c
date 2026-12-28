// SPDX-License-Identifier: GPL-2.0-or-later
/* Ethernet-VPN Packet and vty Processing File
 * Copyright (C) 2017 6WIND
 *
 * This file is part of FRRouting
 */

#include <zebra.h>
#include "command.h"
#include "darr.h"
#include "prefix.h"
#include "lib/json.h"
#include "lib/printfrr.h"
#include "lib/vxlan.h"
#include "stream.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_mpath.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_vpn.h"
#include "bgpd/bgp_evpn_vty.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_immutable.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_evpn_vrf_import.h"
#include "bgpd/bgp_evpn_cfg.h"
#include "bgpd/bgp_evpn_domain.h"
#include "bgpd/bgp_evpn_domain_status.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_zebra.h"
#include "bgpd/bgp_vty.h"
#include "bgpd/bgp_errors.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_lcommunity.h"
#include "bgpd/bgp_community.h"
#include "bgpd/bgp_addpath.h"
#include "bgpd/bgp_model.h"
#include "bgpd/bgp_model_evpn.h"

#define SHOW_DISPLAY_STANDARD 0
#define SHOW_DISPLAY_TAGS 1
#define SHOW_DISPLAY_OVERLAY 2
#define VNI_STR_LEN 32

/*
 * Context for VNI hash walk - used by callbacks.
 */
struct vni_walk_ctx {
	struct bgp *bgp;
	struct vty *vty;
	struct ipaddr vtep_ip;
	json_object *json;
	int detail;
	int type;
	bool mac_table;
};

/*
 * Decode a route-target extended community into its display form.
 * Returns false if the value is not a displayable route-target.
 */
static bool evpn_format_rt(const struct ecommunity_val *rt, char *rt_buf, size_t rt_buf_size)
{
	const uint8_t *pnt;
	uint8_t type, sub_type;

	pnt = (const uint8_t *)&rt->val;
	type = *pnt++;
	sub_type = *pnt++;
	if (sub_type != ECOMMUNITY_ROUTE_TARGET)
		return false;

	switch (type) {
	case ECOMMUNITY_ENCODE_AS: {
		uint16_t as;
		uint32_t val;

		pnt = ptr_get_be16(pnt, &as);
		ptr_get_be32(pnt, &val);

		snprintfrr(rt_buf, rt_buf_size, "%u:%u", as, val);
		break;
	}

	case ECOMMUNITY_ENCODE_IP: {
		struct in_addr ip;
		uint16_t val;

		memcpy(&ip, pnt, sizeof(ip));
		pnt += sizeof(ip);
		ptr_get_be16(pnt, &val);

		snprintfrr(rt_buf, rt_buf_size, "%pI4:%u", &ip, val);
		break;
	}

	case ECOMMUNITY_ENCODE_AS4: {
		uint32_t as;
		uint16_t val;

		pnt = ptr_get_be32(pnt, &as);
		ptr_get_be16(pnt, &val);

		snprintfrr(rt_buf, rt_buf_size, "%u:%u", as, val);
		break;
	}

	default:
		return false;
	}

	return true;
}

/* Display the list of VRFs importing routes matching one route-target,
 * with the route-target already rendered into rt_buf by the caller.
 */
static void display_import_rt_vrfs(struct vty *vty, struct list *vrfs, const char *rt_buf,
				   json_object *json)
{
	struct listnode *node, *nnode;
	struct bgp *tmp_bgp_vrf = NULL;
	json_object *json_rt = NULL;
	json_object *json_vrfs = NULL;

	if (json) {
		json_rt = json_object_new_object();
		json_vrfs = json_object_new_array();
		json_object_string_add(json_rt, "rt", rt_buf);
	} else {
		vty_out(vty, "Route-target: %s", rt_buf);
		vty_out(vty, "\nList of VRFs importing routes with this route-target:\n");
	}

	for (ALL_LIST_ELEMENTS(vrfs, node, nnode, tmp_bgp_vrf)) {
		if (json)
			json_object_array_add(json_vrfs, json_object_new_string(vrf_id_to_name(
								 tmp_bgp_vrf->vrf_id)));
		else
			vty_out(vty, "  %s\n", vrf_id_to_name(tmp_bgp_vrf->vrf_id));
	}

	if (json) {
		json_object_object_add(json_rt, "vrfs", json_vrfs);
		json_object_object_add(json, rt_buf, json_rt);
	}
}

/* Display one fully-qualified VRF (L3VNI) import route-target and the VRFs
 * importing routes that match it.
 */
static void display_vrf_import_rt(struct vty *vty, struct bgp_evpn_vrf_fq_irt_node *irt,
				  json_object *json)
{
	char rt_buf[RT_ADDRSTRLEN];

	if (!evpn_format_rt(&irt->rt, rt_buf, sizeof(rt_buf)))
		return;

	display_import_rt_vrfs(vty, irt->vrfs, rt_buf, json);
}

/* Display one wildcard VRF (L3VNI) import route-target (matched on local-admin
 * only) and the VRFs importing routes that match it.
 */
static void display_vrf_wildcard_import_rt(struct vty *vty,
					   struct bgp_evpn_vrf_wildcard_irt_node *irt,
					   json_object *json)
{
	char rt_buf[RT_ADDRSTRLEN];

	bgp_evpn_format_wildcard_rt_local_admin(rt_buf, sizeof(rt_buf), irt->local_admin_nbo);

	display_import_rt_vrfs(vty, irt->vrfs, rt_buf, json);
}

/* Display the list of VNIs importing routes matching one route-target,
 * with the route-target already rendered into rt_buf by the caller.
 */
static void display_import_rt_l2vnis(struct vty *vty, struct list *evis, const char *rt_buf,
				     json_object *json)
{
	struct listnode *node, *nnode;
	struct evpn_evi *evi;
	json_object *json_rt = NULL;
	json_object *json_vnis = NULL;

	if (json) {
		json_rt = json_object_new_object();
		json_vnis = json_object_new_array();
		json_object_string_add(json_rt, "rt", rt_buf);
	} else {
		vty_out(vty, "Route-target: %s", rt_buf);
		vty_out(vty, "\nList of VNIs importing routes with this route-target:\n");
	}

	for (ALL_LIST_ELEMENTS(evis, node, nnode, evi)) {
		if (json)
			json_object_array_add(json_vnis, json_object_new_int(evi->bd->vni));
		else
			vty_out(vty, "  %u\n", evi->bd->vni);
	}

	if (json) {
		json_object_object_add(json_rt, "vnis", json_vnis);
		json_object_object_add(json, rt_buf, json_rt);
	}
}

/* Display one fully-qualified L2VNI import route-target and the VNIs importing
 * routes that match it.
 */
static void display_l2vni_import_rt(struct vty *vty, struct bgp_evpn_l2vni_fq_irt_node *irt,
				    json_object *json)
{
	char rt_buf[RT_ADDRSTRLEN];

	if (!evpn_format_rt(&irt->rt, rt_buf, sizeof(rt_buf)))
		return;

	display_import_rt_l2vnis(vty, irt->evis, rt_buf, json);
}

/* Display one wildcard L2VNI import route-target (matched on local-admin only)
 * and the VNIs importing routes that match it.
 */
static void display_l2vni_wildcard_import_rt(struct vty *vty,
					     struct bgp_evpn_l2vni_wildcard_irt_node *irt,
					     json_object *json)
{
	char rt_buf[RT_ADDRSTRLEN];

	bgp_evpn_format_wildcard_rt_local_admin(rt_buf, sizeof(rt_buf), irt->local_admin_nbo);

	display_import_rt_l2vnis(vty, irt->evis, rt_buf, json);
}

static void bgp_evpn_show_route_rd_header(struct vty *vty, const struct bgp *bgp,
					  const struct prefix_rd *prd, json_object *json,
					  char *rd_str, int len)
{
	prefix_rd2str(prd, rd_str, len, bgp->asnotation);
	if (json)
		json_object_string_add(json, "rd", rd_str);
	else
		vty_out(vty, "Route Distinguisher: %s\n", rd_str);
}

static void bgp_evpn_show_route_header(struct vty *vty, struct bgp *bgp,
				       uint64_t tbl_ver, json_object *json)
{
	char ri_header[] =
		"   Network          Next Hop            Metric LocPrf Weight Path\n";

	if (json)
		return;

	vty_out(vty,
		"BGP table version is %" PRIu64 ", local router ID is %pI4\n",
		tbl_ver, &bgp->router_id);
	vty_out(vty, BGP_SHOW_SCODE_HEADER);
	vty_out(vty, BGP_SHOW_OCODE_HEADER);
	vty_out(vty,
		"EVPN type-1 prefix: [1]:[EthTag]:[ESI]:[IPlen]:[VTEP-IP]:[Frag-id]\n");
	vty_out(vty,
		"EVPN type-2 prefix: [2]:[EthTag]:[MAClen]:[MAC]:[IPlen]:[IP]\n");
	vty_out(vty, "EVPN type-3 prefix: [3]:[EthTag]:[IPlen]:[OrigIP]\n");
	vty_out(vty, "EVPN type-4 prefix: [4]:[ESI]:[IPlen]:[OrigIP]\n");
	vty_out(vty, "EVPN type-5 prefix: [5]:[EthTag]:[IPlen]:[IP]\n\n");
	vty_out(vty, "%s", ri_header);
}

/* Display the effective import or export route-target list of an L3VNI (VRF)
 * or L2VNI in the detailed view. The wildcard list is optional (export route
 * targets are always fully qualified); wildcard route targets are displayed
 * as *:N, like they match, and come before the fully qualified ones.
 */
static void display_rt_list(struct vty *vty, json_object *json, const char *json_key,
			    const char *header,
			    struct bgp_evpn_effective_wildcard_rt_slu_head *wildcard_rtl,
			    struct bgp_evpn_effective_fq_rt_slu_head *fq_rtl)
{
	char rt_buf[RT_ADDRSTRLEN];
	struct bgp_evpn_effective_wildcard_rt *wildcard_rt;
	struct bgp_evpn_effective_fq_rt *fq_rt;
	json_object *json_rtl = NULL;

	if (json)
		json_rtl = json_object_new_array();
	else
		vty_out(vty, "  %s:\n", header);

	if (wildcard_rtl) {
		frr_each (bgp_evpn_effective_wildcard_rt_slu, wildcard_rtl, wildcard_rt) {
			bgp_evpn_format_wildcard_rt_local_admin(rt_buf, sizeof(rt_buf),
								wildcard_rt->local_admin_nbo);
			if (json)
				json_object_array_add(json_rtl, json_object_new_string(rt_buf));
			else
				vty_out(vty, "    %s\n", rt_buf);
		}
	}

	frr_each (bgp_evpn_effective_fq_rt_slu, fq_rtl, fq_rt) {
		bgp_evpn_format_fq_rt_ecom_val(rt_buf, sizeof(rt_buf), &fq_rt->ecom_val);
		if (json)
			json_object_array_add(json_rtl, json_object_new_string(rt_buf));
		else
			vty_out(vty, "    %s\n", rt_buf);
	}

	if (json)
		json_object_object_add(json, json_key, json_rtl);
}

#define NO_SOURCE_TEXT "the VXLAN device has no local address, this is the router ID"

#define RMAC_ELSEWHERE_TEXT                                                                       \
	"    also beside %pIA: a peer sends the packets for both to one of them\n"

/* The L3VNI is there, and zebra said no address for it */
static bool l3vni_has_no_source(const struct bgp *bgp_vrf)
{
	return is_l3vni_live(bgp_vrf) && ipaddr_is_zero(&bgp_vrf->evpn_info->said.source);
}

/* Why no route has the primary pair that is announced by the configuration, else NULL */
static const char *l3vni_primary_not_used(struct bgp *bgp_vrf)
{
	if (!is_l3vni_live(bgp_vrf) || !bgp_vrf->evpn_info->advertise_pip)
		return NULL;
	return bgp_evpn_primary_not_used(bgp_vrf, &bgp_vrf->originator_ip);
}

/* Emit the JSON fields common to the L3VNI (VRF) detailed view and the
 * table-row view. The evpn_info-derived fields are NULL-safe.
 */
static void evpn_l3vni_fill_json(json_object *json_vni, struct bgp *bgp_vrf)
{
	const struct ethaddr rmac = bgp_evpn_vrf_rmac(bgp_vrf);
	char buf[BGP_EVPN_PIP_REASON_LEN];
	char none[160];
	const char *reason;

	if (bgp_vrf->l3vni)
		json_object_string_addf(json_vni, "vni", "%u", bgp_vrf->l3vni);
	else
		json_object_string_add(json_vni, "vni", "N/A");
	json_object_string_add(json_vni, "type", "L3");
	json_object_string_add(json_vni, "inKernel", is_l3vni_live(bgp_vrf) ? "True" : "False");
	bgp_evpn_rd_json(json_vni, "rd", "rdNone", bgp_evpn_vrf_held_rd(bgp_vrf),
			 bgp_vrf->asnotation, bgp_evpn_vrf_rd_none(bgp_vrf, none, sizeof(none)));
	json_object_string_addf(json_vni, "originatorIp", "%pIA", &bgp_vrf->originator_ip);
	if (l3vni_has_no_source(bgp_vrf))
		json_object_string_add(json_vni, "originatorIpReason", NO_SOURCE_TEXT);
	if (bgp_vrf->evpn_info) {
		reason = l3vni_primary_not_used(bgp_vrf);
		if (reason)
			json_object_string_add(json_vni, "primaryNotUsed", reason);
		json_object_string_add(json_vni, "advertisePip",
				       bgp_vrf->evpn_info->advertise_pip ? "Enabled" : "Disabled");
		json_object_string_addf(json_vni, "sysIP", "%pIA", &bgp_vrf->evpn_info->pip_ip);
		json_object_string_addf(json_vni, "sysMac", "%pEA", &bgp_vrf->evpn_info->pip_rmac);
		/* the configured system IP, and why it is not applied while it is not */
		if (!ipaddr_is_zero(&bgp_vrf->evpn_info->pip_ip_static)) {
			json_object_string_addf(json_vni, "sysIPConfigured", "%pIA",
						&bgp_vrf->evpn_info->pip_ip_static);
			reason = bgp_evpn_pip_ip_not_applied(bgp_vrf, buf, sizeof(buf));
			if (reason)
				json_object_string_add(json_vni, "sysIPNotApplied", reason);
		}
	}
	json_object_string_addf(json_vni, "rmac", "%pEA", &rmac);
	/* why the IP-VRF originates nothing, its RD conflict */
	bgp_model_evpn_vrf_json(bgp_vrf, json_vni);
}

/* Emit the JSON fields common to the L2VNI (EVI) detailed view and the
 * table-row view.
 */
static void evpn_l2vni_fill_json(json_object *json_vni, struct evpn_bd *vpn,
				 enum asnotation_mode asnotation)
{
	const char *ipvrf, *link_reason;
	char none[160];

	json_object_string_addf(json_vni, "vni", "%u", vpn->vni);
	json_object_string_add(json_vni, "type", "L2");
	json_object_int_add(json_vni, "incarnation", vpn->incarnation);
	json_object_string_add(json_vni, "inKernel", evpn_bd_is_live(vpn) ? "True" : "False");
	json_object_boolean_add(json_vni, "waitsForImport", bgp_evpn_import_waits(vpn));
	bgp_evpn_rd_json(json_vni, "rd", "rdNone", evpn_bd_held_rd(vpn), asnotation,
			 evpn_bd_rd_none(vpn, none, sizeof(none)));
	json_object_string_addf(json_vni, "originatorIp", "%pIA", &vpn->originator_ip);
	if (evpn_bd_is_live(vpn) && bgp_model_evpn_vni_endpoint_follows(vpn->vni))
		json_object_string_add(json_vni, "originatorIpReason", NO_SOURCE_TEXT);
	/* zebra's word, there while zebra has the bridge domain */
	if (evpn_bd_is_live(vpn))
		json_object_string_add(json_vni, "svi", zapi_evpn_svi_text(vpn->svi));
	json_object_string_addf(json_vni, "mcastGroup", "%pI4", &vpn->mcast_grp);
	/* why the VNI is not live, its RD conflict */
	bgp_model_evpn_vni_json(vpn->vni, json_vni);
	/* the IP-VRF it is linked to, or why it is linked to none */
	ipvrf = bgp_model_evpn_vni_ipvrf(vpn, &link_reason);
	json_object_string_add(json_vni, "ipVrf", ipvrf);
	json_object_string_add(json_vni, "ipVrfReason", link_reason);
}

/* Display information about an L3VNI (VRF) */
static void display_l3vni(struct vty *vty, struct bgp *bgp_vrf, json_object *json)
{
	const struct ethaddr rmac = bgp_evpn_vrf_rmac(bgp_vrf);
	struct ipaddr elsewhere;
	const char *not_used;
	char rd[RD_ADDRSTRLEN + 160], none[160];
	char *soo_str = NULL;
	struct bgp *bgp_evpn = NULL;
	struct listnode *node = NULL;
	struct evpn_bd *vpn = NULL;
	const char *vni_filter = CHECK_FLAG(bgp_vrf->vrf_flags, BGP_VRF_L3VNI_PREFIX_ROUTES_ONLY)
					 ? "prefix-routes-only"
					 : "none";
	const char *rt2_receive = bgp_vrf->evpn_info && bgp_vrf->evpn_info->rt2_strip_symmetric
					  ? "strip-symmetric"
					  : "accept-symmetric";

	bgp_evpn = bgp_model_evpn_show_instance();

	if (bgp_evpn && bgp_evpn->evpn_info)
		soo_str = ecommunity_ecom2str(bgp_evpn->evpn_info->soo,
					      ECOMMUNITY_FORMAT_ROUTE_MAP, 0);

	if (json) {
		evpn_l3vni_fill_json(json, bgp_vrf);
		if (soo_str)
			json_object_string_add(json, "siteOfOrigin", soo_str);
		if (bgp_evpn_tenant_rmac_elsewhere(bgp_vrf, &elsewhere))
			json_object_string_addf(json, "rmacAlsoAt", "%pIA", &elsewhere);
		json_object_string_add(json, "vniFilter", vni_filter);
		json_object_string_add(json, "rt2Receive", rt2_receive);
	} else {
		vty_out(vty, "VNI: %d", bgp_vrf->l3vni);
		if (is_l3vni_live(bgp_vrf))
			vty_out(vty, " (known to the kernel)");
		vty_out(vty, "\n");

		vty_out(vty, "  Type: %s\n", "L3");
		vty_out(vty, "  Tenant VRF: %s\n", vrf_id_to_name(bgp_vrf->vrf_id));
		vty_out(vty, "  RD: %s\n",
			bgp_evpn_rd_text(rd, sizeof(rd), bgp_evpn_vrf_held_rd(bgp_vrf),
					 bgp_vrf->asnotation,
					 bgp_evpn_vrf_rd_none(bgp_vrf, none, sizeof(none))));
		vty_out(vty, "  Originator IP: %pIA\n", &bgp_vrf->originator_ip);
		if (l3vni_has_no_source(bgp_vrf))
			vty_out(vty, "    %s\n", NO_SOURCE_TEXT);
		if (soo_str)
			vty_out(vty, "  MAC-VRF Site-of-Origin: %s\n", soo_str);
		if (bgp_vrf->evpn_info) {
			vty_out(vty, "  Advertise-pip: %s\n",
				bgp_vrf->evpn_info->advertise_pip ? "Yes" : "No");
			vty_out(vty, "  System-IP: %pIA\n", &bgp_vrf->evpn_info->pip_ip);
			vty_out(vty, "  System-MAC: %pEA\n", &bgp_vrf->evpn_info->pip_rmac);
			not_used = l3vni_primary_not_used(bgp_vrf);
			if (not_used)
				vty_out(vty, "    no route has the two: %s\n", not_used);
		}
		vty_out(vty, "  Router-MAC: %pEA\n", &rmac);
		if (bgp_evpn_tenant_rmac_elsewhere(bgp_vrf, &elsewhere))
			vty_out(vty, RMAC_ELSEWHERE_TEXT, &elsewhere);
	}

	display_rt_list(vty, json, "importRts", "Import Route Target",
			&bgp_vrf->effective_wildcard_import_rts, &bgp_vrf->effective_fq_import_rts);
	display_rt_list(vty, json, "exportRts", "Export Route Target", NULL,
			&bgp_vrf->effective_fq_export_rts);

	if (json) {
		json_object *json_l2vnis = json_object_new_array();

		for (ALL_LIST_ELEMENTS_RO(bgp_vrf->l2vnis, node, vpn))
			json_object_array_add(json_l2vnis, json_object_new_int(vpn->vni));
		json_object_object_add(json, "l2Vnis", json_l2vnis);
	} else {
		vty_out(vty, "  L3VNI Usage Filter: %s\n", vni_filter);
		vty_out(vty, "  Received MAC/IP routes: %s\n", rt2_receive);
		vty_out(vty, "  L2-VNI List:\n");
		vty_out(vty, "    ");
		for (ALL_LIST_ELEMENTS_RO(bgp_vrf->l2vnis, node, vpn))
			vty_out(vty, "%u  ", vpn->vni);
		vty_out(vty, "\n");
	}

	ecommunity_strfree(&soo_str);
}

/* Display information about an L2VNI (EVI) */
static void display_l2vni(struct vty *vty, struct evpn_bd *vpn, json_object *json)
{
	char rd[RD_ADDRSTRLEN + 160], none[160];
	const char *ipvrf, *link_reason;
	char *soo_str = NULL;
	struct bgp *bgp_evpn;
	enum asnotation_mode asnotation;
	struct ipaddr elsewhere;
	struct ethaddr rmac;
	bool has_rmac = bgp_evpn_bd_rmac(vpn, &rmac, &elsewhere);

	bgp_evpn = bgp_model_evpn_show_instance();
	asnotation = bgp_get_asnotation(bgp_evpn);

	if (bgp_evpn && bgp_evpn->evpn_info)
		soo_str = ecommunity_ecom2str(bgp_evpn->evpn_info->soo,
					      ECOMMUNITY_FORMAT_ROUTE_MAP, 0);

	if (json) {
		evpn_l2vni_fill_json(json, vpn, asnotation);
		if (has_rmac)
			json_object_string_addf(json, "rmac", "%pEA", &rmac);
		if (has_rmac && !IS_IPADDR_NONE(&elsewhere))
			json_object_string_addf(json, "rmacAlsoAt", "%pIA", &elsewhere);
		if (soo_str)
			json_object_string_add(json, "siteOfOrigin", soo_str);
	} else {
		vty_out(vty, "VNI: %u", vpn->vni);
		if (evpn_bd_is_live(vpn))
			vty_out(vty, " (known to the kernel)");
		vty_out(vty, "\n");
		if (bgp_evpn_import_waits(vpn))
			vty_out(vty, "  Waits for the routes that came before it\n");

		vty_out(vty, "  Type: %s\n", "L2");
		vty_out(vty, "  Tenant-Vrf: %s\n", bgp_model_evpn_vni_vrf(vpn->vni));
		ipvrf = bgp_model_evpn_vni_ipvrf(vpn, &link_reason);
		if (ipvrf[0])
			vty_out(vty, "  IP-VRF: %s\n", ipvrf);
		else
			vty_out(vty, "  IP-VRF: none (%s)\n", link_reason);
		vty_out(vty, "  RD: %s\n",
			bgp_evpn_rd_text(rd, sizeof(rd), evpn_bd_held_rd(vpn), asnotation,
					 evpn_bd_rd_none(vpn, none, sizeof(none))));
		vty_out(vty, "  Originator IP: %pIA\n", &vpn->originator_ip);
		if (evpn_bd_is_live(vpn) && bgp_model_evpn_vni_endpoint_follows(vpn->vni))
			vty_out(vty, "    %s\n", NO_SOURCE_TEXT);
		if (has_rmac)
			vty_out(vty, "  Router-MAC: %pEA\n", &rmac);
		if (has_rmac && !IS_IPADDR_NONE(&elsewhere))
			vty_out(vty, RMAC_ELSEWHERE_TEXT, &elsewhere);
		vty_out(vty, "  Mcast group: %pI4\n", &vpn->mcast_grp);
		if (soo_str)
			vty_out(vty, "  MAC-VRF Site-of-Origin: %s\n", soo_str);
		if (evpn_bd_is_live(vpn))
			vty_out(vty, "  SVI: %s\n", zapi_evpn_svi_text(vpn->svi));
	}

	display_rt_list(vty, json, "importRts", "Import Route Target",
			&vpn->evi->effective_wildcard_import_rts,
			&vpn->evi->effective_fq_import_rts);
	display_rt_list(vty, json, "exportRts", "Export Route Target", NULL,
			&vpn->evi->effective_fq_export_rts);

	bgp_evpn_immutable_show(vty, json, vpn);

	ecommunity_strfree(&soo_str);
}

static void show_esi_routes(struct bgp *bgp,
			    struct bgp_evpn_es *es,
			    struct vty *vty,
			    json_object *json)
{
	int header = 1;
	struct bgp_dest *dest;
	struct bgp_path_info *pi;
	uint32_t prefix_cnt, path_cnt;
	uint64_t tbl_ver;

	prefix_cnt = path_cnt = 0;

	tbl_ver = bgp_table_version(es->route_table);
	for (dest = bgp_table_top(es->route_table); dest;
	     dest = bgp_route_next(dest)) {
		int add_prefix_to_json = 0;
		json_object *json_paths = NULL;
		json_object *json_prefix = NULL;
		const struct prefix *p = bgp_dest_get_prefix(dest);

		if (json)
			json_prefix = json_object_new_object();

		pi = bgp_dest_get_bgp_path_info(dest);
		if (pi) {
			/* Overall header/legend displayed once. */
			if (header) {
				bgp_evpn_show_route_header(vty, bgp,
							   tbl_ver, json);
				header = 0;
			}

			prefix_cnt++;
		}

		if (json)
			json_paths = json_object_new_array();

		/* For EVPN, the prefix is displayed for each path (to fit in
		 * with code that already exists).
		 */
		for (; pi; pi = pi->next) {
			json_object *json_path = NULL;

			if (json)
				json_path = json_object_new_array();

			route_vty_out(vty, p, pi, 0, NULL, SAFI_EVPN, json_path, false, NULL);

			if (json)
				json_object_array_add(json_paths, json_path);

			path_cnt++;
			add_prefix_to_json = 1;
		}

		if (json) {
			if (add_prefix_to_json) {
				json_object_string_addf(json_prefix, "prefix",
							"%pFX", p);
				json_object_int_add(json_prefix, "prefixLen",
						    p->prefixlen);
				json_object_object_add(json_prefix, "paths",
						       json_paths);
				json_object_object_addf(json, json_prefix,
							"%pFX", p);
			} else {
				json_object_free(json_paths);
				json_object_free(json_prefix);
				json_paths = NULL;
				json_prefix = NULL;
			}
		}
	}

	if (json) {
		json_object_int_add(json, "numPrefix", prefix_cnt);
		json_object_int_add(json, "numPaths", path_cnt);
	} else {
		if (prefix_cnt == 0)
			vty_out(vty, "No EVPN prefixes exist for this ESI\n");
		else
			vty_out(vty, "\nDisplayed %u prefixes (%u paths)\n",
				prefix_cnt, path_cnt);
	}
}

/* Display all MAC-IP VNI routes linked to an ES */
static void bgp_evpn_show_routes_mac_ip_es(struct vty *vty, esi_t *esi,
					   json_object *json, int detail,
					   bool global_table)
{
	struct bgp_dest *bd;
	struct bgp_path_info *pi;
	int header = detail ? 0 : 1;
	uint32_t path_cnt;
	struct listnode *node;
	struct bgp_evpn_es *es;
	struct bgp_path_es_info *es_info;
	struct bgp *bgp = bgp_model_evpn_show_instance();
	json_object *json_paths = NULL;

	if (!bgp)
		return;

	path_cnt = 0;

	if (json)
		json_paths = json_object_new_array();

	RB_FOREACH (es, bgp_es_rb_head, &bgp_mh_info->es_rb_tree) {
		struct list *es_list;

		if (esi && memcmp(esi, &es->esi, sizeof(*esi)))
			continue;

		if (global_table)
			es_list = es->macip_global_path_list;
		else
			es_list = es->macip_evi_path_list;

		for (ALL_LIST_ELEMENTS_RO(es_list, node, es_info)) {
			json_object *json_path = NULL;

			pi = es_info->pi;
			bd = pi->net;

			if (!CHECK_FLAG(pi->flags, BGP_PATH_VALID))
				continue;

			/* Overall header/legend displayed once. */
			if (header) {
				bgp_evpn_show_route_header(vty, bgp, 0, json);
				header = 0;
			}

			path_cnt++;

			if (json)
				json_path = json_object_new_array();

			if (detail)
				route_vty_out_detail(vty, bgp, bd, bgp_dest_get_prefix(bd), pi,
						     AFI_L2VPN, SAFI_EVPN, RPKI_NOT_BEING_USED,
						     json_path, NULL, 0);
			else
				route_vty_out(vty, &bd->rn->p, pi, 0, NULL, SAFI_EVPN, json_path,
					      false, NULL);

			if (json)
				json_object_array_add(json_paths, json_path);
		}
	}

	if (json) {
		json_object_object_add(json, "paths", json_paths);
		json_object_int_add(json, "numPaths", path_cnt);
	} else {
		if (path_cnt == 0)
			vty_out(vty, "There are no MAC-IP ES paths");
		else
			vty_out(vty, "\nDisplayed %u paths\n", path_cnt);
		vty_out(vty, "\n");
	}
}

static void bgp_evpn_show_routes_mac_ip_evi_es(struct vty *vty, esi_t *esi,
					       json_object *json, int detail)
{
	bgp_evpn_show_routes_mac_ip_es(vty, esi, json, detail, false);
}

static void bgp_evpn_show_routes_mac_ip_global_es(struct vty *vty, esi_t *esi,
						  json_object *json, int detail)
{
	bgp_evpn_show_routes_mac_ip_es(vty, esi, json, detail, true);
}

static void show_vni_routes(struct bgp *bgp, struct evpn_bd *vpn, struct vty *vty, int type,
			    bool mac_table, struct ipaddr *vtep_ip, json_object *json, int detail)
{
	struct bgp_dest *dest;
	struct bgp_path_info *pi;
	struct bgp_table *table;
	int header = detail ? 0 : 1;
	uint64_t tbl_ver;
	uint32_t prefix_cnt, path_cnt;

	prefix_cnt = path_cnt = 0;

	if (mac_table)
		table = vpn->mac_table;
	else
		table = vpn->ip_table;

	tbl_ver = bgp_table_version(table);
	for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest)) {
		const struct prefix_evpn *evp =
			(const struct prefix_evpn *)bgp_dest_get_prefix(dest);
		int add_prefix_to_json = 0;
		json_object *json_paths = NULL;
		json_object *json_prefix = NULL;
		const struct prefix *p = bgp_dest_get_prefix(dest);

		if (type && evp->prefix.route_type != type)
			continue;

		if (json)
			json_prefix = json_object_new_object();

		pi = bgp_dest_get_bgp_path_info(dest);
		if (pi) {
			/* Overall header/legend displayed once. */
			if (header) {
				bgp_evpn_show_route_header(vty, bgp,
							   tbl_ver, json);
				header = 0;
			}

			prefix_cnt++;
		}

		if (json)
			json_paths = json_object_new_array();

		/* For EVPN, the prefix is displayed for each path (to fit in
		 * with code that already exists).
		 */
		for (; pi; pi = pi->next) {
			struct prefix tmp_p;
			json_object *json_path = NULL;

			if (vtep_ip && IS_IPADDR_V4(vtep_ip) &&
			    !IPV4_ADDR_SAME(&(vtep_ip->ipaddr_v4), &pi->attr->nexthop))
				continue;

			if (vtep_ip && IS_IPADDR_V6(vtep_ip) &&
			    !IPV6_ADDR_SAME(&(vtep_ip->ipaddr_v6), &(pi->attr->mp_nexthop_global)))
				continue;

			if (evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE) {
				/*
				 * VNI IP/MAC table prefixes don't have MAC/IP
				 * respectively so make sure it's set from path
				 * info here.
				 */
				if (is_evpn_prefix_ipaddr_none(evp)) {
					/* VNI MAC -> Global */
					evpn_type2_prefix_global_copy(
						(struct prefix_evpn *)&tmp_p,
						evp, NULL /* mac */,
						evpn_type2_path_info_get_ip(
							pi));
				} else {
					/* VNI IP -> Global */
					evpn_type2_prefix_global_copy(
						(struct prefix_evpn *)&tmp_p,
						evp,
						evpn_type2_path_info_get_mac(
							pi),
						NULL /* ip */);
				}
			} else
				memcpy(&tmp_p, p, sizeof(tmp_p));


			if (json)
				json_path = json_object_new_array();

			if (detail)
				route_vty_out_detail(vty, bgp, dest, &tmp_p, pi, AFI_L2VPN,
						     SAFI_EVPN, RPKI_NOT_BEING_USED, json_path,
						     NULL, 0);

			else
				route_vty_out(vty, &tmp_p, pi, 0, NULL, SAFI_EVPN, json_path,
					      false, NULL);

			if (json)
				json_object_array_add(json_paths, json_path);

			path_cnt++;
			add_prefix_to_json = 1;
		}

		if (json) {
			if (add_prefix_to_json) {
				json_object_string_addf(json_prefix, "prefix",
							"%pFX", p);
				json_object_int_add(json_prefix, "prefixLen",
						    p->prefixlen);
				json_object_object_add(json_prefix, "paths",
						       json_paths);
				json_object_object_addf(json, json_prefix,
							"%pFX", p);
			} else {
				json_object_free(json_paths);
				json_object_free(json_prefix);
				json_paths = NULL;
				json_prefix = NULL;
			}
		}
	}

	if (json) {
		json_object_int_add(json, "numPrefix", prefix_cnt);
		json_object_int_add(json, "numPaths", path_cnt);
	} else {
		if (prefix_cnt == 0)
			vty_out(vty, "No EVPN prefixes %sexist for this VNI",
				type ? "(of requested type) " : "");
		else
			vty_out(vty, "\nDisplayed %u prefixes (%u paths)%s\n",
				prefix_cnt, path_cnt,
				type ? " (of requested type)" : "");
		vty_out(vty, "\n");
	}
}

static void show_vni_routes_hash(struct hash_bucket *bucket, void *arg)
{
	struct evpn_bd *vpn = (struct evpn_bd *)bucket->data;
	struct vni_walk_ctx *wctx = arg;
	struct vty *vty = wctx->vty;
	json_object *json = wctx->json;
	json_object *json_vni = NULL;
	char vni_str[VNI_STR_LEN];

	snprintf(vni_str, sizeof(vni_str), "%u", vpn->vni);
	if (json) {
		json_vni = json_object_new_object();
		json_object_int_add(json_vni, "vni", vpn->vni);
	} else {
		vty_out(vty, "\nVNI: %u\n\n", vpn->vni);
	}

	show_vni_routes(wctx->bgp, vpn, wctx->vty, wctx->type, wctx->mac_table,
			&wctx->vtep_ip, json_vni, wctx->detail);

	if (json)
		json_object_object_add(json, vni_str, json_vni);
}

static void show_vni_routes_all_hash(struct hash_bucket *bucket, void *arg)
{
	struct evpn_bd *vpn = (struct evpn_bd *)bucket->data;
	struct vni_walk_ctx *wctx = arg;
	struct vty *vty = wctx->vty;
	json_object *json = wctx->json;
	json_object *json_vni = NULL;
	json_object *json_vni_mac = NULL;
	char vni_str[VNI_STR_LEN];

	snprintf(vni_str, sizeof(vni_str), "%u", vpn->vni);
	if (json) {
		json_vni = json_object_new_object();
		json_object_int_add(json_vni, "vni", vpn->vni);
	} else {
		vty_out(vty, "\nVNI: %u\n\n", vpn->vni);
	}

	show_vni_routes(wctx->bgp, vpn, wctx->vty, 0, false, &wctx->vtep_ip, json_vni,
			wctx->detail);

	if (json)
		json_object_object_add(json, vni_str, json_vni);

	if (json)
		json_vni_mac = json_object_new_object();
	else
		vty_out(vty, "\nVNI: %u MAC Table\n\n", vpn->vni);

	show_vni_routes(wctx->bgp, vpn, wctx->vty, 0, true, &wctx->vtep_ip, json_vni_mac,
			wctx->detail);

	if (json)
		json_object_object_add(json_vni, "macTable", json_vni_mac);
}

/* Display one route-target string of a VNI table entry: added to
 * "json_rtl" in the JSON case, printed as a fixed-width column
 * (truncated with ",..." when the list has further entries) otherwise.
 */
static void show_vni_entry_rt_col(struct vty *vty, json_object *json_rtl, const char *rt_str,
				  bool multiple)
{
	/* space + 25 chars column + NUL byte */
	char rt_buf[27];

	if (json_rtl) {
		json_object_array_add(json_rtl, json_object_new_string(rt_str));
		return;
	}

	/* RTs have a max length of 21 (IPv4 type) + 4 bytes for ",..."
	 * fits exactly into the 25-char column
	 */
	if (multiple)
		snprintfrr(rt_buf, sizeof(rt_buf), "%s,...", rt_str);
	else
		snprintfrr(rt_buf, sizeof(rt_buf), "%s", rt_str);
	vty_out(vty, " %-25s", rt_buf);
}

/* Display one effective route-target list of a VNI table entry: all
 * entries in the JSON case, only the first one (as a single column)
 * otherwise. The wildcard list is optional (export route targets are
 * always fully qualified); wildcard route targets are displayed as *:N,
 * like they match, and come before the fully qualified ones. Returns
 * whether there was any entry.
 */
static bool show_vni_entry_rt_list_col(struct vty *vty, json_object *json_rtl,
				       struct bgp_evpn_effective_wildcard_rt_slu_head *wildcard_rtl,
				       struct bgp_evpn_effective_fq_rt_slu_head *fq_rtl)
{
	char rt_buf[RT_ADDRSTRLEN];
	struct bgp_evpn_effective_wildcard_rt *wildcard_rt;
	struct bgp_evpn_effective_fq_rt *fq_rt;
	size_t entry_cnt = bgp_evpn_effective_fq_rt_slu_count(fq_rtl);

	if (wildcard_rtl) {
		entry_cnt += bgp_evpn_effective_wildcard_rt_slu_count(wildcard_rtl);

		frr_each (bgp_evpn_effective_wildcard_rt_slu, wildcard_rtl, wildcard_rt) {
			bgp_evpn_format_wildcard_rt_local_admin(rt_buf, sizeof(rt_buf),
								wildcard_rt->local_admin_nbo);
			show_vni_entry_rt_col(vty, json_rtl, rt_buf, entry_cnt > 1);

			/* If there are multiple RTs we show only the first one */
			if (!json_rtl)
				return true;
		}
	}

	frr_each (bgp_evpn_effective_fq_rt_slu, fq_rtl, fq_rt) {
		bgp_evpn_format_fq_rt_ecom_val(rt_buf, sizeof(rt_buf), &fq_rt->ecom_val);
		show_vni_entry_rt_col(vty, json_rtl, rt_buf, entry_cnt > 1);

		/* If there are multiple RTs we show only the first one */
		if (!json_rtl)
			return true;
	}

	return entry_cnt != 0;
}

/* Display the route-target columns and the trailing site-of-origin /
 * tenant-VRF columns of one VNI table entry, then close the entry.
 * Shared by the L3VNI (VRF) and L2VNI table rows.
 */
static void
show_vni_entry_rt_cols(struct vty *vty, json_object *json, json_object *json_vni, vni_t vni,
		       struct bgp_evpn_effective_wildcard_rt_slu_head *wildcard_import_rtl,
		       struct bgp_evpn_effective_fq_rt_slu_head *fq_import_rtl,
		       struct bgp_evpn_effective_fq_rt_slu_head *fq_export_rtl, const char *vrf)
{
	json_object *json_import_rtl = NULL;
	json_object *json_export_rtl = NULL;
	char *soo_str = NULL;
	bool have_export_rt;
	struct bgp *bgp_evpn = bgp_model_evpn_show_instance();

	if (bgp_evpn && bgp_evpn->evpn_info)
		soo_str = ecommunity_ecom2str(bgp_evpn->evpn_info->soo,
					      ECOMMUNITY_FORMAT_ROUTE_MAP, 0);

	if (json) {
		json_import_rtl = json_object_new_array();
		json_export_rtl = json_object_new_array();
	}

	show_vni_entry_rt_list_col(vty, json_import_rtl, wildcard_import_rtl, fq_import_rtl);

	have_export_rt = show_vni_entry_rt_list_col(vty, json_export_rtl, NULL, fq_export_rtl);

	if (!json && have_export_rt) {
		if (soo_str)
			vty_out(vty, " %-25s", soo_str);
		vty_out(vty, " %-37s", vrf);
	}

	if (json) {
		char vni_str[VNI_STR_LEN];

		json_object_object_add(json_vni, "importRts", json_import_rtl);
		json_object_object_add(json_vni, "exportRts", json_export_rtl);
		if (soo_str)
			json_object_string_add(json_vni, "siteOfOrigin", soo_str);
		snprintfrr(vni_str, sizeof(vni_str), "%u", vni);
		json_object_object_add(json, vni_str, json_vni);
	} else
		vty_out(vty, "\n");

	ecommunity_strfree(&soo_str);
}

static void show_l3vni_entry(struct vty *vty, struct bgp *bgp, json_object *json)
{
	json_object *json_vni = NULL;
	char buf1[10];

	if (!bgp->l3vni)
		return;

	if (json)
		json_vni = json_object_new_object();

	buf1[0] = '\0';
	if (is_l3vni_live(bgp))
		snprintfrr(buf1, sizeof(buf1), "*");

	if (json) {
		evpn_l3vni_fill_json(json_vni, bgp);
	} else {
		char rd[RD_ADDRSTRLEN + 160], none[160];

		vty_out(vty, "%-1s %-10u %-4s ", buf1, bgp->l3vni, "L3");
		vty_out(vty, "%-21s",
			bgp_evpn_rd_text(rd, sizeof(rd), bgp_evpn_vrf_held_rd(bgp), bgp->asnotation,
					 bgp_evpn_vrf_rd_none(bgp, none, sizeof(none))));
	}

	show_vni_entry_rt_cols(vty, json, json_vni, bgp->l3vni,
			       &bgp->effective_wildcard_import_rts, &bgp->effective_fq_import_rts,
			       &bgp->effective_fq_export_rts, vrf_id_to_name(bgp->vrf_id));
}

static void show_l2vni_entry(struct hash_bucket *bucket, void *args[])
{
	struct vty *vty;
	json_object *json;
	json_object *json_vni = NULL;
	struct evpn_bd *vpn = (struct evpn_bd *)bucket->data;
	char buf1[10];
	struct bgp *bgp_evpn;
	enum asnotation_mode asnotation;

	vty = args[0];
	json = args[1];

	bgp_evpn = bgp_model_evpn_show_instance();
	asnotation = bgp_get_asnotation(bgp_evpn);

	if (json)
		json_vni = json_object_new_object();

	buf1[0] = '\0';
	if (evpn_bd_is_live(vpn))
		snprintf(buf1, sizeof(buf1), "*");

	if (json) {
		evpn_l2vni_fill_json(json_vni, vpn, asnotation);
	} else {
		char rd[RD_ADDRSTRLEN + 160], none[160];

		vty_out(vty, "%-1s %-10u %-4s ", buf1, vpn->vni, "L2");
		vty_out(vty, "%-21s",
			bgp_evpn_rd_text(rd, sizeof(rd), evpn_bd_held_rd(vpn), asnotation,
					 evpn_bd_rd_none(vpn, none, sizeof(none))));
	}

	show_vni_entry_rt_cols(vty, json, json_vni, vpn->vni,
			       &vpn->evi->effective_wildcard_import_rts,
			       &vpn->evi->effective_fq_import_rts,
			       &vpn->evi->effective_fq_export_rts,
			       bgp_model_evpn_vni_vrf(vpn->vni));
}

static int bgp_show_ethernet_vpn(struct vty *vty, struct prefix_rd *prd, enum bgp_show_type type,
				 void *output_arg, int option, bool use_json, bool brief)
{
	afi_t afi = AFI_L2VPN;
	struct bgp *bgp;
	struct bgp_table *table;
	struct bgp_rd_iter rd_it;
	struct bgp_dest *rm;
	struct bgp_path_info *pi;
	int rd_header;
	int header = 1;
	char rd_str[RD_ADDRSTRLEN];
	int no_display;

	unsigned long output_count = 0;
	unsigned long total_count = 0;
	json_object *json = NULL;
	json_object *json_array = NULL;
	json_object *json_prefix_info = NULL;
	int prefix_path_count, multi_path_count, rd_prefix_cnt;
	bool best_path_selected, add_rd_to_json;

	memset(rd_str, 0, RD_ADDRSTRLEN);

	/* a neighbor's routes are in the table of its own instance */
	bgp = type == bgp_show_type_neighbor ? ((struct peer *)output_arg)->bgp
					     : bgp_model_evpn_show_instance();
	if (bgp == NULL) {
		if (!use_json)
			vty_out(vty, "No BGP process is configured\n");
		else
			vty_out(vty, "{}\n");
		return CMD_WARNING;
	}

	if (use_json)
		json = json_object_new_object();

	for (table = bgp_rd_first(&rd_it, bgp->rib[afi][SAFI_EVPN]); table;
	     table = bgp_rd_next(&rd_it)) {
		uint64_t tbl_ver;
		json_object *json_nroute = NULL;
		json_object *json_flags = NULL; /* contains flags under a prefix*/

		if (prd && memcmp(table->rd.val, prd->val, 8) != 0)
			continue;

		rd_header = 1;
		tbl_ver = bgp_table_version(table);
		rd_prefix_cnt = 0;
		add_rd_to_json = false;

		for (rm = bgp_table_top(table); rm; rm = bgp_route_next(rm)) {
			pi = bgp_dest_get_bgp_path_info(rm);
			if (pi == NULL)
				continue;

			no_display = 0;
			prefix_path_count = 0;
			best_path_selected = false;
			multi_path_count = 0;
			for (; pi; pi = pi->next) {
				struct community *picomm = NULL;

				picomm = bgp_attr_get_community(pi->attr);

				total_count++;
				if (type == bgp_show_type_neighbor) {
					struct peer *peer = output_arg;

					if (peer_cmp(peer, pi->peer) != 0)
						continue;
				}
				if (type == bgp_show_type_extcommunity) {
					struct ecommunity *ecom = output_arg;

					if (!bgp_attr_get_ecommunity(pi->attr) ||
					    !ecommunity_match(bgp_attr_get_ecommunity(pi->attr),
							      ecom))
						continue;
				}
				if (type == bgp_show_type_extcommunity_exact) {
					struct ecommunity *ecom = output_arg;

					if (!bgp_attr_get_ecommunity(pi->attr) ||
					    !ecommunity_cmp(bgp_attr_get_ecommunity(pi->attr),
							    ecom))
						continue;
				}
				if (type == bgp_show_type_lcommunity_exact) {
					struct lcommunity *lcom = output_arg;

					if (!bgp_attr_get_lcommunity(pi->attr) ||
					    !lcommunity_cmp(bgp_attr_get_lcommunity(pi->attr),
							    lcom))
						continue;
				}
				if (type == bgp_show_type_lcommunity) {
					struct lcommunity *lcom = output_arg;

					if (!bgp_attr_get_lcommunity(pi->attr) ||
					    !lcommunity_match(bgp_attr_get_lcommunity(pi->attr),
							      lcom))
						continue;
				}
				if (type == bgp_show_type_community) {
					struct community *com = output_arg;

					if (!picomm || !community_match(picomm, com))
						continue;
				}
				if (type == bgp_show_type_community_exact) {
					struct community *com = output_arg;

					if (!picomm || !community_cmp(picomm, com))
						continue;
				}
				if (!brief && header) {
					if (use_json) {
						json_object_int_add(json, "bgpTableVersion",
								    tbl_ver);
						json_object_string_addf(json, "bgpLocalRouterId",
									"%pI4", &bgp->router_id);
						json_object_int_add(json, "defaultLocPrf",
								    bgp->default_local_pref);
						asn_asn2json(json, "localAS", bgp->as,
							     bgp->asnotation);
					} else if (option == SHOW_DISPLAY_TAGS) {
						vty_out(vty, V4_HEADER_TAG);
					} else if (option == SHOW_DISPLAY_OVERLAY) {
						vty_out(vty, V4_HEADER_OVERLAY);
					} else {
						bgp_evpn_show_route_header(vty, bgp, tbl_ver, NULL);
					}
					header = 0;
				}
				if (rd_header) {
					if (use_json)
						json_nroute = json_object_new_object();
					bgp_evpn_show_route_rd_header(vty, bgp, &table->rd,
								      json_nroute, rd_str,
								      RD_ADDRSTRLEN);
					rd_header = 0;
				}
				if (!brief) {
					if (use_json && !json_array)
						json_array = json_object_new_array();

					if (option == SHOW_DISPLAY_TAGS)
						route_vty_out_tag(vty, bgp_dest_get_prefix(rm), pi,
								  no_display, SAFI_EVPN,
								  json_array);
					else if (option == SHOW_DISPLAY_OVERLAY)
						route_vty_out_overlay(vty, bgp_dest_get_prefix(rm),
								      pi, no_display, json_array);
					else
						route_vty_out(vty, bgp_dest_get_prefix(rm), pi,
							      no_display, NULL, SAFI_EVPN,
							      json_array, false, NULL);
				}
				prefix_path_count++;
				no_display = 1;
				add_rd_to_json = true;
				if (CHECK_FLAG(pi->flags, BGP_PATH_MULTIPATH))
					multi_path_count++;
				if (bgp_path_is_selected(pi))
					best_path_selected = true;
			}

			if (no_display) {
				output_count++;
				rd_prefix_cnt++;
			}

			if (use_json && no_display) {
				const struct prefix *pfx =
					bgp_dest_get_prefix(rm);

				json_prefix_info = json_object_new_object();

				if (!brief && json_array) {
					json_object_string_addf(json_prefix_info, "prefix", "%pFX",
								pfx);

					json_object_int_add(json_prefix_info, "prefixLen",
							    pfx->prefixlen);

					json_object_object_add(json_prefix_info, "paths",
							       json_array);
				}
				json_object_int_add(json_prefix_info, "pathCount",
						    prefix_path_count);
				/* add +1 to the multipath count because
				 * it does not include the best path
				 * itself
				 */
				if (best_path_selected)
					json_object_int_add(json_prefix_info, "multiPathCount",
							    multi_path_count + 1);
				else
					json_object_int_add(json_prefix_info, "multiPathCount",
							    multi_path_count);
				json_flags = json_object_new_object();
				json_object_boolean_add(json_flags, "bestPathExists",
							best_path_selected);
				json_object_object_add(json_prefix_info, "flags", json_flags);
				json_object_object_addf(json_nroute, json_prefix_info, "%pFX", pfx);
				json_array = NULL;
				json_flags = NULL;
			}
		}

		if (use_json && json_nroute) {
			json_object_int_add(json_nroute, "numPrefixes", rd_prefix_cnt);
			if (add_rd_to_json)
				json_object_object_add(json, rd_str, json_nroute);
		}
	}

	if (use_json) {
		if (!brief) {
			json_object_int_add(json, "numPrefix", output_count);
			json_object_int_add(json, "totalPrefix", total_count);
			vty_json(vty, json);
		} else {
			vty_json_no_pretty(vty, json);
		}
	} else {
		if (output_count == 0)
			vty_out(vty, "No prefixes displayed, %ld exist\n",
				total_count);
		else
			vty_out(vty,
				"\nDisplayed %ld out of %ld total prefixes\n",
				output_count, total_count);
	}
	return CMD_SUCCESS;
}

DEFUN(show_ip_bgp_l2vpn_evpn,
      show_ip_bgp_l2vpn_evpn_cmd,
      "show [ip] bgp l2vpn evpn [json]",
      SHOW_STR IP_STR BGP_STR L2VPN_HELP_STR EVPN_HELP_STR JSON_STR)
{
	return bgp_show_ethernet_vpn(vty, NULL, bgp_show_type_normal, NULL, SHOW_DISPLAY_STANDARD,
				     use_json(argc, argv), false);
}

DEFUN(show_ip_bgp_l2vpn_evpn_rd,
      show_ip_bgp_l2vpn_evpn_rd_cmd,
      "show [ip] bgp l2vpn evpn rd <ASN:NN_OR_IP-ADDRESS:NN|all> [json]",
      SHOW_STR
      IP_STR
      BGP_STR
      L2VPN_HELP_STR
      EVPN_HELP_STR
      "Display information for a route distinguisher\n"
      "VPN Route Distinguisher\n"
      "All VPN Route Distinguishers\n"
      JSON_STR)
{
	int idx_ext_community = 0;
	int ret;
	struct prefix_rd prd;
	int rd_all = 0;

	if (argv_find(argv, argc, "all", &rd_all))
		return bgp_show_ethernet_vpn(vty, NULL, bgp_show_type_normal, NULL,
					     SHOW_DISPLAY_STANDARD, use_json(argc, argv), false);

	argv_find(argv, argc, "ASN:NN_OR_IP-ADDRESS:NN", &idx_ext_community);
	ret = str2prefix_rd(argv[idx_ext_community]->arg, &prd);
	if (!ret)
		return vty_show_refuse(vty, use_json(argc, argv), "Malformed Route Distinguisher");
	return bgp_show_ethernet_vpn(vty, &prd, bgp_show_type_normal, NULL, SHOW_DISPLAY_STANDARD,
				     use_json(argc, argv), false);
}

DEFUN(show_ip_bgp_l2vpn_evpn_all_tags,
      show_ip_bgp_l2vpn_evpn_all_tags_cmd,
      "show [ip] bgp l2vpn evpn all tags",
      SHOW_STR
      IP_STR
      BGP_STR
      L2VPN_HELP_STR
      EVPN_HELP_STR
      "Display information about all EVPN NLRIs\n"
      "Display BGP tags for prefixes\n")
{
	return bgp_show_ethernet_vpn(vty, NULL, bgp_show_type_normal, NULL, SHOW_DISPLAY_TAGS, 0,
				     false);
}

DEFUN(show_ip_bgp_l2vpn_evpn_rd_tags,
      show_ip_bgp_l2vpn_evpn_rd_tags_cmd,
      "show [ip] bgp l2vpn evpn rd <ASN:NN_OR_IP-ADDRESS:NN|all> tags",
      SHOW_STR
      IP_STR
      BGP_STR
      L2VPN_HELP_STR
      EVPN_HELP_STR
      "Display information for a route distinguisher\n"
      "VPN Route Distinguisher\n"
      "All VPN Route Distinguishers\n"
      "Display BGP tags for prefixes\n")
{
	int idx_ext_community = 0;
	int ret;
	struct prefix_rd prd;
	int rd_all = 0;

	if (argv_find(argv, argc, "all", &rd_all))
		return bgp_show_ethernet_vpn(vty, NULL, bgp_show_type_normal, NULL,
					     SHOW_DISPLAY_TAGS, 0, false);

	argv_find(argv, argc, "ASN:NN_OR_IP-ADDRESS:NN", &idx_ext_community);
	ret = str2prefix_rd(argv[idx_ext_community]->arg, &prd);
	if (!ret) {
		vty_out(vty, "%% Malformed Route Distinguisher\n");
		return CMD_WARNING;
	}
	return bgp_show_ethernet_vpn(vty, &prd, bgp_show_type_normal, NULL, SHOW_DISPLAY_TAGS, 0,
				     false);
}

/* Whether bgp has a neighbor of that address, interface or host name with EVPN. */
static bool evpn_has_neighbor(struct bgp *bgp, const char *peerstr)
{
	union sockunion su;
	struct peer *peer;

	if (str2sockunion(peerstr, &su) == 0) {
		peer = peer_lookup(bgp, &su);
	} else {
		peer = peer_lookup_by_conf_if(bgp, peerstr);
		if (!peer)
			peer = peer_lookup_by_hostname(bgp, peerstr);
	}
	return peer && peer->afc[AFI_L2VPN][SAFI_EVPN];
}

/*
 * The instance whose neighbor a show of received routes names. The command names
 * no VRF: the neighbors are in the instance of the underlay, whichever VRF that is
 * of, and stay there while no domain runs over it. The EVPN instance comes first,
 * and answers that it has none. NULL once the command has answered that there is
 * no instance at all.
 */
static struct bgp *evpn_show_neighbor_instance(struct vty *vty, const char *peerstr, bool uj)
{
	struct bgp *bgp_evpn = bgp_model_evpn_show_instance(), *bgp;
	struct listnode *node;

	if (bgp_evpn && evpn_has_neighbor(bgp_evpn, peerstr))
		return bgp_evpn;
	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp))
		if (evpn_has_neighbor(bgp, peerstr))
			return bgp;
	if (!bgp_evpn)
		vty_show_refuse(vty, uj, "Default BGP instance not found");
	return bgp_evpn;
}

/*
 * The neighbor named by an EVPN show command, or NULL once the command has
 * answered that there is no such neighbor or that it has no EVPN address
 * family. peer_lookup_in_view() answers the JSON form of a lookup failure.
 */
static struct peer *evpn_show_peer(struct vty *vty, struct bgp *bgp, const char *peerstr, bool uj)
{
	struct peer *peer;

	peer = peer_lookup_in_view(vty, bgp, peerstr, uj);
	if (!peer) {
		if (!uj)
			vty_out(vty, "Malformed address: %s\n", peerstr);
		return NULL;
	}
	if (!peer->afc[AFI_L2VPN][SAFI_EVPN]) {
		vty_show_refuse(vty, uj, "No such neighbor or address family");
		return NULL;
	}
	return peer;
}

DEFUN(show_ip_bgp_l2vpn_evpn_rd_neighbor_routes,
      show_ip_bgp_l2vpn_evpn_rd_neighbor_routes_cmd,
      "show [ip] bgp l2vpn evpn rd <ASN:NN_OR_IP-ADDRESS:NN|all> neighbors <A.B.C.D|X:X::X:X|WORD> routes [json]",
      SHOW_STR
      IP_STR
      BGP_STR
      L2VPN_HELP_STR
      EVPN_HELP_STR
      "Display information for a route distinguisher\n"
      "VPN Route Distinguisher\n"
      "All VPN Route Distinguishers\n"
      "Detailed information on TCP and BGP neighbor connections\n"
      "IPv4 Neighbor to display information about\n"
      "IPv6 Neighbor to display information about\n"
      "Neighbor on BGP configured interface\n"
      "Display routes learned from neighbor\n" JSON_STR)
{
	int idx_ext_community = 0;
	int idx = 0;
	int ret;
	struct peer *peer;
	char *peerstr = NULL;
	struct prefix_rd prd = {};
	bool uj = use_json(argc, argv);
	struct bgp *bgp;
	int rd_all = 0;

	/* neighbors <A.B.C.D|X:X::X:X|WORD> */
	argv_find(argv, argc, "neighbors", &idx);
	peerstr = argv[++idx]->arg;
	bgp = evpn_show_neighbor_instance(vty, peerstr, uj);
	if (!bgp)
		return CMD_WARNING;

	if (!argv_find(argv, argc, "all", &rd_all)) {
		argv_find(argv, argc, "ASN:NN_OR_IP-ADDRESS:NN",
			  &idx_ext_community);
		ret = str2prefix_rd(argv[idx_ext_community]->arg, &prd);
		if (!ret)
			return vty_show_refuse(vty, uj, "Malformed Route Distinguisher");
	}

	peer = evpn_show_peer(vty, bgp, peerstr, uj);
	if (!peer)
		return CMD_WARNING;

	if (rd_all)
		return bgp_show_ethernet_vpn(vty, NULL, bgp_show_type_neighbor, peer,
					     SHOW_DISPLAY_STANDARD, uj, false);
	else
		return bgp_show_ethernet_vpn(vty, &prd, bgp_show_type_neighbor, peer,
					     SHOW_DISPLAY_STANDARD, uj, false);
}

DEFUN(show_ip_bgp_l2vpn_evpn_neighbor_advertised_routes,
      show_ip_bgp_l2vpn_evpn_neighbor_advertised_routes_cmd,
      "show [ip] bgp l2vpn evpn neighbors <A.B.C.D|X:X::X:X|WORD> advertised-routes [json]",
      SHOW_STR
      IP_STR
      BGP_STR
      L2VPN_HELP_STR
      EVPN_HELP_STR
      "Detailed information on TCP and BGP neighbor connections\n"
      "IPv4 Neighbor to display information about\n"
      "IPv6 Neighbor to display information about\n"
      "Neighbor on BGP configured interface\n"
      "Display the routes advertised to a BGP neighbor\n" JSON_STR)
{
	int idx = 0;
	struct peer *peer;
	bool uj = use_json(argc, argv);
	struct bgp *bgp = NULL;
	afi_t afi = AFI_L2VPN;
	safi_t safi = SAFI_EVPN;
	char *peerstr = NULL;

	if (uj)
		argc--;

	/* the JSON form is answered by the parse itself */
	bgp_vty_find_and_parse_afi_safi_bgp(vty, argv, argc, &idx, &afi, &safi,
					    &bgp, uj);
	if (!idx) {
		if (!uj)
			vty_out(vty, "No index\n");
		return CMD_WARNING;
	}

	/* neighbors <A.B.C.D|X:X::X:X|WORD> */
	argv_find(argv, argc, "neighbors", &idx);
	peerstr = argv[++idx]->arg;

	peer = evpn_show_peer(vty, bgp, peerstr, uj);
	if (!peer)
		return CMD_WARNING;

	return show_adj_route_vpn(vty, peer, NULL, AFI_L2VPN, SAFI_EVPN, uj);
}

DEFUN(show_ip_bgp_l2vpn_evpn_rd_neighbor_advertised_routes,
      show_ip_bgp_l2vpn_evpn_rd_neighbor_advertised_routes_cmd,
      "show [ip] bgp l2vpn evpn rd <ASN:NN_OR_IP-ADDRESS:NN|all> neighbors <A.B.C.D|X:X::X:X|WORD> advertised-routes [json]",
      SHOW_STR
      IP_STR
      BGP_STR
      L2VPN_HELP_STR
      EVPN_HELP_STR
      "Display information for a route distinguisher\n"
      "VPN Route Distinguisher\n"
      "All VPN Route Distinguishers\n"
      "Detailed information on TCP and BGP neighbor connections\n"
      "IPv4 Neighbor to display information about\n"
      "IPv6 Neighbor to display information about\n"
      "Neighbor on BGP configured interface\n"
      "Display the routes advertised to a BGP neighbor\n" JSON_STR)
{
	int idx_ext_community = 0;
	int idx = 0;
	int ret;
	struct peer *peer;
	struct prefix_rd prd;
	struct bgp *bgp = NULL;
	bool uj = use_json(argc, argv);
	char *peerstr = NULL;
	afi_t afi = AFI_L2VPN;
	safi_t safi = SAFI_EVPN;
	int rd_all = 0;

	if (uj)
		argc--;

	if (uj)
		argc--;

	/* the JSON form is answered by the parse itself */
	bgp_vty_find_and_parse_afi_safi_bgp(vty, argv, argc, &idx, &afi, &safi,
					    &bgp, uj);
	if (!idx) {
		if (!uj)
			vty_out(vty, "No index\n");
		return CMD_WARNING;
	}

	/* neighbors <A.B.C.D|X:X::X:X|WORD> */
	argv_find(argv, argc, "neighbors", &idx);
	peerstr = argv[++idx]->arg;

	peer = evpn_show_peer(vty, bgp, peerstr, uj);
	if (!peer)
		return CMD_WARNING;

	if (argv_find(argv, argc, "all", &rd_all))
		return show_adj_route_vpn(vty, peer, NULL, AFI_L2VPN, SAFI_EVPN,
					  uj);
	else {
		argv_find(argv, argc, "ASN:NN_OR_IP-ADDRESS:NN",
			  &idx_ext_community);
		ret = str2prefix_rd(argv[idx_ext_community]->arg, &prd);
		if (!ret)
			return vty_show_refuse(vty, uj, "Malformed Route Distinguisher");
	}

	return show_adj_route_vpn(vty, peer, &prd, AFI_L2VPN, SAFI_EVPN, uj);
}

DEFUN(show_ip_bgp_l2vpn_evpn_all_overlay,
      show_ip_bgp_l2vpn_evpn_all_overlay_cmd,
      "show [ip] bgp l2vpn evpn all overlay [json]",
      SHOW_STR
      IP_STR
      BGP_STR
      L2VPN_HELP_STR
      EVPN_HELP_STR
      "Display information about all EVPN NLRIs\n"
      "Display BGP Overlay Information for prefixes\n"
      JSON_STR)
{
	return bgp_show_ethernet_vpn(vty, NULL, bgp_show_type_normal, NULL, SHOW_DISPLAY_OVERLAY,
				     use_json(argc, argv), false);
}

DEFUN(show_ip_bgp_evpn_rd_overlay,
      show_ip_bgp_evpn_rd_overlay_cmd,
      "show [ip] bgp l2vpn evpn rd <ASN:NN_OR_IP-ADDRESS:NN|all> overlay",
      SHOW_STR
      IP_STR
      BGP_STR
      L2VPN_HELP_STR
      EVPN_HELP_STR
      "Display information for a route distinguisher\n"
      "VPN Route Distinguisher\n"
      "All VPN Route Distinguishers\n"
      "Display BGP Overlay Information for prefixes\n")
{
	int idx_ext_community = 0;
	int ret;
	struct prefix_rd prd;
	int rd_all = 0;

	if (argv_find(argv, argc, "all", &rd_all))
		return bgp_show_ethernet_vpn(vty, NULL, bgp_show_type_normal, NULL,
					     SHOW_DISPLAY_OVERLAY, use_json(argc, argv), false);

	argv_find(argv, argc, "ASN:NN_OR_IP-ADDRESS:NN", &idx_ext_community);
	ret = str2prefix_rd(argv[idx_ext_community]->arg, &prd);
	if (!ret) {
		vty_out(vty, "%% Malformed Route Distinguisher\n");
		return CMD_WARNING;
	}
	return bgp_show_ethernet_vpn(vty, &prd, bgp_show_type_normal, NULL, SHOW_DISPLAY_OVERLAY,
				     use_json(argc, argv), false);
}

DEFUN(show_bgp_l2vpn_evpn_rt,
      show_bgp_l2vpn_evpn_rt_cmd,
      "show bgp l2vpn evpn rt RT [exact-match] [json]",
      SHOW_STR
      BGP_STR
      L2VPN_HELP_STR
      EVPN_HELP_STR
      "Display routes matching the route-target\n"
      "Route target (A.B.C.D:MN|AA:NN|AA:NNNNNN)\n"
      "Exact match of the route-target\n"
      JSON_STR)
{
	int idx = 0;
	int ret = 0;
	const char *rt_str;
	struct ecommunity *ecom;
	int show_type = bgp_show_type_extcommunity;

	argv_find(argv, argc, "RT", &idx);
	rt_str = argv[idx]->arg;

	if ((idx + 1) < argc && strmatch(argv[idx + 1]->text, "exact-match"))
		show_type = bgp_show_type_extcommunity_exact;

	ecom = ecommunity_str2com(rt_str, ECOMMUNITY_ROUTE_TARGET, 0);
	if (!ecom)
		return vty_show_refuse(vty, use_json(argc, argv), "Malformed Route Target list");

	ret = bgp_show_ethernet_vpn(vty, NULL, show_type, ecom, SHOW_DISPLAY_STANDARD,
				    use_json(argc, argv), false);

	ecommunity_free(&ecom);
	return ret;
}


DEFUN(show_bgp_l2vpn_evpn_com,
      show_bgp_l2vpn_evpn_com_cmd,
      "show bgp l2vpn evpn \
      <community AA:NN|large-community AA:BB:CC> \
      [exact-match] [json]",
      SHOW_STR
      BGP_STR
      L2VPN_HELP_STR
      EVPN_HELP_STR
      "Display routes matching the community\n"
      "Community number where AA and NN are (0-65535)\n"
      "Display routes matching the large-community\n"
      "List of large-community numbers\n"
      "Exact match of the communities\n"
      JSON_STR)
{
	int idx = 0;
	int ret = 0;
	const char *clist_number_or_name;
	int show_type = bgp_show_type_normal;
	struct community *com;
	struct lcommunity *lcom;

	if (argv_find(argv, argc, "large-community", &idx)) {
		clist_number_or_name = argv[++idx]->arg;
		show_type = bgp_show_type_lcommunity;

		if (++idx < argc && strmatch(argv[idx]->text, "exact-match"))
			show_type = bgp_show_type_lcommunity_exact;

		lcom = lcommunity_str2com(clist_number_or_name);
		if (!lcom)
			return vty_show_refuse(vty, use_json(argc, argv),
					       "Large-community malformed");

		ret = bgp_show_ethernet_vpn(vty, NULL, show_type, lcom, SHOW_DISPLAY_STANDARD,
					    use_json(argc, argv), false);

		lcommunity_free(&lcom);
	} else if (argv_find(argv, argc, "community", &idx)) {
		clist_number_or_name = argv[++idx]->arg;
		show_type = bgp_show_type_community;

		if (++idx < argc && strmatch(argv[idx]->text, "exact-match"))
			show_type = bgp_show_type_community_exact;

		com = community_str2com(clist_number_or_name);

		if (!com)
			return vty_show_refuse(vty, use_json(argc, argv),
					       "Community malformed: %s", clist_number_or_name);

		ret = bgp_show_ethernet_vpn(vty, NULL, show_type, com, SHOW_DISPLAY_STANDARD,
					    use_json(argc, argv), false);
		community_free(&com);
	}

	return ret;
}

/*
 * Display import RT mapping to VRFs (vty handler)
 * bgp_evpn: evpn bgp instance
 */
static void evpn_show_vrf_import_rts(struct vty *vty, struct bgp *bgp_evpn, json_object *json)
{
	struct bgp_evpn_vrf_fq_irt_node *fq_irt;
	struct bgp_evpn_vrf_wildcard_irt_node *wildcard_irt;

	/* Wildcard import RTs are shown before the fully-qualified ones. */
	frr_each (bgp_evpn_vrf_wildcard_irt, &bgp_evpn->vrf_wildcard_irt_nodes, wildcard_irt)
		display_vrf_wildcard_import_rt(vty, wildcard_irt, json);

	frr_each (bgp_evpn_vrf_fq_irt, &bgp_evpn->vrf_fq_irt_nodes, fq_irt)
		display_vrf_import_rt(vty, fq_irt, json);
}

/*
 * Display import RT mapping to VNIs (vty handler)
 */
static void evpn_show_l2vni_import_rts(struct vty *vty, struct bgp *bgp, json_object *json)
{
	struct bgp_evpn_l2vni_fq_irt_node *fq_irt;
	struct bgp_evpn_l2vni_wildcard_irt_node *wildcard_irt;

	/* Wildcard import RTs are shown before the fully-qualified ones. */
	frr_each (bgp_evpn_l2vni_wildcard_irt, &bgp->l2vni_wildcard_irt_nodes, wildcard_irt)
		display_l2vni_wildcard_import_rt(vty, wildcard_irt, json);

	frr_each (bgp_evpn_l2vni_fq_irt, &bgp->l2vni_fq_irt_nodes, fq_irt)
		display_l2vni_import_rt(vty, fq_irt, json);
}

/*
 * Display EVPN routes for all VNIs - vty handler.
 */
static void evpn_show_routes_vni_all(struct vty *vty, struct bgp *bgp, int type,
				     bool mac_table, const union sockunion *vtep_ip,
				     json_object *json, int detail)
{
	uint32_t num_vnis;
	struct vni_walk_ctx wctx;

	num_vnis = hashcount(bgp->evpn_bd_hash);
	if (!num_vnis)
		return;
	memset(&wctx, 0, sizeof(wctx));
	wctx.bgp = bgp;
	wctx.vty = vty;
	wctx.type = type;
	wctx.mac_table = mac_table;
	SET_IPADDR_NONE(&wctx.vtep_ip);
	if (vtep_ip) {
		if (sockunion_family(vtep_ip) == AF_INET)
			ipaddr_set_v4(&wctx.vtep_ip, vtep_ip->sin.sin_addr);
		else if (sockunion_family(vtep_ip) == AF_INET6)
			ipaddr_set_v6(&wctx.vtep_ip, &vtep_ip->sin6.sin6_addr);
	}
	wctx.json = json;
	wctx.detail = detail;
	hash_iterate(bgp->evpn_bd_hash,
		     (void (*)(struct hash_bucket *, void *))show_vni_routes_hash, &wctx);
}

/*
 * Display EVPN routes for all VNIs & all types - vty handler.
 */
static void evpn_show_routes_vni_all_type_all(struct vty *vty, struct bgp *bgp,
					      const union sockunion *vtep_ip,
					      json_object *json, int detail)
{
	uint32_t num_vnis;
	struct vni_walk_ctx wctx;

	num_vnis = hashcount(bgp->evpn_bd_hash);
	if (!num_vnis)
		return;

	memset(&wctx, 0, sizeof(struct vni_walk_ctx));
	wctx.bgp = bgp;
	wctx.vty = vty;
	SET_IPADDR_NONE(&wctx.vtep_ip);
	if (vtep_ip) {
		if (sockunion_family(vtep_ip) == AF_INET)
			ipaddr_set_v4(&wctx.vtep_ip, vtep_ip->sin.sin_addr);
		else if (sockunion_family(vtep_ip) == AF_INET6)
			ipaddr_set_v6(&wctx.vtep_ip, &vtep_ip->sin6.sin6_addr);
	}
	wctx.json = json;
	wctx.detail = detail;
	hash_iterate(bgp->evpn_bd_hash,
		     (void (*)(struct hash_bucket *, void *))show_vni_routes_all_hash, &wctx);
}

/*
 * Display EVPN routes for a VNI -- for specific type-3 route (vty handler).
 */
static void evpn_show_route_vni_multicast(struct vty *vty, struct bgp *bgp,
					  vni_t vni, struct ipaddr *orig_ip,
					  json_object *json)
{
	struct evpn_bd *vpn;
	struct prefix_evpn p;
	struct bgp_dest *dest BGP_DEST_AUTOUNLOCK = NULL;
	struct bgp_path_info *pi;
	uint32_t path_cnt = 0;
	afi_t afi;
	safi_t safi;
	json_object *json_paths = NULL;

	afi = AFI_L2VPN;
	safi = SAFI_EVPN;

	/* Locate VNI. */
	vpn = evpn_bd_lookup(bgp, vni);
	if (!vpn) {
		if (!json)
			vty_out(vty, "VNI not found\n");
		return;
	}

	/* See if route exists. */
	build_evpn_type3_prefix(&p, vpn->eth_tag, orig_ip);
	dest = evpn_bd_node_lookup(vpn, &p, NULL);
	if (!dest || !bgp_dest_has_bgp_path_info_data(dest)) {
		if (!json)
			vty_out(vty, "%% Network not in table\n");

		return;
	}

	if (json)
		json_paths = json_object_new_array();

	/* Prefix and num paths displayed once per prefix. */
	route_vty_out_detail_header(vty, bgp, dest, bgp_dest_get_prefix(dest),
				    NULL, afi, safi, json, false, true);

	/* Display each path for this prefix. */
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
		json_object *json_path = NULL;

		if (json)
			json_path = json_object_new_array();

		route_vty_out_detail(vty, bgp, dest, bgp_dest_get_prefix(dest), pi, afi, safi,
				     RPKI_NOT_BEING_USED, json_path, NULL, 0);

		if (json)
			json_object_array_add(json_paths, json_path);

		path_cnt++;
	}

	if (json) {
		if (path_cnt)
			json_object_object_add(json, "paths", json_paths);

		json_object_int_add(json, "numPaths", path_cnt);
	} else {
		vty_out(vty, "\nDisplayed %u paths for requested prefix\n",
			path_cnt);
	}
}

/*
 * Display EVPN routes for a VNI -- for specific MAC and/or IP (vty handler).
 * By definition, only matching type-2 route will be displayed.
 */
static void evpn_show_route_vni_macip(struct vty *vty, struct bgp *bgp,
				      vni_t vni, struct ethaddr *mac,
				      struct ipaddr *ip, json_object *json)
{
	struct evpn_bd *vpn;
	struct prefix_evpn p;
	struct prefix_evpn tmp_p;
	struct bgp_dest *dest BGP_DEST_AUTOUNLOCK = NULL;
	struct bgp_path_info *pi;
	uint32_t path_cnt = 0;
	afi_t afi;
	safi_t safi;
	json_object *json_paths = NULL;
	struct ethaddr empty_mac = {};
	struct ipaddr empty_ip = {};
	const struct prefix_evpn *evp;

	afi = AFI_L2VPN;
	safi = SAFI_EVPN;

	/* Locate VNI. */
	vpn = evpn_bd_lookup(bgp, vni);
	if (!vpn) {
		if (!json)
			vty_out(vty, "VNI not found\n");
		return;
	}

	build_evpn_type2_prefix(&p, vpn->eth_tag, mac ? mac : &empty_mac, ip ? ip : &empty_ip);

	/* See if route exists. Look for both non-sticky and sticky. */
	dest = evpn_bd_node_lookup(vpn, &p, NULL);
	if (!dest || !bgp_dest_has_bgp_path_info_data(dest)) {
		if (!json)
			vty_out(vty, "%% Network not in table\n");

		return;
	}

	/*
	 * MAC is per-path, we have to walk the path_info's and look for it
	 * first here.
	 */
	if (ip && !IS_IPADDR_NONE(ip) && mac) {
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
			if (memcmp(mac, evpn_type2_path_info_get_mac(pi),
				   sizeof(*mac)) == 0)
				break;
		}

		if (!pi) {
			if (!json)
				vty_out(vty, "%% Network not in table\n");
			return;
		}
	}

	if (json)
		json_paths = json_object_new_array();

	/* Prefix and num paths displayed once per prefix. */
	route_vty_out_detail_header(vty, bgp, dest, (struct prefix *)&p, NULL,
				    afi, safi, json, false, true);

	evp = (const struct prefix_evpn *)bgp_dest_get_prefix(dest);

	/* Display each path for this prefix. */
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
		json_object *json_path = NULL;

		/* skip non-matching MACs */
		if (ip && !IS_IPADDR_NONE(ip) && mac &&
		    memcmp(mac, evpn_type2_path_info_get_mac(pi), sizeof(*mac)) != 0)
			continue;

		if (json)
			json_path = json_object_new_array();

		/*
		 * VNI table MAC-IP prefixes don't have MAC so
		 * make sure it's set from path info
		 * here.
		 */
		if (is_evpn_prefix_ipaddr_none(evp)) {
			/* VNI MAC -> Global */
			evpn_type2_prefix_global_copy(&tmp_p, evp,
						      NULL /* mac */,
						      evpn_type2_path_info_get_ip(
							      pi));
		} else {
			/* VNI IP -> Global */
			evpn_type2_prefix_global_copy(&tmp_p, evp,
						      evpn_type2_path_info_get_mac(
							      pi),
						      NULL /* ip */);
		}

		route_vty_out_detail(vty, bgp, dest, (struct prefix *)&tmp_p, pi, afi, safi,
				     RPKI_NOT_BEING_USED, json_path, NULL, 0);

		if (json)
			json_object_array_add(json_paths, json_path);

		path_cnt++;
	}

	if (json) {
		if (path_cnt)
			json_object_object_add(json, "paths", json_paths);

		json_object_int_add(json, "numPaths", path_cnt);
	} else {
		vty_out(vty, "\nDisplayed %u paths for requested prefix\n",
			path_cnt);
	}
}

/* Disaplay EVPN routes for a ESI - VTY handler */
static void evpn_show_routes_esi(struct vty *vty, struct bgp *bgp,
				 esi_t *esi, json_object *json)
{
	struct bgp_evpn_es *es = NULL;

	/* locate the ES */
	es = bgp_evpn_es_find(esi);
	if (!es) {
		if (!json)
			vty_out(vty, "ESI not found\n");
		return;
	}

	show_esi_routes(bgp, es, vty, json);
}

/*
 * Display EVPN routes for a VNI - vty handler.
 * If 'type' is non-zero, only routes matching that type are shown.
 * If the vtep_ip is non zero, only routes behind that vtep are shown
 */
static void evpn_show_routes_vni(struct vty *vty, struct bgp *bgp, vni_t vni,
				 int type, bool mac_table,
				 const union sockunion *_vtep_ip, json_object *json)
{
	struct evpn_bd *vpn;
	struct ipaddr vtep_ip;

	/* Locate VNI. */
	vpn = evpn_bd_lookup(bgp, vni);
	if (!vpn) {
		if (!json)
			vty_out(vty, "VNI not found\n");
		return;
	}

	if (_vtep_ip && sockunion_family(_vtep_ip) == AF_INET)
		ipaddr_set_v4(&vtep_ip, _vtep_ip->sin.sin_addr);
	else if (_vtep_ip && sockunion_family(_vtep_ip) == AF_INET6)
		ipaddr_set_v6(&vtep_ip, &_vtep_ip->sin6.sin6_addr);
	else
		SET_IPADDR_NONE(&vtep_ip);

	/* Walk this VNI's route table and display appropriate routes. */
	show_vni_routes(bgp, vpn, vty, type, mac_table, &vtep_ip, json, 0);
}

/*
 * The answer of the import for a received MAC/IP route with an IP address or
 * IP prefix route, for each IP-VRF that imports by its route targets. It is
 * asked now and not remembered: a copy that differs from it is seen.
 */
static void evpn_route_vrf_import_show(struct vty *vty, struct bgp_path_info *pi, json_object *json)
{
	const struct prefix_evpn *evp = (const struct prefix_evpn *)bgp_dest_get_prefix(pi->net);
	json_object *json_vrfs, *json_vrf;
	enum evpn_vrf_import_answer answer;
	struct listnode *node;
	struct ethaddr rmac;
	struct bgp *bgp_vrf;
	const char *name;
	bool copy;

	if (pi->type != ZEBRA_ROUTE_BGP || pi->sub_type != BGP_ROUTE_NORMAL ||
	    (evp->prefix.route_type != BGP_EVPN_MAC_IP_ROUTE &&
	     evp->prefix.route_type != BGP_EVPN_IP_PREFIX_ROUTE) ||
	    !(is_evpn_prefix_ipaddr_v4(evp) || is_evpn_prefix_ipaddr_v6(evp)))
		return;

	if (!CHECK_FLAG(pi->flags, BGP_PATH_VALID)) {
		if (json)
			json_object_string_add(json, "vrfImportNotAsked", "pathNotValid");
		return;
	}

	json_vrfs = json ? json_object_new_array() : NULL;
	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp_vrf)) {
		if (!bgp_evpn_vrf_import_ask(bgp_vrf, pi, &answer, &rmac, &copy))
			continue;
		name = bgp_vrf->name ? bgp_vrf->name : VRF_DEFAULT_NAME;
		if (!json) {
			if (answer != EVPN_VRF_IMPORT)
				vty_out(vty, "      Not imported into VRF %s: %s\n", name,
					evpn_vrf_import_answer_text(answer));
			continue;
		}
		json_vrf = json_object_new_object();
		json_object_string_add(json_vrf, "vrf", name);
		json_object_string_add(json_vrf, "answer", evpn_vrf_import_answer_name(answer));
		if (answer == EVPN_VRF_IMPORT)
			json_object_string_addf(json_vrf, "routerMac", "%pEA", &rmac);
		json_object_boolean_add(json_vrf, "copy", copy);
		json_object_array_add(json_vrfs, json_vrf);
	}
	if (json)
		json_object_object_add(json, "vrfImport", json_vrfs);
}

/* One path of the EVPN table. json_paths: the array that gets its object. */
static void evpn_route_detail_show(struct vty *vty, struct bgp *bgp, struct bgp_dest *dest,
				   struct bgp_path_info *pi, json_object *json_paths)
{
	json_object *json = NULL;
	size_t n;

	route_vty_out_detail(vty, bgp, dest, bgp_dest_get_prefix(dest), pi, AFI_L2VPN, SAFI_EVPN,
			     RPKI_NOT_BEING_USED, json_paths, NULL, 0);
	if (json_paths) {
		n = json_object_array_length(json_paths);
		if (!n)
			return;
		json = json_object_array_get_idx(json_paths, n - 1);
	}
	evpn_route_vrf_import_show(vty, pi, json);
}

/*
 * Display BGP EVPN routing table -- across all RDs for a given IP
 * prefix (vty handler).
 */
static void evpn_show_route_rd_all_prefix(struct vty *vty, struct bgp *bgp,
					  struct prefix *ip_prefix, json_object *json)
{
	struct prefix_evpn p;
	struct bgp_table *table;
	struct bgp_rd_iter rd_it;
	struct bgp_dest *rn;
	struct bgp_path_info *pi;
	afi_t afi = AFI_L2VPN;
	safi_t safi = SAFI_EVPN;
	uint32_t prefix_cnt = 0, path_cnt = 0;
	struct bgp_table *rib = bgp->rib[afi][safi];

	build_type5_prefix_from_ip_prefix(&p, ip_prefix);

	for (table = bgp_rd_first(&rd_it, rib); table; table = bgp_rd_next(&rd_it)) {
		json_object *json_paths = NULL;
		json_object *json_rd = NULL;
		char rd_str[RD_ADDRSTRLEN];
		uint32_t local_path_cnt = 0;

		rn = bgp_node_lookup(table, (struct prefix *)&p);
		if (!rn)
			continue;
		if (!bgp_dest_has_bgp_path_info_data(rn)) {
			bgp_dest_unlock_node(rn);
			continue;
		}

		prefix_rd2str(&table->rd, rd_str, sizeof(rd_str), bgp->asnotation);

		if (json) {
			json_rd = json_object_new_object();
			json_paths = json_object_new_array();
		}

		bgp_evpn_show_route_rd_header(vty, bgp, &table->rd, json_rd, rd_str, RD_ADDRSTRLEN);

		route_vty_out_detail_header(vty, bgp, rn, bgp_dest_get_prefix(rn), &table->rd, afi,
					    safi, json_rd, false, false);

		for (pi = bgp_dest_get_bgp_path_info(rn); pi; pi = pi->next) {
			json_object *json_path = NULL;

			if (json)
				json_path = json_object_new_array();

			evpn_route_detail_show(vty, bgp, rn, pi, json_path);

			if (json)
				json_object_array_add(json_paths, json_path);

			local_path_cnt++;
		}

		path_cnt += local_path_cnt;

		if (json) {
			if (local_path_cnt) {
				json_object_object_add(json_rd, "paths", json_paths);
				json_object_object_add(json, rd_str, json_rd);
			} else {
				/* Defensive: parent-add was skipped, so
				 * release the per-iteration objects to
				 * avoid leaking them with the parent.
				 */
				json_object_free(json_paths);
				json_object_free(json_rd);
			}
		}

		if (local_path_cnt)
			prefix_cnt++;

		bgp_dest_unlock_node(rn);
	}

	if (json) {
		json_object_int_add(json, "numPrefix", prefix_cnt);
		json_object_int_add(json, "numPaths", path_cnt);
	} else {
		if (prefix_cnt == 0)
			vty_out(vty, "%% Network not in table\n");
		else
			vty_out(vty, "\nDisplayed %u prefixes (%u paths)\n", prefix_cnt, path_cnt);
	}
}


/*
 * Display BGP EVPN routing table -- for specific RD and MAC and/or
 * IP (vty handler). By definition, only matching type-2 route will be
 * displayed.
 */
static void evpn_show_route_rd_macip(struct vty *vty, struct bgp *bgp,
				     struct prefix_rd *prd, struct ethaddr *mac,
				     struct ipaddr *ip, json_object *json)
{
	struct prefix_evpn p;
	struct bgp_dest *dest BGP_DEST_AUTOUNLOCK = NULL;
	struct bgp_path_info *pi;
	afi_t afi;
	safi_t safi;
	uint32_t path_cnt = 0;
	json_object *json_paths = NULL;

	afi = AFI_L2VPN;
	safi = SAFI_EVPN;

	/* See if route exists. Look for both non-sticky and sticky. */
	build_evpn_type2_prefix(&p, 0, mac, ip);
	dest = bgp_safi_node_lookup(bgp->rib[afi][safi], safi,
				    (struct prefix *)&p, prd);
	if (!dest || !bgp_dest_has_bgp_path_info_data(dest)) {
		if (!json)
			vty_out(vty, "%% Network not in table\n");

		return;
	}

	/* Prefix and num paths displayed once per prefix. */
	route_vty_out_detail_header(vty, bgp, dest, bgp_dest_get_prefix(dest),
				    prd, afi, safi, json, false, false);

	if (json)
		json_paths = json_object_new_array();

	/* Display each path for this prefix. */
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
		json_object *json_path = NULL;

		if (json)
			json_path = json_object_new_array();

		evpn_route_detail_show(vty, bgp, dest, pi, json_path);

		if (json)
			json_object_array_add(json_paths, json_path);

		path_cnt++;
	}

	if (json) {
		if (path_cnt)
			json_object_object_add(json, "paths", json_paths);
		json_object_int_add(json, "numPaths", path_cnt);
	} else {
		vty_out(vty, "\nDisplayed %u paths for requested prefix\n",
			path_cnt);
	}
}

/*
 * Display BGP EVPN routing table -- for specific RD and prefix
 * (vty handler). By definition, only matching type-5 route will be
 * displayed.
 */
static void evpn_show_route_rd_prefix(struct vty *vty, struct bgp *bgp, struct prefix_rd *prd,
				      struct prefix *ip_prefix, json_object *json)
{
	struct prefix_evpn p;
	struct bgp_dest *rn BGP_DEST_AUTOUNLOCK = NULL;
	struct bgp_path_info *pi;
	afi_t afi;
	safi_t safi;
	uint32_t path_cnt = 0;
	json_object *json_paths = NULL;

	afi = AFI_L2VPN;
	safi = SAFI_EVPN;

	/* Build type-5 prefix. */
	build_type5_prefix_from_ip_prefix(&p, ip_prefix);

	/* See if route exists. */
	rn = bgp_safi_node_lookup(bgp->rib[afi][safi], safi, (struct prefix *)&p, prd);
	if (!rn || !bgp_dest_has_bgp_path_info_data(rn)) {
		if (!json)
			vty_out(vty, "%% Network not in table\n");
		return;
	}

	/* Prefix and num paths displayed once per prefix. */
	route_vty_out_detail_header(vty, bgp, rn, bgp_dest_get_prefix(rn), prd, afi, safi, json,
				    false, false);

	if (json)
		json_paths = json_object_new_array();

	/* Display each path for this prefix. */
	for (pi = bgp_dest_get_bgp_path_info(rn); pi; pi = pi->next) {
		json_object *json_path = NULL;

		if (json)
			json_path = json_object_new_array();

		evpn_route_detail_show(vty, bgp, rn, pi, json_path);

		if (json)
			json_object_array_add(json_paths, json_path);

		path_cnt++;
	}

	if (json) {
		if (path_cnt)
			json_object_object_add(json, "paths", json_paths);
		json_object_int_add(json, "numPaths", path_cnt);
	} else {
		vty_out(vty, "\nDisplayed %u paths for requested prefix\n", path_cnt);
	}
}

/*
 * Display BGP EVPN routing table -- for specific RD (vty handler)
 * If 'type' is non-zero, only routes matching that type are shown.
 */
static void evpn_show_route_rd(struct vty *vty, struct bgp *bgp, struct prefix_rd *prd, int type,
			       json_object *json, bool brief)
{
	struct bgp_table *table;
	struct bgp_dest *dest;
	struct bgp_path_info *pi;
	int rd_header = 1;
	afi_t afi;
	safi_t safi;
	uint32_t prefix_cnt, path_cnt, rd_prefix_cnt;
	json_object *json_rd = NULL;
	json_object *json_rd_prefixes = NULL;
	int add_rd_to_json = 0;
	int prefix_path_count, multi_path_count;
	bool best_path_selected;

	afi = AFI_L2VPN;
	safi = SAFI_EVPN;
	prefix_cnt = path_cnt = rd_prefix_cnt = 0;

	table = bgp_rd_table_lookup(bgp->rib[afi][safi], prd);
	if (!table)
		return;

	if (json) {
		json_rd = json_object_new_object();
		if (brief) {
			/*
			 * Brief output: keep RD object as a struct of named
			 * fields. Per-prefix entries live in their own
			 * "prefixes" sub-object so the collection is not
			 * mixed with scalar metadata like "numPrefixes".
			 */
			json_rd_prefixes = json_object_new_object();
		} else {
			json_object_string_addf(json_rd, "rd", BGP_RD_AS_FORMAT(bgp->asnotation),
						prd);
		}
	}

	/* Display all prefixes with this RD. */
	for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest)) {
		const struct prefix_evpn *evp =
			(const struct prefix_evpn *)bgp_dest_get_prefix(dest);
		json_object *json_prefix = NULL;
		json_object *json_paths = NULL;
		json_object *json_flags = NULL; /* contains flags under a prefix */
		int add_prefix_to_json = 0;

		if (type && evp->prefix.route_type != type)
			continue;

		if (json)
			json_prefix = json_object_new_object();

		pi = bgp_dest_get_bgp_path_info(dest);
		if (pi) {
			/* RD header and legend - once overall. */
			if (rd_header && !json) {
				vty_out(vty,
					"EVPN type-1 prefix: [1]:[EthTag]:[ESI]:[IPlen]:[VTEP-IP]:[Frag-id]\n");
				vty_out(vty,
					"EVPN type-2 prefix: [2]:[EthTag]:[MAClen]:[MAC]\n");
				vty_out(vty,
					"EVPN type-3 prefix: [3]:[EthTag]:[IPlen]:[OrigIP]\n");
				vty_out(vty,
					"EVPN type-4 prefix: [4]:[ESI]:[IPlen]:[OrigIP]\n");
				vty_out(vty,
					"EVPN type-5 prefix: [5]:[EthTag]:[IPlen]:[IP]\n\n");
				rd_header = 0;
			}

			if (!brief)
				/* Prefix and num paths displayed once per prefix. */
				route_vty_out_detail_header(vty, bgp, dest,
							    bgp_dest_get_prefix(dest), prd, afi,
							    safi, json_prefix, false, false);

			prefix_cnt++;
			rd_prefix_cnt++;
		}

		prefix_path_count = 0;
		best_path_selected = false;
		multi_path_count = 0;
		if (json && !brief)
			json_paths = json_object_new_array();

		/* Display each path for this prefix. */
		for (; pi; pi = pi->next) {
			json_object *json_path = NULL;

			if (!brief) {
				if (json)
					json_path = json_object_new_array();

				evpn_route_detail_show(vty, bgp, dest, pi, json_path);

				if (json)
					json_object_array_add(json_paths, json_path);
			}

			path_cnt++;
			add_prefix_to_json = 1;
			add_rd_to_json = 1;

			prefix_path_count++;
			if (CHECK_FLAG(pi->flags, BGP_PATH_MULTIPATH))
				multi_path_count++;
			if (bgp_path_is_selected(pi))
				best_path_selected = true;
		}

		if (json) {
			json_object_int_add(json_prefix, "pathCount", prefix_path_count);
			/* add +1 to the multipath count because it does
			 * not include the best path itself
			 */
			if (best_path_selected)
				json_object_int_add(json_prefix, "multiPathCount",
						    multi_path_count + 1);
			else
				json_object_int_add(json_prefix, "multiPathCount",
						    multi_path_count);

			if (add_prefix_to_json) {
				if (!brief)
					json_object_object_add(json_prefix, "paths", json_paths);

				json_flags = json_object_new_object();
				json_object_boolean_add(json_flags, "bestPathExists",
							best_path_selected);
				json_object_object_add(json_prefix, "flags", json_flags);

				if (brief)
					json_object_object_addf(json_rd_prefixes, json_prefix,
								"%pFX", evp);
				else
					json_object_object_addf(json_rd, json_prefix, "%pFX", evp);
			} else {
				if (!brief) {
					json_object_free(json_paths);
					json_paths = NULL;
				}
				json_object_free(json_prefix);
				json_object_free(json_flags);
				json_prefix = NULL;
				json_flags = NULL;
			}
		}
	}

	if (json) {
		if (add_rd_to_json) {
			if (brief) {
				json_object_int_add(json_rd, "numPrefixes", rd_prefix_cnt);
				json_object_object_add(json_rd, "prefixes", json_rd_prefixes);
				json_rd_prefixes = NULL;
			}
			json_object_object_addf(
				json, json_rd,
				BGP_RD_AS_FORMAT(bgp->asnotation), prd);
		} else {
			json_object_free(json_rd);
			json_rd = NULL;
			if (json_rd_prefixes) {
				json_object_free(json_rd_prefixes);
				json_rd_prefixes = NULL;
			}
		}

		if (!brief) {
			json_object_int_add(json, "numPrefix", prefix_cnt);
			json_object_int_add(json, "numPaths", path_cnt);
		}
	} else {
		if (prefix_cnt == 0)
			vty_out(vty, "No prefixes exist with this RD%s\n",
				type ? " (of requested type)" : "");
		else
			vty_out(vty,
				"\nDisplayed %u prefixes (%u paths) with this RD%s\n",
				prefix_cnt, path_cnt,
				type ? " (of requested type)" : "");
	}
}

/*
 * Display BGP EVPN routing table -- all RDs and MAC and/or IP
 * (vty handler).  Only matching type-2 routes will be displayed.
 */
static void evpn_show_route_rd_all_macip(struct vty *vty, struct bgp *bgp,
					 struct ethaddr *mac, struct ipaddr *ip,
					 json_object *json)
{
	struct bgp_rd_iter rd_it;
	struct bgp_table *table;
	struct bgp_dest *dest;
	struct bgp_path_info *pi;
	afi_t afi = AFI_L2VPN;
	safi_t safi = SAFI_EVPN;
	uint32_t prefix_cnt, path_cnt;
	prefix_cnt = path_cnt = 0;

	/* EVPN routing table is a 2-level table with the first level being
	 * the RD. We need to look in every RD we know about.
	 */
	for (table = bgp_rd_first(&rd_it, bgp->rib[afi][safi]); table;
	     table = bgp_rd_next(&rd_it)) {
		json_object *json_paths = NULL;  /* paths array for prefix */
		json_object *json_prefix = NULL; /* prefix within an RD */
		json_object *json_rd = NULL;     /* holds all prefixes for RD */
		char rd_str[RD_ADDRSTRLEN];
		int add_rd_to_json = 0;
		struct prefix_evpn ep;

		prefix_rd2str(&table->rd, rd_str, sizeof(rd_str), bgp->asnotation);

		/* Construct an RT-2 from the user-supplied mac(ip),
		 * then search the l2vpn evpn table for it.
		 */
		build_evpn_type2_prefix(&ep, 0, mac, ip);
		dest = bgp_node_lookup(table, (struct prefix *)&ep);
		if (!dest)
			continue;

		if (json)
			json_rd = json_object_new_object();

		const struct prefix *p = bgp_dest_get_prefix(dest);

		pi = bgp_dest_get_bgp_path_info(dest);
		if (pi) {
			/* RD header - per RD. */
			bgp_evpn_show_route_rd_header(vty, bgp, &table->rd, json_rd, rd_str,
						      RD_ADDRSTRLEN);
			prefix_cnt++;
		}

		if (json) {
			json_prefix = json_object_new_object();
			json_paths = json_object_new_array();
			json_object_string_addf(json_prefix, "prefix", "%pFX",
						p);
			json_object_int_add(json_prefix, "prefixLen",
					    p->prefixlen);
		} else
			/* Prefix and num paths displayed once per prefix. */
			route_vty_out_detail_header(vty, bgp, dest, p, &table->rd, AFI_L2VPN,
						    SAFI_EVPN, json_prefix, false, false);

		/* For EVPN, the prefix is displayed for each path (to
		 * fit in with code that already exists).
		 */
		for (; pi; pi = pi->next) {
			json_object *json_path = NULL;

			add_rd_to_json = 1;
			path_cnt++;

			if (json)
				json_path = json_object_new_array();

			evpn_route_detail_show(vty, bgp, dest, pi, json_path);

			if (json)
				json_object_array_add(json_paths, json_path);
			else
				vty_out(vty, "\n");
		}

		if (json) {
			json_object_object_add(json_prefix, "paths",
					       json_paths);
			json_object_object_addf(json_rd, json_prefix, "%pFX",
						p);
			if (add_rd_to_json)
				json_object_object_add(json, rd_str, json_rd);
			else {
				json_object_free(json_rd);
				json_rd = NULL;
			}
		}

		bgp_dest_unlock_node(dest);
	}

	if (json) {
		json_object_int_add(json, "numPrefix", prefix_cnt);
		json_object_int_add(json, "numPaths", path_cnt);
	} else {
		if (prefix_cnt == 0) {
			vty_out(vty, "No Matching EVPN prefixes exist\n");
		} else {
			vty_out(vty, "Displayed %u prefixes (%u paths)\n",
				prefix_cnt, path_cnt);
		}
	}
}

/*
 * Display BGP EVPN routing table - all routes (vty handler).
 * If 'type' is non-zero, only routes matching that type are shown.
 */
/*
 * The routes of bgp's EVPN table: of the given route type (0: every one),
 * changed at or after min_version (0: whenever), with self_orig bgp's own.
 */
static void evpn_show_all_routes(struct vty *vty, struct bgp *bgp, int type, uint64_t min_version,
				 json_object *json, int detail, bool self_orig, bool brief)
{
	struct bgp_rd_iter rd_it;
	struct bgp_table *table;
	struct bgp_dest *dest;
	struct bgp_path_info *pi;
	int header = detail ? 0 : 1;
	int rd_header;
	afi_t afi;
	safi_t safi;
	uint32_t prefix_cnt, path_cnt, rd_prefix_cnt;
	int first = true;
	int prefix_path_count;
	bool best_path_selected;

	afi = AFI_L2VPN;
	safi = SAFI_EVPN;
	prefix_cnt = 0;
	path_cnt = 0;

	/* EVPN routing table is a 2-level table with the first level being
	 * the RD.
	 */
	for (table = bgp_rd_first(&rd_it, bgp->rib[afi][safi]); table;
	     table = bgp_rd_next(&rd_it)) {
		char rd_str[RD_ADDRSTRLEN];
		json_object *json_rd = NULL; /* contains routes for an RD */
		int add_rd_to_json = 0;
		uint64_t tbl_ver;

		tbl_ver = bgp_table_version(table);
		prefix_rd2str(&table->rd, rd_str, sizeof(rd_str), bgp->asnotation);

		if (json) {
			if (first) {
				vty_out(vty, "\"%s\":", rd_str);
				first = false;
			} else {
				vty_out(vty, ",\"%s\":", rd_str);
			}
			json_rd = json_object_new_object();
		}

		rd_header = 1;
		rd_prefix_cnt = 0;

		/* Display all prefixes for an RD */
		for (dest = bgp_table_top(table); dest;
		     dest = bgp_route_next(dest)) {
			json_object *json_prefix =
				NULL; /* contains prefix under a RD */
			json_object *json_paths =
				NULL; /* array of paths under a prefix*/
			json_object *json_flags = NULL;
			const struct prefix_evpn *evp =
				(const struct prefix_evpn *)bgp_dest_get_prefix(
					dest);
			int add_prefix_to_json = 0;
			const struct prefix *p = bgp_dest_get_prefix(dest);

			if (type && evp->prefix.route_type != type)
				continue;

			if (dest->version < min_version)
				continue;

			pi = bgp_dest_get_bgp_path_info(dest);
			if (pi) {
				if (self_orig && (pi->peer != bgp->peer_self))
					continue;

				/* Overall header/legend displayed once. */
				if (header) {
					bgp_evpn_show_route_header(vty, bgp,
								   tbl_ver,
								   json);
					if (!json)
						vty_out(vty,
							"%19s Extended Community\n"
							, " ");
					header = 0;
				}

				/* RD header - per RD. */
				if (rd_header && !brief) {
					bgp_evpn_show_route_rd_header(vty, bgp, &table->rd, json_rd,
								      rd_str, RD_ADDRSTRLEN);
					rd_header = 0;
				}

				prefix_cnt++;
				rd_prefix_cnt++;
			}

			prefix_path_count = 0;
			best_path_selected = false;
			if (json) {
				json_prefix = json_object_new_object();
				if (!brief) {
					json_paths = json_object_new_array();
					json_object_string_addf(json_prefix, "prefix", "%pFX", p);
					json_object_int_add(json_prefix, "prefixLen", p->prefixlen);
				}
			}

			/* Prefix and num paths displayed once per prefix. */
			if (detail && !brief)
				route_vty_out_detail_header(vty, bgp, dest,
							    bgp_dest_get_prefix(dest), &table->rd,
							    AFI_L2VPN, SAFI_EVPN, json_prefix,
							    false, false);

			/* For EVPN, the prefix is displayed for each path (to
			 * fit in
			 * with code that already exists).
			 */
			for (; pi; pi = pi->next) {
				json_object *json_path = NULL;

				path_cnt++;
				add_prefix_to_json = 1;
				add_rd_to_json = 1;

				if (!brief) {
					if (json)
						json_path = json_object_new_array();

					if (detail) {
						evpn_route_detail_show(vty, bgp, dest, pi,
								       json_path);
					} else
						route_vty_out(vty, p, pi, 0, NULL, SAFI_EVPN,
							      json_path, false, rd_str);

					if (json)
						json_object_array_add(json_paths, json_path);
				}

				prefix_path_count++;
				if (bgp_path_is_selected(pi))
					best_path_selected = true;
			}

			if (json) {
				json_object_int_add(json_prefix, "pathCount", prefix_path_count);
				json_object_int_add(json_prefix, "multiPathCount",
						    best_path_selected
							    ? bgp_path_info_mpath_count(dest)
							    : 0);
				if (add_prefix_to_json) {
					if (!brief)
						json_object_object_add(json_prefix, "paths",
								       json_paths);

					json_flags = json_object_new_object();
					json_object_boolean_add(json_flags, "bestPathExists",
								best_path_selected);
					json_object_object_add(json_prefix, "flags", json_flags);
					json_object_object_addf(json_rd,
								json_prefix,
								"%pFX", p);
				} else {
					json_object_free(json_prefix);
					if (json_paths)
						json_object_free(json_paths);
					json_prefix = NULL;
					json_paths = NULL;
				}
			}
		}

		/* Set numRoutes once per RD after the prefix loop */
		if (json && add_rd_to_json)
			json_object_int_add(json_rd, "numRoutes", rd_prefix_cnt);

		if (json) {
			if (add_rd_to_json) {
				vty_json_no_pretty(vty, json_rd);
			} else {
				vty_out(vty, "{}");
				json_object_free(json_rd);
			}
		}
	}

	if (brief)
		return;

	if (json) {
		/* at least one prefix was printed */
		if (!first)
			vty_out(vty, ",");
		vty_out(vty, "\"numPrefix\":%u", prefix_cnt);
		vty_out(vty, ",\"numPaths\":%u", path_cnt);
	} else {
		if (prefix_cnt == 0) {
			vty_out(vty, "No EVPN prefixes %sexist\n",
				type ? "(of requested type) " : "");
		} else {
			vty_out(vty, "\nDisplayed %u prefixes (%u paths)%s\n",
				prefix_cnt, path_cnt,
				type ? " (of requested type)" : "");
		}
	}
}

/*
 * The EVPN table of bgp for bgp_show(): every route type, the routes
 * changed at or after min_version (0: whenever), with self_orig bgp's own.
 */
int bgp_evpn_show_all_routes(struct vty *vty, struct bgp *bgp, uint64_t min_version,
			     bool self_orig, bool use_json, bool detail)
{
	json_object *json = NULL;

	if (use_json) {
		json = json_object_new_object();
		vty_out(vty, "{\n");
	}

	evpn_show_all_routes(vty, bgp, 0, min_version, json, detail, self_orig, false);

	if (use_json) {
		vty_out(vty, "}\n");
		json_object_free(json);
	}

	return CMD_SUCCESS;
}

/*
 * Display specified VNI (vty handler)
 */
static void evpn_show_vni(struct vty *vty, struct bgp *bgp, vni_t vni,
			  json_object *json)
{
	uint8_t found = 0;
	struct evpn_bd *vpn;

	vpn = evpn_bd_lookup(bgp, vni);
	if (vpn) {
		found = 1;
		display_l2vni(vty, vpn, json);
	} else {
		struct bgp *bgp_temp;
		struct listnode *node = NULL;

		for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp_temp)) {
			if (bgp_temp->l3vni == vni) {
				found = 1;
				display_l3vni(vty, bgp_temp, json);
			}
		}
	}

	if (!found && !json) {
		vty_out(vty, "VNI not found\n");
		return;
	}
}

/*
 * Display a VNI (upon user query).
 */
static void evpn_show_all_vnis(struct vty *vty, struct bgp *bgp, json_object *json)
{
	void *args[2];
	struct bgp *bgp_temp = NULL;
	struct listnode *node;


	if (!json) {
		vty_out(vty, "Flags: * - Kernel\n");
		vty_out(vty, "  %-10s %-4s %-21s %-25s %-25s %-25s %-37s\n", "VNI", "Type", "RD",
			"Import RT", "Export RT", "MAC-VRF Site-of-Origin", "Tenant VRF");
	}

	/* print all L3 VNIs */
	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp_temp))
		show_l3vni_entry(vty, bgp_temp, json);

	/* print all L2 VNIs */
	args[0] = vty;
	args[1] = json;
	hash_iterate(bgp->evpn_bd_hash, (void (*)(struct hash_bucket *, void *))show_l2vni_entry,
		     args);
}

/* The add-mode keyword written back for an auto route-target setting, or
 * NULL when nothing should be written (implicit default). Shared by the
 * VRF and per-VNI configuration writers.
 */
static const char *bgp_evpn_autort_mode_str(enum bgp_evpn_autort_cfgd autort)
{
	switch (autort) {
	case BGP_EVPN_AUTORT_ADD_ALWAYS:
		return "add-always";
	case BGP_EVPN_AUTORT_ADD_NEVER:
		return "add-never";
	case BGP_EVPN_AUTORT_ADD_IF_NO_MANUAL:
		return "add-if-no-manual";
	case BGP_EVPN_AUTORT_NOT_CFGD:
		return NULL;
	}

	return NULL;
}

static void write_vni_config(struct vty *vty, struct evpn_bd *vpn)
{
	struct bgp_evpn_rt_config *rt_config = vpn->evi->rt_config;
	struct bgp_evpn_cfgd_rt *cfgd_rt;
	const char *autort_mode_str;
	char rt_buf[RT_ADDRSTRLEN];

	if (evpn_bd_is_configured(vpn)) {
		vty_out(vty, "  vni %u\n", vpn->vni);
		if (evpn_bd_is_rd_configured(vpn))
			vty_out(vty, "   rd %s\n", vpn->evi->prd_pretty);

		/* The mode of the VNI as configured: it applies whatever the
		 * global mode becomes.
		 */
		if (vpn->vxlan_flood_ctrl == VXLAN_FLOOD_DISABLED)
			vty_out(vty, "   flooding disable\n");
		else if (vpn->vxlan_flood_ctrl == VXLAN_FLOOD_HEAD_END_REPL)
			vty_out(vty, "   flooding head-end-replication\n");

		frr_each (bgp_evpn_cfgd_rt_slu, &rt_config->cfgd_import, cfgd_rt) {
			bgp_evpn_format_cfgd_rt(rt_buf, sizeof(rt_buf), cfgd_rt);
			vty_out(vty, "   route-target import %s\n", rt_buf);
		}

		autort_mode_str = bgp_evpn_autort_mode_str(rt_config->autort_cfgd_import);
		if (autort_mode_str)
			vty_out(vty, "   auto-route-target import %s\n", autort_mode_str);

		frr_each (bgp_evpn_cfgd_rt_slu, &rt_config->cfgd_export, cfgd_rt) {
			bgp_evpn_format_cfgd_rt(rt_buf, sizeof(rt_buf), cfgd_rt);
			vty_out(vty, "   route-target export %s\n", rt_buf);
		}

		autort_mode_str = bgp_evpn_autort_mode_str(rt_config->autort_cfgd_export);
		if (autort_mode_str)
			vty_out(vty, "   auto-route-target export %s\n", autort_mode_str);

		if (vpn->advertise_subnet)
			vty_out(vty, "   advertise-subnet\n");

		vty_out(vty, "  exit-vni\n");
	}
}

#include "bgpd/bgp_evpn_vty_clippy.c"

/*
 * The EVPN instance of a show command, or NULL once the command has answered
 * that there is none: nothing in the text form, an empty object for JSON, as
 * when the instance has nothing to show. The show commands take the instance
 * only from here, so none of them ends without an answer when it is missing.
 */
static struct bgp *evpn_show_instance(struct vty *vty, bool uj)
{
	struct bgp *bgp = bgp_model_evpn_show_instance();

	if (!bgp && uj)
		vty_json_empty(vty, NULL);
	return bgp;
}

/*
 * End a show command on a path that has nothing to show and no message in
 * the text form: an empty object for JSON.
 */
static int evpn_show_nothing(struct vty *vty, bool uj)
{
	if (uj)
		vty_json_empty(vty, NULL);
	return CMD_WARNING;
}

DEFPY(show_ip_bgp_l2vpn_evpn_neighbor_routes,
      show_ip_bgp_l2vpn_evpn_neighbor_routes_cmd,
      "show [ip] bgp l2vpn evpn neighbors <A.B.C.D|X:X::X:X|WORD>$neighbor routes [json$uj [brief$brief]]",
      SHOW_STR
      IP_STR
      BGP_STR
      L2VPN_HELP_STR
      EVPN_HELP_STR
      "Detailed information on TCP and BGP neighbor connections\n"
      "IPv4 Neighbor to display information about\n"
      "IPv6 Neighbor to display information about\n"
      "Neighbor on BGP configured interface\n"
      "Display routes learned from neighbor\n"
      JSON_STR
      "Brief information on EVPN routes\n")
{
	struct bgp *bgp = evpn_show_neighbor_instance(vty, neighbor, uj);
	struct peer *peer;

	if (!bgp)
		return CMD_WARNING;
	peer = peer_lookup_in_view(vty, bgp, neighbor, uj);
	if (!peer)
		return CMD_WARNING;

	if (!peer->afc[AFI_L2VPN][SAFI_EVPN])
		return vty_show_refuse(vty, uj, "No such neighbor or address family");

	return bgp_show_ethernet_vpn(vty, NULL, bgp_show_type_neighbor, peer,
				     SHOW_DISPLAY_STANDARD, uj, brief);
}

/* The EVPN settings of the bgpd process, in the global part of the configuration */
void bgp_evpn_config_write_global(struct vty *vty)
{
	enum bgp_evpn_malformed_route_handling handling = bgp_evpn_malformed_route_handling_get();

	if (handling != EVPN_MALFORMED_WITHDRAW_SINGLE_NLRI)
		vty_out(vty, "bgp evpn malformed-route-handling %s\n",
			bgp_evpn_malformed_route_handling_name(handling));
}

/* The EVPN settings of the bgpd process, for `show bgp router [json]` */
void bgp_evpn_show_global(struct vty *vty, json_object *json)
{
	const char *handling =
		bgp_evpn_malformed_route_handling_name(bgp_evpn_malformed_route_handling_get());

	if (json)
		json_object_string_add(json, "evpnMalformedRouteHandling", handling);
	else
		vty_out(vty, "EVPN malformed route handling: %s\n", handling);
}

DEFPY (show_bgp_vrf_unicast_skip_evpn_imported,
       show_bgp_vrf_unicast_skip_evpn_imported_cmd,
       "show bgp vrf VRFNAME$vrf_name <ipv4|ipv6>$afi_str unicast "
       "<A.B.C.D/M|X:X::X:X/M>$prefix skip-evpn-imported [json$json]",
       SHOW_STR
       BGP_STR
       "VRF\n"
       "VRF name\n"
       BGP_AFI_HELP_STR
       "Unicast\n"
       "IPv4 prefix\n"
       "IPv6 prefix\n"
       "Display paths suppressed by skip-evpn-imported\n"
       JSON_STR)
{
	struct bgp *bgp_vrf;
	struct bgp_table *table;
	struct bgp_dest *dest;
	struct bgp_path_info *pi;
	json_object *json_out;
	json_object *json_paths = NULL;
	afi_t afi = strmatch(afi_str, "ipv4") ? AFI_IP : AFI_IP6;
	unsigned int count = 0;
	bool use_json = !!json;

	if (family2afi(prefix->family) != afi) {
		if (use_json)
			vty_json_empty(vty, NULL);
		else
			vty_out(vty, "%% Invalid %s prefix\n", afi_str);
		return CMD_WARNING;
	}

	bgp_vrf = strmatch(vrf_name, VRF_DEFAULT_NAME)
			  ? bgp_get_default()
			  : bgp_lookup_by_name(vrf_name);
	if (!bgp_vrf) {
		if (use_json)
			vty_json_empty(vty, NULL);
		else
			vty_out(vty, "%% Specified BGP instance not found\n");
		return CMD_WARNING;
	}

	/* If the feature knob itself is not enabled, nothing is suppressed by it. */
	if (!CHECK_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN],
			afi == AFI_IP ? BGP_L2VPN_EVPN_SUPPRESS_IPV4_IMPORT_FROM_EVPN
				      : BGP_L2VPN_EVPN_SUPPRESS_IPV6_IMPORT_FROM_EVPN))
		goto not_suppressed;

	table = bgp_vrf->rib[afi][SAFI_UNICAST];
	if (!table)
		goto not_suppressed;

	/* Look up the exact prefix */
	dest = bgp_node_lookup(table, prefix);
	if (!dest || !bgp_dest_has_bgp_path_info_data(dest)) {
		if (dest)
			bgp_dest_unlock_node(dest);
		if (use_json)
			vty_json_empty(vty, NULL);
		else
			vty_out(vty, "%% Network not in table\n");
		return CMD_SUCCESS;
	}

	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
		if (!CHECK_FLAG(pi->flags, BGP_PATH_EVPN_TYPE5_SKIP_IMPORTED) ||
		    CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
			continue;

		/* Allocate the array only once a path matches, so the no-match
		 * case below has nothing to release.
		 */
		if (!count) {
			if (use_json) {
				json_paths = json_object_new_array();
			} else {
				vty_out(vty,
					"EVPN Type-5 export suppressed by skip-evpn-imported\n\n");
				route_vty_out_detail_header(vty, bgp_vrf, dest,
							    bgp_dest_get_prefix(dest), NULL, afi,
							    SAFI_UNICAST, NULL, false, false);
			}
		}
		route_vty_out_detail(vty, bgp_vrf, dest,
				     bgp_dest_get_prefix(dest), pi, afi, SAFI_UNICAST,
				     RPKI_NOT_BEING_USED, json_paths, NULL, 0);
		count++;
	}

	bgp_dest_unlock_node(dest);

	if (!count)
		goto not_suppressed;

	if (use_json) {
		json_out = json_object_new_object();
		json_object_string_addf(json_out, "prefix", "%pFX", prefix);
		json_object_int_add(json_out, "pathCount", count);
		json_object_object_add(json_out, "paths", json_paths);
		return vty_json(vty, json_out);
	}

	vty_out(vty, "\nDisplayed %u suppressed path%s\n", count,
		count == 1 ? "" : "s");
	return CMD_SUCCESS;

not_suppressed:
	if (use_json)
		vty_json_empty(vty, NULL);
	else
		vty_out(vty,
			"No paths for this prefix are suppressed by skip-evpn-imported\n");
	return CMD_SUCCESS;
}

/*
 * Display VNI information - for all or a specific VNI
 */
DEFPY(show_bgp_l2vpn_evpn_vni,
      show_bgp_l2vpn_evpn_vni_cmd,
      "show bgp l2vpn evpn vni [" CMD_VNI_RANGE "$vni] [json$uj]",
      SHOW_STR
      BGP_STR
      L2VPN_HELP_STR
      EVPN_HELP_STR
      "Show VNI\n"
      "VNI number\n"
      JSON_STR)
{
	struct bgp *bgp_evpn;
	json_object *json = NULL;
	uint32_t num_l2vnis = 0;
	uint32_t num_l3vnis = 0;
	uint32_t num_vnis = 0;
	struct listnode *node = NULL;
	struct bgp *bgp_temp = NULL;

	bgp_evpn = evpn_show_instance(vty, uj);
	if (!bgp_evpn)
		return CMD_WARNING;

	if (uj)
		json = json_object_new_object();

	if (!vni_str) {
		num_l2vnis = hashcount(bgp_evpn->evpn_bd_hash);

		for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp_temp)) {
			if (bgp_temp->l3vni)
				num_l3vnis++;
		}
		num_vnis = num_l2vnis + num_l3vnis;
		if (uj) {
			json_object_string_add(json, "advertiseAllVnis",
					       bgp_evpn->evpn_attachment ? "Enabled" : "Disabled");
			/* the instance with the EVPN role, by its VRF */
			json_object_string_add(json, "evpnInstance",
					       bgp_evpn->inst_type == BGP_INSTANCE_TYPE_DEFAULT
						       ? VRF_DEFAULT_NAME
						       : bgp_evpn->name);
			json_object_string_add(
				json, "flooding",
				bgp_evpn->vxlan_flood_ctrl ==
						VXLAN_FLOOD_HEAD_END_REPL
					? "Head-end replication"
					: "Disabled");
			json_object_string_add(json, "vxlanFlooding",
					       bgp_evpn->vxlan_flood_ctrl ==
							       VXLAN_FLOOD_HEAD_END_REPL
						       ? "Enabled"
						       : "Disabled");
			json_object_int_add(json, "numVnis", num_vnis);
			json_object_int_add(json, "numL2Vnis", num_l2vnis);
			json_object_int_add(json, "numL3Vnis", num_l3vnis);
			json_object_int_add(json, "waitingForImport",
					    bgp_evpn_import_open(bgp_evpn));
		} else {
			vty_out(vty, "Advertise All VNI flag: %s\n",
				bgp_evpn->evpn_attachment ? "Enabled" : "Disabled");
			vty_out(vty, "BUM flooding: %s\n",
				bgp_evpn->vxlan_flood_ctrl ==
						VXLAN_FLOOD_HEAD_END_REPL
					? "Head-end replication"
					: "Disabled");
			vty_out(vty, "VXLAN flooding: %s\n",
				bgp_evpn->vxlan_flood_ctrl == VXLAN_FLOOD_HEAD_END_REPL
					? "Enabled"
					: "Disabled");
			vty_out(vty, "Number of L2 VNIs: %u\n", num_l2vnis);
			vty_out(vty, "Number of L3 VNIs: %u\n", num_l3vnis);
			vty_out(vty, "L2 VNIs that wait for their import: %zu\n",
				bgp_evpn_import_open(bgp_evpn));
		}
		evpn_show_all_vnis(vty, bgp_evpn, json);
	} else {
		/* Display specific VNI */
		evpn_show_vni(vty, bgp_evpn, vni, json);
	}

	if (uj)
		vty_json(vty, json);

	return CMD_SUCCESS;
}

DEFPY(show_bgp_l2vpn_evpn_es_evi,
      show_bgp_l2vpn_evpn_es_evi_cmd,
      "show bgp l2vpn evpn es-evi [vni (1-16777215)$vni] [json$uj] [detail$detail]",
      SHOW_STR
      BGP_STR
      L2VPN_HELP_STR
      EVPN_HELP_STR
      "ES per EVI\n"
      "VxLAN Network Identifier\n"
      "VNI\n"
      JSON_STR
      "Detailed information\n")
{
	if (vni)
		bgp_evpn_es_evi_show_vni(vty, vni, !!uj, !!detail);
	else
		bgp_evpn_es_evi_show(vty, !!uj, !!detail);

	return CMD_SUCCESS;
}

DEFPY(show_bgp_l2vpn_evpn_es,
      show_bgp_l2vpn_evpn_es_cmd,
      "show bgp l2vpn evpn es [NAME$esi_str|detail$detail] [json$uj]",
      SHOW_STR
      BGP_STR
      L2VPN_HELP_STR
      EVPN_HELP_STR
      "Ethernet Segment\n"
      "ES ID\n"
      "Detailed information\n"
      JSON_STR)
{
	esi_t esi;

	if (esi_str) {
		if (!str_to_esi(esi_str, &esi))
			return vty_show_refuse(vty, uj, "Malformed ESI");
		bgp_evpn_es_show_esi(vty, &esi, uj);
	} else {

		bgp_evpn_es_show(vty, uj, !!detail);
	}

	return CMD_SUCCESS;
}

DEFPY(show_bgp_l2vpn_evpn_es_vrf, show_bgp_l2vpn_evpn_es_vrf_cmd,
      "show bgp l2vpn evpn es-vrf [NAME$esi_str] [json$uj]",
      SHOW_STR BGP_STR L2VPN_HELP_STR EVPN_HELP_STR
      "Ethernet Segment\n"
      "ES ID\n" JSON_STR)
{
	esi_t esi;

	if (esi_str) {
		if (!str_to_esi(esi_str, &esi))
			return vty_show_refuse(vty, uj, "Malformed ESI");
		bgp_evpn_es_vrf_show_esi(vty, &esi, uj);
	} else {

		bgp_evpn_es_vrf_show(vty, uj, NULL);
	}

	return CMD_SUCCESS;
}

/* The settings that wait as they are shown: into list, else to vty, else counted alone. */
struct evpn_waiting_shown {
	struct vty *vty;
	json_object *list;
	unsigned int count;
};

static void show_evpn_waiting(const struct lyd_node *setting, enum bgp_model_evpn_use use,
			      void *arg)
{
	struct evpn_waiting_shown *shown = arg;
	json_object *json_item;
	char xpath[XPATH_MAXLEN];

	shown->count++;
	if (!shown->list && !shown->vty)
		return;
	yang_dnode_get_path(setting, xpath, sizeof(xpath));
	if (!shown->list) {
		vty_out(shown->vty, "    %s: %s\n", xpath, bgp_model_evpn_waits_for(use));
		return;
	}
	json_item = json_object_new_object();
	json_object_string_add(json_item, "path", xpath);
	json_object_string_add(json_item, "reason", bgp_model_evpn_waits_for(use));
	json_object_array_add(shown->list, json_item);
}

/*
 * One declared domain: its declarations from the registry, its state from
 * the facts at the call, the settings that wait from the running
 * configuration, which has one domain. Into json by its name where json is
 * given.
 */
static void show_evpn_domain(struct vty *vty, const struct bgp_evpn_domain *dom, json_object *json)
{
	const struct bgp *bgp;
	struct evpn_domain_status st = bgp_model_evpn_domain_status(dom, &bgp);
	const char *instance = bgp ? (bgp->name ? bgp->name : VRF_DEFAULT_NAME) : NULL;
	const struct bgp_evpn_domain_link *link;
	const struct bgp_evpn_domain_bd *bd;
	json_object *json_dom, *json_list, *json_item;
	struct evpn_waiting_shown shown = {};

	if (!json) {
		vty_out(vty, "Domain %s\n", dom->name);
		vty_out(vty, "  Underlay vrf: %s, Linux VRF %s (%s)\n", dom->underlay,
			dom->underlay_vrf, st.vrf_active ? "active" : "not active");
		if (st.on)
			vty_out(vty, "  State: on, in the instance of VRF %s\n", instance);
		else
			vty_out(vty, "  State: off, %s\n", evpn_domain_reason_str(st.reason));
		vty_out(vty, "  Bridge domains: %u\n", darr_len(dom->bds));
		darr_foreach_p (dom->bds, bd)
			vty_out(vty, "    VNI %u vpls %s tenant %s VRF %s\n", bd->vni, bd->vpls,
				bd->tenant[0] ? bd->tenant : "(none)", bd->vrf);
		vty_out(vty, "  IP-VRF links: %u\n", darr_len(dom->links));
		darr_foreach_p (dom->links, link) {
			if (link->l3vni)
				vty_out(vty, "    L3VNI %u", link->l3vni);
			else
				vty_out(vty, "    no L3VNI,");
			vty_out(vty, " tenant %s VRF %s\n", link->tenant, link->vrf);
		}
		bgp_model_evpn_waiting(running_config->dnode, show_evpn_waiting, &shown);
		vty_out(vty, "  Settings that wait: %u\n", shown.count);
		shown.vty = vty;
		if (shown.count)
			bgp_model_evpn_waiting(running_config->dnode, show_evpn_waiting, &shown);
		return;
	}
	json_dom = json_object_new_object();
	json_object_string_add(json_dom, "underlayVrf", dom->underlay);
	json_object_string_add(json_dom, "underlayLinuxVrf", dom->underlay_vrf);
	json_object_string_add(json_dom, "state", st.on ? "on" : "off");
	if (!st.on)
		json_object_string_add(json_dom, "reason", evpn_domain_reason_str(st.reason));
	if (instance)
		json_object_string_add(json_dom, "evpnInstance", instance);
	json_object_boolean_add(json_dom, "vrfActive", st.vrf_active);
	json_object_int_add(json_dom, "bridgeDomainCount", darr_len(dom->bds));
	json_object_int_add(json_dom, "linkCount", darr_len(dom->links));
	json_list = json_object_new_array();
	darr_foreach_p (dom->bds, bd) {
		json_item = json_object_new_object();
		json_object_int_add(json_item, "vni", bd->vni);
		json_object_string_add(json_item, "vpls", bd->vpls);
		json_object_string_add(json_item, "tenant", bd->tenant);
		json_object_string_add(json_item, "vrf", bd->vrf);
		json_object_array_add(json_list, json_item);
	}
	json_object_object_add(json_dom, "bridgeDomains", json_list);
	json_list = json_object_new_array();
	darr_foreach_p (dom->links, link) {
		json_item = json_object_new_object();
		/* one without only takes routes */
		if (link->l3vni)
			json_object_int_add(json_item, "l3vni", link->l3vni);
		json_object_string_add(json_item, "tenant", link->tenant);
		json_object_string_add(json_item, "vrf", link->vrf);
		json_object_array_add(json_list, json_item);
	}
	json_object_object_add(json_dom, "links", json_list);
	shown.list = json_object_new_array();
	bgp_model_evpn_waiting(running_config->dnode, show_evpn_waiting, &shown);
	json_object_int_add(json_dom, "waitingSettingCount", shown.count);
	json_object_object_add(json_dom, "waitingSettings", shown.list);
	json_object_object_add(json, dom->name, json_dom);
}

/*
 * The declared domains, or the one named: read from the registry and the
 * facts at the call, so it answers with no BGP instance too. The name comes
 * after its own keyword, so a domain named json is selected by it.
 */
DEFPY(show_bgp_l2vpn_evpn_domain, show_bgp_l2vpn_evpn_domain_cmd,
      "show bgp l2vpn evpn domain [name NAME$name] [json$uj]",
      SHOW_STR BGP_STR L2VPN_HELP_STR EVPN_HELP_STR
      "The declared EVPN domains\n"
      "One domain, by its name\n"
      "The domain's name\n" JSON_STR)
{
	json_object *json = uj ? json_object_new_object() : NULL;
	const struct bgp_evpn_domain *dom;

	if (name) {
		dom = bgp_evpn_domain_find(name);
		if (dom)
			show_evpn_domain(vty, dom, json);
	} else {
		for (dom = bgp_evpn_domain_first(); dom; dom = bgp_evpn_domain_next(dom))
			show_evpn_domain(vty, dom, json);
	}
	if (json)
		vty_json(vty, json);
	return CMD_SUCCESS;
}

DEFPY(show_bgp_l2vpn_evpn_nh,
      show_bgp_l2vpn_evpn_nh_cmd,
      "show bgp l2vpn evpn next-hops [json$uj]",
      SHOW_STR
      BGP_STR
      L2VPN_HELP_STR
      EVPN_HELP_STR
      "Nexthops\n"
      JSON_STR)
{
	bgp_evpn_nh_show(vty, uj);

	return CMD_SUCCESS;
}

/*
 * Display EVPN neighbor summary.
 */
DEFPY(show_bgp_l2vpn_evpn_summary, show_bgp_l2vpn_evpn_summary_cmd,
      "show bgp [vrf VRFNAME] l2vpn evpn summary [established$established|failed$failed] [<neighbor <A.B.C.D|X:X::X:X|WORD>$neighbor|remote-as <ASNUM$asnum|internal$internal|external$external>>] [terse$terse] [wide$wide] [json$uj]",
      SHOW_STR BGP_STR
      "bgp vrf\n"
      "vrf name\n" L2VPN_HELP_STR EVPN_HELP_STR
      "Summary of BGP neighbor status\n"
      "Show only sessions in Established state\n"
      "Show only sessions not in Established state\n"
      "Show only the specified neighbor session\n"
      "Neighbor to display information about\n"
      "Neighbor to display information about\n"
      "Neighbor on BGP configured interface\n"
      "Show only the specified remote AS sessions\n"
      "AS number\n"
      "Internal (iBGP) AS sessions\n"
      "External (eBGP) AS sessions\n"
      "Shorten the information on BGP instances\n"
      "Increase table width for longer output\n" JSON_STR)
{
	as_t as = 0; /* 0 means AS filter not set */
	enum peer_asn_type as_type = AS_UNSPECIFIED;
	uint16_t show_flags = 0;

	if (failed)
		SET_FLAG(show_flags, BGP_SHOW_OPT_FAILED);
	else if (established)
		SET_FLAG(show_flags, BGP_SHOW_OPT_ESTABLISHED);

	if (asnum_str)
		as = asnum;
	else if (internal)
		as_type = AS_INTERNAL;
	else if (external)
		as_type = AS_EXTERNAL;

	if (terse)
		SET_FLAG(show_flags, BGP_SHOW_OPT_TERSE);

	if (wide)
		SET_FLAG(show_flags, BGP_SHOW_OPT_WIDE);

	if (uj)
		SET_FLAG(show_flags, BGP_SHOW_OPT_JSON);

	return bgp_show_summary_vty(vty, vrfname, AFI_L2VPN, SAFI_EVPN, neighbor, as_type, as,
				    show_flags);
}

static int bgp_evpn_cli_parse_type_cmp(int *type, const char *type_str)
{
	if ((strncmp(type_str, "ma", 2) == 0) || (strmatch(type_str, "2")))
		*type = BGP_EVPN_MAC_IP_ROUTE;
	else if ((strncmp(type_str, "mu", 2) == 0) || (strmatch(type_str, "3")))
		*type = BGP_EVPN_IMET_ROUTE;
	else if ((strncmp(type_str, "es", 2) == 0) || (strmatch(type_str, "4")))
		*type = BGP_EVPN_ES_ROUTE;
	else if ((strncmp(type_str, "ea", 2) == 0) || (strmatch(type_str, "1")))
		*type = BGP_EVPN_AD_ROUTE;
	else if ((strncmp(type_str, "p", 1) == 0) || (strmatch(type_str, "5")))
		*type = BGP_EVPN_IP_PREFIX_ROUTE;
	else
		return -1;

	return 0;
}

int bgp_evpn_cli_parse_type(int *type, struct cmd_token **argv, int argc)
{
	int type_idx = 0;

	if (argv_find(argv, argc, "type", &type_idx)) {
		/* Specific type is requested */
		if (bgp_evpn_cli_parse_type_cmp(type,
						argv[type_idx + 1]->arg) != 0)
			return -1;
	}

	return 0;
}

/*
 * Display global EVPN routing table.
 */
DEFPY(show_bgp_l2vpn_evpn_route,
      show_bgp_l2vpn_evpn_route_cmd,
      "show bgp l2vpn evpn route [detail$detail] [type "EVPN_TYPE_ALL_LIST"] ["BGP_SELF_ORIG_CMD_STR"] [json$uj [brief$brief]]",
      SHOW_STR
      BGP_STR
      L2VPN_HELP_STR
      EVPN_HELP_STR
      EVPN_RT_HELP_STR
      "Display Detailed Information\n"
      EVPN_TYPE_HELP_STR
      EVPN_TYPE_ALL_LIST_HELP_STR
      BGP_SELF_ORIG_HELP_STR
      JSON_STR
      "Brief information on EVPN routes\n")
{
	struct bgp *bgp;
	int type = 0;
	int arg_idx = 0;
	bool self_orig = false;
	json_object *json = NULL;

	bgp = evpn_show_instance(vty, uj);
	if (!bgp)
		return CMD_WARNING;

	if (bgp_evpn_cli_parse_type(&type, argv, argc) < 0)
		return evpn_show_nothing(vty, uj);

	if (uj) {
		json = json_object_new_object();
		vty_out(vty, "{\n");
	}

	if (argv_find(argv, argc, BGP_SELF_ORIG_CMD_STR, &arg_idx))
		self_orig = true;

	evpn_show_all_routes(vty, bgp, type, 0, json, detail ? 1 : 0, self_orig, brief);

	if (uj) {
		vty_out(vty, "}\n");
		json_object_free(json);
	}

	return CMD_SUCCESS;
}

/*
 * Display global EVPN routing table for specific RD.
 */
DEFPY(show_bgp_l2vpn_evpn_route_rd,
      show_bgp_l2vpn_evpn_route_rd_cmd,
      "show bgp l2vpn evpn route rd <ASN:NN_OR_IP-ADDRESS:NN|all> [type "EVPN_TYPE_ALL_LIST"] [json$uj [brief$brief]]",
      SHOW_STR
      BGP_STR
      L2VPN_HELP_STR
      EVPN_HELP_STR
      EVPN_RT_HELP_STR
      EVPN_RT_DIST_HELP_STR
      EVPN_ASN_IP_HELP_STR
      "All VPN Route Distinguishers\n"
      EVPN_TYPE_HELP_STR
      EVPN_TYPE_ALL_LIST_HELP_STR
      JSON_STR
      "Brief information on EVPN routes (JSON output)\n")
{
	struct bgp *bgp;
	int ret = 0;
	struct prefix_rd prd;
	int type = 0;
	json_object *json = NULL;
	int idx_ext_community = 0;
	int rd_all = 0;

	bgp = evpn_show_instance(vty, uj);
	if (!bgp)
		return CMD_WARNING;

	if (!argv_find(argv, argc, "all", &rd_all)) {
		/* get the RD */
		if (argv_find(argv, argc, "ASN:NN_OR_IP-ADDRESS:NN",
			      &idx_ext_community)) {
			ret = str2prefix_rd(argv[idx_ext_community]->arg, &prd);
			if (!ret)
				return vty_show_refuse(vty, uj, "Malformed Route Distinguisher");
		}
	}

	if (bgp_evpn_cli_parse_type(&type, argv, argc) < 0)
		return evpn_show_nothing(vty, uj);

	if (uj)
		json = json_object_new_object();

	if (rd_all) {
		if (uj)
			vty_out(vty, "{\n");

		evpn_show_all_routes(vty, bgp, type, 0, json, 1, false, uj && brief);

		if (uj) {
			vty_out(vty, "}\n");
			json_object_free(json);
			return CMD_SUCCESS;
		}
	} else {
		evpn_show_route_rd(vty, bgp, &prd, type, json, uj && brief);
	}

	if (uj)
		vty_json(vty, json);

	return CMD_SUCCESS;
}

/*
 * Display global EVPN routing table for specific RD and MACIP.
 */
DEFUN(show_bgp_l2vpn_evpn_route_rd_macip,
      show_bgp_l2vpn_evpn_route_rd_macip_cmd,
      "show bgp l2vpn evpn route rd <ASN:NN_OR_IP-ADDRESS:NN|all> mac WORD [ip WORD] [json]",
      SHOW_STR
      BGP_STR
      L2VPN_HELP_STR
      EVPN_HELP_STR
      EVPN_RT_HELP_STR
      EVPN_RT_DIST_HELP_STR
      EVPN_ASN_IP_HELP_STR
      "All VPN Route Distinguishers\n"
      "MAC\n"
      "MAC address (e.g., 00:e0:ec:20:12:62)\n"
      "IP\n"
      "IP address (IPv4 or IPv6)\n"
      JSON_STR)
{
	struct bgp *bgp;
	int ret = 0;
	struct prefix_rd prd;
	struct ethaddr mac;
	struct ipaddr ip;
	int idx_ext_community = 0;
	int mac_idx = 0;
	int ip_idx = 0;
	bool uj = use_json(argc, argv);
	json_object *json = NULL;
	int rd_all = 0;

	memset(&mac, 0, sizeof(struct ethaddr));
	memset(&ip, 0, sizeof(struct ipaddr));

	bgp = evpn_show_instance(vty, uj);
	if (!bgp)
		return CMD_WARNING;

	/* get the prd */
	if (!argv_find(argv, argc, "all", &rd_all)) {
		if (argv_find(argv, argc, "ASN:NN_OR_IP-ADDRESS:NN",
			      &idx_ext_community)) {
			ret = str2prefix_rd(argv[idx_ext_community]->arg, &prd);
			if (!ret)
				return vty_show_refuse(vty, uj, "Malformed Route Distinguisher");
		}
	}

	/* get the mac */
	if (argv_find(argv, argc, "mac", &mac_idx)) {
		if (!prefix_str2mac(argv[mac_idx + 1]->arg, &mac))
			return vty_show_refuse(vty, uj, "Malformed MAC address");
	}

	/* get the ip if specified */
	if (argv_find(argv, argc, "ip", &ip_idx)) {
		if (str2ipaddr(argv[ip_idx + 1]->arg, &ip) != 0)
			return vty_show_refuse(vty, uj, "Malformed IP address");
	}

	if (uj)
		json = json_object_new_object();

	if (rd_all)
		evpn_show_route_rd_all_macip(vty, bgp, &mac, &ip, json);
	else
		evpn_show_route_rd_macip(vty, bgp, &prd, &mac, &ip, json);

	if (uj)
		vty_json(vty, json);

	return CMD_SUCCESS;
}

/*
 * Display global EVPN routing table for specific RD and prefix (type-5).
 */
DEFPY(show_bgp_l2vpn_evpn_route_rd_prefix,
      show_bgp_l2vpn_evpn_route_rd_prefix_cmd,
      "show bgp l2vpn evpn route rd <ASN:NN_OR_IP-ADDRESS:NN$rd_str|all$rd_all> prefix "
      "<A.B.C.D/M|X:X::X:X/M>$prefix [json$uj]",
      SHOW_STR
      BGP_STR
      L2VPN_HELP_STR
      EVPN_HELP_STR
      "EVPN route information\n"
      "Route Distinguisher\n"
      "ASN:XX or A.B.C.D:XX\n"
      "All VPN Route Distinguishers\n"
      "Prefix\n"
      "IP prefix\n"
      "IPv6 prefix\n"
      JSON_STR)
{
	struct bgp *bgp;
	int ret;
	struct prefix_rd prd = {};
	struct prefix ip_prefix = *prefix;
	json_object *json = NULL;

	bgp = evpn_show_instance(vty, uj);
	if (!bgp)
		return CMD_WARNING;

	if (!rd_all) {
		ret = str2prefix_rd(rd_str, &prd);
		if (!ret)
			return vty_show_refuse(vty, uj, "Malformed Route Distinguisher");
	}

	/* check if we need json output */
	if (uj)
		json = json_object_new_object();

	if (rd_all)
		evpn_show_route_rd_all_prefix(vty, bgp, &ip_prefix, json);
	else
		evpn_show_route_rd_prefix(vty, bgp, &prd, &ip_prefix, json);

	if (uj)
		vty_json(vty, json);

	return CMD_SUCCESS;
}

/* Display per ESI routing table */
DEFUN(show_bgp_l2vpn_evpn_route_esi,
      show_bgp_l2vpn_evpn_route_esi_cmd,
      "show bgp l2vpn evpn route esi ESI [json]",
      SHOW_STR
      BGP_STR
      L2VPN_HELP_STR
      EVPN_HELP_STR
      EVPN_RT_HELP_STR
      "Ethernet Segment Identifier\n"
      "ESI ID\n"
      JSON_STR)
{
	bool uj = use_json(argc, argv);
	esi_t esi;
	struct bgp *bgp = NULL;
	json_object *json = NULL;

	memset(&esi, 0, sizeof(esi));
	bgp = evpn_show_instance(vty, uj);
	if (!bgp)
		return CMD_WARNING;

	/* get the ESI - ESI-ID is at argv[6] */
	if (!str_to_esi(argv[6]->arg, &esi))
		return vty_show_refuse(vty, uj, "Malformed ESI");

	if (uj)
		json = json_object_new_object();

	evpn_show_routes_esi(vty, bgp, &esi, json);

	if (uj)
		vty_json(vty, json);

	return CMD_SUCCESS;
}


/*
 * Display per-VNI EVPN routing table.
 */
DEFPY(show_bgp_l2vpn_evpn_route_vni, show_bgp_l2vpn_evpn_route_vni_cmd,
      "show bgp l2vpn evpn route vni " CMD_VNI_RANGE " [<type <ead|1|macip|2|multicast|3> | vtep <A.B.C.D|X:X::X:X>$vtep_ip>] [json]",
      SHOW_STR
      BGP_STR
      L2VPN_HELP_STR
      EVPN_HELP_STR
      EVPN_RT_HELP_STR
      "VXLAN Network Identifier\n"
      "VNI number\n"
      EVPN_TYPE_HELP_STR
      EVPN_TYPE_1_HELP_STR
      EVPN_TYPE_1_HELP_STR
      EVPN_TYPE_2_HELP_STR
      EVPN_TYPE_2_HELP_STR
      EVPN_TYPE_3_HELP_STR
      EVPN_TYPE_3_HELP_STR
      "Remote VTEP address\n"
      "Remote VTEP IPv4 address\n"
      "Remote VTEP IPv6 address\n"
      JSON_STR)
{
	struct bgp *bgp;
	int type = 0;
	int idx = 0;
	bool uj = use_json(argc, argv);
	json_object *json = NULL;

	bgp = evpn_show_instance(vty, uj);
	if (!bgp)
		return CMD_WARNING;

	if (!argv_find(argv, argc, "evpn", &idx))
		return evpn_show_nothing(vty, uj);

	if (bgp_evpn_cli_parse_type(&type, argv, argc) < 0)
		return evpn_show_nothing(vty, uj);

	if (uj)
		json = json_object_new_object();

	evpn_show_routes_vni(vty, bgp, vni, type, false, vtep_ip, json);

	if (uj)
		vty_json(vty, json);

	return CMD_SUCCESS;
}

/*
 * Display per-VNI EVPN routing table for specific MACIP.
 */
DEFUN(show_bgp_l2vpn_evpn_route_vni_macip,
      show_bgp_l2vpn_evpn_route_vni_macip_cmd,
      "show bgp l2vpn evpn route vni " CMD_VNI_RANGE " mac WORD [ip WORD] [json]",
      SHOW_STR
      BGP_STR
      L2VPN_HELP_STR
      EVPN_HELP_STR
      EVPN_RT_HELP_STR
      "VXLAN Network Identifier\n"
      "VNI number\n"
      "MAC\n"
      "MAC address (e.g., 00:e0:ec:20:12:62)\n"
      "IP\n"
      "IP address (IPv4 or IPv6)\n"
      JSON_STR)
{
	vni_t vni;
	struct bgp *bgp;
	struct ethaddr mac;
	struct ipaddr ip;
	int idx = 0;
	bool uj = use_json(argc, argv);
	json_object *json = NULL;

	bgp = evpn_show_instance(vty, uj);
	if (!bgp)
		return CMD_WARNING;

	if (!argv_find(argv, argc, "evpn", &idx))
		return evpn_show_nothing(vty, uj);

	/* get the VNI */
	vni = strtoul(argv[idx + 3]->arg, NULL, 10);

	/* get the mac */
	if (!prefix_str2mac(argv[idx + 5]->arg, &mac))
		return vty_show_refuse(vty, uj, "Malformed MAC address");

	/* get the ip */
	memset(&ip, 0, sizeof(ip));
	if ((!uj && ((argc == (idx + 1 + 7)) && argv[idx + 7]->arg != NULL))
	    || (uj
		&& ((argc == (idx + 1 + 8)) && argv[idx + 7]->arg != NULL))) {
		if (str2ipaddr(argv[idx + 7]->arg, &ip) != 0)
			return vty_show_refuse(vty, uj, "Malformed IP address");
	}

	if (uj)
		json = json_object_new_object();

	evpn_show_route_vni_macip(vty, bgp, vni, &mac, &ip, json);

	if (uj)
		vty_json(vty, json);

	return CMD_SUCCESS;
}

/*
 * Display per-VNI EVPN routing table for specific multicast IP (remote VTEP).
 */
DEFUN(show_bgp_l2vpn_evpn_route_vni_multicast,
      show_bgp_l2vpn_evpn_route_vni_multicast_cmd,
      "show bgp l2vpn evpn route vni " CMD_VNI_RANGE " multicast A.B.C.D [json]",
      SHOW_STR
      BGP_STR
      L2VPN_HELP_STR
      EVPN_HELP_STR
      EVPN_RT_HELP_STR
      "VXLAN Network Identifier\n"
      "VNI number\n"
      EVPN_TYPE_3_HELP_STR
      "Originating Router IP address\n"
      JSON_STR)
{
	vni_t vni;
	struct bgp *bgp;
	int ret;
	struct in_addr orig_ip4;
	struct ipaddr orig_ip;
	int idx = 0;
	bool uj = use_json(argc, argv);
	json_object *json = NULL;

	bgp = evpn_show_instance(vty, uj);
	if (!bgp)
		return CMD_WARNING;

	if (!argv_find(argv, argc, "evpn", &idx))
		return evpn_show_nothing(vty, uj);

	/* get the VNI */
	vni = strtoul(argv[idx + 3]->arg, NULL, 10);

	/* get the ip */
	ret = inet_aton(argv[idx + 5]->arg, &orig_ip4);
	if (!ret)
		return vty_show_refuse(vty, uj, "Malformed Originating Router IP address");
	ipaddr_set_v4(&orig_ip, orig_ip4);

	if (uj)
		json = json_object_new_object();

	evpn_show_route_vni_multicast(vty, bgp, vni, &orig_ip, json);

	if (uj)
		vty_json(vty, json);

	return CMD_SUCCESS;
}

/*
 * Display per-VNI EVPN routing table - for all VNIs.
 */
DEFPY(show_bgp_l2vpn_evpn_route_vni_all,
      show_bgp_l2vpn_evpn_route_vni_all_cmd,
      "show bgp l2vpn evpn route vni all [detail] [vtep <A.B.C.D|X:X::X:X>$vtep_ip] [json]",
      SHOW_STR
      BGP_STR
      L2VPN_HELP_STR
      EVPN_HELP_STR
      EVPN_RT_HELP_STR
      "VXLAN Network Identifier\n"
      "All VNIs\n"
      "Print Detailed Output\n"
      "Remote VTEP\n"
      "Remote VTEP IPv4 address\n"
      "Remote VTEP IPv6 address\n"
      JSON_STR)
{
	struct bgp *bgp;
	int idx = 0;
	bool uj = use_json(argc, argv);
	json_object *json = NULL;
	/* Detail Adjust. Adjust indexes according to detail option */
	int da = 0;

	bgp = evpn_show_instance(vty, uj);
	if (!bgp)
		return CMD_WARNING;

	if (!argv_find(argv, argc, "evpn", &idx))
		return evpn_show_nothing(vty, uj);

	if (argv_find(argv, argc, "detail", &da))
		da = 1;

	if (uj)
		json = json_object_new_object();

	evpn_show_routes_vni_all(vty, bgp, 0, false, vtep_ip, json, da);

	if (uj)
		vty_json(vty, json);

	return CMD_SUCCESS;
}

/*
 * Display per-VNI EVPN ALL routing tables - for all VNIs.
 */
DEFPY(show_bgp_vni_all,
      show_bgp_vni_all_cmd,
      "show bgp vni all [vtep <A.B.C.D|X:X::X:X>$addr] [detail$detail] [json$uj]",
      SHOW_STR
      BGP_STR
      VNI_HELP_STR
      VNI_ALL_HELP_STR
      VTEP_HELP_STR
      VTEP_IP_HELP_STR
      VTEP_IPV6_HELP_STR
      DETAIL_HELP_STR
      JSON_STR)
{
	struct bgp *bgp;
	json_object *json = NULL;

	bgp = evpn_show_instance(vty, uj);
	if (!bgp)
		return CMD_WARNING;

	/* check if we need json output */
	if (uj)
		json = json_object_new_object();

	evpn_show_routes_vni_all_type_all(vty, bgp, addr, json, !!detail);

	if (uj)
		vty_json(vty, json);

	return CMD_SUCCESS;
}

/*
 * Display per-VNI EVPN EAD routing table - for all VNIs.
 */
DEFPY(show_bgp_vni_all_ead,
      show_bgp_vni_all_ead_cmd,
      "show bgp vni all type <1|ead> [vtep <A.B.C.D|X:X::X:X>$addr] [<detail$detail|json$uj>]",
      SHOW_STR
      BGP_STR
      VNI_HELP_STR
      VNI_ALL_HELP_STR
      EVPN_TYPE_HELP_STR
      EVPN_TYPE_1_HELP_STR
      EVPN_TYPE_1_HELP_STR
      VTEP_HELP_STR
      VTEP_IP_HELP_STR
      VTEP_IPV6_HELP_STR
      DETAIL_HELP_STR
      JSON_STR)
{
	struct bgp *bgp;
	json_object *json = NULL;

	bgp = evpn_show_instance(vty, uj);
	if (!bgp)
		return CMD_WARNING;

	/* check if we need json output */
	if (uj)
		json = json_object_new_object();

	evpn_show_routes_vni_all(vty, bgp, BGP_EVPN_AD_ROUTE, false, addr, json,
				 !!detail);

	if (uj)
		vty_json(vty, json);

	return CMD_SUCCESS;
}

/*
 * Display per-VNI EVPN MAC routing table - for all VNIs.
 */
DEFPY(show_bgp_vni_all_macip_mac,
      show_bgp_vni_all_macip_mac_cmd,
      "show bgp vni all type <2|macip> mac [vtep <A.B.C.D|X:X::X:X>$addr] [<detail$detail|json$uj>]",
      SHOW_STR
      BGP_STR
      VNI_HELP_STR
      VNI_ALL_HELP_STR
      EVPN_TYPE_HELP_STR
      EVPN_TYPE_2_HELP_STR
      EVPN_TYPE_2_HELP_STR
      "MAC Table\n"
      VTEP_HELP_STR
      VTEP_IP_HELP_STR
      VTEP_IPV6_HELP_STR
      DETAIL_HELP_STR
      JSON_STR)
{
	struct bgp *bgp;
	json_object *json = NULL;

	bgp = evpn_show_instance(vty, uj);
	if (!bgp)
		return CMD_WARNING;

	/* check if we need json output */
	if (uj)
		json = json_object_new_object();

	evpn_show_routes_vni_all(vty, bgp, BGP_EVPN_MAC_IP_ROUTE, true, addr,
				 json, !!detail);

	if (uj)
		vty_json(vty, json);

	return CMD_SUCCESS;
}

/*
 * Display per-VNI EVPN IP routing table - for all VNIs.
 */
DEFPY(show_bgp_vni_all_macip_ip,
      show_bgp_vni_all_macip_ip_cmd,
      "show bgp vni all type <2|macip> ip [vtep <A.B.C.D|X:X::X:X>$addr] [<detail$detail|json$uj>]",
      SHOW_STR
      BGP_STR
      VNI_HELP_STR
      VNI_ALL_HELP_STR
      EVPN_TYPE_HELP_STR
      EVPN_TYPE_2_HELP_STR
      EVPN_TYPE_2_HELP_STR
      "IP Table\n"
      VTEP_HELP_STR
      VTEP_IP_HELP_STR
      VTEP_IPV6_HELP_STR
      DETAIL_HELP_STR
      JSON_STR)
{
	struct bgp *bgp;
	json_object *json = NULL;

	bgp = evpn_show_instance(vty, uj);
	if (!bgp)
		return CMD_WARNING;

	/* check if we need json output */
	if (uj)
		json = json_object_new_object();

	evpn_show_routes_vni_all(vty, bgp, BGP_EVPN_MAC_IP_ROUTE, false, addr,
				 json, !!detail);

	if (uj)
		vty_json(vty, json);

	return CMD_SUCCESS;
}

/*
 * Display per-VNI EVPN Multicast routing table - for all VNIs.
 */
DEFPY(show_bgp_vni_all_imet,
      show_bgp_vni_all_imet_cmd,
      "show bgp vni all type <3|multicast> [vtep <A.B.C.D|X:X::X:X>$addr] [<detail$detail|json$uj>]",
      SHOW_STR
      BGP_STR
      VNI_HELP_STR
      VNI_ALL_HELP_STR
      EVPN_TYPE_HELP_STR
      EVPN_TYPE_3_HELP_STR
      EVPN_TYPE_3_HELP_STR
      VTEP_HELP_STR
      VTEP_IP_HELP_STR
      VTEP_IPV6_HELP_STR
      DETAIL_HELP_STR
      JSON_STR)
{
	struct bgp *bgp;
	json_object *json = NULL;

	bgp = evpn_show_instance(vty, uj);
	if (!bgp)
		return CMD_WARNING;

	/* check if we need json output */
	if (uj)
		json = json_object_new_object();

	evpn_show_routes_vni_all(vty, bgp, BGP_EVPN_IMET_ROUTE, false, addr,
				 json, !!detail);

	if (uj)
		vty_json(vty, json);

	return CMD_SUCCESS;
}

/*
 * Display per-VNI EVPN ALL routing tables - for select VNI
 */
DEFPY(show_bgp_vni,
      show_bgp_vni_cmd,
      "show bgp vni "CMD_VNI_RANGE"$vni [vtep <A.B.C.D|X:X::X:X>$addr] [json$uj]",
      SHOW_STR
      BGP_STR
      VNI_HELP_STR
      VNI_NUM_HELP_STR
      VTEP_HELP_STR
      VTEP_IP_HELP_STR
      VTEP_IPV6_HELP_STR
      JSON_STR)
{
	struct bgp *bgp;
	json_object *json = NULL;
	json_object *json_mac = NULL;

	bgp = evpn_show_instance(vty, uj);
	if (!bgp)
		return CMD_WARNING;

	/* check if we need json output */
	if (uj) {
		json = json_object_new_object();
		json_mac = json_object_new_object();
	}

	evpn_show_routes_vni(vty, bgp, vni, 0, false, addr, json);

	if (!uj)
		vty_out(vty, "\n\nMAC Table:\n\n");

	evpn_show_routes_vni(vty, bgp, vni, 0, true, addr, json_mac);

	if (uj) {
		json_object_object_add(json, "macTable", json_mac);
		vty_json(vty, json);
	}

	return CMD_SUCCESS;
}

/*
 * Display per-VNI EVPN EAD routing table - for select VNI
 */
DEFPY(show_bgp_vni_ead,
      show_bgp_vni_ead_cmd,
      "show bgp vni "CMD_VNI_RANGE"$vni type <1|ead> [vtep <A.B.C.D|X:X::X:X>$addr] [json$uj]",
      SHOW_STR
      BGP_STR
      VNI_HELP_STR
      VNI_NUM_HELP_STR
      EVPN_TYPE_HELP_STR
      EVPN_TYPE_1_HELP_STR
      EVPN_TYPE_1_HELP_STR
      VTEP_HELP_STR
      VTEP_IP_HELP_STR
      VTEP_IPV6_HELP_STR
      JSON_STR)
{
	struct bgp *bgp;
	json_object *json = NULL;

	bgp = evpn_show_instance(vty, uj);
	if (!bgp)
		return CMD_WARNING;

	/* check if we need json output */
	if (uj)
		json = json_object_new_object();

	evpn_show_routes_vni(vty, bgp, vni, BGP_EVPN_AD_ROUTE, false, addr,
			     json);

	if (uj)
		vty_json(vty, json);

	return CMD_SUCCESS;
}

/*
 * Display per-VNI EVPN MAC-IP MAC routing table - for select VNI
 */
DEFPY(show_bgp_vni_macip_mac,
      show_bgp_vni_macip_mac_cmd,
      "show bgp vni "CMD_VNI_RANGE"$vni type <2|macip> mac [vtep <A.B.C.D|X:X::X:X>$addr] [json$uj]",
      SHOW_STR
      BGP_STR
      VNI_HELP_STR
      VNI_NUM_HELP_STR
      EVPN_TYPE_HELP_STR
      EVPN_TYPE_2_HELP_STR
      EVPN_TYPE_2_HELP_STR
      "MAC Table\n"
      VTEP_HELP_STR
      VTEP_IP_HELP_STR
      VTEP_IPV6_HELP_STR
      JSON_STR)
{
	struct bgp *bgp;
	json_object *json = NULL;

	bgp = evpn_show_instance(vty, uj);
	if (!bgp)
		return CMD_WARNING;

	/* check if we need json output */
	if (uj)
		json = json_object_new_object();

	evpn_show_routes_vni(vty, bgp, vni, BGP_EVPN_MAC_IP_ROUTE, true, addr,
			     json);

	if (uj)
		vty_json(vty, json);

	return CMD_SUCCESS;
}

/*
 * Display per-VNI EVPN MAC-IP IP routing table - for select VNI
 */
DEFPY(show_bgp_vni_macip_ip,
      show_bgp_vni_macip_ip_cmd,
      "show bgp vni "CMD_VNI_RANGE"$vni type <2|macip> ip [vtep <A.B.C.D|X:X::X:X>$addr] [json$uj]",
      SHOW_STR
      BGP_STR
      VNI_HELP_STR
      VNI_NUM_HELP_STR
      EVPN_TYPE_HELP_STR
      EVPN_TYPE_2_HELP_STR
      EVPN_TYPE_2_HELP_STR
      "IP Table\n"
      VTEP_HELP_STR
      VTEP_IP_HELP_STR
      VTEP_IPV6_HELP_STR
      JSON_STR)
{
	struct bgp *bgp;
	json_object *json = NULL;

	bgp = evpn_show_instance(vty, uj);
	if (!bgp)
		return CMD_WARNING;

	/* check if we need json output */
	if (uj)
		json = json_object_new_object();

	evpn_show_routes_vni(vty, bgp, vni, BGP_EVPN_MAC_IP_ROUTE, false, addr,
			     json);

	if (uj)
		vty_json(vty, json);

	return CMD_SUCCESS;
}

/*
 * Display per-VNI EVPN Multicast routing table - for select VNI
 */
DEFPY(show_bgp_vni_imet,
      show_bgp_vni_imet_cmd,
      "show bgp vni "CMD_VNI_RANGE"$vni type <3|multicast> [vtep <A.B.C.D|X:X::X:X>$addr] [json$uj]",
      SHOW_STR
      BGP_STR
      VNI_HELP_STR
      VNI_NUM_HELP_STR
      EVPN_TYPE_HELP_STR
      EVPN_TYPE_3_HELP_STR
      EVPN_TYPE_3_HELP_STR
      VTEP_HELP_STR
      VTEP_IP_HELP_STR
      VTEP_IPV6_HELP_STR
      JSON_STR)
{
	struct bgp *bgp;
	json_object *json = NULL;

	bgp = evpn_show_instance(vty, uj);
	if (!bgp)
		return CMD_WARNING;

	/* check if we need json output */
	if (uj)
		json = json_object_new_object();

	evpn_show_routes_vni(vty, bgp, vni, BGP_EVPN_IMET_ROUTE, false, addr,
			     json);

	if (uj)
		vty_json(vty, json);

	return CMD_SUCCESS;
}

/*
 * Display per-VNI EVPN MACIP MAC routing table - for select VNI & MAC
 */
DEFPY(show_bgp_vni_macip_mac_addr,
      show_bgp_vni_macip_mac_addr_cmd,
      "show bgp vni "CMD_VNI_RANGE"$vni type <2|macip> mac X:X:X:X:X:X [json$uj]",
      SHOW_STR
      BGP_STR
      VNI_HELP_STR
      VNI_NUM_HELP_STR
      EVPN_TYPE_HELP_STR
      EVPN_TYPE_2_HELP_STR
      EVPN_TYPE_2_HELP_STR
      "MAC Table\n"
      MAC_STR
      JSON_STR)
{
	struct bgp *bgp;
	json_object *json = NULL;

	bgp = evpn_show_instance(vty, uj);
	if (!bgp)
		return CMD_WARNING;

	/* check if we need json output */
	if (uj)
		json = json_object_new_object();

	evpn_show_route_vni_macip(vty, bgp, vni, &mac->eth_addr, NULL, json);

	if (uj)
		vty_json(vty, json);

	return CMD_SUCCESS;
}

/*
 * Display per-VNI EVPN MACIP IP routing table - for select VNI & IP
 */
DEFPY(show_bgp_vni_macip_ip_addr, show_bgp_vni_macip_ip_addr_cmd,
      "show bgp vni " CMD_VNI_RANGE
      "$vni type <2|macip> ip <A.B.C.D|X:X::X:X> [json$uj]",
      SHOW_STR BGP_STR VNI_HELP_STR VNI_NUM_HELP_STR EVPN_TYPE_HELP_STR
	      EVPN_TYPE_2_HELP_STR EVPN_TYPE_2_HELP_STR
      "IP Table\n" IP_ADDR_STR IP6_ADDR_STR JSON_STR)
{
	struct bgp *bgp;
	json_object *json = NULL;
	struct ipaddr ip_addr = {.ipa_type = IPADDR_NONE};

	bgp = evpn_show_instance(vty, uj);
	if (!bgp)
		return CMD_WARNING;

	/* check if we need json output */
	if (uj)
		json = json_object_new_object();

	if (sockunion_family(ip) == AF_INET) {
		ip_addr.ipa_type = IPADDR_V4;
		ip_addr.ipaddr_v4.s_addr = sockunion2ip(ip);
	} else {
		ip_addr.ipa_type = IPADDR_V6;
		memcpy(&ip_addr.ipaddr_v6, &ip->sin6.sin6_addr,
				sizeof(struct in6_addr));
	}
	evpn_show_route_vni_macip(vty, bgp, vni, NULL, &ip_addr, json);


	if (uj)
		vty_json(vty, json);

	return CMD_SUCCESS;
}

DEFPY_HIDDEN(
	show_bgp_l2vpn_evpn_route_mac_ip_evi_es,
	show_bgp_l2vpn_evpn_route_mac_ip_evi_es_cmd,
	"show bgp l2vpn evpn route mac-ip-evi-es [NAME$esi_str|detail$detail] [json$uj]",
	SHOW_STR BGP_STR L2VPN_HELP_STR EVPN_HELP_STR
	"EVPN route information\n"
	"MAC IP routes in the EVI tables linked to the ES\n"
	"ES ID\n"
	"Detailed information\n" JSON_STR)
{
	esi_t esi;
	esi_t *esi_p;
	json_object *json = NULL;

	if (esi_str) {
		if (!str_to_esi(esi_str, &esi))
			return vty_show_refuse(vty, uj, "Malformed ESI");
		esi_p = &esi;
	} else {
		esi_p = NULL;
	}

	if (uj)
		json = json_object_new_object();
	bgp_evpn_show_routes_mac_ip_evi_es(vty, esi_p, json, !!detail);
	if (uj)
		vty_json(vty, json);

	return CMD_SUCCESS;
}

DEFPY_HIDDEN(
	show_bgp_l2vpn_evpn_route_mac_ip_global_es,
	show_bgp_l2vpn_evpn_route_mac_ip_global_es_cmd,
	"show bgp l2vpn evpn route mac-ip-global-es [NAME$esi_str|detail$detail] [json$uj]",
	SHOW_STR BGP_STR L2VPN_HELP_STR EVPN_HELP_STR
	"EVPN route information\n"
	"MAC IP routes in the global table linked to the ES\n"
	"ES ID\n"
	"Detailed information\n" JSON_STR)
{
	esi_t esi;
	esi_t *esi_p;
	json_object *json = NULL;

	if (esi_str) {
		if (!str_to_esi(esi_str, &esi))
			return vty_show_refuse(vty, uj, "Malformed ESI");
		esi_p = &esi;
	} else {
		esi_p = NULL;
	}

	if (uj)
		json = json_object_new_object();
	bgp_evpn_show_routes_mac_ip_global_es(vty, esi_p, json, !!detail);
	if (uj)
		vty_json(vty, json);

	return CMD_SUCCESS;
}

/*
 * Display EVPN import route-target hash table
 */
DEFUN(show_bgp_l2vpn_evpn_vrf_import_rt,
      show_bgp_l2vpn_evpn_vrf_import_rt_cmd,
      "show bgp l2vpn evpn vrf-import-rt [json]",
      SHOW_STR
      BGP_STR
      L2VPN_HELP_STR
      EVPN_HELP_STR
      "Show vrf import route target\n"
      JSON_STR)
{
	bool uj = use_json(argc, argv);
	struct bgp *bgp_evpn = NULL;
	json_object *json = NULL;

	bgp_evpn = evpn_show_instance(vty, uj);
	if (!bgp_evpn)
		return CMD_WARNING;

	if (uj)
		json = json_object_new_object();

	evpn_show_vrf_import_rts(vty, bgp_evpn, json);

	if (uj)
		vty_json(vty, json);

	return CMD_SUCCESS;
}

/*
 * Display EVPN import route-target hash table
 */
DEFUN(show_bgp_l2vpn_evpn_import_rt,
      show_bgp_l2vpn_evpn_import_rt_cmd,
      "show bgp l2vpn evpn import-rt [json]",
      SHOW_STR
      BGP_STR
      L2VPN_HELP_STR
      EVPN_HELP_STR
      "Show import route target\n"
      JSON_STR)
{
	struct bgp *bgp;
	bool uj = use_json(argc, argv);
	json_object *json = NULL;

	bgp = evpn_show_instance(vty, uj);
	if (!bgp)
		return CMD_WARNING;

	if (uj)
		json = json_object_new_object();

	evpn_show_l2vni_import_rts(vty, bgp, json);

	if (uj)
		vty_json(vty, json);

	return CMD_SUCCESS;
}

ALIAS_HIDDEN(show_bgp_l2vpn_evpn_vni, show_bgp_evpn_vni_cmd,
	     "show bgp evpn vni [" CMD_VNI_RANGE "]", SHOW_STR BGP_STR EVPN_HELP_STR
	     "Show VNI\n"
	     "VNI number\n")

ALIAS_HIDDEN(show_bgp_l2vpn_evpn_summary, show_bgp_evpn_summary_cmd,
	     "show bgp evpn summary [json]", SHOW_STR BGP_STR EVPN_HELP_STR
	     "Summary of BGP neighbor status\n" JSON_STR)

ALIAS_HIDDEN(show_bgp_l2vpn_evpn_route, show_bgp_evpn_route_cmd,
	     "show bgp evpn route [detail] [type <macip|2|multicast|3>]",
	     SHOW_STR BGP_STR EVPN_HELP_STR
	     EVPN_RT_HELP_STR
	     "Display Detailed Information\n"
	     EVPN_TYPE_HELP_STR
	     EVPN_TYPE_2_HELP_STR
	     EVPN_TYPE_2_HELP_STR
	     EVPN_TYPE_3_HELP_STR
	     EVPN_TYPE_3_HELP_STR)

ALIAS_HIDDEN(
	show_bgp_l2vpn_evpn_route_rd, show_bgp_evpn_route_rd_cmd,
	"show bgp evpn route rd ASN:NN_OR_IP-ADDRESS:NN [type <macip|2|multicast|3>]",
	SHOW_STR BGP_STR EVPN_HELP_STR
	EVPN_RT_HELP_STR
	EVPN_RT_DIST_HELP_STR
	EVPN_ASN_IP_HELP_STR
	EVPN_TYPE_HELP_STR
	EVPN_TYPE_2_HELP_STR
	EVPN_TYPE_2_HELP_STR
	EVPN_TYPE_3_HELP_STR
	EVPN_TYPE_3_HELP_STR)

ALIAS_HIDDEN(
	show_bgp_l2vpn_evpn_route_rd_macip, show_bgp_evpn_route_rd_macip_cmd,
	"show bgp evpn route rd ASN:NN_OR_IP-ADDRESS:NN mac WORD [ip WORD]",
	SHOW_STR BGP_STR EVPN_HELP_STR
	EVPN_RT_HELP_STR
	EVPN_RT_DIST_HELP_STR
	EVPN_ASN_IP_HELP_STR
	"MAC\n"
	"MAC address (e.g., 00:e0:ec:20:12:62)\n"
	"IP\n"
	"IP address (IPv4 or IPv6)\n")

ALIAS_HIDDEN(
	show_bgp_l2vpn_evpn_route_rd_prefix, show_bgp_evpn_route_rd_prefix_cmd,
	"show bgp evpn route rd <ASN:NN_OR_IP-ADDRESS:NN$rd_str|all$rd_all> prefix "
	"<A.B.C.D/M|X:X::X:X/M>$prefix [json$uj]",
	SHOW_STR
	BGP_STR
	EVPN_HELP_STR
	"EVPN route information\n"
	"Route Distinguisher\n"
	"ASN:XX or A.B.C.D:XX\n"
	"All VPN Route Distinguishers\n"
	"Prefix\n"
	"IP prefix\n"
	"IPv6 prefix\n"
	JSON_STR)

ALIAS_HIDDEN(
	show_bgp_l2vpn_evpn_route_vni, show_bgp_evpn_route_vni_cmd,
	"show bgp evpn route vni " CMD_VNI_RANGE " [<type <macip|2|multicast|3> | vtep A.B.C.D>]",
	SHOW_STR BGP_STR EVPN_HELP_STR
	EVPN_RT_HELP_STR
	"VXLAN Network Identifier\n"
	"VNI number\n"
	EVPN_TYPE_HELP_STR
	EVPN_TYPE_2_HELP_STR
	EVPN_TYPE_2_HELP_STR
	EVPN_TYPE_3_HELP_STR
	EVPN_TYPE_3_HELP_STR
	"Remote VTEP\n"
	"Remote VTEP IP address\n")

ALIAS_HIDDEN(show_bgp_l2vpn_evpn_route_vni_macip,
	     show_bgp_evpn_route_vni_macip_cmd,
	     "show bgp evpn route vni " CMD_VNI_RANGE " mac WORD [ip WORD]",
	     SHOW_STR BGP_STR EVPN_HELP_STR
	     EVPN_RT_HELP_STR
	     "VXLAN Network Identifier\n"
	     "VNI number\n"
	     "MAC\n"
	     "MAC address (e.g., 00:e0:ec:20:12:62)\n"
	     "IP\n"
	     "IP address (IPv4 or IPv6)\n")

ALIAS_HIDDEN(show_bgp_l2vpn_evpn_route_vni_multicast,
	     show_bgp_evpn_route_vni_multicast_cmd,
	     "show bgp evpn route vni " CMD_VNI_RANGE " multicast A.B.C.D",
	     SHOW_STR BGP_STR EVPN_HELP_STR
	     EVPN_RT_HELP_STR
	     "VXLAN Network Identifier\n"
	     "VNI number\n"
	     EVPN_TYPE_3_HELP_STR
	     "Originating Router IP address\n")

ALIAS_HIDDEN(show_bgp_l2vpn_evpn_route_vni_all, show_bgp_evpn_route_vni_all_cmd,
	     "show bgp evpn route vni all [detail] [vtep A.B.C.D]",
	     SHOW_STR BGP_STR EVPN_HELP_STR
	     EVPN_RT_HELP_STR
	     "VXLAN Network Identifier\n"
	     "All VNIs\n"
	     "Print Detailed Output\n"
	     "Remote VTEP\n"
	     "Remote VTEP IP address\n")

ALIAS_HIDDEN(show_bgp_l2vpn_evpn_import_rt, show_bgp_evpn_import_rt_cmd,
	     "show bgp evpn import-rt",
	     SHOW_STR BGP_STR EVPN_HELP_STR "Show import route target\n")

/* display L3VNI related info for a VRF instance */
DEFUN (show_bgp_vrf_l3vni_info,
       show_bgp_vrf_l3vni_info_cmd,
       "show bgp vrf VRFNAME vni [json]",
       SHOW_STR
       BGP_STR
       "show bgp vrf\n"
       "VRF Name\n"
       "L3-VNI\n"
       JSON_STR)
{
	char buf[ETHER_ADDR_STRLEN];
	char rt_buf[RT_ADDRSTRLEN];
	struct ethaddr rmac;
	int idx_vrf = 3;
	const char *name = NULL;
	struct bgp *bgp = NULL;
	struct listnode *node = NULL;
	struct evpn_bd *vpn = NULL;
	struct bgp_evpn_effective_wildcard_rt *wildcard_rt;
	struct bgp_evpn_effective_fq_rt *fq_rt;
	json_object *json = NULL;
	bool uj = use_json(argc, argv);
	char rd[RD_ADDRSTRLEN + 160], none[160];

	if (uj)
		json = json_object_new_object();

	name = argv[idx_vrf]->arg;
	bgp = bgp_lookup_by_name_filter(name, false);
	if (strmatch(name, VRF_DEFAULT_NAME))
		bgp = bgp_get_default();

	if (!bgp) {
		if (!uj)
			vty_out(vty, "BGP instance for VRF %s not found\n", name);
		else {
			json_object_string_add(json, "warning", "BGP instance not found");
			vty_out(vty, "%s\n", json_object_to_json_string(json));
			json_object_free(json);
		}
		return CMD_WARNING;
	}

	rmac = bgp_evpn_vrf_rmac(bgp);
	if (!json) {
		vty_out(vty, "BGP VRF: %s\n", name);
		vty_out(vty, "  Local-Ip: %pIA\n", &bgp->originator_ip);
		vty_out(vty, "  L3-VNI: %u\n", bgp->l3vni);
		vty_out(vty, "  Rmac: %s\n", prefix_mac2str(&rmac, buf, sizeof(buf)));
		vty_out(vty, "  VNI Filter: %s\n",
			CHECK_FLAG(bgp->vrf_flags, BGP_VRF_L3VNI_PREFIX_ROUTES_ONLY)
				? "prefix-routes-only"
				: "none");
		vty_out(vty, "  L2-VNI List:\n");
		vty_out(vty, "    ");
		for (ALL_LIST_ELEMENTS_RO(bgp->l2vnis, node, vpn))
			vty_out(vty, "%u  ", vpn->vni);
		vty_out(vty, "\n");
		vty_out(vty, "  Export-RTs:\n");
		vty_out(vty, "    ");
		frr_each (bgp_evpn_effective_fq_rt_slu, &bgp->effective_fq_export_rts, fq_rt) {
			bgp_evpn_format_fq_rt_ecom_val(rt_buf, sizeof(rt_buf), &fq_rt->ecom_val);
			vty_out(vty, "RT:%s  ", rt_buf);
		}
		vty_out(vty, "\n");
		vty_out(vty, "  Import-RTs:\n");
		vty_out(vty, "    ");
		frr_each (bgp_evpn_effective_wildcard_rt_slu, &bgp->effective_wildcard_import_rts,
			  wildcard_rt) {
			bgp_evpn_format_wildcard_rt_local_admin(rt_buf, sizeof(rt_buf),
								wildcard_rt->local_admin_nbo);
			vty_out(vty, "RT:%s  ", rt_buf);
		}
		frr_each (bgp_evpn_effective_fq_rt_slu, &bgp->effective_fq_import_rts, fq_rt) {
			bgp_evpn_format_fq_rt_ecom_val(rt_buf, sizeof(rt_buf), &fq_rt->ecom_val);
			vty_out(vty, "RT:%s  ", rt_buf);
		}
		vty_out(vty, "\n");
		vty_out(vty, "  RD: %s\n",
			bgp_evpn_rd_text(rd, sizeof(rd), bgp_evpn_vrf_held_rd(bgp), bgp->asnotation,
					 bgp_evpn_vrf_rd_none(bgp, none, sizeof(none))));
	} else {
		/* Emit the common L3VNI schema */
		display_l3vni(vty, bgp, json);
	}

	if (uj)
		vty_json(vty, json);
	return CMD_SUCCESS;
}

static int vni_cmp(const void **a, const void **b)
{
	const struct evpn_bd *first = *a;
	const struct evpn_bd *secnd = *b;

	return secnd->vni - first->vni;
}

/*
 * Output EVPN configuration information.
 */
void bgp_config_write_evpn_info(struct vty *vty, struct bgp *bgp, afi_t afi, safi_t safi)
{
	struct bgp_evpn_rt_config *rt_config = bgp->vrf_route_target_config;
	struct bgp_evpn_cfgd_rt *cfgd_rt;
	const char *autort_mode_str;
	char rt_buf[RT_ADDRSTRLEN];
	bool mh_owner = bgp->evpn_attachment;

	if (hashcount(bgp->evpn_bd_hash)) {
		struct list *vnilist = hash_to_list(bgp->evpn_bd_hash);
		struct listnode *ln;
		struct evpn_bd *data;

		list_sort(vnilist, vni_cmp);
		for (ALL_LIST_ELEMENTS_RO(vnilist, ln, data))
			write_vni_config(vty, data);

		list_delete(&vnilist);
	}

	if (bgp->evpn_info->soo) {
		char *ecom_str;

		ecom_str = ecommunity_ecom2str(bgp->evpn_info->soo, ECOMMUNITY_FORMAT_ROUTE_MAP, 0);
		vty_out(vty, "  mac-vrf soo %s\n", ecom_str);
		ecommunity_strfree(&ecom_str);
	}

	/* the process's multihoming settings: the EVPN instance's only */
	if (mh_owner && bgp_mh_info->evi_per_es_frag != BGP_EVPN_MAX_EVI_PER_ES_FRAG)
		vty_out(vty, "  ead-es-frag evi-limit %u\n", bgp_mh_info->evi_per_es_frag);

	if (mh_owner && bgp_mh_info->host_routes_use_l3nhg != BGP_EVPN_MH_USE_ES_L3NHG_DEF) {
		if (bgp_mh_info->host_routes_use_l3nhg)
			vty_out(vty, "  use-es-l3nhg\n");
		else
			vty_out(vty, "  no use-es-l3nhg\n");
	}

	if (mh_owner && bgp_mh_info->enable_ead_evi_rx != BGP_EVPN_MH_EAD_EVI_RX_DEF) {
		if (bgp_mh_info->enable_ead_evi_rx)
			vty_out(vty, "  no disable-ead-evi-rx\n");
		else
			vty_out(vty, "  disable-ead-evi-rx\n");
	}

	if (mh_owner && bgp_mh_info->enable_ead_evi_tx != BGP_EVPN_MH_EAD_EVI_TX_DEF) {
		if (bgp_mh_info->enable_ead_evi_tx)
			vty_out(vty, "  no disable-ead-evi-tx\n");
		else
			vty_out(vty, "  disable-ead-evi-tx\n");
	}

	if (!bgp->evpn_info->dup_addr_detect)
		vty_out(vty, "  no dup-addr-detection\n");

	if (bgp->evpn_info->dad_max_moves != EVPN_DAD_DEFAULT_MAX_MOVES ||
	    bgp->evpn_info->dad_time != EVPN_DAD_DEFAULT_TIME)
		vty_out(vty, "  dup-addr-detection max-moves %u time %u\n",
			bgp->evpn_info->dad_max_moves, bgp->evpn_info->dad_time);

	if (bgp->evpn_info->dad_freeze) {
		if (bgp->evpn_info->dad_freeze_time)
			vty_out(vty, "  dup-addr-detection freeze %u\n",
				bgp->evpn_info->dad_freeze_time);
		else
			vty_out(vty, "  dup-addr-detection freeze permanent\n");
	}

	if (bgp->vxlan_flood_ctrl == VXLAN_FLOOD_DISABLED)
		vty_out(vty, "  flooding disable\n");

	if (CHECK_FLAG(bgp->af_flags[AFI_L2VPN][SAFI_EVPN], BGP_L2VPN_EVPN_ADV_IPV4_UNICAST) ||
	    CHECK_FLAG(bgp->af_flags[AFI_L2VPN][SAFI_EVPN], BGP_L2VPN_EVPN_ADV_IPV4_UNICAST_GW_IP)) {
		vty_out(vty, "  advertise ipv4 unicast");
		if (CHECK_FLAG(bgp->af_flags[AFI_L2VPN][SAFI_EVPN],
			       BGP_L2VPN_EVPN_ADV_IPV4_UNICAST_GW_IP))
			vty_out(vty, " gateway-ip");
		if (bgp->adv_cmd_rmap[AFI_IP][SAFI_UNICAST].name)
			vty_out(vty, " route-map %s", bgp->adv_cmd_rmap[AFI_IP][SAFI_UNICAST].name);
		if (CHECK_FLAG(bgp->af_flags[AFI_L2VPN][SAFI_EVPN],
			       BGP_L2VPN_EVPN_SUPPRESS_IPV4_IMPORT_FROM_EVPN))
			vty_out(vty, " skip-evpn-imported");
		vty_out(vty, "\n");
	}

	/* EAD ES export route-target */
	if (mh_owner && listcount(bgp_mh_info->ead_es_export_rtl)) {
		struct ecommunity *ecom;
		char *ecom_str;
		struct listnode *node;

		for (ALL_LIST_ELEMENTS_RO(bgp_mh_info->ead_es_export_rtl, node, ecom)) {
			ecom_str = ecommunity_ecom2str(ecom, ECOMMUNITY_FORMAT_ROUTE_MAP, 0);
			vty_out(vty, "  ead-es-route-target export %s\n", ecom_str);
			XFREE(MTYPE_ECOMMUNITY_STR, ecom_str);
		}
	}

	if (CHECK_FLAG(bgp->af_flags[AFI_L2VPN][SAFI_EVPN], BGP_L2VPN_EVPN_ADV_IPV6_UNICAST) ||
	    CHECK_FLAG(bgp->af_flags[AFI_L2VPN][SAFI_EVPN], BGP_L2VPN_EVPN_ADV_IPV6_UNICAST_GW_IP)) {
		vty_out(vty, "  advertise ipv6 unicast");
		if (CHECK_FLAG(bgp->af_flags[AFI_L2VPN][SAFI_EVPN],
			       BGP_L2VPN_EVPN_ADV_IPV6_UNICAST_GW_IP))
			vty_out(vty, " gateway-ip");
		if (bgp->adv_cmd_rmap[AFI_IP6][SAFI_UNICAST].name)
			vty_out(vty, " route-map %s",
				bgp->adv_cmd_rmap[AFI_IP6][SAFI_UNICAST].name);
		if (CHECK_FLAG(bgp->af_flags[AFI_L2VPN][SAFI_EVPN],
			       BGP_L2VPN_EVPN_SUPPRESS_IPV6_IMPORT_FROM_EVPN))
			vty_out(vty, " skip-evpn-imported");
		vty_out(vty, "\n");
	}

	if (CHECK_FLAG(bgp->af_flags[AFI_L2VPN][SAFI_EVPN], BGP_L2VPN_EVPN_DEFAULT_ORIGINATE_IPV4))
		vty_out(vty, "  default-originate ipv4\n");

	if (CHECK_FLAG(bgp->af_flags[AFI_L2VPN][SAFI_EVPN], BGP_L2VPN_EVPN_DEFAULT_ORIGINATE_IPV6))
		vty_out(vty, "  default-originate ipv6\n");

	if (bgp->inst_type == BGP_INSTANCE_TYPE_VRF) {
		/*
		 * the line says what was
		 * configured, the static IP and MAC, not the MAC in effect
		 * (pip_rmac, which may be zebra's); a static MAC with the IP
		 * 0.0.0.0 is written too. An IPv6 static IP comes from the
		 * model only: its line is state text, the command takes IPv4.
		 */
		if (bgp->evpn_info->advertise_pip &&
		    (!ipaddr_is_zero(&bgp->evpn_info->pip_ip_static) ||
		     !is_zero_mac(&bgp->evpn_info->pip_rmac_static))) {
			if (IS_IPADDR_V6(&bgp->evpn_info->pip_ip_static))
				vty_out(vty, "  advertise-pip ip %pI6",
					&bgp->evpn_info->pip_ip_static.ipaddr_v6);
			else
				vty_out(vty, "  advertise-pip ip %pI4",
					&bgp->evpn_info->pip_ip_static.ipaddr_v4);
			if (!is_zero_mac(&(bgp->evpn_info->pip_rmac_static))) {
				char buf[ETHER_ADDR_STRLEN];

				vty_out(vty, " mac %s",
					prefix_mac2str(&bgp->evpn_info->pip_rmac_static, buf,
						       sizeof(buf)));
			}
			vty_out(vty, "\n");
		} else if (bgp->evpn_info->advertise_pip != BGP_EVPN_ADVERTISE_PIP_DEFAULT) {
			vty_out(vty, "  %sadvertise-pip\n",
				bgp->evpn_info->advertise_pip ? "" : "no ");
		}
	}
	if (CHECK_FLAG(bgp->vrf_flags, BGP_VRF_RD_CFGD))
		vty_out(vty, "  rd %s\n", bgp->vrf_prd_pretty);

	/* import route-target */
	frr_each (bgp_evpn_cfgd_rt_slu, &rt_config->cfgd_import, cfgd_rt) {
		bgp_evpn_format_cfgd_rt(rt_buf, sizeof(rt_buf), cfgd_rt);
		vty_out(vty, "  route-target import %s\n", rt_buf);
	}

	/* import auto route-target */
	autort_mode_str = bgp_evpn_autort_mode_str(rt_config->autort_cfgd_import);
	if (autort_mode_str)
		vty_out(vty, "  auto-route-target import %s\n", autort_mode_str);
	if (bgp->autort_rfc8365_import)
		vty_out(vty, "  auto-route-target import rfc8365-compatible\n");

	/* export route-target */
	frr_each (bgp_evpn_cfgd_rt_slu, &rt_config->cfgd_export, cfgd_rt) {
		bgp_evpn_format_cfgd_rt(rt_buf, sizeof(rt_buf), cfgd_rt);
		vty_out(vty, "  route-target export %s\n", rt_buf);
	}

	/* export auto route-target */
	autort_mode_str = bgp_evpn_autort_mode_str(rt_config->autort_cfgd_export);
	if (autort_mode_str)
		vty_out(vty, "  auto-route-target export %s\n", autort_mode_str);
	if (bgp->autort_rfc8365_export)
		vty_out(vty, "  auto-route-target export rfc8365-compatible\n");
}

void bgp_ethernetvpn_init(void)
{
	install_element(VIEW_NODE, &show_ip_bgp_l2vpn_evpn_cmd);
	install_element(VIEW_NODE, &show_ip_bgp_l2vpn_evpn_rd_cmd);
	install_element(VIEW_NODE, &show_ip_bgp_l2vpn_evpn_all_tags_cmd);
	install_element(VIEW_NODE, &show_ip_bgp_l2vpn_evpn_rd_tags_cmd);
	install_element(VIEW_NODE,
			&show_ip_bgp_l2vpn_evpn_neighbor_routes_cmd);
	install_element(VIEW_NODE,
			&show_ip_bgp_l2vpn_evpn_rd_neighbor_routes_cmd);
	install_element(
		VIEW_NODE,
		&show_ip_bgp_l2vpn_evpn_neighbor_advertised_routes_cmd);
	install_element(
		VIEW_NODE,
		&show_ip_bgp_l2vpn_evpn_rd_neighbor_advertised_routes_cmd);
	install_element(VIEW_NODE, &show_ip_bgp_evpn_rd_overlay_cmd);
	install_element(VIEW_NODE, &show_ip_bgp_l2vpn_evpn_all_overlay_cmd);

	/* "show bgp l2vpn evpn" commands. */
	install_element(VIEW_NODE, &show_bgp_l2vpn_evpn_domain_cmd);
	install_element(VIEW_NODE, &show_bgp_l2vpn_evpn_es_cmd);
	install_element(VIEW_NODE, &show_bgp_l2vpn_evpn_es_evi_cmd);
	install_element(VIEW_NODE, &show_bgp_l2vpn_evpn_es_vrf_cmd);
	install_element(VIEW_NODE, &show_bgp_l2vpn_evpn_nh_cmd);
	install_element(VIEW_NODE, &show_bgp_l2vpn_evpn_vni_cmd);
	install_element(VIEW_NODE, &show_bgp_l2vpn_evpn_summary_cmd);
	install_element(VIEW_NODE, &show_bgp_l2vpn_evpn_route_cmd);
	install_element(VIEW_NODE, &show_bgp_l2vpn_evpn_route_rd_cmd);
	install_element(VIEW_NODE, &show_bgp_l2vpn_evpn_route_rd_macip_cmd);
	install_element(VIEW_NODE, &show_bgp_l2vpn_evpn_route_rd_prefix_cmd);
	install_element(VIEW_NODE, &show_bgp_l2vpn_evpn_route_esi_cmd);
	install_element(VIEW_NODE, &show_bgp_l2vpn_evpn_route_vni_cmd);
	install_element(VIEW_NODE,
			&show_bgp_l2vpn_evpn_route_vni_multicast_cmd);
	install_element(VIEW_NODE, &show_bgp_l2vpn_evpn_route_vni_macip_cmd);
	install_element(VIEW_NODE, &show_bgp_l2vpn_evpn_route_vni_all_cmd);
	install_element(VIEW_NODE,
			&show_bgp_l2vpn_evpn_route_mac_ip_evi_es_cmd);
	install_element(VIEW_NODE,
			&show_bgp_l2vpn_evpn_route_mac_ip_global_es_cmd);
	install_element(VIEW_NODE, &show_bgp_l2vpn_evpn_import_rt_cmd);
	install_element(VIEW_NODE, &show_bgp_l2vpn_evpn_vrf_import_rt_cmd);
	install_element(VIEW_NODE,
			&show_bgp_vrf_unicast_skip_evpn_imported_cmd);

	/* "show bgp vni" commands. */
	install_element(VIEW_NODE, &show_bgp_vni_all_cmd);
	install_element(VIEW_NODE, &show_bgp_vni_all_ead_cmd);
	install_element(VIEW_NODE, &show_bgp_vni_all_macip_mac_cmd);
	install_element(VIEW_NODE, &show_bgp_vni_all_macip_ip_cmd);
	install_element(VIEW_NODE, &show_bgp_vni_all_imet_cmd);
	install_element(VIEW_NODE, &show_bgp_vni_cmd);
	install_element(VIEW_NODE, &show_bgp_vni_ead_cmd);
	install_element(VIEW_NODE, &show_bgp_vni_macip_mac_cmd);
	install_element(VIEW_NODE, &show_bgp_vni_macip_ip_cmd);
	install_element(VIEW_NODE, &show_bgp_vni_imet_cmd);
	install_element(VIEW_NODE, &show_bgp_vni_macip_mac_addr_cmd);
	install_element(VIEW_NODE, &show_bgp_vni_macip_ip_addr_cmd);

	/* "show bgp evpn" commands. */
	install_element(VIEW_NODE, &show_bgp_evpn_vni_cmd);
	install_element(VIEW_NODE, &show_bgp_evpn_summary_cmd);
	install_element(VIEW_NODE, &show_bgp_evpn_route_cmd);
	install_element(VIEW_NODE, &show_bgp_evpn_route_rd_cmd);
	install_element(VIEW_NODE, &show_bgp_evpn_route_rd_macip_cmd);
	install_element(VIEW_NODE, &show_bgp_evpn_route_rd_prefix_cmd);
	install_element(VIEW_NODE, &show_bgp_evpn_route_vni_cmd);
	install_element(VIEW_NODE, &show_bgp_evpn_route_vni_multicast_cmd);
	install_element(VIEW_NODE, &show_bgp_evpn_route_vni_macip_cmd);
	install_element(VIEW_NODE, &show_bgp_evpn_route_vni_all_cmd);
	install_element(VIEW_NODE, &show_bgp_evpn_import_rt_cmd);
	install_element(VIEW_NODE, &show_bgp_vrf_l3vni_info_cmd);
	install_element(VIEW_NODE, &show_bgp_l2vpn_evpn_com_cmd);
	install_element(VIEW_NODE, &show_bgp_l2vpn_evpn_rt_cmd);
}
