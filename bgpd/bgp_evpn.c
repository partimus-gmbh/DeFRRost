// SPDX-License-Identifier: GPL-2.0-or-later
/* Ethernet-VPN Packet and vty Processing File
 * Copyright (C) 2016 6WIND
 * Copyright (C) 2017 Cumulus Networks, Inc.
 */

#include <zebra.h>

#include "command.h"
#include "filter.h"
#include "prefix.h"
#include "log.h"
#include "memory.h"
#include "stream.h"
#include "hash.h"
#include "jhash.h"
#include "zclient.h"

#include "lib/printfrr.h"
#include "lib/darr.h"

#include "bgpd/bgp_attr_evpn.h"
#include "bgpd/bgpd.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_evpn_vrf_import.h"
#include "bgpd/bgp_evpn_bd_link.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_encap_types.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_errors.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_zebra.h"
#include "bgpd/bgp_nexthop.h"
#include "bgpd/bgp_addpath.h"
#include "bgpd/bgp_mac.h"
#include "bgpd/bgp_evpn_irb.h"
#include "bgpd/bgp_vty.h"
#include "bgpd/bgp_global_cfg.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_trace.h"
#include "bgpd/bgp_mpath.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_path_walk.h"
#include "bgpd/bgp_rd_index.h"
#include "bgpd/bgp_rd.h"
#include "bgpd/bgp_model.h"
#include "bgpd/bgp_model_evpn.h"
#include "bgpd/bgp_evpn_hold.h"

/*
 * Definitions and external declarations.
 */
DEFINE_QOBJ_TYPE(evpn_bd);
DEFINE_QOBJ_TYPE(bgp_evpn_es);

DEFINE_MTYPE_STATIC(BGPD, BGP_EVPN_INFO, "BGP EVPN instance information");
DEFINE_MTYPE_STATIC(BGPD, EVPN_EVI, "BGP EVPN instance of a bridge domain");
DEFINE_MTYPE_STATIC(BGPD, BGP_EVPN_RT_CONFIG, "BGP EVPN Route Target Config");
DEFINE_MTYPE_STATIC(BGPD, BGP_EVPN_CFGD_RT, "BGP EVPN Configured Route Target");
DEFINE_MTYPE_STATIC(BGPD, BGP_EVPN_EFFECTIVE_WILDCARD_RT,
		    "BGP EVPN Effective Wildcard Route Target");
DEFINE_MTYPE_STATIC(BGPD, BGP_EVPN_EFFECTIVE_FQ_RT,
		    "BGP EVPN Effective Fully Qualified Route Target");
DEFINE_MTYPE_STATIC(BGPD, BGP_EVPN_L2VNI_FQ_IRT_NODE,
		    "BGP EVPN L2VNI Fully Qualified Import Route Target");
DEFINE_MTYPE_STATIC(BGPD, BGP_EVPN_L2VNI_WILDCARD_IRT_NODE,
		    "BGP EVPN L2VNI Wildcard Import Route Target");
DEFINE_MTYPE_STATIC(BGPD, BGP_EVPN_VRF_FQ_IRT_NODE,
		    "BGP EVPN VRF Fully Qualified Import Route Target");
DEFINE_MTYPE_STATIC(BGPD, BGP_EVPN_VRF_WILDCARD_IRT_NODE,
		    "BGP EVPN VRF Wildcard Import Route Target");

/*
 * Static function declarations
 */
static void bgp_evpn_remote_ip_hash_init(struct evpn_bd *evpn);
static void bgp_evpn_remote_ip_hash_destroy(struct evpn_bd *evpn, bool force);
static void bgp_evpn_remote_ip_hash_add(struct evpn_bd *vpn, struct bgp_path_info *pi);
static void bgp_evpn_remote_ip_hash_del(struct evpn_bd *vpn, struct bgp_path_info *pi);
static void bgp_evpn_remote_ip_hash_iterate(struct evpn_bd *vpn,
					    void (*func)(struct hash_bucket *, void *), void *arg);
static void evpn_bd_link_to_svi_hash(struct bgp *bgp, struct evpn_bd *vpn);
static void evpn_bd_unlink_from_svi_hash(struct bgp *bgp, struct evpn_bd *vpn);
static unsigned int evpn_bd_svi_hash_key_make(const void *p);
static bool evpn_bd_svi_hash_cmp(const void *p1, const void *p2);
static void bgp_evpn_gateway_ip_unresolve(struct evpn_bd *vpn, struct ipaddr *addr, bool force);
static void bgp_evpn_gateway_ip_reevaluate(struct evpn_bd *vpn, struct bgp *bgp_vrf,
					   const struct prefix_evpn *evp);
static bool bgp_evpn_pip_ip_usable(struct bgp *bgp_vrf, const struct ipaddr *vtep_ip);
static struct ipaddr zero_vtep_ip = {
	.ipa_type = IPADDR_V4,
	.ip = {
		._v4_addr = {0},
	}
};

static uint32_t bgp_evpn_addpath_id_for_path(const struct bgp *bgp, const struct bgp_path_info *pi,
					     afi_t afi);

static const char *vxlan_flood_control_str(enum vxlan_flood_control flood_ctrl)
{
	switch (flood_ctrl) {
	case VXLAN_FLOOD_HEAD_END_REPL:
		return "Flooding";
	case VXLAN_FLOOD_DISABLED:
		return "Disabled";
	case VXLAN_FLOOD_PIM_SM:
		return "PIM-SM";
	case VXLAN_FLOOD_INHERIT_GLOBAL:
		return "Inherit Global";
	default:
		return "unknown";
	}
}

/*
 * Private functions.
 */

/* Allocate a user configured route target */
static struct bgp_evpn_cfgd_rt *bgp_evpn_cfgd_rt_new(void)
{
	return XCALLOC(MTYPE_BGP_EVPN_CFGD_RT, sizeof(struct bgp_evpn_cfgd_rt));
}

/* Free a user configured route target */
void bgp_evpn_cfgd_rt_free(struct bgp_evpn_cfgd_rt *cfgd_rt)
{
	if (!cfgd_rt)
		return;

	XFREE(MTYPE_BGP_EVPN_CFGD_RT, cfgd_rt);
}

/* Duplicate a user configured route target. Needed by "route-target
 * both", which is an alias for import plus export and thus stores two
 * copies, one per direction.
 */
struct bgp_evpn_cfgd_rt *bgp_evpn_cfgd_rt_dup(const struct bgp_evpn_cfgd_rt *cfgd_rt)
{
	struct bgp_evpn_cfgd_rt *new_rt = bgp_evpn_cfgd_rt_new();

	new_rt->type = cfgd_rt->type;
	new_rt->payload = cfgd_rt->payload;

	return new_rt;
}

/*
 * Comparison function for user configured route targets. Sort order:
 * 1) by type, in order of enum bgp_evpn_cfgd_rt_type
 * 2) within a type by AS number/IP address (ascending), then by local
 *    admin (ascending)
 */
int bgp_evpn_cfgd_rt_cmp(const struct bgp_evpn_cfgd_rt *rt1, const struct bgp_evpn_cfgd_rt *rt2)
{
	if (rt1->type != rt2->type)
		return rt1->type < rt2->type ? -1 : 1;

	switch (rt1->type) {
	case BGP_EVPN_CFGD_RT_TYPE_WILDCARD:
		if (rt1->payload.wildcard_rt.local_admin != rt2->payload.wildcard_rt.local_admin)
			return rt1->payload.wildcard_rt.local_admin <
					       rt2->payload.wildcard_rt.local_admin
				       ? -1
				       : 1;

		return 0;

	case BGP_EVPN_CFGD_RT_TYPE_AS2:
		if (rt1->payload.as2_rt.as != rt2->payload.as2_rt.as)
			return rt1->payload.as2_rt.as < rt2->payload.as2_rt.as ? -1 : 1;

		if (rt1->payload.as2_rt.local_admin != rt2->payload.as2_rt.local_admin)
			return rt1->payload.as2_rt.local_admin < rt2->payload.as2_rt.local_admin
				       ? -1
				       : 1;

		return 0;

	case BGP_EVPN_CFGD_RT_TYPE_IP4:
		if (rt1->payload.ip4_rt.ip.s_addr != rt2->payload.ip4_rt.ip.s_addr)
			return ntohl(rt1->payload.ip4_rt.ip.s_addr) <
					       ntohl(rt2->payload.ip4_rt.ip.s_addr)
				       ? -1
				       : 1;

		if (rt1->payload.ip4_rt.local_admin != rt2->payload.ip4_rt.local_admin)
			return rt1->payload.ip4_rt.local_admin < rt2->payload.ip4_rt.local_admin
				       ? -1
				       : 1;

		return 0;

	case BGP_EVPN_CFGD_RT_TYPE_AS4:
		if (rt1->payload.as4_rt.as != rt2->payload.as4_rt.as)
			return rt1->payload.as4_rt.as < rt2->payload.as4_rt.as ? -1 : 1;

		if (rt1->payload.as4_rt.local_admin != rt2->payload.as4_rt.local_admin)
			return rt1->payload.as4_rt.local_admin < rt2->payload.as4_rt.local_admin
				       ? -1
				       : 1;

		return 0;

	default:
		assert(!"Unknown configured route target type, only valid types are constructed");
		return 0;
	}
}

int bgp_evpn_effective_wildcard_rt_cmp(const struct bgp_evpn_effective_wildcard_rt *rt1,
				       const struct bgp_evpn_effective_wildcard_rt *rt2)
{
	if (rt1->local_admin_nbo != rt2->local_admin_nbo)
		return rt1->local_admin_nbo < rt2->local_admin_nbo ? -1 : 1;

	return 0;
}

/*
 * Comparison function for effective fully qualified route targets.
 * Sorts by ecommunity type (AS2 before IP4 before AS4), then by AS
 * number/IP address, then by local admin, each ascending.
 */
int bgp_evpn_effective_fq_rt_cmp(const struct bgp_evpn_effective_fq_rt *rt1,
				 const struct bgp_evpn_effective_fq_rt *rt2)
{
	uint8_t rt1_type = rt1->ecom_val.val[0];
	uint8_t rt2_type = rt2->ecom_val.val[0];
	uint8_t rt1_sub_type = rt1->ecom_val.val[1];
	uint8_t rt2_sub_type = rt2->ecom_val.val[1];

	/* Only ECOMMUNITY_ROUTE_TARGET should ever be stored here */
	if (rt1_sub_type != rt2_sub_type)
		return rt1_sub_type < rt2_sub_type ? -1 : 1;

	if (rt1_type != rt2_type)
		return rt1_type < rt2_type ? -1 : 1;

	switch (rt1_type) {
	case ECOMMUNITY_ENCODE_AS: {
		uint16_t rt1_as, rt2_as;
		uint32_t rt1_local_admin, rt2_local_admin;

		ptr_get_be16(rt1->ecom_val.val + 2, &rt1_as);
		ptr_get_be16(rt2->ecom_val.val + 2, &rt2_as);

		if (rt1_as != rt2_as)
			return rt1_as < rt2_as ? -1 : 1;

		ptr_get_be32(rt1->ecom_val.val + 4, &rt1_local_admin);
		ptr_get_be32(rt2->ecom_val.val + 4, &rt2_local_admin);

		if (rt1_local_admin != rt2_local_admin)
			return rt1_local_admin < rt2_local_admin ? -1 : 1;

		return 0;
	}
	case ECOMMUNITY_ENCODE_IP: {
		uint16_t rt1_local_admin, rt2_local_admin;
		int ip_cmp;

		ip_cmp = memcmp(rt1->ecom_val.val + 2, rt2->ecom_val.val + 2,
				sizeof(struct in_addr));
		if (ip_cmp != 0)
			return ip_cmp;

		ptr_get_be16(rt1->ecom_val.val + 6, &rt1_local_admin);
		ptr_get_be16(rt2->ecom_val.val + 6, &rt2_local_admin);

		if (rt1_local_admin != rt2_local_admin)
			return rt1_local_admin < rt2_local_admin ? -1 : 1;

		return 0;
	}
	case ECOMMUNITY_ENCODE_AS4: {
		uint32_t rt1_as, rt2_as;
		uint16_t rt1_local_admin, rt2_local_admin;

		ptr_get_be32(rt1->ecom_val.val + 2, &rt1_as);
		ptr_get_be32(rt2->ecom_val.val + 2, &rt2_as);

		if (rt1_as != rt2_as)
			return rt1_as < rt2_as ? -1 : 1;

		ptr_get_be16(rt1->ecom_val.val + 6, &rt1_local_admin);
		ptr_get_be16(rt2->ecom_val.val + 6, &rt2_local_admin);

		if (rt1_local_admin != rt2_local_admin)
			return rt1_local_admin < rt2_local_admin ? -1 : 1;

		return 0;
	}
	default:
		assert(!"Unknown extended community encoding, only route targets are stored here");
		return 0;
	}
}

struct bgp_evpn_rt_config *bgp_evpn_rt_config_new(void)
{
	struct bgp_evpn_rt_config *rt_config;

	rt_config = XCALLOC(MTYPE_BGP_EVPN_RT_CONFIG, sizeof(struct bgp_evpn_rt_config));

	bgp_evpn_cfgd_rt_slu_init(&rt_config->cfgd_import);
	bgp_evpn_cfgd_rt_slu_init(&rt_config->cfgd_export);

	return rt_config;
}

void bgp_evpn_rt_config_free(struct bgp_evpn_rt_config *rt_config)
{
	struct bgp_evpn_cfgd_rt *cfgd_rt;

	if (!rt_config)
		return;

	while ((cfgd_rt = bgp_evpn_cfgd_rt_slu_pop(&rt_config->cfgd_import)))
		bgp_evpn_cfgd_rt_free(cfgd_rt);
	bgp_evpn_cfgd_rt_slu_fini(&rt_config->cfgd_import);

	while ((cfgd_rt = bgp_evpn_cfgd_rt_slu_pop(&rt_config->cfgd_export)))
		bgp_evpn_cfgd_rt_free(cfgd_rt);
	bgp_evpn_cfgd_rt_slu_fini(&rt_config->cfgd_export);

	XFREE(MTYPE_BGP_EVPN_RT_CONFIG, rt_config);
}

static void bgp_evpn_format_wildcard_rt(char *buf, size_t buflen, uint32_t local_admin)
{
	snprintfrr(buf, buflen, "*:%u", local_admin);
}

static void bgp_evpn_format_as2_rt(char *buf, size_t buflen, uint16_t as, uint32_t local_admin)
{
	snprintfrr(buf, buflen, "%u:%u", as, local_admin);
}

static void bgp_evpn_format_ip4_rt(char *buf, size_t buflen, struct in_addr ip,
				   uint16_t local_admin)
{
	snprintfrr(buf, buflen, "%pI4:%u", &ip, local_admin);
}

static void bgp_evpn_format_as4_rt(char *buf, size_t buflen, uint32_t as, uint16_t local_admin)
{
	snprintfrr(buf, buflen, "%u:%u", as, local_admin);
}

void bgp_evpn_format_wildcard_rt_local_admin(char *buf, size_t buflen, uint32_t local_admin_nbo)
{
	bgp_evpn_format_wildcard_rt(buf, buflen, ntohl(local_admin_nbo));
}

void bgp_evpn_format_fq_rt_ecom_val(char *buf, size_t buflen, const struct ecommunity_val *eval)
{
	uint8_t sub_type = eval->val[1];

	if (sub_type != ECOMMUNITY_ROUTE_TARGET) {
		snprintfrr(buf, buflen, "(Invalid RT, wrong subtype)");
		return;
	}

	switch (eval->val[0]) {
	case ECOMMUNITY_ENCODE_AS: {
		uint16_t as2;
		uint32_t local_admin;

		ptr_get_be16(eval->val + 2, &as2);
		ptr_get_be32(eval->val + 4, &local_admin);
		bgp_evpn_format_as2_rt(buf, buflen, as2, local_admin);
		break;
	}
	case ECOMMUNITY_ENCODE_IP: {
		struct in_addr ip;
		uint16_t local_admin;

		memcpy(&ip, eval->val + 2, sizeof(struct in_addr));
		ptr_get_be16(eval->val + 6, &local_admin);
		bgp_evpn_format_ip4_rt(buf, buflen, ip, local_admin);
		break;
	}
	case ECOMMUNITY_ENCODE_AS4: {
		uint32_t as4;
		uint16_t local_admin;

		ptr_get_be32(eval->val + 2, &as4);
		ptr_get_be16(eval->val + 6, &local_admin);
		bgp_evpn_format_as4_rt(buf, buflen, as4, local_admin);
		break;
	}
	default:
		snprintfrr(buf, buflen, "(Invalid RT, wrong type)");
		break;
	}
}

void bgp_evpn_format_cfgd_rt(char *buf, size_t buflen, const struct bgp_evpn_cfgd_rt *cfgd_rt)
{
	switch (cfgd_rt->type) {
	case BGP_EVPN_CFGD_RT_TYPE_WILDCARD:
		bgp_evpn_format_wildcard_rt(buf, buflen, cfgd_rt->payload.wildcard_rt.local_admin);
		break;
	case BGP_EVPN_CFGD_RT_TYPE_AS2:
		bgp_evpn_format_as2_rt(buf, buflen, cfgd_rt->payload.as2_rt.as,
				       cfgd_rt->payload.as2_rt.local_admin);
		break;
	case BGP_EVPN_CFGD_RT_TYPE_IP4:
		bgp_evpn_format_ip4_rt(buf, buflen, cfgd_rt->payload.ip4_rt.ip,
				       cfgd_rt->payload.ip4_rt.local_admin);
		break;
	case BGP_EVPN_CFGD_RT_TYPE_AS4:
		bgp_evpn_format_as4_rt(buf, buflen, cfgd_rt->payload.as4_rt.as,
				       cfgd_rt->payload.as4_rt.local_admin);
		break;
	default:
		snprintfrr(buf, buflen, "(Invalid RT, unknown type)");
		break;
	}
}

/* Allocate an effective wildcard route target */
static struct bgp_evpn_effective_wildcard_rt *
bgp_evpn_effective_wildcard_rt_new(uint32_t local_admin_nbo)
{
	struct bgp_evpn_effective_wildcard_rt *wildcard_rt;

	wildcard_rt = XCALLOC(MTYPE_BGP_EVPN_EFFECTIVE_WILDCARD_RT,
			      sizeof(struct bgp_evpn_effective_wildcard_rt));
	wildcard_rt->local_admin_nbo = local_admin_nbo;

	return wildcard_rt;
}

/* Free an effective wildcard route target */
static void bgp_evpn_effective_wildcard_rt_free(struct bgp_evpn_effective_wildcard_rt *wildcard_rt)
{
	XFREE(MTYPE_BGP_EVPN_EFFECTIVE_WILDCARD_RT, wildcard_rt);
}

/* Allocate an effective fully qualified route target */
static struct bgp_evpn_effective_fq_rt *
bgp_evpn_effective_fq_rt_new(const struct ecommunity_val *eval)
{
	struct bgp_evpn_effective_fq_rt *fq_rt;

	fq_rt = XCALLOC(MTYPE_BGP_EVPN_EFFECTIVE_FQ_RT, sizeof(struct bgp_evpn_effective_fq_rt));
	memcpy(&fq_rt->ecom_val, eval, ECOMMUNITY_SIZE);

	return fq_rt;
}

/* Free an effective fully qualified route target */
static void bgp_evpn_effective_fq_rt_free(struct bgp_evpn_effective_fq_rt *fq_rt)
{
	XFREE(MTYPE_BGP_EVPN_EFFECTIVE_FQ_RT, fq_rt);
}

/* Remove and free all entries of an effective wildcard route target list */
static void
bgp_evpn_effective_wildcard_rt_list_flush(struct bgp_evpn_effective_wildcard_rt_slu_head *head)
{
	struct bgp_evpn_effective_wildcard_rt *wildcard_rt;

	while ((wildcard_rt = bgp_evpn_effective_wildcard_rt_slu_pop(head)))
		bgp_evpn_effective_wildcard_rt_free(wildcard_rt);
}

/* Remove and free all entries of an effective fully qualified route
 * target list
 */
static void bgp_evpn_effective_fq_rt_list_flush(struct bgp_evpn_effective_fq_rt_slu_head *head)
{
	struct bgp_evpn_effective_fq_rt *fq_rt;

	while ((fq_rt = bgp_evpn_effective_fq_rt_slu_pop(head)))
		bgp_evpn_effective_fq_rt_free(fq_rt);
}

/*
 * Make vni hash key.
 */
static unsigned int evpn_bd_hash_key_make(const void *p)
{
	const struct evpn_bd *vpn = p;
	return (jhash_1word(vpn->vni, 0));
}

/*
 * Comparison function for vni hash
 */
static bool evpn_bd_hash_cmp(const void *p1, const void *p2)
{
	const struct evpn_bd *vpn1 = p1;
	const struct evpn_bd *vpn2 = p2;

	return vpn1->vni == vpn2->vni;
}

int evpn_bd_list_cmp(void *p1, void *p2)
{
	const struct evpn_bd *vpn1 = p1;
	const struct evpn_bd *vpn2 = p2;

	return vpn1->vni - vpn2->vni;
}

/*
 * Comparison and hash key functions for the vrf import rt hashes
 */
int bgp_evpn_vrf_fq_irt_cmp(const struct bgp_evpn_vrf_fq_irt_node *irt1,
			    const struct bgp_evpn_vrf_fq_irt_node *irt2)
{
	return memcmp(irt1->rt.val, irt2->rt.val, ECOMMUNITY_SIZE);
}

uint32_t bgp_evpn_vrf_fq_irt_hash(const struct bgp_evpn_vrf_fq_irt_node *irt)
{
	return jhash(irt->rt.val, ECOMMUNITY_SIZE, 0x5abc1234);
}

int bgp_evpn_vrf_wildcard_irt_cmp(const struct bgp_evpn_vrf_wildcard_irt_node *irt1,
				  const struct bgp_evpn_vrf_wildcard_irt_node *irt2)
{
	if (irt1->local_admin_nbo != irt2->local_admin_nbo)
		return irt1->local_admin_nbo < irt2->local_admin_nbo ? -1 : 1;

	return 0;
}

uint32_t bgp_evpn_vrf_wildcard_irt_hash(const struct bgp_evpn_vrf_wildcard_irt_node *irt)
{
	return jhash_1word(irt->local_admin_nbo, 0x5abc1234);
}

/*
 * Create a new fully qualified vrf import rt node in the evpn instance
 */
static struct bgp_evpn_vrf_fq_irt_node *
bgp_evpn_vrf_fq_irt_node_new(struct bgp *bgp_evpn, const struct ecommunity_val *rt)
{
	struct bgp_evpn_vrf_fq_irt_node *irt;

	irt = XCALLOC(MTYPE_BGP_EVPN_VRF_FQ_IRT_NODE, sizeof(struct bgp_evpn_vrf_fq_irt_node));

	memcpy(&irt->rt, rt, ECOMMUNITY_SIZE);
	irt->vrfs = list_new();

	bgp_evpn_vrf_fq_irt_add(&bgp_evpn->vrf_fq_irt_nodes, irt);

	return irt;
}

/*
 * Free a fully qualified vrf import rt node
 */
static void bgp_evpn_vrf_fq_irt_node_free(struct bgp *bgp_evpn,
					  struct bgp_evpn_vrf_fq_irt_node *irt)
{
	bgp_evpn_vrf_fq_irt_del(&bgp_evpn->vrf_fq_irt_nodes, irt);
	list_delete(&irt->vrfs);
	XFREE(MTYPE_BGP_EVPN_VRF_FQ_IRT_NODE, irt);
}

/*
 * Lookup a fully qualified vrf import rt node by exact RT value
 */
static struct bgp_evpn_vrf_fq_irt_node *
bgp_evpn_lookup_vrf_fq_irt_node(struct bgp *bgp_evpn, const struct ecommunity_val *rt)
{
	struct bgp_evpn_vrf_fq_irt_node tmp = {};

	memcpy(&tmp.rt, rt, ECOMMUNITY_SIZE);

	return bgp_evpn_vrf_fq_irt_find(&bgp_evpn->vrf_fq_irt_nodes, &tmp);
}

/*
 * Create a new wildcard vrf import rt node in the evpn instance
 */
static struct bgp_evpn_vrf_wildcard_irt_node *
bgp_evpn_vrf_wildcard_irt_node_new(struct bgp *bgp_evpn, uint32_t local_admin_nbo)
{
	struct bgp_evpn_vrf_wildcard_irt_node *irt;

	irt = XCALLOC(MTYPE_BGP_EVPN_VRF_WILDCARD_IRT_NODE,
		      sizeof(struct bgp_evpn_vrf_wildcard_irt_node));

	irt->local_admin_nbo = local_admin_nbo;
	irt->vrfs = list_new();

	bgp_evpn_vrf_wildcard_irt_add(&bgp_evpn->vrf_wildcard_irt_nodes, irt);

	return irt;
}

/*
 * Free a wildcard vrf import rt node
 */
static void bgp_evpn_vrf_wildcard_irt_node_free(struct bgp *bgp_evpn,
						struct bgp_evpn_vrf_wildcard_irt_node *irt)
{
	bgp_evpn_vrf_wildcard_irt_del(&bgp_evpn->vrf_wildcard_irt_nodes, irt);
	list_delete(&irt->vrfs);
	XFREE(MTYPE_BGP_EVPN_VRF_WILDCARD_IRT_NODE, irt);
}

/*
 * Lookup a wildcard vrf import rt node by local admin value
 */
static struct bgp_evpn_vrf_wildcard_irt_node *
bgp_evpn_lookup_vrf_wildcard_irt_node(struct bgp *bgp_evpn, uint32_t local_admin_nbo)
{
	struct bgp_evpn_vrf_wildcard_irt_node tmp = {};

	tmp.local_admin_nbo = local_admin_nbo;

	return bgp_evpn_vrf_wildcard_irt_find(&bgp_evpn->vrf_wildcard_irt_nodes, &tmp);
}

/*
 * Comparison and hash key functions for the l2vni import rt tables
 */
int bgp_evpn_l2vni_fq_irt_cmp(const struct bgp_evpn_l2vni_fq_irt_node *irt1,
			      const struct bgp_evpn_l2vni_fq_irt_node *irt2)
{
	return memcmp(irt1->rt.val, irt2->rt.val, ECOMMUNITY_SIZE);
}

uint32_t bgp_evpn_l2vni_fq_irt_hash(const struct bgp_evpn_l2vni_fq_irt_node *irt)
{
	return jhash(irt->rt.val, ECOMMUNITY_SIZE, 0xdeadbeef);
}

int bgp_evpn_l2vni_wildcard_irt_cmp(const struct bgp_evpn_l2vni_wildcard_irt_node *irt1,
				    const struct bgp_evpn_l2vni_wildcard_irt_node *irt2)
{
	if (irt1->local_admin_nbo != irt2->local_admin_nbo)
		return irt1->local_admin_nbo < irt2->local_admin_nbo ? -1 : 1;

	return 0;
}

uint32_t bgp_evpn_l2vni_wildcard_irt_hash(const struct bgp_evpn_l2vni_wildcard_irt_node *irt)
{
	return jhash_1word(irt->local_admin_nbo, 0xdeadbeef);
}

/*
 * Create a new fully qualified l2vni import rt node
 */
static struct bgp_evpn_l2vni_fq_irt_node *
bgp_evpn_l2vni_fq_irt_node_new(struct bgp *bgp, const struct ecommunity_val *rt)
{
	struct bgp_evpn_l2vni_fq_irt_node *irt;

	irt = XCALLOC(MTYPE_BGP_EVPN_L2VNI_FQ_IRT_NODE, sizeof(struct bgp_evpn_l2vni_fq_irt_node));

	memcpy(&irt->rt, rt, ECOMMUNITY_SIZE);
	irt->evis = list_new();

	bgp_evpn_l2vni_fq_irt_add(&bgp->l2vni_fq_irt_nodes, irt);

	return irt;
}

/*
 * Free a fully qualified l2vni import rt node
 */
static void bgp_evpn_l2vni_fq_irt_node_free(struct bgp *bgp, struct bgp_evpn_l2vni_fq_irt_node *irt)
{
	bgp_evpn_l2vni_fq_irt_del(&bgp->l2vni_fq_irt_nodes, irt);
	list_delete(&irt->evis);
	XFREE(MTYPE_BGP_EVPN_L2VNI_FQ_IRT_NODE, irt);
}

/*
 * Lookup a fully qualified l2vni import rt node by exact RT value
 */
static struct bgp_evpn_l2vni_fq_irt_node *
bgp_evpn_lookup_l2vni_fq_irt_node(struct bgp *bgp, const struct ecommunity_val *rt)
{
	struct bgp_evpn_l2vni_fq_irt_node tmp = {};

	memcpy(&tmp.rt, rt, ECOMMUNITY_SIZE);

	return bgp_evpn_l2vni_fq_irt_find(&bgp->l2vni_fq_irt_nodes, &tmp);
}

/*
 * Create a new wildcard l2vni import rt node
 */
static struct bgp_evpn_l2vni_wildcard_irt_node *
bgp_evpn_l2vni_wildcard_irt_node_new(struct bgp *bgp, uint32_t local_admin_nbo)
{
	struct bgp_evpn_l2vni_wildcard_irt_node *irt;

	irt = XCALLOC(MTYPE_BGP_EVPN_L2VNI_WILDCARD_IRT_NODE,
		      sizeof(struct bgp_evpn_l2vni_wildcard_irt_node));

	irt->local_admin_nbo = local_admin_nbo;
	irt->evis = list_new();

	bgp_evpn_l2vni_wildcard_irt_add(&bgp->l2vni_wildcard_irt_nodes, irt);

	return irt;
}

/*
 * Free a wildcard l2vni import rt node
 */
static void bgp_evpn_l2vni_wildcard_irt_node_free(struct bgp *bgp,
						  struct bgp_evpn_l2vni_wildcard_irt_node *irt)
{
	bgp_evpn_l2vni_wildcard_irt_del(&bgp->l2vni_wildcard_irt_nodes, irt);
	list_delete(&irt->evis);
	XFREE(MTYPE_BGP_EVPN_L2VNI_WILDCARD_IRT_NODE, irt);
}

/*
 * Lookup a wildcard l2vni import rt node by local admin value
 */
static struct bgp_evpn_l2vni_wildcard_irt_node *
bgp_evpn_lookup_l2vni_wildcard_irt_node(struct bgp *bgp, uint32_t local_admin_nbo)
{
	struct bgp_evpn_l2vni_wildcard_irt_node tmp = {};

	tmp.local_admin_nbo = local_admin_nbo;

	return bgp_evpn_l2vni_wildcard_irt_find(&bgp->l2vni_wildcard_irt_nodes, &tmp);
}

/*
 * Extract the local admin value used for wildcard import RT matching
 * from a route target extended community value, in network byte order.
 * Returns false for types that cannot be matched against wildcard
 * import RTs.
 *
 * NOTE: this must stay bit-identical with how the former
 * mask_ecom_global_admin() built the masked hash keys: for AS2-typed
 * values the full 4-byte local admin (bytes 4-7) is used, while for
 * AS4- and IPv4-typed values only the 2-byte local admin (bytes 6-7)
 * is kept and the two leading bytes are zero. Wildcard table entries
 * are keyed the same way (the 4-byte local admin of an AS2-typed RT).
 */
static bool bgp_evpn_wildcard_rt_local_admin_from_eval(uint8_t type,
						       const struct ecommunity_val *eval,
						       uint32_t *local_admin_nbo)
{
	uint8_t raw[sizeof(*local_admin_nbo)] = { 0, 0, 0, 0 };

	switch (type) {
	case ECOMMUNITY_ENCODE_AS:
		memcpy(raw, eval->val + 4, sizeof(raw));
		break;
	case ECOMMUNITY_ENCODE_AS4:
	case ECOMMUNITY_ENCODE_IP:
		memcpy(raw + 2, eval->val + 6, 2);
		break;
	default:
		return false;
	}

	memcpy(local_admin_nbo, raw, sizeof(*local_admin_nbo));

	return true;
}

/* Flag if the route is injectable into EVPN.
 *
 * A direct EVPN import into VRF1 retains the legacy unconditional suppression.
 * For other multilevel leak like VRF1->VRF2 and VRF1->VRF2->VRF3 , suppression
 * is only with "skip-evpn-imported" cli option, by default the route will be
 * injected.
 */
bool is_route_injectable_into_evpn_non_supp(struct bgp *bgp_vrf, afi_t afi, safi_t safi,
					    struct bgp_path_info *pi)
{
	struct bgp_path_info *parent_pi;
	struct bgp_dest *dest;
	struct bgp_table *table;

	if (pi->sub_type == BGP_ROUTE_IMPORTED && pi->extra && pi->extra->vrfleak &&
	    pi->extra->vrfleak->parent) {
		parent_pi = pi->extra->vrfleak->parent;
		dest = parent_pi->net;
		table = dest ? bgp_dest_table(dest) : NULL;
		if (table && table->afi == AFI_L2VPN && table->safi == SAFI_EVPN) {
			if (BGP_DEBUG(vpn, VPN_LEAK_FROM_VRF) || BGP_DEBUG(vpn, VPN_LEAK_TO_VRF))
				zlog_debug("vrf %s: skip EVPN re-export of directly imported prefix %pFX",
					   bgp_vrf ? bgp_vrf->name_pretty : "unknown",
					   bgp_dest_get_prefix(pi->net));
			return false;
		}
	}

	if (safi == SAFI_UNICAST && bgp_evpn_suppress_import_from_evpn(bgp_vrf, afi) &&
	    IS_PATH_IMPORTED_FROM_EVPN_TABLE(pi)) {
		if (BGP_DEBUG(vpn, VPN_LEAK_FROM_VRF) || BGP_DEBUG(vpn, VPN_LEAK_TO_VRF))
			zlog_debug("vrf %s: skip EVPN re-export of EVPN-derived prefix %pFX",
				   bgp_vrf->name_pretty, bgp_dest_get_prefix(pi->net));
		bgp_path_info_note_set(pi, BGP_PATH_EVPN_TYPE5_SKIP_IMPORTED);
		return false;
	}

	/* Not suppressed - clear any stale mark */
	if (CHECK_FLAG(pi->flags, BGP_PATH_EVPN_TYPE5_SKIP_IMPORTED))
		bgp_path_info_note_unset(pi, BGP_PATH_EVPN_TYPE5_SKIP_IMPORTED);

	if (safi == SAFI_MPLS_VPN) {
		if (pi->peer != bgp_vrf->peer_self)
			return false;
		if (IS_PATH_IMPORTED_FROM_EVPN_TABLE(pi))
			return false;
	}

	return true;
}

/* Flag if the route is injectable into EVPN.
 * This includes the imported-from-EVPN suppression check above and skips
 * aggregate-suppressed paths.
 */
bool is_route_injectable_into_evpn(struct bgp *bgp_vrf, afi_t afi, safi_t safi,
				   struct bgp_path_info *pi)
{
	/* do not import aggr suppressed routes */
	if (bgp_path_suppressed(pi)) {
		frrtrace(2, frr_bgp, evpn_ignore_suppress_route, pi->net, pi->peer);
		return false;
	}

	return is_route_injectable_into_evpn_non_supp(bgp_vrf, afi, safi, pi);
}

/*
 * Compare Route Targets.
 */
int bgp_evpn_route_target_cmp(struct ecommunity *ecom1,
			      struct ecommunity *ecom2)
{
	if (ecom1 && !ecom2)
		return -1;

	if (!ecom1 && ecom2)
		return 1;

	if (!ecom1 && !ecom2)
		return 0;

	if (ecom1->str && !ecom2->str)
		return -1;

	if (!ecom1->str && ecom2->str)
		return 1;

	if (!ecom1->str && !ecom2->str)
		return 0;

	return strcmp(ecom1->str, ecom2->str);
}

void bgp_evpn_xxport_delete_ecomm(void *val)
{
	struct ecommunity *ecomm = val;
	ecommunity_free(&ecomm);
}

static void bgp_evpn_get_rmac_nexthop(struct evpn_bd *vpn, const struct prefix_evpn *p,
				      struct attr *attr, uint8_t flags)
{
	struct bgp *bgp_vrf = vpn->bgp_vrf;

	bgp_attr_set_rmac(attr, &(struct ethaddr){ 0 });
	/* an IP-VRF without its L3VNI gives a route none of its attributes */
	if (!evpn_bd_get_l3vni(vpn))
		return;

	if (p->prefix.route_type != BGP_EVPN_MAC_IP_ROUTE)
		return;

	/* Copy sys (pip) RMAC and PIP IP as nexthop
	 * in case of route is self MAC-IP,
	 * advertise-pip and advertise-svi-ip features
	 * are enabled.
	 * Otherwise, for all host MAC-IP route's
	 * copy anycast RMAC.
	 */
	if (CHECK_FLAG(flags, BGP_EVPN_MACIP_TYPE_SVI_IP) && bgp_vrf->evpn_info->advertise_pip &&
	    bgp_vrf->evpn_info->is_anycast_mac &&
	    bgp_evpn_pip_ip_usable(bgp_vrf, &vpn->originator_ip)) {
		/* copy sys rmac and the system IP of the VTEP-IP family */
		bgp_attr_set_rmac(attr, &bgp_vrf->evpn_info->pip_rmac);
		bgp_evpn_vtep_ip_to_attr_nh(&bgp_vrf->evpn_info->pip_ip, attr);
	} else
		bgp_attr_set_rmac(attr, &bgp_vrf->rmac);
}

/*
 * Derive RD and RT for a VNI automatically. Invoked at the time of
 * creation of a VNI.
 */
static void derive_rd_rt_for_vni(struct bgp *bgp, struct evpn_bd *vpn)
{
	bgp_evpn_derive_auto_rd(bgp, vpn);
	bgp_evpn_derive_auto_rt_import(bgp, vpn);
	bgp_evpn_derive_auto_rt_export(bgp, vpn);
}

/*
 * Convert nexthop (remote VTEP IP) into an IPv6 address.
 */
static void evpn_convert_nexthop_to_ipv6(struct attr *attr)
{
	if (BGP_ATTR_NEXTHOP_AFI_IP6(attr))
		return;
	ipv4_to_ipv4_mapped_ipv6(&attr->mp_nexthop_global, attr->nexthop);
	attr->mp_nexthop_len = IPV6_MAX_BYTELEN;
}

/*
 * Wrapper for node get in global table.
 */
struct bgp_dest *bgp_evpn_global_node_get(struct bgp_table *table, afi_t afi,
					  safi_t safi,
					  const struct prefix_evpn *evp,
					  struct prefix_rd *prd,
					  const struct bgp_path_info *local_pi)
{
	struct prefix_evpn global_p = {};

	if (evp->prefix.route_type == BGP_EVPN_AD_ROUTE) {
		/* prefix in the global table doesn't include the VTEP-IP so
		 * we need to create a different copy of the prefix
		 */
		evpn_type1_prefix_global_copy(&global_p, evp);
		evp = &global_p;
	} else if (evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE &&
		   local_pi) {
		/*
		 * prefix in the global table needs MAC/IP, ensure they are
		 * present, using one's from local table's path_info.
		 */
		if (is_evpn_prefix_ipaddr_none(evp)) {
			/* VNI MAC -> Global */
			evpn_type2_prefix_global_copy(
				&global_p, evp, NULL /* mac */,
				evpn_type2_path_info_get_ip(local_pi));
		} else {
			/* VNI IP -> Global */
			evpn_type2_prefix_global_copy(
				&global_p, evp,
				evpn_type2_path_info_get_mac(local_pi),
				NULL /* ip */);
		}

		evp = &global_p;
	}
	return bgp_afi_node_get(table, afi, safi, (struct prefix *)evp, prd);
}

/*
 * Wrapper for node lookup in global table.
 */
struct bgp_dest *bgp_evpn_global_node_lookup(
	struct bgp_table *table, safi_t safi, const struct prefix_evpn *evp,
	struct prefix_rd *prd, const struct bgp_path_info *local_pi)
{
	struct prefix_evpn global_p = {};

	if (evp->prefix.route_type == BGP_EVPN_AD_ROUTE) {
		/* prefix in the global table doesn't include the VTEP-IP so
		 * we need to create a different copy of the prefix
		 */
		evpn_type1_prefix_global_copy(&global_p, evp);
		evp = &global_p;
	} else if (evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE &&
		   local_pi) {
		/*
		 * prefix in the global table needs MAC/IP, ensure they are
		 * present, using one's from local table's path_info.
		 */
		if (is_evpn_prefix_ipaddr_none(evp)) {
			/* VNI MAC -> Global */
			evpn_type2_prefix_global_copy(
				&global_p, evp, NULL /* mac */,
				evpn_type2_path_info_get_ip(local_pi));
		} else {
			/* VNI IP -> Global */
			evpn_type2_prefix_global_copy(
				&global_p, evp,
				evpn_type2_path_info_get_mac(local_pi),
				NULL /* ip */);
		}

		evp = &global_p;
	}
	return bgp_safi_node_lookup(table, safi, (struct prefix *)evp, prd);
}

/*
 * Wrapper for node get in VNI IP table.
 */
struct bgp_dest *bgp_evpn_vni_ip_node_get(struct bgp_table *const table,
					  const struct prefix_evpn *evp,
					  const struct bgp_path_info *parent_pi)
{
	struct prefix_evpn vni_p = {};

	if (evp->prefix.route_type == BGP_EVPN_AD_ROUTE && parent_pi) {
		/* prefix in the global table doesn't include the VTEP-IP so
		 * we need to create a different copy for the VNI
		 */
		evpn_type1_prefix_vni_ip_copy(&vni_p, evp, parent_pi->attr);
		evp = &vni_p;
	} else if (evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE) {
		/* Only MAC-IP should go into this table, not mac-only */
		assert(is_evpn_prefix_ipaddr_none(evp) == false);

		/*
		 * prefix in the vni IP table doesn't include MAC so
		 * we need to create a different copy of the prefix.
		 */
		evpn_type2_prefix_vni_ip_copy(&vni_p, evp);
		evp = &vni_p;
	}
	return bgp_node_get(table, (struct prefix *)evp);
}

/*
 * Wrapper for node lookup in VNI IP table.
 */
struct bgp_dest *
bgp_evpn_vni_ip_node_lookup(const struct bgp_table *const table,
			    const struct prefix_evpn *evp,
			    const struct bgp_path_info *parent_pi)
{
	struct prefix_evpn vni_p = {};

	if (evp->prefix.route_type == BGP_EVPN_AD_ROUTE && parent_pi) {
		/* prefix in the global table doesn't include the VTEP-IP so
		 * we need to create a different copy for the VNI
		 */
		evpn_type1_prefix_vni_ip_copy(&vni_p, evp, parent_pi->attr);
		evp = &vni_p;
	} else if (evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE) {
		/* Only MAC-IP should go into this table, not mac-only */
		assert(is_evpn_prefix_ipaddr_none(evp) == false);

		/*
		 * prefix in the vni IP table doesn't include MAC so
		 * we need to create a different copy of the prefix.
		 */
		evpn_type2_prefix_vni_ip_copy(&vni_p, evp);
		evp = &vni_p;
	}
	return bgp_node_lookup(table, (struct prefix *)evp);
}

/*
 * Wrapper for node get in VNI MAC table.
 */
struct bgp_dest *
bgp_evpn_vni_mac_node_get(struct bgp_table *const table,
			  const struct prefix_evpn *evp,
			  const struct bgp_path_info *parent_pi)
{
	struct prefix_evpn vni_p = {};

	/* Only type-2 should ever go into this table */
	assert(evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE);

	/*
	 * prefix in the vni MAC table doesn't include IP so
	 * we need to create a different copy of the prefix.
	 */
	evpn_type2_prefix_vni_mac_copy(&vni_p, evp);
	evp = &vni_p;
	return bgp_node_get(table, (struct prefix *)evp);
}

/*
 * Wrapper for node lookup in VNI MAC table.
 */
struct bgp_dest *
bgp_evpn_vni_mac_node_lookup(const struct bgp_table *const table,
			     const struct prefix_evpn *evp,
			     const struct bgp_path_info *parent_pi)
{
	struct prefix_evpn vni_p = {};

	/* Only type-2 should ever go into this table */
	assert(evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE);

	/*
	 * prefix in the vni MAC table doesn't include IP so
	 * we need to create a different copy of the prefix.
	 */
	evpn_type2_prefix_vni_mac_copy(&vni_p, evp);
	evp = &vni_p;
	return bgp_node_lookup(table, (struct prefix *)evp);
}

/*
 * Wrapper for node get in both VNI tables.
 */
struct bgp_dest *evpn_bd_node_get(struct evpn_bd *vpn, const struct prefix_evpn *p,
				  const struct bgp_path_info *parent_pi)
{
	if ((p->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE) &&
	    (is_evpn_prefix_ipaddr_none(p) == true))
		return bgp_evpn_vni_mac_node_get(vpn->mac_table, p, parent_pi);

	return bgp_evpn_vni_ip_node_get(vpn->ip_table, p, parent_pi);
}

/*
 * Wrapper for node lookup in both VNI tables.
 */
struct bgp_dest *evpn_bd_node_lookup(const struct evpn_bd *vpn, const struct prefix_evpn *p,
				     const struct bgp_path_info *parent_pi)
{
	if ((p->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE) &&
	    (is_evpn_prefix_ipaddr_none(p) == true))
		return bgp_evpn_vni_mac_node_lookup(vpn->mac_table, p,
						    parent_pi);

	return bgp_evpn_vni_ip_node_lookup(vpn->ip_table, p, parent_pi);
}

/*
 * The ARP/ND community of a route's evpn_flags as ZEBRA_MACIP_ARP_ND_*:
 * what a peer's route carried, for zebra to decide the neighbor's router
 * flag.
 */
static uint8_t bgp_evpn_arp_nd_zapi(uint8_t evpn_flags)
{
	uint8_t arp_nd = 0;

	if (!CHECK_FLAG(evpn_flags, ATTR_EVPN_FLAG_ARP_ND))
		return 0;
	SET_FLAG(arp_nd, ZEBRA_MACIP_ARP_ND_SEND);
	if (CHECK_FLAG(evpn_flags, ATTR_EVPN_FLAG_ROUTER))
		SET_FLAG(arp_nd, ZEBRA_MACIP_ARP_ND_ROUTER);
	if (CHECK_FLAG(evpn_flags, ATTR_EVPN_FLAG_OVERRIDE))
		SET_FLAG(arp_nd, ZEBRA_MACIP_ARP_ND_OVERRIDE);
	if (CHECK_FLAG(evpn_flags, ATTR_EVPN_FLAG_IMMUTABLE))
		SET_FLAG(arp_nd, ZEBRA_MACIP_ARP_ND_IMMUTABLE);
	return arp_nd;
}

/*
 * Add (update) or delete MACIP from zebra. arp_nd (ZEBRA_MACIP_ARP_ND_*):
 * the ARP/ND community of the route, add only.
 */
/*
 * peer_vtep (add only): the VTEP of the peer whose route this is, for
 * zebra's reports. remote_vtep_ip is the forwarding next hop, written as
 * zero when the ESI is valid: then the ES is the next hop.
 */
static enum zclient_send_status
bgp_zebra_send_remote_macip(struct bgp *bgp, struct evpn_bd *vpn, const struct prefix_evpn *p,
			    const struct ethaddr *mac, struct ipaddr *remote_vtep_ip, int add,
			    uint8_t flags, uint8_t arp_nd, uint32_t seq, const esi_t *esi,
			    const struct ipaddr *peer_vtep)
{
	struct stream *s;
	uint16_t ipa_len;
	static struct ipaddr zero_remote_vtep_ip = { .ipa_type = IPADDR_V4, .ipaddr_v4 = { INADDR_ANY } };
	bool esi_valid;

	/* Check socket. */
	if (!bgp_zclient || bgp_zclient->sock < 0) {
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("%s: No zclient or zclient->sock exists",
				   __func__);
		return ZCLIENT_SEND_SUCCESS;
	}

	/* Don't try to register if Zebra doesn't know of this instance. */
	if (!IS_BGP_INST_KNOWN_TO_ZEBRA(bgp)) {
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug(
				"%s: No zebra instance to talk to, not installing remote macip",
				__func__);
		return ZCLIENT_SEND_SUCCESS;
	}

	if (!esi)
		esi = zero_esi;
	s = bgp_zclient->obuf;
	stream_reset(s);

	zclient_create_header(
		s, add ? ZEBRA_REMOTE_MACIP_ADD : ZEBRA_REMOTE_MACIP_DEL,
		bgp->vrf_id);
	stream_putl(s, vpn->vni);

	if (mac) /* Mac Addr */
		stream_put(s, &mac->octet, ETH_ALEN);
	else
		stream_put(s, &p->prefix.macip_addr.mac.octet, ETH_ALEN);

	/* IP address length and IP address, if any. */
	if (is_evpn_prefix_ipaddr_none(p))
		stream_putw(s, 0);
	else {
		ipa_len = is_evpn_prefix_ipaddr_v4(p) ? IPV4_MAX_BYTELEN
						      : IPV6_MAX_BYTELEN;
		stream_putw(s, ipa_len);
		stream_put(s, &p->prefix.macip_addr.ip.ip.addr, ipa_len);
	}
	/* If the ESI is valid that becomes the nexthop; tape out the
	 * VTEP-IP for that case
	 */
	if (bgp_evpn_is_esi_valid(esi)) {
		esi_valid = true;
		stream_put_ipaddr(s, &zero_remote_vtep_ip);
	} else {
		esi_valid = false;
		stream_put_ipaddr(s, remote_vtep_ip);
	}

	/* TX flags - MAC sticky status and/or gateway mac */
	/* Also TX the sequence number of the best route. */
	if (add) {
		stream_putc(s, flags);
		stream_putl(s, seq);
		stream_put(s, esi, sizeof(esi_t));
		stream_putc(s, arp_nd);
		stream_put_ipaddr(s, peer_vtep);
	}

	stream_putw_at(s, 0, stream_get_endp(s));

	if (bgp_debug_zebra(NULL)) {
		char esi_buf[ESI_STR_LEN];

		if (esi_valid)
			esi_to_str(esi, esi_buf, sizeof(esi_buf));
		else
			snprintf(esi_buf, sizeof(esi_buf), "-");
		zlog_debug("Tx %s MACIP, VNI %u MAC %pEA IP %pIA flags 0x%x arp-nd 0x%x seq %u remote VTEP %pIA esi %s peer VTEP %pIA",
			   add ? "ADD" : "DEL", (vpn ? vpn->vni : 0),
			   (mac ? mac : &p->prefix.macip_addr.mac), &p->prefix.macip_addr.ip, flags,
			   arp_nd, seq, remote_vtep_ip, esi_buf, add ? peer_vtep : remote_vtep_ip);
	}

	frrtrace(5, frr_bgp, evpn_mac_ip_zsend, add, vpn, p, remote_vtep_ip,
		 esi);

	return zclient_send_message(bgp_zclient);
}

/*
 * Add (update) or delete remote VTEP from zebra.
 */
static enum zclient_send_status bgp_zebra_send_remote_vtep(struct bgp *bgp, struct evpn_bd *vpn,
							   const struct prefix_evpn *p,
							   int flood_control, int add)
{
	struct stream *s;

	/* Check socket. */
	if (!bgp_zclient || bgp_zclient->sock < 0) {
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("%s: No zclient or zclient->sock exists",
				   __func__);
		return ZCLIENT_SEND_SUCCESS;
	}

	/* Don't try to register if Zebra doesn't know of this instance. */
	if (!IS_BGP_INST_KNOWN_TO_ZEBRA(bgp)) {
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug(
				"%s: No zebra instance to talk to, not installing remote vtep",
				__func__);
		return ZCLIENT_SEND_SUCCESS;
	}

	s = bgp_zclient->obuf;
	stream_reset(s);

	zclient_create_header(
		s, add ? ZEBRA_REMOTE_VTEP_ADD : ZEBRA_REMOTE_VTEP_DEL,
		bgp->vrf_id);
	stream_putl(s, vpn ? vpn->vni : 0);
	stream_put_ipaddr(s, &p->prefix.imet_addr.ip);
	stream_putl(s, flood_control);

	stream_putw_at(s, 0, stream_get_endp(s));

	if (bgp_debug_zebra(NULL))
		zlog_debug("Tx %s Remote VTEP, VNI %u (flood control %d) remote VTEP %pIA",
			   add ? "ADD" : "DEL", (vpn ? vpn->vni : 0), flood_control,
			   &p->prefix.imet_addr.ip);

	frrtrace(3, frr_bgp, evpn_bum_vtep_zsend, add, vpn, p);

	return zclient_send_message(bgp_zclient);
}

/*
 * Build extended communities for EVPN prefix route.
 */
static void build_evpn_type5_route_extcomm(struct bgp *bgp_vrf, struct attr *attr,
					   bgp_encap_types tnl_type)
{
	struct ecommunity_val eval_tmp;
	struct bgp_evpn_effective_fq_rt *fq_rt;
	struct ecommunity *old_ecom;
	struct ecommunity *ecom;

	/* Build the extended community locally, starting from the attribute's
	 * existing one (if any), the source's: it stays the source's, the
	 * new one replaces it in attr. The encap community is the first
	 * addition.
	 */
	old_ecom = bgp_attr_get_ecommunity(attr);
	ecom = old_ecom ? ecommunity_dup(old_ecom) : ecommunity_new();

	/* Encap */
	if (tnl_type == BGP_ENCAP_TYPE_VXLAN) {
		encode_encap_extcomm(tnl_type, &eval_tmp);
		ecommunity_append_val_unchecked(ecom, &eval_tmp);
		attr->encap_tunneltype = tnl_type;
	}

	/* Add the export RTs for L3VNI/VRF (the effective export list is
	 * sorted and duplicate free)
	 */
	frr_each (bgp_evpn_effective_fq_rt_slu, &bgp_vrf->effective_fq_export_rts, fq_rt)
		ecommunity_append_val_unchecked(ecom, &fq_rt->ecom_val);

	/* add the router mac extended community */
	if (!is_zero_mac(bgp_attr_get_rmac(attr))) {
		encode_rmac_extcomm(&eval_tmp, bgp_attr_get_rmac(attr));
		ecommunity_add_val(ecom, &eval_tmp, true, true);
	}

	/* Attach the extended community last: bgp_attr_set_ecommunity()
	 * derives the EXT_COMMUNITIES attribute flag from the community size,
	 * so it must see the fully built (non-empty) community.
	 */
	bgp_attr_set_ecommunity(attr, ecom);
}

/*
 * Build extended communities for EVPN route.
 * This function is applicable for type-2 and type-3 routes. The layer-2 RT
 * and ENCAP extended communities are applicable for all routes.
 * The default gateway extended community and MAC mobility (sticky) extended
 * community are added as needed based on passed settings - only for type-2
 * routes. Likewise, the layer-3 RT and Router MAC extended communities are
 * added, if present, based on passed settings - only for non-link-local
 * type-2 routes.
 */
static void build_evpn_route_extcomm(struct evpn_bd *vpn, struct attr *attr, int add_l3_ecomm,
				     struct ecommunity *macvrf_soo)
{
	struct ecommunity_val eval_tmp;
	bool proxy;

	bgp_encap_types tnl_type;
	struct ecommunity *ecom;
	struct bgp_evpn_effective_fq_rt *fq_rt;
	struct bgp_evpn_effective_fq_rt_slu_head *vrf_export_rtl = NULL;
	uint32_t seqnum;

	ecom = ecommunity_new();

	/* Encap. This is the first community; the ones below extend it. */
	tnl_type = BGP_ENCAP_TYPE_VXLAN;
	encode_encap_extcomm(tnl_type, &eval_tmp);
	ecommunity_append_val_unchecked(ecom, &eval_tmp);
	attr->encap_tunneltype = tnl_type;

	/* Add the export RTs for L2VNI (the effective export list is
	 * sorted and duplicate free)
	 */
	frr_each (bgp_evpn_effective_fq_rt_slu, &vpn->evi->effective_fq_export_rts, fq_rt)
		ecommunity_append_val_unchecked(ecom, &fq_rt->ecom_val);

	/* Add the export RTs for L3VNI if told to - caller determines
	 * when this should be done.
	 */
	if (add_l3_ecomm) {
		vrf_export_rtl = evpn_bd_get_vrf_export_rtl(vpn);
		if (vrf_export_rtl)
			frr_each (bgp_evpn_effective_fq_rt_slu, vrf_export_rtl, fq_rt)
				ecommunity_append_val_unchecked(ecom, &fq_rt->ecom_val);
	}

	/* Add MAC mobility (sticky) if needed. */
	if (CHECK_FLAG(bgp_attr_get_evpn_flags(attr), ATTR_EVPN_FLAG_STICKY)) {
		seqnum = 0;
		encode_mac_mobility_extcomm(1, seqnum, &eval_tmp);
		ecommunity_append_val_unchecked(ecom, &eval_tmp);
	}

	/* Add RMAC, if told to. */
	if (add_l3_ecomm) {
		encode_rmac_extcomm(&eval_tmp, bgp_attr_get_rmac(attr));
		ecommunity_add_val(ecom, &eval_tmp, true, true);
	}

	/* Add default gateway, if needed. */
	if (CHECK_FLAG(bgp_attr_get_evpn_flags(attr), ATTR_EVPN_FLAG_DEFAULT_GW)) {
		encode_default_gw_extcomm(&eval_tmp);
		ecommunity_append_val_unchecked(ecom, &eval_tmp);
	}

	/*
	 * The ARP/ND community as zebra chose it. A proxy route carries one
	 * in any case, the only carrier of the proxy flag.
	 */
	proxy = !!(bgp_attr_get_es_flags(attr) & ATTR_ES_PROXY_ADVERT);
	if (CHECK_FLAG(bgp_attr_get_evpn_flags(attr), ATTR_EVPN_FLAG_ARP_ND) || proxy) {
		encode_na_flag_extcomm(&eval_tmp, bgp_attr_get_evpn_flags(attr), proxy);
		ecommunity_append_val_unchecked(ecom, &eval_tmp);
	}

	/* Add MAC-VRF SoO, if configured */
	if (macvrf_soo)
		ecommunity_merge(ecom, macvrf_soo);

	/* Attach the extended community last: bgp_attr_set_ecommunity()
	 * derives the EXT_COMMUNITIES attribute flag from the community size,
	 * so it must see the fully built (non-empty) community.
	 */
	bgp_attr_set_ecommunity(attr, ecom);
}

/*
 * Add MAC mobility extended community to attribute.
 */
static void add_mac_mobility_to_attr(uint32_t seq_num, struct attr *attr)
{
	struct ecommunity ecom_tmp;
	struct ecommunity_val eval;
	uint8_t *ecom_val_ptr;
	uint32_t i;
	uint8_t *pnt;
	int type = 0;
	int sub_type = 0;
	struct ecommunity *ecomm = bgp_attr_get_ecommunity(attr);

	/* MM carries the sticky flag and the seq in one community (RFC 7432 7.7) */
	encode_mac_mobility_extcomm(!!CHECK_FLAG(bgp_attr_get_evpn_flags(attr),
						 ATTR_EVPN_FLAG_STICKY),
				    seq_num, &eval);

	/* Find current MM ecommunity */
	ecom_val_ptr = NULL;

	if (ecomm) {
		for (i = 0; i < ecomm->size; i++) {
			pnt = ecomm->val + (i * ecomm->unit_size);
			type = *pnt++;
			sub_type = *pnt++;

			if (type == ECOMMUNITY_ENCODE_EVPN
			    && sub_type
				       == ECOMMUNITY_EVPN_SUBTYPE_MACMOBILITY) {
				ecom_val_ptr =
					(ecomm->val + (i * ecomm->unit_size));
				break;
			}
		}
	}

	/* Update the existing MM ecommunity */
	if (ecom_val_ptr) {
		memcpy(ecom_val_ptr, eval.val, sizeof(char) * ecomm->unit_size);
	}
	/* Add MM to existing */
	else {
		memset(&ecom_tmp, 0, sizeof(ecom_tmp));
		ecom_tmp.size = 1;
		ecom_tmp.unit_size = ECOMMUNITY_SIZE;
		ecom_tmp.val = (uint8_t *)eval.val;

		if (ecomm)
			bgp_attr_set_ecommunity(
				attr, ecommunity_merge(ecomm, &ecom_tmp));
		else
			bgp_attr_set_ecommunity(attr,
						ecommunity_dup(&ecom_tmp));
	}
}

/*
 * The ES peer's path a local path of dest on the ES esi takes its sync info
 * from: the best imported path (of mac, NULL for a MAC-only route), when
 * it is on the same ES. NULL if there is none.
 */
static struct bgp_path_info *bgp_evpn_sync_peer_path(struct bgp *bgp, const esi_t *esi,
						     struct bgp_dest *dest,
						     const struct ethaddr *mac)
{
	struct bgp_path_info *tmp_pi;
	struct bgp_path_info *second_best_path = NULL;
	int paths_eq;
	struct ethaddr *tmp_mac;
	bool mac_cmp = false;
	struct prefix_evpn *evp = (struct prefix_evpn *)&dest->rn->p;

	/* mac comparison is not needed for MAC-only routes */
	if (mac && !is_evpn_prefix_ipaddr_none(evp))
		mac_cmp = true;

	/* find the best non-local path. a local path can only be present
	 * as best path
	 */
	for (tmp_pi = bgp_dest_get_bgp_path_info(dest); tmp_pi; tmp_pi = tmp_pi->next) {
		if (tmp_pi->sub_type != BGP_ROUTE_IMPORTED ||
		    !CHECK_FLAG(tmp_pi->flags, BGP_PATH_VALID))
			continue;

		/* ignore paths that have a different mac */
		if (mac_cmp) {
			tmp_mac = evpn_type2_path_info_get_mac(tmp_pi);
			if (memcmp(mac, tmp_mac, sizeof(*mac)))
				continue;
		}

		if (bgp_evpn_path_info_cmp(bgp, tmp_pi, second_best_path, &paths_eq, false))
			second_best_path = tmp_pi;
	}

	/* if this has the same ES destination as the local path it is a sync path */
	if (!second_best_path ||
	    memcmp(esi, bgp_evpn_attr_get_esi(second_best_path->attr), sizeof(esi_t)))
		return NULL;
	return second_best_path;
}

/* The VTEP of pi: its next hop. */
static void bgp_evpn_path_vtep(const struct bgp_path_info *pi, struct ipaddr *vtep)
{
	switch (NEXTHOP_FAMILY(pi->attr->mp_nexthop_len)) {
	case AF_INET:
		ipaddr_set_v4(vtep, pi->attr->mp_nexthop_global_in);
		break;
	case AF_INET6:
		ipaddr_set_v6(vtep, &pi->attr->mp_nexthop_global);
		break;
	}
}

/* Install EVPN route into zebra. */
enum zclient_send_status evpn_zebra_install(struct bgp *bgp, struct evpn_bd *vpn,
					    const struct prefix_evpn *p, struct bgp_path_info *pi)
{
	uint8_t flags;
	uint8_t arp_nd = 0;
	int flood_control = VXLAN_FLOOD_DISABLED;
	uint32_t seq;
	enum zclient_send_status ret = ZCLIENT_SEND_SUCCESS;
	struct ipaddr vtep_ip = { .ipa_type = IPADDR_V4, .ipaddr_v4 = { INADDR_ANY } };
	struct ipaddr peer_vtep;
	struct bgp_path_info *peer_pi;
	const struct ethaddr *mac;

	if (p->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE) {
		flags = 0;
		/* NULL: a MAC-only update */
		mac = is_evpn_prefix_ipaddr_none(p) ? NULL : evpn_type2_path_info_get_mac(pi);

		if (pi->sub_type == BGP_ROUTE_IMPORTED) {
			if (CHECK_FLAG(bgp_attr_get_evpn_flags(pi->attr), ATTR_EVPN_FLAG_STICKY))
				SET_FLAG(flags, ZEBRA_MACIP_TYPE_STICKY);
			if (CHECK_FLAG(bgp_attr_get_evpn_flags(pi->attr),
				       ATTR_EVPN_FLAG_DEFAULT_GW))
				SET_FLAG(flags, ZEBRA_MACIP_TYPE_GW);
			arp_nd = bgp_evpn_arp_nd_zapi(bgp_attr_get_evpn_flags(pi->attr));

			seq = bgp_attr_get_mm_seqnum(pi->attr);
			/* If local ES notify zebra that this is a sync path.
			 * ES is non-local while in LACP Bypass.
			 */
			if (bgp_evpn_attr_is_local_es(pi->attr)) {
				SET_FLAG(flags, ZEBRA_MACIP_TYPE_SYNC_PATH);
				if (bgp_evpn_attr_is_proxy(pi->attr))
					SET_FLAG(flags,
						ZEBRA_MACIP_TYPE_PROXY_ADVERT);
			}
		} else {
			if (!bgp_evpn_attr_is_sync(pi->attr))
				return 0;

			/* If local ES notify zebra that this is a sync path.
			 * ES is non-local while in LACP Bypass.
			 */
			if (bgp_evpn_attr_is_local_es(pi->attr)) {
				/* if a local path is being turned around and
				 * sent to zebra it is because it is a sync path
				 * on a local ES
				 */
				SET_FLAG(flags, ZEBRA_MACIP_TYPE_SYNC_PATH);
				/* supply the highest peer seq number to zebra
				 * for MM seq syncing
				 */
				seq = bgp_evpn_attr_get_sync_seq(pi->attr);
				/*
				 * the peer's ARP/ND community, static flag and
				 * Default Gateway community, as with the peer's
				 * own path: zebra decides the router flag of
				 * the sync entry and does not sync a peer's
				 * static entry
				 */
				if (CHECK_FLAG(bgp_attr_get_es_flags(pi->attr),
					       ATTR_ES_PEER_ARP_ND)) {
					SET_FLAG(arp_nd, ZEBRA_MACIP_ARP_ND_SEND);
					if (CHECK_FLAG(bgp_attr_get_es_flags(pi->attr),
						       ATTR_ES_PEER_ROUTER))
						SET_FLAG(arp_nd, ZEBRA_MACIP_ARP_ND_ROUTER);
					if (CHECK_FLAG(bgp_attr_get_es_flags(pi->attr),
						       ATTR_ES_PEER_IMMUTABLE))
						SET_FLAG(arp_nd, ZEBRA_MACIP_ARP_ND_IMMUTABLE);
				}
				if (CHECK_FLAG(bgp_attr_get_es_flags(pi->attr),
					       ATTR_ES_PEER_STICKY))
					SET_FLAG(flags, ZEBRA_MACIP_TYPE_STICKY);
				if (CHECK_FLAG(bgp_attr_get_es_flags(pi->attr),
					       ATTR_ES_PEER_DEFAULT_GW))
					SET_FLAG(flags, ZEBRA_MACIP_TYPE_GW);

				if (!CHECK_FLAG(bgp_attr_get_es_flags(pi->attr),
						ATTR_ES_PEER_ACTIVE))
					SET_FLAG(flags, ZEBRA_MACIP_TYPE_PROXY_ADVERT);
			} else
				seq = bgp_attr_get_mm_seqnum(pi->attr);
		}

		if (mac) {
			pi->net->za_mac = *mac;
			pi->net->za_told = true;
		}

		bgp_evpn_path_vtep(pi, &vtep_ip);
		/* a local sync path reports the ES peer whose route it carries */
		peer_vtep = vtep_ip;
		if (pi->sub_type != BGP_ROUTE_IMPORTED) {
			peer_pi = bgp_evpn_sync_peer_path(bgp, bgp_evpn_attr_get_esi(pi->attr),
							  pi->net, mac);
			if (peer_pi)
				bgp_evpn_path_vtep(peer_pi, &peer_vtep);
		}

		ret = bgp_zebra_send_remote_macip(bgp, vpn, p, mac, &vtep_ip, 1, flags, arp_nd,
						  seq, bgp_evpn_attr_get_esi(pi->attr), &peer_vtep);
	} else if (p->prefix.route_type == BGP_EVPN_AD_ROUTE) {
		ret = bgp_evpn_remote_es_evi_add(bgp, vpn, p, pi);
	} else {
		switch (bgp_attr_get_pmsi_tnl_type(pi->attr)) {
		case PMSI_TNLTYPE_INGR_REPL:
			flood_control = VXLAN_FLOOD_HEAD_END_REPL;
			break;

		case PMSI_TNLTYPE_PIM_SM:
			flood_control = VXLAN_FLOOD_PIM_SM;
			break;

		case PMSI_TNLTYPE_NO_INFO:
		case PMSI_TNLTYPE_RSVP_TE_P2MP:
		case PMSI_TNLTYPE_MLDP_P2MP:
		case PMSI_TNLTYPE_PIM_SSM:
		case PMSI_TNLTYPE_PIM_BIDIR:
		case PMSI_TNLTYPE_MLDP_MP2MP:
			flood_control = VXLAN_FLOOD_DISABLED;
			break;
		}

		ret = bgp_zebra_send_remote_vtep(bgp, vpn, p, flood_control, 1);
	}

	return ret;
}

/* Uninstall EVPN route from zebra. */
enum zclient_send_status evpn_zebra_uninstall(struct bgp *bgp, struct evpn_bd *vpn,
					      const struct prefix_evpn *p,
					      struct bgp_path_info *pi, bool is_sync)
{
	enum zclient_send_status ret = ZCLIENT_SEND_SUCCESS;
	const struct ethaddr *mac = NULL; /* a MAC-only update */
	struct ipaddr vtep_ip;

	if (p->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE) {
		uint8_t nhfamily = NEXTHOP_FAMILY(pi->attr->mp_nexthop_len);

		/* zebra keeps the route of an address by its MAC: the one it was told */
		if (!is_evpn_prefix_ipaddr_none(p)) {
			mac = pi->net->za_told ? &pi->net->za_mac
					       : evpn_type2_path_info_get_mac(pi);
			pi->net->za_told = false;
		}

		switch (nhfamily) {
		case AF_INET:
			ipaddr_set_v4(&vtep_ip, pi->attr->mp_nexthop_global_in);
			break;
		case AF_INET6:
			ipaddr_set_v6(&vtep_ip, &pi->attr->mp_nexthop_global);
			break;
		}
	}

	if (p->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE)
		ret = bgp_zebra_send_remote_macip(bgp, vpn, p, mac,
						  (is_sync ? &zero_vtep_ip : &vtep_ip), 0, 0, 0, 0,
						  NULL, NULL);
	else if (p->prefix.route_type == BGP_EVPN_AD_ROUTE)
		ret = bgp_evpn_remote_es_evi_del(bgp, vpn, p, pi);
	else
		ret = bgp_zebra_send_remote_vtep(bgp, vpn, p,
						 VXLAN_FLOOD_DISABLED, 0);

	return ret;
}

/*
 * Due to MAC mobility, the prior "local" best route has been supplanted
 * by a "remote" best route. The prior route has to be deleted and withdrawn
 * from peers.
 */
static void evpn_delete_old_local_route(struct bgp *bgp, struct evpn_bd *vpn,
					struct bgp_dest *dest, struct bgp_path_info *old_local,
					struct bgp_path_info *new_select)
{
	struct bgp_dest *global_dest;
	struct bgp_path_info *pi;
	afi_t afi = AFI_L2VPN;
	safi_t safi = SAFI_EVPN;

	if (BGP_DEBUG(evpn_mh, EVPN_MH_RT)) {
		char esi_buf[ESI_STR_LEN];
		char esi_buf2[ESI_STR_LEN];
		struct prefix_evpn *evp =
			(struct prefix_evpn *)bgp_dest_get_prefix(dest);

		zlog_debug("local path deleted %pFX es %s; new-path-es %s", evp,
			   esi_to_str(bgp_attr_get_esi(old_local->attr), esi_buf, sizeof(esi_buf)),
			   new_select ? esi_to_str(bgp_attr_get_esi(new_select->attr), esi_buf2,
						   sizeof(esi_buf2))
				      : "");
	}

	/* Locate route node in the global EVPN routing table. Note that
	 * this table is a 2-level tree (RD-level + Prefix-level) similar to
	 * L3VPN routes.
	 */
	global_dest =
		bgp_evpn_global_node_lookup(bgp->rib[afi][safi], safi,
					    (const struct prefix_evpn *)bgp_dest_get_prefix(dest),
					    &vpn->evi->prd, old_local);
	if (global_dest) {
		/* Delete route entry in the global EVPN table. */
		pi = delete_evpn_route_entry(bgp, afi, safi, global_dest,
					     bgp_evpn_publisher_bd(vpn));

		/* Schedule for processing - withdraws to peers happen from
		 * this table.
		 */
		if (pi)
			bgp_process(bgp, global_dest, pi, afi, safi);
		bgp_dest_unlock_node(global_dest);
	}

	/* Delete route entry in the VNI route table, caller to remove. */
	bgp_path_info_mark_for_delete(dest, old_local);
}

/*
 * Static (MAC Mobility sticky) MAC/IP routes come from configuration: zebra
 * advertises the IRB sets of frr-services with the flag, and every node
 * advertises an anycast set with the same MAC and addresses. Two static
 * paths for one dest tie on everything but the next hop, so the lower VTEP
 * address wins. A local static path is derived from configuration, never
 * learned again: evicting it in favor of the peer's would make the node
 * with the higher VTEP address stop advertising its anycast set for good.
 * True when local_pi and other_pi are both static.
 */
static bool bgp_evpn_static_vs_static_paths(struct bgp_dest *dest, struct bgp_path_info *local_pi,
					    struct bgp_path_info *other_pi)
{
	const struct prefix_evpn *evp = (const struct prefix_evpn *)bgp_dest_get_prefix(dest);

	if (evp->prefix.route_type != BGP_EVPN_MAC_IP_ROUTE)
		return false;
	return CHECK_FLAG(bgp_attr_get_evpn_flags(local_pi->attr), ATTR_EVPN_FLAG_STICKY) &&
	       CHECK_FLAG(bgp_attr_get_evpn_flags(other_pi->attr), ATTR_EVPN_FLAG_STICKY);
}

/*
 * Whether the local path lost best selection to a peer's static path for
 * the same dest (see bgp_evpn_static_vs_static_paths): then the local
 * route is neither evicted nor withdrawn, it is only not the one zebra
 * installs for the dest.
 */
static bool bgp_evpn_local_static_route_kept(struct bgp_dest *dest, struct bgp_path_info *local_pi)
{
	struct bgp_path_info *best;

	best = bgp_dest_selected(dest);
	if (!best || best == local_pi || best->sub_type != BGP_ROUTE_IMPORTED)
		return false;

	return bgp_evpn_static_vs_static_paths(dest, local_pi, best);
}

/*
 * Whether zebra hears that pi goes from dest although the selection of dest
 * waits for the end of a graceful restart. zebra has what the bgpd before this
 * one said, and a leaf that is not heard yet can stand behind it. Of a MAC/IP
 * route without a segment the leaf's own word is enough: the host is gone from
 * there. It is no word of the leaf when its session or the next hop went, and
 * its routes are not known before its End-of-RIB.
 */
static bool evpn_withdrawal_goes_ahead(const struct bgp *bgp, const struct bgp_dest *dest,
				       const struct prefix_evpn *evp,
				       const struct bgp_path_info *pi)
{
	const struct bgp_path_info *parent;

	if (!CHECK_FLAG(dest->flags, BGP_NODE_SELECT_DEFER) ||
	    CHECK_FLAG(bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS) ||
	    evp->prefix.route_type != BGP_EVPN_MAC_IP_ROUTE ||
	    !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED) || pi->sub_type != BGP_ROUTE_IMPORTED ||
	    memcmp(bgp_attr_get_esi(pi->attr), zero_esi, sizeof(*zero_esi)))
		return false;
	parent = pi->extra->vrfleak->parent;
	return CHECK_FLAG(parent->flags, BGP_PATH_VALID) &&
	       peer_established(pi->peer->connection) &&
	       CHECK_FLAG(pi->peer->af_sflags[AFI_L2VPN][SAFI_EVPN], PEER_STATUS_EOR_RECEIVED);
}

/*
 * Calculate the best path for an EVPN route. Install/update best path in zebra,
 * if appropriate.
 * Note: vpn is NULL for local EAD-ES routes.
 */
static int evpn_route_select_install_now(struct bgp *bgp, struct evpn_bd *vpn,
					 struct bgp_dest *dest, struct bgp_path_info *pi)
{
	struct bgp_path_info *old_select, *new_select;
	struct bgp_path_info_pair old_and_new;
	afi_t afi = AFI_L2VPN;
	safi_t safi = SAFI_EVPN;
	int ret = 0;

	/* If the flag BGP_NODE_SELECT_DEFER is set, do not add route to
	 * the workqueue
	 */
	if (CHECK_FLAG(dest->flags, BGP_NODE_SELECT_DEFER)) {
		if (BGP_DEBUG(graceful_restart, GRACEFUL_RESTART)) {
			struct bgp_debug_vrf dv = bgp_dest_debug_vrf(dest);

			zlog_debug("%s: SELECT_DEFER flag set for EVPN route (%s:%u:%u)%pBD, dest %p",
				   bgp->name_pretty, dv.name, dv.id, dv.table_id, dest, dest);
		}

		if (vpn && !CHECK_FLAG(bgp->flags, BGP_FLAG_VNI_DOWN) &&
		    evpn_withdrawal_goes_ahead(bgp, dest,
					       (const struct prefix_evpn *)bgp_dest_get_prefix(dest),
					       pi))
			bgp_zebra_route_withdraw_ahead(dest, pi, bgp, vpn);
		return ret;
	}

	bgp_path_info_unsorted(dest, pi);

	/* Compute the best path. */
	bgp_best_selection(bgp, dest, &bgp->maxpaths[afi][safi], &old_and_new,
			   afi, safi);
	old_select = old_and_new.old;
	new_select = old_and_new.new;

	/* If the best path hasn't changed - see if there is still something to
	 * update to zebra RIB.
	 * Remote routes and SYNC route (i.e. local routes with
	 * SYNCED_FROM_PEER flag) need to updated to zebra on any attr
	 * change.
	 */
	if (old_select && old_select == new_select
	    && old_select->type == ZEBRA_ROUTE_BGP
	    && (old_select->sub_type == BGP_ROUTE_IMPORTED ||
			bgp_evpn_attr_is_sync(old_select->attr))
	    && !CHECK_FLAG(dest->flags, BGP_NODE_USER_CLEAR)
	    && !CHECK_FLAG(old_select->flags, BGP_PATH_ATTR_CHANGED)
	    && !bgp_addpath_is_addpath_used(&bgp->tx_addpath, afi, safi)) {
		if (bgp_zebra_has_route_changed(old_select)) {
			/* an instance that ends has no queue */
			if (CHECK_FLAG(bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS))
				ret = evpn_zebra_install(bgp, vpn,
							 (const struct prefix_evpn *)
								 bgp_dest_get_prefix(dest),
							 old_select);
			else
				bgp_zebra_route_install(dest, old_select, bgp,
							true, vpn, false);
		}

		bgp_path_select_flags_unset(old_select, BGP_PATH_MULTIPATH_CHG);
		bgp_path_select_flags_unset(old_select, BGP_PATH_LINK_BW_CHG);
		bgp_zebra_clear_route_change_flags(dest);
		return ret;
	}

	/* If the user did a "clear" this flag will be set */
	UNSET_FLAG(dest->flags, BGP_NODE_USER_CLEAR);

	/* bestpath has changed; update relevant fields and install or uninstall
	 * into the zebra RIB.
	 */
	if (old_select || new_select)
		bgp_bump_version(dest);

	bgp_dest_select(dest, new_select);
	if (new_select) {
		bgp_path_select_flags_unset(new_select, BGP_PATH_ATTR_CHANGED);
		bgp_path_select_flags_unset(new_select, BGP_PATH_MULTIPATH_CHG);
		bgp_path_select_flags_unset(new_select, BGP_PATH_LINK_BW_CHG);
	}

	/* a local entry with the SYNC flag also results in a MAC-IP update
	 * to zebra
	 */
	if (new_select && new_select->type == ZEBRA_ROUTE_BGP
	    && (new_select->sub_type == BGP_ROUTE_IMPORTED ||
			bgp_evpn_attr_is_sync(new_select->attr))) {
		if (CHECK_FLAG(bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS))
			ret = evpn_zebra_install(bgp, vpn,
						 (const struct prefix_evpn *)bgp_dest_get_prefix(
							 dest),
						 new_select);
		else
			bgp_zebra_route_install(dest, new_select, bgp, true,
						vpn, false);

		/* If an old best existed and it was a "local" route, the only
		 * reason
		 * it would be supplanted is due to MAC mobility procedures. So,
		 * we
		 * need to do an implicit delete and withdraw that route from
		 * peers.
		 */
		if (new_select->sub_type == BGP_ROUTE_IMPORTED && old_select &&
		    old_select->peer == bgp->peer_self && old_select->type == ZEBRA_ROUTE_BGP &&
		    old_select->sub_type == BGP_ROUTE_STATIC && vpn &&
		    !bgp_evpn_static_vs_static_paths(dest, old_select, new_select))
			evpn_delete_old_local_route(bgp, vpn, dest,
					old_select, new_select);
	} else {
		/*
		 * The peer's route, or a local one that told zebra of a peer
		 * that has the host of the segment too.
		 */
		if (old_select && old_select->type == ZEBRA_ROUTE_BGP &&
		    (old_select->sub_type == BGP_ROUTE_IMPORTED ||
		     bgp_evpn_attr_is_sync(old_select->attr))) {
			if (CHECK_FLAG(bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS) ||
			    CHECK_FLAG(bgp->flags, BGP_FLAG_VNI_DOWN))
				ret = evpn_zebra_uninstall(bgp, vpn,
							   (const struct prefix_evpn *)
								   bgp_dest_get_prefix(dest),
							   old_select, false);
			else
				bgp_zebra_route_install(dest, old_select, bgp,
							false, vpn, false);
		}
	}

	/* Clear any route change flags. */
	bgp_zebra_clear_route_change_flags(dest);

	/* Reap old select bgp_path_info, if it has been removed */
	if (old_select && CHECK_FLAG(old_select->flags, BGP_PATH_REMOVED))
		bgp_path_info_reap(dest, old_select);

	return ret;
}

/*
 * The selection of dest, run now or deferred by graceful restart
 * (BGP_NODE_SELECT_DEFER): it takes every change of a path of dest made
 * before it ends, its own included (the local path it evicts for the
 * remote one that won, reaped at its end).
 */
int evpn_route_select_install(struct bgp *bgp, struct evpn_bd *vpn, struct bgp_dest *dest,
			      struct bgp_path_info *pi)
{
	int ret = evpn_route_select_install_now(bgp, vpn, dest, pi);

	bgp_path_dest_selection_taken(dest);
	return ret;
}

/*
 * The local path of dest in a table of one object (a VNI's MAC or IP
 * table), where every local path is the owner's. In the global table an
 * RD and a prefix name no local path: bgp_evpn_published_path().
 * A path that is withdrawn is none, also while its selection waits and
 * keeps it in the table: nothing announces it again.
 */
static struct bgp_path_info *bgp_evpn_route_get_local_path(struct bgp *bgp, struct bgp_dest *dest,
							   uint32_t addpath_id)
{
	struct bgp_path_info *pi = NULL;

	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
		if (bgp_evpn_is_path_local(bgp, pi) && pi->addpath_rx_id == addpath_id &&
		    !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
			return pi;
	}

	return NULL;
}

/*
 * The local path of dest that publisher published: the one an update of
 * publisher's route changes and its withdrawal takes. Two objects can
 * publish under one RD value (a model object in RD conflict keeps its
 * RD, an RD configured twice in a classic bgpd), so an RD and a prefix
 * name no local route: a path without publisher's mark is another
 * object's, or a network of the EVPN instance (publisher of kind none).
 * Nor does an address: a path an earlier object published at publisher's
 * address, still valid or withdrawn and not yet reaped, is that object's.
 * In a per-VNI or per-ES table every local path is the table owner's.
 */
struct bgp_path_info *bgp_evpn_published_path(struct bgp *bgp, struct bgp_dest *dest,
					      struct bgp_evpn_publisher publisher)
{
	struct bgp_path_info *pi;

	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (bgp_evpn_is_path_local(bgp, pi) && pi->extra && pi->extra->evpn &&
		    bgp_evpn_publisher_same(pi->extra->evpn->publisher, publisher))
			return pi;
	return NULL;
}

/* pi, a local path just made, is publisher's (bgp_evpn_published_path()). */
void bgp_evpn_path_publisher_set(struct bgp_path_info *pi, struct bgp_evpn_publisher publisher)
{
	bgp_evpn_path_info_extra_get(pi)->evpn->publisher = publisher;
}

struct bgp_evpn_publisher bgp_evpn_publisher_bd(const struct evpn_bd *vpn)
{
	return (struct bgp_evpn_publisher){ .kind = BGP_EVPN_PUBLISHER_BD,
					    .number = vpn->incarnation };
}

struct bgp_evpn_publisher bgp_evpn_publisher_es(const struct bgp_evpn_es *es)
{
	return (struct bgp_evpn_publisher){ .kind = BGP_EVPN_PUBLISHER_ES,
					    .number = es->incarnation };
}

struct bgp_evpn_publisher bgp_evpn_publisher_tenant(const struct bgp *bgp_vrf)
{
	return (struct bgp_evpn_publisher){ .kind = BGP_EVPN_PUBLISHER_TENANT,
					    .number = bgp_vrf->generation };
}

/*
 * The local type-5 path of dest that bgp_vrf published from originator. A
 * type-5 route is identified by its owner and its source: the VRF instance
 * that published it, and the VRF path it was exported from, or NULL for
 * zebra's prefixes (advertise-subnet) and default-originate. Both the
 * advertisement and the withdrawal find their path here, so neither takes
 * the path of another source of the same prefix, nor the one another VRF
 * published under the same RD (the RD is configured per VRF, two VRFs can
 * share it), nor a network of the EVPN instance (no EVPN extra).
 */
static struct bgp_path_info *bgp_evpn_type5_local_path(struct bgp *bgp_evpn, struct bgp_dest *dest,
						       const struct bgp *bgp_vrf,
						       const struct bgp_path_info *originator)
{
	struct bgp_path_info *pi;

	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (bgp_evpn_is_path_local(bgp_evpn, pi) && pi->extra && pi->extra->evpn &&
		    bgp_evpn_publisher_same(pi->extra->evpn->publisher,
					    bgp_evpn_publisher_tenant(bgp_vrf)) &&
		    pi->extra->evpn->type5_originator == originator)
			return pi;
	return NULL;
}

/*
 * Whether bgp_vrf originates the IP Prefix route of originator now, and
 * with which label. This is the one rule for every source a VRF exports,
 * at its first advertisement and at every update:
 * - a VPN path of the VRF (MPLS or SRv6) carries its own label, the VPN
 *   path's, and needs no L3VNI;
 * - every other source (a unicast path of the VRF, zebra's prefix of
 *   advertise-subnet, default-originate, NULL for the last two) is a
 *   VXLAN route: its label is the IP-VRF's VNI (RFC 9136 3.1, RFC 8365
 *   5.1.3), so there is none while the L3VNI is not live. The L3VNI add
 *   replays every source (update_advertise_vrf_routes()). It goes under
 *   the IP-VRF's RD, so there is none either while the VRF holds no RD
 *   (bgp_evpn_vrf_held_rd()); the VRF getting its RD replays every source.
 * Not covered: the static IP Prefix routes of the EVPN instance ("network
 * ... rd ... label ...", bgp_static_set()), no VRF exports them and they
 * carry their configured label.
 */
static bool bgp_evpn_type5_label(struct bgp *bgp_vrf, const struct bgp_path_info *originator,
				 struct bgp_labels *labels)
{
	memset(labels, 0, sizeof(*labels));
	if (originator && is_pi_family_vpn(originator)) {
		if (BGP_PATH_INFO_NUM_LABELS(originator)) {
			labels->label[0] = originator->extra->labels->label[0];
			labels->num_labels = 1;
		}
		return true;
	}
	if (!is_l3vni_live(bgp_vrf) || !bgp_evpn_vrf_held_rd(bgp_vrf))
		return false;
	vni2label(bgp_vrf->l3vni, &labels->label[0]);
	labels->num_labels = 1;
	return true;
}

static int update_evpn_type5_route_entry(struct bgp *bgp_evpn, struct bgp *bgp_vrf, afi_t afi,
					 safi_t safi, struct bgp_dest *dest,
					 struct bgp_path_info *originator, struct attr *attr,
					 struct bgp_labels *labels, int *route_changed,
					 struct bgp_path_info **entry, uint32_t addpath_id)
{
	struct attr *attr_new = NULL;
	struct bgp_path_info *pi = NULL;
	struct bgp_path_info *local_pi = NULL;
	struct bgp_path_info *tmp_pi = NULL;
	struct attr static_attr;

	*route_changed = 0;

	local_pi = bgp_evpn_type5_local_path(bgp_evpn, dest, bgp_vrf, originator);

	/*
	 * The route's own reference to its attribute (attr, interned, is the
	 * caller's): attr with the AS of the source VRF where it is not the
	 * EVPN instance's.
	 */
	if (bgp_vrf->as != bgp_evpn->as) {
		bgp_attr_dup_into(&static_attr, attr);
		static_attr.aspath = aspath_add_seq(aspath_dup(attr->aspath), bgp_vrf->as);
		attr_new = bgp_attr_intern(&static_attr);
	} else {
		attr_new = bgp_attr_intern(attr);
	}

	/*
	 * create a new route entry if one doesn't exist.
	 * Otherwise see if route attr has changed
	 */
	if (!local_pi) {

		/* route has changed as this is the first entry */
		*route_changed = 1;

		/* create the route info from attribute */
		pi = info_make(ZEBRA_ROUTE_BGP, BGP_ROUTE_STATIC, 0,
			       bgp_evpn->peer_self, attr_new, dest);
		bgp_path_info_flags_init(pi, BGP_PATH_VALID);

		bgp_evpn_path_info_extra_get(pi);
		pi->extra->evpn->type5_originator = originator;
		pi->extra->evpn->publisher = bgp_evpn_publisher_tenant(bgp_vrf);
		pi->extra->labels = bgp_labels_intern(labels);

		/* handle addpath: use the original route's tx id as our rx id */
		pi->addpath_rx_id = addpath_id;

		/* add the route entry to route node*/
		bgp_path_info_add(dest, pi);
		*entry = pi;
	} else {
		bool attr_changed, labels_changed, removed;

		tmp_pi = local_pi;
		attr_changed = tmp_pi->attr != attr_new;
		/* the label follows its source as the attributes do */
		labels_changed = !bgp_path_info_labels_same(tmp_pi, labels->label,
							    labels->num_labels);
		/*
		 * a route withdrawn earlier in the same
		 * event (marked for delete, not yet processed) and advertised
		 * again is a change, as update_evpn_route_entry() treats it: an
		 * equal attribute set would leave it marked, and the processing
		 * would withdraw a route its source still produces (a withdrawal
		 * at once followed by the advertisement of the hold's release,
		 * or the advertise command's withdraw walk and advertise walk).
		 */
		removed = CHECK_FLAG(tmp_pi->flags, BGP_PATH_REMOVED);
		if (attr_changed || labels_changed || removed) {
			*route_changed = 1;
			bgp_path_info_set_flag(dest, tmp_pi, BGP_PATH_ATTR_CHANGED);

			/* Restore route, if needed. */
			if (CHECK_FLAG(tmp_pi->flags, BGP_PATH_REMOVED))
				bgp_path_info_restore(dest, tmp_pi);

			tmp_pi->uptime = monotime(NULL);
			tmp_pi->addpath_rx_id = addpath_id;
		}
		if (attr_changed)
			bgp_path_attr_set(dest, tmp_pi, attr_new, BGP_PATH_ATTR_SET_ROUTE);
		else
			bgp_attr_unintern(&attr_new);
		if (labels_changed)
			bgp_path_labels_set(dest, tmp_pi, labels);
		*entry = local_pi;
	}
	return 0;
}

/*
 * The attributes of a route that a tenant originates, copied from its source,
 * give up what they say of a received EVPN route the source descends from:
 * the overlay index and the segment lead to the VTEP or the gateway of that
 * route, the tenant's own route leads to this node. No configuration of the
 * tenant is lost: "set evpn gateway-ip" of a route-map acts on EVPN routes
 * alone. The index itself stays the source's.
 */
static void evpn_type5_attr_disown(struct attr *attr)
{
	bgp_attr_set_evpn_overlay(attr, NULL);
	bgp_attr_set_esi(attr, NULL);
	bgp_attr_set_es_flags(attr, 0);
}

/* update evpn type-5 route entry, labels from bgp_evpn_type5_label() */
static int update_evpn_type5_route(struct bgp *bgp_vrf, struct bgp_path_info *originator,
				   struct prefix_evpn *evp, const struct attr *src_attr,
				   afi_t src_afi, safi_t src_safi, struct bgp_labels *labels,
				   uint32_t addpath_id)
{
	afi_t afi = AFI_L2VPN;
	safi_t safi = SAFI_EVPN;
	struct attr attr, *attr_new;
	struct bgp_dest *dest = NULL;
	struct bgp *bgp_evpn = NULL;
	int route_changed = 0;
	struct bgp_path_info *pi = NULL;
	struct ipaddr vtep_ip;
	/* a VPN path's route goes under the VPN path's RD (below) */
	struct prefix_rd *prd = src_safi == SAFI_MPLS_VPN ? NULL : bgp_evpn_vrf_held_rd(bgp_vrf);
	bgp_encap_types tnl_type = BGP_ENCAP_TYPE_VXLAN;

	bgp_evpn = bgp_get_evpn();
	if (!bgp_evpn || (src_safi != SAFI_MPLS_VPN && !prd))
		return 0;

	/* Build path attribute for this route - use the source attr, if
	 * present, else treat as locally originated.
	 */
	if (src_attr) {
		bgp_attr_dup_into(&attr, src_attr);
		evpn_type5_attr_disown(&attr);
	} else {
		memset(&attr, 0, sizeof(attr));
		bgp_attr_default_set(&attr, bgp_vrf, BGP_ORIGIN_IGP);
	}

	/* Advertise Primary IP (PIP) is enabled, send individual
	 * IP (default instance router-id) as nexthop.
	 * PIP is disabled or vrr interface is not present
	 * use anycast-IP as nexthop and anycast RMAC.
	 */
	bgp_evpn_fill_rmac_nh_to_attr(bgp_vrf, &attr, evp, &vtep_ip);

	if (bgp_debug_zebra(NULL))
		zlog_debug("VRF %s type-5 route evp %pFX RMAC %pEA nexthop %pI4 mp_nexthop %pI6 orig vtep %pIA",
			   vrf_id_to_name(bgp_vrf->vrf_id), evp, bgp_attr_get_rmac(&attr),
			   &attr.nexthop, &attr.mp_nexthop_global, &bgp_vrf->originator_ip);

	frrtrace(4, frr_bgp, evpn_advertise_type5, bgp_vrf->vrf_id, evp, bgp_attr_get_rmac(&attr),
		 &vtep_ip);

	if (src_safi == SAFI_MPLS_VPN) {
		/* Set tnl_type to BGP_ENCAP_TYPE_RESERVED for VPN routes so
		 * build_evpn_type5_route_extcomm() does not add a Tunnel
		 * Encapsulation Extended Community.
		 *
		 * MPLS and SRv6 VPN routes do not need that extended community
		 * because the VPN label or SRv6 L3 service attribute already
		 * carries the forwarding information.
		 */
		tnl_type = BGP_ENCAP_TYPE_RESERVED;
		prd = (struct prefix_rd *)bgp_dest_rd(originator->net);
	} else if (src_afi == AFI_IP6 && CHECK_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN],
						    BGP_L2VPN_EVPN_ADV_IPV6_UNICAST_GW_IP)) {
		if (src_attr &&
		    !IN6_IS_ADDR_UNSPECIFIED(&src_attr->mp_nexthop_global)) {
			struct bgp_route_evpn *bre =
				XCALLOC(MTYPE_BGP_EVPN_OVERLAY,
					sizeof(struct bgp_route_evpn));

			bre->type = OVERLAY_INDEX_GATEWAY_IP;
			ipaddr_set_v6(&bre->gw_ip, &src_attr->mp_nexthop_global);
			bgp_attr_set_evpn_overlay(&attr, bre);
		}
	} else if (src_afi == AFI_IP && CHECK_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN],
						   BGP_L2VPN_EVPN_ADV_IPV4_UNICAST_GW_IP)) {
		if (src_attr && src_attr->nexthop.s_addr != 0) {
			struct bgp_route_evpn *bre =
				XCALLOC(MTYPE_BGP_EVPN_OVERLAY,
					sizeof(struct bgp_route_evpn));

			bre->type = OVERLAY_INDEX_GATEWAY_IP;
			ipaddr_set_v4(&bre->gw_ip, src_attr->nexthop);
			bgp_attr_set_evpn_overlay(&attr, bre);
		}
	}

	/* Setup RT and encap extended community */
	build_evpn_type5_route_extcomm(bgp_vrf, &attr, tnl_type);

	/* the members built here go to the interned attribute */
	attr_new = bgp_attr_intern(&attr);

	/* get the route node in global table */
	dest = bgp_evpn_global_node_get(bgp_evpn->rib[afi][safi], afi, safi, evp, prd, NULL);
	assert(dest);

	/* create or update the route entry within the route node */
	update_evpn_type5_route_entry(bgp_evpn, bgp_vrf, afi, safi, dest, originator, attr_new,
				      labels, &route_changed, &pi, addpath_id);
	bgp_attr_unintern(&attr_new);

	/*
	 * schedule a changed route for processing; the lock of the node get
	 * goes either way, else the node and its RD's table stay after the
	 * route is withdrawn
	 */
	if (route_changed)
		bgp_process(bgp_evpn, dest, pi, afi, safi);
	bgp_dest_unlock_node(dest);

	/* uninten temporary */
	if (!src_attr)
		aspath_unintern(&attr.aspath);

	return 0;
}

static void bgp_evpn_get_sync_info(struct bgp *bgp, const esi_t *esi, struct bgp_dest *dest,
				   uint32_t loc_seq, uint32_t *max_sync_seq, bool *active_on_peer,
				   bool *peer_router, bool *proxy_from_peer,
				   uint8_t *peer_evpn_flags, const struct ethaddr *mac)
{
	struct bgp_path_info *second_best_path;
	uint32_t tmp_mm_seq = 0;

	second_best_path = bgp_evpn_sync_peer_path(bgp, esi, dest, mac);
	if (!second_best_path)
		return;

	tmp_mm_seq = bgp_attr_get_mm_seqnum(second_best_path->attr);
	if (tmp_mm_seq < loc_seq)
		return;

	/* we have a non-proxy path from the ES peer.  */
	if (bgp_attr_get_es_flags(second_best_path->attr) & ATTR_ES_PROXY_ADVERT)
		*proxy_from_peer = true;
	else
		*active_on_peer = true;

	if (CHECK_FLAG(bgp_attr_get_evpn_flags(second_best_path->attr), ATTR_EVPN_FLAG_ROUTER))
		*peer_router = true;
	/* the peer's static flag, Default Gateway and ARP/ND community with its I */
	*peer_evpn_flags = bgp_attr_get_evpn_flags(second_best_path->attr) &
			   (ATTR_EVPN_FLAG_STICKY | ATTR_EVPN_FLAG_DEFAULT_GW |
			    ATTR_EVPN_FLAG_ARP_ND | ATTR_EVPN_FLAG_IMMUTABLE);

	/* we use both proxy and non-proxy imports to
	 * determine the max sync sequence
	 */
	if (tmp_mm_seq > *max_sync_seq)
		*max_sync_seq = tmp_mm_seq;
}

/* Bubble up sync-info from all paths (non-best) to the local-path.
 * This is need for MM sequence number syncing and proxy advertisement.
 * Note: The local path can only exist as a best path in the
 * VPN route table. It will take precedence over all sync paths.
 * A segment in LACP bypass is not local, its hosts have no sync info: zebra
 * would take it for a peer's own route, and nothing would take that back.
 */
static void update_evpn_route_entry_sync_info(struct bgp *bgp,
					      struct bgp_dest *dest,
					      struct attr *attr,
					      uint32_t loc_seq, bool setup_sync,
					      const struct ethaddr *mac)
{
	const esi_t *esi;
	uint16_t es_flags;
	struct prefix_evpn *evp =
		(struct prefix_evpn *)bgp_dest_get_prefix(dest);

	if (evp->prefix.route_type != BGP_EVPN_MAC_IP_ROUTE)
		return;

	esi = bgp_evpn_attr_get_esi(attr);
	if (bgp_evpn_is_esi_valid(esi) &&
	    (!setup_sync || CHECK_FLAG(bgp_attr_get_es_flags(attr), ATTR_ES_IS_LOCAL))) {
		if (setup_sync) {
			uint32_t max_sync_seq = 0;
			bool active_on_peer = false;
			bool peer_router = false;
			bool proxy_from_peer = false;
			uint8_t peer_evpn_flags = 0;

			bgp_evpn_get_sync_info(bgp, esi, dest, loc_seq, &max_sync_seq,
					       &active_on_peer, &peer_router, &proxy_from_peer,
					       &peer_evpn_flags, mac);
			bgp_attr_set_mm_sync_seqnum(attr, max_sync_seq);
			es_flags = bgp_attr_get_es_flags(attr);
			if (active_on_peer)
				SET_FLAG(es_flags, ATTR_ES_PEER_ACTIVE);
			else
				UNSET_FLAG(es_flags, ATTR_ES_PEER_ACTIVE);
			if (proxy_from_peer)
				SET_FLAG(es_flags, ATTR_ES_PEER_PROXY);
			else
				UNSET_FLAG(es_flags, ATTR_ES_PEER_PROXY);
			if (peer_router)
				SET_FLAG(es_flags, ATTR_ES_PEER_ROUTER);
			else
				UNSET_FLAG(es_flags, ATTR_ES_PEER_ROUTER);
			if (CHECK_FLAG(peer_evpn_flags, ATTR_EVPN_FLAG_STICKY))
				SET_FLAG(es_flags, ATTR_ES_PEER_STICKY);
			else
				UNSET_FLAG(es_flags, ATTR_ES_PEER_STICKY);
			if (CHECK_FLAG(peer_evpn_flags, ATTR_EVPN_FLAG_DEFAULT_GW))
				SET_FLAG(es_flags, ATTR_ES_PEER_DEFAULT_GW);
			else
				UNSET_FLAG(es_flags, ATTR_ES_PEER_DEFAULT_GW);
			if (CHECK_FLAG(peer_evpn_flags, ATTR_EVPN_FLAG_ARP_ND))
				SET_FLAG(es_flags, ATTR_ES_PEER_ARP_ND);
			else
				UNSET_FLAG(es_flags, ATTR_ES_PEER_ARP_ND);
			if (CHECK_FLAG(peer_evpn_flags, ATTR_EVPN_FLAG_IMMUTABLE))
				SET_FLAG(es_flags, ATTR_ES_PEER_IMMUTABLE);
			else
				UNSET_FLAG(es_flags, ATTR_ES_PEER_IMMUTABLE);
			bgp_attr_set_es_flags(attr, es_flags);

			if (BGP_DEBUG(evpn_mh, EVPN_MH_RT)) {
				char esi_buf[ESI_STR_LEN];

				zlog_debug("setup sync info for %pFX es %s max_seq %d %s%s%s", evp,
					   esi_to_str(esi, esi_buf, sizeof(esi_buf)), max_sync_seq,
					   CHECK_FLAG(bgp_attr_get_es_flags(attr),
						      ATTR_ES_PEER_ACTIVE)
						   ? "peer-active "
						   : "",
					   CHECK_FLAG(bgp_attr_get_es_flags(attr),
						      ATTR_ES_PEER_PROXY)
						   ? "peer-proxy "
						   : "",
					   CHECK_FLAG(bgp_attr_get_es_flags(attr),
						      ATTR_ES_PEER_ROUTER)
						   ? "peer-router "
						   : "");
			}
		}
	} else {
		es_flags = bgp_attr_get_es_flags(attr);

		bgp_attr_set_mm_sync_seqnum(attr, 0);
		UNSET_FLAG(es_flags, ATTR_ES_PEER_ACTIVE);
		UNSET_FLAG(es_flags, ATTR_ES_PEER_PROXY);
		UNSET_FLAG(es_flags, ATTR_ES_PEER_ROUTER);
		UNSET_FLAG(es_flags, ATTR_ES_PEER_STICKY);
		UNSET_FLAG(es_flags, ATTR_ES_PEER_DEFAULT_GW);
		UNSET_FLAG(es_flags, ATTR_ES_PEER_ARP_ND);
		UNSET_FLAG(es_flags, ATTR_ES_PEER_IMMUTABLE);
		bgp_attr_set_es_flags(attr, es_flags);
	}
}

/*
 * Check if the route is a type-2 MAC-IP route with a valid global address
 * (IPv4 or non-link-local IPv6) and the VPN has a valid L3 VNI configured.
 */
static inline bool bgp_evpn_is_macip_with_l3vni(struct evpn_bd *vpn, const struct prefix_evpn *p)
{
	return p->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE &&
	       (is_evpn_prefix_ipaddr_v4(p) ||
		(is_evpn_prefix_ipaddr_v6(p) &&
		 !IN6_IS_ADDR_LINKLOCAL(&p->prefix.macip_addr.ip.ipaddr_v6))) &&
	       evpn_bd_macip_carries_l3vni(vpn);
}

/*
 * While adding l3-attrs such as rmac and l3 RTs we need an added check for ES
 * as well along with checking for mac-ip with l3vni.
 */
static inline bool bgp_evpn_route_add_l3_attrs_ok(struct evpn_bd *vpn, const struct prefix_evpn *p,
						  const esi_t *esi)
{
	return bgp_evpn_is_macip_with_l3vni(vpn, p) && bgp_evpn_es_add_l3_attrs_ok(esi);
}

/*
 * Create or update EVPN route entry. This could be in the VNI route tables
 * or the global route table.
 */
static int update_evpn_route_entry(struct bgp *bgp, struct evpn_bd *vpn, afi_t afi, safi_t safi,
				   struct bgp_dest *dest, struct attr *attr,
				   const struct ethaddr *mac, const struct ipaddr *ip, int add,
				   struct bgp_path_info **pi, uint8_t flags, uint32_t seq,
				   bool vpn_rt, bool *old_is_sync)
{
	struct bgp_path_info *tmp_pi;
	struct bgp_path_info *local_pi;
	struct attr *attr_new;
	struct attr local_attr;
	struct bgp_labels bgp_labels = {};
	int route_change = 1;
	const struct prefix_evpn *evp;

	*pi = NULL;
	evp = (const struct prefix_evpn *)bgp_dest_get_prefix(dest);

	/* See if this is an update of vpn's route, or a new add. */
	local_pi = bgp_evpn_published_path(bgp, dest, bgp_evpn_publisher_bd(vpn));

	/* If route doesn't exist already, create a new one, if told to.
	 * Otherwise act based on whether the attributes of the route have
	 * changed or not.
	 */
	if (!local_pi && !add)
		return 0;

	if (old_is_sync && local_pi)
		*old_is_sync = bgp_evpn_attr_is_sync(local_pi->attr);

	/* if a local path is being added with a non-zero esi look
	 * for SYNC paths from ES peers and bubble up the sync-info
	 */
	update_evpn_route_entry_sync_info(bgp, dest, attr, seq, vpn_rt, mac);

	/* For non-GW MACs, update MAC mobility seq number, if needed. */
	if (seq && !CHECK_FLAG(flags, ZEBRA_MACIP_TYPE_GW))
		add_mac_mobility_to_attr(seq, attr);

	if (!local_pi) {
		bgp_attr_dup_into(&local_attr, attr);

		/* Extract MAC mobility sequence number, if any. */
		bgp_attr_set_mm_seqnum(&local_attr, bgp_attr_mac_mobility_seqnum(&local_attr));

		/* Add (or update) attribute to hash. */
		attr_new = bgp_attr_intern(&local_attr);

		/* Create new route with its attribute. */
		tmp_pi = info_make(ZEBRA_ROUTE_BGP, BGP_ROUTE_STATIC, 0,
				   bgp->peer_self, attr_new, dest);
		bgp_path_info_flags_init(tmp_pi, BGP_PATH_VALID);
		bgp_path_info_extra_get(tmp_pi);
		bgp_evpn_path_publisher_set(tmp_pi, bgp_evpn_publisher_bd(vpn));

		/* The VNI goes into the 'label' field of the route */
		vni2label(vpn->vni, &bgp_labels.label[0]);
		bgp_labels.num_labels = 1;

		/* Type-2 routes may carry a second VNI - the L3-VNI.
		 * Only attach second label if we are advertising two labels for
		 * type-2 routes.
		 */
		if (bgp_evpn_is_macip_with_l3vni(vpn, evp)) {
			vni_t l3vni;

			l3vni = evpn_bd_get_l3vni(vpn);
			if (l3vni) {
				vni2label(l3vni, &bgp_labels.label[1]);
				bgp_labels.num_labels++;
			}
		}

		if (!bgp_path_info_labels_same(tmp_pi, &bgp_labels.label[0],
					       bgp_labels.num_labels)) {
			bgp_labels_unintern(&tmp_pi->extra->labels);
			tmp_pi->extra->labels = bgp_labels_intern(&bgp_labels);
		}

		if (evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE) {
			if (mac)
				evpn_type2_path_info_set_mac(tmp_pi, *mac);
			else if (ip)
				evpn_type2_path_info_set_ip(tmp_pi, *ip);
		}

		/* Mark route as self type-2 route */
		if (flags && CHECK_FLAG(flags, ZEBRA_MACIP_TYPE_SVI_IP))
			tmp_pi->extra->evpn->af_flags =
				BGP_EVPN_MACIP_TYPE_SVI_IP;
		bgp_path_info_add(dest, tmp_pi);
	} else {
		tmp_pi = local_pi;
		/*
		 * zebra's add of a local MAC/IP says what the address is: the
		 * path keeps it for a rebuild (bgp_evpn_update_type2_route_entry()),
		 * also where it is reused for another MAC.
		 */
		if (add && vpn_rt && evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE) {
			struct bgp_path_info_extra_evpn *evpn =
				bgp_evpn_path_info_extra_get(tmp_pi)->evpn;

			if (CHECK_FLAG(flags, ZEBRA_MACIP_TYPE_SVI_IP))
				SET_FLAG(evpn->af_flags, BGP_EVPN_MACIP_TYPE_SVI_IP);
			else
				UNSET_FLAG(evpn->af_flags, BGP_EVPN_MACIP_TYPE_SVI_IP);
		}
		/* the IP's local path of a VNI table under another MAC changes too */
		if (!CHECK_FLAG(tmp_pi->flags, BGP_PATH_REMOVED) &&
		    attrhash_cmp(tmp_pi->attr, attr) &&
		    !(evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE && mac &&
		      memcmp(evpn_type2_path_info_get_mac(tmp_pi), mac, ETH_ALEN)))
			route_change = 0;
		else {
			/*
			 * The attributes have changed, type-2 routes needs to
			 * be advertised with right labels.
			 */
			vni2label(vpn->vni, &bgp_labels.label[0]);
			bgp_labels.num_labels = 1;
			if (bgp_evpn_is_macip_with_l3vni(vpn, evp)) {
				vni_t l3vni;

				l3vni = evpn_bd_get_l3vni(vpn);
				if (l3vni) {
					vni2label(l3vni, &bgp_labels.label[1]);
					bgp_labels.num_labels++;
				}
			}
			bgp_path_labels_set(dest, tmp_pi, &bgp_labels);

			if (evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE) {
				if (mac)
					evpn_type2_path_info_set_mac(tmp_pi,
								     *mac);
				else if (ip)
					evpn_type2_path_info_set_ip(tmp_pi,
								    *ip);
			}

			/* The attribute has changed. */
			/* Add (or update) attribute to hash. */
			bgp_attr_dup_into(&local_attr, attr);
			bgp_path_info_set_flag(dest, tmp_pi,
					       BGP_PATH_ATTR_CHANGED);

			/* Extract MAC mobility sequence number, if any. */
			bgp_attr_set_mm_seqnum(&local_attr,
					       bgp_attr_mac_mobility_seqnum(&local_attr));

			attr_new = bgp_attr_intern(&local_attr);

			/* Restore route, if needed. */
			if (CHECK_FLAG(tmp_pi->flags, BGP_PATH_REMOVED))
				bgp_path_info_restore(dest, tmp_pi);

			bgp_path_attr_set(dest, tmp_pi, attr_new, BGP_PATH_ATTR_SET_ROUTE);
		}
	}

	/* local MAC-IP routes in the VNI table are linked to
	 * the destination ES
	 */
	if (route_change && vpn_rt
	    && (evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE))
		bgp_evpn_path_es_link(tmp_pi, vpn->vni,
				      bgp_evpn_attr_get_esi(tmp_pi->attr));

	/* Return back the route entry. */
	*pi = tmp_pi;
	return route_change;
}

static void evpn_zebra_reinstall_best_route(struct bgp *bgp, struct evpn_bd *vpn,
					    struct bgp_dest *dest)
{
	struct bgp_path_info *curr_select = NULL;

	curr_select = bgp_dest_selected(dest);
	/* withdrawn, and the selection that takes another one waits */
	if (curr_select && CHECK_FLAG(curr_select->flags, BGP_PATH_REMOVED))
		return;

	if (curr_select && curr_select->type == ZEBRA_ROUTE_BGP &&
	    (curr_select->sub_type == BGP_ROUTE_IMPORTED ||
	     bgp_evpn_attr_is_sync(curr_select->attr))) {
		if (CHECK_FLAG(bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS))
			evpn_zebra_install(bgp, vpn,
					   (const struct prefix_evpn *)
						   bgp_dest_get_prefix(dest),
					   curr_select);
		else
			bgp_zebra_route_install(dest, curr_select, bgp, true,
						vpn, false);
	}
}

/*
 * If the local route was not selected evict it and tell zebra to re-add
 * the best remote dest.
 *
 * Typically a local path added by zebra is expected to be selected as
 * best. In which case when a remote path wins as best (later)
 * evpn_route_select_install itself evicts the older-local-best path.
 *
 * However if bgp's add and zebra's add cross paths (race condition) it
 * is possible that the local path is no longer the "older" best path.
 * It is a path that was never designated as best and hence requires
 * additional handling to prevent bgp from injecting and holding on to a
 * non-best local path.
 */
static struct bgp_dest *evpn_cleanup_local_non_best_route(struct bgp *bgp, struct evpn_bd *vpn,
							  struct bgp_dest *dest,
							  struct bgp_path_info *local_pi)
{
	/* local path was not picked as the winner; kick it out */
	if (bgp_debug_zebra(NULL)) {
		struct bgp_debug_vrf dv = bgp_dest_debug_vrf(dest);

		zlog_debug("evicting local evpn prefix (%s:%u:%u)%pBD as remote won", dv.name,
			   dv.id, dv.table_id, dest);
	}

	evpn_delete_old_local_route(bgp, vpn, dest, local_pi, NULL);

	/* tell zebra to re-add the best remote path */
	evpn_zebra_reinstall_best_route(bgp, vpn, dest);

	dest = bgp_path_info_reap(dest, local_pi);
	/* the local path the selection did not take is gone: the selection of dest stands */
	if (dest)
		bgp_path_dest_selection_taken(dest);
	return dest;
}

/*
 * What the selection of dest means for its local path: one that ran and
 * took another path evicts it, unless it is a static one beside a peer's
 * static path. One that a graceful restart deferred (BGP_NODE_SELECT_DEFER)
 * says nothing about it: the path stays, with its global route, and the
 * selection at the end of the wait comes here again.
 * Whether the path stays. dest is NULL if it went with the path.
 */
static bool evpn_local_path_judge(struct bgp *bgp, struct evpn_bd *vpn, struct bgp_dest **dest,
				  struct bgp_path_info *local_pi)
{
	if (CHECK_FLAG(local_pi->flags, BGP_PATH_REMOVED))
		return false;
	if (bgp_path_is_selected(local_pi) || CHECK_FLAG((*dest)->flags, BGP_NODE_SELECT_DEFER))
		return true;
	if (bgp_evpn_local_static_route_kept(*dest, local_pi)) {
		if (bgp_debug_zebra(NULL))
			zlog_debug("keeping local static evpn prefix %pBD alongside the peer's",
				   *dest);
		return true;
	}
	*dest = evpn_cleanup_local_non_best_route(bgp, vpn, *dest, local_pi);
	return false;
}

/*
 * Create or update EVPN route (of type based on prefix) for specified VNI
 * and schedule for processing.
 */
static int update_evpn_route(struct bgp *bgp, struct evpn_bd *vpn, struct prefix_evpn *p,
			     uint8_t flags, uint8_t arp_nd, uint32_t seq, esi_t *esi)
{
	struct bgp_dest *dest;
	struct attr attr;
	struct attr *attr_new;
	bool add_l3_attrs = false;
	struct bgp_path_info *pi;
	afi_t afi = AFI_L2VPN;
	safi_t safi = SAFI_EVPN;
	int route_change;
	bool old_is_sync = false;
	bool mac_only = false;
	bool mac_moved = false;
	struct prefix_evpn moved_p;
	struct ecommunity *macvrf_soo = NULL;
	struct prefix_rd *global_rd;
	uint8_t evpn_flags;
	uint16_t es_flags;

	memset(&attr, 0, sizeof(attr));

	/* Build path-attribute for this route. */
	bgp_attr_default_set(&attr, bgp, BGP_ORIGIN_IGP);
	bgp_evpn_vtep_ip_to_attr_nh(&vpn->originator_ip, &attr);

	evpn_flags = bgp_attr_get_evpn_flags(&attr);
	es_flags = bgp_attr_get_es_flags(&attr);
	if (CHECK_FLAG(flags, ZEBRA_MACIP_TYPE_STICKY))
		SET_FLAG(evpn_flags, ATTR_EVPN_FLAG_STICKY);
	if (CHECK_FLAG(flags, ZEBRA_MACIP_TYPE_GW))
		SET_FLAG(evpn_flags, ATTR_EVPN_FLAG_DEFAULT_GW);
	if (CHECK_FLAG(arp_nd, ZEBRA_MACIP_ARP_ND_SEND)) {
		SET_FLAG(evpn_flags, ATTR_EVPN_FLAG_ARP_ND);
		if (CHECK_FLAG(arp_nd, ZEBRA_MACIP_ARP_ND_ROUTER))
			SET_FLAG(evpn_flags, ATTR_EVPN_FLAG_ROUTER);
		if (CHECK_FLAG(arp_nd, ZEBRA_MACIP_ARP_ND_OVERRIDE))
			SET_FLAG(evpn_flags, ATTR_EVPN_FLAG_OVERRIDE);
		if (CHECK_FLAG(arp_nd, ZEBRA_MACIP_ARP_ND_IMMUTABLE))
			SET_FLAG(evpn_flags, ATTR_EVPN_FLAG_IMMUTABLE);
	}
	bgp_attr_set_evpn_flags(&attr, evpn_flags);
	if (CHECK_FLAG(flags, ZEBRA_MACIP_TYPE_PROXY_ADVERT))
		SET_FLAG(es_flags, ATTR_ES_PROXY_ADVERT);

	if (esi && bgp_evpn_is_esi_valid(esi)) {
		bgp_attr_set_esi(&attr, esi);
		/* ES should not be marked local if ESI is in bypass */
		if (bgp_evpn_is_esi_local_and_non_bypass(esi))
			SET_FLAG(es_flags, ATTR_ES_IS_LOCAL);
		else
			UNSET_FLAG(es_flags, ATTR_ES_IS_LOCAL);
	}
	bgp_attr_set_es_flags(&attr, es_flags);

	/* PMSI is only needed for type-3 routes */
	if (p->prefix.route_type == BGP_EVPN_IMET_ROUTE) {
		struct in6_addr tunn_id = {};

		bgp_attr_set(&attr, BGP_ATTR_PMSI_TUNNEL);
		bgp_attr_set_pmsi_tnl_type(&attr, PMSI_TNLTYPE_INGR_REPL);
		if (attr.mp_nexthop_len == BGP_ATTR_NHLEN_IPV4)
			ipv4_to_ipv4_mapped_ipv6(&tunn_id, attr.mp_nexthop_global_in);
		else
			IPV6_ADDR_COPY(&tunn_id, &attr.mp_nexthop_global);
		bgp_attr_set_tunn_id(&attr, &tunn_id);
	}

	/* router mac is only needed for type-2 routes here. */
	if (p->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE) {
		uint8_t af_flags = 0;

		if (CHECK_FLAG(flags, ZEBRA_MACIP_TYPE_SVI_IP))
			SET_FLAG(af_flags, BGP_EVPN_MACIP_TYPE_SVI_IP);

		bgp_evpn_get_rmac_nexthop(vpn, p, &attr, af_flags);
	}

	if (bgp_debug_zebra(NULL)) {
		char buf3[ESI_STR_LEN];

		zlog_debug("VRF %s vni %u type-%u route evp %pFX RMAC %pEA nexthop %pIA esi %s",
			   vpn->bgp_vrf ? vrf_id_to_name(vpn->bgp_vrf->vrf_id) : "None", vpn->vni,
			   p->prefix.route_type, p, bgp_attr_get_rmac(&attr), &vpn->originator_ip,
			   esi_to_str(esi, buf3, sizeof(buf3)));
	}

	vni2label(vpn->vni, &(attr.label));

	/* Include L3 VNI related attributes (RTs, RMAC and MPLS Label2)
	 * for type-2 routes, if they're IPv4 or IPv6 global addresses and
	 * we're advertising L3VNI with these routes.
	 */
	add_l3_attrs = bgp_evpn_route_add_l3_attrs_ok(vpn, p,
						      CHECK_FLAG(bgp_attr_get_es_flags(&attr),
								 ATTR_ES_IS_LOCAL)
							      ? bgp_attr_get_esi(&attr)
							      : NULL);

	if (bgp->evpn_info)
		macvrf_soo = bgp->evpn_info->soo;

	/* Set up extended community. */
	build_evpn_route_extcomm(vpn, &attr, add_l3_attrs, macvrf_soo);

	/* First, create (or fetch) route node within the VNI.
	 * NOTE: There is no RD here.
	 */
	dest = evpn_bd_node_get(vpn, p, NULL);

	if ((p->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE) &&
	    (is_evpn_prefix_ipaddr_none(p) == true))
		mac_only = true;

	/*
	 * An IP has one local MAC in the VNI (its table is keyed by the IP):
	 * a local route of the IP under another MAC is replaced, and its
	 * global route under that MAC withdrawn below. zebra deletes the old
	 * MAC's route first when it sees the move, a replay of a zebra that
	 * was away brings only the new MAC.
	 */
	if (p->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE && !mac_only) {
		pi = bgp_evpn_published_path(bgp, dest, bgp_evpn_publisher_bd(vpn));
		if (pi && !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED) && pi->extra &&
		    pi->extra->evpn &&
		    memcmp(evpn_type2_path_info_get_mac(pi), &p->prefix.macip_addr.mac, ETH_ALEN)) {
			build_evpn_type2_prefix(&moved_p, vpn->eth_tag,
						evpn_type2_path_info_get_mac(pi),
						&p->prefix.macip_addr.ip);
			mac_moved = true;
		}
	}

	/* Create or update route entry. */
	route_change = update_evpn_route_entry(
		bgp, vpn, afi, safi, dest, &attr,
		(mac_only ? NULL : &p->prefix.macip_addr.mac), NULL /* ip */, 1,
		&pi, flags, seq, true /* setup_sync */, &old_is_sync);
	assert(pi);
	attr_new = pi->attr;

	/* lock ri to prevent freeing in evpn_route_select_install */
	bgp_path_info_lock(pi);

	/* Perform route selection. Normally, the local route in the
	 * VNI is expected to win and be the best route. However, if
	 * there is a race condition where a host moved from local to
	 * remote and the remote route was received in BGP just prior
	 * to the local MACIP notification from zebra, the remote
	 * route would win, and we should evict the defunct local route
	 * and (re)install the remote route into zebra.
	 */
	evpn_route_select_install(bgp, vpn, dest, pi);
	/*
	 * If the new local route lost evict it and tell zebra to re-add the
	 * best remote dest. BGP doesn't retain non-best local routes.
	 */
	if (!evpn_local_path_judge(bgp, vpn, &dest, pi))
		route_change = 0;
	else if (bgp_path_is_selected(pi)) {
		bool new_is_sync;

		/* If the local path already existed and is still the
		 * best path we need to also check if it transitioned
		 * from being a sync path to a non-sync path. If it
		 * it did we need to notify zebra that the sync-path
		 * has been removed.
		 */
		new_is_sync = bgp_evpn_attr_is_sync(pi->attr);
		if (!new_is_sync && old_is_sync) {
			if (CHECK_FLAG(bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS))
				evpn_zebra_uninstall(bgp, vpn, p, pi, true);
			else
				bgp_zebra_route_install(dest, pi, bgp, false, vpn, true);
		}
	}
	bgp_path_info_unlock(pi);

	if (dest)
		bgp_dest_unlock_node(dest);

	/* The MAC/IP may be the gateway IP of a type-5 route */
	bgp_evpn_gateway_ip_reevaluate(vpn, vpn->bgp_vrf, p);

	/* If this is a new route or some attribute has changed, export the
	 * route to the global table. The route will be advertised to peers
	 * from there. Note that this table is a 2-level tree (RD-level +
	 * Prefix-level) similar to L3VPN routes. A VNI without an RD keeps
	 * the route in its own table: it goes out when the VNI gets its RD.
	 */
	global_rd = evpn_bd_held_rd(vpn);
	if (route_change && global_rd) {
		struct bgp_path_info *global_pi;

		dest = bgp_evpn_global_node_get(bgp->rib[afi][safi], afi, safi, p, global_rd, NULL);
		update_evpn_route_entry(
			bgp, vpn, afi, safi, dest, attr_new, NULL /* mac */,
			NULL /* ip */, 1, &global_pi, flags, seq,
			false /* setup_sync */, NULL /* old_is_sync */);

		/* Schedule for processing and unlock node. */
		bgp_process(bgp, dest, global_pi, afi, safi);
		bgp_dest_unlock_node(dest);
	}

	if (mac_moved && global_rd) {
		struct bgp_path_info *moved_pi;

		dest = bgp_evpn_global_node_lookup(bgp->rib[afi][safi], safi, &moved_p, global_rd,
						   NULL);
		if (dest) {
			moved_pi = delete_evpn_route_entry(bgp, afi, safi, dest,
							   bgp_evpn_publisher_bd(vpn));
			if (moved_pi)
				bgp_process(bgp, dest, moved_pi, afi, safi);
			bgp_dest_unlock_node(dest);
		}
	}

	/* Unintern temporary. */
	aspath_unintern(&attr.aspath);
	bgp_attr_extra_discard(&attr);

	return 0;
}

/*
 * Delete the EVPN route entry of a route type with one local path per key
 * and publisher, types 1 to 4 (a type-5 route is deleted by its source,
 * see delete_evpn_type5_route()). The entry can be in ESI/VNI table or the
 * global table.
 */
struct bgp_path_info *delete_evpn_route_entry(struct bgp *bgp, afi_t afi, safi_t safi,
					      struct bgp_dest *dest,
					      struct bgp_evpn_publisher publisher)
{
	struct bgp_path_info *pi;

	pi = bgp_evpn_published_path(bgp, dest, publisher);
	if (pi)
		bgp_path_info_mark_for_delete(dest, pi);

	return pi;
}

/* Delete the EVPN type5 route that originator advertised */
static int delete_evpn_type5_route(struct bgp *bgp_vrf, const struct bgp_path_info *originator,
				   struct prefix_evpn *evp)
{
	afi_t afi = AFI_L2VPN;
	safi_t safi = SAFI_EVPN;
	struct bgp_dest *dest = NULL;
	struct bgp_path_info *pi = NULL;
	struct bgp *bgp_evpn = NULL; /* evpn bgp instance */
	struct prefix_rd *prd = &bgp_vrf->vrf_prd;

	bgp_evpn = bgp_get_evpn();
	if (!bgp_evpn)
		return 0;

	if (originator && is_pi_family_vpn(originator))
		prd = (struct prefix_rd *)bgp_dest_rd(originator->net);

	/* locate the global route entry for this type-5 prefix */
	dest = bgp_evpn_global_node_lookup(bgp_evpn->rib[afi][safi], safi, evp, prd, NULL);
	if (!dest)
		return 0;

	frrtrace(2, frr_bgp, evpn_withdraw_type5, bgp_vrf->vrf_id, evp);

	pi = bgp_evpn_type5_local_path(bgp_evpn, dest, bgp_vrf, originator);
	if (pi) {
		if (BGP_DEBUG(vpn, VPN_LEAK_FROM_VRF) || BGP_DEBUG(vpn, VPN_LEAK_TO_VRF))
			zlog_debug("%s: mark EVPN route for delete: prefix %pFX dest %p path %p originator %p",
				   __func__, bgp_dest_get_prefix(dest), dest, pi, originator);
		bgp_path_info_mark_for_delete(dest, pi);
		bgp_process(bgp_evpn, dest, pi, afi, safi);
	}
	bgp_dest_unlock_node(dest);
	return 0;
}

/*
 * Delete EVPN route (of type based on prefix) for specified VNI and
 * schedule for processing.
 */
/* Withdraw vpn's route of p from the global table (2-level: RD, prefix). */
static void delete_global_evpn_route(struct bgp *bgp, struct evpn_bd *vpn,
				     const struct prefix_evpn *p)
{
	struct bgp_dest *global_dest;
	struct bgp_path_info *pi;
	afi_t afi = AFI_L2VPN;
	safi_t safi = SAFI_EVPN;

	global_dest = bgp_evpn_global_node_lookup(bgp->rib[afi][safi], safi, p, &vpn->evi->prd,
						  NULL);
	if (!global_dest)
		return;

	/* Schedule for processing - withdraws to peers happen from this table. */
	pi = delete_evpn_route_entry(bgp, afi, safi, global_dest, bgp_evpn_publisher_bd(vpn));
	if (pi)
		bgp_process(bgp, global_dest, pi, afi, safi);
	bgp_dest_unlock_node(global_dest);
}

static int delete_evpn_route(struct bgp *bgp, struct evpn_bd *vpn, struct prefix_evpn *p)
{
	struct bgp_dest *dest;
	struct bgp_path_info *pi;
	struct prefix_evpn held_p;
	afi_t afi = AFI_L2VPN;
	safi_t safi = SAFI_EVPN;

	/*
	 * vpn's publication in the global table, found by its publisher, goes
	 * also where the VNI table holds no entry under p any more.
	 */
	delete_global_evpn_route(bgp, vpn, p);

	/* the route node within the VNI, if any (there is no RD here) */
	dest = evpn_bd_node_lookup(vpn, p, NULL);
	if (!dest)
		return 0;

	/*
	 * The VNI table keys a MAC/IP path by its IP: the path goes below
	 * whatever MAC it holds, so the global route of that MAC goes too
	 * where the delete names another one.
	 */
	pi = bgp_evpn_published_path(bgp, dest, bgp_evpn_publisher_bd(vpn));
	if (pi && p->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE &&
	    !is_evpn_prefix_ipaddr_none(p) && pi->extra && pi->extra->evpn &&
	    memcmp(evpn_type2_path_info_get_mac(pi), &p->prefix.macip_addr.mac, ETH_ALEN)) {
		build_evpn_type2_prefix(&held_p, vpn->eth_tag, evpn_type2_path_info_get_mac(pi),
					&p->prefix.macip_addr.ip);
		delete_global_evpn_route(bgp, vpn, &held_p);
	}

	/* Delete route entry in the VNI route table. This can just be removed.
	 */
	pi = delete_evpn_route_entry(bgp, afi, safi, dest, bgp_evpn_publisher_bd(vpn));
	if (pi) {
		/* not the best, kept: zebra gave up the best one's row for it */
		bool beside = !bgp_path_is_selected(pi);

		bgp_path_info_mark_for_delete(dest, pi);
		evpn_route_select_install(bgp, vpn, dest, pi);
		if (beside)
			evpn_zebra_reinstall_best_route(bgp, vpn, dest);
	}

	/* dest should still exist due to locking make coverity happy */
	assert(dest);
	bgp_dest_unlock_node(dest);

	/* The MAC/IP may be the gateway IP of a type-5 route */
	bgp_evpn_gateway_ip_reevaluate(vpn, vpn->bgp_vrf, p);

	return 0;
}

void bgp_evpn_update_type2_route_entry(struct bgp *bgp, struct evpn_bd *vpn, struct bgp_dest *dest,
				       struct bgp_path_info *local_pi, const char *caller)
{
	afi_t afi = AFI_L2VPN;
	safi_t safi = SAFI_EVPN;
	struct bgp_path_info *pi;
	struct attr attr;
	struct attr *attr_new;
	uint32_t seq;
	bool add_l3_attrs = false;
	struct bgp_dest *global_dest;
	struct bgp_path_info *global_pi;
	struct prefix_evpn evp;
	int route_change;
	bool old_is_sync = false;
	struct ecommunity *macvrf_soo = NULL;
	uint16_t es_flags;
	uint8_t evpn_flags;
	const struct ethaddr *mac = NULL;

	if (CHECK_FLAG(local_pi->flags, BGP_PATH_REMOVED))
		return;

	/*
	 * VNI table MAC-IP prefixes don't have MAC so make sure it's set from
	 * path info here.
	 */
	if (is_evpn_prefix_ipaddr_none((struct prefix_evpn *)&dest->rn->p)) {
		/* VNI MAC -> Global */
		evpn_type2_prefix_global_copy(
			&evp, (struct prefix_evpn *)&dest->rn->p, NULL /* mac */,
			evpn_type2_path_info_get_ip(local_pi));
	} else {
		/* VNI IP -> Global */
		mac = evpn_type2_path_info_get_mac(local_pi);
		evpn_type2_prefix_global_copy(&evp, (struct prefix_evpn *)&dest->rn->p, mac,
					      NULL /* ip */);
	}

	/*
	 * Build attribute per local route as the MAC mobility and
	 * some other values could differ for different routes. The
	 * attributes will be shared in the hash table.
	 */
	bgp_attr_default_set(&attr, bgp, BGP_ORIGIN_IGP);
	bgp_evpn_vtep_ip_to_attr_nh(&vpn->originator_ip, &attr);
	es_flags = bgp_attr_get_es_flags(local_pi->attr);
	/* the ARP/ND community's flags are zebra's, kept as they are */
	evpn_flags = bgp_attr_get_evpn_flags(local_pi->attr);
	bgp_attr_set_evpn_flags(&attr, evpn_flags);
	bgp_attr_set_esi(&attr, bgp_attr_get_esi(local_pi->attr));
	/*
	 * We are evaluating a change in local/non-local status.
	 * The es_flags need to align with the local ES status
	 */
	if (bgp_evpn_is_esi_local_and_non_bypass(bgp_attr_get_esi(&attr)))
		SET_FLAG(es_flags, ATTR_ES_IS_LOCAL);
	else
		UNSET_FLAG(es_flags, ATTR_ES_IS_LOCAL);
	bgp_attr_set_es_flags(&attr, es_flags);

	bgp_evpn_get_rmac_nexthop(vpn, &evp, &attr, local_pi->extra->evpn->af_flags);
	vni2label(vpn->vni, &(attr.label));
	/* Add L3 VNI RTs and RMAC for non IPv6 link-local if
	 * using L3 VNI for type-2 routes also.
	 */
	add_l3_attrs = bgp_evpn_route_add_l3_attrs_ok(vpn, &evp,
						      CHECK_FLAG(bgp_attr_get_es_flags(&attr),
								 ATTR_ES_IS_LOCAL)
							      ? bgp_attr_get_esi(&attr)
							      : NULL);

	if (bgp->evpn_info)
		macvrf_soo = bgp->evpn_info->soo;

	/* Set up extended community. */
	build_evpn_route_extcomm(vpn, &attr, add_l3_attrs, macvrf_soo);
	seq = bgp_attr_get_mm_seqnum(local_pi->attr);

	if (bgp_debug_zebra(NULL)) {
		char buf3[ESI_STR_LEN];

		zlog_debug("VRF %s vni %u evp %pFX RMAC %pEA nexthop %pI4 esi %s esf 0x%x from %s",
			   vpn->bgp_vrf ? vrf_id_to_name(vpn->bgp_vrf->vrf_id) : " ", vpn->vni,
			   &evp, bgp_attr_get_rmac(&attr), &attr.mp_nexthop_global_in,
			   esi_to_str(bgp_attr_get_esi(&attr), buf3, sizeof(buf3)),
			   bgp_attr_get_es_flags(&attr), caller);
	}

	/*
	 * Update the route entry. An address's sync info comes from the ES
	 * peer's route of the local path's own MAC, the route whose VTEP
	 * evpn_zebra_install() names: a peer's route that binds the address
	 * to another MAC is no sync route of this binding. No MAC for a MAC's
	 * entry, whose peer routes all have it.
	 */
	route_change = update_evpn_route_entry(bgp, vpn, afi, safi, dest, &attr, mac,
					       NULL /* ip */, 0, &pi, 0, seq,
					       true /* setup_sync */, &old_is_sync);

	assert(pi);
	attr_new = pi->attr;
	/* lock ri to prevent freeing in evpn_route_select_install */
	bgp_path_info_lock(pi);

	/* Perform route selection. Normally, the local route in the
	 * VNI is expected to win and be the best route. However,
	 * under peculiar situations (e.g., tunnel (next hop) IP change
	 * that causes best selection to be based on next hop), a
	 * remote route could win. If the local route is the best,
	 * ensure it is updated in the global EVPN route table and
	 * advertised to peers; otherwise, ensure it is evicted and
	 * (re)install the remote route into zebra.
	 */
	evpn_route_select_install(bgp, vpn, dest, pi);

	if (!evpn_local_path_judge(bgp, vpn, &dest, pi))
		route_change = 0;
	else if (bgp_path_is_selected(pi)) {
		bool new_is_sync;

		/* If the local path already existed and is still the
		 * best path we need to also check if it transitioned
		 * from being a sync path to a non-sync path. If it
		 * it did we need to notify zebra that the sync-path
		 * has been removed.
		 */
		new_is_sync = bgp_evpn_attr_is_sync(pi->attr);
		if (!new_is_sync && old_is_sync) {
			if (CHECK_FLAG(bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS))
				(void)evpn_zebra_uninstall(bgp, vpn, &evp, pi, true);
			else
				bgp_zebra_route_install(dest, pi, bgp, false, vpn, true);
		}
	}

	/* unlock pi */
	bgp_path_info_unlock(pi);

	/* in the global table under the VNI's RD, while it has one */
	if (route_change && evpn_bd_held_rd(vpn)) {
		/* Update route in global routing table. */
		global_dest = bgp_evpn_global_node_get(bgp->rib[afi][safi], afi, safi, &evp,
						       evpn_bd_held_rd(vpn), NULL);
		assert(global_dest);
		update_evpn_route_entry(bgp, vpn, afi, safi, global_dest, attr_new, NULL /* mac */,
					NULL /* ip */, 0, &global_pi, 0,
					bgp_attr_get_mm_seqnum(attr_new), false /* setup_sync */,
					NULL /* old_is_sync */);

		/* Schedule for processing and unlock node. */
		bgp_process(bgp, global_dest, global_pi, afi, safi);
		bgp_dest_unlock_node(global_dest);
	}

	/* Unintern temporary. */
	aspath_unintern(&attr.aspath);
	bgp_attr_extra_discard(&attr);
}

static void update_type2_route(struct bgp *bgp, struct evpn_bd *vpn, struct bgp_dest *dest)
{
	struct bgp_path_info *tmp_pi;

	const struct prefix_evpn *evp =
		(const struct prefix_evpn *)bgp_dest_get_prefix(dest);

	if (evp->prefix.route_type != BGP_EVPN_MAC_IP_ROUTE)
		return;

	/* Identify local route. */
	tmp_pi = bgp_evpn_route_get_local_path(bgp, dest, 0);
	if (!tmp_pi)
		return;

	bgp_evpn_update_type2_route_entry(bgp, vpn, dest, tmp_pi, __func__);
}

/*
 * Update all type-2 (MACIP) local routes for this VNI - these should also
 * be scheduled for advertise to peers.
 */
static void update_all_type2_routes(struct bgp *bgp, struct evpn_bd *vpn)
{
	struct bgp_dest *dest;

	/* Walk this VNI's route MAC & IP table and update local type-2
	 * routes. For any routes updated, update corresponding entry in the
	 * global table too.
	 */
	for (dest = bgp_table_top(vpn->mac_table); dest;
	     dest = bgp_route_next(dest))
		update_type2_route(bgp, vpn, dest);

	for (dest = bgp_table_top(vpn->ip_table); dest;
	     dest = bgp_route_next(dest))
		update_type2_route(bgp, vpn, dest);
}

/*
 * Delete all type-2 (MACIP) local routes for this VNI - only from the
 * global routing table. These are also scheduled for withdraw from peers.
 */
static void delete_global_type2_routes(struct bgp *bgp, struct evpn_bd *vpn)
{
	afi_t afi;
	safi_t safi;
	struct bgp_dest *dest;
	struct bgp_table *table;
	struct bgp_path_info *pi;

	afi = AFI_L2VPN;
	safi = SAFI_EVPN;

	table = bgp_rd_table_lookup(bgp->rib[afi][safi], &vpn->evi->prd);
	if (table) {
		for (dest = bgp_table_top(table); dest;
		     dest = bgp_route_next(dest)) {
			const struct prefix_evpn *evp =
				(const struct prefix_evpn *)bgp_dest_get_prefix(
					dest);

			if (evp->prefix.route_type != BGP_EVPN_MAC_IP_ROUTE)
				continue;

			pi = delete_evpn_route_entry(bgp, afi, safi, dest,
						     bgp_evpn_publisher_bd(vpn));
			if (pi)
				bgp_process(bgp, dest, pi, afi, safi);
		}
	}
}

static struct bgp_dest *delete_vni_type2_route(struct bgp *bgp, struct evpn_bd *vpn,
					       struct bgp_dest *dest)
{
	struct bgp_path_info *pi;
	afi_t afi = AFI_L2VPN;
	safi_t safi = SAFI_EVPN;

	const struct prefix_evpn *evp =
		(const struct prefix_evpn *)bgp_dest_get_prefix(dest);

	if (evp->prefix.route_type != BGP_EVPN_MAC_IP_ROUTE)
		return dest;

	pi = delete_evpn_route_entry(bgp, afi, safi, dest, bgp_evpn_publisher_bd(vpn));

	/* Route entry in local table gets deleted immediately. */
	if (pi)
		dest = bgp_path_info_reap(dest, pi);

	return dest;
}

static void delete_vni_type2_routes(struct bgp *bgp, struct evpn_bd *vpn)
{
	struct bgp_dest *dest;
	const struct prefix_evpn *evp;

	/* Next, walk this VNI's MAC & IP route table and delete local type-2
	 * routes.
	 */
	for (dest = bgp_table_top(vpn->mac_table); dest;
	     dest = bgp_route_next(dest)) {
		dest = delete_vni_type2_route(bgp, vpn, dest);
		assert(dest);
	}

	for (dest = bgp_table_top(vpn->ip_table); dest;
	     dest = bgp_route_next(dest)) {
		dest = delete_vni_type2_route(bgp, vpn, dest);
		assert(dest);
		evp = (const struct prefix_evpn *)bgp_dest_get_prefix(dest);
		bgp_evpn_gateway_ip_reevaluate(vpn, vpn->bgp_vrf, evp);
	}
}

/*
 * Delete all type-2 (MACIP) local routes for this VNI - from the global
 * table as well as the per-VNI route table.
 */
static void delete_all_type2_routes(struct bgp *bgp, struct evpn_bd *vpn)
{
	/* First, walk the global route table for this VNI's type-2 local
	 * routes.
	 * EVPN routes are a 2-level table, first get the RD table.
	 */
	delete_global_type2_routes(bgp, vpn);
	delete_vni_type2_routes(bgp, vpn);
}

/*
 * Delete all routes in the per-VNI route table.
 */
static void delete_all_vni_routes(struct bgp *bgp, struct evpn_bd *vpn)
{
	struct bgp_dest *dest;
	struct bgp_path_info *pi, *nextpi;

	/* Walk this VNI's MAC & IP route table and delete all routes. */
	for (dest = bgp_table_top(vpn->mac_table); dest;
	     dest = bgp_route_next(dest)) {
		for (pi = bgp_dest_get_bgp_path_info(dest);
		     (pi != NULL) && (nextpi = pi->next, 1); pi = nextpi) {
			bgp_path_info_mark_for_delete(dest, pi);
			dest = bgp_path_info_reap(dest, pi);

			assert(dest);
		}
	}

	for (dest = bgp_table_top(vpn->ip_table); dest;
	     dest = bgp_route_next(dest)) {
		for (pi = bgp_dest_get_bgp_path_info(dest);
		     (pi != NULL) && (nextpi = pi->next, 1); pi = nextpi) {
			bgp_evpn_remote_ip_hash_del(vpn, pi);
			bgp_path_info_mark_for_delete(dest, pi);
			dest = bgp_path_info_reap(dest, pi);

			assert(dest);
		}
	}
}

/* BUM traffic flood mode per-l2-vni */
static int bgp_evpn_vni_flood_mode_get(struct bgp *bgp, struct evpn_bd *vpn)
{
	if (bgp_debug_zebra(NULL))
		zlog_debug("VRF %s vni %u flood mode %d (global flood mode %d)",
			   vpn->bgp_vrf ? vrf_id_to_name(vpn->bgp_vrf->vrf_id) : "UNKNOWN",
			   vpn->vni, vpn->vxlan_flood_ctrl, bgp->vxlan_flood_ctrl);

	/* If per-VNI flood mode is set and differs from global mode,
	 * use per-VNI mode.
	 */
	if (vpn->vxlan_flood_ctrl != VXLAN_FLOOD_INHERIT_GLOBAL &&
	    vpn->vxlan_flood_ctrl != bgp->vxlan_flood_ctrl)
		return vpn->vxlan_flood_ctrl;

	/* if flooding has been globally disabled per-vni mode is
	 * not relevant
	 */
	if (bgp->vxlan_flood_ctrl == VXLAN_FLOOD_DISABLED)
		return VXLAN_FLOOD_DISABLED;

	/* if mcast group ip has been specified we use a PIM-SM MDT */
	if (vpn->mcast_grp.s_addr != INADDR_ANY)
		return VXLAN_FLOOD_PIM_SM;

	/* default is ingress replication */
	return VXLAN_FLOOD_HEAD_END_REPL;
}

/*
 * Update (and advertise) local routes for a VNI. Invoked upon the VNI
 * export RT getting modified or change to tunnel IP. Note that these
 * situations need the route in the per-VNI table as well as the global
 * table to be updated (as attributes change).
 *
 * A VNI that is not live originates nothing: its local routes went with
 * the VNI (delete_routes_for_vni()), and an IMET or EAD-EVI route would
 * draw traffic of a VNI this PE does not serve. The IMET route comes back
 * when the VNI goes live, an EAD-EVI route with zebra's add of the ES-EVI.
 */
int update_routes_for_vni(struct bgp *bgp, struct evpn_bd *vpn)
{
	int ret;
	struct prefix_evpn p;

	if (!evpn_bd_is_live(vpn))
		return 0;

	/* held, the release regenerates them (bgp_evpn_hold.h) */
	if (bgp_evpn_hold_note(bgp, vpn, BGP_EVPN_HOLD_VNI_UPDATE))
		return 0;

	update_type1_routes_for_evi(bgp, vpn);

	/* Update and advertise the type-3 route (only one) followed by the
	 * locally learnt type-2 routes (MACIP) - for this VNI.
	 *
	 * RT-3 only if doing head-end replication
	 */
	if (bgp_evpn_vni_flood_mode_get(bgp, vpn)
				== VXLAN_FLOOD_HEAD_END_REPL) {
		build_evpn_type3_prefix(&p, vpn->eth_tag, &vpn->originator_ip);
		ret = update_evpn_route(bgp, vpn, &p, 0, 0, 0, NULL);
		if (ret)
			return ret;
	}

	update_all_type2_routes(bgp, vpn);
	return 0;
}

/* Update Type-2/3 Routes for L2VNI.
 * Called by hash_iterate()
 */
static void update_routes_for_vni_hash(struct hash_bucket *bucket,
				       struct bgp *bgp)
{
	struct evpn_bd *vpn;

	if (!bucket)
		return;

	vpn = (struct evpn_bd *)bucket->data;
	update_routes_for_vni(bgp, vpn);
}

/*
 * Delete (and withdraw) local routes for specified VNI from the global
 * table and per-VNI table. After this, remove all other routes from
 * the per-VNI table. Invoked upon the VNI being deleted or EVPN
 * (advertise-all-vni) being disabled.
 */
static int delete_routes_for_vni(struct bgp *bgp, struct evpn_bd *vpn)
{
	int ret;
	struct prefix_evpn p;

	/* Delete and withdraw locally learnt type-2 routes (MACIP)
	 * followed by type-3 routes (only one) - for this VNI.
	 */
	delete_all_type2_routes(bgp, vpn);

	/*
	 * The EAD-EVI routes of the VNI's ES-EVIs, from the global table: the
	 * per-VNI table drops its copies below, and an ES-EVI that goes after
	 * the VNI (zebra deletes them after EVPN went off) finds no route left
	 * to withdraw.
	 */
	delete_global_ead_evi_routes(bgp, vpn);

	build_evpn_type3_prefix(&p, vpn->eth_tag, &vpn->originator_ip);

	/*
	 * To handle the following scenario:
	 *  - Say, the new zebra announce fifo list has few vni Evpn prefixes yet
	 *    to be sent to zebra.
	 *  - At this point if we have triggers like "no advertise-all-vni" or
	 *    "networking restart", where a vni is going down.
	 *
	 * Perform the below
	 *    1) send withdraw routes to zebra immediately in case it is installed.
	 *    2) before we blow up the vni table, we need to walk the list and
	 *       pop all the dest that wait with this vni.
	 */
	SET_FLAG(bgp->flags, BGP_FLAG_VNI_DOWN);
	ret = delete_evpn_route(bgp, vpn, &p);
	UNSET_FLAG(bgp->flags, BGP_FLAG_VNI_DOWN);
	if (ret)
		return ret;

	/* Delete all routes from the per-VNI table. */
	delete_all_vni_routes(bgp, vpn);
	return 0;
}

/*
 * There is a flood mcast IP address change. Update the mcast-grp and
 * remove the type-3 route if any. A new type-3 route will be generated
 * post tunnel_ip update if the new flood mode is head-end-replication.
 */
static int bgp_evpn_mcast_grp_change(struct bgp *bgp, struct evpn_bd *vpn, struct in_addr mcast_grp)
{
	struct prefix_evpn p;

	vpn->mcast_grp = mcast_grp;

	if (evpn_bd_is_live(vpn)) {
		build_evpn_type3_prefix(&p, vpn->eth_tag, &vpn->originator_ip);
		delete_evpn_route(bgp, vpn, &p);
	}

	return 0;
}

/*
 * The tunnel endpoint IP address (VTEP-IP) of a VNI, as zebra's add gives
 * it. A VNI holds one reference of its VTEP-IP in the tip_hash of the EVPN
 * instance exactly while it is live: an L2VNI from its add going live to
 * its delete (bgp_evpn_local_vni_add(), bgp_evpn_local_vni_del()), an
 * L3VNI while its VRF has it (bgp_vrf->l3vni set; its delete releases the
 * reference and forgets the address). So:
 *   - a VNI that is not live only records the address; an L3VNI going
 *     live (bgp_vrf->l3vni still 0) takes its reference here;
 *   - a live VNI whose address changes moves its reference, and an L2VNI
 *     withdraws its type-3 route, whose key holds the address.
 * Note: Route re-advertisement happens elsewhere after other processing
 * other changes.
 */
static void handle_tunnel_ip_change(struct bgp *bgp_vrf, struct bgp *bgp_evpn, struct evpn_bd *vpn,
				    struct ipaddr *originator_ip)
{
	struct prefix_evpn p;
	struct ipaddr old_vtep_ip;

	if (bgp_vrf && !bgp_vrf->l3vni) {
		bgp_vrf->originator_ip = *originator_ip;
		if (bgp_tip_add(bgp_evpn, originator_ip))
			bgp_filter_evpn_routes_upon_martian_change(bgp_evpn, BGP_MARTIAN_TUN_IP);
		return;
	}

	if (bgp_vrf) /* L3VNI */
		old_vtep_ip = bgp_vrf->originator_ip;
	else /* L2VNI */
		old_vtep_ip = vpn->originator_ip;

	/* TIP didn't change, nothing to do */
	if (ipaddr_is_same(&old_vtep_ip, originator_ip))
		return;

	/* an L2VNI that is not live holds no reference */
	if (!bgp_vrf && !evpn_bd_is_live(vpn)) {
		vpn->originator_ip = *originator_ip;
		return;
	}

	/* Update the tunnel-ip hash */
	bgp_tip_del(bgp_evpn, &old_vtep_ip);
	if (bgp_tip_add(bgp_evpn, originator_ip))
		/* The originator_ip was not already present in the
		 * bgp martian next-hop table as a tunnel-ip, so we
		 * need to go back and filter routes matching the new
		 * martian next-hop.
		 */
		bgp_filter_evpn_routes_upon_martian_change(bgp_evpn,
							   BGP_MARTIAN_TUN_IP);

	if (!bgp_vrf) {
		/* Need to withdraw type-3 route as the originator IP is part
		 * of the key.
		 */
		build_evpn_type3_prefix(&p, vpn->eth_tag, &vpn->originator_ip);
		delete_evpn_route(bgp_evpn, vpn, &p);

		vpn->originator_ip = *originator_ip;
	} else
		bgp_vrf->originator_ip = *originator_ip;

	return;
}

/*
 * The labels of an EVPN route are not part of its attribute, and an UPDATE
 * can change them alone. A path that copies the route into another table (a
 * VRF, a bridge domain, the VPN table) holds a reference of its own on them.
 * An update of such a path is only "no change" if attribute and labels are
 * the same, and it sets both.
 */
static const struct bgp_labels *evpn_route_labels(const struct bgp_path_info *route)
{
	return BGP_PATH_INFO_NUM_LABELS(route) ? route->extra->labels : NULL;
}

static bool evpn_copy_labels_same(const struct bgp_path_info *copy,
				  const struct bgp_path_info *route)
{
	const struct bgp_labels *labels = evpn_route_labels(route);

	return bgp_path_info_labels_same(copy, labels ? labels->label : NULL,
					 labels ? labels->num_labels : 0);
}

static void evpn_copy_labels_set(struct bgp_dest *dest, struct bgp_path_info *copy,
				 const struct bgp_path_info *route)
{
	bgp_path_labels_set(dest, copy, evpn_route_labels(route));
}

/* attr_new is interned, and the reference becomes the new path's */
static struct bgp_path_info *bgp_create_evpn_bgp_path_info(struct bgp_path_info *parent_pi,
							   struct bgp_dest *dest,
							   struct attr *attr_new)
{
	struct bgp_path_info *pi;

	/* Create new route with its attribute. */
	pi = info_make(parent_pi->type, BGP_ROUTE_IMPORTED, 0, parent_pi->peer,
		       attr_new, dest);
	bgp_path_info_flags_init(pi, BGP_PATH_VALID);
	bgp_path_info_extra_get(pi);
	if (!pi->extra->vrfleak)
		pi->extra->vrfleak =
			XCALLOC(MTYPE_BGP_ROUTE_EXTRA_VRFLEAK,
				sizeof(struct bgp_path_info_extra_vrfleak));
	/* the reference holds the parent's table and instance */
	bgp_path_info_leak_parent_set(pi, parent_pi, BGP_COPY_EVPN_IMPORT, 0);
	if (parent_pi->extra)
		pi->extra->igpmetric = parent_pi->extra->igpmetric;

	if (BGP_PATH_INFO_NUM_LABELS(parent_pi))
		pi->extra->labels = bgp_labels_intern(parent_pi->extra->labels);

	bgp_path_info_extra_propagate(pi, parent_pi);

	bgp_path_info_add(dest, pi);

	return pi;
}

/*
 * According to draft-ietf-bess-evpn-ipvpn-interworking-13, strip the following
 * extended communities for VRF routes imported from EVPN.
 *
 *   a. BGP Encapsulation extended communities.
 *   b. Route Target extended communities.
 *   c. All the extended communities of type EVPN.
 */
static bool bgp_evpn_filter_ecommunity(uint8_t *val, uint8_t size, void *arg)
{
	switch (val[0]) {
	case ECOMMUNITY_ENCODE_AS:
	case ECOMMUNITY_ENCODE_IP:
	case ECOMMUNITY_ENCODE_AS4:
		if (val[1] == ECOMMUNITY_ROUTE_TARGET)
			return false;
		break;
	case ECOMMUNITY_ENCODE_OPAQUE:
		if (val[1] == ECOMMUNITY_OPAQUE_SUBTYPE_ENCAP)
			return false;
		break;
	case ECOMMUNITY_ENCODE_EVPN:
		return false;
	}
	return true;
}

static bool bgp_evpn_filter_vpn_ecommunity(uint8_t *val, uint8_t size, void *arg)
{
	switch (val[0]) {
	case ECOMMUNITY_ENCODE_OPAQUE:
	case ECOMMUNITY_ENCODE_OPAQUE_NON_TRANS:
		if (val[1] == ECOMMUNITY_OPAQUE_SUBTYPE_ENCAP)
			return false;
		break;
	case ECOMMUNITY_ENCODE_EVPN:
		return false;
	}
	return true;
}

/* The router MAC of the route is one of this node (EVPN_VRF_IMPORT_OWN_MAC). */
static void evpn_vrf_import_own_mac_log(const struct bgp *bgp_vrf, const struct prefix_evpn *evp,
					struct bgp_path_info *pi)
{
	char prefix_str[PREFIX2STR_BUFFER] = { 0 };
	char attr_str[BUFSIZ] = { 0 };
	struct prefix tmp;

	/* Only do expensive string formatting if debug or trace is enabled. */
	if (!bgp_debug_update(pi->peer, NULL, NULL, 1) &&
	    !frrtrace_enabled(frr_bgp, upd_prefix_denied_due_to_self_mac))
		return;

	bgp_dump_attr(pi->attr, attr_str, sizeof(attr_str));

	if (bgp_debug_update(pi->peer, NULL, NULL, 1))
		zlog_debug("%s: bgp %u prefix %pFX with attr %s - DENIED due to self mac",
			   __func__, bgp_vrf->vrf_id, evp, attr_str);

	tmp.family = evp->family;
	tmp.prefixlen = evp->prefixlen;
	tmp.u.prefix_evpn = evp->prefix;
	prefix2str(&tmp, prefix_str, sizeof(prefix_str));
	frrtrace(3, frr_bgp, upd_prefix_denied_due_to_self_mac, bgp_vrf->vrf_id, prefix_str,
		 attr_str);
}

static bool evpn_route_of_macvrf_soo(struct bgp_path_info *pi, const struct prefix_evpn *evp,
				     struct ecommunity *soo);
static bool bgp_evpn_type5_route_is_vpn(const struct prefix_evpn *evp,
					const struct bgp_path_info *pi);

static enum evpn_vrf_import_overlay evpn_vrf_import_overlay(const struct attr *attr)
{
	const struct bgp_route_evpn *bre = bgp_attr_get_evpn_overlay(attr);

	if (!bre)
		return EVPN_VRF_IMPORT_OVERLAY_NONE;
	if (bre->type == OVERLAY_INDEX_GATEWAY_IP)
		return ipaddr_is_zero(&bre->gw_ip) ? EVPN_VRF_IMPORT_OVERLAY_GATEWAY_ZERO
						   : EVPN_VRF_IMPORT_OVERLAY_GATEWAY;
	if (bgp_evpn_is_esi_valid(&bre->eth_s_id))
		return EVPN_VRF_IMPORT_OVERLAY_ESI;
	return EVPN_VRF_IMPORT_OVERLAY_NONE;
}

/*
 * The one reader of a route and an IP-VRF for the import. The router MAC is
 * that of the communities the inbound policy left. The attribute keeps the
 * one it was parsed with, which a policy can have taken away.
 */
static void evpn_vrf_import_facts_get(const struct bgp *bgp_vrf, const struct prefix_evpn *evp,
				      struct bgp_path_info *pi, struct evpn_vrf_import_facts *facts)
{
	const struct bgp *bgp_evpn = bgp_get_evpn();
	uint8_t label;

	memset(facts, 0, sizeof(*facts));
	facts->macip = evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE;
	facts->strips = bgp_vrf->evpn_info->rt2_strip_symmetric;
	facts->own_site = bgp_evpn && bgp_evpn->evpn_info &&
			  evpn_route_of_macvrf_soo(pi, evp, bgp_evpn->evpn_info->soo);
	facts->local_segment = bgp_evpn_attr_is_local_es(pi->attr);
	facts->vpn_route = bgp_evpn_type5_route_is_vpn(evp, pi);
	if (bgp_attr_rmac(pi->attr, &facts->rmac))
		facts->own_rmac = !memcmp(&bgp_vrf->rmac, &facts->rmac, ETH_ALEN) ||
				  bgp_mac_exist(&facts->rmac);
	bgp_attr_evpn_encaps(pi->attr, &facts->encap_named, &facts->encap_vxlan);
	label = facts->macip ? 1 : 0;
	if (BGP_PATH_INFO_NUM_LABELS(pi) > label)
		facts->vni = label2vni(&pi->extra->labels->label[label]);
	facts->overlay = evpn_vrf_import_overlay(pi->attr);
}

/* The copy of the path parent_pi among the paths of dest, live or marked for removal. */
static struct bgp_path_info *evpn_vrf_copy_find(struct bgp_dest *dest,
						const struct bgp_path_info *parent_pi,
						enum evpn_vrf_copy_state *state)
{
	struct bgp_path_info *pi;

	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (pi->extra && pi->extra->vrfleak && pi->extra->vrfleak->parent == parent_pi)
			break;

	if (!pi)
		*state = EVPN_VRF_COPY_ABSENT;
	else if (CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
		*state = EVPN_VRF_COPY_REMOVED;
	else
		*state = EVPN_VRF_COPY_LIVE;
	return pi;
}

/*
 * Make the copy of a route in the VRF routing table what the route may be there
 * now, and invoke route selection if that changes it. Every import comes
 * through here, for a route that is received, valid and matches the import
 * route targets of the VRF: no event asks for a reason of its own. The received
 * path keeps its attributes and labels, and a bridge domain's copy does not
 * depend on this.
 */
static void install_evpn_route_entry_in_vrf(struct bgp *bgp_vrf, const struct prefix_evpn *evp,
					    struct bgp_path_info *parent_pi)
{
	struct bgp_dest *dest;
	struct bgp_path_info *pi;
	struct attr attr;
	struct attr *attr_new;
	struct prefix p;
	struct prefix *pp = &p;
	afi_t afi = 0;
	safi_t safi = 0;
	bool new_pi = false;
	bool use_l3nhg = false;
	bool is_l3nhg_active = false;
	char buf1[INET6_ADDRSTRLEN];
	struct bgp_route_evpn *bre;
	struct ecommunity *ecom;
	uint16_t es_flags;
	struct evpn_vrf_import_facts facts;
	enum evpn_vrf_import_answer answer;
	enum evpn_vrf_copy_action action;
	enum evpn_vrf_copy_state state;
	bool gateway_ip, same;
	struct ethaddr rmac;

	evpn_vrf_import_facts_get(bgp_vrf, evp, parent_pi, &facts);
	answer = evpn_vrf_import_judge(&facts, &rmac);
	if (answer == EVPN_VRF_IMPORT_OWN_MAC)
		evpn_vrf_import_own_mac_log(bgp_vrf, evp, parent_pi);
	if (answer != EVPN_VRF_IMPORT) {
		uninstall_evpn_route_entry_in_vrf(bgp_vrf, evp, parent_pi);
		return;
	}

	/* An import needs the VRF. Without its id a copy of before goes too. */
	if (bgp_vrf->vrf_id == VRF_UNKNOWN) {
		flog_err(EC_BGP_EVPN_FAIL, "Failed to install EVPN %pFX route in VRF %s: no VRF id",
			 evp, bgp_vrf->name_pretty);
		uninstall_evpn_route_entry_in_vrf(bgp_vrf, evp, parent_pi);
		return;
	}

	memset(pp, 0, sizeof(struct prefix));
	ip_prefix_from_evpn_prefix(evp, pp);

	if (bgp_debug_zebra(NULL))
		zlog_debug(
			"vrf %s: import evpn prefix %pFX parent %p flags 0x%x",
			vrf_id_to_name(bgp_vrf->vrf_id), evp, parent_pi,
			parent_pi->flags);

	/* Create (or fetch) route within the VRF. */
	/* NOTE: There is no RD here. */
	if (is_evpn_prefix_ipaddr_v4(evp)) {
		afi = AFI_IP;
		safi = SAFI_UNICAST;
		dest = bgp_node_get(bgp_vrf->rib[afi][safi], pp);
	} else if (is_evpn_prefix_ipaddr_v6(evp)) {
		afi = AFI_IP6;
		safi = SAFI_UNICAST;
		dest = bgp_node_get(bgp_vrf->rib[afi][safi], pp);
	} else
		return;

	/* EVPN routes may carry either an IPv4 or IPv6 next hop corresponding
	 * to the remote VTEP. When importing into a VRF, IPv6 host/prefix routes
	 * use an IPv6 MP nexthop. For IPv4 routes, set the legacy NEXT_HOP
	 * attribute only when the imported nexthop is IPv4; IPv6 nexthops are
	 * preserved as MP nexthops.
	 */
	bgp_attr_dup_into(&attr, parent_pi->attr);
	bre = bgp_attr_get_evpn_overlay(&attr);
	gateway_ip = facts.overlay == EVPN_VRF_IMPORT_OVERLAY_GATEWAY;
	if (gateway_ip) {
		/*
		 * If gateway IP overlay index is specified in the NLRI of
		 * EVPN RT-5, this gateway IP should be used as the nexthop
		 * for the prefix in the VRF
		 */
		if (bgp_debug_zebra(NULL)) {
			zlog_debug("Install gateway IP %s as nexthop for prefix %pFX in vrf %s",
				   inet_ntop(pp->family, &bre->gw_ip, buf1,
					     sizeof(buf1)),
				   pp, vrf_id_to_name(bgp_vrf->vrf_id));
		}

		if (afi == AFI_IP6) {
			memcpy(&attr.mp_nexthop_global, &bre->gw_ip.ipaddr_v6,
			       sizeof(struct in6_addr));
			attr.mp_nexthop_len = IPV6_MAX_BYTELEN;
		} else {
			attr.nexthop = bre->gw_ip.ipaddr_v4;
			bgp_attr_set(&attr, BGP_ATTR_NEXT_HOP);
		}
	} else {
		if (afi == AFI_IP) {
			if (!BGP_ATTR_MP_NEXTHOP_LEN_IP6(&attr)) {
				attr.nexthop = attr.mp_nexthop_global_in;
				bgp_attr_set(&attr, BGP_ATTR_NEXT_HOP);
			}
		} else if (afi == AFI_IP6) {
			evpn_convert_nexthop_to_ipv6(&attr);
		}
	}

	es_flags = bgp_attr_get_es_flags(&attr);

	/* only a host is on a segment, and the zero ESI is none */
	if (facts.macip && bgp_evpn_is_esi_valid(bgp_attr_get_esi(parent_pi->attr)))
		bgp_evpn_es_vrf_use_nhg(bgp_vrf, bgp_attr_get_esi(parent_pi->attr),
					afi == AFI_IP6 || BGP_ATTR_MP_NEXTHOP_LEN_IP6(&attr),
					&use_l3nhg, &is_l3nhg_active, NULL);
	if (use_l3nhg)
		SET_FLAG(es_flags, ATTR_ES_L3_NHG_USE);
	if (is_l3nhg_active)
		SET_FLAG(es_flags, ATTR_ES_L3_NHG_ACTIVE);
	bgp_attr_set_es_flags(&attr, es_flags);

	ecom = ecommunity_filter(bgp_attr_get_ecommunity(&attr), bgp_evpn_filter_ecommunity, NULL);
	bgp_attr_set_ecommunity(&attr, ecom);

	/* zebra's next hop, the VTEP's router MAC and a leak of the copy read it there */
	bgp_attr_set_rmac(&attr, &rmac);

	/*
	 * Interned before it is compared: the filter builds a new list of
	 * communities, which is the same as the one in place by content only.
	 */
	attr_new = bgp_attr_intern(&attr);

	pi = evpn_vrf_copy_find(dest, parent_pi, &state);
	same = state == EVPN_VRF_COPY_LIVE && pi->attr == attr_new &&
	       evpn_copy_labels_same(pi, parent_pi) && bgp_path_info_extra_same(pi, parent_pi);
	action = evpn_vrf_copy_action(state, true, same);

	if (action == EVPN_VRF_COPY_NOTHING) {
		bgp_attr_unintern(&attr_new);
		bgp_dest_unlock_node(dest);
		return;
	}

	if (action == EVPN_VRF_COPY_MAKE) {
		pi = bgp_create_evpn_bgp_path_info(parent_pi, dest, attr_new);
		new_pi = true;
	} else {
		/* the deferral of graceful restart is decided before a change queues dest */
		bgp_dest_set_defer_flag(dest, false);

		if (action == EVPN_VRF_COPY_RESTORE)
			bgp_path_info_restore(dest, pi);

		/* Mark if nexthop has changed. */
		if (afi == AFI_IP) {
			bool old_v6nh = BGP_ATTR_MP_NEXTHOP_LEN_IP6(pi->attr);
			bool new_v6nh = BGP_ATTR_MP_NEXTHOP_LEN_IP6(attr_new);

			if (old_v6nh != new_v6nh ||
			    (old_v6nh && !IPV6_ADDR_SAME(&pi->attr->mp_nexthop_global,
							 &attr_new->mp_nexthop_global)) ||
			    (!old_v6nh && !IPV4_ADDR_SAME(&pi->attr->nexthop, &attr_new->nexthop)))
				bgp_path_info_set_flag(pi->net, pi, BGP_PATH_IGP_CHANGED);
		} else if (afi == AFI_IP6 && !IPV6_ADDR_SAME(&pi->attr->mp_nexthop_global,
							     &attr_new->mp_nexthop_global))
			bgp_path_info_set_flag(pi->net, pi, BGP_PATH_IGP_CHANGED);

		bgp_path_attr_set(dest, pi, attr_new, BGP_PATH_ATTR_SET_ROUTE);
		evpn_copy_labels_set(dest, pi, parent_pi);
		bgp_path_info_extra_propagate(pi, parent_pi);
	}

	/*
	 * An RT-5 can carry an overlay index (RFC 9136, Table 1). With a GW IP
	 * overlay index it works like a static route "prefix X via GW IP Y".
	 * The BGP next hop is meaningless, and the originator need not be in
	 * the path to X. Traffic for X must be sent to Y, so Y MUST resolve,
	 * and the path is only valid while it does.
	 *
	 * Y is resolved by nexthop tracking in this VRF, and only with
	 * resolve-gateway-ip enabled. In addition, Y must be a host known
	 * from a MAC/IP route (RT-2), either in the EVI of the L2VNI SVI that
	 * Y resolves over, or in any EVI of this VRF if Y resolves over the
	 * L3VNI SVI (symmetric IRB host route). See
	 * bgp_evpn_is_gateway_ip_resolved().
	 */
	if (gateway_ip) {
		/* the note of a route without GW IP, see below */
		bgp_path_info_note_unset(pi, BGP_PATH_ANNC_NH_SELF);
		if (bgp_find_or_add_nexthop(bgp_vrf, bgp_vrf, afi, safi, pi, NULL, 0, NULL, NULL))
			bgp_path_info_set_flag(dest, pi, BGP_PATH_VALID);
		else {
			if (BGP_DEBUG(nht, NHT)) {
				inet_ntop(pp->family, &bre->gw_ip, buf1,
					  sizeof(buf1));
				zlog_debug("%s: gateway IP NH unresolved",
					   buf1);
			}
			bgp_path_info_unset_flag(dest, pi, BGP_PATH_VALID);
		}
	} else {
		/*
		 * A route without GW IP. It is an RT-2 MAC+IP host route, or an
		 * RT-5 for the Interface-less IP-VRF-to-IP-VRF Model (RFC 9136,
		 * 4.4.1) with no ESI, no GW IP, and with the Router's MAC
		 * extended community and the label (L3VNI) set. Note that the
		 * Router's MAC is an overlay index type in Table 1 too. For this
		 * RT-5 case Table 1 gives the overlay index as "MAC or None",
		 * depending on local policy:
		 * - MAC: resolve the Router's MAC recursively via an RT-2 that
		 *   advertises it, and forward to the VTEP of that RT-2. RFC
		 *   9136 uses it in the example of 4.4.3 (Interface-ful
		 *   IP-VRF-to-IP-VRF with Unnumbered SBD IRB).
		 * - None: no recursive resolution. Forward to the BGP next hop,
		 *   the VTEP, with the label. The Router's MAC is only used as
		 *   inner destination MAC.
		 * FRR always uses None. "None" without any Router's MAC is the
		 * IP NVO tunnel case only. VXLAN is an Ethernet NVO tunnel, so
		 * the Router's MAC must be present. An ESI overlay index is not
		 * resolved here either.
		 *
		 * The VRF path is only imported while its parent EVPN path is
		 * valid, and the parent tracks the VTEP in the underlay. So the
		 * VRF path needs no nexthop tracking of its own and is valid,
		 * as bgp_create_evpn_bgp_path_info() makes a new one. Only the
		 * GW IP branch above links a VRF path to nexthop tracking, and
		 * only it and that tracking clear BGP_PATH_VALID. A linked path
		 * therefore had a GW IP before, so unlink it. Marking the path
		 * valid repairs a GW IP that did not resolve, and changes
		 * nothing on any other update.
		 */
		if (!new_pi) {
			if (pi->nexthop)
				bgp_unlink_nexthop(pi);
			bgp_path_info_set_flag(dest, pi, BGP_PATH_VALID);
		}
		/*
		 * The nexthop of this route is a VTEP and thus only meaningful
		 * within EVPN. When the VRF re-advertises this route to a
		 * non-EVPN peer, for example a CE via IPv4 unicast, announce
		 * ourselves as next hop. A GW IP path does not get this, its GW
		 * IP is reachable in the VRF and stays the next hop.
		 */
		bgp_path_info_note_set(pi, BGP_PATH_ANNC_NH_SELF);
	}

	/* Link path to evpn nexthop */
	bgp_evpn_path_nh_add(bgp_vrf, pi);

	/* Perform route selection and update zebra, if required. */
	bgp_process(bgp_vrf, dest, pi, afi, safi);

	/* Process for route leaking. */
	vpn_leak_from_vrf_update(bgp_get_default(), bgp_vrf, pi);

	if (bgp_debug_zebra(NULL)) {
		struct ipaddr nhip = {};

		if (pi->net->rn->p.family == AF_INET6)
			ipaddr_set_v6(&nhip, &pi->attr->mp_nexthop_global);
		else
			ipaddr_set_v4(&nhip, pi->attr->nexthop);

		zlog_debug("... %s pi %s dest %p (l %d) pi %p (l %d, f 0x%x) nh %pIA",
			   new_pi ? "new" : "update",
			   bgp_vrf->name_pretty, dest,
			   bgp_dest_get_lock_count(dest), pi, pi->lock,
			   pi->flags, &nhip);
	}

	bgp_dest_unlock_node(dest);

	/* the copy is done: a group that starts or ends looks at its routes again */
	bgp_evpn_path_nh_settle();
}

/*
 * Common handling for vni route tables install/selection.
 */
static int install_evpn_route_entry_in_vni_common(struct bgp *bgp, struct evpn_bd *vpn,
						  const struct prefix_evpn *p,
						  struct bgp_dest *dest,
						  struct bgp_path_info *parent_pi)
{
	struct bgp_path_info *pi;
	struct bgp_path_info *local_pi;
	struct attr *attr_new;
	int ret;
	bool old_local_es = false;
	bool new_local_es;

	/* Check if route entry is already present. */
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (pi->extra && pi->extra->vrfleak &&
		    (struct bgp_path_info *)pi->extra->vrfleak->parent ==
			    parent_pi)
			break;

	if (!pi) {
		/* Create an info */
		pi = bgp_create_evpn_bgp_path_info(parent_pi, dest,
						   bgp_attr_intern(parent_pi->attr));

		if (p->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE) {
			if (is_evpn_type2_dest_ipaddr_none(dest))
				evpn_type2_path_info_set_ip(
					pi, p->prefix.macip_addr.ip);
			else
				evpn_type2_path_info_set_mac(
					pi, p->prefix.macip_addr.mac);
		}

		new_local_es = bgp_evpn_attr_is_local_es(pi->attr);
	} else {
		/* Return early if attributes and labels haven't changed
		 * and dest isn't flagged for removal.
		 * dest will be unlocked by either
		 * install_evpn_route_entry_in_vni_mac() or
		 * install_evpn_route_entry_in_vni_ip()
		 */
		if (!CHECK_FLAG(pi->flags, BGP_PATH_REMOVED) &&
		    attrhash_cmp(pi->attr, parent_pi->attr) && evpn_copy_labels_same(pi, parent_pi))
			return 0;
		/* The attribute or the labels have changed. */
		/* Add (or update) attribute to hash. */
		attr_new = bgp_attr_intern(parent_pi->attr);

		/* Restore route, if needed. */
		if (CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
			bgp_path_info_restore(dest, pi);

		/* Mark if nexthop has changed. */
		if (pi->attr->mp_nexthop_len != attr_new->mp_nexthop_len) {
			/* Nexthop address family changed */
			bgp_path_info_set_flag(pi->net, pi, BGP_PATH_IGP_CHANGED);
		} else if (BGP_ATTR_MP_NEXTHOP_LEN_IP6(pi->attr)) {
			/* IPv6 nexthop */
			if (!IPV6_ADDR_SAME(&pi->attr->mp_nexthop_global,
					    &attr_new->mp_nexthop_global))
				bgp_path_info_set_flag(pi->net, pi, BGP_PATH_IGP_CHANGED);
			/* Also check link-local nexthop if present */
			else if ((pi->attr->mp_nexthop_len == BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL ||
				  pi->attr->mp_nexthop_len == BGP_ATTR_NHLEN_VPNV6_GLOBAL_AND_LL) &&
				 !IPV6_ADDR_SAME(&pi->attr->mp_nexthop_local,
						 &attr_new->mp_nexthop_local))
				bgp_path_info_set_flag(pi->net, pi, BGP_PATH_IGP_CHANGED);
		} else if (pi->attr->mp_nexthop_len == BGP_ATTR_NHLEN_IPV4 ||
			   pi->attr->mp_nexthop_len == BGP_ATTR_NHLEN_VPNV4) {
			/* IPv4 nexthop in mp_nexthop_global_in */
			if (!IPV4_ADDR_SAME(&pi->attr->mp_nexthop_global_in,
					    &attr_new->mp_nexthop_global_in))
				bgp_path_info_set_flag(pi->net, pi, BGP_PATH_IGP_CHANGED);
		} else {
			/* IPv4 nexthop in nexthop field */
			if (!IPV4_ADDR_SAME(&pi->attr->nexthop, &attr_new->nexthop))
				bgp_path_info_set_flag(pi->net, pi, BGP_PATH_IGP_CHANGED);
		}

		old_local_es = bgp_evpn_attr_is_local_es(pi->attr);
		new_local_es = bgp_evpn_attr_is_local_es(attr_new);
		/* the change of the attribute installs the path in zebra again */
		if (BGP_DEBUG(evpn_mh, EVPN_MH_RT) &&
		    ((old_local_es != new_local_es) ||
		     memcmp(bgp_attr_get_esi(pi->attr), bgp_attr_get_esi(attr_new), sizeof(esi_t))))
			zlog_debug("VNI %d path %pFX chg to %s es", vpn->vni, &pi->net->rn->p,
				   new_local_es ? "local" : "non-local");

		bgp_path_attr_set(dest, pi, attr_new, BGP_PATH_ATTR_SET_ROUTE);
		evpn_copy_labels_set(dest, pi, parent_pi);
	}

	bgp_dest_set_defer_flag(dest, false);

	/* Add this route to remote IP hashtable */
	bgp_evpn_remote_ip_hash_add(vpn, pi);

	/* Perform route selection and update zebra, if required. */
	ret = evpn_route_select_install(bgp, vpn, dest, pi);

	/* if the best path is a local path with a non-zero ES
	 * sync info against the local path may need to be updated
	 * when a remote path is added/updated (including changes
	 * from sync-path to remote-path)
	 */
	local_pi = bgp_evpn_route_get_local_path(bgp, dest, 0);
	if (local_pi && (old_local_es || new_local_es))
		bgp_evpn_update_type2_route_entry(bgp, vpn, dest, local_pi,
						  __func__);

	return ret;
}

/*
 * Common handling for vni route tables uninstall/selection.
 */
static int uninstall_evpn_route_entry_in_vni_common(struct bgp *bgp, struct evpn_bd *vpn,
						    const struct prefix_evpn *p,
						    struct bgp_dest *dest,
						    struct bgp_path_info *parent_pi)
{
	struct bgp_path_info *pi;
	struct bgp_path_info *local_pi;
	int ret;

	/* Find matching route entry. */
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (pi->extra && pi->extra->vrfleak &&
		    (struct bgp_path_info *)pi->extra->vrfleak->parent ==
			    parent_pi)
			break;

	if (!pi)
		return 0;

	bgp_evpn_remote_ip_hash_del(vpn, pi);

	/* Mark entry for deletion */
	bgp_path_info_mark_for_delete(dest, pi);

	/* Perform route selection and update zebra, if required. */
	ret = evpn_route_select_install(bgp, vpn, dest, pi);

	/* if the best path is a local path with a non-zero ES
	 * sync info against the local path may need to be updated
	 * when a remote path is deleted
	 */
	local_pi = bgp_evpn_route_get_local_path(bgp, dest, 0);
	if (local_pi && bgp_evpn_attr_is_local_es(local_pi->attr))
		bgp_evpn_update_type2_route_entry(bgp, vpn, dest, local_pi,
						  __func__);

	return ret;
}

/*
 * Install route entry into VNI IP table and invoke route selection.
 */
static int install_evpn_route_entry_in_vni_ip(struct bgp *bgp, struct evpn_bd *vpn,
					      const struct prefix_evpn *p,
					      struct bgp_path_info *parent_pi)
{
	int ret;
	struct bgp_dest *dest;

	/* Ignore MAC Only Type-2 */
	if ((p->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE) &&
	    (is_evpn_prefix_ipaddr_none(p) == true))
		return 0;

	/* Create (or fetch) route within the VNI IP table. */
	dest = bgp_evpn_vni_ip_node_get(vpn->ip_table, p, parent_pi);

	ret = install_evpn_route_entry_in_vni_common(bgp, vpn, p, dest,
						     parent_pi);

	bgp_dest_unlock_node(dest);
	if (p->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE)
		bgp_evpn_irb_ip_changed(bgp, vpn, &p->prefix.macip_addr.ip);

	return ret;
}

/*
 * Install route entry into VNI MAC table and invoke route selection.
 */
static int install_evpn_route_entry_in_vni_mac(struct bgp *bgp, struct evpn_bd *vpn,
					       const struct prefix_evpn *p,
					       struct bgp_path_info *parent_pi)
{
	int ret;
	struct bgp_dest *dest;

	/* Only type-2 routes go into this table */
	if (p->prefix.route_type != BGP_EVPN_MAC_IP_ROUTE)
		return 0;

	/* Create (or fetch) route within the VNI MAC table. */
	dest = bgp_evpn_vni_mac_node_get(vpn->mac_table, p, parent_pi);

	ret = install_evpn_route_entry_in_vni_common(bgp, vpn, p, dest,
						     parent_pi);

	bgp_dest_unlock_node(dest);
	bgp_evpn_irb_peers_changed(bgp, vpn, &p->prefix.macip_addr.mac);

	return ret;
}

/*
 * Uninstall route entry from VNI IP table and invoke route selection.
 */
static int uninstall_evpn_route_entry_in_vni_ip(struct bgp *bgp, struct evpn_bd *vpn,
						const struct prefix_evpn *p,
						struct bgp_path_info *parent_pi)
{
	int ret;
	struct bgp_dest *dest;

	/* Ignore MAC Only Type-2 */
	if ((p->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE) &&
	    (is_evpn_prefix_ipaddr_none(p) == true))
		return 0;

	/* Locate route within the VNI IP table. */
	dest = bgp_evpn_vni_ip_node_lookup(vpn->ip_table, p, parent_pi);
	if (!dest)
		return 0;

	ret = uninstall_evpn_route_entry_in_vni_common(bgp, vpn, p, dest,
						       parent_pi);

	bgp_dest_unlock_node(dest);
	if (p->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE)
		bgp_evpn_irb_ip_changed(bgp, vpn, &p->prefix.macip_addr.ip);

	return ret;
}

/*
 * Uninstall route entry from VNI IP table and invoke route selection.
 */
static int uninstall_evpn_route_entry_in_vni_mac(struct bgp *bgp, struct evpn_bd *vpn,
						 const struct prefix_evpn *p,
						 struct bgp_path_info *parent_pi)
{
	int ret;
	struct bgp_dest *dest;

	/* Only type-2 routes go into this table */
	if (p->prefix.route_type != BGP_EVPN_MAC_IP_ROUTE)
		return 0;

	/* Locate route within the VNI MAC table. */
	dest = bgp_evpn_vni_mac_node_lookup(vpn->mac_table, p, parent_pi);
	if (!dest)
		return 0;

	ret = uninstall_evpn_route_entry_in_vni_common(bgp, vpn, p, dest,
						       parent_pi);

	bgp_dest_unlock_node(dest);
	bgp_evpn_irb_peers_changed(bgp, vpn, &p->prefix.macip_addr.mac);

	return ret;
}
/*
 * Remove the copy of this very path from the VRF routing table, if a live one
 * is there, and invoke route selection. Nothing of the route is asked: neither
 * whether it is valid nor what it may be in the VRF. A copy marked for removal
 * had its end already.
 */
void uninstall_evpn_route_entry_in_vrf(struct bgp *bgp_vrf, const struct prefix_evpn *evp,
				       struct bgp_path_info *parent_pi)
{
	struct bgp_dest *dest;
	struct bgp_path_info *pi;
	enum evpn_vrf_copy_state state;
	struct prefix p;
	struct prefix *pp = &p;
	afi_t afi = 0;
	safi_t safi = 0;

	memset(pp, 0, sizeof(struct prefix));
	ip_prefix_from_evpn_prefix(evp, pp);

	if (bgp_debug_zebra(NULL))
		zlog_debug(
			"vrf %s: unimport evpn prefix %pFX parent %p flags 0x%x",
			vrf_id_to_name(bgp_vrf->vrf_id), evp, parent_pi,
			parent_pi->flags);

	/* Locate route within the VRF. */
	/* NOTE: There is no RD here. */
	if (is_evpn_prefix_ipaddr_v4(evp)) {
		afi = AFI_IP;
		safi = SAFI_UNICAST;
		dest = bgp_node_lookup(bgp_vrf->rib[afi][safi], pp);
	} else {
		afi = AFI_IP6;
		safi = SAFI_UNICAST;
		dest = bgp_node_lookup(bgp_vrf->rib[afi][safi], pp);
	}

	if (!dest)
		return;

	pi = evpn_vrf_copy_find(dest, parent_pi, &state);
	if (evpn_vrf_copy_action(state, false, false) != EVPN_VRF_COPY_REMOVE) {
		bgp_dest_unlock_node(dest);
		return;
	}

	if (bgp_debug_zebra(NULL)) {
		struct ipaddr nhip = {};

		if (pi->net->rn->p.family == AF_INET6)
			ipaddr_set_v6(&nhip, &pi->attr->mp_nexthop_global);
		else
			ipaddr_set_v4(&nhip, pi->attr->nexthop);

		zlog_debug("... delete pi %s dest %p (l %d) pi %p (l %d, f 0x%x) nh %pIA",
			   bgp_vrf->name_pretty, dest,
			   bgp_dest_get_lock_count(dest), pi, pi->lock,
			   pi->flags, &nhip);
	}

	/* Process for route leaking. */
	vpn_leak_from_vrf_withdraw(bgp_get_default(), bgp_vrf, pi);

	/*
	 * Force a zebra reinstall only when this path is the selected path
	 * or a multipath member. Those are the paths zebra installed.
	 * Withdrawing any other import still runs best-path selection, but
	 * must not bump the version and reinstall an unchanged best path.
	 */
	if (bgp_path_is_selected(pi) || CHECK_FLAG(pi->flags, BGP_PATH_MULTIPATH))
		SET_FLAG(dest->flags, BGP_NODE_PROCESS_CLEAR);

	/* Mark entry for deletion */
	bgp_path_info_mark_for_delete(dest, pi);

	/* Unlink path to evpn nexthop */
	bgp_evpn_path_nh_del(bgp_vrf, pi);

	if (evpn_withdrawal_goes_ahead(bgp_vrf, dest, evp, pi))
		bgp_zebra_route_withdraw_ahead(dest, pi, bgp_vrf, NULL);

	/* Perform route selection and update zebra, if required. */
	bgp_process(bgp_vrf, dest, pi, afi, safi);

	/* Unlock route node. */
	bgp_dest_unlock_node(dest);

	bgp_evpn_path_nh_settle();
}

/*
 * Install route entry into the VNI routing tables.
 */
static int install_evpn_route_entry(struct bgp *bgp, struct evpn_bd *vpn,
				    const struct prefix_evpn *p, struct bgp_path_info *parent_pi)
{
	int ret = 0;
	char prefix_str[PREFIX2STR_BUFFER] = { 0 };
	struct prefix tmp;

	if (bgp_debug_update(parent_pi->peer, NULL, NULL, 1) || bgp_debug_zebra(NULL))
		zlog_debug(
			"%s (%u): Installing EVPN %pFX route in VNI %u IP/MAC table",
			vrf_id_to_name(bgp->vrf_id), bgp->vrf_id, p, vpn->vni);

	tmp.family = p->family;
	tmp.prefixlen = p->prefixlen;
	tmp.u.prefix_evpn = p->prefix;
	prefix2str(&tmp, prefix_str, sizeof(prefix_str));
	frrtrace(4, frr_bgp, upd_evpn_route_entry, 1, bgp->vrf_id, prefix_str, vpn->vni);

	ret = install_evpn_route_entry_in_vni_mac(bgp, vpn, p, parent_pi);

	if (ret) {
		flog_err(
			EC_BGP_EVPN_FAIL,
			"%s (%u): Failed to install EVPN %pFX route in VNI %u MAC table",
			vrf_id_to_name(bgp->vrf_id), bgp->vrf_id, p, vpn->vni);

		return ret;
	}

	ret = install_evpn_route_entry_in_vni_ip(bgp, vpn, p, parent_pi);

	if (ret) {
		flog_err(
			EC_BGP_EVPN_FAIL,
			"%s (%u): Failed to install EVPN %pFX route in VNI %u IP table",
			vrf_id_to_name(bgp->vrf_id), bgp->vrf_id, p, vpn->vni);

		return ret;
	}

	return ret;
}

/*
 * Uninstall route entry from the VNI routing tables.
 */
static int uninstall_evpn_route_entry(struct bgp *bgp, struct evpn_bd *vpn,
				      const struct prefix_evpn *p, struct bgp_path_info *parent_pi)
{
	int ret = 0;
	char prefix_str[PREFIX2STR_BUFFER] = { 0 };
	struct prefix tmp;

	if (bgp_debug_update(parent_pi->peer, NULL, NULL, 1))
		zlog_debug(
			"%s (%u): Uninstalling EVPN %pFX route from VNI %u IP/MAC table",
			vrf_id_to_name(bgp->vrf_id), bgp->vrf_id, p, vpn->vni);

	tmp.family = p->family;
	tmp.prefixlen = p->prefixlen;
	tmp.u.prefix_evpn = p->prefix;
	prefix2str(&tmp, prefix_str, sizeof(prefix_str));
	frrtrace(4, frr_bgp, upd_evpn_route_entry, 0, bgp->vrf_id, prefix_str, vpn->vni);

	ret = uninstall_evpn_route_entry_in_vni_ip(bgp, vpn, p, parent_pi);

	if (ret) {
		flog_err(
			EC_BGP_EVPN_FAIL,
			"%s (%u): Failed to uninstall EVPN %pFX route from VNI %u IP table",
			vrf_id_to_name(bgp->vrf_id), bgp->vrf_id, p, vpn->vni);

		return ret;
	}

	ret = uninstall_evpn_route_entry_in_vni_mac(bgp, vpn, p, parent_pi);

	if (ret) {
		flog_err(
			EC_BGP_EVPN_FAIL,
			"%s (%u): Failed to uninstall EVPN %pFX route from VNI %u MAC table",
			vrf_id_to_name(bgp->vrf_id), bgp->vrf_id, p, vpn->vni);

		return ret;
	}

	return ret;
}

/*
 * Given a route entry and a VRF, see if this route entry should be
 * imported into the VRF i.e., RTs match + Site-of-Origin check passes.
 */
static int is_route_matching_for_vrf(struct bgp *bgp_vrf, struct bgp_path_info *pi)
{
	struct attr *attr = pi->attr;
	struct ecommunity *ecom;
	struct bgp *bgp_evpn;
	uint32_t i;

	assert(attr);
	/* Route should have valid RT to be even considered. */
	if (!bgp_attr_exists(attr, BGP_ATTR_EXT_COMMUNITIES))
		return 0;

	ecom = bgp_attr_get_ecommunity(attr);
	if (!ecom || !ecom->size)
		return 0;

	bgp_evpn = bgp_get_evpn();
	if (!bgp_evpn) {
		flog_err(EC_BGP_NO_DFLT, "vrf import rt lookup - evpn instance not created yet");
		return 0;
	}

	/* For each extended community RT, see if it matches this VNI. If any RT
	 * matches, we're done.
	 */
	for (i = 0; i < ecom->size; i++) {
		uint8_t *pnt;
		uint8_t type, sub_type;
		struct ecommunity_val *eval;
		uint32_t local_admin_nbo;
		struct bgp_evpn_vrf_fq_irt_node *fq_irt;
		struct bgp_evpn_vrf_wildcard_irt_node *wildcard_irt;

		/* Only deal with RTs */
		pnt = (ecom->val + (i * ecom->unit_size));
		eval = (struct ecommunity_val *)(ecom->val + (i * ecom->unit_size));
		type = *pnt++;
		sub_type = *pnt++;
		if (sub_type != ECOMMUNITY_ROUTE_TARGET)
			continue;

		/* See if this RT matches specified VNIs import RTs */
		fq_irt = bgp_evpn_lookup_vrf_fq_irt_node(bgp_evpn, eval);
		if (fq_irt && listnode_lookup(fq_irt->vrfs, bgp_vrf))
			return 1;

		/* Also check for a wildcard (non-exact) match, on the
		 * local-admin sub-field alone. This is to facilitate using
		 * VNI as the RT for EBGP peering too.
		 */
		if (bgp_evpn_wildcard_rt_local_admin_from_eval(type, eval, &local_admin_nbo)) {
			wildcard_irt = bgp_evpn_lookup_vrf_wildcard_irt_node(bgp_evpn,
									     local_admin_nbo);
			if (wildcard_irt && listnode_lookup(wildcard_irt->vrfs, bgp_vrf))
				return 1;
		}
	}

	return 0;
}

/*
 * Given a route entry and a VNI, see if this route entry should be
 * imported into the VNI i.e., RTs match.
 */
static int is_route_matching_for_vni(struct bgp *bgp, struct evpn_bd *vpn, struct bgp_path_info *pi)
{
	struct attr *attr = pi->attr;
	struct ecommunity *ecom;
	uint32_t i;

	assert(attr);
	/* Route should have valid RT to be even considered. */
	if (!bgp_attr_exists(attr, BGP_ATTR_EXT_COMMUNITIES))
		return 0;

	ecom = bgp_attr_get_ecommunity(attr);
	if (!ecom || !ecom->size)
		return 0;

	/* For each extended community RT, see if it matches this VNI. If any RT
	 * matches, we're done.
	 */
	for (i = 0; i < ecom->size; i++) {
		uint8_t *pnt;
		uint8_t type, sub_type;
		struct ecommunity_val *eval;
		uint32_t local_admin_nbo;
		struct bgp_evpn_l2vni_fq_irt_node *fq_irt;
		struct bgp_evpn_l2vni_wildcard_irt_node *wildcard_irt;

		/* Only deal with RTs */
		pnt = (ecom->val + (i * ecom->unit_size));
		eval = (struct ecommunity_val *)(ecom->val + (i * ecom->unit_size));
		type = *pnt++;
		sub_type = *pnt++;
		if (sub_type != ECOMMUNITY_ROUTE_TARGET)
			continue;

		/* See if this RT matches specified VNIs import RTs */
		fq_irt = bgp_evpn_lookup_l2vni_fq_irt_node(bgp, eval);
		if (fq_irt && listnode_lookup(fq_irt->evis, vpn->evi))
			return 1;

		/* Also check for a wildcard (non-exact) match, on the
		 * local-admin sub-field alone. This is to facilitate using
		 * VNI as the RT for EBGP peering too.
		 */
		if (bgp_evpn_wildcard_rt_local_admin_from_eval(type, eval, &local_admin_nbo)) {
			wildcard_irt = bgp_evpn_lookup_l2vni_wildcard_irt_node(bgp,
									       local_admin_nbo);
			if (wildcard_irt && listnode_lookup(wildcard_irt->evis, vpn->evi))
				return 1;
		}
	}

	return 0;
}

/*
 * The route is of a MAC-VRF with the site of origin soo. Only the MAC/IP and
 * IMET routes of a local L2VNI carry the site of origin of the MAC-VRFs: a
 * route of another type that carries the same community comes from outside of
 * them. The one rule for the import of a route and for a change of the site of
 * origin, which removes what the import refuses and brings back the rest.
 */
static bool evpn_route_of_macvrf_soo(struct bgp_path_info *pi, const struct prefix_evpn *evp,
				     struct ecommunity *soo)
{
	if (evp->prefix.route_type != BGP_EVPN_MAC_IP_ROUTE &&
	    evp->prefix.route_type != BGP_EVPN_IMET_ROUTE)
		return false;

	return route_matches_soo(pi, soo);
}

static bool bgp_evpn_route_matches_macvrf_soo(struct bgp_path_info *pi,
					      const struct prefix_evpn *evp)
{
	struct bgp *bgp_evpn = bgp_get_evpn();
	struct ecommunity *macvrf_soo;
	bool ret = false;

	if (!bgp_evpn || !bgp_evpn->evpn_info)
		return false;

	macvrf_soo = bgp_evpn->evpn_info->soo;
	ret = evpn_route_of_macvrf_soo(pi, evp, macvrf_soo);

	if (ret && bgp_debug_zebra(NULL)) {
		char *ecom_str;

		ecom_str = ecommunity_ecom2str(macvrf_soo,
					       ECOMMUNITY_FORMAT_ROUTE_MAP, 0);
		zlog_debug(
			"import of evpn prefix %pFX skipped, local mac-vrf soo %s",
			evp, ecom_str);
		ecommunity_strfree(&ecom_str);
	}

	return ret;
}

/* don't import hosts that are locally attached */
bool bgp_evpn_skip_vrf_import_of_local_es(struct bgp *bgp_vrf, const struct prefix_evpn *evp,
					  struct bgp_path_info *pi, int install)
{
	const esi_t *esi;

	if (evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE) {
		esi = bgp_evpn_attr_get_esi(pi->attr);

		/* Don't import routes that point to a local destination */
		if (bgp_evpn_attr_is_local_es(pi->attr)) {
			if (BGP_DEBUG(evpn_mh, EVPN_MH_RT)) {
				char esi_buf[ESI_STR_LEN];

				zlog_debug(
					"vrf %s of evpn prefix %pFX skipped, local es %s",
					install ? "import" : "unimport", evp,
					esi_to_str(esi, esi_buf,
						   sizeof(esi_buf)));
			}
			return true;
		}
	}
	return false;
}

static bool evpn_vrf_copy_is_live(struct bgp *bgp_vrf, const struct bgp_path_info *pi)
{
	enum evpn_vrf_copy_state state;
	struct bgp_dest *dest;
	struct prefix p = {};

	ip_prefix_from_evpn_prefix((const struct prefix_evpn *)bgp_dest_get_prefix(pi->net), &p);
	dest = bgp_node_lookup(bgp_vrf->rib[family2afi(p.family)][SAFI_UNICAST], &p);
	if (!dest)
		return false;
	evpn_vrf_copy_find(dest, pi, &state);
	bgp_dest_unlock_node(dest);
	return state == EVPN_VRF_COPY_LIVE;
}

/*
 * What the import says of a received route in one IP-VRF now, for a show.
 * false: the IP-VRF holds no L3VNI or does not import by the route targets of
 * the route.
 */
bool bgp_evpn_vrf_import_ask(struct bgp *bgp_vrf, struct bgp_path_info *pi,
			     enum evpn_vrf_import_answer *answer, struct ethaddr *rmac, bool *copy)
{
	const struct prefix_evpn *evp = (const struct prefix_evpn *)bgp_dest_get_prefix(pi->net);
	struct evpn_vrf_import_facts facts;

	if (!bgp_vrf->l3vni || !is_route_matching_for_vrf(bgp_vrf, pi))
		return false;

	evpn_vrf_import_facts_get(bgp_vrf, evp, pi, &facts);
	*answer = evpn_vrf_import_judge(&facts, rmac);

	*copy = evpn_vrf_copy_is_live(bgp_vrf, pi);
	return true;
}

/*
 * Install or uninstall a mac-ip route in the provided vrf if
 * there is a rt match
 */
void bgp_evpn_route_entry_install_if_vrf_match(struct bgp *bgp_vrf, struct bgp_path_info *pi,
					       int install)
{
	const struct prefix_evpn *evp =
		(const struct prefix_evpn *)bgp_dest_get_prefix(pi->net);

	/* Consider "valid" remote routes applicable for
	 * this VRF.
	 */
	if (!(CHECK_FLAG(pi->flags, BGP_PATH_VALID) && pi->type == ZEBRA_ROUTE_BGP &&
	      pi->sub_type == BGP_ROUTE_NORMAL))
		return;

	if (!is_route_matching_for_vrf(bgp_vrf, pi))
		return;

	if (install)
		install_evpn_route_entry_in_vrf(bgp_vrf, evp, pi);
	else
		uninstall_evpn_route_entry_in_vrf(bgp_vrf, evp, pi);
}

/*
 * Bring the copy of pi up to date, if it is there. For an event that changes no
 * answer: it can come while pi is being withdrawn and has lost its copy already.
 */
void bgp_evpn_route_entry_update_in_vrf(struct bgp *bgp_vrf, struct bgp_path_info *pi)
{
	if (evpn_vrf_copy_is_live(bgp_vrf, pi))
		bgp_evpn_route_entry_install_if_vrf_match(bgp_vrf, pi, 1);
}

/*
 * Install or uninstall mac-ip routes are appropriate for this
 * particular VRF. macip_only: the IP prefix routes stay out of it.
 */
static void install_uninstall_routes_for_vrf(struct bgp *bgp_vrf, bool install, bool macip_only)
{
	struct bgp_rd_iter rd_it;
	afi_t afi;
	safi_t safi;
	struct bgp_dest *dest;
	struct bgp_table *table;
	struct bgp_path_info *pi;
	struct bgp *bgp_evpn = NULL;

	afi = AFI_L2VPN;
	safi = SAFI_EVPN;
	bgp_evpn = bgp_get_evpn();
	if (!bgp_evpn)
		return;

	/* Walk entire global routing table and evaluate routes which could be
	 * imported into this VRF. Note that we need to loop through all global
	 * routes to determine which route matches the import rt on vrf
	 */
	for (table = bgp_rd_first(&rd_it, bgp_evpn->rib[afi][safi]); table;
	     table = bgp_rd_next(&rd_it)) {
		for (dest = bgp_table_top(table); dest;
		     dest = bgp_route_next(dest)) {
			const struct prefix_evpn *evp =
				(const struct prefix_evpn *)bgp_dest_get_prefix(
					dest);

			/* if not mac-ip route skip this route */
			if (!(evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE ||
			      (evp->prefix.route_type == BGP_EVPN_IP_PREFIX_ROUTE && !macip_only)))
				continue;

			/* if not a mac+ip route skip this route */
			if (!(is_evpn_prefix_ipaddr_v4(evp) || is_evpn_prefix_ipaddr_v6(evp)))
				continue;

			for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
				bgp_evpn_route_entry_install_if_vrf_match(bgp_vrf, pi, install);
		}
	}
}

#define BGP_PROC_L2VNI_LIMIT 10
static int install_evpn_remote_route_per_l2vni(struct bgp *bgp, struct bgp_path_info *pi,
					       const struct prefix_evpn *evp)
{
	int ret = 0;
	uint8_t vni_iter = 0;
	struct evpn_bd *t_vpn = NULL;
	struct evpn_bd *t_vpn_next = NULL;

	for (t_vpn = zebra_l2_vni_first(&bm->zebra_l2_vni_head);
	     t_vpn && vni_iter < BGP_PROC_L2VNI_LIMIT; t_vpn = t_vpn_next) {
		t_vpn_next = zebra_l2_vni_next(&bm->zebra_l2_vni_head, t_vpn);
		vni_iter++;
		/*
		 * Skip install/uninstall if the route entry is not needed to
		 * be imported into the VNI i.e. RTs dont match
		 */
		if (!is_route_matching_for_vni(bgp, t_vpn, pi))
			continue;

		ret = install_evpn_route_entry(bgp, t_vpn, evp, pi);

		if (ret) {
			flog_err(EC_BGP_EVPN_FAIL,
				 "%u: Failed to install EVPN %s route in VNI %u during BP",
				 bgp->vrf_id, bgp_evpn_route_type_str[evp->prefix.route_type].str,
				 t_vpn->vni);
			zebra_l2_vni_del(&bm->zebra_l2_vni_head, t_vpn);

			return ret;
		}
	}

	return 0;
}

/*
 * Install or uninstall routes of specified type that are appropriate for this
 * particular VNI.
 */
static int install_uninstall_routes_for_vni_walk(struct bgp *bgp, struct evpn_bd *vpn, bool install)
{
	struct bgp_rd_iter rd_it;
	afi_t afi;
	safi_t safi;
	struct bgp_dest *dest;
	struct bgp_table *table;
	struct bgp_path_info *pi;
	int ret = 0;
	uint8_t count = 0;
	bool walk_fifo = false;

	afi = AFI_L2VPN;
	safi = SAFI_EVPN;

	if (!bgp) {
		walk_fifo = true;
		bgp = bgp_get_evpn();
		if (!bgp) {
			zlog_warn("%s: No BGP EVPN instance found...", __func__);

			return -1;
		}
	}

	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("%s: Total %u L2VNI VPNs pending to be processed for remote route installation",
			   __func__, (uint32_t)zebra_l2_vni_count(&bm->zebra_l2_vni_head));
	/*
	 * Walk entire global routing table and evaluate routes which could be
	 * imported into this VPN. Note that we cannot just look at the routes
	 * for the VNI's RD - remote routes applicable for this VNI could have
	 * any RD.
	 * Note: EVPN routes are a 2-level table.
	 */
	for (table = bgp_rd_first(&rd_it, bgp->rib[afi][safi]); table;
	     table = bgp_rd_next(&rd_it)) {
		for (dest = bgp_table_top(table); dest;
		     dest = bgp_route_next(dest)) {
			const struct prefix_evpn *evp =
				(const struct prefix_evpn *)bgp_dest_get_prefix(
					dest);

			/* Proceed only for AD, MAC_IP and IMET routes */
			switch (evp->prefix.route_type) {
			case BGP_EVPN_AD_ROUTE:
			case BGP_EVPN_MAC_IP_ROUTE:
			case BGP_EVPN_IMET_ROUTE:
				break;
			case BGP_EVPN_ES_ROUTE:
			case BGP_EVPN_IP_PREFIX_ROUTE:
				continue;
			}

			for (pi = bgp_dest_get_bgp_path_info(dest); pi;
			     pi = pi->next) {
				/*
				 * Skip install/uninstall if
				 * - Not a valid remote routes
				 * - Install & evpn route matchesi macvrf SOO
				 */
				if (!(CHECK_FLAG(pi->flags, BGP_PATH_VALID) &&
				      pi->type == ZEBRA_ROUTE_BGP &&
				      pi->sub_type == BGP_ROUTE_NORMAL) ||
				    (install && bgp_evpn_route_matches_macvrf_soo(pi, evp)))
					continue;

				if (walk_fifo) {
					ret = install_evpn_remote_route_per_l2vni(bgp, pi, evp);
					if (ret) {
						bgp_rd_iter_done(&rd_it);
						bgp_dest_unlock_node(dest);
						return ret;
					}
				} else {
					/*
					 * Skip install/uninstall if the route
					 * entry is not needed to be imported
					 * into the VNI i.e. RTs dont match
					 */
					if (!is_route_matching_for_vni(bgp, vpn, pi))
						continue;

					if (install)
						ret = install_evpn_route_entry(bgp, vpn, evp, pi);
					else
						ret = uninstall_evpn_route_entry(bgp, vpn, evp, pi);

					if (ret) {
						flog_err(EC_BGP_EVPN_FAIL,
							 "%u: Failed to %s EVPN %s route in VNI %u",
							 bgp->vrf_id,
							 install ? "install" : "uninstall",
							 bgp_evpn_route_type_str[evp->prefix.route_type]
								 .str,
							 vpn->vni);

						bgp_rd_iter_done(&rd_it);
						bgp_dest_unlock_node(dest);
						return ret;
					}
				}
			}
		}
	}

	if (walk_fifo) {
		while (count < BGP_PROC_L2VNI_LIMIT) {
			vpn = zebra_l2_vni_pop(&bm->zebra_l2_vni_head);
			if (!vpn)
				return 0;

			UNSET_FLAG(vpn->flags, EVPN_BD_FLAG_ADD);
			count++;
		}
	}

	return 0;
}

int install_uninstall_routes_for_vni(struct bgp *bgp, struct evpn_bd *vpn, bool install)
{
	int ret = install_uninstall_routes_for_vni_walk(bgp, vpn, install);

	bgp_path_dest_selections_check();
	return ret;
}

/* Install any existing remote routes applicable for this VRF into VRF RIB. This
 * is invoked upon l3vni-add or l3vni import rt change
 */
/*
 * A local MAC appeared or went away (bgp_mac): install or remove every
 * remote route whose router MAC it is in the VRFs importing it, see
 * evpn_vrf_import_facts_get().
 */
void bgp_evpn_self_mac_changed(const struct ethaddr *mac)
{
	struct bgp_rd_iter rd_it;
	struct bgp *bgp_evpn = bgp_get_evpn();
	struct bgp_dest *dest;
	struct bgp_table *table;
	struct bgp_path_info *pi;
	struct listnode *node;
	struct ethaddr rmac;
	struct bgp *bgp_vrf;

	if (!bgp_evpn || !bgp_evpn->rib[AFI_L2VPN][SAFI_EVPN])
		return;

	for (table = bgp_rd_first(&rd_it, bgp_evpn->rib[AFI_L2VPN][SAFI_EVPN]); table;
	     table = bgp_rd_next(&rd_it)) {
		for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest)) {
			const struct prefix_evpn *evp =
				(const struct prefix_evpn *)bgp_dest_get_prefix(dest);

			if (!(evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE ||
			      evp->prefix.route_type == BGP_EVPN_IP_PREFIX_ROUTE))
				continue;
			if (!(is_evpn_prefix_ipaddr_v4(evp) || is_evpn_prefix_ipaddr_v6(evp)))
				continue;

			for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
				if (!bgp_attr_rmac(pi->attr, &rmac) || memcmp(&rmac, mac, ETH_ALEN))
					continue;
				for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp_vrf))
					if (bgp_vrf->l3vni)
						bgp_evpn_route_entry_install_if_vrf_match(bgp_vrf,
											  pi, 1);
			}
		}
	}
}

static void install_routes_for_vrf(struct bgp *bgp_vrf)
{
	/* held, the release installs under the final RTs */
	if (bgp_evpn_hold_note(bgp_vrf, NULL, BGP_EVPN_HOLD_VRF_INSTALL))
		return;
	install_uninstall_routes_for_vrf(bgp_vrf, true, false);
}

void bgp_evpn_vrf_install_routes(struct bgp *bgp_vrf)
{
	install_routes_for_vrf(bgp_vrf);
}

/*
 * Install any existing remote routes applicable for this VNI into its
 * routing table. This is invoked when a VNI becomes "live" or its Import
 * RT is changed.
 */
static int install_routes_for_vni(struct bgp *bgp, struct evpn_bd *vpn)
{
	/*
	 * Install type-3 routes followed by type-2 routes - the ones applicable
	 * for this VNI.
	 */
	/* held, the release installs under the final RTs */
	if (bgp_evpn_hold_note(bgp, vpn, BGP_EVPN_HOLD_VNI_INSTALL))
		return 0;
	return install_uninstall_routes_for_vni(bgp, vpn, true);
}

/* uninstall routes from l3vni vrf. */
static void uninstall_routes_for_vrf(struct bgp *bgp_vrf)
{
	install_uninstall_routes_for_vrf(bgp_vrf, false, false);
}

/* The MAC/IP route pi is a copy of, a path of a unicast table, NULL: of none. */
static struct bgp_path_info *evpn_macip_copy_parent(const struct bgp_path_info *pi)
{
	struct bgp_path_info *parent;
	const struct prefix_evpn *evp;

	if (!pi->extra || !pi->extra->vrfleak ||
	    pi->extra->vrfleak->link.kind != BGP_COPY_EVPN_IMPORT)
		return NULL;
	parent = pi->extra->vrfleak->parent;
	evp = (const struct prefix_evpn *)bgp_dest_get_prefix(parent->net);
	return evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE ? parent : NULL;
}

/*
 * Every copy of a MAC/IP route out of the unicast tables of bgp_vrf. The
 * copies that are there say what goes, never the routes: a route changes
 * after its import, and one that no import would take as it is now (its host
 * is on a local Ethernet segment) can have a copy of before.
 */
static void uninstall_macip_copies_in_vrf(struct bgp *bgp_vrf)
{
	static const afi_t afis[] = { AFI_IP, AFI_IP6 };
	struct bgp_path_info *pi, *parent;
	const struct prefix_evpn *evp;
	struct bgp_path_walk walk;
	struct bgp_dest *dest;

	for (size_t i = 0; i < array_size(afis); i++)
		for (dest = bgp_table_top(bgp_vrf->rib[afis[i]][SAFI_UNICAST]); dest;
		     dest = bgp_route_next(dest)) {
			bgp_path_walk_start(&walk, dest);
			while ((pi = bgp_path_walk_next(&walk))) {
				if (CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
					continue;
				parent = evpn_macip_copy_parent(pi);
				if (!parent)
					continue;
				evp = (const struct prefix_evpn *)bgp_dest_get_prefix(parent->net);
				uninstall_evpn_route_entry_in_vrf(bgp_vrf, evp, parent);
			}
		}
}

void bgp_evpn_vrf_rt2_receive_apply(struct bgp *bgp_vrf)
{
	/* held, the release acts by the final value and under the final RTs */
	if (bgp_evpn_hold_note(bgp_vrf, NULL, BGP_EVPN_HOLD_VRF_RT2_RECEIVE))
		return;
	if (bgp_vrf->evpn_info->rt2_strip_symmetric)
		uninstall_macip_copies_in_vrf(bgp_vrf);
	else if (bgp_vrf->l3vni)
		install_uninstall_routes_for_vrf(bgp_vrf, true, true);
}

/*
 * Uninstall any existing remote routes for this VNI. One scenario in which
 * this is invoked is upon an import RT change.
 */
static int uninstall_routes_for_vni(struct bgp *bgp, struct evpn_bd *vpn)
{
	/*
	 * Uninstall type-2 routes followed by type-3 routes - the ones
	 * applicable for this VNI.
	 */
	return install_uninstall_routes_for_vni(bgp, vpn, false);
}

/*
 * Install or uninstall route in matching VRFs (list).
 */
static void install_uninstall_route_in_vrfs(struct prefix_evpn *evp, struct bgp_path_info *pi,
					    struct list *vrfs, int install)
{
	struct bgp *bgp_vrf;
	struct listnode *node, *nnode;

	/* Only type-2/type-5 routes go into a VRF */
	if (!(evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE
	      || evp->prefix.route_type == BGP_EVPN_IP_PREFIX_ROUTE))
		return;

	/* if it is type-2 route and not a mac+ip route skip this route */
	if ((evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE)
	    && !(is_evpn_prefix_ipaddr_v4(evp)
		 || is_evpn_prefix_ipaddr_v6(evp)))
		return;

	for (ALL_LIST_ELEMENTS(vrfs, node, nnode, bgp_vrf)) {
		if (install)
			install_evpn_route_entry_in_vrf(bgp_vrf, evp, pi);
		else
			uninstall_evpn_route_entry_in_vrf(bgp_vrf, evp, pi);
	}
}

/*
 * Install or uninstall route in matching VNIs (list).
 */
static int install_uninstall_route_in_vnis(struct bgp *bgp, afi_t afi, safi_t safi,
					   struct prefix_evpn *evp, struct bgp_path_info *pi,
					   struct list *evis, int install)
{
	struct evpn_evi *evi;
	struct evpn_bd *vpn;
	struct listnode *node, *nnode;

	for (ALL_LIST_ELEMENTS(evis, node, nnode, evi)) {
		int ret;

		/* the EVI's one bridge domain, today's predicate on it */
		vpn = evi->bd;
		if (!evpn_bd_is_live(vpn))
			continue;

		if (install)
			ret = install_evpn_route_entry(bgp, vpn, evp, pi);
		else
			ret = uninstall_evpn_route_entry(bgp, vpn, evp, pi);

		if (ret) {
			flog_err(EC_BGP_EVPN_FAIL,
				 "%u: Failed to %s EVPN %s route in VNI %u",
				 bgp->vrf_id, install ? "install" : "uninstall",
				 evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE
					 ? "MACIP"
					 : "IMET",
				 vpn->vni);
			return ret;
		}
	}

	return 0;
}

static bool bgp_evpn_type5_route_is_vpn(const struct prefix_evpn *evp,
					const struct bgp_path_info *pi)
{
	bool named, vxlan;

	if (evp->prefix.route_type != BGP_EVPN_IP_PREFIX_ROUTE)
		return false;

	if (!(is_evpn_prefix_ipaddr_v4(evp) || is_evpn_prefix_ipaddr_v6(evp)))
		return false;

	bgp_attr_evpn_encaps(pi->attr, &named, &vxlan);
	if (named)
		return false;

	return bgp_attr_get_srv6_l3service(pi->attr) || BGP_PATH_INFO_NUM_LABELS(pi);
}

static int install_uninstall_type5_route_in_vpn_rib(struct bgp *bgp, struct prefix_evpn *evp,
						    struct bgp_path_info *pi, int install)
{
	struct attr attr;
	struct attr *attr_new;
	struct bgp *bgp_vpn = bgp_get_default();
	struct bgp_dest *dest BGP_DEST_AUTOUNLOCK = NULL;
	struct bgp_path_info *vpn_pi;
	struct ecommunity *ecom;
	struct prefix_rd *prd;
	struct prefix p = {};
	afi_t afi;

	if (!bgp_evpn_type5_route_is_vpn(evp, pi))
		return 0;

	/*
	 * The VPN table is the default instance's, which a node whose EVPN
	 * runs in another VRF may not have: then there is none to fill.
	 */
	if (!bgp_vpn)
		return 0;

	if (bgp_evpn_is_path_local(bgp, pi))
		return 0;

	if (!pi->net || !bgp_dest_rd(pi->net))
		return -1;

	ip_prefix_from_evpn_prefix(evp, &p);
	if (is_evpn_prefix_ipaddr_v4(evp))
		afi = AFI_IP;
	else
		afi = AFI_IP6;

	if (!bgp_vpn->rib[afi][SAFI_MPLS_VPN])
		return -1;

	if (install &&
	    !CHECK_FLAG(bgp_vpn->af_flags[afi][SAFI_MPLS_VPN], BGP_VPNVX_RETAIN_ROUTE_TARGET_ALL) &&
	    vpn_leak_to_vrf_no_retain_filter_check(bgp_vpn, pi->attr, afi))
		return 0;

	prd = (struct prefix_rd *)bgp_dest_rd(pi->net);
	if (install) {
		dest = bgp_afi_node_get(bgp_vpn->rib[afi][SAFI_MPLS_VPN], afi, SAFI_MPLS_VPN, &p,
					prd);
		if (!dest)
			return -1;
	} else {
		dest = bgp_safi_node_lookup(bgp_vpn->rib[afi][SAFI_MPLS_VPN], SAFI_MPLS_VPN, &p,
					    prd);
		if (!dest)
			return 0;
	}

	for (vpn_pi = bgp_dest_get_bgp_path_info(dest); vpn_pi; vpn_pi = vpn_pi->next)
		if (vpn_pi->extra && vpn_pi->extra->evpn &&
		    vpn_pi->extra->evpn->type5_originator == pi)
			break;

	if (!install) {
		if (vpn_pi) {
			vpn_leak_to_vrf_withdraw(vpn_pi);
			bgp_rib_remove(dest, vpn_pi, vpn_pi->peer, afi, SAFI_MPLS_VPN);
		}
		return 0;
	}

	bgp_attr_dup_into(&attr, pi->attr);
	ecom = ecommunity_filter(bgp_attr_get_ecommunity(&attr), bgp_evpn_filter_vpn_ecommunity,
				 NULL);
	bgp_attr_set_ecommunity(&attr, ecom);
	attr.encap_tunneltype = BGP_ENCAP_TYPE_RESERVED;
	bgp_attr_set_rmac(&attr, &(struct ethaddr){ 0 });

	if (!vpn_pi) {
		attr_new = bgp_attr_intern(&attr);
		vpn_pi = info_make(pi->type, BGP_ROUTE_IMPORTED, 0, pi->peer, attr_new, dest);
		bgp_path_info_flags_init(vpn_pi, BGP_PATH_VALID);
		bgp_evpn_path_info_extra_get(vpn_pi);
		vpn_pi->extra->evpn->type5_originator = pi;

		if (BGP_PATH_INFO_NUM_LABELS(pi))
			vpn_pi->extra->labels = bgp_labels_intern(pi->extra->labels);

		bgp_path_info_add(dest, vpn_pi);
	} else {
		if (!CHECK_FLAG(vpn_pi->flags, BGP_PATH_REMOVED) &&
		    attrhash_cmp(vpn_pi->attr, &attr) && evpn_copy_labels_same(vpn_pi, pi)) {
			bgp_attr_extra_discard(&attr);
			return 0;
		}

		attr_new = bgp_attr_intern(&attr);

		if (CHECK_FLAG(vpn_pi->flags, BGP_PATH_REMOVED))
			bgp_path_info_restore(dest, vpn_pi);

		bgp_path_attr_set(dest, vpn_pi, attr_new, BGP_PATH_ATTR_SET_ROUTE);
		evpn_copy_labels_set(dest, vpn_pi, pi);
	}

	bgp_process(bgp_vpn, dest, vpn_pi, afi, SAFI_MPLS_VPN);
	vpn_leak_to_vrf_update(bgp_vpn, vpn_pi, prd, vpn_pi->peer);
	bgp_attr_flush(&attr);

	return 0;
}

/*
 * Install or uninstall route for appropriate VNIs/ESIs.
 */
static int bgp_evpn_install_uninstall_table(struct bgp *bgp, afi_t afi, safi_t safi,
					    const struct prefix *p, struct bgp_path_info *pi,
					    int import, bool in_vni_rt, bool in_vrf_rt)
{
	struct prefix_evpn *evp = (struct prefix_evpn *)p;
	struct attr *attr;
	struct bgp *bgp_evpn = bgp_get_evpn();
	struct ecommunity *ecom;
	uint32_t i;
	struct prefix_evpn ad_evp;

	assert(pi->attr);

	/* first: it may replace the attribute */
	if (import && evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE)
		bgp_evpn_path_es_local_settle(pi);
	attr = pi->attr;

	/* Only EVPN route-types 1-5 are supported currently */
	if (!(evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE ||
	      evp->prefix.route_type == BGP_EVPN_IMET_ROUTE ||
	      evp->prefix.route_type == BGP_EVPN_ES_ROUTE ||
	      evp->prefix.route_type == BGP_EVPN_AD_ROUTE ||
	      evp->prefix.route_type == BGP_EVPN_IP_PREFIX_ROUTE))
		return 0;

	/* If we don't have Route Target, nothing much to do. */
	if (!bgp_attr_exists(attr, BGP_ATTR_EXT_COMMUNITIES))
		return 0;

	/* EAD prefix in the global table doesn't include the VTEP-IP so
	 * we need to create a different copy for the VNI
	 */
	if (evp->prefix.route_type == BGP_EVPN_AD_ROUTE)
		evp = evpn_type1_prefix_vni_ip_copy(&ad_evp, evp, attr);

	ecom = bgp_attr_get_ecommunity(attr);
	if (!ecom || !ecom->size)
		return -1;

	/* Filter routes carrying a Site-of-Origin that matches our
	 * local MAC-VRF SoO.
	 */
	if (import && bgp_evpn_route_matches_macvrf_soo(pi, evp))
		return 0;

	if (bgp_evpn_type5_route_is_vpn(evp, pi))
		return install_uninstall_type5_route_in_vpn_rib(bgp, evp, pi, import);

	/* An EVPN route belongs to a VNI or a VRF or an ESI based on the RTs
	 * attached to the route */
	for (i = 0; i < ecom->size; i++) {
		uint8_t *pnt;
		uint8_t type, sub_type;
		struct ecommunity_val *eval;
		uint32_t local_admin_nbo;
		/* import rts for l2vni */
		struct bgp_evpn_l2vni_fq_irt_node *fq_irt;
		struct bgp_evpn_l2vni_wildcard_irt_node *wildcard_irt;
		/* import rts for l3vni */
		struct bgp_evpn_vrf_fq_irt_node *vrf_fq_irt;
		struct bgp_evpn_vrf_wildcard_irt_node *vrf_wildcard_irt;
		struct bgp_evpn_es *es;

		/* Only deal with RTs */
		pnt = (ecom->val + (i * ecom->unit_size));
		eval = (struct ecommunity_val *)(ecom->val + (i * ecom->unit_size));
		type = *pnt++;
		sub_type = *pnt++;
		if (sub_type != ECOMMUNITY_ROUTE_TARGET)
			continue;

		/* non-local MAC-IP routes in the global route table are linked
		 * to the destination ES
		 */
		if (evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE)
			bgp_evpn_path_es_link(pi, 0, bgp_evpn_attr_get_esi(pi->attr));

		/*
		 * AD/IMET routes (type-1/3) are imported into VNI table.
		 * MACIP routes (type-2) are imported into VNI and VRF tables.
		 * Prefix routes (type 5) are imported into VRF table.
		 */
		if (evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE ||
		    evp->prefix.route_type == BGP_EVPN_IMET_ROUTE ||
		    evp->prefix.route_type == BGP_EVPN_AD_ROUTE ||
		    evp->prefix.route_type == BGP_EVPN_IP_PREFIX_ROUTE) {
			if (evp->prefix.route_type != BGP_EVPN_IP_PREFIX_ROUTE) {
				fq_irt = in_vni_rt ? bgp_evpn_lookup_l2vni_fq_irt_node(bgp, eval)
						   : NULL;
				if (fq_irt)
					install_uninstall_route_in_vnis(bgp, afi, safi, evp, pi,
									fq_irt->evis, import);
			}

			if (evp->prefix.route_type != BGP_EVPN_AD_ROUTE &&
			    evp->prefix.route_type != BGP_EVPN_IMET_ROUTE) {
				/* The VRF import RT tables live on the EVPN
				 * instance, which is not necessarily the
				 * owner of the table this route sits in,
				 * and which may not exist.
				 */
				vrf_fq_irt = (in_vrf_rt && bgp_evpn)
						     ? bgp_evpn_lookup_vrf_fq_irt_node(bgp_evpn, eval)
						     : NULL;
				if (vrf_fq_irt)
					install_uninstall_route_in_vrfs(evp, pi, vrf_fq_irt->vrfs,
									import);
			}

			/* Also check for a wildcard (non-exact) match, on
			 * the local-admin sub-field alone. This is to
			 * facilitate using VNI as the RT for EBGP peering
			 * too.
			 */
			wildcard_irt = NULL;
			vrf_wildcard_irt = NULL;
			if (bgp_evpn_wildcard_rt_local_admin_from_eval(type, eval,
								       &local_admin_nbo)) {
				if (in_vni_rt)
					wildcard_irt =
						bgp_evpn_lookup_l2vni_wildcard_irt_node(bgp,
											local_admin_nbo);
				if (in_vrf_rt && bgp_evpn)
					vrf_wildcard_irt =
						bgp_evpn_lookup_vrf_wildcard_irt_node(bgp_evpn,
										      local_admin_nbo);
			}

			if (wildcard_irt)
				install_uninstall_route_in_vnis(bgp, afi, safi, evp, pi,
								wildcard_irt->evis, import);
			if (vrf_wildcard_irt)
				install_uninstall_route_in_vrfs(evp, pi, vrf_wildcard_irt->vrfs,
								import);
		}

		/* es route is imported into the es table */
		if (evp->prefix.route_type == BGP_EVPN_ES_ROUTE) {
			/* we will match based on the entire esi to avoid
			 * import of an es route for esi2 into esi1
			 */
			es = bgp_evpn_es_find(&evp->prefix.es_addr.esi);
			if (es && bgp_evpn_is_es_local(es))
				bgp_evpn_es_route_install_uninstall(bgp, es, afi, safi, evp, pi,
								    import);
		}
	}

	return 0;
}

/*
 * Install or uninstall route for appropriate VNIs/ESIs.
 */
/*
 * Every import and unimport of one route goes through here: the selections
 * it marked in the tables whose owner selects at once are done when it ends.
 */
static int install_uninstall_evpn_route(struct bgp *bgp, afi_t afi, safi_t safi,
					const struct prefix *p,
					struct bgp_path_info *pi, int import)
{
	int ret = bgp_evpn_install_uninstall_table(bgp, afi, safi, p, pi, import, true, true);

	bgp_path_dest_selections_check();
	return ret;
}

void bgp_evpn_import_type2_route(struct bgp_path_info *pi, int import)
{
	struct bgp *bgp_evpn;

	bgp_evpn = bgp_get_evpn();
	if (!bgp_evpn)
		return;

	install_uninstall_evpn_route(bgp_evpn, AFI_L2VPN, SAFI_EVPN,
				     &pi->net->rn->p, pi, import);
}

/*
 * The type-5 routes of the prefixes zebra gave bgp_vrf (advertise-subnet):
 * they are in no BGP table of the VRF, zebra_prefixes is their source.
 */
static void bgp_evpn_zebra_prefixes_advertise(struct bgp *bgp_vrf, bool advertise)
{
	struct prefix *p;

	if (!bgp_vrf->evpn_info)
		return;

	darr_foreach_p (bgp_vrf->evpn_info->zebra_prefixes, p) {
		afi_t afi = p->family == AF_INET ? AFI_IP : AFI_IP6;

		if (advertise)
			bgp_evpn_advertise_type5_route(bgp_vrf, NULL, p, NULL, afi, SAFI_UNICAST,
						       0);
		else
			bgp_evpn_withdraw_type5_route(bgp_vrf, NULL, p, afi, SAFI_UNICAST);
	}
}

/*
 * delete and withdraw all ipv4 and ipv6 routes in the vrf table as type-5
 * routes, and those of zebra's prefixes
 */
static void delete_withdraw_vrf_routes(struct bgp *bgp_vrf)
{
	bgp_evpn_zebra_prefixes_advertise(bgp_vrf, false);

	/* Delete ipv4 default route and withdraw from peers */
	if (evpn_default_originate_set(bgp_vrf, AFI_IP, SAFI_UNICAST))
		bgp_evpn_install_uninstall_default_route(bgp_vrf, AFI_IP, SAFI_UNICAST, NULL,
							 false);

	/* delete all ipv4 routes and withdraw from peers */
	if (advertise_type5_routes_bestpath(bgp_vrf, AFI_IP, SAFI_UNICAST) ||
	    advertise_type5_routes_multipath(bgp_vrf, AFI_IP, SAFI_UNICAST))
		bgp_evpn_withdraw_type5_routes(bgp_vrf, AFI_IP, SAFI_UNICAST);

	/* Delete ipv6 default route and withdraw from peers */
	if (evpn_default_originate_set(bgp_vrf, AFI_IP6, SAFI_UNICAST))
		bgp_evpn_install_uninstall_default_route(bgp_vrf, AFI_IP6, SAFI_UNICAST, NULL,
							 false);

	/* delete all ipv6 routes and withdraw from peers */
	if (advertise_type5_routes_bestpath(bgp_vrf, AFI_IP6, SAFI_UNICAST) ||
	    advertise_type5_routes_multipath(bgp_vrf, AFI_IP6, SAFI_UNICAST))
		bgp_evpn_withdraw_type5_routes(bgp_vrf, AFI_IP6, SAFI_UNICAST);

	if (advertise_type5_routes_bestpath(bgp_vrf, AFI_IP, SAFI_MPLS_VPN))
		bgp_evpn_withdraw_type5_routes(bgp_vrf, AFI_IP, SAFI_MPLS_VPN);

	if (advertise_type5_routes_bestpath(bgp_vrf, AFI_IP6, SAFI_MPLS_VPN))
		bgp_evpn_withdraw_type5_routes(bgp_vrf, AFI_IP6, SAFI_MPLS_VPN);
}

/*
 * update and advertise all ipv4 and ipv6 routes in thr vrf table as type-5
 * routes, and those of zebra's prefixes, every attribute from its source.
 * Every source is replayed, bgp_evpn_advertise_type5_route() decides for
 * each whether the VRF originates its route now (bgp_evpn_type5_label()).
 */
void update_advertise_vrf_routes(struct bgp *bgp_vrf)
{
	struct bgp *bgp_evpn = NULL; /* EVPN bgp instance */

	bgp_evpn = bgp_get_evpn();
	if (!bgp_evpn)
		return;

	/* held, the release advertises every source once */
	if (bgp_evpn_hold_note(bgp_vrf, NULL, BGP_EVPN_HOLD_VRF_ADVERTISE))
		return;

	if (advertise_type5_routes_bestpath(bgp_vrf, AFI_IP, SAFI_MPLS_VPN))
		bgp_evpn_advertise_type5_routes(bgp_vrf, AFI_IP, SAFI_MPLS_VPN);

	if (advertise_type5_routes_bestpath(bgp_vrf, AFI_IP6, SAFI_MPLS_VPN))
		bgp_evpn_advertise_type5_routes(bgp_vrf, AFI_IP6, SAFI_MPLS_VPN);

	bgp_evpn_zebra_prefixes_advertise(bgp_vrf, true);

	/* update all ipv4 routes */
	if (advertise_type5_routes_bestpath(bgp_vrf, AFI_IP, SAFI_UNICAST) ||
	    advertise_type5_routes_multipath(bgp_vrf, AFI_IP, SAFI_UNICAST))
		bgp_evpn_advertise_type5_routes(bgp_vrf, AFI_IP, SAFI_UNICAST);

	/* update ipv4 default route and withdraw from peers */
	if (evpn_default_originate_set(bgp_vrf, AFI_IP, SAFI_UNICAST))
		bgp_evpn_install_uninstall_default_route(bgp_vrf, AFI_IP, SAFI_UNICAST, NULL, true);

	/* update all ipv6 routes */
	if (advertise_type5_routes_bestpath(bgp_vrf, AFI_IP6, SAFI_UNICAST) ||
	    advertise_type5_routes_multipath(bgp_vrf, AFI_IP6, SAFI_UNICAST))
		bgp_evpn_advertise_type5_routes(bgp_vrf, AFI_IP6, SAFI_UNICAST);

	/* update ipv6 default route and withdraw from peers */
	if (evpn_default_originate_set(bgp_vrf, AFI_IP6, SAFI_UNICAST))
		bgp_evpn_install_uninstall_default_route(bgp_vrf, AFI_IP6, SAFI_UNICAST, NULL,
							 true);
}

/*
 * Delete and withdraw all type-5 routes  for the RD corresponding to VRF.
 * This is invoked upon VRF RD change. The processing is done only from global
 * table.
 */
static void withdraw_router_id_vrf(struct bgp *bgp_vrf)
{
	/* skip if the RD is configured */
	if (is_vrf_rd_configured(bgp_vrf))
		return;

	/* delete/withdraw ipv4|ipv6 routes as type-5 routes */
	delete_withdraw_vrf_routes(bgp_vrf);
}

static void update_advertise_vni_route(struct bgp *bgp, struct evpn_bd *vpn, struct bgp_dest *dest)
{
	struct bgp_dest *global_dest;
	struct bgp_path_info *pi, *global_pi;
	struct attr *attr;
	afi_t afi = AFI_L2VPN;
	safi_t safi = SAFI_EVPN;

	struct prefix_evpn tmp_evp;
	const struct prefix_evpn *evp =
		(const struct prefix_evpn *)bgp_dest_get_prefix(dest);

	/*
	 * We have already processed type-3 routes.
	 * Process only type-1 and type-2 routes here.
	 */
	if (evp->prefix.route_type != BGP_EVPN_MAC_IP_ROUTE &&
	    evp->prefix.route_type != BGP_EVPN_AD_ROUTE)
		return;

	pi = bgp_evpn_route_get_local_path(bgp, dest, 0);
	if (!pi)
		return;

	/*
	 * VNI table MAC-IP prefixes don't have MAC so make sure it's
	 * set from path info here.
	 */
	if (evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE) {
		if (is_evpn_prefix_ipaddr_none(evp)) {
			/* VNI MAC -> Global */
			evpn_type2_prefix_global_copy(
				&tmp_evp, evp, NULL /* mac */,
				evpn_type2_path_info_get_ip(pi));
		} else {
			/* VNI IP -> Global */
			evpn_type2_prefix_global_copy(
				&tmp_evp, evp, evpn_type2_path_info_get_mac(pi),
				NULL /* ip */);
		}
	} else {
		memcpy(&tmp_evp, evp, sizeof(tmp_evp));
	}

	/* Create route in global routing table using this route entry's
	 * attribute, under the VNI's RD (the caller checked it has one).
	 */
	attr = pi->attr;
	global_dest = bgp_evpn_global_node_get(bgp->rib[afi][safi], afi, safi, &tmp_evp,
					       evpn_bd_held_rd(vpn), NULL);
	assert(global_dest);

	if (evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE) {
		/* Type-2 route */
		update_evpn_route_entry(bgp, vpn, afi, safi, global_dest, attr, NULL /* mac */,
					NULL /* ip */, 1, &global_pi, 0,
					bgp_attr_get_mm_seqnum(attr), false /* setup_sync */,
					NULL /* old_is_sync */);
	} else {
		/* Type-1 route */
		struct bgp_evpn_es *es;
		int route_changed = 0;

		es = bgp_evpn_es_find(&evp->prefix.ead_addr.esi);
		bgp_evpn_mh_route_update(bgp, es, vpn, afi, safi, global_dest,
					 attr, &global_pi, &route_changed);
	}

	/* Schedule for processing and unlock node. */
	bgp_process(bgp, global_dest, global_pi, afi, safi);
	bgp_dest_unlock_node(global_dest);
}

/*
 * Update and advertise local routes for a VNI. Invoked upon router-id/RD
 * change. Note that the processing is done only on the global route table
 * using routes that already exist in the per-VNI table.
 *
 * Each route of the per-VNI table goes on its own: the RT-3 where the
 * flood mode asks for one and the per-VNI table has it, every MAC and IP
 * route in any case. An RT-3 that is not there yet (head-end replication
 * enabled by the same transaction, its origination still to come) is no
 * reason to leave the MAC and IP routes out: nothing else would advertise
 * the route of a host that stays silent.
 */
static void update_advertise_vni_routes(struct bgp *bgp, struct evpn_bd *vpn)
{
	struct prefix_evpn p;
	struct bgp_dest *dest, *global_dest;
	struct bgp_path_info *pi;
	struct attr *attr;
	afi_t afi = AFI_L2VPN;
	safi_t safi = SAFI_EVPN;

	/* held, the release advertises them under the final RD */
	if (bgp_evpn_hold_note(bgp, vpn, BGP_EVPN_HOLD_VNI_ADVERTISE))
		return;

	/* no RD: the local routes stay in the VNI's tables until it has one */
	if (!evpn_bd_held_rd(vpn))
		return;

	/* Locate type-3 route for VNI in the per-VNI table and use its
	 * attributes to create and advertise the type-3 route for this VNI
	 * in the global table.
	 *
	 * RT-3 only if doing head-end replication
	 */
	if (bgp_evpn_vni_flood_mode_get(bgp, vpn)
				== VXLAN_FLOOD_HEAD_END_REPL) {
		build_evpn_type3_prefix(&p, vpn->eth_tag, &vpn->originator_ip);
		dest = evpn_bd_node_lookup(vpn, &p, NULL);
		pi = dest ? bgp_evpn_route_get_local_path(bgp, dest, 0) : NULL;
		if (pi) {
			attr = pi->attr;

			global_dest = bgp_evpn_global_node_get(bgp->rib[afi][safi], afi, safi, &p,
							       evpn_bd_held_rd(vpn), NULL);
			update_evpn_route_entry(bgp, vpn, afi, safi, global_dest, attr,
						NULL /* mac */, NULL /* ip */, 1, &pi, 0,
						bgp_attr_get_mm_seqnum(attr),
						false /* setup_sync */, NULL /* old_is_sync */);

			/* Schedule for processing and unlock node. */
			bgp_process(bgp, global_dest, pi, afi, safi);
			bgp_dest_unlock_node(global_dest);
		}
		if (dest)
			bgp_dest_unlock_node(dest);
	}

	/* Now, walk this VNI's MAC & IP route table and use the route and its
	 * attribute to create and schedule route in global table.
	 */
	for (dest = bgp_table_top(vpn->mac_table); dest;
	     dest = bgp_route_next(dest))
		update_advertise_vni_route(bgp, vpn, dest);

	for (dest = bgp_table_top(vpn->ip_table); dest;
	     dest = bgp_route_next(dest))
		update_advertise_vni_route(bgp, vpn, dest);
}

void bgp_evpn_vni_advertise_global(struct bgp *bgp, struct evpn_bd *vpn)
{
	update_advertise_vni_routes(bgp, vpn);
}

/*
 * Delete (and withdraw) local routes for a VNI - only from the global
 * table. Invoked upon router-id change.
 */
static int delete_withdraw_vni_routes(struct bgp *bgp, struct evpn_bd *vpn)
{
	struct prefix_evpn p;
	struct bgp_dest *global_dest;
	struct bgp_path_info *pi;
	afi_t afi = AFI_L2VPN;
	safi_t safi = SAFI_EVPN;

	/* Delete and withdraw locally learnt type-2 routes (MACIP)
	 * for this VNI - from the global table.
	 */
	delete_global_type2_routes(bgp, vpn);

	/* Remove type-3 route for this VNI from global table. */
	build_evpn_type3_prefix(&p, vpn->eth_tag, &vpn->originator_ip);
	global_dest = bgp_evpn_global_node_lookup(bgp->rib[afi][safi], safi, &p, &vpn->evi->prd,
						  NULL);
	if (global_dest) {
		/* Delete route entry in the global EVPN table. */
		pi = delete_evpn_route_entry(bgp, afi, safi, global_dest,
					     bgp_evpn_publisher_bd(vpn));

		/* Schedule for processing - withdraws to peers happen from
		 * this table.
		 */
		if (pi)
			bgp_process(bgp, global_dest, pi, afi, safi);
		bgp_dest_unlock_node(global_dest);
	}


	delete_global_ead_evi_routes(bgp, vpn);
	return 0;
}

/*
 * Handle router-id change: derive the auto RD of this VNI from the new
 * router-id. Invoked after updating the router-id, before any route is
 * originated.
 */
static void derive_router_id_rd_vni(struct hash_bucket *bucket, struct bgp *bgp)
{
	struct evpn_bd *vpn = (struct evpn_bd *)bucket->data;

	if (!evpn_bd_is_rd_configured(vpn))
		bgp_evpn_derive_auto_rd(bgp, vpn);
}

/*
 * Handle router-id change: originate the local routes of this VNI again,
 * after the RDs and system IPs are derived from the new router-id. Their
 * attributes are computed again from their sources, since the system IP
 * is the next hop of the IRB routes with the system MAC, then every local
 * route of the VNI goes into the global table under the VNI's RD (the new
 * one of an auto RD). A configured RD keeps its routes in place, their
 * attributes still change. A VNI that is not live has no local routes.
 */
static void update_router_id_vni(struct hash_bucket *bucket, struct bgp *bgp)
{
	struct evpn_bd *vpn = (struct evpn_bd *)bucket->data;

	update_routes_for_vni(bgp, vpn);
	update_advertise_vni_routes(bgp, vpn);
}

/*
 * Handle router-id change. Delete and withdraw local routes corresponding
 * to this VNI from peers. Note that this is invoked prior to updating
 * the router-id and is done only on the global route table, the routes
 * are needed in the per-VNI table to re-advertise with new router id.
 */
static void withdraw_router_id_vni(struct hash_bucket *bucket, struct bgp *bgp)
{
	struct evpn_bd *vpn = (struct evpn_bd *)bucket->data;

	/* Skip VNIs with configured RD. */
	if (evpn_bd_is_rd_configured(vpn))
		return;

	delete_withdraw_vni_routes(bgp, vpn);
}

/*
 * The RT-3 of vpn, where vpn is live and its flood mode is head-end
 * replication now (held, the flood walk runs at the release with the
 * final mode).
 */
void bgp_evpn_vni_type3_originate(struct bgp *bgp, struct evpn_bd *vpn)
{
	struct prefix_evpn p;

	if (!evpn_bd_is_live(vpn) ||
	    bgp_evpn_vni_flood_mode_get(bgp, vpn) != VXLAN_FLOOD_HEAD_END_REPL)
		return;
	build_evpn_type3_prefix(&p, vpn->eth_tag, &vpn->originator_ip);
	if (update_evpn_route(bgp, vpn, &p, 0, 0, 0, NULL))
		flog_err(EC_BGP_EVPN_ROUTE_CREATE, "Type3 route creation failure for VNI %u",
			 vpn->vni);
}

static void advertise_withdraw_type3(struct hash_bucket *bucket, void *data)
{
	struct evpn_bd *vpn = bucket->data;
	struct bgp *bgp = data;
	struct prefix_evpn p;
	int flood_control;

	if (!vpn || !evpn_bd_is_live(vpn))
		return;

	zlog_info("L2VPN EVPN BUM handling for VNI %u is %s", vpn->vni,
		  vxlan_flood_control_str(vpn->vxlan_flood_ctrl));

	flood_control = bgp_evpn_vni_flood_mode_get(bgp, vpn);

	/* Create RT-3 for a VNI and schedule for processing and advertisement.
	 * This is invoked upon flooding mode changing to head-end replication.
	 */
	if (flood_control == VXLAN_FLOOD_HEAD_END_REPL) {
		bgp_evpn_vni_type3_originate(bgp, vpn);
	} else {
		/* Delete RT-3 for a VNI and schedule for processing and withdrawal:
		 * the RT-3 is there exactly while the mode is head-end
		 * replication, so every other mode takes a published one away,
		 * PIM-SM as much as disabled (a mode resolved to PIM-SM from
		 * head-end replication leaves no RT-3).
		 * Without one published this finds nothing.
		 */
		build_evpn_type3_prefix(&p, vpn->eth_tag, &vpn->originator_ip);
		delete_evpn_route(bgp, vpn, &p);
	}
}

int bgp_evpn_nlri_keyed_malformed(struct peer *peer, afi_t afi, safi_t safi, struct prefix_evpn *p,
				  struct prefix_rd *prd, uint32_t addpath_id, int psize,
				  enum evpn_nlri_pass pass, struct evpn_nlri_error *err)
{
	snprintfrr(err->text, sizeof(err->text), "NLRI length %d with a whole key, %pFX withdrawn",
		   psize, p);
	if (pass == EVPN_NLRI_APPLY)
		bgp_withdraw(peer, (struct prefix *)p, addpath_id, afi, safi, ZEBRA_ROUTE_BGP,
			     BGP_ROUTE_NORMAL, prd, NULL, 0);
	return EVPN_NLRI_MALFORMED;
}

/*
 * A MAC/IP route is about a host, and an all-zero or a group MAC address
 * (broadcast is one) is no host's. In a VXLAN device's FDB the all-zero MAC
 * stands for the flood list.
 *
 * RFC 7543 1.1 gives a MAC/IP route of the all-zero MAC a meaning of its
 * own, the Unknown MAC Route (RFC 9014 3.5.1 uses it). bgpd does not
 * implement it: whoever does lets that route pass here and keeps it from
 * being installed as a host's.
 */
static bool evpn_type2_mac_is_host(const struct ethaddr *mac)
{
	return !is_zero_mac(mac) && !is_mcast_mac(mac);
}

/*
 * The part of an UPDATE's attributes that one of its routes gives them: the
 * Ethernet segment a MAC/IP route names in its NLRI, and whether that segment
 * is a local one. NULL: the route names none. evpn_nlri_walk() takes it back
 * before every route, the routes of the UPDATE share attr.
 */
static void evpn_nlri_attr_segment_set(struct attr *attr, const esi_t *esi)
{
	uint16_t es_flags = bgp_attr_get_es_flags(attr);

	bgp_attr_set_esi(attr, esi);
	if (esi && bgp_evpn_is_esi_local_and_non_bypass(esi))
		SET_FLAG(es_flags, ATTR_ES_IS_LOCAL);
	else
		UNSET_FLAG(es_flags, ATTR_ES_IS_LOCAL);
	bgp_attr_set_es_flags(attr, es_flags);
}

/*
 * Process received EVPN type-2 route (advertise or withdraw).
 * Returns EVPN_NLRI_MALFORMED with err set when the route is malformed.
 */
static int process_type2_route(struct peer *peer, afi_t afi, safi_t safi, struct attr *attr,
			       uint8_t *pfx, int psize, uint32_t addpath_id,
			       enum evpn_nlri_pass pass, struct evpn_nlri_error *err)
{
	struct prefix_rd prd;
	struct prefix_evpn p = {};
	uint8_t ipaddr_len;
	uint8_t macaddr_len;
	uint8_t ip_bytes;
	bool length_valid;
	/* holds the VNI(s) as in packet */
	mpls_label_t label[BGP_MAX_LABELS] = {};
	uint8_t num_labels = 0;
	uint32_t eth_tag;
	esi_t esi;

	/* Type-2 route should be either 33, 37 or 49 bytes or an
	 * additional 3 bytes if there is a second label (VNI):
	 * RD (8), ESI (10), Eth Tag (4), MAC Addr Len (1),
	 * MAC Addr (6), IP len (1), IP (0, 4 or 16),
	 * MPLS Lbl1 (3), MPLS Lbl2 (0 or 3)
	 */
	length_valid = psize == 33 || psize == 37 || psize == 49 || psize == 36 || psize == 40 ||
		       psize == 52;
	if (psize < EVPN_TYPE2_KEY_SIZE) {
		snprintfrr(err->text, sizeof(err->text), "NLRI length %d", psize);
		return EVPN_NLRI_MALFORMED;
	}

	/* Make prefix_rd */
	prd.family = AF_UNSPEC;
	prd.prefixlen = 64;
	memcpy(&prd.val, pfx, 8);
	pfx += 8;

	/* Make EVPN prefix. */
	p.family = AF_EVPN;
	p.prefixlen = EVPN_ROUTE_PREFIXLEN;
	p.prefix.route_type = BGP_EVPN_MAC_IP_ROUTE;

	/* Ethernet Seg Identifier, set on the attributes once the route is known to be well-formed */
	memcpy(&esi, pfx, sizeof(esi_t));
	pfx += sizeof(esi_t);

	/* Copy Ethernet Tag */
	memcpy(&eth_tag, pfx, 4);
	p.prefix.macip_addr.eth_tag = ntohl(eth_tag);
	pfx += 4;

	/*
	 * The MAC address has 6 octets (RFC 7432 7.2). RFC 9135 9.1.1 names
	 * MAC Address Length 0 on its own: no route held has such a key.
	 */
	macaddr_len = *pfx++;
	if (macaddr_len != ETH_ALEN * 8) {
		snprintfrr(err->text, sizeof(err->text), "MAC address length %u", macaddr_len);
		return EVPN_NLRI_MALFORMED;
	}
	memcpy(&p.prefix.macip_addr.mac.octet, pfx, ETH_ALEN);
	pfx += ETH_ALEN;

	/* Get the IP. */
	ipaddr_len = *pfx++;
	if (ipaddr_len != 0 && ipaddr_len != IPV4_MAX_BITLEN
	    && ipaddr_len != IPV6_MAX_BITLEN) {
		snprintfrr(err->text, sizeof(err->text), "IP address length %u", ipaddr_len);
		return EVPN_NLRI_MALFORMED;
	}
	ip_bytes = ipaddr_len / 8;

	/*
	 * The key ends with the IP address (the list at
	 * bgp_evpn_nlri_keyed_malformed()). An NLRI that ends before it names
	 * no route.
	 */
	if (psize < EVPN_TYPE2_KEY_SIZE + ip_bytes) {
		if (length_valid)
			snprintfrr(err->text, sizeof(err->text),
				   "IP address length %u in an NLRI of %d octets", ipaddr_len,
				   psize);
		else
			snprintfrr(err->text, sizeof(err->text), "NLRI length %d", psize);
		return EVPN_NLRI_MALFORMED;
	}

	if (ip_bytes) {
		p.prefix.macip_addr.ip.ipa_type = (ip_bytes == IPV4_MAX_BYTELEN) ? IPADDR_V4
										 : IPADDR_V6;
		memcpy(&p.prefix.macip_addr.ip.ip.addr, pfx, ip_bytes);
		pfx += ip_bytes;
	}

	/*
	 * Behind the key stand one or two labels. Anything else, a label
	 * that is cut or missing or octets behind the labels, is a malformed
	 * route with a key.
	 */
	if (psize != EVPN_TYPE2_KEY_SIZE + ip_bytes + BGP_LABEL_BYTES &&
	    psize != EVPN_TYPE2_KEY_SIZE + ip_bytes + 2 * BGP_LABEL_BYTES)
		return bgp_evpn_nlri_keyed_malformed(peer, afi, safi, &p, &prd, addpath_id, psize,
						     pass, err);

	/* Get the VNI(s). Stored as bytes here. */
	memcpy(&label[0], pfx, BGP_LABEL_BYTES);
	pfx += BGP_LABEL_BYTES;
	num_labels++;

	/* Do we have a second VNI? */
	if (psize == EVPN_TYPE2_KEY_SIZE + ip_bytes + 2 * BGP_LABEL_BYTES) {
		memcpy(&label[1], pfx, BGP_LABEL_BYTES);
		num_labels++;
	}

	/* Process the route. */
	if (pass == EVPN_NLRI_VALIDATE)
		return 0;

	/*
	 * Well formed but unusable. RFC 4271 section 6.3 wants a route that is
	 * wrong in its meaning logged and ignored, without a NOTIFICATION, so
	 * it is no malformed route. There is no earlier route to withdraw: the
	 * MAC address is part of the key.
	 */
	if (attr && !evpn_type2_mac_is_host(&p.prefix.macip_addr.mac)) {
		flog_warn(EC_BGP_EVPN_ROUTE_INVALID,
			  "%u:%s - Rx EVPN Type-2 NLRI %pFX RD %pRDP: MAC address %pEA is no host's, ignored",
			  peer->bgp->vrf_id, peer->host, &p, &prd, &p.prefix.macip_addr.mac);
		return 0;
	}

	if (attr) {
		evpn_nlri_attr_segment_set(attr, &esi);
		bgp_update(peer, (struct prefix *)&p, addpath_id, attr, afi,
			   safi, ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, &prd,
			   &label[0], num_labels, 0, NULL, NULL);
	} else {
		bgp_withdraw(peer, (struct prefix *)&p, addpath_id, afi, safi,
			     ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, &prd, &label[0],
			     num_labels);
	}
	return 0;
}

/*
 * Process received EVPN type-3 route (advertise or withdraw).
 * Returns EVPN_NLRI_MALFORMED with err set when the route is malformed.
 */
static int process_type3_route(struct peer *peer, afi_t afi, safi_t safi, struct attr *attr,
			       uint8_t *pfx, int psize, uint32_t addpath_id,
			       enum evpn_nlri_pass pass, struct evpn_nlri_error *err)
{
	struct prefix_rd prd;
	struct prefix_evpn p;
	uint8_t ipaddr_len;
	uint32_t eth_tag;

	/* Type-3 route should be either 17 or 29 bytes: RD (8), Eth Tag (4),
	 * IP len (1) and IP (4 or 16).
	 */
	if (psize < EVPN_TYPE3_KEY_SIZE) {
		snprintfrr(err->text, sizeof(err->text), "NLRI length %d", psize);
		return EVPN_NLRI_MALFORMED;
	}

	/* If PMSI is present, log if it is anything other than IR.
	 * Note: We just simply ignore the values as it is not clear if
	 * doing anything else is better.
	 */
	if (attr && pass == EVPN_NLRI_APPLY && bgp_attr_exists(attr, BGP_ATTR_PMSI_TUNNEL)) {
		enum pta_type pmsi_tnl_type = bgp_attr_get_pmsi_tnl_type(attr);

		if (pmsi_tnl_type != PMSI_TNLTYPE_INGR_REPL
		    && pmsi_tnl_type != PMSI_TNLTYPE_PIM_SM) {
			flog_warn(
				EC_BGP_EVPN_PMSI_PRESENT,
				"%u:%s - Rx EVPN Type-3 NLRI with unsupported PTA %d",
				peer->bgp->vrf_id, peer->host, pmsi_tnl_type);
		}
	}

	/* Make prefix_rd */
	prd.family = AF_UNSPEC;
	prd.prefixlen = 64;
	memcpy(&prd.val, pfx, 8);
	pfx += 8;

	/* Make EVPN prefix. */
	memset(&p, 0, sizeof(p));
	p.family = AF_EVPN;
	p.prefixlen = EVPN_ROUTE_PREFIXLEN;
	p.prefix.route_type = BGP_EVPN_IMET_ROUTE;

	/* Copy Ethernet Tag */
	memcpy(&eth_tag, pfx, 4);
	p.prefix.imet_addr.eth_tag = ntohl(eth_tag);
	pfx += 4;

	/* Get the IP. */
	ipaddr_len = *pfx++;

	/* Validate */
	if (ipaddr_len != IPV4_MAX_BITLEN && ipaddr_len != IPV6_MAX_BITLEN) {
		snprintfrr(err->text, sizeof(err->text), "IP address length %u", ipaddr_len);
		return EVPN_NLRI_MALFORMED;
	}
	if (psize < EVPN_TYPE3_KEY_SIZE + (ipaddr_len / 8)) {
		snprintfrr(err->text, sizeof(err->text),
			   "IP address length %u in an NLRI of %d octets", ipaddr_len, psize);
		return EVPN_NLRI_MALFORMED;
	}

	if (ipaddr_len == IPV4_MAX_BITLEN) {
		SET_IPADDR_V4(&p.prefix.imet_addr.ip);
		memcpy(&p.prefix.imet_addr.ip.ip.addr, pfx, IPV4_MAX_BYTELEN);
	} else if (ipaddr_len == IPV6_MAX_BITLEN) {
		SET_IPADDR_V6(&p.prefix.imet_addr.ip);
		IPV6_ADDR_COPY(&p.prefix.imet_addr.ip.ipaddr_v6, pfx);
	}

	if (psize != EVPN_TYPE3_KEY_SIZE + (ipaddr_len / 8))
		return bgp_evpn_nlri_keyed_malformed(peer, afi, safi, &p, &prd, addpath_id, psize,
						     pass, err);

	/* Process the route. */
	if (pass == EVPN_NLRI_VALIDATE)
		return 0;

	/*
	 * RFC 7432 section 11.1: the originating router's IP is an address of
	 * the PE. A zero one is well formed but unusable: it would become a
	 * zero VTEP in zebra's flood list. RFC 4271 section 6.3 wants a route
	 * that is wrong in its meaning logged and ignored, without a
	 * NOTIFICATION, so it is no malformed route. There is no earlier route
	 * to withdraw: the address is part of the key.
	 */
	if (attr && ipaddr_is_zero(&p.prefix.imet_addr.ip)) {
		flog_warn(EC_BGP_EVPN_ROUTE_INVALID,
			  "%u:%s - Rx EVPN Type-3 NLRI with a zero originating router IP, ignored",
			  peer->bgp->vrf_id, peer->host);
		return 0;
	}

	if (attr)
		bgp_update(peer, (struct prefix *)&p, addpath_id, attr, afi,
			   safi, ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, &prd, NULL,
			   0, 0, NULL, NULL);
	else
		bgp_withdraw(peer, (struct prefix *)&p, addpath_id, afi, safi,
			     ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, &prd, NULL, 0);
	return 0;
}

/*
 * Process received EVPN type-5 route (advertise or withdraw).
 * Returns EVPN_NLRI_MALFORMED with err set when the route is malformed. The
 * key of a route with one of the combinations RFC 9136 3.2 forbids can be
 * read: the route held with that key is withdrawn first.
 *
 * Two things are kept apart. mp_unreach says which field of the UPDATE the
 * route stands in, and decides which rules classify it: the combinations
 * of RFC 9136 3.2 are rules for an announcement. attr says whether the
 * route is taken (set) or withdrawn (NULL), and is NULL also for an
 * announcement of an UPDATE that the attributes made a withdrawal. What
 * the NLRI alone shows, ESI and gateway IP both non-zero, is classified
 * without attr. The two combinations with the router MAC need the
 * attributes and are not seen without them.
 */
static int process_type5_route(struct peer *peer, afi_t afi, safi_t safi, struct attr *attr,
			       bool mp_unreach, uint8_t *pfx, int psize, uint32_t addpath_id,
			       enum evpn_nlri_pass pass, struct evpn_nlri_error *err)
{
	struct prefix_rd prd;
	struct prefix_evpn p;
	struct bgp_route_evpn *evpn = XCALLOC(MTYPE_BGP_EVPN_OVERLAY,
					      sizeof(struct bgp_route_evpn));
	uint8_t ippfx_len;
	uint32_t eth_tag;
	mpls_label_t label; /* holds the VNI as in the packet */
	const char *invalid = NULL;

	/* Type-5 route should be 34 or 58 bytes:
	 * RD (8), ESI (10), Eth Tag (4), IP len (1), IP (4 or 16),
	 * GW (4 or 16) and VNI (3).
	 * Note that the IP and GW should both be IPv4 or both IPv6.
	 * The length alone says which: a route of another length has no
	 * key that can be read (the list at
	 * bgp_evpn_nlri_keyed_malformed()).
	 */
	if (psize != 34 && psize != 58) {
		snprintfrr(err->text, sizeof(err->text), "NLRI length %d", psize);
		evpn_overlay_free(evpn);
		return EVPN_NLRI_MALFORMED;
	}

	/* Make prefix_rd */
	prd.family = AF_UNSPEC;
	prd.prefixlen = 64;
	memcpy(&prd.val, pfx, 8);
	pfx += 8;

	/* Make EVPN prefix. */
	memset(&p, 0, sizeof(p));
	p.family = AF_EVPN;
	p.prefixlen = EVPN_ROUTE_PREFIXLEN;
	p.prefix.route_type = BGP_EVPN_IP_PREFIX_ROUTE;

	/* Fetch ESI overlay index */
	memcpy(&evpn->eth_s_id, pfx, sizeof(esi_t));
	pfx += ESI_BYTES;

	/* Fetch Ethernet Tag. */
	memcpy(&eth_tag, pfx, 4);
	p.prefix.prefix_addr.eth_tag = ntohl(eth_tag);
	pfx += 4;

	/* Fetch IP prefix length. */
	ippfx_len = *pfx++;
	if (ippfx_len > IPV6_MAX_BITLEN) {
		snprintfrr(err->text, sizeof(err->text), "IP prefix length %u", ippfx_len);
		evpn_overlay_free(evpn);
		return EVPN_NLRI_MALFORMED;
	}
	p.prefix.prefix_addr.ip_prefix_length = ippfx_len;

	/* Determine IPv4 or IPv6 prefix */
	/* Since the address and GW are from the same family, this just becomes
	 * a simple check on the total size.
	 */
	if (psize == 34) {
		if (ippfx_len > IPV4_MAX_BITLEN) {
			snprintfrr(err->text, sizeof(err->text),
				   "IP prefix length %u in an IPv4 route", ippfx_len);
			evpn_overlay_free(evpn);
			return EVPN_NLRI_MALFORMED;
		}
		SET_IPADDR_V4(&p.prefix.prefix_addr.ip);
		memcpy(&p.prefix.prefix_addr.ip.ipaddr_v4, pfx, 4);
		pfx += 4;
		SET_IPADDR_V4(&evpn->gw_ip);
		memcpy(&evpn->gw_ip.ipaddr_v4, pfx, 4);
		pfx += 4;
	} else {
		SET_IPADDR_V6(&p.prefix.prefix_addr.ip);
		memcpy(&p.prefix.prefix_addr.ip.ipaddr_v6, pfx,
		       IPV6_MAX_BYTELEN);
		pfx += IPV6_MAX_BYTELEN;
		SET_IPADDR_V6(&evpn->gw_ip);
		memcpy(&evpn->gw_ip.ipaddr_v6, pfx, IPV6_MAX_BYTELEN);
		pfx += IPV6_MAX_BYTELEN;
	}

	/* Get the VNI (in MPLS label field). Stored as bytes here. */
	memset(&label, 0, sizeof(label));
	memcpy(&label, pfx, BGP_LABEL_BYTES);

	/*
	 * If in future, we are required to access additional fields,
	 * we MUST increment pfx by BGP_LABEL_BYTES in before reading the next
	 * field
	 */

	/*
	 * RFC 9136 3.2: "A route containing a non-zero GW IP and a non-zero
	 * ESI (at the same time) SHOULD be treat as withdraw", "A route where
	 * ESI, GW IP, MAC, and Label are all zero at the same time SHOULD be
	 * treat as withdraw" and "The route MUST be treat as withdraw in case
	 * of an invalid MAC address" (broadcast or multicast).
	 */
	if (!mp_unreach) {
		bool esi = bgp_evpn_is_esi_valid(&evpn->eth_s_id);
		bool gw = !ipaddr_is_zero(&evpn->gw_ip);

		if (esi && gw)
			invalid = "ESI and gateway IP both non-zero";
		else if (esi)
			evpn->type = OVERLAY_INDEX_ESI;
		else if (gw)
			evpn->type = OVERLAY_INDEX_GATEWAY_IP;
	}
	if (attr) {
		if (is_zero_mac(bgp_attr_get_rmac(attr)) &&
		    !bgp_evpn_is_esi_valid(&evpn->eth_s_id) && ipaddr_is_zero(&evpn->gw_ip) &&
		    label == 0)
			invalid = "ESI, gateway IP, router MAC and label all zero";

		if (is_mcast_mac(bgp_attr_get_rmac(attr)) || is_bcast_mac(bgp_attr_get_rmac(attr)))
			invalid = "multicast or broadcast router MAC";
	}

	/* Process the route. */
	if (attr && !invalid && pass == EVPN_NLRI_APPLY) {
		bgp_update(peer, (struct prefix *)&p, addpath_id, attr, afi,
			   safi, ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, &prd,
			   &label, 1, 0, evpn, NULL);
		return 0;
	}

	if (pass == EVPN_NLRI_APPLY)
		bgp_withdraw(peer, (struct prefix *)&p, addpath_id, afi, safi, ZEBRA_ROUTE_BGP,
			     BGP_ROUTE_NORMAL, &prd, &label, 1);
	evpn_overlay_free(evpn);
	if (!invalid)
		return 0;

	snprintfrr(err->text, sizeof(err->text), "%s, %pFX withdrawn", invalid, &p);
	return EVPN_NLRI_MALFORMED;
}

static void evpn_mpattr_encode_type5(struct stream *s, const struct prefix *p,
				     const struct prefix_rd *prd,
				     mpls_label_t *label, uint8_t num_labels,
				     struct attr *attr)
{
	int len;
	char temp[16];
	const struct evpn_addr *p_evpn_p;
	struct bgp_route_evpn *bre = NULL;

	memset(&temp, 0, sizeof(temp));
	if (p->family != AF_EVPN)
		return;
	p_evpn_p = &(p->u.prefix_evpn);

	if (attr)
		bre = bgp_attr_get_evpn_overlay(attr);

	/* len denites the total len of IP and GW-IP in the route
	   IP and GW-IP have to be both ipv4 or ipv6
	 */
	if (IS_IPADDR_V4(&p_evpn_p->prefix_addr.ip))
		len = 8; /* IP and GWIP are both ipv4 */
	else
		len = 32; /* IP and GWIP are both ipv6 */
	/* Prefix contains RD, ESI, EthTag, IP length, IP, GWIP and VNI */
	stream_putc(s, 8 + 10 + 4 + 1 + len + 3);
	stream_put(s, prd->val, 8);
	if (attr && bre && bre->type == OVERLAY_INDEX_ESI)
		stream_put(s, &bre->eth_s_id, sizeof(esi_t));
	else
		stream_put(s, 0, sizeof(esi_t));
	stream_putl(s, p_evpn_p->prefix_addr.eth_tag);
	stream_putc(s, p_evpn_p->prefix_addr.ip_prefix_length);
	if (IS_IPADDR_V4(&p_evpn_p->prefix_addr.ip))
		stream_put_ipv4(s, p_evpn_p->prefix_addr.ip.ipaddr_v4.s_addr);
	else
		stream_put(s, &p_evpn_p->prefix_addr.ip.ipaddr_v6, 16);
	if (attr && bre && bre->type == OVERLAY_INDEX_GATEWAY_IP) {
		if (IS_IPADDR_V4(&p_evpn_p->prefix_addr.ip))
			stream_put_ipv4(s, bre->gw_ip.ipaddr_v4.s_addr);
		else
			stream_put(s, &(bre->gw_ip.ipaddr_v6), 16);
	} else {
		if (IS_IPADDR_V4(&p_evpn_p->prefix_addr.ip))
			stream_put_ipv4(s, 0);
		else
			stream_put(s, &temp, 16);
	}

	if (num_labels)
		stream_put(s, label, 3);
	else
		stream_put3(s, 0);
}

/*
 * In cases such as 'no advertise-all-vni' and L2 VNI DELETE, we need to
 * pop all the VPN routes present in the bgp_zebra_announce FIFO yet to
 * be processed regardless of VNI is configured or not.
 *
 * NOTE: NO need to pop the VPN routes in two cases
 *  1) In free_vni_entry
 *     - Called by bgp_free()->bgp_evpn_cleanup() or
 *       bgp_delete()->bgp_evpn_cleanup() when terminating.
 *     - Since bgp_delete is called before bgp_free and we pop all the dest
 *       pertaining to bgp under delete.
 *  2) evpn_delete_vni() when user configures "no vni" since the withdraw
 *     of all routes happen in normal cycle.
 */
void bgp_zebra_evpn_pop_items_from_announce_fifo(struct evpn_bd *vpn)
{
	bgp_zebra_announce_drop(NULL, vpn);
}

/*
 * vpn is no longer a VNI of zebra's (zebra deleted it, or EVPN was
 * disabled): it gives back everything it took from zebra's add or going
 * live. Its local routes are withdrawn, what zebra's IRB sets held goes
 * (a VNI back sends it again, bgp_evpn_irb_hold()), both halves of its ES-EVIs
 * end (bgp_evpn_vni_es_evi_end()), it leaves the queue of VNIs to announce and the SVI
 * hash, and a live VNI gives back its reference of the tunnel source (the
 * martian next-hop database). A VNI that is not configured is freed: the
 * caller does not use vpn after.
 */
static bool evpn_bd_relink_l3vni(struct evpn_bd *vpn, struct bgp *at_hand, bool moved);

static void bgp_evpn_vni_zebra_gone(struct bgp *bgp, struct evpn_bd *vpn)
{
	UNSET_FLAG(vpn->flags, EVPN_BD_FLAG_ADD);
	zebra_l2_vni_del(&bm->zebra_l2_vni_head, vpn);

	delete_routes_for_vni(bgp, vpn);
	bgp_evpn_vni_es_evi_end(vpn);
	bgp_evpn_irb_flush(vpn);

	evpn_bd_unlink_from_svi_hash(bgp, vpn);
	vpn->svi_ifindex = 0;

	/* the reference bgp_evpn_local_vni_add() took going live */
	if (evpn_bd_is_live(vpn))
		bgp_tip_del(bgp, &vpn->originator_ip);
	UNSET_FLAG(vpn->flags, EVPN_BD_FLAG_LIVE);
	/* a configured VNI stays: its link follows what zebra no longer binds */
	evpn_bd_relink_l3vni(vpn, NULL, false);

	/* Pop items from bgp_zebra_announce FIFO for any VPN routes pending*/
	bgp_zebra_evpn_pop_items_from_announce_fifo(vpn);
	if (!evpn_bd_is_configured(vpn))
		evpn_bd_free(bgp, vpn);
}

/*
 * Free a VNI entry; iterator function called during cleanup.
 */
static void free_vni_entry(struct hash_bucket *bucket, struct bgp *bgp)
{
	struct evpn_bd *vpn = (struct evpn_bd *)bucket->data;

	delete_all_vni_routes(bgp, vpn);
	evpn_bd_free(bgp, vpn);
}

/*
 * Iterator helper: drain per-VNI route tables (mac_table/ip_table) without
 * freeing the evpn_bd struct itself.  Used during early cleanup so that the
 * imported per-VNI bgp_path_info entries (which reference parent path_info
 * and dest objects in the global EVPN RIB) are reaped before the global
 * EVPN RIB is finalized by bgp_cleanup_routes().
 */
static void drain_vni_routes(struct hash_bucket *bucket, struct bgp *bgp)
{
	struct evpn_bd *vpn = (struct evpn_bd *)bucket->data;

	delete_all_vni_routes(bgp, vpn);
}

/*
 * Drain the per-VNI route tables for every VNI owned by this bgp instance.
 *
 * Per-VNI imported paths (in vpn->mac_table and vpn->ip_table) hold
 * extra->vrfleak->parent references back to BPI/dest objects in the global
 * EVPN RIB.  bgp_cleanup_routes() later finalizes those tables via
 * bgp_table_finish() which forcibly zeroes the dest lock counts and frees the
 * dest nodes, leaving dangling pointers behind.  Reap the per-VNI paths now
 * so that their bgp_path_info_extra_free() can safely unlock parent dests
 * while those parents are still alive; the subsequent bgp_evpn_cleanup() then
 * walks empty per-VNI tables and is a no-op for routes.
 */
void bgp_evpn_cleanup_per_vni_routes(struct bgp *bgp)
{
	if (!bgp->evpn_bd_hash)
		return;

	hash_iterate(bgp->evpn_bd_hash, (void (*)(struct hash_bucket *, void *))drain_vni_routes,
		     bgp);
}

/* Encode a fully qualified user configured route target into an
 * extended community value. Must not be called for wildcard route
 * targets (they have no fully qualified form).
 */
static void bgp_evpn_cfgd_rt_to_eval(const struct bgp_evpn_cfgd_rt *cfgd_rt,
				     struct ecommunity_val *eval)
{
	switch (cfgd_rt->type) {
	case BGP_EVPN_CFGD_RT_TYPE_AS2:
		encode_route_target_as(cfgd_rt->payload.as2_rt.as,
				       cfgd_rt->payload.as2_rt.local_admin, eval, true);
		break;
	case BGP_EVPN_CFGD_RT_TYPE_IP4:
		encode_route_target_ip(&cfgd_rt->payload.ip4_rt.ip,
				       cfgd_rt->payload.ip4_rt.local_admin, eval, true);
		break;
	case BGP_EVPN_CFGD_RT_TYPE_AS4:
		encode_route_target_as4(cfgd_rt->payload.as4_rt.as,
					cfgd_rt->payload.as4_rt.local_admin, eval, true);
		break;
	case BGP_EVPN_CFGD_RT_TYPE_WILDCARD:
	default:
		assert(!"Wildcard or unknown type, callers handle wildcards themselves");
		break;
	}
}

/*
 * Whether a direction of a route-target configuration has the auto route
 * target: never, always, or (NOT_CFGD and ADD_IF_NO_MANUAL, which differ
 * only in the configuration round-trip) unless it has a manual one.
 */
static bool evpn_auto_rt_in(enum bgp_evpn_autort_cfgd mode,
			    struct bgp_evpn_cfgd_rt_slu_head *manual)
{
	if (mode == BGP_EVPN_AUTORT_ADD_NEVER)
		return false;
	if (mode == BGP_EVPN_AUTORT_ADD_ALWAYS)
		return true;
	return bgp_evpn_cfgd_rt_slu_count(manual) == 0;
}

static void evpn_wildcard_rt_add(struct bgp_evpn_effective_wildcard_rt_slu_head *head,
				 uint32_t local_admin_nbo)
{
	struct bgp_evpn_effective_wildcard_rt *wildcard_rt;

	wildcard_rt = bgp_evpn_effective_wildcard_rt_new(local_admin_nbo);
	if (bgp_evpn_effective_wildcard_rt_slu_add(head, wildcard_rt))
		bgp_evpn_effective_wildcard_rt_free(wildcard_rt); /* duplicate */
}

static void evpn_fq_rt_add(struct bgp_evpn_effective_fq_rt_slu_head *head,
			   const struct ecommunity_val *eval)
{
	struct bgp_evpn_effective_fq_rt *fq_rt;

	fq_rt = bgp_evpn_effective_fq_rt_new(eval);
	if (bgp_evpn_effective_fq_rt_slu_add(head, fq_rt))
		bgp_evpn_effective_fq_rt_free(fq_rt); /* duplicate */
}

/*
 * The effective import route targets that rt_config gives an EVPN instance
 * whose auto route target encodes vni (0: none, an IP-VRF without its
 * L3VNI), in the RFC 8365 form where rfc8365, into the empty w and f. The
 * auto import route target is a wildcard route target: it matches any route
 * target carrying the VNI as local admin value, regardless of the AS.
 */
static void evpn_effective_import_rts_fill(struct bgp_evpn_rt_config *rt_config, vni_t vni,
					   bool rfc8365,
					   struct bgp_evpn_effective_wildcard_rt_slu_head *w,
					   struct bgp_evpn_effective_fq_rt_slu_head *f)
{
	struct bgp_evpn_cfgd_rt *cfgd_rt;
	struct ecommunity_val eval;

	if (vni && evpn_auto_rt_in(rt_config->autort_cfgd_import, &rt_config->cfgd_import)) {
		if (rfc8365)
			SET_FLAG(vni, EVPN_AUTORT_VXLAN);
		evpn_wildcard_rt_add(w, htonl(vni));
	}

	frr_each (bgp_evpn_cfgd_rt_slu, &rt_config->cfgd_import, cfgd_rt) {
		if (cfgd_rt->type == BGP_EVPN_CFGD_RT_TYPE_WILDCARD) {
			evpn_wildcard_rt_add(w, htonl(cfgd_rt->payload.wildcard_rt.local_admin));
			continue;
		}
		bgp_evpn_cfgd_rt_to_eval(cfgd_rt, &eval);
		evpn_fq_rt_add(f, &eval);
	}
}

/*
 * The effective export route targets that rt_config gives an EVPN instance
 * of the AS as whose auto route target encodes vni (0: none), into the
 * empty f. The auto export route target is AS:VNI, with only the lower 16
 * bits of the AS: unique across VNIs, the same across the routers of the
 * AS for one VNI. Wildcard route targets never occur here (rejected for
 * export).
 */
static void evpn_effective_export_rts_fill(struct bgp_evpn_rt_config *rt_config, as_t as,
					   vni_t vni, bool rfc8365,
					   struct bgp_evpn_effective_fq_rt_slu_head *f)
{
	struct bgp_evpn_cfgd_rt *cfgd_rt;
	struct ecommunity_val eval;

	if (vni && evpn_auto_rt_in(rt_config->autort_cfgd_export, &rt_config->cfgd_export)) {
		if (rfc8365)
			SET_FLAG(vni, EVPN_AUTORT_VXLAN);
		encode_route_target_as((as & 0xFFFF), vni, &eval, true);
		evpn_fq_rt_add(f, &eval);
	}

	frr_each (bgp_evpn_cfgd_rt_slu, &rt_config->cfgd_export, cfgd_rt) {
		bgp_evpn_cfgd_rt_to_eval(cfgd_rt, &eval);
		evpn_fq_rt_add(f, &eval);
	}
}

static bool evpn_wildcard_rts_same(struct bgp_evpn_effective_wildcard_rt_slu_head *a,
				   struct bgp_evpn_effective_wildcard_rt_slu_head *b)
{
	struct bgp_evpn_effective_wildcard_rt *ra, *rb;

	if (bgp_evpn_effective_wildcard_rt_slu_count(a) !=
	    bgp_evpn_effective_wildcard_rt_slu_count(b))
		return false;
	for (ra = bgp_evpn_effective_wildcard_rt_slu_first(a),
	    rb = bgp_evpn_effective_wildcard_rt_slu_first(b);
	     ra && rb; ra = bgp_evpn_effective_wildcard_rt_slu_next(a, ra),
	    rb = bgp_evpn_effective_wildcard_rt_slu_next(b, rb))
		if (bgp_evpn_effective_wildcard_rt_cmp(ra, rb) != 0)
			return false;
	return true;
}

static bool evpn_fq_rts_same(struct bgp_evpn_effective_fq_rt_slu_head *a,
			     struct bgp_evpn_effective_fq_rt_slu_head *b)
{
	struct bgp_evpn_effective_fq_rt *ra, *rb;

	if (bgp_evpn_effective_fq_rt_slu_count(a) != bgp_evpn_effective_fq_rt_slu_count(b))
		return false;
	for (ra = bgp_evpn_effective_fq_rt_slu_first(a), rb = bgp_evpn_effective_fq_rt_slu_first(b);
	     ra && rb; ra = bgp_evpn_effective_fq_rt_slu_next(a, ra),
	    rb = bgp_evpn_effective_fq_rt_slu_next(b, rb))
		if (bgp_evpn_effective_fq_rt_cmp(ra, rb) != 0)
			return false;
	return true;
}

/*
 * Whether rt_config gives other effective import route targets (auto one of
 * vni, rfc8365) than w and f hold: only then do the imports move.
 */
static bool evpn_import_rts_differ(struct bgp_evpn_rt_config *rt_config, vni_t vni, bool rfc8365,
				   struct bgp_evpn_effective_wildcard_rt_slu_head *w,
				   struct bgp_evpn_effective_fq_rt_slu_head *f)
{
	struct bgp_evpn_effective_wildcard_rt_slu_head want_w;
	struct bgp_evpn_effective_fq_rt_slu_head want_f;
	bool differ;

	bgp_evpn_effective_wildcard_rt_slu_init(&want_w);
	bgp_evpn_effective_fq_rt_slu_init(&want_f);
	evpn_effective_import_rts_fill(rt_config, vni, rfc8365, &want_w, &want_f);
	differ = !evpn_wildcard_rts_same(&want_w, w) || !evpn_fq_rts_same(&want_f, f);
	bgp_evpn_effective_wildcard_rt_list_flush(&want_w);
	bgp_evpn_effective_fq_rt_list_flush(&want_f);
	bgp_evpn_effective_wildcard_rt_slu_fini(&want_w);
	bgp_evpn_effective_fq_rt_slu_fini(&want_f);
	return differ;
}

/* The same for the export route targets: only then do the routes change. */
static bool evpn_export_rts_differ(struct bgp_evpn_rt_config *rt_config, as_t as, vni_t vni,
				   bool rfc8365, struct bgp_evpn_effective_fq_rt_slu_head *f)
{
	struct bgp_evpn_effective_fq_rt_slu_head want_f;
	bool differ;

	bgp_evpn_effective_fq_rt_slu_init(&want_f);
	evpn_effective_export_rts_fill(rt_config, as, vni, rfc8365, &want_f);
	differ = !evpn_fq_rts_same(&want_f, f);
	bgp_evpn_effective_fq_rt_list_flush(&want_f);
	bgp_evpn_effective_fq_rt_slu_fini(&want_f);
	return differ;
}

bool bgp_evpn_l2vni_import_rts_differ(struct evpn_bd *vpn, struct bgp_evpn_rt_config *want,
				      bool rfc8365)
{
	return evpn_import_rts_differ(want, vpn->vni, rfc8365,
				      &vpn->evi->effective_wildcard_import_rts,
				      &vpn->evi->effective_fq_import_rts);
}

bool bgp_evpn_l2vni_export_rts_differ(struct bgp *bgp, struct evpn_bd *vpn,
				      struct bgp_evpn_rt_config *want, bool rfc8365)
{
	return evpn_export_rts_differ(want, bgp->as, vpn->vni, rfc8365,
				      &vpn->evi->effective_fq_export_rts);
}

/*
 * Recompute the effective import route targets of the VRF from its
 * route-target configuration.
 *
 * Auto route target generation is gated on l3vni != 0: the auto route
 * target encodes the VNI, so there is nothing to derive without one.
 * The L3VNI's add and delete regenerate the set, so the auto route
 * target is in it exactly while the VRF has its L3VNI.
 */
static void bgp_evpn_vrf_regenerate_effective_import_rts(struct bgp *bgp_vrf)
{
	bgp_evpn_effective_wildcard_rt_list_flush(&bgp_vrf->effective_wildcard_import_rts);
	bgp_evpn_effective_fq_rt_list_flush(&bgp_vrf->effective_fq_import_rts);
	evpn_effective_import_rts_fill(bgp_vrf->vrf_route_target_config, bgp_vrf->l3vni,
				       bgp_vrf->autort_rfc8365_import,
				       &bgp_vrf->effective_wildcard_import_rts,
				       &bgp_vrf->effective_fq_import_rts);
}

/*
 * Recompute the effective export route targets of the VRF from its
 * route-target configuration. See the import variant above for the
 * l3vni gating of the auto route target. Wildcard route targets never
 * occur here (rejected for export by the CLI).
 */
static void bgp_evpn_vrf_regenerate_effective_export_rts(struct bgp *bgp_vrf)
{
	bgp_evpn_effective_fq_rt_list_flush(&bgp_vrf->effective_fq_export_rts);
	evpn_effective_export_rts_fill(bgp_vrf->vrf_route_target_config, bgp_vrf->as,
				       bgp_vrf->l3vni, bgp_vrf->autort_rfc8365_export,
				       &bgp_vrf->effective_fq_export_rts);
}

/*
 * Recompute the effective import route targets of the L2VNI from its
 * route-target configuration. The wildcard entries are the manually
 * configured wildcard route targets and the auto import route target
 * (which matches any route target carrying the VNI as local admin
 * value, regardless of the AS).
 */
void bgp_evpn_l2vni_regenerate_effective_import_rts(struct bgp *bgp, struct evpn_bd *vpn)
{
	bgp_evpn_effective_wildcard_rt_list_flush(&vpn->evi->effective_wildcard_import_rts);
	bgp_evpn_effective_fq_rt_list_flush(&vpn->evi->effective_fq_import_rts);
	/* the VNI's own format */
	evpn_effective_import_rts_fill(vpn->evi->rt_config, vpn->vni,
				       vpn->evi->autort_rfc8365_import,
				       &vpn->evi->effective_wildcard_import_rts,
				       &vpn->evi->effective_fq_import_rts);
}

/*
 * Recompute the effective export route targets of the L2VNI from its
 * route-target configuration.
 */
void bgp_evpn_l2vni_regenerate_effective_export_rts(struct bgp *bgp, struct evpn_bd *vpn)
{
	bgp_evpn_effective_fq_rt_list_flush(&vpn->evi->effective_fq_export_rts);
	/* the AS of the EVPN instance, the VNI's own format */
	evpn_effective_export_rts_fill(vpn->evi->rt_config, bgp->as, vpn->vni,
				       vpn->evi->autort_rfc8365_export,
				       &vpn->evi->effective_fq_export_rts);
}

static void bgp_evpn_handle_export_rt_change_for_vrf(struct bgp *bgp_vrf)
{
	struct bgp *bgp_evpn = NULL;
	struct listnode *node = NULL;
	struct evpn_bd *vpn = NULL;

	bgp_evpn = bgp_get_evpn();
	if (!bgp_evpn)
		return;

	/* update all type-5 routes */
	update_advertise_vrf_routes(bgp_vrf);

	/* update all type-2 routes */
	for (ALL_LIST_ELEMENTS_RO(bgp_vrf->l2vnis, node, vpn))
		update_routes_for_vni(bgp_evpn, vpn);
}

/*
 * Public functions.
 */

/*
 * withdraw the type-5 route of ip prefix p that originator advertised: the
 * VRF path it was exported from, NULL for zebra's prefix or
 * default-originate (see bgp_evpn_type5_local_path())
 */
void bgp_evpn_withdraw_type5_route(struct bgp *bgp_vrf, const struct bgp_path_info *originator,
				   const struct prefix *p, afi_t afi, safi_t safi)
{
	int ret = 0;
	struct prefix_evpn evp;

	build_type5_prefix_from_ip_prefix(&evp, p);
	ret = delete_evpn_type5_route(bgp_vrf, originator, &evp);
	if (ret)
		flog_err(
			EC_BGP_EVPN_ROUTE_DELETE,
			"%u failed to delete type-5 route for prefix %pFX in vrf %s",
			bgp_vrf->vrf_id, p, vrf_id_to_name(bgp_vrf->vrf_id));
	/*
	 * held: the withdrawal acted at once under the
	 * published state; the release derives the prefix again from its
	 * final sources (bgp_evpn_hold.h)
	 */
	bgp_evpn_hold_note_type5(bgp_vrf, afi, p);
}

/*
 * withdraw all type-5 routes for an address family. Every path that may
 * have been exported is tried: a withdrawal takes only the route of its
 * own source, so one for a path that was not exported changes nothing,
 * while stopping at the first path could miss the exported one (the path
 * list is in best path order only after the prefix's best path run).
 */
void bgp_evpn_withdraw_type5_routes(struct bgp *bgp_vrf, afi_t afi, safi_t safi)
{
	struct bgp_table *table = bgp_vrf->rib[afi][safi];
	struct bgp_rib_iter it;
	struct bgp_dest *dest;
	struct bgp_path_info *pi;
	bool injectable;

	if (!table)
		return;

	for (dest = bgp_rib_first(&it, table); dest; dest = bgp_rib_next(&it)) {
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
			/* Use _non_supp variant for the routes of the VRF:
			 * withdraw must not skip suppressed routes. A route may
			 * have been advertised while unsuppressed and later
			 * re-suppressed. Skipping it would leave stale type-5s
			 * in the EVPN table.
			 */
			if (safi == SAFI_MPLS_VPN)
				injectable = is_route_injectable_into_evpn(bgp_vrf, afi, safi, pi);
			else
				injectable = is_route_injectable_into_evpn_non_supp(bgp_vrf, afi,
										    safi, pi);
			if (!injectable)
				continue;
			bgp_evpn_withdraw_type5_route(bgp_vrf, pi, bgp_dest_get_prefix(dest), afi,
						      safi);
		}
	}
}

/*
 * Walk the VRF unicast RIB and withdraw the Type-5 corresponding to each
 * EVPN-derived VRF-leak source path.
 */
void bgp_evpn_withdraw_imported_type5_leaked_routes(struct bgp *bgp_vrf, afi_t afi)
{
	struct bgp_table *table = bgp_vrf->rib[afi][SAFI_UNICAST];
	struct bgp_dest *dest;
	struct bgp *bgp_evpn = bgp_get_evpn();
	struct bgp_path_info *src_pi;
	int debug = BGP_DEBUG(vpn, VPN_LEAK_FROM_VRF) || BGP_DEBUG(vpn, VPN_LEAK_TO_VRF);

	if (!bgp_evpn) {
		flog_err(EC_BGP_NO_DFLT,
			 "vrf %s: skip EVPN-derived type-5 cleanup for afi %s: EVPN instance is unavailable",
			 bgp_vrf->name_pretty, afi2str(afi));
		return;
	}

	if (!table) {
		zlog_warn("vrf %s: skip EVPN-derived type-5 cleanup for afi %s: unicast RIB is unavailable",
			  bgp_vrf->name_pretty, afi2str(afi));
		return;
	}

	if (debug)
		zlog_debug("vrf %s: withdraw EVPN-derived type-5 routes for afi %s",
			   bgp_vrf->name_pretty, afi2str(afi));

	for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest)) {
		for (src_pi = bgp_dest_get_bgp_path_info(dest); src_pi; src_pi = src_pi->next) {
			/* Direct EVPN imports are never exported as Type-5 routes, so
			 * withdrawing them here is unnecessary.
			 */
			if (src_pi->sub_type == BGP_ROUTE_IMPORTED && src_pi->extra &&
			    src_pi->extra->vrfleak && src_pi->extra->vrfleak->parent &&
			    is_pi_family_evpn(src_pi->extra->vrfleak->parent))
				continue;

			if (!IS_PATH_IMPORTED_FROM_EVPN_TABLE(src_pi))
				continue;

			if (debug)
				zlog_debug("vrf %s: withdraw EVPN-derived type-5 prefix %pFX",
					   bgp_vrf->name_pretty, bgp_dest_get_prefix(dest));
			bgp_evpn_withdraw_type5_route(bgp_vrf, src_pi, bgp_dest_get_prefix(dest),
						      afi, SAFI_UNICAST);
			bgp_path_info_note_set(src_pi, BGP_PATH_EVPN_TYPE5_SKIP_IMPORTED);
		}
	}
}

/*
 * evpn - enable advertisement of default g/w
 */
void bgp_evpn_install_uninstall_default_route(struct bgp *bgp_vrf, afi_t afi, safi_t safi,
					      struct bgp_path_info *originator, bool add)
{
	struct prefix ip_prefix;

	/* form the default prefix 0.0.0.0/0 */
	memset(&ip_prefix, 0, sizeof(ip_prefix));
	ip_prefix.family = afi2family(afi);

	if (add)
		bgp_evpn_advertise_type5_route(bgp_vrf, originator, &ip_prefix, NULL, afi, safi, 0);
	else
		bgp_evpn_withdraw_type5_route(bgp_vrf, originator, &ip_prefix, afi, safi);
}


/*
 * Advertise IP prefix as type-5 route. The afi/safi and src_attr passed
 * to this function correspond to those of the source IP prefix (best
 * path in the case of the attr. In the case of a local prefix (when we
 * are advertising local subnets), the src_attr will be NULL. src_attr is
 * an interned attribute, the caller's: nothing here frees, interns or
 * unsets its members.
 */
void bgp_evpn_advertise_type5_route(struct bgp *bgp_vrf, struct bgp_path_info *originator,
				    const struct prefix *p, const struct attr *src_attr, afi_t afi,
				    safi_t safi, uint32_t addpath_id)
{
	int ret = 0;
	struct prefix_evpn evp;
	struct bgp_labels labels;

	/*
	 * held: every producer of a type-5 route passes
	 * here; the record names the prefix, the release derives it from its
	 * final sources (bgp_evpn_hold_type5_reconcile())
	 */
	if (bgp_evpn_hold_note_type5(bgp_vrf, afi, p))
		return;

	build_type5_prefix_from_ip_prefix(&evp, p);
	/* every origination and update of an IP Prefix route a VRF exports
	 * passes here: one that bgp_vrf does not originate now has no route,
	 * its source stays for the replay. Nothing to withdraw: a source has
	 * a route only while the L3VNI is live, the L3VNI delete withdraws
	 * every route of the VRF first.
	 */
	if (!bgp_evpn_type5_label(bgp_vrf, originator, &labels))
		return;
	ret = update_evpn_type5_route(bgp_vrf, originator, &evp, src_attr, afi, safi, &labels,
				      addpath_id);
	if (ret)
		flog_err(EC_BGP_EVPN_ROUTE_CREATE,
			 "%u: Failed to create type-5 route for prefix %pFX",
			 bgp_vrf->vrf_id, p);
}

bool bgp_evpn_type5_path_exported(struct bgp *bgp_vrf, afi_t afi, safi_t safi,
				  struct bgp_path_info *pi)
{
	/* withdrawn: being removed, or kept by damping as history */
	if (CHECK_FLAG(pi->flags, BGP_PATH_REMOVED | BGP_PATH_HISTORY) ||
	    !is_route_injectable_into_evpn(bgp_vrf, afi, safi, pi))
		return false;
	/* gateway-ip: every path, each its own AddPath route */
	if (advertise_type5_routes_multipath(bgp_vrf, afi, safi))
		return true;
	return advertise_type5_routes_bestpath(bgp_vrf, afi, safi) && bgp_path_is_selected(pi);
}

/* Inject all IPv4/IPv6 prefixes into EVPN as type-5 routes: the paths
 * bgp_evpn_type5_path_exported() names. This is invoked when the
 * advertisement is enabled.
 */
void bgp_evpn_advertise_type5_routes(struct bgp *bgp_vrf, afi_t afi,
				     safi_t safi)
{
	struct bgp_table *table = bgp_vrf->rib[afi][safi];
	struct bgp_rib_iter it;
	struct bgp_dest *dest;
	struct bgp_path_info *pi;

	if (!table)
		return;

	for (dest = bgp_rib_first(&it, table); dest; dest = bgp_rib_next(&it)) {
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
			if (!bgp_evpn_type5_path_exported(bgp_vrf, afi, safi, pi))
				continue;

			bgp_evpn_export_type5_route(bgp_vrf, dest, pi, afi, safi);

			if (safi == SAFI_MPLS_VPN ||
			    advertise_type5_routes_bestpath(bgp_vrf, afi, safi))
				break;
		}
	}
}

static void evpn_vrf_rt_routes_map(struct bgp *bgp_vrf)
{
	/* map VRFs to its RTs and install routes matching this new RT */
	if (is_l3vni_live(bgp_vrf)) {
		bgp_evpn_map_vrf_to_its_rts(bgp_vrf);
		install_routes_for_vrf(bgp_vrf);
	}
}

static void evpn_vrf_rt_routes_unmap(struct bgp *bgp_vrf)
{
	/* uninstall routes from vrf */
	if (is_l3vni_live(bgp_vrf))
		uninstall_routes_for_vrf(bgp_vrf);

	/* Cleanup the RT to VRF mapping */
	bgp_evpn_unmap_vrf_from_its_rts(bgp_vrf);
}

/* Two sorted route target lists hold the same entries. */
static bool vrf_rt_list_same(struct bgp_evpn_cfgd_rt_slu_head *a,
			     struct bgp_evpn_cfgd_rt_slu_head *b)
{
	struct bgp_evpn_cfgd_rt *ra, *rb;

	if (bgp_evpn_cfgd_rt_slu_count(a) != bgp_evpn_cfgd_rt_slu_count(b))
		return false;
	ra = bgp_evpn_cfgd_rt_slu_first(a);
	rb = bgp_evpn_cfgd_rt_slu_first(b);
	while (ra && rb) {
		if (bgp_evpn_cfgd_rt_cmp(ra, rb) != 0)
			return false;
		ra = bgp_evpn_cfgd_rt_slu_next(a, ra);
		rb = bgp_evpn_cfgd_rt_slu_next(b, rb);
	}
	return true;
}

/* The entries of have become those of want, want gets the old ones. */
static void vrf_rt_list_take(struct bgp_evpn_cfgd_rt_slu_head *have,
			     struct bgp_evpn_cfgd_rt_slu_head *want)
{
	struct bgp_evpn_cfgd_rt_slu_head old;
	struct bgp_evpn_cfgd_rt *cfgd_rt;

	bgp_evpn_cfgd_rt_slu_init(&old);
	while ((cfgd_rt = bgp_evpn_cfgd_rt_slu_pop(have)))
		bgp_evpn_cfgd_rt_slu_add(&old, cfgd_rt);
	while ((cfgd_rt = bgp_evpn_cfgd_rt_slu_pop(want)))
		bgp_evpn_cfgd_rt_slu_add(have, cfgd_rt);
	while ((cfgd_rt = bgp_evpn_cfgd_rt_slu_pop(&old)))
		bgp_evpn_cfgd_rt_slu_add(want, cfgd_rt);
	bgp_evpn_cfgd_rt_slu_fini(&old);
}

void bgp_evpn_vrf_rt_policy_apply(struct bgp *bgp_vrf, struct bgp_evpn_rt_config *want,
				  bool rfc8365_import, bool rfc8365_export)
{
	struct bgp_evpn_rt_config *cfg = bgp_vrf->vrf_route_target_config;
	bool import, export, import_moves = false, export_moves = false;

	import = want->autort_cfgd_import != cfg->autort_cfgd_import ||
		 rfc8365_import != bgp_vrf->autort_rfc8365_import ||
		 !vrf_rt_list_same(&want->cfgd_import, &cfg->cfgd_import);
	export = want->autort_cfgd_export != cfg->autort_cfgd_export ||
		 rfc8365_export != bgp_vrf->autort_rfc8365_export ||
		 !vrf_rt_list_same(&want->cfgd_export, &cfg->cfgd_export);
	/*
	 * The configuration is taken where it changed; the imports and the
	 * routes move only where the effective set does: a format bit or a
	 * policy that leaves the auto route target out where manual ones
	 * stand (if-no-manual) changes nothing a route carries or matches.
	 */
	if (import)
		import_moves = evpn_import_rts_differ(want, bgp_vrf->l3vni, rfc8365_import,
						      &bgp_vrf->effective_wildcard_import_rts,
						      &bgp_vrf->effective_fq_import_rts);
	if (export)
		export_moves = evpn_export_rts_differ(want, bgp_vrf->as, bgp_vrf->l3vni,
						      rfc8365_export,
						      &bgp_vrf->effective_fq_export_rts);

	if (import) {
		/* what the old set imported goes once, under the old set */
		if (import_moves)
			evpn_vrf_rt_routes_unmap(bgp_vrf);
		cfg->autort_cfgd_import = want->autort_cfgd_import;
		bgp_vrf->autort_rfc8365_import = rfc8365_import;
		vrf_rt_list_take(&cfg->cfgd_import, &want->cfgd_import);
		bgp_evpn_vrf_regenerate_effective_import_rts(bgp_vrf);
		if (import_moves)
			evpn_vrf_rt_routes_map(bgp_vrf);
	}
	if (export) {
		cfg->autort_cfgd_export = want->autort_cfgd_export;
		bgp_vrf->autort_rfc8365_export = rfc8365_export;
		vrf_rt_list_take(&cfg->cfgd_export, &want->cfgd_export);
		bgp_evpn_vrf_regenerate_effective_export_rts(bgp_vrf);
		/* the routes carry the final set: one update each */
		if (export_moves && is_l3vni_live(bgp_vrf))
			bgp_evpn_handle_export_rt_change_for_vrf(bgp_vrf);
	}
}

void bgp_evpn_vrf_rt2_strip_symmetric_set(struct bgp *bgp_vrf, bool strip)
{
	if (bgp_vrf->evpn_info->rt2_strip_symmetric == strip)
		return;
	bgp_vrf->evpn_info->rt2_strip_symmetric = strip;
	bgp_evpn_vrf_rt2_receive_apply(bgp_vrf);
}

/*
 * Handle change to BGP router id. This is invoked twice by the change
 * handler, first before the router id has been changed and then after
 * the router id has been changed.
 *
 * Every EVPN auto RD (MAC-VRF, IP-VRF, ES fragment) and the IPv4 system IP
 * of advertise-pip come from the EVPN instance's router id, a VRF's own
 * router id is in none of them. So for the EVPN instance the locally
 * originated routes are rebuilt from their sources:
 * - before the change, every route under an auto RD is withdrawn under its
 *   old key: the MAC-VRF routes, the IP-VRF routes (from the VRF's BGP
 *   tables, its default routes and zebra's prefixes) and the ES routes;
 * - after it, the auto RDs of the IP-VRFs and MAC-VRFs and every system
 *   IP are derived again before anything is originated, and the ES
 *   fragments' RDs right before the ES routes, the only routes under them;
 * - then every route is originated from its source with its attributes
 *   computed again, those under a configured RD too: the system IP is the
 *   next hop of some of them.
 */
void bgp_evpn_handle_router_id_update(struct bgp *bgp, int withdraw)
{
	struct listnode *node;
	struct bgp *bgp_vrf;

	if (bgp != bgp_get_evpn())
		return;

	if (withdraw) {
		for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp_vrf))
			withdraw_router_id_vrf(bgp_vrf);
		bgp_evpn_es_handle_router_id_update(bgp, true);
		hash_iterate(bgp->evpn_bd_hash,
			     (void (*)(struct hash_bucket *, void *))withdraw_router_id_vni, bgp);
		return;
	}

	/*
	 * The model's objects first: a configured RD that is the new
	 * router-id:index claims that index, one that is not gives it back,
	 * and a VNI without an index stops publishing before anything is
	 * originated.
	 */
	bgp_model_evpn_router_id_changed(bgp);

	/*
	 * Held: the withdrawal above ran at once under the published RDs; the
	 * derivation and the origination run at the release, with the router
	 * id the transaction ends with.
	 */
	if (bgp_evpn_hold_note(bgp, NULL, BGP_EVPN_HOLD_ROUTER_ID))
		return;

	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp_vrf)) {
		if (!is_vrf_rd_configured(bgp_vrf))
			bgp_evpn_derive_auto_rd_for_vrf(bgp_vrf);
		bgp_evpn_derive_pip(bgp_vrf);
	}
	hash_iterate(bgp->evpn_bd_hash,
		     (void (*)(struct hash_bucket *, void *))derive_router_id_rd_vni, bgp);

	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp_vrf))
		update_advertise_vrf_routes(bgp_vrf);
	/* the ES fragments' RDs are derived again in there, before the
	 * routes of an active ES are originated
	 */
	bgp_evpn_es_handle_router_id_update(bgp, false);
	hash_iterate(bgp->evpn_bd_hash,
		     (void (*)(struct hash_bucket *, void *))update_router_id_vni, bgp);
}

struct vni_gr_walk {
	struct bgp *bgp;
	uint16_t cnt;
};

/*
 * Iterate over all the deferred prefixes in this table
 * and calculate the bestpath.
 */
uint16_t bgp_deferred_path_selection(struct bgp *bgp, afi_t afi, safi_t safi,
				     struct bgp_table *table, uint16_t cnt, struct evpn_bd *vpn,
				     bool evpn_select)
{
	struct bgp_dest *dest = NULL;

	for (dest = bgp_table_top(table);
	     dest && bgp->gr_info[afi][safi].gr_deferred != 0 && cnt < BGP_MAX_BEST_ROUTE_SELECT;
	     dest = bgp_route_next(dest)) {
		if (!CHECK_FLAG(dest->flags, BGP_NODE_SELECT_DEFER))
			continue;

		bgp_dest_defer_end(dest);

		if (evpn_select) {
			struct bgp_path_info *pi = bgp_dest_get_bgp_path_info(dest);

			/*
			 * Mark them all as unsorted and just pass
			 * the first one in to do work on.  Clear
			 * everything since at this point it is
			 * unknown what was or was not done for
			 * all the deferred paths
			 */
			while (pi) {
				bgp_path_select_flags_set(pi, BGP_PATH_UNSORTED);
				pi = pi->next;
			}

			/* its last path can be gone while another user holds dest */
			pi = bgp_dest_get_bgp_path_info(dest);
			if (pi)
				evpn_route_select_install(bgp, vpn, dest, pi);
			/* a local path that came in the wait, and lost now */
			pi = bgp_evpn_route_get_local_path(bgp, dest, 0);
			if (pi) {
				evpn_local_path_judge(bgp, vpn, &dest, pi);
				/* the walk holds it */
				assert(dest);
			}
		} else
			bgp_process_main_one(bgp, dest, afi, safi);

		cnt++;
	}

	/* If iteration stopped before the entire table was traversed then the
	 * node needs to be unlocked.
	 */
	if (dest) {
		bgp_dest_unlock_node(dest);
		dest = NULL;
	}

	return cnt;
}

static void bgp_evpn_handle_deferred_bestpath_per_vni(struct hash_bucket *bucket, void *arg)
{
	struct evpn_bd *vpn = bucket->data;
	struct vni_gr_walk *ctx = arg;
	struct bgp *bgp = ctx->bgp;
	afi_t afi = AFI_L2VPN;
	safi_t safi = SAFI_EVPN;

	/*
	 * Now, walk this VNI's MAC & IP route table and do deferred bestpath
	 * selection
	 */
	if (BGP_DEBUG(graceful_restart, GRACEFUL_RESTART))
		zlog_debug("%s (%u): GR walking IP and MAC table for VNI %u. Deferred paths %d, batch cnt %d",
			   vrf_id_to_name(bgp->vrf_id), bgp->vrf_id, vpn->vni,
			   bgp->gr_info[afi][safi].gr_deferred, ctx->cnt);

	if (!bgp->gr_info[afi][safi].gr_deferred || ctx->cnt >= BGP_MAX_BEST_ROUTE_SELECT)
		return;

	ctx->cnt = bgp_deferred_path_selection(bgp, afi, safi, vpn->mac_table, ctx->cnt, vpn, true);
	ctx->cnt = bgp_deferred_path_selection(bgp, afi, safi, vpn->ip_table, ctx->cnt, vpn, true);
}

void bgp_evpn_handle_deferred_bestpath_for_vnis(struct bgp *bgp, uint16_t cnt)
{
	struct vni_gr_walk ctx;

	/*
	 * GR deferred path selection for SAFI_EVPN runs for any bgp instance
	 * with peers participating in graceful restart, but evpn_bd_hash is only
	 * allocated by bgp_evpn_init() on instances that actually configure
	 * "address-family l2vpn evpn".  Skip non-EVPN instances cleanly
	 * instead of crashing in hash_iterate().
	 */
	if (!bgp->evpn_bd_hash)
		return;

	ctx.bgp = bgp;
	ctx.cnt = cnt;

	hash_iterate(bgp->evpn_bd_hash,
		     (void (*)(struct hash_bucket *,
			       void *))bgp_evpn_handle_deferred_bestpath_per_vni,
		     &ctx);
}
/*
 * Handle change to export RT - update and advertise local routes.
 */
int bgp_evpn_handle_export_rt_change(struct bgp *bgp, struct evpn_bd *vpn)
{
	return update_routes_for_vni(bgp, vpn);
}

void bgp_evpn_handle_vrf_rd_change(struct bgp *bgp_vrf, int withdraw)
{
	if (withdraw)
		delete_withdraw_vrf_routes(bgp_vrf);
	else
		update_advertise_vrf_routes(bgp_vrf);
}

/*
 * Handle change to RD. This is invoked twice by the change handler,
 * first before the RD has been changed and then after the RD has
 * been changed. The first invocation will result in local routes
 * of this VNI being deleted and withdrawn and the next will result
 * in the routes being re-advertised.
 */
void bgp_evpn_handle_rd_change(struct bgp *bgp, struct evpn_bd *vpn, int withdraw)
{
	if (withdraw)
		delete_withdraw_vni_routes(bgp, vpn);
	else
		update_advertise_vni_routes(bgp, vpn);
}

/* "mac-vrf soo" vty handler
 * Handle change to the global MAC-VRF Site-of-Origin:
 *   - Unimport routes with new SoO from VNI/VRF
 *   - Import routes with old SoO into VNI/VRF
 *   - Update SoO on local VNI routes + re-advertise
 */
void bgp_evpn_handle_global_macvrf_soo_change(struct bgp *bgp,
					      struct ecommunity *new_soo)
{
	struct ecommunity *old_soo;

	old_soo = bgp->evpn_info->soo;

	/* cleanup and bail out if old_soo == new_soo */
	if (ecommunity_match(old_soo, new_soo)) {
		ecommunity_free(&new_soo);
		return;
	}

	/* set new_soo */
	bgp->evpn_info->soo = new_soo;

	/* Unimport routes matching the new_soo */
	bgp_filter_evpn_routes_upon_martian_change(bgp, BGP_MARTIAN_SOO);

	/* Reimport routes with old_soo and !new_soo.
	 */
	bgp_reimport_evpn_routes_upon_martian_change(
		bgp, BGP_MARTIAN_SOO, (void *)old_soo, (void *)new_soo);

	/* Update locally originated routes for all L2VNIs */
	hash_iterate(bgp->evpn_bd_hash,
		     (void (*)(struct hash_bucket *, void *))update_routes_for_vni_hash, bgp);

	/* clear old_soo */
	ecommunity_free(&old_soo);
}

/*
 * Install routes for this VNI. Invoked upon change to Import RT.
 */
int bgp_evpn_install_routes(struct bgp *bgp, struct evpn_bd *vpn)
{
	return install_routes_for_vni(bgp, vpn);
}

/*
 * Uninstall all routes installed for this VNI. Invoked upon change
 * to Import RT.
 */
int bgp_evpn_uninstall_routes(struct bgp *bgp, struct evpn_bd *vpn)
{
	return uninstall_routes_for_vni(bgp, vpn);
}

/*
 * TODO: Hardcoded for a maximum of 2 VNIs right now
 */
char *bgp_evpn_label2str(mpls_label_t *label, uint8_t num_labels, char *buf,
			 int len)
{
	vni_t vni1, vni2;

	vni1 = label2vni(label);
	if (num_labels == 2) {
		vni2 = label2vni(label + 1);
		snprintf(buf, len, "%u/%u", vni1, vni2);
	} else
		snprintf(buf, len, "%u", vni1);
	return buf;
}

/*
 * Function to convert evpn route to json format.
 * NOTE: We don't use prefix2str as the output here is a bit different.
 */
void bgp_evpn_route2json(const struct prefix_evpn *p, json_object *json)
{
	char buf1[ETHER_ADDR_STRLEN];
	char buf2[PREFIX2STR_BUFFER];
	uint8_t family;
	uint8_t prefixlen;

	if (!json)
		return;

	json_object_int_add(json, "routeType", p->prefix.route_type);

	switch (p->prefix.route_type) {
	case BGP_EVPN_MAC_IP_ROUTE:
		json_object_int_add(json, "ethTag",
			p->prefix.macip_addr.eth_tag);
		json_object_int_add(json, "macLen", 8 * ETH_ALEN);
		json_object_string_add(json, "mac",
			prefix_mac2str(&p->prefix.macip_addr.mac, buf1,
			sizeof(buf1)));

		if (!is_evpn_prefix_ipaddr_none(p)) {
			family = is_evpn_prefix_ipaddr_v4(p) ? AF_INET :
				AF_INET6;
			prefixlen = (family == AF_INET) ?
				IPV4_MAX_BITLEN : IPV6_MAX_BITLEN;
			inet_ntop(family, &p->prefix.macip_addr.ip.ip.addr,
				buf2, PREFIX2STR_BUFFER);
			json_object_int_add(json, "ipLen", prefixlen);
			json_object_string_add(json, "ip", buf2);
		}
	break;

	case BGP_EVPN_IMET_ROUTE:
		json_object_int_add(json, "ethTag",
			p->prefix.imet_addr.eth_tag);
		family = is_evpn_prefix_ipaddr_v4(p) ? AF_INET : AF_INET6;
		prefixlen = (family == AF_INET) ?  IPV4_MAX_BITLEN :
			IPV6_MAX_BITLEN;
		inet_ntop(family, &p->prefix.imet_addr.ip.ip.addr, buf2,
			PREFIX2STR_BUFFER);
		json_object_int_add(json, "ipLen", prefixlen);
		json_object_string_add(json, "ip", buf2);
	break;

	case BGP_EVPN_IP_PREFIX_ROUTE:
		json_object_int_add(json, "ethTag",
			p->prefix.prefix_addr.eth_tag);
		family = is_evpn_prefix_ipaddr_v4(p) ? AF_INET : AF_INET6;
		inet_ntop(family, &p->prefix.prefix_addr.ip.ip.addr,
			  buf2, sizeof(buf2));
		json_object_int_add(json, "ipLen",
				    p->prefix.prefix_addr.ip_prefix_length);
		json_object_string_add(json, "ip", buf2);
	break;

	default:
	break;
	}
}

/*
 * Encode EVPN prefix in Update (MP_REACH)
 */
void bgp_evpn_encode_prefix(struct stream *s, const struct prefix *p,
			    const struct prefix_rd *prd, mpls_label_t *label,
			    uint8_t num_labels, struct attr *attr,
			    bool addpath_capable, uint32_t addpath_tx_id)
{
	struct prefix_evpn *evp = (struct prefix_evpn *)p;
	int len, ipa_len = 0;

	if (addpath_capable)
		stream_putl(s, addpath_tx_id);

	/* Route type */
	stream_putc(s, evp->prefix.route_type);

	switch (evp->prefix.route_type) {
	case BGP_EVPN_MAC_IP_ROUTE:
		if (is_evpn_prefix_ipaddr_v4(evp))
			ipa_len = IPV4_MAX_BYTELEN;
		else if (is_evpn_prefix_ipaddr_v6(evp))
			ipa_len = IPV6_MAX_BYTELEN;
		/* RD, ESI, EthTag, MAC+len, IP len, [IP], 1 VNI */
		len = 8 + 10 + 4 + 1 + 6 + 1 + ipa_len + 3;
		if (num_labels > 1) /* There are 2 VNIs */
			len += 3;
		stream_putc(s, len);
		stream_put(s, prd->val, 8);   /* RD */
		if (attr)
			stream_put(s, bgp_attr_get_esi(attr), ESI_BYTES);
		else
			stream_put(s, 0, 10);
		stream_putl(s, evp->prefix.macip_addr.eth_tag);	/* Ethernet Tag ID */
		stream_putc(s, 8 * ETH_ALEN); /* Mac Addr Len - bits */
		stream_put(s, evp->prefix.macip_addr.mac.octet, 6); /* Mac Addr */
		stream_putc(s, 8 * ipa_len); /* IP address Length */
		if (ipa_len) /* IP */
			stream_put(s, &evp->prefix.macip_addr.ip.ip.addr,
				   ipa_len);
		/* 1st label is the L2 VNI */
		stream_put(s, label, BGP_LABEL_BYTES);
		/*
		 * Include the 2nd label (L3VNI) if the route has one. A
		 * MAC-only route has one only if a route-map set it, or if it
		 * was received with one.
		 */
		if (num_labels > 1)
			stream_put(s, label + 1, BGP_LABEL_BYTES);
		break;

	case BGP_EVPN_IMET_ROUTE: {
		uint8_t orig_ip_bits = 0;
		/* RFC-7432 IMET NLRI 13 = RD (8) + Ethtag (4) + IP length (1) */
		uint8_t total_bytes = 13; /* Fixed part excluding Originator IP */

		/* If Originator IP, add bytes to sizes */
		if (IS_IPADDR_V4(&evp->prefix.imet_addr.ip)) {
			orig_ip_bits = IPV4_MAX_BITLEN;
			total_bytes += IPV4_MAX_BYTELEN; /* V4 Originator IP */
		} else if (IS_IPADDR_V6(&evp->prefix.imet_addr.ip)) {
			orig_ip_bits = IPV6_MAX_BITLEN;
			total_bytes += IPV6_MAX_BYTELEN; /* V6 Originator IP */
		}

		stream_putc(s, total_bytes);
		stream_put(s, prd->val, 8);		       /* RD */
		stream_putl(s, evp->prefix.imet_addr.eth_tag); /* Ethernet Tag ID */

		stream_putc(s, orig_ip_bits); /* Originator IP address Length - bits */
		if (orig_ip_bits)
			stream_put(s, &evp->prefix.imet_addr.ip.ip, orig_ip_bits / 8);

		break;
	}

	case BGP_EVPN_ES_ROUTE: {
		uint8_t ipaddr_bits = 0;
		/* RFC-7432 ES NLRI 19 = RD (8) + ESI (10) + IP length (1) */
		uint8_t total_bytes = 19; /* Fixed independent of IP family */

		if (IS_IPADDR_V4(&evp->prefix.es_addr.ip)) {
			ipaddr_bits = IPV4_MAX_BITLEN;
			total_bytes += IPV4_MAX_BYTELEN; /* V4 Originator IP */
		} else if (IS_IPADDR_V6(&evp->prefix.es_addr.ip)) {
			ipaddr_bits = IPV6_MAX_BITLEN;
			total_bytes += IPV6_MAX_BYTELEN; /* V6 Originator IP */
		}

		stream_putc(s, total_bytes);
		stream_put(s, prd->val, 8); /* RD */
		stream_put(s, evp->prefix.es_addr.esi.val, 10); /* ESI */
		stream_putc(s, ipaddr_bits); /* Originator IP address Length - bits */
		/* VTEP IP */
		if (ipaddr_bits)
			stream_put(s, &evp->prefix.es_addr.ip.ip, ipaddr_bits / 8);
		else
			flog_err(EC_BGP_EVPN_ROUTE_CREATE,
				 "evpn ES route %pFX created with ip field as empty", evp);

		break;
	}

	case BGP_EVPN_AD_ROUTE:
		/* RD, ESI, EthTag, 1 VNI */
		len = RD_BYTES + ESI_BYTES + EVPN_ETH_TAG_BYTES + BGP_LABEL_BYTES;
		stream_putc(s, len);
		stream_put(s, prd->val, RD_BYTES); /* RD */
		stream_put(s, evp->prefix.ead_addr.esi.val, ESI_BYTES); /* ESI */
		stream_putl(s, evp->prefix.ead_addr.eth_tag); /* Ethernet Tag */
		stream_put(s, label, BGP_LABEL_BYTES);
		break;

	case BGP_EVPN_IP_PREFIX_ROUTE:
		evpn_mpattr_encode_type5(s, p, prd, label, num_labels, attr);
		break;

	default:
		break;
	}
}

/* Seconds between two log lines about malformed EVPN routes of one peer */
#define BGP_EVPN_MALFORMED_LOG_INTERVAL 60

/* The setting malformed-route-handling, see bgp_evpn_private.h */
static enum bgp_evpn_malformed_route_handling evpn_malformed_route_handling;

enum bgp_evpn_malformed_route_handling bgp_evpn_malformed_route_handling_get(void)
{
	return evpn_malformed_route_handling;
}

void bgp_evpn_malformed_route_handling_set(enum bgp_evpn_malformed_route_handling handling)
{
	evpn_malformed_route_handling = handling;
}

const char *bgp_evpn_malformed_route_handling_name(enum bgp_evpn_malformed_route_handling handling)
{
	switch (handling) {
	case EVPN_MALFORMED_WITHDRAW_SINGLE_NLRI:
		return "withdraw-single-nlri";
	case EVPN_MALFORMED_WITHDRAW_UPDATE:
		return "withdraw-update";
	case EVPN_MALFORMED_DISABLE_SAFI:
		return "disable-safi";
	case EVPN_MALFORMED_RESET_SESSION:
		return "reset-session";
	}
	return "";
}

static const char *evpn_malformed_route_action(enum bgp_evpn_malformed_route_handling handling)
{
	switch (handling) {
	case EVPN_MALFORMED_WITHDRAW_SINGLE_NLRI:
		return "that route withdrawn";
	case EVPN_MALFORMED_WITHDRAW_UPDATE:
		return "routes of the UPDATE withdrawn";
	case EVPN_MALFORMED_DISABLE_SAFI:
		return "address family disabled";
	case EVPN_MALFORMED_RESET_SESSION:
		return "session reset";
	}
	return "";
}

/*
 * A malformed EVPN route arrived from peer: count it, say what it was
 * and log that, at most one line a minute per peer. The next line counts
 * the routes left out.
 */
static void evpn_malformed_route_report(struct peer *peer, uint8_t rtype, bool withdraw,
					const struct evpn_nlri_error *err,
					enum bgp_evpn_malformed_route_handling handling,
					struct evpn_nlri_error *what)
{
	int64_t interval = BGP_EVPN_MALFORMED_LOG_INTERVAL * 1000000LL;
	char unlogged[64] = "";

	snprintfrr(what->text, sizeof(what->text), "malformed EVPN type-%u route in %s: %s", rtype,
		   withdraw ? "MP_UNREACH_NLRI" : "MP_REACH_NLRI", err->text);

	peer->evpn_malformed.count++;
	if (peer->evpn_malformed.logged.tv_sec &&
	    monotime_since(&peer->evpn_malformed.logged, NULL) < interval) {
		peer->evpn_malformed.unlogged++;
		return;
	}

	if (peer->evpn_malformed.unlogged)
		snprintfrr(unlogged, sizeof(unlogged), " (%u more not logged)",
			   peer->evpn_malformed.unlogged);
	flog_err(EC_BGP_EVPN_ROUTE_INVALID, "%pBP: %s, %s%s", peer, what->text,
		 evpn_malformed_route_action(handling), unlogged);
	monotime(&peer->evpn_malformed.logged);
	peer->evpn_malformed.unlogged = 0;
}

/*
 * Step to the next EVPN NLRI of a field that ends at lim: *pnt moves past
 * the AddPath id (when addpath) and the route type and length octets, on
 * to the psize octets of the route.
 *
 * Returns BGP_NLRI_PARSE_OK, or an error code when the next route cannot
 * be found (RFC 7606 5.3: "the length of the last NLRI found exceeds the
 * amount of unconsumed data remaining in the attribute"). No setting
 * applies to that, the session is reset.
 */
static int evpn_nlri_next(uint8_t **pnt, const uint8_t *lim, bool addpath, uint32_t *addpath_id,
			  uint8_t *rtype, int *psize)
{
	uint8_t *at = *pnt;

	*addpath_id = 0;
	if (addpath) {
		if (at + BGP_ADDPATH_ID_LEN > lim)
			return BGP_NLRI_PARSE_ERROR_PACKET_OVERFLOW;

		memcpy(addpath_id, at, BGP_ADDPATH_ID_LEN);
		*addpath_id = ntohl(*addpath_id);
		at += BGP_ADDPATH_ID_LEN;
	}

	/* All EVPN NLRI types start with type and length. */
	if (at + 2 > lim)
		return BGP_NLRI_PARSE_ERROR_EVPN_MISSING_TYPE;

	*rtype = *at++;
	*psize = *at++;
	if (at + *psize > lim)
		return BGP_NLRI_PARSE_ERROR_PACKET_OVERFLOW;

	*pnt = at;
	return BGP_NLRI_PARSE_OK;
}

/* The EVPN NLRIs of packet can be told apart up to the end of the field */
static int evpn_nlri_framing_check(struct peer *peer, const struct bgp_nlri *packet)
{
	uint8_t *pnt = packet->nlri;
	uint8_t *lim = pnt + packet->length;
	bool addpath = bgp_addpath_encode_rx(peer, packet->afi, packet->safi);
	uint32_t addpath_id;
	uint8_t rtype;
	int psize;
	int ret;

	for (; pnt < lim; pnt += psize) {
		ret = evpn_nlri_next(&pnt, lim, addpath, &addpath_id, &rtype, &psize);
		if (ret != BGP_NLRI_PARSE_OK)
			return ret;
	}

	return BGP_NLRI_PARSE_OK;
}

/* The validation of the EVPN NLRIs of one UPDATE */
struct evpn_nlri_validation {
	/* The setting, for the log */
	enum bgp_evpn_malformed_route_handling handling;
	/* Malformed routes found */
	unsigned int malformed;
	/* The first of them, for the operator */
	struct evpn_nlri_error first;
};

/*
 * Walks the EVPN NLRIs in the MP_REACH/MP_UNREACH attribute from "packet"
 * and hands each route (type 1-5) to its per-type processor.
 *
 * EVPN_NLRI_VALIDATE changes no route: every malformed route (the list is
 * at bgp_nlri_parse_evpn()) is counted, logged and noted in validation.
 * EVPN_NLRI_APPLY has the processors run bgp_update() / bgp_withdraw()
 * against the shared parent attr and skips the malformed routes, which the
 * validation of the UPDATE reported. Every route starts with the attributes
 * as the UPDATE has them, whatever the route before it was: the one part a
 * processor writes is that of evpn_nlri_attr_segment_set().
 *
 * Returns BGP_NLRI_PARSE_OK, or another error code for an NLRI field that
 * cannot be walked (evpn_nlri_next()).
 */
static int evpn_nlri_walk(struct peer *peer, struct attr *attr, const struct bgp_nlri *packet,
			  bool withdraw, enum evpn_nlri_pass pass,
			  struct evpn_nlri_validation *validation)
{
	uint8_t *pnt = packet->nlri;
	uint8_t *lim = pnt + packet->length;
	afi_t afi = packet->afi;
	safi_t safi = packet->safi;
	bool addpath = bgp_addpath_encode_rx(peer, afi, safi);
	struct attr *route_attr = withdraw ? NULL : attr;
	uint32_t addpath_id;
	uint8_t rtype;
	int psize;
	struct evpn_nlri_error err;
	struct evpn_nlri_error what;
	int ret;

	/* Start processing the NLRI - there may be multiple in the MP_REACH */
	for (; pnt < lim; pnt += psize) {
		ret = evpn_nlri_next(&pnt, lim, addpath, &addpath_id, &rtype, &psize);
		if (ret != BGP_NLRI_PARSE_OK)
			return ret;

		if (route_attr)
			evpn_nlri_attr_segment_set(route_attr, NULL);

		memset(&err, 0, sizeof(err));
		switch (rtype) {
		case BGP_EVPN_MAC_IP_ROUTE:
			ret = process_type2_route(peer, afi, safi, route_attr, pnt, psize,
						  addpath_id, pass, &err);
			break;

		case BGP_EVPN_IMET_ROUTE:
			ret = process_type3_route(peer, afi, safi, route_attr, pnt, psize,
						  addpath_id, pass, &err);
			break;

		case BGP_EVPN_ES_ROUTE:
			ret = bgp_evpn_type4_route_process(peer, afi, safi, route_attr, pnt, psize,
							   addpath_id, pass, &err);
			break;

		case BGP_EVPN_AD_ROUTE:
			ret = bgp_evpn_type1_route_process(peer, afi, safi, route_attr, pnt, psize,
							   addpath_id, pass, &err);
			break;

		case BGP_EVPN_IP_PREFIX_ROUTE:
			ret = process_type5_route(peer, afi, safi, route_attr, withdraw, pnt,
						  psize, addpath_id, pass, &err);
			break;

		default:
			/*
			 * RFC 7606 5.4: "MUST handle routes with unrecognized
			 * NLRI types within that address family by discarding
			 * them"
			 */
			ret = 0;
			break;
		}

		if (ret != EVPN_NLRI_MALFORMED || pass != EVPN_NLRI_VALIDATE)
			continue;

		evpn_malformed_route_report(peer, rtype, withdraw, &err, validation->handling,
					    &what);
		if (!validation->malformed++)
			validation->first = what;
	}

	return BGP_NLRI_PARSE_OK;
}

/*
 * Decide what a received UPDATE does, from its EVPN NLRIs and before a
 * route of any of its fields is taken. reach and unreach are its
 * MP_REACH_NLRI and MP_UNREACH_NLRI when they carry EVPN routes bgpd
 * processes, else NULL. attr is NULL when the attributes already made
 * the UPDATE a withdrawal. A route is classified by the field it stands
 * in all the same, MP_REACH_NLRI or MP_UNREACH_NLRI, never by whether attr
 * is set: an attribute policy (path-attribute treat-as-withdraw) must not
 * hide a malformed route from the count and from the setting.
 *
 * RFC 7606 section 2 defines treat-as-withdraw for "all contained routes"
 * of the UPDATE and 5.1 has a receiver handle an UPDATE with several of
 * the fields that carry routes. Deciding per field, or after the routes in
 * front of the malformed one were taken, let an announcement of the same
 * UPDATE stay or pass the neighbor's prefix limit.
 *
 * First the framing of both fields to their end: an NLRI that runs past
 * its attribute resets the session under every setting (RFC 7606 5.3,
 * 3 (j)), also behind a malformed route, and none is counted then. Then
 * every malformed route (the list is at bgp_nlri_parse_evpn()) is counted
 * and logged, and the setting malformed-route-handling says what the
 * UPDATE does:
 * - withdraw-single-nlri: EVPN_UPDATE_APPLY. The well-formed routes are
 *   taken, a malformed one is skipped and the route held with its key is
 *   withdrawn when the key can be read
 * - withdraw-update: EVPN_UPDATE_WITHDRAW. Every route of every field of
 *   the UPDATE that can be identified is withdrawn, those of the other
 *   address families too
 * - disable-safi: the peer's EVPN routes are deleted and ignored from here
 *   on (RFC 4760 section 7, peer_af_rx_disable()), EVPN_UPDATE_APPLY for
 *   the fields of the other address families
 * - reset-session: EVPN_UPDATE_RESET, the caller sends a NOTIFICATION
 */
enum bgp_evpn_update_disposition bgp_evpn_update_validate(struct peer *peer, struct attr *attr,
							  const struct bgp_nlri *reach,
							  const struct bgp_nlri *unreach)
{
	struct evpn_nlri_validation validation = {
		.handling = bgp_evpn_malformed_route_handling_get(),
	};

	if (reach && evpn_nlri_framing_check(peer, reach) != BGP_NLRI_PARSE_OK)
		return EVPN_UPDATE_RESET;
	if (unreach && evpn_nlri_framing_check(peer, unreach) != BGP_NLRI_PARSE_OK)
		return EVPN_UPDATE_RESET;

	if (unreach)
		evpn_nlri_walk(peer, NULL, unreach, true, EVPN_NLRI_VALIDATE, &validation);
	if (reach)
		evpn_nlri_walk(peer, attr, reach, false, EVPN_NLRI_VALIDATE, &validation);

	if (!validation.malformed)
		return EVPN_UPDATE_APPLY;

	switch (validation.handling) {
	case EVPN_MALFORMED_WITHDRAW_SINGLE_NLRI:
		break;
	case EVPN_MALFORMED_WITHDRAW_UPDATE:
		return EVPN_UPDATE_WITHDRAW;
	case EVPN_MALFORMED_DISABLE_SAFI:
		peer_af_rx_disable(peer, AFI_L2VPN, SAFI_EVPN, validation.first.text);
		break;
	case EVPN_MALFORMED_RESET_SESSION:
		return EVPN_UPDATE_RESET;
	}

	return EVPN_UPDATE_APPLY;
}

/*
 * Parse the EVPN NLRIs of an MP_REACH_NLRI or MP_UNREACH_NLRI attribute and
 * process each route (type 1-5).
 *
 * Malformed EVPN routes. A route is malformed when its route type and
 * length octets are intact, so that the next route can be found, and what
 * the peer put into it is wrong:
 * - type 1: a length other than 25 octets
 * - type 2: a length that is none of 33, 36, 37, 40, 49 and 52 octets, a MAC
 *   Address Length other than 48 (0 included, RFC 9135 9.1.1), an IP
 *   Address Length that is none of 0, 32 and 128, or one that does not fit
 *   the length of the route
 * - type 3: a length other than 17 or 29 octets, an IP Address Length that
 *   is neither 32 nor 128 or does not fit the length of the route
 * - type 4: a length other than 23 or 35 octets, an IP Address Length that
 *   is neither 32 nor 128 or does not fit the length of the route
 * - type 5: a length other than 34 or 58 octets, an IP Prefix Length above
 *   128, or above 32 in a route of 34 octets, and in an MP_REACH_NLRI the
 *   combinations of RFC 9136 3.2: ESI and gateway IP both non-zero, ESI,
 *   gateway IP, router MAC and label all zero, a multicast or broadcast
 *   router MAC
 * In an MP_UNREACH_NLRI only the NLRI counts. Failures of bgpd itself while
 * it installs a well-formed route are not in the list: the per-type
 * processors have no such return.
 *
 * What a malformed route does is decided for its whole UPDATE before this
 * function runs, by bgp_evpn_update_validate() and the setting
 * malformed-route-handling. Here a malformed route is skipped, and the
 * route held with its key is withdrawn when the NLRI holds the whole key.
 * The key of each route type is listed in one place, at
 * bgp_evpn_nlri_keyed_malformed() in bgp_evpn_private.h.
 *
 * Not malformed in this sense:
 * - a well-formed route that is wrong in its meaning: a type 2 route whose
 *   MAC address is no host's, a type 3 route with a zero originating
 *   router's IP address. It is logged and ignored (RFC 4271 6.3)
 * - an NLRI whose length runs past the end of the attribute, or an
 *   attribute that ends inside the type and length octets: the next route
 *   cannot be found, the session is reset under every setting (RFC 7606
 *   5.3, 3 (j))
 * - an unknown route type: discarded (RFC 7606 5.4)
 */
int bgp_nlri_parse_evpn(struct peer *peer, struct attr *attr, const struct bgp_nlri *packet,
			bool withdraw)
{
	return evpn_nlri_walk(peer, attr, packet, withdraw, EVPN_NLRI_APPLY, NULL);
}

/*
 * Map the RTs (configured or automatically derived) of a VRF to the VRF.
 * The mapping will be used during route processing.
 * bgp_vrf: specific bgp vrf instance on which RT is configured
 */
void bgp_evpn_map_vrf_to_its_rts(struct bgp *bgp_vrf)
{
	struct bgp *bgp_evpn;
	struct bgp_evpn_effective_wildcard_rt *wildcard_rt;
	struct bgp_evpn_effective_fq_rt *fq_rt;
	struct bgp_evpn_vrf_wildcard_irt_node *wildcard_irt;
	struct bgp_evpn_vrf_fq_irt_node *fq_irt;

	bgp_evpn = bgp_get_evpn();
	if (!bgp_evpn) {
		flog_err(EC_BGP_NO_DFLT, "vrf import rt map - evpn instance not created yet");
		return;
	}

	frr_each (bgp_evpn_effective_wildcard_rt_slu, &bgp_vrf->effective_wildcard_import_rts,
		  wildcard_rt) {
		/* Wildcard route targets are matched on the local admin
		 * value alone.
		 */
		wildcard_irt = bgp_evpn_lookup_vrf_wildcard_irt_node(bgp_evpn,
								     wildcard_rt->local_admin_nbo);
		if (wildcard_irt && listnode_lookup(wildcard_irt->vrfs, bgp_vrf))
			continue; /* Already mapped. */

		if (!wildcard_irt)
			wildcard_irt =
				bgp_evpn_vrf_wildcard_irt_node_new(bgp_evpn,
								   wildcard_rt->local_admin_nbo);

		/* Add VRF to the list for this RT. */
		listnode_add(wildcard_irt->vrfs, bgp_vrf);
	}

	frr_each (bgp_evpn_effective_fq_rt_slu, &bgp_vrf->effective_fq_import_rts, fq_rt) {
		fq_irt = bgp_evpn_lookup_vrf_fq_irt_node(bgp_evpn, &fq_rt->ecom_val);
		if (fq_irt && listnode_lookup(fq_irt->vrfs, bgp_vrf))
			continue; /* Already mapped. */

		if (!fq_irt)
			fq_irt = bgp_evpn_vrf_fq_irt_node_new(bgp_evpn, &fq_rt->ecom_val);

		/* Add VRF to the list for this RT. */
		listnode_add(fq_irt->vrfs, bgp_vrf);
	}
}

/*
 * Unmap the RTs (configured or automatically derived) of a VRF from the VRF.
 * If there are no other VRFs for a RT, then the RT hash entry is deleted.
 */
void bgp_evpn_unmap_vrf_from_its_rts(struct bgp *bgp_vrf)
{
	struct bgp *bgp_evpn;
	struct bgp_evpn_effective_wildcard_rt *wildcard_rt;
	struct bgp_evpn_effective_fq_rt *fq_rt;
	struct bgp_evpn_vrf_wildcard_irt_node *wildcard_irt;
	struct bgp_evpn_vrf_fq_irt_node *fq_irt;

	bgp_evpn = bgp_get_evpn();
	if (!bgp_evpn) {
		flog_err(EC_BGP_NO_DFLT, "vrf import rt unmap - evpn instance not created yet");
		return;
	}

	frr_each (bgp_evpn_effective_wildcard_rt_slu, &bgp_vrf->effective_wildcard_import_rts,
		  wildcard_rt) {
		/* Wildcard route targets are matched on the local admin
		 * value alone.
		 */
		wildcard_irt = bgp_evpn_lookup_vrf_wildcard_irt_node(bgp_evpn,
								     wildcard_rt->local_admin_nbo);
		if (!wildcard_irt)
			continue; /* Not mapped */

		/* Delete VRF from list for this RT. */
		listnode_delete(wildcard_irt->vrfs, bgp_vrf);

		if (!listnode_head(wildcard_irt->vrfs))
			bgp_evpn_vrf_wildcard_irt_node_free(bgp_evpn, wildcard_irt);
	}

	frr_each (bgp_evpn_effective_fq_rt_slu, &bgp_vrf->effective_fq_import_rts, fq_rt) {
		fq_irt = bgp_evpn_lookup_vrf_fq_irt_node(bgp_evpn, &fq_rt->ecom_val);
		if (!fq_irt)
			continue; /* Not mapped */

		/* Delete VRF from list for this RT. */
		listnode_delete(fq_irt->vrfs, bgp_vrf);

		if (!listnode_head(fq_irt->vrfs))
			bgp_evpn_vrf_fq_irt_node_free(bgp_evpn, fq_irt);
	}
}

/*
 * Map the RTs (configured or automatically derived) of a VNI to the VNI.
 * The mapping will be used during route processing.
 */
void bgp_evpn_map_vni_to_its_rts(struct bgp *bgp, struct evpn_bd *vpn)
{
	struct bgp_evpn_effective_wildcard_rt *wildcard_rt;
	struct bgp_evpn_effective_fq_rt *fq_rt;
	struct bgp_evpn_l2vni_wildcard_irt_node *wildcard_irt;
	struct bgp_evpn_l2vni_fq_irt_node *fq_irt;

	frr_each (bgp_evpn_effective_wildcard_rt_slu, &vpn->evi->effective_wildcard_import_rts,
		  wildcard_rt) {
		/* Wildcard route targets are matched on the local admin
		 * value alone. This is to facilitate using VNI as the RT
		 * for EBGP peering too.
		 */
		wildcard_irt =
			bgp_evpn_lookup_l2vni_wildcard_irt_node(bgp, wildcard_rt->local_admin_nbo);
		if (wildcard_irt && listnode_lookup(wildcard_irt->evis, vpn->evi))
			continue; /* Already mapped. */

		if (!wildcard_irt)
			wildcard_irt =
				bgp_evpn_l2vni_wildcard_irt_node_new(bgp,
								     wildcard_rt->local_admin_nbo);

		/* Add VNI to the hash list for this RT. */
		listnode_add(wildcard_irt->evis, vpn->evi);
	}

	frr_each (bgp_evpn_effective_fq_rt_slu, &vpn->evi->effective_fq_import_rts, fq_rt) {
		fq_irt = bgp_evpn_lookup_l2vni_fq_irt_node(bgp, &fq_rt->ecom_val);
		if (fq_irt && listnode_lookup(fq_irt->evis, vpn->evi))
			continue; /* Already mapped. */

		if (!fq_irt)
			fq_irt = bgp_evpn_l2vni_fq_irt_node_new(bgp, &fq_rt->ecom_val);

		/* Add VNI to the hash list for this RT. */
		listnode_add(fq_irt->evis, vpn->evi);
	}
}

/*
 * Unmap the RTs (configured or automatically derived) of a VNI from the VNI.
 * If there are no other VNIs for a RT, then the RT hash entry is deleted.
 */
void bgp_evpn_unmap_vni_from_its_rts(struct bgp *bgp, struct evpn_bd *vpn)
{
	struct bgp_evpn_effective_wildcard_rt *wildcard_rt;
	struct bgp_evpn_effective_fq_rt *fq_rt;
	struct bgp_evpn_l2vni_wildcard_irt_node *wildcard_irt;
	struct bgp_evpn_l2vni_fq_irt_node *fq_irt;

	frr_each (bgp_evpn_effective_wildcard_rt_slu, &vpn->evi->effective_wildcard_import_rts,
		  wildcard_rt) {
		/* Wildcard route targets are matched on the local admin
		 * value alone.
		 */
		wildcard_irt =
			bgp_evpn_lookup_l2vni_wildcard_irt_node(bgp, wildcard_rt->local_admin_nbo);
		if (!wildcard_irt)
			continue; /* Not mapped */

		/* Delete VNI from list for this RT. */
		listnode_delete(wildcard_irt->evis, vpn->evi);

		if (!listnode_head(wildcard_irt->evis))
			bgp_evpn_l2vni_wildcard_irt_node_free(bgp, wildcard_irt);
	}

	frr_each (bgp_evpn_effective_fq_rt_slu, &vpn->evi->effective_fq_import_rts, fq_rt) {
		fq_irt = bgp_evpn_lookup_l2vni_fq_irt_node(bgp, &fq_rt->ecom_val);
		if (!fq_irt)
			continue; /* Not mapped */

		/* Delete VNI from list for this RT. */
		listnode_delete(fq_irt->evis, vpn->evi);

		if (!listnode_head(fq_irt->evis))
			bgp_evpn_l2vni_fq_irt_node_free(bgp, fq_irt);
	}
}

/*
 * Derive Import RT automatically for VNI and map VNI to RT.
 * The mapping will be used during route processing.
 */
void bgp_evpn_derive_auto_rt_import(struct bgp *bgp, struct evpn_bd *vpn)
{
	bgp_evpn_l2vni_regenerate_effective_import_rts(bgp, vpn);

	/* Map RT to VNI */
	bgp_evpn_map_vni_to_its_rts(bgp, vpn);
}

/*
 * Derive Export RT automatically for VNI.
 */
void bgp_evpn_derive_auto_rt_export(struct bgp *bgp, struct evpn_bd *vpn)
{
	bgp_evpn_l2vni_regenerate_effective_export_rts(bgp, vpn);
}

/*
 * Derive the RD of an IP-VRF automatically: the EVPN instance's router ID,
 * the one the MAC-VRFs' RDs take as well, and a number unique on the PE
 * (RFC 7432 7.9). The VRF's own router ID is no address of the PE: it can
 * be an anycast gateway address every PE has, and all PEs would then share
 * the RD, so that a route reflector keeps one PE's route of a shared
 * prefix only.
 */
void bgp_evpn_derive_auto_rd_for_vrf(struct bgp *bgp)
{
	struct bgp *bgp_evpn = bgp_get_evpn();
	struct in_addr router_id = {};

	if (is_vrf_rd_configured(bgp))
		return;

	if (bgp_evpn)
		router_id = bgp_evpn->router_id;
	/* a model IP-VRF's index is the one its object claims, else none */
	form_auto_rd(router_id, bgp_model_evpn_vrf_rd_index(bgp), &bgp->vrf_prd);
}

/*
 * Derive RD automatically for VNI using passed information - it
 * is of the form RouterId:unique-id-for-vni.
 */
void bgp_evpn_derive_auto_rd(struct bgp *bgp, struct evpn_bd *vpn)
{
	/*
	 * One derivation of an auto RD (form_auto_rd()):
	 * a VNI without an index (none left, or a model object whose index
	 * another holder has) derives no RD, not router-id:0, and originates
	 * nothing (evpn_bd_held_rd()).
	 */
	form_auto_rd(bgp->router_id, vpn->evi->rd_id, &vpn->evi->prd);
	if (vpn->evi->prd_pretty)
		XFREE(MTYPE_BGP_NAME, vpn->evi->prd_pretty);
	UNSET_FLAG(vpn->evi->flags, EVPN_EVI_FLAG_RD_CFGD);
}

/*
 * Whether vpn holds its RD: a configured one, or an auto one with an
 * index. The object of the VNI is asked first: its RD's index may be
 * another holder's (an RD conflict), configured or not.
 */
struct prefix_rd *evpn_bd_held_rd(struct evpn_bd *vpn)
{
	if (!bgp_model_evpn_vni_rd_held(vpn->vni))
		return NULL;
	if (!evpn_bd_is_rd_configured(vpn) && !vpn->evi->rd_id)
		return NULL;
	return &vpn->evi->prd;
}

/*
 * Whether bgp_vrf holds the RD of its IP-VRF: a configured one, or an
 * auto one with the index the IP-VRF object claims
 * (bgp_model_evpn_vrf_rd_index()). An IP-VRF whose RD's index another
 * holder has holds none, configured or not.
 */
struct prefix_rd *bgp_evpn_vrf_held_rd(struct bgp *bgp_vrf)
{
	if (!bgp_model_evpn_vrf_rd_held(bgp_vrf))
		return NULL;
	if (!is_vrf_rd_configured(bgp_vrf) && !bgp_model_evpn_vrf_rd_index(bgp_vrf))
		return NULL;
	return &bgp_vrf->vrf_prd;
}

/* why an object that gives no reason of its own has no RD */
#define EVPN_RD_NONE_NO_INDEX "no free RD index"

const char *evpn_bd_rd_none(struct evpn_bd *vpn, char *buf, size_t size)
{
	if (evpn_bd_held_rd(vpn))
		return NULL;
	if (bgp_model_evpn_vni_rd_none(vpn->vni, buf, size))
		return buf;
	strlcpy(buf, EVPN_RD_NONE_NO_INDEX, size);
	return buf;
}

const char *bgp_evpn_vrf_rd_none(struct bgp *bgp_vrf, char *buf, size_t size)
{
	if (bgp_evpn_vrf_held_rd(bgp_vrf))
		return NULL;
	if (bgp_model_evpn_vrf_rd_none(bgp_vrf, buf, size))
		return buf;
	strlcpy(buf, EVPN_RD_NONE_NO_INDEX, size);
	return buf;
}

void bgp_evpn_rd_json(json_object *json, const char *key, const char *key_none,
		      const struct prefix_rd *rd, enum asnotation_mode asnotation, const char *none)
{
	if (rd)
		json_object_string_addf(json, key, BGP_RD_AS_FORMAT(asnotation), rd);
	else
		json_object_string_add(json, key_none, none);
}

const char *bgp_evpn_rd_text(char *buf, size_t size, const struct prefix_rd *rd,
			     enum asnotation_mode asnotation, const char *none)
{
	if (rd)
		snprintfrr(buf, size, BGP_RD_AS_FORMAT(asnotation), rd);
	else
		snprintfrr(buf, size, "none, %s", none);
	return buf;
}

/*
 * A classic VNI that waited got its RD index (bgp_rd_index.h): its auto RD
 * is derived, and a live VNI advertises its local routes under it, those
 * it kept in its own tables while it had none. The VNI is the EVPN
 * instance's; one that is not (none is, at the end of bgpd) only takes
 * the index.
 */
static void bgp_evpn_vni_rd_index_granted(void *object, uint16_t index)
{
	struct evpn_bd *vpn = object;
	struct bgp *bgp = bgp_get_evpn();

	vpn->evi->rd_id = index;
	if (!bgp || evpn_bd_lookup(bgp, vpn->vni) != vpn || evpn_bd_is_rd_configured(vpn))
		return;
	bgp_evpn_derive_auto_rd(bgp, vpn);
	zlog_info("VNI %u got its RD %pRDP", vpn->vni, &vpn->evi->prd);
	if (evpn_bd_is_live(vpn))
		bgp_evpn_handle_rd_change(bgp, vpn, 0);
}

/*
 * An instance that waited got its RD index (the IP-VRF has an index of
 * its own): the export to VPN derives its RD and route targets from it
 * and exports.
 */
static void bgp_evpn_instance_rd_index_granted(void *object, uint16_t index)
{
	struct bgp *bgp = object;

	bgp->vrf_rd_id = index;
	vpn_handle_router_id_update(bgp, true, false);
	vpn_handle_router_id_update(bgp, false, false);
}

void bgp_evpn_rd_index_init(void)
{
	bgp_rd_index_on_grant(BGP_RD_INDEX_VNI, bgp_evpn_vni_rd_index_granted);
	bgp_rd_index_on_grant(BGP_RD_INDEX_INSTANCE, bgp_evpn_instance_rd_index_granted);
}

/*
 * Lookup L3-VNI
 */
bool bgp_evpn_lookup_l3vni_l2vni_table(vni_t vni)
{
	struct list *inst = bm->bgp;
	struct listnode *node;
	struct bgp *bgp_vrf;

	for (ALL_LIST_ELEMENTS_RO(inst, node, bgp_vrf)) {
		if (bgp_vrf->l3vni == vni)
			return true;
	}

	return false;
}

/*
 * Lookup VNI.
 */
struct evpn_bd *evpn_bd_lookup(struct bgp *bgp, vni_t vni)
{
	struct evpn_bd *vpn;
	struct evpn_bd tmp;

	memset(&tmp, 0, sizeof(tmp));
	tmp.vni = vni;
	vpn = hash_lookup(bgp->evpn_bd_hash, &tmp);
	return vpn;
}

/* vpn, linked to none, linked to the IP-VRF of bgp_vrf. */
static void evpn_bd_link_to_l3vni(struct evpn_bd *vpn, struct bgp *bgp_vrf)
{
	/* associate the vpn to the bgp_vrf instance */
	vpn->bgp_vrf = bgp_lock(bgp_vrf);
	listnode_add_sort(bgp_vrf->l2vnis, vpn);

	bgp_evpn_es_evi_vrf_ref(vpn);
}

/*
 * The gateway IPs of prefix routes of bgp_vrf that a MAC/IP route of vpn
 * makes known, imported or local, checked again: vpn was linked to the
 * IP-VRF of bgp_vrf, is linked to it now, or its SVI changed.
 */
static void evpn_bd_gateways_reevaluate(struct evpn_bd *vpn, struct bgp *bgp_vrf)
{
	struct bgp_dest *dest;

	if (!evpn_resolve_overlay_index())
		return;
	for (dest = bgp_table_top(vpn->ip_table); dest; dest = bgp_route_next(dest))
		bgp_evpn_gateway_ip_reevaluate(vpn, bgp_vrf,
					       (const struct prefix_evpn *)bgp_dest_get_prefix(
						       dest));
}

/*
 * vpn's link follows the configuration and what bgpd has published
 * (bgp_evpn_bd_link.h). The only place that makes a link, called at every
 * event that can change the answer: the VNI made, zebra's add and delete
 * of it, an L3VNI published. A withdrawn L3VNI ends the links of its
 * instance's list itself, the end of a VNI its own. at_hand is an instance
 * the caller has that may be the IP-VRF's, NULL for none. moved: the SVI
 * or its VRF changed, the gateway IPs are checked again also where the
 * link stays. Whether the link changed.
 */
static bool evpn_bd_relink_l3vni(struct evpn_bd *vpn, struct bgp *at_hand, bool moved)
{
	struct bgp *held = vpn->bgp_vrf, *wanted;
	struct bgp_evpn_bd_link_out out;
	bool changed;

	if (bgp_model_evpn_bd_link(vpn, at_hand, &wanted) != BGP_EVPN_BD_LINK_OK)
		wanted = NULL;
	out = bgp_evpn_bd_link_step(held, wanted);
	changed = out.n > 0;
	if (!changed && !moved)
		return false;
	/* the link that ends may have the last reference, held is not looked at after its unlock */
	if (held)
		bgp_lock(held);
	for (int k = 0; k < out.n; k++) {
		switch (out.actions[k]) {
		case BGP_EVPN_BD_LINK_DO_UNLINK:
			evpn_bd_unlink_from_l3vni(vpn);
			break;
		case BGP_EVPN_BD_LINK_DO_LINK:
			evpn_bd_link_to_l3vni(vpn, wanted);
			break;
		}
	}
	if (held) {
		evpn_bd_gateways_reevaluate(vpn, held);
		bgp_unlock(held);
	}
	if (changed && wanted)
		evpn_bd_gateways_reevaluate(vpn, wanted);
	return changed;
}

/* the last incarnation given (bgp_evpn_incarnation_next()) */
static uint64_t bgp_evpn_incarnation_last;

uint64_t bgp_evpn_incarnation_next(void)
{
	assert(bgp_evpn_incarnation_last < UINT64_MAX);
	return ++bgp_evpn_incarnation_last;
}

/*
 * Create a new vpn - invoked upon configuration or zebra notification.
 */
struct evpn_bd *evpn_bd_new(struct bgp *bgp, vni_t vni, struct ipaddr *originator_ip,
			    vrf_id_t tenant_vrf_id, struct in_addr mcast_grp, ifindex_t svi_ifindex)
{
	struct evpn_bd *vpn;

	vpn = XCALLOC(MTYPE_EVPN_BD, sizeof(struct evpn_bd));
	vpn->incarnation = bgp_evpn_incarnation_next();

	/* Set values - RD and RT set to defaults. */
	vpn->vni = vni;
	vpn->originator_ip = *originator_ip;
	vpn->tenant_vrf_id = tenant_vrf_id;
	vpn->mcast_grp = mcast_grp;
	vpn->svi_ifindex = svi_ifindex;
	vpn->vxlan_flood_ctrl = VXLAN_FLOOD_INHERIT_GLOBAL;

	/* its EVI, before its RD and route targets are derived */
	vpn->evi = XCALLOC(MTYPE_EVPN_EVI, sizeof(struct evpn_evi));
	vpn->evi->bd = vpn;

	/* Initialize the route-target configuration and effective lists */
	vpn->evi->rt_config = bgp_evpn_rt_config_new();
	bgp_evpn_effective_wildcard_rt_slu_init(&vpn->evi->effective_wildcard_import_rts);
	bgp_evpn_effective_fq_rt_slu_init(&vpn->evi->effective_fq_import_rts);
	bgp_evpn_effective_fq_rt_slu_init(&vpn->evi->effective_fq_export_rts);
	/* the object of the VNI claims the index of its auto RD (bgp_model_evpn.c) */
	/* a new VNI takes the format of its instance */
	vpn->evi->autort_rfc8365_import = bgp->autort_rfc8365_import;
	vpn->evi->autort_rfc8365_export = bgp->autort_rfc8365_export;
	derive_rd_rt_for_vni(bgp, vpn);

	/* Initialize EVPN route tables. */
	vpn->ip_table = bgp_table_init(bgp, AFI_L2VPN, SAFI_EVPN);
	vpn->ip_table->owner_selects = true;
	vpn->mac_table = bgp_table_init(bgp, AFI_L2VPN, SAFI_EVPN);
	vpn->mac_table->owner_selects = true;
	bgp_evpn_irb_init(vpn);

	/* Add to hash */
	(void)hash_get(bgp->evpn_bd_hash, vpn, hash_alloc_intern);

	bgp_evpn_remote_ip_hash_init(vpn);
	evpn_bd_link_to_svi_hash(bgp, vpn);

	/* add to l2vni list on corresponding vrf */
	evpn_bd_relink_l3vni(vpn, NULL, false);

	bgp_evpn_vni_es_init(vpn);

	QOBJ_REG(vpn, evpn_bd);
	return vpn;
}

/*
 * Free a given VPN - called in multiple scenarios such as zebra
 * notification, configuration being deleted, advertise-all-vni disabled etc.
 * This just frees appropriate memory, caller should have taken other
 * needed actions.
 */
void evpn_bd_free(struct bgp *bgp, struct evpn_bd *vpn)
{
	bgp_evpn_remote_ip_hash_destroy(vpn, false);
	bgp_evpn_vni_es_cleanup(vpn);
	evpn_bd_unlink_from_l3vni(vpn);
	bgp_table_unlock(vpn->ip_table);
	bgp_table_unlock(vpn->mac_table);
	bgp_evpn_irb_fini(vpn);
	bgp_evpn_unmap_vni_from_its_rts(bgp, vpn);
	bgp_evpn_rt_config_free(vpn->evi->rt_config);
	vpn->evi->rt_config = NULL;
	bgp_evpn_effective_wildcard_rt_list_flush(&vpn->evi->effective_wildcard_import_rts);
	bgp_evpn_effective_wildcard_rt_slu_fini(&vpn->evi->effective_wildcard_import_rts);
	bgp_evpn_effective_fq_rt_list_flush(&vpn->evi->effective_fq_import_rts);
	bgp_evpn_effective_fq_rt_slu_fini(&vpn->evi->effective_fq_import_rts);
	bgp_evpn_effective_fq_rt_list_flush(&vpn->evi->effective_fq_export_rts);
	bgp_evpn_effective_fq_rt_slu_fini(&vpn->evi->effective_fq_export_rts);
	/* the holder of the RD index is the bridge domain */
	bgp_rd_index_release(vpn->evi->rd_id, vpn);
	evpn_bd_unlink_from_svi_hash(bgp, vpn);
	hash_release(bgp->evpn_bd_hash, vpn);
	if (vpn->evi->prd_pretty)
		XFREE(MTYPE_BGP_NAME, vpn->evi->prd_pretty);
	/* the EVI last: the ES cleanup above reads its RD */
	XFREE(MTYPE_EVPN_EVI, vpn->evi);
	QOBJ_UNREG(vpn);
	XFREE(MTYPE_EVPN_BD, vpn);
}

/*
 * Import evpn route from global table to VNI/VRF/ESI.
 */
int bgp_evpn_import_route(struct bgp *bgp, afi_t afi, safi_t safi,
			  const struct prefix *p, struct bgp_path_info *pi)
{
	return install_uninstall_evpn_route(bgp, afi, safi, p, pi, 1);
}

/*
 * Unimport evpn route from VNI/VRF/ESI.
 */
int bgp_evpn_unimport_route(struct bgp *bgp, afi_t afi, safi_t safi,
			    const struct prefix *p, struct bgp_path_info *pi)
{
	return install_uninstall_evpn_route(bgp, afi, safi, p, pi, 0);
}

/*
 * Export IPv[46] unicast or VPN route as EVPN type-5 route.
 */
void bgp_evpn_export_type5_route(struct bgp *bgp, struct bgp_dest *dest, struct bgp_path_info *pi,
				 afi_t afi, safi_t safi)
{
	/* For addpath we need to have valid TX addpath IDs when exporting to
	 * EVPN (well, at least the ID for ALL strategy). Those will be used as
	 * the RX ID in the EVPN paths, helping identifying them for withdraws.
	 * Such IDs are populated after bestpath selection, which is a bummer
	 * for us. Force populate those.
	 */
	bgp_addpath_update_ids(bgp, dest, afi, safi);

	bgp_evpn_export_type5_path(bgp, dest, pi, afi, safi,
				   safi == SAFI_MPLS_VPN
					   ? 0
					   : bgp_evpn_addpath_id_for_path(bgp, pi, afi));
}

/*
 * Export pi of dest as an IP prefix route through bgp's export map of the
 * family: every producer passes here. The map's set clauses make members
 * of its copy of the attribute that no one else holds: interned, they
 * belong to the interned attribute, which goes with the call, so none
 * outlives an exit (a hold, an L3VNI that is not live, an unchanged
 * route), and none is freed under the advertisement.
 */
void bgp_evpn_export_type5_path(struct bgp *bgp, struct bgp_dest *dest, struct bgp_path_info *pi,
				afi_t afi, safi_t safi, uint32_t addpath_id)
{
	const struct prefix *prefix = bgp_dest_get_prefix(dest);
	route_map_result_t ret;
	struct bgp_path_info tmp_pi;
	struct bgp_path_info_extra tmp_pie;
	struct attr tmp_attr, *attr_new;

	if (!bgp->adv_cmd_rmap[afi][safi].map) {
		bgp_evpn_advertise_type5_route(bgp, pi, prefix, pi->attr, afi, safi, addpath_id);
		return;
	}

	bgp_attr_dup_into(&tmp_attr, pi->attr);

	/* Fill temp path_info */
	prep_for_rmap_apply(&tmp_pi, &tmp_pie, dest, pi, pi->peer, NULL, &tmp_attr);
	RESET_FLAG(tmp_attr.rmap_change_flags);

	ret = route_map_apply(bgp->adv_cmd_rmap[afi][safi].map, prefix, &tmp_pi);
	if (ret == RMAP_DENYMATCH) {
		bgp_attr_flush(&tmp_attr);
		/*
		 * the map denies the source now: a route
		 * it published under a permit before goes (as the best path
		 * change does, bgp_process_evpn_route_injection()). Every caller
		 * that exports a source again (an updated static, an
		 * aggregate, the release of the EVPN hold) thereby withdraws a
		 * route the map no longer admits; one never published is not
		 * found.
		 */
		bgp_evpn_withdraw_type5_route(bgp, pi, prefix, afi, safi);
		return;
	}
	attr_new = bgp_attr_intern(&tmp_attr);
	bgp_evpn_advertise_type5_route(bgp, pi, prefix, attr_new, afi, safi, addpath_id);
	bgp_attr_unintern(&attr_new);
}

/*
 * Unexport IPv[46] unicast or VPN route from EVPN.
 */
void bgp_evpn_unexport_type5_route(struct bgp *bgp, const struct bgp_dest *dest,
				   const struct bgp_path_info *pi, afi_t afi, safi_t safi)
{
	bgp_evpn_withdraw_type5_route(bgp, pi, bgp_dest_get_prefix(dest), afi, safi);
}

/* Refresh previously-discarded EVPN routes carrying "self" MAC-VRF SoO.
 * Walk global EVPN rib + import remote routes with old_soo && !new_soo.
 */
void bgp_reimport_evpn_routes_upon_macvrf_soo_change(struct bgp *bgp,
						     struct ecommunity *old_soo,
						     struct ecommunity *new_soo)
{
	struct bgp_rd_iter rd_it;
	afi_t afi;
	safi_t safi;
	struct bgp_dest *dest;
	struct bgp_table *table;
	struct bgp_path_info *pi;
	struct bgp_path_walk walk;

	afi = AFI_L2VPN;
	safi = SAFI_EVPN;

	/* EVPN routes are a 2-level table: outer=prefix_rd, inner=prefix_evpn.
	 * A remote route could have any RD, so we need to walk them all.
	 */
	for (table = bgp_rd_first(&rd_it, bgp->rib[afi][safi]); table;
	     table = bgp_rd_next(&rd_it)) {
		for (dest = bgp_table_top(table); dest;
		     dest = bgp_route_next(dest)) {
			const struct prefix *p;
			struct prefix_evpn *evp;

			p = bgp_dest_get_prefix(dest);
			evp = (struct prefix_evpn *)p;

			/* the import can move the path and the local one of its MAC in the list */
			bgp_path_walk_start(&walk, dest);
			while ((pi = bgp_path_walk_next(&walk))) {
				bool old_soo_fnd = false;
				bool new_soo_fnd = false;

				/* Only consider routes learned from peers */
				if (!(pi->type == ZEBRA_ROUTE_BGP &&
				      pi->sub_type == BGP_ROUTE_NORMAL))
					continue;

				if (!CHECK_FLAG(pi->flags, BGP_PATH_VALID))
					continue;

				old_soo_fnd = evpn_route_of_macvrf_soo(pi, evp, old_soo);
				new_soo_fnd = evpn_route_of_macvrf_soo(pi, evp, new_soo);

				if (old_soo_fnd && !new_soo_fnd) {
					if (bgp_debug_update(pi->peer, p, NULL,
							     1)) {
						struct bgp_debug_vrf dv = bgp_dest_debug_vrf(dest);
						char attr_str[BUFSIZ] = {0};

						bgp_dump_attr(pi->attr,
							      attr_str, BUFSIZ);

						zlog_debug(
							"mac-vrf soo changed: evaluating reimport of prefix (%s:%u:%u)%pBD with attr %s",
							dv.name, dv.id, dv.table_id, dest,
							attr_str);
					}

					bgp_evpn_import_route(bgp, afi, safi, p,
							      pi);
				}
			}
		}
	}
}

/* Filter learned (!local) EVPN routes carrying "self" attributes.
 * Walk the Global EVPN loc-rib unimporting martian routes from the appropriate
 * L2VNIs (MAC-VRFs) / L3VNIs (IP-VRFs), and deleting them from the Global
 * loc-rib when applicable (based on martian_type).
 * This function is the handler for new martian entries, which is triggered by
 * events occurring on the local system,
 * e.g.
 * - New VTEP-IP
 *   + bgp_zebra_process_local_vni
 *   + bgp_zebra_process_local_l3vni
 * - New MAC-VRF Site-of-Origin
 *   + bgp_evpn_handle_global_macvrf_soo_change
 * This will likely be extended in the future to cover these events too:
 * - New Interface IP
 *   + bgp_interface_address_add
 * - New Interface MAC
 *   + bgp_ifp_up
 *   + bgp_ifp_create
 * - New RMAC
 *   + bgp_zebra_process_local_l3vni
 */
static void bgp_evpn_log_martian_discard(struct bgp *bgp, struct bgp_path_info *pi,
					 struct bgp_dest *dest, const struct prefix *p,
					 enum bgp_martian_type martian_type)
{
	/* Only do expensive string formatting if debug or trace is enabled. */
	if (!bgp_debug_update(pi->peer, p, NULL, 1) &&
	    !frrtrace_enabled(frr_bgp, upd_attr_discarded_due_to_martian))
		return;

	char attr_str[BUFSIZ] = { 0 };
	char prefix_str[PREFIX2STR_BUFFER] = { 0 };

	bgp_dump_attr(pi->attr, attr_str, sizeof(attr_str));
	prefix2str(p, prefix_str, sizeof(prefix_str));

	if (bgp_debug_update(pi->peer, p, NULL, 1)) {
		struct bgp_debug_vrf dv = bgp_dest_debug_vrf(dest);

		zlog_debug("(%s:%u:%u)%pBD with attr %s - DISCARDED due to Martian/%s", dv.name,
			   dv.id, dv.table_id, dest, attr_str,
			   bgp_martian_type2str(martian_type));
	}

	frrtrace(4, frr_bgp, upd_attr_discarded_due_to_martian, bgp->vrf_id, prefix_str, attr_str,
		 bgp_martian_type2str(martian_type));
}

void bgp_filter_evpn_routes_upon_martian_change(
	struct bgp *bgp, enum bgp_martian_type martian_type)
{
	struct bgp_rd_iter rd_it;
	afi_t afi;
	safi_t safi;
	struct bgp_dest *dest;
	struct bgp_table *table;
	struct bgp_path_info *pi;
	struct ecommunity *macvrf_soo;

	afi = AFI_L2VPN;
	safi = SAFI_EVPN;
	macvrf_soo = bgp->evpn_info->soo;

	/* EVPN routes are a 2-level table: outer=prefix_rd, inner=prefix_evpn.
	 * A remote route could have any RD, so we need to walk them all.
	 */
	for (table = bgp_rd_first(&rd_it, bgp->rib[afi][safi]); table;
	     table = bgp_rd_next(&rd_it)) {
		for (dest = bgp_table_top(table); dest;
		     dest = bgp_route_next(dest)) {
			struct bgp_path_info *next;

			for (pi = bgp_dest_get_bgp_path_info(dest);
			     (pi != NULL) && (next = pi->next, 1); pi = next) {
				bool affected = false;
				const struct prefix *p;
				const struct prefix_evpn *evp;

				/* Only consider routes learned from peers */
				if (!(pi->type == ZEBRA_ROUTE_BGP
				      && pi->sub_type == BGP_ROUTE_NORMAL))
					continue;

				p = bgp_dest_get_prefix(dest);

				switch (martian_type) {
				case BGP_MARTIAN_TUN_IP:
					affected = bgp_nexthop_self(
						bgp, afi, pi->type,
						pi->sub_type, pi->attr, dest);
					break;
				case BGP_MARTIAN_SOO:
					evp = (const struct prefix_evpn *)p;
					affected = evpn_route_of_macvrf_soo(pi, evp, macvrf_soo);
					break;
				case BGP_MARTIAN_IF_IP:
				case BGP_MARTIAN_IF_MAC:
				case BGP_MARTIAN_RMAC:
					break;
				}

				if (affected) {
					bgp_evpn_log_martian_discard(bgp, pi, dest, p,
								     martian_type);

					bgp_evpn_unimport_route(bgp, afi, safi,
								p, pi);

					/* For now, retain existing handling of
					 * tip_hash updates: (Self SoO routes
					 * are unimported from L2VNI/VRF but
					 *  retained in global loc-rib, but Self
					 * IP/MAC routes are also deleted from
					 * global loc-rib).
					 * TODO: use consistent handling for all
					 * martian types
					 */
					if (martian_type == BGP_MARTIAN_TUN_IP)
						bgp_rib_remove(dest, pi,
							       pi->peer, afi,
							       safi);
				}
			}
		}
	}
}

/* Refresh previously-discarded EVPN routes carrying "self" attributes.
 * This function is the handler for deleted martian entries, which is triggered
 * by events occurring on the local system,
 * e.g.
 * - Del MAC-VRF Site-of-Origin
 *   + bgp_evpn_handle_global_macvrf_soo_change
 * This will likely be extended in the future to cover these events too:
 * - Del VTEP-IP
 *   + bgp_zebra_process_local_vni
 *   + bgp_zebra_process_local_l3vni
 * - Del Interface IP
 *   + bgp_interface_address_delete
 * - Del Interface MAC
 *   + bgp_ifp_down
 *   + bgp_ifp_destroy
 * - Del RMAC
 *   + bgp_zebra_process_local_l3vni
 */
void bgp_reimport_evpn_routes_upon_martian_change(
	struct bgp *bgp, enum bgp_martian_type martian_type, void *old_martian,
	void *new_martian)
{
	struct listnode *node;
	struct peer *peer;
	safi_t safi;
	afi_t afi;
	struct ecommunity *old_soo, *new_soo;

	afi = AFI_L2VPN;
	safi = SAFI_EVPN;

	/* Self-SoO routes are held in the global EVPN loc-rib, so we can
	 * reimport routes w/o triggering soft-reconfig/route-refresh.
	 */
	if (martian_type == BGP_MARTIAN_SOO) {
		old_soo = (struct ecommunity *)old_martian;
		new_soo = (struct ecommunity *)new_martian;

		/* If !old_soo, then we can skip the reimport because we
		 * wouldn't have filtered anything via the self-SoO import check
		 */
		if (old_martian)
			bgp_reimport_evpn_routes_upon_macvrf_soo_change(
				bgp, old_soo, new_soo);

		return;
	}

	/* Self-TIP/IP/MAC/RMAC routes are deleted from the global EVPN
	 * loc-rib, so we need to re-learn the routes via soft-reconfig/
	 * route-refresh.
	 */
	for (ALL_LIST_ELEMENTS_RO(bgp->peer, node, peer)) {

		if (CHECK_FLAG(peer->sflags, PEER_STATUS_GROUP))
			continue;

		if (peer->connection->status != Established)
			continue;

		if (CHECK_FLAG(peer->af_flags[afi][safi],
			       PEER_FLAG_SOFT_RECONFIG)) {
			if (bgp_debug_update(peer, NULL, NULL, 1))
				zlog_debug(
					"Processing EVPN Martian/%s change on peer %s (inbound, soft-reconfig)",
					bgp_martian_type2str(martian_type),
					peer->host);

			frrtrace(3, frr_bgp, upd_evpn_martian_change, peer->host,
				 bgp_martian_type2str(martian_type), 1);

			bgp_soft_reconfig_in(peer, afi, safi);
		} else {
			if (bgp_debug_update(peer, NULL, NULL, 1))
				zlog_debug(
					"Processing EVPN Martian/%s change on peer %s",
					bgp_martian_type2str(martian_type),
					peer->host);

			frrtrace(3, frr_bgp, upd_evpn_martian_change, peer->host,
				 bgp_martian_type2str(martian_type), 0);

			bgp_route_refresh_send(peer->connection, afi, safi, 0, REFRESH_IMMEDIATE,
					       0, BGP_ROUTE_REFRESH_NORMAL);
		}
	}
}

/*
 * The local type-2 path of dest: MAC/IP in the IP table, MAC-only in the MAC
 * table. NULL at a destination of another route type: the IP table also has
 * the VNI's own IMET and EAD per EVI routes, whose key and path hold no MAC
 * and no IP of a host.
 */
static struct bgp_path_info *bgp_evpn_local_type2_path(struct bgp *bgp, struct bgp_dest *dest)
{
	const struct prefix_evpn *evp = (const struct prefix_evpn *)bgp_dest_get_prefix(dest);
	struct bgp_path_info *pi;

	if (evp->prefix.route_type != BGP_EVPN_MAC_IP_ROUTE)
		return NULL;

	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (pi->peer == bgp->peer_self && pi->type == ZEBRA_ROUTE_BGP &&
		    pi->sub_type == BGP_ROUTE_STATIC)
			return pi;
	return NULL;
}

/*
 * Handle del of a local MACIP.
 */
int bgp_evpn_local_macip_del(struct bgp *bgp, vni_t vni, struct ethaddr *mac,
			     struct ipaddr *ip, int state)
{
	struct evpn_bd *vpn;
	struct prefix_evpn p;
	struct bgp_dest *dest;

	/* Lookup VNI hash - should exist. */
	vpn = evpn_bd_lookup(bgp, vni);
	if (!vpn || !evpn_bd_is_live(vpn)) {
		flog_warn(EC_BGP_EVPN_VPN_VNI,
			  "%u: VNI hash entry for VNI %u %s at MACIP DEL",
			  bgp->vrf_id, vni, vpn ? "not live" : "not found");
		return -1;
	}

	build_evpn_type2_prefix(&p, vpn->eth_tag, mac, ip);
	if (state == ZEBRA_NEIGH_ACTIVE) {
		/* Remove EVPN type-2 route and schedule for processing. */
		delete_evpn_route(bgp, vpn, &p);
	} else {
		/* Re-instate the current remote best path if any */
		dest = evpn_bd_node_lookup(vpn, &p, NULL);
		if (dest) {
			evpn_zebra_reinstall_best_route(bgp, vpn, dest);
			bgp_dest_unlock_node(dest);
		}
	}

	return 0;
}

/*
 * Handle add of a local MACIP.
 */
int bgp_evpn_local_macip_add(struct bgp *bgp, vni_t vni, struct ethaddr *mac, struct ipaddr *ip,
			     uint8_t flags, uint8_t arp_nd, uint32_t seq, esi_t *esi)
{
	struct evpn_bd *vpn;
	struct prefix_evpn p;

	/* Lookup VNI hash - should exist. */
	vpn = evpn_bd_lookup(bgp, vni);
	if (!vpn || !evpn_bd_is_live(vpn)) {
		flog_warn(EC_BGP_EVPN_VPN_VNI,
			  "%u: VNI hash entry for VNI %u %s at MACIP ADD",
			  bgp->vrf_id, vni, vpn ? "not live" : "not found");
		return -1;
	}

	/* The kernel takes a static bridge entry of a group MAC on a port */
	if (!evpn_type2_mac_is_host(mac)) {
		flog_warn(EC_BGP_EVPN_ROUTE_CREATE,
			  "%u: no Type-2 route for VNI %u: MAC address %pEA is no host's",
			  bgp->vrf_id, vni, mac);
		return -1;
	}

	/* Create EVPN type-2 route and schedule for processing. */
	build_evpn_type2_prefix(&p, vpn->eth_tag, mac, ip);
	if (update_evpn_route(bgp, vpn, &p, flags, arp_nd, seq, esi) == 0) {
		struct bgp_dest *dest = evpn_bd_node_lookup(vpn, &p, NULL);
		struct bgp_path_info *pi = dest ? bgp_evpn_local_type2_path(bgp, dest) : NULL;

		/* zebra has it: not stale (bgp_evpn_zebra_replay_synced) */
		if (pi && pi->extra && pi->extra->evpn)
			UNSET_FLAG(pi->extra->evpn->af_flags, BGP_EVPN_MACIP_ZEBRA_STALE);
		if (dest)
			bgp_dest_unlock_node(dest);
	} else {
		flog_err(
			EC_BGP_EVPN_ROUTE_CREATE,
			"%u:Failed to create Type-2 route, VNI %u %s MAC %pEA IP %pIA (flags: 0x%x)",
			bgp->vrf_id, vpn->vni,
			CHECK_FLAG(flags, ZEBRA_MACIP_TYPE_STICKY)
				? "sticky gateway"
				: "",
			mac, ip, flags);
		return -1;
	}

	return 0;
}

/* A bridge domain of the tenant of bgp_vrf, whose L3VNI is published. */
static void evpn_bd_l3vni_published(struct evpn_bd *vpn, struct bgp *bgp_vrf)
{
	evpn_bd_relink_l3vni(vpn, bgp_vrf, false);
}

/*
 * Pick the address an L3VNI with an IPv6 tunnel source uses as its
 * advertise-pip system IP. Remote VTEPs encapsulate towards it, so an
 * address they cannot reach is of no use: the loopback carries ::1 before
 * any address of the operator, and it is not link-local, so the generic
 * global address lookup does not skip it. The anycast tunnel source often
 * lives on the same loopback, and using it as the system IP would defeat
 * advertise-pip.
 */
static bool bgp_evpn_get_pip_ipv6(struct interface *ifp, const struct in6_addr *vtep_ip,
				  struct in6_addr *addr)
{
	struct connected *connected;
	struct prefix *cp;
	struct ipaddr ip;

	frr_each (if_connected, ifp->connected, connected) {
		cp = connected->address;

		if (cp->family != AF_INET6)
			continue;

		/* the rule of a configured address too */
		ipaddr_set_v6(&ip, &cp->u.prefix6);
		if (!bgp_evpn_primary_ip_usable(&ip) || IPV6_ADDR_SAME(&cp->u.prefix6, vtep_ip))
			continue;

		IPV6_ADDR_COPY(addr, &cp->u.prefix6);

		return true;
	}

	return false;
}

const char *bgp_evpn_pip_ip_not_applied(const struct bgp *bgp_vrf, char *buf, size_t size)
{
	const struct ipaddr *pip_ip_static = &bgp_vrf->evpn_info->pip_ip_static;
	const struct ipaddr *vtep_ip = &bgp_vrf->originator_ip;

	/* the tunnel source is known while zebra announces the L3VNI */
	if (ipaddr_is_zero(pip_ip_static) || !bgp_vrf->l3vni || IS_IPADDR_NONE(vtep_ip) ||
	    pip_ip_static->ipa_type == vtep_ip->ipa_type)
		return NULL;
	snprintfrr(buf, size, "the tunnel source %pIA is an %s address", vtep_ip,
		   IS_IPADDR_V6(vtep_ip) ? "IPv6" : "IPv4");
	return buf;
}

/*
 * Log once per change that the configured system IP of bgp_vrf is not
 * applied (bgp_evpn_pip_ip_not_applied()): when it becomes so, and when
 * another address of the other family is configured while it is so.
 */
static void bgp_evpn_pip_ip_not_applied_log(struct bgp *bgp_vrf)
{
	struct bgp_evpn_info *info = bgp_vrf->evpn_info;
	char reason[BGP_EVPN_PIP_REASON_LEN];

	if (!bgp_evpn_pip_ip_not_applied(bgp_vrf, reason, sizeof(reason))) {
		memset(&info->pip_ip_static_said, 0, sizeof(info->pip_ip_static_said));
		return;
	}
	if (ipaddr_is_same(&info->pip_ip_static_said, &info->pip_ip_static))
		return;
	zlog_warn("%s L3VNI %u: advertise-pip ip %pIA is not applied: %s", bgp_vrf->name_pretty,
		  bgp_vrf->l3vni, &info->pip_ip_static, reason);
	info->pip_ip_static_said = info->pip_ip_static;
}

/*
 * Derive the advertise-pip system IP and MAC of a tenant VRF instance, as one
 * pair. A statically configured system IP takes precedence where it applies
 * (bgp_evpn_pip_ip_not_applied()), otherwise the system IP follows the
 * family of the L3VNI tunnel source: a global IPv6 address of the loopback of
 * the VRF the EVPN instance runs in for an IPv6 tunnel source, the EVPN instance router-id for an IPv4
 * one. The system MAC is the static one where the advertisement is on and
 * the static IP applies or none is configured (a static MAC alone is the
 * classic "advertise-pip ip 0.0.0.0 mac M"), else the SVI MAC zebra gave,
 * else the anycast MAC: a static IP that is not applied takes its MAC
 * with it, a receiving VTEP never sees the configured MAC beside the
 * derived IP.
 *
 * Every change of what the pair is made of derives it here: the
 * configuration, the L3VNI's add and delete, the router-id and the
 * loopback's addresses.
 *
 * Returns true if the system IP or MAC changed.
 */
bool bgp_evpn_derive_pip(struct bgp *bgp_vrf)
{
	struct bgp_evpn_info *info = bgp_vrf->evpn_info;
	struct ipaddr *pip_ip_static = &info->pip_ip_static;
	struct ipaddr pip_ip = { .ipa_type = IPADDR_NONE };
	struct bgp *bgp_evpn = bgp_get_evpn();
	struct ethaddr pip_rmac;
	struct interface *ifp;
	struct in6_addr addr;
	char reason[BGP_EVPN_PIP_REASON_LEN];
	bool static_applies, changed;

	/* Remote VTEPs encapsulate towards the system IP, so it can only stand
	 * in for a tunnel source of its own family: a configured address of
	 * the other family leaves the tunnel source to the derivation below.
	 * The tunnel source is unknown until zebra announces the L3VNI, keep
	 * the configured address until then.
	 */
	bgp_evpn_pip_ip_not_applied_log(bgp_vrf);
	static_applies = !bgp_evpn_pip_ip_not_applied(bgp_vrf, reason, sizeof(reason));
	if (!ipaddr_is_zero(pip_ip_static) && static_applies) {
		pip_ip = *pip_ip_static;
	} else if (IS_IPADDR_V6(&bgp_vrf->originator_ip)) {
		ifp = bgp_evpn ? if_get_vrf_loopback(bgp_evpn->vrf_id) : NULL;
		if (ifp && bgp_evpn_get_pip_ipv6(ifp, &bgp_vrf->originator_ip.ipaddr_v6, &addr))
			ipaddr_set_v6(&pip_ip, &addr);
	} else if (bgp_evpn) {
		ipaddr_set_v4(&pip_ip, bgp_evpn->router_id);
	}

	if (info->advertise_pip && static_applies && !is_zero_mac(&info->pip_rmac_static))
		pip_rmac = info->pip_rmac_static;
	else if (!is_zero_mac(&info->pip_rmac_zebra))
		pip_rmac = info->pip_rmac_zebra;
	else
		pip_rmac = bgp_vrf->rmac;

	changed = !ipaddr_is_same(&info->pip_ip, &pip_ip) ||
		  memcmp(&info->pip_rmac, &pip_rmac, ETH_ALEN) != 0;
	if (changed && bgp_debug_zebra(NULL))
		zlog_debug("VRF %s vni %u advertise-pip primary ip %pIA mac %pEA replaced by %pIA mac %pEA",
			   vrf_id_to_name(bgp_vrf->vrf_id), bgp_vrf->l3vni, &info->pip_ip,
			   &info->pip_rmac, &pip_ip, &pip_rmac);
	info->pip_ip = pip_ip;
	info->pip_rmac = pip_rmac;
	return changed;
}

/*
 * The advertise-pip system IP of an L3VNI with an IPv6 tunnel source is taken
 * from the loopback of the EVPN instance's VRF, which bgpd may well learn about only after
 * zebra has announced the L3VNI. Re-derive it and re-advertise the routes
 * carrying it whenever the addresses of that loopback change.
 */
void bgp_evpn_handle_pip_ip_change(struct interface *ifp)
{
	struct bgp *bgp_evpn = bgp_get_evpn();
	struct listnode *node;
	struct bgp *bgp_vrf;

	if (!bgp_evpn || ifp->vrf->vrf_id != bgp_evpn->vrf_id || !if_is_loopback(ifp))
		return;

	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp_vrf)) {
		struct listnode *vni_node;
		struct evpn_bd *vpn;

		if (!bgp_vrf->l3vni || !IS_IPADDR_V6(&bgp_vrf->originator_ip))
			continue;

		/* nothing advertises the system IP unless PIP is in use, the
		 * CLI derives it again when the feature is turned on
		 */
		if (!bgp_vrf->evpn_info->advertise_pip || !bgp_vrf->evpn_info->is_anycast_mac)
			continue;

		if (!bgp_evpn_derive_pip(bgp_vrf))
			continue;

		update_advertise_vrf_routes(bgp_vrf);

		/* the IRB identity MAC-IP routes of the L2VNIs carry it as well */
		for (ALL_LIST_ELEMENTS_RO(bgp_vrf->l2vnis, vni_node, vpn))
			update_routes_for_vni(bgp_evpn, vpn);
	}
}

int bgp_evpn_local_l3vni_add(vni_t l3vni, vrf_id_t vrf_id, struct ethaddr *svi_rmac,
			     struct ethaddr *vrr_rmac, struct ipaddr *originator_ip, int filter,
			     ifindex_t svi_ifindex, bool is_anycast_mac)
{
	struct bgp *bgp_vrf = NULL;  /* bgp VRF instance */
	struct bgp *bgp_evpn = NULL; /* EVPN bgp instance */
	struct listnode *node = NULL;
	struct evpn_bd *vpn = NULL;
	as_t as = 0;

	/* get the EVPN instance - required to get the AS number for VRF
	 * auto-creatio
	 */
	bgp_evpn = bgp_get_evpn();
	if (!bgp_evpn) {
		flog_err(EC_BGP_NO_DFLT,
			 "Cannot process L3VNI  %u ADD - EVPN BGP instance not yet created", l3vni);
		return -1;
	}

	if (CHECK_FLAG(bgp_evpn->flags, BGP_FLAG_DELETE_IN_PROGRESS)) {
		flog_err(EC_BGP_NO_DFLT,
			 "Cannot process L3VNI %u ADD - EVPN BGP instance is shutting down", l3vni);
		return -1;
	}

	as = bgp_evpn->as;

	/*
	 * Another L3VNI the instance still holds goes first, with its imports
	 * and the map of its import route targets, which would name the
	 * instance after its end. An instance made for it goes with it.
	 */
	bgp_vrf = bgp_lookup_by_vrf_id(vrf_id);
	if (bgp_vrf && bgp_vrf->l3vni && bgp_vrf->l3vni != l3vni) {
		bgp_evpn_local_l3vni_del_bgp(bgp_vrf, bgp_vrf->l3vni);
		bgp_vrf = bgp_lookup_by_vrf_id(vrf_id);
	}

	/* if the BGP vrf instance doesn't exist - create one */
	if (!bgp_vrf) {
		int ret = 0;

		ret = bgp_get_vty(&bgp_vrf, &as, vrf_id_to_name(vrf_id),
				  vrf_id == VRF_DEFAULT ? BGP_INSTANCE_TYPE_DEFAULT
							: BGP_INSTANCE_TYPE_VRF,
				  NULL, ASNOTATION_UNDEFINED);
		switch (ret) {
		case BGP_ERR_AS_MISMATCH:
			flog_err(EC_BGP_EVPN_AS_MISMATCH,
				 "BGP instance is already running; AS is %s", bgp_vrf->as_pretty);
			return -1;
		case BGP_ERR_INSTANCE_MISMATCH:
			flog_err(EC_BGP_EVPN_INSTANCE_MISMATCH, "BGP instance type mismatch");
			return -1;
		}

		/* mark as auto created */
		SET_FLAG(bgp_vrf->vrf_flags, BGP_VRF_AUTO);
	}

	/*
	 * The VTEP-IP in the tip_hash of the EVPN underlay BGP instance
	 * (bgp_evpn): taken where the L3VNI goes live (the VRF has none yet),
	 * moved where it changed
	 */
	handle_tunnel_ip_change(bgp_vrf, bgp_evpn, vpn, originator_ip);

	/* the groups, next hops and routes in zebra name the SVI of the add before */
	if (bgp_vrf->l3vni == l3vni && bgp_vrf->l3vni_svi_ifindex != svi_ifindex)
		SET_FLAG(bgp_vrf->vrf_flags, BGP_VRF_ZEBRA_RESYNC);

	/* associate the vrf with l3vni and related parameters */
	bgp_vrf->l3vni = l3vni;
	bgp_vrf->l3vni_svi_ifindex = svi_ifindex;
	bgp_vrf->evpn_info->is_anycast_mac = is_anycast_mac;

	/* copy anycast MAC from VRR MAC */
	memcpy(&bgp_vrf->rmac, vrr_rmac, ETH_ALEN);
	/* copy sys RMAC from SVI MAC */
	memcpy(&bgp_vrf->evpn_info->pip_rmac_zebra, svi_rmac, ETH_ALEN);
	/* the system IP and MAC follow the tunnel source and the MACs */
	bgp_evpn_derive_pip(bgp_vrf);

	if (bgp_debug_zebra(NULL))
		zlog_debug("VRF %s vni %u pip %s IP %pIA RMAC %pEA sys RMAC %pEA static RMAC %pEA is_anycast_mac %s",
			   vrf_id_to_name(bgp_vrf->vrf_id), bgp_vrf->l3vni,
			   bgp_vrf->evpn_info->advertise_pip ? "enable" : "disable",
			   &bgp_vrf->evpn_info->pip_ip, &bgp_vrf->rmac,
			   &bgp_vrf->evpn_info->pip_rmac, &bgp_vrf->evpn_info->pip_rmac_static,
			   is_anycast_mac ? "Enable" : "Disable");

	/* set the right filter - are we using l3vni only for prefix routes?
	 * The message also comes for a running L3VNI whose filter changed.
	 */
	if (filter)
		SET_FLAG(bgp_vrf->vrf_flags, BGP_VRF_L3VNI_PREFIX_ROUTES_ONLY);
	else
		UNSET_FLAG(bgp_vrf->vrf_flags, BGP_VRF_L3VNI_PREFIX_ROUTES_ONLY);

	/* Derive the effective RTs (this includes the auto RT, unless
	 * suppressed by manual RT configuration) and map the VRF to its
	 * import RTs
	 */
	bgp_evpn_vrf_regenerate_effective_import_rts(bgp_vrf);
	bgp_evpn_vrf_regenerate_effective_export_rts(bgp_vrf);
	bgp_evpn_map_vrf_to_its_rts(bgp_vrf);

	/* auto derive RD */
	bgp_evpn_derive_auto_rd_for_vrf(bgp_vrf);

	/* link all corresponding l2vnis */
	bgp_model_evpn_ipvrf_bds(bgp_vrf, evpn_bd_l3vni_published);

	/* The MAC/IP routes of the linked L2VNIs carry the L3VNI's label and
	 * communities or not, as the filter says now, and the Router's MAC
	 * of this message
	 */
	for (ALL_LIST_ELEMENTS_RO(bgp_vrf->l2vnis, node, vpn))
		update_routes_for_vni(bgp_evpn, vpn);

	/* advertise type-5 routes if needed */
	update_advertise_vrf_routes(bgp_vrf);

	/* install all remote routes belonging to this l3vni into corresponding
	 * vrf */
	install_routes_for_vrf(bgp_vrf);

	/* A new zebra or another SVI: what install_routes_for_vrf() skipped as unchanged */
	if (CHECK_FLAG(bgp_vrf->vrf_flags, BGP_VRF_ZEBRA_RESYNC)) {
		UNSET_FLAG(bgp_vrf->vrf_flags, BGP_VRF_ZEBRA_RESYNC);
		bgp_evpn_mh_zebra_replay_vrf(bgp_vrf);
		bgp_zebra_announce_table(bgp_vrf, AFI_IP, SAFI_UNICAST);
		bgp_zebra_announce_table(bgp_vrf, AFI_IP6, SAFI_UNICAST);
	}

	return 0;
}

int bgp_evpn_local_l3vni_del_bgp(struct bgp *bgp_vrf, vni_t l3vni)
{
	struct bgp *bgp_evpn = NULL; /* EVPN bgp instance */
	struct listnode *node = NULL;
	struct listnode *next = NULL;
	struct evpn_bd *vpn = NULL;
	struct list *unlinked;

	bgp_evpn = bgp_get_evpn();
	if (!bgp_evpn) {
		flog_err(EC_BGP_NO_DFLT,
			 "Cannot process L3VNI %u Del - Could not find EVPN BGP instance", l3vni);
		return -1;
	}

	if (CHECK_FLAG(bgp_evpn->flags, BGP_FLAG_DELETE_IN_PROGRESS)) {
		flog_err(EC_BGP_NO_DFLT,
			 "Cannot process L3VNI %u ADD - EVPN BGP instance is shutting down", l3vni);
		return -1;
	}

	/*
	 * A delete acts only on the L3VNI the instance
	 * is bound to. A delete of an L3VNI the VRF had before (4001 after
	 * 4002 was added) would take down the newer binding; it is late and
	 * is dropped.
	 */
	if (bgp_vrf->l3vni != l3vni) {
		if (bgp_debug_zebra(NULL))
			zlog_debug("%s: L3VNI %u Del ignored, the VRF is bound to L3VNI %u",
				   bgp_vrf->name_pretty, l3vni, bgp_vrf->l3vni);
		return 0;
	}

	/* Remove remote routes from BGT VRF even if BGP_VRF_AUTO is configured,
	 * bgp_delete would not remove/decrement bgp_path_info of the ip_prefix
	 * routes. This will uninstalling the routes from zebra and decremnt the
	 * bgp info count.
	 */
	uninstall_routes_for_vrf(bgp_vrf);

	/* delete/withdraw all type-5 routes */
	delete_withdraw_vrf_routes(bgp_vrf);

	/* Tunnel is no longer active: the reference of the VTEP-IP in the
	 * EVPN underlay's tip_hash goes, and the address with it, so the
	 * L3VNI's next add takes a reference of its own
	 * (handle_tunnel_ip_change()).
	 */
	bgp_tip_del(bgp_evpn, &bgp_vrf->originator_ip);
	memset(&bgp_vrf->originator_ip, 0, sizeof(bgp_vrf->originator_ip));

	/* remove the l3vni from vrf instance */
	bgp_vrf->l3vni = 0;

	/* remove the Rmac from the BGP vrf, and what zebra said of its SVI */
	memset(&bgp_vrf->rmac, 0, sizeof(struct ethaddr));
	memset(&bgp_vrf->evpn_info->pip_rmac_zebra, 0, ETH_ALEN);
	bgp_vrf->evpn_info->is_anycast_mac = false;
	/* the pair without the L3VNI: a mismatch it had is over */
	bgp_evpn_derive_pip(bgp_vrf);

	/* Unmap the VRF from its import RTs and rederive the effective RTs;
	 * with the L3VNI gone this removes the auto RTs, while manually
	 * configured RTs remain
	 */
	bgp_evpn_unmap_vrf_from_its_rts(bgp_vrf);
	bgp_evpn_vrf_regenerate_effective_import_rts(bgp_vrf);
	bgp_evpn_vrf_regenerate_effective_export_rts(bgp_vrf);

	/*
	 * The L2VNIs that point to this instance are unlinked, then their
	 * local MAC/IP routes built again: unlinked, a route reads nothing
	 * of the IP-VRF (no L3VNI label and communities, no Router's MAC, no
	 * primary next hop), as at a start without the L3VNI. Built before
	 * the unlink, a route would still read the IP-VRF's primary IP and
	 * MAC. Also under prefix-routes-only: the SVI's route takes the
	 * primary next hop there too.
	 */
	unlinked = list_new();
	for (ALL_LIST_ELEMENTS(bgp_vrf->l2vnis, node, next, vpn)) {
		evpn_bd_unlink_from_l3vni(vpn);
		evpn_bd_gateways_reevaluate(vpn, bgp_vrf);
		listnode_add(unlinked, vpn);
	}
	for (ALL_LIST_ELEMENTS_RO(unlinked, node, vpn))
		update_routes_for_vni(bgp_evpn, vpn);
	list_delete(&unlinked);

	UNSET_FLAG(bgp_vrf->vrf_flags, BGP_VRF_L3VNI_PREFIX_ROUTES_ONLY);

	/* Delete the instance if it was autocreated */
	if (CHECK_FLAG(bgp_vrf->vrf_flags, BGP_VRF_AUTO))
		bgp_delete(bgp_vrf);

	return 0;
}

int bgp_evpn_local_l3vni_del(vni_t l3vni, vrf_id_t vrf_id)
{
	struct bgp *bgp_vrf = bgp_lookup_by_vrf_id(vrf_id);

	if (!bgp_vrf) {
		flog_err(EC_BGP_NO_DFLT,
			 "Cannot process L3VNI %u Del - Could not find BGP instance", l3vni);
		return -1;
	}
	return bgp_evpn_local_l3vni_del_bgp(bgp_vrf, l3vni);
}

static void bgp_evpn_l2vni_remote_route_processing(struct evpn_bd *vpn)
{
	/*
	 * Anytime BGP gets a Bulk of L2 VNIs ADD/UPD from zebra,
	 *  - Walking the entire global routing table per VNI is very expensive.
	 *  - The next read (say of another VNI ADD/UPD) from the socket does
	 *    not proceed unless this walk is complete.
	 *  This results in huge output buffer FIFO growth spiking up the
	 *  memory in zebra.
	 *
	 * To avoid this, idea is to hookup the VPN off the struct bgp_master
	 * and maintain a VPN FIFO list which is processed later on, where we
	 * walk a chunk of VPNs and do the remote route install.
	 */
	if (!CHECK_FLAG(vpn->flags, EVPN_BD_FLAG_ADD)) {
		zebra_l2_vni_add_tail(&bm->zebra_l2_vni_head, vpn);
		SET_FLAG(vpn->flags, EVPN_BD_FLAG_ADD);
	}

	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("Scheduling L2VNI ADD to be processed later for VNI %u", vpn->vni);

	/*
	 * If there are no VNI's in the bgp VPN FIFO list i.e. an update
	 * for an already processed VNI comes in, schedule the remote
	 * route install immediately.
	 *
	 * In all other cases, it is ok to schedule the remote route install
	 * after a small sleep. This is to give benefit of doubt in case more
	 * L2VNI ADD events come.
	 */
	if (zebra_l2_vni_count(&bm->zebra_l2_vni_head))
		event_add_timer_msec(bm->master, bgp_zebra_process_remote_routes_for_l2vni, NULL,
				     10, &bm->t_bgp_zebra_l2_vni);
	else
		event_add_event(bm->master, bgp_zebra_process_remote_routes_for_l2vni, NULL, 0,
				&bm->t_bgp_zebra_l2_vni);
}

/*
 * When bgp instance goes down also clean up what might have been left over
 * from evpn.
 */
void bgp_evpn_instance_down(struct bgp *bgp)
{
	/* If we have a stale local vni, delete it */
	if (bgp->l3vni)
		bgp_evpn_local_l3vni_del_bgp(bgp, bgp->l3vni);
}

/*
 * Handle del of a local VNI.
 */
int bgp_evpn_local_vni_del(struct bgp *bgp, vni_t vni)
{
	struct evpn_bd *vpn;

	/* Locate VNI hash */
	vpn = evpn_bd_lookup(bgp, vni);
	if (!vpn)
		return 0;

	bgp_evpn_vni_zebra_gone(bgp, vpn);
	return 0;
}

/*
 * Handle add (or update) of a local VNI. The VNI changes we care
 * about are for the local-tunnel-ip and the (tenant) VRF.
 */
static void bgp_evpn_local_type2_mark(struct bgp *bgp, struct bgp_table *table, bool mac_table)
{
	struct bgp_dest *dest;
	struct bgp_path_info *pi;

	for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest)) {
		pi = bgp_evpn_local_type2_path(bgp, dest);
		/* the MAC table also mirrors the MAC/IP routes */
		if (!pi || (mac_table && !IS_IPADDR_NONE(evpn_type2_path_info_get_ip(pi))))
			continue;
		SET_FLAG(bgp_evpn_path_info_extra_get(pi)->evpn->af_flags,
			 BGP_EVPN_MACIP_ZEBRA_STALE);
	}
}

/*
 * zebra (re)connected: the local MACs and neighbors of the VNI came from
 * the old zebra. The new one replays what still exists, see
 * bgp_evpn_zebra_replay_synced(). Whether the VNI itself does is its
 * bridge domain's binding (bgp_model_evpn_vnis_synced()).
 */
static void bgp_evpn_vni_zebra_lost(struct hash_bucket *bucket, void *arg)
{
	struct evpn_bd *vpn = bucket->data;
	struct bgp *bgp = arg;

	bgp_evpn_local_type2_mark(bgp, vpn->ip_table, false);
	bgp_evpn_local_type2_mark(bgp, vpn->mac_table, true);
	bgp_evpn_irb_mark_stale(vpn);
}

/*
 * zebra (re)connected and knows nothing of the EVPN state bgpd installed.
 * Each object is replayed once zebra knows what it depends on:
 * - now: the remote ES VTEPs (EVPN instance), they need EVPN enabled only,
 * - on the L2VNI add: flooding mode, remote VTEPs and MAC/IP routes,
 * - on the L3VNI add: ES nexthop groups, EVPN nexthops and the VRF's
 *   routes, which use the groups.
 * The adds find the VNIs live and unchanged, so mark them.
 */
static int bgp_evpn_prefix_idx(const struct prefix *ps, const struct prefix *p)
{
	for (uint i = 0; i < darr_len(ps); i++)
		if (prefix_same(&ps[i], p))
			return i;
	return -1;
}

/* zebra added (or deleted) a type-5 prefix of bgp_vrf. */
void bgp_evpn_zebra_prefix_seen(struct bgp *bgp_vrf, const struct prefix *p, bool add)
{
	struct bgp_evpn_info *info = bgp_vrf->evpn_info;
	int i;

	if (!info)
		return;
	i = bgp_evpn_prefix_idx(info->zebra_stale, p);
	if (i >= 0)
		darr_remove(info->zebra_stale, i);
	i = bgp_evpn_prefix_idx(info->zebra_prefixes, p);
	if (add && i < 0)
		*darr_append(info->zebra_prefixes) = *p;
	else if (!add && i >= 0)
		darr_remove(info->zebra_prefixes, i);
}

bool bgp_evpn_type5_unsourced_published(struct bgp *bgp_vrf, afi_t afi, const struct prefix *p)
{
	const struct prefix *zp;

	if (bgp_vrf->evpn_info)
		darr_foreach_p (bgp_vrf->evpn_info->zebra_prefixes, zp)
			if (prefix_same(zp, p))
				return true;
	return p->prefixlen == 0 && evpn_default_originate_set(bgp_vrf, afi, SAFI_UNICAST);
}

void bgp_evpn_type5_unsourced_withdraw(struct bgp *bgp_vrf, const struct prefix *p)
{
	afi_t afi = p->family == AF_INET ? AFI_IP : AFI_IP6;

	if (bgp_evpn_type5_unsourced_published(bgp_vrf, afi, p))
		return;
	bgp_evpn_withdraw_type5_route(bgp_vrf, NULL, p, afi, SAFI_UNICAST);
}

void bgp_evpn_zebra_prefixes_drop(struct bgp *bgp_vrf)
{
	struct bgp_evpn_info *info = bgp_vrf->evpn_info;

	if (!info)
		return;
	if (bgp_debug_zebra(NULL) && darr_len(info->zebra_prefixes))
		zlog_debug("%s: %u prefixes of zebra dropped, the VRF is away",
			   bgp_vrf->name_pretty, darr_len(info->zebra_prefixes));
	darr_free(info->zebra_prefixes);
	darr_free(info->zebra_stale);
}

/* zebra's replay is complete: withdraw the type-5 prefixes it left out. */
static void bgp_evpn_zebra_prefix_sweep(struct bgp *bgp_vrf)
{
	struct bgp_evpn_info *info = bgp_vrf->evpn_info;
	struct prefix p;

	while (info && darr_len(info->zebra_stale)) {
		p = info->zebra_stale[0];
		if (bgp_debug_zebra(NULL))
			zlog_debug("%s: prefix %pFX gone with the old zebra", bgp_vrf->name_pretty,
				   &p);
		bgp_evpn_zebra_prefix_seen(bgp_vrf, &p, false);
		bgp_evpn_type5_unsourced_withdraw(bgp_vrf, &p);
	}
}

void bgp_evpn_zebra_connected(struct bgp *bgp)
{
	SET_FLAG(bgp->vrf_flags, BGP_VRF_ZEBRA_RESYNC);
	if (bgp->evpn_info) {
		/* the SYNC of an earlier session is echoed to nobody */
		bgp->evpn_info->zebra_sync_id = 0;
		darr_free(bgp->evpn_info->zebra_stale);
		for (uint i = 0; i < darr_len(bgp->evpn_info->zebra_prefixes); i++)
			*darr_append(bgp->evpn_info->zebra_stale) =
				bgp->evpn_info->zebra_prefixes[i];
	}
	if (bgp != bgp_get_evpn())
		return;
	if (bgp->evpn_bd_hash)
		hash_iterate(bgp->evpn_bd_hash, bgp_evpn_vni_zebra_lost, bgp);
	bgp_evpn_mh_zebra_mark_stale();
	bgp_evpn_mh_zebra_replay_es(bgp);
}

/*
 * The local type-2 routes of vpn the new zebra did not replay, deleted if
 * its reads were complete (drop). An incomplete read proves nothing: the
 * routes keep their mark until zebra sends them (bgp_evpn_local_macip_add())
 * or a complete read leaves them out.
 */
static void bgp_evpn_local_type2_sweep(struct bgp *bgp, struct evpn_bd *vpn, bool drop)
{
	struct prefix_evpn *stale = NULL, *p;
	struct bgp_table *tables[] = { vpn->ip_table, vpn->mac_table };
	const struct prefix_evpn *key;
	struct bgp_dest *dest;
	struct bgp_path_info *pi;
	struct ethaddr mac;
	struct ipaddr ip;

	if (!drop)
		return;
	for (uint t = 0; t < array_size(tables); t++) {
		for (dest = bgp_table_top(tables[t]); dest; dest = bgp_route_next(dest)) {
			pi = bgp_evpn_local_type2_path(bgp, dest);
			if (!pi || !pi->extra || !pi->extra->evpn ||
			    !CHECK_FLAG(pi->extra->evpn->af_flags, BGP_EVPN_MACIP_ZEBRA_STALE))
				continue;
			UNSET_FLAG(pi->extra->evpn->af_flags, BGP_EVPN_MACIP_ZEBRA_STALE);
			key = (const struct prefix_evpn *)bgp_dest_get_prefix(dest);
			mac = t == 0 ? *evpn_type2_path_info_get_mac(pi)
				     : key->prefix.macip_addr.mac;
			ip = t == 0 ? key->prefix.macip_addr.ip : *evpn_type2_path_info_get_ip(pi);
			build_evpn_type2_prefix(darr_append(stale), vpn->eth_tag, &mac, &ip);
		}
	}
	darr_foreach_p (stale, p) {
		if (bgp_debug_zebra(NULL))
			zlog_debug("VNI %u: %pFX gone with the old zebra", vpn->vni, p);
		delete_evpn_route(bgp, vpn, p);
	}
	darr_free(stale);
}

static void evpn_bd_collect(struct hash_bucket *bucket, void *arg)
{
	struct evpn_bd ***vpns = arg;

	*darr_append(*vpns) = bucket->data;
}

/*
 * zebra replayed all of its EVPN state (ZEBRA_EVPN_REPLAY_DONE). Its
 * replies to the policies bgpd sent on its VNI adds (advertise-subnet) may
 * still be on their way: ask for an echo, which follows them, and sweep
 * once it is there. The echo carries a new id: only it sweeps.
 */
void bgp_evpn_zebra_replay_done(struct bgp *bgp, bool complete)
{
	static uint32_t sync_id;

	if (!bgp->evpn_info)
		return;
	bgp->evpn_info->zebra_reads_complete = complete;
	if (!complete)
		zlog_warn(
			"EVPN: zebra could not read all of the kernel's MACs and neighbors, keeping the local ones it did not replay");
	if (++sync_id == 0)
		sync_id = 1;
	bgp->evpn_info->zebra_sync_id = sync_id;
	/*
	 * zebra refuses the VTEPs of a segment while its EVPN is off, and the
	 * connect can be before its configuration. It is on now. They go in
	 * front of the SYNC: its echo tells zebra that it has them, and until
	 * then it keeps a segment closed that an earlier run had closed. The
	 * sweep behind the echo takes back those of a VNI zebra no longer has.
	 */
	bgp_evpn_mh_zebra_replay_es(bgp);
	bgp_zebra_evpn_replay_sync(bgp, sync_id);
}

/* A full replay is asked again: the echo of the SYNC of the one before sweeps nothing. */
void bgp_evpn_zebra_sync_forget(struct bgp *bgp)
{
	if (bgp->evpn_info)
		bgp->evpn_info->zebra_sync_id = 0;
}

/*
 * zebra echoed the replay (ZEBRA_EVPN_REPLAY_SYNC with id): what it left
 * out went away while it was down. Only the echo of the SYNC sent last
 * counts: another one answers a SYNC of an earlier zebra session, or none.
 * Drop the L2VNIs and L3VNIs it did not announce, the local MACs and
 * neighbors of the others it did not send if it read them completely, the
 * type-5 prefixes it did not advertise, and the local ESs and ES-EVIs.
 */
void bgp_evpn_zebra_replay_synced(struct bgp *bgp, uint32_t id)
{
	struct evpn_bd **vpns = NULL;
	struct listnode *node, *next;
	struct bgp *bgp_vrf;
	bool complete;

	if (!bgp->evpn_info || !id || id != bgp->evpn_info->zebra_sync_id) {
		if (bgp_debug_zebra(NULL))
			zlog_debug("EVPN_REPLAY_SYNC id %u is no echo of the SYNC sent, ignored",
				   id);
		return;
	}
	bgp->evpn_info->zebra_sync_id = 0;
	complete = bgp->evpn_info->zebra_reads_complete;

	if (bgp->evpn_bd_hash)
		hash_iterate(bgp->evpn_bd_hash, evpn_bd_collect, &vpns);
	/* the binding of each VNI's bridge domain says what the echo means to it */
	bgp_model_evpn_vnis_synced(bgp, vpns, complete);
	darr_free(vpns);

	/* the end of an automatic instance's L3VNI deletes the instance */
	for (ALL_LIST_ELEMENTS(bm->bgp, node, next, bgp_vrf)) {
		bgp_evpn_zebra_prefix_sweep(bgp_vrf);
		if (!CHECK_FLAG(bgp_vrf->vrf_flags, BGP_VRF_ZEBRA_RESYNC))
			continue;
		UNSET_FLAG(bgp_vrf->vrf_flags, BGP_VRF_ZEBRA_RESYNC);
		if (bgp_vrf->l3vni)
			bgp_model_evpn_ipvrf_synced(bgp_vrf);
	}

	bgp_evpn_mh_zebra_sweep_stale(bgp);
}

void bgp_evpn_vni_zebra_sweep(struct bgp *bgp, struct evpn_bd *vpn, bool complete)
{
	bgp_evpn_local_type2_sweep(bgp, vpn, complete);
	bgp_evpn_irb_sweep_stale(bgp, vpn);
}

void bgp_evpn_vni_zebra_replay(struct bgp *bgp, struct evpn_bd *vpn)
{
	struct bgp_dest *dest;

	for (dest = bgp_table_top(vpn->mac_table); dest; dest = bgp_route_next(dest))
		evpn_zebra_reinstall_best_route(bgp, vpn, dest);
	for (dest = bgp_table_top(vpn->ip_table); dest; dest = bgp_route_next(dest))
		evpn_zebra_reinstall_best_route(bgp, vpn, dest);
}

int bgp_evpn_local_vni_add(struct bgp *bgp, vni_t vni,
			   struct ipaddr *originator_ip,
			   vrf_id_t tenant_vrf_id,
			   struct in_addr mcast_grp,
			   ifindex_t svi_ifindex)
{
	struct evpn_bd *vpn;
	struct prefix_evpn p;
	struct bgp *bgp_evpn = bgp_get_evpn();
	bool moved;

	/* Lookup VNI. If present and no change, exit. */
	vpn = evpn_bd_lookup(bgp, vni);
	if (vpn) {
		if (evpn_bd_is_live(vpn) && ipaddr_is_same(&vpn->originator_ip, originator_ip) &&
		    IPV4_ADDR_SAME(&vpn->mcast_grp, &mcast_grp) &&
		    vpn->tenant_vrf_id == tenant_vrf_id && vpn->svi_ifindex == svi_ifindex) {
			/* Probably some other param has changed that we don't
			 * care about. But a new zebra confirms with it what an
			 * earlier one said: only now the VNI may get a link.
			 */
			if (evpn_bd_relink_l3vni(vpn, NULL, false))
				update_routes_for_vni(bgp, vpn);
			return 0;
		}

		bgp_evpn_mcast_grp_change(bgp, vpn, mcast_grp);

		/* the SVI and its VRF change in one step: one look at the link follows */
		moved = vpn->svi_ifindex != svi_ifindex || vpn->tenant_vrf_id != tenant_vrf_id;
		if (moved) {
			evpn_bd_unlink_from_svi_hash(bgp, vpn);
			vpn->svi_ifindex = svi_ifindex;
			vpn->tenant_vrf_id = tenant_vrf_id;
			evpn_bd_link_to_svi_hash(bgp, vpn);
		}
		evpn_bd_relink_l3vni(vpn, NULL, moved);

		/* If tunnel endpoint IP has changed, update (and delete prior
		 * type-3 route, if needed.)
		 */
		handle_tunnel_ip_change(NULL, bgp, vpn, originator_ip);

		/* Update all routes with new endpoint IP and/or export RT
		 * for VRFs
		 */
		if (evpn_bd_is_live(vpn))
			update_routes_for_vni(bgp, vpn);
	} else {
		/* Create or update as appropriate. */
		vpn = evpn_bd_new(bgp, vni, originator_ip, tenant_vrf_id, mcast_grp, svi_ifindex);
	}

	/* if the VNI is live already, there is nothing more to do */
	if (evpn_bd_is_live(vpn))
		return 0;

	/* A configured VNI that was not live kept its auto RD through router
	 * ID changes that came while EVPN was off. It has no local routes
	 * yet: derive the RD from the current router ID before it gets any.
	 */
	if (!evpn_bd_is_rd_configured(vpn))
		bgp_evpn_derive_auto_rd(bgp, vpn);

	/*
	 * A VNI without an RD (evpn_bd_held_rd()) goes live as any: it
	 * imports, and its local routes stay in its own tables, none in the
	 * global one. They go out when it gets its RD (the grant of its
	 * index, bgp_evpn_vni_rd_index_granted(), or the model's claim).
	 */
	if (!evpn_bd_held_rd(vpn))
		zlog_warn("VNI %u has no RD: it originates no route until it gets one", vni);

	/* Mark as "live" */
	SET_FLAG(vpn->flags, EVPN_BD_FLAG_LIVE);

	/* Tunnel is newly active.
	 * Add TIP to tip_hash of the EVPN underlay instance (bgp_get_evpn()).
	 */
	if (bgp_tip_add(bgp, originator_ip) && bgp_evpn)
		/* The originator_ip was not already present in the
		 * bgp martian next-hop table as a tunnel-ip, so we
		 * need to go back and filter routes matching the new
		 * martian next-hop.
		 */
		bgp_filter_evpn_routes_upon_martian_change(bgp_evpn,
							   BGP_MARTIAN_TUN_IP);

	/*
	 * Create EVPN type-3 route and schedule for processing.
	 *
	 * RT-3 only if doing head-end replication
	 */
	if (bgp_evpn_vni_flood_mode_get(bgp, vpn)
			== VXLAN_FLOOD_HEAD_END_REPL) {
		build_evpn_type3_prefix(&p, vpn->eth_tag, &vpn->originator_ip);
		if (update_evpn_route(bgp, vpn, &p, 0, 0, 0, NULL)) {
			flog_err(EC_BGP_EVPN_ROUTE_CREATE,
				 "%u: Type3 route creation failure for VNI %u",
				 bgp->vrf_id, vni);
			return -1;
		}
	}

	bgp_evpn_l2vni_remote_route_processing(vpn);

	return 0;
}

/*
 * Handle change in setting for BUM handling. The supported values
 * are head-end replication and dropping all BUM packets. Any change
 * should be registered with zebra. Also, if doing head-end replication,
 * need to advertise local VNIs as EVPN RT-3 whereas, if BUM packets are
 * to be dropped, the RT-3s must be withdrawn.
 */
void bgp_evpn_flood_control_change(struct bgp *bgp)
{
	/*
	 * held: the release walks the VNIs once with the final modes, however
	 * many modes of the instance and its VNIs the transaction changes
	 * (bgp_evpn_hold.h)
	 */
	if (bgp_evpn_hold_note(bgp, NULL, BGP_EVPN_HOLD_FLOOD))
		return;

	hash_iterate(bgp->evpn_bd_hash, advertise_withdraw_type3, bgp);
}

/*
 * Cleanup EVPN information - invoked at the time of bgpd exit or when the
 * BGP instance (default) is being freed.
 */
void bgp_evpn_cleanup(struct bgp *bgp)
{
	struct bgp_evpn_l2vni_fq_irt_node *l2vni_fq_irt;
	struct bgp_evpn_l2vni_wildcard_irt_node *l2vni_wildcard_irt;
	struct bgp_evpn_vrf_fq_irt_node *vrf_fq_irt;
	struct bgp_evpn_vrf_wildcard_irt_node *vrf_wildcard_irt;

	/* Guard against double-call during termination */
	if (!bgp->evpn_bd_hash)
		return;

	hash_iterate(bgp->evpn_bd_hash, (void (*)(struct hash_bucket *, void *))free_vni_entry,
		     bgp);

	while ((l2vni_fq_irt = bgp_evpn_l2vni_fq_irt_pop(&bgp->l2vni_fq_irt_nodes))) {
		list_delete(&l2vni_fq_irt->evis);
		XFREE(MTYPE_BGP_EVPN_L2VNI_FQ_IRT_NODE, l2vni_fq_irt);
	}
	bgp_evpn_l2vni_fq_irt_fini(&bgp->l2vni_fq_irt_nodes);

	while ((l2vni_wildcard_irt =
			bgp_evpn_l2vni_wildcard_irt_pop(&bgp->l2vni_wildcard_irt_nodes))) {
		list_delete(&l2vni_wildcard_irt->evis);
		XFREE(MTYPE_BGP_EVPN_L2VNI_WILDCARD_IRT_NODE, l2vni_wildcard_irt);
	}
	bgp_evpn_l2vni_wildcard_irt_fini(&bgp->l2vni_wildcard_irt_nodes);

	while ((vrf_fq_irt = bgp_evpn_vrf_fq_irt_pop(&bgp->vrf_fq_irt_nodes))) {
		list_delete(&vrf_fq_irt->vrfs);
		XFREE(MTYPE_BGP_EVPN_VRF_FQ_IRT_NODE, vrf_fq_irt);
	}
	bgp_evpn_vrf_fq_irt_fini(&bgp->vrf_fq_irt_nodes);

	while ((vrf_wildcard_irt = bgp_evpn_vrf_wildcard_irt_pop(&bgp->vrf_wildcard_irt_nodes))) {
		list_delete(&vrf_wildcard_irt->vrfs);
		XFREE(MTYPE_BGP_EVPN_VRF_WILDCARD_IRT_NODE, vrf_wildcard_irt);
	}
	bgp_evpn_vrf_wildcard_irt_fini(&bgp->vrf_wildcard_irt_nodes);

	/*
	 * The SVI hash owns none of its entries: evpn_bd_free() releases each
	 * and frees the bridge domain, free_vni_entry() freed every one above.
	 */
	hash_clean_and_free(&bgp->evpn_bd_svi_hash, NULL);

	/*
	 * Why is the evpn_bd_hash freed at the top of this function and
	 * then deleted here?
	 */
	hash_clean_and_free(&bgp->evpn_bd_hash, NULL);

	bgp_evpn_rt_config_free(bgp->vrf_route_target_config);
	bgp->vrf_route_target_config = NULL;

	bgp_evpn_effective_wildcard_rt_list_flush(&bgp->effective_wildcard_import_rts);
	bgp_evpn_effective_wildcard_rt_slu_fini(&bgp->effective_wildcard_import_rts);
	bgp_evpn_effective_fq_rt_list_flush(&bgp->effective_fq_import_rts);
	bgp_evpn_effective_fq_rt_slu_fini(&bgp->effective_fq_import_rts);
	bgp_evpn_effective_fq_rt_list_flush(&bgp->effective_fq_export_rts);
	bgp_evpn_effective_fq_rt_slu_fini(&bgp->effective_fq_export_rts);

	list_delete(&bgp->l2vnis);

	/* bgp_evpn_init() made it */
	bgp_evpn_nh_finish(bgp);

	if (bgp->evpn_info) {
		ecommunity_free(&bgp->evpn_info->soo);
		darr_free(bgp->evpn_info->zebra_prefixes);
		darr_free(bgp->evpn_info->zebra_stale);
		XFREE(MTYPE_BGP_EVPN_INFO, bgp->evpn_info);
	}

	/* The configured RD goes with its text */
	UNSET_FLAG(bgp->vrf_flags, BGP_VRF_RD_CFGD);
	if (bgp->vrf_prd_pretty)
		XFREE(MTYPE_BGP_NAME, bgp->vrf_prd_pretty);
}

/*
 * Initialization for EVPN
 * Create
 *  VNI hash table
 *  hash for RT to VNI
 */
void bgp_evpn_init(struct bgp *bgp)
{
	bgp->evpn_bd_hash = hash_create(evpn_bd_hash_key_make, evpn_bd_hash_cmp, "BGP VNI Hash");
	bgp->evpn_bd_svi_hash = hash_create(evpn_bd_svi_hash_key_make, evpn_bd_svi_hash_cmp,
					    "BGP VNI hash based on SVI ifindex");
	bgp_evpn_l2vni_fq_irt_init(&bgp->l2vni_fq_irt_nodes);
	bgp_evpn_l2vni_wildcard_irt_init(&bgp->l2vni_wildcard_irt_nodes);
	bgp_evpn_vrf_fq_irt_init(&bgp->vrf_fq_irt_nodes);
	bgp_evpn_vrf_wildcard_irt_init(&bgp->vrf_wildcard_irt_nodes);
	bgp->vrf_route_target_config = bgp_evpn_rt_config_new();
	bgp_evpn_effective_wildcard_rt_slu_init(&bgp->effective_wildcard_import_rts);
	bgp_evpn_effective_fq_rt_slu_init(&bgp->effective_fq_import_rts);
	bgp_evpn_effective_fq_rt_slu_init(&bgp->effective_fq_export_rts);
	bgp->l2vnis = list_new();
	bgp->l2vnis->cmp = evpn_bd_list_cmp;
	bgp->evpn_info = XCALLOC(MTYPE_BGP_EVPN_INFO, sizeof(struct bgp_evpn_info));
	/* By default Duplicate Address Detection is enabled.
	 * Max-moves (N) 5, detection time (M) 180
	 * default action is warning-only
	 * freeze action permanently freezes address,
	 * and freeze time (auto-recovery) is disabled.
	 */
	if (bgp->evpn_info) {
		bgp->evpn_info->dup_addr_detect = true;
		bgp->evpn_info->dad_time = EVPN_DAD_DEFAULT_TIME;
		bgp->evpn_info->dad_max_moves = EVPN_DAD_DEFAULT_MAX_MOVES;
		bgp->evpn_info->dad_freeze = false;
		bgp->evpn_info->dad_freeze_time = 0;

		/*
		 * The default of an IP-VRF's primary IP, the EVPN instance's
		 * router ID as bgp_evpn_derive_pip() takes it. The default instance
		 * can be an IP-VRF as a tenant's instance is, and takes the
		 * same value with and without one, as its IP-VRF leaves it
		 * when it ends (an unset advertise-primary-ip).
		 */
		if (bgp->inst_type == BGP_INSTANCE_TYPE_VRF ||
		    bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT) {
			struct bgp *bgp_evpn = bgp_get_evpn();

			bgp->evpn_info->advertise_pip = BGP_EVPN_ADVERTISE_PIP_DEFAULT;
			if (bgp_evpn)
				ipaddr_set_v4(&bgp->evpn_info->pip_ip, bgp_evpn->router_id);
		}
	}

	/* Default BUM handling is to do head-end replication. */
	bgp->vxlan_flood_ctrl = VXLAN_FLOOD_HEAD_END_REPL;

	bgp_evpn_nh_init(bgp);
}

void bgp_evpn_vrf_delete(struct bgp *bgp_vrf)
{
	bgp_evpn_unmap_vrf_from_its_rts(bgp_vrf);
	bgp_evpn_nh_finish(bgp_vrf);
}

/*
 * Get the prefixlen of the ip prefix carried within the type5 evpn route.
 */
int bgp_evpn_get_type5_prefixlen(const struct prefix *pfx)
{
	struct prefix_evpn *evp = (struct prefix_evpn *)pfx;

	if (!pfx || pfx->family != AF_EVPN)
		return 0;

	if (evp->prefix.route_type != BGP_EVPN_IP_PREFIX_ROUTE)
		return 0;

	return evp->prefix.prefix_addr.ip_prefix_length;
}

/*
 * Should we register nexthop for this EVPN prefix for nexthop tracking?
 */
bool bgp_evpn_is_prefix_nht_supported(const struct prefix *pfx)
{
	struct prefix_evpn *evp = (struct prefix_evpn *)pfx;

	/*
	 * EVPN routes should be marked as valid only if the nexthop is
	 * reachable. Only if this happens, the route should be imported
	 * (into VNI or VRF routing tables) and/or advertised.
	 * Note: This is currently applied for EVPN type-1, type-2,
	 * type-3, type-4 and type-5 routes.
	 * It may be tweaked later on for other routes, or
	 * even removed completely when all routes are handled.
	 */
	if (pfx && pfx->family == AF_EVPN
	    && (evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE
		|| evp->prefix.route_type == BGP_EVPN_AD_ROUTE
		|| evp->prefix.route_type == BGP_EVPN_ES_ROUTE
		|| evp->prefix.route_type == BGP_EVPN_IMET_ROUTE
		|| evp->prefix.route_type == BGP_EVPN_IP_PREFIX_ROUTE))
		return true;

	return false;
}

static void *bgp_evpn_remote_ip_hash_alloc(void *p)
{
	const struct evpn_remote_ip *key = (const struct evpn_remote_ip *)p;
	struct evpn_remote_ip *ip;

	ip = XMALLOC(MTYPE_EVPN_REMOTE_IP, sizeof(struct evpn_remote_ip));
	*ip = *key;
	ip->macip_path_list = list_new();

	return ip;
}

static unsigned int bgp_evpn_remote_ip_hash_key_make(const void *p)
{
	const struct evpn_remote_ip *ip = p;
	const struct ipaddr *addr = &ip->addr;

	if (IS_IPADDR_V4(addr))
		return jhash_1word(addr->ipaddr_v4.s_addr, 0);

	return jhash2(addr->ipaddr_v6.s6_addr32,
		      array_size(addr->ipaddr_v6.s6_addr32), 0);
}

static bool bgp_evpn_remote_ip_hash_cmp(const void *p1, const void *p2)
{
	const struct evpn_remote_ip *ip1 = p1;
	const struct evpn_remote_ip *ip2 = p2;

	return !ipaddr_cmp(&ip1->addr, &ip2->addr);
}

static void bgp_evpn_remote_ip_hash_init(struct evpn_bd *vpn)
{
	if (!evpn_resolve_overlay_index())
		return;

	vpn->remote_ip_hash = hash_create(bgp_evpn_remote_ip_hash_key_make,
					  bgp_evpn_remote_ip_hash_cmp,
					  "BGP EVPN remote IP hash");
}

struct evpn_remote_ip_free_args {
	struct evpn_bd *vpn;
	bool force;
};

static void bgp_evpn_remote_ip_hash_free(struct hash_bucket *bucket, void *args)
{
	struct evpn_remote_ip *ip = (struct evpn_remote_ip *)bucket->data;
	struct evpn_remote_ip_free_args *free_args = args;
	struct evpn_bd *vpn = free_args->vpn;

	bgp_evpn_gateway_ip_unresolve(vpn, &ip->addr, free_args->force);

	list_delete(&ip->macip_path_list);

	hash_release(vpn->remote_ip_hash, ip);
	XFREE(MTYPE_EVPN_REMOTE_IP, ip);
}

/*
 * Free the remote IP hash of the EVI, unresolving the gateway IP nexthops it
 * resolved. With force, unresolve them even if another EVI still knows them.
 */
static void bgp_evpn_remote_ip_hash_destroy(struct evpn_bd *vpn, bool force)
{
	struct evpn_remote_ip_free_args args = { .vpn = vpn, .force = force };

	if (!evpn_resolve_overlay_index() || vpn->remote_ip_hash == NULL)
		return;

	hash_iterate(vpn->remote_ip_hash,
		     (void (*)(struct hash_bucket *, void *))bgp_evpn_remote_ip_hash_free, &args);

	hash_clean_and_free(&vpn->remote_ip_hash, NULL);
}

/* Add a remote MAC/IP route to hash table */
static void bgp_evpn_remote_ip_hash_add(struct evpn_bd *vpn, struct bgp_path_info *pi)
{
	struct evpn_remote_ip tmp;
	struct evpn_remote_ip *ip;
	struct prefix_evpn *evp;

	if (!evpn_resolve_overlay_index())
		return;

	if (pi->type != ZEBRA_ROUTE_BGP || pi->sub_type != BGP_ROUTE_IMPORTED
	    || !CHECK_FLAG(pi->flags, BGP_PATH_VALID))
		return;

	evp = (struct prefix_evpn *)&pi->net->rn->p;

	if (evp->family != AF_EVPN
	    || evp->prefix.route_type != BGP_EVPN_MAC_IP_ROUTE
	    || is_evpn_prefix_ipaddr_none(evp))
		return;

	tmp.addr = evp->prefix.macip_addr.ip;
	ip = hash_lookup(vpn->remote_ip_hash, &tmp);
	if (ip) {
		if (listnode_lookup(ip->macip_path_list, pi) != NULL)
			return;
		(void)listnode_add(ip->macip_path_list, pi);
		return;
	}

	ip = hash_get(vpn->remote_ip_hash, &tmp, bgp_evpn_remote_ip_hash_alloc);
	(void)listnode_add(ip->macip_path_list, pi);

	bgp_evpn_gateway_ip_reevaluate(vpn, vpn->bgp_vrf, evp);
}

/* Delete a remote MAC/IP route from hash table */
static void bgp_evpn_remote_ip_hash_del(struct evpn_bd *vpn, struct bgp_path_info *pi)
{
	struct evpn_remote_ip tmp;
	struct evpn_remote_ip *ip;
	struct prefix_evpn *evp;

	if (!evpn_resolve_overlay_index())
		return;

	evp = (struct prefix_evpn *)&pi->net->rn->p;

	if (evp->family != AF_EVPN
	    || evp->prefix.route_type != BGP_EVPN_MAC_IP_ROUTE
	    || is_evpn_prefix_ipaddr_none(evp))
		return;

	tmp.addr = evp->prefix.macip_addr.ip;
	ip = hash_lookup(vpn->remote_ip_hash, &tmp);
	if (ip == NULL)
		return;

	listnode_delete(ip->macip_path_list, pi);

	if (ip->macip_path_list->count == 0) {
		hash_release(vpn->remote_ip_hash, ip);
		list_delete(&ip->macip_path_list);
		XFREE(MTYPE_EVPN_REMOTE_IP, ip);
		bgp_evpn_gateway_ip_reevaluate(vpn, vpn->bgp_vrf, evp);
	}
}

static void bgp_evpn_remote_ip_hash_iterate(struct evpn_bd *vpn,
					    void (*func)(struct hash_bucket *, void *), void *arg)
{
	if (!evpn_resolve_overlay_index())
		return;

	hash_iterate(vpn->remote_ip_hash, func, arg);
}

static void show_remote_ip_entry(struct hash_bucket *bucket, void *args)
{
	char buf[INET6_ADDRSTRLEN];
	struct listnode *node = NULL;
	struct bgp_path_info *pi = NULL;
	struct vty *vty = (struct vty *)args;
	struct evpn_remote_ip *ip = (struct evpn_remote_ip *)bucket->data;

	vty_out(vty, "  Remote IP: %s\n",
		ipaddr2str(&ip->addr, buf, sizeof(buf)));
	vty_out(vty, "      Linked MAC/IP routes:\n");
	for (ALL_LIST_ELEMENTS_RO(ip->macip_path_list, node, pi))
		vty_out(vty, "        %pFX\n", &pi->net->rn->p);
}

void bgp_evpn_show_remote_ip_hash(struct hash_bucket *bucket, void *args)
{
	struct evpn_bd *vpn = (struct evpn_bd *)bucket->data;
	struct vty *vty = (struct vty *)args;

	vty_out(vty, "VNI: %u\n", vpn->vni);
	bgp_evpn_remote_ip_hash_iterate(
		vpn,
		(void (*)(struct hash_bucket *, void *))show_remote_ip_entry,
		vty);
	vty_out(vty, "\n");
}

static unsigned int evpn_bd_svi_hash_key_make(const void *p)
{
	const struct evpn_bd *vpn = p;

	return jhash_1word(vpn->svi_ifindex, 0);
}

static bool evpn_bd_svi_hash_cmp(const void *p1, const void *p2)
{
	const struct evpn_bd *vpn1 = p1;
	const struct evpn_bd *vpn2 = p2;

	return (vpn1->svi_ifindex == vpn2->svi_ifindex);
}

static struct evpn_bd *evpn_bd_svi_hash_lookup(struct bgp *bgp, ifindex_t svi)
{
	struct evpn_bd *vpn;
	struct evpn_bd tmp;

	memset(&tmp, 0, sizeof(tmp));
	tmp.svi_ifindex = svi;
	vpn = hash_lookup(bgp->evpn_bd_svi_hash, &tmp);
	return vpn;
}

/*
 * vpn, in no entry of the hash, has the SVI it names: it holds the entry, or
 * waits behind those that have the same SVI. An SVI that passes from one
 * bridge domain to another can be added for the new one before the old one
 * goes.
 */
static void evpn_bd_link_to_svi_hash(struct bgp *bgp, struct evpn_bd *vpn)
{
	struct evpn_bd *at;

	if (vpn->svi_ifindex == 0)
		return;

	at = hash_get(bgp->evpn_bd_svi_hash, vpn, hash_alloc_intern);
	if (at == vpn)
		return;
	while (at->svi_next)
		at = at->svi_next;
	at->svi_next = vpn;
}

/*
 * vpn has the SVI it names no more. Only its holder ends an entry: the next
 * one that waits takes it, and the gateway IPs it knows are checked again.
 */
static void evpn_bd_unlink_from_svi_hash(struct bgp *bgp, struct evpn_bd *vpn)
{
	struct evpn_bd *next = vpn->svi_next, *at;

	if (vpn->svi_ifindex == 0)
		return;

	vpn->svi_next = NULL;
	at = evpn_bd_svi_hash_lookup(bgp, vpn->svi_ifindex);
	if (at != vpn) {
		while (at && at->svi_next != vpn)
			at = at->svi_next;
		if (at)
			at->svi_next = next;
		return;
	}
	hash_release(bgp->evpn_bd_svi_hash, vpn);
	if (!next)
		return;
	(void)hash_get(bgp->evpn_bd_svi_hash, next, hash_alloc_intern);
	evpn_bd_gateways_reevaluate(next, next->bgp_vrf);
}

void bgp_evpn_show_vni_svi_hash(struct hash_bucket *bucket, void *args)
{
	struct evpn_bd *evpn = (struct evpn_bd *)bucket->data;
	struct vty *vty = (struct vty *)args;

	vty_out(vty, "SVI: %u VNI: %u\n", evpn->svi_ifindex, evpn->vni);
}

/*
 * Check if the IP is a known host in the EVI: there is a remote MAC/IP route
 * for it (in the EVI remote_ip_hash table) or a local one (a locally
 * originated path in the EVI IP table).
 */
static bool bgp_evpn_is_ip_known_in_vni(struct bgp *bgp_evpn, struct evpn_bd *vpn,
					const struct ipaddr *addr)
{
	struct evpn_remote_ip tmp;
	struct ethaddr mac = {};
	struct ipaddr ip = *addr;
	struct prefix_evpn p;
	struct bgp_dest *dest;
	struct bgp_path_info *pi;
	bool found = false;

	memset(&tmp, 0, sizeof(tmp));
	tmp.addr = *addr;
	if (vpn->remote_ip_hash && hash_lookup(vpn->remote_ip_hash, &tmp))
		return true;

	build_evpn_type2_prefix(&p, vpn->eth_tag, &mac, &ip);
	dest = bgp_evpn_vni_ip_node_lookup(vpn->ip_table, &p, NULL);
	if (!dest)
		return false;

	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
		if (bgp_evpn_is_path_local(bgp_evpn, pi) &&
		    !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED)) {
			found = true;
			break;
		}
	}
	bgp_dest_unlock_node(dest);

	return found;
}

/*
 * This function is called for a bgp_nexthop_cache entry when the nexthop is
 * gateway IP overlay index.
 * This function returns true if the gateway IP is a known host, from a remote
 * or a local MAC/IP route, in the EVI the gateway IP is reachable through:
 * - nht resolved it over an L2VNI SVI: the EVI of that SVI;
 * - nht resolved it over the L3VNI SVI of the tenant VRF, i.e. with a
 *   symmetric IRB host route: any EVI of that VRF.
 */
bool bgp_evpn_is_gateway_ip_resolved(struct bgp_nexthop_cache *bnc)
{
	struct bgp *bgp_evpn = NULL;
	struct evpn_bd *vpn = NULL;
	struct listnode *node;
	struct ipaddr addr;
	struct prefix *p;

	if (!evpn_resolve_overlay_index())
		return false;

	if (!bnc->nexthop || bnc->nexthop->ifindex == 0)
		return false;

	bgp_evpn = bgp_get_evpn();
	if (!bgp_evpn)
		return false;

	memset(&addr, 0, sizeof(addr));

	p = &bnc->prefix;
	if (p->family == AF_INET) {
		SET_IPADDR_V4(&addr);
		memcpy(&addr.ipaddr_v4, &p->u.prefix4, sizeof(struct in_addr));
	} else if (p->family == AF_INET6) {
		SET_IPADDR_V6(&addr);
		memcpy(&addr.ipaddr_v6, &p->u.prefix6, sizeof(struct in6_addr));
	} else
		return false;

	/*
	 * Gateway IP is resolved by nht over SVI interface.
	 * Use this SVI to find corresponding EVI(L2 context)
	 */
	vpn = evpn_bd_svi_hash_lookup(bgp_evpn, bnc->nexthop->ifindex);
	if (vpn)
		return vpn->bgp_vrf == bnc->bgp &&
		       bgp_evpn_is_ip_known_in_vni(bgp_evpn, vpn, &addr);

	/*
	 * Gateway IP is resolved over the L3VNI SVI, with the host route of a
	 * remote MAC/IP route (symmetric IRB). Look for the host in the EVIs
	 * of the tenant VRF.
	 */
	if (bnc->bgp->l3vni_svi_ifindex == 0 ||
	    bnc->nexthop->ifindex != bnc->bgp->l3vni_svi_ifindex)
		return false;

	for (ALL_LIST_ELEMENTS_RO(bnc->bgp->l2vnis, node, vpn))
		if (bgp_evpn_is_ip_known_in_vni(bgp_evpn, vpn, &addr))
			return true;

	return false;
}

/* Find the gateway IP nexthop for an IP address in a tenant VRF */
static struct bgp_nexthop_cache *bgp_evpn_gateway_ip_bnc_find(struct bgp *bgp_vrf,
							      const struct ipaddr *addr)
{
	afi_t afi;
	struct prefix p;

	memset(&p, 0, sizeof(p));

	if (addr->ipa_type == IPADDR_V4) {
		afi = AFI_IP;
		p.family = AF_INET;
		memcpy(&(p.u.prefix4), &(addr->ipaddr_v4),
		       sizeof(struct in_addr));
		p.prefixlen = IPV4_MAX_BITLEN;
	} else if (addr->ipa_type == IPADDR_V6) {
		afi = AFI_IP6;
		p.family = AF_INET6;
		memcpy(&(p.u.prefix6), &(addr->ipaddr_v6),
		       sizeof(struct in6_addr));
		p.prefixlen = IPV6_MAX_BITLEN;
	} else
		return NULL;

	return bnc_find(&bgp_vrf->nexthop_cache_table[afi], &p, 0, 0, true);
}

/*
 * A MAC/IP route was added to or deleted from the EVI, or the EVI's link to
 * bgp_vrf (NULL: none) or its SVI changed. If the route's IP is the gateway
 * IP of a nexthop of bgp_vrf that is L3 reachable, check again whether the
 * gateway IP is resolved: the IP may still (or now) be known from another
 * MAC/IP route, local or remote, or from another EVI.
 */
static void bgp_evpn_gateway_ip_reevaluate(struct evpn_bd *vpn, struct bgp *bgp_vrf,
					   const struct prefix_evpn *evp)
{
	struct bgp_nexthop_cache *bnc;
	bool resolved;

	if (!evpn_resolve_overlay_index() || !bgp_vrf)
		return;

	if (evp->prefix.route_type != BGP_EVPN_MAC_IP_ROUTE || is_evpn_prefix_ipaddr_none(evp))
		return;

	bnc = bgp_evpn_gateway_ip_bnc_find(bgp_vrf, &evp->prefix.macip_addr.ip);
	if (!bnc)
		return;

	resolved = bgp_evpn_is_gateway_ip_resolved(bnc);

	if (resolved && CHECK_FLAG(bnc->flags, BGP_NEXTHOP_EVPN_INCOMPLETE)) {
		UNSET_FLAG(bnc->flags, BGP_NEXTHOP_EVPN_INCOMPLETE);
		SET_FLAG(bnc->flags, BGP_NEXTHOP_VALID);
	} else if (!resolved && CHECK_FLAG(bnc->flags, BGP_NEXTHOP_VALID)) {
		UNSET_FLAG(bnc->flags, BGP_NEXTHOP_VALID);
		SET_FLAG(bnc->flags, BGP_NEXTHOP_EVPN_INCOMPLETE);
	} else
		return;

	if (BGP_DEBUG(nht, NHT))
		zlog_debug("%s(%u): vni %u mac/ip change, NH %pFX %s", bgp_vrf->name_pretty,
			   bgp_vrf->vrf_id, vpn->vni, &bnc->prefix,
			   resolved ? "resolved" : "unresolved");

	SET_FLAG(bnc->change_flags, BGP_NEXTHOP_MACIP_CHANGED);
	evaluate_paths(bnc);
}

/*
 * Check if the IP is a known host in an EVI of the tenant VRF other than
 * exclude. That is enough to resolve a gateway IP reached over the L3VNI SVI,
 * see bgp_evpn_is_gateway_ip_resolved().
 */
static bool bgp_evpn_ip_known_in_other_evi(struct bgp *bgp_vrf, const struct ipaddr *addr,
					   const struct evpn_bd *exclude)
{
	struct bgp *bgp_evpn;
	struct evpn_bd *vpn;
	struct listnode *node;

	bgp_evpn = bgp_get_evpn();
	if (!bgp_evpn)
		return false;

	for (ALL_LIST_ELEMENTS_RO(bgp_vrf->l2vnis, node, vpn))
		if (vpn != exclude && bgp_evpn_is_ip_known_in_vni(bgp_evpn, vpn, addr))
			return true;

	return false;
}

/*
 * The gateway IP addr that the EVI made known unresolved, when the EVI goes
 * away. With force, unresolve even a gateway IP that another EVI still knows,
 * for when gateway IP resolution is turned off.
 */
static void bgp_evpn_gateway_ip_unresolve(struct evpn_bd *vpn, struct ipaddr *addr, bool force)
{
	struct bgp_nexthop_cache *bnc;

	if (!vpn->bgp_vrf || vpn->svi_ifindex == 0)
		return;

	bnc = bgp_evpn_gateway_ip_bnc_find(vpn->bgp_vrf, addr);
	if (!bnc)
		return;

	/*
	 * The gateway IP is reachable through the SVI of this EVI, or through
	 * the L3VNI SVI with the host route of a MAC/IP route of this EVI.
	 */
	if (!bnc->nexthop || (bnc->nexthop->ifindex != vpn->svi_ifindex &&
			      (vpn->bgp_vrf->l3vni_svi_ifindex == 0 ||
			       bnc->nexthop->ifindex != vpn->bgp_vrf->l3vni_svi_ifindex)))
		return;

	/*
	 * Over the L3VNI SVI, a MAC/IP route in any EVI of the VRF resolves the
	 * gateway IP: keep it while another EVI still knows the IP.
	 */
	if (!force && bnc->nexthop->ifindex != vpn->svi_ifindex &&
	    bgp_evpn_ip_known_in_other_evi(vpn->bgp_vrf, addr, vpn))
		return;

	if (BGP_DEBUG(nht, NHT))
		zlog_debug("%s(%u): vni %u mac/ip delete for NH %pFX", vpn->bgp_vrf->name_pretty,
			   vpn->tenant_vrf_id, vpn->vni, &bnc->prefix);

	if (CHECK_FLAG(bnc->flags, BGP_NEXTHOP_VALID)) {
		UNSET_FLAG(bnc->flags, BGP_NEXTHOP_VALID);
		SET_FLAG(bnc->flags, BGP_NEXTHOP_EVPN_INCOMPLETE);
		SET_FLAG(bnc->change_flags, BGP_NEXTHOP_MACIP_CHANGED);
		evaluate_paths(bnc);
	}
}

void bgp_evpn_handle_resolve_overlay_index_set(struct hash_bucket *bucket,
					       void *arg)
{
	struct evpn_bd *vpn = (struct evpn_bd *)bucket->data;
	const struct prefix_evpn *evp;
	struct bgp_dest *dest;
	struct bgp_path_info *pi;

	bgp_evpn_remote_ip_hash_init(vpn);

	for (dest = bgp_table_top(vpn->ip_table); dest; dest = bgp_route_next(dest)) {
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
			bgp_evpn_remote_ip_hash_add(vpn, pi);

		/* The gateway IP may be known from a local MAC/IP route */
		evp = (const struct prefix_evpn *)bgp_dest_get_prefix(dest);
		bgp_evpn_gateway_ip_reevaluate(vpn, vpn->bgp_vrf, evp);
	}
}

void bgp_evpn_handle_resolve_overlay_index_unset(struct hash_bucket *bucket,
						 void *arg)
{
	struct evpn_bd *vpn = (struct evpn_bd *)bucket->data;
	const struct prefix_evpn *evp;
	struct bgp_dest *dest;
	struct ipaddr ip;

	bgp_evpn_remote_ip_hash_destroy(vpn, true);

	/* Unresolve the gateway IPs known from local MAC/IP routes too */
	for (dest = bgp_table_top(vpn->ip_table); dest; dest = bgp_route_next(dest)) {
		evp = (const struct prefix_evpn *)bgp_dest_get_prefix(dest);
		if (evp->prefix.route_type != BGP_EVPN_MAC_IP_ROUTE ||
		    is_evpn_prefix_ipaddr_none(evp))
			continue;

		ip = evp->prefix.macip_addr.ip;
		bgp_evpn_gateway_ip_unresolve(vpn, &ip, true);
	}
}

/*
 * Helper function for getting the correct label index for l3vni.
 *
 * Returns the label with the l3vni of the path's label stack.
 *
 * L3vni is always last label. Type5 will only
 * have one label, Type2 will have two.
 *
 */
mpls_label_t *bgp_evpn_path_info_labels_get_l3vni(mpls_label_t *labels,
						  uint8_t num_labels)
{
	if (!labels)
		return NULL;

	if (!num_labels)
		return NULL;

	return &labels[num_labels - 1];
}

/*
 * Returns the l3vni of the path converted from the label stack.
 */
vni_t bgp_evpn_path_info_get_l3vni(const struct bgp_path_info *pi)
{
	if (!BGP_PATH_INFO_NUM_LABELS(pi))
		return 0;

	return label2vni(
		bgp_evpn_path_info_labels_get_l3vni(pi->extra->labels->label,
						    pi->extra->labels
							    ->num_labels));
}

/*
 * Returns true if the l3vni of any of this path doesn't match vrf's l3vni.
 */
bool bgp_evpn_path_is_dvni(const struct bgp *bgp_vrf, const struct bgp_path_info *pi)
{
	vni_t vni = 0;

	vni = bgp_evpn_path_info_get_l3vni(pi);

	if ((vni > 0) && (vni != bgp_vrf->l3vni))
		return true;

	return false;
}

/*
 * Returns true if the l3vni of any of the mpath's doesn't match vrf's l3vni.
 */
bool bgp_evpn_mpath_has_dvni(const struct bgp *bgp_vrf,
			     struct bgp_path_info *mpinfo)
{
	for (; mpinfo; mpinfo = bgp_path_info_mpath_next(mpinfo)) {
		if (bgp_evpn_path_is_dvni(bgp_vrf, mpinfo))
			return true;
	}

	return false;
}


/*
 * The system IP is only usable as a nexthop if it is set and belongs to the
 * same family as the VTEP-IP it replaces. struct ipaddr is a union, taking
 * the address of the other family would advertise the bytes of whatever is
 * stored in it, padded with zeroes.
 */
static bool bgp_evpn_pip_ip_usable(struct bgp *bgp_vrf, const struct ipaddr *vtep_ip)
{
	struct ipaddr *pip_ip = &bgp_vrf->evpn_info->pip_ip;

	if (pip_ip->ipa_type != vtep_ip->ipa_type)
		return false;

	return !ipaddr_is_zero(pip_ip);
}

/*
 * From tenant vrf instance's L3VNI source VTEP_IP fill V4 or V6
 * version of attr's nexthop field from PIP.
 */
void bgp_evpn_fill_rmac_nh_to_attr(struct bgp *bgp_vrf, struct attr *attr, struct prefix_evpn *evp,
				   struct ipaddr *vtep_ip)
{
	bool use_pip;

	if (!bgp_vrf || !attr)
		return;

	use_pip = bgp_vrf->evpn_info->advertise_pip && bgp_vrf->evpn_info->is_anycast_mac;

	/* The system IP is derived from the L3VNI tunnel source, it is not
	 * available before zebra has announced the L3VNI. Both the RMAC and
	 * the nexthop have to fall back to the anycast values then, remote
	 * VTEPs use the pair to encapsulate towards this VTEP.
	 */
	if (use_pip && !bgp_evpn_pip_ip_usable(bgp_vrf, &bgp_vrf->originator_ip)) {
		if (bgp_debug_zebra(NULL))
			zlog_debug("VRF %s evp %pFX advertise-pip primary ip %pIA does not match VTEP-IP %pIA, using the anycast IP",
				   vrf_id_to_name(bgp_vrf->vrf_id), evp,
				   &bgp_vrf->evpn_info->pip_ip, &bgp_vrf->originator_ip);
		use_pip = false;
	}

	/* Advertise Primary IP (PIP) is enabled, send individual
	 * IP (default instance router-id) as nexthop.
	 * PIP is disabled or vrr interface is not present
	 * use anycast-IP as nexthop and anycast RMAC.
	 */
	if (!use_pip) {
		bgp_attr_set_rmac(attr, &bgp_vrf->rmac);
		if (IS_IPADDR_V4(&bgp_vrf->originator_ip)) {
			attr->nexthop = bgp_vrf->originator_ip.ipaddr_v4;
			attr->mp_nexthop_global_in = bgp_vrf->originator_ip.ipaddr_v4;
			attr->mp_nexthop_len = BGP_ATTR_NHLEN_IPV4;
			bgp_attr_set(attr, BGP_ATTR_NEXT_HOP);
		} else {
			IPV6_ADDR_COPY(&attr->mp_nexthop_global, &bgp_vrf->originator_ip.ipaddr_v6);
			attr->mp_nexthop_len = BGP_ATTR_NHLEN_IPV6_GLOBAL;
		}
		if (vtep_ip)
			*vtep_ip = bgp_vrf->originator_ip;
	} else {
		/* copy sys rmac and the system IP of the VTEP-IP family */
		bgp_attr_set_rmac(attr, &bgp_vrf->evpn_info->pip_rmac);
		bgp_evpn_vtep_ip_to_attr_nh(&bgp_vrf->evpn_info->pip_ip, attr);
		if (vtep_ip)
			*vtep_ip = bgp_vrf->evpn_info->pip_ip;
	}
}

/* Upon aggregate set trigger unimport suppressed routes
 * from EVPN
 */
void bgp_aggr_supp_withdraw_from_evpn(struct bgp *bgp, afi_t afi, safi_t safi)
{
	struct bgp_dest *agg_dest, *dest, *top;
	const struct prefix *aggr_p;
	struct bgp_aggregate *bgp_aggregate;
	struct bgp_table *table;
	struct bgp_path_info *pi;

	if (!bgp_get_evpn() || !(advertise_type5_routes_bestpath(bgp, afi, safi) ||
				 advertise_type5_routes_multipath(bgp, afi, safi)))
		return;

	/* Aggregate-address table walk. */
	table = bgp->rib[afi][safi];
	for (agg_dest = bgp_table_top(bgp->aggregate[afi][safi]); agg_dest;
	     agg_dest = bgp_route_next(agg_dest)) {
		bgp_aggregate = bgp_dest_get_bgp_aggregate_info(agg_dest);

		if (bgp_aggregate == NULL)
			continue;

		aggr_p = bgp_dest_get_prefix(agg_dest);

		/* Look all nodes below the aggregate prefix in
		 * global AFI/SAFI table (IPv4/IPv6).
		 * Trigger withdrawal (this will be Type-5 routes only)
		 * from EVPN Global table.
		 */
		top = bgp_node_get(table, aggr_p);
		for (dest = bgp_node_get(table, aggr_p); dest;
		     dest = bgp_route_next_until(dest, top)) {
			const struct prefix *dest_p = bgp_dest_get_prefix(dest);

			if (dest_p->prefixlen <= aggr_p->prefixlen)
				continue;

			for (pi = bgp_dest_get_bgp_path_info(dest); pi;
			     pi = pi->next) {
				if (pi->sub_type == BGP_ROUTE_AGGREGATE)
					continue;

				/* Only Suppressed route remove from EVPN */
				if (!bgp_path_suppressed(pi))
					continue;

				if (BGP_DEBUG(zebra, ZEBRA))
					zlog_debug("%s aggregated %pFX remove suppressed route %pFX",
						   __func__, aggr_p, dest_p);

				if (!is_route_injectable_into_evpn_non_supp(bgp, afi, safi, pi))
					continue;

				bgp_evpn_withdraw_type5_route(bgp, pi, dest_p, afi, safi);
			}
		}
		bgp_dest_unlock_node(top);
	}
}

static uint32_t bgp_evpn_addpath_id_for_path(const struct bgp *bgp, const struct bgp_path_info *pi,
					     afi_t afi)
{
	if (!bgp || !pi)
		return 0;
	if (afi != AFI_IP && afi != AFI_IP6)
		return 0;
	if (!advertise_type5_routes_multipath(bgp, afi, SAFI_UNICAST))
		return 0;

	return pi->tx_addpath.addpath_tx_id[BGP_ADDPATH_ALL];
}
