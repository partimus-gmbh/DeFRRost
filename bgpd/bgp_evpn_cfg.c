// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Configuration API of the EVPN area, see bgp_evpn_cfg.h. The texts, the
 * order of the refusals and the bodies of the setters are the ones of the
 * classic CLI handlers: same order of side effects, the same result when
 * the value is already set.
 *
 * Every setter (not a rule, not a check) runs inside
 * the outer hold of a transaction (bgp_commit_hold_scope(),
 * bgp_commit_hold.h): one classic command is one transaction, its EVPN
 * publications go out once at the end of the setter, under what the
 * setter left. Inside a held transaction (the model's apply) the setter
 * records into it.
 */

#include <zebra.h>

#include "hash.h"
#include "ipaddr.h"
#include "linklist.h"
#include "memory.h"
#include "prefix.h"
#include "routemap.h"
#include "vxlan.h"

#include "bgpd/bgp_evpn_cfg.h"
#include "bgpd/bgp_addpath.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_errors.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_memory.h"
#include "bgpd/bgp_zebra.h"
#include "bgpd/bgp_model_evpn.h"
#include "bgpd/bgp_rd.h"
#include "bgpd/bgp_commit_hold.h"

/*
 * The primitives of the EVPN policy, see bgp_evpn_cfg.h. They live here, beside the
 * classic setters that call them, and call the route actions of
 * bgp_evpn.c across the file boundary, where a unit program sees each
 * call (tests/bgpd/test_bgp_evpn_policy.c).
 */

/* Two route target lists hold the same entries. */
static bool cfgd_rt_list_same(struct bgp_evpn_cfgd_rt_slu_head *a,
			      struct bgp_evpn_cfgd_rt_slu_head *b)
{
	struct bgp_evpn_cfgd_rt *ra, *rb;

	if (bgp_evpn_cfgd_rt_slu_count(a) != bgp_evpn_cfgd_rt_slu_count(b))
		return false;
	/* both are sorted and unique: compare pairwise */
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

static void cfgd_rt_list_copy(struct bgp_evpn_cfgd_rt_slu_head *to,
			      struct bgp_evpn_cfgd_rt_slu_head *from)
{
	struct bgp_evpn_cfgd_rt *cfgd_rt;

	frr_each (bgp_evpn_cfgd_rt_slu, from, cfgd_rt)
		bgp_evpn_cfgd_rt_slu_add(to, bgp_evpn_cfgd_rt_dup(cfgd_rt));
}

static void cfgd_rt_list_flush(struct bgp_evpn_cfgd_rt_slu_head *head)
{
	struct bgp_evpn_cfgd_rt *cfgd_rt;

	while ((cfgd_rt = bgp_evpn_cfgd_rt_slu_pop(head)))
		bgp_evpn_cfgd_rt_free(cfgd_rt);
}

/* a and b exchange their entries */
static void cfgd_rt_list_swap(struct bgp_evpn_cfgd_rt_slu_head *a,
			      struct bgp_evpn_cfgd_rt_slu_head *b)
{
	struct bgp_evpn_cfgd_rt_slu_head tmp;
	struct bgp_evpn_cfgd_rt *cfgd_rt;

	bgp_evpn_cfgd_rt_slu_init(&tmp);
	while ((cfgd_rt = bgp_evpn_cfgd_rt_slu_pop(a)))
		bgp_evpn_cfgd_rt_slu_add(&tmp, cfgd_rt);
	while ((cfgd_rt = bgp_evpn_cfgd_rt_slu_pop(b)))
		bgp_evpn_cfgd_rt_slu_add(a, cfgd_rt);
	while ((cfgd_rt = bgp_evpn_cfgd_rt_slu_pop(&tmp)))
		bgp_evpn_cfgd_rt_slu_add(b, cfgd_rt);
	bgp_evpn_cfgd_rt_slu_fini(&tmp);
}

static void vni_want_init(struct bgp_evpn_vni_want *want)
{
	memset(want, 0, sizeof(*want));
	bgp_evpn_cfgd_rt_slu_init(&want->rt.cfgd_import);
	bgp_evpn_cfgd_rt_slu_init(&want->rt.cfgd_export);
}

void bgp_evpn_vni_want_get(struct evpn_bd *vpn, struct bgp_evpn_vni_want *want)
{
	vni_want_init(want);
	want->configured = !!evpn_bd_is_configured(vpn);
	want->rd_cfgd = evpn_bd_is_rd_configured(vpn);
	want->prd = vpn->evi->prd;
	want->rd_pretty = vpn->evi->prd_pretty;
	want->rt.autort_cfgd_import = vpn->evi->rt_config->autort_cfgd_import;
	want->rt.autort_cfgd_export = vpn->evi->rt_config->autort_cfgd_export;
	cfgd_rt_list_copy(&want->rt.cfgd_import, &vpn->evi->rt_config->cfgd_import);
	cfgd_rt_list_copy(&want->rt.cfgd_export, &vpn->evi->rt_config->cfgd_export);
	want->rfc8365_import = vpn->evi->autort_rfc8365_import;
	want->rfc8365_export = vpn->evi->autort_rfc8365_export;
	want->flood = vpn->vxlan_flood_ctrl;
	want->advertise_subnet = !!vpn->advertise_subnet;
}

void bgp_evpn_vni_want_empty(const struct bgp *bgp, struct bgp_evpn_vni_want *want)
{
	vni_want_init(want);
	want->rt.autort_cfgd_import = BGP_EVPN_AUTORT_NOT_CFGD;
	want->rt.autort_cfgd_export = BGP_EVPN_AUTORT_NOT_CFGD;
	want->rfc8365_import = bgp->autort_rfc8365_import;
	want->rfc8365_export = bgp->autort_rfc8365_export;
	want->flood = VXLAN_FLOOD_INHERIT_GLOBAL;
}

void bgp_evpn_vni_want_fini(struct bgp_evpn_vni_want *want)
{
	cfgd_rt_list_flush(&want->rt.cfgd_import);
	cfgd_rt_list_flush(&want->rt.cfgd_export);
	bgp_evpn_cfgd_rt_slu_fini(&want->rt.cfgd_import);
	bgp_evpn_cfgd_rt_slu_fini(&want->rt.cfgd_export);
}

/* The RD value of the want: the configured one, or the VNI's auto RD. */
static void vni_want_rd(const struct bgp *bgp, const struct evpn_bd *vpn,
			const struct bgp_evpn_vni_want *want, struct prefix_rd *prd)
{
	if (want->rd_cfgd)
		*prd = want->prd;
	else
		form_auto_rd(bgp->router_id, vpn->evi->rd_id, prd);
}

void bgp_evpn_vni_policy_apply(struct bgp *bgp, struct evpn_bd *vpn, struct bgp_evpn_vni_want *want)
{
	struct bgp_evpn_rt_config *rt_config = vpn->evi->rt_config;
	struct prefix_rd new_prd;
	bool live = evpn_bd_is_live(vpn);
	bool rd_mark, rd_value, import, export, flood, subnet, configured;
	bool import_moves, export_moves;

	/* the configured mark is part of the want */
	configured = want->configured != !!evpn_bd_is_configured(vpn);
	vni_want_rd(bgp, vpn, want, &new_prd);
	rd_value = memcmp(vpn->evi->prd.val, new_prd.val, sizeof(new_prd.val)) != 0;
	rd_mark = want->rd_cfgd != !!evpn_bd_is_rd_configured(vpn) ||
		  (want->rd_cfgd && (!vpn->evi->prd_pretty || !want->rd_pretty ||
				     strcmp(vpn->evi->prd_pretty, want->rd_pretty) != 0));
	import = want->rt.autort_cfgd_import != rt_config->autort_cfgd_import ||
		 want->rfc8365_import != vpn->evi->autort_rfc8365_import ||
		 !cfgd_rt_list_same(&want->rt.cfgd_import, &rt_config->cfgd_import);
	export = want->rt.autort_cfgd_export != rt_config->autort_cfgd_export ||
		 want->rfc8365_export != vpn->evi->autort_rfc8365_export ||
		 !cfgd_rt_list_same(&want->rt.cfgd_export, &rt_config->cfgd_export);
	flood = want->flood != vpn->vxlan_flood_ctrl;
	subnet = want->advertise_subnet != !!vpn->advertise_subnet;

	if (!configured && !rd_value && !rd_mark && !import && !export && !flood && !subnet)
		return;

	/*
	 * The route-target configuration is taken where it changed; the
	 * imports and the routes move only where the effective set does (a
	 * format bit of an auto route target that is not in effect moves
	 * nothing).
	 */
	import_moves = import &&
		       bgp_evpn_l2vni_import_rts_differ(vpn, &want->rt, want->rfc8365_import);
	export_moves = export &&
		       bgp_evpn_l2vni_export_rts_differ(bgp, vpn, &want->rt, want->rfc8365_export);

	/* Release old: the local routes under the old RD, the imports under
	 * the old import route targets. An export-only change releases
	 * nothing: the routes are updated in place below.
	 */
	if (rd_value && live)
		bgp_evpn_handle_rd_change(bgp, vpn, 1);
	if (import_moves) {
		if (live)
			bgp_evpn_uninstall_routes(bgp, vpn);
		bgp_evpn_unmap_vni_from_its_rts(bgp, vpn);
	}

	/* Bind new. */
	if (configured) {
		if (want->configured)
			SET_FLAG(vpn->flags, EVPN_BD_FLAG_CFGD);
		else
			UNSET_FLAG(vpn->flags, EVPN_BD_FLAG_CFGD);
	}
	if (rd_value || rd_mark) {
		if (want->rd_cfgd) {
			char *pretty = XSTRDUP(MTYPE_BGP_NAME,
					       want->rd_pretty ? want->rd_pretty : "");

			/* the want may borrow the VNI's own text: copy first */
			XFREE(MTYPE_BGP_NAME, vpn->evi->prd_pretty);
			vpn->evi->prd = want->prd;
			vpn->evi->prd_pretty = pretty;
			SET_FLAG(vpn->evi->flags, EVPN_EVI_FLAG_RD_CFGD);
		} else
			bgp_evpn_derive_auto_rd(bgp, vpn);
	}
	if (import) {
		rt_config->autort_cfgd_import = want->rt.autort_cfgd_import;
		vpn->evi->autort_rfc8365_import = want->rfc8365_import;
		cfgd_rt_list_swap(&rt_config->cfgd_import, &want->rt.cfgd_import);
		bgp_evpn_l2vni_regenerate_effective_import_rts(bgp, vpn);
		if (import_moves)
			bgp_evpn_map_vni_to_its_rts(bgp, vpn);
	}
	if (export) {
		rt_config->autort_cfgd_export = want->rt.autort_cfgd_export;
		vpn->evi->autort_rfc8365_export = want->rfc8365_export;
		cfgd_rt_list_swap(&rt_config->cfgd_export, &want->rt.cfgd_export);
		bgp_evpn_l2vni_regenerate_effective_export_rts(bgp, vpn);
	}
	if (flood)
		vpn->vxlan_flood_ctrl = want->flood;
	if (subnet)
		vpn->advertise_subnet = want->advertise_subnet;

	/*
	 * Install new. Every changed member acts, none stands in for another:
	 * the export regenerates the attributes of the local routes from
	 * their sources, the RD advertises the local routes under the new RD,
	 * and the RD's advertisement copies what the per-VNI table holds, so
	 * the regeneration comes first (and so in the release of a hold,
	 * bgp_evpn_hold.h).
	 */
	if (import_moves && live)
		bgp_evpn_install_routes(bgp, vpn);
	if (export_moves && live)
		bgp_evpn_handle_export_rt_change(bgp, vpn);
	if (rd_value && live)
		bgp_evpn_handle_rd_change(bgp, vpn, 0);
	if (flood)
		bgp_evpn_flood_control_change(bgp);
}

/* The IP-VRF. */

void bgp_evpn_vrf_want_get(const struct bgp *bgp_vrf, struct bgp_evpn_vrf_want *want)
{
	const struct bgp_evpn_info *info = bgp_vrf->evpn_info;

	memset(want, 0, sizeof(*want));
	want->rd_cfgd = CHECK_FLAG(bgp_vrf->vrf_flags, BGP_VRF_RD_CFGD);
	want->prd = bgp_vrf->vrf_prd;
	want->rd_pretty = bgp_vrf->vrf_prd_pretty;
	want->advertise_pip = info->advertise_pip;
	want->pip_ip = info->pip_ip_static;
	memcpy(&want->pip_mac, &info->pip_rmac_static, ETH_ALEN);
}

/* The RD value of the want: the configured one, or the VRF's auto RD. */
static void vrf_want_rd(const struct bgp *bgp_vrf, const struct bgp_evpn_vrf_want *want,
			struct prefix_rd *prd)
{
	const struct bgp *bgp_evpn = bgp_get_evpn();
	struct in_addr router_id = {};

	if (want->rd_cfgd) {
		*prd = want->prd;
		return;
	}
	/* as bgp_evpn_derive_auto_rd_for_vrf() */
	if (bgp_evpn)
		router_id = bgp_evpn->router_id;
	form_auto_rd(router_id, bgp_model_evpn_vrf_rd_index(bgp_vrf), prd);
}

/* Whether two static primary IPs are the same: none and the unspecified address are one. */
static bool pip_ip_same(const struct ipaddr *a, const struct ipaddr *b)
{
	if (ipaddr_is_zero(a) || ipaddr_is_zero(b))
		return ipaddr_is_zero(a) && ipaddr_is_zero(b);
	return ipaddr_is_same(a, b);
}

/*
 * The routes that carry the primary IP and MAC, after a change of them: the
 * type-5 routes of bgp_vrf and the IRB type-2 routes of its L2VNIs.
 */
static void pip_publish(struct bgp *bgp_vrf)
{
	struct bgp *bgp_evpn = bgp_get_evpn();
	struct listnode *node = NULL;
	struct evpn_bd *vpn = NULL;

	if (!is_evpn_enabled())
		return;
	/* EVPN is on in the process: there is an EVPN instance */
	assert(bgp_evpn);
	update_advertise_vrf_routes(bgp_vrf);
	for (ALL_LIST_ELEMENTS_RO(bgp_vrf->l2vnis, node, vpn))
		update_routes_for_vni(bgp_evpn, vpn);
}

void bgp_evpn_vrf_policy_apply(struct bgp *bgp_vrf, const struct bgp_evpn_vrf_want *want)
{
	struct bgp_evpn_info *info = bgp_vrf->evpn_info;
	struct prefix_rd new_prd;
	bool rd_value, rd_mark, pip;
	bool cfgd = CHECK_FLAG(bgp_vrf->vrf_flags, BGP_VRF_RD_CFGD);

	vrf_want_rd(bgp_vrf, want, &new_prd);
	/*
	 * The value of the RD is the want's where a configured RD is before
	 * or after, and where the VRF holds an L3VNI: its auto RD was derived
	 * at the L3VNI's add, so an index or a router-id that gives another
	 * auto RD moves its routes. Automatic before and after on a VRF
	 * without an L3VNI, the value belongs to the derivation at the add
	 * (bgp_evpn_derive_auto_rd_for_vrf()): such a VRF holds none yet, and
	 * a command that leaves the RD automatic must not derive it, withdraw
	 * and advertise again.
	 */
	rd_value = (cfgd || want->rd_cfgd || bgp_vrf->l3vni) &&
		   memcmp(bgp_vrf->vrf_prd.val, new_prd.val, sizeof(new_prd.val)) != 0;
	rd_mark = want->rd_cfgd != cfgd ||
		  (want->rd_cfgd && (!bgp_vrf->vrf_prd_pretty || !want->rd_pretty ||
				     strcmp(bgp_vrf->vrf_prd_pretty, want->rd_pretty) != 0));
	pip = want->advertise_pip != info->advertise_pip ||
	      !pip_ip_same(&want->pip_ip, &info->pip_ip_static) ||
	      memcmp(&want->pip_mac, &info->pip_rmac_static, ETH_ALEN) != 0;

	if (!rd_value && !rd_mark && !pip)
		return;

	/* Release old: the type-5 routes under the old RD. */
	if (rd_value)
		bgp_evpn_handle_vrf_rd_change(bgp_vrf, 1);

	/* Bind new. */
	if (rd_value || rd_mark) {
		if (want->rd_cfgd) {
			char *pretty = XSTRDUP(MTYPE_BGP_NAME,
					       want->rd_pretty ? want->rd_pretty : "");

			XFREE(MTYPE_BGP_NAME, bgp_vrf->vrf_prd_pretty);
			bgp_vrf->vrf_prd = want->prd;
			bgp_vrf->vrf_prd_pretty = pretty;
			SET_FLAG(bgp_vrf->vrf_flags, BGP_VRF_RD_CFGD);
		} else {
			UNSET_FLAG(bgp_vrf->vrf_flags, BGP_VRF_RD_CFGD);
			bgp_evpn_derive_auto_rd_for_vrf(bgp_vrf);
			XFREE(MTYPE_BGP_NAME, bgp_vrf->vrf_prd_pretty);
		}
	}
	if (pip) {
		info->advertise_pip = want->advertise_pip;
		/* none is held as IPADDR_NONE, whichever form the want gives */
		if (!ipaddr_is_zero(&want->pip_ip))
			info->pip_ip_static = want->pip_ip;
		else
			memset(&info->pip_ip_static, 0, sizeof(info->pip_ip_static));
		memcpy(&info->pip_rmac_static, &want->pip_mac, ETH_ALEN);
		/* the advertised IP and MAC, as one pair */
		bgp_evpn_derive_pip(bgp_vrf);
	}

	/* Install new: under the new RD everything, else the PIP carriers. */
	if (rd_value)
		bgp_evpn_handle_vrf_rd_change(bgp_vrf, 0);
	if (pip)
		pip_publish(bgp_vrf);
}

/* The domain. */

void bgp_evpn_domain_want_get(const struct bgp *bgp, struct bgp_evpn_domain_want *want)
{
	memset(want, 0, sizeof(*want));
	if (bgp) {
		want->flood = bgp->vxlan_flood_ctrl;
		want->dad = bgp->evpn_info->dup_addr_detect;
		want->dad_max_moves = bgp->evpn_info->dad_max_moves;
		want->dad_time = bgp->evpn_info->dad_time;
		want->dad_freeze = bgp->evpn_info->dad_freeze;
		want->dad_freeze_time = bgp->evpn_info->dad_freeze_time;
	}
	want->use_l3nhg = bgp_mh_info->host_routes_use_l3nhg;
	want->ead_evi_rx = bgp_mh_info->enable_ead_evi_rx;
	want->ead_evi_tx = bgp_mh_info->enable_ead_evi_tx;
	want->evi_per_es_frag = bgp_mh_info->evi_per_es_frag;
}

void bgp_evpn_domain_apply(struct bgp *bgp, const struct bgp_evpn_domain_want *want)
{
	if (bgp) {
		struct bgp_evpn_info *info = bgp->evpn_info;

		if (want->flood != bgp->vxlan_flood_ctrl) {
			bgp->vxlan_flood_ctrl = want->flood;
			bgp_evpn_flood_control_change(bgp);
		}
		if (want->dad != info->dup_addr_detect ||
		    want->dad_max_moves != info->dad_max_moves ||
		    want->dad_time != (uint32_t)info->dad_time ||
		    want->dad_freeze != info->dad_freeze ||
		    want->dad_freeze_time != info->dad_freeze_time) {
			info->dup_addr_detect = want->dad;
			info->dad_max_moves = want->dad_max_moves;
			info->dad_time = want->dad_time;
			info->dad_freeze = want->dad_freeze;
			info->dad_freeze_time = want->dad_freeze_time;
		}
	}

	/* the process's multihoming settings; each tells its readers */
	if (want->use_l3nhg != bgp_mh_info->host_routes_use_l3nhg)
		bgp_evpn_mh_use_l3nhg_change(want->use_l3nhg);
	if (want->ead_evi_rx != bgp_mh_info->enable_ead_evi_rx) {
		bgp_mh_info->enable_ead_evi_rx = want->ead_evi_rx;
		bgp_evpn_switch_ead_evi_rx();
	}
	if (want->ead_evi_tx != bgp_mh_info->enable_ead_evi_tx) {
		bgp_mh_info->enable_ead_evi_tx = want->ead_evi_tx;
		bgp_evpn_switch_ead_evi_tx();
	}
	if (want->evi_per_es_frag != bgp_mh_info->evi_per_es_frag)
		bgp_evpn_mh_evi_per_es_frag_change(want->evi_per_es_frag);
}

/* Classic adapters and setters. */

/* default-originate */

static void default_originate_apply(struct bgp *bgp_vrf, afi_t afi, bool add)
{
	safi_t safi = SAFI_UNICAST; /* ipv4/ipv6 unicast */

	if (add) {
		/* bail if we are already advertising default route */
		if (evpn_default_originate_set(bgp_vrf, afi, safi))
			return;

		if (afi == AFI_IP)
			SET_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN],
				 BGP_L2VPN_EVPN_DEFAULT_ORIGINATE_IPV4);
		else if (afi == AFI_IP6)
			SET_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN],
				 BGP_L2VPN_EVPN_DEFAULT_ORIGINATE_IPV6);
	} else {
		/* bail out if we haven't advertised the default route */
		if (!evpn_default_originate_set(bgp_vrf, afi, safi))
			return;
		if (afi == AFI_IP)
			UNSET_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN],
				   BGP_L2VPN_EVPN_DEFAULT_ORIGINATE_IPV4);
		else if (afi == AFI_IP6)
			UNSET_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN],
				   BGP_L2VPN_EVPN_DEFAULT_ORIGINATE_IPV6);
	}

	/* Without a live L3VNI only the setting changes: the VRF publishes no
	 * route without one (bgp_evpn_type5_label()), the L3VNI add replays
	 * the setting, the L3VNI delete withdrew the route.
	 */
	if (!is_l3vni_live(bgp_vrf))
		return;
	if (add) {
		bgp_evpn_install_uninstall_default_route(bgp_vrf, afi, safi, NULL, true);
	} else {
		struct prefix p = { .family = afi2family(afi) };

		/* zebra may give the default prefix too (advertise-subnet) */
		bgp_evpn_type5_unsourced_withdraw(bgp_vrf, &p);
	}
}

enum bgp_cfg_result bgp_evpn_default_originate_set(struct bgp *bgp_vrf, afi_t afi)
{
	bgp_commit_hold_scope(); /* one command, one transaction */
	default_originate_apply(bgp_vrf, afi, true);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_evpn_default_originate_unset(struct bgp *bgp_vrf, afi_t afi)
{
	bgp_commit_hold_scope(); /* one command, one transaction */
	default_originate_apply(bgp_vrf, afi, false);
	return BGP_CFG_OK;
}

/* mac-vrf soo */

enum bgp_cfg_result bgp_evpn_macvrf_soo_set(struct bgp *bgp_evpn, struct ecommunity *soo)
{
	bgp_commit_hold_scope(); /* one command, one transaction */
	bgp_evpn_handle_global_macvrf_soo_change(bgp_evpn, soo);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_evpn_macvrf_soo_unset(struct bgp *bgp_evpn, const struct ecommunity *named,
					      struct bgp_cfg_out *out)
{
	bgp_commit_hold_scope(); /* one command, one transaction */
	/* a removal of another value than the one in place changes nothing */
	if (named && !ecommunity_match(bgp_evpn->evpn_info->soo, named)) {
		bgp_cfg_out_add(out, BGP_EVPN_VALUE_MISMATCH);
		return BGP_CFG_OK;
	}
	bgp_evpn_handle_global_macvrf_soo_change(bgp_evpn, NULL /* new_soo */);

	return BGP_CFG_OK;
}

/* advertise <afi> <safi> */

static uint16_t bgp_evpn_suppress_import_from_evpn_flag(afi_t afi)
{
	if (afi == AFI_IP)
		return BGP_L2VPN_EVPN_SUPPRESS_IPV4_IMPORT_FROM_EVPN;
	if (afi == AFI_IP6)
		return BGP_L2VPN_EVPN_SUPPRESS_IPV6_IMPORT_FROM_EVPN;

	return 0;
}

/*
 * Clear EVPN-import Type-5 export suppression. The classic helper returned
 * a command code that its one caller did not read.
 */
static void bgp_evpn_clear_suppress_import_from_evpn(struct bgp *bgp_vrf, afi_t afi, safi_t safi)
{
	uint16_t flag = bgp_evpn_suppress_import_from_evpn_flag(afi);

	if (!flag)
		return;

	if (!CHECK_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN], flag))
		return;

	if (BGP_DEBUG(vpn, VPN_LEAK_FROM_VRF) || BGP_DEBUG(vpn, VPN_LEAK_TO_VRF))
		zlog_debug("vrf %s: disable skip-evpn-imported for afi %s; advertising %u",
			   bgp_vrf->name_pretty, afi2str(afi),
			   advertise_type5_routes_bestpath(bgp_vrf, afi, safi) ||
				   advertise_type5_routes_multipath(bgp_vrf, afi, safi));

	UNSET_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN], flag);

	/* Re-originate paths that were suppressed. */
	if (advertise_type5_routes_bestpath(bgp_vrf, afi, safi) ||
	    advertise_type5_routes_multipath(bgp_vrf, afi, safi))
		bgp_evpn_advertise_type5_routes(bgp_vrf, afi, safi);
}

enum bgp_cfg_result bgp_evpn_advertise_type5_set(struct bgp *bgp_vrf, afi_t afi, safi_t safi,
						 bool gateway_ip, const char *rmap_name,
						 bool skip_evpn_imported)
{
	bgp_commit_hold_scope(); /* one command, one transaction */
	int rmap_changed = 0;
	enum overlay_index_type oly = gateway_ip ? OVERLAY_INDEX_GATEWAY_IP
						 : OVERLAY_INDEX_TYPE_NONE;
	bool adv_flag_changed = false;
	uint16_t flag_oi_none, flag_oi_gw_ip;
	uint16_t suppress_flag;
	bool has_flag_oi_none, has_flag_oi_gw_ip;
	bool was_advertising;
	bool skip_evpn_imported_newly_enabled = false;
	int debug = BGP_DEBUG(vpn, VPN_LEAK_FROM_VRF) || BGP_DEBUG(vpn, VPN_LEAK_TO_VRF);

	if (rmap_name) {
		if (!bgp_vrf->adv_cmd_rmap[afi][safi].name)
			rmap_changed = 1;
		else if (strcmp(rmap_name, bgp_vrf->adv_cmd_rmap[afi][safi].name) != 0)
			rmap_changed = 1;
	}

	if (safi == SAFI_UNICAST) {
		if (afi == AFI_IP) {
			flag_oi_none = BGP_L2VPN_EVPN_ADV_IPV4_UNICAST;
			flag_oi_gw_ip = BGP_L2VPN_EVPN_ADV_IPV4_UNICAST_GW_IP;
		} else {
			flag_oi_none = BGP_L2VPN_EVPN_ADV_IPV6_UNICAST;
			flag_oi_gw_ip = BGP_L2VPN_EVPN_ADV_IPV6_UNICAST_GW_IP;
		}
		suppress_flag = bgp_evpn_suppress_import_from_evpn_flag(afi);
	} else { /* SAFI_MPLS_VPN */
		if (afi == AFI_IP)
			flag_oi_none = BGP_L2VPN_EVPN_ADV_IPV4_VPN;
		else
			flag_oi_none = BGP_L2VPN_EVPN_ADV_IPV6_VPN;
		flag_oi_gw_ip = 0;
		suppress_flag = 0;
	}

	has_flag_oi_none = CHECK_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN], flag_oi_none);
	has_flag_oi_gw_ip = CHECK_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN], flag_oi_gw_ip);
	was_advertising = has_flag_oi_none || has_flag_oi_gw_ip;
	skip_evpn_imported_newly_enabled = skip_evpn_imported &&
					   !CHECK_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN],
						       suppress_flag);

	/* Omitting gateway-ip leaves the overlay index as configured, so the
	 * mode only ever moves to gateway-ip here. Use
	 * "no advertise <afi> unicast gateway-ip" to drop back to no overlay
	 * index.
	 */
	adv_flag_changed = oly == OVERLAY_INDEX_GATEWAY_IP && !has_flag_oi_gw_ip;

	if (was_advertising && !adv_flag_changed && !rmap_changed &&
	    !skip_evpn_imported_newly_enabled) {
		/* The supplied options are already configured. */
		return BGP_CFG_OK;
	}

	if (debug)
		zlog_debug("%s: vrf %s afi %s safi %s overlay-index %d route-map %u rmap-changed %u advertise-flag-changed %u skip-newly-enabled %u skip-requested %u was-advertising %u oi-none %u oi-gateway-ip %u",
			   __func__, bgp_vrf->name_pretty, afi2str(afi), safi2str(safi), oly,
			   !!rmap_name, rmap_changed, adv_flag_changed,
			   skip_evpn_imported_newly_enabled, !!skip_evpn_imported, was_advertising,
			   has_flag_oi_none, has_flag_oi_gw_ip);

	if (was_advertising && (rmap_changed || adv_flag_changed)) {
		/* If either of these are changed, then FRR needs to withdraw
		 * already advertised type5 routes. This needs to be done
		 * before actually changing the flags, for proper addpath
		 * handling in the withdraw logic.
		 */
		bgp_evpn_withdraw_type5_routes(bgp_vrf, afi, safi);
	}

	/* Enabling skip-evpn-imported drains exactly the EVPN-derived Type-5
	 * routes, instead of withdrawing everything this VRF advertises and
	 * re-originating the remainder. Omitting the option leaves it as
	 * configured, so it is only ever set here.
	 */
	if (skip_evpn_imported_newly_enabled) {
		if (was_advertising)
			bgp_evpn_withdraw_imported_type5_leaked_routes(bgp_vrf, afi);
		SET_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN], suppress_flag);
	}

	if (rmap_changed && bgp_vrf->adv_cmd_rmap[afi][safi].name) {
		XFREE(MTYPE_ROUTE_MAP_NAME, bgp_vrf->adv_cmd_rmap[afi][safi].name);
		route_map_counter_decrement(bgp_vrf->adv_cmd_rmap[afi][safi].map);
		bgp_vrf->adv_cmd_rmap[afi][safi].name = NULL;
		bgp_vrf->adv_cmd_rmap[afi][safi].map = NULL;
	}

	if (adv_flag_changed) {
		/* This is modify case from no overlay index to gateway-ip */
		UNSET_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN], flag_oi_none);
		SET_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN], flag_oi_gw_ip);
	} else if (!was_advertising) {
		/* Type-5 export is enabled for the first time, without an
		 * overlay index. So no need to reset any flag.
		 */
		SET_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN], flag_oi_none);
	}

	if (adv_flag_changed)
		/* Generate/cleanup addpath ids */
		bgp_addpath_type_changed(bgp_vrf);

	/* set the route-map for advertise command */
	if (rmap_name) {
		/* Only allocate/update if the route-map name is different */
		if (!bgp_vrf->adv_cmd_rmap[afi][safi].name ||
		    strcmp(bgp_vrf->adv_cmd_rmap[afi][safi].name, rmap_name) != 0) {
			if (bgp_vrf->adv_cmd_rmap[afi][safi].name) {
				XFREE(MTYPE_ROUTE_MAP_NAME, bgp_vrf->adv_cmd_rmap[afi][safi].name);
				route_map_counter_decrement(bgp_vrf->adv_cmd_rmap[afi][safi].map);
			}
			bgp_vrf->adv_cmd_rmap[afi][safi].name = XSTRDUP(MTYPE_ROUTE_MAP_NAME,
									rmap_name);
			bgp_vrf->adv_cmd_rmap[afi][safi].map = route_map_lookup_by_name(rmap_name);
			route_map_counter_increment(bgp_vrf->adv_cmd_rmap[afi][safi].map);
		}
	}

	/* Run the advertise walk after first enabling Type-5 export, changing
	 * the route-map, or changing the overlay-index mode. Enabling
	 * skip-evpn-imported only withdraws EVPN-derived Type-5 routes.
	 */
	if ((advertise_type5_routes_bestpath(bgp_vrf, afi, safi) ||
	     advertise_type5_routes_multipath(bgp_vrf, afi, safi)) &&
	    (!was_advertising || rmap_changed || adv_flag_changed))
		bgp_evpn_advertise_type5_routes(bgp_vrf, afi, safi);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_evpn_advertise_type5_unset(struct bgp *bgp_vrf, afi_t afi, safi_t safi,
						   bool gateway_ip, const char *rmap_name,
						   bool skip_evpn_imported)
{
	bgp_commit_hold_scope(); /* one command, one transaction */
	uint16_t flag_oi_none, flag_oi_gw_ip;
	uint16_t suppress_flag;
	bool has_flag_oi_none, has_flag_oi_gw_ip;

	if (safi == SAFI_UNICAST) {
		if (afi == AFI_IP) {
			flag_oi_none = BGP_L2VPN_EVPN_ADV_IPV4_UNICAST;
			flag_oi_gw_ip = BGP_L2VPN_EVPN_ADV_IPV4_UNICAST_GW_IP;
		} else {
			flag_oi_none = BGP_L2VPN_EVPN_ADV_IPV6_UNICAST;
			flag_oi_gw_ip = BGP_L2VPN_EVPN_ADV_IPV6_UNICAST_GW_IP;
		}
	} else { /* SAFI_MPLS_VPN */
		if (afi == AFI_IP)
			flag_oi_none = BGP_L2VPN_EVPN_ADV_IPV4_VPN;
		else
			flag_oi_none = BGP_L2VPN_EVPN_ADV_IPV6_VPN;
		flag_oi_gw_ip = 0;
	}
	suppress_flag = bgp_evpn_suppress_import_from_evpn_flag(afi);
	has_flag_oi_none = CHECK_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN], flag_oi_none);
	has_flag_oi_gw_ip = CHECK_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN], flag_oi_gw_ip);

	/* Remove the named advertise options and keep Type-5 export enabled. */
	if (skip_evpn_imported || rmap_name || gateway_ip) {
		if (skip_evpn_imported)
			bgp_evpn_clear_suppress_import_from_evpn(bgp_vrf, afi, safi);

		if (rmap_name && bgp_vrf->adv_cmd_rmap[afi][safi].name &&
		    strcmp(bgp_vrf->adv_cmd_rmap[afi][safi].name, rmap_name) == 0) {
			bgp_evpn_withdraw_type5_routes(bgp_vrf, afi, safi);
			XFREE(MTYPE_ROUTE_MAP_NAME, bgp_vrf->adv_cmd_rmap[afi][safi].name);
			route_map_counter_decrement(bgp_vrf->adv_cmd_rmap[afi][safi].map);
			bgp_vrf->adv_cmd_rmap[afi][safi].name = NULL;
			bgp_vrf->adv_cmd_rmap[afi][safi].map = NULL;

			/* Re-advertise without the removed route-map when Type-5
			 * export remains enabled in normal or gateway-IP
			 * overlay-index mode.
			 */
			if (has_flag_oi_none || has_flag_oi_gw_ip)
				bgp_evpn_advertise_type5_routes(bgp_vrf, afi, safi);
		}

		if (gateway_ip && has_flag_oi_gw_ip) {
			/* Drop back to no overlay index. Type-5 export stays
			 * enabled, so the routes are re-originated without a
			 * gateway IP.
			 */
			bgp_evpn_withdraw_type5_routes(bgp_vrf, afi, safi);
			UNSET_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN], flag_oi_gw_ip);
			SET_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN], flag_oi_none);
			/* Cleanup addpath IDs allocated for the overlay index */
			bgp_addpath_type_changed(bgp_vrf);
			bgp_evpn_advertise_type5_routes(bgp_vrf, afi, safi);
		}

		return BGP_CFG_OK;
	}

	/* if we are not advertising ipv4/ipv6 prefix as type-5, nothing to do */
	if (has_flag_oi_none || has_flag_oi_gw_ip) {
		bgp_evpn_withdraw_type5_routes(bgp_vrf, afi, safi);

		UNSET_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN], flag_oi_none);
		UNSET_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN], flag_oi_gw_ip);

		/* cleanup addpath IDs if evpn export was the only consumer */
		if (has_flag_oi_gw_ip)
			bgp_addpath_type_changed(bgp_vrf);
	}

	/* Type-5 export is disabled entirely, so clear skip-evpn-imported
	 * along with all other advertise options.
	 */
	if (safi == SAFI_UNICAST)
		UNSET_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN], suppress_flag);

	/* clear the route-map information for advertise ipv4/ipv6 unicast */
	if (bgp_vrf->adv_cmd_rmap[afi][safi].name) {
		XFREE(MTYPE_ROUTE_MAP_NAME, bgp_vrf->adv_cmd_rmap[afi][safi].name);
		route_map_counter_decrement(bgp_vrf->adv_cmd_rmap[afi][safi].map);
		bgp_vrf->adv_cmd_rmap[afi][safi].name = NULL;
		bgp_vrf->adv_cmd_rmap[afi][safi].map = NULL;
	}

	return BGP_CFG_OK;
}

/* enable-resolve-overlay-index */

enum bgp_cfg_result bgp_evpn_resolve_overlay_index_set(struct bgp *bgp)
{
	bgp_commit_hold_scope(); /* one command, one transaction */
	if (bgp->resolve_overlay_index)
		return BGP_CFG_OK;

	bgp->resolve_overlay_index = true;
	hash_iterate(bgp->evpn_bd_hash,
		     (void (*)(struct hash_bucket *,
			       void *))bgp_evpn_handle_resolve_overlay_index_set,
		     NULL);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_evpn_resolve_overlay_index_unset(struct bgp *bgp)
{
	bgp_commit_hold_scope(); /* one command, one transaction */
	if (!bgp->resolve_overlay_index)
		return BGP_CFG_OK;

	hash_iterate(bgp->evpn_bd_hash,
		     (void (*)(struct hash_bucket *,
			       void *))bgp_evpn_handle_resolve_overlay_index_unset,
		     NULL);
	bgp->resolve_overlay_index = false;

	return BGP_CFG_OK;
}

/* ead-es-route-target export */

/*
 * Loop over all extended-communities in the route-target list rtl and
 * return 1 if we find ecomtarget
 */
static bool bgp_evpn_rt_matches_existing(struct list *rtl, struct ecommunity *ecomtarget)
{
	struct listnode *node;
	struct ecommunity *ecom;

	for (ALL_LIST_ELEMENTS_RO(rtl, node, ecom)) {
		if (ecommunity_match(ecom, ecomtarget))
			return true;
	}

	return false;
}

enum bgp_cfg_result bgp_evpn_ead_es_rt_set(struct bgp *bgp, struct ecommunity *rt)
{
	bgp_commit_hold_scope(); /* one command, one transaction */
	/* Do nothing if we already have this export route-target */
	if (!bgp_evpn_rt_matches_existing(bgp_mh_info->ead_es_export_rtl, rt))
		bgp_evpn_mh_config_ead_export_rt(bgp, rt, false);
	else
		ecommunity_free(&rt);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_evpn_ead_es_rt_unset(struct bgp *bgp, struct ecommunity *rt,
					     struct bgp_cfg_out *out)
{
	bgp_commit_hold_scope(); /* one command, one transaction */
	if (!bgp_evpn_rt_matches_existing(bgp_mh_info->ead_es_export_rtl, rt)) {
		bgp_cfg_out_add(out, "%% RT specified does not match EAD-ES RT configuration\n");
		return BGP_CFG_WARNED;
	}
	bgp_evpn_mh_config_ead_export_rt(bgp, rt, true);

	return BGP_CFG_OK;
}

/*
 * The VNI node. The static functions below are the ones of
 * bgp_evpn_vty.c that only the commands of the VNI node called, moved as
 * they were.
 */

/*
 * Every setter of the VNI node is one change of the VNI
 * through bgp_evpn_vni_policy_apply(): the want of the VNI as it is, with
 * the change of the command.
 */
/*
 * Create VNI, if not already present. Mark as configured.
 */
static struct evpn_bd *evpn_create_update_vni(struct bgp *bgp, vni_t vni)
{
	struct evpn_bd *vpn;
	struct in_addr mcast_grp = { INADDR_ANY };
	struct ipaddr orignator_ip = {};

	vpn = evpn_bd_lookup(bgp, vni);
	if (!vpn) {
		/* Check if this L2VNI is already configured as L3VNI */
		if (bgp_evpn_lookup_l3vni_l2vni_table(vni)) {
			flog_err(EC_BGP_VNI,
				 "%u: Failed to create L2VNI %u, it is configured as L3VNI",
				 bgp->vrf_id, vni);
			return NULL;
		}

		/* tenant vrf will be updated when we get local_vni_add from
		 * zebra
		 */
		ipaddr_set_v4(&orignator_ip, bgp->router_id);
		vpn = evpn_bd_new(bgp, vni, &orignator_ip, 0, mcast_grp, 0);
	}

	/* Mark as configured. */
	SET_FLAG(vpn->flags, EVPN_BD_FLAG_CFGD);
	return vpn;
}

/*
 * Delete VNI. If VNI does not exist in the system (i.e., just
 * configuration), all that is needed is to free it. Otherwise the VNI
 * becomes the empty want in one change, the subnet advertisement and the
 * mark of a configured VNI included; the VNI will continue to exist,
 * purely as a "learnt" entity.
 */
static void evpn_delete_vni(struct bgp *bgp, struct evpn_bd *vpn)
{
	struct bgp_evpn_vni_want want;

	if (!evpn_bd_is_live(vpn)) {
		evpn_bd_free(bgp, vpn);
		return;
	}

	bgp_evpn_vni_want_empty(bgp, &want);
	bgp_evpn_vni_policy_apply(bgp, vpn, &want);
	bgp_evpn_vni_want_fini(&want);
}

/* Classic adapters and setters of the VNI node. */

enum bgp_cfg_result bgp_evpn_vni_set(struct bgp *bgp, vni_t vni, struct evpn_bd **vpnp,
				     struct bgp_cfg_out *out)
{
	bgp_commit_hold_scope(); /* one command, one transaction */
	/* Create VNI, or mark as configured. */
	*vpnp = evpn_create_update_vni(bgp, vni);
	if (!*vpnp) {
		/* behind the log of evpn_create_update_vni(), nothing made */
		bgp_cfg_out_add(out, "%% Failed to create VNI \n");
		return BGP_CFG_WARNED;
	}
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_evpn_vni_unset(struct bgp *bgp, struct evpn_bd *vpn)
{
	bgp_commit_hold_scope(); /* one command, one transaction */
	evpn_delete_vni(bgp, vpn);
	return BGP_CFG_OK;
}
