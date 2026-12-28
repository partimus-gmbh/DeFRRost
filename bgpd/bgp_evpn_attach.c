// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/* Which BGP instance an EVPN domain runs over, see bgp_evpn_attach.h. */

#include <zebra.h>

#include "linklist.h"
#include "memory.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_commit_hold.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_evpn_attach.h"
#include "bgpd/bgp_evpn_domain.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_memory.h"

DEFINE_MTYPE_STATIC(BGPD, BGP_EVPN_ATTACHMENT, "BGP EVPN domain attachment");

static struct list no_route_targets;

/* RFC 7432 section 15.1 has N = 5 moves in M = 180 s. A duplicate is warned of alone. */
static const struct bgp_evpn_settings defaults = {
	.flood = VXLAN_FLOOD_HEAD_END_REPL,
	.dup_addr_detect = true,
	.dad_time = EVPN_DAD_DEFAULT_TIME,
	.dad_max_moves = EVPN_DAD_DEFAULT_MAX_MOVES,
	.host_routes_use_l3nhg = BGP_EVPN_MH_USE_ES_L3NHG_DEF,
	.enable_ead_evi_rx = BGP_EVPN_MH_EAD_EVI_RX_DEF,
	.enable_ead_evi_tx = BGP_EVPN_MH_EAD_EVI_TX_DEF,
	.ead_es_export_rtl = &no_route_targets,
	.evi_per_es_frag = BGP_EVPN_MAX_EVI_PER_ES_FRAG,
};

const struct bgp_evpn_settings *bgp_evpn_settings_of(const struct bgp *bgp)
{
	return bgp && bgp->evpn_attachment ? &bgp->evpn_attachment->settings : &defaults;
}

static void settings_init(struct bgp_evpn_settings *settings)
{
	*settings = defaults;
	settings->ead_es_export_rtl = list_new();
	settings->ead_es_export_rtl->cmp = (int (*)(void *, void *))bgp_evpn_route_target_cmp;
	settings->ead_es_export_rtl->del = bgp_evpn_xxport_delete_ecomm;
}

static void settings_fini(struct bgp_evpn_settings *settings)
{
	list_delete(&settings->ead_es_export_rtl);
	ecommunity_free(&settings->soo);
}

struct bgp_evpn_attachment *bgp_evpn_attachment_new(struct bgp_evpn_domain *dom,
						    struct bgp *transport)
{
	struct bgp_evpn_attachment *att = XCALLOC(MTYPE_BGP_EVPN_ATTACHMENT, sizeof(*att));

	assert(!dom->attachment && !transport->evpn_attachment);
	att->domain = dom;
	att->transport = bgp_lock(transport);
	settings_init(&att->settings);
	evpn_import_init(&att->import);
	bgp_evpn_bds_init(att);
	bgp_evpn_es_table_init(att);
	bgp_evpn_import_rts_init(att);
	dom->attachment = att;
	transport->evpn_attachment = att;
	return att;
}

void bgp_evpn_attachment_free(struct bgp_evpn_attachment *att)
{
	struct bgp *transport = att->transport;

	/* what ends finds its domain until it has ended */
	bgp_evpn_bds_fini(att);
	bgp_evpn_es_table_fini(att);
	att->domain->attachment = NULL;
	transport->evpn_attachment = NULL;
	settings_fini(&att->settings);
	bgp_evpn_import_stop(att);
	evpn_import_fini(&att->import);
	bgp_rib_key_free(&att->import_key);
	bgp_evpn_import_rts_fini(att);
	XFREE(MTYPE_BGP_EVPN_ATTACHMENT, att);
	bgp_unlock(transport);
}

void bgp_evpn_attach_take(struct bgp_evpn_domain *dom, struct bgp *transport)
{
	/* the apply of a commit alone */
	assert(bgp_commit_held());
	assert(!CHECK_FLAG(transport->flags, BGP_FLAG_DELETE_IN_PROGRESS));
	bgp_evpn_attachment_new(dom, transport);
}

void bgp_evpn_attach_leaves(struct bgp_evpn_attachment *att, enum bgp_evpn_attach_act act)
{
	/* one that ends can be deleted outside of a commit */
	switch (act) {
	case BGP_EVPN_ATTACH_LEAVE_STAYING:
		assert(bgp_commit_held());
		break;
	case BGP_EVPN_ATTACH_LEAVE_ENDING:
		break;
	case BGP_EVPN_ATTACH_LEAVE_SILENT:
		assert(bm->terminating);
		break;
	case BGP_EVPN_ATTACH_NONE:
	case BGP_EVPN_ATTACH_KEEP:
	case BGP_EVPN_ATTACH_TAKE:
		assert(!"an attachment leaves by an act that keeps it");
	}
	assert(!att->leaving);
	att->leaving = true;
}

void bgp_evpn_attach_left(struct bgp_evpn_attachment *att)
{
	assert(att->leaving);
	bgp_evpn_attachment_free(att);
}

struct bgp *bgp_evpn_domain_transport(const struct bgp_evpn_domain *dom)
{
	return dom && dom->attachment ? dom->attachment->transport : NULL;
}

struct bgp_evpn_attachment *bgp_evpn_attachment_next(const struct bgp_evpn_attachment *att)
{
	const struct bgp_evpn_domain *dom = att ? bgp_evpn_domain_next(att->domain)
						: bgp_evpn_domain_first();

	while (dom && !dom->attachment)
		dom = bgp_evpn_domain_next(dom);
	return dom ? dom->attachment : NULL;
}

struct bgp *bgp_evpn_vrf_transport(const char *vrf)
{
	return bgp_evpn_domain_transport(bgp_evpn_domain_of_vrf(vrf));
}

struct bgp *bgp_evpn_tenant_transport(const struct bgp *bgp_vrf)
{
	if (bgp_vrf->inst_type == BGP_INSTANCE_TYPE_DEFAULT)
		return bgp_evpn_vrf_transport(VRF_DEFAULT_NAME);
	if (bgp_vrf->inst_type == BGP_INSTANCE_TYPE_VRF)
		return bgp_evpn_vrf_transport(bgp_vrf->name);
	return NULL;
}
