// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/* Which BGP instance an EVPN domain runs over, see bgp_evpn_attach.h. */

#include <zebra.h>

#include "memory.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_commit_hold.h"
#include "bgpd/bgp_evpn_attach.h"
#include "bgpd/bgp_evpn_domain.h"
#include "bgpd/bgp_memory.h"

DEFINE_MTYPE_STATIC(BGPD, BGP_EVPN_ATTACHMENT, "BGP EVPN domain attachment");

struct bgp_evpn_attachment *bgp_evpn_attachment_new(struct bgp_evpn_domain *dom,
						    struct bgp *transport)
{
	struct bgp_evpn_attachment *att = XCALLOC(MTYPE_BGP_EVPN_ATTACHMENT, sizeof(*att));

	assert(!dom->attachment && !transport->evpn_attachment);
	att->domain = dom;
	att->transport = bgp_lock(transport);
	dom->attachment = att;
	transport->evpn_attachment = att;
	return att;
}

void bgp_evpn_attachment_free(struct bgp_evpn_attachment *att)
{
	struct bgp *transport = att->transport;

	att->domain->attachment = NULL;
	transport->evpn_attachment = NULL;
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
