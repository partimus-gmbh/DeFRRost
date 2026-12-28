// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Which BGP instance an EVPN domain runs over.
 *
 * The attachment of a domain is there while the domain runs, from the commit
 * that enables it over an instance that is there to the one that takes either
 * away. Without one the domain runs nowhere: no instance takes its place.
 *
 * A domain is attached and leaves in the release and the apply of a commit
 * (bgp_model_evpn.c). Beside them it leaves with an instance that is deleted,
 * and at the end of bgpd.
 *
 * What happens to it is decided in bgp_evpn_attach_decide.h.
 */

#ifndef _FRR_BGP_EVPN_ATTACH_H
#define _FRR_BGP_EVPN_ATTACH_H

#include <stdbool.h>
#include <stdint.h>

#include "openbsd-tree.h"
#include "vxlan.h"

#include "bgpd/bgp_evpn_attach_decide.h"
#include "bgpd/bgp_evpn_import.h"
#include "bgpd/bgp_rib_key.h"

#ifdef __cplusplus
extern "C" {
#endif

struct bgp;
struct bgp_evpn_domain;
struct bgp_evpn_es;
struct ecommunity;
struct hash;
struct list;

/* who imports the routes with a route target (bgp_evpn_private.h) */
RB_HEAD(bgp_es_rb_head, bgp_evpn_es);
PREDECL_HASH(bgp_evpn_l2vni_fq_irt);
PREDECL_HASH(bgp_evpn_l2vni_wildcard_irt);
PREDECL_HASH(bgp_evpn_vrf_fq_irt);
PREDECL_HASH(bgp_evpn_vrf_wildcard_irt);

/* What the configuration says of a domain. Its take starts from the defaults. */
struct bgp_evpn_settings {
	/* the flooding of a bridge domain that says nothing of its own */
	enum vxlan_flood_control flood;

	/* the detection of duplicate addresses: M is in seconds, N the moves */
	bool dup_addr_detect;
	uint32_t dad_time;
	uint32_t dad_max_moves;
	/* a duplicate is frozen, for so many seconds. 0: until somebody clears it */
	bool dad_freeze;
	uint32_t dad_freeze_time;

	/*
	 * The site of the MAC-VRFs, NULL: none. Each route of a bridge domain
	 * says it. A MAC/IP or IMET route that says it is imported by no bridge
	 * domain, a MAC/IP or prefix route by no tenant.
	 */
	struct ecommunity *soo;

	/* host routes of tenants go by the next-hop group of their segment */
	bool host_routes_use_l3nhg;
	/* a node counts for an EVI with its A-D per EVI route alone */
	bool enable_ead_evi_rx;
	bool enable_ead_evi_tx;
	/* the route targets of the A-D per ES routes. Empty: those of the EVIs */
	struct list *ead_es_export_rtl;
	/* so many EVIs go into one A-D per ES route */
	uint32_t evi_per_es_frag;
};

/*
 * The domain (bgp_evpn_domain.attachment) and the instance
 * (bgp.evpn_attachment) point to it. bgp_evpn_attach.c alone writes both and who
 * the two are, the settings are those of the apply of a commit.
 */
struct bgp_evpn_attachment {
	struct bgp_evpn_domain *domain;
	/* the instance of the underlay, with one bgp_lock() */
	struct bgp *transport;
	/* what the domain has in it ends: nothing new is linked to a segment */
	bool leaving;
	struct bgp_evpn_settings settings;

	/* the bridge domains and tenants that need the routes that came before them */
	struct evpn_import import;
	/* the next step of the walk that brings them, which one it is, and where it goes on */
	struct event *t_import;
	enum evpn_import_next import_queued;
	struct bgp_rib_key import_key;
	/* what its steps took so far, else those of the last one, and when the last step was */
	uint64_t import_took_us;
	struct timeval import_step;

	/* zebra's replay read the kernel's tables completely */
	bool zebra_reads_complete;
	/*
	 * The id of the EVPN_REPLAY_SYNC sent after zebra's replay and not
	 * echoed yet, 0: none. Only its echo lets bgpd sweep.
	 */
	uint32_t zebra_sync_id;

	/* the bridge domains (struct evpn_bd) by their VNIs */
	struct hash *bds;

	/* the segments by their ESIs, of this node and of its peers alone */
	struct bgp_es_rb_head es_rb_tree;
	/* those of this node, and those that wait for the check of their consistency */
	struct list *local_es_list;
	struct list *pend_es_list;

	/*
	 * The bridge domains and the tenants by the route targets they import, whole
	 * ones and those of which the local admin counts alone
	 */
	struct bgp_evpn_l2vni_fq_irt_head l2vni_fq_irt_nodes;
	struct bgp_evpn_l2vni_wildcard_irt_head l2vni_wildcard_irt_nodes;
	struct bgp_evpn_vrf_fq_irt_head vrf_fq_irt_nodes;
	struct bgp_evpn_vrf_wildcard_irt_head vrf_wildcard_irt_nodes;
};

/* The settings of the domain that runs over bgp. The defaults where none does, or for no bgp. */
extern const struct bgp_evpn_settings *bgp_evpn_settings_of(const struct bgp *bgp);

/*
 * The object alone, with all that it owns, whatever goes on beside it. bgpd takes
 * and leaves by the functions below.
 */
extern struct bgp_evpn_attachment *bgp_evpn_attachment_new(struct bgp_evpn_domain *dom,
							   struct bgp *transport);
extern void bgp_evpn_attachment_free(struct bgp_evpn_attachment *att);

/* dom runs over transport from here on. Neither has an attachment. */
extern void bgp_evpn_attach_take(struct bgp_evpn_domain *dom, struct bgp *transport);

/*
 * Two steps, what the domain has in the instance ends between them. act: the way
 * it leaves. The second one frees the attachment.
 */
extern void bgp_evpn_attach_leaves(struct bgp_evpn_attachment *att, enum bgp_evpn_attach_act act);
extern void bgp_evpn_attach_left(struct bgp_evpn_attachment *att);

/* The instance that dom runs over. NULL: there is no dom, or it runs nowhere. */
extern struct bgp *bgp_evpn_domain_transport(const struct bgp_evpn_domain *dom);

/*
 * The instance that the domain of the tenant bgp_vrf runs over, by the tenant's
 * link. NULL: it has no link, or its domain runs nowhere. A lookup: a pass over
 * many routes asks once and carries the answer.
 */
extern struct bgp *bgp_evpn_tenant_transport(const struct bgp *bgp_vrf);
/* The same by the name of the tenant's Linux VRF. */
extern struct bgp *bgp_evpn_vrf_transport(const char *vrf);

/* The attachment behind att, by the names of the domains; the first one for NULL. NULL: none */
extern struct bgp_evpn_attachment *bgp_evpn_attachment_next(const struct bgp_evpn_attachment *att);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_BGP_EVPN_ATTACH_H */
