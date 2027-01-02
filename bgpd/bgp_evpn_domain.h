// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The registry of the EVPN domains the tree declares: one object per entry
 * of /frr-services:services/domain, by its name, from the EVPN apply that
 * declares it to the apply that no longer does (bgp_model_evpn.c), also
 * while EVPN does not run for it.
 *
 * An object holds copies of a bounded set of declared values: the domain's
 * name, its underlay vrf entry and that entry's Linux VRF, whether the tree
 * disables its transport, and the identities of its bridge domains (VNI,
 * vpls, the vrf entry the vpls names and the Linux VRF it is routed in)
 * and of its IP-VRF links (vrf entry, Linux VRF, L3VNI). It holds no other
 * value the apply reads (route targets, RDs, flooding and the other
 * settings of a bridge domain or a link stay with the apply alone). It
 * keeps no pointer into a tree, holds no BGP instance, bridge domain or
 * IP-VRF and takes no lock: it declares, it drives nothing. Which instance the
 * domain runs over is its attachment (bgp_evpn_attach.h), which points back to
 * the object: a domain is left before an update frees it.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _BGP_EVPN_DOMAIN_H
#define _BGP_EVPN_DOMAIN_H

#include "typesafe.h"
#include "vrf.h"
#include "vxlan.h"

#ifdef __cplusplus
extern "C" {
#endif

/* A name of the services and VRF models (1 to 64 characters) and its end. */
#define BGP_EVPN_DOMAIN_NAMSIZ 65

PREDECL_HASH(bgp_evpn_domains);

/* A bridge domain the tree declares in a domain, by its identity. */
struct bgp_evpn_domain_bd {
	vni_t vni;
	char vpls[BGP_EVPN_DOMAIN_NAMSIZ];
	/* the vrf entry its vpls names, "" for a pure layer 2 bridge domain */
	char tenant[BGP_EVPN_DOMAIN_NAMSIZ];
	/* the Linux VRF it is routed in, the default VRF for a pure layer 2 one */
	char vrf[VRF_NAMSIZ];
};

struct bgp_evpn_attachment;

/* An IP-VRF the tree declares in a domain: a vrf entry's link with its L3VNI. */
struct bgp_evpn_domain_link {
	vni_t l3vni;
	/* the vrf entry */
	char tenant[BGP_EVPN_DOMAIN_NAMSIZ];
	/* its Linux VRF */
	char vrf[VRF_NAMSIZ];
};

struct bgp_evpn_domain {
	struct bgp_evpn_domains_item item;
	char name[BGP_EVPN_DOMAIN_NAMSIZ];
	/* the underlay vrf entry and its Linux VRF */
	char underlay[BGP_EVPN_DOMAIN_NAMSIZ];
	char underlay_vrf[VRF_NAMSIZ];
	/* the tree disables the transport (transport/vxlan/admin-state) */
	bool transport_disabled;
	/* darr, in the order of the tree */
	struct bgp_evpn_domain_bd *bds;
	struct bgp_evpn_domain_link *links;
	/* where it runs, NULL: nowhere. bgp_evpn_attach.c alone writes it */
	struct bgp_evpn_attachment *attachment;
	/* not declared by the update in progress */
	bool stale;
};

/* The domain declared as name, NULL if none or if name is no legal name. */
extern struct bgp_evpn_domain *bgp_evpn_domain_find(const char *name);

/* The domains, sorted by name: for (d = first(); d; d = next(d)). */
extern const struct bgp_evpn_domain *bgp_evpn_domain_first(void);
extern const struct bgp_evpn_domain *bgp_evpn_domain_next(const struct bgp_evpn_domain *dom);

/*
 * An update of the registry from one tree: begin(), declare() for every
 * domain the tree declares with add_bd() and add_link() for its bridge
 * domains and links, end(). end() frees every domain no declare() named. A
 * domain declared again keeps its object, its values are replaced.
 */
extern void bgp_evpn_domain_update_begin(void);
extern struct bgp_evpn_domain *bgp_evpn_domain_declare(const char *name, const char *underlay,
						       const char *underlay_vrf,
						       bool transport_disabled);
extern void bgp_evpn_domain_add_bd(struct bgp_evpn_domain *dom, vni_t vni, const char *vpls,
				   const char *tenant, const char *vrf);
extern void bgp_evpn_domain_add_link(struct bgp_evpn_domain *dom, vni_t l3vni, const char *tenant,
				     const char *vrf);
extern void bgp_evpn_domain_update_end(void);

/* The domain that has a link of the Linux VRF vrf, NULL: none. */
extern const struct bgp_evpn_domain *bgp_evpn_domain_of_vrf(const char *vrf);
extern bool bgp_evpn_domain_vrf_linked(const char *vrf);
/* The links bgp_evpn_domain_vrf_linked() compared so far, for its unit test. */
extern size_t bgp_evpn_domain_links_compared(void);

/* Every domain freed: at the end of bgpd. */
extern void bgp_evpn_domain_terminate(void);

#ifdef __cplusplus
}
#endif

#endif /* _BGP_EVPN_DOMAIN_H */
