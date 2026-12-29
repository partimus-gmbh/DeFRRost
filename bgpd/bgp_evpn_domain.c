// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The registry of the EVPN domains the tree declares, see bgp_evpn_domain.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "jhash.h"
#include "memory.h"

#include "bgpd/bgp_evpn_domain.h"
#include "bgpd/bgp_memory.h"

DEFINE_MTYPE_STATIC(BGPD, BGP_EVPN_DOMAIN, "BGP EVPN domain");

static int domain_cmp(const struct bgp_evpn_domain *a, const struct bgp_evpn_domain *b)
{
	return strcmp(a->name, b->name);
}

static uint32_t domain_hash(const struct bgp_evpn_domain *dom)
{
	return jhash(dom->name, strlen(dom->name), 0x45444f4d);
}

DECLARE_HASH(bgp_evpn_domains, struct bgp_evpn_domain, item, domain_cmp, domain_hash);

/* The Linux VRF of a link, in the order of their names. */
struct linked_vrf {
	char name[VRF_NAMSIZ];
	const struct bgp_evpn_domain *dom;
};

static struct {
	bool inited;
	struct bgp_evpn_domains_head domains;
	/*
	 * darr, sorted: the VRFs of the links of all domains. Whoever changes a
	 * link goes through an update, and its end makes them anew: until then the
	 * answers are those of the last update.
	 */
	struct linked_vrf *vrfs;
} edom;

static void domain_init(void)
{
	if (edom.inited)
		return;
	bgp_evpn_domains_init(&edom.domains);
	edom.inited = true;
}

static void domain_free(struct bgp_evpn_domain *dom)
{
	assert(!dom->attachment);
	darr_free(dom->bds);
	darr_free(dom->links);
	XFREE(MTYPE_BGP_EVPN_DOMAIN, dom);
}

struct bgp_evpn_domain *bgp_evpn_domain_find(const char *name)
{
	struct bgp_evpn_domain key = {};

	/* a longer name would find a legal one by its first characters */
	if (!edom.inited || !name || strlen(name) >= sizeof(key.name))
		return NULL;
	strlcpy(key.name, name, sizeof(key.name));
	return bgp_evpn_domains_find(&edom.domains, &key);
}

/*
 * The domains sorted by name: the hash has no order, a show wants one. A
 * walk is quadratic in the number of domains, which the rules hold to one.
 */
const struct bgp_evpn_domain *bgp_evpn_domain_first(void)
{
	const struct bgp_evpn_domain *dom, *first = NULL;

	if (!edom.inited)
		return NULL;
	frr_each (bgp_evpn_domains_const, &edom.domains, dom)
		if (!first || strcmp(dom->name, first->name) < 0)
			first = dom;
	return first;
}

const struct bgp_evpn_domain *bgp_evpn_domain_next(const struct bgp_evpn_domain *dom)
{
	const struct bgp_evpn_domain *at, *next = NULL;

	frr_each (bgp_evpn_domains_const, &edom.domains, at)
		if (strcmp(at->name, dom->name) > 0 && (!next || strcmp(at->name, next->name) < 0))
			next = at;
	return next;
}

void bgp_evpn_domain_update_begin(void)
{
	struct bgp_evpn_domain *dom;

	domain_init();
	frr_each (bgp_evpn_domains, &edom.domains, dom)
		dom->stale = true;
}

struct bgp_evpn_domain *bgp_evpn_domain_declare(const char *name, const char *underlay,
						const char *underlay_vrf, bool transport_disabled)
{
	struct bgp_evpn_domain *dom = bgp_evpn_domain_find(name);

	if (!dom) {
		dom = XCALLOC(MTYPE_BGP_EVPN_DOMAIN, sizeof(*dom));
		strlcpy(dom->name, name, sizeof(dom->name));
		bgp_evpn_domains_add(&edom.domains, dom);
	}
	dom->stale = false;
	strlcpy(dom->underlay, underlay, sizeof(dom->underlay));
	strlcpy(dom->underlay_vrf, underlay_vrf, sizeof(dom->underlay_vrf));
	dom->transport_disabled = transport_disabled;
	darr_reset(dom->bds);
	darr_reset(dom->links);
	return dom;
}

void bgp_evpn_domain_add_bd(struct bgp_evpn_domain *dom, vni_t vni, const char *vpls,
			    const char *tenant, const char *vrf)
{
	struct bgp_evpn_domain_bd *bd = darr_appendz(dom->bds);

	bd->vni = vni;
	strlcpy(bd->vpls, vpls, sizeof(bd->vpls));
	strlcpy(bd->tenant, tenant, sizeof(bd->tenant));
	strlcpy(bd->vrf, vrf, sizeof(bd->vrf));
}

void bgp_evpn_domain_add_link(struct bgp_evpn_domain *dom, vni_t l3vni, const char *tenant,
			      const char *vrf)
{
	struct bgp_evpn_domain_link *link = darr_appendz(dom->links);

	link->l3vni = l3vni;
	strlcpy(link->tenant, tenant, sizeof(link->tenant));
	strlcpy(link->vrf, vrf, sizeof(link->vrf));
}

static size_t links_compared;

static int linked_vrf_cmp(const void *a, const void *b)
{
	links_compared++;
	return strcmp(a, b);
}

static void linked_vrfs_make(void)
{
	const struct bgp_evpn_domain_link *link;
	const struct bgp_evpn_domain *dom;
	struct linked_vrf *linked;

	darr_reset(edom.vrfs);
	frr_each (bgp_evpn_domains_const, &edom.domains, dom)
		darr_foreach_p (dom->links, link) {
			linked = darr_append(edom.vrfs);
			strlcpy(linked->name, link->vrf, sizeof(linked->name));
			linked->dom = dom;
		}
	if (edom.vrfs)
		qsort(edom.vrfs, darr_len(edom.vrfs), sizeof(*edom.vrfs), linked_vrf_cmp);
}

void bgp_evpn_domain_update_end(void)
{
	struct bgp_evpn_domain *dom;

	frr_each_safe (bgp_evpn_domains, &edom.domains, dom) {
		if (!dom->stale)
			continue;
		bgp_evpn_domains_del(&edom.domains, dom);
		domain_free(dom);
	}
	linked_vrfs_make();
}

const struct bgp_evpn_domain *bgp_evpn_domain_of_vrf(const char *vrf)
{
	const struct linked_vrf *linked;

	/* an element starts with its name */
	linked = edom.vrfs ? bsearch(vrf, edom.vrfs, darr_len(edom.vrfs), sizeof(*edom.vrfs),
				     linked_vrf_cmp)
			   : NULL;
	return linked ? linked->dom : NULL;
}

bool bgp_evpn_domain_vrf_linked(const char *vrf)
{
	return bgp_evpn_domain_of_vrf(vrf);
}

size_t bgp_evpn_domain_links_compared(void)
{
	return links_compared;
}

void bgp_evpn_domain_terminate(void)
{
	struct bgp_evpn_domain *dom;

	if (!edom.inited)
		return;
	while ((dom = bgp_evpn_domains_pop(&edom.domains)))
		domain_free(dom);
	bgp_evpn_domains_fini(&edom.domains);
	darr_free(edom.vrfs);
	edom.inited = false;
}
