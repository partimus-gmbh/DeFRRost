// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * frr-services in zebra: domains, tenants (l3vpn), bridge domains (vpls),
 * their IRB with unique and anycast address sets.
 *
 * Each domain, l3vpn and vpls is a northbound object
 * (F_NB_CB_FINISH_OBJECT): its apply_finish rebuilds the zebra object from
 * the configuration. Operational values (VRF name, MACs) are derived when
 * read, from the configuration and the discovered SVI.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "northbound.h"
#include "typesafe.h"
#include "yang.h"
#include "yang_wrappers.h"

#include "zebra/interface.h"
#include "zebra/rib.h"
#include "zebra/zebra_evpn.h"
#include "zebra/debug.h"
#include "zebra/zebra_ns.h"
#include "zebra/zebra_services.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan_if.h"

DEFINE_MTYPE_STATIC(ZEBRA, ZSVC_DOMAIN, "frr-services domain");
DEFINE_MTYPE_STATIC(ZEBRA, ZSVC_L3VPN, "frr-services l3vpn");
DEFINE_MTYPE_STATIC(ZEBRA, ZSVC_VPLS, "frr-services vpls");

#define ZSVC_NAMSIZ 65 /* name-type: 1..64 characters */

PREDECL_RBTREE_UNIQ(zsvc_domains);
PREDECL_RBTREE_UNIQ(zsvc_l3vpns);
PREDECL_RBTREE_UNIQ(zsvc_vplss);
PREDECL_RBTREE_UNIQ(zsvc_vnis);

struct zsvc_domain {
	struct zsvc_domains_item item;
	char name[ZSVC_NAMSIZ];
	bool enabled;
};

/* A leaf without a schema default, see typedef enable-disable. */
enum zsvc_tri {
	ZSVC_UNSET,
	ZSVC_ENABLE,
	ZSVC_DISABLE,
};

/* advertise/routes, unset is mac-ip */
enum zsvc_routes {
	ZSVC_ROUTES_MAC_IP,
	ZSVC_ROUTES_MAC,
	ZSVC_ROUTES_NONE,
};

/* An anycast set: the same MAC and addresses on every node. */
struct zsvc_anycast {
	char name[ZSVC_NAMSIZ];
	bool mac_configured;
	struct ethaddr mac4, mac6; /* MAC per address family */
	bool has4, has6;	   /* addresses of the family configured */
	bool external;		   /* redundancy-mode external-vrrp */
	enum zsvc_routes routes;
	struct in_addr *addr4; /* darr */
	bool has_ll;	       /* link-local configured as an address */
	bool ll_auto;	       /* link-local auto */
	struct in6_addr ll;
	struct in6_addr *addr6; /* darr */
};

/* The unique set: this node's identity. */
struct zsvc_unique {
	bool mac_auto;
	struct ethaddr mac;
	enum zsvc_routes routes;
	struct prefix_ipv4 *addr4; /* darr */
	bool has_ll;		   /* link-local configured as an address */
	bool ll_auto;		   /* link-local auto */
	struct in6_addr ll;
	struct prefix_ipv6 *addr6; /* darr */
};

struct zsvc_vpls_domain {
	char name[ZSVC_NAMSIZ];
	vni_t vni;
	enum zsvc_tri mac_ip_advertise;
};

enum zsvc_svi_state {
	ZSVC_SVI_RESOLVED,
	ZSVC_SVI_NO_VXLAN,
	ZSVC_SVI_NO_SVI,
	ZSVC_SVI_VRF_MISMATCH,
	ZSVC_SVI_AMBIGUOUS,
};

static const char *const zsvc_svi_state_names[] = {
	[ZSVC_SVI_RESOLVED] = "resolved",   [ZSVC_SVI_NO_VXLAN] = "no-vxlan-device",
	[ZSVC_SVI_NO_SVI] = "no-svi",	    [ZSVC_SVI_VRF_MISMATCH] = "vrf-mismatch",
	[ZSVC_SVI_AMBIGUOUS] = "ambiguous",
};

/*
 * A bridge domain's binding to its SVI. It names the SVI by ifindex, never
 * by pointer: an operational read can yield between the
 * binding and the leaves that use it, and an interface can go away
 * meanwhile. The ifindex is an indexed lookup, see zsvc_if_lookup().
 */
struct zsvc_binding {
	enum zsvc_svi_state state;
	ifindex_t svi_ifindex;
};

struct zsvc_vpls {
	struct zsvc_vplss_item item;
	char name[ZSVC_NAMSIZ];
	struct zsvc_l3vpn *l3vpn;

	struct zsvc_vpls_domain *domains; /* darr */

	bool has_irb;
	int svi_anycast;	   /* index into anycasts of the set on the SVI, or -1 */
	enum zsvc_tri learning;	   /* unsolicited-neighbor-learning */
	enum zsvc_tri router_flag; /* advertise-router-flag */
	struct zsvc_unique unique;
	struct zsvc_anycast *anycasts; /* darr, sorted by name (list key order) */

	/* Last binding, refreshed once per operational read of the entry. */
	struct zsvc_binding binding;
};

struct zsvc_l3vpn {
	struct zsvc_l3vpns_item item;
	char name[ZSVC_NAMSIZ];
	bool vrf_configured;
	char vrf[IFNAMSIZ];
	struct zsvc_vplss_head vplss;
};

static int zsvc_domain_cmp(const struct zsvc_domain *a, const struct zsvc_domain *b)
{
	return strcmp(a->name, b->name);
}

static int zsvc_l3vpn_cmp(const struct zsvc_l3vpn *a, const struct zsvc_l3vpn *b)
{
	return strcmp(a->name, b->name);
}

static int zsvc_vpls_cmp(const struct zsvc_vpls *a, const struct zsvc_vpls *b)
{
	return strcmp(a->name, b->name);
}

DECLARE_RBTREE_UNIQ(zsvc_domains, struct zsvc_domain, item, zsvc_domain_cmp);
DECLARE_RBTREE_UNIQ(zsvc_l3vpns, struct zsvc_l3vpn, item, zsvc_l3vpn_cmp);
DECLARE_RBTREE_UNIQ(zsvc_vplss, struct zsvc_vpls, item, zsvc_vpls_cmp);

/* How many bridge domains, over all tenants and domains, use a VNI. */
struct zsvc_vni {
	struct zsvc_vnis_item item;
	vni_t vni;
	unsigned int users;
};

static int zsvc_vni_cmp(const struct zsvc_vni *a, const struct zsvc_vni *b)
{
	return numcmp(a->vni, b->vni);
}

DECLARE_RBTREE_UNIQ(zsvc_vnis, struct zsvc_vni, item, zsvc_vni_cmp);

static struct zsvc_domains_head zsvc_domains = INIT_RBTREE_UNIQ(zsvc_domains);
static struct zsvc_l3vpns_head zsvc_l3vpns = INIT_RBTREE_UNIQ(zsvc_l3vpns);
static struct zsvc_vnis_head zsvc_vnis = INIT_RBTREE_UNIQ(zsvc_vnis);

DEFINE_MTYPE_STATIC(ZEBRA, ZSVC_VNI, "frr-services VNI use");

/* Device snapshot, see zsvc_snapshot_refresh(). */
struct zsvc_vni_dev {
	vni_t vni;
	ifindex_t ifindex; /* the VXLAN device carrying vni */
};

struct zsvc_vlan_svi {
	ifindex_t br_ifindex; /* VLAN-aware bridge */
	vlanid_t vid;
	ifindex_t ifindex; /* operative VLAN SVI on it */
};

static struct zsvc_vni_dev *zsvc_vni_devs;   /* darr, sorted by vni */
static struct zsvc_vlan_svi *zsvc_vlan_svis; /* darr, sorted by (bridge, vid) */

static struct zsvc_vni *zsvc_vni_find(vni_t vni)
{
	struct zsvc_vni s = { .vni = vni };

	return zsvc_vnis_find(&zsvc_vnis, &s);
}

static void zsvc_vni_ref(vni_t vni)
{
	struct zsvc_vni *v = zsvc_vni_find(vni);

	if (!v) {
		v = XCALLOC(MTYPE_ZSVC_VNI, sizeof(*v));
		v->vni = vni;
		zsvc_vnis_add(&zsvc_vnis, v);
	}
	v->users++;
}

static void zsvc_vni_unref(vni_t vni)
{
	struct zsvc_vni *v = zsvc_vni_find(vni);

	if (v && !--v->users) {
		zsvc_vnis_del(&zsvc_vnis, v);
		XFREE(MTYPE_ZSVC_VNI, v);
	}
}

/* ------------------------------------------------------------------ */
/* object store                                                        */
/* ------------------------------------------------------------------ */

static struct zsvc_domain *zsvc_domain_find(const char *name)
{
	struct zsvc_domain s = {};

	strlcpy(s.name, name, sizeof(s.name));
	return zsvc_domains_find(&zsvc_domains, &s);
}

static struct zsvc_l3vpn *zsvc_l3vpn_find(const char *name)
{
	struct zsvc_l3vpn s = {};

	strlcpy(s.name, name, sizeof(s.name));
	return zsvc_l3vpns_find(&zsvc_l3vpns, &s);
}

static struct zsvc_vpls *zsvc_vpls_find(struct zsvc_l3vpn *l3vpn, const char *name)
{
	struct zsvc_vpls s = {};

	strlcpy(s.name, name, sizeof(s.name));
	return zsvc_vplss_find(&l3vpn->vplss, &s);
}

static void zsvc_irb_clear(struct zsvc_vpls *vpls)
{
	struct zsvc_anycast *set;

	darr_foreach_p (vpls->anycasts, set) {
		darr_free(set->addr4);
		darr_free(set->addr6);
	}
	darr_free(vpls->anycasts);
	darr_free(vpls->unique.addr4);
	darr_free(vpls->unique.addr6);
	memset(&vpls->unique, 0, sizeof(vpls->unique));
	vpls->has_irb = false;
	vpls->svi_anycast = -1;
	vpls->learning = ZSVC_UNSET;
	vpls->router_flag = ZSVC_UNSET;
}

static void zsvc_vpls_clear(struct zsvc_vpls *vpls)
{
	struct zsvc_vpls_domain *dom;

	darr_foreach_p (vpls->domains, dom)
		if (dom->vni)
			zsvc_vni_unref(dom->vni);
	darr_free(vpls->domains);
	zsvc_irb_clear(vpls);
}

static void zsvc_vpls_free(struct zsvc_vpls *vpls)
{
	zsvc_vplss_del(&vpls->l3vpn->vplss, vpls);
	zsvc_vpls_clear(vpls);
	XFREE(MTYPE_ZSVC_VPLS, vpls);
}

static void zsvc_l3vpn_free(struct zsvc_l3vpn *l3vpn)
{
	struct zsvc_vpls *vpls;

	while ((vpls = zsvc_vplss_first(&l3vpn->vplss)))
		zsvc_vpls_free(vpls);
	zsvc_vplss_fini(&l3vpn->vplss);
	zsvc_l3vpns_del(&zsvc_l3vpns, l3vpn);
	XFREE(MTYPE_ZSVC_L3VPN, l3vpn);
}

void zebra_services_terminate(void)
{
	struct zsvc_l3vpn *l3vpn;
	struct zsvc_domain *dom;

	while ((l3vpn = zsvc_l3vpns_first(&zsvc_l3vpns)))
		zsvc_l3vpn_free(l3vpn);
	while ((dom = zsvc_domains_pop(&zsvc_domains)))
		XFREE(MTYPE_ZSVC_DOMAIN, dom);
	darr_free(zsvc_vni_devs);
	darr_free(zsvc_vlan_svis);
}

static enum zsvc_tri zsvc_get_tri(const struct lyd_node *dnode, const char *xpath)
{
	if (!yang_dnode_exists(dnode, xpath))
		return ZSVC_UNSET;
	return strmatch(yang_dnode_get_string(dnode, "%s", xpath), "enable") ? ZSVC_ENABLE
									     : ZSVC_DISABLE;
}

static enum zsvc_routes zsvc_get_routes(const struct lyd_node *dnode)
{
	const char *value;

	if (!yang_dnode_exists(dnode, "advertise/routes"))
		return ZSVC_ROUTES_MAC_IP;
	value = yang_dnode_get_string(dnode, "advertise/routes");
	if (strmatch(value, "none"))
		return ZSVC_ROUTES_NONE;
	return strmatch(value, "mac") ? ZSVC_ROUTES_MAC : ZSVC_ROUTES_MAC_IP;
}

/* ------------------------------------------------------------------ */
/* binding to kernel devices                                           */
/* ------------------------------------------------------------------ */

/* An interface by its saved identity: an indexed lookup, no VRF scan. */
static struct interface *zsvc_if_lookup(ifindex_t ifindex)
{
	return if_lookup_by_index_per_ns(zebra_ns_get(), ifindex);
}

static int zsvc_vni_dev_cmp(const void *a, const void *b)
{
	const struct zsvc_vni_dev *x = a, *y = b;

	return numcmp(x->vni, y->vni);
}

static int zsvc_vlan_svi_cmp(const void *a, const void *b)
{
	const struct zsvc_vlan_svi *x = a, *y = b;

	if (x->br_ifindex != y->br_ifindex)
		return numcmp(x->br_ifindex, y->br_ifindex);
	return numcmp(x->vid, y->vid);
}

static int zsvc_snapshot_vni(struct zebra_if *zif, struct zebra_vxlan_vni *vni, void *arg)
{
	struct zsvc_vni_dev *d;

	if (!vni || !vni->vni)
		return HASHWALK_CONTINUE;
	d = darr_append(zsvc_vni_devs);
	d->vni = vni->vni;
	d->ifindex = zif->ifp->ifindex;
	return HASHWALK_CONTINUE;
}

/* The same SVI test as zvni_map_to_svi_ns(), recorded instead of matched. */
static int zsvc_snapshot_ns(struct interface *ifp, void *arg)
{
	struct zebra_if *zif = ifp->info;
	struct zsvc_vlan_svi *v;

	if (!zif)
		return ZNS_WALK_CONTINUE;
	if (zif->zif_type == ZEBRA_IF_VXLAN) {
		zebra_vxlan_if_vni_iterate(zif, zsvc_snapshot_vni, NULL);
	} else if (zif->zif_type == ZEBRA_IF_VLAN && zif->link && if_is_operative(ifp)) {
		v = darr_append(zsvc_vlan_svis);
		v->br_ifindex = zif->link->ifindex;
		v->vid = zif->l2info.vl.vid;
		v->ifindex = ifp->ifindex;
	}
	return ZNS_WALK_CONTINUE;
}

/*
 * Take the device snapshot: every VNI with the VXLAN device carrying it,
 * and every operative VLAN SVI by bridge and VLAN, in one interface walk.
 * Binding a bridge domain then only does indexed lookups. Taken once per
 * operational read (and per reconciliation run).
 */
static void zsvc_snapshot_refresh(void)
{
	darr_reset(zsvc_vni_devs);
	darr_reset(zsvc_vlan_svis);
	zebra_ns_ifp_walk_all(zsvc_snapshot_ns, NULL);
	if (darr_len(zsvc_vni_devs) > 1)
		qsort(zsvc_vni_devs, darr_len(zsvc_vni_devs), sizeof(*zsvc_vni_devs),
		      zsvc_vni_dev_cmp);
	if (darr_len(zsvc_vlan_svis) > 1)
		qsort(zsvc_vlan_svis, darr_len(zsvc_vlan_svis), sizeof(*zsvc_vlan_svis),
		      zsvc_vlan_svi_cmp);
	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("frr-services: device snapshot, %u VNIs on VXLAN devices, %u VLAN SVIs",
			   darr_len(zsvc_vni_devs), darr_len(zsvc_vlan_svis));
}

/* The VXLAN devices carrying vni: the first one, and how many there are. */
static const struct zsvc_vni_dev *zsvc_snapshot_find(vni_t vni, unsigned int *count)
{
	struct zsvc_vni_dev key = { .vni = vni };
	const struct zsvc_vni_dev *d, *first, *end = zsvc_vni_devs + darr_len(zsvc_vni_devs);

	*count = 0;
	d = darr_len(zsvc_vni_devs) ? bsearch(&key, zsvc_vni_devs, darr_len(zsvc_vni_devs),
					      sizeof(key), zsvc_vni_dev_cmp)
				    : NULL;
	if (!d)
		return NULL;
	for (first = d; first > zsvc_vni_devs && first[-1].vni == vni; first--)
		;
	for (d = first; d < end && d->vni == vni; d++)
		(*count)++;
	return first;
}

/*
 * The SVI of a VLAN on a bridge, as zvni_map_to_svi() finds it, from the
 * snapshot: the bridge itself if it is not VLAN-aware and operative, else
 * the operative VLAN SVI linked to it.
 */
static struct interface *zsvc_snapshot_svi(struct interface *br_if, vlanid_t vid)
{
	struct zsvc_vlan_svi key, *v;
	struct zebra_if *zbr = br_if->info;

	if (!zbr || !IS_ZEBRA_IF_BRIDGE_VLAN_AWARE(zbr))
		return if_is_operative(br_if) ? br_if : NULL;

	key = (struct zsvc_vlan_svi){
		.br_ifindex = br_if->ifindex,
		.vid = vid,
	};
	v = darr_len(zsvc_vlan_svis) ? bsearch(&key, zsvc_vlan_svis, darr_len(zsvc_vlan_svis),
					       sizeof(key), zsvc_vlan_svi_cmp)
				     : NULL;
	return v ? zsvc_if_lookup(v->ifindex) : NULL;
}

/*
 * Bind a bridge domain to its SVI from the kernel devices, independent of
 * whether EVPN is enabled: the VXLAN device that carries the VNI, its
 * bridge, the SVI of the VNI's VLAN on that bridge, and the SVI's VRF,
 * which must be the tenant's. A VNI that does not name exactly one bridge
 * domain and one VXLAN device on this node stays unresolved. This is the
 * only place that binds a bridge domain to devices. It uses the current
 * snapshot, see zsvc_snapshot_refresh().
 */
static void zsvc_vpls_resolve(struct zsvc_vpls *vpls)
{
	struct zsvc_binding *b = &vpls->binding;
	const struct zsvc_vni_dev *dev;
	struct zebra_vxlan_vni *vni;
	struct interface *vxlan, *svi;
	struct zebra_if *zif;
	unsigned int count;
	vni_t id;

	memset(b, 0, sizeof(*b));

	if (darr_len(vpls->domains) != 1) {
		b->state = darr_len(vpls->domains) ? ZSVC_SVI_AMBIGUOUS : ZSVC_SVI_NO_VXLAN;
		return;
	}
	id = vpls->domains[0].vni;
	if (zsvc_vni_find(id) && zsvc_vni_find(id)->users > 1) {
		b->state = ZSVC_SVI_AMBIGUOUS;
		return;
	}

	dev = zsvc_snapshot_find(id, &count);
	if (count != 1) {
		b->state = count ? ZSVC_SVI_AMBIGUOUS : ZSVC_SVI_NO_VXLAN;
		return;
	}
	vxlan = zsvc_if_lookup(dev->ifindex);
	zif = vxlan ? vxlan->info : NULL;
	vni = zif ? zebra_vxlan_if_vni_find(zif, id) : NULL;
	if (!vni) {
		b->state = ZSVC_SVI_NO_VXLAN;
		return;
	}

	svi = zif->brslave_info.br_if
		      ? zsvc_snapshot_svi(zif->brslave_info.br_if, vni->access_vlan)
		      : NULL;
	if (!svi) {
		b->state = ZSVC_SVI_NO_SVI;
		return;
	}
	if (!strmatch(svi->vrf->name, vpls->l3vpn->vrf)) {
		b->state = ZSVC_SVI_VRF_MISMATCH;
		return;
	}
	b->state = ZSVC_SVI_RESOLVED;
	b->svi_ifindex = svi->ifindex;
}

/* The bound SVI, looked up now. NULL when not bound or gone. */
static struct interface *zsvc_vpls_svi(const struct zsvc_vpls *vpls)
{
	if (vpls->binding.state != ZSVC_SVI_RESOLVED)
		return NULL;
	return zsvc_if_lookup(vpls->binding.svi_ifindex);
}

/* ------------------------------------------------------------------ */
/* reconcile from configuration                                        */
/* ------------------------------------------------------------------ */

static void zsvc_domain_finish(struct nb_cb_apply_finish_args *args)
{
	const char *name = yang_dnode_get_string(args->dnode, "name");
	struct zsvc_domain *dom = zsvc_domain_find(name);

	if (args->deleted) {
		if (dom) {
			zsvc_domains_del(&zsvc_domains, dom);
			XFREE(MTYPE_ZSVC_DOMAIN, dom);
		}
		return;
	}

	if (!dom) {
		dom = XCALLOC(MTYPE_ZSVC_DOMAIN, sizeof(*dom));
		strlcpy(dom->name, name, sizeof(dom->name));
		zsvc_domains_add(&zsvc_domains, dom);
	}
	dom->enabled = !yang_dnode_exists(args->dnode, "vxlan") ||
		       yang_dnode_get_enum(args->dnode, "vxlan/admin-state") == 0;
}

static void zsvc_l3vpn_finish(struct nb_cb_apply_finish_args *args)
{
	const char *name = yang_dnode_get_string(args->dnode, "name");
	struct zsvc_l3vpn *l3vpn = zsvc_l3vpn_find(name);

	if (args->deleted) {
		if (l3vpn)
			zsvc_l3vpn_free(l3vpn);
		return;
	}

	if (!l3vpn) {
		l3vpn = XCALLOC(MTYPE_ZSVC_L3VPN, sizeof(*l3vpn));
		strlcpy(l3vpn->name, name, sizeof(l3vpn->name));
		zsvc_vplss_init(&l3vpn->vplss);
		zsvc_l3vpns_add(&zsvc_l3vpns, l3vpn);
	}

	strlcpy(l3vpn->vrf, zsvc_l3vpn_vrf(args->dnode, &l3vpn->vrf_configured),
		sizeof(l3vpn->vrf));
}

static void zsvc_vpls_load_anycast(struct zsvc_vpls *vpls, const struct lyd_node *anode)
{
	struct zsvc_anycast *set = darr_append(vpls->anycasts);
	const struct lyd_node *child, *af;

	memset(set, 0, sizeof(*set));
	strlcpy(set->name, yang_dnode_get_string(anode, "name"), sizeof(set->name));
	set->mac_configured = zsvc_anycast_mac(anode, false, &set->mac4);
	zsvc_anycast_mac(anode, true, &set->mac6);
	set->has4 = zsvc_anycast_has_af(anode, false);
	set->has6 = zsvc_anycast_has_af(anode, true);
	set->external = strmatch(yang_dnode_get_string(anode, "redundancy-mode"), "external-vrrp");
	set->routes = zsvc_get_routes(anode);

	LY_LIST_FOR (lyd_child(anode), child) {
		if (strmatch(child->schema->name, "ipv4"))
			yang_dnode_get_ipv4(darr_append(set->addr4), child, NULL);
	}
	af = yang_dnode_get(anode, "ipv6");
	if (af) {
		LY_LIST_FOR (lyd_child(af), child) {
			if (strmatch(child->schema->name, "address"))
				yang_dnode_get_ipv6(darr_append(set->addr6), child, NULL);
		}
	}
	set->has_ll = zsvc_link_local(af, &set->ll, &set->ll_auto);
}

static void zsvc_vpls_load_unique(struct zsvc_vpls *vpls, const struct lyd_node *unode)
{
	struct zsvc_unique *u = &vpls->unique;
	const struct lyd_node *child, *af;
	const char *mac = yang_dnode_get_string(unode, "mac");

	u->mac_auto = strmatch(mac, "auto");
	if (!u->mac_auto)
		yang_str2mac(mac, &u->mac);
	u->routes = zsvc_get_routes(unode);

	af = yang_dnode_get(unode, "ipv4");
	if (af) {
		LY_LIST_FOR (lyd_child(af), child) {
			if (strmatch(child->schema->name, "address"))
				yang_dnode_get_ipv4p(darr_append(u->addr4), child, NULL);
		}
	}
	af = yang_dnode_get(unode, "ipv6");
	if (af) {
		LY_LIST_FOR (lyd_child(af), child) {
			if (strmatch(child->schema->name, "address"))
				yang_dnode_get_ipv6p(darr_append(u->addr6), child, NULL);
		}
	}
	u->has_ll = zsvc_link_local(af, &u->ll, &u->ll_auto);
}

static void zsvc_vpls_load_irb(struct zsvc_vpls *vpls, const struct lyd_node *irb)
{
	const struct lyd_node *child, *on_svi;
	const char *on_svi_name;

	vpls->has_irb = true;
	vpls->learning = zsvc_get_tri(irb, "unsolicited-neighbor-learning");
	vpls->router_flag = zsvc_get_tri(irb, "advertise-router-flag");
	vpls->unique.mac_auto = true;
	vpls->unique.routes = ZSVC_ROUTES_MAC_IP;

	LY_LIST_FOR (lyd_child(irb), child) {
		if (strmatch(child->schema->name, "unique"))
			zsvc_vpls_load_unique(vpls, child);
		else if (strmatch(child->schema->name, "anycast"))
			zsvc_vpls_load_anycast(vpls, child);
	}

	/* The set on the SVI, by the same rule as validation. */
	on_svi = zsvc_irb_svi_anycast(irb);
	on_svi_name = on_svi ? yang_dnode_get_string(on_svi, "name") : NULL;
	for (uint i = 0; on_svi_name && i < darr_len(vpls->anycasts); i++) {
		if (strmatch(vpls->anycasts[i].name, on_svi_name)) {
			vpls->svi_anycast = i;
			break;
		}
	}
}

static void zsvc_vpls_finish(struct nb_cb_apply_finish_args *args)
{
	const char *l3vpn_name = yang_dnode_get_string(args->dnode, "../name");
	const char *name = yang_dnode_get_string(args->dnode, "name");
	struct zsvc_l3vpn *l3vpn = zsvc_l3vpn_find(l3vpn_name);
	const struct lyd_node *child;
	struct zsvc_vpls *vpls;

	/*
	 * The l3vpn reconciles after its bridge domains when both are new
	 * (same priority, pointer order), so create it here if needed. Its own
	 * finish fills in the rest.
	 */
	if (!l3vpn) {
		if (args->deleted)
			return;
		l3vpn = XCALLOC(MTYPE_ZSVC_L3VPN, sizeof(*l3vpn));
		strlcpy(l3vpn->name, l3vpn_name, sizeof(l3vpn->name));
		strlcpy(l3vpn->vrf, l3vpn_name, sizeof(l3vpn->vrf));
		zsvc_vplss_init(&l3vpn->vplss);
		zsvc_l3vpns_add(&zsvc_l3vpns, l3vpn);
	}

	vpls = zsvc_vpls_find(l3vpn, name);
	if (args->deleted) {
		if (vpls)
			zsvc_vpls_free(vpls);
		return;
	}

	if (!vpls) {
		vpls = XCALLOC(MTYPE_ZSVC_VPLS, sizeof(*vpls));
		strlcpy(vpls->name, name, sizeof(vpls->name));
		vpls->svi_anycast = -1;
		vpls->l3vpn = l3vpn;
		zsvc_vplss_add(&l3vpn->vplss, vpls);
	}

	/* Rebuild the whole bridge domain from its configuration. */
	zsvc_vpls_clear(vpls);
	LY_LIST_FOR (lyd_child(args->dnode), child) {
		if (strmatch(child->schema->name, "domain")) {
			struct zsvc_vpls_domain *dom = darr_append(vpls->domains);

			strlcpy(dom->name, yang_dnode_get_string(child, "name"), sizeof(dom->name));
			dom->vni = yang_dnode_exists(child, "evpn/vni")
					   ? yang_dnode_get_uint32(child, "evpn/vni")
					   : 0;
			dom->mac_ip_advertise = zsvc_get_tri(child, "evpn/mac-ip/advertise");
			if (dom->vni)
				zsvc_vni_ref(dom->vni);
		} else if (strmatch(child->schema->name, "irb")) {
			zsvc_vpls_load_irb(vpls, child);
		}
	}
}

/* ------------------------------------------------------------------ */
/* operational state                                                   */
/* ------------------------------------------------------------------ */

static const char *zsvc_origin(bool configured, bool fallback)
{
	if (configured)
		return "configured";
	return fallback ? "fallback" : "auto";
}

/*
 * A read enters the tree at the l3vpn list, by get_next from the start or
 * by lookup_entry. Take the VNI snapshot there, once per read.
 */
static const void *zsvc_l3vpn_get_next(struct nb_cb_get_next_args *args)
{
	if (!args->list_entry) {
		zsvc_snapshot_refresh();
		return zsvc_l3vpns_first(&zsvc_l3vpns);
	}
	return zsvc_l3vpns_next(&zsvc_l3vpns, (struct zsvc_l3vpn *)args->list_entry);
}

static int zsvc_l3vpn_get_keys(struct nb_cb_get_keys_args *args)
{
	const struct zsvc_l3vpn *l3vpn = args->list_entry;

	args->keys->num = 1;
	strlcpy(args->keys->key[0], l3vpn->name, sizeof(args->keys->key[0]));
	return NB_OK;
}

static const void *zsvc_l3vpn_lookup_entry(struct nb_cb_lookup_entry_args *args)
{
	zsvc_snapshot_refresh();
	return zsvc_l3vpn_find(args->keys->key[0]);
}

static struct yang_data *zsvc_l3vpn_oper_vrf_get_elem(struct nb_cb_get_elem_args *args)
{
	const struct zsvc_l3vpn *l3vpn = args->list_entry;

	return yang_data_new_string(args->xpath, l3vpn->vrf);
}

static struct yang_data *zsvc_l3vpn_vrf_origin_get_elem(struct nb_cb_get_elem_args *args)
{
	const struct zsvc_l3vpn *l3vpn = args->list_entry;

	return yang_data_new_string(args->xpath, zsvc_origin(l3vpn->vrf_configured, true));
}

/* Each entry is bound once per read, its leaves use that binding. */
static const void *zsvc_vpls_get_next(struct nb_cb_get_next_args *args)
{
	struct zsvc_l3vpn *l3vpn = (struct zsvc_l3vpn *)args->parent_list_entry;
	struct zsvc_vpls *vpls;

	if (!args->list_entry)
		vpls = zsvc_vplss_first(&l3vpn->vplss);
	else
		vpls = zsvc_vplss_next(&l3vpn->vplss, (struct zsvc_vpls *)args->list_entry);
	if (vpls)
		zsvc_vpls_resolve(vpls);
	return vpls;
}

static int zsvc_vpls_get_keys(struct nb_cb_get_keys_args *args)
{
	const struct zsvc_vpls *vpls = args->list_entry;

	args->keys->num = 1;
	strlcpy(args->keys->key[0], vpls->name, sizeof(args->keys->key[0]));
	return NB_OK;
}

static const void *zsvc_vpls_lookup_entry(struct nb_cb_lookup_entry_args *args)
{
	struct zsvc_vpls *vpls;

	vpls = zsvc_vpls_find((struct zsvc_l3vpn *)args->parent_list_entry, args->keys->key[0]);
	if (vpls)
		zsvc_vpls_resolve(vpls);
	return vpls;
}

/*
 * The unique MAC. auto: the MAC of the SVI the bridge domain is bound to,
 * if resolved, and only while the SVI carries the unique set: with an
 * anycast set on the SVI the SVI's MAC is that set's.
 */
static bool zsvc_unique_mac(const struct zsvc_vpls *vpls, struct ethaddr *mac)
{
	struct interface *svi;

	if (!vpls->unique.mac_auto) {
		*mac = vpls->unique.mac;
		return true;
	}
	if (vpls->svi_anycast >= 0)
		return false;
	svi = zsvc_vpls_svi(vpls);
	if (!svi || svi->hw_addr_len != ETH_ALEN)
		return false;
	memcpy(mac, svi->hw_addr, ETH_ALEN);
	return true;
}

static struct yang_data *zsvc_unique_oper_mac_get_elem(struct nb_cb_get_elem_args *args)
{
	struct ethaddr mac;

	if (!zsvc_unique_mac(args->list_entry, &mac))
		return NULL;
	return yang_data_new_mac(args->xpath, &mac);
}

static struct yang_data *zsvc_unique_mac_origin_get_elem(struct nb_cb_get_elem_args *args)
{
	const struct zsvc_vpls *vpls = args->list_entry;
	struct ethaddr mac;

	if (!zsvc_unique_mac(vpls, &mac))
		return NULL;
	return yang_data_new_string(args->xpath, zsvc_origin(!vpls->unique.mac_auto, false));
}

/* Only a bound SVI: in a mismatch the device is another tenant's. */
static struct yang_data *zsvc_irb_oper_svi_get_elem(struct nb_cb_get_elem_args *args)
{
	struct interface *svi = zsvc_vpls_svi(args->list_entry);

	if (!svi)
		return NULL;
	return yang_data_new_string(args->xpath, svi->name);
}

static struct yang_data *zsvc_irb_svi_state_get_elem(struct nb_cb_get_elem_args *args)
{
	const struct zsvc_vpls *vpls = args->list_entry;

	return yang_data_new_string(args->xpath, zsvc_svi_state_names[vpls->binding.state]);
}

static const void *zsvc_anycast_get_next(struct nb_cb_get_next_args *args)
{
	const struct zsvc_vpls *vpls = args->parent_list_entry;
	const struct zsvc_anycast *set = args->list_entry;

	if (!darr_len(vpls->anycasts))
		return NULL;
	if (!set)
		return &vpls->anycasts[0];
	if (set + 1 >= vpls->anycasts + darr_len(vpls->anycasts))
		return NULL;
	return set + 1;
}

static int zsvc_anycast_get_keys(struct nb_cb_get_keys_args *args)
{
	const struct zsvc_anycast *set = args->list_entry;

	args->keys->num = 1;
	strlcpy(args->keys->key[0], set->name, sizeof(args->keys->key[0]));
	return NB_OK;
}

static const void *zsvc_anycast_lookup_entry(struct nb_cb_lookup_entry_args *args)
{
	const struct zsvc_vpls *vpls = args->parent_list_entry;
	const struct zsvc_anycast *set;

	darr_foreach_p (vpls->anycasts, set)
		if (strmatch(set->name, args->keys->key[0]))
			return set;
	return NULL;
}

static struct yang_data *zsvc_anycast_oper_mac_ipv4_get_elem(struct nb_cb_get_elem_args *args)
{
	const struct zsvc_anycast *set = args->list_entry;

	if (!set->has4)
		return NULL;
	return yang_data_new_mac(args->xpath, &set->mac4);
}

static struct yang_data *zsvc_anycast_oper_mac_ipv6_get_elem(struct nb_cb_get_elem_args *args)
{
	const struct zsvc_anycast *set = args->list_entry;

	if (!set->has6)
		return NULL;
	return yang_data_new_mac(args->xpath, &set->mac6);
}

static struct yang_data *zsvc_anycast_mac_origin_get_elem(struct nb_cb_get_elem_args *args)
{
	const struct zsvc_anycast *set = args->list_entry;

	return yang_data_new_string(args->xpath, zsvc_origin(set->mac_configured, false));
}

/* ------------------------------------------------------------------ */
/* northbound registration                                             */
/* ------------------------------------------------------------------ */

#define SVC "/frr-services:services"

const struct frr_yang_module_info frr_services_info = {
	.name = "frr-services",
	/* Also for commits made in zebra directly, e.g. through gRPC. */
	.validate_candidate = zebra_services_validate_candidate,
	.nodes = {
		{
			.xpath = SVC "/domain",
			.cbs.apply_finish = zsvc_domain_finish,
			.cbs.flags = F_NB_CB_FINISH_OBJECT,
		},
		{
			.xpath = SVC "/l3vpn",
			.cbs.apply_finish = zsvc_l3vpn_finish,
			.cbs.flags = F_NB_CB_FINISH_OBJECT | F_NB_CB_DESTROY_RECURSE,
			.cbs.get_next = zsvc_l3vpn_get_next,
			.cbs.get_keys = zsvc_l3vpn_get_keys,
			.cbs.lookup_entry = zsvc_l3vpn_lookup_entry,
		},
		{
			.xpath = SVC "/l3vpn/oper-vrf",
			.cbs.get_elem = zsvc_l3vpn_oper_vrf_get_elem,
		},
		{
			.xpath = SVC "/l3vpn/vrf-origin",
			.cbs.get_elem = zsvc_l3vpn_vrf_origin_get_elem,
		},
		{
			.xpath = SVC "/l3vpn/vpls",
			.cbs.apply_finish = zsvc_vpls_finish,
			.cbs.flags = F_NB_CB_FINISH_OBJECT,
			.cbs.get_next = zsvc_vpls_get_next,
			.cbs.get_keys = zsvc_vpls_get_keys,
			.cbs.lookup_entry = zsvc_vpls_lookup_entry,
		},
		{
			.xpath = SVC "/l3vpn/vpls/irb/unique/oper-mac",
			.cbs.get_elem = zsvc_unique_oper_mac_get_elem,
		},
		{
			.xpath = SVC "/l3vpn/vpls/irb/unique/mac-origin",
			.cbs.get_elem = zsvc_unique_mac_origin_get_elem,
		},
		{
			.xpath = SVC "/l3vpn/vpls/irb/oper-svi",
			.cbs.get_elem = zsvc_irb_oper_svi_get_elem,
		},
		{
			.xpath = SVC "/l3vpn/vpls/irb/svi-state",
			.cbs.get_elem = zsvc_irb_svi_state_get_elem,
		},
		{
			.xpath = SVC "/l3vpn/vpls/irb/anycast",
			.cbs.get_next = zsvc_anycast_get_next,
			.cbs.get_keys = zsvc_anycast_get_keys,
			.cbs.lookup_entry = zsvc_anycast_lookup_entry,
		},
		{
			.xpath = SVC "/l3vpn/vpls/irb/anycast/oper-mac-ipv4",
			.cbs.get_elem = zsvc_anycast_oper_mac_ipv4_get_elem,
		},
		{
			.xpath = SVC "/l3vpn/vpls/irb/anycast/oper-mac-ipv6",
			.cbs.get_elem = zsvc_anycast_oper_mac_ipv6_get_elem,
		},
		{
			.xpath = SVC "/l3vpn/vpls/irb/anycast/mac-origin",
			.cbs.get_elem = zsvc_anycast_mac_origin_get_elem,
		},
		{
			.xpath = NULL,
		},
	},
};
