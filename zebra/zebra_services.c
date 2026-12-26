// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * frr-services in zebra: domains, the entries of /frr-vrf:vrf (tenants with
 * their l3vpn block), bridge domains (vpls), their IRB with unique and
 * anycast address sets.
 *
 * Each domain, vrf entry and vpls is a northbound object
 * (F_NB_CB_FINISH_OBJECT): its apply_finish rebuilds the zebra object from
 * the configuration. A bridge domain holds the vrf entry it names as its
 * tenant (zebra_bd_tenant.h). Operational values (VRF name, MACs) are derived when
 * read, from the configuration and the discovered SVI.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "jhash.h"
#include "privs.h"
#include "northbound.h"
#include "typesafe.h"
#include "yang.h"
#include "yang_wrappers.h"

#include "zebra/interface.h"
#include "zebra/rib.h"
#include "zebra/rtadv.h"
#include "zebra/zebra_evpn.h"
#include "zebra/debug.h"
#include "zebra/zebra_ns.h"
#include "zebra/zebra_req_clock.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_router_model.h"
#include "zebra/zebra_bd_tenant.h"
#include "zebra/zebra_services.h"
#include "zebra/zebra_services_addr.h"
#include "zebra/zebra_services_step.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zebra_vxlan_if.h"
#include "zebra/zebra_errors.h"
#include "zebra/zebra_evpn_adv.h"
#include "zebra/zebra_evpn_domain.h"
#include "zebra/zebra_evpn_es_conf.h"
#include "zebra/zebra_evpn_fdb_wire.h"
#include "zebra/zebra_evpn_mac.h"
#include "zebra/zebra_evpn_neigh.h"
#include "zebra/zebra_evpn_rcv.h"
#include "zebra/zebra_evpn_undeclared_wire.h"
#include "zebra/zebra_tc.h"
#include "zebra/zebra_tc_ident.h"
#include "zebra/zebra_vrrp_inst.h"
#include "zebra/zserv.h"
#include "jhash.h"
#include "lib_errors.h"

DEFINE_MTYPE_STATIC(ZEBRA, ZSVC_DOMAIN, "frr-services domain");
DEFINE_MTYPE_STATIC(ZEBRA, ZSVC_VRF, "frr-vrf entry");
DEFINE_MTYPE_STATIC(ZEBRA, ZSVC_VPLS, "frr-services vpls");

#define ZSVC_NAMSIZ 65 /* name-type: 1..64 characters */

PREDECL_RBTREE_UNIQ(zsvc_domains);
PREDECL_RBTREE_UNIQ(zsvc_vrfs);
PREDECL_RBTREE_UNIQ(zsvc_vplss);
PREDECL_RBTREE_UNIQ(zsvc_vnis);
PREDECL_RBTREE_UNIQ(zsvc_kobjs);
PREDECL_RBTREE_UNIQ(zsvc_dev_wishes);
PREDECL_DLIST(zsvc_deliveries);
PREDECL_RBTREE_UNIQ(zsvc_bd_deliveries);
PREDECL_RBTREE_UNIQ(zsvc_svi_vplss);
PREDECL_RBTREE_UNIQ(zsvc_br_vplss);
PREDECL_RBTREE_UNIQ(zsvc_svi_reals);
PREDECL_RBTREE_UNIQ(zsvc_br_reals);
PREDECL_RBTREE_UNIQ(zsvc_dev_reals);

/*
 * grouping evpn-community-settings: the leaves that inherit from the
 * bridge domain in a domain over the domain to the node. A value is 0
 * when the level leaves it unset, else its position in the leaf's
 * values[] of zsvc_setting_info plus one.
 */
enum zsvc_setting {
	ZSVC_SET_DG_RECEIVE,
	ZSVC_SET_ND_SEND,
	ZSVC_SET_ND_DEFAULT_ROUTER,
	ZSVC_SET_ND_ANYCAST_OVERRIDE,
	ZSVC_SET_ND_RECEIVE_IMMUTABLE,
	ZSVC_SET_COUNT,
};

enum zsvc_dg_receive {
	ZSVC_DG_IGNORE = 1,
	ZSVC_DG_AS_STATIC,
};

enum zsvc_nd_send {
	ZSVC_ND_SEND_NONE = 1,
	ZSVC_ND_SEND_GATEWAY_ONLY,
	ZSVC_ND_SEND_ALWAYS,
};

enum zsvc_nd_default_router {
	ZSVC_ND_HOST = 1,
	ZSVC_ND_ROUTER,
};

enum zsvc_nd_receive_immutable {
	ZSVC_ND_IMMUTABLE_HONOR = 1,
	ZSVC_ND_IMMUTABLE_IGNORE,
};

enum zsvc_override {
	ZSVC_OVERRIDE_AUTO = 1,
	ZSVC_OVERRIDE_ENABLE,
	ZSVC_OVERRIDE_DISABLE,
};

static const struct zsvc_setting_info {
	const char *xpath; /* below the evpn container */
	const char *const values[4];
	uint8_t unset; /* the value when no level sets it */
} zsvc_setting_info[ZSVC_SET_COUNT] = {
	[ZSVC_SET_DG_RECEIVE] = {
		.xpath = "default-gateway-community/receive",
		.values = { "ignore", "as-static" },
		.unset = ZSVC_DG_IGNORE,
	},
	[ZSVC_SET_ND_SEND] = {
		.xpath = "arp-nd-community/send",
		.values = { "none", "gateway-only", "always" },
		.unset = ZSVC_ND_SEND_ALWAYS,
	},
	[ZSVC_SET_ND_DEFAULT_ROUTER] = {
		.xpath = "arp-nd-community/default-router-flag",
		.values = { "host", "router" },
		.unset = ZSVC_ND_HOST,
	},
	[ZSVC_SET_ND_ANYCAST_OVERRIDE] = {
		.xpath = "arp-nd-community/anycast-override-flag",
		.values = { "auto", "enable", "disable" },
		.unset = ZSVC_OVERRIDE_AUTO,
	},
	[ZSVC_SET_ND_RECEIVE_IMMUTABLE] = {
		.xpath = "arp-nd-community/receive-immutable-flag",
		.values = { "honor", "ignore" },
		.unset = ZSVC_ND_IMMUTABLE_HONOR,
	},
};

struct zsvc_settings {
	uint8_t v[ZSVC_SET_COUNT];
};

/* typedef setting-origin */
enum zsvc_origin {
	ZSVC_ORIGIN_ANYCAST_SET,
	ZSVC_ORIGIN_BRIDGE_DOMAIN,
	ZSVC_ORIGIN_DOMAIN,
	ZSVC_ORIGIN_GLOBAL,
	ZSVC_ORIGIN_DEFAULT,
};

static const char *const zsvc_origin_names[] = {
	[ZSVC_ORIGIN_ANYCAST_SET] = "anycast-set", [ZSVC_ORIGIN_BRIDGE_DOMAIN] = "bridge-domain",
	[ZSVC_ORIGIN_DOMAIN] = "domain",	   [ZSVC_ORIGIN_GLOBAL] = "global",
	[ZSVC_ORIGIN_DEFAULT] = "default",
};

/* /services/evpn, the node level */
static struct zsvc_settings zsvc_node_settings;

struct zsvc_domain {
	struct zsvc_domains_item item;
	char name[ZSVC_NAMSIZ];
	bool enabled;
	struct zsvc_settings settings;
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

/* A lasting disagreement with the kernel, reported once (zsvc_warn). */
struct zsvc_warn {
	int state; /* enum zsvc_adv_state */
	time_t since;
	bool warned;
};

/*
 * A peer advertising a set's MAC, from the peers' paths bgpd reports
 * (zebra_evpn_rcv_paths()). Recomputed for every operational read and
 * reconcile pass.
 */
struct zsvc_peer {
	struct ipaddr vtep;
	bool all_static;
	bool static_known;	    /* false: bgpd left paths out, all_static means nothing */
	struct ipaddr *addrs;	    /* darr: extra addresses, all for a conflict */
	struct ipaddr *missing;	    /* darr: addresses of the set it lacks */
	struct ethaddr *other_macs; /* darr: MACs it advertises the set's addresses with */
};

/* anycast/redundancy-mode: which nodes serve a set. */
enum zsvc_redundancy {
	ZSVC_ALL_ACTIVE,    /* every node */
	ZSVC_EXTERNAL_VRRP, /* the nodes whose device has the addresses */
	ZSVC_VRRP,	    /* the node vrrpd elects master */
};

/* An anycast set: the same MAC and addresses on every node. */
struct zsvc_anycast {
	struct zsvc_vpls *vpls;
	struct zsvc_warn warn;
	struct zsvc_warn peer_warn; /* state: hash of the differences */
	struct zsvc_peer *peers;    /* darr */
	char name[ZSVC_NAMSIZ];
	bool mac_configured;
	struct ethaddr mac4, mac6; /* MAC per address family */
	bool has4, has6;	   /* addresses of the family configured */
	enum zsvc_redundancy redundancy;
	/* redundancy-mode vrrp: vrrp/group-id, vrrp/ipv4/version or vrrp/version */
	uint8_t vrrp_vrid;
	uint8_t vrrp_version4;
	bool vrrp_ipv4_over_ipv6; /* vrrp/ipv4/advertisement-family ipv6 */
	bool standby_forwarding;  /* vrrp/standby-forwarding */
	enum zsvc_routes routes;
	uint8_t override;      /* advertise/override-flag, as zsvc_settings */
	struct in_addr *addr4; /* darr */
	bool has_ll;	       /* link-local configured as an address */
	bool ll_auto;	       /* link-local auto */
	struct in6_addr ll;
	struct in6_addr *addr6; /* darr */
};

/* The unique set: this node's identity. */
struct zsvc_unique {
	struct zsvc_warn warn;
	struct zsvc_peer *conflicts; /* darr */
	bool mac_auto;
	struct ethaddr mac;
	enum zsvc_routes routes;
	struct prefix_ipv4 *addr4; /* darr */
	bool has_ll;		   /* link-local configured as an address */
	bool ll_auto;		   /* link-local auto */
	struct in6_addr ll;
	struct prefix_ipv6 *addr6; /* darr */
};

/* An anycast set of the IRB as one domain of the bridge domain sees it. */
struct zsvc_dom_set {
	const struct zsvc_vpls_domain *dom;
	const struct zsvc_anycast *set;
};

struct zsvc_vpls;

struct zsvc_vpls_domain {
	/* the bridge domain that has it, whose list this is in */
	const struct zsvc_vpls *vpls;
	char name[ZSVC_NAMSIZ];
	vni_t vni;
	enum zsvc_tri mac_ip_advertise;
	struct zsvc_settings settings;
	struct zsvc_dom_set *sets; /* darr, one per anycast set */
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
	/*
	 * The interface the bridge domain's VNI and VLAN name in the
	 * tenant's VRF, operative or not: the link of its router
	 * advertisements. 0: none.
	 */
	ifindex_t link_ifindex;
	/* the bridge and the VLAN of the bridge domain on it, while resolved */
	ifindex_t br_ifindex;
	vlanid_t vid;
};

/* irb/router-advertisement/send-state */
enum zsvc_ra_state {
	ZSVC_RA_SENDING,
	ZSVC_RA_DISABLED,	   /* admin-state disable */
	ZSVC_RA_NOT_BOUND,	   /* no SVI binding, see irb/svi-state */
	ZSVC_RA_DEVICE_DOWN,	   /* the device is down or protodown */
	ZSVC_RA_STANDBY,	   /* external-vrrp, the device lacks the source address */
	ZSVC_RA_NO_DEVICE,	   /* no device with the source set's MAC */
	ZSVC_RA_WRONG_VRF,	   /* the device is in another VRF than the SVI */
	ZSVC_RA_NO_SOURCE_ADDRESS, /* the source link-local is not on the device */
};

static const char *const zsvc_ra_state_names[] = {
	[ZSVC_RA_SENDING] = "sending",	   [ZSVC_RA_DISABLED] = "disabled",
	[ZSVC_RA_NOT_BOUND] = "not-bound", [ZSVC_RA_DEVICE_DOWN] = "device-down",
	[ZSVC_RA_STANDBY] = "standby",	   [ZSVC_RA_NO_DEVICE] = "no-device",
	[ZSVC_RA_WRONG_VRF] = "wrong-vrf", [ZSVC_RA_NO_SOURCE_ADDRESS] = "no-source-address",
};

/*
 * irb/router-advertisement: the router of the IRB. Its sender claims the
 * device that carries the source set's link-local, see zsvc_ra_apply().
 */
struct zsvc_ra {
	bool configured;
	bool enabled;		  /* admin-state */
	int source;		  /* index into anycasts, -1: the unique set */
	enum zsvc_ra_state state; /* of the last look at the devices */
	char detail[160];
	struct rtadv_sender sender;
	/*
	 * What a commit wants advertised from now on. The pass takes it over
	 * (zsvc_ra_apply()): only there is it known whether the router stays,
	 * moves or stops with the commit.
	 */
	struct rtadvconf next;
	bool has_next;
};

struct zsvc_vpls {
	struct zsvc_vplss_item item;
	char name[ZSVC_NAMSIZ];
	/* the tenant it holds (zebra_bd_tenant.h), NULL for none */
	struct zsvc_vrf *vrf;

	struct zsvc_vpls_domain *domains; /* darr */

	bool has_irb;
	int svi_anycast;	   /* index into anycasts of the set on the SVI, or -1 */
	enum zsvc_tri learning;	   /* unsolicited-neighbor-learning */
	enum zsvc_tri router_flag; /* advertise-router-flag */
	struct zsvc_unique unique;
	struct zsvc_anycast *anycasts; /* darr, sorted by name (list key order) */
	struct zsvc_ra ra;
	/* router-advertisement with a router-lifetime other than 0 */
	bool ra_default_router;
	/* the warning no-arp-nd-community holds, and was logged */
	bool nd_none_warned;

	/*
	 * Last binding, refreshed once per operational read of the entry. While it is
	 * resolved the bridge domain is found by its SVI and by its bridge
	 * (zsvc_vpls_bind()).
	 */
	struct zsvc_binding binding;
	struct zsvc_svi_vplss_item svi_item;
	struct zsvc_br_vplss_item br_item;

	uint vrrp_sets; /* its anycast sets with redundancy-mode vrrp */
	/* its anycast sets with redundancy-mode external-vrrp */
	uint external_sets;
};

/*
 * An entry of /frr-vrf:vrf: lives while it is configured (declared) or a
 * bridge domain holds it as its tenant.
 */
struct zsvc_vrf {
	struct zsvc_vrfs_item item;
	char name[ZSVC_NAMSIZ];
	bool declared;
	/* a finish of the open transaction ended its entry */
	bool ended;
	unsigned int holds;
	bool vrf_configured;
	char vrf[IFNAMSIZ]; /* the Linux VRF, while declared */
};

static int zsvc_domain_cmp(const struct zsvc_domain *a, const struct zsvc_domain *b)
{
	return strcmp(a->name, b->name);
}

static int zsvc_vrf_cmp(const struct zsvc_vrf *a, const struct zsvc_vrf *b)
{
	return strcmp(a->name, b->name);
}

static int zsvc_vpls_cmp(const struct zsvc_vpls *a, const struct zsvc_vpls *b)
{
	return strcmp(a->name, b->name);
}

DECLARE_RBTREE_UNIQ(zsvc_domains, struct zsvc_domain, item, zsvc_domain_cmp);
DECLARE_RBTREE_UNIQ(zsvc_vrfs, struct zsvc_vrf, item, zsvc_vrf_cmp);
DECLARE_RBTREE_UNIQ(zsvc_vplss, struct zsvc_vpls, item, zsvc_vpls_cmp);

static int zsvc_svi_vpls_cmp(const struct zsvc_vpls *a, const struct zsvc_vpls *b)
{
	return numcmp(a->binding.svi_ifindex, b->binding.svi_ifindex) ?: zsvc_vpls_cmp(a, b);
}

static int zsvc_br_vpls_cmp(const struct zsvc_vpls *a, const struct zsvc_vpls *b)
{
	return numcmp(a->binding.br_ifindex, b->binding.br_ifindex) ?: zsvc_vpls_cmp(a, b);
}

DECLARE_RBTREE_UNIQ(zsvc_svi_vplss, struct zsvc_vpls, svi_item, zsvc_svi_vpls_cmp);
DECLARE_RBTREE_UNIQ(zsvc_br_vplss, struct zsvc_vpls, br_item, zsvc_br_vpls_cmp);

static struct zsvc_svi_vplss_head zsvc_svi_vplss = INIT_RBTREE_UNIQ(zsvc_svi_vplss);
static struct zsvc_br_vplss_head zsvc_br_vplss = INIT_RBTREE_UNIQ(zsvc_br_vplss);

/* How many bridge domains, over all tenants and domains, use a VNI. */
struct zsvc_vni {
	struct zsvc_vnis_item item;
	vni_t vni;
	struct zsvc_vpls **users; /* darr */
};

static int zsvc_vni_cmp(const struct zsvc_vni *a, const struct zsvc_vni *b)
{
	return numcmp(a->vni, b->vni);
}

DECLARE_RBTREE_UNIQ(zsvc_vnis, struct zsvc_vni, item, zsvc_vni_cmp);

static struct zsvc_domains_head zsvc_domains = INIT_RBTREE_UNIQ(zsvc_domains);
static struct zsvc_vrfs_head zsvc_vrfs = INIT_RBTREE_UNIQ(zsvc_vrfs);
/* every bridge domain of the node, by name */
static struct zsvc_vplss_head zsvc_vplss = INIT_RBTREE_UNIQ(zsvc_vplss);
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

/* A macvlan stacked on an SVI: a secondary MAC of an IRB. */
struct zsvc_macvlan {
	ifindex_t link_ifindex; /* the SVI */
	struct ethaddr mac;
	ifindex_t ifindex;
};

static struct zsvc_vni_dev *zsvc_vni_devs;   /* darr, sorted by vni */
static struct zsvc_vlan_svi *zsvc_vlan_svis; /* darr, sorted by (bridge, vid) */
/*
 * VLAN interfaces that are not operative (darr, sorted as above). Only
 * zsvc_snapshot_svi_down() reads them: what resolves a bridge domain to its
 * SVI never sees them.
 */
static struct zsvc_vlan_svi *zsvc_vlan_svis_down;
static struct zsvc_macvlan *zsvc_macvlans;   /* darr, sorted by (link, mac) */

static struct zsvc_vni *zsvc_vni_find(vni_t vni)
{
	struct zsvc_vni s = { .vni = vni };

	return zsvc_vnis_find(&zsvc_vnis, &s);
}

static void zsvc_vni_ref(vni_t vni, struct zsvc_vpls *vpls)
{
	struct zsvc_vni *v = zsvc_vni_find(vni);

	if (!v) {
		v = XCALLOC(MTYPE_ZSVC_VNI, sizeof(*v));
		v->vni = vni;
		zsvc_vnis_add(&zsvc_vnis, v);
	}
	*darr_append(v->users) = vpls;
}

static void zsvc_vni_unref(vni_t vni, struct zsvc_vpls *vpls)
{
	struct zsvc_vni *v = zsvc_vni_find(vni);
	uint i;

	if (!v)
		return;
	for (i = 0; i < darr_len(v->users); i++) {
		if (v->users[i] == vpls) {
			darr_remove(v->users, i);
			break;
		}
	}
	if (!darr_len(v->users)) {
		darr_free(v->users);
		zsvc_vnis_del(&zsvc_vnis, v);
		XFREE(MTYPE_ZSVC_VNI, v);
	}
}

/* How many bridge domains use the VNI. */
static uint zsvc_vni_users(vni_t vni)
{
	struct zsvc_vni *v = zsvc_vni_find(vni);

	return v ? darr_len(v->users) : 0;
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

/* The one writer of a binding. One without an SVI is found by no device. */
static void zsvc_vpls_bind(struct zsvc_vpls *vpls, const struct zsvc_binding *b)
{
	struct zsvc_binding *was = &vpls->binding;
	bool same = was->svi_ifindex == b->svi_ifindex && was->br_ifindex == b->br_ifindex;

	if (was->svi_ifindex && !same) {
		zsvc_svi_vplss_del(&zsvc_svi_vplss, vpls);
		zsvc_br_vplss_del(&zsvc_br_vplss, vpls);
	}
	*was = *b;
	if (b->svi_ifindex && !same) {
		zsvc_svi_vplss_add(&zsvc_svi_vplss, vpls);
		zsvc_br_vplss_add(&zsvc_br_vplss, vpls);
	}
}

/* The bridge domains bound to an SVI: from NULL on, NULL after the last. */
static struct zsvc_vpls *zsvc_svi_vpls_next(ifindex_t svi, struct zsvc_vpls *vpls)
{
	const struct zsvc_vpls first = { .binding = { .svi_ifindex = svi } };

	vpls = vpls ? zsvc_svi_vplss_next(&zsvc_svi_vplss, vpls)
		    : zsvc_svi_vplss_find_gteq(&zsvc_svi_vplss, &first);
	return vpls && vpls->binding.svi_ifindex == svi ? vpls : NULL;
}

/* The same on a bridge */
static struct zsvc_vpls *zsvc_br_vpls_next(ifindex_t br, struct zsvc_vpls *vpls)
{
	const struct zsvc_vpls first = { .binding = { .br_ifindex = br } };

	vpls = vpls ? zsvc_br_vplss_next(&zsvc_br_vplss, vpls)
		    : zsvc_br_vplss_find_gteq(&zsvc_br_vplss, &first);
	return vpls && vpls->binding.br_ifindex == br ? vpls : NULL;
}

static struct zsvc_vrf *zsvc_vrf_find(const char *name)
{
	struct zsvc_vrf s = {};

	strlcpy(s.name, name, sizeof(s.name));
	return zsvc_vrfs_find(&zsvc_vrfs, &s);
}

/* The object of the entry name, made undeclared if there is none. */
static struct zsvc_vrf *zsvc_vrf_get(const char *name)
{
	struct zsvc_vrf *vrf = zsvc_vrf_find(name);

	if (vrf)
		return vrf;
	vrf = XCALLOC(MTYPE_ZSVC_VRF, sizeof(*vrf));
	strlcpy(vrf->name, name, sizeof(vrf->name));
	zsvc_vrfs_add(&zsvc_vrfs, vrf);
	return vrf;
}

/* vrf goes when neither configured nor held. */
static void zsvc_vrf_drop_if_unused(struct zsvc_vrf *vrf)
{
	if (vrf->declared || vrf->holds)
		return;
	zsvc_vrfs_del(&zsvc_vrfs, vrf);
	XFREE(MTYPE_ZSVC_VRF, vrf);
}

static struct zsvc_vpls *zsvc_vpls_find(const char *name)
{
	struct zsvc_vpls s = {};

	strlcpy(s.name, name, sizeof(s.name));
	return zsvc_vplss_find(&zsvc_vplss, &s);
}

/* The tenant's name of vpls, "" for none: a part of its identity. */
static const char *zsvc_vpls_tenant(const struct zsvc_vpls *vpls)
{
	return vpls->vrf ? vpls->vrf->name : "";
}

/*
 * The Linux VRF the SVI of vpls must be in: its tenant's, the default VRF
 * without one. NULL while the tenant is not configured: no device binds.
 */
static const char *zsvc_vpls_vrf(const struct zsvc_vpls *vpls)
{
	if (!vpls->vrf)
		return VRF_DEFAULT_NAME;
	return vpls->vrf->declared ? vpls->vrf->vrf : NULL;
}

static void zsvc_peers_free(struct zsvc_peer **peers)
{
	struct zsvc_peer *peer;

	darr_foreach_p (*peers, peer) {
		darr_free(peer->addrs);
		darr_free(peer->missing);
		darr_free(peer->other_macs);
	}
	darr_free(*peers);
}

/* The pass over the devices of the IRBs, see zsvc_irb_devices_run(). */
static struct event *zsvc_irb_devices_ev;
static void zsvc_irb_devices_schedule_run(void);
/* the pending pass was asked for by a commit (see zsvc_snapshot_refresh()) */
static bool zsvc_irb_devices_commit;
/* as often it still lets the dataplane's results go first (zsvc_irb_devices_schedule()) */
static uint32_t zsvc_irb_devices_waits;
static uint zsvc_ra_count;   /* bridge domains with router-advertisement */
static uint zsvc_vrrp_count; /* anycast sets with redundancy-mode vrrp */

/* anycast sets with redundancy-mode external-vrrp */
static uint zsvc_external_count;

DEFINE_MTYPE_STATIC(ZEBRA, ZSVC_VRRP_INST, "frr-services VRRP instance");
DEFINE_MTYPE_STATIC(ZEBRA, ZSVC_DELIVERY, "frr-services local delivery of a MAC");
DEFINE_MTYPE_STATIC(ZEBRA, ZSVC_REAL, "frr-services retired delivery of a MAC");
DEFINE_MTYPE_STATIC(ZEBRA, ZSVC_VNI_MAC, "frr-services deliveries of a MAC in a VNI");
DEFINE_MTYPE_STATIC(ZEBRA, ZSVC_KOBJ, "frr-services kernel object");
DEFINE_MTYPE_STATIC(ZEBRA, ZSVC_DEV_WISH, "frr-services protodown of a device");

/* the VRRP instances of the vrrp sets, see zsvc_vrrp_bindings() */
static int zsvc_vrrp_inst_cmp(const struct zsvc_vrrp_inst *a, const struct zsvc_vrrp_inst *b)
{
	return strcmp(a->key.vpls, b->key.vpls) ?: strcmp(a->key.tenant, b->key.tenant)
						?: strcmp(a->key.set, b->key.set)
						?: numcmp(a->key.family, b->key.family);
}

DECLARE_RBTREE_UNIQ(zsvc_vrrp_insts, struct zsvc_vrrp_inst, item, zsvc_vrrp_inst_cmp);

static struct zsvc_vrrp_insts_head zsvc_vrrp_insts = INIT_RBTREE_UNIQ(zsvc_vrrp_insts);
static void zsvc_vrrp_inst_free(struct zsvc_vrrp_inst *inst);
/* in the order they were made, see struct zsvc_delivery */
static struct zsvc_deliveries_head zsvc_deliveries = INIT_DLIST(zsvc_deliveries);
static size_t zsvc_delivery_count(void);
/* the kernel objects zebra writes for them, see struct zsvc_kobj */
static uint zsvc_kobj_count(void);

/* Whether the pass over the IRB devices has anything to look at. */
static bool zsvc_irb_devices_used(void)
{
	return zsvc_ra_count || zsvc_vrrp_count || zsvc_external_count ||
	       zsvc_vrrp_insts_count(&zsvc_vrrp_insts) || zsvc_delivery_count() ||
	       zsvc_kobj_count();
}

static void zsvc_irb_clear(struct zsvc_vpls *vpls)
{
	struct zsvc_anycast *set;

	darr_foreach_p (vpls->anycasts, set) {
		darr_free(set->addr4);
		darr_free(set->addr6);
		zsvc_peers_free(&set->peers);
	}
	darr_free(vpls->anycasts);
	zsvc_vrrp_count -= vpls->vrrp_sets;
	vpls->vrrp_sets = 0;
	zsvc_external_count -= vpls->external_sets;
	vpls->external_sets = 0;
	darr_free(vpls->unique.addr4);
	darr_free(vpls->unique.addr6);
	zsvc_peers_free(&vpls->unique.conflicts);
	memset(&vpls->unique, 0, sizeof(vpls->unique));
	vpls->has_irb = false;
	vpls->svi_anycast = -1;
	vpls->learning = ZSVC_UNSET;
	vpls->router_flag = ZSVC_UNSET;
}

static void zsvc_vpls_clear(struct zsvc_vpls *vpls)
{
	struct zsvc_vpls_domain *dom;

	darr_foreach_p (vpls->domains, dom) {
		if (dom->vni)
			zsvc_vni_unref(dom->vni, vpls);
		darr_free(dom->sets);
	}
	darr_free(vpls->domains);
	zsvc_irb_clear(vpls);
	vpls->ra_default_router = false;
}

/*
 * The EVPNs of the bridge domain's VNIs reconcile soon, and the router
 * advertisements are looked at again, whether EVPN runs or not.
 */
static void zsvc_vpls_schedule(const struct zsvc_vpls *vpls)
{
	const struct zsvc_vpls_domain *dom;

	darr_foreach_p (vpls->domains, dom)
		if (dom->vni)
			zebra_evpn_adv_schedule_vni(dom->vni, true);
	if (zsvc_irb_devices_used()) {
		zsvc_irb_devices_commit = true;
		zsvc_irb_devices_schedule_run();
	}
}

static void zsvc_ra_unload(struct zsvc_vpls *vpls);

static void zsvc_vpls_free(struct zsvc_vpls *vpls)
{
	zsvc_vpls_schedule(vpls);
	zsvc_vplss_del(&zsvc_vplss, vpls);
	zsvc_vpls_bind(vpls, &(struct zsvc_binding){ .state = ZSVC_SVI_NO_VXLAN });
	zsvc_ra_unload(vpls);
	zsvc_vpls_clear(vpls);
	XFREE(MTYPE_ZSVC_VPLS, vpls);
}


static int zsvc_vrrp_client_close(struct zserv *client);
static int zsvc_bgp_client_change(struct zserv *client);
static int zsvc_tc_filter_event(const struct zebra_tc_filter_event *ev);
static int zsvc_tc_ingress_deleted(ifindex_t ifindex);
static int zsvc_tc_result(const struct zebra_tc_result *r);
static int zsvc_tc_reads_done(void);
static int zsvc_transaction_applied(const struct nb_transaction_applied_args *args);
static void zsvc_delivery_terminate(void);

void zebra_services_init(void)
{
	hook_register(zebra_tc_filter_event, zsvc_tc_filter_event);
	hook_register(zebra_tc_ingress_deleted, zsvc_tc_ingress_deleted);
	hook_register(zebra_tc_result, zsvc_tc_result);
	hook_register(zebra_tc_reads_done, zsvc_tc_reads_done);
	hook_register(zebra_tc_read_ended, zsvc_tc_reads_done);
	hook_register(zserv_client_close, zsvc_vrrp_client_close);
	hook_register(zserv_client_hello, zsvc_bgp_client_change);
	hook_register(zserv_client_close, zsvc_bgp_client_change);
	hook_register(nb_transaction_applied, zsvc_transaction_applied);
}

void zebra_services_terminate(void)
{
	struct zsvc_vrrp_inst *inst;
	struct zsvc_vpls *vpls;
	struct zsvc_vrf *vrf;
	struct zsvc_domain *dom;

	while ((vpls = zsvc_vplss_first(&zsvc_vplss)))
		zsvc_vpls_free(vpls);
	while ((vrf = zsvc_vrfs_pop(&zsvc_vrfs)))
		XFREE(MTYPE_ZSVC_VRF, vrf);
	while ((dom = zsvc_domains_pop(&zsvc_domains)))
		XFREE(MTYPE_ZSVC_DOMAIN, dom);
	zevpn_undeclared_terminate();
	zevpn_domain_terminate();
	zebra_evpn_es_conf_terminate();
	while ((inst = zsvc_vrrp_insts_first(&zsvc_vrrp_insts)))
		zsvc_vrrp_inst_free(inst);
	zsvc_delivery_terminate();
	hook_unregister(zebra_tc_filter_event, zsvc_tc_filter_event);
	hook_unregister(zebra_tc_ingress_deleted, zsvc_tc_ingress_deleted);
	hook_unregister(zebra_tc_result, zsvc_tc_result);
	hook_unregister(zserv_client_close, zsvc_vrrp_client_close);
	hook_unregister(zserv_client_hello, zsvc_bgp_client_change);
	hook_unregister(zserv_client_close, zsvc_bgp_client_change);
	hook_unregister(nb_transaction_applied, zsvc_transaction_applied);
	event_cancel(&zsvc_irb_devices_ev);
	darr_free(zsvc_vni_devs);
	darr_free(zsvc_vlan_svis);
	darr_free(zsvc_vlan_svis_down);
	darr_free(zsvc_macvlans);
}

static enum zsvc_tri zsvc_get_tri(const struct lyd_node *dnode, const char *xpath)
{
	if (!yang_dnode_exists(dnode, xpath))
		return ZSVC_UNSET;
	return strmatch(yang_dnode_get_string(dnode, "%s", xpath), "enable") ? ZSVC_ENABLE
									     : ZSVC_DISABLE;
}

/* The value of a leaf of zsvc_setting_info at dnode, 0 if unset. */
static uint8_t zsvc_get_value(const struct lyd_node *dnode, const struct zsvc_setting_info *info,
			      const char *xpath)
{
	const char *value;

	if (!dnode || !yang_dnode_exists(dnode, xpath))
		return 0;
	value = yang_dnode_get_string(dnode, "%s", xpath);
	for (uint i = 0; i < array_size(info->values) && info->values[i]; i++)
		if (strmatch(value, info->values[i]))
			return i + 1;
	return 0;
}

/* The settings of the evpn container evpn, all unset without it. */
static void zsvc_settings_load(struct zsvc_settings *settings, const struct lyd_node *evpn)
{
	for (uint s = 0; s < ZSVC_SET_COUNT; s++)
		settings->v[s] = zsvc_get_value(evpn, &zsvc_setting_info[s],
						zsvc_setting_info[s].xpath);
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
	} else if (zif->zif_type == ZEBRA_IF_VLAN && zif->link) {
		if (if_is_operative(ifp))
			v = darr_append(zsvc_vlan_svis);
		else
			v = darr_append(zsvc_vlan_svis_down);
		v->br_ifindex = zif->link->ifindex;
		v->vid = zif->l2info.vl.vid;
		v->ifindex = ifp->ifindex;
	} else if (zif->zif_type == ZEBRA_IF_MACVLAN && zif->link && ifp->hw_addr_len == ETH_ALEN) {
		struct zsvc_macvlan *m = darr_append(zsvc_macvlans);

		m->link_ifindex = zif->link->ifindex;
		memcpy(m->mac.octet, ifp->hw_addr, ETH_ALEN);
		m->ifindex = ifp->ifindex;
	}
	return ZNS_WALK_CONTINUE;
}

static int zsvc_macvlan_cmp(const void *a, const void *b)
{
	const struct zsvc_macvlan *x = a, *y = b;

	if (x->link_ifindex != y->link_ifindex)
		return numcmp(x->link_ifindex, y->link_ifindex);
	return memcmp(&x->mac, &y->mac, sizeof(x->mac));
}

/* The macvlans of an SVI in the snapshot: from NULL on, NULL after the last. */
static const struct zsvc_macvlan *zsvc_macvlan_next(ifindex_t svi, const struct zsvc_macvlan *m)
{
	uint from = m ? m - zsvc_macvlans + 1 : 0, to = m ? from : darr_len(zsvc_macvlans);

	while (from < to) {
		uint mid = from + (to - from) / 2;

		if (zsvc_macvlans[mid].link_ifindex < svi)
			from = mid + 1;
		else
			to = mid;
	}
	m = from < darr_len(zsvc_macvlans) ? &zsvc_macvlans[from] : NULL;
	return m && m->link_ifindex == svi ? m : NULL;
}

/*
 * Take the device snapshot: every VNI with the VXLAN device carrying it,
 * every operative VLAN SVI by bridge and VLAN, and every macvlan by the
 * device it is stacked on and its MAC, in one interface walk.
 * Binding a bridge domain then only does indexed lookups. Taken once per
 * operational read (and per reconciliation run). cause says which, for the
 * debug log: what a commit costs is told apart from what device events and
 * reads cost.
 */
static void zsvc_snapshot_refresh(const char *cause)
{
	darr_reset(zsvc_vni_devs);
	darr_reset(zsvc_vlan_svis);
	darr_reset(zsvc_vlan_svis_down);
	darr_reset(zsvc_macvlans);
	zebra_ns_ifp_walk_all(zsvc_snapshot_ns, NULL);
	if (darr_len(zsvc_macvlans) > 1)
		qsort(zsvc_macvlans, darr_len(zsvc_macvlans), sizeof(*zsvc_macvlans),
		      zsvc_macvlan_cmp);
	if (darr_len(zsvc_vni_devs) > 1)
		qsort(zsvc_vni_devs, darr_len(zsvc_vni_devs), sizeof(*zsvc_vni_devs),
		      zsvc_vni_dev_cmp);
	if (darr_len(zsvc_vlan_svis) > 1)
		qsort(zsvc_vlan_svis, darr_len(zsvc_vlan_svis), sizeof(*zsvc_vlan_svis),
		      zsvc_vlan_svi_cmp);
	if (darr_len(zsvc_vlan_svis_down) > 1)
		qsort(zsvc_vlan_svis_down, darr_len(zsvc_vlan_svis_down),
		      sizeof(*zsvc_vlan_svis_down), zsvc_vlan_svi_cmp);
	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("frr-services: device snapshot for %s, %u VNIs on VXLAN devices, %u VLAN SVIs",
			   cause, darr_len(zsvc_vni_devs), darr_len(zsvc_vlan_svis));
}

/*
 * The VXLAN devices carrying vni, as zebra_vxlan_vni_carriers() counts them
 * (every VXLAN device with vni in its VNIs), from the snapshot: the first
 * one, and how many there are.
 */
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
 * The interface a VLAN on a bridge names in the VRF vrf while
 * zsvc_snapshot_svi() finds none because it is not operative: the bridge
 * itself, or the one VLAN interface with that VLAN in that VRF that is
 * down. NULL if there is none or more than one: then nothing says which
 * it would be until one of them is up.
 */
static struct interface *zsvc_snapshot_svi_down(struct interface *br_if, vlanid_t vid,
						const char *vrf)
{
	const struct zsvc_vlan_svi key = { .br_ifindex = br_if->ifindex, .vid = vid };
	const struct zsvc_vlan_svi *v, *end = zsvc_vlan_svis_down + darr_len(zsvc_vlan_svis_down);
	struct interface *ifp, *found = NULL;
	struct zebra_if *zbr = br_if->info;

	if (!zbr || !IS_ZEBRA_IF_BRIDGE_VLAN_AWARE(zbr))
		return strmatch(br_if->vrf->name, vrf) ? br_if : NULL;
	v = darr_len(zsvc_vlan_svis_down)
		    ? bsearch(&key, zsvc_vlan_svis_down, darr_len(zsvc_vlan_svis_down),
			      sizeof(key), zsvc_vlan_svi_cmp)
		    : NULL;
	while (v && v > zsvc_vlan_svis_down && !zsvc_vlan_svi_cmp(v - 1, &key))
		v--;
	for (; v && v < end && !zsvc_vlan_svi_cmp(v, &key); v++) {
		ifp = zsvc_if_lookup(v->ifindex);
		if (!ifp || !strmatch(ifp->vrf->name, vrf))
			continue;
		if (found)
			return NULL;
		found = ifp;
	}
	return found;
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
static void zsvc_binding_find(const struct zsvc_vpls *vpls, struct zsvc_binding *b)
{
	const char *vrf_name = zsvc_vpls_vrf(vpls);
	const struct zsvc_vni_dev *dev;
	struct zebra_vxlan_vni *vni;
	struct interface *vxlan, *svi, *named = NULL;
	struct zebra_if *zif;
	unsigned int count;
	vni_t id;

	memset(b, 0, sizeof(*b));

	/* one domain, so a bridge domain is in one or none */
	if (!darr_len(vpls->domains)) {
		b->state = ZSVC_SVI_NO_VXLAN;
		return;
	}
	id = vpls->domains[0].vni;
	if (zsvc_vni_users(id) > 1) {
		b->state = ZSVC_SVI_AMBIGUOUS;
		return;
	}

	/* the device of the VNI as EVPN binds it (zebra_vxlan_vni_device()) */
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
	/*
	 * Whose link it is does not depend on whether it can send. This is
	 * asked after the SVI lookup and never changes its answer.
	 */
	named = svi;
	if (!named && zif->brslave_info.br_if && vrf_name)
		named = zsvc_snapshot_svi_down(zif->brslave_info.br_if, vni->access_vlan, vrf_name);
	if (named && vrf_name && strmatch(named->vrf->name, vrf_name))
		b->link_ifindex = named->ifindex;
	if (!svi) {
		b->state = ZSVC_SVI_NO_SVI;
		return;
	}
	/* a tenant that is not configured binds no SVI (fail closed) */
	if (!vrf_name || !strmatch(svi->vrf->name, vrf_name)) {
		b->state = ZSVC_SVI_VRF_MISMATCH;
		return;
	}
	b->state = ZSVC_SVI_RESOLVED;
	b->svi_ifindex = svi->ifindex;
	b->br_ifindex = zif->brslave_info.br_if->ifindex;
	b->vid = zebra_vxlan_if_fdb_vid(zif, vni);
}

static void zsvc_vpls_resolve(struct zsvc_vpls *vpls)
{
	struct zsvc_binding b;

	zsvc_binding_find(vpls, &b);
	zsvc_vpls_bind(vpls, &b);
}

/* the pass that runs has resolved each bridge domain, also those it leaves out */
static bool zsvc_vplss_resolved;

static void zsvc_vplss_resolve_all(void)
{
	struct zsvc_vpls *vpls;

	if (zsvc_vplss_resolved)
		return;
	zsvc_vplss_resolved = true;
	frr_each (zsvc_vplss, &zsvc_vplss, vpls)
		zsvc_vpls_resolve(vpls);
}

/* The bound SVI, looked up now. NULL when not bound or gone. */
static struct interface *zsvc_vpls_svi(const struct zsvc_vpls *vpls)
{
	if (vpls->binding.state != ZSVC_SVI_RESOLVED)
		return NULL;
	return zsvc_if_lookup(vpls->binding.svi_ifindex);
}


/* ------------------------------------------------------------------ */
/* advertisement: what the IRB sets want, confirmed by the kernel      */
/* ------------------------------------------------------------------ */

/*
 * Why a set advertises nothing, or not everything. The first group is
 * operation: the set waits for something that comes and goes. The second
 * is a disagreement between configuration and kernel, which zebra reports
 * once it lasted ZSVC_WARN_HOLD_SECS seconds: a commit usually lands before the
 * devices exist, so reporting at once would fire on every provisioning run.
 */
enum zsvc_adv_state {
	ZSVC_ADV_ADVERTISED,
	ZSVC_ADV_DISABLED,	  /* advertise/routes none, mac-ip advertise disable */
	ZSVC_ADV_EVPN_NOT_READY,  /* EVPN off in BGP, or the VNI not announced to it */
	ZSVC_ADV_NOT_BOUND,	  /* no SVI binding, see irb/svi-state */
	ZSVC_ADV_DOMAIN_DOWN,	  /* the domain's transport is shut down */
	ZSVC_ADV_DEVICE_DOWN,	  /* the device is down or protodown */
	ZSVC_ADV_STANDBY,	  /* external-vrrp, the device lacks the addresses */
	ZSVC_ADV_NO_DEVICE,	  /* no device with the set's MAC */
	ZSVC_ADV_WRONG_VRF,	  /* the device is in another VRF than the SVI */
	ZSVC_ADV_ADMIN_DOWN,	  /* vrrp: the operator took a device of the set down */
	ZSVC_ADV_NO_MAC,	  /* unique mac auto, but the SVI carries an anycast set */
	ZSVC_ADV_ADDRESS_MISSING, /* a configured address is not on the device */
};

static const char *const zsvc_adv_state_names[] = {
	[ZSVC_ADV_ADVERTISED] = "advertised",
	[ZSVC_ADV_DISABLED] = "disabled",
	[ZSVC_ADV_EVPN_NOT_READY] = "evpn-not-ready",
	[ZSVC_ADV_NOT_BOUND] = "not-bound",
	[ZSVC_ADV_DOMAIN_DOWN] = "domain-down",
	[ZSVC_ADV_DEVICE_DOWN] = "device-down",
	[ZSVC_ADV_STANDBY] = "standby",
	[ZSVC_ADV_NO_DEVICE] = "no-device",
	[ZSVC_ADV_WRONG_VRF] = "wrong-vrf",
	[ZSVC_ADV_ADMIN_DOWN] = "admin-down",
	[ZSVC_ADV_NO_MAC] = "no-mac",
	[ZSVC_ADV_ADDRESS_MISSING] = "address-missing",
};

/*
 * The earliest time a waiting disagreement is reported, 0 if none waits.
 * A pass over some VNIs only lowers it: the others still wait. The timer
 * clears it and evaluates every VNI, which sets it again.
 */
static time_t zsvc_warn_next;

static bool zsvc_adv_state_is_mismatch(enum zsvc_adv_state state)
{
	return state >= ZSVC_ADV_NO_DEVICE;
}

/* The device carrying mac for an IRB: the SVI itself, or a macvlan on it. */
static struct interface *zsvc_set_device(struct interface *svi, bool on_svi,
					 const struct ethaddr *mac)
{
	struct zsvc_macvlan key, *m;

	if (on_svi) {
		if (svi->hw_addr_len != ETH_ALEN || memcmp(svi->hw_addr, mac->octet, ETH_ALEN))
			return NULL;
		return svi;
	}
	key = (struct zsvc_macvlan){ .link_ifindex = svi->ifindex, .mac = *mac };
	m = darr_len(zsvc_macvlans) ? bsearch(&key, zsvc_macvlans, darr_len(zsvc_macvlans),
					      sizeof(key), zsvc_macvlan_cmp)
				    : NULL;
	return m ? zsvc_if_lookup(m->ifindex) : NULL;
}

static bool zsvc_if_up(struct interface *ifp)
{
	const struct zebra_if *zif = ifp->info;

	/*
	 * Protodown counts as down whatever the carrier: zebra forces the
	 * interface-down path on it, and FRR's vrrpd signals VRRP Backup so.
	 */
	return if_is_operative(ifp) && zif && !ZEBRA_IF_IS_PROTODOWN(zif);
}

/*
 * Whether the kernel uses an address with the flags seen: not tentative,
 * no failed duplicate address detection (another node may own it). An
 * address zebra owns, one of a vrrp set's on its device (owned), must
 * also keep being used: IPv6 added without detection, which the kernel
 * repeats at every link up otherwise, so a takeover would wait for it and
 * could fail it. The advertisement and the delivery go by this one rule.
 */
static bool zsvc_addr_usable(const struct prefix *p, uint32_t flags, bool owned)
{
	if (CHECK_FLAG(flags, ZEBRA_IFA_TENTATIVE | ZEBRA_IFA_DADFAILED))
		return false;
	return !owned || p->family != AF_INET6 || CHECK_FLAG(flags, ZEBRA_IFA_NODAD);
}

static bool zsvc_addr_unsettled(const struct interface *ifp, const struct prefix *p);

/*
 * Whether ifp carries the address, usable (zsvc_addr_usable(), owned: a
 * vrrp set's); plen 0 matches any prefix length. For another set one that
 * zebra put there for a vrrp set counts once that is settled.
 */
static bool zsvc_if_has_addr(struct interface *ifp, int family, const void *addr, uint8_t plen,
			     bool owned)
{
	struct connected *c;

	frr_each (if_connected, ifp->connected, c) {
		const struct prefix *p = c->address;

		if (!CHECK_FLAG(c->conf, ZEBRA_IFC_REAL) || p->family != family)
			continue;
		if (!zsvc_addr_usable(p, c->flags, owned))
			continue;
		if (plen && p->prefixlen != plen)
			continue;
		if (family == AF_INET ? !IPV4_ADDR_SAME(&p->u.prefix4, addr)
				      : !IPV6_ADDR_SAME(&p->u.prefix6, addr))
			continue;
		if (owned || !zsvc_addr_unsettled(ifp, p))
			return true;
	}
	return false;
}

/* One family's part of a set: its MAC, where it lives, its addresses. */
struct zsvc_adv_part {
	struct ethaddr mac;
	bool on_svi;
	bool unique;
	enum zsvc_redundancy redundancy; /* of an anycast set, ZSVC_ALL_ACTIVE for the unique one */
	const struct zsvc_anycast *set;	 /* the anycast set, NULL for the unique one */
	enum zsvc_routes routes;
	int family;
	/* addresses: n4/n6 of a4/a6 (plen 0 = any), and the link-local */
	const struct prefix_ipv4 *u4;
	const struct prefix_ipv6 *u6;
	const struct in_addr *a4;
	const struct in6_addr *a6;
	uint n;
	const struct in6_addr *ll;
	bool ll_auto; /* also the device's own link-locals, with n > 0 */
	/* the routes carry the ARP/ND community, and O on IPv6 */
	bool nd_send;
	bool override;
};

static void zsvc_part_addr(const struct zsvc_adv_part *part, uint i, struct ipaddr *ip,
			   uint8_t *plen)
{
	memset(ip, 0, sizeof(*ip));
	*plen = 0;
	if (part->family == AF_INET) {
		ip->ipa_type = IPADDR_V4;
		if (part->unique) {
			ip->ipaddr_v4 = part->u4[i].prefix;
			*plen = part->u4[i].prefixlen;
		} else {
			ip->ipaddr_v4 = part->a4[i];
		}
		return;
	}
	ip->ipa_type = IPADDR_V6;
	if (i == part->n) {
		ip->ipaddr_v6 = *part->ll;
		return;
	}
	if (part->unique) {
		ip->ipaddr_v6 = part->u6[i].prefix;
		*plen = part->u6[i].prefixlen;
	} else {
		ip->ipaddr_v6 = part->a6[i];
	}
}

/* ------------------------------------------------------------------ */
/* vrrpd: the binding and the state of each VRRP instance              */
/* ------------------------------------------------------------------ */

/*
 * The VRRP instances of the vrrp sets (zebra_vrrp_inst.h), by their key:
 * kept apart from the sets, which a commit replaces.
 */

/* the vrrpd that asked for the bindings (ZEBRA_SVC_VRRP_SUBSCRIBE) */
static struct zserv *zsvc_vrrp_client;
/* the generation of the last binding sent, see struct zapi_svc_vrrp_binding */
static uint32_t zsvc_vrrp_generation;

static void zsvc_vrrp_key(struct zapi_svc_vrrp_key *key, const struct zsvc_anycast *set, int family)
{
	memset(key, 0, sizeof(*key));
	strlcpy(key->vpls, set->vpls->name, sizeof(key->vpls));
	strlcpy(key->tenant, zsvc_vpls_tenant(set->vpls), sizeof(key->tenant));
	strlcpy(key->set, set->name, sizeof(key->set));
	key->family = family;
}

static struct zsvc_vrrp_inst *zsvc_vrrp_inst_find(const struct zapi_svc_vrrp_key *key)
{
	const struct zsvc_vrrp_inst ref = { .key = *key };

	return zsvc_vrrp_insts_find(&zsvc_vrrp_insts, &ref);
}

static struct zsvc_vrrp_inst *zsvc_vrrp_inst_get(const struct zapi_svc_vrrp_key *key)
{
	struct zsvc_vrrp_inst *inst = zsvc_vrrp_inst_find(key);

	if (inst)
		return inst;
	inst = XCALLOC(MTYPE_ZSVC_VRRP_INST, sizeof(*inst));
	inst->key = *key;
	inst->bind.key = *key;
	zsvc_vrrp_insts_add(&zsvc_vrrp_insts, inst);
	return inst;
}

static void zsvc_vrrp_inst_free(struct zsvc_vrrp_inst *inst)
{
	zsvc_vrrp_insts_del(&zsvc_vrrp_insts, inst);
	XFREE(MTYPE_ZSVC_VRRP_INST, inst);
}

static void zsvc_vrrp_send(struct zsvc_vrrp_inst *inst)
{
	struct stream *s;

	if (!zsvc_vrrp_client)
		return;
	s = stream_new(ZEBRA_MAX_PACKET_SIZ);
	zapi_svc_vrrp_binding_encode(s, &inst->bind);
	zserv_send_message(zsvc_vrrp_client, s);
	inst->sent = true;
}

/* A macvlan in a mode that keeps the frames for its MAC from the SVI. */
static bool zsvc_macvlan_isolated(const struct interface *dev)
{
	const struct zebra_if *zif = dev->info;

	if (!zif || zif->zif_type != ZEBRA_IF_MACVLAN)
		return false;
	return zif->l2info.mvl.mode == ZEBRA_MACVLAN_MODE_PRIVATE ||
	       zif->l2info.mvl.mode == ZEBRA_MACVLAN_MODE_SOURCE;
}

/*
 * Whether the sets of a bridge domain can serve at all: its domain is up,
 * it has an SVI and EVPN is ready for its VNI. dom is the bridge domain's
 * domain entry.
 */
static enum zsvc_adv_state zsvc_vpls_gate(const struct zsvc_vpls *vpls,
					  const struct zsvc_vpls_domain *dom)
{
	const struct zsvc_domain *domain = zsvc_domain_find(dom->name);

	if (!domain || !domain->enabled)
		return ZSVC_ADV_DOMAIN_DOWN;
	if (!zsvc_vpls_svi(vpls))
		return ZSVC_ADV_NOT_BOUND;
	if (!zebra_evpn_adv_vni_ready(dom->vni))
		return ZSVC_ADV_EVPN_NOT_READY;
	return ZSVC_ADV_ADVERTISED;
}

/* A VRRP instance of a vrrp set and the MACs of the devices it holds. */
struct zsvc_vrrp_devs {
	int family; /* of the instance */
	uint n;
	const struct ethaddr *macs[2]; /* the device it advertises from first */
	bool ipv4_too; /* an IPv6 instance that elects for the IPv4 addresses: the last one's */
};

/*
 * The VRRP instances of a vrrp set and their devices: the IPv4 instance
 * holds the IPv4 macvlan, the IPv6 instance the IPv6 macvlan and, with
 * vrrp/ipv4/advertisement-family ipv6, the IPv4 macvlan as well, or only
 * one macvlan when both families have the same MAC. Then the
 * IPv6 macvlan exists also for a set without IPv6 addresses, as the
 * carrier of the advertisements: such a set has no IPv6 part, so that
 * device has no routes, no router advertisement and no delivery. The
 * binding, the protodown of the devices and the MACs zebra holds all go
 * by this list. Returns the number of instances in insts.
 */
static uint zsvc_vrrp_instances(const struct zsvc_anycast *set, struct zsvc_vrrp_devs insts[2])
{
	uint n = 0;

	if (set->has4 && !set->vrrp_ipv4_over_ipv6)
		insts[n++] = (struct zsvc_vrrp_devs){
			.family = AF_INET,
			.n = 1,
			.macs = { &set->mac4 },
		};
	if (set->has6 || set->vrrp_ipv4_over_ipv6) {
		struct zsvc_vrrp_devs *d = &insts[n++];

		*d = (struct zsvc_vrrp_devs){
			.family = AF_INET6,
			.n = 1,
			.macs = { &set->mac6 },
		};
		d->ipv4_too = set->vrrp_ipv4_over_ipv6 && set->has4;
		if (d->ipv4_too && memcmp(&set->mac4, &set->mac6, ETH_ALEN))
			d->macs[d->n++] = &set->mac4;
	}
	return n;
}

/*
 * The binding of a VRRP instance of a set: the SVI and the devices of the
 * instance (zsvc_vrrp_instances()), the one it advertises from and, for an
 * IPv6 instance that elects for the IPv4 addresses, the IPv4 device, which
 * is the same one when both families have one MAC. Each
 * device is stacked on the SVI, is in the SVI's VRF, is no macvlan in
 * mode private or source and is administratively up.
 */
static void zsvc_vrrp_bind(const struct zsvc_anycast *set, struct interface *svi,
			   const struct zsvc_vrrp_devs *inst, struct zapi_svc_vrrp_binding *b)
{
	ifindex_t devs[2] = {};

	const struct zsvc_vpls *vpls = set->vpls;
	const struct zsvc_vpls_domain *dom = darr_len(vpls->domains) ? &vpls->domains[0] : NULL;
	enum zsvc_adv_state gate;

	b->bound = false;
	b->parent = b->device = b->device4 = 0;
	b->vrid = 0;
	memset(&b->mac, 0, sizeof(b->mac));
	memset(&b->mac4, 0, sizeof(b->mac4));
	b->reason[0] = '\0';
	/*
	 * A set that cannot serve has no instance: a master would keep the
	 * role from a node that can.
	 */
	if (!dom) {
		strlcpy(b->reason, "the bridge domain is in no domain", sizeof(b->reason));
		return;
	}
	gate = zsvc_vpls_gate(vpls, dom);
	switch (gate) {
	case ZSVC_ADV_ADVERTISED:
		/* EVPN runs without bgpd, nothing is advertised */
		if (!zserv_find_client(ZEBRA_ROUTE_BGP, 0)) {
			strlcpy(b->reason, "bgpd is not connected", sizeof(b->reason));
			return;
		}
		break;
	case ZSVC_ADV_DOMAIN_DOWN:
		snprintfrr(b->reason, sizeof(b->reason), "domain %s is down", dom->name);
		return;
	case ZSVC_ADV_NOT_BOUND:
		snprintfrr(b->reason, sizeof(b->reason), "the bridge domain has no SVI (%s)",
			   zsvc_svi_state_names[vpls->binding.state]);
		return;
	case ZSVC_ADV_EVPN_NOT_READY:
		strlcpy(b->reason, "EVPN is not ready", sizeof(b->reason));
		return;
	case ZSVC_ADV_DISABLED:
	case ZSVC_ADV_DEVICE_DOWN:
	case ZSVC_ADV_STANDBY:
	case ZSVC_ADV_NO_DEVICE:
	case ZSVC_ADV_WRONG_VRF:
	case ZSVC_ADV_ADMIN_DOWN:
	case ZSVC_ADV_NO_MAC:
	case ZSVC_ADV_ADDRESS_MISSING:
		/* states of a set's parts, the gate of a bridge domain gives none */
		strlcpy(b->reason, zsvc_adv_state_names[gate], sizeof(b->reason));
		return;
	}
	for (uint i = 0; i < inst->n; i++) {
		struct interface *dev = zsvc_set_device(svi, false, inst->macs[i]);

		if (!dev) {
			snprintfrr(b->reason, sizeof(b->reason),
				   "no device with MAC %pEA is stacked on %s", inst->macs[i],
				   svi->name);
			return;
		}
		if (dev->vrf != svi->vrf) {
			snprintfrr(b->reason, sizeof(b->reason), "%s is in VRF %s, %s in %s",
				   dev->name, dev->vrf->name, svi->name, svi->vrf->name);
			return;
		}
		/*
		 * vrrpd listens on the SVI: a macvlan in mode private or source
		 * takes the master's advertisements for itself. zebra changes no
		 * setting of the operator's device.
		 */
		if (zsvc_macvlan_isolated(dev)) {
			snprintfrr(b->reason, sizeof(b->reason),
				   "%s is a macvlan in mode %s, %s cannot receive the master's advertisements",
				   dev->name,
				   zebra_macvlan_mode_str(
					   ((struct zebra_if *)dev->info)->l2info.mvl.mode),
				   svi->name);
			return;
		}
		/*
		 * The operator took the device down: an instance on it could
		 * become master and send nothing. zebra sees IFF_UP also while
		 * the device is protodown, vrrpd sees only that it is down.
		 */
		if (!if_is_up(dev)) {
			snprintfrr(b->reason, sizeof(b->reason), "%s is administratively down",
				   dev->name);
			return;
		}
		devs[i] = dev->ifindex;
	}
	b->bound = true;
	b->parent = svi->ifindex;
	b->device = devs[0];
	b->vrid = set->vrrp_vrid;
	b->mac = *inst->macs[0];
	if (inst->ipv4_too) {
		b->device4 = devs[inst->n - 1];
		b->mac4 = *inst->macs[inst->n - 1];
	}
}

static void zsvc_vrrp_held(const struct zsvc_vpls *vpls, const struct zsvc_vrrp_devs *inst,
			   struct zapi_svc_vrrp_binding *b);

/*
 * The bindings of a bridge domain's vrrp sets, after the pass drove their
 * devices: each instance whose binding or whose held devices changed is
 * sent to vrrpd. zebra holds a device before vrrpd learns that it does.
 */
static void zsvc_vrrp_bindings(struct zsvc_vpls *vpls)
{
	struct interface *svi = zsvc_vpls_svi(vpls);
	const struct zsvc_anycast *set;

	darr_foreach_p (vpls->anycasts, set) {
		struct zsvc_vrrp_devs insts[2];
		uint n;

		if (set->redundancy != ZSVC_VRRP)
			continue;
		n = zsvc_vrrp_instances(set, insts);
		for (uint i = 0; i < n; i++) {
			bool ipv6 = insts[i].family == AF_INET6;
			struct zapi_svc_vrrp_key key;
			struct zapi_svc_vrrp_binding b = {};
			struct zsvc_vrrp_inst *inst;

			zsvc_vrrp_key(&key, set, insts[i].family);
			inst = zsvc_vrrp_inst_get(&key);
			b.key = key;
			zsvc_vrrp_bind(set, svi, &insts[i], &b);
			zsvc_vrrp_held(vpls, &insts[i], &b);
			if (!zsvc_vrrp_inst_bind(inst, &b, &zsvc_vrrp_generation))
				continue;
			if (IS_ZEBRA_DEBUG_VXLAN)
				zlog_debug("frr-services: vpls %s vrf %s set %s: VRRP %s instance %s%s",
					   vpls->name, key.tenant, set->name,
					   ipv6 ? "IPv6" : "IPv4",
					   b.bound ? "bound" : "not bound: ", b.reason);
			zsvc_vrrp_send(inst);
		}
	}
}

/*
 * After a pass over every IRB: the instances no vrrp set has any longer
 * go, vrrpd learns that their binding is gone.
 */
static void zsvc_vrrp_sweep(void)
{
	struct zsvc_vrrp_inst *inst;

	frr_each_safe (zsvc_vrrp_insts, &zsvc_vrrp_insts, inst) {
		switch (zsvc_vrrp_inst_sweep(inst, &zsvc_vrrp_generation)) {
		case ZSVC_VRRP_KEEP:
			continue;
		case ZSVC_VRRP_UNBIND:
			zsvc_vrrp_send(inst);
			break;
		case ZSVC_VRRP_GO:
			break;
		}
		zsvc_vrrp_inst_free(inst);
	}
}

/*
 * ZEBRA_SVC_VRRP_SUBSCRIBE: vrrpd connected, every binding is sent again,
 * as a new generation: no state of an earlier client counts.
 */
void zsvc_vrrp_subscribe(struct zserv *client)
{
	struct zsvc_vrrp_inst *inst;
	struct zsvc_vpls *vpls;

	if (client->proto != ZEBRA_ROUTE_VRRP) {
		zlog_warn("frr-services: %s asks for the VRRP bindings, which are vrrpd's: ignored",
			  zebra_route_string(client->proto));
		return;
	}
	if (zsvc_vrrp_client && zsvc_vrrp_client != client)
		zlog_warn("frr-services: %s takes the VRRP bindings over from another client",
			  zebra_route_string(client->proto));
	zsvc_vrrp_client = client;
	frr_each (zsvc_vrrp_insts, &zsvc_vrrp_insts, inst) {
		inst->reported = false;
		inst->bind.generation = ++zsvc_vrrp_generation;
		zsvc_vrrp_send(inst);
	}
	frr_each (zsvc_vplss, &zsvc_vplss, vpls)
		if (vpls->vrrp_sets)
			zsvc_vpls_schedule(vpls);
}

/* vrrp/ipv4-state, vrrp/ipv6-state */
static const char *const zsvc_vrrp_state_names[] = {
	[ZSVC_VRRP_INITIALIZE] = "initialize",
	[ZSVC_VRRP_BACKUP] = "backup",
	[ZSVC_VRRP_MASTER] = "master",
};

/* The family of the VRRP instance that elects for a family of a set. */
static int zsvc_vrrp_inst_family(const struct zsvc_anycast *set, int family)
{
	return set->vrrp_ipv4_over_ipv6 ? AF_INET6 : family;
}

/* ZEBRA_SVC_VRRP_STATE: vrrpd reports the state of an instance. */
void zsvc_vrrp_state_report(struct zserv *client, const struct zapi_svc_vrrp_state *st)
{
	struct zsvc_vrrp_inst *inst;
	struct zsvc_vpls *vpls;

	if (client != zsvc_vrrp_client) {
		zlog_warn("frr-services: VRRP state of %s/%s/%s from %s, which did not subscribe, ignored",
			  st->key.vpls, st->key.tenant, st->key.set,
			  zebra_route_string(client->proto));
		return;
	}
	inst = zsvc_vrrp_inst_find(&st->key);
	if (!zsvc_vrrp_inst_report(inst, st)) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("frr-services: vpls %s vrf %s set %s: VRRP %s state of binding %u ignored, the binding is %u%s",
				   st->key.vpls, st->key.tenant, st->key.set,
				   st->key.family == AF_INET6 ? "IPv6" : "IPv4", st->generation,
				   inst ? inst->bind.generation : 0,
				   inst && inst->sent && !inst->bind.bound ? " and not bound" : "");
		return;
	}
	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("frr-services: vpls %s vrf %s set %s: VRRP %s instance %s%s%s",
			   st->key.vpls, st->key.tenant, st->key.set,
			   st->key.family == AF_INET6 ? "IPv6" : "IPv4",
			   zsvc_vrrp_state_names[st->state], st->reason[0] ? ": " : "", st->reason);
	vpls = zsvc_vpls_find(st->key.vpls);
	if (vpls)
		zsvc_vpls_schedule(vpls);
}

/* bgpd's EVPN session came or went: whether the vrrp sets can serve follows */
static int zsvc_bgp_client_change(struct zserv *client)
{
	if (client->proto == ZEBRA_ROUTE_BGP && !client->synchronous && !client->instance)
		zsvc_irb_devices_schedule();
	return 0;
}

/* vrrpd went: no instance has a state, every set stands by. */
static int zsvc_vrrp_client_close(struct zserv *client)
{
	struct zsvc_vrrp_inst *inst;
	struct zsvc_vpls *vpls;

	if (client != zsvc_vrrp_client)
		return 0;
	zsvc_vrrp_client = NULL;
	frr_each (zsvc_vrrp_insts, &zsvc_vrrp_insts, inst) {
		inst->reported = false;
		inst->sent = false;
	}
	frr_each (zsvc_vplss, &zsvc_vplss, vpls)
		if (vpls->vrrp_sets)
			zsvc_vpls_schedule(vpls);
	return 0;
}

/*
 * The state of the VRRP instance that elects for a vrrp set's family, with
 * why it is in initialize into why. With vrrp/ipv4/advertisement-family
 * ipv6 the IPv6 instance elects for both families. Only what a connected
 * vrrpd reported counts, and only of the binding the present configuration
 * and devices ask for: else the instance is in initialize and the set
 * serves on no node. EVPN's advertisements, the router advertisements and
 * the deliveries ask here, in whatever order they run after a commit.
 */
static enum zsvc_vrrp_state zsvc_vrrp_state(const struct zsvc_anycast *set, int family, char *why,
					    size_t whylen)
{
	const struct zapi_svc_vrrp_state *st;
	struct zapi_svc_vrrp_binding now = {};
	struct zsvc_vrrp_devs insts[2];
	uint n = zsvc_vrrp_instances(set, insts);
	int elects = zsvc_vrrp_inst_family(set, family);

	why[0] = '\0';
	if (!zsvc_vrrp_client) {
		snprintfrr(why, whylen, "vrrpd is not connected");
		return ZSVC_VRRP_INITIALIZE;
	}
	zsvc_vrrp_key(&now.key, set, elects);
	for (uint i = 0; i < n; i++)
		if (insts[i].family == elects)
			zsvc_vrrp_bind(set, zsvc_vpls_svi(set->vpls), &insts[i], &now);
	if (!now.bound) {
		snprintfrr(why, whylen, "%s", now.reason);
		return ZSVC_VRRP_INITIALIZE;
	}
	st = zsvc_vrrp_inst_state(zsvc_vrrp_inst_find(&now.key), &now);
	if (!st) {
		snprintfrr(why, whylen, "vrrpd reported no state");
		return ZSVC_VRRP_INITIALIZE;
	}
	switch (st->state) {
	case ZAPI_SVC_VRRP_MASTER:
		return ZSVC_VRRP_MASTER;
	case ZAPI_SVC_VRRP_BACKUP:
		return ZSVC_VRRP_BACKUP;
	case ZAPI_SVC_VRRP_INITIALIZE:
		break;
	}
	snprintfrr(why, whylen, "%s", st->reason[0] ? st->reason : "initialize");
	return ZSVC_VRRP_INITIALIZE;
}

/* Whether this node is the VRRP master of a vrrp set's family. */
static bool zsvc_vrrp_master(const struct zsvc_anycast *set, int family, char *why, size_t whylen)
{
	return zsvc_vrrp_state(set, family, why, whylen) == ZSVC_VRRP_MASTER;
}

/*
 * Whether this node serves one family's part of a set: a device has the
 * part's MAC, is in the SVI's VRF, for a vrrp set this node is the VRRP
 * master of the family, the device is up, and for an external-vrrp set it
 * has at least one of the family's addresses. ZSVC_ADV_ADVERTISED if so.
 * The device (also when it is down) and how many of the configured
 * addresses it has are handed back. The routes of a set and the router
 * advertisements of an IRB and the local delivery of a set's MAC go by this
 * one rule.
 */
static enum zsvc_adv_state zsvc_part_owned(struct interface *svi, const struct zsvc_adv_part *part,
					   struct interface **devp, uint *presentp, char *why,
					   size_t whylen)
{
	struct interface *dev = zsvc_set_device(svi, part->on_svi, &part->mac);
	uint total = part->n + (part->ll ? 1 : 0), present = 0;

	*devp = dev;
	*presentp = 0;
	if (!dev) {
		snprintfrr(why, whylen, "no device with MAC %pEA %s %s", &part->mac,
			   part->on_svi ? "is" : "is stacked on", svi->name);
		return ZSVC_ADV_NO_DEVICE;
	}
	/* the device owns the addresses: it routes them in its own VRF */
	if (dev->vrf != svi->vrf) {
		snprintfrr(why, whylen, "%s is in VRF %s, %s in %s", dev->name, dev->vrf->name,
			   svi->name, svi->vrf->name);
		return ZSVC_ADV_WRONG_VRF;
	}
	/*
	 * vrrp: a device the operator took down has no instance
	 * (zsvc_vrrp_bind()). Else a node that is not master stands by
	 * whatever state its device is in. Its device is protodown once zebra
	 * got to it (zsvc_vrrp_apply()), but a device that is up does not
	 * make a node serve, also not before that.
	 */
	if (part->redundancy == ZSVC_VRRP && !if_is_up(dev)) {
		snprintfrr(why, whylen, "%s is administratively down", dev->name);
		return ZSVC_ADV_ADMIN_DOWN;
	}
	if (part->redundancy == ZSVC_VRRP &&
	    !zsvc_vrrp_master(part->set, part->family, why, whylen))
		return ZSVC_ADV_STANDBY;
	if (!zsvc_if_up(dev))
		return ZSVC_ADV_DEVICE_DOWN;

	for (uint i = 0; i < total; i++) {
		struct ipaddr ip;
		uint8_t plen;

		zsvc_part_addr(part, i, &ip, &plen);
		if (zsvc_if_has_addr(dev, part->family, &ip.ip.addr, plen,
				     part->redundancy == ZSVC_VRRP))
			present++;
		else if (part->redundancy != ZSVC_EXTERNAL_VRRP)
			snprintfrr(why, whylen, "%pIA is not on %s, or tentative there", &ip,
				   dev->name);
	}
	*presentp = present;

	/*
	 * external-vrrp: a node holding none of the family's addresses is the
	 * backup. It exports nothing, also not the link-locals its device
	 * keeps, and it advertises no router.
	 */
	if (part->redundancy == ZSVC_EXTERNAL_VRRP && total && !present) {
		snprintfrr(why, whylen, "%s has none of the set's %s addresses", dev->name,
			   part->family == AF_INET6 ? "IPv6" : "IPv4");
		return ZSVC_ADV_STANDBY;
	}
	return ZSVC_ADV_ADVERTISED;
}

static enum zsvc_mac_delivery zsvc_delivery_lookup(const struct zsvc_vpls *vpls,
						   const struct ethaddr *mac);

/*
 * Whether a part of a set with a standby may advertise: only while the
 * delivery of its MAC is ready (zsvc_delivery_state()). A delivery the
 * pass has not made or bound yet is not. Else why says what it waits for.
 */
static bool zsvc_part_ready(const struct zsvc_vpls *vpls, const struct zsvc_adv_part *part,
			    char *why, size_t whylen)
{
	if (part->redundancy != ZSVC_VRRP && part->redundancy != ZSVC_EXTERNAL_VRRP)
		return true;
	switch (zsvc_delivery_lookup(vpls, &part->mac)) {
	case ZSVC_MAC_READY:
		return true;
	case ZSVC_MAC_NOT_DELIVERED:
	case ZSVC_MAC_PENDING:
		snprintfrr(why, whylen, "the local delivery of %pEA is not bound yet", &part->mac);
		break;
	case ZSVC_MAC_HELD:
		snprintfrr(why, whylen,
			   "the bridge's own entry for %pEA is not confirmed in, or the drop filter is in",
			   &part->mac);
		break;
	case ZSVC_MAC_ENTRY:
		snprintfrr(why, whylen,
			   "the bridge's own entry for %pEA is asked of the kernel, or the drop filter is not confirmed out yet",
			   &part->mac);
		break;
	}
	return false;
}

/*
 * Evaluate one family's part and hand its routes to cb (if not NULL). A
 * part with addresses advertises those its device has; a MAC-only part
 * advertises its MAC while the device has at least one of them (or has
 * none configured).
 */
static enum zsvc_adv_state zsvc_part_eval(const struct zsvc_vpls *vpls, struct interface *svi,
					  const struct zsvc_adv_part *part, zsvc_adv_cb cb,
					  void *arg, char *why, size_t whylen)
{
	uint total = part->n + (part->ll ? 1 : 0), present;
	enum zsvc_adv_state owned;
	struct zsvc_adv_entry e;
	struct interface *dev;

	owned = zsvc_part_owned(svi, part, &dev, &present, why, whylen);
	if (owned != ZSVC_ADV_ADVERTISED)
		return owned;
	/* a MAC delivered locally is advertised only while the node can route for it */
	if (!zsvc_part_ready(vpls, part, why, whylen))
		return ZSVC_ADV_STANDBY;

	memset(&e, 0, sizeof(e));
	e.ifindex = dev->ifindex;
	e.mac = part->mac;
	e.unique = part->unique;
	e.anycast = !part->unique;
	e.router = part->family == AF_INET6 && vpls->router_flag == ZSVC_ENABLE;
	/*
	 * A configured binding: I (RFC 9047 3.1). R and O only on IPv6, an
	 * IPv4 binding has neither (3.1 SHOULD).
	 */
	if (part->nd_send) {
		e.arp_nd = ZEBRA_MACIP_ARP_ND_SEND | ZEBRA_MACIP_ARP_ND_IMMUTABLE;
		if (e.router)
			SET_FLAG(e.arp_nd, ZEBRA_MACIP_ARP_ND_ROUTER);
		if (part->family == AF_INET6 && part->override)
			SET_FLAG(e.arp_nd, ZEBRA_MACIP_ARP_ND_OVERRIDE);
	}

	/* every address the device has is held, exported as routes says */
	e.export = part->routes == ZSVC_ROUTES_MAC_IP;
	for (uint i = 0; cb && i < total; i++) {
		uint8_t plen;

		zsvc_part_addr(part, i, &e.ip, &plen);
		if (zsvc_if_has_addr(dev, part->family, &e.ip.ip.addr, plen,
				     part->redundancy == ZSVC_VRRP))
			cb(&e, arg);
	}

	/*
	 * link-local auto: whatever link-locals the device has, never missing.
	 * The kernel derives them from the device's MAC (EUI-64), so an
	 * anycast set's auto link-local is the same on every node.
	 */
	if (part->ll_auto && part->n && cb) {
		struct connected *c;

		frr_each (if_connected, dev->connected, c) {
			const struct prefix *p = c->address;

			if (!CHECK_FLAG(c->conf, ZEBRA_IFC_REAL) || p->family != AF_INET6 ||
			    !IN6_IS_ADDR_LINKLOCAL(&p->u.prefix6) ||
			    !zsvc_addr_usable(p, c->flags, false))
				continue;
			e.ip.ipa_type = IPADDR_V6;
			e.ip.ipaddr_v6 = p->u.prefix6;
			cb(&e, arg);
		}
	}

	if (part->routes == ZSVC_ROUTES_MAC && (present || !total) && cb) {
		e.ip.ipa_type = IPADDR_NONE;
		e.mac_only = true;
		e.export = true;
		e.arp_nd = 0; /* the community goes with an IP (RFC 9047 3.1) */
		cb(&e, arg);
	}

	if (present == total || part->redundancy == ZSVC_EXTERNAL_VRRP)
		return ZSVC_ADV_ADVERTISED;
	return ZSVC_ADV_ADDRESS_MISSING;
}

/*
 * The MAC of the unique set and where it lives, into part. False with the
 * state if no MAC is known for it.
 */
static bool zsvc_unique_part(const struct zsvc_vpls *vpls, const struct interface *svi,
			     struct zsvc_adv_part *part, enum zsvc_adv_state *state)
{
	const struct zsvc_unique *u = &vpls->unique;

	part->unique = true;
	part->on_svi = vpls->svi_anycast < 0;
	if (!u->mac_auto) {
		part->mac = u->mac;
	} else if (!part->on_svi) {
		*state = ZSVC_ADV_NO_MAC;
		return false;
	} else if (svi->hw_addr_len == ETH_ALEN) {
		memcpy(part->mac.octet, svi->hw_addr, ETH_ALEN);
	} else {
		*state = ZSVC_ADV_NO_DEVICE;
		return false;
	}
	return true;
}

/*
 * The IPv6 part of a set into part: idx -1 is the unique set, else
 * anycasts[idx]. What else part holds (the routes to send) stays. False
 * with the state if no MAC is known for the set.
 */
static bool zsvc_set_part6(const struct zsvc_vpls *vpls, const struct interface *svi, int idx,
			   struct zsvc_adv_part *part, enum zsvc_adv_state *state)
{
	part->family = AF_INET6;
	if (idx < 0) {
		const struct zsvc_unique *u = &vpls->unique;

		if (!zsvc_unique_part(vpls, svi, part, state))
			return false;
		part->u6 = u->addr6;
		part->n = darr_len(u->addr6);
		part->ll = u->has_ll ? &u->ll : NULL;
		part->ll_auto = u->ll_auto;
	} else {
		const struct zsvc_anycast *set = &vpls->anycasts[idx];

		part->on_svi = vpls->svi_anycast == idx;
		part->redundancy = set->redundancy;
		part->set = set;
		part->mac = set->mac6;
		part->a6 = set->addr6;
		part->n = darr_len(set->addr6);
		part->ll = set->has_ll ? &set->ll : NULL;
		part->ll_auto = set->ll_auto;
	}
	return true;
}

static uint8_t zsvc_setting(const struct zsvc_vpls_domain *dom, enum zsvc_setting s,
			    enum zsvc_origin *origin);
static bool zsvc_anycast_override(const struct zsvc_vpls_domain *dom,
				  const struct zsvc_anycast *set, enum zsvc_origin *origin);

/*
 * Evaluate a set: idx -1 is the unique set, else anycasts[idx]. The
 * bridge domain must be bound (zsvc_vpls_resolve) with the current
 * snapshot.
 */
/*
 * The IPv6 part of a set after its IPv4 part, which got state4 (-1 for
 * none): the worse state of the two, why says why of the one that is
 * worse, the IPv4 part's when they are alike.
 */
static enum zsvc_adv_state zsvc_set_eval_part6(const struct zsvc_vpls *vpls, struct interface *svi,
					       struct zsvc_adv_part *part, zsvc_adv_cb cb,
					       void *arg, int state4, char *why, size_t whylen)
{
	enum zsvc_adv_state state6;
	char why6[256] = "";

	state6 = zsvc_part_eval(vpls, svi, part, cb, arg, why6, sizeof(why6));
	if (state4 >= 0 && (int)state6 <= state4)
		return state4;
	strlcpy(why, why6, whylen);
	return state6;
}

static enum zsvc_adv_state zsvc_set_eval(const struct zsvc_vpls *vpls, int idx, zsvc_adv_cb cb,
					 void *arg, char *why, size_t whylen)
{
	const struct zsvc_vpls_domain *dom = darr_len(vpls->domains) ? &vpls->domains[0] : NULL;
	struct interface *svi;
	struct zsvc_adv_part part = {};
	enum zsvc_adv_state state = ZSVC_ADV_ADVERTISED, state6;
	bool hold; /* nothing exported, but the node holds the addresses */

	why[0] = '\0';
	if (!dom)
		return ZSVC_ADV_DISABLED;
	hold = dom->mac_ip_advertise == ZSVC_DISABLE;
	if (hold && !cb)
		return ZSVC_ADV_DISABLED;
	state = zsvc_vpls_gate(vpls, dom);
	/* cb is told what the node holds, also while EVPN is not ready for the VNI */
	if (state != ZSVC_ADV_ADVERTISED && !(cb && state == ZSVC_ADV_EVPN_NOT_READY))
		return state;
	svi = zsvc_vpls_svi(vpls);

	/* gateway-only and always both send it on the IRB's routes */
	part.nd_send = zsvc_setting(dom, ZSVC_SET_ND_SEND, NULL) != ZSVC_ND_SEND_NONE;
	part.override = idx < 0 || zsvc_anycast_override(dom, &vpls->anycasts[idx], NULL);

	if (idx < 0) {
		const struct zsvc_unique *u = &vpls->unique;

		/* Nothing configured: no addresses and no MAC of its own. */
		if (u->mac_auto && !darr_len(u->addr4) && !darr_len(u->addr6) && !u->has_ll)
			return ZSVC_ADV_DISABLED;
		if (u->routes == ZSVC_ROUTES_NONE) {
			if (!cb)
				return ZSVC_ADV_DISABLED;
			hold = true;
		}
		part.routes = hold ? ZSVC_ROUTES_NONE : u->routes;
		if (!zsvc_unique_part(vpls, svi, &part, &state))
			return state;

		/* IPv4 part, also the MAC-only part of a set without addresses */
		part.family = AF_INET;
		part.u4 = u->addr4;
		part.n = darr_len(u->addr4);
		if (part.n || !(darr_len(u->addr6) || u->has_ll))
			state = zsvc_part_eval(vpls, svi, &part, cb, arg, why, whylen);

		zsvc_set_part6(vpls, svi, idx, &part, &state6);
		if (part.n || part.ll)
			state = zsvc_set_eval_part6(vpls, svi, &part, cb, arg, state, why, whylen);
		return hold ? ZSVC_ADV_DISABLED : state;
	}

	const struct zsvc_anycast *set = &vpls->anycasts[idx];

	if (set->routes == ZSVC_ROUTES_NONE) {
		if (!cb)
			return ZSVC_ADV_DISABLED;
		hold = true;
	}
	part.routes = hold ? ZSVC_ROUTES_NONE : set->routes;
	part.on_svi = vpls->svi_anycast == idx;
	part.redundancy = set->redundancy;
	part.set = set;

	if (set->has4) {
		part.family = AF_INET;
		part.mac = set->mac4;
		part.a4 = set->addr4;
		part.n = darr_len(set->addr4);
		state = zsvc_part_eval(vpls, svi, &part, cb, arg, why, whylen);
	}
	if (set->has6) {
		/* A dual-stack MAC-only set hands its MAC over twice, the
		 * engine keeps one route per MAC.
		 */
		zsvc_set_part6(vpls, svi, idx, &part, &state6);
		state = zsvc_set_eval_part6(vpls, svi, &part, cb, arg, set->has4 ? (int)state : -1,
					    why, whylen);
	}
	return hold ? ZSVC_ADV_DISABLED : state;
}

/* Report a lasting disagreement once, and its end. */
static void zsvc_warn(const struct zsvc_vpls *vpls, const char *set_name, struct zsvc_warn *w,
		      enum zsvc_adv_state state, const char *why)
{
	time_t now = monotime(NULL);

	if (!zsvc_adv_state_is_mismatch(state)) {
		if (w->warned)
			zlog_info("frr-services: vpls %s %s: advertised again", vpls->name,
				  set_name);
		memset(w, 0, sizeof(*w));
		return;
	}
	if (w->state != (int)state) {
		w->state = state;
		w->since = now;
		w->warned = false;
	}
	if (w->warned)
		return;
	if (now - w->since < ZSVC_WARN_HOLD_SECS) {
		if (!zsvc_warn_next || w->since + ZSVC_WARN_HOLD_SECS < zsvc_warn_next)
			zsvc_warn_next = w->since + ZSVC_WARN_HOLD_SECS;
		return;
	}
	w->warned = true;
	flog_warn(EC_ZEBRA_SVC_IRB_MISMATCH,
		  "frr-services: vpls %s %s is not advertised for %u s: %s (%s)", vpls->name,
		  set_name, ZSVC_WARN_HOLD_SECS, zsvc_adv_state_names[state], why[0] ? why : "-");
}

/* Read a per-device sysctl. The errno if it cannot be */
static int zsvc_sysctl_get(const char *af, const char *ifname, const char *knob, int *value)
{
	char path[128];
	int error = 0;
	FILE *f;

	snprintfrr(path, sizeof(path), "/proc/sys/net/%s/conf/%s/%s", af, ifname, knob);
	f = fopen(path, "r");
	if (!f)
		return errno;
	errno = 0;
	if (fscanf(f, "%d", value) != 1)
		error = errno ?: EINVAL;
	fclose(f);
	return error;
}

extern struct zebra_privs_t zserv_privs;

/* Set a per-device sysctl (net.<af>.conf.<ifname>.<knob>) if it differs. */
static void zsvc_sysctl_set(const char *af, const char *ifname, const char *knob, int value)
{
	char path[128];
	FILE *f;
	int cur;

	if (!zsvc_sysctl_get(af, ifname, knob, &cur) && cur == value)
		return;
	snprintfrr(path, sizeof(path), "/proc/sys/net/%s/conf/%s/%s", af, ifname, knob);
	frr_with_privs (&zserv_privs) {
		f = fopen(path, "w");
		if (!f || fprintf(f, "%d\n", value) < 0) {
			flog_err_sys(EC_LIB_SYSTEM_CALL, "frr-services: cannot write %s: %s", path,
				     safe_strerror(errno));
			if (f)
				fclose(f);
			break;
		}
		fclose(f);
	}
}

/*
 * Learning from unsolicited ARP replies and NAs on the bound SVI: 2 is
 * "only from the subnet" in both knobs. Unset leaves the kernel alone.
 */
static void zsvc_apply_learning(const struct zsvc_vpls *vpls)
{
	struct interface *svi = zsvc_vpls_svi(vpls);
	int value;

	if (!svi || vpls->learning == ZSVC_UNSET)
		return;
	value = vpls->learning == ZSVC_ENABLE ? 2 : 0;
	zsvc_sysctl_set("ipv4", svi->name, "arp_accept", value);
	zsvc_sysctl_set("ipv6", svi->name, "accept_untracked_na", value);
}

/* The bridge domain in a domain that VNI vni is, NULL unless exactly one. */
static const struct zsvc_vpls_domain *zsvc_vni_domain(vni_t vni)
{
	struct zsvc_vni *v = zsvc_vni_find(vni);
	const struct zsvc_vpls_domain *dom;

	if (!v || darr_len(v->users) != 1)
		return NULL;
	darr_foreach_p (v->users[0]->domains, dom)
		if (dom->vni == vni)
			return dom;
	return NULL;
}

/*
 * A setting of evpn-community-settings in use for the bridge domain in a
 * domain dom: the most specific level that sets it. Without dom (a VNI
 * that no single bridge domain uses) the node level applies.
 */
static uint8_t zsvc_setting(const struct zsvc_vpls_domain *dom, enum zsvc_setting s,
			    enum zsvc_origin *origin)
{
	const struct zsvc_domain *domain = dom ? zsvc_domain_find(dom->name) : NULL;
	enum zsvc_origin o = ZSVC_ORIGIN_DEFAULT;
	uint8_t v = zsvc_setting_info[s].unset;

	if (dom && dom->settings.v[s]) {
		o = ZSVC_ORIGIN_BRIDGE_DOMAIN;
		v = dom->settings.v[s];
	} else if (domain && domain->settings.v[s]) {
		o = ZSVC_ORIGIN_DOMAIN;
		v = domain->settings.v[s];
	} else if (zsvc_node_settings.v[s]) {
		o = ZSVC_ORIGIN_GLOBAL;
		v = zsvc_node_settings.v[s];
	}
	if (origin)
		*origin = o;
	return v;
}

/*
 * The override flag of an anycast set's IPv6 routes in dom: the set's own
 * override-flag, else the bridge domain's anycast-override-flag. auto is
 * O 1 for every set: a set has the same MAC on every node, so no host can
 * be told another MAC for its address.
 */
static bool zsvc_anycast_override(const struct zsvc_vpls_domain *dom,
				  const struct zsvc_anycast *set, enum zsvc_origin *origin)
{
	uint8_t v = set->override;

	if (v) {
		if (origin)
			*origin = ZSVC_ORIGIN_ANYCAST_SET;
	} else {
		v = zsvc_setting(dom, ZSVC_SET_ND_ANYCAST_OVERRIDE, origin);
	}
	return v != ZSVC_OVERRIDE_DISABLE;
}

bool zsvc_vni_mac_ip_advertise(vni_t vni)
{
	const struct zsvc_vpls_domain *dom = zsvc_vni_domain(vni);

	return !dom || dom->mac_ip_advertise != ZSVC_DISABLE;
}

bool zsvc_vni_arp_nd_hosts(vni_t vni)
{
	return zsvc_setting(zsvc_vni_domain(vni), ZSVC_SET_ND_SEND, NULL) == ZSVC_ND_SEND_ALWAYS;
}

bool zsvc_vni_arp_nd_default_router(vni_t vni)
{
	return zsvc_setting(zsvc_vni_domain(vni), ZSVC_SET_ND_DEFAULT_ROUTER, NULL) ==
	       ZSVC_ND_ROUTER;
}

bool zsvc_vni_default_gateway_as_static(vni_t vni)
{
	return zsvc_setting(zsvc_vni_domain(vni), ZSVC_SET_DG_RECEIVE, NULL) == ZSVC_DG_AS_STATIC;
}

/* The EVPN of the bridge domain, NULL if zebra has none. */
static struct zebra_evpn *zsvc_vpls_evpn(const struct zsvc_vpls *vpls)
{
	const struct zsvc_vpls_domain *dom;

	darr_foreach_p (vpls->domains, dom)
		if (dom->vni)
			return zebra_evpn_lookup(dom->vni);
	return NULL;
}

static bool zsvc_ip_in(const struct ipaddr *ips, const struct ipaddr *ip)
{
	const struct ipaddr *i;

	darr_foreach_p (ips, i)
		if (ipaddr_is_same(i, ip))
			return true;
	return false;
}

static struct zsvc_peer *zsvc_peer_get(struct zsvc_peer **peers, const struct ipaddr *vtep)
{
	struct zsvc_peer *peer;

	darr_foreach_p (*peers, peer)
		if (ipaddr_is_same(&peer->vtep, vtep))
			return peer;
	peer = darr_append(*peers);
	*peer = (struct zsvc_peer){ .vtep = *vtep, .all_static = true, .static_known = true };
	return peer;
}

static bool zsvc_path_static(const struct zebra_evpn *zevpn, const struct zebra_evpn_rcv_path *p)
{
	return CHECK_FLAG(p->flags, ZEBRA_MACIP_TYPE_STICKY) ||
	       (CHECK_FLAG(p->flags, ZEBRA_MACIP_TYPE_GW) &&
		zsvc_vni_default_gateway_as_static(zevpn->vni));
}

struct zsvc_ll_walk {
	const struct ethaddr *mac;
	struct ipaddr **addrs;
};

static void zsvc_anycast_ll_cb(const struct zebra_evpn_adv_entry *entry, void *arg)
{
	struct zsvc_ll_walk *w = arg;

	if (entry->anycast && IS_IPADDR_V6(&entry->ip) &&
	    IN6_IS_ADDR_LINKLOCAL(&entry->ip.ipaddr_v6) &&
	    !memcmp(&entry->macaddr, w->mac, ETH_ALEN) && !zsvc_ip_in(*w->addrs, &entry->ip))
		*darr_append(*w->addrs) = entry->ip;
}

/*
 * The addresses an anycast set advertises: the configured ones and, with
 * link-local auto, the link-locals the engine advertises for its MAC.
 */
static struct ipaddr *zsvc_anycast_addrs(const struct zsvc_anycast *set, struct zebra_evpn *zevpn)
{
	struct ipaddr *addrs = NULL;
	struct zsvc_ll_walk w = { .mac = &set->mac6, .addrs = &addrs };
	const struct in_addr *a4;
	const struct in6_addr *a6;

	darr_foreach_p (set->addr4, a4)
		ipaddr_set_v4(darr_append(addrs), *a4);
	darr_foreach_p (set->addr6, a6)
		ipaddr_set_v6(darr_append(addrs), a6);
	if (set->has_ll)
		ipaddr_set_v6(darr_append(addrs), &set->ll);
	if (set->ll_auto)
		zebra_evpn_adv_applied_walk(zevpn, zsvc_anycast_ll_cb, &w);
	return addrs;
}

/* Add the paths for mac to the peers: their addresses not in addrs. */
static void zsvc_peers_add(struct zsvc_peer **peers, struct ipaddr ***seen,
			   struct zebra_evpn *zevpn, const struct ethaddr *mac,
			   const struct ipaddr *addrs, bool conflict)
{
	const struct zebra_evpn_rcv_path *path;

	darr_foreach_p (zebra_evpn_rcv_paths(zevpn, mac), path) {
		struct zsvc_peer *peer = zsvc_peer_get(peers, &path->vtep);
		uint idx = peer - *peers;
		const struct ethaddr *m;
		bool known = false;

		/* one of the MAC's addresses with another MAC: a claim */
		if (memcmp(&path->mac, mac, ETH_ALEN)) {
			darr_foreach_p (peer->other_macs, m)
				known = known || !memcmp(m, &path->mac, ETH_ALEN);
			if (!known)
				*darr_append(peer->other_macs) = path->mac;
			if (conflict && !zsvc_ip_in(peer->addrs, &path->ip))
				*darr_append(peer->addrs) = path->ip;
			continue;
		}
		if (!zsvc_path_static(zevpn, path))
			peer->all_static = false;
		if (IS_IPADDR_NONE(&path->ip))
			continue;
		while (darr_len(*seen) <= idx)
			*darr_append(*seen) = NULL;
		if (!zsvc_ip_in((*seen)[idx], &path->ip))
			*darr_append((*seen)[idx]) = path->ip;
		if ((conflict || !zsvc_ip_in(addrs, &path->ip)) &&
		    !zsvc_ip_in(peer->addrs, &path->ip))
			*darr_append(peer->addrs) = path->ip;
	}
}

static void zsvc_anycast_peers_refresh(struct zsvc_anycast *set)
{
	struct zebra_evpn *zevpn = zsvc_vpls_evpn(set->vpls);
	struct ipaddr **seen = NULL, *addrs, *a;
	struct zsvc_peer *peer;
	bool complete;

	zsvc_peers_free(&set->peers);
	if (!zevpn)
		return;
	addrs = zsvc_anycast_addrs(set, zevpn);
	if (set->has4)
		zsvc_peers_add(&set->peers, &seen, zevpn, &set->mac4, addrs, false);
	if (set->has6 && (!set->has4 || memcmp(&set->mac4, &set->mac6, ETH_ALEN)))
		zsvc_peers_add(&set->peers, &seen, zevpn, &set->mac6, addrs, false);
	/* bgpd left paths out: what a peer lacks is not known */
	complete = (!set->has4 || zebra_evpn_rcv_paths_complete(zevpn, &set->mac4)) &&
		   (!set->has6 || zebra_evpn_rcv_paths_complete(zevpn, &set->mac6));
	darr_foreach_p (set->peers, peer) {
		uint idx = peer - set->peers;
		struct ipaddr *mine = idx < darr_len(seen) ? seen[idx] : NULL;

		peer->static_known = complete;
		darr_foreach_p (addrs, a)
			if (complete && !zsvc_ip_in(mine, a))
				*darr_append(peer->missing) = *a;
	}
	for (uint i = 0; i < darr_len(seen); i++)
		darr_free(seen[i]);
	darr_free(seen);
	darr_free(addrs);
}

static bool zsvc_unique_mac(const struct zsvc_vpls *vpls, struct ethaddr *mac);

static void zsvc_unique_conflicts_refresh(struct zsvc_vpls *vpls)
{
	struct zebra_evpn *zevpn = zsvc_vpls_evpn(vpls);
	struct ipaddr **seen = NULL;
	struct zsvc_peer *peer;
	struct ethaddr mac;

	zsvc_peers_free(&vpls->unique.conflicts);
	if (!zevpn || !zsvc_unique_mac(vpls, &mac))
		return;
	zsvc_peers_add(&vpls->unique.conflicts, &seen, zevpn, &mac, NULL, true);
	if (!zebra_evpn_rcv_paths_complete(zevpn, &mac))
		darr_foreach_p (vpls->unique.conflicts, peer)
			peer->static_known = false;
	for (uint i = 0; i < darr_len(seen); i++)
		darr_free(seen[i]);
	darr_free(seen);
}

/* "vtep: extra a b, missing c, not static; " for every differing peer */
static void zsvc_peers_summary(const struct zsvc_peer *peers, char *buf, size_t len)
{
	const struct zsvc_peer *peer;
	const struct ipaddr *a;
	size_t at = 0;

	buf[0] = '\0';
	darr_foreach_p (peers, peer) {
		const struct ethaddr *m;

		if ((peer->all_static || !peer->static_known) && !darr_len(peer->addrs) &&
		    !darr_len(peer->missing) && !darr_len(peer->other_macs))
			continue;
		at += snprintfrr(buf + at, at < len ? len - at : 0, "%s%pIA:", at ? "; " : "",
				 &peer->vtep);
		if (darr_len(peer->addrs)) {
			at += snprintfrr(buf + at, at < len ? len - at : 0, " extra");
			darr_foreach_p (peer->addrs, a)
				at += snprintfrr(buf + at, at < len ? len - at : 0, " %pIA", a);
		}
		if (darr_len(peer->missing)) {
			at += snprintfrr(buf + at, at < len ? len - at : 0, " missing");
			darr_foreach_p (peer->missing, a)
				at += snprintfrr(buf + at, at < len ? len - at : 0, " %pIA", a);
		}
		if (darr_len(peer->other_macs)) {
			at += snprintfrr(buf + at, at < len ? len - at : 0, " other MAC");
			darr_foreach_p (peer->other_macs, m)
				at += snprintfrr(buf + at, at < len ? len - at : 0, " %pEA", m);
		}
		if (peer->static_known && !peer->all_static)
			at += snprintfrr(buf + at, at < len ? len - at : 0, " not static");
	}
}

/* Report peers that advertise a set differently once, after the hold time. */
static void zsvc_peer_warn(const struct zsvc_vpls *vpls, const char *set_name, struct zsvc_warn *w,
			   const char *summary)
{
	time_t now = monotime(NULL);
	int state = summary[0] ? (int)(jhash(summary, strlen(summary), 0x9e3779b9) | 1) : 0;

	if (!state) {
		if (w->warned)
			zlog_info("frr-services: vpls %s %s: the peers agree again", vpls->name,
				  set_name);
		memset(w, 0, sizeof(*w));
		return;
	}
	if (w->state != state) {
		w->state = state;
		w->since = now;
		w->warned = false;
	}
	if (w->warned)
		return;
	if (now - w->since < ZSVC_WARN_HOLD_SECS) {
		if (!zsvc_warn_next || w->since + ZSVC_WARN_HOLD_SECS < zsvc_warn_next)
			zsvc_warn_next = w->since + ZSVC_WARN_HOLD_SECS;
		return;
	}
	w->warned = true;
	flog_warn(EC_ZEBRA_SVC_IRB_PEER_MISMATCH,
		  "frr-services: vpls %s %s: peers advertise the set differently for %u s: %s",
		  vpls->name, set_name, ZSVC_WARN_HOLD_SECS, summary);
}

void zsvc_adv_begin(bool all, bool commit)
{
	zsvc_snapshot_refresh(commit ? "EVPN advertisement after a commit"
				     : "EVPN advertisement after other changes");
	if (all)
		zsvc_warn_next = 0;
}

bool zsvc_adv_desired(vni_t vni, zsvc_adv_cb cb, void *arg)
{
	struct zsvc_vni *v = zsvc_vni_find(vni);
	/* a set that waits for EVPN is no disagreement, whatever its devices are */
	bool told = zebra_evpn_adv_vni_ready(vni);
	enum zsvc_adv_state state;
	struct zsvc_vpls *vpls;
	char why[160];

	if (!v || darr_len(v->users) != 1)
		return false;
	vpls = v->users[0];
	if (!vpls->has_irb)
		return false;

	zsvc_vpls_resolve(vpls);
	zsvc_apply_learning(vpls);

	state = zsvc_set_eval(vpls, -1, cb, arg, why, sizeof(why));
	zsvc_warn(vpls, "unique", &vpls->unique.warn, told ? state : ZSVC_ADV_EVPN_NOT_READY, why);
	for (uint i = 0; i < darr_len(vpls->anycasts); i++) {
		struct zsvc_anycast *set = &vpls->anycasts[i];
		char name[ZSVC_NAMSIZ + 8];

		snprintfrr(name, sizeof(name), "anycast %s", set->name);
		state = zsvc_set_eval(vpls, i, cb, arg, why, sizeof(why));
		zsvc_warn(vpls, name, &set->warn, told ? state : ZSVC_ADV_EVPN_NOT_READY, why);
	}
	return true;
}

/* After a reconcile pass of the EVPN: compare the peers with the sets. */
void zsvc_adv_peers_check(vni_t vni)
{
	struct zsvc_vni *v = zsvc_vni_find(vni);
	struct zsvc_vpls *vpls;
	char summary[512];

	if (!v || darr_len(v->users) != 1)
		return;
	vpls = v->users[0];
	for (uint i = 0; i < darr_len(vpls->anycasts); i++) {
		struct zsvc_anycast *set = &vpls->anycasts[i];
		char name[ZSVC_NAMSIZ + 8];

		zsvc_anycast_peers_refresh(set);
		zsvc_peers_summary(set->peers, summary, sizeof(summary));
		snprintfrr(name, sizeof(name), "anycast %s", set->name);
		zsvc_peer_warn(vpls, name, &set->peer_warn, summary);
	}
}

long zsvc_adv_warn_delay(void)
{
	time_t now = monotime(NULL);

	if (!zsvc_warn_next)
		return -1;
	return zsvc_warn_next > now ? zsvc_warn_next - now : 0;
}

/* ------------------------------------------------------------------ */
/* router advertisements of an IRB                                     */
/* ------------------------------------------------------------------ */

static uint32_t zsvc_ra_lifetime(const struct lyd_node *dnode, const char *leaf, uint32_t unset)
{
	const char *val;

	if (!yang_dnode_exists(dnode, leaf))
		return unset;
	/* a union of a number and 'infinite': read as written */
	val = yang_dnode_get_string(dnode, "%s", leaf);
	if (strmatch(val, "infinite"))
		return UINT32_MAX;
	return strtoul(val, NULL, 10);
}

/* router-preference as RFC 4191 encodes it */
static int zsvc_ra_preference(const struct lyd_node *dnode, const char *leaf)
{
	const char *val;

	if (!yang_dnode_exists(dnode, leaf))
		return 0;
	val = yang_dnode_get_string(dnode, "%s", leaf);
	return strmatch(val, "high") ? 1 : strmatch(val, "low") ? 3 : 0;
}

static void zsvc_ra_load_prefix(struct rtadvconf *conf, const struct prefix_ipv6 *p,
				const struct lyd_node *dnode)
{
	struct rtadv_prefix rp = {
		.prefix = *p,
		.AdvOnLinkFlag = 1,
		.AdvAutonomousFlag = 1,
		.AdvValidLifetime = RTADV_VALID_LIFETIME,
		.AdvPreferredLifetime = RTADV_PREFERRED_LIFETIME,
	};

	if (dnode) {
		rp.AdvOnLinkFlag = zsvc_get_tri(dnode, "on-link") != ZSVC_DISABLE;
		rp.AdvAutonomousFlag = zsvc_get_tri(dnode, "autonomous") != ZSVC_DISABLE;
		rp.AdvValidLifetime = zsvc_ra_lifetime(dnode, "valid-lifetime",
						       RTADV_VALID_LIFETIME);
		rp.AdvPreferredLifetime = zsvc_ra_lifetime(dnode, "preferred-lifetime",
							   RTADV_PREFERRED_LIFETIME);
	}
	rtadv_conf_add_prefix(conf, &rp);
}

/* What the advertisements carry, from the configuration alone. */
static void zsvc_ra_load_conf(const struct zsvc_vpls *vpls, struct rtadvconf *conf,
			      const struct lyd_node *ra)
{
	const struct lyd_node *child, *dns;
	const struct prefix_ipv6 *up;
	uint32_t dns_lifetime;
	bool dns_lifetime_set;

	conf->AdvSendAdvertisements = 1;
	if (yang_dnode_exists(ra, "max-interval"))
		conf->MaxRtrAdvInterval = yang_dnode_get_uint16(ra, "max-interval") * 1000;
	if (yang_dnode_exists(ra, "min-interval"))
		conf->MinRtrAdvInterval = yang_dnode_get_uint16(ra, "min-interval") * 1000;
	else
		conf->MinRtrAdvInterval = MAX(conf->MaxRtrAdvInterval / 3, MIN_DELAY_BETWEEN_RAS);
	if (yang_dnode_exists(ra, "router-lifetime"))
		conf->AdvDefaultLifetime = yang_dnode_get_uint16(ra, "router-lifetime");
	conf->DefaultPreference = zsvc_ra_preference(ra, "router-preference");
	if (yang_dnode_exists(ra, "current-hop-limit"))
		conf->AdvCurHopLimit = yang_dnode_get_uint8(ra, "current-hop-limit");
	if (yang_dnode_exists(ra, "reachable-time"))
		conf->AdvReachableTime = yang_dnode_get_uint32(ra, "reachable-time");
	if (yang_dnode_exists(ra, "retransmit-time"))
		conf->AdvRetransTimer = yang_dnode_get_uint32(ra, "retransmit-time");
	if (yang_dnode_exists(ra, "mtu"))
		conf->AdvLinkMTU = yang_dnode_get_uint16(ra, "mtu");
	conf->AdvManagedFlag = zsvc_get_tri(ra, "managed-configuration") == ZSVC_ENABLE;
	conf->AdvOtherConfigFlag = zsvc_get_tri(ra, "other-configuration") == ZSVC_ENABLE;

	/*
	 * The prefixes of the unique addresses first, an entry of the list
	 * replaces one of them. A host address has no prefix to advertise.
	 */
	if (zsvc_get_tri(ra, "auto-prefixes") != ZSVC_DISABLE) {
		darr_foreach_p (vpls->unique.addr6, up) {
			if (up->prefixlen == IPV6_MAX_BITLEN || IN6_IS_ADDR_LINKLOCAL(&up->prefix))
				continue;
			zsvc_ra_load_prefix(conf, up, NULL);
		}
	}

	LY_LIST_FOR (lyd_child(ra), child) {
		if (strmatch(child->schema->name, "prefix")) {
			struct prefix_ipv6 p;

			yang_dnode_get_ipv6p(&p, child, "prefix");
			zsvc_ra_load_prefix(conf, &p, child);
		} else if (strmatch(child->schema->name, "route")) {
			struct rtadv_route *route = darr_append(conf->AdvRoutes);

			memset(route, 0, sizeof(*route));
			yang_dnode_get_ipv6p(&route->prefix, child, "prefix");
			apply_mask_ipv6(&route->prefix);
			route->preference = zsvc_ra_preference(child, "preference");
			route->lifetime_set = yang_dnode_exists(child, "lifetime");
			route->lifetime = zsvc_ra_lifetime(child, "lifetime", 0);
		}
	}

	dns = yang_dnode_get(ra, "dns");
	if (!dns)
		return;
	dns_lifetime_set = yang_dnode_exists(dns, "lifetime");
	dns_lifetime = zsvc_ra_lifetime(dns, "lifetime", 0);
	LY_LIST_FOR (lyd_child(dns), child) {
		if (strmatch(child->schema->name, "server")) {
			struct rtadv_rdnss rdnss = {
				.lifetime = dns_lifetime,
				.lifetime_set = dns_lifetime_set,
			};

			yang_dnode_get_ipv6(&rdnss.addr, child, NULL);
			rtadv_conf_add_rdnss(conf, &rdnss);
		} else if (strmatch(child->schema->name, "search-domain")) {
			const char *name = yang_dnode_get_string(child, NULL);

			if (!rtadv_conf_add_dnssl(conf, name, dns_lifetime_set, dns_lifetime))
				zlog_warn("frr-services: vpls %s: router advertisements leave out the search domain %s, a label is longer than 63 octets",
					  vpls->name, name);
		}
	}
}


/* The IRB no longer advertises a router: it leaves this node. */
static void zsvc_ra_unload(struct zsvc_vpls *vpls)
{
	struct zsvc_ra *ra = &vpls->ra;

	if (!ra->configured)
		return;
	rtadv_sender_fini(&ra->sender);
	if (ra->has_next)
		rtadv_conf_fini(&ra->next);
	memset(ra, 0, sizeof(*ra));
	zsvc_ra_count--;
}

/*
 * Take irb/router-advertisement (NULL: none) after the sets were loaded:
 * the source, the switch, and what is to be advertised from now on. The
 * pass that follows the commit does the rest, see zsvc_ra_apply().
 */
static void zsvc_ra_load(struct zsvc_vpls *vpls, const struct lyd_node *dnode)
{
	struct zsvc_ra *ra = &vpls->ra;
	const char *source = NULL;

	if (!dnode) {
		zsvc_ra_unload(vpls);
		return;
	}

	if (!ra->configured) {
		rtadv_sender_init(&ra->sender);
		ra->configured = true;
		ra->state = ZSVC_RA_NOT_BOUND;
		zsvc_ra_count++;
	}

	ra->enabled = strmatch(yang_dnode_get_string(dnode, "admin-state"), "enable");
	ra->source = 0; /* unset: the only anycast set */
	if (yang_dnode_exists(dnode, "source/unique"))
		ra->source = -1;
	else if (yang_dnode_exists(dnode, "source/anycast"))
		source = yang_dnode_get_string(dnode, "source/anycast");
	for (uint i = 0; source && i < darr_len(vpls->anycasts); i++) {
		if (strmatch(vpls->anycasts[i].name, source)) {
			ra->source = i;
			break;
		}
	}

	/* a commit the pass has not seen yet is overtaken by this one */
	if (ra->has_next)
		rtadv_conf_fini(&ra->next);
	rtadv_conf_init(&ra->next);
	zsvc_ra_load_conf(vpls, &ra->next, dnode);
	ra->has_next = true;

	zsvc_irb_devices_commit = true;
	zsvc_irb_devices_schedule_run();
}

/*
 * Where the IRB's router lives now: the device of the source set's IPv6
 * part, by the rule the set's routes go by (zsvc_part_owned()), and the
 * set's link-local on it. Unlike the routes this does not wait for EVPN:
 * the hosts of this node need a router either way.
 */
static enum zsvc_ra_state zsvc_ra_eval(const struct zsvc_vpls *vpls, struct interface **devp,
				       struct in6_addr *src, char *why, size_t whylen)
{
	const struct zsvc_ra *ra = &vpls->ra;
	enum zsvc_adv_state owned = ZSVC_ADV_ADVERTISED;
	struct zsvc_adv_part part = {};
	struct interface *svi, *dev;
	struct connected *c;
	bool found = false;
	uint present;

	why[0] = '\0';
	if (!ra->enabled)
		return ZSVC_RA_DISABLED;
	svi = zsvc_vpls_svi(vpls);
	if (!svi)
		return ZSVC_RA_NOT_BOUND;

	/*
	 * The configuration names a set with IPv6 and, for the unique set
	 * off the SVI, a MAC: commit checks see to both.
	 */
	if (ra->source >= 0 && (uint)ra->source >= darr_len(vpls->anycasts))
		return ZSVC_RA_NO_DEVICE;
	if (!zsvc_set_part6(vpls, svi, ra->source, &part, &owned))
		return ZSVC_RA_NO_DEVICE;

	owned = zsvc_part_owned(svi, &part, &dev, &present, why, whylen);
	switch (owned) {
	case ZSVC_ADV_NO_DEVICE:
		return ZSVC_RA_NO_DEVICE;
	case ZSVC_ADV_WRONG_VRF:
		return ZSVC_RA_WRONG_VRF;
	case ZSVC_ADV_DEVICE_DOWN:
	case ZSVC_ADV_ADMIN_DOWN:
		snprintfrr(why, whylen, "%s", dev->name);
		return ZSVC_RA_DEVICE_DOWN;
	case ZSVC_ADV_STANDBY:
		return ZSVC_RA_STANDBY;
	case ZSVC_ADV_ADVERTISED:
	case ZSVC_ADV_DISABLED:
	case ZSVC_ADV_EVPN_NOT_READY:
	case ZSVC_ADV_NOT_BOUND:
	case ZSVC_ADV_DOMAIN_DOWN:
	case ZSVC_ADV_NO_MAC:
	case ZSVC_ADV_ADDRESS_MISSING:
		break;
	}

	/* The node serves the set. Now the source address of its advertisements. */
	why[0] = '\0';
	if (part.ll) {
		if (!zsvc_if_has_addr(dev, AF_INET6, part.ll, 0, part.redundancy == ZSVC_VRRP)) {
			snprintfrr(why, whylen, "%pI6 is not on %s, or tentative there", part.ll,
				   dev->name);
			return ZSVC_RA_NO_SOURCE_ADDRESS;
		}
		*src = *part.ll;
	} else {
		/*
		 * link-local auto: the lowest one the device has, the same on
		 * every node when the kernel derives it from a shared MAC.
		 */
		frr_each (if_connected, dev->connected, c) {
			const struct prefix *p = c->address;

			if (!CHECK_FLAG(c->conf, ZEBRA_IFC_REAL) || p->family != AF_INET6 ||
			    !IN6_IS_ADDR_LINKLOCAL(&p->u.prefix6) ||
			    !zsvc_addr_usable(p, c->flags, false))
				continue;
			if (!found || IPV6_ADDR_CMP(&p->u.prefix6, src) < 0)
				*src = p->u.prefix6;
			found = true;
		}
		if (!found) {
			snprintfrr(why, whylen, "%s has no link-local, or a tentative one",
				   dev->name);
			return ZSVC_RA_NO_SOURCE_ADDRESS;
		}
	}

	*devp = dev;
	return ZSVC_RA_SENDING;
}

/*
 * Bring the sender in line with the devices and with the last commit.
 *
 * The sender knows what hosts hold of the router and on which link, and
 * tells them to drop what a commit took out whenever it can send, see
 * struct rtadv_held. So the order here only decides who says it: first the
 * new content replaces the old one. Then a router that stops or moves
 * leaves: its final advertisement, which has nothing of the new content,
 * withdraws on the old link what that link's hosts hold. Moving is the
 * sender's to see, it knows the router by link and address.
 */
static void zsvc_ra_apply(struct zsvc_vpls *vpls)
{
	struct zsvc_ra *ra = &vpls->ra;
	struct rtadv_sender *sender = &ra->sender;
	struct interface *dev = NULL;
	struct in6_addr src = {};
	enum zsvc_ra_state state;

	state = zsvc_ra_eval(vpls, &dev, &src, ra->detail, sizeof(ra->detail));
	if (state != ra->state && IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("frr-services: vpls %s: router advertisements %s%s%s", vpls->name,
			   zsvc_ra_state_names[state], ra->detail[0] ? ": " : "", ra->detail);
	ra->state = state;

	if (ra->has_next) {
		rtadv_sender_set_conf(sender, &ra->next);
		ra->has_next = false;
	}

	/*
	 * The bridge domain has one router configuration, this one, also
	 * while it does not send. Its link is the SVI its VNI and VLAN name
	 * now, up or down: a bridge domain that moves gives its old SVI
	 * back at once, whatever state the new one is in.
	 */
	rtadv_sender_bind(sender, vpls->binding.link_ifindex);

	if (state != ZSVC_RA_SENDING) {
		rtadv_sender_release(sender);
		return;
	}

	/*
	 * The link is the bridge domain, named by its SVI: hosts hear the
	 * router through the SVI and through every macvlan on it alike.
	 */
	rtadv_sender_claim(sender, dev, &src, vpls->binding.svi_ifindex, ra->source >= 0);
}

/* ------------------------------------------------------------------ */
/* the local delivery of a set's MAC                                   */
/* ------------------------------------------------------------------ */

/*
 * zebra's drop filters on an SVI's clsact ingress: preference 16, protocol
 * all, kind flower, a handle in 0x5e000000 to 0x5fffffff. 0x5e0001VV and
 * 0x5e0002VV for the VRRP MACs 00:00:5e:00:01:VV and 00:00:5e:00:02:VV, the
 * lowest free one of the SVI from 0x5f000001 for any other MAC. zebra
 * removes no other filter and never a clsact.
 */
#define ZSVC_TC_HANDLE_OTHER 0x5f000001u

/* a refused request is sent again after this, doubling up to the second */
#define ZSVC_RETRY_MIN_MS 200
#define ZSVC_RETRY_MAX_MS 10000

/* what the kernel holds of an object, as far as zebra knows */
enum zsvc_kstate {
	ZSVC_K_UNKNOWN,
	ZSVC_K_OUT,
	ZSVC_K_IN,
	ZSVC_K_OTHER, /* F: a filter at the key that is not zebra's protection */
};

/* the kernel objects zebra writes for the deliveries */
enum zsvc_kind {
	ZSVC_KF, /* a drop filter: SVI, handle; with the MAC it drops */
	ZSVC_KA, /* one of a vrrp set's addresses on its device */
};

/*
 * The owner of one kernel object zebra writes, found by its kernel key. It
 * alone holds the request state: what is wanted in this pass, what the
 * kernel was seen to hold, the one outstanding operation and its identity,
 * the last refusal. Realizations only say what they want of it. It lives
 * while one wants it, while its operation is outstanding and until its
 * release is settled; the objects of an interface go with the interface.
 */
struct zsvc_kobj {
	struct zsvc_kobjs_item item;
	enum zsvc_kind kind;
	ifindex_t ifindex;  /* F: the SVI, A: the device */
	uint32_t handle;    /* F */
	struct ethaddr mac; /* F: the MAC it is to drop */
	struct prefix addr; /* A: with the length it is added with */

	bool asked;   /* a realization said what it wants of it in this pass */
	bool claimed; /* a delivery wanted it in this run of zebra */
	/*
	 * A: zebra's add was out when another owner got the address
	 * (zsvc_addr_release()), and it may have come in since
	 */
	bool late;
	int want; /* 1 in, 0 out */

	enum zsvc_kstate seen;
	/*
	 * of a seen that is ZSVC_K_UNKNOWN: since an answer that was not clear or
	 * did not come, not because the kernel has told of nothing at the key
	 */
	bool unclear;
	struct ethaddr seen_mac; /* F: the MAC the filter seen there matches whole, else zero */
	uint8_t seen_len;	 /* A: the length the device last had it with */
	uint32_t seen_flags;	 /* A: ZSVC_ADDR_FLAGS of the address seen in */

	/* the outstanding operation: its identity and its time, where it is, what it asks */
	struct zreq req;
	struct zreq_track *track;
	int op_want;
	struct ethaddr op_mac; /* F */
	uint8_t op_len;	       /* A: the length it is asked with */

	int error;	  /* errno of the last refused operation, 0 if none */
	int error_want;	  /* what that operation asked */
	int64_t retry_at; /* monotonic ms */
	uint32_t backoff; /* ms */
};

/* By device, those of one device by kind: its filters, then its addresses */
static int zsvc_kobj_cmp(const struct zsvc_kobj *a, const struct zsvc_kobj *b)
{
	int r = numcmp(a->ifindex, b->ifindex) ?: numcmp(a->kind, b->kind);

	if (r)
		return r;
	if (a->kind == ZSVC_KF)
		return numcmp(a->handle, b->handle);
	/* the address, whatever its length */
	r = numcmp(a->addr.family, b->addr.family);
	if (r)
		return r;
	return memcmp(&a->addr.u, &b->addr.u,
		      a->addr.family == AF_INET ? IPV4_MAX_BYTELEN : IPV6_MAX_BYTELEN);
}

DECLARE_RBTREE_UNIQ(zsvc_kobjs, struct zsvc_kobj, item, zsvc_kobj_cmp);

static struct zsvc_kobjs_head zsvc_kobjs = INIT_RBTREE_UNIQ(zsvc_kobjs);

/*
 * What the vrrp sets want of a device's protodown, for as long as one has the
 * device. At the end of a pass it goes into the interface's record, which
 * does the rest (zebra_if_pd_set()).
 */
struct zsvc_dev_wish {
	struct zsvc_dev_wishes_item item;
	ifindex_t ifindex;
	bool asked; /* a realization said what it wants of it in this pass */
	enum zebra_pd_set want;
};

static int zsvc_dev_wish_cmp(const struct zsvc_dev_wish *a, const struct zsvc_dev_wish *b)
{
	return numcmp(a->ifindex, b->ifindex);
}

DECLARE_RBTREE_UNIQ(zsvc_dev_wishes, struct zsvc_dev_wish, item, zsvc_dev_wish_cmp);

static struct zsvc_dev_wishes_head zsvc_dev_wishes = INIT_RBTREE_UNIQ(zsvc_dev_wishes);

/* the flags of an address that tell whether the kernel uses it */
#define ZSVC_ADDR_FLAGS (ZEBRA_IFA_TENTATIVE | ZEBRA_IFA_DADFAILED | ZEBRA_IFA_NODAD)

/* What zebra's add of a set's address sets of ZSVC_ADDR_FLAGS: nodad on IPv6. */
static uint32_t zsvc_addr_added_flags(const struct prefix *p)
{
	return p->family == AF_INET6 ? ZEBRA_IFA_NODAD : 0;
}
static void zsvc_tc_filter_in(ifindex_t svi, uint32_t handle, const struct ethaddr *mac,
			      uint32_t req_id, struct zreq_track *track);
static void zsvc_tc_filter_out(ifindex_t svi, uint32_t handle, uint32_t req_id,
			       struct zreq_track *track);
static uint32_t zsvc_req_last;
static struct event *zsvc_retry_ev;
static int64_t zsvc_retry_at;

static uint zsvc_kobj_count(void)
{
	return zsvc_kobjs_count(&zsvc_kobjs) + zsvc_dev_wishes_count(&zsvc_dev_wishes) +
	       zfdb_gw_count();
}

static void zsvc_retry_run(struct event *ev)
{
	zsvc_retry_at = 0;
	zsvc_irb_devices_schedule_run();
}

/* A pass runs at the monotonic time at, or earlier. */
static void zsvc_retry_arm(int64_t at)
{
	int64_t now = zreq_now_ms();

	if (zsvc_retry_ev && zsvc_retry_at <= at)
		return;
	event_cancel(&zsvc_retry_ev);
	zsvc_retry_at = at;
	event_add_timer_msec(zrouter.master, zsvc_retry_run, NULL, at > now ? at - now : 0,
			     &zsvc_retry_ev);
}

/* Whether two prefixes name the same address, whatever their lengths. */
static bool zsvc_addr_same(const struct prefix *x, const struct prefix *y)
{
	if (x->family != y->family)
		return false;
	if (x->family == AF_INET)
		return IPV4_ADDR_SAME(&x->u.prefix4, &y->u.prefix4);
	return x->family == AF_INET6 && IPV6_ADDR_SAME(&x->u.prefix6, &y->u.prefix6);
}

/* The kernel's address a on ifp, with any length and any flags, NULL if none. */
static struct connected *zsvc_if_addr_find(struct interface *ifp, const struct prefix *a)
{
	struct connected *c;

	frr_each (if_connected, ifp->connected, c)
		if (CHECK_FLAG(c->conf, ZEBRA_IFC_REAL) && zsvc_addr_same(c->address, a))
			return c;
	return NULL;
}

/*
 * The address a on ifp with another length than len: the kernel keeps an IPv4
 * address once for each length, and the device has it until the last one goes.
 */
static const struct connected *zsvc_if_addr_left(struct interface *ifp, const struct prefix *a,
						 uint8_t len)
{
	struct connected *c;

	frr_each (if_connected, ifp->connected, c)
		if (CHECK_FLAG(c->conf, ZEBRA_IFC_REAL) && zsvc_addr_same(c->address, a) &&
		    c->address->prefixlen != len)
			return c;
	return NULL;
}

static struct zsvc_kobj *zsvc_kobj_find(const struct zsvc_kobj *key)
{
	return zsvc_kobjs_find(&zsvc_kobjs, key);
}

/* The filters zebra knows of on ifindex: from NULL on, NULL after the last. */
static struct zsvc_kobj *zsvc_filter_next(ifindex_t ifindex, struct zsvc_kobj *o)
{
	const struct zsvc_kobj first = { .kind = ZSVC_KF, .ifindex = ifindex };

	o = o ? zsvc_kobjs_next(&zsvc_kobjs, o) : zsvc_kobjs_find_gteq(&zsvc_kobjs, &first);
	return o && o->ifindex == ifindex && o->kind == ZSVC_KF ? o : NULL;
}
/* The same for its addresses */
static struct zsvc_kobj *zsvc_address_next(ifindex_t ifindex, struct zsvc_kobj *o)
{
	const struct zsvc_kobj first = { .kind = ZSVC_KA, .ifindex = ifindex };

	o = o ? zsvc_kobjs_next(&zsvc_kobjs, o) : zsvc_kobjs_find_gteq(&zsvc_kobjs, &first);
	return o && o->ifindex == ifindex && o->kind == ZSVC_KA ? o : NULL;
}

/* The object of key, made if there is none: nothing of it is known yet. */
static struct zsvc_kobj *zsvc_kobj_get(const struct zsvc_kobj *key)
{
	struct zsvc_kobj *o = zsvc_kobj_find(key);
	struct interface *ifp;

	if (o)
		return o;
	o = XCALLOC(MTYPE_ZSVC_KOBJ, sizeof(*o));
	o->kind = key->kind;
	o->ifindex = key->ifindex;
	o->handle = key->handle;
	o->mac = key->mac;
	o->addr = key->addr;
	o->seen = ZSVC_K_UNKNOWN;
	ifp = zsvc_if_lookup(o->ifindex);
	if (ifp && o->kind == ZSVC_KA) {
		struct connected *c = zsvc_if_addr_find(ifp, &o->addr);

		o->seen = c ? ZSVC_K_IN : ZSVC_K_OUT;
		if (c) {
			o->seen_len = c->address->prefixlen;
			o->seen_flags = c->flags & ZSVC_ADDR_FLAGS;
		}
	}
	zsvc_kobjs_add(&zsvc_kobjs, o);
	return o;
}

static void zsvc_kobj_free(struct zsvc_kobj *o)
{
	zreq_track_leave(&o->track);
	zsvc_kobjs_del(&zsvc_kobjs, o);
	XFREE(MTYPE_ZSVC_KOBJ, o);
}

/*
 * The object's device has gone, and all that the kernel had on it. A request
 * that is queued names the device by its number, which the next one can have.
 */
static void zsvc_kobj_device_gone(struct zsvc_kobj *o)
{
	zreq_track_withdraw(&o->track);
	zsvc_kobj_free(o);
}

/* The object of key if its outstanding operation has the identity req, else NULL. */
static struct zsvc_kobj *zsvc_kobj_answered(const struct zsvc_kobj *key, uint32_t req)
{
	struct zsvc_kobj *o = zsvc_kobj_find(key);

	return o && req && o->req.op == req ? o : NULL;
}

static const char *zsvc_kobj_str(const struct zsvc_kobj *o, int want, char *buf, size_t len)
{
	struct interface *ifp = zsvc_if_lookup(o->ifindex);
	const char *name = ifp ? ifp->name : "a device that is gone";

	switch (o->kind) {
	case ZSVC_KF:
		snprintfrr(buf, len, "the drop filter for %pEA %s %s (preference %u handle 0x%08x)",
			   &o->mac, want ? "onto" : "off", name, ZEBRA_TC_SVC_PREF, o->handle);
		break;
	case ZSVC_KA:
		snprintfrr(buf, len, "%pFX %s %s", &o->addr, want ? "onto" : "off", name);
		break;
	}
	return buf;
}

/* Whether the kernel is confirmed to hold what o wants: never while its operation is out. */
static bool zsvc_kobj_confirmed(const struct zsvc_kobj *o)
{
	if (o->req.op)
		return false;
	switch (o->kind) {
	case ZSVC_KF:
		if (!o->want)
			return o->seen == ZSVC_K_OUT;
		return o->seen == ZSVC_K_IN && !memcmp(&o->seen_mac, &o->mac, ETH_ALEN);
	case ZSVC_KA:
		/* an address the kernel does not use yet, or never will, is not in */
		if (o->want)
			return o->seen == ZSVC_K_IN &&
			       zsvc_addr_usable(&o->addr, o->seen_flags, true);
		return o->seen == ZSVC_K_OUT;
	}
	return false;
}

/*
 * The address of o on ifp that a delete is for. With two lengths it is the one that
 * was seen last: the other can have gone already and its message not be here yet.
 */
static struct connected *zsvc_if_addr_seen(struct interface *ifp, const struct zsvc_kobj *o)
{
	struct connected *c;

	if (!o->seen_len)
		return zsvc_if_addr_find(ifp, &o->addr);
	frr_each (if_connected, ifp->connected, c)
		if (CHECK_FLAG(c->conf, ZEBRA_IFC_REAL) && zsvc_addr_same(c->address, &o->addr) &&
		    c->address->prefixlen == o->seen_len)
			return c;
	return NULL;
}

/* Send the operation for what o wants now. */
static void zsvc_kobj_send(struct zsvc_kobj *o, struct interface *ifp)
{
	struct connected tmp = {};
	struct connected *c;
	struct prefix p;
	char buf[160];

	o->op_want = o->want;
	/*
	 * A filter at the key that is not zebra's protection may differ in its
	 * masks or keys, which the kernel does not change in place: it is
	 * deleted, and the drop filter is added once the delete is confirmed.
	 */
	if (o->kind == ZSVC_KF && o->want && o->seen == ZSVC_K_OTHER)
		o->op_want = 0;
	/*
	 * A set's address on its device is zebra's: one the kernel does not
	 * use, in or after duplicate address detection, is deleted and added
	 * again without it once the delete is confirmed.
	 */
	if (o->kind == ZSVC_KA && o->want && o->seen == ZSVC_K_IN &&
	    !zsvc_addr_usable(&o->addr, o->seen_flags, true))
		o->op_want = 0;
	(void)zreq_step(&o->req, &(struct zreq_event){
					 .kind = ZREQ_EV_ASK,
					 .now = zreq_now_ms(),
					 .op = ++zsvc_req_last ?: ++zsvc_req_last,
				 });
	zsvc_retry_arm(o->req.look_at);
	zreq_track_leave(&o->track);
	o->track = zreq_track_new();
	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("frr-services: request %u: %s", o->req.op,
			   zsvc_kobj_str(o, o->op_want, buf, sizeof(buf)));
	switch (o->kind) {
	case ZSVC_KF:
		o->op_mac = o->mac;
		if (o->op_want)
			zsvc_tc_filter_in(o->ifindex, o->handle, &o->mac, o->req.op, o->track);
		else
			zsvc_tc_filter_out(o->ifindex, o->handle, o->req.op, o->track);
		break;
	case ZSVC_KA:
		/*
		 * out: the kernel's own address, its peer included, is deleted.
		 * Of one that came in late only what the add put there.
		 * in: an IPv6 address goes without duplicate address detection,
		 * so a takeover never waits for it and cannot fail it.
		 */
		c = o->op_want || o->late ? NULL : zsvc_if_addr_seen(ifp, o);
		if (!c) {
			p = o->addr;
			if (!o->op_want && o->late)
				p.prefixlen = o->op_len;
			else if (!o->op_want && o->seen_len)
				p.prefixlen = o->seen_len;
			tmp.address = &p;
			c = &tmp;
		}
		o->op_len = c->address->prefixlen;
		(void)dplane_intf_addr_request(ifp, c, o->op_want, o->addr.family == AF_INET6,
					       o->req.op, o->track);
		break;
	}
}

/*
 * Send o's operation unless one is outstanding or a refusal's backoff runs.
 * A filter that is not known waits until the filters of its SVI are read.
 */
static void zsvc_kobj_push(struct zsvc_kobj *o, struct interface *ifp)
{
	if (zsvc_kobj_confirmed(o) || o->req.op)
		return;
	if (o->kind == ZSVC_KF && o->seen == ZSVC_K_UNKNOWN &&
	    !zebra_tc_filters_known_on(o->ifindex))
		return;
	if (o->error && zreq_now_ms() < o->retry_at) {
		zsvc_retry_arm(o->retry_at);
		return;
	}
	zsvc_kobj_send(o, ifp);
}

/*
 * Whether what o wants is protection: a drop filter in. Kept by a waiting
 * step, it is enforced all the same.
 */
static bool zsvc_kobj_protects(const struct zsvc_kobj *o)
{
	return o->kind == ZSVC_KF && o->want;
}

/*
 * A realization wants o to be want: the first to say so in a pass decides
 * it. True once the kernel is confirmed to hold it. Otherwise the
 * operation for it goes, if none is outstanding and no refusal's backoff
 * runs. want -1: a step that waits for the one before it. It keeps what
 * was wanted before (nothing if nothing was) and sends nothing, neither a
 * new request nor the retry of a refused one, unless what it keeps is
 * protection: a step that would advance or reverse the transition waits,
 * protection that went is put back. What is known of an outstanding
 * operation stays, and its result is taken when it comes.
 */
static bool zsvc_kobj_want(struct zsvc_kobj *o, int want)
{
	struct interface *ifp = zsvc_if_lookup(o->ifindex);
	bool wait = want < 0;

	if (wait && !o->claimed) {
		o->asked = true;
		return false;
	}
	if (wait)
		want = o->want;
	if (o->asked && o->want != want)
		return false;
	o->asked = true;
	o->claimed = true;
	o->late = false;
	o->want = want;
	if (!ifp)
		return true;
	if (zsvc_kobj_confirmed(o)) {
		o->error = 0;
		o->backoff = 0;
		return true;
	}
	if (!wait || zsvc_kobj_protects(o))
		zsvc_kobj_push(o, ifp);
	return false;
}

/* A refusal of o's operation, or its loss (ECANCELED): sent again after the backoff. */
static void zsvc_kobj_refused(struct zsvc_kobj *o, int error)
{
	char buf[160];

	if (error != o->error || o->error_want != o->op_want)
		zlog_warn("frr-services: the kernel refused %s (%s), retrying",
			  zsvc_kobj_str(o, o->op_want, buf, sizeof(buf)), safe_strerror(error));
	o->error = error;
	o->error_want = o->op_want;
	o->backoff = o->backoff ? MIN(o->backoff * 2, ZSVC_RETRY_MAX_MS) : ZSVC_RETRY_MIN_MS;
	o->retry_at = zreq_now_ms() + o->backoff;
	zsvc_retry_arm(o->retry_at);
}

/*
 * The result of o's operation: error 0, done. Done, the kernel holds what
 * was sent, unless a kernel event at the key said otherwise meanwhile:
 * then nothing is known and the next operation tells.
 */
static enum zreq_verdict zsvc_kobj_result(struct zsvc_kobj *o, int error)
{
	const struct zreq_event ev = { .kind = ZREQ_EV_ANSWER, .op = o->req.op, .error = error };
	enum zreq_verdict verdict = zreq_step(&o->req, &ev);
	bool in = !!o->op_want;

	zreq_track_leave(&o->track);
	/* an add that was refused has put nothing there, a delete has taken it off */
	if (in == (verdict == ZREQ_REFUSED))
		o->late = false;
	if (verdict == ZREQ_REFUSED) {
		zsvc_kobj_refused(o, error);
	} else {
		o->error = 0;
		o->backoff = 0;
		o->seen = verdict != ZREQ_DONE ? ZSVC_K_UNKNOWN : in ? ZSVC_K_IN : ZSVC_K_OUT;
		o->unclear = verdict != ZREQ_DONE;
		if (o->kind == ZSVC_KF && in)
			o->seen_mac = o->op_mac;
		if (o->kind == ZSVC_KA && verdict == ZREQ_DONE) {
			if (in)
				o->seen_len = o->op_len;
			o->seen_flags = in ? zsvc_addr_added_flags(&o->addr) : 0;
		}
	}
	zsvc_irb_devices_schedule();
	return verdict;
}

/* A kernel event at o's key says otherwise than its operation will */
static void zsvc_kobj_contradicts(struct zsvc_kobj *o)
{
	const struct zreq_event ev = {
		.kind = ZREQ_EV_CONTRADICTS,
		.look = zreq_track_look(o->track),
	};

	(void)zreq_step(&o->req, &ev);
}

/* A kernel event at o's key: the kernel holds st (for F with the MAC mac). */
static void zsvc_kobj_seen(struct zsvc_kobj *o, enum zsvc_kstate st, const struct ethaddr *mac)
{
	if (o->req.op) {
		bool in = !!o->op_want;

		if (st != (in ? ZSVC_K_IN : ZSVC_K_OUT) ||
		    (o->kind == ZSVC_KF && in && mac && memcmp(mac, &o->op_mac, ETH_ALEN)))
			zsvc_kobj_contradicts(o);
	}
	o->seen = st;
	if (mac)
		o->seen_mac = *mac;
}

/*
 * One of a vrrp set's addresses on its device: the address with the length
 * it is added with. full: no subnet is known for it, it is added as a host
 * address.
 */
struct zsvc_addr {
	struct prefix p;
	bool full;
};

/*
 * A realization of a delivery: the SVI of the filter, the bridge and VLAN
 * of the entry (VLAN 0 on a bridge that is not VLAN-aware), the device with
 * the MAC. routes: the MAC is a part's, it has the entry and the filter.
 * vrrp: the device is a vrrp set's, zebra holds its protodown and puts the
 * set's addresses of the MAC (a) on it while it serves. It says what it
 * wants of its kernel objects, it holds no request of its own.
 *
 * The delivery's current one while it is bound, and each retired one, is found by its
 * SVI, by its bridge and VLAN and by its device: zsvc_real_place() and
 * zsvc_real_leave() are around each change of them.
 */
struct zsvc_real {
	struct zsvc_svi_reals_item svi_item;
	struct zsvc_br_reals_item br_item;
	struct zsvc_dev_reals_item dev_item;
	struct zsvc_delivery *d;
	uint64_t placed; /* its number in the order they were placed, from 1 on */
	ifindex_t svi, br, dev;
	vlanid_t vid;
	uint32_t handle; /* 0 until it can be chosen, see zsvc_real_handle() */
	bool routes, vrrp;
	struct zsvc_addr *a; /* darr */
	/* it was said that the kernel is late with the bridge's own entry since then (ms) */
	int64_t entry_late;
};

/*
 * The local delivery of a set's MAC in its bridge domain, keyed by the
 * bridge domain's model key and the MAC. Its current realization follows
 * the binding. One it had before is retired: held as not serving until its
 * devices are gone or the delivery goes, never kept serving. A delivery no
 * part wants any longer goes at once: its kernel objects release what it
 * held.
 */
struct zsvc_delivery {
	struct zsvc_deliveries_item item;
	struct zsvc_bd_deliveries_item bd_item;
	/* the bridge domain with its tenant ("" for none): a new tenant is a new one */
	char tenant[ZSVC_NAMSIZ];
	char vpls[ZSVC_NAMSIZ];
	struct ethaddr mac;

	bool bound; /* cur is valid */
	struct zsvc_real cur;
	struct zsvc_real **retired; /* darr */
	enum zsvc_goal goal;	   /* what cur is driven to */
	enum zsvc_why why;	   /* and why it is closed, if it is */
	/* cur has come to the filter of its SVI, see zsvc_step_filter_due() */
	bool filter_due;
	uint64_t made; /* its number in the order they were made */
	/* the EVPN instance whose received routes it decides, see zsvc_delivery_vni_set() */
	vni_t vni;
	/* the received routes of the MAC are classified anew after the pass */
	bool changed;
	/* the state EVPN was last told of, see zsvc_delivery_state() */
	enum zsvc_mac_delivery class;

	/* the pass that runs: a part with the MAC wants it */
	bool seen;
	bool pass_routes, pass_vrrp;
	/* what this node is for it, and whether the device can be the gateway's */
	enum zsvc_vrrp_state pass_role;
	bool pass_device;
	/* its set lets a backup route for the MAC, and has IPv4 addresses with it */
	bool pass_standby, pass_ipv4;
	ifindex_t pass_dev;
	/* the parts' addresses on the device, length 0 where no subnet holds one */
	struct prefix *pass_addrs; /* darr */
};

DECLARE_DLIST(zsvc_deliveries, struct zsvc_delivery, item);

static size_t zsvc_delivery_count(void)
{
	return zsvc_deliveries_count(&zsvc_deliveries);
}

/* By bridge domain with its tenant, those of one in the order they were made */
static int zsvc_bd_delivery_cmp(const struct zsvc_delivery *a, const struct zsvc_delivery *b)
{
	return strcmp(a->vpls, b->vpls) ?: strcmp(a->tenant, b->tenant)
					?: numcmp(a->made, b->made);
}

DECLARE_RBTREE_UNIQ(zsvc_bd_deliveries, struct zsvc_delivery, bd_item, zsvc_bd_delivery_cmp);

static struct zsvc_bd_deliveries_head zsvc_bd_deliveries = INIT_RBTREE_UNIQ(zsvc_bd_deliveries);

/* d's realizations, the current one first: from NULL on, NULL after the last. */
static struct zsvc_real *zsvc_real_next(struct zsvc_delivery *d, struct zsvc_real *r)
{
	uint i = 0;

	if (!r && d->bound)
		return &d->cur;
	if (r && r != &d->cur)
		while (d->retired[i++] != r)
			;
	return i < darr_len(d->retired) ? d->retired[i] : NULL;
}

static int zsvc_svi_real_cmp(const struct zsvc_real *a, const struct zsvc_real *b)
{
	return numcmp(a->svi, b->svi) ?: numcmp(a->placed, b->placed);
}

static int zsvc_br_real_cmp(const struct zsvc_real *a, const struct zsvc_real *b)
{
	return numcmp(a->br, b->br) ?: numcmp(a->vid, b->vid) ?: numcmp(a->placed, b->placed);
}

static int zsvc_dev_real_cmp(const struct zsvc_real *a, const struct zsvc_real *b)
{
	return numcmp(a->dev, b->dev) ?: numcmp(a->placed, b->placed);
}

DECLARE_RBTREE_UNIQ(zsvc_svi_reals, struct zsvc_real, svi_item, zsvc_svi_real_cmp);
DECLARE_RBTREE_UNIQ(zsvc_br_reals, struct zsvc_real, br_item, zsvc_br_real_cmp);
DECLARE_RBTREE_UNIQ(zsvc_dev_reals, struct zsvc_real, dev_item, zsvc_dev_real_cmp);

static struct zsvc_svi_reals_head zsvc_svi_reals = INIT_RBTREE_UNIQ(zsvc_svi_reals);
static struct zsvc_br_reals_head zsvc_br_reals = INIT_RBTREE_UNIQ(zsvc_br_reals);
static struct zsvc_dev_reals_head zsvc_dev_reals = INIT_RBTREE_UNIQ(zsvc_dev_reals);

/* r of d is where it says from now on */
static void zsvc_real_place(struct zsvc_delivery *d, struct zsvc_real *r)
{
	static uint64_t placed;

	r->d = d;
	r->placed = ++placed;
	zsvc_svi_reals_add(&zsvc_svi_reals, r);
	zsvc_br_reals_add(&zsvc_br_reals, r);
	zsvc_dev_reals_add(&zsvc_dev_reals, r);
}

static void zsvc_real_leave(struct zsvc_real *r)
{
	zsvc_svi_reals_del(&zsvc_svi_reals, r);
	zsvc_br_reals_del(&zsvc_br_reals, r);
	zsvc_dev_reals_del(&zsvc_dev_reals, r);
}

/* Whether r is the current one of its delivery, which is bound then */
static bool zsvc_real_is_cur(const struct zsvc_real *r)
{
	return r == &r->d->cur;
}

/* The realizations on an SVI: from NULL on, NULL after the last. */
static struct zsvc_real *zsvc_svi_real_next(ifindex_t svi, struct zsvc_real *r)
{
	const struct zsvc_real first = { .svi = svi };

	r = r ? zsvc_svi_reals_next(&zsvc_svi_reals, r)
	      : zsvc_svi_reals_find_gteq(&zsvc_svi_reals, &first);
	return r && r->svi == svi ? r : NULL;
}

/* The same on a bridge, those of one VLAN behind each other */
static struct zsvc_real *zsvc_br_real_next(ifindex_t br, struct zsvc_real *r)
{
	const struct zsvc_real first = { .br = br };

	r = r ? zsvc_br_reals_next(&zsvc_br_reals, r)
	      : zsvc_br_reals_find_gteq(&zsvc_br_reals, &first);
	return r && r->br == br ? r : NULL;
}

/* The same in one VLAN of a bridge */
static struct zsvc_real *zsvc_vlan_real_next(ifindex_t br, vlanid_t vid, struct zsvc_real *r)
{
	const struct zsvc_real first = { .br = br, .vid = vid };

	r = r ? zsvc_br_reals_next(&zsvc_br_reals, r)
	      : zsvc_br_reals_find_gteq(&zsvc_br_reals, &first);
	return r && r->br == br && r->vid == vid ? r : NULL;
}

/* The same with a device */
static struct zsvc_real *zsvc_dev_real_next(ifindex_t dev, struct zsvc_real *r)
{
	const struct zsvc_real first = { .dev = dev };

	r = r ? zsvc_dev_reals_next(&zsvc_dev_reals, r)
	      : zsvc_dev_reals_find_gteq(&zsvc_dev_reals, &first);
	return r && r->dev == dev ? r : NULL;
}

/* A retired realization ends */
static void zsvc_real_free(struct zsvc_real **r)
{
	zsvc_real_leave(*r);
	darr_free((*r)->a);
	XFREE(MTYPE_ZSVC_REAL, *r);
}

/* The deliveries of the bridge domain vpls of tenant: from NULL on, NULL after the last. */
static struct zsvc_delivery *zsvc_bd_delivery_next(const char *tenant, const char *vpls,
						   struct zsvc_delivery *d)
{
	struct zsvc_delivery first = {};

	if (d) {
		d = zsvc_bd_deliveries_next(&zsvc_bd_deliveries, d);
	} else {
		strlcpy(first.tenant, tenant, sizeof(first.tenant));
		strlcpy(first.vpls, vpls, sizeof(first.vpls));
		d = zsvc_bd_deliveries_find_gteq(&zsvc_bd_deliveries, &first);
	}
	return d && strmatch(d->vpls, vpls) && strmatch(d->tenant, tenant) ? d : NULL;
}

static struct zsvc_delivery *zsvc_vpls_delivery_next(const struct zsvc_vpls *vpls,
						     struct zsvc_delivery *d)
{
	return zsvc_bd_delivery_next(zsvc_vpls_tenant(vpls), vpls->name, d);
}

/* The delivery of mac in vpls, NULL if there is none */
static struct zsvc_delivery *zsvc_delivery_find(const struct zsvc_vpls *vpls,
						const struct ethaddr *mac)
{
	struct zsvc_delivery *d;

	for (d = zsvc_vpls_delivery_next(vpls, NULL); d; d = zsvc_vpls_delivery_next(vpls, d))
		if (!memcmp(&d->mac, mac, ETH_ALEN))
			return d;
	return NULL;
}

/*
 * The deliveries by EVPN instance and MAC: a peer's route asks for those of its
 * own key, of however many there are. More than one bridge domain can have the
 * instance. Those of one key are in the order they were made.
 */
PREDECL_HASH(zsvc_vni_macs);
struct zsvc_vni_mac {
	struct zsvc_vni_macs_item item;
	vni_t vni;
	struct ethaddr mac;
	struct zsvc_delivery **deliveries; /* darr, never empty */
};

static int zsvc_vni_mac_cmp(const struct zsvc_vni_mac *a, const struct zsvc_vni_mac *b)
{
	int r = numcmp(a->vni, b->vni);

	return r ? r : memcmp(&a->mac, &b->mac, ETH_ALEN);
}

static uint32_t zsvc_vni_mac_hash(const struct zsvc_vni_mac *a)
{
	return jhash(&a->mac, ETH_ALEN, a->vni);
}

DECLARE_HASH(zsvc_vni_macs, struct zsvc_vni_mac, item, zsvc_vni_mac_cmp, zsvc_vni_mac_hash);

static struct zsvc_vni_macs_head zsvc_vni_macs = INIT_HASH(zsvc_vni_macs);

static struct zsvc_vni_mac *zsvc_vni_mac_find(vni_t vni, const struct ethaddr *mac)
{
	const struct zsvc_vni_mac ref = { .vni = vni, .mac = *mac };

	return zsvc_vni_macs_find(&zsvc_vni_macs, &ref);
}

static void zsvc_vni_mac_leave(struct zsvc_delivery *d)
{
	struct zsvc_vni_mac *key = d->vni ? zsvc_vni_mac_find(d->vni, &d->mac) : NULL;

	if (!key)
		return;
	for (uint i = 0; i < darr_len(key->deliveries); i++)
		if (key->deliveries[i] == d) {
			darr_remove(key->deliveries, i);
			break;
		}
	if (darr_len(key->deliveries))
		return;
	zsvc_vni_macs_del(&zsvc_vni_macs, key);
	darr_free(key->deliveries);
	XFREE(MTYPE_ZSVC_VNI_MAC, key);
}

static void zsvc_vni_mac_enter(struct zsvc_delivery *d)
{
	struct zsvc_vni_mac *key = zsvc_vni_mac_find(d->vni, &d->mac);
	uint i = 0;

	if (!key) {
		key = XCALLOC(MTYPE_ZSVC_VNI_MAC, sizeof(*key));
		key->vni = d->vni;
		key->mac = d->mac;
		zsvc_vni_macs_add(&zsvc_vni_macs, key);
	}
	while (i < darr_len(key->deliveries) && key->deliveries[i]->made < d->made)
		i++;
	*darr_insert(key->deliveries, i) = d;
}

/*
 * The one writer of the instance of d, 0 for none. Who asks again for the routes
 * of the instance it had does so behind this: they are judged without d then.
 */
static void zsvc_delivery_vni_set(struct zsvc_delivery *d, vni_t vni)
{
	if (d->vni == vni)
		return;
	zsvc_vni_mac_leave(d);
	d->vni = vni;
	if (vni)
		zsvc_vni_mac_enter(d);
}

static struct zsvc_delivery *zsvc_delivery_get(const struct zsvc_vpls *vpls,
					       const struct ethaddr *mac)
{
	static uint64_t made;
	struct zsvc_delivery *d = zsvc_delivery_find(vpls, mac);

	if (d)
		return d;
	d = XCALLOC(MTYPE_ZSVC_DELIVERY, sizeof(*d));
	strlcpy(d->tenant, zsvc_vpls_tenant(vpls), sizeof(d->tenant));
	strlcpy(d->vpls, vpls->name, sizeof(d->vpls));
	d->mac = *mac;
	d->made = ++made;
	zsvc_deliveries_add_tail(&zsvc_deliveries, d);
	zsvc_bd_deliveries_add(&zsvc_bd_deliveries, d);
	return d;
}

static void zsvc_delivery_free(struct zsvc_delivery *d)
{
	struct zsvc_real **r;

	zsvc_delivery_vni_set(d, 0);
	zsvc_bd_deliveries_del(&zsvc_bd_deliveries, d);
	zsvc_deliveries_del(&zsvc_deliveries, d);
	if (d->bound)
		zsvc_real_leave(&d->cur);
	darr_free(d->cur.a);
	darr_foreach_p (d->retired, r)
		zsvc_real_free(r);
	darr_free(d->retired);
	darr_free(d->pass_addrs);
	XFREE(MTYPE_ZSVC_DELIVERY, d);
}

/* The kernel objects of a realization, found (NULL: zebra knows nothing of it). */
static struct zsvc_kobj *zsvc_real_f(const struct zsvc_real *r)
{
	struct zsvc_kobj key = { .kind = ZSVC_KF, .ifindex = r->svi, .handle = r->handle };

	return zsvc_kobj_find(&key);
}

/* What is known of the bridge's own entry, as the owner of the bridge's row has it. Or NULL */
static const struct zfdb_gw *zsvc_real_e(const struct zsvc_real *r, const struct ethaddr *mac)
{
	return zfdb_gw_find(r->br, r->vid, mac);
}

static struct zsvc_dev_wish *zsvc_dev_wish_find(ifindex_t dev)
{
	const struct zsvc_dev_wish key = { .ifindex = dev };

	return zsvc_dev_wishes_find(&zsvc_dev_wishes, &key);
}

static void zsvc_dev_wish_free(struct zsvc_dev_wish *w)
{
	zsvc_dev_wishes_del(&zsvc_dev_wishes, w);
	XFREE(MTYPE_ZSVC_DEV_WISH, w);
}

/* What the kernel holds of r's filter with d's MAC. */
static enum zsvc_kstate zsvc_f_state(const struct zsvc_real *r, const struct ethaddr *mac)
{
	const struct zsvc_kobj *o = zsvc_real_f(r);

	if (!o)
		return ZSVC_K_UNKNOWN;
	if (o->seen == ZSVC_K_IN && memcmp(&o->seen_mac, mac, ETH_ALEN))
		return ZSVC_K_OTHER;
	return o->seen;
}

/*
 * Who owns a kernel key: the current realization of a delivery. Such an
 * owner decides the object; any other realization leaves it.
 */
static bool zsvc_owner_f(ifindex_t svi, uint32_t handle)
{
	struct zsvc_real *r;

	for (r = zsvc_svi_real_next(svi, NULL); r; r = zsvc_svi_real_next(svi, r))
		if (zsvc_real_is_cur(r) && r->routes && r->handle == handle)
			return true;
	return false;
}

static bool zsvc_owner_e(ifindex_t br, vlanid_t vid, const struct ethaddr *mac)
{
	struct zsvc_real *r;

	for (r = zsvc_vlan_real_next(br, vid, NULL); r; r = zsvc_vlan_real_next(br, vid, r))
		if (zsvc_real_is_cur(r) && r->routes && !memcmp(&r->d->mac, mac, ETH_ALEN))
			return true;
	return false;
}

/*
 * Who decides a device: a vrrp set's current realization holds its
 * protodown; one of another part (an external-vrrp set's) has the device
 * free of the set's reason; with neither, a retired realization keeps
 * holding it.
 */
enum zsvc_dev_owner {
	ZSVC_DEV_NONE,
	ZSVC_DEV_VRRP,
	ZSVC_DEV_OTHER,
};

static enum zsvc_dev_owner zsvc_owner_dev(ifindex_t dev)
{
	enum zsvc_dev_owner owner = ZSVC_DEV_NONE;
	struct zsvc_real *r;

	for (r = zsvc_dev_real_next(dev, NULL); r; r = zsvc_dev_real_next(dev, r)) {
		if (!zsvc_real_is_cur(r))
			continue;
		if (r->vrrp)
			return ZSVC_DEV_VRRP;
		owner = ZSVC_DEV_OTHER;
	}
	return owner;
}

/*
 * The devices zebra holds for an instance, into b: those whose protodown
 * the realizations of the instance's MACs decide, the retired ones too.
 */
static void zsvc_vrrp_held(const struct zsvc_vpls *vpls, const struct zsvc_vrrp_devs *inst,
			   struct zapi_svc_vrrp_binding *b)
{
	struct zsvc_delivery *d;
	struct zsvc_real *r;

	b->n_held = 0;
	for (d = zsvc_vpls_delivery_next(vpls, NULL); d; d = zsvc_vpls_delivery_next(vpls, d)) {
		bool mine = false;

		for (uint i = 0; i < inst->n; i++)
			mine = mine || !memcmp(&d->mac, inst->macs[i], ETH_ALEN);
		if (!mine)
			continue;
		for (r = zsvc_real_next(d, NULL); r; r = zsvc_real_next(d, r)) {
			bool named = false;

			if (!r->vrrp || !r->dev || !zsvc_dev_wish_find(r->dev))
				continue;
			for (uint i = 0; i < b->n_held; i++)
				named = named || b->held[i] == r->dev;
			if (named)
				continue;
			if (b->n_held == array_size(b->held)) {
				zlog_warn("frr-services: vpls %s: zebra holds more than %zu devices for a vrrp set, vrrpd is told of these only",
					  vpls->name, array_size(b->held));
				return;
			}
			b->held[b->n_held++] = r->dev;
		}
	}
}

/* Whether mac is a VRRP MAC: its filter's handle follows from it. */
static bool zsvc_mac_vrrp(const struct ethaddr *mac)
{
	const uint8_t *o = mac->octet;

	return !o[0] && !o[1] && o[2] == 0x5e && !o[3] && (o[4] == 1 || o[4] == 2);
}

/* Whether a realization of a delivery other than d has the handle h on svi. */
static bool zsvc_handle_real(const struct zsvc_delivery *d, ifindex_t svi, uint32_t h)
{
	struct zsvc_real *r;

	for (r = zsvc_svi_real_next(svi, NULL); r; r = zsvc_svi_real_next(svi, r))
		if (r->d != d && r->handle == h)
			return true;
	return false;
}

/*
 * The handle of d's filter on the SVI svi: a VRRP MAC's own; else the one
 * d has there already, the one of a filter found there with d's MAC, the
 * lowest one that no realization and no filter zebra knows of uses. Only
 * once the kernel's filters are all read.
 */
static uint32_t zsvc_delivery_handle(struct zsvc_delivery *d, ifindex_t svi)
{
	const uint8_t *o = d->mac.octet;
	struct zsvc_kobj *k;
	struct zsvc_real *r;
	uint32_t h;

	if (zsvc_mac_vrrp(&d->mac))
		return ZEBRA_TC_SVC_HANDLE_MIN | (o[4] << 8) | o[5];
	for (r = zsvc_real_next(d, NULL); r; r = zsvc_real_next(d, r))
		if (r->svi == svi && r->handle)
			return r->handle;
	for (k = zsvc_filter_next(svi, NULL); k; k = zsvc_filter_next(svi, k))
		if (k->seen == ZSVC_K_IN && !memcmp(&k->seen_mac, &d->mac, ETH_ALEN) &&
		    k->handle >= ZSVC_TC_HANDLE_OTHER && !zsvc_handle_real(d, svi, k->handle))
			return k->handle;
	for (h = ZSVC_TC_HANDLE_OTHER; h < ZEBRA_TC_SVC_HANDLE_MAX; h++) {
		struct zsvc_kobj key = { .kind = ZSVC_KF, .ifindex = svi, .handle = h };
		struct zsvc_kobj *f = zsvc_kobj_find(&key);

		if (zsvc_handle_real(d, svi, h))
			continue;
		if (f && (f->req.op || f->seen != ZSVC_K_OUT))
			continue;
		break;
	}
	return h;
}

/*
 * r's filter has its handle, chosen now if it can be. One chosen before the
 * filters of the SVI are known could take another's. Until then only the
 * filter waits, and what waits for it: r holds its device protodown.
 */
static bool zsvc_real_handle(struct zsvc_delivery *d, struct zsvc_real *r)
{
	if (!r->handle && (zsvc_mac_vrrp(&d->mac) || zebra_tc_filters_known_on(r->svi)))
		r->handle = zsvc_delivery_handle(d, r->svi);
	return r->handle != 0;
}

/* A filter of zebra's: the identity above, whoever installed it. */
static bool zsvc_tc_filter_zebras(const struct tc_filter *f)
{
	return f->parent == TC_FILTER_PARENT_CLSACT_INGRESS && f->priority == ZEBRA_TC_SVC_PREF &&
	       f->kind == TC_FILTER_FLOWER && f->handle >= ZEBRA_TC_SVC_HANDLE_MIN &&
	       f->handle <= ZEBRA_TC_SVC_HANDLE_MAX;
}

bool zebra_services_tc_reserved(const struct tc_filter *f, bool delete)
{
	return f->parent == TC_FILTER_PARENT_CLSACT_INGRESS &&
	       (f->priority == ZEBRA_TC_SVC_PREF || (delete && !f->priority) ||
		(f->handle >= ZEBRA_TC_SVC_HANDLE_MIN && f->handle <= ZEBRA_TC_SVC_HANDLE_MAX));
}

static void zsvc_tc_filter_init(struct zebra_tc_filter *f, ifindex_t svi, uint32_t handle,
				const struct ethaddr *mac, uint32_t req_id,
				struct zreq_track *track)
{
	memset(f, 0, sizeof(*f));
	f->sock = ZEBRA_TC_OWNER_ZEBRA;
	f->req_id = req_id;
	f->track = track;
	f->filter.ifindex = svi;
	f->filter.parent = TC_FILTER_PARENT_CLSACT_INGRESS;
	f->filter.handle = handle;
	f->filter.priority = ZEBRA_TC_SVC_PREF;
	f->filter.protocol = TC_PROTOCOL_ALL;
	f->filter.kind = TC_FILTER_FLOWER;
	f->filter.u.flower.action = TC_FLOWER_ACTION_DROP;
	f->filter.u.flower.filter_bm = TC_FLOWER_DST_MAC;
	if (mac)
		f->filter.u.flower.dst_mac = *mac;
}

/*
 * A drop filter in: a clsact first where none is (an existing one, the
 * operator's included, is shared), then the filter as one RTM_NEWTFILTER
 * without NLM_F_EXCL, which changes a filter of zebra's at the handle in
 * place: nothing is deleted before it.
 */
static void zsvc_tc_filter_in(ifindex_t svi, uint32_t handle, const struct ethaddr *mac,
			      uint32_t req_id, struct zreq_track *track)
{
	struct zebra_tc_qdisc q = {
		.sock = ZEBRA_TC_OWNER_ZEBRA,
		.qdisc = { .ifindex = svi, .kind = TC_QDISC_CLSACT },
	};
	struct zebra_tc_filter f;

	(void)dplane_tc_qdisc_install(&q);
	zsvc_tc_filter_init(&f, svi, handle, mac, req_id, track);
	(void)dplane_tc_filter_add(&f);
}

static void zsvc_tc_filter_out(ifindex_t svi, uint32_t handle, uint32_t req_id,
			       struct zreq_track *track)
{
	struct zebra_tc_filter f;

	zsvc_tc_filter_init(&f, svi, handle, NULL, req_id, track);
	(void)dplane_tc_filter_delete(&f);
}

/*
 * Whether d's MAC has an SVI above the bridge br now. br was the SVI until it
 * began to filter by VLAN, and its ingress is still passed by every frame to
 * the SVIs above: a drop filter there is in front of all of them.
 */
static bool zsvc_above(const struct zsvc_delivery *d, ifindex_t br)
{
	return br && d->bound && d->cur.br == br && d->cur.svi != br;
}

/*
 * What becomes of the filter for mac on br, the place of a delivery before
 * its SVI was above it: -1 as it is, 0 out. It goes with the step of the
 * filters that take its place. All bridge domains with the MAC on br can have
 * one filter there, so it waits for each of them that has its SVI. One without
 * gets no frames of its VLAN.
 */
static int zsvc_old_filter_want(ifindex_t br, const struct ethaddr *mac)
{
	struct zsvc_real *r;
	int want = -1;

	for (r = zsvc_br_real_next(br, NULL); r; r = zsvc_br_real_next(br, r)) {
		if (!zsvc_real_is_cur(r) || memcmp(&r->d->mac, mac, ETH_ALEN) ||
		    !zsvc_above(r->d, br))
			continue;
		if (!r->d->filter_due)
			return -1;
		want = 0;
	}
	return want;
}

/* Whether r is a place of d that was the bridge itself, which filters by VLAN now */
static bool zsvc_real_below(const struct zsvc_delivery *d, const struct zsvc_real *r)
{
	const struct interface *br;

	if (!r->svi || r->svi != r->br)
		return false;
	if (d->bound)
		return zsvc_above(d, r->svi);
	br = zsvc_if_lookup(r->br);
	return br && br->info && IS_ZEBRA_IF_BRIDGE_VLAN_AWARE((const struct zebra_if *)br->info);
}

/*
 * One step of a realization: what it wants of its drop filter, want 1 in,
 * 0 out, -1 as before (a step that waits for the one before it). True once
 * the kernel is confirmed to hold it so, or the SVI is gone, or another
 * delivery owns the key (own false: r is not a current realization). False
 * while the filter has no handle yet.
 */
static bool zsvc_f_drive(struct zsvc_delivery *d, struct zsvc_real *r, int want, bool own)
{
	struct zsvc_kobj key = { .kind = ZSVC_KF, .ifindex = r->svi };
	struct zsvc_kobj *o;

	if (!r->routes || !r->svi || !zsvc_if_lookup(r->svi))
		return true;
	if (!zsvc_real_handle(d, r))
		return false;
	key.handle = r->handle;
	if (!own && zsvc_owner_f(r->svi, r->handle))
		return true;
	/* the MAC on the same SVI is no part's now: it has no filter */
	if (!own && d->bound && !d->cur.routes && d->cur.svi == r->svi)
		want = 0;
	/* it would drop the frames for the SVIs above it */
	if (!own && zsvc_real_below(d, r))
		want = zsvc_old_filter_want(r->svi, &d->mac);
	o = zsvc_kobj_get(&key);
	o->mac = d->mac;
	return zsvc_kobj_want(o, want);
}

/*
 * No confirmation of the bridge's own entry yet: the next step waits for it
 * as long as it takes, a late answer is not lost. It is said once that the
 * kernel had the time, which begins with the first request about it that the
 * kernel gets: further ones follow an answer that was not clear.
 */
static void zsvc_e_waits(const struct zsvc_delivery *d, struct zsvc_real *r, int want)
{
	const struct zfdb_gw *e = zsvc_real_e(r, &d->mac);
	const struct interface *br = zsvc_if_lookup(r->br);
	int64_t now = zreq_now_ms(), again;
	struct zreq_look look;

	/*
	 * A step before is waited for, the kernel has answered: refused, or a set of
	 * another bridge domain with the same bridge and VLAN has asked first
	 */
	if (!e || !br || want < 0 || e->wait || e->err ||
	    e->word != (want ? ZFDB_GW_ON : ZFDB_GW_OFF)) {
		r->entry_late = 0;
		return;
	}
	look = zfdb_gw_look(r->br, r->vid, &d->mac);
	/* what was said of one wait says nothing of another */
	if (r->entry_late != look.sent)
		r->entry_late = 0;
	if (r->entry_late)
		return;
	if (!zreq_late(&look, now, &again)) {
		zsvc_retry_arm(again);
		return;
	}
	r->entry_late = look.sent;
	zlog_warn("frr-services: vpls %s: no clear answer for %d s about the bridge's own entry for %pEA %s %s vlan %u, still waiting for it",
		  d->vpls, ZREQ_LATE_MS / 1000, &d->mac, e->word == ZFDB_GW_ON ? "onto" : "off",
		  br->name, r->vid);
}

/*
 * The bridge's own entry of the MAC, as zsvc_f_drive(). It has the key of the
 * row of a peer's route for the MAC, and that row has one writer, its object
 * (zebra_evpn_fdb_br.h). So the services never write it: they say in each
 * pass whether it is to stand, or that a step before has no answer yet, and
 * go on by what the object knows of the kernel.
 */
static bool zsvc_e_drive(struct zsvc_delivery *d, struct zsvc_real *r, int want, bool own)
{
	enum zfdb_gw_event_kind word = want < 0 ? ZFDB_GW_EV_WAIT
				       : want	? ZFDB_GW_EV_ON
						: ZFDB_GW_EV_OFF;

	if (!r->routes || !r->br || !zsvc_if_lookup(r->br))
		return true;
	if (!own && zsvc_owner_e(r->br, r->vid, &d->mac))
		return true;
	if (zfdb_gw_ask(r->br, r->vid, &d->mac, word)) {
		r->entry_late = 0;
		return true;
	}
	zsvc_e_waits(d, r, want);
	return false;
}

/* Whether the set has the address, of whatever length p says */
static bool zsvc_set_has_addr(const struct zsvc_anycast *set, const struct prefix *p)
{
	if (p->family == AF_INET) {
		for (uint i = 0; i < darr_len(set->addr4); i++)
			if (IPV4_ADDR_SAME(&set->addr4[i], &p->u.prefix4))
				return true;
		return false;
	}
	for (uint i = 0; i < darr_len(set->addr6); i++)
		if (IPV6_ADDR_SAME(&set->addr6[i], &p->u.prefix6))
			return true;
	return set->has_ll && IPV6_ADDR_SAME(&set->ll, &p->u.prefix6);
}

/* Whether a set of vpls whose devices zebra does not hold has the address p on ifp */
static bool zsvc_vpls_lets_go(const struct zsvc_vpls *vpls, const struct prefix *p,
			      const struct interface *ifp)
{
	struct interface *svi = zsvc_vpls_svi(vpls);
	bool v4 = p->family == AF_INET;

	for (uint i = 0; svi && i < darr_len(vpls->anycasts); i++) {
		const struct zsvc_anycast *set = &vpls->anycasts[i];

		if (set->redundancy != ZSVC_VRRP && (v4 ? set->has4 : set->has6) &&
		    zsvc_set_has_addr(set, p) &&
		    zsvc_set_device(svi, vpls->svi_anycast == (int)i,
				    v4 ? &set->mac4 : &set->mac6) == ifp)
			return true;
	}
	return false;
}

/*
 * Whether a set whose devices zebra does not hold has the address of o, and
 * ifp is its device for it: the operator or an outside program decides the
 * addresses there, and it counts on those that are there already. A set of
 * another bridge domain has devices of its own, also with the same MAC.
 */
static bool zsvc_addr_let_go(const struct zsvc_kobj *o, const struct interface *ifp)
{
	const struct zebra_if *zif = ifp->info;
	/* a set's device is its SVI or a macvlan of it */
	const ifindex_t svis[] = { ifp->ifindex, zif && zif->link ? zif->link->ifindex : 0 };
	struct zsvc_vpls *vpls;

	for (uint i = 0; i < array_size(svis); i++)
		for (vpls = zsvc_svi_vpls_next(svis[i], NULL); svis[i] && vpls;
		     vpls = zsvc_svi_vpls_next(svis[i], vpls))
			if (zsvc_vpls_lets_go(vpls, &o->addr, ifp))
				return true;
	return false;
}

/* What zebra and the kernel know of the address of o on its device (zebra_services_addr.h) */
static struct zsvc_addr_on zsvc_addr_known(const struct zsvc_kobj *o)
{
	return (struct zsvc_addr_on){
		.claimed = o->claimed,
		.in = o->seen == ZSVC_K_IN,
		.gone = o->seen == ZSVC_K_OUT,
		.out = o->req.op != 0,
		.add = o->op_want,
		.late = o->late,
	};
}

/* The same, and whether another owner decides it on ifp */
static struct zsvc_addr_on zsvc_addr_on(const struct zsvc_kobj *o, const struct interface *ifp)
{
	struct zsvc_addr_on on = zsvc_addr_known(o);

	on.other = zsvc_addr_let_go(o, ifp);
	return on;
}

/* Whether ifp is a macvlan on the SVI svi, 0 for none */
static bool zsvc_dev_on_svi(const struct interface *ifp, ifindex_t svi)
{
	const struct zebra_if *zif = ifp->info;

	return svi && zif && IS_ZEBRA_IF_MACVLAN(ifp) && zif->link && zif->link->ifindex == svi;
}

/* Whether d was on dev and has to end there */
static bool zsvc_delivery_left_dev(const struct zsvc_delivery *d, ifindex_t dev)
{
	struct zsvc_real **r;

	darr_foreach_p (d->retired, r)
		if ((*r)->dev == dev)
			return true;
	return false;
}

/*
 * Whether an address on the device ifp is in the way of the same one on another
 * device of the bridge domain (tenant, vpls), whose SVI is svi, 0 for none.
 */
static bool zsvc_dev_in_way(const struct interface *ifp, const char *tenant, const char *vpls,
			    ifindex_t svi)
{
	struct zsvc_addr_place place = { .same_svi = zsvc_dev_on_svi(ifp, svi) };
	struct zsvc_delivery *d;

	if (!place.same_svi) {
		for (d = zsvc_bd_delivery_next(tenant, vpls, NULL); d;
		     d = zsvc_bd_delivery_next(tenant, vpls, d))
			place.left = place.left || zsvc_delivery_left_dev(d, ifp->ifindex);
		place.decided = place.left && zsvc_owner_dev(ifp->ifindex) != ZSVC_DEV_NONE;
	}
	return zsvc_addr_same_place(&place);
}

struct zsvc_addr_look {
	const struct zsvc_delivery *d;
	const struct zsvc_kobj *o;
	bool found;
};

/* Whether ifp is in the way, and may have the address for zebra */
static int zsvc_addr_look_at(struct interface *ifp, void *arg)
{
	struct zsvc_addr_look *look = arg;
	const struct zsvc_delivery *d = look->d;
	struct zsvc_kobj key = {
		.kind = ZSVC_KA,
		.ifindex = ifp->ifindex,
		.addr = look->o->addr,
	};
	const struct zsvc_kobj *other;
	struct zsvc_addr_on on;

	if (ifp->ifindex == look->o->ifindex ||
	    !zsvc_dev_in_way(ifp, d->tenant, d->vpls, d->cur.svi))
		return ZNS_WALK_CONTINUE;
	other = zsvc_kobj_find(&key);
	if (!other || !other->claimed)
		return ZNS_WALK_CONTINUE;
	on = zsvc_addr_on(other, ifp);
	look->found = zsvc_addr_may_stay(&on);
	return look->found ? ZNS_WALK_STOP : ZNS_WALK_CONTINUE;
}

/*
 * Whether another device in the way of d's may have the address of o for zebra.
 * Only the devices that can be in the way are looked at, not all that have the
 * address: each tenant can have the same gateway address.
 */
static bool zsvc_addr_elsewhere(const struct zsvc_delivery *d, const struct zsvc_kobj *o)
{
	struct zsvc_addr_look look = { .d = d, .o = o };
	struct zsvc_delivery *i;
	struct zsvc_real **r;

	if (d->cur.svi)
		zebra_l2_uppers_walk(d->cur.svi, 0, zsvc_addr_look_at, &look);
	for (i = zsvc_bd_delivery_next(d->tenant, d->vpls, NULL); i;
	     i = zsvc_bd_delivery_next(d->tenant, d->vpls, i)) {
		darr_foreach_p (i->retired, r) {
			struct interface *ifp = (*r)->dev ? zsvc_if_lookup((*r)->dev) : NULL;

			if (ifp && !look.found)
				(void)zsvc_addr_look_at(ifp, &look);
		}
	}
	return look.found;
}

/*
 * The set's addresses on a vrrp set's device, as zsvc_f_drive(). An
 * address the device has is confirmed in, with whatever length: the
 * operator's is adopted. One goes with the length it has, its peer
 * included. One comes in once no other device of the bridge domain has it any
 * more for zebra, IPv6 without duplicate address detection: the address is this
 * node's from the moment it serves. A device another realization
 * decides (another set's, or an external-vrrp part's, whose addresses an
 * outside program moves) keeps its addresses as they are.
 */
static bool zsvc_a_drive(struct zsvc_delivery *d, struct zsvc_real *r, int want, bool own)
{
	bool done = true;

	if (!r->vrrp || !r->dev || !darr_len(r->a) || !zsvc_if_lookup(r->dev))
		return true;
	if (!own && zsvc_owner_dev(r->dev) != ZSVC_DEV_NONE)
		return true;
	for (uint i = 0; i < darr_len(r->a); i++) {
		struct zsvc_kobj key = { .kind = ZSVC_KA, .ifindex = r->dev, .addr = r->a[i].p };
		struct zsvc_kobj *o = zsvc_kobj_get(&key);
		enum zsvc_word word = want;

		o->addr.prefixlen = r->a[i].p.prefixlen;
		/* one that is in already waits for nothing, and that is the usual case */
		if (want == ZSVC_WORD_IN && o->seen != ZSVC_K_IN) {
			const struct zsvc_addr_on on = zsvc_addr_known(o);

			word = zsvc_addr_word(want, &on, zsvc_addr_elsewhere(d, o));
		}
		if (!zsvc_kobj_want(o, word) || word != (enum zsvc_word)want)
			done = false;
	}
	return done;
}

/*
 * The protodown of a vrrp set's device: held, or up once done says that all
 * steps before are confirmed. Until then a device that was not let go yet is
 * held, one that serves already is left as it is: a step that is lost for a
 * moment takes nothing back. The first realization of a pass decides.
 */
static void zsvc_dev_drive(struct zsvc_real *r, bool serving, bool done, bool own)
{
	struct zsvc_dev_wish *w;
	struct interface *ifp;

	if (!r->vrrp || !r->dev)
		return;
	ifp = zsvc_if_lookup(r->dev);
	if (!ifp || !ifp->info)
		return;
	/* a retired one holds its device until a current one has it */
	if (!own && zsvc_owner_dev(r->dev) != ZSVC_DEV_NONE)
		return;
	w = zsvc_dev_wish_find(r->dev);
	if (!w) {
		w = XCALLOC(MTYPE_ZSVC_DEV_WISH, sizeof(*w));
		w->ifindex = r->dev;
		zsvc_dev_wishes_add(&zsvc_dev_wishes, w);
	}
	if (w->asked)
		return;
	w->asked = true;
	if (serving && done)
		w->want = ZEBRA_PD_SET_FREE;
	else if (serving && (w->want == ZEBRA_PD_SET_FREE || w->want == ZEBRA_PD_SET_KEEP))
		w->want = ZEBRA_PD_SET_KEEP;
	else
		w->want = ZEBRA_PD_SET_HOLD;
}

/*
 * What the kernel has refused of a realization that is no gateway's, from what
 * its objects keep: nothing remembers it beside them, so it ends with them. A
 * request without an answer has not failed, one that the dataplane dropped has.
 */
static void zsvc_real_failures(const struct zsvc_delivery *d, const struct zsvc_real *r,
			       enum zsvc_goal goal, struct zsvc_known *known)
{
	const struct zfdb_gw *e = zsvc_real_e(r, &d->mac);
	const struct zsvc_kobj *f = zsvc_real_f(r);
	bool failed = f && f->error;

	switch (goal) {
	case ZSVC_GOAL_FORWARDING:
		known->entry_refused = e && e->word == ZFDB_GW_ON && !e->wait && e->err;
		known->filter_stays = failed && !f->error_want && f->seen != ZSVC_K_OUT;
		break;
	case ZSVC_GOAL_CLOSED:
		known->filter_refused = failed && (f->error_want || f->seen == ZSVC_K_OTHER);
		break;
	case ZSVC_GOAL_SERVING:
		break;
	}
}

/*
 * Drive a realization to its goal: each object is asked in the goal's order
 * for the word that zebra_services_step.h has for it. One that waits keeps what
 * it wanted before and sends nothing, except to put back protection it keeps
 * (zsvc_kobj_want()). The device's protodown goes with it: held at once where the
 * node leaves, let go as the last step where it serves.
 */
static void zsvc_real_drive(struct zsvc_delivery *d, struct zsvc_real *r, enum zsvc_goal goal,
			    bool own)
{
	struct zsvc_known known = {};

	if (own && d->pass_standby)
		zsvc_real_failures(d, r, goal, &known);
	for (unsigned int i = 0; i < ZSVC_OBJS; i++) {
		enum zsvc_obj obj = zsvc_step_order(goal, i);
		enum zsvc_word word = zsvc_step_word(goal, obj, &known);

		switch (obj) {
		case ZSVC_OBJ_ADDR:
			known.done[obj] = zsvc_a_drive(d, r, word, own);
			break;
		case ZSVC_OBJ_ENTRY:
			known.done[obj] = zsvc_e_drive(d, r, word, own);
			break;
		case ZSVC_OBJ_FILTER:
			known.done[obj] = zsvc_f_drive(d, r, word, own);
			if (goal == ZSVC_GOAL_CLOSED)
				zsvc_dev_drive(r, false, false, own);
			break;
		case ZSVC_OBJS:
			break;
		}
	}
	if (own)
		d->filter_due = zsvc_step_filter_due(goal, &known);
	if (goal != ZSVC_GOAL_CLOSED)
		zsvc_dev_drive(r, goal == ZSVC_GOAL_SERVING,
			       known.done[ZSVC_OBJ_ADDR] && known.done[ZSVC_OBJ_ENTRY] &&
				       known.done[ZSVC_OBJ_FILTER],
			       own);
}

/* Whether a retired realization holds nothing beyond the current ones. */
static bool zsvc_real_empty(const struct zsvc_delivery *d, const struct zsvc_real *r)
{
	const struct zfdb_gw *e = zsvc_real_e(r, &d->mac);
	const struct zsvc_kobj *f = zsvc_real_f(r);
	bool svi = !r->routes || !zsvc_if_lookup(r->svi) ||
		   (d->bound && d->cur.svi == r->svi &&
		    (d->cur.routes || zsvc_f_state(r, &d->mac) == ZSVC_K_OUT)) ||
		   (zsvc_above(d, r->svi) && f && !f->want && zsvc_kobj_confirmed(f));
	/* a device another part owns is let go at the end of the pass */
	bool dev = !r->vrrp || !zsvc_if_lookup(r->dev) || zsvc_owner_dev(r->dev) != ZSVC_DEV_NONE;
	bool br = !r->routes || !zsvc_if_lookup(r->br) || (e && e->known == ZFDB_GW_OUT) ||
		  (d->bound && d->cur.routes && d->cur.br == r->br && d->cur.vid == r->vid);

	return svi && dev && br;
}

static bool zsvc_real_same(const struct zsvc_real *a, const struct zsvc_real *b)
{
	return a->svi == b->svi && a->br == b->br && a->vid == b->vid && a->dev == b->dev &&
	       a->routes == b->routes && a->vrrp == b->vrrp;
}

/* d's current realization is retired: it stops serving there. */
static void zsvc_delivery_retire(struct zsvc_delivery *d)
{
	struct zsvc_real *r;

	if (!d->bound)
		return;
	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("frr-services: vpls %s: delivery of %pEA leaves SVI %d bridge %d vlan %u device %d",
			   d->vpls, &d->mac, d->cur.svi, d->cur.br, d->cur.vid, d->cur.dev);
	zsvc_real_leave(&d->cur);
	r = XMALLOC(MTYPE_ZSVC_REAL, sizeof(*r));
	*r = d->cur;
	memset(&d->cur, 0, sizeof(d->cur));
	zsvc_real_place(d, r);
	*darr_append(d->retired) = r;
	d->bound = false;
	d->changed = true;
}

/*
 * A part or a device of a vrrp instance with d's MAC wants it in this pass:
 * dev carries the MAC, routes says it is a part's (entry and filter), vrrp
 * a vrrp set's device (protodown). role: what this node is for the part, usable:
 * the device can be the gateway's. A MAC two parts share is delivered while
 * either serves.
 */
static void zsvc_delivery_want(struct zsvc_delivery *d, struct interface *dev, bool routes,
			       bool vrrp, enum zsvc_vrrp_state role, bool usable)
{
	if (!d->seen) {
		d->pass_routes = d->pass_vrrp = d->pass_device = d->pass_standby = false;
		d->pass_ipv4 = false;
		d->pass_role = ZSVC_VRRP_INITIALIZE;
		d->pass_dev = 0;
		darr_reset(d->pass_addrs);
	}
	d->seen = true;
	if (role > d->pass_role || (role == d->pass_role && usable)) {
		d->pass_role = role;
		d->pass_device = usable;
	}
	d->pass_routes = d->pass_routes || routes;
	d->pass_vrrp = d->pass_vrrp || vrrp;
	d->pass_dev = dev->ifindex;
}

/*
 * The length a vrrp set's address is added with: that of the subnet that
 * holds it, from a unique address of the bridge domain, else from an
 * address on the SVI, the longest that holds it. 0 when none does.
 */
static uint8_t zsvc_addr_subnet(const struct zsvc_vpls *vpls, struct interface *svi,
				const struct prefix *a)
{
	uint8_t max = a->family == AF_INET ? IPV4_MAX_BITLEN : IPV6_MAX_BITLEN;
	uint8_t best = 0;
	struct connected *c;
	struct prefix p;

	for (uint i = 0; a->family == AF_INET && i < darr_len(vpls->unique.addr4); i++) {
		prefix_copy(&p, &vpls->unique.addr4[i]);
		if (p.prefixlen < max && p.prefixlen > best && prefix_match(&p, a))
			best = p.prefixlen;
	}
	for (uint i = 0; a->family == AF_INET6 && i < darr_len(vpls->unique.addr6); i++) {
		prefix_copy(&p, &vpls->unique.addr6[i]);
		if (p.prefixlen < max && p.prefixlen > best && prefix_match(&p, a))
			best = p.prefixlen;
	}
	if (best)
		return best;
	frr_each (if_connected, svi->connected, c) {
		const struct prefix *q = c->address;

		if (CHECK_FLAG(c->conf, ZEBRA_IFC_REAL) && q->family == a->family &&
		    q->prefixlen < max && q->prefixlen > best && prefix_match(q, a))
			best = q->prefixlen;
	}
	return best;
}

/* One of a set's addresses wanted on d's device in this pass. */
static void zsvc_delivery_addr(struct zsvc_delivery *d, const struct zsvc_vpls *vpls,
			       struct interface *svi, int family, const void *addr)
{
	struct prefix p = { .family = family };

	if (family == AF_INET) {
		p.prefixlen = IPV4_MAX_BITLEN;
		memcpy(&p.u.prefix4, addr, sizeof(p.u.prefix4));
	} else {
		p.prefixlen = IPV6_MAX_BITLEN;
		memcpy(&p.u.prefix6, addr, sizeof(p.u.prefix6));
	}
	p.prefixlen = zsvc_addr_subnet(vpls, svi, &p);
	*darr_append(d->pass_addrs) = p;
}

/*
 * The addresses of r are what the pass wants: one no longer wanted goes
 * with what no realization asks for (zsvc_kobj_release()). The length of each is the subnet's, else
 * the one last seen on the device, else that of a host address.
 */
static void zsvc_real_addrs(struct zsvc_real *r, const struct prefix *want)
{
	struct interface *ifp = r->dev ? zsvc_if_lookup(r->dev) : NULL;

	darr_reset(r->a);
	for (uint j = 0; j < darr_len(want); j++) {
		struct zsvc_kobj key = { .kind = ZSVC_KA, .ifindex = r->dev, .addr = want[j] };
		const struct zsvc_kobj *o = ifp ? zsvc_kobj_find(&key) : NULL;
		struct zsvc_addr *a = darr_appendz(r->a);
		struct connected *c = o || !ifp ? NULL : zsvc_if_addr_find(ifp, &want[j]);
		uint8_t seen = 0;

		if (o)
			seen = o->seen_len;
		else if (c)
			seen = c->address->prefixlen;
		a->p = want[j];
		a->full = !want[j].prefixlen && !seen;
		a->p.prefixlen = want[j].prefixlen ?: seen
					      ?: (a->p.family == AF_INET ? IPV4_MAX_BITLEN
									 : IPV6_MAX_BITLEN);
	}
}

/* Whether d is one of a backup whose set lets it route for the MAC */
static bool zsvc_delivery_backup(const struct zsvc_delivery *d)
{
	return d->pass_standby && d->pass_role == ZSVC_VRRP_BACKUP;
}

/* d's realization for this pass on the bridge domain's binding. */
static void zsvc_delivery_bind(struct zsvc_delivery *d, const struct zsvc_vpls *vpls)
{
	const struct zsvc_binding *b = &vpls->binding;
	struct zsvc_real want = {
		.svi = b->svi_ifindex,
		.br = b->br_ifindex,
		.vid = b->vid,
		.dev = d->pass_dev,
		.routes = d->pass_routes,
		.vrrp = d->pass_vrrp,
	};
	vni_t vni = darr_len(vpls->domains) ? vpls->domains[0].vni : 0;
	bool back = false;

	if (d->vni != vni) {
		struct zebra_evpn *old = d->vni ? zebra_evpn_lookup(d->vni) : NULL;

		zsvc_delivery_vni_set(d, vni);
		d->changed = true;
		/* the routes of the instance it leaves have the MAC for themselves again */
		if (old)
			zebra_evpn_rcv_owner_changed(old, &d->mac, NULL);
	}
	if (!d->bound || !zsvc_real_same(&d->cur, &want)) {
		zsvc_delivery_retire(d);
		/* one it retired before comes back with its state */
		for (uint i = 0; i < darr_len(d->retired) && !back; i++) {
			struct zsvc_real *r = d->retired[i];

			if (!zsvc_real_same(r, &want))
				continue;
			zsvc_real_leave(r);
			d->cur = *r;
			XFREE(MTYPE_ZSVC_REAL, r);
			darr_remove(d->retired, i);
			back = true;
		}
		if (!back) {
			d->cur = want;
			if (IS_ZEBRA_DEBUG_VXLAN)
				zlog_debug("frr-services: vpls %s: delivery of %pEA on SVI %d bridge %d vlan %u device %d",
					   vpls->name, &d->mac, want.svi, want.br, want.vid,
					   want.dev);
		}
		zsvc_real_place(d, &d->cur);
		d->bound = true;
	}
	zsvc_real_addrs(&d->cur, d->pass_addrs);
	/* a device is held at once, it takes frames only once its filter can be named */
	if (d->pass_device && d->cur.routes &&
	    (d->pass_role == ZSVC_VRRP_MASTER || zsvc_delivery_backup(d)))
		(void)zsvc_real_handle(d, &d->cur);
}

/*
 * One part of an external-vrrp set: serving or not by the rule of
 * zsvc_part_owned(). A part with no device of its MAC has nothing to hold
 * off and wants no delivery.
 */
static void zsvc_delivery_part(const struct zsvc_vpls *vpls, struct interface *svi,
			       const struct zsvc_adv_part *part)
{
	enum zsvc_adv_state owned;
	struct interface *dev;
	char why[160];
	uint present;

	owned = zsvc_part_owned(svi, part, &dev, &present, why, sizeof(why));
	if (owned == ZSVC_ADV_NO_DEVICE)
		return;
	/* the node that has the addresses serves, and no other says what it is */
	zsvc_delivery_want(zsvc_delivery_get(vpls, &part->mac), dev, true, false,
			   owned == ZSVC_ADV_ADVERTISED ? ZSVC_VRRP_MASTER : ZSVC_VRRP_INITIALIZE,
			   true);
}

/*
 * The devices of a vrrp set's instances: each is held while its instance
 * is not master, also that of a backup that routes for the MAC. A device that carries a part's MAC has the entry and the
 * filter too; the address-less carrier of the advertisements (3.11) only
 * protodown. Serving is the master's report alone, with the device up by
 * the operator and in the SVI's VRF: no state of protodown decides it.
 */
static void zsvc_delivery_vrrp(const struct zsvc_vpls *vpls, struct interface *svi,
			       const struct zsvc_anycast *set)
{
	struct zsvc_vrrp_devs insts[2];
	uint n = zsvc_vrrp_instances(set, insts);
	struct zsvc_delivery *d;
	char why[160];

	for (uint i = 0; i < n; i++) {
		enum zsvc_vrrp_state role = zsvc_vrrp_state(set, insts[i].family, why, sizeof(why));

		for (uint j = 0; j < insts[i].n; j++) {
			const struct ethaddr *mac = insts[i].macs[j];
			/* a vrrp set is never on the SVI (YANG must) */
			struct interface *dev = zsvc_set_device(svi, false, mac);
			bool part = (set->has4 && !memcmp(mac, &set->mac4, ETH_ALEN)) ||
				    (set->has6 && !memcmp(mac, &set->mac6, ETH_ALEN));

			if (!dev)
				continue;
			d = zsvc_delivery_get(vpls, mac);
			zsvc_delivery_want(d, dev, part, true, role,
					   if_is_up(dev) && dev->vrf == svi->vrf);
			d->pass_standby = d->pass_standby || set->standby_forwarding;
			if (set->has4 && !memcmp(mac, &set->mac4, ETH_ALEN)) {
				d->pass_ipv4 = true;
				for (uint k = 0; k < darr_len(set->addr4); k++)
					zsvc_delivery_addr(d, vpls, svi, AF_INET, &set->addr4[k]);
			}
			if (set->has6 && !memcmp(mac, &set->mac6, ETH_ALEN)) {
				for (uint k = 0; k < darr_len(set->addr6); k++)
					zsvc_delivery_addr(d, vpls, svi, AF_INET6, &set->addr6[k]);
				if (set->has_ll)
					zsvc_delivery_addr(d, vpls, svi, AF_INET6, &set->ll);
			}
		}
	}
}

/* Whether a set of the bridge domain, all-active ones aside, has mac. */
static bool zsvc_vpls_has_mac(const struct zsvc_vpls *vpls, const struct ethaddr *mac)
{
	const struct zsvc_anycast *set;

	darr_foreach_p (vpls->anycasts, set) {
		struct zsvc_vrrp_devs insts[2];
		uint n;

		if (set->redundancy == ZSVC_ALL_ACTIVE)
			continue;
		if ((set->has4 && !memcmp(mac, &set->mac4, ETH_ALEN)) ||
		    (set->has6 && !memcmp(mac, &set->mac6, ETH_ALEN)))
			return true;
		/* the carrier of the advertisements can be no part's */
		n = set->redundancy == ZSVC_VRRP ? zsvc_vrrp_instances(set, insts) : 0;
		for (uint i = 0; i < n; i++)
			for (uint j = 0; j < insts[i].n; j++)
				if (!memcmp(mac, insts[i].macs[j], ETH_ALEN))
					return true;
	}
	return false;
}

/* Whether a vrrp set of the bridge domain has the address, of whatever length */
static bool zsvc_vpls_vrrp_addr(const struct zsvc_vpls *vpls, const struct prefix *p)
{
	const struct zsvc_anycast *set;

	darr_foreach_p (vpls->anycasts, set)
		if (set->redundancy == ZSVC_VRRP && zsvc_set_has_addr(set, p))
			return true;
	return false;
}

bool zebra_services_has_addr(const struct interface *ifp, const struct prefix *p)
{
	struct zsvc_real *r;

	for (r = zsvc_dev_real_next(ifp->ifindex, NULL); r;
	     r = zsvc_dev_real_next(ifp->ifindex, r)) {
		const struct zsvc_vpls *vpls;

		if (!zsvc_real_is_cur(r) || !r->vrrp)
			continue;
		vpls = zsvc_vpls_find(r->d->vpls);
		if (vpls && strmatch(r->d->tenant, zsvc_vpls_tenant(vpls)) &&
		    zsvc_vpls_vrrp_addr(vpls, p))
			return true;
	}
	return false;
}

/*
 * An address of the bridge domain's vrrp sets on d's device that is for another
 * one: from before a change of the MACs that zebra was not there for, or put there
 * by somebody else. It is zebra's from now on, and as nobody asks for it here it
 * goes with the pass (zsvc_kobj_release()).
 */
static void zsvc_delivery_stray_addrs(const struct zsvc_delivery *d, const struct zsvc_vpls *vpls)
{
	struct interface *ifp = d->cur.vrrp ? zsvc_if_lookup(d->cur.dev) : NULL;
	struct connected *c;

	if (!ifp)
		return;
	frr_each (if_connected, ifp->connected, c) {
		struct zsvc_kobj key = { .kind = ZSVC_KA,
					 .ifindex = ifp->ifindex,
					 .addr = *c->address };
		struct zsvc_addr_on on;
		struct zsvc_kobj *o;
		bool own = false;

		if (!CHECK_FLAG(c->conf, ZEBRA_IFC_REAL) || !zsvc_vpls_vrrp_addr(vpls, c->address))
			continue;
		for (uint i = 0; i < darr_len(d->cur.a) && !own; i++)
			own = zsvc_addr_same(&d->cur.a[i].p, c->address);
		if (own)
			continue;
		o = zsvc_kobj_get(&key);
		on = zsvc_addr_on(o, ifp);
		if (zsvc_addr_is_stray(&on))
			o->claimed = true;
	}
}

/*
 * What the bridge domain's MACs want in this pass. A bridge domain without
 * binding retires its deliveries' realizations: they stop serving where
 * they were. One whose MAC no set has any longer goes, with a binding or
 * without: what zebra holds is always a configured set's.
 */
static void zsvc_delivery_eval(struct zsvc_vpls *vpls)
{
	struct interface *svi = zsvc_vpls_svi(vpls);
	struct zsvc_delivery *d;

	if (!svi) {
		for (d = zsvc_vpls_delivery_next(vpls, NULL); d;
		     d = zsvc_vpls_delivery_next(vpls, d)) {
			if (!zsvc_vpls_has_mac(vpls, &d->mac))
				continue;
			d->seen = true;
			zsvc_delivery_retire(d);
		}
		return;
	}
	for (uint idx = 0; idx < darr_len(vpls->anycasts); idx++) {
		const struct zsvc_anycast *set = &vpls->anycasts[idx];
		struct zsvc_adv_part part = {};
		enum zsvc_adv_state state6;

		/* every node serves an all-active set: nothing to hold off */
		if (set->redundancy == ZSVC_ALL_ACTIVE)
			continue;
		if (set->redundancy == ZSVC_VRRP) {
			zsvc_delivery_vrrp(vpls, svi, set);
			continue;
		}
		part.on_svi = vpls->svi_anycast == (int)idx;
		part.redundancy = set->redundancy;
		part.set = set;
		if (set->has4) {
			part.family = AF_INET;
			part.mac = set->mac4;
			part.a4 = set->addr4;
			part.n = darr_len(set->addr4);
			zsvc_delivery_part(vpls, svi, &part);
		}
		if (set->has6) {
			zsvc_set_part6(vpls, svi, idx, &part, &state6);
			zsvc_delivery_part(vpls, svi, &part);
		}
	}
	for (d = zsvc_vpls_delivery_next(vpls, NULL); d; d = zsvc_vpls_delivery_next(vpls, d))
		if (d->seen) {
			zsvc_delivery_bind(d, vpls);
			zsvc_delivery_stray_addrs(d, vpls);
		}
}

/*
 * The received routes of d's MAC, classified anew once its delivery
 * changed: the serving node's install on a node that does not serve, and
 * are refused quietly on one that serves.
 */
static void zsvc_delivery_reclassify(struct zsvc_delivery *d)
{
	struct zebra_evpn *zevpn = d->vni ? zebra_evpn_lookup(d->vni) : NULL;

	if (!d->changed)
		return;
	d->changed = false;
	if (zevpn)
		zebra_evpn_rcv_owner_changed(zevpn, &d->mac, NULL);
	/* what is advertised of the MAC follows the same steps */
	if (d->vni)
		zebra_evpn_adv_schedule_vni(d->vni, true);
}

/*
 * Whether the filter o drops frames to mac, or may do so: an answer is missing,
 * or what is at the key is no filter as zebra writes it, but for one that says
 * that it is about another MAC.
 */
static bool zsvc_f_may_drop(const struct zsvc_kobj *o, const struct ethaddr *mac)
{
	if (o->req.op && !memcmp(&o->op_mac, mac, ETH_ALEN))
		return true;
	switch (o->seen) {
	case ZSVC_K_UNKNOWN:
		return !memcmp(&o->mac, mac, ETH_ALEN);
	case ZSVC_K_IN:
		return !memcmp(&o->seen_mac, mac, ETH_ALEN);
	case ZSVC_K_OTHER:
		return is_zero_mac(&o->seen_mac) || !memcmp(&o->seen_mac, mac, ETH_ALEN);
	case ZSVC_K_OUT:
		break;
	}
	return false;
}

/* The same for all filters of zebra's on ifindex, whoever they are of */
static bool zsvc_tc_drops(ifindex_t ifindex, const struct ethaddr *mac)
{
	struct zsvc_kobj *o;

	for (o = zsvc_filter_next(ifindex, NULL); o; o = zsvc_filter_next(ifindex, o))
		if (zsvc_f_may_drop(o, mac))
			return true;
	return false;
}

/*
 * What this node established of d (enum zsvc_mac_delivery), from the
 * confirmed objects of its current realization and the device's state:
 * the one answer to whether the node attracts traffic for the MAC. The
 * advertisement of the MAC and its addresses and the refusal of a peer's
 * route follow it. The node is ready only while it serves, the bridge's own
 * entry is in, no filter for the MAC is in the way and the device is up and
 * not protodown, for zebra's reason or another's. Only then a peer's route is
 * refused. Before that it is let in: its row has the key of the entry and
 * waits beneath it, whoever writes the key has both. An entry that somebody
 * deletes is put again, and the node stays ready unless the kernel refuses.
 */
static enum zsvc_mac_delivery zsvc_delivery_state(const struct zsvc_delivery *d)
{
	const struct zsvc_kobj *f;
	const struct zfdb_gw *e;
	struct interface *dev;
	bool f_out;

	if (!d->bound)
		return d->pass_routes ? ZSVC_MAC_PENDING : ZSVC_MAC_NOT_DELIVERED;
	if (!d->cur.routes)
		return ZSVC_MAC_NOT_DELIVERED;
	if (!d->cur.handle)
		return ZSVC_MAC_PENDING;
	f = zsvc_real_f(&d->cur);
	e = zsvc_real_e(&d->cur, &d->mac);
	if (!e || e->word != ZFDB_GW_ON || e->known == ZFDB_GW_OUT)
		return ZSVC_MAC_HELD;
	/* the kernel may hold an entry whose put has no answer yet */
	if (e->known != ZFDB_GW_IN)
		return ZSVC_MAC_ENTRY;
	if (f && f->want && zsvc_kobj_confirmed(f))
		return ZSVC_MAC_HELD;
	f_out = f && !f->want && zsvc_kobj_confirmed(f) && !zsvc_tc_drops(d->cur.svi, &d->mac);
	/* the frames pass the bridge first */
	if (f_out && zsvc_above(d, d->cur.br))
		f_out = zebra_tc_filters_known_on(d->cur.br) && !zsvc_tc_drops(d->cur.br, &d->mac);
	dev = d->cur.dev ? zsvc_if_lookup(d->cur.dev) : NULL;
	if (d->goal == ZSVC_GOAL_SERVING && f_out && dev && zsvc_if_up(dev))
		return ZSVC_MAC_READY;
	return ZSVC_MAC_ENTRY;
}

/*
 * The state of the delivery of mac in vpls. NOT_DELIVERED if there is
 * none: for a set with a standby that has a device of the MAC, the pass
 * that makes it has not run yet.
 */
static enum zsvc_mac_delivery zsvc_delivery_lookup(const struct zsvc_vpls *vpls,
						   const struct ethaddr *mac)
{
	const struct zsvc_delivery *d = zsvc_delivery_find(vpls, mac);

	return d ? zsvc_delivery_state(d) : ZSVC_MAC_NOT_DELIVERED;
}

enum zsvc_mac_delivery zsvc_vni_mac_delivery(vni_t vni, const struct ethaddr *mac)
{
	const struct zsvc_vni_mac *key = zsvc_vni_mac_find(vni, mac);
	struct zsvc_delivery **i;

	if (!key)
		return ZSVC_MAC_NOT_DELIVERED;
	darr_foreach_p (key->deliveries, i) {
		enum zsvc_mac_delivery st = zsvc_delivery_state(*i);

		if (st != ZSVC_MAC_NOT_DELIVERED)
			return st;
	}
	return ZSVC_MAC_NOT_DELIVERED;
}


/*
 * Whether ifindex is the SVI of a bridge domain, or the bridge under one:
 * zebra's filters there are its own.
 */
static bool zsvc_tc_on_svi(ifindex_t ifindex)
{
	return zsvc_svi_vpls_next(ifindex, NULL) || zsvc_br_vpls_next(ifindex, NULL);
}

/* zsvc_tc_replacing() for the filters on ifindex */
static bool zsvc_tc_replaced_on(ifindex_t ifindex, const struct zsvc_kobj *o)
{
	struct zsvc_kobj *i;

	for (i = zsvc_filter_next(ifindex, NULL); i; i = zsvc_filter_next(ifindex, i))
		if (i != o && i->claimed && i->want && zsvc_f_may_drop(o, &i->mac) &&
		    !zsvc_kobj_confirmed(i))
			return true;
	return false;
}

/*
 * Whether another filter zebra wants in on o's SVI, or on one above it, drops
 * o's MAC and is not confirmed in yet: o is the protection until it is.
 */
static bool zsvc_tc_replacing(const struct zsvc_kobj *o)
{
	struct zsvc_vpls *vpls;

	if (zsvc_tc_replaced_on(o->ifindex, o))
		return true;
	/* the frames for an SVI above the bridge pass the filters of the bridge */
	for (vpls = zsvc_br_vpls_next(o->ifindex, NULL); vpls;
	     vpls = zsvc_br_vpls_next(o->ifindex, vpls))
		if (zsvc_tc_replaced_on(vpls->binding.svi_ifindex, o))
			return true;
	return false;
}

/* Whether o may hold frames back from d, which has not come to its own filter yet */
static bool zsvc_tc_holds_back(const struct zsvc_delivery *d, const struct zsvc_kobj *o)
{
	return d->bound && !d->filter_due &&
	       (d->cur.svi == o->ifindex || zsvc_above(d, o->ifindex)) &&
	       zsvc_f_may_drop(o, &d->mac);
}

/* The same of any delivery behind o, standby: whose set lets a backup route */
static bool zsvc_tc_holds_any_back(const struct zsvc_kobj *o, bool standby)
{
	struct zsvc_real *r;

	for (r = zsvc_svi_real_next(o->ifindex, NULL); r; r = zsvc_svi_real_next(o->ifindex, r))
		if (zsvc_real_is_cur(r) && (!standby || r->d->pass_standby) &&
		    zsvc_tc_holds_back(r->d, o))
			return true;
	/* o is on a bridge: those with their SVI above it */
	for (r = zsvc_br_real_next(o->ifindex, NULL); r; r = zsvc_br_real_next(o->ifindex, r))
		if (zsvc_real_is_cur(r) && (!standby || r->d->pass_standby) &&
		    zsvc_tc_holds_back(r->d, o))
			return true;
	return false;
}

/*
 * Whether o may hold frames back from a gateway that has not come to its own
 * filter yet: it is let go behind the same steps (zsvc_real_drive()).
 */
static bool zsvc_tc_early(const struct zsvc_kobj *o)
{
	return zsvc_tc_holds_any_back(o, false);
}

/*
 * The same for a filter of zebra's own whose delivery has gone, by the
 * configuration or for want of its device: what it had on the bridge is the only
 * protection of the others there until each has its own. Only a backup that may
 * route for the MAC goes by that.
 */
static bool zsvc_tc_early_standby(const struct zsvc_kobj *o)
{
	return zsvc_tc_holds_any_back(o, true);
}

/*
 * Whether a filter that an earlier zebra left waits to be judged. The set it
 * was for can be gone, so the bridge domain of its SVI can be one that the
 * pass has nothing else to do for.
 */
static bool zsvc_tc_left(void)
{
	const struct zsvc_kobj *o;

	if (!zrouter.mgmt_config_ready)
		return false;
	frr_each (zsvc_kobjs_const, &zsvc_kobjs, o)
		if (o->kind == ZSVC_KF && !o->claimed &&
		    (o->seen == ZSVC_K_IN || o->seen == ZSVC_K_OTHER))
			return true;
	return false;
}

/*
 * A filter of zebra's that no delivery wanted in this run, found in the
 * kernel: it goes once the configuration is applied, the kernel's filters
 * are all read and it sits on the SVI of a bridge domain or on the bridge
 * under one, and only once the filters that replace it for its MAC are
 * confirmed in and the gateways behind it are there. One elsewhere is kept
 * until it is judged there. False once nothing of it is left to know.
 */
static bool zsvc_tc_orphan(struct zsvc_kobj *o, struct interface *ifp)
{
	struct zsvc_vpls *vpls;

	if (o->req.op)
		return true;
	if (o->seen == ZSVC_K_UNKNOWN || o->seen == ZSVC_K_OUT)
		return false;
	if (!zrouter.mgmt_config_ready || !zebra_tc_filters_known() ||
	    !zsvc_tc_on_svi(o->ifindex) || zsvc_tc_replacing(o) || zsvc_tc_early(o))
		return true;
	if (IS_ZEBRA_DEBUG_VXLAN && !o->error)
		zlog_debug("frr-services: removing filter 0x%08x of %pEA at preference %u of %s, no set wants it",
			   o->handle, &o->seen_mac, ZEBRA_TC_SVC_PREF, ifp->name);
	/*
	 * Its set went while zebra was away, so nobody has looked after the
	 * bridge's own entry since. Once: a removal that is refused is tried
	 * again, and the entry is judged by then.
	 */
	if (!o->error && o->seen == ZSVC_K_IN)
		for (vpls = zsvc_svi_vpls_next(o->ifindex, NULL); vpls;
		     vpls = zsvc_svi_vpls_next(o->ifindex, vpls))
			zfdb_gw_ask(vpls->binding.br_ifindex, vpls->binding.vid, &o->seen_mac,
				    ZFDB_GW_EV_FILTER_LEFT);
	o->want = 0;
	zsvc_kobj_push(o, ifp);
	return true;
}

/* Whether mac is one of set's: a part's, or a device's of its VRRP instances. */
static bool zsvc_set_has_mac(const struct zsvc_anycast *set, const struct ethaddr *mac)
{
	struct zsvc_vrrp_devs insts[2];
	uint n;

	if ((set->has4 && !memcmp(mac, &set->mac4, ETH_ALEN)) ||
	    (set->has6 && !memcmp(mac, &set->mac6, ETH_ALEN)))
		return true;
	if (set->redundancy != ZSVC_VRRP)
		return false;
	n = zsvc_vrrp_instances(set, insts);
	for (uint i = 0; i < n; i++)
		for (uint j = 0; j < insts[i].n; j++)
			if (!memcmp(mac, insts[i].macs[j], ETH_ALEN))
				return true;
	return false;
}

/* Whether zebra may still change the address p on ifp for a vrrp set that has it no more. */
static bool zsvc_addr_unsettled(const struct interface *ifp, const struct prefix *p)
{
	struct zsvc_kobj key = { .kind = ZSVC_KA, .ifindex = ifp->ifindex, .addr = *p };
	const struct zsvc_kobj *o = zsvc_kobj_find(&key);

	return o && o->claimed && (o->req.op || o->late);
}

/*
 * An object no realization asked for in this pass is released: what zebra
 * wanted there goes, whoever gave up on it, a step, a delivery or a set.
 * False once it can go: its release is settled and no operation of it is
 * outstanding. An address that is released is not zebra's from then on, also
 * when somebody else puts it there. It stays known while its device has a
 * length to remember.
 */
static bool zsvc_kobj_release(struct zsvc_kobj *o, struct interface *ifp)
{
	struct zsvc_addr_on on;
	enum zsvc_release next;

	switch (o->kind) {
	case ZSVC_KF:
		if (!o->claimed)
			return zsvc_tc_orphan(o, ifp);
		if (zsvc_tc_early_standby(o)) {
			if (zsvc_kobj_protects(o))
				zsvc_kobj_push(o, ifp);
			return true;
		}
		break;
	case ZSVC_KA:
		if (!o->claimed)
			return o->seen_len;
		on = zsvc_addr_on(o, ifp);
		next = zsvc_addr_release(&on);
		o->late = on.late;
		switch (next) {
		case ZSVC_RELEASE_WAIT:
			return true;
		case ZSVC_RELEASE_TAKE:
			break;
		case ZSVC_RELEASE_DONE:
			o->claimed = false;
			return o->seen_len;
		}
		break;
	}
	o->want = 0;
	if (!zsvc_kobj_confirmed(o)) {
		zsvc_kobj_push(o, ifp);
		return true;
	}
	/* a filter: an address that is out is done above */
	o->claimed = false;
	return false;
}

/*
 * The outstanding operations are looked at when their time has come
 * (zebra_req_clock.h). One that the kernel has had for long is told of, and it
 * stays out. Of one that the dataplane dropped nothing is known: zebra reads the
 * object back where the kernel can tell and sends again after the backoff.
 */
static void zsvc_kobj_looks(void)
{
	struct zreq_event ev = { .kind = ZREQ_EV_LOOK, .now = zreq_now_ms() };
	struct zsvc_kobj *o;
	char buf[160];

	frr_each (zsvc_kobjs, &zsvc_kobjs, o) {
		uint32_t op = o->req.op;

		if (!op)
			continue;
		ev.look = zreq_track_look(o->track);
		switch (zreq_step(&o->req, &ev)) {
		case ZREQ_IS_LATE:
			zlog_warn("frr-services: request %u, %s, is overdue: the kernel has had it for %d s, still waiting for the answer",
				  op, zsvc_kobj_str(o, o->op_want, buf, sizeof(buf)),
				  ZREQ_LATE_MS / 1000);
			break;
		case ZREQ_LOST:
			zreq_track_leave(&o->track);
			zsvc_kobj_refused(o, ECANCELED);
			o->seen = ZSVC_K_UNKNOWN;
			o->unclear = true;
			if (o->kind == ZSVC_KF)
				zebra_tc_filter_read(o->ifindex);
			continue;
		case ZREQ_NOTHING:
		case ZREQ_DONE:
		case ZREQ_UNCLEAR:
		case ZREQ_REFUSED:
			break;
		}
		zsvc_retry_arm(o->req.look_at);
	}
}

/*
 * After the deliveries drove their realizations: what they want of each
 * device's protodown counts from now on, all at once. A device none asked for
 * is let go.
 */
static void zsvc_dev_sweep(void)
{
	struct zsvc_dev_wish *w;

	frr_each_safe (zsvc_dev_wishes, &zsvc_dev_wishes, w) {
		struct interface *ifp = zsvc_if_lookup(w->ifindex);
		bool asked = w->asked && ifp;
		enum zebra_pd_set want = asked ? w->want : ZEBRA_PD_SET_NONE;

		w->asked = false;
		if (!asked)
			zsvc_dev_wish_free(w);
		if (ifp && ifp->info)
			zebra_if_pd_set(ifp, want);
	}
}

/* The same for the kernel objects: those none asked for are released. */
static void zsvc_kobj_sweep(void)
{
	struct zsvc_kobj *o;

	frr_each_safe (zsvc_kobjs, &zsvc_kobjs, o) {
		struct interface *ifp = zsvc_if_lookup(o->ifindex);
		bool asked = o->asked;

		o->asked = false;
		if (!ifp) {
			zsvc_kobj_device_gone(o);
			continue;
		}
		if (!asked && !zsvc_kobj_release(o, ifp))
			zsvc_kobj_free(o);
	}
}

/* Whether r is another bridge domain's current delivery of d's MAC */
static bool zsvc_delivery_other(const struct zsvc_delivery *d, const struct zsvc_real *r)
{
	return zsvc_real_is_cur(r) && r->d != d && r->routes &&
	       !memcmp(&r->d->mac, &d->mac, ETH_ALEN);
}

/*
 * Another bridge domain's delivery of d's MAC on the same SVI, or on the same bridge
 * and VLAN: both would be one in the kernel. in_pass: that a part wants in the pass
 * that runs. NULL if there is none
 */
static const struct zsvc_real *zsvc_delivery_beside(const struct zsvc_delivery *d, bool in_pass)
{
	ifindex_t svi = d->cur.svi, br = d->cur.br;
	struct zsvc_real *r;

	for (r = zsvc_svi_real_next(svi, NULL); r; r = zsvc_svi_real_next(svi, r))
		if (zsvc_delivery_other(d, r) && (!in_pass || r->d->seen))
			return r;
	for (r = zsvc_vlan_real_next(br, d->cur.vid, NULL); r;
	     r = zsvc_vlan_real_next(br, d->cur.vid, r))
		if (zsvc_delivery_other(d, r) && (!in_pass || r->d->seen))
			return r;
	return NULL;
}

/*
 * Whether no other bridge domain has d's MAC there. Of the pass that runs, one
 * that no part wants any more is still in the list.
 */
static bool zsvc_delivery_alone(const struct zsvc_delivery *d)
{
	return !zsvc_delivery_beside(d, true);
}

/*
 * Whether a filter on ifindex other than d's own may drop the frames to its MAC,
 * for all that is known. The number of a filter says nothing without the device:
 * a VRRP MAC has the same one on the bridge and on each SVI.
 */
static bool zsvc_tc_other_drops(const struct zsvc_delivery *d, ifindex_t ifindex)
{
	const struct zsvc_kobj *own = zsvc_real_f(&d->cur);
	struct zsvc_kobj *o;

	if (!zebra_tc_filters_known_on(ifindex))
		return true;
	for (o = zsvc_filter_next(ifindex, NULL); o; o = zsvc_filter_next(ifindex, o)) {
		if (o == own)
			continue;
		if (zsvc_f_may_drop(o, &d->mac))
			return true;
		/* one that zebra only heard of, and has lost sight of since */
		if (o->seen == ZSVC_K_UNKNOWN && is_zero_mac(&o->mac))
			return true;
	}
	return false;
}

/* The same on the way of the frames: they pass the bridge first */
static bool zsvc_delivery_other_drops(const struct zsvc_delivery *d)
{
	return zsvc_tc_other_drops(d, d->cur.svi) ||
	       (zsvc_above(d, d->cur.br) && zsvc_tc_other_drops(d, d->cur.br));
}

/*
 * Whether the kernel's reverse path filter lets IPv4 packets in on the device,
 * which has no address: any value but 0 drops them all, and the higher one of the
 * device's and of "all" counts. If it does not, why.
 */
static enum zsvc_rpf zsvc_rpf_read(ifindex_t ifindex, char *why, size_t whylen)
{
	const struct interface *dev = zsvc_if_lookup(ifindex);
	const char *const names[] = { "all", dev ? dev->name : "" };
	enum zsvc_rpf rpf = ZSVC_RPF_PASSES;

	for (uint i = 0; i < array_size(names); i++) {
		int value = 0, error = zsvc_sysctl_get("ipv4", names[i], "rp_filter", &value);

		if (error && rpf == ZSVC_RPF_PASSES) {
			snprintfrr(why, whylen, "net.ipv4.conf.%s.rp_filter cannot be read (%s)",
				   names[i], safe_strerror(error));
			rpf = ZSVC_RPF_UNKNOWN;
		} else if (!error && value) {
			snprintfrr(why, whylen,
				   "net.ipv4.conf.%s.rp_filter is %d: a device without an address drops IPv4",
				   names[i], value);
			return ZSVC_RPF_DROPS;
		}
	}
	return rpf;
}

/* What d's current realization is to be in the pass, once all are bound */
static void zsvc_delivery_goal(struct zsvc_delivery *d)
{
	struct zsvc_goal_facts facts = {
		.role = d->pass_role,
		.routes = d->cur.routes,
		.device = d->pass_device,
		.handle = d->cur.handle != 0,
	};
	enum zsvc_goal goal = ZSVC_GOAL_CLOSED;
	char why[160];

	/* what only a backup that forwards has to know */
	if (d->bound && zsvc_delivery_backup(d)) {
		facts.standby_forwarding = true;
		facts.alone = zsvc_delivery_alone(d);
		facts.other_filter = zsvc_delivery_other_drops(d);
		facts.ipv4 = d->pass_ipv4;
		if (facts.ipv4)
			facts.rpf = zsvc_rpf_read(d->cur.dev, why, sizeof(why));
		/* the kernel tells of a change, but not that a file can be read again */
		if (facts.rpf == ZSVC_RPF_UNKNOWN)
			zsvc_retry_arm(zreq_now_ms() + ZSVC_RETRY_MAX_MS);
	}
	d->why = ZSVC_WHY_NO_BACKUP;
	if (d->bound)
		goal = zsvc_goal(&facts, &d->why);
	if ((d->goal == ZSVC_GOAL_SERVING) != (goal == ZSVC_GOAL_SERVING))
		d->changed = true;
	d->goal = goal;
}

/*
 * d ends its realization r. The kernel puts the bridge's own entry without a VLAN
 * into each VLAN as well. So where the bridge has begun to filter by VLAN since,
 * entries of the MAC can stand that no set has asked about and zebra knows nothing
 * of. They are looked after as behind a filter that is left: they go with the
 * pass, unless a set asks for one.
 */
static void zsvc_real_strays(const struct zsvc_delivery *d, const struct zsvc_real *r)
{
	const struct interface *br = zsvc_if_lookup(r->br);
	struct zsvc_vpls *vpls;

	if (!r->routes || r->vid || !br || !br->info ||
	    !IS_ZEBRA_IF_BRIDGE_VLAN_AWARE((const struct zebra_if *)br->info))
		return;
	/* the pass leaves out one without a set, and that is what d's can be now */
	zsvc_vplss_resolve_all();
	for (vpls = zsvc_br_vpls_next(r->br, NULL); vpls; vpls = zsvc_br_vpls_next(r->br, vpls))
		zfdb_gw_ask(r->br, vpls->binding.vid, &d->mac, ZFDB_GW_EV_FILTER_LEFT);
}

/*
 * After a pass over every bridge domain: a delivery no part wanted goes,
 * every other drives its realizations, a retired one that holds nothing
 * more goes, and the objects none asked for are released.
 */
static void zsvc_delivery_sweep(void)
{
	struct zsvc_delivery *d;

	zsvc_kobj_looks();
	frr_each (zsvc_deliveries, &zsvc_deliveries, d)
		if (d->seen)
			zsvc_delivery_goal(d);
	frr_each_safe (zsvc_deliveries, &zsvc_deliveries, d) {
		struct zebra_evpn *zevpn;

		if (d->seen) {
			d->seen = false;
			continue;
		}
		/* gone: the classifier goes by the device rule again */
		zevpn = d->vni ? zebra_evpn_lookup(d->vni) : NULL;
		zsvc_delivery_vni_set(d, 0);
		if (zevpn && d->class != ZSVC_MAC_NOT_DELIVERED)
			zebra_evpn_rcv_owner_changed(zevpn, &d->mac, NULL);
		if (d->bound)
			zsvc_real_strays(d, &d->cur);
		for (uint r = 0; r < darr_len(d->retired); r++)
			zsvc_real_strays(d, d->retired[r]);
		zsvc_delivery_free(d);
	}
	frr_each (zsvc_deliveries, &zsvc_deliveries, d) {
		d->filter_due = false;
		if (d->bound)
			zsvc_real_drive(d, &d->cur, d->goal, true);
	}
	/* what becomes of an old place follows from all current ones */
	frr_each (zsvc_deliveries, &zsvc_deliveries, d) {
		for (uint r = 0; r < darr_len(d->retired); r++)
			zsvc_real_drive(d, d->retired[r], ZSVC_GOAL_CLOSED, false);
		for (uint r = 0; r < darr_len(d->retired);) {
			if (zsvc_real_empty(d, d->retired[r])) {
				zsvc_real_strays(d, d->retired[r]);
				zsvc_real_free(&d->retired[r]);
				darr_remove(d->retired, r);
			} else
				r++;
		}
	}
	/* a filter of one can be in the way of another */
	frr_each (zsvc_deliveries, &zsvc_deliveries, d) {
		enum zsvc_mac_delivery class = zsvc_delivery_state(d);

		if (class != d->class) {
			d->class = class;
			d->changed = true;
		}
		zsvc_delivery_reclassify(d);
	}
	zsvc_dev_sweep();
	zsvc_kobj_sweep();
	/* behind the release of the filters: one that is left begins a record */
	zfdb_gw_pass_ends();
}

/*
 * Whether the filter found at a key of zebra's is zebra's protection for
 * its MAC: it drops, for every protocol, every frame to the whole MAC and
 * matches nothing else. Any other is replaced.
 */
static enum zsvc_kstate zsvc_tc_found(const struct tc_filter *f)
{
	return f->protocol == TC_PROTOCOL_ALL && f->u.flower.action == TC_FLOWER_ACTION_DROP &&
			       f->u.flower.filter_bm == TC_FLOWER_DST_MAC
		       ? ZSVC_K_IN
		       : ZSVC_K_OTHER;
}

/*
 * A filter event: what the kernel holds at a key of zebra's. A filter
 * deleted at zebra's preference that kept zebra's out lets a refused
 * request go again at once.
 */
static int zsvc_tc_filter_event(const struct zebra_tc_filter_event *ev)
{
	static const struct ethaddr any = {};
	const struct tc_filter *f = ev->filter;
	struct zsvc_kobj *o;

	if (f->parent != TC_FILTER_PARENT_CLSACT_INGRESS || f->priority != ZEBRA_TC_SVC_PREF ||
	    ev->chain)
		return 0;
	if (!ev->deleted) {
		struct zsvc_kobj key = { .kind = ZSVC_KF,
					 .ifindex = f->ifindex,
					 .handle = f->handle };

		if (!zsvc_tc_filter_zebras(f) || !zsvc_if_lookup(f->ifindex))
			return 0;
		zsvc_kobj_seen(zsvc_kobj_get(&key), zsvc_tc_found(f),
			       CHECK_FLAG(f->u.flower.filter_bm, TC_FLOWER_DST_MAC)
				       ? &f->u.flower.dst_mac
				       : &any);
		zsvc_irb_devices_schedule();
		return 0;
	}
	/* handle 0: every filter of the preference and protocol */
	for (o = zsvc_filter_next(f->ifindex, NULL); o; o = zsvc_filter_next(f->ifindex, o)) {
		if (!f->handle || o->handle == f->handle)
			zsvc_kobj_seen(o, ZSVC_K_OUT, NULL);
		if (o->error)
			o->retry_at = 0;
	}
	zsvc_irb_devices_schedule();
	return 0;
}

/* The clsact of an SVI was deleted, its filters with it. */
/*
 * A read of the kernel's filters ended, or all are read: what waited for
 * the filters of a device, or of all, goes on.
 */
static int zsvc_tc_reads_done(void)
{
	zsvc_irb_devices_schedule();
	return 0;
}

static int zsvc_tc_ingress_deleted(ifindex_t ifindex)
{
	struct zsvc_kobj *o;

	for (o = zsvc_filter_next(ifindex, NULL); o; o = zsvc_filter_next(ifindex, o))
		zsvc_kobj_seen(o, ZSVC_K_OUT, NULL);
	zsvc_irb_devices_schedule();
	return 0;
}

/*
 * The kernel's answer to one of zebra's filter requests. A failure without
 * an errno is a failure all the same.
 */
static int zsvc_tc_result(const struct zebra_tc_result *r)
{
	struct zsvc_kobj *o;
	int error;

	if (r->sock != ZEBRA_TC_OWNER_ZEBRA ||
	    (r->op != DPLANE_OP_TC_FILTER_ADD && r->op != DPLANE_OP_TC_FILTER_DELETE))
		return 0;
	o = zsvc_kobj_answered(&(struct zsvc_kobj){ .kind = ZSVC_KF,
						    .ifindex = r->ifindex,
						    .handle = r->filter->handle },
			       r->req_id);
	if (!o)
		return 0;
	error = r->done ? 0 : (r->error ?: EIO);
	if (r->op == DPLANE_OP_TC_FILTER_DELETE && error == ENOENT)
		error = 0;
	(void)zsvc_kobj_result(o, error);
	return 0;
}

void zebra_services_addr_result(struct zebra_dplane_ctx *ctx)
{
	bool install = dplane_ctx_get_op(ctx) == DPLANE_OP_ADDR_INSTALL;
	const struct zsvc_kobj key = { .kind = ZSVC_KA,
				       .ifindex = dplane_ctx_get_ifindex(ctx),
				       .addr = *dplane_ctx_get_intf_addr(ctx) };
	struct zsvc_kobj *o = zsvc_kobj_answered(&key, dplane_ctx_get_req_id(ctx));
	enum zreq_verdict verdict;
	bool present = false;
	int error = 0;

	if (!o)
		return;
	if (dplane_ctx_get_status(ctx) != ZEBRA_DPLANE_REQUEST_SUCCESS) {
		error = dplane_ctx_get_errno(ctx) ?: EIO;
		/* already so, and not by this add */
		if (install && error == EEXIST) {
			present = true;
			o->late = false;
		}
		if (present ||
		    (!install && (error == EADDRNOTAVAIL || error == ENOENT || error == ESRCH)))
			error = 0;
	}
	verdict = zsvc_kobj_result(o, error);
	/*
	 * An address that was there already has the flags the kernel gave
	 * it. An IPv6 one zebra has not heard of yet has flags nobody knows:
	 * it is taken as unusable, so it is added again without detection. An
	 * IPv4 address has no detection to know of.
	 */
	if (present && verdict == ZREQ_DONE) {
		struct interface *ifp = zsvc_if_lookup(o->ifindex);
		struct connected *c = ifp ? zsvc_if_addr_find(ifp, &o->addr) : NULL;

		if (c)
			o->seen_flags = c->flags & ZSVC_ADDR_FLAGS;
		else
			o->seen_flags = o->addr.family == AF_INET6 ? ZEBRA_IFA_TENTATIVE : 0;
	}
	/* the delete was of the address with one length */
	if (!install && verdict == ZREQ_DONE) {
		struct interface *ifp = zsvc_if_lookup(o->ifindex);
		const struct connected *left = ifp ? zsvc_if_addr_left(ifp, &o->addr, o->op_len)
						   : NULL;

		if (left) {
			o->seen = ZSVC_K_IN;
			o->seen_len = left->address->prefixlen;
			o->seen_flags = left->flags & ZSVC_ADDR_FLAGS;
		}
	}
}

void zebra_services_addr_seen(struct interface *ifp, const struct prefix *p, bool present,
			      uint32_t flags)
{
	struct zsvc_kobj key = { .kind = ZSVC_KA, .ifindex = ifp->ifindex, .addr = *p };
	struct zsvc_kobj *o = zsvc_kobj_find(&key);
	const struct connected *left = present ? NULL : zsvc_if_addr_left(ifp, p, p->prefixlen);

	if (!o) {
		/* one that is on the wrong device of a vrrp set goes with the pass */
		if (present && IS_ZEBRA_IF_MACVLAN(ifp) &&
		    zsvc_owner_dev(ifp->ifindex) == ZSVC_DEV_VRRP)
			zsvc_irb_devices_schedule();
		return;
	}
	if (left) {
		p = left->address;
		present = true;
		flags = left->flags;
	}
	/*
	 * An add outstanding is contradicted by the address with other flags
	 * than the add gives it, also when the address is there: the result
	 * of the add then tells nothing of its flags.
	 */
	if (o->req.op && o->op_want && present &&
	    (flags & ZSVC_ADDR_FLAGS) != zsvc_addr_added_flags(&o->addr))
		zsvc_kobj_contradicts(o);
	zsvc_kobj_seen(o, present ? ZSVC_K_IN : ZSVC_K_OUT, NULL);
	o->seen_flags = present ? flags & ZSVC_ADDR_FLAGS : 0;
	if (present)
		o->seen_len = p->prefixlen;
	zsvc_irb_devices_schedule();
}

/* zsvc_vrrp_unbind() for the instances of d's bridge domain */
static void zsvc_vrrp_unbind_of(const struct zsvc_delivery *d, ifindex_t ifindex)
{
	struct zsvc_vrrp_inst first = {}, *v;

	strlcpy(first.key.vpls, d->vpls, sizeof(first.key.vpls));
	strlcpy(first.key.tenant, d->tenant, sizeof(first.key.tenant));
	for (v = zsvc_vrrp_insts_find_gteq(&zsvc_vrrp_insts, &first);
	     v && strmatch(v->key.vpls, d->vpls) && strmatch(v->key.tenant, d->tenant);
	     v = zsvc_vrrp_insts_next(&zsvc_vrrp_insts, v))
		if (v->bind.parent == ifindex || v->bind.device == ifindex ||
		    v->bind.device4 == ifindex) {
			v->stale = true;
			v->reported = false;
		}
}

/*
 * The interface a binding names ended for vrrpd: the next pass binds anew with
 * a new generation, also to a device that is made again at the same ifindex or
 * goes on under another name, and vrrpd's report of the old one is void.
 */
static void zsvc_vrrp_unbind(ifindex_t ifindex)
{
	struct zsvc_real *r;

	/* a pass that binds an instance has a delivery on the same SVI for each device of it */
	for (r = zsvc_svi_real_next(ifindex, NULL); r; r = zsvc_svi_real_next(ifindex, r))
		zsvc_vrrp_unbind_of(r->d, ifindex);
	for (r = zsvc_dev_real_next(ifindex, NULL); r; r = zsvc_dev_real_next(ifindex, r))
		zsvc_vrrp_unbind_of(r->d, ifindex);
}

/*
 * ifp left the kernel, and what the kernel had on it went with it: the
 * objects on it go, their operations and observations with them.
 */
void zebra_services_if_gone(struct interface *ifp)
{
	ifindex_t ifindex = ifp->ifindex;
	const struct zsvc_kobj first = { .kind = ZSVC_KF, .ifindex = ifindex };
	struct zsvc_dev_wish *w;
	struct zsvc_real *r;
	struct zsvc_kobj *o;

	if (ifindex == IFINDEX_INTERNAL)
		return;
	zsvc_vrrp_unbind(ifindex);
	while ((r = zsvc_svi_real_next(ifindex, NULL) ?: zsvc_br_real_next(ifindex, NULL)
						      ?: zsvc_dev_real_next(ifindex, NULL))) {
		zsvc_real_leave(r);
		if (r->svi == ifindex)
			r->svi = 0;
		if (r->br == ifindex)
			r->br = 0;
		if (r->dev == ifindex)
			r->dev = 0;
		zsvc_real_place(r->d, r);
	}
	while ((o = zsvc_kobjs_find_gteq(&zsvc_kobjs, &first)) && o->ifindex == ifindex)
		zsvc_kobj_device_gone(o);
	w = zsvc_dev_wish_find(ifindex);
	if (w)
		zsvc_dev_wish_free(w);
	zsvc_irb_devices_schedule();
}

void zebra_services_if_renamed(const struct interface *ifp)
{
	zsvc_vrrp_unbind(ifp->ifindex);
	zsvc_irb_devices_schedule();
}

/*
 * What becomes of the frames for the MAC of a filter whose operation was
 * refused or lost: that goes by what the kernel is known to have at the key.
 */
static const char *zsvc_f_leaves(const struct zsvc_kobj *o)
{
	static const char *const routes = ": this node routes for the MAC";

	switch (o->seen) {
	case ZSVC_K_OUT:
		return routes;
	case ZSVC_K_IN:
		return memcmp(&o->seen_mac, &o->mac, ETH_ALEN)
			       ? routes
			       : ": this node drops the frames for the MAC";
	case ZSVC_K_UNKNOWN:
		/* the filters were read and had none there, and the kernel took none */
		if (o->error_want && !o->unclear && zebra_tc_filters_known_on(o->ifindex))
			return routes;
		break;
	case ZSVC_K_OTHER:
		break;
	}
	return ": this node may drop the frames for the MAC";
}

/* What a refused or lost operation of o leaves, described into buf. */
static void zsvc_kobj_refusal(const struct zsvc_kobj *o, char *buf, size_t len)
{
	const char *leaves = o->kind == ZSVC_KF ? zsvc_f_leaves(o) : "";
	char what[160];

	snprintfrr(buf, len, "the kernel refused %s (%s), retrying%s",
		   zsvc_kobj_str(o, o->error_want, what, sizeof(what)), safe_strerror(o->error),
		   leaves);
}

/* The first refused or lost operation of r's objects, NULL if none. */
static const struct zsvc_kobj *zsvc_real_refused(const struct zsvc_real *r)
{
	const struct zsvc_kobj *o = r->routes ? zsvc_real_f(r) : NULL;

	for (uint k = 0; (!o || !o->error) && k < darr_len(r->a); k++) {
		struct zsvc_kobj key = { .kind = ZSVC_KA, .ifindex = r->dev, .addr = r->a[k].p };

		o = zsvc_kobj_find(&key);
	}
	return o && o->error ? o : NULL;
}

/*
 * Where a request for what waits since the time asked, described into buf.
 * False for one that goes the usual way.
 */
static bool zsvc_wait_shown(const char *what, const struct zreq_look *look, int64_t asked,
			    char *buf, size_t len)
{
	int64_t now = zreq_now_ms();

	if (now - asked < ZREQ_LATE_MS)
		return false;
	if (look->place == ZREQ_QUEUED)
		snprintfrr(buf, len,
			   "%s is queued behind other work of zebra for %" PRId64
			   " s, the kernel has not got it yet",
			   what, (now - asked) / 1000);
	else if (now - look->sent >= ZREQ_LATE_MS)
		snprintfrr(buf, len,
			   "the kernel has not answered for %" PRId64 " s about %s, zebra waits",
			   (now - look->sent) / 1000, what);
	else
		return false;
	return true;
}

/* The first of r's requests that waits for long, described into buf */
static bool zsvc_real_waits(const struct zsvc_real *r, const struct ethaddr *mac, char *buf,
			    size_t len)
{
	const struct zsvc_kobj *o = r->routes ? zsvc_real_f(r) : NULL;
	const struct zfdb_gw *e = r->routes ? zsvc_real_e(r, mac) : NULL;
	const struct interface *br = zsvc_if_lookup(r->br);
	struct zreq_look look;
	char what[160];

	for (uint k = 0;; k++) {
		if (o && o->req.op) {
			look = zreq_track_look(o->track);
			zsvc_kobj_str(o, o->op_want, what, sizeof(what));
			if (zsvc_wait_shown(what, &look, o->req.asked, buf, len))
				return true;
		}
		if (k == darr_len(r->a))
			break;
		o = zsvc_kobj_find(&(struct zsvc_kobj){
			.kind = ZSVC_KA, .ifindex = r->dev, .addr = r->a[k].p });
	}
	if (!e || !br || e->wait || e->err || e->word == ZFDB_GW_NONE ||
	    e->known == (e->word == ZFDB_GW_ON ? ZFDB_GW_IN : ZFDB_GW_OUT))
		return false;
	look = zfdb_gw_look(r->br, r->vid, mac);
	snprintfrr(what, sizeof(what), "the bridge's own entry for %pEA %s %s vlan %u", mac,
		   e->word == ZFDB_GW_ON ? "onto" : "off", br->name, r->vid);
	return zsvc_wait_shown(what, &look, e->since / 1000, buf, len);
}

/*
 * An address of a serving realization that the kernel holds but does not
 * use, or would test again at a link up (zsvc_addr_usable()): the steps
 * after it wait while zebra adds it again. NULL if none.
 */
static const struct zsvc_kobj *zsvc_real_unusable(const struct zsvc_real *r)
{
	for (uint k = 0; k < darr_len(r->a); k++) {
		struct zsvc_kobj key = { .kind = ZSVC_KA, .ifindex = r->dev, .addr = r->a[k].p };
		const struct zsvc_kobj *o = zsvc_kobj_find(&key);

		if (o && o->want && o->seen == ZSVC_K_IN &&
		    !zsvc_addr_usable(&o->addr, o->seen_flags, true))
			return o;
	}
	return NULL;
}

/*
 * What a delivery of the set's MACs has to tell, described into buf: a
 * step the kernel refused, of the current realization, of a retired one
 * or of the address-less carrier, and what it leaves; a request that waits
 * for long, in zebra's queue or for the kernel's answer; an address of the
 * serving realization the kernel does not use, which the steps after it
 * wait for; or else an address added as a host address for want of a
 * subnet that holds it.
 */
static bool zsvc_delivery_detail(const struct zsvc_vpls *vpls, const struct zsvc_anycast *set,
				 char *buf, size_t len)
{
	const struct zsvc_addr *host = NULL;
	struct interface *host_dev = NULL;
	struct zsvc_delivery *d;

	for (d = zsvc_vpls_delivery_next(vpls, NULL); d; d = zsvc_vpls_delivery_next(vpls, d)) {
		struct zsvc_real *r;

		if (!zsvc_set_has_mac(set, &d->mac))
			continue;
		for (r = zsvc_real_next(d, NULL); r; r = zsvc_real_next(d, r)) {
			const struct zsvc_kobj *o = zsvc_real_refused(r);
			const struct zfdb_gw *e = r->routes ? zsvc_real_e(r, &d->mac) : NULL;
			struct interface *held = r->vrrp && r->dev ? zsvc_if_lookup(r->dev) : NULL;

			if (o) {
				zsvc_kobj_refusal(o, buf, len);
				return true;
			}
			if (e && e->err) {
				struct interface *br = zsvc_if_lookup(r->br);
				const char *name = br ? br->name : "a device that is gone";

				if (e->word == ZFDB_GW_OFF)
					snprintfrr(buf, len,
						   "the kernel refused to take the bridge's own entry for %pEA off %s vlan %u (%s), retrying: the bridge goes on delivering the MAC to this node",
						   &d->mac, name, r->vid, safe_strerror(e->err));
				else
					snprintfrr(buf, len,
						   "the kernel refused the bridge's own entry for %pEA onto %s vlan %u (%s), retrying: the bridge does not deliver the MAC to this node",
						   &d->mac, name, r->vid, safe_strerror(e->err));
				return true;
			}
			if (held && held->info && zebra_if_pd_trouble(held, buf, len))
				return true;
			if (zsvc_real_waits(r, &d->mac, buf, len))
				return true;
			if (r != &d->cur || d->goal != ZSVC_GOAL_SERVING)
				continue;
			o = zsvc_real_unusable(r);
			if (o) {
				struct interface *dev = zsvc_if_lookup(r->dev);

				snprintfrr(buf, len,
					   "%pFX on %s %s: zebra adds it again without duplicate address detection, the steps after it wait",
					   &o->addr, dev ? dev->name : "the device",
					   CHECK_FLAG(o->seen_flags, ZEBRA_IFA_DADFAILED)
						   ? "failed duplicate address detection"
					   : CHECK_FLAG(o->seen_flags, ZEBRA_IFA_TENTATIVE)
						   ? "is tentative"
						   : "is under duplicate address detection");
				return true;
			}
			if (host)
				continue;
			for (uint k = 0; k < darr_len(r->a) && !host; k++)
				if (r->a[k].full) {
					host = &r->a[k];
					host_dev = zsvc_if_lookup(r->dev);
				}
		}
	}
	if (host) {
		snprintfrr(buf, len,
			   "%pFX is on %s as a host address: no unique address and no address of the SVI holds it",
			   &host->p, host_dev ? host_dev->name : "the device");
		return true;
	}
	return false;
}

/* What a backup of a vrrp set does with what is sent to a virtual MAC */
enum zsvc_standby {
	ZSVC_STANDBY_CLOSED,
	ZSVC_STANDBY_OPENING,
	ZSVC_STANDBY_FORWARDING,
	ZSVC_STANDBY_BLOCKED,
};

static const char *const zsvc_standby_names[] = {
	[ZSVC_STANDBY_CLOSED] = "closed",
	[ZSVC_STANDBY_OPENING] = "opening",
	[ZSVC_STANDBY_FORWARDING] = "forwarding",
	[ZSVC_STANDBY_BLOCKED] = "blocked",
};

/*
 * The failed operation of o, described into buf. What becomes of the frames is not
 * for one object to say, and what the kernel holds may not be known.
 */
static void zsvc_standby_failure(const struct zsvc_kobj *o, char *buf, size_t len)
{
	const char *known = o->seen == ZSVC_K_UNKNOWN ? ", whether it is there is not known" : "";
	char what[160];

	zsvc_kobj_str(o, o->error_want, what, sizeof(what));
	/* the dataplane dropped it, the kernel has said nothing */
	if (o->error == ECANCELED)
		snprintfrr(buf, len, "the request for %s was lost, asking again%s", what, known);
	else
		snprintfrr(buf, len, "the kernel refused %s (%s), retrying%s", what,
			   safe_strerror(o->error), known);
}

/* A filter in front of d that is not its own and whose removal has failed. NULL if none */
static const struct zsvc_kobj *zsvc_standby_other_stays(const struct zsvc_delivery *d)
{
	const struct zsvc_kobj *own = zsvc_real_f(&d->cur);
	const ifindex_t on[] = { d->cur.svi, d->cur.br };
	struct zsvc_kobj *o;

	for (uint i = 0; i < array_size(on); i++)
		for (o = zsvc_filter_next(on[i], NULL); o; o = zsvc_filter_next(on[i], o))
			if (o != own && o->error && !o->error_want && zsvc_f_may_drop(o, &d->mac))
				return o;
	return NULL;
}

/* Where another bridge domain has d's MAC, into buf. False: none has it any more */
static bool zsvc_standby_not_alone(const struct zsvc_delivery *d, char *buf, size_t len)
{
	/* the first one is on the same SVI if any is */
	const struct zsvc_real *other = zsvc_delivery_beside(d, false);
	bool same_svi = other && other->svi == d->cur.svi;

	snprintfrr(buf, len, "another bridge domain has %pEA on the same %s", &d->mac,
		   same_svi ? "SVI" : "bridge and VLAN");
	return other != NULL;
}

/* Why a backup is closed that may route for d's MAC, into buf. False: for nothing that lasts */
static bool zsvc_standby_closed_why(const struct zsvc_delivery *d, const struct zsvc_known *known,
				    char *buf, size_t len)
{
	const struct zsvc_kobj *o;
	size_t n;

	switch (d->why) {
	case ZSVC_WHY_NOTHING:
	case ZSVC_WHY_NO_BACKUP:
	case ZSVC_WHY_HANDLE:
		return false;
	case ZSVC_WHY_DEVICE:
		snprintfrr(buf, len, "the device of %pEA is down or not in the VRF of the SVI",
			   &d->mac);
		break;
	case ZSVC_WHY_NOT_ALONE:
		if (!zsvc_standby_not_alone(d, buf, len))
			return false;
		break;
	case ZSVC_WHY_RPF:
	case ZSVC_WHY_RPF_UNKNOWN:
		if (zsvc_rpf_read(d->cur.dev, buf, len) == ZSVC_RPF_PASSES)
			return false;
		break;
	case ZSVC_WHY_OTHER_FILTER:
		o = zsvc_standby_other_stays(d);
		if (!o)
			return false;
		zsvc_standby_failure(o, buf, len);
		break;
	}
	o = zsvc_real_f(&d->cur);
	n = strlen(buf);
	if (known->filter_refused && n + 2 < len) {
		snprintfrr(buf + n, len - n, "; ");
		zsvc_standby_failure(o, buf + n + 2, len - n - 2);
	}
	return true;
}

/*
 * What this node, a backup for one family of a vrrp set, does with the frames to
 * the family's MAC that its own hosts send, and if it is blocked why, into buf.
 */
static enum zsvc_standby zsvc_standby_state(const struct zsvc_vpls *vpls,
					    const struct zsvc_anycast *set, bool ipv6, char *buf,
					    size_t len)
{
	const struct zsvc_delivery *d = zsvc_delivery_find(vpls, ipv6 ? &set->mac6 : &set->mac4);
	struct zsvc_known known = {};
	const struct zsvc_kobj *f;
	const struct zfdb_gw *e;

	buf[0] = '\0';
	if (!set->standby_forwarding)
		return ZSVC_STANDBY_CLOSED;
	if (!d || !d->bound)
		return ZSVC_STANDBY_OPENING;
	f = zsvc_real_f(&d->cur);
	e = zsvc_real_e(&d->cur, &d->mac);
	zsvc_real_failures(d, &d->cur, d->goal, &known);
	if (d->goal != ZSVC_GOAL_FORWARDING)
		return zsvc_standby_closed_why(d, &known, buf, len) ? ZSVC_STANDBY_BLOCKED
								    : ZSVC_STANDBY_OPENING;
	if (known.filter_stays) {
		zsvc_standby_failure(f, buf, len);
		return ZSVC_STANDBY_BLOCKED;
	}
	if (known.entry_refused) {
		const struct interface *br = zsvc_if_lookup(d->cur.br);

		snprintfrr(buf, len,
			   "the kernel refused the bridge's own entry for %pEA onto %s vlan %u (%s), retrying",
			   &d->mac, br ? br->name : "a device that is gone", d->cur.vid,
			   safe_strerror(e->err));
		return ZSVC_STANDBY_BLOCKED;
	}
	if (e && e->word == ZFDB_GW_ON && e->known == ZFDB_GW_IN && f && !f->want &&
	    zsvc_kobj_confirmed(f) && !zsvc_delivery_other_drops(d))
		return ZSVC_STANDBY_FORWARDING;
	return ZSVC_STANDBY_OPENING;
}

/*
 * What a backup that may route has to tell beside the way of the frames: an address
 * of the set that does not leave the device, or the device's protodown.
 */
static bool zsvc_standby_beside(const struct zsvc_vpls *vpls, const struct zsvc_anycast *set,
				bool ipv6, char *buf, size_t len)
{
	const struct zsvc_delivery *d = zsvc_delivery_find(vpls, ipv6 ? &set->mac6 : &set->mac4);
	const struct interface *dev = d && d->bound ? zsvc_if_lookup(d->cur.dev) : NULL;

	if (!dev)
		return false;
	for (uint k = 0; k < darr_len(d->cur.a); k++) {
		struct zsvc_kobj key = { .kind = ZSVC_KA,
					 .ifindex = d->cur.dev,
					 .addr = d->cur.a[k].p };
		const struct zsvc_kobj *o = zsvc_kobj_find(&key);

		/* one MAC of both families has the addresses of both */
		if (o && o->error && o->addr.family == (ipv6 ? AF_INET6 : AF_INET)) {
			zsvc_standby_failure(o, buf, len);
			return true;
		}
	}
	return dev->info && zebra_if_pd_trouble(dev, buf, len);
}

/*
 * What one family of the set, with this node as its backup, has to tell: what keeps
 * it from routing, and beside that its device. False if nothing.
 */
static bool zsvc_standby_told(const struct zsvc_vpls *vpls, const struct zsvc_anycast *set,
			      bool ipv6, char *buf, size_t len)
{
	bool blocked = zsvc_standby_state(vpls, set, ipv6, buf, len) == ZSVC_STANDBY_BLOCKED;
	char beside[240];

	if (!zsvc_standby_beside(vpls, set, ipv6, beside, sizeof(beside)))
		return blocked;
	if (!blocked)
		buf[0] = '\0';
	strlcat(buf, blocked ? "; " : "", len);
	strlcat(buf, beside, len);
	return true;
}

/*
 * The text of the show on a vrrp set: why the first family in initialize is there. With
 * a backup that may route and has something to tell, each family by its name. False
 * if there is nothing to tell.
 */
static bool zsvc_vrrp_detail(const struct zsvc_vpls *vpls, const struct zsvc_anycast *set,
			     char *buf, size_t len)
{
	bool standby = false;
	char why[2][640];
	size_t n = 0;

	for (int ipv6 = 0; ipv6 < 2; ipv6++) {
		enum zsvc_vrrp_state state;

		why[ipv6][0] = '\0';
		if (!(ipv6 ? set->has6 : set->has4))
			continue;
		state = zsvc_vrrp_state(set, ipv6 ? AF_INET6 : AF_INET, why[ipv6],
					sizeof(why[ipv6]));
		if (state == ZSVC_VRRP_INITIALIZE)
			continue;
		if (state == ZSVC_VRRP_BACKUP && set->standby_forwarding &&
		    zsvc_standby_told(vpls, set, ipv6, why[ipv6], sizeof(why[ipv6])))
			standby = true;
		else
			why[ipv6][0] = '\0';
	}
	if (!standby)
		return strlcpy(buf, why[0][0] ? why[0] : why[1], len) != 0;
	for (int ipv6 = 0; ipv6 < 2 && n < len; ipv6++)
		if (why[ipv6][0])
			n += snprintfrr(buf + n, len - n, "%s%s: %s", n ? "; " : "",
					ipv6 ? "IPv6" : "IPv4", why[ipv6]);
	return true;
}

/* zebra stops: the kernel keeps the deliveries' entries, filters and holds */
static void zsvc_delivery_terminate(void)
{
	struct zsvc_delivery *d;
	struct zsvc_dev_wish *w;
	struct zsvc_kobj *o;

	while ((d = zsvc_deliveries_first(&zsvc_deliveries)))
		zsvc_delivery_free(d);
	zsvc_vni_macs_fini(&zsvc_vni_macs);
	while ((o = zsvc_kobjs_first(&zsvc_kobjs)))
		zsvc_kobj_free(o);
	while ((w = zsvc_dev_wishes_first(&zsvc_dev_wishes)))
		zsvc_dev_wish_free(w);
	event_cancel(&zsvc_retry_ev);
}

/* mgmtd applied the configuration: the filters found before it are judged. */
void zebra_services_config_ready(void)
{
	if (zsvc_kobjs_count(&zsvc_kobjs))
		zsvc_irb_devices_schedule_run();
}

/*
 * The pass over the devices of every IRB: who sends its router
 * advertisements, and what the deliveries of its sets' MACs drive the
 * kernel to. It runs after anything that can move them: a commit of a
 * bridge domain or its tenant, any link, address, bridge VLAN or tunnel
 * notification of the kernel (rib_process_dplane_results()), the result
 * of a request of a delivery, and a retry. EVPN has no part in it.
 */
static void zsvc_irb_devices_run(struct event *ev)
{
	struct zsvc_vpls *vpls;

	if (!zsvc_irb_devices_used())
		return;
	if (ev && zsvc_irb_devices_waits && zebra_rib_dplane_results_count()) {
		zsvc_irb_devices_waits--;
		event_add_event(zrouter.master, zsvc_irb_devices_run, NULL, 0,
				&zsvc_irb_devices_ev);
		return;
	}
	/*
	 * Only the queued pass consumes the commit's marker.
	 * zsvc_irb_devices_sync() walks for a device that came up, the queued
	 * pass still follows.
	 */
	if (ev && zsvc_irb_devices_commit) {
		zsvc_snapshot_refresh("IRB devices after a commit");
		zsvc_irb_devices_commit = false;
	} else
		zsvc_snapshot_refresh("IRB devices after a device change");
	zsvc_vplss_resolved = false;
	/* the sweep asks whose SVI a left filter is on */
	if (zsvc_tc_left())
		zsvc_vplss_resolve_all();
	frr_each (zsvc_vplss, &zsvc_vplss, vpls) {
		if (!vpls->ra.configured && !vpls->vrrp_sets && !vpls->external_sets)
			continue;
		if (!zsvc_vplss_resolved)
			zsvc_vpls_resolve(vpls);
		if (vpls->ra.configured)
			zsvc_ra_apply(vpls);
		zsvc_delivery_eval(vpls);
	}
	zsvc_delivery_sweep();
	frr_each (zsvc_vplss, &zsvc_vplss, vpls)
		if (vpls->vrrp_sets)
			zsvc_vrrp_bindings(vpls);
	zsvc_vrrp_sweep();
}

bool zebra_services_pass_due(void)
{
	return zsvc_irb_devices_ev != NULL;
}

static void zsvc_irb_devices_schedule_run(void)
{
	zsvc_irb_devices_waits = 0;
	event_add_event(zrouter.master, zsvc_irb_devices_run, NULL, 0, &zsvc_irb_devices_ev);
}

/*
 * The kernel has told of a reverse path filter, that of a device or of all. A pass
 * reads it, if a backup goes by it.
 */
void zebra_services_rp_filter_told(ifindex_t ifindex)
{
	const struct zsvc_delivery *d;
	struct zsvc_real *r;
	bool asks = false;

	if (ifindex == DPLANE_NETCONF_IFINDEX_ALL)
		frr_each (zsvc_deliveries_const, &zsvc_deliveries, d)
			asks = asks || (d->bound && zsvc_delivery_backup(d) && d->pass_ipv4);
	else
		for (r = zsvc_dev_real_next(ifindex, NULL); r; r = zsvc_dev_real_next(ifindex, r))
			asks = asks || (zsvc_real_is_cur(r) && zsvc_delivery_backup(r->d) &&
					r->d->pass_ipv4);
	if (asks)
		zsvc_irb_devices_schedule();
}

void zsvc_irb_devices_sync(void)
{
	if (zsvc_irb_devices_used())
		zsvc_irb_devices_run(NULL);
}

/*
 * The kernel tells of thousands of devices one behind the other, and a pass looks at
 * every set. So one that the kernel asks for goes behind the results that wait
 * already, or behind as many as there are deliveries if more come: a pass for each
 * set's worth of news at most. It has its turn after that whatever comes, and at once
 * when nothing waits. A pass that is due already sees what this one would.
 */
void zsvc_irb_devices_schedule(void)
{
	uint32_t turn = MAX(zebra_dplane_get_work_limit(), 1), results;

	if (!zsvc_irb_devices_used() || zsvc_irb_devices_ev)
		return;
	results = MAX(zebra_rib_dplane_results_count(), zsvc_delivery_count());
	zsvc_irb_devices_schedule_run();
	zsvc_irb_devices_waits = (results + turn - 1) / turn;
}


/* ------------------------------------------------------------------ */
/* reconcile from configuration                                        */
/* ------------------------------------------------------------------ */

/*
 * irb/router-advertisement/warning no-arp-nd-community: the first domain
 * of the bridge domain that sends no ARP/ND community while the IRB
 * advertises a default router, NULL if none.
 */
static const struct zsvc_vpls_domain *zsvc_nd_none_router(const struct zsvc_vpls *vpls)
{
	const struct zsvc_vpls_domain *dom;

	if (!vpls->ra_default_router)
		return NULL;
	darr_foreach_p (vpls->domains, dom)
		if (zsvc_setting(dom, ZSVC_SET_ND_SEND, NULL) == ZSVC_ND_SEND_NONE)
			return dom;
	return NULL;
}

/*
 * Accepted with a warning: log each bridge domain once when the case
 * begins. Any level can begin or end it, so every commit looks at all of
 * them.
 */
static void zsvc_nd_none_check(void)
{
	const struct zsvc_vpls_domain *dom;
	struct zsvc_vpls *vpls;

	frr_each (zsvc_vplss, &zsvc_vplss, vpls) {
		dom = zsvc_nd_none_router(vpls);
		if (dom && !vpls->nd_none_warned)
			flog_warn(EC_ZEBRA_SVC_ARP_ND_NONE_ROUTER,
				  "frr-services: vpls %s: router-advertisement announces a default router, but evpn arp-nd-community send is none in domain %s: a node that answers neighbor solicitations from its EVPN table answers for the router with its own default router flag",
				  vpls->name, dom->name);
		vpls->nd_none_warned = !!dom;
	}
}

/* a finish of the open transaction may have changed a setting in use */
static bool zsvc_settings_due;

/*
 * A commit may have changed a setting of evpn-community-settings in use,
 * at any level and for any bridge domain: whatever follows one looks
 * again, at the end of the transaction (zsvc_transaction_applied()). The
 * IRB's routes follow through the advertisement engine, which the callers
 * schedule.
 */
static void zsvc_settings_changed(void)
{
	zsvc_settings_due = true;
}

static void zsvc_bd_tenant_event(enum zsvc_bd_event_kind kind, const char *name);

/* a finish of the open transaction ended a vrf entry */
static bool zsvc_tenants_due;

/*
 * An entry that ended and still has its object is held by a bridge domain: the
 * commit left the bridge domain on an entry it removed (the leafref refuses
 * it, so only a defect).
 */
static void zsvc_tenants_missing(void)
{
	struct zsvc_vrf *vrf;

	if (!zsvc_tenants_due)
		return;
	zsvc_tenants_due = false;
	frr_each (zsvc_vrfs, &zsvc_vrfs, vrf) {
		if (vrf->ended && !vrf->declared)
			zsvc_bd_tenant_event(ZSVC_BD_EV_TENANT_MISSING, vrf->name);
		vrf->ended = false;
	}
}

/*
 * Behind the last finish of a transaction: what follows from all bridge
 * domains together is done here, once. A finish sees the bridge domains of
 * the commit in part: those whose turn is later are still as before, and a
 * VNI that changes its bridge domain is in none.
 */
static int zsvc_transaction_applied(const struct nb_transaction_applied_args *args)
{
	zsvc_tenants_missing();
	if (!zsvc_settings_due)
		return 0;
	zsvc_settings_due = false;
	zebra_evpn_rcv_settings_reconcile();
	zebra_evpn_neigh_arp_nd_reconcile();
	zsvc_nd_none_check();
	return 0;
}

/*
 * Whether the domain dom carries traffic: its transport is not shut down
 * (transport/vxlan/admin-state, enable where unset). The one reading of the
 * transport, for the declared EVPN state and for the domain's settings.
 */
static bool zsvc_domain_enabled(const struct lyd_node *dom)
{
	return !yang_dnode_exists(dom, "transport/vxlan") ||
	       !strcmp(yang_dnode_get_string(dom, "transport/vxlan/admin-state"), "enable");
}

/*
 * The declared EVPN state, from the whole tree of the commit: the domain
 * (EVPN on; validation allows one), its transport's admin-state
 * (enable admits the VNIs, disable none), the inventory of the bridge
 * domains and the L3VNIs, and the domain's DAD. It is stored at any time and
 * applied once zebra has started (zebra_evpn_services_declare()). Once per
 * transaction, by the first services finish, before that finish does
 * anything: the finishes of the domain, the vrf entry and the vpls run in
 * the lib's order, and a VNI can move between a bridge domain and a vrf
 * entry's L3VNI in one commit.
 */
static void zsvc_evpn_reconcile(const struct nb_cb_apply_finish_args *args)
{
	static uint64_t done;
	uint64_t transaction = nb_transaction_open();
	const struct lyd_node *dom = NULL;
	struct zebra_evpn_decl decl = {};

	if (transaction && transaction == done)
		return;
	done = transaction;

	if (args->tree)
		dom = yang_dnode_get(args->tree, "/frr-services:services/domain");
	zsvc_resolve_dad(dom, &decl.dad);
	if (dom) {
		yang_dnode_get_path(dom, decl.dad_path, sizeof(decl.dad_path));
		strlcat(decl.dad_path, "/evpn/duplicate-address-detection", sizeof(decl.dad_path));
	}
	/* the instances follow it in the pass of the declaration */
	zevpn_domain_declare(args->tree, dom, dom && zsvc_domain_enabled(dom));
	zevpn_undeclared_bell();
	zebra_evpn_services_declare(&decl);
}

/* /services/evpn, the node level */
static void zsvc_node_evpn_finish(struct nb_cb_apply_finish_args *args)
{
	zsvc_evpn_reconcile(args);
	zsvc_settings_load(&zsvc_node_settings, args->deleted ? NULL : args->dnode);
	zebra_evpn_adv_schedule_all(true);
	zsvc_settings_changed();
}

static void zsvc_domain_finish(struct nb_cb_apply_finish_args *args)
{
	const char *name = yang_dnode_get_string(args->dnode, "name");
	struct zsvc_domain *dom = zsvc_domain_find(name);

	zsvc_evpn_reconcile(args);
	if (args->deleted) {
		if (dom) {
			zsvc_domains_del(&zsvc_domains, dom);
			XFREE(MTYPE_ZSVC_DOMAIN, dom);
		}
		zebra_evpn_adv_schedule_all(true);
		zsvc_settings_changed();
		return;
	}

	if (!dom) {
		dom = XCALLOC(MTYPE_ZSVC_DOMAIN, sizeof(*dom));
		strlcpy(dom->name, name, sizeof(dom->name));
		zsvc_domains_add(&zsvc_domains, dom);
	}
	dom->enabled = zsvc_domain_enabled(args->dnode);
	zsvc_settings_load(&dom->settings, yang_dnode_get(args->dnode, "evpn"));

	/* The transport's admin-state gates every bridge domain in it. */
	zebra_evpn_adv_schedule_all(true);
	zsvc_settings_changed();
}

/* Run what the tenant step asks of the bridge domain vpls (see the vpls finish). */
static void zsvc_bd_tenant_run(struct zsvc_vpls *vpls, struct zsvc_bd_step r)
{
	if (r.actions & ZSVC_BD_REBIND)
		zsvc_vpls_schedule(vpls);
	if (r.actions & ZSVC_BD_FAIL)
		flog_err(EC_LIB_DEVELOPMENT,
			 "frr-services: vpls %s names vrf %s, which is not configured: no device is bound",
			 vpls->name, r.state.tenant);
}

static struct zsvc_bd_state zsvc_bd_state_of(const struct zsvc_vpls *vpls)
{
	if (!vpls)
		return (struct zsvc_bd_state){ .kind = ZSVC_BD_ABSENT };
	if (!vpls->vrf)
		return (struct zsvc_bd_state){ .kind = ZSVC_BD_L2 };
	return (struct zsvc_bd_state){ .kind = ZSVC_BD_TENANT, .tenant = vpls->vrf->name };
}

/* Tell every bridge domain that the entry name has event kind. */
static void zsvc_bd_tenant_event(enum zsvc_bd_event_kind kind, const char *name)
{
	struct zsvc_vpls *vpls;

	frr_each (zsvc_vplss, &zsvc_vplss, vpls)
		zsvc_bd_tenant_run(vpls, zsvc_bd_tenant_step(zsvc_bd_state_of(vpls),
							     (struct zsvc_bd_event){ kind, name }));
}

/*
 * /frr-vrf:vrf, one priority before the bridge domains: made before their
 * finishes, deleted after them. An entry a bridge domain still holds stays
 * as its object until the bridge domain lets go.
 */
static void zsvc_vrf_finish(struct nb_cb_apply_finish_args *args)
{
	const char *name = yang_dnode_get_string(args->dnode, "name");
	struct zsvc_vrf *vrf = zsvc_vrf_find(name);
	char old_linux[IFNAMSIZ];
	bool was_declared;

	zsvc_evpn_reconcile(args);
	if (args->deleted) {
		if (vrf) {
			vrf->declared = false;
			vrf->ended = true;
			zsvc_bd_tenant_event(ZSVC_BD_EV_TENANT_END, vrf->name);
			zsvc_tenants_due = true;
			zsvc_vrf_drop_if_unused(vrf);
		}
		zsvc_settings_changed();
		return;
	}

	vrf = zsvc_vrf_get(name);
	was_declared = vrf->declared;
	strlcpy(old_linux, vrf->vrf, sizeof(old_linux));
	vrf->declared = true;
	strlcpy(vrf->vrf, zsvc_vrf_linux(args->dnode, &vrf->vrf_configured), sizeof(vrf->vrf));

	/* the settings of the entry's router follow its VRF */
	zebra_router_vrf_entry_changed();

	/* The VRF binds the bridge domains to their SVIs. */
	if (!was_declared)
		zsvc_bd_tenant_event(ZSVC_BD_EV_TENANT_DECLARED, vrf->name);
	else if (strcmp(old_linux, vrf->vrf))
		zsvc_bd_tenant_event(ZSVC_BD_EV_TENANT_LINUX, vrf->name);
}

static enum zsvc_redundancy zsvc_get_redundancy(const struct lyd_node *anode)
{
	const char *mode = yang_dnode_get_string(anode, "redundancy-mode");

	if (strmatch(mode, "external-vrrp"))
		return ZSVC_EXTERNAL_VRRP;
	if (strmatch(mode, "vrrp"))
		return ZSVC_VRRP;
	return ZSVC_ALL_ACTIVE;
}

static void zsvc_vpls_load_anycast(struct zsvc_vpls *vpls, const struct lyd_node *anode)
{
	struct zsvc_anycast *set = darr_append(vpls->anycasts);
	const struct lyd_node *child, *af;

	memset(set, 0, sizeof(*set));
	set->vpls = vpls;
	strlcpy(set->name, yang_dnode_get_string(anode, "name"), sizeof(set->name));
	set->mac_configured = zsvc_anycast_mac(anode, false, &set->mac4);
	if (zsvc_anycast_mac(anode, true, &set->mac6))
		set->mac_configured = true;
	set->has4 = zsvc_anycast_has_af(anode, false);
	set->has6 = zsvc_anycast_has_af(anode, true);
	set->redundancy = zsvc_get_redundancy(anode);
	if (set->redundancy == ZSVC_VRRP) {
		const char *version = yang_dnode_exists(anode, "vrrp/ipv4/version")
					      ? yang_dnode_get_string(anode, "vrrp/ipv4/version")
					      : yang_dnode_get_string(anode, "vrrp/version");

		set->vrrp_vrid = yang_dnode_get_uint8(anode, "vrrp/group-id");
		set->vrrp_version4 = strmatch(version, "2") ? 2 : 3;
		set->vrrp_ipv4_over_ipv6 =
			strmatch(yang_dnode_get_string(anode, "vrrp/ipv4/advertisement-family"),
				 "ipv6");
		set->standby_forwarding = yang_dnode_get_bool(anode, "vrrp/standby-forwarding");
		vpls->vrrp_sets++;
		zsvc_vrrp_count++;
	} else if (set->redundancy == ZSVC_EXTERNAL_VRRP) {
		vpls->external_sets++;
		zsvc_external_count++;
	}
	set->routes = zsvc_get_routes(anode);
	set->override = zsvc_get_value(anode, &zsvc_setting_info[ZSVC_SET_ND_ANYCAST_OVERRIDE],
				       "advertise/override-flag");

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

/* The bridge domain from its configuration dnode, the whole of it again. */
static void zsvc_vpls_load(struct zsvc_vpls *vpls, const struct lyd_node *dnode)
{
	const struct lyd_node *child, *ra;
	struct zsvc_vpls_domain *dom;

	zsvc_vpls_schedule(vpls);
	zsvc_vpls_clear(vpls);
	LY_LIST_FOR (lyd_child(dnode), child) {
		if (strmatch(child->schema->name, "domain")) {
			dom = darr_appendz(vpls->domains);

			dom->vpls = vpls;
			strlcpy(dom->name, yang_dnode_get_string(child, "name"), sizeof(dom->name));
			dom->vni = yang_dnode_exists(child, "evpn/vni")
					   ? yang_dnode_get_uint32(child, "evpn/vni")
					   : 0;
			dom->mac_ip_advertise = zsvc_get_tri(child, "evpn/mac-ip/advertise");
			zsvc_settings_load(&dom->settings, yang_dnode_get(child, "evpn"));
			if (dom->vni)
				zsvc_vni_ref(dom->vni, vpls);
		} else if (strmatch(child->schema->name, "irb")) {
			/* a presence container: there only when configured */
			zsvc_vpls_load_irb(vpls, child);
		}
	}
	/* the anycast sets as each domain sees them, for the oper state */
	darr_foreach_p (vpls->domains, dom) {
		const struct zsvc_anycast *set;

		dom->sets = NULL;
		darr_foreach_p (vpls->anycasts, set)
			*darr_append(dom->sets) = (struct zsvc_dom_set){ .dom = dom, .set = set };
	}
	ra = yang_dnode_get(dnode, "irb/router-advertisement");
	vpls->ra_default_router = ra && (!yang_dnode_exists(ra, "router-lifetime") ||
					 yang_dnode_get_uint16(ra, "router-lifetime") != 0);
	zsvc_ra_load(vpls, ra);
	zsvc_vpls_schedule(vpls);
}

/*
 * /frr-services:services/vpls: the bridge domain and the tenant it names,
 * by the step of zebra_bd_tenant.h. Its tenant's object is made before (one
 * priority before) and deleted after it.
 */
static void zsvc_vpls_finish(struct nb_cb_apply_finish_args *args)
{
	const char *name = yang_dnode_get_string(args->dnode, "name");
	struct zsvc_vpls *vpls = zsvc_vpls_find(name);
	struct zsvc_bd_event event = { .kind = ZSVC_BD_EV_DELETE };
	struct zsvc_bd_step r;
	struct zsvc_vrf *vrf;

	zsvc_evpn_reconcile(args);
	if (!args->deleted) {
		event.kind = ZSVC_BD_EV_APPLY;
		if (yang_dnode_exists(args->dnode, "vrf"))
			event.tenant = yang_dnode_get_string(args->dnode, "vrf");
	}
	r = zsvc_bd_tenant_step(zsvc_bd_state_of(vpls), event);
	vrf = vpls ? vpls->vrf : NULL;

	if (r.actions & ZSVC_BD_RETIRE) {
		zsvc_vpls_free(vpls);
		vpls = NULL;
	}
	if ((r.actions & ZSVC_BD_RELEASE) && vrf) {
		vrf->holds--;
		zsvc_vrf_drop_if_unused(vrf);
	}
	vrf = NULL;
	if (r.actions & ZSVC_BD_HOLD) {
		vrf = zsvc_vrf_get(r.hold);
		vrf->holds++;
	}
	if (r.actions & ZSVC_BD_MAKE) {
		vpls = XCALLOC(MTYPE_ZSVC_VPLS, sizeof(*vpls));
		strlcpy(vpls->name, name, sizeof(vpls->name));
		vpls->svi_anycast = -1;
		vpls->vrf = vrf;
		zsvc_vplss_add(&zsvc_vplss, vpls);
	}
	if (r.actions & (ZSVC_BD_MAKE | ZSVC_BD_REBUILD))
		zsvc_vpls_load(vpls, args->dnode);
	if (vpls)
		zsvc_bd_tenant_run(vpls, r);
	/* the VNIs the bridge domain left, and those it joined */
	zsvc_settings_changed();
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

/* A configured entry from vrf on, NULL after the last (held ones are not listed). */
static struct zsvc_vrf *zsvc_vrf_declared_from(struct zsvc_vrf *vrf)
{
	while (vrf && !vrf->declared)
		vrf = zsvc_vrfs_next(&zsvc_vrfs, vrf);
	return vrf;
}

static const void *zsvc_vrf_get_next(struct nb_cb_get_next_args *args)
{
	if (!args->list_entry)
		return zsvc_vrf_declared_from(zsvc_vrfs_first(&zsvc_vrfs));
	return zsvc_vrf_declared_from(
		zsvc_vrfs_next(&zsvc_vrfs, (struct zsvc_vrf *)args->list_entry));
}

static int zsvc_vrf_get_keys(struct nb_cb_get_keys_args *args)
{
	const struct zsvc_vrf *vrf = args->list_entry;

	args->keys->num = 1;
	strlcpy(args->keys->key[0], vrf->name, sizeof(args->keys->key[0]));
	return NB_OK;
}

static const void *zsvc_vrf_lookup_entry(struct nb_cb_lookup_entry_args *args)
{
	struct zsvc_vrf *vrf = zsvc_vrf_find(args->keys->key[0]);

	return vrf && vrf->declared ? vrf : NULL;
}

static struct yang_data *zsvc_vrf_oper_vrf_get_elem(struct nb_cb_get_elem_args *args)
{
	const struct zsvc_vrf *vrf = args->list_entry;

	return yang_data_new_string(args->xpath, vrf->vrf);
}

static struct yang_data *zsvc_vrf_vrf_origin_get_elem(struct nb_cb_get_elem_args *args)
{
	const struct zsvc_vrf *vrf = args->list_entry;

	return yang_data_new_string(args->xpath, zsvc_origin(vrf->vrf_configured, true));
}

/*
 * The entries of a tenant's domains are those of the running configuration: a read
 * holds none over a pause, it finds the entry again by its key.
 */
static const struct lyd_node *zsvc_ipvrf_from(const struct lyd_node *node)
{
	while (node && strcmp(node->schema->name, "domain"))
		node = node->next;
	return node;
}

static const struct lyd_node *zsvc_ipvrf_first(const struct zsvc_vrf *vrf)
{
	const struct lyd_node *l3vpn =
		yang_dnode_getf(running_config->dnode,
				"/frr-vrf:vrf[name=%pSX]/frr-services:l3vpn", vrf->name);

	return l3vpn ? zsvc_ipvrf_from(lyd_child(l3vpn)) : NULL;
}

static const void *zsvc_ipvrf_get_next(struct nb_cb_get_next_args *args)
{
	const struct lyd_node *entry = args->list_entry;

	return entry ? zsvc_ipvrf_from(entry->next) : zsvc_ipvrf_first(args->parent_list_entry);
}

static int zsvc_ipvrf_get_keys(struct nb_cb_get_keys_args *args)
{
	args->keys->num = 1;
	strlcpy(args->keys->key[0], yang_dnode_get_string(args->list_entry, "name"),
		sizeof(args->keys->key[0]));
	return NB_OK;
}

static const void *zsvc_ipvrf_lookup_entry(struct nb_cb_lookup_entry_args *args)
{
	const struct lyd_node *entry = zsvc_ipvrf_first(args->parent_list_entry);

	while (entry && strcmp(yang_dnode_get_string(entry, "name"), args->keys->key[0]))
		entry = zsvc_ipvrf_from(entry->next);
	return entry;
}

static enum zsvc_gateway_mode zsvc_ipvrf_gateway_mode(const struct lyd_node *entry,
						      const char **from)
{
	return zsvc_resolve_gateway_mode(lyd_parent(lyd_parent(entry)),
					 yang_dnode_get_string(entry, "name"), from);
}

/*
 * How the instance of the entry stands, NULL if zebra has no such entry. It is looked up
 * at each read: a commit makes all entries anew.
 */
static struct yang_data *zsvc_instance_state(const char *xpath, enum zevpn_inst_kind kind,
					     vni_t vni, const char *domain, const char *name)
{
	struct zevpn_inst_key key = { .kind = kind };
	const struct zevpn_inst_entry *e;

	strlcpy(key.domain, domain, sizeof(key.domain));
	strlcpy(key.entry, name, sizeof(key.entry));
	e = zevpn_entry_declared(kind, vni, &key);
	return e ? yang_data_new_string(xpath, zevpn_word_name(zevpn_entry_look(e).word) ?: "up")
		 : NULL;
}

static struct yang_data *zsvc_ipvrf_state_get_elem(struct nb_cb_get_elem_args *args)
{
	const struct lyd_node *entry = args->list_entry, *vrf = lyd_parent(lyd_parent(entry));
	const bool has_vni = yang_dnode_exists(entry, "evpn/l3vni");

	return zsvc_instance_state(args->xpath, has_vni ? ZEVPN_INST_L3 : ZEVPN_INST_CONSUMER,
				   has_vni ? yang_dnode_get_uint32(entry, "evpn/l3vni") : 0,
				   yang_dnode_get_string(entry, "name"),
				   yang_dnode_get_string(vrf, "name"));
}

/* the domains, for their state */

static const void *zsvc_domain_get_next(struct nb_cb_get_next_args *args)
{
	if (!args->list_entry)
		return zsvc_domains_first(&zsvc_domains);
	return zsvc_domains_next(&zsvc_domains, (struct zsvc_domain *)args->list_entry);
}

static int zsvc_domain_get_keys(struct nb_cb_get_keys_args *args)
{
	const struct zsvc_domain *dom = args->list_entry;

	args->keys->num = 1;
	strlcpy(args->keys->key[0], dom->name, sizeof(args->keys->key[0]));
	return NB_OK;
}

static const void *zsvc_domain_lookup_entry(struct nb_cb_lookup_entry_args *args)
{
	return zsvc_domain_find(args->keys->key[0]);
}

static struct yang_data *zsvc_domain_evpn_state_get_elem(struct nb_cb_get_elem_args *args)
{
	struct zebra_evpn_why why;
	const char *name;

	zebra_evpn_off_reason(&why);
	name = zebra_evpn_off_name(why.off);
	return name ? yang_data_new_string(args->xpath, name) : NULL;
}

static struct yang_data *zsvc_gateway_oper_mode_get_elem(struct nb_cb_get_elem_args *args)
{
	static const char *const names[] = {
		[ZSVC_GATEWAY_DISABLED] = "disabled",
		[ZSVC_GATEWAY_STRICT] = "strict",
		[ZSVC_GATEWAY_EXTENDED] = "extended",
	};

	return yang_data_new_string(args->xpath,
				    names[zsvc_ipvrf_gateway_mode(args->list_entry, NULL)]);
}

static struct yang_data *zsvc_gateway_mode_origin_get_elem(struct nb_cb_get_elem_args *args)
{
	const char *from;

	zsvc_ipvrf_gateway_mode(args->list_entry, &from);
	return yang_data_new_string(args->xpath, from);
}

/*
 * A read enters the bridge domains at their list, by get_next from the
 * start or by lookup_entry: take the device snapshot there, once per read.
 * Each entry is bound once per read, its leaves use that binding.
 */
static const void *zsvc_vpls_get_next(struct nb_cb_get_next_args *args)
{
	struct zsvc_vpls *vpls;

	if (!args->list_entry) {
		zsvc_snapshot_refresh("a read");
		vpls = zsvc_vplss_first(&zsvc_vplss);
	} else
		vpls = zsvc_vplss_next(&zsvc_vplss, (struct zsvc_vpls *)args->list_entry);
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

	zsvc_snapshot_refresh("a read");
	vpls = zsvc_vpls_find(args->keys->key[0]);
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

static const struct zsvc_ra *zsvc_ra_oper(struct nb_cb_get_elem_args *args, bool sending)
{
	const struct zsvc_vpls *vpls = args->list_entry;

	if (!vpls->ra.configured || (sending && !vpls->ra.sender.ifp))
		return NULL;
	return &vpls->ra;
}

static struct yang_data *zsvc_ra_send_state_get_elem(struct nb_cb_get_elem_args *args)
{
	const struct zsvc_ra *ra = zsvc_ra_oper(args, false);

	return ra ? yang_data_new_string(args->xpath, zsvc_ra_state_names[ra->state]) : NULL;
}

static struct yang_data *zsvc_ra_send_detail_get_elem(struct nb_cb_get_elem_args *args)
{
	const struct zsvc_ra *ra = zsvc_ra_oper(args, false);

	return ra && ra->detail[0] ? yang_data_new_string(args->xpath, ra->detail) : NULL;
}

static struct yang_data *zsvc_ra_oper_device_get_elem(struct nb_cb_get_elem_args *args)
{
	const struct zsvc_ra *ra = zsvc_ra_oper(args, true);

	return ra ? yang_data_new_string(args->xpath, ra->sender.ifp->name) : NULL;
}

static struct yang_data *zsvc_ra_oper_source_address_get_elem(struct nb_cb_get_elem_args *args)
{
	const struct zsvc_ra *ra = zsvc_ra_oper(args, true);

	return ra ? yang_data_new_ipv6(args->xpath, &ra->sender.src) : NULL;
}

static struct yang_data *zsvc_ra_oper_source_mac_get_elem(struct nb_cb_get_elem_args *args)
{
	const struct zsvc_ra *ra = zsvc_ra_oper(args, true);
	struct ethaddr mac;

	if (!ra || ra->sender.ifp->hw_addr_len != ETH_ALEN)
		return NULL;
	memcpy(mac.octet, ra->sender.ifp->hw_addr, ETH_ALEN);
	return yang_data_new_mac(args->xpath, &mac);
}

static struct yang_data *zsvc_ra_sent_get_elem(struct nb_cb_get_elem_args *args)
{
	const struct zsvc_ra *ra = zsvc_ra_oper(args, false);

	return ra ? yang_data_new_uint32(args->xpath, ra->sender.sent) : NULL;
}

static struct yang_data *zsvc_ra_sent_to_all_nodes_get_elem(struct nb_cb_get_elem_args *args)
{
	const struct zsvc_ra *ra = zsvc_ra_oper(args, false);

	return ra ? yang_data_new_uint32(args->xpath, ra->sender.multicasts) : NULL;
}

static struct yang_data *zsvc_ra_last_sent_get_elem(struct nb_cb_get_elem_args *args)
{
	const struct zsvc_ra *ra = zsvc_ra_oper(args, false);

	if (!ra || !ra->sender.last_sent)
		return NULL;
	return yang_data_new_date_and_time(args->xpath, ra->sender.last_sent, false);
}

static struct yang_data *zsvc_ra_solicits_received_get_elem(struct nb_cb_get_elem_args *args)
{
	const struct zsvc_ra *ra = zsvc_ra_oper(args, false);

	return ra ? yang_data_new_uint32(args->xpath, ra->sender.solicits_rcvd) : NULL;
}

static struct yang_data *zsvc_ra_advertisements_received_get_elem(struct nb_cb_get_elem_args *args)
{
	const struct zsvc_ra *ra = zsvc_ra_oper(args, false);

	return ra ? yang_data_new_uint32(args->xpath, ra->sender.adverts_rcvd) : NULL;
}

static struct yang_data *zsvc_ra_pending_withdrawals_get_elem(struct nb_cb_get_elem_args *args)
{
	const struct zsvc_ra *ra = zsvc_ra_oper(args, false);

	return ra ? yang_data_new_uint32(args->xpath, rtadv_sender_pending(&ra->sender)) : NULL;
}

/* An address of set that the kernel refuses to take off a device in the way. NULL if none */
static const struct zsvc_kobj *zsvc_address_stays(const struct zsvc_vpls *vpls,
						  const struct zsvc_anycast *set, ifindex_t svi,
						  ifindex_t dev)
{
	const struct interface *ifp = zsvc_if_lookup(dev);
	struct zsvc_kobj *o;

	if (!ifp || !zsvc_dev_in_way(ifp, zsvc_vpls_tenant(vpls), vpls->name, svi))
		return NULL;
	for (o = zsvc_address_next(dev, NULL); o; o = zsvc_address_next(dev, o))
		if (o->claimed && o->error && !o->error_want && zsvc_set_has_addr(set, &o->addr))
			return o;
	return NULL;
}

/*
 * An address of a vrrp set that is on another device than the one with the set's
 * MAC for it, described into buf: this node answers for it there, whoever is
 * master. zebra takes it off a device of the bridge domain's vrrp sets, and off one
 * that it put it on, so of those only what the kernel refuses is told. On any other
 * macvlan of the SVI it stays: whose it is zebra does not know.
 */
static bool zsvc_vrrp_foreign_addr(const struct zsvc_vpls *vpls, const struct zsvc_anycast *set,
				   char *buf, size_t len)
{
	const struct interface *svi = zsvc_vpls_svi(vpls);
	const ifindex_t on = svi ? svi->ifindex : 0;
	const struct zsvc_kobj *refused = NULL;
	const struct zsvc_macvlan *m;
	struct zsvc_delivery *d;
	struct zsvc_real **r;

	if (set->redundancy != ZSVC_VRRP)
		return false;
	for (m = svi ? zsvc_macvlan_next(on, NULL) : NULL; m && !refused;
	     m = zsvc_macvlan_next(on, m))
		refused = zsvc_address_stays(vpls, set, on, m->ifindex);
	for (d = zsvc_vpls_delivery_next(vpls, NULL); d; d = zsvc_vpls_delivery_next(vpls, d))
		darr_foreach_p (d->retired, r)
			refused = refused ?: zsvc_address_stays(vpls, set, on, (*r)->dev);
	if (refused) {
		zsvc_kobj_refusal(refused, buf, len);
		return true;
	}
	for (m = svi ? zsvc_macvlan_next(on, NULL) : NULL; m; m = zsvc_macvlan_next(on, m)) {
		struct interface *dev;
		struct ipaddr addr = {};
		bool v4 = memcmp(&m->mac, &set->mac4, ETH_ALEN) != 0;
		bool v6 = memcmp(&m->mac, &set->mac6, ETH_ALEN) != 0;

		dev = zsvc_if_lookup(m->ifindex);
		if (!dev || zsvc_owner_dev(m->ifindex) == ZSVC_DEV_VRRP)
			continue;
		for (uint i = 0; v4 && i < darr_len(set->addr4) && ipaddr_is_zero(&addr); i++)
			if (zsvc_if_has_addr(dev, AF_INET, &set->addr4[i], 0, false)) {
				SET_IPADDR_V4(&addr);
				addr.ipaddr_v4 = set->addr4[i];
			}
		for (uint i = 0; v6 && i < darr_len(set->addr6) && ipaddr_is_zero(&addr); i++)
			if (zsvc_if_has_addr(dev, AF_INET6, &set->addr6[i], 0, false)) {
				SET_IPADDR_V6(&addr);
				addr.ipaddr_v6 = set->addr6[i];
			}
		if (v6 && ipaddr_is_zero(&addr) && set->has_ll &&
		    zsvc_if_has_addr(dev, AF_INET6, &set->ll, 0, false)) {
			SET_IPADDR_V6(&addr);
			addr.ipaddr_v6 = set->ll;
		}
		if (ipaddr_is_zero(&addr))
			continue;
		snprintfrr(buf, len,
			   "%s (%pEA) has the set's address %pIA and is not a device of the set: remove it",
			   dev->name, &m->mac, &addr);
		return true;
	}
	return false;
}

static struct yang_data *zsvc_set_state_elem(struct nb_cb_get_elem_args *args,
					     const struct zsvc_vpls *vpls, int idx, bool detail)
{
	enum zsvc_adv_state state;
	char why[256];

	if (!vpls->has_irb)
		return NULL;
	state = zsvc_set_eval(vpls, idx, NULL, NULL, why, sizeof(why));
	if (!detail)
		return yang_data_new_string(args->xpath, zsvc_adv_state_names[state]);
	/* a node that does not serve, but routes for the MAC: the first thing to know */
	if (idx >= 0 && (zsvc_delivery_detail(vpls, &vpls->anycasts[idx], why, sizeof(why)) ||
			 zsvc_vrrp_foreign_addr(vpls, &vpls->anycasts[idx], why, sizeof(why))))
		return yang_data_new_string(args->xpath, why);
	if (!zsvc_adv_state_is_mismatch(state) || !why[0])
		return NULL;
	return yang_data_new_string(args->xpath, why);
}

static struct yang_data *zsvc_unique_advertise_state_get_elem(struct nb_cb_get_elem_args *args)
{
	return zsvc_set_state_elem(args, args->list_entry, -1, false);
}

static struct yang_data *zsvc_unique_advertise_detail_get_elem(struct nb_cb_get_elem_args *args)
{
	return zsvc_set_state_elem(args, args->list_entry, -1, true);
}

static struct yang_data *zsvc_anycast_advertise_state_get_elem(struct nb_cb_get_elem_args *args)
{
	const struct zsvc_anycast *set = args->list_entry;

	return zsvc_set_state_elem(args, set->vpls, set - set->vpls->anycasts, false);
}

static struct yang_data *zsvc_anycast_advertise_detail_get_elem(struct nb_cb_get_elem_args *args)
{
	const struct zsvc_anycast *set = args->list_entry;

	return zsvc_set_state_elem(args, set->vpls, set - set->vpls->anycasts, true);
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

	/* also of the address-less device an IPv4-only set advertises from */
	if (!set->has6 && !set->vrrp_ipv4_over_ipv6)
		return NULL;
	return yang_data_new_mac(args->xpath, &set->mac6);
}

static struct yang_data *zsvc_vrrp_state_elem(struct nb_cb_get_elem_args *args, bool ipv6)
{
	const struct zsvc_anycast *set = args->list_entry;
	char why[160];

	if (set->redundancy != ZSVC_VRRP || !(ipv6 ? set->has6 : set->has4))
		return NULL;
	return yang_data_new_string(args->xpath,
				    zsvc_vrrp_state_names[zsvc_vrrp_state(set,
									  ipv6 ? AF_INET6 : AF_INET,
									  why, sizeof(why))]);
}

static struct yang_data *zsvc_anycast_vrrp_ipv4_state_get_elem(struct nb_cb_get_elem_args *args)
{
	return zsvc_vrrp_state_elem(args, false);
}

static struct yang_data *zsvc_anycast_vrrp_ipv6_state_get_elem(struct nb_cb_get_elem_args *args)
{
	return zsvc_vrrp_state_elem(args, true);
}

static struct yang_data *zsvc_anycast_vrrp_ipv4_version_get_elem(struct nb_cb_get_elem_args *args)
{
	const struct zsvc_anycast *set = args->list_entry;

	if (set->redundancy != ZSVC_VRRP || !set->has4 || set->vrrp_ipv4_over_ipv6)
		return NULL;
	return yang_data_new_uint8(args->xpath, set->vrrp_version4);
}

static struct yang_data *zsvc_standby_state_elem(struct nb_cb_get_elem_args *args, bool ipv6)
{
	const struct zsvc_anycast *set = args->list_entry;
	char why[400];

	if (set->redundancy != ZSVC_VRRP || !(ipv6 ? set->has6 : set->has4) ||
	    zsvc_vrrp_state(set, ipv6 ? AF_INET6 : AF_INET, why, sizeof(why)) != ZSVC_VRRP_BACKUP)
		return NULL;
	return yang_data_new_string(args->xpath,
				    zsvc_standby_names[zsvc_standby_state(set->vpls, set, ipv6,
									  why, sizeof(why))]);
}

static struct yang_data *
zsvc_anycast_vrrp_ipv4_standby_state_get_elem(struct nb_cb_get_elem_args *args)
{
	return zsvc_standby_state_elem(args, false);
}

static struct yang_data *
zsvc_anycast_vrrp_ipv6_standby_state_get_elem(struct nb_cb_get_elem_args *args)
{
	return zsvc_standby_state_elem(args, true);
}

static struct yang_data *zsvc_anycast_vrrp_state_detail_get_elem(struct nb_cb_get_elem_args *args)
{
	const struct zsvc_anycast *set = args->list_entry;
	char detail[1300];

	if (set->redundancy != ZSVC_VRRP ||
	    !zsvc_vrrp_detail(set->vpls, set, detail, sizeof(detail)))
		return NULL;
	return yang_data_new_string(args->xpath, detail);
}

static struct yang_data *zsvc_anycast_mac_origin_get_elem(struct nb_cb_get_elem_args *args)
{
	const struct zsvc_anycast *set = args->list_entry;

	return yang_data_new_string(args->xpath, zsvc_origin(set->mac_configured, false));
}

/* bridge domain per domain: the receive counters */

static const void *zsvc_vpls_domain_get_next(struct nb_cb_get_next_args *args)
{
	const struct zsvc_vpls *vpls = args->parent_list_entry;
	const struct zsvc_vpls_domain *dom = args->list_entry;

	if (!darr_len(vpls->domains))
		return NULL;
	if (!dom)
		return &vpls->domains[0];
	if (dom + 1 >= vpls->domains + darr_len(vpls->domains))
		return NULL;
	return dom + 1;
}

static int zsvc_vpls_domain_get_keys(struct nb_cb_get_keys_args *args)
{
	const struct zsvc_vpls_domain *dom = args->list_entry;

	args->keys->num = 1;
	strlcpy(args->keys->key[0], dom->name, sizeof(args->keys->key[0]));
	return NB_OK;
}

static const void *zsvc_vpls_domain_lookup_entry(struct nb_cb_lookup_entry_args *args)
{
	const struct zsvc_vpls *vpls = args->parent_list_entry;
	const struct zsvc_vpls_domain *dom;

	darr_foreach_p (vpls->domains, dom)
		if (strmatch(dom->name, args->keys->key[0]))
			return dom;
	return NULL;
}

static struct yang_data *zsvc_vpls_domain_state_get_elem(struct nb_cb_get_elem_args *args)
{
	const struct zsvc_vpls_domain *dom = args->list_entry;

	return zsvc_instance_state(args->xpath, ZEVPN_INST_L2, dom->vni, dom->name,
				   dom->vpls->name);
}

static const struct zebra_evpn_rcv *zsvc_dom_rcv(const struct zsvc_vpls_domain *dom)
{
	struct zebra_evpn *zevpn = dom->vni ? zebra_evpn_lookup(dom->vni) : NULL;

	return zevpn ? &zevpn->rcv : NULL;
}

static struct yang_data *zsvc_rcv_count(struct nb_cb_get_elem_args *args,
					enum zebra_evpn_rcv_reason reason)
{
	const struct zebra_evpn_rcv *rcv = zsvc_dom_rcv(args->list_entry);

	return rcv ? yang_data_new_uint32(args->xpath, rcv->refused[reason]) : NULL;
}

static struct yang_data *zsvc_rcv_unique_mac_get_elem(struct nb_cb_get_elem_args *args)
{
	return zsvc_rcv_count(args, ZEBRA_EVPN_RCV_UNIQUE_MAC);
}

static struct yang_data *zsvc_rcv_irb_address_get_elem(struct nb_cb_get_elem_args *args)
{
	return zsvc_rcv_count(args, ZEBRA_EVPN_RCV_IRB_ADDRESS);
}

static struct yang_data *zsvc_rcv_device_mac_get_elem(struct nb_cb_get_elem_args *args)
{
	return zsvc_rcv_count(args, ZEBRA_EVPN_RCV_DEVICE_MAC);
}

static struct yang_data *zsvc_rcv_local_irb_address_get_elem(struct nb_cb_get_elem_args *args)
{
	return zsvc_rcv_count(args, ZEBRA_EVPN_RCV_LOCAL_IRB_ADDRESS);
}

static struct yang_data *zsvc_rcv_local_remote_static_get_elem(struct nb_cb_get_elem_args *args)
{
	return zsvc_rcv_count(args, ZEBRA_EVPN_RCV_LOCAL_REMOTE_STATIC);
}

static struct yang_data *zsvc_rcv_local_irb_mac_get_elem(struct nb_cb_get_elem_args *args)
{
	return zsvc_rcv_count(args, ZEBRA_EVPN_RCV_LOCAL_IRB_MAC);
}

static struct yang_data *zsvc_rcv_local_remote_immutable_get_elem(struct nb_cb_get_elem_args *args)
{
	return zsvc_rcv_count(args, ZEBRA_EVPN_RCV_LOCAL_REMOTE_IMMUTABLE);
}

static const struct zebra_evpn_rcv_offender *zsvc_rcv_last(struct nb_cb_get_elem_args *args)
{
	const struct zebra_evpn_rcv *rcv = zsvc_dom_rcv(args->list_entry);

	return rcv && rcv->last.valid ? &rcv->last : NULL;
}

static struct yang_data *zsvc_rcv_last_reason_get_elem(struct nb_cb_get_elem_args *args)
{
	const struct zebra_evpn_rcv_offender *last = zsvc_rcv_last(args);

	return last ? yang_data_new_string(args->xpath, zebra_evpn_rcv_reason_name(last->reason))
		    : NULL;
}

static struct yang_data *zsvc_rcv_last_mac_get_elem(struct nb_cb_get_elem_args *args)
{
	const struct zebra_evpn_rcv_offender *last = zsvc_rcv_last(args);

	return last ? yang_data_new_mac(args->xpath, &last->mac) : NULL;
}

static struct yang_data *zsvc_rcv_last_address_get_elem(struct nb_cb_get_elem_args *args)
{
	const struct zebra_evpn_rcv_offender *last = zsvc_rcv_last(args);

	return last && !IS_IPADDR_NONE(&last->ip) ? yang_data_new_ip(args->xpath, &last->ip) : NULL;
}

static struct yang_data *zsvc_rcv_last_vtep_get_elem(struct nb_cb_get_elem_args *args)
{
	const struct zebra_evpn_rcv_offender *last = zsvc_rcv_last(args);

	return last && !IS_IPADDR_NONE(&last->vtep) ? yang_data_new_ip(args->xpath, &last->vtep)
						    : NULL;
}

static struct yang_data *zsvc_rcv_last_time_get_elem(struct nb_cb_get_elem_args *args)
{
	const struct zebra_evpn_rcv_offender *last = zsvc_rcv_last(args);

	return last ? yang_data_new_date_and_time(args->xpath, last->when, false) : NULL;
}

/* bridge domain per domain: the community settings in use */

static struct yang_data *zsvc_setting_elem(struct nb_cb_get_elem_args *args, enum zsvc_setting s,
					   bool origin)
{
	enum zsvc_origin o;
	uint8_t v = zsvc_setting(args->list_entry, s, &o);

	return yang_data_new_string(args->xpath, origin ? zsvc_origin_names[o]
							: zsvc_setting_info[s].values[v - 1]);
}

static struct yang_data *zsvc_dg_oper_receive_get_elem(struct nb_cb_get_elem_args *args)
{
	return zsvc_setting_elem(args, ZSVC_SET_DG_RECEIVE, false);
}

static struct yang_data *zsvc_dg_receive_origin_get_elem(struct nb_cb_get_elem_args *args)
{
	return zsvc_setting_elem(args, ZSVC_SET_DG_RECEIVE, true);
}

static struct yang_data *zsvc_nd_oper_send_get_elem(struct nb_cb_get_elem_args *args)
{
	return zsvc_setting_elem(args, ZSVC_SET_ND_SEND, false);
}

static struct yang_data *zsvc_nd_send_origin_get_elem(struct nb_cb_get_elem_args *args)
{
	return zsvc_setting_elem(args, ZSVC_SET_ND_SEND, true);
}

static struct yang_data *zsvc_nd_oper_default_router_get_elem(struct nb_cb_get_elem_args *args)
{
	return zsvc_setting_elem(args, ZSVC_SET_ND_DEFAULT_ROUTER, false);
}

static struct yang_data *zsvc_nd_default_router_origin_get_elem(struct nb_cb_get_elem_args *args)
{
	return zsvc_setting_elem(args, ZSVC_SET_ND_DEFAULT_ROUTER, true);
}

static struct yang_data *zsvc_nd_oper_receive_immutable_get_elem(struct nb_cb_get_elem_args *args)
{
	return zsvc_setting_elem(args, ZSVC_SET_ND_RECEIVE_IMMUTABLE, false);
}

static struct yang_data *zsvc_nd_receive_immutable_origin_get_elem(struct nb_cb_get_elem_args *args)
{
	return zsvc_setting_elem(args, ZSVC_SET_ND_RECEIVE_IMMUTABLE, true);
}

static struct yang_data *zsvc_nd_oper_anycast_override_get_elem(struct nb_cb_get_elem_args *args)
{
	return zsvc_setting_elem(args, ZSVC_SET_ND_ANYCAST_OVERRIDE, false);
}

static struct yang_data *zsvc_nd_anycast_override_origin_get_elem(struct nb_cb_get_elem_args *args)
{
	return zsvc_setting_elem(args, ZSVC_SET_ND_ANYCAST_OVERRIDE, true);
}

static const void *zsvc_dom_set_get_next(struct nb_cb_get_next_args *args)
{
	const struct zsvc_vpls_domain *dom = args->parent_list_entry;
	const struct zsvc_dom_set *ds = args->list_entry;

	if (!darr_len(dom->sets))
		return NULL;
	if (!ds)
		return &dom->sets[0];
	if (ds + 1 >= dom->sets + darr_len(dom->sets))
		return NULL;
	return ds + 1;
}

static int zsvc_dom_set_get_keys(struct nb_cb_get_keys_args *args)
{
	const struct zsvc_dom_set *ds = args->list_entry;

	args->keys->num = 1;
	strlcpy(args->keys->key[0], ds->set->name, sizeof(args->keys->key[0]));
	return NB_OK;
}

static const void *zsvc_dom_set_lookup_entry(struct nb_cb_lookup_entry_args *args)
{
	const struct zsvc_vpls_domain *dom = args->parent_list_entry;
	const struct zsvc_dom_set *ds;

	darr_foreach_p (dom->sets, ds)
		if (strmatch(ds->set->name, args->keys->key[0]))
			return ds;
	return NULL;
}

static struct yang_data *zsvc_dom_set_name_get_elem(struct nb_cb_get_elem_args *args)
{
	const struct zsvc_dom_set *ds = args->list_entry;

	return yang_data_new_string(args->xpath, ds->set->name);
}

static struct yang_data *zsvc_dom_set_override_get_elem(struct nb_cb_get_elem_args *args)
{
	const struct zsvc_dom_set *ds = args->list_entry;

	return yang_data_new_bool(args->xpath, zsvc_anycast_override(ds->dom, ds->set, NULL));
}

static struct yang_data *zsvc_dom_set_override_origin_get_elem(struct nb_cb_get_elem_args *args)
{
	const struct zsvc_dom_set *ds = args->list_entry;
	enum zsvc_origin o;

	zsvc_anycast_override(ds->dom, ds->set, &o);
	return yang_data_new_string(args->xpath, zsvc_origin_names[o]);
}

/* irb/router-advertisement/warning, one entry at most */

static const void *zsvc_ra_warning_get_next(struct nb_cb_get_next_args *args)
{
	const struct zsvc_vpls *vpls = args->parent_list_entry;

	if (args->list_entry || !zsvc_nd_none_router(vpls))
		return NULL;
	return vpls;
}

static struct yang_data *zsvc_ra_warning_get_elem(struct nb_cb_get_elem_args *args)
{
	return yang_data_new_string(args->xpath, "no-arp-nd-community");
}

/* peers of an anycast set, conflicts of the unique set */

static const void *zsvc_peer_next(struct zsvc_peer *peers, const struct zsvc_peer *peer)
{
	if (!darr_len(peers))
		return NULL;
	if (!peer)
		return &peers[0];
	if (peer + 1 >= peers + darr_len(peers))
		return NULL;
	return peer + 1;
}

static const void *zsvc_peer_find(struct zsvc_peer *peers, const char *key)
{
	struct zsvc_peer *peer;
	struct ipaddr vtep;

	yang_str2ip(key, &vtep);
	darr_foreach_p (peers, peer)
		if (ipaddr_is_same(&peer->vtep, &vtep))
			return peer;
	return NULL;
}

static int zsvc_peer_get_keys(struct nb_cb_get_keys_args *args)
{
	const struct zsvc_peer *peer = args->list_entry;

	args->keys->num = 1;
	snprintfrr(args->keys->key[0], sizeof(args->keys->key[0]), "%pIA", &peer->vtep);
	return NB_OK;
}

static struct yang_data *zsvc_peer_vtep_get_elem(struct nb_cb_get_elem_args *args)
{
	const struct zsvc_peer *peer = args->list_entry;

	return yang_data_new_ip(args->xpath, &peer->vtep);
}

static struct yang_data *zsvc_peer_static_get_elem(struct nb_cb_get_elem_args *args)
{
	const struct zsvc_peer *peer = args->list_entry;

	/* not known with paths left out */
	if (!peer->static_known)
		return NULL;
	return yang_data_new_bool(args->xpath, peer->all_static);
}

static const void *zsvc_addr_next(const struct ipaddr *addrs, const struct ipaddr *a)
{
	if (!darr_len(addrs))
		return NULL;
	if (!a)
		return &addrs[0];
	if (a + 1 >= addrs + darr_len(addrs))
		return NULL;
	return a + 1;
}

static const void *zsvc_peer_addrs_get_next(struct nb_cb_get_next_args *args)
{
	const struct zsvc_peer *peer = args->parent_list_entry;

	return zsvc_addr_next(peer->addrs, args->list_entry);
}

static const void *zsvc_peer_missing_get_next(struct nb_cb_get_next_args *args)
{
	const struct zsvc_peer *peer = args->parent_list_entry;

	return zsvc_addr_next(peer->missing, args->list_entry);
}

static struct yang_data *zsvc_addr_get_elem(struct nb_cb_get_elem_args *args)
{
	return yang_data_new_ip(args->xpath, args->list_entry);
}

static const void *zsvc_peer_macs_get_next(struct nb_cb_get_next_args *args)
{
	const struct zsvc_peer *peer = args->parent_list_entry;
	const struct ethaddr *m = args->list_entry;

	if (!darr_len(peer->other_macs))
		return NULL;
	if (!m)
		return &peer->other_macs[0];
	if (m + 1 >= peer->other_macs + darr_len(peer->other_macs))
		return NULL;
	return m + 1;
}

static struct yang_data *zsvc_mac_get_elem(struct nb_cb_get_elem_args *args)
{
	return yang_data_new_mac(args->xpath, args->list_entry);
}

static const void *zsvc_anycast_peer_get_next(struct nb_cb_get_next_args *args)
{
	struct zsvc_anycast *set = (struct zsvc_anycast *)args->parent_list_entry;

	if (!args->list_entry)
		zsvc_anycast_peers_refresh(set);
	return zsvc_peer_next(set->peers, args->list_entry);
}

static const void *zsvc_anycast_peer_lookup_entry(struct nb_cb_lookup_entry_args *args)
{
	struct zsvc_anycast *set = (struct zsvc_anycast *)args->parent_list_entry;

	zsvc_anycast_peers_refresh(set);
	return zsvc_peer_find(set->peers, args->keys->key[0]);
}

static const void *zsvc_unique_conflict_get_next(struct nb_cb_get_next_args *args)
{
	struct zsvc_vpls *vpls = (struct zsvc_vpls *)args->parent_list_entry;

	if (!args->list_entry)
		zsvc_unique_conflicts_refresh(vpls);
	return zsvc_peer_next(vpls->unique.conflicts, args->list_entry);
}

static const void *zsvc_unique_conflict_lookup_entry(struct nb_cb_lookup_entry_args *args)
{
	struct zsvc_vpls *vpls = (struct zsvc_vpls *)args->parent_list_entry;

	zsvc_unique_conflicts_refresh(vpls);
	return zsvc_peer_find(vpls->unique.conflicts, args->keys->key[0]);
}

/*
 * The VNIs that nobody declares. An entry is its VNI as a number, never 0: a
 * read that goes on after a pause finds the same entry in the list of then.
 */

static const void *zsvc_undeclared_entry(vni_t vni)
{
	return (const void *)(uintptr_t)vni;
}

static vni_t zsvc_undeclared_vni(const void *list_entry)
{
	return (uintptr_t)list_entry;
}

static const void *zsvc_undeclared_get_next(struct nb_cb_get_next_args *args)
{
	if (!args->list_entry)
		zevpn_undeclared_read();
	return zsvc_undeclared_entry(
		zevpn_undeclared_read_above(zsvc_undeclared_vni(args->list_entry)));
}

static int zsvc_undeclared_get_keys(struct nb_cb_get_keys_args *args)
{
	args->keys->num = 1;
	snprintfrr(args->keys->key[0], sizeof(args->keys->key[0]), "%u",
		   zsvc_undeclared_vni(args->list_entry));
	return NB_OK;
}

static const void *zsvc_undeclared_lookup_entry(struct nb_cb_lookup_entry_args *args)
{
	vni_t vni = yang_str2uint32(args->keys->key[0]);

	zevpn_undeclared_read();
	return zsvc_undeclared_entry(zevpn_undeclared_read_has(vni) ? vni : 0);
}

/* The entry of the key went in a pause of the read */
static const void *zsvc_undeclared_lookup_next(struct nb_cb_lookup_entry_args *args)
{
	zevpn_undeclared_read();
	return zsvc_undeclared_entry(
		zevpn_undeclared_read_above(yang_str2uint32(args->keys->key[0])));
}

static struct yang_data *zsvc_undeclared_vni_get_elem(struct nb_cb_get_elem_args *args)
{
	return yang_data_new_uint32(args->xpath, zsvc_undeclared_vni(args->list_entry));
}

static const void *zsvc_undeclared_device_get_next(struct nb_cb_get_next_args *args)
{
	return zevpn_undeclared_read_device(zsvc_undeclared_vni(args->parent_list_entry),
					    args->list_entry);
}

static struct yang_data *zsvc_undeclared_device_get_elem(struct nb_cb_get_elem_args *args)
{
	return yang_data_new_string(args->xpath, args->list_entry);
}

/* ------------------------------------------------------------------ */
/* northbound registration                                             */
/* ------------------------------------------------------------------ */

#define SVC   "/frr-services:services"
#define IPVRF "/frr-vrf:vrf/frr-services:l3vpn/domain"

/*
 * frr-vrf in zebra: lib's classic list, and the root list, whose entries
 * zebra applies and whose state it answers.
 */
const struct frr_yang_module_info frr_vrf_zebra_info = {
	.name = "frr-vrf",
	.nodes = {
		FRR_VRF_LIB_NODES,
		{
			.xpath = "/frr-vrf:vrf",
			.cbs.apply_finish = zsvc_vrf_finish,
			.cbs.flags = F_NB_CB_FINISH_OBJECT | F_NB_CB_DESTROY_RECURSE,
			.cbs.get_next = zsvc_vrf_get_next,
			.cbs.get_keys = zsvc_vrf_get_keys,
			.cbs.lookup_entry = zsvc_vrf_lookup_entry,
			.priority = NB_DFLT_PRIORITY - 1,
		},
		{
			.xpath = "/frr-vrf:vrf/oper-vrf",
			.cbs.get_elem = zsvc_vrf_oper_vrf_get_elem,
		},
		{
			.xpath = "/frr-vrf:vrf/vrf-origin",
			.cbs.get_elem = zsvc_vrf_vrf_origin_get_elem,
		},
		{
			.xpath = NULL,
		},
	},
};

/*
 * /frr-services:services/ethernet-segment. The first finish of a transaction
 * takes all entries from the whole tree, so that a swap or a move is seen as
 * one change. It runs inside the commit: at a start the segments are there
 * before the configuration is reported as complete.
 */
static void zsvc_segment_finish(struct nb_cb_apply_finish_args *args)
{
	static uint64_t done;
	uint64_t transaction = nb_transaction_open();

	if (transaction && transaction == done)
		return;
	done = transaction;
	zebra_evpn_es_conf_commit(args->tree);
}

static const void *zsvc_segment_get_next(struct nb_cb_get_next_args *args)
{
	const struct zebra_es_conf *entry = args->list_entry, *entries;
	size_t n = zebra_evpn_es_conf_entries(&entries);

	entry = entry ? entry + 1 : entries;
	return n && entry < entries + n ? entry : NULL;
}

static int zsvc_segment_get_keys(struct nb_cb_get_keys_args *args)
{
	const struct zebra_es_conf *entry = args->list_entry;

	args->keys->num = 1;
	strlcpy(args->keys->key[0], entry->name, sizeof(args->keys->key[0]));
	return NB_OK;
}

static const void *zsvc_segment_lookup_entry(struct nb_cb_lookup_entry_args *args)
{
	return zebra_evpn_es_conf_find_name(args->keys->key[0]);
}

static struct yang_data *zsvc_segment_state_get_elem(struct nb_cb_get_elem_args *args)
{
	enum zebra_es_attachment_state state = zebra_evpn_es_conf_state(args->list_entry);

	return yang_data_new_string(args->xpath, zebra_evpn_es_conf_state2str(state));
}

const struct frr_yang_module_info frr_services_info = {
	.name = "frr-services",
	/* Also for commits made in zebra directly. */
	.validate_candidate = zebra_services_validate_candidate,
	/* the root list's entries, whose Linux VRFs validation reads */
	.validate_on = zsvc_validate_on,
	.nodes = {
		{
			.xpath = SVC "/evpn",
			.cbs.apply_finish = zsvc_node_evpn_finish,
			.cbs.flags = F_NB_CB_FINISH_OBJECT,
		},
		{
			.xpath = SVC "/domain",
			.cbs.apply_finish = zsvc_domain_finish,
			.cbs.flags = F_NB_CB_FINISH_OBJECT,
			.cbs.get_next = zsvc_domain_get_next,
			.cbs.get_keys = zsvc_domain_get_keys,
			.cbs.lookup_entry = zsvc_domain_lookup_entry,
		},
		{
			.xpath = SVC "/domain/evpn-state",
			.cbs.get_elem = zsvc_domain_evpn_state_get_elem,
		},
		{
			.xpath = IPVRF,
			.cbs.get_next = zsvc_ipvrf_get_next,
			.cbs.get_keys = zsvc_ipvrf_get_keys,
			.cbs.lookup_entry = zsvc_ipvrf_lookup_entry,
		},
		{
			.xpath = IPVRF "/evpn/instance-state",
			.cbs.get_elem = zsvc_ipvrf_state_get_elem,
		},
		{
			.xpath = IPVRF "/evpn/ip-prefix-routes/gateway-ip-resolution/oper-mode",
			.cbs.get_elem = zsvc_gateway_oper_mode_get_elem,
		},
		{
			.xpath = IPVRF "/evpn/ip-prefix-routes/gateway-ip-resolution/mode-origin",
			.cbs.get_elem = zsvc_gateway_mode_origin_get_elem,
		},
		{
			.xpath = SVC "/ethernet-segment",
			.cbs.apply_finish = zsvc_segment_finish,
			.cbs.flags = F_NB_CB_FINISH_OBJECT,
			.cbs.get_next = zsvc_segment_get_next,
			.cbs.get_keys = zsvc_segment_get_keys,
			.cbs.lookup_entry = zsvc_segment_lookup_entry,
		},
		{
			.xpath = SVC "/ethernet-segment/attachment-state",
			.cbs.get_elem = zsvc_segment_state_get_elem,
		},
		{
			.xpath = SVC "/vpls",
			.cbs.apply_finish = zsvc_vpls_finish,
			.cbs.flags = F_NB_CB_FINISH_OBJECT,
			.cbs.get_next = zsvc_vpls_get_next,
			.cbs.get_keys = zsvc_vpls_get_keys,
			.cbs.lookup_entry = zsvc_vpls_lookup_entry,
		},
		{
			.xpath = SVC "/vpls/domain",
			.cbs.get_next = zsvc_vpls_domain_get_next,
			.cbs.get_keys = zsvc_vpls_domain_get_keys,
			.cbs.lookup_entry = zsvc_vpls_domain_lookup_entry,
		},
		{
			.xpath = SVC "/vpls/domain/evpn/instance-state",
			.cbs.get_elem = zsvc_vpls_domain_state_get_elem,
		},
		{
			.xpath = SVC "/vpls/domain/evpn/default-gateway-community/oper-receive",
			.cbs.get_elem = zsvc_dg_oper_receive_get_elem,
		},
		{
			.xpath = SVC "/vpls/domain/evpn/default-gateway-community/receive-origin",
			.cbs.get_elem = zsvc_dg_receive_origin_get_elem,
		},
		{
			.xpath = SVC "/vpls/domain/evpn/arp-nd-community/oper-send",
			.cbs.get_elem = zsvc_nd_oper_send_get_elem,
		},
		{
			.xpath = SVC "/vpls/domain/evpn/arp-nd-community/send-origin",
			.cbs.get_elem = zsvc_nd_send_origin_get_elem,
		},
		{
			.xpath = SVC "/vpls/domain/evpn/arp-nd-community/oper-default-router-flag",
			.cbs.get_elem = zsvc_nd_oper_default_router_get_elem,
		},
		{
			.xpath = SVC "/vpls/domain/evpn/arp-nd-community/default-router-flag-origin",
			.cbs.get_elem = zsvc_nd_default_router_origin_get_elem,
		},
		{
			.xpath = SVC "/vpls/domain/evpn/arp-nd-community/oper-receive-immutable-flag",
			.cbs.get_elem = zsvc_nd_oper_receive_immutable_get_elem,
		},
		{
			.xpath = SVC "/vpls/domain/evpn/arp-nd-community/receive-immutable-flag-origin",
			.cbs.get_elem = zsvc_nd_receive_immutable_origin_get_elem,
		},
		{
			.xpath = SVC "/vpls/domain/evpn/arp-nd-community/oper-anycast-override-flag",
			.cbs.get_elem = zsvc_nd_oper_anycast_override_get_elem,
		},
		{
			.xpath = SVC "/vpls/domain/evpn/arp-nd-community/anycast-override-flag-origin",
			.cbs.get_elem = zsvc_nd_anycast_override_origin_get_elem,
		},
		{
			.xpath = SVC "/vpls/domain/evpn/arp-nd-community/anycast",
			.cbs.get_next = zsvc_dom_set_get_next,
			.cbs.get_keys = zsvc_dom_set_get_keys,
			.cbs.lookup_entry = zsvc_dom_set_lookup_entry,
		},
		{
			.xpath = SVC "/vpls/domain/evpn/arp-nd-community/anycast/name",
			.cbs.get_elem = zsvc_dom_set_name_get_elem,
		},
		{
			.xpath = SVC "/vpls/domain/evpn/arp-nd-community/anycast/oper-override-flag",
			.cbs.get_elem = zsvc_dom_set_override_get_elem,
		},
		{
			.xpath = SVC "/vpls/domain/evpn/arp-nd-community/anycast/override-flag-origin",
			.cbs.get_elem = zsvc_dom_set_override_origin_get_elem,
		},
		{
			.xpath = SVC "/vpls/domain/evpn/receive-state/unique-mac",
			.cbs.get_elem = zsvc_rcv_unique_mac_get_elem,
		},
		{
			.xpath = SVC "/vpls/domain/evpn/receive-state/irb-address",
			.cbs.get_elem = zsvc_rcv_irb_address_get_elem,
		},
		{
			.xpath = SVC "/vpls/domain/evpn/receive-state/device-mac",
			.cbs.get_elem = zsvc_rcv_device_mac_get_elem,
		},
		{
			.xpath = SVC "/vpls/domain/evpn/receive-state/local-irb-address",
			.cbs.get_elem = zsvc_rcv_local_irb_address_get_elem,
		},
		{
			.xpath = SVC "/vpls/domain/evpn/receive-state/local-remote-static",
			.cbs.get_elem = zsvc_rcv_local_remote_static_get_elem,
		},
		{
			.xpath = SVC "/vpls/domain/evpn/receive-state/local-irb-mac",
			.cbs.get_elem = zsvc_rcv_local_irb_mac_get_elem,
		},
		{
			.xpath = SVC "/vpls/domain/evpn/receive-state/local-remote-immutable",
			.cbs.get_elem = zsvc_rcv_local_remote_immutable_get_elem,
		},
		{
			.xpath = SVC "/vpls/domain/evpn/receive-state/last/reason",
			.cbs.get_elem = zsvc_rcv_last_reason_get_elem,
		},
		{
			.xpath = SVC "/vpls/domain/evpn/receive-state/last/mac",
			.cbs.get_elem = zsvc_rcv_last_mac_get_elem,
		},
		{
			.xpath = SVC "/vpls/domain/evpn/receive-state/last/address",
			.cbs.get_elem = zsvc_rcv_last_address_get_elem,
		},
		{
			.xpath = SVC "/vpls/domain/evpn/receive-state/last/vtep",
			.cbs.get_elem = zsvc_rcv_last_vtep_get_elem,
		},
		{
			.xpath = SVC "/vpls/domain/evpn/receive-state/last/time",
			.cbs.get_elem = zsvc_rcv_last_time_get_elem,
		},
		{
			.xpath = SVC "/vpls/irb/unique/oper-mac",
			.cbs.get_elem = zsvc_unique_oper_mac_get_elem,
		},
		{
			.xpath = SVC "/vpls/irb/unique/mac-origin",
			.cbs.get_elem = zsvc_unique_mac_origin_get_elem,
		},
		{
			.xpath = SVC "/vpls/irb/unique/advertise-state",
			.cbs.get_elem = zsvc_unique_advertise_state_get_elem,
		},
		{
			.xpath = SVC "/vpls/irb/unique/advertise-detail",
			.cbs.get_elem = zsvc_unique_advertise_detail_get_elem,
		},
		{
			.xpath = SVC "/vpls/irb/unique/conflict",
			.cbs.get_next = zsvc_unique_conflict_get_next,
			.cbs.get_keys = zsvc_peer_get_keys,
			.cbs.lookup_entry = zsvc_unique_conflict_lookup_entry,
		},
		{
			.xpath = SVC "/vpls/irb/unique/conflict/vtep",
			.cbs.get_elem = zsvc_peer_vtep_get_elem,
		},
		{
			.xpath = SVC "/vpls/irb/unique/conflict/address",
			.cbs.get_next = zsvc_peer_addrs_get_next,
			.cbs.get_elem = zsvc_addr_get_elem,
		},
		{
			.xpath = SVC "/vpls/irb/unique/conflict/other-mac",
			.cbs.get_next = zsvc_peer_macs_get_next,
			.cbs.get_elem = zsvc_mac_get_elem,
		},
		{
			.xpath = SVC "/vpls/irb/oper-svi",
			.cbs.get_elem = zsvc_irb_oper_svi_get_elem,
		},
		{
			.xpath = SVC "/vpls/irb/svi-state",
			.cbs.get_elem = zsvc_irb_svi_state_get_elem,
		},
		{
			.xpath = SVC "/vpls/irb/router-advertisement/send-state",
			.cbs.get_elem = zsvc_ra_send_state_get_elem,
		},
		{
			.xpath = SVC "/vpls/irb/router-advertisement/send-detail",
			.cbs.get_elem = zsvc_ra_send_detail_get_elem,
		},
		{
			.xpath = SVC "/vpls/irb/router-advertisement/warning",
			.cbs.get_next = zsvc_ra_warning_get_next,
			.cbs.get_elem = zsvc_ra_warning_get_elem,
		},
		{
			.xpath = SVC "/vpls/irb/router-advertisement/oper-device",
			.cbs.get_elem = zsvc_ra_oper_device_get_elem,
		},
		{
			.xpath = SVC "/vpls/irb/router-advertisement/oper-source-address",
			.cbs.get_elem = zsvc_ra_oper_source_address_get_elem,
		},
		{
			.xpath = SVC "/vpls/irb/router-advertisement/oper-source-mac",
			.cbs.get_elem = zsvc_ra_oper_source_mac_get_elem,
		},
		{
			.xpath = SVC "/vpls/irb/router-advertisement/sent",
			.cbs.get_elem = zsvc_ra_sent_get_elem,
		},
		{
			.xpath = SVC "/vpls/irb/router-advertisement/sent-to-all-nodes",
			.cbs.get_elem = zsvc_ra_sent_to_all_nodes_get_elem,
		},
		{
			.xpath = SVC "/vpls/irb/router-advertisement/last-sent",
			.cbs.get_elem = zsvc_ra_last_sent_get_elem,
		},
		{
			.xpath = SVC "/vpls/irb/router-advertisement/solicits-received",
			.cbs.get_elem = zsvc_ra_solicits_received_get_elem,
		},
		{
			.xpath = SVC "/vpls/irb/router-advertisement/advertisements-received",
			.cbs.get_elem = zsvc_ra_advertisements_received_get_elem,
		},
		{
			.xpath = SVC "/vpls/irb/router-advertisement/pending-withdrawals",
			.cbs.get_elem = zsvc_ra_pending_withdrawals_get_elem,
		},
		{
			.xpath = SVC "/vpls/irb/anycast",
			.cbs.get_next = zsvc_anycast_get_next,
			.cbs.get_keys = zsvc_anycast_get_keys,
			.cbs.lookup_entry = zsvc_anycast_lookup_entry,
		},
		{
			.xpath = SVC "/vpls/irb/anycast/oper-mac-ipv4",
			.cbs.get_elem = zsvc_anycast_oper_mac_ipv4_get_elem,
		},
		{
			.xpath = SVC "/vpls/irb/anycast/oper-mac-ipv6",
			.cbs.get_elem = zsvc_anycast_oper_mac_ipv6_get_elem,
		},
		{
			.xpath = SVC "/vpls/irb/anycast/mac-origin",
			.cbs.get_elem = zsvc_anycast_mac_origin_get_elem,
		},
		{
			.xpath = SVC "/vpls/irb/anycast/advertise-state",
			.cbs.get_elem = zsvc_anycast_advertise_state_get_elem,
		},
		{
			.xpath = SVC "/vpls/irb/anycast/advertise-detail",
			.cbs.get_elem = zsvc_anycast_advertise_detail_get_elem,
		},
		{
			.xpath = SVC "/vpls/irb/anycast/vrrp/ipv4-state",
			.cbs.get_elem = zsvc_anycast_vrrp_ipv4_state_get_elem,
		},
		{
			.xpath = SVC "/vpls/irb/anycast/vrrp/ipv6-state",
			.cbs.get_elem = zsvc_anycast_vrrp_ipv6_state_get_elem,
		},
		{
			.xpath = SVC "/vpls/irb/anycast/vrrp/ipv4-standby-state",
			.cbs.get_elem = zsvc_anycast_vrrp_ipv4_standby_state_get_elem,
		},
		{
			.xpath = SVC "/vpls/irb/anycast/vrrp/ipv6-standby-state",
			.cbs.get_elem = zsvc_anycast_vrrp_ipv6_standby_state_get_elem,
		},
		{
			.xpath = SVC "/vpls/irb/anycast/vrrp/ipv4-version",
			.cbs.get_elem = zsvc_anycast_vrrp_ipv4_version_get_elem,
		},
		{
			.xpath = SVC "/vpls/irb/anycast/vrrp/state-detail",
			.cbs.get_elem = zsvc_anycast_vrrp_state_detail_get_elem,
		},
		{
			.xpath = SVC "/vpls/irb/anycast/peer",
			.cbs.get_next = zsvc_anycast_peer_get_next,
			.cbs.get_keys = zsvc_peer_get_keys,
			.cbs.lookup_entry = zsvc_anycast_peer_lookup_entry,
		},
		{
			.xpath = SVC "/vpls/irb/anycast/peer/vtep",
			.cbs.get_elem = zsvc_peer_vtep_get_elem,
		},
		{
			.xpath = SVC "/vpls/irb/anycast/peer/static",
			.cbs.get_elem = zsvc_peer_static_get_elem,
		},
		{
			.xpath = SVC "/vpls/irb/anycast/peer/extra-address",
			.cbs.get_next = zsvc_peer_addrs_get_next,
			.cbs.get_elem = zsvc_addr_get_elem,
		},
		{
			.xpath = SVC "/vpls/irb/anycast/peer/missing-address",
			.cbs.get_next = zsvc_peer_missing_get_next,
			.cbs.get_elem = zsvc_addr_get_elem,
		},
		{
			.xpath = SVC "/vpls/irb/anycast/peer/other-mac",
			.cbs.get_next = zsvc_peer_macs_get_next,
			.cbs.get_elem = zsvc_mac_get_elem,
		},
		{
			.xpath = SVC "/undeclared-vni",
			.cbs.get_next = zsvc_undeclared_get_next,
			.cbs.get_keys = zsvc_undeclared_get_keys,
			.cbs.lookup_entry = zsvc_undeclared_lookup_entry,
			.cbs.lookup_next = zsvc_undeclared_lookup_next,
		},
		{
			.xpath = SVC "/undeclared-vni/vni",
			.cbs.get_elem = zsvc_undeclared_vni_get_elem,
		},
		{
			.xpath = SVC "/undeclared-vni/device",
			.cbs.get_next = zsvc_undeclared_device_get_next,
			.cbs.get_elem = zsvc_undeclared_device_get_elem,
		},
		{
			.xpath = NULL,
		},
	},
};
