// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * frr-services: tenants, bridge domains, IRB and gateways in zebra.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_SERVICES_H
#define _ZEBRA_SERVICES_H

#include "northbound.h"
#include "prefix.h"
#include "ipaddr.h"
#include "vxlan.h"
/* VRF_NAMSIZ */
#include "vrf.h"

/* the inventory's entries */
#include "zebra/zebra_evpn_inst.h"

#ifdef __cplusplus
extern "C" {
#endif

/* irb/dataplane/linux/unique-on-interface */
enum zsvc_unique_on {
	ZSVC_UNIQUE_ON_SVI = 0,
	ZSVC_UNIQUE_ON_MACVLAN = 1,
};

/*
 * Derived values, shared by the candidate validation and zebra's objects.
 *
 * zsvc_vrf_linux(): the Linux VRF of an entry of /frr-vrf:vrf, its linux-vrf
 * or its name. zsvc_vpls_tenant_linux(): the Linux VRF of a bridge domain's
 * tenant, the default VRF without one, NULL when the entry its vrf names is
 * not in the tree. zsvc_anycast_mac(): an anycast set's MAC for one address family,
 * the configured mac, the VRRP MAC of a vrrp set or the RFC 9135 auto MAC.
 * Returns true if configured.
 * zsvc_anycast_has_af(): whether the set has addresses of the family.
 * zsvc_link_local(): a set's ipv6/link-local (af is the ipv6 node, may be
 * NULL). Returns true and fills ll for an address, sets is_auto for auto.
 * zsvc_irb_svi_anycast(): the anycast set on the SVI itself, NULL with
 * 'unique-on-interface svi' or without anycast sets.
 */
extern const char *zsvc_vrf_linux(const struct lyd_node *vrf, bool *configured);
extern const char *zsvc_vpls_tenant_linux(const struct lyd_node *vpls);
/*
 * The entries of /frr-vrf:vrf in the tree of any node of it, in their
 * order: the first (NULL if none), the one after vrf (NULL after the last).
 * zsvc_vrf_named(): the entry named name, NULL if none. zsvc_services_of():
 * /frr-services:services of the tree, NULL if none.
 */
extern bool zsvc_is_vrf_entry(const struct lyd_node *dnode);
extern const struct lyd_node *zsvc_vrf_first(const struct lyd_node *tree);
extern const struct lyd_node *zsvc_vrf_next(const struct lyd_node *vrf);
extern const struct lyd_node *zsvc_vrf_named(const struct lyd_node *tree, const char *name);
extern const struct lyd_node *zsvc_services_of(const struct lyd_node *tree);
/*
 * The VRF of the underlay of domain (a domain entry, NULL for none) into
 * vrf: the Linux VRF of the entry its underlay-vrf names, else the default
 * VRF.
 */
extern void zsvc_underlay_vrf(const struct lyd_node *domain, char *vrf, size_t size);
extern bool zsvc_anycast_mac(const struct lyd_node *anycast, bool ipv6, struct ethaddr *mac);
extern bool zsvc_anycast_has_af(const struct lyd_node *anycast, bool ipv6);
extern bool zsvc_link_local(const struct lyd_node *af, struct in6_addr *ll, bool *is_auto);
extern const struct lyd_node *zsvc_irb_svi_anycast(const struct lyd_node *irb);

/* Checks across the whole candidate, shared by mgmtd and zebra. */
extern int zebra_services_validate_candidate(const struct nb_config *candidate,
					     const struct nb_config_cbs *changes, char *errmsg,
					     size_t errmsg_len);

/*
 * The EVPN service leaves: of every node of configuration below the parts
 * zsvc_evpn_roots names (relative to /frr-services:services, or for
 * "l3vpn/..." to an entry of /frr-vrf:vrf), the daemons
 * that apply it and whether it is built. The candidate validation refuses an entry of a list or a leaf the
 * tree writes itself whose row is not built, or that has no row, by its
 * path with ZSVC_NOT_BUILT: no EVPN setting is taken and ignored.
 *
 * zsvc_evpn_row_has(): whether row is the one of path, the data path below
 * /frr-services:services or a vrf entry, without keys ("domain/evpn/flooding",
 * "l3vpn/domain/evpn/l3vni").
 * zsvc_evpn_in_scope(): whether path is in a part the table covers.
 * zsvc_evpn_row_of(): the row of path, NULL if none.
 */
#define ZSVC_OWNER_ZEBRA 0x1
#define ZSVC_OWNER_BGPD	 0x2

struct zsvc_evpn_row {
	/* the data path below services or a vrf entry, without keys */
	const char *path;
	/* ZSVC_OWNER_*: who applies it */
	unsigned int owners;
	/* not built yet: refused where a tree writes it */
	bool not_built;
	/* the row covers every node below its container, not the node itself */
	bool below;
};

extern const char *const zsvc_evpn_roots[];
extern const struct zsvc_evpn_row zsvc_evpn_rows[];
extern bool zsvc_evpn_row_has(const struct zsvc_evpn_row *row, const char *path);
extern bool zsvc_evpn_in_scope(const char *path);
extern const struct zsvc_evpn_row *zsvc_evpn_row_of(const char *path);

/* The refusal of a node that is not built, behind its path and ": ". */
#define ZSVC_NOT_BUILT "this setting is not built yet, remove it from the configuration"
/* The refusal of a second domain, followed by ": " and both names. */
#define ZSVC_ONE_DOMAIN "Only one domain is supported"

/* The nodes of other modules whose change runs the rules (validate_on). */
extern const char *const zsvc_validate_on[];

/* mgmtd's module info: no config callbacks, only the candidate check. */
extern const struct frr_yang_module_info frr_services_cli_info;

/* zebra's module info: the backend for /frr-services:services. */
extern const struct frr_yang_module_info frr_services_info;
/* zebra's frr-vrf: lib's classic list and the root list /frr-vrf:vrf */
extern const struct frr_yang_module_info frr_vrf_zebra_info;

/*
 * Gateway advertisement input for zebra_evpn_adv, see zebra_services.c.
 * zsvc_adv_begin() takes the device snapshot for a batch of
 * zsvc_adv_desired() calls (all: the batch covers every VNI, so the
 * waiting disagreements are collected anew, commit: a commit asked for it,
 * for the debug log), which hand the routes the IRB sets of the
 * bridge domain bound to vni want and the kernel confirms to cb, one per
 * address (mac_only: one per MAC, possibly twice). Returns false if no
 * single bridge domain with an IRB uses the VNI.
 * zsvc_adv_warn_delay(): seconds until a waiting disagreement is due for
 * its report (evaluate again then), -1 if none waits.
 */
struct zsvc_adv_entry {
	ifindex_t ifindex; /* the device carrying it */
	struct ethaddr mac;
	struct ipaddr ip; /* IPADDR_NONE with mac_only */
	bool mac_only;
	bool export; /* to BGP; else the node only holds the address */
	bool unique; /* the unique set, else an anycast set */
	bool anycast;
	bool router;	/* IPv6 router flag */
	uint8_t arp_nd; /* ZEBRA_MACIP_ARP_ND_* of the route */
};
typedef void (*zsvc_adv_cb)(const struct zsvc_adv_entry *e, void *arg);

/* How long a disagreement with the kernel lasts before zebra reports it */
#define ZSVC_WARN_HOLD_SECS 60

/*
 * Whether the bridge domain bound to vni advertises MAC/IP routes at all
 * (domain/evpn/mac-ip/advertise): false only if one bridge domain uses
 * the VNI and disables it.
 */
extern bool zsvc_vni_mac_ip_advertise(vni_t vni);

/*
 * What this node established of the local delivery of a MAC in the bridge
 * domain of a VNI, from the kernel's confirmed state:
 *
 * NOT_DELIVERED: no set with a standby has a device of the MAC here.
 * PENDING: a set wants the delivery, which is not bound yet: nothing is
 *   established, the node attracts nothing.
 * HELD: no add of the bridge's own entry of the MAC is outstanding, and
 *   the entry is not in or zebra's drop filter is: the node attracts
 *   nothing, a peer's route installs.
 * ENTRY: the bridge's own entry is in and the drop filter is not, or an
 *   add of the entry is outstanding, but the node is not ready to route for
 *   the MAC: nothing is advertised, and a peer's route is refused quietly,
 *   as installing it replaces the entry.
 * READY: the entry in, the filter confirmed out, the device up and not
 *   protodown: the node advertises the MAC and refuses a peer's route
 *   quietly.
 */
enum zsvc_mac_delivery {
	ZSVC_MAC_NOT_DELIVERED,
	ZSVC_MAC_PENDING,
	ZSVC_MAC_HELD,
	ZSVC_MAC_ENTRY,
	ZSVC_MAC_READY,
};
extern enum zsvc_mac_delivery zsvc_vni_mac_delivery(vni_t vni, const struct ethaddr *mac);

extern void zsvc_adv_begin(bool all, bool commit);
extern bool zsvc_adv_desired(vni_t vni, zsvc_adv_cb cb, void *arg);
extern long zsvc_adv_warn_delay(void);

/*
 * zsvc_adv_peers_check(): after a reconcile pass of the EVPN, compare the
 * peers advertising its anycast sets with the sets and report a lasting
 * difference. zsvc_vni_default_gateway_as_static(): whether a received Default
 * Gateway community counts as the static flag in the VNI's bridge domain
 * (evpn/default-gateway-community/receive of the bridge domain in its
 * domain, the domain or the node, the node's for a VNI no single bridge
 * domain uses).
 */
extern void zsvc_adv_peers_check(vni_t vni);

/*
 * A device, an address, a bridge VLAN or a tunnel may have changed, or
 * whether EVPN is ready for a VNI: the IRBs look again where their router
 * advertisements come from, which vrrp sets can serve and which devices
 * of them are protodown. Cheap without any.
 */
extern void zsvc_irb_devices_schedule(void);
/* mgmtd applied the initial configuration */
extern void zebra_services_config_ready(void);
/*
 * The same look, now: for the one caller that must know the answer before
 * it goes on, an interface that came up and is about to advertise for
 * itself. Cheap without any IRB that has router advertisements or a vrrp
 * set.
 */
extern void zsvc_irb_devices_sync(void);
extern bool zsvc_vni_default_gateway_as_static(vni_t vni);
/*
 * Whether the learned hosts' IPv6 routes of the VNI carry the ARP/ND
 * community: evpn/arp-nd-community/send always (the node's value for a
 * VNI no single bridge domain uses).
 */
extern bool zsvc_vni_arp_nd_hosts(vni_t vni);
/*
 * Whether a peer's IPv6 route without an ARP/ND community makes a router
 * in the VNI: evpn/arp-nd-community/default-router-flag router (the
 * node's value for a VNI no single bridge domain uses).
 */
extern bool zsvc_vni_arp_nd_default_router(vni_t vni);
/*
 * Whether a peer's binding with the ARP/ND community's I flag is immutable
 * in the VNI: evpn/arp-nd-community/receive-immutable-flag honor (the
 * node's value for a VNI no single bridge domain uses).
 */
extern bool zsvc_vni_arp_nd_honor_immutable(vni_t vni);

/*
 * A client's protodown request for ifp (reason on or off): true if a vrrp
 * set holds the device's protodown, which records the request and applies
 * it when it lets the device go. false: the request is the client's to make.
 */
extern bool zebra_services_protodown_client(struct interface *ifp, uint32_t reason, bool on);
/* The kernel reports whether FRR's protodown reason is set on ifp. */
extern void zebra_services_protodown_seen(struct interface *ifp, bool frr_reason);

struct zebra_dplane_ctx;
/* The result of a request for the bridge's own entry of a MAC (DPLANE_MAC_BRIDGE_LOCAL). */
extern void zebra_services_bridge_local_result(struct zebra_dplane_ctx *ctx);
/* The result of an address request (DPLANE_OP_ADDR_INSTALL or _UNINSTALL). */
extern void zebra_services_addr_result(struct zebra_dplane_ctx *ctx);
/* The result of a protodown request made with a request id. */
extern void zebra_services_protodown_result(struct interface *ifp, struct zebra_dplane_ctx *ctx);
/* The kernel added (present) or deleted the address p of ifp, with its ZEBRA_IFA_* flags. */
extern void zebra_services_addr_seen(struct interface *ifp, const struct prefix *p, bool present,
				     uint32_t flags);
/* The kernel holds, or no longer holds, the bridge's own entry of mac on vid. */
extern void zebra_services_bridge_local_seen(ifindex_t br, uint16_t vid, const struct ethaddr *mac,
					     bool present);
struct tc_filter;
/*
 * Whether a filter request reaches a key zebra keeps for its own drop
 * filters: a clsact ingress at preference 16, or a handle in 0x5e000000 to
 * 0x5fffffff, or (delete) every preference at once. A ZAPI client's request
 * there is refused.
 */
extern bool zebra_services_tc_reserved(const struct tc_filter *f, bool delete);
/* ifp left the kernel, and what the kernel had on it went with it. */
extern void zebra_services_if_gone(struct interface *ifp);

/* Set up what frr-services needs of zebra's clients (zebra_router_init()). */
extern void zebra_services_init(void);
/* Free all frr-services objects at shutdown. */
extern void zebra_services_terminate(void);

struct zserv;
/*
 * ZEBRA_SVC_VRRP_SUBSCRIBE: client (vrrpd) takes the bindings of the VRRP
 * instances of the vrrp sets, all of them now and every change.
 */
extern void zsvc_vrrp_subscribe(struct zserv *client);
/*
 * ZEBRA_SVC_VRRP_STATE: the state of a VRRP instance, from the client that
 * subscribed. zebra serves a family of a vrrp set only while it reports
 * master, and drops every state when the client goes.
 */
struct zapi_svc_vrrp_state;
extern void zsvc_vrrp_state_report(struct zserv *client, const struct zapi_svc_vrrp_state *st);

/*
 * L3VNIs: who may own the L3VNI of a VRF, by VRF name. ZSVC_L3_LEGACY is
 * frr-zebra's vrf l3vni-id (realized while the connected bgpd is classic or
 * unset), ZSVC_L3_SERVICE the l3vni of a vrf entry's l3vpn block (realized in
 * model mode while EVPN is on, the domain's vxlan is enabled and the VRF is
 * active). The candidate validation keeps the two apart by VNI and by VRF
 * name on the final tree.
 */
enum zsvc_l3_owner {
	ZSVC_L3_LEGACY = 1,
	ZSVC_L3_SERVICE = 2,
};

struct zsvc_l3vni {
	char vrf[VRF_NAMSIZ + 1];
	vni_t vni;
	uint8_t owner;	  /* enum zsvc_l3_owner */
	bool prefix_only; /* legacy prefix-routes-only, false for a service */
};

enum zsvc_l3op_kind {
	ZSVC_L3OP_REMOVE, /* take the realization back */
	ZSVC_L3OP_FILTER, /* realized, only prefix_only changes */
	ZSVC_L3OP_ADD,	  /* realize */
};

struct zsvc_l3op {
	enum zsvc_l3op_kind kind;
	struct zsvc_l3vni l3;
};

/*
 * The l3vnis declared in the tree of any node of it (may be NULL): per vrf
 * entry with l3vpn/domain/evpn/l3vni, its Linux VRF and the VNI, owner
 * ZSVC_L3_SERVICE. A darr the caller frees.
 */
extern struct zsvc_l3vni *zsvc_l3vni_declared(const struct lyd_node *tree);

/*
 * The inventory of the EVPN instances declared in the tree of any node of
 * it (NULL: a tree without a domain), a darr the caller frees, in the
 * tree's order: an L2 entry per vpls/domain entry with evpn/vni, its
 * tenant the vrf entry the vpls names ("" for none) and that entry's Linux
 * VRF (the default VRF without a tenant), then an L3 entry per vrf entry's
 * l3vpn/domain entry with evpn/l3vni and the vrf entry's Linux VRF. A vpls
 * whose tenant has no vrf entry is skipped, as an entry without its VNI.
 * The incarnations are 0.
 */
extern struct zevpn_inst_entry *zsvc_inventory_build(const struct lyd_node *tree);

/*
 * The check against the legacy L3VNIs legacy (darr, owner ZSVC_L3_LEGACY):
 * a VNI of a bridge domain or a vrf entry's l3vni that is a legacy
 * l3vni-id, and an l3vni of a vrf entry whose Linux VRF has a legacy
 * l3vni-id, are refused, in the tree of any node of it (may be NULL). The
 * candidate validation reads legacy from /frr-vrf:lib.
 */
extern int zsvc_check_legacy_l3vnis(const struct lyd_node *tree, const struct zsvc_l3vni *legacy,
				    char *errmsg, size_t errmsg_len);

/*
 * The operations that take realized (darr) to wanted (darr), in this order:
 * every removal, then every filter change, then every add (a swap of two
 * VRFs' L3VNIs never meets itself). An entry is the same when
 * VRF name, VNI and owner match. Appended to *ops (darr).
 */
extern void zsvc_l3vni_plan(const struct zsvc_l3vni *realized, const struct zsvc_l3vni *wanted,
			    struct zsvc_l3op **ops);

/*
 * The first node the tree of tree (any node of it, may be NULL) writes below
 * services or a vrf entry's l3vpn block that only a model bgpd's EVPN mode
 * applies (zebra logs it as ignored while the mode is unset): a leaf of a row bgpd alone applies, the l3vni of an IP-VRF, and
 * the settings zebra takes from the tree in model mode only (flooding,
 * duplicate-address-detection, advertise-subnet-prefix-route). Its data
 * path into path, false if there is none.
 */
extern bool zsvc_evpn_mode_owned(const struct lyd_node *tree, char *path, size_t size);

/*
 * The duplicate the rules name of n uses given in this order (keys[i] the
 * value, whats[i] its user): the two users of the first value used twice,
 * in the rules' order (by value, then by user). False if none. For the unit
 * program: it hands the comparator input in any order, which a tree of
 * libyang (a list ordered by system, sorted) does not.
 */
extern bool zsvc_duplicate_pair(const char *const *keys, const char *const *whats, unsigned int n,
				char *first, char *second, size_t size);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_SERVICES_H */
