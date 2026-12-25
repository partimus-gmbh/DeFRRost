// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra VxLAN (EVPN) Data structures and definitions
 * These are public definitions referenced by other files.
 * Copyright (C) 2016, 2017 Cumulus Networks, Inc.
 */

#ifndef _ZEBRA_VXLAN_H
#define _ZEBRA_VXLAN_H

#include <stdint.h>

#include "lib/vlan.h"
#include "lib/vxlan.h"
#include "lib/ipaddr.h"
#include "lib/if.h"

#include "zebra/zserv.h" /* ZAPI_HANDLER_ARGS */
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_evpn_domain.h" /* zebra_vrf_get_evpn */
#include "zebra/zebra_router.h"
/* struct zebra_evpn_decl */
#include "zebra/zebra_services.h"
#include "zebra/zebra_services_resolve.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct json_object json_object;
struct zebra_dplane_ctx;
struct evpn_nh_holder;
struct zebra_vxlan_if_update_ctx;
struct zfdb_dev_row;

/*
 * EVPN is on while a VRF is selected for it. The selection follows the domain
 * that frr-services declares, with a bgpd or without: at the end of zebra's
 * start, at each commit, at each VRF that is enabled or disabled and at each
 * request for everything. A rename of a VRF changes it at the next of these.
 * Every reader goes through zebra_evpn_on(), or zebra_evpn_on_vrf() where a
 * message names its VRF: on, and that VRF is the EVPN VRF.
 */
extern bool zebra_evpn_on(void);
/* zebra has read the kernel at its start: what frr-services declares is applied from here on */
extern bool zebra_evpn_started(void);
/*
 * zebra has read the kernel, and it is known whether the start is a graceful
 * one: what was declared so far is applied. Before the clients can connect.
 */
extern void zebra_evpn_start(void);
/* the VRF name of the underlay that is applied: once zebra has started and a domain is declared, else NULL */
extern const char *zebra_evpn_underlay_name(void);
extern bool zebra_evpn_on_vrf(const struct zebra_vrf *zvrf);
/*
 * A full read is still to begin that announces and reads every L2 instance, so
 * none that starts or changes in a pass is announced and none is read alone:
 * none began for the EVPN VRF that is selected, or the pass is that of a
 * request for everything and none runs.
 */
extern bool zebra_evpn_full_read_ahead(void);

/*
 * Why EVPN is off, for a show, read only. The EVPN VRF is checked first:
 * none (no EVPN VRF), live (a VRF in vrfs_by_name or vrfs_by_id holds the
 * selection's value now: vrf names that VRF) or unlisted (no listed VRF
 * holds it, nothing is read through it). The check compares the value
 * only: live does not say that vrf is the VRF the selection was set to, a
 * VRF made after that one ended can hold the same address. Unless
 * unlisted, on is zebra_evpn_on() and reason, while off, the first of: no
 * domain, zebra is starting, underlay VRF not active, not found by its id, not
 * taken up yet.
 * With unlisted the reason says so and on is not known.
 */
enum zebra_evpn_selection {
	ZEBRA_EVPN_SEL_NONE,
	ZEBRA_EVPN_SEL_LIVE,
	ZEBRA_EVPN_SEL_UNLISTED,
};

struct zebra_evpn_why {
	enum zebra_evpn_selection selection;
	struct vrf *vrf;
	bool on;
	const char *reason;
};
extern void zebra_evpn_off_reason(struct zebra_evpn_why *why);

/*
 * zebra_evpn_on() under the name its other callers use; a mechanical
 * rename of those callers can remove it.
 */
static inline bool is_evpn_enabled(void)
{
	return zebra_evpn_on();
}

/*
 * A VNI is admitted (zebra makes its zevpn and announces it) while EVPN is
 * on: the VNI of a bridge domain of frr-services while the domain's
 * transport/vxlan/admin-state is enable.
 */
extern bool zebra_evpn_vni_admitted(vni_t vni);

/*
 * What frr-services declares beside the domain and its instances
 * (zebra_evpn_domain.h), from the whole tree of a commit (zebra_services.c,
 * once per transaction), stored at any time, applied once zebra has started:
 * the domain's duplicate address detection, as one set.
 */
struct zebra_evpn_decl {
	struct zsvc_dad dad;
	/* the path of the domain's DAD set, with the domain's key */
	char dad_path[XPATH_MAXLEN];
};
extern void zebra_evpn_services_declare(struct zebra_evpn_decl *decl);

/*
 * The tree's duplicate address detection is not applied (a
 * declared domain whose resolved DAD detects): EVPN multihoming turns DAD
 * off while a local Ethernet segment exists (zebra_evpn_mh.c). Shown in
 * `show evpn [json]` (servicesEvpnNotApplied) with the reason. The check
 * runs where either side changes: a commit, zebra's start, the first local
 * segment and the last one gone; the log says it once per change to not
 * applied.
 */
extern bool zebra_evpn_dad_not_applied(void);
extern void zebra_evpn_dad_applied_check(void);

/*
 * An L3VNI is admitted (zebra sends it to the client and replays it) while
 * its instance is live: bound to its tenant's VRF (zebra_evpn_l3.h).
 */
extern bool zebra_evpn_l3vni_admitted(vni_t vni);

/* A VRF became active or inactive: the EVPN VRF and the L3 instances follow. */
extern void zebra_evpn_vrf_state_changed(void);

/*
 * The declared settings of a new zevpn: flooding, subnet advertisement.
 */
struct zebra_evpn;
extern void zebra_evpn_model_vni_settings(struct zebra_evpn *zevpn);
/*
 * Whether the VRF zevpn is bound into (its SVI's) is the VRF of the tenant
 * its bridge domain declares, never without a tenant or a declaration: only
 * there are its subnets announced and is it a member of the VRF's L3VNI.
 */
extern bool zebra_evpn_in_owner_vrf(const struct zebra_evpn *zevpn);

/* The duplicate address detection settings of zvrf, as one set. */
extern void zebra_vxlan_dad_apply(struct zebra_vrf *zvrf, bool detect, uint32_t time,
				  uint32_t max_moves, bool freeze, uint32_t freeze_time);

#ifndef INET6_GUA_ADDRSTRLEN
/* Use this for GUA IPv6 address len
 * NOTE: ideal place can be lib/prefix.h where
 * INET6_ADDRSTRLEN is defined.
 * It is used for column width of global IPv6
 * address rendering.
 * dead:beef:dead:beef:dead:beef:dead:beef + \0
 */
#define INET6_GUA_ADDRSTRLEN 40
#endif /* INET6_GUA_ADDRSTRLEN */

static inline int
is_vxlan_flooding_head_end(void)
{
	const struct zebra_vrf *zvrf = zebra_vrf_get_evpn();

	/* the one value anybody writes */
	return !zvrf || zvrf->vxlan_flood_ctrl == VXLAN_FLOOD_HEAD_END_REPL;
}

/* VxLAN interface change flags of interest. */
#define ZEBRA_VXLIF_LOCAL_IP_CHANGE     (1 << 0)
#define ZEBRA_VXLIF_MASTER_CHANGE       (1 << 1)
#define ZEBRA_VXLIF_VLAN_CHANGE         (1 << 2)
#define ZEBRA_VXLIF_MCAST_GRP_CHANGE    (1 << 3)
#define ZEBRA_VXLIF_MASTER_MAC_CHANGE (1 << 4)
/* with a master change: the bridge the device is on came up */
#define ZEBRA_VXLIF_MASTER_UP (1 << 5)

#define ZEBRA_VXLIF_VNI_UPDATE(__flags)                                        \
	((__flags) & (ZEBRA_VXLIF_VLAN_CHANGE | ZEBRA_VXLIF_MCAST_GRP_CHANGE))
#define ZEBRA_VXLIF_UPDATE(__flags)                                            \
	((__flags) & (ZEBRA_VXLIF_LOCAL_IP_CHANGE | ZEBRA_VXLIF_MASTER_CHANGE))

#define VNI_STR_LEN 32

/* ZAPI message handlers */
extern void zebra_vxlan_remote_macip_add(ZAPI_HANDLER_ARGS);
extern void zebra_vxlan_remote_macip_del(ZAPI_HANDLER_ARGS);
extern void zebra_vxlan_remote_vtep_add_zapi(ZAPI_HANDLER_ARGS);
extern void zebra_vxlan_remote_vtep_del_zapi(ZAPI_HANDLER_ARGS);
extern void zebra_vxlan_remote_end_zapi(struct zserv *client, struct zmsghdr *hdr,
					struct stream *msg, struct zebra_vrf *zvrf);
void zebra_vxlan_remote_vtep_add(vrf_id_t vrf_id, vni_t vni, struct ipaddr *vtep_ip,
				 int flood_control, uint32_t session);
extern void zebra_vxlan_remote_vtep_del(vrf_id_t vrf_id, vni_t vni, struct ipaddr *vtep_ip);
/* ZEBRA_EVPN_REPLAY: a client asks for the EVPN state of a scope. */
extern void zebra_vxlan_evpn_replay(ZAPI_HANDLER_ARGS);
extern void zebra_vxlan_evpn_replay_read_done(const struct zebra_dplane_ctx *ctx);
/* A test hook: every kernel read of a full EVPN replay is taken as failed while fail is set. */
extern void zebra_vxlan_evpn_replay_reads_fail(bool fail);
/*
 * A test hook: zebra has started, and a declaration of the domain (or none)
 * with the underlay VRF underlay, stored as a commit stores them, the
 * reconcile not run.
 */
extern void zebra_vxlan_evpn_declared_set(bool domain, const char *underlay);
extern void zebra_vxlan_evpn_replay_sync(ZAPI_HANDLER_ARGS);
/* Send the echo BGP waits for once nothing is pending any more. */
extern void zebra_vxlan_evpn_replay_sync_flush(void);
extern void zebra_vxlan_sg_replay(ZAPI_HANDLER_ARGS);

extern ifindex_t get_l3vni_svi_ifindex(vrf_id_t vrf_id);
extern ifindex_t get_l3vni_vxlan_ifindex(vrf_id_t vrf_id);
extern vni_t get_l3vni_vni(vrf_id_t vrf_id);
extern bool is_vrf_l3vni_svd_backed(vrf_id_t vrf_id);
extern void zebra_vxlan_print_specific_nh_l3vni(struct vty *vty, vni_t l3vni,
						struct ipaddr *ip, bool uj);
extern void zebra_vxlan_print_evpn(struct vty *vty, bool uj);
extern void zebra_vxlan_print_specific_rmac_l3vni(struct vty *vty, vni_t l3vni,
						  struct ethaddr *rmac,
						  bool use_json);
extern void zebra_vxlan_print_macs_vni(struct vty *vty, vni_t vni, bool use_json, bool detail);
extern void zebra_vxlan_print_macs_all_vni(struct vty *vty, bool print_dup, bool use_json);
extern void zebra_vxlan_print_macs_all_vni_detail(struct vty *vty, bool print_dup, bool use_json);
extern void zebra_vxlan_print_macs_all_vni_vtep(struct vty *vty, struct ipaddr *vtep_ip,
						bool use_json);
extern void zebra_vxlan_print_specific_mac_vni(struct vty *vty, vni_t vni, struct ethaddr *mac,
					       bool use_json);
extern void zebra_vxlan_print_macs_vni_vtep(struct vty *vty, vni_t vni, struct ipaddr *vtep_ip,
					    bool use_json);
extern void zebra_vxlan_print_macs_vni_dad(struct vty *vty, vni_t vni, bool use_json);
extern void zebra_vxlan_print_neigh_vni(struct vty *vty, vni_t vni, bool use_json);
extern void zebra_vxlan_print_neigh_all_vni(struct vty *vty, bool print_dup, bool use_json);
extern void zebra_vxlan_print_neigh_all_vni_detail(struct vty *vty, bool print_dup, bool use_json);
extern void zebra_vxlan_print_specific_neigh_vni(struct vty *vty, vni_t vni, struct ipaddr *ip,
						 bool use_json);
extern void zebra_vxlan_print_neigh_vni_vtep(struct vty *vty, vni_t vni, struct ipaddr *vtep_ip,
					     bool use_json);
extern void zebra_vxlan_print_neigh_vni_dad(struct vty *vty, vni_t vni, bool use_json);
extern void zebra_vxlan_print_vni(struct vty *vty, vni_t vni, bool use_json,
				  json_object *json_array);
extern void zebra_vxlan_print_vnis(struct vty *vty, bool use_json);
extern void zebra_vxlan_print_vnis_detail(struct vty *vty, bool use_json);
extern void zebra_vxlan_print_rmacs_l3vni(struct vty *vty, vni_t vni,
					  bool use_json);
extern void zebra_vxlan_print_rmacs_all_l3vni(struct vty *vty, bool use_json);
extern void zebra_vxlan_print_nh_l3vni(struct vty *vty, vni_t vni,
				       bool use_json);
extern void zebra_vxlan_print_nh_svd(struct vty *vty, bool use_json);
extern void zebra_vxlan_print_nh_all_l3vni(struct vty *vty, bool use_json);
extern void zebra_vxlan_print_l3vni(struct vty *vty, vni_t vni, bool use_json);
extern void zebra_vxlan_print_vrf_vni(struct vty *vty, struct zebra_vrf *zvrf,
				      json_object *json_vrfs);
extern int zebra_vxlan_svi_up(struct interface *ifp, struct interface *link_if);
extern int zebra_vxlan_svi_down(struct interface *ifp,
				struct interface *link_if);
/*
 * An SVI moves to another VRF (if_handle_vrf_change()): the L3VNI it serves
 * is up only while its SVI is in its VRF, the L2VNI it serves has the SVI's
 * VRF as its tenant. zebra_vxlan_svi_l3vni_up() before the move,
 * zebra_vxlan_svi_vrf_changed() with that after it.
 */
extern bool zebra_vxlan_svi_l3vni_up(struct interface *svi);
extern void zebra_vxlan_svi_vrf_changed(struct interface *svi, bool was_up);
/* A MAC-VLAN moves to another VRF: it gives an L3VNI's MAC only in its SVI's. */
extern void zebra_vxlan_macvlan_vrf_changed(struct interface *ifp);
extern int zebra_vxlan_handle_kernel_neigh_update(struct interface *ifp, struct interface *link_if,
						  struct ipaddr *ip, struct ethaddr *macaddr,
						  uint16_t state, bool is_own, bool is_router,
						  bool local_inactive, bool dp_static);
extern int zebra_vxlan_handle_kernel_neigh_del(struct interface *ifp,
				       struct interface *link_if,
				       struct ipaddr *ip);
extern int zebra_vxlan_local_mac_add_update(struct interface *ifp,
					    struct interface *br_if,
					    struct ethaddr *mac, vlanid_t vid,
					    bool sticky, bool local_inactive,
						bool dp_static);
extern int zebra_vxlan_local_mac_del(struct interface *ifp,
				     struct interface *br_if,
				     struct ethaddr *mac, vlanid_t vid);
extern int zebra_vxlan_check_readd_vtep(struct interface *ifp, vni_t vni, struct ipaddr *vtep_ip);
extern int zebra_vxlan_if_up(struct interface *ifp);
extern int zebra_vxlan_if_down(struct interface *ifp);
extern int zebra_vxlan_if_add(struct interface *ifp);
extern int zebra_vxlan_if_update(struct interface *ifp,
				 struct zebra_vxlan_if_update_ctx *ctx);
extern int zebra_vxlan_if_del(struct interface *ifp);
extern void zebra_vxlan_if_ref_cleanup(struct interface *ifp);
extern void zebra_vxlan_init_tables(struct zebra_vrf *zvrf);
extern bool zebra_evpn_owner(uint8_t proto, unsigned short instance);
extern void zebra_vxlan_close_tables(struct zebra_vrf *zvrf);
extern void zebra_vxlan_cleanup_tables(struct zebra_vrf *zvrf);
extern void zebra_vxlan_init(void);
extern void zebra_vxlan_terminate(void);
extern void zebra_vxlan_disable(void);
extern void zebra_vxlan_evpn_vrf_route_add(vrf_id_t vrf_id, const struct ethaddr *rmac,
					   const struct ipaddr *ip,
					   const struct evpn_nh_holder *holder, uint32_t session);
extern void zebra_vxlan_evpn_vrf_route_del(vrf_id_t vrf_id, const struct ipaddr *vtep_ip,
					   const struct evpn_nh_holder *holder);
/* bgpd's word on the next hop of a segment, of the L3VNI it named */
extern void zebra_vxlan_evpn_l3vni_nh_add(vni_t l3vni, uint64_t incarnation,
					  const struct ethaddr *rmac, const struct ipaddr *vtep_ip,
					  const struct evpn_nh_holder *holder, uint32_t session);
extern void zebra_vxlan_evpn_l3vni_nh_del(vni_t l3vni, uint64_t incarnation,
					  const struct ipaddr *vtep_ip,
					  const struct evpn_nh_holder *holder);
/*
 * bgpd's own hold on the next hop vtep_ip of a tenant ended a moment ago: if it
 * has none again, the groups that are kept for their routes alone go on without
 * that member.
 */
extern void zebra_vxlan_evpn_leaf_look(vrf_id_t tenant, const struct ipaddr *vtep_ip);
extern int zebra_vxlan_clear_dup_detect_vni_mac(struct zebra_vrf *zvrf,
						vni_t vni,
						struct ethaddr *macaddr,
						char *errmsg,
						size_t errmsg_len);
extern int zebra_vxlan_clear_dup_detect_vni_ip(struct zebra_vrf *zvrf,
					       vni_t vni, struct ipaddr *ip,
					       char *errmsg, size_t errmsg_len);
extern int zebra_vxlan_clear_dup_detect_vni_all(struct zebra_vrf *zvrf);
extern int zebra_vxlan_clear_dup_detect_vni(struct zebra_vrf *zvrf, vni_t vni);
extern void zebra_vxlan_handle_result(struct zebra_dplane_ctx *ctx);

extern void zebra_evpn_init(void);
extern void zebra_vxlan_macvlan_up(struct interface *ifp);
extern void zebra_vxlan_macvlan_down(struct interface *ifp);
extern int vni_list_cmp(void *p1, void *p2);
/*
 * The kernel shows an entry for vni on the VXLAN device ifp: row, or NULL for one
 * to a VTEP, which is never wished for a MAC that is here. True if zebra has the
 * MAC here: the entry is just the one that is wished for a segment without its
 * port, or the device's row is looked at and follows zebra's tables.
 */
extern bool zebra_vxlan_leftover_of_local_mac(const struct interface *ifp, vni_t vni,
					      const struct ethaddr *macaddr,
					      const struct zfdb_dev_row *row);
extern int zebra_vxlan_dp_network_mac_add(struct interface *ifp, struct interface *br_if,
					  struct ethaddr *macaddr, vlanid_t vid, vni_t vni,
					  bool sticky, bool dp_static,
					  const struct ipaddr *vtep_ip);

/*
 * A bridge-row FDB delete carries a VLAN and no VNI. Reinstall the
 * router-MAC for the L3VNI that owns that VLAN, if zebra still has it.
 */
extern void zebra_vxlan_check_readd_rmac(struct interface *ifp, struct ethaddr *mac, vlanid_t vid,
					 vni_t vni);

extern void zebra_vlan_dplane_result(struct zebra_dplane_ctx *ctx);
extern void zebra_tunnel_dplane_result(struct zebra_dplane_ctx *ctx);
/*
 * Graceful restart: restore an entry zebra finds on the VXLAN device ifp
 * for vni into the object of vni that ifp is bound to, none if ifp is not
 * the VNI's device. An entry of an admitted VNI that several devices
 * carry is removed from the kernel (zebra_vxlan_stale_row_ambiguous()).
 */
extern bool zebra_vxlan_stale_row_ambiguous(const struct interface *ifp, vni_t vni,
					    const struct ethaddr *mac,
					    const struct ipaddr *vtep_ip);
extern void zebra_vxlan_stale_hrep_add(const struct interface *ifp, struct ipaddr vtep_ip,
				       vni_t vni);
extern void zebra_vxlan_stale_remote_mac_add(const struct interface *ifp, struct ethaddr *macaddr,
					     struct ipaddr vtep_ip, bool sticky, vni_t vni);
/* An entry was taken in from the kernel: nobody has said it yet, a sweep has to come. */
extern void zebra_evpn_row_restored(void);
/* What no session behind the cut stale_up_to said goes (rib_session_is_stale()). */
extern void zebra_evpn_stale_entries_cleanup(int64_t stale_up_to);
/*
 * The client of zebra's EVPN messages: bgpd's asynchronous session of
 * instance 0 (zserv_find_client(ZEBRA_ROUTE_BGP, 0)), which gets the
 * VNIs, the MACs and the replay answers. Only it asks for replays and says the
 * peers of a segment: a bgpd -I N or the synchronous label-manager session does
 * not.
 */
extern bool zevpn_client_owns(const struct zserv *client);
#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_VXLAN_H */
