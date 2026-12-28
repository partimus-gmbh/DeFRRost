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
#include "lib/zapi_evpn.h"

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
/* A read of every host is still to be asked for, by that or by the full run that goes on: none is read alone */
extern bool zebra_evpn_hosts_read_ahead(void);

/*
 * Why EVPN is off, for a show, read only. The EVPN VRF is checked first:
 * none (no EVPN VRF), live (a VRF in vrfs_by_name or vrfs_by_id holds the
 * selection's value now: vrf names that VRF) or unlisted (no listed VRF
 * holds it, nothing is read through it). The check compares the value
 * only: live does not say that vrf is the VRF the selection was set to, a
 * VRF made after that one ended can hold the same address. Unless
 * unlisted, off is ZEBRA_EVPN_RUNS while zebra_evpn_on(), else the first one that
 * holds of those behind it.
 */
enum zebra_evpn_off {
	ZEBRA_EVPN_RUNS = 0,
	/* the selection is unlisted, whether EVPN is on is not known */
	ZEBRA_EVPN_OFF_UNLISTED,
	ZEBRA_EVPN_OFF_NO_DOMAIN,
	ZEBRA_EVPN_OFF_STARTING,
	ZEBRA_EVPN_OFF_VRF_NOT_ACTIVE,
	ZEBRA_EVPN_OFF_VRF_NOT_FOUND,
	ZEBRA_EVPN_OFF_VRF_NOT_TAKEN_UP,
	ZEBRA_EVPN_OFF_REASONS,
};

enum zebra_evpn_selection {
	ZEBRA_EVPN_SEL_NONE,
	ZEBRA_EVPN_SEL_LIVE,
	ZEBRA_EVPN_SEL_UNLISTED,
};

struct zebra_evpn_why {
	enum zebra_evpn_selection selection;
	struct vrf *vrf;
	enum zebra_evpn_off off;
};
extern void zebra_evpn_off_reason(struct zebra_evpn_why *why);
/* off as the state leaf of the domain has it, NULL for one that is no state of a domain */
extern const char *zebra_evpn_off_name(enum zebra_evpn_off off);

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

/*
 * The VRF became active or is about to end: the EVPN VRF, the VRF's L3 instance
 * and the L2 instances with their SVI in it follow. It looks at no other tenant,
 * unless the EVPN VRF changes. While zebra ends it is zebra_evpn_stop().
 */
extern void zebra_evpn_vrf_changed(struct vrf *vrf);

/*
 * zebra ends: EVPN goes off with everything in it, planned once for all tenants.
 * In front of the first VRF's end, while every VRF, device and segment is there.
 * Nothing happens at a second call.
 */
extern void zebra_evpn_stop(void);

/*
 * The declared settings of a new zevpn: flooding, subnet advertisement.
 */
struct zebra_evpn;
extern void zebra_evpn_model_vni_settings(struct zebra_evpn *zevpn);
/*
 * The SVI that zevpn uses, against the VRF of the tenant that its bridge domain
 * declares: the one judgment, which bgpd is told and which the show has.
 */
extern enum zapi_evpn_svi zebra_evpn_svi_said(const struct zebra_evpn *zevpn);
/*
 * Whether that is "routed": only there are its subnets announced and is it a
 * member of the VRF's L3VNI.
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
extern void zebra_vxlan_print_vni(struct vty *vty, vni_t vni, bool use_json);
extern void zebra_vxlan_print_vnis(struct vty *vty, bool use_json);
extern void zebra_vxlan_print_vnis_detail(struct vty *vty, bool use_json);
extern void zebra_vxlan_print_rmacs_l3vni(struct vty *vty, vni_t vni,
					  bool use_json);
extern void zebra_vxlan_print_rmacs_all_l3vni(struct vty *vty, bool use_json);
extern void zebra_vxlan_print_nh_l3vni(struct vty *vty, vni_t vni,
				       bool use_json);
extern void zebra_vxlan_print_nh_svd(struct vty *vty, bool use_json);
extern void zebra_vxlan_print_nh_all_l3vni(struct vty *vty, bool use_json);
extern void zebra_vxlan_print_vrf_vni(struct vty *vty, struct zebra_vrf *zvrf,
				      json_object *json_vrfs);
extern void zebra_vxlan_svi_up(struct interface *ifp);
/*
 * What the kernel did to the rows of the neighbors on an SVI, whatever the looks at
 * the instances find: it is up again or has another MAC, or it is in another VRF.
 */
extern void zebra_vxlan_svi_vrf_changed(struct interface *svi);
struct zfdb_br_about;
/* A host's row on the port ifp is there, or is gone: about is what it is about */
extern int zebra_vxlan_local_mac_add_update(const struct zfdb_br_about *about,
					    struct interface *ifp, bool sticky,
					    bool local_inactive, bool dp_static);
extern int zebra_vxlan_local_mac_del(const struct zfdb_br_about *about);
extern int zebra_vxlan_check_readd_vtep(struct interface *ifp, vni_t vni, struct ipaddr *vtep_ip);
extern void zebra_vxlan_if_up(struct interface *ifp);
extern int zebra_vxlan_if_add(struct interface *ifp);
extern int zebra_vxlan_if_del(struct interface *ifp);
/*
 * The neighbors of tunnel endpoints on a single VXLAN device that nobody uses stay for a
 * time (zebra_evpn_nh_stay.h). They end with the device, when it goes down too. One of an
 * earlier zebra is found, and its time begins when the routes of that one are swept. The
 * first configuration is read: it has the keep-time.
 */
extern void zebra_vxlan_svd_nh_device_ends(const struct interface *svd_if);
extern void zebra_vxlan_svd_nh_found(struct interface *svd_if, const struct ipaddr *ip,
				     const struct ethaddr *mac);
extern void zebra_vxlan_svd_nh_swept(void);
extern void zebra_vxlan_svd_nh_config_read(void);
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
/* The SVI of the tenant's L3VNI if that is l3vni, whatever its state. NULL if there is none. */
extern const struct interface *zebra_vxlan_l3vni_svi(vrf_id_t tenant, vni_t l3vni);
/*
 * The number of the time for which the L3VNI of that incarnation has its VRF, 0
 * if it has none.
 */
extern uint64_t zebra_vxlan_l3vni_tenancy(vni_t l3vni, uint64_t incarnation);
/* bgpd's word on the next hop of a segment, of the L3VNI it named, told for that tenancy */
extern void zebra_vxlan_evpn_l3vni_nh_add(vni_t l3vni, uint64_t tenancy,
					  const struct ethaddr *rmac, const struct ipaddr *vtep_ip,
					  const struct evpn_nh_holder *holder, uint32_t session);
extern void zebra_vxlan_evpn_l3vni_nh_del(vni_t l3vni, uint64_t tenancy,
					  const struct ipaddr *vtep_ip,
					  const struct evpn_nh_holder *holder);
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

extern void zebra_evpn_init(void);
extern int vni_list_cmp(void *p1, void *p2);
extern void zebra_tunnel_dplane_result(struct zebra_dplane_ctx *ctx);
/*
 * Graceful restart: restore a flood entry zebra finds on the VXLAN device ifp
 * for vni into the object of vni that ifp is bound to, none if ifp is not the
 * VNI's device. One of an admitted VNI that several devices carry is removed
 * from the kernel.
 */
extern void zebra_vxlan_stale_hrep_add(const struct interface *ifp, struct ipaddr vtep_ip,
				       vni_t vni);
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
