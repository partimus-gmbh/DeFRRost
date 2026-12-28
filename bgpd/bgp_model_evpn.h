// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * EVPN of a model bgpd (bgpd --model). The model reaches EVPN state only
 * through this file. The ZAPI side: the drops of zebra's messages before
 * an object is held, the end of a replay of one object, and a hidden
 * command that asks zebra for a replay.
 *
 * The domain and the L2VNIs of the bridge domains (the MAC-VRFs) are
 * objects of the tree.
 * - EVPN is on in bgpd while the tree declares a domain and the default
 *   instance has its AS (bgp->evpn_model_domain).
 * - One object per bridge domain in the domain, by its VNI, with three
 *   identities: declared (the service, the tenant's VRF name, the
 *   VNI, its settings), bound (zebra's last VNI add), published (the VNI
 *   of the default instance is live: EVPN_BD_FLAG_LIVE). An object is live only
 *   while it is declared and zebra has added it, which zebra does while it
 *   serves the bridge domain, its SVI in the tenant's VRF among that. It
 *   originates only while it also has its RD. Else the reason is shown (show
 *   bgp l2vpn evpn vni [N] json: modelReason, rdConflict). An object that
 *   goes live asks for its replay where bgpd may have dropped what zebra sent
 *   of it since its last request: zebra sends its MACs and neighbors once.
 * - The number of an auto RD is the rd/auto-index, else the VNI. A
 *   configured type-1 RD of the router-id needs its number too. One pass
 *   gives all numbers, those of the local segments' fragments behind the
 *   objects' (bgp_rd_index.h): at each apply, at a new router-id, and for
 *   the fragments alone shortly after one came or went. An object
 *   whose number another one has (rdConflict), or for which no router-id
 *   is known, is not a deleted VNI: it stays live, keeps what it imported
 *   and goes on importing, and originates nothing (every route it
 *   originated withdrawn under the RD it had).
 * - The replay: a full replay is asked at
 *   connect and when EVPN goes on, never while EVPN is off in bgpd (the
 *   request waits for the default instance and the domain); a request zebra
 *   answered "not ready" is kept by zebra and not sent again. Each request
 *   has an id and its DONE names it: only the DONE of the last full
 *   request ends the full replay, and an object's replay is pending until
 *   the DONE of its own last request. An object a commit declares while
 *   EVPN was on already is asked for alone.
 */

#ifndef _FRR_BGP_MODEL_EVPN_H
#define _FRR_BGP_MODEL_EVPN_H

#include "ipaddr.h"
#include "json.h"
#include "prefix.h"
#include "vrf.h"
#include "vxlan.h"
#include "yang.h"

#include "bgpd/bgp_evpn_bd_link.h"
#include "bgpd/bgp_evpn_domain.h"
#include "bgpd/bgp_evpn_domain_status.h"

struct bgp;
struct bgp_model_change;
struct evpn_bd;
struct zapi_evpn_name;

/*
 * Every message of zebra about an instance names it (zapi_evpn.h). It is
 * of the object of exactly this name, or it is dropped and nothing
 * remembers it: an object asks for its replay when it is made, and what
 * zebra has of an object that ended went with it.
 */

/*
 * Whether the bridge domain of this name is live: zebra's MAC/IP, ES-EVI
 * and IRB hold messages of another one are dropped, the replay of the
 * object brings them when it goes live.
 */
extern bool bgp_model_evpn_live(const struct zapi_evpn_name *name);

/* The name of the bridge domain that has vni now, false for none. */
extern bool bgp_model_evpn_vni_name(vni_t vni, struct zapi_evpn_name *name);

/* The name of the L3VNI bgp_vrf has from zebra, false while it has none. */
extern bool bgp_model_evpn_l3vni_name(const struct bgp *bgp_vrf, struct zapi_evpn_name *name);

/*
 * Whether it is live by the word of the zebra before alone: this one has not
 * sent its add, and the echo of the replay takes it down then.
 */
extern bool bgp_model_evpn_vni_stale(vni_t vni);

/*
 * Whether an IP-VRF is declared for the VRF of bgp, by the VRF's name: its
 * number is unknown until zebra names the VRF, which can be behind the load.
 * Only a commit changes the answer.
 */
extern bool bgp_model_evpn_ipvrf_declared(const struct bgp *bgp);

/*
 * The IP-VRF of a vrf entry (its l3vpn/domain/evpn with an l3vni) is an object of
 * the tree, as a bridge domain is: declared (the service, its VRF
 * name, its L3VNI, its settings), bound (zebra's last L3VNI add of that
 * VRF), published (the vrf entry's instance holds the L3VNI: bgp->l3vni);
 * the last two are one value (bgp_evpn_link_bind.h). The
 * instance of vrf default is the default instance, which is the EVPN
 * instance as well; a tenant's is the instance of its VRF. The model makes
 * and ends the instances, never zebra. An IP-VRF
 * is published only while it is declared, zebra has its L3VNI in the
 * vrf entry's VRF and the vrf entry's instance runs; it originates IP prefix
 * routes only while its RD also has its index (else it imports only).
 *
 * zebra's L3VNI add and delete (model mode): the object of the name takes
 * the binding and publishes it where the checks pass, no object: the
 * message is dropped. vrf_id is the VRF zebra has the L3VNI in. rt2 send of
 * the tree, not zebra's filter, decides the L3 attributes of the RT-2.
 */
extern int bgp_model_evpn_l3vni_add(const struct zapi_evpn_name *name, vrf_id_t vrf_id,
				    const struct zapi_evpn_l3_said *said);
extern int bgp_model_evpn_l3vni_del(const struct zapi_evpn_name *name, vrf_id_t vrf_id);

/*
 * The VRF of the instance bgp_vrf goes away (model mode, before the
 * instance gives up its VRF id). What bgpd holds of zebra's state of that
 * VRF cannot be kept current while it is away. So the instance gives it up
 * first: its L3VNI is unpublished (its routes withdrawn, its imports
 * uninstalled). The subnets are the bridge domains', zebra's deletes find
 * them by name. With the VRF of the transport all of it goes
 * (bgp_evpn_zebra_transport_away()).
 */
extern void bgp_model_evpn_vrf_away(struct bgp *bgp_vrf);

/*
 * The VRF of the tenant instance bgp_vrf is back (model mode, after the
 * instance took its VRF id): the replay of its IP-VRF is asked, which
 * sends the L3VNI again.
 */
extern void bgp_model_evpn_vrf_back(struct bgp *bgp_vrf);

/*
 * The number of the auto RD of the IP-VRF of bgp_vrf (rd auto-index, else the
 * L3VNI) once the instance has taken it, 0 while the IP-VRF has none, or with no
 * IP-VRF declared (no RD, nothing published).
 */
extern uint16_t bgp_model_evpn_vrf_rd_index(const struct bgp *bgp_vrf);

/* The number configured for vni in the election of a segment's forwarder, 0: none. */
extern uint32_t bgp_model_evpn_vni_evi(vni_t vni);

/*
 * Whether the object of vni has its RD, an auto RD derived from its number
 * (which the VNI takes behind the pass that gives it). A VNI without an object
 * answers true, its own fields decide.
 * evpn_bd_held_rd() asks it for every local route of the VNI.
 */
extern bool bgp_model_evpn_vni_rd_held(vni_t vni);

/*
 * Whether the IP-VRF object of bgp_vrf has its RD, an auto RD derived from
 * its number as for a VNI; false without an IP-VRF. bgp_evpn_vrf_held_rd() asks it.
 */
extern bool bgp_model_evpn_vrf_rd_held(const struct bgp *bgp_vrf);

/*
 * Why the object of vni, the IP-VRF of bgp_vrf, holds no RD, into buf. For vni
 * false where no object is declared; for bgp_vrf without an IP-VRF that none is
 * declared.
 */
extern bool bgp_model_evpn_vni_rd_none(vni_t vni, char *buf, size_t size);
extern void bgp_model_evpn_vrf_rd_none(const struct bgp *bgp_vrf, char *buf, size_t size);

/*
 * zebra's VNI add and delete (model mode): the object of the name takes
 * the binding and goes live where its checks pass; no object: the
 * message is dropped. The return value is the one of the ZAPI callback.
 */
extern int bgp_model_evpn_vni_add(struct bgp *bgp, const struct zapi_evpn_name *name,
				  const struct zapi_evpn_l2_said *said);
extern int bgp_model_evpn_vni_del(struct bgp *bgp, const struct zapi_evpn_name *name);

/*
 * For the shows: the Linux VRF of the bridge domain that has vni, the default one
 * for one that names no vrf, and whether its VTEP is the router ID, as zebra said
 * no address for it.
 */
extern const char *bgp_model_evpn_vni_vrf(vni_t vni);
extern bool bgp_model_evpn_vni_endpoint_follows(vni_t vni);

/*
 * The echo of zebra's full replay (bgp_evpn_zebra_replay_synced()) for the
 * VNIs vpns (a darr) of the EVPN instance bgp: a published object whose
 * add the replay brought sweeps what the replay left out of its local MACs
 * and neighbors (complete: zebra read them all) and IRB entries; one whose
 * add it did not bring is gone with the old zebra. None of vpns is freed.
 */
extern void bgp_model_evpn_vnis_synced(struct bgp *bgp, struct evpn_bd **vpns, bool complete);

/*
 * zebra's word on a subnet of the bridge domain name: its object has the
 * subnet from an add to the delete, and its end takes it along. No VRF is
 * asked for: zebra's delete can come when the tenant's VRF is gone.
 */
extern void bgp_model_evpn_subnet(const struct zapi_evpn_name *name, const struct prefix *p,
				  bool add);

/*
 * The echo of zebra's full replay: the subnets an earlier zebra told and
 * this one did not go, of every bridge domain that is declared.
 */
extern void bgp_model_evpn_subnets_synced(void);

/*
 * Whether a bridge domain of the tenant of the instance bgp_vrf has the
 * subnet p, and func called with each subnet they have, once also where two
 * have it. func changes none.
 */
extern bool bgp_model_evpn_ipvrf_has_subnet(const struct bgp *bgp_vrf, const struct prefix *p);
extern void bgp_model_evpn_ipvrf_subnets(struct bgp *bgp_vrf,
					 void (*func)(struct bgp *bgp_vrf, const struct prefix *p,
						      void *arg),
					 void *arg);

/*
 * The echo of zebra's full replay for the tenant instance bgp_vrf that
 * holds an L3VNI and is marked since bgpd connected
 * (BGP_VRF_ZEBRA_RESYNC): no add of the L3VNI reached it since, so it is
 * gone with the old zebra. bgp_vrf is freed where it is an automatic one.
 */
extern void bgp_model_evpn_ipvrf_synced(struct bgp *bgp_vrf);

/*
 * Whether vpn is linked to an IP-VRF by the configuration and by what bgpd
 * has published, or why not (bgp_evpn_bd_link.h). *bgp_vrf is the running
 * instance of the IP-VRF of the vrf entry its bridge domain names, NULL for
 * none. at_hand is an instance the caller has that may be it, NULL for none.
 */
extern enum bgp_evpn_bd_link_reason
bgp_model_evpn_bd_link(const struct evpn_bd *vpn, struct bgp *at_hand, struct bgp **bgp_vrf);

/*
 * func called with each VNI bgpd has of the bridge domains whose vrf entry
 * is the one of the IP-VRF of the instance bgp_vrf, by VNI. func makes and
 * ends no bridge domain.
 */
extern void bgp_model_evpn_ipvrf_bds(struct bgp *bgp_vrf,
				     void (*func)(struct evpn_bd *vpn, struct bgp *bgp_vrf));

/*
 * zebra ended the replay of one object (ZEBRA_EVPN_REPLAY_DONE of scope
 * instance, enum zapi_evpn_replay_scope): the object's replay is no longer
 * pending; nothing is swept, the object held no local state. zebra ends
 * the request for an instance it does not have too. An IP-VRF the DONE
 * (ready) finds without its L3VNI is not asked again until zebra sends the
 * L3VNI's add.
 */
extern void bgp_model_evpn_replay_done(const struct zapi_evpn_name *name, bool ready, uint32_t id);

/*
 * zebra ended a full replay (scope all) with ready, complete and the
 * request's id: true when bgpd takes it (the SYNC, then the sweep, and
 * when its kernel reads failed another full replay later); false
 * for a "not ready" answer (zebra keeps the request and replays when its
 * EVPN goes on), and for the DONE of a request a later one replaced or of
 * a read nobody asked for (id 0) while a request is out (that request's
 * DONE follows). A full replay taken ends the wait of the IP-VRFs without
 * a request of their own: one it brought no L3VNI of is not asked again
 * until zebra sends the L3VNI's add. vrf_id is the DONE's: false for the
 * answer of an underlay EVPN left, the request stays out and the next
 * full read of the underlay (id 0) answers it.
 */
extern bool bgp_model_evpn_replay_all_done(vrf_id_t vrf_id, uint8_t ready, bool complete,
					   uint32_t id);

/* bgpd connected to zebra, the full replay if EVPN is on */
extern void bgp_model_evpn_zebra_connected(void);

/*
 * The passes of one apply of the tree new (bgp_model.c), in this order:
 * - apply_begin, before anything ends or is made: until the end of apply a
 *   new router-id starts no pass of the RDs' numbers;
 * - release, in pass R before the tenants and the default instance end:
 *   whether the domain stays where it is attached (bgp_evpn_attach.h). Where
 *   it does, the objects the final tree no longer declares are unpublished and
 *   freed. Where it leaves every object is, and its attachment. change:
 *   what the apply does to the instances, NULL: it ends none;
 * - apply, in pass I after the instances and interfaces, before the
 *   neighbors: the registry of the declared domains (bgp_evpn_domain.h),
 *   whether EVPN runs or not, then its attachment, the domain's settings, the pass of the RDs'
 *   numbers, the objects' settings through
 *   bgp_evpn_vni_policy_apply();
 * - requests, after the release of the apply's hold: the replays the
 *   apply needs (P6 of bgp_commit_hold.h).
 */
extern void bgp_model_evpn_apply_begin(void);
extern void bgp_model_evpn_release(const struct lyd_node *new,
				   const struct bgp_model_change *change);
extern void bgp_model_evpn_apply(const struct lyd_node *new);
extern void bgp_model_evpn_requests(void);

/*
 * Whether the bridge domain object of vni that old declares stays through
 * a commit to new: new declares vni in the same EVPN domain for the same
 * vpls, the same tenant (the vpls's vrf, none for a pure layer 2 bridge
 * domain) and the same VRF (the tenant's linux-vrf, else its name; default without a tenant).
 * Else the release retires the object and the apply makes it again: a
 * tenant is a fixed value of a bridge domain, as its VNI is. The type of
 * a vrf entry is no part of it. false where either tree does not declare
 * vni.
 */
extern bool bgp_model_evpn_bd_kept(const struct lyd_node *old, const struct lyd_node *new,
				   vni_t vni);

/*
 * The router-id of the EVPN instance bgp changed, before the RDs are
 * derived again: the pass of the RDs' numbers runs. A fragment has its routes
 * under its new RD behind it, a bridge domain or an IP-VRF that lost its number
 * stops publishing, the caller derives the RDs of the others. The replays they
 * need are asked, after the release of the commit's hold where one is held.
 * Inside an apply it does nothing.
 */
extern void bgp_model_evpn_router_id_changed(struct bgp *bgp);

/*
 * The router-id of the EVPN instance bgp changed, behind the derivation of the
 * RDs: a published VNI or L3VNI whose VXLAN device has no local address takes
 * it as its endpoint, and so do the local segments of a node without one. The
 * caller originates the routes again, but for those of the segments.
 */
extern void bgp_model_evpn_endpoints_follow(struct bgp *bgp);

/*
 * The endpoint of what is published from zebra's address told: zero, of a
 * VXLAN device without a local address, is the router-id of the EVPN
 * instance. follows says which, for bgp_model_evpn_endpoints_follow().
 */
extern struct ipaddr bgp_model_evpn_endpoint(const struct ipaddr *told, bool *follows);

/*
 * A fragment of a local segment came or went: the pass of the RDs' numbers is
 * due, once for all that come and go in a short time (MEVPN_RD_PASS_GAP_MS).
 */
extern void bgp_model_evpn_rd_pass_ask(void);
/* The pass, now, if it is due: at the end of zebra's replay. */
extern void bgp_model_evpn_rd_pass_due(void);
/* The pass is asked for and has not run. */
extern bool bgp_model_evpn_rd_pass_waits(void);

/*
 * The vrf entry of the IP-VRF vpn is linked to, "" for none, and why it is
 * linked to none (reason, a text of bgp_evpn_bd_link.h), decided now.
 */
extern const char *bgp_model_evpn_vni_ipvrf(const struct evpn_bd *vpn, const char **reason);

/* the fields of the object of vni in a show json */
extern void bgp_model_evpn_vni_json(vni_t vni, json_object *json);
/*
 * the fields of the IP-VRF of the tenant instance bgp_vrf in a show json of
 * its L3VNI: why it originates nothing, its RD conflict
 */
extern void bgp_model_evpn_vrf_json(const struct bgp *bgp_vrf, json_object *json);

/*
 * The state of the declared domain dom, from facts read at the call and
 * kept nowhere (bgp_evpn_domain_status.h): its transport disabled in the
 * registry, the model's instance of its underlay's Linux VRF (an automatic
 * one or one that ends is none), EVPN on there (that instance holds the EVPN role and the
 * domain's flag), and whether bgpd knows that VRF as active, which is what
 * zebra last told bgpd, not a reading of the kernel. *instance is the
 * instance EVPN runs in for dom while on, else NULL.
 */
extern struct evpn_domain_status bgp_model_evpn_domain_status(const struct bgp_evpn_domain *dom,
							      const struct bgp **instance);

/*
 * The walks of a tree for its declarations since bgpd started: for its
 * bridge domains (bds), for its IP-VRFs (ipvrfs). For the unit test of
 * how often one pass reads them.
 */
extern void bgp_model_evpn_decl_walks(size_t *bds, size_t *ipvrfs);

/* The hidden command `test bgp evpn zebra-replay` (ENABLE_NODE). */
extern void bgp_model_evpn_vty_init(void);

/*
 * The instance that the shows of EVPN read: that of the VRF the domain names, also
 * while its transport is disabled, since its neighbors and their routes stay
 * there. The default instance without one.
 */
extern struct bgp *bgp_model_evpn_show_instance(void);

/*
 * bgp ends outside of a commit, over which a domain runs (bgp->evpn_attachment):
 * the domain leaves it. The first step of bgp_delete().
 */
extern void bgp_model_evpn_instance_deleted(struct bgp *bgp);

/* the attachment, the objects and the registry of the domains end with bgpd */
extern void bgp_model_evpn_terminate(void);

/*
 * EVPN is on, zebra was asked for a full replay, and its end or the echo behind
 * it is not here. One whose kernel reads failed has not ended: it is asked again
 * after a while, and the replay is open until a complete one is done. zebra
 * keeps an echo to itself while its EVPN is off, so what is out when EVPN goes
 * counts no more, and neither does what is out while the VRF of the transport is
 * away. The request of a connection that ended counts until the next one begins.
 */
extern bool bgp_model_evpn_replay_open(void);
/*
 * It can still name a segment or an EVI. One that is asked again for its kernel reads named
 * all of them.
 */
extern bool bgp_model_evpn_replay_names(void);

#endif /* _FRR_BGP_MODEL_EVPN_H */
