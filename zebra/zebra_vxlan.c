// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra EVPN for VxLAN code
 * Copyright (C) 2016, 2017 Cumulus Networks, Inc.
 */

#include <zebra.h>

#include "hash.h"
#include "if.h"
#include "jhash.h"
#include "linklist.h"
#include "log.h"
#include "memory.h"
#include "prefix.h"
#include "stream.h"
#include "table.h"
#include "vlan.h"
#include "vxlan.h"
#include "darr.h"
#include <linux/neighbour.h>
#include "lib/printfrr.h"

#include "zebra/zebra_router.h"
#include "zebra/debug.h"
#include "zebra/interface.h"
#include "zebra/rib.h"
#include "zebra/rt.h"
#include "zebra/rt_netlink.h"
#include "zebra/zebra_errors.h"
#include "zebra/zebra_l2.h"
#include "zebra/zebra_l2_bridge_if.h"
#include "zebra/zebra_ns.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zebra_vxlan_private.h"
#include "zebra/zebra_nhg.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_adv.h"
#include "zebra/zebra_evpn_mac.h"
#include "zebra/zebra_evpn_neigh.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_services.h"
#include "zebra/zebra_evpn_rcv.h"
#include "zebra/zebra_evpn_vxlan.h"
#include "zebra/zebra_evpn_full.h"
#include "zebra/zebra_evpn_adapter_dev.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_trace.h"

DEFINE_MTYPE_STATIC(ZEBRA, HOST_PREFIX, "host prefix");
DEFINE_MTYPE_STATIC(ZEBRA, ZL3VNI, "L3 VNI hash");
DEFINE_MTYPE_STATIC(ZEBRA, L3VNI_MAC, "EVPN L3VNI MAC");
DEFINE_MTYPE_STATIC(ZEBRA, L3NEIGH, "EVPN Neighbor");
DEFINE_MTYPE_STATIC(ZEBRA, ZVXLAN_SG, "zebra VxLAN multicast group");
DEFINE_MTYPE_STATIC(ZEBRA, EVPN_VTEP, "zebra VxLAN VTEP IP");

/* Single VXlan Device Global Neigh Table */
struct zebra_neigh_db_head svd_nh_table[1];

/* static function declarations */
static void zevpn_print_neigh_hash_all_evpn(struct hash_bucket *bucket,
					    void **args);
static void zl3vni_print_nh(struct zebra_neigh *n, struct vty *vty,
			    json_object *json);
static void zl3vni_print_rmac(struct zebra_mac *zrmac, struct vty *vty,
			      json_object *json);
static void zevpn_print_mac_hash_all_evpn(struct hash_bucket *bucket, void *ctxt);

/* l3-vni next-hop neigh related APIs */
static struct zebra_neigh *zl3vni_nh_lookup(struct zebra_l3vni *zl3vni, const struct ipaddr *ip);
static struct zebra_neigh *zl3vni_nh_add(struct zebra_l3vni *zl3vni,
					 const struct ipaddr *vtep_ip,
					 const struct ethaddr *rmac);
static int zl3vni_nh_del(struct zebra_l3vni *zl3vni, struct zebra_neigh *n);
static int zl3vni_nh_install(struct zebra_l3vni *zl3vni, struct zebra_neigh *n);
static int zl3vni_nh_uninstall(struct zebra_l3vni *zl3vni,
			       struct zebra_neigh *n);
static struct zebra_neigh *svd_nh_add(const struct ipaddr *vtep_ip,
				      const struct ethaddr *rmac);
static void svd_nh_del(struct zebra_neigh *n);
static int svd_nh_install(struct zebra_l3vni *zl3vni, struct zebra_neigh *n);
static int svd_nh_uninstall(struct zebra_l3vni *zl3vni, struct zebra_neigh *n);
static void zl3vni_nh_svd_release(struct zebra_l3vni *zl3vni, struct zebra_neigh *n,
				  uint32_t count);

/* l3-vni rmac related APIs */
static void zl3vni_print_rmac_hash(struct hash_bucket *, void *);
static struct zebra_mac *zl3vni_rmac_lookup(struct zebra_l3vni *zl3vni,
					    const struct ethaddr *rmac);
static void *zl3vni_rmac_alloc(void *p);
static struct zebra_mac *zl3vni_rmac_add(struct zebra_l3vni *zl3vni,
					 const struct ethaddr *rmac);
static int zl3vni_rmac_del(struct zebra_l3vni *zl3vni, struct zebra_mac *zrmac);
static int zl3vni_rmac_install(struct zebra_l3vni *zl3vni,
			       struct zebra_mac *zrmac);
static int zl3vni_rmac_uninstall(struct zebra_l3vni *zl3vni,
				 struct zebra_mac *zrmac);

/* l3-vni related APIs*/
static void *zl3vni_alloc(void *p);
static struct zebra_l3vni *zl3vni_add(vni_t vni, vrf_id_t vrf_id);
static int zl3vni_del(struct zebra_l3vni *zl3vni);

static void zevpn_build_hash_table(bool replay);
static bool zebra_evpn_classic(void);
/*
 * The EVPN mode the connected bgpd stated (ZEBRA_EVPN_MODE), kept across a
 * disconnect until a bgpd states another.
 * Written only by zebra_evpn_mode_set() and, for a classic bgpd that
 * never stated one, by zebra_vxlan_advertise_all_vni().
 */
static enum zapi_evpn_mode zevpn_mode = ZAPI_EVPN_MODE_UNSET;
/*
 * What frr-services declares, written only by zebra_evpn_services_declare()
 * in every mode, applied in model mode only: a domain (EVPN on), whether
 * its transport/vxlan/admin-state is enable (the VNIs admitted), and the L2VNIs of
 * the bridge domains (darr, sorted, no duplicates).
 */
static bool zevpn_declared_domain;
static bool zevpn_declared_enabled;
/* the VRF of the declared domain's underlay (underlay-l3vpn), the EVPN VRF of model mode */
static char zevpn_declared_underlay[VRF_NAMSIZ] = VRF_DEFAULT_NAME;
/*
 * The bridge domains' VNIs (darr sorted by VNI) with their owner, flooding
 * and subnet advertisement; the VNIs whose owner the last commit changed
 * (retired and admitted again, so the client sees the delete, then the
 * add of the new owner); the l3vpns' L3VNIs; the domain's DAD; the first
 * path a classic bgpd ignores, which zebra logs.
 */
static struct zebra_evpn_bd_decl *zevpn_declared_bds;
static vni_t *zevpn_reowned;
static struct zsvc_l3vni *zevpn_declared_l3vnis;
static struct zsvc_dad zevpn_declared_dad = {
	.detect = true,
	.max_moves = ZSVC_DAD_MAX_MOVES,
	.detection_time = ZSVC_DAD_DETECTION_TIME,
};
static char zevpn_mode_owned[XPATH_MAXLEN];
/*
 * The path of the declared domain's DAD set, with the domain's key, and why
 * it is not applied (zebra_evpn_dad_not_applied()).
 */
static char zevpn_dad_path[XPATH_MAXLEN];
#define ZEVPN_DAD_REASON "a local Ethernet segment exists, EVPN multihoming detects no duplicates"
/*
 * frr-zebra's vrf l3vni-id records (owner ZSVC_L3_LEGACY), kept apart from
 * the realization; what is realized, of either owner
 * (zebra_evpn_l3vni_reconcile()); the legacy records logged as ignored in
 * model mode (once per VRF).
 */
static struct zsvc_l3vni *zevpn_legacy_l3vnis;
static struct zsvc_l3vni *zevpn_realized_l3vnis;
static struct zsvc_l3vni *zevpn_legacy_noted;
/*
 * Full replays, one read at a time: who waits for which read is kept in
 * zebra/zebra_evpn_full.h.
 */
static struct zevpn_full_book zevpn_full;
/*
 * The client whose ADVERTISE_ALL_VNI set the classic flag: a flag kept over
 * graceful restart must not make a reconnecting bgpd miss its replay.
 */
static struct zserv *zevpn_flag_client;
static void zevpn_full_done(struct zebra_vrf *zvrf);
static void zevpn_model_settings_apply(void);
static void zevpn_l3_remove(struct zsvc_l3vni **l3s, const char *vrf);
static const char *zevpn_mode2str(enum zapi_evpn_mode mode);
static const char *zevpn_scope2str(uint8_t scope);
static void zevpn_replays_flush(void);
static unsigned int zebra_vxlan_sg_hash_key_make(const void *p);
static bool zebra_vxlan_sg_hash_eq(const void *p1, const void *p2);
static void zebra_vxlan_sg_do_deref(struct zebra_vrf *zvrf,
				    const struct ipaddr *sip,
				    const struct in_addr mcast_grp);
static struct zebra_vxlan_sg *
zebra_vxlan_sg_do_ref(struct zebra_vrf *vrf, const struct ipaddr *sip,
		      const struct in_addr mcast_grp);
static void zebra_vxlan_cleanup_sg_table(struct zebra_vrf *zvrf);
static void zl3vni_stale_remote_nh_read_add(struct zebra_l3vni *zl3vni, struct ipaddr *ip,
					    struct ethaddr *macaddr);

bool zebra_evpn_do_dup_addr_detect(struct zebra_vrf *zvrf)
{
	return zvrf->dup_addr_detect && zebra_evpn_mh_do_dup_addr_detect();
}

/* Private functions */
static int host_rb_entry_compare(const struct host_rb_entry *hle1,
				 const struct host_rb_entry *hle2)
{
	if (hle1->p.family < hle2->p.family)
		return -1;

	if (hle1->p.family > hle2->p.family)
		return 1;

	if (hle1->p.prefixlen < hle2->p.prefixlen)
		return -1;

	if (hle1->p.prefixlen > hle2->p.prefixlen)
		return 1;

	if (hle1->p.family == AF_INET) {
		if (hle1->p.u.prefix4.s_addr < hle2->p.u.prefix4.s_addr)
			return -1;

		if (hle1->p.u.prefix4.s_addr > hle2->p.u.prefix4.s_addr)
			return 1;

		return 0;
	} else if (hle1->p.family == AF_INET6) {
		return memcmp(&hle1->p.u.prefix6, &hle2->p.u.prefix6,
			      IPV6_MAX_BYTELEN);
	} else if (hle1->p.family == AF_EVPN) {
		uint8_t family1;
		uint8_t family2;

		/* two (v4/v6) dummy prefixes of route_type BGP_EVPN_AD_ROUTE
		 * are used for all nexthops associated with a non-zero ESI
		 */
		family1 = is_evpn_prefix_ipaddr_v4(
				  (const struct prefix_evpn *)&hle1->p)
				  ? AF_INET
				  : AF_INET6;
		family2 = is_evpn_prefix_ipaddr_v4(
				  (const struct prefix_evpn *)&hle2->p)
				  ? AF_INET
				  : AF_INET6;


		if (family1 < family2)
			return -1;

		if (family1 > family2)
			return 1;

		return 0;
	} else {
		assert(!"Received unexpected family type, dev escape");
		return 0;
	}
}
RB_GENERATE(host_rb_tree_entry, host_rb_entry, hl_entry, host_rb_entry_compare);

static uint32_t rb_host_count(struct host_rb_tree_entry *hrbe)
{
	struct host_rb_entry *hle;
	uint32_t count = 0;

	RB_FOREACH (hle, host_rb_tree_entry, hrbe)
		count++;

	return count;
}

static int l3vni_rmac_nh_list_cmp(void *p1, void *p2)
{
	const struct ipaddr *vtep_ip1 = p1;
	const struct ipaddr *vtep_ip2 = p2;

	return ipaddr_cmp(vtep_ip1, vtep_ip2);
}

static void l3vni_rmac_nh_free(struct ipaddr *vtep_ip)
{
	XFREE(MTYPE_EVPN_VTEP, vtep_ip);
}

static void l3vni_rmac_nh_list_nh_delete(struct zebra_l3vni *zl3vni,
					 struct zebra_mac *zrmac,
					 struct ipaddr *vtep_ip)
{
	struct listnode *node = NULL, *nnode = NULL;
	struct ipaddr *vtep = NULL;

	for (ALL_LIST_ELEMENTS(zrmac->nh_list, node, nnode, vtep)) {
		if (ipaddr_cmp(vtep, vtep_ip) == 0)
			break;
	}

	if (node) {
		l3vni_rmac_nh_free(vtep);
		list_delete_node(zrmac->nh_list, node);
	}
}

/*
 * Print neighbors for all EVPN.
 */
static void zevpn_print_neigh_hash_all_evpn(struct hash_bucket *bucket,
					  void **args)
{
	struct vty *vty;
	json_object *json = NULL, *json_evpn = NULL;
	struct zebra_evpn *zevpn;
	uint32_t num_neigh;
	struct neigh_walk_ctx wctx;
	struct zebra_neigh *n;
	char vni_str[VNI_STR_LEN];
	uint32_t print_dup;

	vty = (struct vty *)args[0];
	json = (json_object *)args[1];
	print_dup = (uint32_t)(uintptr_t)args[2];

	zevpn = (struct zebra_evpn *)bucket->data;

	num_neigh = zebra_neigh_db_count(zevpn->neigh_table);

	if (print_dup)
		num_neigh = num_dup_detected_neighs(zevpn);

	if (json == NULL) {
		vty_out(vty,
			"\nVNI %u #ARP (IPv4 and IPv6, local and remote) %u\n\n",
			zevpn->vni, num_neigh);
	} else {
		json_evpn = json_object_new_object();
		json_object_int_add(json_evpn, "numArpNd", num_neigh);
		snprintf(vni_str, VNI_STR_LEN, "%u", zevpn->vni);
	}

	if (!num_neigh) {
		if (json)
			json_object_object_add(json, vni_str, json_evpn);
		return;
	}

	/* Since we have IPv6 addresses to deal with which can vary widely in
	 * size, we try to be a bit more elegant in display by first computing
	 * the maximum width.
	 */
	memset(&wctx, 0, sizeof(wctx));
	wctx.zevpn = zevpn;
	wctx.vty = vty;
	wctx.json = json_evpn;

	int addr_width = 15;
	int r_vtep_width = INET6_GUA_ADDRSTRLEN;

	zebra_evpn_find_neigh_addr_width(zevpn->neigh_table, &addr_width, &r_vtep_width);

	if (json == NULL)
		zebra_evpn_print_neigh_hdr(vty, addr_width, r_vtep_width);

	if (print_dup)
		frr_each (zebra_neigh_db, zevpn->neigh_table, n)
			zebra_evpn_print_dad_neigh_hash(&wctx, n, addr_width, r_vtep_width);
	else
		frr_each (zebra_neigh_db, zevpn->neigh_table, n)
			zebra_evpn_print_neigh_hash(&wctx, n, addr_width, r_vtep_width);

	if (json)
		json_object_object_add(json, vni_str, json_evpn);
}

/*
 * Print neighbors for all EVPNs in detail.
 */
static void zevpn_print_neigh_hash_all_evpn_detail(struct hash_bucket *bucket,
						 void **args)
{
	struct vty *vty;
	json_object *json = NULL, *json_evpn = NULL;
	struct zebra_evpn *zevpn;
	uint32_t num_neigh;
	struct zebra_neigh *n;
	struct neigh_walk_ctx wctx;
	char vni_str[VNI_STR_LEN];
	uint32_t print_dup;

	vty = (struct vty *)args[0];
	json = (json_object *)args[1];
	print_dup = (uint32_t)(uintptr_t)args[2];

	zevpn = (struct zebra_evpn *)bucket->data;
	if (!zevpn) {
		if (json)
			vty_json_empty(vty, json);
		return;
	}
	num_neigh = zebra_neigh_db_count(zevpn->neigh_table);

	if (print_dup && num_dup_detected_neighs(zevpn) == 0)
		return;

	if (json == NULL) {
		vty_out(vty,
			"\nVNI %u #ARP (IPv4 and IPv6, local and remote) %u\n\n",
			zevpn->vni, num_neigh);
	} else {
		json_evpn = json_object_new_object();
		json_object_int_add(json_evpn, "numArpNd", num_neigh);
		snprintf(vni_str, VNI_STR_LEN, "%u", zevpn->vni);
	}
	if (!num_neigh) {
		if (json)
			json_object_object_add(json, vni_str, json_evpn);
		return;
	}

	memset(&wctx, 0, sizeof(wctx));
	wctx.zevpn = zevpn;
	wctx.vty = vty;
	wctx.json = json_evpn;

	if (print_dup)
		frr_each (zebra_neigh_db, zevpn->neigh_table, n)
			zebra_evpn_print_dad_neigh_hash_detail(&wctx, n);
	else
		frr_each (zebra_neigh_db, zevpn->neigh_table, n)
			zebra_evpn_print_neigh_hash_detail(&wctx, n);

	if (json)
		json_object_object_add(json, vni_str, json_evpn);
}

/* print a specific next hop for an l3vni */
static void zl3vni_print_nh(struct zebra_neigh *n, struct vty *vty,
			    json_object *json)
{
	char buf1[ETHER_ADDR_STRLEN];
	char buf2[INET6_ADDRSTRLEN];
	json_object *json_hosts = NULL;
	json_object *json_prefix = NULL;
	struct host_rb_entry *hle;

	if (!json) {
		vty_out(vty, "Ip: %s\n",
			ipaddr2str(&n->ip, buf2, sizeof(buf2)));
		vty_out(vty, "  RMAC: %s\n",
			prefix_mac2str(&n->emac, buf1, sizeof(buf1)));
		if (n->refcnt)
			/* SVD neigh */
			vty_out(vty, "  Refcount: %u\n", n->refcnt);
		else {
			vty_out(vty, "  Refcount: %d\n",
				rb_host_count(&n->host_rb));
			vty_out(vty, "  Prefixes:\n");
			RB_FOREACH (hle, host_rb_tree_entry, &n->host_rb)
				vty_out(vty, "    %pFX (paths: %d)\n", &hle->p, hle->pathcnt);
		}
	} else {
		json_hosts = json_object_new_array();
		json_object_string_add(
			json, "ip", ipaddr2str(&(n->ip), buf2, sizeof(buf2)));
		json_object_string_add(
			json, "routerMac",
			prefix_mac2str(&n->emac, buf2, sizeof(buf2)));
		if (n->refcnt)
			/* SVD neigh */
			json_object_int_add(json, "refCount", n->refcnt);
		else {
			json_object_int_add(json, "refCount",
					    rb_host_count(&n->host_rb));
			RB_FOREACH (hle, host_rb_tree_entry, &n->host_rb) {
				json_prefix = json_object_new_object();
				json_object_string_add(json_prefix, "prefix",
						       prefix2str(&hle->p, buf2, sizeof(buf2)));
				json_object_int_add(json_prefix, "pathCount", hle->pathcnt);
				json_object_array_add(json_hosts, json_prefix);
			}
			json_object_object_add(json, "prefixList", json_hosts);
		}
	}
}

/* Print a specific RMAC entry */
static void zl3vni_print_rmac(struct zebra_mac *zrmac, struct vty *vty,
			      json_object *json)
{
	struct listnode *node = NULL;
	struct ipaddr *vtep = NULL;
	json_object *json_nhs = NULL;

	if (!json) {
		vty_out(vty, "MAC: %pEA\n", &zrmac->macaddr);
		vty_out(vty, " Remote VTEP: %pIA\n", &zrmac->fwd_info.r_vtep_ip);
	} else {
		json_nhs = json_object_new_array();
		json_object_string_addf(json, "routerMac", "%pEA",
					&zrmac->macaddr);
		json_object_string_addf(json, "vtepIp", "%pIA", &zrmac->fwd_info.r_vtep_ip);
		for (ALL_LIST_ELEMENTS_RO(zrmac->nh_list, node, vtep)) {
			json_object_array_add(json_nhs, json_object_new_stringf(
								"%pIA", vtep));
		}
		json_object_object_add(json, "nexthops", json_nhs);
	}
}

/*
 * Print MACs for all EVPNs.
 */
static void zevpn_print_mac_hash_all_evpn(struct hash_bucket *bucket, void *ctxt)
{
	struct vty *vty;
	json_object *json = NULL, *json_evpn = NULL;
	json_object *json_mac = NULL;
	struct zebra_evpn *zevpn;
	uint32_t num_macs;
	struct mac_walk_ctx *wctx = ctxt;
	char vni_str[VNI_STR_LEN];

	vty = wctx->vty;
	json = wctx->json;

	zevpn = (struct zebra_evpn *)bucket->data;
	wctx->zevpn = zevpn;

	/*We are iterating over a new VNI, set the count to 0*/
	wctx->count = 0;

	num_macs = num_valid_macs(zevpn);
	if (!num_macs)
		return;

	if (wctx->print_dup)
		num_macs = num_dup_detected_macs(zevpn);

	if (json) {
		json_evpn = json_object_new_object();
		json_mac = json_object_new_object();
		snprintf(vni_str, VNI_STR_LEN, "%u", zevpn->vni);

		/* Hold the containers open while we iterate through macs */
		frr_json_set_open(json_evpn);
		frr_json_set_open(json_mac);

		/* Add numMacs before the open "macs" container: an incremental
		 * flush during the MAC walk would otherwise print it inside "macs".
		 */
		if (!CHECK_FLAG(wctx->flags, SHOW_REMOTE_MAC_FROM_VTEP))
			json_object_int_add(json_evpn, "numMacs", num_macs);
		json_object_object_add(json_evpn, "macs", json_mac);
		json_object_object_add(json, vni_str, json_evpn);
	}

	if (json == NULL && !CHECK_FLAG(wctx->flags, SHOW_REMOTE_MAC_FROM_VTEP)) {
		vty_out(vty, "\nVNI %u #MACs (local and remote) %u\n\n", zevpn->vni, num_macs);
		vty_out(vty,
			"Flags: N=sync-neighs, I=local-inactive, P=peer-active, X=peer-proxy\n");
		vty_out(vty, "%-17s %-6s %-5s %-39s %-5s %s\n", "MAC", "Type", "Flags",
			"Intf/Remote ES/VTEP", "VLAN", "Seq #'s");
	}

	if (!num_macs) {
		if (json) {
			json_object_int_add(json_evpn, "numMacs", num_macs);

			/* Finish and flush the containers */
			frr_json_set_complete(json_mac);
			frr_json_set_complete(json_evpn);

			frr_json_vty_out(vty, json);
		}
		return;
	}

	/* assign per-evpn to wctx->json object to fill macs
	 * under the evpn. Re-assign primary json object to fill
	 * next evpn information.
	 */
	wctx->json = json_mac;
	if (wctx->print_dup)
		hash_iterate(zevpn->mac_table, zebra_evpn_print_dad_mac_hash,
			     wctx);
	else
		hash_iterate(zevpn->mac_table, zebra_evpn_print_mac_hash, wctx);
	wctx->json = json;

	if (json) {
		/* We're done with these containers now */
		frr_json_set_complete(json_mac);
		frr_json_set_complete(json_evpn);

		frr_json_vty_out(vty, json);
	}
}

/*
 * Print MACs in detail for all EVPNs.
 */
static void zevpn_print_mac_hash_all_evpn_detail(struct hash_bucket *bucket,
						 void *ctxt)
{
	struct vty *vty;
	json_object *json = NULL, *json_evpn = NULL;
	json_object *json_mac = NULL;
	struct zebra_evpn *zevpn;
	uint32_t num_macs;
	struct mac_walk_ctx *wctx = ctxt;
	char vni_str[VNI_STR_LEN];

	vty = wctx->vty;
	json = wctx->json;

	zevpn = (struct zebra_evpn *)bucket->data;
	if (!zevpn) {
		if (json)
			vty_json_empty(vty, json);
		return;
	}
	wctx->zevpn = zevpn;

	/*We are iterating over a new EVPN, set the count to 0*/
	wctx->count = 0;

	num_macs = num_valid_macs(zevpn);
	if (!num_macs)
		return;

	if (wctx->print_dup && (num_dup_detected_macs(zevpn) == 0))
		return;

	if (json) {
		json_evpn = json_object_new_object();
		json_mac = json_object_new_object();
		snprintf(vni_str, VNI_STR_LEN, "%u", zevpn->vni);

		/* Hold the json containers open while we iterate through macs */
		frr_json_set_open(json_evpn);
		frr_json_set_open(json_mac);

		/* Add numMacs before the open "macs" container: an incremental
		 * flush during the MAC walk would otherwise print it inside "macs".
		 */
		if (!CHECK_FLAG(wctx->flags, SHOW_REMOTE_MAC_FROM_VTEP))
			json_object_int_add(json_evpn, "numMacs", num_macs);
		json_object_object_add(json_evpn, "macs", json_mac);
		json_object_object_add(json, vni_str, json_evpn);
	}

	if (json == NULL && !CHECK_FLAG(wctx->flags, SHOW_REMOTE_MAC_FROM_VTEP))
		vty_out(vty, "\nVNI %u #MACs (local and remote) %u\n\n", zevpn->vni, num_macs);
	/* assign per-evpn to wctx->json object to fill macs
	 * under the evpn. Re-assign primary json object to fill
	 * next evpn information.
	 */
	wctx->json = json_mac;
	if (wctx->print_dup)
		hash_iterate(zevpn->mac_table,
			     zebra_evpn_print_dad_mac_hash_detail, wctx);
	else
		hash_iterate(zevpn->mac_table, zebra_evpn_print_mac_hash_detail,
			     wctx);
	wctx->json = json;

	if (json) {
		/* We're done with these json containers now */
		frr_json_set_complete(json_mac);
		frr_json_set_complete(json_evpn);

		frr_json_vty_out(vty, json);
	}
}

static void zl3vni_print_nh_hash(struct nh_walk_ctx *wctx, struct zebra_neigh *n)
{
	struct vty *vty = NULL;
	struct json_object *json_evpn = NULL;
	struct json_object *json_nh = NULL;
	char buf1[ETHER_ADDR_STRLEN];
	char buf2[INET6_ADDRSTRLEN];

	vty = wctx->vty;
	json_evpn = wctx->json;
	if (json_evpn)
		json_nh = json_object_new_object();

	if (!json_evpn) {
		vty_out(vty, "%-39s %-17s\n", ipaddr2str(&(n->ip), buf2, sizeof(buf2)),
			prefix_mac2str(&n->emac, buf1, sizeof(buf1)));
	} else {
		json_object_string_add(json_nh, "nexthopIp",
				       ipaddr2str(&n->ip, buf2, sizeof(buf2)));
		json_object_string_add(
			json_nh, "routerMac",
			prefix_mac2str(&n->emac, buf1, sizeof(buf1)));
		json_object_object_add(json_evpn,
				       ipaddr2str(&(n->ip), buf2, sizeof(buf2)),
				       json_nh);
	}
}

static void zl3vni_print_nh_all_table(struct zebra_neigh_db_head *nh_table, vni_t vni,
				      struct vty *vty, json_object *json)
{
	uint32_t num_nh = 0;
	struct nh_walk_ctx wctx;
	struct zebra_neigh *n;
	char vni_str[VNI_STR_LEN];
	json_object *json_evpn = NULL;
	bool is_svd = false;
	const char *svd_str = "Global SVD Table";

	if (vni == 0)
		is_svd = true;

	num_nh = zebra_neigh_db_count(nh_table);

	if (!num_nh)
		return;

	if (json) {
		json_evpn = json_object_new_object();

		snprintf(vni_str, VNI_STR_LEN, "%u", vni);
	}

	if (json == NULL) {
		if (is_svd)
			vty_out(vty, "\n%s #Next-Hops %u\n\n", svd_str, num_nh);
		else
			vty_out(vty, "\nVNI %u #Next-Hops %u\n\n", vni, num_nh);

		vty_out(vty, "%-39s %-17s\n", "IP", "RMAC");
	} else
		json_object_int_add(json_evpn, "numNextHops", num_nh);

	memset(&wctx, 0, sizeof(wctx));
	wctx.vty = vty;
	wctx.json = json_evpn;

	frr_each (zebra_neigh_db, nh_table, n)
		zl3vni_print_nh_hash(&wctx, n);

	if (json)
		json_object_object_add(json, vni_str, json_evpn);
}

static void zl3vni_print_nh_hash_all_vni(struct hash_bucket *bucket,
					 void **args)
{
	struct vty *vty = NULL;
	json_object *json = NULL;
	struct zebra_l3vni *zl3vni = NULL;

	vty = (struct vty *)args[0];
	json = (struct json_object *)args[1];

	zl3vni = (struct zebra_l3vni *)bucket->data;

	zl3vni_print_nh_all_table(zl3vni->nh_table, zl3vni->vni, vty, json);
}

static void zl3vni_print_rmac_hash_all_vni(struct hash_bucket *bucket,
					   void **args)
{
	struct vty *vty = NULL;
	json_object *json = NULL;
	json_object *json_evpn = NULL;
	struct zebra_l3vni *zl3vni = NULL;
	uint32_t num_rmacs;
	struct rmac_walk_ctx wctx;
	char vni_str[VNI_STR_LEN];

	vty = (struct vty *)args[0];
	json = (struct json_object *)args[1];

	zl3vni = (struct zebra_l3vni *)bucket->data;

	num_rmacs = hashcount(zl3vni->rmac_table);
	if (!num_rmacs)
		return;

	if (json) {
		json_evpn = json_object_new_object();
		snprintf(vni_str, VNI_STR_LEN, "%u", zl3vni->vni);
	}

	if (json == NULL) {
		vty_out(vty, "\nVNI %u #RMACs %u\n\n", zl3vni->vni, num_rmacs);
		vty_out(vty, "%-17s %-39s\n", "RMAC", "Remote VTEP");
	} else
		json_object_int_add(json_evpn, "numRmacs", num_rmacs);

	/* assign per-vni to wctx->json object to fill macs
	 * under the vni. Re-assign primary json object to fill
	 * next vni information.
	 */
	memset(&wctx, 0, sizeof(wctx));
	wctx.vty = vty;
	wctx.json = json_evpn;
	hash_iterate(zl3vni->rmac_table, zl3vni_print_rmac_hash, &wctx);
	if (json)
		json_object_object_add(json, vni_str, json_evpn);
}

static void zl3vni_print_rmac_hash(struct hash_bucket *bucket, void *ctx)
{
	struct zebra_mac *zrmac = NULL;
	struct rmac_walk_ctx *wctx = NULL;
	struct vty *vty = NULL;
	struct json_object *json = NULL;
	struct json_object *json_rmac = NULL;
	char buf[PREFIX_STRLEN];

	wctx = (struct rmac_walk_ctx *)ctx;
	vty = wctx->vty;
	json = wctx->json;
	if (json)
		json_rmac = json_object_new_object();
	zrmac = (struct zebra_mac *)bucket->data;

	if (!json) {
		vty_out(vty, "%-17s %-39pIA\n", prefix_mac2str(&zrmac->macaddr, buf, sizeof(buf)),
			&zrmac->fwd_info.r_vtep_ip);
	} else {
		json_object_string_add(
			json_rmac, "routerMac",
			prefix_mac2str(&zrmac->macaddr, buf, sizeof(buf)));
		json_object_string_addf(json_rmac, "vtepIp", "%pIA", &zrmac->fwd_info.r_vtep_ip);
		json_object_object_add(
			json, prefix_mac2str(&zrmac->macaddr, buf, sizeof(buf)),
			json_rmac);
	}
}

/* print a specific L3 VNI entry */
static void zl3vni_print(struct zebra_l3vni *zl3vni, void **ctx)
{
	char buf[PREFIX_STRLEN];
	struct vty *vty = NULL;
	json_object *json = NULL;
	struct zebra_evpn *zevpn = NULL;
	json_object *json_evpn_list = NULL;
	struct listnode *node = NULL, *nnode = NULL;

	vty = ctx[0];
	json = ctx[1];

	if (!json) {
		vty_out(vty, "VNI: %u\n", zl3vni->vni);
		vty_out(vty, "  Type: %s\n", "L3");
		vty_out(vty, "  Tenant VRF: %s\n", zl3vni_vrf_name(zl3vni));
		vty_out(vty, "  Vlan: %u\n", zl3vni->binding->vid);
		vty_out(vty, "  Bridge: %s\n",
			zl3vni->binding->bridge_if ? zl3vni->binding->bridge_if->name : "-");
		vty_out(vty, "  Local Vtep Ip: %pIA\n", &zl3vni->local_vtep_ip);
		vty_out(vty, "  Vxlan-Intf: %s\n",
			zl3vni_vxlan_if_name(zl3vni));
		vty_out(vty, "  SVI-If: %s\n", zl3vni_svi_if_name(zl3vni));
		vty_out(vty, "  State: %s\n", zl3vni_state2str(zl3vni));
		if (!is_l3vni_oper_up(zl3vni))
			vty_out(vty, "  Down Reason: %s\n",
				zl3vni_down_reason2str(zl3vni_down_reason(zl3vni)));
		if (zl3vni_down_reason(zl3vni) == ZL3VNI_AMBIGUOUS)
			zebra_vxlan_vni_ambiguity_show(zl3vni->vni, vty, NULL);
		vty_out(vty, "  VNI Filter: %s\n",
			CHECK_FLAG(zl3vni->filter, PREFIX_ROUTES_ONLY)
				? "prefix-routes-only"
				: "none");
		vty_out(vty, "  System MAC: %s\n",
			zl3vni_sysmac2str(zl3vni, buf, sizeof(buf)));
		vty_out(vty, "  Router MAC: %s\n",
			zl3vni_rmac2str(zl3vni, buf, sizeof(buf)));
		vty_out(vty,
			"  Number of MACs (local and remote) known for this VNI: %lu\n",
			hashcount(zl3vni->rmac_table));
		vty_out(vty,
			"  Number of ARPs (IPv4 and IPv6, local and remote) known for this VNI: %zu\n",
			zebra_neigh_db_count(zl3vni->nh_table));
		vty_out(vty, "  L2 VNIs: ");
		for (ALL_LIST_ELEMENTS(zl3vni->l2vnis, node, nnode, zevpn))
			vty_out(vty, "%u ", zevpn->vni);
		vty_out(vty, "\n");
	} else {
		json_evpn_list = json_object_new_array();
		json_object_int_add(json, "vni", zl3vni->vni);
		json_object_string_add(json, "type", "L3");
		json_object_string_add(json, "tenantVrf",
				       zl3vni_vrf_name(zl3vni));
		json_object_int_add(json, "vlan", zl3vni->binding->vid);
		json_object_string_add(json, "bridge",
				       zl3vni->binding->bridge_if ? zl3vni->binding->bridge_if->name
								  : "-");
		json_object_string_addf(json, "localVtepIp", "%pIA", &zl3vni->local_vtep_ip);
		json_object_string_add(json, "vxlanIntf",
				       zl3vni_vxlan_if_name(zl3vni));
		json_object_string_add(json, "sviIntf",
				       zl3vni_svi_if_name(zl3vni));
		json_object_string_add(json, "state", zl3vni_state2str(zl3vni));
		if (!is_l3vni_oper_up(zl3vni))
			json_object_string_add(json, "downReason",
					       zl3vni_down_reason2str(zl3vni_down_reason(zl3vni)));
		if (zl3vni_down_reason(zl3vni) == ZL3VNI_AMBIGUOUS)
			zebra_vxlan_vni_ambiguity_show(zl3vni->vni, NULL, json);
		json_object_string_add(
			json, "sysMac",
			zl3vni_sysmac2str(zl3vni, buf, sizeof(buf)));
		json_object_string_add(
			json, "routerMac",
			zl3vni_rmac2str(zl3vni, buf, sizeof(buf)));
		json_object_string_add(
			json, "vniFilter",
			CHECK_FLAG(zl3vni->filter, PREFIX_ROUTES_ONLY)
				? "prefix-routes-only"
				: "none");
		for (ALL_LIST_ELEMENTS(zl3vni->l2vnis, node, nnode, zevpn)) {
			json_object_array_add(json_evpn_list,
					      json_object_new_int(zevpn->vni));
		}
		json_object_int_add(json, "numMacs",
				    hashcount(zl3vni->rmac_table));
		json_object_int_add(json, "numArpNd", zebra_neigh_db_count(zl3vni->nh_table));
		json_object_object_add(json, "l2Vnis", json_evpn_list);
	}
}

/* print a L3 VNI hash entry */
static void zl3vni_print_hash(struct hash_bucket *bucket, void *ctx[])
{
	struct vty *vty = NULL;
	json_object *json = NULL;
	json_object *json_evpn = NULL;
	struct zebra_l3vni *zl3vni = NULL;

	vty = (struct vty *)ctx[0];
	json = (json_object *)ctx[1];

	zl3vni = (struct zebra_l3vni *)bucket->data;

	if (!json) {
		/* clang-format off */
		vty_out(vty,
			"%-10u %-4s %-21s %-8lu %-8zu %-15s %-15s %-10u %-37s\n",
			zl3vni->vni, "L3",
			zl3vni_vxlan_if_name(zl3vni),
			hashcount(zl3vni->rmac_table),
			zebra_neigh_db_count(zl3vni->nh_table), "n/a",
			zl3vni_vrf_name(zl3vni), zl3vni->binding->vid,
			zl3vni->binding->bridge_if ? zl3vni->binding->bridge_if->name : "-");
		/* clang-format on */
	} else {
		char vni_str[VNI_STR_LEN];

		snprintf(vni_str, VNI_STR_LEN, "%u", zl3vni->vni);
		json_evpn = json_object_new_object();
		json_object_int_add(json_evpn, "vni", zl3vni->vni);
		json_object_string_add(json_evpn, "vxlanIf",
				       zl3vni_vxlan_if_name(zl3vni));
		json_object_int_add(json_evpn, "vlan", zl3vni->binding->vid);
		json_object_string_add(json_evpn, "bridge",
				       (zl3vni->binding->bridge_if ? zl3vni->binding->bridge_if->name
								   : "-"));
		json_object_int_add(json_evpn, "numMacs",
				    hashcount(zl3vni->rmac_table));
		json_object_int_add(json_evpn, "numArpNd", zebra_neigh_db_count(zl3vni->nh_table));
		json_object_string_add(json_evpn, "numRemoteVteps", "n/a");
		json_object_string_add(json_evpn, "type", "L3");
		json_object_string_add(json_evpn, "tenantVrf",
				       zl3vni_vrf_name(zl3vni));
		json_object_object_add(json, vni_str, json_evpn);
	}
}

/* print a L3 VNI hash entry in detail*/
static void zl3vni_print_hash_detail(struct hash_bucket *bucket, void *data)
{
	struct vty *vty = NULL;
	struct zebra_l3vni *zl3vni = NULL;
	json_object *json_array = NULL;
	bool use_json = false;
	struct zebra_evpn_show *zes = data;

	vty = zes->vty;
	json_array = zes->json;
	use_json = zes->use_json;

	zl3vni = (struct zebra_l3vni *)bucket->data;

	zebra_vxlan_print_vni(vty, zes->zvrf, zl3vni->vni,
		use_json, json_array);

	if (!use_json)
		vty_out(vty, "\n");
}

static int zvni_map_to_svi_ns(struct interface *tmp_if, void *_in_param)
{
	struct zebra_from_svi_param *in_param = _in_param;
	struct zebra_l2info_vlan *vl;
	struct zebra_if *zif;

	assert(in_param);

	/* TODO: Optimize with a hash. */

	/* Check oper status of the SVI. */
	if (!tmp_if || !if_is_operative(tmp_if))
		goto done;
	zif = tmp_if->info;
	if (!zif || zif->zif_type != ZEBRA_IF_VLAN || zif->link != in_param->br_if)
		goto done;
	vl = (struct zebra_l2info_vlan *)&zif->l2info.vl;

	if (vl->vid == in_param->vid) {
		in_param->ret_ifp = tmp_if;
		return ZNS_WALK_STOP;
	}

done:
	return ZNS_WALK_CONTINUE;
}

/* Map to SVI on bridge corresponding to specified VLAN. This can be one
 * of two cases:
 * (a) In the case of a VLAN-aware bridge, the SVI is a L3 VLAN interface
 * linked to the bridge
 * (b) In the case of a VLAN-unaware bridge, the SVI is the bridge interface
 * itself
 */
struct interface *zvni_map_to_svi(vlanid_t vid, struct interface *br_if)
{
	struct zebra_if *zif;
	struct zebra_from_svi_param in_param = {};

	/* Defensive check, caller expected to invoke only with valid bridge. */
	if (!br_if)
		return NULL;

	/* Determine if bridge is VLAN-aware or not */
	zif = br_if->info;
	assert(zif);
	in_param.bridge_vlan_aware = IS_ZEBRA_IF_BRIDGE_VLAN_AWARE(zif);
	/* Check oper status of the SVI. */
	if (!in_param.bridge_vlan_aware)
		return if_is_operative(br_if) ? br_if : NULL;

	in_param.vid = vid;
	in_param.br_if = br_if;

	/* Identify corresponding VLAN interface. */
	zebra_ns_ifp_walk_all(zvni_map_to_svi_ns, &in_param);

	return in_param.ret_ifp;
}

bool zebra_vxlan_bound_via(const struct interface *bound, vni_t vni, const struct interface *br_if,
			   vlanid_t vid)
{
	const struct zebra_if *zif = bound ? bound->info : NULL;
	const struct zebra_if *br_zif = br_if ? br_if->info : NULL;
	const struct zebra_vxlan_vni *vnip;

	if (!zif || !br_zif || zif->brslave_info.br_if != br_if)
		return false;
	if (!IS_ZEBRA_IF_BRIDGE_VLAN_AWARE(br_zif))
		return true;
	vnip = zebra_vxlan_if_vni_find(zif, vni);
	return vnip && vnip->access_vlan == vid;
}

int zebra_evpn_vxlan_del(struct zebra_evpn *zevpn)
{
	zebra_evpn_acc_bd_evpn_release(zevpn);
	zebra_evpn_svi_bind(zevpn, NULL);
	zevpn_set_vid(zevpn->binding, 0);
	zevpn_vxlan_if_set(zevpn, zevpn->binding->vxlan_if, false /* set */);
	zevpn_bridge_if_set(zevpn, zevpn->binding->bridge_if, false /* set */);

	/* Remove references to the BUM mcast grp */
	zebra_vxlan_sg_deref(&zevpn->local_vtep_ip, zevpn->mcast_grp);

	return zebra_evpn_del(zevpn);
}

static int zevpn_build_vni_hash_table(struct zebra_if *zif,
				      struct zebra_vxlan_vni *vnip, void *arg)
{
	vni_t vni;
	struct zebra_evpn *zevpn;
	struct zebra_l3vni *zl3vni;
	struct interface *ifp;
	struct zebra_l2info_vxlan *vxl;
	struct interface *br_if;
	/* a replay, else only the VNIs admitted since */
	bool replay = *(const bool *)arg;

	ifp = zif->ifp;
	vxl = &zif->l2info.vxl;
	vni = vnip->vni;

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("Build vni table for vni %u for Intf %s", vni,
			   ifp->name);

	/* L3-VNI and L2-VNI are handled separately */
	zl3vni = zl3vni_lookup(vni);
	if (zl3vni && !replay)
		/* bound to its device since EVPN went on, see zebra_vxlan_if_add_vni() */
		return 0;
	if (zl3vni) {
		/* only the one device of the VNI binds it */
		if (zebra_vxlan_vni_device(vni, NULL) != ifp) {
			if (IS_ZEBRA_DEBUG_VXLAN)
				zlog_debug("L3-VNI %u of IF %s is carried by another device too, not bound",
					   vni, ifp->name);
			return 0;
		}

		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug(
				"create L3-VNI hash for Intf %s(%u) L3-VNI %u",
				ifp->name, ifp->ifindex, vni);

		frrtrace(4, frr_zebra, zevpn_build_vni_hash, vni, ifp->name, ifp->ifindex, 1);

		/* associate with vxlan_if */
		zl3vni->local_vtep_ip = vxl->vtep_ip;
		zevpn_set_vxlan(zl3vni->binding, ifp);
		zevpn_set_vid(zl3vni->binding, vnip->access_vlan);
		zl3vni_bridge_if_set(zl3vni, zif->brslave_info.br_if, true /* set */);

		/* its SVI and the MAC-VLAN (VRR MAC) on it */
		zl3vni_device_map(zl3vni);

		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("create l3vni %u svi_if %s mac_vlan_if %s", vni,
				   zl3vni->binding->svi_if ? zl3vni->binding->svi_if->name : "NIL",
				   zl3vni->binding->mac_vlan_if ? zl3vni->binding->mac_vlan_if->name
								: "NIL");

		frrtrace(3, frr_zebra, zevpn_build_l3vni_hash, vni,
			 zl3vni->binding->svi_if ? zl3vni->binding->svi_if->name : "NIL",
			 zl3vni->binding->mac_vlan_if ? zl3vni->binding->mac_vlan_if->name : "NIL");

		if (is_l3vni_oper_up(zl3vni))
			zebra_vxlan_process_l3vni_oper_up(zl3vni);

	} else {
		struct interface *vlan_if = NULL;

		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug(
				"Create L2-VNI hash for intf %s(%u) L2-VNI %u local IP %pIA",
				ifp->name, ifp->ifindex, vni, &vxl->vtep_ip);

		frrtrace(4, frr_zebra, zevpn_build_l2vni_hash, vni, ifp->name, ifp->ifindex,
			 &vxl->vtep_ip);

		/*
		 * EVPN hash entry is expected to exist, if the BGP process is
		 * killed
		 */
		zevpn = zebra_evpn_lookup(vni);
		/* only admitted VNIs, the others are retired first */
		if (zevpn && !replay)
			return 0;
		if (!zevpn && !zebra_evpn_vni_admitted(vni)) {
			if (IS_ZEBRA_DEBUG_VXLAN)
				zlog_debug("L2-VNI %u of IF %s(%u) is not admitted, no EVPN for it",
					   vni, ifp->name, ifp->ifindex);
			return 0;
		}
		/* only the one device of the VNI binds it */
		if (zebra_vxlan_vni_device(vni, NULL) != ifp) {
			if (IS_ZEBRA_DEBUG_VXLAN)
				zlog_debug("L2-VNI %u of IF %s is carried by another device too, not bound",
					   vni, ifp->name);
			return 0;
		}
		if (zevpn) {
			if (IS_ZEBRA_DEBUG_VXLAN)
				zlog_debug("EVPN hash already present for IF %s(%u) L2-VNI %u",
					   ifp->name, ifp->ifindex, vni);

			frrtrace(4, frr_zebra, zevpn_build_vni_hash, vni, ifp->name, ifp->ifindex,
				 2);

			/*
			 * A retained EVPN is announced with what its device
			 * has now, not what it had when it was made.
			 */
			zebra_evpn_device_addr_set(zevpn, &vxl->vtep_ip, vnip->mcast_grp);

			/*
			 * Inform BGP if intf is up and mapped to
			 * bridge.
			 */
			if (if_is_operative(ifp) && zif->brslave_info.br_if)
				zebra_evpn_send_add_to_client(zevpn);

			/* Send Local MAC-entries to client */
			zebra_evpn_send_mac_list_to_client(zevpn);

			/* Send Loval Neighbor entries to client */
			zebra_evpn_send_neigh_to_client(zevpn);

			/* and the IRB routes, which those lists skip */
			zebra_evpn_adv_schedule(zevpn, true /* replay */);
		} else {
			zevpn = zebra_evpn_add(vni);
			if (!zevpn) {
				if (IS_ZEBRA_DEBUG_VXLAN)
					zlog_debug("Failed to add EVPN hash, IF %s(%u) L2-VNI %u",
						   ifp->name, ifp->ifindex, vni);

				frrtrace(4, frr_zebra, zevpn_build_vni_hash, vni, ifp->name,
					 ifp->ifindex, 3);

				return 0;
			}

			/* the device's address and group */
			zebra_evpn_device_addr_set(zevpn, &vxl->vtep_ip, vnip->mcast_grp);
			zevpn_vxlan_if_set(zevpn, ifp, true /* set */);
			br_if = zif->brslave_info.br_if;
			zevpn_bridge_if_set(zevpn, br_if, true /* set */);
			vlan_if = zvni_map_to_svi(vnip->access_vlan, br_if);
			if (vlan_if)
				zevpn_set_vid(zevpn->binding, vnip->access_vlan);
			zebra_evpn_svi_bind(zevpn, vlan_if);

			/*
			 * Inform BGP if intf is up and mapped to
			 * bridge.
			 */
			if (if_is_operative(ifp) && zif->brslave_info.br_if) {
				zebra_evpn_send_add_to_client(zevpn);
				/*
				 * admitted while EVPN is on, no full read
				 * follows, as zebra_vxlan_if_add_vni()
				 */
				if (!replay)
					zebra_evpn_read_mac_neigh(zevpn, ifp);
			}

			/* The IRB routes of a config that came before EVPN */
			zebra_evpn_adv_schedule(zevpn, true /* replay */);
		}
	}

	return 0;
}

static int zevpn_build_hash_table_zns(struct interface *ifp, void *arg)
{
	struct zebra_if *zif;
	struct zebra_l2info_vxlan *vxl;

	zif = ifp->info;
	if (!zif || zif->zif_type != ZEBRA_IF_VXLAN)
		goto done;

	vxl = &zif->l2info.vxl;
	/* link of VXLAN interface should be in zebra_evpn_vrf */
	if (vxl->link_other_ns) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("Intf %s(%u) link not in same namespace as BGP EVPN core instance",
				   ifp->name, ifp->ifindex);
		frrtrace(2, frr_zebra, intf_in_different_ns, ifp->name, ifp->ifindex);
		goto done;
	}

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("Building vni table for %s-if %s",
			   IS_ZEBRA_VXLAN_IF_VNI(zif) ? "vni" : "svd", ifp->name);

	frrtrace(2, frr_zebra, building_vni_table, IS_ZEBRA_VXLAN_IF_VNI(zif) ? "vni" : "svd",
		 ifp->name);

	zebra_vxlan_if_vni_iterate(zif, zevpn_build_vni_hash_table, arg);

done:
	return ZNS_WALK_CONTINUE;
}

/*
 * Build the VNI hash table by going over the VxLAN interfaces, for the
 * admitted VNIs only (zebra_evpn_vni_admitted()). replay: EVPN went on or
 * a client asked for the state, every VNI and L3VNI is sent again. Else
 * EVPN was on already: only the VNIs admitted since are made and announced
 * with their local MACs and neighbors.
 */
static void zevpn_build_hash_table(bool replay)
{
	if (zebra_vrf_get_evpn() == NULL)
		return;

	zebra_ns_ifp_walk_all(zevpn_build_hash_table_zns, &replay);
}

/*
 * The one destructor of an EVPN, for one and for all: its neighbors, MACs
 * and remote VTEPs out of the kernel and freed, then zebra_evpn_vxlan_del(),
 * which unbinds it from its SVI, device and bridge and drops its BUM (S,G)
 * reference. The caller says
 * the delete to the client where it has to.
 */
static void zevpn_destroy(struct zebra_evpn *zevpn)
{
	zebra_evpn_neigh_del_all(zevpn, 1, 0, DEL_ALL_NEIGH, NULL);
	zebra_evpn_mac_del_all(zevpn, 1, 0, DEL_ALL_MAC, NULL);
	zebra_evpn_vtep_del_all(zevpn, 1, NULL);
	if (zebra_evpn_vxlan_del(zevpn))
		flog_err(EC_ZEBRA_VNI_DEL_FAILED, "Failed to del EVPN hash %p, VNI %u", zevpn,
			 zevpn->vni);
}

/* Cleanup EVPN/VTEP and update kernel: every EVPN of the table. */
static void zebra_evpn_vxlan_cleanup_all(struct hash_bucket *bucket, void *arg)
{
	zevpn_destroy(bucket->data);
}

/* cleanup L3VNI */
static void zl3vni_cleanup_all(struct hash_bucket *bucket, void *args)
{
	struct zebra_l3vni *zl3vni = NULL;

	zl3vni = (struct zebra_l3vni *)bucket->data;

	zebra_vxlan_process_l3vni_oper_down(zl3vni);
}

static void rb_find_or_add_host(struct host_rb_tree_entry *hrbe,
				const struct prefix *host)
{
	struct host_rb_entry lookup;
	struct host_rb_entry *hle;

	memset(&lookup, 0, sizeof(lookup));
	memcpy(&lookup.p, host, sizeof(*host));

	hle = RB_FIND(host_rb_tree_entry, hrbe, &lookup);
	if (hle) {
		/* never pathcount evpn A-D / MH routes because zebra is not aware
		 * of specific paths. ADD operations are considered to be upsert
		 * leading to path count increasing without ever decreasing. A single
		 * DEL operation should fully remove the prefix from the next-hop.
		 */
		if (host->family == AF_EVPN &&
		    ((const struct prefix_evpn *)host)->prefix.route_type == BGP_EVPN_AD_ROUTE)
			return;

		hle->pathcnt++;
		return;
	}

	hle = XCALLOC(MTYPE_HOST_PREFIX, sizeof(struct host_rb_entry));
	memcpy(hle, &lookup, sizeof(lookup));
	hle->pathcnt = 1;

	RB_INSERT(host_rb_tree_entry, hrbe, hle);
}

static void rb_delete_host(struct host_rb_tree_entry *hrbe, struct prefix *host)
{
	struct host_rb_entry lookup;
	struct host_rb_entry *hle;

	memset(&lookup, 0, sizeof(lookup));
	memcpy(&lookup.p, host, sizeof(*host));

	hle = RB_FIND(host_rb_tree_entry, hrbe, &lookup);
	if (hle) {
		hle->pathcnt--;
		if (hle->pathcnt == 0) {
			RB_REMOVE(host_rb_tree_entry, hrbe, hle);
			XFREE(MTYPE_HOST_PREFIX, hle);
		}
	}

	return;
}

/*
 * Look up MAC hash entry.
 */
static struct zebra_mac *zl3vni_rmac_lookup(struct zebra_l3vni *zl3vni,
					    const struct ethaddr *rmac)
{
	struct zebra_mac tmp;
	struct zebra_mac *pmac;

	memset(&tmp, 0, sizeof(tmp));
	memcpy(&tmp.macaddr, rmac, ETH_ALEN);
	pmac = hash_lookup(zl3vni->rmac_table, &tmp);

	return pmac;
}

/*
 * Callback to allocate RMAC hash entry.
 */
static void *zl3vni_rmac_alloc(void *p)
{
	const struct zebra_mac *tmp_rmac = p;
	struct zebra_mac *zrmac;

	zrmac = XCALLOC(MTYPE_L3VNI_MAC, sizeof(struct zebra_mac));
	*zrmac = *tmp_rmac;

	return ((void *)zrmac);
}

/*
 * Add RMAC entry to l3-vni
 */
static struct zebra_mac *zl3vni_rmac_add(struct zebra_l3vni *zl3vni,
					 const struct ethaddr *rmac)
{
	struct zebra_mac tmp_rmac;
	struct zebra_mac *zrmac = NULL;

	memset(&tmp_rmac, 0, sizeof(tmp_rmac));
	memcpy(&tmp_rmac.macaddr, rmac, ETH_ALEN);
	zrmac = hash_get(zl3vni->rmac_table, &tmp_rmac, zl3vni_rmac_alloc);
	zrmac->nh_list = list_new();
	zrmac->nh_list->cmp = (int (*)(void *, void *))l3vni_rmac_nh_list_cmp;
	zrmac->nh_list->del = (void (*)(void *))l3vni_rmac_nh_free;

	SET_FLAG(zrmac->flags, ZEBRA_MAC_REMOTE);
	SET_FLAG(zrmac->flags, ZEBRA_MAC_REMOTE_RMAC);

	zrmac->gr_refresh_time = monotime(NULL);

	return zrmac;
}

/*
 * Delete MAC entry.
 */
static int zl3vni_rmac_del(struct zebra_l3vni *zl3vni, struct zebra_mac *zrmac)
{
	struct zebra_mac *tmp_rmac;

	/* free the list of nh list*/
	list_delete(&zrmac->nh_list);

	tmp_rmac = hash_release(zl3vni->rmac_table, zrmac);
	XFREE(MTYPE_L3VNI_MAC, tmp_rmac);

	return 0;
}

/*
 * Install remote RMAC into the forwarding plane.
 */
static int zl3vni_rmac_install(struct zebra_l3vni *zl3vni,
			       struct zebra_mac *zrmac)
{
	const struct zebra_if *zif = NULL;
	const struct zebra_vxlan_vni *vni;
	const struct interface *br_ifp;
	enum zebra_dplane_result res;
	vlanid_t vid;

	if (!(CHECK_FLAG(zrmac->flags, ZEBRA_MAC_REMOTE))
	    || !(CHECK_FLAG(zrmac->flags, ZEBRA_MAC_REMOTE_RMAC)))
		return 0;

	if (!zl3vni->binding->vxlan_if) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("RMAC %pEA on L3-VNI %u install in dplane failed as vni has no vxlan_if",
				   &zrmac->macaddr, zl3vni->vni);
		return -1;
	}

	zif = zl3vni->binding->vxlan_if->info;
	if (!zif)
		return -1;

	br_ifp = zif->brslave_info.br_if;
	if (br_ifp == NULL)
		return -1;

	vni = zebra_vxlan_if_vni_find(zif, zl3vni->vni);

	vid = zebra_vxlan_if_fdb_vid(zif, vni);

	frrtrace(5, frr_zebra, evpn_dplane_remote_rmac_add, zrmac, &zrmac->fwd_info.r_vtep_ip,
		 vni->vni, vid, zl3vni->binding->vxlan_if);

	res = dplane_rem_mac_add(zl3vni->binding->vxlan_if, br_ifp, vid, &zrmac->macaddr, vni->vni,
				 &zrmac->fwd_info.r_vtep_ip, 0, 0, false /*was_static*/);
	if (res != ZEBRA_DPLANE_REQUEST_FAILURE)
		return 0;
	else
		return -1;
}

/*
 * Uninstall remote RMAC from the forwarding plane.
 */
static int zl3vni_rmac_uninstall(struct zebra_l3vni *zl3vni,
				 struct zebra_mac *zrmac)
{
	const struct zebra_if *zif = NULL, *br_zif;
	const struct zebra_vxlan_vni *vni;
	const struct interface *br_ifp;
	vlanid_t vid;
	enum zebra_dplane_result res;

	if (!(CHECK_FLAG(zrmac->flags, ZEBRA_MAC_REMOTE))
	    || !(CHECK_FLAG(zrmac->flags, ZEBRA_MAC_REMOTE_RMAC)))
		return 0;

	if (!zl3vni->binding->vxlan_if) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug(
				"RMAC %pEA on L3-VNI %u hash %p couldn't be uninstalled - no vxlan_if",
				&zrmac->macaddr, zl3vni->vni, zl3vni);
		return -1;
	}

	zif = zl3vni->binding->vxlan_if->info;
	if (!zif)
		return -1;

	vni = zebra_vxlan_if_vni_find(zif, zl3vni->vni);
	if (!vni)
		return -1;

	/*
	 * through the bridge and VLAN the L3VNI is bound to, which the
	 * device may have left already (zl3vni_remote_flush() before the
	 * binding ends)
	 */
	br_ifp = zl3vni->binding->bridge_if;
	vid = zl3vni->binding->vid;
	if (!br_ifp) {
		br_ifp = zif->brslave_info.br_if;
		vid = vni->access_vlan;
	}
	if (br_ifp == NULL)
		return -1;

	br_zif = (const struct zebra_if *)br_ifp->info;
	if (!br_zif || !IS_ZEBRA_IF_BRIDGE_VLAN_AWARE(br_zif))
		vid = 0;

	frrtrace(5, frr_zebra, evpn_dplane_remote_rmac_del, zrmac, &zrmac->fwd_info.r_vtep_ip,
		 vni->vni, vid, zl3vni->binding->vxlan_if);

	res = dplane_rem_mac_del(zl3vni->binding->vxlan_if, br_ifp, vid, &zrmac->macaddr, vni->vni,
				 &zrmac->fwd_info.r_vtep_ip);
	if (res != ZEBRA_DPLANE_REQUEST_FAILURE)
		return 0;
	else
		return -1;
}

/*
 * Build the VTEP address stored on the RMAC forwarding entry.
 * Callers use this when the L3VNI local VTEP is IPv4.
 *
 * ::ffff:0:0/96 is rewritten to IPv4. A native IPv6 address is
 * copied unchanged; copying its last 32 bits would turn
 * 2001:db8::10 into 0.0.0.16. An IPv4 address is copied as IPv4.
 */
static void vtep_to_v4(const struct ipaddr *vtep_ip, struct ipaddr *ipv4_vtep)
{
	memset(ipv4_vtep, 0, sizeof(*ipv4_vtep));

	if (IS_IPADDR_V6(vtep_ip)) {
		if (IS_MAPPED_IPV6(&vtep_ip->ipaddr_v6)) {
			ipv4_vtep->ipa_type = IPADDR_V4;
			ipv4_mapped_ipv6_to_ipv4(&vtep_ip->ipaddr_v6, &ipv4_vtep->ipaddr_v4);
		} else {
			*ipv4_vtep = *vtep_ip;
		}

		return;
	}

	ipv4_vtep->ipa_type = IPADDR_V4;
	ipv4_vtep->ipaddr_v4 = vtep_ip->ipaddr_v4;
}

/*
 * Get the remote VTEP IP the RMAC is programmed against.
 *
 * If the L3VNI local VTEP-IP is IPv4, map the remote VTEP to IPv4. If the
 * local VTEP-IP is implicit (the kernel defaults to IPv4), map the remote VTEP
 * to IPv4 only if it is an IPv4-mapped IPv6 address. Otherwise, use it as is.
 */
static void zl3vni_rmac_vtep_ip_get(const struct zebra_l3vni *zl3vni, const struct ipaddr *vtep_ip,
				    struct ipaddr *rmac_vtep_ip)
{
	if (IS_IPADDR_V4(&zl3vni->local_vtep_ip) ||
	    (IS_IPADDR_NONE(&zl3vni->local_vtep_ip) && IS_IPADDR_V6(vtep_ip) &&
	     IS_MAPPED_IPV6(&vtep_ip->ipaddr_v6)))
		vtep_to_v4(vtep_ip, rmac_vtep_ip);
	else
		*rmac_vtep_ip = *vtep_ip;
}

/* handle rmac add */
static int zl3vni_remote_rmac_add(struct zebra_l3vni *zl3vni,
				  const struct ethaddr *rmac,
				  const struct ipaddr *vtep_ip)
{
	struct zebra_mac *zrmac = NULL;
	struct ipaddr *vtep = NULL;
	struct ipaddr ip_vtep;

	/*
	 * Local VTEP is IPv4: rewrite only an IPv4-mapped remote.
	 * A native IPv6 remote is kept. Any remote is kept when the
	 * local VTEP is not IPv4.
	 */
	zl3vni_rmac_vtep_ip_get(zl3vni, vtep_ip, &ip_vtep);

	zrmac = zl3vni_rmac_lookup(zl3vni, rmac);
	if (!zrmac) {
		 /* Create the RMAC entry, or update its vtep, if necessary. */
		zrmac = zl3vni_rmac_add(zl3vni, rmac);
		if (!zrmac) {
			if (IS_ZEBRA_DEBUG_VXLAN)
				zlog_debug("Failed to add RMAC %pEA L3VNI %u Remote VTEP %pIA",
					   rmac, zl3vni->vni, vtep_ip);
			return -1;
		}

		frrtrace(4, frr_zebra, l3vni_remote_rmac, 1, zl3vni->vni, vtep_ip, rmac);

		memset(&zrmac->fwd_info, 0, sizeof(zrmac->fwd_info));
		zrmac->fwd_info.r_vtep_ip = ip_vtep;

		vtep = XCALLOC(MTYPE_EVPN_VTEP, sizeof(struct ipaddr));
		memcpy(vtep, vtep_ip, sizeof(struct ipaddr));
		if (!listnode_add_sort_nodup(zrmac->nh_list, (void *)vtep))
			XFREE(MTYPE_EVPN_VTEP, vtep);

		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("%s RMAC %pEA L3VNI %u Remote VTEP %pIA add", __func__, rmac,
				   zl3vni->vni, &ip_vtep);

		/* install rmac in kernel */
		zl3vni_rmac_install(zl3vni, zrmac);
	} else {
		zrmac->gr_refresh_time = monotime(NULL);

		if (!ipaddr_is_same(&zrmac->fwd_info.r_vtep_ip, &ip_vtep)) {
			if (IS_ZEBRA_DEBUG_VXLAN)
				zlog_debug("L3VNI %u Remote VTEP change(%pIA -> %pIA) for RMAC %pEA",
					   zl3vni->vni, &zrmac->fwd_info.r_vtep_ip, vtep_ip, rmac);

			frrtrace(4, frr_zebra, l3vni_remote_rmac_update, zl3vni->vni,
				 &zrmac->fwd_info.r_vtep_ip, (struct ipaddr *)vtep_ip, rmac);

			zrmac->fwd_info.r_vtep_ip = ip_vtep;

			/* install rmac in kernel */
			zl3vni_rmac_install(zl3vni, zrmac);
		}

		vtep = XCALLOC(MTYPE_EVPN_VTEP, sizeof(struct ipaddr));
		memcpy(vtep, vtep_ip, sizeof(struct ipaddr));
		if (!listnode_add_sort_nodup(zrmac->nh_list, (void *)vtep))
			XFREE(MTYPE_EVPN_VTEP, vtep);
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("%s L3VNI %u VTEP %pIA nh_list count %u", __func__, zl3vni->vni,
				   vtep_ip, listcount(zrmac->nh_list));
	}

	return 0;
}


/* handle rmac delete */
static void zl3vni_remote_rmac_del(struct zebra_l3vni *zl3vni,
				   struct zebra_mac *zrmac,
				   struct ipaddr *vtep_ip)
{
	struct ipaddr ip_vtep;
	struct ipaddr found_ip_vtep;

	if (!zl3vni_nh_lookup(zl3vni, vtep_ip)) {
		zl3vni_rmac_vtep_ip_get(zl3vni, vtep_ip, &ip_vtep);

		/*
		 * remove nh from rmac's list
		 *
		 * use ipv6 still here if mapped
		 */
		l3vni_rmac_nh_list_nh_delete(zl3vni, zrmac, vtep_ip);
		/* If there are remaining entries, use IP from one */
		if (ipaddr_is_same(&zrmac->fwd_info.r_vtep_ip, &ip_vtep) &&
		    listcount(zrmac->nh_list)) {
			struct ipaddr *vtep;

			vtep = listgetdata(listhead(zrmac->nh_list));

			/* Check if mapped */
			zl3vni_rmac_vtep_ip_get(zl3vni, vtep, &found_ip_vtep);

			/* If still same, do nothing */
			if (ipaddr_is_same(&zrmac->fwd_info.r_vtep_ip, &found_ip_vtep))
				return;

			zrmac->fwd_info.r_vtep_ip = found_ip_vtep;
			if (IS_ZEBRA_DEBUG_VXLAN)
				zlog_debug("L3VNI %u Remote VTEP nh change(%pIA -> %pIA) for RMAC %pEA",
					   zl3vni->vni, vtep_ip, &zrmac->fwd_info.r_vtep_ip,
					   &zrmac->macaddr);

			frrtrace(4, frr_zebra, l3vni_remote_vtep_nh_upd, zl3vni->vni, vtep_ip,
				 &zrmac->fwd_info.r_vtep_ip, zrmac->macaddr);

			/* install rmac in kernel */
			zl3vni_rmac_install(zl3vni, zrmac);
		}

		if (!listcount(zrmac->nh_list)) {
			/* uninstall from kernel */
			zl3vni_rmac_uninstall(zl3vni, zrmac);

			if (IS_ZEBRA_DEBUG_VXLAN)
				zlog_debug(
					"L3VNI %u RMAC %pEA vtep_ip %pIA delete",
					zl3vni->vni, &zrmac->macaddr, vtep_ip);

			frrtrace(4, frr_zebra, l3vni_remote_rmac, 2, zl3vni->vni, &ip_vtep,
				 &zrmac->macaddr);

			/* del the rmac entry */
			zl3vni_rmac_del(zl3vni, zrmac);
		}
	}
}

/*
 * Common code for look up of nh hash entry.
 */
static struct zebra_neigh *_nh_lookup(struct zebra_l3vni *zl3vni,
				      const struct ipaddr *ip)
{
	struct zebra_neigh tmp;
	struct zebra_neigh *n;

	memset(&tmp, 0, sizeof(tmp));
	memcpy(&tmp.ip, ip, sizeof(struct ipaddr));

	if (zl3vni)
		n = zebra_neigh_db_find(zl3vni->nh_table, &tmp);
	else
		n = zebra_neigh_db_find(svd_nh_table, &tmp);

	return n;
}

/*
 * Look up nh hash entry on a l3-vni.
 */
static struct zebra_neigh *zl3vni_nh_lookup(struct zebra_l3vni *zl3vni,
					    const struct ipaddr *ip)
{
	return _nh_lookup(zl3vni, ip);
}

/*
 * Look up nh hash entry on a SVD.
 */
static struct zebra_neigh *svd_nh_lookup(const struct ipaddr *ip)
{
	return _nh_lookup(NULL, ip);
}

/*
 * Common code for neigh add.
 */
static struct zebra_neigh *_nh_add(struct zebra_l3vni *zl3vni,
				   const struct ipaddr *ip,
				   const struct ethaddr *mac)
{
	struct zebra_neigh *n = NULL;

	n = _nh_lookup(zl3vni, ip);
	if (!n) {
		n = XCALLOC(MTYPE_L3NEIGH, sizeof(struct zebra_neigh));
		n->ip = *ip;

		if (zl3vni)
			zebra_neigh_db_add(zl3vni->nh_table, n);
		else
			zebra_neigh_db_add(svd_nh_table, n);
	}

	assert(n);

	RB_INIT(host_rb_tree_entry, &n->host_rb);

	memcpy(&n->emac, mac, ETH_ALEN);
	SET_FLAG(n->flags, ZEBRA_NEIGH_REMOTE);
	SET_FLAG(n->flags, ZEBRA_NEIGH_REMOTE_NH);

	n->gr_refresh_time = monotime(NULL);

	return n;
}

/*
 * Add neighbor entry.
 */
static struct zebra_neigh *zl3vni_nh_add(struct zebra_l3vni *zl3vni,
					 const struct ipaddr *ip,
					 const struct ethaddr *mac)
{
	return _nh_add(zl3vni, ip, mac);
}

/*
 * Delete neighbor entry.
 */
static int zl3vni_nh_del(struct zebra_l3vni *zl3vni, struct zebra_neigh *n)
{
	struct host_rb_entry *hle;

	zl3vni_nh_svd_release(zl3vni, n, n->svd_refs);

	while (!RB_EMPTY(host_rb_tree_entry, &n->host_rb)) {
		hle = RB_ROOT(host_rb_tree_entry, &n->host_rb);

		RB_REMOVE(host_rb_tree_entry, &n->host_rb, hle);
		XFREE(MTYPE_HOST_PREFIX, hle);
	}

	zebra_neigh_db_del(zl3vni->nh_table, n);
	XFREE(MTYPE_L3NEIGH, n);

	return 0;
}

/*
 * Add Single VXlan Device neighbor entry.
 */
static struct zebra_neigh *svd_nh_add(const struct ipaddr *ip,
				      const struct ethaddr *mac)
{
	return _nh_add(NULL, ip, mac);
}

/*
 * Del Single VXlan Device neighbor entry.
 */
static void svd_nh_del(struct zebra_neigh *n)
{
	if (n->refcnt > 0)
		return;

	zebra_neigh_db_del(svd_nh_table, n);
	XFREE(MTYPE_L3NEIGH, n);
}

static void svd_nh_del_terminate(struct zebra_neigh *n)
{
	n->refcnt = 0;
	XFREE(MTYPE_L3NEIGH, n);
}


/*
 * Common code to install remote nh as neigh into the kernel.
 */
static int _nh_install(struct zebra_l3vni *zl3vni, struct interface *ifp,
		       struct zebra_neigh *n)
{
	uint8_t flags;
	int ret = 0;

	if (zl3vni && !is_l3vni_oper_up(zl3vni))
		return -1;

	if (!(n->flags & ZEBRA_NEIGH_REMOTE)
	    || !(n->flags & ZEBRA_NEIGH_REMOTE_NH))
		return 0;

	flags = DPLANE_NTF_EXT_LEARNED;
	if (n->flags & ZEBRA_NEIGH_ROUTER_FLAG)
		flags |= DPLANE_NTF_ROUTER;

	frrtrace(4, frr_zebra, evpn_dplane_remote_nh_add, &n->emac, &n->ip, zl3vni->vrf_id, ifp);
	dplane_rem_neigh_add(ifp, &n->ip, &n->emac, flags,
			     false /*was_static*/);

	return ret;
}

/*
 * Common code to uninstall remote nh from the kernel.
 */
static int _nh_uninstall(struct interface *ifp, struct zebra_neigh *n)
{
	if (!(n->flags & ZEBRA_NEIGH_REMOTE)
	    || !(n->flags & ZEBRA_NEIGH_REMOTE_NH))
		return 0;

	if (!ifp || !if_is_operative(ifp))
		return 0;

	frrtrace(3, frr_zebra, evpn_dplane_remote_nh_del, &n->emac, &n->ip, ifp);
	dplane_rem_neigh_delete(ifp, &n->ip);

	return 0;
}

/*
 * Install remote nh as neigh into the kernel.
 */
static int zl3vni_nh_install(struct zebra_l3vni *zl3vni, struct zebra_neigh *n)
{
	return _nh_install(zl3vni, zl3vni->binding->svi_if, n);
}

/*
 * Uninstall remote nh from the kernel.
 */
static int zl3vni_nh_uninstall(struct zebra_l3vni *zl3vni,
			       struct zebra_neigh *n)
{
	return _nh_uninstall(zl3vni->binding->svi_if, n);
}

/*
 * Install SVD remote nh as neigh into the kernel.
 */
static int svd_nh_install(struct zebra_l3vni *zl3vni, struct zebra_neigh *n)
{
	return _nh_install(zl3vni, zl3vni->binding->vxlan_if, n);
}

/*
 * Uninstall SVD remote nh from the kernel.
 */
static int svd_nh_uninstall(struct zebra_l3vni *zl3vni, struct zebra_neigh *n)
{
	return _nh_uninstall(zl3vni->binding->vxlan_if, n);
}

/* Check for stale RMAC and delete if exists */
static void zl3vni_check_del_rmac(struct zebra_l3vni *zl3vni, const struct ethaddr old_rmac,
				  const struct ipaddr *vtep_ip)
{
	struct zebra_mac *zrmac = NULL;
	struct ipaddr ip_vtep;

	zrmac = zl3vni_rmac_lookup(zl3vni, &old_rmac);
	if (!zrmac) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("L3VNI %u RMAC %pEA is deleted from cache", zl3vni->vni,
				   &old_rmac);
		return;
	}

	/* nh_list stores each VTEP in the form it was received, so one VTEP can
	 * appear under both its IPv4 and v4-mapped IPv6 address. fwd_info is
	 * always held converted, because the dplane consumes it as-is, so every
	 * comparison below has to be made on converted values.
	 */
	zl3vni_rmac_vtep_ip_get(zl3vni, vtep_ip, &ip_vtep);

	if (listcount(zrmac->nh_list)) {
		struct ipaddr *curr_vtep = NULL;
		struct listnode *node = NULL, *nnode = NULL;

		for (ALL_LIST_ELEMENTS(zrmac->nh_list, node, nnode, curr_vtep)) {
			if (ipaddr_cmp(curr_vtep, vtep_ip) == 0)
				break;
		}
		if (node) {
			bool was_programmed;

			/* Only the VTEP we are actually forwarding to needs
			 * re-pointing. Moving off any other one would change
			 * forwarding for no reason.
			 */
			was_programmed = ipaddr_is_same(&zrmac->fwd_info.r_vtep_ip, &ip_vtep);

			l3vni_rmac_nh_free(curr_vtep);
			list_delete_node(zrmac->nh_list, node);
			/* Get the first node in the list */
			node = listhead(zrmac->nh_list);
			/* Update the forward reference vtep IP to first node in list */
			if (node && was_programmed) {
				struct ipaddr new_vtep;

				curr_vtep = listgetdata(node);

				zl3vni_rmac_vtep_ip_get(zl3vni, curr_vtep, &new_vtep);


				/* If the survivor is the same VTEP under its
				 * other address form, the dplane already has it
				 * and there is nothing to program.
				 */
				if (!ipaddr_is_same(&zrmac->fwd_info.r_vtep_ip, &new_vtep)) {
					if (IS_ZEBRA_DEBUG_VXLAN)
						zlog_debug("Updating VTEP IP %pIA", &new_vtep);

					zrmac->fwd_info.r_vtep_ip = new_vtep;

					frrtrace(4, frr_zebra, l3vni_remote_vtep_nh_upd,
						 zl3vni->vni, vtep_ip, &zrmac->fwd_info.r_vtep_ip,
						 zrmac->macaddr);

					/* install rmac in kernel */
					zl3vni_rmac_install(zl3vni, zrmac);
				}
			}
		}
		if (IS_ZEBRA_DEBUG_VXLAN) {
			zlog_debug("Zrmac cache nexthop list");
			for (ALL_LIST_ELEMENTS(zrmac->nh_list, node, nnode, curr_vtep))
				zlog_debug("%pIA", curr_vtep);
		}
	}

	if (!listcount(zrmac->nh_list)) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("L3VNI %u uninstalling old RMAC %pEA for nexthop %pIA",
				   zl3vni->vni, &old_rmac, vtep_ip);
		/* Uninstall from kernel and rmac table */
		zl3vni_rmac_uninstall(zl3vni, zrmac);

		frrtrace(4, frr_zebra, l3vni_remote_rmac, 2, zl3vni->vni, &ip_vtep,
			 &zrmac->macaddr);

		zl3vni_rmac_del(zl3vni, zrmac);
	}
}

/* Add remote vtep as a neigh entry */
static int zl3vni_remote_nh_add(struct zebra_l3vni *zl3vni,
				const struct ipaddr *vtep_ip,
				const struct ethaddr *rmac,
				const struct prefix *host_prefix)
{
	struct zebra_neigh *nh = NULL;

	/* Create the next hop entry, or update its mac, if necessary. */
	nh = zl3vni_nh_lookup(zl3vni, vtep_ip);
	if (!nh) {
		nh = zl3vni_nh_add(zl3vni, vtep_ip, rmac);
		if (!nh) {
			if (IS_ZEBRA_DEBUG_VXLAN) {
				struct zebra_vrf *zvrf = zebra_vrf_lookup_by_id(zl3vni->vrf_id);

				zlog_debug("Failed to add NH %pIA as Neigh (RMAC %pEA L3-VNI %u (%s:%u:%u)%pFX)",
					   vtep_ip, rmac, zl3vni->vni, zvrf_name(zvrf),
					   zl3vni->vrf_id, zvrf ? zvrf->table_id : 0, host_prefix);
			}
			return -1;
		}

		/* install the nh neigh in kernel */
		if (!is_zero_mac(rmac))
			zl3vni_nh_install(zl3vni, nh);
	} else if (memcmp(&nh->emac, rmac, ETH_ALEN) != 0) {
		nh->gr_refresh_time = monotime(NULL);

		/*
		 * Don't let a zero RMAC (e.g. from type-2 MAC/IP imports)
		 * overwrite a valid RMAC previously installed by a type-5
		 * prefix route.
		 */
		if (is_zero_mac(rmac)) {
			rb_find_or_add_host(&nh->host_rb, host_prefix);
			return 0;
		}

		/*
		 * The VTEP-IP is advertising a different RMAC.  If this VTEP
		 * serves multiple L3VNIs/VRFs, the per-VTEP kernel neighbor
		 * entry can only hold one RMAC, so this update may overwrite
		 * the RMAC installed by another VRF, blackholing its traffic.
		 * Warn so the operator can investigate; a single shared system
		 * MAC per VTEP avoids this entirely.
		 */
		flog_warn(EC_ZEBRA_EVPN_RMAC_CONFLICT,
			  "L3VNI %u: VTEP %pIA changed RMAC (old %pEA, new %pEA) for prefix %pFX; if this VTEP serves multiple L3VNIs/VRFs, the per-VTEP kernel neighbor entry can only hold one RMAC and traffic for other VRF(s) may be blackholed. Use a single shared system MAC per VTEP.",
			  zl3vni->vni, vtep_ip, &nh->emac, rmac, host_prefix);

		if (IS_ZEBRA_DEBUG_VXLAN) {
			struct zebra_vrf *zvrf = zebra_vrf_lookup_by_id(zl3vni->vrf_id);

			zlog_debug("L3VNI %u RMAC change(%pEA --> %pEA) for nexthop %pIA, (%s:%u:%u)%pFX",
				   zl3vni->vni, &nh->emac, rmac, vtep_ip, zvrf_name(zvrf),
				   zl3vni->vrf_id, zvrf ? zvrf->table_id : 0, host_prefix);
		}

		frrtrace(5, frr_zebra, remote_nh_add_rmac_change, zl3vni->vni, &nh->emac, rmac,
			 vtep_ip, nh->refcnt);

		zl3vni_check_del_rmac(zl3vni, nh->emac, vtep_ip);
		memcpy(&nh->emac, rmac, ETH_ALEN);
		/* install (update) the nh neigh in kernel */
		zl3vni_nh_install(zl3vni, nh);
	} else {
		nh->gr_refresh_time = monotime(NULL);
	}

	rb_find_or_add_host(&nh->host_rb, host_prefix);

	return 0;
}

/* Del remote vtep as a neigh entry */
static void zl3vni_remote_nh_del(struct zebra_l3vni *zl3vni,
				 struct zebra_neigh *nh,
				 struct prefix *host_prefix)
{
	rb_delete_host(&nh->host_rb, host_prefix);

	if (RB_EMPTY(host_rb_tree_entry, &nh->host_rb)) {
		/* uninstall from kernel */
		zl3vni_nh_uninstall(zl3vni, nh);

		/* delete the nh entry */
		zl3vni_nh_del(zl3vni, nh);
	}
}

/*
 * Add remote vtep as a SVD neigh entry: 1 when a reference was taken, 0
 * when none, -1 on failure.
 */
static int svd_remote_nh_add(struct zebra_l3vni *zl3vni,
			     const struct ipaddr *vtep_ip,
			     const struct ethaddr *rmac,
			     const struct prefix *host_prefix)
{
	struct zebra_neigh *nh = NULL;

	/* SVD backed VNI check */
	if (!IS_ZL3VNI_SVD_BACKED(zl3vni))
		return 0;

	/* Create the SVD next hop entry, or update its mac, if necessary. */
	nh = svd_nh_lookup(vtep_ip);
	if (!nh) {
		nh = svd_nh_add(vtep_ip, rmac);
		if (!nh) {
			if (IS_ZEBRA_DEBUG_VXLAN) {
				struct zebra_vrf *zvrf = zebra_vrf_lookup_by_id(zl3vni->vrf_id);

				zlog_debug("Failed to add NH %pIA as SVD Neigh (RMAC %pEA (%s:%u:%u)%pFX)",
					   vtep_ip, rmac, zvrf_name(zvrf), zl3vni->vrf_id,
					   zvrf ? zvrf->table_id : 0, host_prefix);
			}
			return -1;
		}

	} else if (memcmp(&nh->emac, rmac, ETH_ALEN) != 0) {
		if (is_zero_mac(rmac))
			return 0;

		/*
		 * The same VTEP-IP is advertising a different RMAC for a
		 * different L3VNI/VRF.  The SVD neighbor table is also keyed
		 * by VTEP-IP and can only hold a single RMAC per VTEP-IP.
		 * Warn so the operator knows to use a single shared system
		 * MAC per VTEP.
		 */
		flog_warn(EC_ZEBRA_EVPN_RMAC_CONFLICT,
			  "SVD L3VNI %u: VTEP %pIA advertised conflicting RMAC (old %pEA, new %pEA) for prefix %pFX; per-VTEP neighbor table can only store one RMAC, cross-VRF routed traffic may be blackholed. Use a single shared system MAC per VTEP.",
			  zl3vni->vni, vtep_ip, &nh->emac, rmac, host_prefix);

		if (IS_ZEBRA_DEBUG_VXLAN) {
			struct zebra_vrf *zvrf = zebra_vrf_lookup_by_id(zl3vni->vrf_id);

			zlog_debug("SVD RMAC change(%pEA --> %pEA) for nexthop %pIA, (%s:%u:%u)%pFX refcnt %u",
				   &nh->emac, rmac, vtep_ip, zvrf_name(zvrf), zl3vni->vrf_id,
				   zvrf ? zvrf->table_id : 0, host_prefix, nh->refcnt);
		}

		frrtrace(5, frr_zebra, remote_nh_add_rmac_change, zl3vni->vni, &nh->emac, rmac,
			 vtep_ip, nh->refcnt);

		memcpy(&nh->emac, rmac, ETH_ALEN);
		/* install (update) the nh neigh in kernel */
		svd_nh_install(zl3vni, nh);

		/* Don't increment refcnt change */
		return 0;
	}

	nh->refcnt++;

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("SVD NH ADD refcnt (%u) for nexthop %pIA",
			   nh->refcnt, vtep_ip);

	/*
	 * Install the nh neigh in kernel if this is the first time we
	 * have seen it.
	 */
	if (nh->refcnt == 1 && !is_zero_mac(rmac))
		svd_nh_install(zl3vni, nh);

	return 1;
}

/*
 * Release count of the references the L3VNI next hop n holds to the SVD
 * neighbor of its address; the last reference uninstalls and deletes it.
 */
static void zl3vni_nh_svd_release(struct zebra_l3vni *zl3vni, struct zebra_neigh *n, uint32_t count)
{
	struct zebra_neigh *nh;

	count = MIN(count, n->svd_refs);
	if (!count)
		return;
	n->svd_refs -= count;

	nh = svd_nh_lookup(&n->ip);
	if (!nh) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("Failed to del NH %pIA as SVD Neigh", &n->ip);
		return;
	}

	nh->refcnt -= MIN(count, nh->refcnt);

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("L3VNI %u SVD NH Del refcnt (%u) for nexthop %pIA", zl3vni->vni,
			   nh->refcnt, &n->ip);

	/* Last refcnt on NH, remove it completely. */
	if (nh->refcnt == 0) {
		svd_nh_uninstall(zl3vni, nh);
		svd_nh_del(nh);
	}
}

/* handle neigh update from kernel - the only thing of interest is to
 * readd stale entries.
 */
static int zl3vni_local_nh_add_update(struct zebra_l3vni *zl3vni,
				      struct ipaddr *ip, uint16_t state)
{
	struct zebra_neigh *n = NULL;

	n = zl3vni_nh_lookup(zl3vni, ip);
	if (!n)
		return 0;

	/* all next hop neigh are remote and installed by frr.
	 * If the kernel has aged this entry, re-install.
	 */
	if (state & NUD_STALE)
		zl3vni_nh_install(zl3vni, n);
	return 0;
}

/* handle neigh delete from kernel */
static int zl3vni_local_nh_del(struct zebra_l3vni *zl3vni, struct ipaddr *ip)
{
	struct zebra_neigh *n = NULL;

	n = zl3vni_nh_lookup(zl3vni, ip);
	if (!n)
		return 0;

	/* all next hop neigh are remote and installed by frr.
	 * If we get an age out notification for these neigh entries, we have to
	 * install it back
	 */
	zl3vni_nh_install(zl3vni, n);

	return 0;
}

/*
 * Hash function for L3 VNI.
 */
static unsigned int l3vni_hash_keymake(const void *p)
{
	const struct zebra_l3vni *zl3vni = p;

	return jhash_1word(zl3vni->vni, 0);
}

/*
 * Compare 2 L3 VNI hash entries.
 */
static bool l3vni_hash_cmp(const void *p1, const void *p2)
{
	const struct zebra_l3vni *zl3vni1 = p1;
	const struct zebra_l3vni *zl3vni2 = p2;

	return (zl3vni1->vni == zl3vni2->vni);
}

/*
 * Callback to allocate L3 VNI hash entry.
 */
static void *zl3vni_alloc(void *p)
{
	struct zebra_l3vni *zl3vni = NULL;
	const struct zebra_l3vni *tmp_l3vni = p;

	zl3vni = XCALLOC(MTYPE_ZL3VNI, sizeof(struct zebra_l3vni));
	zl3vni->vni = tmp_l3vni->vni;
	zl3vni->binding = zevpn_binding_start_l3(zl3vni);
	return ((void *)zl3vni);
}

/*
 * Look up L3 VNI hash entry.
 */
struct zebra_l3vni *zl3vni_lookup(vni_t vni)
{
	struct zebra_l3vni tmp_l3vni;
	struct zebra_l3vni *zl3vni = NULL;

	memset(&tmp_l3vni, 0, sizeof(tmp_l3vni));
	tmp_l3vni.vni = vni;
	zl3vni = hash_lookup(zrouter.l3vni_table, &tmp_l3vni);

	return zl3vni;
}

/*
 * Add L3 VNI hash entry.
 */
static struct zebra_l3vni *zl3vni_add(vni_t vni, vrf_id_t vrf_id)
{
	struct zebra_l3vni tmp_zl3vni;
	struct zebra_l3vni *zl3vni = NULL;

	memset(&tmp_zl3vni, 0, sizeof(tmp_zl3vni));
	tmp_zl3vni.vni = vni;

	zl3vni = hash_get(zrouter.l3vni_table, &tmp_zl3vni, zl3vni_alloc);

	zl3vni->vrf_id = vrf_id;
	zevpn_set_svi(zl3vni->binding, NULL);
	zevpn_set_vxlan(zl3vni->binding, NULL);
	zl3vni->misplaced_svi = IFINDEX_INTERNAL;
	zl3vni->l2vnis = list_new();
	zl3vni->l2vnis->cmp = zebra_evpn_list_cmp;

	/* Create hash table for remote RMAC */
	zl3vni->rmac_table = zebra_mac_db_create("Zebra L3-VNI RMAC-Table");

	/* Create hash table for neighbors */
	zebra_neigh_db_init(zl3vni->nh_table);

	return zl3vni;
}

/*
 * Delete L3 VNI hash entry.
 */
static int zl3vni_del(struct zebra_l3vni *zl3vni)
{
	struct zebra_l3vni *tmp_zl3vni;

	/* free the list of l2vnis */
	list_delete(&zl3vni->l2vnis);
	zl3vni->l2vnis = NULL;

	/* Free the rmac table */
	hash_clean_and_free(&zl3vni->rmac_table, NULL);

	/* Free the nh table */
	zebra_neigh_db_fini(zl3vni->nh_table);

	darr_free(zl3vni->misplaced_warned);

	/* Free the VNI hash entry and allocated memory. */
	tmp_zl3vni = hash_release(zrouter.l3vni_table, zl3vni);
	if (tmp_zl3vni)
		zevpn_binding_end(&tmp_zl3vni->binding);
	XFREE(MTYPE_ZL3VNI, tmp_zl3vni);

	return 0;
}

/*
 * The device of the L3VNI's VNI (zebra_vxlan_vni_device()), with its
 * address as the L3VNI's: NULL if none or several devices carry it, or
 * the one has its link in another namespace than the EVPN instance.
 */
struct interface *zl3vni_map_to_vxlan_if(struct zebra_l3vni *zl3vni)
{
	struct interface *ifp;
	struct zebra_if *zif;

	if (zebra_vrf_get_evpn() == NULL)
		return NULL;

	ifp = zebra_vxlan_vni_device(zl3vni->vni, NULL);
	zif = ifp ? ifp->info : NULL;
	if (!zif)
		return NULL;

	zl3vni->local_vtep_ip = zif->l2info.vxl.vtep_ip;
	return ifp;
}

struct interface *zl3vni_map_to_svi_if(struct zebra_l3vni *zl3vni)
{
	struct zebra_if *zif = NULL;	   /* zebra_if for vxlan_if */
	struct zebra_vxlan_vni *vni = NULL; /* vni info in vxlan_if */

	if (!zl3vni)
		return NULL;

	if (!zl3vni->binding->vxlan_if)
		return NULL;

	zif = zl3vni->binding->vxlan_if->info;
	if (!zif)
		return NULL;

	vni = zebra_vxlan_if_vni_find(zif, zl3vni->vni);
	if (!vni)
		return NULL;

	return zvni_map_to_svi(vni->access_vlan, zif->brslave_info.br_if);
}

struct interface *zl3vni_map_to_mac_vlan_if(struct zebra_l3vni *zl3vni)
{
	struct zebra_if *zif = NULL;	   /* zebra_if for vxlan_if */

	if (!zl3vni)
		return NULL;

	if (!zl3vni->binding->vxlan_if)
		return NULL;

	zif = zl3vni->binding->vxlan_if->info;
	if (!zif)
		return NULL;

	return zebra_evpn_map_to_macvlan(zif->brslave_info.br_if, zl3vni->binding->svi_if);
}

struct interface *zl3vni_anycast_if(const struct zebra_l3vni *zl3vni)
{
	struct interface *ifp = zl3vni->binding->mac_vlan_if;
	const struct zebra_if *zif = ifp ? ifp->info : NULL;
	const struct interface *svi = zl3vni->binding->svi_if;

	if (!zif || !svi || zif->link != svi || ifp->vrf != svi->vrf || !if_is_operative(ifp))
		return NULL;
	return ifp;
}

void zl3vni_device_map(struct zebra_l3vni *zl3vni)
{
	/* the MAC-VLAN is one on the SVI, which comes first */
	zevpn_set_svi(zl3vni->binding, zl3vni_map_to_svi_if(zl3vni));
	zevpn_set_macvlan(zl3vni->binding, zl3vni_map_to_mac_vlan_if(zl3vni));
	zl3vni_svi_vrf_check(zl3vni);
}

static struct interface *svi_bridge(struct interface *svi);

/* Whether the L3VNI's SVI is the one its bound device reaches now. */
static bool zl3vni_svi_bound(const struct zebra_l3vni *zl3vni)
{
	struct interface *svi = zl3vni->binding->svi_if;
	const struct zebra_if *zif = svi->info;
	vlanid_t vid = 0;

	if (!zif)
		return false;
	if (IS_ZEBRA_IF_VLAN(svi))
		vid = zif->l2info.vl.vid;
	return zebra_vxlan_bound_via(zl3vni->binding->vxlan_if, zl3vni->vni, svi_bridge(svi), vid);
}

/* explain: tell ZL3VNI_AMBIGUOUS from ZL3VNI_NO_VXLAN_DEVICE */
static enum zl3vni_down_reason zl3vni_down_reason_why(const struct zebra_l3vni *zl3vni,
						      bool explain)
{
	const struct zebra_if *zif;
	struct zebra_vni_carriers c;

	if (!is_evpn_enabled())
		return ZL3VNI_EVPN_DISABLED;
	if (zl3vni->vrf_id == VRF_UNKNOWN)
		return ZL3VNI_NO_VRF;
	if (!zl3vni->binding->vxlan_if) {
		if (!explain)
			return ZL3VNI_NO_VXLAN_DEVICE;
		zebra_vxlan_vni_carriers(zl3vni->vni, NULL, &c);
		return c.count > 1 ? ZL3VNI_AMBIGUOUS : ZL3VNI_NO_VXLAN_DEVICE;
	}
	if (!if_is_operative(zl3vni->binding->vxlan_if))
		return ZL3VNI_VXLAN_DEVICE_DOWN;
	zif = zl3vni->binding->vxlan_if->info;
	if (!zif || zif->brslave_info.bridge_ifindex == IFINDEX_INTERNAL ||
	    !zif->brslave_info.br_if)
		return ZL3VNI_NO_BRIDGE;
	if (!zl3vni->binding->svi_if || !zl3vni_svi_bound(zl3vni))
		return ZL3VNI_NO_SVI;
	if (!if_is_operative(zl3vni->binding->svi_if))
		return ZL3VNI_SVI_DOWN;
	if (zl3vni->binding->svi_if->vrf->vrf_id != zl3vni->vrf_id)
		return ZL3VNI_VRF_MISMATCH;
	return ZL3VNI_UP;
}

enum zl3vni_down_reason zl3vni_down_reason(const struct zebra_l3vni *zl3vni)
{
	return zl3vni_down_reason_why(zl3vni, true);
}

bool zl3vni_oper_up(const struct zebra_l3vni *zl3vni)
{
	return zl3vni_down_reason_why(zl3vni, false) == ZL3VNI_UP;
}

static const char *const zl3vni_down_reason_names[] = {
	[ZL3VNI_UP] = NULL,
	[ZL3VNI_EVPN_DISABLED] = "evpn-disabled",
	[ZL3VNI_NO_VRF] = "no-vrf",
	[ZL3VNI_NO_VXLAN_DEVICE] = "no-vxlan-device",
	[ZL3VNI_AMBIGUOUS] = "ambiguous",
	[ZL3VNI_VXLAN_DEVICE_DOWN] = "vxlan-device-down",
	[ZL3VNI_NO_BRIDGE] = "no-bridge",
	[ZL3VNI_NO_SVI] = "no-svi",
	[ZL3VNI_SVI_DOWN] = "svi-down",
	[ZL3VNI_VRF_MISMATCH] = "vrf-mismatch",
};

const char *zl3vni_down_reason2str(enum zl3vni_down_reason reason)
{
	return zl3vni_down_reason_names[reason];
}

static void vni_carrier_name_json(struct interface *ifp, struct zebra_vxlan_vni *vnip, void *arg)
{
	json_object_array_add(arg, json_object_new_string(ifp->name));
}

static void vni_carrier_name_vty(struct interface *ifp, struct zebra_vxlan_vni *vnip, void *arg)
{
	vty_out(arg, " %s", ifp->name);
}

void zebra_vxlan_vni_ambiguity_show(vni_t vni, struct vty *vty, json_object *json)
{
	struct zebra_vni_carriers c;
	json_object *json_ifs;

	zebra_vxlan_vni_carriers(vni, NULL, &c);
	if (c.count < 2)
		return;
	/* every device, however many */
	if (json) {
		json_ifs = json_object_new_array();
		zebra_vxlan_vni_carriers_walk(vni, NULL, vni_carrier_name_json, json_ifs);
		json_object_object_add(json, "ambiguousVxlanIntfs", json_ifs);
		return;
	}
	vty_out(vty, "  Ambiguous Vxlan-Intfs:");
	zebra_vxlan_vni_carriers_walk(vni, NULL, vni_carrier_name_vty, vty);
	vty_out(vty, "\n");
}

void zl3vni_svi_vrf_check(struct zebra_l3vni *zl3vni)
{
	struct interface *svi = zl3vni->binding->svi_if;
	const vrf_id_t *warned;

	/* an SVI that goes down and up again keeps its placement */
	if (!svi || zl3vni->vrf_id == VRF_UNKNOWN)
		return;
	if (svi->vrf->vrf_id == zl3vni->vrf_id) {
		zl3vni->misplaced_svi = IFINDEX_INTERNAL;
		darr_reset(zl3vni->misplaced_warned);
		return;
	}
	if (zl3vni->misplaced_svi != svi->ifindex) {
		zl3vni->misplaced_svi = svi->ifindex;
		darr_reset(zl3vni->misplaced_warned);
	}
	darr_foreach_p (zl3vni->misplaced_warned, warned)
		if (*warned == svi->vrf->vrf_id)
			return;
	*darr_append(zl3vni->misplaced_warned) = svi->vrf->vrf_id;
	zlog_warn("L3VNI %u of VRF %s is down: its SVI %s is in VRF %s (vrf-mismatch)",
		  zl3vni->vni, zl3vni_vrf_name(zl3vni), svi->name, svi->vrf->name);
}


struct zebra_l3vni *zl3vni_from_vrf(vrf_id_t vrf_id)
{
	struct zebra_vrf *zvrf = NULL;

	zvrf = zebra_vrf_lookup_by_id(vrf_id);
	if (!zvrf)
		return NULL;

	return zl3vni_lookup(zvrf->l3vni);
}

/* loop through all vxlan-interface */
static int zl3vni_from_svi_ns(struct interface *tmp_if, void *_in_param)
{
	int found = 0;
	vni_t vni_id = 0;
	struct zebra_from_svi_param *in_param = _in_param;
	struct zebra_if *zif = NULL;

	assert(in_param);

	zif = tmp_if->info;
	if (!zif || zif->zif_type != ZEBRA_IF_VXLAN)
		goto done;
	if (!if_is_operative(tmp_if))
		goto done;

	if (zif->brslave_info.br_if != in_param->br_if)
		goto done;

	vni_id = zebra_vxlan_if_access_vlan_vni_find(zif, in_param->br_if);
	if (vni_id) {
		in_param->zl3vni = zl3vni_lookup(vni_id);
		/*
		 * the L3VNI of its bound device only: a device whose VNI has
		 * none bound to it reaches nothing, another port may
		 */
		if (in_param->zl3vni && in_param->zl3vni->binding->vxlan_if != tmp_if)
			in_param->zl3vni = NULL;
		found = in_param->zl3vni != NULL;
	}

done:
	if (!found)
		return ZNS_WALK_CONTINUE;

	return ZNS_WALK_STOP;
}

/*
 * Map SVI and associated bridge to a VNI. This is invoked upon getting
 * neighbor notifications, to see if they are of interest.
 */
static struct zebra_l3vni *zl3vni_from_svi(struct interface *ifp,
					   struct interface *br_if)
{
	struct zebra_if *zif = NULL;
	vni_t vni_id = 0;
	struct zebra_if *br_zif = NULL;
	struct zebra_from_svi_param in_param = {};
	struct zebra_l2info_vlan *vl;

	if (!br_if)
		return NULL;

	/* Make sure the linked interface is a bridge. */
	if (!IS_ZEBRA_IF_BRIDGE(br_if))
		return NULL;

	in_param.br_if = br_if;

	/* Determine if bridge is VLAN-aware or not */
	br_zif = br_if->info;
	assert(br_zif);

	in_param.bridge_vlan_aware = IS_ZEBRA_IF_BRIDGE_VLAN_AWARE(br_zif);
	if (in_param.bridge_vlan_aware) {
		if (!IS_ZEBRA_IF_VLAN(ifp))
			return NULL;

		zif = ifp->info;
		assert(zif);
		vl = &zif->l2info.vl;
		in_param.vid = vl->vid;

		vni_id = zebra_l2_bridge_if_vni_find(br_zif, in_param.vid);
		if (vni_id) {
			struct zebra_l3vni *zl3vni = zl3vni_lookup(vni_id);

			if (zl3vni && zebra_vxlan_bound_via(zl3vni->binding->vxlan_if, vni_id,
							    br_if, in_param.vid))
				return zl3vni;
			return NULL;
		}

		/* Don't need to search in this case. The walk below resolves
		 * the VNI with zebra_vxlan_if_access_vlan_vni_find(), which
		 * takes no VLAN id and is only valid for vlan-unaware bridges.
		 */
		return NULL;
	}

	/* a bridge that is not VLAN-aware is its own SVI (zvni_map_to_svi()) */
	if (ifp != br_if)
		return NULL;

	/* See if this interface (or interface plus VLAN Id) maps to a VxLAN */
	/* TODO: Optimize with a hash. */

	zebra_ns_ifp_walk_all(zl3vni_from_svi_ns, &in_param);

	return in_param.zl3vni;
}

vni_t vni_id_from_svi(struct interface *ifp, struct interface *br_if)
{
	vni_t vni = 0;
	struct zebra_evpn *zevpn = NULL;
	struct zebra_l3vni *zl3vni = NULL;

	/* Check if an L3VNI belongs to this SVI interface.
	 * If not, check if an L2VNI belongs to this SVI interface.
	 */
	zl3vni = zl3vni_from_svi(ifp, br_if);
	if (zl3vni)
		vni = zl3vni->vni;
	else {
		zevpn = zebra_evpn_from_svi(ifp, br_if);
		if (zevpn)
			vni = zevpn->vni;
	}

	return vni;
}

static inline void zl3vni_get_vrr_rmac(struct zebra_l3vni *zl3vni,
				       struct ethaddr *rmac)
{
	if (!zl3vni)
		return;

	if (!is_l3vni_oper_up(zl3vni))
		return;

	if (zl3vni_anycast_if(zl3vni))
		memcpy(rmac->octet, zl3vni->binding->mac_vlan_if->hw_addr, ETH_ALEN);
}

/*
 * Inform BGP about l3-vni.
 */
static int zl3vni_send_add_to_client(struct zebra_l3vni *zl3vni)
{
	struct stream *s = NULL;
	struct zserv *client = NULL;
	struct ethaddr svi_rmac, vrr_rmac = {.octet = {0} };
	struct zebra_vrf *zvrf;
	bool is_anycast_mac = true;
	struct ipaddr local_vtep_ip;

	client = zserv_find_client(ZEBRA_ROUTE_BGP, 0);
	/* BGP may not be running. */
	if (!client)
		return 0;

	/* only the mode's owner of an L3VNI is announced */
	if (!zebra_evpn_l3vni_admitted(zl3vni->vni)) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("L3VNI %u is not admitted, not sent", zl3vni->vni);
		return 0;
	}

	zvrf = zebra_vrf_lookup_by_id(zl3vni->vrf_id);
	assert(zvrf);

	/* get the svi and vrr rmac values */
	memset(&svi_rmac, 0, sizeof(svi_rmac));
	zl3vni_get_svi_rmac(zl3vni, &svi_rmac);
	zl3vni_get_vrr_rmac(zl3vni, &vrr_rmac);

	/* In absence of vrr mac use svi mac as anycast MAC value */
	if (is_zero_mac(&vrr_rmac)) {
		memcpy(&vrr_rmac, &svi_rmac, ETH_ALEN);
		is_anycast_mac = false;
	}

	s = stream_new(ZEBRA_SMALL_PACKET_SIZE);

	/* The message is used for both vni add and/or update like
	 * vrr mac is added for l3vni SVI.
	 */
	zclient_create_header(s, ZEBRA_L3VNI_ADD, zl3vni_vrf_id(zl3vni));
	stream_putl(s, zl3vni->vni);
	stream_put(s, &svi_rmac, sizeof(struct ethaddr));

	/* Without an explicit local address on the VXLAN interface, the kernel
	 * selects the source address and defaults to IPv4 (AF_INET). Send an
	 * unspecified IPv4 address to BGP in that case.
	 *
	 * IPv6 VTEPs with an implicit local address ("local ::") are not
	 * supported: the kernel does not report this address over netlink, so
	 * the VTEP is wrongly considered as IPv4.
	 */
	local_vtep_ip = zl3vni->local_vtep_ip;
	if (IS_IPADDR_NONE(&local_vtep_ip)) {
		SET_IPADDR_V4(&local_vtep_ip);
		local_vtep_ip.ipaddr_v4.s_addr = INADDR_ANY;
	}
	stream_put_ipaddr(s, &local_vtep_ip);
	stream_put(s, &zl3vni->filter, sizeof(int));
	stream_putl(s, zl3vni->binding->svi_if->ifindex);
	stream_put(s, &vrr_rmac, sizeof(struct ethaddr));
	stream_putl(s, is_anycast_mac);

	/* Write packet size. */
	stream_putw_at(s, 0, stream_get_endp(s));

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("Send L3VNI ADD %u VRF %s RMAC %pEA VRR %pEA local-ip %pIA filter %s to %s",
			   zl3vni->vni, vrf_id_to_name(zl3vni_vrf_id(zl3vni)), &svi_rmac,
			   &vrr_rmac, &local_vtep_ip,
			   CHECK_FLAG(zl3vni->filter, PREFIX_ROUTES_ONLY) ? "prefix-routes-only"
									  : "none",
			   zebra_route_string(client->proto));

	client->l3vniadd_cnt++;
	return zserv_send_message(client, s);
}

/*
 * Inform BGP about local l3-VNI deletion.
 */
static int zl3vni_send_del_to_client(struct zebra_l3vni *zl3vni)
{
	struct stream *s = NULL;
	struct zserv *client = NULL;

	client = zserv_find_client(ZEBRA_ROUTE_BGP, 0);
	/* BGP may not be running. */
	if (!client)
		return 0;

	s = stream_new(ZEBRA_SMALL_PACKET_SIZE);

	zclient_create_header(s, ZEBRA_L3VNI_DEL, zl3vni_vrf_id(zl3vni));
	stream_putl(s, zl3vni->vni);

	/* Write packet size. */
	stream_putw_at(s, 0, stream_get_endp(s));

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("Send L3VNI DEL %u VRF %s to %s", zl3vni->vni,
			   vrf_id_to_name(zl3vni_vrf_id(zl3vni)),
			   zebra_route_string(client->proto));

	client->l3vnidel_cnt++;
	return zserv_send_message(client, s);
}

void zebra_vxlan_process_l3vni_oper_up(struct zebra_l3vni *zl3vni)
{
	if (!zl3vni)
		return;

	/* send l3vni add to BGP */
	frrtrace(3, frr_zebra, send_l3vni_oper_to_client, zl3vni->vrf_id, zl3vni->vni, 0);
	zl3vni_send_add_to_client(zl3vni);
	if (IS_ZL3VNI_SVD_BACKED(zl3vni))
		zebra_nhg_svd_changed(zl3vni->binding->vxlan_if);
}

void zebra_vxlan_process_l3vni_oper_down(struct zebra_l3vni *zl3vni)
{
	if (!zl3vni)
		return;

	/* send l3-vni del to BGP*/
	frrtrace(3, frr_zebra, send_l3vni_oper_to_client, zl3vni->vrf_id, zl3vni->vni, 1);
	zl3vni_send_del_to_client(zl3vni);
	if (IS_ZL3VNI_SVD_BACKED(zl3vni))
		zebra_nhg_svd_changed(zl3vni->binding->vxlan_if);
}

static void zevpn_add_to_l3vni_list(struct hash_bucket *bucket, void *ctxt)
{
	struct zebra_evpn *zevpn = (struct zebra_evpn *)bucket->data;
	struct zebra_l3vni *zl3vni = (struct zebra_l3vni *)ctxt;

	/* a member as zebra_evpn_l3vni_member() says */
	if (zevpn->vrf_id == zl3vni_vrf_id(zl3vni) && zebra_evpn_l3vni_member(zevpn))
		listnode_add_sort_nodup(zl3vni->l2vnis, zevpn);
}

/*
 * Handle transition of vni from l2 to l3 and vice versa.
 * This function handles only the L2VNI add/delete part of
 * the above transition.
 * L3VNI add/delete is handled by the calling functions.
 * On the way to L2 the one device of the VNI binds the L2VNI
 * (zebra_vxlan_vni_device()), none while several carry it or the one
 * is linked in another namespace.
 */
static int zebra_vxlan_handle_vni_transition(struct zebra_vrf *zvrf, vni_t vni, int add)
{
	struct zebra_evpn *zevpn = NULL;
	struct interface *br_if = NULL;

	/* There is a possibility that VNI notification was already received
	 * from kernel and we programmed it as L2-VNI
	 * In such a case we need to delete this L2-VNI first, so
	 * that it can be reprogrammed as L3-VNI in the system. It is also
	 * possible that the vrf-vni mapping is removed from FRR while the vxlan
	 * interface is still present in kernel. In this case to keep it
	 * symmetric, we will delete the l3-vni and reprogram it as l2-vni
	 */
	if (add) {
		/* Locate hash entry */
		zevpn = zebra_evpn_lookup(vni);
		if (!zevpn)
			return 0;

		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("Del L2-VNI %u - transition to L3-VNI", vni);

		frrtrace(2, frr_zebra, zebra_vxlan_handle_vni_transition, vni, 1);

		/* Delete EVPN from BGP. */
		zebra_evpn_send_del_to_client(zevpn);

		zebra_evpn_neigh_del_all(zevpn, 1, 0, DEL_ALL_NEIGH, NULL);
		zebra_evpn_mac_del_all(zevpn, 1, 0, DEL_ALL_MAC, NULL);

		/* Free up all remote VTEPs, if any. */
		zebra_evpn_vtep_del_all(zevpn, 1, NULL);

		/* Delete the hash entry, off its SVI first. */
		if (zebra_evpn_vxlan_del(zevpn)) {
			flog_err(EC_ZEBRA_VNI_DEL_FAILED,
				 "Failed to del EVPN hash %p, VNI %u", zevpn,
				 zevpn->vni);
			return -1;
		}
	} else {
		struct zebra_vxlan_vni *vnip;
		struct zebra_l2info_vxlan *vxl;
		struct zebra_if *zif;
		struct zebra_vni_carriers carriers;
		struct interface *ifp;

		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("Adding L2-VNI %u - transition from L3-VNI",
				   vni);

		frrtrace(2, frr_zebra, zebra_vxlan_handle_vni_transition, vni, 2);

		zebra_vxlan_vni_carriers(vni, NULL, &carriers);
		if (carriers.count > 1) {
			if (IS_ZEBRA_DEBUG_VXLAN)
				zlog_debug("Adding L2-VNI %u - carried by %s and %s, ambiguous, not bound",
					   vni, carriers.ifp[0]->name, carriers.ifp[1]->name);
			return 0;
		}
		ifp = carriers.ifp[0];
		if (ifp == NULL) {
			if (IS_ZEBRA_DEBUG_VXLAN)
				flog_err(EC_ZEBRA_UNKNOWN_INTERFACE,
					 "Adding L2-VNI - Failed to find VxLAN interface for VNI %u",
					 vni);
			return -1;
		}

		/* Create VNI hash entry for L2VNI */
		zevpn = zebra_evpn_lookup(vni);
		if (zevpn)
			return 0;
		/*
		 * While EVPN is on, an L2VNI only if admitted. A bridge
		 * domain that declares it later admits it in the services
		 * reconcile (zebra_evpn_services_declare()). While EVPN is
		 * off zebra makes the local object as classic mode does;
		 * EVPN going on in model mode retires it unless admitted
		 * (zebra_evpn_model_change()), classic admits every VNI.
		 */
		/*
		 * The L3VNI's VLAN reference goes first, on both paths: the
		 * L2VNI's binding below (zevpn_vxlan_if_set()) then makes or
		 * restores the access bridge domain with the VNI; a reference
		 * dropped after it would clear it.
		 */
		zebra_vxlan_if_vni_deref(ifp->info, vni);
		/* a sole device linked in another namespace binds nothing */
		if (zebra_vxlan_vni_device(vni, NULL) != ifp) {
			if (IS_ZEBRA_DEBUG_VXLAN)
				zlog_debug("Adding L2-VNI %u - %s may not bind it, not bound", vni,
					   ifp->name);
			return 0;
		}
		if (zebra_evpn_on() && !zebra_evpn_vni_admitted(vni))
			return 0;

		zif = ifp->info;
		vnip = carriers.vnip[0];
		vxl = &zif->l2info.vxl;

		zevpn = zebra_evpn_add(vni);

		/*
		 * Restore per-VLAN state for the newly created L2-VNI.
		 * This mirrors the behaviour of zebra_vxlan_if_add_vni() so
		 * that an L3VNI -> L2VNI transition preserves:
		 *  - VLAN id used for the VNI (zevpn->binding->vid)
		 *  - associated SVI (zevpn->binding->svi_if)
		 *  - bridge membership (zevpn->binding->bridge_if)
		 *  - tenant VRF and L3VNI<-L2VNI list membership.
		 */
		br_if = zif->brslave_info.br_if;
		zevpn_bridge_if_set(zevpn, br_if, true /* set */);

		zevpn_set_vid(zevpn->binding, vnip->access_vlan);

		zebra_evpn_svi_bind(zevpn, zvni_map_to_svi(vnip->access_vlan, br_if));

		/* the device's address and group, with the group's (S,G) reference */
		zebra_evpn_device_addr_set(zevpn, &vxl->vtep_ip, vnip->mcast_grp);
		/* bound as every L2VNI is (its access bridge domain) */
		zevpn_vxlan_if_set(zevpn, ifp, true /* set */);

		/*
		 * Inform BGP if the VNI is up and mapped to a bridge, and EVPN
		 * is on for it: while it is off the L2VNI is local only.
		 */
		if (zebra_evpn_on() && if_is_operative(ifp) && zif->brslave_info.br_if) {
			zebra_evpn_send_add_to_client(zevpn);
			zebra_evpn_read_mac_neigh(zevpn, ifp);
		}

		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("L2-VNI:%d transition from L3-VNI, unlink from %s vni_info table",
				   vni, ifp->name);
	}

	return 0;
}

struct l3vni_walk_ctx {
	struct zebra_l3vni *zl3vni;
	bool gr_stale_cleanup;
	uint64_t gr_cleanup_time;
};

/* delete and uninstall rmac hash entry */
static void zl3vni_del_rmac_hash_entry(struct hash_bucket *bucket, void *ctx)
{
	struct zebra_mac *zrmac = NULL;
	struct zebra_l3vni *zl3vni = NULL;
	struct l3vni_walk_ctx *wctx = ctx;

	zrmac = (struct zebra_mac *)bucket->data;
	zl3vni = wctx->zl3vni;

	/*
	 * If we are doing stale cleanup but this RMAC is not
	 * marked stale, then do not delete it
	 */
	if (wctx->gr_stale_cleanup && (zrmac->gr_refresh_time >= wctx->gr_cleanup_time))
		return;

	zl3vni_rmac_uninstall(zl3vni, zrmac);

	zl3vni_rmac_del(zl3vni, zrmac);
}

/* delete and uninstall nh hash entry */
static void zl3vni_del_nh_hash_entry(struct l3vni_walk_ctx *wctx, struct zebra_neigh *n)
{
	struct zebra_l3vni *zl3vni = NULL;

	zl3vni = (struct zebra_l3vni *)wctx->zl3vni;

	/*
	 * If we are doing stale cleanup but this neigh is not
	 * marked stale, then do not delete it
	 */
	if (wctx->gr_stale_cleanup && (n->gr_refresh_time >= wctx->gr_cleanup_time))
		return;

	zl3vni_nh_uninstall(zl3vni, n);
	/* with the references to the SVD neighbor it holds */
	zl3vni_nh_del(zl3vni, n);
}

void zl3vni_remote_flush(struct zebra_l3vni *zl3vni)
{
	struct l3vni_walk_ctx wctx = { .zl3vni = zl3vni };
	struct zebra_neigh *n;

	hash_iterate(zl3vni->rmac_table, zl3vni_del_rmac_hash_entry, &wctx);
	frr_each_safe (zebra_neigh_db, zl3vni->nh_table, n)
		zl3vni_del_nh_hash_entry(&wctx, n);
}

/*
 * 1 when the router-MAC was queued for install, 0 when zebra has no
 * such MAC, -1 when the install could not be queued.
 */
static int zebra_vxlan_readd_remote_rmac(struct zebra_l3vni *zl3vni, struct ethaddr *rmac)
{
	struct zebra_mac *zrmac = NULL;

	zrmac = zl3vni_rmac_lookup(zl3vni, rmac);
	if (!zrmac)
		return 0;

	if (zl3vni_rmac_install(zl3vni, zrmac) != 0)
		return -1;

	return 1;
}

/* Reinstall this MAC only when the VNI is an L3VNI on this vxlan port. */
static void rmac_reinstall_on_vni(struct interface *ifp, struct zebra_if *zif, struct ethaddr *mac,
				  vlanid_t vid, vni_t vni)
{
	struct zebra_l3vni *zl3vni;
	struct zebra_vxlan_vni *vnip;
	int rc;

	zl3vni = zl3vni_lookup(vni);
	if (!zl3vni || zl3vni->binding->vxlan_if != ifp)
		return;

	/*
	 * Install reads this entry for the access VLAN. Skip when the
	 * kernel no longer has it, or this delete is for another VLAN.
	 */
	vnip = zebra_vxlan_if_vni_find(zif, vni);
	if (!vnip)
		return;

	if (vid && vnip->access_vlan != vid)
		return;

	rc = zebra_vxlan_readd_remote_rmac(zl3vni, mac);

	/*
	 * One line per router-MAC. Build it only while vxlan debug is on.
	 * rc is 1 when queued, 0 when absent, -1 when install failed.
	 */
	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("%s: if %s mac %pEA vrf %s vni %u vlan %u reason bridge-fdb-del rc %d",
			   __func__, ifp->name, mac, vrf_id_to_name(zl3vni->vrf_id), zl3vni->vni,
			   vid, rc);
}

/*
 * Bridge-row delete. Reinstall the router-MAC if zebra still has it.
 * One dplane install restores the bridge entry the flush removed.
 */
void zebra_vxlan_check_readd_rmac(struct interface *ifp, struct ethaddr *mac, vlanid_t vid,
				  vni_t vni)
{
	struct zebra_if *zif;
	struct interface *br_if;
	struct zebra_if *br_zif;
	struct zebra_l2_bridge_if *br;
	struct zebra_l3vni *zl3vni;
	vni_t l3vni;

	if (!ifp || !ifp->info || !mac)
		return;

	zif = ifp->info;

	/* One-VNI device, or the message already carried a VNI. */
	if (vni) {
		rmac_reinstall_on_vni(ifp, zif, mac, vid, vni);
		return;
	}

	/*
	 * Shared vxlan device. The delete names a VLAN. The bridge VLAN
	 * hash holds the VNI for that VLAN, so this is one lookup.
	 */
	if (!vid || IS_ZEBRA_VXLAN_IF_VNI(zif))
		return;

	br_if = zif->brslave_info.br_if;
	if (!br_if || !br_if->info || !IS_ZEBRA_IF_BRIDGE(br_if))
		return;

	br_zif = br_if->info;
	br = BRIDGE_FROM_ZEBRA_IF(br_zif);
	if (!br->vlan_table)
		return;

	l3vni = zebra_l2_bridge_if_vni_find(br_zif, vid);
	if (!l3vni)
		return;

	/*
	 * The bridge VLAN can name an L2 VNI. Only an L3VNI on this
	 * vxlan port has a router-MAC to reinstall.
	 */
	zl3vni = zl3vni_lookup(l3vni);
	if (!zl3vni || zl3vni->binding->vxlan_if != ifp)
		return;

	rmac_reinstall_on_vni(ifp, zif, mac, vid, l3vni);
}

/* Public functions */

/* handle evpn route in vrf table */
void zebra_vxlan_evpn_vrf_route_add(vrf_id_t vrf_id, const struct ethaddr *rmac,
				    const struct ipaddr *vtep_ip,
				    const struct prefix *host_prefix)
{
	struct zebra_l3vni *zl3vni = NULL;
	struct zebra_neigh *nh;

	zl3vni = zl3vni_from_vrf(vrf_id);
	if (!zl3vni || !is_l3vni_oper_up(zl3vni))
		return;

	/*
	 * add the next hop neighbor -
	 * neigh to be installed is the ipv6 nexthop neigh
	 */
	zl3vni_remote_nh_add(zl3vni, vtep_ip, rmac, host_prefix);

	/* Add SVD next hop neighbor, the reference held by the next hop */
	if (svd_remote_nh_add(zl3vni, vtep_ip, rmac, host_prefix) > 0) {
		nh = zl3vni_nh_lookup(zl3vni, vtep_ip);
		if (nh)
			nh->svd_refs++;
	}

	/*
	 * add the rmac - remote rmac to be installed is against the
	 * nexthop address
	 */
	zl3vni_remote_rmac_add(zl3vni, rmac, vtep_ip);
}

/* handle evpn vrf route delete */
void zebra_vxlan_evpn_vrf_route_del(vrf_id_t vrf_id,
				    struct ipaddr *vtep_ip,
				    struct prefix *host_prefix)
{
	struct zebra_l3vni *zl3vni = NULL;
	struct zebra_neigh *nh = NULL;
	struct zebra_mac *zrmac = NULL;

	zl3vni = zl3vni_from_vrf(vrf_id);
	if (!zl3vni)
		return;

	/* find the next hop entry and rmac entry */
	nh = zl3vni_nh_lookup(zl3vni, vtep_ip);
	if (!nh)
		return;
	zrmac = zl3vni_rmac_lookup(zl3vni, &nh->emac);

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("l3vni %u del nexthop: rmac %pEA%s vtep-ip %pIA", zl3vni->vni,
			   &nh->emac, (zrmac ? "" : " (not-found)"), vtep_ip);
	/* Delete SVD next hop entry: the route's reference, if it took one */
	zl3vni_nh_svd_release(zl3vni, nh, 1);

	/* delete the next hop entry */
	zl3vni_remote_nh_del(zl3vni, nh, host_prefix);

	/* delete the rmac entry */
	if (zrmac)
		zl3vni_remote_rmac_del(zl3vni, zrmac, vtep_ip);
}

void zebra_vxlan_print_specific_rmac_l3vni(struct vty *vty, vni_t l3vni,
					   struct ethaddr *rmac, bool use_json)
{
	struct zebra_l3vni *zl3vni = NULL;
	struct zebra_mac *zrmac = NULL;
	json_object *json = NULL;

	if (use_json)
		json = json_object_new_object();

	if (!zebra_evpn_on()) {
		if (use_json)
			vty_json_empty(vty, json);
		return;
	}

	zl3vni = zl3vni_lookup(l3vni);
	if (!zl3vni) {
		if (use_json)
			vty_json_empty(vty, json);
		else
			vty_out(vty, "%% L3-VNI %u doesn't exist\n", l3vni);
		return;
	}

	zrmac = zl3vni_rmac_lookup(zl3vni, rmac);
	if (!zrmac) {
		if (use_json)
			vty_json(vty, json);
		else
			vty_out(vty,
				"%% Requested RMAC doesn't exist in L3-VNI %u\n",
				l3vni);
		return;
	}

	zl3vni_print_rmac(zrmac, vty, json);

	if (use_json)
		vty_json(vty, json);
}

void zebra_vxlan_print_rmacs_l3vni(struct vty *vty, vni_t l3vni, bool use_json)
{
	struct zebra_l3vni *zl3vni;
	uint32_t num_rmacs;
	struct rmac_walk_ctx wctx;
	json_object *json = NULL;

	if (use_json)
		json = json_object_new_object();

	if (!zebra_evpn_on()) {
		if (use_json)
			vty_json_empty(vty, json);
		return;
	}

	zl3vni = zl3vni_lookup(l3vni);
	if (!zl3vni) {
		if (use_json)
			vty_json_empty(vty, json);
		else
			vty_out(vty, "%% L3-VNI %u does not exist\n", l3vni);
		return;
	}
	num_rmacs = hashcount(zl3vni->rmac_table);
	if (!num_rmacs) {
		if (use_json)
			vty_json_empty(vty, json);
		return;
	}

	memset(&wctx, 0, sizeof(wctx));
	wctx.vty = vty;
	wctx.json = json;
	if (!use_json) {
		vty_out(vty, "Number of Remote RMACs known for this VNI: %u\n",
			num_rmacs);
		vty_out(vty, "%-17s %-39s\n", "MAC", "Remote VTEP");
	} else
		json_object_int_add(json, "numRmacs", num_rmacs);

	hash_iterate(zl3vni->rmac_table, zl3vni_print_rmac_hash, &wctx);

	if (use_json)
		vty_json(vty, json);
}

void zebra_vxlan_print_rmacs_all_l3vni(struct vty *vty, bool use_json)
{
	json_object *json = NULL;
	void *args[2];

	if (use_json)
		json = json_object_new_object();

	if (!zebra_evpn_on()) {
		if (use_json)
			vty_json_empty(vty, json);
		return;
	}

	args[0] = vty;
	args[1] = json;
	hash_iterate(zrouter.l3vni_table,
		     (void (*)(struct hash_bucket *,
			       void *))zl3vni_print_rmac_hash_all_vni,
		     args);

	if (use_json)
		vty_json(vty, json);
}

void zebra_vxlan_print_specific_nh_l3vni(struct vty *vty, vni_t l3vni,
					 struct ipaddr *ip, bool use_json)
{
	struct zebra_l3vni *zl3vni = NULL;
	struct zebra_neigh *n = NULL;
	json_object *json = NULL;

	if (use_json)
		json = json_object_new_object();

	if (!zebra_evpn_on()) {
		if (use_json)
			vty_json_empty(vty, json);
		return;
	}

	/* If vni=0 passed, assume svd lookup */
	if (!l3vni)
		n = svd_nh_lookup(ip);
	else {
		zl3vni = zl3vni_lookup(l3vni);
		if (!zl3vni) {
			if (use_json)
				vty_json(vty, json);
			else
				vty_out(vty, "%% L3-VNI %u does not exist\n",
					l3vni);
			return;
		}

		n = zl3vni_nh_lookup(zl3vni, ip);
	}

	if (!n) {
		if (use_json)
			vty_json_empty(vty, json);
		else
			vty_out(vty,
				"%% Requested next-hop not present for L3-VNI %u\n",
				l3vni);
		return;
	}

	zl3vni_print_nh(n, vty, json);

	if (use_json)
		vty_json(vty, json);
}

static void l3vni_print_nh_table(struct zebra_neigh_db_head *nh_table, struct vty *vty,
				 bool use_json)
{
	uint32_t num_nh;
	struct nh_walk_ctx wctx;
	struct zebra_neigh *n;
	json_object *json = NULL;

	if (use_json)
		json = json_object_new_object();

	num_nh = zebra_neigh_db_count(nh_table);
	if (!num_nh) {
		if (use_json)
			vty_json_empty(vty, json);
		return;
	}

	wctx.vty = vty;
	wctx.json = json;
	if (!use_json) {
		vty_out(vty, "Number of NH Neighbors known for this VNI: %u\n",
			num_nh);
		vty_out(vty, "%-39s %-17s\n", "IP", "RMAC");
	} else
		json_object_int_add(json, "numNextHops", num_nh);

	frr_each (zebra_neigh_db, nh_table, n)
		zl3vni_print_nh_hash(&wctx, n);

	if (use_json)
		vty_json(vty, json);
}

void zebra_vxlan_print_nh_l3vni(struct vty *vty, vni_t l3vni, bool use_json)
{
	struct zebra_l3vni *zl3vni = NULL;

	if (!zebra_evpn_on()) {
		if (use_json)
			vty_json_empty(vty, NULL);
		return;
	}

	zl3vni = zl3vni_lookup(l3vni);
	if (!zl3vni) {
		if (use_json)
			vty_json_empty(vty, NULL);
		else
			vty_out(vty, "%% L3-VNI %u does not exist\n", l3vni);
		return;
	}

	l3vni_print_nh_table(zl3vni->nh_table, vty, use_json);
}

void zebra_vxlan_print_nh_svd(struct vty *vty, bool use_json)
{
	if (!zebra_evpn_on()) {
		if (use_json)
			vty_json_empty(vty, NULL);
		return;
	}

	l3vni_print_nh_table(svd_nh_table, vty, use_json);
}

void zebra_vxlan_print_nh_all_l3vni(struct vty *vty, bool use_json)
{
	json_object *json = NULL;
	void *args[2];

	if (use_json)
		json = json_object_new_object();

	if (!zebra_evpn_on()) {
		if (use_json)
			vty_json_empty(vty, json);
		return;
	}

	args[0] = vty;
	args[1] = json;
	hash_iterate(zrouter.l3vni_table,
		     (void (*)(struct hash_bucket *,
			       void *))zl3vni_print_nh_hash_all_vni,
		     args);

	if (use_json)
		vty_json(vty, json);
}

/*
 * Display L3 VNI information (VTY command handler).
 */
void zebra_vxlan_print_l3vni(struct vty *vty, vni_t vni, bool use_json)
{
	void *args[2];
	json_object *json = NULL;
	struct zebra_l3vni *zl3vni = NULL;

	if (use_json)
		json = json_object_new_object();

	if (!zebra_evpn_on()) {
		if (use_json)
			vty_json_empty(vty, json);
		return;
	}

	zl3vni = zl3vni_lookup(vni);
	if (!zl3vni) {
		if (use_json)
			vty_json_empty(vty, json);
		else
			vty_out(vty, "%% VNI %u does not exist\n", vni);
		return;
	}

	args[0] = vty;
	args[1] = json;
	zl3vni_print(zl3vni, (void *)args);

	if (use_json)
		vty_json(vty, json);
}

void zebra_vxlan_print_vrf_vni(struct vty *vty, struct zebra_vrf *zvrf,
			       json_object *json_vrfs)
{
	char buf[ETHER_ADDR_STRLEN];
	struct zebra_l3vni *zl3vni = NULL;

	zl3vni = zl3vni_lookup(zvrf->l3vni);
	if (!zl3vni)
		return;

	if (!json_vrfs) {
		vty_out(vty, "%-37s %-10u %-20s %-20s %-5s %-18s %s\n", zvrf_name(zvrf),
			zl3vni->vni, zl3vni_vxlan_if_name(zl3vni), zl3vni_svi_if_name(zl3vni),
			zl3vni_state2str(zl3vni), zl3vni_rmac2str(zl3vni, buf, sizeof(buf)),
			is_l3vni_oper_up(zl3vni)
				? "-"
				: zl3vni_down_reason2str(zl3vni_down_reason(zl3vni)));
	} else {
		json_object *json_vrf = NULL;

		json_vrf = json_object_new_object();
		json_object_string_add(json_vrf, "vrf", zvrf_name(zvrf));
		json_object_int_add(json_vrf, "vni", zl3vni->vni);
		json_object_string_add(json_vrf, "vxlanIntf",
				       zl3vni_vxlan_if_name(zl3vni));
		json_object_string_add(json_vrf, "sviIntf",
				       zl3vni_svi_if_name(zl3vni));
		json_object_string_add(json_vrf, "state",
				       zl3vni_state2str(zl3vni));
		if (!is_l3vni_oper_up(zl3vni))
			json_object_string_add(json_vrf, "downReason",
					       zl3vni_down_reason2str(zl3vni_down_reason(zl3vni)));
		if (zl3vni_down_reason(zl3vni) == ZL3VNI_AMBIGUOUS)
			zebra_vxlan_vni_ambiguity_show(zl3vni->vni, NULL, json_vrf);
		json_object_string_add(
			json_vrf, "routerMac",
			zl3vni_rmac2str(zl3vni, buf, sizeof(buf)));
		json_object_array_add(json_vrfs, json_vrf);
	}
}

/*
 * Display Neighbors for a VNI (VTY command handler).
 */
void zebra_vxlan_print_neigh_vni(struct vty *vty, struct zebra_vrf *zvrf,
				 vni_t vni, bool use_json)
{
	struct zebra_evpn *zevpn;
	uint32_t num_neigh;
	struct neigh_walk_ctx wctx;
	struct zebra_neigh *n;
	json_object *json = NULL;

	if (use_json)
		json = json_object_new_object();

	if (!zebra_evpn_on()) {
		if (use_json)
			vty_json_empty(vty, json);
		return;
	}

	zevpn = zebra_evpn_lookup(vni);
	if (!zevpn) {
		if (use_json)
			vty_json_empty(vty, json);
		else
			vty_out(vty, "%% VNI %u does not exist\n", vni);
		return;
	}
	num_neigh = zebra_neigh_db_count(zevpn->neigh_table);
	if (!num_neigh) {
		if (use_json)
			vty_json_empty(vty, json);
		return;
	}

	/* Since we have IPv6 addresses to deal with which can vary widely in
	 * size, we try to be a bit more elegant in display by first computing
	 * the maximum width.
	 */
	memset(&wctx, 0, sizeof(wctx));
	wctx.zevpn = zevpn;
	wctx.vty = vty;
	wctx.json = json;

	int addr_width = 0;
	int r_vtep_width = 0;

	zebra_evpn_find_neigh_addr_width(zevpn->neigh_table, &addr_width, &r_vtep_width);

	if (!use_json) {
		vty_out(vty,
			"Number of ARPs (local and remote) known for this VNI: %u\n",
			num_neigh);
		zebra_evpn_print_neigh_hdr(vty, addr_width, r_vtep_width);
	} else
		json_object_int_add(json, "numArpNd", num_neigh);

	frr_each (zebra_neigh_db, zevpn->neigh_table, n)
		zebra_evpn_print_neigh_hash(&wctx, n, addr_width, r_vtep_width);
	if (use_json)
		vty_json(vty, json);
}

/*
 * Display neighbors across all VNIs (VTY command handler).
 */
void zebra_vxlan_print_neigh_all_vni(struct vty *vty, struct zebra_vrf *zvrf,
				     bool print_dup, bool use_json)
{
	json_object *json = NULL;
	void *args[3];

	if (use_json)
		json = json_object_new_object();

	if (!zebra_evpn_on()) {
		if (use_json)
			vty_json_empty(vty, json);
		return;
	}

	args[0] = vty;
	args[1] = json;
	args[2] = (void *)(ptrdiff_t)print_dup;

	hash_iterate(zvrf->evpn_table,
		     (void (*)(struct hash_bucket *,
			       void *))zevpn_print_neigh_hash_all_evpn,
		     args);
	if (use_json)
		vty_json(vty, json);
}

/*
 * Display neighbors across all VNIs in detail(VTY command handler).
 */
void zebra_vxlan_print_neigh_all_vni_detail(struct vty *vty,
					    struct zebra_vrf *zvrf,
					    bool print_dup, bool use_json)
{
	json_object *json = NULL;
	void *args[3];

	if (use_json)
		json = json_object_new_object();

	if (!zebra_evpn_on()) {
		if (use_json)
			vty_json_empty(vty, json);
		return;
	}

	args[0] = vty;
	args[1] = json;
	args[2] = (void *)(ptrdiff_t)print_dup;

	hash_iterate(zvrf->evpn_table,
		     (void (*)(struct hash_bucket *,
			       void *))zevpn_print_neigh_hash_all_evpn_detail,
		     args);
	if (use_json)
		vty_json(vty, json);
}

/*
 * Display specific neighbor for a VNI, if present (VTY command handler).
 */
void zebra_vxlan_print_specific_neigh_vni(struct vty *vty,
					  struct zebra_vrf *zvrf, vni_t vni,
					  struct ipaddr *ip, bool use_json)
{
	struct zebra_evpn *zevpn;
	struct zebra_neigh *n;
	json_object *json = NULL;

	if (use_json)
		json = json_object_new_object();

	if (!zebra_evpn_on()) {
		if (use_json)
			vty_json_empty(vty, json);
		return;
	}

	zevpn = zebra_evpn_lookup(vni);
	if (!zevpn) {
		if (use_json)
			vty_json_empty(vty, json);
		else
			vty_out(vty, "%% VNI %u does not exist\n", vni);
		return;
	}
	n = zebra_evpn_neigh_lookup(zevpn, ip);
	if (!n) {
		if (use_json)
			vty_json_empty(vty, json);
		else
			vty_out(vty, "%% Requested neighbor does not exist in VNI %u\n",
				vni);
		return;
	}

	zebra_evpn_print_neigh(n, vty, json);

	if (use_json)
		vty_json(vty, json);
}

/*
 * Display neighbors for a VNI from specific VTEP (VTY command handler).
 * By definition, these are remote neighbors.
 */
void zebra_vxlan_print_neigh_vni_vtep(struct vty *vty, struct zebra_vrf *zvrf, vni_t vni,
				      struct ipaddr *vtep_ip, bool use_json)
{
	struct zebra_evpn *zevpn;
	uint32_t num_neigh;
	struct neigh_walk_ctx wctx;
	struct zebra_neigh *n;
	json_object *json = NULL;

	if (use_json)
		json = json_object_new_object();

	if (!zebra_evpn_on()) {
		if (use_json)
			vty_json_empty(vty, json);
		return;
	}

	zevpn = zebra_evpn_lookup(vni);
	if (!zevpn) {
		if (use_json)
			vty_json_empty(vty, json);
		else
			vty_out(vty, "%% VNI %u does not exist\n", vni);
		return;
	}
	num_neigh = zebra_neigh_db_count(zevpn->neigh_table);
	if (!num_neigh) {
		if (use_json)
			vty_json_empty(vty, json);
		return;
	}

	memset(&wctx, 0, sizeof(wctx));
	wctx.zevpn = zevpn;
	wctx.vty = vty;
	wctx.flags = SHOW_REMOTE_NEIGH_FROM_VTEP;
	wctx.r_vtep_ip = *vtep_ip;
	wctx.json = json;

	int addr_width = 15;
	/* r_vtep_width starts at 39 to print IPv6 vtep from remote MH neighbors */
	int r_vtep_width = 39;

	zebra_evpn_find_neigh_addr_width(zevpn->neigh_table, &addr_width, &r_vtep_width);

	frr_each (zebra_neigh_db, zevpn->neigh_table, n)
		zebra_evpn_print_neigh_hash(&wctx, n, addr_width, r_vtep_width);

	if (use_json)
		vty_json(vty, json);
}

/*
 * Display Duplicate detected Neighbors for a VNI
 * (VTY command handler).
 */
void zebra_vxlan_print_neigh_vni_dad(struct vty *vty,
				     struct zebra_vrf *zvrf,
				     vni_t vni,
				     bool use_json)
{
	struct zebra_evpn *zevpn;
	uint32_t num_neigh;
	struct neigh_walk_ctx wctx;
	struct zebra_neigh *n;
	json_object *json = NULL;

	if (use_json)
		json = json_object_new_object();

	if (!zebra_evpn_on()) {
		if (use_json)
			vty_json_empty(vty, json);
		return;
	}

	zevpn = zebra_evpn_lookup(vni);
	if (!zevpn) {
		if (use_json)
			vty_json_empty(vty, json);
		else
			vty_out(vty, "%% VNI %u does not exist\n", vni);
		return;
	}

	num_neigh = zebra_neigh_db_count(zevpn->neigh_table);
	if (!num_neigh) {
		if (use_json)
			vty_json_empty(vty, json);
		return;
	}

	num_neigh = num_dup_detected_neighs(zevpn);
	if (!num_neigh) {
		if (use_json)
			vty_json_empty(vty, json);
		return;
	}

	/* Since we have IPv6 addresses to deal with which can vary widely in
	 * size, we try to be a bit more elegant in display by first computing
	 * the maximum width.
	 */
	memset(&wctx, 0, sizeof(wctx));
	wctx.zevpn = zevpn;
	wctx.vty = vty;
	wctx.json = json;

	int addr_width = 15;
	int r_vtep_width = 39;

	zebra_evpn_find_neigh_addr_width(zevpn->neigh_table, &addr_width, &r_vtep_width);

	if (!use_json) {
		vty_out(vty,
			"Number of ARPs (local and remote) known for this VNI: %u\n",
			num_neigh);
		vty_out(vty, "%*s %-6s %-8s %-17s %*s\n", -addr_width, "IP", "Type", "State",
			"MAC", -r_vtep_width, "Remote ES/VTEP");
	} else
		json_object_int_add(json, "numArpNd", num_neigh);

	frr_each (zebra_neigh_db, zevpn->neigh_table, n)
		zebra_evpn_print_dad_neigh_hash(&wctx, n, addr_width, r_vtep_width);

	if (use_json)
		vty_json(vty, json);
}

/*
 * Display MACs for a VNI (VTY command handler).
 */
void zebra_vxlan_print_macs_vni(struct vty *vty, struct zebra_vrf *zvrf,
				vni_t vni, bool use_json, bool detail)
{
	struct zebra_evpn *zevpn;
	uint32_t num_macs;
	struct mac_walk_ctx wctx;
	json_object *json = NULL;
	json_object *json_mac = NULL;

	if (!zebra_evpn_on()) {
		if (use_json)
			vty_json_empty(vty, NULL);
		return;
	}

	zevpn = zebra_evpn_lookup(vni);
	if (!zevpn) {
		if (use_json)
			vty_json_empty(vty, NULL);
		else
			vty_out(vty, "%% VNI %u does not exist\n", vni);
		return;
	}
	num_macs = num_valid_macs(zevpn);
	if (!num_macs) {
		if (use_json)
			vty_json_empty(vty, NULL);
		return;
	}

	if (use_json) {
		json = json_object_new_object();
		json_mac = json_object_new_object();
	}

	memset(&wctx, 0, sizeof(wctx));
	wctx.zevpn = zevpn;
	wctx.vty = vty;
	wctx.json = json_mac;

	if (!use_json) {
		if (detail) {
			vty_out(vty, "\nVNI %u #MACs (local and remote) %u\n\n",
				zevpn->vni, num_macs);
		} else {
			vty_out(vty,
				"Number of MACs (local and remote) known for this VNI: %u\n",
				num_macs);
			vty_out(vty,
				"Flags: N=sync-neighs, I=local-inactive, P=peer-active, X=peer-proxy\n");
			vty_out(vty, "%-17s %-6s %-5s %-39s %-5s %s\n", "MAC", "Type", "Flags",
				"Intf/Remote ES/VTEP", "VLAN", "Seq #'s");
		}
	} else
		json_object_int_add(json, "numMacs", num_macs);

	if (detail)
		hash_iterate(zevpn->mac_table, zebra_evpn_print_mac_hash_detail,
			     &wctx);
	else
		hash_iterate(zevpn->mac_table, zebra_evpn_print_mac_hash,
			     &wctx);

	if (use_json) {
		json_object_object_add(json, "macs", json_mac);
		/*
		 * This is an extremely expensive operation at scale
		 * and non-pretty reduces memory footprint significantly.
		 */
		vty_json_no_pretty(vty, json);
	}
}

/*
 * Display MACs for all VNIs (VTY command handler).
 */
void zebra_vxlan_print_macs_all_vni(struct vty *vty, struct zebra_vrf *zvrf,
				    bool print_dup, bool use_json)
{
	struct mac_walk_ctx wctx;
	json_object *json = NULL;

	if (use_json) {
		json = json_object_new_object();
		frr_json_set_open(json);
	}

	if (!zebra_evpn_on()) {
		if (use_json)
			vty_json_empty(vty, json);
		return;
	}

	memset(&wctx, 0, sizeof(wctx));
	wctx.vty = vty;
	wctx.json = json;
	wctx.top_json = json;
	wctx.print_dup = print_dup;
	hash_iterate(zvrf->evpn_table, zevpn_print_mac_hash_all_evpn, &wctx);

	if (use_json) {
		frr_json_set_complete(json);
		frr_json_vty_out(vty, json);
	}
}

/*
 * Display MACs in detail for all VNIs (VTY command handler).
 */
void zebra_vxlan_print_macs_all_vni_detail(struct vty *vty,
					   struct zebra_vrf *zvrf,
					   bool print_dup, bool use_json)
{
	struct mac_walk_ctx wctx;
	json_object *json = NULL;

	if (use_json) {
		json = json_object_new_object();
		frr_json_set_open(json);
	}

	if (!zebra_evpn_on()) {
		if (use_json)
			vty_json_empty(vty, json);
		return;
	}

	memset(&wctx, 0, sizeof(wctx));
	wctx.vty = vty;
	wctx.json = json;
	wctx.print_dup = print_dup;

	wctx.top_json = json;

	hash_iterate(zvrf->evpn_table, zevpn_print_mac_hash_all_evpn_detail,
		     &wctx);

	if (use_json) {
		frr_json_set_complete(json);
		frr_json_vty_out(vty, json);
	}
}

/*
 * Display MACs for all VNIs (VTY command handler).
 */
void zebra_vxlan_print_macs_all_vni_vtep(struct vty *vty, struct zebra_vrf *zvrf,
					 struct ipaddr *vtep_ip, bool use_json)
{
	struct mac_walk_ctx wctx;
	json_object *json = NULL;

	if (use_json)
		json = json_object_new_object();

	if (!zebra_evpn_on()) {
		if (use_json)
			vty_json_empty(vty, json);
		return;
	}

	memset(&wctx, 0, sizeof(wctx));
	wctx.vty = vty;
	wctx.flags = SHOW_REMOTE_MAC_FROM_VTEP;
	wctx.r_vtep_ip = *vtep_ip;
	wctx.json = json;
	hash_iterate(zvrf->evpn_table, zevpn_print_mac_hash_all_evpn, &wctx);

	if (use_json)
		vty_json(vty, json);
}

/*
 * Display specific MAC for a VNI, if present (VTY command handler).
 */
void zebra_vxlan_print_specific_mac_vni(struct vty *vty, struct zebra_vrf *zvrf,
					vni_t vni, struct ethaddr *macaddr,
					bool use_json)
{
	struct zebra_evpn *zevpn;
	struct zebra_mac *mac;
	json_object *json = NULL;

	if (use_json)
		json = json_object_new_object();

	if (!zebra_evpn_on()) {
		if (use_json)
			vty_json_empty(vty, json);
		return;
	}

	zevpn = zebra_evpn_lookup(vni);
	if (!zevpn) {
		if (use_json)
			vty_json(vty, json);
		else
			vty_out(vty, "%% VNI %u does not exist\n", vni);
		return;
	}
	mac = zebra_evpn_mac_lookup(zevpn, macaddr);
	if (!mac) {
		if (use_json)
			vty_json(vty, json);
		else
			vty_out(vty,
				"%% Requested MAC does not exist in VNI %u\n",
				vni);
		return;
	}

	zebra_evpn_print_mac(mac, vty, json);

	if (use_json)
		vty_json(vty, json);
}

/* Print Duplicate MACs per VNI */
void zebra_vxlan_print_macs_vni_dad(struct vty *vty,
				    struct zebra_vrf *zvrf,
				    vni_t vni, bool use_json)
{
	struct zebra_evpn *zevpn;
	struct mac_walk_ctx wctx;
	uint32_t num_macs;
	json_object *json = NULL;
	json_object *json_mac = NULL;

	if (!zebra_evpn_on()) {
		if (use_json)
			vty_json_empty(vty, NULL);
		return;
	}

	zevpn = zebra_evpn_lookup(vni);
	if (!zevpn) {
		if (use_json)
			vty_json_empty(vty, NULL);
		else
			vty_out(vty, "%% VNI %u does not exist\n", vni);
		return;
	}

	num_macs = num_valid_macs(zevpn);
	if (!num_macs) {
		if (use_json)
			vty_json_empty(vty, NULL);
		return;
	}

	num_macs = num_dup_detected_macs(zevpn);
	if (!num_macs) {
		if (use_json)
			vty_json_empty(vty, NULL);
		return;
	}

	if (use_json) {
		json = json_object_new_object();
		json_mac = json_object_new_object();
	}

	memset(&wctx, 0, sizeof(wctx));
	wctx.zevpn = zevpn;
	wctx.vty = vty;
	wctx.json = json_mac;

	if (!use_json) {
		vty_out(vty,
		"Number of MACs (local and remote) known for this VNI: %u\n",
			num_macs);
		vty_out(vty, "%-17s %-6s %-5s %-39s %-5s\n", "MAC", "Type", "Flags",
			"Intf/Remote ES/VTEP", "VLAN");
	} else
		json_object_int_add(json, "numMacs", num_macs);

	hash_iterate(zevpn->mac_table, zebra_evpn_print_dad_mac_hash, &wctx);

	if (use_json) {
		json_object_object_add(json, "macs", json_mac);
		vty_json(vty, json);
	}

}

int zebra_vxlan_clear_dup_detect_vni_mac(struct zebra_vrf *zvrf, vni_t vni,
					 struct ethaddr *macaddr, char *errmsg,
					 size_t errmsg_len)
{
	struct zebra_evpn *zevpn;
	struct zebra_mac *mac;

	if (!zebra_evpn_on())
		return 0;

	zevpn = zebra_evpn_lookup(vni);
	if (!zevpn) {
		snprintfrr(errmsg, errmsg_len, "VNI %u does not exist", vni);
		return -1;
	}

	mac = zebra_evpn_mac_lookup(zevpn, macaddr);
	if (!mac) {
		snprintf(errmsg, errmsg_len,
			 "Requested MAC does not exist in VNI %u\n", vni);
		return -1;
	}

	if (!mac->dad_duplicate) {
		snprintfrr(errmsg, errmsg_len,
			   "Requested MAC is not duplicate detected\n");
		return -1;
	}

	/* the MAC and the neighbors on it */
	zebra_evpn_mac_dad_release(zevpn, mac);

	return 0;
}

int zebra_vxlan_clear_dup_detect_vni_ip(struct zebra_vrf *zvrf, vni_t vni,
					struct ipaddr *ip, char *errmsg,
					size_t errmsg_len)
{
	struct zebra_evpn *zevpn;
	struct zebra_neigh *nbr;
	struct zebra_mac *mac;
	char buf[INET6_ADDRSTRLEN];
	char buf2[ETHER_ADDR_STRLEN];

	if (!zebra_evpn_on())
		return 0;

	zevpn = zebra_evpn_lookup(vni);
	if (!zevpn) {
		snprintfrr(errmsg, errmsg_len, "VNI %u does not exist\n", vni);
		return -1;
	}

	nbr = zebra_evpn_neigh_lookup(zevpn, ip);
	if (!nbr) {
		snprintfrr(errmsg, errmsg_len,
			   "Requested host IP does not exist in VNI %u\n", vni);
		return -1;
	}

	ipaddr2str(&nbr->ip, buf, sizeof(buf));

	if (!nbr->dad_duplicate) {
		snprintfrr(errmsg, errmsg_len,
			   "Requested host IP %s is not duplicate detected\n",
			   buf);
		return -1;
	}

	mac = zebra_evpn_mac_lookup(zevpn, &nbr->emac);

	if (mac->dad_duplicate) {
		snprintfrr(
			errmsg, errmsg_len,
			"Requested IP's associated MAC %s is still in duplicate state\n",
			prefix_mac2str(&nbr->emac, buf2, sizeof(buf2)));
		return -1;
	}

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("%s: clear neigh %s in dup state, flags 0x%x seq %u",
			   __func__, buf, nbr->flags, nbr->loc_seq);

	zebra_evpn_neigh_dad_release(zevpn, nbr);

	return 0;
}

static void zevpn_clear_dup_mac_hash(struct hash_bucket *bucket, void *ctxt)
{
	struct mac_walk_ctx *wctx = ctxt;
	struct zebra_mac *mac = bucket->data;

	if (mac && mac->dad_duplicate)
		zebra_evpn_mac_dad_release(wctx->zevpn, mac);
}

/* Clear every duplicate of zevpn: the MACs with their neighbors, then the other neighbors. */
static void zevpn_clear_dup_detect(struct zebra_evpn *zevpn, struct zebra_vrf *zvrf)
{
	struct mac_walk_ctx m_wctx = { .zevpn = zevpn, .zvrf = zvrf };
	struct zebra_neigh *n;

	if (num_valid_macs(zevpn))
		hash_iterate(zevpn->mac_table, zevpn_clear_dup_mac_hash, &m_wctx);

	frr_each (zebra_neigh_db, zevpn->neigh_table, n)
		zebra_evpn_clear_dup_neigh_hash(zevpn, n);
}

static void zevpn_clear_dup_detect_hash_vni_all(struct hash_bucket *bucket,
					    void **args)
{
	struct zebra_evpn *zevpn = bucket->data;

	if (zevpn)
		zevpn_clear_dup_detect(zevpn, args[0]);
}

int zebra_vxlan_clear_dup_detect_vni_all(struct zebra_vrf *zvrf)
{
	void *args[1];

	if (!zebra_evpn_on())
		return 0;

	args[0] = zvrf;

	hash_iterate(zvrf->evpn_table,
		     (void (*)(struct hash_bucket *, void *))
		     zevpn_clear_dup_detect_hash_vni_all, args);

	return 0;
}

int zebra_vxlan_clear_dup_detect_vni(struct zebra_vrf *zvrf, vni_t vni)
{
	struct zebra_evpn *zevpn;

	if (!zebra_evpn_on())
		return 0;

	zevpn = zebra_evpn_lookup(vni);
	if (!zevpn) {
		zlog_warn("VNI %u does not exist", vni);
		return CMD_WARNING;
	}

	zevpn_clear_dup_detect(zevpn, zvrf);

	return 0;
}

/*
 * Display MACs for a VNI from specific VTEP (VTY command handler).
 */
void zebra_vxlan_print_macs_vni_vtep(struct vty *vty, struct zebra_vrf *zvrf, vni_t vni,
				     struct ipaddr *vtep_ip, bool use_json)
{
	struct zebra_evpn *zevpn;
	uint32_t num_macs;
	struct mac_walk_ctx wctx;
	json_object *json = NULL;
	json_object *json_mac = NULL;

	if (!zebra_evpn_on()) {
		if (use_json)
			vty_json_empty(vty, NULL);
		return;
	}

	zevpn = zebra_evpn_lookup(vni);
	if (!zevpn) {
		if (use_json)
			vty_json_empty(vty, NULL);
		else
			vty_out(vty, "%% VNI %u does not exist\n", vni);
		return;
	}
	num_macs = num_valid_macs(zevpn);
	if (!num_macs) {
		if (use_json)
			vty_json_empty(vty, NULL);
		return;
	}

	if (use_json) {
		json = json_object_new_object();
		json_mac = json_object_new_object();
	}

	memset(&wctx, 0, sizeof(wctx));
	wctx.zevpn = zevpn;
	wctx.vty = vty;
	wctx.flags = SHOW_REMOTE_MAC_FROM_VTEP;
	wctx.r_vtep_ip = *vtep_ip;
	wctx.json = json_mac;
	hash_iterate(zevpn->mac_table, zebra_evpn_print_mac_hash, &wctx);

	if (use_json) {
		json_object_int_add(json, "numMacs", wctx.count);
		if (wctx.count)
			json_object_object_add(json, "macs", json_mac);
		vty_json(vty, json);
	}
}


/*
 * Display VNI information (VTY command handler).
 *
 * use_json flag indicates that output should be in JSON format.
 * json_array is non NULL when JSON output needs to be aggregated (by the
 * caller) and then printed, otherwise, JSON evpn vni info is printed
 * right away.
 */
/*
 * Whether vni is an L2VNI without its object because several devices
 * carry it (zebra_vxlan_vni_device()): one that would have an object, an
 * admitted VNI that is no L3VNI. Every view shows it as such.
 */
static bool zevpn_ambiguous(vni_t vni)
{
	struct zebra_vni_carriers c;

	if (zl3vni_lookup(vni) || zebra_evpn_lookup(vni) || !zebra_evpn_vni_admitted(vni))
		return false;
	zebra_vxlan_vni_carriers(vni, NULL, &c);
	return c.count > 1;
}

/*
 * A VNI with no object: an L2VNI is down while several devices carry its
 * VNI (zevpn_ambiguous()), shown with the devices. Else it does not
 * exist.
 */
static void zevpn_print_absent(vni_t vni, struct vty *vty, json_object *json)
{
	if (!zevpn_ambiguous(vni)) {
		if (!json)
			vty_out(vty, "%% VNI %u does not exist\n", vni);
		return;
	}
	if (json) {
		json_object_int_add(json, "vni", vni);
		json_object_string_add(json, "type", "L2");
		json_object_string_add(json, "state", "Down");
		json_object_string_add(json, "downReason", "ambiguous");
	} else {
		vty_out(vty, "VNI: %u\n", vni);
		vty_out(vty, "  Type: L2\n");
		vty_out(vty, "  State: Down\n");
		vty_out(vty, "  Down Reason: ambiguous\n");
	}
	zebra_vxlan_vni_ambiguity_show(vni, vty, json);
}

void zebra_vxlan_print_vni(struct vty *vty, struct zebra_vrf *zvrf, vni_t vni,
			   bool use_json, json_object *json_array)
{
	json_object *json = NULL;
	void *args[2];
	struct zebra_l3vni *zl3vni = NULL;
	struct zebra_evpn *zevpn = NULL;

	if (use_json)
		json = json_object_new_object();

	/*
	 * Also while EVPN is off: an L3VNI exists then (down for
	 * evpn-disabled), as an L2VNI kept local.
	 */
	args[0] = vty;
	args[1] = json;

	zl3vni = zl3vni_lookup(vni);
	if (zl3vni) {
		zl3vni_print(zl3vni, (void *)args);
	} else {
		zevpn = zebra_evpn_lookup(vni);
		if (zevpn)
			zebra_evpn_print(zevpn, (void *)args);
		else
			zevpn_print_absent(vni, vty, json);
	}

	if (use_json) {
		/*
		 * Each "json" object contains info about 1 VNI.
		 * When "json_array" is non-null, we aggregate the json output
		 * into json_array and print it as a JSON array.
		 */
		if (json_array)
			json_object_array_add(json_array, json);
		else
			vty_json(vty, json);
	}
}

/*
 * What the mode ignores, as zebra logs it: the records exist whether or
 * not EVPN is on, so the report is there in both states.
 */
static void zevpn_ignored_json(json_object *json)
{
	if (zevpn_mode != ZAPI_EVPN_MODE_MODEL && zevpn_mode_owned[0])
		json_object_string_add(json, "servicesEvpnIgnored", zevpn_mode_owned);
	if (zevpn_mode == ZAPI_EVPN_MODE_MODEL && darr_len(zevpn_legacy_l3vnis)) {
		json_object *json_legacy = json_object_new_array();
		const struct zsvc_l3vni *l3;

		darr_foreach_p (zevpn_legacy_l3vnis, l3) {
			json_object *json_l3 = json_object_new_object();

			json_object_string_add(json_l3, "vrf", l3->vrf);
			json_object_int_add(json_l3, "vni", l3->vni);
			json_object_array_add(json_legacy, json_l3);
		}
		json_object_object_add(json, "legacyL3vniIgnored", json_legacy);
	}
}

/* Display all global details for EVPN */
void zebra_vxlan_print_evpn(struct vty *vty, bool uj)
{
	int num_l2vnis = 0;
	int num_l3vnis = 0;
	int num_vnis = 0;
	json_object *json = NULL;
	struct zebra_vrf *zvrf = NULL;

	if (uj)
		json = json_object_new_object();

	if (!zebra_evpn_on()) {
		/* EVPN off: only what the mode ignores, {} if nothing */
		if (uj) {
			zevpn_ignored_json(json);
			vty_json(vty, json);
		}
		return;
	}

	zvrf = zebra_vrf_get_evpn();

	num_l3vnis = hashcount(zrouter.l3vni_table);
	num_l2vnis = hashcount(zvrf->evpn_table);
	num_vnis = num_l2vnis + num_l3vnis;

	if (uj) {
		json_object_int_add(json, "numVnis", num_vnis);
		json_object_int_add(json, "numL2Vnis", num_l2vnis);
		json_object_int_add(json, "numL3Vnis", num_l3vnis);
		/* what has EVPN on, see zebra_evpn_on() */
		json_object_string_add(json, "evpnMode", zevpn_mode2str(zevpn_mode));
		json_object_boolean_add(json, "advertiseAllVni", zebra_evpn_classic());
		/* the VRF that holds the EVPN objects */
		json_object_string_add(json, "evpnVrf", zvrf_name(zebra_vrf_get_evpn()));
		json_object_boolean_add(json, "declaredDomain", zevpn_declared_domain);
		json_object_boolean_add(json, "declaredVxlanEnabled", zevpn_declared_enabled);
		json_object_string_add(json, "declaredUnderlayVrf", zevpn_declared_underlay);
		zevpn_ignored_json(json);
		if (zebra_evpn_dad_not_applied()) {
			json_object *json_na = json_object_new_array();
			json_object *json_one = json_object_new_object();

			json_object_string_add(json_one, "path", zevpn_dad_path);
			json_object_string_add(json_one, "reason", ZEVPN_DAD_REASON);
			json_object_array_add(json_na, json_one);
			json_object_object_add(json, "servicesEvpnNotApplied", json_na);
		}
		if (zebra_evpn_do_dup_addr_detect(zvrf))
			json_object_boolean_true_add(json,
						"isDuplicateAddrDetection");
		else
			json_object_boolean_false_add(json,
						"isDuplicateAddrDetection");
		json_object_int_add(json, "maxMoves", zvrf->dad_max_moves);
		json_object_int_add(json, "detectionTime", zvrf->dad_time);
		json_object_int_add(json, "detectionFreezeTime",
				    zvrf->dad_freeze_time);
		json_object_boolean_add(json, "isDetectionFreeze",
					zvrf->dad_freeze);
		zebra_evpn_mh_json(json);
	} else {
		vty_out(vty, "L2 VNIs: %u\n", num_l2vnis);
		vty_out(vty, "L3 VNIs: %u\n", num_l3vnis);
		vty_out(vty, "Duplicate address detection: %s\n",
			zebra_evpn_do_dup_addr_detect(zvrf) ? "Enable"
							    : "Disable");
		if (zebra_evpn_dad_not_applied())
			vty_out(vty, "  Not applied: %s, %s\n", zevpn_dad_path, ZEVPN_DAD_REASON);
		vty_out(vty, "  Detection max-moves %u, time %d\n",
			zvrf->dad_max_moves, zvrf->dad_time);
		if (zvrf->dad_freeze) {
			if (zvrf->dad_freeze_time)
				vty_out(vty, "  Detection freeze %u\n",
					zvrf->dad_freeze_time);
			else
				vty_out(vty, "  Detection freeze %s\n",
					"permanent");
		}
		zebra_evpn_mh_print(vty);
	}

	if (uj)
		vty_json(vty, json);
}

/*
 * Display VNI hash table (VTY command handler).
 */
/* An ambiguous L2VNI (zevpn_ambiguous()) of zif, once: at its first device. */
static int zevpn_print_ambiguous_vni(struct zebra_if *zif, struct zebra_vxlan_vni *vnip, void *arg)
{
	void **args = arg;
	struct vty *vty = args[0];
	json_object *json = args[1];
	struct zebra_vni_carriers c;
	json_object *json_evpn;
	char vni_str[VNI_STR_LEN];

	if (!zevpn_ambiguous(vnip->vni))
		return 0;
	zebra_vxlan_vni_carriers(vnip->vni, NULL, &c);
	if (c.ifp[0] != zif->ifp)
		return 0;
	if (!json) {
		vty_out(vty, "%-10u %-4s %-21s %-8u %-8u %-15u %-15s %-10u %-37s\n", vnip->vni,
			"L2", "ambiguous", 0, 0, 0, "-", 0, "-");
		return 0;
	}
	json_evpn = json_object_new_object();
	json_object_int_add(json_evpn, "vni", vnip->vni);
	json_object_string_add(json_evpn, "type", "L2");
	json_object_string_add(json_evpn, "vxlanIf", "None");
	json_object_string_add(json_evpn, "state", "Down");
	json_object_string_add(json_evpn, "downReason", "ambiguous");
	zebra_vxlan_vni_ambiguity_show(vnip->vni, NULL, json_evpn);
	snprintfrr(vni_str, sizeof(vni_str), "%u", vnip->vni);
	json_object_object_add(json, vni_str, json_evpn);
	return 0;
}

static int zevpn_print_ambiguous_ns(struct interface *ifp, void *arg)
{
	struct zebra_if *zif = ifp->info;

	if (!zif || zif->zif_type != ZEBRA_IF_VXLAN)
		return ZNS_WALK_CONTINUE;
	if (IS_ZEBRA_VXLAN_IF_SVD(zif) && !VNI_INFO_FROM_ZEBRA_IF(zif)->vni_table)
		return ZNS_WALK_CONTINUE;
	zebra_vxlan_if_vni_iterate(zif, zevpn_print_ambiguous_vni, arg);
	return ZNS_WALK_CONTINUE;
}

void zebra_vxlan_print_vnis(struct vty *vty, struct zebra_vrf *zvrf,
			    bool use_json)
{
	json_object *json = NULL;
	void *args[2];

	if (use_json)
		json = json_object_new_object();

	if (!zebra_evpn_on()) {
		if (use_json)
			vty_json_empty(vty, json);
		return;
	}

	if (!use_json)
		vty_out(vty, "%-10s %-4s %-21s %-8s %-8s %-15s %-15s %-10s %-37s\n", "VNI", "Type",
			"VxLAN IF", "# MACs", "# ARPs", "# Remote VTEPs", "Tenant VRF", "VLAN",
			"BRIDGE");

	args[0] = vty;
	args[1] = json;

	/* Display all L2-VNIs */
	hash_iterate(
		zvrf->evpn_table,
		(void (*)(struct hash_bucket *, void *))zebra_evpn_print_hash,
		args);

	/* Display all L3-VNIs */
	hash_iterate(zrouter.l3vni_table,
		     (void (*)(struct hash_bucket *, void *))zl3vni_print_hash,
		     args);

	/* and the L2VNIs without their object, as their own view shows them */
	zebra_ns_ifp_walk_all(zevpn_print_ambiguous_ns, args);

	if (use_json)
		vty_json(vty, json);
}

static void zebra_vxlan_dad_policy_evpn(struct hash_bucket *bucket, void *arg)
{
	struct zebra_evpn *zevpn = bucket->data;
	bool old_freeze = *(bool *)arg;
	struct listnode *node, *nnode;
	struct zebra_neigh *n;
	struct list *macs;
	struct zebra_mac *mac;

	/* the MACs first: a neighbor's kernel entry wants its MAC's */
	macs = hash_to_list(zevpn->mac_table);
	for (ALL_LIST_ELEMENTS(macs, node, nnode, mac))
		zebra_evpn_mac_dad_policy(zevpn, mac, old_freeze);
	list_delete(&macs);
	frr_each (zebra_neigh_db, zevpn->neigh_table, n)
		zebra_evpn_neigh_dad_policy(zevpn, n, old_freeze);
}

/* The freeze policy changed, from frozen duplicates if old_freeze. */
static void zebra_vxlan_dad_policy_changed(struct zebra_vrf *zvrf, bool old_freeze)
{
	if (zvrf->evpn_table)
		hash_iterate(zvrf->evpn_table, zebra_vxlan_dad_policy_evpn, &old_freeze);
}

/*
 * The DAD settings of zvrf as one set: from bgpd's message in
 * classic mode, from the domain's duplicate-address-detection in model
 * mode. Turned off, the duplicates found are cleared; a new freeze policy
 * applies to the duplicates there are.
 */
void zebra_vxlan_dad_apply(struct zebra_vrf *zvrf, bool detect, uint32_t time, uint32_t max_moves,
			   bool freeze, uint32_t freeze_time)
{
	bool old_addr_detect = zebra_evpn_do_dup_addr_detect(zvrf);
	bool old_freeze = zvrf->dad_freeze;
	uint32_t old_freeze_time = zvrf->dad_freeze_time;
	bool dup_addr_detect;

	zvrf->dup_addr_detect = detect;
	dup_addr_detect = zebra_evpn_do_dup_addr_detect(zvrf);

	/* DAD previous state was enabled, and new state is disable,
	 * clear all duplicate detected addresses.
	 */
	if (old_addr_detect && !dup_addr_detect)
		zebra_vxlan_clear_dup_detect_vni_all(zvrf);

	zvrf->dad_time = time;
	zvrf->dad_max_moves = max_moves;
	zvrf->dad_freeze = freeze;
	zvrf->dad_freeze_time = freeze_time;

	/* the duplicates follow the freeze policy they have now */
	if (dup_addr_detect && (old_freeze != freeze || old_freeze_time != freeze_time))
		zebra_vxlan_dad_policy_changed(zvrf, old_freeze);

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("VRF %s duplicate detect %s max_moves %u timeout %u freeze %s freeze_time %u",
			   vrf_id_to_name(zvrf->vrf->vrf_id),
			   dup_addr_detect ? "enable" : "disable", zvrf->dad_max_moves,
			   zvrf->dad_time, zvrf->dad_freeze ? "enable" : "disable",
			   zvrf->dad_freeze_time);
}

void zebra_vxlan_dup_addr_detection(ZAPI_HANDLER_ARGS)
{
	struct stream *s;
	int time = 0;
	uint32_t max_moves = 0;
	uint32_t freeze_time = 0;
	bool dup_addr_detect = false;
	bool freeze = false;

	/* a model bgpd's DAD comes from frr-services */
	if (zevpn_mode == ZAPI_EVPN_MODE_MODEL) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("DUPLICATE_ADDR_DETECTION from %s ignored, EVPN mode model",
				   zebra_route_string(client->proto));
		return;
	}

	s = msg;
	STREAM_GETL(s, dup_addr_detect);
	STREAM_GETL(s, time);
	STREAM_GETL(s, max_moves);
	STREAM_GETL(s, freeze);
	STREAM_GETL(s, freeze_time);

	zebra_vxlan_dad_apply(zvrf, dup_addr_detect, time, max_moves, freeze, freeze_time);

stream_failure:
	return;
}

/*
 * Display VNI hash table in detail(VTY command handler).
 */
void zebra_vxlan_print_vnis_detail(struct vty *vty, struct zebra_vrf *zvrf,
				   bool use_json)
{
	json_object *json_array = NULL;
	struct zebra_evpn_show zes;

	if (!zebra_evpn_on()) {
		if (use_json)
			vty_json_empty(vty, NULL);
		return;
	}

	if (use_json)
		json_array = json_object_new_array();

	zes.vty = vty;
	zes.json = json_array;
	zes.zvrf = zvrf;
	zes.use_json = use_json;

	/* Display all L2-VNIs */
	hash_iterate(zvrf->evpn_table,
		     (void (*)(struct hash_bucket *,
			       void *))zebra_evpn_print_hash_detail,
		     &zes);

	/* Display all L3-VNIs */
	hash_iterate(zrouter.l3vni_table,
		     (void (*)(struct hash_bucket *,
			       void *))zl3vni_print_hash_detail,
		     &zes);

	/*
	 * This is an extremely expensive operation at scale
	 * and non-pretty reduces memory footprint significantly.
	 */
	if (use_json)
		vty_json_no_pretty(vty, json_array);
}

/*
 * Handle neighbor delete notification from the kernel (on a VLAN device
 * / L3 interface). This may result in either the neighbor getting deleted
 * from our database or being re-added to the kernel (if it is a valid
 * remote neighbor).
 */
int zebra_vxlan_handle_kernel_neigh_del(struct interface *ifp,
					struct interface *link_if,
					struct ipaddr *ip)
{
	struct zebra_evpn *zevpn = NULL;
	struct zebra_l3vni *zl3vni = NULL;

	/* check if this is a remote neigh entry corresponding to remote
	 * next-hop
	 */
	zl3vni = zl3vni_from_svi(ifp, link_if);
	if (zl3vni)
		return zl3vni_local_nh_del(zl3vni, ip);

	/* We are only interested in neighbors on an SVI that resides on top
	 * of a VxLAN bridge.
	 */
	zevpn = zebra_evpn_from_svi(ifp, link_if);
	if (!zevpn) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug(
				"%s: Del neighbor %pIA EVPN is not present for interface %s",
				__func__, ip, ifp->name);
		return 0;
	}

	if (!zevpn->binding->vxlan_if) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("VNI %u hash %p doesn't have intf upon local neighbor DEL",
				   zevpn->vni, zevpn);
		return -1;
	}

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("Del neighbor %pIA intf %s(%u) -> L2-VNI %u",
			   ip, ifp->name, ifp->ifindex, zevpn->vni);

	return zebra_evpn_neigh_del_ip(zevpn, ip);
}

/*
 * Handle neighbor add or update notification from the kernel (on a VLAN
 * device / L3 interface). This is typically for a local neighbor but can
 * also be for a remote neighbor (e.g., ageout notification). It could
 * also be a "move" scenario.
 */
int zebra_vxlan_handle_kernel_neigh_update(struct interface *ifp, struct interface *link_if,
					   struct ipaddr *ip, struct ethaddr *macaddr,
					   uint16_t state, bool is_own, bool is_router,
					   bool local_inactive, bool dp_static)
{
	struct zebra_evpn *zevpn = NULL;
	struct zebra_l3vni *zl3vni = NULL;

	/* check if this is a remote neigh entry corresponding to remote
	 * next-hop
	 */
	zl3vni = zl3vni_from_svi(ifp, link_if);
	if (zl3vni) {
		/* Restore remote nexthops if zebra started gracefully*/
		if (zrouter.graceful_restart && is_own)
			zl3vni_stale_remote_nh_read_add(zl3vni, ip, macaddr);

		return zl3vni_local_nh_add_update(zl3vni, ip, state);
	}

	/* We are only interested in neighbors on an SVI that resides on top
	 * of a VxLAN bridge.
	 */
	zevpn = zebra_evpn_from_svi(ifp, link_if);
	if (!zevpn)
		return 0;

	if (IS_ZEBRA_DEBUG_VXLAN || IS_ZEBRA_DEBUG_EVPN_MH_NEIGH)
		zlog_debug("Add/Update neighbor %pIA MAC %pEA intf %s(%u) state 0x%x %s%s%s%s-> L2-VNI %u",
			   ip, macaddr, ifp->name, ifp->ifindex, state,
			   is_own ? "ext-learned proto zebra" : "", is_router ? "router " : "",
			   local_inactive ? "local_inactive " : "", dp_static ? "peer_sync " : "",
			   zevpn->vni);

	/* Is this about a local neighbor or a remote one? */
	if (!is_own)
		return zebra_evpn_local_neigh_update(zevpn, ifp, ip, macaddr,
						     is_router, local_inactive,
						     dp_static);

	return zebra_evpn_remote_neigh_update(zevpn, ifp, ip, macaddr, state, is_router);
}

/*
 * Whether a ZAPI message of records has another record, start being the
 * stream's read position at the first one. What a decoder has consumed is
 * the stream's to say: a sum kept by hand next to the reads is wrong with
 * the next field someone adds.
 */
static bool zebra_vxlan_zapi_more_records(const struct stream *s, size_t start,
					  const struct zmsghdr *hdr)
{
	return stream_get_getp(s) - start < hdr->length;
}

/*
 * Read one remote MAC/IP record off the stream, the fields after the VTEP
 * only of an add. False if the record is cut short or malformed.
 */
static bool zebra_vxlan_remote_macip_helper(bool add, struct stream *s, vni_t *vni,
					    struct ethaddr *macaddr, uint16_t *ipa_len,
					    struct ipaddr *ip, struct ipaddr *vtep_ip,
					    uint8_t *flags, uint32_t *seq, esi_t *esi,
					    uint8_t *arp_nd, struct ipaddr *peer_vtep)
{
	/*
	 * Obtain each remote MACIP and process.
	 * Message contains VNI, followed by MAC followed by IP (if any)
	 * followed by remote VTEP IP.
	 */
	memset(ip, 0, sizeof(*ip));
	STREAM_GETL(s, *vni);
	STREAM_GET(macaddr->octet, s, ETH_ALEN);
	STREAM_GETW(s, *ipa_len);

	if (*ipa_len) {
		if (*ipa_len == IPV4_MAX_BYTELEN)
			ip->ipa_type = IPADDR_V4;
		else if (*ipa_len == IPV6_MAX_BYTELEN)
			ip->ipa_type = IPADDR_V6;
		else {
			if (IS_ZEBRA_DEBUG_VXLAN)
				flog_err(EC_ZEBRA_INVALID_PREFIX_LEN,
					 "ipa_len *must* be %d or %d bytes in length not %d",
					 IPV4_MAX_BYTELEN, IPV6_MAX_BYTELEN, *ipa_len);
			goto stream_failure;
		}

		STREAM_GET(&ip->ip.addr, s, *ipa_len);
	}

	STREAM_GET_IPADDR(s, vtep_ip);

	if (add) {
		STREAM_GETC(s, *flags);
		STREAM_GETL(s, *seq);
		STREAM_GET(esi, s, sizeof(esi_t));
		/* ZEBRA_MACIP_ARP_ND_* of the peer's route */
		STREAM_GETC(s, *arp_nd);
		/* the VTEP of the peer whose route it is, for reports */
		STREAM_GET_IPADDR(s, peer_vtep);
	}

	return true;

stream_failure:
	return false;
}

/*
 * Handle message from client to delete a remote MACIP for a VNI.
 */
void zebra_vxlan_remote_macip_del(ZAPI_HANDLER_ARGS)
{
	struct stream *s;
	vni_t vni;
	struct ethaddr macaddr;
	struct ipaddr ip;
	struct ipaddr vtep_ip;
	uint16_t ipa_len;
	size_t start;
	char buf1[INET6_ADDRSTRLEN];

	s = msg;
	start = stream_get_getp(s);

	while (zebra_vxlan_zapi_more_records(s, start, hdr)) {
		if (!zebra_vxlan_remote_macip_helper(false, s, &vni, &macaddr, &ipa_len, &ip,
						     &vtep_ip, NULL, NULL, NULL, NULL, NULL))
			return;

		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("Recv MACIP DEL VNI %u MAC %pEA%s%s Remote VTEP %pIA from %s",
				   vni, &macaddr, ipa_len ? " IP " : "",
				   ipa_len ? ipaddr2str(&ip, buf1, sizeof(buf1)) : "", &vtep_ip,
				   zebra_route_string(client->proto));

		frrtrace(5, frr_zebra, zebra_vxlan_remote_macip_del, &macaddr, &ip, vni, &vtep_ip,
			 ipa_len);

		/* Enqueue to workqueue for processing */
		zebra_rib_queue_evpn_rem_macip_del(vni, &macaddr, &ip, &vtep_ip, client);
	}
}

/*
 * Handle message from client to add a remote MACIP for a VNI. This
 * could be just the add of a MAC address or the add of a neighbor
 * (IP+MAC).
 */
void zebra_vxlan_remote_macip_add(ZAPI_HANDLER_ARGS)
{
	struct stream *s;
	vni_t vni;
	struct ethaddr macaddr;
	struct ipaddr ip;
	struct ipaddr vtep_ip;
	struct ipaddr peer_vtep;
	uint16_t ipa_len;
	size_t start;
	uint8_t flags = 0;
	uint8_t arp_nd = 0;
	uint32_t seq;
	char buf1[INET6_ADDRSTRLEN];
	esi_t esi;
	char esi_buf[ESI_STR_LEN];

	if (!zebra_evpn_on_vrf(zvrf)) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("EVPN not enabled, ignoring remote MACIP ADD");
		return;
	}

	s = msg;
	start = stream_get_getp(s);

	while (zebra_vxlan_zapi_more_records(s, start, hdr)) {
		if (!zebra_vxlan_remote_macip_helper(true, s, &vni, &macaddr, &ipa_len, &ip,
						     &vtep_ip, &flags, &seq, &esi, &arp_nd,
						     &peer_vtep))
			return;

		if (IS_ZEBRA_DEBUG_VXLAN) {
			if (memcmp(&esi, zero_esi, sizeof(esi_t)))
				esi_to_str(&esi, esi_buf, sizeof(esi_buf));
			else
				strlcpy(esi_buf, "-", ESI_STR_LEN);
			zlog_debug("Recv %sMACIP ADD VNI %u MAC %pEA%s%s flags 0x%x arp-nd 0x%x seq %u VTEP %pIA ESI %s peer VTEP %pIA from %s",
				   (flags & ZEBRA_MACIP_TYPE_SYNC_PATH) ? "sync-" : "", vni,
				   &macaddr, ipa_len ? " IP " : "",
				   ipa_len ? ipaddr2str(&ip, buf1, sizeof(buf1)) : "", flags,
				   arp_nd, seq, &vtep_ip, esi_buf, &peer_vtep,
				   zebra_route_string(client->proto));
		}
		frrtrace(6, frr_zebra, zebra_vxlan_remote_macip_add, &macaddr, &ip, vni, &vtep_ip,
			 flags, &esi);

		/* Enqueue to workqueue for processing */
		zebra_rib_queue_evpn_rem_macip_add(vni, &macaddr, &ip, flags, arp_nd, seq,
						   &vtep_ip, &esi, &peer_vtep, client);
	}
}

/*
 * Handle remote vtep delete by kernel; re-add the vtep if we have it
 */
int zebra_vxlan_check_readd_vtep(struct interface *ifp, vni_t vni, struct ipaddr *vtep_ip)
{
	struct zebra_if *zif;
	struct zebra_vrf *zvrf = NULL;
	struct zebra_evpn *zevpn = NULL;
	struct zebra_vtep *zvtep = NULL;
	struct zebra_vxlan_vni *vnip;

	zif = ifp->info;
	assert(zif);

	/* If EVPN is not enabled, nothing to do. */
	if (!zebra_evpn_on())
		return 0;

	/* Locate VRF corresponding to interface. */
	zvrf = ifp->vrf->info;
	if (!zvrf)
		return -1;

	vnip = zebra_vxlan_if_vni_find(zif, vni);
	if (!vnip)
		return 0;

	/* Locate hash entry; it is expected to exist. */
	zevpn = zebra_evpn_lookup(vni);
	/* a device the EVPN is not bound to is not the EVPN's */
	if (!zevpn || zevpn->binding->vxlan_if != ifp)
		return 0;

	/* If the remote vtep entry doesn't exists nothing to do */
	zvtep = zebra_evpn_vtep_find(zevpn, vtep_ip);
	if (!zvtep)
		return 0;

	zvtep->gr_refresh_time = monotime(NULL);

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("Del MAC for remote VTEP %pIA intf %s(%u) VNI %u - readd", vtep_ip,
			   ifp->name, ifp->ifindex, vni);

	zebra_evpn_vtep_install(zevpn, zvtep);
	return 0;
}

/*
 * Handle notification of MAC add/update over VxLAN. If the kernel is notifying
 * us, this must involve a multihoming scenario. Treat this as implicit delete
 * of any prior local MAC.
 */
static int zebra_vxlan_check_del_local_mac(struct interface *ifp,
					   struct interface *br_if,
					   struct ethaddr *macaddr,
					   vlanid_t vid, vni_t vni)
{
	struct zebra_if *zif;
	struct zebra_evpn *zevpn;
	struct zebra_mac *mac;

	zif = ifp->info;
	assert(zif);

	/* Check if EVPN is enabled. */
	if (!zebra_evpn_on())
		return 0;

	/* Locate hash entry; it is expected to exist. */
	zevpn = zebra_evpn_lookup(vni);
	/* an entry of a device the EVPN is not bound to is not the EVPN's */
	if (!zevpn || zevpn->binding->vxlan_if != ifp)
		return 0;

	/* If entry doesn't exist, nothing to do. */
	mac = zebra_evpn_mac_lookup(zevpn, macaddr);
	if (!mac)
		return 0;

	/* Is it a local entry? */
	if (!CHECK_FLAG(mac->flags, ZEBRA_MAC_LOCAL))
		return 0;

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug(
			"Add/update remote MAC %pEA intf %s(%u) VNI %u flags 0x%x - del local",
			macaddr, ifp->name, ifp->ifindex, vni, mac->flags);

	/* Remove MAC from BGP. */
	zebra_evpn_mac_send_del_to_client(mac, false /* force */);

	/*
	 * If there are no neigh associated with the mac delete the mac
	 * else mark it as AUTO for forward reference
	 */
	if (!listcount(mac->neigh_list)) {
		zebra_evpn_mac_del(zevpn, mac);
	} else {
		zebra_evpn_mac_clear_fwd_info(mac);
		UNSET_FLAG(mac->flags, ZEBRA_MAC_ALL_LOCAL_FLAGS);
		UNSET_FLAG(mac->flags, ZEBRA_MAC_STICKY);
		SET_FLAG(mac->flags, ZEBRA_MAC_AUTO);
		mac->rem_seq = 0;
	}

	return 0;
}

/* MAC notification from the dataplane with a network dest port -
 * 1. This can be a local MAC on a down ES (if fast-failover is not possible
 * 2. Or it can be a remote MAC
 */
int zebra_vxlan_dp_network_mac_add(struct interface *ifp, struct interface *br_if,
				   struct ethaddr *macaddr, vlanid_t vid, vni_t vni,
				   uint32_t nhg_id, bool sticky, bool dp_static,
				   const struct ipaddr *vtep_ip)
{
	struct zebra_evpn_es *es;
	struct interface *acc_ifp;
	struct zebra_if *zif = ifp->info;
	struct zebra_vxlan_vni *vnip = NULL;

	/* If netlink message is with vid, it will have no nexthop.
	 * So skip it.
	 */
	if (vid) {
		if (IS_ZEBRA_DEBUG_VXLAN || IS_ZEBRA_DEBUG_EVPN_MH_MAC)
			zlog_debug("dpAdd MAC %pEA VID %u - ignore as no nhid",
				   macaddr, vid);
		return 0;
	}

	/*
	 * The message has no VLAN: take the access VLAN of the VNI. A device
	 * for all VNIs keeps it per VNI in a table, and what the device of
	 * one VNI has in that place of the union is not a VLAN there. A
	 * bridge without VLAN filtering keeps its entries without a VLAN.
	 */
	if (vni || IS_ZEBRA_VXLAN_IF_VNI(zif))
		vnip = zebra_vxlan_if_vni_find(zif, vni);
	vid = vnip && br_if->info && IS_ZEBRA_IF_BRIDGE_VLAN_AWARE((struct zebra_if *)br_if->info)
		      ? vnip->access_vlan
		      : 0;

	/*
	 * An extern_learn entry to a VTEP, without a nexthop group, is one
	 * zebra installed for a remote MAC, not something the dataplane
	 * learnt. Seen for a MAC that is local, it is a leftover of the MAC
	 * moving back (see zebra_evpn_rem_mac_net_entry_del()), from this
	 * zebra or a previous one - never a move. Remove it and keep the
	 * local MAC. This is also the backstop for a failed delete on the
	 * remote-to-local transition.
	 *
	 * On the VXLAN device dp_static is the entry's extern_learn flag.
	 *
	 * The kernel records no owner for a VXLAN FDB entry, so "zebra
	 * installed it" is an assumption: zebra is taken to be the only
	 * control plane that installs extern_learn entries on this device.
	 * It also assumes the dataplane does not learn on the VXLAN port
	 * ("learning off", as EVPN requires): a switchdev driver that learns
	 * there installs the same flags and state with a VTEP, and such an
	 * entry would be removed here instead of being taken for a move.
	 *
	 * EVPN-MH remote MACs are installed with a nexthop group and no
	 * VTEP address, and never reach this function; see
	 * zebra_evpn_rem_mac_net_entry_del().
	 */
	if (!nhg_id && dp_static && vtep_ip && !ipaddr_is_zero(vtep_ip)) {
		struct zebra_evpn *zevpn = zebra_evpn_lookup(vni);
		/* the EVPN of this device only (its bound device) */
		struct zebra_mac *mac = zevpn && zevpn->binding->vxlan_if == ifp
						? zebra_evpn_mac_lookup(zevpn, macaddr)
						: NULL;

		if (mac && CHECK_FLAG(mac->flags, ZEBRA_MAC_LOCAL)) {
			if (IS_ZEBRA_DEBUG_VXLAN)
				zlog_debug(
					"dpAdd own remote MAC %pEA VTEP %pIA VNI %u for a local MAC - leftover, removing it",
					macaddr, vtep_ip, vni);
			zebra_evpn_rem_mac_net_entry_del(zevpn, macaddr, vtep_ip);
			return 0;
		}
	}

	/* if remote mac delete the local entry */
	if (!nhg_id || !zebra_evpn_nhg_is_local_es(nhg_id, &es)
	    || !zebra_evpn_es_local_mac_via_network_port(es)) {
		if (IS_ZEBRA_DEBUG_VXLAN || IS_ZEBRA_DEBUG_EVPN_MH_MAC)
			zlog_debug("dpAdd remote MAC %pEA VID %u", macaddr,
				   vid);
		return zebra_vxlan_check_del_local_mac(ifp, br_if, macaddr, vid,
						       vni);
	}

	/* If local MAC on a down local ES translate the network-mac-add
	 * to a local-active-mac-add
	 */
	if (IS_ZEBRA_DEBUG_VXLAN || IS_ZEBRA_DEBUG_EVPN_MH_MAC)
		zlog_debug("dpAdd local-nw-MAC %pEA VID %u", macaddr, vid);
	acc_ifp = es->zif->ifp;
	return zebra_vxlan_local_mac_add_update(
		acc_ifp, br_if, macaddr, vid, sticky,
		false /* local_inactive */, dp_static);
}

/*
 * An IRB device has the MAC (zebra_evpn_adv): an entry of a port, a host
 * sending with the MAC or one zebra wrote for a peer before, does not make
 * it a host's, nor does the entry going.
 */
static bool zebra_vxlan_mac_is_irb(struct zebra_evpn *zevpn, const struct ethaddr *macaddr,
				   const struct interface *ifp, const char *what)
{
	struct zebra_mac *mac = zebra_evpn_mac_lookup(zevpn, macaddr);

	if (!mac || !CHECK_FLAG(mac->flags, ZEBRA_MAC_LOCAL) ||
	    !CHECK_FLAG(mac->flags, ZEBRA_MAC_IRB))
		return false;
	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("VNI %u: ignoring local MAC %s of IRB MAC %pEA on %s", zevpn->vni, what,
			   macaddr, ifp->name);
	return true;
}

/*
 * Handle local MAC delete (on a port or VLAN corresponding to this VNI).
 */
int zebra_vxlan_local_mac_del(struct interface *ifp, struct interface *br_if,
			      struct ethaddr *macaddr, vlanid_t vid)
{
	struct zebra_evpn *zevpn;
	struct zebra_mac *mac;

	/* We are interested in MACs only on ports or (port, VLAN) that
	 * map to a VNI.
	 */
	zevpn = zebra_evpn_map_vlan(ifp, br_if, vid);
	if (!zevpn)
		return 0;
	if (!zevpn->binding->vxlan_if) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("VNI %u hash %p doesn't have intf upon local MAC DEL",
				   zevpn->vni, zevpn);
		return -1;
	}

	/* If entry doesn't exist, nothing to do. */
	mac = zebra_evpn_mac_lookup(zevpn, macaddr);
	if (!mac)
		return 0;

	/* Is it a local entry? */
	if (!CHECK_FLAG(mac->flags, ZEBRA_MAC_LOCAL))
		return 0;
	if (zebra_vxlan_mac_is_irb(zevpn, macaddr, ifp, "DEL"))
		return 0;

	return zebra_evpn_del_local_mac(zevpn, mac, false);
}

/*
 * Handle local MAC add (on a port or VLAN corresponding to this VNI).
 */
int zebra_vxlan_local_mac_add_update(struct interface *ifp,
				     struct interface *br_if,
				     struct ethaddr *macaddr, vlanid_t vid,
					 bool sticky, bool local_inactive,
					 bool dp_static)
{
	struct zebra_evpn *zevpn;
	struct zebra_vrf *zvrf;

	assert(ifp);

	/* We are interested in MACs only on ports or (port, VLAN) that
	 * map to an EVPN.
	 */
	zevpn = zebra_evpn_map_vlan(ifp, br_if, vid);
	if (!zevpn) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug(
				"        Add/Update %sMAC %pEA intf %s(%u) VID %u, could not find EVPN",
				sticky ? "sticky " : "", macaddr,
				ifp->name, ifp->ifindex, vid);
		return 0;
	}

	if (!zevpn->binding->vxlan_if) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug(
				"        VNI %u hash %p doesn't have intf upon local MAC ADD",
				zevpn->vni, zevpn);
		return -1;
	}
	if (zebra_vxlan_mac_is_irb(zevpn, macaddr, ifp, "ADD"))
		return 0;

	zvrf = zebra_vrf_get_evpn();
	return zebra_evpn_add_update_local_mac(zvrf, zevpn, ifp, macaddr, vid,
					       sticky, local_inactive,
					       dp_static, NULL);
}

/*
 * Handle message from client to delete a remote VTEP for an EVPN.
 */
void zebra_vxlan_remote_vtep_del_zapi(ZAPI_HANDLER_ARGS)
{
	struct stream *s;
	size_t start;
	vni_t vni;
	struct ipaddr vtep_ip;

	if (!zebra_evpn_on()) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("%s: EVPN is not enabled yet we have received a VTEP DEL msg",
				   __func__);
		return;
	}

	if (!zebra_evpn_on_vrf(zvrf)) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("Recv VTEP DEL zapi for non-EVPN VRF %u", zvrf_id(zvrf));
		return;
	}

	s = msg;
	start = stream_get_getp(s);

	while (zebra_vxlan_zapi_more_records(s, start, hdr)) {
		int flood_control __attribute__((unused));

		/* Obtain each remote VTEP and process. */
		STREAM_GETL(s, vni);
		STREAM_GET_IPADDR(s, &vtep_ip);

		/* Flood control is intentionally ignored right now */
		STREAM_GETL(s, flood_control);

		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("Recv VTEP DEL %pIA VNI %u from %s", &vtep_ip, vni,
				   zebra_route_string(client->proto));

		frrtrace(3, frr_zebra, zebra_vxlan_remote_vtep_del, &vtep_ip, vni, client->proto);
		/* Enqueue for processing */
		zebra_rib_queue_evpn_rem_vtep_del(zvrf_id(zvrf), vni, &vtep_ip, client);
	}

stream_failure:
	return;
}

/*
 * Handle message from client to delete a remote VTEP for an EVPN.
 */
void zebra_vxlan_remote_vtep_del(vrf_id_t vrf_id, vni_t vni, struct ipaddr *vtep_ip)
{
	struct zebra_evpn *zevpn;
	struct zebra_vtep *zvtep;
	struct interface *ifp;
	struct zebra_if *zif;
	struct zebra_vrf *zvrf;

	if (!zebra_evpn_on()) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("%s: Can't process vtep del: EVPN is not enabled", __func__);
		return;
	}

	zvrf = zebra_vrf_lookup_by_id(vrf_id);
	if (!zvrf)
		return;

	if (!zebra_evpn_on_vrf(zvrf)) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("Can't process VTEP DEL for non-EVPN VRF %u", zvrf_id(zvrf));
		return;
	}

	/* Locate VNI hash entry - expected to exist. */
	zevpn = zebra_evpn_lookup(vni);
	if (!zevpn) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug(
				"Failed to locate VNI hash for remote VTEP DEL, VNI %u",
				vni);
		return;
	}

	ifp = zevpn->binding->vxlan_if;
	if (!ifp) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("VNI %u hash %p doesn't have intf upon remote VTEP DEL",
				   zevpn->vni, zevpn);
		return;
	}
	zif = ifp->info;

	/* If down or not mapped to a bridge, we're done. */
	if (!if_is_operative(ifp) || !zif->brslave_info.br_if)
		return;

	/* If the remote VTEP does not exist, there's nothing more to
	 * do.
	 * Otherwise, uninstall any remote MACs pointing to this VTEP
	 * and then, the VTEP entry itself and remove it.
	 */
	zvtep = zebra_evpn_vtep_find(zevpn, vtep_ip);
	if (!zvtep)
		return;

	zvtep->gr_refresh_time = monotime(NULL);

	zebra_evpn_vtep_uninstall(zevpn, vtep_ip);
	zebra_evpn_vtep_del(zevpn, zvtep);
}

/*
 * Handle message from client to add a remote VTEP for an EVPN.
 */
void zebra_vxlan_remote_vtep_add(vrf_id_t vrf_id, vni_t vni, struct ipaddr *vtep_ip,
				 int flood_control)
{
	struct zebra_evpn *zevpn;
	struct interface *ifp;
	struct zebra_if *zif;
	struct zebra_vtep *zvtep;
	struct zebra_vrf *zvrf;

	if (!zebra_evpn_on()) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("%s: EVPN not enabled: can't process a VTEP ADD", __func__);
		return;
	}

	zvrf = zebra_vrf_lookup_by_id(vrf_id);
	if (!zvrf)
		return;

	if (!zebra_evpn_on_vrf(zvrf)) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("Can't process VTEP ADD for non-EVPN VRF %u", zvrf_id(zvrf));
		return;
	}

	/* Locate VNI hash entry - expected to exist. */
	zevpn = zebra_evpn_lookup(vni);
	if (!zevpn) {
		flog_err(
			EC_ZEBRA_VTEP_ADD_FAILED,
			"Failed to locate EVPN hash upon remote VTEP ADD, VNI %u",
			vni);
		return;
	}

	ifp = zevpn->binding->vxlan_if;
	if (!ifp) {
		flog_err(
			EC_ZEBRA_VTEP_ADD_FAILED,
			"VNI %u hash %p doesn't have intf upon remote VTEP ADD",
			zevpn->vni, zevpn);
		return;
	}

	zif = ifp->info;

	/* If down or not mapped to a bridge, we're done. */
	if (!if_is_operative(ifp) || !zif->brslave_info.br_if) {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("%s VNI %u VTEP %pIA ifp %s oper %u br_if %u skipping update",
				   __func__, zevpn->vni, vtep_ip, ifp->name, if_is_operative(ifp),
				   !zif->brslave_info.br_if);
		return;
	}

	zvtep = zebra_evpn_vtep_find(zevpn, vtep_ip);
	if (zvtep) {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("%s: VTEP %pIA already exists for VNI %u flood_control %d (received flood_control %d)",
				   __func__, vtep_ip, vni, zvtep->flood_control, flood_control);

		/* Refresh entry */
		zvtep->gr_refresh_time = monotime(NULL);

		/* If the remote VTEP already exists check if
		 * the flood mode has changed
		 */
		if (zvtep->flood_control != flood_control) {
			if (zvtep->flood_control == VXLAN_FLOOD_HEAD_END_REPL)
				/* old mode was head-end-replication but
				 * is no longer; get rid of the HER fdb
				 * entry installed before
				 */
				zebra_evpn_vtep_uninstall(zevpn, vtep_ip);
			zvtep->flood_control = flood_control;
			zebra_evpn_vtep_install(zevpn, zvtep);
		}
	} else {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("%s: VTEP %pIA does not exist for VNI %u flood_control %d, adding it",
				   __func__, vtep_ip, vni, flood_control);

		zvtep = zebra_evpn_vtep_add(zevpn, vtep_ip, flood_control);
		if (zvtep)
			zebra_evpn_vtep_install(zevpn, zvtep);
		else
			flog_err(EC_ZEBRA_VTEP_ADD_FAILED,
				 "Failed to add remote VTEP, VNI %u zevpn %p",
				 vni, zevpn);
	}
}

/*
 * Handle message from client to add a remote VTEP for an EVPN.
 */
void zebra_vxlan_remote_vtep_add_zapi(ZAPI_HANDLER_ARGS)
{
	struct stream *s;
	size_t start;
	vni_t vni;
	struct ipaddr vtep_ip;
	int flood_control;

	if (!zebra_evpn_on()) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("%s: EVPN not enabled yet we received a VTEP ADD zapi msg",
				   __func__);
		return;
	}

	if (!zebra_evpn_on_vrf(zvrf)) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("Recv VTEP ADD zapi for non-EVPN VRF %u", zvrf_id(zvrf));
		return;
	}

	s = msg;
	start = stream_get_getp(s);

	while (zebra_vxlan_zapi_more_records(s, start, hdr)) {
		/* Obtain each remote VTEP and process. */
		STREAM_GETL(s, vni);
		STREAM_GET_IPADDR(s, &vtep_ip);
		STREAM_GETL(s, flood_control);

		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("Recv VTEP ADD %pIA VNI %u flood %d from %s", &vtep_ip, vni,
				   flood_control, zebra_route_string(client->proto));

		frrtrace(3, frr_zebra, zebra_vxlan_remote_vtep_add, &vtep_ip, vni, flood_control);
		/* Enqueue for processing */
		zebra_rib_queue_evpn_rem_vtep_add(zvrf_id(zvrf), vni, &vtep_ip, flood_control,
						  client);
	}

stream_failure:
	return;
}

/*
 * Handle SVI interface going down.
 * SVI can be associated to either L3-VNI or L2-VNI.
 * For L2-VNI: At this point, this is a NOP since
 *	the kernel deletes the neighbor entries on this SVI (if any).
 *      We only need to update the vrf corresponding to zevpn.
 * For L3-VNI: L3-VNI is operationally down, update mac-ip routes and delete
 *	from bgp
 */
int zebra_vxlan_svi_down(struct interface *ifp, struct interface *link_if)
{
	struct zebra_l3vni *zl3vni = NULL;

	zl3vni = zl3vni_from_svi(ifp, link_if);
	if (zl3vni) {

		/* process l3-vni down */
		zebra_vxlan_process_l3vni_oper_down(zl3vni);

		/* remove association with svi-if */
		zevpn_set_svi(zl3vni->binding, NULL);
	} else {
		struct zebra_evpn *zevpn = NULL;

		/* Unlink the SVI from the access VLAN */
		zebra_evpn_acc_bd_svi_set(ifp->info, link_if->info, false);

		/* since we dont have svi corresponding to zevpn, we associate it
		 * to default vrf. Note: the corresponding neigh entries on the
		 * SVI would have already been deleted */
		zevpn = zebra_evpn_from_svi(ifp, link_if);

		/* off the SVI, update the tenant vrf in BGP */
		if (zevpn && zebra_evpn_svi_bind(zevpn, NULL) && zevpn->binding->vxlan_if &&
		    if_is_operative(zevpn->binding->vxlan_if))
			zebra_evpn_send_add_to_client(zevpn);
	}
	return 0;
}

/*
 * Handle SVI interface coming up.
 * SVI can be associated to L3-VNI (l3vni vxlan interface) or L2-VNI (l2-vni
 * vxlan intf).
 * For L2-VNI: we need to install any remote neighbors entries (used for
 * arp-suppression)
 * For L3-VNI: SVI will be used to get the rmac to be used with L3-VNI
 */
int zebra_vxlan_svi_up(struct interface *ifp, struct interface *link_if)
{
	struct zebra_evpn *zevpn = NULL;
	struct zebra_l3vni *zl3vni = NULL;

	zl3vni = zl3vni_from_svi(ifp, link_if);
	if (zl3vni) {
		/* associate with svi, and with the MAC-VLAN (VRR) interface on it */
		zevpn_set_svi(zl3vni->binding, ifp);
		zevpn_set_macvlan(zl3vni->binding, zl3vni_map_to_mac_vlan_if(zl3vni));
		zl3vni_svi_vrf_check(zl3vni);

		/* process oper-up */
		if (is_l3vni_oper_up(zl3vni))
			zebra_vxlan_process_l3vni_oper_up(zl3vni);
	} else {
		/* process SVI up for l2-vni */
		struct zebra_neigh *n;

		zevpn = zebra_evpn_from_svi(ifp, link_if);
		if (!zevpn)
			return 0;

		if (!zevpn->binding->vxlan_if) {
			if (IS_ZEBRA_DEBUG_VXLAN)
				zlog_debug("VNI %u hash %p doesn't have intf upon SVI up",
					   zevpn->vni, zevpn);
			return -1;
		}

		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug(
				"SVI %s(%u) VNI %u VRF %s is UP, installing neighbors",
				ifp->name, ifp->ifindex, zevpn->vni,
				ifp->vrf->name);

		/* update the vrf information for l2-vni and inform bgp */
		zebra_evpn_svi_bind(zevpn, ifp);
		if (if_is_operative(zevpn->binding->vxlan_if))
			zebra_evpn_send_add_to_client(zevpn);

		/* Install any remote neighbors for this VNI. */
		frr_each (zebra_neigh_db, zevpn->neigh_table, n)
			zebra_evpn_install_neigh_hash(zevpn, n);

		/* Link the SVI from the access VLAN */
		zebra_evpn_acc_bd_svi_set(ifp->info, link_if->info, true);
	}

	return 0;
}

bool zebra_vxlan_svi_l3vni_up(struct interface *svi)
{
	struct zebra_if *zif = svi->info;

	if (!zif || (!IS_ZEBRA_IF_VLAN(svi) && !IS_ZEBRA_IF_BRIDGE(svi)))
		return false;
	return is_l3vni_oper_up(zl3vni_from_svi(svi, svi_bridge(svi)));
}

void zebra_vxlan_svi_vrf_changed(struct interface *svi, bool was_up)
{
	struct zebra_if *zif = svi->info;
	struct zebra_l3vni *zl3vni;
	struct zebra_evpn *zevpn;

	if (!zif || (!IS_ZEBRA_IF_VLAN(svi) && !IS_ZEBRA_IF_BRIDGE(svi)))
		return;
	zl3vni = zl3vni_from_svi(svi, svi_bridge(svi));
	if (!zl3vni) {
		/* an L2VNI's tenant is its SVI's VRF, bgpd is told the new one */
		zevpn = zebra_evpn_from_svi(svi, svi_bridge(svi));
		if (zevpn && zevpn->binding->svi_if == svi && zebra_evpn_svi_bind(zevpn, svi) &&
		    zevpn->binding->vxlan_if && if_is_operative(zevpn->binding->vxlan_if))
			zebra_evpn_send_add_to_client(zevpn);
		return;
	}
	if (!zl3vni->binding->svi_if && if_is_operative(svi))
		zevpn_set_svi(zl3vni->binding, svi);
	/* the MAC-VLANs that qualify are those in the SVI's VRF */
	if (zl3vni->binding->svi_if == svi)
		zevpn_set_macvlan(zl3vni->binding, zl3vni_map_to_mac_vlan_if(zl3vni));
	zl3vni_svi_vrf_check(zl3vni);
	if (is_l3vni_oper_up(zl3vni)) {
		if (!was_up)
			zebra_vxlan_process_l3vni_oper_up(zl3vni);
	} else if (was_up)
		zebra_vxlan_process_l3vni_oper_down(zl3vni);
}

/*
 * The bridge an SVI svi belongs to: a bridge that is not VLAN-aware is its
 * own SVI, a VLAN device names its bridge as its link (as if_up() and
 * if_down() pass them to zebra_vxlan_svi_up() and zebra_vxlan_svi_down()).
 */
static struct interface *svi_bridge(struct interface *svi)
{
	struct zebra_if *zif = svi->info;

	assert(zif);
	if (IS_ZEBRA_IF_BRIDGE(svi))
		return svi;
	return zif->link;
}

/*
 * Handle MAC-VLAN interface going down.
 * L3VNI: When MAC-VLAN interface goes down,
 * find its associated SVI and update type2/type-5 routes
 * with SVI as RMAC
 */
void zebra_vxlan_macvlan_down(struct interface *ifp)
{
	struct zebra_l3vni *zl3vni = NULL;
	struct zebra_if *zif;
	struct interface *link_ifp;

	zif = ifp->info;
	assert(zif);
	link_ifp = zif->link;
	if (!link_ifp) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug(
				"macvlan parent link is not found. Parent index %d ifp %s",
				zif->link_ifindex,
				ifindex2ifname(zif->link_ifindex,
					       ifp->vrf->vrf_id));
		return;
	}

	zl3vni = zl3vni_from_svi(link_ifp, svi_bridge(link_ifp));
	if (zl3vni && zl3vni->binding->mac_vlan_if == ifp) {
		/* another MAC-VLAN of the SVI that is up keeps the anycast MAC */
		zevpn_set_macvlan(zl3vni->binding, zl3vni_map_to_mac_vlan_if(zl3vni));
		if (zl3vni->binding->mac_vlan_if == ifp)
			zevpn_set_macvlan(zl3vni->binding, NULL);
		if (is_l3vni_oper_up(zl3vni))
			zebra_vxlan_process_l3vni_oper_up(zl3vni);
	}
}

/*
 * Handle MAC-VLAN interface going up.
 * L3VNI: When MAC-VLAN interface comes up,
 * find its associated SVI and update type-2 routes
 * with MAC-VLAN's MAC as RMAC and for type-5 routes
 * use SVI's MAC as RMAC.
 */
void zebra_vxlan_macvlan_up(struct interface *ifp)
{
	struct zebra_l3vni *zl3vni = NULL;
	struct zebra_if *zif;
	struct interface *link_ifp;

	zif = ifp->info;
	assert(zif);

	link_ifp = zif->link;
	if (!link_ifp) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug(
				"macvlan parent link is not found. Parent index %d ifp %s",
				zif->link_ifindex,
				ifindex2ifname(zif->link_ifindex,
					       ifp->vrf->vrf_id));
		return;
	}

	zl3vni = zl3vni_from_svi(link_ifp, svi_bridge(link_ifp));
	/* only one in the SVI's VRF gives the anycast MAC */
	if (zl3vni && ifp->vrf == link_ifp->vrf) {
		/* associate with macvlan (VRR) interface */
		zevpn_set_macvlan(zl3vni->binding, ifp);

		/* process oper-up */
		if (is_l3vni_oper_up(zl3vni))
			zebra_vxlan_process_l3vni_oper_up(zl3vni);
	}
}

void zebra_vxlan_macvlan_vrf_changed(struct interface *ifp)
{
	struct zebra_if *zif = ifp->info;

	if (!zif || !IS_ZEBRA_IF_MACVLAN(ifp) || !zif->link)
		return;
	/* as if it went down and came up in its new VRF */
	zebra_vxlan_macvlan_down(ifp);
	if (if_is_operative(ifp))
		zebra_vxlan_macvlan_up(ifp);
}

static void zl3vni_ifp_ref_cleanup_cb(struct hash_bucket *bucket, void *arg)
{
	struct zebra_l3vni *zl3vni = bucket->data;
	const struct interface *ifp = arg;

	if (zl3vni->binding->vxlan_if == ifp)
		zevpn_set_vxlan(zl3vni->binding, NULL);
	if (zl3vni->binding->svi_if == ifp)
		zevpn_set_svi(zl3vni->binding, NULL);
	if (zl3vni->binding->mac_vlan_if == ifp)
		zevpn_set_macvlan(zl3vni->binding, NULL);
	if (zl3vni->binding->bridge_if == ifp) {
		zevpn_set_bridge(zl3vni->binding, NULL);
		zevpn_set_vid(zl3vni->binding, 0);
	}
}

static void zevpn_ifp_ref_cleanup_cb(struct hash_bucket *bucket, void *arg)
{
	struct zebra_evpn *zevpn = bucket->data;
	const struct interface *ifp = arg;

	if (zevpn->binding->vxlan_if == ifp)
		zevpn_set_vxlan(zevpn->binding, NULL);
	if (zevpn->binding->svi_if == ifp)
		zebra_evpn_svi_bind(zevpn, NULL);
	if (zevpn->binding->bridge_if == ifp) {
		zevpn_set_bridge(zevpn->binding, NULL);
		zevpn_set_vid(zevpn->binding, 0);
	}
}

void zebra_vxlan_if_ref_cleanup(struct interface *ifp)
{
	struct zebra_vrf *zvrf = zebra_vrf_get_evpn();

	if (zvrf && zvrf->evpn_table)
		hash_iterate(zvrf->evpn_table, zevpn_ifp_ref_cleanup_cb, ifp);

	if (zrouter.l3vni_table)
		hash_iterate(zrouter.l3vni_table, zl3vni_ifp_ref_cleanup_cb, ifp);
}

/*
 * prefix-routes-only changed on the VRF's L3VNI: take the new filter and
 * tell bgpd, which then advertises the MAC/IP routes of the linked L2VNIs
 * with or without the L3VNI's label and communities. A change together
 * with a new L3VNI is taken by zebra_vxlan_process_vrf_vni_cmd().
 */
void zebra_vxlan_vrf_vni_filter_set(struct zebra_vrf *zvrf, bool prefix_only)
{
	struct zebra_l3vni *zl3vni;

	if (!zvrf->l3vni)
		return;
	zl3vni = zl3vni_lookup(zvrf->l3vni);
	if (!zl3vni || !!CHECK_FLAG(zl3vni->filter, PREFIX_ROUTES_ONLY) == prefix_only)
		return;

	if (prefix_only)
		SET_FLAG(zl3vni->filter, PREFIX_ROUTES_ONLY);
	else
		UNSET_FLAG(zl3vni->filter, PREFIX_ROUTES_ONLY);

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("vrf %s L3VNI %u filter %s", zvrf_name(zvrf), zl3vni->vni,
			   prefix_only ? "prefix-routes-only" : "none");

	if (is_l3vni_oper_up(zl3vni))
		zl3vni_send_add_to_client(zl3vni);
}

void zebra_vxlan_process_vrf_vni_cmd(struct zebra_vrf *zvrf, vni_t vni,
				     int filter, int add)
{
	struct zebra_l3vni *zl3vni = NULL;
	struct zebra_vrf *zvrf_evpn = NULL;
	struct zebra_vxlan_vni *vnip = NULL;
	struct zebra_if *vxlan_if_zif = NULL;
	struct interface *br_if = NULL;

	zvrf_evpn = zebra_vrf_get_evpn();

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("vrf %s vni %u %s", zvrf_name(zvrf), vni,
			   add ? "ADD" : "DEL");

	if (add) {
		/* Remove L2VNI if present */
		zebra_vxlan_handle_vni_transition(zvrf, vni, add);

		/* add the L3-VNI to the global table */
		zl3vni = zl3vni_add(vni, zvrf_id(zvrf));

		/* associate the vrf with vni */
		zvrf->l3vni = vni;

		/* set the filter in l3vni to denote if we are using l3vni only
		 * for prefix routes
		 */
		if (filter)
			SET_FLAG(zl3vni->filter, PREFIX_ROUTES_ONLY);

		/* associate with vxlan-intf;
		 * we need to associate with the vxlan-intf first
		 */
		zevpn_set_vxlan(zl3vni->binding, zl3vni_map_to_vxlan_if(zl3vni));

		if (zl3vni->binding->vxlan_if)
			vxlan_if_zif = zl3vni->binding->vxlan_if->info;

		/* associate with corresponding SVI interface, we can associate
		 * with svi-if only after vxlan interface association is
		 * complete
		 */
		zl3vni_device_map(zl3vni);

		if (vxlan_if_zif) {
			vnip = zebra_vxlan_if_vni_find(vxlan_if_zif, vni);
			br_if = vxlan_if_zif->brslave_info.br_if;
		}

		if (vnip) {
			zevpn_set_vid(zl3vni->binding, vnip->access_vlan);

			/*
			 * Re-establish VLAN<->VxLAN reference for L3-VNI.
			 * This is needed when transitioning from L2-VNI back to
			 * L3-VNI (e.g., "no vni X" followed by "vni X"), as the
			 * reference was dropped during the L3->L2 transition by
			 * zebra_vxlan_if_vni_remove(). This call increments the
			 * reference count to maintain proper VLAN association.
			 * Note: zebra_evpn_vl_vxl_ref() is idempotent and safely
			 * handles duplicate calls for the same VNI.
			 */
			if (vxlan_if_zif)
				zebra_evpn_vl_vxl_ref(vnip->access_vlan, vnip->vni, vxlan_if_zif);
		}

		if (br_if)
			zl3vni_bridge_if_set(zl3vni, br_if, true);

		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("%s: l3vni %u svi_if %s mac_vlan_if %s", __func__, vni,
				   zl3vni->binding->svi_if ? zl3vni->binding->svi_if->name : "NIL",
				   zl3vni->binding->mac_vlan_if ? zl3vni->binding->mac_vlan_if->name
								: "NIL");

		/* formulate l2vni list */
		hash_iterate(zvrf_evpn->evpn_table, zevpn_add_to_l3vni_list,
			     zl3vni);

		if (is_l3vni_oper_up(zl3vni))
			zebra_vxlan_process_l3vni_oper_up(zl3vni);

	} else {
		zl3vni = zl3vni_lookup(vni);
		assert(zl3vni);

		zebra_vxlan_process_l3vni_oper_down(zl3vni);

		struct l3vni_walk_ctx wctx;
		struct zebra_neigh *n;

		wctx.zl3vni = zl3vni;
		wctx.gr_stale_cleanup = false;
		wctx.gr_cleanup_time = 0;

		/* delete and uninstall all rmacs */
		hash_iterate(zl3vni->rmac_table, zl3vni_del_rmac_hash_entry, &wctx);

		/* delete and uninstall all next-hops */
		frr_each_safe (zebra_neigh_db, zl3vni->nh_table, n)
			zl3vni_del_nh_hash_entry(&wctx, n);

		zvrf->l3vni = 0;
		zl3vni_del(zl3vni);

		/* Add L2VNI for this VNI */
		zebra_vxlan_handle_vni_transition(zvrf, vni, add);
	}
}

int zebra_vxlan_vrf_enable(struct zebra_vrf *zvrf)
{
	struct zebra_l3vni *zl3vni = NULL;

	if (zvrf->l3vni)
		zl3vni = zl3vni_lookup(zvrf->l3vni);
	if (!zl3vni)
		return 0;

	zl3vni->vrf_id = zvrf_id(zvrf);
	zl3vni_svi_vrf_check(zl3vni);
	if (is_l3vni_oper_up(zl3vni))
		zebra_vxlan_process_l3vni_oper_up(zl3vni);
	return 0;
}

int zebra_vxlan_vrf_disable(struct zebra_vrf *zvrf)
{
	struct zebra_l3vni *zl3vni = NULL;
	struct l3vni_walk_ctx wctx;
	struct zebra_neigh *n;

	if (zvrf->l3vni)
		zl3vni = zl3vni_lookup(zvrf->l3vni);
	if (!zl3vni)
		return 0;

	zebra_vxlan_process_l3vni_oper_down(zl3vni);

	wctx.zl3vni = zl3vni;
	wctx.gr_stale_cleanup = false;
	wctx.gr_cleanup_time = 0;

	/* delete and uninstall all rmacs */
	hash_iterate(zl3vni->rmac_table, zl3vni_del_rmac_hash_entry, &wctx);
	/* delete and uninstall all next-hops */
	frr_each_safe (zebra_neigh_db, zl3vni->nh_table, n)
		zl3vni_del_nh_hash_entry(&wctx, n);

	zl3vni->vrf_id = VRF_UNKNOWN;

	return 0;
}

int zebra_vxlan_vrf_delete(struct zebra_vrf *zvrf)
{
	struct zebra_l3vni *zl3vni = NULL;
	vni_t vni;

	/* its L3VNI goes with it, a VRF of the name realizes again */
	zevpn_l3_remove(&zevpn_realized_l3vnis, zvrf_name(zvrf));

	if (zvrf->l3vni)
		zl3vni = zl3vni_lookup(zvrf->l3vni);
	if (!zl3vni)
		return 0;

	vni = zl3vni->vni;
	zl3vni_del(zl3vni);

	if (!zrouter.in_shutdown)
		zebra_vxlan_handle_vni_transition(zvrf, vni, 0);

	return 0;
}

/*
 * Handle message from client to specify the flooding mechanism for
 * BUM packets. The default is to do head-end (ingress) replication
 * and the other supported option is to disable it. This applies to
 * all BUM traffic and disabling it applies to both the transmit and
 * receive direction.
 */
void zebra_vxlan_flood_control(ZAPI_HANDLER_ARGS)
{
	struct stream *s;
	vni_t vni = 0;
	enum vxlan_flood_control flood_ctrl;
	void *args[2];

	/* a model bgpd's flooding comes from frr-services */
	if (zevpn_mode == ZAPI_EVPN_MODE_MODEL) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("VXLAN_FLOOD_CONTROL from %s ignored, EVPN mode model",
				   zebra_route_string(client->proto));
		return;
	}

	if (!zebra_evpn_on_vrf(zvrf)) {
		flog_err(EC_ZEBRA_VXLAN_FLOOD_CONTROL_NON_EVPN,
			 "EVPN flood control for non-EVPN VRF %u", zvrf_id(zvrf));
		return;
	}

	s = msg;
	STREAM_GETC(s, flood_ctrl);
	STREAM_GETL(s, vni);

	if (vni == VNI_MAX) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("EVPN flood control %u, currently %u", flood_ctrl,
				   zvrf->vxlan_flood_ctrl);

		zvrf->vxlan_flood_ctrl = flood_ctrl;
	} else {
		/* A per-VNI mode only applies to its VNI: the global mode stays
		 * for the other VNIs.  bgpd sends it again when the VNI comes up.
		 */
		struct zebra_evpn *zevpn = zebra_evpn_lookup(vni);

		if (!zevpn) {
			if (IS_ZEBRA_DEBUG_VXLAN)
				zlog_debug("EVPN flood control for unknown VNI %u", vni);
			return;
		}

		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("EVPN flood control %u for VNI %u, currently %u", flood_ctrl,
				   vni, zevpn->flood_ctrl);

		zevpn->flood_ctrl = flood_ctrl;
	}

	args[0] = &vni;
	args[1] = zvrf;

	/* Install or uninstall flood entries corresponding to
	 * remote VTEPs.
	 */
	hash_iterate(zvrf->evpn_table,
		     (void (*)(struct hash_bucket *, void *))zebra_evpn_handle_flooding_remote_vteps,
		     args);

stream_failure:
	return;
}

/*
 * Handle message from client to enable/disable advertisement of the SVI
 * subnet
 */
void zebra_vxlan_advertise_subnet(ZAPI_HANDLER_ARGS)
{
	struct stream *s;
	int advertise;
	vni_t vni = 0;
	struct zebra_evpn *zevpn = NULL;

	/* a model bgpd's subnet advertisement comes from frr-services */
	if (zevpn_mode == ZAPI_EVPN_MODE_MODEL) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("ADVERTISE_SUBNET from %s ignored, EVPN mode model",
				   zebra_route_string(client->proto));
		return;
	}

	if (!zebra_evpn_on_vrf(zvrf)) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("EVPN GW-MACIP Adv for non-EVPN VRF %u", zvrf_id(zvrf));
		return;
	}

	s = msg;
	STREAM_GETC(s, advertise);
	STREAM_GETL(s, vni);

	zevpn = zebra_evpn_lookup(vni);
	if (!zevpn)
		return;

	if (zevpn->advertise_subnet == advertise)
		return;

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("EVPN subnet Adv %s on VNI %d, currently %s",
			   advertise ? "enabled" : "disabled", vni,
			   zevpn->advertise_subnet ? "enabled" : "disabled");


	zevpn->advertise_subnet = advertise;
	zebra_evpn_subnets_sync(zevpn);

stream_failure:
	return;
}

/*
 * Handle message from client to learn (or stop learning) about VNIs and MACs.
 * When enabled, the VNI hash table will be built and MAC FDB table read;
 * when disabled, the entries should be deleted and remote VTEPs and MACs
 * uninstalled from the kernel.
 * This also informs the setting for BUM handling at the time this change
 * occurs; it is relevant only when specifying "learn".
 */
/*
 * EVPN_REPLAY_DONE, body: uint8 complete, uint8 scope, uint32 vni (0 for scope all), uint8
 * ready (0: EVPN is off for the client, the request is kept and read when
 * it goes on), uint32 the request's id (0: a replay nobody asked for). The
 * message's VRF is the EVPN VRF the answer is about (struct
 * zevpn_full_done): that of the read, not the one EVPN runs in now. A
 * DONE waits for the advertisement engine (the IRB routes and holds the
 * replay queued) to be idle: it follows that work. It goes only to the
 * session that asked (zevpn_book_take_dones()).
 */
static void zevpn_dones_flush(void)
{
	struct zserv *client;
	struct zevpn_full_done *dones, *done;
	struct stream *s;

	if (!darr_len(zevpn_full.dones) || !zebra_evpn_adv_idle())
		return;
	client = zserv_find_client(ZEBRA_ROUTE_BGP, 0);
	dones = zevpn_book_take_dones(&zevpn_full, client);
	darr_foreach_p (dones, done) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("Send EVPN_REPLAY_DONE scope %s VNI %u%s%s vrf %u id %u to %s",
				   zevpn_scope2str(done->scope), done->vni,
				   done->complete ? "" : " (incomplete)",
				   done->ready ? "" : " (not ready)", done->vrf_id, done->id,
				   zebra_route_string(client->proto));
		s = stream_new(ZEBRA_SMALL_PACKET_SIZE);
		zclient_create_header(s, ZEBRA_EVPN_REPLAY_DONE, done->vrf_id);
		stream_putc(s, done->complete);
		stream_putc(s, done->scope);
		stream_putl(s, done->vni);
		stream_putc(s, done->ready);
		stream_putl(s, done->id);
		stream_putw_at(s, 0, stream_get_endp(s));
		zserv_send_message(client, s);
	}
	darr_free(dones);
}

/*
 * The DONE of a request of client, answered from the EVPN VRF zvrf, sent
 * behind the IRB work queued before it.
 */
static void zevpn_replay_done_send(const void *client, bool complete, uint8_t scope, vni_t vni,
				   bool ready, uint32_t id, struct zebra_vrf *zvrf)
{
	zevpn_book_done(&zevpn_full, &(struct zevpn_full_done){
					     .complete = complete,
					     .scope = scope,
					     .vni = vni,
					     .ready = ready,
					     .id = id,
					     .vrf_id = zvrf_id(zvrf),
					     .client = client,
				     });
	zevpn_dones_flush();
}

/*
 * One kernel read (FDB or neighbors) of the running full read, carrying
 * the read's number: its end counts for that read only.
 */
static void zevpn_full_read(enum dplane_op_e op)
{
	uint32_t read = zevpn_book_read_id(&zevpn_full);
	enum zebra_dplane_result res;

	if (op == DPLANE_OP_FDB_READ)
		res = dplane_fdb_read(zebra_ns_get(), read);
	else
		res = dplane_neigh_read(zebra_ns_get(), read);
	zevpn_book_read_sent(&zevpn_full, res != ZEBRA_DPLANE_REQUEST_FAILURE);
}

/* zebra_vxlan_evpn_replay_reads_fail() */
static bool zevpn_reads_fail;

void zebra_vxlan_evpn_replay_reads_fail(bool fail)
{
	zevpn_reads_fail = fail;
}

void zebra_vxlan_evpn_replay_read_done(const struct zebra_dplane_ctx *ctx)
{
	enum dplane_op_e op = dplane_ctx_get_op(ctx);
	bool ok = dplane_ctx_get_status(ctx) == ZEBRA_DPLANE_REQUEST_SUCCESS && !zevpn_reads_fail;
	struct zebra_vrf *zvrf;

	/* the read's own result comes after the entries it produced */
	switch (zevpn_book_read_done(&zevpn_full, dplane_ctx_get_evpn_replay_read(ctx), ok)) {
	case ZEVPN_BOOK_READ_OTHER:
		return;
	case ZEVPN_BOOK_READ_OK:
		break;
	case ZEVPN_BOOK_READ_RETRY:
		zevpn_full_read(op);
		break;
	case ZEVPN_BOOK_READ_FAILED:
		zlog_warn("EVPN replay: %s failed, BGP keeps the local MACs and neighbors it has",
			  dplane_op2str(op));
		break;
	}
	zvrf = zebra_vrf_get_evpn();
	if (zvrf && zevpn_book_reads_done(&zevpn_full))
		zevpn_full_done(zvrf);
}

/*
 * Echo BGP's EVPN_REPLAY_SYNC once nothing it caused is pending: zebra
 * answers its messages in order, so the echo follows the replies to the
 * policies BGP sent before it (advertise-subnet), and the IRB routes go
 * out from the advertisement pass, which must have run on the initial
 * configuration from mgmtd (an empty pass before it proves nothing). The
 * echo, body uint32 the SYNC's id, goes only to the session that asked
 * (zevpn_book_take_sync()): it lets that session sweep.
 */
void zebra_vxlan_evpn_replay_sync_flush(void)
{
	struct zebra_vrf *zvrf;
	struct zserv *client;
	struct stream *s;
	uint32_t id;

	/* the replays asked before the configuration was read */
	zevpn_replays_flush();
	/* the DONEs that waited for the IRB work */
	zevpn_dones_flush();
	zvrf = zebra_vrf_get_evpn();
	if (!zvrf || !darr_len(zevpn_full.syncs) || !zrouter.mgmt_config_ready ||
	    !zebra_evpn_adv_idle())
		return;
	client = zserv_find_client(ZEBRA_ROUTE_BGP, 0);
	if (!zevpn_book_take_sync(&zevpn_full, client, &id))
		return;
	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("Send EVPN_REPLAY_SYNC id %u to %s", id,
			   zebra_route_string(client->proto));
	s = stream_new(ZEBRA_SMALL_PACKET_SIZE);
	zclient_create_header(s, ZEBRA_EVPN_REPLAY_SYNC, zvrf_id(zvrf));
	stream_putl(s, id);
	stream_putw_at(s, 0, stream_get_endp(s));
	zserv_send_message(client, s);
}

/* EVPN_REPLAY_SYNC, body: uint32 its id (0 from a bgpd that sends none) */
void zebra_vxlan_evpn_replay_sync(ZAPI_HANDLER_ARGS)
{
	uint32_t id = 0;

	if (!zebra_evpn_on_vrf(zvrf))
		return;
	if (STREAM_READABLE(msg) >= sizeof(uint32_t))
		STREAM_GETL(msg, id);
	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("Recv EVPN_REPLAY_SYNC id %u from %s", id,
			   zebra_route_string(client->proto));
	zevpn_book_sync(&zevpn_full, client, id);
	zebra_vxlan_evpn_replay_sync_flush();

stream_failure:
	return;
}

/* The classic flag: advertise-all-vni of the EVPN VRF, read unless in model mode. */
static bool zebra_evpn_classic(void)
{
	struct zebra_vrf *zvrf = zebra_vrf_get_evpn();

	return zevpn_mode != ZAPI_EVPN_MODE_MODEL && zvrf && zvrf->advertise_all_vni;
}

/*
 * The EVPN VRF model mode wants: the VRF of the declared underlay while it
 * is active, NULL while it is not (deleted, or not created yet).
 */
static struct zebra_vrf *zevpn_underlay_zvrf(void)
{
	struct vrf *vrf = vrf_lookup_by_name(zevpn_declared_underlay);

	return vrf && vrf_is_enabled(vrf) ? vrf->info : NULL;
}

bool zebra_evpn_on(void)
{
	/* model mode: a declared domain whose underlay VRF is active */
	if (zevpn_mode == ZAPI_EVPN_MODE_MODEL)
		return zevpn_declared_domain && zevpn_underlay_zvrf();
	return zebra_evpn_classic();
}

bool zebra_evpn_on_vrf(const struct zebra_vrf *zvrf)
{
	return zebra_evpn_on() && zvrf == zrouter.evpn_vrf;
}

void zebra_evpn_off_reason(struct zebra_evpn_why *why)
{
	/* the value, once: a listed VRF that holds it now holds no ended data */
	const struct zebra_vrf *selected = zrouter.evpn_vrf;

	*why = (struct zebra_evpn_why){
		.model = zevpn_mode == ZAPI_EVPN_MODE_MODEL,
		.mode = zevpn_mode2str(zevpn_mode),
	};
	if (selected) {
		why->vrf = vrf_lookup_by_info(selected);
		why->selection = why->vrf ? ZEBRA_EVPN_SEL_LIVE : ZEBRA_EVPN_SEL_UNLISTED;
	}
	if (why->selection == ZEBRA_EVPN_SEL_UNLISTED) {
		why->reason = "EVPN VRF not listed";
		return;
	}
	why->on = zebra_evpn_on();
	if (why->on)
		return;
	if (!zevpn_declared_domain)
		why->reason = "no domain";
	else if (zevpn_mode == ZAPI_EVPN_MODE_UNSET)
		why->reason = "mode unset";
	else if (zevpn_mode == ZAPI_EVPN_MODE_CLASSIC)
		why->reason = "mode classic";
	else if (!zevpn_underlay_zvrf())
		why->reason = "underlay VRF not active";
	else
		why->reason = "unknown";
}

/*
 * The client of zebra's EVPN messages: bgpd's asynchronous session of
 * instance 0 (zserv_find_client(ZEBRA_ROUTE_BGP, 0)), which gets the
 * VNIs, the MACs and the replay answers. Only it states the EVPN mode and
 * asks for replays: a bgpd -I N or the synchronous label-manager session
 * cannot switch what another receives.
 */
static bool zevpn_client_owns(const struct zserv *client)
{
	return zebra_evpn_owner(client->proto, client->instance) &&
	       client == zserv_find_client(ZEBRA_ROUTE_BGP, 0);
}

/* the protocol and instance whose EVPN state zebra holds: bgpd's instance 0 */
bool zebra_evpn_owner(uint8_t proto, unsigned short instance)
{
	return proto == ZEBRA_ROUTE_BGP && !instance;
}

static int zevpn_vni_cmp(const void *a, const void *b)
{
	const vni_t *x = a, *y = b;

	return numcmp(*x, *y);
}

/* the bridge domain's declaration of vni, NULL if none */
static const struct zebra_evpn_bd_decl *zevpn_bd_decl(vni_t vni)
{
	struct zebra_evpn_bd_decl key = { .vni = vni };

	if (!darr_len(zevpn_declared_bds))
		return NULL;
	return bsearch(&key, zevpn_declared_bds, darr_len(zevpn_declared_bds),
		       sizeof(*zevpn_declared_bds), zevpn_vni_cmp);
}

static bool zevpn_vni_declared(vni_t vni)
{
	return zevpn_bd_decl(vni) != NULL;
}

bool zebra_evpn_vni_admitted(vni_t vni)
{
	if (!zebra_evpn_on())
		return false;
	if (zevpn_mode != ZAPI_EVPN_MODE_MODEL)
		return true;
	return zevpn_declared_enabled && zevpn_vni_declared(vni);
}

static const char *zevpn_mode2str(enum zapi_evpn_mode mode)
{
	switch (mode) {
	case ZAPI_EVPN_MODE_CLASSIC:
		return "classic";
	case ZAPI_EVPN_MODE_MODEL:
		return "model";
	case ZAPI_EVPN_MODE_UNSET:
		break;
	}
	return "unset";
}

static const char *zevpn_scope2str(uint8_t scope)
{
	switch (scope) {
	case ZAPI_EVPN_REPLAY_ALL:
		return "all";
	case ZAPI_EVPN_REPLAY_L2VNI:
		return "l2vni";
	case ZAPI_EVPN_REPLAY_IPVRF:
		return "ip-vrf";
	}
	return "invalid";
}

static void zevpn_collect(struct hash_bucket *bucket, void *arg)
{
	struct zebra_evpn ***zevpns = arg;

	*darr_append(*zevpns) = bucket->data;
}

static void zevpn_send_del_all(struct hash_bucket *bucket, void *arg)
{
	zebra_evpn_send_del_to_client(bucket->data);
}

/*
 * Retire one zevpn, as for a delete of its device
 * (zebra_vxlan_if_del_vni()): off its SVI, withdrawn from the client, its
 * MACs, neighbors and VTEPs gone, then freed. The VXLAN device keeps the
 * VNI: a later admission makes it again.
 */
static void zevpn_retire(struct zebra_evpn *zevpn, const char *why)
{
	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("L2-VNI %u %s, retired", zevpn->vni, why);
	zebra_evpn_svi_bind(zevpn, NULL);
	zebra_evpn_send_del_to_client(zevpn);
	/* the one destructor */
	zevpn_destroy(zevpn);
}

/*
 * Retire the zevpns of the VNIs not admitted (a no-op in classic mode,
 * which admits every VNI while EVPN is on), and with reowned those whose
 * bridge domain the last commit changed (the client sees the delete, then
 * the add of the new owner).
 */
static void zevpn_retire_unadmitted(struct zebra_vrf *zvrf, bool reowned)
{
	struct zebra_evpn **zevpns = NULL, **zevpnp;
	bool moved;

	hash_iterate(zvrf->evpn_table, zevpn_collect, &zevpns);
	darr_foreach_p (zevpns, zevpnp) {
		struct zebra_evpn *zevpn = *zevpnp;

		/* zevpn_reowned is in the order of the declarations: by VNI */
		moved = reowned && darr_len(zevpn_reowned) &&
			bsearch(&zevpn->vni, zevpn_reowned, darr_len(zevpn_reowned),
				sizeof(*zevpn_reowned), zevpn_vni_cmp);
		if (!zebra_evpn_vni_admitted(zevpn->vni))
			zevpn_retire(zevpn, "is not admitted");
		else if (moved)
			zevpn_retire(zevpn, "has a new owner");
	}
	darr_free(zevpns);
}

static void zevpn_subnets_resend_one(struct hash_bucket *bucket, void *arg)
{
	zebra_evpn_subnets_resend(bucket->data);
}

/*
 * The full read, scope all: what setting the classic flag does, the
 * admitted VNIs (made where missing) and the L3VNIs, the ESs, the subnet
 * prefixes each VNI holds (the whole set: a difference would send
 * nothing), the local MACs and neighbors from a full read of the kernel's
 * tables, then zevpn_full_done(). One read at a time.
 */
static void zevpn_full_run(struct zebra_vrf *zvrf)
{
	/* the VNI and ES adds of this read go out from here */
	zevpn_book_begin(&zevpn_full, zserv_find_client(ZEBRA_ROUTE_BGP, 0), zvrf_id(zvrf));

	/* Build EVPN hash table and inform BGP. */
	zevpn_build_hash_table(true /* replay */);

	/* Replay ESs after VNIs so ES-EVIs can resolve their VNI. */
	zebra_evpn_es_send_all_to_client(true /* add */);

	hash_iterate(zvrf->evpn_table, zevpn_subnets_resend_one, NULL);

	/*
	 * The local MACs and neighbors come from a full read of the
	 * kernel's tables. BGP learns that the replay is complete
	 * once both are processed.
	 */
	zevpn_full_read(DPLANE_OP_FDB_READ);
	zevpn_full_read(DPLANE_OP_NEIGH_READ);
	if (zevpn_book_reads_done(&zevpn_full))
		zevpn_full_done(zvrf);
}

/*
 * The read ended: the DONEs of the requests it answers, then one more read
 * where requests wait for a later one.
 */
static void zevpn_full_done(struct zebra_vrf *zvrf)
{
	bool more = zevpn_book_end(&zevpn_full);

	zevpn_dones_flush();
	if (more)
		zevpn_full_run(zvrf);
}

/*
 * The replay nobody asked for that EVPN going on starts (as the classic
 * flag set does), for client: the session that gets zebra's EVPN messages,
 * answered with id 0. The requests kept while EVPN was off join it. A read
 * that runs has sent its adds before this, so one more follows it.
 */
static void zebra_evpn_replay_all(struct zebra_vrf *zvrf, struct zserv *client)
{
	if (zevpn_book_start(&zevpn_full, client, zevpn_book_stamp(&zevpn_full)))
		zevpn_full_run(zvrf);
}

/*
 * A ZEBRA_EVPN_REPLAY request is kept until zebra has read its
 * configuration (zrouter.mgmt_config_ready), as the EVPN_REPLAY_SYNC echo
 * is: the state replayed before it is not the configured one.
 */
static bool zevpn_replay_all_pending(void)
{
	const struct zevpn_full_req *req;

	darr_foreach_p (zevpn_full.held, req)
		if (req->scope == ZAPI_EVPN_REPLAY_ALL)
			return true;
	return false;
}

/*
 * Scope IP-VRF: the L3VNI of the VRF named (by name: a VRF id may be
 * reused) if its VNI is the one asked (0: any), it is admitted and oper
 * up, then the subnet prefixes of every L2VNI linked to it.
 */
static void zevpn_replay_ipvrf(const struct zevpn_full_req *req)
{
	struct vrf *vrf = vrf_lookup_by_name(req->vrf);
	struct zebra_vrf *tvrf = vrf ? vrf->info : NULL;
	struct zebra_l3vni *zl3vni = NULL;
	struct zebra_evpn *zevpn;
	struct listnode *node;

	if (zebra_evpn_on() && tvrf && tvrf->l3vni)
		zl3vni = zl3vni_lookup(tvrf->l3vni);
	if (!zl3vni || (req->vni && zl3vni->vni != req->vni) ||
	    !zebra_evpn_l3vni_admitted(zl3vni->vni) || !is_l3vni_oper_up(zl3vni))
		return;
	zl3vni_send_add_to_client(zl3vni);
	for (ALL_LIST_ELEMENTS_RO(zl3vni->l2vnis, node, zevpn))
		zebra_evpn_subnets_resend(zevpn);
}

/*
 * Answer one request. Scope all: the full
 * read if EVPN is on (joined to one that runs); if it is off a DONE "not
 * ready" at once, and the request kept until EVPN goes on. An object:
 * what zebra's tables hold for it, then its DONE behind the IRB work it
 * queued; an object not admitted or absent gets the DONE alone.
 */
static void zevpn_replay_answer(const struct zevpn_full_req *req)
{
	struct zebra_vrf *zvrf = zebra_vrf_get_evpn();
	struct zebra_evpn *zevpn = NULL;

	switch (req->scope) {
	case ZAPI_EVPN_REPLAY_ALL:
		if (!zebra_evpn_on()) {
			if (IS_ZEBRA_DEBUG_VXLAN)
				zlog_debug("EVPN replay: EVPN is off, kept until it goes on");
			zevpn_book_park(&zevpn_full, req->id, req->client, zvrf_id(zvrf));
			zevpn_dones_flush();
			return;
		}
		/*
		 * Joins a read that runs only if that read sent its adds
		 * after the request came, else one more read follows: the
		 * requester may have dropped the adds it got before it asked.
		 */
		if (!zevpn_full.running)
			zevpn_retire_unadmitted(zvrf, false);
		if (zevpn_book_request(&zevpn_full, req->id, req->client, req->stamp))
			zevpn_full_run(zvrf);
		return;
	case ZAPI_EVPN_REPLAY_L2VNI:
		if (zebra_evpn_vni_admitted(req->vni))
			zevpn = zebra_evpn_lookup(req->vni);
		if (zevpn)
			zebra_evpn_replay_to_client(zevpn);
		break;
	case ZAPI_EVPN_REPLAY_IPVRF:
		zevpn_replay_ipvrf(req);
		break;
	}
	zevpn_replay_done_send(req->client, true, req->scope, req->vni, zebra_evpn_on(), req->id,
			       zvrf);
}

/*
 * Answer the requests kept while the configuration was not read: those of
 * the session that gets zebra's EVPN messages now, none of a session gone
 * since.
 */
static void zevpn_replays_flush(void)
{
	struct zevpn_full_req *reqs, *req;

	if (!zrouter.mgmt_config_ready || !darr_len(zevpn_full.held))
		return;
	reqs = zevpn_book_take_held(&zevpn_full, zserv_find_client(ZEBRA_ROUTE_BGP, 0));
	darr_foreach_p (reqs, req)
		zevpn_replay_answer(req);
	darr_free(reqs);
}

/*
 * The full read stops, EVPN went off: its waiting requests are answered
 * "not ready" and kept, no SYNC is echoed. Its kernel reads still in
 * flight end unseen: they carry its number.
 */
static void zevpn_full_abort(void)
{
	zevpn_book_abort(&zevpn_full);
	zevpn_dones_flush();
}

/*
 * EVPN of a model bgpd went off (or its EVPN VRF moves): every VNI
 * withdrawn from the client, which did not ask for it, then cleaned up as
 * classic mode does when the flag is cleared, the ESs deleted at the
 * client, the L3VNIs cleaned up, no EVPN VRF.
 */
static void zevpn_went_off(struct zebra_vrf *zvrf)
{
	zevpn_full_abort();

	hash_iterate(zvrf->evpn_table, zevpn_send_del_all, NULL);

	/* Cleanup VTEPs for all EVPNs - uninstall from
	 * kernel and free entries.
	 */
	hash_iterate(zvrf->evpn_table, zebra_evpn_vxlan_cleanup_all, zvrf);

	/* Delete all ESs in BGP */
	zebra_evpn_es_send_all_to_client(false /* add */);

	/* cleanup all l3vnis */
	hash_iterate(zrouter.l3vni_table, zl3vni_cleanup_all, NULL);

	/* Mark as "no EVPN VRF" */
	zevpn_evpn_vrf_set(NULL);
}

/*
 * The transition of EVPN on, of the admitted VNIs and of the L3VNIs
 * outside the classic handler: a commit of frr-services (replay true)
 * or a change of the mode (replay false: the bgpd that stated the mode
 * asks for the full replay itself; a request kept while EVPN was off is
 * read now). was_on is zebra_evpn_on() before the change.
 * - Went off, or on in another VRF than the declared underlay's (a
 *   classic EVPN instance in a VRF, or the underlay that moved, or whose
 *   VRF went): zevpn_went_off() of the EVPN VRF, nothing while
 *   there is none.
 * - The L3VNIs of the mode's owner realized, the others taken back, the
 *   model settings applied (flooding, subnet advertisement and DAD from
 *   the tree).
 * - Went on: the EVPN VRF is the underlay's VRF, the zevpns of VNIs not
 *   admitted are retired; with replay, or a kept request, the full read.
 * - Stayed on: the VNIs not admitted or with a new owner are retired,
 *   those admitted since are made and announced with their own read
 *   (zevpn_build_hash_table()).
 */
static void zebra_evpn_model_change(bool was_on, bool replay)
{
	struct zebra_vrf *def = zevpn_underlay_zvrf();
	struct zebra_vrf *zvrf = zrouter.evpn_vrf;
	bool on = zebra_evpn_on();
	bool live = on && def && def->evpn_table;

	/*
	 * In model mode the EVPN VRF is the declared underlay's: an EVPN VRF
	 * elsewhere (classic's, in a VRF, or an underlay the declaration left)
	 * ends with the objects it holds before the EVPN VRF changes,
	 * whatever its flag says now: a GR-less disconnect clears the flag
	 * and keeps the local EVPNs.
	 */
	if (zvrf &&
	    ((was_on && !on) || (zvrf != def && (was_on || zevpn_mode == ZAPI_EVPN_MODE_MODEL)))) {
		zevpn_went_off(zvrf);
		was_on = false;
	}
	if (live && !was_on)
		zevpn_evpn_vrf_set(def);
	zebra_evpn_l3vni_reconcile();
	zevpn_model_settings_apply();
	if (!live) {
		darr_reset(zevpn_reowned);
		return;
	}
	if (!was_on) {
		zevpn_retire_unadmitted(def, false);
		darr_reset(zevpn_reowned);
		if ((replay && !zevpn_replay_all_pending()) || darr_len(zevpn_full.parked))
			zebra_evpn_replay_all(def, zserv_find_client(ZEBRA_ROUTE_BGP, 0));
		return;
	}
	zevpn_retire_unadmitted(def, true);
	darr_reset(zevpn_reowned);
	zevpn_build_hash_table(false /* replay */);
}

/* One zevpn's model settings; its flood entries follow a change (args as zevpn_model_settings_apply()). */
static void zevpn_model_settings_one(struct hash_bucket *bucket, void *arg)
{
	struct zebra_evpn *zevpn = bucket->data;
	bool head_end = zebra_evpn_flooding_head_end(zevpn);
	bool global_changed = *(bool *)((void **)arg)[2];

	zebra_evpn_model_vni_settings(zevpn);
	/* the l3vpn's VRF may have changed: the membership follows */
	zebra_evpn_l3vni_membership_sync(zevpn);
	/* the setting or the l3vpn's VRF may have changed, a sync sends only changes */
	zebra_evpn_subnets_sync(zevpn);
	if (global_changed || head_end != zebra_evpn_flooding_head_end(zevpn))
		zebra_evpn_handle_flooding_remote_vteps(bucket, arg);
}

void zebra_evpn_model_vni_settings(struct zebra_evpn *zevpn)
{
	const struct zebra_evpn_bd_decl *bd;

	if (zevpn_mode != ZAPI_EVPN_MODE_MODEL)
		return;
	bd = zevpn_bd_decl(zevpn->vni);
	zevpn->flood_ctrl = bd && bd->flood_disable ? VXLAN_FLOOD_DISABLED
						    : VXLAN_FLOOD_INHERIT_GLOBAL;
	zevpn->advertise_subnet = bd && bd->subnet;
}

bool zebra_evpn_in_owner_vrf(const struct zebra_evpn *zevpn)
{
	const struct zebra_evpn_bd_decl *bd;
	struct vrf *vrf;

	if (zevpn_mode != ZAPI_EVPN_MODE_MODEL)
		return true;
	bd = zevpn_bd_decl(zevpn->vni);
	vrf = vrf_lookup_by_id(zevpn->vrf_id);
	return bd && vrf && strmatch(vrf->name, bd->vrf);
}

/*
 * In model mode zebra takes flooding, subnet advertisement and DAD from
 * the tree (resolved by zebra_services_resolve), never from bgpd's messages: the global
 * flooding is head-end replication, a bridge domain's disable overrides
 * it per VNI; DAD as one set on the EVPN VRF.
 */
static void zevpn_model_settings_apply(void)
{
	struct zebra_vrf *zvrf = zrouter.evpn_vrf;
	const struct zsvc_dad *dad = &zevpn_declared_dad;
	vni_t all = VNI_MAX;
	bool global_changed;
	void *args[3] = { &all, zvrf, &global_changed };

	if (zevpn_mode != ZAPI_EVPN_MODE_MODEL || !zvrf || !zvrf->evpn_table)
		return;
	global_changed = zvrf->vxlan_flood_ctrl != VXLAN_FLOOD_HEAD_END_REPL;
	zvrf->vxlan_flood_ctrl = VXLAN_FLOOD_HEAD_END_REPL;
	hash_iterate(zvrf->evpn_table, zevpn_model_settings_one, args);
	zebra_vxlan_dad_apply(zvrf, dad->detect, dad->detection_time, dad->max_moves, dad->freeze,
			      dad->freeze_permanent ? 0 : dad->freeze_time);
}

/* zebra_evpn_dad_not_applied() at its last check: the log says each change to true once */
static bool zevpn_dad_not_applied_said;

bool zebra_evpn_dad_not_applied(void)
{
	return zevpn_mode == ZAPI_EVPN_MODE_MODEL && zevpn_declared_domain &&
	       zevpn_declared_dad.detect && !zebra_evpn_mh_do_dup_addr_detect();
}

void zebra_evpn_dad_applied_check(void)
{
	bool not_applied = zebra_evpn_dad_not_applied();

	if (not_applied && !zevpn_dad_not_applied_said)
		zlog_notice("frr-services: %s detect enable is not applied: %s", zevpn_dad_path,
			    ZEVPN_DAD_REASON);
	zevpn_dad_not_applied_said = not_applied;
}

/* What a classic bgpd's mode ignores of the tree, said once per commit or mode change. */
static void zevpn_mode_owned_log(void)
{
	if (zevpn_mode == ZAPI_EVPN_MODE_MODEL || !zevpn_mode_owned[0])
		return;
	zlog_notice("frr-services: EVPN mode %s, %s and the EVPN settings only a model bgpd applies are ignored",
		    zevpn_mode2str(zevpn_mode), zevpn_mode_owned);
}

/*
 * What a classic bgpd set by message goes when a model bgpd takes over
 * (the source of a setting follows the mode of the connected bgpd): the
 * flag; the flooding modes, advertise-subnet and DAD take the tree's values
 * (zevpn_model_settings_apply()).
 */
static void zevpn_model_defaults(struct zebra_vrf *zvrf)
{
	zvrf->advertise_all_vni = 0;
	zevpn_flag_client = NULL;
	zsvc_irb_devices_schedule();
}

/*
 * The connected bgpd stated mode:
 * - unset to classic: nothing, the flag turns EVPN on as in classic mode;
 * - unset or classic to model: the classic settings go, then the model
 *   state applies (went on if a domain is declared, stayed on if the flag
 *   kept EVPN on over a graceful restart: the zevpns not admitted retire
 *   with their kept remote state, the admitted ones keep theirs until the
 *   GR stale cleanup);
 * - model to classic: went off; the flag then turns EVPN on as in classic
 *   mode.
 * The L3VNIs change owner both ways.
 */
static void zebra_evpn_mode_set(enum zapi_evpn_mode mode)
{
	struct zebra_vrf *zvrf = zrouter.evpn_vrf;
	bool was_on = zebra_evpn_on();

	if (zevpn_mode == mode)
		return;
	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("EVPN mode %s, was %s, EVPN %s", zevpn_mode2str(mode),
			   zevpn_mode2str(zevpn_mode), was_on ? "on" : "off");
	if (mode == ZAPI_EVPN_MODE_MODEL && zvrf && zvrf->evpn_table)
		zevpn_model_defaults(zvrf);
	zevpn_mode = mode;
	zebra_evpn_model_change(was_on, false);
	zevpn_mode_owned_log();
	zebra_evpn_dad_applied_check();
}

/*
 * Whether decl declares what zebra holds already: the domain, its vxlan
 * state, every bridge domain with its owner and settings, every L3VNI and
 * the DAD set. An edit that changes none of it (an IRB setting, a
 * community) skips the reconcile and its walks.
 */
static bool zevpn_decl_same(const struct zebra_evpn_decl *decl)
{
	const struct zebra_evpn_bd_decl *a, *b;
	const struct zsvc_l3vni *x, *y;
	const struct zsvc_dad *d = &decl->dad, *e = &zevpn_declared_dad;
	uint i;

	if (decl->domain != zevpn_declared_domain || decl->enabled != zevpn_declared_enabled ||
	    strcmp(decl->underlay_vrf, zevpn_declared_underlay) ||
	    darr_len(decl->bds) != darr_len(zevpn_declared_bds) ||
	    darr_len(decl->l3vnis) != darr_len(zevpn_declared_l3vnis))
		return false;
	if (d->detect != e->detect || d->max_moves != e->max_moves ||
	    d->detection_time != e->detection_time || d->freeze != e->freeze ||
	    d->freeze_permanent != e->freeze_permanent || d->freeze_time != e->freeze_time)
		return false;
	for (i = 0; i < darr_len(decl->bds); i++) {
		a = &decl->bds[i];
		b = &zevpn_declared_bds[i];
		if (a->vni != b->vni || strcmp(a->owner, b->owner) ||
		    a->flood_disable != b->flood_disable || a->subnet != b->subnet ||
		    strcmp(a->vrf, b->vrf))
			return false;
	}
	/* in the tree's order, which a commit that changes none keeps */
	for (i = 0; i < darr_len(decl->l3vnis); i++) {
		x = &decl->l3vnis[i];
		y = &zevpn_declared_l3vnis[i];
		if (x->vni != y->vni || x->owner != y->owner || x->prefix_only != y->prefix_only ||
		    strcmp(x->vrf, y->vrf))
			return false;
	}
	return true;
}

void zebra_evpn_services_declare(struct zebra_evpn_decl *decl)
{
	bool was_on = zebra_evpn_on();
	const struct zebra_evpn_bd_decl *bd, *old;
	/* nothing zebra applies changed */
	bool same = zevpn_decl_same(decl);

	/* the VNIs declared before and now whose bridge domain changed */
	darr_reset(zevpn_reowned);
	darr_foreach_p (decl->bds, bd) {
		old = zevpn_bd_decl(bd->vni);
		if (old && strcmp(old->owner, bd->owner))
			*darr_append(zevpn_reowned) = bd->vni;
	}
	darr_free(zevpn_declared_bds);
	zevpn_declared_bds = decl->bds;
	decl->bds = NULL;
	darr_free(zevpn_declared_l3vnis);
	zevpn_declared_l3vnis = decl->l3vnis;
	decl->l3vnis = NULL;
	zevpn_declared_dad = decl->dad;
	strlcpy(zevpn_dad_path, decl->dad_path, sizeof(zevpn_dad_path));
	zevpn_declared_domain = decl->domain;
	zevpn_declared_enabled = decl->enabled;
	strlcpy(zevpn_declared_underlay, decl->underlay_vrf, sizeof(zevpn_declared_underlay));
	strlcpy(zevpn_mode_owned, decl->mode_owned, sizeof(zevpn_mode_owned));

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("frr-services: domain %s%s, underlay VRF %s, %u L2VNIs, %u L3VNIs declared, EVPN mode %s",
			   decl->domain ? "declared" : "none",
			   decl->enabled ? "" : " (vxlan disabled)", zevpn_declared_underlay,
			   darr_len(zevpn_declared_bds), darr_len(zevpn_declared_l3vnis),
			   zevpn_mode2str(zevpn_mode));
	zebra_evpn_dad_applied_check();
	/* applied in model mode only, kept for a later mode change */
	if (zevpn_mode != ZAPI_EVPN_MODE_MODEL) {
		darr_reset(zevpn_reowned);
		zevpn_mode_owned_log();
		return;
	}
	/* an unchanged set, no reconcile */
	if (same) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug(
				"frr-services: the declared EVPN state is unchanged, no reconcile");
		return;
	}
	zebra_evpn_model_change(was_on, true);
}

/* The entry of l3s for the VRF vrf (vni 0) or with the VNI vni, NULL if none. */
static struct zsvc_l3vni *zevpn_l3_find(struct zsvc_l3vni *l3s, const char *vrf, vni_t vni)
{
	struct zsvc_l3vni *l3;

	darr_foreach_p (l3s, l3)
		if (vni ? l3->vni == vni : strmatch(l3->vrf, vrf))
			return l3;
	return NULL;
}

static void zevpn_l3_remove(struct zsvc_l3vni **l3s, const char *vrf)
{
	struct zsvc_l3vni *l3 = zevpn_l3_find(*l3s, vrf, 0);

	if (l3)
		darr_remove(*l3s, l3 - *l3s);
}

void zebra_evpn_legacy_l3vni_set(const char *vrf, vni_t vni, bool prefix_only)
{
	struct zsvc_l3vni *l3;

	zevpn_l3_remove(&zevpn_legacy_l3vnis, vrf);
	if (vni) {
		l3 = darr_append(zevpn_legacy_l3vnis);
		memset(l3, 0, sizeof(*l3));
		strlcpy(l3->vrf, vrf, sizeof(l3->vrf));
		l3->vni = vni;
		l3->owner = ZSVC_L3_LEGACY;
		l3->prefix_only = prefix_only;
	}
	zebra_evpn_l3vni_reconcile();
}

/* The prefix-only of the legacy record of the VRF vrf changed. */
void zebra_evpn_legacy_l3vni_prefix_only(const char *vrf, bool prefix_only)
{
	struct zsvc_l3vni *l3 = zevpn_l3_find(zevpn_legacy_l3vnis, vrf, 0);

	if (l3 && l3->prefix_only != prefix_only)
		zebra_evpn_legacy_l3vni_set(vrf, l3->vni, prefix_only);
}

bool zebra_evpn_l3vni_admitted(vni_t vni)
{
	struct zsvc_l3vni *l3 = zevpn_l3_find(zevpn_realized_l3vnis, NULL, vni);
	uint8_t owner = zevpn_mode == ZAPI_EVPN_MODE_MODEL ? ZSVC_L3_SERVICE : ZSVC_L3_LEGACY;

	return l3 && l3->owner == owner;
}

/*
 * What the mode's owner wants realized: in model mode the l3vpns' L3VNIs
 * while EVPN is on, the domain's vxlan is enabled and the VRF of the name
 * is active, the default VRF's (l3vpn default) like any other; otherwise
 * the legacy records whose VRF exists (also a VRF without its device,
 * which keeps the L3VNI over a disable).
 */
static struct zsvc_l3vni *zevpn_l3_wanted(void)
{
	struct zsvc_l3vni *wanted = NULL, *l3;
	struct vrf *vrf;

	if (zevpn_mode == ZAPI_EVPN_MODE_MODEL) {
		if (!zebra_evpn_on() || !zevpn_declared_enabled)
			return NULL;
		darr_foreach_p (zevpn_declared_l3vnis, l3) {
			vrf = vrf_lookup_by_name(l3->vrf);
			if (vrf && vrf->info && vrf_is_enabled(vrf))
				*darr_append(wanted) = *l3;
		}
		return wanted;
	}
	darr_foreach_p (zevpn_legacy_l3vnis, l3)
		if (zebra_vrf_lookup_by_name(l3->vrf))
			*darr_append(wanted) = *l3;
	return wanted;
}

/* The legacy records model mode ignores, logged once per VRF. */
static void zevpn_legacy_note(void)
{
	struct zsvc_l3vni *noted = NULL, *l3;

	if (zevpn_mode == ZAPI_EVPN_MODE_MODEL)
		darr_foreach_p (zevpn_legacy_l3vnis, l3) {
			if (!zevpn_l3_find(zevpn_legacy_noted, NULL, l3->vni))
				zlog_notice("VRF %s: its l3vni-id %u is ignored, EVPN mode model: frr-services gives the L3VNIs",
					    l3->vrf, l3->vni);
			*darr_append(noted) = *l3;
		}
	darr_free(zevpn_legacy_noted);
	zevpn_legacy_noted = noted;
}

void zebra_evpn_l3vni_reconcile(void)
{
	struct zsvc_l3vni *wanted = zevpn_l3_wanted(), *l3;
	struct zsvc_l3op *ops = NULL, *op;
	struct zebra_vrf *zvrf;

	zsvc_l3vni_plan(zevpn_realized_l3vnis, wanted, &ops);
	darr_foreach_p (ops, op) {
		zvrf = zebra_vrf_lookup_by_name(op->l3.vrf);
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("L3VNI %u of VRF %s (%s): %s", op->l3.vni, op->l3.vrf,
				   op->l3.owner == ZSVC_L3_SERVICE ? "frr-services" : "l3vni-id",
				   op->kind == ZSVC_L3OP_REMOVE	  ? "taken back"
				   : op->kind == ZSVC_L3OP_FILTER ? "prefix-routes-only changed"
								  : "realized");
		switch (op->kind) {
		case ZSVC_L3OP_REMOVE:
			if (zvrf && zvrf->l3vni == op->l3.vni && zl3vni_lookup(op->l3.vni))
				zebra_vxlan_process_vrf_vni_cmd(zvrf, op->l3.vni, 0, 0);
			l3 = zevpn_l3_find(zevpn_realized_l3vnis, NULL, op->l3.vni);
			if (l3)
				darr_remove(zevpn_realized_l3vnis, l3 - zevpn_realized_l3vnis);
			break;
		case ZSVC_L3OP_FILTER:
			l3 = zevpn_l3_find(zevpn_realized_l3vnis, NULL, op->l3.vni);
			if (l3)
				l3->prefix_only = op->l3.prefix_only;
			if (zvrf)
				zebra_vxlan_vrf_vni_filter_set(zvrf, op->l3.prefix_only);
			break;
		case ZSVC_L3OP_ADD:
			if (!zvrf || zvrf->l3vni || zl3vni_lookup(op->l3.vni)) {
				zlog_warn("L3VNI %u of VRF %s not realized: the VRF or the VNI has another L3VNI",
					  op->l3.vni, op->l3.vrf);
				break;
			}
			/* admitted before it is made: its oper-up announces it */
			*darr_append(zevpn_realized_l3vnis) = op->l3;
			zebra_vxlan_process_vrf_vni_cmd(zvrf, op->l3.vni, op->l3.prefix_only, 1);
			break;
		}
	}
	darr_free(ops);
	darr_free(wanted);
	zevpn_legacy_note();
}

void zebra_evpn_vrf_state_changed(struct zebra_vrf *zvrf)
{
	/*
	 * The VRF of the declared underlay came or went: EVPN starts in it
	 * with the full replay, or ends with the objects it holds (before the
	 * VRF's own VXLAN cleanup).
	 */
	if (zevpn_mode == ZAPI_EVPN_MODE_MODEL && zevpn_declared_domain &&
	    strmatch(zvrf_name(zvrf), zevpn_declared_underlay)) {
		/* EVPN was on before exactly when the VRF went */
		zebra_evpn_model_change(!vrf_is_enabled(zvrf->vrf), true);
		return;
	}
	if (zevpn_l3_find(zevpn_declared_l3vnis, zvrf_name(zvrf), 0) ||
	    zevpn_l3_find(zevpn_realized_l3vnis, zvrf_name(zvrf), 0))
		zebra_evpn_l3vni_reconcile();
}

void zebra_vxlan_evpn_mode(ZAPI_HANDLER_ARGS)
{
	uint8_t mode;

	STREAM_GETC(msg, mode);
	/* only the client zebra sends EVPN messages to */
	if (!zevpn_client_owns(client)) {
		zlog_warn("EVPN_MODE from %s instance %u%s ignored: not the client of zebra's EVPN messages",
			  zebra_route_string(client->proto), client->instance,
			  client->synchronous ? " (synchronous)" : "");
		return;
	}
	if (mode != ZAPI_EVPN_MODE_CLASSIC && mode != ZAPI_EVPN_MODE_MODEL) {
		zlog_warn("EVPN_MODE %u from %s is unknown, ignored", mode,
			  zebra_route_string(client->proto));
		return;
	}
	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("Recv EVPN_MODE %s from %s", zevpn_mode2str(mode),
			   zebra_route_string(client->proto));
	zebra_evpn_mode_set(mode);

stream_failure:
	return;
}

void zebra_vxlan_evpn_replay(ZAPI_HANDLER_ARGS)
{
	struct zevpn_full_req req = { .client = client };

	STREAM_GETC(msg, req.scope);
	STREAM_GETL(msg, req.vni);
	if (req.scope == ZAPI_EVPN_REPLAY_IPVRF)
		STREAM_GET(req.vrf, msg, VRF_NAMSIZ);
	req.vrf[VRF_NAMSIZ - 1] = '\0';
	/* an id after the body, 0 from a bgpd that sends none */
	if (STREAM_READABLE(msg) >= sizeof(uint32_t))
		STREAM_GETL(msg, req.id);
	/* the reads that sent their adds before the request came */
	req.stamp = zevpn_book_stamp(&zevpn_full);
	if (req.scope > ZAPI_EVPN_REPLAY_IPVRF) {
		zlog_warn("EVPN_REPLAY scope %u from %s is unknown, ignored", req.scope,
			  zebra_route_string(client->proto));
		return;
	}
	/* the answer goes to the client of zebra's EVPN messages */
	if (!zevpn_client_owns(client)) {
		zlog_warn("EVPN_REPLAY from %s instance %u ignored: not the client of zebra's EVPN messages",
			  zebra_route_string(client->proto), client->instance);
		return;
	}
	switch (req.scope) {
	case ZAPI_EVPN_REPLAY_ALL:
		client->evpn_replay_all_cnt++;
		break;
	case ZAPI_EVPN_REPLAY_L2VNI:
		client->evpn_replay_l2vni_cnt++;
		break;
	case ZAPI_EVPN_REPLAY_IPVRF:
		client->evpn_replay_ipvrf_cnt++;
		break;
	}
	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("Recv EVPN_REPLAY scope %s VNI %u VRF %s id %u from %s%s",
			   zevpn_scope2str(req.scope), req.vni, req.vrf, req.id,
			   zebra_route_string(client->proto),
			   zrouter.mgmt_config_ready ? ""
						     : ", kept until the configuration is read");
	if (!zrouter.mgmt_config_ready) {
		zevpn_book_hold(&zevpn_full, &req);
		return;
	}
	zevpn_replay_answer(&req);

stream_failure:
	return;
}

void zebra_vxlan_advertise_all_vni(ZAPI_HANDLER_ARGS)
{
	struct stream *s = NULL;
	int advertise = 0;
	enum vxlan_flood_control flood_ctrl;

	/* A model bgpd's EVPN comes from frr-services. */
	if (zevpn_mode == ZAPI_EVPN_MODE_MODEL) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("ADVERTISE_ALL_VNI from %s ignored, EVPN mode model",
				   zebra_route_string(client->proto));
		return;
	}
	/* A bgpd that did not state its mode is classic. */
	/* the mode only from the client of zebra's EVPN messages */
	if (zevpn_mode == ZAPI_EVPN_MODE_UNSET && zevpn_client_owns(client))
		zevpn_mode = ZAPI_EVPN_MODE_CLASSIC;

	/* Mismatch between EVPN VRF and current VRF (should be prevented by
	 * bgpd's cli) */
	if (zebra_evpn_on() && !zebra_evpn_on_vrf(zvrf))
		return;

	s = msg;
	STREAM_GETC(s, advertise);
	STREAM_GETC(s, flood_ctrl);

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("EVPN VRF %s(%u) VNI Adv %s, currently %s, flood control %u",
			   zvrf_name(zvrf), zvrf_id(zvrf), advertise ? "enabled" : "disabled",
			   zebra_evpn_on() ? "enabled" : "disabled", flood_ctrl);

	if (zvrf->advertise_all_vni == advertise) {
		/*
		 * The flag outlived the session that set it (graceful
		 * restart keeps it at the close, zebra_evpn_cfg_clean_up()):
		 * the new session gets the full replay the set would give.
		 */
		if (advertise && zevpn_flag_client != client) {
			if (IS_ZEBRA_DEBUG_VXLAN)
				zlog_debug("EVPN flag kept from an earlier session, replay to %s",
					   zebra_route_string(client->proto));
			zevpn_flag_client = client;
			zebra_evpn_replay_all(zvrf, client);
		}
		return;
	}

	zvrf->advertise_all_vni = advertise;
	/* whether the vrrp sets can serve follows EVPN */
	zsvc_irb_devices_schedule();
	if (zvrf->advertise_all_vni) {
		zevpn_evpn_vrf_set(zvrf);
		zevpn_flag_client = client;

		/* Note BUM handling */
		zvrf->vxlan_flood_ctrl = flood_ctrl;

		/* the VNIs, ESs, local MACs and neighbors, then DONE */
		zebra_evpn_replay_all(zvrf, client);
	} else {
		zevpn_flag_client = NULL;
		zevpn_full_abort();

		/* Cleanup VTEPs for all EVPNs - uninstall from
		 * kernel and free entries.
		 */
		hash_iterate(zvrf->evpn_table, zebra_evpn_vxlan_cleanup_all, zvrf);

		/* Delete all ESs in BGP */
		zebra_evpn_es_send_all_to_client(false /* add */);

		/* cleanup all l3vnis */
		hash_iterate(zrouter.l3vni_table, zl3vni_cleanup_all, NULL);

		/* Mark as "no EVPN VRF" */
		zevpn_evpn_vrf_set(NULL);
	}

stream_failure:
	return;
}

/*
 * Allocate EVPN hash table for this VRF and do other initialization.
 * NOTE: Currently supported only for default VRF.
 */
void zebra_vxlan_init_tables(struct zebra_vrf *zvrf)
{
	char buffer[80];

	if (!zvrf)
		return;

	snprintf(buffer, sizeof(buffer), "Zebra VRF EVPN Table: %s",
		 zvrf->vrf->name);
	zvrf->evpn_table = hash_create_size(8, zebra_evpn_hash_keymake,
					    zebra_evpn_hash_cmp, buffer);

	snprintf(buffer, sizeof(buffer), "Zebra VxLAN SG Table: %s",
		 zvrf->vrf->name);
	zvrf->vxlan_sg_table = hash_create_size(8, zebra_vxlan_sg_hash_key_make,
						zebra_vxlan_sg_hash_eq, buffer);
}

/* Cleanup EVPN info, but don't free the table. */
void zebra_vxlan_cleanup_tables(struct zebra_vrf *zvrf)
{
	struct zebra_vrf *evpn_zvrf = zebra_vrf_get_evpn();

	hash_iterate(zvrf->evpn_table, zebra_evpn_vxlan_cleanup_all, zvrf);
	zebra_vxlan_cleanup_sg_table(zvrf);

	if (zvrf == evpn_zvrf)
		zebra_evpn_es_cleanup();
}

/* Close all EVPN handling */
void zebra_vxlan_close_tables(struct zebra_vrf *zvrf)
{
	if (!zvrf)
		return;
	hash_iterate(zvrf->evpn_table, zebra_evpn_vxlan_cleanup_all, zvrf);
	hash_clean_and_free(&zvrf->evpn_table, NULL);
	if (zvrf->vxlan_sg_table) {
		zebra_vxlan_cleanup_sg_table(zvrf);
		hash_clean_and_free(&zvrf->vxlan_sg_table, NULL);
	}
}

/* init the l3vni table */
void zebra_vxlan_init(void)
{
	zrouter.l3vni_table = hash_create(l3vni_hash_keymake, l3vni_hash_cmp,
					  "Zebra VRF L3 VNI table");

	zebra_neigh_db_init(svd_nh_table);

	zevpn_evpn_vrf_set(NULL);
	zebra_evpn_mh_init();
	/* before the interfaces come, it counts their MACs */
	zebra_evpn_rcv_global_init();
}

void zebra_vxlan_terminate(void)
{
	struct zebra_neigh *n;

	while ((n = zebra_neigh_db_pop(svd_nh_table)))
		svd_nh_del_terminate(n);

	zebra_neigh_db_fini(svd_nh_table);
	zebra_evpn_rcv_global_terminate();
	darr_free(zevpn_declared_bds);
	darr_free(zevpn_reowned);
	darr_free(zevpn_declared_l3vnis);
	darr_free(zevpn_legacy_l3vnis);
	darr_free(zevpn_realized_l3vnis);
	darr_free(zevpn_legacy_noted);
	zevpn_book_fini(&zevpn_full);
	zevpn_adapter_terminate();
}

/* free l3vni table */
void zebra_vxlan_disable(void)
{
	hash_clean_and_free(&zrouter.l3vni_table, NULL);
	zebra_evpn_mh_terminate();
}

/* get the l3vni svi ifindex */
ifindex_t get_l3vni_svi_ifindex(vrf_id_t vrf_id)
{
	struct zebra_l3vni *zl3vni = NULL;

	zl3vni = zl3vni_from_vrf(vrf_id);
	if (!zl3vni || !is_l3vni_oper_up(zl3vni))
		return 0;

	return zl3vni->binding->svi_if->ifindex;
}

/* get the l3vni vxlan ifindex */
ifindex_t get_l3vni_vxlan_ifindex(vrf_id_t vrf_id)
{
	struct zebra_l3vni *zl3vni = NULL;

	zl3vni = zl3vni_from_vrf(vrf_id);
	if (!zl3vni || !is_l3vni_oper_up(zl3vni))
		return 0;

	return zl3vni->binding->vxlan_if->ifindex;
}

/* get the l3vni vni */
vni_t get_l3vni_vni(vrf_id_t vrf_id)
{
	struct zebra_l3vni *zl3vni = NULL;

	zl3vni = zl3vni_from_vrf(vrf_id);
	if (!zl3vni || !is_l3vni_oper_up(zl3vni))
		return 0;

	return zl3vni->vni;
}

/* is the vrf l3vni SVD backed? */
bool is_vrf_l3vni_svd_backed(vrf_id_t vrf_id)
{
	struct zebra_l3vni *zl3vni = NULL;

	zl3vni = zl3vni_from_vrf(vrf_id);
	if (!zl3vni || !is_l3vni_oper_up(zl3vni))
		return false;

	return IS_ZL3VNI_SVD_BACKED(zl3vni);
}

/************************** vxlan SG cache management ************************/
/* Inform PIM about the mcast group */
static int zebra_vxlan_sg_send(struct zebra_vrf *zvrf,
		struct prefix_sg *sg,
		char *sg_str, uint16_t cmd)
{
	struct zserv *client = NULL;
	struct stream *s = NULL;

	client = zserv_find_client(ZEBRA_ROUTE_PIM, 0);
	if (!client)
		return 0;

	if (!CHECK_FLAG(zvrf->flags, ZEBRA_PIM_SEND_VXLAN_SG))
		return 0;

	s = stream_new(ZEBRA_SMALL_PACKET_SIZE);

	zclient_create_header(s, cmd, VRF_DEFAULT);
	stream_putl(s, IPV4_MAX_BYTELEN);
	/*
	 * There is currently no support for IPv6 VTEPs with PIM.
	 */
	stream_put(s, &sg->src.ipaddr_v4, IPV4_MAX_BYTELEN);
	stream_put(s, &sg->grp.ipaddr_v4, IPV4_MAX_BYTELEN);

	/* Write packet size. */
	stream_putw_at(s, 0, stream_get_endp(s));

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug(
			"Send %s %s to %s",
			(cmd == ZEBRA_VXLAN_SG_ADD) ? "add" : "del", sg_str,
			zebra_route_string(client->proto));

	if (cmd == ZEBRA_VXLAN_SG_ADD)
		client->vxlan_sg_add_cnt++;
	else
		client->vxlan_sg_del_cnt++;

	frrtrace(2, frr_zebra, zebra_vxlan_sg_send, sg_str, cmd);

	return zserv_send_message(client, s);
}

static unsigned int zebra_vxlan_sg_hash_key_make(const void *p)
{
	const struct zebra_vxlan_sg *vxlan_sg = p;
	uint32_t hash1;

	if (IS_IPADDR_V4(&vxlan_sg->sg.src)) {
		return (jhash_2words(vxlan_sg->sg.src.ipaddr_v4.s_addr,
				     vxlan_sg->sg.grp.ipaddr_v4.s_addr, 0));
	} else {
		hash1 = jhash_1word(vxlan_sg->sg.grp.ipaddr_v4.s_addr, 0);
		return jhash2(vxlan_sg->sg.src.ipaddr_v6.s6_addr32,
			      array_size(vxlan_sg->sg.src.ipaddr_v6.s6_addr32),
			      hash1);
	}
}

static bool zebra_vxlan_sg_hash_eq(const void *p1, const void *p2)
{
	const struct zebra_vxlan_sg *sg1 = p1;
	const struct zebra_vxlan_sg *sg2 = p2;

	return (ipaddr_is_same(&sg1->sg.src, &sg2->sg.src) &&
		(sg1->sg.grp.ipaddr_v4.s_addr == sg2->sg.grp.ipaddr_v4.s_addr));
}

static struct zebra_vxlan_sg *zebra_vxlan_sg_new(struct zebra_vrf *zvrf,
						 struct prefix_sg *sg)
{
	struct zebra_vxlan_sg *vxlan_sg;

	vxlan_sg = XCALLOC(MTYPE_ZVXLAN_SG, sizeof(*vxlan_sg));
	assert(sg);
	assert(zvrf);

	vxlan_sg->zvrf = zvrf;
	vxlan_sg->sg = *sg;
	prefix_sg2str(sg, vxlan_sg->sg_str);

	vxlan_sg = hash_get(zvrf->vxlan_sg_table, vxlan_sg, hash_alloc_intern);

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("vxlan SG %s created", vxlan_sg->sg_str);

	frrtrace(1, frr_zebra, zebra_vxlan_sg_new, vxlan_sg->sg_str);

	return vxlan_sg;
}

static struct zebra_vxlan_sg *zebra_vxlan_sg_find(struct zebra_vrf *zvrf,
						  struct prefix_sg *sg)
{
	struct zebra_vxlan_sg lookup;

	lookup.sg = *sg;
	return hash_lookup(zvrf->vxlan_sg_table, &lookup);
}

static struct zebra_vxlan_sg *zebra_vxlan_sg_add(struct zebra_vrf *zvrf,
						 struct prefix_sg *sg)
{
	struct zebra_vxlan_sg *vxlan_sg;
	struct zebra_vxlan_sg *parent = NULL;
	struct ipaddr sip;

	vxlan_sg = zebra_vxlan_sg_find(zvrf, sg);
	if (vxlan_sg)
		return vxlan_sg;

	/* create a *G entry for every BUM group implicitly -
	 * 1. The SG entry is used by pimd to setup the vxlan-origination-mroute
	 * 2. the XG entry is used by pimd to setup the
	 * vxlan-termination-mroute
	 */
	if (!ipaddr_is_zero(&sg->src)) {
		memset(&sip, 0, sizeof(sip));
		parent = zebra_vxlan_sg_do_ref(zvrf, &sip, sg->grp.ipaddr_v4);
		if (!parent)
			return NULL;
	}

	vxlan_sg = zebra_vxlan_sg_new(zvrf, sg);

	zebra_vxlan_sg_send(zvrf, sg, vxlan_sg->sg_str,
			ZEBRA_VXLAN_SG_ADD);

	return vxlan_sg;
}

static void zebra_vxlan_sg_del(struct zebra_vxlan_sg *vxlan_sg)
{
	struct ipaddr sip;
	struct zebra_vrf *zvrf;

	assert(vxlan_sg);
	zvrf = vrf_info_lookup(VRF_DEFAULT);

	/* On SG entry deletion remove the reference to its parent XG
	 * entry
	 */
	if (!ipaddr_is_zero(&vxlan_sg->sg.src)) {
		memset(&sip, 0, sizeof(sip));
		zebra_vxlan_sg_do_deref(zvrf, &sip, vxlan_sg->sg.grp.ipaddr_v4);
	}

	zebra_vxlan_sg_send(zvrf, &vxlan_sg->sg, vxlan_sg->sg_str,
			    ZEBRA_VXLAN_SG_DEL);

	hash_release(vxlan_sg->zvrf->vxlan_sg_table, vxlan_sg);

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("VXLAN SG %s deleted", vxlan_sg->sg_str);

	frrtrace(1, frr_zebra, zebra_vxlan_sg_del, vxlan_sg->sg_str);
	XFREE(MTYPE_ZVXLAN_SG, vxlan_sg);
}

static void zebra_vxlan_sg_do_deref(struct zebra_vrf *zvrf,
				    const struct ipaddr *sip,
				    const struct in_addr mcast_grp)
{
	struct zebra_vxlan_sg *vxlan_sg;
	struct prefix_sg sg = { 0 };

	sg.family = AF_INET;
	sg.prefixlen = IPV4_MAX_BYTELEN;
	sg.src = *sip;
	SET_IPADDR_V4(&sg.grp);
	sg.grp.ipaddr_v4 = mcast_grp;
	vxlan_sg = zebra_vxlan_sg_find(zvrf, &sg);
	if (!vxlan_sg)
		return;

	if (vxlan_sg->ref_cnt)
		--vxlan_sg->ref_cnt;

	if (!vxlan_sg->ref_cnt)
		zebra_vxlan_sg_del(vxlan_sg);
}

static struct zebra_vxlan_sg *
zebra_vxlan_sg_do_ref(struct zebra_vrf *zvrf, const struct ipaddr *sip,
		      const struct in_addr mcast_grp)
{
	struct zebra_vxlan_sg *vxlan_sg;
	struct prefix_sg sg = { 0 };

	sg.family = AF_INET;
	sg.prefixlen = IPV4_MAX_BYTELEN;
	sg.src = *sip;
	SET_IPADDR_V4(&sg.grp);
	sg.grp.ipaddr_v4 = mcast_grp;
	vxlan_sg = zebra_vxlan_sg_add(zvrf, &sg);
	if (vxlan_sg)
		++vxlan_sg->ref_cnt;

	return vxlan_sg;
}

void zebra_vxlan_sg_deref(struct ipaddr *local_vtep_ip, struct in_addr mcast_grp)
{
	struct zebra_vrf *zvrf;

	if (ipaddr_is_zero(local_vtep_ip) || mcast_grp.s_addr == INADDR_ANY)
		return;

	zvrf = vrf_info_lookup(VRF_DEFAULT);
	/* the bulk destructor also runs at shutdown */
	if (!zvrf || !zvrf->vxlan_sg_table)
		return;

	zebra_vxlan_sg_do_deref(zvrf, local_vtep_ip, mcast_grp);
}

void zebra_vxlan_sg_ref(struct ipaddr *local_vtep_ip, struct in_addr mcast_grp)
{
	struct zebra_vrf *zvrf;

	if (ipaddr_is_zero(local_vtep_ip) || mcast_grp.s_addr == INADDR_ANY)
		return;

	zvrf = vrf_info_lookup(VRF_DEFAULT);

	zebra_vxlan_sg_do_ref(zvrf, local_vtep_ip, mcast_grp);
}

bool zebra_evpn_device_addr_set(struct zebra_evpn *zevpn, struct ipaddr *vtep_ip,
				struct in_addr mcast_grp)
{
	if (ipaddr_is_same(&zevpn->local_vtep_ip, vtep_ip) &&
	    IPV4_ADDR_SAME(&zevpn->mcast_grp, &mcast_grp))
		return false;
	zebra_vxlan_sg_deref(&zevpn->local_vtep_ip, zevpn->mcast_grp);
	zebra_vxlan_sg_ref(vtep_ip, mcast_grp);
	zevpn->local_vtep_ip = *vtep_ip;
	zevpn->mcast_grp = mcast_grp;
	/* on local vtep-ip check if ES orig-ip needs to be updated */
	zebra_evpn_es_set_base_evpn(zevpn);
	return true;
}

static void zebra_vxlan_xg_pre_cleanup(struct hash_bucket *bucket, void *arg)
{
	struct zebra_vxlan_sg *vxlan_sg = (struct zebra_vxlan_sg *)bucket->data;

	/* increment the ref count against (*,G) to prevent them from being
	 * deleted
	 */
	if (ipaddr_is_zero(&vxlan_sg->sg.src))
		++vxlan_sg->ref_cnt;
}

static void zebra_vxlan_xg_post_cleanup(struct hash_bucket *bucket, void *arg)
{
	struct zebra_vxlan_sg *vxlan_sg = (struct zebra_vxlan_sg *)bucket->data;

	/* decrement the dummy ref count against (*,G) to delete them */
	if (ipaddr_is_zero(&vxlan_sg->sg.src)) {
		if (vxlan_sg->ref_cnt)
			--vxlan_sg->ref_cnt;
		if (!vxlan_sg->ref_cnt)
			zebra_vxlan_sg_del(vxlan_sg);
	}
}

static void zebra_vxlan_sg_cleanup(struct hash_bucket *bucket, void *arg)
{
	struct zebra_vxlan_sg *vxlan_sg = (struct zebra_vxlan_sg *)bucket->data;

	zebra_vxlan_sg_del(vxlan_sg);
}

static void zebra_vxlan_cleanup_sg_table(struct zebra_vrf *zvrf)
{
	/* increment the ref count against (*,G) to prevent them from being
	 * deleted
	 */
	hash_iterate(zvrf->vxlan_sg_table, zebra_vxlan_xg_pre_cleanup, NULL);

	hash_iterate(zvrf->vxlan_sg_table, zebra_vxlan_sg_cleanup, NULL);

	/* decrement the dummy ref count against the XG entries */
	hash_iterate(zvrf->vxlan_sg_table, zebra_vxlan_xg_post_cleanup, NULL);
}

static void zebra_vxlan_sg_replay_send(struct hash_bucket *bucket, void *arg)
{
	struct zebra_vxlan_sg *vxlan_sg = (struct zebra_vxlan_sg *)bucket->data;

	zebra_vxlan_sg_send(vxlan_sg->zvrf, &vxlan_sg->sg,
			vxlan_sg->sg_str, ZEBRA_VXLAN_SG_ADD);
}

/* Handle message from client to replay vxlan SG entries */
void zebra_vxlan_sg_replay(ZAPI_HANDLER_ARGS)
{
	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("VxLAN SG updates to PIM, start");

	SET_FLAG(zvrf->flags, ZEBRA_PIM_SEND_VXLAN_SG);

	if (!zebra_evpn_on_vrf(zvrf)) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("VxLAN SG replay request on unexpected vrf %d",
				   zvrf->vrf->vrf_id);
		return;
	}

	hash_iterate(zvrf->vxlan_sg_table, zebra_vxlan_sg_replay_send, NULL);
}


/* Cleanup EVPN configuration of a specific VRF */
static void zebra_evpn_vrf_cfg_cleanup(struct zebra_vrf *zvrf, bool stale_cleanup,
				       uint64_t gr_cleanup_time)
{
	struct zebra_l3vni *zl3vni = NULL;
	struct l2vni_walk_ctx wctx;

	if (!stale_cleanup) {
		zvrf->advertise_all_vni = 0;
		zvrf->vxlan_flood_ctrl = VXLAN_FLOOD_HEAD_END_REPL;
		zsvc_irb_devices_schedule();
	}

	wctx.gr_stale_cleanup = stale_cleanup;
	wctx.gr_cleanup_time = gr_cleanup_time;
	hash_iterate(zvrf->evpn_table, zebra_evpn_cfg_cleanup, &wctx);

	if (zvrf->l3vni)
		zl3vni = zl3vni_lookup(zvrf->l3vni);
	if (zl3vni) {
		struct l3vni_walk_ctx l3wctx;
		struct zebra_neigh *n;

		l3wctx.zl3vni = zl3vni;
		l3wctx.gr_stale_cleanup = stale_cleanup;
		l3wctx.gr_cleanup_time = gr_cleanup_time;

		/* delete and uninstall all rmacs */
		hash_iterate(zl3vni->rmac_table, zl3vni_del_rmac_hash_entry, &l3wctx);
		/* delete and uninstall all next-hops */
		frr_each_safe (zebra_neigh_db, zl3vni->nh_table, n)
			zl3vni_del_nh_hash_entry(&l3wctx, n);
	}
}

/*
 * Cleanup stale EVPN entries in VRF
 */
void zebra_evpn_stale_entries_cleanup(uint64_t gr_cleanup_time)
{
	struct vrf *vrf;
	struct zebra_vrf *zvrf;

	if (IS_ZEBRA_DEBUG_EVENT)
		zlog_debug("EVPN-GR: Cleaning up stale entries in all VRFs");

	RB_FOREACH (vrf, vrf_id_head, &vrfs_by_id) {
		if (IS_ZEBRA_DEBUG_EVENT)
			zlog_debug("EVPN-GR: Cleaning up stale entries in  %s(%u)", vrf->name,
				   vrf->vrf_id);
		frrtrace(2, frr_zebra, gr_evpn_stale_entries_cleanup, VRF_LOGNAME(vrf),
			 gr_cleanup_time);

		zvrf = vrf->info;
		if (zvrf)
			zebra_evpn_vrf_cfg_cleanup(zvrf, true, gr_cleanup_time);
	}
}

/* Cleanup BGP EVPN configuration upon client disconnect */
static int zebra_evpn_bgp_cfg_clean_up(struct zserv *client)
{
	struct vrf *vrf;
	struct zebra_vrf *zvrf;

	RB_FOREACH (vrf, vrf_id_head, &vrfs_by_id) {
		zvrf = vrf->info;
		if (zvrf)
			zebra_evpn_vrf_cfg_cleanup(zvrf, false, 0);
	}

	return 0;
}

static int zebra_evpn_pim_cfg_clean_up(struct zserv *client)
{
	struct zebra_vrf *zvrf = zebra_vrf_get_evpn();

	if (CHECK_FLAG(zvrf->flags, ZEBRA_PIM_SEND_VXLAN_SG)) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("VxLAN SG updates to PIM, stop");
		UNSET_FLAG(zvrf->flags, ZEBRA_PIM_SEND_VXLAN_SG);
	}

	return 0;
}

static int zebra_evpn_cfg_clean_up(struct zserv *client)
{
	if (client->proto == ZEBRA_ROUTE_BGP) {
		/*
		 * The remote state the session added that zebra did not apply
		 * yet goes with it: the state it installed is cleaned up
		 * below, or kept for graceful restart, where the next
		 * session's refresh sweeps what it does not send again.
		 * Applied after this, it would outlive both. Its queued
		 * deletes are applied.
		 */
		zebra_rib_queue_evpn_client_gone(client);
		/*
		 * The EVPN state belongs to bgpd's asynchronous session: it
		 * sends the mode, the flag, the policies and the remote MACs
		 * and VTEPs. The synchronous one (the label manager) owns
		 * none of it: its close, a GR-less client by
		 * DYNAMIC_CLIENT_GR_DISABLED(), would clean it all up while
		 * the owner is alive (and it can close after a restarted
		 * bgpd's new session had its replay).
		 */
		if (client->synchronous)
			return 0;
		/* nor does a bgpd -I N (zevpn_client_owns()) */
		if (client->instance)
			return 0;
		if (zevpn_flag_client == client)
			zevpn_flag_client = NULL;
		/* what it asked for and did not get yet goes with it, nothing of another session */
		zevpn_book_client_gone(&zevpn_full, client);
		if (DYNAMIC_CLIENT_GR_DISABLED(client)) {
			if (IS_ZEBRA_DEBUG_EVENT)
				zlog_debug(
					"EVPN-GR: client bgp has GR disabled. Cleaning up EVPN entries");

			/*
			 * ES VTEPs are not L2VNI VTEPs, so the configuration cleanup
			 * below does not remove them. bgpd's main ZAPI client owns
			 * them. With GR enabled, leave the VTEPs installed. bgpd
			 * does not replay them on reconnect.
			 */
			zebra_evpn_remote_es_cleanup();

			zebra_evpn_bgp_cfg_clean_up(client);
			/* the tree's settings are not the client's */
			zevpn_model_settings_apply();
			return 0;
		}
		/*
		 * BGP has GR enabled, do not cleanup the neigh
		 * and fdb entries from kernel.
		 */
		if (IS_ZEBRA_DEBUG_EVENT)
			zlog_debug("EVPN-GR: client bgp has GR enabled. Retaining EVPN entries");

		if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
			zlog_debug("EVPN-GR: retaining remote ES VTEPs across bgp disconnect");
	}

	if (client->proto == ZEBRA_ROUTE_PIM)
		return zebra_evpn_pim_cfg_clean_up(client);

	return 0;
}

/*
 * Handle results for vxlan dataplane operations.
 */
extern void zebra_vxlan_handle_result(struct zebra_dplane_ctx *ctx)
{
	/* the bridge's own entries of the sets of frr-services wait for theirs */
	zebra_services_bridge_local_result(ctx);
}


/* Cleanup BGP EVPN configuration upon client disconnect */
extern void zebra_evpn_init(void)
{
	hook_register(zserv_client_close, zebra_evpn_cfg_clean_up);
}

static const char *port_state2str(uint8_t state)
{
	switch (state) {
	case ZEBRA_DPLANE_BR_STATE_DISABLED:
		return "DISABLED";
	case ZEBRA_DPLANE_BR_STATE_LISTENING:
		return "LISTENING";
	case ZEBRA_DPLANE_BR_STATE_LEARNING:
		return "LEARNING";
	case ZEBRA_DPLANE_BR_STATE_FORWARDING:
		return "FORWARDING";
	case ZEBRA_DPLANE_BR_STATE_BLOCKING:
		return "BLOCKING";
	}

	return "UNKNOWN";
}

static void vxlan_vni_state_change(struct zebra_if *zif, uint16_t id,
				   uint8_t state)
{
	struct zebra_vxlan_vni *vnip;

	vnip = zebra_vxlan_if_vlanid_vni_find(zif, id);

	if (!vnip) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("Cannot find VNI for VID (%u) IF %s for vlan state update",
				   id, zif->ifp->name);

		frrtrace(3, frr_zebra, netlink_intf_err, zif->ifp->name, zif->ifp->ifindex, 3);

		return;
	}

	frrtrace(4, frr_zebra, vxlan_vni_state_change, id, zif, vnip->vni, state);

	switch (state) {
	case ZEBRA_DPLANE_BR_STATE_FORWARDING:
		zebra_vxlan_if_vni_up(zif->ifp, vnip);
		break;
	case ZEBRA_DPLANE_BR_STATE_BLOCKING:
		zebra_vxlan_if_vni_down(zif->ifp, vnip);
		break;
	case ZEBRA_DPLANE_BR_STATE_DISABLED:
	case ZEBRA_DPLANE_BR_STATE_LISTENING:
	case ZEBRA_DPLANE_BR_STATE_LEARNING:
	default:
		/* Not used for anything at the moment */
		break;
	}
}

static void vlan_id_range_state_change(struct interface *ifp, uint16_t id_start,
				       uint16_t id_end, uint8_t state)
{
	struct zebra_if *zif;

	zif = (struct zebra_if *)ifp->info;

	if (!zif)
		return;

	for (uint16_t i = id_start; i <= id_end; i++)
		vxlan_vni_state_change(zif, i, state);
}

void zebra_vlan_dplane_result(struct zebra_dplane_ctx *ctx)
{
	int i;
	struct interface *ifp = NULL;
	enum dplane_op_e op = dplane_ctx_get_op(ctx);
	const struct zebra_vxlan_vlan_array *vlan_array =
		dplane_ctx_get_vxlan_vlan_array(ctx);
	ifindex_t ifindex = dplane_ctx_get_vlan_ifindex(ctx);

	ifp = if_lookup_by_index_per_ns(zebra_ns_get(), ifindex);
	if (!ifp) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("Cannot find bridge-vlan IF (%u) for vlan update", ifindex);

		frrtrace(3, frr_zebra, netlink_intf_err, INTF_INVALID_NAME, INTF_INVALID_INDEX, 4);

		return;
	}

	if (!IS_ZEBRA_IF_VXLAN(ifp)) {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("Ignoring non-vxlan IF (%s) for vlan update",
				   ifp->name);

		frrtrace(3, frr_zebra, netlink_intf_err, ifp->name, ifp->ifindex, 5);

		return;
	}

	if (IS_ZEBRA_DEBUG_KERNEL || IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("Dequeuing in zebra main..%s IF %s ifindex %u", dplane_op2str(op),
			   ifp->name, ifindex);

	for (i = 0; i < vlan_array->count; i++) {
		vlanid_t vid = vlan_array->vlans[i].vid;
		uint8_t state = vlan_array->vlans[i].state;
		uint32_t vrange = vlan_array->vlans[i].vrange;

		if (IS_ZEBRA_DEBUG_KERNEL || IS_ZEBRA_DEBUG_VXLAN) {
			if (vrange)
				zlog_debug("VLANDB_ENTRY: VID (%u-%u) state=%s",
					   vid, vrange, port_state2str(state));
			else
				zlog_debug("VLANDB_ENTRY: VID (%u) state=%s",
					   vid, port_state2str(state));
		}

		vlan_id_range_state_change(ifp, vid, (vrange ? vrange : vid),
					   state);
	}
}

/*
 * Handle a kernel VXLAN VNI-filter tunnel notification on the zebra
 * master pthread. The dplane thread is only the decoder; interface
 * lookup and any later policy belong here.
 *
 * Live RTM_NEWTUNNEL/RTM_DELTUNNEL events were previously ignored on
 * the main netlink socket. Preserve that until VNI-filter apply is
 * wired up here.
 */
void zebra_tunnel_dplane_result(struct zebra_dplane_ctx *ctx)
{
	ifindex_t ifindex = dplane_ctx_tunnel_notify_get_ifindex(ctx);
	enum dplane_tunnel_notify_e notify_type = dplane_ctx_tunnel_notify_get_type(ctx);
	struct interface *ifp;

	ifp = if_lookup_by_index_per_ns(zebra_ns_get(), ifindex);

	if (IS_ZEBRA_DEBUG_KERNEL || IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("%s: %s IF %s ifindex %u family %u vni %u-%u startup %d", __func__,
			   notify_type == DPLANE_TUNNEL_NOTIFY_NEW ? "new" : "del",
			   ifp ? ifp->name : "unknown", ifindex,
			   dplane_ctx_tunnel_notify_get_family(ctx),
			   dplane_ctx_tunnel_notify_get_vni_start(ctx),
			   dplane_ctx_tunnel_notify_get_vni_end(ctx), dplane_ctx_get_startup(ctx));
}

/*********************** EVPN graceful restart *******************/
/*
 * An entry zebra wrote on the VXLAN device ifp for vni (a flood entry:
 * mac all zero, or a remote MAC or router MAC), found by a graceful
 * restart while several devices carry vni: the VNI is down as ambiguous,
 * no object takes the entry, and the stale sweep, which walks the
 * objects, would never see it. It leaves the kernel now, through ifp's
 * bridge, as zebra would have removed it when the VNI became ambiguous.
 * Only for a VNI the model admits: zebra writes no entry of any other,
 * such an entry is configured outside EVPN.
 * False: vni is not ambiguous or not admitted, the entry is not touched.
 */
bool zebra_vxlan_stale_row_ambiguous(const struct interface *ifp, vni_t vni,
				     const struct ethaddr *mac, const struct ipaddr *vtep_ip)
{
	const struct zebra_if *zif = ifp->info;
	const struct zebra_if *br_zif;
	const struct zebra_vxlan_vni *vnip;
	struct zebra_vni_carriers c;
	struct interface *br_ifp;
	vlanid_t vid = 0;

	if (!zebra_evpn_vni_admitted(vni) && !zebra_evpn_l3vni_admitted(vni))
		return false;
	zebra_vxlan_vni_carriers(vni, NULL, &c);
	if (c.count < 2 || !zif)
		return false;

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("EVPN-GR: VNI %u is ambiguous, remove %pEA VTEP %pIA from %s", vni, mac,
			   vtep_ip, ifp->name);

	if (is_zero_mac(mac)) {
		dplane_vtep_delete(ifp, vtep_ip, vni);
		return true;
	}

	br_ifp = zif->brslave_info.br_if;
	if (!br_ifp) {
		/* the device's own entry, the bridge's went with the port */
		dplane_rem_mac_net_del(ifp, ifp, mac, vni, vtep_ip);
		return true;
	}
	br_zif = br_ifp->info;
	if (br_zif && IS_ZEBRA_IF_BRIDGE_VLAN_AWARE(br_zif)) {
		vnip = zebra_vxlan_if_vni_find(zif, vni);
		vid = vnip ? vnip->access_vlan : 0;
		/*
		 * vni has no VLAN on ifp: a bridge delete without one takes
		 * mac off every VLAN of the port, those of other VNIs too.
		 * The device's own entry only.
		 */
		if (!vid) {
			dplane_rem_mac_net_del(ifp, br_ifp, mac, vni, vtep_ip);
			return true;
		}
	}
	dplane_rem_mac_del(ifp, br_ifp, vid, mac, vni, (struct ipaddr *)vtep_ip);
	return true;
}

void zebra_vxlan_stale_hrep_add(const struct interface *ifp, struct ipaddr vtep_ip, vni_t vni)
{
	struct zebra_evpn *zevpn = NULL;
	struct zebra_vtep *zvtep = NULL;

	zevpn = zebra_evpn_lookup(vni);
	if (!zevpn || !zevpn->binding->vxlan_if || zevpn->binding->vxlan_if != ifp) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("EVPN-GR: Add HREP %pIA, VNI %u,could not find EVPN inst/intf (%p)",
				   &vtep_ip, vni, zevpn);
		zebra_vxlan_stale_row_ambiguous(ifp, vni, &(struct ethaddr){}, &vtep_ip);
		return;
	}

	zvtep = zebra_evpn_vtep_find(zevpn, &vtep_ip);
	if (!zvtep) {
		/* Remote VTEP will be installed in kernel only if
		 * flood_control type is VXLAN_FLOOD_HEAD_END_REPL. So
		 * if we found the remote neigh with 0 MAC, then it's
		 * safe to set the flood_control type to
		 * VXLAN_FLOOD_HEAD_END_REPL
		 */
		zvtep = zebra_evpn_vtep_add(zevpn, &vtep_ip, VXLAN_FLOOD_HEAD_END_REPL);
		if (!zvtep) {
			zlog_debug("EVPN-GR: Failed to add HREP entry for %pIA, vni %u)", &vtep_ip,
				   vni);
			return;
		}

		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("EVPN-GR: Added stale HREP entry for %pIA, vni %u", &vtep_ip,
				   vni);
	}
}

void zebra_vxlan_stale_remote_mac_add_l3vni(struct zebra_l3vni *zl3vni, struct ethaddr *macaddr,
					    struct ipaddr vtep_ip)
{
	struct zebra_mac *zrmac = NULL;

	zrmac = zl3vni_rmac_lookup(zl3vni, macaddr);
	if (zrmac) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("EVPN-GR: RMAC %pEA (%p) zl3vni %p,VTEP %pIA L3VNI %d exists",
				   macaddr, zrmac, zl3vni, &vtep_ip, zl3vni->vni);
		return;
	}

	/* Create the RMAC entry*/
	zrmac = zl3vni_rmac_add(zl3vni, macaddr);
	if (!zrmac) {
		zlog_debug("EVPN-GR: Failed to add RMAC %pEA. VTEP %pIA L3VNI %u", macaddr,
			   &vtep_ip, zl3vni->vni);
		return;
	}

	zrmac->fwd_info.r_vtep_ip = vtep_ip;

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("EVPN-GR: Added stale RMAC %pEA (%p) zl3vni %p, VTEP %pIA L3VNI %d",
			   macaddr, zrmac, zl3vni, &vtep_ip, zl3vni->vni);
}

static void zl3vni_stale_remote_nh_read_add(struct zebra_l3vni *zl3vni, struct ipaddr *ip,
					    struct ethaddr *macaddr)
{
	struct zebra_neigh *n = NULL;

	/* Return if the NH exists */
	if (zl3vni_nh_lookup(zl3vni, ip))
		return;

	/* Create remote NH */
	n = zl3vni_nh_add(zl3vni, ip, macaddr);
	if (!n) {
		zlog_debug("EVPN-GR: Failed to add remote NH:IP %pIA MAC %pEA, L3VNI %u)", ip,
			   macaddr, zl3vni->vni);
		return;
	}

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("EVPN-GR: Added stale remote NH entry: IP %pIA MAC %pEA, L3VNI %u", ip,
			   macaddr, zl3vni->vni);
}
