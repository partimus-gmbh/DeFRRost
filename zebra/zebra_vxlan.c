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
#include "zapi_evpn.h"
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
#include "zebra/zebra_evpn_domain.h"
#include "zebra/zebra_evpn_l2.h"
#include "zebra/zebra_evpn_l3.h"
#include "zebra/zebra_evpn_fdb_wire.h"
#include "zebra/zebra_evpn_mac.h"
#include "zebra/zebra_evpn_neigh.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_services.h"
#include "zebra/zebra_evpn_rcv.h"
#include "zebra/zebra_evpn_undeclared_wire.h"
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

/* The neighbors of all single VXLAN devices, by device and address */
struct zebra_neigh_db_head svd_nh_table[1];

/* static function declarations */
static void zevpn_print_neigh_all_evpn(struct zebra_evpn *zevpn, void *arg);
static void zl3vni_print_nh(const struct zebra_l3vni *zl3vni, struct zebra_neigh *n,
			    struct vty *vty, json_object *json);
static void zl3vni_print_rmac(const struct zebra_l3vni *zl3vni, struct zebra_mac *zrmac,
			      struct vty *vty, json_object *json);
static void zevpn_print_mac_all_evpn(struct zebra_evpn *zevpn, void *ctxt);

/* l3-vni next-hop neigh related APIs */
static struct zebra_neigh *zl3vni_nh_lookup(struct zebra_l3vni *zl3vni, const struct ipaddr *ip);
static struct zebra_neigh *zl3vni_nh_add(struct zebra_l3vni *zl3vni,
					 const struct ipaddr *vtep_ip,
					 const struct ethaddr *rmac);
static int zl3vni_nh_del(struct zebra_l3vni *zl3vni, struct zebra_neigh *n);
static int zl3vni_nh_install(struct zebra_l3vni *zl3vni, struct zebra_neigh *n);
static int zl3vni_nh_uninstall(struct zebra_l3vni *zl3vni,
			       struct zebra_neigh *n);
static struct zebra_neigh *svd_nh_add(struct interface *svd_if, const struct ipaddr *vtep_ip,
				      const struct ethaddr *rmac);
static void svd_nh_del(struct zebra_neigh *n);
static int svd_nh_install(struct zebra_l3vni *zl3vni, struct zebra_neigh *n);
static int svd_nh_uninstall(struct zebra_neigh *n);
static void zl3vni_nh_svd_release(struct zebra_l3vni *zl3vni, struct zebra_neigh *n);

/* l3-vni rmac related APIs */
static void zl3vni_print_rmac_hash(struct hash_bucket *, void *);
static void *zl3vni_rmac_alloc(void *p);
static struct zebra_mac *zl3vni_rmac_add(struct zebra_l3vni *zl3vni,
					 const struct ethaddr *rmac);
static int zl3vni_rmac_del(struct zebra_l3vni *zl3vni, struct zebra_mac *zrmac);
static void zl3vni_rmac_write(struct zebra_l3vni *zl3vni, const struct zebra_mac *zrmac);

/* l3-vni related APIs*/
static void *zl3vni_alloc(void *p);

/*
 * zebra has read the kernel at its start. Nothing of the declaration is applied
 * before, and no client is connected. Written only by zebra_evpn_start().
 */
static bool zevpn_started;
/*
 * The domain's duplicate address detection, declared beside the domain and its
 * inventory (zebra_evpn_domain.h). Written only by
 * zebra_evpn_services_declare(), also before zebra has started.
 */
static struct zsvc_dad zevpn_declared_dad = {
	.detect = true,
	.max_moves = ZSVC_DAD_MAX_MOVES,
	.detection_time = ZSVC_DAD_DETECTION_TIME,
};
/*
 * The path of the declared domain's DAD set, with the domain's key, and why
 * it is not applied (zebra_evpn_dad_not_applied()).
 */
static char zevpn_dad_path[XPATH_MAXLEN];
#define ZEVPN_DAD_REASON "a local Ethernet segment exists, EVPN multihoming detects no duplicates"
/*
 * Full replays, one read at a time: who waits for which read is kept in
 * zebra/zebra_evpn_full.h.
 */
static struct zevpn_full_book zevpn_full;
static void zevpn_full_done(void);
static void zevpn_host_read_done(const struct zebra_dplane_ctx *ctx);
static void zevpn_model_settings_apply(void);
static const char *zevpn_replay2str(const struct zapi_evpn_replay *request);
static void zevpn_replays_flush(void);
static bool zevpn_ready(void);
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

struct zebra_vrf *zebra_evpn_dup_addr_detect_vrf(void)
{
	struct zebra_vrf *zvrf = zebra_vrf_get_evpn();

	return zvrf && zebra_evpn_do_dup_addr_detect(zvrf) ? zvrf : NULL;
}

/* Private functions */
static int host_prefix_compare(const struct prefix *p1, const struct prefix *p2)
{
	if (p1->family < p2->family)
		return -1;

	if (p1->family > p2->family)
		return 1;

	if (p1->prefixlen < p2->prefixlen)
		return -1;

	if (p1->prefixlen > p2->prefixlen)
		return 1;

	if (p1->family == AF_INET) {
		if (p1->u.prefix4.s_addr < p2->u.prefix4.s_addr)
			return -1;

		if (p1->u.prefix4.s_addr > p2->u.prefix4.s_addr)
			return 1;

		return 0;
	} else if (p1->family == AF_INET6) {
		return memcmp(&p1->u.prefix6, &p2->u.prefix6, IPV6_MAX_BYTELEN);
	} else if (p1->family == AF_EVPN) {
		uint8_t family1;
		uint8_t family2;

		/* two (v4/v6) dummy prefixes of route_type BGP_EVPN_AD_ROUTE
		 * are used for all nexthops associated with a non-zero ESI
		 */
		family1 = is_evpn_prefix_ipaddr_v4((const struct prefix_evpn *)p1) ? AF_INET
										   : AF_INET6;
		family2 = is_evpn_prefix_ipaddr_v4((const struct prefix_evpn *)p2) ? AF_INET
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

/* The routes that hold a next hop: by prefix, then by the table each is in */
static int host_rb_entry_compare(const struct host_rb_entry *hle1, const struct host_rb_entry *hle2)
{
	const struct evpn_nh_holder *h1 = &hle1->holder, *h2 = &hle2->holder;
	int ret = host_prefix_compare(&h1->p, &h2->p);

	if (!ret)
		ret = numcmp(h1->vrf_id, h2->vrf_id);
	if (!ret)
		ret = numcmp(h1->table_id, h2->table_id);
	return ret;
}
RB_GENERATE(host_rb_tree_entry, host_rb_entry, hl_entry, host_rb_entry_compare);

/*
 * The paths through the next hop n of zl3vni that the prefix of hle has, over
 * all tables with a route to it. Returns the first entry of the next prefix.
 */
static struct host_rb_entry *nh_prefix_paths(const struct zebra_l3vni *zl3vni,
					     const struct zebra_neigh *n,
					     struct host_rb_entry *hle, uint32_t *paths)
{
	const struct prefix *p = &hle->holder.p;

	*paths = 0;
	do {
		*paths += rib_evpn_next_hop_paths(zl3vni->vrf_id, &n->ip, &hle->holder, NULL, NULL);
		hle = RB_NEXT(host_rb_tree_entry, hle);
	} while (hle && !host_prefix_compare(p, &hle->holder.p));
	return hle;
}

/* The prefixes with a path through the next hop n of zl3vni, and their paths */
static uint32_t nh_prefix_count(const struct zebra_l3vni *zl3vni, struct zebra_neigh *n,
				uint32_t *paths)
{
	struct host_rb_entry *hle = RB_MIN(host_rb_tree_entry, &n->host_rb);
	uint32_t count = 0, of_prefix;

	*paths = 0;
	for (; hle; count++) {
		hle = nh_prefix_paths(zl3vni, n, hle, &of_prefix);
		*paths += of_prefix;
	}
	return count;
}

struct svd_paths_ctx {
	const struct zebra_neigh *svd_nh;
	uint32_t paths;
};

static void svd_nh_paths_iter(struct hash_bucket *bucket, void *arg)
{
	struct zebra_l3vni *zl3vni = bucket->data;
	struct svd_paths_ctx *ctx = arg;
	struct zebra_neigh *n = zl3vni_nh_lookup(zl3vni, &ctx->svd_nh->ip);
	uint32_t paths;

	if (!n || n->svd_nh != ctx->svd_nh)
		return;
	nh_prefix_count(zl3vni, n, &paths);
	ctx->paths += paths;
}

/* The paths of all L3VNIs that need this neighbor of a single VXLAN device */
static uint32_t svd_nh_paths(const struct zebra_neigh *svd_nh)
{
	struct svd_paths_ctx ctx = { .svd_nh = svd_nh };

	hash_iterate(zrouter.l3vni_table, svd_nh_paths_iter, &ctx);
	return ctx.paths;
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

static void l3vni_rmac_nh_list_nh_delete(struct zebra_l3vni *zl3vni, struct zebra_mac *zrmac,
					 const struct ipaddr *vtep_ip)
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
static void zevpn_print_neigh_all_evpn(struct zebra_evpn *zevpn, void *arg)
{
	void **args = arg;
	struct vty *vty;
	json_object *json = NULL, *json_evpn = NULL;
	uint32_t num_neigh;
	struct neigh_walk_ctx wctx;
	struct zebra_neigh *n;
	char vni_str[VNI_STR_LEN];
	uint32_t print_dup;

	vty = (struct vty *)args[0];
	json = (json_object *)args[1];
	print_dup = (uint32_t)(uintptr_t)args[2];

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
static void zevpn_print_neigh_all_evpn_detail(struct zebra_evpn *zevpn, void *arg)
{
	void **args = arg;
	struct vty *vty;
	json_object *json = NULL, *json_evpn = NULL;
	uint32_t num_neigh;
	struct zebra_neigh *n;
	struct neigh_walk_ctx wctx;
	char vni_str[VNI_STR_LEN];
	uint32_t print_dup;

	vty = (struct vty *)args[0];
	json = (json_object *)args[1];
	print_dup = (uint32_t)(uintptr_t)args[2];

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

/* print a specific next hop for an l3vni, or of a single VXLAN device (zl3vni NULL) */
static void zl3vni_print_nh(const struct zebra_l3vni *zl3vni, struct zebra_neigh *n,
			    struct vty *vty, json_object *json)
{
	char buf1[ETHER_ADDR_STRLEN];
	char buf2[INET6_ADDRSTRLEN];
	json_object *json_hosts = NULL;
	json_object *json_prefix = NULL;
	struct host_rb_entry *hle, *next;
	uint32_t paths;

	if (!json) {
		vty_out(vty, "Ip: %s\n",
			ipaddr2str(&n->ip, buf2, sizeof(buf2)));
		vty_out(vty, "  RMAC: %s\n",
			prefix_mac2str(&n->emac, buf1, sizeof(buf1)));
		if (!zl3vni) {
			vty_out(vty, "  VXLAN device: %s\n", n->svd_if->name);
			vty_out(vty, "  Refcount: %u\n", svd_nh_paths(n));
		} else {
			vty_out(vty, "  Refcount: %u\n", nh_prefix_count(zl3vni, n, &paths));
			vty_out(vty, "  Prefixes:\n");
			for (hle = RB_MIN(host_rb_tree_entry, &n->host_rb); hle; hle = next) {
				next = nh_prefix_paths(zl3vni, n, hle, &paths);
				vty_out(vty, "    %pFX (paths: %u)\n", &hle->holder.p, paths);
			}
		}
	} else {
		json_hosts = json_object_new_array();
		json_object_string_add(
			json, "ip", ipaddr2str(&(n->ip), buf2, sizeof(buf2)));
		json_object_string_add(
			json, "routerMac",
			prefix_mac2str(&n->emac, buf2, sizeof(buf2)));
		if (!zl3vni)
			json_object_int_add(json, "refCount", svd_nh_paths(n));
		else {
			json_object_int_add(json, "refCount", nh_prefix_count(zl3vni, n, &paths));
			for (hle = RB_MIN(host_rb_tree_entry, &n->host_rb); hle; hle = next) {
				next = nh_prefix_paths(zl3vni, n, hle, &paths);
				json_prefix = json_object_new_object();
				json_object_string_add(json_prefix, "prefix",
						       prefix2str(&hle->holder.p, buf2,
								  sizeof(buf2)));
				json_object_int_add(json_prefix, "pathCount", paths);
				json_object_array_add(json_hosts, json_prefix);
			}
			json_object_object_add(json, "prefixList", json_hosts);
		}
	}
}

/* Print a specific RMAC entry */
static void zl3vni_print_rmac(const struct zebra_l3vni *zl3vni, struct zebra_mac *zrmac,
			      struct vty *vty, json_object *json)
{
	struct ipaddr row = zl3vni_rmac_row(zl3vni, zrmac);
	struct listnode *node = NULL;
	struct ipaddr *vtep = NULL;
	json_object *json_nhs = NULL;

	if (!json) {
		vty_out(vty, "MAC: %pEA\n", &zrmac->macaddr);
		vty_out(vty, " Remote VTEP: %pIA\n", &row);
	} else {
		json_nhs = json_object_new_array();
		json_object_string_addf(json, "routerMac", "%pEA",
					&zrmac->macaddr);
		json_object_string_addf(json, "vtepIp", "%pIA", &row);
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
static void zevpn_print_mac_all_evpn(struct zebra_evpn *zevpn, void *ctxt)
{
	struct vty *vty;
	json_object *json = NULL, *json_evpn = NULL;
	json_object *json_mac = NULL;
	uint32_t num_macs;
	struct mac_walk_ctx *wctx = ctxt;
	char vni_str[VNI_STR_LEN];

	vty = wctx->vty;
	json = wctx->json;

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
static void zevpn_print_mac_all_evpn_detail(struct zebra_evpn *zevpn, void *ctxt)
{
	struct vty *vty;
	json_object *json = NULL, *json_evpn = NULL;
	json_object *json_mac = NULL;
	uint32_t num_macs;
	struct mac_walk_ctx *wctx = ctxt;
	char vni_str[VNI_STR_LEN];

	vty = wctx->vty;
	json = wctx->json;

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
	wctx.zl3vni = zl3vni;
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
	struct ipaddr row;

	wctx = (struct rmac_walk_ctx *)ctx;
	vty = wctx->vty;
	json = wctx->json;
	if (json)
		json_rmac = json_object_new_object();
	zrmac = (struct zebra_mac *)bucket->data;
	row = zl3vni_rmac_row(wctx->zl3vni, zrmac);

	if (!json) {
		vty_out(vty, "%-17s %-39pIA\n", prefix_mac2str(&zrmac->macaddr, buf, sizeof(buf)),
			&row);
	} else {
		json_object_string_add(
			json_rmac, "routerMac",
			prefix_mac2str(&zrmac->macaddr, buf, sizeof(buf)));
		json_object_string_addf(json_rmac, "vtepIp", "%pIA", &row);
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
		vty_out(vty, "  Local Vtep Ip: %pIA\n", &zl3vni->pair.source);
		vty_out(vty, "  Vxlan-Intf: %s\n",
			zl3vni_vxlan_if_name(zl3vni));
		vty_out(vty, "  SVI-If: %s\n", zl3vni_svi_if_name(zl3vni));
		vty_out(vty, "  State: %s\n", zl3vni_state2str(zl3vni));
		if (!is_l3vni_oper_up(zl3vni))
			vty_out(vty, "  Down Reason: %s\n",
				zl3vni_down_reason2str(zl3vni_down_reason(zl3vni)));
		if (zl3vni_down_reason(zl3vni) == ZL3VNI_AMBIGUOUS)
			zebra_vxlan_vni_ambiguity_show(zl3vni->vni, vty, NULL);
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
		json_object_string_addf(json, "localVtepIp", "%pIA", &zl3vni->pair.source);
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
		json_object_string_add(json, "routerMac",
				       zl3vni_rmac2str(zl3vni, buf, sizeof(buf)));
		for (ALL_LIST_ELEMENTS(zl3vni->l2vnis, node, nnode, zevpn)) {
			json_object_array_add(json_evpn_list,
					      json_object_new_int(zevpn->vni));
		}
		json_object_int_add(json, "numMacs",
				    hashcount(zl3vni->rmac_table));
		json_object_int_add(json, "numArpNd", zebra_neigh_db_count(zl3vni->nh_table));
		json_object_object_add(json, "l2Vnis", json_evpn_list);
	}
	zevpn_ep_show(zl3vni->binding, zl3vni_down_reason2str(zl3vni_down_reason(zl3vni)), vty,
		      json);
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

	zebra_vxlan_print_vni(vty, zl3vni->vni, use_json, json_array);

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

/* holder has the next hop of the tree, session said so: once, however often it is told */
static void rb_find_or_add_host(struct host_rb_tree_entry *hrbe,
				const struct evpn_nh_holder *holder, uint32_t session)
{
	struct host_rb_entry lookup = { .holder = *holder };
	struct host_rb_entry *hle;

	hle = RB_FIND(host_rb_tree_entry, hrbe, &lookup);
	if (!hle) {
		hle = XCALLOC(MTYPE_HOST_PREFIX, sizeof(struct host_rb_entry));
		hle->holder = *holder;
		RB_INSERT(host_rb_tree_entry, hrbe, hle);
	}
	hle->session = MAX(hle->session, session);
}

/* the newest session that said that somebody has the next hop, 0 for none */
static uint32_t zl3vni_nh_session(struct zebra_neigh *n)
{
	struct host_rb_entry *hle;
	uint32_t session = 0;

	RB_FOREACH (hle, host_rb_tree_entry, &n->host_rb)
		session = MAX(session, hle->session);
	return session;
}

static void rb_delete_host(struct host_rb_tree_entry *hrbe, const struct evpn_nh_holder *holder)
{
	struct host_rb_entry lookup = { .holder = *holder };
	struct host_rb_entry *hle;

	hle = RB_FIND(host_rb_tree_entry, hrbe, &lookup);
	if (hle) {
		RB_REMOVE(host_rb_tree_entry, hrbe, hle);
		XFREE(MTYPE_HOST_PREFIX, hle);
	}
}

/*
 * Look up MAC hash entry.
 */
struct zebra_mac *zl3vni_rmac_lookup(struct zebra_l3vni *zl3vni, const struct ethaddr *rmac)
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
 * The one place where a next hop and its router MAC meet, whoever told zebra
 * of them, bgpd or the kernel, and in whatever order: the router MAC's nh_list
 * has every next hop of nh_table with it. A next hop whose router MAC is not
 * there waits, zl3vni_rmac_add() joins it. zl3vni_rmac_nh_part() is the end.
 */
static void zl3vni_rmac_nh_join(struct zebra_l3vni *zl3vni, struct zebra_neigh *n)
{
	struct zebra_mac *zrmac = zl3vni_rmac_lookup(zl3vni, &n->emac);
	struct ipaddr *vtep;

	if (!zrmac) {
		zebra_neigh_wait_add(zl3vni->nh_waiting, n);
		return;
	}

	vtep = XCALLOC(MTYPE_EVPN_VTEP, sizeof(struct ipaddr));
	*vtep = n->ip;
	if (!listnode_add_sort_nodup(zrmac->nh_list, vtep))
		XFREE(MTYPE_EVPN_VTEP, vtep);
}

/*
 * Add RMAC entry to l3-vni, with the next hops that are behind it already
 */
static struct zebra_mac *zl3vni_rmac_add(struct zebra_l3vni *zl3vni,
					 const struct ethaddr *rmac)
{
	struct zebra_mac tmp_rmac;
	struct zebra_mac *zrmac = NULL;
	struct zebra_neigh *n, first = { .emac = *rmac };

	memset(&tmp_rmac, 0, sizeof(tmp_rmac));
	memcpy(&tmp_rmac.macaddr, rmac, ETH_ALEN);
	zrmac = hash_get(zl3vni->rmac_table, &tmp_rmac, zl3vni_rmac_alloc);
	zrmac->nh_list = list_new();
	zrmac->nh_list->cmp = (int (*)(void *, void *))l3vni_rmac_nh_list_cmp;
	zrmac->nh_list->del = (void (*)(void *))l3vni_rmac_nh_free;

	SET_FLAG(zrmac->flags, ZEBRA_MAC_REMOTE);
	SET_FLAG(zrmac->flags, ZEBRA_MAC_REMOTE_RMAC);

	while ((n = zebra_neigh_wait_find_gteq(zl3vni->nh_waiting, &first)) &&
	       !memcmp(&n->emac, rmac, ETH_ALEN)) {
		zebra_neigh_wait_del(zl3vni->nh_waiting, n);
		zl3vni_rmac_nh_join(zl3vni, n);
	}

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
	/* behind the change: both rows follow the table */
	zfdb_dev_kick(zl3vni->binding->vxlan_if, zl3vni->vni, &zrmac->macaddr);
	zfdb_br_kick_mac(zl3vni->binding, &zrmac->macaddr, 0, true);
	XFREE(MTYPE_L3VNI_MAC, tmp_rmac);

	return 0;
}

/*
 * A router MAC is new or has another VTEP: both rows are written at once, the
 * route behind it needs them and an L3 VNI floods nothing.
 */
static void zl3vni_rmac_write(struct zebra_l3vni *zl3vni, const struct zebra_mac *zrmac)
{
	const struct ipaddr row = zl3vni_rmac_row(zl3vni, zrmac);

	if (!CHECK_FLAG(zrmac->flags, ZEBRA_MAC_REMOTE) ||
	    !CHECK_FLAG(zrmac->flags, ZEBRA_MAC_REMOTE_RMAC))
		return;
	frrtrace(5, frr_zebra, evpn_dplane_remote_rmac_add, zrmac, &row, zl3vni->vni,
		 zl3vni->binding->vid, zl3vni->binding->vxlan_if);
	zfdb_dev_write(zl3vni->binding->vxlan_if, zl3vni->vni, &zrmac->macaddr);
	zfdb_br_write(zl3vni->binding, &zrmac->macaddr);
}

/* The next hop a remote router MAC is behind, its next hops being in nh_list */
static struct zevpn_rmac rmac_get(const struct zebra_mac *zrmac)
{
	return (struct zevpn_rmac){
		.chosen = zrmac->fwd_info.r_vtep_ip,
		.restored = CHECK_FLAG(zrmac->flags, ZEBRA_MAC_RMAC_RESTORED),
	};
}

static void rmac_set(struct zebra_mac *zrmac, const struct zevpn_rmac *rmac)
{
	zrmac->fwd_info.r_vtep_ip = rmac->chosen;
	if (rmac->restored)
		SET_FLAG(zrmac->flags, ZEBRA_MAC_RMAC_RESTORED);
	else
		UNSET_FLAG(zrmac->flags, ZEBRA_MAC_RMAC_RESTORED);
}

struct ipaddr zl3vni_rmac_row(const struct zebra_l3vni *zl3vni, const struct zebra_mac *zrmac)
{
	struct zevpn_rmac rmac = rmac_get(zrmac);

	return zevpn_rmac_row(&zl3vni->pair.source, &rmac);
}

struct rmac_source_change {
	struct zebra_l3vni *zl3vni;
	const struct ipaddr *before;
};

static void rmac_source_changed(struct hash_bucket *bucket, void *arg)
{
	const struct rmac_source_change *change = arg;
	struct zebra_mac *zrmac = bucket->data;
	struct zevpn_rmac rmac = rmac_get(zrmac);

	if (zevpn_rmac_source(change->before, &change->zl3vni->pair.source, &rmac))
		zl3vni_rmac_write(change->zl3vni, zrmac);
}

void zl3vni_rmacs_source_changed(struct zebra_l3vni *zl3vni, const struct ipaddr *before)
{
	struct rmac_source_change change = { .zl3vni = zl3vni, .before = before };

	hash_iterate(zl3vni->rmac_table, rmac_source_changed, &change);
}

/*
 * The router MAC of the next hop nh, which bgpd named: its row points to nh
 * from here on. claimed: the first word that nh is behind this router MAC, the
 * kernel can have lost a row that zebra read before it. session said it: one
 * before the session of the router MAC changes nothing.
 *
 * An L3VNI that is down gets no row, its up writes it. A row that the kernel
 * can still have for another next hop is taken out: a delete names the
 * destination, a later one would not find it.
 */
static int zl3vni_remote_rmac_add(struct zebra_l3vni *zl3vni, const struct zebra_neigh *nh,
				  bool claimed, uint32_t session)
{
	const struct ethaddr *rmac = &nh->emac;
	const struct ipaddr *vtep_ip = &nh->ip;
	bool up = is_l3vni_oper_up(zl3vni);
	struct zebra_mac *zrmac = NULL;
	struct zevpn_rmac at;
	struct ipaddr row;
	bool write = true;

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
		zrmac->fwd_info.r_vtep_ip = *vtep_ip;
		zrmac->session = session;
	} else {
		if (session < zrmac->session)
			return 0;
		zrmac->session = session;

		row = zl3vni_rmac_row(zl3vni, zrmac);
		at = rmac_get(zrmac);
		/* the last one that came is chosen, its row can be the one there is */
		write = zevpn_rmac_add(&zl3vni->pair.source, &at, vtep_ip);
		if (write) {
			if (IS_ZEBRA_DEBUG_VXLAN)
				zlog_debug("L3VNI %u Remote VTEP change(%pIA -> %pIA) for RMAC %pEA",
					   zl3vni->vni, &row, vtep_ip, rmac);

			frrtrace(4, frr_zebra, l3vni_remote_rmac_update, zl3vni->vni, &row,
				 (struct ipaddr *)vtep_ip, rmac);
		}
		rmac_set(zrmac, &at);
	}

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("%s RMAC %pEA L3VNI %u VTEP %pIA nh_list count %u", __func__, rmac,
			   zl3vni->vni, vtep_ip, listcount(zrmac->nh_list));

	if (up && (write || claimed)) {
		zl3vni_rmac_write(zl3vni, zrmac);
	} else if (write) {
		zfdb_dev_kick(zl3vni->binding->vxlan_if, zl3vni->vni, rmac);
		zfdb_br_kick_mac(zl3vni->binding, rmac, 0, true);
	}

	return 0;
}

/*
 * The first next hop behind the router MAC that a route or a segment has. The
 * others were read from the kernel. NULL: there is none.
 */
static const struct ipaddr *zl3vni_rmac_claimed_nh(struct zebra_l3vni *zl3vni,
						   const struct zebra_mac *zrmac)
{
	const struct zebra_neigh *n;
	const struct ipaddr *vtep_ip;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(zrmac->nh_list, node, vtep_ip)) {
		n = zl3vni_nh_lookup(zl3vni, vtep_ip);
		if (n && !RB_EMPTY(host_rb_tree_entry, &n->host_rb))
			return vtep_ip;
	}
	return NULL;
}

/*
 * A next hop left the router MAC: it ended, or it is behind another router
 * MAC now. If its row points to it one of those left is chosen, the first in
 * the order of ipaddr_cmp() that a route or a segment has, else the first that
 * was read from the kernel. Without any the router MAC goes, zrmac is freed.
 */
static void zl3vni_rmac_nh_left(struct zebra_l3vni *zl3vni, struct zebra_mac *zrmac,
				const struct ipaddr *vtep_ip)
{
	const struct ipaddr *first = NULL;
	struct zevpn_rmac at = rmac_get(zrmac);
	struct ipaddr row;
	bool write;

	l3vni_rmac_nh_list_nh_delete(zl3vni, zrmac, vtep_ip);
	if (listcount(zrmac->nh_list)) {
		first = zl3vni_rmac_claimed_nh(zl3vni, zrmac);
		if (!first)
			first = listgetdata(listhead(zrmac->nh_list));
	}

	write = zevpn_rmac_leave(&zl3vni->pair.source, &at, vtep_ip, first);
	rmac_set(zrmac, &at);
	if (write) {
		row = zl3vni_rmac_row(zl3vni, zrmac);
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("L3VNI %u Remote VTEP nh change(%pIA -> %pIA) for RMAC %pEA",
				   zl3vni->vni, vtep_ip, &row, &zrmac->macaddr);

		frrtrace(4, frr_zebra, l3vni_remote_vtep_nh_upd, zl3vni->vni,
			 (struct ipaddr *)vtep_ip, &row, zrmac->macaddr);

		zl3vni_rmac_write(zl3vni, zrmac);
	}

	if (first)
		return;

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("L3VNI %u RMAC %pEA vtep_ip %pIA delete", zl3vni->vni, &zrmac->macaddr,
			   vtep_ip);

	frrtrace(4, frr_zebra, l3vni_remote_rmac, 2, zl3vni->vni, (struct ipaddr *)vtep_ip,
		 &zrmac->macaddr);

	/* del the rmac entry */
	zl3vni_rmac_del(zl3vni, zrmac);
}

/* The opposite of zl3vni_rmac_nh_join(): the next hop n ends, or gets another router MAC */
static void zl3vni_rmac_nh_part(struct zebra_l3vni *zl3vni, struct zebra_neigh *n)
{
	struct zebra_mac *zrmac = zl3vni_rmac_lookup(zl3vni, &n->emac);

	if (zrmac)
		zl3vni_rmac_nh_left(zl3vni, zrmac, &n->ip);
	else if (zebra_neigh_wait_find(zl3vni->nh_waiting, n))
		zebra_neigh_wait_del(zl3vni->nh_waiting, n);
}

/*
 * Common code for look up of nh hash entry.
 */
static struct zebra_neigh *_nh_lookup(struct zebra_neigh_db_head *table, struct interface *svd_if,
				      const struct ipaddr *ip)
{
	struct zebra_neigh tmp;

	memset(&tmp, 0, sizeof(tmp));
	memcpy(&tmp.ip, ip, sizeof(struct ipaddr));
	tmp.svd_if = svd_if;

	return zebra_neigh_db_find(table, &tmp);
}

/*
 * Look up nh hash entry on a l3-vni.
 */
static struct zebra_neigh *zl3vni_nh_lookup(struct zebra_l3vni *zl3vni,
					    const struct ipaddr *ip)
{
	return _nh_lookup(zl3vni->nh_table, NULL, ip);
}

/*
 * Look up nh hash entry on a SVD.
 */
static struct zebra_neigh *svd_nh_lookup(struct interface *svd_if, const struct ipaddr *ip)
{
	return _nh_lookup(svd_nh_table, svd_if, ip);
}

/*
 * Common code for neigh add.
 */
static struct zebra_neigh *_nh_add(struct zebra_neigh_db_head *table, struct interface *svd_if,
				   const struct ipaddr *ip, const struct ethaddr *mac)
{
	struct zebra_neigh *n = NULL;

	n = _nh_lookup(table, svd_if, ip);
	if (!n) {
		n = XCALLOC(MTYPE_L3NEIGH, sizeof(struct zebra_neigh));
		n->ip = *ip;
		n->svd_if = svd_if;
		zebra_neigh_db_add(table, n);
	}

	assert(n);

	RB_INIT(host_rb_tree_entry, &n->host_rb);

	memcpy(&n->emac, mac, ETH_ALEN);
	SET_FLAG(n->flags, ZEBRA_NEIGH_REMOTE);
	SET_FLAG(n->flags, ZEBRA_NEIGH_REMOTE_NH);

	return n;
}

/*
 * Add neighbor entry.
 */
static struct zebra_neigh *zl3vni_nh_add(struct zebra_l3vni *zl3vni,
					 const struct ipaddr *ip,
					 const struct ethaddr *mac)
{
	struct zebra_neigh *n = _nh_add(zl3vni->nh_table, NULL, ip, mac);

	zl3vni_rmac_nh_join(zl3vni, n);
	return n;
}

/*
 * The one end of a next hop, whatever ends it: it gives back its reference to
 * the SVD neighbor and leaves its router MAC, whose row never points to it
 * from here on.
 */
static int zl3vni_nh_del(struct zebra_l3vni *zl3vni, struct zebra_neigh *n)
{
	struct host_rb_entry *hle;

	zl3vni_nh_svd_release(zl3vni, n);

	while (!RB_EMPTY(host_rb_tree_entry, &n->host_rb)) {
		hle = RB_ROOT(host_rb_tree_entry, &n->host_rb);

		RB_REMOVE(host_rb_tree_entry, &n->host_rb, hle);
		XFREE(MTYPE_HOST_PREFIX, hle);
	}

	zebra_neigh_db_del(zl3vni->nh_table, n);
	zl3vni_rmac_nh_part(zl3vni, n);

	XFREE(MTYPE_L3NEIGH, n);

	return 0;
}

/*
 * Add Single VXlan Device neighbor entry.
 */
static struct zebra_neigh *svd_nh_add(struct interface *svd_if, const struct ipaddr *ip,
				      const struct ethaddr *mac)
{
	return _nh_add(svd_nh_table, svd_if, ip, mac);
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
	return _nh_install(zl3vni, n->svd_if, n);
}

/*
 * Uninstall SVD remote nh from the kernel.
 */
static int svd_nh_uninstall(struct zebra_neigh *n)
{
	return _nh_uninstall(n->svd_if, n);
}

/* Add remote vtep as a neigh entry */
static int zl3vni_remote_nh_add(struct zebra_l3vni *zl3vni, const struct ipaddr *vtep_ip,
				const struct ethaddr *rmac, const struct evpn_nh_holder *holder,
				uint32_t session)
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
					   zl3vni->vrf_id, zvrf ? zvrf->table_id : 0, &holder->p);
			}
			return -1;
		}

		/* install the nh neigh in kernel */
		if (!is_zero_mac(rmac))
			zl3vni_nh_install(zl3vni, nh);
	} else if (memcmp(&nh->emac, rmac, ETH_ALEN) != 0) {
		/*
		 * Don't let a zero RMAC (e.g. from type-2 MAC/IP imports)
		 * overwrite a valid RMAC previously installed by a type-5
		 * prefix route.
		 */
		if (is_zero_mac(rmac)) {
			if (RB_EMPTY(host_rb_tree_entry, &nh->host_rb))
				zl3vni_nh_install(zl3vni, nh);
			rb_find_or_add_host(&nh->host_rb, holder, session);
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
			  zl3vni->vni, vtep_ip, &nh->emac, rmac, &holder->p);

		if (IS_ZEBRA_DEBUG_VXLAN) {
			struct zebra_vrf *zvrf = zebra_vrf_lookup_by_id(zl3vni->vrf_id);

			zlog_debug("L3VNI %u RMAC change(%pEA --> %pEA) for nexthop %pIA, (%s:%u:%u)%pFX",
				   zl3vni->vni, &nh->emac, rmac, vtep_ip, zvrf_name(zvrf),
				   zl3vni->vrf_id, zvrf ? zvrf->table_id : 0, &holder->p);
		}

		frrtrace(5, frr_zebra, remote_nh_add_rmac_change, zl3vni->vni, &nh->emac, rmac,
			 vtep_ip, nh->refcnt);

		zl3vni_rmac_nh_part(zl3vni, nh);
		memcpy(&nh->emac, rmac, ETH_ALEN);
		zl3vni_rmac_nh_join(zl3vni, nh);
		/* install (update) the nh neigh in kernel */
		zl3vni_nh_install(zl3vni, nh);
	} else {
		/* the first claim of one read from the kernel, which can have lost it since */
		if (RB_EMPTY(host_rb_tree_entry, &nh->host_rb) && !is_zero_mac(rmac))
			zl3vni_nh_install(zl3vni, nh);
	}

	rb_find_or_add_host(&nh->host_rb, holder, session);

	return 0;
}

/* Del remote vtep as a neigh entry */
static void zl3vni_remote_nh_del(struct zebra_l3vni *zl3vni, struct zebra_neigh *nh,
				 const struct evpn_nh_holder *holder)
{
	rb_delete_host(&nh->host_rb, holder);

	if (RB_EMPTY(host_rb_tree_entry, &nh->host_rb)) {
		/* uninstall from kernel */
		zl3vni_nh_uninstall(zl3vni, nh);

		/* delete the nh entry */
		zl3vni_nh_del(zl3vni, nh);
	}
}

/*
 * The SVD neighbor of the L3VNI next hop n, whose L3VNI is on a single VXLAN
 * device: made with the router MAC of n, which it can have from the kernel, or
 * updated to that of the route to host_prefix, if that names one. The next hop
 * holds one reference to it, however many routes use the next hop.
 */
static void zl3vni_nh_svd_hold(struct zebra_l3vni *zl3vni, struct zebra_neigh *n,
			       const struct ethaddr *rmac, const struct prefix *host_prefix)
{
	const struct ipaddr *vtep_ip = &n->ip;
	struct zebra_neigh *nh;
	bool install = false;

	/* SVD backed VNI check */
	if (!IS_ZL3VNI_SVD_BACKED(zl3vni))
		return;

	/* Create the SVD next hop entry, or update its mac, if necessary. */
	nh = n->svd_nh ? n->svd_nh : svd_nh_lookup(zl3vni->binding->vxlan_if, vtep_ip);
	if (!nh) {
		nh = svd_nh_add(zl3vni->binding->vxlan_if, vtep_ip, &n->emac);
	} else if (memcmp(&nh->emac, rmac, ETH_ALEN) != 0 && !is_zero_mac(rmac)) {
		/*
		 * The same VTEP-IP is advertising a different RMAC for a
		 * different L3VNI/VRF.  The neighbor table of a single VXLAN
		 * device can only hold a single RMAC per VTEP-IP.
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
		install = true;
	}

	if (!n->svd_nh) {
		n->svd_nh = nh;
		nh->refcnt++;
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("SVD NH ADD refcnt (%u) for nexthop %pIA", nh->refcnt, vtep_ip);

		/* the first time we have seen it */
		if (nh->refcnt == 1)
			install = true;
	}

	/* install (update) the nh neigh in kernel */
	if (install && !is_zero_mac(&nh->emac))
		svd_nh_install(zl3vni, nh);
}

/*
 * Release the reference the L3VNI next hop n holds to the SVD neighbor of
 * its address; the last reference uninstalls and deletes it.
 */
static void zl3vni_nh_svd_release(struct zebra_l3vni *zl3vni, struct zebra_neigh *n)
{
	struct zebra_neigh *nh = n->svd_nh;

	if (!nh)
		return;
	n->svd_nh = NULL;

	if (nh->refcnt)
		nh->refcnt--;

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("L3VNI %u SVD NH Del refcnt (%u) for nexthop %pIA", zl3vni->vni,
			   nh->refcnt, &n->ip);

	/* Last refcnt on NH, remove it completely. */
	if (nh->refcnt == 0) {
		svd_nh_uninstall(nh);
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

void zl3vni_name(const struct zebra_l3vni *zl3vni, struct zapi_evpn_name *name)
{
	zapi_evpn_name_l3(name, zl3vni->key.domain, zl3vni->key.entry, zl3vni->vni);
}

static void zl3vni_name_put(struct stream *s, const struct zebra_l3vni *zl3vni)
{
	struct zapi_evpn_name name;

	zl3vni_name(zl3vni, &name);
	zapi_evpn_name_encode(s, &name);
}

struct zebra_l3vni *zl3vni_add(const struct zevpn_inst_key *key, vni_t vni)
{
	struct zebra_l3vni tmp_zl3vni;
	struct zebra_l3vni *zl3vni = NULL;

	memset(&tmp_zl3vni, 0, sizeof(tmp_zl3vni));
	tmp_zl3vni.vni = vni;

	zl3vni = hash_get(zrouter.l3vni_table, &tmp_zl3vni, zl3vni_alloc);

	zl3vni->key = *key;
	zl3vni->vrf_id = VRF_UNKNOWN;
	zevpn_set_svi(zl3vni->binding, NULL);
	zevpn_set_vxlan(zl3vni->binding, NULL);
	zl3vni->misplaced_svi = IFINDEX_INTERNAL;
	zl3vni->l2vnis = list_new();
	zl3vni->l2vnis->cmp = zebra_evpn_list_cmp;

	/* Create hash table for remote RMAC */
	zl3vni->rmac_table = zebra_mac_db_create("Zebra L3-VNI RMAC-Table");

	/* Create hash table for neighbors */
	zebra_neigh_db_init(zl3vni->nh_table);
	zebra_neigh_wait_init(zl3vni->nh_waiting);

	return zl3vni;
}

void zl3vni_del(struct zebra_l3vni *zl3vni)
{
	struct zebra_l3vni *tmp_zl3vni;

	/* a held instance is empty */
	assert(zl3vni->vrf_id == VRF_UNKNOWN && list_isempty(zl3vni->l2vnis) &&
	       !hashcount(zl3vni->rmac_table) && !zebra_neigh_db_count(zl3vni->nh_table));

	/* free the list of l2vnis */
	list_delete(&zl3vni->l2vnis);
	zl3vni->l2vnis = NULL;

	/* Free the rmac table */
	hash_clean_and_free(&zl3vni->rmac_table, NULL);

	/* Free the nh table */
	zebra_neigh_wait_fini(zl3vni->nh_waiting);
	zebra_neigh_db_fini(zl3vni->nh_table);

	darr_free(zl3vni->misplaced_warned);

	/* Free the VNI hash entry and allocated memory. */
	tmp_zl3vni = hash_release(zrouter.l3vni_table, zl3vni);
	if (tmp_zl3vni)
		zevpn_binding_end(&tmp_zl3vni->binding);
	XFREE(MTYPE_ZL3VNI, tmp_zl3vni);
}

/*
 * The device of the L3VNI's VNI (zebra_vxlan_vni_device()): NULL if none or
 * several devices carry it, or the one has its link in another namespace
 * than the EVPN instance.
 */
struct interface *zl3vni_map_to_vxlan_if(struct zebra_l3vni *zl3vni)
{
	if (zebra_vrf_get_evpn() == NULL)
		return NULL;
	return zebra_vxlan_vni_device(zl3vni->vni, NULL);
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
		return zevpn_domain_transport() ? ZL3VNI_NO_VRF : ZL3VNI_TRANSPORT_DISABLED;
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
	if (zebra_vxlan_if_vlan_blocked(zif, zl3vni->vni))
		return ZL3VNI_VLAN_BLOCKED;
	if (!zl3vni->binding->svi_if || !zl3vni_svi_bound(zl3vni))
		return ZL3VNI_NO_SVI;
	if (!if_is_operative(zl3vni->binding->svi_if))
		return ZL3VNI_SVI_DOWN;
	/* the VRF itself, not its number: two VRFs can have one id, the bound one is found by it */
	if (zl3vni->binding->svi_if->vrf != vrf_lookup_by_id(zl3vni->vrf_id))
		return ZL3VNI_VRF_MISMATCH;
	if (!zl3vni->pair.held)
		return ZL3VNI_BRIDGE_UNSETTLED;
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

bool zl3vni_up_but_for_pair(const struct zebra_l3vni *zl3vni)
{
	enum zl3vni_down_reason reason = zl3vni_down_reason_why(zl3vni, false);

	return reason == ZL3VNI_UP || reason == ZL3VNI_BRIDGE_UNSETTLED;
}

static const char *const zl3vni_down_reason_names[] = {
	[ZL3VNI_UP] = NULL,
	[ZL3VNI_EVPN_DISABLED] = "evpn-disabled",
	[ZL3VNI_TRANSPORT_DISABLED] = "transport-disabled",
	[ZL3VNI_NO_VRF] = "no-vrf",
	[ZL3VNI_NO_VXLAN_DEVICE] = "no-vxlan-device",
	[ZL3VNI_AMBIGUOUS] = "ambiguous",
	[ZL3VNI_VXLAN_DEVICE_DOWN] = "vxlan-device-down",
	[ZL3VNI_NO_BRIDGE] = "no-bridge",
	[ZL3VNI_VLAN_BLOCKED] = "vlan-blocked",
	[ZL3VNI_NO_SVI] = "no-svi",
	[ZL3VNI_SVI_DOWN] = "svi-down",
	[ZL3VNI_VRF_MISMATCH] = "vrf-mismatch",
	[ZL3VNI_BRIDGE_UNSETTLED] = "bridge-unsettled",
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
	if (svi->vrf == vrf_lookup_by_id(zl3vni->vrf_id)) {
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

/* whether a port of the SVI's bridge is the device of an L3VNI */
static int zl3vni_from_svi_port(struct interface *tmp_if, void *_in_param)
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

	/* See if this interface maps to a VxLAN: ask the bridge's ports */
	zebra_l2_bridge_port_walk(br_if, zl3vni_from_svi_port, &in_param);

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

bool zl3vni_told(const struct zebra_l3vni *zl3vni)
{
	/* the newest session, the one the messages go to */
	const struct zserv *client = zserv_find_client(ZEBRA_ROUTE_BGP, 0);

	return client && zl3vni->told_session && zl3vni->told_session == client->generation;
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
	struct ipaddr source;

	client = zserv_find_client(ZEBRA_ROUTE_BGP, 0);
	/* BGP may not be running. */
	if (!client)
		return 0;

	if (!zebra_evpn_l3vni_admitted(zl3vni->vni)) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("L3VNI %u is held, not sent", zl3vni->vni);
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

	s = stream_new(ZEBRA_SMALL_PACKET_SIZE + ZAPI_EVPN_NAME_MAX);

	/* The message is used for both vni add and/or update like
	 * vrr mac is added for l3vni SVI.
	 */
	zclient_create_header(s, ZEBRA_L3VNI_ADD, zl3vni_vrf_id(zl3vni));
	zl3vni_name_put(s, zl3vni);
	stream_put(s, &svi_rmac, sizeof(struct ethaddr));

	/* Without an explicit local address on the VXLAN interface, the kernel
	 * selects the source address and defaults to IPv4 (AF_INET). Send an
	 * unspecified IPv4 address to BGP in that case.
	 *
	 * IPv6 VTEPs with an implicit local address ("local ::") are not
	 * supported: the kernel does not report this address over netlink, so
	 * the VTEP is wrongly considered as IPv4.
	 */
	source = zl3vni->pair.source;
	if (IS_IPADDR_NONE(&source)) {
		SET_IPADDR_V4(&source);
		source.ipaddr_v4.s_addr = INADDR_ANY;
	}
	stream_put_ipaddr(s, &source);
	/* the reserved field of the body, zero (lib/zclient.h) */
	stream_putl(s, 0);
	stream_putl(s, zl3vni->binding->svi_if->ifindex);
	stream_put(s, &vrr_rmac, sizeof(struct ethaddr));
	stream_putl(s, is_anycast_mac);

	/* Write packet size. */
	stream_putw_at(s, 0, stream_get_endp(s));

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("Send L3VNI ADD %u VRF %s RMAC %pEA VRR %pEA local-ip %pIA to %s",
			   zl3vni->vni, vrf_id_to_name(zl3vni_vrf_id(zl3vni)), &svi_rmac,
			   &vrr_rmac, &source, zebra_route_string(client->proto));

	client->l3vniadd_cnt++;
	zl3vni->told_session = client->generation;
	return zserv_send_message(client, s);
}

/*
 * Inform BGP about local l3-VNI deletion.
 */
static int zl3vni_send_del_to_client(struct zebra_l3vni *zl3vni)
{
	struct stream *s = NULL;
	struct zserv *client = NULL;

	zl3vni->told_session = 0;

	client = zserv_find_client(ZEBRA_ROUTE_BGP, 0);
	/* BGP may not be running. */
	if (!client)
		return 0;

	s = stream_new(ZEBRA_SMALL_PACKET_SIZE + ZAPI_EVPN_NAME_MAX);

	zclient_create_header(s, ZEBRA_L3VNI_DEL, zl3vni_vrf_id(zl3vni));
	zl3vni_name_put(s, zl3vni);

	/* Write packet size. */
	stream_putw_at(s, 0, stream_get_endp(s));

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("Send L3VNI DEL %u VRF %s to %s", zl3vni->vni,
			   vrf_id_to_name(zl3vni_vrf_id(zl3vni)),
			   zebra_route_string(client->proto));

	client->l3vnidel_cnt++;
	return zserv_send_message(client, s);
}

static void zl3vni_rmac_install_iter(struct hash_bucket *bucket, void *arg)
{
	struct zebra_mac *zrmac = bucket->data;
	struct zebra_l3vni *zl3vni = arg;

	if (zl3vni_rmac_claimed_nh(zl3vni, zrmac))
		zl3vni_rmac_write(zl3vni, zrmac);
}

/*
 * Write what the L3VNI has of its remote VTEPs to its devices: the next hops
 * to the SVI, on a single VXLAN device to that one too, the router MACs to the
 * VXLAN device. The kernel drops them from a device that goes down, and takes
 * none for one that is down. What was read from the kernel and no route or
 * segment has claimed is left out: the claim writes it.
 *
 * A next hop that was named while the L3VNI was down gets its SVD neighbor
 * here: other L3VNIs can have that one too, one that is down changes nothing
 * of it.
 */
static void zl3vni_remote_install(struct zebra_l3vni *zl3vni)
{
	const struct host_rb_entry *hle;
	struct zebra_neigh *n;

	frr_each (zebra_neigh_db, zl3vni->nh_table, n) {
		hle = RB_ROOT(host_rb_tree_entry, &n->host_rb);
		if (!hle)
			continue;
		if (!n->svd_nh)
			zl3vni_nh_svd_hold(zl3vni, n, &n->emac, &hle->holder.p);
		/* a segment's next hop whose router MAC no route has named yet */
		if (!is_zero_mac(&n->emac))
			zl3vni_nh_install(zl3vni, n);
		if (n->svd_nh && !is_zero_mac(&n->svd_nh->emac))
			svd_nh_install(zl3vni, n->svd_nh);
	}
	hash_iterate(zl3vni->rmac_table, zl3vni_rmac_install_iter, zl3vni);
}

/*
 * The one place an L3VNI comes up, whichever of its devices was the last:
 * its tables are what the kernel has to have, no event is told to repair it.
 */
void zebra_vxlan_process_l3vni_oper_up(struct zebra_l3vni *zl3vni)
{
	if (!zl3vni)
		return;

	zl3vni_remote_install(zl3vni);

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

	/* bgpd was told of the end of a held one when it lost its VRF */
	if (zebra_evpn_l3vni_admitted(zl3vni->vni)) {
		frrtrace(3, frr_zebra, send_l3vni_oper_to_client, zl3vni->vrf_id, zl3vni->vni, 1);
		zl3vni_send_del_to_client(zl3vni);
	}
	if (IS_ZL3VNI_SVD_BACKED(zl3vni))
		zebra_nhg_svd_changed(zl3vni->binding->vxlan_if);
}

struct l3vni_walk_ctx {
	struct zebra_l3vni *zl3vni;
	/* as in struct l2vni_walk_ctx */
	bool gr_stale_cleanup;
	int64_t stale_up_to;
	unsigned int *left;
};

/* Whether bgpd itself has the next hop, for its segments: a hold of no table of the RIB */
static bool zl3vni_nh_is_bgpds(struct zebra_neigh *n)
{
	/* it names an EVPN prefix, which is behind those of the routes */
	const struct host_rb_entry *hle = RB_MAX(host_rb_tree_entry, &n->host_rb);

	return hle && hle->holder.vrf_id == VRF_UNKNOWN;
}

/*
 * bgpd's own holds on a next hop end that no session behind the cut told,
 * whatever a route with the next hop did. Those of the RIB's
 * routes stay: the RIB sweeps its stale routes itself, and the next hop leaves
 * with the last.
 */
static void zl3vni_nh_release_client(struct zebra_l3vni *zl3vni, struct zebra_neigh *n,
				     int64_t stale_up_to)
{
	struct host_rb_entry *hle, *next;
	bool had = zl3vni_nh_is_bgpds(n);

	RB_FOREACH_SAFE (hle, host_rb_tree_entry, &n->host_rb, next)
		if (hle->holder.vrf_id == VRF_UNKNOWN &&
		    rib_session_is_stale(hle->session, stale_up_to))
			rb_delete_host(&n->host_rb, &hle->holder);
	if (had && !zl3vni_nh_is_bgpds(n))
		zebra_rib_queue_evpn_leaf_look(zl3vni->vrf_id, &n->ip);
}

/* delete and uninstall rmac hash entry */
static int zl3vni_del_rmac_hash_entry(struct hash_bucket *bucket, void *ctx)
{
	struct zebra_mac *zrmac = NULL;
	struct zebra_l3vni *zl3vni = NULL;
	struct l3vni_walk_ctx *wctx = ctx;

	zrmac = (struct zebra_mac *)bucket->data;
	zl3vni = wctx->zl3vni;

	if (zebra_evpn_sweep_turn_over(wctx->left))
		return HASHWALK_ABORT;

	/*
	 * If we are doing stale cleanup but this RMAC is not
	 * marked stale, or a next hop that stays has it, then do not delete it
	 */
	if (wctx->gr_stale_cleanup && (!rib_session_is_stale(zrmac->session, wctx->stale_up_to) ||
				       listcount(zrmac->nh_list)))
		return HASHWALK_CONTINUE;
	zebra_evpn_sweep_row_ends(wctx->left);

	zl3vni_rmac_del(zl3vni, zrmac);
	return HASHWALK_CONTINUE;
}

/* delete and uninstall nh hash entry */
static void zl3vni_del_nh_hash_entry(struct l3vni_walk_ctx *wctx, struct zebra_neigh *n)
{
	struct zebra_l3vni *zl3vni = NULL;

	zl3vni = (struct zebra_l3vni *)wctx->zl3vni;

	if (zebra_evpn_sweep_turn_over(wctx->left))
		return;

	/*
	 * A stale cleanup leaves a next hop that somebody still has. One that
	 * nobody has is from the kernel, and nobody said it since.
	 */
	if (wctx->gr_stale_cleanup) {
		zl3vni_nh_release_client(zl3vni, n, wctx->stale_up_to);
		if (!RB_EMPTY(host_rb_tree_entry, &n->host_rb))
			return;
	}
	zebra_evpn_sweep_row_ends(wctx->left);

	zl3vni_nh_uninstall(zl3vni, n);
	zl3vni_nh_del(zl3vni, n);
}

/* All goes, the router MACs first: no row moves from one next hop to another on the way. */
void zl3vni_remote_flush(struct zebra_l3vni *zl3vni)
{
	struct l3vni_walk_ctx wctx = { .zl3vni = zl3vni };
	struct zebra_neigh *n;

	hash_walk(zl3vni->rmac_table, zl3vni_del_rmac_hash_entry, &wctx);
	frr_each_safe (zebra_neigh_db, zl3vni->nh_table, n)
		zl3vni_del_nh_hash_entry(&wctx, n);
}

/*
 * 1 when the router-MAC was queued for install, 0 when zebra has no
 * such MAC.
 */
static int zebra_vxlan_readd_remote_rmac(struct zebra_l3vni *zl3vni, struct ethaddr *rmac)
{
	struct zebra_mac *zrmac = NULL;

	zrmac = zl3vni_rmac_lookup(zl3vni, rmac);
	if (!zrmac)
		return 0;

	zl3vni_rmac_write(zl3vni, zrmac);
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

/*
 * holder has the next hop of zl3vni from here on.
 *
 * Who needs a next hop does not depend on the state of the L3VNI: the hold is
 * taken also while that is down, and nothing is written then. The up writes
 * what is held, bgpd does not always tell it again. A down leaves the holds.
 * Without its VXLAN device an L3VNI has no next hops, zl3vni_remote_flush()
 * ends the holds with the device.
 */
static void zl3vni_route_add(struct zebra_l3vni *zl3vni, const struct ethaddr *rmac,
			     const struct ipaddr *vtep_ip, const struct evpn_nh_holder *holder,
			     uint32_t session)
{
	struct zebra_neigh *nh;
	bool claimed;

	if (!zl3vni->binding->vxlan_if)
		return;

	nh = zl3vni_nh_lookup(zl3vni, vtep_ip);

	/*
	 * A route of the session before can come out of the queue behind what
	 * the new session said of its next hop: it has the next hop, the router
	 * MAC is the one said last.
	 */
	if (nh && !is_zero_mac(rmac) && memcmp(&nh->emac, rmac, ETH_ALEN) &&
	    session < zl3vni_nh_session(nh)) {
		rb_find_or_add_host(&nh->host_rb, holder, session);
		return;
	}

	claimed = !nh || RB_EMPTY(host_rb_tree_entry, &nh->host_rb) ||
		  (!is_zero_mac(rmac) && memcmp(&nh->emac, rmac, ETH_ALEN));

	/*
	 * add the next hop neighbor -
	 * neigh to be installed is the ipv6 nexthop neigh
	 */
	zl3vni_remote_nh_add(zl3vni, vtep_ip, rmac, holder, session);
	nh = zl3vni_nh_lookup(zl3vni, vtep_ip);
	if (!nh)
		return;

	/* and the SVD next hop neighbor it needs, which the up makes anew if it is another one */
	if (is_l3vni_oper_up(zl3vni))
		zl3vni_nh_svd_hold(zl3vni, nh, rmac, &holder->p);
	else if (nh->svd_nh && !is_zero_mac(rmac) && memcmp(&nh->svd_nh->emac, rmac, ETH_ALEN))
		zl3vni_nh_svd_release(zl3vni, nh);

	/*
	 * add the rmac - remote rmac to be installed is against the
	 * nexthop address. A word without one says nothing new of the router
	 * MAC that the next hop has.
	 */
	if (claimed || !is_zero_mac(rmac))
		zl3vni_remote_rmac_add(zl3vni, nh, claimed, session);
}

/* holder no longer has the next hop of zl3vni, if it had it */
static void zl3vni_route_del(struct zebra_l3vni *zl3vni, const struct ipaddr *vtep_ip,
			     const struct evpn_nh_holder *holder)
{
	struct zebra_neigh *nh;

	nh = zl3vni_nh_lookup(zl3vni, vtep_ip);
	if (!nh)
		return;

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("l3vni %u del nexthop: rmac %pEA vtep-ip %pIA", zl3vni->vni, &nh->emac,
			   vtep_ip);
	/* with the last route it ends */
	zl3vni_remote_nh_del(zl3vni, nh, holder);
	if (holder->vrf_id == VRF_UNKNOWN && zl3vni->vrf_id != VRF_UNKNOWN)
		zebra_rib_queue_evpn_leaf_look(zl3vni->vrf_id, vtep_ip);
}

/* The next hop of a route of the RIB: the L3VNI is the one its VRF has now. */
void zebra_vxlan_evpn_vrf_route_add(vrf_id_t vrf_id, const struct ethaddr *rmac,
				    const struct ipaddr *vtep_ip,
				    const struct evpn_nh_holder *holder, uint32_t session)
{
	struct zebra_l3vni *zl3vni = zl3vni_from_vrf(vrf_id);

	if (zl3vni)
		zl3vni_route_add(zl3vni, rmac, vtep_ip, holder, session);
}

void zebra_vxlan_evpn_vrf_route_del(vrf_id_t vrf_id, const struct ipaddr *vtep_ip,
				    const struct evpn_nh_holder *holder)
{
	struct zebra_l3vni *zl3vni = zl3vni_from_vrf(vrf_id);

	if (zl3vni)
		zl3vni_route_del(zl3vni, vtep_ip, holder);
}

/* The L3VNI that bgpd named, in the life that it was told for. */
static struct zebra_l3vni *zl3vni_of_life(vni_t l3vni, uint64_t incarnation)
{
	struct zebra_l3vni *zl3vni = zl3vni_lookup(l3vni);

	return zl3vni && zl3vni->incarnation == incarnation ? zl3vni : NULL;
}

/*
 * The next hop of a segment, of the L3VNI that bgpd named. One that lost its
 * VRF was flushed with that and takes none until it has one again: bgpd tells
 * it anew then. What bgpd ends is ended all the same.
 */
void zebra_vxlan_evpn_l3vni_nh_add(vni_t l3vni, uint64_t incarnation, const struct ethaddr *rmac,
				   const struct ipaddr *vtep_ip,
				   const struct evpn_nh_holder *holder, uint32_t session)
{
	struct zebra_l3vni *zl3vni = zl3vni_of_life(l3vni, incarnation);

	if (zl3vni && zl3vni->vrf_id != VRF_UNKNOWN)
		zl3vni_route_add(zl3vni, rmac, vtep_ip, holder, session);
}

void zebra_vxlan_evpn_l3vni_nh_del(vni_t l3vni, uint64_t incarnation, const struct ipaddr *vtep_ip,
				   const struct evpn_nh_holder *holder)
{
	struct zebra_l3vni *zl3vni = zl3vni_of_life(l3vni, incarnation);

	if (zl3vni)
		zl3vni_route_del(zl3vni, vtep_ip, holder);
}

/* Whether bgpd has the leaf nh, a member of a group of the tenant of the L3VNI */
static bool zl3vni_leaf_is_bgpds(const struct nexthop *nh, void *arg)
{
	struct zebra_neigh *n;
	struct ipaddr vtep_ip;

	if (!nexthop_leaf(nh, &vtep_ip))
		return false;
	n = zl3vni_nh_lookup(arg, &vtep_ip);
	return n && zl3vni_nh_is_bgpds(n);
}

void zebra_vxlan_evpn_leaf_look(vrf_id_t tenant, const struct ipaddr *vtep_ip)
{
	struct zebra_l3vni *zl3vni = zl3vni_from_vrf(tenant);
	struct zebra_neigh *n;

	/* its groups go over the SVI */
	if (!zl3vni || !zl3vni->binding->svi_if)
		return;
	n = zl3vni_nh_lookup(zl3vni, vtep_ip);
	if (n && zl3vni_nh_is_bgpds(n))
		return;
	zebra_nhg_leaf_gone(zl3vni->binding->svi_if, vtep_ip, zl3vni_leaf_is_bgpds, zl3vni);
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

	zl3vni_print_rmac(zl3vni, zrmac, vty, json);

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
	wctx.zl3vni = zl3vni;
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

/* The next hop ip on each single VXLAN device that has it, in JSON by the device's name */
static void svd_print_nh(struct vty *vty, const struct ipaddr *ip, json_object *json)
{
	json_object *json_nh = NULL;
	struct zebra_neigh *n;
	bool found = false;

	frr_each (zebra_neigh_db, svd_nh_table, n) {
		if (!ipaddr_is_same(&n->ip, ip))
			continue;
		found = true;
		if (json)
			json_nh = json_object_new_object();
		zl3vni_print_nh(NULL, n, vty, json_nh);
		if (json)
			json_object_object_add(json, n->svd_if->name, json_nh);
	}

	if (json)
		vty_json(vty, json);
	else if (!found)
		vty_out(vty, "%% Requested next-hop not present on a single VXLAN device\n");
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
	if (!l3vni) {
		svd_print_nh(vty, ip, json);
		return;
	}

	zl3vni = zl3vni_lookup(l3vni);
	if (!zl3vni) {
		if (use_json)
			vty_json(vty, json);
		else
			vty_out(vty, "%% L3-VNI %u does not exist\n", l3vni);
		return;
	}

	n = zl3vni_nh_lookup(zl3vni, ip);

	if (!n) {
		if (use_json)
			vty_json_empty(vty, json);
		else
			vty_out(vty,
				"%% Requested next-hop not present for L3-VNI %u\n",
				l3vni);
		return;
	}

	zl3vni_print_nh(zl3vni, n, vty, json);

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

/* The next hops on the single VXLAN devices, in JSON by the device's name, then by address */
void zebra_vxlan_print_nh_svd(struct vty *vty, bool use_json)
{
	struct nh_walk_ctx wctx = { .vty = vty };
	json_object *json = NULL, *json_dev;
	struct zebra_neigh *n;
	uint32_t num_nh;

	if (!zebra_evpn_on()) {
		if (use_json)
			vty_json_empty(vty, NULL);
		return;
	}

	num_nh = zebra_neigh_db_count(svd_nh_table);
	if (use_json) {
		json = json_object_new_object();
		if (num_nh)
			json_object_int_add(json, "numNextHops", num_nh);
	} else if (num_nh) {
		vty_out(vty, "Number of NH Neighbors known for all single VXLAN devices: %u\n",
			num_nh);
		vty_out(vty, "%-39s %-17s %s\n", "IP", "RMAC", "VXLAN device");
	}

	frr_each (zebra_neigh_db, svd_nh_table, n) {
		if (!json) {
			vty_out(vty, "%-39pIA %-17pEA %s\n", &n->ip, &n->emac, n->svd_if->name);
			continue;
		}
		if (!json_object_object_get_ex(json, n->svd_if->name, &json_dev)) {
			json_dev = json_object_new_object();
			json_object_object_add(json, n->svd_if->name, json_dev);
		}
		wctx.json = json_dev;
		zl3vni_print_nh_hash(&wctx, n);
	}

	if (json)
		vty_json(vty, json);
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
void zebra_vxlan_print_neigh_vni(struct vty *vty, vni_t vni, bool use_json)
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
void zebra_vxlan_print_neigh_all_vni(struct vty *vty, bool print_dup, bool use_json)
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

	zevpn_l2_walk(zevpn_print_neigh_all_evpn, args);
	if (use_json)
		vty_json(vty, json);
}

/*
 * Display neighbors across all VNIs in detail(VTY command handler).
 */
void zebra_vxlan_print_neigh_all_vni_detail(struct vty *vty, bool print_dup, bool use_json)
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

	zevpn_l2_walk(zevpn_print_neigh_all_evpn_detail, args);
	if (use_json)
		vty_json(vty, json);
}

/*
 * Display specific neighbor for a VNI, if present (VTY command handler).
 */
void zebra_vxlan_print_specific_neigh_vni(struct vty *vty, vni_t vni, struct ipaddr *ip,
					  bool use_json)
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
void zebra_vxlan_print_neigh_vni_vtep(struct vty *vty, vni_t vni, struct ipaddr *vtep_ip,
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
void zebra_vxlan_print_neigh_vni_dad(struct vty *vty, vni_t vni, bool use_json)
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
void zebra_vxlan_print_macs_vni(struct vty *vty, vni_t vni, bool use_json, bool detail)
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
			vty_out(vty, "Entries of the VXLAN device in work or refused: %u\n",
				zfdb_dev_open(zevpn->binding->vxlan_if, vni));
			vty_out(vty,
				"Flags: N=sync-neighs, I=local-inactive, P=peer-active, X=peer-proxy\n");
			vty_out(vty, "%-17s %-6s %-5s %-39s %-5s %s\n", "MAC", "Type", "Flags",
				"Intf/Remote ES/VTEP", "VLAN", "Seq #'s");
		}
	} else {
		json_object_int_add(json, "numMacs", num_macs);
		json_object_int_add(json, "numVxlanRowsOpen",
				    zfdb_dev_open(zevpn->binding->vxlan_if, vni));
	}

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
void zebra_vxlan_print_macs_all_vni(struct vty *vty, bool print_dup, bool use_json)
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
	zevpn_l2_walk(zevpn_print_mac_all_evpn, &wctx);

	if (use_json) {
		frr_json_set_complete(json);
		frr_json_vty_out(vty, json);
	}
}

/*
 * Display MACs in detail for all VNIs (VTY command handler).
 */
void zebra_vxlan_print_macs_all_vni_detail(struct vty *vty, bool print_dup, bool use_json)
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

	zevpn_l2_walk(zevpn_print_mac_all_evpn_detail, &wctx);

	if (use_json) {
		frr_json_set_complete(json);
		frr_json_vty_out(vty, json);
	}
}

/*
 * Display MACs for all VNIs (VTY command handler).
 */
void zebra_vxlan_print_macs_all_vni_vtep(struct vty *vty, struct ipaddr *vtep_ip, bool use_json)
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
	zevpn_l2_walk(zevpn_print_mac_all_evpn, &wctx);

	if (use_json)
		vty_json(vty, json);
}

/*
 * Display specific MAC for a VNI, if present (VTY command handler).
 */
void zebra_vxlan_print_specific_mac_vni(struct vty *vty, vni_t vni, struct ethaddr *macaddr,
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
void zebra_vxlan_print_macs_vni_dad(struct vty *vty, vni_t vni, bool use_json)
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

static void zevpn_clear_dup_detect_one(struct zebra_evpn *zevpn, void *zvrf)
{
	zevpn_clear_dup_detect(zevpn, zvrf);
}

int zebra_vxlan_clear_dup_detect_vni_all(struct zebra_vrf *zvrf)
{
	if (!zebra_evpn_on())
		return 0;

	zevpn_l2_walk(zevpn_clear_dup_detect_one, zvrf);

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
void zebra_vxlan_print_macs_vni_vtep(struct vty *vty, vni_t vni, struct ipaddr *vtep_ip,
				     bool use_json)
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

void zebra_vxlan_print_vni(struct vty *vty, vni_t vni, bool use_json, json_object *json_array)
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
		zevpn_undeclared_show(vty, json);
		if (uj)
			vty_json(vty, json);
		return;
	}

	zvrf = zebra_vrf_get_evpn();

	num_l3vnis = hashcount(zrouter.l3vni_table);
	num_l2vnis = zevpn_domain_l2_count();
	num_vnis = num_l2vnis + num_l3vnis;

	if (uj) {
		json_object_int_add(json, "numVnis", num_vnis);
		json_object_int_add(json, "numL2Vnis", num_l2vnis);
		json_object_int_add(json, "numL3Vnis", num_l3vnis);
		/* the VRF that holds the EVPN objects */
		json_object_string_add(json, "evpnVrf", zvrf_name(zvrf));
		json_object_boolean_add(json, "declaredDomain", zevpn_domain_declared());
		json_object_boolean_add(json, "declaredVxlanEnabled", zevpn_domain_transport());
		json_object_string_add(json, "declaredUnderlayVrf", zebra_evpn_underlay_name());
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
	zevpn_undeclared_show(vty, json);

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

void zebra_vxlan_print_vnis(struct vty *vty, bool use_json)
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
	zevpn_l2_walk(zebra_evpn_print_one, args);

	/* Display all L3-VNIs */
	hash_iterate(zrouter.l3vni_table,
		     (void (*)(struct hash_bucket *, void *))zl3vni_print_hash,
		     args);

	/* and the L2VNIs without their object, as their own view shows them */
	zebra_ns_ifp_walk_all(zevpn_print_ambiguous_ns, args);

	if (use_json)
		vty_json(vty, json);
}

static void zebra_vxlan_dad_policy_evpn(struct zebra_evpn *zevpn, void *arg)
{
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

/*
 * The DAD settings of zvrf as one set, from the domain's
 * duplicate-address-detection. Turned off, the duplicates found are cleared; a new freeze policy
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
		zevpn_l2_walk(zebra_vxlan_dad_policy_evpn, &old_freeze);

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("VRF %s duplicate detect %s max_moves %u timeout %u freeze %s freeze_time %u",
			   vrf_id_to_name(zvrf->vrf->vrf_id),
			   dup_addr_detect ? "enable" : "disable", zvrf->dad_max_moves,
			   zvrf->dad_time, zvrf->dad_freeze ? "enable" : "disable",
			   zvrf->dad_freeze_time);
}

/*
 * Display VNI hash table in detail(VTY command handler).
 */
void zebra_vxlan_print_vnis_detail(struct vty *vty, bool use_json)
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
	zes.use_json = use_json;

	/* Display all L2-VNIs */
	zevpn_l2_walk(zebra_evpn_print_one_detail, &zes);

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
		if (zrouter.graceful_restart && is_own && zebra_evpn_l3vni_admitted(zl3vni->vni))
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

	zebra_evpn_adv_settle(zevpn);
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
static bool zebra_vxlan_remote_macip_helper(bool add, struct stream *s,
					    struct zapi_evpn_name *name, struct ethaddr *macaddr,
					    uint16_t *ipa_len, struct ipaddr *ip,
					    struct ipaddr *vtep_ip, uint8_t *flags, uint32_t *seq,
					    esi_t *esi, uint8_t *arp_nd, struct ipaddr *peer_vtep)
{
	/*
	 * Obtain each remote MACIP and process.
	 * Message contains the name of the bridge domain, followed by MAC
	 * followed by IP (if any) followed by remote VTEP IP.
	 */
	memset(ip, 0, sizeof(*ip));
	if (!zapi_evpn_name_decode(s, name))
		return false;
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
	struct zapi_evpn_name name;
	uint64_t incarnation;
	vni_t vni;
	struct ethaddr macaddr;
	struct ipaddr ip;
	struct ipaddr vtep_ip;
	uint16_t ipa_len;
	size_t start;
	char buf1[INET6_ADDRSTRLEN];

	if (!zebra_evpn_on_vrf(zvrf)) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("Recv MACIP DEL zapi for non-EVPN VRF %u", zvrf_id(zvrf));
		return;
	}

	s = msg;
	start = stream_get_getp(s);

	while (zebra_vxlan_zapi_more_records(s, start, hdr)) {
		if (!zebra_vxlan_remote_macip_helper(false, s, &name, &macaddr, &ipa_len, &ip,
						     &vtep_ip, NULL, NULL, NULL, NULL, NULL))
			return;
		vni = name.wire.vni;

		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("Recv MACIP DEL VNI %u MAC %pEA%s%s Remote VTEP %pIA from %s",
				   vni, &macaddr, ipa_len ? " IP " : "",
				   ipa_len ? ipaddr2str(&ip, buf1, sizeof(buf1)) : "", &vtep_ip,
				   zebra_route_string(client->proto));

		frrtrace(5, frr_zebra, zebra_vxlan_remote_macip_del, &macaddr, &ip, vni, &vtep_ip,
			 ipa_len);

		incarnation = zevpn_msg_applied(ZAPI_EVPN_L2, &name, "MACIP DEL");
		if (!incarnation)
			continue;

		/* Enqueue to workqueue for processing */
		zebra_rib_queue_evpn_rem_macip_del(vni, incarnation, &macaddr, &ip, &vtep_ip,
						   client);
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
	struct zapi_evpn_name name;
	uint64_t incarnation;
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
		if (!zebra_vxlan_remote_macip_helper(true, s, &name, &macaddr, &ipa_len, &ip,
						     &vtep_ip, &flags, &seq, &esi, &arp_nd,
						     &peer_vtep))
			return;
		vni = name.wire.vni;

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

		incarnation = zevpn_msg_applied(ZAPI_EVPN_L2, &name, "MACIP ADD");
		if (!incarnation)
			continue;

		/* Enqueue to workqueue for processing */
		zebra_rib_queue_evpn_rem_macip_add(vni, incarnation, &macaddr, &ip, flags, arp_nd,
						   seq, &vtep_ip, &esi, &peer_vtep, client);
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
		zebra_evpn_mac_fwd_changed(mac);
	}

	return 0;
}

bool zebra_vxlan_leftover_of_local_mac(const struct interface *ifp, vni_t vni,
				       const struct ethaddr *macaddr,
				       const struct zfdb_dev_row *row)
{
	const struct zebra_evpn *zevpn = zebra_evpn_lookup(vni);
	/* the EVPN of this device only (its bound device) */
	struct zebra_mac *mac = zevpn && zevpn->binding->vxlan_if == ifp
					? zebra_evpn_mac_lookup((struct zebra_evpn *)zevpn, macaddr)
					: NULL;
	struct zfdb_dev_wish wish;
	bool refused = false;

	if (!mac || !CHECK_FLAG(mac->flags, ZEBRA_MAC_LOCAL))
		return false;
	wish = zfdb_dev_wished(ifp, vni, macaddr, &refused);
	if (row && zfdb_dev_row_as_wished(row, &wish))
		return true;
	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("dpAdd own remote MAC %pEA VNI %u for a local MAC - leftover", macaddr,
			   vni);
	zfdb_dev_kick(ifp, vni, macaddr);
	return true;
}

/* The kernel has a row of the MAC on the VXLAN device that leads to a VTEP */
int zebra_vxlan_dp_network_mac_add(struct interface *ifp, struct interface *br_if,
				   struct ethaddr *macaddr, vlanid_t vid, vni_t vni, bool sticky,
				   bool dp_static, const struct ipaddr *vtep_ip)
{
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
	 * An entry to a VTEP, without a nexthop group, that has extern_learn
	 * when it is dynamic or sticky when it is static, is one zebra
	 * installed for a remote MAC, not something the dataplane
	 * learnt. Seen for a MAC that is local, it is a leftover of the MAC
	 * moving back, from this
	 * zebra or a previous one - never a move. Remove it and keep the
	 * local MAC. This is also the backstop for a failed delete on the
	 * remote-to-local transition.
	 *
	 * On the VXLAN device dp_static is the entry's extern_learn flag.
	 *
	 * The kernel records no owner for a VXLAN FDB entry, so "zebra
	 * installed it" is an assumption: zebra is taken to be the only
	 * control plane that installs entries with either flag on this device.
	 * It also assumes the dataplane does not learn on the VXLAN port
	 * ("learning off", as EVPN requires): a switchdev driver that learns
	 * there installs the same flags and state with a VTEP, and such an
	 * entry would be removed here instead of being taken for a move.
	 *
	 * An entry to a nexthop group has no VTEP address and never reaches this
	 * function, its leftovers are seen in zebra_neigh_macfdb_update().
	 */
	if ((dp_static || sticky) && vtep_ip && !ipaddr_is_zero(vtep_ip) &&
	    zebra_vxlan_leftover_of_local_mac(ifp, vni, macaddr, NULL))
		return 0;

	/* the MAC is behind the VTEP: a local one ends */
	if (IS_ZEBRA_DEBUG_VXLAN || IS_ZEBRA_DEBUG_EVPN_MH_MAC)
		zlog_debug("dpAdd remote MAC %pEA VID %u", macaddr, vid);
	return zebra_vxlan_check_del_local_mac(ifp, br_if, macaddr, vid, vni);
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
	zevpn = zfdb_br_listener(br_if, vid);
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

	assert(ifp);

	/* We are interested in MACs only on ports or (port, VLAN) that
	 * map to an EVPN.
	 */
	zevpn = zfdb_br_listener(br_if, vid);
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
	zebra_evpn_adv_settle(zevpn);
	if (zebra_vxlan_mac_is_irb(zevpn, macaddr, ifp, "ADD"))
		return 0;

	return zebra_evpn_add_update_local_mac(zevpn, ifp, macaddr, vid, sticky, local_inactive,
					       dp_static, NULL);
}

/*
 * Handle message from client to delete a remote VTEP for an EVPN.
 */
void zebra_vxlan_remote_vtep_del_zapi(ZAPI_HANDLER_ARGS)
{
	struct stream *s;
	size_t start;
	struct zapi_evpn_name name;
	uint64_t incarnation;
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
		if (!zapi_evpn_name_decode(s, &name))
			return;
		vni = name.wire.vni;
		STREAM_GET_IPADDR(s, &vtep_ip);

		/* Flood control is intentionally ignored right now */
		STREAM_GETL(s, flood_control);

		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("Recv VTEP DEL %pIA VNI %u from %s", &vtep_ip, vni,
				   zebra_route_string(client->proto));

		frrtrace(3, frr_zebra, zebra_vxlan_remote_vtep_del, &vtep_ip, vni, client->proto);
		incarnation = zevpn_msg_applied(ZAPI_EVPN_L2, &name, "VTEP DEL");
		if (!incarnation)
			continue;
		/* Enqueue for processing */
		zebra_rib_queue_evpn_rem_vtep_del(zvrf_id(zvrf), vni, incarnation, &vtep_ip,
						  client);
	}

stream_failure:
	return;
}

/*
 * bgpd's word that what it told of a bridge domain is over (ZEBRA_EVPN_REMOTE_END). Each
 * kind ends where its adds are taken, so what bgpd tells behind the word stays:
 * the peers of an IRB MAC here, the rest from the queue behind the adds and
 * deletes that wait there.
 */
void zebra_vxlan_remote_end_zapi(ZAPI_HANDLER_ARGS)
{
	struct zapi_evpn_name name;
	struct zebra_evpn *zevpn;
	uint64_t incarnation;
	vni_t vni;

	if (!zapi_evpn_name_decode(msg, &name))
		return;
	vni = name.wire.vni;
	if (!zevpn_client_owns(client)) {
		zlog_warn("EVPN_REMOTE_END from %s instance %u ignored: not the client of zebra's EVPN messages",
			  zebra_route_string(client->proto), client->instance);
		return;
	}
	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("Recv the end of the remote state of VNI %u from %s", vni,
			   zebra_route_string(client->proto));

	incarnation = zevpn_msg_applied(ZAPI_EVPN_L2, &name, "EVPN_REMOTE_END");
	if (!incarnation)
		return;
	zevpn = zebra_evpn_lookup(vni);
	if (zevpn && zevpn->incarnation == incarnation)
		zebra_evpn_rcv_peers_end(zevpn, zserv_client_number(client), NULL);
	zebra_rib_queue_evpn_remote_end(vni, incarnation, client);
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

	zebra_evpn_vtep_uninstall(zevpn, vtep_ip);
	zebra_evpn_vtep_del(zevpn, zvtep);
}

/*
 * Handle message from client to add a remote VTEP for an EVPN.
 */
void zebra_vxlan_remote_vtep_add(vrf_id_t vrf_id, vni_t vni, struct ipaddr *vtep_ip,
				 int flood_control, uint32_t session)
{
	struct zebra_evpn *zevpn;
	struct interface *ifp;
	struct zebra_if *zif;
	struct zebra_vtep *zvtep;
	struct zebra_vrf *zvrf;
	bool restored;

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

		if (session < zvtep->session)
			return;
		restored = zvtep->session == RIB_SESSION_KERNEL;
		zvtep->session = session;
		zvtep->flood_chosen = true;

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
		} else if (restored) {
			/* the kernel's row as the settings of now want it */
			if (zebra_evpn_flooding_head_end(zevpn))
				zebra_evpn_vtep_install(zevpn, zvtep);
			else
				zebra_evpn_vtep_uninstall(zevpn, vtep_ip);
		}
	} else {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("%s: VTEP %pIA does not exist for VNI %u flood_control %d, adding it",
				   __func__, vtep_ip, vni, flood_control);

		zvtep = zebra_evpn_vtep_add(zevpn, vtep_ip, flood_control, session);
		if (zvtep) {
			zvtep->flood_chosen = true;
			zebra_evpn_vtep_install(zevpn, zvtep);
		} else {
			flog_err(EC_ZEBRA_VTEP_ADD_FAILED,
				 "Failed to add remote VTEP, VNI %u zevpn %p", vni, zevpn);
		}
	}
}

/*
 * Handle message from client to add a remote VTEP for an EVPN.
 */
void zebra_vxlan_remote_vtep_add_zapi(ZAPI_HANDLER_ARGS)
{
	struct stream *s;
	size_t start;
	struct zapi_evpn_name name;
	uint64_t incarnation;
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
		if (!zapi_evpn_name_decode(s, &name))
			return;
		vni = name.wire.vni;
		STREAM_GET_IPADDR(s, &vtep_ip);
		STREAM_GETL(s, flood_control);

		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("Recv VTEP ADD %pIA VNI %u flood %d from %s", &vtep_ip, vni,
				   flood_control, zebra_route_string(client->proto));

		frrtrace(3, frr_zebra, zebra_vxlan_remote_vtep_add, &vtep_ip, vni, flood_control);
		incarnation = zevpn_msg_applied(ZAPI_EVPN_L2, &name, "VTEP ADD");
		if (!incarnation)
			continue;
		/* Enqueue for processing */
		zebra_rib_queue_evpn_rem_vtep_add(zvrf_id(zvrf), vni, incarnation, &vtep_ip,
						  flood_control, client);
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

/* An interface is freed: no binding of any table names it after this */
void zebra_vxlan_if_ref_cleanup(struct interface *ifp)
{
	zevpn_free_walk(ifp);
}

/*
 * EVPN_REPLAY_DONE (struct zapi_evpn_replay_done), what each request ends
 * with, also one for an instance zebra does not have. The message's VRF is
 * the EVPN VRF the answer is about (struct zevpn_full_done): that of the
 * read, not the one EVPN runs in now. A DONE waits for the advertisement
 * engine (the IRB routes and holds the replay queued) to be idle: it
 * follows that work. It goes only to the session that asked
 * (zevpn_book_take_dones()).
 */
static void zevpn_dones_flush(void)
{
	struct zserv *client;
	struct zevpn_full_done *dones, *d;
	struct stream *s;

	if (!darr_len(zevpn_full.dones) || !zebra_evpn_adv_idle())
		return;
	client = zserv_find_client(ZEBRA_ROUTE_BGP, 0);
	dones = zevpn_book_take_dones(&zevpn_full, client);
	darr_foreach_p (dones, d) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("Send EVPN_REPLAY_DONE scope %s VNI %u%s%s vrf %u id %u to %s",
				   zevpn_replay2str(&d->done.request),
				   d->done.request.name.wire.vni,
				   d->done.complete ? "" : " (incomplete)",
				   d->done.ready ? "" : " (not ready)", d->vrf_id,
				   d->done.request.id, zebra_route_string(client->proto));
		s = stream_new(ZEBRA_SMALL_PACKET_SIZE + ZAPI_EVPN_NAME_MAX);
		zclient_create_header(s, ZEBRA_EVPN_REPLAY_DONE, d->vrf_id);
		zapi_evpn_replay_done_encode(s, &d->done);
		stream_putw_at(s, 0, stream_get_endp(s));
		zserv_send_message(client, s);
	}
	darr_free(dones);
}

/*
 * The DONE of req, a request of one instance, answered from the EVPN VRF of
 * now, sent behind the IRB work queued before it.
 */
static void zevpn_replay_done_send(const struct zevpn_full_req *req)
{
	zevpn_book_done(&zevpn_full, &(struct zevpn_full_done){
					     .done.request = req->request,
					     .done.complete = true,
					     .done.ready = zebra_evpn_on(),
					     .vrf_id = zebra_vrf_get_evpn_id(),
					     .client = req->client,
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

void zebra_vxlan_evpn_declared_set(bool domain, const char *underlay)
{
	zevpn_started = true;
	zevpn_domain_declared_set(domain, underlay);
}

void zebra_vxlan_evpn_replay_read_done(const struct zebra_dplane_ctx *ctx)
{
	enum dplane_op_e op = dplane_ctx_get_op(ctx);
	uint32_t read = dplane_ctx_get_evpn_replay_read(ctx);
	bool ok = dplane_ctx_get_status(ctx) == ZEBRA_DPLANE_REQUEST_SUCCESS && !zevpn_reads_fail;

	/* the read's own result comes after the entries it produced */
	switch (zevpn_book_read_done(&zevpn_full, read, ok)) {
	case ZEVPN_BOOK_READ_OTHER:
		if (!read)
			zevpn_host_read_done(ctx);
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
	if (zevpn_book_reads_done(&zevpn_full))
		zevpn_full_done();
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
	if (!zvrf || !darr_len(zevpn_full.syncs) || !zevpn_ready() || !zebra_evpn_adv_idle())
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
	zebra_evpn_mh_dp_echoed();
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

const char *zebra_evpn_underlay_name(void)
{
	return zevpn_started ? zevpn_domain_underlay() : NULL;
}

/*
 * The EVPN VRF the declaration asks for: the usable VRF of the underlay's
 * name, NULL for none and while zebra ends. The one EVPN runs in is
 * zebra_vrf_get_evpn(), which follows at the next pass.
 */
static struct zebra_vrf *zevpn_underlay_zvrf(void)
{
	const char *name = zebra_router_in_shutdown() ? NULL : zebra_evpn_underlay_name();
	struct vrf *vrf = name ? zevpn_vrf_usable(name) : NULL;

	return vrf ? vrf->info : NULL;
}

bool zebra_evpn_on(void)
{
	return zebra_vrf_get_evpn() != NULL;
}

bool zebra_evpn_started(void)
{
	return zevpn_started;
}

bool zebra_evpn_on_vrf(const struct zebra_vrf *zvrf)
{
	return zebra_evpn_on() && zvrf == zebra_vrf_get_evpn();
}

void zebra_evpn_off_reason(struct zebra_evpn_why *why)
{
	/* the value, once: a listed VRF that holds it now holds no ended data */
	const struct zebra_vrf *selected = zebra_vrf_get_evpn();
	const char *name = zevpn_domain_underlay();
	const struct vrf *underlay = name ? vrf_lookup_by_name(name) : NULL;

	*why = (struct zebra_evpn_why){};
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
	if (!name)
		why->reason = "no domain";
	else if (!zevpn_started)
		why->reason = "zebra is starting";
	else if (!underlay || !vrf_is_enabled(underlay))
		why->reason = "underlay VRF not active";
	else if (!zevpn_underlay_zvrf())
		why->reason = "underlay VRF not found by its id";
	else
		why->reason = "underlay VRF not taken up yet";
}

bool zevpn_client_owns(const struct zserv *client)
{
	return zebra_evpn_owner(client->proto, client->instance) &&
	       client == zserv_find_client(ZEBRA_ROUTE_BGP, 0);
}

/* the protocol and instance whose EVPN state zebra holds: bgpd's instance 0 */
bool zebra_evpn_owner(uint8_t proto, unsigned short instance)
{
	return proto == ZEBRA_ROUTE_BGP && !instance;
}

bool zebra_evpn_vni_admitted(vni_t vni)
{
	if (!zebra_evpn_on())
		return false;
	return zevpn_domain_transport() && zevpn_l2_entry_applied(vni);
}

static const char *zevpn_replay2str(const struct zapi_evpn_replay *request)
{
	if (request->scope == ZAPI_EVPN_REPLAY_ALL)
		return "all";
	return request->name.kind == ZAPI_EVPN_L3 ? "ip-vrf" : "l2vni";
}

/* The number of the selected EVPN VRF, 0 while EVPN is off */
static uint64_t zevpn_selection(void)
{
	return zebra_evpn_on() ? zebra_evpn_selection_number() : 0;
}

/*
 * What zebra reads is told as the configured state: no full read begins, and
 * no request is answered, before zebra has read its configuration.
 */
static bool zevpn_ready(void)
{
	return zrouter.mgmt_config_ready;
}

/* The pass that runs is that of a request for everything, and no full read runs */
static bool zevpn_pass_before_read;

bool zebra_evpn_full_read_ahead(void)
{
	return zevpn_pass_before_read || zevpn_full.read_for != zevpn_selection();
}

static void zevpn_subnets_resend_one(struct zebra_evpn *zevpn, void *arg)
{
	zebra_evpn_subnets_resend(zevpn);
}

/*
 * The full read, scope all: the L2 instances end and start as their plan
 * says, under the EVPN VRF that is selected (the one place that makes them
 * under a new one). Then the L3VNIs, the L2VNIs, each kind from its set, the
 * ESs, the subnet prefixes each VNI holds (the whole set: a difference
 * would send nothing), the local MACs and neighbors from a full read of the
 * kernel's tables, then zevpn_full_done(). One read at a time.
 */
static void zevpn_full_run(struct zebra_vrf *zvrf)
{
	struct zevpn_l2_carrier *carriers = zebra_vxlan_carriers_all();

	zevpn_l2_run_all(carriers);

	/* the VNI and ES adds of this read go out from here */
	zevpn_book_begin(&zevpn_full, zserv_find_client(ZEBRA_ROUTE_BGP, 0), zvrf_id(zvrf),
			 zevpn_selection());

	zevpn_l3_replay(carriers);
	zevpn_l2_replay();
	darr_free(carriers);

	/* Replay ESs after VNIs so ES-EVIs can resolve their VNI. */
	zebra_evpn_es_send_all_to_client(true /* add */);

	zevpn_l2_walk(zevpn_subnets_resend_one, NULL);

	/*
	 * The local MACs and neighbors come from a full read of the
	 * kernel's tables. BGP learns that the replay is complete
	 * once both are processed.
	 */
	zevpn_full_read(DPLANE_OP_FDB_READ);
	zevpn_full_read(DPLANE_OP_NEIGH_READ);
	if (zevpn_book_reads_done(&zevpn_full))
		zevpn_full_done();
}

/*
 * A full read begins if one is due: the one place, asked behind everything
 * that can make one due. That is a pass for a commit or a VRF event, the end of
 * the configuration, a request for everything, the end of a full read and the
 * end of the second behind a refused read of one VNI.
 */
static void zevpn_full_next(void)
{
	if (zevpn_book_next(&zevpn_full, zevpn_selection(), zevpn_ready()))
		zevpn_full_run(zebra_vrf_get_evpn());
}

/* The read ended: the DONEs of the requests it answers, then the next one if one is due. */
static void zevpn_full_done(void)
{
	zevpn_book_end(&zevpn_full);
	zevpn_dones_flush();
	zevpn_full_next();
}

/*
 * The kernel refused to read the hosts of one VNI, and reading them again
 * would not help (dplane_read_errno_can_pass()). The VNI has just come up and
 * a host that is silent tells the kernel nothing new, so zebra and bgpd would
 * miss it for good. A full read asks another question and brings every host,
 * its own failure ends at bgpd, which asks again. One timer: the reads that
 * fail together have one full read behind them.
 */
#define ZEVPN_HOST_READ_FAILED_MSEC 1000
static struct event *zevpn_host_read_timer;
/* zevpn_book_stamp() at the last failure */
static uint32_t zevpn_host_read_stamp;

static void zevpn_host_reads_replace(struct event *event)
{
	/* EVPN is off: its start reads everything, as a full read did that began since */
	if (!zebra_evpn_on() || zevpn_book_stamp(&zevpn_full) != zevpn_host_read_stamp)
		return;
	zevpn_book_refused(&zevpn_full);
	zevpn_full_next();
}

/* A read of all MACs behind a VXLAN device's VLAN or of all neighbors of an SVI */
static bool zevpn_is_host_read(const struct zebra_dplane_ctx *ctx)
{
	if (dplane_ctx_get_op(ctx) == DPLANE_OP_FDB_READ)
		return dplane_ctx_get_macfdb_read_ifindex(ctx) &&
		       !dplane_ctx_get_macfdb_read_vni(ctx) &&
		       is_zero_mac(dplane_ctx_get_macfdb_read_mac(ctx));
	return dplane_ctx_get_neigh_read_ifindex(ctx) &&
	       dplane_ctx_get_neigh_read_ip(ctx)->ipa_type == IPADDR_NONE;
}

static void zevpn_host_read_done(const struct zebra_dplane_ctx *ctx)
{
	int err = dplane_ctx_get_errno(ctx);

	/* a device that is gone has no hosts */
	if (dplane_ctx_get_status(ctx) == ZEBRA_DPLANE_REQUEST_SUCCESS || err == ENODEV ||
	    !zevpn_is_host_read(ctx))
		return;
	/* once for all that fail together */
	if (!event_is_scheduled(zevpn_host_read_timer))
		zlog_warn("EVPN: %s of one VNI's hosts failed (%s), all hosts are read",
			  dplane_op2str(dplane_ctx_get_op(ctx)), safe_strerror(err));
	zevpn_host_read_stamp = zevpn_book_stamp(&zevpn_full);
	event_add_timer_msec(zrouter.master, zevpn_host_reads_replace, NULL,
			     ZEVPN_HOST_READ_FAILED_MSEC, &zevpn_host_read_timer);
}

/*
 * The instances a name of bgpd is of, NULL for none. The one that has the
 * VNI now is another one where a part of its name differs: bgpd asks for
 * the one of a commit zebra has not applied yet, or for one that ended.
 */
static struct zebra_evpn *zevpn_of_name(const struct zapi_evpn_name *name)
{
	struct zebra_evpn *zevpn = name->kind == ZAPI_EVPN_L2 ? zebra_evpn_lookup(name->wire.vni)
							      : NULL;
	struct zapi_evpn_name own;

	if (!zevpn)
		return NULL;
	zebra_evpn_name(zevpn, &own);
	return zapi_evpn_name_same(&own, name) ? zevpn : NULL;
}

static struct zebra_l3vni *zl3vni_of_name(const struct zapi_evpn_name *name)
{
	struct zebra_l3vni *zl3vni = name->kind == ZAPI_EVPN_L3 ? zl3vni_lookup(name->wire.vni)
								: NULL;
	struct zapi_evpn_name own;

	if (!zl3vni)
		return NULL;
	zl3vni_name(zl3vni, &own);
	return zapi_evpn_name_same(&own, name) ? zl3vni : NULL;
}

/*
 * What zebra has of an IP-VRF: its L3VNI, if it is admitted and oper up.
 * The subnets are the bridge domains', each one's replay brings its own.
 */
static void zevpn_replay_ipvrf(const struct zapi_evpn_name *name)
{
	struct zebra_l3vni *zl3vni = zl3vni_of_name(name);

	if (zl3vni && zebra_evpn_on() && zebra_evpn_l3vni_admitted(zl3vni->vni) &&
	    is_l3vni_oper_up(zl3vni))
		zl3vni_send_add_to_client(zl3vni);
}

/*
 * Answer one request. Scope all: it waits for the full read that answers it,
 * which the caller's zevpn_full_next() begins; if EVPN is off a DONE "not
 * ready" at once, and the request kept until EVPN goes on: it is open for
 * as long as the VRF of the underlay is missing. One instance: what
 * zebra's tables hold for it, then its DONE behind the IRB work it queued.
 * An instance that is not admitted, or that zebra does not have under this
 * name, gets the DONE alone, which ends the wait: it announces itself with
 * all it has when it starts.
 */
static void zevpn_replay_answer(const struct zevpn_full_req *req)
{
	const struct zapi_evpn_replay *asked = &req->request;
	struct zebra_evpn *zevpn;

	switch ((enum zapi_evpn_replay_scope)asked->scope) {
	case ZAPI_EVPN_REPLAY_ALL:
		if (!zebra_evpn_on()) {
			if (IS_ZEBRA_DEBUG_VXLAN)
				zlog_debug("EVPN replay: EVPN is off, kept until it goes on");
			zevpn_book_park(&zevpn_full, asked->id, req->client,
					zebra_vrf_get_evpn_id());
			zevpn_dones_flush();
			return;
		}
		/*
		 * Joins a read that runs only if that read sent its adds
		 * after the request came, else one more read follows: the
		 * requester may have dropped the adds it got before it asked.
		 */
		zevpn_book_request(&zevpn_full, asked->id, req->client, req->stamp);
		return;
	case ZAPI_EVPN_REPLAY_INSTANCE:
		if (asked->name.kind == ZAPI_EVPN_L3) {
			zevpn_replay_ipvrf(&asked->name);
			break;
		}
		zevpn = zevpn_of_name(&asked->name);
		if (zevpn && zebra_evpn_vni_admitted(zevpn->vni))
			zebra_evpn_replay_to_client(zevpn);
		break;
	}
	zevpn_replay_done_send(req);
}

/*
 * The configuration is read: answer the requests kept until then, those of
 * the session that gets zebra's EVPN messages now, none of a session gone
 * since. Without one the tables are read all the same.
 */
static void zevpn_replays_flush(void)
{
	struct zevpn_full_req *reqs, *req;

	if (!zevpn_ready())
		return;
	reqs = zevpn_book_take_held(&zevpn_full, zserv_find_client(ZEBRA_ROUTE_BGP, 0));
	darr_foreach_p (reqs, req)
		zevpn_replay_answer(req);
	darr_free(reqs);
	zevpn_full_next();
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
 * The segments of an EVPN VRF that ends (EVPN goes off, or moves to another
 * VRF), after its VNIs: the ESs deleted at the client, which did not ask for
 * it, and the peers it told of dropped from the segments, which stay as they
 * are configured. No MAC of a VNI uses their next hops any more.
 */
static void zevpn_segments_went_off(void)
{
	zebra_evpn_es_send_all_to_client(false /* add */);
	zebra_evpn_remote_es_cleanup(RIB_CUT_ALL, NULL);
}

static void zevpn_subnets_end_undue_one(struct zebra_evpn *zevpn, void *arg)
{
	zebra_evpn_subnets_end_undue(zevpn);
}

static void zevpn_subnets_end_undue(void)
{
	zevpn_l2_walk(zevpn_subnets_end_undue_one, NULL);
}

/*
 * The pass at zebra's start, after a change of what is declared or of a VRF, and
 * for a request for everything:
 * the EVPN VRF, the L3 instances and the L2 instances as the declaration
 * and the VRFs of now ask for them. The EVPN VRF that is selected goes off
 * with all it holds where it is not the one asked for, and the one asked
 * for goes on. What ends and what starts is planned once, of both kinds,
 * before anything is applied:
 * - every end of an L2 instance, behind it the ESs of an EVPN VRF that goes
 *   off, whose full read stops;
 * - the L3 instances that lose their VRF or end;
 * - the selection;
 * - the subnets of the L2 instances that are not in their tenant's VRF or
 *   announce none any more;
 * - the L3 instances that start or get a VRF;
 * - the settings and tenants of those that stay (flooding, subnets, DAD);
 * - the L2 instances that start, each with a read of its own. In an EVPN VRF
 *   that is new its full read makes them;
 * - what is left of all that for the ports of the segments.
 * The caller asks zevpn_full_next() behind it. for_all: the pass is that of a
 * request for everything. Unless a full read runs one follows, so no L2
 * instance is announced or read alone (zebra_evpn_full_read_ahead()).
 */
static void zebra_evpn_model_change(bool for_all)
{
	struct zebra_vrf *held = zebra_vrf_get_evpn(), *asked = zevpn_underlay_zvrf();
	bool moved = held != asked;
	struct zevpn_l2_plan l2;
	struct zevpn_l3_run l3;

	zevpn_l3_run_plan(&l3, held, asked);
	zevpn_l2_pass_plan(&l2, held, asked);
	if (held && moved)
		zevpn_full_abort();
	zebra_evpn_es_ports_hold();
	zevpn_l2_pass_ends(&l2);
	if (held && moved)
		zevpn_segments_went_off();
	zevpn_l3_run_ends(&l3);
	if (moved)
		zevpn_domain_select(asked);
	zevpn_pass_before_read = for_all && !zevpn_full.running;
	zevpn_subnets_end_undue();
	zevpn_l3_run_starts(&l3);
	zevpn_model_settings_apply();
	zevpn_l2_pass_starts(&l2, !moved);
	zebra_evpn_es_ports_release();
	zevpn_pass_before_read = false;
}

/*
 * One zevpn follows the VRF its SVI is in: that VRF's id, which bgpd is
 * told, its place in the list of the tenant's L3VNI and the subnets
 * announced into the tenant's VRF. Each compares and sends changes only.
 */
static void zevpn_tenant_follow(struct zebra_evpn *zevpn, void *arg)
{
	struct interface *svi = zevpn->binding->svi_if;

	if (svi && zebra_evpn_svi_bind(zevpn, svi) && zevpn->binding->vxlan_if &&
	    if_is_operative(zevpn->binding->vxlan_if))
		zebra_evpn_send_add_to_client(zevpn);
	zebra_evpn_l3vni_membership_sync(zevpn);
	zebra_evpn_subnets_sync(zevpn);
}

/*
 * After a pass that left the settings alone, every zevpn: the VRF that
 * changed is not always the one the event was about.
 */
static void zevpn_tenants_follow(void)
{
	zevpn_l2_walk(zevpn_tenant_follow, NULL);
}

/* One zevpn's model settings; its flood entries follow a change, of the global flooding too. */
static void zevpn_model_settings_one(struct zebra_evpn *zevpn, void *global_changed)
{
	bool head_end = zebra_evpn_flooding_head_end(zevpn);

	zebra_evpn_model_vni_settings(zevpn);
	zevpn_tenant_follow(zevpn, NULL);
	if (*(bool *)global_changed || head_end != zebra_evpn_flooding_head_end(zevpn))
		zebra_evpn_handle_flooding_remote_vteps(zevpn);
}

void zebra_evpn_model_vni_settings(struct zebra_evpn *zevpn)
{
	const struct zevpn_inst_entry *e = zevpn_l2_entry_applied(zevpn->vni);

	if (!zevpn_started)
		return;
	zevpn->flood_ctrl = e && e->flood_disable ? VXLAN_FLOOD_DISABLED
						  : VXLAN_FLOOD_INHERIT_GLOBAL;
	zevpn->advertise_subnet = e && e->subnet;
}

bool zebra_evpn_subnets_declared(const struct zebra_evpn *zevpn)
{
	const struct zevpn_inst_entry *e = zevpn_l2_entry_applied(zevpn->vni);

	return e && e->subnet;
}

bool zebra_evpn_in_owner_vrf(const struct zebra_evpn *zevpn)
{
	const struct zevpn_inst_entry *e = zevpn_l2_entry_applied(zevpn->vni);
	const struct interface *svi = zevpn->binding->svi_if;
	const struct vrf *vrf;

	if (!e || !e->linux_vrf[0] || !svi)
		return false;
	/* the VRF itself: another one can have its id, and one with its name is not active yet */
	vrf = zevpn_vrf_usable(e->linux_vrf);
	return vrf && svi->vrf == vrf && zevpn->vrf_id == vrf->vrf_id;
}

/*
 * zebra takes flooding, subnet advertisement and DAD from
 * the tree (resolved by zebra_services_resolve), never from bgpd's messages: the global
 * flooding is head-end replication, a bridge domain's disable overrides
 * it per VNI; DAD as one set on the EVPN VRF.
 */
static void zevpn_model_settings_apply(void)
{
	struct zebra_vrf *zvrf = zebra_vrf_get_evpn();
	const struct zsvc_dad *dad = &zevpn_declared_dad;
	bool global_changed;

	if (!zvrf)
		return;
	global_changed = zvrf->vxlan_flood_ctrl != VXLAN_FLOOD_HEAD_END_REPL;
	zvrf->vxlan_flood_ctrl = VXLAN_FLOOD_HEAD_END_REPL;
	zevpn_l2_walk(zevpn_model_settings_one, &global_changed);
	zebra_vxlan_dad_apply(zvrf, dad->detect, dad->detection_time, dad->max_moves, dad->freeze,
			      dad->freeze_permanent ? 0 : dad->freeze_time);
}

/* zebra_evpn_dad_not_applied() at its last check: the log says each change to true once */
static bool zevpn_dad_not_applied_said;

bool zebra_evpn_dad_not_applied(void)
{
	return zevpn_started && zevpn_domain_declared() && zevpn_declared_dad.detect &&
	       !zebra_evpn_mh_do_dup_addr_detect();
}

void zebra_evpn_dad_applied_check(void)
{
	bool not_applied = zebra_evpn_dad_not_applied();

	if (not_applied && !zevpn_dad_not_applied_said)
		zlog_notice("frr-services: %s detect enable is not applied: %s", zevpn_dad_path,
			    ZEVPN_DAD_REASON);
	zevpn_dad_not_applied_said = not_applied;
}

void zebra_evpn_start(void)
{
	zevpn_started = true;
	zebra_evpn_model_change(false);
	zevpn_full_next();
	zebra_evpn_dad_applied_check();
}

void zebra_evpn_services_declare(struct zebra_evpn_decl *decl)
{
	const char *underlay = zevpn_domain_underlay();

	zevpn_declared_dad = decl->dad;
	strlcpy(zevpn_dad_path, decl->dad_path, sizeof(zevpn_dad_path));

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("frr-services: domain %s%s, underlay VRF %s%s",
			   underlay ? "declared" : "none",
			   !underlay || zevpn_domain_transport() ? "" : " (vxlan disabled)",
			   underlay ? underlay : "-", zevpn_started ? "" : ", zebra is starting");
	zebra_evpn_dad_applied_check();
	/* also after an edit that changes none of it: a pass over what is as it should be sends nothing */
	if (zevpn_started) {
		zebra_evpn_model_change(false);
		zevpn_full_next();
	}
	zevpn_domain_settle();
}

void zebra_evpn_vrf_state_changed(void)
{
	struct zebra_vrf *held = zebra_vrf_get_evpn(), *asked = zevpn_underlay_zvrf();
	struct zevpn_l3_run run;

	if (!zevpn_started)
		return;
	/* whichever VRF it is: the kernel may have renamed another one before */
	if (held != asked) {
		zebra_evpn_model_change(false);
		zevpn_full_next();
		return;
	}
	zevpn_l3_run_plan(&run, held, asked);
	zevpn_l3_run_ends(&run);
	zevpn_subnets_end_undue();
	zevpn_l3_run_starts(&run);
	zevpn_tenants_follow();
}

void zebra_vxlan_evpn_replay(ZAPI_HANDLER_ARGS)
{
	struct zevpn_full_req req = { .client = client };

	if (!zapi_evpn_replay_decode(msg, &req.request)) {
		zlog_warn("EVPN_REPLAY from %s is of no form zebra knows, ignored",
			  zebra_route_string(client->proto));
		return;
	}
	/* the reads that sent their adds before the request came */
	req.stamp = zevpn_book_stamp(&zevpn_full);
	/* the answer goes to the client of zebra's EVPN messages */
	if (!zevpn_client_owns(client)) {
		zlog_warn("EVPN_REPLAY from %s instance %u ignored: not the client of zebra's EVPN messages",
			  zebra_route_string(client->proto), client->instance);
		return;
	}
	if (req.request.scope == ZAPI_EVPN_REPLAY_ALL)
		client->evpn_replay_all_cnt++;
	else if (req.request.name.kind == ZAPI_EVPN_L3)
		client->evpn_replay_ipvrf_cnt++;
	else
		client->evpn_replay_l2vni_cnt++;
	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("Recv EVPN_REPLAY scope %s VNI %u entry %s id %u from %s%s",
			   zevpn_replay2str(&req.request), req.request.name.wire.vni,
			   req.request.name.entry, req.request.id,
			   zebra_route_string(client->proto),
			   zevpn_ready() ? "" : ", kept until the configuration is read");
	/*
	 * An answer about everything is one about the declaration and the VRFs of
	 * now: a renamed VRF is told by no event. The stamp was taken before, so
	 * a read that follows the pass is behind the request.
	 */
	if (req.request.scope == ZAPI_EVPN_REPLAY_ALL)
		zebra_evpn_model_change(true);
	if (zevpn_ready())
		zevpn_replay_answer(&req);
	else
		zevpn_book_hold(&zevpn_full, &req);
	zevpn_full_next();
}

/* Allocate the hash table of this VRF's multicast groups for flooding. */
void zebra_vxlan_init_tables(struct zebra_vrf *zvrf)
{
	char buffer[80];

	if (!zvrf)
		return;

	snprintf(buffer, sizeof(buffer), "Zebra VxLAN SG Table: %s",
		 zvrf->vrf->name);
	zvrf->vxlan_sg_table = hash_create_size(8, zebra_vxlan_sg_hash_key_make,
						zebra_vxlan_sg_hash_eq, buffer);
}

/* A VRF is disabled. The pass in front of it took the selection away from it. */
void zebra_vxlan_cleanup_tables(struct zebra_vrf *zvrf)
{
	zebra_vxlan_cleanup_sg_table(zvrf);

	/* the segments are of no VRF: they go with the default one, at zebra's end */
	if (zvrf_id(zvrf) == VRF_DEFAULT)
		zebra_evpn_es_cleanup();
}

/* Close all EVPN handling */
void zebra_vxlan_close_tables(struct zebra_vrf *zvrf)
{
	if (!zvrf)
		return;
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

	/* the pulls answer from "none, off" */
	zevpn_source_settle();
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
	zevpn_book_fini(&zevpn_full);
	zevpn_adapter_terminate();
}

/* free l3vni table */
void zebra_vxlan_disable(void)
{
	zevpn_l3_terminate();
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
static void zebra_vxlan_sg_send(struct zserv *client, const struct zebra_vxlan_sg *vxlan_sg,
				uint16_t cmd)
{
	const struct prefix_sg *sg = &vxlan_sg->sg;
	struct stream *s = stream_new(ZEBRA_SMALL_PACKET_SIZE);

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
		zlog_debug("Send %s %s to %s", (cmd == ZEBRA_VXLAN_SG_ADD) ? "add" : "del",
			   vxlan_sg->sg_str, zebra_route_string(client->proto));

	if (cmd == ZEBRA_VXLAN_SG_ADD)
		client->vxlan_sg_add_cnt++;
	else
		client->vxlan_sg_del_cnt++;

	frrtrace(2, frr_zebra, zebra_vxlan_sg_send, vxlan_sg->sg_str, cmd);

	zserv_send_message(client, s);
}

/* The group came or went: each session that asked for the groups is told. */
static void zebra_vxlan_sg_tell(const struct zebra_vxlan_sg *vxlan_sg, uint16_t cmd)
{
	struct zserv *client;

	frr_each (zserv_client_list, &zrouter.client_list, client)
		if (client->vxlan_sg_asked)
			zebra_vxlan_sg_send(client, vxlan_sg, cmd);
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

	zebra_vxlan_sg_tell(vxlan_sg, ZEBRA_VXLAN_SG_ADD);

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

	zebra_vxlan_sg_tell(vxlan_sg, ZEBRA_VXLAN_SG_DEL);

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

void zebra_vxlan_sg_deref(const struct ipaddr *local_vtep_ip, struct in_addr mcast_grp)
{
	struct zebra_vrf *zvrf;

	zvrf = vrf_info_lookup(VRF_DEFAULT);
	/* the bulk destructor also runs at shutdown */
	if (!zvrf || !zvrf->vxlan_sg_table)
		return;

	zebra_vxlan_sg_do_deref(zvrf, local_vtep_ip, mcast_grp);
}

void zebra_vxlan_sg_ref(const struct ipaddr *local_vtep_ip, struct in_addr mcast_grp)
{
	struct zebra_vrf *zvrf = vrf_info_lookup(VRF_DEFAULT);

	zebra_vxlan_sg_do_ref(zvrf, local_vtep_ip, mcast_grp);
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
	zebra_vxlan_sg_send(arg, bucket->data, ZEBRA_VXLAN_SG_ADD);
}

/*
 * A session asks for the groups: it is told all there are, and every change
 * until it ends. They are in the default VRF, whatever VRF EVPN runs in.
 */
void zebra_vxlan_sg_replay(ZAPI_HANDLER_ARGS)
{
	struct zebra_vrf *def = zebra_vrf_lookup_by_id(VRF_DEFAULT);

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("VxLAN SG updates to %s, start", zebra_route_string(client->proto));

	client->vxlan_sg_asked = true;
	hash_iterate(def->vxlan_sg_table, zebra_vxlan_sg_replay_send, client);
}


/* What bgpd told of the L2 instances goes, of a stale sweep what it did not tell again. */
static void zebra_evpn_l2_cfg_cleanup(bool stale_cleanup, int64_t stale_up_to, unsigned int *left)
{
	struct l2vni_walk_ctx wctx = {
		.gr_stale_cleanup = stale_cleanup,
		.stale_up_to = stale_up_to,
		.left = left,
	};

	zevpn_l2_walk(zebra_evpn_cfg_cleanup, &wctx);
}

/* The same of the L3VNI of a specific VRF */
static void zebra_evpn_vrf_cfg_cleanup(struct zebra_vrf *zvrf, bool stale_cleanup,
				       int64_t stale_up_to, unsigned int *left)
{
	struct zebra_l3vni *zl3vni = NULL;

	if (zvrf->l3vni)
		zl3vni = zl3vni_lookup(zvrf->l3vni);
	if (zl3vni && !stale_cleanup) {
		zl3vni_remote_flush(zl3vni);
	} else if (zl3vni) {
		struct l3vni_walk_ctx l3wctx;
		struct zebra_neigh *n;

		l3wctx.zl3vni = zl3vni;
		l3wctx.gr_stale_cleanup = stale_cleanup;
		l3wctx.stale_up_to = stale_up_to;
		l3wctx.left = left;

		/* the next hops that bgpd did not tell again */
		frr_each_safe (zebra_neigh_db, zl3vni->nh_table, n)
			zl3vni_del_nh_hash_entry(&l3wctx, n);
		/* and the router MACs, but those of a next hop that stays */
		hash_walk(zl3vni->rmac_table, zl3vni_del_rmac_hash_entry, &l3wctx);
	}
}

/*
 * A stale sweep that is not at its end. It ends zebra_evpn_sweep_rows() rows in
 * one turn of the main thread, and the next turn waits behind the events that
 * are there by then. Each turn starts over and asks every row anew, so it
 * knows nothing of the one before that could be wrong by now: what bgpd said
 * meanwhile stays, and an instance or a device that ended has no rows.
 */
static struct {
	/* what no later session said goes: the highest cut any start asked for */
	int64_t up_to;
	struct event *turn;
} zevpn_sweep = { .up_to = RIB_CUT_NONE };

/*
 * zebra takes rows in for as long as it runs after a graceful start: a device,
 * a bridge domain or bgpd can come after the grace, whose sweep is over then.
 * What came later is swept a second after its first row. That needs no word
 * from the reads: no row waits for another one, and what a read brings behind
 * the sweep starts the second again. What a sweep left over then waits with it:
 * its next turn would not know such a row from an old one.
 */
#define ZEVPN_LATE_SWEEP_SEC 1
static struct event *zevpn_late_sweep_timer;

/* The second is over, or a sweep goes on */
static void zebra_evpn_late_sweep(struct event *event)
{
	if (!zebra_router_in_shutdown())
		zebra_evpn_stale_entries_cleanup(RIB_CUT_ZEBRA_START);
}

/*
 * An entry read from the kernel at a graceful start is nobody's until its
 * owner says it: older than any sweep. The kernel's row can go unnoticed
 * before that, so the first word on it writes the row, changed or not.
 */
void zebra_evpn_row_restored(void)
{
	if (zebra_router_in_shutdown())
		return;
	/* the sweep of the grace is still to come and takes it, unless one is under way */
	if (!zrouter.rib_sweep_time && !event_is_scheduled(zevpn_sweep.turn))
		return;
	event_cancel(&zevpn_sweep.turn);
	event_add_timer(zrouter.master, zebra_evpn_late_sweep, NULL, ZEVPN_LATE_SWEEP_SEC,
			&zevpn_late_sweep_timer);
}

/*
 * Cleanup stale EVPN entries in all VRFs: the first turn of a sweep, or the
 * next one of the sweep under way, which then asks for the higher of both cuts.
 */
void zebra_evpn_stale_entries_cleanup(int64_t stale_up_to)
{
	struct vrf *vrf;
	struct zebra_vrf *zvrf;
	unsigned int left = zebra_evpn_sweep_rows();

	zevpn_sweep.up_to = MAX(zevpn_sweep.up_to, stale_up_to);
	stale_up_to = zevpn_sweep.up_to;
	if (stale_up_to == RIB_CUT_NONE)
		return;

	if (IS_ZEBRA_DEBUG_EVENT)
		zlog_debug("EVPN-GR: Cleaning up stale entries in all VRFs");
	zebra_evpn_l2_cfg_cleanup(true, stale_up_to, &left);

	RB_FOREACH (vrf, vrf_id_head, &vrfs_by_id) {
		if (IS_ZEBRA_DEBUG_EVENT)
			zlog_debug("EVPN-GR: Cleaning up stale entries in  %s(%u)", vrf->name,
				   vrf->vrf_id);
		frrtrace(2, frr_zebra, gr_evpn_stale_entries_cleanup, VRF_LOGNAME(vrf),
			 stale_up_to);

		zvrf = vrf->info;
		if (zvrf)
			zebra_evpn_vrf_cfg_cleanup(zvrf, true, stale_up_to, &left);
	}

	/* last, as at the end of an EVPN VRF: the entries above can be on a segment */
	zebra_evpn_remote_es_cleanup(stale_up_to, &left);

	if (zebra_evpn_sweep_turn_over(&left)) {
		event_add_event(zrouter.master, zebra_evpn_late_sweep, NULL, 0, &zevpn_sweep.turn);
		return;
	}
	event_cancel(&zevpn_sweep.turn);
	zevpn_sweep.up_to = RIB_CUT_NONE;
}

/* Cleanup BGP EVPN configuration upon client disconnect */
static int zebra_evpn_bgp_cfg_clean_up(struct zserv *client)
{
	struct vrf *vrf;
	struct zebra_vrf *zvrf;

	RB_FOREACH (vrf, vrf_id_head, &vrfs_by_id) {
		zvrf = vrf->info;
		if (zvrf)
			zvrf->vxlan_flood_ctrl = VXLAN_FLOOD_HEAD_END_REPL;
	}
	zsvc_irb_devices_schedule();
	/* a source change no event took up yet is settled here */
	zevpn_source_settle();
	zebra_evpn_l2_cfg_cleanup(false, 0, NULL);

	RB_FOREACH (vrf, vrf_id_head, &vrfs_by_id) {
		zvrf = vrf->info;
		if (zvrf)
			zebra_evpn_vrf_cfg_cleanup(zvrf, false, 0, NULL);
	}

	return 0;
}

static int zebra_evpn_cfg_clean_up(struct zserv *client)
{
	if (client->proto == ZEBRA_ROUTE_BGP) {
		bool kept = zebra_gr_keeps_evpn_state(client);

		/*
		 * What the session added and zebra did not apply yet shares
		 * the fate of what it applied. Kept, it is applied in its turn
		 * with the number of the session, and the end of the restart
		 * takes it like the rest: a route that is kept can need the
		 * next hop that waits here. Not kept, it would come behind the
		 * cleanup below and nobody would end it.
		 */
		if (!kept)
			zebra_rib_queue_evpn_client_gone(client);
		/*
		 * The EVPN state belongs to bgpd's asynchronous session: it
		 * sends the remote MACs and VTEPs. The synchronous one (the
		 * label manager) owns none of it: its close, a client without
		 * graceful restart, would clean it all up while
		 * the owner is alive (and it can close after a restarted
		 * bgpd's new session had its replay).
		 */
		if (client->synchronous)
			return 0;
		/* nor does a bgpd -I N (zevpn_client_owns()) */
		if (client->instance)
			return 0;
		/* what it asked for and did not get yet goes with it, nothing of another session */
		zevpn_book_client_gone(&zevpn_full, client);
		if (!kept) {
			if (IS_ZEBRA_DEBUG_EVENT)
				zlog_debug(
					"EVPN-GR: client bgp has GR disabled in the EVPN VRF. Cleaning up EVPN entries");

			/*
			 * Only what this session said goes when bgpd is there again,
			 * or a later session of it was, whose restart zebra waits
			 * for. And when it has graceful restart in a tenant: a route
			 * that is kept there keeps its next hop.
			 */
			if (zserv_find_client(client->proto, client->instance) ||
			    zebra_gr_is_older_than_stale(client) ||
			    !DYNAMIC_CLIENT_GR_DISABLED(client)) {
				zebra_evpn_stale_entries_cleanup(zserv_client_number(client));
				return 0;
			}

			/*
			 * ES VTEPs are not L2VNI VTEPs, so the configuration cleanup
			 * below does not remove them. bgpd's main ZAPI client owns
			 * them. With GR enabled, the VTEPs stay until the end of
			 * the restart (zebra_evpn_stale_entries_cleanup()).
			 */
			zebra_evpn_remote_es_cleanup(RIB_CUT_ALL, NULL);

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

	/* the fact first: what goes up asks for it, and it holds while EVPN is off */
	switch (state) {
	case ZEBRA_DPLANE_BR_STATE_FORWARDING:
		vnip->vlan_blocked = zevpn_vlan_blocked(vnip->vlan_blocked,
							ZEVPN_VLAN_TOLD_FORWARDING);
		zebra_vxlan_if_vni_up(zif->ifp, vnip);
		break;
	case ZEBRA_DPLANE_BR_STATE_BLOCKING:
		vnip->vlan_blocked = zevpn_vlan_blocked(vnip->vlan_blocked,
							ZEVPN_VLAN_TOLD_BLOCKING);
		zebra_vxlan_if_vni_down(zif->ifp, vnip);
		break;
	case ZEBRA_DPLANE_BR_STATE_DISABLED:
	case ZEBRA_DPLANE_BR_STATE_LISTENING:
	case ZEBRA_DPLANE_BR_STATE_LEARNING:
	default:
		vnip->vlan_blocked = zevpn_vlan_blocked(vnip->vlan_blocked, ZEVPN_VLAN_TOLD_OTHER);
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

	/* no instance has the device: its own entry is not wished */
	zfdb_dev_kick(ifp, vni, mac);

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
	/* a remote FIB was told of the row, it hears that it goes */
	zfdb_br_take_in(br_ifp, vid, mac, ifp, vni, vtep_ip, false);
	zfdb_br_kick(br_ifp, vid, mac, 0, false);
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
	if (zvtep) {
		/* a row the settings or bgpd's choice do not want */
		if (!zebra_evpn_flooding_head_end(zevpn) ||
		    (zvtep->flood_chosen && zvtep->flood_control != VXLAN_FLOOD_HEAD_END_REPL)) {
			zebra_evpn_vtep_uninstall(zevpn, &vtep_ip);
			return;
		}
		if (zvtep->flood_control == VXLAN_FLOOD_HEAD_END_REPL)
			return;
		/* only a MAC route has named the VTEP: the row still waits for its owner's word */
		zvtep->flood_control = VXLAN_FLOOD_HEAD_END_REPL;
	} else {
		/* Remote VTEP will be installed in kernel only if
		 * flood_control type is VXLAN_FLOOD_HEAD_END_REPL. So
		 * if we found the remote neigh with 0 MAC, then it's
		 * safe to set the flood_control type to
		 * VXLAN_FLOOD_HEAD_END_REPL
		 */
		zvtep = zebra_evpn_vtep_add(zevpn, &vtep_ip, VXLAN_FLOOD_HEAD_END_REPL,
					    RIB_SESSION_KERNEL);
		if (!zvtep) {
			zlog_debug("EVPN-GR: Failed to add HREP entry for %pIA, vni %u)", &vtep_ip,
				   vni);
			return;
		}

		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("EVPN-GR: Added stale HREP entry for %pIA, vni %u", &vtep_ip,
				   vni);
	}
	zvtep->session = RIB_SESSION_KERNEL;
	zebra_evpn_row_restored();
}

void zebra_vxlan_stale_remote_mac_add_l3vni(struct zebra_l3vni *zl3vni, struct ethaddr *macaddr,
					    struct ipaddr vtep_ip)
{
	struct zebra_mac *zrmac = NULL;
	struct zevpn_facts facts;

	zrmac = zl3vni_rmac_lookup(zl3vni, macaddr);
	if (zrmac) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("EVPN-GR: RMAC %pEA (%p) zl3vni %p,VTEP %pIA L3VNI %d exists",
				   macaddr, zrmac, zl3vni, &vtep_ip, zl3vni->vni);
		return;
	}

	/* the device's row is being written or removed: this is zebra's own write, read late */
	if (zfdb_dev_find(zl3vni->binding->vxlan_if, zl3vni->vni, macaddr))
		return;

	/* Create the RMAC entry*/
	zrmac = zl3vni_rmac_add(zl3vni, macaddr);
	if (!zrmac) {
		zlog_debug("EVPN-GR: Failed to add RMAC %pEA. VTEP %pIA L3VNI %u", macaddr,
			   &vtep_ip, zl3vni->vni);
		return;
	}

	zebra_evpn_row_restored();
	/* the destination of the kernel's row, bgpd has not sent a next hop yet */
	zrmac->fwd_info.r_vtep_ip = vtep_ip;
	SET_FLAG(zrmac->flags, ZEBRA_MAC_RMAC_RESTORED);
	facts = zevpn_dev_facts(zl3vni->binding->vxlan_if, zl3vni->vni);
	if (facts.gap == ZEVPN_GAP_NONE)
		zfdb_br_take_in(facts.br_ifp, facts.fdb_vid, macaddr, facts.ifp, zl3vni->vni,
				&vtep_ip, false);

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
	zebra_evpn_row_restored();

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("EVPN-GR: Added stale remote NH entry: IP %pIA MAC %pEA, L3VNI %u", ip,
			   macaddr, zl3vni->vni);
}
