// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra Vrf Header
 * Copyright (C) 2016 Cumulus Networks
 *                    Donald Sharp
 */
#if !defined(__ZEBRA_VRF_H__)
#define __ZEBRA_VRF_H__

#include "vxlan.h"

#include <zebra/zebra_ns.h>
#include <zebra/zebra_pw.h>
#include <zebra/zebra_client_kind.h>
#include <zebra/zebra_fec_label.h>
#include <zebra/rtadv.h>
#include <lib/vxlan.h>

#ifdef __cplusplus
extern "C" {
#endif

struct route_node;

#define ZEBRA_ROUTE_TABLE_UNKNOWN 0

/* MPLS (Segment Routing) global block */
struct mpls_srgb {
	uint32_t start_label;
	uint32_t end_label;
};

/*
 * A binding to a list of policies (zebra_policy_bind.h). The chain is held, also
 * while nothing defines a policy of it. NULL: none.
 */
struct zebra_rmap {
	struct policy_chain *chain;
};

PREDECL_RBTREE_UNIQ(otable);

struct other_route_table {
	struct otable_item next;

	afi_t afi;
	safi_t safi;
	uint32_t table_id;

	struct route_table *table;
};

PREDECL_RBTREE_UNIQ(zebra_table_imports);

/*
 * The import of a kernel table: the unicast routes that the VRF has in the table are in
 * its RIB of the afi and safi too, as routes of ZEBRA_ROUTE_TABLE.
 */
struct zebra_table_import {
	struct zebra_table_imports_item item;

	afi_t afi;
	safi_t safi;
	uint32_t table_id;

	uint32_t distance;
	/* says which of them */
	struct zebra_rmap filter;
};

/* A VRF's resolve-via-default leaf of one address family */
enum zebra_rnh_default_route {
	/* not written: the active profile decides */
	ZEBRA_RNH_DEFAULT_ROUTE_UNSET = 0,
	ZEBRA_RNH_DEFAULT_ROUTE_OFF,
	ZEBRA_RNH_DEFAULT_ROUTE_ON,
};

/* The label of a VRF for a family: who said it, and what its entry is of. */
struct zebra_vrf_label_said {
	struct zebra_sayer by;
	enum lsp_types_t type;
	/* the device of the VRF */
	ifindex_t ifindex;
};

/* Routing table instance.  */
struct zebra_vrf {
	/* Back pointer */
	struct vrf *vrf;

	/* another for each zebra_vrf zebra makes, so a VRF made again differs */
	uint64_t generation;

	/* Description.  */
	char *desc;

	/* FIB identifier.  */
	uint8_t fib_id;

	uint32_t table_id;

	/*
	 * The table the VRF device names while zebra does not take it (the
	 * main table of the default VRF or the table of another VRF), 0 where
	 * zebra takes the device's table. The VRF stays down meanwhile.
	 */
	uint32_t refused_table_id;

	/* Routing table.  */
	struct route_table *table[AFI_MAX][SAFI_MAX];

	/* Recursive Nexthop table */
	struct route_table *rnh_table[AFI_MAX];
	struct route_table *rnh_table_multicast[AFI_MAX];

	struct otable_head other_tables;

	/* what zebra_import_table() made, until the VRF goes */
	struct zebra_table_imports_head table_imports;

	/* 2nd pointer type used primarily to quell a warning on
	 * ALL_LIST_ELEMENTS_RO
	 */
	struct list _rid_all_sorted_list;
	struct list _rid_lo_sorted_list;
	struct list *rid_all_sorted_list;
	struct list *rid_lo_sorted_list;
	struct prefix rid_user_assigned;
	struct list _rid6_all_sorted_list;
	struct list _rid6_lo_sorted_list;
	struct list *rid6_all_sorted_list;
	struct list *rid6_lo_sorted_list;
	struct prefix rid6_user_assigned;

	/* MPLS Label to handle L3VPN <-> vrf popping */
	mpls_label_t label[AFI_MAX];
	struct zebra_vrf_label_said label_said[AFI_MAX];

	/* MPLS static LSP config table */
	struct hash *slsp_table;

	/* MPLS label forwarding table */
	struct hash *lsp_table;

	/* MPLS FEC binding table */
	struct route_table *fec_table[AFI_MAX];
	/* which FEC holds which label */
	struct fec_label_book fec_labels;

	/* MPLS Segment Routing Global block */
	struct mpls_srgb mpls_srgb;

	/* Pseudowires. */
	struct zebra_pw_head pseudowires;

	struct zebra_rmap proto_rm[AFI_MAX][ZEBRA_ROUTE_MAX + 1];
	struct zebra_rmap nht_rm[AFI_MAX][ZEBRA_ROUTE_MAX + 1];

	/* MPLS processing flags */
	uint16_t mpls_flags;
#define MPLS_FLAG_SCHEDULE_LSPS    (1 << 0)

	/* l3-vni info */
	vni_t l3vni;

	/* pim mroutes installed for vxlan flooding */
	struct hash *vxlan_sg_table;

	bool dup_addr_detect;

	int dad_time;
	uint32_t dad_max_moves;
	bool dad_freeze;
	uint32_t dad_freeze_time;

	/*
	 * Flooding mechanism for BUM packets for VxLAN-EVPN.
	 */
	enum vxlan_flood_control vxlan_flood_ctrl;

	/* Install stats */
	uint64_t installs;
	uint64_t removals;
	uint64_t installs_queued;
	uint64_t removals_queued;
	uint64_t neigh_updates;
	uint64_t lsp_installs_queued;
	uint64_t lsp_removals_queued;
	uint64_t lsp_installs;
	uint64_t lsp_removals;

	struct table_manager *tbl_mgr;

	struct rtadv rtadv;

	/*
	 * resolve-via-default and ipv6-resolve-via-default as written. A leaf
	 * not written is unset and the active profile's value applies
	 * (rnh_resolve_via_default()).
	 */
	enum zebra_rnh_default_route rnh_default_route[AFI_MAX];
	/* the value next hops and routes were last evaluated with */
	bool rnh_default_evaluated[AFI_MAX];
	bool zebra_mpls_fec_nexthop_resolution;
};

/*
 * special macro to allow us to get the correct zebra_vrf
 */
#define ZEBRA_DECLVAR_CONTEXT_VRF(vrfptr, zvrfptr)                             \
	VTY_DECLVAR_CONTEXT_VRF(vrfptr);                                       \
	struct zebra_vrf *zvrfptr = vrfptr->info;                              \
	MACRO_REQUIRE_SEMICOLON() /* end */

static inline vrf_id_t zvrf_id(struct zebra_vrf *zvrf)
{
	if (!zvrf || !zvrf->vrf)
		return VRF_DEFAULT;
	return zvrf->vrf->vrf_id;
}

static inline const char *zvrf_name(struct zebra_vrf *zvrf)
{
	if (!zvrf || !zvrf->vrf)
		return "Unknown";
	return zvrf->vrf->name;
}

static inline bool zvrf_is_active(struct zebra_vrf *zvrf)
{
	return zvrf->vrf->status & VRF_ACTIVE;
}

static inline int
zvrf_other_table_compare_func(const struct other_route_table *a,
			      const struct other_route_table *b)
{
	if (a->afi != b->afi)
		return numcmp(a->afi, b->afi);

	if (a->safi != b->safi)
		return numcmp(a->safi, b->safi);

	return numcmp(a->table_id, b->table_id);
}

DECLARE_RBTREE_UNIQ(otable, struct other_route_table, next,
		    zvrf_other_table_compare_func);

static inline int zebra_table_import_cmp(const struct zebra_table_import *a,
					 const struct zebra_table_import *b)
{
	return numcmp(a->table_id, b->table_id) ?: numcmp(a->afi, b->afi) ?: numcmp(a->safi, b->safi);
}

DECLARE_RBTREE_UNIQ(zebra_table_imports, struct zebra_table_import, item, zebra_table_import_cmp);

extern struct route_table *
zebra_vrf_lookup_table_with_table_id(afi_t afi, safi_t safi, vrf_id_t vrf_id,
				     uint32_t table_id);
extern struct route_table *zebra_vrf_get_table_with_table_id(afi_t afi,
							     safi_t safi,
							     vrf_id_t vrf_id,
							     uint32_t table_id);

extern void zebra_vrf_update_all(struct zserv *client);
extern struct zebra_vrf *zebra_vrf_lookup_by_id(vrf_id_t vrf_id);
extern struct zebra_vrf *zebra_vrf_lookup_by_name(const char *);
extern vrf_id_t zebra_vrf_lookup_by_table(uint32_t table_id);
extern void zebra_vrf_device_table(struct vrf *vrf, uint32_t table_id);
extern void zebra_vrf_device_gone(struct vrf *vrf);
extern void zebra_vrf_named(struct vrf *vrf);
extern const char *zebra_vrf_table_refusal(struct zebra_vrf *zvrf, char *buf, size_t size);
extern struct zebra_vrf *zebra_vrf_alloc(struct vrf *vrf);
extern struct route_table *zebra_vrf_table(afi_t afi, safi_t safi, vrf_id_t vrf_id);
int zebra_vrf_lookup_tableid(vrf_id_t vrf_id);

extern void zebra_vrf_init(void);

extern void zebra_rtable_node_cleanup(struct route_table *table,
				      struct route_node *node);
extern void zebra_node_info_cleanup(struct route_node *node);


#ifdef __cplusplus
}
#endif

#endif /* ZEBRA_VRF_H */
