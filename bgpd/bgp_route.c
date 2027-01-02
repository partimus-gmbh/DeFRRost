// SPDX-License-Identifier: GPL-2.0-or-later
/* BGP routing information
 * Copyright (C) 1996, 97, 98, 99 Kunihiro Ishiguro
 * Copyright (C) 2016 Job Snijders <job@instituut.net>
 */

#include <zebra.h>
#include <math.h>

#include "bgpd/bgp_addpath_types.h"
#include "printfrr.h"
#include "frrstr.h"
#include "prefix.h"
#include "linklist.h"
#include "memory.h"
#include "command.h"
#include "stream.h"
#include "filter.h"
#include "log.h"
#include "buffer.h"
#include "darr.h"
#include "sockunion.h"
#include "frrevent.h"
#include "workqueue.h"
#include "queue.h"
#include "memory.h"
#include "srv6.h"
#include "lib/json.h"
#include "lib_errors.h"
#include "zclient.h"
#include "frrdistance.h"
#include "frregex_real.h"
#include "jhash.h"

#include "monotime.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_nhc.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_gr_table.h"
#include "bgpd/bgp_gr_words.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_errors.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_regex.h"
#include "bgpd/bgp_commit_hold.h"
#include "bgpd/bgp_community.h"
#include "bgpd/bgp_community_alias.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_lcommunity.h"
#include "bgpd/bgp_own_as_grant.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_path_walk.h"
#include "bgpd/bgp_filter.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_model.h"
#include "bgpd/bgp_model_evpn.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_next_hop_sent.h"
#include "bgpd/bgp_nexthop.h"
#include "bgpd/bgp_damp.h"
#include "bgpd/bgp_dpath_path.h"
#include "bgpd/bgp_advertise.h"
#include "bgpd/bgp_zebra.h"
#include "bgpd/bgp_vty.h"
#include "bgpd/bgp_membership.h"
#include "bgpd/bgp_mpath.h"
#include "bgpd/bgp_vpn_export.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_updgrp.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_addpath.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_trace.h"
#include "bgpd/bgp_unreach.h"
#include "bgpd/bgp_rpki.h"
#include "bgpd/bgp_srv6.h"
#include "bgpd/bgp_bfd.h"
#include "bgpd/bgp_ls_nlri.h"
#include "bgpd/bgp_ls.h"
#include "bgpd/bgp_af_cfg.h"

#include "bgpd/bgp_encap_types.h"
#include "bgpd/bgp_encap_tlv.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_first_routes.h"
#include "bgpd/bgp_evpn_gateway_owner.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_evpn_hold.h"
#include "bgpd/bgp_evpn_immutable.h"
#include "bgpd/bgp_evpn_import_pass.h"
#include "bgpd/bgp_evpn_outdated.h"
#include "bgpd/bgp_evpn_vty.h"
#include "bgpd/bgp_flowspec.h"
#include "bgpd/bgp_flowspec_util.h"
#include "bgpd/bgp_pbr.h"
#include "bgpd/bgp_policy_ask.h"
#include "bgpd/bgp_policy_clauses.h"

#include "bgpd/bgp_route_clippy.c"

static bool bgp_gr_holds_evpn_imports(const struct bgp *bgp, afi_t afi, safi_t safi);
static bool bgp_gr_own_wait_to_come(struct bgp *bgp, afi_t afi, safi_t safi);

struct bgp_debug_vrf bgp_debug_vrf_get(struct bgp *bgp)
{
	struct bgp_debug_vrf dv = {
		.name = "Unknown",
		.id = VRF_UNKNOWN,
		.table_id = 0,
	};
	struct vrf *vrf;

	if (!bgp)
		return dv;

	vrf = bgp_vrf_lookup_by_instance_type(bgp);
	if (vrf) {
		dv.name = vrf->name;
		dv.id = vrf->vrf_id;
		dv.table_id = vrf->data.l.table_id;
		return dv;
	}

	dv.name = bgp->name_pretty ? bgp->name_pretty : "Unknown";
	dv.id = bgp->vrf_id;
	return dv;
}

struct bgp_debug_vrf bgp_dest_debug_vrf(struct bgp_dest *dest)
{
	struct bgp_table *table;

	if (!dest || !dest->rn)
		return bgp_debug_vrf_get(NULL);

	table = bgp_dest_table(dest);
	return bgp_debug_vrf_get(table ? table->bgp : NULL);
}

static bool bgp_attr_nexthop_same(const struct attr *attr1, const struct attr *attr2, afi_t afi)
{
	afi_t nh_afi1 = BGP_ATTR_NH_AFI(afi, attr1);
	afi_t nh_afi2 = BGP_ATTR_NH_AFI(afi, attr2);

	/* v4<->v6 transition: treat as different */
	if (nh_afi1 != nh_afi2)
		return false;

	if (nh_afi1 == AFI_IP6)
		return IPV6_ADDR_SAME(&attr1->mp_nexthop_global, &attr2->mp_nexthop_global);

	return IPV4_ADDR_SAME(&attr1->nexthop, &attr2->nexthop);
}

DEFINE_MTYPE_STATIC(BGPD, BGP_EOIU_MARKER_INFO, "BGP EOIU Marker info");
DEFINE_MTYPE_STATIC(BGPD, BGP_METAQ, "BGP MetaQ");
DEFINE_MTYPE_STATIC(BGPD, BGP_ROUTE_EXTRA_TYPE5, "BGP source of an IP prefix route");
DEFINE_MTYPE_STATIC(BGPD, BGP_ROUTE_EXTRA_PROJECTION, "BGP VPN copy of an IP prefix route");
/* Memory for batched clearing of peers from the RIB */
DEFINE_MTYPE(BGPD, CLEARING_BATCH, "Clearing batch");

DEFINE_HOOK(bgp_rpki_prefix_status,
	    (struct peer *peer, struct attr *attr,
	     const struct prefix *prefix),
	    (peer, attr, prefix));

DEFINE_HOOK(bgp_aspa_path_status, (struct peer *peer, struct attr *attr, int direction),
	    (peer, attr, direction));

int bgp_prefix_rpki_state(struct peer *peer, struct attr *attr, const struct prefix *prefix)
{
	return hook_call(bgp_rpki_prefix_status, peer, attr, prefix);
}

int bgp_path_aspa_state(struct peer *peer, struct attr *attr, int direction)
{
	return hook_call(bgp_aspa_path_status, peer, attr, direction);
}

DEFINE_HOOK(bgp_route_update,
	    (struct bgp *bgp, afi_t afi, safi_t safi, struct bgp_dest *bn,
	     struct bgp_path_info *old_route, struct bgp_path_info *new_route),
	    (bgp, afi, safi, bn, old_route, new_route));

/* Extern from bgp_dump.c */
extern const char *bgp_origin_str[];
extern const char *bgp_origin_long_str[];

/* PMSI strings. */
#define PMSI_TNLTYPE_STR_NO_INFO "No info"
#define PMSI_TNLTYPE_STR_DEFAULT PMSI_TNLTYPE_STR_NO_INFO
static const struct message bgp_pmsi_tnltype_str[] = {
	{PMSI_TNLTYPE_NO_INFO, PMSI_TNLTYPE_STR_NO_INFO},
	{PMSI_TNLTYPE_RSVP_TE_P2MP, "RSVP-TE P2MP"},
	{PMSI_TNLTYPE_MLDP_P2MP, "mLDP P2MP"},
	{PMSI_TNLTYPE_PIM_SSM, "PIM-SSM"},
	{PMSI_TNLTYPE_PIM_SM, "PIM-SM"},
	{PMSI_TNLTYPE_PIM_BIDIR, "PIM-BIDIR"},
	{PMSI_TNLTYPE_INGR_REPL, "Ingress Replication"},
	{PMSI_TNLTYPE_MLDP_MP2MP, "mLDP MP2MP"},
	{0}
};

#define VRFID_NONE_STR "-"
#define SOFT_RECONFIG_TASK_MAX_PREFIX 25000

static int clear_batch_rib_helper(struct bgp_clearing_info *cinfo);
static void bgp_upa_check_prefix_aggregates(struct bgp *bgp, struct bgp_dest *dest, afi_t afi,
					    safi_t safi, struct bgp_path_info *new_select);

/*
 * Typesafe Hash Functions for bgp_path_info
 * hash key: prefix, peer, type, sub_type, addpath_rx_id
 */
int bgp_pi_hash_cmp(const struct bgp_path_info *p1, const struct bgp_path_info *p2)
{
	int ret;

	/* Get the prefix from pi->net and compare */
	const struct prefix *pfx1 = bgp_dest_get_prefix(p1->net);
	const struct prefix *pfx2 = bgp_dest_get_prefix(p2->net);

	ret = prefix_cmp(pfx1, pfx2);
	if (ret != 0)
		return ret;

	if (p1->peer != p2->peer)
		return (p1->peer < p2->peer) ? -1 : 1;

	if (p1->type != p2->type)
		return (p1->type < p2->type) ? -1 : 1;

	if (p1->sub_type != p2->sub_type)
		return (p1->sub_type < p2->sub_type) ? -1 : 1;

	if (p1->addpath_rx_id != p2->addpath_rx_id)
		return (p1->addpath_rx_id < p2->addpath_rx_id) ? -1 : 1;

	/* All fields are equal */
	return 0;
}

uint32_t bgp_pi_hash_hashfn(const struct bgp_path_info *pi)
{
	uint32_t h = 0;
	const struct prefix *pfx = bgp_dest_get_prefix(pi->net);

	h = prefix_hash_key(pfx);
	h = jhash_1word((uint32_t)(uintptr_t)pi->peer, h);
	h = jhash_1word(pi->addpath_rx_id, h);
	h = jhash_1word((uint32_t)pi->type, h);
	h = jhash_1word((uint32_t)pi->sub_type, h);

	return h;
}

static inline char *bgp_route_dump_path_info_flags(struct bgp_path_info *pi,
						   char *buf, size_t len)
{
	uint32_t flags = pi->flags;

	if (flags == 0) {
		snprintfrr(buf, len, "None ");
		return buf;
	}

	snprintfrr(buf, len, "%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s",
		   CHECK_FLAG(flags, BGP_PATH_IGP_CHANGED) ? "IGP Changed " : "",
		   CHECK_FLAG(flags, BGP_PATH_DAMPED) ? "Damped" : "",
		   CHECK_FLAG(flags, BGP_PATH_HISTORY) ? "History " : "",
		   bgp_path_is_selected(pi) ? "Selected " : "",
		   CHECK_FLAG(flags, BGP_PATH_VALID) ? "Valid " : "",
		   CHECK_FLAG(flags, BGP_PATH_ATTR_CHANGED) ? "Attr Changed " : "",
		   CHECK_FLAG(flags, BGP_PATH_DMED_CHECK) ? "Dmed Check " : "",
		   CHECK_FLAG(flags, BGP_PATH_DMED_SELECTED) ? "Dmed Selected " : "",
		   CHECK_FLAG(flags, BGP_PATH_STALE) ? "Stale " : "",
		   CHECK_FLAG(flags, BGP_PATH_REMOVED) ? "Removed " : "",
		   CHECK_FLAG(flags, BGP_PATH_COUNTED) ? "Counted " : "",
		   CHECK_FLAG(flags, BGP_PATH_MULTIPATH) ? "Mpath " : "",
		   CHECK_FLAG(flags, BGP_PATH_MULTIPATH_CHG) ? "Mpath Chg " : "",
		   CHECK_FLAG(flags, BGP_PATH_RIB_ATTR_CHG) ? "Rib Chg " : "",
		   CHECK_FLAG(flags, BGP_PATH_ANNC_NH_SELF) ? "NH Self " : "",
		   CHECK_FLAG(flags, BGP_PATH_LINK_BW_CHG) ? "LinkBW Chg " : "",
		   CHECK_FLAG(flags, BGP_PATH_ACCEPT_OWN) ? "Accept Own " : "",
		   CHECK_FLAG(flags, BGP_PATH_MPLSVPN_LABEL_NH) ? "MPLS Label " : "",
		   CHECK_FLAG(flags, BGP_PATH_MPLSVPN_NH_LABEL_BIND) ? "MPLS Label Bind " : "",
		   CHECK_FLAG(flags, BGP_PATH_UNSORTED) ? "Unsorted " : "",
		   CHECK_FLAG(flags, BGP_PATH_EVPN_OUTDATED) ? "Outdated " : "");

	return buf;
}

DEFINE_HOOK(bgp_process,
	    (struct bgp * bgp, afi_t afi, safi_t safi, struct bgp_dest *bn,
	     struct peer *peer, bool withdraw),
	    (bgp, afi, safi, bn, peer, withdraw));

DEFINE_HOOK(bgp_adj_in_needed, (struct peer *peer, afi_t afi, safi_t safi), (peer, afi, safi));

/* The peer's Adj-RIB-In is maintained when soft-reconfiguration inbound is
 * configured, or when another component consuming it (BMP pre-policy
 * monitoring) claims it through the bgp_adj_in_needed hook.
 */
bool bgp_adj_in_needed(struct peer *peer, afi_t afi, safi_t safi)
{
	if (CHECK_FLAG(peer->af_flags[afi][safi], PEER_FLAG_SOFT_RECONFIG))
		return true;

	return hook_call(bgp_adj_in_needed, peer, afi, safi) > 0;
}

/*
 * Whether the peer's stored routes in the RIB of afi and safi stay: the
 * wire family the peer has in that RIB (bgp_peer_rx_safi()) still needs
 * them, the one whose arrivals store them. A setting of the other one of
 * unicast and labeled unicast keeps nothing and removes nothing.
 */
bool bgp_adj_in_kept(struct peer *peer, afi_t afi, safi_t safi)
{
	return bgp_adj_in_needed(peer, afi, bgp_peer_rx_safi(peer, afi, bgp_rib_safi(safi)));
}

bool bgp_adj_in_slot_stores(const struct peer *peer, afi_t afi, safi_t safi)
{
	return bgp_peer_rx_safi(peer, afi, bgp_rib_safi(safi)) == safi;
}

/** Test if path is suppressed. */
bool bgp_path_suppressed(struct bgp_path_info *pi)
{
	if (pi->extra == NULL || pi->extra->aggr_suppressors == NULL)
		return false;

	return listcount(pi->extra->aggr_suppressors) > 0;
}

/* Return (creating if needed) the destination node for the given prefix.
 * An RD root (the RIB or the static networks of SAFI_MPLS_VPN, SAFI_ENCAP
 * and SAFI_EVPN) is two-level: its top level is keyed by the Route
 * Distinguisher and holds a table per RD containing the actual prefixes
 * (bgp_rd_table_get()).
 */
struct bgp_dest *bgp_afi_node_get(struct bgp_table *table, afi_t afi, safi_t safi,
				  const struct prefix *p, const struct prefix_rd *prd)
{
	struct bgp_table *rd_table;
	struct bgp_dest *dest;

	assert(table);

	if (!bgp_table_rd_root(table))
		return bgp_node_get(table, p);

	/* the maker's hold keeps a table made here until its first destination */
	rd_table = bgp_rd_table_get(table, prd);
	dest = bgp_node_get(rd_table, p);
	bgp_rd_table_release(rd_table);
	return dest;
}

struct bgp_dest *bgp_safi_node_lookup(struct bgp_table *table, safi_t safi, const struct prefix *p,
				      const struct prefix_rd *prd)
{
	if (!table)
		return NULL;

	if (bgp_table_rd_root(table)) {
		table = bgp_rd_table_lookup(table, prd);
		if (!table)
			return NULL;
	}

	return bgp_node_lookup(table, p);
}

/* Allocate bgp_path_info_extra */
static struct bgp_path_info_extra *bgp_path_info_extra_new(void)
{
	struct bgp_path_info_extra *new;
	new = XCALLOC(MTYPE_BGP_ROUTE_EXTRA,
		      sizeof(struct bgp_path_info_extra));
	new->flowspec = NULL;
	return new;
}

/*
 * The reference of a leaked path to its parent (extra->vrfleak->parent)
 * holds what a reader and the release of the parent reach: the parent
 * path, its destination, the destination's table (a hold on it if it is
 * the table of an RD) and the instance that owns the table. The end of an
 * instance finishes its two-level tables (bgp_cleanup_routes()) and frees
 * its other tables at bgp_free(); a leaked path in another instance can
 * outlive both (a withdrawal waiting in the meta queue or for zebra), and
 * a finished table frees every node in it whatever its lock count. Held
 * this way the table, its nodes and the instance stay until the last
 * leaked path lets go, in either order of deletion of the two instances.
 */
void bgp_path_info_leak_parent_set(struct bgp_path_info *pi, struct bgp_path_info *parent,
				   enum bgp_copy_kind kind, uint8_t transport)
{
	struct bgp_dest *dest = parent->net;
	struct bgp_table *table = bgp_dest_table(dest);
	struct bgp_copy_link *link = &pi->extra->vrfleak->link;

	bgp_copy_relink(link);
	pi->extra->vrfleak->parent = bgp_path_info_lock(parent);
	bgp_dest_lock_node(dest);
	bgp_table_lock(table);
	if (table->bgp)
		bgp_lock(table->bgp);
	bgp_copy_link(link, pi, parent, kind);
	link->transport = transport;
}

/*
 * What bgp_path_info_leak_parent_set() took on parent->net, given back by
 * one leaked path, the path reference itself excepted (the caller's). Since
 * several leaked paths may share a parent and parent->net holds a lock for
 * each of them, parent->net is cleared with the last.
 */
static void bgp_path_info_leak_parent_release(struct bgp_path_info *parent)
{
	struct bgp_dest *dest = parent->net;
	struct bgp_table *table = bgp_dest_table(dest);
	struct bgp *owner = table->bgp;
	unsigned int refcount;

	/*
	 * WARNING: if the lock of parent->net drops to 0, parent may be freed
	 * as well (parent->net held the last reference to parent): hold it.
	 */
	parent = bgp_path_info_lock(parent);
	refcount = bgp_dest_get_lock_count(dest) - 1;
	bgp_dest_unlock_node(dest);
	if (!refcount)
		parent->net = NULL;
	bgp_path_info_unlock(parent);
	bgp_table_unlock(table);
	if (owner)
		bgp_unlock(owner);
}

void bgp_path_info_extra_free(struct bgp_path_info_extra **extra)
{
	struct bgp_path_info_extra *e;

	if (!extra || !*extra)
		return;

	e = *extra;

	/* off the record of its parent before the reference is given back */
	if (e->vrfleak)
		bgp_copy_unlink(&e->vrfleak->link);
	if (e->evpn && e->evpn->type5) {
		bgp_copy_unlink(&e->evpn->type5->link);
		XFREE(MTYPE_BGP_ROUTE_EXTRA_TYPE5, e->evpn->type5);
	}
	if (e->evpn && e->evpn->projection) {
		bgp_copy_unlink(e->evpn->projection);
		XFREE(MTYPE_BGP_ROUTE_EXTRA_PROJECTION, e->evpn->projection);
	}

	/* it ended when the path left its table */
	assert(!e->damp_info);
	bgp_own_as_extra_end(e);
	if (e->vrfleak && e->vrfleak->parent) {
		struct bgp_path_info *bpi =
			(struct bgp_path_info *)e->vrfleak->parent;

		if (bpi->net)
			bgp_path_info_leak_parent_release(bpi);
		bgp_path_info_unlock(e->vrfleak->parent);
		e->vrfleak->parent = NULL;
	}

	if (e->vrfleak && e->vrfleak->bgp_orig)
		bgp_unlock(e->vrfleak->bgp_orig);

	if (e->vrfleak && e->vrfleak->peer_orig)
		peer_unlock(e->vrfleak->peer_orig);

	if (e->aggr_suppressors)
		list_delete(&e->aggr_suppressors);

	if (e->evpn && e->evpn->mh_info)
		bgp_evpn_path_mh_info_free(e->evpn->mh_info);

	if ((*extra)->flowspec && (*extra)->flowspec->bgp_fs_iprule)
		list_delete(&((*extra)->flowspec->bgp_fs_iprule));
	if ((*extra)->flowspec && (*extra)->flowspec->bgp_fs_pbr)
		list_delete(&((*extra)->flowspec->bgp_fs_pbr));

	if (e->evpn)
		XFREE(MTYPE_BGP_ROUTE_EXTRA_EVPN, e->evpn);
	if (e->unreach)
		XFREE(MTYPE_BGP_ROUTE_EXTRA_UNREACH, e->unreach);
	if (e->flowspec)
		XFREE(MTYPE_BGP_ROUTE_EXTRA_FS, e->flowspec);
	if (e->vrfleak)
		XFREE(MTYPE_BGP_ROUTE_EXTRA_VRFLEAK, e->vrfleak);

	if (e->labels)
		bgp_labels_unintern(&e->labels);

	XFREE(MTYPE_BGP_ROUTE_EXTRA, *extra);
}

/* Get bgp_path_info extra information for the given bgp_path_info, lazy
 * allocated if required.
 */
struct bgp_path_info_extra *bgp_path_info_extra_get(struct bgp_path_info *pi)
{
	if (!pi->extra)
		pi->extra = bgp_path_info_extra_new();
	if (!pi->extra->evpn && pi->net && pi->net->rn->p.family == AF_EVPN)
		pi->extra->evpn =
			XCALLOC(MTYPE_BGP_ROUTE_EXTRA_EVPN,
				sizeof(struct bgp_path_info_extra_evpn));
	return pi->extra;
}

/* Get bgp_path_info extra along with evpn information for the given bgp_path_info.
 * This is used for EVPN imported routes like Type-5.
 */
struct bgp_path_info_extra *bgp_evpn_path_info_extra_get(struct bgp_path_info *pi)
{
	if (!pi->extra)
		pi->extra = bgp_path_info_extra_new();
	if (!pi->extra->evpn)
		pi->extra->evpn = XCALLOC(MTYPE_BGP_ROUTE_EXTRA_EVPN,
					  sizeof(struct bgp_path_info_extra_evpn));
	return pi->extra;
}

struct bgp_path_info_extra_type5 *bgp_path_info_type5_new(struct bgp_path_info *pi, bool from_path)
{
	struct bgp_path_info_extra_evpn *evpn = bgp_evpn_path_info_extra_get(pi)->evpn;

	assert(!evpn->type5);
	evpn->type5 = XCALLOC(MTYPE_BGP_ROUTE_EXTRA_TYPE5, sizeof(*evpn->type5));
	evpn->type5->from_path = from_path;
	return evpn->type5;
}

struct bgp_copy_link *bgp_path_info_projection_new(struct bgp_path_info *pi)
{
	struct bgp_path_info_extra_evpn *evpn = bgp_evpn_path_info_extra_get(pi)->evpn;

	assert(!evpn->projection);
	evpn->projection = XCALLOC(MTYPE_BGP_ROUTE_EXTRA_PROJECTION, sizeof(*evpn->projection));
	return evpn->projection;
}

/* Get the effective SR-TE color for a path: prefer a value set locally on
 * the path (e.g. via the "set sr-te color" route-map command, stored in
 * bgp_path_info_extra), otherwise fall back to the Color Extended
 * Community carried in the BGP attribute (RFC 9012).
 */
uint32_t bgp_path_info_get_srte_color(struct bgp_path_info *bpi)
{
	struct ecommunity *ecom = bgp_attr_get_ecommunity(bpi->attr);

	if (bpi->extra && bpi->extra->srte_color)
		return bpi->extra->srte_color;

	if (ecom)
		return ecommunity_select_color(ecom);

	return 0;
}

/* Extract link bandwidth from the BGP path's extended communities.
 * Falls back to the IPv6 address-specific extended community when no
 * link-bandwidth value is encoded in the standard extended community.
 */
uint64_t bgp_path_info_get_link_bw(struct bgp_path_info *bpi)
{
	uint64_t link_bw = 0;

	if (!bpi || !bpi->attr)
		return 0;

	(void)ecommunity_linkbw_present(bgp_attr_get_ecommunity(bpi->attr), &link_bw);
	if (!link_bw)
		(void)ecommunity_linkbw_present(bgp_attr_get_ipv6_ecommunity(bpi->attr), &link_bw);

	return link_bw;
}

/*
 * Whether the path has an MPLS label. The label field of a path that forwards
 * by EVPN holds a VNI, whose bits say nothing of a label.
 */
bool bgp_path_info_has_valid_label(const struct bgp_path_info *path)
{
	if (!BGP_PATH_INFO_NUM_LABELS(path) || bgp_path_forwards_by_evpn(path))
		return false;

	return bgp_is_valid_label(&path->extra->labels->label[0]);
}

bool bgp_path_info_labels_same(const struct bgp_path_info *bpi,
			       const mpls_label_t *label, uint32_t n)
{
	uint8_t bpi_num_labels;
	const mpls_label_t *bpi_label;

	bpi_num_labels = BGP_PATH_INFO_NUM_LABELS(bpi);
	bpi_label = bpi_num_labels ? bpi->extra->labels->label : NULL;

	return bgp_labels_same(bpi_label, bpi_num_labels,
			       (const mpls_label_t *)label, n);
}

/* Free bgp route information. */
void bgp_path_info_free_with_caller(const char *name,
				    struct bgp_path_info *path)
{
	unsigned int held = bgp_copy_source_free(path);

	if (held)
		flog_err(EC_BGP_COPY_SOURCE_FREED, "%s: path %p freed while %u copies hold it",
			 name, path, held);
	frrtrace(2, frr_bgp, bgp_path_info_free, path, name);
	bgp_path_info_attr_release(path);

	/* it let go when it left its table */
	assert(!path->nexthop && !bgp_path_nht_listed(path));
	bgp_path_info_extra_free(&path->extra);
	if (path->net)
		bgp_addpath_free_info_data(&path->tx_addpath, &path->net->tx_addpath);

	peer_unlock(path->peer); /* bgp_path_info peer reference */

	XFREE(MTYPE_BGP_ROUTE, path);
}

struct bgp_path_info *bgp_path_info_lock(struct bgp_path_info *path)
{
	path->lock++;
	return path;
}

struct bgp_path_info *bgp_path_info_unlock(struct bgp_path_info *path)
{
	assert(path && path->lock > 0);
	path->lock--;

	if (path->lock == 0) {
		bgp_path_info_free(path);
		return NULL;
	}

	return path;
}

/*
 * The labels pi of dest goes to `to` with, beside the attributes attr. They are decided once for an update, where it
 * is queued (bgp_adj_out_set_subgroup()): the UPDATE carries the queued labels
 * and the Adj-RIB-Out records them, neither asks the path again. Besides, the
 * filter refuses a path whose local label is not there yet
 * (subgroup_announce_check()).
 *
 * Every change of what is read here processes the destination again: the
 * labels of a path (bgp_path_labels_set()), a local label and a next hop label
 * binding (BGP_NODE_LABEL_CHANGED). Compared by the received labels, a change
 * of the local label alone (switching on or off, a new label of the label
 * manager) would be taken for a duplicate UPDATE and never sent.
 */
void bgp_path_adv_labels(struct bgp_dest *dest, struct bgp_path_info *pi, struct peer *to,
			 afi_t afi, safi_t safi, const struct attr *attr, mpls_label_t *labels,
			 uint8_t *num_labels)
{
	uint8_t i;

	if (safi == SAFI_LABELED_UNICAST || safi == SAFI_MPLS_VPN) {
		bgp_adv_label(dest, pi, to, afi, safi, attr, labels, num_labels);
		return;
	}
	*num_labels = BGP_PATH_INFO_NUM_LABELS(pi);
	for (i = 0; i < *num_labels; i++)
		labels[i] = pi->extra->labels->label[i];
	/* the EVPN labels the route-map towards `to` set replace them */
	bgp_attr_evpn_labels_apply(attr, labels, num_labels);
}

/* This function sets flag BGP_NODE_SELECT_DEFER based on condition */
int bgp_dest_set_defer_flag(struct bgp_dest *dest, bool delete)
{
	struct peer *peer;
	struct bgp_path_info *old_pi, *nextpi;
	bool pi_is_imported_from_evpn = false;
	bool set_flag = false;
	struct bgp *bgp = NULL;
	struct bgp_table *table = NULL;
	afi_t afi = 0;
	safi_t safi = 0;

	/* If the flag BGP_NODE_SELECT_DEFER is set and new path is added
	 * then the route selection is deferred
	 */
	if (CHECK_FLAG(dest->flags, BGP_NODE_SELECT_DEFER) && (!delete))
		return 0;

	if (CHECK_FLAG(dest->flags, BGP_NODE_PROCESS_SCHEDULED)) {
		if (BGP_DEBUG(update, UPDATE_OUT)) {
			struct bgp_debug_vrf dv = bgp_dest_debug_vrf(dest);

			zlog_debug(
				"Route (%s:%u:%u)%pBD is in workqueue and being processed, not deferred.",
				dv.name, dv.id, dv.table_id, dest);
		}

		return 0;
	}

	table = bgp_dest_table(dest);
	if (!table || table->never_defers)
		return -1;

	bgp = table->bgp;
	afi = table->afi;
	safi = table->safi;

	for (old_pi = bgp_dest_get_bgp_path_info(dest);
	     (old_pi != NULL) && (nextpi = old_pi->next, 1); old_pi = nextpi) {
		if (bgp_path_is_selected(old_pi))
			continue;


		/* Route selection is deferred if there is a stale path which
		 * which indicates peer is in restart mode
		 */
		if (CHECK_FLAG(old_pi->flags, BGP_PATH_STALE) &&
		    (old_pi->sub_type == BGP_ROUTE_NORMAL ||
		     IS_PATH_IMPORTED_FROM_EVPN_TABLE(old_pi))) {
			set_flag = true;
		} else {
			/* If the peer is graceful restart capable and peer is
			 * restarting mode, set the flag BGP_NODE_SELECT_DEFER
			 */

			/*
			 * If we haven't received EORs from all the multihop
			 * peers then defer bestpath calculation
			 */
			peer = old_pi->peer;
			if (BGP_PEER_GRACEFUL_RESTART_CAPABLE(peer) &&
			    BGP_PEER_RESTARTING_MODE(peer) &&
			    (old_pi && (old_pi->sub_type == BGP_ROUTE_NORMAL ||
					IS_PATH_IMPORTED_FROM_EVPN_TABLE(old_pi)))) {
				set_flag = true;
			}
		}
		if (set_flag) {
			if (IS_PATH_IMPORTED_FROM_EVPN_TABLE(old_pi))
				pi_is_imported_from_evpn = true;
			break;
		}
	}

	if (!set_flag)
		return -1;

	/* Set the flag BGP_NODE_SELECT_DEFER on prefix/dest if route selection
	 * deferral timer is active. RFC4724 says that restarting BGP node must
	 * defer bestpath selection for a prefix/dest until EORs are received
	 * from all the GR helpers.
	 *
	 * A path imported from EVPN is deferred too while its table waits for
	 * the EVPN wait: the end of that wait selects it. Not in an instance that
	 * does not restart gracefully: zebra kept none of its routes, there is
	 * nothing left to protect from a selection that is too early.
	 *
	 * The EVPN wait can end before the load does, and only the end of the load
	 * opens the wait of the table for the neighbors of its own instance. Such
	 * a path is deferred in between as well: that wait selects it, or the end
	 * of the load when none opens.
	 */
	if (BGP_GR_SELECT_DEFERRAL_TIMER_IS_RUNNING(bgp, afi, safi) ||
	    (pi_is_imported_from_evpn && bgp_gr_waits_for_evpn(bgp, afi, safi) &&
	     bgp_gr_restarter(bgp)) ||
	    (pi_is_imported_from_evpn && bgp_gr_holds_evpn_imports(bgp, afi, safi) &&
	     bgp_gr_own_wait_to_come(bgp, afi, safi))) {
		bgp_dest_defer(dest);
		if (BGP_DEBUG(graceful_restart, GRACEFUL_RESTART)) {
			struct bgp_debug_vrf dv = bgp_dest_debug_vrf(dest);

			zlog_debug("%s: Defer route (%s:%u:%u)%pBD, dest %p", bgp->name_pretty,
				   dv.name, dv.id, dv.table_id, dest, dest);
		}
		return 0;
	}

	return -1;
}

static int bgp_label_index_differs(struct bgp_path_info *pi1,
				   struct bgp_path_info *pi2)
{
	return (!(pi1->attr->label_index == pi2->attr->label_index));
}

static bool use_bgp_med_value(struct attr *attr, struct bgp *bgp)
{
	if (bgp_attr_exists(attr, BGP_ATTR_MULTI_EXIT_DISC) ||
	    CHECK_FLAG(bgp->flags, BGP_FLAG_MED_MISSING_AS_WORST))
		return true;

	return false;
}

/* Get MED value.  If MED value is missing and "bgp bestpath
   missing-as-worst" is specified, treat it as the worst value. */
uint32_t bgp_med_value(struct attr *attr, struct bgp *bgp)
{
	if (bgp_attr_exists(attr, BGP_ATTR_MULTI_EXIT_DISC))
		return attr->med;
	else {
		if (CHECK_FLAG(bgp->flags, BGP_FLAG_MED_MISSING_AS_WORST))
			return BGP_MED_MAX;
		else
			return 0;
	}
}

void bgp_path_info_path_with_addpath_rx_str(struct bgp_path_info *pi, char *buf,
					    size_t buf_len)
{
	struct peer *peer;

	if (!pi) {
		snprintf(buf, buf_len, "NONE");
		return;
	}

	if (pi->sub_type == BGP_ROUTE_IMPORTED &&
	    bgp_get_imported_bpi_ultimate(pi))
		peer = bgp_get_imported_bpi_ultimate(pi)->peer;
	else
		peer = pi->peer;

	if (pi->addpath_rx_id)
		snprintf(buf, buf_len, "path %s (addpath rxid %d)", peer->host,
			 pi->addpath_rx_id);
	else
		snprintf(buf, buf_len, "path %s", peer->host);
}


/*
 * Get the ultimate path info.
 */
struct bgp_path_info *bgp_get_imported_bpi_ultimate(struct bgp_path_info *info)
{
	struct bgp_path_info *bpi_ultimate;

	if (info->sub_type != BGP_ROUTE_IMPORTED)
		return info;

	for (bpi_ultimate = info;
	     bpi_ultimate->extra && bpi_ultimate->extra->vrfleak &&
	     bpi_ultimate->extra->vrfleak->parent;
	     bpi_ultimate = bpi_ultimate->extra->vrfleak->parent)
		;

	return bpi_ultimate;
}

/*
 * Compare the admin distances of two paths when one is redistributed, and
 * the other one is eligible for installation. Prefer the path with a lower
 * admin distance.
 *
 * This is to make sure BGP and zebra are deterministic and consistent
 * regarding whether the local route or another route would be installed
 * and advertised to the network, irrespective of the order in which the
 * routes are received.
 */
static int bgp_path_info_cmp_distance(struct bgp *bgp, struct bgp_path_info *new,
				      struct bgp_path_info *exist, int debug, char *pfx_buf,
				      char *new_buf, char *exist_buf, afi_t afi, safi_t safi,
				      bool new_redist)
{
	uint8_t new_distance;
	uint8_t exist_distance;
	const struct prefix *p;

	p = bgp_dest_get_prefix(new->net);
	if (new_redist) {
		new_distance = new->attr->distance;
		exist_distance = bgp_distance_apply(p, exist, afi, safi, bgp);
	} else {
		exist_distance = exist->attr->distance;
		new_distance = bgp_distance_apply(p, new, afi, safi, bgp);
	}

	if (new_distance < exist_distance) {
		if (debug) {
			zlog_debug("%s: %s wins over %s due to distance %u < %u", pfx_buf, new_buf,
				   exist_buf, new_distance, exist_distance);
		}
		return 1;
	}

	if (new_distance > exist_distance) {
		if (debug) {
			zlog_debug("%s: %s loses to %s due to distance %u > %u", pfx_buf, new_buf,
				   exist_buf, new_distance, exist_distance);
		}
		return 0;
	}

	return -1;
}

/* What path was imported from, NULL for a path that is no import. */
static struct bgp_path_info *bgp_path_info_parent(const struct bgp_path_info *path)
{
	return path->extra && path->extra->vrfleak ? path->extra->vrfleak->parent : NULL;
}

/*
 * path is a copy that leaked into its table from another instance of this
 * router: what it was imported from is what that instance exported. A route
 * of a neighbor that was imported from EVPN or from the VPN is a route of the
 * table's own instance.
 */
bool bgp_path_info_leaked(const struct bgp_path_info *path)
{
	const struct bgp_path_info *parent = bgp_path_info_parent(path);

	return parent && is_pi_family_vpn(parent) && parent->extra && parent->extra->vrfleak &&
	       parent->extra->vrfleak->bgp_orig;
}

/*
 * Whether path, which the comparison finds equal to the best path, shares the
 * load with it. A leaked copy does not where the best path is the instance's
 * own: two tenants that import from each other would each send a part of their
 * packets to the other one, which sends them back. The other way round the own
 * route stays beside a leaked best path.
 *
 * This is no step of the comparison: a copy that lost to every own route there
 * would change which path is announced, and two leaves that announce the
 * routes of each other again then never settle.
 */
static bool bgp_path_info_shares_load(const struct bgp_path_info *path,
				      const struct bgp_path_info *best)
{
	return !bgp_path_info_leaked(path) || bgp_path_info_leaked(best);
}

/*
 * Two paths by where they are and what they are there: below 0 when a comes
 * first, 0 only for the same path. what names the difference.
 *
 * It reads only what is the same after a restart, and of a received route the
 * same on every router that has it: names, what the configuration says and
 * what the neighbor sent. No pointer, time, VRF id or interface index.
 */
static int bgp_path_info_place_cmp(struct bgp_path_info *a, struct bgp_path_info *b,
				   const char **what)
{
	const struct bgp_table *a_table = bgp_dest_table(a->net);
	const struct bgp_table *b_table = bgp_dest_table(b->net);
	uint8_t a_transport, b_transport;
	int ret;

	if (a_table != b_table) {
		*what = "VRF";
		ret = strcmp(a_table->bgp->name ? a_table->bgp->name : "",
			     b_table->bgp->name ? b_table->bgp->name : "");
		if (ret)
			return ret;
		*what = "address family";
		ret = numcmp(a_table->afi, b_table->afi);
		if (!ret)
			ret = numcmp(a_table->safi, b_table->safi);
		if (ret)
			return ret;
		*what = "route distinguisher";
		ret = bgp_rd_cmp(&a_table->rd, &b_table->rd);
		if (ret)
			return ret;
	}
	if (a->net != b->net) {
		*what = "prefix";
		ret = prefix_cmp(bgp_dest_get_prefix(a->net), bgp_dest_get_prefix(b->net));
		if (ret)
			return ret;
	}
	if (a->peer != b->peer) {
		*what = "neighbor";
		ret = sockunion_cmp(&a->peer->connection->su, &b->peer->connection->su);
		if (!ret)
			ret = strcmp(a->peer->host ? a->peer->host : "",
				     b->peer->host ? b->peer->host : "");
		if (ret)
			return ret;
	}

	/* a static route before an aggregate before a redistributed one */
	*what = "kind of route";
	ret = numcmp(a->sub_type, b->sub_type);
	if (!ret)
		ret = numcmp(a->type, b->type);
	if (!ret)
		ret = numcmp(a->instance, b->instance);
	if (ret)
		return ret;

	/*
	 * One route exported to the VPN with a label and with an SRv6 SID: the
	 * SID, BGP_FLAG_BESTPATH_PREFER_MPLS_OVER_SRV6 turns it before this.
	 */
	*what = "transport";
	a_transport = a->extra && a->extra->vrfleak ? a->extra->vrfleak->link.transport : 0;
	b_transport = b->extra && b->extra->vrfleak ? b->extra->vrfleak->link.transport : 0;
	ret = numcmp(a_transport != BGP_VPN_EXPORT_SRV6, b_transport != BGP_VPN_EXPORT_SRV6);
	if (!ret)
		ret = numcmp(a_transport, b_transport);
	if (ret)
		return ret;

	*what = "next hop";
	ret = bgp_path_info_nexthop_cmp(a, b);
	if (ret)
		return ret;

	*what = "path identifier";
	return numcmp(a->addpath_rx_id, b->addpath_rx_id);
}

/* Two paths with as many imports behind each: from their sources on. */
static int bgp_path_info_chain_cmp(struct bgp_path_info *a, struct bgp_path_info *b,
				   const char **what)
{
	struct bgp_path_info *a_parent, *b_parent;
	int ret;

	if (a == b)
		return 0;
	a_parent = bgp_path_info_parent(a);
	b_parent = bgp_path_info_parent(b);
	if (a_parent && b_parent) {
		ret = bgp_path_info_chain_cmp(a_parent, b_parent, what);
		if (ret)
			return ret;
	}
	return bgp_path_info_place_cmp(a, b, what);
}

/*
 * The last step between two paths of one destination, which all that the
 * selection prefers has left equal: below 0 when a is the better one. A
 * strict order of all paths a destination can hold: first the one with the
 * fewer imports between it and its source, a route of the table itself before
 * an import, a route imported here before one that came over another VRF.
 * Then by the source, and by each import from there on.
 */
static int bgp_path_info_source_cmp(struct bgp_path_info *a, struct bgp_path_info *b,
				    const char **what)
{
	const struct bgp_path_info *pi;
	unsigned int a_imports = 0, b_imports = 0;

	for (pi = bgp_path_info_parent(a); pi; pi = bgp_path_info_parent(pi))
		a_imports++;
	for (pi = bgp_path_info_parent(b); pi; pi = bgp_path_info_parent(pi))
		b_imports++;
	*what = "number of imports";
	if (a_imports != b_imports)
		return numcmp(a_imports, b_imports);
	return bgp_path_info_chain_cmp(a, b, what);
}

/*
 * path came with ACCEPT_OWN (RFC 7611). The import policy can have taken the
 * community off attr, its attributes: then the admission has noted it.
 */
static bool bgp_path_came_with_accept_own(const struct bgp_path_info *path, const struct attr *attr)
{
	return CHECK_FLAG(path->flags, BGP_PATH_ACCEPT_OWN) ||
	       (bgp_attr_exists(attr, BGP_ATTR_COMMUNITIES) &&
		community_include(bgp_attr_get_community(attr), COMMUNITY_ACCEPT_OWN));
}

/*
 * The AIGP metric in attr, the attributes of bpi or those bpi goes out with,
 * with the metric to the next hop of bpi added.
 */
static uint64_t bgp_aigp_metric_total(struct bgp_path_info *bpi, const struct attr *attr)
{
	const struct peer *from = bgp_get_imported_bpi_ultimate(bpi)->peer;
	uint64_t aigp = bgp_attr_get_aigp_metric(attr);

	/* no way leads to a route this router made, an import is not one of its peer_self */
	if (from == from->bgp->peer_self)
		return aigp;

	return bgp_aigp_metric_add(aigp, bgp_path_igp_metric(bpi));
}

/* Compare two bgp route entity.  If 'new' is preferable over 'exist' return 1.
 * Of two different paths one is preferable, in whichever order they are given.
 */
int bgp_path_info_cmp(struct bgp *bgp, struct bgp_path_info *new,
		      struct bgp_path_info *exist, int *paths_eq,
		      struct bgp_maxpaths_cfg *mpath_cfg, bool debug,
		      char *pfx_buf, afi_t afi, safi_t safi,
		      enum bgp_path_selection_reason *reason)
{
	const struct prefix *new_p;
	struct attr *newattr, *existattr;
	enum bgp_peer_sort new_sort;
	enum bgp_peer_sort exist_sort;
	enum bgp_peer_sub_sort new_sub_sort;
	enum bgp_peer_sub_sort exist_sub_sort;
	uint32_t new_pref;
	uint32_t exist_pref;
	uint32_t new_med;
	uint32_t exist_med;
	uint32_t new_weight;
	uint32_t exist_weight;
	uint32_t newm, existm;
	struct in_addr new_id;
	struct in_addr exist_id;
	int new_cluster;
	int exist_cluster;
	int internal_as_route;
	int confed_as_route;
	int ret = 0;
	int igp_metric_ret = 0;
	int peer_sort_ret = -1;
	char new_buf[PATH_ADDPATH_STR_BUFFER];
	char exist_buf[PATH_ADDPATH_STR_BUFFER];
	uint32_t new_mm_seq;
	uint32_t exist_mm_seq;
	int nh_cmp, mac_cmp;
	const esi_t *exist_esi;
	const esi_t *new_esi;
	bool same_esi;
	bool old_proxy;
	bool new_proxy;
	bool new_redist;
	bool new_origin, exist_origin;
	bool new_llgr_stale, exist_llgr_stale;
	bool new_stale, exist_stale;
	const union sockunion *new_su, *exist_su;
	const char *what;
	struct bgp_path_info *bpi_ultimate;
	struct peer *peer_new, *peer_exist;

	bgp->bestpath_runs++;

	*paths_eq = 0;

	/* 0. Null check. */
	if (new == NULL) {
		*reason = bgp_path_selection_none;
		if (debug)
			zlog_debug("%s: new is NULL", pfx_buf);
		return 0;
	}

	if (debug) {
		bpi_ultimate = bgp_get_imported_bpi_ultimate(new);
		bgp_path_info_path_with_addpath_rx_str(bpi_ultimate, new_buf,
						       sizeof(new_buf));
	}

	if (exist == NULL) {
		*reason = bgp_path_selection_first;
		if (debug)
			zlog_debug("%s(%s): %s is the initial bestpath",
				   pfx_buf, bgp->name_pretty, new_buf);
		return 1;
	}

	if (debug) {
		char buf1[256], buf2[256];

		bpi_ultimate = bgp_get_imported_bpi_ultimate(exist);
		bgp_path_info_path_with_addpath_rx_str(bpi_ultimate, exist_buf,
						       sizeof(exist_buf));
		zlog_debug("%s(%s): Comparing %s flags %s with %s flags %s",
			   pfx_buf, bgp->name_pretty, new_buf,
			   bgp_route_dump_path_info_flags(new, buf1,
							  sizeof(buf1)),
			   exist_buf,
			   bgp_route_dump_path_info_flags(exist, buf2,
							  sizeof(buf2)));
	}

	newattr = new->attr;
	existattr = exist->attr;

	/*
	 * The address has moved away from the leaf of a MAC/IP route. The answer
	 * was found among all paths of the destination: the numbers of two of them
	 * alone make a circle over the leaves of a segment. A path of the last choice
	 * is ahead of one that has left, so it comes in front of the steps for those.
	 */
	if (bgp_evpn_outdated(new) != bgp_evpn_outdated(exist)) {
		*reason = bgp_path_selection_evpn_mobility;
		if (debug)
			zlog_debug("%s: %s %s %s due to MAC Mobility", pfx_buf, new_buf,
				   bgp_evpn_outdated(new) ? "loses to" : "wins over", exist_buf);
		return bgp_evpn_outdated(exist);
	}

	/* UPA routes always lose to non-UPA routes.
	 * This must be checked before any other path selection criteria
	 * to ensure UPA (unreachable) routes are never preferred over
	 * any reachable route.
	 *
	 * Note: bgp_path_selection_local_route reason is used (following
	 * the pattern of step 3) to indicate this decision was made based
	 * on route UPA flag comparison, even though UPA is de-preferred
	 * rather than preferred.
	 */
	if (CHECK_FLAG(new->flags, BGP_PATH_UPA) && !CHECK_FLAG(exist->flags, BGP_PATH_UPA)) {
		*reason = bgp_path_selection_local_route;
		if (debug)
			zlog_debug("%s: %s loses to %s due to UPA (unreachable) flag", pfx_buf,
				   new_buf, exist_buf);
		return 0;
	}

	if (!CHECK_FLAG(new->flags, BGP_PATH_UPA) && CHECK_FLAG(exist->flags, BGP_PATH_UPA)) {
		*reason = bgp_path_selection_local_route;
		if (debug)
			zlog_debug("%s: %s wins over %s due to exist being UPA (unreachable)",
				   pfx_buf, new_buf, exist_buf);
		return 1;
	}

	/* A BGP speaker that has advertised the "Long-lived Graceful Restart
	 * Capability" to a neighbor MUST perform the following upon receiving
	 * a route from that neighbor with the "LLGR_STALE" community, or upon
	 * attaching the "LLGR_STALE" community itself per Section 4.2:
	 *
	 * Treat the route as the least-preferred in route selection (see
	 * below). See the Risks of Depreferencing Routes section (Section 5.2)
	 * for a discussion of potential risks inherent in doing this.
	 */
	new_llgr_stale = bgp_attr_get_community(newattr) &&
			 community_include(bgp_attr_get_community(newattr), COMMUNITY_LLGR_STALE);
	exist_llgr_stale = bgp_attr_get_community(existattr) &&
			   community_include(bgp_attr_get_community(existattr),
					     COMMUNITY_LLGR_STALE);
	if (new_llgr_stale != exist_llgr_stale) {
		*reason = bgp_path_selection_stale;
		if (debug)
			zlog_debug("%s: %s %s %s due to LLGR_STALE community", pfx_buf, new_buf,
				   new_llgr_stale ? "loses to" : "wins over", exist_buf);
		return !new_llgr_stale;
	}

	new_p = bgp_dest_get_prefix(new->net);

	/* For EVPN routes, we cannot just go by local vs remote, we have to
	 * look at the MAC mobility sequence number, if present.
	 */
	if ((safi == SAFI_EVPN)
	    && (new_p->u.prefix_evpn.route_type == BGP_EVPN_MAC_IP_ROUTE)) {
		bool new_bound = bgp_evpn_immutable_bound(new);

		/* an address goes to the MAC it is bound to, whatever comes below */
		if (new_bound != bgp_evpn_immutable_bound(exist)) {
			*reason = bgp_path_selection_evpn_immutable;
			if (debug)
				zlog_debug("%s: %s %s %s due to the immutable binding", pfx_buf,
					   new_buf, new_bound ? "wins over" : "loses to",
					   exist_buf);
			return new_bound;
		}

		/* This is an error condition described in RFC 7432 Section
		 * 15.2. The RFC
		 * states that in this scenario "the PE MUST alert the operator"
		 * but it
		 * does not state what other action to take. In order to provide
		 * some
		 * consistency in this scenario we are going to prefer the path
		 * with the
		 * sticky flag.
		 */
		bool new_sticky = CHECK_FLAG(bgp_attr_get_evpn_flags(newattr),
					     ATTR_EVPN_FLAG_STICKY);
		bool exist_sticky = CHECK_FLAG(bgp_attr_get_evpn_flags(existattr),
					       ATTR_EVPN_FLAG_STICKY);

		if (new_sticky != exist_sticky) {
			if (new_sticky && !exist_sticky) {
				*reason = bgp_path_selection_evpn_sticky_mac;
				if (debug)
					zlog_debug(
						"%s: %s wins over %s due to sticky MAC flag",
						pfx_buf, new_buf, exist_buf);
				return 1;
			}

			if (!new_sticky && exist_sticky) {
				*reason = bgp_path_selection_evpn_sticky_mac;
				if (debug)
					zlog_debug(
						"%s: %s loses to %s due to sticky MAC flag",
						pfx_buf, new_buf, exist_buf);
				return 0;
			}
		}

		new_esi = bgp_evpn_attr_get_esi(newattr);
		exist_esi = bgp_evpn_attr_get_esi(existattr);
		if (bgp_evpn_is_esi_valid(new_esi) &&
				!memcmp(new_esi, exist_esi, sizeof(esi_t))) {
			same_esi = true;
		} else {
			same_esi = false;
		}

		/* If both paths have the same non-zero ES and
		 * one path is local it wins.
		 * PS: Note the local path wins even if the remote
		 * has the higher MM seq. The local path's
		 * MM seq will be fixed up to match the highest
		 * rem seq, subsequently.
		 */
		if (same_esi &&
		    bgp_evpn_is_path_local(bgp, new) != bgp_evpn_is_path_local(bgp, exist)) {
			char esi_buf[ESI_STR_LEN];

			if (bgp_evpn_is_path_local(bgp, new)) {
				*reason = bgp_path_selection_evpn_local_path;
				if (debug)
					zlog_debug(
						"%s: %s wins over %s as ES %s is same and local",
						pfx_buf, new_buf, exist_buf,
						esi_to_str(new_esi, esi_buf,
						sizeof(esi_buf)));
				return 1;
			}
			if (bgp_evpn_is_path_local(bgp, exist)) {
				*reason = bgp_path_selection_evpn_local_path;
				if (debug)
					zlog_debug(
						"%s: %s loses to %s as ES %s is same and local",
						pfx_buf, new_buf, exist_buf,
						esi_to_str(new_esi, esi_buf,
						sizeof(esi_buf)));
				return 0;
			}
		}

		new_mm_seq = bgp_attr_get_mm_seqnum(newattr);
		exist_mm_seq = bgp_attr_get_mm_seqnum(existattr);

		if (new_mm_seq > exist_mm_seq) {
			*reason = bgp_path_selection_evpn_seq;
			if (debug)
				zlog_debug(
					"%s: %s wins over %s due to MM seq %u > %u",
					pfx_buf, new_buf, exist_buf, new_mm_seq,
					exist_mm_seq);
			return 1;
		}

		if (new_mm_seq < exist_mm_seq) {
			*reason = bgp_path_selection_evpn_seq;
			if (debug)
				zlog_debug(
					"%s: %s loses to %s due to MM seq %u < %u",
					pfx_buf, new_buf, exist_buf, new_mm_seq,
					exist_mm_seq);
			return 0;
		}

		/* if the sequence numbers and ESI are the same and one path
		 * is non-proxy it wins (over proxy)
		 */
		new_proxy = bgp_evpn_attr_is_proxy(newattr);
		old_proxy = bgp_evpn_attr_is_proxy(existattr);
		if (same_esi && old_proxy != new_proxy &&
		    bgp_evpn_es_answers_local(bgp, bgp_evpn_attr_get_esi(newattr))) {
			if (!new_proxy) {
				*reason = bgp_path_selection_evpn_non_proxy;
				if (debug)
					zlog_debug(
						"%s: %s wins over %s, same seq/es and non-proxy",
						pfx_buf, new_buf, exist_buf);
				return 1;
			}

			*reason = bgp_path_selection_evpn_non_proxy;
			if (debug)
				zlog_debug(
					"%s: %s loses to %s, same seq/es and non-proxy",
					pfx_buf, new_buf, exist_buf);
			return 0;
		}

		/*
		 * if sequence numbers are the same path with the lowest IP
		 * wins
		 */
		nh_cmp = bgp_path_info_nexthop_cmp(new, exist);
		if (nh_cmp < 0) {
			*reason = bgp_path_selection_evpn_lower_ip;
			if (debug)
				zlog_debug(
					"%s: %s wins over %s due to same MM seq %u and lower IP %pI4",
					pfx_buf, new_buf, exist_buf, new_mm_seq,
					&new->attr->nexthop);
			return 1;
		}
		if (nh_cmp > 0) {
			*reason = bgp_path_selection_evpn_lower_ip;
			if (debug)
				zlog_debug(
					"%s: %s loses to %s due to same MM seq %u and higher IP %pI4",
					pfx_buf, new_buf, exist_buf, new_mm_seq,
					&new->attr->nexthop);
			return 0;
		}
	}

	new_pref = exist_pref = bgp->default_local_pref;
	if (bgp_attr_exists(newattr, BGP_ATTR_LOCAL_PREF))
		new_pref = newattr->local_pref;
	if (bgp_attr_exists(existattr, BGP_ATTR_LOCAL_PREF))
		exist_pref = existattr->local_pref;

	/* 0. Admin distance check when one path is locally redistributed, and
	 *    the other path is eligible for installation.
	 */
	new_redist = (new->peer == bgp->peer_self) && (new->sub_type == BGP_ROUTE_REDISTRIBUTE) &&
		     bgp_zebra_announce_eligible(exist);

	if (new_redist ||
	    ((exist->peer == bgp->peer_self) && (exist->sub_type == BGP_ROUTE_REDISTRIBUTE) &&
	     bgp_zebra_announce_eligible(new))) {
		/*
		 * What is at home stays in front of what came through another domain, but
		 * not against a higher weight: then the distance decides.
		 */
		ret = new_pref == exist_pref ? bgp_dpath_length_cmp(new, exist) : 0;
		if (ret < 0 ? existattr->weight > newattr->weight
			    : newattr->weight > existattr->weight)
			ret = 0;
		if (ret) {
			*reason = bgp_path_selection_dpath;
			if (debug)
				zlog_debug("%s: %s %s %s due to D-PATH", pfx_buf, new_buf,
					   ret < 0 ? "wins over" : "loses to", exist_buf);
			return ret < 0;
		}
		ret = bgp_path_info_cmp_distance(bgp, new, exist, debug, pfx_buf, new_buf,
						 exist_buf, afi, safi, new_redist);
		if (ret >= 0) {
			*reason = bgp_path_selection_admin_distance;
			return ret;
		}
	}

	/* 1. Weight check. */
	new_weight = newattr->weight;
	exist_weight = existattr->weight;

	if (new_weight > exist_weight) {
		*reason = bgp_path_selection_weight;
		if (debug)
			zlog_debug("%s: %s wins over %s due to weight %d > %d",
				   pfx_buf, new_buf, exist_buf, new_weight,
				   exist_weight);
		return 1;
	}

	if (new_weight < exist_weight) {
		*reason = bgp_path_selection_weight;
		if (debug)
			zlog_debug("%s: %s loses to %s due to weight %d < %d",
				   pfx_buf, new_buf, exist_buf, new_weight,
				   exist_weight);
		return 0;
	}

	/* 2. Local preference check. */
	if (new_pref > exist_pref) {
		*reason = bgp_path_selection_local_pref;
		if (debug)
			zlog_debug(
				"%s: %s wins over %s due to localpref %d > %d",
				pfx_buf, new_buf, exist_buf, new_pref,
				exist_pref);
		return 1;
	}

	if (new_pref < exist_pref) {
		*reason = bgp_path_selection_local_pref;
		if (debug)
			zlog_debug(
				"%s: %s loses to %s due to localpref %d < %d",
				pfx_buf, new_buf, exist_buf, new_pref,
				exist_pref);
		return 0;
	}

	/* The domains that the route had passed when it came here, in a tenant's table alone */
	ret = bgp_dpath_path_cmp(safi, new, exist);
	if (ret) {
		*reason = bgp_path_selection_dpath;
		if (debug)
			zlog_debug("%s: %s %s %s due to D-PATH", pfx_buf, new_buf,
				   ret < 0 ? "wins over" : "loses to", exist_buf);
		return ret < 0;
	}

	/* If a BGP speaker supports ACCEPT_OWN and is configured for the
	 * extensions defined in this document, the following step is inserted
	 * after the LOCAL_PREF comparison step in the BGP decision process:
	 *	When comparing a pair of routes for a BGP destination, the
	 *	route with the ACCEPT_OWN community attached is preferred over
	 *	the route that does not have the community.
	 * This extra step MUST only be invoked during the best path selection
	 * process of VPN-IP routes.
	 */
	if (safi == SAFI_MPLS_VPN &&
	    (CHECK_FLAG(new->peer->af_flags[afi][safi], PEER_FLAG_ACCEPT_OWN) ||
	     CHECK_FLAG(exist->peer->af_flags[afi][safi],
			PEER_FLAG_ACCEPT_OWN))) {
		const bool new_accept_own = bgp_path_came_with_accept_own(new, newattr);
		const bool exist_accept_own = bgp_path_came_with_accept_own(exist, existattr);

		if (new_accept_own && !exist_accept_own) {
			*reason = bgp_path_selection_accept_own;
			if (debug)
				zlog_debug(
					"%s: %s wins over %s due to accept-own",
					pfx_buf, new_buf, exist_buf);
			return 1;
		}

		if (!new_accept_own && exist_accept_own) {
			*reason = bgp_path_selection_accept_own;
			if (debug)
				zlog_debug(
					"%s: %s loses to %s due to accept-own",
					pfx_buf, new_buf, exist_buf);
			return 0;
		}
	}

	/* 3. Local route check. We prefer:
	 *  - BGP_ROUTE_STATIC
	 *  - BGP_ROUTE_AGGREGATE
	 *  - BGP_ROUTE_REDISTRIBUTE
	 */
	new_origin = !(new->sub_type == BGP_ROUTE_NORMAL || new->sub_type == BGP_ROUTE_IMPORTED);
	exist_origin = !(exist->sub_type == BGP_ROUTE_NORMAL ||
			 exist->sub_type == BGP_ROUTE_IMPORTED);

	if (new_origin && !exist_origin) {
		*reason = bgp_path_selection_local_route;
		if (debug)
			zlog_debug("%s: %s wins over %s due to preferred BGP_ROUTE type", pfx_buf,
				   new_buf, exist_buf);
		return 1;
	}

	if (!new_origin && exist_origin) {
		*reason = bgp_path_selection_local_route;
		if (debug)
			zlog_debug("%s: %s loses to %s due to preferred BGP_ROUTE type", pfx_buf,
				   new_buf, exist_buf);
		return 0;
	}

	/* 4. Tie-breaker - AIGP (Metric TLV) attribute */
	if (bgp_attr_exists(newattr, BGP_ATTR_AIGP) && bgp_attr_exists(existattr, BGP_ATTR_AIGP) &&
	    CHECK_FLAG(bgp->flags, BGP_FLAG_COMPARE_AIGP)) {
		uint64_t new_aigp = bgp_aigp_metric_total(new, new->attr);
		uint64_t exist_aigp = bgp_aigp_metric_total(exist, exist->attr);

		if (new_aigp < exist_aigp) {
			*reason = bgp_path_selection_aigp;
			if (debug)
				zlog_debug(
					"%s: %s wins over %s due to AIGP %" PRIu64
					" < %" PRIu64,
					pfx_buf, new_buf, exist_buf, new_aigp,
					exist_aigp);
			return 1;
		}

		if (new_aigp > exist_aigp) {
			*reason = bgp_path_selection_aigp;
			if (debug)
				zlog_debug(
					"%s: %s loses to %s due to AIGP %" PRIu64
					" > %" PRIu64,
					pfx_buf, new_buf, exist_buf, new_aigp,
					exist_aigp);
			return 0;
		}
	}

	/* If we reach here with use-imported-attributes enabled, it only impacts bestpath selection
	 * for modifiable attributes, i.e. (AS path, Origin, MED, Originator-ID) that can be
	 * changed via route-maps. By default, for these attributes, always source path's (ultimate)
	 * attributes are used. When use-imported-attributes is enabled, imported path's (local)
	 * attributes are used.
	 *
	 * For non-modifiable attributes/parameters, use-imported-attributes is ignored. Such attributes
	 * parameters are Peer Type, IGP Metric, Cluster List, Neighbor Address.
	 */
	struct bgp_path_info *new_path_for_modifiable_attr, *exist_path_for_modifiable_attr;
	struct bgp_path_info *new_imported, *exist_imported;

	if (CHECK_FLAG(bgp->flags, BGP_FLAG_BESTPATH_USE_IMPORTED_ATTRS)) {
		/* Use imported (current VRF) attributes for modifiable attributes */
		new_path_for_modifiable_attr = new;
		exist_path_for_modifiable_attr = exist;
	} else {
		/* Use ultimate (source VRF) attributes for modifiable attributes (default) */
		new_path_for_modifiable_attr = bgp_get_imported_bpi_ultimate(new);
		exist_path_for_modifiable_attr = bgp_get_imported_bpi_ultimate(exist);
	}

	new_imported = new;
	exist_imported = exist;

	/* Continue to use ultimate path/attr for certain cases like IGP etc */
	new = bgp_get_imported_bpi_ultimate(new);
	exist = bgp_get_imported_bpi_ultimate(exist);

	/* 5. AS path length check. */
	if (!CHECK_FLAG(bgp->flags, BGP_FLAG_ASPATH_IGNORE)) {
		int exist_hops = aspath_count_hops(exist_path_for_modifiable_attr->attr->aspath);
		int exist_confeds =
			aspath_count_confeds(exist_path_for_modifiable_attr->attr->aspath);

		if (CHECK_FLAG(bgp->flags, BGP_FLAG_ASPATH_CONFED)) {
			int aspath_hops;

			aspath_hops = aspath_count_hops(new_path_for_modifiable_attr->attr->aspath);
			aspath_hops +=
				aspath_count_confeds(new_path_for_modifiable_attr->attr->aspath);

			if (aspath_hops < (exist_hops + exist_confeds)) {
				*reason = bgp_path_selection_confed_as_path;
				if (debug)
					zlog_debug(
						"%s: %s wins over %s due to aspath (with confeds) hopcount %d < %d",
						pfx_buf, new_buf, exist_buf,
						aspath_hops,
						(exist_hops + exist_confeds));
				return 1;
			}

			if (aspath_hops > (exist_hops + exist_confeds)) {
				*reason = bgp_path_selection_confed_as_path;
				if (debug)
					zlog_debug(
						"%s: %s loses to %s due to aspath (with confeds) hopcount %d > %d",
						pfx_buf, new_buf, exist_buf,
						aspath_hops,
						(exist_hops + exist_confeds));
				return 0;
			}
		} else {
			int newhops = aspath_count_hops(new_path_for_modifiable_attr->attr->aspath);

			if (newhops < exist_hops) {
				*reason = bgp_path_selection_as_path;
				if (debug)
					zlog_debug(
						"%s: %s wins over %s due to aspath hopcount %d < %d",
						pfx_buf, new_buf, exist_buf,
						newhops, exist_hops);
				return 1;
			}

			if (newhops > exist_hops) {
				*reason = bgp_path_selection_as_path;
				if (debug)
					zlog_debug(
						"%s: %s loses to %s due to aspath hopcount %d > %d",
						pfx_buf, new_buf, exist_buf,
						newhops, exist_hops);
				return 0;
			}
		}
	}

	/* 6. Origin check. */
	if (new_path_for_modifiable_attr->attr->origin <
	    exist_path_for_modifiable_attr->attr->origin) {
		*reason = bgp_path_selection_origin;
		if (debug)
			zlog_debug("%s: %s wins over %s due to ORIGIN %s < %s", pfx_buf, new_buf,
				   exist_buf,
				   bgp_origin_long_str[new_path_for_modifiable_attr->attr->origin],
				   bgp_origin_long_str[exist_path_for_modifiable_attr->attr->origin]);
		return 1;
	}

	if (new_path_for_modifiable_attr->attr->origin >
	    exist_path_for_modifiable_attr->attr->origin) {
		*reason = bgp_path_selection_origin;
		if (debug)
			zlog_debug("%s: %s loses to %s due to ORIGIN %s > %s", pfx_buf, new_buf,
				   exist_buf,
				   bgp_origin_long_str[new_path_for_modifiable_attr->attr->origin],
				   bgp_origin_long_str[exist_path_for_modifiable_attr->attr->origin]);
		return 0;
	}

	/* 7. MED check. */
	internal_as_route = (aspath_count_hops(new_path_for_modifiable_attr->attr->aspath) == 0 &&
			     aspath_count_hops(exist_path_for_modifiable_attr->attr->aspath) == 0);
	confed_as_route = (aspath_count_confeds(new_path_for_modifiable_attr->attr->aspath) > 0 &&
			   aspath_count_confeds(exist_path_for_modifiable_attr->attr->aspath) > 0 &&
			   aspath_count_hops(new_path_for_modifiable_attr->attr->aspath) == 0 &&
			   aspath_count_hops(exist_path_for_modifiable_attr->attr->aspath) == 0);

	if (CHECK_FLAG(bgp->flags, BGP_FLAG_ALWAYS_COMPARE_MED) ||
	    (CHECK_FLAG(bgp->flags, BGP_FLAG_MED_CONFED) && confed_as_route) ||
	    aspath_cmp_left(new_path_for_modifiable_attr->attr->aspath,
			    exist_path_for_modifiable_attr->attr->aspath) ||
	    aspath_cmp_left_confed(new_path_for_modifiable_attr->attr->aspath,
				   exist_path_for_modifiable_attr->attr->aspath) ||
	    internal_as_route) {
		new_med = bgp_med_value(new_path_for_modifiable_attr->attr, bgp);
		exist_med = bgp_med_value(exist_path_for_modifiable_attr->attr, bgp);

		if (new_med < exist_med) {
			*reason = bgp_path_selection_med;
			if (debug)
				zlog_debug(
					"%s: %s wins over %s due to MED %d < %d",
					pfx_buf, new_buf, exist_buf, new_med,
					exist_med);
			return 1;
		}

		if (new_med > exist_med) {
			*reason = bgp_path_selection_med;
			if (debug)
				zlog_debug(
					"%s: %s loses to %s due to MED %d > %d",
					pfx_buf, new_buf, exist_buf, new_med,
					exist_med);
			return 0;
		}
	}

	if (exist->sub_type == BGP_ROUTE_IMPORTED) {
		bpi_ultimate = bgp_get_imported_bpi_ultimate(exist);
		peer_exist = bpi_ultimate->peer;
	} else
		peer_exist = exist->peer;

	if (new->sub_type == BGP_ROUTE_IMPORTED) {
		bpi_ultimate = bgp_get_imported_bpi_ultimate(new);
		peer_new = bpi_ultimate->peer;
	} else
		peer_new = new->peer;

	/* 8. Peer type check. */
	new_sort = peer_new->sort;
	exist_sort = peer_exist->sort;
	new_sub_sort = peer_new->sub_sort;
	exist_sub_sort = peer_exist->sub_sort;

	if (new_sort == BGP_PEER_EBGP &&
	    (exist_sort == BGP_PEER_IBGP || exist_sort == BGP_PEER_CONFED ||
	     (exist_sub_sort == BGP_PEER_EBGP_OAD && new_sub_sort != BGP_PEER_EBGP_OAD))) {
		*reason = bgp_path_selection_peer;
		if (debug)
			zlog_debug("%s: %s wins over %s due to eBGP peer > %s peer",
				   pfx_buf, new_buf, exist_buf,
				   (exist_sub_sort == BGP_PEER_EBGP_OAD)
					   ? "eBGP-OAD"
					   : "iBGP");
		if (!CHECK_FLAG(bgp->flags, BGP_FLAG_PEERTYPE_MULTIPATH_RELAX))
			return 1;
		peer_sort_ret = 1;
	}

	if (exist_sort == BGP_PEER_EBGP &&
	    (new_sort == BGP_PEER_IBGP || new_sort == BGP_PEER_CONFED ||
	     (new_sub_sort == BGP_PEER_EBGP_OAD && exist_sub_sort != BGP_PEER_EBGP_OAD))) {
		*reason = bgp_path_selection_peer;
		if (debug)
			zlog_debug("%s: %s loses to %s due to %s peer < eBGP peer", pfx_buf,
				   new_buf, exist_buf,
				   (new_sub_sort == BGP_PEER_EBGP_OAD) ? "eBGP-OAD" : "iBGP");
		if (!CHECK_FLAG(bgp->flags, BGP_FLAG_PEERTYPE_MULTIPATH_RELAX))
			return 0;
		peer_sort_ret = 0;
	}

	/* 9. IGP metric check, of the ways the paths compared here forward. */
	newm = bgp_path_igp_metric(new_imported);
	existm = bgp_path_igp_metric(exist_imported);

	if (newm < existm) {
		if (debug && peer_sort_ret < 0)
			zlog_debug(
				"%s: %s wins over %s due to IGP metric %u < %u",
				pfx_buf, new_buf, exist_buf, newm, existm);
		igp_metric_ret = 1;
	}

	if (newm > existm) {
		if (debug && peer_sort_ret < 0)
			zlog_debug(
				"%s: %s loses to %s due to IGP metric %u > %u",
				pfx_buf, new_buf, exist_buf, newm, existm);
		igp_metric_ret = 0;
	}

	/* 10. Same IGP metric. Compare the cluster list length as
	   representative of IGP hops metric. Rewrite the metric value
	   pair (newm, existm) with the cluster list length. Prefer the
	   path with smaller cluster list length.                       */
	if (newm == existm) {
		if (peer_sort_lookup(peer_new) == BGP_PEER_IBGP &&
		    peer_sort_lookup(peer_exist) == BGP_PEER_IBGP &&
		    (mpath_cfg == NULL || mpath_cfg->same_clusterlen)) {
			newm = BGP_CLUSTER_LIST_LENGTH(new->attr);
			existm = BGP_CLUSTER_LIST_LENGTH(exist->attr);

			if (newm < existm) {
				if (debug && peer_sort_ret < 0)
					zlog_debug(
						"%s: %s wins over %s due to CLUSTER_LIST length %u < %u",
						pfx_buf, new_buf, exist_buf,
						newm, existm);
				igp_metric_ret = 1;
			}

			if (newm > existm) {
				if (debug && peer_sort_ret < 0)
					zlog_debug(
						"%s: %s loses to %s due to CLUSTER_LIST length %u > %u",
						pfx_buf, new_buf, exist_buf,
						newm, existm);
				igp_metric_ret = 0;
			}
		}
	}

	/* 11. confed-external vs. confed-internal */
	if (CHECK_FLAG(bgp->config, BGP_CONFIG_CONFEDERATION)) {
		if (new_sort == BGP_PEER_CONFED
		    && exist_sort == BGP_PEER_IBGP) {
			*reason = bgp_path_selection_confed;
			if (debug)
				zlog_debug(
					"%s: %s wins over %s due to confed-external peer > confed-internal peer",
					pfx_buf, new_buf, exist_buf);
			if (!CHECK_FLAG(bgp->flags,
					BGP_FLAG_PEERTYPE_MULTIPATH_RELAX))
				return 1;
			peer_sort_ret = 1;
		}

		if (exist_sort == BGP_PEER_CONFED
		    && new_sort == BGP_PEER_IBGP) {
			*reason = bgp_path_selection_confed;
			if (debug)
				zlog_debug(
					"%s: %s loses to %s due to confed-internal peer < confed-external peer",
					pfx_buf, new_buf, exist_buf);
			if (!CHECK_FLAG(bgp->flags,
					BGP_FLAG_PEERTYPE_MULTIPATH_RELAX))
				return 0;
			peer_sort_ret = 0;
		}
	}

	/* 12. Maximum path check. */
	if (newm == existm) {
		/* If one path has a label but the other does not, do not treat
		 * them as equals for multipath. The label is the one of the path
		 * itself: an import does not forward as its source does.
		 */
		bool new_label_valid, exist_label_valid;

		new_label_valid = bgp_path_info_has_valid_label(new_imported);
		exist_label_valid = bgp_path_info_has_valid_label(exist_imported);

		if (new_label_valid != exist_label_valid) {
			if (debug)
				zlog_debug(
					"%s: %s and %s cannot be multipath, one has a label while the other does not",
					pfx_buf, new_buf, exist_buf);
		} else if (CHECK_FLAG(bgp->flags,
				      BGP_FLAG_ASPATH_MULTIPATH_RELAX)) {
			/*
			 * For the two paths, all comparison steps till IGP
			 * metric
			 * have succeeded - including AS_PATH hop count. Since
			 * 'bgp
			 * bestpath as-path multipath-relax' knob is on, we
			 * don't need
			 * an exact match of AS_PATH. Thus, mark the paths are
			 * equal.
			 * That will trigger both these paths to get into the
			 * multipath
			 * array.
			 */
			*paths_eq = 1;

			if (debug)
				zlog_debug(
					"%s: %s and %s are equal via multipath-relax",
					pfx_buf, new_buf, exist_buf);
		} else if (peer_new->sort == BGP_PEER_IBGP) {
			if (aspath_cmp(new->attr->aspath,
				       exist->attr->aspath)) {
				*paths_eq = 1;

				if (debug)
					zlog_debug(
						"%s: %s and %s are equal via matching aspaths",
						pfx_buf, new_buf, exist_buf);
			}
		} else if (peer_new->as == peer_exist->as) {
			*paths_eq = 1;

			if (debug)
				zlog_debug(
					"%s: %s and %s are equal via same remote-as",
					pfx_buf, new_buf, exist_buf);
		}
	} else {
		/*
		 * TODO: If unequal cost ibgp multipath is enabled we can
		 * mark the paths as equal here instead of returning
		 */

		/* Prior to the addition of BGP_FLAG_PEERTYPE_MULTIPATH_RELAX,
		 * if either step 7 or 10 (peer type checks) yielded a winner,
		 * that result was returned immediately. Returning from step 10
		 * ignored the return value computed in steps 8 and 9 (IGP
		 * metric checks). In order to preserve that behavior, if
		 * peer_sort_ret is set, return that rather than igp_metric_ret.
		 */
		ret = peer_sort_ret;
		if (peer_sort_ret < 0) {
			ret = igp_metric_ret;
			if (debug) {
				if (ret == 1)
					zlog_debug(
						"%s: %s wins over %s after IGP metric comparison",
						pfx_buf, new_buf, exist_buf);
				else
					zlog_debug(
						"%s: %s loses to %s after IGP metric comparison",
						pfx_buf, new_buf, exist_buf);
			}
			*reason = bgp_path_selection_igp_metric;
		}
		return ret;
	}

	/*
	 * At this point, the decision whether to set *paths_eq = 1 has been
	 * completed. If we deferred returning because of bestpath peer-type
	 * relax configuration, return now.
	 */
	if (peer_sort_ret >= 0)
		return peer_sort_ret;

	/* 13. If configured, a route exported with both an MPLS label and an
	 * SRv6 SID is imported as two paths with the same parent: prefer the
	 * MPLS path.
	 */
	if (CHECK_FLAG(bgp->flags, BGP_FLAG_BESTPATH_PREFER_MPLS_OVER_SRV6) && new == exist &&
	    new_imported != exist_imported) {
		bool new_srv6 = !!bgp_attr_get_srv6_l3service(new_imported->attr);
		bool exist_srv6 = !!bgp_attr_get_srv6_l3service(exist_imported->attr);

		if (!new_srv6 && exist_srv6) {
			*reason = bgp_path_selection_mpls_over_srv6;
			if (debug)
				zlog_debug("%s: %s wins over %s due to MPLS over SRv6", pfx_buf,
					   new_buf, exist_buf);
			return 1;
		}

		if (new_srv6 && !exist_srv6) {
			*reason = bgp_path_selection_mpls_over_srv6;
			if (debug)
				zlog_debug("%s: %s loses to %s due to MPLS over SRv6", pfx_buf,
					   new_buf, exist_buf);
			return 0;
		}
	}

	/*
	 * Two MACs that both have the address by an immutable binding: the step
	 * below asks for the older path, and the MAC would depend on the order
	 * of arrival. The mark is the copy's in the bridge domain, not its source's.
	 */
	mac_cmp = bgp_evpn_immutable_mac_cmp(new_imported, exist_imported);
	if (mac_cmp) {
		*reason = bgp_path_selection_evpn_lower_mac;
		if (debug)
			zlog_debug("%s: %s %s %s due to the MAC of the immutable binding", pfx_buf,
				   new_buf, mac_cmp < 0 ? "wins over" : "loses to", exist_buf);
		return mac_cmp < 0;
	}

	/* 14. If both paths are external, prefer the path that was received
	   first (the oldest one).  This step minimizes route-flap, since a
	   newer path won't displace an older one, even if it was the
	   preferred route based on the additional decision criteria below.
	   The older one is the one that this destination has selected: whether
	   the source of an import is selected where it is, says nothing here.  */
	if (!CHECK_FLAG(bgp->flags, BGP_FLAG_COMPARE_ROUTER_ID)
	    && new_sort == BGP_PEER_EBGP && exist_sort == BGP_PEER_EBGP) {
		if (bgp_path_is_selected(new_imported)) {
			*reason = bgp_path_selection_older;
			if (debug)
				zlog_debug(
					"%s: %s wins over %s due to oldest external",
					pfx_buf, new_buf, exist_buf);
			return 1;
		}

		if (bgp_path_is_selected(exist_imported)) {
			*reason = bgp_path_selection_older;
			if (debug)
				zlog_debug(
					"%s: %s loses to %s due to oldest external",
					pfx_buf, new_buf, exist_buf);
			return 0;
		}
	}

	/* 15. Router-ID comparison. */
	/* If one of the paths is "stale", the corresponding peer router-id will
	 * be 0 and would always win over the other path. If originator id is
	 * used for the comparison, it will decide which path is better.
	 */
	if (bgp_attr_exists(new_path_for_modifiable_attr->attr, BGP_ATTR_ORIGINATOR_ID))
		new_id.s_addr = new_path_for_modifiable_attr->attr->originator_id.s_addr;
	else
		new_id.s_addr = peer_new->remote_id.s_addr;
	if (bgp_attr_exists(exist_path_for_modifiable_attr->attr, BGP_ATTR_ORIGINATOR_ID))
		exist_id.s_addr = exist_path_for_modifiable_attr->attr->originator_id.s_addr;
	else
		exist_id.s_addr = peer_exist->remote_id.s_addr;

	if (ntohl(new_id.s_addr) < ntohl(exist_id.s_addr)) {
		*reason = bgp_path_selection_router_id;
		if (debug)
			zlog_debug(
				"%s: %s wins over %s due to Router-ID comparison",
				pfx_buf, new_buf, exist_buf);
		return 1;
	}

	if (ntohl(new_id.s_addr) > ntohl(exist_id.s_addr)) {
		*reason = bgp_path_selection_router_id;
		if (debug)
			zlog_debug(
				"%s: %s loses to %s due to Router-ID comparison",
				pfx_buf, new_buf, exist_buf);
		return 0;
	}

	/* 16. Cluster length comparison. */
	new_cluster = BGP_CLUSTER_LIST_LENGTH(new->attr);
	exist_cluster = BGP_CLUSTER_LIST_LENGTH(exist->attr);

	if (new_cluster < exist_cluster) {
		*reason = bgp_path_selection_cluster_length;
		if (debug)
			zlog_debug(
				"%s: %s wins over %s due to CLUSTER_LIST length %d < %d",
				pfx_buf, new_buf, exist_buf, new_cluster,
				exist_cluster);
		return 1;
	}

	if (new_cluster > exist_cluster) {
		*reason = bgp_path_selection_cluster_length;
		if (debug)
			zlog_debug(
				"%s: %s loses to %s due to CLUSTER_LIST length %d > %d",
				pfx_buf, new_buf, exist_buf, new_cluster,
				exist_cluster);
		return 0;
	}

	/* 17. Neighbor address comparison. */
	/* Do this only if neither path is "stale" as stale paths do not have
	 * valid peer information (as the connection may or may not be up).
	 */
	new_stale = CHECK_FLAG(new->flags, BGP_PATH_STALE);
	exist_stale = CHECK_FLAG(exist->flags, BGP_PATH_STALE);
	if (exist_stale && !new_stale) {
		*reason = bgp_path_selection_stale;
		if (debug)
			zlog_debug(
				"%s: %s wins over %s due to latter path being STALE",
				pfx_buf, new_buf, exist_buf);
		return 1;
	}

	if (new_stale && !exist_stale) {
		*reason = bgp_path_selection_stale;
		if (debug)
			zlog_debug(
				"%s: %s loses to %s due to former path being STALE",
				pfx_buf, new_buf, exist_buf);
		return 0;
	}

	/*
	 * The address of the session, of two stale paths the one the neighbor is
	 * configured with, which does not end with the session.
	 */
	new_su = new_stale ? &peer_new->connection->su : peer_new->connection->su_remote;
	exist_su = exist_stale ? &peer_exist->connection->su : peer_exist->connection->su_remote;

	/* locally configured routes to advertise do not have su_remote */
	if (!new_su && exist_su) {
		*reason = bgp_path_selection_local_configured;
		return 0;
	}

	if (new_su && !exist_su) {
		*reason = bgp_path_selection_local_configured;
		return 1;
	}

	ret = new_su ? sockunion_cmp(new_su, exist_su) : 0;

	/* IPv6 uses memcmp in sockunion_cmp — ret may be any +/- value, not only ±1 */
	if (ret > 0) {
		*reason = bgp_path_selection_neighbor_ip;
		if (debug)
			zlog_debug("%s: %s loses to %s due to Neighbor IP comparison",
				   pfx_buf, new_buf, exist_buf);
		return 0;
	}

	if (ret < 0) {
		*reason = bgp_path_selection_neighbor_ip;
		if (debug)
			zlog_debug("%s: %s wins over %s due to Neighbor IP comparison",
				   pfx_buf, new_buf, exist_buf);
		return 1;
	}

	/* 18. The source of the paths. */
	ret = bgp_path_info_source_cmp(new_imported, exist_imported, &what);
	if (ret) {
		*reason = bgp_path_selection_source;
		if (debug)
			zlog_debug("%s: %s %s %s due to the source of the paths: %s", pfx_buf,
				   new_buf, ret < 0 ? "wins over" : "loses to", exist_buf, what);
		return ret < 0;
	}

	/* the same path twice, as an old and a new one of it can be */
	*reason = bgp_path_selection_default;
	if (debug)
		zlog_debug("%s: %s wins over %s due to nothing left to compare",
			   pfx_buf, new_buf, exist_buf);

	return 1;
}


int bgp_evpn_path_info_cmp(struct bgp *bgp, struct bgp_path_info *new,
			   struct bgp_path_info *exist, int *paths_eq,
			   bool debug)
{
	enum bgp_path_selection_reason reason;
	char pfx_buf[PREFIX2STR_BUFFER] = {};

	if (debug)
		prefix2str(bgp_dest_get_prefix(new->net), pfx_buf,
			   sizeof(pfx_buf));

	return bgp_path_info_cmp(bgp, new, exist, paths_eq, NULL, debug,
				 pfx_buf, AFI_L2VPN, SAFI_EVPN, &reason);
}

/* The lists of a direction: the route has to pass each that is named. */
static enum filter_type bgp_lists_ask(const struct bgp_filter *filter, int direct,
				      const struct prefix *p, struct attr *attr)
{
	if (filter->dlist[direct].name &&
	    access_list_apply(bgp_dlist_list(&filter->dlist[direct]), p) == FILTER_DENY)
		return FILTER_DENY;
	if (filter->plist[direct].name && !bgp_plist_permits(&filter->plist[direct], p))
		return FILTER_DENY;
	if (filter->aslist[direct].name && as_list_apply(bgp_aslist_list(&filter->aslist[direct]),
							 attr->aspath) == AS_FILTER_DENY)
		return FILTER_DENY;
	return FILTER_PERMIT;
}

static enum filter_type bgp_input_filter(struct peer *peer, const struct prefix *p,
					 struct attr *attr, afi_t afi, safi_t safi)
{
	enum filter_type ret = bgp_lists_ask(&peer->filter[afi][safi], FILTER_IN, p, attr);

	if (frrtrace_enabled(frr_bgp, input_filter)) {
		char pfxprint[PREFIX2STR_BUFFER] = { 0 };

		prefix2str(p, pfxprint, sizeof(pfxprint));
		frrtrace(5, frr_bgp, input_filter, peer, pfxprint, afi, safi,
			 ret == FILTER_PERMIT ? "permit" : "deny");
	}

	return ret;
}

static enum filter_type bgp_output_filter(struct peer *peer, const struct prefix *p,
					  struct attr *attr, afi_t afi, safi_t safi)
{
	enum filter_type ret = bgp_lists_ask(&peer->filter[afi][safi], FILTER_OUT, p, attr);

	if (frrtrace_enabled(frr_bgp, output_filter)) {
		char pfxprint[PREFIX2STR_BUFFER] = { 0 };

		prefix2str(p, pfxprint, sizeof(pfxprint));
		frrtrace(5, frr_bgp, output_filter, peer, pfxprint, afi, safi,
			 ret == FILTER_PERMIT ? "permit" : "deny");
	}

	return ret;
}

/* If community attribute includes no_export then return 1. */
static bool bgp_community_filter(struct peer *peer, struct attr *attr)
{
	if (bgp_attr_get_community(attr)) {
		/* NO_ADVERTISE check. */
		if (community_include(bgp_attr_get_community(attr),
				      COMMUNITY_NO_ADVERTISE))
			return true;

		/* NO_EXPORT check. */
		if (peer->sort == BGP_PEER_EBGP && peer->sub_sort != BGP_PEER_EBGP_OAD &&
		    community_include(bgp_attr_get_community(attr), COMMUNITY_NO_EXPORT))
			return true;

		/* NO_EXPORT_SUBCONFED check. */
		if ((peer->sort == BGP_PEER_EBGP && peer->sub_sort != BGP_PEER_EBGP_OAD) ||
		    peer->sort == BGP_PEER_CONFED)
			if (community_include(bgp_attr_get_community(attr),
					      COMMUNITY_NO_EXPORT_SUBCONFED))
				return true;
	}
	return false;
}

/* Route reflection loop check.  */
static bool bgp_cluster_filter(struct peer *peer, struct attr *attr)
{
	struct in_addr cluster_id;
	struct cluster_list *cluster = bgp_attr_get_cluster(attr);

	if (cluster) {
		if (CHECK_FLAG(peer->bgp->config, BGP_CONFIG_CLUSTER_ID))
			cluster_id = peer->bgp->cluster_id;
		else
			cluster_id = peer->bgp->router_id;

		if (cluster_loop_check(cluster, cluster_id))
			return true;
	}
	return false;
}

static bool bgp_otc_filter(struct peer *peer, struct attr *attr)
{
	if (!CHECK_FLAG(peer->flags, PEER_FLAG_ROLE))
		return false;

	if (bgp_attr_exists(attr, BGP_ATTR_OTC)) {
		if (peer->local_role == ROLE_PROVIDER ||
		    peer->local_role == ROLE_RS_SERVER)
			return true;
		if ((peer->local_role == ROLE_PEER || peer->local_role == ROLE_RS_CLIENT) &&
		    bgp_attr_get_otc(attr) != peer->as)
			return true;
		return false;
	}
	if (peer->local_role == ROLE_CUSTOMER ||
	    peer->local_role == ROLE_PEER ||
	    peer->local_role == ROLE_RS_CLIENT) {
		bgp_attr_set_otc(attr, peer->as);
	}
	return false;
}

static bool bgp_otc_egress(struct peer *peer, struct attr *attr)
{
	if (!CHECK_FLAG(peer->flags, PEER_FLAG_ROLE))
		return false;

	if (bgp_attr_exists(attr, BGP_ATTR_OTC)) {
		if (peer->local_role == ROLE_CUSTOMER ||
		    peer->local_role == ROLE_RS_CLIENT ||
		    peer->local_role == ROLE_PEER)
			return true;
		return false;
	}
	if (peer->local_role == ROLE_PROVIDER ||
	    peer->local_role == ROLE_PEER ||
	    peer->local_role == ROLE_RS_SERVER) {
		bgp_attr_set_otc(attr, bgp_local_as_for_peer(peer));
	}
	return false;
}

static bool bgp_check_role_applicability(afi_t afi, safi_t safi)
{
	return ((afi == AFI_IP || afi == AFI_IP6) && safi == SAFI_UNICAST);
}

/*
 * Whether the import policies (shown: others) accept a route. They run over attr,
 * a copy that the caller made for it and ends. color: the color of SR-TE that a policy set, not written without
 * an accept, NULL for a caller that has no use for it.
 */
static bool bgp_input_accepted(struct peer *peer, struct attr *attr, afi_t afi, safi_t safi,
			       const struct policy_chain *shown, mpls_label_t *label,
			       uint8_t num_labels, struct bgp_dest *dest, uint32_t *color)
{
	const struct policy_chain *chain = shown ? shown : ROUTE_MAP_IN(&peer->filter[afi][safi]);
	struct bgp_labels bgp_labels = {};

	/* Apply default weight value. */
	if (peer->weight[afi][safi])
		attr->weight = peer->weight[afi][safi];

	if (!chain)
		return true;
	bgp_labels.num_labels = num_labels;
	if (label && num_labels && num_labels <= BGP_MAX_LABELS)
		memcpy(bgp_labels.label, label, num_labels * sizeof(mpls_label_t));
	return bgp_policy_ask_import(chain, afi, safi, peer, dest, &bgp_labels, attr, color);
}

/*
 * Whether the instance requires an inbound policy of peer in afi and safi
 * (ebgp-requires-policy, RFC 8212) and the peer has none: every route of
 * the family is refused by the import side.
 */
static bool bgp_input_policy_missing(struct peer *peer, afi_t afi, safi_t safi)
{
	return CHECK_FLAG(peer->bgp->flags, BGP_FLAG_EBGP_REQUIRES_POLICY) &&
	       !bgp_inbound_policy_exists(peer, &peer->filter[afi][safi]);
}

/*
 * Whether the inbound side of peer in afi and safi (the wire family)
 * rejects a route stored as it came (ain at dest): a required policy that
 * is missing, the input filter and the policies shown (NULL: the import
 * policies), given what bgp_update() gives them, the destination (in
 * the table of its RD for the families of RDs, which match rd reads) and
 * the labels (match vni). Filter and policies both run, so that attr
 * holds what the policies made of it. The count of rejected routes and
 * the show of them ask this, so that they reject what arrival does.
 */
static bool bgp_input_policy_denies(struct peer *peer, struct bgp_dest *dest,
				    struct bgp_adj_in *ain, struct attr *attr, afi_t afi,
				    safi_t safi, const struct policy_chain *shown)
{
	const struct prefix *p = bgp_dest_get_prefix(dest);
	struct bgp_labels *labels = ain->labels;
	bool filtered, accepted;

	if (bgp_input_policy_missing(peer, afi, safi))
		return true;
	filtered = bgp_input_filter(peer, p, attr, afi, safi) == FILTER_DENY;
	accepted = bgp_input_accepted(peer, attr, afi, safi, shown, labels ? labels->label : NULL,
				      labels ? labels->num_labels : 0, dest, NULL);
	return filtered || !accepted;
}

/*
 * Whether the policies of a show, NULL for none, accept a route. They run over
 * attr, a copy that the caller made for it and ends. Without them the show has
 * the route as it is.
 */
static bool bgp_shown_accepted(struct peer *peer, const struct prefix *p, struct attr *attr,
			       afi_t afi, safi_t safi, const struct policy_chain *shown)
{
	if (!shown)
		return true;

	/* Apply default weight value. */
	if (peer->weight[afi][safi])
		attr->weight = peer->weight[afi][safi];

	return bgp_policy_ask_shown(shown, afi, safi, peer, p, attr);
}

/* If this is an EBGP peer with remove-private-AS */
static void bgp_peer_remove_private_as(struct bgp *bgp, afi_t afi, safi_t safi,
				       struct peer *peer, struct attr *attr)
{
	as_t asn = peer->change_local_as ? peer->change_local_as : peer->local_as;

	if (peer->sort == BGP_PEER_EBGP
	    && (peer_af_flag_check(peer, afi, safi,
				   PEER_FLAG_REMOVE_PRIVATE_AS_ALL_REPLACE)
		|| peer_af_flag_check(peer, afi, safi,
				      PEER_FLAG_REMOVE_PRIVATE_AS_REPLACE)
		|| peer_af_flag_check(peer, afi, safi,
				      PEER_FLAG_REMOVE_PRIVATE_AS_ALL)
		|| peer_af_flag_check(peer, afi, safi,
				      PEER_FLAG_REMOVE_PRIVATE_AS))) {
		// Take action on the entire aspath
		if (peer_af_flag_check(peer, afi, safi,
				       PEER_FLAG_REMOVE_PRIVATE_AS_ALL_REPLACE)
		    || peer_af_flag_check(peer, afi, safi,
					  PEER_FLAG_REMOVE_PRIVATE_AS_ALL)) {
			if (peer_af_flag_check(
				    peer, afi, safi,
				    PEER_FLAG_REMOVE_PRIVATE_AS_ALL_REPLACE))
				attr->aspath = aspath_replace_private_asns(attr->aspath, asn,
									   peer->as);

			/*
			 * Even if the aspath consists of just private ASNs we
			 * need to walk the AS-Path to maintain all instances
			 * of the peer's ASN to break possible loops.
			 */
			else
				attr->aspath = aspath_remove_private_asns(
					attr->aspath, peer->as);
		}

		// 'all' was not specified so the entire aspath must be private
		// ASNs
		// for us to do anything
		else if (aspath_private_as_check(attr->aspath)) {
			if (peer_af_flag_check(peer, afi, safi,
					       PEER_FLAG_REMOVE_PRIVATE_AS_REPLACE))
				attr->aspath = aspath_replace_private_asns(attr->aspath, asn,
									   peer->as);
			else
				/*
				 * Walk the aspath to retain any instances of
				 * the peer_asn
				 */
				attr->aspath = aspath_remove_private_asns(
					attr->aspath, peer->as);
		}
	}
}

/* If this is an EBGP peer with as-override */
static void bgp_peer_as_override(struct bgp *bgp, afi_t afi, safi_t safi,
				 struct peer *peer, struct attr *attr)
{
	struct aspath *aspath;

	if (peer->sort == BGP_PEER_EBGP &&
	    peer_af_flag_check(peer, afi, safi, PEER_FLAG_AS_OVERRIDE)) {
		if (attr->aspath->refcnt)
			aspath = aspath_dup(attr->aspath);
		else
			aspath = attr->aspath;

		attr->aspath = aspath_intern(
			aspath_replace_specific_asn(aspath, peer->as, bgp->as));

		aspath_free(aspath);
	}
}

void bgp_attr_add_llgr_community(struct attr *attr)
{
	struct community *old;
	struct community *new;
	struct community *merge;
	struct community *llgr;

	old = bgp_attr_get_community(attr);
	llgr = community_str2com("llgr-stale");

	assert(llgr);

	if (old) {
		merge = community_merge(community_dup(old), llgr);

		if (old->refcnt == 0)
			community_free(&old);

		new = community_uniq_sort(merge);
		community_free(&merge);
	} else {
		new = community_dup(llgr);
	}

	community_free(&llgr);

	bgp_attr_set_community(attr, new);
}

void bgp_attr_add_gshut_community(struct attr *attr)
{
	struct community *old;
	struct community *new;
	struct community *merge;
	struct community *gshut;

	old = bgp_attr_get_community(attr);
	gshut = community_str2com("graceful-shutdown");

	assert(gshut);

	if (old) {
		merge = community_merge(community_dup(old), gshut);

		if (old->refcnt == 0)
			community_free(&old);

		new = community_uniq_sort(merge);
		community_free(&merge);
	} else {
		new = community_dup(gshut);
	}

	community_free(&gshut);
	bgp_attr_set_community(attr, new);

	/* When we add the graceful-shutdown community we must also
	 * lower the local-preference */
	bgp_attr_set(attr, BGP_ATTR_LOCAL_PREF);
	attr->local_pref = BGP_GSHUT_LOCAL_PREF;
}

/*
 * The next hop of the family of attr unset, for the per-peer formatting to
 * fill in the sender's address. A next hop a route-map set is gone with it,
 * so the flags that make the formatting keep a route-map's next hop go too.
 */
void subgroup_announce_reset_nhop(uint8_t family, struct attr *attr)
{
	if (family == AF_INET) {
		attr->nexthop.s_addr = INADDR_ANY;
		attr->mp_nexthop_global_in.s_addr = INADDR_ANY;
		UNSET_FLAG(attr->rmap_change_flags,
			   BATTR_RMAP_IPV4_NHOP_CHANGED | BATTR_RMAP_VPNV4_NHOP_CHANGED);
	}
	if (family == AF_INET6) {
		memset(&attr->mp_nexthop_global, 0, IPV6_MAX_BYTELEN);
		UNSET_FLAG(attr->rmap_change_flags, BATTR_RMAP_IPV6_GLOBAL_NHOP_CHANGED |
							    BATTR_RMAP_VPNV6_GLOBAL_NHOP_CHANGED);
	}
	if (family == AF_EVPN)
		memset(&attr->mp_nexthop_global_in, 0, BGP_ATTR_NHLEN_IPV4);
}

bool bgp_advmap_permits(const struct policy_chain *amap, afi_t afi, safi_t safi, struct peer *peer,
			struct bgp_dest *dest, struct bgp_path_info *pi)
{
	struct attr attr;
	bool permits;

	bgp_attr_working_copy(&attr, pi->attr);
	RESET_FLAG(attr.rmap_change_flags);
	permits = bgp_policy_ask_advertise(amap, afi, safi, peer, pi->peer, dest, pi, &attr);
	bgp_attr_working_copy_drop(&attr);
	return permits;
}

/*
 * Address family of the next hop announced to peer: the session's for the
 * link-state family and for IPv4 with extended next hop, else the prefix's.
 * The encoder chooses the same family for the MP_REACH_NLRI next hop.
 */
static int bgp_announce_nexthop_family(struct peer *peer, afi_t afi, safi_t safi,
				       const struct prefix *p)
{
	if (safi == SAFI_BGP_LS)
		return afi2family(bgp_ls_nexthop_afi(peer));
	if (peer_cap_enhe(peer, afi, safi))
		return AF_INET6;
	return p->family;
}

/*
 * A network's EVPN path has an EVPN extra too (bgp_path_info_extra_get()
 * makes one, zeroed, for every EVPN path): its publisher is of kind none.
 */
bool bgp_path_is_network(const struct bgp *bgp, const struct bgp_path_info *pi)
{
	return pi->peer == bgp->peer_self && pi->type == ZEBRA_ROUTE_BGP &&
	       pi->sub_type == BGP_ROUTE_STATIC &&
	       !(pi->extra && pi->extra->evpn &&
		 pi->extra->evpn->publisher.kind != BGP_EVPN_PUBLISHER_NONE);
}

/* What subgroup_announce_ask() found out beside its answer. The question itself has no effect. */
struct announce_findings {
	/* the word of it says why, where the label is what keeps the route here */
	enum bgp_label_pair pair;
	/*
	 * It is another answer when this address becomes one of this router, or is one
	 * no more. AF_UNSPEC: there is none.
	 */
	struct prefix hangs_on;
	/* an external neighbor gets nothing without a policy, and has none (RFC 8212) */
	bool policy_missing;
};

/*
 * The end of the announcement of a labeled unicast or VPN route: the next hop is
 * the one that goes out, so it says which label is due. Without that label the
 * route is not sent.
 */
static bool subgroup_announce_label_check(struct bgp_dest *dest, struct bgp_path_info *pi,
					  struct update_subgroup *subgrp, const struct prefix *p,
					  struct attr *attr, struct announce_findings *findings)
{
	struct peer *peer = SUBGRP_PEER(subgrp);
	const afi_t afi = SUBGRP_AFI(subgrp);
	const safi_t safi = SUBGRP_SAFI(subgrp);
	mpls_label_t labels[BGP_MAX_LABELS] = {};
	uint8_t num_labels = 0;

	if (bgp_label_is_foreign(pi, safi)) {
		/*
		 * The label is one for the whole group and so is the next hop
		 * that a VPN route has kept up to here: where the link of a
		 * neighbor decided about it, all of them have that link
		 * (updgrp_link_decides()). It is not decided once more for each
		 * neighbor.
		 */
		if (safi == SAFI_MPLS_VPN)
			SET_FLAG(attr->rmap_change_flags, BATTR_RMAP_NEXTHOP_UNCHANGED);
		/*
		 * A neighbor may send to either address. The link-local one of
		 * this router does not go beside the next hop of another one,
		 * whose label the route has.
		 */
		if ((attr->mp_nexthop_len == BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL ||
		     attr->mp_nexthop_len == BGP_ATTR_NHLEN_VPNV6_GLOBAL_AND_LL) &&
		    IN6_IS_ADDR_UNSPECIFIED(&attr->mp_nexthop_local) &&
		    !bgp_next_hop_is_this_router(attr, peer, afi, safi))
			attr->mp_nexthop_len = BGP_ATTR_NHLEN_IPV6_GLOBAL;
	}

	if (!bgp_label_hangs_on_next_hop(dest, pi, safi) ||
	    !bgp_next_hop_named(attr, peer, afi, safi, &findings->hangs_on))
		findings->hangs_on.family = AF_UNSPEC;

	findings->pair = bgp_adv_label(dest, pi, peer, afi, safi, attr, labels, &num_labels);
	if (!bgp_label_pair_word(findings->pair))
		return true;

	if (bgp_debug_update(NULL, p, subgrp->update_group, 0))
		zlog_debug("u%" PRIu64 ":s%" PRIu64 " %pFX is filtered - %s",
			   subgrp->update_group->id, subgrp->id, p,
			   bgp_label_pair_word(findings->pair));
	if (frrtrace_enabled(frr_bgp, upd_prefix_filtered_no_label)) {
		char pfxprint[PREFIX2STR_BUFFER] = { 0 };

		prefix2str(p, pfxprint, sizeof(pfxprint));
		frrtrace(3, frr_bgp, upd_prefix_filtered_no_label, subgrp->update_group->id,
			 subgrp->id, pfxprint);
	}
	return false;
}

/*
 * A route that is not sent, to a tracepoint. The text of its prefix is made here
 * and for no other route: a walk asks subgroup_announce_check() for each one.
 */
static void trace_route_filtered(const struct peer *peer, const struct prefix *p, int reason)
{
	if (frrtrace_enabled(frr_bgp, upd_prefix_filtered_due_to)) {
		char pfxprint[PREFIX2STR_BUFFER] = { 0 };

		prefix2str(p, pfxprint, sizeof(pfxprint));
		frrtrace(3, frr_bgp, upd_prefix_filtered_due_to, reason, peer->host, pfxprint);
	}
}

static void trace_route_loops(const struct peer *peer, const struct prefix *p, as_t as, int confed)
{
	if (frrtrace_enabled(frr_bgp, upd_as_path_loop_filter)) {
		char pfxprint[PREFIX2STR_BUFFER] = { 0 };

		prefix2str(p, pfxprint, sizeof(pfxprint));
		frrtrace(4, frr_bgp, upd_as_path_loop_filter, peer->host, pfxprint, as, confed);
	}
}

static void trace_route_refused(const struct peer *peer, const struct prefix *p, const char *policy)
{
	if (frrtrace_enabled(frr_bgp, upd_outbound_route_map_filter)) {
		char pfxprint[PREFIX2STR_BUFFER] = { 0 };

		prefix2str(p, pfxprint, sizeof(pfxprint));
		frrtrace(3, frr_bgp, upd_outbound_route_map_filter, peer->host, pfxprint, policy);
	}
}

/* Whether pi goes to the neighbors of subgrp, and with which attributes. findings: zeros */
static bool subgroup_announce_ask(struct bgp_dest *dest, struct bgp_path_info *pi,
				  struct update_subgroup *subgrp, const struct prefix *p,
				  struct attr *attr, struct announce_findings *findings)
{
	struct bgp_filter *filter;
	struct peer *from;
	struct peer *peer;
	struct peer *onlypeer;
	struct bgp *bgp;
	struct attr *piattr;
	int transparent;
	int ibgp_to_ibgp;
	afi_t afi;
	safi_t safi, from_safi;
	int samepeer_safe = 0; /* for synthetic mplsvpns routes */
	int nh_family;
	bool nh_reset = false;
	uint64_t cum_bw;
	bool global_and_ll = false;
	const struct policy_chain *amap;
	bool in_amap = false;

	if (DISABLE_BGP_ANNOUNCE)
		return false;

	afi = SUBGRP_AFI(subgrp);
	safi = SUBGRP_SAFI(subgrp);
	peer = SUBGRP_PEER(subgrp);
	onlypeer = NULL;
	if (CHECK_FLAG(peer->flags, PEER_FLAG_LONESOUL))
		onlypeer = SUBGRP_PFIRST(subgrp)->peer;

	from = pi->peer;
	/* the family that from has in the RIB, safi is that of the receiver */
	from_safi = bgp_peer_rx_safi(from, afi, bgp_rib_safi(safi));
	filter = &peer->filter[afi][safi];
	bgp = SUBGRP_INST(subgrp);
	piattr = (bgp_path_info_mpath_count(pi->net) > 1 && bgp_path_is_selected(pi))
			 ? bgp_path_info_mpath_attr(pi->net)
			 : pi->attr;

	if (!bgp_adj_out_has_room(subgrp, dest,
				  bgp_addpath_id_for_peer(peer, afi, safi, &pi->tx_addpath))) {
		if (BGP_DEBUG(update, UPDATE_OUT) ||
		    BGP_DEBUG(update, UPDATE_PREFIX)) {
			zlog_debug("%s reached maximum prefix to be send (%u)",
				   peer->host, peer->pmax_out[afi][safi]);
		}
		return false;
	}

	/* Filter UPA routes based on peer capability.
	 * Filter both:
	 * 1. Locally originated UPA routes (BGP_PATH_UPA flag set)
	 * 2. Received routes with UPA extended community (BGP_PATH_UPA flag set)
	 * These should only be announced to peers with PEER_FLAG_UPA
	 * configured via 'neighbor X upa'
	 */
	if (!CHECK_FLAG(peer->af_flags[afi][safi], PEER_FLAG_UPA)) {
		if (CHECK_FLAG(pi->flags, BGP_PATH_UPA)) {
			if (BGP_DEBUG(upa, UPA))
				zlog_debug("%s: UPA route %pFX FILTERED - peer lacks 'neighbor upa' configuration",
					   peer->host, p);
			return false;
		}
	}

	if (((afi == AFI_IP) || (afi == AFI_IP6))
	    && ((safi == SAFI_MPLS_VPN) || (safi == SAFI_UNICAST))
	    && (pi->type == ZEBRA_ROUTE_BGP)
	    && (pi->sub_type == BGP_ROUTE_IMPORTED)) {

		/* Applies to routes leaked vpn->vrf and vrf->vpn */

		samepeer_safe = 1;
	}

	if (safi == SAFI_UNICAST &&
	    CHECK_FLAG(peer->af_flags[afi][safi], PEER_FLAG_CONFIG_ENCAPSULATION_SRV6) &&
	    (!bgp_attr_get_srv6_l3service(pi->attr) && !dest->srv6_unicast)) {
		return false;
	}

	/*
	 * With Add-Path every path of the destination is asked for: one the
	 * selection must not take (withdrawn, suppressed by dampening, without
	 * a valid next hop) goes to nobody. Nor does one to a leaf that the
	 * address has left.
	 */
	if (BGP_PATH_HOLDDOWN(pi) || bgp_evpn_outdated(pi))
		return false;

	/* If this is not the bestpath then check to see if there is an enabled
	 * addpath
	 * feature that requires us to advertise it */
	if (!bgp_path_is_selected(pi))
		if (!bgp_addpath_capable(pi, peer, afi, safi))
			return false;

	/* Aggregate-address suppress check. */
	if (bgp_path_suppressed(pi) && !UNSUPPRESS_MAP_NAME(filter))
		return false;

	/*
	 * If we are doing VRF 2 VRF leaking via the import
	 * statement, we want to prevent the route going
	 * off box as that the RT and RD created are locally
	 * significant and globally useless.
	 */
	if (safi == SAFI_MPLS_VPN && BGP_PATH_INFO_NUM_LABELS(pi) &&
	    pi->extra->labels->label[0] == BGP_PREVENT_VRF_2_VRF_LEAK)
		return false;

	/* Do not send back route to sender. */
	if (!peer->told_back[afi][safi] && from == SUBGRP_PFIRST(subgrp)->peer)
		return false;

	/* Do not send the default route in the BGP table if the neighbor is
	 * configured for default-originate */
	if (CHECK_FLAG(peer->af_flags[afi][safi],
		       PEER_FLAG_DEFAULT_ORIGINATE)) {
		if ((p->family == AF_INET || p->family == AF_INET6) && p->prefixlen == 0)
			return false;
	}

	/* Transparency check. */
	if (CHECK_FLAG(peer->af_flags[afi][safi], PEER_FLAG_RSERVER_CLIENT) &&
	    CHECK_FLAG(from->af_flags[afi][from_safi], PEER_FLAG_RSERVER_CLIENT))
		transparent = 1;
	else
		transparent = 0;

	/* If community is not disabled check the no-export and local. */
	if (!transparent && bgp_community_filter(peer, piattr)) {
		char pfxprint[PREFIX2STR_BUFFER] = { 0 };

		prefix2str(p, pfxprint, sizeof(pfxprint));

		if (bgp_debug_update(NULL, p, subgrp->update_group, 0))
			zlog_debug("%s: community filter check fail for %pFX",
				   __func__, p);

		frrtrace(1, frr_bgp, upd_comm_filter_check_failed, pfxprint);

		return false;
	}

	/* If the attribute has originator-id and it is same as remote
	   peer's id. */
	if (onlypeer && (bgp_attr_exists(piattr, BGP_ATTR_ORIGINATOR_ID)) &&
	    (IPV4_ADDR_SAME(&onlypeer->remote_id, &piattr->originator_id))) {
		if (bgp_debug_update(NULL, p, subgrp->update_group, 0))
			zlog_debug(
				"%pBP [Update:SEND] %pFX originator-id is same as remote router-id",
				onlypeer, p);

		trace_route_filtered(onlypeer, p, 1);

		return false;
	}

	/* ORF prefix-list filter check */
	if (CHECK_FLAG(peer->af_cap[afi][safi], PEER_CAP_ORF_PREFIX_RM_ADV) &&
	    CHECK_FLAG(peer->af_cap[afi][safi], PEER_CAP_ORF_PREFIX_SM_RCV))
		if (peer->orf_plist[afi][safi]) {
			if (prefix_list_apply(peer->orf_plist[afi][safi], p)
			    == PREFIX_DENY) {
				if (bgp_debug_update(NULL, p,
						     subgrp->update_group, 0))
					zlog_debug(
						"%pBP [Update:SEND] %pFX is filtered via ORF",
						peer, p);

				trace_route_filtered(peer, p, 2);

				return false;
			}
		}

	/* RFC 8212 to prevent route leaks.
	 * This specification intends to improve this situation by requiring the
	 * explicit configuration of both BGP Import and Export Policies for any
	 * External BGP (EBGP) session such as customers, peers, or
	 * confederation boundaries for all enabled address families. Through
	 * codification of the aforementioned requirement, operators will
	 * benefit from consistent behavior across different BGP
	 * implementations.
	 */
	if (CHECK_FLAG(bgp->flags, BGP_FLAG_EBGP_REQUIRES_POLICY))
		if (!bgp_outbound_policy_exists(peer, filter)) {
			findings->policy_missing = true;
			return false;
		}

	/* Output filter check. */
	if (bgp_output_filter(peer, p, piattr, afi, safi) == FILTER_DENY) {
		if (bgp_debug_update(NULL, p, subgrp->update_group, 0))
			zlog_debug("%pBP [Update:SEND] %pFX is filtered", peer,
				   p);

		trace_route_filtered(peer, p, 3);

		return false;
	}

	/* AS path loop check. */
	if (CHECK_FLAG(peer->flags, PEER_FLAG_AS_LOOP_DETECTION) &&
	    aspath_loop_check(piattr->aspath, peer->as)) {
		if (bgp_debug_update(NULL, p, subgrp->update_group, 0))
			zlog_debug("%pBP [Update:SEND] suppress %pFX to peer AS %u that is part of AS path.",
				   peer, p, peer->as);

		trace_route_loops(peer, p, peer->as, 0);

		return false;
	}

	/* If we're a CONFED we need to loop check the CONFED ID too */
	if (CHECK_FLAG(bgp->config, BGP_CONFIG_CONFEDERATION)) {
		if (aspath_loop_check_confed(piattr->aspath, bgp->confed_id)) {
			if (bgp_debug_update(NULL, p, subgrp->update_group, 0))
				zlog_debug(
					"%pBP [Update:SEND] suppress announcement to peer AS %u is AS path.",
					peer, bgp->confed_id);

			trace_route_loops(peer, p, bgp->confed_id, 1);

			return false;
		}
	}

	/* iBGP to iBGP check. */
	if (from->sort == BGP_PEER_IBGP && peer->sort == BGP_PEER_IBGP)
		ibgp_to_ibgp = 1;
	else
		ibgp_to_ibgp = 0;

	/* IBGP reflection check. */
	if (ibgp_to_ibgp && !samepeer_safe) {
		/* A route from a Client peer. */
		if (CHECK_FLAG(from->af_flags[afi][from_safi], PEER_FLAG_REFLECTOR_CLIENT)) {
			/* Reflect to all the Non-Client peers and also to the
			   Client peers other than the originator.  Originator
			   check
			   is already done.  So there is noting to do. */
			/* no bgp client-to-client reflection check. */
			if (CHECK_FLAG(bgp->flags,
				       BGP_FLAG_NO_CLIENT_TO_CLIENT))
				if (CHECK_FLAG(peer->af_flags[afi][safi],
					       PEER_FLAG_REFLECTOR_CLIENT))
					return false;
		} else {
			/* A route from a Non-client peer. Reflect to all other
			   clients. */
			if (!CHECK_FLAG(peer->af_flags[afi][safi],
					PEER_FLAG_REFLECTOR_CLIENT))
				return false;
		}
	}

	/* For modify attribute, copy it to temporary structure. */
	bgp_attr_working_copy(attr, piattr);

	/* don't confuse inbound and outbound setting */
	RESET_FLAG(attr->rmap_change_flags);

	/* If local-preference is not set. */
	if ((peer->sort == BGP_PEER_IBGP || peer->sort == BGP_PEER_CONFED ||
	     peer->sub_sort == BGP_PEER_EBGP_OAD) &&
	    (!bgp_attr_exists(attr, BGP_ATTR_LOCAL_PREF))) {
		bgp_attr_set(attr, BGP_ATTR_LOCAL_PREF);
		attr->local_pref = bgp->default_local_pref;
	}

	/* If originator-id is not set and the route is to be reflected,
	 * set the originator id (before route-map so it can be overridden).
	 */
	if (ibgp_to_ibgp && !bgp_attr_exists(attr, BGP_ATTR_ORIGINATOR_ID))
		bgp_attr_set_originator_id(attr, from->remote_id);

	/* Remove MED if its an EBGP peer - will get overwritten by route-maps
	 */
	if (peer->sort == BGP_PEER_EBGP && peer->sub_sort != BGP_PEER_EBGP_OAD &&
	    bgp_attr_exists(attr, BGP_ATTR_MULTI_EXIT_DISC)) {
		if (from != bgp->peer_self && !transparent &&
		    !CHECK_FLAG(peer->af_flags[afi][safi], PEER_FLAG_MED_UNCHANGED)) {
			attr->med = 0;
			bgp_attr_unset(attr, BGP_ATTR_MULTI_EXIT_DISC);
		}
	}

	/* Since the nexthop attribute can vary per peer, it is not explicitly
	 * set
	 * in announce check, only certain flags and length (or number of
	 * nexthops
	 * -- for IPv6/MP_REACH) are set here in order to guide the update
	 * formation
	 * code in setting the nexthop(s) on a per peer basis in
	 * reformat_peer().
	 * Typically, the source nexthop in the attribute is preserved but in
	 * the
	 * scenarios where we know it will always be overwritten, we reset the
	 * nexthop to "0" in an attempt to achieve better Update packing. An
	 * example of this is when a prefix from each of 2 IBGP peers needs to
	 * be
	 * announced to an EBGP peer (and they have the same attributes barring
	 * their nexthop).
	 */

	nh_family = bgp_announce_nexthop_family(peer, afi, safi, p);

#define NEXTHOP_IS_V6                                                                             \
	((safi != SAFI_ENCAP && safi != SAFI_MPLS_VPN && nh_family == AF_INET6) ||                \
	 ((safi == SAFI_ENCAP || safi == SAFI_MPLS_VPN) &&                                        \
	  attr->mp_nexthop_len >= IPV6_MAX_BYTELEN))

	/* IPv6/MP starts with 1 nexthop. The link-local address is passed only
	 * if
	 * the peer (group) is configured to receive link-local nexthop
	 * unchanged
	 * and it is available in the prefix OR we're not reflecting the route,
	 * link-local nexthop address is valid and
	 * the peer (group) to whom we're going to announce is on a shared
	 * network
	 * and this is either a self-originated route or the peer is EBGP.
	 * By checking if nexthop LL address is valid we are sure that
	 * we do not announce LL address as `::`.
	 */
	if (NEXTHOP_IS_V6) {
		if (safi == SAFI_BGP_LS) {
			/* A link-state next hop does not forward, a link-local
			 * address never goes with it.
			 */
		} else if (CHECK_FLAG(peer->af_flags[afi][safi],
				      PEER_FLAG_NEXTHOP_LOCAL_UNCHANGED)) {
			/* nexthop local unchanged: only include the link-local nexthop if it
			 * was already present.
			 */
			if (IN6_IS_ADDR_LINKLOCAL(&attr->mp_nexthop_local))
				global_and_ll = true;
		} else if (!ibgp_to_ibgp && !transparent &&
			   !CHECK_FLAG(from->af_flags[afi][from_safi], PEER_FLAG_REFLECTOR_CLIENT) &&
			   bgp_nexthop_has_link_local(&peer->nexthop) &&
			   (from == bgp->peer_self || peer->sort == BGP_PEER_EBGP)) {
			/* If an implementation intends to send a single link-local forwarding
			 * address in the Next Hop field of the MP_REACH_NLRI, it MUST set the
			 * length of the Next Hop field to 16 and include only the IPv6 link-local
			 * address in the Next Hop field.
			 */
			if (!PEER_HAS_LINK_LOCAL_CAPABILITY(peer))
				global_and_ll = true;
		}

		if (global_and_ll) {
			if (safi == SAFI_MPLS_VPN)
				attr->mp_nexthop_len =
					BGP_ATTR_NHLEN_VPNV6_GLOBAL_AND_LL;
			else
				attr->mp_nexthop_len =
					BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL;
		} else
			attr->mp_nexthop_len = BGP_ATTR_NHLEN_IPV6_GLOBAL;

		/* Clear off link-local nexthop in source, whenever it is not
		 * needed to
		 * ensure more prefixes share the same attribute for
		 * announcement.
		 */
		if (!(CHECK_FLAG(peer->af_flags[afi][safi], PEER_FLAG_NEXTHOP_LOCAL_UNCHANGED)) ||
		    !IPV6_ADDR_SAME(&peer->nexthop.v6_global, &from->nexthop.v6_global))
			/* Reset if "nexthop-local unchanged" is not set or originating and destination peer
			 * does not share the same subnet.
			 */
			memset(&attr->mp_nexthop_local, 0, IPV6_MAX_BYTELEN);
	}

	if (bgp_check_role_applicability(afi, safi) &&
	    bgp_otc_egress(peer, attr))
		return false;

	/*
	 * The advertise-map of a conditional advertisement, once its condition
	 * was evaluated for peer. While the condition is not met, the routes
	 * it permits stay out. While it is met, it takes the place of the
	 * outbound route-map (or the unsuppress-map) for those routes, with
	 * the limits that map has: a reflected route keeps its attributes
	 * unless the instance applies outbound set actions to it, and what
	 * follows the route-map below (MED, next hop) treats its sets as those
	 * of the outbound route-map.
	 */
	amap = filter->advmap.update_type != UPDATE_TYPE_NONE ? ADVERTISE_MAP(filter) : NULL;
	if (amap) {
		struct attr amap_attr;

		bgp_attr_working_copy(&amap_attr, attr);
		in_amap = bgp_policy_ask_advertise(amap, afi, safi,
						   update_subgroup_receiver(subgrp), from, dest,
						   pi, &amap_attr);
		if (in_amap && filter->advmap.update_type == UPDATE_TYPE_WITHDRAW) {
			bgp_attr_working_copy_drop(&amap_attr);
			return false;
		}
		if (in_amap &&
		    !(ibgp_to_ibgp && !CHECK_FLAG(bgp->flags, BGP_FLAG_RR_ALLOW_OUTBOUND_POLICY)))
			bgp_attr_working_copy_take(attr, &amap_attr);
		else
			bgp_attr_working_copy_drop(&amap_attr);
	}

	/* The export policies, for a suppressed route those of unsuppress-policy. */
	if (!in_amap && (ROUTE_MAP_OUT_NAME(filter) || bgp_path_suppressed(pi))) {
		const struct policy_chain *chain = bgp_path_suppressed(pi) ? UNSUPPRESS_MAP(filter)
									   : ROUTE_MAP_OUT(filter);
		bool reflected;

		/*
		 * The route reflector is not allowed to modify the attributes
		 * of the reflected IBGP routes unless explicitly allowed.
		 */
		reflected = from->sort == BGP_PEER_IBGP && peer->sort == BGP_PEER_IBGP &&
			    !CHECK_FLAG(bgp->flags, BGP_FLAG_RR_ALLOW_OUTBOUND_POLICY);
		if (!bgp_policy_ask_export(chain, afi, safi, update_subgroup_receiver(subgrp),
					   from, dest, pi, reflected, attr)) {
			if (bgp_debug_update(NULL, p, subgrp->update_group, 0))
				zlog_debug("%pBP [Update:SEND] %pFX is refused by the %s policy '%s'",
					   peer, p,
					   bgp_path_suppressed(pi) ? "unsuppress" : "export",
					   bgp_path_suppressed(pi) ? UNSUPPRESS_MAP_NAME(filter)
								   : ROUTE_MAP_OUT_NAME(filter));

			trace_route_refused(peer, p,
					    bgp_path_suppressed(pi) ? UNSUPPRESS_MAP_NAME(filter)
								    : ROUTE_MAP_OUT_NAME(filter));

			bgp_attr_working_copy_drop(attr);
			return false;
		}
	}

	if (safi == SAFI_MPLS_VPN) {
		if (CHECK_FLAG(peer->af_flags[afi][safi], PEER_FLAG_CONFIG_ENCAPSULATION_SRV6) &&
		    !CHECK_FLAG(peer->af_flags[afi][safi], PEER_FLAG_CONFIG_ENCAPSULATION_MPLS) &&
		    !bgp_attr_get_srv6_l3service(pi->attr) && !bgp_attr_get_srv6_vpn(pi->attr))
			/* MPLS update not advertised if SRv6 is autorised, but not MPLS */
			return false;

		if (CHECK_FLAG(peer->af_flags[afi][safi], PEER_FLAG_CONFIG_ENCAPSULATION_MPLS) &&
		    !CHECK_FLAG(peer->af_flags[afi][safi], PEER_FLAG_CONFIG_ENCAPSULATION_SRV6) &&
		    (bgp_attr_get_srv6_l3service(pi->attr) || bgp_attr_get_srv6_vpn(pi->attr)))
			/* SRv6 update not advertised if MPLS is autorised, but not SRv6 */
			return false;
	}

	/* If neighbor soo is configured, then check if the route has
	 * SoO extended community and validate against the configured
	 * one. If they match, do not announce, to prevent routing
	 * loops.
	 */
	if (bgp_attr_exists(attr, BGP_ATTR_EXT_COMMUNITIES) && peer->soo[afi][safi]) {
		struct ecommunity *ecomm_soo = peer->soo[afi][safi];
		struct ecommunity *ecomm = bgp_attr_get_ecommunity(attr);

		if ((ecommunity_lookup(ecomm, ECOMMUNITY_ENCODE_AS,
				       ECOMMUNITY_SITE_ORIGIN) ||
		     ecommunity_lookup(ecomm, ECOMMUNITY_ENCODE_AS4,
				       ECOMMUNITY_SITE_ORIGIN) ||
		     ecommunity_lookup(ecomm, ECOMMUNITY_ENCODE_IP,
				       ECOMMUNITY_SITE_ORIGIN)) &&
		    ecommunity_include(ecomm, ecomm_soo)) {
			if (bgp_debug_update(NULL, p, subgrp->update_group, 0))
				zlog_debug(
					"%pBP [Update:SEND] %pFX is filtered by SoO extcommunity '%s'",
					peer, p, ecommunity_str(ecomm_soo));
			return false;
		}
	}

	/* Codification of AS 0 Processing */
	if (aspath_check_as_zero(attr->aspath))
		return false;

	/* A BGP speaker that has advertised the "Long-lived Graceful Restart
	 * Capability" to a neighbor MUST perform the following upon receiving
	 * a route from that neighbor with the "LLGR_STALE" community, or upon
	 * attaching the "LLGR_STALE" community itself per Section 4.2:
	 *
	 * The route SHOULD NOT be advertised to any neighbor from which the
	 * Long-lived Graceful Restart Capability has not been received.
	 */
	if (bgp_attr_get_community(attr) &&
	    community_include(bgp_attr_get_community(attr), COMMUNITY_LLGR_STALE) &&
	    !CHECK_FLAG(peer->cap, PEER_CAP_LLGR_RCV))
		return false;

	/* Perform operations that involve memory allocation.
	 * Note: the reject_as_sets aggregate loop check below still performs
	 * an early return, but it operates on the aspath already modified by
	 * bgp_peer_remove_private_as() and bgp_peer_as_override().
	 */
	bgp_peer_remove_private_as(bgp, afi, safi, peer, attr);
	bgp_peer_as_override(bgp, afi, safi, peer, attr);

	/* draft-ietf-idr-deprecate-as-set-confed-set-16
	 * An aggregate prefix MUST NOT be announced to the contributing ASes.
	 * This check must occur after bgp_peer_remove_private_as() and
	 * bgp_peer_as_override() as those functions may remove peer->as from
	 * the path (e.g., with neighbor as-override or remove-private-AS).
	 */
	if (peer->bgp->reject_as_sets && aspath_check_as_sets(attr->aspath)) {
		if (pi->sub_type == BGP_ROUTE_AGGREGATE &&
		    aspath_loop_check(attr->aspath, peer->as)) {
			zlog_warn("%pBP [Update:SEND] %pFX is filtered by `bgp reject-as-sets`",
				  peer, p);
			return false;
		}
	}

	/* draft-ietf-idr-deprecate-as-set-confed-set-16
	 * When aggregating prefixes, network operators MUST use consistent brief
	 * aggregation as described in Section 5.2. In consistent brief aggregation,
	 * the AGGREGATOR and ATOMIC_AGGREGATE Path Attributes are included, but the
	 * AS_PATH does not have AS_SET or AS_CONFED_SET path segment types.
	 */
	if (peer->bgp->reject_as_sets && aspath_check_as_sets(attr->aspath)) {
		struct aspath *aspath_new;

		if (attr->aspath->refcnt)
			aspath_new = aspath_dup(attr->aspath);
		else
			aspath_new = attr->aspath;

		attr->aspath = aspath_delete_as_set_seq(aspath_new);

		/* rfc9774 says:
		 * The ATOMIC_AGGREGATE Path Attribute is subsequently attached
		 * to the BGP route, if AS_SETs are dropped.
		 */
		bgp_attr_set(attr, BGP_ATTR_ATOMIC_AGGREGATE);
	}

	if ((bgp_in_graceful_shutdown(bgp)) ||
	    (CHECK_FLAG(peer->flags, PEER_FLAG_GRACEFUL_SHUTDOWN))) {
		if (peer->sort == BGP_PEER_IBGP ||
		    peer->sort == BGP_PEER_CONFED ||
		    peer->sub_sort == BGP_PEER_EBGP_OAD) {
			bgp_attr_set(attr, BGP_ATTR_LOCAL_PREF);
			attr->local_pref = BGP_GSHUT_LOCAL_PREF;
		} else {
			bgp_attr_add_gshut_community(attr);
		}
	}

	/* After route-map has been applied, we check to see if the nexthop to
	 * be carried in the attribute (that is used for the announcement) can
	 * be cleared off or not. We do this in all cases where we would be
	 * setting the nexthop to "ourselves". For IPv6, we only need to
	 * consider
	 * the global nexthop here; the link-local nexthop would have been
	 * cleared
	 * already, and if not, it is required by the update formation code.
	 * Also see earlier comments in this function.
	 */
	/*
	 * If route-map has performed some operation on the nexthop or the peer
	 * configuration says to pass it unchanged, we cannot reset the nexthop
	 * here, so only attempt to do it if these aren't true. Note that the
	 * route-map handler itself might have cleared the nexthop, if for
	 * example,
	 * it is configured as 'peer-address'.
	 */
	if (!bgp_rmap_nhop_changed(attr->rmap_change_flags) && !transparent &&
	    !CHECK_FLAG(peer->af_flags[afi][safi], PEER_FLAG_NEXTHOP_UNCHANGED)) {
		/* We can reset the nexthop, if setting (or forcing) it to
		 * 'self' */
		if (CHECK_FLAG(peer->af_flags[afi][safi],
			       PEER_FLAG_NEXTHOP_SELF)
		    || CHECK_FLAG(peer->af_flags[afi][safi],
				  PEER_FLAG_FORCE_NEXTHOP_SELF)) {
			if (!ibgp_to_ibgp ||
			    CHECK_FLAG(peer->af_flags[afi][safi], PEER_FLAG_FORCE_NEXTHOP_SELF)) {
				subgroup_announce_reset_nhop(nh_family, attr);
				nh_reset = true;
			}
		} else if (peer->sort == BGP_PEER_EBGP) {
			/* Can also reset the nexthop if announcing to EBGP, but
			 * only if
			 * no peer in the subgroup is on a shared subnet.
			 * Note: 3rd party nexthop currently implemented for
			 * IPv4 only.
			 */
			if ((p->family == AF_INET) &&
				(!bgp_subgrp_multiaccess_check_v4(
					piattr->nexthop,
					subgrp, from))) {
				subgroup_announce_reset_nhop(nh_family, attr);
				nh_reset = true;
			}

			if ((p->family == AF_INET6) &&
				(!bgp_subgrp_multiaccess_check_v6(
					piattr->mp_nexthop_global,
					subgrp, from))) {
				subgroup_announce_reset_nhop(nh_family, attr);
				nh_reset = true;
			}



		} else if (CHECK_FLAG(pi->flags, BGP_PATH_ANNC_NH_SELF)) {
			/*
			 * This flag is used for leaked vpn-vrf routes
			 */
			if (bgp_debug_update(NULL, p, subgrp->update_group, 0))
				zlog_debug("%s: %pFX BGP_PATH_ANNC_NH_SELF, family=%s", __func__,
					   p, family2str(nh_family));

			frrtrace(1, frr_bgp, upd_announce_nh_self, family2str(nh_family));

			subgroup_announce_reset_nhop(nh_family, attr);
			nh_reset = true;
		}
	}

	/*
	 * A network's EVPN route belongs to no VNI and has no tunnel endpoint
	 * of its own: it goes out with this node's address on the session, of
	 * the session's family. This split exists for such routes only, every
	 * other EVPN route keeps the family of its own next hop, its tunnel
	 * endpoint. The update group keeps the family (updgrp_hash_key_make()).
	 */
	if (safi == SAFI_EVPN && bgp_path_is_network(bgp, pi) &&
	    !bgp_rmap_nhop_changed(attr->rmap_change_flags)) {
		if (bgp_evpn_self_nexthop_afi(peer) == AFI_IP6) {
			memset(&attr->mp_nexthop_global, 0, IPV6_MAX_BYTELEN);
			attr->mp_nexthop_len = BGP_ATTR_NHLEN_IPV6_GLOBAL;
		} else {
			attr->mp_nexthop_global_in.s_addr = INADDR_ANY;
			attr->mp_nexthop_len = BGP_ATTR_NHLEN_IPV4;
		}
	}

	/* If IPv6/MP and nexthop does not have any override and happens
	 * to
	 * be a link-local address, reset it so that we don't pass along
	 * the
	 * source's link-local IPv6 address to recipients who may not be
	 * on
	 * the same interface.
	 */
	if (nh_family == AF_INET6) {
		if (IN6_IS_ADDR_LINKLOCAL(&attr->mp_nexthop_global)) {
			subgroup_announce_reset_nhop(AF_INET6, attr);
				nh_reset = true;
			}
	}

	/* If this is an iBGP, send Origin Validation State (OVS)
	 * extended community (rfc8097).
	 * draft-uttaro-idr-bgp-oad states:
	 *   For example, the Origin Validation State Extended Community,
	 *   defined as non-transitive in [RFC8097], can be advertised to
	 *   peers in the same OAD.
	 */
	if ((peer->sort == BGP_PEER_IBGP ||
	     peer->sub_sort == BGP_PEER_EBGP_OAD) &&
	    peergroup_af_flag_check(peer, afi, safi,
				    PEER_FLAG_SEND_EXT_COMMUNITY_RPKI)) {
		enum rpki_states rpki_state = RPKI_NOT_BEING_USED;

		rpki_state = hook_call(bgp_rpki_prefix_status, peer, attr, p);

		if (rpki_state != RPKI_NOT_BEING_USED)
			bgp_attr_set_ecommunity(attr,
						ecommunity_add_origin_validation_state(
							rpki_state,
							bgp_attr_get_ecommunity(
								attr)));
	}

	/*
	 * When the next hop is set to ourselves, if all multipaths have
	 * link-bandwidth announce the cumulative bandwidth as that makes
	 * the most sense. However, don't modify if the link-bandwidth has
	 * been explicitly set by user policy.
	 */
	bool link_bw_was_set = CHECK_FLAG(piattr->rmap_change_flags, BATTR_RMAP_LINK_BW_SET);

	if (nh_reset && bgp_path_info_mpath_chkwtd(bgp, pi->net) == BGP_WECMP_BEHAVIOR_LINK_BW &&
	    (cum_bw = bgp_path_info_mpath_cumbw(pi->net)) != 0 && !link_bw_was_set &&
	    !CHECK_FLAG(attr->rmap_change_flags, BATTR_RMAP_LINK_BW_SET)) {
		as_t link_bw_as = bgp_local_as_for_peer(peer);

		if (CHECK_FLAG(peer->flags, PEER_FLAG_EXTENDED_LINK_BANDWIDTH)) {
			struct ecommunity *old_ecom, *new_ecom;

			old_ecom = bgp_attr_get_ipv6_ecommunity(attr);
			new_ecom = ecommunity_replace_linkbw(link_bw_as, old_ecom, cum_bw, false,
							     true, false);
			bgp_attr_set_ipv6_ecommunity(attr, new_ecom);
			if (old_ecom && new_ecom != old_ecom && !old_ecom->refcnt)
				ecommunity_free(&old_ecom);
		} else {
			struct ecommunity *old_ecom, *new_ecom;
			bool disable_ieee = CHECK_FLAG(peer->flags,
						       PEER_FLAG_DISABLE_LINK_BW_ENCODING_IEEE);

			old_ecom = bgp_attr_get_ecommunity(attr);
			new_ecom = ecommunity_replace_linkbw(link_bw_as, old_ecom, cum_bw,
							     disable_ieee, false, false);
			bgp_attr_set_ecommunity(attr, new_ecom);
			if (old_ecom && new_ecom != old_ecom && !old_ecom->refcnt)
				ecommunity_free(&old_ecom);
		}
	}

	/*
	 * If link-bandwidth was set by a route-map (either at origination or
	 * per-neighbor), we still need to adjust the AS number based on the
	 * destination peer type, even though the bandwidth value itself should
	 * not be changed.
	 *
	 * This ensures consistency: external eBGP peers see confederation AS,
	 * while iBGP and confederation peers see local AS.
	 */
	if (link_bw_was_set || CHECK_FLAG(attr->rmap_change_flags, BATTR_RMAP_LINK_BW_SET)) {
		as_t link_bw_as = bgp_local_as_for_peer(peer);
		uint64_t bw_val = 0;

		/* Replace AS number in existing link-bandwidth extended community */
		if (CHECK_FLAG(peer->flags, PEER_FLAG_EXTENDED_LINK_BANDWIDTH)) {
			struct ecommunity *old_ecom, *new_ecom;

			old_ecom = bgp_attr_get_ipv6_ecommunity(attr);
			if (old_ecom && ecommunity_linkbw_present(old_ecom, &bw_val)) {
				new_ecom = ecommunity_replace_linkbw(link_bw_as, old_ecom, bw_val,
								     false, true, true);
				bgp_attr_set_ipv6_ecommunity(attr, new_ecom);
				if (new_ecom != old_ecom && !old_ecom->refcnt)
					ecommunity_free(&old_ecom);
			}
		} else {
			struct ecommunity *old_ecom, *new_ecom;

			old_ecom = bgp_attr_get_ecommunity(attr);
			if (old_ecom && ecommunity_linkbw_present(old_ecom, &bw_val)) {
				new_ecom = ecommunity_replace_linkbw(
					link_bw_as, old_ecom, bw_val,
					CHECK_FLAG(peer->flags,
						   PEER_FLAG_DISABLE_LINK_BW_ENCODING_IEEE),
					false, true);
				bgp_attr_set_ecommunity(attr, new_ecom);
				if (new_ecom != old_ecom && !old_ecom->refcnt)
					ecommunity_free(&old_ecom);
			}
		}
	}

	/*
	 * Adjust AIGP for propagation when the nexthop is set to ourselves,
	 * e.g., using "set ip nexthop peer-address" or when advertising to
	 * EBGP. Note in route reflection the nexthop is usually unmodified
	 * and the AIGP should not be adjusted in that case.
	 */
	if (bgp_attr_exists(attr, BGP_ATTR_AIGP)) {
		if (AIGP_TRANSMIT_ALLOWED(peer)) {
			if (nh_reset ||
			    CHECK_FLAG(attr->rmap_change_flags, BATTR_RMAP_NEXTHOP_PEER_ADDRESS)) {
				uint64_t aigp = bgp_aigp_metric_total(pi, attr);

				bgp_attr_set_aigp_metric(attr, aigp);
			}
		} else {
			bgp_attr_unset_aigp_metric(attr);
		}
	}

	/* Strip UPA Extended Community for non-UPA peers.
	 * If the peer does not support UPA (lacks PEER_FLAG_UPA),
	 * remove UPA ExtCom from the attributes before sending. This handles
	 * cases where non-UPA routes carry UPA ExtComs (e.g., received from
	 * another router). Note: Full UPA routes (BGP_PATH_UPA flag set)
	 * are already filtered earlier.
	 *
	 * The filtered ExtCom is not interned, so this must stay below the
	 * route-map sections: they bgp_attr_flush() a shallow copy of attr,
	 * which would free it while attr still points to it.
	 */
	if (!CHECK_FLAG(peer->af_flags[afi][safi], PEER_FLAG_UPA)) {
		struct ecommunity *old_ecomm = bgp_attr_get_ecommunity(attr);

		if (old_ecomm && bgp_ecommunity_has_upa(old_ecomm)) {
			bgp_attr_set_ecommunity(attr, bgp_upa_extcom_filter(old_ecomm));
			if (!old_ecomm->refcnt)
				ecommunity_free(&old_ecomm);
		}
	}

	/* Extended communities can be transitive and non-transitive.
	 *
	 * RFC 4360 says:
	 * If a route has a non-transitivity extended community, then before
	 * advertising the route across the Autonomous System boundary the
	 * community SHOULD be removed from the route.
	 * So strip them whenever we are about to cross an AS boundary,
	 * regardless of where we learnt the route from. This includes routes
	 * we originate locally: an aggregate with "as-set" inherits the
	 * extended communities of its contributors, so exempting locally
	 * originated routes would let a received non-transitive community
	 * launder itself across the boundary.
	 *
	 * Except: OAD sessions, confederations.
	 */
	if (peer->sort == BGP_PEER_EBGP && peer->sub_sort != BGP_PEER_EBGP_OAD) {
		struct ecommunity *new_ecomm;
		struct ecommunity *old_ecomm;

		old_ecomm = bgp_attr_get_ecommunity(attr);
		if (old_ecomm) {
			new_ecomm = ecommunity_dup(old_ecomm);
			if (ecommunity_strip_non_transitive(new_ecomm)) {
				bgp_attr_set_ecommunity(attr, new_ecomm);
				if (!old_ecomm->refcnt)
					ecommunity_free(&old_ecomm);
				if (bgp_debug_update(NULL, p, subgrp->update_group, 0))
					zlog_debug("%pBP: %pFX stripped non-transitive extended communities",
						   peer, p);
			} else {
				ecommunity_free(&new_ecomm);
			}
		}

		/* Extended link-bandwidth communities are encoded as IPv6
		 * address-specific extended communities.
		 */
		old_ecomm = bgp_attr_get_ipv6_ecommunity(attr);
		if (old_ecomm) {
			new_ecomm = ecommunity_dup(old_ecomm);
			if (ecommunity_strip_non_transitive(new_ecomm)) {
				bgp_attr_set_ipv6_ecommunity(attr, new_ecomm);
				if (!old_ecomm->refcnt)
					ecommunity_free(&old_ecomm);
				if (bgp_debug_update(NULL, p, subgrp->update_group, 0))
					zlog_debug("%pBP: %pFX stripped non-transitive ipv6 extended communities",
						   peer, p);
			} else {
				ecommunity_free(&new_ecomm);
			}
		}
	}

	/*
	 * The match clause (e.g., "match tag" or "match local-preference") in
	 * the outbound route-map should operate on the original attribute.
	 * Clear parameters that are either entirely local or non-applicable
	 * for EBGP, only after the outbound route-map has been processed.
	 */
	attr->tag = 0;
	attr->weight = 0;
	attr->distance = 0;

	if (peer->sort == BGP_PEER_EBGP && peer->sub_sort != BGP_PEER_EBGP_OAD) {
		attr->local_pref = 0;
		bgp_attr_unset(attr, BGP_ATTR_LOCAL_PREF);
	}

	/* UPA Extended Community aggregation.
	 * When announcing a UPA route, aggregate all UPA ExtComs from all
	 * UPA paths for this prefix. Each Router-ID gets its own 8-byte ExtCom.
	 * Enforce 200-ExtCom hard cap (log ERROR and drop oldest).
	 * Log WARNING if count exceeds 100.
	 */
	if (CHECK_FLAG(pi->flags, BGP_PATH_UPA)) {
		struct bgp_path_info *pi_walker;
		struct ecommunity *aggregated_ecomm = NULL;
		struct ecommunity_val eval;
		uint8_t upa_flags;
		struct in_addr router_id;
		int upa_count = 0;

		/* Walk all paths for this prefix to collect UPA ExtComs */
		for (pi_walker = bgp_dest_get_bgp_path_info(dest); pi_walker;
		     pi_walker = pi_walker->next) {
			struct ecommunity *path_ecomm;
			struct ecommunity_val *upa_eval;

			/* Only collect from UPA paths */
			if (!CHECK_FLAG(pi_walker->flags, BGP_PATH_UPA))
				continue;

			/* Get extended communities from this path */
			path_ecomm = bgp_attr_get_ecommunity(pi_walker->attr);
			if (!path_ecomm)
				continue;

			/* Look for UPA ExtCom in this path's ecommunities */
			upa_eval = ecommunity_lookup(path_ecomm, ECOMMUNITY_ENCODE_OPAQUE,
						     ECOMMUNITY_OPAQUE_SUBTYPE_UPA);
			if (!upa_eval)
				continue;

			/* Parse UPA ExtCom to get Router-ID */
			if (!bgp_upa_extcom_parse(upa_eval, &upa_flags, &router_id))
				continue;

			/* Create aggregated ecommunity on first UPA */
			if (!aggregated_ecomm)
				aggregated_ecomm = ecommunity_new();

			/* Build UPA ExtCom for this Router-ID */
			bgp_upa_extcom_new(router_id, upa_flags, &eval);

			/* Add to aggregated list (deduplicate automatically) */
			if (ecommunity_add_val(aggregated_ecomm, &eval, true, false))
				upa_count++;

			/* Check limits */
			if (upa_count >= BGP_UPA_EXTCOM_MAX_LIMIT) {
				flog_err(EC_BGP_UPA,
					 "UPA ExtCom aggregation: %pFX reached limit of %d Router-IDs",
					 p, BGP_UPA_EXTCOM_MAX_LIMIT);
				break;
			}
		}

		/* Log warning if approaching limit */
		if (upa_count >= BGP_UPA_EXTCOM_WARN_THRESHOLD) {
			zlog_warn("UPA ExtCom aggregation: %pFX has %d Router-IDs (threshold=%d)",
				  p, upa_count, BGP_UPA_EXTCOM_WARN_THRESHOLD);
		}

		/* Replace attr's ecommunity with aggregated version */
		if (aggregated_ecomm) {
			/* what the attribute names, also an empty list without the flag */
			struct ecommunity *old_ecomm = bgp_attr_get_ecommunity(attr);

			bgp_attr_set_ecommunity(attr, aggregated_ecomm);

			/* Free old ecommunity if not referenced elsewhere */
			if (old_ecomm && !old_ecomm->refcnt)
				ecommunity_free(&old_ecomm);

			if (BGP_DEBUG(update, UPDATE_OUT))
				zlog_debug("%s: UPA %pFX aggregated %d Router-IDs", peer->host, p,
					   upa_count);
		}
	}

	/* Prepend the local-AS toward EBGP */
	bgp_peer_prepend_local_as(peer, afi, safi, attr);

	/* Handle originator-id and cluster-list for route reflection */
	if (ibgp_to_ibgp) {
		/* Prepend cluster-id to cluster list */
		bgp_attr_prepend_cluster_id(bgp, attr);
	} else {
		/* Clear originator-id and cluster-list for non-reflected routes */
		bgp_attr_clear_reflection(attr);
	}

	/* Remove communities not configured to be sent, so the outbound
	 * attribute in the adj-out cache correctly reflects what will be sent.
	 */
	bgp_attr_strip_unsent_communities(peer, afi, safi, attr);

	/* Handle "bgp max-med" */
	if (bgp->maxmed_active)
		bgp_attr_set_med(attr, bgp->maxmed_value);

	if (safi == SAFI_LABELED_UNICAST || safi == SAFI_MPLS_VPN)
		return subgroup_announce_label_check(dest, pi, subgrp, p, attr, findings);

	return true;
}

bool subgroup_announce_check(struct bgp_dest *dest, struct bgp_path_info *pi,
			     struct update_subgroup *subgrp, const struct prefix *p,
			     struct attr *attr)
{
	struct bgp *bgp = SUBGRP_INST(subgrp);
	struct announce_findings findings = {};
	const bool announced = subgroup_announce_ask(dest, pi, subgrp, p, attr, &findings);

	if (findings.policy_missing &&
	    (monotime_since(&bgp->ebgprequirespolicywarning, NULL) > FIFTEENMINUTE2USEC ||
	     bgp->ebgprequirespolicywarning.tv_sec == 0)) {
		zlog_warn("%pBP [Update:SEND] %pFX EBGP outbound policy not properly setup, please configure in order for your peering to work correctly",
			  SUBGRP_PEER(subgrp), p);
		monotime(&bgp->ebgprequirespolicywarning);
	}
	/* the entry of the path's own next hop leads to the path */
	if (findings.hangs_on.family != AF_UNSPEC &&
	    !(pi->nexthop && pi->nexthop->bgp == bgp &&
	      prefix_same(&pi->nexthop->prefix, &findings.hangs_on)))
		bgp_address_asked(bgp, &findings.hangs_on, SUBGRP_AFI(subgrp), SUBGRP_SAFI(subgrp));
	return announced;
}

void bgp_route_select_timer_expire(struct event *event)
{
	struct afi_safi_info *info;
	afi_t afi;
	safi_t safi;
	struct bgp *bgp;

	info = EVENT_ARG(event);
	afi = info->afi;
	safi = info->safi;
	bgp = info->bgp;

	bgp->gr_info[afi][safi].t_route_select = NULL;
	XFREE(MTYPE_TMP, info);

	/* Best path selection */
	if (BGP_DEBUG(graceful_restart, GRACEFUL_RESTART))
		zlog_debug("%s: Continuing deferred path selection for %s, #routes %d",
			   bgp->name_pretty, get_afi_safi_str(afi, safi, false),
			   bgp->gr_info[afi][safi].gr_deferred);

	frrtrace(4, frr_bgp, gr_continue_deferred_path_selection, bgp->name_pretty, afi, safi,
		 bgp->gr_info[afi][safi].gr_deferred);

	bgp_do_deferred_path_selection(bgp, afi, safi);
}

/*
 * Whether the selection of bgp sets pi aside: its peer left Established and
 * no graceful restart retains its paths. The clearing of the peer removes pi.
 */
bool bgp_path_peer_down(const struct bgp *bgp, const struct bgp_path_info *pi)
{
	return pi->peer && pi->peer != bgp->peer_self &&
	       !CHECK_FLAG(pi->peer->sflags, PEER_STATUS_NSF_WAIT) &&
	       !peer_established(pi->peer->connection);
}

/* The address of pi has moved to another leaf, or not any more: its place in the order changes. */
static void bgp_path_outdated_set(struct bgp_dest *dest, struct bgp_path_info *pi, bool outdated)
{
	if (outdated)
		bgp_path_select_flags_set(pi, BGP_PATH_EVPN_OUTDATED);
	else
		bgp_path_select_flags_unset(pi, BGP_PATH_EVPN_OUTDATED);
	bgp_path_info_unsorted(dest, pi);
}

/*
 * The administrative distance counts between a redistributed route and one of a
 * neighbor alone, so three paths can beat each other in a circle, and which of them
 * the sorted list has in front depends on which one came last. The best path is the
 * better one of two: the best redistributed route and the best of all others. That
 * is the first path of the list wherever one path beats all others.
 */
static struct bgp_path_info *bgp_best_of_two_kinds(struct bgp *bgp, struct bgp_dest *dest,
						   struct bgp_path_info *first,
						   struct bgp_maxpaths_cfg *mpath_cfg, afi_t afi,
						   safi_t safi)
{
	struct bgp_path_info *best[2] = {}, *winner;
	enum bgp_path_selection_reason reason = bgp_path_selection_none;
	unsigned int count[2] = {};
	char pfx_buf[] = "";
	int equal;

	for (struct bgp_path_info *pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (!BGP_PATH_HOLDDOWN(pi) && !bgp_path_peer_down(bgp, pi))
			count[pi->sub_type == BGP_ROUTE_REDISTRIBUTE]++;
	/* a circle has three paths, of both kinds */
	if (!count[0] || !count[1] || count[0] + count[1] < 3)
		return first;

	for (struct bgp_path_info *pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
		struct bgp_path_info **of = &best[pi->sub_type == BGP_ROUTE_REDISTRIBUTE];

		if (BGP_PATH_HOLDDOWN(pi) || bgp_path_peer_down(bgp, pi))
			continue;
		if (!*of || bgp_path_info_cmp(bgp, pi, *of, &equal, mpath_cfg, false, pfx_buf, afi,
					      safi, &reason))
			*of = pi;
	}
	winner = bgp_path_info_cmp(bgp, best[1], best[0], &equal, mpath_cfg, false, pfx_buf, afi,
				   safi, &reason)
			 ? best[1]
			 : best[0];
	if (winner == first)
		return first;

	winner->reason = reason;
	bgp_path_info_to_front(dest, winner);
	return winner;
}

void bgp_best_selection(struct bgp *bgp, struct bgp_dest *dest,
			struct bgp_maxpaths_cfg *mpath_cfg,
			struct bgp_path_info_pair *result, afi_t afi,
			safi_t safi)
{
	struct bgp_path_info *new_select, *look_thru;
	struct bgp_path_info *old_select, *worse, *first;
	struct bgp_path_info *pi;
	struct bgp_path_info *pi1;
	struct bgp_path_info *pi2;
	int paths_eq, do_mpath;
	bool debug, any_comparisons;
	struct bgp_debug_vrf dv = {
		.name = "Unknown",
		.id = VRF_UNKNOWN,
		.table_id = 0,
	};
	char pfx_buf[PREFIX2STR_BUFFER + VRF_NAMSIZ + 64] = {};
	char path_buf[PATH_ADDPATH_STR_BUFFER];
	enum bgp_path_selection_reason reason = bgp_path_selection_none;
	bool unsorted_items = true;
	uint32_t num_candidates = 0;

	do_mpath =
		(mpath_cfg->maxpaths_ebgp > 1 || mpath_cfg->maxpaths_ibgp > 1);

	bgp_evpn_outdated_mark(bgp, dest, safi, bgp_path_outdated_set);

	debug = bgp_debug_bestpath(dest);

	if (debug) {
		dv = bgp_dest_debug_vrf(dest);
		snprintfrr(pfx_buf, sizeof(pfx_buf), "(%s:%u:%u)%pBD", dv.name, dv.id,
			   dv.table_id, dest);
	}

	/* bgp deterministic-med */
	new_select = NULL;
	if (CHECK_FLAG(bgp->flags, BGP_FLAG_DETERMINISTIC_MED)) {
		/* Clear BGP_PATH_DMED_SELECTED for all paths */
		for (pi1 = bgp_dest_get_bgp_path_info(dest); pi1;
		     pi1 = pi1->next) {
			bgp_path_select_flags_unset(pi1, BGP_PATH_DMED_SELECTED);
			bgp_path_select_flags_unset(pi1, BGP_PATH_DMED_CHECK);
		}

		for (pi1 = bgp_dest_get_bgp_path_info(dest); pi1;
		     pi1 = pi1->next) {
			if (CHECK_FLAG(pi1->flags, BGP_PATH_DMED_CHECK))
				continue;
			if (BGP_PATH_HOLDDOWN(pi1))
				continue;
			if (bgp_path_peer_down(bgp, pi1))
				continue;

			new_select = pi1;
			for (pi2 = pi1->next; pi2; pi2 = pi2->next) {
				if (CHECK_FLAG(pi2->flags, BGP_PATH_DMED_CHECK))
					continue;
				if (BGP_PATH_HOLDDOWN(pi2))
					continue;
				if (bgp_path_peer_down(bgp, pi2))
					continue;

				if (!aspath_cmp_left(pi1->attr->aspath,
						     pi2->attr->aspath) &&
				    !aspath_cmp_left_confed(pi1->attr->aspath,
							    pi2->attr->aspath))
					continue;

				if (bgp_path_info_cmp(bgp, pi2, new_select,
						      &paths_eq, mpath_cfg,
						      debug, pfx_buf, afi, safi,
						      &dest->reason)) {
					bgp_path_select_flags_unset(new_select,
								    BGP_PATH_DMED_SELECTED);
					new_select = pi2;
				}

				bgp_path_select_flags_set(pi2, BGP_PATH_DMED_CHECK);
			}
			bgp_path_select_flags_set(new_select, BGP_PATH_DMED_CHECK);
			bgp_path_select_flags_set(new_select, BGP_PATH_DMED_SELECTED);

			if (debug) {
				bgp_path_info_path_with_addpath_rx_str(
					new_select, path_buf, sizeof(path_buf));
				zlog_debug(
					"(%s:%u:%u)%pBD: %s is the bestpath from AS %u",
					dv.name, dv.id, dv.table_id, dest, path_buf,
					aspath_get_first_as(
						new_select->attr->aspath));
			}
		}
	}

	/*
	 * Let's grab the unsorted items from the list
	 */
	struct bgp_path_info *unsorted_list = NULL;
	struct bgp_path_info *unsorted_list_spot = NULL;
	struct bgp_path_info *unsorted_holddown = NULL;

	old_select = bgp_dest_selected(dest);
	pi = bgp_dest_get_bgp_path_info(dest);
	while (pi && (CHECK_FLAG(pi->flags, BGP_PATH_UNSORTED) || bgp_path_peer_down(bgp, pi))) {
		struct bgp_path_info *next = pi->next;

		/*
		 * Pull off pi off the list
		 */
		if (pi->next)
			pi->next->prev = NULL;

		bgp_dest_set_bgp_path_info(dest, pi->next);
		pi->next = NULL;
		pi->prev = NULL;

		/*
		 * Place it on the unsorted list
		 */
		if (unsorted_list_spot) {
			unsorted_list_spot->next = pi;
			pi->prev = unsorted_list_spot;
			pi->next = NULL;
		} else {
			unsorted_list = pi;

			pi->next = NULL;
			pi->prev = NULL;
		}

		unsorted_list_spot = pi;
		pi = next;
	}

	if (!unsorted_list)
		unsorted_items = true;
	else
		unsorted_items = false;

	any_comparisons = false;
	worse = NULL;
	while (unsorted_list) {
		first = unsorted_list;
		unsorted_list = unsorted_list->next;

		if (unsorted_list)
			unsorted_list->prev = NULL;
		first->next = NULL;
		first->prev = NULL;

		/*
		 * It's not likely that the just received unsorted entry
		 * is in holddown and scheduled for removal but we should
		 * check
		 */
		if (BGP_PATH_HOLDDOWN(first)) {
			/*
			 * reap REMOVED routes, if needs be
			 * selected route must stay for a while longer though
			 */
			if (debug)
				zlog_debug("%s: (%s:%u:%u)%pBD pi %p from %s in holddown",
					   __func__, dv.name, dv.id, dv.table_id, dest,
					   first, first->peer->host);

			if (old_select != first &&
			    CHECK_FLAG(first->flags, BGP_PATH_REMOVED)) {
				dest = bgp_path_info_reap_unsorted(dest, first);
				assert(dest);
			} else {
				/*
				 * We are in hold down, so we cannot sort this
				 * item yet.  Let's wait, so hold the unsorted
				 * to the side
				 */
				if (unsorted_holddown) {
					first->next = unsorted_holddown;
					unsorted_holddown->prev = first;
					unsorted_holddown = first;
				} else
					unsorted_holddown = first;

				bgp_path_select_flags_unset(first, BGP_PATH_UNSORTED);
			}
			continue;
		}

		if (bgp_path_peer_down(bgp, first)) {
			if (debug)
				zlog_debug("%s: (%s:%u:%u)%pBD pi %p from %s is not in established state",
					   __func__, dv.name, dv.id, dv.table_id, dest, first,
					   first->peer->host);

			/*
			 * Peer is not in established state we cannot sort this
			 * item yet.  Let's wait, so hold this one to the side
			 */
			if (unsorted_holddown) {
				first->next = unsorted_holddown;
				unsorted_holddown->prev = first;
				unsorted_holddown = first;
			} else
				unsorted_holddown = first;

			bgp_path_select_flags_unset(first, BGP_PATH_UNSORTED);

			continue;
		}

		bgp_path_select_flags_unset(first, BGP_PATH_DMED_CHECK);

		worse = NULL;

		struct bgp_path_info *look_thru_next;

		for (look_thru = bgp_dest_get_bgp_path_info(dest); look_thru;
		     look_thru = look_thru_next) {
			/* look thru can be reaped save the next pointer */
			look_thru_next = look_thru->next;

			/*
			 * Now we have the first unsorted and the best selected
			 * Let's do best path comparison
			 */
			if (BGP_PATH_HOLDDOWN(look_thru)) {
				/* reap REMOVED routes, if needs be
				 * selected route must stay for a while longer though
				 */
				if (debug)
					zlog_debug("%s: (%s:%u:%u)%pBD pi from %s %p in holddown",
						   __func__, dv.name, dv.id, dv.table_id, dest,
						   look_thru->peer ? look_thru->peer->host
								   : "Unknown",
						   look_thru);

				if (CHECK_FLAG(look_thru->flags,
					       BGP_PATH_REMOVED) &&
				    (look_thru != old_select)) {
					dest = bgp_path_info_reap(dest,
								  look_thru);
					assert(dest);
				}

				continue;
			}

			if (bgp_path_peer_down(bgp, look_thru)) {
				if (debug)
					zlog_debug("%s: (%s:%u:%u)%pBD non self peer %s not estab state",
						   __func__, dv.name, dv.id, dv.table_id, dest,
						   look_thru->peer->host);

				continue;
			}

			if (!look_thru->peer)
				continue;

			bgp_path_select_flags_unset(look_thru, BGP_PATH_DMED_CHECK);
			reason = dest->reason;
			any_comparisons = true;
			if (bgp_path_info_cmp(bgp, first, look_thru, &paths_eq,
					      mpath_cfg, debug, pfx_buf, afi,
					      safi, &reason)) {
				first->reason = reason;
				worse = look_thru;
				/*
				 * We can stop looking
				 */
				break;
			}

			look_thru->reason = reason;
		}

		if (!any_comparisons)
			first->reason = bgp_path_selection_first;

		/*
		 * At this point worse if NON-NULL is where the first
		 * pointer should be before.  if worse is NULL then
		 * first is bestpath too.  Let's remove first from the
		 * list and place it in the right spot
		 */

		if (!worse) {
			struct bgp_path_info *end =
				bgp_dest_get_bgp_path_info(dest);

			if (end && any_comparisons) {
				for (; end && end->next != NULL; end = end->next)
					;

				if (end)
					end->next = first;
				else
					bgp_dest_set_bgp_path_info(dest, first);
				first->prev = end;
				first->next = NULL;
			} else {
				bgp_dest_set_bgp_path_info(dest, first);
				if (end)
					end->prev = first;
				first->next = end;
				first->prev = NULL;
			}

			dest->reason = first->reason;
		} else {
			if (worse->prev)
				worse->prev->next = first;
			first->next = worse;
			first->prev = worse->prev;
			worse->prev = first;

			if (dest->info == worse) {
				bgp_dest_set_bgp_path_info(dest, first);
				dest->reason = first->reason;
			}
		}
		bgp_path_select_flags_unset(first, BGP_PATH_UNSORTED);
	}

	if (!unsorted_items) {
		new_select = bgp_dest_get_bgp_path_info(dest);
		while (new_select && BGP_PATH_HOLDDOWN(new_select))
			new_select = new_select->next;

		/*
		 * It loses to each path that is not outdated, so there is none:
		 * the address is at a host of this node, and no path leads there.
		 */
		if (new_select && bgp_evpn_outdated(new_select))
			new_select = NULL;
		if (new_select)
			new_select = bgp_best_of_two_kinds(bgp, dest, new_select, mpath_cfg, afi,
							   safi);

		if (new_select) {
			if (new_select->reason == bgp_path_selection_none)
				new_select->reason = bgp_path_selection_first;
			else if (new_select == bgp_dest_get_bgp_path_info(dest) &&
				 new_select->next == NULL)
				new_select->reason = bgp_path_selection_first;
			dest->reason = new_select->reason;
		} else
			dest->reason = bgp_path_selection_none;
	} else
		new_select = old_select;


	/*
	 * Reinsert all the unsorted_holddown items for future processing
	 * at the end of the list.
	 */
	if (unsorted_holddown) {
		struct bgp_path_info *top = bgp_dest_get_bgp_path_info(dest);
		struct bgp_path_info *prev = NULL;

		while (top != NULL) {
			prev = top;
			top = top->next;
		}

		if (prev) {
			prev->next = unsorted_holddown;
			unsorted_holddown->prev = prev;
		} else
			bgp_dest_set_bgp_path_info(dest, unsorted_holddown);
	}

	/* Now that we know which path is the bestpath see if any of the other
	 * paths
	 * qualify as multipaths
	 */
	if (debug) {
		bgp_path_info_path_with_addpath_rx_str(new_select, path_buf,
						       sizeof(path_buf));
		zlog_debug(
			"(%s:%u:%u)%pBD: After path selection, newbest is %s oldbest was %s",
			dv.name, dv.id, dv.table_id, dest, path_buf,
			old_select ? old_select->peer->host : "NONE");
	}

	if (new_select) {
		if (debug)
			zlog_debug("(%s:%u:%u)%pBD: %s is the bestpath, add to the multipath list",
				   dv.name, dv.id, dv.table_id, dest, path_buf);
		bgp_path_select_flags_set(new_select, BGP_PATH_MULTIPATH_NEW);
		num_candidates++;
	}

	if (do_mpath && new_select) {
		bool first_reason = true;

		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
			if (debug)
				bgp_path_info_path_with_addpath_rx_str(
					pi, path_buf, sizeof(path_buf));

			if (pi == new_select)
				continue;

			if (BGP_PATH_HOLDDOWN(pi))
				continue;

			if (bgp_path_peer_down(bgp, pi))
				continue;

			reason = dest->reason;
			bgp_path_info_cmp(bgp, pi, new_select, &paths_eq, mpath_cfg, debug,
					  pfx_buf, afi, safi, &reason);

			if (paths_eq && !bgp_path_info_shares_load(pi, new_select)) {
				if (debug)
					zlog_debug("(%s:%u:%u)%pBD: %s is equivalent to the bestpath and leaked from another VRF, the bestpath is not: no multipath",
						   dv.name, dv.id, dv.table_id, dest, path_buf);
				paths_eq = 0;
			}

			if (!paths_eq && first_reason) {
				dest->reason = reason;
				first_reason = false;
			}

			if (paths_eq) {
				if (debug)
					zlog_debug(
						"(%s:%u:%u)%pBD: %s is equivalent to the bestpath, add to the multipath list",
						dv.name, dv.id, dv.table_id, dest,
						path_buf);
				bgp_path_select_flags_set(pi, BGP_PATH_MULTIPATH_NEW);
				num_candidates++;
			}
		}
	}

	bgp_path_info_mpath_update(bgp, dest, new_select, old_select, num_candidates, mpath_cfg);
	bgp_path_info_mpath_aggregate_update(new_select, old_select);

	bgp_addpath_update_ids(bgp, dest, afi, safi);

	result->old = old_select;
	result->new = new_select;

	return;
}

/*
 * A new route/change in bestpath of an existing route. Evaluate the path
 * for advertisement to the subgroup. Returns true if the path is advertised.
 */
bool subgroup_process_announce_selected(struct update_subgroup *subgrp,
					struct bgp_path_info *selected, struct bgp_dest *dest,
					afi_t afi, safi_t safi, uint32_t addpath_tx_id)
{
	const struct prefix *p;
	struct peer *onlypeer;
	struct attr attr = { 0 }, *pattr = &attr;
	struct bgp *bgp;
	bool advertise;
	bool announced = false;

	p = bgp_dest_get_prefix(dest);
	bgp = SUBGRP_INST(subgrp);
	onlypeer = ((SUBGRP_PCOUNT(subgrp) == 1) ? (SUBGRP_PFIRST(subgrp))->peer
						 : NULL);

	if (BGP_DEBUG(update, UPDATE_OUT))
		zlog_debug("%s: p=%pFX, selected=%p", __func__, p, selected);

	/* First update is deferred until ORF or ROUTE-REFRESH is received */
	if (onlypeer && CHECK_FLAG(onlypeer->af_sflags[afi][safi],
				   PEER_STATUS_ORF_WAIT_REFRESH))
		return false;

	memset(&attr, 0, sizeof(attr));
	/* It's initialized in bgp_announce_check() */

	/* Announcement to the subgroup. If the route is filtered withdraw it.
	 * If BGP_NODE_FIB_INSTALL_PENDING is set and data plane install status
	 * is pending (BGP_NODE_FIB_INSTALL_PENDING), do not advertise the
	 * route
	 */
	advertise = bgp_check_advertise(bgp, dest, safi);

	if (selected) {
		if (subgroup_announce_check(dest, selected, subgrp, p, pattr)) {
			/* Route is selected, if the route is already installed
			 * in FIB, then it is advertised
			 */
			if (advertise) {
				if (!bgp_check_withdrawal(bgp, dest, safi)) {
					if (!bgp_adj_out_set_subgroup(dest,
								      subgrp,
								      pattr,
								      selected))
						bgp_attr_flush(pattr);

					announced = true;
				} else {
					bgp_adj_out_unset_subgroup(dest, subgrp, addpath_tx_id);
					bgp_attr_flush(pattr);
				}
			} else {
				bgp_attr_flush(pattr);
				announced = true;
			}
		} else {
			bgp_adj_out_unset_subgroup(dest, subgrp, addpath_tx_id);
			bgp_attr_flush(pattr);
		}
	}

	/* If selected is NULL we must withdraw the path using addpath_tx_id */
	else {
		bgp_adj_out_unset_subgroup(dest, subgrp, addpath_tx_id);
	}

	return announced;
}

/*
 * Clear IGP changed flag and attribute changed flag for a route (all paths).
 * This is called at the end of route processing.
 */
void bgp_zebra_clear_route_change_flags(struct bgp_dest *dest)
{
	struct bgp_path_info *pi;

	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
		if (BGP_PATH_HOLDDOWN(pi))
			continue;
		bgp_path_select_flags_unset(pi, BGP_PATH_IGP_CHANGED);
		bgp_path_select_flags_unset(pi, BGP_PATH_ATTR_CHANGED);
	}
}

/*
 * Has the route changed from the RIB's perspective? This is invoked only
 * if the route selection returns the same best route as earlier - to
 * determine if we need to update zebra or not.
 */
bool bgp_zebra_has_route_changed(struct bgp_path_info *selected)
{
	struct bgp_path_info *mpinfo;

	/* If this is multipath, check all selected paths for any nexthop
	 * change or attribute change. Some attribute changes (e.g., community)
	 * aren't of relevance to the RIB, but we'll update zebra to ensure
	 * we handle the case of BGP nexthop change. This is the behavior
	 * when the best path has an attribute change anyway.
	 */
	if (CHECK_FLAG(selected->flags, BGP_PATH_IGP_CHANGED)
	    || CHECK_FLAG(selected->flags, BGP_PATH_MULTIPATH_CHG)
	    || CHECK_FLAG(selected->flags, BGP_PATH_LINK_BW_CHG))
		return true;

	/*
	 * If this is multipath, check all selected paths for any nexthop change
	 */
	for (mpinfo = bgp_path_info_mpath_first(selected); mpinfo;
	     mpinfo = bgp_path_info_mpath_next(mpinfo)) {
		if (CHECK_FLAG(mpinfo->flags, BGP_PATH_IGP_CHANGED)
		    || CHECK_FLAG(mpinfo->flags, BGP_PATH_ATTR_CHANGED))
			return true;
	}

	/* Nothing has changed from the RIB's perspective. */
	return false;
}

/*
 * The selection of a destination of bgp has run and written what an export
 * route-map reads of it: the selected path, the number of its multipaths and
 * their cumulative bandwidth. The paths this changed are passed to the VPN
 * export: the old and the new selected path, or the unchanged one when its
 * multipaths have another number or bandwidth (bandwidth_changed). Without an
 * export route-map the export reads nothing of the selection. An old path
 * that is removed or whose peer is down is not passed: its reap or the
 * clearing of the peer withdraws its copy.
 */
static void bgp_process_vpn_export(struct bgp *bgp, afi_t afi, safi_t safi,
				   struct bgp_path_info *new_select,
				   struct bgp_path_info *old_select, bool bandwidth_changed)
{
	if ((afi != AFI_IP && afi != AFI_IP6) || safi != SAFI_UNICAST)
		return;

	if (bgp->inst_type != BGP_INSTANCE_TYPE_VRF && bgp->inst_type != BGP_INSTANCE_TYPE_DEFAULT)
		return;

	if (!bgp_rmap_chain(&bgp->vpn_policy[afi].rmap[BGP_VPN_POLICY_DIR_TOVPN]))
		return;

	if (old_select && old_select != new_select &&
	    !CHECK_FLAG(old_select->flags, BGP_PATH_REMOVED) &&
	    !bgp_path_peer_down(bgp, old_select))
		vpn_leak_from_vrf_update(bgp_get_default(), bgp, old_select);

	if (new_select && (new_select != old_select || bandwidth_changed))
		vpn_leak_from_vrf_update(bgp_get_default(), bgp, new_select);
}

/*
 * Utility to determine whether a particular path_info should use
 * the IMPLICIT_NULL label. This is pretty specialized: it's only called
 * in a path where we basically _know_ this is a BGP-LU route.
 */
static bool bgp_lu_need_null_label(struct bgp *bgp,
				   const struct bgp_path_info *new_select,
				   afi_t afi, mpls_label_t *label)
{
	/* Certain types get imp null; so do paths where the nexthop is
	 * not labeled.
	 */
	if (new_select->sub_type == BGP_ROUTE_STATIC
	    || new_select->sub_type == BGP_ROUTE_AGGREGATE
	    || new_select->sub_type == BGP_ROUTE_REDISTRIBUTE)
		goto need_null_label;
	else if (bgp_path_info_has_valid_label(new_select))
		return false;
need_null_label:
	if (label == NULL)
		return true;
	/* Disable PHP : explicit-null */
	if (!!CHECK_FLAG(bgp->flags, BGP_FLAG_LU_IPV4_EXPLICIT_NULL) &&
	    afi == AFI_IP)
		*label = MPLS_LABEL_IPV4_EXPLICIT_NULL;
	else if (!!CHECK_FLAG(bgp->flags, BGP_FLAG_LU_IPV6_EXPLICIT_NULL) &&
		 afi == AFI_IP6)
		*label = MPLS_LABEL_IPV6_EXPLICIT_NULL;
	else
		/* Enforced PHP popping: implicit-null */
		*label = MPLS_LABEL_IMPLICIT_NULL;

	return true;
}

/* Whether label is one of the null labels a local route is advertised with. */
static bool bgp_lu_label_is_null(mpls_label_t label)
{
	return label == MPLS_LABEL_IMPLICIT_NULL || label == MPLS_LABEL_IPV4_EXPLICIT_NULL ||
	       label == MPLS_LABEL_IPV6_EXPLICIT_NULL;
}

/*
 * Whether the label dest holds is not the one the configuration gives its
 * selected path new_select now: a null label of the other kind (the
 * explicit-null setting changed), or a null label for a path that needs
 * a label of its own. The label is decided where the selection changes;
 * this is the change of what it is decided from while the selection
 * stays (bgp_lu_labels_update()).
 */
static bool bgp_lu_label_stale(struct bgp *bgp, const struct bgp_dest *dest,
			       const struct bgp_path_info *new_select, afi_t afi)
{
	mpls_label_t want = MPLS_LABEL_IMPLICIT_NULL, held = MPLS_INVALID_LABEL;
	uint32_t ttl = 0, exp = 0, bos = 0;

	if (!bgp_is_valid_label(&dest->local_label))
		return false;
	mpls_lse_decode(dest->local_label, &held, &ttl, &exp, &bos);
	if (bgp_lu_need_null_label(bgp, new_select, afi, &want))
		return held != want;
	return bgp_lu_label_is_null(held);
}

/* Right now, since we only deal with per-prefix labels, it is not
 * necessary to do this upon changes to best path. Exceptions:
 * - label index has changed -> recalculate resulting label
 * - path_info sub_type changed -> switch to/from null label value
 * - no valid label (due to removed static label binding) -> get new one
 * - the label held is not the one the configuration
 *   gives the path now (bgp_lu_label_stale())
 */
static void bgp_lu_handle_label_allocation(struct bgp *bgp,
					   struct bgp_dest *dest,
					   struct bgp_path_info *new_select,
					   struct bgp_path_info *old_select,
					   afi_t afi)
{
	mpls_label_t mpls_label_null;

	if (bgp->allocate_mpls_labels[afi][SAFI_UNICAST]) {
		if (new_select) {
			if (!old_select || bgp_label_index_differs(new_select, old_select) ||
			    new_select->sub_type != old_select->sub_type ||
			    !bgp_is_valid_label(&dest->local_label) ||
			    bgp_lu_label_stale(bgp, dest, new_select, afi)) {
				/* control label imposition for local
				 * routes, aggregate and redistributed
				 * routes
				 */
				mpls_label_null = MPLS_LABEL_IMPLICIT_NULL;
				if (bgp_lu_need_null_label(bgp, new_select, afi,
							   &mpls_label_null)) {
					mpls_label_t was = dest->local_label;

					if (CHECK_FLAG(
						    dest->flags,
						    BGP_NODE_REGISTERED_FOR_LABEL) ||
					    CHECK_FLAG(
						    dest->flags,
						    BGP_NODE_LABEL_REQUESTED))
						bgp_unregister_for_label(dest);
					dest->local_label = mpls_lse_encode(
						mpls_label_null, 0, 0, 1);
					bgp_set_valid_label(&dest->local_label);
					/*
					 * a label that changes
					 * while the selection stays is sent again
					 */
					if (was != dest->local_label)
						SET_FLAG(dest->flags, BGP_NODE_LABEL_CHANGED);
				} else {
					/*
					 * a null label held is
					 * none to register (an explicit null is a
					 * valid label to bgp_reg_dereg_for_label())
					 */
					if (bgp_lu_label_stale(bgp, dest, new_select, afi))
						bgp_unset_valid_label(&dest->local_label);
					bgp_register_for_label(dest,
							       new_select);
				}
			}
		} else if (CHECK_FLAG(dest->flags,
				      BGP_NODE_REGISTERED_FOR_LABEL) ||
			   CHECK_FLAG(dest->flags, BGP_NODE_LABEL_REQUESTED)) {
			bgp_unregister_for_label(dest);
		}
	} else if (CHECK_FLAG(dest->flags, BGP_NODE_REGISTERED_FOR_LABEL) ||
		   CHECK_FLAG(dest->flags, BGP_NODE_LABEL_REQUESTED)) {
		bgp_unregister_for_label(dest);
	}
}

/*
 * What the labels of afi are decided from changed (the explicit-null
 * setting): each destination of the RIBs whose selections labeled unicast
 * receivers get (the unicast RIB, the RIB of labeled unicast) whose
 * selected path holds another label than the one it gets now goes
 * through the selection again, which gives it that label and sends it
 * (bgp_lu_handle_label_allocation()). The same as a cold start with the
 * setting. Nothing while no peer of afi is in labeled unicast: no label
 * is held then.
 */
void bgp_lu_labels_update(struct bgp *bgp, afi_t afi)
{
	safi_t safis[] = { SAFI_UNICAST, SAFI_LABELED_UNICAST };
	struct bgp_path_info *pi;
	struct bgp_dest *dest;
	size_t i;

	if (!bgp->allocate_mpls_labels[afi][SAFI_UNICAST])
		return;
	for (i = 0; i < array_size(safis); i++) {
		if (!bgp->rib[afi][safis[i]])
			continue;
		for (dest = bgp_table_top(bgp->rib[afi][safis[i]]); dest;
		     dest = bgp_route_next(dest)) {
			pi = bgp_dest_selected(dest);
			if (pi && bgp_lu_label_stale(bgp, dest, pi, afi))
				bgp_process(bgp, dest, pi, afi, safis[i]);
		}
	}
}

static struct interface *
bgp_label_get_resolved_nh_iface(const struct bgp_path_info *pi)
{
	struct nexthop *nh;

	if (pi->nexthop == NULL || pi->nexthop->nexthop == NULL ||
	    !CHECK_FLAG(pi->nexthop->flags, BGP_NEXTHOP_VALID))
		/* next-hop is not valid */
		return NULL;

	nh = pi->nexthop->nexthop;
	if (nh->ifindex == IFINDEX_INTERNAL &&
	    nh->type != NEXTHOP_TYPE_IPV4_IFINDEX &&
	    nh->type != NEXTHOP_TYPE_IPV6_IFINDEX)
		/* next-hop does not contain valid interface */
		return NULL;

	return if_lookup_by_index(nh->ifindex, nh->vrf_id);
}

static void
bgp_mplsvpn_handle_label_allocation(struct bgp *bgp, struct bgp_dest *dest,
				    struct bgp_path_info *new_select,
				    struct bgp_path_info *old_select, afi_t afi)
{
	struct interface *ifp;
	struct bgp_interface *bgp_ifp;

	/*
	 * only the selected path holds a binding: a path that a better one
	 * replaced and that stays in the table gives its local label and
	 * zebra's swap back now. Kept, it would hold them until the path went,
	 * and the walk of a switching flag
	 * edit (bgp_mplsvpn_nh_label_bind_ifp_changed()) reaches selected
	 * paths only.
	 */
	if (old_select && old_select != new_select)
		bgp_mplsvpn_path_nh_label_bind_unlink(old_select);

	if (bgp->allocate_mpls_labels[afi][SAFI_MPLS_VPN] && new_select) {
		ifp = bgp_label_get_resolved_nh_iface(new_select);
		if (ifp)
			bgp_ifp = (struct bgp_interface *)(ifp->info);
		else
			bgp_ifp = NULL;
		if (bgp_ifp &&
		    CHECK_FLAG(bgp_ifp->flags,
			       BGP_INTERFACE_MPLS_L3VPN_SWITCHING) &&
		    bgp_mplsvpn_path_uses_valid_mpls_label(new_select) &&
		    new_select->sub_type != BGP_ROUTE_IMPORTED &&
		    new_select->sub_type != BGP_ROUTE_STATIC)
			bgp_mplsvpn_nh_label_bind_register_local_label(
				bgp, dest, new_select);
		else
			bgp_mplsvpn_path_nh_label_bind_unlink(new_select);
	} else if (new_select) {
		/* no mpls vpn allocation */
		bgp_mplsvpn_path_nh_label_bind_unlink(new_select);
	}
}

/*
 * The flag l3vpn-multi-domain-switching of ifp changed: every MPLS VPN
 * destination whose selected path resolves over ifp is processed again, so
 * bgp_mplsvpn_handle_label_allocation() binds or unbinds its local label and
 * the destination goes out with the label that follows. The verdict on the path
 * does not read the flag, so no entry of its next hop is evaluated for it.
 */
void bgp_mplsvpn_nh_label_bind_ifp_changed(struct interface *ifp)
{
	struct bgp_rd_iter rd_it;
	struct listnode *node;
	struct bgp *bgp;
	struct bgp_dest *dest;
	struct bgp_table *table;
	struct bgp_path_info *pi;
	afi_t afi;

	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp)) {
		for (afi = AFI_IP; afi <= AFI_IP6; afi++) {
			if (!bgp->rib[afi][SAFI_MPLS_VPN])
				continue;
			for (table = bgp_rd_first(&rd_it, bgp->rib[afi][SAFI_MPLS_VPN]); table;
			     table = bgp_rd_next(&rd_it)) {
				for (dest = bgp_table_top(table); dest;
				     dest = bgp_route_next(dest)) {
					for (pi = bgp_dest_get_bgp_path_info(dest); pi;
					     pi = pi->next) {
						if (!bgp_path_is_selected(pi))
							continue;
						if (bgp_label_get_resolved_nh_iface(pi) == ifp)
							bgp_process(bgp, dest, pi, afi,
								    SAFI_MPLS_VPN);
						break;
					}
				}
			}
		}
	}
}

/*
 * old_select = The old best path
 * new_select = the new best path
 *
 * if (!old_select && new_select)
 *     We are sending new information on.
 *
 * if (old_select && new_select) {
 *         if (new_select != old_select)
 *                 We have a new best path send a change
 *         else
 *                 We've received a update with new attributes that needs
 *                 to be passed on.
 * }
 *
 * if (old_select && !new_select)
 *     We have no eligible route that we can announce or the rn
 *     is being removed.
 */
void bgp_process_main_one(struct bgp *bgp, struct bgp_dest *dest, afi_t afi, safi_t safi)
{
	struct bgp_path_info *new_select;
	struct bgp_path_info *old_select;
	const struct bgp_path_info *mark_taken = NULL;
	struct bgp_path_info_pair old_and_new;
	bool bandwidth_changed;
	int debug = 0;
	struct bgp_debug_vrf dv = {
		.name = "Unknown",
		.id = VRF_UNKNOWN,
		.table_id = 0,
	};

	/*
	 * An instance that ends ignores the event of a prefix, but in its
	 * IPv4 and IPv6 VPN tables.
	 */
	if (CHECK_FLAG(bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS) &&
	    !(safi == SAFI_MPLS_VPN && (afi == AFI_IP || afi == AFI_IP6))) {
		if (dest) {
			debug = bgp_debug_bestpath(dest);
			UNSET_FLAG(dest->flags, BGP_NODE_PROCESS_SCHEDULED);
		}
		if (debug) {
			dv = bgp_dest_debug_vrf(dest);
			zlog_debug(
				"%s: bgp delete in progress, ignoring event, p=(%s:%u:%u)%pBD",
				__func__, dv.name, dv.id, dv.table_id, dest);
		}
		return;
	}
	/* Is it end of initial update? (after startup) */
	if (!dest) {
		frr_timestamp(3, bgp->update_delay_zebra_resume_time,
			      sizeof(bgp->update_delay_zebra_resume_time));

		bgp->main_zebra_update_hold = 0;
		FOREACH_AFI_SAFI (afi, safi) {
			if (bgp_fibupd_safi(safi))
				bgp_zebra_announce_table(bgp, afi, safi);
		}
		/* behind them */
		bgp_gr_words_ask();

		/* When both update-delay and advertisement-delay are
		 * configured, advertisements are released at
		 * max(update-delay, advertisement-delay). If ad-delay
		 * is still running, keep holding; otherwise release.
		 * The other release point is
		 * bgp_advertisement_delay_timer().
		 */
		if (bgp_advertisement_delay_configured(bgp) &&
		    bgp_advertisement_delay_active(bgp)) {
			zlog_info("%s: advertisement-delay timer still running, holding route advertisements",
				  bgp->name_pretty);
		} else {
			bgp->main_peers_update_hold = 0;
			bgp_start_routeadv(bgp);
		}
		return;
	}

	debug = bgp_debug_bestpath(dest);
	if (debug)
		dv = bgp_dest_debug_vrf(dest);
	if (debug)
		zlog_debug("%s: p=(%s:%u:%u)%pBD afi=%s, safi=%s start", __func__,
			   dv.name, dv.id, dv.table_id, dest, afi2str(afi),
			   safi2str(safi));

	/*
	 * Every change of a path ends here, of a neighbor's route and of a network, a
	 * redistributed or a leaked one: the condition of a conditional advertisement
	 * reads them all, not the best alone.
	 */
	bgp->condition_table_change = true;

	/* The best path calculation for the route is deferred if
	 * BGP_NODE_SELECT_DEFER is set
	 */
	if (CHECK_FLAG(dest->flags, BGP_NODE_SELECT_DEFER)) {
		if (BGP_DEBUG(update, UPDATE_OUT))
			zlog_debug("SELECT_DEFER flag set for route %p(%s)",
				   dest, bgp->name_pretty);
		UNSET_FLAG(dest->flags, BGP_NODE_PROCESS_SCHEDULED);
		return;
	}

	/* in front of the selection, whose sort takes the marks and reaps paths */
	bgp_path_copies_select(dest);

	/* Best path selection. */
	bgp_best_selection(bgp, dest, &bgp->maxpaths[afi][safi], &old_and_new,
			   afi, safi);
	old_select = old_and_new.old;
	new_select = old_and_new.new;
	bandwidth_changed = new_select && CHECK_FLAG(new_select->flags, BGP_PATH_LINK_BW_CHG);

	if (safi == SAFI_UNICAST && is_srv6_unicast_enabled(bgp, afi))
		bgp_srv6_unicast_register_route(bgp, afi, dest, new_select);

	if (safi == SAFI_UNICAST || safi == SAFI_LABELED_UNICAST)
		/* label unicast path :
		 * Do we need to allocate or free labels?
		 */
		bgp_lu_handle_label_allocation(bgp, dest, new_select,
					       old_select, afi);
	else if (safi == SAFI_MPLS_VPN)
		/* mpls vpn path:
		 * Do we need to allocate or free labels?
		 */
		bgp_mplsvpn_handle_label_allocation(bgp, dest, new_select,
						    old_select, afi);

	if (debug)
		zlog_debug(
			"%s: p=(%s:%u:%u)%pBD afi=%s, safi=%s, old_select=%p, new_select=%p",
			__func__, dv.name, dv.id, dv.table_id, dest, afi2str(afi),
			safi2str(safi), old_select, new_select);

	/* the policy of a default route asks each path of the table, not the best alone */
	if ((old_select || new_select) && bgp->rmap_def_originate_eval_timer &&
	    !event_is_scheduled(bgp->t_rmap_def_originate_eval))
		event_add_timer(bm->master, update_group_refresh_default_originate_route_map, bgp,
				bgp->rmap_def_originate_eval_timer,
				&bgp->t_rmap_def_originate_eval);

	/* If best route remains the same and this is not due to user-initiated
	 * clear, see exactly what needs to be done.
	 */
	if (old_select && old_select == new_select &&
	    !CHECK_FLAG(dest->flags, BGP_NODE_USER_CLEAR) &&
	    !CHECK_FLAG(dest->flags, BGP_NODE_PROCESS_CLEAR) &&
	    !CHECK_FLAG(old_select->flags, BGP_PATH_ATTR_CHANGED)) {
		if (bgp_zebra_has_route_changed(old_select)) {
			if (bgp_fibupd_safi(safi)
			    && !bgp_option_check(BGP_OPT_NO_FIB)) {
				if (bgp_zebra_announce_eligible(new_select)) {
					bgp_zebra_route_install(dest, old_select, bgp, true, NULL,
								false);
				}
			}
		}

		/* If there is a change of interest to peers, reannounce the
		 * route.
		 */
		if (CHECK_FLAG(old_select->flags, BGP_PATH_ATTR_CHANGED) ||
		    CHECK_FLAG(dest->flags, BGP_NODE_LABEL_CHANGED) ||
		    bgp_zebra_has_route_changed(old_select)) {
			/* to every receiver family of the RIB, labeled unicast too */
			group_announce_dest(bgp, afi, safi, dest, new_select);

			bgp_path_select_flags_unset(old_select, BGP_PATH_ATTR_CHANGED);
			UNSET_FLAG(dest->flags, BGP_NODE_LABEL_CHANGED);
		} else if (bgp_addpath_is_addpath_used(&bgp->tx_addpath, afi, safi)) {
			/* another path can have come, changed or gone */
			group_announce_dest_addpath(bgp, afi, safi, dest, new_select);
		}

		/* advertise/withdraw type-5 routes */
		bgp_evpn_type5_dest_selected(bgp, afi, safi, dest, NULL);

		bgp_path_select_flags_unset(old_select, BGP_PATH_MULTIPATH_CHG);
		bgp_path_select_flags_unset(old_select, BGP_PATH_LINK_BW_CHG);
		bgp_zebra_clear_route_change_flags(dest);
		UNSET_FLAG(dest->flags, BGP_NODE_ZEBRA_ANNOUNCE_EARLY);
		UNSET_FLAG(dest->flags, BGP_NODE_PROCESS_SCHEDULED);
		bgp_process_vpn_export(bgp, afi, safi, new_select, old_select, bandwidth_changed);
		return;
	}

	/* If the user did "clear ip bgp prefix x.x.x.x" this flag will be set
	 */
	UNSET_FLAG(dest->flags, BGP_NODE_USER_CLEAR);

	/* If the process wants to force deletion this flag will be set
	 */
	UNSET_FLAG(dest->flags, BGP_NODE_PROCESS_CLEAR);

	/* bestpath has changed; bump version */
	if (old_select || new_select)
		bgp_bump_version(dest);

	/* the mark that the selection takes below, for those that read the marks after it */
	if (new_select && CHECK_FLAG(new_select->flags, BGP_PATH_ATTR_CHANGED))
		mark_taken = new_select;

	/* TODO BMP insert rib update hook */
	bgp_dest_select(dest, new_select);
	if (new_select) {
		if (debug)
			zlog_debug("%s: (%s:%u:%u)%pBD setting SELECTED flag", __func__, dv.name,
				   dv.id, dv.table_id, dest);
		bgp_path_select_flags_unset(new_select, BGP_PATH_ATTR_CHANGED);
		bgp_path_select_flags_unset(new_select, BGP_PATH_MULTIPATH_CHG);
		bgp_path_select_flags_unset(new_select, BGP_PATH_LINK_BW_CHG);
	} else {
		/*
		 * Ensure that on uninstall that the INSTALL_PENDING
		 * is no longer set
		 */
		bgp_dest_decrement_gr_fib_install_pending_count(dest);
		UNSET_FLAG(dest->flags, BGP_NODE_FIB_INSTALL_PENDING);
	}

	/* call bmp hook for loc-rib route update / withdraw after flags were
	 * set
	 */
	if (old_select || new_select) {
		hook_call(bgp_route_update, bgp, afi, safi, dest, old_select,
			  new_select);
	}


	/* FIB update. */
	if (bgp_fibupd_safi(safi) && (bgp->inst_type != BGP_INSTANCE_TYPE_VIEW)
	    && !bgp_option_check(BGP_OPT_NO_FIB)) {
		if (new_select && bgp_zebra_announce_eligible(new_select)) {
			bgp_zebra_route_install(dest, new_select, bgp, true, NULL, false);
		} else {
			/* Withdraw the route from the kernel. */
			if (old_select && bgp_zebra_announce_eligible(old_select))
				bgp_zebra_route_install(dest, old_select, bgp, false, NULL, false);
		}
	}

	/* to every receiver family of the RIB, labeled unicast too */
	group_announce_dest(bgp, afi, safi, dest, new_select);


	bgp_evpn_type5_dest_selected(bgp, afi, safi, dest, mark_taken);

	/* Clear any route change flags. */
	bgp_zebra_clear_route_change_flags(dest);

	UNSET_FLAG(dest->flags, BGP_NODE_ZEBRA_ANNOUNCE_EARLY);
	UNSET_FLAG(dest->flags, BGP_NODE_PROCESS_SCHEDULED);

	bgp_process_vpn_export(bgp, afi, safi, new_select, old_select, bandwidth_changed);

	/* Reap old select bgp_path_info, if it has been removed */
	if (old_select && CHECK_FLAG(old_select->flags, BGP_PATH_REMOVED))
		bgp_path_info_reap(dest, old_select);

	/* UPA (Unreachable Prefix Announcement) check after best path selection.
	 *
	 * If global UPA is enabled for this AFI/SAFI, check if the prefix has
	 * become unreachable (no new_select) or reachable (new_select exists).
	 * This triggers dynamic UPA origination/withdrawal based on reachability.
	 */
	if (bgp->upa_enabled[afi][safi])
		bgp_upa_check_prefix_global(bgp, bgp_dest_get_prefix(dest), afi, safi);

	/* Check for aggregate-scoped UPA.
	 *
	 * Find if this prefix falls under any aggregate with UPA enabled.
	 * If so, dynamically originate/withdraw UPA based on reachability.
	 */
	bgp_upa_check_prefix_aggregates(bgp, dest, afi, safi, new_select);

	return;
}

/*
 * Whether a wait of bgp, that of the EVPN instance for EVPN above all, can
 * still open: bgp restarts as a graceful restarter (bgp_gr_restarter()) and a
 * peer that comes up still enters its selection deferral, which opens the wait
 * (bgp_gr_select_deferral_applicable(): the window of its restart is open and a
 * family has not ended its deferral). A wait that did not open
 * by the time every family ended its deferral never opens: also not for an
 * instance that became a restarter after that, in the same startup window.
 */
bool bgp_gr_wait_can_open(struct bgp *bgp)
{
	return bgp_gr_select_deferral_applicable(bgp) && bgp_gr_restarter(bgp);
}

/* The EVPN wait when a domain left its instance in the commit that runs. */
static enum {
	EVPN_WAIT_NOT_LEFT = 0,
	EVPN_WAIT_LEFT_OPEN,
	EVPN_WAIT_LEFT_ENDED,
} evpn_wait_left;

void bgp_gr_evpn_wait_leaves(void)
{
	evpn_wait_left = bgp_gr_evpn_wait_ended() ? EVPN_WAIT_LEFT_ENDED : EVPN_WAIT_LEFT_OPEN;
}

/*
 * The domain left in the commit that runs and is attached nowhere yet. vrf
 * default does not speak for it meanwhile: a table that waits would go on for
 * good, one that waits for nothing would put an import off that nobody selects
 * later. The answer is that of the leave, and the question comes again behind
 * the commit.
 */
static bool evpn_moves(void)
{
	return evpn_wait_left != EVPN_WAIT_NOT_LEFT && bgp_commit_held() &&
	       !bgp_evpn_attachment_next(NULL);
}

/*
 * Whether the EVPN wait of the EVPN instance has ended: the wait of its
 * L2VPN EVPN table ended (End-of-RIB or timers) and the table is complete,
 * or there is no wait, open or one that can still open.
 */
bool bgp_gr_evpn_wait_ended(void)
{
	struct bgp *bgp_evpn = bgp_gr_evpn_instance();
	struct graceful_restart_info *gr_info;

	if (evpn_moves())
		return evpn_wait_left == EVPN_WAIT_LEFT_ENDED;
	if (!bgp_evpn)
		return true;

	gr_info = &bgp_evpn->gr_info[AFI_L2VPN][SAFI_EVPN];
	if (gr_info->af_enabled)
		return gr_info->route_sync_tier2;

	return !bgp_gr_wait_can_open(bgp_evpn);
}

/*
 * Whether a table of bgp holds imports of EVPN routes and waits for the
 * end of the EVPN wait: a unicast table of an instance with an L3VNI is
 * complete, and its deferred paths are selected, only after that end.
 */
static bool bgp_gr_holds_evpn_imports(const struct bgp *bgp, afi_t afi, safi_t safi)
{
	if (safi != SAFI_UNICAST || (afi != AFI_IP && afi != AFI_IP6))
		return false;

	return bgp_gr_evpn_tenant(bgp);
}

bool bgp_gr_waits_for_evpn(const struct bgp *bgp, afi_t afi, safi_t safi)
{
	return bgp_gr_holds_evpn_imports(bgp, afi, safi) && !bgp_gr_evpn_wait_ended();
}

/* The load of the configuration has ended: what waits has opened its wait. */
static bool bgp_gr_loaded(void)
{
	return CHECK_FLAG(bm->flags, BM_FLAG_LOAD_OVER) && !bgp_config_inprocess();
}

/*
 * Whether the wait of a table for the neighbors of bgp is still to come: the
 * end of the load that runs opens it, or a neighbor that comes up before. When
 * the startup window ends first none opens any more.
 */
static bool bgp_gr_own_wait_to_come(struct bgp *bgp, afi_t afi, safi_t safi)
{
	const struct graceful_restart_info *gr_info = &bgp->gr_info[afi][safi];
	const struct listnode *node;
	const struct peer *peer;

	if (gr_info->af_enabled || gr_info->select_defer_over)
		return false;
	if (bgp_gr_loaded())
		return false;
	if (!bgp_gr_wait_can_open(bgp))
		return false;

	for (ALL_LIST_ELEMENTS_RO(bgp->peer, node, peer))
		if (CHECK_FLAG(peer->flags, PEER_FLAG_CONFIG_NODE) &&
		    !CHECK_FLAG(peer->flags, PEER_FLAG_SHUTDOWN) &&
		    CHECK_FLAG(peer->flags, PEER_FLAG_GRACEFUL_RESTART) && peer->afc[afi][safi])
			return true;

	return false;
}

/*
 * bgp_gr_table_hold() of a table of bgp. The L2VPN EVPN table of a restarter is
 * the EVPN wait itself: it ends only after it opened, or when it can no longer
 * open.
 */
static enum bgp_gr_table_hold bgp_gr_table_hold_get(struct bgp *bgp, afi_t afi, safi_t safi)
{
	const struct graceful_restart_info *gr_info = &bgp->gr_info[afi][safi];
	struct bgp_gr_table table = {
		.opened = gr_info->af_enabled,
		.answers_over = bgp_gr_answers_over(gr_info->answers_since, monotime(NULL),
						    bgp->select_defer_time),
		.complete = gr_info->route_sync_tier2,
		.first_tier_over = gr_info->select_defer_over,
		.tiers_over = BGP_GR_SELECT_DEFER_DONE(bgp, afi, safi),
		.installing = BGP_SUPPRESS_FIB_ENABLED(bgp) &&
			      gr_info->gr_route_fib_install_pending_cnt &&
			      !gr_info->fib_install_over,
		.deferred = gr_info->gr_deferred,
	};

	if (afi == AFI_L2VPN && safi == SAFI_EVPN)
		table.evpn_wait = !gr_info->af_enabled && bgp_gr_wait_can_open(bgp);
	else
		table.evpn_wait = bgp_gr_waits_for_evpn(bgp, afi, safi);

	/* asked where the answer counts: it can be a walk over all next hops */
	table.work_open = table.opened && !table.complete && table.first_tier_over &&
			  !table.answers_over && bgp_gr_work_open(bgp, afi, safi);

	return bgp_gr_table_hold(&table);
}

bool bgp_gr_answers_look(struct bgp *bgp, afi_t afi, safi_t safi)
{
	const struct graceful_restart_info *gr_info = &bgp->gr_info[afi][safi];
	enum bgp_gr_table_hold hold;

	if (!gr_info->answers_since || !gr_info->af_enabled || gr_info->route_sync_tier2)
		return false;

	hold = bgp_gr_table_hold_get(bgp, afi, safi);
	/*
	 * What an answer made valid can be a route to install or to select. The
	 * selection and the EVPN wait have an end that comes here by itself, and so
	 * has the installation once its timer runs: going on asks for another look.
	 */
	if (hold == BGP_GR_HOLD_NONE ||
	    (hold == BGP_GR_HOLD_INSTALLATION && !event_is_scheduled(gr_info->t_fib_install)))
		bgp_process_gr_deferral_complete(bgp, afi, safi);

	return hold == BGP_GR_HOLD_ANSWERS;
}

/* Whether a table with imports of EVPN routes waits, for EVPN or for more. */
static bool bgp_gr_evpn_imports_wait(void)
{
	const struct listnode *node;
	const struct bgp *bgp;

	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp)) {
		if (CHECK_FLAG(bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS))
			continue;
		for (afi_t afi = AFI_IP; afi <= AFI_IP6; afi++) {
			const struct graceful_restart_info *gr_info =
				&bgp->gr_info[afi][SAFI_UNICAST];

			if (gr_info->af_enabled && !gr_info->route_sync_tier2 &&
			    bgp_gr_holds_evpn_imports(bgp, afi, SAFI_UNICAST))
				return true;
		}
	}

	return false;
}

/*
 * The one place where a wait opens: that of a table for its neighbors, or that
 * of the second tier for the multihop ones. bgp_gr_wait_opens() says whether
 * opener may. A table that opens has nothing left of an earlier end, and zebra
 * keeps its routes until it hears that it is complete. End-of-RIBs or the timer
 * end the wait, or nobody is waited for (no neighbors): the first tier is over
 * at once and the caller selects. false: nothing opened.
 */
bool bgp_gr_wait_open(struct bgp *bgp, afi_t afi, safi_t safi, enum bgp_gr_opener opener,
		      bool neighbors)
{
	struct graceful_restart_info *gr_info = &bgp->gr_info[afi][safi];
	struct bgp_gr_wait wait = {
		.opened = gr_info->af_enabled,
		.first_tier_over = gr_info->select_defer_over,
		.first_timer_runs = event_is_scheduled(gr_info->t_select_deferral),
		.second_tier_over = gr_info->select_defer_over_tier2,
		.second_timer_runs = event_is_scheduled(gr_info->t_select_deferral_tier2),
		.complete = gr_info->route_sync_tier2,
		.own_wait_to_come = bgp_gr_own_wait_to_come(bgp, afi, safi),
	};
	const bool second = opener == BGP_GR_OPENER_SECOND_TIER;

	if (opener == BGP_GR_OPENER_EVPN_ROLE)
		wait.can_open = bgp_gr_loaded() && bgp_gr_wait_can_open(bgp);
	if (opener == BGP_GR_OPENER_EVPN_MOVE) {
		const struct bgp_gr_awaited awaited = bgp_gr_awaited(bgp, afi, safi);

		wait.owing = bgp_gr_wait_end(true, &awaited) == BGP_GR_WAIT_GOES_ON;
		wait.unsaid = gr_info->zebra_word.state != BGP_GR_WORD_NONE;
		wait.imports_wait = bgp_gr_evpn_imports_wait();
	}

	/* no wait opens in an instance that ends, it would have no timer */
	if (CHECK_FLAG(bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS) ||
	    !bgp_gr_wait_opens(opener, &wait))
		return false;

	if (second) {
		gr_info->select_defer_tier2_required = true;
		bgp->gr_multihop_peer_exists = true;
		(void)bgp_gr_timer_start(bgp, afi, safi, &gr_info->t_select_deferral_tier2);
	} else {
		bgp_gr_info_timers_cancel(gr_info);
		/* a selection that was due is not any more, the end of the wait makes it */
		bgp_evpn_first_routes_selected(bgp);
		gr_info->answers_since = 0;
		gr_info->fib_install_over = false;
		gr_info->select_defer_over = !neighbors;
		gr_info->select_defer_over_tier2 = !neighbors;
		gr_info->select_defer_tier2_required = false;
		gr_info->route_sync = false;
		gr_info->route_sync_tier2 = false;
		gr_info->af_enabled = true;
		bgp_gr_words_open(bgp, afi, safi);
		if (!neighbors)
			return true;
		(void)bgp_gr_timer_start(bgp, afi, safi, &gr_info->t_select_deferral);
	}

	if (BGP_DEBUG(graceful_restart, GRACEFUL_RESTART))
		zlog_debug("%s: Started %spath-select deferral timer for %s, duration %ds",
			   bgp->name_pretty, second ? "tier-2 " : "",
			   get_afi_safi_str(afi, safi, false), bgp->select_defer_time);
	frrtrace(5, frr_bgp, gr_deferral_timer_start, bgp->name_pretty, afi, safi,
		 bgp->select_defer_time, second ? 2 : 1);
	return true;
}

static bool bgp_evpn_handle_deferred_bestpath_for_vrfs(void);

/*
 * The end of a load leaves a graceful restarter without a peer to wait for: the
 * wait of every table that has not ended opens and ends at once, or ends if it
 * is open, and what the table deferred is selected. A table that holds imports
 * of EVPN routes stays pending until the EVPN wait has ended.
 */
void bgp_gr_peerless_start(struct bgp *bgp)
{
	bool ends[AFI_MAX][SAFI_MAX] = {};
	afi_t afi;
	safi_t safi;

	FOREACH_AFI_SAFI_GR (afi, safi) {
		ends[afi][safi] = !bgp->gr_info[afi][safi].select_defer_over;
		(void)bgp_gr_wait_open(bgp, afi, safi, BGP_GR_OPENER_LOAD, false);
		bgp->gr_info[afi][safi].select_defer_over = true;
	}

	FOREACH_AFI_SAFI_GR (afi, safi)
		if (ends[afi][safi])
			bgp_do_deferred_path_selection(bgp, afi, safi);
}

bool bgp_gr_tables_open(const struct bgp *bgp)
{
	afi_t afi;
	safi_t safi;

	/* its timers are cancelled, nothing ends a wait of it any more */
	if (CHECK_FLAG(bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS))
		return false;

	FOREACH_AFI_SAFI (afi, safi)
		if (bgp_gr_table_open(bgp, afi, safi))
			return true;
	return false;
}

/*
 * What the restart of bgpd held back from the neighbors goes when it ends, in
 * all instances: the updates of the VPN and of L2VPN EVPN wait for that
 * (bgp_updates_held()). It says that every table is selected, not that every
 * word is given, so the look at the words comes behind this one. Until its word
 * is given bgp_gr_end_of_rib_may_go() holds the End-of-RIB of a table back.
 */
bool bgp_gr_restart_look(void)
{
	struct listnode *node, *nnode;
	bool open = false;
	struct bgp *bgp;

	if (!bgp_in_graceful_restart())
		return false;

	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp))
		open |= bgp_gr_tables_open(bgp);
	if (!bgp_gr_restart_over(bgp_gr_load_over(), open))
		return true;

	SET_FLAG(bm->flags, BM_FLAG_GR_COMPLETE);
	bm->gr_completion_time = monotime(NULL);

	for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, bgp))
		bgp_send_delayed_eor(bgp);
	return false;
}

/* The one place where a table completes: zebra and the neighbors hear of it. */
static void bgp_gr_table_completes(struct bgp *bgp, afi_t afi, safi_t safi)
{
	struct graceful_restart_info *gr_info = &bgp->gr_info[afi][safi];

	gr_info->route_sync_tier2 = true;
	bgp_gr_words_completed(bgp, afi, safi);
	/* the neighbors have waited for the installations as well */
	if (gr_info->fib_install_over)
		bgp_gr_words_install_over(bgp, afi, safi);
	/* it can be the last one that the restart of bgpd waits for */
	bgp_gr_words_ask();
}

/*
 * One table goes on, as far as nothing holds it. What its end means for the
 * tables of other instances is not looked at here: that is the loop of
 * bgp_gr_evpn_wait_check(), which comes here for each of them, so nothing here
 * may ask for it. true: the table is complete now, and was not.
 */
static bool bgp_gr_table_step(struct bgp *bgp, afi_t afi, safi_t safi)
{
	struct graceful_restart_info *gr_info = &bgp->gr_info[afi][safi];
	enum bgp_gr_table_hold hold;

	/* a timer ends with its tier: while it runs a route that comes is deferred */
	if (gr_info->select_defer_over)
		bgp_gr_timer_cancel(&gr_info->t_select_deferral);

	/* the first tier can end by its timer: who is left is waited for in the second */
	if (gr_info->select_defer_over && !gr_info->select_defer_tier2_required &&
	    !gr_info->select_defer_over_tier2) {
		const struct bgp_gr_awaited left = bgp_gr_awaited(bgp, afi, safi);

		if (gr_info->af_enabled && bgp_gr_wait_end(true, &left) == BGP_GR_WAIT_GOES_ON)
			bgp_start_tier2_deferral_timer(bgp, afi, safi);
		else
			gr_info->select_defer_over_tier2 = true;
	}

	/* the last answer comes here again, or the timer */
	hold = bgp_gr_table_hold_get(bgp, afi, safi);
	if (hold == BGP_GR_HOLD_INSTALLATION) {
		if (!event_is_scheduled(gr_info->t_fib_install))
			(void)bgp_gr_timer_start(bgp, afi, safi, &gr_info->t_fib_install);
		return false;
	}
	bgp_gr_timer_cancel(&gr_info->t_fib_install);

	if (hold == BGP_GR_HOLD_NONE)
		bgp_gr_table_completes(bgp, afi, safi);
	/* nobody says when the work is done: the look finds it */
	if (hold == BGP_GR_HOLD_ANSWERS) {
		if (!gr_info->answers_since)
			gr_info->answers_since = monotime(NULL);
		bgp_gr_words_ask();
	}

	bgp->gr_info[afi][safi].route_sync = true;
	/* the updates of the table may go */
	bgp_send_delayed_eor(bgp);
	if (!bgp_gr_tables_open(bgp))
		frrtrace(3, frr_bgp, gr_update_complete, bgp->name_pretty, afi, safi);

	return hold == BGP_GR_HOLD_NONE;
}

/* A part of the wait of a table ended: what it still has open goes on. */
void bgp_process_gr_deferral_complete(struct bgp *bgp, afi_t afi, safi_t safi)
{
	(void)bgp_gr_table_step(bgp, afi, safi);
	/* the end of a deferral of the EVPN instance can end the EVPN wait */
	if (bgp == bgp_gr_evpn_instance())
		bgp_gr_evpn_wait_check();
}

/* zebra did not answer in time: the table goes on without the answers it waits for. */
void bgp_gr_installation_wait_over(struct bgp *bgp, afi_t afi, safi_t safi)
{
	bgp->gr_info[afi][safi].fib_install_over = true;
	bgp_process_gr_deferral_complete(bgp, afi, safi);
}

/*
 * The EVPN wait ends when its L2VPN EVPN table completes after it opened, or
 * when it can no longer open: no peer that comes up opens it any more. What
 * it can open by depends on the deferral of the EVPN instance's families, on
 * its startup window and on the configuration (bgp_gr_wait_can_open()), so
 * each of them checks here when it changed. An ended wait releases the
 * tables that hold imports, and an L2VPN EVPN table that ended its own
 * deferral without a wait completes toward zebra, as at the end of an opened
 * wait. A table that holds no imports any more goes on in the open wait. All
 * act only where something still waits, so a check after the end changes nothing.
 *
 * This is the only loop over the tables that go on together. It asks them until
 * none completes any more, and no table completes twice.
 */
void bgp_gr_evpn_wait_check(void)
{
	struct bgp *bgp_evpn = bgp_gr_evpn_instance();
	bool completed;

	if (!bgp_commit_held())
		evpn_wait_left = EVPN_WAIT_NOT_LEFT;

	/* what changed can end what a word waits for, whatever the EVPN wait does */
	bgp_gr_words_ask();

	if (evpn_moves())
		return;

	do {
		completed = bgp_evpn && bgp_gr_evpn_wait_ended() &&
			    bgp_gr_table_hold_get(bgp_evpn, AFI_L2VPN, SAFI_EVPN) ==
				    BGP_GR_HOLD_NONE;
		if (completed)
			bgp_gr_table_completes(bgp_evpn, AFI_L2VPN, SAFI_EVPN);
		completed |= bgp_evpn_handle_deferred_bestpath_for_vrfs();
	} while (completed);
}

/*
 * The count of the destinations with BGP_NODE_FIB_INSTALL_PENDING, which the
 * caller sets behind this. It follows the mark, also outside of a wait: one can
 * open while zebra still has to answer.
 */
void bgp_dest_increment_gr_fib_install_pending_count(struct bgp_dest *dest)
{
	struct bgp_table *table = NULL;
	struct bgp *bgp = NULL;
	afi_t afi = AFI_UNSPEC;
	safi_t safi = SAFI_UNSPEC;

	table = bgp_dest_table(dest);
	if (!table)
		return;

	bgp = table->bgp;
	afi = table->afi;
	safi = table->safi;

	if (!CHECK_FLAG(dest->flags, BGP_NODE_FIB_INSTALL_PENDING)) {
		bgp->gr_info[afi][safi].gr_route_fib_install_pending_cnt++;
		if (BGP_DEBUG(graceful_restart, GRACEFUL_RESTART)) {
			struct bgp_debug_vrf dv = bgp_dest_debug_vrf(dest);

			zlog_debug("%s: GR route FIB install count incremented to %u for %s (prefix: (%s:%u:%u)%pBD)",
				   bgp->name_pretty,
				   bgp->gr_info[afi][safi].gr_route_fib_install_pending_cnt,
				   get_afi_safi_str(afi, safi, false), dv.name, dv.id,
				   dv.table_id, dest);
		}
	}
}

/* The counterpart: the caller takes the mark away behind this. */
void bgp_dest_decrement_gr_fib_install_pending_count(struct bgp_dest *dest)
{
	struct bgp_table *table = NULL;
	struct bgp *bgp = NULL;
	afi_t afi = 0;
	safi_t safi = 0;

	table = bgp_dest_table(dest);
	if (!table)
		return;

	bgp = table->bgp;
	afi = table->afi;
	safi = table->safi;

	if (CHECK_FLAG(dest->flags, BGP_NODE_FIB_INSTALL_PENDING) &&
	    bgp->gr_info[afi][safi].gr_route_fib_install_pending_cnt > 0) {
		bgp->gr_info[afi][safi].gr_route_fib_install_pending_cnt--;
		if (BGP_DEBUG(graceful_restart, GRACEFUL_RESTART)) {
			struct bgp_debug_vrf dv = bgp_dest_debug_vrf(dest);

			zlog_debug("%s: GR route FIB install count decremented to %u for %s (prefix: (%s:%u:%u)%pBD)",
				   bgp->name_pretty,
				   bgp->gr_info[afi][safi].gr_route_fib_install_pending_cnt,
				   get_afi_safi_str(afi, safi, false), dv.name, dv.id,
				   dv.table_id, dest);
		}
	}

	/*
	 * Check if graceful restart deferral completion is needed. A wait that
	 * is open ends by the End-of-RIB of the neighbors or by its timer, a
	 * destination that needs no installation is no end of it. A table that
	 * waits for the answers goes on with the last one.
	 */
	if (bgp->gr_info[afi][safi].gr_route_fib_install_pending_cnt)
		return;
	/* the next one is waited for again */
	bgp->gr_info[afi][safi].fib_install_over = false;
	bgp_gr_words_installed(bgp, afi, safi);
	if (event_is_scheduled(bgp->gr_info[afi][safi].t_fib_install) ||
	    (bgp->gr_info[afi][safi].select_defer_over && !bgp->gr_info[afi][safi].gr_deferred &&
	     bgp_gr_table_open(bgp, afi, safi))) {
		if (BGP_DEBUG(graceful_restart, GRACEFUL_RESTART))
			zlog_debug("%s: Triggering GR deferral completion from FIB notification for %s",
				   bgp->name_pretty, get_afi_safi_str(afi, safi, false));
		bgp_process_gr_deferral_complete(bgp, afi, safi);
	}
}

/*
 * Starts GR route select timer to process remaining routes
 */
static inline void bgp_gr_start_route_select_timer(struct bgp *bgp, afi_t afi, safi_t safi)
{
	(void)bgp_gr_timer_start(bgp, afi, safi, &bgp->gr_info[afi][safi].t_route_select);
}

/*
 * The EVPN wait ended: the unicast tables that waited for it go on. A table
 * with deferred paths is selected (by the route-select timer, a table can
 * hold more than one batch), one whose own wait ended without paths left is
 * complete. That one waited for this end only, so it is complete also when
 * its instance lost its L3VNI meanwhile and nothing says any more that the
 * table waited. A table that is not in a graceful restart of its own holds
 * deferred imports only: it opens its wait toward zebra here. true: a table is
 * complete now.
 */
static bool bgp_evpn_handle_deferred_bestpath_for_vrfs(void)
{
	bool completed = false;
	struct listnode *node;
	struct bgp *bgp_vrf;
	afi_t afi;
	safi_t safi = SAFI_UNICAST;

	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp_vrf)) {
		/* its end at zebra ends its restart there */
		if (CHECK_FLAG(bgp_vrf->flags, BGP_FLAG_DELETE_IN_PROGRESS))
			continue;

		for (afi = AFI_IP; afi <= AFI_IP6; afi++) {
			struct graceful_restart_info *gr_info = &bgp_vrf->gr_info[afi][safi];

			if (BGP_DEBUG(graceful_restart, GRACEFUL_RESTART))
				zlog_debug("%s: Evaluating deferred path selection for %s",
					   bgp_vrf->name_pretty,
					   get_afi_safi_str(afi, safi, false));

			/* a tenant that a commit took out of EVPN does not */
			if (bgp_gr_waits_for_evpn(bgp_vrf, afi, safi))
				continue;

			/* its own wait or a selection runs: their end goes on */
			if (gr_info->t_route_select ||
			    BGP_GR_SELECT_DEFERRAL_TIMER_IS_RUNNING(bgp_vrf, afi, safi))
				continue;

			if (!gr_info->gr_deferred) {
				if (!gr_info->route_sync_tier2 &&
				    BGP_GR_SELECT_DEFER_DONE(bgp_vrf, afi, safi))
					completed |= bgp_gr_table_step(bgp_vrf, afi, safi);
				continue;
			}

			/* the end of a wait still to come selects them */
			if (!bgp_gr_wait_open(bgp_vrf, afi, safi, BGP_GR_OPENER_EVPN_WAIT, false) &&
			    !gr_info->af_enabled)
				continue;

			if (BGP_DEBUG(graceful_restart, GRACEFUL_RESTART))
				zlog_debug("%s: Starting GR route select timer for %s",
					   bgp_vrf->name_pretty,
					   get_afi_safi_str(afi, safi, false));

			bgp_gr_start_route_select_timer(bgp_vrf, afi, safi);
		}
	}

	return completed;
}

/*
 * Process the routes with the flag BGP_NODE_SELECT_DEFER set
 *
 * NOTE: Few important places where bgp_do_deferred_path_selection() is
 * invoked are as below
 *  1) For default VRF when EORs are received.
 *  2) Start of deferral time when config read is done and peers are not in
 *     admin down in peer_unshut_after_cfg()
 *  3) Via bgp_gr_start_route_select_timer() in 2 cases
 *      a) When there are still routes to be processed at the end of this
 *         function
 *      b) For the unicast tables that hold imports of EVPN routes once
 *         the EVPN wait ended, via bgp_evpn_handle_deferred_bestpath_for_vrfs()
 */
void bgp_do_deferred_path_selection(struct bgp *bgp, afi_t afi, safi_t safi)
{
	struct afi_safi_info *thread_info;
	uint16_t cnt = 0;

	if (bgp->gr_info[afi][safi].t_route_select) {
		struct event *t = bgp->gr_info[afi][safi].t_route_select;

		thread_info = EVENT_ARG(t);
		XFREE(MTYPE_TMP, thread_info);
		event_cancel(&bgp->gr_info[afi][safi].t_route_select);
	}

	if (BGP_DEBUG(graceful_restart, GRACEFUL_RESTART))
		zlog_debug("%s: Started doing BGP deferred path selection for %s",
			   bgp->name_pretty, get_afi_safi_str(afi, safi, false));

	frrtrace(4, frr_bgp, gr_eors, bgp->name_pretty, afi, safi, 7);

	/* zebra answers for what is selected now, and is waited for again */
	if (bgp->gr_info[afi][safi].gr_deferred)
		bgp->gr_info[afi][safi].fib_install_over = false;

	if (afi == AFI_L2VPN && safi == SAFI_EVPN) {
		struct bgp_rd_iter rd_it;
		struct bgp_table *table;

		/*
		 * Calculate bestpaths for all the RDs in global EVPN table
		 */
		for (table = bgp_rd_first(&rd_it, bgp->rib[afi][safi]);
		     table && bgp->gr_info[afi][safi].gr_deferred != 0 &&
		     cnt < BGP_MAX_BEST_ROUTE_SELECT;
		     table = bgp_rd_next(&rd_it))
			cnt = bgp_deferred_path_selection(bgp, afi, safi, table, cnt, NULL, false);
		/* the walk may stop before its end */
		bgp_rd_iter_done(&rd_it);

		/*
		 * Calculate the bestpaths for ip-table and mac-table for all
		 * the L2VNIs
		 */
		bgp_evpn_handle_deferred_bestpath_for_vnis(bgp, cnt);
	} else if (safi == SAFI_UNICAST && (afi == AFI_IP || afi == AFI_IP6)) {
		/*
		 * A table that holds imports of EVPN routes is selected once
		 * the EVPN wait has ended: that end walks it again.
		 */
		if (bgp_gr_waits_for_evpn(bgp, afi, safi)) {
			struct graceful_restart_info *gr_info = &bgp->gr_info[afi][safi];

			/* that end passes over a table whose timer runs */
			if (gr_info->select_defer_over)
				bgp_gr_timer_cancel(&gr_info->t_select_deferral);
			if (BGP_DEBUG(graceful_restart, GRACEFUL_RESTART))
				zlog_debug("%s: Skipped BGP deferred path selection for %s until the EVPN wait ends",
					   bgp->name_pretty, get_afi_safi_str(afi, safi, false));
			bgp_evpn_first_routes_selected(bgp);
			return;
		}

		bgp_deferred_path_selection(bgp, afi, safi, bgp->rib[afi][safi], cnt, NULL, false);
	} else if (safi == SAFI_UNREACH && (afi == AFI_IP || afi == AFI_IP6)) {
		/*
		 * Process deferred path selection for SAFI_UNREACH routes.
		 * Even though SAFI_UNREACH has no forwarding state, best path
		 * selection should still be deferred during GR until EOR is
		 * received from all helpers.
		 */
		bgp_deferred_path_selection(bgp, afi, safi, bgp->rib[afi][safi], cnt, NULL, false);
	}

	/* Deferred prefixes do not go through the process queue */
	update_group_retry_merges(bgp);

	/*
	 * Send EOR message when all routes are processed
	 * and if select deferral timer for tier 2 peers is
	 * not running or has expired.
	 */
	if (!bgp->gr_info[afi][safi].gr_deferred) {
		const bool complete = bgp->gr_info[afi][safi].route_sync_tier2;

		bgp_process_gr_deferral_complete(bgp, afi, safi);
		/* one that completes now has its mark from there */
		if (complete)
			bgp_gr_words_selected(bgp, afi, safi);
	} else {
		/*
		 * Check if there are more routes to be processed
		 */
		bgp_gr_start_route_select_timer(bgp, afi, safi);
	}
	bgp_evpn_first_routes_selected(bgp);
}

static const char *subqueue2str(enum meta_queue_indexes index)
{
	switch (index) {
	case META_QUEUE_EARLY_ROUTE:
		return "Early Route";
	case META_QUEUE_OTHER_ROUTE:
		return "Other Route";
	case META_QUEUE_EOIU_MARKER:
		return "EOIU Marker";
	}

	return "Unknown";
}

/*
 * Process a node from the Early route subqueue.
 */
static void process_subq_early_route(struct bgp_dest *dest)
{
	struct bgp_table *table = bgp_dest_table(dest);

	if (bgp_debug_bestpath(dest)) {
		struct bgp_debug_vrf dv = bgp_debug_vrf_get(table->bgp);

		zlog_debug("(%s:%u:%u)%pBD dequeued from sub-queue %s", dv.name, dv.id,
			   dv.table_id, dest, subqueue2str(META_QUEUE_EARLY_ROUTE));
	}

	/* note, new DESTs may be added as part of processing */
	bgp_process_main_one(table->bgp, dest, table->afi, table->safi);
	bgp_dest_unlock_node(dest);
	bgp_table_unlock(table);
}

/*
 * Process a node from the other subqueue.
 */
static void process_subq_other_route(struct bgp_dest *dest)
{
	struct bgp_table *table;

	if (CHECK_FLAG(dest->flags, BGP_NODE_MARK)) {
		bgp_gr_mark_turn(dest);
		return;
	}

	table = bgp_dest_table(dest);

	if (bgp_debug_bestpath(dest)) {
		struct bgp_debug_vrf dv = bgp_debug_vrf_get(table->bgp);

		zlog_debug("(%s:%u:%u)%pBD dequeued from sub-queue %s", dv.name, dv.id,
			   dv.table_id, dest, subqueue2str(META_QUEUE_OTHER_ROUTE));
	}

	/* note, new DESTs may be added as part of processing */
	bgp_process_main_one(table->bgp, dest, table->afi, table->safi);
	bgp_dest_unlock_node(dest);
	bgp_table_unlock(table);
}

/*
 * Process a node from the eoiu marker subqueue.
 */
static void process_eoiu_marker(struct bgp_dest *dest)
{
	struct bgp_eoiu_info *info = bgp_dest_get_bgp_eoiu_info(dest);

	if (!info || !info->bgp) {
		flog_err(EC_BGP_INVALID_BGP_INSTANCE,
			 "Unable to retrieve BGP instance, can't process EOIU marker");
		return;
	}

	if (BGP_DEBUG(update, UPDATE_IN))
		zlog_debug("EOIU Marker dequeued from sub-queue %s",
			   subqueue2str(META_QUEUE_EOIU_MARKER));

	bgp_process_main_one(info->bgp, NULL, 0, 0);

	XFREE(MTYPE_BGP_EOIU_MARKER_INFO, info);
	XFREE(MTYPE_BGP_NODE, dest);
}

/*
 * Examine the specified subqueue; process one entry and return 1 if
 * there is a node, return 0 otherwise.
 */
static unsigned int process_subq(struct bgp_dest_queue *subq, enum meta_queue_indexes qindex)
{
	struct bgp_dest *dest = STAILQ_FIRST(subq);

	if (!dest)
		return 0;

	STAILQ_REMOVE_HEAD(subq, pq);
	STAILQ_NEXT(dest, pq) = NULL; /* complete unlink */

	switch (qindex) {
	case META_QUEUE_EARLY_ROUTE:
		process_subq_early_route(dest);
		break;
	case META_QUEUE_OTHER_ROUTE:
		process_subq_other_route(dest);
		break;
	case META_QUEUE_EOIU_MARKER:
		process_eoiu_marker(dest);
	}

	return 1;
}

/* Dispatch the meta queue by picking and processing the next node from
 * a non-empty sub-queue with lowest priority. wq is equal to bgp->process_queue and
 * data is pointed to the meta queue structure.
 */
static wq_item_status meta_queue_process(struct work_queue *dummy, void *data)
{
	struct meta_queue *mq = data;
	struct bgp_select_facts facts = { .now = monotime_ns() };
	uint32_t i;

	/* What is unread can change what is selected here, so it goes first */
	frr_with_mutex (&bm->peer_connection_mtx)
		facts.peers_unread = peer_connection_fifo_count(&bm->connection_fifo) > 10;
	facts.zebra_unread = !mq->wait.runs && bgp_zebra_is_unread();
	if (bgp_select_waits(&mq->wait, &facts))
		return WQ_QUEUE_BLOCKED;

	for (i = 0; i < MQ_SIZE; i++)
		if (process_subq(mq->subq[i], i)) {
			mq->size--;
			break;
		}

	return mq->size ? WQ_REQUEUE : WQ_SUCCESS;
}

static int early_route_meta_queue_add(struct meta_queue *mq, void *data)
{
	enum meta_queue_indexes qindex = META_QUEUE_EARLY_ROUTE;
	struct bgp_dest *dest = data;

	if (bgp_debug_bestpath(dest)) {
		struct bgp_debug_vrf dv = bgp_dest_debug_vrf(dest);

		zlog_debug("(%s:%u:%u)%pBD queued into sub-queue %s", dv.name, dv.id,
			   dv.table_id, dest, subqueue2str(qindex));
	}

	assert(STAILQ_NEXT(dest, pq) == NULL);
	STAILQ_INSERT_TAIL(mq->subq[qindex], dest, pq);
	mq->size++;
	return 0;
}

static int other_route_meta_queue_add(struct meta_queue *mq, void *data)
{
	enum meta_queue_indexes qindex = META_QUEUE_OTHER_ROUTE;
	struct bgp_dest *dest = data;

	if (!CHECK_FLAG(dest->flags, BGP_NODE_MARK) && bgp_debug_bestpath(dest)) {
		struct bgp_debug_vrf dv = bgp_dest_debug_vrf(dest);

		zlog_debug("(%s:%u:%u)%pBD queued into sub-queue %s", dv.name, dv.id,
			   dv.table_id, dest, subqueue2str(qindex));
	}

	assert(STAILQ_NEXT(dest, pq) == NULL);
	STAILQ_INSERT_TAIL(mq->subq[qindex], dest, pq);
	mq->size++;
	return 0;
}

static int eoiu_marker_meta_queue_add(struct meta_queue *mq, void *data)
{
	enum meta_queue_indexes qindex = META_QUEUE_EOIU_MARKER;
	struct bgp_dest *dest = data;

	if (BGP_DEBUG(update, UPDATE_IN))
		zlog_debug("EOIU Marker queued into sub-queue %s", subqueue2str(qindex));

	assert(STAILQ_NEXT(dest, pq) == NULL);
	STAILQ_INSERT_TAIL(mq->subq[qindex], dest, pq);
	mq->size++;
	return 0;
}

static int mq_add_handler(struct bgp *bgp, void *data,
			  int (*mq_add_func)(struct meta_queue *mq, void *data))
{
	if (bgp->process_queue == NULL) {
		flog_err(EC_LIB_DEVELOPMENT, "%s: work_queue does not exist!", __func__);
		return -1;
	}

	if (work_queue_empty(bgp->process_queue)) {
		bgp->mq->wait = (struct bgp_select_wait){};
		work_queue_add(bgp->process_queue, bgp->mq);
	}

	return mq_add_func(bgp->mq, data);
}

int early_route_process(struct bgp *bgp, struct bgp_dest *dest)
{
	if (!dest) {
		flog_err(EC_LIB_DEVELOPMENT, "%s: early route dest is NULL!", __func__);
		return -1;
	}

	return mq_add_handler(bgp, dest, early_route_meta_queue_add);
}

int other_route_process(struct bgp *bgp, struct bgp_dest *dest)
{
	if (!dest) {
		flog_err(EC_LIB_DEVELOPMENT, "%s: other route dest is NULL!", __func__);
		return -1;
	}

	return mq_add_handler(bgp, dest, other_route_meta_queue_add);
}

void bgp_process_mark(struct bgp *bgp, struct bgp_dest *mark)
{
	(void)mq_add_handler(bgp, mark, other_route_meta_queue_add);
}

int eoiu_marker_process(struct bgp *bgp, struct bgp_dest *dest)
{
	if (!dest) {
		flog_err(EC_LIB_DEVELOPMENT, "%s: eoiu marker dest is NULL!", __func__);
		return -1;
	}

	return mq_add_handler(bgp, dest, eoiu_marker_meta_queue_add);
}

/* Create new meta queue.
   A destructor function doesn't seem to be necessary here.
 */
static struct meta_queue *meta_queue_new(void)
{
	struct meta_queue *new;
	uint32_t i;

	new = XCALLOC(MTYPE_BGP_METAQ, sizeof(struct meta_queue));

	for (i = 0; i < MQ_SIZE; i++) {
		new->subq[i] = XCALLOC(MTYPE_BGP_METAQ, sizeof(*(new->subq[i])));
		assert(new->subq[i]);
		STAILQ_INIT(new->subq[i]);
	}

	return new;
}

/*
 * Take back a destination queued for selection: give back the lock on it
 * and the lock on its table that queueing took (bgp_process()) and clear
 * the marks of the queueing, so that a later mark queues it again.
 */
static void bgp_process_dest_cancel(struct bgp_dest *dest)
{
	struct bgp_table *table;

	if (CHECK_FLAG(dest->flags, BGP_NODE_MARK)) {
		bgp_gr_item_free(container_of(dest, struct bgp_gr_item, dest));
		return;
	}

	table = bgp_dest_table(dest);

	UNSET_FLAG(dest->flags, BGP_NODE_PROCESS_SCHEDULED);
	UNSET_FLAG(dest->flags, BGP_NODE_ZEBRA_ANNOUNCE_EARLY);
	bgp_dest_unlock_node(dest);
	bgp_table_unlock(table);
}

/* An end-of-update marker owns itself and nothing else. */
static void bgp_process_marker_cancel(struct bgp_dest *dest)
{
	XFREE(MTYPE_BGP_EOIU_MARKER_INFO, dest->info);
	XFREE(MTYPE_BGP_NODE, dest);
}

/* Take back every item of one sub-queue of mq. */
static void meta_subqueue_cancel(struct meta_queue *mq, enum meta_queue_indexes qindex)
{
	struct bgp_dest_queue *l = mq->subq[qindex];
	struct bgp_dest *dest;

	while (!STAILQ_EMPTY(l)) {
		dest = STAILQ_FIRST(l);
		STAILQ_REMOVE_HEAD(l, pq);
		STAILQ_NEXT(dest, pq) = NULL; /* complete unlink */
		mq->size--;
		switch (qindex) {
		case META_QUEUE_EARLY_ROUTE:
		case META_QUEUE_OTHER_ROUTE:
			bgp_process_dest_cancel(dest);
			break;
		case META_QUEUE_EOIU_MARKER:
			bgp_process_marker_cancel(dest);
			break;
		}
	}
}

/*
 * The end of an instance takes back all the selection work still queued
 * on it: every item gives back what queueing took.
 */
void bgp_process_queue_cancel(struct bgp *bgp)
{
	enum meta_queue_indexes i;

	if (!bgp->mq)
		return;
	for (i = 0; i < MQ_SIZE; i++)
		meta_subqueue_cancel(bgp->mq, i);
	bgp_evpn_first_routes_selected(bgp);
}

void bgp_meta_queue_free(struct meta_queue *mq)
{
	enum meta_queue_indexes i;

	for (i = 0; i < MQ_SIZE; i++) {
		meta_subqueue_cancel(mq, i);
		XFREE(MTYPE_BGP_METAQ, mq->subq[i]);
	}

	XFREE(MTYPE_BGP_METAQ, mq);
}

static void bgp_process_queue_complete(struct work_queue *wq)
{
	update_group_retry_merges(wq->spec.data);
	bgp_evpn_first_routes_selected(wq->spec.data);
}

void bgp_process_queue_init(struct bgp *bgp)
{
	if (!bgp->process_queue) {
		char name[BUFSIZ];

		snprintf(name, BUFSIZ, "process_queue %s", bgp->name_pretty);
		bgp->process_queue = work_queue_new(bm->master, name);
	}

	bgp->process_queue->spec.data = bgp;
	bgp->process_queue->spec.workfunc = &meta_queue_process;
	bgp->process_queue->spec.completion_func = &bgp_process_queue_complete;
	bgp->process_queue->spec.max_retries = 0;
	bgp->process_queue->spec.hold = 50;
	/* Use a higher yield value of 50ms for main queue processing */
	bgp->process_queue->spec.yield = 50 * 1000L;

	bgp->mq = meta_queue_new();
}

#ifdef DEV_BUILD
void bgp_meta_queue_plug(struct bgp *bgp)
{
	bgp->meta_queue_plugged = true;
	work_queue_plug(bgp->process_queue);
}

void bgp_meta_queue_unplug(struct bgp *bgp)
{
	bgp->meta_queue_plugged = false;
	if (!bgp_update_delay_active(bgp))
		work_queue_unplug(bgp->process_queue);
}
#endif

static void bgp_process_internal(struct bgp *bgp, struct bgp_dest *dest,
				 struct bgp_path_info *pi, afi_t afi,
				 safi_t safi, bool early_process)
{
	int ret;

	/*
	 * Indicate that *this* pi is in an unsorted
	 * situation, even if the node is already
	 * scheduled.
	 */
	if (pi)
		bgp_path_info_unsorted(dest, pi);

	/*
	 * The work is the instance's that owns the table of dest, whatever
	 * instance the caller names (a path's peer may be another instance's):
	 * its queue holds it, its end takes it back, its worker selects with it.
	 */
	bgp = bgp_dest_bgp(dest);

	/* already scheduled for processing? */
	if (CHECK_FLAG(dest->flags, BGP_NODE_PROCESS_SCHEDULED)) {
		bgp->node_already_on_queue++;
		return;
	}

	/* If the flag BGP_NODE_SELECT_DEFER is set, do not add route to
	 * the workqueue
	 */
	if (CHECK_FLAG(dest->flags, BGP_NODE_SELECT_DEFER)) {
		bgp->node_deferred_on_queue++;
		bgp_evpn_type5_dest_deferred(bgp, afi, safi, dest, pi);
		return;
	}

	if (CHECK_FLAG(dest->flags, BGP_NODE_NHT_RESOLVED_NODE)) {
		if (BGP_DEBUG(update, UPDATE_OUT)) {
			struct bgp_debug_vrf dv = bgp_dest_debug_vrf(dest);

			zlog_debug("Early route processing triggered by NHT for route (%s:%u:%u)%pBD",
				   dv.name, dv.id, dv.table_id, dest);
		}
		early_process = true;
	}

	if (early_process)
		ret = early_route_process(bgp, dest);
	else
		ret = other_route_process(bgp, dest);

	/* Take the queue's references only once dest is actually enqueued. */
	if (ret < 0)
		return;

	/* all unlocked in process_subq_xxx functions */
	bgp_table_lock(bgp_dest_table(dest));

	SET_FLAG(dest->flags, BGP_NODE_PROCESS_SCHEDULED);
	bgp_dest_lock_node(dest);

	if (early_process)
		SET_FLAG(dest->flags, BGP_NODE_ZEBRA_ANNOUNCE_EARLY);
	else
		UNSET_FLAG(dest->flags, BGP_NODE_ZEBRA_ANNOUNCE_EARLY);
}

void bgp_process(struct bgp *bgp, struct bgp_dest *dest,
		 struct bgp_path_info *pi, afi_t afi, safi_t safi)
{
	bgp_process_internal(bgp, dest, pi, afi, safi, false);
}

void bgp_process_early(struct bgp *bgp, struct bgp_dest *dest,
		       struct bgp_path_info *pi, afi_t afi, safi_t safi)
{
	bgp_process_internal(bgp, dest, pi, afi, safi, true);
}

void bgp_add_eoiu_mark(struct bgp *bgp)
{
	/*
	 * Create a dummy dest as the meta queue expects all its elements to be
	 * dest's
	 */
	struct bgp_dest *dummy_dest = XCALLOC(MTYPE_BGP_NODE, sizeof(struct bgp_dest));

	struct bgp_eoiu_info *eoiu_info = XCALLOC(MTYPE_BGP_EOIU_MARKER_INFO,
						  sizeof(struct bgp_eoiu_info));
	eoiu_info->bgp = bgp;

	bgp_dest_set_bgp_eoiu_info(dummy_dest, eoiu_info);
	eoiu_marker_process(bgp, dummy_dest);
}

static void bgp_maximum_prefix_restart_timer(struct event *event)
{
	struct peer_connection *connection = EVENT_ARG(event);
	struct peer *peer = connection->peer;

	if (bgp_debug_neighbor_events(peer))
		zlog_debug(
			"%s Maximum-prefix restart timer expired, restore peering",
			peer->host);

	if ((peer_clear(peer, NULL) < 0) && bgp_debug_neighbor_events(peer))
		zlog_debug("%s: %s peer_clear failed", __func__, peer->host);
}

/*
 * Whether the route of peer stored as ain at dest has a path in the RIB
 * that the prefix count holds (BGP_PATH_COUNTED): the same peer and
 * ADD-PATH ID.
 */
static bool bgp_adj_in_counted(struct bgp_dest *dest, const struct bgp_adj_in *ain)
{
	struct bgp_path_info *pi;

	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (pi->peer == ain->peer && pi->addpath_rx_id == ain->addpath_rx_id &&
		    CHECK_FLAG(pi->flags, BGP_PATH_COUNTED))
			return true;
	return false;
}

/*
 * One table of routes, the one of an RD for the families of RDs. A stored
 * route whose path the prefix count holds is not counted again: its path
 * stays counted until the policy result of its stored attributes reaches
 * the RIB (an accepted route replaced by a rejected one is checked before
 * its old path goes, a policy change before the replay that applies it).
 */
static uint32_t bgp_filtered_routes_count_table(struct peer *peer, afi_t afi, safi_t safi,
						struct bgp_table *table)
{
	uint32_t count = 0;
	struct bgp_dest *dest;
	struct bgp_adj_in *ain;
	struct attr attr = {};

	for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest)) {
		for (ain = dest->adj_in; ain; ain = ain->next) {
			/* Only this peer's routes count against its limit */
			if (ain->peer != peer || bgp_adj_in_counted(dest, ain))
				continue;

			bgp_attr_working_copy(&attr, ain->attr);
			if (bgp_input_policy_denies(peer, dest, ain, &attr, afi, safi, NULL))
				count++;
			bgp_attr_working_copy_drop(&attr);
		}
	}

	return count;
}

/*
 * The routes of peer in afi, safi that its inbound policy rejects, from
 * what is stored before it (adj-in). The families of RDs keep them one
 * level below the table of the family, in the table of each RD (as the
 * replay walks them, bgp_soft_reconfig_in()).
 */
static uint32_t bgp_filtered_routes_count(struct peer *peer, afi_t afi, safi_t safi)
{
	struct bgp_table *table = peer->bgp->rib[afi][bgp_rib_safi(safi)];
	struct bgp_table *rd_table;
	struct bgp_rd_iter rd_it;
	uint32_t count = 0;

	if (!bgp_table_rd_root(table))
		return bgp_filtered_routes_count_table(peer, afi, safi, table);

	for (rd_table = bgp_rd_first(&rd_it, table); rd_table; rd_table = bgp_rd_next(&rd_it))
		count += bgp_filtered_routes_count_table(peer, afi, safi, rd_table);
	return count;
}

bool bgp_maximum_prefix_overflow(struct peer *peer, afi_t afi, safi_t safi,
				 int always)
{
	iana_afi_t pkt_afi;
	iana_safi_t pkt_safi;
	/* the prefix count of the wire family is the one of its RIB */
	safi_t pfx_rcd_safi = bgp_rib_safi(safi);
	uint32_t pcount;
	struct peer_connection *connection = peer->connection;

	if (!CHECK_FLAG(peer->af_flags[afi][safi], PEER_FLAG_MAX_PREFIX))
		return false;

	/*
	 * An inbound replay runs: every check waits for its end, also one a
	 * later commit asks for (always), as the old routes are still counted.
	 * The end of the replay checks with the limit then in force
	 * (bgp_maximum_prefix_defer_end()).
	 */
	if (CHECK_FLAG(peer->af_sflags[afi][safi], PEER_STATUS_PREFIX_DEFERRED))
		return false;

	/* the count, with the rejected routes walked only where a check runs */
	pcount = peer->pcount[afi][pfx_rcd_safi];
	if (CHECK_FLAG(peer->af_flags[afi][safi], PEER_FLAG_MAX_PREFIX_FORCE))
		pcount += bgp_filtered_routes_count(peer, afi, safi);

	if (pcount > peer->pmax[afi][safi]) {
		if (CHECK_FLAG(peer->af_sflags[afi][safi],
			       PEER_STATUS_PREFIX_LIMIT)
		    && !always)
			return false;

		zlog_info(
			"%%MAXPFXEXCEED: No. of %s prefix received from %pBP %u exceed, limit %u",
			get_afi_safi_str(afi, safi, false), peer, pcount,
			peer->pmax[afi][safi]);
		SET_FLAG(peer->af_sflags[afi][safi], PEER_STATUS_PREFIX_LIMIT);

		if (CHECK_FLAG(peer->af_flags[afi][safi],
			       PEER_FLAG_MAX_PREFIX_WARNING))
			return false;

		/* Convert AFI, SAFI to values for packet. */
		pkt_afi = afi_int2iana(afi);
		pkt_safi = safi_int2iana(safi);
		{
			uint8_t ndata[7];

			ndata[0] = (pkt_afi >> 8);
			ndata[1] = pkt_afi;
			ndata[2] = pkt_safi;
			ndata[3] = (peer->pmax[afi][safi] >> 24);
			ndata[4] = (peer->pmax[afi][safi] >> 16);
			ndata[5] = (peer->pmax[afi][safi] >> 8);
			ndata[6] = (peer->pmax[afi][safi]);

			SET_FLAG(peer->sflags, PEER_STATUS_PREFIX_OVERFLOW);
			/* the owner of the overflow (bgpd.h) */
			peer->pmax_overflow_afi = afi;
			peer->pmax_overflow_safi = safi;
			bgp_notify_send_with_data(connection, BGP_NOTIFY_CEASE,
						  BGP_NOTIFY_CEASE_MAX_PREFIX,
						  ndata, 7);
		}

		/* Dynamic peers will just close their connection. */
		if (peer_dynamic_neighbor(peer))
			return true;

		/* restart timer start */
		if (peer->pmax_restart[afi][safi]) {
			peer->v_pmax_restart =
				peer->pmax_restart[afi][safi] * 60;

			if (bgp_debug_neighbor_events(peer))
				zlog_debug(
					"%pBP Maximum-prefix restart timer started for %d secs",
					peer, peer->v_pmax_restart);

			BGP_TIMER_ON(connection->t_pmax_restart,
				     bgp_maximum_prefix_restart_timer,
				     peer->v_pmax_restart);
		}

		return true;
	} else
		UNSET_FLAG(peer->af_sflags[afi][safi],
			   PEER_STATUS_PREFIX_LIMIT);

	if (pcount
	    > ((uint64_t)peer->pmax[afi][safi] * peer->pmax_threshold[afi][safi] / 100)) {
		if (CHECK_FLAG(peer->af_sflags[afi][safi],
			       PEER_STATUS_PREFIX_THRESHOLD)
		    && !always)
			return false;

		zlog_info(
			"%%MAXPFX: No. of %s prefix received from %pBP reaches %u, max %u",
			get_afi_safi_str(afi, safi, false), peer, pcount,
			peer->pmax[afi][safi]);
		SET_FLAG(peer->af_sflags[afi][safi],
			 PEER_STATUS_PREFIX_THRESHOLD);
	} else
		UNSET_FLAG(peer->af_sflags[afi][safi],
			   PEER_STATUS_PREFIX_THRESHOLD);
	return false;
}

/*
 * The wait is kept on the wire family whose routes the replay runs: of
 * unicast and labeled unicast, the one the peer has (bgp_peer_rx_safi()),
 * whichever of the two a setting was written in. The end of the walk of
 * the unicast RIB names it the same way.
 */
static safi_t prefix_wait_safi(const struct peer *peer, afi_t afi, safi_t safi)
{
	return bgp_peer_rx_safi(peer, afi, bgp_rib_safi(safi));
}

void bgp_maximum_prefix_defer(struct peer *peer, afi_t afi, safi_t safi)
{
	safi = prefix_wait_safi(peer, afi, safi);
	SET_FLAG(peer->af_sflags[afi][safi], PEER_STATUS_PREFIX_DEFERRED);
}

void bgp_maximum_prefix_defer_end(struct peer *peer, afi_t afi, safi_t safi)
{
	safi = prefix_wait_safi(peer, afi, safi);
	if (!CHECK_FLAG(peer->af_sflags[afi][safi], PEER_STATUS_PREFIX_DEFERRED))
		return;
	UNSET_FLAG(peer->af_sflags[afi][safi], PEER_STATUS_PREFIX_DEFERRED);
	if (peer_established(peer->connection) && peer->afc[afi][safi])
		bgp_maximum_prefix_overflow(peer, afi, safi, 1);
}

/*
 * A route the inbound policy rejected at its arrival: where the limit
 * counts rejected routes (force), those stored before the policy count
 * (bgp_filtered_routes_count()), so the check runs as for an accepted one.
 */
static void bgp_maximum_prefix_rejected_check(struct peer *peer, afi_t afi, safi_t safi)
{
	if (CHECK_FLAG(peer->af_flags[afi][safi], PEER_FLAG_MAX_PREFIX_FORCE))
		bgp_maximum_prefix_overflow(peer, afi, safi, 0);
}

/*
 * A path that was withdrawn but is still attached to its dest (flagged
 * BGP_PATH_REMOVED and not reaped yet, or kept as a BGP_PATH_HISTORY entry
 * by dampening) is not part of the peer's prefix count. When an UPDATE
 * brings it back (bgp_path_info_restore() or bgp_damp_update()), it is
 * counted again, so it has to pass the same maximum-prefix check as a new
 * path would.
 */
static bool bgp_maximum_prefix_overflow_recount(struct peer *peer, afi_t afi, safi_t safi,
						bool recount)
{
	return recount && bgp_maximum_prefix_overflow(peer, afi, safi, 0);
}

/* An update that changes the extended communities of a path, for a debug and a trace. */
static void bgp_update_extcomm_log(struct peer *peer, const struct prefix *p,
				   const struct attr *was, const struct attr *now)
{
	struct ecommunity *old_ecom = bgp_attr_exists(was, BGP_ATTR_EXT_COMMUNITIES)
					      ? bgp_attr_get_ecommunity(was)
					      : NULL;
	struct ecommunity *new_ecom = bgp_attr_exists(now, BGP_ATTR_EXT_COMMUNITIES)
					      ? bgp_attr_get_ecommunity(now)
					      : NULL;

	if (!old_ecom || (new_ecom && ecommunity_cmp(old_ecom, new_ecom)))
		return;
	if (unlikely(bgp_debug_update(peer, p, NULL, 1)))
		zlog_debug("Change in EXT-COMM, existing %s new %s", ecommunity_str(old_ecom),
			   new_ecom ? ecommunity_str(new_ecom) : "none");
	frrtrace(2, frr_bgp, upd_extcomm_change, ecommunity_str(old_ecom),
		 new_ecom ? ecommunity_str(new_ecom) : "none");
}

/* Unconditionally remove the route from the RIB, without taking
 * damping into consideration (eg, because the session went down)
 */
void bgp_rib_remove(struct bgp_dest *dest, struct bgp_path_info *pi,
		    struct peer *peer, afi_t afi, safi_t safi)
{
	/* the counts are of the instance that owns the table, not the peer's */
	struct bgp *bgp = bgp_dest_bgp(dest);
	bool delete_route = false;

	/*
	 * The copies of an EVPN route end first, while the route is still valid:
	 * the withdrawal of a host that goes ahead of a deferred selection reads
	 * there that the leaf itself took the route back.
	 */
	if (safi == SAFI_EVPN)
		bgp_evpn_import_pass(pi, EVPN_IMPORT_END, evpn_import_everywhere);

	/* Skip for HISTORY routes: bgp_damp_info_free handles the eventual RIB cleanup. */
	if (!CHECK_FLAG(pi->flags, BGP_PATH_HISTORY)) {
		/*
		 * If the selected path is removed, reset BGP_NODE_SELECT_DEFER
		 * flag. The deferral of graceful restart is decided before the
		 * removal queues dest (it reads neither BGP_PATH_REMOVED nor
		 * BGP_PATH_VALID).
		 */
		if (bgp_path_is_selected(pi))
			delete_route = true;
		else if (bgp_dest_set_defer_flag(dest, true) < 0)
			delete_route = true;
		if (delete_route)
			bgp_dest_defer_end(dest);
		bgp_path_info_mark_for_delete(dest, pi); /* keep historical info */
	}

	hook_call(bgp_process, peer->bgp, afi, safi, dest, peer, true);
	bgp_process(bgp, dest, pi, afi, safi);
}

/*
 * What was made of pi, a path of a neighbor, ends: its prefix in BGP-LS, its
 * export to the VPN or its imports. The copies of an EVPN route end where it is
 * removed (bgp_rib_remove()).
 */
static void bgp_received_path_made_end(struct bgp_path_info *pi)
{
	struct bgp_dest *dest = pi->net;
	const struct bgp_table *table = bgp_dest_table(dest);

	bgp_ls_withdraw_bgp_prefix(table->bgp, table->afi, table->safi, dest, pi);
	if (table->safi == SAFI_UNICAST && table->bgp->inst_type != BGP_INSTANCE_TYPE_VIEW)
		vpn_leak_from_vrf_withdraw(bgp_get_default(), table->bgp, pi);
	if (table->safi == SAFI_MPLS_VPN && table->bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT)
		vpn_leak_to_vrf_withdraw(pi);
}

void bgp_received_path_end(struct bgp_path_info *pi)
{
	const struct bgp_table *table = bgp_dest_table(pi->net);

	bgp_received_path_made_end(pi);
	bgp_rib_remove(pi->net, pi, pi->peer, table->afi, table->safi);
}

static void bgp_rib_withdraw(struct bgp_dest *dest, struct bgp_path_info *pi, struct peer *peer,
			     afi_t afi, safi_t safi)
{
	/* apply dampening, if result is suppressed, we'll be retaining
	 * the bgp_path_info in the RIB for historical reference.
	 */
	if (peer->sort == BGP_PEER_EBGP) {
		if (get_active_bdc_from_pi(pi, afi, safi)) {
			if (bgp_damp_withdraw(pi, dest, afi, safi, 0) == BGP_DAMP_SUPPRESSED) {
				/* kept as history: the source of nothing */
				bgp_received_path_made_end(pi);
				return;
			}
		}
	}

	bgp_received_path_end(pi);
}

struct bgp_path_info *info_make(int type, int sub_type, unsigned short instance,
				struct peer *peer, struct attr *attr,
				struct bgp_dest *dest)
{
	struct bgp_path_info *new;

	/* Make new BGP info. */
	new = XCALLOC(MTYPE_BGP_ROUTE, sizeof(struct bgp_path_info));
	new->type = type;
	new->instance = instance;
	new->sub_type = sub_type;
	new->peer = peer;
	bgp_path_info_attr_init(new, attr);
	new->uptime = monotime(NULL);
	new->net = dest;
	return new;
}

/*
 * Whether the next hop in attr, that of an update, can be none. The path that
 * the update is for can be on an entry, which is still that of its next hop
 * before: attr alone is asked. bgp_path_nht_usable() asks about a stored path.
 */
bool bgp_update_martian_nexthop(struct bgp *bgp, afi_t afi, safi_t safi,
				uint8_t type, uint8_t stype, struct attr *attr,
				struct bgp_dest *dest)
{
	struct prefix address = {};

	/* If `bgp allow-martian-nexthop` is turned on, return next-hop
	 * as good.
	 */
	if (bgp->allow_martian)
		return false;

	/*
	 * Only validated for unicast and multicast currently.
	 * Also valid for EVPN where the nexthop is an IP address.
	 * If we are a bgp static route being checked then there is
	 * no need to check to see if the nexthop is martian as
	 * that it should be ok.
	 */
	if ((type == ZEBRA_ROUTE_BGP && stype == BGP_ROUTE_STATIC) ||
	    (safi != SAFI_UNICAST && safi != SAFI_MULTICAST && safi != SAFI_EVPN))
		return false;

	/*
	 * An IPv6 prefix can come with the next hop 0.0.0.0 beside its own: the
	 * one of MP_REACH_NLRI counts where there is one.
	 *
	 * Note: For IPv6 nexthops, we only validate the global (1st) nexthop;
	 * there is code in bgp_attr.c to ignore the link-local (2nd) nexthop if
	 * it is not an IPv6 link-local address.
	 *
	 * If we receive an UPDATE with nexthop length set to 32 bytes
	 * we shouldn't discard an UPDATE if it's set to (::).
	 * The link-local (2nd) is validated along the code path later.
	 */
	switch (attr->mp_nexthop_len) {
	case 0:
		if (!bgp_attr_exists(attr, BGP_ATTR_NEXT_HOP))
			return false;
		address.u.prefix4 = attr->nexthop;
		break;
	case BGP_ATTR_NHLEN_IPV4:
	case BGP_ATTR_NHLEN_VPNV4:
		address.u.prefix4 = attr->mp_nexthop_global_in;
		break;
	case BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL:
		if (IN6_IS_ADDR_UNSPECIFIED(&attr->mp_nexthop_global))
			return false;
		fallthrough;
	case BGP_ATTR_NHLEN_IPV6_GLOBAL:
	case BGP_ATTR_NHLEN_VPNV6_GLOBAL:
		if (IS_MAPPED_IPV6(&attr->mp_nexthop_global)) {
			/* an IPv6 route over IPv4 */
			ipv4_mapped_ipv6_to_ipv4(&attr->mp_nexthop_global, &address.u.prefix4);
			break;
		}
		address.family = AF_INET6;
		address.prefixlen = IPV6_MAX_BITLEN;
		address.u.prefix6 = attr->mp_nexthop_global;
		return bgp_nexthop_is_martian(bgp, &address, afi == AFI_L2VPN);
	default:
		return true;
	}
	address.family = AF_INET;
	address.prefixlen = IPV4_MAX_BITLEN;
	return bgp_nexthop_is_martian(bgp, &address, afi == AFI_L2VPN);
}

static void bgp_attr_add_no_export_community(struct attr *attr)
{
	struct community *old;
	struct community *new;
	struct community *merge;
	struct community *no_export;

	old = bgp_attr_get_community(attr);
	no_export = community_str2com("no-export");

	assert(no_export);

	if (old) {
		merge = community_merge(community_dup(old), no_export);

		if (!old->refcnt)
			community_free(&old);

		new = community_uniq_sort(merge);
		community_free(&merge);
	} else {
		new = community_dup(no_export);
	}

	community_free(&no_export);

	bgp_attr_set_community(attr, new);
}

/*
 * What of the condition of accept-own (RFC 7611, section 2.1) can end while a
 * VPN route of peer is stored: the peer is configured for it, and a VRF
 * instance that does not end exports one of the route-targets. Receipt asks it
 * of the route as sent; the prune (vpn_leak_no_retain()) and the release of a
 * leak hold ask it of a stored route, so a route stays only while receipt would
 * admit it. That the route came with ACCEPT_OWN is known since its receipt
 * (BGP_PATH_ACCEPT_OWN).
 */
bool bgp_accept_own_eligible(struct peer *peer, afi_t afi, struct attr *attr)
{
	struct listnode *node, *nnode;
	struct bgp *bgp;

	/* Processing of the ACCEPT_OWN community is enabled by configuration */
	if (!CHECK_FLAG(peer->af_flags[afi][SAFI_MPLS_VPN], PEER_FLAG_ACCEPT_OWN))
		return false;

	/* The route in question is targeted to one or more destination VRFs
	 * on the router (as determined by inspecting the Route Target(s)).
	 */
	for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, bgp)) {
		if (bgp->inst_type != BGP_INSTANCE_TYPE_VRF)
			continue;
		/* an instance that ends exports nothing */
		if (CHECK_FLAG(bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS))
			continue;

		if (ecommunity_include(bgp->vpn_policy[afi].rtlist[BGP_VPN_POLICY_DIR_TOVPN],
				       bgp_attr_get_ecommunity(attr)))
			return true;
	}

	return false;
}

static bool bgp_accept_own(struct peer *peer, afi_t afi, safi_t safi, struct attr *attr,
			   const struct prefix *prefix, int *sub_type)
{
	if (safi != SAFI_MPLS_VPN)
		return false;

	/* The route in question carries the ACCEPT_OWN community */
	if (!bgp_attr_exists(attr, BGP_ATTR_COMMUNITIES) ||
	    !community_include(bgp_attr_get_community(attr), COMMUNITY_ACCEPT_OWN))
		return false;

	if (!bgp_accept_own_eligible(peer, afi, attr))
		return false;

	if (bgp_debug_update(peer, prefix, NULL, 1))
		zlog_debug("%pBP prefix %pFX has ORIGINATOR_ID, but it's accepted due to ACCEPT_OWN",
			   peer, prefix);

	/* Treat this route as imported, because it's leaked
	 * already from another VRF, and we got an updated
	 * version from route-reflector with ACCEPT_OWN
	 * community.
	 */
	*sub_type = BGP_ROUTE_IMPORTED;

	return true;
}

/*
 * The path a peer's route is stored as. Its identity is the peer, the type
 * and the path id: the subtype is what the admission made of the route,
 * not part of what the peer sent. bgp_accept_own() stores a route of the
 * VPN family as BGP_ROUTE_IMPORTED, and every later receipt, replay (the
 * Adj-RIB-In or a ROUTE-REFRESH) and withdrawal of it arrives as
 * BGP_ROUTE_NORMAL, whatever the earlier admission decided. So a received
 * route is looked up under both subtypes the admission can give it: what
 * was stored decides what a cleanup removes, never the decision of now.
 */
/*
 * The path stored under exactly this subtype, removed or not. The table's hash
 * has the received paths alone (bgp_path_is_hashed()).
 */
static struct bgp_path_info *bgp_received_path_get(struct bgp_dest *dest, struct peer *peer,
						   int type, int sub_type, uint32_t addpath_id)
{
	struct bgp_table *table = bgp_dest_table(dest);
	struct bgp_path_info lookup = { .net = dest,
					.peer = peer,
					.type = type,
					.sub_type = sub_type,
					.addpath_rx_id = addpath_id };

	return bgp_pi_hash_find(&table->pi_hash, &lookup);
}

/*
 * A change of the subtype leaves two paths of the route stored until the
 * best-path run reaps the removed one: the path the route was stored as before
 * (BGP_PATH_REMOVED) and the path it is stored as now. The route is the live
 * one, whichever subtype it has: a withdrawal or receipt that came before the
 * reap acts on it, never on the removed one again (else NORMAL, then IMPORTED,
 * then the withdrawal would leave the imported path and its imports). Neither
 * live: the one stored under sub_type first, which a receipt restores.
 */
static struct bgp_path_info *bgp_received_path_find(struct bgp_dest *dest, struct peer *peer,
						    int type, int sub_type, uint32_t addpath_id)
{
	struct bgp_table *table = bgp_dest_table(dest);
	struct bgp_path_info *pi, *other;

	pi = bgp_received_path_get(dest, peer, type, sub_type, addpath_id);
	if (type != ZEBRA_ROUTE_BGP || sub_type != BGP_ROUTE_NORMAL || table->safi != SAFI_MPLS_VPN)
		return pi;
	other = bgp_received_path_get(dest, peer, type, BGP_ROUTE_IMPORTED, addpath_id);
	if (!pi || (other && CHECK_FLAG(pi->flags, BGP_PATH_REMOVED) &&
		    !CHECK_FLAG(other->flags, BGP_PATH_REMOVED)))
		return other;
	return pi;
}

/* pi stays after its session, or over a refresh, until its neighbor sends it again */
static void bgp_path_stale_begin(struct bgp_dest *dest, struct bgp_path_info *pi)
{
	const struct bgp_table *table = bgp_dest_table(dest);

	bgp_path_info_set_flag(dest, pi, BGP_PATH_STALE);
	if (bgp_peer_restart_keeps(pi->peer, table->afi, table->safi))
		bgp_path_info_note_set(pi, BGP_PATH_RESTART_KEPT);
}

/* The neighbor has sent it */
static void bgp_path_stale_end(struct bgp_dest *dest, struct bgp_path_info *pi)
{
	bgp_path_info_unset_flag(dest, pi, BGP_PATH_STALE);
	bgp_path_info_note_unset(pi, BGP_PATH_RESTART_KEPT);
	bgp_dest_set_defer_flag(dest, false);
}

bool bgp_path_encapsulation_accepted(const struct bgp_path_info *pi)
{
	const struct bgp_table *table = bgp_dest_table(pi->net);
	struct peer *peer = pi->peer;
	bool srv6, mpls;

	if (table->safi != SAFI_MPLS_VPN || pi->sub_type == BGP_ROUTE_IMPORTED ||
	    peer->bgp->peer_self == peer)
		return true;
	srv6 = peergroup_af_flag_check(peer, table->afi, SAFI_MPLS_VPN,
				       PEER_FLAG_CONFIG_ENCAPSULATION_SRV6);
	mpls = peergroup_af_flag_check(peer, table->afi, SAFI_MPLS_VPN,
				       PEER_FLAG_CONFIG_ENCAPSULATION_MPLS);
	if (bgp_attr_get_srv6_l3service(pi->attr) || bgp_attr_get_srv6_vpn(pi->attr))
		return srv6 || !mpls;
	return mpls || !srv6;
}

/*
 * The path pi of peer is valid by its next hop and, a received VPN route, by its
 * encapsulation.
 */
void bgp_update_check_valid_flags(struct peer *peer, struct bgp_dest *dest, afi_t afi, safi_t safi,
				  struct bgp_path_info *pi)
{
	const struct bgp_path_nht_result nht = bgp_path_nht_sync(pi);

	if (!nht.says)
		return;
	if (!nht.valid) {
		if (BGP_DEBUG(nht, NHT))
			zlog_debug("%s: NH unresolved for %pBD pi %p flags 0x%x", __func__, dest,
				   pi, pi->flags);
		bgp_path_info_unset_flag(dest, pi, BGP_PATH_VALID);
		return;
	}
	if (bgp_path_encapsulation_accepted(pi))
		bgp_path_info_set_flag(dest, pi, BGP_PATH_VALID);
	else
		bgp_path_info_unset_flag(dest, pi, BGP_PATH_VALID);
}

/*
 * Store a received EVPN route with its overlay, a gateway IP or an ESI, that
 * stays the caller's. attr, the attributes of the UPDATE, has none.
 */
static void bgp_adj_in_set_overlay(struct bgp_dest *dest, struct peer *peer, struct attr *attr,
				   const struct bgp_route_evpn *evpn, uint32_t addpath_id,
				   struct bgp_labels *labels)
{
	struct bgp_route_evpn *overlay = XMALLOC(MTYPE_BGP_EVPN_OVERLAY, sizeof(*overlay));
	struct attr stored;

	*overlay = *evpn;
	bgp_attr_dup_into(&stored, attr);
	bgp_attr_set_evpn_overlay(&stored, overlay);

	bgp_adj_in_set(dest, peer, &stored, addpath_id, labels);
	/* what was not interned: the route is stored like this already */
	bgp_attr_flush(&stored);
}

void bgp_update(struct peer *peer, const struct prefix *p, uint32_t addpath_id,
		struct attr *attr, afi_t afi, safi_t safi, int type,
		int sub_type, struct prefix_rd *prd, mpls_label_t *label,
		uint8_t num_labels, int soft_reconfig,
		struct bgp_route_evpn *evpn,
		struct bgp_unreach_nlri *unreach)
{
	int ret;
	struct bgp_dest *dest;
	struct bgp *bgp;
	struct attr new_attr = {};
	struct attr *attr_new;
	struct bgp_path_info *pi;
	struct bgp_path_info *new = NULL;
	const char *reason;
	char pfx_buf[BGP_PRD_PATH_STRLEN];
	bool force_evpn_import = false;
	safi_t orig_safi = safi;
	struct bgp_labels bgp_labels = {};
	struct bgp_path_info_extra rmap_extra = {};
	struct bgp_path_info rmap_bpi = { .extra = &rmap_extra };
	struct bgp_route_evpn *p_evpn = evpn;
	uint8_t i;

	if (frrtrace_enabled(frr_bgp, process_update)) {
		char pfxprint[PREFIX2STR_BUFFER] = { 0 };

		prefix2str(p, pfxprint, sizeof(pfxprint));
		frrtrace(6, frr_bgp, process_update, peer, pfxprint, addpath_id,
			 afi, safi, attr);
	}

	int same_attr = 0;
	bool labels_changed;
	bool prepended;
	struct own_as_answer own_as_answer;

	bgp_update_rx_note_prefix(peer, p);

	/*
	 * A maximum-prefix limit ended the session (never one that only
	 * warns), and what was read before that is still handled: the neighbor
	 * gets no route any more, in no family. Withdrawals are taken, and a
	 * replay of stored routes is none of the neighbor's.
	 */
	if (!soft_reconfig && CHECK_FLAG(peer->sflags, PEER_STATUS_PREFIX_OVERFLOW)) {
		if (p_evpn)
			evpn_overlay_free(p_evpn);
		return;
	}

	/*
	 * The RIB of the wire family (bgp_rib_safi()): from here on safi is
	 * the RIB's, and a setting read with it is one of the slot of the
	 * RIB (bgp_cfg_safi(BGP_CFG_RX_PATH)); what the neighbor has set for
	 * the wire family is read with orig_safi.
	 */
	safi = bgp_rib_safi(orig_safi);

	bgp = peer->bgp;
	dest = bgp_afi_node_get(bgp->rib[afi][safi], afi, safi, p, prd);

	if (num_labels &&
	    ((afi == AFI_L2VPN && safi == SAFI_EVPN) || bgp_is_valid_label(&label[0]))) {
		bgp_labels.num_labels = num_labels;
		for (i = 0; i < bgp_labels.num_labels; i++)
			bgp_labels.label[i] = label[i];
	}

	/*
	 * When the peer's Adj-RIB-In is maintained (soft reconfiguration or
	 * BMP pre-policy monitoring), record the input route in it.
	 */
	if (!soft_reconfig && bgp_adj_in_needed(peer, afi, orig_safi) && peer != bgp->peer_self) {
		/*
		 * attr belongs to every route of the UPDATE, the EVPN overlay
		 * to this one: the stored attributes are a copy with it.
		 */
		if (evpn && afi == AFI_L2VPN)
			bgp_adj_in_set_overlay(dest, peer, attr, evpn, addpath_id, &bgp_labels);
		else
			bgp_adj_in_set(dest, peer, attr, addpath_id, &bgp_labels);
	}

	/*
	 * The previously received route: stored under
	 * the subtype its admission gave it (bgp_received_path_find()).
	 */
	pi = bgp_received_path_find(dest, peer, type, sub_type, addpath_id);

	/* An AS of this router in the path, more often than its setting allows. */
	switch (bgp_own_as_receipt(peer, afi, safi, dest, attr, &bgp_labels,
				   afi == AFI_L2VPN ? evpn : NULL, &own_as_answer)) {
	case OWN_AS_ACCEPTED:
		break;
	case OWN_AS_REFUSED:
		peer->stat_pfx_aspath_loop++;
		reason = "as-path contains our own AS;";
		goto filtered;
	case OWN_AS_REFUSED_CONFED:
		peer->stat_pfx_aspath_loop++;
		reason = "as-path contains our own confed AS;";
		goto filtered;
	}

	/* Route reflector originator ID check. If ACCEPT_OWN mechanism is
	 * enabled, then take care of that too.
	 */
	bool accept_own = false;

	if (bgp_attr_exists(attr, BGP_ATTR_ORIGINATOR_ID) &&
	    IPV4_ADDR_SAME(&bgp->router_id, &attr->originator_id)) {
		accept_own =
			bgp_accept_own(peer, afi, safi, attr, p, &sub_type);
		if (!accept_own) {
			peer->stat_pfx_originator_loop++;
			reason = "originator is us;";
			goto filtered;
		}
	}

	/*
	 * The stored path was admitted under the other
	 * subtype (ACCEPT_OWN applied then and not now, or the reverse): it is
	 * another path. It goes with its imports, and the route is stored anew
	 * under the subtype decided now.
	 */
	if (pi && pi->sub_type != sub_type) {
		if (!CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
			bgp_received_path_end(pi);
		/*
		 * the path still stored under the
		 * subtype of now (removed, not reaped yet) is restored below,
		 * never stored a second time beside itself
		 */
		pi = bgp_received_path_get(dest, peer, type, sub_type, addpath_id);
	}

	/* Route reflector cluster ID check.  */
	if (bgp_cluster_filter(peer, attr)) {
		peer->stat_pfx_cluster_loop++;
		reason = "reflected from the same cluster;";
		goto filtered;
	}

	/* RFC 8212 to prevent route leaks.
	 * This specification intends to improve this situation by requiring the
	 * explicit configuration of both BGP Import and Export Policies for any
	 * External BGP (EBGP) session such as customers, peers, or
	 * confederation boundaries for all enabled address families. Through
	 * codification of the aforementioned requirement, operators will
	 * benefit from consistent behavior across different BGP
	 * implementations.
	 */
	if (bgp_input_policy_missing(peer, afi, orig_safi)) {
		reason = "inbound policy missing";
		if (monotime_since(&bgp->ebgprequirespolicywarning, NULL) > FIFTEENMINUTE2USEC ||
		    bgp->ebgprequirespolicywarning.tv_sec == 0) {
			zlog_warn("%pBP rcvd UPDATE EBGP inbound policy not properly setup, please configure in order for your peering to work correctly",
				  peer);
			monotime(&bgp->ebgprequirespolicywarning);
		}
		bgp_maximum_prefix_rejected_check(peer, afi, orig_safi);
		goto filtered;
	}

	/* Do not accept a host route that matches a local address. */
	if (((safi == SAFI_UNICAST) || (safi == SAFI_LABELED_UNICAST)) && is_host_route(p)) {
		if (bgp_hostroute_self(bgp, p)) {
			reason = "host route matches a local address";
			goto filtered;
		}
	}

	/* Apply incoming filter.  */
	if (bgp_input_filter(peer, p, attr, afi, orig_safi) == FILTER_DENY) {
		peer->stat_pfx_filter++;
		reason = "filter;";
		bgp_maximum_prefix_rejected_check(peer, afi, orig_safi);
		goto filtered;
	}

	/* If the route has Node Target Extended Communities, check
	 * if it's allowed to be installed locally.
	 */
	if (bgp_attr_exists(attr, BGP_ATTR_EXT_COMMUNITIES)) {
		struct ecommunity *ecomm = bgp_attr_get_ecommunity(attr);

		if (ecommunity_has_node_target(ecomm) &&
		    !ecommunity_node_target_match(ecomm, &peer->local_id)) {
			reason =
				"Node-Target Extended Communities do not contain own BGP Identifier;";
			goto filtered;
		}
	}

	/* draft-ietf-idr-deprecate-as-set-confed-set
	 * Filter routes having AS_SET or AS_CONFED_SET in the path.
	 * Eventually, This document (if approved) updates RFC 4271
	 * and RFC 5065 by eliminating AS_SET and AS_CONFED_SET types,
	 * and obsoletes RFC 6472.
	 */
	if (peer->bgp->reject_as_sets)
		if (aspath_check_as_sets(attr->aspath)) {
			reason =
				"as-path contains AS_SET or AS_CONFED_SET type;";
			goto filtered;
		}

	bgp_attr_working_copy(&new_attr, attr);
	/*
	 * The EVPN overlay of a received route goes to new_attr here. At a
	 * replay it is part of attr, the stored attributes, and new_attr has
	 * it as its copy.
	 */
	if (evpn && afi == AFI_L2VPN) {
		bgp_attr_set_evpn_overlay(&new_attr, evpn);
		evpn = NULL;
		p_evpn = NULL;
	}

	/* Ask the import policies.
	 * NB: new_attr may now contain newly allocated values from their
	 * actions, so we need bgp_attr_flush in the error paths, until we
	 * intern
	 * the attr (which takes over the memory references) */
	if (!bgp_input_accepted(peer, &new_attr, afi, orig_safi, NULL, label, num_labels, dest,
				&rmap_extra.srte_color)) {
		peer->stat_pfx_filter++;
		reason = "import policy;";
		bgp_attr_working_copy_drop(&new_attr);
		bgp_maximum_prefix_rejected_check(peer, afi, orig_safi);
		goto filtered;
	}

	/*
	 * attr, which the other routes of the UPDATE and a replay read, keeps
	 * the path as it was sent. From here on it is the one that is stored.
	 */
	prepended = bgp_own_as_prepend(peer, &new_attr);

	/*
	 * Without retain-all, a VPN route is kept where an importer wants it as
	 * it is stored: after the import policies, as the prune asks
	 * (vpn_leak_no_retain()). Asked of the route as sent, receipt would
	 * keep a route whose route-targets a map rewrote, and the next prune
	 * would remove it.
	 */
	if (vpn_leak_retain_unwanted(bgp, &new_attr, afi, safi)) {
		reason = "no import. Filtered by no bgp retain route-target all";
		bgp_attr_flush(&new_attr);
		goto filtered;
	}

	/*
	 * EVPN NLRI labels set by the route-map replace the received ones,
	 * which the Adj-RIB-In keeps: the route is compared with the stored
	 * path below by the labels it has after the map. The attribute
	 * carries them only from the route-map to here.
	 */
	if (bgp_attr_get_evpn_label_set(&new_attr)) {
		bgp_attr_evpn_labels_take(&new_attr, bgp_labels.label, &bgp_labels.num_labels);
		label = bgp_labels.label;
		num_labels = bgp_labels.num_labels;
	}

	/*
	 * Apply "nexthop prefer-global" configuration for IPv6 address families.
	 * This is similar to "set ipv6 next-hop prefer-global" in a route-map,
	 * but is applied globally for the configured AFI/SAFI.
	 */
	if (peer->bgp->nexthop_prefer_global[afi][safi])
		SET_FLAG(new_attr.nh_flags, BGP_ATTR_NH_MP_PREFER_GLOBAL);

	/* rfc7999:
	 * A BGP speaker receiving an announcement tagged with the
	 * BLACKHOLE community SHOULD add the NO_ADVERTISE or
	 * NO_EXPORT community as defined in RFC1997, or a
	 * similar community, to prevent propagation of the
	 * prefix outside the local AS. The community to prevent
	 * propagation SHOULD be chosen according to the operator's
	 * routing policy.
	 */
	if (bgp_attr_get_community(&new_attr) &&
	    community_include(bgp_attr_get_community(&new_attr),
			      COMMUNITY_BLACKHOLE))
		bgp_attr_add_no_export_community(&new_attr);

	if (peer->sort == BGP_PEER_EBGP) {
		/* If we receive the graceful-shutdown community from an eBGP
		 * peer we must lower local-preference */
		if (bgp_attr_get_community(&new_attr) &&
		    community_include(bgp_attr_get_community(&new_attr),
				      COMMUNITY_GSHUT)) {
			bgp_attr_set(&new_attr, BGP_ATTR_LOCAL_PREF);
			new_attr.local_pref = BGP_GSHUT_LOCAL_PREF;

			/* If graceful-shutdown is configured globally or
			 * per neighbor, then add the GSHUT community to
			 * all paths received from eBGP peers. */
		} else if (bgp_in_graceful_shutdown(peer->bgp) ||
			   CHECK_FLAG(peer->flags, PEER_FLAG_GRACEFUL_SHUTDOWN))
			bgp_attr_add_gshut_community(&new_attr);
	}

	/* next hop check.  */
	if (bgp_update_martian_nexthop(bgp, afi, safi, type, sub_type, &new_attr, dest)) {
		peer->stat_pfx_nh_invalid++;
		reason = "martian or self next-hop;";
		bgp_attr_flush(&new_attr);
		goto filtered;
	}

	/* asked with the family it came in: RFC 9234 (section 5) leaves labeled unicast out */
	if (bgp_check_role_applicability(afi, orig_safi) && bgp_otc_filter(peer, &new_attr)) {
		reason = "failing otc validation";
		bgp_attr_flush(&new_attr);
		goto filtered;
	}

	/* If neighbor soo is configured, tag all incoming routes with
	 * this SoO tag and then filter out advertisements in
	 * subgroup_announce_check() if it matches the configured SoO
	 * on the other peer.
	 */
	if (peer->soo[afi][safi]) {
		struct ecommunity *old_ecomm =
			bgp_attr_get_ecommunity(&new_attr);
		struct ecommunity *ecomm_soo = peer->soo[afi][safi];
		struct ecommunity *new_ecomm;

		if (old_ecomm) {
			new_ecomm = ecommunity_merge(ecommunity_dup(old_ecomm),
						     ecomm_soo);

			if (!old_ecomm->refcnt)
				ecommunity_free(&old_ecomm);
		} else {
			new_ecomm = ecommunity_dup(ecomm_soo);
		}

		bgp_attr_set_ecommunity(&new_attr, new_ecomm);
	}

	/* new_attr is of the NLRI field attr is taken for, none at a replay */
	new_attr.section = attr->section;
	attr_new = bgp_attr_intern(&new_attr);

	/* Use new evpn overlay pointer */
	evpn = bgp_attr_get_evpn_overlay(attr_new);

	/* If the update is implicit withdraw. */
	if (pi) {
		/* Withdrawn, but not yet reaped or kept as dampening history:
		 * not counted in pcount until this update restores it.
		 */
		bool recount = !BGP_PATH_COUNTABLE(pi);
		/*
		 * the VRFs may have been refused the route behind a change of
		 * the setting, or the policies say something else of it now
		 */
		bool vrfs_ask = bgp_own_as_receipt_asks(pi, &own_as_answer);

		bgp_own_as_accepted(pi, peer, afi, safi, prepended, &own_as_answer);

		pi->uptime = monotime(NULL);
		same_attr = attrhash_cmp(pi->attr, attr_new) &&
			    bgp_path_info_extra_same(pi, &rmap_bpi);

		/*
		 * For SAFI_UNREACH, compare Reporter TLVs since they live on
		 * path->extra->unreach and are not part of the interned attr.
		 * Treat "old path has no TLV bag, new UPDATE carries TLV data"
		 * symmetrically with a TLV-content change: both mean the path
		 * state moved and we must not classify the UPDATE as a duplicate.
		 */
		if (same_attr && safi == SAFI_UNREACH && unreach) {
			if (!pi->extra || !pi->extra->unreach) {
				same_attr = 0;
			} else {
				struct bgp_path_info_extra_unreach *old_tlv =
					pi->extra->unreach;
				struct bgp_unreach_nlri *new_tlv = unreach;

				if (old_tlv->reason_code != new_tlv->reason_code ||
				    old_tlv->has_reason_code != new_tlv->has_reason_code ||
				    old_tlv->timestamp != new_tlv->timestamp ||
				    old_tlv->has_timestamp != new_tlv->has_timestamp ||
				    old_tlv->reporter.s_addr != new_tlv->reporter.s_addr ||
				    old_tlv->has_reporter != new_tlv->has_reporter ||
				    old_tlv->reporter_as != new_tlv->reporter_as ||
				    old_tlv->has_reporter_as !=
					    new_tlv->has_reporter_as)
					same_attr = 0;
			}
		}

		hook_call(bgp_process, bgp, afi, safi, dest, peer, true);

		/* Same attribute comes in. */
		if (!CHECK_FLAG(pi->flags, BGP_PATH_REMOVED) && same_attr &&
		    (!bgp_labels.num_labels ||
		     bgp_path_info_labels_same(pi, bgp_labels.label,
					       bgp_labels.num_labels))) {
			if (get_active_bdc_from_pi(pi, afi, safi) &&
			    peer->sort == BGP_PEER_EBGP &&
			    CHECK_FLAG(pi->flags, BGP_PATH_HISTORY)) {
				if (unlikely(bgp_debug_update(peer, p, NULL, 1))) {
					bgp_debug_rdpfxpath2str(
						afi, safi, prd, p, label,
						num_labels, addpath_id ? 1 : 0,
						addpath_id, evpn, pfx_buf,
						sizeof(pfx_buf));
					zlog_debug("%pBP rcvd %s", peer,
						   pfx_buf);
				}

				ret = bgp_damp_update(pi, dest, afi, safi);
				/*
				 * The answers of its next hop went past the path while it was
				 * history: valid or not, and its metric, are those of now, for
				 * its exports below and for its reuse. Not for EVPN, as below
				 * where dampening suppresses a changed path.
				 */
				if (safi != SAFI_EVPN)
					bgp_update_check_valid_flags(peer, dest, afi, safi, pi);
				if (ret != BGP_DAMP_SUPPRESSED)
					bgp_process(bgp, dest, pi, afi, safi);
				/* out of history: a source of its type-5 route again */

				if (bgp_maximum_prefix_overflow_recount(peer, afi, orig_safi,
									recount)) {
					reason = "maximum-prefix overflow";
					bgp_attr_unintern(&attr_new);
					goto filtered;
				}
				/* out of history, suppressed or not: what its export decides changed */
				if (safi == SAFI_UNICAST &&
				    (bgp->inst_type == BGP_INSTANCE_TYPE_VRF ||
				     bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT))
					vpn_leak_from_vrf_update(bgp_get_default(), bgp, pi);
			} else /* Duplicate - odd */
			{
				peer->pcount_dup[afi][safi]++;
				if (unlikely(bgp_debug_update(peer, p, NULL, 1))) {
					if (!bm->rcvd_attr_printed && bm->rcvd_attr_str[0]) {
						zlog_debug("%pBP rcvd UPDATE w/ attr: %s", peer,
							   bm->rcvd_attr_str);
						bm->rcvd_attr_printed = true;
					}

					bgp_debug_rdpfxpath2str(
						afi, safi, prd, p, label,
						num_labels, addpath_id ? 1 : 0,
						addpath_id, evpn, pfx_buf,
						sizeof(pfx_buf));
					zlog_debug(
						"%pBP rcvd %s...duplicate ignored",
						peer, pfx_buf);
				}

				/* graceful restart STALE flag unset. */
				if (CHECK_FLAG(pi->flags, BGP_PATH_STALE)) {
					bgp_path_stale_end(dest, pi);
					bgp_process(bgp, dest, pi, afi, safi);
				}
			}

			if (vrfs_ask)
				vpn_leak_received_ask(pi);

			bgp_dest_unlock_node(dest);
			bgp_attr_unintern(&attr_new);
			if (p_evpn)
				evpn_overlay_free(p_evpn);
			return;
		}

		/*
		 * graceful restart STALE flag unset. The deferral of graceful
		 * restart reads it, and is decided before a change of the path
		 * queues dest.
		 */
		if (CHECK_FLAG(pi->flags, BGP_PATH_STALE))
			bgp_path_stale_end(dest, pi);

		/* Withdraw/Announce before we fully processed the withdraw */
		if (CHECK_FLAG(pi->flags, BGP_PATH_REMOVED)) {
			if (unlikely(bgp_debug_update(peer, p, NULL, 1))) {
				bgp_debug_rdpfxpath2str(
					afi, safi, prd, p, label, num_labels,
					addpath_id ? 1 : 0, addpath_id, evpn,
					pfx_buf, sizeof(pfx_buf));
				zlog_debug(
					"%pBP rcvd %s, flapped quicker than processing",
					peer, pfx_buf);
			}

			bgp_path_info_restore(dest, pi);
			/* the answers of its next hop went past it */
			bgp_path_info_set_flag(dest, pi, BGP_PATH_IGP_CHANGED);

			/*
			 * If the BGP_PATH_REMOVED flag is set, then EVPN
			 * routes would have been unimported already when a
			 * prior BGP withdraw processing happened. Such routes
			 * need to be imported again, so flag accordingly.
			 */
			force_evpn_import = true;
		}

		/* Received Logging. */
		if (unlikely(bgp_debug_update(peer, p, NULL, 1))) {
			bgp_debug_rdpfxpath2str(afi, safi, prd, p, label,
						num_labels, addpath_id ? 1 : 0,
						addpath_id, evpn, pfx_buf,
						sizeof(pfx_buf));
			zlog_debug("%pBP rcvd %s", peer, pfx_buf);
		}

		/* The attribute is changed. */
		bgp_path_info_set_flag(dest, pi, BGP_PATH_ATTR_CHANGED);

		/* Update bgp route dampening information.  */
		if (get_active_bdc_from_pi(pi, afi, safi) &&
		    peer->sort == BGP_PEER_EBGP) {
			/* This is implicit withdraw so we should update
			 * dampening information.
			 */
			if (!CHECK_FLAG(pi->flags, BGP_PATH_HISTORY))
				bgp_damp_withdraw(pi, dest, afi, safi, 1);
		}

		bgp_ls_withdraw_bgp_prefix(bgp, afi, safi, dest, pi);

		/* other route targets: the imports of a VPN or an EVPN path follow them below */
		if ((safi == SAFI_EVPN || safi == SAFI_MPLS_VPN) && !same_attr)
			bgp_update_extcomm_log(peer, p, pi->attr, attr_new);

		/* Update to new attribute.  */
		bgp_path_attr_set(dest, pi, attr_new, BGP_PATH_ATTR_SET_ROUTE);

		/* Update MPLS label */
		labels_changed = bgp_path_labels_set(dest, pi, &bgp_labels);

		/* Propagate fields written to the rmap-transient extra
		 * (e.g. "set sr-te color") onto the real path.
		 */
		bgp_path_info_extra_propagate(pi, &rmap_bpi);

		/*
		 * Update SAFI_UNREACH TLV data from the caller-supplied
		 * Reporter TLV (passed as a parameter rather than attached
		 * to attr to avoid heap-pointer-on-shared-attr lifetime
		 * issues).
		 */
		if (safi == SAFI_UNREACH && unreach) {
			struct bgp_path_info_extra *extra =
				bgp_path_info_extra_get(pi);
			if (!extra->unreach)
				extra->unreach = XCALLOC(
					MTYPE_BGP_ROUTE_EXTRA_UNREACH,
					sizeof(struct bgp_path_info_extra_unreach));
			/* Update TLV data from NLRI */
			extra->unreach->timestamp = unreach->timestamp;
			extra->unreach->has_timestamp = unreach->has_timestamp;
			extra->unreach->reason_code = unreach->reason_code;
			extra->unreach->has_reason_code = unreach->has_reason_code;
			extra->unreach->reporter = unreach->reporter;
			extra->unreach->has_reporter = unreach->has_reporter;
			extra->unreach->reporter_as = unreach->reporter_as;
			extra->unreach->has_reporter_as = unreach->has_reporter_as;
		}

		bgp_ls_originate_bgp_prefix(bgp, afi, safi, dest, pi);

		/* Update bgp route dampening information.  */
		ret = BGP_DAMP_USED;
		if (get_active_bdc_from_pi(pi, afi, safi) && peer->sort == BGP_PEER_EBGP)
			/* Now we do normal update dampening.  */
			ret = bgp_damp_update(pi, dest, afi, safi);

		/*
		 * Add back the route with its new attributes (e.g. local-pref),
		 * after damping took a re-announced path out of history.
		 */

		if (ret == BGP_DAMP_SUPPRESSED) {
			/* A suppressed path is counted as well */
			if (bgp_maximum_prefix_overflow_recount(peer, afi, orig_safi, recount)) {
				reason = "maximum-prefix overflow";
				goto filtered;
			}

			/*
			 * The path carries the new attribute: it is tracked, and valid or
			 * not, by the next hop of that attribute, and its reuse uses it so.
			 * Not for EVPN: the import that depends on this check comes after
			 * this return, and the model has no dampening of EVPN.
			 */
			if (safi != SAFI_EVPN)
				bgp_update_check_valid_flags(peer, dest, afi, safi, pi);

			/* a suppressed source wants no copy, whatever attribute it carries now */
			if (safi == SAFI_UNICAST && (bgp->inst_type == BGP_INSTANCE_TYPE_VRF ||
						     bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT))
				vpn_leak_from_vrf_update(bgp_get_default(), bgp, pi);

			bgp_dest_unlock_node(dest);
			if (p_evpn)
				evpn_overlay_free(p_evpn);
			return;
		}

		/* on another next hop its copies wait for their selection, which the pass can bring */
		if (safi == SAFI_EVPN)
			bgp_path_dest_selections_hold();
		bgp_update_check_valid_flags(peer, dest, afi, safi, pi);

		/*
		 * The copies of an EVPN route follow every change of it in place, also
		 * that it is not valid any more: then it is wanted nowhere.
		 */
		if (safi == SAFI_EVPN && (!same_attr || labels_changed || force_evpn_import ||
					  !CHECK_FLAG(pi->flags, BGP_PATH_VALID)))
			bgp_evpn_import_pass(pi, EVPN_IMPORT_UPDATE, evpn_import_everywhere);
		if (safi == SAFI_EVPN) {
			bgp_evpn_waiting_copies_select(pi);
			bgp_path_dest_selections_release();
			/* what changed can be nothing that a copy has */
			if (vrfs_ask)
				vpn_leak_received_ask(pi);
		}

		/* The path may have been counted again above
		 * (bgp_path_info_restore() or bgp_damp_update()).
		 * bgp_rib_remove() under filtered: takes it out of the
		 * count and the aggregates again.
		 */
		if (bgp_maximum_prefix_overflow_recount(peer, afi, orig_safi, recount)) {
			reason = "maximum-prefix overflow";
			goto filtered;
		}

		bgp_process(bgp, dest, pi, afi, safi);
		bgp_dest_unlock_node(dest);

		if (SAFI_UNICAST == safi
		    && (bgp->inst_type == BGP_INSTANCE_TYPE_VRF
			|| bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT)) {

			vpn_leak_from_vrf_update(bgp_get_default(), bgp, pi);
		}
		if ((SAFI_MPLS_VPN == safi)
		    && (bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT)) {
			vpn_leak_to_vrf_update(bgp, pi, prd, peer);
		}

		if (safi == SAFI_UNICAST && bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT &&
		    bgp->ls_info && bgp->ls_info->enable_distribution)
			bgp_ls_originate_bgp_prefix(bgp, afi, safi, dest, pi);

		if (p_evpn)
			evpn_overlay_free(p_evpn);
		return;
	} // End of implicit withdraw

	/* Received Logging. */
	if (unlikely(bgp_debug_update(peer, p, NULL, 1))) {
		if (!bm->rcvd_attr_printed && bm->rcvd_attr_str[0]) {
			zlog_debug("%pBP rcvd UPDATE w/ attr: %s", peer, bm->rcvd_attr_str);
			bm->rcvd_attr_printed = true;
		}

		bgp_debug_rdpfxpath2str(afi, safi, prd, p, label, num_labels,
					addpath_id ? 1 : 0, addpath_id, evpn,
					pfx_buf, sizeof(pfx_buf));
		zlog_debug("%pBP rcvd %s", peer, pfx_buf);
	}

	/* Make new BGP info. */
	new = info_make(type, sub_type, 0, peer, attr_new, dest);

	bgp_path_info_flags_init(new, bgp_upa_received_flags(peer, afi, safi, p, attr_new));
	bgp_own_as_accepted(new, peer, afi, safi, prepended, &own_as_answer);

	/* Update MPLS label */
	if (bgp_labels.num_labels) {
		bgp_path_info_extra_get(new);
		new->extra->labels = bgp_labels_intern(&bgp_labels);
	}

	/* Propagate fields written to the rmap-transient extra
	 * (e.g. "set sr-te color") onto the real path.
	 */
	bgp_path_info_extra_propagate(new, &rmap_bpi);

	/*
	 * Store SAFI_UNREACH Reporter TLV data on the new path. The data
	 * comes from the explicit 'unreach' parameter rather than from
	 * struct attr to avoid the heap-pointer-on-shared-attr anti-pattern.
	 */
	if (safi == SAFI_UNREACH && unreach) {
		struct bgp_path_info_extra *extra = bgp_path_info_extra_get(new);

		if (!extra->unreach)
			extra->unreach = XCALLOC(MTYPE_BGP_ROUTE_EXTRA_UNREACH,
						 sizeof(struct bgp_path_info_extra_unreach));
		extra->unreach->timestamp = unreach->timestamp;
		extra->unreach->has_timestamp = unreach->has_timestamp;
		extra->unreach->reason_code = unreach->reason_code;
		extra->unreach->has_reason_code = unreach->has_reason_code;
		extra->unreach->reporter = unreach->reporter;
		extra->unreach->has_reporter = unreach->has_reporter;
		extra->unreach->reporter_as = unreach->reporter_as;
		extra->unreach->has_reporter_as = unreach->has_reporter_as;
	}

	/*
	 * For as long as the path is there: a route that comes without ACCEPT_OWN is
	 * another path, of the other subtype. The policy can take the community off,
	 * and the check of the next hop asks for the note.
	 */
	if (accept_own)
		bgp_path_info_note_set(new, BGP_PATH_ACCEPT_OWN);
	bgp_update_check_valid_flags(peer, dest, afi, safi, new);
	/* If maximum prefix count is configured and current prefix
	 * count exceed it. The limit is configured under the peer's own
	 * safi (labeled-unicast included), not the table's.
	 */
	if (bgp_maximum_prefix_overflow(peer, afi, orig_safi, 0)) {
		reason = "maximum-prefix overflow";
		bgp_attr_flush(&new_attr);
		goto filtered;
	}

	/* Addpath ID */
	new->addpath_rx_id = addpath_id;

	/* Register new BGP information. */
	bgp_path_info_add(dest, new);

	/* route_node_get lock */
	bgp_dest_unlock_node(dest);

	/* If this is an EVPN route, process for import. */
	if (safi == SAFI_EVPN)
		bgp_evpn_import_pass(new, EVPN_IMPORT_UPDATE,
				     CHECK_FLAG(new->flags, BGP_PATH_VALID) ? evpn_import_everywhere
									    : evpn_import_members);
	/* If this is a route we should export for EVPN, process for export */

	bgp_ls_originate_bgp_prefix(bgp, afi, safi, dest, new);

	hook_call(bgp_process, bgp, afi, safi, dest, peer, false);

	/* Process change. */
	bgp_process(bgp, dest, new, afi, safi);

	if (SAFI_UNICAST == safi
	    && (bgp->inst_type == BGP_INSTANCE_TYPE_VRF
		|| bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT)) {
		vpn_leak_from_vrf_update(bgp_get_default(), bgp, new);
	}
	if ((SAFI_MPLS_VPN == safi)
	    && (bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT)) {
		vpn_leak_to_vrf_update(bgp, new, prd, peer);
	}

	if (safi == SAFI_UNICAST && bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT && bgp->ls_info &&
	    bgp->ls_info->enable_distribution)
		bgp_ls_originate_bgp_prefix(bgp, afi, safi, dest, new);

	if (p_evpn)
		evpn_overlay_free(p_evpn);
	return;

/* This BGP update is filtered.  Log the reason then update BGP
   entry.  */
filtered:
	/* first: evpn can be part of the attributes that end with new */
	if (bgp_debug_update(peer, p, NULL, 1)) {
		if (!bm->rcvd_attr_printed && bm->rcvd_attr_str[0]) {
			zlog_debug("%pBP rcvd UPDATE w/ attr: %s", peer, bm->rcvd_attr_str);
			bm->rcvd_attr_printed = true;
		}

		bgp_debug_rdpfxpath2str(afi, safi, prd, p, label, num_labels,
					addpath_id ? 1 : 0, addpath_id, evpn,
					pfx_buf, sizeof(pfx_buf));
		zlog_debug("%pBP rcvd UPDATE about %s -- DENIED due to: %s",
			   peer, pfx_buf, reason);
	}

	if (new) {
		bgp_unlink_nexthop(new);
		bgp_path_info_mark_for_delete(dest, new);
		bgp_path_info_attr_release(new);
		bgp_path_info_extra_free(&new->extra);
		XFREE(MTYPE_BGP_ROUTE, new);
	}

	hook_call(bgp_process, bgp, afi, safi, dest, peer, true);

	if (pi)
		bgp_received_path_end(pi);

	bgp_dest_unlock_node(dest);

	if (p_evpn)
		evpn_overlay_free(p_evpn);
	return;
}

void bgp_withdraw(struct peer *peer, const struct prefix *p,
		  uint32_t addpath_id, afi_t afi, safi_t safi, int type,
		  int sub_type, struct prefix_rd *prd, mpls_label_t *label,
		  uint8_t num_labels)
{
	struct bgp *bgp;
	char pfx_buf[BGP_PRD_PATH_STRLEN];
	struct bgp_dest *dest BGP_DEST_AUTOUNLOCK = NULL;
	struct bgp_path_info *pi;
	safi_t orig_safi = safi;

	/*
	 * As in bgp_update(): safi is the address family the route was
	 * received in. A labeled-unicast route lives in the unicast table,
	 * what the neighbor has set (here: whether its Adj-RIB-In is
	 * kept) is asked of the family it was received in, orig_safi.
	 */
	safi = bgp_rib_safi(orig_safi);

	bgp = peer->bgp;

	/* Lookup node. */
	dest = bgp_afi_node_get(bgp->rib[afi][safi], afi, safi, p, prd);

	/* If the peer's Adj-RIB-In is maintained, drop the route from it.
	 *
	 * Cisco IOS 12.4(24)T4 on session establishment sends withdraws for all
	 * routes that are filtered.  This tanks out Quagga RS pretty badly due
	 * to
	 * the iteration over all RS clients.
	 * Since we need to remove the entry from adj_in anyway, do that first
	 * and
	 * if there was no entry, we don't need to do anything more.
	 */
	if (bgp_adj_in_needed(peer, afi, orig_safi) && peer != bgp->peer_self)
		if (!bgp_adj_in_unset(&dest, peer, addpath_id)) {
			assert(dest);
			peer->stat_pfx_dup_withdraw++;

			if (bgp_debug_update(peer, p, NULL, 1)) {
				bgp_debug_rdpfxpath2str(
					afi, safi, prd, p, label, num_labels,
					addpath_id ? 1 : 0, addpath_id, NULL,
					pfx_buf, sizeof(pfx_buf));
				zlog_debug(
					"%s withdrawing route %s not in adj-in",
					peer->host, pfx_buf);
			}
			return;
		}

	/*
	 * Lookup withdrawn route, under the subtype its
	 * admission gave it: a route ACCEPT_OWN stored as imported is
	 * withdrawn as the peer sent it (bgp_received_path_find()).
	 */
	assert(dest);
	pi = bgp_received_path_find(dest, peer, type, sub_type, addpath_id);

	/* Logging. */
	if (unlikely(bgp_debug_update(peer, p, NULL, 1))) {
		bgp_debug_rdpfxpath2str(afi, safi, prd, p, label, num_labels,
					addpath_id ? 1 : 0, addpath_id, NULL,
					pfx_buf, sizeof(pfx_buf));
		zlog_debug("%pBP rcvd UPDATE about %s -- withdrawn", peer,
			   pfx_buf);
	}

	/* Withdraw specified route from routing table. */
	if (pi && !CHECK_FLAG(pi->flags, BGP_PATH_HISTORY)) {
		bgp_rib_withdraw(dest, pi, peer, afi, safi);
	} else if (unlikely(bgp_debug_update(peer, p, NULL, 1))) {
		bgp_debug_rdpfxpath2str(afi, safi, prd, p, label, num_labels,
					addpath_id ? 1 : 0, addpath_id, NULL,
					pfx_buf, sizeof(pfx_buf));
		zlog_debug("%s Can't find the route %s", peer->host, pfx_buf);
	}

	return;
}

void bgp_default_originate(struct peer *peer, afi_t afi, safi_t safi)
{
	struct update_subgroup *subgrp;

	subgrp = peer_subgroup(peer, afi, safi);
	subgroup_default_originate(subgrp);
}

void bgp_default_originate_config(struct peer *peer, afi_t afi, safi_t safi)
{
	struct update_subgroup *subgrp;

	subgrp = peer_subgroup(peer, afi, safi);
	subgroup_default_originate_config(subgrp);
}

void bgp_default_originate_unconfig(struct peer *peer, afi_t afi, safi_t safi)
{
	struct update_subgroup *subgrp;

	subgrp = peer_subgroup(peer, afi, safi);
	subgroup_default_originate_unconfig(subgrp);
}


/*
 * bgp_announce_route_timer_expired
 *
 * Callback that is invoked when the route announcement timer for a
 * peer_af expires.
 */
static void bgp_announce_route_timer_expired(struct event *t)
{
	struct peer_af *paf;
	struct peer *peer;

	paf = EVENT_ARG(t);
	peer = paf->peer;

	if (!peer_established(peer->connection) || !peer->afc_nego[paf->afi][paf->safi]) {
		bgp_announce_route_end(paf);
		return;
	}

	peer_af_announce_route(paf, 1);
	/* End-of-RIB can have waited for this (bgp_eor_due()) */
	if (PAF_SUBGRP(paf))
		subgroup_trigger_write(PAF_SUBGRP(paf));

	/* Notify BGP conditional advertisement scanner percess */
	peer->advmap_config_change[paf->afi][paf->safi] = true;
}

/* What paf is owed, and the timer that says when its subgroup is asked for it. */
static void announce_route_step(struct peer_af *paf, enum bgp_owed_event event)
{
	unsigned int todo = bgp_owed_step(&paf->owed, event);

	/*
	 * The timer staggers the announcement: it can be combined for several
	 * peers, and it does not happen in the vty context.
	 */
	if (CHECK_FLAG(todo, BGP_OWED_DO_TIMER_START))
		event_add_timer_msec(bm->master, bgp_announce_route_timer_expired, paf,
				     PAF_SUBGRP(paf)->peer_count == 1
					     ? BGP_ANNOUNCE_ROUTE_SHORT_DELAY_MS
					     : BGP_ANNOUNCE_ROUTE_DELAY_MS,
				     &paf->t_announce_route);
	if (CHECK_FLAG(todo, BGP_OWED_DO_TIMER_STOP))
		event_cancel(&paf->t_announce_route);
}

/*
 * The stored routes of the peer in the family are read again, or not any more. What paf
 * is owed by the first and what is asked for meanwhile waits for the second.
 */
static void announce_route_hold(struct peer *peer, afi_t afi, safi_t safi, bool held)
{
	struct peer_af *paf = peer_af_find(peer, afi, safi);

	if (paf)
		announce_route_step(paf, held ? BGP_OWED_HOLD : BGP_OWED_RELEASE);
}

/*
 * The subgroup of paf is asked for the table by the caller, which answers what paf is
 * owed, unless it is held. Returns whether what is as it was sent goes out too.
 */
bool bgp_announce_route_take(struct peer_af *paf)
{
	const bool force = !paf->owed.held && paf->owed.what == BGP_OWED_TABLE_FORCE;

	announce_route_step(paf, BGP_OWED_TAKE);
	return force;
}

/* The session or the family of paf ends, and with it what it is owed. */
void bgp_announce_route_end(struct peer_af *paf)
{
	announce_route_step(paf, BGP_OWED_END);
}

/*
 * bgp_announce_route
 *
 * *Triggers* announcement of routes of a given AFI/SAFI to a peer.
 *
 * if force is true we will force an update even if the update
 * limiting code is attempted to kick in.
 */
void bgp_announce_route(struct peer *peer, afi_t afi, safi_t safi, bool force)
{
	struct peer_af *paf = peer_af_find(peer, afi, safi);

	/* without a subgroup the family is not negotiated */
	if (!paf || !PAF_SUBGRP(paf))
		return;
	announce_route_step(paf, force ? BGP_OWED_ASK_FORCE : BGP_OWED_ASK);
}

/* Flag or unflag bgp_dest to determine whether it should be treated by
 * bgp_soft_reconfig_table_task.
 * Flag if flag is true. Unflag if flag is false.
 */
static void bgp_soft_reconfig_table_flag(struct bgp_table *table, bool flag)
{
	struct bgp_dest *dest;
	struct bgp_adj_in *ain;

	if (!table)
		return;

	for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest)) {
		for (ain = dest->adj_in; ain; ain = ain->next) {
			if (ain->peer != NULL)
				break;
		}
		if (flag && ain != NULL && ain->peer != NULL)
			SET_FLAG(dest->flags, BGP_NODE_SOFT_RECONFIG);
		else
			UNSET_FLAG(dest->flags, BGP_NODE_SOFT_RECONFIG);
	}
}

static void bgp_soft_reconfig_table_update(struct peer *peer,
					   struct bgp_dest *dest,
					   struct bgp_adj_in *ain, afi_t afi,
					   safi_t safi, struct prefix_rd *prd)
{
	uint8_t num_labels;
	mpls_label_t *label_pnt;

	num_labels = ain->labels ? ain->labels->num_labels : 0;
	label_pnt = num_labels ? &ain->labels->label[0] : NULL;

	/* the stored attribute holds the EVPN overlay, no other one is given */
	bgp_update(peer, bgp_dest_get_prefix(dest), ain->addpath_rx_id, ain->attr, afi, safi,
		   ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, prd, label_pnt, num_labels, 1, NULL, NULL);
}

static void bgp_soft_reconfig_table(struct peer *peer, afi_t afi, safi_t safi,
				    struct bgp_table *table,
				    struct prefix_rd *prd)
{
	struct bgp_dest *dest;
	struct bgp_adj_in *ain;

	if (!table)
		table = peer->bgp->rib[afi][safi];

	for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest))
		for (ain = dest->adj_in; ain; ain = ain->next) {
			if (ain->peer != peer)
				continue;

			bgp_soft_reconfig_table_update(peer, dest, ain, afi,
						       safi, prd);
		}
}

/* The stored routes of peer in the family went through its policies again. */
static void soft_reconfig_ended(struct peer *peer, afi_t afi, safi_t safi)
{
	/*
	 * The condition of a conditional advertisement reads every path, also one
	 * that is not the best and whose change announces nothing: the next scan
	 * evaluates it, as behind a received UPDATE.
	 */
	peer->advmap_table_change = true;
	bgp_maximum_prefix_defer_end(peer, afi, safi);
}

/* Do soft reconfig table per bgp table.
 * Walk on SOFT_RECONFIG_TASK_MAX_PREFIX bgp_dest,
 * when BGP_NODE_SOFT_RECONFIG is set,
 * reconfig bgp_dest for list of table->soft_reconfig_peers peers.
 * Schedule a new thread to continue the job.
 * Without splitting the full job into several part,
 * vtysh waits for the job to finish before responding to a BGP command
 */
static void bgp_soft_reconfig_table_task(struct event *event)
{
	uint32_t iter, max_iter;
	/* where a batch stops, the walk holds the next dest: released at return */
	struct bgp_dest *dest BGP_DEST_AUTOUNLOCK = NULL;
	struct bgp_adj_in *ain;
	struct peer *peer;
	struct bgp_table *table;
	struct prefix_rd *prd;
	struct listnode *node, *nnode;

	table = EVENT_ARG(event);
	prd = NULL;

	max_iter = SOFT_RECONFIG_TASK_MAX_PREFIX;
	if (table->soft_reconfig_init) {
		/* first call of the function with a new srta structure.
		 * Don't do any treatment this time on nodes
		 * in order vtysh to respond quickly
		 */
		max_iter = 0;
	}

	for (iter = 0, dest = bgp_table_top(table); (dest && iter < max_iter);
	     dest = bgp_route_next(dest)) {
		if (!CHECK_FLAG(dest->flags, BGP_NODE_SOFT_RECONFIG))
			continue;

		UNSET_FLAG(dest->flags, BGP_NODE_SOFT_RECONFIG);

		for (ain = dest->adj_in; ain; ain = ain->next) {
			for (ALL_LIST_ELEMENTS(table->soft_reconfig_peers, node,
					       nnode, peer)) {
				if (ain->peer != peer)
					continue;

				/* the routes of the RIB came in the peer's wire family */
				bgp_soft_reconfig_table_update(peer, dest, ain, table->afi,
							       bgp_peer_rx_safi(peer, table->afi,
										table->safi),
							       prd);
				iter++;
			}
		}
	}

	/* we're either starting the initial iteration,
	 * or we're going to continue an ongoing iteration
	 */
	if (dest || table->soft_reconfig_init) {
		table->soft_reconfig_init = false;
		event_add_event(bm->master, bgp_soft_reconfig_table_task, table,
				0, &table->soft_reconfig_thread);
		return;
	}
	/* we're done, clean up the background iteration context info and
	schedule route announcement; the replay of each peer ended: its
	deferred check of the prefix limit runs
	*/
	for (ALL_LIST_ELEMENTS(table->soft_reconfig_peers, node, nnode, peer)) {
		safi_t rx_safi = bgp_peer_rx_safi(peer, table->afi, table->safi);

		listnode_delete(table->soft_reconfig_peers, peer);
		announce_route_hold(peer, table->afi, rx_safi, false);
		bgp_announce_route(peer, table->afi, rx_safi, false);
		soft_reconfig_ended(peer, table->afi, rx_safi);
	}

	list_delete(&table->soft_reconfig_peers);
}


/* Cancel soft_reconfig_table task matching bgp instance, bgp_table
 * and peer.
 * - bgp cannot be NULL
 * - if table and peer are NULL, cancel all threads within the bgp instance
 * - if table is NULL and peer is not,
 * remove peer in all threads within the bgp instance
 * - if peer is NULL, cancel all threads matching table within the bgp instance
 */
void bgp_soft_reconfig_table_task_cancel(const struct bgp *bgp,
					 const struct bgp_table *table,
					 const struct peer *peer)
{
	struct peer *npeer;
	struct listnode *node, *nnode;
	int afi, safi;
	struct bgp_table *ntable;

	if (!bgp)
		return;

	FOREACH_AFI_SAFI (afi, safi) {
		ntable = bgp->rib[afi][safi];
		if (!ntable)
			continue;
		if (table && table != ntable)
			continue;

		for (ALL_LIST_ELEMENTS(ntable->soft_reconfig_peers, node, nnode,
				       npeer)) {
			if (peer && peer != npeer)
				continue;
			listnode_delete(ntable->soft_reconfig_peers, npeer);
			announce_route_hold(npeer, afi, bgp_peer_rx_safi(npeer, afi, safi), false);
		}

		if (!ntable->soft_reconfig_peers
		    || !list_isempty(ntable->soft_reconfig_peers))
			continue;

		list_delete(&ntable->soft_reconfig_peers);
		bgp_soft_reconfig_table_flag(ntable, false);
		event_cancel(&ntable->soft_reconfig_thread);
	}
}

/*
 * Returns false if the peer is not configured for soft reconfig in
 */
bool bgp_soft_reconfig_in(struct peer *peer, afi_t afi, safi_t safi)
{
	struct bgp_rd_iter rd_it;
	struct bgp_table *table;
	struct listnode *node, *nnode;
	struct peer *npeer;

	/*
	 * Nothing of a disabled address family is held and nothing is taken:
	 * no replay, and the caller has nothing to ask the peer for either,
	 * whether or not it stores the peer's routes.
	 */
	if (peer_af_rx_disabled(peer, afi, safi))
		return true;

	if (!CHECK_FLAG(peer->af_flags[afi][safi], PEER_FLAG_SOFT_RECONFIG))
		return false;

	if ((safi != SAFI_MPLS_VPN) && (safi != SAFI_ENCAP)
	    && (safi != SAFI_EVPN)) {
		/* the routes of the family are in its RIB (bgp_rib_safi()) */
		table = peer->bgp->rib[afi][bgp_rib_safi(safi)];
		if (!table)
			return true;

		table->soft_reconfig_init = true;

		if (!table->soft_reconfig_peers)
			table->soft_reconfig_peers = list_new();
		npeer = NULL;
		/* add peer to the table soft_reconfig_peers if not already
		 * there
		 */
		for (ALL_LIST_ELEMENTS(table->soft_reconfig_peers, node, nnode,
				       npeer)) {
			if (peer == npeer)
				break;
		}
		if (peer != npeer)
			listnode_add(table->soft_reconfig_peers, peer);

		/* (re)flag all bgp_dest in table. Existing soft_reconfig_in job
		 * on table would start back at the beginning.
		 */
		bgp_soft_reconfig_table_flag(table, true);

		if (!event_is_scheduled(table->soft_reconfig_thread))
			event_add_event(bm->master,
					bgp_soft_reconfig_table_task, table, 0,
					&table->soft_reconfig_thread);
		/*
		 * An announcement that is due waits for the end of the task:
		 * the routes that it would walk now are about to change.
		 */
		announce_route_hold(peer, afi, safi, true);
	} else
		for (table = bgp_rd_first(&rd_it, peer->bgp->rib[afi][safi]); table;
		     table = bgp_rd_next(&rd_it)) {
			struct prefix_rd prd;

			prd.family = AF_UNSPEC;
			prd.prefixlen = 64;
			memcpy(&prd.val, table->rd.val, 8);

			bgp_soft_reconfig_table(peer, afi, safi, table, &prd);
		}
	/* the walk of the RD tables ran here: the replay ended (else at the end of the task) */
	if (safi == SAFI_MPLS_VPN || safi == SAFI_ENCAP || safi == SAFI_EVPN)
		soft_reconfig_ended(peer, afi, safi);

	return true;
}


/*
 * Whether pi, a path of the RIB of one family, is a route peer sent in that
 * family. A copy that the route of another RIB made there can have the peer
 * of that route: the import of an EVPN route into a VRF, its projection into
 * the VPN RIB. It comes, changes and goes with its route alone, and an update
 * that repeats the route does not make it again. So every walk that ends,
 * refreshes or marks what a peer sent in a family asks here, not for the peer
 * of the path.
 */
bool bgp_path_sent_by(const struct bgp_path_info *pi, const struct peer *peer)
{
	return pi->peer == peer && !vpn_path_is_evpn_projection(pi) &&
	       !(pi->extra && pi->extra->vrfleak && pi->extra->vrfleak->parent);
}

bool bgp_path_no_llgr(const struct bgp_path_info *pi)
{
	const struct community *com = bgp_attr_get_community(pi->attr);

	return com && community_include(com, COMMUNITY_NO_LLGR);
}

/*
 * Whether pi stays although the session of its peer is gone. In the restart
 * time every path does. In the long-lived time after it one with NO_LLGR does
 * not (RFC 9494 section 4.2). That time can have begun before the clearing
 * comes to pi, with a restart time of 0 at once.
 */
static bool bgp_path_restart_keeps(const struct bgp_path_info *pi, afi_t afi, safi_t safi)
{
	const struct peer_af *paf;

	if (!bgp_peer_restart_keeps(pi->peer, afi, safi))
		return false;
	paf = peer_af_find(pi->peer, afi, bgp_peer_rx_safi(pi->peer, afi, safi));
	return !paf || !event_is_scheduled(paf->t_llgr_stale) || !bgp_path_no_llgr(pi);
}

/*
 * The session that brought pi is gone: a graceful restart keeps pi as stale,
 * else it ends.
 * Note: we intentionally do NOT check for BGP_PATH_STALE here. A route may
 * already be stale (e.g., from a prior enhanced refresh or GR cycle). We must
 * preserve it for the current GR cycle rather than deleting it - deletion of
 * stale routes is handled by bgp_clear_stale_route() when the appropriate
 * timer expires.
 */
static void bgp_path_session_gone(struct bgp_dest *dest, struct bgp_path_info *pi)
{
	const struct bgp_table *table = bgp_dest_table(dest);
	const afi_t afi = table->afi;
	const safi_t safi = table->safi;
	/* the peer's state of the family its paths of this RIB came in */
	const safi_t rx_safi = bgp_peer_rx_safi(pi->peer, afi, safi);

	if ((bgp_path_restart_keeps(pi, afi, safi) ||
	     CHECK_FLAG(pi->peer->af_sflags[afi][rx_safi], PEER_STATUS_ENHANCED_REFRESH)) &&
	    !CHECK_FLAG(pi->flags, BGP_PATH_UNUSEABLE))
		bgp_path_stale_begin(dest, pi);
	else
		bgp_received_path_end(pi);
}

struct bgp_clear_node_queue {
	struct bgp_dest *dest;
	enum bgp_clear_disposition disposition;
};

static wq_item_status bgp_clear_route_node(struct work_queue *wq, void *data)
{
	struct bgp_clear_node_queue *cnq = data;
	struct bgp_dest *dest = cnq->dest;
	struct peer *peer = wq->spec.data;
	struct bgp_path_walk walk;
	struct bgp_path_info *pi;

	assert(dest && peer);

	/* It is possible that we have multiple paths for a prefix from a peer
	 * if that peer is using AddPath.
	 */
	bgp_path_walk_start_peer(&walk, dest, peer);
	while ((pi = bgp_path_walk_next(&walk))) {
		if (cnq->disposition == BGP_CLEAR_REMOVE_OR_STALE)
			bgp_path_session_gone(dest, pi);
		else
			bgp_received_path_end(pi);
	}
	return WQ_SUCCESS;
}

static void bgp_clear_node_queue_del(struct work_queue *wq, void *data)
{
	struct bgp_clear_node_queue *cnq = data;
	struct bgp_dest *dest = cnq->dest;
	struct bgp_table *table = bgp_dest_table(dest);

	bgp_dest_unlock_node(dest);
	bgp_table_unlock(table);
	XFREE(MTYPE_BGP_CLEAR_NODE_QUEUE, cnq);
}

static void bgp_clear_node_complete(struct work_queue *wq)
{
	struct peer *peer = wq->spec.data;

	/*
	 * Tickle FSM to start moving again.
	 *
	 * If the session is still Established, the clear was not of the
	 * session going down (peer_nsf_stop() clears the stale routes of a
	 * session that came back, when graceful restart is turned off) and
	 * the FSM is not waiting for this event. Sending Clearing_Completed
	 * in Established state would tear down the session.
	 */
	if (!peer_established(peer->connection))
		BGP_EVENT_ADD(peer->connection, Clearing_Completed);

	peer_unlock(peer); /* bgp_clear_route */
}

static void bgp_clear_node_queue_init(struct peer *peer)
{
	char wname[sizeof("clear xxxx:xxxx:xxxx:xxxx:xxxx:xxxx:xxxx:xxxx")];

	snprintf(wname, sizeof(wname), "clear %s", peer->host);
#undef CLEAR_QUEUE_NAME_LEN

	peer->clear_node_queue = work_queue_new(bm->master, wname);
	peer->clear_node_queue->spec.hold = 10;
	peer->clear_node_queue->spec.workfunc = &bgp_clear_route_node;
	peer->clear_node_queue->spec.del_item_data = &bgp_clear_node_queue_del;
	peer->clear_node_queue->spec.completion_func = &bgp_clear_node_complete;
	peer->clear_node_queue->spec.max_retries = 0;

	/* we only 'lock' this peer reference when the queue is actually active
	 */
	peer->clear_node_queue->spec.data = peer;
}

bool bgp_clear_node_queue_drain(struct peer *peer)
{
	struct work_queue *wq;
	struct work_queue_item *item;
	bool need_peer_unlock = false;

	if (!peer || !peer->clear_node_queue)
		return false;

	wq = peer->clear_node_queue;
	need_peer_unlock = work_queue_is_scheduled(wq) || !work_queue_empty(wq);

	/*
	 * During daemon termination we need the clear-route work to run
	 * synchronously before queue teardown, otherwise we only drop refs.
	 *
	 * This is intentionally done this way because we are trying to cleanup
	 * memory on shutdown and these items need to be handled no matter what.
	 */
	if (bm->terminating && wq->spec.workfunc) {
		STAILQ_FOREACH (item, &wq->items, wq)
			wq->spec.workfunc(wq, item->data);
	}

	work_queue_free_and_null(&peer->clear_node_queue);
	return need_peer_unlock;
}

static void bgp_clear_route_table(struct peer *peer, afi_t afi, safi_t safi,
				  struct bgp_table *table, enum bgp_clear_disposition disposition)
{
	struct bgp_dest *dest;
	int force = (!peer->bgp->process_queue || bm->terminating) ? 1 : 0;

	if (!table)
		table = peer->bgp->rib[afi][safi];

	/* If still no table => afi/safi isn't configured at all or smth. */
	if (!table)
		return;

	for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest)) {
		struct bgp_path_walk walk;
		struct bgp_path_info *pi;
		struct bgp_adj_in *ain;
		struct bgp_adj_in *ain_next;

		/* XXX:TODO: This is suboptimal, every non-empty route_node is
		 * queued for every clearing peer, regardless of whether it is
		 * relevant to the peer at hand.
		 *
		 * Overview: There are 3 different indices which need to be
		 * scrubbed, potentially, when a peer is removed:
		 *
		 * 1 peer's routes visible via the RIB (ie accepted routes)
		 * 2 peer's routes visible by the (optional) peer's adj-in index
		 * 3 other routes visible by the peer's adj-out index
		 *
		 * 3 there is no hurry in scrubbing, once the struct peer is
		 * removed from bgp->peer, we could just GC such deleted peer's
		 * adj-outs at our leisure.
		 *
		 * 1 and 2 must be 'scrubbed' in some way, at least made
		 * invisible via RIB index before peer session is allowed to be
		 * brought back up. So one needs to know when such a 'search' is
		 * complete.
		 *
		 * Ideally:
		 *
		 * - there'd be a single global queue or a single RIB walker
		 * - rather than tracking which route_nodes still need to be
		 *   examined on a peer basis, we'd track which peers still
		 *   aren't cleared
		 *
		 * Given that our per-peer prefix-counts now should be reliable,
		 * this may actually be achievable. It doesn't seem to be a huge
		 * problem at this time,
		 *
		 * It is possible that we have multiple paths for a prefix from
		 * a peer
		 * if that peer is using AddPath.
		 */
		ain = dest->adj_in;
		while (ain) {
			ain_next = ain->next;

			if (ain->peer == peer)
				bgp_adj_in_remove(&dest, ain);

			ain = ain_next;

			assert(dest);
		}

		if (!force) {
			struct bgp_clear_node_queue *cnq;

			/* the queue walks the paths peer sent, one of them is enough here */
			for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
				if (bgp_path_sent_by(pi, peer))
					break;
			if (!pi)
				continue;

			/* both unlocked in bgp_clear_node_queue_del */
			bgp_table_lock(bgp_dest_table(dest));
			bgp_dest_lock_node(dest);
			cnq = XCALLOC(MTYPE_BGP_CLEAR_NODE_QUEUE,
				      sizeof(struct bgp_clear_node_queue));
			cnq->dest = dest;
			cnq->disposition = disposition;
			work_queue_add(peer->clear_node_queue, cnq);
			continue;
		}

		bgp_path_walk_start_peer(&walk, dest, peer);
		while ((pi = bgp_path_walk_next(&walk))) {
			dest = bgp_path_info_reap(dest, pi);
			assert(dest);
		}
	}
	return;
}

static void bgp_clear_route_disposed(struct peer *peer, afi_t afi, safi_t safi,
				     enum bgp_clear_disposition disposition)
{
	struct bgp_rd_iter rd_it;
	struct bgp_table *table;

	if (peer->clear_node_queue == NULL)
		bgp_clear_node_queue_init(peer);

	/* bgp_fsm.c keeps sessions in state Clearing, not transitioning to
	 * Idle until it receives a Clearing_Completed event. This protects
	 * against peers which flap faster than we can we clear, which could
	 * lead to:
	 *
	 * a) race with routes from the new session being installed before
	 *    clear_route_node visits the node (to delete the route of that
	 *    peer)
	 * b) resource exhaustion, clear_route_node likely leads to an entry
	 *    on the process_main queue. Fast-flapping could cause that queue
	 *    to grow and grow.
	 */

	/* lock peer in assumption that clear-node-queue will get nodes; if so,
	 * the unlock will happen upon work-queue completion; other wise, the
	 * unlock happens at the end of this function.
	 */
	if (!event_is_scheduled(peer->clear_node_queue->event))
		peer_lock(peer);

	if (safi != SAFI_MPLS_VPN && safi != SAFI_ENCAP && safi != SAFI_EVPN)
		/* the routes of the family are in its RIB (bgp_rib_safi()) */
		bgp_clear_route_table(peer, afi, safi, peer->bgp->rib[afi][bgp_rib_safi(safi)],
				      disposition);
	else
		for (table = bgp_rd_first(&rd_it, peer->bgp->rib[afi][safi]); table;
		     table = bgp_rd_next(&rd_it)) {
			bgp_clear_route_table(peer, afi, safi, table, disposition);
		}

	/* unlock if no nodes got added to the clear-node-queue. */
	if (!event_is_scheduled(peer->clear_node_queue->event))
		peer_unlock(peer);
}

void bgp_clear_route(struct peer *peer, afi_t afi, safi_t safi)
{
	bgp_clear_route_disposed(peer, afi, safi, BGP_CLEAR_REMOVE_OR_STALE);
}

void bgp_clear_route_remove(struct peer *peer, afi_t afi, safi_t safi)
{
	bgp_clear_route_disposed(peer, afi, safi, BGP_CLEAR_REMOVE);
}

/*
 * Callback to begin or resume the rib-walk for peer clearing, with info carried in
 * a clearing context.
 */
static void clear_dests_callback(struct event *event)
{
	int ret;
	struct bgp_clearing_info *cinfo = EVENT_ARG(event);

	/* Peers can be removed from the batch. If it is empty, there is
	 * nothing left to walk for, so skip the RIB walk.
	 */
	if (bgp_clearing_batch_is_empty(cinfo)) {
		bgp_clearing_batch_completed(cinfo);
		return;
	}

	/* Begin, or continue, work */
	ret = clear_batch_rib_helper(cinfo);
	if (ret == 0) {
		/* All done, clean up context */
		bgp_clearing_batch_completed(cinfo);
	} else {
		event_add_event(bm->master, clear_dests_callback, cinfo, 0,
				&cinfo->t_sched);
	}
}

/*
 * Walk a single table for batch peer clearing processing: from its start,
 * or strictly after the key saved in cinfo if resume. Limit the number of
 * dests examined, and return -1 when reaching the limit, with the key of
 * the last dest examined saved in cinfo.
 */
static int walk_batch_table_helper(struct bgp_clearing_info *cinfo, struct bgp_table *table,
				   bool resume)
{
	int ret = 0;
	struct bgp_rib_iter it;
	struct bgp_dest *dest;
	bool force = (cinfo->bgp->process_queue == NULL);
	uint32_t examined = 0, processed = 0;

	if (resume)
		dest = bgp_rib_resume(&it, table, &cinfo->last_key, BGP_RIB_RESUME_AFTER);
	else
		dest = bgp_rib_first(&it, table);

	if (BGP_DEBUG(neighbor_events, NEIGHBOR_EVENTS_DETAIL)) {
		struct bgp_debug_vrf dv = bgp_debug_vrf_get(table->bgp);

		zlog_debug("%s: table %s/%s, (%s:%u:%u)%pBD", __func__, afi2str(table->afi),
			   safi2str(table->safi), dv.name, dv.id, dv.table_id, dest);
	}

	for (; dest; dest = bgp_rib_next(&it)) {
		struct bgp_path_walk walk;
		struct bgp_path_info *pi;
		struct bgp_adj_in *ain;
		struct bgp_adj_in *ain_next;

		examined++;
		cinfo->curr_counter++;
		cinfo->total_counter++;

		/* the walk's lock keeps dest through the removals */
		ain = dest->adj_in;
		while (ain) {
			ain_next = ain->next;

			if (bgp_clearing_batch_check_peer(cinfo, ain->peer))
				bgp_adj_in_remove(&dest, ain);

			ain = ain_next;

			assert(dest != NULL);
		}

		bgp_path_walk_start(&walk, dest);
		while ((pi = bgp_path_walk_next(&walk))) {
			if (!bgp_clearing_batch_check_peer(cinfo, pi->peer) ||
			    !bgp_path_sent_by(pi, pi->peer))
				continue;

			processed++;

			if (force) {
				dest = bgp_path_info_reap(dest, pi);
				assert(dest);
			} else {
				/* Do clearing for this pi */
				bgp_path_session_gone(dest, pi);
			}
		}

		if (cinfo->curr_counter >= bm->peer_clearing_batch_max_dests) {
			if (BGP_DEBUG(neighbor_events, NEIGHBOR_EVENTS_DETAIL))
				zlog_debug("%s: %s/%s: pfx %pFX reached limit %u", __func__,
					   afi2str(table->afi), safi2str(table->safi),
					   bgp_dest_get_prefix(dest), cinfo->curr_counter);

			/* Reset the counter, go on strictly after dest later */
			cinfo->curr_counter = 0;
			bgp_rib_iter_save(&it, &cinfo->last_key);
			bgp_rib_iter_done(&it);
			ret = -1;
			break;
		}
	}

	if (examined > 0) {
		if (BGP_DEBUG(neighbor_events, NEIGHBOR_EVENTS_DETAIL))
			zlog_debug("%s: %s/%s: examined %u dests, processed %u paths",
				   __func__, afi2str(table->afi),
				   safi2str(table->safi), examined, processed);
	}

	return ret;
}

/*
 * RIB-walking helper for batch clearing work: walk all tables, identify
 * dests that are affected by the peers in the batch, enqueue the dests for
 * async processing. A walk that reaches the limit saves its afi/safi and
 * its key, the next call goes on strictly after the key.
 */
static int clear_batch_rib_helper(struct bgp_clearing_info *cinfo)
{
	afi_t afi = AFI_IP;
	safi_t safi = SAFI_UNICAST;
	struct bgp_table *table;
	bool resume = CHECK_FLAG(cinfo->flags, BGP_CLEARING_INFO_FLAG_RESUME);

	if (resume) {
		afi = cinfo->last_afi;
		safi = cinfo->last_safi;
	}
	UNSET_FLAG(cinfo->flags, BGP_CLEARING_INFO_FLAG_RESUME);

	if (BGP_DEBUG(neighbor_events, NEIGHBOR_EVENTS_DETAIL))
		zlog_debug("%s: %s: AFI/SAFI %s/%s", __func__, resume ? "resuming" : "starting",
			   afi2str(afi), safi2str(safi));

	for (; afi < AFI_MAX; afi++, safi = SAFI_UNICAST) {
		for (; safi < SAFI_MAX; safi++, resume = false) {
			table = cinfo->bgp->rib[afi][safi];
			if (!table)
				continue;
			if (walk_batch_table_helper(cinfo, table, resume) == 0)
				continue;
			cinfo->last_afi = afi;
			cinfo->last_safi = safi;
			SET_FLAG(cinfo->flags, BGP_CLEARING_INFO_FLAG_RESUME);
			return -1;
		}
	}

	return 0;
}

/*
 * Identify prefixes that need to be cleared for a batch of peers in 'cinfo'.
 * The actual clearing processing will be done async...
 */
void bgp_clear_route_batch(struct bgp_clearing_info *cinfo)
{
	int ret;

	if (BGP_DEBUG(neighbor_events, NEIGHBOR_EVENTS_DETAIL))
		zlog_debug("%s: BGP %s, batch %u", __func__,
			   cinfo->bgp->name_pretty, cinfo->id);

	/* Walk the rib, checking the peers in the batch. If the rib walk needs
	 * to continue, a task will be scheduled
	 */
	ret = clear_batch_rib_helper(cinfo);
	if (ret == 0) {
		/* All done - clean up. */
		bgp_clearing_batch_completed(cinfo);
	} else {
		/* Handle pause/resume for the walk: we've captured key info
		 * in cinfo so we can resume later.
		 */
		if (BGP_DEBUG(neighbor_events, NEIGHBOR_EVENTS_DETAIL))
			zlog_debug("%s: reschedule cinfo at %s/%s, %pFX", __func__,
				   afi2str(cinfo->last_afi), safi2str(cinfo->last_safi),
				   &cinfo->last_key.p);
		event_add_event(bm->master, clear_dests_callback, cinfo, 0,
				&cinfo->t_sched);
	}
}

void bgp_clear_route_all(struct peer *peer)
{
	afi_t afi;
	safi_t safi;

	if (bgp_debug_neighbor_events(peer))
		zlog_debug("%s: peer %pBP", __func__, peer);

	/* We may be able to batch multiple peers' clearing work: check
	 * and see.
	 */
	if (bgp_clearing_batch_add_peer(peer->bgp, peer))
		return;

	/* each RIB once: labeled unicast's routes are cleared with unicast's (bgp_rib_safi()) */
	FOREACH_AFI_SAFI (afi, safi)
		if (bgp_rib_safi(safi) == safi)
			bgp_clear_route(peer, afi, safi);
}

/* one table of routes, the one of an RD for the families of RDs */
static void bgp_clear_adj_in_table(struct peer *peer, struct bgp_table *table)
{
	struct bgp_dest *dest;
	struct bgp_adj_in *ain;
	struct bgp_adj_in *ain_next;

	/* It is possible that we have multiple paths for a prefix from a peer
	 * if that peer is using AddPath.
	 */
	for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest)) {
		ain = dest->adj_in;

		while (ain) {
			ain_next = ain->next;

			if (ain->peer == peer)
				bgp_adj_in_remove(&dest, ain);

			ain = ain_next;

			assert(dest);
		}
	}
}

/*
 * The Adj-RIB-In of peer in afi, safi goes. It is in the family's RIB
 * (bgp_rib_safi()); the families of RDs keep it one level below, in the
 * table of each RD.
 */
void bgp_clear_adj_in(struct peer *peer, afi_t afi, safi_t safi)
{
	struct bgp_table *table = peer->bgp->rib[afi][bgp_rib_safi(safi)];
	struct bgp_table *rd_table;
	struct bgp_rd_iter rd_it;

	if (!bgp_table_rd_root(table)) {
		bgp_clear_adj_in_table(peer, table);
		return;
	}

	for (rd_table = bgp_rd_first(&rd_it, table); rd_table; rd_table = bgp_rd_next(&rd_it))
		bgp_clear_adj_in_table(peer, rd_table);
}

/* If any of the routes from the peer have been marked with the NO_LLGR
 * community, either as sent by the peer, or as the result of a configured
 * policy, they MUST NOT be retained, but MUST be removed as per the normal
 * operation of [RFC4271].
 */
void bgp_clear_stale_route(struct peer *peer, afi_t afi, safi_t safi)
{
	struct bgp_rd_iter rd_it;
	struct bgp_dest *dest;
	struct bgp_path_walk walk;
	struct bgp_path_info *pi;
	struct bgp_table *table;

	if (safi == SAFI_MPLS_VPN || safi == SAFI_ENCAP || safi == SAFI_EVPN) {
		for (table = bgp_rd_first(&rd_it, peer->bgp->rib[afi][safi]); table;
		     table = bgp_rd_next(&rd_it)) {
			struct bgp_dest *rm;

			/* look for neighbor in tables */
			for (rm = bgp_table_top(table); rm; rm = bgp_route_next(rm)) {
				bgp_path_walk_start_peer(&walk, rm, peer);
				while ((pi = bgp_path_walk_next(&walk))) {
					if (CHECK_FLAG(peer->af_sflags[afi][safi],
						       PEER_STATUS_LLGR_WAIT) &&
					    bgp_attr_get_community(pi->attr) &&
					    !bgp_path_no_llgr(pi))
						continue;
					if (!CHECK_FLAG(pi->flags,
							BGP_PATH_STALE))
						continue;

					bgp_received_path_end(pi);
				}
			}
		}
	} else {
		/*
		 * The routes of the family are in its RIB (bgp_rib_safi()):
		 * the walk and what acts on the RIB take rib_safi, the peer's
		 * state of the family takes safi.
		 */
		safi_t rib_safi = bgp_rib_safi(safi);

		for (dest = bgp_table_top(peer->bgp->rib[afi][rib_safi]); dest;
		     dest = bgp_route_next(dest)) {
			bgp_path_walk_start_peer(&walk, dest, peer);
			while ((pi = bgp_path_walk_next(&walk))) {
				if (CHECK_FLAG(peer->af_sflags[afi][safi], PEER_STATUS_LLGR_WAIT) &&
				    bgp_attr_get_community(pi->attr) && !bgp_path_no_llgr(pi))
					continue;
				if (!CHECK_FLAG(pi->flags, BGP_PATH_STALE))
					continue;
				bgp_received_path_end(pi);
			}
		}
	}
}

void bgp_set_stale_route(struct peer *peer, afi_t afi, safi_t safi)
{
	struct bgp_rd_iter rd_it;
	struct bgp_dest *dest, *ndest;
	struct bgp_path_info *pi;
	struct bgp_table *table;

	if (safi == SAFI_MPLS_VPN || safi == SAFI_ENCAP || safi == SAFI_EVPN) {
		for (table = bgp_rd_first(&rd_it, peer->bgp->rib[afi][safi]); table;
		     table = bgp_rd_next(&rd_it)) {
			for (ndest = bgp_table_top(table); ndest;
			     ndest = bgp_route_next(ndest)) {
				for (pi = bgp_dest_get_bgp_path_info(ndest); pi;
				     pi = pi->next) {
					if (!bgp_path_sent_by(pi, peer))
						continue;

					if ((CHECK_FLAG(
						    peer->af_sflags[afi][safi],
						    PEER_STATUS_ENHANCED_REFRESH))
					    && !CHECK_FLAG(pi->flags,
							   BGP_PATH_STALE)
					    && !CHECK_FLAG(
						       pi->flags,
						       BGP_PATH_UNUSEABLE)) {
						if (bgp_debug_neighbor_events(
							    peer))
							zlog_debug(
								"%pBP route-refresh for %s/%s, marking prefix %pFX as stale",
								peer,
								afi2str(afi),
								safi2str(safi),
								bgp_dest_get_prefix(
									ndest));

						bgp_path_info_set_flag(
							ndest, pi,
							BGP_PATH_STALE);
					}
				}
			}
		}
	} else {
		/* the routes of the family are in its RIB (bgp_rib_safi()) */
		for (dest = bgp_table_top(peer->bgp->rib[afi][bgp_rib_safi(safi)]); dest;
		     dest = bgp_route_next(dest)) {
			for (pi = bgp_dest_get_bgp_path_info(dest); pi;
			     pi = pi->next) {
				if (!bgp_path_sent_by(pi, peer))
					continue;

				if ((CHECK_FLAG(peer->af_sflags[afi][safi],
						PEER_STATUS_ENHANCED_REFRESH))
				    && !CHECK_FLAG(pi->flags, BGP_PATH_STALE)
				    && !CHECK_FLAG(pi->flags,
						   BGP_PATH_UNUSEABLE)) {
					if (bgp_debug_neighbor_events(peer))
						zlog_debug(
							"%pBP route-refresh for %s/%s, marking prefix %pFX as stale",
							peer, afi2str(afi),
							safi2str(safi),
							bgp_dest_get_prefix(
								dest));

					bgp_path_info_set_flag(dest, pi,
							       BGP_PATH_STALE);
				}
			}
		}
	}
}

bool bgp_outbound_policy_exists(struct peer *peer, struct bgp_filter *filter)
{
	if (peer->sort == BGP_PEER_CONFED || peer->sort == BGP_PEER_IBGP ||
	    peer->sub_sort == BGP_PEER_EBGP_OAD)
		return true;

	if (peer->sort == BGP_PEER_EBGP &&
	    (ROUTE_MAP_OUT_NAME(filter) || PREFIX_LIST_OUT_NAME(filter) ||
	     FILTER_LIST_OUT_NAME(filter) || DISTRIBUTE_OUT_NAME(filter) ||
	     UNSUPPRESS_MAP_NAME(filter)))
		return true;
	return false;
}

bool bgp_inbound_policy_exists(struct peer *peer, struct bgp_filter *filter)
{
	if (peer->sort == BGP_PEER_CONFED || peer->sort == BGP_PEER_IBGP ||
	    peer->sub_sort == BGP_PEER_EBGP_OAD)
		return true;

	if (peer->sort == BGP_PEER_EBGP
	    && (ROUTE_MAP_IN_NAME(filter) || PREFIX_LIST_IN_NAME(filter)
		|| FILTER_LIST_IN_NAME(filter)
		|| DISTRIBUTE_IN_NAME(filter)))
		return true;
	return false;
}

static void bgp_cleanup_table(struct bgp *bgp, struct bgp_table *table, afi_t afi, safi_t safi)
{
	struct bgp_dest *dest;
	struct bgp_path_info *pi;
	struct bgp_path_walk walk;

	for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest)) {
		if (dest->srv6_unicast)
			bgp_srv6_unicast_unregister_route(dest);

		bgp_path_walk_start(&walk, dest);
		while ((pi = bgp_path_walk_next(&walk))) {
			bgp_ls_withdraw_bgp_prefix(bgp, afi, safi, dest, pi);

			if (bgp_path_is_selected(pi) && bgp_zebra_announce_eligible(pi)) {
				if (bgp_fibupd_safi(safi)) {
					bgp_zebra_update_fib_install_pending(dest, bgp, false);
					bgp_zebra_withdraw_actual(dest, pi, bgp);
				}
			}

			dest = bgp_path_info_reap(dest, pi);
			assert(dest);
		}
	}
}

static void bgp_cleanup_rd_table(struct bgp_table *rd_table, void *arg)
{
	bgp_cleanup_table(arg, rd_table, rd_table->afi, rd_table->safi);
}

/* Delete all kernel routes. */
void bgp_cleanup_routes(struct bgp *bgp)
{
	safi_t safi;
	afi_t afi;

	FOREACH_AFI_SAFI (afi, safi) {
		if (!bgp_table_rd_root(bgp->rib[afi][safi])) {
			bgp_cleanup_table(bgp, bgp->rib[afi][safi], afi, safi);
			continue;
		}

		/* VPN and ENCAP and EVPN tables are two-level (RD is top level) */
		bgp_rd_tables_teardown(bgp->rib[afi][safi], bgp_cleanup_rd_table, bgp);
	}
}

bool bgp_addpath_encode_rx(struct peer *peer, afi_t afi, safi_t safi)
{
	return (CHECK_FLAG(peer->af_cap[afi][safi], PEER_CAP_ADDPATH_AF_RX_ADV)
		&& CHECK_FLAG(peer->af_cap[afi][safi],
			      PEER_CAP_ADDPATH_AF_TX_RCV));
}

/* Parse NLRI stream.  Withdraw NLRI is recognized by NULL attr
   value. */
int bgp_nlri_parse_ip(struct peer *peer, struct attr *attr,
		      struct bgp_nlri *packet)
{
	uint8_t *pnt;
	uint8_t *lim;
	struct prefix p;
	int psize;
	afi_t afi;
	safi_t safi;
	bool addpath_capable;
	uint32_t addpath_id;

	pnt = packet->nlri;
	lim = pnt + packet->length;
	afi = packet->afi;
	safi = packet->safi;
	addpath_id = 0;
	addpath_capable = bgp_addpath_encode_rx(peer, afi, safi);

	/* RFC4271 6.3 The NLRI field in the UPDATE message is checked for
	   syntactic validity.  If the field is syntactically incorrect,
	   then the Error Subcode is set to Invalid Network Field. */
	for (; pnt < lim; pnt += psize) {
		/* Clear prefix structure. */
		memset(&p, 0, sizeof(p));

		if (addpath_capable) {

			/* When packet overflow occurs return immediately. */
			if (pnt + BGP_ADDPATH_ID_LEN >= lim)
				return BGP_NLRI_PARSE_ERROR_PACKET_OVERFLOW;

			memcpy(&addpath_id, pnt, BGP_ADDPATH_ID_LEN);
			addpath_id = ntohl(addpath_id);
			pnt += BGP_ADDPATH_ID_LEN;
		}

		/* Fetch prefix length. */
		p.prefixlen = *pnt++;
		/* afi/safi validity already verified by caller,
		 * bgp_update_receive */
		p.family = afi2family(afi);

		/* Prefix length check. */
		if (p.prefixlen > prefix_blen(&p) * 8) {
			flog_err(
				EC_BGP_UPDATE_RCV,
				"%s [Error] Update packet error (wrong prefix length %d for afi %u)",
				peer->host, p.prefixlen, packet->afi);
			return BGP_NLRI_PARSE_ERROR_PREFIX_LENGTH;
		}

		/* Packet size overflow check. */
		psize = PSIZE(p.prefixlen);

		/* When packet overflow occur return immediately. */
		if (pnt + psize > lim) {
			flog_err(
				EC_BGP_UPDATE_RCV,
				"%s [Error] Update packet error (prefix length %d overflows packet)",
				peer->host, p.prefixlen);
			return BGP_NLRI_PARSE_ERROR_PACKET_OVERFLOW;
		}

		/* Defensive coding, double-check the psize fits in a struct
		 * prefix for the v4 and v6 afi's and unicast/multicast */
		if (psize > (ssize_t)sizeof(p.u.val)) {
			flog_err(
				EC_BGP_UPDATE_RCV,
				"%s [Error] Update packet error (prefix length %d too large for prefix storage %zu)",
				peer->host, p.prefixlen, sizeof(p.u.val));
			return BGP_NLRI_PARSE_ERROR_PACKET_LENGTH;
		}

		/* Fetch prefix from NLRI packet. */
		memcpy(p.u.val, pnt, psize);

		/* Check address. */
		if (afi == AFI_IP && safi == SAFI_UNICAST) {
			if (IN_CLASSD(ntohl(p.u.prefix4.s_addr))) {
				/* From RFC4271 Section 6.3:
				 *
				 * If a prefix in the NLRI field is semantically
				 * incorrect
				 * (e.g., an unexpected multicast IP address),
				 * an error SHOULD
				 * be logged locally, and the prefix SHOULD be
				 * ignored.
				 */
				flog_err(
					EC_BGP_UPDATE_RCV,
					"%s: IPv4 unicast NLRI is multicast address %pI4, ignoring",
					peer->host, &p.u.prefix4);
				continue;
			}
		}

		/* Check address. */
		if (afi == AFI_IP6 && safi == SAFI_UNICAST) {
			if (IN6_IS_ADDR_LINKLOCAL(&p.u.prefix6)) {
				flog_err(
					EC_BGP_UPDATE_RCV,
					"%s: IPv6 unicast NLRI is link-local address %pI6, ignoring",
					peer->host, &p.u.prefix6);

				continue;
			}
			if (IN6_IS_ADDR_MULTICAST(&p.u.prefix6)) {
				flog_err(
					EC_BGP_UPDATE_RCV,
					"%s: IPv6 unicast NLRI is multicast address %pI6, ignoring",
					peer->host, &p.u.prefix6);

				continue;
			}
		}

		/* Normal process. */
		if (attr)
			bgp_update(peer, &p, addpath_id, attr, afi, safi,
				   ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, NULL,
				   NULL, 0, 0, NULL, NULL);
		else
			bgp_withdraw(peer, &p, addpath_id, afi, safi, ZEBRA_ROUTE_BGP,
				     BGP_ROUTE_NORMAL, NULL, NULL, 0);
	}

	/* Packet length consistency check. */
	if (pnt != lim) {
		flog_err(
			EC_BGP_UPDATE_RCV,
			"%s [Error] Update packet error (prefix length mismatch with total length)",
			peer->host);
		return BGP_NLRI_PARSE_ERROR_PACKET_LENGTH;
	}

	return BGP_NLRI_PARSE_OK;
}

/* The network bpi is valid by its next hop: with the import check by its own prefix in the RIB */
static void bgp_nexthop_reachability_check(struct bgp_dest *dest, struct bgp_path_info *bpi)
{
	const struct bgp_path_nht_result nht = bgp_path_nht_sync(bpi);

	if (!nht.says)
		return;
	if (nht.valid) {
		bgp_path_info_set_flag(dest, bpi, BGP_PATH_VALID);
		return;
	}
	if (BGP_DEBUG(nht, NHT))
		zlog_debug("%s(%pBD): Route not in table, not advertising", __func__, dest);
	bgp_path_info_unset_flag(dest, bpi, BGP_PATH_VALID);
}

struct bgp_static *bgp_static_new(void)
{
	return XCALLOC(MTYPE_BGP_STATIC, sizeof(struct bgp_static));
}

void bgp_static_free(struct bgp_static *bgp_static)
{
	bgp_rmap_bind(&bgp_static->rmap, NULL);

	if (bgp_static->prd_pretty)
		XFREE(MTYPE_BGP_NAME, bgp_static->prd_pretty);
	XFREE(MTYPE_ATTR, bgp_static->eth_s_id);
	XFREE(MTYPE_ATTR, bgp_static->router_mac);
	XFREE(MTYPE_BGP_STATIC, bgp_static);
}

/*
 * The path of a network at dest: this node's static path that no IP-VRF
 * published. An IP-VRF's IP prefix route is at a network's RD, prefix and
 * Ethernet tag only where zebra's router-id makes the IP-VRF's RD (the
 * model refuses every RD it sees, evpn_network_rds_validate()): the path
 * stays the IP-VRF's (bgp_evpn_type5_unsourced_ask()), and a network never
 * replaces or withdraws it.
 */
static struct bgp_path_info *bgp_static_path(struct bgp *bgp, struct bgp_dest *dest)
{
	struct bgp_path_info *pi;

	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (bgp_path_is_network(bgp, pi))
			return pi;
	return NULL;
}

void bgp_static_update(struct bgp *bgp, const struct prefix *p,
		       struct bgp_static *bgp_static, afi_t afi, safi_t safi)
{
	struct bgp_dest *dest BGP_DEST_AUTOUNLOCK = NULL;
	struct bgp_path_info *pi;
	struct bgp_path_info *new;
	struct bgp_path_info_extra rmap_extra = {};
	struct bgp_path_info rmap_path = { .extra = &rmap_extra };
	struct attr attr;
	struct attr *attr_new;
	struct aspath *aspath;
	uint8_t num_labels = 0;
	struct bgp_labels labels = {};
	uint8_t nh_length = IPV6_MAX_BYTELEN;
	bool labels_same;

	assert(bgp_static);

	if (!bgp_instance_originates(bgp))
		return;

	if ((safi == SAFI_MPLS_VPN || safi == SAFI_ENCAP || safi == SAFI_EVPN) &&
	    bgp_static->label != MPLS_INVALID_LABEL)
		num_labels = 1;
	labels.num_labels = num_labels;
	if (num_labels)
		labels.label[0] = bgp_static->label;

	dest = bgp_afi_node_get(bgp->rib[afi][safi], afi, safi, p,
				&bgp_static->prd);

	bgp_attr_default_set(&attr, bgp, BGP_ORIGIN_IGP);
	/* the reference is given back by this pointer: the map may replace attr's */
	aspath = attr.aspath;

	if (afi == AFI_IP) {
		nh_length = IPV4_MAX_BYTELEN;
		bgp_attr_set(&attr, BGP_ATTR_NEXT_HOP);
	}

	attr.nexthop = bgp_static->igpnexthop;
	attr.mp_nexthop_len = nh_length;

	bgp_attr_set_med(&attr, bgp_static->igpmetric);

	if (bgp_static->atomic)
		bgp_attr_set(&attr, BGP_ATTR_ATOMIC_AGGREGATE);

	/* Store label index, if required. */
	if (bgp_static->label_index != BGP_INVALID_LABEL_INDEX) {
		attr.label_index = bgp_static->label_index;
		bgp_attr_set(&attr, BGP_ATTR_PREFIX_SID);
	}

	/*
	 * An EVPN network has no next hop of its own: an unspecified IPv4 one
	 * here, which subgroup_announce_check() puts in the session's family.
	 */
	if (safi == SAFI_EVPN || safi == SAFI_MPLS_VPN || safi == SAFI_ENCAP) {
		if (afi == AFI_IP || afi == AFI_L2VPN) {
			attr.mp_nexthop_global_in = bgp_static->igpnexthop;
			attr.mp_nexthop_len = IPV4_MAX_BYTELEN;
		}
	}

	if (afi == AFI_L2VPN) {
		struct bgp_route_evpn *bre = NULL;

		/*
		 * The overlay index (RFC 9136 section 3.2) is what the encoding
		 * of the route reads its gateway IP or ESI from: its type says
		 * which (evpn_mpattr_encode_type5()), none is sent without it.
		 */
		if (bgp_static->gatewayIp.family == AF_INET ||
		    bgp_static->gatewayIp.family == AF_INET6) {
			bre = XCALLOC(MTYPE_BGP_EVPN_OVERLAY, sizeof(struct bgp_route_evpn));
			bre->type = OVERLAY_INDEX_GATEWAY_IP;
			if (bgp_static->gatewayIp.family == AF_INET)
				ipaddr_set_v4(&bre->gw_ip, bgp_static->gatewayIp.u.prefix4);
			else
				ipaddr_set_v6(&bre->gw_ip, &bgp_static->gatewayIp.u.prefix6);
		} else if (bgp_static->eth_s_id) {
			bre = XCALLOC(MTYPE_BGP_EVPN_OVERLAY, sizeof(struct bgp_route_evpn));
			bre->type = OVERLAY_INDEX_ESI;
			bre->eth_s_id = *bgp_static->eth_s_id;
		}
		if (bre)
			bgp_attr_set_evpn_overlay(&attr, bre);
		if (bgp_static->eth_s_id)
			bgp_attr_set_esi(&attr, bgp_static->eth_s_id);
		if (bgp_static->encap_tunneltype == BGP_ENCAP_TYPE_VXLAN) {
			struct bgp_encap_type_vxlan bet;
			memset(&bet, 0, sizeof(bet));
			bet.vnid = p->u.prefix_evpn.prefix_addr.eth_tag;
			bgp_encap_type_vxlan_to_tlv(&bet, &attr);
		}
		if (bgp_static->router_mac) {
			bgp_add_routermac_ecom(&attr, bgp_static->router_mac);
		}
	}

	if (bgp_static->rmap.name &&
	    !bgp_policy_ask_made(bgp_rmap_chain(&bgp_static->rmap), afi, safi, bgp, p, 0, &attr,
				 &rmap_extra.srte_color)) {
		bgp_attr_flush(&attr);
		aspath_unintern(&aspath);
		bgp_static_withdraw(bgp, p, afi, safi, &bgp_static->prd);
		return;
	}

	bgp_nhc_add_bgpid_tlv(bgp, &attr, afi, safi, nh_length);

	if (bgp_in_graceful_shutdown(bgp))
		bgp_attr_add_gshut_community(&attr);

	attr_new = bgp_attr_intern(&attr);

	pi = bgp_static_path(bgp, dest);

	/*
	 * The label of a vpn, encap or evpn network is part of what the path
	 * says: a network whose label changed sends its path again with the
	 * new one, in place (no withdrawal).
	 */
	labels_same = !(safi == SAFI_MPLS_VPN || safi == SAFI_ENCAP || safi == SAFI_EVPN) || !pi ||
		      bgp_path_info_labels_same(pi, labels.label, labels.num_labels);

	if (pi) {
		if (!CHECK_FLAG(pi->flags, BGP_PATH_REMOVED) &&
		    !CHECK_FLAG(bgp->flags, BGP_FLAG_FORCE_STATIC_PROCESS) &&
		    attrhash_cmp(pi->attr, attr_new) && bgp_path_info_extra_same(pi, &rmap_path) &&
		    labels_same) {
			bgp_attr_unintern(&attr_new);
			aspath_unintern(&aspath);
			return;
		} else {
			/* Rewrite BGP route information. */
			if (CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
				bgp_path_info_restore(dest, pi);
			bgp_path_attr_set(dest, pi, attr_new, BGP_PATH_ATTR_SET_ROUTE);
			if (!labels_same)
				bgp_path_labels_set(dest, pi, &labels);
			bgp_path_info_extra_propagate(pi, &rmap_path);
			bgp_nexthop_reachability_check(dest, pi);

			/* Process change. */
			bgp_process(bgp, dest, pi, afi, safi);

			if (SAFI_MPLS_VPN == safi &&
			    bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT) {
				vpn_leak_to_vrf_update(bgp, pi, &bgp_static->prd, NULL);
			}

			if (SAFI_UNICAST == safi
			    && (bgp->inst_type == BGP_INSTANCE_TYPE_VRF
				|| bgp->inst_type
					   == BGP_INSTANCE_TYPE_DEFAULT)) {
				vpn_leak_from_vrf_update(bgp_get_default(), bgp,
							 pi);
			}

			bgp_ls_originate_bgp_prefix(bgp, afi, safi, dest, pi);

			aspath_unintern(&aspath);
			return;
		}
	}

	/* Make new BGP info. */
	new = info_make(ZEBRA_ROUTE_BGP, BGP_ROUTE_STATIC, 0, bgp->peer_self,
			attr_new, dest);

	if (safi == SAFI_MPLS_VPN || safi == SAFI_ENCAP || safi == SAFI_EVPN) {
		bgp_path_info_flags_init(new, BGP_PATH_VALID);
		bgp_path_info_extra_get(new);
		if (num_labels)
			new->extra->labels = bgp_labels_intern(&labels);
	}

	bgp_path_info_extra_propagate(new, &rmap_path);

	bgp_nexthop_reachability_check(dest, new);

	/* Register new BGP information. */
	bgp_path_info_add(dest, new);

	/* Process change. */
	bgp_process(bgp, dest, new, afi, safi);

	if (SAFI_UNICAST == safi &&
	    (bgp->inst_type == BGP_INSTANCE_TYPE_VRF ||
	     bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT)) {
		vpn_leak_from_vrf_update(bgp_get_default(), bgp, new);
	}

	if (SAFI_MPLS_VPN == safi &&
	    bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT) {
		vpn_leak_to_vrf_update(bgp, new, &bgp_static->prd, NULL);
	}

	/* If this is a route we should export to EVPN, process for export */

	bgp_ls_originate_bgp_prefix(bgp, afi, safi, dest, new);

	/* Unintern original. */
	aspath_unintern(&aspath);
}

void bgp_static_withdraw(struct bgp *bgp, const struct prefix *p, afi_t afi, safi_t safi,
			 const struct prefix_rd *prd)
{
	struct bgp_dest *dest;
	struct bgp_path_info *pi;

	dest = bgp_safi_node_lookup(bgp->rib[afi][safi], safi, p, prd);

	if (dest == NULL)
		return;

	pi = bgp_static_path(bgp, dest);

	/* Withdraw static BGP route from routing table. */
	if (pi) {
		if (SAFI_UNICAST == safi &&
		    (bgp->inst_type == BGP_INSTANCE_TYPE_VRF ||
		     bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT)) {
			vpn_leak_from_vrf_withdraw(bgp_get_default(), bgp, pi);
		}
		if (SAFI_MPLS_VPN == safi
		    && bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT) {
			vpn_leak_to_vrf_withdraw(pi);
		}
		/* If this is a route exported to EVPN, process for un-export. */

		bgp_ls_withdraw_bgp_prefix(bgp, afi, safi, dest, pi);

		bgp_path_info_mark_for_delete(dest, pi);
		bgp_process(bgp, dest, pi, afi, safi);
	}

	/* Unlock bgp_node_lookup. */
	bgp_dest_unlock_node(dest);
}

/* Each static network of bgp, under its RD in a two-level family, updated. */
static void bgp_static_update_all(struct bgp *bgp)
{
	struct bgp_static *bgp_static;
	struct bgp_rib_iter it;
	struct bgp_dest *dest;
	afi_t afi;
	safi_t safi;

	FOREACH_AFI_SAFI (afi, safi)
		for (dest = bgp_rib_first(&it, bgp->static_routes[afi][safi]); dest;
		     dest = bgp_rib_next(&it)) {
			bgp_static = bgp_dest_get_bgp_static_info(dest);
			if (bgp_static)
				bgp_static_update(bgp, bgp_dest_get_prefix(dest), bgp_static, afi,
						  safi);
		}
}

void bgp_static_add(struct bgp *bgp)
{
	SET_FLAG(bgp->flags, BGP_FLAG_FORCE_STATIC_PROCESS);
	bgp_static_update_all(bgp);
	UNSET_FLAG(bgp->flags, BGP_FLAG_FORCE_STATIC_PROCESS);
}

/* Called from bgp_delete().  Delete all static routes from the BGP
   instance. */
/* Withdraw and forget every static network under the RD of rd_table. */
static void bgp_static_delete_rd(struct bgp_table *rd_table, void *arg)
{
	struct bgp *bgp = arg;
	struct bgp_static *bgp_static;
	struct bgp_dest *rm;

	for (rm = bgp_table_top(rd_table); rm; rm = bgp_route_next(rm)) {
		bgp_static = bgp_dest_get_bgp_static_info(rm);
		if (!bgp_static)
			continue;

		bgp_static_withdraw(bgp, bgp_dest_get_prefix(rm), rd_table->afi, rd_table->safi,
				    &rd_table->rd);
		bgp_static_free(bgp_static);
		bgp_dest_set_bgp_static_info(rm, NULL);
		rm = bgp_dest_unlock_node(rm);
		assert(rm);
	}
}

void bgp_static_delete(struct bgp *bgp)
{
	afi_t afi;
	safi_t safi;
	struct bgp_dest *dest;
	struct bgp_static *bgp_static;

	FOREACH_AFI_SAFI (afi, safi) {
		if (bgp_table_rd_root(bgp->static_routes[afi][safi])) {
			bgp_rd_tables_teardown(bgp->static_routes[afi][safi], bgp_static_delete_rd,
					       bgp);
			continue;
		}
		for (dest = bgp_table_top(bgp->static_routes[afi][safi]); dest;
		     dest = bgp_route_next(dest)) {
			if (dest->srv6_unicast)
				bgp_srv6_unicast_unregister_route(dest);

			bgp_static = bgp_dest_get_bgp_static_info(dest);
			if (!bgp_static)
				continue;

			bgp_static_withdraw(bgp, bgp_dest_get_prefix(dest), afi, safi, NULL);
			bgp_static_free(bgp_static);
			bgp_dest_set_bgp_static_info(dest, NULL);
			dest = bgp_dest_unlock_node(dest);
			assert(dest);
		}
	}
}

void bgp_static_redo_import_check(struct bgp *bgp)
{
	/* Use this flag to force reprocessing of the route */
	SET_FLAG(bgp->flags, BGP_FLAG_FORCE_STATIC_PROCESS);
	bgp_static_update_all(bgp);
	UNSET_FLAG(bgp->flags, BGP_FLAG_FORCE_STATIC_PROCESS);
}

static void bgp_purge_af_static_redist_routes(struct bgp *bgp, afi_t afi,
					      safi_t safi)
{
	struct bgp_table *table;
	struct bgp_dest *dest;
	struct bgp_path_walk walk;
	struct bgp_path_info *pi;
	struct bgp_static *bgp_static;
	struct bgp_rib_iter it;

	/* Do not install the aggregate route if BGP is in the
	 * process of termination.
	 */
	if (CHECK_FLAG(bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS)
	    || (bgp->peer_self == NULL))
		return;
	/*
	 * Network statements, redistribution and aggregates live in the
	 * one-level RIBs. A two-level RIB holds a table per RD, no paths,
	 * at its top. Of its local routes the networks under an RD go here,
	 * EVPN's belong to the code that originates them.
	 */
	table = bgp->rib[afi][safi];
	if (bgp_table_rd_root(table)) {
		for (dest = bgp_rib_first(&it, bgp->static_routes[afi][safi]); dest;
		     dest = bgp_rib_next(&it)) {
			bgp_static = bgp_dest_get_bgp_static_info(dest);
			if (bgp_static)
				bgp_static_withdraw(bgp, bgp_dest_get_prefix(dest), afi, safi,
						    &bgp_static->prd);
		}
		return;
	}

	for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest)) {
		bgp_path_walk_start(&walk, dest);
		while ((pi = bgp_path_walk_next(&walk))) {
			if (pi->peer == bgp->peer_self &&
			    ((pi->type == ZEBRA_ROUTE_BGP && pi->sub_type == BGP_ROUTE_STATIC) ||
			     (pi->type != ZEBRA_ROUTE_BGP &&
			      pi->sub_type == BGP_ROUTE_REDISTRIBUTE))) {
				bgp_path_info_mark_for_delete(dest, pi);
				bgp_process(bgp, dest, pi, afi, safi);
			}
		}
	}
}

/*
 * Purge all networks and redistributed routes from routing table.
 * Invoked upon the instance going down.
 */
void bgp_purge_static_redist_routes(struct bgp *bgp)
{
	afi_t afi;
	safi_t safi;

	FOREACH_AFI_SAFI (afi, safi)
		bgp_purge_af_static_redist_routes(bgp, afi, safi);
}

void bgp_config_write_table_map(struct vty *vty, struct bgp *bgp, afi_t afi,
				safi_t safi)
{
	if (bgp->table_map[afi][safi].name) {
		vty_out(vty, "  table-map %s\n",
			bgp->table_map[afi][safi].name);
	}
}


struct bgp_aggregate *bgp_aggregate_new(void)
{
	return XCALLOC(MTYPE_BGP_AGGREGATE, sizeof(struct bgp_aggregate));
}

void bgp_aggregate_free(struct bgp_aggregate *aggregate)
{
	bgp_rmap_bind(&aggregate->suppress_map, NULL);
	bgp_rmap_bind(&aggregate->rmap, NULL);

	/* Free UPA routes tracking hash */
	if (aggregate->upa_routes.hh.count > 0) {
		struct bgp_upa_prefix_entry *entry;

		while ((entry = bgp_upa_prefix_hash_pop(&aggregate->upa_routes)))
			XFREE(MTYPE_BGP_AGGREGATE, entry);

		bgp_upa_prefix_hash_fini(&aggregate->upa_routes);
	}

	XFREE(MTYPE_BGP_AGGREGATE, aggregate);
}

/*
 * ============================================================================
 * UPA (Unreachable Prefix Announcement) Functions
 * ============================================================================
 */

bool bgp_path_is_upa(const struct bgp_path_info *pi)
{
	return pi && CHECK_FLAG(pi->flags, BGP_PATH_UPA);
}

uint32_t bgp_upa_received_flags(const struct peer *peer, afi_t afi, safi_t safi,
				const struct prefix *p, const struct attr *attr)
{
	const struct ecommunity *ecom = bgp_attr_get_ecommunity(attr);
	const safi_t family = bgp_peer_rx_safi(peer, afi, safi);

	for (uint32_t idx = 0; ecom && idx < ecom->size; idx++) {
		const uint8_t *ptr = ecom->val + (idx * ecom->unit_size);
		struct in_addr rid;

		if (ptr[0] != ECOMMUNITY_ENCODE_OPAQUE || ptr[1] != ECOMMUNITY_OPAQUE_SUBTYPE_UPA)
			continue;

		/* A UPA ExtCom must carry a valid (non-zero) originator Router-ID */
		memcpy(&rid.s_addr, &ptr[BGP_UPA_EXTCOM_OFF_ROUTER_ID], sizeof(rid.s_addr));
		if (rid.s_addr == INADDR_ANY) {
			if (BGP_DEBUG(upa, UPA))
				zlog_debug("%s: ignoring UPA ExtCom with zero Router-ID for %pFX from %pBP",
					   __func__, p, peer);
			continue;
		}

		if (!CHECK_FLAG(ptr[BGP_UPA_EXTCOM_OFF_FLAGS], BGP_UPA_FLAG_DROP))
			return BGP_PATH_UPA;
		if (CHECK_FLAG(peer->af_flags[afi][family], PEER_FLAG_UPA))
			return BGP_PATH_UPA | BGP_PATH_UPA_DROP;
		if (BGP_DEBUG(upa, UPA))
			zlog_debug("%s: not honoring UPA D-bit for %pFX from %pBP (neighbor UPA not enabled)",
				   __func__, p, peer);
		return BGP_PATH_UPA;
	}
	return 0;
}

bool bgp_upa_get_dbit(struct bgp_path_info *pi)
{
	if (!pi)
		return false;

	return CHECK_FLAG(pi->flags, BGP_PATH_UPA_DROP);
}

static bool bgp_upa_is_prefix_unreachable(struct bgp_dest *dest)
{
	struct bgp_path_info *pi;

	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
		if (bgp_path_is_upa(pi))
			continue;
		/*
		 * NHT clears BGP_PATH_VALID synchronously when import-check
		 * rejects our UPA blackhole, but the selection can linger
		 * until best-path is reprocessed. A path in holddown must not
		 * count as reachability, or UPA can withdraw and re-originate.
		 */
		if (BGP_PATH_HOLDDOWN(pi) || CHECK_FLAG(pi->flags, BGP_PATH_STALE))
			continue;
		if (bgp_path_is_selected(pi))
			return false;
	}
	return true;
}

static struct ecommunity *bgp_upa_create_extcomm(struct bgp *bgp, bool drop)
{
	struct ecommunity *ecomm;
	struct ecommunity_val eval;

	memset(&eval, 0, sizeof(eval));
	eval.val[0] = ECOMMUNITY_ENCODE_OPAQUE;
	eval.val[1] = ECOMMUNITY_OPAQUE_SUBTYPE_UPA;
	eval.val[BGP_UPA_EXTCOM_OFF_FLAGS] = drop ? BGP_UPA_FLAG_DROP : 0;
	memcpy(&eval.val[BGP_UPA_EXTCOM_OFF_ROUTER_ID], &bgp->router_id.s_addr, 4);

	ecomm = ecommunity_new();
	ecommunity_add_val(ecomm, &eval, false, false);

	return ecomm;
}

/*
 * UPA Extended Communities carry the originating router's BGP Router-ID.
 * A zero Router-ID (0.0.0.0) is invalid and would produce a UPA ExtCom that
 * cannot be attributed to an originator, so origination must be refused until
 * a valid Router-ID is configured/derived.
 */
static bool bgp_upa_router_id_valid(struct bgp *bgp)
{
	if (bgp->router_id.s_addr != INADDR_ANY)
		return true;

	if (BGP_DEBUG(upa, UPA))
		zlog_debug("UPA: skipping origination, BGP Router-ID is 0.0.0.0");

	return false;
}

int bgp_upa_prefix_cmp(const struct bgp_upa_prefix_entry *e1, const struct bgp_upa_prefix_entry *e2)
{
	return prefix_cmp(&e1->prefix, &e2->prefix);
}

uint32_t bgp_upa_prefix_hashfn(const struct bgp_upa_prefix_entry *entry)
{
	return prefix_hash_key(&entry->prefix);
}

static void bgp_upa_track_route(struct bgp_aggregate *aggregate, const struct prefix *prefix)
{
	struct bgp_upa_prefix_entry *entry;

	if (aggregate->upa_routes.hh.count == 0 && aggregate->upa_routes.hh.tabshift == 0)
		bgp_upa_prefix_hash_init(&aggregate->upa_routes);

	entry = XCALLOC(MTYPE_BGP_AGGREGATE, sizeof(*entry));
	prefix_copy(&entry->prefix, prefix);

	if (bgp_upa_prefix_hash_add(&aggregate->upa_routes, entry))
		XFREE(MTYPE_BGP_AGGREGATE, entry);
}

static void bgp_upa_untrack_route(struct bgp_aggregate *aggregate, const struct prefix *prefix)
{
	struct bgp_upa_prefix_entry lookup, *entry;

	if (aggregate->upa_routes.hh.count == 0)
		return;

	prefix_copy(&lookup.prefix, prefix);
	entry = bgp_upa_prefix_hash_find(&aggregate->upa_routes, &lookup);
	if (entry) {
		bgp_upa_prefix_hash_del(&aggregate->upa_routes, entry);
		XFREE(MTYPE_BGP_AGGREGATE, entry);
	}
}

static unsigned int bgp_upa_count_tracked(struct bgp_aggregate *aggregate)
{
	return aggregate->upa_routes.hh.count;
}

static bool bgp_upa_is_tracked(struct bgp_aggregate *aggregate, const struct prefix *prefix)
{
	struct bgp_upa_prefix_entry lookup;

	if (aggregate->upa_routes.hh.count == 0)
		return false;

	prefix_copy(&lookup.prefix, prefix);
	return bgp_upa_prefix_hash_find(&aggregate->upa_routes, &lookup) != NULL;
}

/*
 * The self UPA path of a prefix has one owner. The sources only say which
 * prefixes they want announced: an aggregate with UPA in its upa_routes,
 * the global UPA in bgp->upa_routes. The owner is the longest aggregate
 * with UPA that wants the prefix, else the global UPA when it wants it: an
 * aggregate's UPA wins over the global one for its contributors.
 * bgp_upa_self_path_sync() makes the one self UPA path of a prefix what
 * its owner wants (none, or one with the owner's D-bit), so a source that
 * stops wanting a prefix the other still wants hands the path over to it,
 * and a path is withdrawn only when no source wants it.
 */
static bool bgp_upa_owner(struct bgp *bgp, const struct prefix *p, afi_t afi, safi_t safi,
			  bool *drop)
{
	struct bgp_table *table = bgp->aggregate[afi][safi];
	struct bgp_dest *match, *aggr_dest;
	struct bgp_aggregate *aggregate;
	struct bgp_aggregate *owner = NULL;
	struct bgp_upa_prefix_entry lookup;

	/*
	 * The aggregates that cover p are p's node of the aggregate table, or
	 * the longest one that covers it, and its parents: the first that
	 * wants p is the longest.
	 */
	match = table ? bgp_node_match(table, p) : NULL;
	for (aggr_dest = match; aggr_dest && !owner;
	     aggr_dest = bgp_dest_parent_nolock(aggr_dest)) {
		aggregate = bgp_dest_get_bgp_aggregate_info(aggr_dest);
		if (aggregate && aggregate->upa_enabled && bgp_upa_is_tracked(aggregate, p))
			owner = aggregate;
	}
	if (match)
		bgp_dest_unlock_node(match);

	if (owner) {
		*drop = owner->upa_drop;
		return true;
	}

	if (bgp->upa_routes[afi][safi].hh.count > 0) {
		prefix_copy(&lookup.prefix, p);
		if (bgp_upa_prefix_hash_find(&bgp->upa_routes[afi][safi], &lookup)) {
			*drop = bgp->upa_drop[afi][safi];
			return true;
		}
	}

	return false;
}

static void bgp_upa_self_path_sync(struct bgp *bgp, struct bgp_dest *dest, afi_t afi, safi_t safi)
{
	const struct prefix *dest_p = bgp_dest_get_prefix(dest);
	struct bgp_path_info *pi, *new;
	struct attr attr = { 0 };
	struct attr *new_attr;
	struct ecommunity *ecomm_upa;
	bool drop = false;

	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (pi->peer == bgp->peer_self && pi->type == ZEBRA_ROUTE_BGP &&
		    bgp_path_is_upa(pi) && !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
			break;

	if (!bgp_upa_owner(bgp, dest_p, afi, safi, &drop)) {
		if (pi) {
			bgp_path_info_mark_for_delete(dest, pi);
			bgp_process(bgp, dest, pi, afi, safi);

			if (BGP_DEBUG(upa, UPA))
				zlog_debug("UPA %pFX: withdrawn", dest_p);
		}
		return;
	}

	bgp_attr_default_set(&attr, bgp, BGP_ORIGIN_INCOMPLETE);
	ecomm_upa = bgp_upa_create_extcomm(bgp, drop);
	bgp_attr_set_ecommunity(&attr, ecomm_upa);

	if (drop) {
		attr.nh_type = NEXTHOP_TYPE_BLACKHOLE;
		attr.bh_type = BLACKHOLE_UNSPEC;
	}

	/*
	 * The interned attribute holds its own references: the one of the
	 * empty AS path that bgp_attr_default_set() took goes back here,
	 * before any return.
	 */
	new_attr = bgp_attr_intern(&attr);
	bgp_attr_flush(&attr);
	aspath_unintern(&attr.aspath);

	/* the path in place is the owner's already, or is replaced */
	if (pi) {
		if (attrhash_cmp(pi->attr, new_attr)) {
			bgp_attr_unintern(&new_attr);
			return;
		}
		bgp_path_info_mark_for_delete(dest, pi);
		bgp_process(bgp, dest, pi, afi, safi);
	}

	new = info_make(ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, 0, bgp->peer_self, new_attr, dest);
	bgp_path_info_flags_init(new, BGP_PATH_VALID);
	bgp_path_info_flags_init(new, BGP_PATH_UPA);
	if (drop)
		bgp_path_info_flags_init(new, BGP_PATH_UPA_DROP);

	bgp_path_info_add(dest, new);
	bgp_process(bgp, dest, new, afi, safi);

	if (BGP_DEBUG(upa, UPA))
		zlog_debug("UPA %pFX: originated (drop=%d)", dest_p, drop);
}

/*
 * The aggregate of aggr_p wants the prefix of dest announced: false for the
 * aggregate's own prefix, which it never wants.
 */
static bool bgp_upa_aggregate_want(struct bgp *bgp, struct bgp_dest *dest,
				   const struct prefix *aggr_p, struct bgp_aggregate *aggregate,
				   afi_t afi, safi_t safi)
{
	const struct prefix *dest_p = bgp_dest_get_prefix(dest);

	if (prefix_same(dest_p, aggr_p)) {
		if (BGP_DEBUG(upa, UPA))
			zlog_debug("UPA %pFX: SKIP - this IS the aggregate prefix", dest_p);
		return false;
	}

	bgp_upa_track_route(aggregate, dest_p);
	bgp_upa_self_path_sync(bgp, dest, afi, safi);
	return true;
}

/* The aggregate no longer wants the prefix of dest announced. */
static void bgp_upa_aggregate_unwant(struct bgp *bgp, struct bgp_dest *dest,
				     struct bgp_aggregate *aggregate, afi_t afi, safi_t safi)
{
	bgp_upa_untrack_route(aggregate, bgp_dest_get_prefix(dest));
	bgp_upa_self_path_sync(bgp, dest, afi, safi);
}

void bgp_upa_originate_all(struct bgp *bgp, const struct prefix *aggr_p, afi_t afi, safi_t safi,
			   struct bgp_aggregate *aggregate)
{
	struct bgp_table *table;
	struct bgp_dest *top, *dest;
	unsigned int originated = 0;

	if (!bgp_upa_router_id_valid(bgp))
		return;

	if (BGP_DEBUG(upa, UPA))
		zlog_debug("UPA: Originating all for aggregate %pFX (max_routes=%u)", aggr_p,
			   aggregate->upa_max_routes);

	table = bgp->rib[afi][safi];
	if (!table)
		return;

	top = bgp_node_get(table, aggr_p);
	for (dest = bgp_node_get(table, aggr_p); dest; dest = bgp_route_next_until(dest, top)) {
		const struct prefix *dest_p = bgp_dest_get_prefix(dest);

		if (dest_p->prefixlen <= aggr_p->prefixlen)
			continue;

		if (!bgp_upa_is_prefix_unreachable(dest))
			continue;

		/* wanted already: the path follows the values in place */
		if (bgp_upa_is_tracked(aggregate, dest_p)) {
			bgp_upa_self_path_sync(bgp, dest, afi, safi);
			continue;
		}

		if (aggregate->upa_max_routes > 0 &&
		    bgp_upa_count_tracked(aggregate) >= aggregate->upa_max_routes)
			continue;

		if (bgp_upa_aggregate_want(bgp, dest, aggr_p, aggregate, afi, safi))
			originated++;
	}

	bgp_dest_unlock_node(top);

	if (BGP_DEBUG(upa, UPA))
		zlog_debug("UPA: Originated %u routes for aggregate %pFX", originated, aggr_p);
}

void bgp_upa_withdraw_all(struct bgp *bgp, const struct prefix *aggr_p, afi_t afi, safi_t safi)
{
	struct bgp_table *table;
	struct bgp_dest *aggr_dest, *dest;
	struct bgp_aggregate *aggregate;
	struct bgp_upa_prefix_entry *entry;
	unsigned int withdrawn = 0;

	table = bgp->rib[afi][safi];
	if (!table)
		return;

	aggr_dest = bgp_node_lookup(bgp->aggregate[afi][safi], aggr_p);
	if (!aggr_dest)
		return;

	aggregate = bgp_dest_get_bgp_aggregate_info(aggr_dest);
	bgp_dest_unlock_node(aggr_dest);

	if (!aggregate || aggregate->upa_routes.hh.count == 0)
		return;

	/* each prefix goes to the global UPA if it wants it, else is withdrawn */
	while ((entry = bgp_upa_prefix_hash_pop(&aggregate->upa_routes))) {
		dest = bgp_node_lookup(table, &entry->prefix);
		XFREE(MTYPE_BGP_AGGREGATE, entry);

		if (dest) {
			bgp_upa_self_path_sync(bgp, dest, afi, safi);
			withdrawn++;
			bgp_dest_unlock_node(dest);
		}
	}

	bgp_upa_prefix_hash_fini(&aggregate->upa_routes);

	if (BGP_DEBUG(upa, UPA))
		zlog_debug("UPA: Withdrawn %u routes for aggregate %pFX", withdrawn, aggr_p);
}

static unsigned int bgp_upa_count_tracked_hash(struct bgp_upa_prefix_hash_head *hash)
{
	return hash->hh.count;
}

static void bgp_upa_track_route_hash(struct bgp_upa_prefix_hash_head *hash, const struct prefix *p)
{
	struct bgp_upa_prefix_entry *entry;

	if (hash->hh.count == 0 && hash->hh.tabshift == 0)
		bgp_upa_prefix_hash_init(hash);

	entry = XCALLOC(MTYPE_BGP_AGGREGATE, sizeof(*entry));
	prefix_copy(&entry->prefix, p);

	if (bgp_upa_prefix_hash_add(hash, entry))
		XFREE(MTYPE_BGP_AGGREGATE, entry);
}

void bgp_upa_check_prefix_global(struct bgp *bgp, const struct prefix *p, afi_t afi, safi_t safi)
{
	struct bgp_dest *dest BGP_DEST_AUTOUNLOCK = NULL;
	bool is_unreachable;
	bool upa_exists = false;
	struct bgp_upa_prefix_entry *tracked_prefix = NULL;

	if (!bgp->upa_enabled[afi][safi])
		return;

	dest = bgp_node_lookup(bgp->rib[afi][safi], p);
	if (!dest)
		return;

	is_unreachable = bgp_upa_is_prefix_unreachable(dest);

	if (bgp->upa_routes[afi][safi].hh.count > 0) {
		struct bgp_upa_prefix_entry lookup;

		prefix_copy(&lookup.prefix, p);
		tracked_prefix = bgp_upa_prefix_hash_find(&bgp->upa_routes[afi][safi], &lookup);
		upa_exists = (tracked_prefix != NULL);
	}

	if (is_unreachable && !upa_exists) {
		uint32_t max_routes = bgp->upa_max_routes[afi][safi];
		uint32_t current_count = bgp_upa_count_tracked_hash(&bgp->upa_routes[afi][safi]);

		if (max_routes > 0 && current_count >= max_routes)
			return;

		bgp_upa_track_route_hash(&bgp->upa_routes[afi][safi], p);
		bgp_upa_self_path_sync(bgp, dest, afi, safi);
	} else if (!is_unreachable && upa_exists) {
		bgp_upa_prefix_hash_del(&bgp->upa_routes[afi][safi], tracked_prefix);
		XFREE(MTYPE_BGP_AGGREGATE, tracked_prefix);
		bgp_upa_self_path_sync(bgp, dest, afi, safi);
	}
}

void bgp_upa_originate_global(struct bgp *bgp, afi_t afi, safi_t safi)
{
	struct bgp_table *table = bgp->rib[afi][safi];
	struct bgp_dest *dest;
	uint32_t originated = 0;
	uint32_t max_routes = bgp->upa_max_routes[afi][safi];
	struct bgp_upa_prefix_entry lookup;

	if (!bgp_upa_router_id_valid(bgp))
		return;

	if (!table)
		return;

	for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest)) {
		const struct prefix *p = bgp_dest_get_prefix(dest);

		if (!bgp_upa_is_prefix_unreachable(dest))
			continue;

		/* wanted already: the path follows the values in place */
		prefix_copy(&lookup.prefix, p);
		if (bgp->upa_routes[afi][safi].hh.count > 0 &&
		    bgp_upa_prefix_hash_find(&bgp->upa_routes[afi][safi], &lookup)) {
			bgp_upa_self_path_sync(bgp, dest, afi, safi);
			continue;
		}

		if (max_routes > 0 &&
		    bgp_upa_count_tracked_hash(&bgp->upa_routes[afi][safi]) >= max_routes)
			continue;

		bgp_upa_track_route_hash(&bgp->upa_routes[afi][safi], p);
		bgp_upa_self_path_sync(bgp, dest, afi, safi);
		originated++;
	}

	if (BGP_DEBUG(upa, UPA))
		zlog_debug("UPA: Global origination complete: %u originated", originated);
}

void bgp_upa_withdraw_global(struct bgp *bgp, afi_t afi, safi_t safi)
{
	struct bgp_table *table = bgp->rib[afi][safi];
	struct bgp_upa_prefix_hash_head *upa_hash = &bgp->upa_routes[afi][safi];
	struct bgp_upa_prefix_entry *entry;
	struct bgp_dest *dest;
	uint32_t withdrawn = 0;

	if (!table || upa_hash->hh.count == 0)
		return;

	/* each prefix goes to an aggregate that wants it, else is withdrawn */
	while ((entry = bgp_upa_prefix_hash_pop(upa_hash))) {
		dest = bgp_node_lookup(table, &entry->prefix);
		XFREE(MTYPE_BGP_AGGREGATE, entry);

		if (dest) {
			bgp_upa_self_path_sync(bgp, dest, afi, safi);
			withdrawn++;
			bgp_dest_unlock_node(dest);
		}
	}

	bgp_upa_prefix_hash_fini(upa_hash);

	if (BGP_DEBUG(upa, UPA))
		zlog_debug("UPA: Global withdrawal complete: %u withdrawn", withdrawn);
}

static void bgp_upa_check_prefix_aggregates(struct bgp *bgp, struct bgp_dest *dest, afi_t afi,
					    safi_t safi, struct bgp_path_info *new_select)
{
	const struct prefix *p = bgp_dest_get_prefix(dest);
	struct bgp_table *table;
	struct bgp_dest *match, *aggr_dest;
	struct bgp_aggregate *aggregate;
	const struct prefix *aggr_prefix;

	table = bgp->aggregate[afi][safi];
	if (!table || !bgp_table_count(table))
		return;

	/* the aggregates that cover p: the longest one and its parents */
	match = bgp_node_match(table, p);
	for (aggr_dest = match; aggr_dest; aggr_dest = bgp_dest_parent_nolock(aggr_dest)) {
		aggr_prefix = bgp_dest_get_prefix(aggr_dest);
		aggregate = bgp_dest_get_bgp_aggregate_info(aggr_dest);

		if (!aggregate || !aggregate->upa_enabled)
			continue;

		bool is_tracked = bgp_upa_is_tracked(aggregate, p);
		bool is_unreachable = true;
		bool has_removed_paths = false;
		bool has_suppressed_by_this_agg = false;
		struct bgp_path_info *pi_check;

		for (pi_check = bgp_dest_get_bgp_path_info(dest); pi_check;
		     pi_check = pi_check->next) {
			if (bgp_path_is_upa(pi_check))
				continue;

			if (pi_check->extra && pi_check->extra->aggr_suppressors &&
			    listnode_lookup(pi_check->extra->aggr_suppressors, aggregate))
				has_suppressed_by_this_agg = true;

			if (CHECK_FLAG(pi_check->flags, BGP_PATH_REMOVED)) {
				has_removed_paths = true;
				continue;
			}

			if (!CHECK_FLAG(pi_check->flags, BGP_PATH_VALID))
				continue;

			is_unreachable = false;
			break;
		}

		if (has_suppressed_by_this_agg)
			is_unreachable = false;

		/* Don't originate UPA during route replacement transitions */
		if (is_unreachable && !new_select && has_removed_paths)
			is_unreachable = false;

		if (is_unreachable && !is_tracked) {
			if (aggregate->upa_max_routes > 0 &&
			    bgp_upa_count_tracked(aggregate) >= aggregate->upa_max_routes)
				continue;

			bgp_upa_aggregate_want(bgp, dest, aggr_prefix, aggregate, afi, safi);
		} else if (!is_unreachable && is_tracked) {
			bgp_upa_aggregate_unwant(bgp, dest, aggregate, afi, safi);
		}
	}
	if (match)
		bgp_dest_unlock_node(match);
}

/*
 * ============================================================================
 * End UPA Functions
 * ============================================================================
 */

/* Whether the policies of suppress-policy accept the path. */
static bool aggr_suppress_map_test(struct bgp *bgp,
				   struct bgp_aggregate *aggregate,
				   struct bgp_path_info *pi)
{
	const struct policy_chain *chain = bgp_rmap_chain(&aggregate->suppress_map);
	const struct bgp_table *table = bgp_dest_table(pi->net);

	return chain && bgp_policy_ask_suppress(chain, table->afi, table->safi, bgp, pi);
}

/** Test whether the aggregation has suppressed this path or not. */
static bool aggr_suppress_exists(struct bgp_aggregate *aggregate,
				 struct bgp_path_info *pi)
{
	if (pi->extra == NULL || pi->extra->aggr_suppressors == NULL)
		return false;

	return listnode_lookup(pi->extra->aggr_suppressors, aggregate) != NULL;
}

/**
 * Suppress this path and keep the reference.
 *
 * \returns `true` if needs processing otherwise `false`.
 */
static bool aggr_suppress_path(struct bgp_aggregate *aggregate,
			       struct bgp_path_info *pi)
{
	struct bgp_path_info_extra *pie;

	/* Path is already suppressed by this aggregation. */
	if (aggr_suppress_exists(aggregate, pi))
		return false;

	pie = bgp_path_info_extra_get(pi);

	/* This is the first suppression, allocate memory and list it. */
	if (pie->aggr_suppressors == NULL)
		pie->aggr_suppressors = list_new();

	listnode_add(pie->aggr_suppressors, aggregate);

	/* Only mark for processing if suppressed. */
	if (listcount(pie->aggr_suppressors) == 1) {
		if (BGP_DEBUG(update, UPDATE_OUT))
			zlog_debug("aggregate-address suppressing: %pFX",
				   bgp_dest_get_prefix(pi->net));

		bgp_path_info_set_flag(pi->net, pi, BGP_PATH_ATTR_CHANGED);
		return true;
	}

	return false;
}

/**
 * Unsuppress this path and remove the reference.
 *
 * \returns `true` if needs processing otherwise `false`.
 */
static bool aggr_unsuppress_path(struct bgp_aggregate *aggregate,
				 struct bgp_path_info *pi)
{
	/* Path wasn't suppressed. */
	if (!aggr_suppress_exists(aggregate, pi))
		return false;

	listnode_delete(pi->extra->aggr_suppressors, aggregate);

	/* Unsuppress and free extra memory if last item. */
	if (listcount(pi->extra->aggr_suppressors) == 0) {
		if (BGP_DEBUG(update, UPDATE_OUT))
			zlog_debug("aggregate-address unsuppressing: %pFX",
				   bgp_dest_get_prefix(pi->net));

		list_delete(&pi->extra->aggr_suppressors);
		bgp_path_info_set_flag(pi->net, pi, BGP_PATH_ATTR_CHANGED);
		return true;
	}

	return false;
}

/*
 * A contributing path of an aggregate became suppressed (aggr_suppress_path()
 * returned true): it leaves every place it is published, the peers through
 * bgp_process(), VPN leaking, EVPN type-5 and BGP-LS. aggr_contributor_restored()
 * is its reverse. Every site that suppresses or restores a contributor that
 * stays with processing goes through these two, so no site publishes less
 * than another (bgp_aggregate_toggle_suppressed() withdrew the type-5 and the
 * BGP-LS route of a contributor it restored). A contributor that leaves the
 * aggregate goes through aggr_contributor_leaves().
 */
static void aggr_contributor_suppressed(struct bgp *bgp, struct bgp_dest *dest,
					struct bgp_path_info *pi, afi_t afi, safi_t safi)
{
	bgp_process(bgp, dest, pi, afi, safi);
	if (SAFI_UNICAST == safi && (bgp->inst_type == BGP_INSTANCE_TYPE_VRF ||
				     bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT))
		vpn_leak_from_vrf_withdraw(bgp_get_default(), bgp, pi);

	bgp_ls_withdraw_bgp_prefix(bgp, afi, safi, dest, pi);
}

/* A suppressed contributing path is restored (aggr_unsuppress_path() returned true). */
static void aggr_contributor_restored(struct bgp *bgp, struct bgp_dest *dest,
				      struct bgp_path_info *pi, afi_t afi, safi_t safi)
{
	bgp_process(bgp, dest, pi, afi, safi);
	if (SAFI_UNICAST == safi && (bgp->inst_type == BGP_INSTANCE_TYPE_VRF ||
				     bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT))
		vpn_leak_from_vrf_update(bgp_get_default(), bgp, pi);

	bgp_ls_originate_bgp_prefix(bgp, afi, safi, dest, pi);
}

/*
 * pi leaves the aggregate (bgp_aggregate_decrement()) because it goes away or
 * is replaced, and the aggregate lifts its suppression of it. That publishes
 * nothing of pi: its caller has withdrawn it, or publishes what replaces it
 * once, in its final state. An export here would put a path being withdrawn
 * back into the VPN, or a path being replaced with its old attributes, where
 * the increment that follows suppresses it again and nothing takes it back.
 */
static void aggr_contributor_leaves(struct bgp_aggregate *aggregate, struct bgp *bgp,
				    struct bgp_path_info *pi, afi_t afi, safi_t safi)
{
	if (aggr_unsuppress_path(aggregate, pi))
		bgp_process(bgp, pi->net, pi, afi, safi);
}

/*
 * The summary path pi of an aggregate leaves dest and every place
 * bgp_aggregate_install() published it. Every way an aggregate stops having a
 * summary (no contributor left, a MED mismatch, its route-map denying it) goes
 * through here, so that none of them keeps the summary installed and
 * advertised.
 */
static void bgp_aggregate_withdraw_summary(struct bgp *bgp, struct bgp_dest *dest,
					   struct bgp_path_info *pi, afi_t afi, safi_t safi,
					   bool debug)
{
	bgp_path_info_mark_for_delete(dest, pi);
	bgp_process(bgp, dest, pi, afi, safi);
	if (debug)
		zlog_debug("  aggregate %pFX: uninstall", bgp_dest_get_prefix(dest));
	if (SAFI_UNICAST == safi && (bgp->inst_type == BGP_INSTANCE_TYPE_VRF ||
				     bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT))
		vpn_leak_from_vrf_withdraw(bgp_get_default(), bgp, pi);

	bgp_ls_withdraw_bgp_prefix(bgp, afi, safi, dest, pi);
}

void bgp_aggregate_install(struct bgp *bgp, afi_t afi, safi_t safi, const struct prefix *p,
			   uint8_t origin, struct aspath *aspath, struct community *community,
			   struct ecommunity *ecommunity, struct lcommunity *lcommunity,
			   uint8_t atomic_aggregate, struct bgp_aggregate *aggregate)
{
	struct bgp_dest *dest;
	struct bgp_table *table;
	struct bgp_path_info *pi, *new;
	struct attr *attr;
	bool debug = bgp_debug_aggregate(p);

	if (debug)
		zlog_debug("%s: aggregate %pFX, count %lu", __func__, p, aggregate->count);

	table = bgp->rib[afi][safi];

	dest = bgp_node_get(table, p);

	/* its live path: one that was replaced can still be in the list, also in front */
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (pi->peer == bgp->peer_self && pi->type == ZEBRA_ROUTE_BGP &&
		    pi->sub_type == BGP_ROUTE_AGGREGATE && !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
			break;

	/*
	 * If we have paths with different MEDs, or the instance has no routes
	 * of its own now, then don't install (or uninstall) the aggregate
	 * route.
	 */
	if (!bgp_instance_originates(bgp) || (aggregate->match_med && aggregate->med_mismatched)) {
		aspath_free(aspath);
		community_free(&community);
		ecommunity_free(&ecommunity);
		lcommunity_free(&lcommunity);
		if (debug)
			zlog_debug("  aggregate %pFX: %s", p,
				   bgp_instance_originates(bgp) ? "med mismatch"
								: "no device of the VRF");
		goto uninstall_aggregate_route;
	}

	if (aggregate->count > 0) {
		/*
		 * If the aggregate information has not changed
		 * no need to re-install it again.
		 */
		attr = bgp_attr_aggregate_intern(bgp, origin, aspath, community, ecommunity,
						 lcommunity, aggregate, atomic_aggregate, p, safi);
		if (!attr) {
			/*
			 * The aggregate's policy rejects the summary: the
			 * summary leaves, the contributors it suppressed come
			 * back (bgp_aggregate_delete()).
			 */
			if (pi)
				bgp_aggregate_withdraw_summary(bgp, dest, pi, afi, safi, debug);
			bgp_dest_unlock_node(dest);
			bgp_aggregate_delete(bgp, p, afi, safi, aggregate);
			if (debug)
				zlog_debug("%s: %pFX null attribute", __func__, p);
			frrtrace(4, frr_bgp, ug_bgp_aggregate_install, p, afi, safi, origin);
			return;
		}

		/* without a domain id nobody asks where the domains came from */
		if (pi && CHECK_FLAG(pi->flags, BGP_PATH_VALID) && attrhash_cmp(pi->attr, attr) &&
		    (!bgp->dpath.has_id ||
		     bgp_dpath_from_same(&aggregate->dpath.installed, &aggregate->dpath.from))) {
			aggregate->dpath.installed = aggregate->dpath.from;
			bgp_attr_unintern(&attr);
			bgp_dest_unlock_node(dest);
			if (debug)
				zlog_debug("  aggregate %pFX: duplicate", p);
			return;
		}

		/*
		 * Mark the old as unusable
		 */
		if (pi) {
			bgp_path_info_mark_for_delete(dest, pi);
			bgp_process(bgp, dest, pi, afi, safi);
			if (debug)
				zlog_debug("  aggregate %pFX: existing, removed", p);
		}


		aggregate->dpath.installed = aggregate->dpath.from;
		new = info_make(ZEBRA_ROUTE_BGP, BGP_ROUTE_AGGREGATE, 0,
				bgp->peer_self, attr, dest);

		bgp_path_info_flags_init(new, BGP_PATH_VALID);

		bgp_path_info_add(dest, new);
		bgp_process(bgp, dest, new, afi, safi);
		if (debug)
			zlog_debug("  aggregate %pFX: installed", p);
		if (SAFI_UNICAST == safi && (bgp->inst_type == BGP_INSTANCE_TYPE_VRF ||
					     bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT))
			vpn_leak_from_vrf_update(bgp_get_default(), bgp, new);
		bgp_ls_originate_bgp_prefix(bgp, afi, safi, dest, new);
	} else {
	uninstall_aggregate_route:
			/* Withdraw the aggregate route from routing table. */
			if (pi)
				bgp_aggregate_withdraw_summary(bgp, dest, pi, afi, safi, debug);
	}

	bgp_dest_unlock_node(dest);
}

/**
 * Check if the current path has different MED than other known paths.
 *
 * \returns `true` if the MED matched the others else `false`.
 */
static bool bgp_aggregate_med_match(struct bgp_aggregate *aggregate,
				    struct bgp *bgp, struct bgp_path_info *pi)
{
	uint32_t cur_med = bgp_med_value(pi->attr, bgp);

	/* This is the first route being analyzed. */
	if (!aggregate->med_initialized) {
		aggregate->med_initialized = true;
		aggregate->med_mismatched = false;
		aggregate->med_matched_value = cur_med;
	} else {
		/* Check if routes with different MED showed up. */
		if (cur_med != aggregate->med_matched_value)
			aggregate->med_mismatched = true;
	}

	return !aggregate->med_mismatched;
}

/*
 * The aggregates of bgp count pi: a usable path that is neither an
 * aggregate's own route nor a route this node originates for a prefix of
 * an aggregate that became unreachable (bgp_upa_self_path_sync()).
 */
static bool bgp_aggregate_counts(const struct bgp *bgp, const struct bgp_path_info *pi)
{
	if (BGP_PATH_HOLDDOWN(pi) || pi->sub_type == BGP_ROUTE_AGGREGATE)
		return false;
	return !(CHECK_FLAG(pi->flags, BGP_PATH_UPA) && pi->peer == bgp->peer_self);
}

/**
 * Initializes and tests all routes in the aggregate address path for MED
 * values.
 *
 * The routes are those the aggregate counts, less leaving: a path that
 * leaves the aggregate is still in the table, usable and under its old
 * attribute, while the aggregate gives it up. NULL if none leaves.
 *
 * \returns `true` if all MEDs are the same otherwise `false`.
 */
static bool bgp_aggregate_test_all_med(struct bgp_aggregate *aggregate, struct bgp *bgp,
				       const struct prefix *p, afi_t afi, safi_t safi,
				       const struct bgp_path_info *leaving)
{
	struct bgp_table *table = bgp->rib[afi][safi];
	const struct prefix *dest_p;
	struct bgp_dest *dest, *top;
	struct bgp_path_info *pi;
	bool med_matched = true;

	aggregate->med_initialized = false;
	aggregate->med_mismatched = false;

	top = bgp_node_get(table, p);
	for (dest = bgp_node_get(table, p); dest;
	     dest = bgp_route_next_until(dest, top)) {
		dest_p = bgp_dest_get_prefix(dest);
		if (dest_p->prefixlen <= p->prefixlen)
			continue;

		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
			if (pi == leaving || !bgp_aggregate_counts(bgp, pi))
				continue;
			if (!bgp_aggregate_med_match(aggregate, bgp, pi)) {
				med_matched = false;
				break;
			}
		}
		if (!med_matched) {
			bgp_dest_unlock_node(dest);
			break;
		}
	}
	bgp_dest_unlock_node(top);

	return med_matched;
}

/*
 * Whether the summary of aggregate stands for its contributors. With different MEDs
 * there is none. With different domains it goes to no other domain, in a tenant that
 * has a domain id, so the contributors have to.
 */
static bool aggr_suppresses(const struct bgp *bgp, const struct bgp_aggregate *aggregate)
{
	return AGGREGATE_MED_VALID(aggregate) &&
	       !(bgp->dpath.has_id && bgp_dpath_contributors_differ(&aggregate->dpath));
}

/**
 * Toggles the route suppression status for this aggregate address
 * configuration, of the routes that bgp_aggregate_test_all_med() tests.
 */
static void aggr_toggle_suppressed(struct bgp_aggregate *aggregate, struct bgp *bgp,
				   const struct prefix *p, afi_t afi, safi_t safi, bool suppress,
				   const struct bgp_path_info *leaving)
{
	struct bgp_table *table = bgp->rib[afi][safi];
	const struct prefix *dest_p;
	struct bgp_dest *dest, *top;
	struct bgp_path_walk walk;
	struct bgp_path_info *pi;

	/* We've found a different MED we must revert any suppressed routes. */
	top = bgp_node_get(table, p);
	for (dest = bgp_node_get(table, p); dest;
	     dest = bgp_route_next_until(dest, top)) {
		dest_p = bgp_dest_get_prefix(dest);
		if (dest_p->prefixlen <= p->prefixlen)
			continue;

		bgp_path_walk_start(&walk, dest);
		while ((pi = bgp_path_walk_next(&walk))) {
			if (pi == leaving || !bgp_aggregate_counts(bgp, pi))
				continue;

			/* We are toggling suppression back. */
			if (suppress) {
				/* Suppress route if not suppressed already. */
				if (aggr_suppress_path(aggregate, pi))
					aggr_contributor_suppressed(bgp, dest, pi, afi, safi);
				continue;
			}

			/* Install route if there is no more suppression. */
			if (aggr_unsuppress_path(aggregate, pi))
				aggr_contributor_restored(bgp, dest, pi, afi, safi);
		}
	}
	bgp_dest_unlock_node(top);
}

void bgp_aggregate_toggle_suppressed(struct bgp_aggregate *aggregate, struct bgp *bgp,
				     const struct prefix *p, afi_t afi, safi_t safi, bool suppress)
{
	aggr_toggle_suppressed(aggregate, bgp, p, afi, safi, suppress, NULL);
}

/**
 * Aggregate address MED matching incremental test: this function is called
 * when the initial aggregation occurred and we are only testing a single
 * path, that the aggregate takes in or (leaves) gives up. The MED state is
 * that of the routes it counts after that.
 *
 * In addition to testing and setting the MED validity it also installs back
 * suppressed routes (if summary is configured).
 *
 * Must not be called in `bgp_aggregate_route`.
 */
static void bgp_aggregate_med_update(struct bgp_aggregate *aggregate, struct bgp *bgp,
				     const struct prefix *p, afi_t afi, safi_t safi,
				     struct bgp_path_info *pi, bool leaves)
{
	const struct bgp_path_info *leaving = leaves ? pi : NULL;

	/* MED matching disabled. */
	if (!aggregate->match_med)
		return;

	if (aggregate->med_mismatched) {
		/* Aggregation with different MED, recheck if we have got equal MEDs now. */
		if (bgp_aggregate_test_all_med(aggregate, bgp, p, afi, safi, leaving) &&
		    aggregate->summary_only && aggr_suppresses(bgp, aggregate))
			aggr_toggle_suppressed(aggregate, bgp, p, afi, safi, true, leaving);
	} else if (!leaves) {
		bgp_aggregate_med_match(aggregate, bgp, pi);
	} else if (aggregate->count <= 1) {
		/* the last one goes: the next one gives the MED to match */
		aggregate->med_initialized = false;
	}

	/* No mismatches, just quit. */
	if (!aggregate->med_mismatched)
		return;

	/* Route summarization is disabled. */
	if (!aggregate->summary_only)
		return;

	aggr_toggle_suppressed(aggregate, bgp, p, afi, safi, false, leaving);
}

/* The totals of the aggregate as without a contributor. */
static void bgp_aggregate_totals_reset(struct bgp_aggregate *aggregate)
{
	aggregate->count = 0;
	aggregate->incomplete_origin_count = 0;
	aggregate->egp_origin_count = 0;
	hash_clean_and_free(&aggregate->aspath_hash, bgp_aggr_aspath_remove);
	hash_clean_and_free(&aggregate->community_hash, bgp_aggr_community_remove);
	hash_clean_and_free(&aggregate->ecommunity_hash, bgp_aggr_ecommunity_remove);
	hash_clean_and_free(&aggregate->lcommunity_hash, bgp_aggr_lcommunity_remove);
	bgp_dpath_contributors_clear(&aggregate->dpath);
}

/*
 * The aggregate counts pi. The values it makes of an AS set are not computed
 * again here (bgp_compute_aggregate_aspath_val() and its siblings).
 */
static void bgp_aggregate_totals_add(struct bgp_aggregate *aggregate,
				     const struct bgp_path_info *pi)
{
	aggregate->count++;
	if (pi->attr->origin == BGP_ORIGIN_INCOMPLETE)
		aggregate->incomplete_origin_count++;
	else if (pi->attr->origin == BGP_ORIGIN_EGP)
		aggregate->egp_origin_count++;
	bgp_dpath_contributor_add(&aggregate->dpath, bgp_dpath_way_of(pi),
				  bgp_attr_get_dpath(pi->attr),
				  !!bgp_attr_partial(pi->attr, BGP_ATTR_D_PATH));

	if (!aggregate->as_set)
		return;

	bgp_compute_aggregate_aspath_hash(aggregate, pi->attr->aspath);
	if (bgp_attr_get_community(pi->attr))
		bgp_compute_aggregate_community_hash(aggregate, bgp_attr_get_community(pi->attr));
	if (bgp_attr_get_ecommunity(pi->attr))
		bgp_compute_aggregate_ecommunity_hash(aggregate, bgp_attr_get_ecommunity(pi->attr));
	if (bgp_attr_get_lcommunity(pi->attr))
		bgp_compute_aggregate_lcommunity_hash(aggregate, bgp_attr_get_lcommunity(pi->attr));
}

/*
 * The aggregate suppresses the contributors that its configuration wants
 * suppressed, but for one that is leaving. Where aggr_suppresses() says no, which a
 * step can bring or end, it suppresses none: neither the summary nor the routes would
 * be announced otherwise.
 */
static void bgp_aggregate_suppress(struct bgp_aggregate *aggregate, struct bgp *bgp,
				   const struct prefix *p, afi_t afi, safi_t safi,
				   const struct bgp_path_info *leaving)
{
	struct bgp_table *table = bgp->rib[afi][safi];
	struct bgp_dest *dest, *top;
	struct bgp_path_walk walk;
	struct bgp_path_info *pi;

	top = bgp_node_get(table, p);
	for (dest = bgp_node_get(table, p); dest; dest = bgp_route_next_until(dest, top)) {
		if (bgp_dest_get_prefix(dest)->prefixlen <= p->prefixlen)
			continue;

		bgp_path_walk_start(&walk, dest);
		while ((pi = bgp_path_walk_next(&walk))) {
			if (pi == leaving || !aggr_suppresses(bgp, aggregate) ||
			    !bgp_aggregate_counts(bgp, pi))
				continue;
			if (!aggregate->summary_only && !aggr_suppress_map_test(bgp, aggregate, pi))
				continue;
			if (aggr_suppress_path(aggregate, pi))
				aggr_contributor_suppressed(bgp, dest, pi, afi, safi);
		}
	}
	bgp_dest_unlock_node(top);
}

/* Update an aggregate as routes are added/removed from the BGP table */
bool bgp_aggregate_route(struct bgp *bgp, const struct prefix *p, afi_t afi,
			 safi_t safi, struct bgp_aggregate *aggregate)
{
	struct bgp_table *table;
	struct bgp_dest *top;
	struct bgp_dest *dest;
	uint8_t origin;
	struct aspath *aspath = NULL;
	struct community *community = NULL;
	struct ecommunity *ecommunity = NULL;
	struct lcommunity *lcommunity = NULL;
	struct bgp_path_info *pi;
	uint8_t atomic_aggregate = 0;

	/* If the bgp instance is being deleted or self peer is deleted
	 * then do not create aggregate route
	 */
	if (CHECK_FLAG(bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS) ||
	    bgp->peer_self == NULL)
		return false;

	/* Initialize and test routes for MED difference. */
	if (aggregate->match_med)
		bgp_aggregate_test_all_med(aggregate, bgp, p, afi, safi, NULL);

	/*
	 * Reset the totals: we might've been called for a changed policy
	 * (bgp_policy_step()), so we must retest all more specific routes.
	 */
	bgp_aggregate_totals_reset(aggregate);

	/* ORIGIN attribute: If at least one route among routes that are
	   aggregated has ORIGIN with the value INCOMPLETE, then the
	   aggregated route must have the ORIGIN attribute with the value
	   INCOMPLETE. Otherwise, if at least one route among routes that
	   are aggregated has ORIGIN with the value EGP, then the aggregated
	   route must have the origin attribute with the value EGP. In all
	   other case the value of the ORIGIN attribute of the aggregated
	   route is INTERNAL. */
	origin = BGP_ORIGIN_IGP;

	table = bgp->rib[afi][safi];

	/*
	 * Every contributor is counted before the first one is suppressed. What
	 * a suppression sets off (a withdrawal from the VPN, and what other VRFs
	 * do on it) adds and removes other contributors at once, and that adds
	 * to and takes from the totals: they must be complete by then.
	 */
	top = bgp_node_get(table, p);
	for (dest = bgp_node_get(table, p); dest;
	     dest = bgp_route_next_until(dest, top)) {
		const struct prefix *dest_p = bgp_dest_get_prefix(dest);

		if (dest_p->prefixlen <= p->prefixlen)
			continue;

		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
			if (BGP_PATH_HOLDDOWN(pi))
				continue;

			if (bgp_attr_exists(pi->attr, BGP_ATTR_ATOMIC_AGGREGATE))
				atomic_aggregate = 1;

			if (bgp_aggregate_counts(bgp, pi))
				bgp_aggregate_totals_add(aggregate, pi);
		}
	}
	bgp_dest_unlock_node(top);

	if (aggregate->as_set) {
		bgp_compute_aggregate_aspath_val(aggregate);
		bgp_compute_aggregate_community_val(aggregate);
		bgp_compute_aggregate_ecommunity_val(aggregate);
		bgp_compute_aggregate_lcommunity_val(aggregate);
	}

	if (aggregate->summary_only || aggregate->suppress_map.name)
		bgp_aggregate_suppress(aggregate, bgp, p, afi, safi, NULL);

	if (aggregate->incomplete_origin_count > 0)
		origin = BGP_ORIGIN_INCOMPLETE;
	else if (aggregate->egp_origin_count > 0)
		origin = BGP_ORIGIN_EGP;

	if (aggregate->origin != BGP_ORIGIN_UNSPECIFIED)
		origin = aggregate->origin;

	if (aggregate->as_set) {
		if (aggregate->aspath)
			/* Retrieve aggregate route's as-path.
			 */
			aspath = aspath_dup(aggregate->aspath);

		if (aggregate->community)
			/* Retrieve aggregate route's community.
			 */
			community = community_dup(aggregate->community);

		if (aggregate->ecommunity)
			/* Retrieve aggregate route's ecommunity.
			 */
			ecommunity = ecommunity_dup(aggregate->ecommunity);

		if (aggregate->lcommunity)
			/* Retrieve aggregate route's lcommunity.
			 */
			lcommunity = lcommunity_dup(aggregate->lcommunity);
	}

	/* Unimport suppressed routes from EVPN */

	bgp_aggregate_install(bgp, afi, safi, p, origin, aspath, community,
			      ecommunity, lcommunity, atomic_aggregate,
			      aggregate);

	return true;
}

/*
 * The aggregate gives every route back that it suppresses. Its totals stay:
 * where its route-map denies the summary, the routes still contribute, and
 * the next one that comes or goes is added to them or taken from them.
 */
void bgp_aggregate_delete(struct bgp *bgp, const struct prefix *p, afi_t afi,
			  safi_t safi, struct bgp_aggregate *aggregate)
{
	/* Withdraw all UPA routes if UPA was enabled on this aggregate */
	if (aggregate->upa_enabled) {
		if (BGP_DEBUG(upa, UPA))
			zlog_debug("%s: Aggregate %pFX being deleted, withdrawing all UPA routes",
				   __func__, p);
		bgp_upa_withdraw_all(bgp, p, afi, safi);
	}

	aggr_toggle_suppressed(aggregate, bgp, p, afi, safi, false, NULL);
}

static void bgp_add_route_to_aggregate(struct bgp *bgp,
				       const struct prefix *aggr_p,
				       struct bgp_path_info *pinew, afi_t afi,
				       safi_t safi,
				       struct bgp_aggregate *aggregate)
{
	uint8_t origin;
	struct aspath *aspath = NULL;
	uint8_t atomic_aggregate = 0;
	struct community *community = NULL;
	struct ecommunity *ecommunity = NULL;
	struct lcommunity *lcommunity = NULL;
	const bool suppressed = aggr_suppresses(bgp, aggregate);

	/* ORIGIN attribute: If at least one route among routes that are
	 * aggregated has ORIGIN with the value INCOMPLETE, then the
	 * aggregated route must have the ORIGIN attribute with the value
	 * INCOMPLETE. Otherwise, if at least one route among routes that
	 * are aggregated has ORIGIN with the value EGP, then the aggregated
	 * route must have the origin attribute with the value EGP. In all
	 * other case the value of the ORIGIN attribute of the aggregated
	 * route is INTERNAL.
	 */
	origin = BGP_ORIGIN_IGP;

	aggregate->count++;
	bgp_dpath_contributor_add(&aggregate->dpath, bgp_dpath_way_of(pinew),
				  bgp_attr_get_dpath(pinew->attr),
				  !!bgp_attr_partial(pinew->attr, BGP_ATTR_D_PATH));

	/*
	 * This must be called before `summary` check to avoid
	 * "suppressing" twice.
	 */
	if (aggregate->match_med)
		bgp_aggregate_med_update(aggregate, bgp, aggr_p, afi, safi, pinew, false);

	if (aggregate->summary_only && aggr_suppresses(bgp, aggregate))
		aggr_suppress_path(aggregate, pinew);

	if (aggregate->suppress_map.name && aggr_suppresses(bgp, aggregate) &&
	    aggr_suppress_map_test(bgp, aggregate, pinew))
		aggr_suppress_path(aggregate, pinew);

	/* the first one from another domain: the others go out on their own again */
	if (suppressed && AGGREGATE_MED_VALID(aggregate) && !aggr_suppresses(bgp, aggregate))
		aggr_toggle_suppressed(aggregate, bgp, aggr_p, afi, safi, false, NULL);

	switch (pinew->attr->origin) {
	case BGP_ORIGIN_INCOMPLETE:
		aggregate->incomplete_origin_count++;
	break;
	case BGP_ORIGIN_EGP:
		aggregate->egp_origin_count++;
	break;
	default:
		/* Do nothing.
		 */
	break;
	}

	if (aggregate->incomplete_origin_count > 0)
		origin = BGP_ORIGIN_INCOMPLETE;
	else if (aggregate->egp_origin_count > 0)
		origin = BGP_ORIGIN_EGP;

	if (aggregate->origin != BGP_ORIGIN_UNSPECIFIED)
		origin = aggregate->origin;

	if (aggregate->as_set) {
		/* Compute aggregate route's as-path.
		 */
		bgp_compute_aggregate_aspath(aggregate,
					     pinew->attr->aspath);

		/* Compute aggregate route's community.
		 */
		if (bgp_attr_get_community(pinew->attr))
			bgp_compute_aggregate_community(
				aggregate, bgp_attr_get_community(pinew->attr));

		/* Compute aggregate route's extended community.
		 */
		if (bgp_attr_get_ecommunity(pinew->attr))
			bgp_compute_aggregate_ecommunity(
				aggregate,
				bgp_attr_get_ecommunity(pinew->attr));

		/* Compute aggregate route's large community.
		 */
		if (bgp_attr_get_lcommunity(pinew->attr))
			bgp_compute_aggregate_lcommunity(
				aggregate,
				bgp_attr_get_lcommunity(pinew->attr));

		/* Retrieve aggregate route's as-path.
		 */
		if (aggregate->aspath)
			aspath = aspath_dup(aggregate->aspath);

		/* Retrieve aggregate route's community.
		 */
		if (aggregate->community)
			community = community_dup(aggregate->community);

		/* Retrieve aggregate route's ecommunity.
		 */
		if (aggregate->ecommunity)
			ecommunity = ecommunity_dup(aggregate->ecommunity);

		/* Retrieve aggregate route's lcommunity.
		 */
		if (aggregate->lcommunity)
			lcommunity = lcommunity_dup(aggregate->lcommunity);
	}

	bgp_aggregate_install(bgp, afi, safi, aggr_p, origin,
			      aspath, community, ecommunity,
			      lcommunity, atomic_aggregate, aggregate);

	/* Runtime UPA origination - withdraw UPA when prefix becomes reachable.
	 * After adding a route under a UPA-enabled aggregate, check if this prefix
	 * previously had a UPA route originated. If so, withdraw the UPA (prefix
	 * is now reachable).
	 */
	if (aggregate->upa_enabled && aggregate->upa_routes.hh.count > 0) {
		const struct prefix *pi_prefix = bgp_dest_get_prefix(pinew->net);

		if (bgp_upa_is_tracked(aggregate, pi_prefix)) {
			/* UPA exists for this prefix - withdraw it (prefix is now reachable) */
			if (bgp_debug_update(NULL, pi_prefix, NULL, 1))
				zlog_debug("%s: Prefix %pFX became reachable, withdrawing UPA",
					   __func__, pi_prefix);

			bgp_upa_aggregate_unwant(bgp, pinew->net, aggregate, afi, safi);
		}
	}
}

static void bgp_remove_route_from_aggregate(struct bgp *bgp, const struct prefix *aggr_p,
					    struct bgp_path_info *pi, afi_t afi, safi_t safi,
					    struct bgp_aggregate *aggregate)
{
	uint8_t origin;
	struct aspath *aspath = NULL;
	uint8_t atomic_aggregate = 0;
	struct community *community = NULL;
	struct ecommunity *ecommunity = NULL;
	struct lcommunity *lcommunity = NULL;
	const bool suppressed = aggr_suppresses(bgp, aggregate);

	if (aggregate->summary_only && suppressed)
		aggr_contributor_leaves(aggregate, bgp, pi, afi, safi);

	if (aggregate->suppress_map.name && suppressed &&
	    aggr_suppress_map_test(bgp, aggregate, pi))
		aggr_contributor_leaves(aggregate, bgp, pi, afi, safi);

	/*
	 * This must be called after `summary`, `suppress-map` check to avoid
	 * "unsuppressing" twice.
	 */
	if (aggregate->match_med)
		bgp_aggregate_med_update(aggregate, bgp, aggr_p, afi, safi, pi, true);

	if (aggregate->count > 0)
		aggregate->count--;
	bgp_dpath_contributor_remove(&aggregate->dpath, bgp_dpath_way_of(pi),
				     bgp_attr_get_dpath(pi->attr),
				     !!bgp_attr_partial(pi->attr, BGP_ATTR_D_PATH));

	if (pi->attr->origin == BGP_ORIGIN_INCOMPLETE)
		aggregate->incomplete_origin_count--;
	else if (pi->attr->origin == BGP_ORIGIN_EGP)
		aggregate->egp_origin_count--;

	/* the last one from another domain has left */
	if (!suppressed && aggr_suppresses(bgp, aggregate) &&
	    (aggregate->summary_only || aggregate->suppress_map.name))
		bgp_aggregate_suppress(aggregate, bgp, aggr_p, afi, safi, pi);

	if (aggregate->as_set) {
		/* Remove as-path from aggregate.
		 */
		bgp_remove_aspath_from_aggregate(aggregate,
						 pi->attr->aspath);

		if (bgp_attr_get_community(pi->attr))
			/* Remove community from aggregate.
			 */
			bgp_remove_community_from_aggregate(
				aggregate, bgp_attr_get_community(pi->attr));

		if (bgp_attr_get_ecommunity(pi->attr))
			/* Remove ecommunity from aggregate.
			 */
			bgp_remove_ecommunity_from_aggregate(
				aggregate, bgp_attr_get_ecommunity(pi->attr));

		if (bgp_attr_get_lcommunity(pi->attr))
			/* Remove lcommunity from aggregate.
			 */
			bgp_remove_lcommunity_from_aggregate(
				aggregate, bgp_attr_get_lcommunity(pi->attr));
	}

	origin = BGP_ORIGIN_IGP;
	if (aggregate->incomplete_origin_count > 0)
		origin = BGP_ORIGIN_INCOMPLETE;
	else if (aggregate->egp_origin_count > 0)
		origin = BGP_ORIGIN_EGP;

	if (aggregate->origin != BGP_ORIGIN_UNSPECIFIED)
		origin = aggregate->origin;

	if (aggregate->as_set) {
		/* Retrieve aggregate route's as-path.
		 */
		if (aggregate->aspath)
			aspath = aspath_dup(aggregate->aspath);

		/* Retrieve aggregate route's community.
		 */
		if (aggregate->community)
			community = community_dup(aggregate->community);

		/* Retrieve aggregate route's ecommunity.
		 */
		if (aggregate->ecommunity)
			ecommunity = ecommunity_dup(aggregate->ecommunity);

		/* Retrieve aggregate route's lcommunity.
		 */
		if (aggregate->lcommunity)
			lcommunity = lcommunity_dup(aggregate->lcommunity);
	}

	bgp_aggregate_install(bgp, afi, safi, aggr_p, origin,
			      aspath, community, ecommunity,
			      lcommunity, atomic_aggregate, aggregate);

	/* Runtime UPA origination - originate UPA when prefix becomes unreachable.
	 * After removing a route from a UPA-enabled aggregate, check if there are any
	 * OTHER valid paths remaining for this prefix. If not, originate a UPA route.
	 *
	 * Note: At the time this function is called (from bgp_aggregate_decrement), the path
	 * being removed (pi) may still have BGP_PATH_VALID set and be the selected path,
	 * even if it's being withdrawn. This is because mark_for_delete() runs after
	 * aggregate_decrement(). Therefore, we must SKIP pi when checking for other valid paths.
	 */
	if (aggregate->upa_enabled) {
		struct bgp_path_info *pi_check;
		bool has_valid_path = false;
		const struct prefix *pi_prefix = bgp_dest_get_prefix(pi->net);

		for (pi_check = bgp_dest_get_bgp_path_info(pi->net); pi_check;
		     pi_check = pi_check->next) {
			/* Skip the path being removed */
			if (pi_check == pi)
				continue;

			/* Skip holddown paths and locally originated UPA routes */
			if (BGP_PATH_HOLDDOWN(pi_check) ||
			    CHECK_FLAG(pi_check->flags, BGP_PATH_UPA))
				continue;

			/* Found a valid path - no need to originate UPA */
			has_valid_path = true;
			break;
		}

		/* Originate UPA only if NO valid paths remain */
		if (!has_valid_path) {
			/* Enforce max-routes limit */
			if (aggregate->upa_max_routes > 0) {
				unsigned int current_count = bgp_upa_count_tracked(aggregate);

				if (current_count >= aggregate->upa_max_routes) {
					if (bgp_debug_update(NULL, pi_prefix, NULL, 1))
						zlog_debug("%s: Max-routes limit reached (%u/%u), not originating UPA for %pFX",
							   __func__, current_count,
							   aggregate->upa_max_routes, pi_prefix);
					return;
				}
			}

			if (bgp_debug_update(NULL, pi_prefix, NULL, 1))
				zlog_debug("%s: Prefix %pFX became unreachable, originating UPA",
					   __func__, pi_prefix);

			bgp_upa_aggregate_want(bgp, pi->net, aggr_p, aggregate, afi, safi);
		}
	}
}

static void bgp_aggregate_adjust_count(struct bgp *bgp, const struct prefix *p,
				       struct bgp_path_info *pi, afi_t afi, safi_t safi,
				       bool increment)
{
	struct bgp_dest *child;
	struct bgp_dest *dest;
	struct bgp_aggregate *aggregate;
	struct bgp_table *table;

	table = bgp->aggregate[afi][safi];

	/* No aggregates configured. */
	if (!bgp_table_count(table))
		return;

	if (CHECK_FLAG(bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS) || (bgp->peer_self == NULL))
		return;

	if (p->prefixlen == 0)
		return;

	if (!bgp_aggregate_counts(bgp, pi))
		return;

	/* Note: do NOT guard this with bgp_check_advertise() / FIB state.
	 * Aggregate counting tracks BGP RIB presence, not FIB installation.
	 * This helper is called from bgp_update() before bgp_process() is
	 * queued, so BGP_NODE_FIB_INSTALL_PENDING is never set yet — a
	 * bgp_check_advertise() guard here would be a no-op for its intended
	 * purpose and could incorrectly skip the count in other callers
	 * (e.g. NHT, dampening reuse) where the flag may be set.
	 */
	child = bgp_node_match(table, p);
	if (!child)
		return;

	/* Aggregate address configuration check. */
	for (dest = child; dest; dest = bgp_dest_parent_nolock(dest)) {
		const struct prefix *dest_p = bgp_dest_get_prefix(dest);

		aggregate = bgp_dest_get_bgp_aggregate_info(dest);
		if (aggregate != NULL && dest_p->prefixlen < p->prefixlen) {
			if (increment)
				bgp_add_route_to_aggregate(bgp, dest_p, pi, afi, safi, aggregate);
			else
				bgp_remove_route_from_aggregate(bgp, dest_p, pi, afi, safi,
								aggregate);
		}
	}
	bgp_dest_unlock_node(child);
}

void bgp_aggregate_increment(struct bgp *bgp, const struct prefix *p, struct bgp_path_info *pi,
			     afi_t afi, safi_t safi)
{
	bgp_aggregate_adjust_count(bgp, p, pi, afi, safi, true);
}

void bgp_aggregate_decrement(struct bgp *bgp, const struct prefix *p,
			     struct bgp_path_info *del, afi_t afi, safi_t safi)
{
	bgp_aggregate_adjust_count(bgp, p, del, afi, safi, false);
}

void bgp_aggregate_domain_changed(struct bgp *bgp)
{
	struct bgp_aggregate *aggregate;
	struct bgp_dest *dest;
	afi_t afi;
	safi_t safi;

	FOREACH_AFI_SAFI (afi, safi)
		for (dest = bgp_table_top(bgp->aggregate[afi][safi]); dest;
		     dest = bgp_route_next(dest)) {
			const struct prefix *p = bgp_dest_get_prefix(dest);

			aggregate = bgp_dest_get_bgp_aggregate_info(dest);
			if (!aggregate || !AGGREGATE_MED_VALID(aggregate) ||
			    !bgp_dpath_contributors_differ(&aggregate->dpath))
				continue;
			if (!aggr_suppresses(bgp, aggregate))
				aggr_toggle_suppressed(aggregate, bgp, p, afi, safi, false, NULL);
			else if (aggregate->summary_only || aggregate->suppress_map.name)
				bgp_aggregate_suppress(aggregate, bgp, p, afi, safi, NULL);
		}
}

/* Every aggregate of bgp is made of what is there now, or takes its route back. */
void bgp_aggregate_route_all(struct bgp *bgp)
{
	struct bgp_aggregate *aggregate;
	struct bgp_dest *dest;
	afi_t afi;
	safi_t safi;

	/* bgp_aggregate_route() makes none then, and takes none back */
	if (CHECK_FLAG(bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS) || !bgp->peer_self)
		return;

	FOREACH_AFI_SAFI (afi, safi)
		for (dest = bgp_table_top(bgp->aggregate[afi][safi]); dest;
		     dest = bgp_route_next(dest)) {
			aggregate = bgp_dest_get_bgp_aggregate_info(dest);
			if (aggregate)
				(void)bgp_aggregate_route(bgp, bgp_dest_get_prefix(dest), afi,
							  safi, aggregate);
		}
}

/* Aggregate route attribute. */
#define AGGREGATE_SUMMARY_ONLY 1

static const char *bgp_origin2str(uint8_t origin)
{
	switch (origin) {
	case BGP_ORIGIN_IGP:
		return "igp";
	case BGP_ORIGIN_EGP:
		return "egp";
	case BGP_ORIGIN_INCOMPLETE:
		return "incomplete";
	}
	return "n/a";
}

static const char *bgp_rpki_validation2str(enum rpki_states v_state)
{
	switch (v_state) {
	case RPKI_NOT_BEING_USED:
		return "not used";
	case RPKI_VALID:
		return "valid";
	case RPKI_NOTFOUND:
		return "not found";
	case RPKI_INVALID:
		return "invalid";
	}

	assert(!"We should never get here this is a dev escape");
	return "ERROR";
}

static const char *bgp_aspa_validation2str(enum aspa_states v_state)
{
	switch (v_state) {
	case ASPA_NOT_BEING_USED:
		return "not used";
	case ASPA_VALID:
		return "valid";
	case ASPA_INVALID:
		return "invalid";
	case ASPA_UNKNOWN:
		return "unknown";
	}

	assert(!"We should never get here this is a dev escape");
	return "ERROR";
}

bool bgp_aggregate_cmp_params(struct bgp_aggregate *aggregate, const char *rmap,
			      uint8_t summary_only, uint8_t as_set, uint8_t origin, bool match_med,
			      const char *suppress_map, bool upa_enabled, bool upa_drop,
			      uint32_t upa_max_routes)
{
	if ((aggregate->origin != origin) || (aggregate->as_set != as_set) ||
	    (aggregate->match_med != match_med) || (aggregate->summary_only != summary_only) ||
	    (aggregate->upa_enabled != upa_enabled) || (aggregate->upa_drop != upa_drop) ||
	    (aggregate->upa_max_routes != upa_max_routes))
		return false;

	if ((!rmap && aggregate->rmap.name) || (rmap && !aggregate->rmap.name) ||
	    (rmap && aggregate->rmap.name && !strmatch(rmap, aggregate->rmap.name)))
		return false;

	if ((!suppress_map && aggregate->suppress_map.name) ||
	    (suppress_map && !aggregate->suppress_map.name) ||
	    (suppress_map && aggregate->suppress_map.name &&
	     !strmatch(suppress_map, aggregate->suppress_map.name)))
		return false;

	return true;
}

void bgp_free_aggregate_info(struct bgp_aggregate *aggregate)
{
	if (aggregate->community)
		community_free(&aggregate->community);

	hash_clean_and_free(&aggregate->community_hash,
			    bgp_aggr_community_remove);

	if (aggregate->ecommunity)
		ecommunity_free(&aggregate->ecommunity);

	hash_clean_and_free(&aggregate->ecommunity_hash,
			    bgp_aggr_ecommunity_remove);

	if (aggregate->lcommunity)
		lcommunity_free(&aggregate->lcommunity);

	hash_clean_and_free(&aggregate->lcommunity_hash,
			    bgp_aggr_lcommunity_remove);

	if (aggregate->aspath)
		aspath_free(aggregate->aspath);

	hash_clean_and_free(&aggregate->aspath_hash, bgp_aggr_aspath_remove);
	bgp_dpath_contributors_clear(&aggregate->dpath);

	/* Free any UPA prefix entries still tracked for this aggregate. */
	if (aggregate->upa_routes.hh.count > 0) {
		struct bgp_upa_prefix_entry *entry;

		while ((entry = bgp_upa_prefix_hash_pop(&aggregate->upa_routes)))
			XFREE(MTYPE_BGP_AGGREGATE, entry);

		bgp_upa_prefix_hash_fini(&aggregate->upa_routes);
	}

	bgp_aggregate_free(aggregate);
}

/* Redistribute route treatment. */

/*
 * A redistributed path is the route of one source of zebra, named by its
 * type and instance. The VRF's own table is one source per prefix: its
 * selected route, whatever its type and instance (zebra sends the new one
 * without a delete of the old one to a client that takes both). Each
 * table-direct table is a source of its own, next to it.
 */
static bool bgp_redistributed_path_is(const struct bgp *bgp, const struct bgp_path_info *pi,
				      uint8_t type, unsigned short instance)
{
	return pi->peer == bgp->peer_self && pi->sub_type == BGP_ROUTE_REDISTRIBUTE &&
	       pi->type == type && pi->instance == instance;
}

/* The redistributed path of the source type and instance in the BGP dest node. */
static struct bgp_path_info *bgp_find_redistributed_route(struct bgp *bgp, struct bgp_dest *dest,
							  uint8_t type, unsigned short instance)
{
	struct bgp_path_info *pi;

	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (bgp_redistributed_path_is(bgp, pi, type, instance))
			return pi;
	return NULL;
}

/* The path of the VRF's own table in dest that the route of type and instance replaces. */
static struct bgp_path_info *bgp_redistributed_route_replaced(struct bgp *bgp,
							      struct bgp_dest *dest, uint8_t type,
							      unsigned short instance)
{
	struct bgp_path_info *pi;

	if (type == ZEBRA_ROUTE_TABLE_DIRECT)
		return NULL;
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (pi->peer == bgp->peer_self && pi->sub_type == BGP_ROUTE_REDISTRIBUTE &&
		    pi->type != ZEBRA_ROUTE_TABLE_DIRECT &&
		    !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED) &&
		    !bgp_redistributed_path_is(bgp, pi, type, instance))
			return pi;
	return NULL;
}

void bgp_redistribute_add(struct bgp *bgp, struct prefix *p, const union g_addr *nexthop,
			  ifindex_t ifindex, enum nexthop_types_t nhtype, uint8_t distance,
			  enum blackhole_type bhtype, uint32_t metric, uint8_t type,
			  unsigned short instance, route_tag_t tag, uint32_t seg6local_action,
			  const struct seg6local_context *seg6local_ctx)
{
	struct bgp_path_info *new;
	struct bgp_path_info *bpi;
	struct attr attr;
	struct attr *new_attr;
	struct aspath *aspath;
	afi_t afi;
	struct bgp_redist *red;
	struct interface *ifp;

	struct bgp_dest *bn BGP_DEST_AUTOUNLOCK = NULL;

	if (CHECK_FLAG(bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS) || bgp->peer_self == NULL ||
	    !bgp_instance_originates(bgp))
		return;

	frrtrace(10, frr_bgp, bgp_redistribute_add_zrecv, bgp, p, ifindex, nhtype, distance,
		 bhtype, metric, type, instance, tag);
	/* Make default attribute. */
	bgp_attr_default_set(&attr, bgp, BGP_ORIGIN_INCOMPLETE);
	/*
	 * This must not be NULL to satisfy Coverity SA
	 */
	assert(attr.aspath);
	/* the reference is given back by this pointer: the map may replace attr's */
	aspath = attr.aspath;

	switch (nhtype) {
	case NEXTHOP_TYPE_IFINDEX:
		switch (p->family) {
		case AF_INET:
			attr.nexthop.s_addr = INADDR_ANY;
			attr.mp_nexthop_len = BGP_ATTR_NHLEN_IPV4;
			attr.mp_nexthop_global_in.s_addr = INADDR_ANY;
			bgp_attr_set(&attr, BGP_ATTR_NEXT_HOP);
			break;
		case AF_INET6:
			memset(&attr.mp_nexthop_global, 0,
			       sizeof(attr.mp_nexthop_global));
			attr.mp_nexthop_len = BGP_ATTR_NHLEN_IPV6_GLOBAL;
			break;
		}
		break;
	case NEXTHOP_TYPE_IPV4:
	case NEXTHOP_TYPE_IPV4_IFINDEX:
		attr.nexthop = nexthop->ipv4;
		attr.mp_nexthop_len = BGP_ATTR_NHLEN_IPV4;
		attr.mp_nexthop_global_in = nexthop->ipv4;
		bgp_attr_set(&attr, BGP_ATTR_NEXT_HOP);
		break;
	case NEXTHOP_TYPE_IPV6:
	case NEXTHOP_TYPE_IPV6_IFINDEX:
		attr.mp_nexthop_global = nexthop->ipv6;
		attr.mp_nexthop_len = BGP_ATTR_NHLEN_IPV6_GLOBAL;
		break;
	case NEXTHOP_TYPE_BLACKHOLE:
		switch (p->family) {
		case AF_INET:
			attr.nexthop.s_addr = INADDR_ANY;
			attr.mp_nexthop_len = BGP_ATTR_NHLEN_IPV4;
			attr.mp_nexthop_global_in.s_addr = INADDR_ANY;
			bgp_attr_set(&attr, BGP_ATTR_NEXT_HOP);
			break;
		case AF_INET6:
			memset(&attr.mp_nexthop_global, 0,
			       sizeof(attr.mp_nexthop_global));
			attr.mp_nexthop_len = BGP_ATTR_NHLEN_IPV6_GLOBAL;
			break;
		}
		attr.bh_type = bhtype;
		break;
	}
	attr.nh_type = nhtype;
	attr.nh_ifindex = ifindex;
	ifp = if_lookup_by_index(ifindex, bgp->vrf_id);
	if (ifp && if_is_operative(ifp))
		SET_FLAG(attr.nh_flags, BGP_ATTR_NH_IF_OPERSTATE);
	else
		UNSET_FLAG(attr.nh_flags, BGP_ATTR_NH_IF_OPERSTATE);

	bgp_attr_set_med(&attr, metric);
	attr.distance = distance;
	attr.tag = tag;

	afi = family2afi(p->family);

	bn = bgp_afi_node_get(bgp->rib[afi][SAFI_UNICAST], afi, SAFI_UNICAST, p, NULL);
	/* The route of another type or instance of the VRF's table goes first */
	bpi = bgp_redistributed_route_replaced(bgp, bn, type, instance);
	if (bpi)
		bgp_redistribute_delete(bgp, p, bpi->type, bpi->instance);
	bpi = bgp_find_redistributed_route(bgp, bn, type, instance);
	/* the source has it in this session of zebra */
	if (bpi)
		bgp_path_info_note_unset(bpi, BGP_PATH_REDIST_UNCONFIRMED);

	/* Handle BGP-LS concerns including SRv6 localsid updates */
	bgp_ls_handle_route_add(bgp, p, afi, type, instance, seg6local_action, seg6local_ctx);

	red = bgp_redist_lookup(bgp, afi, type, instance);
	if (!red) {
		/* Incoming type not configured for redistribution.
		 * Delete any existing redistributed route.
		 */
		if (bpi)
			bgp_redistribute_delete(bgp, p, type, instance);
	} else {
		struct bgp_path_info_extra rmap_extra = {};
		struct bgp_path_info rmap_path = { .extra = &rmap_extra };

		if (red->redist_metric_flag)
			attr.med = red->redist_metric;

		if (red->rmap.name &&
		    !bgp_policy_ask_made(bgp_rmap_chain(&red->rmap), afi, SAFI_UNICAST, bgp, p,
					 type, &attr, &rmap_extra.srte_color)) {
			bgp_attr_flush(&attr);
			aspath_unintern(&aspath);
			bgp_redistribute_delete(bgp, p, type, instance);
			return;
		}

		if (bgp_in_graceful_shutdown(bgp))
			bgp_attr_add_gshut_community(&attr);

		new_attr = bgp_attr_intern(&attr);

		if (bpi) {
			if (!CHECK_FLAG(bpi->flags, BGP_PATH_REMOVED) &&
			    attrhash_cmp(bpi->attr, new_attr) &&
			    bgp_path_info_extra_same(bpi, &rmap_path)) {
				bgp_attr_unintern(&new_attr);
				aspath_unintern(&aspath);
				return;
			} else {
				/* Rewrite BGP route information. */
				if (CHECK_FLAG(bpi->flags, BGP_PATH_REMOVED))
					bgp_path_info_restore(bn, bpi);
				bgp_path_attr_set(bn, bpi, new_attr, BGP_PATH_ATTR_SET_ROUTE);
				bgp_path_info_extra_propagate(bpi, &rmap_path);

				/* Process change. */
				bgp_process(bgp, bn, bpi, afi, SAFI_UNICAST);
				aspath_unintern(&aspath);

				if ((bgp->inst_type == BGP_INSTANCE_TYPE_VRF)
				    || (bgp->inst_type
					== BGP_INSTANCE_TYPE_DEFAULT)) {

					vpn_leak_from_vrf_update(
						bgp_get_default(), bgp, bpi);
				}
				bgp_ls_originate_bgp_prefix(bgp, afi, SAFI_UNICAST, bn, bpi);
				return;
			}
		}

		new = info_make(type, BGP_ROUTE_REDISTRIBUTE, instance,
				bgp->peer_self, new_attr, bn);
		bgp_path_info_flags_init(new, BGP_PATH_VALID);
		bgp_path_info_extra_propagate(new, &rmap_path);

		bgp_path_info_add(bn, new);
		SET_FLAG(bn->flags, BGP_NODE_FIB_INSTALLED);
		bgp_process(bgp, bn, new, afi, SAFI_UNICAST);

		if ((bgp->inst_type == BGP_INSTANCE_TYPE_VRF)
		    || (bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT)) {

			vpn_leak_from_vrf_update(bgp_get_default(), bgp, new);
		}

		if (bgp->ls_info && bgp->ls_info->enable_distribution)
			bgp_ls_originate_bgp_prefix(bgp, afi, SAFI_UNICAST, bn, new);
	}

	/* Unintern original. */
	aspath_unintern(&aspath);
}

void bgp_redistribute_delete(struct bgp *bgp, struct prefix *p, uint8_t type,
			     unsigned short instance)
{
	afi_t afi;
	struct bgp_dest *dest;
	struct bgp_path_info *pi;

	afi = family2afi(p->family);
	frrtrace(4, frr_bgp, bgp_redistribute_delete_zrecv, bgp, p, type, instance);

	/* Handle BGP-LS concerns including SRv6 localsid updates */
	bgp_ls_handle_route_delete(bgp, p, afi, type, instance);

	dest = bgp_node_lookup(bgp->rib[afi][SAFI_UNICAST], p);
	if (dest) {
		pi = bgp_find_redistributed_route(bgp, dest, type, instance);
		if (pi) {
			if ((bgp->inst_type == BGP_INSTANCE_TYPE_VRF)
			    || (bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT)) {

				vpn_leak_from_vrf_withdraw(bgp_get_default(),
							   bgp, pi);
			}

			bgp_ls_withdraw_bgp_prefix(bgp, afi, SAFI_UNICAST, dest, pi);
			bgp_path_info_mark_for_delete(dest, pi);
			bgp_process(bgp, dest, pi, afi, SAFI_UNICAST);
		}
		bgp_dest_unlock_node(dest);
	}
}

/* A live redistributed path of bgp that its source has not sent again. */
static bool bgp_redistributed_path_unconfirmed(const struct bgp *bgp,
					       const struct bgp_path_info *pi)
{
	return pi->peer == bgp->peer_self && pi->sub_type == BGP_ROUTE_REDISTRIBUTE &&
	       CHECK_FLAG(pi->flags, BGP_PATH_REDIST_UNCONFIRMED) &&
	       !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED);
}

/*
 * zebra went: each redistributed path of bgp waits for its source to send
 * it again in the next session. Only a family with a redistribution has
 * such paths (bgp_redistribute_unreg() withdraws them with the entry).
 */
void bgp_redistribute_unconfirm(struct bgp *bgp)
{
	struct bgp_dest *dest;
	struct bgp_path_info *pi;
	afi_t afi;
	int type;

	for (afi = AFI_IP; afi <= AFI_IP6; afi++) {
		for (type = 0; type < ZEBRA_ROUTE_MAX; type++)
			if (bgp->redist[afi][type] && listcount(bgp->redist[afi][type]))
				break;
		if (type == ZEBRA_ROUTE_MAX)
			continue;
		for (dest = bgp_table_top(bgp->rib[afi][SAFI_UNICAST]); dest;
		     dest = bgp_route_next(dest))
			for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
				if (pi->peer == bgp->peer_self &&
				    pi->sub_type == BGP_ROUTE_REDISTRIBUTE &&
				    !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED)) {
					bgp_path_info_note_set(pi, BGP_PATH_REDIST_UNCONFIRMED);
					bgp->redist_unconfirmed[afi] = true;
				}
	}
}

/*
 * zebra has sent the snapshot of the registration of type and instance in
 * afi: the paths of that source it did not send again are gone from it.
 * Those of other sources wait for their own end. A path that zebra
 * replaces later in the session (its graceful restart keeps a route until
 * its owner is back) is sent in the snapshot and withdrawn by zebra itself.
 */
void bgp_redistribute_sweep(struct bgp *bgp, afi_t afi, int type, unsigned short instance)
{
	struct bgp_dest *dest;
	struct bgp_path_info *pi;
	struct prefix p;
	bool left = false;

	if ((afi != AFI_IP && afi != AFI_IP6) || !bgp->redist_unconfirmed[afi])
		return;
	for (dest = bgp_table_top(bgp->rib[afi][SAFI_UNICAST]); dest; dest = bgp_route_next(dest))
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
			if (!bgp_redistributed_path_unconfirmed(bgp, pi))
				continue;
			if (pi->type != type || pi->instance != instance) {
				left = true;
				continue;
			}
			prefix_copy(&p, bgp_dest_get_prefix(dest));
			bgp_redistribute_delete(bgp, &p, type, instance);
		}
	if (!left)
		bgp->redist_unconfirmed[afi] = false;
}

/* Withdraw specified route type's route. */
void bgp_redistribute_withdraw(struct bgp *bgp, afi_t afi, int type,
			       unsigned short instance)
{
	struct bgp_dest *dest;
	struct bgp_path_info *pi;
	struct bgp_table *table;

	table = bgp->rib[afi][SAFI_UNICAST];

	for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest)) {
		pi = bgp_find_redistributed_route(bgp, dest, type, instance);
		if (pi) {
			/* the selection after the withdrawal registers it again */
			if (dest->srv6_unicast)
				bgp_srv6_unicast_unregister_route(dest);
			if ((bgp->inst_type == BGP_INSTANCE_TYPE_VRF)
			    || (bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT)) {

				vpn_leak_from_vrf_withdraw(bgp_get_default(),
							   bgp, pi);
			}

			bgp_ls_withdraw_bgp_prefix(bgp, afi, SAFI_UNICAST, dest, pi);
			bgp_path_info_mark_for_delete(dest, pi);
			if (!CHECK_FLAG(bgp->flags,
					BGP_FLAG_DELETE_IN_PROGRESS))
				bgp_process(bgp, dest, pi, afi, SAFI_UNICAST);
			else {
				dest = bgp_path_info_reap(dest, pi);
				assert(dest);
			}
		}
	}
}

/* Static function to display route. */
static void route_vty_out_route(struct bgp_dest *dest, const struct prefix *p, struct vty *vty,
				json_object *json, bool wide, char *rd_str)
{
	int len = 0;
	char buf[INET6_ADDRSTRLEN];

	if (p->family == AF_INET) {
		if (!json) {
			len = vty_out(vty, "%pFX", p);
		} else {
			json_object_string_add(json, "prefix",
					       inet_ntop(p->family,
							 &p->u.prefix, buf,
							 sizeof(buf)));
			json_object_int_add(json, "prefixLen", p->prefixlen);
			json_object_string_addf(json, "network", "%pFX", p);
			json_object_int_add(json, "version", dest->version);
		}
	} else if (p->family == AF_ETHERNET) {
		len = vty_out(vty, "%pFX", p);
	} else if (p->family == AF_EVPN) {
		if (!json) {
			len = vty_out(vty, "%pFX", (struct prefix_evpn *)p);
			if (rd_str)
				len += vty_out(vty, " RD %s", rd_str);
		} else
			bgp_evpn_route2json((struct prefix_evpn *)p, json);
	} else if (p->family == AF_FLOWSPEC) {
		route_vty_out_flowspec(vty, p, NULL,
			       json ?
			       NLRI_STRING_FORMAT_JSON_SIMPLE :
			       NLRI_STRING_FORMAT_MIN, json);
	} else if (dest->ls_nlri) {
		char nlri_str[1024];

		bgp_ls_nlri_format(dest->ls_nlri, nlri_str, sizeof(nlri_str));
		if (!json) {
			len = vty_out(vty, "%s", nlri_str);
		} else {
			json_object *json_nlri = bgp_ls_nlri_to_json(dest->ls_nlri);

			json_object_string_add(json, "nlriStr", nlri_str);
			json_object_object_add(json, "nlri", json_nlri);
		}
	} else {
		if (!json)
			len = vty_out(vty, "%pFX", p);
		else {
			json_object_string_add(json, "prefix",
					       inet_ntop(p->family,
							 &p->u.prefix, buf,
							 sizeof(buf)));
			json_object_int_add(json, "prefixLen", p->prefixlen);
			json_object_string_addf(json, "network", "%pFX", p);
			json_object_int_add(json, "version", dest->version);
		}
	}

	if (!json) {
		len = wide ? (45 - len) : (17 - len);
		if (len < 1)
			vty_out(vty, "\n%*s", 20, " ");
		else
			vty_out(vty, "%*s", len, " ");
	}
}

enum bgp_display_type {
	normal_list,
};

const char *bgp_path_selection_reason2str(enum bgp_path_selection_reason reason)
{
	switch (reason) {
	case bgp_path_selection_none:
		return "Nothing to Select";
	case bgp_path_selection_first:
		return "First path received";
	case bgp_path_selection_evpn_mobility:
		return "EVPN MAC mobility";
	case bgp_path_selection_evpn_immutable:
		return "EVPN immutable binding";
	case bgp_path_selection_evpn_sticky_mac:
		return "EVPN Sticky Mac";
	case bgp_path_selection_evpn_seq:
		return "EVPN sequence number";
	case bgp_path_selection_evpn_lower_ip:
		return "EVPN lower IP";
	case bgp_path_selection_evpn_lower_mac:
		return "EVPN lower MAC";
	case bgp_path_selection_evpn_local_path:
		return "EVPN local ES path";
	case bgp_path_selection_evpn_non_proxy:
		return "EVPN non proxy";
	case bgp_path_selection_admin_distance:
		return "Admin Distance";
	case bgp_path_selection_weight:
		return "Weight";
	case bgp_path_selection_local_pref:
		return "Local Pref";
	case bgp_path_selection_dpath:
		return "D-PATH";
	case bgp_path_selection_accept_own:
		return "Accept Own";
	case bgp_path_selection_local_route:
		return "Local Route";
	case bgp_path_selection_aigp:
		return "AIGP";
	case bgp_path_selection_confed_as_path:
		return "Confederation based AS Path";
	case bgp_path_selection_as_path:
		return "AS Path";
	case bgp_path_selection_origin:
		return "Origin";
	case bgp_path_selection_med:
		return "MED";
	case bgp_path_selection_peer:
		return "Peer Type";
	case bgp_path_selection_confed:
		return "Confed Peer Type";
	case bgp_path_selection_igp_metric:
		return "IGP Metric";
	case bgp_path_selection_mpls_over_srv6:
		return "MPLS over SRv6";
	case bgp_path_selection_older:
		return "Older Path";
	case bgp_path_selection_router_id:
		return "Router ID";
	case bgp_path_selection_cluster_length:
		return "Cluster length";
	case bgp_path_selection_stale:
		return "Path Staleness";
	case bgp_path_selection_local_configured:
		return "Locally configured route";
	case bgp_path_selection_neighbor_ip:
		return "Neighbor IP";
	case bgp_path_selection_source:
		return "Path Source";
	case bgp_path_selection_default:
		return "Nothing left to compare";
	}
	return "Invalid (internal error)";
}

/*
 * What the validators say of a path in the table. They read the AS path, and are
 * asked as the import policies ask: without the AS that receipt has put in front.
 */
static enum rpki_states path_rpki_state(const struct bgp_path_info *pi, const struct prefix *prefix)
{
	struct aspath *aspath = bgp_own_as_path_behind(pi);
	struct attr attr = { .aspath = aspath };
	enum rpki_states state = bgp_prefix_rpki_state(pi->peer, &attr, prefix);

	aspath_unintern(&aspath);
	return state;
}

static enum aspa_states path_aspa_state(const struct bgp_path_info *pi, int direction)
{
	struct aspath *aspath = bgp_own_as_path_behind(pi);
	struct attr attr = { .aspath = aspath };
	enum aspa_states state = bgp_path_aspa_state(pi->peer, &attr, direction);

	aspath_unintern(&aspath);
	return state;
}

/* Print the short form route status for a bgp_path_info */
static void route_vty_short_status_out(struct vty *vty,
				       struct bgp_path_info *path,
				       const struct prefix *p,
				       json_object *json_path)
{
	enum rpki_states rpki_state;

	/* RPKI validation state */
	rpki_state = path_rpki_state(path, p);

	if (json_path) {
		if (rpki_state == RPKI_VALID)
			json_object_boolean_true_add(json_path, "rpkiValid");
		else if (rpki_state == RPKI_INVALID)
			json_object_boolean_true_add(json_path, "rpkiInvalid");
		else if (rpki_state == RPKI_NOTFOUND)
			json_object_boolean_true_add(json_path, "rpkiNotFound");

		/* Route status display. */
		if (CHECK_FLAG(path->flags, BGP_PATH_REMOVED))
			json_object_boolean_true_add(json_path, "removed");

		if (CHECK_FLAG(path->flags, BGP_PATH_STALE))
			json_object_boolean_true_add(json_path, "stale");

		if (path->extra && bgp_path_suppressed(path))
			json_object_boolean_true_add(json_path, "suppressed");

		if (CHECK_FLAG(path->flags, BGP_PATH_UNSORTED))
			json_object_boolean_true_add(json_path, "unsorted");

		if (CHECK_FLAG(path->flags, BGP_PATH_VALID)
		    && !CHECK_FLAG(path->flags, BGP_PATH_HISTORY))
			json_object_boolean_true_add(json_path, "valid");

		if (bgp_evpn_outdated(path))
			json_object_boolean_true_add(json_path, "outdated");

		/* Selected */
		if (CHECK_FLAG(path->flags, BGP_PATH_HISTORY))
			json_object_boolean_true_add(json_path, "history");

		if (CHECK_FLAG(path->flags, BGP_PATH_DAMPED))
			json_object_boolean_true_add(json_path, "damped");

		if (bgp_path_is_selected(path)) {
			json_object_boolean_true_add(json_path, "bestpath");
			json_object_string_add(json_path, "selectionReason",
					       bgp_path_selection_reason2str(
						       path->net->reason));
		}

		if (CHECK_FLAG(path->flags, BGP_PATH_MULTIPATH))
			json_object_boolean_true_add(json_path, "multipath");

		/* Internal route. */
		if ((path->peer->as)
		    && (path->peer->as == path->peer->local_as))
			json_object_string_add(json_path, "pathFrom",
					       "internal");
		else
			json_object_string_add(json_path, "pathFrom",
					       "external");

		return;
	}

	if (rpki_state == RPKI_VALID)
		vty_out(vty, "V");
	else if (rpki_state == RPKI_INVALID)
		vty_out(vty, "I");
	else if (rpki_state == RPKI_NOTFOUND)
		vty_out(vty, "N");
	else
		vty_out(vty, " ");

	/* Route status display. */
	if (CHECK_FLAG(path->flags, BGP_PATH_REMOVED))
		vty_out(vty, "R");
	else if (CHECK_FLAG(path->flags, BGP_PATH_STALE))
		vty_out(vty, "S");
	else if (bgp_path_suppressed(path))
		vty_out(vty, "s");
	else if (CHECK_FLAG(path->flags, BGP_PATH_VALID)
		 && !CHECK_FLAG(path->flags, BGP_PATH_HISTORY))
		vty_out(vty, "*");
	else
		vty_out(vty, " ");

	/* Selected */
	if (CHECK_FLAG(path->flags, BGP_PATH_HISTORY))
		vty_out(vty, "h");
	else if (CHECK_FLAG(path->flags, BGP_PATH_UNSORTED))
		vty_out(vty, "u");
	else if (CHECK_FLAG(path->flags, BGP_PATH_DAMPED))
		vty_out(vty, "d");
	else if (bgp_path_is_selected(path))
		vty_out(vty, ">");
	else if (CHECK_FLAG(path->flags, BGP_PATH_MULTIPATH))
		vty_out(vty, "=");
	else
		vty_out(vty, " ");

	/* Internal route. */
	if (path->peer && (path->peer->as)
	    && (path->peer->as == path->peer->local_as))
		vty_out(vty, "i");
	else
		vty_out(vty, " ");

	/* adding space between next column */
	vty_out(vty, " ");
}

static char *bgp_nexthop_hostname(struct peer *peer,
				  struct bgp_nexthop_cache *bnc)
{
	if (peer->hostname
	    && CHECK_FLAG(peer->bgp->flags, BGP_FLAG_SHOW_NEXTHOP_HOSTNAME))
		return peer->hostname;
	return NULL;
}

/* called from terminal list command */
void route_vty_out(struct vty *vty, const struct prefix *p, struct bgp_path_info *path,
		   int display, struct attr *pattr, safi_t safi, json_object *json_paths,
		   bool wide, char *rd_str)
{
	int len;
	struct attr *attr = pattr ? pattr : path->attr;
	json_object *json_path = NULL;
	json_object *json_nexthops = NULL;
	json_object *json_nexthop_global = NULL;
	json_object *json_nexthop_ll = NULL;
	json_object *json_ext_community = NULL;
	char vrf_id_str[VRF_NAMSIZ] = {0};
	bool nexthop_self =
		CHECK_FLAG(path->flags, BGP_PATH_ANNC_NH_SELF) ? true : false;
	bool nexthop_othervrf = false;
	vrf_id_t nexthop_vrfid = VRF_DEFAULT;
	const char *nexthop_vrfname = VRF_DEFAULT_NAME;
	char *nexthop_hostname =
		bgp_nexthop_hostname(path->peer, path->nexthop);
	char esi_buf[ESI_STR_LEN];
	bool ll_nexthop_only = attr->mp_nexthop_len == BGP_ATTR_NHLEN_IPV6_GLOBAL &&
			       PEER_HAS_LINK_LOCAL_CAPABILITY(path->peer);

	if (json_paths)
		json_path = json_object_new_object();

	/* short status lead text */
	route_vty_short_status_out(vty, path, p, json_path);

	if (!json_paths) {
		/* print prefix and mask */
		if (!display)
			route_vty_out_route(path->net, p, vty, json_path, wide, rd_str);
		else
			vty_out(vty, "%*s", (wide ? 45 : 17), " ");
	} else {
		route_vty_out_route(path->net, p, vty, json_path, wide, rd_str);
	}

	/*
	 * If vrf id of nexthop is different from that of prefix,
	 * set up printable string to append
	 */
	if (path->extra && path->extra->vrfleak &&
	    path->extra->vrfleak->bgp_orig) {
		const char *self = "";

		if (nexthop_self)
			self = "<";

		nexthop_othervrf = true;
		nexthop_vrfid = path->extra->vrfleak->bgp_orig->vrf_id;

		if (path->extra->vrfleak->bgp_orig->vrf_id == VRF_UNKNOWN)
			snprintf(vrf_id_str, sizeof(vrf_id_str),
				"@%s%s", VRFID_NONE_STR, self);
		else
			snprintf(vrf_id_str, sizeof(vrf_id_str), "@%u%s",
				 path->extra->vrfleak->bgp_orig->vrf_id, self);

		if (path->extra->vrfleak->bgp_orig->inst_type !=
		    BGP_INSTANCE_TYPE_DEFAULT)

			nexthop_vrfname = path->extra->vrfleak->bgp_orig->name;
	} else {
		const char *self = "";

		if (nexthop_self)
			self = "<";

		snprintf(vrf_id_str, sizeof(vrf_id_str), "%s", self);
	}

	/*
	 * For ENCAP and EVPN routes, nexthop address family is not
	 * necessarily the same as the prefix address family.
	 * Both SAFI_MPLS_VPN and SAFI_ENCAP use the MP nexthop field
	 * EVPN routes are also exchanged with a MP nexthop. Currently,
	 * this
	 * is only IPv4, the value will be present in either
	 * attr->nexthop or
	 * attr->mp_nexthop_global_in
	 */
	if ((safi == SAFI_ENCAP) || (safi == SAFI_MPLS_VPN)) {
		char nexthop[128];
		int af = NEXTHOP_FAMILY(attr->mp_nexthop_len);

		switch (af) {
		case AF_INET:
			snprintfrr(nexthop, sizeof(nexthop), "%pI4",
				   &attr->mp_nexthop_global_in);
			break;
		case AF_INET6:
			snprintfrr(nexthop, sizeof(nexthop), "%pI6",
				   &attr->mp_nexthop_global);
			break;
		default:
			snprintf(nexthop, sizeof(nexthop), "?");
			break;
		}

		if (json_paths) {
			json_nexthop_global = json_object_new_object();

			json_object_string_add(json_nexthop_global, "ip",
					       nexthop);

			if (path->peer->hostname)
				json_object_string_add(json_nexthop_global,
						       "hostname",
						       path->peer->hostname);

			json_object_string_add(json_nexthop_global, "afi",
					       (af == AF_INET) ? "ipv4"
							       : "ipv6");
			json_object_boolean_true_add(json_nexthop_global,
						     "used");
		} else {
			if (nexthop_hostname)
				len = vty_out(vty, "%s(%s)%s", nexthop,
					      nexthop_hostname, vrf_id_str);
			else
				len = vty_out(vty, "%s%s", nexthop, vrf_id_str);

			len = wide ? (41 - len) : (16 - len);
			if (len < 1)
				vty_out(vty, "\n%*s", 38, " ");
			else
				vty_out(vty, "%*s", len, " ");
		}
	} else if (safi == SAFI_EVPN) {
		char buf[BUFSIZ];
		char nexthop[128];
		int af = NEXTHOP_FAMILY(attr->mp_nexthop_len);

		switch (af) {
		case AF_INET:
			snprintf(nexthop, sizeof(nexthop), "%s",
				 inet_ntop(af, &attr->mp_nexthop_global_in, buf,
					   BUFSIZ));
			break;
		case AF_INET6:
			snprintf(nexthop, sizeof(nexthop), "%s",
				 inet_ntop(af, &attr->mp_nexthop_global, buf,
					   BUFSIZ));
			break;
		default:
			snprintf(nexthop, sizeof(nexthop), "?");
			break;
		}
		if (json_paths) {
			json_nexthop_global = json_object_new_object();

			json_object_string_add(json_nexthop_global, "ip", nexthop);

			if (path->peer->hostname)
				json_object_string_add(json_nexthop_global,
						       "hostname",
						       path->peer->hostname);

			json_object_string_add(json_nexthop_global, "afi",
					       (af == AF_INET) ? "ipv4" : "ipv6");
			json_object_boolean_true_add(json_nexthop_global,
						     "used");
		} else {
			if (nexthop_hostname)
				len = vty_out(vty, "%s(%s)%s",
					      nexthop,
					      nexthop_hostname, vrf_id_str);
			else
				len = vty_out(vty, "%s%s",
					      nexthop,
					      vrf_id_str);

			len = wide ? (41 - len) : (16 - len);
			if (len < 1)
				vty_out(vty, "\n%*s", 38, " ");
			else
				vty_out(vty, "%*s", len, " ");
		}
	} else if (safi == SAFI_FLOWSPEC) {
		if (attr->nexthop.s_addr != INADDR_ANY) {
			if (json_paths) {
				json_nexthop_global = json_object_new_object();

				json_object_string_add(json_nexthop_global,
						       "afi", "ipv4");
				json_object_string_addf(json_nexthop_global,
							"ip", "%pI4",
							&attr->nexthop);

				if (path->peer->hostname)
					json_object_string_add(
						json_nexthop_global, "hostname",
						path->peer->hostname);

				json_object_boolean_true_add(
							json_nexthop_global,
							     "used");
			} else {
				if (nexthop_hostname)
					len = vty_out(vty, "%pI4(%s)%s",
						      &attr->nexthop,
						      nexthop_hostname,
						      vrf_id_str);
				else
					len = vty_out(vty, "%pI4%s",
						      &attr->nexthop,
						      vrf_id_str);

				len = wide ? (41 - len) : (16 - len);
				if (len < 1)
					vty_out(vty, "\n%*s", 38, " ");
				else
					vty_out(vty, "%*s", len, " ");
			}
		}
	} else if (safi == SAFI_UNREACH) {
		/* Skip nexthop display for SAFI_UNREACH (nexthop length = 0) */
	} else if ((p->family == AF_INET || safi == SAFI_BGP_LS) &&
		   !BGP_ATTR_MP_NEXTHOP_LEN_IP6(attr)) {
		if (json_paths) {
			json_nexthop_global = json_object_new_object();

			json_object_string_addf(json_nexthop_global, "ip",
						"%pI4", &attr->nexthop);

			if (path->peer->hostname)
				json_object_string_add(json_nexthop_global,
						       "hostname",
						       path->peer->hostname);

			json_object_string_add(json_nexthop_global, "afi",
					       "ipv4");
			json_object_boolean_true_add(json_nexthop_global,
						     "used");
		} else {
			if (nexthop_hostname)
				len = vty_out(vty, "%pI4(%s)%s", &attr->nexthop,
					      nexthop_hostname, vrf_id_str);
			else
				len = vty_out(vty, "%pI4%s", &attr->nexthop,
					      vrf_id_str);

			len = wide ? (41 - len) : (16 - len);
			if (len < 1)
				vty_out(vty, "\n%*s", 38, " ");
			else
				vty_out(vty, "%*s", len, " ");
		}
	}

	/* IPv6 Next Hop */
	else if (p->family == AF_INET6 || BGP_ATTR_MP_NEXTHOP_LEN_IP6(attr)) {
		if (json_paths) {
			bool ll_nexthop = IN6_IS_ADDR_LINKLOCAL(&attr->mp_nexthop_global);

			json_nexthop_global = json_object_new_object();
			json_object_string_addf(json_nexthop_global, "ip",
						"%pI6",
						&attr->mp_nexthop_global);

			if (path->peer->hostname)
				json_object_string_add(json_nexthop_global,
						       "hostname",
						       path->peer->hostname);

			json_object_string_add(json_nexthop_global, "afi",
					       "ipv6");
			json_object_string_add(json_nexthop_global, "scope",
					       ll_nexthop ? "link-local" : "global");
			json_object_boolean_add(json_nexthop_global, "linkLocalOnly",
						ll_nexthop && ll_nexthop_only);
			json_object_int_add(json_nexthop_global, "length", attr->mp_nexthop_len);

			/* We display both LL & GL if both have been
			 * received */
			if ((attr->mp_nexthop_len
			     == BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL)
			    || (path->peer->conf_if)) {
				json_nexthop_ll = json_object_new_object();
				if (path->peer->conf_if)
					json_object_string_add(json_nexthop_ll, "interface",
							       path->peer->conf_if);
				json_object_string_addf(
					json_nexthop_ll, "ip", "%pI6",
					&attr->mp_nexthop_local);

				if (path->peer->hostname)
					json_object_string_add(
						json_nexthop_ll, "hostname",
						path->peer->hostname);

				json_object_string_add(json_nexthop_ll, "afi",
						       "ipv6");
				json_object_string_add(json_nexthop_ll, "scope",
						       "link-local");
				json_object_int_add(json_nexthop_global, "length",
						    attr->mp_nexthop_len);

				if ((IPV6_ADDR_CMP(&attr->mp_nexthop_global,
						   &attr->mp_nexthop_local) !=
				     0) &&
				    !CHECK_FLAG(attr->nh_flags,
						BGP_ATTR_NH_MP_PREFER_GLOBAL))
					json_object_boolean_true_add(
						json_nexthop_ll, "used");
				else
					json_object_boolean_true_add(
						json_nexthop_global, "used");
			} else
				json_object_boolean_true_add(
					json_nexthop_global, "used");
		} else {
			/* Display LL if LL/Global both in table unless
			 * prefer-global is set */
			if (((attr->mp_nexthop_len ==
			      BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL) &&
			     !CHECK_FLAG(attr->nh_flags,
					 BGP_ATTR_NH_MP_PREFER_GLOBAL)) ||
			    (path->peer->conf_if)) {
				if (path->peer->conf_if) {
					len = vty_out(vty, "%s",
						      path->peer->conf_if);
					/* len of IPv6 addr + max len of def
					 * ifname */
					len = wide ? (41 - len) : (16 - len);

					if (len < 1)
						vty_out(vty, "\n%*s", 38, " ");
					else
						vty_out(vty, "%*s", len, " ");
				} else {
					if (nexthop_hostname)
						len = vty_out(
							vty, "%pI6(%s)%s",
							&attr->mp_nexthop_local,
							nexthop_hostname,
							vrf_id_str);
					else
						len = vty_out(
							vty, "%pI6%s",
							&attr->mp_nexthop_local,
							vrf_id_str);

					len = wide ? (41 - len) : (16 - len);

					if (len < 1)
						vty_out(vty, "\n%*s", 38, " ");
					else
						vty_out(vty, "%*s", len, " ");
				}
			} else {
				if (nexthop_hostname)
					len = vty_out(vty, "%pI6(%s)%s",
						      &attr->mp_nexthop_global,
						      nexthop_hostname,
						      vrf_id_str);
				else
					len = vty_out(vty, "%pI6%s",
						      &attr->mp_nexthop_global,
						      vrf_id_str);

				len = wide ? (41 - len) : (16 - len);

				if (len < 1)
					vty_out(vty, "\n%*s", 38, " ");
				else
					vty_out(vty, "%*s", len, " ");
			}
		}
	}

	/* MED/Metric */
	if (use_bgp_med_value(attr, path->peer->bgp)) {
		uint32_t value = bgp_med_value(attr, path->peer->bgp);

		if (json_paths)
			json_object_int_add(json_path, "metric", value);
		else if (wide)
			vty_out(vty, "%7u", value);
		else
			vty_out(vty, "%10u", value);
	} else if (!json_paths) {
		if (wide)
			vty_out(vty, "%*s", 7, " ");
		else
			vty_out(vty, "%*s", 10, " ");
	}

	/* Local Pref */
	if (bgp_attr_exists(attr, BGP_ATTR_LOCAL_PREF))
		if (json_paths)
			json_object_int_add(json_path, "locPrf",
					    attr->local_pref);
		else
			vty_out(vty, "%7u", attr->local_pref);
	else if (!json_paths)
		vty_out(vty, "       ");

	if (json_paths)
		json_object_int_add(json_path, "weight", attr->weight);
	else
		vty_out(vty, "%7u ", attr->weight);

	if (json_paths)
		json_object_string_addf(json_path, "peerId", "%pSU",
					&path->peer->connection->su);

	/* Print aspath */
	if (attr->aspath) {
		if (json_paths)
			json_object_string_add(json_path, "path", aspath_print(attr->aspath));
		else
			aspath_print_vty(vty, attr->aspath);
	}

	/* Print origin */
	if (json_paths)
		json_object_string_add(json_path, "origin",
				       bgp_origin_long_str[attr->origin]);
	else
		vty_out(vty, "%s", bgp_origin_str[attr->origin]);

	if (json_paths) {
		if (bgp_evpn_is_esi_valid(bgp_attr_get_esi(attr))) {
			json_object_string_add(json_path, "esi",
					       esi_to_str(bgp_attr_get_esi(attr), esi_buf,
							  sizeof(esi_buf)));
		}
		if ((safi == SAFI_EVPN || safi == SAFI_UNREACH) &&
		    bgp_attr_exists(attr, BGP_ATTR_EXT_COMMUNITIES)) {
			json_ext_community = json_object_new_object();
			json_object_string_add(
				json_ext_community, "string",
				bgp_attr_get_ecommunity(attr)->str);
			json_object_object_add(json_path,
					       "extendedCommunity",
					       json_ext_community);
		}

		if (nexthop_self)
			json_object_boolean_true_add(json_path,
				"announceNexthopSelf");
		if (nexthop_othervrf) {
			json_object_string_add(json_path, "nhVrfName",
				nexthop_vrfname);

			json_object_int_add(json_path, "nhVrfId",
				((nexthop_vrfid == VRF_UNKNOWN)
					? -1
					: (int)nexthop_vrfid));
		}
	}

	if (json_paths) {
		if (json_nexthop_global || json_nexthop_ll) {
			json_nexthops = json_object_new_array();

			if (json_nexthop_global)
				json_object_array_add(json_nexthops,
						      json_nexthop_global);

			if (json_nexthop_ll)
				json_object_array_add(json_nexthops,
						      json_nexthop_ll);

			json_object_object_add(json_path, "nexthops",
					       json_nexthops);
		}

		/* BGP-LS link-state attributes */
		if (safi == SAFI_BGP_LS && bgp_attr_get_ls_attr(attr)) {
			json_object *json_ls_attr = bgp_ls_attr_to_json(bgp_attr_get_ls_attr(attr));

			json_object_object_add(json_path, "linkStateAttrs", json_ls_attr);
		}

		json_object_array_add(json_paths, json_path);
	} else {
		vty_out(vty, "\n");

		if (safi == SAFI_EVPN) {
			if (bgp_evpn_is_esi_valid(bgp_attr_get_esi(attr))) {
				/* XXX - add these params to the json out */
				vty_out(vty, "%*s", 20, " ");
				vty_out(vty, "ESI:%s",
					esi_to_str(bgp_attr_get_esi(attr), esi_buf,
						   sizeof(esi_buf)));

				vty_out(vty, "\n");
			}
			if (bgp_attr_exists(attr, BGP_ATTR_EXT_COMMUNITIES)) {
				vty_out(vty, "%*s", 20, " ");
				vty_out(vty, "%s\n",
					bgp_attr_get_ecommunity(attr)->str);
			}
		}
	}
}

/* called from terminal list command */
void route_vty_out_tmp(struct vty *vty, struct bgp *bgp, struct bgp_dest *dest,
		       const struct prefix *p, struct attr *attr, safi_t safi,
		       bool use_json, json_object *json_ar, bool wide)
{
	json_object *json_net = NULL;
	int len;
	char buff[BUFSIZ];

	/* Route status display. */
	if (use_json) {
		json_net = json_object_new_object();
	} else {
		vty_out(vty, " *");
		vty_out(vty, ">");
		vty_out(vty, " ");
	}

	/* print prefix and mask */
	if (use_json) {
		if (safi == SAFI_EVPN)
			bgp_evpn_route2json((struct prefix_evpn *)p, json_net);
		else if (p->family == AF_INET || p->family == AF_INET6) {
			json_object_string_add(
				json_net, "addrPrefix",
				inet_ntop(p->family, &p->u.prefix, buff,
				BUFSIZ));
			json_object_int_add(json_net, "prefixLen",
				p->prefixlen);
			json_object_string_addf(json_net, "network", "%pFX", p);
		}
	} else
		route_vty_out_route(dest, p, vty, NULL, wide, NULL);

	/* Print attribute */
	if (attr) {
		if (use_json) {
			if (p->family == AF_INET &&
			    (safi == SAFI_MPLS_VPN || safi == SAFI_ENCAP ||
			     !BGP_ATTR_MP_NEXTHOP_LEN_IP6(attr))) {
				if (safi == SAFI_MPLS_VPN || safi == SAFI_ENCAP)
					json_object_string_addf(
						json_net, "nextHop", "%pI4",
						&attr->mp_nexthop_global_in);
				else
					json_object_string_addf(
						json_net, "nextHop", "%pI4",
						&attr->nexthop);
			} else if (p->family == AF_INET6 ||
				   BGP_ATTR_MP_NEXTHOP_LEN_IP6(attr)) {
				json_object_string_addf(
					json_net, "nextHopGlobal", "%pI6",
					&attr->mp_nexthop_global);
			} else if (p->family == AF_EVPN &&
				   !BGP_ATTR_NEXTHOP_AFI_IP6(attr)) {
				json_object_string_addf(
					json_net, "nextHop", "%pI4",
					&attr->mp_nexthop_global_in);
			} else if (safi == SAFI_BGP_LS) {
				json_object_string_addf(json_net, "nextHop", "%pI4",
							&attr->nexthop);
			}

			if (use_bgp_med_value(attr, bgp)) {
				uint32_t value = bgp_med_value(attr, bgp);

				json_object_int_add(json_net, "metric", value);
			}

			if (bgp_attr_exists(attr, BGP_ATTR_LOCAL_PREF))
				json_object_int_add(json_net, "locPrf",
						    attr->local_pref);

			json_object_int_add(json_net, "weight", attr->weight);

			/* Print aspath */
			if (attr->aspath)
				json_object_string_add(json_net, "path",
						       aspath_print(attr->aspath));

			/* Print origin */
			json_object_string_add(
				json_net, "origin",
				bgp_origin_long_str[attr->origin]);

			/* Print community */
			if (bgp_attr_get_community(attr)) {
				community_str(bgp_attr_get_community(attr), true);
				json_object_lock(bgp_attr_get_community(attr)->json);
				json_object_object_add(json_net, "community",
						       bgp_attr_get_community(attr)->json);
			}

			/* Print extended community */
			if (bgp_attr_get_ecommunity(attr)) {
				struct json_object *json_ext_community;

				if (!bgp_attr_get_ecommunity(attr)->str)
					ecommunity_str(bgp_attr_get_ecommunity(attr));
				json_ext_community = json_object_new_object();
				json_object_string_add(json_ext_community, "string",
						       bgp_attr_get_ecommunity(attr)->str);
				json_object_object_add(json_net, "extendedCommunity",
						       json_ext_community);
			}

			/* Print large community */
			if (bgp_attr_get_lcommunity(attr)) {
				lcommunity_str(bgp_attr_get_lcommunity(attr), true);
				json_object_lock(bgp_attr_get_lcommunity(attr)->json);
				json_object_object_add(json_net, "largeCommunity",
						       bgp_attr_get_lcommunity(attr)->json);
			}
		} else if (safi == SAFI_UNREACH) {
			/* Skip nexthop display for SAFI_UNREACH */
		} else {
			if (p->family == AF_INET &&
			    (safi == SAFI_MPLS_VPN || safi == SAFI_ENCAP ||
			     safi == SAFI_EVPN ||
			     !BGP_ATTR_MP_NEXTHOP_LEN_IP6(attr))) {
				if (safi == SAFI_MPLS_VPN || safi == SAFI_ENCAP
				    || safi == SAFI_EVPN)
					vty_out(vty, "%-16pI4",
						&attr->mp_nexthop_global_in);
				else if (wide)
					vty_out(vty, "%-41pI4", &attr->nexthop);
				else
					vty_out(vty, "%-16pI4", &attr->nexthop);
			} else if (p->family == AF_INET6 ||
				   BGP_ATTR_MP_NEXTHOP_LEN_IP6(attr)) {
				len = vty_out(vty, "%pI6",
					      &attr->mp_nexthop_global);
				len = wide ? (41 - len) : (16 - len);
				if (len < 1)
					vty_out(vty, "\n%*s", 38, " ");
				else
					vty_out(vty, "%*s", len, " ");
			} else if (safi == SAFI_BGP_LS) {
				if (wide)
					vty_out(vty, "%-41pI4", &attr->nexthop);
				else
					vty_out(vty, "%-16pI4", &attr->nexthop);
			}

			if (use_bgp_med_value(attr, bgp)) {
				uint32_t value = bgp_med_value(attr, bgp);

				if (wide)
					vty_out(vty, "%7u", value);
				else
					vty_out(vty, "%10u", value);
			} else if (wide)
				vty_out(vty, "       ");
			else
				vty_out(vty, "          ");

			if (bgp_attr_exists(attr, BGP_ATTR_LOCAL_PREF))
				vty_out(vty, "%7u", attr->local_pref);
			else
				vty_out(vty, "       ");

			vty_out(vty, "%7u ", attr->weight);

			/* Print aspath */
			if (attr->aspath)
				aspath_print_vty(vty, attr->aspath);

			/* Print origin */
			vty_out(vty, "%s", bgp_origin_str[attr->origin]);
		}
	}
	if (use_json) {
		struct bgp_path_info *bpi = bgp_dest_get_bgp_path_info(dest);

		json_object_boolean_true_add(json_net, "valid");
		json_object_boolean_true_add(json_net, "best");

		if (bpi && CHECK_FLAG(bpi->flags, BGP_PATH_MULTIPATH))
			json_object_boolean_true_add(json_net, "multipath");
		json_object_object_addf(json_ar, json_net, "%pFX", p);
	} else
		vty_out(vty, "\n");
}

void route_vty_out_tag(struct vty *vty, const struct prefix *p,
		       struct bgp_path_info *path, int display, safi_t safi,
		       json_object *json)
{
	json_object *json_out = NULL;
	struct attr *attr;
	mpls_label_t label = MPLS_INVALID_LABEL;
	char labels[20];

	if (json)
		json_out = json_object_new_object();

	/* short status lead text */
	route_vty_short_status_out(vty, path, p, json_out);

	/* print prefix and mask */
	if (json == NULL) {
		if (!display)
			route_vty_out_route(path->net, p, vty, NULL, false, NULL);
		else
			vty_out(vty, "%*s", 17, " ");
	}

	/* Print attribute */
	attr = path->attr;
	if (safi == SAFI_UNREACH) {
		/* Skip nexthop display for SAFI_UNREACH */
	} else if (((p->family == AF_INET) && ((safi == SAFI_MPLS_VPN || safi == SAFI_ENCAP))) ||
		   (safi == SAFI_EVPN && !BGP_ATTR_MP_NEXTHOP_LEN_IP6(attr)) ||
		   (!BGP_ATTR_MP_NEXTHOP_LEN_IP6(attr))) {
		if (safi == SAFI_MPLS_VPN || safi == SAFI_ENCAP
		    || safi == SAFI_EVPN) {
			if (json)
				json_object_string_addf(
					json_out, "mpNexthopGlobalIn", "%pI4",
					&attr->mp_nexthop_global_in);
			else
				vty_out(vty, "%-16pI4",
					&attr->mp_nexthop_global_in);
		} else {
			if (json)
				json_object_string_addf(json_out, "nexthop",
							"%pI4", &attr->nexthop);
			else
				vty_out(vty, "%-16pI4", &attr->nexthop);
		}
	} else if (((p->family == AF_INET6) && ((safi == SAFI_MPLS_VPN || safi == SAFI_ENCAP))) ||
		   (safi == SAFI_EVPN && BGP_ATTR_MP_NEXTHOP_LEN_IP6(attr)) ||
		   (BGP_ATTR_MP_NEXTHOP_LEN_IP6(attr))) {
		char buf_a[512];

		if (attr->mp_nexthop_len == BGP_ATTR_NHLEN_IPV6_GLOBAL) {
			if (json)
				json_object_string_addf(
					json_out, "mpNexthopGlobalIn", "%pI6",
					&attr->mp_nexthop_global);
			else
				vty_out(vty, "%s",
					inet_ntop(AF_INET6,
						  &attr->mp_nexthop_global,
						  buf_a, sizeof(buf_a)));
		} else if (attr->mp_nexthop_len
			   == BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL) {
			snprintfrr(buf_a, sizeof(buf_a), "%pI6(%pI6)",
				   &attr->mp_nexthop_global,
				   &attr->mp_nexthop_local);
			if (json)
				json_object_string_add(json_out,
						       "mpNexthopGlobalLocal",
						       buf_a);
			else
				vty_out(vty, "%s", buf_a);
		}
	}

	/*
	 * The label field of an EVPN path and of one that forwards by EVPN holds VNIs,
	 * with an SRv6 service a part of the SID.
	 */
	if ((safi == SAFI_EVPN || bgp_path_forwards_by_evpn(path)) &&
	    BGP_PATH_INFO_NUM_LABELS(path)) {
		const bool srv6 = bgp_attr_get_srv6_l2service(attr) ||
				  bgp_attr_get_srv6_l3service(attr);

		if (srv6)
			mpls_labels2str(path->extra->labels->label, path->extra->labels->num_labels,
					NULL, labels, sizeof(labels));
		else
			bgp_evpn_label2str(path->extra->labels->label,
					   path->extra->labels->num_labels, labels, sizeof(labels));
		if (json)
			json_object_string_add(json_out, srv6 ? "label" : "vni", labels);
		else
			vty_out(vty, " %s/%s", srv6 ? "label" : "vni", labels);
	} else if (bgp_path_info_has_valid_label(path)) {
		label = decode_label(&path->extra->labels->label[0]);
		if (json)
			json_object_int_add(json_out, "notag", label);
		else
			vty_out(vty, " notag/%d", label);
	}
	if (json)
		json_object_array_add(json, json_out);
	else
		vty_out(vty, "\n");
}

void route_vty_out_overlay(struct vty *vty, const struct prefix *p,
			   struct bgp_path_info *path, int display,
			   json_object *json_paths)
{
	struct attr *attr;
	json_object *json_path = NULL;
	json_object *json_nexthop = NULL;
	json_object *json_overlay = NULL;
	struct bgp_route_evpn *bre = NULL;

	if (json_paths) {
		json_path = json_object_new_object();
		json_overlay = json_object_new_object();
		json_nexthop = json_object_new_object();
	}

	/* short status lead text */
	route_vty_short_status_out(vty, path, p, json_path);

	/* print prefix and mask */
	if (!display)
		route_vty_out_route(path->net, p, vty, json_path, false, NULL);
	else
		vty_out(vty, "%*s", 17, " ");

	/* Print attribute */
	attr = path->attr;
	int af = NEXTHOP_FAMILY(attr->mp_nexthop_len);

	switch (af) {
	case AF_INET:
		if (!json_path) {
			vty_out(vty, "%-16pI4", &attr->mp_nexthop_global_in);
		} else {
			json_object_string_addf(json_nexthop, "ip", "%pI4",
						&attr->mp_nexthop_global_in);

			json_object_string_add(json_nexthop, "afi", "ipv4");

			json_object_object_add(json_path, "nexthop",
					       json_nexthop);
		}
		break;
	case AF_INET6:
		if (!json_path) {
			vty_out(vty, "%pI6(%pI6)", &attr->mp_nexthop_global,
				&attr->mp_nexthop_local);
		} else {
			json_object_string_addf(json_nexthop, "ipv6Global",
						"%pI6",
						&attr->mp_nexthop_global);

			json_object_string_addf(json_nexthop, "ipv6LinkLocal",
						"%pI6",
						&attr->mp_nexthop_local);

			json_object_string_add(json_nexthop, "afi", "ipv6");

			json_object_object_add(json_path, "nexthop",
					       json_nexthop);
		}
		break;
	default:
		if (!json_path) {
			vty_out(vty, "?");
		} else {
			json_object_string_add(json_nexthop, "error",
					       "Unsupported address-family");
		}
	}

	bre = bgp_attr_get_evpn_overlay(attr);
	if (bre) {
		if (!json_path)
			vty_out(vty, "/%pIA", &bre->gw_ip);
		else
			json_object_string_addf(json_overlay, "gw", "%pIA",
						&bre->gw_ip);
	}

	if (bgp_attr_get_ecommunity(attr)) {
		char *mac = NULL;
		struct ecommunity_val *routermac = ecommunity_lookup(
			bgp_attr_get_ecommunity(attr), ECOMMUNITY_ENCODE_EVPN,
			ECOMMUNITY_EVPN_SUBTYPE_ROUTERMAC);

		if (routermac)
			mac = ecom_mac2str((char *)routermac->val);
		if (mac) {
			if (!json_path) {
				vty_out(vty, "/%s", mac);
			} else {
				json_object_string_add(json_overlay, "rmac",
						       mac);
			}
			XFREE(MTYPE_TMP, mac);
		}
	}

	if (!json_path) {
		vty_out(vty, "\n");
	} else {
		json_object_object_add(json_path, "overlay", json_overlay);

		json_object_array_add(json_paths, json_path);
	}
}

/* dampening route */
static void damp_route_vty_out(struct vty *vty, const struct prefix *p,
			       struct bgp_path_info *path, int display,
			       afi_t afi, safi_t safi, bool use_json,
			       json_object *json_paths)
{
	struct attr *attr = path->attr;
	int len;
	char timebuf[BGP_UPTIME_LEN] = {};
	json_object *json_path = NULL;

	if (use_json)
		json_path = json_object_new_object();

	/* short status lead text */
	route_vty_short_status_out(vty, path, p, json_path);

	/* print prefix and mask */
	if (!use_json) {
		if (!display)
			route_vty_out_route(path->net, p, vty, NULL, false, NULL);
		else
			vty_out(vty, "%*s", 17, " ");

		len = vty_out(vty, "%s", path->peer->host);
		len = 17 - len;

		if (len < 1)
			vty_out(vty, "\n%*s", 34, " ");
		else
			vty_out(vty, "%*s", len, " ");

		vty_out(vty, "%s ",
			bgp_damp_reuse_time_vty(vty, path, timebuf,
						BGP_UPTIME_LEN, afi, safi,
						use_json, NULL));

		if (attr->aspath)
			aspath_print_vty(vty, attr->aspath);

		vty_out(vty, "%s", bgp_origin_str[attr->origin]);

		vty_out(vty, "\n");
	} else {
		bgp_damp_reuse_time_vty(vty, path, timebuf, BGP_UPTIME_LEN, afi,
					safi, use_json, json_path);

		if (attr->aspath)
			json_object_string_add(json_path, "asPath", aspath_print(attr->aspath));

		json_object_string_add(json_path, "origin",
				       bgp_origin_str[attr->origin]);
		json_object_string_add(json_path, "peerHost", path->peer->host);

		json_object_array_add(json_paths, json_path);
	}
}

/* flap route */
static void flap_route_vty_out(struct vty *vty, const struct prefix *p,
			       struct bgp_path_info *path, int display,
			       afi_t afi, safi_t safi, bool use_json,
			       json_object *json_paths)
{
	struct attr *attr = path->attr;
	struct bgp_damp_info *bdi;
	char timebuf[BGP_UPTIME_LEN] = {};
	int len;
	json_object *json_path = NULL;

	if (!path->extra)
		return;

	if (use_json)
		json_path = json_object_new_object();

	bdi = path->extra->damp_info;

	/* short status lead text */
	route_vty_short_status_out(vty, path, p, json_path);

	if (!use_json) {
		if (!display)
			route_vty_out_route(path->net, p, vty, NULL, false, NULL);
		else
			vty_out(vty, "%*s", 17, " ");

		len = vty_out(vty, "%s", path->peer->host);
		len = 16 - len;
		if (len < 1)
			vty_out(vty, "\n%*s", 33, " ");
		else
			vty_out(vty, "%*s", len, " ");

		len = vty_out(vty, "%d", bdi->flap);
		len = 5 - len;
		if (len < 1)
			vty_out(vty, " ");
		else
			vty_out(vty, "%*s", len, " ");

		vty_out(vty, "%s ", peer_uptime(bdi->start_time, timebuf,
						BGP_UPTIME_LEN, 0, NULL));

		if (CHECK_FLAG(path->flags, BGP_PATH_DAMPED)
		    && !CHECK_FLAG(path->flags, BGP_PATH_HISTORY))
			vty_out(vty, "%s ",
				bgp_damp_reuse_time_vty(vty, path, timebuf,
							BGP_UPTIME_LEN, afi,
							safi, use_json, NULL));
		else
			vty_out(vty, "%*s ", 8, " ");

		if (attr->aspath)
			aspath_print_vty(vty, attr->aspath);

		vty_out(vty, "%s", bgp_origin_str[attr->origin]);

		vty_out(vty, "\n");
	} else {
		json_object_string_add(json_path, "peerHost", path->peer->host);
		json_object_int_add(json_path, "bdiFlap", bdi->flap);

		peer_uptime(bdi->start_time, timebuf, BGP_UPTIME_LEN, use_json,
			    json_path);

		if (CHECK_FLAG(path->flags, BGP_PATH_DAMPED)
		    && !CHECK_FLAG(path->flags, BGP_PATH_HISTORY))
			bgp_damp_reuse_time_vty(vty, path, timebuf,
						BGP_UPTIME_LEN, afi, safi,
						use_json, json_path);

		if (attr->aspath)
			json_object_string_add(json_path, "asPath", aspath_print(attr->aspath));

		json_object_string_add(json_path, "origin",
				       bgp_origin_str[attr->origin]);

		json_object_array_add(json_paths, json_path);
	}
}

/* reason: why the neighbor does not get the route, NULL for one that does */
static void route_vty_out_advertised_to(struct vty *vty, struct peer *peer, int *first,
					const char *header, const char *reason,
					json_object *json_adv_to)
{
	json_object *json_peer = NULL;

	if (json_adv_to) {
		/* 'advertised-to' is a dictionary of peers we have advertised
		 * this
		 * prefix too.  The key is the peer's IP or swpX, the value is
		 * the
		 * hostname if we know it and "" if not.
		 */
		json_peer = json_object_new_object();

		if (peer->hostname)
			json_object_string_add(json_peer, "hostname",
					       peer->hostname);

		/* Add peerGroup information when the peer belongs to a group */
		if (peer_group_name(peer))
			json_object_string_add(json_peer, "peerGroup", peer_group_name(peer));
		if (reason)
			json_object_string_add(json_peer, "reason", reason);

		if (peer->conf_if)
			json_object_object_add(json_adv_to, peer->conf_if,
					       json_peer);
		else
			json_object_object_addf(json_adv_to, json_peer, "%pSU",
						&peer->connection->su);
	} else {
		if (*first) {
			vty_out(vty, "%s", header);
			*first = 0;
		}

		if (peer->hostname
		    && CHECK_FLAG(peer->bgp->flags, BGP_FLAG_SHOW_HOSTNAME)) {
			if (peer->conf_if)
				vty_out(vty, " %s(%s)", peer->hostname,
					peer->conf_if);
			else
				vty_out(vty, " %s(%pSU)", peer->hostname,
					&peer->connection->su);
		} else {
			if (peer->conf_if)
				vty_out(vty, " %s", peer->conf_if);
			else
				vty_out(vty, " %pSU", &peer->connection->su);
		}
		if (reason)
			vty_out(vty, " (%s)", reason);
	}
}

/*
 * The word for why peer does not get pi, where its label is why. NULL for any
 * other reason and for a path that is sent.
 */
static const char *route_label_keeps_from(struct peer *peer, struct bgp_path_info *pi)
{
	struct bgp_dest *dest = pi->net;
	const struct bgp_table *table = bgp_dest_table(dest);
	const struct prefix *p = bgp_dest_get_prefix(dest);
	struct announce_findings findings = {};
	struct update_subgroup *subgrp;
	struct attr attr = {};
	safi_t safi = table->safi;

	if (safi == SAFI_UNICAST || safi == SAFI_LABELED_UNICAST) {
		/* a neighbor in labeled unicast gets the routes of one of the two RIBs */
		if (bgp_lu_out_owner(peer->bgp, table->afi, p) != safi)
			return NULL;
		safi = SAFI_LABELED_UNICAST;
	} else if (safi != SAFI_MPLS_VPN) {
		return NULL;
	}
	subgrp = peer_subgroup(peer, table->afi, safi);
	if (!subgrp ||
	    bgp_adj_out_lookup(peer, dest,
			       bgp_addpath_id_for_peer(peer, table->afi, safi, &pi->tx_addpath)))
		return NULL;
	/* the answer of the last announcement, asked again */
	subgroup_announce_ask(dest, pi, subgrp, p, &attr, &findings);
	bgp_attr_flush(&attr);
	return bgp_label_pair_word(findings.pair);
}

/*
 * The neighbors that do not get pi since next hop and label are no pair. None for
 * a path that is made for a show: it is not among those of its destination.
 */
static void route_vty_out_not_advertised_to(struct vty *vty, struct bgp *bgp,
					    struct bgp_path_info *pi, const char *header,
					    json_object *json, bool incremental_print)
{
	const struct bgp_path_info *stored;
	json_object *json_not = NULL;
	struct listnode *node;
	const char *reason;
	struct peer *peer;
	int first = 1;

	if (!pi || !pi->net)
		return;
	for (stored = bgp_dest_get_bgp_path_info(pi->net); stored != pi; stored = stored->next)
		if (!stored)
			return;
	for (ALL_LIST_ELEMENTS_RO(bgp->peer, node, peer)) {
		reason = route_label_keeps_from(peer, pi);
		if (!reason)
			continue;
		if (json && !json_not)
			json_not = json_object_new_object();
		route_vty_out_advertised_to(vty, peer, &first, header, reason, json_not);
	}
	if (!json_not) {
		if (!first)
			vty_out(vty, "\n");
		return;
	}
	if (incremental_print) {
		vty_out(vty, "\"notAdvertisedTo\": ");
		vty_json(vty, json_not);
		vty_out(vty, ",");
		return;
	}
	json_object_object_add(json, "notAdvertisedTo", json_not);
}

static void route_vty_out_tx_ids(struct vty *vty,
				 struct bgp_addpath_info_data *d)
{
	int i;

	for (i = 0; i < BGP_ADDPATH_MAX; i++) {
		vty_out(vty, "TX-%s %u%s", bgp_addpath_names(i)->human_name,
			d->addpath_tx_id[i],
			i < BGP_ADDPATH_MAX - 1 ? " " : "\n");
	}
}

static void route_vty_out_detail_es_info(struct vty *vty,
					 struct bgp_path_info *pi,
					 struct attr *attr,
					 json_object *json_path)
{
	char esi_buf[ESI_STR_LEN];
	bool es_local = bgp_evpn_es_answers_local(bgp_dest_bgp(pi->net),
						  bgp_evpn_attr_get_esi(attr));
	bool peer_router = !!CHECK_FLAG(bgp_attr_get_es_flags(attr), ATTR_ES_PEER_ROUTER);
	bool peer_active = !!CHECK_FLAG(bgp_attr_get_es_flags(attr), ATTR_ES_PEER_ACTIVE);
	bool peer_proxy = !!CHECK_FLAG(bgp_attr_get_es_flags(attr), ATTR_ES_PEER_PROXY);

	esi_to_str(bgp_attr_get_esi(attr), esi_buf, sizeof(esi_buf));
	if (json_path) {
		json_object *json_es_info = NULL;

		json_object_string_add(
				json_path, "esi",
				esi_buf);
		if (es_local || bgp_evpn_attr_is_sync(attr)) {
			json_es_info = json_object_new_object();
			if (es_local)
				json_object_boolean_true_add(
						json_es_info, "localEs");
			if (peer_active)
				json_object_boolean_true_add(
						json_es_info, "peerActive");
			if (peer_proxy)
				json_object_boolean_true_add(
						json_es_info, "peerProxy");
			if (peer_router)
				json_object_boolean_true_add(
						json_es_info, "peerRouter");
			if (bgp_attr_get_mm_sync_seqnum(attr))
				json_object_int_add(json_es_info, "peerSeq",
						    bgp_attr_get_mm_sync_seqnum(attr));
			json_object_object_add(
					json_path, "es_info",
					json_es_info);
		}
	} else {
		if (bgp_evpn_attr_is_sync(attr))
			vty_out(vty, "      ESI %s %s peer-info: (%s%s%sMM: %d)\n", esi_buf,
				es_local ? "local-es" : "", peer_proxy ? "proxy " : "",
				peer_active ? "active " : "", peer_router ? "router " : "",
				bgp_attr_get_mm_sync_seqnum(attr));
		else
			vty_out(vty, "      ESI %s %s\n",
					esi_buf,
					es_local ? "local-es":"");
	}
}

/*
 * Get the SID of the SRv6 Service TLV of a path, with its transposed bits
 * set from the label that carries them.
 */
void bgp_path_info_srv6_sid_transposed(const struct prefix *p, struct bgp_path_info *pi,
				       struct bgp_attr_srv6_service *srv6_service, uint8_t type,
				       safi_t safi, struct in6_addr *sid)
{
	mpls_label_t label_sid = 0;
	mpls_label_t esi_label;
	uint8_t idx_label;
	bool is_ead_es = p->family == AF_EVPN &&
			 ((struct prefix_evpn *)p)->prefix.route_type == BGP_EVPN_AD_ROUTE &&
			 ((struct prefix_evpn *)p)->prefix.ead_addr.eth_tag ==
				 BGP_EVPN_AD_ES_ETH_TAG;
	bool has_pmsi_ir = bgp_attr_exists(pi->attr, BGP_ATTR_PMSI_TUNNEL) &&
			   bgp_attr_get_pmsi_tnl_type(pi->attr) == PMSI_TNLTYPE_INGR_REPL;

	/* In the context of SRv6:
	 *
	 * Usage of NLRI labels:
	 *  - SAFI VPN: Only one label associated with the SRv6 Service TLV (implicitly L3)
	 *
	 *  - SAFI EVPN: one or two labels
	 *
	 *   - RFC 9252 §6.2: MAC/IP Advertisement Route over SRv6 Core
	 *      - Label1 is associated with the SRv6 L2 Service TLV
	 *      - Label2 is associated with the SRv6 L3 Service TLV (optional)
	 *
	 *   - RFC 9252 §6.5. IP Prefix Route over SRv6 Core
	 *      - Label1 is associated with the SRv6 Service TLV (implicitly L3)
	 *
	 * Usage of ESI label:
	 *   - RFC 9252 §6.1.1: Ethernet A-D per ES Route over SRv6 Core
	 *      - the ESI label field of the ESI Label Extended Community is
	 *        associated with the SRv6 Service TLV (implicitly L2).
	 *
	 * Usage of the PMSI Tunnel attribute label:
	 *   - RFC 9252 §6.3. Inclusive Multicast Ethernet Tag Route over SRv6 Core.
	 *      - If the PMSI Tunnel Type is "Ingress Replication", the PMSI Tunnel
	 *        attribute label is associated with the SRv6 Service TLV (implicitly L2).
	 *      - Otherwise, no label is used.
	 */
	if (type == BGP_PREFIX_SID_SRV6_L3_SERVICE && bgp_attr_get_srv6_l2service(pi->attr))
		idx_label = 1;
	else
		idx_label = 0;

	if (is_ead_es) {
		if (bgp_attr_esi_label(pi->attr, &esi_label))
			label_sid = decode_label(&esi_label);
	} else if ((safi == SAFI_EVPN || bgp_path_forwards_by_evpn(pi) ||
		    bgp_path_info_has_valid_label(pi)) &&
		   BGP_PATH_INFO_NUM_LABELS(pi) > idx_label)
		label_sid = decode_label(&pi->extra->labels->label[idx_label]);
	else if (has_pmsi_ir)
		label_sid = decode_label(&pi->attr->label);

	if (label_sid < MPLS_LABEL_UNRESERVED_MIN)
		label_sid = 0;

	IPV6_ADDR_COPY(sid, &srv6_service->sid);
	transpose_sid(sid, label_sid, srv6_service->transposition_offset,
		      srv6_service->transposition_len,
		      BGP_PREFIX_SID_SRV6_MAX_FUNCTION_LENGTH_FOR_LABEL);
}

static void route_vty_out_detail_remote_sid(struct vty *vty, const struct prefix *p,
					    struct bgp_path_info *path,
					    struct bgp_attr_srv6_service *srv6_service,
					    uint8_t type, safi_t safi, json_object *json_path)
{
	json_object *json_sid_attr;
	struct in6_addr sid_transposed;

	if (json_path) {
		json_object_string_addf(json_path, "remoteSid", "%pI6", &srv6_service->sid);
		bgp_path_info_srv6_sid_transposed(p, path, srv6_service, type, safi,
						  &sid_transposed);
		json_object_string_addf(json_path, "remoteTransposedSid", "%pI6", &sid_transposed);
		json_object_string_add(json_path, "endpointBehavior",
				       srv6_endpoint_behavior_codepoint2str(
					       srv6_service->endpoint_behavior));
		json_object_string_add(json_path, "prefixSidType",
				       type == BGP_PREFIX_SID_SRV6_L3_SERVICE ? "l3" : "l2");

		json_sid_attr = json_object_new_object();
		json_object_object_add(json_path, "remoteSidStructure", json_sid_attr);
		json_object_int_add(json_sid_attr, "locatorBlockLen", srv6_service->loc_block_len);
		json_object_int_add(json_sid_attr, "locatorNodeLen", srv6_service->loc_node_len);
		json_object_int_add(json_sid_attr, "functionLen", srv6_service->func_len);
		json_object_int_add(json_sid_attr, "argumentLen", srv6_service->arg_len);
		json_object_int_add(json_sid_attr, "transpositionLen",
				    srv6_service->transposition_len);
		json_object_int_add(json_sid_attr, "transpositionOffset",
				    srv6_service->transposition_offset);
		return;
	}

	vty_out(vty, "      Remote SID: %pI6", &srv6_service->sid);
	vty_out(vty, ", %s, sid structure=[%u %u %u %u %u %u]\n",
		srv6_endpoint_behavior_codepoint2str(srv6_service->endpoint_behavior),
		srv6_service->loc_block_len, srv6_service->loc_node_len, srv6_service->func_len,
		srv6_service->arg_len, srv6_service->transposition_len,
		srv6_service->transposition_offset);
}

/*
 * answer: what the policies beside allow-own-as said of a received route when it came,
 * by the names of then. Nothing where the setting holds.
 */
static void route_vty_own_as_out(struct vty *vty, const struct own_as_answer *answer,
				 json_object *json_path)
{
	const struct bgp_own_as_grant *grant;
	json_object *json;

	if (answer->kind == OWN_AS_ANSWER_SETTING)
		return;
	json = json_path ? json_object_new_object() : NULL;
	if (json)
		json_object_object_add(json_path, "allowOwnAs", json);
	if (answer->kind == OWN_AS_ANSWER_DENIED) {
		if (json)
			json_object_boolean_true_add(json, "rejected");
		else
			vty_out(vty, "      allow-own-as: rejected by allow-own-as-policy\n");
		return;
	}

	grant = bgp_own_as_grant_of(answer->grant);
	if (!json) {
		vty_out(vty, "      allow-own-as by %s ", grant->by.policy);
		if (grant->by.entry)
			vty_out(vty, "entry %s:", grant->by.entry);
		else
			vty_out(vty, "default-action:");
		if (grant->grant.allowance.kind == OWN_AS_UNLIMITED)
			vty_out(vty, " occurrences unlimited");
		else
			vty_out(vty, " occurrences %u", grant->grant.allowance.number);
		if (grant->grant.allowance.only_consecutive)
			vty_out(vty, " only-consecutive");
		if (grant->by.list)
			vty_out(vty, " as-number-list %s", grant->by.list);
		vty_out(vty, "\n");
		return;
	}
	json_object_string_add(json, "policy", grant->by.policy);
	if (grant->by.entry)
		json_object_string_add(json, "entry", grant->by.entry);
	else
		json_object_boolean_true_add(json, "defaultAction");
	if (grant->grant.allowance.kind == OWN_AS_UNLIMITED)
		json_object_string_add(json, "occurrences", "unlimited");
	else
		json_object_int_add(json, "occurrences", grant->grant.allowance.number);
	if (grant->grant.allowance.only_consecutive)
		json_object_boolean_true_add(json, "onlyConsecutive");
	if (grant->by.list)
		json_object_string_add(json, "asNumberList", grant->by.list);
}

/* own_as: the answer that the route has, which a copy for a show does not hold */
static void route_vty_out_detail_own_as(struct vty *vty, struct bgp *bgp, struct bgp_dest *bn,
					const struct prefix *p, struct bgp_path_info *path,
					const struct own_as_answer *own_as, afi_t afi, safi_t safi,
					enum rpki_states rpki_curr_state, json_object *json_paths,
					struct attr *pattr, uint16_t show_opts)
{
	char buf[INET6_ADDRSTRLEN];
	char labels_buf[BGP_MAX_LABEL_DIGITS]; /* 8 per label + / or \0 for each */
	char evpn_label_buf[30] = {};
	struct attr *attr = pattr ? pattr : path->attr;
	time_t tbuf;
	char timebuf[32];
	const struct prefix *hidden;
	json_object *json_bestpath = NULL;
	json_object *json_cluster_list = NULL;
	json_object *json_cluster_list_list = NULL;
	json_object *json_labels = NULL;
	json_object *json_ext_community = NULL;
	json_object *json_ext_ipv6_community = NULL;
	json_object *json_last_update = NULL;
	json_object *json_pmsi = NULL;
	json_object *json_nexthop_global = NULL;
	json_object *json_nexthop_ll = NULL;
	json_object *json_nexthops = NULL;
	json_object *json_path = NULL;
	json_object *json_prefix_sids = NULL;
	json_object *json_prefix_sid = NULL;
	json_object *json_peer = NULL;
	json_object *json_string = NULL;
	json_object *json_int = NULL;
	json_object *json_adv_to = NULL;
	json_object *json_ls_attr = NULL;
	int first = 0;
	struct listnode *node, *nnode;
	struct peer *peer;
	struct peer_af *paf;
	safi_t from_safi;
	bool addpath_capable;
	int has_adj;
	unsigned int first_as;
	bool nexthop_self =
		CHECK_FLAG(path->flags, BGP_PATH_ANNC_NH_SELF) ? true : false;
	int i;
	const char *msgstr;
	char *nexthop_hostname = bgp_nexthop_hostname(path->peer, path->nexthop);
	char time_buf[64];
	struct bgp_path_info *bpi_ultimate =
		bgp_get_imported_bpi_ultimate(path);
	struct bgp_route_evpn *bre = bgp_attr_get_evpn_overlay(attr);
	bool ll_nexthop_only = attr->mp_nexthop_len == BGP_ATTR_NHLEN_IPV6_GLOBAL &&
			       PEER_HAS_LINK_LOCAL_CAPABILITY(path->peer);
	struct bgp_attr_srv6_service *srv6_l2service = bgp_attr_get_srv6_l2service(path->attr);
	struct bgp_attr_srv6_service *srv6_l3service = bgp_attr_get_srv6_l3service(path->attr);
	bool has_srv6_service = srv6_l2service || srv6_l3service;

	if (json_paths) {
		json_path = json_object_new_object();
		json_peer = json_object_new_object();
		json_nexthop_global = json_object_new_object();
	}

	if (BGP_PATH_INFO_NUM_LABELS(path)) {
		if (has_srv6_service)
			mpls_labels2str(path->extra->labels->label, path->extra->labels->num_labels,
					NULL, evpn_label_buf, sizeof(evpn_label_buf));
		else
			bgp_evpn_label2str(path->extra->labels->label,
					   path->extra->labels->num_labels, evpn_label_buf,
					   sizeof(evpn_label_buf));
	}

	if (safi == SAFI_EVPN) {
		if (!json_paths)
			vty_out(vty, "  Route %pFX", p);

		if (evpn_label_buf[0]) {
			if (json_paths)
				json_object_string_add(json_path,
						       has_srv6_service ? "label" : "vni",
						       evpn_label_buf);
			else
				vty_out(vty, " %s %s", has_srv6_service ? "Label" : "VNI",
					evpn_label_buf);
		}
	}

	if (safi == SAFI_EVPN && bre && bre->type == OVERLAY_INDEX_GATEWAY_IP) {
		char gwip_buf[INET6_ADDRSTRLEN];

		ipaddr2str(&bre->gw_ip, gwip_buf, sizeof(gwip_buf));

		if (json_paths)
			json_object_string_add(json_path, "gatewayIP",
					       gwip_buf);
		else
			vty_out(vty, " Gateway IP %s", gwip_buf);
	} else if (safi == SAFI_EVPN) {
		const char *why = bgp_evpn_type5_no_gateway(path);

		if (why && json_paths)
			json_object_string_add(json_path, "gatewayIPNone", why);
		else if (why)
			vty_out(vty, " No gateway IP (%s)", why);
	}

	if (safi == SAFI_EVPN && !json_path)
		vty_out(vty, "\n");


	if (path->extra && path->extra->vrfleak && path->extra->vrfleak->parent) {
		struct bgp_path_info *parent_ri;
		struct bgp_dest *dest;
		const struct prefix_rd *parent_rd;
		enum bgp_evpn_es_group group;

		parent_ri =
			(struct bgp_path_info *)path->extra->vrfleak->parent;
		dest = parent_ri->net;
		parent_rd = bgp_dest_rd(dest);
		if (parent_rd) {
			if (is_pi_family_evpn(parent_ri)) {
				if (json_paths) {
					json_object_string_addf(json_path, "importedFrom",
								BGP_RD_AS_FORMAT(bgp->asnotation),
								parent_rd);
					if (safi != SAFI_EVPN)
						json_object_string_add(json_path,
								       has_srv6_service ? "label"
											: "vni",
								       evpn_label_buf);
				} else {
					vty_out(vty, "  Imported from ");
					vty_out(vty, BGP_RD_AS_FORMAT(bgp->asnotation), parent_rd);
					vty_out(vty, ":%pFX, %s %s",
						(struct prefix_evpn *)bgp_dest_get_prefix(dest),
						has_srv6_service ? "Label" : "VNI", evpn_label_buf);
				}
				group = bgp_evpn_path_answers_group(path, NULL);
				if (group != BGP_EVPN_ES_GROUP_NONE && !json_paths) {
					vty_out(vty, ", L3NHG %s",
						group == BGP_EVPN_ES_GROUP_USED ? "active"
										: "inactive");
					vty_out(vty, "\n");
				} else if (json_paths) {
					json_object_boolean_add(json_path, "l3nhg",
								group != BGP_EVPN_ES_GROUP_NONE);
					json_object_boolean_add(json_path, "l3nhgActive",
								group == BGP_EVPN_ES_GROUP_USED);
				}
			} else {
				/*
				 * a copy leaked from another instance that keeps
				 * the VNI of its EVPN source
				 */
				bool vni = bgp_path_forwards_by_evpn(path) && evpn_label_buf[0];

				if (json_paths) {
					json_object_string_addf(json_path, "importedFrom",
								BGP_RD_AS_FORMAT(bgp->asnotation),
								parent_rd);
					if (vni)
						json_object_string_add(json_path, "vni",
								       evpn_label_buf);
				} else {
					vty_out(vty, "  Imported from ");
					vty_out(vty, BGP_RD_AS_FORMAT(bgp->asnotation), parent_rd);
					vty_out(vty, ":%pFX",
						(struct prefix_evpn *)bgp_dest_get_prefix(dest));
					if (vni)
						vty_out(vty, ", VNI %s", evpn_label_buf);
					vty_out(vty, "\n");
				}
			}
		}
	}

	/* Line1 display AS-path, Aggregator */
	if (attr->aspath) {
		if (json_paths) {
			if (!attr->aspath->json)
				aspath_json_update(attr->aspath);
			json_object_lock(attr->aspath->json);
			json_object_object_add(json_path, "aspath",
					       attr->aspath->json);
		} else {
			if (attr->aspath->segments)
				vty_out(vty, "  %s", aspath_print(attr->aspath));
			else
				vty_out(vty, "  Local");
		}
	}

	if (CHECK_FLAG(path->flags, BGP_PATH_REMOVED)) {
		if (json_paths)
			json_object_boolean_true_add(json_path, "removed");
		else
			vty_out(vty, ", (removed)");
	}

	if (CHECK_FLAG(path->flags, BGP_PATH_STALE)) {
		if (json_paths)
			json_object_boolean_true_add(json_path, "stale");
		else
			vty_out(vty, ", (stale)");
	}
	if (bgp_path_suppressed(path)) {
		if (json_paths)
			json_object_boolean_true_add(json_path, "suppressed");
		else
			vty_out(vty, ", (suppressed)");
	}

	if (bgp_attr_exists(attr, BGP_ATTR_AGGREGATOR)) {
		if (json_paths) {
			json_object_int_add(json_path, "aggregatorAs",
					    attr->aggregator_as);
			json_object_string_addf(json_path, "aggregatorId",
						"%pI4", &attr->aggregator_addr);
		} else {
			vty_out(vty, ", (aggregated by %u %pI4)",
				attr->aggregator_as, &attr->aggregator_addr);
		}
	}

	/* said by the neighbor's own family in the RIB, whichever one is shown */
	from_safi = bgp_peer_rx_safi(path->peer, afi, bgp_rib_safi(safi));
	if (CHECK_FLAG(path->peer->af_flags[afi][from_safi], PEER_FLAG_REFLECTOR_CLIENT)) {
		if (json_paths)
			json_object_boolean_true_add(json_path,
						     "rxedFromRrClient");
		else
			vty_out(vty, ", (Received from a RR-client)");
	}

	if (CHECK_FLAG(path->peer->af_flags[afi][from_safi], PEER_FLAG_RSERVER_CLIENT)) {
		if (json_paths)
			json_object_boolean_true_add(json_path,
						     "rxedFromRsClient");
		else
			vty_out(vty, ", (Received from a RS-client)");
	}

	if (CHECK_FLAG(path->flags, BGP_PATH_HISTORY)) {
		if (json_paths)
			json_object_boolean_true_add(json_path,
						     "dampeningHistoryEntry");
		else
			vty_out(vty, ", (history entry)");
	} else if (CHECK_FLAG(path->flags, BGP_PATH_DAMPED)) {
		if (json_paths)
			json_object_boolean_true_add(json_path,
						     "dampeningSuppressed");
		else
			vty_out(vty, ", (suppressed due to dampening)");
	}

	if (!json_paths)
		vty_out(vty, "\n");

	/* Line2 display Next-hop, Neighbor, Router-id */
	/* SAFI_UNREACH has no nexthop; skip the entire nexthop / IGP-cost block. */
	if (safi == SAFI_UNREACH)
		goto skip_nexthop;
	/* Display the nexthop */

	if ((p->family == AF_INET || p->family == AF_ETHERNET || p->family == AF_EVPN) &&
	    (safi == SAFI_MPLS_VPN || safi == SAFI_ENCAP || !BGP_ATTR_MP_NEXTHOP_LEN_IP6(attr))) {
		if (safi == SAFI_MPLS_VPN || safi == SAFI_ENCAP
		    || safi == SAFI_EVPN) {
			if (json_paths) {
				json_object_string_addf(
					json_nexthop_global, "ip", "%pI4",
					&attr->mp_nexthop_global_in);

				if (path->peer->hostname)
					json_object_string_add(
						json_nexthop_global, "hostname",
						path->peer->hostname);
			} else {
				if (nexthop_hostname)
					vty_out(vty, "    %pI4(%s)",
						&attr->mp_nexthop_global_in,
						nexthop_hostname);
				else
					vty_out(vty, "    %pI4",
						&attr->mp_nexthop_global_in);
			}
		} else {
			if (json_paths) {
				json_object_string_addf(json_nexthop_global,
							"ip", "%pI4",
							&attr->nexthop);

				if (path->peer->hostname)
					json_object_string_add(
						json_nexthop_global, "hostname",
						path->peer->hostname);
			} else {
				if (nexthop_hostname)
					vty_out(vty, "    %pI4(%s)",
						&attr->nexthop,
						nexthop_hostname);
				else
					vty_out(vty, "    %pI4",
						&attr->nexthop);
			}
		}

		if (json_paths)
			json_object_string_add(json_nexthop_global, "afi",
					       "ipv4");
	} else if (safi == SAFI_BGP_LS) {
		if (json_paths) {
			json_object_string_addf(json_nexthop_global, "ip", "%pI4",
						&attr->mp_nexthop_global_in);

			if (path->peer->hostname)
				json_object_string_add(json_nexthop_global, "hostname",
						       path->peer->hostname);
		} else {
			if (nexthop_hostname)
				vty_out(vty, "    %pI4(%s)", &attr->mp_nexthop_global_in,
					nexthop_hostname);
			else
				vty_out(vty, "    %pI4", &attr->mp_nexthop_global_in);
		}
	} else {
		if (json_paths) {
			bool ll_nexthop = IN6_IS_ADDR_LINKLOCAL(&attr->mp_nexthop_global);

			json_object_string_addf(json_nexthop_global, "ip",
						"%pI6",
						&attr->mp_nexthop_global);

			if (path->peer->hostname)
				json_object_string_add(json_nexthop_global,
						       "hostname",
						       path->peer->hostname);

			json_object_string_add(json_nexthop_global, "afi",
					       "ipv6");
			json_object_string_add(json_nexthop_global, "scope",
					       ll_nexthop ? "link-local" : "global");
			json_object_boolean_add(json_nexthop_global, "linkLocalOnly",
						ll_nexthop && ll_nexthop_only);
			json_object_int_add(json_nexthop_global, "length", attr->mp_nexthop_len);
		} else {
			if (nexthop_hostname)
				vty_out(vty, "    %pI6(%s)",
					&attr->mp_nexthop_global,
					nexthop_hostname);
			else
				vty_out(vty, "    %pI6",
					&attr->mp_nexthop_global);
		}
	}

	/* Display the IGP cost or 'inaccessible' */
	if (!CHECK_FLAG(bpi_ultimate->flags, BGP_PATH_VALID)) {
		bool import = CHECK_FLAG(bgp->flags, BGP_FLAG_IMPORT_CHECK);

		if (json_paths) {
			json_object_boolean_false_add(json_nexthop_global,
						      "accessible");
			json_object_boolean_add(json_nexthop_global,
						"importCheckEnabled", import);
		} else {
			vty_out(vty, " (inaccessible%s)",
				import ? ", import-check enabled" : "");
		}
	} else {
		const uint32_t metric = bgp_path_igp_metric(path);

		/* a metric of 0 is shown in JSON alone */
		if (json_paths)
			json_object_int_add(json_nexthop_global, "metric", metric);
		else if (metric)
			vty_out(vty, " (metric %u)", metric);

		if (json_paths)
			json_object_boolean_true_add(json_nexthop_global,
						     "accessible");
	}

skip_nexthop:
	/* Display peer "from" output */
	/* This path was originated locally */
	if (path->peer == bgp->peer_self) {

		if (safi == SAFI_EVPN || (p->family == AF_INET &&
					  !BGP_ATTR_MP_NEXTHOP_LEN_IP6(attr))) {
			if (json_paths)
				json_object_string_add(json_peer, "peerId",
						       "0.0.0.0");
			else
				vty_out(vty, " from 0.0.0.0 ");
		} else {
			if (json_paths)
				json_object_string_add(json_peer, "peerId",
						       "::");
			else
				vty_out(vty, " from :: ");
		}

		if (json_paths)
			json_object_string_addf(json_peer, "routerId", "%pI4",
						&bgp->router_id);
		else
			vty_out(vty, "(%pI4)", &bgp->router_id);
	}

	/* We RXed this path from one of our peers */
	else {

		if (json_paths) {
			json_object_string_addf(json_peer, "peerId", "%pSU",
						&path->peer->connection->su);
			json_object_string_addf(json_peer, "routerId", "%pI4",
						&path->peer->remote_id);

			if (path->peer->hostname)
				json_object_string_add(json_peer, "hostname",
						       path->peer->hostname);

			if (path->peer->domainname)
				json_object_string_add(json_peer, "domainname",
						       path->peer->domainname);

			if (path->peer->conf_if)
				json_object_string_add(json_peer, "interface",
						       path->peer->conf_if);
		} else {
			if (path->peer->conf_if) {
				if (path->peer->hostname
				    && CHECK_FLAG(path->peer->bgp->flags,
						  BGP_FLAG_SHOW_HOSTNAME))
					vty_out(vty, " from %s(%s)",
						path->peer->hostname,
						path->peer->conf_if);
				else
					vty_out(vty, " from %s",
						path->peer->conf_if);
			} else {
				if (path->peer->hostname
				    && CHECK_FLAG(path->peer->bgp->flags,
						  BGP_FLAG_SHOW_HOSTNAME))
					vty_out(vty, " from %s(%s)",
						path->peer->hostname,
						path->peer->host);
				else
					vty_out(vty, " from %pSU",
						&path->peer->connection->su);
			}

			if (bgp_attr_exists(attr, BGP_ATTR_ORIGINATOR_ID))
				vty_out(vty, " (%pI4)", &attr->originator_id);
			else
				vty_out(vty, " (%pI4)", &path->peer->remote_id);
		}
	}

	/*
	 * Note when vrfid of nexthop is different from that of prefix
	 */
	if (path->extra && path->extra->vrfleak &&
	    path->extra->vrfleak->bgp_orig) {
		vrf_id_t nexthop_vrfid = path->extra->vrfleak->bgp_orig->vrf_id;

		if (json_paths) {
			const char *vn;

			if (path->extra->vrfleak->bgp_orig->inst_type ==
			    BGP_INSTANCE_TYPE_DEFAULT)
				vn = VRF_DEFAULT_NAME;
			else
				vn = path->extra->vrfleak->bgp_orig->name;

			json_object_string_add(json_path, "nhVrfName", vn);
			/*
			 * a next hop that is an interface of that VRF alone
			 * (the VRF device of the source), as zebra gets it
			 */
			if (vpn_leak_nexthop_is_interface(path)) {
				struct interface *ifp = if_lookup_by_index(attr->nh_ifindex,
									   nexthop_vrfid);

				if (ifp)
					json_object_string_add(json_nexthop_global, "interface",
							       ifp->name);
			}

			if (nexthop_vrfid == VRF_UNKNOWN) {
				json_object_int_add(json_path, "nhVrfId", -1);
			} else {
				json_object_int_add(json_path, "nhVrfId",
						    (int)nexthop_vrfid);
			}
		} else {
			if (nexthop_vrfid == VRF_UNKNOWN)
				vty_out(vty, " vrf ?");
			else {
				struct vrf *vrf;

				vrf = vrf_lookup_by_id(nexthop_vrfid);
				vty_out(vty, " vrf %s(%u)",
					VRF_LOGNAME(vrf), nexthop_vrfid);
			}
		}
	}

	if (nexthop_self) {
		if (json_paths) {
			json_object_boolean_true_add(json_path,
						     "announceNexthopSelf");
		} else {
			vty_out(vty, " announce-nh-self");
		}
	}

	if (!json_paths)
		vty_out(vty, "\n");

	/* display the link-local nexthop */
	if (attr->mp_nexthop_len == BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL) {
		if (json_paths) {
			json_nexthop_ll = json_object_new_object();
			json_object_string_addf(json_nexthop_ll, "ip", "%pI6",
						&attr->mp_nexthop_local);

			if (path->peer->hostname)
				json_object_string_add(json_nexthop_ll,
						       "hostname",
						       path->peer->hostname);

			json_object_string_add(json_nexthop_ll, "afi", "ipv6");
			json_object_string_add(json_nexthop_ll, "scope",
					       "link-local");
			json_object_int_add(json_nexthop_ll, "length", attr->mp_nexthop_len);

			json_object_boolean_true_add(json_nexthop_ll,
						     "accessible");

			if (!CHECK_FLAG(attr->nh_flags,
					BGP_ATTR_NH_MP_PREFER_GLOBAL))
				json_object_boolean_true_add(json_nexthop_ll,
							     "used");
			else
				json_object_boolean_true_add(
					json_nexthop_global, "used");
		} else {
			vty_out(vty, "    (%s) %s\n",
				inet_ntop(AF_INET6, &attr->mp_nexthop_local,
					  buf, INET6_ADDRSTRLEN),
				CHECK_FLAG(attr->nh_flags,
					   BGP_ATTR_NH_MP_PREFER_GLOBAL)
					? "(prefer-global)"
					: "(used)");
		}
	}
	/* If we do not have a link-local nexthop then we must flag the
	   global as "used" */
	else {
		if (json_paths)
			json_object_boolean_true_add(json_nexthop_global,
						     "used");
	}

	if (safi == SAFI_EVPN && bgp_evpn_is_esi_valid(bgp_attr_get_esi(attr)))
		route_vty_out_detail_es_info(vty, path, attr, json_path);

	/* Line 3 display Origin, Med, Locpref, Weight, Tag, valid,
	 * Int/Ext/Local, Atomic, best */
	if (json_paths)
		json_object_string_add(json_path, "origin",
				       bgp_origin_long_str[attr->origin]);
	else
		vty_out(vty, "      Origin %s",
			bgp_origin_long_str[attr->origin]);

	if (use_bgp_med_value(attr, bgp)) {
		uint32_t value = bgp_med_value(attr, bgp);

		if (json_paths)
			json_object_int_add(json_path, "metric", value);
		else
			vty_out(vty, ", metric %u", value);
	}

	if (bgp_attr_exists(attr, BGP_ATTR_LOCAL_PREF)) {
		if (json_paths)
			json_object_int_add(json_path, "locPrf",
					    attr->local_pref);
		else
			vty_out(vty, ", localpref %u", attr->local_pref);
	}

	if (bgp_attr_exists(attr, BGP_ATTR_AIGP)) {
		if (json_paths)
			json_object_int_add(json_path, "aigpMetric",
					    bgp_attr_get_aigp_metric(attr));
		else
			vty_out(vty, ", aigp-metric %" PRIu64,
				bgp_attr_get_aigp_metric(attr));
	}

	if (attr->weight != 0) {
		if (json_paths)
			json_object_int_add(json_path, "weight", attr->weight);
		else
			vty_out(vty, ", weight %u", attr->weight);
	}

	if (attr->tag != 0) {
		if (json_paths)
			json_object_int_add(json_path, "tag", attr->tag);
		else
			vty_out(vty, ", tag %" ROUTE_TAG_PRI, attr->tag);
	}

	if (!CHECK_FLAG(path->flags, BGP_PATH_VALID)) {
		if (json_paths)
			json_object_boolean_false_add(json_path, "valid");
		else
			vty_out(vty, ", invalid");
	} else if (!CHECK_FLAG(path->flags, BGP_PATH_HISTORY)) {
		if (json_paths)
			json_object_boolean_true_add(json_path, "valid");
		else
			vty_out(vty, ", valid");
	}

	if (bgp_evpn_outdated(path)) {
		if (json_paths)
			json_object_boolean_true_add(json_path, "outdated");
		else
			vty_out(vty, ", outdated");
	}

	if (json_paths)
		json_object_int_add(json_path, "version", bn->version);

	if (path->peer != bgp->peer_self) {
		if (path->peer->as == path->peer->local_as) {
			if (CHECK_FLAG(bgp->config, BGP_CONFIG_CONFEDERATION)) {
				if (json_paths)
					json_object_string_add(
						json_peer, "type",
						"confed-internal");
				else
					vty_out(vty, ", confed-internal");
			} else {
				if (json_paths)
					json_object_string_add(
						json_peer, "type", "internal");
				else
					vty_out(vty, ", internal");
			}
		} else {
			if (bgp_confederation_peers_check(bgp,
							  path->peer->as)) {
				if (json_paths)
					json_object_string_add(
						json_peer, "type",
						"confed-external");
				else
					vty_out(vty, ", confed-external");
			} else {
				if (json_paths)
					json_object_string_add(
						json_peer, "type",
						(path->peer->sub_sort ==
						 BGP_PEER_EBGP_OAD)
							? "external (oad)"
							: "external");
				else
					vty_out(vty, ", %s",
						(path->peer->sub_sort ==
						 BGP_PEER_EBGP_OAD)
							? "external (oad)"
							: "external");
			}
		}
	} else if (path->sub_type == BGP_ROUTE_AGGREGATE) {
		struct bgp_dest *aggr_dest;
		struct bgp_aggregate *aggregate;
		unsigned long aggr_count = 0;

		aggr_dest = bgp_node_lookup(bgp->aggregate[afi][safi], p);
		if (aggr_dest) {
			aggregate = bgp_dest_get_bgp_aggregate_info(aggr_dest);
			if (aggregate)
				aggr_count = aggregate->count;
			bgp_dest_unlock_node(aggr_dest);
		}

		if (json_paths) {
			json_object_boolean_true_add(json_path, "aggregated");
			json_object_boolean_true_add(json_path, "local");
			json_object_int_add(json_path, "aggregateCount", aggr_count);
		} else {
			vty_out(vty, ", aggregated (%lu), local", aggr_count);
		}
	} else if (path->type != ZEBRA_ROUTE_BGP) {
		if (json_paths)
			json_object_boolean_true_add(json_path, "sourced");
		else
			vty_out(vty, ", sourced");
	} else {
		if (json_paths) {
			json_object_boolean_true_add(json_path, "sourced");
			json_object_boolean_true_add(json_path, "local");
		} else {
			vty_out(vty, ", sourced, local");
		}
	}

	if (bgp_attr_exists(attr, BGP_ATTR_ATOMIC_AGGREGATE)) {
		if (json_paths)
			json_object_boolean_true_add(json_path,
						     "atomicAggregate");
		else
			vty_out(vty, ", atomic-aggregate");
	}

	if (bgp_attr_exists(attr, BGP_ATTR_OTC)) {
		if (json_paths)
			json_object_int_add(json_path, "otc", bgp_attr_get_otc(attr));
		else
			vty_out(vty, ", otc %u", bgp_attr_get_otc(attr));
	}

	if (CHECK_FLAG(path->flags, BGP_PATH_MULTIPATH) ||
	    (bgp_path_is_selected(path) && bgp_path_info_mpath_count(path->net) > 1)) {
		if (json_paths)
			json_object_boolean_true_add(json_path, "multipath");
		else
			vty_out(vty, ", multipath");
	}

	// Mark the bestpath(s)
	if (CHECK_FLAG(path->flags, BGP_PATH_DMED_SELECTED)) {
		first_as = aspath_get_first_as(attr->aspath);

		if (json_paths) {
			if (!json_bestpath)
				json_bestpath = json_object_new_object();
			json_object_int_add(json_bestpath, "bestpathFromAs",
					    first_as);
		} else {
			if (first_as)
				vty_out(vty, ", bestpath-from-AS %u", first_as);
			else
				vty_out(vty, ", bestpath-from-AS Local");
		}
	}

	if (bgp_path_is_selected(path)) {
		if (json_paths) {
			if (!json_bestpath)
				json_bestpath = json_object_new_object();
			json_object_boolean_true_add(json_bestpath, "overall");
			json_object_string_add(
				json_bestpath, "selectionReason",
				bgp_path_selection_reason2str(bn->reason));
		} else {
			vty_out(vty, ", best");
			vty_out(vty, " (%s)",
				bgp_path_selection_reason2str(bn->reason));
		}
	}

	if (rpki_curr_state != RPKI_NOT_BEING_USED) {
		if (json_paths)
			json_object_string_add(
				json_path, "rpkiValidationState",
				bgp_rpki_validation2str(rpki_curr_state));
		else
			vty_out(vty, ", rpki validation-state: %s",
				bgp_rpki_validation2str(rpki_curr_state));
	}

	enum aspa_states aspa_up, aspa_down;

	aspa_up = path_aspa_state(path, BGP_ASPA_UPSTREAM);
	aspa_down = path_aspa_state(path, BGP_ASPA_DOWNSTREAM);

	if (aspa_up != ASPA_NOT_BEING_USED || aspa_down != ASPA_NOT_BEING_USED) {
		if (json_paths) {
			json_object_string_add(json_path, "aspaUpstreamState",
					       bgp_aspa_validation2str(aspa_up));
			json_object_string_add(json_path, "aspaDownstreamState",
					       bgp_aspa_validation2str(aspa_down));
		} else {
			vty_out(vty, ", aspa (upstream: %s, downstream: %s)",
				bgp_aspa_validation2str(aspa_up),
				bgp_aspa_validation2str(aspa_down));
		}
	}

	if (json_bestpath)
		json_object_object_add(json_path, "bestpath", json_bestpath);

	if (!json_paths)
		vty_out(vty, "\n");

	hidden = evpn_gw_path_hides(path);
	if (hidden && json_paths)
		json_object_string_addf(json_path, "hidesGateway", "%pFXh", hidden);
	else if (hidden)
		vty_out(vty, "      Hides the gateway %pFXh, not %s\n", hidden,
			path->sub_type == BGP_ROUTE_AGGREGATE ? "installed" : "used");

	bgp_dpath_path_show(vty, json_paths ? json_path : NULL, bgp, safi, path, attr);
	route_vty_own_as_out(vty, own_as, json_paths ? json_path : NULL);

	/* Line 4 display Community */
	if (bgp_attr_exists(attr, BGP_ATTR_COMMUNITIES)) {
		if (json_paths) {
			community_str(bgp_attr_get_community(attr), true);
			json_object_lock(bgp_attr_get_community(attr)->json);
			json_object_object_add(
				json_path, "community",
				bgp_attr_get_community(attr)->json);
		} else {
			char *str = bgp_community2alias_str(
				community_str(bgp_attr_get_community(attr), false));

			vty_out(vty, "      Community: %s\n", str);
			XFREE(MTYPE_TMP, str);
		}
	}

	/* Line 5 display Extended-community */
	if (bgp_attr_exists(attr, BGP_ATTR_EXT_COMMUNITIES)) {
		if (!bgp_attr_get_ecommunity(attr)->str)
			ecommunity_str(bgp_attr_get_ecommunity(attr));

		if (json_paths) {
			json_ext_community = json_object_new_object();
			json_object_string_add(
				json_ext_community, "string",
				bgp_attr_get_ecommunity(attr)->str);
			json_object_object_add(json_path, "extendedCommunity",
					       json_ext_community);
		} else {
			vty_out(vty, "      Extended Community: %s\n",
				bgp_attr_get_ecommunity(attr)->str);
		}
	}

	if (bgp_attr_exists(attr, BGP_ATTR_IPV6_EXT_COMMUNITIES)) {
		if (!bgp_attr_get_ipv6_ecommunity(attr)->str)
			ecommunity_str(bgp_attr_get_ipv6_ecommunity(attr));

		if (json_paths) {
			json_ext_ipv6_community = json_object_new_object();
			json_object_string_add(json_ext_ipv6_community, "string",
					       bgp_attr_get_ipv6_ecommunity(attr)
						       ->str);
			json_object_object_add(json_path,
					       "extendedIpv6Community",
					       json_ext_ipv6_community);
		} else {
			vty_out(vty, "      Extended IPv6 Community: %s\n",
				bgp_attr_get_ipv6_ecommunity(attr)->str);
		}
	}

	/* Line 6 display Large community */
	if (bgp_attr_exists(attr, BGP_ATTR_LARGE_COMMUNITIES)) {
		if (json_paths) {
			lcommunity_str(bgp_attr_get_lcommunity(attr), true);
			json_object_lock(bgp_attr_get_lcommunity(attr)->json);
			json_object_object_add(
				json_path, "largeCommunity",
				bgp_attr_get_lcommunity(attr)->json);
		} else {
			char *str = bgp_community2alias_str(
				lcommunity_str(bgp_attr_get_lcommunity(attr), false));

			vty_out(vty, "      Large Community: %s\n", str);
			XFREE(MTYPE_TMP, str);
		}
	}

	/* Line 7 display Originator, Cluster-id */
	if (bgp_attr_exists(attr, BGP_ATTR_ORIGINATOR_ID) ||
	    bgp_attr_exists(attr, BGP_ATTR_CLUSTER_LIST)) {
		if (bgp_attr_exists(attr, BGP_ATTR_ORIGINATOR_ID)) {
			if (json_paths)
				json_object_string_addf(json_path,
							"originatorId", "%pI4",
							&attr->originator_id);
			else
				vty_out(vty, "      Originator: %pI4",
					&attr->originator_id);
		}

		if (bgp_attr_exists(attr, BGP_ATTR_CLUSTER_LIST)) {
			struct cluster_list *cluster = bgp_attr_get_cluster(attr);

			if (json_paths) {
				json_cluster_list = json_object_new_object();
				json_cluster_list_list =
					json_object_new_array();

				for (i = 0; i < cluster->length / 4; i++) {
					json_string = json_object_new_string(
						inet_ntop(AF_INET,
							  &cluster->list[i],
							  buf, sizeof(buf)));
					json_object_array_add(
						json_cluster_list_list,
						json_string);
				}

				/*
				 * struct cluster_list does not have
				 * "str" variable like aspath and community
				 * do.  Add this someday if someone asks
				 * for it.
				 * json_object_string_add(json_cluster_list,
				 * "string", cluster->str);
				 */
				json_object_object_add(json_cluster_list,
						       "list",
						       json_cluster_list_list);
				json_object_object_add(json_path, "clusterList",
						       json_cluster_list);
			} else {
				vty_out(vty, ", Cluster list: ");

				for (i = 0; i < cluster->length / 4; i++) {
					vty_out(vty, "%pI4 ",
						&cluster->list[i]);
				}
			}
		}

		if (!json_paths)
			vty_out(vty, "\n");
	}

	if (path->extra && path->extra->damp_info)
		bgp_damp_info_vty(vty, bgp, path, afi, safi, json_path);

	/* Remote Label */
	if (bgp_path_info_has_valid_label(path) &&
	    (safi != SAFI_EVPN && !bgp_path_forwards_by_evpn(path))) {
		if (json_paths) {
			/* Write full stack to remoteLabels */
			json_labels = json_object_new_array();
			for (int label_index = 0; label_index < path->extra->labels->num_labels;
			     label_index++) {
				json_int = json_object_new_int(
					decode_label(&path->extra->labels->label[label_index]));
				json_object_array_add(json_labels, json_int);
			}
			json_object_object_add(json_path, "remoteLabels", json_labels);
		} else {
			mpls_labels2str(path->extra->labels->label, path->extra->labels->num_labels,
					NULL, labels_buf, sizeof(labels_buf));
			vty_out(vty, "      Remote labels: %s\n", labels_buf);
		}
	}

	/* Remote SID */
	if (safi == SAFI_EVPN) {
		if (json_paths && (srv6_l2service || srv6_l3service)) {
			json_prefix_sids = json_object_new_array();
			json_object_object_add(json_path, "prefixSids", json_prefix_sids);
		}

		if (srv6_l2service) {
			if (json_paths) {
				json_prefix_sid = json_object_new_object();
				json_object_array_add(json_prefix_sids, json_prefix_sid);
			}
			route_vty_out_detail_remote_sid(vty, p, path, srv6_l2service,
							BGP_PREFIX_SID_SRV6_L2_SERVICE, safi,
							json_prefix_sid);
		}
		if (srv6_l3service) {
			if (json_paths) {
				json_prefix_sid = json_object_new_object();
				json_object_array_add(json_prefix_sids, json_prefix_sid);
			}
			route_vty_out_detail_remote_sid(vty, p, path, srv6_l3service,
							BGP_PREFIX_SID_SRV6_L3_SERVICE, safi,
							json_prefix_sid);
		}
	} else if (srv6_l3service)
		route_vty_out_detail_remote_sid(vty, p, path, srv6_l3service,
						BGP_PREFIX_SID_SRV6_L3_SERVICE, safi, json_path);
	else if (bgp_attr_get_srv6_vpn(path->attr)) {
		if (json_paths)
			json_object_string_addf(json_path, "remoteSid", "%pI6",
						&bgp_attr_get_srv6_vpn(path->attr)->sid);
		else
			vty_out(vty, "      Remote SID: %pI6\n",
				&bgp_attr_get_srv6_vpn(path->attr)->sid);
	}

	/* Label Index */
	if (attr->label_index != BGP_INVALID_LABEL_INDEX) {
		if (json_paths)
			json_object_int_add(json_path, "labelIndex",
					    attr->label_index);
		else
			vty_out(vty, "      Label Index: %d\n",
				attr->label_index);
	}

	/* Line 8 display Addpath IDs */
	if (path->addpath_rx_id
	    || bgp_addpath_info_has_ids(&path->tx_addpath)) {
		if (json_paths) {
			json_object_int_add(json_path, "addpathRxId",
					    path->addpath_rx_id);

			/* Keep backwards compatibility with the old API
			 * by putting TX All's ID in the old field
			 */
			json_object_int_add(
				json_path, "addpathTxId",
				path->tx_addpath
					.addpath_tx_id[BGP_ADDPATH_ALL]);

			/* ... but create a specific field for each
			 * strategy
			 */
			for (i = 0; i < BGP_ADDPATH_MAX; i++) {
				json_object_int_add(
					json_path,
					bgp_addpath_names(i)->id_json_name,
					path->tx_addpath.addpath_tx_id[i]);
			}
		} else {
			vty_out(vty, "      AddPath ID: RX %u, ",
				path->addpath_rx_id);

			route_vty_out_tx_ids(vty, &path->tx_addpath);
		}
	}

	/* If we used addpath to TX a non-bestpath we need to display
	 * "Advertised to" on a path-by-path basis
	 */
	if (bgp_addpath_is_addpath_used(&bgp->tx_addpath, afi, safi)) {
		first = 1;

		for (ALL_LIST_ELEMENTS(bgp->peer, node, nnode, peer)) {
			addpath_capable =
				bgp_addpath_encode_tx(peer, afi, safi);
			has_adj = bgp_adj_out_lookup(
				peer, path->net,
				bgp_addpath_id_for_peer(peer, afi, safi,
							&path->tx_addpath));

			if ((addpath_capable && has_adj) ||
			    (!addpath_capable && has_adj && bgp_path_is_selected(path))) {
				if (json_path && !json_adv_to)
					json_adv_to = json_object_new_object();

				route_vty_out_advertised_to(vty, peer, &first,
							    "      Advertised to:", NULL,
							    json_adv_to);
			}
		}

		if (json_path) {
			if (json_adv_to) {
				json_object_object_add(
					json_path, "advertisedTo", json_adv_to);
			}
		} else {
			if (!first) {
				vty_out(vty, "\n");
			}
		}
		route_vty_out_not_advertised_to(vty, bgp, path,
						"      Not advertised to:", json_path, false);
	}

	if (safi == SAFI_UNREACH && path->extra && path->extra->unreach) {
		struct bgp_path_info_extra_unreach *unreach = path->extra->unreach;
		char reporter[INET_ADDRSTRLEN];

		inet_ntop(AF_INET, &unreach->reporter, reporter, sizeof(reporter));

		if (json_paths) {
			bgp_unreach_reporters_to_json(unreach, json_path, false, true);
			if (path->peer && path->peer->sort == BGP_PEER_IBGP)
				json_object_string_add(json_path, "pathFrom", "internal");
			else if (path->peer && path->peer->sort == BGP_PEER_EBGP)
				json_object_string_add(json_path, "pathFrom", "external");
		} else {
			vty_out(vty, "      Reporter: %s AS %u\n", reporter,
				unreach->reporter_as);

			if (unreach->has_reason_code) {
				const char *reason_str =
					bgp_unreach_reason_str(unreach->reason_code);

				vty_out(vty, "        Reason Code: %u (%s)\n",
					unreach->reason_code, reason_str);
			}

			if (unreach->has_timestamp) {
				time_t ts = (time_t)unreach->timestamp;
				char ts_buf[64];
				char *time_str = ctime_r(&ts, ts_buf);

				if (time_str) {
					size_t len = strlen(time_str);

					if (len > 0 && time_str[len - 1] == '\n')
						time_str[len - 1] = '\0';
					vty_out(vty, "        Timestamp: %s\n", time_str);
				} else {
					vty_out(vty, "        Timestamp: <invalid>\n");
				}
			}
		}
	}

	/* Line 9 display Uptime */
	tbuf = time(NULL) - (monotime(NULL) - path->uptime);
	/* Calculate uptime and convert it into dd:hh:mm:ss display format */
	time_to_date_string(path->uptime, time_buf, sizeof(time_buf));

	if (json_paths) {
		json_last_update = json_object_new_object();
		json_object_int_add(json_last_update, "epoch", tbuf);
		json_object_string_add(json_last_update, "string",
				       time_to_string_json(path->uptime, timebuf));
		json_object_object_add(json_path, "lastUpdate",
				       json_last_update);
		json_object_string_add(json_path, "lastUpdateStr", time_buf);

	} else
		vty_out(vty, "      Last update: %s", time_to_string(path->uptime, timebuf));

	/* Line 10 display PMSI tunnel attribute, if present */
	if (bgp_attr_exists(attr, BGP_ATTR_PMSI_TUNNEL)) {
		msgstr = lookup_msg(bgp_pmsi_tnltype_str, bgp_attr_get_pmsi_tnl_type(attr),
				    PMSI_TNLTYPE_STR_DEFAULT);

		if (json_paths) {
			json_pmsi = json_object_new_object();
			json_object_string_add(json_pmsi, "tunnelType", msgstr);
			json_object_int_add(json_pmsi, "label",
					    has_srv6_service ? decode_label(&attr->label)
							     : label2vni(&attr->label));

			if (bgp_attr_get_pmsi_tnl_type(attr) == PMSI_TNLTYPE_INGR_REPL) {
				const struct in6_addr *tunn_id = bgp_attr_get_tunn_id(attr);

				if (IS_MAPPED_IPV6(tunn_id)) {
					json_object_string_addf(json_pmsi, "id", "%pI4",
								(in_addr_t *)&tunn_id->s6_addr32[3]);
				} else {
					json_object_string_addf(json_pmsi, "id", "%pI6", tunn_id);
				}
			}
			json_object_object_add(json_path, "pmsi", json_pmsi);
		} else if (bgp_attr_get_pmsi_tnl_type(attr) == PMSI_TNLTYPE_INGR_REPL) {
			/* Include tunnel ID for known types */
			const struct in6_addr *tunn_id = bgp_attr_get_tunn_id(attr);

			if (IS_MAPPED_IPV6(tunn_id)) {
				vty_out(vty, "      PMSI Tunnel Type: %s, label: %d ID:%pI4\n",
					msgstr,
					has_srv6_service ? decode_label(&attr->label)
							 : label2vni(&attr->label),
					(in_addr_t *)&tunn_id->s6_addr32[3]);
			} else {
				vty_out(vty, "      PMSI Tunnel Type: %s, label: %d ID:%pI6\n",
					msgstr,
					has_srv6_service ? decode_label(&attr->label)
							 : label2vni(&attr->label),
					tunn_id);
			}
		} else {
			/* Label only */
			vty_out(vty, "      PMSI Tunnel Type: %s, label: %d\n", msgstr,
				has_srv6_service ? decode_label(&attr->label)
						 : label2vni(&attr->label));
		}
	}

	if (event_is_scheduled(path->peer->connection->t_gr_restart) &&
	    CHECK_FLAG(path->flags, BGP_PATH_STALE)) {
		unsigned long gr_remaining = event_timer_remain_second(
			path->peer->connection->t_gr_restart);

		if (json_paths) {
			json_object_int_add(json_path,
					    "gracefulRestartSecondsRemaining",
					    gr_remaining);
		} else
			vty_out(vty,
				"      Time until Graceful Restart stale route deleted: %lu\n",
				gr_remaining);
	}

	paf = peer_af_find(path->peer, afi, safi);
	if (paf && event_is_scheduled(paf->t_llgr_stale) && bgp_attr_get_community(attr) &&
	    community_include(bgp_attr_get_community(attr), COMMUNITY_LLGR_STALE)) {
		unsigned long llgr_remaining = event_timer_remain_second(paf->t_llgr_stale);

		if (json_paths) {
			json_object_int_add(json_path, "llgrSecondsRemaining",
					    llgr_remaining);
		} else
			vty_out(vty,
				"      Time until Long-lived stale route deleted: %lu\n",
				llgr_remaining);
	}

	/* Display internal data if asked */
	if (CHECK_FLAG(show_opts, BGP_SHOW_OPT_INTERNAL_DATA)) {
		if (!json_paths) {
			vty_out(vty, "      net: %p, path: %p, pathext: %p, attr: %p\n", path->net,
				path, path->extra, attr);
			vty_out(vty, "      flags net: 0x%u, path: 0x%u, attr: 0x%" PRIu64 "\n",
				path->net->flags, path->flags, attr->flag);
		}
	}

	/* Display NHC attributes */
	if (bgp_attr_exists(attr, BGP_ATTR_NHC)) {
		struct bgp_nhc *nhc = bgp_attr_get_nhc(attr);
		struct bgp_nhc_tlv *tlv = NULL;

		if (nhc) {
			if (!json_paths)
				vty_out(vty, "    Characteristics:\n");

			/* the next hop as the neighbor sent it, a local route has none */
			if (path->peer != bgp->peer_self && nhc->nh_length == IPV4_MAX_BYTELEN) {
				if (!json_paths)
					vty_out(vty, "      Next hop: %pI4\n", &nhc->nh_ipv4);
				else
					json_object_string_addf(json_path, "characteristicsNextHop",
								"%pI4", &nhc->nh_ipv4);
			} else if (path->peer != bgp->peer_self &&
				   nhc->nh_length == IPV6_MAX_BYTELEN) {
				if (!json_paths)
					vty_out(vty, "      Next hop: %pI6\n", &nhc->nh_ipv6);
				else
					json_object_string_addf(json_path, "characteristicsNextHop",
								"%pI6", &nhc->nh_ipv6);
			}

			for (tlv = nhc->tlvs; tlv; tlv = tlv->next) {
				if (tlv->code == BGP_ATTR_NHC_TLV_NNHN) {
					json_object *json_nhc_nnhn = NULL;

					if (!json_paths)
						vty_out(vty, "      Next-next Hop Nodes:\n");
					else
						json_nhc_nnhn = json_object_new_array();

					/* First is Next-hop BGP ID, skip it. */
					for (i = IPV4_MAX_BYTELEN; i < tlv->length;
					     i += IPV4_MAX_BYTELEN) {
						if (!json_paths) {
							vty_out(vty, "       %pI4\n",
								(struct in_addr *)&tlv->value[i]);
						} else {
							json_array_string_addf(json_nhc_nnhn, "%pI4",
									       (struct in_addr *)&tlv
										       ->value[i]);
						}
					}

					if (json_paths)
						json_object_object_add(json_path, "nextNextHopNodes",
								       json_nhc_nnhn);
				} else if (tlv->code == BGP_ATTR_NHC_TLV_BGPID) {
					struct in_addr router_id;

					memcpy(&router_id.s_addr, tlv->value,
					       sizeof(router_id.s_addr));

					if (!json_paths)
						vty_out(vty, "      BGPID: %pI4\n", &router_id);
					else
						json_object_string_addf(json_path, "bgpId", "%pI4",
									&router_id);
				}
			}
		}
	}

	/* Display BGP-LS attributes if this is link-state SAFI */
	if (safi == SAFI_BGP_LS && attr && bgp_attr_get_ls_attr(attr)) {
		if (json_paths) {
			json_ls_attr = bgp_ls_attr_to_json(bgp_attr_get_ls_attr(attr));
			json_object_object_add(json_path, "linkStateAttrs", json_ls_attr);
		} else
			bgp_ls_attr_display(vty, bgp_attr_get_ls_attr(attr));
	}

	/* Output some debug about internal state of the dest flags */
	if (json_paths) {
		if (CHECK_FLAG(bn->flags, BGP_NODE_PROCESS_SCHEDULED))
			json_object_boolean_true_add(json_path, "processScheduled");
		if (CHECK_FLAG(bn->flags, BGP_NODE_USER_CLEAR))
			json_object_boolean_true_add(json_path, "userCleared");
		if (CHECK_FLAG(bn->flags, BGP_NODE_LABEL_CHANGED))
			json_object_boolean_true_add(json_path, "labelChanged");
		if (CHECK_FLAG(bn->flags, BGP_NODE_REGISTERED_FOR_LABEL))
			json_object_boolean_true_add(json_path, "registeredForLabel");
		if (CHECK_FLAG(bn->flags, BGP_NODE_SELECT_DEFER))
			json_object_boolean_true_add(json_path, "selectDefered");
		if (CHECK_FLAG(bn->flags, BGP_NODE_FIB_INSTALLED))
			json_object_boolean_true_add(json_path, "fibInstalled");
		if (CHECK_FLAG(bn->flags, BGP_NODE_FIB_INSTALL_PENDING))
			json_object_boolean_true_add(json_path, "fibPending");
		if (CHECK_FLAG(bn->flags, BGP_NODE_NHT_RESOLVED_NODE))
			json_object_boolean_true_add(json_path, "earlyProcessing");
		if (CHECK_FLAG(bn->flags, BGP_NODE_ZEBRA_ANNOUNCE_EARLY))
			json_object_boolean_true_add(json_path, "zebraAnnouncePriority");

		if (json_nexthop_global || json_nexthop_ll) {
			json_nexthops = json_object_new_array();

			if (json_nexthop_global)
				json_object_array_add(json_nexthops,
						      json_nexthop_global);

			if (json_nexthop_ll)
				json_object_array_add(json_nexthops,
						      json_nexthop_ll);

			json_object_object_add(json_path, "nexthops",
					       json_nexthops);
		}

		json_object_object_add(json_path, "peer", json_peer);
		json_object_array_add(json_paths, json_path);
	}
}

#define BGP_SHOW_HEADER_CSV "Flags, Network, Next Hop, Metric, LocPrf, Weight, Path"
#define BGP_SHOW_DAMP_HEADER "   Network          From             Reuse    Path\n"
#define BGP_SHOW_FLAP_HEADER "   Network          From            Flaps Duration Reuse    Path\n"

static int bgp_show_regexp(struct vty *vty, struct bgp *bgp, const char *regstr,
			   afi_t afi, safi_t safi, enum bgp_show_type type,
			   bool use_json);
static int bgp_show_community(struct vty *vty, struct bgp *bgp,
			      const char *comstr, int exact, afi_t afi,
			      safi_t safi, uint16_t show_flags);

static void bgp_fib_flags_info(struct vty *vty, struct bgp *bgp, struct bgp_dest *dest,
			       json_object *json_flags, bool best_path_selected)
{
	if (best_path_selected) {
		if (json_flags)
			json_object_boolean_true_add(json_flags, "bestPathExists");
		else
			vty_out(vty, "\"bestPathExists\": \"true\" ");
	} else {
		if (json_flags)
			json_object_boolean_false_add(json_flags, "bestPathExists");
		else
			vty_out(vty, "\"bestPathExists\": \"false\" ");
	}
	if (CHECK_FLAG(dest->flags, BGP_NODE_FIB_INSTALLED)) {
		if (json_flags)
			json_object_boolean_true_add(json_flags, "fibInstalled");
		else
			vty_out(vty, ",\"fibInstalled\": \"true\" ");
	} else {
		if (json_flags)
			json_object_boolean_false_add(json_flags, "fibInstalled");
		else
			vty_out(vty, ",\"fibInstalled\": \"false\" ");
	}

	if (CHECK_FLAG(dest->flags, BGP_NODE_FIB_INSTALL_PENDING)) {
		if (json_flags)
			json_object_boolean_true_add(json_flags, "fibWaitForInstall");
		else
			vty_out(vty, ",\"fibWaitForInstall\": \"true\" ");
	} else {
		if (json_flags)
			json_object_boolean_false_add(json_flags, "fibWaitForInstall");
		else
			vty_out(vty, ",\"fibWaitForInstall\": \"false\" ");
	}

	if (CHECK_FLAG(bgp->flags, BGP_FLAG_SUPPRESS_FIB_PENDING)) {
		if (json_flags)
			json_object_boolean_true_add(json_flags, "fibSuppress");
		else
			vty_out(vty, ",\"fibSuppress\": \"true\" ");

		if (!CHECK_FLAG(dest->flags, BGP_NODE_FIB_INSTALLED) &&
		    !CHECK_FLAG(dest->flags, BGP_NODE_FIB_INSTALL_PENDING)) {
			if (json_flags)
				json_object_boolean_true_add(json_flags, "fibInstallFailed");
			else
				vty_out(vty, ",\"fibInstallFailed\": \"true\" ");
		} else {
			if (json_flags)
				json_object_boolean_false_add(json_flags, "fibInstallFailed");
			else
				vty_out(vty, ",\"fibInstallFailed\": \"false\" ");
		}
	} else {
		if (json_flags)
			json_object_boolean_false_add(json_flags, "fibSuppress");
		else
			vty_out(vty, ",\"fibSuppress\": \"false\" ");

		if (json_flags)
			json_object_boolean_false_add(json_flags, "fibInstallFailed");
		else
			vty_out(vty, ",\"fibInstallFailed\": \"false\" ");
	}
}

static int bgp_show_table(struct vty *vty, struct bgp *bgp, afi_t afi, safi_t safi,
			  struct bgp_table *table, enum bgp_show_type type, void *output_arg,
			  const char *rd, int is_last, unsigned long *output_cum,
			  unsigned long *total_cum, unsigned long *json_header_depth,
			  uint16_t show_flags, enum rpki_states rpki_target_state, bool brief)
{
	struct bgp_path_info *pi;
	struct bgp_dest *dest;
	bool header = true;
	bool json_detail_header = false;
	int display;
	unsigned long output_count = 0;
	unsigned long total_count = 0;
	struct prefix *p;
	json_object *json_paths = NULL;
	int first = 1;
	bool use_json = CHECK_FLAG(show_flags, BGP_SHOW_OPT_JSON);
	bool wide = CHECK_FLAG(show_flags, BGP_SHOW_OPT_WIDE);
	bool all = CHECK_FLAG(show_flags, BGP_SHOW_OPT_AFI_ALL);
	bool detail_json = CHECK_FLAG(show_flags, BGP_SHOW_OPT_JSON_DETAIL);
	bool detail_routes = CHECK_FLAG(show_flags, BGP_SHOW_OPT_ROUTES_DETAIL);
	int prefix_path_count = 0;
	bool best_path_selected = false;

	if (output_cum && *output_cum != 0)
		header = false;

	if (use_json && !*json_header_depth) {
		if (all)
			*json_header_depth = 1;
		else {
			vty_out(vty, "{\n");
			*json_header_depth = 2;
		}
		if (brief) {
			vty_out(vty, " \"routes\": { ");
		} else {
			vty_out(vty,
				" \"vrfId\": %d,\n \"vrfName\": %pSJ,\n \"tableVersion\": %" PRIu64
				",\n \"routerId\": \"%pI4\",\n \"defaultLocPrf\": %u,\n"
				" \"localAS\": ",
				bgp->vrf_id == VRF_UNKNOWN ? -1 : (int)bgp->vrf_id,
				bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT ? VRF_DEFAULT_NAME
									    : bgp->name,
				bgp_table_version(table), &bgp->router_id, bgp->default_local_pref);
			if (asn_is_plain(bgp->as, bgp->asnotation))
				vty_out(vty, "%u", bgp->as);
			else {
				vty_out(vty, "\"");
				vty_out(vty, ASN_FORMAT(bgp->asnotation), &bgp->as);
				vty_out(vty, "\"");
			}
			vty_out(vty, ",\n \"routes\": { ");
			if (rd) {
				vty_out(vty, " \"routeDistinguishers\" : {");
				++*json_header_depth;
			}
		}
	}

	if (use_json && rd) {
		vty_out(vty, " \"%s\" : { ", rd);
	}

	/* Check for 'json detail', where we need header output once per dest */
	if (use_json && detail_json && type != bgp_show_type_dampend_paths &&
	    type != bgp_show_type_damp_neighbor &&
	    type != bgp_show_type_flap_statistics &&
	    type != bgp_show_type_flap_neighbor)
		json_detail_header = true;

	/* Start processing of routes. */
	for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest)) {
		const struct prefix *dest_p = bgp_dest_get_prefix(dest);
		enum rpki_states rpki_curr_state = RPKI_NOT_BEING_USED;
		bool json_detail_header_used = false;

		pi = bgp_dest_get_bgp_path_info(dest);
		if (pi == NULL)
			continue;

		display = 0;
		prefix_path_count = 0;
		best_path_selected = false;
		if (use_json && !brief)
			json_paths = json_object_new_array();

		for (; pi; pi = pi->next) {
			struct community *picomm = NULL;

			picomm = bgp_attr_get_community(pi->attr);

			total_count++;
			if (type == bgp_show_type_prefix_version &&
			    dest->version < *(const uint64_t *)output_arg)
				continue;

			if (type == bgp_show_type_community_alias) {
				char *alias = output_arg;
				char **communities;
				int num;
				bool found = false;

				if (picomm) {
					frrstr_split(picomm->str, " ",
						     &communities, &num);
					for (int i = 0; i < num; i++) {
						const char *com2alias =
							bgp_community2alias(
								communities[i]);
						if (!found
						    && strcmp(alias, com2alias)
							       == 0)
							found = true;
						XFREE(MTYPE_TMP,
						      communities[i]);
					}
					XFREE(MTYPE_TMP, communities);
				}

				if (!found &&
				    bgp_attr_get_lcommunity(pi->attr)) {
					frrstr_split(bgp_attr_get_lcommunity(
							     pi->attr)
							     ->str,
						     " ", &communities, &num);
					for (int i = 0; i < num; i++) {
						const char *com2alias =
							bgp_community2alias(
								communities[i]);
						if (!found
						    && strcmp(alias, com2alias)
							       == 0)
							found = true;
						XFREE(MTYPE_TMP,
						      communities[i]);
					}
					XFREE(MTYPE_TMP, communities);
				}

				if (!found)
					continue;
			}

			if ((dest_p->family == AF_INET || dest_p->family == AF_INET6) &&
			    (detail_routes || detail_json || type == bgp_show_type_rpki)) {
				rpki_curr_state = path_rpki_state(pi, dest_p);
				if (type == bgp_show_type_rpki &&
				    rpki_target_state != RPKI_NOT_BEING_USED &&
				    rpki_curr_state != rpki_target_state)
					continue;
			}

			if (type == bgp_show_type_aspa) {
				struct bgp_aspa_show_filter *aspa_filter = output_arg;
				enum aspa_states aspa_curr_state;

				aspa_curr_state = path_aspa_state(pi, aspa_filter->direction);

				if (aspa_curr_state != aspa_filter->state)
					continue;
			}

			if (type == bgp_show_type_flap_statistics
			    || type == bgp_show_type_flap_neighbor
			    || type == bgp_show_type_dampend_paths
			    || type == bgp_show_type_damp_neighbor) {
				if (!(pi->extra && pi->extra->damp_info))
					continue;
			}
			if (type == bgp_show_type_regexp) {
				struct frregex *regex = output_arg;

				if (bgp_regexec(regex, pi->attr->aspath)
				    == REG_NOMATCH)
					continue;
			}
			if (type == bgp_show_type_prefix_list) {
				struct policy_config *list = output_arg;

				if (!list->prefixes.set ||
				    !policy_prefix_set_match(list->prefixes.set, dest_p, false))
					continue;
			}
			if (type == bgp_show_type_access_list) {
				struct access_list *alist = output_arg;

				if (access_list_apply(alist, dest_p) !=
				    FILTER_PERMIT)
					continue;
			}
			if (type == bgp_show_type_filter_list) {
				struct as_list *as_list = output_arg;

				if (as_list_apply(as_list, pi->attr->aspath)
				    != AS_FILTER_PERMIT)
					continue;
			}
			if (type == bgp_show_type_route_map &&
			    !bgp_policy_ask_path(output_arg, afi, safi, dest, pi))
				continue;
			if (type == bgp_show_type_neighbor
			    || type == bgp_show_type_flap_neighbor
			    || type == bgp_show_type_damp_neighbor) {
				union sockunion *su = output_arg;

				if (pi->peer == NULL || pi->peer->connection->su_remote == NULL ||
				    !sockunion_same(pi->peer->connection->su_remote, su))
					continue;
			}
			if (type == bgp_show_type_cidr_only) {
				uint32_t destination;

				destination = ntohl(dest_p->u.prefix4.s_addr);
				if (IN_CLASSC(destination)
				    && dest_p->prefixlen == 24)
					continue;
				if (IN_CLASSB(destination)
				    && dest_p->prefixlen == 16)
					continue;
				if (IN_CLASSA(destination)
				    && dest_p->prefixlen == 8)
					continue;
			}
			if (type == bgp_show_type_prefix_longer) {
				p = output_arg;
				if (!prefix_match(p, dest_p))
					continue;
			}
			if (type == bgp_show_type_community_all) {
				if (!picomm)
					continue;
			}
			if (type == bgp_show_type_community) {
				struct community *com = output_arg;

				if (!picomm || !community_match(picomm, com))
					continue;
			}
			if (type == bgp_show_type_community_exact) {
				struct community *com = output_arg;

				if (!picomm || !community_cmp(picomm, com))
					continue;
			}
			if ((type == bgp_show_type_community_list ||
			     type == bgp_show_type_community_list_exact) &&
			    !bgp_policy_community_list_has(output_arg, pi->attr,
							   type == bgp_show_type_community_list_exact))
				continue;
			if (type == bgp_show_type_lcommunity) {
				struct lcommunity *lcom = output_arg;

				if (!bgp_attr_get_lcommunity(pi->attr) ||
				    !lcommunity_match(
					    bgp_attr_get_lcommunity(pi->attr),
					    lcom))
					continue;
			}

			if (type == bgp_show_type_lcommunity_exact) {
				struct lcommunity *lcom = output_arg;

				if (!bgp_attr_get_lcommunity(pi->attr) ||
				    !lcommunity_cmp(
					    bgp_attr_get_lcommunity(pi->attr),
					    lcom))
					continue;
			}
			if ((type == bgp_show_type_lcommunity_list ||
			     type == bgp_show_type_lcommunity_list_exact) &&
			    !bgp_policy_community_list_has(output_arg, pi->attr,
							   type == bgp_show_type_lcommunity_list_exact))
				continue;
			if (type == bgp_show_type_lcommunity_all) {
				if (!bgp_attr_get_lcommunity(pi->attr))
					continue;
			}
			if (type == bgp_show_type_dampend_paths
			    || type == bgp_show_type_damp_neighbor) {
				if (!CHECK_FLAG(pi->flags, BGP_PATH_DAMPED)
				    || CHECK_FLAG(pi->flags, BGP_PATH_HISTORY))
					continue;
			}
			if (type == bgp_show_type_self_originated) {
				if (pi->peer != bgp->peer_self)
					continue;
			}

			if (!brief && !use_json && header) {
				vty_out(vty,
					"BGP table version is %" PRIu64
					", local router ID is %pI4, vrf id ",
					bgp_table_version(table), &bgp->router_id);
				if (bgp->vrf_id == VRF_UNKNOWN)
					vty_out(vty, "%s", VRFID_NONE_STR);
				else
					vty_out(vty, "%u", bgp->vrf_id);
				vty_out(vty, "\n");
				vty_out(vty, "Default local pref %u, ",
					bgp->default_local_pref);
				vty_out(vty, "local AS ");
				vty_out(vty, ASN_FORMAT(bgp->asnotation), &bgp->as);
				vty_out(vty, "\n");
				if (!detail_routes) {
					vty_out(vty, BGP_SHOW_SCODE_HEADER);
					vty_out(vty, BGP_SHOW_NCODE_HEADER);
					vty_out(vty, BGP_SHOW_OCODE_HEADER);
					vty_out(vty, BGP_SHOW_RPKI_HEADER);
					if (safi == SAFI_BGP_LS)
						vty_out(vty, BGP_SHOW_BGP_LS_PREFIX_CODES_HEADER);
				}
				if (type == bgp_show_type_dampend_paths ||
				    type == bgp_show_type_damp_neighbor)
					vty_out(vty, BGP_SHOW_DAMP_HEADER);
				else if (type == bgp_show_type_flap_statistics ||
					 type == bgp_show_type_flap_neighbor)
					vty_out(vty, BGP_SHOW_FLAP_HEADER);
				else if (!detail_routes)
					vty_out(vty, (wide ? BGP_SHOW_HEADER_WIDE
							   : BGP_SHOW_HEADER));
				header = false;
			}
			if (!brief) {
				if (rd != NULL && !display && !output_count) {
					if (!use_json)
						vty_out(vty, "Route Distinguisher: %s\n", rd);
				}

				if (type == bgp_show_type_dampend_paths ||
				    type == bgp_show_type_damp_neighbor)
					damp_route_vty_out(vty, dest_p, pi, display, afi, safi,
							   use_json, json_paths);
				else if (type == bgp_show_type_flap_statistics ||
					 type == bgp_show_type_flap_neighbor)
					flap_route_vty_out(vty, dest_p, pi, display, afi, safi,
							   use_json, json_paths);
				else if (detail_routes || detail_json) {
					const struct prefix_rd *prd = NULL;

					prd = bgp_dest_rd(dest);

					if (!use_json)
						route_vty_out_detail_header(vty, bgp, dest,
									    bgp_dest_get_prefix(
										    dest),
									    prd, table->afi, safi,
									    NULL, false, false);

					route_vty_out_detail(vty, bgp, dest, dest_p, pi,
							     family2afi(dest_p->family), safi,
							     rpki_curr_state, json_paths, NULL,
							     show_flags);
				} else {
					route_vty_out(vty, dest_p, pi, display, NULL, safi,
						      json_paths, wide, NULL);
				}
			}
			display++;
			prefix_path_count++;
			if (bgp_path_is_selected(pi))
				best_path_selected = true;
		}

		if (display) {
			output_count++;
			if (!use_json)
				continue;

			/* encode prefix */
			if (dest_p->family == AF_FLOWSPEC) {
				char retstr[BGP_FLOWSPEC_STRING_DISPLAY_MAX];


				bgp_fs_nlri_get_string(
					(unsigned char *)
						dest_p->u.prefix_flowspec.ptr,
					dest_p->u.prefix_flowspec.prefixlen,
					retstr, NLRI_STRING_FORMAT_MIN, NULL,
					family2afi(dest_p->u
						   .prefix_flowspec.family));
				if (first)
					vty_out(vty, "\"%s/%d\": ", retstr,
						dest_p->u.prefix_flowspec
							.prefixlen);
				else
					vty_out(vty, ",\"%s/%d\": ", retstr,
						dest_p->u.prefix_flowspec
							.prefixlen);
			} else if (safi == SAFI_BGP_LS) {
				char nlri_str[1024];

				bgp_ls_nlri_format(dest->ls_nlri, nlri_str, sizeof(nlri_str));
				if (first)
					vty_out(vty, "\"%s\": ", nlri_str);
				else
					vty_out(vty, ",\"%s\": ", nlri_str);
			} else {
				if (first)
					vty_out(vty, "\"%pFX\": ", dest_p);
				else
					vty_out(vty, ",\"%pFX\": ", dest_p);
			}

			/* json detail: per-prefix dict with header keys + "paths": [..] */
			if (json_detail_header && json_paths != NULL && !brief) {
				const struct prefix_rd *prd;

				/* Start per-prefix dictionary */
				vty_out(vty, "{\n");

				prd = bgp_dest_rd(dest);

				route_vty_out_detail_header(vty, bgp, dest,
							    bgp_dest_get_prefix(dest), prd,
							    table->afi, safi, json_paths, true,
							    false);

				vty_out(vty, "\"paths\": ");
				json_detail_header_used = true;
			}

			/*
			 * We are using no_pretty here because under
			 * extremely high settings( say lots and lots of
			 * routes with lots and lots of ways to reach
			 * that route via different paths ) this can
			 * save several minutes of output when FRR
			 * is run on older cpu's or more underperforming
			 * routers out there
			 */
			if (brief) {
				/* Start per-prefix entry for brief */
				vty_out(vty, "{\n");
				/* Free the json_paths as it is not part of brief
				 * display
				 */
				json_object_free(json_paths);
			} else {
				vty_json_no_pretty(vty, json_paths);
			}

			if (json_detail_header_used || brief) {
				json_object *json_flags = json_object_new_object();

				/* Display fib flags */
				bgp_fib_flags_info(vty, bgp, dest, json_flags, best_path_selected);

				if (brief)
					vty_out(vty, "\"pathCount\":%d\n", prefix_path_count);
				vty_out(vty, ",\"multiPathCount\":%d\n",
					best_path_selected ? (int)bgp_path_info_mpath_count(dest)
							   : 0);
				vty_out(vty, ",\"flags\": ");
				vty_json_no_pretty(vty, json_flags);
				/* vty_json_no_pretty (vty_json_helper) already frees json_flags */
			}

			/* End per-prefix dictionary */
			if (json_detail_header_used || brief)
				vty_out(vty, "} ");

			json_paths = NULL;
			first = 0;
		} else if (!brief)
			json_object_free(json_paths);
	}

	if (output_cum) {
		output_count += *output_cum;
		*output_cum = output_count;
	}
	if (total_cum) {
		total_count += *total_cum;
		*total_cum = total_count;
	}
	if (use_json) {
		if (rd) {
			vty_out(vty, " }%s ", (is_last ? "" : ","));
		}
		if (is_last) {
			unsigned long i;
			for (i = 0; i < *json_header_depth; ++i) {
				if (!all && i == *json_header_depth - 1)
					vty_out(vty, ",\"numRoutes\":%lu\n", output_count);
				vty_out(vty, " } ");
				/* Put this information before closing the last `}` */
				if (i == *json_header_depth - 2)
					vty_out(vty, ", \"totalRoutes\": %ld, \"totalPaths\": %ld",
						output_count, total_count);
			}
			if (all)
				vty_out(vty, ",\n\"numRoutes\":%lu\n", output_count);
			else
				vty_out(vty, "\n");
		}
	} else {
		if (is_last) {
			/* No route is displayed */
			if (output_count == 0) {
				if (type == bgp_show_type_normal)
					vty_out(vty,
						"No BGP prefixes displayed, %ld exist\n",
						total_count);
			} else
				vty_out(vty,
					"\nDisplayed %ld routes and %ld total paths\n",
					output_count, total_count);
		}
	}

	return CMD_SUCCESS;
}

/* The table of the walk's RD, or of the first RD after it, that match names (any if NULL). */
static struct bgp_table *bgp_rd_find_match(struct bgp_rd_iter *it, struct bgp_table *rd_table,
					   const struct prefix_rd *match)
{
	while (rd_table && match && memcmp(rd_table->rd.val, match->val, 8) != 0)
		rd_table = bgp_rd_next(it);
	return rd_table;
}

int bgp_show_table_rd(struct vty *vty, struct bgp *bgp, afi_t afi, safi_t safi,
		      struct bgp_table *table, struct prefix_rd *prd_match,
		      enum bgp_show_type type, void *output_arg,
		      uint16_t show_flags)
{
	unsigned long output_cum = 0;
	unsigned long total_cum = 0;
	unsigned long json_header_depth = 0;
	struct bgp_table *itable, *next;
	struct bgp_rd_iter rd_it;
	char rd[RD_ADDRSTRLEN];
	bool show_msg;
	bool use_json = !!CHECK_FLAG(show_flags, BGP_SHOW_OPT_JSON);

	show_msg = (!use_json && type == bgp_show_type_normal);

	/* the walk goes one RD ahead to tell the last one: the shown one is held */
	for (next = bgp_rd_find_match(&rd_it, bgp_rd_first(&rd_it, table), prd_match); next;) {
		itable = next;
		bgp_rd_table_hold(itable);
		next = bgp_rd_find_match(&rd_it, bgp_rd_next(&rd_it), prd_match);

		prefix_rd2str(&itable->rd, rd, sizeof(rd), bgp->asnotation);
		bgp_show_table(vty, bgp, afi, safi, itable, type, output_arg, rd, !next,
			       &output_cum, &total_cum, &json_header_depth, show_flags,
			       RPKI_NOT_BEING_USED, false);
		if (next == NULL)
			show_msg = false;
		bgp_rd_table_release(itable);
	}
	if (show_msg) {
		if (output_cum == 0)
			vty_out(vty, "No BGP prefixes displayed, %ld exist\n",
				total_cum);
		else
			vty_out(vty,
				"\nDisplayed %ld routes and %ld total paths\n",
				output_cum, total_cum);
	} else if (use_json && output_cum == 0 && json_header_depth == 0 &&
		   !CHECK_FLAG(show_flags, BGP_SHOW_OPT_AFI_ALL)) {
		/*
		 * No RD has a table: the show's object. In a show of all
		 * families the caller has opened the object of the family.
		 */
		vty_out(vty, "{}\n");
	}
	return CMD_SUCCESS;
}

/*
 * The EVPN table of bgp for bgp_show(). Its walker selects by route type,
 * not by show type: it takes the show types it has a form of and refuses
 * the others, rather than show routes that no filter selected.
 */
static int bgp_show_evpn(struct vty *vty, struct bgp *bgp, enum bgp_show_type type,
			 void *output_arg, uint16_t show_flags)
{
	bool use_json = CHECK_FLAG(show_flags, BGP_SHOW_OPT_JSON);
	bool detail = CHECK_FLAG(show_flags, BGP_SHOW_OPT_ROUTES_DETAIL);
	uint64_t min_version = 0;
	bool self_orig = false;

	switch (type) {
	case bgp_show_type_normal:
		break;
	case bgp_show_type_detail:
		detail = true;
		break;
	case bgp_show_type_self_originated:
		self_orig = true;
		break;
	case bgp_show_type_prefix_version:
		min_version = *(const uint64_t *)output_arg;
		break;
	case bgp_show_type_regexp:
	case bgp_show_type_prefix_list:
	case bgp_show_type_access_list:
	case bgp_show_type_filter_list:
	case bgp_show_type_route_map:
	case bgp_show_type_neighbor:
	case bgp_show_type_cidr_only:
	case bgp_show_type_prefix_longer:
	case bgp_show_type_community_alias:
	case bgp_show_type_community_all:
	case bgp_show_type_community:
	case bgp_show_type_community_exact:
	case bgp_show_type_community_list:
	case bgp_show_type_community_list_exact:
	case bgp_show_type_extcommunity:
	case bgp_show_type_extcommunity_exact:
	case bgp_show_type_lcommunity_all:
	case bgp_show_type_lcommunity:
	case bgp_show_type_lcommunity_exact:
	case bgp_show_type_lcommunity_list:
	case bgp_show_type_lcommunity_list_exact:
	case bgp_show_type_flap_statistics:
	case bgp_show_type_flap_neighbor:
	case bgp_show_type_dampend_paths:
	case bgp_show_type_damp_neighbor:
	case bgp_show_type_rpki:
	case bgp_show_type_aspa:
		if (use_json)
			vty_out(vty,
				"{\"warning\": \"EVPN routes are not shown with this filter\"}\n");
		else
			vty_out(vty, "%% EVPN routes are not shown with this filter\n");
		return CMD_WARNING;
	}

	return bgp_evpn_show_all_routes(vty, bgp, min_version, self_orig, use_json, detail);
}

static int bgp_show(struct vty *vty, struct bgp *bgp, afi_t afi, safi_t safi,
		    enum bgp_show_type type, void *output_arg, uint16_t show_flags,
		    enum rpki_states rpki_target_state, bool brief)
{
	struct bgp_table *table;
	unsigned long json_header_depth = 0;
	bool use_json = CHECK_FLAG(show_flags, BGP_SHOW_OPT_JSON);

	if (bgp == NULL) {
		bgp = bgp_get_default();
	}

	if (bgp == NULL) {
		if (!use_json)
			vty_out(vty, "No BGP process is configured\n");
		else
			vty_out(vty, "{}\n");
		return CMD_WARNING;
	}

	/* Labeled-unicast routes live in the unicast table. */
	if (safi == SAFI_LABELED_UNICAST)
		safi = SAFI_UNICAST;

	table = bgp->rib[afi][safi];
	if (safi == SAFI_EVPN)
		return bgp_show_evpn(vty, bgp, type, output_arg, show_flags);

	/* a RIB with a table per RD (VPN, ENCAP) is shown RD by RD */
	if (bgp_table_rd_root(table))
		return bgp_show_table_rd(vty, bgp, afi, safi, table, NULL, type, output_arg,
					 show_flags);

	if (safi == SAFI_FLOWSPEC && type == bgp_show_type_detail) {
		return bgp_show_table_flowspec(vty, bgp, afi, table, type,
					       output_arg, use_json,
					       1, NULL, NULL);
	}

	if (safi == SAFI_UNREACH) {
		bool detail = (type == bgp_show_type_detail);

		bgp_unreach_show(vty, bgp, afi, NULL, use_json, detail, type, output_arg);
		return CMD_SUCCESS;
	}

	return bgp_show_table(vty, bgp, afi, safi, table, type, output_arg, NULL, 1, NULL, NULL,
			      &json_header_depth, show_flags, rpki_target_state, brief);
}

static void bgp_show_all_instances_routes_vty(struct vty *vty, afi_t afi,
					      safi_t safi, uint16_t show_flags)
{
	struct listnode *node, *nnode;
	struct bgp *bgp;
	int is_first = 1;
	bool route_output = false;
	bool use_json = CHECK_FLAG(show_flags, BGP_SHOW_OPT_JSON);

	if (use_json)
		vty_out(vty, "{\n");

	for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, bgp)) {
		route_output = true;
		if (use_json) {
			if (!is_first)
				vty_out(vty, ",\n");
			else
				is_first = 0;

			vty_out(vty, "%pSJ:",
				(bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT) ? VRF_DEFAULT_NAME
									      : bgp->name);
		} else {
			vty_out(vty, "\nInstance %s:\n",
				(bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT)
					? VRF_DEFAULT_NAME
					: bgp->name);
		}
		bgp_show(vty, bgp, afi, safi, bgp_show_type_normal, NULL, show_flags,
			 RPKI_NOT_BEING_USED, false);
	}

	if (use_json)
		vty_out(vty, "}\n");
	else if (!route_output)
		vty_out(vty, "%% BGP instance not found\n");
}

/* Header of detailed BGP route information */
void route_vty_out_detail_header(struct vty *vty, struct bgp *bgp,
				 struct bgp_dest *dest, const struct prefix *p,
				 const struct prefix_rd *prd, afi_t afi,
				 safi_t safi, json_object *json,
				 bool incremental_print, bool local_table)
{
	struct bgp_path_info *pi;
	struct peer *peer;
	struct listnode *node, *nnode;
	char buf1[RD_ADDRSTRLEN];
	int count = 0;
	int best = 0;
	int suppress = 0;
	int accept_own = 0;
	int route_filter_translated_v4 = 0;
	int route_filter_v4 = 0;
	int route_filter_translated_v6 = 0;
	int route_filter_v6 = 0;
	int llgr_stale = 0;
	int no_llgr = 0;
	int accept_own_nexthop = 0;
	int blackhole = 0;
	int no_export = 0;
	int no_advertise = 0;
	int local_as = 0;
	int no_peer = 0;
	int first = 1;
	int has_valid_label = 0;
	struct bgp_path_info *best_path = NULL;
	struct bgp_attr_srv6_service *srv6_l3service;
	mpls_label_t label = 0;
	json_object *json_adv_to = NULL;
	uint32_t ttl = 0;
	uint32_t bos = 0;
	uint32_t exp = 0;

	mpls_lse_decode(dest->local_label, &label, &ttl, &exp, &bos);

	has_valid_label = bgp_is_valid_label(&dest->local_label);
	srv6_l3service = dest->srv6_unicast;

	if (safi == SAFI_EVPN) {
		if (!json) {
			vty_out(vty, "BGP routing table entry for %s%s%pFX\n",
				prd ? prefix_rd2str(prd, buf1, sizeof(buf1),
						    bgp->asnotation)
				    : "",
				prd ? ":" : "", (struct prefix_evpn *)p);
		} else {
			char prefix_str[BUFSIZ];

			prefix2str((const struct prefix_evpn *)p, prefix_str, sizeof(prefix_str));
			json_object_string_add(json, "prefix", prefix_str);
			json_object_int_add(json, "prefixLen", p->prefixlen);
			json_object_string_add(
				json, "rd",
				prd ? prefix_rd2str(prd, buf1, sizeof(buf1),
						    bgp->asnotation)
				    : "");
			bgp_evpn_route2json((struct prefix_evpn *)p, json);
		}
	} else if (safi == SAFI_BGP_LS) {
		/* BGP-LS: Display NLRI in format [V][L2][I0x0][N[s0000.0000.0001]]/length */
		char nlri_str[512];

		if (dest->ls_nlri) {
			bgp_ls_nlri_format(dest->ls_nlri, nlri_str, sizeof(nlri_str));
			size_t nlri_len = bgp_ls_nlri_size(dest->ls_nlri);

			if (!json) {
				vty_out(vty, "BGP routing table entry for %s/%zu\n", nlri_str,
					nlri_len * 8);
				bgp_ls_nlri_display(vty, dest->ls_nlri);
			} else {
				json_object *json_nlri = bgp_ls_nlri_to_json(dest->ls_nlri);

				/* Use structured JSON format for NLRI */
				snprintfrr(nlri_str, sizeof(nlri_str), "%s/%zu", nlri_str,
					   nlri_len * 8);
				json_object_string_add(json, "nlriStr", nlri_str);
				json_object_object_add(json, "nlri", json_nlri);
			}
		} else {
			if (!json)
				vty_out(vty, "BGP routing table entry for (unknown BGP-LS NLRI)\n");
			else
				json_object_string_add(json, "nlri", "unknown");
		}
	} else {
		if (!json) {
			vty_out(vty,
				"BGP routing table entry for %s%s%pFX, version %" PRIu64
				"\n",
				(((safi == SAFI_MPLS_VPN ||
				   safi == SAFI_ENCAP) &&
				  prd)
					 ? prefix_rd2str(prd, buf1,
							 sizeof(buf1),
							 bgp->asnotation)
					 : ""),
				safi == SAFI_MPLS_VPN && prd ? ":" : "", p,
				dest->version);

		} else {
			if (incremental_print) {
				vty_out(vty, "\"prefix\": \"%pFX\",\n", p);
				vty_out(vty, "\"version\": %" PRIu64 ",", dest->version);
			} else {
				json_object_string_addf(json, "prefix", "%pFX",
							p);
				json_object_int_add(json, "version",
						    dest->version);
			}
		}
	}

	if (has_valid_label) {
		if (json) {
			if (incremental_print)
				vty_out(vty, "\"localLabel\": \"%u\",\n",
					label);
			else
				json_object_int_add(json, "localLabel", label);
		} else
			vty_out(vty, "Local label: %d\n", label);
	}

	if (srv6_l3service) {
		if (json) {
			if (incremental_print)
				vty_out(vty, "\"localSID\": \"%pI6\",\n", &srv6_l3service->sid);
			else
				json_object_string_addf(json, "localSID", "%pI6",
							&srv6_l3service->sid);
		} else {
			vty_out(vty, "Local SID: %pI6\n", &srv6_l3service->sid);
		}
	}

	if (!json)
		if (bgp_labeled_safi(safi) && safi != SAFI_EVPN)
			vty_out(vty, "not allocated\n");

	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
		struct community *picomm = NULL;

		picomm = bgp_attr_get_community(pi->attr);

		count++;
		if (bgp_path_is_selected(pi)) {
			best = count;
			best_path = pi;
			if (bgp_path_suppressed(pi))
				suppress = 1;

			if (!picomm)
				continue;

			no_advertise += community_include(
				picomm, COMMUNITY_NO_ADVERTISE);
			no_export +=
				community_include(picomm, COMMUNITY_NO_EXPORT);
			local_as +=
				community_include(picomm, COMMUNITY_LOCAL_AS);
			accept_own +=
				community_include(picomm, COMMUNITY_ACCEPT_OWN);
			route_filter_translated_v4 += community_include(
				picomm, COMMUNITY_ROUTE_FILTER_TRANSLATED_v4);
			route_filter_translated_v6 += community_include(
				picomm, COMMUNITY_ROUTE_FILTER_TRANSLATED_v6);
			route_filter_v4 += community_include(
				picomm, COMMUNITY_ROUTE_FILTER_v4);
			route_filter_v6 += community_include(
				picomm, COMMUNITY_ROUTE_FILTER_v6);
			llgr_stale +=
				community_include(picomm, COMMUNITY_LLGR_STALE);
			no_llgr += community_include(picomm, COMMUNITY_NO_LLGR);
			accept_own_nexthop += community_include(
				picomm, COMMUNITY_ACCEPT_OWN_NEXTHOP);
			blackhole +=
				community_include(picomm, COMMUNITY_BLACKHOLE);
			no_peer += community_include(picomm, COMMUNITY_NO_PEER);
		}
	}

	if (!json) {
		vty_out(vty, "Paths: (%d available", count);
		if (best) {
			vty_out(vty, ", best #%d", best);
			if (safi == SAFI_UNICAST) {
				if (bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT)
					vty_out(vty, ", table %s",
						VRF_DEFAULT_NAME);
				else
					vty_out(vty, ", vrf %s",
						bgp->name);
			}
		} else
			vty_out(vty, ", no best path");

		if (accept_own)
			vty_out(vty,
			", accept own local route exported and imported in different VRF");
		else if (route_filter_translated_v4)
			vty_out(vty,
			", mark translated RTs for VPNv4 route filtering");
		else if (route_filter_v4)
			vty_out(vty,
			", attach RT as-is for VPNv4 route filtering");
		else if (route_filter_translated_v6)
			vty_out(vty,
			", mark translated RTs for VPNv6 route filtering");
		else if (route_filter_v6)
			vty_out(vty,
			", attach RT as-is for VPNv6 route filtering");
		else if (llgr_stale)
			vty_out(vty,
				", mark routes to be retained for a longer time. Requires support for Long-lived BGP Graceful Restart");
		else if (no_llgr)
			vty_out(vty,
			", mark routes to not be treated according to Long-lived BGP Graceful Restart operations");
		else if (accept_own_nexthop)
			vty_out(vty,
			", accept local nexthop");
		else if (blackhole)
			vty_out(vty, ", inform peer to blackhole prefix");
		else if (no_export)
			vty_out(vty, ", not advertised to EBGP peer");
		else if (no_advertise)
			vty_out(vty, ", not advertised to any peer");
		else if (local_as)
			vty_out(vty, ", not advertised outside local AS");
		else if (no_peer)
			vty_out(vty,
			", inform EBGP peer not to advertise to their EBGP peers");

		if (suppress)
			vty_out(vty,
				", Advertisements suppressed by an aggregate.");
		vty_out(vty, ")\n");
	}

	/* If we are not using addpath then we can display Advertised to and
	 * that will
	 * show what peers we advertised the bestpath to.  If we are using
	 * addpath
	 * though then we must display Advertised to on a path-by-path basis. */
	if (!bgp_addpath_is_addpath_used(&bgp->tx_addpath, afi, safi)) {
		for (ALL_LIST_ELEMENTS(bgp->peer, node, nnode, peer)) {
			if (bgp_adj_out_lookup(peer, dest, 0)) {
				if (json && !json_adv_to)
					json_adv_to = json_object_new_object();

				route_vty_out_advertised_to(vty, peer, &first,
							    "  Advertised to peers:\n ", NULL,
							    json_adv_to);
			}
		}

		if (json && json_adv_to) {
			if (incremental_print) {
				vty_out(vty, "\"advertisedTo\": ");
				vty_json(vty, json_adv_to);
				vty_out(vty, ",");
			} else
				json_object_object_add(json, "advertisedTo",
						       json_adv_to);
		} else {
			if (!json && first) {
				if (!local_table)
					vty_out(vty,
						"  Not advertised to any peer");
				else
					vty_out(vty,
						"  Local BGP table not advertised");
			}
			vty_out(vty, "\n");
		}
		route_vty_out_not_advertised_to(vty, bgp, best_path,
						"  Not advertised to peers:\n ", json,
						incremental_print);

		if (json) {
			if (incremental_print) {
				vty_out(vty, "\"pathCount\": %d", count);
				vty_out(vty, ",");
			} else
				json_object_int_add(json, "pathCount", count);
		}
	}
}

void route_vty_out_detail(struct vty *vty, struct bgp *bgp, struct bgp_dest *bn,
			  const struct prefix *p, struct bgp_path_info *path, afi_t afi,
			  safi_t safi, enum rpki_states rpki_curr_state, json_object *json_paths,
			  struct attr *pattr, uint16_t show_opts)
{
	const struct own_as_answer own_as = bgp_own_as_kept(path);

	route_vty_out_detail_own_as(vty, bgp, bn, p, path, &own_as, afi, safi, rpki_curr_state,
				    json_paths, pattr, show_opts);
}

/*
 * A route of a neighbor for a show. path borrows its attributes and extra what it
 * points to: nothing of them is released. own_as is the answer that the received
 * path has kept.
 */
struct shown_route {
	struct bgp_path_info path;
	struct bgp_path_info_extra extra;
	struct own_as_answer own_as;
};

/* shown: the paths of bgp_node are those of shown_routes */
static void bgp_show_paths(const struct prefix_rd *pfx_rd, struct bgp_dest *bgp_node, bool shown,
			   struct vty *vty, struct bgp *bgp, afi_t afi, safi_t safi,
			   json_object *json, enum bgp_path_type pathtype, int *display,
			   enum rpki_states rpki_target_state, struct attr *attr,
			   uint16_t show_opts)
{
	struct own_as_answer own_as;
	struct bgp_path_info *pi;
	int header = 1;
	json_object *json_header = NULL;
	json_object *json_paths = NULL;
	json_object *json_flags = NULL;
	bool best_path_selected = false;
	int prefix_path_count = 0, multi_path_count = 0;
	const struct prefix *p = bgp_dest_get_prefix(bgp_node);

	for (pi = bgp_dest_get_bgp_path_info(bgp_node); pi; pi = pi->next) {
		enum rpki_states rpki_curr_state = RPKI_NOT_BEING_USED;

		if (p->family == AF_INET || p->family == AF_INET6)
			rpki_curr_state = path_rpki_state(pi, p);

		if (rpki_target_state != RPKI_NOT_BEING_USED
		    && rpki_curr_state != rpki_target_state)
			continue;

		if (json && !json_paths) {
			/* Instantiate json_paths only if path is valid */
			json_paths = json_object_new_array();
			json_flags = json_object_new_object();
			if (pfx_rd)
				json_header = json_object_new_object();
			else
				json_header = json;
		}

		if (header) {
			route_vty_out_detail_header(vty, bgp, bgp_node,
						    bgp_dest_get_prefix(bgp_node), pfx_rd, afi,
						    safi, json_header, false, false);
			header = 0;
		}
		(*display)++;

		if (bgp_path_is_selected(pi))
			best_path_selected = true;

		if (pathtype == BGP_PATH_SHOW_ALL ||
		    (pathtype == BGP_PATH_SHOW_BESTPATH && bgp_path_is_selected(pi)) ||
		    (pathtype == BGP_PATH_SHOW_MULTIPATH &&
		     (CHECK_FLAG(pi->flags, BGP_PATH_MULTIPATH) || bgp_path_is_selected(pi)))) {
			own_as = shown ? container_of(pi, struct shown_route, path)->own_as
				       : bgp_own_as_kept(pi);
			route_vty_out_detail_own_as(vty, bgp, bgp_node,
						    bgp_dest_get_prefix(bgp_node), pi, &own_as,
						    afi, safi, rpki_curr_state, json_paths, attr,
						    show_opts);
		}

		prefix_path_count++;
		if (CHECK_FLAG(pi->flags, BGP_PATH_MULTIPATH))
			multi_path_count++;
		if (bgp_path_is_selected(pi))
			best_path_selected = true;
	}

	if (json && json_paths) {
		json_object_object_add(json_header, "paths", json_paths);
		json_object_int_add(json_header, "pathCount", prefix_path_count);
		/* add +1 to the multipath count because it does
		 * not include the best path itself
		 */
		json_object_int_add(json_header, "multiPathCount",
				    best_path_selected ? multi_path_count + 1 : 0);

		bgp_fib_flags_info(vty, bgp, bgp_node, json_flags, best_path_selected);
		json_object_object_add(json_header, "flags", json_flags);

		if (pfx_rd)
			json_object_object_addf(
				json, json_header,
				BGP_RD_AS_FORMAT(bgp->asnotation), pfx_rd);
	}
}

static void bgp_show_path_info(const struct prefix_rd *pfx_rd, struct bgp_dest *bgp_node,
			       struct vty *vty, struct bgp *bgp, afi_t afi, safi_t safi,
			       json_object *json, enum bgp_path_type pathtype, int *display,
			       enum rpki_states rpki_target_state, struct attr *attr,
			       uint16_t show_opts)
{
	bgp_show_paths(pfx_rd, bgp_node, false, vty, bgp, afi, safi, json, pathtype, display,
		       rpki_target_state, attr, show_opts);
}

/* Display specified route of BGP table. */
static int bgp_show_route_in_table(struct vty *vty, struct bgp *bgp, struct bgp_table *rib,
				   const char *ip_str, afi_t afi, safi_t safi,
				   enum rpki_states rpki_target_state, struct prefix_rd *prd,
				   int prefix_check, enum bgp_path_type pathtype, bool use_json,
				   uint16_t show_opts)
{
	struct bgp_rd_iter rd_it;
	int ret;
	int display = 0;
	struct prefix match;
	struct bgp_dest *dest;
	struct bgp_dest *rm;
	struct bgp_table *table;
	json_object *json = NULL;
	json_object *json_paths = NULL;

	/* Check IP address argument. */
	ret = str2prefix(ip_str, &match);
	if (!ret) {
		vty_out(vty, "address is malformed\n");
		return CMD_WARNING;
	}

	if (use_json)
		json = json_object_new_object();

	if (safi == SAFI_MPLS_VPN || safi == SAFI_ENCAP) {
		for (table = bgp_rd_first(&rd_it, rib); table; table = bgp_rd_next(&rd_it)) {
			if (prd && memcmp(table->rd.val, prd->val, 8) != 0)
				continue;
			rm = bgp_node_match(table, &match);
			if (rm == NULL)
				continue;

			const struct prefix *rm_p = bgp_dest_get_prefix(rm);
			if (prefix_check
			    && rm_p->prefixlen != match.prefixlen) {
				bgp_dest_unlock_node(rm);
				continue;
			}

			bgp_show_path_info(&table->rd, rm, vty, bgp, afi, safi, json, pathtype,
					   &display, rpki_target_state, NULL, show_opts);

			bgp_dest_unlock_node(rm);
		}
	} else if (safi == SAFI_EVPN) {
		struct bgp_dest *longest_pfx;
		bool is_exact_pfxlen_match = false;

		for (table = bgp_rd_first(&rd_it, rib); table; table = bgp_rd_next(&rd_it)) {
			if (prd && memcmp(table->rd.val, prd->val, 8) != 0)
				continue;
			longest_pfx = NULL;
			is_exact_pfxlen_match = false;
			/*
			 * Search through all the prefixes for a match.  The
			 * pfx's are enumerated in ascending order of pfxlens.
			 * So, the last pfx match is the longest match.  Set
			 * is_exact_pfxlen_match when we get exact pfxlen match
			 */
			for (rm = bgp_table_top(table); rm;
				rm = bgp_route_next(rm)) {
				const struct prefix *rm_p =
					bgp_dest_get_prefix(rm);
				/*
				 * Get prefixlen of the ip-prefix within type5
				 * evpn route
				 */
				if (evpn_type5_prefix_match(rm_p, &match)
				    && rm->info) {
					longest_pfx = rm;
					int type5_pfxlen =
						bgp_evpn_get_type5_prefixlen(
							rm_p);
					if (type5_pfxlen == match.prefixlen) {
						is_exact_pfxlen_match = true;
						rm = bgp_dest_unlock_node(rm);

						assert(rm);
						break;
					}
				}
			}

			if (!longest_pfx)
				continue;

			if (prefix_check && !is_exact_pfxlen_match)
				continue;

			rm = longest_pfx;
			bgp_dest_lock_node(rm);

			bgp_show_path_info(&table->rd, rm, vty, bgp, afi, safi, json, pathtype,
					   &display, rpki_target_state, NULL, show_opts);

			bgp_dest_unlock_node(rm);
		}
	} else if (safi == SAFI_FLOWSPEC) {
		if (use_json)
			json_paths = json_object_new_array();

		display = bgp_flowspec_display_match_per_ip(afi, rib,
					   &match, prefix_check,
					   vty,
					   use_json,
					   json_paths);
		if (use_json) {
			if (display)
				json_object_object_add(json, "paths",
						       json_paths);
			else
				json_object_free(json_paths);
		}
	} else {
		dest = bgp_node_match(rib, &match);
		if (dest != NULL) {
			const struct prefix *dest_p = bgp_dest_get_prefix(dest);
			if (!prefix_check
			    || dest_p->prefixlen == match.prefixlen) {
				bgp_show_path_info(NULL, dest, vty, bgp, afi, safi, json, pathtype,
						   &display, rpki_target_state, NULL, show_opts);
			}

			bgp_dest_unlock_node(dest);
		}
	}

	if (use_json) {
		vty_json(vty, json);
	} else {
		if (!display) {
			vty_out(vty, "%% Network not in table\n");
			return CMD_WARNING;
		}
	}

	return CMD_SUCCESS;
}

/* Display specified route of Main RIB */
static int bgp_show_route(struct vty *vty, struct bgp *bgp, const char *ip_str, afi_t afi,
			  safi_t safi, struct prefix_rd *prd, int prefix_check,
			  enum bgp_path_type pathtype, enum rpki_states rpki_target_state,
			  bool use_json, uint16_t show_opts)
{
	if (!bgp) {
		bgp = bgp_get_default();
		if (!bgp) {
			if (!use_json)
				vty_out(vty, "No BGP process is configured\n");
			else
				vty_out(vty, "{}\n");
			return CMD_WARNING;
		}
	}

	/* labeled-unicast routes live in the unicast table */
	if (safi == SAFI_LABELED_UNICAST)
		safi = SAFI_UNICAST;

	return bgp_show_route_in_table(vty, bgp, bgp->rib[afi][safi], ip_str, afi, safi,
				       rpki_target_state, prd, prefix_check, pathtype, use_json,
				       show_opts);
}

static int bgp_show_lcommunity(struct vty *vty, struct bgp *bgp, int argc,
			       struct cmd_token **argv, bool exact, afi_t afi,
			       safi_t safi, bool uj)
{
	struct lcommunity *lcom;
	struct buffer *b;
	int i;
	char *str;
	int first = 0;
	uint16_t show_flags = 0;
	int ret;

	if (uj)
		SET_FLAG(show_flags, BGP_SHOW_OPT_JSON);

	b = buffer_new(1024);
	for (i = 0; i < argc; i++) {
		if (first)
			buffer_putc(b, ' ');
		else {
			if (strmatch(argv[i]->text, "AA:BB:CC")) {
				first = 1;
				buffer_putstr(b, argv[i]->arg);
			}
		}
	}
	buffer_putc(b, '\0');

	str = buffer_getstr(b);
	buffer_free(b);

	lcom = lcommunity_str2com(str);
	XFREE(MTYPE_TMP, str);
	if (!lcom) {
		vty_out(vty, "%% Large-community malformed\n");
		return CMD_WARNING;
	}

	ret = bgp_show(vty, bgp, afi, safi,
		       (exact ? bgp_show_type_lcommunity_exact : bgp_show_type_lcommunity), lcom,
		       show_flags, RPKI_NOT_BEING_USED, false);

	lcommunity_free(&lcom);
	return ret;
}

static int bgp_show_lcommunity_list(struct vty *vty, struct bgp *bgp,
				    const char *lcom, bool exact, afi_t afi,
				    safi_t safi, bool uj)
{
	struct policy_config *list;
	uint16_t show_flags = 0;

	if (uj)
		SET_FLAG(show_flags, BGP_SHOW_OPT_JSON);


	list = bgp_policy_community_list_find(lcom, true, exact);
	if (list == NULL) {
		vty_out(vty, "%% %s is not a valid large-community-list name\n",
			lcom);
		return CMD_WARNING;
	}

	return bgp_show(vty, bgp, afi, safi,
			(exact ? bgp_show_type_lcommunity_list_exact
			       : bgp_show_type_lcommunity_list),
			list, show_flags, RPKI_NOT_BEING_USED, false);
}

DEFUN (show_ip_bgp_large_community_list,
       show_ip_bgp_large_community_list_cmd,
       "show [ip] bgp [<view|vrf> VIEWVRFNAME] ["BGP_AFI_CMD_STR" ["BGP_SAFI_WITH_LABEL_CMD_STR"]] large-community-list <(1-500)|LCOMMUNITY_LIST_NAME> [exact-match] [json]",
       SHOW_STR
       IP_STR
       BGP_STR
       BGP_INSTANCE_HELP_STR
       BGP_AFI_HELP_STR
       BGP_SAFI_WITH_LABEL_HELP_STR
       "Display routes matching the large-community-list\n"
       "large-community-list number\n"
       "large-community-list name\n"
       "Exact match of the large-communities\n"
       JSON_STR)
{
	afi_t afi = AFI_IP6;
	safi_t safi = SAFI_UNICAST;
	int idx = 0;
	bool match_p = 0;
	struct bgp *bgp = NULL;
	bool uj = use_json(argc, argv);

	if (uj)
		argc--;

	bgp_vty_find_and_parse_afi_safi_bgp(vty, argv, argc, &idx, &afi, &safi,
					    &bgp, uj);
	if (!idx)
		return CMD_WARNING;

	argv_find(argv, argc, "large-community-list", &idx);

	const char *clist_number_or_name = argv[++idx]->arg;

	if (++idx < argc && strmatch(argv[idx]->text, "exact-match"))
		match_p = 1;

	return bgp_show_lcommunity_list(vty, bgp, clist_number_or_name,
					match_p, afi, safi, uj);
}
DEFUN (show_ip_bgp_large_community,
       show_ip_bgp_large_community_cmd,
       "show [ip] bgp [<view|vrf> VIEWVRFNAME] ["BGP_AFI_CMD_STR" ["BGP_SAFI_WITH_LABEL_CMD_STR"]] large-community [<AA:BB:CC> [exact-match]] [json]",
       SHOW_STR
       IP_STR
       BGP_STR
       BGP_INSTANCE_HELP_STR
       BGP_AFI_HELP_STR
       BGP_SAFI_WITH_LABEL_HELP_STR
       "Display routes matching the large-communities\n"
       "List of large-community numbers\n"
       "Exact match of the large-communities\n"
       JSON_STR)
{
	afi_t afi = AFI_IP6;
	safi_t safi = SAFI_UNICAST;
	int idx = 0;
	bool match_p = false;
	struct bgp *bgp = NULL;
	bool uj = use_json(argc, argv);
	uint16_t show_flags = 0;

	if (uj) {
		argc--;
		SET_FLAG(show_flags, BGP_SHOW_OPT_JSON);
	}

	bgp_vty_find_and_parse_afi_safi_bgp(vty, argv, argc, &idx, &afi, &safi,
					    &bgp, uj);
	if (!idx)
		return CMD_WARNING;

	if (argv_find(argv, argc, "AA:BB:CC", &idx)) {
		if (argv_find(argv, argc, "exact-match", &idx)) {
			argc--;
			match_p = true;
		}
		return bgp_show_lcommunity(vty, bgp, argc, argv,
					   match_p, afi, safi, uj);
	} else
		return bgp_show(vty, bgp, afi, safi, bgp_show_type_lcommunity_all, NULL,
				show_flags, RPKI_NOT_BEING_USED, false);
}

static int bgp_table_stats_single(struct vty *vty, struct bgp *bgp, afi_t afi,
				  safi_t safi, struct json_object *json_array);
static int bgp_table_stats(struct vty *vty, struct bgp *bgp, afi_t afi,
			   safi_t safi, struct json_object *json);


DEFUN(show_ip_bgp_statistics_all, show_ip_bgp_statistics_all_cmd,
      "show [ip] bgp [<view|vrf> VIEWVRFNAME] statistics-all [json]",
      SHOW_STR IP_STR BGP_STR BGP_INSTANCE_HELP_STR
      "Display number of prefixes for all afi/safi\n" JSON_STR)
{
	bool uj = use_json(argc, argv);
	struct bgp *bgp = NULL;
	safi_t safi = SAFI_UNICAST;
	afi_t afi = AFI_IP6;
	int idx = 0;
	struct json_object *json_all = NULL;
	struct json_object *json_afi_safi = NULL;

	bgp_vty_find_and_parse_afi_safi_bgp(vty, argv, argc, &idx, &afi, &safi,
					    &bgp, false);
	if (!idx)
		return CMD_WARNING;

	if (uj)
		json_all = json_object_new_object();

	FOREACH_AFI_SAFI (afi, safi) {
		/*
		 * So limit output to those afi/safi pairs that
		 * actually have something interesting in them
		 */
		if (strmatch(get_afi_safi_str(afi, safi, true),
			     "Unknown")) {
			continue;
		}
		if (uj) {
			json_afi_safi = json_object_new_array();
			json_object_object_add(
					       json_all,
					       get_afi_safi_str(afi, safi, true),
					       json_afi_safi);
		} else {
			json_afi_safi = NULL;
		}

		bgp_table_stats(vty, bgp, afi, safi, json_afi_safi);
	}

	if (uj)
		vty_json(vty, json_all);

	return CMD_SUCCESS;
}

/* BGP route print out function without JSON */
DEFUN (show_ip_bgp_l2vpn_evpn_statistics,
       show_ip_bgp_l2vpn_evpn_statistics_cmd,
       "show [ip] bgp [<view|vrf> VIEWVRFNAME] l2vpn evpn statistics [json]",
       SHOW_STR
       IP_STR
       BGP_STR
       BGP_INSTANCE_HELP_STR
       L2VPN_HELP_STR
       EVPN_HELP_STR
       "BGP RIB advertisement statistics\n"
       JSON_STR)
{
	afi_t afi = AFI_IP6;
	safi_t safi = SAFI_UNICAST;
	struct bgp *bgp = NULL;
	int idx = 0, ret;
	bool uj = use_json(argc, argv);
	struct json_object *json_afi_safi = NULL, *json = NULL;

	bgp_vty_find_and_parse_afi_safi_bgp(vty, argv, argc, &idx, &afi, &safi,
					    &bgp, uj);
	if (!idx)
		return CMD_WARNING;

	if (uj)
		json_afi_safi = json_object_new_array();
	else
		json_afi_safi = NULL;

	ret = bgp_table_stats(vty, bgp, afi, safi, json_afi_safi);

	if (uj) {
		json = json_object_new_object();
		json_object_object_add(json, get_afi_safi_str(afi, safi, true),
				       json_afi_safi);
		vty_json(vty, json);
	}
	return ret;
}

/* BGP route print out function without JSON */
DEFUN(show_ip_bgp_afi_safi_statistics, show_ip_bgp_afi_safi_statistics_cmd,
      "show [ip] bgp [<view|vrf> VIEWVRFNAME] [" BGP_AFI_CMD_STR
      " [" BGP_SAFI_WITH_LABEL_CMD_STR
      "]]\
         statistics [json]",
      SHOW_STR IP_STR BGP_STR BGP_INSTANCE_HELP_STR BGP_AFI_HELP_STR
	      BGP_SAFI_WITH_LABEL_HELP_STR
      "BGP RIB advertisement statistics\n" JSON_STR)
{
	afi_t afi = AFI_IP6;
	safi_t safi = SAFI_UNICAST;
	struct bgp *bgp = NULL;
	int idx = 0, ret;
	bool uj = use_json(argc, argv);
	struct json_object *json_afi_safi = NULL, *json = NULL;

	bgp_vty_find_and_parse_afi_safi_bgp(vty, argv, argc, &idx, &afi, &safi,
					    &bgp, uj);
	if (!idx)
		return CMD_WARNING;

	if (uj)
		json_afi_safi = json_object_new_array();
	else
		json_afi_safi = NULL;

	ret = bgp_table_stats(vty, bgp, afi, safi, json_afi_safi);

	if (uj) {
		json = json_object_new_object();
		json_object_object_add(json, get_afi_safi_str(afi, safi, true), json_afi_safi);
		vty_json(vty, json);
	}
	return ret;
}

DEFPY(show_ip_bgp_dampening_params, show_ip_bgp_dampening_params_cmd,
      "show [ip] bgp [<view|vrf> VIEWVRFNAME] [" BGP_AFI_CMD_STR
      " [" BGP_SAFI_WITH_LABEL_CMD_STR
      "]] [all$all] dampening parameters [json]",
      SHOW_STR IP_STR BGP_STR BGP_INSTANCE_HELP_STR BGP_AFI_HELP_STR
	      BGP_SAFI_WITH_LABEL_HELP_STR
      "Display the entries for all address families\n"
      "Display detailed information about dampening\n"
      "Display detail of configured dampening parameters\n"
      JSON_STR)
{
	afi_t afi = AFI_IP6;
	safi_t safi = SAFI_UNICAST;
	struct bgp *bgp = NULL;
	int idx = 0;
	uint16_t show_flags = 0;
	bool uj = use_json(argc, argv);

	if (uj) {
		argc--;
		SET_FLAG(show_flags, BGP_SHOW_OPT_JSON);
	}

	/* [<ipv4|ipv6> [all]] */
	if (all) {
		SET_FLAG(show_flags, BGP_SHOW_OPT_AFI_ALL);
		if (argv_find(argv, argc, "ipv4", &idx))
			SET_FLAG(show_flags, BGP_SHOW_OPT_AFI_IP);

		if (argv_find(argv, argc, "ipv6", &idx))
			SET_FLAG(show_flags, BGP_SHOW_OPT_AFI_IP6);
	}

	bgp_vty_find_and_parse_afi_safi_bgp(vty, argv, argc, &idx, &afi, &safi,
					    &bgp, false);
	if (!idx)
		return CMD_WARNING;

	return bgp_show_dampening_parameters(vty, afi, safi, show_flags);
}

/* BGP route print out function */
DEFPY(show_ip_bgp, show_ip_bgp_cmd,
      "show [ip] bgp [<view|vrf> VIEWVRFNAME] [" BGP_AFI_CMD_STR
      " [" BGP_SAFI_WITH_LABEL_CMD_STR
      "]]\
          [all$all]\
          [cidr-only\
          |dampening <flap-statistics|dampened-paths>\
          |community [AA:NN|local-AS|no-advertise|no-export\
                     |graceful-shutdown|no-peer|blackhole|llgr-stale|no-llgr\
                     |accept-own|accept-own-nexthop|route-filter-v6\
                     |route-filter-v4|route-filter-translated-v6\
                     |route-filter-translated-v4] [exact-match]\
          |community-list <(1-500)|COMMUNITY_LIST_NAME> [exact-match]\
          |filter-list AS_PATH_FILTER_NAME\
          |prefix-list WORD\
          |access-list ACCESSLIST_NAME\
          |route-map RMAP_NAME\
          |rpki <invalid|valid|notfound>\
          |aspa <upstream|downstream> <invalid|valid|unknown>\
          |version (1-9223372036854775807)\
          |alias ALIAS_NAME\
          |A.B.C.D/M longer-prefixes\
          |X:X::X:X/M longer-prefixes\
          |"BGP_SELF_ORIG_CMD_STR"\
          |detail-routes$detail_routes [internal$internal]\
          ] [json$uj [detail$detail_json | brief$brief] | wide$wide]",
      SHOW_STR IP_STR BGP_STR BGP_INSTANCE_HELP_STR BGP_AFI_HELP_STR
	      BGP_SAFI_WITH_LABEL_HELP_STR
      "Display the entries for all address families\n"
      "Display only routes with non-natural netmasks\n"
      "Display detailed information about dampening\n"
      "Display flap statistics of routes\n"
      "Display paths suppressed due to dampening\n"
      "Display routes matching the communities\n" COMMUNITY_AANN_STR
      "Do not send outside local AS (well-known community)\n"
      "Do not advertise to any peer (well-known community)\n"
      "Do not export to next AS (well-known community)\n"
      "Graceful shutdown (well-known community)\n"
      "Do not export to any peer (well-known community)\n"
      "Inform EBGP peers to blackhole traffic to prefix (well-known community)\n"
      "Staled Long-lived Graceful Restart VPN route (well-known community)\n"
      "Removed because Long-lived Graceful Restart was not enabled for VPN route (well-known community)\n"
      "Should accept local VPN route if exported and imported into different VRF (well-known community)\n"
      "Should accept VPN route with local nexthop (well-known community)\n"
      "RT VPNv6 route filtering (well-known community)\n"
      "RT VPNv4 route filtering (well-known community)\n"
      "RT translated VPNv6 route filtering (well-known community)\n"
      "RT translated VPNv4 route filtering (well-known community)\n"
      "Exact match of the communities\n"
      "Community-list number\n"
      "Community-list name\n"
      "Display routes matching the community-list\n"
      "Exact match of the communities\n"
      "Display routes conforming to the filter-list\n"
      "Regular expression access list name\n"
      "Display routes conforming to the prefix-list\n"
      "Prefix-list name\n"
      "Display routes conforming to the access-list\n"
      "Access-list name\n"
      "Display routes matching the route-map\n"
      "A route-map to match on\n"
      "RPKI route types\n"
      "A valid path as determined by rpki\n"
      "A invalid path as determined by rpki\n"
      "A path that has no rpki data\n"
      "Display only paths that match the specified ASPA state\n"
      "Verify the AS_PATH as received from a customer, lateral peer or RS-client\n"
      "Verify the AS_PATH as received from a provider or route server\n"
      "An invalid AS_PATH as determined by ASPA\n"
      "A valid AS_PATH as determined by ASPA\n"
      "An AS_PATH that cannot be fully verified by ASPA\n"
      "Display prefixes with matching version numbers\n"
      "Version number and above\n"
      "Display prefixes with matching BGP community alias\n"
      "BGP community alias\n"
      "IPv4 prefix\n"
      "Display route and more specific routes\n"
      "IPv6 prefix\n"
      "Display route and more specific routes\n"
      BGP_SELF_ORIG_HELP_STR
      "Display detailed version of all routes\n"
      "Display detailed version of all routes including internal data\n"
      JSON_STR
      "Display detailed version of JSON output\n"
      "Brief\n"
      "Increase table width for longer prefixes\n")
{
	afi_t afi = AFI_IP6;
	safi_t safi = SAFI_UNICAST;
	enum bgp_show_type sh_type = bgp_show_type_normal;
	void *output_arg = NULL;
	struct bgp *bgp = NULL;
	int idx = 0;
	int match_p = 0;
	char *community = NULL;
	bool first = true;
	uint16_t show_flags = 0;
	enum rpki_states rpki_target_state = RPKI_NOT_BEING_USED;
	struct bgp_aspa_show_filter aspa_filter = {};
	/* the version filter's threshold: table versions are 64 bit */
	BGP_POLICY_SHOWN shown = NULL;
	uint64_t min_version = 0;
	struct prefix p;

	if (uj) {
		argc--;
		SET_FLAG(show_flags, BGP_SHOW_OPT_JSON);
	}

	if (detail_json)
		SET_FLAG(show_flags, BGP_SHOW_OPT_JSON_DETAIL);

	if (detail_routes)
		SET_FLAG(show_flags, BGP_SHOW_OPT_ROUTES_DETAIL);

	if (internal)
		SET_FLAG(show_flags, BGP_SHOW_OPT_INTERNAL_DATA);

	/* [<ipv4|ipv6> [all]] */
	if (all) {
		SET_FLAG(show_flags, BGP_SHOW_OPT_AFI_ALL);

		if (argv_find(argv, argc, "ipv4", &idx))
			SET_FLAG(show_flags, BGP_SHOW_OPT_AFI_IP);

		if (argv_find(argv, argc, "ipv6", &idx))
			SET_FLAG(show_flags, BGP_SHOW_OPT_AFI_IP6);
	}

	if (wide)
		SET_FLAG(show_flags, BGP_SHOW_OPT_WIDE);

	bgp_vty_find_and_parse_afi_safi_bgp(vty, argv, argc, &idx, &afi, &safi,
					    &bgp, uj);
	if (!idx)
		return CMD_WARNING;

	if (argv_find(argv, argc, "cidr-only", &idx))
		sh_type = bgp_show_type_cidr_only;

	if (argv_find(argv, argc, "dampening", &idx)) {
		if (argv_find(argv, argc, "dampened-paths", &idx))
			sh_type = bgp_show_type_dampend_paths;
		else if (argv_find(argv, argc, "flap-statistics", &idx))
			sh_type = bgp_show_type_flap_statistics;
	}

	if (argv_find(argv, argc, "community", &idx)) {
		char *maybecomm = NULL;

		if (idx + 1 < argc) {
			if (argv[idx + 1]->type == VARIABLE_TKN)
				maybecomm = argv[idx + 1]->arg;
			else
				maybecomm = argv[idx + 1]->text;
		}

		if (maybecomm && !strmatch(maybecomm, "json")
		    && !strmatch(maybecomm, "exact-match"))
			community = maybecomm;

		if (argv_find(argv, argc, "exact-match", &idx))
			match_p = 1;

		if (!community)
			sh_type = bgp_show_type_community_all;
	}

	if (argv_find(argv, argc, "community-list", &idx)) {
		const char *clist_number_or_name = argv[++idx]->arg;
		struct policy_config *list;

		if (argv_find(argv, argc, "exact-match", &idx))
			match_p = 1;

		list = bgp_policy_community_list_find(clist_number_or_name, false, match_p);
		if (list == NULL) {
			vty_out(vty, "%% %s community-list not found\n",
				clist_number_or_name);
			return CMD_WARNING;
		}

		if (match_p)
			sh_type = bgp_show_type_community_list_exact;
		else
			sh_type = bgp_show_type_community_list;
		output_arg = list;
	}

	if (argv_find(argv, argc, "filter-list", &idx)) {
		const char *filter = argv[++idx]->arg;
		struct policy_object *as_list;

		/* a struct as_list, whose first member it is */
		as_list = policy_object_find(POLICY_AS_PATH_LIST, 0, POLICY_SPACE_POLICY, filter);
		if (!as_list || !as_list->present) {
			vty_out(vty, "%% %s AS-path access-list not found\n",
				filter);
			return CMD_WARNING;
		}

		sh_type = bgp_show_type_filter_list;
		output_arg = as_list;
	}

	if (argv_find(argv, argc, "prefix-list", &idx)) {
		const char *prefix_list_str = argv[++idx]->arg;
		struct policy_config *plist;

		plist = policy_config_find(POLICY_PREFIXES, prefix_list_str);
		if (plist == NULL) {
			vty_out(vty, "%% %s prefix-list not found\n",
				prefix_list_str);
			return CMD_WARNING;
		}

		sh_type = bgp_show_type_prefix_list;
		output_arg = plist;
	}

	if (argv_find(argv, argc, "access-list", &idx)) {
		const char *access_list_str = argv[++idx]->arg;
		struct access_list *alist;

		alist = access_list_lookup(afi, access_list_str);
		if (!alist) {
			vty_out(vty, "%% %s access-list not found\n",
				access_list_str);
			return CMD_WARNING;
		}

		sh_type = bgp_show_type_access_list;
		output_arg = alist;
	}

	if (argv_find(argv, argc, "route-map", &idx)) {
		const char *policy = argv[++idx]->arg;

		if (!policy_config_find(POLICY_STATEMENT, policy)) {
			vty_out(vty, "%% %s policy not found\n", policy);
			return CMD_WARNING;
		}

		sh_type = bgp_show_type_route_map;
		shown = bgp_policy_shown(policy);
		output_arg = shown;
	}

	if (argv_find(argv, argc, "rpki", &idx)) {
		sh_type = bgp_show_type_rpki;
		if (argv_find(argv, argc, "valid", &idx))
			rpki_target_state = RPKI_VALID;
		else if (argv_find(argv, argc, "invalid", &idx))
			rpki_target_state = RPKI_INVALID;
		else if (argv_find(argv, argc, "notfound", &idx))
			rpki_target_state = RPKI_NOTFOUND;
	}

	if (argv_find(argv, argc, "aspa", &idx)) {
		sh_type = bgp_show_type_aspa;

		aspa_filter.direction = argv_find(argv, argc, "downstream", &idx)
						? BGP_ASPA_DOWNSTREAM
						: BGP_ASPA_UPSTREAM;

		if (argv_find(argv, argc, "valid", &idx))
			aspa_filter.state = ASPA_VALID;
		else if (argv_find(argv, argc, "invalid", &idx))
			aspa_filter.state = ASPA_INVALID;
		else
			aspa_filter.state = ASPA_UNKNOWN;

		output_arg = &aspa_filter;
	}

	/* Display prefixes with matching version numbers */
	if (argv_find(argv, argc, "version", &idx)) {
		sh_type = bgp_show_type_prefix_version;
		min_version = strtoull(argv[idx + 1]->arg, NULL, 10);
		output_arg = &min_version;
	}

	/* Display prefixes with matching BGP community alias */
	if (argv_find(argv, argc, "alias", &idx)) {
		sh_type = bgp_show_type_community_alias;
		output_arg = argv[idx + 1]->arg;
	}

	/* prefix-longer */
	if (argv_find(argv, argc, "A.B.C.D/M", &idx)
	    || argv_find(argv, argc, "X:X::X:X/M", &idx)) {
		const char *prefix_str = argv[idx]->arg;

		if (!str2prefix(prefix_str, &p)) {
			vty_out(vty, "%% Malformed Prefix\n");
			return CMD_WARNING;
		}

		sh_type = bgp_show_type_prefix_longer;
		output_arg = &p;
	}

	/* self originated only */
	if (argv_find(argv, argc, BGP_SELF_ORIG_CMD_STR, &idx))
		sh_type = bgp_show_type_self_originated;

	if (!all) {
		/* show bgp: AFI_IP6, show ip bgp: AFI_IP */
		if (community)
			return bgp_show_community(vty, bgp, community,
						  match_p, afi, safi,
						  show_flags);
		else
			return bgp_show(vty, bgp, afi, safi, sh_type, output_arg, show_flags,
					rpki_target_state, brief);
	} else {
		struct listnode *node;
		struct bgp *abgp;
		/* show <ip> bgp ipv4 all: AFI_IP, show <ip> bgp ipv6 all:
		 * AFI_IP6 */

		if (uj)
			vty_out(vty, "{\n");

		if (CHECK_FLAG(show_flags, BGP_SHOW_OPT_AFI_IP)
		    || CHECK_FLAG(show_flags, BGP_SHOW_OPT_AFI_IP6)) {
			afi = CHECK_FLAG(show_flags, BGP_SHOW_OPT_AFI_IP)
				      ? AFI_IP
				      : AFI_IP6;
			for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, abgp)) {
				FOREACH_SAFI (safi) {
					if (!bgp_afi_safi_peer_exists(abgp, afi,
								      safi))
						continue;

					if (uj) {
						if (first)
							first = false;
						else
							vty_out(vty, ",\n");
						vty_out(vty, "\"%s\":{\n",
							get_afi_safi_str(afi,
									 safi,
									 true));
					} else
						vty_out(vty,
							"\nFor address family: %s\n",
							get_afi_safi_str(
								afi, safi,
								false));

					if (community)
						bgp_show_community(
							vty, abgp, community,
							match_p, afi, safi,
							show_flags);
					else
						bgp_show(vty, abgp, afi, safi, sh_type, output_arg,
							 show_flags, rpki_target_state, brief);
					if (uj)
						vty_out(vty, "}\n");
				}
			}
		} else {
			/* show <ip> bgp all: for each AFI and SAFI*/
			for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, abgp)) {
				FOREACH_AFI_SAFI (afi, safi) {
					if (!bgp_afi_safi_peer_exists(abgp, afi,
								      safi))
						continue;

					if (uj) {
						if (first)
							first = false;
						else
							vty_out(vty, ",\n");

						vty_out(vty, "\"%s\":{\n",
							get_afi_safi_str(afi,
									 safi,
									 true));

						/* Adding 'routes' key to make
						 * the json output format valid
						 * for evpn
						 */
						if (safi == SAFI_EVPN)
							vty_out(vty,
								"\"routes\":");

					} else
						vty_out(vty,
							"\nFor address family: %s\n",
							get_afi_safi_str(
								afi, safi,
								false));

					if (community)
						bgp_show_community(
							vty, abgp, community,
							match_p, afi, safi,
							show_flags);
					else
						bgp_show(vty, abgp, afi, safi, sh_type, output_arg,
							 show_flags, rpki_target_state, brief);
					if (uj)
						vty_out(vty, "}\n");
				}
			}
		}
		if (uj)
			vty_out(vty, "}\n");
	}
	return CMD_SUCCESS;
}

DEFUN (show_bgp_link_state_route,
       show_bgp_link_state_route_cmd,
       "show bgp link-state link-state WORD [json]",
       SHOW_STR
       BGP_STR
       "Link-State information\n"
       "BGP-LS routes\n"
       "NLRI string\n"
       JSON_STR)
{
	struct bgp *bgp = NULL;
	struct bgp_dest *dest;
	int display = 0;
	const char *nlri_str;
	bool uj = false;
	json_object *json = NULL;
	uint16_t show_opts = 0;

	bgp = bgp_get_default();
	if (!bgp) {
		vty_out(vty, "%% No BGP instance found\n");
		return CMD_WARNING;
	}

	if (!bgp->ls_info) {
		vty_out(vty, "%% BGP-LS not available\n");
		return CMD_WARNING;
	}

	nlri_str = argv[4]->arg;
	uj = use_json(argc, argv);

	if (uj) {
		json = json_object_new_object();
		SET_FLAG(show_opts, BGP_SHOW_OPT_JSON);
	}

	/* Lookup the NLRI */
	dest = bgp_ls_lookup_nlri_by_str(bgp, nlri_str);
	if (!dest) {
		if (uj) {
			json_object_string_add(json, "error", "NLRI not found");
			vty_json(vty, json);
		} else {
			vty_out(vty, "%% BGP-LS NLRI not found\n");
		}
		return CMD_WARNING;
	}

	/* Display the path info */
	bgp_show_path_info(NULL, dest, vty, bgp, AFI_BGP_LS, SAFI_BGP_LS, json, BGP_PATH_SHOW_ALL,
			   &display, RPKI_NOT_BEING_USED, NULL, show_opts);
	/* the lookup's lock, which held dest while it was shown */
	bgp_dest_unlock_node(dest);

	if (uj)
		vty_json(vty, json);

	return CMD_SUCCESS;
}

DEFUN (show_ip_bgp_route,
       show_ip_bgp_route_cmd,
       "show [ip] bgp [<view|vrf> VIEWVRFNAME] ["BGP_AFI_CMD_STR" ["BGP_SAFI_WITH_LABEL_CMD_STR"]]<A.B.C.D|A.B.C.D/M|X:X::X:X|X:X::X:X/M> [internal] [<bestpath|multipath>] [rpki <valid|invalid|notfound>] [json]",
       SHOW_STR
       IP_STR
       BGP_STR
       BGP_INSTANCE_HELP_STR
       BGP_AFI_HELP_STR
       BGP_SAFI_WITH_LABEL_HELP_STR
       "Network in the BGP routing table to display\n"
       "IPv4 prefix\n"
       "Network in the BGP routing table to display\n"
       "IPv6 prefix\n"
       "Display internal data additionally\n"
       "Display only the bestpath\n"
       "Display only multipaths\n"
       "Display only paths that match the specified rpki state\n"
       "A valid path as determined by rpki\n"
       "A invalid path as determined by rpki\n"
       "A path that has no rpki data\n"
       JSON_STR)
{
	int prefix_check = 0;

	afi_t afi = AFI_IP6;
	safi_t safi = SAFI_UNICAST;
	char *prefix = NULL;
	struct bgp *bgp = NULL;
	enum bgp_path_type path_type;
	bool uj = use_json(argc, argv);
	uint16_t show_opts = 0;

	int idx = 0;

	bgp_vty_find_and_parse_afi_safi_bgp(vty, argv, argc, &idx, &afi, &safi,
					    &bgp, uj);
	if (!idx)
		return CMD_WARNING;

	if (!bgp) {
		vty_out(vty,
			"Specified 'all' vrf's but this command currently only works per view/vrf\n");
		return CMD_WARNING;
	}

	/* <A.B.C.D|A.B.C.D/M|X:X::X:X|X:X::X:X/M> */
	if (argv_find(argv, argc, "A.B.C.D", &idx)
	    || argv_find(argv, argc, "X:X::X:X", &idx))
		prefix_check = 0;
	else if (argv_find(argv, argc, "A.B.C.D/M", &idx)
		 || argv_find(argv, argc, "X:X::X:X/M", &idx))
		prefix_check = 1;

	if ((argv[idx]->type == IPV6_TKN || argv[idx]->type == IPV6_PREFIX_TKN)
	    && afi != AFI_IP6) {
		vty_out(vty,
			"%% Cannot specify IPv6 address or prefix with IPv4 AFI\n");
		return CMD_WARNING;
	}
	if ((argv[idx]->type == IPV4_TKN || argv[idx]->type == IPV4_PREFIX_TKN)
	    && afi != AFI_IP) {
		vty_out(vty,
			"%% Cannot specify IPv4 address or prefix with IPv6 AFI\n");
		return CMD_WARNING;
	}

	prefix = argv[idx]->arg;

	/* Display internal data also */
	if (argv_find(argv, argc, "internal", &idx))
		SET_FLAG(show_opts, BGP_SHOW_OPT_INTERNAL_DATA);

	/* [<bestpath|multipath>] */
	if (argv_find(argv, argc, "bestpath", &idx))
		path_type = BGP_PATH_SHOW_BESTPATH;
	else if (argv_find(argv, argc, "multipath", &idx))
		path_type = BGP_PATH_SHOW_MULTIPATH;
	else
		path_type = BGP_PATH_SHOW_ALL;

	return bgp_show_route(vty, bgp, prefix, afi, safi, NULL, prefix_check, path_type,
			      RPKI_NOT_BEING_USED, uj, show_opts);
}

DEFUN (show_ip_bgp_regexp,
       show_ip_bgp_regexp_cmd,
       "show [ip] bgp [<view|vrf> VIEWVRFNAME] ["BGP_AFI_CMD_STR" ["BGP_SAFI_WITH_LABEL_CMD_STR"]] regexp REGEX [json]",
       SHOW_STR
       IP_STR
       BGP_STR
       BGP_INSTANCE_HELP_STR
       BGP_AFI_HELP_STR
       BGP_SAFI_WITH_LABEL_HELP_STR
       "Display routes matching the AS path regular expression\n"
       "A regular-expression (1234567890_^|[,{}() ]$*+.?-\\) to match the BGP AS paths\n"
       JSON_STR)
{
	afi_t afi = AFI_IP6;
	safi_t safi = SAFI_UNICAST;
	struct bgp *bgp = NULL;
	bool uj = use_json(argc, argv);
	char *regstr = NULL;

	int idx = 0;
	bgp_vty_find_and_parse_afi_safi_bgp(vty, argv, argc, &idx, &afi, &safi,
					    &bgp, false);
	if (!idx)
		return CMD_WARNING;

	// get index of regex
	if (argv_find(argv, argc, "REGEX", &idx))
		regstr = argv[idx]->arg;

	assert(regstr);
	return bgp_show_regexp(vty, bgp, (const char *)regstr, afi, safi,
				 bgp_show_type_regexp, uj);
}

DEFPY (show_ip_bgp_instance_all,
       show_ip_bgp_instance_all_cmd,
       "show [ip] bgp <view|vrf> all ["BGP_AFI_CMD_STR" ["BGP_SAFI_WITH_LABEL_CMD_STR"]] [json$uj | wide$wide]",
       SHOW_STR
       IP_STR
       BGP_STR
       BGP_INSTANCE_ALL_HELP_STR
       BGP_AFI_HELP_STR
       BGP_SAFI_WITH_LABEL_HELP_STR
       JSON_STR
      "Increase table width for longer prefixes\n")
{
	afi_t afi = AFI_IP6;
	safi_t safi = SAFI_UNICAST;
	struct bgp *bgp = NULL;
	int idx = 0;
	uint16_t show_flags = 0;

	if (uj) {
		argc--;
		SET_FLAG(show_flags, BGP_SHOW_OPT_JSON);
	}

	if (wide)
		SET_FLAG(show_flags, BGP_SHOW_OPT_WIDE);

	bgp_vty_find_and_parse_afi_safi_bgp(vty, argv, argc, &idx, &afi, &safi,
					    &bgp, uj);
	if (!idx)
		return CMD_WARNING;

	bgp_show_all_instances_routes_vty(vty, afi, safi, show_flags);
	return CMD_SUCCESS;
}

static int bgp_show_regexp(struct vty *vty, struct bgp *bgp, const char *regstr,
			   afi_t afi, safi_t safi, enum bgp_show_type type,
			   bool use_json)
{
	struct frregex *regex;
	int rc;
	uint16_t show_flags = 0;

	if (use_json)
		SET_FLAG(show_flags, BGP_SHOW_OPT_JSON);

	if (!config_bgp_aspath_validate(regstr)) {
		vty_out(vty, "Invalid character in REGEX %s\n",
			regstr);
		return CMD_WARNING_CONFIG_FAILED;
	}

	regex = bgp_regcomp(regstr);
	if (!regex) {
		vty_out(vty, "Can't compile regexp %s\n", regstr);
		return CMD_WARNING;
	}

	rc = bgp_show(vty, bgp, afi, safi, type, regex, show_flags, RPKI_NOT_BEING_USED, false);
	bgp_regex_free(regex);
	return rc;
}

static int bgp_show_community(struct vty *vty, struct bgp *bgp,
			      const char *comstr, int exact, afi_t afi,
			      safi_t safi, uint16_t show_flags)
{
	struct community *com;
	int ret = 0;

	com = community_str2com(comstr);
	if (!com) {
		vty_out(vty, "%% Community malformed: %s\n", comstr);
		return CMD_WARNING;
	}

	ret = bgp_show(vty, bgp, afi, safi,
		       (exact ? bgp_show_type_community_exact : bgp_show_type_community), com,
		       show_flags, RPKI_NOT_BEING_USED, false);
	community_free(&com);

	return ret;
}

enum bgp_stats {
	BGP_STATS_MAXBITLEN = 0,
	BGP_STATS_RIB,
	BGP_STATS_PREFIXES,
	BGP_STATS_TOTPLEN,
	BGP_STATS_UNAGGREGATEABLE,
	BGP_STATS_MAX_AGGREGATEABLE,
	BGP_STATS_AGGREGATES,
	BGP_STATS_SPACE,
	BGP_STATS_ASPATH_COUNT,
	BGP_STATS_ASPATH_MAXHOPS,
	BGP_STATS_ASPATH_TOTHOPS,
	BGP_STATS_ASPATH_MAXSIZE,
	BGP_STATS_ASPATH_TOTSIZE,
	BGP_STATS_ASN_HIGHEST,
	BGP_STATS_REDISTRIBUTED,
	BGP_STATS_LOCAL_AGGREGATES,
	BGP_STATS_MAX,
};

#define TABLE_STATS_IDX_VTY 0
#define TABLE_STATS_IDX_JSON 1

static const char *table_stats_strs[][2] = {
	[BGP_STATS_PREFIXES] = {"Total Prefixes", "totalPrefixes"},
	[BGP_STATS_TOTPLEN] = {"Average prefix length", "averagePrefixLength"},
	[BGP_STATS_RIB] = {"Total Advertisements", "totalAdvertisements"},
	[BGP_STATS_UNAGGREGATEABLE] = {"Unaggregateable prefixes",
				       "unaggregateablePrefixes"},
	[BGP_STATS_MAX_AGGREGATEABLE] = {"Maximum aggregateable prefixes",
					 "maximumAggregateablePrefixes"},
	[BGP_STATS_AGGREGATES] = {"BGP Aggregate advertisements",
				  "bgpAggregateAdvertisements"},
	[BGP_STATS_SPACE] = {"Address space advertised",
			     "addressSpaceAdvertised"},
	[BGP_STATS_ASPATH_COUNT] = {"Advertisements with paths",
				    "advertisementsWithPaths"},
	[BGP_STATS_ASPATH_MAXHOPS] = {"Longest AS-Path (hops)",
				      "longestAsPath"},
	[BGP_STATS_ASPATH_MAXSIZE] = {"Largest AS-Path (bytes)",
				      "largestAsPath"},
	[BGP_STATS_ASPATH_TOTHOPS] = {"Average AS-Path length (hops)",
				      "averageAsPathLengthHops"},
	[BGP_STATS_ASPATH_TOTSIZE] = {"Average AS-Path size (bytes)",
				      "averageAsPathSizeBytes"},
	[BGP_STATS_ASN_HIGHEST] = {"Highest public ASN", "highestPublicAsn"},
	[BGP_STATS_REDISTRIBUTED] = {"Redistributed routes", "totalRedistributed"},
	[BGP_STATS_LOCAL_AGGREGATES] = {"Local aggregates", "totalLocalAggregates"},
	[BGP_STATS_MAX] = {NULL, NULL}
};

struct bgp_table_stats {
	struct bgp_table *table;
	unsigned long long counts[BGP_STATS_MAX];

	unsigned long long
		prefix_len_count[MAX(EVPN_ROUTE_PREFIXLEN, IPV6_MAX_BITLEN) +
				 1];

	double total_space;

	/* the destinations of the RIB, with or without paths */
	unsigned long destinations;
	/* of a two-level RIB: the tables of its RDs */
	unsigned long rd_tables;
};

static void bgp_table_stats_rn(struct bgp_dest *dest, struct bgp_dest *top,
			       struct bgp_table_stats *ts, unsigned int space)
{
	struct bgp_dest *pdest = bgp_dest_parent_nolock(dest);
	struct bgp_path_info *pi;
	const struct prefix *rn_p;

	if (!bgp_dest_has_bgp_path_info_data(dest))
		return;

	rn_p = bgp_dest_get_prefix(dest);
	ts->counts[BGP_STATS_PREFIXES]++;
	ts->counts[BGP_STATS_TOTPLEN] += rn_p->prefixlen;

	ts->prefix_len_count[rn_p->prefixlen]++;
	/* check if the prefix is included by any other announcements */
	while (pdest && !bgp_dest_has_bgp_path_info_data(pdest))
		pdest = bgp_dest_parent_nolock(pdest);

	if (pdest == NULL || pdest == top) {
		ts->counts[BGP_STATS_UNAGGREGATEABLE]++;
		/* announced address space */
		if (space)
			ts->total_space += pow(2.0, space - rn_p->prefixlen);
	} else if (bgp_dest_has_bgp_path_info_data(pdest))
		ts->counts[BGP_STATS_MAX_AGGREGATEABLE]++;


	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
		ts->counts[BGP_STATS_RIB]++;

		if (bgp_attr_exists(pi->attr, BGP_ATTR_ATOMIC_AGGREGATE))
			ts->counts[BGP_STATS_AGGREGATES]++;

		if (pi->peer == ts->table->bgp->peer_self) {
			if (pi->sub_type == BGP_ROUTE_REDISTRIBUTE)
				ts->counts[BGP_STATS_REDISTRIBUTED]++;

			if ((pi->type == ZEBRA_ROUTE_BGP) &&
			    (pi->sub_type == BGP_ROUTE_AGGREGATE))
				ts->counts[BGP_STATS_LOCAL_AGGREGATES]++;
		}

		/* as-path stats */
		if (pi->attr->aspath) {
			unsigned int hops = aspath_count_hops(pi->attr->aspath);
			unsigned int size = aspath_size(pi->attr->aspath);
			as_t highest = aspath_highest(pi->attr->aspath);

			ts->counts[BGP_STATS_ASPATH_COUNT]++;

			if (hops > ts->counts[BGP_STATS_ASPATH_MAXHOPS])
				ts->counts[BGP_STATS_ASPATH_MAXHOPS] = hops;

			if (size > ts->counts[BGP_STATS_ASPATH_MAXSIZE])
				ts->counts[BGP_STATS_ASPATH_MAXSIZE] = size;

			ts->counts[BGP_STATS_ASPATH_TOTHOPS] += hops;
			ts->counts[BGP_STATS_ASPATH_TOTSIZE] += size;
			if (highest > ts->counts[BGP_STATS_ASN_HIGHEST])
				ts->counts[BGP_STATS_ASN_HIGHEST] = highest;
		}
	}
}

static void bgp_table_stats_walker(struct event *t)
{
	struct bgp_table_stats *ts = EVENT_ARG(t);
	struct bgp_rib_iter it;
	struct bgp_dest *dest;
	unsigned int space = 0;

	switch (ts->table->afi) {
	case AFI_IP:
		space = IPV4_MAX_BITLEN;
		break;
	case AFI_IP6:
		space = IPV6_MAX_BITLEN;
		break;
	case AFI_L2VPN:
		space = EVPN_ROUTE_PREFIXLEN;
		break;
	case AFI_BGP_LS:
		/* TODO */
	case AFI_UNSPEC:
	case AFI_MAX:
		return;
	}

	/* an empty RIB has no statistics */
	dest = bgp_rib_first(&it, ts->table);
	if (dest)
		ts->counts[BGP_STATS_MAXBITLEN] = space;

	/*
	 * An announcement aggregates within its own table only: under an RD
	 * root, the table of its RD.
	 */
	for (; dest; dest = bgp_rib_next(&it)) {
		ts->destinations++;
		bgp_table_stats_rn(dest, bgp_table_top_nolock(bgp_dest_table(dest)), ts, space);
	}
}

static void bgp_table_stats_all(struct vty *vty, afi_t afi, safi_t safi,
				struct json_object *json_array)
{
	struct listnode *node, *nnode;
	struct bgp *bgp;

	for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, bgp))
		bgp_table_stats_single(vty, bgp, afi, safi, json_array);
}

static int bgp_table_stats_single(struct vty *vty, struct bgp *bgp, afi_t afi,
				  safi_t safi, struct json_object *json_array)
{
	struct bgp_table_stats ts;
	unsigned int i;
	int ret = CMD_SUCCESS;
	char temp_buf[20];
	struct json_object *json = NULL;
	uint32_t bitlen = 0;
	struct json_object *json_bitlen;

	if (json_array)
		json = json_object_new_object();

	if (!bgp->rib[afi][safi]) {
		char warning_msg[50];

		snprintf(warning_msg, sizeof(warning_msg),
			 "%% No RIB exist's for the AFI(%d)/SAFI(%d)", afi,
			 safi);

		if (!json)
			vty_out(vty, "%s\n", warning_msg);
		else
			json_object_string_add(json, "warning", warning_msg);

		ret = CMD_WARNING;
		goto end_table_stats;
	}

	if (!json)
		vty_out(vty, "BGP %s RIB statistics (%s)\n",
			get_afi_safi_str(afi, safi, false), bgp->name_pretty);
	else
		json_object_string_add(json, "instance", bgp->name_pretty);

	if (json) {
		json_object_int_add(json, "bgpBestPathCalls", bgp->bestpath_runs);
		json_object_int_add(json, "bgpNodeOnQueue", bgp->node_already_on_queue);
		json_object_int_add(json, "bgpNodeDeferredOnQueue", bgp->node_deferred_on_queue);
	}

	/* labeled-unicast routes live in the unicast table */
	if (safi == SAFI_LABELED_UNICAST)
		safi = SAFI_UNICAST;

	memset(&ts, 0, sizeof(ts));
	ts.table = bgp->rib[afi][safi];
	event_execute(bm->master, bgp_table_stats_walker, &ts, 0, NULL);

	for (i = 0; i < BGP_STATS_MAX; i++) {
		if ((!json && !table_stats_strs[i][TABLE_STATS_IDX_VTY])
		    || (json && !table_stats_strs[i][TABLE_STATS_IDX_JSON]))
			continue;

		switch (i) {
		case BGP_STATS_ASPATH_TOTHOPS:
		case BGP_STATS_ASPATH_TOTSIZE:
			if (!json) {
				snprintf(
					temp_buf, sizeof(temp_buf), "%12.2f",
					ts.counts[i]
						? (float)ts.counts[i]
							  / (float)ts.counts
								    [BGP_STATS_ASPATH_COUNT]
						: 0);
				vty_out(vty, "%-30s: %s",
					table_stats_strs[i]
							[TABLE_STATS_IDX_VTY],
					temp_buf);
			} else {
				json_object_double_add(
					json,
					table_stats_strs[i]
							[TABLE_STATS_IDX_JSON],
					ts.counts[i]
						? (double)ts.counts[i]
							  / (double)ts.counts
							    [BGP_STATS_ASPATH_COUNT]
						: 0);
			}
			break;
		case BGP_STATS_TOTPLEN:
			if (!json) {
				snprintf(
					temp_buf, sizeof(temp_buf), "%12.2f",
					ts.counts[i]
						? (float)ts.counts[i]
							  / (float)ts.counts
							    [BGP_STATS_PREFIXES]
						: 0);
				vty_out(vty, "%-30s: %s",
					table_stats_strs[i]
							[TABLE_STATS_IDX_VTY],
					temp_buf);
			} else {
				json_object_double_add(
					json,
					table_stats_strs[i]
							[TABLE_STATS_IDX_JSON],
					ts.counts[i]
						? (double)ts.counts[i]
							  / (double)ts.counts
							    [BGP_STATS_PREFIXES]
						: 0);
			}
			break;
		case BGP_STATS_SPACE:
			if (!json) {
				snprintf(temp_buf, sizeof(temp_buf), "%12g",
					 ts.total_space);
				vty_out(vty, "%-30s: %s\n",
					table_stats_strs[i]
							[TABLE_STATS_IDX_VTY],
					temp_buf);
			} else {
				json_object_double_add(
					json,
					table_stats_strs[i]
							[TABLE_STATS_IDX_JSON],
					(double)ts.total_space);
			}
			if (afi == AFI_IP6) {
				if (!json) {
					snprintf(temp_buf, sizeof(temp_buf),
						 "%12g",
						 ts.total_space
							 * pow(2.0, -128 + 32));
					vty_out(vty, "%30s: %s\n",
						"/32 equivalent %s\n",
						temp_buf);
				} else {
					json_object_double_add(
						json, "/32equivalent",
						(double)(ts.total_space
							 * pow(2.0,
							       -128 + 32)));
				}
				if (!json) {
					snprintf(temp_buf, sizeof(temp_buf),
						 "%12g",
						 ts.total_space
							 * pow(2.0, -128 + 48));
					vty_out(vty, "%30s: %s\n",
						"/48 equivalent %s\n",
						temp_buf);
				} else {
					json_object_double_add(
						json, "/48equivalent",
						(double)(ts.total_space
							 * pow(2.0,
							       -128 + 48)));
				}
			} else {
				if (!json) {
					snprintf(temp_buf, sizeof(temp_buf),
						 "%12.2f",
						 ts.total_space * 100.
							 * pow(2.0, -32));
					vty_out(vty, "%30s: %s\n",
						"% announced ", temp_buf);
				} else {
					json_object_double_add(
						json, "%announced",
						(double)(ts.total_space * 100.
							 * pow(2.0, -32)));
				}
				if (!json) {
					snprintf(temp_buf, sizeof(temp_buf),
						 "%12.2f",
						 ts.total_space
							 * pow(2.0, -32 + 8));
					vty_out(vty, "%30s: %s\n",
						"/8 equivalent ", temp_buf);
				} else {
					json_object_double_add(
						json, "/8equivalent",
						(double)(ts.total_space
							 * pow(2.0, -32 + 8)));
				}
				if (!json) {
					snprintf(temp_buf, sizeof(temp_buf),
						 "%12.2f",
						 ts.total_space
							 * pow(2.0, -32 + 24));
					vty_out(vty, "%30s: %s\n",
						"/24 equivalent ", temp_buf);
				} else {
					json_object_double_add(
						json, "/24equivalent",
						(double)(ts.total_space
							 * pow(2.0, -32 + 24)));
				}
			}
			break;
		default:
			if (!json) {
				snprintf(temp_buf, sizeof(temp_buf), "%12llu",
					 ts.counts[i]);
				vty_out(vty, "%-30s: %s",
					table_stats_strs[i]
							[TABLE_STATS_IDX_VTY],
					temp_buf);
			} else {
				json_object_int_add(
					json,
					table_stats_strs[i]
							[TABLE_STATS_IDX_JSON],
					ts.counts[i]);
			}
		}
		if (!json)
			vty_out(vty, "\n");
	}

	if (!json)
		vty_out(vty, "%-30s: %12u\n", "Zebra announce queue",
			bgp->zebra_announce_queue_cnt);
	else
		json_object_int_add(json, "zebraAnnounceQueue", bgp->zebra_announce_queue_cnt);

	if (json) {
		json_object_int_add(json, "destinationCount", ts.destinations);
		if (bgp_table_rd_root(ts.table))
			json_object_int_add(json, "rdTableCount", bgp_rd_tables_count(ts.table));
	}

	switch (afi) {
	case AFI_IP:
		bitlen = IPV4_MAX_BITLEN;
		break;
	case AFI_IP6:
		bitlen = IPV6_MAX_BITLEN;
		break;
	case AFI_L2VPN:
		bitlen = EVPN_ROUTE_PREFIXLEN;
		break;
	case AFI_BGP_LS:
		/* TODO */
	case AFI_UNSPEC:
	case AFI_MAX:
		break;
	}

	if (json) {
		json_bitlen = json_object_new_array();

		for (i = 0; i <= bitlen; i++) {
			if (!ts.prefix_len_count[i])
				continue;

			struct json_object *ind_bit = json_object_new_object();

			snprintf(temp_buf, sizeof(temp_buf), "%u", i);
			json_object_int_add(ind_bit, temp_buf,
					    ts.prefix_len_count[i]);
			json_object_array_add(json_bitlen, ind_bit);
		}
		json_object_object_add(json, "prefixLength", json_bitlen);
	}

end_table_stats:
	if (json)
		json_object_array_add(json_array, json);
	return ret;
}

static int bgp_table_stats(struct vty *vty, struct bgp *bgp, afi_t afi,
			   safi_t safi, struct json_object *json_array)
{
	if (!bgp) {
		bgp_table_stats_all(vty, afi, safi, json_array);
		return CMD_SUCCESS;
	}

	return bgp_table_stats_single(vty, bgp, afi, safi, json_array);
}

enum bgp_pcounts {
	PCOUNT_ADJ_IN = 0,
	PCOUNT_DAMPED,
	PCOUNT_REMOVED,
	PCOUNT_HISTORY,
	PCOUNT_STALE,
	PCOUNT_VALID,
	PCOUNT_ALL,
	PCOUNT_COUNTED,
	PCOUNT_BPATH_SELECTED,
	PCOUNT_PFCNT, /* the figure we display to users */
	PCOUNT_UNSORTED,
	PCOUNT_MAX,
};

static const char *const pcount_strs[] = {
	[PCOUNT_ADJ_IN] = "Adj-in",
	[PCOUNT_DAMPED] = "Damped",
	[PCOUNT_REMOVED] = "Removed",
	[PCOUNT_HISTORY] = "History",
	[PCOUNT_STALE] = "Stale",
	[PCOUNT_VALID] = "Valid",
	[PCOUNT_ALL] = "All RIB",
	[PCOUNT_COUNTED] = "PfxCt counted",
	[PCOUNT_BPATH_SELECTED] = "PfxCt Best Selected",
	[PCOUNT_PFCNT] = "Useable",
	[PCOUNT_UNSORTED] = "Unsorted",
	[PCOUNT_MAX] = NULL,
};

struct peer_pcounts {
	unsigned int count[PCOUNT_MAX];
	const struct peer *peer;
	struct bgp_table *table;
};

static void bgp_peer_count_proc(struct bgp_dest *rn, struct peer_pcounts *pc)
{
	const struct bgp_adj_in *ain;
	const struct bgp_path_info *pi;
	const struct peer *peer = pc->peer;

	for (ain = rn->adj_in; ain; ain = ain->next)
		if (ain->peer == peer)
			pc->count[PCOUNT_ADJ_IN]++;

	for (pi = bgp_dest_get_bgp_path_info(rn); pi; pi = pi->next) {
		if (!bgp_path_sent_by(pi, peer))
			continue;

		pc->count[PCOUNT_ALL]++;

		if (CHECK_FLAG(pi->flags, BGP_PATH_DAMPED))
			pc->count[PCOUNT_DAMPED]++;
		if (CHECK_FLAG(pi->flags, BGP_PATH_HISTORY))
			pc->count[PCOUNT_HISTORY]++;
		if (CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
			pc->count[PCOUNT_REMOVED]++;
		if (CHECK_FLAG(pi->flags, BGP_PATH_STALE))
			pc->count[PCOUNT_STALE]++;
		if (CHECK_FLAG(pi->flags, BGP_PATH_VALID))
			pc->count[PCOUNT_VALID]++;
		if (!CHECK_FLAG(pi->flags, BGP_PATH_UNUSEABLE))
			pc->count[PCOUNT_PFCNT]++;
		if (bgp_path_is_selected(pi))
			pc->count[PCOUNT_BPATH_SELECTED]++;
		if (CHECK_FLAG(pi->flags, BGP_PATH_UNSORTED))
			pc->count[PCOUNT_UNSORTED]++;

		if (CHECK_FLAG(pi->flags, BGP_PATH_COUNTED)) {
			pc->count[PCOUNT_COUNTED]++;
			if (CHECK_FLAG(pi->flags, BGP_PATH_UNUSEABLE))
				flog_err(
					EC_LIB_DEVELOPMENT,
					"Attempting to count but flags say it is unusable");
		} else {
			if (!CHECK_FLAG(pi->flags, BGP_PATH_UNUSEABLE))
				flog_err(
					EC_LIB_DEVELOPMENT,
					"Not counted but flags say we should");
		}
	}
}

static void bgp_peer_count_walker(struct event *t)
{
	struct peer_pcounts *pc = EVENT_ARG(t);
	struct bgp_rib_iter it;
	struct bgp_dest *dest;

	for (dest = bgp_rib_first(&it, pc->table); dest; dest = bgp_rib_next(&it))
		bgp_peer_count_proc(dest, pc);
}

static int bgp_peer_counts(struct vty *vty, struct peer *peer, afi_t afi,
			   safi_t safi, bool use_json)
{
	struct peer_pcounts pcounts = {.peer = peer};
	unsigned int i;
	json_object *json = NULL;
	json_object *json_loop = NULL;

	if (use_json) {
		json = json_object_new_object();
		json_loop = json_object_new_object();
	}

	/* AFI/SAFI must be activated locally and the RIB must exist. */
	bool afi_safi_active = peer && peer->bgp && peer->afc[afi][safi] &&
			       peer->bgp->rib[afi][safi];
	if (!afi_safi_active) {
		if (use_json) {
			json_object_string_add(
				json, "warning",
				"No such neighbor or address family");
			vty_out(vty, "%s\n", json_object_to_json_string(json));
			json_object_free(json);
			json_object_free(json_loop);
		} else
			vty_out(vty, "%% No such neighbor or address family\n");

		return CMD_WARNING;
	}

	memset(&pcounts, 0, sizeof(pcounts));
	pcounts.peer = peer;
	pcounts.table = peer->bgp->rib[afi][safi];

	/* in-place call via thread subsystem so as to record execution time
	 * stats for the thread-walk (i.e. ensure this can't be blamed on
	 * on just vty_read()).
	 */
	event_execute(bm->master, bgp_peer_count_walker, &pcounts, 0, NULL);

	if (use_json) {
		json_object_string_add(json, "prefixCountsFor", peer->host);
		json_object_string_add(json, "multiProtocol",
				       get_afi_safi_str(afi, safi, true));
		json_object_int_add(json, "pfxCounter",
				    peer->pcount[afi][safi]);

		for (i = 0; i < PCOUNT_MAX; i++)
			json_object_int_add(json_loop, pcount_strs[i],
					    pcounts.count[i]);

		json_object_object_add(json, "ribTableWalkCounters", json_loop);

		if (pcounts.count[PCOUNT_PFCNT] != peer->pcount[afi][safi]) {
			json_object_string_add(json, "pfxctDriftFor",
					       peer->host);
			json_object_string_add(
				json, "recommended",
				"Please report this bug, with the above command output");
		}
		vty_json(vty, json);
	} else {

		if (peer->hostname
		    && CHECK_FLAG(peer->bgp->flags, BGP_FLAG_SHOW_HOSTNAME)) {
			vty_out(vty, "Prefix counts for %s/%s, %s\n",
				peer->hostname, peer->host,
				get_afi_safi_str(afi, safi, false));
		} else {
			vty_out(vty, "Prefix counts for %s, %s\n", peer->host,
				get_afi_safi_str(afi, safi, false));
		}

		vty_out(vty, "PfxCt: %u\n", peer->pcount[afi][safi]);
		vty_out(vty, "\nCounts from RIB table walk:\n\n");

		for (i = 0; i < PCOUNT_MAX; i++)
			vty_out(vty, "%20s: %-10d\n", pcount_strs[i],
				pcounts.count[i]);

		if (pcounts.count[PCOUNT_PFCNT] != peer->pcount[afi][safi]) {
			vty_out(vty, "%s [pcount] PfxCt drift!\n", peer->host);
			vty_out(vty,
				"Please report this bug, with the above command output\n");
		}
	}

	return CMD_SUCCESS;
}

DEFUN (show_ip_bgp_instance_neighbor_prefix_counts,
       show_ip_bgp_instance_neighbor_prefix_counts_cmd,
       "show [ip] bgp [<view|vrf> VIEWVRFNAME] ["BGP_AFI_CMD_STR" ["BGP_SAFI_CMD_STR"]] neighbors <A.B.C.D|X:X::X:X|WORD> prefix-counts [json]",
       SHOW_STR
       IP_STR
       BGP_STR
       BGP_INSTANCE_HELP_STR
       BGP_AFI_HELP_STR
       BGP_SAFI_HELP_STR
       "Detailed information on TCP and BGP neighbor connections\n"
       "Neighbor to display information about\n"
       "Neighbor to display information about\n"
       "Neighbor on BGP configured interface\n"
       "Display detailed prefix count information\n"
       JSON_STR)
{
	afi_t afi = AFI_IP6;
	safi_t safi = SAFI_UNICAST;
	struct peer *peer;
	int idx = 0;
	struct bgp *bgp = NULL;
	bool uj = use_json(argc, argv);

	if (uj)
		argc--;

	bgp_vty_find_and_parse_afi_safi_bgp(vty, argv, argc, &idx, &afi, &safi,
					    &bgp, uj);
	if (!idx)
		return CMD_WARNING;

	argv_find(argv, argc, "neighbors", &idx);
	peer = peer_lookup_in_view(vty, bgp, argv[idx + 1]->arg, uj);
	if (!peer)
		return CMD_WARNING;

	return bgp_peer_counts(vty, peer, afi, safi, uj);
}

#ifdef KEEP_OLD_VPN_COMMANDS
DEFUN (show_ip_bgp_vpn_neighbor_prefix_counts,
       show_ip_bgp_vpn_neighbor_prefix_counts_cmd,
       "show [ip] bgp <vpnv4|vpnv6> all neighbors <A.B.C.D|X:X::X:X|WORD> prefix-counts [json]",
       SHOW_STR
       IP_STR
       BGP_STR
       BGP_VPNVX_HELP_STR
       "Display information about all VPNv4 NLRIs\n"
       "Detailed information on TCP and BGP neighbor connections\n"
       "Neighbor to display information about\n"
       "Neighbor to display information about\n"
       "Neighbor on BGP configured interface\n"
       "Display detailed prefix count information\n"
       JSON_STR)
{
	int idx_peer = 6;
	struct peer *peer;
	bool uj = use_json(argc, argv);

	peer = peer_lookup_in_view(vty, NULL, argv[idx_peer]->arg, uj);
	if (!peer)
		return CMD_WARNING;

	return bgp_peer_counts(vty, peer, AFI_IP, SAFI_MPLS_VPN, uj);
}

DEFUN (show_ip_bgp_vpn_all_route_prefix,
       show_ip_bgp_vpn_all_route_prefix_cmd,
       "show [ip] bgp <vpnv4|vpnv6> all <A.B.C.D|A.B.C.D/M> [json]",
       SHOW_STR
       IP_STR
       BGP_STR
       BGP_VPNVX_HELP_STR
       "Display information about all VPNv4 NLRIs\n"
       "Network in the BGP routing table to display\n"
       "Network in the BGP routing table to display\n"
       JSON_STR)
{
	int idx = 0;
	char *network = NULL;
	struct bgp *bgp = bgp_get_default();
	if (!bgp) {
		vty_out(vty, "Can't find default instance\n");
		return CMD_WARNING;
	}

	if (argv_find(argv, argc, "A.B.C.D", &idx))
		network = argv[idx]->arg;
	else if (argv_find(argv, argc, "A.B.C.D/M", &idx))
		network = argv[idx]->arg;
	else {
		vty_out(vty, "Unable to figure out Network\n");
		return CMD_WARNING;
	}

	return bgp_show_route(vty, bgp, network, AFI_IP, SAFI_MPLS_VPN, NULL, 0, BGP_PATH_SHOW_ALL,
			      RPKI_NOT_BEING_USED, use_json(argc, argv), 0);
}
#endif /* KEEP_OLD_VPN_COMMANDS */

DEFUN (show_bgp_l2vpn_evpn_route_prefix,
       show_bgp_l2vpn_evpn_route_prefix_cmd,
       "show bgp l2vpn evpn <A.B.C.D|A.B.C.D/M|X:X::X:X|X:X::X:X/M> [json]",
       SHOW_STR
       BGP_STR
       L2VPN_HELP_STR
       EVPN_HELP_STR
       "Network in the BGP routing table to display\n"
       "Network in the BGP routing table to display\n"
       "Network in the BGP routing table to display\n"
       "Network in the BGP routing table to display\n"
       JSON_STR)
{
	int idx = 0;
	char *network = NULL;
	int prefix_check = 0;

	if (argv_find(argv, argc, "A.B.C.D", &idx) ||
		argv_find(argv, argc, "X:X::X:X", &idx))
		network = argv[idx]->arg;
	else if (argv_find(argv, argc, "A.B.C.D/M", &idx) ||
		argv_find(argv, argc, "X:X::X:X/M", &idx)) {
		network = argv[idx]->arg;
		prefix_check = 1;
	} else {
		vty_out(vty, "Unable to figure out Network\n");
		return CMD_WARNING;
	}
	return bgp_show_route(vty, NULL, network, AFI_L2VPN, SAFI_EVPN, NULL, prefix_check,
			      BGP_PATH_SHOW_ALL, RPKI_NOT_BEING_USED, use_json(argc, argv), 0);
}

DEFUN (show_bgp_ls,
       show_bgp_ls_cmd,
       "show bgp link-state link-state [json]",
       SHOW_STR
       BGP_STR
	   "Link-State information\n"
	   "BGP-LS routes\n"
       JSON_STR)
{
	uint16_t show_flags = 0;

	if (use_json(argc, argv))
		SET_FLAG(show_flags, BGP_SHOW_OPT_JSON);

	return bgp_show(vty, NULL, AFI_BGP_LS, SAFI_BGP_LS, bgp_show_type_normal, NULL, show_flags,
			RPKI_NOT_BEING_USED, false);
}

static void show_adj_route_header(struct vty *vty, struct peer *peer,
				  struct bgp_table *table, int *header1,
				  int *header2, json_object *json, bool wide,
				  bool detail)
{
	uint64_t version = table ? bgp_table_version(table) : 0;

	if (*header1) {
		if (json) {
			json_object_int_add(json, "bgpTableVersion", version);
			json_object_string_addf(json, "bgpLocalRouterId",
						"%pI4", &peer->bgp->router_id);
			json_object_int_add(json, "defaultLocPrf",
					    peer->bgp->default_local_pref);
			json_object_int_add(json, "localAS",
					    peer->change_local_as
						    ? peer->change_local_as
						    : peer->local_as);
		} else {
			vty_out(vty,
				"BGP table version is %" PRIu64
				", local router ID is %pI4, vrf id ",
				version, &peer->bgp->router_id);
			if (peer->bgp->vrf_id == VRF_UNKNOWN)
				vty_out(vty, "%s", VRFID_NONE_STR);
			else
				vty_out(vty, "%u", peer->bgp->vrf_id);
			vty_out(vty, "\n");
			vty_out(vty, "Default local pref %u, ",
				peer->bgp->default_local_pref);
			vty_out(vty, "local AS %u\n",
				peer->change_local_as ? peer->change_local_as
						      : peer->local_as);
			if (!detail) {
				vty_out(vty, BGP_SHOW_SCODE_HEADER);
				vty_out(vty, BGP_SHOW_NCODE_HEADER);
				vty_out(vty, BGP_SHOW_OCODE_HEADER);
				vty_out(vty, BGP_SHOW_RPKI_HEADER);
			}
		}
		*header1 = 0;
	}
	if (*header2) {
		if (!json && !detail)
			vty_out(vty, (wide ? BGP_SHOW_HEADER_WIDE
					   : BGP_SHOW_HEADER));
		*header2 = 0;
	}
}

/*
 * The path of the table that the route ain of dest became, NULL if it is in none.
 * One of an accept-own route has the type of an import, as a copy has whose
 * source is of the same neighbor.
 */
static struct bgp_path_info *adj_in_path(struct bgp_dest *dest, const struct bgp_adj_in *ain)
{
	struct bgp_path_info *pi;

	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (pi->peer == ain->peer && pi->addpath_rx_id == ain->addpath_rx_id &&
		    pi->type == ZEBRA_ROUTE_BGP &&
		    (pi->sub_type == BGP_ROUTE_NORMAL || vpn_path_is_accept_own_admission(pi)) &&
		    !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
			return pi;
	return NULL;
}

/*
 * The routes that peer sent for dest, as it sent them, for a show in detail: a
 * darr with a path for each, which the caller frees. The paths of dest are not
 * those: they are of all neighbors, have what the policies set, and a refused
 * route has none. An accepted one says what the table says of it beside its
 * attributes and labels, that it is the best path for example. refused counts the refused
 * ones, refused_only leaves the others out.
 */
static struct shown_route *adj_in_shown_routes(struct peer *peer, struct bgp_dest *dest, afi_t afi,
					       safi_t safi, bool refused_only,
					       const struct policy_chain *shown,
					       unsigned long *refused)
{
	struct shown_route *routes = NULL, *route;
	struct bgp_path_info *pi;
	struct bgp_adj_in *ain;
	struct attr asked;
	unsigned int i;
	bool denied;

	for (ain = dest->adj_in; ain; ain = ain->next) {
		if (ain->peer != peer)
			continue;
		/* the inbound policy as arrival runs it, on a copy */
		bgp_attr_working_copy(&asked, ain->attr);
		denied = bgp_input_policy_denies(peer, dest, ain, &asked, afi, safi, shown);
		bgp_attr_working_copy_drop(&asked);
		*refused += denied;
		if (refused_only && !denied)
			continue;

		pi = denied ? NULL : adj_in_path(dest, ain);
		route = darr_appendz(routes);
		route->own_as = pi ? bgp_own_as_kept(pi) : own_as_answer_of(true, NULL);
		if (pi) {
			bgp_path_info_copy_for_eval(&route->path, pi, ain->attr);
			if (pi->extra)
				route->extra = *pi->extra;
			/* what a receipt kept is the received path's own */
			route->extra.own_as_grant = 0;
		} else {
			bgp_path_info_attr_init(&route->path, ain->attr);
			route->path.peer = peer;
			route->path.net = dest;
			route->path.type = ZEBRA_ROUTE_BGP;
			route->path.sub_type = BGP_ROUTE_NORMAL;
			route->path.addpath_rx_id = ain->addpath_rx_id;
			route->path.uptime = ain->uptime;
		}
		/* the policy can have given the path others */
		route->extra.labels = ain->labels;
	}
	/* they stay where they are from here on */
	for (i = 0; i < darr_len(routes); i++) {
		routes[i].path.extra = &routes[i].extra;
		if (i)
			routes[i - 1].path.next = &routes[i].path;
	}
	return routes;
}

/* Prints routes, those of dest from adj_in_shown_routes(), and frees them. */
static void show_adj_in_routes(struct vty *vty, struct bgp *bgp, struct bgp_dest *dest, afi_t afi,
			       safi_t safi, struct shown_route *routes, json_object *json_ar,
			       int *display, uint16_t show_flags)
{
	const bool use_json = CHECK_FLAG(show_flags, BGP_SHOW_OPT_JSON);
	json_object *json_net = use_json ? json_object_new_object() : NULL;
	struct bgp_dest with_paths = *dest;

	/* a copy of the entry that is in no table */
	with_paths.info = &routes[0].path;
	bgp_show_paths(NULL, &with_paths, true, vty, bgp, afi, safi, json_net, BGP_PATH_SHOW_ALL,
		       display, RPKI_NOT_BEING_USED, NULL, show_flags);
	if (json_net)
		json_object_object_addf(json_ar, json_net, "%pFX", bgp_dest_get_prefix(dest));
	darr_free(routes);
}

static void show_adj_route(struct vty *vty, struct peer *peer, struct bgp_table *table, afi_t afi,
			   safi_t safi, enum bgp_show_adj_route_type type, const char *policy,
			   json_object *json, json_object *json_ar, uint16_t show_flags,
			   int *header1, int *header2, char *rd_str, const struct prefix *match,
			   unsigned long *output_count, unsigned long *filtered_count,
			   unsigned long *paths_count)
{
	BGP_POLICY_SHOWN shown = bgp_policy_shown(policy);
	struct bgp_adj_in *ain = NULL;
	struct bgp_adj_out *adj = NULL;
	struct bgp_dest *dest;
	struct bgp *bgp;
	struct attr attr, asked;
	bool accepted;
	struct update_subgroup *subgrp;
	struct peer_af *paf = NULL;
	struct shown_route *received;
	bool route_filtered;
	const bool refused_only = type == bgp_show_adj_route_filtered;
	bool detail = CHECK_FLAG(show_flags, BGP_SHOW_OPT_ROUTES_DETAIL);
	bool use_json = CHECK_FLAG(show_flags, BGP_SHOW_OPT_JSON);
	bool wide = CHECK_FLAG(show_flags, BGP_SHOW_OPT_WIDE);
	bool show_rd = ((safi == SAFI_MPLS_VPN) || (safi == SAFI_ENCAP)
			|| (safi == SAFI_EVPN))
			       ? true
			       : false;
	int display = 0;
	json_object *json_net = NULL;

	bgp = peer->bgp;

	/* If the user supplied a prefix, look for a matching route instead
	 * of walking the whole table.
	 */
	if (match) {
		dest = bgp_node_match(table, match);
		if (!dest) {
			if (!use_json)
				vty_out(vty, "Network not in table\n");
			return;
		}

		const struct prefix *rn_p = bgp_dest_get_prefix(dest);

		if (rn_p->prefixlen != match->prefixlen) {
			if (!use_json)
				vty_out(vty, "Network not in table\n");
			bgp_dest_unlock_node(dest);
			return;
		}

		if (type == bgp_show_adj_route_received ||
		    type == bgp_show_adj_route_filtered) {
			for (ain = dest->adj_in; ain; ain = ain->next)
				if (ain->peer == peer)
					break;
			/* bail out if if adj_out is empty, or
			 * if the prefix isn't in this peer's
			 * adj_in
			 */
			if (!ain || ain->peer != peer) {
				if (!use_json)
					vty_out(vty, "Network not in table\n");
				bgp_dest_unlock_node(dest);
				return;
			}
		} else if (type == bgp_show_adj_route_advertised) {
			bool peer_found = false;

			RB_FOREACH (adj, bgp_adj_out_rb, &dest->adj_out) {
				SUBGRP_FOREACH_PEER (adj->subgroup, paf) {
					if (paf->peer == peer && adj->attr) {
						bgp_attr_working_copy(&attr, adj->attr);
						peer_found = true;
						break;
					}
				}
				if (peer_found)
					break;
			}
			/* bail out if if adj_out is empty, or
			 * if the prefix isn't in this peer's
			 * adj_out
			 */
			if (!paf || !peer_found) {
				if (!use_json)
					vty_out(vty, "Network not in table\n");
				bgp_dest_unlock_node(dest);
				return;
			}
		}

		if (type == bgp_show_adj_route_received || type == bgp_show_adj_route_filtered) {
			received = adj_in_shown_routes(peer, dest, afi, safi, refused_only, shown,
						       filtered_count);
			if (received) {
				show_adj_route_header(vty, peer, table, header1, header2, json,
						      wide, detail);
				*output_count += darr_len(received);
				show_adj_in_routes(vty, bgp, dest, afi, safi, received, json_ar,
						   &display, show_flags);
			}
			bgp_dest_unlock_node(dest);
			return;
		}

		accepted = bgp_shown_accepted(peer, rn_p, &attr, afi, safi, shown);
		if (accepted) {
			show_adj_route_header(vty, peer, table, header1,
					      header2, json, wide, detail);

			if (use_json)
				json_net = json_object_new_object();

			bgp_show_path_info(NULL /* prefix_rd */, dest, vty, bgp, afi, safi,
					   json_net, BGP_PATH_SHOW_ALL, &display,
					   RPKI_NOT_BEING_USED, &attr, show_flags);
			if (use_json)
				json_object_object_addf(json_ar, json_net,
							"%pFX", rn_p);
			(*output_count)++;
		} else
			(*filtered_count)++;

		bgp_attr_working_copy_drop(&attr);
		bgp_dest_unlock_node(dest);
		return;
	}


	subgrp = peer_subgroup(peer, afi, safi);

	if (type == bgp_show_adj_route_advertised && subgrp && subgrp->default_originate_attr) {
		if (!use_json) {
			vty_out(vty,
				"BGP table version is %" PRIu64
				", local router ID is %pI4, vrf id ",
				bgp_table_version(table), &bgp->router_id);
			if (bgp->vrf_id == VRF_UNKNOWN)
				vty_out(vty, "%s", VRFID_NONE_STR);
			else
				vty_out(vty, "%u", bgp->vrf_id);
			vty_out(vty, "\n");
			vty_out(vty, "Default local pref %u, ",
				bgp->default_local_pref);
			vty_out(vty, "local AS %u\n",
				peer->change_local_as ? peer->change_local_as
						      : peer->local_as);
			if (!detail) {
				vty_out(vty, BGP_SHOW_SCODE_HEADER);
				vty_out(vty, BGP_SHOW_NCODE_HEADER);
				vty_out(vty, BGP_SHOW_OCODE_HEADER);
				vty_out(vty, BGP_SHOW_RPKI_HEADER);
			}

			vty_out(vty, "Originating default network %s\n\n",
				(afi == AFI_IP) ? "0.0.0.0/0" : "::/0");
		}
		(*output_count)++;
		*header1 = 0;
	}

	for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest)) {
		struct bgp_path_info *bpi = NULL;

		if (type == bgp_show_adj_route_received
		    || type == bgp_show_adj_route_filtered) {
			for (ain = dest->adj_in; ain; ain = ain->next) {
				if (ain->peer != peer)
					continue;
				show_adj_route_header(vty, peer, table, header1,
						      header2, json, wide,
						      detail);

				if ((safi == SAFI_MPLS_VPN)
				    || (safi == SAFI_ENCAP)
				    || (safi == SAFI_EVPN)) {
					if (use_json)
						json_object_string_add(
							json_ar, "rd", rd_str);
					else if (show_rd && rd_str) {
						vty_out(vty,
							"Route Distinguisher: %s\n",
							rd_str);
						show_rd = false;
					}
				}

				if (detail) {
					received = adj_in_shown_routes(peer, dest, afi, safi,
								       refused_only, shown,
								       filtered_count);
					*output_count += darr_len(received);
					if (received)
						show_adj_in_routes(vty, bgp, dest, afi, safi,
								   received, json_ar, &display,
								   show_flags);
					/* that were all routes of peer for dest */
					break;
				}

				/* the inbound policy as arrival runs it, on a copy: the route
				 * shows as it came
				 */
				const struct prefix *rn_p =
					bgp_dest_get_prefix(dest);
				bgp_attr_working_copy(&asked, ain->attr);
				route_filtered = bgp_input_policy_denies(peer, dest, ain, &asked,
									 afi, safi, shown);
				bgp_attr_working_copy_drop(&asked);

				if (type == bgp_show_adj_route_filtered && !route_filtered)
					continue;

				if (route_filtered)
					(*filtered_count)++;

				route_vty_out_tmp(vty, bgp, dest, rn_p, ain->attr, safi, use_json,
						  json_ar, wide);
				(*output_count)++;
			}
		} else if (type == bgp_show_adj_route_advertised) {
			RB_FOREACH (adj, bgp_adj_out_rb, &dest->adj_out)
				SUBGRP_FOREACH_PEER (adj->subgroup, paf) {
					if (paf->peer != peer || !adj->attr)
						continue;

					show_adj_route_header(vty, peer, table,
							      header1, header2,
							      json, wide,
							      detail);

					const struct prefix *rn_p =
						bgp_dest_get_prefix(dest);

					bgp_attr_working_copy(&attr, adj->attr);
					accepted = bgp_shown_accepted(peer, rn_p, &attr, afi, safi,
								      shown);

					if (!accepted) {
						(*filtered_count)++;
						bgp_attr_working_copy_drop(&attr);
						continue;
					}

					if ((safi == SAFI_MPLS_VPN) || (safi == SAFI_ENCAP) ||
					    (safi == SAFI_EVPN)) {
						if (use_json)
							json_object_string_add(json_ar, "rd",
									       rd_str);
						else if (show_rd && rd_str) {
							vty_out(vty, "Route Distinguisher: %s\n",
								rd_str);
							show_rd = false;
						}
					}
					if (detail) {
						if (use_json)
							json_net = json_object_new_object();
						bgp_show_path_info(NULL /* prefix_rd */, dest, vty,
								   bgp, afi, safi, json_net,
								   BGP_PATH_SHOW_ALL, &display,
								   RPKI_NOT_BEING_USED, &attr,
								   show_flags);
						if (use_json)
							json_object_object_addf(json_ar, json_net,
										"%pFX", rn_p);
					} else {
						/* For JSON output use route_vty_out_tmp() instead
						 * of route_vty_out().
						 * route_vty_out() is path-aware, while
						 * route_vty_out_tmp() prints only the best path.
						 * This is for backward compatibility.
						 */
						if (use_json) {
							for (bpi = bgp_dest_get_bgp_path_info(dest);
							     bpi; bpi = bpi->next) {
								if (peer->addpath_type[afi][safi] ==
									    BGP_ADDPATH_NONE &&
								    !bgp_path_is_selected(bpi))
									continue;
								(*paths_count)++;
							}
							route_vty_out_tmp(vty, bgp, dest, rn_p,
									  adj->attr, safi, use_json,
									  json_ar, wide);
						} else {
							for (bpi = bgp_dest_get_bgp_path_info(dest);
							     bpi; bpi = bpi->next) {
								if (peer->addpath_type[afi][safi] ==
									    BGP_ADDPATH_NONE &&
								    !bgp_path_is_selected(bpi))
									continue;
								(*paths_count)++;
								route_vty_out(vty, rn_p, bpi, 0,
									      adj->attr, safi,
									      NULL, wide, NULL);
							}
						}
					}
					(*output_count)++;

					bgp_attr_flush(&attr);
				}
		} else if (type == bgp_show_adj_route_bestpath) {
			struct bgp_path_info *pi;

			show_adj_route_header(vty, peer, table, header1,
					      header2, json, wide, detail);

			const struct prefix *rn_p = bgp_dest_get_prefix(dest);

			for (pi = bgp_dest_get_bgp_path_info(dest); pi;
			     pi = pi->next) {
				if (pi->peer != peer)
					continue;

				if (!bgp_path_is_selected(pi))
					continue;

				if (detail) {
					if (use_json)
						json_net =
							json_object_new_object();
					bgp_show_path_info(NULL /* prefix_rd */, dest, vty, bgp,
							   afi, safi, json_net,
							   BGP_PATH_SHOW_BESTPATH, &display,
							   RPKI_NOT_BEING_USED, NULL, show_flags);
					if (use_json)
						json_object_object_addf(
							json_ar, json_net,
							"%pFX", rn_p);
				} else
					route_vty_out_tmp(vty, bgp, dest, rn_p,
							  pi->attr, safi,
							  use_json, json_ar,
							  wide);
				(*output_count)++;
			}
		}
	}
}

static void bgp_prefix_json_info_add(json_object *json_flags, json_object *json_info,
				     int prefix_path_count, int multi_path_count)
{
	json_object_object_add(json_info, "flags", json_flags);
	json_object_int_add(json_info, "pathCount", prefix_path_count);
	/* add +1 to the multipath count because
	 * it does not include the best path
	 * itself
	 */
	json_object_int_add(json_info, "multiPathCount", multi_path_count + 1);
}

/*
 * Adds the brief entries of the destinations of table that the peer has in
 * the adjacency of type to json_prefix, by prefix. Returns their number.
 */
static unsigned long peer_adj_brief_table(struct peer *peer, struct bgp_table *table,
					  enum bgp_show_adj_route_type type,
					  json_object *json_prefix)
{
	struct bgp_dest *dest;
	unsigned long count = 0;

	for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest)) {
		const struct prefix *rn_p = bgp_dest_get_prefix(dest);

		if (type == bgp_show_adj_route_received) {
			bool found_match = false;
			struct bgp_adj_in *ain;
			struct bgp_path_info *pi;
			int prefix_path_count = 0;
			int multi_path_count = 0;
			bool best_path_selected = false;

			for (ain = dest->adj_in; ain; ain = ain->next) {
				if (ain->peer != peer)
					continue;
				found_match = true;
				break;
			}
			if (!found_match)
				continue;

			for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
				if (CHECK_FLAG(pi->flags, BGP_PATH_MULTIPATH))
					multi_path_count++;
				if (bgp_path_is_selected(pi))
					best_path_selected = true;
				prefix_path_count++;
			}

			json_object *json_info = json_object_new_object();
			json_object *json_flags = json_object_new_object();

			json_object_boolean_add(json_flags, "bestPathExists", best_path_selected);
			bgp_prefix_json_info_add(json_flags, json_info, prefix_path_count,
						 multi_path_count);
			json_object_object_addf(json_prefix, json_info, "%pFX", rn_p);
			count++;
		} else if (type == bgp_show_adj_route_advertised) {
			bool found_match = false;
			struct bgp_adj_out *adj;
			struct peer_af *paf;
			struct bgp_path_info *pi;
			int prefix_path_count = 0;
			int multi_path_count = 0;
			bool best_path_selected = false;

			RB_FOREACH (adj, bgp_adj_out_rb, &dest->adj_out) {
				SUBGRP_FOREACH_PEER (adj->subgroup, paf) {
					if (paf->peer != peer || !adj->attr)
						continue;
					found_match = true;
					break;
				}
				if (found_match)
					break;
			}
			if (!found_match)
				continue;

			pi = bgp_dest_get_bgp_path_info(dest);
			for (; pi; pi = pi->next) {
				multi_path_count += !!CHECK_FLAG(pi->flags, BGP_PATH_MULTIPATH);
				best_path_selected = best_path_selected || bgp_path_is_selected(pi);
				prefix_path_count++;
			}

			json_object *json_info = json_object_new_object();
			json_object *json_flags = json_object_new_object();

			json_object_boolean_add(json_flags, "bestPathExists", best_path_selected);
			bgp_prefix_json_info_add(json_flags, json_info, prefix_path_count,
						 multi_path_count);
			json_object_object_addf(json_prefix, json_info, "%pFX", rn_p);
			count++;
		} else {
			/* e.g. bgp_show_adj_route_filtered: no per-prefix brief JSON here */
			continue;
		}
	}
	return count;
}

static int peer_adj_routes_brief(struct vty *vty, struct peer *peer, afi_t afi, safi_t safi,
				 enum bgp_show_adj_route_type type, const char *rmap_name,
				 const struct prefix *match, uint16_t show_flags)
{
	struct bgp *bgp;
	struct bgp_table *table;
	json_object *json;
	json_object *json_prefix = NULL; /* JSON per prefix */
	struct bgp_table *rd_table;
	struct bgp_rd_iter rd_it;

	/* one JSON object, as every caller prints it */
	if (!peer || !peer->afc[afi][safi]) {
		vty_out(vty, "{\"warning\":\"No such neighbor or address family\"}\n");
		return CMD_WARNING;
	}
	if ((type == bgp_show_adj_route_received || type == bgp_show_adj_route_filtered) &&
	    !CHECK_FLAG(peer->af_flags[afi][safi], PEER_FLAG_SOFT_RECONFIG)) {
		vty_out(vty, "{\"warning\":\"Inbound soft reconfiguration not enabled\"}\n");
		return CMD_WARNING;
	}

	json_prefix = json_object_new_object();
	bgp = peer->bgp;

	/* labeled-unicast routes live in the unicast table */
	if (safi == SAFI_LABELED_UNICAST)
		table = bgp->rib[afi][SAFI_UNICAST];
	else
		table = bgp->rib[afi][safi];

	if (bgp_table_rd_root(table)) {
		/* the routes are in the table of each RD, by RD */
		for (rd_table = bgp_rd_first(&rd_it, table); rd_table;
		     rd_table = bgp_rd_next(&rd_it)) {
			char rd_str[RD_ADDRSTRLEN];
			json_object *json_rd;

			json_rd = json_object_new_object();
			if (!peer_adj_brief_table(peer, rd_table, type, json_rd)) {
				json_object_free(json_rd);
				continue;
			}
			prefix_rd2str(&rd_table->rd, rd_str, sizeof(rd_str), bgp->asnotation);
			json_object_object_add(json_prefix, rd_str, json_rd);
		}
	} else
		peer_adj_brief_table(peer, table, type, json_prefix);

	json = json_object_new_object();
	if (type == bgp_show_adj_route_advertised)
		json_object_object_add(json, "advertisedRoutes", json_prefix);
	else if (type == bgp_show_adj_route_received)
		json_object_object_add(json, "receivedRoutes", json_prefix);
	else
		json_object_free(json_prefix);
	vty_json_no_pretty(vty, json);
	return CMD_SUCCESS;
}

static int peer_adj_routes(struct vty *vty, struct peer *peer, afi_t afi, safi_t safi,
			   enum bgp_show_adj_route_type type, const char *rmap_name,
			   const struct prefix *match, uint16_t show_flags, bool brief)
{
	struct bgp_rd_iter rd_it;
	struct bgp *bgp;
	struct bgp_table *table;
	json_object *json = NULL;
	json_object *json_ar = NULL;
	bool use_json = CHECK_FLAG(show_flags, BGP_SHOW_OPT_JSON);
	bool first = true;
	struct update_subgroup *subgrp;

	int ret;

	if (use_json && brief) {
		ret = peer_adj_routes_brief(vty, peer, afi, safi, type, rmap_name, match,
					    show_flags);
		return ret;
	}

	/* Init BGP headers here so they're only displayed once
	 * even if 'table' is 2-tier (MPLS_VPN, ENCAP, EVPN).
	 */
	int header1 = 1;
	int header2 = 1;

	/*
	 * Initialize variables for each RD
	 * All prefixes under an RD is aggregated within "json_routes"
	 */
	char rd_str[BUFSIZ] = {0};
	json_object *json_routes = NULL;


	/* For 2-tier tables, prefix counts need to be
	 * maintained across multiple runs of show_adj_route()
	 */
	unsigned long output_count_per_rd = 0;
	unsigned long paths_count_per_rd = 0;
	unsigned long filtered_count_per_rd = 0;
	unsigned long output_count = 0;
	unsigned long paths_count = 0;
	unsigned long filtered_count = 0;

	if (use_json) {
		json = json_object_new_object();
		json_ar = json_object_new_object();
	}

	/* AFI/SAFI must be activated locally for the peer. */
	bool afi_safi_active = peer && peer->afc[afi][safi];

	if (!peer || !afi_safi_active) {
		if (use_json) {
			json_object_string_add(json, "warning",
					       "No such neighbor or address family");
			vty_json(vty, json);
			json_object_free(json_ar);
		} else {
			if (!peer)
				vty_out(vty, "%% No such neighbor\n");
			else
				vty_out(vty, "%% %s is not enabled for this neighbor\n",
					get_afi_safi_str(afi, safi, false));
		}

		return CMD_WARNING;
	}

	/* received-routes and filtered-routes are not supported for SAFI_UNREACH
	 * since soft-reconfiguration is not available for this SAFI
	 */
	if (safi == SAFI_UNREACH &&
	    (type == bgp_show_adj_route_received || type == bgp_show_adj_route_filtered)) {
		if (use_json) {
			json_object_string_add(json, "warning",
				"Inbound soft reconfiguration is not supported for unreachability SAFI");
			vty_out(vty, "%s\n", json_object_to_json_string(json));
			json_object_free(json);
			json_object_free(json_ar);
		} else
			vty_out(vty,
				"%% Inbound soft reconfiguration is not supported for unreachability SAFI\n");

		return CMD_WARNING;
	}

	if ((type == bgp_show_adj_route_received
	     || type == bgp_show_adj_route_filtered)
	    && !CHECK_FLAG(peer->af_flags[afi][safi],
			   PEER_FLAG_SOFT_RECONFIG)) {
		if (use_json) {
			json_object_string_add(json, "warning",
					       "Inbound soft reconfiguration not enabled");
			vty_json(vty, json);
			json_object_free(json_ar);
		} else
			vty_out(vty,
				"%% Inbound soft reconfiguration not enabled\n");

		return CMD_WARNING;
	}

	bgp = peer->bgp;

	/* labeled-unicast routes live in the unicast table */
	if (safi == SAFI_LABELED_UNICAST)
		table = bgp->rib[afi][SAFI_UNICAST];
	else
		table = bgp->rib[afi][safi];

	subgrp = peer_subgroup(peer, afi, safi);
	if (use_json) {
		if (type == bgp_show_adj_route_advertised || type == bgp_show_adj_route_received) {
			if (header1) {
				vty_out(vty, "{\"bgpTableVersion\":%" PRIu64,
					bgp_table_version(table));
				vty_out(vty, ",\"bgpLocalRouterId\":\"%pI4\"", &bgp->router_id);
				vty_out(vty, ",\"defaultLocPrf\":%u", bgp->default_local_pref);
				vty_out(vty, ",\"localAS\":%u", bgp->as);
				if (type == bgp_show_adj_route_advertised && subgrp &&
				    subgrp->default_originate_attr)
					vty_out(vty, ",\"bgpOriginatingDefaultNetwork\":\"%s\"",
						(afi == AFI_IP) ? "0.0.0.0/0" : "::/0");
			}


			if (type == bgp_show_adj_route_advertised)
				vty_out(vty, ",\"advertisedRoutes\": ");
			if (type == bgp_show_adj_route_received)
				vty_out(vty, ",\"receivedRoutes\": ");
		}
	}

	if (bgp_table_rd_root(table)) {
		struct bgp_table *rd_table;

		for (rd_table = bgp_rd_first(&rd_it, table); rd_table;
		     rd_table = bgp_rd_next(&rd_it)) {
			output_count_per_rd = 0;
			paths_count_per_rd = 0;
			filtered_count_per_rd = 0;

			if (use_json)
				json_routes = json_object_new_object();

			prefix_rd2str(&rd_table->rd, rd_str, sizeof(rd_str), bgp->asnotation);

			show_adj_route(vty, peer, rd_table, afi, safi, type, rmap_name, json,
				       json_routes, show_flags, &header1, &header2, rd_str, match,
				       &output_count_per_rd, &filtered_count_per_rd,
				       &paths_count_per_rd);

			/* Don't include an empty RD in the output! */
			if (json_routes && (output_count_per_rd > 0) && use_json) {
				if (type == bgp_show_adj_route_advertised ||
				    type == bgp_show_adj_route_received) {
					if (first) {
						vty_out(vty, "{\"%s\":", rd_str);
						first = false;
					} else {
						vty_out(vty, ",\"%s\":", rd_str);
					}
					vty_json_no_pretty(vty, json_routes);
				} else {
					json_object_object_add(json_ar, rd_str, json_routes);
				}
			} else if (json_routes)
				json_object_free(json_routes);

			output_count += output_count_per_rd;
			paths_count += paths_count_per_rd;
			filtered_count += filtered_count_per_rd;
		}
		if (json_ar &&
		    (type == bgp_show_adj_route_advertised || type == bgp_show_adj_route_received))
			json_object_free(json_ar);
		/* the object of the RDs with routes: {} where no RD has one */
		if (use_json &&
		    (type == bgp_show_adj_route_advertised || type == bgp_show_adj_route_received))
			vty_out(vty, first ? "{}" : "}");
	} else {
		show_adj_route(vty, peer, table, afi, safi, type, rmap_name, json, json_ar,
			       show_flags, &header1, &header2, rd_str, match, &output_count,
			       &filtered_count, &paths_count);

		if (use_json) {
			if (type == bgp_show_adj_route_advertised ||
			    type == bgp_show_adj_route_received) {
				vty_json_no_pretty(vty, json_ar);
			}
		}
	}

	if (use_json) {
		if (type == bgp_show_adj_route_advertised || type == bgp_show_adj_route_received) {
			vty_out(vty, ",\"totalPrefixCounter\":%lu", output_count);
			vty_out(vty, ",\"filteredPrefixCounter\":%lu", filtered_count);
			vty_out(vty, ",\"totalPathsCount\":%lu}\n", paths_count);
			json_object_free(json);
		} else {
			/* for bgp_show_adj_route_filtered & bgp_show_adj_route_bestpath type */
			json_object_object_add(json, "receivedRoutes", json_ar);
			json_object_int_add(json, "totalPrefixCounter", output_count);
			json_object_int_add(json, "filteredPrefixCounter", filtered_count);
			json_object_int_add(json, "totalPathsCount", paths_count);
			vty_json_no_pretty(vty, json);
		}
	} else if (output_count > 0) {
		if (!match && filtered_count > 0)
			vty_out(vty,
				"\nTotal number of prefixes %ld (%ld filtered)\n",
				output_count, filtered_count);
		else
			vty_out(vty, "\nTotal number of prefixes %ld, total number of paths %ld\n",
				output_count, paths_count);
	}

	return CMD_SUCCESS;
}

DEFPY (show_ip_bgp_instance_neighbor_bestpath_route,
       show_ip_bgp_instance_neighbor_bestpath_route_cmd,
       "show [ip] bgp [<view|vrf> VIEWVRFNAME] [" BGP_AFI_CMD_STR " [" BGP_SAFI_WITH_LABEL_CMD_STR "]] neighbors <A.B.C.D|X:X::X:X|WORD> bestpath-routes [detail$detail] [json$uj | wide$wide]",
       SHOW_STR
       IP_STR
       BGP_STR
       BGP_INSTANCE_HELP_STR
       BGP_AFI_HELP_STR
       BGP_SAFI_WITH_LABEL_HELP_STR
       "Detailed information on TCP and BGP neighbor connections\n"
       "Neighbor to display information about\n"
       "Neighbor to display information about\n"
       "Neighbor on BGP configured interface\n"
       "Display the routes selected by best path\n"
       "Display detailed version of routes\n"
       JSON_STR
       "Increase table width for longer prefixes\n")
{
	afi_t afi = AFI_IP6;
	safi_t safi = SAFI_UNICAST;
	char *rmap_name = NULL;
	char *peerstr = NULL;
	struct bgp *bgp = NULL;
	struct peer *peer;
	enum bgp_show_adj_route_type type = bgp_show_adj_route_bestpath;
	int idx = 0;
	uint16_t show_flags = 0;

	if (detail)
		SET_FLAG(show_flags, BGP_SHOW_OPT_ROUTES_DETAIL);

	if (uj)
		SET_FLAG(show_flags, BGP_SHOW_OPT_JSON);

	if (wide)
		SET_FLAG(show_flags, BGP_SHOW_OPT_WIDE);

	bgp_vty_find_and_parse_afi_safi_bgp(vty, argv, argc, &idx, &afi, &safi,
					    &bgp, uj);

	if (!idx)
		return CMD_WARNING;

	argv_find(argv, argc, "neighbors", &idx);
	peerstr = argv[++idx]->arg;

	peer = peer_lookup_in_view(vty, bgp, peerstr, uj);
	if (!peer)
		return CMD_WARNING;

	return peer_adj_routes(vty, peer, afi, safi, type, rmap_name, NULL, show_flags, false);
}

/* One family of the adjacencies of peer, in a show of all its families */
static void show_adj_routes_family(struct vty *vty, struct peer *peer, afi_t afi, safi_t safi,
				   enum bgp_show_adj_route_type type, const char *route_map,
				   const struct prefix *prefix, uint16_t show_flags, bool brief,
				   bool *first)
{
	if (CHECK_FLAG(show_flags, BGP_SHOW_OPT_JSON)) {
		vty_out(vty, "%s\"%s\":", *first ? "" : ",\n", get_afi_safi_str(afi, safi, true));
		*first = false;
	} else
		vty_out(vty, "\nFor address family: %s\n", get_afi_safi_str(afi, safi, false));

	peer_adj_routes(vty, peer, afi, safi, type, route_map, prefix, show_flags, brief);
}

DEFPY(show_ip_bgp_instance_neighbor_advertised_route,
	show_ip_bgp_instance_neighbor_advertised_route_cmd,
	"show [ip] bgp [<view|vrf> VIEWVRFNAME] [" BGP_AFI_CMD_STR " [" BGP_SAFI_WITH_LABEL_CMD_STR
	"]] [all$all] neighbors <A.B.C.D|X:X::X:X|WORD> <advertised-routes|received-routes|filtered-routes> [route-map RMAP_NAME$route_map] [<A.B.C.D/M|X:X::X:X/M>$prefix | detail$detail] [json$uj [brief$brief] | wide$wide]",
	SHOW_STR IP_STR BGP_STR BGP_INSTANCE_HELP_STR BGP_AFI_HELP_STR BGP_SAFI_WITH_LABEL_HELP_STR
	"Display the entries for all address families\n"
	"Detailed information on TCP and BGP neighbor connections\n"
	"Neighbor to display information about\n"
	"Neighbor to display information about\n"
	"Neighbor on BGP configured interface\n"
	"Display the routes advertised to a BGP neighbor\n"
	"Display the received routes from neighbor\n"
	"Display the filtered routes received from neighbor\n"
	"Route-map to modify the attributes\n"
	"Name of the route map\n"
	"IPv4 prefix\n"
	"IPv6 prefix\n"
	"Display detailed version of routes\n"
	JSON_STR
	"Brief JSON output\n"
	"Increase table width for longer prefixes\n")
{
	afi_t afi = AFI_IP6;
	safi_t safi = SAFI_UNICAST;
	char *peerstr = NULL;
	struct bgp *bgp = NULL;
	struct peer *peer;
	enum bgp_show_adj_route_type type = bgp_show_adj_route_advertised;
	int idx = 0;
	bool first = true;
	uint16_t show_flags = 0;
	/* the parser hands an empty prefix where none was given */
	const struct prefix *match = prefix_str ? prefix : NULL;

	if (detail || prefix_str)
		SET_FLAG(show_flags, BGP_SHOW_OPT_ROUTES_DETAIL);

	if (uj) {
		argc--;
		SET_FLAG(show_flags, BGP_SHOW_OPT_JSON);
	}

	if (all) {
		SET_FLAG(show_flags, BGP_SHOW_OPT_AFI_ALL);
		if (argv_find(argv, argc, "ipv4", &idx))
			SET_FLAG(show_flags, BGP_SHOW_OPT_AFI_IP);

		if (argv_find(argv, argc, "ipv6", &idx))
			SET_FLAG(show_flags, BGP_SHOW_OPT_AFI_IP6);
	}

	if (wide)
		SET_FLAG(show_flags, BGP_SHOW_OPT_WIDE);

	bgp_vty_find_and_parse_afi_safi_bgp(vty, argv, argc, &idx, &afi, &safi,
					    &bgp, uj);
	if (!idx)
		return CMD_WARNING;

	/* neighbors <A.B.C.D|X:X::X:X|WORD> */
	argv_find(argv, argc, "neighbors", &idx);
	peerstr = argv[++idx]->arg;

	peer = peer_lookup_in_view(vty, bgp, peerstr, uj);
	if (!peer)
		return CMD_WARNING;

	if (argv_find(argv, argc, "advertised-routes", &idx))
		type = bgp_show_adj_route_advertised;
	else if (argv_find(argv, argc, "received-routes", &idx))
		type = bgp_show_adj_route_received;
	else if (argv_find(argv, argc, "filtered-routes", &idx))
		type = bgp_show_adj_route_filtered;

	/* peer_adj_routes() prints one JSON object */
	if (!all)
		return peer_adj_routes(vty, peer, afi, safi, type, route_map, match, show_flags,
				       brief);

	if (uj)
		vty_out(vty, "{\n");

	if (CHECK_FLAG(show_flags, BGP_SHOW_OPT_AFI_IP)
	    || CHECK_FLAG(show_flags, BGP_SHOW_OPT_AFI_IP6)) {
		afi = CHECK_FLAG(show_flags, BGP_SHOW_OPT_AFI_IP) ? AFI_IP
								  : AFI_IP6;
		FOREACH_SAFI (safi) {
			if (!peer->afc[afi][safi])
				continue;

			show_adj_routes_family(vty, peer, afi, safi, type, route_map, match,
					       show_flags, brief, &first);
		}
	} else {
		/* each family of the peer once: its name is the key of the family */
		FOREACH_AFI_SAFI (afi, safi) {
			if (!peer->afc[afi][safi])
				continue;

			show_adj_routes_family(vty, peer, afi, safi, type, route_map, match,
					       show_flags, brief, &first);
		}
	}
	if (uj)
		vty_out(vty, "}\n");

	return CMD_SUCCESS;
}

DEFUN (show_ip_bgp_neighbor_received_prefix_filter,
       show_ip_bgp_neighbor_received_prefix_filter_cmd,
       "show [ip] bgp [<view|vrf> VIEWVRFNAME] [<ipv4|ipv6> [unicast]] neighbors <A.B.C.D|X:X::X:X|WORD> received prefix-filter [json]",
       SHOW_STR
       IP_STR
       BGP_STR
       BGP_INSTANCE_HELP_STR
       BGP_AF_STR
       BGP_AF_STR
       BGP_AF_MODIFIER_STR
       "Detailed information on TCP and BGP neighbor connections\n"
       "Neighbor to display information about\n"
       "Neighbor to display information about\n"
       "Neighbor on BGP configured interface\n"
       "Display information received from a BGP neighbor\n"
       "Display the prefixlist filter\n"
       JSON_STR)
{
	afi_t afi = AFI_IP6;
	safi_t safi = SAFI_UNICAST;
	char *peerstr = NULL;
	char name[BUFSIZ];
	struct peer *peer;
	int count;
	int idx = 0;
	struct bgp *bgp = NULL;
	bool uj = use_json(argc, argv);

	if (uj)
		argc--;

	bgp_vty_find_and_parse_afi_safi_bgp(vty, argv, argc, &idx, &afi, &safi,
					    &bgp, uj);
	if (!idx)
		return CMD_WARNING;

	/* neighbors <A.B.C.D|X:X::X:X|WORD> */
	argv_find(argv, argc, "neighbors", &idx);
	peerstr = argv[++idx]->arg;

	peer = peer_lookup_in_view(vty, bgp, peerstr, uj);
	if (!peer)
		return CMD_WARNING;

	peer_orf_plist_name(peer, afi, safi, name, sizeof(name));
	count = prefix_bgp_show_prefix_list(NULL, afi, name, uj);
	if (count) {
		if (!uj)
			vty_out(vty, "Address Family: %s\n",
				get_afi_safi_str(afi, safi, false));
		prefix_bgp_show_prefix_list(vty, afi, name, uj);
	} else {
		if (uj)
			vty_out(vty, "{}\n");
		else
			vty_out(vty, "No functional output\n");
	}

	return CMD_SUCCESS;
}

static int bgp_show_neighbor_route(struct vty *vty, struct peer *peer, afi_t afi, safi_t safi,
				   enum bgp_show_type type, bool use_json, bool brief)
{
	uint16_t show_flags = 0;

	if (use_json)
		SET_FLAG(show_flags, BGP_SHOW_OPT_JSON);

	/* AFI/SAFI must be activated locally for the peer. */
	bool afi_safi_active = peer && peer->afc[afi][safi];

	if (!peer || !afi_safi_active) {
		if (use_json) {
			json_object *json_no = NULL;
			json_no = json_object_new_object();
			json_object_string_add(
				json_no, "warning",
				"No such neighbor or address family");
			vty_out(vty, "%s\n",
				json_object_to_json_string(json_no));
			json_object_free(json_no);
		} else
			vty_out(vty, "%% No such neighbor or address family\n");
		return CMD_WARNING;
	}

	/* labeled-unicast routes live in the unicast table */
	if (safi == SAFI_LABELED_UNICAST)
		safi = SAFI_UNICAST;

	return bgp_show(vty, peer->bgp, afi, safi, type, &peer->connection->su, show_flags,
			RPKI_NOT_BEING_USED, brief);
}

/*
 * Used for "detailed" output for cmds like show bgp <afi> <safi> (or)
 * show bgp <vrf> (or) show bgp <vrf> <afi> <safi>
 */
DEFPY(show_ip_bgp_vrf_afi_safi_routes_detailed,
      show_ip_bgp_vrf_afi_safi_routes_detailed_cmd,
      "show [ip] bgp [<view|vrf> VIEWVRFNAME$vrf_name] ["BGP_AFI_CMD_STR" ["BGP_SAFI_WITH_LABEL_CMD_STR"]] detail [json$uj]",
      SHOW_STR
      IP_STR
      BGP_STR
      BGP_INSTANCE_HELP_STR
      BGP_AFI_HELP_STR
      BGP_SAFI_WITH_LABEL_HELP_STR
      "Detailed information\n"
      JSON_STR)
{
	afi_t afi = AFI_IP6;
	safi_t safi = SAFI_UNICAST;
	struct bgp *bgp = NULL;
	int idx = 0;
	uint16_t show_flags = BGP_SHOW_OPT_ROUTES_DETAIL;

	if (uj)
		SET_FLAG(show_flags, BGP_SHOW_OPT_JSON);

	bgp_vty_find_and_parse_afi_safi_bgp(vty, argv, argc, &idx, &afi, &safi,
					    &bgp, uj);
	if (!idx)
		return CMD_WARNING;
	/* 'vrf all' case to iterate all vrfs & show output per vrf instance */
	if (vrf_name && strmatch(vrf_name, "all")) {
		bgp_show_all_instances_routes_vty(vty, afi, safi, show_flags);
		return CMD_SUCCESS;
	}

	/* All other cases except vrf all */
	return bgp_show(vty, bgp, afi, safi, bgp_show_type_detail, NULL, show_flags,
			RPKI_NOT_BEING_USED, false);
}

DEFPY (show_ip_bgp_neighbor_routes,
       show_ip_bgp_neighbor_routes_cmd,
       "show [ip] bgp [<view|vrf> VIEWVRFNAME] ["BGP_AFI_CMD_STR" ["BGP_SAFI_WITH_LABEL_CMD_STR"]] neighbors <A.B.C.D|X:X::X:X|WORD> <flap-statistics|dampened-routes|routes> [json$uj [brief$brief]]",
       SHOW_STR
       IP_STR
       BGP_STR
       BGP_INSTANCE_HELP_STR
       BGP_AFI_HELP_STR
       BGP_SAFI_WITH_LABEL_HELP_STR
       "Detailed information on TCP and BGP neighbor connections\n"
       "Neighbor to display information about\n"
       "Neighbor to display information about\n"
       "Neighbor on BGP configured interface\n"
       "Display flap statistics of the routes learned from neighbor\n"
       "Display the dampened routes received from neighbor\n"
       "Display routes learned from neighbor\n"
       JSON_STR
       "Brief JSON output\n")
{
	char *peerstr = NULL;
	struct bgp *bgp = NULL;
	afi_t afi = AFI_IP6;
	safi_t safi = SAFI_UNICAST;
	struct peer *peer;
	enum bgp_show_type sh_type = bgp_show_type_neighbor;
	int idx = 0;

	if (uj)
		argc--;

	bgp_vty_find_and_parse_afi_safi_bgp(vty, argv, argc, &idx, &afi, &safi,
					    &bgp, uj);
	if (!idx)
		return CMD_WARNING;

	/* neighbors <A.B.C.D|X:X::X:X|WORD> */
	argv_find(argv, argc, "neighbors", &idx);
	peerstr = argv[++idx]->arg;

	peer = peer_lookup_in_view(vty, bgp, peerstr, uj);
	if (!peer)
		return CMD_WARNING;

	if (argv_find(argv, argc, "flap-statistics", &idx))
		sh_type = bgp_show_type_flap_neighbor;
	else if (argv_find(argv, argc, "dampened-routes", &idx))
		sh_type = bgp_show_type_damp_neighbor;
	else if (argv_find(argv, argc, "routes", &idx))
		sh_type = bgp_show_type_neighbor;

	if (brief && sh_type != bgp_show_type_neighbor) {
		vty_out(vty, "%% brief option is only supported with 'routes'\n");
		return CMD_WARNING;
	}

	return bgp_show_neighbor_route(vty, peer, afi, safi, sh_type, uj, brief);
}

DEFUN (show_bgp_afi_vpn_rd_route,
       show_bgp_afi_vpn_rd_route_cmd,
       "show bgp "BGP_AFI_CMD_STR" vpn rd <ASN:NN_OR_IP-ADDRESS:NN|all> <A.B.C.D/M|X:X::X:X/M> [json]",
       SHOW_STR
       BGP_STR
       BGP_AFI_HELP_STR
       BGP_AF_MODIFIER_STR
       "Display information for a route distinguisher\n"
       "Route Distinguisher\n"
       "All Route Distinguishers\n"
       "Network in the BGP routing table to display\n"
       "Network in the BGP routing table to display\n"
       JSON_STR)
{
	int ret;
	struct prefix_rd prd;
	afi_t afi = AFI_MAX;
	int idx = 0;

	if (!argv_find_and_parse_afi(argv, argc, &idx, &afi)) {
		vty_out(vty, "%% Malformed Address Family\n");
		return CMD_WARNING;
	}

	if (!strcmp(argv[5]->arg, "all"))
		return bgp_show_route(vty, NULL, argv[6]->arg, afi, SAFI_MPLS_VPN, NULL, 0,
				      BGP_PATH_SHOW_ALL, RPKI_NOT_BEING_USED, use_json(argc, argv),
				      0);

	ret = str2prefix_rd(argv[5]->arg, &prd);
	if (!ret) {
		vty_out(vty, "%% Malformed Route Distinguisher\n");
		return CMD_WARNING;
	}

	return bgp_show_route(vty, NULL, argv[6]->arg, afi, SAFI_MPLS_VPN, &prd, 0,
			      BGP_PATH_SHOW_ALL, RPKI_NOT_BEING_USED, use_json(argc, argv), 0);
}

struct bgp_distance *bgp_distance_new(void)
{
	return XCALLOC(MTYPE_BGP_DISTANCE, sizeof(struct bgp_distance));
}

void bgp_distance_free(struct bgp_distance *bdistance)
{
	bgp_dlist_bind(&bdistance->access_list, AFI_UNSPEC, NULL);
	XFREE(MTYPE_BGP_DISTANCE, bdistance);
}

/*
 * Empties the distance tables of bgp. bgp_delete() calls it for the
 * instance it deletes.
 */
void bgp_address_family_distance_delete(struct bgp *bgp)
{
	afi_t afi = AFI_UNSPEC;
	safi_t safi = SAFI_UNSPEC;
	struct bgp_dest *dest = NULL;
	struct bgp_distance *bdistance = NULL;

	FOREACH_AFI_SAFI (afi, safi) {
		if (!bgp->distance_table[afi][safi])
			continue;
		for (dest = bgp_table_top(bgp->distance_table[afi][safi]); dest;
		     dest = bgp_route_next(dest)) {
			if (!bgp_dest_has_bgp_path_info_data(dest))
				continue;
			bdistance = bgp_dest_get_bgp_distance_info(dest);
			bgp_distance_free(bdistance);

			bgp_dest_set_bgp_distance_info(dest, NULL);
			bgp_dest_unlock_node(dest);
		}
	}
}

/* Apply BGP information to distance method. */
uint8_t bgp_distance_apply(const struct prefix *p, struct bgp_path_info *pinfo,
			   afi_t afi, safi_t safi, struct bgp *bgp)
{
	struct bgp_dest *dest;
	struct prefix q = {0};
	struct peer *peer;
	struct bgp_distance *bdistance;
	struct access_list *alist;
	struct bgp_static *bgp_static;
	struct bgp_path_info *bpi_ultimate;

	if (!bgp)
		return 0;

	peer = pinfo->peer;

	if (pinfo->attr->distance)
		return pinfo->attr->distance;

	/* get peer origin to calculate appropriate distance */
	if (pinfo->sub_type == BGP_ROUTE_IMPORTED) {
		bpi_ultimate = bgp_get_imported_bpi_ultimate(pinfo);
		peer = bpi_ultimate->peer;
	}

	/* Check source address.
	 * Note: for aggregate route, peer can have unspec af type.
	 */
	if (pinfo->sub_type != BGP_ROUTE_AGGREGATE &&
	    !sockunion2hostprefix(&peer->connection->su, &q))
		return 0;

	dest = bgp_node_match(bgp->distance_table[afi][safi], &q);
	if (dest) {
		bdistance = bgp_dest_get_bgp_distance_info(dest);
		bgp_dest_unlock_node(dest);

		if (bdistance->access_list.name) {
			alist = bgp_dlist_list(&bdistance->access_list);
			if (alist
			    && access_list_apply(alist, p) == FILTER_PERMIT)
				return bdistance->distance;
		} else
			return bdistance->distance;
	}

	/* Backdoor check. */
	dest = bgp_node_lookup(bgp->static_routes[afi][safi], p);
	if (dest) {
		bgp_static = bgp_dest_get_bgp_static_info(dest);
		bgp_dest_unlock_node(dest);

		if (bgp_static->backdoor) {
			if (bgp->distance_local[afi][safi])
				return bgp->distance_local[afi][safi];
			else
				return ZEBRA_IBGP_DISTANCE_DEFAULT;
		}
	}

	if (peer->sort == BGP_PEER_EBGP) {
		if (bgp->distance_ebgp[afi][safi])
			return bgp->distance_ebgp[afi][safi];
		return ZEBRA_EBGP_DISTANCE_DEFAULT;
	} else if (peer->sort == BGP_PEER_IBGP) {
		if (bgp->distance_ibgp[afi][safi])
			return bgp->distance_ibgp[afi][safi];
		return ZEBRA_IBGP_DISTANCE_DEFAULT;
	} else {
		if (bgp->distance_local[afi][safi])
			return bgp->distance_local[afi][safi];
		return ZEBRA_IBGP_DISTANCE_DEFAULT;
	}
}

/*
 * A distance of afi and safi changed (distance bgp, or of an IP source
 * prefix): zebra gets the routes of that one family again, and of no
 * other family.
 */
void bgp_announce_routes_distance_update(struct bgp *bgp, afi_t afi, safi_t safi)
{
	if (!bgp_fibupd_safi(safi))
		return;

	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("%s: Announcing routes due to distance change afi/safi (%d/%d)",
			   __func__, afi, safi);
	bgp_zebra_announce_table(bgp, afi, safi);
}

/* Display specified route of BGP table. */
/*
 * The instance an operational command names, the default one without a
 * name. These commands run at the enable node: no configuration context
 * names an instance there.
 */
static struct bgp *bgp_clear_damp_instance(struct vty *vty, const char *view_name)
{
	struct bgp *bgp;

	if (view_name) {
		bgp = bgp_lookup_by_name(view_name);
		if (bgp == NULL)
			vty_out(vty, "%% Can't find BGP instance %s\n", view_name);
		return bgp;
	}
	bgp = bgp_get_default();
	if (bgp == NULL)
		vty_out(vty, "%% No BGP process is configured\n");
	return bgp;
}

static int bgp_clear_damp_route(struct vty *vty, const char *view_name, const char *ip_str,
				afi_t afi, safi_t safi, int prefix_check)
{
	int ret;
	struct prefix match;
	struct bgp_dest *dest;
	struct bgp_path_walk walk;
	struct bgp_path_info *pi;
	struct bgp *bgp = bgp_clear_damp_instance(vty, view_name);

	if (bgp == NULL)
		return CMD_WARNING;

	/* Check IP address argument. */
	ret = str2prefix(ip_str, &match);
	if (!ret) {
		vty_out(vty, "%% address is malformed\n");
		return CMD_WARNING;
	}

	dest = bgp_node_match(bgp->rib[afi][safi], &match);
	if (!dest)
		return CMD_SUCCESS;

	const struct prefix *dest_p = bgp_dest_get_prefix(dest);

	if (prefix_check && dest_p->prefixlen != match.prefixlen) {
		bgp_dest_unlock_node(dest);
		return CMD_SUCCESS;
	}

	bgp_path_walk_start(&walk, dest);
	while ((pi = bgp_path_walk_next(&walk))) {
		struct bgp_damp_info *bdi = pi->extra ? pi->extra->damp_info : NULL;

		if (!bdi || bdi->lastrecord != BGP_RECORD_UPDATE)
			continue;

		struct bgp_dest *bdi_dest = bdi->dest;
		afi_t bdi_afi = bdi->afi;
		safi_t bdi_safi = bdi->safi;

		/* the free clears the flags the pass reads */
		bgp_damp_info_free(bdi, NULL, 1);
		bgp_damp_path_released(bgp, bdi_dest, pi, bdi_afi, bdi_safi);
	}

	bgp_dest_unlock_node(dest);

	return CMD_SUCCESS;
}

DEFUN (clear_ip_bgp_dampening,
       clear_ip_bgp_dampening_cmd,
       "clear ip bgp dampening",
       CLEAR_STR
       IP_STR
       BGP_STR
       "Clear route flap dampening information\n")
{
	struct bgp *bgp = bgp_clear_damp_instance(vty, NULL);

	if (bgp == NULL)
		return CMD_WARNING;
	bgp_damp_info_clear(bgp, &bgp->damp[AFI_IP][SAFI_UNICAST], AFI_IP, SAFI_UNICAST);
	return CMD_SUCCESS;
}

DEFUN (clear_ip_bgp_dampening_prefix,
       clear_ip_bgp_dampening_prefix_cmd,
       "clear ip bgp dampening A.B.C.D/M",
       CLEAR_STR
       IP_STR
       BGP_STR
       "Clear route flap dampening information\n"
       "IPv4 prefix\n")
{
	int idx_ipv4_prefixlen = 4;
	return bgp_clear_damp_route(vty, NULL, argv[idx_ipv4_prefixlen]->arg, AFI_IP, SAFI_UNICAST,
				    1);
}

DEFUN (clear_ip_bgp_dampening_address,
       clear_ip_bgp_dampening_address_cmd,
       "clear ip bgp dampening A.B.C.D",
       CLEAR_STR
       IP_STR
       BGP_STR
       "Clear route flap dampening information\n"
       "Network to clear damping information\n")
{
	int idx_ipv4 = 4;
	return bgp_clear_damp_route(vty, NULL, argv[idx_ipv4]->arg, AFI_IP, SAFI_UNICAST, 0);
}

DEFUN (clear_ip_bgp_dampening_address_mask,
       clear_ip_bgp_dampening_address_mask_cmd,
       "clear ip bgp dampening A.B.C.D A.B.C.D",
       CLEAR_STR
       IP_STR
       BGP_STR
       "Clear route flap dampening information\n"
       "Network to clear damping information\n"
       "Network mask\n")
{
	int idx_ipv4 = 4;
	int idx_ipv4_2 = 5;
	int ret;
	char prefix_str[BUFSIZ];

	ret = netmask_str2prefix_str(argv[idx_ipv4]->arg, argv[idx_ipv4_2]->arg,
				     prefix_str, sizeof(prefix_str));
	if (!ret) {
		vty_out(vty, "%% Inconsistent address and mask\n");
		return CMD_WARNING;
	}

	return bgp_clear_damp_route(vty, NULL, prefix_str, AFI_IP, SAFI_UNICAST, 1);
}

static void show_bgp_connectionhash_entry(struct hash_bucket *bucket, void *arg)
{
	struct vty *vty = arg;
	struct peer_connection *connection = bucket->data;
	struct peer *peer = connection->peer;

	vty_out(vty, "\tPeer: %s %pSU\n", peer->host, &peer->connection->su);
}

DEFUN (show_bgp_listeners,
       show_bgp_listeners_cmd,
       "show bgp listeners",
       SHOW_STR
       BGP_STR
       "Display Listen Sockets and who created them\n")
{
	bgp_dump_listener_info(vty);

	return CMD_SUCCESS;
}

DEFUN (show_bgp_peerhash,
       show_bgp_peerhash_cmd,
       "show bgp peerhash",
       SHOW_STR
       BGP_STR
       "Display information about the BGP peerhash\n")
{
       struct list *instances = bm->bgp;
       struct listnode *node;
       struct bgp *bgp;

       for (ALL_LIST_ELEMENTS_RO(instances, node, bgp)) {
	       vty_out(vty, "BGP: %s\n", bgp->name_pretty);
	       hash_iterate(bgp->connectionhash, show_bgp_connectionhash_entry, vty);
       }

       return CMD_SUCCESS;
}

/* also used for encap safi */
static void bgp_config_write_network_vpn(struct vty *vty, struct bgp *bgp,
					 afi_t afi, safi_t safi)
{
	struct bgp_rd_iter rd_it;
	struct bgp_dest *dest;
	struct bgp_table *table;
	const struct prefix *p;
	struct bgp_static *bgp_static;
	mpls_label_t label;

	/* Network configuration. */
	for (table = bgp_rd_first(&rd_it, bgp->static_routes[afi][safi]); table;
	     table = bgp_rd_next(&rd_it)) {
		for (dest = bgp_table_top(table); dest;
		     dest = bgp_route_next(dest)) {
			bgp_static = bgp_dest_get_bgp_static_info(dest);
			if (bgp_static == NULL)
				continue;

			p = bgp_dest_get_prefix(dest);

			/* "network" configuration display.  */
			label = decode_label(&bgp_static->label);

			vty_out(vty, "  network %pFX rd %s", p,
				bgp_static->prd_pretty);
			if (safi == SAFI_MPLS_VPN)
				vty_out(vty, " label %u", label);

			if (bgp_static->rmap.name)
				vty_out(vty, " route-map %s",
					bgp_static->rmap.name);

			if (bgp_static->backdoor)
				vty_out(vty, " backdoor");

			vty_out(vty, "\n");
		}
	}
}

static void bgp_config_write_network_evpn(struct vty *vty, struct bgp *bgp,
					  afi_t afi, safi_t safi)
{
	struct bgp_rd_iter rd_it;
	struct bgp_dest *dest;
	struct bgp_table *table;
	const struct prefix *p;
	struct bgp_static *bgp_static;
	char buf[PREFIX_STRLEN * 2];
	char buf2[SU_ADDRSTRLEN];
	char esi_buf[ESI_STR_LEN];

	/* Network configuration. */
	for (table = bgp_rd_first(&rd_it, bgp->static_routes[afi][safi]); table;
	     table = bgp_rd_next(&rd_it)) {
		for (dest = bgp_table_top(table); dest;
		     dest = bgp_route_next(dest)) {
			bgp_static = bgp_dest_get_bgp_static_info(dest);
			if (bgp_static == NULL)
				continue;

			char *macrouter = NULL;

			if (bgp_static->router_mac)
				macrouter = prefix_mac2str(
					bgp_static->router_mac, NULL, 0);
			if (bgp_static->eth_s_id)
				esi_to_str(bgp_static->eth_s_id,
						esi_buf, sizeof(esi_buf));
			p = bgp_dest_get_prefix(dest);

			/* "network" configuration display.  */
			if (p->u.prefix_evpn.route_type == 5) {
				char local_buf[PREFIX_STRLEN];

				uint8_t family = is_evpn_prefix_ipaddr_v4((
							 struct prefix_evpn *)p)
							 ? AF_INET
							 : AF_INET6;
				inet_ntop(family,
					  &p->u.prefix_evpn.prefix_addr.ip.ip
						   .addr,
					  local_buf, sizeof(local_buf));
				snprintf(buf, sizeof(buf), "%s/%u", local_buf,
					 p->u.prefix_evpn.prefix_addr
						 .ip_prefix_length);
			} else {
				prefix2str(p, buf, sizeof(buf));
			}

			if (bgp_static->gatewayIp.family == AF_INET
			    || bgp_static->gatewayIp.family == AF_INET6)
				inet_ntop(bgp_static->gatewayIp.family,
					  &bgp_static->gatewayIp.u.prefix, buf2,
					  sizeof(buf2));
			vty_out(vty,
				"  network %s rd %s ethtag %u label %u esi %s gwip %s routermac %s\n",
				buf, bgp_static->prd_pretty,
				p->u.prefix_evpn.prefix_addr.eth_tag,
				decode_label(&bgp_static->label), esi_buf, buf2,
				macrouter);

			XFREE(MTYPE_TMP, macrouter);
		}
	}
}

/* Configuration of static route announcement and aggregate
   information. */
void bgp_config_write_network(struct vty *vty, struct bgp *bgp, afi_t afi,
			      safi_t safi)
{
	struct bgp_dest *dest;
	const struct prefix *p;
	struct bgp_static *bgp_static;
	struct bgp_aggregate *bgp_aggregate;

	if ((safi == SAFI_MPLS_VPN) || (safi == SAFI_ENCAP)) {
		bgp_config_write_network_vpn(vty, bgp, afi, safi);
		return;
	}

	if (afi == AFI_L2VPN && safi == SAFI_EVPN) {
		bgp_config_write_network_evpn(vty, bgp, afi, safi);
		return;
	}

	/* Network configuration. */
	for (dest = bgp_table_top(bgp->static_routes[afi][safi]); dest;
	     dest = bgp_route_next(dest)) {
		bgp_static = bgp_dest_get_bgp_static_info(dest);
		if (bgp_static == NULL)
			continue;

		p = bgp_dest_get_prefix(dest);

		vty_out(vty, "  network %pFX", p);

		if (bgp_static->label_index != BGP_INVALID_LABEL_INDEX)
			vty_out(vty, " label-index %u",
				bgp_static->label_index);

		if (bgp_static->rmap.name)
			vty_out(vty, " route-map %s", bgp_static->rmap.name);

		if (bgp_static->backdoor)
			vty_out(vty, " backdoor");

		vty_out(vty, "\n");
	}

	/* Aggregate-address configuration. */
	for (dest = bgp_table_top(bgp->aggregate[afi][safi]); dest;
	     dest = bgp_route_next(dest)) {
		bgp_aggregate = bgp_dest_get_bgp_aggregate_info(dest);
		if (bgp_aggregate == NULL)
			continue;

		p = bgp_dest_get_prefix(dest);

		vty_out(vty, "  aggregate-address %pFX", p);

		if (bgp_aggregate->as_set)
			vty_out(vty, " as-set");

		if (bgp_aggregate->summary_only)
			vty_out(vty, " summary-only");

		if (bgp_aggregate->rmap.name)
			vty_out(vty, " route-map %s", bgp_aggregate->rmap.name);

		if (bgp_aggregate->origin != BGP_ORIGIN_UNSPECIFIED)
			vty_out(vty, " origin %s",
				bgp_origin2str(bgp_aggregate->origin));

		if (bgp_aggregate->match_med)
			vty_out(vty, " matching-MED-only");

		if (bgp_aggregate->suppress_map.name)
			vty_out(vty, " suppress-map %s", bgp_aggregate->suppress_map.name);

		if (bgp_aggregate->upa_enabled) {
			vty_out(vty, " upa");
			if (bgp_aggregate->upa_drop)
				vty_out(vty, " drop");
			if (bgp_aggregate->upa_max_routes > 0)
				vty_out(vty, " max-routes %u", bgp_aggregate->upa_max_routes);
		}

		vty_out(vty, "\n");
	}
}

void bgp_config_write_distance(struct vty *vty, struct bgp *bgp, afi_t afi,
			       safi_t safi)
{
	struct bgp_dest *dest;
	struct bgp_distance *bdistance;

	/* Distance configuration. */
	if (bgp->distance_ebgp[afi][safi] && bgp->distance_ibgp[afi][safi]
	    && bgp->distance_local[afi][safi]
	    && (bgp->distance_ebgp[afi][safi] != ZEBRA_EBGP_DISTANCE_DEFAULT
		|| bgp->distance_ibgp[afi][safi] != ZEBRA_IBGP_DISTANCE_DEFAULT
		|| bgp->distance_local[afi][safi]
			   != ZEBRA_IBGP_DISTANCE_DEFAULT)) {
		vty_out(vty, "  distance bgp %d %d %d\n",
			bgp->distance_ebgp[afi][safi],
			bgp->distance_ibgp[afi][safi],
			bgp->distance_local[afi][safi]);
	}

	for (dest = bgp_table_top(bgp->distance_table[afi][safi]); dest;
	     dest = bgp_route_next(dest)) {
		bdistance = bgp_dest_get_bgp_distance_info(dest);
		if (bdistance != NULL)
			vty_out(vty, "  distance %d %pFX %s\n", bdistance->distance,
				bgp_dest_get_prefix(dest), bdistance->access_list.name ?: "");
	}
}

/* Show UPA routes */
DEFUN(show_bgp_upa, show_bgp_upa_cmd,
      "show bgp [<ipv4|ipv6> [unicast]] upa [A.B.C.D/M|X:X::X:X/M] [json]",
      SHOW_STR BGP_STR IP_STR IPV6_STR
      "Address Family modifier\n"
      "UPA (Unreachable Prefix Announcement) routes\n"
      "IPv4 prefix\n"
      "IPv6 prefix\n" JSON_STR)
{
	struct bgp *bgp;
	afi_t afi = AFI_IP;
	safi_t safi = SAFI_UNICAST;
	struct prefix prefix;
	bool use_json = false;
	json_object *json = NULL;
	int idx = 0;

	bgp = bgp_get_default();
	if (!bgp) {
		vty_out(vty, "No BGP process is configured\n");
		return CMD_WARNING;
	}

	if (argv_find(argv, argc, "ipv4", &idx))
		afi = AFI_IP;
	else if (argv_find(argv, argc, "ipv6", &idx))
		afi = AFI_IP6;

	memset(&prefix, 0, sizeof(prefix));
	bool prefix_specified = false;

	if (argv_find(argv, argc, "A.B.C.D/M", &idx) || argv_find(argv, argc, "X:X::X:X/M", &idx)) {
		if (str2prefix(argv[idx]->arg, &prefix) == 0) {
			vty_out(vty, "%% Malformed prefix\n");
			return CMD_WARNING;
		}
		prefix_specified = true;
	}

	use_json = argv_find(argv, argc, "json", &idx);
	if (use_json)
		json = json_object_new_object();

	struct bgp_table *table = bgp->rib[afi][safi];
	struct bgp_dest *dest;
	struct bgp_path_info *pi;
	uint32_t count = 0;
	json_object *json_routes = NULL;

	if (use_json)
		json_routes = json_object_new_array();
	else {
		vty_out(vty, "BGP UPA routes for %s/%s:\n", afi2str(afi), safi2str(safi));
		if (prefix_specified)
			vty_out(vty, "Filter: %pFX\n", &prefix);
		vty_out(vty, "   Network            Next Hop         Metric LocPrf Weight Path\n");
	}

	if (table) {
		for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest)) {
			const struct prefix *p = bgp_dest_get_prefix(dest);

			if (prefix_specified && !prefix_match(&prefix, p))
				continue;

			for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
				if (!bgp_path_is_upa(pi))
					continue;

				count++;
				if (use_json) {
					json_object *json_route = json_object_new_object();

					json_object_string_addf(json_route, "network", "%pFX", p);
					json_object_string_addf(json_route, "nextHop", "%pI4",
								&pi->attr->nexthop);
					json_object_array_add(json_routes, json_route);
				} else {
					vty_out(vty, "*> %-18pFX", p);
					vty_out(vty, "%-16pI4", &pi->attr->nexthop);
					if (pi->attr->flag &
					    ATTR_FLAG_BIT(BGP_ATTR_MULTI_EXIT_DISC))
						vty_out(vty, "%10u", pi->attr->med);
					else
						vty_out(vty, "          ");
					if (pi->attr->flag & ATTR_FLAG_BIT(BGP_ATTR_LOCAL_PREF))
						vty_out(vty, " %7u", pi->attr->local_pref);
					else
						vty_out(vty, "        ");
					vty_out(vty, " %6u", pi->attr->weight);
					vty_out(vty, " UPA\n");
				}
			}
		}
	}

	if (use_json) {
		json_object_int_add(json, "totalUpaRoutes", count);
		json_object_object_add(json, "routes", json_routes);
		vty_json(vty, json);
	} else {
		vty_out(vty, "\nTotal UPA routes: %u\n", count);
	}

	return CMD_SUCCESS;
}

DEFUN(show_bgp_upa_statistics, show_bgp_upa_statistics_cmd,
      "show bgp [<ipv4|ipv6> [unicast]] upa statistics [json]",
      SHOW_STR BGP_STR IP_STR IPV6_STR
      "Address Family modifier\n"
      "UPA (Unreachable Prefix Announcement)\n"
      "Statistics\n" JSON_STR)
{
	struct bgp *bgp;
	afi_t afi = AFI_IP;
	safi_t safi = SAFI_UNICAST;
	bool use_json = false;
	json_object *json = NULL;
	int idx = 0;

	bgp = bgp_get_default();
	if (!bgp) {
		vty_out(vty, "No BGP process is configured\n");
		return CMD_WARNING;
	}

	if (argv_find(argv, argc, "ipv4", &idx))
		afi = AFI_IP;
	else if (argv_find(argv, argc, "ipv6", &idx))
		afi = AFI_IP6;

	use_json = argv_find(argv, argc, "json", &idx);
	if (use_json)
		json = json_object_new_object();

	struct bgp_table *table = bgp->rib[afi][safi];
	struct bgp_dest *dest;
	struct bgp_path_info *pi;
	uint32_t total_upa_routes = 0;

	if (table) {
		for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest))
			for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
				if (bgp_path_is_upa(pi))
					total_upa_routes++;
	}

	bool global_enabled = bgp->upa_enabled[afi][safi];
	uint32_t max_routes = bgp->upa_max_routes[afi][safi];
	bool d_bit = bgp->upa_drop[afi][safi];
	uint32_t tracked_count = bgp->upa_routes[afi][safi].hh.count;

	if (use_json) {
		json_object_boolean_add(json, "globalUpaEnabled", global_enabled);
		json_object_int_add(json, "activeUpaRoutes", total_upa_routes);
		json_object_int_add(json, "globalTrackedRoutes", tracked_count);
		json_object_int_add(json, "maxRoutesLimit", max_routes ? max_routes : 0);
		json_object_boolean_add(json, "dropBitEnabled", d_bit);
		vty_json(vty, json);
	} else {
		vty_out(vty, "UPA Statistics for AFI %s, SAFI %s:\n\n",
			afi == AFI_IP ? "IPv4" : "IPv6",
			"unicast");
		vty_out(vty, "  Global UPA originate-all:      %s\n",
			global_enabled ? "Enabled" : "Disabled");
		vty_out(vty, "  Active UPA routes:             %u\n", total_upa_routes);
		vty_out(vty, "  Global tracked routes:         %u\n", tracked_count);
		vty_out(vty, "  Max-routes limit:              %s\n",
			max_routes ? "limited" : "unlimited");
		vty_out(vty, "  D-bit (drop) enabled:          %s\n", d_bit ? "Yes" : "No");
	}

	return CMD_SUCCESS;
}

/* Show aggregate-address configuration including UPA fields */
DEFUN(show_bgp_aggregate, show_bgp_aggregate_cmd,
      "show bgp [<ipv4|ipv6> [unicast]] aggregate [A.B.C.D/M|X:X::X:X/M] [json]",
      SHOW_STR BGP_STR IP_STR IPV6_STR
      "Address Family modifier\n"
      "Show aggregate-address configuration\n"
      "IPv4 aggregate prefix to filter\n"
      "IPv6 aggregate prefix to filter\n"
      JSON_STR)
{
	struct bgp *bgp;
	struct bgp_dest *dest;
	struct bgp_aggregate *aggregate;
	const struct prefix *p;
	afi_t afi = AFI_IP;
	safi_t safi = SAFI_UNICAST;
	bool use_json = false;
	bool filter = false;
	struct prefix match;
	json_object *json_aggrs = NULL;
	int idx = 0;

	bgp = bgp_get_default();
	if (!bgp) {
		vty_out(vty, "No BGP process is configured\n");
		return CMD_WARNING;
	}

	if (argv_find(argv, argc, "ipv6", &idx))
		afi = AFI_IP6;
	else if (argv_find(argv, argc, "ipv4", &idx))
		afi = AFI_IP;

	idx = 0;
	use_json = argv_find(argv, argc, "json", &idx);

	/* Optional prefix filter */
	idx = 0;
	if (argv_find(argv, argc, "A.B.C.D/M", &idx) || argv_find(argv, argc, "X:X::X:X/M", &idx)) {
		if (str2prefix(argv[idx]->arg, &match)) {
			filter = true;
			if (match.family == AF_INET6)
				afi = AFI_IP6;
		} else {
			vty_out(vty, "Invalid prefix: %s\n", argv[idx]->arg);
			return CMD_WARNING;
		}
	}

	if (use_json)
		json_aggrs = json_object_new_object();

	for (dest = bgp_table_top(bgp->aggregate[afi][safi]); dest; dest = bgp_route_next(dest)) {
		aggregate = bgp_dest_get_bgp_aggregate_info(dest);
		if (aggregate == NULL)
			continue;

		p = bgp_dest_get_prefix(dest);

		if (filter && !prefix_same(p, &match))
			continue;

		if (use_json) {
			char pbuf[PREFIX2STR_BUFFER];
			json_object *entry = json_object_new_object();

			prefix2str(p, pbuf, sizeof(pbuf));
			json_object_boolean_add(entry, "asSet", aggregate->as_set);
			json_object_boolean_add(entry, "summaryOnly", aggregate->summary_only);
			json_object_boolean_add(entry, "upaEnabled", aggregate->upa_enabled);
			json_object_boolean_add(entry, "upaDrop", aggregate->upa_drop);
			json_object_int_add(entry, "upaMaxRoutes", aggregate->upa_max_routes);
			json_object_object_add(json_aggrs, pbuf, entry);
		} else {
			vty_out(vty, "Aggregate: %pFX\n", p);
			if (aggregate->as_set)
				vty_out(vty, "  AS-set: yes\n");
			if (aggregate->summary_only)
				vty_out(vty, "  Summary-only: yes\n");
			vty_out(vty, "  UPA enabled: %s\n", aggregate->upa_enabled ? "yes" : "no");
			if (aggregate->upa_enabled) {
				vty_out(vty, "  UPA drop (D-bit): %s\n",
					aggregate->upa_drop ? "yes" : "no");
				if (aggregate->upa_max_routes > 0)
					vty_out(vty, "  UPA max-routes: %u\n",
						aggregate->upa_max_routes);
			}
			vty_out(vty, "\n");
		}
	}

	if (use_json)
		vty_json(vty, json_aggrs);

	return CMD_SUCCESS;
}

/* Allocate routing table structure and install commands. */
void bgp_route_init(void)
{
	bgp_copy_vty_init();
	install_element(VIEW_NODE, &show_ip_bgp_instance_all_cmd);
	install_element(VIEW_NODE, &show_ip_bgp_afi_safi_statistics_cmd);
	install_element(VIEW_NODE, &show_ip_bgp_l2vpn_evpn_statistics_cmd);
	install_element(VIEW_NODE, &show_ip_bgp_dampening_params_cmd);
	install_element(VIEW_NODE, &show_ip_bgp_cmd);
	install_element(VIEW_NODE, &show_ip_bgp_route_cmd);
	install_element(VIEW_NODE, &show_ip_bgp_regexp_cmd);
	install_element(VIEW_NODE, &show_ip_bgp_statistics_all_cmd);

	install_element(VIEW_NODE,
			&show_ip_bgp_instance_neighbor_advertised_route_cmd);
	install_element(VIEW_NODE,
			&show_ip_bgp_instance_neighbor_bestpath_route_cmd);
	install_element(VIEW_NODE, &show_ip_bgp_neighbor_routes_cmd);
	install_element(VIEW_NODE,
			&show_ip_bgp_neighbor_received_prefix_filter_cmd);
#ifdef KEEP_OLD_VPN_COMMANDS
	install_element(VIEW_NODE, &show_ip_bgp_vpn_all_route_prefix_cmd);
#endif /* KEEP_OLD_VPN_COMMANDS */
	install_element(VIEW_NODE, &show_bgp_afi_vpn_rd_route_cmd);
	install_element(VIEW_NODE,
			&show_bgp_l2vpn_evpn_route_prefix_cmd);
	install_element(VIEW_NODE, &show_bgp_ls_cmd);

	/* BGP dampening clear commands */
	install_element(ENABLE_NODE, &clear_ip_bgp_dampening_cmd);
	install_element(ENABLE_NODE, &clear_ip_bgp_dampening_prefix_cmd);

	install_element(ENABLE_NODE, &clear_ip_bgp_dampening_address_cmd);
	install_element(ENABLE_NODE, &clear_ip_bgp_dampening_address_mask_cmd);

	/* prefix count */
	install_element(ENABLE_NODE,
			&show_ip_bgp_instance_neighbor_prefix_counts_cmd);
#ifdef KEEP_OLD_VPN_COMMANDS
	install_element(ENABLE_NODE,
			&show_ip_bgp_vpn_neighbor_prefix_counts_cmd);
#endif /* KEEP_OLD_VPN_COMMANDS */

	/* Large Communities */
	install_element(VIEW_NODE, &show_ip_bgp_large_community_list_cmd);
	install_element(VIEW_NODE, &show_ip_bgp_large_community_cmd);

	/* BGP Link-State */
	install_element(VIEW_NODE, &show_bgp_link_state_route_cmd);

	/* show bgp vrf <afi> <safi> detailed */
	install_element(VIEW_NODE,
			&show_ip_bgp_vrf_afi_safi_routes_detailed_cmd);

	install_element(VIEW_NODE, &show_bgp_listeners_cmd);
	install_element(VIEW_NODE, &show_bgp_peerhash_cmd);
	install_element(VIEW_NODE, &show_bgp_upa_cmd);
	install_element(VIEW_NODE, &show_bgp_upa_statistics_cmd);
	install_element(VIEW_NODE, &show_bgp_aggregate_cmd);
}

/* Nothing of the process left to free: the distance tables are the instances'. */
void bgp_route_finish(void)
{
}
