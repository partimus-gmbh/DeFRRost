// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra neighbor table management
 *
 * Copyright (C) 2021 Nvidia
 * Anuradha Karuppiah
 */

#include <zebra.h>

#include "command.h"
#include "hash.h"
#include "if.h"
#include "lib/json.h"
#include "jhash.h"
#include "linklist.h"
#include "log.h"
#include "memory.h"
#include "prefix.h"
#include "stream.h"
#include "table.h"

#include "zebra/zebra_router.h"
#include "zebra/debug.h"
#include "zebra/interface.h"
#include "zebra/rib.h"
#include "zebra/rt.h"
#include "zebra/zebra_errors.h"
#include "zebra/interface.h"
#include "zebra/zebra_neigh.h"
#include "zebra/zebra_evpn_neigh_wire.h"
#include "zebra/zebra_pbr.h"
#include "zebra/zebra_vxlan_if.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zebra_evpn_fdb_wire.h"
#include "zebra/zapi_msg.h"
#include "zebra/zebra_services.h"

DEFINE_MTYPE_STATIC(ZEBRA, ZNEIGH_INFO, "Zebra neigh table");
DEFINE_MTYPE_STATIC(ZEBRA, ZNEIGH_ENT, "Zebra neigh entry");

#define ZEBRA_NUD_VALID	      0xDE
#define ZEBRA_NUD_INCOMPLETE  0x01
#define ZEBRA_NUD_REACHABLE   0x02
#define ZEBRA_NUD_STALE	      0x04
#define ZEBRA_NUD_DELAY	      0x08
#define ZEBRA_NUD_PROBE	      0x10
#define ZEBRA_NUD_FAILED      0x20
#define ZEBRA_NUD_NOARP	      0x40
#define ZEBRA_NUD_PERMANENT   0x80
#define ZEBRA_NUD_NONE	      0x00
/* the kernel's ndm_flags of a row of a device's own table (NTF_SELF) */
#define ZEBRA_NTF_SELF 0x02

#define ZEBRA_NTF_EXT_LEARNED 0x10

static const char ipv4_ll_buf[16] = "169.254.0.1";
static void zebra_neigh_macfdb_update(struct zebra_dplane_ctx *ctx);
static void zebra_neigh_ipaddr_update(struct zebra_dplane_ctx *ctx);

static const char *zebra_neigh_state2str(uint32_t state, char *buf, size_t buflen)
{
	uint32_t len;

	len = snprintf(buf, buflen, "%s%s%s%s%s%s%s%s",
		       CHECK_FLAG(state, ZEBRA_NUD_INCOMPLETE) ? "INCOMPLETE " : "",
		       CHECK_FLAG(state, ZEBRA_NUD_REACHABLE) ? "REACHABLE " : "",
		       CHECK_FLAG(state, ZEBRA_NUD_STALE) ? "STALE " : "",
		       CHECK_FLAG(state, ZEBRA_NUD_NOARP) ? "NOARP " : "",
		       CHECK_FLAG(state, ZEBRA_NUD_PROBE) ? "PROBE " : "",
		       CHECK_FLAG(state, ZEBRA_NUD_DELAY) ? "DELAY " : "",
		       CHECK_FLAG(state, ZEBRA_NUD_PERMANENT) ? "PERMANENT " : "",
		       CHECK_FLAG(state, ZEBRA_NUD_FAILED) ? "FAILED " : "");

	if (len == 0)
		return buf;
	/*
	 * Let's kill the final space as it makes json output
	 * look funny
	 */
	buf[len - 1] = '\0';
	return buf;
}

static int zebra_neigh_rb_cmp(const struct zebra_neigh_ent *n1,
			      const struct zebra_neigh_ent *n2)
{
	if (n1->ifindex < n2->ifindex)
		return -1;

	if (n1->ifindex > n2->ifindex)
		return 1;

	if (n1->ip.ipa_type < n2->ip.ipa_type)
		return -1;

	if (n1->ip.ipa_type > n2->ip.ipa_type)
		return 1;

	if (n1->ip.ipa_type == AF_INET) {
		if (n1->ip.ipaddr_v4.s_addr < n2->ip.ipaddr_v4.s_addr)
			return -1;

		if (n1->ip.ipaddr_v4.s_addr > n2->ip.ipaddr_v4.s_addr)
			return 1;

		return 0;
	}

	return memcmp(&n1->ip.ipaddr_v6, &n2->ip.ipaddr_v6, IPV6_MAX_BYTELEN);
}
RB_GENERATE(zebra_neigh_rb_head, zebra_neigh_ent, rb_node, zebra_neigh_rb_cmp);

static struct zebra_neigh_ent *zebra_neigh_find(ifindex_t ifindex, struct ipaddr *ip)
{
	struct zebra_neigh_ent tmp;

	tmp.ifindex = ifindex;
	memcpy(&tmp.ip, ip, sizeof(*ip));
	return RB_FIND(zebra_neigh_rb_head, &zneigh_info->neigh_rb_tree, &tmp);
}

static struct zebra_neigh_ent *zebra_neigh_new(ifindex_t ifindex, struct ipaddr *ip,
					       struct ethaddr *mac, uint32_t ndm_state)
{
	struct zebra_neigh_ent *n;

	n = XCALLOC(MTYPE_ZNEIGH_ENT, sizeof(struct zebra_neigh_ent));

	memcpy(&n->ip, ip, sizeof(*ip));
	n->ifindex = ifindex;
	if (mac) {
		memcpy(&n->mac, mac, sizeof(*mac));
		SET_FLAG(n->flags, ZEBRA_NEIGH_ENT_ACTIVE);
	}

	n->neigh_state = ndm_state;
	/* Add to rb_tree */
	if (RB_INSERT(zebra_neigh_rb_head, &zneigh_info->neigh_rb_tree, n)) {
		XFREE(MTYPE_ZNEIGH_ENT, n);
		return NULL;
	}

	/* Initialise the pbr rule list */
	n->pbr_rule_list = list_new();
	listset_app_node_mem(n->pbr_rule_list);

	if (IS_ZEBRA_DEBUG_NEIGH) {
		char state_buf[180];

		zlog_debug("zebra neigh new if %d %pIA %pEA %s", n->ifindex, &n->ip, &n->mac,
			   zebra_neigh_state2str(n->neigh_state, state_buf, sizeof(state_buf)));
	}

	return n;
}

static void zebra_neigh_pbr_rules_update(struct zebra_neigh_ent *n)
{
	struct zebra_pbr_rule *rule;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(n->pbr_rule_list, node, rule))
		dplane_pbr_rule_update(rule, rule);
}

static void zebra_neigh_free(struct zebra_neigh_ent *n)
{
	if (listcount(n->pbr_rule_list)) {
		/* if rules are still using the neigh mark it as inactive and
		 * update the dataplane
		 */
		UNSET_FLAG(n->flags, ZEBRA_NEIGH_ENT_ACTIVE);
		memset(&n->mac, 0, sizeof(n->mac));
		zebra_neigh_pbr_rules_update(n);
		return;
	}
	if (IS_ZEBRA_DEBUG_NEIGH)
		zlog_debug("zebra neigh free if %d %pIA %pEA", n->ifindex,
			   &n->ip, &n->mac);

	/* cleanup resources maintained against the neigh */
	list_delete(&n->pbr_rule_list);

	RB_REMOVE(zebra_neigh_rb_head, &zneigh_info->neigh_rb_tree, n);

	XFREE(MTYPE_ZNEIGH_ENT, n);
}

/* kernel neigh del */
void zebra_neigh_del(struct interface *ifp, struct ipaddr *ip)
{
	struct zebra_neigh_ent *n;

	if (IS_ZEBRA_DEBUG_NEIGH)
		zlog_debug("zebra neigh del if %s/%d %pIA", ifp->name,
			   ifp->ifindex, ip);

	n = zebra_neigh_find(ifp->ifindex, ip);
	if (!n)
		return;
	zebra_neigh_free(n);
}

/* kernel neigh delete all for a given interface */
void zebra_neigh_del_all(struct interface *ifp)
{
	struct zebra_neigh_ent *n, *next;
	struct zebra_neigh_ent lookup = {};

	if (IS_ZEBRA_DEBUG_NEIGH)
		zlog_debug("zebra neigh delete all for interface %s/%d",
			   ifp->name, ifp->ifindex);

	/* The tree is ordered on ifindex first, so this interface's
	 * entries are contiguous. Seek to the first one and stop at the end of
	 * the run rather than walking the whole tree.
	 */
	lookup.ifindex = ifp->ifindex;

	for (n = RB_NFIND(zebra_neigh_rb_head, &zneigh_info->neigh_rb_tree, &lookup);
	     n && n->ifindex == ifp->ifindex; n = next) {
		/* zebra_neigh_free() may remove n from the tree */
		next = RB_NEXT(zebra_neigh_rb_head, n);
		zebra_neigh_free(n);
	}
}

/* kernel neigh add */
void zebra_neigh_add(struct interface *ifp, struct ipaddr *ip, struct ethaddr *mac,
		     uint16_t ndm_state)
{
	struct zebra_neigh_ent *n;

	if (IS_ZEBRA_DEBUG_NEIGH) {
		char state_buf[180];

		zlog_debug("zebra neigh add if %s/%d %pIA %pEA %s %u", ifp->name, ifp->ifindex, ip,
			   mac, zebra_neigh_state2str(ndm_state, state_buf, sizeof(state_buf)),
			   ndm_state);
	}

	n = zebra_neigh_find(ifp->ifindex, ip);
	if (n) {
		n->neigh_state = ndm_state;

		if (!memcmp(&n->mac, mac, sizeof(*mac)))
			return;

		memcpy(&n->mac, mac, sizeof(*mac));
		SET_FLAG(n->flags, ZEBRA_NEIGH_ENT_ACTIVE);

		/* update rules linked to the neigh */
		zebra_neigh_pbr_rules_update(n);
	} else {
		zebra_neigh_new(ifp->ifindex, ip, mac, ndm_state);
	}
}

void zebra_neigh_deref(struct zebra_pbr_rule *rule)
{
	struct zebra_neigh_ent *n = rule->action.neigh;

	if (IS_ZEBRA_DEBUG_NEIGH)
		zlog_debug("zebra neigh deref if %d %pIA by pbr rule %u",
			   n->ifindex, &n->ip, rule->rule.seq);

	rule->action.neigh = NULL;
	/* remove rule from the list and free if it is inactive */
	list_delete_node(n->pbr_rule_list, &rule->action.neigh_listnode);
	if (!CHECK_FLAG(n->flags, ZEBRA_NEIGH_ENT_ACTIVE))
		zebra_neigh_free(n);
}

void zebra_neigh_ref(int ifindex, struct ipaddr *ip, struct zebra_pbr_rule *rule)
{
	struct zebra_neigh_ent *n;

	if (IS_ZEBRA_DEBUG_NEIGH)
		zlog_debug("zebra neigh ref if %d %pIA by pbr rule %u", ifindex,
			   ip, rule->rule.seq);

	n = zebra_neigh_find(ifindex, ip);
	if (!n)
		n = zebra_neigh_new(ifindex, ip, NULL, 0);

	/* link the pbr entry to the neigh */
	if (rule->action.neigh == n)
		return;

	if (rule->action.neigh)
		zebra_neigh_deref(rule);

	rule->action.neigh = n;
	listnode_init(&rule->action.neigh_listnode, rule);
	listnode_add(n->pbr_rule_list, &rule->action.neigh_listnode);
}

static void zebra_neigh_show_one(struct vty *vty, struct zebra_neigh_ent *n,
				 json_object *json_neigh)
{
	char mac_buf[ETHER_ADDR_STRLEN];
	char ip_buf[INET6_ADDRSTRLEN];
	char state_buf[180];
	struct interface *ifp;

	ifp = if_lookup_by_index_per_ns(zebra_ns_get(), n->ifindex);
	ipaddr2str(&n->ip, ip_buf, sizeof(ip_buf));
	prefix_mac2str(&n->mac, mac_buf, sizeof(mac_buf));

	if (json_neigh) {
		json_object_string_add(json_neigh, "interface", ifp ? ifp->name : "-");
		json_object_string_add(json_neigh, "neighbor", ip_buf);
		json_object_string_add(json_neigh, "mac", mac_buf);
		json_object_int_add(json_neigh, "ruleCount", listcount(n->pbr_rule_list));
		zebra_neigh_state2str(n->neigh_state, state_buf, sizeof(state_buf));
		json_object_string_add(json_neigh, "state", state_buf);
	} else {
		vty_out(vty, "%-20s %-30s %-18s %-10u %-40s\n", ifp ? ifp->name : "-", ip_buf,
			mac_buf, listcount(n->pbr_rule_list),
			zebra_neigh_state2str(n->neigh_state, state_buf, sizeof(state_buf)));
	}
}

void zebra_neigh_show(struct vty *vty, enum ipaddr_type_t afi, bool use_json)
{
	struct zebra_neigh_ent *n;
	json_object *json = NULL;
	json_object *json_neighbors = NULL;

	if (use_json) {
		json = json_object_new_object();
		json_neighbors = json_object_new_array();
	}

	if (!use_json)
		vty_out(vty, "%-20s %-30s %-18s %-10s %-40s\n", "Interface", "Neighbor", "MAC",
			"#Rules", "State");

	RB_FOREACH (n, zebra_neigh_rb_head, &zneigh_info->neigh_rb_tree) {
		if (afi != AF_UNSPEC && n->ip.ipa_type != afi)
			continue;
		if (use_json) {
			json_object *json_neigh = json_object_new_object();

			zebra_neigh_show_one(vty, n, json_neigh);
			json_object_array_add(json_neighbors, json_neigh);
		} else {
			zebra_neigh_show_one(vty, n, NULL);
		}
	}

	if (use_json) {
		json_object_object_add(json, "neighbors", json_neighbors);
		vty_json(vty, json);
	}
}

void zebra_neigh_init(void)
{
	zneigh_info = XCALLOC(MTYPE_ZNEIGH_INFO, sizeof(*zrouter.neigh_info));
	RB_INIT(zebra_neigh_rb_head, &zneigh_info->neigh_rb_tree);
}

void zebra_neigh_terminate(void)
{
	struct zebra_neigh_ent *n, *next;

	if (!zrouter.neigh_info)
		return;

	RB_FOREACH_SAFE (n, zebra_neigh_rb_head, &zneigh_info->neigh_rb_tree,
			 next)
		zebra_neigh_free(n);
	XFREE(MTYPE_ZNEIGH_INFO, zneigh_info);
}

/*
 * In the event the kernel deletes ipv4 link-local neighbor entries created for
 * 5549 support, re-install them.
 */
static void zebra_neigh_handle_5549(uint32_t ndm_family, uint32_t ndm_state, struct zebra_if *zif,
				    struct interface *ifp, struct ipaddr *ip, bool handle_failed)
{
	if (ndm_family != AF_INET)
		return;

	if (!zif->v6_2_v4_ll_neigh_entry)
		return;

	struct in_addr ipv4_ll;

	inet_pton(AF_INET, ipv4_ll_buf, &ipv4_ll);

	if (ipv4_ll.s_addr != ip->ip._v4_addr.s_addr)
		return;

	if (handle_failed && ndm_state & ZEBRA_NUD_FAILED) {
		zlog_info("Neighbor Entry for %s has entered a failed state, not reinstalling",
			  ifp->name);
		return;
	}

	if_nbr_ipv6ll_to_ipv4ll_neigh_update(ifp, &zif->v6_2_v4_ll_addr6, true);
}

/* Is vni mcast group */
static bool is_mac_vni_mcast_group(struct ethaddr *mac, vni_t vni,
				   const struct ipaddr *grp_addr)
{
	if (!vni)
		return false;

	if (!is_zero_mac(mac))
		return false;

	return ipaddr_is_mcast(grp_addr);
}

static int zebra_nbr_entry_state_to_zclient(int nbr_state)
{
	/* an exact match is done between
	 * - zebra neighbor state values: NDM_XXX (see in linux/neighbour.h)
	 * - zclient neighbor state values: ZEBRA_NEIGH_STATE_XXX
	 *  (see in lib/zclient.h)
	 */
	return nbr_state;
}

void zebra_neigh_dplane_update(struct zebra_dplane_ctx *ctx)
{
	enum dplane_op_e op = dplane_ctx_get_op(ctx);


	if (op == DPLANE_OP_NEIGH_IP_DELETE || op == DPLANE_OP_NEIGH_IP_INSTALL ||
	    op == DPLANE_OP_NEIGH_DISCOVER) {
		if (dplane_ctx_get_status(ctx) != ZEBRA_DPLANE_REQUEST_QUEUED)
			/* ctx comes from the dataplane pthread in response to a request,
			 * not from an externally received dataplane notification.
			 */
			return;
		zebra_neigh_ipaddr_update(ctx);
	} else if (op == DPLANE_OP_NEIGH_INSTALL || op == DPLANE_OP_NEIGH_DELETE ||
		   op == DPLANE_OP_NEIGH_UPDATE) {
		zebra_neigh_macfdb_update(ctx);
	}
}

static void zebra_neigh_ipaddr_update(struct zebra_dplane_ctx *ctx)
{
	enum dplane_op_e op;
	struct ipaddr ip;
	int32_t ndm_ifindex;
	struct interface *ifp;
	struct zebra_if *zif;
	uint16_t ndm_state;
	uint32_t ndm_family;
	int l2_len;
	union sockunion link_layer_ipv4;
	struct interface *link_if;
	struct ethaddr mac;
	const struct zneigh_row *row;
	static const struct zneigh_row none;
	int cmd = -1;

	op = dplane_ctx_get_op(ctx);
	ip = *dplane_ctx_neigh_get_ipaddr(ctx);
	ndm_ifindex = dplane_ctx_get_ifindex(ctx);

	/* The interface should exist. */
	ifp = if_lookup_by_index_per_ns(zebra_ns_get(), ndm_ifindex);
	if (!ifp || !ifp->info)
		return;

	zif = (struct zebra_if *)ifp->info;

	ndm_state = dplane_ctx_neigh_get_ndm_state(ctx);
	ndm_family = dplane_ctx_neigh_get_ndm_family(ctx);

	/* if kernel deletes our rfc5549 neighbor entry, re-install it */
	if (op == DPLANE_OP_NEIGH_IP_DELETE && (ndm_state & ZEBRA_NUD_PERMANENT)) {
		zebra_neigh_handle_5549(ndm_family, ndm_state, zif, ifp, &ip, false);
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("    Neighbor Entry received is a 5549 entry, finished");
		return;
	}

	/* if kernel marks our rfc5549 neighbor entry invalid, re-install it */
	if (op == DPLANE_OP_NEIGH_IP_INSTALL && !(ndm_state & ZEBRA_NUD_VALID))
		zebra_neigh_handle_5549(ndm_family, ndm_state, zif, ifp, &ip, true);

	if (op == DPLANE_OP_NEIGH_IP_INSTALL)
		cmd = ZEBRA_NEIGH_ADDED;
	else if (op == DPLANE_OP_NEIGH_IP_DELETE)
		cmd = ZEBRA_NEIGH_REMOVED;
	else if (op == DPLANE_OP_NEIGH_DISCOVER)
		cmd = ZEBRA_NEIGH_GET;
	else {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug(
				"    Neighbor Entry received is not a Neighbor IP ADD/DELETE/DISCOVER event, ignoring.");
		return;
	}

	l2_len = dplane_ctx_neigh_get_l2_len(ctx);
	link_layer_ipv4 = dplane_ctx_neigh_get_link_layer_ipv4(ctx);

	zsend_neighbor_notify(cmd, ifp, &ip, zebra_nbr_entry_state_to_zclient(ndm_state),
			      &link_layer_ipv4, l2_len);

	if (op == DPLANE_OP_NEIGH_DISCOVER)
		return;

	/* Clients were notified above. A non-Ethernet LLADDR (e.g. GRE)
	 * cannot be used for the zebra neigh table or EVPN, so stop here.
	 */
	if (op == DPLANE_OP_NEIGH_IP_INSTALL && l2_len && l2_len != ETH_ALEN)
		return;

	/* The neighbor is present on an SVI. From this, we locate the
	 * underlying
	 * bridge because we're only interested in neighbors on a VxLAN bridge.
	 * The bridge is located based on the nature of the SVI:
	 * (a) In the case of a VLAN-aware bridge, the SVI is a L3 VLAN
	 * interface
	 * and is linked to the bridge
	 * (b) In the case of a VLAN-unaware bridge, the SVI is the bridge
	 * interface
	 * itself
	 */
	if (IS_ZEBRA_IF_VLAN(ifp)) {
		link_if = if_lookup_by_index_per_ns(zebra_ns_get(), zif->link_ifindex);
		if (!link_if)
			return;
	} else if (IS_ZEBRA_IF_BRIDGE(ifp))
		link_if = ifp;
	else {
		link_if = NULL;
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug(
				"    Neighbor Entry received is not on a VLAN or a BRIDGE, ignoring");
	}

	if (op == DPLANE_OP_NEIGH_IP_INSTALL) {
		mac = *dplane_ctx_neigh_get_mac(ctx);
		row = dplane_ctx_neigh_get_row(ctx);

		/* If the neighbor state is valid for use, process as an add or
		 * update
		 * else process as a delete.
		 */
		if (ndm_state & ZEBRA_NUD_VALID) {
			/* Add local neighbors to the l3 interface database */
			if (row->whose == ZNEIGH_REMOTE)
				zebra_neigh_del(ifp, &ip);
			else
				zebra_neigh_add(ifp, &ip, &mac, ndm_state);

			if (link_if)
				zneigh_row_heard(ifp, &ip, row,
						 dplane_ctx_neigh_get_local_inactive(ctx));
			return;
		}

		zebra_neigh_del(ifp, &ip);
		if (link_if)
			zneigh_row_heard(ifp, &ip, &none, false);
		return;
	}

	if (IS_ZEBRA_DEBUG_KERNEL)
		zlog_debug("Rx %s family %s IF %s(%u) vrf %s(%u) IP %pIA", dplane_op2str(op),
			   family2str(ndm_family), ifp->name, ndm_ifindex, ifp->vrf->name,
			   ifp->vrf->vrf_id, &ip);

	/* a row that zebra wants comes back by that */
	zebra_neigh_del(ifp, &ip);
	if (link_if)
		zneigh_row_heard(ifp, &ip, &none, false);
}

/*
 * A row of a bridge on a port that is no VXLAN device, or of a port that zebra
 * does not have: port is NULL then. The row itself says which bridge it is
 * about, and with that the one L2 instance and its MAC. The owner of the
 * bridge's rows hears it first, whoever has the port.
 *
 * A host is learned where zebra has the port in that bridge too. Else nothing
 * is lost: the row is older than the port's move, or its own message comes
 * behind the port's. A row that goes ends a host by its own word alone.
 */
static void zebra_neigh_bridge_row(const struct zebra_dplane_ctx *ctx, struct interface *port)
{
	const struct interface *br_if = zfdb_row_bridge(dplane_ctx_mac_get_row(ctx));
	const struct zfdb_br_word word = {
		.read = dplane_ctx_mac_get_of_read(ctx),
		.port = dplane_ctx_get_ifindex(ctx),
		.is_static = dplane_ctx_mac_get_dp_static(ctx),
		.watched = dplane_ctx_mac_get_dp_watched(ctx),
		.inactive = dplane_ctx_mac_get_local_inactive(ctx),
	};
	bool there = dplane_ctx_get_op(ctx) == DPLANE_OP_NEIGH_INSTALL;
	const struct zebra_if *zif = port ? port->info : NULL;
	struct zfdb_br_about about;

	/* a row of the port's own table names no bridge and is no host's */
	if (!br_if)
		return;
	/* an address of the bridge's own port */
	if (there && (dplane_ctx_mac_get_ndm_state(ctx) & ZEBRA_NUD_PERMANENT))
		return;

	about = zfdb_br_about(br_if, dplane_ctx_mac_get_vlan(ctx), dplane_ctx_mac_get_addr(ctx));
	if (!there) {
		if (zfdb_br_row_gone(&about, word.port))
			zebra_vxlan_local_mac_del(&about);
		return;
	}
	if (!zfdb_br_row_heard(&about, &word))
		return;
	if (!zif || zif->brslave_info.br_if != br_if) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("MAC %pEA in VLAN %u of %s is not learned, port %u is not in it here",
				   &about.mac, about.vlan, br_if->name, word.port);
		return;
	}
	zebra_vxlan_local_mac_add_update(&about, port, dplane_ctx_mac_is_sticky(ctx),
					 word.inactive, word.is_static);
}

static void zebra_neigh_macfdb_update(struct zebra_dplane_ctx *ctx)
{
	ifindex_t ndm_ifindex;
	struct interface *ifp;
	bool vni_mcast_grp;
	struct zebra_if *zif;
	struct interface *br_if;
	enum dplane_op_e op;
	ifindex_t vni;
	struct zebra_vxlan_vni *vnip;
	struct ethaddr mac;
	const struct ipaddr *vtep_ip;
	uint32_t nhg_id;
	int dst_present;
	uint16_t ndm_state;

	ndm_ifindex = dplane_ctx_get_ifindex(ctx);
	ifp = if_lookup_by_index_per_ns(zebra_ns_get(), ndm_ifindex);
	op = dplane_ctx_get_op(ctx);

	/*
	 * The bridge's own entry of a MAC (bridge fdb ... dev BRIDGE self
	 * local): the local delivery of an frr-services set's MAC owns it,
	 * EVPN or not. The kernel sends a row of the bridge's forwarding
	 * database without NTF_SELF (and with NDA_MASTER); a dump of the
	 * bridge also lists the device's unicast and multicast address lists
	 * as permanent NTF_SELF rows, which a macvlan above the bridge fills:
	 * those are no entry.
	 */
	if (ifp && ifp->info && IS_ZEBRA_IF_BRIDGE(ifp)) {
		bool present = op == DPLANE_OP_NEIGH_INSTALL &&
			       (dplane_ctx_mac_get_ndm_state(ctx) & ZEBRA_NUD_PERMANENT);

		if (dplane_ctx_mac_get_ndm_flags(ctx) & ZEBRA_NTF_SELF)
			return;
		if (op == DPLANE_OP_NEIGH_INSTALL || op == DPLANE_OP_NEIGH_DELETE)
			zfdb_gw_entry_heard(ifp, dplane_ctx_mac_get_vlan(ctx),
					    dplane_ctx_mac_get_addr(ctx), present);
		return;
	}

	/* We only process macfdb notifications if EVPN is enabled */
	if (!is_evpn_enabled())
		return;

	if (!ifp || !ifp->info || !IS_ZEBRA_IF_VXLAN(ifp)) {
		zebra_neigh_bridge_row(ctx, ifp);
		return;
	}

	/*
	 * A station's row of a VXLAN device, in a bridge or not: whoever wrote
	 * it, no entry follows from it. Flood entries and groups go on below.
	 */
	mac = *dplane_ctx_mac_get_addr(ctx);
	if (!is_zero_mac(&mac) && !is_mcast_mac(&mac)) {
		zfdb_row_heard(ifp, dplane_ctx_mac_get_vni(ctx), dplane_ctx_mac_get_vlan(ctx),
			       &mac, dplane_ctx_mac_get_row(ctx), op == DPLANE_OP_NEIGH_INSTALL);
		return;
	}

	/* The interface should be something we're interested in. */
	if (!IS_ZEBRA_IF_BRIDGE_SLAVE(ifp))
		return;

	zif = (struct zebra_if *)ifp->info;
	br_if = zif->brslave_info.br_if;

	if (br_if == NULL) {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("%s AF_BRIDGE IF %s(%u) brIF %u - no bridge master",
				   dplane_op2str(op), ifp->name, ndm_ifindex,
				   zif->brslave_info.bridge_ifindex);
		return;
	}

	vni = dplane_ctx_mac_get_vni(ctx);

	/* For per vni device, vni comes from device itself */
	if (IS_ZEBRA_VXLAN_IF_VNI(zif)) {
		vnip = zebra_vxlan_if_vni_find(zif, 0);
		vni = vnip->vni;
	}

	vtep_ip = dplane_ctx_mac_get_vtep_ip(ctx);

	/* Check if this is a mcast group update (svd case) */
	vni_mcast_grp = is_mac_vni_mcast_group(&mac, vni, vtep_ip);

	nhg_id = dplane_ctx_mac_get_nhg_id(ctx);
	dst_present = dplane_ctx_mac_get_dst_present(ctx);
	ndm_state = dplane_ctx_mac_get_ndm_state(ctx);

	if (op == DPLANE_OP_NEIGH_INSTALL) {
		/* Drop "permanent" entries. */
		if (!vni_mcast_grp && (ndm_state & ZEBRA_NUD_PERMANENT)) {
			/*
			 * If zebra started gracefully and if this is a HREP
			 * entry, then restore it.
			 */
			if (zrouter.graceful_restart && is_zero_mac(&mac))
				zebra_vxlan_stale_hrep_add(ifp, *vtep_ip, vni);

			if (IS_ZEBRA_DEBUG_KERNEL)
				zlog_debug("        Dropping entry because of ZEBRA_NUD_PERMANENT");
			return;
		}

		if (dst_present && vni_mcast_grp) {
			if (IS_IPADDR_V4(vtep_ip)) {
				zebra_vxlan_if_vni_mcast_group_set(ifp, vni, &vtep_ip->ipaddr_v4,
								   true);
				/* IPV6 mcast is not supported with EVPNv6 */
			} else if (IS_IPADDR_V6(vtep_ip)) {
				if (IS_ZEBRA_DEBUG_KERNEL)
					zlog_debug("%s ifp %s vni %u IPv6 address %pIA is not supported",
						   __func__, ifp->name, vni, vtep_ip);
			}
		}
		return;
	}

	/*
	 * This is a delete notification. With a destination it is a flood
	 * entry, which may have to be added again, or a group's.
	 */
	if (nhg_id)
		return;

	if (dst_present) {
		if (vni_mcast_grp) {
			if (IS_IPADDR_V4(vtep_ip)) {
				zebra_vxlan_if_vni_mcast_group_set(ifp, vni, &vtep_ip->ipaddr_v4,
								   false);
				/* IPV6 mcast is not supported with EVPNv6 */
			} else if (IS_IPADDR_V6(vtep_ip)) {
				if (IS_ZEBRA_DEBUG_KERNEL)
					zlog_debug("%s ifp %s vni %u IPv6 address %pIA is not supported",
						   __func__, ifp->name, vni, vtep_ip);
			}
			return;
		}

		if (is_zero_mac(&mac) && vni) {
			zebra_vxlan_check_readd_vtep(ifp, vni, (struct ipaddr *)vtep_ip);
			return;
		}
		return;
	}
}
