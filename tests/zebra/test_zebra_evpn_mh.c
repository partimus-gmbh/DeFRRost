// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What the dataplane is told of a segment's bridge port, through zebra's own
 * segments: the block of a node that is not the designated forwarder, the
 * peers of the split horizon and the backup group. A change is told once and
 * whole, and what did not change is not told.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <sys/stat.h>

#include <net/if.h>
#include <linux/if.h>
#include <linux/if_bonding.h>
#include <linux/if_link.h>
#include <linux/rtnetlink.h>

#include "lib/command.h"
#include "lib/debug.h"
#include "lib/evpn_lease.h"
#include "lib/frrevent.h"
#include "lib/if.h"
#include "lib/lib_vty.h"
#include "lib/libfrr.h"
#include "lib/netlink_parser.h"
#include "lib/northbound.h"
#include "lib/printfrr.h"
#include "lib/privs.h"
#include "lib/vrf.h"
#include "lib/vty.h"
#include "lib/yang.h"

#include "zebra/interface.h"
#include "zebra/kernel_netlink.h"
#include "zebra/rib.h"
#include "zebra/table_manager.h"
#include "zebra/zebra_admin_if.h"
#include "zebra/zebra_backend.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_adapter.h"
#include "zebra/zebra_evpn_domain.h"
#include "zebra/zebra_evpn_es_conf.h"
#include "zebra/zebra_evpn_fdb_wire.h"
#include "zebra/zebra_evpn_lease.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_evpn_mh_dp.h"
#include "zebra/zebra_evpn_mh_hold_if.h"
#include "zebra/zebra_evpn_mh_hosts_wire.h"
#include "zebra/zebra_evpn_mh_leave_if.h"
#include "zebra/zebra_evpn_mh_signal_if.h"
#include "zebra/zebra_l2_bridge_if.h"
#include "zebra/zebra_neigh.h"
#include "zebra/zebra_nhg.h"
#include "zebra/zebra_ns.h"
#include "zebra/zebra_pbr.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_run_file.h"
#include "zebra/zebra_tc.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zebra_vxlan_private.h"
#include "zebra/zserv.h"

/* what zebra/main.c has for the rest of zebra */
struct zebra_privs_t zserv_privs;
uint32_t rt_table_main_id = RT_TABLE_MAIN;
uint32_t rcvbufsize = 128 * 1024;

void zebra_main_router_started(void)
{
}

void zebra_finalize(struct event *event)
{
	_exit(1);
}

static int failed;

/* what the dataplane was told of a port since the last check */
static char told[2048];

__typeof__(dplane_br_port_update) __wrap_dplane_br_port_update;

/* the group of the segment's peers is told there too, in the order of the messages */
static bool groups_too;

__typeof__(dplane_tagged_enqueue) __wrap_dplane_tagged_enqueue;

static struct zebra_dplane_ctx *asked[16];
static unsigned int n_asked;

static void group_told(const char *what, uint32_t count)
{
	size_t used = strlen(told);

	if (!groups_too)
		return;
	snprintfrr(told + used, sizeof(told) - used, "%s%s", used ? " | " : "", what);
	if (count)
		snprintfrr(told + strlen(told), sizeof(told) - strlen(told), " of %u", count);
}

void __wrap_dplane_tagged_enqueue(struct zebra_dplane_ctx **ctx)
{
	const struct dplane_nh_fdb_set *set;

	assert(dplane_ctx_get_op(*ctx) == DPLANE_OP_NH_FDB_SET);
	set = dplane_ctx_get_nh_fdb_set(*ctx);
	if (set->op.wish.what == ZNH_GROUP)
		group_told("group", set->op.wish.n);
	else if (set->op.wish.what == ZNH_NONE)
		group_told(set->op.kind == ZNH_GROUP ? "group ends" : "nexthop ends", 0);
	assert(n_asked < array_size(asked));
	asked[n_asked++] = *ctx;
	*ctx = NULL;
}

/* The turns that zebra has planned, and the kernel takes all it is asked */
static void settle(void)
{
	struct zebra_dplane_ctx *now[array_size(asked)];
	unsigned int n;

	for (zfdb_rows_take(); n_asked; zfdb_rows_take()) {
		n = n_asked;
		memcpy(now, asked, sizeof(now));
		n_asked = 0;
		for (unsigned int i = 0; i < n; i++) {
			struct znh_operation *op = &dplane_ctx_get_nh_fdb_set(now[i])->op;

			op->result.outcome = op->wish.what == ZNH_NONE ? ZNH_ENDED : ZNH_STANDS;
			zevpn_req_route(now[i]);
			dplane_ctx_fini(&now[i]);
		}
	}
}

enum zebra_dplane_result __wrap_dplane_br_port_update(const struct interface *ifp, bool non_df,
						      uint32_t sph_filter_cnt,
						      const struct ipaddr *sph_filters,
						      uint32_t backup_nhg_id)
{
	size_t used = strlen(told);

	snprintfrr(told + used, sizeof(told) - used, "%s%s, %u peers%s", used ? " | " : "",
		   non_df ? "closed" : "open", sph_filter_cnt, backup_nhg_id ? ", group" : "");
	return ZEBRA_DPLANE_REQUEST_QUEUED;
}

static void check(const char *name, const char *want)
{
	bool ok;

	settle();
	ok = strmatch(told, want);
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok) {
		printf("  got:  %s\n  want: %s\n", told, want);
		failed = 1;
	}
	told[0] = '\0';
}

static int no_results(struct dplane_ctx_list_head *ctxs)
{
	return 0;
}

static struct interface *dev_new(const char *name, enum zebra_iftype type)
{
	static ifindex_t next_index = 100;
	struct interface *ifp = if_get_by_name(name, VRF_DEFAULT, NULL);
	struct zebra_if *zif = ifp->info;

	if_set_index(ifp, next_index++);
	zebra_ns_link_ifp(zebra_ns_get(), ifp);
	zif->zif_type = type;
	SET_FLAG(ifp->status, ZEBRA_INTERFACE_ACTIVE);
	ifp->flags = IFF_UP | IFF_RUNNING | IFF_LOWER_UP;
	return ifp;
}

static struct interface *bridge_new(const char *name)
{
	struct interface *ifp = dev_new(name, ZEBRA_IF_BRIDGE);

	((struct zebra_if *)ifp->info)->l2info.br.bridge.vlan_aware = true;
	zebra_l2_bridge_if_add(ifp);
	return ifp;
}

static const esi_t esi = { { 0x00, 1, 2, 3, 4, 5, 6, 7, 8, 9 } };

#define ES_ROUTE ZAPI_ES_VTEP_FLAG_ESR_RXED
#define NEXT_HOP ZAPI_ES_VTEP_FLAG_NEXT_HOP

/* the session of bgpd that speaks */
static uint32_t session = 1;

/* What bgpd says of 192.0.2.last, no flags: it is no VTEP of the segment any more */
static void peer_said(uint8_t last, uint32_t flags)
{
	struct ipaddr ip = { .ipa_type = IPADDR_V4 };

	ip.ipaddr_v4.s_addr = htonl(0xc0000200 | last);
	if (flags)
		zebra_evpn_remote_es_add(&esi, &ip, flags, session);
	else
		zebra_evpn_remote_es_del(&esi, &ip, session);
}

/* 192.0.2.last is a peer of the segment, or is none any more */
static void peer(uint8_t last, bool there)
{
	peer_said(last, there ? ES_ROUTE | NEXT_HOP : 0);
}

static struct zebra_if *port;

static void bridge_set(struct interface *bridge)
{
	port->brslave_info.bridge_ifindex = bridge ? bridge->ifindex : IFINDEX_INTERNAL;
	zebra_l2_port_bridge_set(port, bridge);
	zebra_evpn_es_local_br_port_update(port);
}

/* the EVPN instance the segments have their address from */
static struct zevpn_binding base_binding;
static struct zebra_evpn base = { .binding = &base_binding };

static void originator_set(void)
{
	base_binding.kind = ZEVPN_INST_L2;
	base_binding.inst.l2 = &base;
	base_binding.held.place.has = true;
	SET_IPADDR_V4(&base.pair.source);
	base.pair.source.ipaddr_v4.s_addr = htonl(0xc0000205);
	zmh_info->es_base_evpn = &base;
	zebra_evpn_es_set_base_evpn(&base);
}

/* The port has the VLANs of the two instances, in each bridge it comes to */
static void port_vlans(void)
{
	bf_init(port->vlan_bitmap, IF_VLAN_BITMAP_MAX);
	bf_set_bit(port->vlan_bitmap, 10);
	bf_set_bit(port->vlan_bitmap, 20);
}

/* The segment is configured: bgpd has said nothing of its EVIs */
static void segment_new(void)
{
	esi_t mine = esi;

	zebra_evpn_es_attach(port, &mine);
	assert(port->es_info.es);
}

/* the instances of VLAN 10 and VLAN 20, each announced to bgpd */
#define VNI_10 1010
#define VNI_20 1020

static void instance_place(struct zebra_evpn *zevpn, struct interface *bridge, vlanid_t vid)
{
	/* where it stands is the plan's to write, and none runs here */
	struct zevpn_binding *at = (struct zevpn_binding *)zevpn->binding;

	at->bridge_if = bridge;
	at->held.place.bridge.ifindex = bridge->ifindex;
	at->held.place.filters = true;
	at->held.place.vlan = vid;
	SET_FLAG(zevpn->flags, ZEVPN_READY_FOR_BGP);
	zebra_evpn_acc_bd_follow(zevpn, bridge, vid);
}

static struct zebra_evpn *instance_new(vni_t vni, struct interface *bridge, vlanid_t vid)
{
	struct zebra_evpn *zevpn = zebra_evpn_add(vni);

	instance_place(zevpn, bridge, vid);
	return zevpn;
}

static void instance_ready(struct zebra_evpn *zevpn, bool ready)
{
	if (ready)
		SET_FLAG(zevpn->flags, ZEVPN_READY_FOR_BGP);
	else
		UNSET_FLAG(zevpn->flags, ZEVPN_READY_FOR_BGP);
	zebra_evpn_update_all_es(zevpn);
}

/* What bgpd has to name so that its word for the EVI of vni counts, 0 without such an EVI */
static uint64_t life(vni_t vni)
{
	const struct zebra_evpn_es *es = port->es_info.es;
	const struct zebra_evpn_es_evi *es_evi;
	const struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(es->es_evi_list, node, es_evi))
		if (es_evi->zevpn->vni == vni)
			return evpn_df_life(es->df_number, es_evi->df_said.number);
	return 0;
}

static void word(vni_t vni, enum evpn_df_word word)
{
	zebra_evpn_es_role_said(vni, &esi, life(vni), word, 0, session);
}

/* The VLANs for which the segment's filters let the overlay's broadcast out, of those they ask for */
static void check_vlans(const char *name, const char *want)
{
	struct zevpn_dp_vlans vlans;
	unsigned int vid;

	zebra_evpn_es_dp_answers(port->es_info.es, &vlans);
	settle();
	told[0] = '\0';
	for (vid = 1; vid < VLANID_MAX; vid++)
		if (zebra_tc_vlans_has(&vlans.evis, vid))
			snprintfrr(told + strlen(told), sizeof(told) - strlen(told), "%s%u %s",
				   told[0] ? ", " : "", vid,
				   zebra_tc_vlans_has(&vlans.answers, vid) ? "open" : "closed");
	check(name, want);
}

/* The entry of the segment, as a commit has it. NULL: all-active and enabled. */
static const struct zebra_es_conf *configured;

/* There is no kernel to ask for the bond: it speaks no LACP, until a case has it otherwise */
static struct zebra_if_lacp bond_lacp;

__typeof__(zebra_if_bond_lacp) __wrap_zebra_if_bond_lacp, __real_zebra_if_bond_lacp;

struct zebra_if_lacp __wrap_zebra_if_bond_lacp(const struct zebra_if *bond_port)
{
	return bond_lacp;
}

/* What the port and its links have of an earlier zebra: nothing, until a case has it otherwise */
static struct zebra_if_marks port_marks;

__typeof__(zebra_if_marks) __wrap_zebra_if_marks;

struct zebra_if_marks __wrap_zebra_if_marks(const struct zebra_if *bond_port)
{
	return port_marks;
}

/* something of an earlier zebra is at the port, whatever it is */
static bool left_there;

__typeof__(zebra_evpn_mh_dp_trace_old) __wrap_zebra_evpn_mh_dp_trace_old;

bool __wrap_zebra_evpn_mh_dp_trace_old(ifindex_t ifindex, enum zevpn_trace what)
{
	return left_there;
}

/* zebra has read the links that are there */
static bool links_read;

__typeof__(zebra_if_admin_started) __wrap_zebra_if_admin_started;

bool __wrap_zebra_if_admin_started(void)
{
	return links_read;
}

/* A load of the operator's text ends */
static void (*load_ends)(struct vty *vty);

__typeof__(cmd_init_config_callbacks) __wrap_cmd_init_config_callbacks;

void __wrap_cmd_init_config_callbacks(void (*start)(struct vty *vty), void (*end)(struct vty *vty),
				      void (*closes)(struct vty *vty))
{
	load_ends = end;
}

__typeof__(zebra_evpn_es_conf_find) __wrap_zebra_evpn_es_conf_find;

const struct zebra_es_conf *__wrap_zebra_evpn_es_conf_find(const esi_t *segment)
{
	return configured;
}

/* What bgpd says of the neighbors: one holds this node, until a case has it otherwise */
static enum evpn_lease_answer sign = EVPN_LEASE_HOLDS;

/* and a case has the heartbeats themselves */
static bool heartbeats;

__typeof__(evpn_lease_heard_ask) __wrap_evpn_lease_heard_ask, __real_evpn_lease_heard_ask;

enum evpn_lease_answer __wrap_evpn_lease_heard_ask(struct evpn_lease_heard *heard, uint64_t now)
{
	const enum evpn_lease_answer answer = sign;

	if (heartbeats)
		return __real_evpn_lease_heard_ask(heard, now);
	/* a break is told once */
	if (sign == EVPN_LEASE_BROKEN)
		sign = EVPN_LEASE_HOLDS;
	heard->sign = evpn_lease_sign_of(0, answer == EVPN_LEASE_HOLDS ? now + 9000 : 0);
	return answer;
}

static void sign_is(enum evpn_lease_answer answer)
{
	sign = answer;
	zebra_evpn_lease_look();
}

static void configure(bool single_active, bool disabled)
{
	static struct zebra_es_conf entry;

	entry = (struct zebra_es_conf){
		.name = "s1", .esi = esi, .single_active = single_active, .disabled = disabled
	};
	configured = &entry;
	zebra_evpn_es_settings(port->es_info.es);
}

/* bgpd's word for the port, made age numbers before the last one that zebra told */
static void port_word(enum evpn_port_word word, unsigned int age)
{
	const struct zapi_evpn_es_port said = {
		.newest = port->es_info.es->df_newest - age,
		.word = word,
		.member = true,
	};

	zebra_evpn_es_port_said(&esi, &said, session);
}

/* The form of the port, the VLANs that bgpd's words open, and what the show says of VLAN 10 */
static void check_form(const char *name, const char *want)
{
	const struct zebra_evpn_es *es = port->es_info.es;
	struct zevpn_dp_vlans vlans;

	zebra_evpn_es_dp_answers(es, &vlans);
	snprintfrr(told, sizeof(told), "%s%s%s%s%s",
		   zebra_evpn_es_dp_closed(es) ? "closed" : "open",
		   es->port_lock.locked ? ", locked" : "",
		   zebra_tc_vlans_has(&vlans.answers, 10) ? ", 10" : "",
		   zebra_tc_vlans_has(&vlans.answers, 20) ? ", 20" : "",
		   vlans.whole_open ? ", whole" : "");
	check(name, want);
}

static void rows(void)
{
	struct interface *bridge = bridge_new("br");
	struct interface *other = bridge_new("br2");
	struct zebra_evpn *second;
	uint64_t before;
	unsigned int i;

	port = dev_new("bond1", ZEBRA_IF_BOND)->info;
	zebra_evpn_if_init(port);
	port_vlans();

	/* the segment before its bridge */
	originator_set();
	segment_new();
	check("a segment in no bridge", "");
	bridge_set(bridge);
	check("its port comes into a bridge, there is nobody to forward for", "closed, 0 peers");
	instance_new(VNI_10, bridge, 10);
	check("an EVI comes, bgpd has said nothing of it", "");
	check_vlans("its VLAN is closed from the start", "10 closed");
	word(VNI_10, EVPN_DF_WORD_NOT);
	check("bgpd says that another node forwards", "");
	word(VNI_10, EVPN_DF_WORD_FORWARDER);
	check("bgpd says that this node forwards", "open, 0 peers");
	check_vlans("its VLAN is open", "10 open");
	word(VNI_10, EVPN_DF_WORD_FORWARDER);
	check("bgpd says it again", "");

	peer(7, true);
	check("the first peer, with the group behind it", "open, 1 peers | open, 1 peers, group");
	peer(7, true);
	check("the peer again", "");
	word(VNI_10, EVPN_DF_WORD_NOT);
	check("the peer forwards", "closed, 1 peers, group");
	peer(8, true);
	check("a second peer", "closed, 2 peers, group");
	peer(8, false);
	check("the second peer goes", "closed, 1 peers, group");
	peer(7, false);
	check("the last peer goes, and the group: it opens nothing", "closed, 0 peers");
	word(VNI_10, EVPN_DF_WORD_FORWARDER);
	check("this node is told to take over", "open, 0 peers");
	word(VNI_10, EVPN_DF_WORD_NONE);
	check("the word is taken back", "closed, 0 peers");

	peer(7, true);
	check("a first peer while there is no word", "closed, 1 peers | closed, 1 peers, group");
	zebra_evpn_es_bypass_update(port->es_info.es, port->ifp, true);
	check("the bond goes into bypass", "open, 0 peers, group");
	check_vlans("bypass needs no word", "10 open");
	zebra_evpn_es_bypass_update(port->es_info.es, port->ifp, false);
	check("and out of it", "closed, 1 peers, group");
	word(VNI_10, EVPN_DF_WORD_FORWARDER);
	check("a word again", "open, 1 peers, group");
	zebra_evpn_es_bypass_update(port->es_info.es, port->ifp, true);
	check("bypass of a node that forwards", "open, 0 peers, group");
	zebra_evpn_es_bypass_update(port->es_info.es, port->ifp, false);
	check("and its end", "open, 1 peers, group");

	before = life(VNI_10);
	zebra_evpn_es_if_oper_state_change(port, false);
	check("the port goes down", "closed, 1 peers, group");
	zebra_evpn_es_role_said(VNI_10, &esi, before, EVPN_DF_WORD_FORWARDER, 0, session);
	zebra_evpn_es_if_oper_state_change(port, true);
	check("the port comes up, bgpd's last word was for the time before", "");
	word(VNI_10, EVPN_DF_WORD_FORWARDER);
	check("the word for the port that came up", "open, 1 peers, group");

	for (i = 0; i < 9; i++)
		peer(20 + i, true);
	told[0] = '\0';
	peer(29, true);
	check("the eleventh peer, more than can be filtered", "open, 0 peers, group");
	peer(30, true);
	check("the twelfth", "");
	peer(29, false);
	check("the twelfth's place is free", "");
	peer(30, false);
	check("ten peers again", "open, 10 peers, group");
	for (i = 0; i < 9; i++)
		peer(20 + i, false);
	told[0] = '\0';

	second = instance_new(VNI_20, bridge, 20);
	check("a second EVI: the port stays open for the first one", "");
	check_vlans("the second one waits for its word", "10 open, 20 closed");
	word(VNI_20, EVPN_DF_WORD_FORWARDER);
	check("its word", "");
	check_vlans("both VLANs are open", "10 open, 20 open");
	word(VNI_10, EVPN_DF_WORD_NOT);
	check("the first one goes to the peer", "");
	check_vlans("the VLAN of the second one alone is open", "10 closed, 20 open");
	before = life(VNI_20);
	instance_ready(second, false);
	check("the second one is announced no more", "closed, 1 peers, group");
	check_vlans("its VLAN is closed, frames of a group come in still", "10 closed, 20 closed");
	word(VNI_10, EVPN_DF_WORD_FORWARDER);
	check("this node forwards for the first one alone", "open, 1 peers, group");
	check_vlans("the VLAN of the other one stays closed", "10 open, 20 closed");
	word(VNI_10, EVPN_DF_WORD_NOT);
	check("and for none again", "closed, 1 peers, group");
	zebra_evpn_es_role_said(VNI_20, &esi, before, EVPN_DF_WORD_FORWARDER, 0, session);
	instance_ready(second, true);
	check("it is announced again, the last word was for the time before", "");
	check_vlans("it waits for its word again", "10 closed, 20 closed");
	word(VNI_20, EVPN_DF_WORD_FORWARDER);
	check("the word for it", "open, 1 peers, group");
	zebra_evpn_acc_bd_follow(second, NULL, 0);
	check("its instance leaves the VLAN", "closed, 1 peers, group");
	check_vlans("the first VLAN is left", "10 closed");
	zebra_evpn_del(second);
	word(VNI_10, EVPN_DF_WORD_FORWARDER);
	check("the first one comes back", "open, 1 peers, group");

	zebra_evpn_es_clear_base_evpn(&base);
	zebra_evpn_es_base_settle();
	check("the last address of the node goes", "closed, 1 peers, group");
	peer(8, true);
	check("a peer while there is none", "closed, 2 peers, group");
	peer(8, false);
	check("that peer goes", "closed, 1 peers, group");
	originator_set();
	check("an address again", "");
	word(VNI_10, EVPN_DF_WORD_FORWARDER);
	check("and the word", "open, 1 peers, group");

	bridge_set(other);
	check("the port moves to another bridge at once", "closed, 1 peers, group");
	bridge_set(NULL);
	check("the port leaves its bridge", "");
	peer(7, true);
	check("a peer said again meanwhile", "");
	bridge_set(bridge);
	check("the port comes back", "closed, 1 peers, group");
	word(VNI_10, EVPN_DF_WORD_FORWARDER);
	check("its EVI has a word again", "open, 1 peers, group");
	zebra_evpn_es_detach(port->es_info.es);
	check("the segment is not on this node any more: its EVIs go before it",
	      "closed, 1 peers, group | open, 0 peers");
	assert(!port->es_info.es);
	peer(7, true);
	check("a peer of a remote segment", "");
	segment_new();
	check("a segment whose peers were there first", "closed, 1 peers, group");
	check_vlans("its EVI was there first too", "10 closed");
}

/* The port refers to the group and drops what a peer sends: which of the two is told first */
static void order_rows(void)
{
	groups_too = true;
	peer(8, true);
	check("order: a second peer joins the group", "closed, 2 peers, group | group of 2");
	peer(8, false);
	check("order: it goes, the port is told before the group",
	      "closed, 1 peers, group | group of 1 | nexthop ends");
	peer(7, false);
	check("order: the last peer goes, the port once and before the group ends",
	      "closed, 0 peers | group ends | nexthop ends");
	peer(7, true);
	check("order: a first peer, the group is there before the port refers to it",
	      "closed, 1 peers | group of 1 | closed, 1 peers, group");
	groups_too = false;
}

/*
 * What a peer sends is dropped at the port by its ES route, and the group has it as
 * long as it is a next hop. Each of the two comes and goes without the other.
 */
static void next_hop_rows(void)
{
	groups_too = true;
	peer_said(8, ES_ROUTE);
	check("next hop: a peer with its ES route alone", "closed, 2 peers, group");
	peer_said(8, ES_ROUTE | NEXT_HOP);
	check("next hop: it becomes one", "group of 2");
	peer_said(8, ES_ROUTE | NEXT_HOP);
	check("next hop: said again", "");
	peer_said(8, ES_ROUTE);
	check("next hop: it is none any more", "group of 1 | nexthop ends");
	peer_said(8, 0);
	check("next hop: its ES route goes too", "closed, 1 peers, group");

	peer_said(7, ES_ROUTE);
	check("next hop: the only one ends, the peer stays",
	      "closed, 1 peers | group ends | nexthop ends");
	word(VNI_10, EVPN_DF_WORD_FORWARDER);
	check("next hop: this node forwards without any", "open, 1 peers");
	word(VNI_10, EVPN_DF_WORD_NOT);
	check("next hop: and does not", "closed, 1 peers");
	peer_said(7, 0);
	check("next hop: a peer that was none goes", "closed, 0 peers");

	peer_said(7, NEXT_HOP);
	check("next hop: one without an ES route sends nothing to drop",
	      "group of 1 | closed, 0 peers, group");
	peer_said(7, ES_ROUTE | NEXT_HOP);
	check("next hop: its ES route comes behind", "closed, 1 peers, group");
	groups_too = false;
}

/* Ten can be filtered, those with an ES route: what is a next hop alone takes no place of them */
static void ten_peers_rows(void)
{
	unsigned int i;

	for (i = 0; i < 8; i++)
		peer(20 + i, true);
	settle();
	told[0] = '\0';
	peer_said(28, NEXT_HOP);
	check("ten peers: a tenth next hop without an ES route", "");
	peer_said(29, ES_ROUTE);
	check("ten peers: a tenth ES route that is no next hop", "closed, 10 peers, group");
	peer_said(28, ES_ROUTE | NEXT_HOP);
	check("ten peers: the eleventh ES route", "closed, 0 peers, group");
	peer_said(28, NEXT_HOP);
	check("ten peers: it goes, the next hop stays", "closed, 10 peers, group");
	for (i = 0; i < 10; i++)
		peer(20 + i, false);
	settle();
	told[0] = '\0';
}

/*
 * A new session of bgpd says of a peer what it knows by then. What it has not
 * said is the word of the session before, until the restart ends.
 */
static void restart_rows(void)
{
	word(VNI_10, EVPN_DF_WORD_FORWARDER);
	check("restart: this node forwards", "open, 1 peers, group");
	groups_too = true;
	session = 2;
	peer_said(7, ES_ROUTE);
	check("restart: the ES route comes first, the next hop stays", "");
	peer_said(7, ES_ROUTE);
	check("restart: said again, it says nothing of the next hop", "");
	word(VNI_10, EVPN_DF_WORD_FORWARDER);
	check("restart: the new session says the word of the one before", "");
	zebra_evpn_remote_es_cleanup(1, NULL);
	check("restart: it ends and nobody said the next hop again, the word stands",
	      "open, 1 peers | group ends | nexthop ends");
	peer_said(7, ES_ROUTE | NEXT_HOP);
	check("restart: the next hop comes late", "group of 1 | open, 1 peers, group");

	session = 3;
	peer_said(7, NEXT_HOP);
	check("restart: the next hop comes first, the ES route stays", "");
	peer_said(7, ES_ROUTE | NEXT_HOP);
	zebra_evpn_remote_es_cleanup(2, NULL);
	check("restart: it ends, both were said again and the word was not",
	      "closed, 1 peers, group");
	session = 2;
	word(VNI_10, EVPN_DF_WORD_FORWARDER);
	check("restart: a word of that session comes late", "open, 1 peers, group");
	session = 3;
	word(VNI_10, EVPN_DF_WORD_NOT);
	check("restart: a word of the new one", "closed, 1 peers, group");
	session = 2;
	word(VNI_10, EVPN_DF_WORD_FORWARDER);
	check("restart: one of the session before is not heard behind it", "");
	session = 3;
	peer_said(7, ES_ROUTE);
	check("restart: the session that said the next hop takes it back",
	      "closed, 1 peers | group ends | nexthop ends");
	peer_said(7, ES_ROUTE | NEXT_HOP);
	settle();
	told[0] = '\0';
	groups_too = false;
}

/* The kernel replaced the bond and zebra did not hear of the old one's end */
/* The seconds until the kept words end. A second can be over. */
static void check_time(const char *name, unsigned long seconds)
{
	const unsigned long rest = event_timer_remain_second(zmh_info->t_df_kept);
	const bool right = rest && rest <= seconds && rest + 2 > seconds;

	if (!right)
		printf("%lu s and not %lu\n", rest, seconds);
	printf("%s: %s\n", name, right ? "OK" : "failed");
	failed |= !right;
}

static void kept_time_ends(void)
{
	struct event *timer = zmh_info->t_df_kept;
	struct event over = {};
	void (*func)(struct event *event);

	if (!timer)
		return;
	func = timer->func;
	event_cancel(&zmh_info->t_df_kept);
	func(&over);
}

static bool graceful;

static struct zserv bgpd_new(uint32_t number)
{
	return (struct zserv){ .proto = ZEBRA_ROUTE_BGP, .number = number, .read_to_end = true };
}

/* bgpd says for how long its words can be kept. The message has no word. */
static void keep_told(struct zserv *client, uint16_t seconds)
{
	const struct zapi_evpn_es_roles roles = { .esi = esi, .keep_sec = seconds };
	struct stream *s = stream_new(ZEBRA_SMALL_PACKET_SIZE);
	struct zmsghdr hdr;

	zclient_create_header(s, ZEBRA_EVPN_ES_ROLE, VRF_DEFAULT);
	zapi_evpn_es_roles_encode(s, &roles);
	stream_putw_at(s, 0, stream_get_endp(s));
	assert(zapi_parse_header(s, &hdr));
	zserv_client_list_add_tail(&zrouter.client_list, client);
	zebra_evpn_es_role_zapi(client, &hdr, s, zebra_vrf_lookup_by_id(VRF_DEFAULT));
	zserv_client_list_del(&zrouter.client_list, client);
	stream_free(s);
}

/* It ends, and left a message that nobody read, 0: none. */
static void bgpd_ends(struct zserv *client, uint16_t unread)
{
	struct stream *s = stream_new(ZEBRA_SMALL_PACKET_SIZE);

	client->ibuf_fifo = stream_fifo_new();
	pthread_mutex_init(&client->ibuf_mtx, NULL);
	zclient_create_header(s, unread, VRF_DEFAULT);
	if (unread)
		stream_fifo_push(client->ibuf_fifo, s);
	else
		stream_free(s);
	zebra_evpn_es_roles_session_ends(client, graceful);
	stream_fifo_free(client->ibuf_fifo);
	pthread_mutex_destroy(&client->ibuf_mtx);
}

/* The session of now ends, without graceful restart, and the next one is that of now. */
static void session_ends(uint16_t unread, bool read_to_end)
{
	struct zserv client = bgpd_new(session);

	client.read_to_end = read_to_end;
	keep_told(&client, EVPN_DF_KEEP_SEC);
	bgpd_ends(&client, unread);
	session++;
}

/* Two sessions overlap: the new one is there before the old one's end is read. */
static void overlap_rows(void)
{
	struct zserv old = bgpd_new(session), new = bgpd_new(session + 1);
	unsigned long rest;

	keep_told(&old, 10);
	word(VNI_10, EVPN_DF_WORD_ALONE);
	told[0] = '\0';
	keep_told(&new, EVPN_DF_KEEP_SEC);
	bgpd_ends(&old, 0);
	check("overlap: the new session said nothing yet, the word is kept", "");
	check_time("overlap: for the time of the session that said it", 10);
	session++;
	word(VNI_10, EVPN_DF_WORD_ALONE);
	bgpd_ends(&new, 0);
	check("overlap: the new one said it too, and ends", "");
	check_time("overlap: that is a time of its own", EVPN_DF_KEEP_SEC);
	kept_time_ends();
	check("overlap: it ends the word", "closed, 0 peers");

	old = bgpd_new(session + 1);
	new = bgpd_new(session + 2);
	keep_told(&old, EVPN_DF_KEEP_SEC);
	keep_told(&new, 30);
	session += 2;
	word(VNI_10, EVPN_DF_WORD_ALONE);
	told[0] = '\0';
	bgpd_ends(&new, 0);
	check_time("overlap: the new one ends first", 30);
	rest = event_timer_remain_msec(zmh_info->t_df_kept);
	usleep(20 * 1000);
	bgpd_ends(&old, 0);
	check("overlap: the old one ends behind it, the word stands", "");
	if (event_timer_remain_msec(zmh_info->t_df_kept) + 20 > rest)
		snprintfrr(told, sizeof(told), "%lu ms, and %lu ms before",
			   event_timer_remain_msec(zmh_info->t_df_kept), rest);
	check("overlap: and its time goes on", "");
	kept_time_ends();
	told[0] = '\0';

	old = bgpd_new(session + 1);
	new = bgpd_new(session + 2);
	keep_told(&old, EVPN_DF_KEEP_SEC);
	session++;
	word(VNI_10, EVPN_DF_WORD_ALONE);
	told[0] = '\0';
	bgpd_ends(&new, 0);
	check("overlap: the new one ends without a word", "closed, 0 peers");
	word(VNI_10, EVPN_DF_WORD_ALONE);
	told[0] = '\0';
	bgpd_ends(&old, 0);
	check("overlap: the old one said it once more, and nothing is kept", "closed, 0 peers");
	session += 2;
}

/* bgpd ends without graceful restart */
static void alone_rows(void)
{
	peer(7, false);
	told[0] = '\0';

	word(VNI_10, EVPN_DF_WORD_ALONE);
	check("alone: this node forwards", "open, 0 peers");
	session_ends(0, true);
	check("alone: bgpd ends, the word is kept", "");
	zebra_evpn_remote_es_cleanup(RIB_CUT_ALL, NULL);
	check("alone: what goes with the session leaves it", "");
	word(VNI_10, EVPN_DF_WORD_FORWARDER);
	kept_time_ends();
	check("alone: a new bgpd said its word, the time ends nothing", "");

	word(VNI_10, EVPN_DF_WORD_ALONE);
	session_ends(ZEBRA_ROUTE_DELETE, true);
	check("alone: a route that nobody read does not count", "");
	kept_time_ends();
	check("alone: nobody said a word in time", "closed, 0 peers");

	word(VNI_10, EVPN_DF_WORD_ALONE);
	session_ends(0, true);
	check("alone: it is kept again", "open, 0 peers");
	session_ends(0, true);
	check("alone: the next bgpd ends without a word", "closed, 0 peers");

	word(VNI_10, EVPN_DF_WORD_ALONE);
	session_ends(0, true);
	graceful = true;
	told[0] = '\0';
	session_ends(0, true);
	check("alone: also where that one restarts gracefully", "closed, 0 peers");
	word(VNI_10, EVPN_DF_WORD_FORWARDER);
	told[0] = '\0';
	session_ends(0, true);
	check("graceful restart: a word stands, alone or not", "");
	graceful = false;

	word(VNI_10, EVPN_DF_WORD_ALONE);
	told[0] = '\0';
	session_ends(ZEBRA_EVPN_ES_ROLE, true);
	check("alone: a word that nobody read may take it back", "closed, 0 peers");
	word(VNI_10, EVPN_DF_WORD_ALONE);
	told[0] = '\0';
	session_ends(ZEBRA_REMOTE_ES_VTEP_ADD, true);
	check("alone: a peer that nobody read", "closed, 0 peers");
	word(VNI_10, EVPN_DF_WORD_ALONE);
	told[0] = '\0';
	session_ends(0, false);
	check("alone: the socket was not read to its end", "closed, 0 peers");

	overlap_rows();
	word(VNI_10, EVPN_DF_WORD_FORWARDER);
	told[0] = '\0';
	session_ends(0, true);
	check("not alone: the word goes with the session", "closed, 0 peers");
	word(VNI_10, EVPN_DF_WORD_ALONE);
	peer(7, true);
	settle();
	told[0] = '\0';
	session_ends(0, true);
	check("alone by the word and not by the peers: it goes", "closed, 1 peers, group");
	event_cancel(&zmh_info->t_df_kept);
}

static void replaced_rows(void)
{
	if_set_index(port->ifp, 300);
	peer(7, true);
	check("another device of the same name: a peer said again tells its port",
	      "closed, 1 peers, group");
	peer(7, true);
	check("another device of the same name: once", "");
}

static void member_bypass(bool on)
{
	if (on)
		SET_FLAG(port->flags, ZIF_FLAG_LACP_BYPASS);
	else
		UNSET_FLAG(port->flags, ZIF_FLAG_LACP_BYPASS);
	zebra_evpn_es_bypass_update(port->es_info.es, port->ifp, on);
}

/* A segment whose configuration is there before its bond has all of it */
static void configured_first_rows(void)
{
	struct interface *bridge = port->brslave_info.br_if, *bond;
	esi_t mine = esi;

	zebra_evpn_es_detach(port->es_info.es);
	assert(!port->es_info.es);

	bond = if_get_by_name("bond2", VRF_DEFAULT, NULL);
	port = bond->info;
	zebra_evpn_es_bypass_cfg_update(port, true);
	dev_new("bond2", ZEBRA_IF_BOND);
	zebra_evpn_if_init(port);
	port_vlans();
	zebra_evpn_es_attach(port, &mine);
	assert(port->es_info.es);
	told[0] = '\0';
	bridge_set(bridge);
	check("configured first: the bond comes and is in bypass", "open, 0 peers, group");

	member_bypass(true);
	check("configured first: a member is in bypass too", "");
	member_bypass(false);
	check("configured first: the member is not any more, it stays configured", "");
	zebra_evpn_es_bypass_cfg_update(port, false);
	check("bypass is configured no more", "closed, 1 peers, group");
	member_bypass(true);
	check("a member is in bypass alone", "open, 0 peers, group");
	zebra_evpn_es_bypass_cfg_update(port, true);
	check("it is configured beside the member", "");
	zebra_evpn_es_bypass_cfg_update(port, false);
	check("it is configured no more, the member still is in bypass", "");
	member_bypass(false);
	check("none asks for bypass", "closed, 1 peers, group");
}

static void line_told(struct zlog_target *target, struct zlog_msg *msgs[], size_t n)
{
	for (size_t i = 0; i < n; i++) {
		size_t len, used = strlen(told);
		const char *text = zlog_msg_text(msgs[i], &len);

		snprintfrr(told + used, sizeof(told) - used, "%s%s %.*s", used ? " | " : "",
			   zlog_msg_prio(msgs[i]) == LOG_WARNING ? "warning:" : "notice:", (int)len,
			   text);
	}
}

/*
 * What a pass has to tell is composed in front of its writes and written behind them. By
 * then the segment can have gone.
 */
static void line_rows(void)
{
	static struct zlog_target target = { .prio_min = LOG_NOTICE, .logfn = line_told };
	const struct zevpn_dp_verdict missing = {
		.state = ZEVPN_DP_NOT_ENFORCED,
		.reason_count = 2,
		.reasons = { { .kind = ZEVPN_DP_REASON_NOT_BRIDGED },
			     { .kind = ZEVPN_DP_REASON_QDISCS } },
		.closed_without = { .ipa_type = IPADDR_V4, .ipaddr_v4.s_addr = htonl(0xc0000207) },
	};
	const struct zevpn_dp_uncovered per_vni = { .kind = ZEVPN_DP_REASON_PER_VNI,
						    .device = 901,
						    .bridge = 902 };
	const struct zevpn_dp_uncovered on_top = { .kind = ZEVPN_DP_REASON_ON_TOP,
						   .device = 903,
						   .bridge = 902 };
	const struct zevpn_dp_uncovered none = { .kind = ZEVPN_DP_REASON_START };
	const struct zebra_evpn_es *es = port->es_info.es;
	char *closed;

	settle();
	told[0] = '\0';
	zlog_target_replace(NULL, &target);

	zebra_evpn_mh_dp_es_log(es, &missing);
	check("lines: composed, and not written", "");
	zebra_evpn_mh_dp_lines_write();
	check("lines: a state that lasts, with its first reason",
	      "warning: Ethernet segment 00:01:02:03:04:05:06:07:08:09 on bond2: BUM filter not enforced: not bridged");

	zebra_evpn_mh_dp_es_closed(es, &missing);
	zebra_evpn_mh_dp_lines_write();
	/* the time of the day is that of the machine */
	closed = strstr(told, "closed since ");
	if (closed) {
		closed += strlen("closed since ");
		memmove(closed, closed + strcspn(closed, ","),
			strlen(closed + strcspn(closed, ",")) + 1);
	}
	check("lines: a port that stays closed, with all reasons",
	      "warning: Ethernet segment 00:01:02:03:04:05:06:07:08:09 on bond2: broadcast of the overlay stays closed since , until the filters for VTEP 192.0.2.7 are there: not bridged; the qdiscs cannot be read");

	zebra_evpn_mh_dp_es_warn(es, &per_vni);
	zebra_evpn_mh_dp_lines_write();
	check("lines: a device for one VNI",
	      "warning: Ethernet segment 00:01:02:03:04:05:06:07:08:09 on bond2 is NOT SUPPORTED: device 901 in bridge device 902 is a VXLAN device for one VNI. Broadcast is NOT filtered: a host behind the segment would get each frame twice and hear its own ones. The members of the port are held down until this is over. Use one device in external vnifilter mode");
	zebra_evpn_mh_dp_es_warn(es, &on_top);
	zebra_evpn_mh_dp_lines_write();
	check("lines: a sub-interface of the port",
	      "warning: Ethernet segment 00:01:02:03:04:05:06:07:08:09 on bond2 is NOT SUPPORTED: sub-interface device 903 of the port is in bridge device 902. Broadcast is NOT filtered: a host behind the segment would get each frame twice and hear its own ones. The members of the port are held down until this is over. Put bond2 itself into a VLAN-aware bridge with one device in external vnifilter mode");

	/* two passes, and the segment is deleted before what they have to tell is written */
	zebra_evpn_mh_dp_es_log(es, &missing);
	zebra_evpn_mh_dp_es_warn(es, &none);
	zebra_evpn_es_detach(port->es_info.es);
	assert(!port->es_info.es);
	settle();
	told[0] = '\0';
	zebra_evpn_mh_dp_lines_write();
	check("lines: of two passes, in their order, and the segment has gone",
	      "warning: Ethernet segment 00:01:02:03:04:05:06:07:08:09 on bond2: BUM filter not enforced: not bridged | notice: Ethernet segment 00:01:02:03:04:05:06:07:08:09 on bond2: no unsupported VXLAN device or sub-interface any more");
	zebra_evpn_mh_dp_lines_write();
	check("lines: each once", "");
	zlog_target_replace(&target, NULL);
}

/* zebra's modules with its callbacks, as zebra/main.c has them */
static const struct frr_yang_module_info *const modules[] = { ZEBRA_YANG_MODULES };

/* The settings of the entry, and what locks and frees the port (lib/evpn_port_step.h) */
static void mode_rows(void)
{
	struct interface *bridge = port->brslave_info.br_if;
	struct zebra_evpn *evpn_10 = zebra_evpn_lookup(VNI_10);
	uint64_t number;

	member_bypass(false);
	word(VNI_10, EVPN_DF_WORD_FORWARDER);
	check_form("mode: all-active, a forwarder", "open, 10");

	number = port->es_info.es->df_newest;
	configure(true, false);
	check_form("mode: single-active, no word of before counts", "closed, locked");
	check(port->es_info.es->df_newest > number ? "mode: the changed setting has a number"
						   : "mode: no number for the changed setting",
	      "");
	word(VNI_10, EVPN_DF_WORD_FORWARDER);
	check_form("mode: a word for all-active opens no VLAN", "closed, locked");
	word(VNI_10, EVPN_DF_WORD_OPEN);
	check_form("mode: the word for single-active opens its VLAN", "closed, locked, 10");
	port_word(EVPN_PORT_FREE, 0);
	check_form("mode: nothing frees a single-active port", "closed, locked, 10");
	member_bypass(true);
	check_form("mode: LACP bypass opens nothing", "closed, locked, 10");
	member_bypass(false);
	word(VNI_10, EVPN_DF_WORD_NOT);
	check_form("mode: another node serves the VLAN", "closed, locked");

	configure(false, false);
	check_form("mode: all-active again, the port waits for bgpd", "closed, locked");
	word(VNI_10, EVPN_DF_WORD_FORWARDER);
	check_form("mode: a word for an EVI frees no port", "closed, locked");
	port_word(EVPN_PORT_FREE, 1);
	check_form("mode: an answer to what was before frees no port", "closed, locked");
	port_word(EVPN_PORT_WAIT, 0);
	check_form("mode: bgpd still waits", "closed, locked");
	instance_ready(evpn_10, false);
	port_word(EVPN_PORT_FREE, 1);
	check_form("mode: an EVI went, the answer is older", "closed, locked");
	port_word(EVPN_PORT_FREE, 0);
	check_form("mode: bgpd has read that it went", "open");
	instance_ready(evpn_10, true);
	word(VNI_10, EVPN_DF_WORD_FORWARDER);
	check_form("mode: the EVI is back", "open, 10");

	port_word(EVPN_PORT_SHUT, 1);
	check_form("mode: two modes on the segment, an old word locks too", "closed, locked");
	zebra_evpn_es_if_oper_state_change(port, false);
	zebra_evpn_es_if_oper_state_change(port, true);
	check_form("mode: a port that flaps stays locked", "closed, locked");
	word(VNI_10, EVPN_DF_WORD_FORWARDER);
	port_word(EVPN_PORT_FREE, 0);
	check_form("mode: the modes agree", "open, 10");
	zebra_evpn_es_port_was_closed(port->es_info.es);
	check_form("mode: rows of an earlier zebra behind the answer say nothing", "open, 10");

	configure(false, true);
	check_form("mode: disabled", "closed, locked");
	word(VNI_10, EVPN_DF_WORD_FORWARDER);
	word(VNI_10, EVPN_DF_WORD_OPEN);
	check_form("mode: no word opens a disabled port", "closed, locked");
	configure(false, false);
	check_form("mode: enabled, the port waits for bgpd", "closed, locked");
	zebra_evpn_remote_es_cleanup(session, NULL);
	session++;
	check_form("mode: the end of bgpd frees no port", "closed, locked");

	zebra_evpn_es_detach(port->es_info.es);
	configured = NULL;
	segment_new();
	bridge_set(bridge);
	check_form("mode: attached anew, all-active", "open");
	zebra_evpn_es_port_was_closed(port->es_info.es);
	check_form("mode: an earlier zebra left it closed", "closed, locked");
	port_word(EVPN_PORT_FREE, 0);
	check_form("mode: and bgpd frees it", "open");
}

static void events_run(void);

/* A bgpd with its two connections: that of its words, and that of its heartbeats */
struct one_bgpd {
	struct zserv *words, *beats;
	/* how often no neighbor held it, and up to when one does */
	uint32_t breaks;
	uint64_t until;
};

/* zebra frees none of them: others hold them, and no thread and no socket is behind them */
static struct zserv connections[16384];
static unsigned int n_connections;

static struct zserv *connects(void)
{
	struct zserv *client = &connections[n_connections++];

	assert(n_connections <= array_size(connections));
	client->sock = -1;
	client->busy_count = 1;
	client->ibuf_fifo = stream_fifo_new();
	pthread_mutex_init(&client->ibuf_mtx, NULL);
	TAILQ_INIT(&client->gr_info_queue);
	zserv_client_connected(client);
	/* the session of the other cases has a number that zserv did not give */
	while (zserv_client_number(client) <= session) {
		zserv_client_list_del(&zrouter.client_list, client);
		zserv_client_connected(client);
	}
	session = zserv_client_number(client);
	return client;
}

static void hello(struct zserv *client, uint32_t session_id)
{
	if (client->ended)
		return;
	client->proto = ZEBRA_ROUTE_BGP;
	client->session_id = session_id;
	/* bgpd's other sessions say so */
	client->synchronous = !!session_id;
	zserv_client_identified(client);
}

/* A heartbeat as zebra's reading thread gives it on, for its main thread */
static void beat_is_read(const struct one_bgpd *one)
{
	struct stream *s = stream_new(ZEBRA_SMALL_PACKET_SIZE);

	zclient_create_header(s, ZEBRA_EVPN_ES_LEASE, VRF_DEFAULT);
	zapi_evpn_es_lease_encode(s, evpn_lease_sign_of(one->breaks, one->until));
	stream_putw_at(s, 0, stream_get_endp(s));
	stream_fifo_push(one->beats->ibuf_fifo, s);
}

static void beat(const struct one_bgpd *one)
{
	struct zmsghdr hdr;
	struct stream *s;

	if (one->beats->ended)
		return;
	beat_is_read(one);
	s = stream_fifo_pop(one->beats->ibuf_fifo);
	assert(zapi_parse_header(s, &hdr));
	zebra_evpn_lease_zapi(one->beats, &hdr, s, zebra_vrf_lookup_by_id(VRF_DEFAULT));
	stream_free(s);
	/* as its event does */
	zebra_evpn_lease_look();
}

/*
 * The heartbeats count, from here to there. What zebra does beside it when a bgpd comes or goes
 * runs at the end: also the plan, and that one knows of no place for VNI_10.
 */
static void heartbeats_count(bool from_here)
{
	struct zebra_evpn *evpn_10 = zebra_evpn_lookup(VNI_10);

	heartbeats = from_here;
	configure(from_here, false);
	if (from_here)
		return;
	events_run();
	if (!CHECK_FLAG(evpn_10->flags, ZEVPN_READY_FOR_BGP))
		instance_place(evpn_10, port->brslave_info.br_if, 10);
	/* the last one is over, none of its words counts */
	session++;
}

/* A word is heard that one made under this count, as zebra_evpn_es_role_zapi() hears it */
static void says_open(const struct one_bgpd *one, vni_t vni, uint32_t breaks)
{
	if (!one->words->ended && zevpn_client_owns(one->words) &&
	    zebra_evpn_lease_takes(one->words, breaks))
		zebra_evpn_es_role_said(vni, &esi, life(vni), EVPN_DF_WORD_OPEN, 0,
					zserv_client_number(one->words));
}

static bool vlan_is_open(vlanid_t vid)
{
	struct zevpn_dp_vlans vlans;

	zebra_evpn_es_dp_answers(port->es_info.es, &vlans);
	return zebra_tc_vlans_has(&vlans.answers, vid);
}

/*
 * The words and the heartbeats of bgpd have a connection each, so a word can be heard before
 * a break that bgpd said ahead of it: what zebra's reading thread has not read, nobody knows.
 */
static void word_overtakes_break_rows(void)
{
	struct zebra_evpn *evpn_20 = instance_new(VNI_20, port->brslave_info.br_if, 20);
	struct one_bgpd bgpd = { .words = connects(), .beats = connects(), .breaks = 7 };

	heartbeats_count(true);
	hello(bgpd.words, 0);
	hello(bgpd.beats, ZCLIENT_SESSION_EVPN_LEASE);
	bgpd.until = evpn_lease_now() + 60000;
	beat(&bgpd);
	says_open(&bgpd, VNI_20, 7);
	check_form("heartbeat: a VLAN is open", "closed, locked, 20");

	/* the break 8 is said, and the reading thread stands */
	says_open(&bgpd, VNI_10, 7);
	check_form("heartbeat: a word overtakes a break, and its VLAN opens beside that one",
		   "closed, locked, 10, 20");
	bgpd.breaks = 8;
	bgpd.until = 0;
	beat_is_read(&bgpd);
	zebra_evpn_lease_look();
	check_form("heartbeat: the break is read, one look closes both", "closed, locked");
	says_open(&bgpd, VNI_10, 7);
	says_open(&bgpd, VNI_20, 7);
	check_form("heartbeat: words of before it open nothing", "closed, locked");

	bgpd.until = evpn_lease_now() + 300;
	beat(&bgpd);
	says_open(&bgpd, VNI_20, 8);
	/* the break 9 is said, and never read */
	says_open(&bgpd, VNI_10, 8);
	zebra_evpn_lease_look();
	check_form("heartbeat: another word overtakes a break", "closed, locked, 10, 20");
	while (evpn_lease_now() < bgpd.until)
		poll(NULL, 0, 10);
	zebra_evpn_lease_look();
	check_form("heartbeat: the break is not read, the end time closes both", "closed, locked");
	says_open(&bgpd, VNI_10, 8);
	check_form("heartbeat: no word opens one behind it", "closed, locked");

	zserv_close_client(bgpd.words);
	heartbeats_count(false);
	zebra_evpn_acc_bd_follow(evpn_20, NULL, 0);
	zebra_evpn_del(evpn_20);
	settle();
	told[0] = '\0';
}

/* What of a dead bgpd, and of the next one, waits for zebra */
enum waits {
	OLD_WORDS,
	OLD_WORDS_END,
	OLD_BEATS,
	OLD_BEATS_END,
	NEXT_WORDS,
	NEXT_BEATS,
	WAITS,
};

/* One that zebra has closed connects again. */
static void connects_again(struct one_bgpd *one)
{
	if (one->words->ended) {
		one->words = connects();
		hello(one->words, 0);
	}
	if (one->beats->ended) {
		one->beats = connects();
		hello(one->beats, ZCLIENT_SESSION_EVPN_LEASE);
		beat(one);
	}
}

static void waits_done(enum waits what, struct one_bgpd *old, struct one_bgpd *next)
{
	switch (what) {
	case OLD_WORDS:
		hello(old->words, 0);
		break;
	case OLD_BEATS:
		hello(old->beats, ZCLIENT_SESSION_EVPN_LEASE);
		beat(old);
		break;
	case OLD_WORDS_END:
		if (!old->words->ended)
			zserv_close_client(old->words);
		break;
	case OLD_BEATS_END:
		if (!old->beats->ended)
			zserv_close_client(old->beats);
		break;
	case NEXT_WORDS:
		hello(next->words, 0);
		break;
	case NEXT_BEATS:
		hello(next->beats, ZCLIENT_SESSION_EVPN_LEASE);
		beat(next);
		break;
	case WAITS:
		break;
	}
}

/* The heartbeat of another bgpd comes on a newer connection than that of zebra's one. */
static void newer_heartbeat_row(void)
{
	struct one_bgpd other = { .words = connects(), .breaks = 3, .until = 1 };
	struct one_bgpd one = { .words = connects(), .beats = connects(), .breaks = 5 };

	one.until = evpn_lease_now() + 60000;
	other.beats = connects();
	hello(other.words, 0);
	hello(one.words, 0);
	hello(one.beats, ZCLIENT_SESSION_EVPN_LEASE);
	hello(other.beats, ZCLIENT_SESSION_EVPN_LEASE);
	beat(&one);
	beat(&other);
	says_open(&one, VNI_10, 5);
	check_form("next bgpd: a heartbeat of another one that comes later closes nothing",
		   "closed, locked, 10");
	zserv_close_client(other.words);
	zserv_close_client(other.beats);
	check_form("next bgpd: nor does the end of that one", "closed, locked, 10");
	zserv_close_client(one.words);
	check_form("next bgpd: its own end does", "closed, locked");
}

/*
 * bgpd was killed and the next one is there, and zebra, which is slow, has read nothing of
 * both. It comes to their HELLOs and to the ends in any order, the connections themselves were
 * made one bgpd behind the other.
 */
static void next_bgpd_rows(void)
{
	unsigned int orders = 0, opens = 0, early = 0;

	heartbeats_count(true);
	for (unsigned int order = 0; order < 4 * 6 * 6 * 6 * 6 * 6 * 6; order++) {
		struct one_bgpd old = { .breaks = 3 }, next = { .breaks = 5 };
		unsigned int left = order / 4, seen = 0;
		enum waits nth[WAITS];

		for (unsigned int i = 0; i < WAITS; i++, left /= WAITS) {
			nth[i] = left % WAITS;
			seen |= 1U << nth[i];
		}
		if (seen != (1U << WAITS) - 1)
			continue;
		orders++;

		if (order & 1)
			old.beats = connects();
		old.words = connects();
		if (!(order & 1))
			old.beats = connects();
		if (order & 2)
			next.beats = connects();
		next.words = connects();
		if (!(order & 2))
			next.beats = connects();
		old.until = next.until = evpn_lease_now() + 60000;

		for (unsigned int i = 0; i < WAITS; i++) {
			waits_done(nth[i], &old, &next);
			says_open(&next, VNI_10, 5);
			early += vlan_is_open(10) &&
				 next.beats->generation != next.words->generation;
		}
		connects_again(&next);
		says_open(&next, VNI_10, 5);
		opens += vlan_is_open(10);
		if (!vlan_is_open(10))
			printf("  it stays closed: order %u\n", order);

		zserv_close_client(next.words);
		zserv_close_client(next.beats);
		early += vlan_is_open(10);
	}
	check_form("next bgpd: none is there", "closed, locked");
	snprintfrr(told, sizeof(told), "%u of %u, %u", opens, orders, early);
	check("next bgpd: in each order of the ends and the HELLOs it opens the VLAN",
	      "2880 of 2880, 0");

	newer_heartbeat_row();
	heartbeats_count(false);
	settle();
	told[0] = '\0';
}

/* A VLAN of a single-active segment is open while a neighbor holds this node */
static void lease_rows(void)
{
	uint64_t number;

	configure(true, false);
	word(VNI_10, EVPN_DF_WORD_OPEN);
	check_form("lease: a neighbor holds this node", "closed, locked, 10");

	number = port->es_info.es->df_newest;
	sign_is(EVPN_LEASE_WAITS);
	check_form("lease: bgpd does not renew it", "closed, locked");
	word(VNI_10, EVPN_DF_WORD_OPEN);
	check_form("lease: a word opens nothing then", "closed, locked");
	sign_is(EVPN_LEASE_HOLDS);
	check_form("lease: it goes on without a break, the word counts", "closed, locked, 10");
	check(port->es_info.es->df_newest == number ? "lease: and bgpd was asked nothing"
						    : "lease: bgpd was asked again",
	      "");

	sign_is(EVPN_LEASE_BROKEN);
	check_form("lease: a break", "closed, locked");
	check(port->es_info.es->df_newest > number ? "lease: bgpd is asked by a new number"
						   : "lease: bgpd is not asked again",
	      "");
	sign_is(EVPN_LEASE_HOLDS);
	check_form("lease: a neighbor holds again, the word of before is gone", "closed, locked");
	word(VNI_10, EVPN_DF_WORD_OPEN);
	check_form("lease: a new word", "closed, locked, 10");

	sign = EVPN_LEASE_BROKEN;
	word(VNI_10, EVPN_DF_WORD_OPEN);
	check_form("lease: a word that was on its way in a break", "closed, locked");
	word(VNI_10, EVPN_DF_WORD_OPEN);
	check_form("lease: the one behind it", "closed, locked, 10");

	configure(false, false);
	port_word(EVPN_PORT_FREE, 0);
	word(VNI_10, EVPN_DF_WORD_FORWARDER);
	sign_is(EVPN_LEASE_WAITS);
	check_form("lease: an all-active segment asks nobody", "open, 10");
	sign = EVPN_LEASE_HOLDS;
}

/* No VLAN is open at a port that the file for the stop script does not name */
static void closing_rows(void)
{
	const struct zevpn_dp_facts facts = {};
	const struct zevpn_dp_evidence evidence = {};
	const struct zevpn_dp_pass pass = {};
	const struct zevpn_dp_view view = { .facts = &facts, .evidence = &evidence, .pass = &pass };
	char dir[sizeof(frr_runstatedir)];

	member_bypass(false);
	strlcpy(dir, frr_runstatedir, sizeof(dir));
	strlcpy(frr_runstatedir, "/nonexistent", sizeof(frr_runstatedir));
	configure(true, false);
	word(VNI_10, EVPN_DF_WORD_OPEN);
	check_form("file: it cannot be written", "closed, locked");
	strlcpy(frr_runstatedir, dir, sizeof(frr_runstatedir));
	/* the loop has ended a pass that saw nothing */
	zebra_evpn_lease_pass(&view, 0);
	check_form("file: it can", "closed, locked, 10");
	configure(false, false);
	port_word(EVPN_PORT_FREE, 0);
	word(VNI_10, EVPN_DF_WORD_FORWARDER);
	check_form("file: the segment is all-active", "open, 10");
}

/* The files in the run directory that zebra cannot take for its own */
enum old_file {
	/* it cannot be opened */
	OLD_LOOP,
	/* somebody else's */
	OLD_FOREIGN,
	/* it ends in the middle of its text */
	OLD_CUT,
	/* one of its lines names no port */
	OLD_LINE,
	OLD_FILES,
};

#define OLD_HEAD "# zebra: closes the ports of single-active Ethernet segments\n"

static void old_file_put(enum old_file kind)
{
	static const char *const texts[OLD_FILES] = {
		[OLD_FOREIGN] = "# port 7 old1\n# end\n",
		[OLD_CUT] = OLD_HEAD "# port 7 old1\nqdisc add dev",
		[OLD_LINE] = OLD_HEAD "# port 7 old 1\n# end\n",
	};
	char path[MAXPATHLEN];
	FILE *file;

	snprintfrr(path, sizeof(path), "%s/evpn-closed.tc", frr_runstatedir);
	unlink(path);
	if (kind == OLD_LOOP) {
		assert(!symlink("evpn-closed.tc", path));
		return;
	}
	file = fopen(path, "w");
	assert(file);
	fputs(texts[kind], file);
	fclose(file);
}

static bool old_file_there(enum old_file kind)
{
	char path[MAXPATHLEN], line[128] = "";
	bool has = false;
	struct stat st;
	FILE *file;

	snprintfrr(path, sizeof(path), "%s/evpn-closed.tc", frr_runstatedir);
	if (kind == OLD_LOOP)
		return !lstat(path, &st) && S_ISLNK(st.st_mode);
	file = fopen(path, "r");
	while (file && fgets(line, sizeof(line), file))
		has = has || !strncmp(line, "# port 7 old", strlen("# port 7 old"));
	if (file)
		fclose(file);
	return has;
}

/*
 * An earlier zebra left a file that this one cannot read: ports can be open that only the
 * file names. It stays, and no port of this zebra comes into another one, so none opens.
 */
static void old_file_rows(void)
{
	static const char *const kinds[OLD_FILES] = {
		[OLD_LOOP] = "cannot be opened",
		[OLD_FOREIGN] = "is not zebra's",
		[OLD_CUT] = "is cut off",
		[OLD_LINE] = "names no port",
	};
	const struct zevpn_dp_facts facts = {};
	/* nobody has a filter */
	const struct zevpn_dp_evidence evidence = { .qdiscs = ZEVPN_DP_QDISCS_READ };
	const struct zevpn_dp_pass pass = { .ended = 1 };
	const struct zevpn_dp_view view = { .facts = &facts, .evidence = &evidence, .pass = &pass };
	char name[80], path[MAXPATHLEN];

	configure(false, false);
	zebra_evpn_lease_pass(&view, 0);
	for (enum old_file kind = 0; kind < OLD_FILES; kind++) {
		old_file_put(kind);
		zebra_evpn_lease_init();
		configure(true, false);
		word(VNI_10, EVPN_DF_WORD_OPEN);
		snprintfrr(name, sizeof(name), "old file: one that %s stays", kinds[kind]);
		snprintfrr(told, sizeof(told), "%s", old_file_there(kind) ? "there" : "gone");
		check(name, "there");
		snprintfrr(name, sizeof(name), "old file: one that %s lets no VLAN open",
			   kinds[kind]);
		check_form(name, "closed, locked");
		/* the operator has looked at its ports, and takes it away */
		snprintfrr(path, sizeof(path), "%s/evpn-closed.tc", frr_runstatedir);
		unlink(path);
		zebra_evpn_lease_pass(&view, 0);
		snprintfrr(name, sizeof(name), "old file: one that %s is gone", kinds[kind]);
		check_form(name, "closed, locked, 10");
		configure(false, false);
		zebra_evpn_lease_pass(&view, 0);
	}
	port_word(EVPN_PORT_FREE, 0);
}

/* The kernel says whether the bridge filters VLANs. The look at the instance comes behind. */
static void bridge_filters(bool filters)
{
	struct zebra_l2info_bridge said = {};

	said.bridge.vlan_aware = filters;
	zebra_l2_bridge_add_update(port->brslave_info.br_if, &said);
}

static void instance_look(vni_t vni, bool filters)
{
	struct zebra_evpn *zevpn = zebra_evpn_lookup(vni);

	((struct zevpn_binding *)zevpn->binding)->held.place.filters = filters;
	zebra_evpn_update_all_es(zevpn);
}

static void one_domain_rows(void)
{
	struct zevpn_binding *at = (struct zevpn_binding *)zebra_evpn_lookup(VNI_10)->binding;
	struct interface *bridge = port->brslave_info.br_if;

	configure(true, false);
	word(VNI_10, EVPN_DF_WORD_OPEN);
	check_form("one domain: the bridge filters, the VLAN of the EVI is open",
		   "closed, locked, 10");
	at->held.place.vlan = 30;
	check_form("one domain: the VNI has another VLAN, the word was for the one before",
		   "closed, locked");
	at->held.place.vlan = 10;
	at->held.place.bridge.incarnation = 7;
	check_form("one domain: the bridge is another one with the same number", "closed, locked");
	at->held.place.bridge.incarnation = 0;
	bridge_filters(false);
	check_form("one domain: the bridge filters no more, the word was for a VLAN",
		   "closed, locked");
	instance_look(VNI_10, false);
	check_form("one domain: the EVI has no word yet", "closed, locked");
	word(VNI_10, EVPN_DF_WORD_NOT);
	check_form("one domain: another node serves", "closed, locked");
	word(VNI_10, EVPN_DF_WORD_FORWARDER);
	check_form("one domain: a word for all-active opens nothing", "closed, locked");
	word(VNI_10, EVPN_DF_WORD_OPEN);
	check_form("one domain: the whole port is open", "closed, locked, whole");
	word(VNI_10, EVPN_DF_WORD_NONE);
	check_form("one domain: the word is taken back", "closed, locked");
	word(VNI_10, EVPN_DF_WORD_OPEN);
	instance_ready(zebra_evpn_lookup(VNI_10), false);
	check_form("one domain: the EVI is announced no more", "closed, locked");
	instance_ready(zebra_evpn_lookup(VNI_10), true);
	word(VNI_10, EVPN_DF_WORD_OPEN);
	check_form("one domain: open again", "closed, locked, whole");

	bridge_filters(true);
	check_form("one domain: the bridge filters, the word was for the whole port",
		   "closed, locked");
	instance_look(VNI_10, true);
	check_form("one domain: the VLAN has no word yet", "closed, locked");
	word(VNI_10, EVPN_DF_WORD_OPEN);
	check_form("one domain: its VLAN is open", "closed, locked, 10");

	bridge_filters(false);
	instance_look(VNI_10, false);
	word(VNI_10, EVPN_DF_WORD_OPEN);
	port->brslave_info.br_if = NULL;
	check_form("one domain: the port left the bridge, its EVI is there still",
		   "closed, locked");
	port->brslave_info.br_if = bridge;
	configure(true, true);
	word(VNI_10, EVPN_DF_WORD_OPEN);
	check_form("one domain: no word opens a disabled port", "closed, locked");
	configure(false, false);
	port_word(EVPN_PORT_FREE, 0);
	word(VNI_10, EVPN_DF_WORD_FORWARDER);
	check_form("one domain: an all-active port is not closed", "open");
}

/* the rows of the port that the kernel has still to take away */
static unsigned int rows_owed;

__typeof__(zfdb_br_owed) __wrap_zfdb_br_owed;

unsigned int __wrap_zfdb_br_owed(const struct interface *ifp, vlanid_t vlan)
{
	return rows_owed;
}

__typeof__(zebra_evpn_es_evi_left) __wrap_zebra_evpn_es_evi_left;

/* bgpd is told that an EVI has left a segment */
void __wrap_zebra_evpn_es_evi_left(struct zebra_evpn_es *es, const struct zebra_evpn *zevpn,
				   bool closed)
{
	snprintfrr(told + strlen(told), sizeof(told) - strlen(told), "%s%u left%s",
		   told[0] ? " | " : "", zevpn->vni, closed ? ", closed" : "");
}

__typeof__(zevpn_dp_picture_closed) __wrap_zevpn_dp_picture_closed;
__typeof__(zebra_evpn_mh_dp_es_of) __wrap_zebra_evpn_mh_dp_es_of, __real_zebra_evpn_mh_dp_es_of;
__typeof__(zebra_evpn_hosts_read_ahead) __wrap_zebra_evpn_hosts_read_ahead,
	__real_zebra_evpn_hosts_read_ahead;
__typeof__(zserv_send_message) __wrap_zserv_send_message;

/* what bgpd hears of the hosts is told too, and a look has the segment */
static bool hosts_too;
static void events_run(void);

/* whether the kernel lets no frame of any VLAN pass */
static bool seen_closed;

bool __wrap_zevpn_dp_picture_closed(struct zebra_tc_vlans *closed,
				    const struct zevpn_dp_picture *picture,
				    const struct zevpn_dp_es *es)
{
	memset(closed, seen_closed ? 0xff : 0, sizeof(*closed));
	return true;
}

/* The one domain of a bridge that does not filter gets another VNI, rows of its hosts are owed */
static void replaced_domain_rows(void)
{
	struct interface *bridge = port->brslave_info.br_if;
	struct zebra_evpn *evpn_10 = zebra_evpn_lookup(VNI_10);
	struct zebra_evpn *evpn_20 = instance_new(VNI_20, bridge, 0);

	configure(true, false);
	bridge_filters(false);
	instance_look(VNI_10, false);
	instance_look(VNI_20, false);
	word(VNI_10, EVPN_DF_WORD_OPEN);
	settle();
	told[0] = '\0';
	rows_owed = 1;
	zebra_evpn_acc_bd_follow(evpn_10, NULL, 0);
	zebra_evpn_acc_bd_follow(evpn_20, bridge, 10);
	check("one domain: it gets another VNI, and a row is owed", "closed, 0 peers");
	rows_owed = 0;
	zevpn_hosts_rows_gone(port->ns_tree_link->ifindex, 0);
	check("one domain: the row went, bgpd is told that the VNI of before has left",
	      "1010 left");
	zevpn_hosts_rows_gone(port->ns_tree_link->ifindex, 0);
	check("one domain: once", "");

	configure(false, false);
	zebra_evpn_acc_bd_follow(evpn_20, NULL, 0);
	zebra_evpn_acc_bd_follow(evpn_10, bridge, 10);
	zebra_evpn_del(evpn_20);
	instance_look(VNI_10, false);
	settle();
	told[0] = '\0';
}

/* A look at the segment is complete. anew: it began behind all that has changed */
static void look_ends(bool closed, bool anew)
{
	struct zebra_evpn_es *es = port->es_info.es;

	seen_closed = closed;
	if (anew)
		es->dp_changes.began = es->dp_changes.now;
	zevpn_hosts_looked(es, NULL, NULL);
}

/* The one domain of the bridge leaves the port, and one row of its hosts is owed or none */
static void domain_leaves(unsigned int rows)
{
	struct zebra_evpn *evpn_10 = zebra_evpn_lookup(VNI_10);

	configure(true, false);
	if (!zebra_evpn_es_evi_find(port->es_info.es, evpn_10))
		zebra_evpn_acc_bd_follow(evpn_10, port->brslave_info.br_if, 10);
	instance_look(VNI_10, false);
	settle();
	rows_owed = rows;
	zebra_evpn_acc_bd_follow(evpn_10, NULL, 0);
	settle();
	told[0] = '\0';
}

/* Each way in which bgpd hears that an EVI has left, and whether it was seen closed then */
static void left_rows(void)
{
	struct interface *bridge = port->brslave_info.br_if;
	struct zebra_evpn *evpn_10 = zebra_evpn_lookup(VNI_10);

	bridge_filters(false);
	domain_leaves(0);
	look_ends(true, false);
	check("left: a look from before its end shows nothing", "");
	look_ends(false, true);
	check("left: a look that shows it open", "");
	look_ends(true, true);
	check("left: a look shows it closed", "1010 left, closed");

	domain_leaves(1);
	look_ends(true, true);
	check("left: seen closed, and a row is owed", "");
	rows_owed = 0;
	zevpn_hosts_rows_gone(port->ns_tree_link->ifindex, 0);
	check("left: the last row went behind that look", "1010 left, closed");

	domain_leaves(1);
	rows_owed = 0;
	zevpn_hosts_rows_gone(port->ns_tree_link->ifindex, 0);
	check("left: the last row went and no look has ended", "");
	zevpn_hosts_left_end(NULL, evpn_10);
	check("left: its instance ends before a look", "1010 left");

	domain_leaves(1);
	look_ends(true, true);
	zevpn_hosts_left_end(NULL, evpn_10);
	check("left: its instance ends, seen closed and a row is owed", "1010 left");

	domain_leaves(1);
	look_ends(true, true);
	zevpn_hosts_left_end(port->es_info.es, NULL);
	check("left: the segment ends, seen closed and a row is owed", "1010 left");

	domain_leaves(0);
	port->brslave_info.br_if = NULL;
	look_ends(true, true);
	port->brslave_info.br_if = bridge;
	check("left: the port is in no bridge any more", "1010 left");

	domain_leaves(0);
	configure(false, false);
	told[0] = '\0';
	look_ends(true, true);
	check("left: the segment is all-active by then", "1010 left");

	domain_leaves(0);
	zebra_evpn_acc_bd_follow(evpn_10, bridge, 10);
	settle();
	told[0] = '\0';
	look_ends(true, true);
	check("left: it is back before a look", "");

	configure(false, false);
	instance_look(VNI_10, false);
	settle();
	told[0] = '\0';
}

/* Two bgpd that are there at once count alike */
/* What bgpd hears of the port, one after the other, without what is only said again */
static char links_said[64];

static const char *const link_says[] = {
	[ZAPI_EVPN_ES_DOWN] = "down",
	[ZAPI_EVPN_ES_UP] = "up",
	[ZAPI_EVPN_ES_WAITS] = "waits",
};

static void link_said(struct stream *msg)
{
	const char *last = strrchr(links_said, ' ');
	const char *says;
	struct ipaddr from;
	uint8_t link;

	stream_forward_getp(msg, sizeof(esi_t));
	if (!stream_get_ipaddr(msg, &from))
		assert(!"a segment without an address");
	link = stream_getc(msg);
	assert(link < array_size(link_says));
	says = link_says[link];
	if (!strmatch(last ? last + 1 : links_said, says))
		snprintfrr(links_said + strlen(links_said), sizeof(links_said) - strlen(links_said),
			   "%s%s", links_said[0] ? ", " : "", says);
}

/* What bgpd is sent, in its order: the end of a host, of an address, and the word that a VLAN is closed */
int __wrap_zserv_send_message(struct zserv *client, struct stream *msg)
{
	struct zmsghdr hdr;

	if (!zapi_parse_header(msg, &hdr))
		assert(!"a message without a header");
	if (hdr.command == ZEBRA_LOCAL_ES_ADD)
		link_said(msg);
	if (hosts_too && (hdr.command == ZEBRA_MACIP_DEL || hdr.command == ZEBRA_EVPN_ES_CLOSED))
		snprintfrr(told + strlen(told), sizeof(told) - strlen(told), "%s%s",
			   told[0] ? " | " : "",
			   hdr.command == ZEBRA_MACIP_DEL ? "goes" : "closed");
	stream_free(msg);
	return 0;
}

const struct zevpn_dp_es *__wrap_zebra_evpn_mh_dp_es_of(const struct zevpn_dp_facts *facts,
							const struct zebra_evpn_es *es)
{
	static const struct zevpn_dp_es fact;

	return hosts_too ? &fact : __real_zebra_evpn_mh_dp_es_of(facts, es);
}

/* nobody answers the reads that zebra asks for here */
bool __wrap_zebra_evpn_hosts_read_ahead(void)
{
	return !hosts_too && __real_zebra_evpn_hosts_read_ahead();
}

/* A host with two addresses is at the port, and bgpd has it */
static void host_is_here(struct zebra_evpn *zevpn)
{
	static const struct ethaddr mac = { { 0x00, 0x00, 0x5e, 0x00, 0x53, 0x0a } };
	static const char *const addresses[] = { "198.51.100.1", "2001:db8::1" };
	struct interface *bridge = port->brslave_info.br_if;
	struct ipaddr ip;

	zebra_evpn_add_update_local_mac(zevpn, port->ifp, &mac, 10, false, false, false,
					zebra_evpn_mac_lookup(zevpn, &mac));
	for (unsigned int i = 0; i < array_size(addresses); i++) {
		assert(!str2ipaddr(addresses[i], &ip));
		zebra_evpn_local_neigh_update(zevpn, bridge, &ip, &mac, false, ZADDR_HOST_ANSWERED,
					      ZADDR_SPOKE);
	}
	events_run();
	settle();
	told[0] = '\0';
}

/* bgpd hears that a VLAN is closed, or has left, when it has lost each address of the hosts there */
static void hosts_told_rows(void)
{
	struct zebra_evpn *evpn_10 = zebra_evpn_lookup(VNI_10);
	struct interface *bridge = port->brslave_info.br_if;
	struct zserv client = bgpd_new(session);

	zserv_client_list_add_tail(&zrouter.client_list, &client);
	configure(true, false);
	word(VNI_10, EVPN_DF_WORD_OPEN);
	settle();
	host_is_here(evpn_10);
	hosts_too = true;
	zebra_evpn_es_role_said(VNI_10, &esi, life(VNI_10), EVPN_DF_WORD_NOT, 1, session);
	settle();
	told[0] = '\0';
	look_ends(true, true);
	for (unsigned int i = 0; i < 4; i++)
		events_run();
	check("hosts: the VLAN closes, bgpd loses them in front of the word on it",
	      "goes | goes | goes | closed");

	zebra_evpn_es_role_said(VNI_10, &esi, life(VNI_10), EVPN_DF_WORD_OPEN, 2, session);
	settle();
	host_is_here(evpn_10);
	zebra_evpn_acc_bd_follow(evpn_10, NULL, 0);
	look_ends(true, true);
	for (unsigned int i = 0; i < 4; i++)
		events_run();
	check("hosts: the VLAN leaves, bgpd loses them in front of the word on it",
	      "goes | goes | goes | closed, 0 peers | 1010 left, closed");
	hosts_too = false;

	zebra_evpn_acc_bd_follow(evpn_10, bridge, 10);
	configure(false, false);
	settle();
	zserv_client_list_del(&zrouter.client_list, &client);
	told[0] = '\0';
}

static void counted_words_rows(void)
{
	const struct zebra_evpn_es *es = port->es_info.es;
	const struct zevpn_hosts_word *key;

	configure(true, false);
	zebra_evpn_es_role_said(VNI_10, &esi, life(VNI_10), EVPN_DF_WORD_NOT, 1, session);
	zebra_evpn_es_role_said(VNI_10, &esi, life(VNI_10), EVPN_DF_WORD_NOT, 1, session + 1);
	key = &zebra_evpn_es_evi_find((struct zebra_evpn_es *)es, zebra_evpn_lookup(VNI_10))
		       ->hosts.word;
	settle();
	snprintfrr(told, sizeof(told), "count %u, session +%u", key->count, key->session - session);
	check("counted words: the hosts are looked at for the word of the new bgpd",
	      "count 1, session +1");
	session++;
	configure(false, false);
	settle();
	told[0] = '\0';
}

/* Whether this node is one of the segment's, and the mode that it says of it with that */
static void check_member(const char *name, const char *want)
{
	const struct zebra_evpn_es *es = port->es_info.es;

	snprintfrr(told, sizeof(told), "%s, %u single-active", es->member ? "member" : "no member",
		   es->single_active_cnt);
	check(name, want);
}

static void member_rows(void)
{
	zebra_evpn_remote_es_cleanup(session, NULL);
	session++;
	configure(false, false);
	check_member("member: bgpd has said nothing", "no member, 0 single-active");
	port_word(EVPN_PORT_WAIT, 0);
	check_member("member: its ES route is out", "member, 0 single-active");
	configure(true, false);
	check_member("member: said to the entry as it was", "no member, 0 single-active");
	port_word(EVPN_PORT_WAIT, 0);
	check_member("member: said to the entry of now", "member, 1 single-active");
	instance_ready(zebra_evpn_lookup(VNI_10), false);
	instance_ready(zebra_evpn_lookup(VNI_10), true);
	port_word(EVPN_PORT_SHUT, 1);
	check_member("member: said again with an older number", "member, 1 single-active");
	zebra_evpn_es_if_oper_state_change(port, false);
	check_member("member: the port is down", "no member, 0 single-active");
	zebra_evpn_es_if_oper_state_change(port, true);
	check_member("member: and up, bgpd has said nothing since", "no member, 0 single-active");
	port_word(EVPN_PORT_WAIT, 1);
	check_member("member: a word from before it went down is read",
		     "no member, 0 single-active");
	port_word(EVPN_PORT_WAIT, 0);
	check_member("member: bgpd says it behind that", "member, 1 single-active");
	configure(true, true);
	check_member("member: disabled", "no member, 0 single-active");
	configure(true, false);
	port_word(EVPN_PORT_WAIT, 0);
	check_member("member: enabled", "member, 1 single-active");
	zebra_evpn_remote_es_cleanup(session, NULL);
	session++;
	check_member("member: the session of bgpd is over", "no member, 0 single-active");
	port_word(EVPN_PORT_WAIT, 0);
	check_member("member: the next one says it", "member, 1 single-active");
	/* bgpd is told that the segment ends */
	zmh_info->es_base_evpn = NULL;
	zebra_evpn_es_base_seek();
	check_member("member: no EVPN instance is left", "no member, 0 single-active");
	port_word(EVPN_PORT_WAIT, 0);
	check_member("member: said before bgpd heard of it", "no member, 0 single-active");
	originator_set();
	check_member("member: an instance is back", "no member, 0 single-active");
	port_word(EVPN_PORT_WAIT, 0);
	check_member("member: and bgpd says it anew", "member, 1 single-active");
}

/*
 * The segment ends for bgpd and is back while a word of before still waits. A port that is
 * locked, with no EVI that is ready: the word is about a segment that is over.
 */
static void word_of_before_rows(void)
{
	struct zebra_evpn *evpn_10 = zebra_evpn_lookup(VNI_10);
	uint64_t before;

	configure(true, false);
	instance_ready(evpn_10, false);
	configure(false, false);
	check_form("before: the port waits for bgpd", "closed, locked");
	before = port->es_info.es->df_newest;
	zmh_info->es_base_evpn = NULL;
	zebra_evpn_es_base_seek();
	originator_set();
	port_word(EVPN_PORT_FREE, port->es_info.es->df_newest - before);
	check_form("before: a word for the segment of before frees no port", "closed, locked");
	check_member("before: nor does it make this node one of the segment",
		     "no member, 0 single-active");
	port_word(EVPN_PORT_FREE, 0);
	check_form("before: what bgpd says of the one of now does", "open");
	instance_ready(evpn_10, true);
}

/* ------------------------------------------------------------------ */
/* words that arrive late                                             */
/* ------------------------------------------------------------------ */

/*
 * bgpd says one word for what it has read. Then one or two events happen in zebra, and the
 * word is read behind them. Where what it is about has ended meanwhile it may change nothing:
 * the port of a segment has a life from an attachment, or from the moment that bgpd is told
 * of it, to its end, an EVI has one from each number that it was given. And a word that frees
 * the port counts for the newest number alone.
 */
enum late_event {
	L_PORT_DOWN,
	L_PORT_UP,
	L_PORT_FLAPS,
	L_ATTACHED_ANEW,
	L_OTHER_SEGMENT_AND_BACK,
	L_EVI_GOES,
	L_EVI_COMES,
	L_INSTANCE_GOES,
	L_INSTANCE_COMES,
	L_INSTANCE_GOES_AND_COMES,
	L_ALL_ACTIVE,
	L_SINGLE_ACTIVE,
	L_DISABLED,
	L_BYPASS,
	L_NO_BYPASS,
	L_FOUND_CLOSED,
	L_EVENTS,
};

static const char *const late_names[L_EVENTS] = {
	[L_PORT_DOWN] = "the port goes down",
	[L_PORT_UP] = "the port comes up",
	[L_PORT_FLAPS] = "the port flaps",
	[L_ATTACHED_ANEW] = "the segment is attached anew",
	[L_OTHER_SEGMENT_AND_BACK] = "another segment is attached, then this one",
	[L_EVI_GOES] = "the EVI goes",
	[L_EVI_COMES] = "the EVI comes",
	[L_INSTANCE_GOES] = "the last EVPN instance goes",
	[L_INSTANCE_COMES] = "an EVPN instance comes",
	[L_INSTANCE_GOES_AND_COMES] = "the last EVPN instance goes and returns",
	[L_ALL_ACTIVE] = "commit: all-active",
	[L_SINGLE_ACTIVE] = "commit: single-active",
	[L_DISABLED] = "commit: disabled",
	[L_BYPASS] = "LACP bypass begins",
	[L_NO_BYPASS] = "LACP bypass ends",
	[L_FOUND_CLOSED] = "rows of an earlier zebra are found",
};

enum late_start {
	L_FROM_OPEN,
	L_FROM_LOCKED,
	L_FROM_LOCKED_NO_EVI,
	L_FROM_SINGLE_ACTIVE,
	L_STARTS,
};

static const char *const late_starts[L_STARTS] = {
	[L_FROM_OPEN] = "all-active, free, forwarder",
	[L_FROM_LOCKED] = "all-active, locked",
	[L_FROM_LOCKED_NO_EVI] = "all-active, locked, no EVI is ready",
	[L_FROM_SINGLE_ACTIVE] = "single-active, open",
};

static const struct late_word {
	const char *name;
	bool of_port, member;
	enum evpn_port_word port;
	enum evpn_df_word evi;
} late_words[] = {
	{ "port: free, a member", true, true, EVPN_PORT_FREE },
	{ "port: free, no member", true, false, EVPN_PORT_FREE },
	{ "port: wait, a member", true, true, EVPN_PORT_WAIT },
	{ "port: wait, no member", true, false, EVPN_PORT_WAIT },
	{ "port: shut, a member", true, true, EVPN_PORT_SHUT },
	{ "EVI: forwarder", .evi = EVPN_DF_WORD_FORWARDER },
	{ "EVI: alone", .evi = EVPN_DF_WORD_ALONE },
	{ "EVI: open", .evi = EVPN_DF_WORD_OPEN },
	{ "EVI: not", .evi = EVPN_DF_WORD_NOT },
};

/* the lives of the port and of the EVI, counted here and not in zebra */
static unsigned int port_lives, evi_lives;
/* the lives of the segment at the port, and the one that bgpd's last word for the port is of */
static unsigned int es_lives, said_life;
static bool up, there, bypass;
static struct interface *late_bridge;

static struct zebra_evpn *late_evpn(void)
{
	return zebra_evpn_lookup(VNI_10);
}

static void late_attach(const esi_t *segment)
{
	esi_t mine = *segment;

	if (port->es_info.es)
		zebra_evpn_es_detach(port->es_info.es);
	zebra_evpn_es_attach(port, &mine);
	bridge_set(late_bridge);
	zebra_evpn_update_all_es(late_evpn());
	/* zebra asks the device, which is up here */
	up = true;
	port_lives++;
	evi_lives++;
	es_lives++;
}

/* The segment is taken off the port. A peer has it still, so zebra keeps what it knows of it. */
static void segment_leaves_rows(void)
{
	const struct zebra_evpn_es *es;

	late_bridge = port->brslave_info.br_if;
	configure(true, false);
	port_word(EVPN_PORT_SHUT, 0);
	peer(1, true);
	settle();
	told[0] = '\0';
	check_member("leaves: this node is one of the segment", "member, 1 single-active");
	zebra_evpn_es_detach(port->es_info.es);
	es = zebra_evpn_es_find(&esi);
	snprintfrr(told, sizeof(told), "%s, %u single-active, %s",
		   !es		? "gone"
		   : es->member ? "member"
				: "no member",
		   es ? es->single_active_cnt : 0,
		   es && es->port_said.newest ? "said" : "not said");
	check("leaves: and is none without the port", "no member, 0 single-active, not said");
	peer(1, false);
	late_attach(&esi);
}

static bool instance_there(bool now)
{
	if (there == now)
		return false;
	there = now;
	if (now) {
		originator_set();
	} else {
		zmh_info->es_base_evpn = NULL;
		zebra_evpn_es_base_seek();
	}
	port_lives++;
	evi_lives++;
	return true;
}

static bool entry_now(bool single_active, bool disabled)
{
	const struct zebra_evpn_es *es = port->es_info.es;
	const enum evpn_es_entry was = es->entry;

	configure(single_active, disabled);
	/* what was said to the entry as it was */
	evi_lives += es->entry != was;
	es_lives += es->entry != was;
	return es->entry != was;
}

static bool late_does(enum late_event event)
{
	static const esi_t other = { { 0x00, 9, 9, 9, 9, 9, 9, 9, 9, 9 } };
	const bool ready = CHECK_FLAG(late_evpn()->flags, ZEVPN_READY_FOR_BGP);

	switch (event) {
	case L_PORT_DOWN:
	case L_PORT_UP:
		if (up == (event == L_PORT_UP))
			return false;
		up = !up;
		zebra_evpn_es_if_oper_state_change(port, up);
		evi_lives++;
		es_lives += !up;
		return true;
	case L_PORT_FLAPS:
		if (!up)
			return false;
		zebra_evpn_es_if_oper_state_change(port, false);
		zebra_evpn_es_if_oper_state_change(port, true);
		evi_lives++;
		es_lives++;
		return true;
	case L_ATTACHED_ANEW:
		late_attach(&esi);
		return true;
	case L_OTHER_SEGMENT_AND_BACK:
		late_attach(&other);
		late_attach(&esi);
		return true;
	case L_EVI_GOES:
	case L_EVI_COMES:
		if (ready == (event == L_EVI_COMES))
			return false;
		instance_ready(late_evpn(), !ready);
		evi_lives++;
		return true;
	case L_INSTANCE_GOES:
		return instance_there(false);
	case L_INSTANCE_COMES:
		return instance_there(true);
	case L_INSTANCE_GOES_AND_COMES:
		return instance_there(false) && instance_there(true);
	case L_ALL_ACTIVE:
		return entry_now(false, false);
	case L_SINGLE_ACTIVE:
		return entry_now(true, false);
	case L_DISABLED:
		return entry_now(true, true);
	case L_BYPASS:
	case L_NO_BYPASS:
		if (bypass == (event == L_BYPASS))
			return false;
		bypass = !bypass;
		member_bypass(bypass);
		return true;
	case L_FOUND_CLOSED:
		zebra_evpn_es_port_was_closed(port->es_info.es);
		return true;
	case L_EVENTS:
		break;
	}
	return false;
}

static void late_begins(enum late_start start)
{
	const bool single = start == L_FROM_SINGLE_ACTIVE;

	if (bypass)
		late_does(L_NO_BYPASS);
	instance_there(true);
	if (!up)
		late_does(L_PORT_UP);
	if (!CHECK_FLAG(late_evpn()->flags, ZEVPN_READY_FOR_BGP))
		instance_ready(late_evpn(), true);
	configure(false, false);
	late_attach(&esi);
	if (single)
		configure(true, false);
	if (start == L_FROM_LOCKED || start == L_FROM_LOCKED_NO_EVI)
		zebra_evpn_es_port_was_closed(port->es_info.es);
	if (start == L_FROM_LOCKED_NO_EVI)
		instance_ready(late_evpn(), false);
	port_word(start == L_FROM_OPEN ? EVPN_PORT_FREE : EVPN_PORT_WAIT, 0);
	if (start == L_FROM_OPEN)
		word(VNI_10, EVPN_DF_WORD_FORWARDER);
	else if (single)
		word(VNI_10, EVPN_DF_WORD_OPEN);
	said_life = es_lives;
}

static const char *late_form(void)
{
	static char form[2][160];
	static unsigned int at;
	const struct zebra_evpn_es *es = port->es_info.es;
	struct zevpn_dp_vlans vlans;

	at = !at;
	zebra_evpn_es_dp_answers(es, &vlans);
	snprintfrr(form[at], sizeof(form[at]), "%s%s%s%s, %s, %u single-active",
		   zebra_evpn_es_dp_closed(es) ? "closed" : "open",
		   es->port_lock.locked ? ", locked" : ", free",
		   zebra_tc_vlans_has(&vlans.answers, 10) ? ", 10" : "",
		   vlans.whole_open ? ", whole" : "", es->member ? "member" : "no member",
		   es->single_active_cnt);
	return form[at];
}

static unsigned int late_red;

#define red_line(...)                                                                             \
	do {                                                                                      \
		printfrr(__VA_ARGS__);                                                            \
		late_red++;                                                                       \
	} while (0)

/* What zebra keeps of the port is what its parts say now */
static void late_judge_parts(enum late_start start, const char *one, const char *two)
{
	const struct zebra_evpn_es *es = port->es_info.es;
	/* LACP bypass is a thing of an all-active segment alone */
	const bool in_bypass = bypass && es->entry == EVPN_ES_ENTRY_ALL_ACTIVE;
	const bool member = up && !in_bypass && es->entry != EVPN_ES_ENTRY_DISABLED &&
			    es->port_said.member && said_life == es_lives;

	if (es->member != member ||
	    es->single_active_cnt != (member && es->entry == EVPN_ES_ENTRY_SINGLE_ACTIVE))
		red_line("red|%s|%s|%s||the member is not what its parts say: %s\n",
			 late_starts[start], one, two, late_form());
	if (!there && (es->port_said.member || es->port_said.newest))
		red_line("red|%s|%s|%s||a word stands without a segment at bgpd\n",
			 late_starts[start], one, two);
}

static void late_run(enum late_start start, int one, int two, unsigned int more,
		     const struct late_word *w)
{
	struct zapi_evpn_es_port said = { .word = w->port, .member = w->member };
	unsigned int port_life, evi_life, es_life;
	const char *before, *behind;
	const struct zebra_evpn_es *es;
	uint64_t evi;
	bool counts;

	late_begins(start);
	port_life = port_lives;
	evi_life = evi_lives;
	es_life = es_lives;
	said.newest = port->es_info.es->df_newest;
	evi = life(VNI_10);
	if (!late_does(one) || (two >= 0 && !late_does(two)))
		return;
	while (more--)
		(void)late_does(random() % L_EVENTS);
	es = port->es_info.es;
	before = late_form();
	late_judge_parts(start, late_names[one], two >= 0 ? late_names[two] : "");
	if (w->of_port) {
		counts = port_life == port_lives;
		/* one that frees, with an older number, still says who is a member */
		if (counts && w->port == EVPN_PORT_FREE && said.newest != es->df_newest &&
		    es->port_lock.locked) {
			zebra_evpn_es_port_said(&esi, &said, session);
			if (!es->port_lock.locked)
				red_line("red|%s|%s|%s|%s|an older number frees the port\n",
					 late_starts[start], late_names[one],
					 two >= 0 ? late_names[two] : "", w->name);
			return;
		}
		zebra_evpn_es_port_said(&esi, &said, session);
		if (counts)
			said_life = es_life;
	} else {
		counts = evi_life == evi_lives;
		zebra_evpn_es_role_said(VNI_10, &esi, evi, w->evi, 0, session);
	}
	behind = late_form();
	if (!counts && !strmatch(before, behind))
		red_line("red|%s|%s|%s|%s|%s -> %s\n", late_starts[start], late_names[one],
			 two >= 0 ? late_names[two] : "", w->name, before, behind);
	late_judge_parts(start, late_names[one], w->name);
}

static void late_walk(void)
{
	unsigned int runs = 0;

	late_bridge = port->brslave_info.br_if;
	up = there = true;
	for (int start = 0; start < L_STARTS; start++)
		for (size_t w = 0; w < array_size(late_words); w++)
			for (int one = 0; one < L_EVENTS; one++)
				for (int two = -1; two < L_EVENTS; two++, runs++)
					late_run(start, one, two, 0, &late_words[w]);
	srandom(1);
	for (runs = 0; runs < 20000; runs++)
		late_run(random() % L_STARTS, random() % L_EVENTS, random() % L_EVENTS,
			 random() % 8, &late_words[random() % array_size(late_words)]);
	snprintfrr(told, sizeof(told), "%u red", late_red);
	check("late: a word of before changes nothing that began since", "0 red");
}

static unsigned int ends_run;

static void zebra_goes_on(void)
{
	ends_run++;
}

/* What the loop closes at a device */
static const char *shut_fact(const struct interface *ifp)
{
	struct zevpn_dp_view view;
	int64_t now;

	zebra_evpn_mh_dp_view(&view, &now);
	for (unsigned int i = 0; i < view.facts->es_count; i++)
		if (view.facts->ess[i].port == ifp->ifindex)
			return !view.facts->ess[i].closed ? "not closed"
			       : view.facts->ess[i].vlans.port_seen
				       ? "closed"
				       : "closed, its VLANs are awaited";
	return "no segment";
}

static void events_end(struct event *event)
{
	*(bool *)EVENT_ARG(event) = true;
}

static void events_run(void)
{
	struct event event;
	bool over = false;

	event_add_event(zrouter.master, events_end, &over, 0, NULL);
	while (!over && event_fetch(zrouter.master, &event))
		event_call(&event);
}

static void end_rows(void)
{
	const struct zevpn_dp_facts facts = {};
	const struct zevpn_dp_evidence evidence = { .qdiscs = ZEVPN_DP_QDISCS_READ };
	const struct zevpn_dp_pass pass = { .ended = 1 };
	const struct zevpn_dp_view view = { .facts = &facts, .evidence = &evidence, .pass = &pass };
	struct interface *old = dev_new("old1", ZEBRA_IF_OTHER);
	char file[MAXPATHLEN];
	FILE *left;
	bool waits;

	late_begins(L_FROM_SINGLE_ACTIVE);
	check_form("end: the port is open", "closed, locked, whole");
	/*
	 * An earlier zebra had a segment at another one, that has another name since then, and
	 * nobody has read the configuration
	 */
	snprintfrr(file, sizeof(file), "%s/evpn-closed.tc", frr_runstatedir);
	left = fopen(file, "w");
	assert(left);
	fprintf(left, OLD_HEAD "# port %d before\n# end\n", old->ifindex);
	fclose(left);
	zebra_evpn_lease_init();
	snprintfrr(told, sizeof(told), "%s", shut_fact(old));
	check("end: a port of an earlier zebra waits for the configuration", "no segment");
	waits = zebra_evpn_lease_end(zebra_goes_on);
	check("end: this node forwards for nobody", "closed, 0 peers");
	/* the loop that looks at the ports has not begun */
	check(waits ? "end: zebra waits" : "end: nothing looks at the port, the script closes it",
	      "");
	snprintfrr(told, sizeof(told), "%s", shut_fact(old));
	check("end: the port of the earlier zebra is closed without the configuration", "closed");
	zrouter.mgmt_config_ready = true;
	zebra_evpn_mh_dp_start_bell();
	snprintfrr(told, sizeof(told), "%s", shut_fact(old));
	check("end: with the configuration it is one without a segment", "no segment");
	check_form("end: no VLAN is asked for any more", "closed, locked");
	word(VNI_10, EVPN_DF_WORD_OPEN);
	check_form("end: and no word opens one", "closed, locked");

	/* its ports are closed, and a segment comes before the loop goes on */
	zebra_evpn_lease_pass(&view, 0);
	configure(false, false);
	configure(true, false);
	events_run();
	check(ends_run ? "end: zebra does not look at a port that came last"
		       : "end: zebra looks again",
	      "");
	zebra_evpn_lease_pass(&view, 0);
	zebra_evpn_lease_pass(&view, 0);
	events_run();
	snprintfrr(told, sizeof(told), "%u", ends_run);
	check("end: all are closed, and zebra goes on once", "1");

	/* the segments go last, one by one */
	zebra_evpn_lease_fini();
	unlink(file);
	configure(false, false);
	configure(true, false);
	settle();
	told[0] = '\0';
	check(access(file, F_OK) ? "end: what goes with zebra leaves no file"
				 : "end: there is a file again",
	      "");
}

/* Whether the wait for the first routes ends within so many seconds, as the show has it */
static bool waits_at_most(unsigned int seconds)
{
	struct json_object *json = json_object_new_object();
	struct json_object *timer;
	unsigned int hours, minutes, rest;
	bool ok;

	zebra_evpn_mh_hold_show_json(json);
	ok = json_object_object_get_ex(json, "startupDelayTimer", &timer) &&
	     sscanf(json_object_get_string(timer), "%u:%u:%u", &hours, &minutes, &rest) == 3 &&
	     hours * 3600 + minutes * 60 + rest <= seconds;
	json_object_free(json);
	return ok;
}

/* What the node does with the hold of a port, by one look at each */
static void hold_rows(void)
{
	struct zebra_evpn_es *es;

	segment_new();
	es = port->es_info.es;
	left_there = true;
	zmh_info->startup_delay_time = 180;
	links_read = true;
	/*
	 * A pass has read the row of an earlier zebra at the links, and nobody has asked the port
	 * since: the first look at the node is the one that finds it.
	 */
	es->hold.seen.looked = es->hold.seen.rows = true;
	load_ends(NULL);
	events_run();
	events_run();
	settle();
	snprintfrr(told, sizeof(told), "%s, %s", es->hold.hold.old ? "found" : "not found",
		   waits_at_most(10) ? "10 s at most" : "longer");
	check("hold: a port of an earlier zebra, found by the look that begins the wait",
	      "found, 10 s at most");

	/* the bond speaks no LACP: nothing keeps the hosts off it */
	es->hold.no_lacp = true;
	es->hold.seen.rows = false;
	zmh_info->uplinks = (struct zebra_admin_uplinks){ .configured = 1, .down = true };
	zebra_evpn_mh_hold_look();
	zebra_evpn_mh_bond_look(port);
	settle();
	snprintfrr(told, sizeof(told), "%s, %s", zebra_evpn_es_is_held(es) ? "held" : "not held",
		   es->rise.up ? "up" : "down");
	check("hold: no uplink, without LACP", "not held, up");
	es->hold.no_lacp = false;
	zebra_evpn_es_hold_run(es);
	settle();
	snprintfrr(told, sizeof(told), "%s, %s", zebra_evpn_es_is_held(es) ? "held" : "not held",
		   es->rise.up ? "up" : "down");
	check("hold: its bond speaks LACP meanwhile", "held, down");

	zmh_info->uplinks = (struct zebra_admin_uplinks){};
	zebra_evpn_es_detach(es);
	settle();
	told[0] = '\0';
}

/* The bond of the port gets a link, or loses it */
static void link_set(struct zebra_if *link, bool joins)
{
	link->zif_slave_type = joins ? ZEBRA_IF_SLAVE_BOND : ZEBRA_IF_SLAVE_NONE;
	link->bondslave_info.bond_if = joins ? port->ifp : NULL;
	if (joins) {
		port->bond_info.mbr_zifs = list_new();
		listnode_add(port->bond_info.mbr_zifs, link);
	} else {
		list_delete(&port->bond_info.mbr_zifs);
	}
}

__typeof__(zebra_evpn_mh_dp_es_changed) __wrap_zebra_evpn_mh_dp_es_changed,
	__real_zebra_evpn_mh_dp_es_changed;
__typeof__(zebra_evpn_es_signal_run) __wrap_zebra_evpn_es_signal_run,
	__real_zebra_evpn_es_signal_run;
/* a pass over the filters was asked for, and what tells the host was looked at */
static bool filters_asked, sign_asked;

void __wrap_zebra_evpn_mh_dp_es_changed(struct zebra_evpn_es *es)
{
	filters_asked = true;
	__real_zebra_evpn_mh_dp_es_changed(es);
}

void __wrap_zebra_evpn_es_signal_run(struct zebra_evpn_es *es)
{
	sign_asked = true;
	__real_zebra_evpn_es_signal_run(es);
}

static void setting(enum zevpn_hold_method method)
{
	static struct zebra_es_conf entry;

	entry = *configured;
	entry.link_hold = method;
	configured = &entry;
	zebra_evpn_es_hold_run(port->es_info.es);
}

/* The setting of the segment changes: what the port, its link and the filters get */
static void check_setting(const char *name, const struct zebra_if *link,
			  enum zevpn_hold_method method, const char *want)
{
	struct zebra_evpn_es *es = port->es_info.es;
	const uint32_t reasons = ZEBRA_ADMIN_BIT(ZEBRA_ADMIN_START_DELAY) |
				 ZEBRA_ADMIN_BIT(ZEBRA_ADMIN_UPLINKS) |
				 ZEBRA_ADMIN_BIT(ZEBRA_ADMIN_STOP);
	struct zevpn_dp_dev dev = { .sign_known = true };

	filters_asked = sign_asked = false;
	setting(method);
	zebra_evpn_es_hold_rows(es, &dev);
	snprintfrr(told, sizeof(told), "%s%s%s%s%s%s",
		   zebra_evpn_es_is_held(es) ? "held" : "not held",
		   CHECK_FLAG(link->admin.reasons, reasons) ? ", links down" : "",
		   dev.out_of_sync ? ", out of sync" : "", dev.short_timeout ? ", each second" : "",
		   filters_asked ? ", filters" : "", sign_asked ? ", sign" : "");
	check(name, want);
}

/* What the operator reads of it, as text and as JSON */
static void check_shown(const char *name, const char *text, const char *json)
{
	const struct zebra_evpn_es *es = port->es_info.es;
	struct json_object *object = json_object_new_object();
	struct vty *vty = vty_new();
	char part[128], *out;

	vty->type = VTY_TERM;
	zebra_evpn_es_hold_show(vty, es, NULL);
	out = buffer_getstr(vty->obuf);
	out[strcspn(out, "\r\n")] = '\0';
	strlcpy(told, out, sizeof(told));
	XFREE(MTYPE_TMP, out);
	vty_close(vty);
	check(name, text);

	zebra_evpn_es_hold_show(NULL, es, object);
	strlcpy(told, json_object_to_json_string_ext(object, JSON_C_TO_STRING_PLAIN), sizeof(told));
	json_object_free(object);
	snprintfrr(part, sizeof(part), "%s, JSON", name);
	check(part, json);
}

/* Each value of the setting, and a change of it while the port serves and while it is held */
static void setting_rows(void)
{
	struct zebra_if *link = dev_new("member2", ZEBRA_IF_OTHER)->info;
	struct zevpn_dp_dev dev = { .sign_known = true };
	struct zebra_evpn_es *es;

	links_read = true;
	zmh_info->startup_delay_time = 0;
	zebra_evpn_mh_hold_look();
	segment_new();
	es = port->es_info.es;
	configure(false, false);
	link_set(link, true);
	check_setting("setting: the port serves, and the host is asked each second", link,
		      ZEVPN_HOLD_LACP_OUT_OF_SYNC, "not held, each second");
	check_setting("setting: none, and the host is asked as it likes", link, ZEVPN_HOLD_NONE,
		      "not held, filters, sign");
	check_setting("setting: admin-down while the port serves", link, ZEVPN_HOLD_ADMIN_DOWN,
		      "not held, sign");
	check_shown("setting: shown while the port serves", " Link hold: admin-down",
		    "{\"linkHold\":\"admin-down\",\"linkHoldEffect\":\"admin-down\"}");

	zmh_info->uplinks = (struct zebra_admin_uplinks){ .configured = 1, .down = true };
	zebra_evpn_mh_hold_look();
	check_setting("setting: admin-down without an uplink", link, ZEVPN_HOLD_ADMIN_DOWN,
		      "held, links down");
	check_shown("setting: shown by the links", " Link hold: admin-down, held for: uplinks-down",
		    "{\"linkHold\":\"admin-down\",\"linkHoldEffect\":\"admin-down\",\"linkHeldFor\":\"uplinks-down\"}");
	check_setting("setting: LACP for the links that are down", link,
		      ZEVPN_HOLD_LACP_OUT_OF_SYNC, "held, out of sync, each second, filters, sign");
	check_setting("setting: none while the port is held", link, ZEVPN_HOLD_NONE,
		      "not held, filters, sign");
	check_shown("setting: shown as not held", " Link hold: none, not held though: uplinks-down",
		    "{\"linkHold\":\"none\",\"linkHoldEffect\":\"none\",\"linkNotHeldFor\":\"uplinks-down\"}");
	check_setting("setting: admin-down while the hosts send here", link, ZEVPN_HOLD_ADMIN_DOWN,
		      "held, links down, filters, sign");
	port->es_info.es->hold.no_lacp = true;
	check_setting("setting: admin-down needs no LACP", link, ZEVPN_HOLD_ADMIN_DOWN,
		      "held, links down");
	check_setting("setting: the default does", link, ZEVPN_HOLD_LACP_OUT_OF_SYNC,
		      "not held, filters, sign");
	check_shown("setting: shown without an effect",
		    " Link hold: lacp-out-of-sync, no effect: the port does not speak LACP, not held though: uplinks-down",
		    "{\"linkHold\":\"lacp-out-of-sync\",\"linkHoldEffect\":\"none\",\"linkNotHeldFor\":\"uplinks-down\"}");

	es->hold.no_lacp = false;
	es->hold.seen.looked = es->hold.seen.rows = true;
	check_setting("setting: LACP, and the kernel has the row", link,
		      ZEVPN_HOLD_LACP_OUT_OF_SYNC, "held, out of sync, each second, filters, sign");
	check_setting("setting: admin-down, and the row stays until the link is down", link,
		      ZEVPN_HOLD_ADMIN_DOWN, "held, links down, out of sync, filters, sign");
	port_marks.down = true;
	filters_asked = false;
	zebra_if_admin_event(link->ifp, ZEBRA_ADMIN_EV_LINK);
	events_run();
	events_run();
	zebra_evpn_es_hold_rows(es, &dev);
	snprintfrr(told, sizeof(told), "%s%s%s", zebra_evpn_es_is_held(es) ? "held" : "not held",
		   dev.out_of_sync ? ", out of sync" : "", filters_asked ? ", filters" : "");
	check("setting: the kernel tells that the link is down, and the row goes", "held, filters");
	port_marks.down = false;

	zmh_info->uplinks = (struct zebra_admin_uplinks){};
	zebra_evpn_mh_hold_look();
	link_set(link, false);
	zebra_evpn_es_detach(port->es_info.es);
	configured = NULL;
	settle();
	links_read = false;
	told[0] = '\0';
}

/* A change of the setting while it is not known yet what the port was found in */
static void setting_early_rows(void)
{
	struct zebra_if *link = port->ifp->info;

	links_read = true;
	port_marks.served = true;
	segment_new();
	configure(false, false);
	settle();
	assert(!port->es_info.es->hold.wish.known);
	check_setting("setting: none before the port is known, and the host is asked as it likes",
		      link, ZEVPN_HOLD_NONE, "not held, filters");
	check_setting("setting: LACP before the port is known, and it is asked each second", link,
		      ZEVPN_HOLD_LACP_OUT_OF_SYNC, "not held, each second, filters");
	check_setting("setting: the same once more before the port is known", link,
		      ZEVPN_HOLD_LACP_OUT_OF_SYNC, "not held, each second");

	port_marks.served = false;
	zebra_evpn_es_detach(port->es_info.es);
	configured = NULL;
	settle();
	links_read = false;
	told[0] = '\0';
}

/* What this node does with the port in front of a stop, and what bgpd and the script hear */
static void check_stop(const char *name, const char *want)
{
	const struct zebra_evpn_es *es = port->es_info.es;
	char path[MAXPATHLEN];

	for (unsigned int i = 0; i < 3; i++)
		events_run();
	settle();
	snprintfrr(told, sizeof(told), "%s, %s, %s",
		   zebra_evpn_es_is_held(es) ? "held" : "not held", link_says[es->link_told],
		   access(zebra_run_file_path(path, ZEVPN_LEAVE_FILE), F_OK) ? "no file" : "file");
	check(name, want);
}

/* The mode of a segment that is given up changes: all that bgpd hears of the port meanwhile */
static void check_mode(const char *name, bool single_active, const char *want)
{
	links_said[0] = '\0';
	configure(single_active, false);
	for (unsigned int i = 0; i < 3; i++)
		events_run();
	settle();
	strlcpy(told, links_said, sizeof(told));
	check(name, want);
}

/* What the kernel says of the member of a bond with LACP. A state below 0 is not in its answer */
struct member_says {
	const char *name;
	bool elsewhere; /* the member is in no bond */
	bool no_data;	/* nor is any other value of the bond's port */
	int here, host;
	const char *want;
};

static const struct member_says *kernel_says;

__typeof__(netlink_talk) __wrap_netlink_talk, __real_netlink_talk;

int __wrap_netlink_talk(netlink_parse_filter_t filter, struct nlmsghdr *n,
			enum netlink_expect expect, struct nlsock *nl, struct zebra_ns *zns,
			bool startup, void *arg, int *nl_err)
{
	const struct member_says *says = kernel_says;
	struct {
		struct nlmsghdr n;
		struct ifinfomsg ifi;
		char buf[256];
	} answer = {
		.n = { .nlmsg_len = NLMSG_LENGTH(sizeof(answer.ifi)), .nlmsg_type = RTM_NEWLINK },
		.ifi = { .ifi_flags = IFF_UP | IFF_LOWER_UP },
	};
	struct rtattr *info, *data;

	if (!says)
		return __real_netlink_talk(filter, n, expect, nl, zns, startup, arg, nl_err);
	assert(n->nlmsg_type == RTM_GETLINK);
	answer.ifi.ifi_index = ((struct ifinfomsg *)NLMSG_DATA(n))->ifi_index;
	info = nl_attr_nest(&answer.n, sizeof(answer), IFLA_LINKINFO);
	if (answer.ifi.ifi_index == port->ifp->ifindex) {
		nl_attr_put(&answer.n, sizeof(answer), IFLA_INFO_KIND, "bond", sizeof("bond"));
		data = nl_attr_nest(&answer.n, sizeof(answer), IFLA_INFO_DATA);
		nl_attr_put8(&answer.n, sizeof(answer), IFLA_BOND_MODE, BOND_MODE_8023AD);
		nl_attr_nest_end(&answer.n, data);
	} else if (!says->elsewhere) {
		nl_attr_put(&answer.n, sizeof(answer), IFLA_INFO_SLAVE_KIND, "bond",
			    sizeof("bond"));
		data = says->no_data
			       ? NULL
			       : nl_attr_nest(&answer.n, sizeof(answer), IFLA_INFO_SLAVE_DATA);
		if (says->here >= 0)
			nl_attr_put8(&answer.n, sizeof(answer),
				     IFLA_BOND_SLAVE_AD_ACTOR_OPER_PORT_STATE, says->here);
		if (says->host >= 0)
			nl_attr_put16(&answer.n, sizeof(answer),
				      IFLA_BOND_SLAVE_AD_PARTNER_OPER_PORT_STATE, says->host);
		if (data)
			nl_attr_nest_end(&answer.n, data);
	}
	nl_attr_nest_end(&answer.n, info);
	return filter(&answer.n, 0, arg);
}

/* What is not known of a host counts as one that is there and sends */
static void host_sends_rows(void)
{
	static const struct member_says rows[] = {
		{ "host: it sends by the link", false, false, 0, LACP_STATE_DISTRIBUTING,
		  "is there, sends" },
		{ "host: it has left the link", false, false, 0, 0, "is there, does not send" },
		{ "host: nobody is heard, and the last state is a default", false, false,
		  LACP_STATE_DEFAULTED, LACP_STATE_DISTRIBUTING, "is not there, does not send" },
		{ "host: the link is in no bond yet", true, true, -1, -1,
		  "is not there, does not send" },
		{ "host: its state is not in the answer", false, false, 0, -1, "is there, sends" },
		{ "host: nobody is heard, and there is no state of one", false, false,
		  LACP_STATE_DEFAULTED, -1, "is not there, does not send" },
		{ "host: the state of the bond's own port is not in the answer", false, false, -1,
		  0, "is there, sends" },
		{ "host: the bond says nothing of the link", false, true, -1, -1,
		  "is there, sends" },
	};
	struct zebra_if *link = dev_new("member3", ZEBRA_IF_OTHER)->info;
	const int sock = zebra_ns_get()->netlink_cmd.sock;

	link_set(link, true);
	for (size_t i = 0; i < array_size(rows); i++) {
		struct zebra_if_lacp lacp;

		kernel_says = &rows[i];
		zebra_ns_get()->netlink_cmd.sock = 0;
		lacp = __real_zebra_if_bond_lacp(port);
		zebra_ns_get()->netlink_cmd.sock = sock;
		kernel_says = NULL;
		snprintfrr(told, sizeof(told), "%s, %s", lacp.partner ? "is there" : "is not there",
			   lacp.host_sends ? "sends" : "does not send");
		check(rows[i].name, rows[i].want);
	}
	link_set(link, false);
	told[0] = '\0';
}

/* What holds the link down, beside the reasons that were there */
static void check_link(const char *name, const struct zebra_if *link, uint32_t before,
		       const char *want)
{
	snprintfrr(told, sizeof(told), "%s",
		   link->admin.reasons == before ? "no more reason" : "one more reason");
	check(name, want);
}

/* A pass over the filters has ended, and has seen all closed */
static void pass_ends(void)
{
	const struct zevpn_dp_facts facts = {};
	const struct zevpn_dp_evidence evidence = { .qdiscs = ZEVPN_DP_QDISCS_READ };
	const struct zevpn_dp_pass pass = { .ended = 1 };
	const struct zevpn_dp_view view = { .facts = &facts, .evidence = &evidence, .pass = &pass };

	zebra_evpn_es_hold_pass(&view, 0);
}

/* A stop is asked for. One request lasts longer than all of this */
static void stop_rows(void)
{
	struct zserv client = bgpd_new(session);
	static struct zebra_es_conf whole;
	struct zebra_evpn_es *es;
	struct zebra_if *link;
	uint32_t reasons;

	links_read = true;
	zmh_info->startup_delay_time = 0;
	zebra_evpn_mh_hold_look();
	bond_lacp = (struct zebra_if_lacp){
		.speaks = true, .partner = true, .host_takes = true, .host_sends = true
	};
	segment_new();
	late_begins(L_FROM_OPEN);
	peer(1, true);
	zserv_client_list_add_tail(&zrouter.client_list, &client);
	zebra_evpn_mh_leave_init();
	check_stop("stop: another node serves it, and the host hears LACP", "not held, up, file");
	es = port->es_info.es;
	es->hold.no_lacp = true;
	zebra_evpn_es_hold_run(es);
	check_stop("stop: nothing tells the host of a segment that all nodes serve",
		   "not held, up, no file");
	setting(ZEVPN_HOLD_ADMIN_DOWN);
	check_stop("stop: its links do, where that is set", "not held, up, file");
	es->hold.no_lacp = false;
	setting(ZEVPN_HOLD_NONE);
	check_stop("stop: the host is told nothing though it hears LACP", "not held, up, no file");
	setting(ZEVPN_HOLD_LACP_OUT_OF_SYNC);
	check_stop("stop: and is told again", "not held, up, file");
	es->hold.no_lacp = true;

	/* it served for a zebra before this one, and whether it has a row is not read yet */
	port_marks.served = true;
	late_begins(L_FROM_SINGLE_ACTIVE);
	es = port->es_info.es;
	peer(1, false);
	check_stop("stop: nobody else has the segment, and zebra need not be asked",
		   "not held, up, no file");
	peer(1, true);
	check_stop("stop: another node serves it too", "not held, up, file");
	check_form("stop: its VLAN is open", "closed, locked, whole");

	zebra_evpn_mh_leave_asked();
	check_stop("stop: the script waits for a port that is not read yet", "not held, up, file");
	es->hold.seen.looked = true;
	zebra_evpn_es_hold_run(es);
	port_marks.served = false;
	check_stop("stop: the port is given up, and announced until it is closed",
		   "held, up, file");
	check_form("stop: its VLANs close", "closed, locked");
	pass_ends();
	check_stop("stop: it was seen closed", "held, down, file");
	setting(ZEVPN_HOLD_NONE);
	check_stop("stop: one node serves it and the host is told nothing: given up all the same",
		   "not held, down, file");
	setting(ZEVPN_HOLD_ADMIN_DOWN);
	check_stop("stop: its links are to go down meanwhile", "held, down, file");
	setting(ZEVPN_HOLD_LACP_OUT_OF_SYNC);
	check_stop("stop: LACP again", "held, down, file");

	check_mode("stop: all nodes serve it now, and bgpd hears that the host sends here", false,
		   "waits");
	check_stop("stop: all nodes serve it now, and the host sends here", "held, waits, file");
	check_mode("stop: one node does again, and bgpd hears that its VLANs are not closed", true,
		   "up");
	pass_ends();
	check_stop("stop: they are closed", "held, down, file");
	check_mode("stop: all nodes do again, and bgpd hears of the host once more", false,
		   "waits");
	port_marks.served = true;
	late_attach(&esi);
	es = port->es_info.es;
	check_stop("stop: a segment comes to a port that served, while the script waits",
		   "not held, up, file");
	port_marks.served = false;
	late_attach(&esi);
	es = port->es_info.es;
	check_stop("stop: a segment that comes while the script waits", "held, waits, file");
	link = dev_new("member1", ZEBRA_IF_OTHER)->info;
	link_set(link, true);
	reasons = link->admin.reasons;
	zebra_evpn_es_hold_run(es);
	check_link("stop: its link is not touched", link, reasons, "no more reason");
	/* one node serves the whole port now, which tells a host without LACP by its link */
	whole = *configured;
	whole.port_active = true;
	configured = &whole;
	es->hold.no_lacp = true;
	zebra_evpn_es_hold_run(es);
	check_link("stop: its link goes down for that", link, reasons, "one more reason");
	whole.port_active = false;
	es->hold.no_lacp = false;
	zebra_evpn_es_hold_run(es);
	check_link("stop: and up again for LACP", link, reasons, "no more reason");
	link_set(link, false);

	es->hold.seen.looked = es->hold.seen.rows = true;
	zebra_evpn_es_hold_run(es);
	check_stop("stop: the kernel has the sign to the host, which still sends",
		   "held, waits, file");
	bond_lacp.host_sends = false;
	zebra_evpn_es_hold_run(es);
	check_stop("stop: the host has left", "held, down, no file");
	peer(1, false);
	check_stop("stop: the other node goes, and this one is on its way", "held, down, no file");

	es->hold.no_lacp = true;
	zebra_evpn_es_hold_run(es);
	check_stop("stop: its bond ends LACP, and it goes on until zebra ends",
		   "not held, up, no file");

	/* nobody waits for this one */
	peer(1, true);
	configure(true, false);
	late_attach(&esi);
	check_stop("stop: a segment that comes when the script has gone on",
		   "not held, up, no file");
	zebra_evpn_mh_leave_asked();
	check_stop("stop: another request, and it is given up too", "held, up, file");
	pass_ends();
	check_stop("stop: it was seen closed too", "held, down, file");
	es = port->es_info.es;
	es->hold.seen.looked = es->hold.seen.rows = true;
	check_mode("stop: all nodes serve that one now, and the host is gone", false, "down");
	check_mode("stop: one node does, and what its host has left stays so", true, "down");
	zebra_evpn_mh_leave_ends();
	check_stop("stop: zebra ends", "held, down, no file");

	peer(1, false);
	settle();
	zserv_client_list_del(&zrouter.client_list, &client);
	bond_lacp = (struct zebra_if_lacp){};
	links_read = false;
	told[0] = '\0';
}

int main(int argc, char **argv)
{
	char dir[] = "/tmp/test_zebra_evpn_mh.XXXXXX";
	struct vrf *vrf;

	assert(mkdtemp(dir));
	strlcpy(frr_runstatedir, dir, sizeof(frr_runstatedir));

	setvbuf(stdout, NULL, _IOLBF, 0);
	zrouter.master = event_master_create("test");
	zserv_client_list_init(&zrouter.client_list);
	zserv_stale_client_list_init(&zrouter.stale_client_list);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(zrouter.master, false);
	lib_cmd_init();
	debug_init();
	nb_init(zrouter.master, modules, array_size(modules), false);
	zebra_if_init();
	zebra_dplane_init(no_results);
	zebra_rib_init();
	dplane_set_in_queue_limit(UINT32_MAX, true);
	zebra_vxlan_init();
	zebra_neigh_init();
	/* what the end of a session looks at */
	zrouter.nhgs_id = hash_create(zebra_nhg_id_key, zebra_nhg_hash_id_equal, "test");
	zebra_pbr_init();
	zebra_tc_init();
	vrf = vrf_get(VRF_DEFAULT, VRF_DEFAULT_NAME);
	table_manager_enable(zebra_vrf_alloc(vrf));
	vrf_enable(vrf);
	zevpn_domain_declared_set(true, VRF_DEFAULT_NAME);
	zevpn_domain_select(vrf->info);

	rows();
	order_rows();
	next_hop_rows();
	ten_peers_rows();
	restart_rows();
	alone_rows();
	replaced_rows();
	configured_first_rows();
	closing_rows();
	old_file_rows();
	mode_rows();
	lease_rows();
	word_overtakes_break_rows();
	next_bgpd_rows();
	one_domain_rows();
	replaced_domain_rows();
	left_rows();
	hosts_told_rows();
	counted_words_rows();
	member_rows();
	word_of_before_rows();
	segment_leaves_rows();
	late_walk();
	hold_rows();
	setting_rows();
	setting_early_rows();
	host_sends_rows();
	stop_rows();
	end_rows();
	line_rows();
	fflush(stdout);
	rmdir(dir);

	/* the dataplane's provider and the requests it queued stay: no thread runs it */
	_exit(failed);
}
