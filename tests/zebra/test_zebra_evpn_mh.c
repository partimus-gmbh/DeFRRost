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

#include <net/if.h>
#include <linux/if.h>
#include <linux/rtnetlink.h>

#include "lib/command.h"
#include "lib/debug.h"
#include "lib/frrevent.h"
#include "lib/if.h"
#include "lib/lib_vty.h"
#include "lib/northbound.h"
#include "lib/printfrr.h"
#include "lib/privs.h"
#include "lib/vrf.h"
#include "lib/vty.h"
#include "lib/yang.h"

#include "zebra/interface.h"
#include "zebra/rib.h"
#include "zebra/table_manager.h"
#include "zebra/zebra_backend.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_neigh.h"
#include "zebra/zebra_ns.h"
#include "zebra/zebra_router.h"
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
static char told[1024];

__typeof__(dplane_br_port_update) __wrap_dplane_br_port_update;

/* the group of the segment's peers is told there too, in the order of the messages */
static bool groups_too;

__typeof__(dplane_nhg_fdb_add) __wrap_dplane_nhg_fdb_add;
__typeof__(dplane_nh_fdb_del) __wrap_dplane_nh_fdb_del;

static void group_told(const char *what, uint32_t count)
{
	size_t used = strlen(told);

	if (!groups_too)
		return;
	snprintfrr(told + used, sizeof(told) - used, "%s%s", used ? " | " : "", what);
	if (count)
		snprintfrr(told + strlen(told), sizeof(told) - strlen(told), " of %u", count);
}

enum zebra_dplane_result __wrap_dplane_nhg_fdb_add(uint32_t nhg_id, uint32_t nh_cnt,
						   const struct nh_grp *nh_ids)
{
	group_told("group", nh_cnt);
	return ZEBRA_DPLANE_REQUEST_QUEUED;
}

enum zebra_dplane_result __wrap_dplane_nh_fdb_del(uint32_t id)
{
	group_told(id >> NHG_ID_TYPE_POS == NHG_TYPE_L2 ? "group ends" : "nexthop ends", 0);
	return ZEBRA_DPLANE_REQUEST_QUEUED;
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
	bool ok = strmatch(told, want);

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

static const esi_t esi = { { 0x00, 1, 2, 3, 4, 5, 6, 7, 8, 9 } };

#define ES_ROUTE ZAPI_ES_VTEP_FLAG_ESR_RXED
#define NEXT_HOP ZAPI_ES_VTEP_FLAG_NEXT_HOP

/* the session of bgpd that speaks */
static uint32_t session = 1;

/* What bgpd says of 192.0.2.last, no flags: it is no VTEP of the segment any more */
static void peer_said(uint8_t last, uint32_t flags, uint16_t pref)
{
	struct ipaddr ip = { .ipa_type = IPADDR_V4 };

	ip.ipaddr_v4.s_addr = htonl(0xc0000200 | last);
	if (flags)
		zebra_evpn_remote_es_add(&esi, &ip, flags, EVPN_MH_DF_ALG_PREF, pref, session);
	else
		zebra_evpn_remote_es_del(&esi, &ip, session);
}

/* 192.0.2.last is a peer of the segment with the preference pref, or is none any more for 0 */
static void peer(uint8_t last, uint16_t pref)
{
	peer_said(last, pref ? ES_ROUTE | NEXT_HOP : 0, pref);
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
	zmh_info->es_base_evpn = &base;
	SET_IPADDR_V4(&zmh_info->es_originator_ip);
	zmh_info->es_originator_ip.ipaddr_v4.s_addr = htonl(0xc0000205);
}

#define WEAK   100
#define STRONG 60000

/* The segment is configured: its first election waits, then it runs */
static void segment_new(void)
{
	esi_t mine = esi;

	zebra_evpn_es_type0_esi_update(port, &mine);
	assert(port->es_info.es);
}

static void delay_over(void)
{
	struct zebra_evpn_es *es = port->es_info.es;

	event_cancel(&es->df_delay_timer);
	/* what asks for an election without another effect */
	zebra_evpn_es_df_pref_update(port, EVPN_MH_DF_PREF_DEFAULT + 1);
	zebra_evpn_es_df_pref_update(port, EVPN_MH_DF_PREF_DEFAULT);
}

static void rows(void)
{
	struct interface *bridge = dev_new("br", ZEBRA_IF_BRIDGE);
	struct interface *other = dev_new("br2", ZEBRA_IF_BRIDGE);
	esi_t none = {};
	unsigned int i;

	port = dev_new("bond1", ZEBRA_IF_BOND)->info;
	zebra_evpn_if_init(port);

	/* the segment before its bridge */
	originator_set();
	segment_new();
	check("a segment in no bridge", "");
	bridge_set(bridge);
	check("its port comes into a bridge while the first election waits", "closed, 0 peers");
	delay_over();
	check("the wait is over", "open, 0 peers");

	peer(7, WEAK);
	check("the first peer, with the group behind it", "open, 1 peers, group");
	peer(7, WEAK);
	check("the peer again", "");
	peer(8, STRONG);
	check("a peer that is preferred", "closed, 2 peers, group");
	peer(8, STRONG + 1);
	check("another preference that changes nothing", "");
	peer(8, 0);
	check("the preferred peer goes", "open, 1 peers, group");
	peer(7, 0);
	check("the last peer goes, and the group", "open, 0 peers");

	peer(7, STRONG);
	check("a first peer that is preferred", "closed, 1 peers, group");
	zebra_evpn_es_bypass_update(port->es_info.es, port->ifp, true);
	check("the bond goes into bypass", "open, 0 peers, group");
	zebra_evpn_es_bypass_update(port->es_info.es, port->ifp, false);
	check("and out of it", "closed, 1 peers, group");
	peer(7, WEAK);
	check("the peer is preferred no more", "open, 1 peers, group");
	zebra_evpn_es_bypass_update(port->es_info.es, port->ifp, true);
	check("bypass of a node that forwards", "open, 0 peers, group");
	zebra_evpn_es_bypass_update(port->es_info.es, port->ifp, false);
	check("and its end", "open, 1 peers, group");
	zebra_evpn_es_if_oper_state_change(port, false);
	check("the port goes down", "closed, 1 peers, group");
	zebra_evpn_es_if_oper_state_change(port, true);
	check("the port comes up", "open, 1 peers, group");

	for (i = 0; i < 9; i++)
		peer(20 + i, WEAK);
	told[0] = '\0';
	peer(29, WEAK);
	check("the eleventh peer, more than can be filtered", "open, 0 peers, group");
	peer(30, WEAK);
	check("the twelfth", "");
	peer(29, 0);
	check("the twelfth's place is free", "");
	peer(30, 0);
	check("ten peers again", "open, 10 peers, group");
	for (i = 0; i < 9; i++)
		peer(20 + i, 0);
	told[0] = '\0';

	peer(7, STRONG);
	check("the peer is preferred again", "closed, 1 peers, group");
	zebra_evpn_es_clear_base_evpn(&base);
	check("the last address of the node goes", "open, 0 peers, group");
	peer(8, STRONG);
	check("a peer while there is none", "");
	peer(8, 0);
	check("that peer goes", "");
	originator_set();
	zebra_evpn_es_df_pref_update(port, EVPN_MH_DF_PREF_DEFAULT - 1);
	check("an address again", "closed, 1 peers, group");

	bridge_set(other);
	check("the port moves to another bridge at once", "closed, 1 peers, group");
	bridge_set(NULL);
	check("the port leaves its bridge", "");
	peer(7, WEAK);
	check("a change meanwhile", "");
	bridge_set(bridge);
	check("the port comes back", "open, 1 peers, group");
	zebra_evpn_es_type0_esi_update(port, &none);
	check("the segment is not on this node any more", "open, 0 peers");
	assert(!port->es_info.es);
	peer(7, STRONG);
	check("a peer of a remote segment", "");
	segment_new();
	check("a segment whose peers were there first", "closed, 1 peers, group");
}

/* The port refers to the group and drops what a peer sends: which of the two is told first */
static void order_rows(void)
{
	delay_over();
	check("order: the first election ran", "");
	groups_too = true;
	peer(8, WEAK);
	check("order: a second peer joins the group", "group of 2 | closed, 2 peers, group");
	peer(8, 0);
	check("order: it goes, the port is told before the group",
	      "closed, 1 peers, group | group of 1 | nexthop ends");
	peer(7, 0);
	check("order: the last peer goes, the port once and before the group ends",
	      "open, 0 peers | group ends | nexthop ends");
	peer(7, STRONG);
	check("order: a first peer, the group is there before the port refers to it",
	      "group of 1 | closed, 1 peers, group");
	groups_too = false;
}

/*
 * A peer takes part in the election by its ES route, and the group has it as long
 * as it is a next hop. Each of the two comes and goes without the other.
 */
static void next_hop_rows(void)
{
	groups_too = true;
	peer_said(8, ES_ROUTE, STRONG);
	check("next hop: a peer with its ES route alone", "closed, 2 peers, group");
	peer_said(8, ES_ROUTE | NEXT_HOP, STRONG);
	check("next hop: it becomes one", "group of 2");
	peer_said(8, ES_ROUTE | NEXT_HOP, STRONG);
	check("next hop: said again", "");
	peer_said(8, ES_ROUTE, STRONG);
	check("next hop: it is none any more", "group of 1 | nexthop ends");
	peer_said(8, 0, 0);
	check("next hop: its ES route goes too", "closed, 1 peers, group");

	peer_said(7, ES_ROUTE, STRONG);
	check("next hop: the only one ends, the peer stays",
	      "closed, 1 peers | group ends | nexthop ends");
	peer_said(7, ES_ROUTE, WEAK);
	check("next hop: this node is elected without any", "open, 1 peers");
	peer_said(7, ES_ROUTE, STRONG);
	check("next hop: and is not", "closed, 1 peers");
	peer_said(7, 0, 0);
	check("next hop: a peer that was none goes", "open, 0 peers");

	peer_said(7, NEXT_HOP, 0);
	check("next hop: one without an ES route is not elected",
	      "group of 1 | open, 0 peers, group");
	peer_said(7, ES_ROUTE | NEXT_HOP, STRONG);
	check("next hop: its ES route comes behind", "closed, 1 peers, group");
	groups_too = false;
}

/* Ten can be filtered, those with an ES route: what is a next hop alone takes no place of them */
static void ten_peers_rows(void)
{
	unsigned int i;

	for (i = 0; i < 8; i++)
		peer(20 + i, WEAK);
	told[0] = '\0';
	peer_said(28, NEXT_HOP, 0);
	check("ten peers: a tenth next hop without an ES route", "");
	peer_said(29, ES_ROUTE, WEAK);
	check("ten peers: a tenth ES route that is no next hop", "closed, 10 peers, group");
	peer_said(28, ES_ROUTE | NEXT_HOP, WEAK);
	check("ten peers: the eleventh ES route", "closed, 0 peers, group");
	peer_said(28, NEXT_HOP, 0);
	check("ten peers: it goes, the next hop stays", "closed, 10 peers, group");
	for (i = 0; i < 10; i++)
		peer(20 + i, 0);
	told[0] = '\0';
}

/*
 * A new session of bgpd says of a peer what it knows by then. What it has not
 * said is the word of the session before, until the restart ends.
 */
static void restart_rows(void)
{
	groups_too = true;
	session = 2;
	peer_said(7, ES_ROUTE, STRONG);
	check("restart: the ES route comes first, the next hop stays", "");
	peer_said(7, ES_ROUTE, STRONG + 1);
	check("restart: another preference says nothing of the next hop", "");
	zebra_evpn_remote_es_cleanup(1, NULL);
	check("restart: it ends and nobody said the next hop again",
	      "closed, 1 peers | group ends | nexthop ends");
	peer_said(7, ES_ROUTE | NEXT_HOP, STRONG);
	check("restart: the next hop comes late", "group of 1 | closed, 1 peers, group");

	session = 3;
	peer_said(7, NEXT_HOP, 0);
	check("restart: the next hop comes first, the ES route stays", "");
	peer_said(7, ES_ROUTE | NEXT_HOP, STRONG);
	zebra_evpn_remote_es_cleanup(2, NULL);
	check("restart: it ends and both were said again", "");
	peer_said(7, ES_ROUTE, STRONG);
	check("restart: the session that said the next hop takes it back",
	      "closed, 1 peers | group ends | nexthop ends");
	peer_said(7, ES_ROUTE | NEXT_HOP, STRONG);
	told[0] = '\0';
	groups_too = false;
}

/* The kernel replaced the bond and zebra did not hear of the old one's end */
static void replaced_rows(void)
{
	if_set_index(port->ifp, 300);
	peer(7, STRONG);
	check("another device of the same name: a peer said again tells its port",
	      "closed, 1 peers, group");
	peer(7, STRONG);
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
	struct zebra_evpn_es *es = port->es_info.es;
	struct interface *bridge = port->brslave_info.br_if, *bond;
	esi_t none = {}, mine = esi;

	zebra_evpn_es_type0_esi_update(port, &none);
	assert(!port->es_info.es);

	bond = if_get_by_name("bond2", VRF_DEFAULT, NULL);
	port = bond->info;
	zebra_evpn_es_type0_esi_update(port, &mine);
	zebra_evpn_es_bypass_cfg_update(port, true);
	zebra_evpn_es_df_pref_update(port, WEAK + 1);
	assert(!port->es_info.es);
	dev_new("bond2", ZEBRA_IF_BOND);
	zebra_evpn_if_init(port);
	es = port->es_info.es;
	assert(es);
	event_cancel(&es->df_delay_timer);
	told[0] = '\0';
	bridge_set(bridge);
	check("configured first: the bond comes and is in bypass", "open, 0 peers, group");
	snprintfrr(told, sizeof(told), "%u", es->df_pref);
	check("configured first: it has the preference", "101");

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

/* zebra's modules with its callbacks, as zebra/main.c has them */
static const struct frr_yang_module_info *const modules[] = { ZEBRA_YANG_MODULES };

int main(int argc, char **argv)
{
	struct vrf *vrf;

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
	zebra_evpn_init();
	zebra_vxlan_init();
	zebra_neigh_init();
	vrf = vrf_get(VRF_DEFAULT, VRF_DEFAULT_NAME);
	table_manager_enable(zebra_vrf_alloc(vrf));
	vrf_enable(vrf);

	rows();
	order_rows();
	next_hop_rows();
	ten_peers_rows();
	restart_rows();
	replaced_rows();
	configured_first_rows();

	/* the dataplane's provider and the requests it queued stay: no thread runs it */
	_exit(failed);
}
