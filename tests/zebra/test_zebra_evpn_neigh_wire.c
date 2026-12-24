// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What zebra's neighbor table makes of the kernel's messages about an SVI.
 *
 * All of zebra but its main(). There is no kernel: the messages are written
 * down as it sends them, go through zebra's own parser, and are read when the
 * case says so. So one can be read late, behind the route that made the row
 * it tells of an old one.
 *
 * The SVI is a bridge without VLAN filtering, with a VXLAN device and a bond
 * that is a segment of this node and of a peer. Each case is run with an IPv4
 * and an IPv6 address.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/if.h>
#include <linux/neighbour.h>
#include <linux/rtnetlink.h>

#include "lib/command.h"
#include "lib/debug.h"
#include "lib/frrevent.h"
#include "lib/if.h"
#include "lib/lib_vty.h"
#include "lib/netlink_parser.h"
#include "lib/northbound.h"
#include "lib/printfrr.h"
#include "lib/privs.h"
#include "lib/vrf.h"
#include "lib/vty.h"
#include "lib/zapi_evpn.h"

#include "zebra/debug.h"
#include "zebra/interface.h"
#include "zebra/kernel_netlink.h"
#include "zebra/rib.h"
#include "zebra/rt_netlink.h"
#include "zebra/table_manager.h"
#include "zebra/zebra_backend.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_adapter_dev.h"
#include "zebra/zebra_evpn_domain.h"
#include "zebra/zebra_evpn_mac.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_evpn_neigh.h"
#include "zebra/zebra_evpn_vxlan.h"
#include "zebra/zebra_l2.h"
#include "zebra/zebra_l2_bridge_if.h"
#include "zebra/zebra_neigh.h"
#include "zebra/zebra_ns.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zebra_vxlan_if.h"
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

static struct interface *br, *vx, *bond;
static struct zebra_evpn *evpn;

static const struct ethaddr mac_a = { { 0x00, 0x00, 0x5e, 0x00, 0x53, 0x0a } };
static const struct ethaddr mac_b = { { 0x00, 0x00, 0x5e, 0x00, 0x53, 0x0b } };
static const struct ethaddr mac_c = { { 0x00, 0x00, 0x5e, 0x00, 0x53, 0x0c } };

/* the address of the case that runs */
static struct ipaddr ip;

/* ---- in place of the dataplane ---- */

__typeof__(dplane_tagged_enqueue) __wrap_dplane_tagged_enqueue;
__typeof__(dplane_provider_enqueue_to_zebra) __wrap_dplane_provider_enqueue_to_zebra;

/* The rows of a MAC are not looked at here */
void __wrap_dplane_tagged_enqueue(struct zebra_dplane_ctx **ctx)
{
	dplane_ctx_fini(ctx);
}

/* What the parser made of a message is read at once */
void __wrap_dplane_provider_enqueue_to_zebra(struct zebra_dplane_ctx *ctx)
{
	zebra_neigh_dplane_update(ctx);
	dplane_ctx_fini(&ctx);
}

static int no_results(struct dplane_ctx_list_head *ctxs)
{
	return 0;
}

/* ---- the world ---- */

static struct interface *dev_new(const char *name, enum zebra_iftype type)
{
	static ifindex_t next_index = 100;
	struct interface *ifp = if_get_by_name(name, VRF_DEFAULT, VRF_DEFAULT_NAME);
	struct zebra_if *zif = ifp->info;

	if_set_index(ifp, next_index++);
	zebra_ns_link_ifp(zebra_ns_get(), ifp);
	zif->zif_type = type;
	SET_FLAG(ifp->status, ZEBRA_INTERFACE_ACTIVE);
	ifp->flags = IFF_UP | IFF_RUNNING | IFF_LOWER_UP;
	return ifp;
}

/* The device's record hears that the device is there */
static void dev_told(struct interface *ifp)
{
	struct zebra_dplane_ctx *ctx = dplane_ctx_alloc();

	dplane_ctx_set_op(ctx, DPLANE_OP_INTF_INSTALL);
	dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_QUEUED);
	dplane_ctx_set_ifname(ctx, ifp->name);
	dplane_ctx_set_ifindex(ctx, ifp->ifindex);
	dplane_ctx_set_ifp_vrf_id(ctx, VRF_DEFAULT);
	dplane_ctx_set_ifp_family(ctx, AF_UNSPEC);
	dplane_ctx_set_ifp_zif_type(ctx, ((struct zebra_if *)ifp->info)->zif_type);
	dplane_ctx_set_ifp_flags(ctx, ifp->flags);
	zevpn_dev_intake(ctx);
	dplane_ctx_fini(&ctx);
}

static void port_in(struct interface *port)
{
	struct zebra_if *zif = port->info;

	zif->zif_slave_type = ZEBRA_IF_SLAVE_BRIDGE;
	zif->brslave_info.bridge_ifindex = br->ifindex;
	zebra_l2_port_bridge_set(zif, br);
	dev_told(port);
}

static const esi_t own = { { 0x00, 9, 8, 7, 6, 5, 4, 3, 2, 1 } };

static struct ipaddr vtep(uint8_t last)
{
	struct ipaddr addr = { .ipa_type = IPADDR_V4 };

	addr.ipaddr_v4.s_addr = htonl(0xc0000200 | last);
	return addr;
}

static void segment_new(void)
{
	struct zebra_if *zif = bond->info;
	struct ipaddr peer = vtep(7);
	esi_t mine = own;

	zebra_evpn_if_init(zif);
	zebra_evpn_es_attach(zif, &mine, EVPN_MH_DF_PREF_DEFAULT);
	zebra_evpn_remote_es_add(&own, &peer, ZAPI_ES_VTEP_FLAG_NEXT_HOP, 0, 0, 1);
}

static uint32_t sequence;

/* The peer of the segment says that a host with the MAC has the address, and speaks there */
static void peer_route(const struct ethaddr *mac)
{
	zebra_evpn_proc_sync_mac_update(evpn, mac, 0, NULL, ZEBRA_MACIP_TYPE_SYNC_PATH, ++sequence,
					&own);
	zebra_evpn_proc_sync_neigh_update(evpn, zebra_evpn_neigh_lookup(evpn, &ip), IPADDRSZ(&ip),
					  &ip, ZEBRA_MACIP_TYPE_SYNC_PATH, 0, ++sequence, &own,
					  zebra_evpn_mac_lookup(evpn, mac));
}

/* A node that is not on the segment says that a host with the MAC has the address */
static void route(const struct ethaddr *mac)
{
	struct ipaddr node = vtep(8);

	zebra_evpn_mac_remote_macip_add(evpn, mac, &node, &node, 0, ++sequence, zero_esi);
	zebra_evpn_neigh_remote_macip_add(evpn, &ip, zebra_evpn_mac_lookup(evpn, mac), &node, 0, 0,
					  ++sequence);
}

/* The kernel tells of the row zebra wrote for a host of the segment, in the state it has now */
static void synchronized_row_told(const struct ethaddr *mac, uint16_t state)
{
	uint32_t marks = NTF_E_MH_PEER_SYNC;
	uint8_t protocol = RTPROT_ZEBRA;
	struct {
		struct nlmsghdr n;
		struct ndmsg ndm;
		char attributes[128];
	} msg = {
		.n.nlmsg_len = NLMSG_LENGTH(sizeof(struct ndmsg)),
		.n.nlmsg_type = RTM_NEWNEIGH,
		.ndm.ndm_family = IS_IPADDR_V4(&ip) ? AF_INET : AF_INET6,
		.ndm.ndm_ifindex = br->ifindex,
		.ndm.ndm_state = state,
		.ndm.ndm_type = RTN_UNICAST,
	};

	nl_attr_put(&msg.n, sizeof(msg), NDA_DST, &ip.ip.addr, IPADDRSZ(&ip));
	nl_attr_put(&msg.n, sizeof(msg), NDA_LLADDR, mac, sizeof(*mac));
	nl_attr_put(&msg.n, sizeof(msg), NDA_PROTOCOL, &protocol, sizeof(protocol));
	nl_attr_put(&msg.n, sizeof(msg), NDA_EXT_FLAGS, &marks, sizeof(marks));
	netlink_neigh_change(&msg.n);
}

/* ---- what the table has ---- */

static const char *entry(void)
{
	struct zebra_neigh *n = zebra_evpn_neigh_lookup(evpn, &ip);
	static char buf[64];

	if (!n)
		return "none";
	snprintfrr(buf, sizeof(buf), "%s %c%s%s",
		   CHECK_FLAG(n->flags, ZEBRA_NEIGH_REMOTE) ? "remote" : "local",
		   'a' + n->emac.octet[5] - 0x0a,
		   zebra_evpn_neigh_is_static(n) ? " by the peer" : "",
		   CHECK_FLAG(n->flags, ZEBRA_NEIGH_LOCAL_INACTIVE) ? " not active" : "");
	return buf;
}

static void check(const char *name, const char *want)
{
	bool ok = !strcmp(entry(), want);

	printf("%s, %s: %s\n", IS_IPADDR_V4(&ip) ? "IPv4" : "IPv6", name, ok ? "OK" : "failed");
	if (!ok) {
		printf("  entry: %s\n  wanted: %s\n", entry(), want);
		failed = 1;
	}
}

static void clean(void)
{
	const struct ethaddr *macs[] = { &mac_a, &mac_b, &mac_c };
	struct zebra_neigh *n = zebra_evpn_neigh_lookup(evpn, &ip);
	struct zebra_mac *mac;

	if (n)
		zebra_evpn_neigh_del(evpn, n);
	for (unsigned int i = 0; i < array_size(macs); i++) {
		mac = zebra_evpn_mac_lookup(evpn, macs[i]);
		if (mac)
			zebra_evpn_mac_del(evpn, mac);
	}
}

/* ---- the cases ---- */

static void host_of_the_segment(void)
{
	peer_route(&mac_a);
	check("a host of the segment", "local a by the peer not active");
	synchronized_row_told(&mac_a, NUD_STALE);
	check("its row is told as zebra wrote it", "local a by the peer not active");
	synchronized_row_told(&mac_a, NUD_REACHABLE);
	check("the host answers here too", "local a by the peer");
	synchronized_row_told(&mac_a, NUD_STALE);
	check("and has not for a while", "local a by the peer not active");
}

/*
 * The kernel asks a synchronized host by itself and tells of each step. What
 * it told before the route was there is read behind it.
 */
static void old_row_told_late(void)
{
	static const struct {
		uint16_t state;
		const char *name;
	} states[] = {
		{ NUD_STALE, "stale" },
		{ NUD_DELAY, "before its probe" },
		{ NUD_PROBE, "in its probe" },
	};
	char name[128];

	for (unsigned int i = 0; i < array_size(states); i++) {
		clean();
		peer_route(&mac_a);
		route(&mac_b);
		snprintfrr(name, sizeof(name),
			   "the address is a remote host's, the old row is told %s",
			   states[i].name);
		synchronized_row_told(&mac_a, states[i].state);
		check(name, "remote b");

		clean();
		peer_route(&mac_a);
		route(&mac_a);
		snprintfrr(name, sizeof(name), "the host is remote now, its old row is told %s",
			   states[i].name);
		synchronized_row_told(&mac_a, states[i].state);
		check(name, "remote a");

		clean();
		peer_route(&mac_a);
		peer_route(&mac_c);
		snprintfrr(name, sizeof(name),
			   "another host of the segment has it, the old row is told %s",
			   states[i].name);
		synchronized_row_told(&mac_a, states[i].state);
		check(name, "local c by the peer not active");
	}
}

/* That is no old word: the host has answered this node */
static void host_answers_here(void)
{
	clean();
	peer_route(&mac_a);
	route(&mac_b);
	synchronized_row_told(&mac_a, NUD_REACHABLE);
	check("the address is a remote host's, a host here answers for it", "local a");
}

static const struct frr_yang_module_info *const modules[] = { ZEBRA_YANG_MODULES };

int main(int argc, char **argv)
{
	static const char *const addresses[] = { "198.51.100.1", "2001:db8::1" };
	struct zebra_vrf *zvrf;
	struct zebra_if *zif;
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
	zvrf = zebra_vrf_alloc(vrf);
	table_manager_enable(zvrf);
	vrf_enable(vrf);

	zebra_vxlan_evpn_declared_set(true, VRF_DEFAULT_NAME);
	zevpn_domain_select(zvrf);
	br = dev_new("br", ZEBRA_IF_BRIDGE);
	zebra_l2_bridge_if_add(br);
	dev_told(br);
	bond = dev_new("bond1", ZEBRA_IF_BOND);
	port_in(bond);
	vx = dev_new("vx", ZEBRA_IF_VXLAN);
	zif = vx->info;
	zif->l2info.vxl.vni_info.iftype = ZEBRA_VXLAN_IF_VNI;
	zif->l2info.vxl.vni_info.vni.vni = 100;
	port_in(vx);
	evpn = zebra_evpn_add(100);
	evpn->key = (struct zevpn_inst_key){ ZEVPN_INST_L2, "dc", "bd100" };
	zevpn_set_vxlan(evpn->binding, vx);
	segment_new();

	for (unsigned int i = 0; i < array_size(addresses); i++) {
		if (str2ipaddr(addresses[i], &ip))
			return 2;
		clean();
		host_of_the_segment();
		old_row_told_late();
		host_answers_here();
	}

	/* the dataplane's provider and the requests it queued stay: no thread runs it */
	_exit(failed);
}
