// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The next hop of an EVPN route in a tenant, over the replacement of the
 * route: zebra's RIB queues what the new entry has and what the old one had,
 * and the L3VNI counts them. The next hop and the router MAC are there as
 * long as an entry with them is, for an L3VNI on a VXLAN device of its own
 * and on a single VXLAN device, there also for routes with a VNI other than
 * RED's, whose next hops zebra moves to the device and its VRF:
 * - an entry replaced by one like it, alone and with two more prefixes;
 * - an entry with another router MAC;
 * - an entry older than the L3VNI's last start, which it was not counted in.
 * - an entry that a graceful restart's sweep finds with an old next hop.
 * - an entry in the table of another VRF, and bgpd's word for a segment;
 * - an entry beside a static route that resolves through another one of bgpd:
 *   what it resolved to is no next hop bgpd named for the prefix of both.
 * A device that goes down takes what zebra wrote to it out of the kernel, and
 * the L3VNI that comes up has it there again without a word of bgpd.
 * The last entry gone, nothing is left. A next hop's row that an earlier zebra
 * wrote is no next hop, it waits for the entry that names it.
 * An entry has the router MAC its route came with, also when it takes the
 * place of one with another.
 * Two tenants on two single VXLAN devices have a neighbor each.
 * A next hop that a sweep ends leaves its router MAC like a withdrawn one.
 * A router MAC has the next hops that routes and segments name, none that the
 * kernel has a row of: its row goes to one of them when the one it points to
 * leaves.
 * The next hop of a downstream VNI is sent from the address that the L3VNI
 * which lends it the device was given, not from what the device says.
 * A next hop leaves by the SVI or the device that the tenant it names has now,
 * without a word of bgpd, and by none if that tenant is gone, is down or has
 * another VNI. The VRF of the route's table lends a device to a tenant without
 * an L3VNI. A tenant that gets its L3VNI has the holds of its routes.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/if.h>
#include <linux/neighbour.h>
#include <linux/rtnetlink.h>
#include <sys/wait.h>

#include "lib/command.h"
#include "lib/debug.h"
#include "lib/frrevent.h"
#include "lib/if.h"
#include "lib/json.h"
#include "lib/lib_vty.h"
#include "lib/nexthop_group.h"
#include "lib/northbound.h"
#include "lib/printfrr.h"
#include "lib/privs.h"
#include "lib/vrf.h"
#include "lib/stream.h"
#include "lib/vty.h"
#include "lib/wheel.h"
#include "lib/yang.h"

#include "zebra/interface.h"
#include "zebra/rib.h"
#include "zebra/table_manager.h"
#include "zebra/zapi_msg.h"
#include "zebra/zebra_backend.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_adapter.h"
#include "zebra/zebra_evpn_fdb_wire.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_l2.h"
#include "zebra/zebra_l2_bridge_if.h"
#include "zebra/zebra_neigh.h"
#include "zebra/zebra_nhg.h"
#include "zebra/zebra_nhg_private.h"
#include "zebra/zebra_ns.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zebra_vxlan_if.h"
#include "zebra/zebra_vxlan_private.h"
#include "zebra/zebra_evpn_vxlan.h"
#include "zebra/zebra_pbr.h"
#include "zebra/zebra_tc.h"
#include "zebra/zserv.h"

#include "tests/zebra/test_zebra_evpn_bgpd.h"
#include "tests/zebra/test_evpn_fdb_answer.h"
#include "tests/zebra/test_evpn_l3_place.h"
#include "tests/zebra/test_zebra_evpn_next_hop.h"
#include "tests/helpers/c/fork_alone.h"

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

/* bgpd's session, the only one that says next hops of segments here */
static struct zserv bgp_session = { .number = 1 };

/*
 * bgpd comes back, in the second in which it said the last: all that zebra has
 * is of the session returned or of one before, what is told then is not
 */
static uint32_t bgpd_restarts(void)
{
	return bgp_session.number++;
}

/* what a sweep may end in one turn */
static unsigned int turn_rows = 1000;

__typeof__(unsigned int(void)) __wrap_zebra_evpn_sweep_rows;

unsigned int __wrap_zebra_evpn_sweep_rows(void)
{
	return turn_rows;
}

static void check(const char *name, const char *got, const char *want)
{
	bool ok = strmatch(got, want);

	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok) {
		printf("  got:  %s\n  want: %s\n", got, want);
		failed = 1;
	}
}

#define RED_L3VNI  4001
#define OTHER_VNI  4002
#define RED_VLAN   40
#define BLUE_VLAN  50
#define RED_ID	   10
#define RED_TABLE  1010
#define BLUE_ID	   20
#define BLUE_TABLE 1020
#define LATE_ID	   30
#define LATE_TABLE 1030
#define DOWN_ID	   40
#define DOWN_TABLE 1040
#define BLUE_L3VNI 4002
#define BLUE_VLAN  50
#define DEF_L3VNI  4005
#define DEF_VLAN   60
#define VTEP	   "192.0.2.2"
#define OTHER_VTEP "192.0.2.3"
#define RMAC_A	   "02:00:00:00:02:0a"
#define RMAC_B	   "02:00:00:00:02:0b"
#define NO_RMAC	   "00:00:00:00:00:00"
#define P1	   "10.2.0.0/24"
#define P2	   "10.3.0.0/24"
#define P3	   "10.4.0.0/24"
#define GATEWAY	   "10.3.0.2" /* in P2 */

/*
 * What the kernel has of zebra's writes: a neighbor of VTEP (an SVI's, a
 * single VXLAN device's) or a remote MAC of a VXLAN device. A device that is
 * down takes none, and one that goes down loses all it has.
 */
static struct kernel_row {
	const struct interface *ifp;
	bool neighbor;
	struct ethaddr mac;
	struct ipaddr vtep_ip; /* a remote MAC's destination, a neighbor's address */
} kernel[16];

static struct kernel_row *kernel_find(const struct interface *ifp, bool neighbor,
				      const struct ethaddr *mac)
{
	for (unsigned int i = 0; i < array_size(kernel); i++)
		if (kernel[i].ifp == ifp &&
		    (!ifp || (kernel[i].neighbor == neighbor &&
			      (!mac || !memcmp(&kernel[i].mac, mac, ETH_ALEN)))))
			return &kernel[i];
	return NULL;
}

static void kernel_drop(const struct interface *ifp)
{
	for (unsigned int i = 0; i < array_size(kernel); i++)
		if (kernel[i].ifp == ifp)
			kernel[i].ifp = NULL;
}

static void kernel_write(const struct interface *ifp, bool neighbor, const struct ethaddr *mac,
			 const struct ipaddr *vtep_ip)
{
	/* one neighbor of the address, but as many MACs as there are */
	struct kernel_row *row = kernel_find(ifp, neighbor, neighbor ? NULL : mac);

	if (!if_is_operative(ifp))
		return;
	if (!row)
		row = kernel_find(NULL, false, NULL);
	assert(row);
	row->ifp = ifp;
	row->neighbor = neighbor;
	row->mac = *mac;
	row->vtep_ip = *vtep_ip;
}

/* a remote MAC with another destination than vtep_ip stays */
static void kernel_remove(const struct interface *ifp, bool neighbor, const struct ethaddr *mac,
			  const struct ipaddr *vtep_ip)
{
	struct kernel_row *row = kernel_find(ifp, neighbor, mac);

	if (row && ipaddr_is_same(&row->vtep_ip, vtep_ip))
		row->ifp = NULL;
}

/* The remote MACs written, "=ADDRESS" for a row and "-ADDRESS" for its end, joined by " " */
static char mac_writes[512];

static void mac_written(char how, const struct ipaddr *vtep_ip)
{
	size_t n = strlen(mac_writes);

	snprintfrr(mac_writes + n, sizeof(mac_writes) - n, "%s%c%pIA", n ? " " : "", how, vtep_ip);
}

/* zebra's writes to the dataplane, in place of its own functions (-Wl,--wrap) */
/*
 * The rows of a remote MAC in the bridge and on the device are one here. What
 * has changed of both the operation says for a remote FIB.
 */
static void mac_rows_set(const struct dplane_fdb_br *br)
{
	const struct zfdb_br_wish *wish = &br->op.wish;
	struct kernel_row *row;
	unsigned int i;

	for (i = 0; i < br->n_say; i++)
		mac_written(br->say[i].install ? '=' : '-', &br->say[i].row.to.vtep);
	if (wish->want == ZFDB_BR_NET) {
		kernel_write(if_lookup_by_index_per_ns(zebra_ns_get(), wish->port), false,
			     &br->key.mac, &wish->to.vtep);
		return;
	}
	for (row = kernel; row < kernel + array_size(kernel); row++)
		if (row->ifp && !row->neighbor && !memcmp(&row->mac, &br->key.mac, ETH_ALEN))
			row->ifp = NULL;
}

static void neigh_row_set(const struct dplane_neigh_set *neigh)
{
	const struct interface *svi = if_lookup_by_index_per_ns(zebra_ns_get(), neigh->key.ifindex);

	if (neigh_has_row(&neigh->wish))
		kernel_write(svi, true, &neigh->wish.mac, &neigh->key.ip);
	else
		kernel_remove(svi, true, NULL, &neigh->key.ip);
}

enum zebra_dplane_result __wrap_dplane_rem_neigh_delete(const struct interface *ifp,
							const struct ipaddr *ip)
{
	kernel_remove(ifp, true, NULL, ip);
	return ZEBRA_DPLANE_REQUEST_QUEUED;
}

/* the VLAN-aware bridge, and the SVI of RED's L3VNI on it */
/* What zebra has asked for of the rows of MACs and neighbors, not answered yet */
static struct dplane_ctx_list_head asked;

__typeof__(dplane_tagged_enqueue) __real_dplane_tagged_enqueue;
__typeof__(dplane_tagged_enqueue) __wrap_dplane_tagged_enqueue;

void __wrap_dplane_tagged_enqueue(struct zebra_dplane_ctx **ctx)
{
	if (!fdb_asked(*ctx)) {
		__real_dplane_tagged_enqueue(ctx);
		return;
	}
	if (dplane_ctx_get_op(*ctx) == DPLANE_OP_FDB_BR_SET)
		mac_rows_set(dplane_ctx_get_fdb_br(*ctx));
	else if (dplane_ctx_get_op(*ctx) == DPLANE_OP_NEIGH_SET)
		neigh_row_set(dplane_ctx_get_neigh_set(*ctx));
	dplane_ctx_enqueue_tail(&asked, *ctx);
	*ctx = NULL;
}

/*
 * zebra sends what is due for those rows and the kernel takes it all. Until
 * then a row that is read may be one that zebra is about to take away, and
 * zebra makes no router MAC of it.
 */
static void device_rows_settle(void)
{
	struct zebra_dplane_ctx *ctx;

	zfdb_rows_take();
	while ((ctx = dplane_ctx_dequeue(&asked))) {
		fdb_answer(&ctx);
		/* what has changed meanwhile */
		zfdb_rows_take();
	}
}

static struct interface *bridge, *red_svi;

/* The kinds of runs: RED's VXLAN device, and the VNI bgpd's routes have */
#define OWN_DEVICE     "own device"
#define SVD	       "svd"
#define SVD_DOWNSTREAM "svd, another VNI"

static bool is_svd(const char *device)
{
	return !strmatch(device, OWN_DEVICE);
}

/* the VNI of bgpd's routes where it is not that of the tenant they are in, else 0 */
static vni_t downstream_vni;

/* An interface of zebra in the VRF vrf_id, which it makes where there is none. */
static struct interface *dev_new(const char *name, enum zebra_iftype type, vrf_id_t vrf_id)
{
	static ifindex_t next_index = 100;
	struct interface *ifp = if_get_by_name(name, vrf_id, NULL);
	struct zebra_if *zif = ifp->info;

	if_set_index(ifp, next_index++);
	zebra_ns_link_ifp(zebra_ns_get(), ifp);
	zif->zif_type = type;
	return ifp;
}

static void vrf_device(const char *name, vrf_id_t vrf_id, uint32_t table)
{
	struct vrf *vrf;

	SET_FLAG(vrf_get(VRF_UNKNOWN, name)->status, VRF_CONFIGURED);
	vrf = vrf_update(vrf_id, name);
	assert(vrf);
	zebra_vrf_device_table(vrf, table);
}

/* the SVI of the VLAN vid on the bridge */
static struct interface *svi_new(const char *name, vrf_id_t vrf_id, vlanid_t vid)
{
	struct interface *svi = dev_new(name, ZEBRA_IF_VLAN, vrf_id);
	struct zebra_if *zif = svi->info;

	zebra_if_link_set(zif, bridge);
	zif->link_ifindex = bridge->ifindex;
	zif->l2info.vl.vid = vid;
	zebra_l2_upper_set(zif);
	svi->hw_addr[0] = 0x02;
	svi->hw_addr[5] = vid;
	svi->hw_addr_len = ETH_ALEN;
	link_told(svi);
	return svi;
}

static void devices_make(void)
{
	struct vrf *vrf = vrf_get(VRF_DEFAULT, VRF_DEFAULT_NAME);
	struct zebra_if *zif;

	/* enabled before zebra's callbacks are there, which open a socket for it */
	table_manager_enable(zebra_vrf_alloc(vrf));
	vrf_enable(vrf);
	zebra_vrf_init();
	vrf_device("RED", RED_ID, RED_TABLE);
	vrf_device("BLUE", BLUE_ID, BLUE_TABLE);

	bridge = dev_new("br", ZEBRA_IF_BRIDGE, VRF_DEFAULT);
	zif = bridge->info;
	zif->l2info.br.bridge.vlan_aware = true;
	zebra_l2_bridge_if_add(bridge);
	link_told(bridge);

	red_svi = svi_new("svi-l3", RED_ID, RED_VLAN);
}

static void set_up(struct interface *ifp, bool up)
{
	SET_FLAG(ifp->status, ZEBRA_INTERFACE_ACTIVE);
	ifp->flags = up ? IFF_UP | IFF_RUNNING | IFF_LOWER_UP : 0;
	assert(if_is_operative(ifp) == up);
	if (!up)
		kernel_drop(ifp);
}

static void svi_up(struct interface *svi, bool up)
{
	set_up(svi, up);
	if (up)
		zebra_vxlan_svi_up(svi);
	device_looked_at(svi);
}

static void vxlan_up(struct interface *vx, bool up)
{
	set_up(vx, up);
	link_told(vx);
	if (up)
		zebra_vxlan_if_up(vx);
	device_looked_at(vx);
}

/* a device that was down has lost all, and gets it from zebra */
static void device_bounce(struct interface *vx)
{
	vxlan_up(vx, false);
	vxlan_up(vx, true);
}

/*
 * An operative VXLAN device in the bridge that carries vni on the VLAN vid
 * and nothing else: one of a single VNI, or a single VXLAN device (svd).
 */
static struct interface *vxlan_new(const char *name, bool svd, vni_t vni, vlanid_t vid)
{
	struct interface *vx = dev_new(name, ZEBRA_IF_VXLAN, VRF_DEFAULT);
	struct zebra_vxlan_vni carried = { .vni = vni, .access_vlan = vid };
	struct zebra_if *zif = vx->info;
	struct hash *vnis;

	link_source_set(vx, "192.0.2.1");
	zif->zif_slave_type = ZEBRA_IF_SLAVE_BRIDGE;
	zif->brslave_info.bridge_ifindex = bridge->ifindex;
	zebra_l2_port_bridge_set(zif, bridge);
	set_up(vx, true);
	if (!svd) {
		zif->l2info.vxl.vni_info.iftype = ZEBRA_VXLAN_IF_VNI;
		zif->l2info.vxl.vni_info.vni = carried;
		link_told(vx);
		zebra_vxlan_if_add(vx);
		device_looked_at(vx);
		return vx;
	}
	zif->l2info.vxl.vni_info.iftype = ZEBRA_VXLAN_IF_SVD;
	link_told(vx);
	zebra_vxlan_if_add(vx);
	vnis = zebra_vxlan_vni_table_create();
	(void)hash_get(vnis, &carried, zebra_vxlan_vni_alloc);
	zebra_vxlan_if_vni_table_add_update(vx, vnis);
	device_looked_at(vx);
	return vx;
}

static void vxlan_free(struct interface *vx)
{
	kernel_drop(vx);
	zevpn_interface_ends(vx, false);
	zebra_vxlan_if_del(vx);
	kernel_drop(vx);
	if_delete(&vx);
	zevpn_look_due();
}

/* A commit's declaration, given to zebra as the backend gives it a tree. */
static void declare_json(const char *json)
{
	const struct nb_node *node = nb_node_find("/frr-services:services/evpn");
	struct nb_cb_apply_finish_args args = { .deleted = true };
	struct lyd_node *tree = NULL;

	/* unvalidated: the model refuses subnet routes without a tenant */
	if (lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON, LYD_PARSE_ONLY | LYD_PARSE_STRICT, 0,
			       &tree) ||
	    lyd_new_implicit_all(&tree, ly_native_ctx, LYD_IMPLICIT_NO_STATE, NULL)) {
		printf("cannot parse %s\n", json);
		exit(1);
	}
	args.tree = tree;
	node->cbs.apply_finish(&args);
	lyd_free_all(tree);
}

#define TENANT_JSON(name, l3vni)                                                                  \
	"{\"name\":\"" name "\",\"type\":\"tenant\",\"frr-services:l3vpn\":{\"domain\":[{"        \
	"\"name\":\"dc\",\"evpn\":{\"l3vni\":" l3vni "}}]}}"

static void declare_tenants(const char *tenants)
{
	char json[768];

	snprintfrr(json, sizeof(json), "{\"frr-vrf:vrf\":[%s,%s],\"frr-services:services\":%s}",
		   "{\"name\":\"default\",\"type\":\"shared\"}", tenants,
		   "{\"domain\":[{\"name\":\"dc\",\"underlay-vrf\":\"default\",\"transport\":{\"vxlan\":{}}}]}");
	declare_json(json);
}

static void declare_red(void)
{
	declare_tenants(TENANT_JSON("RED", "4001"));
}

static void declare_red_and_blue(void)
{
	declare_tenants(TENANT_JSON("RED", "4001") "," TENANT_JSON("BLUE", "4002"));
}

/* zebra works off its queue, the entries and what they queue in turn */
static void queue_settle(void)
{
	struct event event;

	while (zrouter.mq->size && event_fetch(zrouter.master, &event))
		event_call(&event);
}

/* The VRF of RED goes, and it comes back with its table. RED stays declared. The queue waits. */
static void red_goes_and_comes(void)
{
	work_queue_plug(zrouter.ribq);
	vrf_disable(vrf_lookup_by_id(RED_ID));
	zebra_settle();
	assert(!zl3vni_from_vrf(RED_ID));
	zebra_vrf_device_table(vrf_lookup_by_id(RED_ID), RED_TABLE);
	zebra_settle();
	assert(zl3vni_from_vrf(RED_ID));
	work_queue_unplug(zrouter.ribq);
}

/* RED has no L3VNI as bgpd sees it */
static bool red_is_bare;

/* The name of a next hop: the tenant and the L3VNI that it has for bgpd */
static void nexthop_name(struct nexthop *nh, vrf_id_t tenant)
{
	vni_t own = 0;

	if (tenant == RED_ID && !red_is_bare)
		own = RED_L3VNI;
	else if (tenant == BLUE_ID)
		own = BLUE_L3VNI;
	SET_FLAG(nh->flags, NEXTHOP_FLAG_EVPN_NAMED);
	nh->named_vrf_id = tenant;
	nh->named_own = evpn_wire_id_vni(own);
}

/* bgpd's next hop of tenant: vtep behind rmac, over the tenant's SVI */
static struct nexthop *evpn_nexthop(const char *vtep, struct interface *svi, vrf_id_t tenant,
				    const char *rmac)
{
	struct nexthop *nh;
	struct in_addr ip;

	inet_pton(AF_INET, vtep, &ip);
	nh = nexthop_from_ipv4_ifindex(&ip, NULL, svi->ifindex, svi->vrf->vrf_id);
	SET_FLAG(nh->flags, NEXTHOP_FLAG_ONLINK | NEXTHOP_FLAG_EVPN);
	nexthop_name(nh, tenant);
	prefix_str2mac(rmac, &nh->rmac);
	return nh;
}

/* bgpd's route of a VRF to prefix through VTEP in RED, as its message makes it */
static void route_add_in(vrf_id_t vrf_id, uint32_t table, const char *prefix, const char *rmac,
			 uint32_t metric)
{
	struct route_entry *re = zebra_rib_route_entry_new(vrf_id, ZEBRA_ROUTE_BGP, 0,
							   ZEBRA_FLAG_EVPN_ROUTE, 0, table, metric,
							   0, 200, 0);
	struct nexthop_group *ng = nexthop_group_new();
	struct nexthop *nh;
	mpls_label_t label;
	struct prefix p;

	str2prefix(prefix, &p);
	nh = evpn_nexthop(VTEP, red_svi, RED_ID, rmac);
	if (downstream_vni) {
		vni2label(downstream_vni, &label);
		nexthop_add_labels(nh, ZEBRA_LSP_EVPN, 1, &label);
	}
	nexthop_group_add_sorted(ng, nh);
	rib_add_multipath(AFI_IP, SAFI_UNICAST, &p, NULL, re, ng, false, true);
	queue_settle();
}

/* zebra reads the next hop from the kernel, as after its restart. The router MAC's row is there too */
static void kernel_has_next_hop(struct interface *vx)
{
	struct ipaddr vtep = { .ipa_type = IPADDR_V4 };
	struct ethaddr mac;

	inet_pton(AF_INET, VTEP, &vtep.ipaddr_v4);
	prefix_str2mac(RMAC_A, &mac);
	device_rows_settle();
	kernel_write(vx, false, &mac, &vtep);
	kernel_write(red_svi, true, &mac, &vtep);
	zrouter.graceful_restart = true;
	neigh_row_told(red_svi, &vtep, ZNEIGH_REMOTE, &mac);
}

static void route_add(const char *prefix, const char *rmac, uint32_t metric)
{
	route_add_in(RED_ID, RED_TABLE, prefix, rmac, metric);
}

static struct route_table *red_table(void)
{
	return zebra_vrf_lookup_table_with_table_id(AFI_IP, SAFI_UNICAST, RED_ID, RED_TABLE);
}

/* The dataplane's answer that the kernel has the route: others resolve through it from then on */
static void route_installed(const char *prefix)
{
	struct route_node *rn;
	struct prefix p;
	rib_dest_t *dest;

	str2prefix(prefix, &p);
	rn = route_node_lookup(red_table(), &p);
	assert(rn);
	dest = rib_dest_from_rnode(rn);
	if (dest && dest->selected_fib) {
		UNSET_FLAG(dest->selected_fib->status, ROUTE_ENTRY_QUEUED);
		SET_FLAG(dest->selected_fib->status, ROUTE_ENTRY_INSTALLED);
	}
	route_unlock_node(rn);
}

/* staticd's route of RED to prefix over GATEWAY, as its message makes it */
static void static_add(const char *prefix)
{
	struct route_entry *re = zebra_rib_route_entry_new(RED_ID, ZEBRA_ROUTE_STATIC, 0,
							   ZEBRA_FLAG_ALLOW_RECURSION, 0,
							   RED_TABLE, 0, 0, 1, 0);
	struct nexthop_group *ng = nexthop_group_new();
	struct in_addr gateway;
	struct prefix p;

	str2prefix(prefix, &p);
	inet_pton(AF_INET, GATEWAY, &gateway);
	nexthop_group_add_sorted(ng, nexthop_from_ipv4(&gateway, NULL, RED_ID));
	rib_add_multipath(AFI_IP, SAFI_UNICAST, &p, NULL, re, ng, false, true);
	queue_settle();
}

static void static_del(const char *prefix)
{
	struct prefix p;

	str2prefix(prefix, &p);
	rib_delete(AFI_IP, SAFI_UNICAST, RED_ID, ZEBRA_ROUTE_STATIC, 0, 0, &p, NULL, NULL, 0,
		   RED_TABLE, 0, 1, false);
	queue_settle();
}

/* zebra resolves the static routes of RED again, in place */
static void static_resolve(void)
{
	rib_update_table(red_table(), RIB_UPDATE_OTHER, ZEBRA_ROUTE_STATIC);
	queue_settle();
}

/* What the static route to prefix resolved to */
static void check_resolved(const char *device, const char *name, const char *prefix,
			   const char *want)
{
	char title[128], got[128] = "no static route";
	const struct nexthop *nh;
	struct route_entry *re;
	struct route_node *rn;
	struct prefix p;

	str2prefix(prefix, &p);
	rn = route_node_lookup(red_table(), &p);
	RNODE_FOREACH_RE (rn, re) {
		if (re->type != ZEBRA_ROUTE_STATIC || CHECK_FLAG(re->status, ROUTE_ENTRY_REMOVED))
			continue;
		nh = re->nhe->nhg.nexthop->resolved;
		if (nh)
			snprintfrr(got, sizeof(got), "%pI4 %pEA", &nh->gate.ipv4, &nh->rmac);
		else
			snprintfrr(got, sizeof(got), "nothing");
	}
	if (rn)
		route_unlock_node(rn);
	snprintfrr(title, sizeof(title), "%s: %s", device, name);
	check(title, got, want);
}

static void route_del_in(vrf_id_t vrf_id, uint32_t table, const char *prefix)
{
	struct prefix p;

	str2prefix(prefix, &p);
	rib_delete(AFI_IP, SAFI_UNICAST, vrf_id, ZEBRA_ROUTE_BGP, 0, 0, &p, NULL, NULL, 0, table,
		   0, 0, false);
	queue_settle();
}

static void route_del(const char *prefix)
{
	route_del_in(RED_ID, RED_TABLE, prefix);
}

/* bgpd's route of the tenant of svi, whose table is table, to P1 through VTEP */
static void tenant_add(struct interface *svi, uint32_t table, const char *rmac)
{
	vrf_id_t tenant = svi->vrf->vrf_id;
	struct route_entry *re = zebra_rib_route_entry_new(tenant, ZEBRA_ROUTE_BGP, 0,
							   ZEBRA_FLAG_EVPN_ROUTE, 0, table, 0, 0,
							   200, 0);
	struct nexthop_group *ng = nexthop_group_new();
	struct prefix p;

	str2prefix(P1, &p);
	nexthop_group_add_sorted(ng, evpn_nexthop(VTEP, svi, tenant, rmac));
	rib_add_multipath(AFI_IP, SAFI_UNICAST, &p, NULL, re, ng, false, true);
	queue_settle();
}

/* The router MACs that the entry of bgpd's route to prefix in RED holds, joined by " " */
static void check_entry(const char *device, const char *name, const char *prefix, const char *want)
{
	char title[128], got[128] = "";
	const struct nexthop *nh;
	struct route_entry *re;
	struct route_node *rn;
	struct prefix p;

	str2prefix(prefix, &p);
	rn = route_node_lookup(red_table(), &p);
	RNODE_FOREACH_RE (rn, re) {
		if (re->type != ZEBRA_ROUTE_BGP || CHECK_FLAG(re->status, ROUTE_ENTRY_REMOVED))
			continue;
		for (ALL_NEXTHOPS(re->nhe->nhg, nh))
			snprintfrr(got + strlen(got), sizeof(got) - strlen(got), "%s%pEA",
				   got[0] ? " " : "", &nh->rmac);
	}
	if (rn)
		route_unlock_node(rn);
	snprintfrr(title, sizeof(title), "%s: %s", device, name);
	check(title, got, want);
}

/*
 * A route of another instance of bgpd to prefix through VTEP comes and goes:
 * the L3VNI is told anew what the entry that is left holds.
 */
static void route_look(const char *prefix, const char *rmac)
{
	struct route_entry *re = zebra_rib_route_entry_new(RED_ID, ZEBRA_ROUTE_BGP, 1,
							   ZEBRA_FLAG_EVPN_ROUTE, 0, RED_TABLE, 0,
							   0, 250, 0);
	struct nexthop_group *ng = nexthop_group_new();
	struct prefix p;

	str2prefix(prefix, &p);
	nexthop_group_add_sorted(ng, evpn_nexthop(VTEP, red_svi, RED_ID, rmac));
	rib_add_multipath(AFI_IP, SAFI_UNICAST, &p, NULL, re, ng, false, true);
	queue_settle();
	rib_delete(AFI_IP, SAFI_UNICAST, RED_ID, ZEBRA_ROUTE_BGP, 1, 0, &p, NULL, NULL, 0,
		   RED_TABLE, 0, 0, false);
	queue_settle();
}

/*
 * bgpd's route of RED to prefix through VTEP behind rmac, unless that is NULL,
 * and, leaked from BLUE, through another one, which is behind RMAC_A
 */
static void two_paths_add(const char *prefix, struct interface *other, const char *rmac)
{
	struct route_entry *re = zebra_rib_route_entry_new(RED_ID, ZEBRA_ROUTE_BGP, 0,
							   ZEBRA_FLAG_EVPN_ROUTE, 0, RED_TABLE, 0,
							   0, 200, 0);
	struct nexthop_group *ng = nexthop_group_new();
	struct prefix p;

	str2prefix(prefix, &p);
	if (rmac)
		nexthop_group_add_sorted(ng, evpn_nexthop(VTEP, red_svi, RED_ID, rmac));
	nexthop_group_add_sorted(ng, evpn_nexthop(OTHER_VTEP, other, BLUE_ID, RMAC_A));
	rib_add_multipath(AFI_IP, SAFI_UNICAST, &p, NULL, re, ng, false, true);
	queue_settle();
}

/* bgpd's word that a segment of RED has the next hop nh, or no longer. It waits in the queue. */
static void segment_leaf_waits(const char *nh, bool add)
{
	struct prefix_evpn p = { .family = AF_EVPN, .prefixlen = sizeof(struct evpn_addr) * 8 };
	const struct zebra_l3vni *l3 = zl3vni_lookup(RED_L3VNI);
	uint64_t life = l3 ? l3->incarnation : 0;
	struct ethaddr mac;
	struct ipaddr vtep;

	assert(str2ipaddr(nh, &vtep) == 0);
	p.prefix.route_type = BGP_EVPN_AD_ROUTE;
	p.prefix.ead_addr.ip.ipa_type = IPADDR_V4;
	prefix_str2mac(RMAC_A, &mac);
	if (add)
		zebra_rib_queue_evpn_route_add(RED_L3VNI, life, &mac, &vtep, (struct prefix *)&p,
					       &bgp_session);
	else
		zebra_rib_queue_evpn_route_del(RED_L3VNI, life, &vtep, (struct prefix *)&p,
					       &bgp_session);
}

static void segment_next_hop_waits(bool add)
{
	segment_leaf_waits(VTEP, add);
}

static void segment_next_hop(bool add)
{
	segment_next_hop_waits(add);
	queue_settle();
}

/*
 * What "show evpn next-hops" says of VTEP in JSON without its white space,
 * for vni 0 of the single VXLAN devices. The caller frees it.
 */
static char *next_hop_show_ip(vni_t vni, const char *ip)
{
	struct ipaddr vtep = { .ipa_type = IPADDR_V4 };
	struct vty *vty = vty_new();
	char *out, *to;

	vty->type = VTY_TERM;
	inet_pton(AF_INET, ip, &vtep.ipaddr_v4);
	zebra_vxlan_print_specific_nh_l3vni(vty, vni, &vtep, true);
	out = to = buffer_getstr(vty->obuf);
	for (const char *from = out; *from; from++)
		if (!isspace((unsigned char)*from))
			*to++ = *from;
	*to = '\0';
	vty_close(vty);
	return out;
}

static char *next_hop_show(vni_t vni)
{
	return next_hop_show_ip(vni, VTEP);
}

/* The arrays made for a show, each with a reference of the test's own */
static struct json_object *arrays[8];
static unsigned int n_arrays;
static bool arrays_counted;

__typeof__(json_object_new_array) __real_json_object_new_array;
__typeof__(json_object_new_array) __wrap_json_object_new_array;

struct json_object *__wrap_json_object_new_array(void)
{
	struct json_object *array = __real_json_object_new_array();

	if (arrays_counted) {
		assert(n_arrays < array_size(arrays));
		arrays[n_arrays++] = json_object_get(array);
	}
	return array;
}

/* The show of the next hop ip leaves nothing behind: the test's references are the last */
static void show_frees(const char *device, vni_t vni, const char *ip)
{
	unsigned int left = 0;
	char name[128];
	char *out;

	n_arrays = 0;
	arrays_counted = true;
	out = next_hop_show_ip(vni, ip);
	arrays_counted = false;
	for (unsigned int i = 0; i < n_arrays; i++)
		if (!json_object_put(arrays[i]))
			left++;
	snprintfrr(name, sizeof(name), "%s: the show of %s", device,
		   vni ? "an L3VNI's next hop" : "a single device's next hop");
	check(name, strstr(out, "routerMac") ? "shown" : "no next hop", "shown");
	snprintfrr(name, sizeof(name), "%s: it frees what it made", device);
	check(name, left ? "arrays left" : "all", "all");
	XFREE(MTYPE_TMP, out);
}

/* zebra has a neighbor VTEP of a single VXLAN device */
static bool svd_shown(void)
{
	char *out = next_hop_show(0);
	bool shown = strstr(out, "routerMac");

	XFREE(MTYPE_TMP, out);
	return shown;
}

static struct kernel_row *neighbor_find(const struct interface *ifp, const struct ipaddr *ip)
{
	for (unsigned int i = 0; i < array_size(kernel); i++)
		if (kernel[i].ifp == ifp && kernel[i].neighbor &&
		    ipaddr_is_same(&kernel[i].vtep_ip, ip))
			return &kernel[i];
	return NULL;
}

/* How the row on the SVI differs from the next hop */
static const char *svi_text(const struct zebra_neigh *nh)
{
	const struct kernel_row *row = neighbor_find(red_svi, &nh->ip);

	if (!row)
		return ", none on the SVI";
	return memcmp(&row->mac, &nh->emac, ETH_ALEN) ? ", an old row on the SVI" : "";
}

/* The rows on the SVI that no next hop has */
static unsigned int svi_rows_of_nobody(struct zebra_l3vni *l3)
{
	unsigned int n = 0;

	for (unsigned int i = 0; i < array_size(kernel); i++)
		n += kernel[i].ifp == red_svi && kernel[i].neighbor &&
		     !zl3vni_nh_lookup(l3, &kernel[i].vtep_ip);
	return n;
}

/*
 * The next hop of VTEP with its MAC and its prefixes, and the router MACs of
 * RED's L3VNI. Of an L3VNI that is up also where the kernel, or a single VXLAN
 * device, has it otherwise.
 */
static void next_hop_text(const char *device, char *got, size_t size)
{
	struct zebra_l3vni *l3 = zl3vni_lookup(RED_L3VNI);
	struct host_rb_entry *host;
	const struct interface *vx;
	struct zebra_neigh *nh;
	unsigned int prefixes, macs = 0;
	bool up;

	assert(l3);
	device_rows_settle();
	vx = l3->binding->vxlan_if;
	up = zl3vni_oper_up(l3);
	got[0] = '\0';
	frr_each (zebra_neigh_db, l3->nh_table, nh) {
		prefixes = 0;
		RB_FOREACH (host, host_rb_tree_entry, &nh->host_rb)
			prefixes++;
		snprintfrr(got + strlen(got), size - strlen(got), "%pIA %pEA for %u prefixes%s%s, ",
			   &nh->ip, &nh->emac, prefixes, up ? svi_text(nh) : "",
			   up && is_svd(device) && prefixes &&
					   (!svd_shown() || !kernel_find(vx, true, &nh->emac))
				   ? ", none on the device"
				   : "");
	}
	snprintfrr(got + strlen(got), size - strlen(got), "%lu router MACs",
		   hashcount(l3->rmac_table));
	for (unsigned int i = 0; up && i < array_size(kernel); i++)
		macs += kernel[i].ifp == vx && !kernel[i].neighbor;
	if (up && macs != hashcount(l3->rmac_table))
		snprintfrr(got + strlen(got), size - strlen(got), ", %u in the kernel", macs);
	if (up && svi_rows_of_nobody(l3))
		snprintfrr(got + strlen(got), size - strlen(got), ", %u of nobody on the SVI",
			   svi_rows_of_nobody(l3));
}

static void check_show(const char *device, const char *name, vni_t vni, const char *want)
{
	char title[128], *out = next_hop_show(vni);

	snprintfrr(title, sizeof(title), "%s: %s", device, name);
	check(title, out, want);
	XFREE(MTYPE_TMP, out);
}

#define UNUSED ", unused"

/* Whether the neighbor VTEP on a single VXLAN device is there for its time alone */
static const char *unused(const struct interface *vxlan)
{
	char *out = next_hop_show(0);
	struct json_object *shown = json_tokener_parse(out), *device;
	bool is = json_object_object_get_ex(shown, vxlan->name, &device) &&
		  json_object_object_get_ex(device, "unusedStaysForSeconds", NULL);

	json_object_put(shown);
	XFREE(MTYPE_TMP, out);
	return is ? UNUSED : "";
}

#define SHOWN(refs) "{\"ip\":\"" VTEP "\",\"routerMac\":\"" RMAC_A "\",\"refCount\":" refs

static void check_next_hop(const char *device, const char *name, const char *want)
{
	char title[128], got[256];

	next_hop_text(device, got, sizeof(got));
	snprintfrr(title, sizeof(title), "%s: %s", device, name);
	check(title, got, want);
}

#define ONE(rmac)   VTEP " " rmac " for 1 prefixes, 1 router MACs"
#define TWO(rmac)   VTEP " " rmac " for 2 prefixes, 1 router MACs"
#define THREE(rmac) VTEP " " rmac " for 3 prefixes, 1 router MACs"
#define NOTHING	    "0 router MACs"

/*
 * What the RIB has of P1 and P2, and which of them the L3VNI was told, whatever
 * became of its device since.
 */
struct model {
	/* NULL: there is no route */
	const char *rmac[2];
	/* the last one that said something new */
	unsigned int newest;
	bool vxlan_down;
	bool svi_down;
	/* a static route to P1 through P2: the L3VNI has nothing for it */
	bool has_static;
};

enum step {
	ADD_A,
	ADD_B,
	DEL,
	ADD_2,
	DEL_2,
	STATIC_FLIPS,
	NEW_DEVICE,
	SWEEP,
	VXLAN_FLIPS,
	SVI_FLIPS,
	EVENTS
};

static void model_route(struct model *m, unsigned int i, const char *rmac)
{
	if (rmac && (!m->rmac[i] || !strmatch(m->rmac[i], rmac)))
		m->newest = i;
	m->rmac[i] = rmac;
}

static const char *model_rmac(const struct model *m)
{
	return m->rmac[m->newest] ?: m->rmac[!m->newest];
}

/* One event on zebra and on the model */
static void event_run(enum step event, struct interface **vx, bool svd, struct model *m)
{
	switch (event) {
	case ADD_A:
	case ADD_B:
		route_add(P1, event == ADD_A ? RMAC_A : RMAC_B, 1);
		model_route(m, 0, event == ADD_A ? RMAC_A : RMAC_B);
		break;
	case DEL:
		route_del(P1);
		model_route(m, 0, NULL);
		break;
	case ADD_2:
		route_add(P2, RMAC_A, 1);
		route_installed(P2);
		model_route(m, 1, RMAC_A);
		break;
	case DEL_2:
		route_del(P2);
		model_route(m, 1, NULL);
		break;
	case STATIC_FLIPS:
		m->has_static = !m->has_static;
		if (m->has_static)
			static_add(P1);
		else
			static_del(P1);
		break;
	case NEW_DEVICE:
		vxlan_free(*vx);
		*vx = vxlan_new("vx-l3", svd, RED_L3VNI, RED_VLAN);
		m->vxlan_down = false;
		break;
	case SWEEP:
		zebra_evpn_stale_entries_cleanup(bgpd_restarts());
		break;
	case VXLAN_FLIPS:
		m->vxlan_down = !m->vxlan_down;
		vxlan_up(*vx, !m->vxlan_down);
		break;
	case SVI_FLIPS:
		m->svi_down = !m->svi_down;
		svi_up(red_svi, !m->svi_down);
		break;
	case EVENTS:
		assert(0);
	}
}

/* Every sequence of four events: after each the next hop is there for the routes told */
static void sequences(const char *device, struct interface **vx, bool svd)
{
	const unsigned int count = EVENTS * EVENTS * EVENTS * EVENTS;
	char title[128], got[128], want[128];
	unsigned int bad = 0, held;

	for (unsigned int s = 0; s < count; s++) {
		struct model m = {};

		for (unsigned int i = 0, rest = s; i < 4; i++, rest /= EVENTS) {
			event_run(rest % EVENTS, vx, svd, &m);
			held = !!m.rmac[0] + !!m.rmac[1];
			if (held)
				snprintfrr(want, sizeof(want),
					   VTEP " %s for %u prefixes, 1 router MACs",
					   model_rmac(&m), held);
			else
				snprintfrr(want, sizeof(want), NOTHING);
			next_hop_text(device, got, sizeof(got));
			if (strmatch(got, want))
				continue;
			if (!bad++)
				printf("  sequence %u, event %u\n    got:  %s\n    want: %s\n", s,
				       i, got, want);
		}
		if (m.has_static)
			static_del(P1);
		route_del(P1);
		route_del(P2);
		if (m.vxlan_down)
			vxlan_up(*vx, true);
		if (m.svi_down)
			svi_up(red_svi, true);
	}
	snprintfrr(title, sizeof(title), "%s: every sequence of four events", device);
	snprintfrr(got, sizeof(got), "%u bad", bad);
	check(title, got, "0 bad");
}

/* bgpd's session ends, it has graceful restart in RED and not in the EVPN VRF */
static void bgpd_ends_with_a_restart_in_red(void)
{
	struct zserv bgpd = {
		.proto = ZEBRA_ROUTE_BGP,
		.number = bgpd_restarts(),
		.gr_instance_count = 1,
	};
	struct client_gr_info red = { .vrf_id = RED_ID, .client = &bgpd };
	unsigned long removed[ZEBRA_NKINDS];
	struct hookent *he;

	TAILQ_INIT(&bgpd.gr_info_queue);
	TAILQ_INSERT_TAIL(&bgpd.gr_info_queue, &red, gr_info);
	/* hook_call() is private to the file that defines the hook */
	for (he = _hook_zserv_client_close.entries; he; he = he->next) {
		int (*fn)(struct zserv *client) = he->hookfn;

		if (!he->has_arg)
			fn(&bgpd);
	}
	zebra_client_state_ends(&bgpd, removed);
	queue_settle();
}

static void rows(const char *device)
{
	bool svd = is_svd(device);
	struct interface *vx = vxlan_new("vx-l3", svd, RED_L3VNI, RED_VLAN);
	struct interface *other = dev_new("svi-other", ZEBRA_IF_VLAN, RED_ID);
	struct evpn_nh_holder late = { .vrf_id = RED_ID, .table_id = RED_TABLE };
	struct ipaddr vtep = { .ipa_type = IPADDR_V4 };
	struct ethaddr mac;
	uint32_t restart;
	char want[256];

	set_up(other, true);
	downstream_vni = strmatch(device, SVD_DOWNSTREAM) ? OTHER_VNI : 0;
	svi_up(red_svi, true);
	declare_red();

	route_add(P1, RMAC_A, 1);
	check_next_hop(device, "a route", ONE(RMAC_A));
	route_add(P1, RMAC_A, 2);
	check_next_hop(device, "it is replaced", ONE(RMAC_A));
	route_add(P2, RMAC_A, 1);
	route_add(P3, RMAC_A, 1);
	check_next_hop(device, "three routes", THREE(RMAC_A));
	route_add(P1, RMAC_A, 3);
	route_add(P2, RMAC_A, 3);
	route_add(P3, RMAC_A, 3);
	check_next_hop(device, "each is replaced", THREE(RMAC_A));
	route_del(P2);
	route_del(P3);
	check_next_hop(device, "two are gone", ONE(RMAC_A));

	route_add(P1, RMAC_B, 3);
	check_next_hop(device, "another router MAC", ONE(RMAC_B));
	check_entry(device, "another router MAC, the entry has it", P1, RMAC_B);
	route_look(P1, RMAC_B);
	check_next_hop(device, "another router MAC, a later look", ONE(RMAC_B));
	route_del(P1);
	check_next_hop(device, "the last one is gone", NOTHING);

	/* a router MAC is there as long as a route names it */
	route_add(P1, RMAC_A, 1);
	route_add(P2, RMAC_B, 1);
	check_next_hop(device, "a second route has another router MAC", TWO(RMAC_B));
	route_del(P2);
	check_next_hop(device, "the route with the other router MAC is gone", ONE(RMAC_A));
	route_add(P2, RMAC_B, 1);
	route_add(P1, RMAC_A, 2);
	check_next_hop(device, "it is back, the first one says the same again", TWO(RMAC_B));
	route_del(P2);
	route_add(P2, NO_RMAC, 1);
	check_next_hop(device, "a second route has no router MAC", TWO(RMAC_A));
	route_del(P1);
	snprintfrr(want, sizeof(want), "%s for 1 prefixes, none on the SVI%s, 0 router MACs",
		   VTEP " " NO_RMAC, svd ? ", none on the device" : "");
	check_next_hop(device, "the route with a router MAC is gone, one without stays", want);
	route_add(P1, RMAC_A, 1);
	check_next_hop(device, "the route with a router MAC is back", TWO(RMAC_A));
	route_add(P1, NO_RMAC, 1);
	snprintfrr(want, sizeof(want), "%s for 2 prefixes, none on the SVI%s, 0 router MACs",
		   VTEP " " NO_RMAC, svd ? ", none on the device" : "");
	check_next_hop(device, "it has none any more", want);
	route_del(P1);
	route_del(P2);
	check_next_hop(device, "all of them are gone", NOTHING);

	/* another router MAC for a path that is not usable at the moment, beside one that is */
	svi_up(red_svi, false);
	two_paths_add(P1, other, RMAC_A);
	two_paths_add(P1, other, RMAC_B);
	svi_up(red_svi, true);
	rib_update_table(red_table(), RIB_UPDATE_OTHER, ZEBRA_ROUTE_BGP);
	queue_settle();
	check_entry(device, "one path was down, it has another router MAC", P1, RMAC_B " " RMAC_A);
	route_del(P1);
	svi_up(red_svi, false);
	two_paths_add(P1, other, RMAC_B);
	two_paths_add(P1, other, NULL);
	svi_up(red_svi, true);
	rib_update_table(red_table(), RIB_UPDATE_OTHER, ZEBRA_ROUTE_BGP);
	queue_settle();
	check_entry(device, "one path was down, it is gone", P1, RMAC_A);
	route_del(P1);

	route_add(P1, RMAC_A, 1);
	svi_up(red_svi, false);
	svi_up(red_svi, true);
	check_next_hop(device, "the SVI was down", ONE(RMAC_A));
	route_add(P1, RMAC_A, 1);
	check_next_hop(device, "the SVI was down, the route is replaced", ONE(RMAC_A));
	route_del(P1);
	check_next_hop(device, "the SVI was down, the route is gone", NOTHING);

	route_add(P1, RMAC_A, 1);
	vxlan_up(vx, false);
	vxlan_up(vx, true);
	check_next_hop(device, "the VXLAN device was down", ONE(RMAC_A));
	route_add(P1, RMAC_A, 1);
	check_next_hop(device, "the VXLAN device was down, the route is replaced", ONE(RMAC_A));
	vxlan_up(vx, false);
	route_del(P1);
	vxlan_up(vx, true);
	check_next_hop(device, "the VXLAN device was down, the route is gone", NOTHING);

	route_add(P1, RMAC_A, 1);
	vxlan_free(vx);
	check_next_hop(device, "the VXLAN device is gone", ONE(RMAC_A));
	vx = vxlan_new("vx-l3", svd, RED_L3VNI, RED_VLAN);
	check_next_hop(device, "a new VXLAN device", ONE(RMAC_A));
	route_add(P1, RMAC_A, 1);
	check_next_hop(device, "a new VXLAN device, the route is replaced", ONE(RMAC_A));
	route_del(P1);
	check_next_hop(device, "a new VXLAN device, the route is gone", NOTHING);
	route_add(P1, RMAC_A, 1);
	check_next_hop(device, "a new VXLAN device, the route comes again", ONE(RMAC_A));
	route_del(P1);

	svi_up(red_svi, false);
	route_add(P1, RMAC_A, 1);
	svi_up(red_svi, true);
	check_next_hop(device, "a route from before the start", ONE(RMAC_A));
	route_add(P1, RMAC_A, 1);
	check_next_hop(device, "a route from before the start is replaced", ONE(RMAC_A));
	route_del(P1);
	check_next_hop(device, "a route from before the start is gone", NOTHING);

	svi_up(red_svi, false);
	route_add(P1, RMAC_B, 1);
	svi_up(red_svi, true);
	route_add(P1, RMAC_A, 1);
	check_next_hop(device, "a route from before the start has another router MAC", ONE(RMAC_A));
	route_del(P1);

	route_add(P1, RMAC_A, 1);
	zebra_evpn_stale_entries_cleanup(bgpd_restarts());
	check_next_hop(device, "a sweep, the route is there", ONE(RMAC_A));
	route_add(P1, RMAC_A, 1);
	check_next_hop(device, "a sweep, the route is replaced", ONE(RMAC_A));
	route_del(P1);
	check_next_hop(device, "a sweep, the route is gone", NOTHING);

	/* a route holds its next hop also while the L3VNI has no VXLAN device */
	vxlan_free(vx);
	route_add(P1, RMAC_A, 1);
	check_next_hop(device, "a route without a VXLAN device", ONE(RMAC_A));
	vx = vxlan_new("vx-l3", svd, RED_L3VNI, RED_VLAN);
	check_next_hop(device, "the VXLAN device came", ONE(RMAC_A));
	route_add(P1, RMAC_A, 1);
	check_next_hop(device, "the VXLAN device came, the route is replaced", ONE(RMAC_A));
	route_del(P1);

	/* BLUE has RED's route too, leaked by bgpd */
	route_add(P1, RMAC_A, 1);
	route_add_in(BLUE_ID, BLUE_TABLE, P1, RMAC_A, 1);
	check_show(device, "the show has the paths of both routes", RED_L3VNI,
		   SHOWN("1") ",\"prefixList\":[{\"prefix\":\"" P1 "\",\"pathCount\":2}]}");
	if (svd)
		check_show(device, "the show has the device's paths", 0,
			   "{\"vx-l3\":" SHOWN("2") "}}");
	route_del(P1);
	check_next_hop(device, "the leaked route is left", ONE(RMAC_A));
	route_del_in(BLUE_ID, BLUE_TABLE, P1);
	check_next_hop(device, "the leaked route is gone", NOTHING);

	route_add(P1, RMAC_A, 1);
	segment_next_hop(true);
	segment_next_hop(true);
	route_del(P1);
	check_next_hop(device, "a segment is left", ONE(RMAC_A));
	segment_next_hop(false);
	check_next_hop(device, "the segment is gone", NOTHING);
	segment_next_hop(true);
	zebra_evpn_stale_entries_cleanup(bgpd_restarts());
	check_next_hop(device, "a sweep, only a segment had named it", NOTHING);

	/* a segment that is not told again beside a route that is, and one that is */
	segment_next_hop(true);
	route_add(P1, RMAC_A, 1);
	restart = bgpd_restarts();
	route_add(P1, RMAC_A, 2);
	zebra_evpn_stale_entries_cleanup(restart);
	check_next_hop(device, "a sweep, a route is told again and a segment is not", ONE(RMAC_A));
	route_del(P1);
	check_next_hop(device, "a sweep, then the route is gone too", NOTHING);
	segment_next_hop(true);
	route_add(P1, RMAC_A, 1);
	restart = bgpd_restarts();
	route_add(P1, RMAC_A, 2);
	route_del(P1);
	zebra_evpn_stale_entries_cleanup(restart);
	check_next_hop(device, "a sweep, the route was told again and went before", NOTHING);
	segment_next_hop(true);
	restart = bgpd_restarts();
	segment_next_hop(true);
	zebra_evpn_stale_entries_cleanup(restart);
	check_next_hop(device, "a sweep, a segment is told again", ONE(RMAC_A));
	segment_next_hop(false);
	check_next_hop(device, "a sweep, then the segment is gone", NOTHING);

	/* a route of the session before leaves the queue behind the new one's segment */
	prefix_str2mac(RMAC_B, &mac);
	inet_pton(AF_INET, VTEP, &vtep.ipaddr_v4);
	str2prefix(P1, &late.p);
	restart = bgpd_restarts();
	segment_next_hop(true);
	zebra_vxlan_evpn_vrf_route_add(RED_ID, &mac, &vtep, &late, restart);
	check_next_hop(device, "a late route of the life before, the router MAC stays",
		       VTEP " " RMAC_A " for 2 prefixes, 1 router MACs");
	zebra_vxlan_evpn_vrf_route_del(RED_ID, &vtep, &late);
	check_next_hop(device, "the late route is gone, the segment is left", ONE(RMAC_A));
	zebra_vxlan_evpn_vrf_route_add(RED_ID, &mac, &vtep, &late, bgp_session.number);
	check_next_hop(device, "a route of the same life has another router MAC",
		       VTEP " " RMAC_B " for 2 prefixes, 1 router MACs");
	zebra_vxlan_evpn_vrf_route_del(RED_ID, &vtep, &late);
	segment_next_hop(false);
	check_next_hop(device, "both of them are gone", NOTHING);

	/* a static route to P1, through bgpd's route to P2 */
	route_add(P2, RMAC_A, 1);
	route_installed(P2);
	route_add(P1, RMAC_A, 1);
	static_add(P1);
	check_resolved(device, "a static route resolves through a route of bgpd", P1,
		       VTEP " " RMAC_A);
	route_add(P2, RMAC_B, 1);
	route_add(P1, RMAC_B, 1);
	check_resolved(device, "the static route is as it was", P1, VTEP " " RMAC_A);
	check_next_hop(device, "beside a static route, another router MAC", TWO(RMAC_B));
	route_del(P1);
	check_next_hop(device, "beside a static route, the route is gone", ONE(RMAC_B));
	static_del(P1);
	check_next_hop(device, "the static route is gone", ONE(RMAC_B));
	route_del(P2);
	check_next_hop(device, "the static route's way is gone", NOTHING);

	route_add(P2, RMAC_A, 1);
	route_installed(P2);
	route_add(P1, RMAC_A, 1);
	static_add(P1);
	route_del(P1);
	route_del(P2);
	static_resolve();
	check_resolved(device, "a static route has lost its way", P1, "nothing");
	static_del(P1);
	check_next_hop(device, "a static route lost its way and is gone", NOTHING);

	sequences(device, &vx, svd);

	kernel_has_next_hop(vx);
	check_next_hop(device, "a next hop read from the kernel",
		       "0 router MACs, 1 in the kernel, 1 of nobody on the SVI");
	svi_up(red_svi, false);
	svi_up(red_svi, true);
	device_bounce(vx);
	check_next_hop(device, "read from the kernel, both devices were down", NOTHING);
	route_add(P1, RMAC_A, 1);
	check_next_hop(device, "both devices were down, a route names it", ONE(RMAC_A));
	route_del(P1);
	check_next_hop(device, "both devices were down, the route is gone", NOTHING);

	/* bgpd's word without a router MAC: nothing says what the row is to be, it waits */
	kernel_has_next_hop(vx);
	route_add(P1, NO_RMAC, 1);
	snprintfrr(want, sizeof(want),
		   "%s for 1 prefixes, an old row on the SVI%s, 0 router MACs, 1 in the kernel",
		   VTEP " " NO_RMAC, svd ? ", none on the device" : "");
	check_next_hop(device, "read from the kernel, a route without a router MAC names it", want);
	snprintfrr(want, sizeof(want), "%s for 1 prefixes, an old row on the SVI%s, 0 router MACs",
		   VTEP " " NO_RMAC, svd ? ", none on the device" : "");
	device_bounce(vx);
	check_next_hop(device, "named without a router MAC, the device was down", want);
	route_del(P1);
	check_next_hop(device, "named without a router MAC, the route is gone",
		       NOTHING ", 1 of nobody on the SVI");

	kernel_has_next_hop(vx);
	zebra_evpn_stale_entries_cleanup(bgpd_restarts());
	/* the router MAC's row is nobody's: the look for such rows takes it */
	check_next_hop(device, "a sweep, no route has named it",
		       "0 router MACs, 1 in the kernel, 1 of nobody on the SVI");
	kernel_drop(vx);

	/* the tenant's routes stay for its restart, and what bgpd said of the EVPN VRF goes */
	route_add(P1, RMAC_A, 1);
	segment_next_hop(true);
	bgpd_ends_with_a_restart_in_red();
	check_next_hop(device, "bgpd ended, the tenant's route keeps its next hop", ONE(RMAC_A));
	route_del(P1);
	check_next_hop(device, "bgpd ended, then the tenant's route is gone", NOTHING);
}

/* the next hops of one router MAC, the last one is the IPv4-mapped form of the one before */
#define NH_1	    "198.51.100.1"
#define NH_2	    "198.51.100.2"
#define NH_2_MAPPED "::ffff:198.51.100.2"

/* A route of its own goes to next_hop behind rmac (NULL: it goes). What zebra wrote. */
static void rmac_step(const char *device, const char *name, const char *next_hop, const char *rmac,
		      const char *want)
{
	struct evpn_nh_holder host = { .vrf_id = RED_ID, .table_id = RED_TABLE };
	struct ethaddr mac;
	struct ipaddr nh;
	char text[128];

	assert(str2ipaddr(next_hop, &nh) == 0);
	str2prefix(strmatch(next_hop, NH_1)   ? "203.0.113.1/32"
		   : strmatch(next_hop, NH_2) ? "203.0.113.2/32"
					      : "203.0.113.3/32",
		   &host.p);
	device_rows_settle();
	mac_writes[0] = '\0';
	if (rmac) {
		prefix_str2mac(rmac, &mac);
		zebra_vxlan_evpn_vrf_route_add(RED_ID, &mac, &nh, &host, bgp_session.number);
	} else {
		zebra_vxlan_evpn_vrf_route_del(RED_ID, &nh, &host);
	}
	snprintfrr(text, sizeof(text), "%s: router MAC: %s", device, name);
	device_rows_settle();
	check(text, mac_writes, want);
}

/* The device has another local address, NULL for none. What zebra wrote, each address once. */
static void rmac_source(const char *device, const char *name, struct interface *vx,
			const char *source, const char *want)
{
	struct link_says says = { .name = vx->name,
				  .ifindex = vx->ifindex,
				  .vni = RED_L3VNI,
				  .single = strmatch(device, "svd"),
				  .source = source,
				  .in = bridge->ifindex };
	char text[128], *twice;

	device_rows_settle();
	mac_writes[0] = '\0';
	link_message(&says);
	/* the L3VNI is announced again, which writes its table */
	device_rows_settle();
	twice = strchr(mac_writes, ' ');
	if (twice && strlen(twice + 1) == (size_t)(twice - mac_writes) &&
	    !strncmp(mac_writes, twice + 1, strlen(twice + 1)))
		*twice = '\0';
	snprintfrr(text, sizeof(text), "%s: router MAC: %s", device, name);
	device_rows_settle();
	check(text, mac_writes, want);
}

/*
 * Which next hop a router MAC is behind and when its row is written: by
 * the addresses as bgpd sent them, the row has the form for the source.
 */
static void rmac_rows(const char *device)
{
	uint32_t life_before, life;
	struct interface *vx;
	struct zebra_l3vni *zl3vni;

	declare_red();
	vx = vxlan_new("vx-rmac", strmatch(device, "svd"), RED_L3VNI, RED_VLAN);
	svi_up(red_svi, true);
	vxlan_up(vx, true);
	zl3vni = zl3vni_lookup(RED_L3VNI);
	assert(is_l3vni_oper_up(zl3vni));

	for (unsigned int moves = 0; moves < 2; moves++) {
		rmac_step(device, "the first next hop", NH_1, RMAC_A, "=" NH_1);
		rmac_step(device, "the last one that comes is chosen", NH_2, RMAC_A, "=" NH_2);
		rmac_step(device, "its mapped form is chosen, the same row", NH_2_MAPPED, RMAC_A,
			  "");
		if (moves)
			rmac_step(device, "the IPv4 form moves to another router MAC, no write",
				  NH_2, RMAC_B, "=" NH_2);
		else
			rmac_step(device, "the IPv4 form leaves, no write", NH_2, NULL, "");
		if (!moves) {
			rmac_source(device, "an IPv6 source has the mapped form", vx,
				    "2001:db8::1", "=" NH_2_MAPPED);
			rmac_source(device, "an IPv4 source has it as IPv4", vx, "192.0.2.1",
				    "=" NH_2);
		}
		rmac_step(device, "the chosen one leaves, the other one is left", NH_2_MAPPED,
			  NULL, "=" NH_1);
		if (moves)
			rmac_step(device, "the other router MAC goes", NH_2, NULL, "-" NH_2);
		rmac_step(device, "the last one leaves, the row goes", NH_1, NULL, "-" NH_1);
	}

	/* a route of the life before leaves the queue behind one of this life */
	life_before = bgpd_restarts();
	life = bgp_session.number;
	rmac_step(device, "bgpd is there again", NH_1, RMAC_A, "=" NH_1);
	show_frees(device, RED_L3VNI, NH_1);
	if (is_svd(device))
		show_frees(device, 0, NH_1);
	bgp_session.number = life_before;
	rmac_step(device, "a late one of the life before is not chosen", NH_2, RMAC_A, "");
	bgp_session.number = life;
	rmac_step(device, "the one of this life leaves, the late one is left", NH_1, NULL,
		  "=" NH_2);
	rmac_step(device, "the late one leaves, the row goes", NH_2, NULL, "-" NH_2);

	rmac_source(device, "no source and no router MAC, nothing is written", vx, NULL, "");
}

/* a VNI of the remote VTEP that no L3VNI here has */
#define DOWNSTREAM_VNI 9001

/* bgpd's route of the VRF to prefix through VTEP, sent with DOWNSTREAM_VNI */
static void downstream_add(vrf_id_t vrf_id, uint32_t table, const char *prefix)
{
	struct route_entry *re = zebra_rib_route_entry_new(vrf_id, ZEBRA_ROUTE_BGP, 0,
							   ZEBRA_FLAG_EVPN_ROUTE, 0, table, 0, 0,
							   200, 0);
	struct nexthop_group *ng = nexthop_group_new();
	mpls_label_t label;
	struct nexthop *nh;
	struct in_addr vtep;
	struct prefix p;

	str2prefix(prefix, &p);
	inet_pton(AF_INET, VTEP, &vtep);
	nh = nexthop_from_ipv4_ifindex(&vtep, NULL, 0, vrf_id);
	nexthop_name(nh, vrf_id);
	SET_FLAG(nh->flags, NEXTHOP_FLAG_ONLINK | NEXTHOP_FLAG_EVPN);
	prefix_str2mac(RMAC_A, &nh->rmac);
	vni2label(DOWNSTREAM_VNI, &label);
	nexthop_add_labels(nh, ZEBRA_LSP_EVPN, 1, &label);
	nexthop_group_add_sorted(ng, nh);
	rib_add_multipath(AFI_IP, SAFI_UNICAST, &p, NULL, re, ng, false, true);
	queue_settle();
}

/* The device and the tunnel source of the route's next hop */
static void downstream_check(vrf_id_t vrf_id, const char *prefix, const char *name,
			     const char *want)
{
	char text[128], got[128] = "no route";
	const struct nexthop *nh;
	struct route_entry *re;
	struct route_node *rn;
	struct prefix p;

	str2prefix(prefix, &p);
	rn = route_node_lookup(zebra_vrf_table(AFI_IP, SAFI_UNICAST, vrf_id), &p);
	if (rn) {
		RNODE_FOREACH_RE (rn, re) {
			nh = re->nhe->nhg.nexthop;
			snprintfrr(got, sizeof(got), "%s %s",
				   ifindex2ifname(nh->ifindex, nh->vrf_id),
				   nexthop_tunnel_src_status2str(nh->tunnel_src_status));
			if (nh->tunnel_src_status == NEXTHOP_TUNNEL_SRC_SET)
				snprintfrr(got + strlen(got), sizeof(got) - strlen(got), " %pIA",
					   &nh->tunnel_src);
		}
		route_unlock_node(rn);
	}
	snprintfrr(text, sizeof(text), "svd: downstream VNI: %s", name);
	check(text, got, want);
}

/*
 * Two L3VNIs on one single VXLAN device. RED is there when a message says
 * nothing of the local address, so it keeps the one it was given. BLUE
 * comes afterwards and was given none.
 */
static void downstream_rows(const char *device)
{
	struct zebra_vxlan_vni carried[] = {
		{ .vni = RED_L3VNI, .access_vlan = RED_VLAN },
		{ .vni = BLUE_L3VNI, .access_vlan = BLUE_VLAN },
	};
	struct interface *blue_svi = svi_new("svi-blue", BLUE_ID, BLUE_VLAN);
	struct hash *vnis = zebra_vxlan_vni_table_create();
	struct link_says says = { .name = "vx-both",
				  .vni = RED_L3VNI,
				  .single = true,
				  .source_unread = true,
				  .in = bridge->ifindex };
	struct interface *vx;

	declare_red();
	vx = vxlan_new("vx-both", true, RED_L3VNI, RED_VLAN);
	says.ifindex = vx->ifindex;
	for (unsigned int i = 0; i < array_size(carried); i++)
		(void)hash_get(vnis, &carried[i], zebra_vxlan_vni_alloc);
	zebra_vxlan_if_vni_table_add_update(vx, vnis);
	svi_up(red_svi, true);
	svi_up(blue_svi, true);
	vxlan_up(vx, true);

	link_message(&says);
	declare_red_and_blue();
	assert(is_l3vni_oper_up(zl3vni_lookup(RED_L3VNI)));
	assert(is_l3vni_oper_up(zl3vni_lookup(BLUE_L3VNI)));
	downstream_add(RED_ID, RED_TABLE, "10.7.1.0/24");
	downstream_add(BLUE_ID, BLUE_TABLE, "10.7.2.0/24");
	downstream_check(RED_ID, "10.7.1.0/24", "an L3VNI from before an unread address keeps it",
			 "vx-both set 192.0.2.1");
	downstream_check(BLUE_ID, "10.7.2.0/24", "one bound after it has none",
			 "vx-both no-local-address");

	says.source_unread = false;
	says.source = "192.0.2.7";
	link_message(&says);
	zebra_settle();
	queue_settle();
	downstream_check(RED_ID, "10.7.1.0/24", "a new address reaches the first one",
			 "vx-both set 192.0.2.7");
	downstream_check(BLUE_ID, "10.7.2.0/24", "a new address reaches the second one",
			 "vx-both set 192.0.2.7");

	says.source = NULL;
	link_message(&says);
	zebra_settle();
	queue_settle();
	downstream_check(RED_ID, "10.7.1.0/24", "no address reaches the first one",
			 "vx-both no-local-address");
	downstream_check(BLUE_ID, "10.7.2.0/24", "no address reaches the second one",
			 "vx-both no-local-address");
}

/* the next hops of one router MAC in a sweep, for IPv4 and IPv6 VTEPs */
static const char *const swept[][3] = {
	{ "198.51.100.1", "198.51.100.2", "198.51.100.3" },
	{ "2001:db8::1", "2001:db8::2", "2001:db8::3" },
};

/* bgpd's word that a segment of RED has nh behind a router MAC, or no longer */
static void segment_hold_behind(const char *nh, const char *rmac, bool add)
{
	struct prefix_evpn p = { .family = AF_EVPN, .prefixlen = sizeof(struct evpn_addr) * 8 };
	struct evpn_nh_holder holder = { .vrf_id = VRF_UNKNOWN };
	struct ethaddr mac;
	struct ipaddr vtep;

	assert(str2ipaddr(nh, &vtep) == 0);
	p.prefix.route_type = BGP_EVPN_AD_ROUTE;
	p.prefix.ead_addr.ip.ipa_type = IPADDR_V4;
	prefix_copy(&holder.p, &p);
	prefix_str2mac(rmac, &mac);
	if (add)
		zebra_vxlan_evpn_vrf_route_add(RED_ID, &mac, &vtep, &holder, bgp_session.number);
	else
		zebra_vxlan_evpn_vrf_route_del(RED_ID, &vtep, &holder);
}

static void segment_hold(const char *nh, bool add)
{
	segment_hold_behind(nh, RMAC_A, add);
}

/* the RIB's word that a route of RED has nh behind RMAC_A, or no longer */
static void route_hold(const char *nh, bool add)
{
	struct evpn_nh_holder holder = { .vrf_id = RED_ID, .table_id = RED_TABLE };
	struct ethaddr mac;
	struct ipaddr vtep;

	assert(str2ipaddr(nh, &vtep) == 0);
	str2prefix(P1, &holder.p);
	prefix_str2mac(RMAC_A, &mac);
	if (add)
		zebra_vxlan_evpn_vrf_route_add(RED_ID, &mac, &vtep, &holder, bgp_session.number);
	else
		zebra_vxlan_evpn_vrf_route_del(RED_ID, &vtep, &holder);
}

/* zebra reads nh behind RMAC_A from the kernel, a neighbor of the SVI */
static void kernel_reads(const char *nh)
{
	struct ethaddr mac;
	struct ipaddr vtep;

	assert(str2ipaddr(nh, &vtep) == 0);
	prefix_str2mac(RMAC_A, &mac);
	zrouter.graceful_restart = true;
	neigh_row_told(red_svi, &vtep, ZNEIGH_REMOTE, &mac);
	zrouter.graceful_restart = false;
}

/* what zebra wrote of router MACs since the last look */
static void sweep_wrote(const char *device, const char *family, const char *name, const char *want)
{
	char text[128];

	snprintfrr(text, sizeof(text), "%s: router MAC, %s: %s", device, family, name);
	device_rows_settle();
	check(text, mac_writes, want);
	mac_writes[0] = '\0';
}

/*
 * A next hop that bgpd did not tell again leaves its router MAC with the
 * sweep, as one that is withdrawn does: the row never goes to it later, and
 * leaves it if it is there.
 */
static void rmac_sweeps(const char *device)
{
	struct zebra_l3vni *zl3vni;
	struct interface *vx;
	uint32_t restart;

	declare_red();
	vx = vxlan_new("vx-sweep", is_svd(device), RED_L3VNI, RED_VLAN);
	svi_up(red_svi, true);
	vxlan_up(vx, true);
	zl3vni = zl3vni_lookup(RED_L3VNI);
	assert(is_l3vni_oper_up(zl3vni));

	for (unsigned int i = 0; i < array_size(swept); i++) {
		const char *const *nh = swept[i];
		const char *family = i ? "IPv6" : "IPv4";
		char first[64], second[64], third[64], gone_second[64], gone_first[64];

		snprintfrr(second, sizeof(second), "=%s", nh[1]);
		snprintfrr(third, sizeof(third), "=%s", nh[2]);
		snprintfrr(gone_first, sizeof(gone_first), "-%s", nh[0]);
		snprintfrr(gone_second, sizeof(gone_second), "-%s", nh[1]);

		/* the first is not told again */
		for (unsigned int j = 0; j < 3; j++)
			segment_hold(nh[j], true);
		restart = bgpd_restarts();
		segment_hold(nh[1], true);
		segment_hold(nh[2], true);
		device_rows_settle();
		mac_writes[0] = '\0';
		zebra_evpn_stale_entries_cleanup(restart);
		sweep_wrote(device, family, "a sweep ends one that is not chosen", "");
		segment_hold(nh[2], false);
		sweep_wrote(device, family, "then the chosen one leaves", second);
		segment_hold(nh[1], false);
		sweep_wrote(device, family, "then the last one leaves", gone_second);

		/* the row went to one that the sweep ends */
		for (unsigned int j = 0; j < 3; j++)
			segment_hold(nh[j], true);
		restart = bgpd_restarts();
		segment_hold(nh[2], true);
		segment_hold(nh[0], true);
		segment_hold(nh[0], false);
		device_rows_settle();
		mac_writes[0] = '\0';
		zebra_evpn_stale_entries_cleanup(restart);
		sweep_wrote(device, family, "a sweep ends the chosen one", third);
		segment_hold(nh[2], false);
		device_rows_settle();
		mac_writes[0] = '\0';

		/* the only one that was told again left before the sweep */
		segment_hold(nh[0], true);
		segment_hold(nh[1], true);
		restart = bgpd_restarts();
		segment_hold(nh[1], true);
		segment_hold(nh[1], false);
		device_rows_settle();
		mac_writes[0] = '\0';
		zebra_evpn_stale_entries_cleanup(restart);
		sweep_wrote(device, family, "a sweep ends the last one", gone_first);
		zl3vni_remote_flush(zl3vni);
		device_rows_settle();
		mac_writes[0] = '\0';

		/* nothing was told again: a route has the first, only a segment had the chosen one */
		snprintfrr(first, sizeof(first), "=%s", nh[0]);
		route_hold(nh[0], true);
		segment_hold(nh[1], true);
		restart = bgpd_restarts();
		device_rows_settle();
		mac_writes[0] = '\0';
		zebra_evpn_stale_entries_cleanup(restart);
		sweep_wrote(device, family, "a sweep ends a segment's, a route's is left", first);
		/* an instance whose device is down has no rows, they come back with it */
		vxlan_up(vx, false);
		sweep_wrote(device, family, "then the device goes down", gone_first);
		vxlan_up(vx, true);
		sweep_wrote(device, family, "then it is up again", first);
		route_hold(nh[0], false);
		sweep_wrote(device, family, "then the route's leaves", gone_first);
		zl3vni_remote_flush(zl3vni);
		device_rows_settle();
		mac_writes[0] = '\0';

		/*
		 * a route had both next hops since, so only the segment's hold is old: the
		 * second one ends as the first does, in the turn behind it
		 */
		segment_hold(nh[0], true);
		segment_hold(nh[1], true);
		restart = bgpd_restarts();
		for (unsigned int j = 0; j < 2; j++) {
			route_hold(nh[j], true);
			route_hold(nh[j], false);
		}
		turn_rows = 1;
		for (unsigned int j = 0; j < 3; j++)
			zebra_evpn_stale_entries_cleanup(restart);
		turn_rows = 1000;
		device_rows_settle();
		snprintfrr(mac_writes, sizeof(mac_writes), "%zu next hops",
			   zebra_neigh_db_count(zl3vni->nh_table));
		sweep_wrote(device, family, "a sweep in turns leaves", "0 next hops");
		zl3vni_remote_flush(zl3vni);
		device_rows_settle();
		mac_writes[0] = '\0';

		/* two next hops from before zebra's start, which no route has told yet */
		kernel_reads(nh[0]);
		kernel_reads(nh[1]);
		segment_hold(nh[1], false);
		sweep_wrote(device, family, "one of two read from the kernel leaves", "");
		segment_hold(nh[0], false);
		sweep_wrote(device, family, "the other one read from the kernel leaves", "");
		zl3vni_remote_flush(zl3vni);
	}
}

/*
 * Routes hold one next hop and the mapped form of a second, a segment the
 * second as IPv4: that one is chosen, and it is the one the sweep ends.
 */
/* the leaves of nh in the mask, in the tenant whose SVI is svi */
static struct nexthop_group *leaves_group(struct interface *svi, const char *const *nh,
					  unsigned int mask)
{
	struct nexthop_group *nhg = nexthop_group_new();
	struct nexthop *hop;
	struct ipaddr leaf;

	for (unsigned int i = 0; i < 3; i++) {
		if (!(mask & 1U << i))
			continue;
		assert(str2ipaddr(nh[i], &leaf) == 0);
		hop = nexthop_new();
		hop->vrf_id = svi->vrf->vrf_id;
		hop->weight = 1;
		SET_FLAG(hop->flags, NEXTHOP_FLAG_ONLINK);
		if (IS_IPADDR_V4(&leaf)) {
			hop->type = NEXTHOP_TYPE_IPV4_IFINDEX;
			hop->gate.ipv4 = leaf.ipaddr_v4;
		} else {
			hop->type = NEXTHOP_TYPE_IPV6_IFINDEX;
			hop->gate.ipv6 = leaf.ipaddr_v6;
		}
		nexthop_name(hop, svi->vrf->vrf_id);
		nexthop_group_add_sorted(nhg, hop);
	}
	return nhg;
}

/* group n of bgpd, one for each family */
static void leaves_group_add(unsigned int n, struct interface *svi, const char *const *nh,
			     unsigned int mask)
{
	struct nexthop_group *nhg = leaves_group(svi, nh, mask);

	assert(zebra_nhg_proto_add(zclient_get_nhg_start(ZEBRA_ROUTE_BGP) + n, ZEBRA_ROUTE_BGP, 0,
				   0, bgp_session.number, nhg, AFI_UNSPEC));
	nexthop_group_delete(&nhg);
}

/* bgpd's message with group n waits in the queue, its delete with an empty mask */
static void leaves_group_waits(unsigned int n, struct interface *svi, const char *const *nh,
			       unsigned int mask)
{
	struct nexthop_group *nhg = leaves_group(svi, nh, mask);
	struct nhg_hash_entry *nhe = zebra_nhg_alloc();

	nhe->id = zclient_get_nhg_start(ZEBRA_ROUTE_BGP) + n;
	nhe->type = ZEBRA_ROUTE_BGP;
	nhe->session = bgp_session.number;
	nhe->nhg.nexthop = nhg->nexthop;
	nhg->nexthop = NULL;
	nexthop_group_delete(&nhg);
	if (mask)
		rib_queue_nhe_add(nhe);
	else
		rib_queue_nhe_del(nhe);
}

/* the host whose route is on group n */
static struct prefix host_of_group(unsigned int n)
{
	char text[32];
	struct prefix p;

	snprintfrr(text, sizeof(text), "10.99.0.%u/32", n);
	str2prefix(text, &p);
	return p;
}

/* a host route on group n in a table of vrf_id, a prefix for each group. It waits in the queue. */
static void table_host_route_waits(unsigned int n, vrf_id_t vrf_id, uint32_t table, uint64_t flags)
{
	uint32_t id = zclient_get_nhg_start(ZEBRA_ROUTE_BGP) + n;
	struct route_entry *re = zebra_rib_route_entry_new(vrf_id, ZEBRA_ROUTE_BGP, 0,
							   ZEBRA_FLAG_EVPN_ROUTE | flags, id,
							   table, 0, 0, 200, 0);
	struct prefix p = host_of_group(n);

	rib_add_multipath_nhe(AFI_IP, SAFI_UNICAST, &p, NULL, re, NULL, false, true);
}

static void host_route_waits(unsigned int n)
{
	table_host_route_waits(n, RED_ID, RED_TABLE, 0);
}

static void host_route_add(unsigned int n)
{
	host_route_waits(n);
	queue_settle();
}

/* the leaves of group n, as places in nh, those not in use in brackets, and who has it */
static void check_leaves(const char *device, const char *family, const char *name, unsigned int n,
			 const char *const *nh, const char *want)
{
	const struct nhg_hash_entry *nhe =
		zebra_nhg_lookup_id(zclient_get_nhg_start(ZEBRA_ROUTE_BGP) + n);
	char title[160], got[64] = "";
	const struct nexthop *hop;

	for (hop = nhe ? nhe->nhg.nexthop : NULL; hop; hop = hop->next)
		for (unsigned int i = 0; i < 3; i++) {
			struct ipaddr leaf;

			assert(str2ipaddr(nh[i], &leaf) == 0);
			if (IS_IPADDR_V4(&leaf) ? hop->gate.ipv4.s_addr == leaf.ipaddr_v4.s_addr
						: IPV6_ADDR_SAME(&hop->gate.ipv6, &leaf.ipaddr_v6))
				csnprintfrr(got, sizeof(got),
					    CHECK_FLAG(hop->flags, NEXTHOP_FLAG_ACTIVE) ? "%u "
											: "(%u) ",
					    i);
		}
	csnprintfrr(got, sizeof(got), "%s",
		    !nhe						? "none"
		    : CHECK_FLAG(nhe->flags, NEXTHOP_GROUP_KEEP_AROUND) ? "parked"
		    : CHECK_FLAG(nhe->flags, NEXTHOP_GROUP_PROTO_HELD)	? "held"
									: "kept");
	snprintfrr(title, sizeof(title), "%s: leaves, %s: %s", device, family, name);
	check(title, got, want);
}

static const struct {
	const char *family;
	const char *nh[3];
} leaf_forms[] = {
	{ "IPv4", { "198.51.100.1", "198.51.100.2", "198.51.100.3" } },
	{ "IPv6", { "2001:db8::1", "2001:db8::2", "2001:db8::3" } },
	/* an IPv6 host behind IPv4 VTEPs: bgpd says leaf and group in this form */
	{ "mapped", { "::ffff:198.51.100.1", "::ffff:198.51.100.2", "::ffff:198.51.100.3" } },
};

/*
 * Groups of bgpd over leaves of RED while bgpd restarts. A leaf that bgpd needs
 * no more is not used, whether it says so or does not say the leaf again, whoever
 * has the group, and whatever a route through the leaf did. The group stays as
 * bgpd said it.
 */
static void kept_groups(const char *device)
{
	struct interface *vx, *other;
	uint32_t restart;

	/* a group that nobody uses stays for the while of the case */
	zrouter.nhg_keep = ZEBRA_DEFAULT_NHG_KEEP_TIMER;
	declare_red();
	vx = vxlan_new("vx-leaves", is_svd(device), RED_L3VNI, RED_VLAN);
	other = svi_new("other", BLUE_ID, BLUE_VLAN);
	svi_up(other, true);
	svi_up(red_svi, true);
	vxlan_up(vx, true);
	assert(is_l3vni_oper_up(zl3vni_lookup(RED_L3VNI)));

	for (unsigned int i = 0; i < array_size(leaf_forms); i++) {
		const char *const *nh = leaf_forms[i].nh;
		const char *family = leaf_forms[i].family;
		unsigned int n = i * 10 + 1;

		/* bgpd says its leaves and its groups, and it ends */
		for (unsigned int j = 0; j < 3; j++)
			segment_hold(nh[j], true);
		leaves_group_add(n, red_svi, nh, 0x3);
		leaves_group_add(n + 1, red_svi, nh, 0x6);
		leaves_group_add(n + 2, red_svi, nh, 0x7);
		leaves_group_add(n + 3, red_svi, nh, 0x3);
		leaves_group_add(n + 4, other, nh, 0x3);
		for (unsigned int j = 0; j < 5; j++)
			if (j != 3)
				host_route_add(n + j);
		route_hold(nh[0], true);
		restart = bgpd_restarts();
		zebra_nhg_session_ended(ZEBRA_ROUTE_BGP, 0, 0, restart);
		queue_settle();
		check_leaves(device, family, "bgpd is gone", n, nh, "0 1 kept");

		/* the next one says the leaves and a group, then a leaf goes */
		leaves_group_add(n + 5, red_svi, nh, 0x3);
		host_route_add(n + 5);
		segment_hold(nh[0], true);
		segment_hold(nh[1], true);
		segment_hold(nh[0], false);
		segment_hold(nh[0], true);
		queue_settle();
		check_leaves(device, family, "a leaf is said again at once", n, nh, "0 1 kept");
		segment_hold(nh[0], false);
		check_leaves(device, family, "not before the words that wait", n, nh, "0 1 kept");
		queue_settle();
		check_leaves(device, family, "a leaf goes", n, nh, "(0) 1 kept");
		check_leaves(device, family, "a leaf goes, not of this group", n + 1, nh,
			     "1 2 kept");
		check_leaves(device, family, "a leaf goes, three were there", n + 2, nh,
			     "(0) 1 2 kept");
		check_leaves(device, family, "a leaf goes, no route is on the group", n + 3, nh,
			     "(0) 1 parked");
		check_leaves(device, family, "a leaf goes, the group of a tenant without an L3VNI",
			     n + 4, nh, "(0) (1) kept");
		check_leaves(device, family, "a leaf goes, bgpd holds the group", n + 5, nh,
			     "(0) 1 held");

		/* bgpd is complete and did not say the third leaf again */
		zebra_evpn_stale_entries_cleanup(restart);
		queue_settle();
		check_leaves(device, family, "a leaf is swept", n + 1, nh, "1 (2) kept");
		check_leaves(device, family, "a leaf is swept, three were there", n + 2, nh,
			     "(0) 1 (2) kept");
		check_leaves(device, family, "a leaf is swept, not of this group", n, nh,
			     "(0) 1 kept");

		segment_hold(nh[1], false);
		queue_settle();
		check_leaves(device, family, "the last leaf goes", n + 1, nh, "(1) (2) kept");
		segment_hold(nh[2], true);
		queue_settle();
		check_leaves(device, family, "a leaf is back", n + 1, nh, "(1) 2 kept");
		check_leaves(device, family, "a leaf is back, no route is on the group", n + 3, nh,
			     "(0) (1) parked");

		/* without a word for any of its leaves it has no way out */
		leaves_group_add(n, red_svi, nh, 0x3);
		segment_hold(nh[0], true);
		restart = bgpd_restarts();
		zebra_nhg_session_ended(ZEBRA_ROUTE_BGP, 0, 0, restart);
		zebra_evpn_stale_entries_cleanup(restart);
		queue_settle();
		check_leaves(device, family, "all are swept", n, nh, "(0) (1) kept");
		route_hold(nh[0], false);
	}
}

/*
 * bgpd lets go of a group, or is gone, while a route waits that names it. The
 * queue serves groups in front of routes, and a route that waits has no
 * reference. Without objects in the kernel nothing else keeps the group.
 */
static void ending_groups(const char *device)
{
	const char *const *nh = leaf_forms[0].nh;
	const char *family = "ending";
	struct interface *vx;

	zebra_nhg_enable_kernel_nexthops(false);
	declare_red();
	vx = vxlan_new("vx-leaves", is_svd(device), RED_L3VNI, RED_VLAN);
	svi_up(red_svi, true);
	vxlan_up(vx, true);
	segment_hold(nh[0], true);
	segment_hold(nh[1], true);
	queue_settle();

	leaves_group_waits(1, red_svi, nh, 0x3);
	host_route_waits(1);
	leaves_group_waits(1, red_svi, nh, 0);
	queue_settle();
	check_leaves(device, family, "a group is deleted while its route waits", 1, nh, "0 1 kept");

	/* no word on the group follows, whatever becomes of its leaves */
	leaves_group_add(6, red_svi, nh, 0x3);
	host_route_add(6);
	leaves_group_waits(6, red_svi, nh, 0);
	segment_leaf_waits(nh[0], false);
	queue_settle();
	check_leaves(device, family, "a leaf goes while a deleted group is ending", 6, nh,
		     "(0) 1 kept");
	segment_hold(nh[0], true);
	queue_settle();
	check_leaves(device, family, "the leaf is back", 6, nh, "0 1 kept");

	leaves_group_waits(2, red_svi, nh, 0x3);
	leaves_group_waits(2, red_svi, nh, 0);
	leaves_group_waits(2, red_svi, nh, 0x3);
	queue_settle();
	check_leaves(device, family, "a group is said again behind its delete", 2, nh, "0 1 held");
	leaves_group_waits(2, red_svi, nh, 0);
	queue_settle();
	check_leaves(device, family, "a group without a route is deleted", 2, nh, "0 1 parked");

	/* the groups go in one turn, one of them waits as its route does */
	leaves_group_waits(3, red_svi, nh, 0x3);
	queue_settle();
	host_route_waits(3);
	leaves_group_waits(4, red_svi, nh, 0x3);
	host_route_waits(4);
	leaves_group_waits(5, red_svi, nh, 0x3);
	segment_hold(nh[2], true);
	leaves_group_add(7, red_svi, nh, 0x5);
	host_route_add(7);
	segment_leaf_waits(nh[2], false);
	bgpd_disconnect(zserv_client_list_first(&zrouter.client_list));
	zebra_nhg_session_ended(ZEBRA_ROUTE_BGP, 0, 0, bgp_session.number);
	queue_settle();
	check_leaves(device, family, "the session ends while a route waits", 3, nh, "0 1 kept");
	check_leaves(device, family, "the session ends while a group and its route wait", 4, nh,
		     "0 1 kept");
	check_leaves(device, family, "the session ends while a group waits, without a route", 5,
		     nh, "0 1 parked");
	check_leaves(device, family,
		     "a leaf goes while the group of a session that ended is ending", 7, nh,
		     "0 (2) kept");
}

/* The host route on group n, in a table of vrf_id, NULL without one */
static const struct route_entry *host_route_of(unsigned int n, vrf_id_t vrf_id, uint32_t table)
{
	struct route_table *rt = zebra_vrf_lookup_table_with_table_id(AFI_IP, SAFI_UNICAST, vrf_id,
								      table);
	const struct route_entry *found = NULL;
	struct prefix p = host_of_group(n);
	struct route_node *rn;
	struct route_entry *re;

	rn = rt ? route_node_lookup(rt, &p) : NULL;
	if (!rn)
		return NULL;
	RNODE_FOREACH_RE (rn, re)
		found = re;
	route_unlock_node(rn);
	return found;
}

/*
 * The host route on group n, in a table of vrf_id now, with the queue worked off:
 * is it on the group, was it decided and written again since it was written as
 * before says.
 */
static void check_host_route(const char *name, unsigned int n, vrf_id_t vrf_id, uint32_t table,
			     uint32_t before, const char *want)
{
	uint32_t id = zclient_get_nhg_start(ZEBRA_ROUTE_BGP) + n;
	const struct route_entry *re;
	char title[160], got[64] = "none";

	queue_settle();
	re = host_route_of(n, vrf_id, table);
	if (re)
		snprintfrr(got, sizeof(got), "%s, %s",
			   re->nhe == zebra_nhg_lookup_id(id) ? "on the group" : "on another group",
			   re->dplane_sequence != before ? "decided again" : "left alone");
	snprintfrr(title, sizeof(title), "told: %s", name);
	check(title, got, want);
}

/* When the host route on group n was last written */
static uint32_t host_route_written(unsigned int n, vrf_id_t vrf_id, uint32_t table)
{
	return host_route_of(n, vrf_id, table)->dplane_sequence;
}

/*
 * A group that a daemon replaces changes what the kernel has of its routes only
 * where it has no objects: each route carries the members itself then. A table
 * that gets another VRF leaves the group to its daemon.
 */
static void told_groups(const char *device)
{
	const char *const *nh = leaf_forms[0].nh;
	uint32_t written;

	declare_red();
	(void)vxlan_new("vx-leaves", is_svd(device), RED_L3VNI, RED_VLAN);
	svi_up(red_svi, true);
	for (unsigned int i = 0; i < 3; i++)
		segment_hold(nh[i], true);
	queue_settle();
	zebra_router_set_supports_nhgs(true);

	leaves_group_add(1, red_svi, nh, 0x3);
	host_route_add(1);
	written = host_route_written(1, RED_ID, RED_TABLE);
	leaves_group_add(1, red_svi, nh, 0x1);
	check_host_route("a leaf less, the kernel has the group", 1, RED_ID, RED_TABLE, written,
			 "on the group, left alone");
	zebra_nhg_enable_kernel_nexthops(false);
	leaves_group_add(1, red_svi, nh, 0x3);
	check_host_route("a leaf more, the route has them itself", 1, RED_ID, RED_TABLE, written,
			 "on the group, decided again");
	written = host_route_written(1, RED_ID, RED_TABLE);
	leaves_group_add(1, red_svi, nh, 0x6);
	check_host_route("another leaf, the route has them itself", 1, RED_ID, RED_TABLE, written,
			 "on the group, decided again");
	written = host_route_written(1, RED_ID, RED_TABLE);
	leaves_group_add(1, red_svi, nh, 0x6);
	check_host_route("the same leaves, the route has them itself", 1, RED_ID, RED_TABLE,
			 written, "on the group, left alone");
	zebra_nhg_enable_kernel_nexthops(true);

	leaves_group_add(2, red_svi, nh, 0x3);
	table_host_route_waits(2, VRF_DEFAULT, LATE_TABLE, ZEBRA_FLAG_TABLEID);
	queue_settle();
	written = host_route_written(2, VRF_DEFAULT, LATE_TABLE);
	vrf_device("LATE", LATE_ID, LATE_TABLE);
	check_host_route("a VRF takes the table", 2, LATE_ID, LATE_TABLE, written,
			 "on the group, decided again");
	leaves_group_add(3, red_svi, nh, 0x3);
	table_host_route_waits(3, BLUE_ID, BLUE_TABLE, ZEBRA_FLAG_TABLEID);
	queue_settle();
	written = host_route_written(3, BLUE_ID, BLUE_TABLE);
	vrf_disable(vrf_lookup_by_id(BLUE_ID));
	check_host_route("the VRF of the table goes", 3, VRF_DEFAULT, BLUE_TABLE, written,
			 "on the group, decided again");
	leaves_group_waits(3, red_svi, nh, 0);
	queue_settle();
	check_leaves("told", "ending", "the group of a table that moved is deleted", 3, nh,
		     "0 1 kept");
}

static void check_holds(const char *device, const char *name, vni_t vni, const char *want);

/*
 * A segment loses a leaf, its group and the route on that stay. What bgpd says of the
 * segment holds the leaf alone, the route holds none of the group's.
 */
static void left_groups(const char *device)
{
	const char *const *nh = leaf_forms[0].nh;

	declare_red();
	(void)vxlan_new("vx-leaves", is_svd(device), RED_L3VNI, RED_VLAN);
	svi_up(red_svi, true);
	zebra_router_set_supports_nhgs(true);
	segment_hold(nh[0], true);
	segment_hold(nh[1], true);
	leaves_group_add(1, red_svi, nh, 0x3);
	host_route_add(1);
	check_holds(device, "a leaf that leaves, both are there", RED_L3VNI, "2 next hops");
	leaves_group_add(1, red_svi, nh, 0x2);
	segment_hold(nh[0], false);
	queue_settle();
	check_holds(device, "a leaf that leaves, it is gone", RED_L3VNI, "1 next hops");
}

/* Whether the host route of RED on group n is selected, for the kernel */
static void check_host_fib(const char *device, const char *name, unsigned int n, const char *want)
{
	struct prefix p = host_of_group(n);
	struct route_entry *re;
	bool selected = false;
	struct route_node *rn;
	char title[160];

	rn = route_node_lookup(red_table(), &p);
	assert(rn);
	snprintfrr(title, sizeof(title), "%s: used, the route: %s", device, name);
	RNODE_FOREACH_RE (rn, re)
		selected = selected || CHECK_FLAG(re->flags, ZEBRA_FLAG_SELECTED);
	check(title, selected ? "in" : "out", want);
	route_unlock_node(rn);
}

/*
 * Which leaves of a group are used follows the tenant's L3VNI and what bgpd
 * says of the leaves, in any order, and a route is on the group in the kernel
 * as long as one of them is.
 */
static void used_groups(const char *device)
{
	uint32_t id = zclient_get_nhg_start(ZEBRA_ROUTE_BGP) + 1;
	const char *const *nh = leaf_forms[0].nh;
	const struct nhg_hash_entry *nhe;
	const char *family = "used";

	zrouter.nhg_keep = ZEBRA_DEFAULT_NHG_KEEP_TIMER;
	zebra_router_set_supports_nhgs(true);
	declare_red();
	(void)vxlan_new("vx-leaves", is_svd(device), RED_L3VNI, RED_VLAN);
	svi_up(red_svi, true);
	queue_settle();

	leaves_group_waits(1, red_svi, nh, 0x3);
	host_route_waits(1);
	queue_settle();
	check_leaves(device, family, "a group in front of its leaves", 1, nh, "(0) (1) held");
	check_host_fib(device, "a group in front of its leaves", 1, "out");
	segment_hold(nh[0], true);
	queue_settle();
	check_leaves(device, family, "its first leaf", 1, nh, "0 (1) held");
	check_host_fib(device, "its first leaf", 1, "in");
	segment_hold_behind(nh[1], "00:00:00:00:00:00", true);
	queue_settle();
	check_leaves(device, family, "a leaf without a router MAC", 1, nh, "0 (1) held");
	segment_hold(nh[1], true);
	queue_settle();
	check_leaves(device, family, "the leaf's router MAC", 1, nh, "0 1 held");

	nhe = zebra_nhg_lookup_id(id);
	zebra_rib_queue_evpn_look(RED_ID, EVPN_LOOK_TENANT);
	queue_settle();
	check(is_svd(device) ? "svd: used, a look without a change makes no other group"
			     : "own device: used, a look without a change makes no other group",
	      zebra_nhg_lookup_id(id) == nhe ? "the same" : "another", "the same");

	svi_up(red_svi, false);
	queue_settle();
	check_leaves(device, family, "the L3VNI is down", 1, nh, "(0) (1) held");
	check_host_fib(device, "the L3VNI is down", 1, "out");
	segment_hold(nh[0], false);
	svi_up(red_svi, true);
	queue_settle();
	check_leaves(device, family, "it is up, a leaf went meanwhile", 1, nh, "(0) 1 held");
	check_host_fib(device, "it is up, a leaf went meanwhile", 1, "in");
	segment_hold(nh[1], false);
	queue_settle();
	check_host_fib(device, "the last leaf goes", 1, "out");
	segment_hold(nh[0], true);
	queue_settle();
	check_host_fib(device, "another leaf is there", 1, "in");

	/* a group that nobody has ends when it would have, whatever its leaves do */
	leaves_group_waits(2, red_svi, nh, 0x3);
	queue_settle();
	leaves_group_waits(2, red_svi, nh, 0);
	queue_settle();
	zrouter.nhg_keep = 10 * ZEBRA_DEFAULT_NHG_KEEP_TIMER;
	segment_hold(nh[0], false);
	queue_settle();
	check_leaves(device, family, "a leaf of a group that nobody has", 2, nh, "(0) (1) parked");
	nhe = zebra_nhg_lookup_id(id + 1);
	check(is_svd(device) ? "svd: used, the group ends when it would have"
			     : "own device: used, the group ends when it would have",
	      event_timer_remain_second(nhe->timer) <= ZEBRA_DEFAULT_NHG_KEEP_TIMER ? "then"
										    : "later",
	      "then");

	segment_hold(nh[0], true);
	red_goes_and_comes();
	queue_settle();
	check_leaves(device, family, "the tenant went and is back", 1, nh, "(0) (1) held");
	segment_hold(nh[0], true);
	queue_settle();
	check_leaves(device, family, "bgpd says a leaf to the tenant that is back", 1, nh,
		     "0 (1) held");
}

/*
 * The walks over the routes of RED, the groups of bgpd given to the dataplane,
 * and the devices looked for by their number: that goes through all VRFs.
 */
static const struct route_table *walked;
static unsigned int walks, installs, searches;

__typeof__(if_lookup_by_index) __real_if_lookup_by_index;
__typeof__(if_lookup_by_index) __wrap_if_lookup_by_index;

struct interface *__wrap_if_lookup_by_index(ifindex_t ifindex, vrf_id_t vrf_id)
{
	searches++;
	return __real_if_lookup_by_index(ifindex, vrf_id);
}

__typeof__(route_top) __real_route_top;
__typeof__(route_top) __wrap_route_top;

struct route_node *__wrap_route_top(struct route_table *table)
{
	walks += table == walked;
	return __real_route_top(table);
}

__typeof__(dplane_nexthop_add) __real_dplane_nexthop_add;
__typeof__(dplane_nexthop_add) __wrap_dplane_nexthop_add;

enum zebra_dplane_result __wrap_dplane_nexthop_add(struct nhg_hash_entry *nhe)
{
	installs += PROTO_OWNED(nhe);
	return __real_dplane_nexthop_add(nhe);
}

/* The queue is worked off, and what that cost */
static void check_work(const char *device, const char *name, const char *want)
{
	char title[160], got[64];

	walks = installs = 0;
	queue_settle();
	snprintfrr(got, sizeof(got), "%u walks, %u installs", walks, installs);
	snprintfrr(title, sizeof(title), "%s: exchange, %s", device, name);
	check(title, got, want);
}

static void segment_groups_wait(const char *const *nh, unsigned int mask)
{
	for (unsigned int n = 1; n <= 3; n++)
		leaves_group_waits(n, red_svi, nh, mask);
}

/*
 * Three groups of one segment, each with a route. A leaf comes and goes, by the
 * members bgpd says and by its hold, in both orders: each group is given to the
 * dataplane once, and no route is looked at. Groups that can be used no more, or
 * can again, tell all their routes in one walk.
 */
static void exchange_costs(const char *device)
{
	const char *const *nh = leaf_forms[0].nh;
	char title[160], got[16];

	zrouter.nhg_keep = ZEBRA_DEFAULT_NHG_KEEP_TIMER;
	zebra_router_set_supports_nhgs(true);
	declare_red();
	(void)vxlan_new("vx-leaves", is_svd(device), RED_L3VNI, RED_VLAN);
	svi_up(red_svi, true);
	segment_leaf_waits(nh[0], true);
	segment_leaf_waits(nh[1], true);
	segment_groups_wait(nh, 0x3);
	for (unsigned int n = 1; n <= 3; n++)
		host_route_waits(n);
	queue_settle();
	walked = red_table();

	segment_groups_wait(nh, 0x2);
	check_work(device, "a leaf goes from the members", "0 walks, 3 installs");
	segment_leaf_waits(nh[0], false);
	check_work(device, "then its hold ends", "0 walks, 0 installs");
	segment_groups_wait(nh, 0x3);
	check_work(device, "it is back among the members", "0 walks, 0 installs");
	segment_leaf_waits(nh[0], true);
	check_work(device, "then it is held", "0 walks, 3 installs");
	segment_leaf_waits(nh[0], false);
	check_work(device, "a leaf's hold ends", "0 walks, 3 installs");
	segment_groups_wait(nh, 0x2);
	check_work(device, "then it goes from the members", "0 walks, 0 installs");
	segment_leaf_waits(nh[0], true);
	check_work(device, "a leaf is held", "0 walks, 0 installs");
	segment_groups_wait(nh, 0x3);
	check_work(device, "then it is among the members", "0 walks, 3 installs");
	segment_groups_wait(nh, 0x3);
	check_work(device, "the same members", "0 walks, 0 installs");

	segment_groups_wait(nh, 0x4);
	check_work(device, "members that cannot be used", "1 walks, 0 installs");
	check_host_fib(device, "members that cannot be used", 1, "out");
	check_host_fib(device, "members that cannot be used, the last group", 3, "out");
	segment_groups_wait(nh, 0x3);
	check_work(device, "members that can be used again", "1 walks, 3 installs");
	check_host_fib(device, "members that can be used again", 1, "in");
	check_host_fib(device, "members that can be used again, the last group", 3, "in");
	segment_leaf_waits(nh[0], false);
	segment_leaf_waits(nh[1], false);
	check_work(device, "both leaves go", "1 walks, 0 installs");
	/* what a word has to tell is told with what a look finds */
	leaves_group_waits(1, red_svi, nh, 0x4);
	segment_leaf_waits(nh[0], true);
	segment_leaf_waits(nh[2], true);
	check_work(device, "each has another leaf again", "1 walks, 3 installs");
	check_host_fib(device, "another leaf by the members", 1, "in");
	check_host_fib(device, "another leaf by its hold", 2, "in");

	/* the next hops of both leaves are there, each knows its device */
	segment_groups_wait(nh, 0x1);
	segment_leaf_waits(nh[1], true);
	queue_settle();
	searches = 0;
	segment_groups_wait(nh, 0x3);
	queue_settle();
	segment_groups_wait(nh, 0x2);
	queue_settle();
	snprintfrr(title, sizeof(title), "%s: exchange, devices looked for", device);
	snprintfrr(got, sizeof(got), "%u", searches);
	check(title, got, "0");
	walked = NULL;
}

/* What can happen to a group */
static const struct {
	const char *name;
	/* bgpd says it with these members, 0: it does not */
	unsigned int mask;
	char what;
} group_events[] = {
	{ "a leaf less", 0x1 },
	{ "the same leaves", 0x3 },
	{ "a leaf more", 0x7 },
	{ "a leaf's hold ends", 0, '-' },
	{ "another leaf is held", 0, '+' },
	{ "a delete", 0, 'd' },
	{ "the session's end", 0, 's' },
	{ "the SVI goes down", 0, 'v' },
	{ "the SVI comes up", 0, '^' },
};

static void group_event_run(unsigned int event, const char *const *nh)
{
	/* the second group has no route, and a leaf of the first */
	for (unsigned int n = 1; group_events[event].mask && n <= 2; n++)
		leaves_group_waits(n, red_svi, nh, group_events[event].mask);
	switch (group_events[event].what) {
	case '-':
		segment_leaf_waits(nh[0], false);
		break;
	case '+':
		segment_leaf_waits(nh[2], true);
		break;
	case 'd':
		leaves_group_waits(1, red_svi, nh, 0);
		leaves_group_waits(2, red_svi, nh, 0);
		break;
	case 's':
		zebra_nhg_session_ended(ZEBRA_ROUTE_BGP, 0, 0, bgp_session.number);
		break;
	case 'v':
		svi_up(red_svi, false);
		break;
	case '^':
		svi_up(red_svi, true);
		break;
	default:
		break;
	}
}

/* Each reference on a group and on a next hop that groups use has its holder */
static void refs_look(struct hash_bucket *bucket, void *arg)
{
	struct nhg_hash_entry *nhe = bucket->data;
	struct nhg_connected *dep;
	struct route_entry *re;
	struct route_node *rn;
	char *wrong = arg;
	uint32_t want = 0;

	if (PROTO_OWNED(nhe)) {
		want += !!CHECK_FLAG(nhe->flags, NEXTHOP_GROUP_PROTO_HELD);
		for (rn = route_top(red_table()); rn; rn = route_next(rn))
			RNODE_FOREACH_RE (rn, re)
				want += (re->nhe == nhe) + (re->nhe_received == nhe);
	} else if (nexthop_leaf(nhe->nhg.nexthop, &(struct ipaddr){}) &&
		   zebra_nhg_depends_is_empty(nhe)) {
		frr_each (nhg_connected_tree, &nhe->nhg_dependents, dep)
			want += dep->nhe->refcnt + 1;
	} else {
		return;
	}
	want += !!CHECK_FLAG(nhe->flags, NEXTHOP_GROUP_KEEP_AROUND);
	if (nhe->refcnt != want && !*wrong)
		snprintfrr(wrong, 96, "%pNG has %u, not %u", nhe, nhe->refcnt, want);
}

/*
 * Any two of these events, with the queue worked off in between or not: the
 * route's group is the entry that it was, and all references have a holder.
 */
static void exchange_pairs(const char *device)
{
	uint32_t id = zclient_get_nhg_start(ZEBRA_ROUTE_BGP) + 1;
	const char *const *nh = leaf_forms[0].nh;
	char title[160], moved[160] = "", refs[256] = "";

	zrouter.nhg_keep = ZEBRA_DEFAULT_NHG_KEEP_TIMER;
	zebra_router_set_supports_nhgs(true);
	declare_red();
	(void)vxlan_new("vx-leaves", is_svd(device), RED_L3VNI, RED_VLAN);

	for (unsigned int i = 0; i < 2 * array_size(group_events) * array_size(group_events); i++) {
		unsigned int first = i / 2 / array_size(group_events);
		unsigned int second = i / 2 % array_size(group_events);
		const struct nhg_hash_entry *nhe;
		char wrong[96] = "";

		svi_up(red_svi, true);
		segment_leaf_waits(nh[0], true);
		segment_leaf_waits(nh[1], true);
		segment_leaf_waits(nh[2], false);
		leaves_group_waits(1, red_svi, nh, 0x3);
		leaves_group_waits(2, red_svi, nh, 0x3);
		host_route_waits(1);
		queue_settle();
		nhe = zebra_nhg_lookup_id(id);

		group_event_run(first, nh);
		if (i % 2)
			queue_settle();
		group_event_run(second, nh);
		queue_settle();
		hash_iterate(zrouter.nhgs_id, refs_look, wrong);
		if (*wrong && !*refs)
			snprintfrr(refs, sizeof(refs), "%s, %s: %s", group_events[first].name,
				   group_events[second].name, wrong);
		if (zebra_nhg_lookup_id(id) != nhe && !*moved)
			snprintfrr(moved, sizeof(moved), "another behind: %s, %s",
				   group_events[first].name, group_events[second].name);
	}
	snprintfrr(title, sizeof(title), "%s: exchange, the entry behind any two events", device);
	check(title, *moved ? moved : "the same", "the same");
	snprintfrr(title, sizeof(title), "%s: exchange, the references behind any two events",
		   device);
	check(title, *refs ? refs : "add up", "add up");
}

static void rmac_sweep_forms(const char *device)
{
	struct interface *vx;

	declare_red();
	vx = vxlan_new("vx-forms", is_svd(device), RED_L3VNI, RED_VLAN);
	svi_up(red_svi, true);
	vxlan_up(vx, true);
	assert(is_l3vni_oper_up(zl3vni_lookup(RED_L3VNI)));

	rmac_step(device, "a sweep, two forms: a route's next hop", NH_1, RMAC_A, "=" NH_1);
	rmac_step(device, "a sweep, two forms: another route's, mapped", NH_2_MAPPED, RMAC_A,
		  "=" NH_2);
	device_rows_settle();
	mac_writes[0] = '\0';
	segment_hold(NH_2, true);
	sweep_wrote(device, "two forms", "a segment has the same as IPv4", "");
	zebra_evpn_stale_entries_cleanup(bgpd_restarts());
	sweep_wrote(device, "two forms", "the sweep ends the segment's, the first is chosen",
		    "=" NH_1);
	rmac_step(device, "a sweep, two forms: the mapped one leaves, the row stays", NH_2_MAPPED,
		  NULL, "");
	rmac_step(device, "a sweep, two forms: the last one leaves", NH_1, NULL, "-" NH_1);
}

/* next hops behind one router MAC, and the destination a row has for each */
static const struct family {
	const char *name;
	const char *nh[3];
	const char *row[3];
} families[] = {
	{ "IPv4",
	  { "198.51.100.1", "198.51.100.2", "198.51.100.3" },
	  { "198.51.100.1", "198.51.100.2", "198.51.100.3" } },
	{ "IPv6",
	  { "2001:db8::1", "2001:db8::2", "2001:db8::3" },
	  { "2001:db8::1", "2001:db8::2", "2001:db8::3" } },
	{ "mapped IPv4",
	  { "::ffff:198.51.100.1", "::ffff:198.51.100.2", "::ffff:198.51.100.3" },
	  { "198.51.100.1", "198.51.100.2", "198.51.100.3" } },
};

/* what zebra reads first of a router MAC and of the two next hops behind it */

/* the RIB's word that the route prefix of RED has nh behind rmac, or no longer (NULL) */
static void named(const char *prefix, const char *nh, const char *rmac)
{
	struct evpn_nh_holder holder = { .vrf_id = RED_ID, .table_id = RED_TABLE };
	struct ethaddr mac;
	struct ipaddr vtep;

	assert(str2ipaddr(nh, &vtep) == 0);
	str2prefix(prefix, &holder.p);
	if (rmac) {
		prefix_str2mac(rmac, &mac);
		zebra_vxlan_evpn_vrf_route_add(RED_ID, &mac, &vtep, &holder, bgp_session.number);
	} else {
		zebra_vxlan_evpn_vrf_route_del(RED_ID, &vtep, &holder);
	}
}

/* The kernel has a row of RMAC_A with the destination dst */
static void row_there(struct interface *vx, const char *dst)
{
	struct ethaddr mac;
	struct ipaddr vtep;

	assert(str2ipaddr(dst, &vtep) == 0);
	prefix_str2mac(RMAC_A, &mac);
	device_rows_settle();
	kernel_write(vx, false, &mac, &vtep);
}

/*
 * The router MACs of RED, each as "MAC > DESTINATION (NEXT HOPS)", and the
 * kernel's destination where that is another one.
 */
static void rmacs_text(const struct interface *vx, char *got, size_t size)
{
	static const char *const rmacs[] = { RMAC_A, RMAC_B, NO_RMAC };
	const struct kernel_row *row;
	json_object *json, *value, *nhs;
	const char *dst;
	struct ethaddr mac;
	struct ipaddr vtep;
	struct vty *vty;
	char *out;

	device_rows_settle();
	got[0] = '\0';
	for (unsigned int i = 0; i < array_size(rmacs); i++) {
		prefix_str2mac(rmacs[i], &mac);
		vty = vty_new();
		vty->type = VTY_TERM;
		zebra_vxlan_print_specific_rmac_l3vni(vty, RED_L3VNI, &mac, true);
		out = buffer_getstr(vty->obuf);
		vty_close(vty);
		json = json_tokener_parse(out);
		XFREE(MTYPE_TMP, out);
		row = kernel_find(vx, false, &mac);
		if (json_object_object_get_ex(json, "vtepIp", &value) &&
		    json_object_object_get_ex(json, "nexthops", &nhs)) {
			dst = json_object_get_string(value);
			snprintfrr(got + strlen(got), size - strlen(got), "%s%s > %s (",
				   got[0] ? ", " : "", rmacs[i], dst);
			for (size_t n = 0; n < json_object_array_length(nhs); n++)
				snprintfrr(got + strlen(got), size - strlen(got), "%s%s",
					   n ? " " : "",
					   json_object_get_string(
						   json_object_array_get_idx(nhs, n)));
			snprintfrr(got + strlen(got), size - strlen(got), ")");
			assert(str2ipaddr(dst, &vtep) == 0);
			if (!row)
				snprintfrr(got + strlen(got), size - strlen(got),
					   " not in the kernel");
			else if (!ipaddr_is_same(&row->vtep_ip, &vtep))
				snprintfrr(got + strlen(got), size - strlen(got),
					   " in the kernel > %pIA", &row->vtep_ip);
		} else if (row) {
			snprintfrr(got + strlen(got), size - strlen(got),
				   "%s%s only in the kernel", got[0] ? ", " : "", rmacs[i]);
		}
		json_object_free(json);
	}
	if (!got[0])
		snprintfrr(got, size, "none");
}

/* RED's router MACs, want is made from the format and its arguments */
static void check_rmacs(const char *where, const struct interface *vx, const char *name,
			const char *format, ...) PRINTFRR(4, 5);
static void check_rmacs(const char *where, const struct interface *vx, const char *name,
			const char *format, ...)
{
	char title[256], got[512], want[512];
	va_list args;

	va_start(args, format);
	vsnprintfrr(want, sizeof(want), format, args);
	va_end(args);
	rmacs_text(vx, got, sizeof(got));
	snprintfrr(title, sizeof(title), "%s: %s", where, name);
	check(title, got, want);
}

/* what zebra wrote of router MACs since the last look */
static void check_wrote(const char *where, const char *name, const char *want)
{
	char title[256];

	snprintfrr(title, sizeof(title), "%s: %s", where, name);
	device_rows_settle();
	check(title, mac_writes, want);
	mac_writes[0] = '\0';
}

/* the kernel has a row of RMAC_A to the first of f, zebra reads the first two next hops of f */
static void kernel_read(struct zebra_l3vni *zl3vni, struct interface *vx, const struct family *f)
{
	zl3vni_remote_flush(zl3vni);
	kernel_drop(vx);
	row_there(vx, f->row[0]);
	kernel_reads(f->nh[0]);
	kernel_reads(f->nh[1]);
	device_rows_settle();
	mac_writes[0] = '\0';
}

/*
 * The L3VNI's VLAN is gone when a router MAC ends: a delete without a VLAN
 * takes the MAC from all VLANs of the port. The row goes with the VLAN, where
 * it has one.
 */
static void rmac_no_vlan(const char *device)
{
	struct interface *vx;
	char text[128];

	declare_red();
	vx = vxlan_new("vx-no-vlan", is_svd(device), RED_L3VNI, RED_VLAN);
	svi_up(red_svi, true);
	vxlan_up(vx, true);
	assert(is_l3vni_oper_up(zl3vni_lookup(RED_L3VNI)));

	rmac_step(device, "no VLAN: a route's next hop", NH_1, RMAC_A, "=" NH_1);
	device_rows_settle();
	mac_writes[0] = '\0';
	if (is_svd(device)) {
		/* as the device's table of VNIs says it */
		zebra_vxlan_if_vni_find(vx->info, RED_L3VNI)->access_vlan = 0;
		zebra_vxlan_if_vni_written(vx->info, zebra_vxlan_if_vni_find(vx->info, RED_L3VNI));
		device_looked_at(vx);
	} else {
		zebra_l2_vxlanif_update_access_vlan(vx, 0);
	}
	device_rows_settle();
	snprintfrr(text, sizeof(text), "%s: router MAC: no VLAN: its row goes from the old one",
		   device);
	check(text, mac_writes, "-" NH_1);
	rmac_step(device, "no VLAN: it leaves", NH_1, NULL, "");
}

static void rmac_reads(const char *device)
{
	struct zebra_l3vni *zl3vni;
	struct interface *vx;

	declare_red();
	vx = vxlan_new("vx-read", is_svd(device), RED_L3VNI, RED_VLAN);
	svi_up(red_svi, true);
	vxlan_up(vx, true);
	zl3vni = zl3vni_lookup(RED_L3VNI);
	assert(is_l3vni_oper_up(zl3vni));

	for (unsigned int i = 0; i < array_size(families); i++) {
		const struct family *f = &families[i];
		const char *const *nh = f->nh, *const *row = f->row;
		char where[128];

		snprintfrr(where, sizeof(where), "%s: from the kernel, %s", device, f->name);

		kernel_read(zl3vni, vx, f);
		check_rmacs(where, vx, "no route names it", RMAC_A " only in the kernel");

		/* a route has the first and is withdrawn before one names the second */
		named(P1, nh[0], RMAC_A);
		check_rmacs(where, vx, "a route has the first", RMAC_A " > %s (%s)", row[0], nh[0]);
		named(P1, nh[0], NULL);
		check_rmacs(where, vx, "then it is withdrawn", "none");

		/* no route has the second: nothing is written for it */
		vxlan_up(vx, false);
		device_rows_settle();
		mac_writes[0] = '\0';
		vxlan_up(vx, true);
		check_wrote(where, "the device was down, no route has the second", "");
		named(P1, nh[1], RMAC_A);
		check_rmacs(where, vx, "the device was down, a route has the second",
			    RMAC_A " > %s (%s)", row[1], nh[1]);
		named(P1, nh[1], NULL);
		check_rmacs(where, vx, "then that is withdrawn too", "none");

		/* the first moves to another router MAC */
		kernel_read(zl3vni, vx, f);
		named(P1, nh[0], RMAC_A);
		named(P1, nh[0], RMAC_B);
		check_rmacs(where, vx, "the first has another router MAC", RMAC_B " > %s (%s)",
			    row[0], nh[0]);
		kernel_read(zl3vni, vx, f);
		named(P1, nh[0], RMAC_B);
		check_rmacs(where, vx, "the first is named with another router MAC",
			    RMAC_A " only in the kernel, " RMAC_B " > %s (%s)", row[0], nh[0]);

		/* no route had any of the two */
		kernel_read(zl3vni, vx, f);
		named(P1, nh[0], NULL);
		check_rmacs(where, vx, "the first leaves, no route had it",
			    RMAC_A " only in the kernel");
		named(P1, nh[1], NULL);
		check_rmacs(where, vx, "then the second", RMAC_A " only in the kernel");

		/* what is left is behind a route */
		kernel_read(zl3vni, vx, f);
		named(P1, nh[1], RMAC_A);
		named(P1, nh[2], RMAC_A);
		named(P1, nh[2], NULL);
		check_rmacs(where, vx, "the row goes to one that a route has", RMAC_A " > %s (%s)",
			    row[1], nh[1]);

		/* the device was down before a route has any */
		kernel_read(zl3vni, vx, f);
		vxlan_up(vx, false);
		device_rows_settle();
		mac_writes[0] = '\0';
		vxlan_up(vx, true);
		check_wrote(where, "the device was down, no route has any", "");
		named(P1, nh[0], RMAC_A);
		check_rmacs(where, vx, "the device was down, a route has the first",
			    RMAC_A " > %s (%s)", row[0], nh[0]);
		device_rows_settle();
		mac_writes[0] = '\0';
		named(P2, nh[0], RMAC_A);
		check_wrote(where, "a second route has the first", "");
	}

	for (unsigned int i = 0; i < array_size(families); i++) {
		const struct family *f = &families[i];
		const char *const *nh = f->nh, *const *row = f->row;
		char where[128];

		snprintfrr(where, sizeof(where), "%s: from the kernel, %s, no row", device,
			   f->name);

		/* the kernel has next hops only, a route brings the router MAC */
		zl3vni_remote_flush(zl3vni);
		kernel_drop(vx);
		kernel_reads(nh[0]);
		kernel_reads(nh[1]);
		check_rmacs(where, vx, "two next hops", "none");
		named(P1, nh[0], RMAC_A);
		check_rmacs(where, vx, "a route has the first", RMAC_A " > %s (%s)", row[0], nh[0]);
		named(P1, nh[0], NULL);
		check_rmacs(where, vx, "then it is withdrawn", "none");

		/* neither what left nor what stays is behind a row that no route names */
		zl3vni_remote_flush(zl3vni);
		kernel_drop(vx);
		for (unsigned int j = 0; j < 3; j++)
			kernel_reads(nh[j]);
		named(P1, nh[0], NULL);
		named(P1, nh[1], RMAC_B);
		row_there(vx, row[2]);
		check_rmacs(where, vx, "one ended and one moved, a row of nobody",
			    RMAC_A " only in the kernel, " RMAC_B " > %s (%s)", row[1], nh[1]);

		/* bgpd's word without a router MAC leaves the next hop where it is */
		zl3vni_remote_flush(zl3vni);
		kernel_drop(vx);
		named(P1, nh[0], RMAC_A);
		named(P2, nh[0], NO_RMAC);
		check_rmacs(where, vx, "a second route without a router MAC", RMAC_A " > %s (%s)",
			    row[0], nh[0]);
		named(P1, nh[0], NULL);
		named(P2, nh[0], NULL);
		check_rmacs(where, vx, "then both are withdrawn", "none");
		named(P1, nh[0], NO_RMAC);
		named(P2, nh[0], RMAC_A);
		check_rmacs(where, vx, "the router MAC comes with the second route",
			    RMAC_A " > %s (%s)", row[0], nh[0]);
		zl3vni_remote_flush(zl3vni);
	}
}

/*
 * What is named while the SVI is down is not written, and there once it is up.
 * The VXLAN device is up all the time and has what it had.
 */
static void down_rows(const char *device)
{
	struct zebra_l3vni *zl3vni;
	struct interface *vx;

	declare_red();
	vx = vxlan_new("vx-down", is_svd(device), RED_L3VNI, RED_VLAN);
	svi_up(red_svi, true);
	zl3vni = zl3vni_lookup(RED_L3VNI);
	assert(is_l3vni_oper_up(zl3vni));

	for (unsigned int i = 0; i < array_size(families); i++) {
		const struct family *f = &families[i];
		const char *const *nh = f->nh, *const *row = f->row;
		char where[128], want[128];

		snprintfrr(where, sizeof(where), "%s: while down, %s", device, f->name);

		/* the rows need the VXLAN device alone, which is up */
		svi_up(red_svi, false);
		device_rows_settle();
		mac_writes[0] = '\0';
		named(P1, nh[0], RMAC_A);
		snprintfrr(want, sizeof(want), "=%s", row[0]);
		check_wrote(where, "a route's router MAC is written", want);
		svi_up(red_svi, true);
		check_rmacs(where, vx, "a route, then up", RMAC_A " > %s (%s)", row[0], nh[0]);

		svi_up(red_svi, false);
		device_rows_settle();
		mac_writes[0] = '\0';
		named(P2, nh[1], RMAC_A);
		snprintfrr(want, sizeof(want), "=%s", row[1]);
		check_wrote(where, "a second next hop takes the row", want);
		svi_up(red_svi, true);
		check_rmacs(where, vx, "a second next hop, then up", RMAC_A " > %s (%s %s)",
			    row[1], nh[0], nh[1]);
		named(P2, nh[1], NULL);
		svi_up(red_svi, false);
		named(P2, nh[1], RMAC_A);
		named(P1, nh[0], NULL);
		named(P2, nh[1], NULL);
		check_rmacs(where, vx, "a second next hop, both are withdrawn", "none");
		svi_up(red_svi, true);
		check_rmacs(where, vx, "both are withdrawn, then up", "none");

		named(P1, nh[0], RMAC_A);
		svi_up(red_svi, false);
		device_rows_settle();
		mac_writes[0] = '\0';
		named(P1, nh[0], RMAC_B);
		snprintfrr(want, sizeof(want), "-%s =%s", row[0], row[0]);
		check_wrote(where, "another router MAC", want);
		svi_up(red_svi, true);
		check_rmacs(where, vx, "another router MAC, then up", RMAC_B " > %s (%s)", row[0],
			    nh[0]);
		named(P1, nh[0], NULL);
		check_rmacs(where, vx, "another router MAC, withdrawn", "none");
	}
}

/* the neighbor VTEP on the single VXLAN devices of RED and of BLUE */
static void check_devices(const char *name, const struct interface *const vx[2], const char *want)
{
	char title[128], got[128] = "";

	device_rows_settle();
	for (unsigned int i = 0; i < 2; i++) {
		const struct kernel_row *row = kernel_find(vx[i], true, NULL);

		snprintfrr(got + strlen(got), sizeof(got) - strlen(got), i ? ", " : "");
		if (row)
			snprintfrr(got + strlen(got), sizeof(got) - strlen(got), "%pEA%s",
				   &row->mac, unused(vx[i]));
		else
			snprintfrr(got + strlen(got), sizeof(got) - strlen(got), "none");
	}
	snprintfrr(title, sizeof(title), "two devices: %s", name);
	check(title, got, want);
}

/*
 * What the show says of the router MACs that the neighbor VTEP on vx has no room for,
 * "VRF router MAC" of each
 */
static void check_not_in_use(const char *name, const struct interface *vx, const char *want)
{
	char title[128], got[128] = "", *out = next_hop_show(0);
	struct json_object *shown = json_tokener_parse(out), *device, *macs = NULL, *vrf, *mac;

	if (json_object_object_get_ex(shown, vx->name, &device))
		json_object_object_get_ex(device, "routerMacsNotInUse", &macs);
	for (size_t i = 0; macs && i < json_object_array_length(macs); i++) {
		device = json_object_array_get_idx(macs, i);
		json_object_object_get_ex(device, "vrf", &vrf);
		json_object_object_get_ex(device, "routerMac", &mac);
		snprintfrr(got + strlen(got), sizeof(got) - strlen(got), "%s%s %s", i ? ", " : "",
			   json_object_get_string(vrf), json_object_get_string(mac));
	}
	json_object_put(shown);
	XFREE(MTYPE_TMP, out);
	snprintfrr(title, sizeof(title), "two devices: %s", name);
	check(title, got, want);
}

/* What the log says of them: the VRF of each */
static char conflicts[128];

static void conflicts_log(struct zlog_target *zt, struct zlog_msg *msgs[], size_t nmsgs)
{
	static const char *const vrfs[] = { "RED", "BLUE" };
	char want[64];
	const char *text;
	size_t len;

	for (size_t i = 0; i < nmsgs; i++) {
		text = zlog_msg_text(msgs[i], &len);
		for (unsigned int v = 0; v < array_size(vrfs); v++) {
			snprintfrr(want, sizeof(want), "of VRF %s is not in use", vrfs[v]);
			if (memmem(text, len, want, strlen(want)))
				snprintfrr(conflicts + strlen(conflicts),
					   sizeof(conflicts) - strlen(conflicts), "%s%s",
					   conflicts[0] ? " " : "", vrfs[v]);
		}
	}
}

static struct zlog_target conflicts_target = { .prio_min = LOG_DEBUG, .logfn = conflicts_log };

/* The single VXLAN device vx has the VNIs of these tenants and no other */
static void device_carries(struct interface *vx, bool red, bool blue)
{
	struct zebra_vxlan_vni of_red = { .vni = RED_L3VNI, .access_vlan = RED_VLAN };
	struct zebra_vxlan_vni of_blue = { .vni = BLUE_L3VNI, .access_vlan = BLUE_VLAN };
	struct hash *vnis = zebra_vxlan_vni_table_create();

	if (red)
		(void)hash_get(vnis, &of_red, zebra_vxlan_vni_alloc);
	if (blue)
		(void)hash_get(vnis, &of_blue, zebra_vxlan_vni_alloc);
	zebra_vxlan_if_vni_table_add_update(vx, vnis);
	device_looked_at(vx);
}

/*
 * RED's L3VNI is on one single VXLAN device and BLUE's on another. Both have
 * routes through VTEP: each device has the neighbor with the router MAC of
 * its own tenant, as long as that has a route.
 */
static void device_rows(const char *device)
{
	struct interface *red = vxlan_new("vx-red", true, RED_L3VNI, RED_VLAN);
	struct interface *blue = vxlan_new("vx-blue", true, BLUE_L3VNI, BLUE_VLAN);
	struct interface *blue_svi = svi_new("svi-blue", BLUE_ID, BLUE_VLAN);
	const struct interface *const vx[] = { red, blue };

	svi_up(red_svi, true);
	svi_up(blue_svi, true);
	declare_red_and_blue();
	assert(is_l3vni_oper_up(zl3vni_lookup(RED_L3VNI)));
	assert(is_l3vni_oper_up(zl3vni_lookup(BLUE_L3VNI)));

	tenant_add(red_svi, RED_TABLE, RMAC_A);
	check_devices("a route of the first", vx, RMAC_A ", none");
	tenant_add(blue_svi, BLUE_TABLE, RMAC_A);
	check_devices("a route of the second too", vx, RMAC_A ", " RMAC_A);
	route_del_in(RED_ID, RED_TABLE, P1);
	check_devices("the first one's is gone", vx, RMAC_A UNUSED ", " RMAC_A);
	route_del_in(BLUE_ID, BLUE_TABLE, P1);
	check_devices("the second one's is gone too", vx, RMAC_A UNUSED ", " RMAC_A UNUSED);

	tenant_add(red_svi, RED_TABLE, RMAC_A);
	tenant_add(blue_svi, BLUE_TABLE, RMAC_A);
	device_bounce(red);
	device_bounce(blue);
	check_devices("both were down", vx, RMAC_A ", " RMAC_A);
	route_del_in(RED_ID, RED_TABLE, P1);
	check_devices("both were down, the first one's is gone", vx, RMAC_A UNUSED ", " RMAC_A);
	route_del_in(BLUE_ID, BLUE_TABLE, P1);
	check_devices("both were down, the second one's is gone too", vx,
		      RMAC_A UNUSED ", " RMAC_A UNUSED);

	tenant_add(red_svi, RED_TABLE, RMAC_A);
	tenant_add(blue_svi, BLUE_TABLE, RMAC_B);
	check_devices("each has a router MAC of its own", vx, RMAC_A ", " RMAC_B);
	device_bounce(red);
	check_devices("a router MAC of its own, the first was down", vx, RMAC_A ", " RMAC_B);
	/* the first one has taken its reference again */
	check_show("two devices", "the show has both", 0,
		   "{\"vx-blue\":{\"ip\":\"" VTEP "\",\"routerMac\":\"" RMAC_B
		   "\",\"refCount\":1},\"vx-red\":" SHOWN("1") "}}");
	tenant_add(blue_svi, BLUE_TABLE, RMAC_A);
	check_devices("the second one's router MAC changes", vx, RMAC_A ", " RMAC_A);
	tenant_add(blue_svi, BLUE_TABLE, RMAC_B);
	route_del_in(BLUE_ID, BLUE_TABLE, P1);
	device_bounce(red);
	check_devices("a router MAC of its own, the second one's is gone", vx,
		      RMAC_A ", " RMAC_B UNUSED);

	/* RED's L3VNI moves to BLUE's device, and with it what its route holds */
	tenant_add(blue_svi, BLUE_TABLE, RMAC_A);
	device_carries(red, false, false);
	check_devices("the first tenant has no device", vx, RMAC_A UNUSED ", " RMAC_A);
	device_carries(blue, true, true);
	assert(is_l3vni_oper_up(zl3vni_lookup(RED_L3VNI)));
	route_del_in(BLUE_ID, BLUE_TABLE, P1);
	check_devices("the first tenant is on the second device", vx, RMAC_A UNUSED ", " RMAC_A);
	device_carries(blue, false, true);
	check_devices("the first tenant has left the second device", vx,
		      RMAC_A UNUSED ", " RMAC_A UNUSED);
	device_carries(red, true, false);
	assert(is_l3vni_oper_up(zl3vni_lookup(RED_L3VNI)));
	check_devices("the first tenant is back", vx, RMAC_A ", " RMAC_A UNUSED);
	route_del_in(RED_ID, RED_TABLE, P1);
	check_devices("the first tenant is back, its route is gone", vx,
		      RMAC_A UNUSED ", " RMAC_A UNUSED);

	/* both on RED's device: what RED names while it is down is not BLUE's */
	device_carries(blue, false, false);
	device_carries(red, true, true);
	assert(is_l3vni_oper_up(zl3vni_lookup(BLUE_L3VNI)));
	svi_up(red_svi, false);
	tenant_add(red_svi, RED_TABLE, RMAC_A);
	check_devices("one device, a route of the first, which is down", vx,
		      RMAC_A UNUSED ", " RMAC_A UNUSED);
	tenant_add(blue_svi, BLUE_TABLE, RMAC_A);
	check_devices("one device, a route of the second too", vx, RMAC_A ", " RMAC_A UNUSED);
	tenant_add(red_svi, RED_TABLE, RMAC_B);
	check_devices("one device, another router MAC while down", vx, RMAC_A ", " RMAC_A UNUSED);
	tenant_add(blue_svi, BLUE_TABLE, RMAC_B);
	check_devices("one device, the second one's changes too", vx, RMAC_B ", " RMAC_A UNUSED);
	route_del_in(BLUE_ID, BLUE_TABLE, P1);
	check_devices("one device, the second one's is gone", vx, RMAC_B UNUSED ", " RMAC_A UNUSED);
	svi_up(red_svi, true);
	check_devices("one device, the first is up", vx, RMAC_B ", " RMAC_A UNUSED);
	route_del_in(RED_ID, RED_TABLE, P1);
	check_devices("one device, the first one's is gone too", vx,
		      RMAC_B UNUSED ", " RMAC_A UNUSED);

	/* a router MAC each: the neighbor has that of one, which is the other's when it goes */
	zlog_target_replace(NULL, &conflicts_target);
	tenant_add(red_svi, RED_TABLE, RMAC_A);
	check_not_in_use("one device, a router MAC of the first alone, the show", red, "");
	tenant_add(blue_svi, BLUE_TABLE, RMAC_B);
	check_devices("one device, a router MAC each, the second one comes", vx,
		      RMAC_A ", " RMAC_A UNUSED);
	check_not_in_use("one device, a router MAC each, the show", red, "BLUE " RMAC_B);
	check_show("two devices", "one device, a router MAC each, the show of the second one",
		   BLUE_L3VNI,
		   "{\"ip\":\"" VTEP "\",\"routerMac\":\"" RMAC_B
		   "\",\"vxlanDeviceRouterMac\":\"" RMAC_A
		   "\",\"refCount\":1,\"prefixList\":[{\"prefix\":\"" P1 "\",\"pathCount\":1}]}");
	tenant_add(blue_svi, BLUE_TABLE, RMAC_B);
	check("two devices: one device, a router MAC each, the log", conflicts, "BLUE");
	route_del_in(BLUE_ID, BLUE_TABLE, P1);
	check_devices("one device, a router MAC each, the second one's is gone", vx,
		      RMAC_A ", " RMAC_A UNUSED);
	tenant_add(blue_svi, BLUE_TABLE, RMAC_B);
	route_del_in(RED_ID, RED_TABLE, P1);
	check_devices("one device, a router MAC each, the first one's is gone", vx,
		      RMAC_B ", " RMAC_A UNUSED);
	tenant_add(red_svi, RED_TABLE, RMAC_A);
	check_devices("one device, a router MAC each, the first one is back", vx,
		      RMAC_B ", " RMAC_A UNUSED);
	svi_up(red_svi, false);
	check_devices("one device, a router MAC each, the first is down", vx,
		      RMAC_B ", " RMAC_A UNUSED);
	check_not_in_use("one device, a router MAC each, the first is down, the show", red, "");
	svi_up(red_svi, true);
	check_devices("one device, a router MAC each, the first is up", vx,
		      RMAC_B ", " RMAC_A UNUSED);
	svi_up(blue_svi, false);
	check_devices("one device, a router MAC each, the second is down", vx,
		      RMAC_A ", " RMAC_A UNUSED);
	svi_up(blue_svi, true);
	check_devices("one device, a router MAC each, the second is up", vx,
		      RMAC_A ", " RMAC_A UNUSED);
	tenant_add(red_svi, RED_TABLE, NO_RMAC);
	check_devices("one device, a router MAC each, the first names none", vx,
		      RMAC_B ", " RMAC_A UNUSED);
	route_del_in(RED_ID, RED_TABLE, P1);
	route_del_in(BLUE_ID, BLUE_TABLE, P1);
	check_devices("one device, a router MAC each, both are gone", vx,
		      RMAC_B UNUSED ", " RMAC_A UNUSED);
	check("two devices: one device, a router MAC each, each conflict is said once", conflicts,
	      "BLUE BLUE RED BLUE");
	zlog_target_replace(&conflicts_target, NULL);
}

/* bgpd's route to P1 through VTEP in a table by its number, of vrf_id now: it comes or goes */
static void table_route(vrf_id_t vrf_id, uint32_t table, bool add)
{
	struct nexthop_group *ng;
	struct route_entry *re;
	struct prefix p;

	str2prefix(P1, &p);
	if (!add) {
		rib_delete(AFI_IP, SAFI_UNICAST, vrf_id, ZEBRA_ROUTE_BGP, 0, 0, &p, NULL, NULL, 0,
			   table, 0, 0, false);
		queue_settle();
		return;
	}
	re = zebra_rib_route_entry_new(vrf_id, ZEBRA_ROUTE_BGP, 0,
				       ZEBRA_FLAG_EVPN_ROUTE | ZEBRA_FLAG_TABLEID, 0, table, 0, 0,
				       200, 0);
	ng = nexthop_group_new();
	nexthop_group_add_sorted(ng, evpn_nexthop(VTEP, red_svi, RED_ID, RMAC_A));
	rib_add_multipath(AFI_IP, SAFI_UNICAST, &p, NULL, re, ng, false, true);
	queue_settle();
}

/*
 * A route of a table by its number stays when a VRF with the table comes or
 * goes, and is one of the VRF or of the default one then. It holds its next
 * hop through that, and lets go of it when it ends.
 */
static void table_rows(const char *device)
{
	(void)vxlan_new("vx-l3", is_svd(device), RED_L3VNI, RED_VLAN);
	svi_up(red_svi, true);
	declare_red();

	table_route(VRF_DEFAULT, LATE_TABLE, true);
	check_next_hop(device, "a route of a table", ONE(RMAC_A));
	vrf_device("LATE", LATE_ID, LATE_TABLE);
	queue_settle();
	check_next_hop(device, "a VRF with its table comes", ONE(RMAC_A));
	table_route(LATE_ID, LATE_TABLE, false);
	check_next_hop(device, "a VRF with its table came, the route is gone", NOTHING);

	table_route(BLUE_ID, BLUE_TABLE, true);
	vrf_disable(vrf_lookup_by_id(BLUE_ID));
	queue_settle();
	check_next_hop(device, "the VRF with its table goes", ONE(RMAC_A));
	table_route(VRF_DEFAULT, BLUE_TABLE, true);
	check_next_hop(device, "the VRF with its table went, the route is replaced", ONE(RMAC_A));
	table_route(VRF_DEFAULT, BLUE_TABLE, false);
	check_next_hop(device, "the VRF with its table went, the route is gone", NOTHING);

	/* the same while the L3VNI is down, bgpd does not send its route again */
	table_route(VRF_DEFAULT, DOWN_TABLE, true);
	svi_up(red_svi, false);
	vrf_device("DOWN", DOWN_ID, DOWN_TABLE);
	queue_settle();
	svi_up(red_svi, true);
	check_next_hop(device, "a VRF with its table came while down", ONE(RMAC_A));
	svi_up(red_svi, false);
	vrf_disable(vrf_lookup_by_id(DOWN_ID));
	queue_settle();
	svi_up(red_svi, true);
	check_next_hop(device, "the VRF with its table went while down", ONE(RMAC_A));
	table_route(VRF_DEFAULT, DOWN_TABLE, false);
	check_next_hop(device, "came and went while down, the route is gone", NOTHING);
}

/* ---- the way out of a next hop follows the tenant that it names ---- */

#define WAY_PREFIX "10.7.3.0/24"
#define NEW_VNI	   4003

/* bgpd's route of a table to WAY_PREFIX, its next hop is in tenant and is sent with vni */
static void way_add_vni(vrf_id_t vrf_id, uint32_t table, uint64_t flags, vrf_id_t tenant, vni_t vni)
{
	struct route_entry *re = zebra_rib_route_entry_new(vrf_id, ZEBRA_ROUTE_BGP, 0,
							   ZEBRA_FLAG_EVPN_ROUTE | flags, 0, table,
							   0, 0, 200, 0);
	struct nexthop_group *ng = nexthop_group_new();
	struct nexthop *nh = evpn_nexthop(VTEP, red_svi, tenant, RMAC_A);
	mpls_label_t label;
	struct prefix p;

	str2prefix(WAY_PREFIX, &p);
	vni2label(vni, &label);
	nexthop_add_labels(nh, ZEBRA_LSP_EVPN, 1, &label);
	nexthop_group_add_sorted(ng, nh);
	rib_add_multipath(AFI_IP, SAFI_UNICAST, &p, NULL, re, ng, false, true);
	queue_settle();
}

static void way_add(vrf_id_t vrf_id, uint32_t table, uint64_t flags, vrf_id_t tenant)
{
	way_add_vni(vrf_id, table, flags, tenant, DOWNSTREAM_VNI);
}

/* The interface, in its VRF, of the next hop of the route to prefix, and whether it is active */
static void check_way(const char *name, vrf_id_t vrf_id, uint32_t table, const char *prefix,
		      const char *want)
{
	char title[128], got[128] = "no route";
	const struct interface *ifp;
	const struct nexthop *nh;
	struct route_table *rt;
	struct route_entry *re;
	struct route_node *rn;
	struct prefix p;

	queue_settle();
	str2prefix(prefix, &p);
	rt = zebra_vrf_lookup_table_with_table_id(AFI_IP, SAFI_UNICAST, vrf_id, table);
	rn = rt ? route_node_lookup(rt, &p) : NULL;
	if (rn) {
		RNODE_FOREACH_RE (rn, re) {
			nh = re->nhe->nhg.nexthop;
			if (!CHECK_FLAG(nh->flags, NEXTHOP_FLAG_ACTIVE)) {
				snprintfrr(got, sizeof(got), "inactive");
				continue;
			}
			ifp = if_lookup_by_index(nh->ifindex, nh->vrf_id);
			if (!ifp) {
				snprintfrr(got, sizeof(got), "by an interface that is not there");
				continue;
			}
			snprintfrr(got, sizeof(got), "by %s%s", ifp->name,
				   ifp->vrf->vrf_id == nh->vrf_id ? "" : " in the VRF that it had");
		}
		route_unlock_node(rn);
	}
	snprintfrr(title, sizeof(title), "way out: %s", name);
	check(title, got, want);
}

/* RED on one single VXLAN device and BLUE on another, both up. RED's device is returned. */
static struct interface *two_devices(void)
{
	struct interface *red = vxlan_new("vx-red", true, RED_L3VNI, RED_VLAN);
	struct interface *blue_svi = svi_new("svi-blue", BLUE_ID, BLUE_VLAN);

	(void)vxlan_new("vx-blue", true, BLUE_L3VNI, BLUE_VLAN);
	svi_up(red_svi, true);
	svi_up(blue_svi, true);
	return red;
}

static void declare_blue(void)
{
	declare_tenants(TENANT_JSON("BLUE", "4002"));
	zebra_settle();
	queue_settle();
}

/*
 * A route that BLUE has from RED leaves by the device of RED, whose L3VNI has
 * the neighbor, and by none while that is down. RED's own route follows RED's
 * device into another VRF.
 */
static void way_leaked(const char *device)
{
	struct interface *red = two_devices();

	declare_red_and_blue();
	assert(is_l3vni_oper_up(zl3vni_lookup(RED_L3VNI)));
	assert(is_l3vni_oper_up(zl3vni_lookup(BLUE_L3VNI)));

	way_add(BLUE_ID, BLUE_TABLE, 0, RED_ID);
	check_way("a leaked route, each tenant has a device", BLUE_ID, BLUE_TABLE, WAY_PREFIX,
		  "by vx-red");
	svi_up(red_svi, false);
	check_way("a leaked route, the tenant it names is down", BLUE_ID, BLUE_TABLE, WAY_PREFIX,
		  "inactive");
	svi_up(red_svi, true);
	check_way("a leaked route, the tenant it names is up again", BLUE_ID, BLUE_TABLE,
		  WAY_PREFIX, "by vx-red");

	way_add(RED_ID, RED_TABLE, 0, RED_ID);
	check_way("the tenant's own route", RED_ID, RED_TABLE, WAY_PREFIX, "by vx-red");
	if_handle_vrf_change(red, BLUE_ID, true);
	zebra_settle();
	check_way("the VXLAN device changed its own VRF", RED_ID, RED_TABLE, WAY_PREFIX,
		  "by vx-red");
}

/* RED on a VXLAN device for its L3VNI alone, which takes no other VNI. BLUE on a single one */
static void red_borrows(void)
{
	struct interface *blue_svi = svi_new("svi-blue", BLUE_ID, BLUE_VLAN);

	(void)vxlan_new("vx-red", false, RED_L3VNI, RED_VLAN);
	(void)vxlan_new("vx-blue", true, BLUE_L3VNI, BLUE_VLAN);
	svi_up(red_svi, true);
	svi_up(blue_svi, true);
	declare_red_and_blue();
	assert(is_l3vni_oper_up(zl3vni_lookup(RED_L3VNI)));
	assert(is_l3vni_oper_up(zl3vni_lookup(BLUE_L3VNI)));
}

/* RED's entry in the domain, without an L3VNI */
#define RED_CONSUMES                                                                              \
	"{\"name\":\"RED\",\"type\":\"tenant\",\"frr-services:l3vpn\":{\"domain\":[{\"name\":\"dc\"}]}}"

static void declare_consumer(const char *beside)
{
	char tenants[512];

	snprintfrr(tenants, sizeof(tenants), "%s%s%s", RED_CONSUMES, beside ? "," : "",
		   beside ?: "");
	declare_tenants(tenants);
	zebra_settle();
	queue_settle();
}

/* The router MAC that a single VXLAN device has for the VTEP */
static void check_vtep(const char *name, const struct interface *vxlan, const char *want)
{
	const struct ethaddr *mac;
	struct ipaddr vtep;
	char title[128], got[32] = "none";

	queue_settle();
	str2ipaddr(VTEP, &vtep);
	mac = zebra_vxlan_svd_nh_mac(vxlan, &vtep);
	if (mac)
		snprintfrr(got, sizeof(got), "%pEA%s", mac, unused(vxlan));
	snprintfrr(title, sizeof(title), "way out: %s", name);
	check(title, got, want);
}

/*
 * RED takes routes without an L3VNI: they leave by the only single VXLAN device
 * and hold the VTEP there. A route that BLUE has from it does the same.
 */
static void way_consumer(const char *device)
{
	struct interface *one, *two;

	red_is_bare = true;
	one = vxlan_new("vx-one", true, BLUE_L3VNI, BLUE_VLAN);
	way_add(RED_ID, RED_TABLE, 0, RED_ID);
	check_way("a VRF that nobody declares", RED_ID, RED_TABLE, WAY_PREFIX, "inactive");
	declare_consumer(NULL);
	check_way("its entry has no L3VNI", RED_ID, RED_TABLE, WAY_PREFIX, "by vx-one");
	check_vtep("the route that was there first holds the VTEP", one, RMAC_A);
	way_add(BLUE_ID, BLUE_TABLE, 0, RED_ID);
	check_way("a route leaked out of it", BLUE_ID, BLUE_TABLE, WAY_PREFIX, "by vx-one");

	vxlan_up(one, false);
	check_way("its device is down", RED_ID, RED_TABLE, WAY_PREFIX, "inactive");
	check_way("its device is down, the leaked route", BLUE_ID, BLUE_TABLE, WAY_PREFIX,
		  "inactive");
	check_vtep("its device is down, the VTEP is on none", one, "none");
	vxlan_up(one, true);
	check_way("its device is up again", RED_ID, RED_TABLE, WAY_PREFIX, "by vx-one");
	check_vtep("its device is up again, the VTEP is there", one, RMAC_A);

	two = vxlan_new("vx-two", true, DEF_L3VNI, DEF_VLAN);
	check_way("two devices and no endpoint", RED_ID, RED_TABLE, WAY_PREFIX, "inactive");
	vxlan_free(one);
	check_way("the first device goes", RED_ID, RED_TABLE, WAY_PREFIX, "by vx-two");
	check_vtep("the first device goes, the VTEP is on the other one", two, RMAC_A);

	vrf_disable(vrf_lookup_by_id(RED_ID));
	zebra_settle();
	check_vtep("its VRF goes", two, RMAC_A UNUSED);
	check_way("its VRF goes, the leaked route", BLUE_ID, BLUE_TABLE, WAY_PREFIX, "inactive");
	zebra_vrf_device_table(vrf_lookup_by_id(RED_ID), RED_TABLE);
	zebra_settle();
	check_way("its VRF is back, the leaked route", BLUE_ID, BLUE_TABLE, WAY_PREFIX,
		  "by vx-two");
	check_vtep("its VRF is back, the leaked route holds the VTEP", two, RMAC_A);

	declare_tenants("{\"name\":\"RED\",\"type\":\"tenant\"}");
	zebra_settle();
	check_way("its entry goes", BLUE_ID, BLUE_TABLE, WAY_PREFIX, "inactive");
	check_vtep("its entry goes, the VTEP too", two, RMAC_A UNUSED);
}

/* An entry gets an L3VNI and loses it again. bgpd's next hops follow a little later */
static void way_consumer_l3vni(const char *device)
{
	struct interface *vx = vxlan_new("vx-red", true, RED_L3VNI, RED_VLAN);

	svi_up(red_svi, true);
	red_is_bare = true;
	declare_consumer(NULL);
	way_add(RED_ID, RED_TABLE, 0, RED_ID);
	check_way("a tenant that is to get an L3VNI", RED_ID, RED_TABLE, WAY_PREFIX, "by vx-red");
	declare_red();
	queue_settle();
	assert(is_l3vni_oper_up(zl3vni_lookup(RED_L3VNI)));
	check_way("it has an L3VNI, the next hop does not know", RED_ID, RED_TABLE, WAY_PREFIX,
		  "inactive");
	check_vtep("it has an L3VNI, nobody holds the VTEP", vx, RMAC_A UNUSED);
	red_is_bare = false;
	way_add(RED_ID, RED_TABLE, 0, RED_ID);
	check_way("the next hop names the L3VNI", RED_ID, RED_TABLE, WAY_PREFIX, "by vx-red");
	check_vtep("the L3VNI holds the VTEP", vx, RMAC_A);
	declare_consumer(NULL);
	check_way("the L3VNI is taken away, the next hop names it", RED_ID, RED_TABLE, WAY_PREFIX,
		  "inactive");
	check_vtep("the L3VNI is taken away, the VTEP goes", vx, RMAC_A UNUSED);
	red_is_bare = true;
	way_add(RED_ID, RED_TABLE, 0, RED_ID);
	check_way("the next hop names none", RED_ID, RED_TABLE, WAY_PREFIX, "by vx-red");
	check_vtep("the tenant holds the VTEP itself", vx, RMAC_A);
}

/*
 * RED takes routes without an L3VNI, on the device that BLUE is on. The route that
 * BLUE has from RED has no way while RED's VRF is gone, and has it again.
 */
static void way_vrf_goes(const char *device)
{
	struct interface *blue_svi = svi_new("svi-blue", BLUE_ID, BLUE_VLAN);

	(void)vxlan_new("vx-blue", true, BLUE_L3VNI, BLUE_VLAN);
	svi_up(blue_svi, true);
	red_is_bare = true;
	declare_consumer(TENANT_JSON("BLUE", "4002"));
	assert(is_l3vni_oper_up(zl3vni_lookup(BLUE_L3VNI)));

	way_add(BLUE_ID, BLUE_TABLE, 0, RED_ID);
	check_way("a tenant without an L3VNI", BLUE_ID, BLUE_TABLE, WAY_PREFIX, "by vx-blue");
	vrf_disable(vrf_lookup_by_id(RED_ID));
	zebra_settle();
	check_way("the VRF of a tenant without an L3VNI goes", BLUE_ID, BLUE_TABLE, WAY_PREFIX,
		  "inactive");
	zebra_vrf_device_table(vrf_lookup_by_id(RED_ID), RED_TABLE);
	zebra_settle();
	check_way("the VRF of a tenant without an L3VNI is back", BLUE_ID, BLUE_TABLE, WAY_PREFIX,
		  "by vx-blue");
}

/* Whether zebra has a route for the kernel in a table that no VRF has */
static bool table_route_sent(uint32_t table)
{
	struct route_table *rt = zebra_vrf_lookup_table_with_table_id(AFI_IP, SAFI_UNICAST,
								      VRF_DEFAULT, table);
	struct route_node *rn;
	struct prefix p;
	bool sent;

	str2prefix(WAY_PREFIX, &p);
	rn = rt ? route_node_lookup(rt, &p) : NULL;
	assert(rn);
	sent = rib_dest_from_rnode(rn)->selected_fib;
	route_unlock_node(rn);
	return sent;
}

/*
 * The VRF that a table belongs to lends its device to the routes in it. A
 * table that gets another VRF has its routes decided again, as a route that
 * comes afterwards is.
 */
static void way_table_moves(const char *device)
{
	red_borrows();

	way_add(BLUE_ID, LATE_TABLE, ZEBRA_FLAG_TABLEID, RED_ID);
	check_way("a table of BLUE's", BLUE_ID, LATE_TABLE, WAY_PREFIX, "by vx-blue");
	vrf_device("LATE", LATE_ID, LATE_TABLE);
	check_way("a VRF without an L3VNI takes the table", LATE_ID, LATE_TABLE, WAY_PREFIX,
		  "inactive");
	way_add(LATE_ID, LATE_TABLE, ZEBRA_FLAG_TABLEID, RED_ID);
	check_way("a route that comes behind it", LATE_ID, LATE_TABLE, WAY_PREFIX, "inactive");

	way_add(BLUE_ID, BLUE_TABLE, ZEBRA_FLAG_TABLEID, RED_ID);
	check_way("the table of BLUE", BLUE_ID, BLUE_TABLE, WAY_PREFIX, "by vx-blue");
	vrf_disable(vrf_lookup_by_id(BLUE_ID));
	check("way out: the VRF of the table goes, nothing is written in front of the decision",
	      table_route_sent(BLUE_TABLE) ? "written" : "it waits", "it waits");
	zebra_settle();
	check_way("the VRF of the table goes, the default one has it", VRF_DEFAULT, BLUE_TABLE,
		  WAY_PREFIX, "inactive");
}

/*
 * A device that comes starts a walk over the routes that have no way out. One
 * that waits for its tenant is left alone, also with the mark that a next hop
 * of another kind sets for the whole route.
 */
static void check_device_comes(const char *name, bool marked)
{
	struct route_entry *re;
	struct route_node *rn;
	char title[128];
	struct prefix p;

	str2prefix(P1, &p);
	rn = route_node_lookup(red_table(), &p);
	assert(rn);
	if (marked)
		RNODE_FOREACH_RE (rn, re)
			SET_FLAG(re->status, ROUTE_ENTRY_NO_WAY);
	rib_update_table(red_table(), RIB_UPDATE_KERNEL, ZEBRA_ROUTE_KERNEL);
	snprintfrr(title, sizeof(title), "way out: %s", name);
	check(title, zrouter.mq->size ? "decided again" : "left alone", "left alone");
	if (marked)
		RNODE_FOREACH_RE (rn, re)
			UNSET_FLAG(re->status, ROUTE_ENTRY_NO_WAY);
	route_unlock_node(rn);
	queue_settle();
}

/*
 * BLUE goes and its table stays, with a route in it that RED's name is on. The
 * default VRF has the table then, and lends its own device to it.
 */
static void way_table_given_back(const char *device)
{
	struct interface *svi = svi_new("svi-def", VRF_DEFAULT, DEF_VLAN);

	(void)vxlan_new("vx-red", false, RED_L3VNI, RED_VLAN);
	(void)vxlan_new("vx-def", true, DEF_L3VNI, DEF_VLAN);
	svi_up(red_svi, true);
	svi_up(svi, true);
	declare_json("{\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"shared\",\"frr-services:l3vpn\":{\"domain\":[{\"name\":\"dc\",\"evpn\":{\"l3vni\":4005}}]}}," TENANT_JSON(
		"RED",
		"4001") "],\"frr-services:services\":{\"domain\":[{\"name\":\"dc\",\"underlay-vrf\":\"default\",\"transport\":{\"vxlan\":{}}}]}}");
	zebra_settle();
	queue_settle();
	assert(is_l3vni_oper_up(zl3vni_lookup(DEF_L3VNI)));
	assert(is_l3vni_oper_up(zl3vni_lookup(RED_L3VNI)));

	way_add(BLUE_ID, BLUE_TABLE, ZEBRA_FLAG_TABLEID, RED_ID);
	check_way("the VRF of the table has no device", BLUE_ID, BLUE_TABLE, WAY_PREFIX,
		  "inactive");
	vrf_disable(vrf_lookup_by_id(BLUE_ID));
	zebra_settle();
	check_way("the default VRF has the table and lends its device", VRF_DEFAULT, BLUE_TABLE,
		  WAY_PREFIX, "by vx-def");
}

/* zebra has bgpd's routes of RED, and bgpd says nothing: they leave by the SVI that RED has now */
static void way_svi_replaced(const char *device)
{
	struct interface *svi;

	(void)vxlan_new("vx-l3", false, RED_L3VNI, RED_VLAN);
	svi_up(red_svi, true);
	declare_red();
	route_add(P1, RMAC_A, 0);
	check_way("the tenant's SVI", RED_ID, RED_TABLE, P1, "by svi-l3");
	svi_up(red_svi, false);
	check_way("the tenant's SVI is down", RED_ID, RED_TABLE, P1, "inactive");
	check_device_comes("a device comes that the route does not wait for", false);
	check_device_comes("and another next hop of the route waits for a device", true);
	svi = svi_new("svi-new", RED_ID, RED_VLAN);
	svi_up(svi, true);
	zebra_settle();
	assert(zl3vni_lookup(RED_L3VNI)->binding->svi_if == svi);
	check_way("the tenant has another SVI", RED_ID, RED_TABLE, P1, "by svi-new");

	/* the interface is there for this moment alone, no look at the instance has run */
	assert(!zrouter.mq->size);
	zevpn_interface_ends(svi, false);
	check("way out: the SVI ends, its routes are asked for at once",
	      zrouter.mq->size ? "asked for" : "nothing asked for", "asked for");
}

/* An L3VNI goes and bgpd says nothing: nobody lends its tenant a device */
static void way_l3vni_goes(const char *device)
{
	(void)two_devices();
	declare_red_and_blue();
	assert(is_l3vni_oper_up(zl3vni_lookup(RED_L3VNI)));
	assert(is_l3vni_oper_up(zl3vni_lookup(BLUE_L3VNI)));
	way_add(BLUE_ID, BLUE_TABLE, 0, RED_ID);
	check_way("the L3VNI that the route names", BLUE_ID, BLUE_TABLE, WAY_PREFIX, "by vx-red");
	declare_blue();
	check_way("the L3VNI that the route names goes", BLUE_ID, BLUE_TABLE, WAY_PREFIX,
		  "inactive");

	/* the next hop names no L3VNI, the tenant has one still, which is down */
	red_is_bare = true;
	svi_up(red_svi, false);
	declare_red_and_blue();
	assert(!is_l3vni_oper_up(zl3vni_lookup(RED_L3VNI)));
	way_add(BLUE_ID, BLUE_TABLE, 0, RED_ID);
	check_way("the tenant has an L3VNI that the route does not name", BLUE_ID, BLUE_TABLE,
		  WAY_PREFIX, "inactive");
	declare_blue();
	check_way("it goes without having been up", BLUE_ID, BLUE_TABLE, WAY_PREFIX, "inactive");
}

/* An L3VNI goes whose device a route only took */
static void way_lender_goes(const char *device)
{
	red_borrows();

	/* neither the table nor the tenant is BLUE's */
	way_add_vni(RED_ID, RED_TABLE, 0, RED_ID, BLUE_L3VNI);
	check_way("the L3VNI of a downstream VNI", RED_ID, RED_TABLE, WAY_PREFIX, "by vx-blue");
	declare_red();
	queue_settle();
	check_way("the L3VNI of a downstream VNI goes", RED_ID, RED_TABLE, WAY_PREFIX, "inactive");
}

/* How many next hops the L3VNI vni of RED holds */
static void check_holds(const char *device, const char *name, vni_t vni, const char *want)
{
	struct zebra_l3vni *l3 = zl3vni_lookup(vni);
	char title[128], got[64] = "no L3VNI";

	if (l3)
		snprintfrr(got, sizeof(got), "%zu next hops", zebra_neigh_db_count(l3->nh_table));
	snprintfrr(title, sizeof(title), "%s: %s", device, name);
	check(title, got, want);
}

/*
 * The holds of a tenant's routes are those of the RIB, whenever its L3VNI came:
 * behind the routes, and after it was gone. A route of the VNI that the tenant
 * had before holds nothing in the L3VNI that it has now.
 */
static void way_tenant_back(const char *device)
{
	struct interface *vx = vxlan_new("vx-l3", is_svd(device), RED_L3VNI, RED_VLAN);
	struct zebra_vxlan_vni carried = { .vni = NEW_VNI, .access_vlan = RED_VLAN };
	struct hash *vnis;

	svi_up(red_svi, true);
	declare_blue();
	route_add(P1, RMAC_A, 0);
	declare_red();
	zebra_settle();
	queue_settle();
	check_next_hop(device, "a route from before its L3VNI", ONE(RMAC_A));
	route_add(P1, RMAC_A, 0);
	check_next_hop(device, "it is replaced behind its L3VNI", ONE(RMAC_A));

	declare_blue();
	check_holds(device, "the tenant has no L3VNI", RED_L3VNI, "no L3VNI");
	declare_red();
	zebra_settle();
	queue_settle();
	check_next_hop(device, "the tenant has its L3VNI again", ONE(RMAC_A));

	/* bgpd's route names 4001 */
	declare_tenants(TENANT_JSON("RED", "4003"));
	if (is_svd(device)) {
		vnis = zebra_vxlan_vni_table_create();
		(void)hash_get(vnis, &carried, zebra_vxlan_vni_alloc);
		zebra_vxlan_if_vni_table_add_update(vx, vnis);
		device_looked_at(vx);
		zebra_settle();
	}
	route_look(P1, RMAC_A);
	check_holds(device, "a route of the VNI before", NEW_VNI, "0 next hops");
}

/*
 * What bgpd says of a segment's next hop goes with the tenant, whether zebra
 * took it already or it waits: bgpd says all again to a tenant that is back.
 */
static void segment_tenant_back(const char *device)
{
	(void)vxlan_new("vx-l3", is_svd(device), RED_L3VNI, RED_VLAN);
	svi_up(red_svi, true);
	declare_red();
	zebra_settle();
	queue_settle();

	segment_next_hop(true);
	check_holds(device, "a segment's next hop", RED_L3VNI, "1 next hops");
	red_goes_and_comes();
	queue_settle();
	check_holds(device, "a segment's next hop, the tenant goes and is back", RED_L3VNI,
		    "0 next hops");

	segment_next_hop_waits(true);
	red_goes_and_comes();
	queue_settle();
	check_holds(device, "a segment's next hop that waited over it", RED_L3VNI, "0 next hops");

	segment_next_hop(true);
	check_holds(device, "a segment's next hop, said behind it", RED_L3VNI, "1 next hops");

	/* a withdrawal of the tenant before is none of what bgpd said since */
	segment_next_hop_waits(false);
	red_goes_and_comes();
	segment_next_hop(true);
	check_holds(device, "a segment's next hop, withdrawn in front of it", RED_L3VNI,
		    "1 next hops");
}

/* who said a host's route: bgpd's session, one that ended, or none, the kernel had it */
enum sayer { SAYS_NOW, SAID_BEFORE, SAID_BY_NONE, SAYERS };

static const char *const sayer_names[SAYERS] = {
	[SAYS_NOW] = "of the session",
	[SAID_BEFORE] = "of one that ended",
	[SAID_BY_NONE] = "of none",
};

/* where a host's route goes to: 0 and NULL are what the leaf that withdraws the host has */
struct host_hop {
	const char *leaf;
	bool in_blue;
	vni_t vni;
	const char *rmac;
	uint64_t weight;
};

static struct interface *blue_svi;

/* the next hop of a host's route, IPv6 has the leaf's address as a mapped one */
static struct nexthop *host_nexthop(int family, const struct host_hop *hop)
{
	struct nexthop *nh =
		evpn_nexthop(hop->leaf ? hop->leaf : VTEP, hop->in_blue ? blue_svi : red_svi,
			     hop->in_blue ? BLUE_ID : RED_ID, hop->rmac ? hop->rmac : RMAC_A);
	struct in_addr ip = nh->gate.ipv4;
	mpls_label_t label;
	vni_t vni;

	if (family == AF_INET6) {
		nh->type = NEXTHOP_TYPE_IPV6_IFINDEX;
		ipv4_to_ipv4_mapped_ipv6(&nh->gate.ipv6, ip);
	}
	/* a VNI that is its tenant's own is no downstream one */
	vni = hop->vni ? hop->vni : RED_L3VNI;
	if (vni != nh->named_own.vni) {
		vni2label(vni, &label);
		nexthop_add_labels(nh, ZEBRA_LSP_EVPN, 1, &label);
	}
	if (hop->weight)
		nh->weight = hop->weight;
	return nh;
}

/* the same as the kernel says it: a gateway on a device, nothing of EVPN */
static struct nexthop *host_nexthop_of_kernel(int family, const struct host_hop *hop)
{
	struct nexthop *nh = host_nexthop(family, hop);

	if (hop->vni && !hop->in_blue)
		nh->ifindex = if_lookup_by_name("vx-red", VRF_DEFAULT)->ifindex;
	nexthop_del_labels(nh);
	UNSET_FLAG(nh->flags, NEXTHOP_FLAG_EVPN | NEXTHOP_FLAG_EVPN_NAMED);
	memset(&nh->rmac, 0, sizeof(nh->rmac));
	nh->named_vrf_id = VRF_DEFAULT;
	nh->named_own = evpn_wire_id_vni(0);
	nh->weight = 1;
	return nh;
}

/* the route of a host in RED, as the session said it or the kernel has it */
static void host_said(struct prefix *p, uint32_t session, const struct host_hop *hop,
		      const struct host_hop *second)
{
	struct nexthop *(*nexthop)(int family, const struct host_hop *hop) =
		session == RIB_SESSION_KERNEL ? host_nexthop_of_kernel : host_nexthop;
	struct route_entry *re = zebra_rib_route_entry_new(RED_ID, ZEBRA_ROUTE_BGP, 0,
							   ZEBRA_FLAG_EVPN_ROUTE, 0, RED_TABLE, 0,
							   0, 200, 0);
	struct nexthop_group *ng = nexthop_group_new();

	re->session = session;
	nexthop_group_add_sorted(ng, nexthop(p->family, hop));
	if (second)
		nexthop_group_add_sorted(ng, nexthop(p->family, second));
	rib_add_multipath(family2afi(p->family), SAFI_UNICAST, p, NULL, re, ng, false, true);
	queue_settle();
}

/* bgpd's session withdraws the host's route, and names the leaf it is about, or none */
static void host_withdrawn(struct zserv *bgpd, const struct prefix *p, const struct host_hop *leaf)
{
	struct stream_fifo *fifo = stream_fifo_new();
	struct stream *s = stream_new(ZEBRA_MAX_PACKET_SIZ);
	struct nexthop *nh = NULL;
	struct zapi_route api;

	zapi_route_init(&api);
	api.vrf_id = RED_ID;
	api.type = ZEBRA_ROUTE_BGP;
	api.safi = SAFI_UNICAST;
	api.prefix = *p;
	if (leaf) {
		nh = host_nexthop(p->family, leaf);
		SET_FLAG(api.message, ZAPI_MESSAGE_NEXTHOP);
		api.nexthop_num = 1;
		zapi_nexthop_from_nexthop(&api.nexthops[0], nh);
		/* not copied by it, bgpd sets them by itself: the VNI is in the name */
		api.nexthops[0].rmac = nh->rmac;
		api.nexthops[0].ifindex = 0;
		SET_FLAG(api.nexthops[0].flags, ZAPI_NEXTHOP_FLAG_EVPN_NAMED);
		api.nexthops[0].evpn.own = nh->named_own;
		api.nexthops[0].evpn.target =
			nh->nh_label ? evpn_wire_id_vni(label2vni(&nh->nh_label->label[0]))
				     : nh->named_own;
		UNSET_FLAG(api.nexthops[0].flags, ZAPI_NEXTHOP_FLAG_LABEL);
		api.nexthops[0].label_num = 0;
	}
	assert(zapi_route_encode(ZEBRA_ROUTE_DELETE, s, &api) >= 0);
	stream_fifo_push(fifo, s);
	zserv_handle_commands(bgpd, fifo);
	stream_fifo_free(fifo);
	if (nh)
		nexthop_free(nh);
	queue_settle();
}

static bool host_there(const struct prefix *p)
{
	struct route_table *table = zebra_vrf_lookup_table_with_table_id(family2afi(p->family),
									 SAFI_UNICAST, RED_ID,
									 RED_TABLE);
	struct route_node *rn = route_node_lookup(table, p);
	struct route_entry *re;
	bool there = false;

	if (!rn)
		return false;
	RNODE_FOREACH_RE (rn, re)
		there = there || !CHECK_FLAG(re->status, ROUTE_ENTRY_REMOVED);
	route_unlock_node(rn);
	return there;
}

/*
 * A leaf withdraws a host. What bgpd's session said goes, whatever leaf it
 * names: that is its word about its own route. What an ended session left, or
 * the kernel, goes if it has one next hop and that is the leaf's: one address
 * can be a leaf in two tenants, or have another VNI or router MAC. The kernel
 * tells those two of no route: one on the tenant's SVI has the tenant's VNI, one
 * with another VNI is on the VXLAN device. Without a leaf the route is meant,
 * whose ever it is.
 */
/* the lines that say why a client's next hops are refused */
static unsigned int unnamed_told;

static void unnamed_log(struct zlog_target *zt, struct zlog_msg *msgs[], size_t nmsgs)
{
	static const char want[] = "without the L3 instance";
	const char *text;
	size_t len;

	for (size_t i = 0; i < nmsgs; i++) {
		text = zlog_msg_text(msgs[i], &len);
		if (memmem(text, len, want, strlen(want)))
			unnamed_told++;
	}
}

static struct zlog_target unnamed_target = { .prio_min = LOG_DEBUG, .logfn = unnamed_log };

/* bgpd's route to a host whose next hop has a VNI: of EVPN or not, in a label or in its name */
static void host_sent(const struct prefix *p, bool evpn, bool named)
{
	struct nexthop *nh = host_nexthop(p->family, &(struct host_hop){ .vni = BLUE_L3VNI });
	struct stream_fifo *fifo = stream_fifo_new();
	struct stream *s = stream_new(ZEBRA_MAX_PACKET_SIZ);
	struct zapi_nexthop *hop;
	struct zapi_route api;

	if (!evpn)
		UNSET_FLAG(nh->flags, NEXTHOP_FLAG_EVPN);
	zapi_route_init(&api);
	api.vrf_id = RED_ID;
	api.type = ZEBRA_ROUTE_BGP;
	api.safi = SAFI_UNICAST;
	api.prefix = *p;
	SET_FLAG(api.message, ZAPI_MESSAGE_NEXTHOP);
	api.nexthop_num = 1;
	hop = &api.nexthops[0];
	zapi_nexthop_from_nexthop(hop, nh);
	hop->rmac = nh->rmac;
	if (named) {
		hop->ifindex = 0;
		SET_FLAG(hop->flags, ZAPI_NEXTHOP_FLAG_EVPN_NAMED);
		hop->evpn.own = nh->named_own;
		hop->evpn.target = evpn_wire_id_vni(BLUE_L3VNI);
		UNSET_FLAG(hop->flags, ZAPI_NEXTHOP_FLAG_LABEL);
		hop->label_num = 0;
	}
	assert(zapi_route_encode(ZEBRA_ROUTE_ADD, s, &api) >= 0);
	stream_fifo_push(fifo, s);
	zserv_handle_commands(zserv_find_client(ZEBRA_ROUTE_BGP, 0), fifo);
	stream_fifo_free(fifo);
	nexthop_free(nh);
	queue_settle();
}

/*
 * A client that puts the VNI of an EVPN next hop into a label and names no L3
 * instance is refused, and that is said once. A VNI in the label of a next hop
 * that is not EVPN's goes by the interface that it has.
 */
static void unnamed_hosts(const char *device)
{
	static const struct {
		const char *name;
		bool evpn, named, there;
	} said[] = {
		{ "with a label and without a name", true, false, false },
		{ "with a name", true, true, true },
		{ "with a name and not of EVPN", false, true, false },
		{ "not of EVPN, with a VNI as its label", false, false, true },
	};
	static const char *const hosts[] = { "10.9.0.1/32", "fd00:9::1/128" };
	char title[160], told[32];

	(void)vxlan_new("vx-red", is_svd(device), RED_L3VNI, RED_VLAN);
	declare_red();
	svi_up(red_svi, true);
	zlog_target_replace(NULL, &unnamed_target);
	for (unsigned int i = 0; i < array_size(said); i++)
		for (unsigned int f = 0; f < array_size(hosts); f++) {
			struct prefix p;

			str2prefix(hosts[f], &p);
			host_sent(&p, said[i].evpn, said[i].named);
			snprintfrr(title, sizeof(title), "way out: %s next hop %s",
				   f ? "IPv6" : "IPv4", said[i].name);
			check(title, host_there(&p) ? "a route" : "refused",
			      said[i].there ? "a route" : "refused");
			host_withdrawn(zserv_find_client(ZEBRA_ROUTE_BGP, 0), &p, NULL);
		}
	snprintfrr(told, sizeof(told), "%u lines", unnamed_told);
	check("way out: the reason is said once for the client", told, "1 lines");
}

static void withdrawn_hosts(const char *device)
{
	static const struct host_hop its = {}, other = { .leaf = "192.0.2.12" },
				     in_blue = { .in_blue = true, .vni = BLUE_L3VNI },
				     other_vni = { .vni = BLUE_L3VNI },
				     other_rmac = { .rmac = RMAC_B }, weighted = { .weight = 9 };
	static const struct {
		const char *name;
		const struct host_hop *hop, *second, *named;
		bool stays, kernel_stays;
	} cases[] = {
		{ "on the leaf that withdraws it", &its, NULL, &its, false, false },
		{ "on another leaf", &its, NULL, &other, true, true },
		{ "on the leaf that withdraws it and another one", &its, &other, &its, true, true },
		{ "on that leaf in another tenant", &in_blue, NULL, &its, true, true },
		{ "on that leaf by another VNI", &its, NULL, &other_vni, true, true },
		{ "on that leaf by the VNI of another tenant", &other_vni, NULL, &its, true, true },
		{ "on that leaf by the other VNI it names", &other_vni, NULL, &other_vni, false,
		  true },
		{ "on that leaf with another router MAC", &other_rmac, NULL, &its, true, false },
		{ "on that leaf with a weight", &weighted, NULL, &its, false, false },
		{ "with no leaf named", &its, NULL, NULL, false, false },
	};
	static const char *const hosts[] = { "10.9.0.1/32", "fd00:9::1/128" };
	struct zserv *bgpd = zserv_find_client(ZEBRA_ROUTE_BGP, 0);
	struct interface *vx = vxlan_new("vx-red", is_svd(device), RED_L3VNI, RED_VLAN);
	char title[160];

	declare_red();
	svi_up(red_svi, true);
	blue_svi = svi_new("svi-blue", BLUE_ID, BLUE_VLAN);
	svi_up(blue_svi, true);
	vxlan_up(vx, true);
	bgpd->number += 2;
	for (unsigned int f = 0; f < array_size(hosts); f++)
		for (enum sayer sayer = 0; sayer < SAYERS; sayer++)
			for (unsigned int i = 0; i < array_size(cases); i++) {
				bool stays = sayer == SAID_BEFORE    ? cases[i].stays
					     : sayer == SAID_BY_NONE ? cases[i].kernel_stays
								     : false;
				bool said;
				struct prefix p;

				str2prefix(hosts[f], &p);
				host_said(&p,
					  sayer == SAYS_NOW	 ? bgpd->number
					  : sayer == SAID_BEFORE ? bgpd->number - 1
								 : RIB_SESSION_KERNEL,
					  cases[i].hop, cases[i].second);
				said = host_there(&p);
				host_withdrawn(bgpd, &p, cases[i].named);
				snprintfrr(title, sizeof(title), "%s: %s host route %s, %s", device,
					   f ? "IPv6" : "IPv4", sayer_names[sayer], cases[i].name);
				check(title,
				      !said	       ? "never there"
				      : host_there(&p) ? "stays"
						       : "goes",
				      stays ? "stays" : "goes");
				host_withdrawn(bgpd, &p, NULL);
			}
}

/* The devices of one run stay: each kind runs in a child of its own. */
static void in_child(const char *device, void (*cases)(const char *device), const char *what)
{
	char title[128];
	int status = 0;
	pid_t pid;

	fflush(NULL);
	pid = fork_alone();
	assert(pid >= 0);
	if (!pid) {
		cases(device);
		fflush(NULL);
		/* a status of its own for failed cases: a sanitizer's end has 1 */
		_exit(failed ? 3 : 0);
	}
	waitpid(pid, &status, 0);
	if (!WIFEXITED(status) || WEXITSTATUS(status))
		failed = 1;
	snprintfrr(title, sizeof(title), "%s: the cases%s ran to their end", device, what);
	check(title, WIFEXITED(status) && WEXITSTATUS(status) != 1 ? "ended" : "died", "ended");
}

static int no_results(struct dplane_ctx_list_head *ctxs)
{
	return 0;
}

/* the router advertisement wheel an interface's down stops, never run */
static unsigned int ra_key(const void *arg)
{
	return 0;
}

static void ra_run(void *arg)
{
}

/* zebra's modules with its callbacks, as zebra/main.c has them */
static const struct frr_yang_module_info *const modules[] = { ZEBRA_YANG_MODULES };

int main(int argc, char **argv)
{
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
	dplane_ctx_q_init(&asked);
	zrouter.ra_wheel = wheel_init(zrouter.master, 1000, 1, ra_key, ra_run, NULL);
	zebra_rib_init();
	zebra_pbr_init();
	zebra_tc_init();
	/* no wait before a run, and none for the dataplane, whose thread does not run */
	zrouter.ribq->spec.hold = 0;
	dplane_set_in_queue_limit(UINT32_MAX, true);
	zrouter.nhgs = hash_create_size(8, zebra_nhg_hash_key, zebra_nhg_hash_equal, "groups");
	zrouter.nhgs_id = hash_create_size(8, zebra_nhg_id_key, zebra_nhg_hash_id_equal,
					   "groups by id");
	zebra_vxlan_init();
	zebra_neigh_init();
	devices_make();
	bgpd_connect();
	zebra_vxlan_evpn_declared_set(false, VRF_DEFAULT_NAME);
	zrouter.mgmt_config_ready = true;

	in_child(OWN_DEVICE, rows, "");
	in_child(SVD, rows, "");
	in_child(SVD_DOWNSTREAM, rows, "");
	in_child(OWN_DEVICE, rmac_rows, " of a router MAC");
	in_child(SVD, rmac_rows, " of a router MAC");
	in_child(SVD, downstream_rows, " of a downstream VNI");
	in_child(OWN_DEVICE, rmac_sweeps, " of a sweep");
	in_child(SVD, rmac_sweeps, " of a sweep");
	in_child(OWN_DEVICE, kept_groups, " of a leaf");
	in_child(SVD, kept_groups, " of a leaf");
	in_child(OWN_DEVICE, ending_groups, " of a group that ends");
	in_child("told", told_groups, " of a group that is told");
	in_child(OWN_DEVICE, left_groups, " of a leaf that leaves");
	in_child(SVD, left_groups, " of a leaf that leaves");
	in_child(OWN_DEVICE, used_groups, " of a group in use");
	in_child(SVD, used_groups, " of a group in use");
	in_child(OWN_DEVICE, exchange_costs, " of what an exchange costs");
	in_child(SVD, exchange_costs, " of what an exchange costs");
	in_child(OWN_DEVICE, exchange_pairs, " of two events");
	in_child(SVD, exchange_pairs, " of two events");
	in_child(OWN_DEVICE, rmac_sweep_forms, " of two forms");
	in_child(SVD, rmac_sweep_forms, " of two forms");
	in_child(OWN_DEVICE, rmac_no_vlan, " of no VLAN");
	in_child(SVD, rmac_no_vlan, " of no VLAN");
	in_child(OWN_DEVICE, rmac_reads, " of a read");
	in_child(SVD, rmac_reads, " of a read");
	in_child(OWN_DEVICE, down_rows, " of a down");
	in_child(SVD, down_rows, " of a down");
	in_child("two devices", device_rows, "");
	in_child(OWN_DEVICE, table_rows, " of a table");
	in_child(SVD, table_rows, " of a table");
	in_child("way out", way_leaked, " of a leaked route");
	in_child("way out", way_consumer, " of a tenant without an L3VNI");
	in_child("way out", way_consumer_l3vni, " of a tenant that gets an L3VNI");
	in_child("way out", way_vrf_goes, " of a VRF that goes");
	in_child("way out", way_table_moves, " of a table that moves");
	in_child("way out", way_table_given_back, " of a table that is given back");
	in_child("way out", way_svi_replaced, " of an SVI that is replaced");
	in_child("way out", way_l3vni_goes, " of an L3VNI that goes");
	in_child("way out", way_lender_goes, " of a lender that goes");
	in_child("way out", unnamed_hosts, " of a next hop without a name");
	in_child(OWN_DEVICE, way_tenant_back, " of a tenant that is back");
	in_child(SVD, way_tenant_back, " of a tenant that is back");
	in_child(OWN_DEVICE, segment_tenant_back, " of a segment's tenant");
	in_child(SVD, segment_tenant_back, " of a segment's tenant");
	in_child(OWN_DEVICE, withdrawn_hosts, " of a withdrawn host");
	in_child(SVD, withdrawn_hosts, " of a withdrawn host");

	/* the dataplane's provider and the requests it queued stay: no thread runs it */
	_exit(failed);
}
