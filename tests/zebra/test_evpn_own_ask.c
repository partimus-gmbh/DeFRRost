// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Who is asked again when a device's MAC changes: the routes of the bridge
 * domains that it is about, whatever number of others there is. All of zebra but
 * its main().
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <time.h>

#include <linux/if.h>
#include <linux/rtnetlink.h>

#include "lib/command.h"
#include "lib/debug.h"
#include "lib/frrevent.h"
#include "lib/if.h"
#include "lib/lib_vty.h"
#include "lib/memory.h"
#include "lib/northbound.h"
#include "lib/printfrr.h"
#include "lib/privs.h"
#include "lib/vrf.h"
#include "lib/vty.h"

#include "tests/zebra/test_evpn_l3_place.h"
#include "zebra/debug.h"
#include "zebra/interface.h"
#include "zebra/rib.h"
#include "zebra/table_manager.h"
#include "zebra/zebra_backend.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_adapter_dev.h"
#include "zebra/zebra_evpn_domain.h"
#include "zebra/zebra_evpn_fdb_wire.h"
#include "zebra/zebra_evpn_mac.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_evpn_own_wire.h"
#include "zebra/zebra_evpn_rcv.h"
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

__typeof__(dplane_tagged_enqueue) __wrap_dplane_tagged_enqueue;
__typeof__(zebra_evpn_vni_admitted) __wrap_zebra_evpn_vni_admitted;

/* what the kernel is asked for is no matter here */
void __wrap_dplane_tagged_enqueue(struct zebra_dplane_ctx **ctx)
{
	dplane_ctx_fini(ctx);
}

bool __wrap_zebra_evpn_vni_admitted(vni_t vni)
{
	return true;
}

static int no_results(struct dplane_ctx_list_head *ctxs)
{
	return 0;
}

static int failed;

static void result(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* a bridge domain for each VLAN from 1 on, with its SVI and a macvlan on that */
#define DOMAINS 1000
/* for one event, and for one of each domain together, in microseconds of the processor */
#define SOON 100000

static struct interface *br, *svi[DOMAINS + 1], *macvlan[DOMAINS + 1];
static struct zebra_evpn *domain[DOMAINS + 1];

static void work_done(struct event *event)
{
	*(bool *)EVENT_ARG(event) = true;
}

static void work(void)
{
	struct event *t = NULL;
	struct event event;
	bool done = false;

	event_add_event(zrouter.master, work_done, &done, 0, &t);
	while (!done && event_fetch(zrouter.master, &event))
		event_call(&event);
}

static int64_t cpu_us(void)
{
	struct timespec now;

	clock_gettime(CLOCK_THREAD_CPUTIME_ID, &now);
	return now.tv_sec * 1000000LL + now.tv_nsec / 1000;
}

static struct ethaddr mac_of(int kind, int i)
{
	return (struct ethaddr){ { 2, kind, 0, 0, i >> 8, i & 0xff } };
}

static void has_mac(struct interface *ifp, struct ethaddr mac)
{
	memcpy(ifp->hw_addr, &mac, ETH_ALEN);
	ifp->hw_addr_len = ETH_ALEN;
	zevpn_own_look(ifp->ifindex);
}

static struct interface *dev_new(const char *kind, int i, enum zebra_iftype type)
{
	static ifindex_t next_index = 100;
	char name[IFNAMSIZ];
	struct interface *ifp;
	struct zebra_if *zif;

	snprintfrr(name, sizeof(name), "%s%d", kind, i);
	ifp = if_get_by_name(name, VRF_DEFAULT, VRF_DEFAULT_NAME);
	zif = ifp->info;
	if_set_index(ifp, next_index++);
	zebra_ns_link_ifp(zebra_ns_get(), ifp);
	zif->zif_type = type;
	SET_FLAG(ifp->status, ZEBRA_INTERFACE_ACTIVE);
	ifp->flags = IFF_UP | IFF_RUNNING | IFF_LOWER_UP;
	return ifp;
}

/* Only its record hears it */
static void kernel_says(struct interface *ifp)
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

static void port_of(struct interface *ifp, struct interface *bridge)
{
	struct zebra_if *zif = ifp->info;

	zif->zif_slave_type = bridge ? ZEBRA_IF_SLAVE_BRIDGE : ZEBRA_IF_SLAVE_NONE;
	zif->brslave_info.bridge_ifindex = bridge ? bridge->ifindex : IFINDEX_INTERNAL;
	zebra_l2_port_bridge_set(zif, bridge);
}

static void filters(bool on)
{
	((struct zebra_if *)br->info)->l2info.br.bridge.vlan_aware = on;
	zevpn_own_look(br->ifindex);
}

static struct interface *upper_new(const char *kind, int i, enum zebra_iftype type,
				   struct interface *lower)
{
	struct interface *ifp = dev_new(kind, i, type);
	struct zebra_if *zif = ifp->info;

	zif->link_ifindex = lower->ifindex;
	if (type == ZEBRA_IF_VLAN)
		zif->l2info.vl.vid = i;
	return ifp;
}

static struct interface *vxlan_new(int vlan)
{
	struct interface *ifp = dev_new("vx", vlan, ZEBRA_IF_VXLAN);
	struct zebra_vxlan_vni_info *info = &((struct zebra_if *)ifp->info)->l2info.vxl.vni_info;

	info->iftype = ZEBRA_VXLAN_IF_VNI;
	info->vni.vni = 10000 + vlan;
	info->vni.access_vlan = vlan;
	port_of(ifp, br);
	kernel_says(ifp);
	return ifp;
}

static void domains_make(void)
{
	br = dev_new("br", 0, ZEBRA_IF_BRIDGE);
	zebra_l2_bridge_if_add(br);
	kernel_says(br);
	filters(true);
	for (int i = 1; i <= DOMAINS; i++) {
		struct interface *vxlan = vxlan_new(i);

		domain[i] = zebra_evpn_add(10000 + i);
		l2_on_vxlan(domain[i], vxlan);
		svi[i] = upper_new("svi", i, ZEBRA_IF_VLAN, br);
		has_mac(svi[i], mac_of(1, i));
		macvlan[i] = upper_new("mv", i, ZEBRA_IF_MACVLAN, svi[i]);
		has_mac(macvlan[i], mac_of(2, 1));
	}
	work();
}

static void cost(void)
{
	int64_t start, took;

	filters(false);
	start = cpu_us();
	work();
	took = cpu_us() - start;
	printf("  the bridge stops to filter: %" PRId64 " us\n", took);
	result("1,000 MACs are in every VLAN now: one short event", took < SOON);

	filters(true);
	start = cpu_us();
	work();
	took = cpu_us() - start;
	printf("  the bridge filters: %" PRId64 " us\n", took);
	result("each is in its own VLAN again: one short event", took < SOON);

	start = cpu_us();
	for (int i = 1; i <= DOMAINS; i++) {
		has_mac(macvlan[i], mac_of(2, 2));
		work();
	}
	took = cpu_us() - start;
	printf("  1,000 devices, one behind the other: %" PRId64 " us\n", took);
	result("1,000 events of one VLAN each: short together", took < SOON);
}

/* ---- who is asked ---- */

static uint32_t refused(int i)
{
	return domain[i]->rcv.refused[ZEBRA_EVPN_RCV_DEVICE_MAC];
}

static bool installed(int i, struct ethaddr mac)
{
	const struct zebra_mac *zmac = zebra_evpn_mac_lookup(domain[i], &mac);

	return zmac && CHECK_FLAG(zebra_evpn_mac_flags(zmac), ZEBRA_MAC_REMOTE);
}

static void route(int i, struct ethaddr mac)
{
	struct ipaddr peer = { .ipa_type = IPADDR_V4, .ipaddr_v4.s_addr = htonl(0x0a000007) };
	static uint32_t sequence;

	zebra_evpn_rcv_remote_add(domain[i], &mac, NULL, 0, 0, ++sequence, &peer, zero_esi, &peer,
				  1);
}

/* The row of a MAC in the bridge, whose answer is out: a look at it is written down then */
static const struct zfdb_br_obj *row(int vlan, struct ethaddr mac)
{
	const struct zfdb_key key = {
		.ifindex = br->ifindex,
		.incarnation = zevpn_dev_live_incarnation(br->ifindex),
		.vlan = vlan,
		.mac = mac,
	};

	return zfdb_br_table_find(zfdb_br_table(), &key);
}

/* A device takes the MAC and gives it up again: no route changes, but its row can be let in now */
static void row_looks(struct interface *port)
{
	const struct ethaddr one = mac_of(4, 1), every = mac_of(4, 2), none = mac_of(4, 3);

	for (int i = 7; i <= 8; i++) {
		route(i, one);
		route(i, every);
		route(i, none);
	}
	work();
	result("the rows are asked for, and nothing has changed since",
	       row(7, one)->state == ZFDB_OUT && !row(7, one)->changed && !row(8, one)->changed &&
		       !row(7, every)->changed && !row(8, every)->changed &&
		       !row(7, none)->changed);
	has_mac(svi[7], one);
	has_mac(svi[7], mac_of(1, 7));
	work();
	result("a device was in one VLAN: its row there is looked at",
	       row(7, one)->changed && !row(8, one)->changed);
	has_mac(port, every);
	port_of(port, br);
	port_of(port, NULL);
	work();
	result("a port was there: the row in each VLAN is looked at",
	       row(7, every)->changed && row(8, every)->changed);
	result("no other row is", !row(7, none)->changed && !row(8, one)->changed);
}

/* A device that goes without a message of its own: another one has its name, or zebra lets go of it */
static void devices_go(void)
{
	const struct ethaddr first = mac_of(5, 1), second = mac_of(5, 2);

	route(9, first);
	route(9, second);
	has_mac(svi[9], first);
	has_mac(macvlan[9], second);
	work();
	result("one event, two routes of an instance are refused",
	       refused(9) == 2 && !installed(9, first) && !installed(9, second));
	if_delete_update(&macvlan[9]);
	work();
	result("a device goes: the route is in", installed(9, second) && !installed(9, first));
	if_delete(&svi[9]);
	work();
	result("zebra lets go of a device: the route is in", installed(9, first));
}

static void who(void)
{
	const struct ethaddr mac = mac_of(3, 1), other = mac_of(3, 2);
	struct interface *port = dev_new("port", 1, ZEBRA_IF_OTHER);
	struct zebra_if *vxlan;

	/* the third has more routes than there are notes */
	for (int i = 1; i <= 3; i++)
		route(i, mac);
	for (int i = 10; i < 20; i++)
		route(3, mac_of(3, i));
	result("no device has the MAC",
	       installed(1, mac) && installed(2, mac) && installed(3, mac));

	has_mac(svi[1], mac);
	work();
	result("the SVI takes it: its own bridge domain refuses the route",
	       refused(1) == 1 && !installed(1, mac));
	result("no other one does", !refused(2) && !refused(3) && installed(2, mac));
	has_mac(svi[3], mac);
	work();
	result("the same with more routes than notes", refused(3) == 1 && !installed(3, mac));
	has_mac(svi[1], mac_of(1, 1));
	has_mac(svi[3], mac_of(1, 3));
	work();
	result("the SVIs give it up: the routes are in", installed(1, mac) && installed(3, mac));

	has_mac(port, mac);
	port_of(port, br);
	work();
	result("a port takes it: each bridge domain refuses its route",
	       refused(1) == 2 && refused(2) == 1 && refused(3) == 2 && !installed(2, mac));
	port_of(port, NULL);
	work();
	result("the port goes: the routes are in",
	       installed(1, mac) && installed(2, mac) && installed(3, mac));

	/* no device changes, the instance goes where one is */
	has_mac(svi[5], other);
	route(2, other);
	work();
	result("a MAC of another bridge domain", installed(2, other));
	vxlan = domain[2]->binding->vxlan_if->info;
	vxlan->l2info.vxl.vni_info.vni.access_vlan = 5;
	l2_on_vxlan(domain[2], domain[2]->binding->vxlan_if);
	work();
	result("the instance comes to its VLAN and refuses the route",
	       refused(2) == 2 && !installed(2, other));
	has_mac(svi[5], mac_of(1, 5));
	work();
	result("the device there gives it up: the instance is asked at its new place",
	       installed(2, other));

	/* the note and the move wait for the event when the instance ends */
	vxlan->l2info.vxl.vni_info.vni.access_vlan = 6;
	l2_on_vxlan(domain[2], domain[2]->binding->vxlan_if);
	has_mac(svi[6], other);
	zebra_evpn_rcv_flush(domain[2]);
	zebra_evpn_del(domain[2]);
	work();
	has_mac(svi[6], mac_of(1, 6));
	work();
	result("an instance that ended is asked nothing", !zebra_evpn_lookup(10002));

	row_looks(port);
	devices_go();
}

static const struct frr_yang_module_info *const modules[] = { ZEBRA_YANG_MODULES };

int main(int argc, char **argv)
{
	struct zebra_vrf *zvrf;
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

	domains_make();
	cost();
	who();

	printf("end.\n");
	/* the dataplane's provider and what it queued stay: no thread runs it */
	_exit(failed);
}
