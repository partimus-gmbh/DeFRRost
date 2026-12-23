// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which devices zebra asks when an event is about one bridge: the VXLAN
 * devices that are ports of that bridge, whatever became of the ports and
 * the bridges before, and as many with two hundred bridges as with one.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/rtnetlink.h>

#include "lib/command.h"
#include "lib/frrevent.h"
#include "lib/printfrr.h"
#include "lib/privs.h"
#include "lib/wheel.h"

#include "zebra/interface.h"
#include "zebra/rib.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_l2.h"
#include "zebra/zebra_l2_bridge_if.h"
#include "zebra/zebra_mpls.h"
#include "zebra/zebra_neigh.h"
#include "zebra/zebra_ns.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zebra_vxlan_if.h"
#include "zebra/zebra_vxlan_private.h"
#include "zebra/zserv.h"

#include "tests/zebra/test_zebra_l2_ports.h"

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

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* The devices a lookup asked whether they are operative, while asking is on: none is */
static bool asking;
static const struct interface *asked[512];
static unsigned int nr_asked;

bool __wrap_if_is_operative(const struct interface *ifp)
{
	if (!asking)
		return __real_if_is_operative(ifp);
	assert(nr_asked < array_size(asked));
	asked[nr_asked++] = ifp;
	return false;
}

static void ask(bool on)
{
	asking = on;
	if (on)
		nr_asked = 0;
}

static struct interface *dev_new(const char *name, enum zebra_iftype type, ifindex_t ifindex)
{
	struct interface *ifp = if_get_by_name(name, VRF_DEFAULT, VRF_DEFAULT_NAME);
	struct zebra_if *zif = ifp->info;

	if_set_index(ifp, ifindex);
	zebra_ns_link_ifp(zebra_ns_get(), ifp);
	zif->zif_type = type;
	SET_FLAG(ifp->status, ZEBRA_INTERFACE_ACTIVE);
	return ifp;
}

/* a VXLAN device, or one the kernel has again: its interface may be retained */
static struct interface *port_new(const char *name, ifindex_t ifindex, vni_t vni)
{
	struct interface *vx = dev_new(name, ZEBRA_IF_VXLAN, ifindex);
	struct zebra_if *zif = vx->info;

	zif->zif_slave_type = ZEBRA_IF_SLAVE_BRIDGE;
	zif->l2info.vxl.vni_info.iftype = ZEBRA_VXLAN_IF_VNI;
	zif->l2info.vxl.vni_info.vni.vni = vni;
	return vx;
}

/* a bridge that is not VLAN-aware */
static struct interface *bridge_new(const char *name, ifindex_t ifindex)
{
	struct zebra_l2info_bridge info = {};
	struct interface *br = dev_new(name, ZEBRA_IF_BRIDGE, ifindex);

	zebra_l2_bridge_if_add(br);
	zebra_l2_bridge_add_update(br, &info);
	return br;
}

#define BRIDGES 2
#define PORTS	2

static struct interface *bridges[BRIDGES], *ports[PORTS];
static const char *const bridge_names[BRIDGES] = { "brA", "brB" };
static const char *const port_names[PORTS] = { "vx1", "vx2" };

enum port_event { JOIN_A, JOIN_B, LEAVE, RESET, ENDED, PORT_EVENTS };
#define EVENTS (PORTS * PORT_EVENTS + BRIDGES)

static void port_event(unsigned int i, enum port_event ev)
{
	static ifindex_t next_index = 100;

	switch (ev) {
	case JOIN_A:
	case JOIN_B:
		zebra_l2if_update_bridge_slave(ports[i], 10 + ev, ZEBRA_BRIDGE_NO_ACTION);
		break;
	case LEAVE:
		zebra_l2if_update_bridge_slave(ports[i], IFINDEX_INTERNAL, ZEBRA_BRIDGE_NO_ACTION);
		break;
	case RESET:
		/* the kernel's device goes, the configured interface stays */
		ports[i]->configured = true;
		if_delete_update(&ports[i]);
		ports[i] = port_new(port_names[i], next_index++, 1000 + i);
		break;
	case ENDED:
		if_delete(&ports[i]);
		ports[i] = port_new(port_names[i], next_index++, 1000 + i);
		break;
	case PORT_EVENTS:
		break;
	}
}

static void event_run(unsigned int ev)
{
	unsigned int b = ev - PORTS * PORT_EVENTS;

	if (ev < PORTS * PORT_EVENTS) {
		port_event(ev / PORT_EVENTS, ev % PORT_EVENTS);
	} else if (bridges[b]) {
		zebra_l2_bridge_del(bridges[b]);
		if_delete(&bridges[b]);
		bridges[b] = NULL;
	} else {
		bridges[b] = bridge_new(bridge_names[b], 10 + b);
	}
}

/* Every bridge asks each of its ports once and no other device, no port points to an ended one. */
static bool asks_its_ports(void)
{
	unsigned int b, i, n, linked = 0, pointers = 0;
	bool ok = true;

	for (i = 0; i < PORTS; i++)
		pointers += !!((struct zebra_if *)ports[i]->info)->brslave_info.br_if;

	for (b = 0; b < BRIDGES; b++) {
		if (!bridges[b])
			continue;
		ask(true);
		zebra_evpn_from_svi(bridges[b], bridges[b]);
		ask(false);
		for (i = 0, n = 0; i < PORTS; i++) {
			struct zebra_if *zif = ports[i]->info;

			if (zif->brslave_info.br_if != bridges[b])
				continue;
			linked++;
			ok = ok && n < nr_asked &&
			     (asked[0] == ports[i] || (nr_asked > 1 && asked[1] == ports[i]));
			n++;
		}
		ok = ok && n == nr_asked;
	}
	return ok && linked == pointers;
}

static void every_sequence(void)
{
	unsigned int seq, i, n = 0, bad = 0;

	for (i = 0; i < BRIDGES; i++)
		bridges[i] = bridge_new(bridge_names[i], 10 + i);
	for (i = 0; i < PORTS; i++)
		ports[i] = port_new(port_names[i], 20 + i, 1000 + i);

	/* each goes on from where the one before ended */
	for (seq = 0; seq < EVENTS * EVENTS * EVENTS; seq++) {
		unsigned int evs[] = { seq / (EVENTS * EVENTS), seq / EVENTS % EVENTS,
				       seq % EVENTS };

		for (i = 0; i < array_size(evs); i++) {
			event_run(evs[i]);
			n++;
			if (asks_its_ports())
				continue;
			if (!bad++)
				printf("  first at event %u of %u %u %u: %u asked\n", i, evs[0],
				       evs[1], evs[2], nr_asked);
		}
	}
	printf("  %u events, %u with another answer\n", n, bad);
	check("ports: a bridge asks its own ports, after every sequence of three events", !bad);

	for (i = 0; i < PORTS; i++)
		if_delete(&ports[i]);
	for (i = 0; i < BRIDGES; i++)
		if (bridges[i])
			if_delete(&bridges[i]);
}

/* What one event about the last of n bridges asks */
static void cost_with(unsigned int n, unsigned int *neigh, unsigned int *mac)
{
	struct ethaddr addr = { .octet = { 2, 0, 0, 0, 0, 1 } };
	struct interface *br = NULL, *vx;
	struct ipaddr ip = {};
	char name[IFNAMSIZ];
	unsigned int i;

	SET_IPADDR_V4(&ip);
	inet_pton(AF_INET, "192.0.2.7", &ip.ipaddr_v4);
	for (i = 0; i < n; i++) {
		snprintfrr(name, sizeof(name), "br%u", i);
		br = bridge_new(name, 1000 + i);
		snprintfrr(name, sizeof(name), "vx%u", i);
		vx = port_new(name, 2000 + i, 5000 + i);
		zebra_l2if_update_bridge_slave(vx, br->ifindex, ZEBRA_BRIDGE_NO_ACTION);
	}

	ask(true);
	zebra_vxlan_handle_kernel_neigh_del(br, br, &ip);
	*neigh = nr_asked;
	ask(true);
	zebra_vxlan_local_mac_del(br, br, &addr, 0);
	*mac = nr_asked;
	ask(false);

	for (i = 0; i < n; i++) {
		snprintfrr(name, sizeof(name), "vx%u", i);
		vx = if_lookup_by_name(name, VRF_DEFAULT);
		if_delete(&vx);
		snprintfrr(name, sizeof(name), "br%u", i);
		br = if_lookup_by_name(name, VRF_DEFAULT);
		if_delete(&br);
	}
}

static void with_200_bridges(void)
{
	unsigned int neigh1, mac1, neigh, mac;

	cost_with(1, &neigh1, &mac1);
	cost_with(200, &neigh, &mac);
	printf("  asked for a neighbor's end: %u with one bridge, %u with 200\n", neigh1, neigh);
	printf("  asked for a MAC's end: %u with one bridge, %u with 200\n", mac1, mac);
	check("cost: the end of a neighbor asks as many devices with 200 bridges as with one",
	      neigh1 && neigh == neigh1);
	check("cost: the end of a MAC asks as many devices with 200 bridges as with one",
	      mac1 && mac == mac1);
}

static int no_results(struct dplane_ctx_list_head *ctxs)
{
	return 0;
}

static unsigned int ra_key(const void *arg)
{
	return 0;
}

static void ra_run(void *arg)
{
}

static struct zebra_vrf zvrf_default;

static void default_vrf(void)
{
	struct vrf *def = vrf_get(VRF_DEFAULT, VRF_DEFAULT_NAME);

	zvrf_default.vrf = def;
	def->info = &zvrf_default;
	zvrf_default.label[AFI_IP] = zvrf_default.label[AFI_IP6] = MPLS_LABEL_NONE;
	zebra_mpls_init_tables(&zvrf_default);
	zebra_vxlan_init_tables(&zvrf_default);
	vrf_enable(def);
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	zrouter.master = event_master_create("test");
	zserv_client_list_init(&zrouter.client_list);
	zserv_stale_client_list_init(&zrouter.stale_client_list);
	cmd_init(1);
	zebra_if_init();
	zebra_dplane_init(no_results);
	zrouter.ra_wheel = wheel_init(zrouter.master, 1000, 1, ra_key, ra_run, NULL);
	zebra_rib_init();
	zebra_evpn_init();
	zebra_vxlan_init();
	zebra_neigh_init();
	default_vrf();
	zebra_vty_init();

	with_200_bridges();
	every_sequence();

	printf("end.\n");
	/* the dataplane's provider and the requests it queued stay: no thread runs it */
	_exit(failed);
}
