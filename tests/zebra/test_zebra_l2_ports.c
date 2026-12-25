// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which devices zebra asks when an event is about one bridge: the VXLAN
 * devices that are ports of that bridge, whatever became of the ports and
 * the bridges before, and as many with two hundred bridges as with one. And
 * which broadcast domains a port is in: those of its VLANs in its bridge.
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
#include "zebra/zebra_evpn_fdb_wire.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_l2.h"
#include "zebra/zebra_l2_bridge_if.h"
#include "zebra/zebra_mpls.h"
#include "zebra/zebra_neigh.h"
#include "zebra/zebra_ns.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan.h"

#include "tests/zebra/test_evpn_fdb_answer.h"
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

/* the devices whose VNIs were looked through */
static unsigned int nr_walked;

__typeof__(zebra_vxlan_if_vni_iterate) __real_zebra_vxlan_if_vni_iterate;
__typeof__(zebra_vxlan_if_vni_iterate) __wrap_zebra_vxlan_if_vni_iterate;

void __wrap_zebra_vxlan_if_vni_iterate(struct zebra_if *zif,
				       int (*func)(struct zebra_if *, struct zebra_vxlan_vni *,
						   void *),
				       void *arg)
{
	nr_walked++;
	__real_zebra_vxlan_if_vni_iterate(zif, func, arg);
}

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
	zebra_vxlan_if_vni_written(zif, &zif->l2info.vxl.vni_info.vni);
	return vx;
}

/* a bridge that is not VLAN-aware */
static struct interface *bridge_new(const char *name, ifindex_t ifindex)
{
	struct zebra_l2info_bridge info = {};
	struct interface *br = dev_new(name, ZEBRA_IF_BRIDGE, ifindex);

	device_told(br);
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
		zebra_l2if_update_bridge_slave(ports[i], 10 + ev);
		break;
	case LEAVE:
		zebra_l2if_update_bridge_slave(ports[i], IFINDEX_INTERNAL);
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

static int port_asked(struct interface *port, void *arg)
{
	assert(nr_asked < array_size(asked));
	asked[nr_asked++] = port;
	return ZNS_WALK_CONTINUE;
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
		nr_asked = 0;
		zebra_l2_bridge_port_walk(bridges[b], port_asked, NULL);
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

#define VLAN 10
#define VNI  1000

/* a bond with the VLAN, or without it, and a VXLAN device that maps it to VNI */
static struct interface *bond, *vxlan;
static bool bond_has_vlan;

enum member_event {
	BOND_TO_A,
	BOND_TO_B,
	BOND_OVER_TO_A,
	BOND_OVER_TO_B,
	BOND_OUT,
	BOND_VLAN,
	VXLAN_TO_A,
	VXLAN_TO_B,
	VXLAN_OUT,
	BRIDGE_A,
	BRIDGE_B,
	MEMBER_EVENTS
};

/* The kernel takes a port out of the one bridge before it puts it into another */
static void port_to(struct interface *ifp, ifindex_t bridge)
{
	zebra_l2if_update_bridge_slave(ifp, IFINDEX_INTERNAL);
	if (bridge != IFINDEX_INTERNAL)
		zebra_l2if_update_bridge_slave(ifp, bridge);
}

/*
 * Its VLANs were those of the port in that bridge, also when the messages about
 * their end are missing. In the next one it has what the kernel says there, and
 * that can be nothing. The message between two bridges that zebra knows can be
 * missing too.
 */
static void bond_to(ifindex_t bridge, bool over)
{
	ifindex_t was = ((struct zebra_if *)bond->info)->brslave_info.bridge_ifindex;

	if (over && bridges[bridge - 10])
		zebra_l2if_update_bridge_slave(bond, bridge);
	else
		port_to(bond, bridge);
	if (was != IFINDEX_INTERNAL && (!over || was != bridge || !bridges[bridge - 10]))
		bond_has_vlan = false;
}

/* The VLANs go first, and are told behind the bridge */
static void vxlan_to(ifindex_t bridge)
{
	zebra_l2_vxlanif_update_access_vlan(vxlan, 0);
	port_to(vxlan, bridge);
	if (bridge != IFINDEX_INTERNAL)
		zebra_l2_vxlanif_update_access_vlan(vxlan, VLAN);
}

static void bond_vlan_told(bool has)
{
	struct zebra_if *zif = bond->info;
	bitfield_t old = bf_copy(zif->vlan_bitmap);

	bond_has_vlan = has;
	if (has)
		zebra_vlan_bitmap_compute(bond, VLAN, VLAN);
	else
		bf_release_index(zif->vlan_bitmap, VLAN);
	zebra_vlan_mbr_re_eval(bond, old);
	bf_free(old);
}

static void member_event(enum member_event ev)
{
	switch (ev) {
	case BOND_TO_A:
	case BOND_TO_B:
		bond_to(10 + ev - BOND_TO_A, false);
		break;
	case BOND_OVER_TO_A:
	case BOND_OVER_TO_B:
		bond_to(10 + ev - BOND_OVER_TO_A, true);
		break;
	case BOND_OUT:
		bond_to(IFINDEX_INTERNAL, false);
		break;
	case BOND_VLAN:
		bond_vlan_told(!bond_has_vlan);
		break;
	case VXLAN_TO_A:
	case VXLAN_TO_B:
		vxlan_to(10 + ev - VXLAN_TO_A);
		break;
	case VXLAN_OUT:
		vxlan_to(IFINDEX_INTERNAL);
		break;
	case BRIDGE_A:
	case BRIDGE_B:
		event_run(PORTS * PORT_EVENTS + ev - BRIDGE_A);
		break;
	case MEMBER_EVENTS:
		break;
	}
}

/* The domain of the VLAN in every bridge has its ports, and one that ended has none. */
static bool domains_have_their_ports(void)
{
	struct zebra_if *bond_zif = bond->info;
	bool ok = !!bf_test_index(bond_zif->vlan_bitmap, VLAN) == bond_has_vlan;

	for (unsigned int b = 0; b < BRIDGES; b++) {
		struct zebra_evpn_access_bd *bd = zebra_evpn_acc_vl_find_index(VLAN, 10 + b);
		bool member = bd && listnode_lookup(bd->mbr_zifs, bond_zif);
		bool there = !!bridges[b];

		ok = ok &&
		     member == (there && bond_has_vlan &&
				bond_zif->brslave_info.bridge_ifindex == 10 + (ifindex_t)b) &&
		     !!bd == member;
	}
	return ok;
}

static void every_membership(void)
{
	unsigned int seq, i, n = 0, bad = 0;

	for (i = 0; i < BRIDGES; i++)
		bridges[i] = bridge_new(bridge_names[i], 10 + i);
	vxlan = port_new("vx1", 20, VNI);
	bond = dev_new("bond1", ZEBRA_IF_BOND, 21);
	((struct zebra_if *)bond->info)->zif_slave_type = ZEBRA_IF_SLAVE_BRIDGE;
	zebra_evpn_if_init(bond->info);

	/* each goes on from where the one before ended */
	for (seq = 0; seq < MEMBER_EVENTS * MEMBER_EVENTS * MEMBER_EVENTS; seq++) {
		unsigned int evs[] = { seq / (MEMBER_EVENTS * MEMBER_EVENTS),
				       seq / MEMBER_EVENTS % MEMBER_EVENTS, seq % MEMBER_EVENTS };

		for (i = 0; i < array_size(evs); i++) {
			member_event(evs[i]);
			n++;
			if (domains_have_their_ports())
				continue;
			if (!bad++)
				printf("  first at event %u of %u %u %u\n", i, evs[0], evs[1],
				       evs[2]);
		}
	}
	printf("  %u events, %u with other members\n", n, bad);
	check("ports: a port is in the domains of its bridge, after every sequence of three events",
	      !bad);

	if_delete(&bond);
	if_delete(&vxlan);
	for (i = 0; i < BRIDGES; i++)
		if (bridges[i])
			if_delete(&bridges[i]);
}

/* What one event about the last of n bridges asks */
static void cost_with(unsigned int n, unsigned int *neigh, unsigned int *mac)
{
	struct ethaddr addr = { .octet = { 2, 0, 0, 0, 0, 1 } };
	struct interface *br = NULL, *vx;
	struct zfdb_br_about about;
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
		zebra_l2if_update_bridge_slave(vx, br->ifindex);
	}

	ask(true);
	nr_walked = 0;
	neigh_row_gone(br, &ip);
	*neigh = nr_asked + nr_walked;
	ask(false);
	nr_walked = 0;
	about = zfdb_br_about(br, 0, &addr);
	zebra_vxlan_local_mac_del(&about);
	*mac = nr_walked;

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
	      neigh == neigh1);
	check("cost: the end of a MAC asks as many devices with 200 bridges as with one",
	      mac == mac1);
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
	every_membership();

	printf("end.\n");
	/* the dataplane's provider and the requests it queued stay: no thread runs it */
	_exit(failed);
}
