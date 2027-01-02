// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What zebra does with an L3 instance when a message about one of its
 * devices or a request of bgpd is through: what it tells bgpd, in order, and
 * where the kernel has the router MAC and the next hop of a route. Every
 * change comes the way the kernel or bgpd tells it, no handler is called by
 * name.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <sys/wait.h>
#include <linux/if.h>
#include <linux/rtnetlink.h>

#include "lib/buffer.h"
#include "lib/command.h"
#include "lib/debug.h"
#include "lib/frrevent.h"
#include "lib/json.h"
#include "lib/lib_vty.h"
#include "lib/memory.h"
#include "lib/monotime.h"
#include "lib/northbound.h"
#include "lib/printfrr.h"
#include "lib/privs.h"
#include "lib/wheel.h"

#include "zebra/interface.h"
#include "zebra/rib.h"
#include "zebra/table_manager.h"
#include "zebra/zebra_backend.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_adapter.h"
#include "zebra/zebra_evpn_fdb_wire.h"
#include "zebra/zebra_evpn_l2.h"
#include "zebra/zebra_evpn_l3_bind.h"
#include "zebra/zebra_evpn_mh.h"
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
#include "zebra/zebra_evpn_vxlan.h"
#include "zebra/zserv.h"
#include "zebra/zebra_ptm.h"
#include "zebra/zebra_dplane.h"

#include "tests/zebra/test_evpn_fdb_answer.h"
#include "tests/zebra/test_zebra_evpn_bgpd.h"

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

static void check(const char *name, const char *got, const char *want)
{
	bool ok = strmatch(got, want);

	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok) {
		fprintf(stderr, "%s\n  got:  %s\n  want: %s\n", name, got, want);
		failed = 1;
	}
}

#define RED_ID	  10
#define BLUE_ID	  20
#define L3VNI	  4001
#define OTHER_L3  4002
#define BR	  100
#define SVI	  101
#define VX	  102
#define VX2	  103
#define SVI2	  104
#define VX_AGAIN  105
#define LOWER	  106
#define ABOVE	  107
#define STRANGER  108
/* from here on, and below 256: devices of others */
#define CROWD	  110
#define VLAN	  99
#define OTHER_VID 98
#define VTEP	  "192.0.2.2"

/* What zebra told bgpd since the last start_over(), joined by "; " */
static char done[1024];

static PRINTFRR(1, 2) void did(const char *fmt, ...)
{
	size_t n = strlen(done);
	va_list ap;

	if (n)
		n += snprintfrr(done + n, sizeof(done) - n, "; ");
	va_start(ap, fmt);
	vsnprintfrr(done + n, sizeof(done) - n, fmt, ap);
	va_end(ap);
}

/* How many next hops the instance had when bgpd was told of its end */
static unsigned int hops_at_end;

static void told(const struct sent *m)
{
	const struct zebra_l3vni *zl3vni = zl3vni_lookup(m->vni);

	if (m->command == ZEBRA_L3VNI_DEL)
		hops_at_end = zebra_neigh_db_count(zl3vni->nh_table);

	if (m->command == ZEBRA_L3VNI_ADD)
		did("add %u on %s", m->vni, zl3vni->binding->svi_if->name);
	else if (m->command == ZEBRA_L3VNI_DEL)
		did("del %u", m->vni);
	else if (m->command == ZEBRA_EVPN_REPLAY_DONE)
		did("done");
}

/*
 * What the kernel has of the route: the VLANs in which the bridge has its
 * router MAC behind a VXLAN device, and the devices with its next hop
 */
static bool mac_in[IF_VLAN_BITMAP_MAX];
static bool br_filters;
static ifindex_t hops[8];

static struct dplane_ctx_list_head asked;

__typeof__(dplane_tagged_enqueue) __real_dplane_tagged_enqueue;
__typeof__(dplane_tagged_enqueue) __wrap_dplane_tagged_enqueue;
__typeof__(dplane_rem_neigh_add) __wrap_dplane_rem_neigh_add;
__typeof__(dplane_rem_neigh_delete) __wrap_dplane_rem_neigh_delete;

static void hop_off(ifindex_t index)
{
	for (size_t i = 0; i < array_size(hops); i++)
		if (hops[i] == index)
			hops[i] = 0;
}

static void hop_on(ifindex_t index)
{
	size_t at = 0;

	hop_off(index);
	while (hops[at])
		at++;
	hops[at] = index;
}

void __wrap_dplane_tagged_enqueue(struct zebra_dplane_ctx **ctx)
{
	const struct dplane_neigh_set *neigh;
	const struct dplane_fdb_br *row;

	if (!fdb_asked(*ctx)) {
		__real_dplane_tagged_enqueue(ctx);
		return;
	}
	if (dplane_ctx_get_op(*ctx) == DPLANE_OP_FDB_BR_SET) {
		row = dplane_ctx_get_fdb_br(*ctx);
		mac_in[row->key.vlan] = row->op.wish.want == ZFDB_BR_NET;
	} else if (dplane_ctx_get_op(*ctx) == DPLANE_OP_NEIGH_SET) {
		neigh = dplane_ctx_get_neigh_set(*ctx);
		if (neigh_has_row(&neigh->wish))
			hop_on(neigh->key.ifindex);
		else
			hop_off(neigh->key.ifindex);
	}
	dplane_ctx_enqueue_tail(&asked, *ctx);
	*ctx = NULL;
}

enum zebra_dplane_result __wrap_dplane_rem_neigh_add(const struct interface *ifp,
						     const struct ipaddr *ip,
						     const struct ethaddr *mac, uint32_t flags,
						     bool was_static)
{
	hop_on(ifp->ifindex);
	return ZEBRA_DPLANE_REQUEST_QUEUED;
}

enum zebra_dplane_result __wrap_dplane_rem_neigh_delete(const struct interface *ifp,
							const struct ipaddr *ip)
{
	hop_off(ifp->ifindex);
	return ZEBRA_DPLANE_REQUEST_QUEUED;
}

/* How often zebra has decided where RED's L3VNI stands */
static unsigned int looks;

__typeof__(zevpn_l3_decide) __real_zevpn_l3_decide;
__typeof__(zevpn_l3_decide) __wrap_zevpn_l3_decide;

struct zevpn_l3_place __wrap_zevpn_l3_decide(const struct zevpn_l3_facts *facts)
{
	if (facts->tenant && facts->tenant->vrf_id == RED_ID)
		looks++;
	return __real_zevpn_l3_decide(facts);
}

/* How often zebra went on to the next one of a sorted table, the interfaces are one */
static unsigned int steps;

__typeof__(typed_rb_next) __real_typed_rb_next, __wrap_typed_rb_next;

struct typed_rb_entry *__wrap_typed_rb_next(const struct typed_rb_entry *entry)
{
	steps++;
	return __real_typed_rb_next(entry);
}

/* zebra runs until nothing is due, the kernel takes each row it is asked for */
static void settle(void)
{
	struct zebra_dplane_ctx *ctx;

	zebra_settle();
	while ((ctx = dplane_ctx_dequeue(&asked))) {
		fdb_answer(&ctx);
		zebra_settle();
	}
}

static void start_over(void)
{
	settle();
	done[0] = '\0';
	looks = 0;
}

static void check_told(const char *name, const char *want)
{
	settle();
	check(name, *done ? done : "nothing", want);
}

/*
 * "99 svi": the VLANs of the router MAC, then the next hop's devices by index,
 * "-" for none. A row without a VLAN is left out while the bridge filters: it
 * stays, and no frame finds it.
 */
static void check_rows(const char *name, const char *want)
{
	struct interface *ifp;
	char got[128] = "";
	size_t n = 0;

	settle();
	for (vlanid_t vlan = br_filters ? 1 : 0; vlan < IF_VLAN_BITMAP_MAX; vlan++)
		if (mac_in[vlan])
			n += snprintfrr(got + n, sizeof(got) - n, "%s%u", n ? "," : "", vlan);
	if (!n)
		n = strlcpy(got, "-", sizeof(got));
	strlcat(got, " ", sizeof(got));
	n = strlen(got);
	for (ifindex_t index = 1; index < 1000; index++)
		for (size_t i = 0; i < array_size(hops); i++) {
			if (hops[i] != index)
				continue;
			ifp = if_lookup_by_index_per_ns(zebra_ns_get(), index);
			strlcat(got, got[n] ? "," : "", sizeof(got));
			strlcat(got, ifp ? ifp->name : "gone", sizeof(got));
		}
	if (!got[n])
		strlcat(got, "-", sizeof(got));
	check(name, got, want);
}

/* A link message of the kernel */
struct says {
	const char *name;
	ifindex_t index;
	enum zebra_iftype kind;
	/* the bridge it is a port of, or its VRF */
	ifindex_t in;
	vrf_id_t vrf;
	/* of a VLAN device, and the lower link of a VXLAN device */
	ifindex_t link;
	vlanid_t vlan;
	/* of a bridge */
	bool filtering;
	/* of a VXLAN device: 0 on a single one */
	vni_t vni;
	/* the last byte of the MAC, 0: its index */
	uint8_t mac;
	/* its lower link is in another namespace */
	bool link_away;
	bool down;
};

/* the last byte of the MAC each device has */
static uint8_t mac_of[256];

/* The kernel drops a device's neighbors with its old MAC, and says so of an SVI's */
static void hops_drop(const struct says *s)
{
	struct interface *ifp = if_lookup_by_index_per_ns(zebra_ns_get(), s->index);
	bool had = false;
	struct ipaddr ip;

	for (size_t i = 0; i < array_size(hops); i++)
		had |= hops[i] == s->index;
	if (!had)
		return;
	hop_off(s->index);
	assert(str2ipaddr(VTEP, &ip) == 0);
	if (s->kind != ZEBRA_IF_VXLAN)
		neigh_row_gone(ifp, &ip);
}

static void says(const struct says *s)
{
	struct zebra_dplane_ctx *ctx = dplane_ctx_alloc();
	uint8_t mac[ETH_ALEN] = { 0x02, 0, 0, 0, 0, s->mac ? s->mac : s->index };
	struct zebra_l2info_bridge bridge = { .bridge.vlan_aware = s->filtering };
	struct zebra_l2info_vlan vlan = { .vid = s->vlan };
	struct zebra_l2info_vxlan vxlan = {
		.vni_info.iftype = s->vni ? ZEBRA_VXLAN_IF_VNI : ZEBRA_VXLAN_IF_SVD,
	};
	struct zevpn_link_facts f = {
		.mac_fact = ZEVPN_FACT_VALUE,
		.vlan_id = s->vlan,
		.vni = s->vni,
		.udp_port = 4789,
	};

	memcpy(&f.mac, mac, ETH_ALEN);
	if (mac_of[s->index] != mac[5])
		hops_drop(s);
	mac_of[s->index] = mac[5];
	dplane_ctx_set_op(ctx, DPLANE_OP_INTF_INSTALL);
	dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_QUEUED);
	dplane_ctx_set_ifname(ctx, s->name);
	dplane_ctx_set_ifindex(ctx, s->index);
	dplane_ctx_set_ifp_vrf_id(ctx, s->vrf);
	dplane_ctx_set_ifp_family(ctx, AF_UNSPEC);
	dplane_ctx_set_ifp_hw_addr(ctx, ETH_ALEN, mac);
	dplane_ctx_set_ifp_flags(ctx, s->down ? 0 : IFF_UP | IFF_RUNNING | IFF_LOWER_UP);
	dplane_ctx_set_ifp_master_ifindex(ctx, s->in ? s->in : (ifindex_t)s->vrf);
	dplane_ctx_set_ifp_zif_slave_type(ctx, s->in	? ZEBRA_IF_SLAVE_BRIDGE
					       : s->vrf ? ZEBRA_IF_SLAVE_VRF
							: ZEBRA_IF_SLAVE_NONE);
	dplane_ctx_set_ifp_bridge_ifindex(ctx, s->in);
	dplane_ctx_set_ifp_zif_type(ctx, s->kind);
	if (s->kind == ZEBRA_IF_BRIDGE) {
		br_filters = s->filtering;
		f.filtering = s->filtering ? ZEVPN_FILTERING_ON : ZEVPN_FILTERING_OFF;
		dplane_ctx_set_ifp_bridge_info(ctx, &bridge);
	} else if (s->kind == ZEBRA_IF_VLAN) {
		f.vlan_id_fact = ZEVPN_FACT_VALUE;
		dplane_ctx_set_ifp_vlan_info(ctx, &vlan);
		dplane_ctx_set_ifp_typed_link_read(ctx, true);
		dplane_ctx_set_ifp_link_ifindex(ctx, s->link);
	} else if (s->kind == ZEBRA_IF_VXLAN) {
		assert(str2ipaddr("192.0.2.1", &vxlan.vtep_ip) == 0);
		vxlan.ifindex_link = s->link;
		vxlan.vni_info.vni.vni = s->vni;
		f.vxlan_mode = s->vni ? ZEVPN_VXLAN_MODE_PER_VNI : ZEVPN_VXLAN_MODE_SINGLE;
		f.vni_fact = s->vni ? ZEVPN_FACT_VALUE : ZEVPN_FACT_NONE;
		f.source_fact = ZEVPN_FACT_VALUE;
		f.source = vxlan.vtep_ip;
		f.udp_port_fact = ZEVPN_FACT_VALUE;
		f.remote_fact = ZEVPN_FACT_NONE;
		dplane_ctx_set_ifp_vxlan_info(ctx, &vxlan);
		dplane_ctx_set_ifp_typed_link_read(ctx, true);
		dplane_ctx_set_ifp_link_other_ns(ctx, s->link_away);
	}
	dplane_ctx_set_ifp_link_facts(ctx, &f);
	zebra_if_dplane_result(ctx);
	dplane_ctx_fini(&ctx);
}

/* The interface is deleted, the kernel sets it down in front of that */
static void gone(const struct says *s)
{
	struct zebra_dplane_ctx *ctx = dplane_ctx_alloc();
	struct says last = *s;

	last.down = true;
	says(&last);
	dplane_ctx_set_op(ctx, DPLANE_OP_INTF_DELETE);
	dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_QUEUED);
	dplane_ctx_set_ifname(ctx, s->name);
	dplane_ctx_set_ifindex(ctx, s->index);
	dplane_ctx_set_ifp_family(ctx, AF_UNSPEC);
	zebra_if_dplane_result(ctx);
	dplane_ctx_fini(&ctx);
	hop_off(s->index);
	mac_of[s->index] = 0;
}

struct port_vlan {
	vlanid_t vlan;
	vni_t vni;
};

/*
 * The kernel has these VLANs on the port and tells them, all in one link
 * message of the bridge family. vni 0: the port's PVID.
 */
static void vlans_say(const struct says *port, const struct port_vlan *vlans, int count)
{
	struct zebra_dplane_ctx *ctx = dplane_ctx_alloc();
	struct zebra_dplane_bridge_vlan_info_array *bv;
	struct zebra_vxlan_vni_array *map;

	bv = XCALLOC(MTYPE_TMP, sizeof(*bv) + count * sizeof(bv->array[0]));
	map = XCALLOC(MTYPE_TMP, sizeof(*map) + count * sizeof(map->vnis[0]));
	for (int i = 0; i < count; i++) {
		bv->array[bv->count].vid = vlans[i].vlan;
		bv->array[bv->count++].flags = vlans[i].vni ? 0 : DPLANE_BRIDGE_VLAN_INFO_PVID;
		if (!vlans[i].vni)
			continue;
		map->vnis[map->count].vni = vlans[i].vni;
		map->vnis[map->count++].access_vlan = vlans[i].vlan;
	}
	dplane_ctx_set_op(ctx, DPLANE_OP_INTF_INSTALL);
	dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_QUEUED);
	dplane_ctx_set_ifname(ctx, port->name);
	dplane_ctx_set_ifindex(ctx, port->index);
	dplane_ctx_set_ifp_family(ctx, AF_BRIDGE);
	dplane_ctx_set_ifp_zif_type(ctx, port->kind);
	dplane_ctx_set_ifp_zif_slave_type(ctx, ZEBRA_IF_SLAVE_BRIDGE);
	dplane_ctx_set_ifp_master_ifindex(ctx, port->in);
	dplane_ctx_set_ifp_bridge_ifindex(ctx, port->in);
	dplane_ctx_set_ifp_flags(ctx, IFF_UP | IFF_RUNNING | IFF_LOWER_UP);
	dplane_ctx_set_ifp_bridge_vlan_info_array(ctx, bv);
	dplane_ctx_set_ifp_vxlan_vni_array(ctx, map);
	zebra_if_dplane_result(ctx);
	dplane_ctx_fini(&ctx);
}

/* The devices of RED's L3VNI, and what the cases change of them */
static struct says br = { "br", BR, ZEBRA_IF_BRIDGE, .vrf = RED_ID, .filtering = true };
static struct says svi = { "svi", SVI, ZEBRA_IF_VLAN, .vrf = RED_ID, .link = BR, .vlan = VLAN };
static struct says vx = { "vx", VX, ZEBRA_IF_VXLAN, .in = BR, .vni = L3VNI };
/* a second SVI: of the same VLAN with another VLAN protocol, or of another one */
static struct says svi2 = { "svi2", SVI2, ZEBRA_IF_VLAN, .vrf = RED_ID, .link = BR, .vlan = VLAN };

static void one_vlan(const struct says *port, vlanid_t vlan, vni_t vni)
{
	vlans_say(port, &(struct port_vlan){ .vlan = vlan, .vni = vni }, 1);
}

static bool up(vni_t vni)
{
	const struct zebra_l3vni *zl3vni = zl3vni_lookup(vni);

	return zl3vni && zl3vni_oper_up(zl3vni);
}

/* "Up" or the reason why it is down, as zebra shows it */
static const char *reason(vni_t vni)
{
	static char said[64];
	char cmd[64], *out;
	json_object *json, *value = NULL;
	struct vty *vty = vty_new();

	vty->type = VTY_TERM;
	vty->node = VIEW_NODE;
	snprintfrr(cmd, sizeof(cmd), "show evpn vni %u json", vni);
	assert(cmd_execute(vty, cmd, NULL, 0) == CMD_SUCCESS);
	out = buffer_getstr(vty->obuf);
	json = json_tokener_parse(out);
	XFREE(MTYPE_TMP, out);
	strlcpy(said, "none", sizeof(said));
	if (json && json_object_object_get_ex(json, "downReason", &value))
		strlcpy(said, json_object_get_string(value), sizeof(said));
	else if (json && json_object_object_get_ex(json, "state", &value))
		strlcpy(said, json_object_get_string(value), sizeof(said));
	json_object_put(json);
	vty_close(vty);
	return said;
}

static void serves(vni_t vni)
{
	settle();
	if (up(vni))
		return;
	printf("VNI %u does not serve: %s\n", vni, reason(vni));
	fflush(NULL);
	/* the case is over, and not well */
	_exit(1);
}

/* bgpd's session */
static struct zserv *bgpd;

static const struct ethaddr vtep_mac = { .octet = { 0x02, 0, 0, 0, 0x02, 0x0a } };

/* bgpd's route over VTEP: a next hop and its router MAC */
static void route(void)
{
	struct evpn_nh_holder holder = { .vrf_id = RED_ID, .table_id = 1010 };
	struct ipaddr vtep;

	assert(str2ipaddr(VTEP, &vtep) == 0);
	assert(str2prefix("203.0.113.0/24", &holder.p));
	zebra_vxlan_evpn_vrf_route_add(RED_ID, &vtep_mac, &vtep, &holder, bgpd->number);
}

/* RED's L3VNI is up on a device for one VNI, or on a single one, with a route */
static void red_is_up(bool single)
{
	if (single)
		vx.vni = 0;
	says(&br);
	says(&svi);
	says(&vx);
	one_vlan(&vx, VLAN, single ? L3VNI : 0);
	serves(L3VNI);
	route();
	start_over();
}

/* ------------------------------------------------------------------ */

static void message_without_change(void)
{
	red_is_up(false);
	says(&vx);
	check_told("again: the VXLAN device's message tells nothing", "nothing");
	start_over();
	says(&svi);
	check_told("again: nor the SVI's", "nothing");
	start_over();
	says(&br);
	check_told("again: nor the bridge's", "nothing");
	check_rows("again: the rows stay", "99 svi");
}

static void new_mac_of_svi(void)
{
	red_is_up(false);
	svi.mac = 0x77;
	says(&svi);
	check_told("MAC of the SVI: told once, no end", "add 4001 on svi");
	check_rows("MAC of the SVI: the next hop is written again", "99 svi");
}

/* the bridge is the SVI, and takes a MAC from a port that joins */
static void new_mac_of_bridge(void)
{
	br.filtering = false;
	says(&br);
	says(&vx);
	serves(L3VNI);
	route();
	start_over();
	br.mac = 0x01;
	says(&br);
	check_told("MAC of the bridge: told once, no end", "add 4001 on br");
	check_rows("MAC of the bridge: the next hop is written again", "0 br");
}

static void new_mac_of_single(void)
{
	red_is_up(true);
	check_rows("MAC of a single device: a next hop on it and on the SVI before", "99 svi,vx");
	vx.mac = 0x77;
	says(&vx);
	check_told("MAC of a single device: bgpd is told nothing", "nothing");
	check_rows("MAC of a single device: its next hop is written again", "99 svi,vx");
}

static void request_of_a_tenant(void)
{
	red_is_up(false);
	bgpd_ask_ipvrf("RED", L3VNI);
	/* what the handler did, before zebra gets to any other event */
	check("request: the L3VNI goes out in front of the end of the answer", done,
	      "add 4001 on svi; done");
}

static void filtering_switched(void)
{
	red_is_up(false);
	br.filtering = false;
	says(&br);
	check_told("filtering off: told once with the bridge as SVI, no end", "add 4001 on br");
	check_rows("filtering off: the rows are on the bridge", "0 br");
	start_over();
	br.filtering = true;
	says(&br);
	check_told("filtering on: told once with the VLAN device, no end", "add 4001 on svi");
	check_rows("filtering on: the rows are at the VLAN again", "99 svi");
}

static void single_without_filtering(void)
{
	red_is_up(true);
	br.filtering = false;
	says(&br);
	check_told("filtering off below a single device: the end is told", "del 4001");
	check("filtering off below a single device: no VLAN names the VNI", reason(L3VNI),
	      "no-vlan");
}

static void device_deleted(void)
{
	red_is_up(false);
	gone(&vx);
	check_told("device deleted: the end is told", "del 4001");
	check_rows("device deleted: no row is left", "- -");
	start_over();
	/* the kernel gives an index once */
	vx.index = VX_AGAIN;
	says(&vx);
	one_vlan(&vx, VLAN, 0);
	check_told("device made again: told again", "add 4001 on svi");
	check_rows("device made again: what the route holds is at it", "99 svi");
}

/* bgpd's route is in front of the device */
static void route_without_a_device(void)
{
	says(&br);
	says(&svi);
	settle();
	route();
	start_over();
	says(&vx);
	one_vlan(&vx, VLAN, 0);
	check_told("route before the device: told once it serves", "add 4001 on svi");
	check_rows("route before the device: its rows come with it", "99 svi");
}

static void moved_to_another_vlan(bool alone)
{
	red_is_up(false);
	svi2.vlan = OTHER_VID;
	says(&svi2);
	start_over();
	if (alone)
		bgpd_close(bgpd, true);
	one_vlan(&vx, OTHER_VID, 0);
	if (alone) {
		check_rows("other VLAN without bgpd: the rows follow", "98 svi2");
		return;
	}
	check_told("other VLAN: told once, no end", "add 4001 on svi2");
	check_rows("other VLAN: the rows follow", "98 svi2");
}

static void moved(void)
{
	moved_to_another_vlan(false);
}

static void moved_without_bgpd(void)
{
	moved_to_another_vlan(true);
}

static void svi_renamed(void)
{
	red_is_up(false);
	svi.name = "svi-new";
	says(&svi);
	check_told("SVI renamed: bgpd is told nothing", "nothing");
	check_rows("SVI renamed: the next hop is on it", "99 svi-new");
}

static void device_renamed(void)
{
	red_is_up(false);
	vx.name = "vx-new";
	says(&vx);
	one_vlan(&vx, VLAN, 0);
	check_told("device renamed: the end and the start are told", "del 4001; add 4001 on svi");
	check("device renamed: it serves on the device of the new name",
	      up(L3VNI) ? zl3vni_lookup(L3VNI)->binding->vxlan_if->name : reason(L3VNI), "vx-new");
	check_rows("device renamed: the rows are there", "99 svi");
}

static void link_in_another_namespace(void)
{
	red_is_up(false);
	vx.link_away = true;
	says(&vx);
	check_told("link in another namespace: the end is told", "del 4001");
	check("link in another namespace: that is the reason", reason(L3VNI),
	      "link-other-namespace");
	check("link in another namespace: no instance may have the device",
	      zebra_vxlan_vni_device(L3VNI, NULL) ? "it may" : "none", "none");
	start_over();
	vx.link_away = false;
	says(&vx);
	check_told("link in another namespace: it is back", "add 4001 on svi");
	check("link in another namespace: and the device may be had",
	      zebra_vxlan_vni_device(L3VNI, NULL) ? "it may" : "none", "it may");
}

static void ptm_fails_without_link_detection(void)
{
	struct interface *ifp;

	red_is_up(false);
	ifp = if_lookup_by_index_per_ns(zebra_ns_get(), VX);
	UNSET_FLAG(ifp->status, ZEBRA_INTERFACE_LINKDETECTION);
	ifp->ptm_enable = ZEBRA_IF_PTM_ENABLE_ON;
	ifp->ptm_status = ZEBRA_PTM_STATUS_DOWN;
	if_down(ifp);
	check_told("PTM without link detection: bgpd is told no end", "nothing");
	check("PTM without link detection: and it is shown as up", reason(L3VNI), "Up");
}

static void svi_of_another_tenant(void)
{
	struct zebra_l3vni *zl3vni;

	red_is_up(false);
	zl3vni = zl3vni_lookup(L3VNI);
	svi.vrf = BLUE_ID;
	says(&svi);
	settle();
	check("SVI of another tenant: down with that reason", reason(L3VNI), "vrf-mismatch");
	check("SVI of another tenant: the operator is warned of it",
	      zl3vni->misplaced_svi == SVI ? "yes" : "no", "yes");
	svi.vrf = RED_ID;
	says(&svi);
	settle();
	check("SVI of its tenant again: up, and the next misplaced one is warned of",
	      up(L3VNI) && zl3vni->misplaced_svi == IFINDEX_INTERNAL ? "yes" : "no", "yes");
}

/* the VLAN has a second SVI, which came up behind the one the instance has */
static void second_svi(void)
{
	red_is_up(false);
	says(&svi2);
	check_told("second SVI: bgpd is told nothing when it comes", "nothing");
	start_over();
	svi2.down = true;
	says(&svi2);
	check_told("second SVI: nor when it goes down", "nothing");
	check("second SVI: the instance is up all the time", reason(L3VNI), "Up");
	svi2.down = false;
	says(&svi2);
	start_over();
	svi.down = true;
	says(&svi);
	check_told("second SVI: it takes over from the first one, no end", "add 4001 on svi2");
	check_rows("second SVI: the next hop is on it", "99 svi2");
}

static struct interface *bridge_now(void)
{
	return if_lookup_by_index_per_ns(zebra_ns_get(), BR);
}

static void ask_carriers(void)
{
	struct zebra_vni_carriers found;

	zebra_vxlan_vni_carriers(L3VNI, NULL, &found);
	assert(found.count == 1 && strmatch(found.ifp[0]->name, "vx"));
}

static void ask_svi(void)
{
	const struct interface *found = zvni_map_to_svi(VLAN, bridge_now());

	assert(found && strmatch(found->name, "svi"));
	/* a VLAN without one, which is what a VLAN of an L2 instance alone is */
	assert(!zvni_map_to_svi(VLAN + 1, bridge_now()));
}

static void ask_rows(void)
{
	zneigh_kick_vlan(bridge_now(), VLAN);
	zneigh_kick_vlan(bridge_now(), VLAN + 1);
}

static void ask_look(void)
{
	looks = 0;
	zevpn_due_vni(L3VNI);
	zevpn_look_due();
	assert(looks == 1);
}

/*
 * What zebra asks for each message about a device of an instance: it looks at
 * the devices of that instance, however many others there are.
 */
static void one_of_many(void)
{
	static const struct {
		const char *name;
		void (*ask)(void);
	} questions[] = {
		{ "one of many: who has the VNI", ask_carriers },
		{ "one of many: what is the SVI of the VLAN", ask_svi },
		{ "one of many: the rows on the SVI", ask_rows },
		{ "one of many: a look of the instance", ask_look },
	};
	unsigned int alone[array_size(questions)];
	char name[IFNAMSIZ], got[64];
	struct says other;

	red_is_up(false);
	for (size_t i = 0; i < array_size(questions); i++) {
		steps = 0;
		questions[i].ask();
		alone[i] = steps;
	}
	for (ifindex_t index = CROWD; index < 250; index += 2) {
		snprintfrr(name, sizeof(name), "svi%d", index);
		other = (struct says){ name, index, ZEBRA_IF_VLAN, .link = BR,
				       .vlan = 1000 + index };
		says(&other);
		snprintfrr(name, sizeof(name), "vx%d", index);
		other = (struct says){ name, index + 1, ZEBRA_IF_VXLAN, .in = BR,
				       .vni = 6000 + index };
		says(&other);
	}
	settle();
	for (size_t i = 0; i < array_size(questions); i++) {
		steps = 0;
		questions[i].ask();
		snprintfrr(got, sizeof(got), "%u for %u", steps, alone[i]);
		check(questions[i].name, steps <= alone[i] ? "as many steps as alone" : got,
		      "as many steps as alone");
	}
}

/* Two VNIs on one VLAN of a bridge, each with a device of its own */
static void two_on_a_vlan(bool other_first)
{
	static struct says vx2 = { "vx2", VX2, ZEBRA_IF_VXLAN, .in = BR, .vni = OTHER_L3 };
	const char *name = other_first
				   ? "two VNIs of a VLAN, the other one first: both have the SVI"
				   : "two VNIs of a VLAN: both have the SVI";
	const struct zebra_l3vni *red, *blue;
	char got[64];

	says(&br);
	says(&svi);
	says(other_first ? &vx2 : &vx);
	one_vlan(other_first ? &vx2 : &vx, VLAN, 0);
	says(other_first ? &vx : &vx2);
	one_vlan(other_first ? &vx : &vx2, VLAN, 0);
	svi.down = true;
	says(&svi);
	svi.down = false;
	says(&svi);
	settle();
	red = zl3vni_lookup(L3VNI);
	blue = zl3vni_lookup(OTHER_L3);
	snprintfrr(got, sizeof(got), "%s, %s", red->binding->svi_if ? "svi" : "none",
		   blue->binding->svi_if ? "svi" : "none");
	check(name, got, "svi, svi");
}

static void two_on_a_vlan_in_order(void)
{
	two_on_a_vlan(false);
}

static void two_on_a_vlan_other_first(void)
{
	two_on_a_vlan(true);
}

/* RED's L3VNI and BLUE's exchange their VLANs on a single device in one message */
static void two_vnis_change_places(void)
{
	const struct port_vlan straight[] = { { .vlan = OTHER_VID, .vni = OTHER_L3 },
					      { .vlan = VLAN, .vni = L3VNI } };
	const struct port_vlan crossed[] = { { .vlan = OTHER_VID, .vni = L3VNI },
					     { .vlan = VLAN, .vni = OTHER_L3 } };

	vx.vni = 0;
	svi2.vrf = BLUE_ID;
	svi2.vlan = OTHER_VID;
	says(&br);
	says(&svi);
	says(&svi2);
	says(&vx);
	vlans_say(&vx, straight, 2);
	serves(L3VNI);
	serves(OTHER_L3);
	route();
	start_over();
	vlans_say(&vx, crossed, 2);
	check_told("exchange: each VLAN has the SVI of the other tenant, both ends are told",
		   "del 4002; del 4001");
	start_over();
	svi.vrf = BLUE_ID;
	svi2.vrf = RED_ID;
	says(&svi);
	says(&svi2);
	check_told("exchange: with the SVIs exchanged too both serve",
		   "add 4002 on svi; add 4001 on svi2");
	check_rows("exchange: RED's rows are at its new VLAN", "98 vx,svi2");
}

static void bridge_renamed(void)
{
	red_is_up(false);
	br.name = "br-new";
	says(&br);
	check_told("bridge renamed: bgpd is told nothing", "nothing");
	check("bridge renamed: it serves", reason(L3VNI), "Up");
	check_rows("bridge renamed: the rows are there", "99 svi");
}

static void check_looked(const char *name, bool want)
{
	check(name, looks ? "looked" : "not looked", want ? "looked" : "not looked");
	start_over();
}

/* The VRF that the tunnels start in follows from a link that is no device of the instance */
static void link_below(void)
{
	struct says lower = { "lower", LOWER, ZEBRA_IF_OTHER };
	struct says above = { "above", ABOVE, ZEBRA_IF_BRIDGE };
	struct says stranger = { "stranger", STRANGER, ZEBRA_IF_OTHER };

	says(&lower);
	says(&above);
	vx.link = LOWER;
	red_is_up(false);
	/* the bridge that the harness asks about is RED's */
	br_filters = true;
	stranger.mac = 0x11;
	says(&stranger);
	check_looked("link below: another device is none of the instance's business", false);
	says(&above);
	check_looked("link below: nor a bridge that it is no port of", false);
	lower.vrf = BLUE_ID;
	says(&lower);
	check_looked("link below: it goes to another VRF", true);
	lower.vrf = VRF_DEFAULT;
	lower.in = ABOVE;
	says(&lower);
	check_looked("link below: it becomes a port of a bridge", true);
	above.vrf = BLUE_ID;
	says(&above);
	check_looked("link below: the bridge above it goes to another VRF", true);
	lower.in = 0;
	says(&lower);
	check_looked("link below: it leaves the bridge", true);
	above.vrf = VRF_DEFAULT;
	says(&above);
	check_looked("link below: the bridge that it left is asked no more", false);
	gone(&lower);
	check_looked("link below: it is deleted", true);
	lower.index = LOWER;
	says(&lower);
	check_looked("link below: a link of its index comes", true);
	br_filters = true;
	check("link below: it serves all the time", reason(L3VNI), "Up");
}

static void tenants_declared(bool red);

/* A device goes down without a message, and before zebra has looked the instance is gone */
static void mark_without_instance(void)
{
	red_is_up(false);
	if_down(if_lookup_by_index_per_ns(zebra_ns_get(), SVI));
	tenants_declared(false);
	check_told("instance ends behind a mark: its end is told once", "del 4001");
	check("instance ends behind a mark: it is no more",
	      zl3vni_lookup(L3VNI) ? "there" : "gone", "gone");
	start_over();
	tenants_declared(true);
	check_told("instance ends behind a mark: one with its VNI is another one",
		   "add 4001 on svi");
}

/* bgpd names a next hop for its segments while RED is not there */
static void segment_without_tenant(void)
{
	struct evpn_nh_holder holder = { .vrf_id = VRF_UNKNOWN };
	struct vrf *vrf = vrf_lookup_by_id(RED_ID);
	struct zebra_l3vni *zl3vni;
	struct ipaddr vtep;

	red_is_up(false);
	zl3vni = zl3vni_lookup(L3VNI);
	vrf_disable(vrf);
	zebra_evpn_vrf_state_changed();
	check_told("next hop without a tenant: the end is told", "del 4001");
	check("next hop without a tenant: that is the reason", reason(L3VNI), "no-vrf");
	check("next hop without a tenant: the end is told in front of what the routes hold",
	      hops_at_end ? "there" : "gone", "there");
	assert(str2ipaddr(VTEP, &vtep) == 0);
	assert(str2prefix("203.0.113.0/24", &holder.p));
	zebra_vxlan_evpn_l3vni_nh_add(L3VNI, zl3vni->incarnation, &vtep_mac, &vtep, &holder,
				      bgpd->number);
	check("next hop without a tenant: it is not taken",
	      zebra_neigh_db_count(zl3vni->nh_table) ? "taken" : "none", "none");
}

/* ------------------------------------------------------------------ */

/* a tenant with an L3VNI, and the domain over the default VRF */
#define TENANT_JSON(name, vni)                                                                    \
	"{\"name\":\"" name                                                                       \
	"\",\"type\":\"tenant\",\"frr-services:l3vpn\":{\"domain\":[{\"name\":"                   \
	"\"dc\",\"evpn\":{\"l3vni\":" vni "}}]}}"
#define DEFAULT_JSON "{\"name\":\"default\",\"type\":\"shared\"}"
#define DOMAIN_JSON  "{\"name\":\"dc\",\"underlay-vrf\":\"default\",\"transport\":{\"vxlan\":{}}}"

static void tenants_declared(bool red)
{
	static const char blue_alone[] =
		"{\"frr-vrf:vrf\":[" DEFAULT_JSON
		"," TENANT_JSON("BLUE",
				"4002") "],\"frr-services:services\":{\"domain\":[" DOMAIN_JSON
					"]}}";
	static const char both[] =
		"{\"frr-vrf:vrf\":[" DEFAULT_JSON
		"," TENANT_JSON("RED",
				"4001") "," TENANT_JSON("BLUE",
							"4002") "],\"frr-services:services\":{\"domain\":[" DOMAIN_JSON
								"]}}";
	const struct nb_node *node = nb_node_find("/frr-services:services/evpn");
	struct nb_cb_apply_finish_args args = { .deleted = true };
	const char *json = red ? both : blue_alone;
	struct lyd_node *tree = NULL;

	assert(!lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON,
				   LYD_PARSE_ONLY | LYD_PARSE_STRICT, 0, &tree));
	assert(!lyd_new_implicit_all(&tree, ly_native_ctx, LYD_IMPLICIT_NO_STATE, NULL));
	args.tree = tree;
	node->cbs.apply_finish(&args);
	lyd_free_all(tree);
	kernel_reads_end();
}

/* Each case changes the devices as it likes: it runs in a child of its own. */
static void in_child(const char *name, void (*rows)(void))
{
	int status = 0;
	pid_t pid;

	fflush(NULL);
	pid = fork();
	assert(pid >= 0);
	if (!pid) {
		rows();
		fflush(NULL);
		/* a status of its own for failed cases: a sanitizer's end has 1 */
		_exit(failed ? 3 : 0);
	}
	waitpid(pid, &status, 0);
	if (!WIFEXITED(status) || WEXITSTATUS(status))
		failed = 1;
	check(name, WIFEXITED(status) && WEXITSTATUS(status) != 1 ? "ended" : "died", "ended");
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

static void vrf_device(const char *name, vrf_id_t vrf_id, uint32_t table)
{
	struct vrf *vrf = vrf_update(vrf_id, name);

	assert(vrf);
	zebra_vrf_device_table(vrf, table);
	vrf_enable(vrf);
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
	zebra_evpn_init();
	zebra_vxlan_init();
	zebra_neigh_init();
	{
		struct vrf *vrf = vrf_get(VRF_DEFAULT, VRF_DEFAULT_NAME);

		table_manager_enable(zebra_vrf_alloc(vrf));
		vrf_enable(vrf);
		zebra_vrf_init();
	}
	vrf_device("RED", RED_ID, 1010);
	vrf_device("BLUE", BLUE_ID, 1020);
	zebra_vty_init();
	sent_hook = told;
	bgpd = bgpd_connect();
	zebra_vxlan_evpn_declared_set(false, VRF_DEFAULT_NAME);
	zrouter.mgmt_config_ready = true;
	tenants_declared(true);
	settle();

	in_child("again: the case ran to its end", message_without_change);
	in_child("MAC of the SVI: the case ran to its end", new_mac_of_svi);
	in_child("MAC of the bridge: the case ran to its end", new_mac_of_bridge);
	in_child("MAC of a single device: the case ran to its end", new_mac_of_single);
	in_child("request: the case ran to its end", request_of_a_tenant);
	in_child("filtering switched: the case ran to its end", filtering_switched);
	in_child("filtering off below a single device: the case ran to its end",
		 single_without_filtering);
	in_child("device deleted: the case ran to its end", device_deleted);
	in_child("route before the device: the case ran to its end", route_without_a_device);
	in_child("other VLAN: the case ran to its end", moved);
	in_child("other VLAN without bgpd: the case ran to its end", moved_without_bgpd);
	in_child("SVI renamed: the case ran to its end", svi_renamed);
	in_child("device renamed: the case ran to its end", device_renamed);
	in_child("link in another namespace: the case ran to its end", link_in_another_namespace);
	in_child("PTM without link detection: the case ran to its end",
		 ptm_fails_without_link_detection);
	in_child("SVI of another tenant: the case ran to its end", svi_of_another_tenant);
	in_child("second SVI: the case ran to its end", second_svi);
	in_child("one of many: the case ran to its end", one_of_many);
	in_child("two VNIs of a VLAN: the case ran to its end", two_on_a_vlan_in_order);
	in_child("two VNIs of a VLAN, the other one first: the case ran to its end",
		 two_on_a_vlan_other_first);
	in_child("exchange: the case ran to its end", two_vnis_change_places);
	in_child("bridge renamed: the case ran to its end", bridge_renamed);
	in_child("link below: the case ran to its end", link_below);
	in_child("instance ends behind a mark: the case ran to its end", mark_without_instance);
	in_child("next hop without a tenant: the case ran to its end", segment_without_tenant);

	printf("end.\n");
	/* the dataplane's provider and the requests it queued stay: no thread runs it */
	_exit(failed);
}
