// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The adapter of zebra's EVPN instances (zebra/zebra_evpn_adapter.c) on
 * zebra's own objects: the facts of the remote MAC writes, the two pulls
 * with their change mark, the EVPN table's setter, the remote MAC
 * install on an instance without a VXLAN device, and the end of an L2
 * instance with its device in every table: from the table that holds it,
 * released by its access bridge domains, and an ended interface cleared
 * from every binding.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/rtnetlink.h>

#include "lib/command.h"
#include "lib/darr.h"
#include "lib/frrevent.h"
#include "lib/memory.h"
#include "lib/printfrr.h"
#include "lib/privs.h"
#include "lib/wheel.h"

#include "zebra/interface.h"
#include "zebra/rib.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_adapter.h"
#include "zebra/zebra_evpn_adapter_dev.h"
#include "zebra/zebra_evpn_mac.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_evpn_req.h"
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

static struct zebra_vrf zvrf_default, zvrf_other;

static void default_vrf(void)
{
	struct vrf *def = vrf_get(VRF_DEFAULT, VRF_DEFAULT_NAME);

	if (def->info)
		return;
	zvrf_default.vrf = def;
	def->info = &zvrf_default;
	zvrf_default.label[AFI_IP] = zvrf_default.label[AFI_IP6] = MPLS_LABEL_NONE;
	zebra_mpls_init_tables(&zvrf_default);
	zebra_vxlan_init_tables(&zvrf_default);
	/* active, as the underlay VRF of a declared domain must be */
	vrf_enable(def);
}

/*
 * EVPN on or off: the model mode and a commit's declaration of the domain
 * (or of none) with the default VRF as its underlay, the reconcile not run.
 */
static void evpn_declared(bool on)
{
	zebra_vxlan_evpn_declared_set(on, VRF_DEFAULT_NAME);
}

/* A bridge and a VXLAN device of one VNI in it, made by hand */
struct devs {
	struct interface br, vx;
	struct zebra_if br_zif, vx_zif;
};

static void devs_make(struct devs *d, ifindex_t br_index, ifindex_t vx_index, vni_t vni,
		      vlanid_t vid, bool vlan_aware)
{
	memset(d, 0, sizeof(*d));
	d->br.ifindex = br_index;
	d->br.info = &d->br_zif;
	d->br.vrf = zvrf_default.vrf;
	strlcpy(d->br.name, "br-test", sizeof(d->br.name));
	d->br_zif.ifp = &d->br;
	d->br_zif.zif_type = ZEBRA_IF_BRIDGE;
	d->br_zif.l2info.br.bridge.vlan_aware = vlan_aware;
	d->vx.ifindex = vx_index;
	d->vx.info = &d->vx_zif;
	d->vx.vrf = zvrf_default.vrf;
	strlcpy(d->vx.name, "vx-test", sizeof(d->vx.name));
	d->vx_zif.ifp = &d->vx;
	d->vx_zif.zif_type = ZEBRA_IF_VXLAN;
	d->vx_zif.l2info.vxl.vni_info.iftype = ZEBRA_VXLAN_IF_VNI;
	d->vx_zif.l2info.vxl.vni_info.vni.vni = vni;
	d->vx_zif.l2info.vxl.vni_info.vni.access_vlan = vid;
	d->vx_zif.brslave_info.br_if = &d->br;
	d->vx_zif.brslave_info.bridge_ifindex = br_index;
}

static bool tuple_is(const struct zevpn_tuple *t, ifindex_t br, vlanid_t vid, ifindex_t vx,
		     vni_t vni)
{
	return t->bridge == br && t->vid == vid && t->vxlan == vx && t->vni == vni;
}

static bool tuple_none(const struct zevpn_tuple *t)
{
	return tuple_is(t, 0, 0, 0, 0);
}

static void facts_of_a_device(void)
{
	struct devs d;
	struct zevpn_facts f;
	bool ok;

	devs_make(&d, 31, 32, 5001, 10, true);
	f = zevpn_dev_facts(&d.vx, 5001);
	ok = f.gap == ZEVPN_GAP_NONE && tuple_is(&f.tuple, 31, 10, 32, 5001) && f.vnip &&
	     f.br_ifp == &d.br;
	/* a bridge that is not VLAN-aware: the FDB VLAN is 0 */
	d.br_zif.l2info.br.bridge.vlan_aware = false;
	f = zevpn_dev_facts(&d.vx, 5001);
	ok = ok && f.gap == ZEVPN_GAP_NONE && tuple_is(&f.tuple, 31, 0, 32, 5001);
	check("facts: a bound device gives its tuple by kernel index, the FDB VLAN as the bridge looks up",
	      ok);

	/* the VLAN unmapped on a VLAN-aware bridge */
	d.br_zif.l2info.br.bridge.vlan_aware = true;
	d.vx_zif.l2info.vxl.vni_info.vni.access_vlan = 0;
	f = zevpn_dev_facts(&d.vx, 5001);
	ok = f.gap == ZEVPN_GAP_VLAN_UNMAPPED && f.vlan_unmapped && f.vnip && tuple_none(&f.tuple);
	/* another VNI: no entry, the bridge still given */
	f = zevpn_dev_facts(&d.vx, 5002);
	ok = ok && f.gap == ZEVPN_GAP_NO_VNI_ENTRY && f.br_ifp == &d.br && tuple_none(&f.tuple);
	check("facts: a gap is the first in today's order, an earlier fact is still given", ok);

	/* reset as if_delete_update() resets a retained configured device */
	devs_make(&d, 31, 32, 5001, 10, true);
	memset(&d.vx_zif.l2info, 0, sizeof(d.vx_zif.l2info));
	memset(&d.vx_zif.brslave_info, 0, sizeof(d.vx_zif.brslave_info));
	d.vx_zif.zif_type = ZEBRA_IF_OTHER;
	f = zevpn_dev_facts(&d.vx, 5001);
	ok = f.gap == ZEVPN_GAP_NO_BRIDGE && !f.vnip && tuple_none(&f.tuple);
	/* a single VXLAN device without its VNI table */
	devs_make(&d, 31, 32, 5001, 10, true);
	d.vx_zif.l2info.vxl.vni_info.iftype = ZEBRA_VXLAN_IF_SVD;
	d.vx_zif.l2info.vxl.vni_info.vni_table = NULL;
	f = zevpn_dev_facts(&d.vx, 5001);
	ok = ok && f.gap == ZEVPN_GAP_NO_VNI_ENTRY && !f.vnip && f.br_ifp == &d.br;
	check("facts: a reset device and a single VXLAN device without its table give no VNI entry, with no lookup",
	      ok);

	f = zevpn_dev_target(4242, 5001);
	ok = f.gap == ZEVPN_GAP_NO_DEVICE && tuple_none(&f.tuple);
	devs_make(&d, 31, 32, 5001, 10, true);
	zebra_ns_link_ifp(zebra_ns_get(), &d.vx);
	f = zevpn_dev_target(32, 5001);
	ok = ok && f.gap == ZEVPN_GAP_NONE && f.ifp == &d.vx &&
	     tuple_is(&f.tuple, 31, 10, 32, 5001);
	zebra_ns_unlink_ifp(&d.vx);
	check("facts: the pull by index finds the device in zebra's namespace, an unknown index gives no device",
	      ok);
}

static uint64_t mark_of(vni_t vni)
{
	return zevpn_l2_target(vni).mark;
}

static void the_mark(void)
{
	struct devs d, d2;
	struct zebra_evpn *zevpn;
	uint64_t m0, m;
	bool ok;

	default_vrf();
	evpn_declared(true);
	devs_make(&d, 41, 42, 6001, 20, true);
	devs_make(&d2, 43, 44, 6001, 20, true);
	zevpn = zebra_evpn_add(6001);
	zevpn_set_vxlan(zevpn->binding, &d.vx);
	zevpn_set_bridge(zevpn->binding, &d.br);
	zevpn_set_vid(zevpn->binding, 20);

	m0 = mark_of(6001);
	ok = m0 != 0 && mark_of(6001) == m0;
	/* a write of the same value takes none, neither does an SVI */
	zevpn_set_bridge(zevpn->binding, &d.br);
	zevpn_set_vid(zevpn->binding, 20);
	zevpn_set_svi(zevpn->binding, &d2.br);
	zevpn_set_svi(zevpn->binding, NULL);
	ok = ok && mark_of(6001) == m0;
	check("mark: equal between two answers without a counted change, also over same-value and SVI writes",
	      ok);

	/* a detach and a reattach, a VLAN change and back, unmapped and mapped again */
	zevpn_set_bridge(zevpn->binding, NULL);
	zevpn_set_bridge(zevpn->binding, &d.br);
	m = mark_of(6001);
	ok = m > m0;
	zevpn_set_vid(zevpn->binding, 21);
	zevpn_set_vid(zevpn->binding, 20);
	ok = ok && mark_of(6001) > m;
	m = mark_of(6001);
	zevpn_mark_unmapped(zevpn->binding);
	ok = ok && mark_of(6001) > m;
	check("mark: greater after a detach and reattach, a VLAN changed and back, a VLAN unmapped and mapped again",
	      ok);

	/* EVPN off: the gap, with an instance present */
	evpn_declared(false);
	ok = zevpn_l2_target(6001).facts.gap == ZEVPN_GAP_EVPN_OFF;
	evpn_declared(true);
	ok = ok && zevpn_l2_target(6001).facts.gap == ZEVPN_GAP_NONE &&
	     zevpn_l2_target(6002).facts.gap == ZEVPN_GAP_NO_INSTANCE;
	check("pull: EVPN off answers its gap whatever instance exists, a VNI without one answers no instance",
	      ok);

	/* the EVPN table's setter: the default fallback is no change */
	m = mark_of(6001);
	zevpn_evpn_vrf_set(NULL);
	zevpn_evpn_vrf_set(&zvrf_default);
	ok = mark_of(6001) == m;
	zvrf_other.vrf = zvrf_default.vrf;
	zebra_vxlan_init_tables(&zvrf_other);
	zevpn_evpn_vrf_set(&zvrf_other);
	zevpn_evpn_vrf_set(&zvrf_default);
	ok = ok && zrouter.evpn_vrf == &zvrf_default && mark_of(6001) > m;
	zevpn_evpn_vrf_set(NULL);
	check("mark: the EVPN table's setter takes a value only when the effective table changes, also undone",
	      ok);

	zevpn_set_vxlan(zevpn->binding, NULL);
	zevpn_set_bridge(zevpn->binding, NULL);
	zebra_evpn_del(zevpn);
	evpn_declared(false);
}

static void install_without_device(void)
{
	struct ethaddr addr = { .octet = { 0x00, 0x00, 0x5e, 0x00, 0x53, 0x07 } };
	struct zebra_evpn *zevpn;
	struct zebra_mac *mac;
	bool ok;

	default_vrf();
	zevpn = zebra_evpn_add(6101);
	mac = zebra_evpn_mac_add(zevpn, &addr);
	SET_FLAG(mac->flags, ZEBRA_MAC_REMOTE);
	/* a frozen duplicate is decided first: nothing to install, done */
	zvrf_default.dad_freeze = true;
	mac->dad_duplicate = true;
	ok = zebra_evpn_rem_mac_install(zevpn, mac, false) == 0;
	zvrf_default.dad_freeze = false;
	mac->dad_duplicate = false;
	ok = ok && zebra_evpn_rem_mac_install(zevpn, mac, false) == -1;
	check("install: without a VXLAN device -1, after the frozen-MAC decision", ok);
	zebra_evpn_mac_del(zevpn, mac);
	zebra_evpn_del(zevpn);
}

/*
 * The end of an instance with its device, from the table that holds it.
 * Each case has two EVPN tables of its own: other holds the instances
 * outside the selected table, sel is selected. Devices are zebra's own,
 * made as the kernel's link add makes them. A case reads no instance
 * through a pointer kept from before an end: it looks instances up.
 */
struct tables {
	struct zebra_vrf other, sel;
};

static void tables_make(struct tables *t)
{
	memset(t, 0, sizeof(*t));
	t->other.vrf = t->sel.vrf = zvrf_default.vrf;
	zebra_vxlan_init_tables(&t->other);
	zebra_vxlan_init_tables(&t->sel);
	/* EVPN is on in either while it is selected */
	evpn_declared(true);
}

static struct zebra_evpn *in_table(struct zebra_vrf *zvrf, vni_t vni)
{
	struct zebra_evpn tmp = { .vni = vni };

	return zvrf->evpn_table ? hash_lookup(zvrf->evpn_table, &tmp) : NULL;
}

/* An instance of vni made in zvrf's table */
static struct zebra_evpn *add_in(struct zebra_vrf *zvrf, vni_t vni)
{
	zevpn_evpn_vrf_set(zvrf);
	return zebra_evpn_add(vni);
}

static ifindex_t next_index = 100;

static struct interface *dev_new(const char *kind, enum zebra_iftype type)
{
	char name[IFNAMSIZ];
	struct interface *ifp;
	struct zebra_if *zif;

	snprintfrr(name, sizeof(name), "%s%d", kind, next_index);
	ifp = if_get_by_name(name, VRF_DEFAULT, VRF_DEFAULT_NAME);
	if_set_index(ifp, next_index++);
	zebra_ns_link_ifp(zebra_ns_get(), ifp);
	zif = ifp->info;
	zif->zif_type = type;
	return ifp;
}

static struct interface *bridge_new(void)
{
	struct interface *br = dev_new("br", ZEBRA_IF_BRIDGE);
	struct zebra_if *zif = br->info;

	zif->l2info.br.bridge.vlan_aware = true;
	zebra_l2_bridge_if_add(br);
	return br;
}

static void enslave(struct interface *ifp, struct interface *br)
{
	struct zebra_if *zif = ifp->info;

	zif->zif_slave_type = ZEBRA_IF_SLAVE_BRIDGE;
	zif->brslave_info.bridge_ifindex = br->ifindex;
	zif->brslave_info.br_if = br;
}

/* A traditional VXLAN device of vni, mapped to vid in br */
static struct interface *vxlan_new(vni_t vni, vlanid_t vid, struct interface *br)
{
	struct interface *vx = dev_new("vx", ZEBRA_IF_VXLAN);
	struct zebra_if *zif = vx->info;

	zif->l2info.vxl.vni_info.iftype = ZEBRA_VXLAN_IF_VNI;
	zif->l2info.vxl.vni_info.vni.vni = vni;
	zif->l2info.vxl.vni_info.vni.access_vlan = vid;
	if (br)
		enslave(vx, br);
	return vx;
}

/* A single VXLAN device in br, carrying no VNI yet */
static struct interface *svd_new(struct interface *br)
{
	struct interface *vx = dev_new("svd", ZEBRA_IF_VXLAN);
	struct zebra_if *zif = vx->info;

	zif->l2info.vxl.vni_info.iftype = ZEBRA_VXLAN_IF_SVD;
	zebra_vxlan_if_vni_table_create(zif);
	enslave(vx, br);
	return vx;
}

static void svd_carry(struct interface *svd, vni_t vni, vlanid_t vid)
{
	struct zebra_if *zif = svd->info;
	struct zebra_vxlan_vni tmp = { .vni = vni, .access_vlan = vid };

	hash_get(zif->l2info.vxl.vni_info.vni_table, &tmp, zebra_vxlan_vni_alloc);
}

/* zevpn bound to vx as a device's add binds it: device, bridge, VLAN */
static void bind_to(struct zebra_evpn *zevpn, struct interface *vx)
{
	struct zebra_if *zif = vx->info;
	struct zebra_vxlan_vni *vnip = zebra_vxlan_if_vni_find(zif, zevpn->vni);

	zevpn_vxlan_if_set(zevpn, vx, true);
	zevpn_bridge_if_set(zevpn, zif->brslave_info.br_if, true);
	zevpn_set_vid(zevpn->binding, vnip->access_vlan);
}

static bool binding_names(const struct zevpn_binding *b, const struct interface *ifp)
{
	return b->vxlan_if == ifp || b->bridge_if == ifp || b->svi_if == ifp ||
	       b->mac_vlan_if == ifp;
}

struct naming {
	const struct interface *ifp;
	int count;
};

static void l2_naming(struct hash_bucket *bucket, void *arg)
{
	const struct zebra_evpn *zevpn = bucket->data;
	struct naming *n = arg;

	n->count += binding_names(zevpn->binding, n->ifp);
}

static void l3_naming(struct hash_bucket *bucket, void *arg)
{
	const struct zebra_l3vni *zl3vni = bucket->data;
	struct naming *n = arg;

	n->count += binding_names(zl3vni->binding, n->ifp);
}

/* The bindings of t's tables and of the L3 table that name ifp */
static int naming(struct tables *t, const struct interface *ifp)
{
	struct naming n = { .ifp = ifp };

	if (t->other.evpn_table)
		hash_iterate(t->other.evpn_table, l2_naming, &n);
	if (t->sel.evpn_table)
		hash_iterate(t->sel.evpn_table, l2_naming, &n);
	hash_iterate(zrouter.l3vni_table, l3_naming, &n);
	return n.count;
}

static int bindings_count(void *arg, struct memgroup *mg, struct memtype *mt)
{
	size_t *n = arg;

	if (mt && !strcmp(mt->name, "EVPN instance binding"))
		*n = mt->n_alloc;
	return 0;
}

/* Every live binding, of every table */
static size_t bindings_live(void)
{
	size_t n = 0;

	qmem_walk(bindings_count, &n);
	return n;
}

struct acc_naming {
	uintptr_t zevpn;
	bool found;
};

static void acc_bd_naming(struct hash_bucket *bucket, void *arg)
{
	const struct zebra_evpn_access_bd *acc_bd = bucket->data;
	struct acc_naming *n = arg;

	if ((uintptr_t)acc_bd->zevpn == n->zevpn)
		n->found = true;
}

/* An access bridge domain names the instance that was at gone */
static bool acc_bd_names(uintptr_t gone)
{
	struct acc_naming n = { .zevpn = gone };

	hash_iterate(zrouter.mh_info->evpn_vlan_table, acc_bd_naming, &n);
	return n.found;
}

/* bgpd's session, which counts the VNI and prefix deletes zebra sends it */
static struct zserv bgp;

static void bgp_session(void)
{
	if (bgp.proto)
		return;
	bgp.proto = ZEBRA_ROUTE_BGP;
	bgp.sock = -1;
	bgp.ended = true;
	TAILQ_INIT(&bgp.gr_info_queue);
	zserv_client_list_add_tail(&zrouter.client_list, &bgp);
}

static double seconds(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec + ts.tv_nsec / 1e9;
}

static void end_from_own_table(void)
{
	struct tables t, t2;
	struct zebra_evpn *zevpn;
	size_t before;
	bool ok;

	tables_make(&t);
	before = bindings_live();
	add_in(&t.other, 7001);
	add_in(&t.sel, 7001);
	zebra_vxlan_close_tables(&t.other);
	zevpn = in_table(&t.sel, 7001);
	ok = zevpn && bindings_live() == before + 1;
	check("table: another table's close ends its instance there, the selected instance of its VNI stays, the one binding left",
	      ok);
	if (zevpn)
		zebra_evpn_vxlan_del(zevpn);

	tables_make(&t2);
	before = bindings_live();
	add_in(&t2.other, 7002);
	zevpn_evpn_vrf_set(&t2.sel);
	zebra_vxlan_close_tables(&t2.other);
	check("table: another table's close ends its instance with none selected for its VNI, no binding left",
	      bindings_live() == before);
	evpn_declared(false);
	zevpn_evpn_vrf_set(NULL);
}

static void access_bd_released_by_instance(void)
{
	struct tables t;
	struct interface *br, *vx;
	struct zebra_evpn *zevpn;
	struct zebra_evpn_access_bd *acc_bd;
	uintptr_t gone;
	bool ok;

	tables_make(&t);
	br = bridge_new();
	vx = vxlan_new(7101, 10, br);
	zevpn = add_in(&t.sel, 7101);
	bind_to(zevpn, vx);
	gone = (uintptr_t)zevpn;
	ok = acc_bd_names(gone);
	/* detached from its bridge, then deleted */
	zebra_l2if_update_bridge_slave(vx, IFINDEX_INTERNAL, ZEBRA_BRIDGE_NO_ACTION);
	zebra_l2_vxlanif_del(vx);
	ok = ok && !in_table(&t.sel, 7101) && !acc_bd_names(gone);
	check("access BD: an instance whose device left its bridge and was deleted is named by none",
	      ok);
	if_delete(&vx);
	if_delete(&br);

	br = bridge_new();
	vx = vxlan_new(7102, 11, br);
	bind_to(add_in(&t.other, 7102), vx);
	bind_to(add_in(&t.sel, 7102), vx);
	zevpn = in_table(&t.other, 7102);
	zebra_evpn_vxlan_del(zevpn);
	zevpn = in_table(&t.sel, 7102);
	acc_bd = zebra_evpn_acc_vl_find(11, br);
	ok = zevpn && acc_bd && acc_bd->zevpn == zevpn;
	check("access BD: the end of an instance outside the selected table on the same device leaves the selected one's",
	      ok);
	zebra_l2_vxlanif_del(vx);
	if_delete(&vx);
	if_delete(&br);

	br = bridge_new();
	vx = vxlan_new(7103, 12, br);
	zevpn = add_in(&t.sel, 7103);
	zebra_evpn_vl_vxl_ref(12, 7103, vx->info);
	gone = (uintptr_t)zevpn;
	ok = acc_bd_names(gone);
	zebra_evpn_vxlan_del(zevpn);
	ok = ok && !acc_bd_names(gone);
	check("access BD: an instance without a device ended by its destructor is named by none",
	      ok);
	zebra_evpn_vl_vxl_deref(12, 7103, vx->info);
	zebra_l2_vxlanif_del(vx);
	if_delete(&vx);
	if_delete(&br);
	evpn_declared(false);
	zevpn_evpn_vrf_set(NULL);
}

static void access_bd_release_cost(void)
{
	enum { N = 4000 };
	static struct zebra_evpn *inst[N];
	struct tables t;
	struct interface *br, *vx;
	double start, took;
	int i;

	tables_make(&t);
	br = bridge_new();
	vx = vxlan_new(1, 0, br);
	zevpn_evpn_vrf_set(&t.sel);
	for (i = 0; i < N; i++) {
		inst[i] = zebra_evpn_add(20000 + i);
		zebra_evpn_vl_vxl_ref(1 + i, 20000 + i, vx->info);
	}
	start = seconds();
	for (i = 0; i < N; i++)
		zebra_evpn_vxlan_del(inst[i]);
	took = seconds() - start;
	printf("cost: %d instances named by %d access BDs ended in %.3f s\n", N, N, took);
	check("cost: 4000 instances named by 4000 access BDs end within 5 s", took < 5.0);
	for (i = 0; i < N; i++)
		zebra_evpn_vl_vxl_deref(1 + i, 20000 + i, vx->info);
	zebra_l2_vxlanif_del(vx);
	if_delete(&vx);
	if_delete(&br);
	evpn_declared(false);
	zevpn_evpn_vrf_set(NULL);
}

static struct prefix subnet = { .family = AF_INET, .prefixlen = 24 };

static void advertise_subnet(struct zebra_evpn *zevpn, struct interface *svi)
{
	zevpn_set_svi(zevpn->binding, svi);
	*darr_append(zevpn->subnets) = subnet;
	zevpn->subnets_vrf_id = VRF_DEFAULT;
}

static void device_end_in_every_table(void)
{
	struct tables t;
	struct interface *br, *vx, *svi;
	uint32_t vnidel, prefixdel;
	bool ok;

	bgp_session();
	subnet.u.prefix4.s_addr = htonl(0x0a000000);

	tables_make(&t);
	br = bridge_new();
	vx = vxlan_new(7201, 20, br);
	bind_to(add_in(&t.other, 7201), vx);
	zevpn_evpn_vrf_set(&t.sel);
	vnidel = bgp.vnidel_cnt;
	zebra_l2_vxlanif_del(vx);
	ok = !naming(&t, vx) && !in_table(&t.other, 7201) && bgp.vnidel_cnt == vnidel;
	check("device: its delete ends an instance outside the selected table, with no VNI delete",
	      ok);
	if_delete(&vx);
	if_delete(&br);

	br = bridge_new();
	vx = vxlan_new(7202, 21, br);
	bind_to(add_in(&t.other, 7202), vx);
	bind_to(add_in(&t.sel, 7202), vx);
	vnidel = bgp.vnidel_cnt;
	zebra_l2_vxlanif_del(vx);
	ok = !naming(&t, vx) && !in_table(&t.other, 7202) && !in_table(&t.sel, 7202) &&
	     bgp.vnidel_cnt == vnidel + 1;
	check("device: its delete ends the instances of both tables, one VNI delete", ok);
	if_delete(&vx);
	if_delete(&br);

	br = bridge_new();
	vx = vxlan_new(7203, 22, br);
	svi = dev_new("svi", ZEBRA_IF_VLAN);
	advertise_subnet(add_in(&t.other, 7203), svi);
	bind_to(in_table(&t.other, 7203), vx);
	advertise_subnet(add_in(&t.sel, 7203), svi);
	bind_to(in_table(&t.sel, 7203), vx);
	prefixdel = bgp.prefixdel_cnt;
	zebra_l2_vxlanif_del(vx);
	check("subnets: the delete of a device both tables' instances use deletes their shared prefix once",
	      bgp.prefixdel_cnt == prefixdel + 1);
	if_delete(&vx);
	if_delete(&svi);
	if_delete(&br);

	br = bridge_new();
	vx = svd_new(br);
	svd_carry(vx, 7204, 24);
	svd_carry(vx, 7205, 25);
	bind_to(add_in(&t.other, 7204), vx);
	bind_to(add_in(&t.other, 7205), vx);
	bind_to(add_in(&t.sel, 7205), vx);
	zebra_vxlan_if_vni_del(vx, 7204);
	ok = !in_table(&t.other, 7204) && in_table(&t.other, 7205) &&
	     in_table(&t.other, 7205)->binding->vxlan_if == vx && in_table(&t.sel, 7205) &&
	     in_table(&t.sel, 7205)->binding->vxlan_if == vx;
	check("device: a VNI removed from a single VXLAN device ends its instance outside the selected table, the other VNI's stay",
	      ok);
	zebra_l2_vxlanif_del(vx);
	if_delete(&vx);
	if_delete(&br);

	br = bridge_new();
	vx = vxlan_new(7206, 26, br);
	bind_to(add_in(&t.other, 7206), vx);
	bind_to(add_in(&t.sel, 7206), vx);
	if_delete(&vx);
	ok = !in_table(&t.other, 7206) && !in_table(&t.sel, 7206);
	check("hook: a traditional device freed with no delete before ends the instances of both tables",
	      ok);
	if_delete(&br);
	evpn_declared(false);
	zevpn_evpn_vrf_set(NULL);
}

static void device_end_kernel(void)
{
	struct ethaddr addr = { .octet = { 0x00, 0x00, 0x5e, 0x00, 0x53, 0x09 } };
	struct ipaddr vtep = { .ipa_type = IPADDR_V4 };
	struct tables t;
	struct interface *br, *vx;
	struct zebra_evpn *zevpn;
	struct zebra_mac *mac;
	uint32_t queued;

	vtep.ipaddr_v4.s_addr = htonl(0xc0000209);
	tables_make(&t);
	br = bridge_new();
	vx = vxlan_new(7207, 27, br);
	zevpn = add_in(&t.sel, 7207);
	bind_to(zevpn, vx);
	zebra_evpn_vtep_add(zevpn, &vtep, VXLAN_FLOOD_HEAD_END_REPL);
	mac = zebra_evpn_mac_add(zevpn, &addr);
	SET_FLAG(mac->flags, ZEBRA_MAC_REMOTE);
	mac->fwd_info.r_vtep_ip = vtep;
	queued = dplane_get_in_queue_len();
	if_delete(&vx);
	check("kernel: a traditional device freed with no delete before ends its selected instance",
	      !in_table(&t.sel, 7207));
	check("kernel: that end asks the kernel for nothing", dplane_get_in_queue_len() == queued);
	if_delete(&br);

	br = bridge_new();
	vx = svd_new(br);
	svd_carry(vx, 7208, 28);
	zevpn = add_in(&t.sel, 7208);
	bind_to(zevpn, vx);
	zebra_evpn_vtep_add(zevpn, &vtep, VXLAN_FLOOD_HEAD_END_REPL);
	queued = dplane_get_in_queue_len();
	if_delete(&vx);
	check("kernel: a single VXLAN device freed ends its instance before its VNI table, asking the kernel for nothing",
	      !in_table(&t.sel, 7208) && dplane_get_in_queue_len() == queued);
	if_delete(&br);
	evpn_declared(false);
	zevpn_evpn_vrf_set(NULL);
}

/* An interface update from the kernel: ifp now has type */
static void link_update(struct interface *ifp, enum zebra_iftype type, struct interface *br)
{
	struct zebra_dplane_ctx *ctx = dplane_ctx_alloc();

	dplane_ctx_set_op(ctx, DPLANE_OP_INTF_INSTALL);
	dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_QUEUED);
	dplane_ctx_set_ifname(ctx, ifp->name);
	dplane_ctx_set_ifindex(ctx, ifp->ifindex);
	dplane_ctx_set_ifp_vrf_id(ctx, VRF_DEFAULT);
	dplane_ctx_set_ifp_family(ctx, AF_UNSPEC);
	dplane_ctx_set_ifp_zif_type(ctx, type);
	dplane_ctx_set_ifp_zif_slave_type(ctx, ZEBRA_IF_SLAVE_BRIDGE);
	dplane_ctx_set_ifp_bridge_ifindex(ctx, br->ifindex);
	dplane_ctx_set_ifp_flags(ctx, ifp->flags);
	zebra_if_dplane_result(ctx);
	dplane_ctx_fini(&ctx);
}

static void device_end_by_type(void)
{
	struct tables t;
	struct interface *br, *vx;
	bool ok;

	tables_make(&t);
	br = bridge_new();
	vx = vxlan_new(7209, 29, br);
	SET_FLAG(vx->status, ZEBRA_INTERFACE_ACTIVE);
	bind_to(add_in(&t.sel, 7209), vx);
	link_update(vx, ZEBRA_IF_OTHER, br);
	ok = !naming(&t, vx) && !in_table(&t.sel, 7209);
	link_update(vx, ZEBRA_IF_VXLAN, br);
	ok = ok && !naming(&t, vx) && !in_table(&t.sel, 7209);
	check("type: a VXLAN device given another type ends its instance, the VXLAN type back makes none",
	      ok);
	zebra_l2_vxlanif_del(vx);
	if_delete(&vx);
	if_delete(&br);
	evpn_declared(false);
	zevpn_evpn_vrf_set(NULL);
}

struct mt_count {
	const char *name;
	size_t n;
};

static int mt_counting(void *arg, struct memgroup *mg, struct memtype *mt)
{
	struct mt_count *c = arg;

	if (mt && !strcmp(mt->name, c->name))
		c->n += mt->n_alloc;
	return 0;
}

/* The live allocations of the memory type called name */
static size_t allocated(const char *name)
{
	struct mt_count c = { .name = name };

	qmem_walk(mt_counting, &c);
	return c.n;
}

/* A link message of the kernel for the device index called name, down */
static void link_named(enum dplane_op_e op, const char *name, ifindex_t index,
		       enum zebra_iftype type)
{
	struct zebra_dplane_ctx *ctx = dplane_ctx_alloc();

	dplane_ctx_set_op(ctx, op);
	dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_QUEUED);
	dplane_ctx_set_ifname(ctx, name);
	dplane_ctx_set_ifindex(ctx, index);
	dplane_ctx_set_ifp_vrf_id(ctx, VRF_DEFAULT);
	dplane_ctx_set_ifp_family(ctx, AF_UNSPEC);
	dplane_ctx_set_ifp_zif_type(ctx, type);
	zebra_if_dplane_result(ctx);
	dplane_ctx_fini(&ctx);
}

/*
 * A bridge's VLAN table goes with the bridge, also where zebra ends the
 * bridge under its old name because the device was renamed while down.
 */
static void bridge_vlan_table_end(void)
{
	size_t hashes = allocated("Hash"), index = allocated("Hash Index");

	link_named(DPLANE_OP_INTF_INSTALL, "brt1", 990, ZEBRA_IF_BRIDGE);
	link_named(DPLANE_OP_INTF_DELETE, "brt1", 990, ZEBRA_IF_BRIDGE);
	check("bridge: a bridge made and deleted leaves no VLAN table behind",
	      allocated("Hash") == hashes && allocated("Hash Index") == index);

	link_named(DPLANE_OP_INTF_INSTALL, "brt2", 991, ZEBRA_IF_BRIDGE);
	link_named(DPLANE_OP_INTF_INSTALL, "brt2b", 991, ZEBRA_IF_BRIDGE);
	link_named(DPLANE_OP_INTF_DELETE, "brt2b", 991, ZEBRA_IF_BRIDGE);
	printf("bridge: hashes %zu then %zu, hash indexes %zu then %zu\n", hashes,
	       allocated("Hash"), index, allocated("Hash Index"));
	check("bridge: a bridge renamed while down, then deleted, leaves no VLAN table behind",
	      allocated("Hash") == hashes && allocated("Hash Index") == index);
}

static void device_end_cost(void)
{
	enum { N = 4000 };
	struct tables t;
	struct interface *br, *vx;
	double start, took;
	int i;

	tables_make(&t);
	br = bridge_new();
	vx = svd_new(br);
	for (i = 0; i < N; i++)
		svd_carry(vx, 30000 + i, 1 + i);
	zevpn_evpn_vrf_set(&t.sel);
	for (i = 0; i < N; i++)
		bind_to(zebra_evpn_add(30000 + i), vx);
	start = seconds();
	zebra_l2_vxlanif_del(vx);
	took = seconds() - start;
	printf("cost: a single VXLAN device of %d VNIs with %d instances deleted in %.3f s\n", N,
	       N, took);
	check("cost: a single VXLAN device of 4000 VNIs with 4000 instances is deleted within 5 s",
	      took < 5.0 && !hashcount(t.sel.evpn_table));
	if_delete(&vx);
	if_delete(&br);
	evpn_declared(false);
	zevpn_evpn_vrf_set(NULL);
}

static void free_walk(void)
{
	static struct zebra_vrf zvrf_red;
	struct tables t;
	struct interface *br, *vx, *svi, *l3vx;
	const struct interface *gone;
	struct zebra_if *svi_zif;
	struct zebra_l3vni *zl3vni;
	uint64_t mark;

	tables_make(&t);
	br = bridge_new();
	vx = vxlan_new(7210, 30, br);
	svi = dev_new("svi", ZEBRA_IF_VLAN);
	svi_zif = svi->info;
	svi_zif->l2info.vl.vid = 30;
	svi_zif->link = br;
	svi_zif->link_ifindex = br->ifindex;
	bind_to(add_in(&t.other, 7210), vx);
	zebra_evpn_svi_bind(in_table(&t.other, 7210), svi);
	bind_to(add_in(&t.sel, 7210), vx);
	zebra_evpn_svi_bind(in_table(&t.sel, 7210), svi);

	zvrf_red.vrf = vrf_get(42, "red");
	zvrf_red.vrf->info = &zvrf_red;
	/* as zebra makes every VRF's EVPN tables */
	zebra_vxlan_init_tables(&zvrf_red);
	l3vx = vxlan_new(7211, 0, NULL);
	zebra_vxlan_process_vrf_vni_cmd(&zvrf_red, 7211, 1);
	zl3vni = zl3vni_lookup(7211);

	/* the pointers' values only, if_delete() clears them */
	gone = svi;
	if_delete(&svi);
	check("free walk: an ended SVI leaves every binding in every table", !naming(&t, gone));
	mark = mark_of(7210);
	gone = br;
	if_delete(&br);
	check("free walk: an ended bridge leaves every binding in every table, the mark greater",
	      !naming(&t, gone) && mark_of(7210) > mark);
	if_delete(&l3vx);
	check("free walk: an L3 binding loses its ended VXLAN device",
	      zl3vni && zl3vni_lookup(7211) == zl3vni && !zl3vni->binding->vxlan_if);

	zebra_l2_vxlanif_del(vx);
	if_delete(&vx);
	evpn_declared(false);
	zevpn_evpn_vrf_set(NULL);
}

/* The kind of a VXLAN device holds with its VNIs: a single device has its table */
static bool kind_agrees(const struct interface *ifp)
{
	const struct zebra_if *zif = ifp->info;
	const struct zebra_vxlan_vni_info *vi = &zif->l2info.vxl.vni_info;

	return vi->iftype != ZEBRA_VXLAN_IF_SVD || vi->vni_table;
}

static void device_kind_by_type(void)
{
	struct tables t;
	struct interface *br, *vx;
	struct zebra_if *zif;
	bool ok;

	tables_make(&t);
	br = bridge_new();
	vx = svd_new(br);
	svd_carry(vx, 7212, 32);
	SET_FLAG(vx->status, ZEBRA_INTERFACE_ACTIVE);
	bind_to(add_in(&t.sel, 7212), vx);
	link_update(vx, ZEBRA_IF_OTHER, br);
	ok = kind_agrees(vx) && !naming(&t, vx) && !in_table(&t.sel, 7212);
	check("type: a single VXLAN device given another type keeps no single-device kind without its VNI table",
	      ok);
	/* the VXLAN type back, up: the up walks the device's VNIs */
	if (ok) {
		vx->flags |= IFF_UP | IFF_RUNNING;
		link_update(vx, ZEBRA_IF_VXLAN, br);
		ok = kind_agrees(vx) && !naming(&t, vx) && !in_table(&t.sel, 7212);
	}
	check("type: a single VXLAN device given the VXLAN type back and up makes no instance", ok);
	zebra_l2_vxlanif_del(vx);
	if_delete(&vx);
	if_delete(&br);

	br = bridge_new();
	vx = vxlan_new(7213, 33, br);
	SET_FLAG(vx->status, ZEBRA_INTERFACE_ACTIVE);
	bind_to(add_in(&t.sel, 7213), vx);
	link_update(vx, ZEBRA_IF_OTHER, br);
	zif = vx->info;
	check("type: a traditional VXLAN device given another type claims its VNI no more",
	      !zif->l2info.vxl.vni_info.vni.vni && !in_table(&t.sel, 7213));
	if_delete(&vx);
	if_delete(&br);
	evpn_declared(false);
	zevpn_evpn_vrf_set(NULL);
}

/*
 * The change mark advances at every change of what a pull answers, also
 * where the facts change outside the binding's own writes.
 */
static void mark_follows_answer(void)
{
	struct zebra_l2info_bridge info = {};
	struct tables t;
	struct interface *br, *vx;
	uint64_t m;
	bool ok;

	tables_make(&t);
	zevpn_evpn_vrf_set(&t.sel);
	br = bridge_new();
	vx = vxlan_new(7301, 41, br);
	bind_to(zebra_evpn_add(7301), vx);

	zebra_l2_vxlanif_update_access_vlan(vx, 0);
	m = mark_of(7301);
	ok = zevpn_l2_target(7301).facts.gap == ZEVPN_GAP_VLAN_UNMAPPED;
	zebra_l2_vxlanif_update_access_vlan(vx, 41);
	ok = ok && zevpn_l2_target(7301).facts.gap == ZEVPN_GAP_NONE && mark_of(7301) > m;
	check("mark: greater when an unmapped VLAN is mapped again to the same VLAN", ok);

	m = mark_of(7301);
	info.bridge.vlan_aware = false;
	zebra_l2_bridge_add_update(br, &info);
	ok = zevpn_l2_target(7301).facts.tuple.vid == 0 && mark_of(7301) > m;
	m = mark_of(7301);
	info.bridge.vlan_aware = true;
	zebra_l2_bridge_add_update(br, &info);
	info.bridge.vlan_aware = false;
	zebra_l2_bridge_add_update(br, &info);
	info.bridge.vlan_aware = true;
	zebra_l2_bridge_add_update(br, &info);
	ok = ok && zevpn_l2_target(7301).facts.tuple.vid == 41 && mark_of(7301) > m;
	check("mark: greater when the bridge's VLAN filtering changes, also changed and back between two pulls",
	      ok);

	m = mark_of(7301);
	zebra_l2_bridge_del(br);
	ok = zevpn_l2_target(7301).facts.gap == ZEVPN_GAP_NO_BRIDGE && mark_of(7301) > m;
	m = mark_of(7301);
	zebra_l2_bridge_add_update(br, &info);
	ok = ok && zevpn_l2_target(7301).facts.gap == ZEVPN_GAP_NONE && mark_of(7301) > m;
	m = mark_of(7301);
	zebra_l2_bridge_del(br);
	zebra_l2_bridge_add_update(br, &info);
	ok = ok && mark_of(7301) > m;
	check("mark: greater when the bridge's link goes and comes, also both between two pulls",
	      ok);

	zebra_l2_vxlanif_del(vx);
	if_delete(&vx);
	if_delete(&br);
	evpn_declared(false);
	zevpn_evpn_vrf_set(NULL);
}

/* An ES of bond in br that bgpd knows */
static struct zebra_evpn_es *es_on(struct interface *bond, struct interface *br)
{
	esi_t esi = { .val = { 0x00, 0x00, 0x5e, 0x00, 0x53, 0x01, 0x02, 0x03, 0x04, 0x05 } };
	struct zebra_if *zif = bond->info;

	zebra_evpn_if_init(zif);
	enslave(bond, br);
	zebra_evpn_es_type0_esi_update(zif, &esi);
	if (zif->es_info.es)
		zif->es_info.es->flags |= ZEBRA_EVPNES_READY_FOR_BGP;
	return zif->es_info.es;
}

/* the ES-EVI of es and zevpn is one bgpd was told of */
static bool es_evi_sent(struct zebra_evpn_es *es, struct zebra_evpn *zevpn)
{
	struct zebra_evpn_es_evi *es_evi = es ? zebra_evpn_es_evi_find(es, zevpn) : NULL;

	return es_evi && CHECK_FLAG(es_evi->flags, ZEBRA_EVPNES_EVI_READY_FOR_BGP);
}

/* bgpd holds the instances of the selected table only: no other's end tells it anything */
static void nothing_sent_outside_selected(void)
{
	struct tables t;
	struct interface *br, *vx, *vx2, *bond, *svi;
	struct zebra_evpn_es *es;
	struct zebra_evpn *zevpn;
	uint32_t del, prefixdel;
	bool ok;

	bgp_session();
	tables_make(&t);
	br = bridge_new();
	vx = vxlan_new(7401, 51, br);
	vx2 = vxlan_new(7402, 52, br);
	bond = dev_new("bond", ZEBRA_IF_BOND);
	es = es_on(bond, br);

	/* made while the other table was selected, its ES-EVI sent then */
	zevpn = add_in(&t.other, 7401);
	bind_to(zevpn, vx);
	SET_FLAG(zevpn->flags, ZEVPN_READY_FOR_BGP);
	zebra_evpn_vl_mbr_ref(51, bond->info);
	ok = es_evi_sent(es, zevpn);
	zevpn = add_in(&t.other, 7402);
	bind_to(zevpn, vx2);
	SET_FLAG(zevpn->flags, ZEVPN_READY_FOR_BGP);
	zebra_evpn_vl_mbr_ref(52, bond->info);
	ok = ok && es_evi_sent(es, zevpn);

	/* the selected table's instance of 7401 takes its access bridge domain */
	bind_to(add_in(&t.sel, 7401), vx);
	del = bgp.local_es_evi_del_cnt;
	zebra_evpn_vxlan_del(in_table(&t.other, 7401));
	ok = ok && in_table(&t.sel, 7401) && bgp.local_es_evi_del_cnt == del;
	check("bgpd: the end of an instance outside the selected table sends no ES-EVI delete", ok);

	/* 7402's access bridge domain still names the other table's instance */
	del = bgp.local_es_evi_del_cnt;
	zebra_evpn_vxlan_del(in_table(&t.other, 7402));
	check("bgpd: its access bridge domain's release sends no ES-EVI delete either",
	      !in_table(&t.other, 7402) && bgp.local_es_evi_del_cnt == del);

	svi = dev_new("svi", ZEBRA_IF_VLAN);
	zevpn_evpn_vrf_set(&t.other);
	advertise_subnet(zebra_evpn_add(7403), svi);
	zevpn_evpn_vrf_set(&t.sel);
	prefixdel = bgp.prefixdel_cnt;
	zebra_evpn_vxlan_del(in_table(&t.other, 7403));
	check("bgpd: the end of an instance outside the selected table sends no prefix delete",
	      !in_table(&t.other, 7403) && bgp.prefixdel_cnt == prefixdel);

	zebra_evpn_vxlan_del(in_table(&t.sel, 7401));
	zebra_l2_vxlanif_del(vx);
	zebra_l2_vxlanif_del(vx2);
	if_delete(&svi);
	if_delete(&vx);
	if_delete(&vx2);
	evpn_declared(false);
	zevpn_evpn_vrf_set(NULL);
}

static void result_none(uint32_t id, struct zebra_dplane_ctx *ctx, void *arg)
{
}

static void register_refuses_none(void)
{
	check("requests: a class without a result function is refused",
	      zevpn_req_register(NULL, NULL) == ZEVPN_REQ_CLASS_NONE &&
		      zevpn_req_register(result_none, NULL) != ZEVPN_REQ_CLASS_NONE);
}

/*
 * EVPN goes off or on in the default VRF as a commit makes it: the
 * declaration, then the reconcile's first step, the settle of whether EVPN
 * is on, and the selection of the underlay where it goes on.
 */
static void evpn_goes(bool on)
{
	evpn_declared(on);
	zevpn_source_settle();
	if (on)
		zevpn_evpn_vrf_set(&zvrf_default);
}

static void mark_over_evpn_off(void)
{
	struct interface *br, *vx;
	uint64_t m;
	bool ok;

	bgp_session();
	default_vrf();
	evpn_goes(true);
	br = bridge_new();
	vx = vxlan_new(7501, 61, br);
	bind_to(zebra_evpn_add(7501), vx);

	/* EVPN off, the instance kept */
	m = mark_of(7501);
	evpn_goes(false);
	ok = zevpn_l2_target(7501).facts.gap == ZEVPN_GAP_EVPN_OFF && in_table(&zvrf_default, 7501);
	evpn_goes(true);
	ok = ok && zevpn_l2_target(7501).facts.gap == ZEVPN_GAP_NONE && mark_of(7501) > m;
	m = mark_of(7501);
	evpn_goes(false);
	evpn_goes(true);
	ok = ok && in_table(&zvrf_default, 7501) && mark_of(7501) > m;
	check("mark: greater for an instance kept while EVPN went off and on in the default VRF, also between two pulls",
	      ok);

	/* off with no EVPN VRF, the default one again when on */
	m = mark_of(7501);
	evpn_declared(false);
	zevpn_evpn_vrf_set(NULL);
	ok = !zrouter.evpn_vrf && zevpn_l2_target(7501).facts.gap == ZEVPN_GAP_EVPN_OFF &&
	     mark_of(7501) > m;
	m = mark_of(7501);
	evpn_goes(true);
	ok = ok && zrouter.evpn_vrf == &zvrf_default && mark_of(7501) > m;
	check("mark: greater when EVPN goes off to no EVPN VRF and on again in the default VRF",
	      ok);

	evpn_declared(false);
	zevpn_evpn_vrf_set(NULL);
	zebra_l2_vxlanif_del(vx);
	if_delete(&vx);
	if_delete(&br);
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

	facts_of_a_device();
	the_mark();
	install_without_device();
	end_from_own_table();
	access_bd_released_by_instance();
	access_bd_release_cost();
	device_end_in_every_table();
	device_end_kernel();
	device_end_by_type();
	bridge_vlan_table_end();
	device_end_cost();
	free_walk();
	device_kind_by_type();
	mark_follows_answer();
	nothing_sent_outside_selected();
	register_refuses_none();
	mark_over_evpn_off();

	printf("end.\n");
	/* the dataplane's provider and the requests it queued stay: no thread runs it */
	_exit(failed);
}
