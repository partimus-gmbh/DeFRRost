// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The adapter of zebra's EVPN instances (zebra/zebra_evpn_adapter.c) on
 * zebra's own objects: the facts of the remote MAC writes, the two pulls
 * with their change mark, the setter of the EVPN VRF, the remote MAC
 * install on an instance without a VXLAN device, and the end of an L2
 * instance with its device: released by its access bridge domains, and an
 * ended interface cleared from every binding.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <sys/syscall.h>
#include <linux/if.h>
#include <linux/if_bridge.h>
#include <linux/rtnetlink.h>

#include "lib/buffer.h"
#include "lib/command.h"
#include "lib/darr.h"
#include "lib/frrevent.h"
#include "lib/json.h"
#include "lib/memory.h"
#include "lib/monotime.h"
#include "lib/netlink_parser.h"
#include "lib/printfrr.h"
#include "lib/privs.h"
#include "lib/wheel.h"

#include "zebra/interface.h"
#include "zebra/rib.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_adapter.h"
#include "zebra/zebra_evpn_adapter_dev.h"
#include "zebra/zebra_evpn_domain.h"
#include "zebra/zebra_evpn_fdb_wire.h"
#include "zebra/zebra_evpn_l2.h"
#include "zebra/zebra_evpn_mac.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_evpn_mh_dp_fsm.h"
#include "zebra/zebra_evpn_req.h"
#include "zebra/zebra_l2.h"
#include "zebra/zebra_l2_bridge_if.h"
#include "zebra/zebra_mpls.h"
#include "zebra/zebra_neigh.h"
#include "zebra/zebra_nhg.h"
#include "zebra/zebra_nhg_private.h"
#include "zebra/zebra_ns.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_services.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zebra_vxlan_if.h"
#include "zebra/zebra_vxlan_private.h"
#include "zebra/zebra_evpn_vxlan.h"
#include "zebra/zserv.h"

#include "tests/zebra/test_evpn_fdb_answer.h"
#include "tests/zebra/test_evpn_l3_place.h"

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
 * The model mode and a commit's declaration of the domain (or of none) with
 * the default VRF as its underlay, the pass not run: EVPN is on while a VRF
 * is selected (zevpn_domain_select()).
 */
static void evpn_declared(bool on)
{
	zebra_vxlan_evpn_declared_set(on, VRF_DEFAULT_NAME);
}

/* The instances here are made by hand, without an inventory: the domain they are in serves */
__typeof__(zevpn_domain_transport) __wrap_zevpn_domain_transport;

bool __wrap_zevpn_domain_transport(void)
{
	return true;
}

/* and each one that is there is declared, as it is */
__typeof__(zevpn_entry_declared) __wrap_zevpn_entry_declared;

const struct zevpn_inst_entry *__wrap_zevpn_entry_declared(enum zevpn_inst_kind kind, vni_t vni,
							   const struct zevpn_inst_key *key)
{
	static struct zevpn_inst_entry e;
	const struct zebra_evpn *l2 = kind == ZEVPN_INST_L2 ? zebra_evpn_lookup(vni) : NULL;
	const struct zebra_l3vni *l3 = kind == ZEVPN_INST_L3 ? zl3vni_lookup(vni) : NULL;

	if (!l2 && !l3)
		return NULL;
	e = (struct zevpn_inst_entry){ .key = l2 ? l2->key : l3->key,
				       .vni = vni,
				       .incarnation = l2 ? l2->incarnation : l3->incarnation };
	return &e;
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
	zebra_l2_port_bridge_set(&d->vx_zif, &d->br);
	d->vx_zif.brslave_info.bridge_ifindex = br_index;
	/* told behind the bridge, which has no VLAN table here: no domain has the device */
	d->vx_zif.l2info.vxl.vni_info.vni.access_vlan = vid;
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
	struct zevpn_devices there = {
		.at.place = { .filters = true, .vlan = 20 },
		.vxlan = &d.vx,
		.bridge = &d.br,
	};
	struct zevpn_devices to;
	struct zebra_evpn *zevpn;
	uint64_t m0, m;
	bool ok;

	default_vrf();
	evpn_declared(true);
	zevpn_domain_select(&zvrf_default);
	devs_make(&d, 41, 42, 6001, 20, true);
	devs_make(&d2, 43, 44, 6001, 20, true);
	there.at.place.bridge.ifindex = d.br.ifindex;
	there.at.place.bridge.incarnation = zevpn_dev_live_incarnation(d.br.ifindex);
	zevpn = zebra_evpn_add(6001);
	zevpn_bind(zevpn->binding, &there, false);

	m0 = mark_of(6001);
	ok = m0 != 0 && mark_of(6001) == m0;
	/* a write of the same value takes none, neither does an SVI */
	zevpn_bind(zevpn->binding, &there, false);
	to = there;
	to.svi = &d2.br;
	zevpn_bind(zevpn->binding, &to, false);
	zevpn_bind(zevpn->binding, &there, false);
	ok = ok && mark_of(6001) == m0;
	check("mark: equal between two answers without a counted change, also over same-value and SVI writes",
	      ok);

	/* a detach and a reattach, a VLAN change and back, unmapped and mapped again */
	to = there;
	to.bridge = NULL;
	zevpn_bind(zevpn->binding, &to, false);
	zevpn_bind(zevpn->binding, &there, false);
	m = mark_of(6001);
	ok = m > m0;
	to = there;
	to.at.place.vlan = 21;
	zevpn_bind(zevpn->binding, &to, false);
	zevpn_bind(zevpn->binding, &there, false);
	ok = ok && mark_of(6001) > m;
	m = mark_of(6001);
	to.at.place.vlan = 0;
	zevpn_bind(zevpn->binding, &to, false);
	zevpn_bind(zevpn->binding, &there, false);
	ok = ok && mark_of(6001) > m;
	check("mark: greater after a detach and reattach, a VLAN changed and back, a VLAN unmapped and mapped again",
	      ok);

	/* EVPN off: the gap, with an instance present */
	zevpn_domain_select(NULL);
	ok = zevpn_l2_target(6001).facts.gap == ZEVPN_GAP_EVPN_OFF;
	zevpn_domain_select(&zvrf_default);
	ok = ok && zevpn_l2_target(6001).facts.gap == ZEVPN_GAP_NONE &&
	     zevpn_l2_target(6002).facts.gap == ZEVPN_GAP_NO_INSTANCE;
	check("pull: EVPN off answers its gap whatever instance exists, a VNI without one answers no instance",
	      ok);

	/* the setter: the VRF that is selected is no change, none is */
	m = mark_of(6001);
	zevpn_domain_select(&zvrf_default);
	ok = mark_of(6001) == m;
	zevpn_domain_select(NULL);
	zevpn_domain_select(&zvrf_default);
	ok = ok && mark_of(6001) > m;
	m = mark_of(6001);
	zvrf_other.vrf = zvrf_default.vrf;
	zebra_vxlan_init_tables(&zvrf_other);
	zevpn_domain_select(&zvrf_other);
	zevpn_domain_select(&zvrf_default);
	ok = ok && zebra_vrf_get_evpn() == &zvrf_default && mark_of(6001) > m;
	zevpn_domain_select(NULL);
	check("mark: the setter of the EVPN VRF takes a value only when the selection changes, also undone",
	      ok);

	to = (struct zevpn_devices){};
	zevpn_bind(zevpn->binding, &to, false);
	zebra_evpn_del(zevpn);
	evpn_declared(false);
}

/*
 * The end of an instance with its device. Devices are zebra's own, made as
 * the kernel's link add makes them. A case reads no instance through a
 * pointer kept from before an end: it looks instances up.
 */

/*
 * No full read runs here, it would end the instances the cases make by hand:
 * bgpd is told of each one as behind the first read.
 */
__typeof__(zebra_evpn_full_read_ahead) __wrap_zebra_evpn_full_read_ahead;

bool __wrap_zebra_evpn_full_read_ahead(void)
{
	return false;
}

/* EVPN on in the default VRF, or off: the domain declared or not, no pass run */
static void evpn_goes(bool on)
{
	evpn_declared(on);
	zevpn_domain_select(on ? &zvrf_default : NULL);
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
	zebra_l2_port_names_bridge(zif, br->ifindex);
	zebra_l2_port_bridge_set(zif, br);
}

/* A traditional VXLAN device of vni, mapped to vid in br */
static struct interface *vxlan_new(vni_t vni, vlanid_t vid, struct interface *br)
{
	struct interface *vx = dev_new("vx", ZEBRA_IF_VXLAN);
	struct zebra_if *zif = vx->info;

	zif->l2info.vxl.vni_info.iftype = ZEBRA_VXLAN_IF_VNI;
	zif->l2info.vxl.vni_info.vni.vni = vni;
	zif->l2info.vxl.vni_info.vni.access_vlan = vid;
	zebra_vxlan_if_vni_written(zif, &zif->l2info.vxl.vni_info.vni);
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
	zebra_vxlan_if_vni_written(zif, &tmp);
}

/* zevpn bound to vx as a device's add binds it: device, bridge, VLAN */
static void bind_to(struct zebra_evpn *zevpn, struct interface *vx)
{
	l2_on_vxlan(zevpn, vx);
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

static void l2_naming(struct zebra_evpn *zevpn, void *arg)
{
	struct naming *n = arg;

	n->count += binding_names(zevpn->binding, n->ifp);
}

static void l3_naming(struct hash_bucket *bucket, void *arg)
{
	const struct zebra_l3vni *zl3vni = bucket->data;
	struct naming *n = arg;

	n->count += binding_names(zl3vni->binding, n->ifp);
}

/* The bindings of the L2 and L3 instances that name ifp */
static int naming(const struct interface *ifp)
{
	struct naming n = { .ifp = ifp };

	zevpn_l2_walk(l2_naming, &n);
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
	bgp.generation = 1;
	TAILQ_INIT(&bgp.gr_info_queue);
	zserv_client_connected(&bgp);
	/* it has asked for all, as each does at its start */
	bgp.evpn_replay_all_cnt = 1;
}

static double seconds(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec + ts.tv_nsec / 1e9;
}

/*
 * The entries that zebra's walks of its hash tables went to. A cost is a number
 * of them: how long they take is up to the host.
 */
static uint64_t hash_entries;

__typeof__(hash_iterate) __real_hash_iterate;
__typeof__(hash_iterate) __wrap_hash_iterate;
__typeof__(hash_walk) __real_hash_walk;
__typeof__(hash_walk) __wrap_hash_walk;

void __wrap_hash_iterate(struct hash *hash, void (*func)(struct hash_bucket *bucket, void *arg),
			 void *arg)
{
	hash_entries += hashcount(hash);
	__real_hash_iterate(hash, func, arg);
}

void __wrap_hash_walk(struct hash *hash, int (*func)(struct hash_bucket *bucket, void *arg),
		      void *arg)
{
	hash_entries += hashcount(hash);
	__real_hash_walk(hash, func, arg);
}

static void access_bd_released_by_instance(void)
{
	struct interface *br, *vx;
	struct zebra_evpn *zevpn;
	uintptr_t gone;
	bool ok;

	evpn_goes(true);
	br = bridge_new();
	vx = vxlan_new(7101, 10, br);
	zevpn = zebra_evpn_add(7101);
	bind_to(zevpn, vx);
	gone = (uintptr_t)zevpn;
	ok = acc_bd_names(gone);
	/* detached from its bridge, then deleted */
	zebra_l2if_update_bridge_slave(vx, IFINDEX_INTERNAL);
	zebra_l2_vxlanif_del(vx);
	ok = ok && !zebra_evpn_lookup(7101) && !acc_bd_names(gone);
	check("access BD: an instance whose device left its bridge and was deleted is named by none",
	      ok);
	if_delete(&vx);
	if_delete(&br);

	br = bridge_new();
	zevpn = zebra_evpn_add(7103);
	vx = vxlan_new(7103, 12, br);
	l2_on_vxlan(zevpn, vx);
	gone = (uintptr_t)zevpn;
	ok = acc_bd_names(gone);
	l2_freed(zevpn);
	ok = ok && !acc_bd_names(gone);
	check("access BD: an instance without a device ended by its destructor is named by none",
	      ok);
	zebra_l2_vxlanif_del(vx);
	if_delete(&vx);
	if_delete(&br);
	evpn_goes(false);
}

static void access_bd_release_cost(void)
{
	enum { N = 4000 };
	static struct zebra_evpn *inst[N];
	struct interface *br, *vx;
	double start, took;
	uint64_t entries;
	int i;

	evpn_goes(true);
	br = bridge_new();
	vx = vxlan_new(1, 0, br);
	for (i = 0; i < N; i++) {
		inst[i] = zebra_evpn_add(20000 + i);
		zebra_evpn_acc_bd_follow(inst[i], br, 1 + i);
	}
	entries = hash_entries;
	start = seconds();
	for (i = 0; i < N; i++)
		l2_freed(inst[i]);
	took = seconds() - start;
	entries = hash_entries - entries;
	printf("cost: %d instances named by %d access BDs ended in %.3f s, %" PRIu64 " entries\n",
	       N, N, took, entries);
	check("cost: 4000 instances named by 4000 access BDs end without a walk of them", !entries);
	zebra_l2_vxlanif_del(vx);
	if_delete(&vx);
	if_delete(&br);
	evpn_goes(false);
}

static struct prefix subnet = { .family = AF_INET, .prefixlen = 24 };

static void advertise_subnet(struct zebra_evpn *zevpn, struct interface *svi)
{
	l2_on_svi(zevpn, svi);
	*darr_append(zevpn->subnets) = subnet;
	zevpn->subnets_vrf_id = VRF_DEFAULT;
}

static void device_end(void)
{
	struct zebra_vxlan_vni left = { .vni = 7205, .access_vlan = 25 };
	struct hash *map;
	struct interface *br, *vx, *svi;
	struct zebra_evpn *zevpn;
	uint32_t vnidel, prefixdel;

	bgp_session();
	subnet.u.prefix4.s_addr = htonl(0x0a000000);

	evpn_goes(true);
	br = bridge_new();
	vx = vxlan_new(7202, 21, br);
	zevpn = zebra_evpn_add(7202);
	bind_to(zevpn, vx);
	/* bgpd has it */
	SET_FLAG(zevpn->flags, ZEVPN_READY_FOR_BGP);
	zevpn->told = (struct zevpn_told){ .there = true, .session = bgp.generation };
	vnidel = bgp.vnidel_cnt;
	zebra_l2_vxlanif_del(vx);
	check("device: its delete ends its instance, one VNI delete",
	      !naming(vx) && !zebra_evpn_lookup(7202) && bgp.vnidel_cnt == vnidel + 1);
	if_delete(&vx);
	if_delete(&br);

	br = bridge_new();
	vx = vxlan_new(7203, 22, br);
	svi = dev_new("svi", ZEBRA_IF_VLAN);
	advertise_subnet(zebra_evpn_add(7203), svi);
	bind_to(zebra_evpn_lookup(7203), vx);
	prefixdel = bgp.prefixdel_cnt;
	zebra_l2_vxlanif_del(vx);
	check("subnets: the delete of a device deletes its instance's prefix once",
	      bgp.prefixdel_cnt == prefixdel + 1);
	if_delete(&vx);
	if_delete(&svi);
	if_delete(&br);

	br = bridge_new();
	vx = svd_new(br);
	svd_carry(vx, 7204, 24);
	svd_carry(vx, 7205, 25);
	bind_to(zebra_evpn_add(7204), vx);
	bind_to(zebra_evpn_add(7205), vx);
	map = zebra_vxlan_vni_table_create();
	(void)hash_get(map, &left, zebra_vxlan_vni_alloc);
	zebra_vxlan_if_vni_table_add_update(vx, map);
	check("device: a VNI removed from a single VXLAN device ends its instance, the other VNI's stays",
	      !zebra_evpn_lookup(7204) && zebra_evpn_lookup(7205) &&
		      zebra_evpn_lookup(7205)->binding->vxlan_if == vx);
	zebra_l2_vxlanif_del(vx);
	if_delete(&vx);
	if_delete(&br);
	evpn_goes(false);
}

static void device_end_kernel(void)
{
	struct ethaddr addr = { .octet = { 0x00, 0x00, 0x5e, 0x00, 0x53, 0x09 } };
	struct ipaddr vtep = { .ipa_type = IPADDR_V4 };
	struct interface *br, *vx;
	struct zebra_evpn *zevpn;
	struct zebra_mac *mac;
	uint32_t queued;

	vtep.ipaddr_v4.s_addr = htonl(0xc0000209);
	evpn_goes(true);
	br = bridge_new();
	vx = vxlan_new(7207, 27, br);
	zevpn = zebra_evpn_add(7207);
	bind_to(zevpn, vx);
	zebra_evpn_vtep_say(zevpn, &vtep, VXLAN_FLOOD_HEAD_END_REPL, 1);
	mac = zebra_evpn_mac_add(zevpn, &addr);
	mac->own.remote = ZEVPN_MAC_REMOTE_SAID;
	mac->fwd_info.r_vtep_ip = vtep;
	queued = dplane_get_in_queue_len();
	if_delete(&vx);
	check("kernel: a traditional device freed with no delete before ends its selected instance",
	      !zebra_evpn_lookup(7207));
	check("kernel: that end asks the kernel for nothing", dplane_get_in_queue_len() == queued);
	if_delete(&br);

	br = bridge_new();
	vx = svd_new(br);
	svd_carry(vx, 7208, 28);
	zevpn = zebra_evpn_add(7208);
	bind_to(zevpn, vx);
	zebra_evpn_vtep_say(zevpn, &vtep, VXLAN_FLOOD_HEAD_END_REPL, 1);
	queued = dplane_get_in_queue_len();
	if_delete(&vx);
	check("kernel: a single VXLAN device freed ends its instance before its VNI table, asking the kernel for nothing",
	      !zebra_evpn_lookup(7208) && dplane_get_in_queue_len() == queued);
	if_delete(&br);
	evpn_goes(false);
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
	dplane_ctx_set_ifp_master_ifindex(ctx, br->ifindex);
	dplane_ctx_set_ifp_flags(ctx, ifp->flags);
	zebra_if_dplane_result(ctx);
	dplane_ctx_fini(&ctx);
}

static void device_end_by_type(void)
{
	struct interface *br, *vx;
	bool ok;

	evpn_goes(true);
	br = bridge_new();
	vx = vxlan_new(7209, 29, br);
	SET_FLAG(vx->status, ZEBRA_INTERFACE_ACTIVE);
	bind_to(zebra_evpn_add(7209), vx);
	link_update(vx, ZEBRA_IF_OTHER, br);
	ok = !naming(vx) && !zebra_evpn_lookup(7209);
	link_update(vx, ZEBRA_IF_VXLAN, br);
	ok = ok && !naming(vx) && !zebra_evpn_lookup(7209);
	check("type: a VXLAN device given another type ends its instance, the VXLAN type back makes none",
	      ok);
	zebra_l2_vxlanif_del(vx);
	if_delete(&vx);
	if_delete(&br);
	evpn_goes(false);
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

/* A link message of the kernel: the device index is called name, in the VRF, up or down */
static void link_says(enum dplane_op_e op, const char *name, ifindex_t index,
		      enum zebra_iftype type, vrf_id_t vrf_id, bool up)
{
	struct zebra_dplane_ctx *ctx = dplane_ctx_alloc();

	dplane_ctx_set_op(ctx, op);
	dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_QUEUED);
	dplane_ctx_set_ifname(ctx, name);
	dplane_ctx_set_ifindex(ctx, index);
	dplane_ctx_set_ifp_vrf_id(ctx, vrf_id);
	dplane_ctx_set_ifp_family(ctx, AF_UNSPEC);
	dplane_ctx_set_ifp_zif_type(ctx, type);
	dplane_ctx_set_ifp_flags(ctx, up ? IFF_UP : 0);
	zebra_if_dplane_result(ctx);
	dplane_ctx_fini(&ctx);
}

/* The device goes: the kernel takes it down first */
static void link_ends(const char *name, ifindex_t index, enum zebra_iftype type, vrf_id_t vrf_id)
{
	link_says(DPLANE_OP_INTF_INSTALL, name, index, type, vrf_id, false);
	link_says(DPLANE_OP_INTF_DELETE, name, index, type, vrf_id, false);
}

/* The namespace and the VRFs find the interface called name by its index */
static bool is_at(ifindex_t index, const char *name, vrf_id_t vrf_id)
{
	struct interface *ifp = if_lookup_by_index_per_ns(zebra_ns_get(), index);

	return ifp && !strcmp(ifp->name, name) && ifp->ifindex == index &&
	       ifp->vrf->vrf_id == vrf_id && if_lookup_by_index(index, vrf_id) == ifp &&
	       if_lookup_by_name_per_ns(zebra_ns_get(), name) == ifp;
}

static int interface_counted(struct interface *ifp, void *arg)
{
	(*(unsigned int *)arg)++;
	return ZNS_WALK_CONTINUE;
}

static unsigned int interfaces(void)
{
	unsigned int n = 0;

	zebra_ns_ifp_walk(zebra_ns_get(), interface_counted, &n);
	return n;
}

#define INDEX_RED 5599

/*
 * One index is one interface in the namespace, and it has the name of the last
 * message with the index, whether the device is up or down.
 */
static void index_check(const char *kind, const char *what, bool ok)
{
	char name[128];

	snprintfrr(name, sizeof(name), "index: %s, %s", kind, what);
	check(name, ok);
}

static void one_index_one_interface(const char *kind, enum zebra_iftype type)
{
	const enum dplane_op_e add = DPLANE_OP_INTF_INSTALL;
	unsigned int before = interfaces();

	link_says(add, "ix", 5501, type, VRF_DEFAULT, false);
	link_says(add, "ix", 5502, type, VRF_DEFAULT, false);
	index_check(kind, "a new one for a name is found, the one before is not",
		    is_at(5502, "ix", VRF_DEFAULT) &&
			    !if_lookup_by_index_per_ns(zebra_ns_get(), 5501));
	link_ends("ix", 5502, type, VRF_DEFAULT);
	index_check(kind, "the delete leaves nothing behind", interfaces() == before);

	for (int up = 0; up < 2; up++) {
		link_says(add, "ix", 5511, type, VRF_DEFAULT, true);
		link_says(add, "ixold", 5511, type, VRF_DEFAULT, true);
		index_check(kind,
			    up ? "renamed while up it has the new name alone, again"
			       : "renamed while up it has the new name alone",
			    is_at(5511, "ixold", VRF_DEFAULT) && interfaces() == before + 1 &&
				    !if_lookup_by_name_per_ns(zebra_ns_get(), "ix"));
		link_says(add, "ix", 5512, type, VRF_DEFAULT, up);
		link_says(add, "ixold", 5511, type, VRF_DEFAULT, true);
		index_check(kind,
			    up ? "a new one of the old name that is up, and the renamed one"
			       : "a new one of the old name that is down, and the renamed one",
			    is_at(5512, "ix", VRF_DEFAULT) && is_at(5511, "ixold", VRF_DEFAULT));
		link_ends("ixold", 5511, type, VRF_DEFAULT);
		index_check(kind,
			    up ? "the renamed one goes alone"
			       : "the renamed one goes alone, the new one is down",
			    is_at(5512, "ix", VRF_DEFAULT) && interfaces() == before + 1);
		link_ends("ix", 5512, type, VRF_DEFAULT);
		index_check(kind,
			    up ? "the new one goes after it"
			       : "the new one that is down goes after it",
			    interfaces() == before);
	}

	link_says(add, "ix", 5521, type, VRF_DEFAULT, true);
	link_says(add, "ixold", 5521, type, VRF_DEFAULT, true);
	link_says(add, "ixold", 5521, type, INDEX_RED, true);
	index_check(kind, "renamed while up, then in a VRF",
		    is_at(5521, "ixold", INDEX_RED) && interfaces() == before + 1);
	link_says(add, "ix", 5522, type, VRF_DEFAULT, true);
	link_says(add, "ixold", 5521, type, INDEX_RED, true);
	index_check(kind, "a new one of the old name leaves it to the one in the VRF",
		    is_at(5522, "ix", VRF_DEFAULT) && is_at(5521, "ixold", INDEX_RED));
	link_ends("ixold", 5521, type, INDEX_RED);
	link_ends("ix", 5522, type, VRF_DEFAULT);
	index_check(kind, "both go, the one in the VRF first", interfaces() == before);
}

/*
 * A device deleted and made again between the opening of zebra's socket and
 * its read of the interfaces: the read has the new one, the messages of the
 * old one come after it and take the name down, those of the new one follow.
 */
static void old_delete_after_the_read(void)
{
	const enum dplane_op_e add = DPLANE_OP_INTF_INSTALL, del = DPLANE_OP_INTF_DELETE;
	unsigned int before = interfaces();

	link_says(add, "ix", 5532, ZEBRA_IF_BOND, VRF_DEFAULT, true);
	link_says(add, "ix", 5531, ZEBRA_IF_BOND, VRF_DEFAULT, false);
	link_says(del, "ix", 5531, ZEBRA_IF_BOND, VRF_DEFAULT, false);
	link_says(add, "ix", 5532, ZEBRA_IF_BOND, VRF_DEFAULT, false);
	link_says(add, "ix", 5532, ZEBRA_IF_BOND, VRF_DEFAULT, true);
	check("index: read, then the down and the delete of an older device of the name",
	      is_at(5532, "ix", VRF_DEFAULT) && interfaces() == before + 1);
	link_ends("ix", 5532, ZEBRA_IF_BOND, VRF_DEFAULT);

	link_says(add, "ix", 5534, ZEBRA_IF_BOND, VRF_DEFAULT, false);
	link_says(del, "ix", 5533, ZEBRA_IF_BOND, VRF_DEFAULT, false);
	link_says(add, "ix", 5534, ZEBRA_IF_BOND, VRF_DEFAULT, false);
	check("index: read, then the delete alone",
	      is_at(5534, "ix", VRF_DEFAULT) && interfaces() == before + 1);
	link_ends("ix", 5534, ZEBRA_IF_BOND, VRF_DEFAULT);
	check("index: nothing is left of either", interfaces() == before);
}

/*
 * A small kernel: two devices, three names, and what it says of each change.
 * Every order of so many changes, and zebra has the devices of the kernel
 * after each: by index and by name, up or down, and no other.
 */
#define KERNEL_DEVICES 2
#define KERNEL_NAMES   3
#define KERNEL_CHANGES 5

struct kernel_device {
	int name; /* -1: there is none */
	bool up;
};

struct kernel_says {
	enum dplane_op_e op;
	int device;
	struct kernel_device is;
};

struct kernel_walk {
	struct kernel_device now[KERNEL_DEVICES];
	struct kernel_says said[2 * KERNEL_CHANGES];
	int count;
	unsigned int before;
	unsigned int orders;
	unsigned int wrong, wrong_after_read;
};

static const char *const kernel_name[KERNEL_NAMES] = { "kn0", "kn1", "kn2" };

static void kernel_link(enum dplane_op_e op, int device, const struct kernel_device *is)
{
	link_says(op, kernel_name[is->name], 5541 + device, ZEBRA_IF_OTHER, VRF_DEFAULT, is->up);
}

static bool kernel_is_zebras(const struct kernel_walk *walk, const struct kernel_device *now)
{
	unsigned int devices = 0;
	const struct interface *ifp;

	for (int i = 0; i < KERNEL_DEVICES; i++) {
		if (now[i].name < 0)
			continue;
		devices++;
		if (!is_at(5541 + i, kernel_name[now[i].name], VRF_DEFAULT))
			return false;
		ifp = if_lookup_by_index(5541 + i, VRF_DEFAULT);
		if (!CHECK_FLAG(ifp->status, ZEBRA_INTERFACE_ACTIVE) ||
		    !!if_is_up(ifp) != now[i].up)
			return false;
	}
	return interfaces() == walk->before + devices;
}

static void kernel_ends(const struct kernel_device *now)
{
	for (int i = 0; i < KERNEL_DEVICES; i++)
		if (now[i].name >= 0)
			link_ends(kernel_name[now[i].name], 5541 + i, ZEBRA_IF_OTHER, VRF_DEFAULT);
}

/* The messages one by one, then once more behind a read of what they end with */
static void kernel_order(struct kernel_walk *walk)
{
	struct kernel_device now[KERNEL_DEVICES];
	const struct kernel_says *said;
	bool ok = true;

	for (int i = 0; i < KERNEL_DEVICES; i++)
		now[i].name = -1;
	for (int i = 0; i < walk->count; i++) {
		said = &walk->said[i];
		kernel_link(said->op, said->device, &said->is);
		now[said->device] = said->is;
		if (said->op == DPLANE_OP_INTF_DELETE)
			now[said->device].name = -1;
		ok = ok && kernel_is_zebras(walk, now);
	}
	walk->wrong += !ok;
	kernel_ends(now);

	for (int i = 0; i < KERNEL_DEVICES; i++)
		if (walk->now[i].name >= 0)
			kernel_link(DPLANE_OP_INTF_INSTALL, i, &walk->now[i]);
	for (int i = 0; i < walk->count; i++)
		kernel_link(walk->said[i].op, walk->said[i].device, &walk->said[i].is);
	walk->wrong_after_read += !kernel_is_zebras(walk, walk->now);
	kernel_ends(walk->now);
	walk->orders++;
}

static void kernel_says(struct kernel_walk *walk, enum dplane_op_e op, int device)
{
	walk->said[walk->count++] = (struct kernel_says){
		.op = op,
		.device = device,
		.is = walk->now[device],
	};
}

static void kernel_changes(struct kernel_walk *walk, int left)
{
	const enum dplane_op_e add = DPLANE_OP_INTF_INSTALL;
	struct kernel_device *dev;
	struct kernel_device was;
	int count = walk->count;
	bool used;

	if (!left) {
		kernel_order(walk);
		return;
	}

	for (int d = 0; d < KERNEL_DEVICES; d++) {
		dev = &walk->now[d];
		was = *dev;

		/* it comes, or is renamed */
		for (int n = 0; n < KERNEL_NAMES; n++) {
			used = false;
			for (int i = 0; i < KERNEL_DEVICES; i++)
				used = used || walk->now[i].name == n;
			if (used)
				continue;
			dev->name = n;
			kernel_says(walk, add, d);
			kernel_changes(walk, left - 1);
			walk->count = count;
			*dev = was;
		}
		if (was.name < 0)
			continue;

		dev->up = !was.up;
		kernel_says(walk, add, d);
		kernel_changes(walk, left - 1);
		walk->count = count;
		*dev = was;

		/* it goes, down first */
		if (was.up) {
			dev->up = false;
			kernel_says(walk, add, d);
		}
		kernel_says(walk, DPLANE_OP_INTF_DELETE, d);
		dev->name = -1;
		dev->up = false;
		kernel_changes(walk, left - 1);
		walk->count = count;
		*dev = was;
	}
}

static void index_is_the_kernels(void)
{
	struct kernel_walk walk = { .before = interfaces() };

	for (int i = 0; i < KERNEL_DEVICES; i++)
		walk.now[i].name = -1;
	kernel_changes(&walk, KERNEL_CHANGES);
	printf("%u orders of %u changes, wrong %u, behind a read %u\n", walk.orders,
	       KERNEL_CHANGES, walk.wrong, walk.wrong_after_read);
	check("index: every order of new, renamed, up, down and gone",
	      walk.orders > 1000 && !walk.wrong);
	check("index: every order of them again, behind a read of the end",
	      walk.orders > 1000 && !walk.wrong_after_read);
	check("index: nothing is left of any order", interfaces() == walk.before);
}

static void index_cases(void)
{
	static struct zebra_vrf zvrf_red;

	zvrf_red.vrf = vrf_get(INDEX_RED, "index-red");
	zvrf_red.vrf->info = &zvrf_red;
	zebra_vxlan_init_tables(&zvrf_red);
	old_delete_after_the_read();
	index_is_the_kernels();
	one_index_one_interface("bond", ZEBRA_IF_BOND);
	one_index_one_interface("VLAN device", ZEBRA_IF_VLAN);
	one_index_one_interface("bridge", ZEBRA_IF_BRIDGE);
	one_index_one_interface("another device", ZEBRA_IF_OTHER);
}

/* A kind's facts as zebra's parser gives them, no byte of an address zero */
static void link_facts(const char *name, ifindex_t index, enum zebra_iftype type)
{
	struct zebra_dplane_ctx *ctx = dplane_ctx_alloc();
	struct zebra_l2info_bridge bridge = { .bridge.vlan_aware = 1 };
	struct zebra_l2info_vxlan vxlan = { .vni_info.iftype = ZEBRA_VXLAN_IF_SVD };
	struct zebra_l2info_macvlan macvlan = { .mode = ZEBRA_MACVLAN_MODE_BRIDGE };
	struct zebra_l2info_vlan vlan = { .vid = 10 };
	struct zebra_l2info_gre gre = {
		.vtep_ip.ipa_type = IPADDR_V6,
		.vtep_ip_remote.ipa_type = IPADDR_V6,
		.ikey = 0x01020304,
		.okey = 0x05060708,
		.encap_flags = 0x0101,
	};

	memset(&gre.vtep_ip.ipaddr_v6, 0xfd, sizeof(gre.vtep_ip.ipaddr_v6));
	memset(&gre.vtep_ip_remote.ipaddr_v6, 0xfc, sizeof(gre.vtep_ip_remote.ipaddr_v6));
	dplane_ctx_set_op(ctx, DPLANE_OP_INTF_INSTALL);
	dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_QUEUED);
	dplane_ctx_set_ifname(ctx, name);
	dplane_ctx_set_ifindex(ctx, index);
	dplane_ctx_set_ifp_vrf_id(ctx, VRF_DEFAULT);
	dplane_ctx_set_ifp_family(ctx, AF_UNSPEC);
	dplane_ctx_set_ifp_zif_type(ctx, type);
	if (type == ZEBRA_IF_BRIDGE)
		dplane_ctx_set_ifp_bridge_info(ctx, &bridge);
	else if (type == ZEBRA_IF_VXLAN)
		dplane_ctx_set_ifp_vxlan_info(ctx, &vxlan);
	else if (type == ZEBRA_IF_VLAN)
		dplane_ctx_set_ifp_vlan_info(ctx, &vlan);
	else if (type == ZEBRA_IF_MACVLAN)
		dplane_ctx_set_ifp_macvlan_info(ctx, &macvlan);
	else if (type == ZEBRA_IF_GRE || type == ZEBRA_IF_IP6GRE || type == ZEBRA_IF_GRETAP ||
		 type == ZEBRA_IF_IP6GRETAP)
		dplane_ctx_set_ifp_gre_info(ctx, &gre);
	zebra_if_dplane_result(ctx);
	dplane_ctx_fini(&ctx);
}

static struct zebra_if *zif_of(const char *name)
{
	struct interface *ifp = if_lookup_by_name(name, VRF_DEFAULT);

	return ifp ? ifp->info : NULL;
}

/*
 * The kind's part of zif->l2info after an update made it one of type: what
 * the update carried for the kind, every other byte zero
 */
static bool part_is_of(struct zebra_if *zif, enum zebra_iftype type)
{
	union zebra_l2if_info want;

	memset(&want, 0, sizeof(want));
	switch (type) {
	case ZEBRA_IF_BRIDGE:
		if (!zif->l2info.br.bridge.vlan_table ||
		    zif->l2info.br.bridge.place.br_if != zif->ifp ||
		    !zevpn_vlan_idle(&zif->l2info.br.bridge.place))
			return false;
		want.br.bridge.place = zif->l2info.br.bridge.place;
		want.br.bridge.vlan_aware = 1;
		want.br.bridge.br_zif = zif;
		want.br.bridge.vlan_table = zif->l2info.br.bridge.vlan_table;
		break;
	case ZEBRA_IF_VLAN:
		want.vl.vid = 10;
		break;
	case ZEBRA_IF_MACVLAN:
		want.mvl.mode = ZEBRA_MACVLAN_MODE_BRIDGE;
		break;
	case ZEBRA_IF_GRE:
	case ZEBRA_IF_IP6GRE:
	case ZEBRA_IF_GRETAP:
	case ZEBRA_IF_IP6GRETAP:
		/* an update takes the local address only */
		want.gre.vtep_ip.ipa_type = IPADDR_V6;
		memset(&want.gre.vtep_ip.ipaddr_v6, 0xfd, sizeof(want.gre.vtep_ip.ipaddr_v6));
		break;
	case ZEBRA_IF_VXLAN:
		/* no VNI and no table before its add */
	case ZEBRA_IF_OTHER:
	case ZEBRA_IF_VRF:
	case ZEBRA_IF_VETH:
	case ZEBRA_IF_BOND:
	case ZEBRA_IF_DUMMY:
		break;
	}
	return !memcmp(&zif->l2info, &want, sizeof(want));
}

/* a bridge owns its VLAN table, a single VXLAN device its VNI table */
static const enum zebra_iftype owning_kinds[] = { ZEBRA_IF_BRIDGE, ZEBRA_IF_VXLAN };

/* every kind but the VRF, whose link message makes a VRF as well */
static const enum zebra_iftype all_kinds[] = {
	ZEBRA_IF_OTHER,	  ZEBRA_IF_VXLAN,  ZEBRA_IF_BRIDGE,    ZEBRA_IF_VLAN,
	ZEBRA_IF_MACVLAN, ZEBRA_IF_VETH,   ZEBRA_IF_BOND,      ZEBRA_IF_GRE,
	ZEBRA_IF_IP6GRE,  ZEBRA_IF_GRETAP, ZEBRA_IF_IP6GRETAP, ZEBRA_IF_DUMMY,
};

/* The live hash tables: each has one index */
static size_t tables_live(void)
{
	return allocated("Hash Index");
}

/* Each end of a device whose kind owns a table frees the table once */
static void kind_owner_ends(void)
{
	size_t tables = tables_live();
	bool deleted = true, renamed = true, reset = true, freed = true;
	struct interface *ifp;
	struct zebra_if *zif;

	for (size_t i = 0; i < array_size(owning_kinds); i++) {
		link_facts("ko1", 1001, owning_kinds[i]);
		deleted = deleted && tables_live() == tables + 1;
		link_named(DPLANE_OP_INTF_DELETE, "ko1", 1001, owning_kinds[i]);
		deleted = deleted && !zif_of("ko1") && tables_live() == tables;

		link_facts("ko2", 1002, owning_kinds[i]);
		link_facts("ko2b", 1002, owning_kinds[i]);
		renamed = renamed && !zif_of("ko2") && tables_live() == tables + 1;
		link_named(DPLANE_OP_INTF_DELETE, "ko2b", 1002, owning_kinds[i]);
		renamed = renamed && tables_live() == tables;

		/* a configured interface outlives its device, reset */
		link_facts("ko3", 1003, owning_kinds[i]);
		ifp = if_lookup_by_name("ko3", VRF_DEFAULT);
		ifp->configured = true;
		link_named(DPLANE_OP_INTF_DELETE, "ko3", 1003, owning_kinds[i]);
		zif = zif_of("ko3");
		reset = reset && zif && zif->zif_type == ZEBRA_IF_OTHER &&
			part_is_of(zif, ZEBRA_IF_OTHER) && tables_live() == tables;
		link_facts("ko3", 1003, owning_kinds[i]);
		reset = reset && tables_live() == tables + 1;
		ifp->configured = false;
		link_named(DPLANE_OP_INTF_DELETE, "ko3", 1003, owning_kinds[i]);
		reset = reset && tables_live() == tables;

		/* zebra's end: no delete came before */
		link_facts("ko4", 1004, owning_kinds[i]);
		ifp = if_lookup_by_name("ko4", VRF_DEFAULT);
		if_delete(&ifp);
		freed = freed && tables_live() == tables;
	}
	check("kind: a deleted bridge or single VXLAN device frees its table", deleted);
	check("kind: one renamed while down frees its table with its old name", renamed);
	check("kind: one whose interface is configured is reset without its table, made again it has a new one",
	      reset);
	check("kind: one freed with no delete before frees its table", freed);
}

/* A bridge keeps its VLAN table while it is one and ends as a bridge when it is not */
static void kind_bridge_ports(void)
{
	size_t tables = tables_live();
	struct hash *table;
	struct interface *vx;
	struct zebra_if *zif, *vx_zif;
	bool kept, gone[2];

	for (int i = 0; i < 2; i++) {
		/* the other kind at the same index, then at another one */
		ifindex_t index = 1011 + 10 * i;

		link_facts("kbr", index, ZEBRA_IF_BRIDGE);
		zif = zif_of("kbr");
		vx = vxlan_new(7301, 30, zif->ifp);
		vx_zif = vx->info;
		zebra_evpn_acc_vl_get(30, zif->ifp);
		table = zif->l2info.br.bridge.vlan_table;
		link_facts("kbr", index, ZEBRA_IF_BRIDGE);
		kept = zif->l2info.br.bridge.vlan_table == table &&
		       zebra_evpn_acc_vl_find_index(30, index);
		if (!i)
			check("kind: a bridge that stays a bridge keeps its VLAN table and its VLANs",
			      kept);

		link_facts("kbr", index + i, ZEBRA_IF_DUMMY);
		gone[i] = kept && tables_live() == tables &&
			  !zebra_evpn_acc_vl_find_index(30, index) && !vx_zif->brslave_info.br_if;
		zebra_l2_vxlanif_del(vx);
		if_delete(&vx);
		link_named(DPLANE_OP_INTF_DELETE, "kbr", index + i, ZEBRA_IF_DUMMY);
	}
	check("kind: a bridge given another kind frees its VLAN table and ends its access BDs, its port has no bridge",
	      gone[0]);
	check("kind: the same when the other kind comes with another index", gone[1]);
}

/*
 * A GRE device's endpoints are where a bridge's VLAN table is: the bridge
 * that takes its name and index has a table of its own, and its rename
 * while down frees that one
 */
static void kind_bridge_after_gre(void)
{
	size_t tables = tables_live();
	struct zebra_if *zif;

	link_facts("kga", 1040, ZEBRA_IF_IP6GRE);
	link_facts("kga", 1040, ZEBRA_IF_BRIDGE);
	zif = zif_of("kga");
	check("kind: a bridge at the name and index of an ip6gre device has a VLAN table of its own",
	      part_is_of(zif, ZEBRA_IF_BRIDGE) && tables_live() == tables + 1);
	link_facts("kgb", 1040, ZEBRA_IF_BRIDGE);
	link_named(DPLANE_OP_INTF_DELETE, "kgb", 1040, ZEBRA_IF_BRIDGE);
	check("kind: renamed while down and deleted it leaves no VLAN table behind",
	      !zif_of("kga") && tables_live() == tables);
}

/* Every change of kind: the new kind's part starts zeroed, the old kind's table is freed */
static void kind_every_change(void)
{
	size_t tables = tables_live();
	bool part = true, owned = true, left = true;
	enum zebra_iftype from, to;
	struct zebra_if *zif;

	for (size_t i = 0; i < array_size(all_kinds); i++) {
		for (size_t j = 0; j < array_size(all_kinds); j++) {
			from = all_kinds[i];
			to = all_kinds[j];
			if (from == to)
				continue;
			link_facts("kch", 1050, from);
			link_facts("kch", 1050, to);
			zif = zif_of("kch");
			if (!part_is_of(zif, to)) {
				printf("kind %d to %d: a part not its own\n", from, to);
				part = false;
			}
			if (tables_live() != tables + (to == ZEBRA_IF_BRIDGE)) {
				printf("kind %d to %d: %zu tables over\n", from, to,
				       tables_live() - tables);
				owned = false;
			}
			link_named(DPLANE_OP_INTF_DELETE, "kch", 1050, to);
			left = left && !zif_of("kch") && tables_live() == tables;
		}
	}
	check("kind: after every change of kind the new kind's part has its own facts only", part);
	check("kind: after every change of kind only a bridge has a table", owned);
	check("kind: a delete after every change of kind leaves nothing behind", left);
}

/* A bridge zebra has as up when its delete comes is gone with it, and its table */
static void kind_bridge_up_deleted(void)
{
	size_t tables = tables_live();
	struct interface *ifp;

	link_facts("kup", 1060, ZEBRA_IF_BRIDGE);
	ifp = if_lookup_by_name("kup", VRF_DEFAULT);
	SET_FLAG(ifp->flags, IFF_UP);
	link_named(DPLANE_OP_INTF_DELETE, "kup", 1060, ZEBRA_IF_BRIDGE);
	check("kind: a bridge deleted while up is gone, its VLAN table freed",
	      !zif_of("kup") && tables_live() == tables);
	link_named(DPLANE_OP_INTF_DELETE, "kup", 1060, ZEBRA_IF_BRIDGE);
	check("kind: a bridge deleted while up and deleted again frees its VLAN table once",
	      !zif_of("kup") && tables_live() == tables);
}

static void device_end_cost(void)
{
	enum { N = 4000 };
	struct interface *br, *vx;
	double start, took;
	uint64_t entries;
	int i;

	evpn_goes(true);
	br = bridge_new();
	vx = svd_new(br);
	for (i = 0; i < N; i++)
		svd_carry(vx, 30000 + i, 1 + i);
	for (i = 0; i < N; i++)
		bind_to(zebra_evpn_add(30000 + i), vx);
	entries = hash_entries;
	start = seconds();
	zebra_l2_vxlanif_del(vx);
	took = seconds() - start;
	entries = hash_entries - entries;
	printf("cost: a single VXLAN device of %d VNIs with %d instances deleted in %.3f s, %" PRIu64
	       " entries\n",
	       N, N, took, entries);
	/*
	 * the access BD of an instance has gone when its end walks them, and the
	 * device's VNIs are walked twice
	 */
	check("cost: a single VXLAN device of 4000 VNIs is deleted with one walk of the access BDs left each",
	      entries <= (uint64_t)N * (N - 1) / 2 + 2 * N && !zevpn_domain_l2_count());
	if_delete(&vx);
	if_delete(&br);
	evpn_goes(false);
}

static void free_walk(void)
{
	static struct zebra_vrf zvrf_red;
	struct interface *br, *vx, *svi, *l3vx;
	const struct interface *gone;
	struct zebra_if *svi_zif;
	struct zebra_l3vni *zl3vni;
	uint64_t mark;

	evpn_goes(true);
	br = bridge_new();
	vx = vxlan_new(7210, 30, br);
	svi = dev_new("svi", ZEBRA_IF_VLAN);
	svi_zif = svi->info;
	svi_zif->l2info.vl.vid = 30;
	zebra_if_link_set(svi_zif, br);
	svi_zif->link_ifindex = br->ifindex;
	zebra_l2_upper_set(svi_zif);
	bind_to(zebra_evpn_add(7210), vx);
	l2_on_svi(zebra_evpn_lookup(7210), svi);

	zvrf_red.vrf = vrf_get(42, "red");
	zvrf_red.vrf->info = &zvrf_red;
	/* as zebra makes every VRF's tables */
	zebra_vxlan_init_tables(&zvrf_red);
	l3vx = vxlan_new(7211, 0, NULL);
	/* an instance bound to its device, as one is that is held or live */
	zl3vni = zl3vni_add(&(struct zevpn_inst_key){ .kind = ZEVPN_INST_L3 }, 7211);
	l3_on_vxlan(zl3vni, l3vx);

	/* the pointers' values only, if_delete() clears them */
	gone = svi;
	if_delete(&svi);
	check("free walk: an ended SVI leaves every binding", !naming(gone));
	mark = mark_of(7210);
	gone = br;
	if_delete(&br);
	check("free walk: an ended bridge leaves every binding, the mark greater",
	      !naming(gone) && mark_of(7210) > mark);
	if_delete(&l3vx);
	check("free walk: an L3 binding loses its ended VXLAN device",
	      zl3vni && zl3vni_lookup(7211) == zl3vni && !zl3vni->binding->vxlan_if);

	zebra_l2_vxlanif_del(vx);
	if_delete(&vx);
	evpn_goes(false);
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
	struct interface *br, *vx;
	struct zebra_if *zif;
	bool ok;

	evpn_goes(true);
	br = bridge_new();
	vx = svd_new(br);
	svd_carry(vx, 7212, 32);
	SET_FLAG(vx->status, ZEBRA_INTERFACE_ACTIVE);
	bind_to(zebra_evpn_add(7212), vx);
	link_update(vx, ZEBRA_IF_OTHER, br);
	ok = kind_agrees(vx) && !naming(vx) && !zebra_evpn_lookup(7212);
	check("type: a single VXLAN device given another type keeps no single-device kind without its VNI table",
	      ok);
	/* the VXLAN type back, up: the up walks the device's VNIs */
	if (ok) {
		vx->flags |= IFF_UP | IFF_RUNNING;
		link_update(vx, ZEBRA_IF_VXLAN, br);
		ok = kind_agrees(vx) && !naming(vx) && !zebra_evpn_lookup(7212);
	}
	check("type: a single VXLAN device given the VXLAN type back and up makes no instance", ok);
	zebra_l2_vxlanif_del(vx);
	if_delete(&vx);
	if_delete(&br);

	br = bridge_new();
	vx = vxlan_new(7213, 33, br);
	SET_FLAG(vx->status, ZEBRA_INTERFACE_ACTIVE);
	bind_to(zebra_evpn_add(7213), vx);
	link_update(vx, ZEBRA_IF_OTHER, br);
	zif = vx->info;
	check("type: a traditional VXLAN device given another type claims its VNI no more",
	      !zif->l2info.vxl.vni_info.vni.vni && !zebra_evpn_lookup(7213));
	if_delete(&vx);
	if_delete(&br);
	evpn_goes(false);
}

/*
 * The change mark advances at every change of what a pull answers, also
 * where the facts change outside the binding's own writes.
 */
static void mark_follows_answer(void)
{
	struct zebra_l2info_bridge info = {};
	struct interface *br, *vx;
	uint64_t m;
	bool ok;

	evpn_goes(true);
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
	evpn_goes(false);
}

/* An ES of bond in br that bgpd knows */
/* the ES-EVI of es and zevpn is one bgpd was told of */
static void result_none(uint32_t id, struct zebra_dplane_ctx *ctx, void *arg)
{
}

static void register_refuses_none(void)
{
	check("requests: a class without a result function is refused",
	      zevpn_req_register(NULL, NULL) == ZEVPN_REQ_CLASS_NONE &&
		      zevpn_req_register(result_none, NULL) != ZEVPN_REQ_CLASS_NONE);
}

/* EVPN goes off or on in the default VRF as a commit makes it: the declaration, then the selection */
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
	ok = zevpn_l2_target(7501).facts.gap == ZEVPN_GAP_EVPN_OFF && zebra_evpn_lookup(7501);
	evpn_goes(true);
	ok = ok && zevpn_l2_target(7501).facts.gap == ZEVPN_GAP_NONE && mark_of(7501) > m;
	m = mark_of(7501);
	evpn_goes(false);
	evpn_goes(true);
	ok = ok && zebra_evpn_lookup(7501) && mark_of(7501) > m;
	check("mark: greater for an instance kept while EVPN went off and on in the default VRF, also between two pulls",
	      ok);

	/* off with no EVPN VRF, the default one again when on */
	m = mark_of(7501);
	evpn_goes(false);
	ok = !zebra_vrf_get_evpn() && zevpn_l2_target(7501).facts.gap == ZEVPN_GAP_EVPN_OFF &&
	     mark_of(7501) > m;
	m = mark_of(7501);
	evpn_goes(true);
	ok = ok && zebra_vrf_get_evpn() == &zvrf_default && mark_of(7501) > m;
	check("mark: greater when EVPN goes off to no EVPN VRF and on again in the default VRF",
	      ok);

	evpn_goes(false);
	zebra_l2_vxlanif_del(vx);
	if_delete(&vx);
	if_delete(&br);
}

static int no_results(struct dplane_ctx_list_head *ctxs)
{
	return 0;
}

/* the router advertisement wheel an interface's down stops, never run */
/* A link context of the kernel, coherent with zebra's parser */
static struct zebra_dplane_ctx *dev_ctx(enum dplane_op_e op, uint8_t family, ifindex_t ifindex,
					const char *name, enum zebra_iftype kind,
					enum zebra_slave_iftype slave, ifindex_t master,
					uint64_t flags, bool startup)
{
	struct zebra_dplane_ctx *ctx = dplane_ctx_alloc();

	dplane_ctx_set_op(ctx, op);
	dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_QUEUED);
	dplane_ctx_set_ifname(ctx, name);
	dplane_ctx_set_ifindex(ctx, ifindex);
	dplane_ctx_set_ifp_vrf_id(ctx, slave == ZEBRA_IF_SLAVE_VRF ? master : VRF_DEFAULT);
	dplane_ctx_set_ifp_family(ctx, family);
	dplane_ctx_set_ifp_zif_type(ctx, kind);
	dplane_ctx_set_ifp_zif_slave_type(ctx, master ? slave : ZEBRA_IF_SLAVE_NONE);
	dplane_ctx_set_ifp_master_ifindex(ctx, master);
	if (slave == ZEBRA_IF_SLAVE_BRIDGE)
		dplane_ctx_set_ifp_bridge_ifindex(ctx, master);
	dplane_ctx_set_ifp_flags(ctx, flags);
	dplane_ctx_set_startup(ctx, startup);
	return ctx;
}

/* The context through zebra's result loop */
static void dev_msg(enum dplane_op_e op, uint8_t family, ifindex_t ifindex, const char *name,
		    enum zebra_iftype kind, ifindex_t master, uint64_t flags, bool startup)
{
	struct zebra_dplane_ctx *ctx = dev_ctx(op, family, ifindex, name, kind,
					       ZEBRA_IF_SLAVE_BRIDGE, master, flags, startup);

	zebra_if_dplane_result(ctx);
	dplane_ctx_fini(&ctx);
}

static void rec_new(ifindex_t ifindex, const char *name, enum zebra_iftype kind, ifindex_t master)
{
	dev_msg(DPLANE_OP_INTF_INSTALL, AF_UNSPEC, ifindex, name, kind, master, 0, false);
}

static void rec_del(ifindex_t ifindex, const char *name)
{
	dev_msg(DPLANE_OP_INTF_DELETE, AF_UNSPEC, ifindex, name, ZEBRA_IF_OTHER, 0, 0, false);
}

struct rec_finding {
	ifindex_t ifindex;
	bool found;
	struct zevpn_dev_record rec;
};

static void rec_finder(const struct zevpn_dev_record *r, void *arg)
{
	struct rec_finding *f = arg;

	if (r->ifindex == f->ifindex) {
		f->found = true;
		f->rec = *r;
	}
}

/* The record of ifindex as the show reads it, false for none */
static bool rec_of(ifindex_t ifindex, struct zevpn_dev_record *rec)
{
	struct rec_finding f = { .ifindex = ifindex };

	zevpn_dev_walk(rec_finder, &f);
	if (f.found)
		*rec = f.rec;
	return f.found;
}

static uint64_t class_count(enum zevpn_dev_class c)
{
	return zevpn_dev_stats()->classes[c];
}

/* One device record per kernel index, through zebra's result loop */
static void device_records(void)
{
	struct zevpn_dev_record port, br, r, before;
	struct interface *ifp;
	uint64_t n, resolved, lost;

	/* the start dump names the bridge before its own message */
	resolved = zevpn_dev_stats()->resolved;
	dev_msg(DPLANE_OP_INTF_INSTALL, AF_UNSPEC, 5001, "rp1", ZEBRA_IF_DUMMY, 5002, 0, true);
	rec_of(5001, &before);
	dev_msg(DPLANE_OP_INTF_INSTALL, AF_UNSPEC, 5002, "rb1", ZEBRA_IF_BRIDGE, 0, 0, true);
	check("record: a port made before its bridge is unseen, the bridge's make binds it with the same number",
	      before.attachment.state == ZEVPN_MASTER_UNSEEN && rec_of(5001, &port) &&
		      rec_of(5002, &br) && port.attachment.state == ZEVPN_MASTER_BOUND &&
		      port.attachment.incarnation == br.incarnation &&
		      port.attachment.number == before.attachment.number &&
		      zevpn_dev_stats()->resolved == resolved + 1);

	/* an unseen port, an unknown delete of its master, a make there */
	lost = zevpn_dev_stats()->lost;
	resolved = zevpn_dev_stats()->resolved;
	n = class_count(ZEVPN_DEV_UNKNOWN_DELETE);
	rec_new(5011, "rp2", ZEBRA_IF_DUMMY, 5012);
	rec_del(5012, "rb2gone");
	rec_new(5012, "rb2", ZEBRA_IF_BRIDGE, 0);
	check("record: an unseen port whose master index has an unknown delete stays lost through a make there",
	      rec_of(5011, &port) && port.attachment.state == ZEVPN_MASTER_LOST &&
		      class_count(ZEVPN_DEV_UNKNOWN_DELETE) == n + 1 &&
		      zevpn_dev_stats()->lost == lost + 1 &&
		      zevpn_dev_stats()->resolved == resolved);

	/* an up rename: the index has another struct of zebra */
	dev_msg(DPLANE_OP_INTF_INSTALL, AF_UNSPEC, 5021, "upa", ZEBRA_IF_DUMMY, 0, IFF_UP, false);
	rec_of(5021, &before);
	n = class_count(ZEVPN_DEV_RENAMED);
	dev_msg(DPLANE_OP_INTF_INSTALL, AF_UNSPEC, 5021, "upb", ZEBRA_IF_DUMMY, 0, IFF_UP, false);
	ifp = if_lookup_by_name("upb", VRF_DEFAULT);
	check("record: an up rename keeps the incarnation and takes the name, as zebra's struct has it",
	      rec_of(5021, &r) && r.incarnation == before.incarnation && !strcmp(r.name, "upb") &&
		      class_count(ZEVPN_DEV_RENAMED) == n + 1 && ifp && ifp->ifindex == 5021 &&
		      !if_lookup_by_name("upa", VRF_DEFAULT));

	/* a delete zebra cannot name */
	rec_new(5031, "dla", ZEBRA_IF_DUMMY, 0);
	n = class_count(ZEVPN_DEV_ENDED);
	rec_del(5031, "dlunknown");
	check("record: a delete under a name zebra does not know ends the record of its index",
	      !rec_of(5031, &r) && class_count(ZEVPN_DEV_ENDED) == n + 1);

	/* a delete and a remake at one index */
	rec_new(5041, "rma", ZEBRA_IF_DUMMY, 0);
	rec_of(5041, &before);
	rec_del(5041, "rma");
	rec_new(5041, "rmb", ZEBRA_IF_DUMMY, 0);
	check("record: a delete and remake at one index gives a greater incarnation and a new number",
	      rec_of(5041, &r) && r.incarnation > before.incarnation &&
		      r.attachment.number > before.attachment.number);

	/* a move between two bridges */
	rec_new(5051, "mb1", ZEBRA_IF_BRIDGE, 0);
	rec_new(5052, "mb2", ZEBRA_IF_BRIDGE, 0);
	rec_new(5053, "mp", ZEBRA_IF_DUMMY, 5051);
	rec_of(5053, &before);
	n = class_count(ZEVPN_DEV_ATTACHMENT);
	rec_new(5053, "mp", ZEBRA_IF_DUMMY, 5052);
	rec_of(5052, &br);
	check("record: a move between bridges is an attachment change, a new number, the same incarnation",
	      rec_of(5053, &r) && r.attachment.state == ZEVPN_MASTER_BOUND &&
		      r.attachment.incarnation == br.incarnation &&
		      r.attachment.number > before.attachment.number &&
		      r.incarnation == before.incarnation &&
		      class_count(ZEVPN_DEV_ATTACHMENT) == n + 1);
}

/* A device moved into a VRF takes zebra's VRF move branch, the record its master */
static void device_record_vrf_move(void)
{
	struct zebra_dplane_ctx *ctx;
	struct zevpn_dev_record r, vrf;
	struct interface *ifp;

	static struct zebra_vrf zvrf_move;

	zvrf_move.vrf = vrf_get(5061, "rec-red");
	zvrf_move.vrf->info = &zvrf_move;
	zebra_vxlan_init_tables(&zvrf_move);
	rec_new(5061, "rec-red", ZEBRA_IF_OTHER, 0);
	rec_new(5062, "vm1", ZEBRA_IF_DUMMY, 0);
	ctx = dev_ctx(DPLANE_OP_INTF_INSTALL, AF_UNSPEC, 5062, "vm1", ZEBRA_IF_DUMMY,
		      ZEBRA_IF_SLAVE_VRF, 5061, 0, false);
	zebra_if_dplane_result(ctx);
	dplane_ctx_fini(&ctx);
	ifp = if_lookup_by_index_per_ns(zebra_ns_get(), 5062);
	check("record: a move into a VRF takes the VRF branch, the record bound to the VRF device's",
	      ifp && ifp->vrf->vrf_id == 5061 && rec_of(5062, &r) && rec_of(5061, &vrf) &&
		      r.attachment.state == ZEVPN_MASTER_BOUND &&
		      r.attachment.incarnation == vrf.incarnation &&
		      r.slave_type == ZEBRA_IF_SLAVE_VRF);
}

/* Contexts that carry no facts of a device */
static void device_record_ignored(void)
{
	const struct zevpn_dev_stats *st = zevpn_dev_stats();
	struct zevpn_dev_record before, r;
	struct zebra_dplane_ctx *ctx;
	uint64_t ignored, bridge, inet6, update, total;

	rec_new(5071, "ig", ZEBRA_IF_DUMMY, 0);
	rec_of(5071, &before);
	ignored = class_count(ZEVPN_DEV_IGNORED);
	bridge = st->families[AF_BRIDGE][ZEVPN_DEV_COUNT_INSTALL];
	inet6 = st->families[AF_INET6][ZEVPN_DEV_COUNT_INSTALL] +
		st->families[AF_INET6][ZEVPN_DEV_COUNT_DELETE];
	update = st->families[AF_UNSPEC][ZEVPN_DEV_COUNT_UPDATE];
	dev_msg(DPLANE_OP_INTF_INSTALL, AF_BRIDGE, 5071, "ig", ZEBRA_IF_DUMMY, 0, IFF_UP, false);
	dev_msg(DPLANE_OP_INTF_INSTALL, AF_INET6, 5071, "ig", ZEBRA_IF_DUMMY, 0, IFF_UP, false);
	dev_msg(DPLANE_OP_INTF_DELETE, AF_INET6, 5071, "ig", ZEBRA_IF_DUMMY, 0, 0, false);
	dev_msg(DPLANE_OP_INTF_UPDATE, AF_UNSPEC, 5071, "ig", ZEBRA_IF_DUMMY, 0, IFF_UP, false);
	check("record: AF_BRIDGE, AF_INET6 and queued update contexts change no record, each counted by family",
	      rec_of(5071, &r) && !memcmp(&r, &before, sizeof(r)) &&
		      class_count(ZEVPN_DEV_IGNORED) == ignored + 4 &&
		      st->families[AF_BRIDGE][ZEVPN_DEV_COUNT_INSTALL] == bridge + 1 &&
		      st->families[AF_INET6][ZEVPN_DEV_COUNT_INSTALL] +
				      st->families[AF_INET6][ZEVPN_DEV_COUNT_DELETE] ==
			      inet6 + 2 &&
		      st->families[AF_UNSPEC][ZEVPN_DEV_COUNT_UPDATE] == update + 1);

	/* a result of zebra's own write is no kernel observation */
	total = 0;
	for (int i = 0; i < ZEVPN_DEV_CLASSES; i++)
		total += st->classes[i];
	ctx = dev_ctx(DPLANE_OP_INTF_UPDATE, AF_UNSPEC, 5071, "ig", ZEBRA_IF_DUMMY,
		      ZEBRA_IF_SLAVE_NONE, 0, IFF_UP, false);
	dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_SUCCESS);
	zebra_if_dplane_result(ctx);
	dplane_ctx_fini(&ctx);
	for (int i = 0; i < ZEVPN_DEV_CLASSES; i++)
		total -= st->classes[i];
	check("record: a result context of zebra's own write does not reach the intake",
	      total == 0);
}

/* The start dump, then live messages of the same index */
static void device_record_startup(void)
{
	struct zevpn_dev_record dump, r;
	uint64_t n = class_count(ZEVPN_DEV_UNCHANGED);

	dev_msg(DPLANE_OP_INTF_INSTALL, AF_UNSPEC, 5081, "sd1", ZEBRA_IF_DUMMY, 0, 0, true);
	rec_of(5081, &dump);
	dev_msg(DPLANE_OP_INTF_INSTALL, AF_UNSPEC, 5081, "sd1", ZEBRA_IF_DUMMY, 0, 0, false);
	check("record: a dump NEW then an identical live NEW keeps madeAtStartup and is unchanged",
	      rec_of(5081, &r) && r.made_at_startup && dump.made_at_startup &&
		      r.incarnation == dump.incarnation &&
		      class_count(ZEVPN_DEV_UNCHANGED) == n + 1);

	/* an older live delete and remake queued behind the dump */
	dev_msg(DPLANE_OP_INTF_INSTALL, AF_UNSPEC, 5082, "sd2", ZEBRA_IF_DUMMY, 0, 0, true);
	rec_of(5082, &dump);
	rec_del(5082, "sd2");
	rec_new(5082, "sd2", ZEBRA_IF_DUMMY, 0);
	check("record: start dump contexts then an older live delete and remake give two incarnations",
	      rec_of(5082, &r) && r.incarnation > dump.incarnation && !r.made_at_startup);
}

static size_t if_count(void)
{
	struct vrf *vrf = vrf_lookup_by_id(VRF_DEFAULT);
	struct interface *ifp;
	size_t n = 0;

	RB_FOREACH (ifp, if_name_head, &vrf->ifaces_by_name)
		n++;
	return n;
}

/* The intake alone decides nothing */
static void device_record_intake_alone(void)
{
	struct zebra_dplane_ctx *ctx;
	struct zevpn_dev_intake in;
	uint32_t queued = dplane_get_in_queue_len();
	size_t bindings = bindings_live();
	uint32_t held = zevpn_req_held(0);
	uint64_t discarded = zevpn_req_discarded(0);
	size_t ifs = if_count();

	ctx = dev_ctx(DPLANE_OP_INTF_INSTALL, AF_UNSPEC, 5091, "alone", ZEBRA_IF_BRIDGE,
		      ZEBRA_IF_SLAVE_NONE, 0, IFF_UP, false);
	in = zevpn_dev_intake(ctx);
	dplane_ctx_fini(&ctx);
	ctx = dev_ctx(DPLANE_OP_INTF_DELETE, AF_UNSPEC, 5091, "alone", ZEBRA_IF_BRIDGE,
		      ZEBRA_IF_SLAVE_NONE, 0, 0, false);
	zevpn_dev_intake(ctx);
	dplane_ctx_fini(&ctx);
	check("record: the intake alone changes no queue, request, binding or interface",
	      in.dev_class == ZEVPN_DEV_MADE && in.has_record && !in.had_record &&
		      dplane_get_in_queue_len() == queued && bindings_live() == bindings &&
		      zevpn_req_held(0) == held && zevpn_req_discarded(0) == discarded &&
		      if_count() == ifs && !if_lookup_by_index_per_ns(zebra_ns_get(), 5091));
}

static void intake(enum dplane_op_e op, ifindex_t ifindex, ifindex_t master)
{
	struct zebra_dplane_ctx *ctx = dev_ctx(op, AF_UNSPEC, ifindex, "cost", ZEBRA_IF_DUMMY,
					       ZEBRA_IF_SLAVE_BRIDGE, master, 0, false);

	zevpn_dev_intake(ctx);
	dplane_ctx_fini(&ctx);
}

/* The resolver walks only the waiting ports of the index it settles */
static void device_record_cost(void)
{
	enum { N = 4000 };
	const struct zevpn_dev_stats *st = zevpn_dev_stats();
	uint64_t visits;
	double start, took;
	int i;

	for (i = 0; i < N; i++)
		intake(DPLANE_OP_INTF_INSTALL, 10000 + i, 9999);
	visits = st->visits;
	start = seconds();
	intake(DPLANE_OP_INTF_INSTALL, 9999, 0);
	took = seconds() - start;
	printf("cost: one master made with %d waiting ports in %.3f s, %" PRIu64 " visits\n", N,
	       took, st->visits - visits);
	check("cost: one master with 4000 waiting ports visits 4000 at its make",
	      st->visits - visits == N);
	for (i = 0; i < N; i++)
		intake(DPLANE_OP_INTF_DELETE, 10000 + i, 0);
	intake(DPLANE_OP_INTF_DELETE, 9999, 0);

	for (i = 0; i < N; i++)
		intake(DPLANE_OP_INTF_INSTALL, 20000 + i, 30000 + i);
	visits = st->visits;
	start = seconds();
	for (i = 0; i < N; i++)
		intake(DPLANE_OP_INTF_INSTALL, 30000 + i, 0);
	took = seconds() - start;
	printf("cost: %d masters made with one waiting port each in %.3f s, %" PRIu64 " visits\n",
	       N, took, st->visits - visits);
	check("cost: 4000 ports on 4000 distinct masters visit 4000 in all",
	      st->visits - visits == N);
	for (i = 0; i < N; i++) {
		intake(DPLANE_OP_INTF_DELETE, 20000 + i, 0);
		intake(DPLANE_OP_INTF_DELETE, 30000 + i, 0);
	}
}

/* zebra's end: the records go, every later context is refused */
/* What a user sees of "show evpn device" */
static char *device_show_by(const char *cmd)
{
	struct vty *vty = vty_new();
	char *out;

	vty->type = VTY_TERM;
	vty->node = VIEW_NODE;
	assert(cmd_execute(vty, cmd, NULL, 0) == CMD_SUCCESS);
	out = buffer_getstr(vty->obuf);
	vty_close(vty);
	return out;
}

static char *device_show(void)
{
	return device_show_by("show evpn device");
}

/* The one line of a device in the text show, by its name */
static bool device_line(const char *out, const char *name, char *line, size_t len)
{
	const char *at = strstr(out, name), *end;

	if (!at || strstr(at + 1, name))
		return false;
	while (at > out && at[-1] != '\n')
		at--;
	end = at + strcspn(at, "\r\n");
	snprintfrr(line, len, "%.*s", (int)(end - at), at);
	return true;
}

/* The text show has the count n behind name in its line that starts with head */
static bool device_count(const char *out, const char *head, const char *name, uint64_t n)
{
	const char *line = strstr(out, head);
	char all[512], want[64];

	if (!line)
		return false;
	snprintfrr(all, sizeof(all), "%.*s,", (int)strcspn(line, "\r\n"), line);
	snprintfrr(want, sizeof(want), " %s %" PRIu64 ",", name, n);
	return strstr(all, want);
}

/* An update that changes nothing but IFF_UP and IFF_RUNNING shows in the text */
static void device_record_text(void)
{
	static const char *const changes[ZEVPN_DEV_CHANGES] = {
		"attachment", "kind",	       "name",	  "slaveType",	   "flags",
		"link",	      "mac",	       "vlanId",  "vlanFiltering", "vxlanMode",
		"vni",	      "sourceAddress", "udpPort", "remoteAddress",
	};
	const struct zevpn_dev_stats *st = zevpn_dev_stats();
	char down[256] = "", up[256] = "";
	bool lines, counts = true;
	uint64_t updated;
	char *out;

	rec_new(5201, "txtdev", ZEBRA_IF_DUMMY, 0);
	updated = class_count(ZEVPN_DEV_UPDATED);
	out = device_show();
	lines = device_line(out, "txtdev", down, sizeof(down));
	XFREE(MTYPE_TMP, out);

	dev_msg(DPLANE_OP_INTF_INSTALL, AF_UNSPEC, 5201, "txtdev", ZEBRA_IF_DUMMY, 0,
		IFF_UP | IFF_RUNNING, false);
	out = device_show();
	lines = lines && device_line(out, "txtdev", up, sizeof(up));
	printf("text: down \"%s\"\ntext: up   \"%s\"\n", down, up);
	check("text: a device that comes up has one line with its flags, up and running, another one than before",
	      lines && class_count(ZEVPN_DEV_UPDATED) == updated + 1 && strcmp(down, up) &&
		      strstr(down, " 0x0 ") && strstr(up, " 0x41 "));

	for (int i = 0; i < ZEVPN_DEV_CLASSES; i++)
		counts = counts &&
			 device_count(out, "Classes:", zevpn_dev_class_name(i), st->classes[i]);
	for (int i = 0; i < ZEVPN_DEV_CHANGES; i++)
		counts = counts && device_count(out, "Changes:", changes[i], st->changes[i]);
	check("text: the counters of classes and changes are the ones of the records", counts);
	counts = device_count(out, "Family unspec:", "install",
			      st->families[AF_UNSPEC][ZEVPN_DEV_COUNT_INSTALL]) &&
		 device_count(out, "Family unspec:", "delete",
			      st->families[AF_UNSPEC][ZEVPN_DEV_COUNT_DELETE]) &&
		 device_count(out, "Family unspec:", "update",
			      st->families[AF_UNSPEC][ZEVPN_DEV_COUNT_UPDATE]) &&
		 device_count(out, "Family bridge:", "install",
			      st->families[AF_BRIDGE][ZEVPN_DEV_COUNT_INSTALL]) &&
		 device_count(out, "Unseen masters:", "resolved", st->resolved) &&
		 device_count(out, "Unseen masters:", "lost", st->lost) &&
		 device_count(out, "Unseen masters:", "resolverVisits", st->visits);
	check("text: so are the counters of families and of unseen masters", counts);
	XFREE(MTYPE_TMP, out);
}

/* A NEW with the facts its message says */
static void rec_facts(ifindex_t ifindex, const char *name, enum zebra_iftype kind,
		      const struct zevpn_link_facts *facts)
{
	struct zebra_dplane_ctx *ctx = dev_ctx(DPLANE_OP_INTF_INSTALL, AF_UNSPEC, ifindex, name,
					       kind, ZEBRA_IF_SLAVE_NONE, 0, 0, false);

	dplane_ctx_set_ifp_link_facts(ctx, facts);
	zebra_if_dplane_result(ctx);
	dplane_ctx_fini(&ctx);
}

/* what the hook told: the device, and which of the two records there was */
static struct {
	unsigned int count;
	ifindex_t ifindex;
	bool had, has;
	int64_t before, after;
} told_change;

static int change_told(ifindex_t ifindex, const struct zevpn_dev_intake *in)
{
	told_change.count++;
	told_change.ifindex = ifindex;
	told_change.had = in->had_record;
	told_change.has = in->has_record;
	told_change.before = in->before.incarnation;
	told_change.after = in->after.incarnation;
	return 0;
}

/* Exactly one change was told since the last call, of this device */
static bool change_is(ifindex_t ifindex, bool had, bool has)
{
	bool is = told_change.count == 1 && told_change.ifindex == ifindex &&
		  told_change.had == had && told_change.has == has;

	told_change.count = 0;
	return is;
}

static bool change_none(void)
{
	bool none = !told_change.count;

	told_change.count = 0;
	return none;
}

/* What moves a device to another bridge, or can, is told, and nothing else */
static void device_record_told(void)
{
	struct zevpn_link_facts facts = { .vxlan_mode = ZEVPN_VXLAN_MODE_UNKNOWN };
	const struct zevpn_dev_record *r;
	int64_t made;
	bool ok;

	hook_register(zevpn_dev_changed, change_told);
	told_change.count = 0;

	rec_new(5801, "tb1", ZEBRA_IF_BRIDGE, 0);
	ok = change_is(5801, false, true);
	rec_new(5803, "tp", ZEBRA_IF_DUMMY, 5802);
	ok = change_is(5803, false, true) && ok;
	r = zevpn_dev_record_of(5803);
	ok = ok && r && r->ifindex == 5803 && !strcmp(r->name, "tp") && !zevpn_dev_record_of(5802);
	check("record: a device that is made is told, and its record is found by its index", ok);

	rec_new(5802, "tb2", ZEBRA_IF_BRIDGE, 0);
	check("record: a bridge that comes behind its port is told alone",
	      change_is(5802, false, true));

	rec_new(5803, "tp", ZEBRA_IF_DUMMY, 5802);
	dev_msg(DPLANE_OP_INTF_INSTALL, AF_UNSPEC, 5803, "tp", ZEBRA_IF_DUMMY, 5802, IFF_UP, false);
	check("record: a message that says the same, or another flag, is not told", change_none());

	dev_msg(DPLANE_OP_INTF_INSTALL, AF_UNSPEC, 5803, "tp2", ZEBRA_IF_DUMMY, 5802, IFF_UP,
		false);
	ok = change_is(5803, true, true);
	rec_new(5803, "tp2", ZEBRA_IF_DUMMY, 5801);
	ok = change_is(5803, true, true) && ok;
	rec_new(5803, "tp2", ZEBRA_IF_DUMMY, 0);
	ok = change_is(5803, true, true) && ok;
	rec_new(5803, "tp2", ZEBRA_IF_BOND, 0);
	ok = change_is(5803, true, true) && ok;
	check("record: another name, bridge, none, or another kind is told", ok);

	rec_facts(5804, "tv", ZEBRA_IF_VXLAN, &facts);
	ok = change_is(5804, false, true);
	facts.vxlan_mode = ZEVPN_VXLAN_MODE_SINGLE;
	rec_facts(5804, "tv", ZEBRA_IF_VXLAN, &facts);
	ok = change_is(5804, true, true) && ok;
	check("record: the mode of a VXLAN device is told", ok);

	made = zevpn_dev_record_of(5803)->incarnation;
	rec_del(5803, "tp2");
	ok = told_change.before == made && change_is(5803, true, false) &&
	     !zevpn_dev_record_of(5803);
	rec_new(5803, "tp3", ZEBRA_IF_BOND, 0);
	ok = ok && told_change.after > made && change_is(5803, false, true);
	rec_del(5899, "nobody");
	check("record: an end is told, one of a device without a record is not",
	      ok && change_none());

	rec_del(5803, "tp3");
	rec_del(5804, "tv");
	rec_del(5801, "tb1");
	rec_del(5802, "tb2");
	hook_unregister(zevpn_dev_changed, change_told);
}

#define NSHOWN 8

/* The facts in the order of both outputs */
static const char *const shown_keys[NSHOWN] = {
	"mac", "vlanId",	"vlanFiltering", "vxlanMode",
	"vni", "sourceAddress", "udpPort",	 "remoteAddress",
};

/* The device's object in the JSON show has the keys of want with its values and no other */
static bool device_json_is(const char *name, const char *const want[NSHOWN])
{
	char *out = device_show_by("show evpn device json");
	json_object *js = json_tokener_parse(out), *devs, *d, *v;
	bool found = false, same = true;

	assert(js && json_object_object_get_ex(js, "devices", &devs));
	for (size_t i = 0; i < json_object_array_length(devs) && !found; i++) {
		d = json_object_array_get_idx(devs, i);
		json_object_object_get_ex(d, "name", &v);
		found = !strcmp(json_object_get_string(v), name);
		for (int k = 0; found && k < NSHOWN; k++) {
			bool has = json_object_object_get_ex(d, shown_keys[k], &v);

			if (has != !!want[k] ||
			    (has && strcmp(json_object_to_json_string(v), want[k])))
				same = false;
		}
		if (found && !same)
			printf("json: %s\n", json_object_to_json_string(d));
	}
	json_object_put(js);
	XFREE(MTYPE_TMP, out);
	return found && same;
}

/* The device's line in the text show ends with the same facts */
static bool device_text_is(const char *name, const char *const want[NSHOWN])
{
	char *out = device_show(), line[512] = "", end[256] = "";
	bool found = device_line(out, name, line, sizeof(line));
	size_t n = 0, len = strlen(line);

	XFREE(MTYPE_TMP, out);
	for (int k = 0; k < NSHOWN; k++) {
		const char *w = want[k];
		int quoted = w && *w == '"';

		if (!w)
			continue;
		if (!strcmp(w, "null"))
			w = "none";
		n += snprintfrr(end + n, sizeof(end) - n, "%s %s %.*s", n ? "," : "",
				shown_keys[k], (int)strlen(w) - 2 * quoted, w + quoted);
	}
	if (found && len > n && line[len - n - 1] == ' ' && !strcmp(line + len - n, end))
		return true;
	printf("text: \"%s\", not \"%s\"\n", line, end);
	return false;
}

static bool device_shows(const char *name, const char *const want[NSHOWN])
{
	bool json = device_json_is(name, want), text = device_text_is(name, want);

	return json && text;
}

#define UNKNOWN "\"unknown\""

/* What a message says of a VXLAN device reaches its record, the counters and the show */
static void device_record_vxlan_facts(void)
{
	static const char *const told[NSHOWN] = {
		"\"02:00:00:00:00:09\"", NULL,	 NULL,	 "\"perVni\"", "5301",
		"\"10.0.0.1\"",		 "4789", "null",
	};
	static const char *const single[NSHOWN] = {
		"\"02:00:00:00:00:09\"", NULL,	 NULL,	 "\"single\"", "null",
		"\"2001:db8::1\"",	 "4789", "null",
	};
	static const char *const untold[NSHOWN] = { UNKNOWN, NULL,    NULL,    UNKNOWN,
						    UNKNOWN, UNKNOWN, UNKNOWN, UNKNOWN };
	const uint32_t changed = ZEVPN_DEV_CHG_VXLAN_MODE | ZEVPN_DEV_CHG_VNI |
				 ZEVPN_DEV_CHG_SOURCE;
	const struct zevpn_dev_stats *st = zevpn_dev_stats();
	struct zevpn_link_facts f = {
		.mac_fact = ZEVPN_FACT_VALUE,
		.mac = { { 2, 0, 0, 0, 0, 9 } },
		.vxlan_mode = ZEVPN_VXLAN_MODE_PER_VNI,
		.vni_fact = ZEVPN_FACT_VALUE,
		.vni = 5301,
		.source_fact = ZEVPN_FACT_VALUE,
		.source = { .ipa_type = IPADDR_V4, .ipaddr_v4.s_addr = htonl(0x0a000001) },
		.udp_port_fact = ZEVPN_FACT_VALUE,
		.udp_port = 4789,
		.remote_fact = ZEVPN_FACT_NONE,
	};
	uint64_t before[ZEVPN_DEV_CHANGES];
	struct zevpn_dev_record r;
	bool ok = true;

	rec_facts(5301, "fvxdev", ZEBRA_IF_VXLAN, &f);
	check("facts: a VXLAN device's are in its record and in both outputs",
	      rec_of(5301, &r) && r.facts.vni == 5301 && r.facts.udp_port == 4789 &&
		      device_shows("fvxdev", told));

	f.vxlan_mode = ZEVPN_VXLAN_MODE_SINGLE;
	f.vni_fact = ZEVPN_FACT_NONE;
	f.vni = 0;
	f.source.ipa_type = IPADDR_V6;
	assert(inet_pton(AF_INET6, "2001:db8::1", &f.source.ipaddr_v6) == 1);
	memcpy(before, st->changes, sizeof(before));
	rec_facts(5301, "fvxdev", ZEBRA_IF_VXLAN, &f);
	for (int i = 0; i < ZEVPN_DEV_CHANGES; i++)
		ok = ok && st->changes[i] == before[i] + CHECK_FLAG(changed >> i, 1);
	check("facts: a change counts under each changed fact and no other", ok);
	check("facts: a single VXLAN device shows no VNI and its IPv6 source",
	      device_shows("fvxdev", single));

	memset(&f, 0, sizeof(f));
	rec_facts(5301, "fvxdev", ZEBRA_IF_VXLAN, &f);
	check("facts: a message that says none of them leaves unknown in both outputs",
	      device_shows("fvxdev", untold));
}

/* A device shows the facts of its kind only, whatever its message says */
static void device_record_kind_facts(void)
{
	static const char *const on[NSHOWN] = { "null", NULL, "true" };
	static const char *const off[NSHOWN] = { "null", NULL, "false" };
	static const char *const untold[NSHOWN] = { UNKNOWN, NULL, UNKNOWN };
	static const char *const id[NSHOWN] = { "null", "0" };
	static const char *const address[NSHOWN] = { "null" };
	struct zevpn_link_facts f = { .mac_fact = ZEVPN_FACT_NONE,
				      .filtering = ZEVPN_FILTERING_ON,
				      .vlan_id_fact = ZEVPN_FACT_VALUE };
	bool ok;

	rec_facts(5302, "fbrdev", ZEBRA_IF_BRIDGE, &f);
	ok = device_shows("fbrdev", on);
	f.filtering = ZEVPN_FILTERING_OFF;
	rec_facts(5302, "fbrdev", ZEBRA_IF_BRIDGE, &f);
	ok = device_shows("fbrdev", off) && ok;
	rec_facts(5303, "fvldev", ZEBRA_IF_VLAN, &f);
	rec_facts(5304, "fdmdev", ZEBRA_IF_DUMMY, &f);
	check("facts: a device shows its kind's only: a bridge its filtering, a VLAN device its id",
	      device_shows("fvldev", id) && device_shows("fdmdev", address) && ok);
	memset(&f, 0, sizeof(f));
	rec_facts(5302, "fbrdev", ZEBRA_IF_BRIDGE, &f);
	check("facts: a bridge whose message does not say its filtering shows unknown, not false",
	      device_shows("fbrdev", untold));
}

/*
 * The VLANs of a VXLAN port. The monotonic clock stands still and only the
 * case moves it, each question of zebra is held here, and its answer goes
 * through zebra's result loop when the case gives it.
 */
static bool clock_held;
static int64_t clock_usec;

int clock_gettime(clockid_t id, struct timespec *ts)
{
	if (id != CLOCK_MONOTONIC || !clock_held)
		return syscall(SYS_clock_gettime, id, ts);
	ts->tv_sec = clock_usec / 1000000;
	ts->tv_nsec = clock_usec % 1000000 * 1000;
	return 0;
}

static struct {
	/* how many questions there were, and the last one */
	int count;
	unsigned int ports;
	struct dplane_port_vlan_ask asks[DPLANE_PORT_VLAN_PORTS];
	/* the dataplane takes none */
	bool refused;
} question;

/* What the context that goes through the result loop has */
static struct {
	struct dplane_port_vlan ports[DPLANE_PORT_VLAN_PORTS];
	unsigned int count;
	int64_t usec;
} answer;

__typeof__(dplane_port_vlan_read) __wrap_dplane_port_vlan_read;
__typeof__(dplane_ctx_get_port_vlans) __wrap_dplane_ctx_get_port_vlans;
__typeof__(dplane_ctx_get_port_vlan_read_usec) __wrap_dplane_ctx_get_port_vlan_read_usec;

enum zebra_dplane_result __wrap_dplane_port_vlan_read(const struct dplane_port_vlan_ask *asks,
						      unsigned int count)
{
	question.count++;
	question.ports = count;
	memcpy(question.asks, asks, count * sizeof(*asks));
	return question.refused ? ZEBRA_DPLANE_REQUEST_FAILURE : ZEBRA_DPLANE_REQUEST_QUEUED;
}

struct dplane_port_vlan *__wrap_dplane_ctx_get_port_vlans(struct zebra_dplane_ctx *ctx,
							  unsigned int *count)
{
	*count = answer.count;
	return answer.ports;
}

int64_t __wrap_dplane_ctx_get_port_vlan_read_usec(const struct zebra_dplane_ctx *ctx)
{
	return answer.usec;
}

static void sentinel(struct event *event)
{
	*(bool *)EVENT_ARG(event) = true;
}

/* Everything zebra has to do at this time */
static void port_run(void)
{
	/* an event can add one: the result loop, then the next question */
	for (int i = 0; i < 5; i++) {
		struct event event;
		bool done = false;

		event_add_event(zrouter.master, sentinel, &done, 0, NULL);
		while (!done && event_fetch(zrouter.master, &event))
			event_call(&event);
	}
}

static void port_wait(int64_t usec)
{
	clock_usec += usec;
	port_run();
}

/* A read of one VLAN, with a tunnel id or, below 0, none */
struct one_vlan {
	vlanid_t vlan;
	int64_t id;
	uint16_t flags;
};

static char port_msgs[DPLANE_PORT_VLAN_READS][256];

static void port_read_of(int read, ifindex_t ifindex, const struct one_vlan *v, int err)
{
	struct dplane_port_vlan_dump *dump = &answer.ports[0].reads[read];
	struct nlmsghdr *h = (struct nlmsghdr *)port_msgs[read];
	struct br_vlan_msg *bvm = NLMSG_DATA(h);
	struct bridge_vlan_info info = {};
	struct rtattr *entry, *tunnel;

	dump->asked = true;
	dump->answered = true;
	dump->err = err;
	if (err)
		return;
	memset(h, 0, sizeof(port_msgs[read]));
	h->nlmsg_len = NLMSG_LENGTH(sizeof(*bvm));
	h->nlmsg_type = RTM_NEWVLAN;
	bvm->family = AF_BRIDGE;
	bvm->ifindex = ifindex;
	info.vid = v->vlan;
	info.flags = v->flags;
	if (v->vlan) {
		entry = nl_attr_nest(h, sizeof(port_msgs[read]), BRIDGE_VLANDB_ENTRY);
		nl_attr_put(h, sizeof(port_msgs[read]), BRIDGE_VLANDB_ENTRY_INFO, &info,
			    sizeof(info));
		nl_attr_put8(h, sizeof(port_msgs[read]), BRIDGE_VLANDB_ENTRY_STATE,
			     BR_STATE_FORWARDING);
		if (v->id >= 0) {
			tunnel = nl_attr_nest(h, sizeof(port_msgs[read]),
					      BRIDGE_VLANDB_ENTRY_TUNNEL_INFO);
			nl_attr_put32(h, sizeof(port_msgs[read]), BRIDGE_VLANDB_TINFO_ID, v->id);
			nl_attr_nest_end(h, tunnel);
		}
		nl_attr_nest_end(h, entry);
	}
	dump->msgs = port_msgs[read];
	dump->len = NLMSG_ALIGN(h->nlmsg_len);
}

/* The last question comes back, its reads took usec */
static void port_back(int64_t usec)
{
	struct zebra_dplane_ctx *ctx = dplane_ctx_alloc();

	dplane_ctx_set_op(ctx, DPLANE_OP_PORT_VLAN_READ);
	answer.usec = usec;
	dplane_provider_enqueue_to_zebra(ctx);
	port_run();
}

/* What the last question asked, with no port read */
static void port_unread(void)
{
	memset(&answer, 0, sizeof(answer));
	answer.count = question.ports;
	for (unsigned int i = 0; i < question.ports; i++)
		answer.ports[i].ask = question.asks[i];
}

/* The first port of the last question was read, both reads say v or have err */
static void port_answer(const struct one_vlan *v, int err, int64_t usec)
{
	port_unread();
	monotime(&answer.ports[0].began);
	for (int i = 0; i < DPLANE_PORT_VLAN_READS; i++)
		if (!i || !err)
			port_read_of(i, question.asks[0].ifindex, v, err);
	port_back(usec);
}

/* Something of a device's "port" in the JSON show, NULL for null or nothing */
static const char *port_says(const char *name, const char *key, const char *of)
{
	static char said[512];
	char *out = device_show_by("show evpn device json");
	json_object *js = json_tokener_parse(out), *devs, *v;
	const char *is = NULL;

	assert(js && json_object_object_get_ex(js, "devices", &devs));
	for (size_t i = 0; i < json_object_array_length(devs); i++) {
		json_object *d = json_object_array_get_idx(devs, i);

		json_object_object_get_ex(d, "name", &v);
		if (strcmp(json_object_get_string(v), name))
			continue;
		if (json_object_object_get_ex(d, "port", &v) &&
		    json_object_object_get_ex(v, key, &v) && v &&
		    (!of || (json_object_object_get_ex(v, of, &v) && v))) {
			strlcpy(said, json_object_to_json_string(v), sizeof(said));
			is = said;
		}
	}
	json_object_put(js);
	XFREE(MTYPE_TMP, out);
	return is;
}

static bool port_is(const char *name, const char *key, const char *of, const char *want)
{
	const char *is = port_says(name, key, of);

	if (is && want && !strcmp(is, want))
		return true;
	if (!is && !want)
		return true;
	printf("%s: %s is %s, not %s\n", name, key, is ? is : "null", want ? want : "null");
	return false;
}

#define ROWS_NONE "[ ]"
#define ROW(vlan, vni)                                                                            \
	"[ { \"vlan\": " vlan ", \"end\": " vlan ", \"vni\": " vni                                \
	", \"state\": \"forwarding\" } ]"

/* Not seen, or these rows with no reason to doubt them */
static bool port_seen(const char *name, const char *rows)
{
	return port_is(name, "seen", NULL, rows ? "true" : "false") &&
	       port_is(name, "vlans", NULL, rows) &&
	       (!rows || port_is(name, "askedAgain", NULL, NULL));
}

/* zebra asked once more since then, for this one port */
static bool port_asked(int before, ifindex_t ifindex)
{
	return question.count == before + 1 && question.ports == 1 &&
	       question.asks[0].ifindex == ifindex;
}

/* A message about the VLANs of a port, by the result loop */
static void port_bell(enum dplane_op_e op, ifindex_t ifindex)
{
	struct zebra_vxlan_vlan_array *none = XCALLOC(MTYPE_VLAN_CHANGE_ARR, sizeof(*none));
	struct zebra_dplane_ctx *ctx = dplane_ctx_alloc();

	dplane_ctx_set_op(ctx, op);
	dplane_ctx_set_vlan_ifindex(ctx, ifindex);
	dplane_ctx_set_vxlan_vlan_array(ctx, none);
	dplane_provider_enqueue_to_zebra(ctx);
	port_run();
}

#define PORT_BR	 6001
#define PORT_BR2 6002
#define PORT_VX	 6003
#define PORT_VX2 6004

static const struct one_vlan vlan_10 = { 10, 1 }, vlan_20 = { 20, 2020 }, vlan_zero = { 30, 0 };

static void port_seen_and_asked_again(void)
{
	struct zevpn_dev_record r;
	int before = question.count;
	bool ok;

	rec_new(PORT_BR, "pbr1", ZEBRA_IF_BRIDGE, 0);
	rec_new(PORT_BR2, "pbr2", ZEBRA_IF_BRIDGE, 0);
	rec_new(PORT_VX, "pvx", ZEBRA_IF_VXLAN, 0);
	port_run();
	check("port: a VXLAN device in no bridge is not asked for",
	      question.count == before && port_is("pvx", "standing", NULL, "\"none\"") &&
		      port_seen("pvx", NULL) && !port_says("pbr1", "standing", NULL));

	rec_new(PORT_VX, "pvx", ZEBRA_IF_VXLAN, PORT_BR);
	port_run();
	assert(rec_of(PORT_VX, &r));
	check("port: one that joins a bridge is asked for at once, by its numbers, and is not seen yet",
	      port_asked(before, PORT_VX) && question.asks[0].incarnation == r.incarnation &&
		      question.asks[0].attachment == r.attachment.number &&
		      port_is("pvx", "standing", NULL, "\"current\"") && port_seen("pvx", NULL));
	port_answer(&vlan_10, 0, 1000);
	check("port: an answer whose two reads say the same is what was seen",
	      port_seen("pvx", ROW("10", "1")));

	/* each message about it, by the way it comes */
	ok = true;
	for (int i = 0; i < 3; i++) {
		before = question.count;
		if (i == 0)
			port_bell(DPLANE_OP_VLAN_INSTALL, PORT_VX);
		else if (i == 1)
			port_bell(DPLANE_OP_VLAN_DELETE, PORT_VX);
		else
			dev_msg(DPLANE_OP_INTF_INSTALL, AF_BRIDGE, PORT_VX, "pvx", ZEBRA_IF_VXLAN,
				PORT_BR, 0, false);
		port_run();
		ok = ok && port_is("pvx", "askedAgain", "why", "\"a message\"") &&
		     question.count == before;
		port_wait(99999);
		ok = ok && question.count == before;
		port_wait(1);
		ok = ok && port_asked(before, PORT_VX);
		port_answer(i % 2 ? &vlan_10 : &vlan_20, 0, 1000);
		ok = ok && port_seen("pvx", i % 2 ? ROW("10", "1") : ROW("20", "2020"));
	}
	check("port: each kind of message about it has it asked again 100 ms after it was asked",
	      ok);

	before = question.count;
	port_wait(29999999);
	ok = question.count == before;
	port_wait(1);
	check("port: without a message it is asked again after 30 s",
	      ok && port_asked(before, PORT_VX));
	port_answer(&(struct one_vlan){}, 0, 1000);
	check("port: one without VLANs is seen and has none", port_seen("pvx", ROWS_NONE));
}

/* Answers that are not taken: the record stays, and the port has its hold */
static void port_not_taken(void)
{
	int before;
	char *show;
	bool ok;

	port_wait(30000000);
	port_answer(&vlan_10, 0, 1000);
	port_wait(30000000);
	before = question.count;
	port_answer(&vlan_zero, 0, 1000);
	ok = port_is("pvx", "vlans", NULL, ROW("10", "1")) &&
	     port_is("pvx", "askedAgain", "why", "\"unreadable\"") &&
	     port_is("pvx", "unreadable", "count", "1") &&
	     port_is("pvx", "unreadable", "what", "\"a tunnel id outside 1 to 16777215\"");
	port_bell(DPLANE_OP_VLAN_INSTALL, PORT_VX);
	port_wait(199999);
	ok = ok && question.count == before;
	port_wait(1);
	check("port: an answer that cannot be read leaves the record, a message does not cut its hold",
	      ok && port_asked(before, PORT_VX));

	port_answer(NULL, -EOPNOTSUPP, 1000);
	ok = port_is("pvx", "vlans", NULL, ROW("10", "1")) &&
	     port_is("pvx", "askedAgain", "why", "\"an error of the kernel\"") &&
	     port_is("pvx", "error", NULL, "\"Operation not supported\"");
	for (int i = 0; i < 4; i++) {
		int64_t hold = MIN(400000 << i, 1000000);

		before = question.count;
		port_wait(hold - 1);
		ok = ok && question.count == before;
		port_wait(1);
		ok = ok && port_asked(before, PORT_VX);
		port_answer(NULL, -EOPNOTSUPP, 1000);
	}
	check("port: a kernel that refuses the request is asked once a second", ok);

	/* the same errno: the kernel's own, or that of a second read without an end */
	port_wait(1000000);
	port_unread();
	port_read_of(0, PORT_VX, &vlan_20, 0);
	port_read_of(1, PORT_VX, &vlan_20, -EIO);
	port_back(1000);
	ok = port_is("pvx", "askedAgain", "why", "\"an error of the kernel\"") &&
	     port_is("pvx", "error", NULL, "\"Input\\/output error\"");
	port_wait(1000000);
	port_unread();
	port_read_of(0, PORT_VX, &vlan_20, 0);
	port_read_of(1, PORT_VX, &vlan_20, -EIO);
	answer.ports[0].reads[1].answered = false;
	port_back(1000);
	check("port: a read without its end is told apart from an error with the same number",
	      ok && port_is("pvx", "askedAgain", "why", "\"an answer that is not whole\"") &&
		      port_is("pvx", "error", NULL, NULL));
	port_wait(1000000);
	port_unread();
	port_read_of(0, PORT_VX, &vlan_20, 0);
	port_read_of(1, PORT_VX, &vlan_10, 0);
	port_back(1000);
	ok = port_is("pvx", "askedAgain", "why", "\"two reads that differ\"") &&
	     port_is("pvx", "vlans", NULL, ROW("10", "1"));
	show = device_show_by("show evpn device");
	check("port: why answers could not be read is told until one is taken, whatever came behind them",
	      port_is("pvx", "unreadable", "count", "1") &&
		      port_is("pvx", "unreadable", "what",
			      "\"a tunnel id outside 1 to 16777215\"") &&
		      strstr(show, "unreadable 1 times: a tunnel id outside 1 to 16777215"));
	XFREE(MTYPE_TMP, show);
	port_wait(1000000);
	port_answer(&vlan_20, 0, 1000);
	check("port: two reads that differ are not taken, the next answer is",
	      ok && port_seen("pvx", ROW("20", "2020")) &&
		      port_is("pvx", "unreadable", NULL, NULL));
}

/* A question ends once, however it comes back */
static void port_question_ends(void)
{
	int before;
	bool ok;

	port_wait(30000000);
	before = question.count;
	port_unread();
	port_back(0);
	ok = port_is("pvx", "askedAgain", "why", "\"not read\"") &&
	     port_is("pvx", "vlans", NULL, ROW("20", "2020"));
	port_wait(199999);
	ok = ok && question.count == before;
	question.refused = true;
	port_wait(1);
	check("port: a question that a provider skipped ends, its port has a hold",
	      ok && question.count == before + 1);

	before = question.count;
	ok = port_is("pvx", "askedAgain", "why", "\"not read\"");
	port_wait(399999);
	ok = ok && question.count == before;
	question.refused = false;
	port_wait(1);
	check("port: so does one that could not be queued", ok && port_asked(before, PORT_VX));

	/* another port while the question waits behind a queue */
	before = question.count;
	rec_new(PORT_VX2, "pvy", ZEBRA_IF_VXLAN, PORT_BR);
	port_wait(15000000);
	ok = question.count == before;
	port_answer(&vlan_20, 0, 5000);
	ok = ok && question.count == before;
	port_wait(19999);
	ok = ok && question.count == before;
	port_wait(1);
	check("port: behind 15 s in a queue the pause is four times the read time",
	      ok && port_asked(before, PORT_VX2));

	/* the device goes while the question names it */
	before = question.count;
	rec_del(PORT_VX2, "pvy");
	port_bell(DPLANE_OP_VLAN_INSTALL, PORT_VX);
	port_wait(1000000);
	ok = question.count == before;
	port_answer(&vlan_10, 0, 1000);
	port_wait(4000);
	check("port: a question whose only port is gone ends, the next one goes out",
	      ok && port_asked(before, PORT_VX) &&
		      port_is("pvx", "vlans", NULL, ROW("20", "2020")));
	port_answer(&vlan_20, 0, 1000);
}

/* The port that was read is gone, the other one was not reached */
static void port_reached_is_gone(void)
{
	int before;
	bool ok;

	port_wait(30000000);
	port_answer(&vlan_20, 0, 1000);
	rec_new(PORT_VX2, "pvy", ZEBRA_IF_VXLAN, PORT_BR);
	port_wait(4000);
	port_answer(&vlan_20, 0, 1000);
	port_wait(30000000);
	ok = question.ports == 2 && question.asks[0].ifindex == PORT_VX;
	before = question.count;
	port_unread();
	port_read_of(0, PORT_VX, &vlan_20, 0);
	port_read_of(1, PORT_VX, &vlan_20, 0);
	rec_del(PORT_VX, "pvx");
	port_back(1000);
	ok = ok && port_is("pvy", "askedAgain", NULL, NULL) && question.count == before;
	port_wait(4000);
	check("port: one that was not reached has no hold, also if the one that was read is gone",
	      ok && port_asked(before, PORT_VX2));
	port_answer(&vlan_20, 0, 1000);
	rec_del(PORT_VX2, "pvy");
	rec_new(PORT_VX, "pvx", ZEBRA_IF_VXLAN, PORT_BR);
	port_wait(4000);
	port_answer(&vlan_20, 0, 1000);
}

static void port_moves(void)
{
	int before;
	bool ok;

	/* the kernel moved the device, its message about that is still to come */
	port_wait(30000000);
	port_answer(&vlan_10, 0, 1000);
	ok = port_seen("pvx", ROW("10", "1"));
	port_wait(30000000);
	before = question.count;
	rec_new(PORT_VX, "pvx", ZEBRA_IF_VXLAN, PORT_BR2);
	port_run();
	ok = ok && port_seen("pvx", NULL) && question.count == before;
	port_answer(&vlan_10, 0, 1000);
	check("port: a new attachment is not seen yet, and the answer about the old one is dropped",
	      ok && port_seen("pvx", NULL) && port_is("pvx", "standing", NULL, "\"current\""));
	port_wait(4000);
	ok = port_asked(before, PORT_VX);
	port_answer(&vlan_20, 0, 1000);
	check("port: it is asked for right behind that", ok && port_seen("pvx", ROW("20", "2020")));

	/* it leaves the bridge and comes back while a question is out */
	port_wait(30000000);
	rec_new(PORT_VX, "pvx", ZEBRA_IF_VXLAN, 0);
	ok = port_seen("pvx", NULL) && port_is("pvx", "standing", NULL, "\"none\"");
	rec_new(PORT_VX, "pvx", ZEBRA_IF_VXLAN, PORT_BR2);
	port_answer(&vlan_10, 0, 1000);
	check("port: one that left and came back gets no answer from before",
	      ok && port_seen("pvx", NULL));
	port_wait(4000);
	port_answer(&vlan_20, 0, 1000);

	rec_del(PORT_BR2, "pbr2");
	check("port: when its bridge is gone it is ended",
	      port_is("pvx", "standing", NULL, "\"ended\""));
	rec_new(PORT_BR2, "pbr3", ZEBRA_IF_DUMMY, 0);
	rec_new(PORT_VX, "pvx", ZEBRA_IF_VXLAN, PORT_BR2);
	check("port: with a master that is no bridge its facts contradict each other",
	      port_is("pvx", "standing", NULL, "\"contradiction\""));
	rec_new(PORT_VX, "pvx", ZEBRA_IF_VXLAN, 6100);
	check("port: with a master that zebra has no record of it waits",
	      port_is("pvx", "standing", NULL, "\"waiting\""));
	port_run();
	if (question.ports)
		port_answer(&vlan_20, 0, 1000);
}

/* The counter of attachments at its end, as long as the case wants it */
static bool no_number;

__typeof__(zevpn_dev_step) __real_zevpn_dev_step;
__typeof__(zevpn_dev_step) __wrap_zevpn_dev_step;

struct zevpn_dev_out __wrap_zevpn_dev_step(bool terminated, const struct zevpn_dev_record *record,
					   int64_t master_incarnation,
					   struct zevpn_dev_counters counters,
					   const struct zevpn_dev_event *event)
{
	struct zevpn_dev_counters real = counters;
	struct zevpn_dev_out out;

	if (no_number)
		counters.attachment = INT64_MAX;
	out = __real_zevpn_dev_step(terminated, record, master_incarnation, counters, event);
	if (no_number)
		out.counters = real;
	return out;
}

static void port_refused(void)
{
	int before;
	bool ok;

	rec_new(PORT_VX, "pvx", ZEBRA_IF_VXLAN, PORT_BR);
	port_wait(30000000);
	port_answer(&vlan_10, 0, 1000);
	ok = port_seen("pvx", ROW("10", "1"));
	before = question.count;
	no_number = true;
	rec_new(PORT_VX, "pvx", ZEBRA_IF_VXLAN, 6100);
	dev_msg(DPLANE_OP_INTF_INSTALL, AF_BRIDGE, PORT_VX, "pvx", ZEBRA_IF_VXLAN, 6100, 0, false);
	port_wait(60000000);
	check("port: an attachment that gets no number is refused and nothing is kept or asked",
	      ok && port_is("pvx", "standing", NULL, "\"refused\"") && port_seen("pvx", NULL) &&
		      question.count == before);
	rec_new(PORT_VX, "pvx", ZEBRA_IF_VXLAN, PORT_BR);
	port_wait(60000000);
	check("port: back in the bridge of its record it stays refused",
	      port_is("pvx", "standing", NULL, "\"refused\"") && port_seen("pvx", NULL) &&
		      question.count == before);
	no_number = false;
	rec_del(PORT_VX, "pvx");
	rec_new(PORT_VX, "pvx", ZEBRA_IF_VXLAN, PORT_BR);
	port_run();
	check("port: a device made with numbers again is a port again, not seen yet",
	      port_is("pvx", "standing", NULL, "\"current\"") && port_seen("pvx", NULL) &&
		      port_asked(before, PORT_VX));
	port_answer(&vlan_10, 0, 1000);
}

/* More ports than one question names: every one is asked in turn */
static void port_many(void)
{
	enum { MANY = 100 };
	int asked[MANY] = {};
	int64_t start;
	bool ok = true;
	char name[16];

	for (int i = 0; i < MANY; i++) {
		snprintfrr(name, sizeof(name), "pm%d", i);
		rec_new(6200 + i, name, ZEBRA_IF_VXLAN, PORT_BR);
	}
	port_wait(4000);
	start = clock_usec;
	for (int n = 0; n < 200 && question.ports; n++) {
		int before = question.count;

		ok = ok && question.ports <= DPLANE_PORT_VLAN_PORTS;
		if (question.asks[0].ifindex >= 6200)
			asked[question.asks[0].ifindex - 6200]++;
		/* only the first one was read */
		port_answer(&vlan_10, 0, 1000);
		port_wait(4000);
		if (question.count == before)
			break;
	}
	for (int i = 0; i < MANY; i++)
		ok = ok && asked[i] == 1;
	check("port: of 100 ports each is asked once, one after the other",
	      ok && clock_usec - start <= (MANY + 10) * 4000);
	for (int i = 0; i < MANY; i++) {
		snprintfrr(name, sizeof(name), "pm%d", i);
		rec_del(6200 + i, name);
	}
	port_run();
}

/* How often something rang that can bring a VNI nobody declares */
static unsigned int undeclared_bells;

__typeof__(void(void)) __wrap_zevpn_undeclared_bell;

void __wrap_zevpn_undeclared_bell(void)
{
	undeclared_bells++;
}

/* That often since the last call */
static bool rang(unsigned int times)
{
	unsigned int bells = undeclared_bells;

	undeclared_bells = 0;
	if (bells != times)
		printf("the bell: %u times, not %u\n", bells, times);
	return bells == times;
}

#define UND_BR	  6201
#define UND_VX	  6202
#define UND_OTHER 6203

static void undeclared_rings(void)
{
	bool ok;

	/* the port is read before zebra knows its bridge */
	port_wait(30000000);
	if (question.ports)
		port_answer(&vlan_10, 0, 1000);
	rang(undeclared_bells);
	rec_new(UND_VX, "uvx", ZEBRA_IF_VXLAN, UND_BR);
	ok = rang(1);
	port_wait(4000);
	port_answer(&vlan_10, 0, 1000);
	check("undeclared: a new VXLAN device rings, and what its port says first",
	      ok && rang(1) && port_seen("uvx", ROW("10", "1")) &&
		      port_is("uvx", "standing", NULL, "\"waiting\""));
	rec_new(UND_BR, "ubr", ZEBRA_IF_BRIDGE, 0);
	check("undeclared: the bridge of a port that was read before is seen, and rings",
	      rang(1) && port_is("uvx", "standing", NULL, "\"current\""));

	port_wait(30000000);
	port_answer(&vlan_10, 0, 1000);
	ok = rang(0);
	port_wait(30000000);
	port_answer(&vlan_20, 0, 1000);
	check("undeclared: an answer about a port rings if it says something new", ok && rang(1));

	rec_new(UND_VX, "uvx", ZEBRA_IF_VXLAN, UND_BR);
	rec_new(UND_BR, "ubr", ZEBRA_IF_BRIDGE, 0);
	rec_new(UND_OTHER, "uother", ZEBRA_IF_DUMMY, 0);
	rec_del(UND_OTHER, "uother");
	check("undeclared: a message without a change and another kind of device do not ring",
	      rang(0));

	rec_new(UND_VX, "uvx", ZEBRA_IF_DUMMY, UND_BR);
	ok = rang(1);
	rec_new(UND_VX, "uvx", ZEBRA_IF_VXLAN, UND_BR);
	ok = ok && rang(1);
	rec_del(UND_VX, "uvx");
	ok = ok && rang(1);
	rec_del(UND_BR, "ubr");
	check("undeclared: a device that becomes or stops being one rings, and its end does",
	      ok && rang(1));
}

#define UNDECLARED "/frr-services:services/undeclared-vni"

/* The callbacks of a node of the services tree, none of them if it has no such node */
static const struct nb_callbacks *services_cbs(const char *xpath)
{
	static const struct nb_callbacks none;

	for (size_t i = 0; frr_services_info.nodes[i].xpath; i++)
		if (!strcmp(frr_services_info.nodes[i].xpath, xpath))
			return &frr_services_info.nodes[i].cbs;
	return &none;
}

static const void *walk_next(const void *entry)
{
	struct nb_cb_get_next_args args = { .list_entry = entry };
	const struct nb_callbacks *cbs = services_cbs(UNDECLARED);

	return cbs->get_next ? cbs->get_next(&args) : NULL;
}

/* The entry of key, or with next the first one behind it */
static const void *walk_lookup(const char *key, bool next)
{
	const struct nb_callbacks *cbs = services_cbs(UNDECLARED);
	struct yang_list_keys keys = { .num = 1 };
	struct nb_cb_lookup_entry_args args = { .keys = &keys };

	strlcpy(keys.key[0], key, sizeof(keys.key[0]));
	if (next)
		return cbs->lookup_next ? cbs->lookup_next(&args) : NULL;
	return cbs->lookup_entry ? cbs->lookup_entry(&args) : NULL;
}

/* An entry has this key, NULL for no entry */
static bool walk_is(const void *entry, const char *key)
{
	const struct nb_callbacks *cbs = services_cbs(UNDECLARED);
	struct yang_list_keys keys = {};
	struct nb_cb_get_keys_args args = { .list_entry = entry, .keys = &keys };

	if (!entry || !key || !cbs->get_keys)
		return !entry && !key;
	return cbs->get_keys(&args) == NB_OK && keys.num == 1 && !strcmp(keys.key[0], key);
}

/* How many devices an entry has */
static unsigned int walk_devices(const void *entry)
{
	struct nb_cb_get_next_args args = { .parent_list_entry = entry };
	const struct nb_callbacks *cbs = services_cbs(UNDECLARED "/device");
	unsigned int count = 0;

	while (cbs->get_next && (args.list_entry = cbs->get_next(&args)))
		count++;
	return count;
}

static void one_vni(ifindex_t ifindex, const char *name, vni_t vni)
{
	const struct zevpn_link_facts facts = { .vxlan_mode = ZEVPN_VXLAN_MODE_PER_VNI,
						.vni_fact = ZEVPN_FACT_VALUE,
						.vni = vni };

	rec_facts(ifindex, name, ZEBRA_IF_VXLAN, &facts);
}

/* The list as the northbound walks it, which goes on behind a pause by the last key */
static void undeclared_walk(void)
{
	bool ready = zrouter.mgmt_config_ready, ok;
	const void *first, *second;

	one_vni(6210, "u900", 900);
	one_vni(6211, "u901", 901);
	one_vni(6212, "u903", 903);
	one_vni(6213, "u903b", 903);
	zrouter.mgmt_config_ready = false;
	check("undeclared: no entry before the first configuration, by none of the callbacks",
	      services_cbs(UNDECLARED)->get_next && !walk_next(NULL) &&
		      !walk_lookup("900", false) && !walk_lookup("900", true));

	zrouter.mgmt_config_ready = true;
	first = walk_next(NULL);
	second = walk_next(first);
	ok = walk_is(first, "900") && walk_is(second, "901") && walk_is(walk_next(second), "903");
	check("undeclared: each VNI is one entry, with each of its devices",
	      ok && walk_devices(second) == 1 && walk_devices(walk_next(second)) == 2 &&
		      !walk_next(walk_next(second)));
	check("undeclared: behind a pause an entry is itself, and the next one follows",
	      ok && walk_lookup("901", false) == second && walk_is(walk_next(second), "903"));

	rec_del(6211, "u901");
	check("undeclared: an entry that went in a pause has a next one",
	      ok && !walk_lookup("901", false) && walk_is(walk_lookup("901", true), "903"));
	rec_del(6212, "u903");
	rec_del(6213, "u903b");
	check("undeclared: behind the last entry, which went, there is none",
	      ok && !walk_lookup("903", false) && !walk_lookup("903", true));
	one_vni(6214, "u904", 904);
	check("undeclared: but one that came just above it",
	      ok && walk_is(walk_lookup("903", true), "904"));

	rec_del(6210, "u900");
	rec_del(6214, "u904");
	zrouter.mgmt_config_ready = ready;
}

/* The state leaf of the domain says it too while the selected VRF is in no list: it goes */
static void unlisted_vrf_is_said(void)
{
	static const char path[] = "/frr-services:services/domain/evpn-state";
	struct nb_cb_get_elem_args args = { .xpath = path };
	struct yang_data *data;

	evpn_declared(true);
	zevpn_domain_select(&zvrf_other);
	assert(zebra_evpn_on() && !vrf_lookup_by_info(&zvrf_other));
	data = services_cbs(path)->get_elem(&args);
	check("domain: its state leaf has a value while the selected VRF is in no list",
	      data && strmatch(data->value, "underlay-vrf-not-listed"));
	if (data)
		yang_data_free(data);
	zevpn_domain_select(NULL);
	evpn_declared(false);
}

/* zebra ends with a question out, its answer in the queue and one due */
static void vxlan_walker(const struct zevpn_dev_record *r, void *arg)
{
	struct zevpn_dev_record **found = arg;

	if (r->kind == ZEBRA_IF_VXLAN)
		*darr_append(*found) = *r;
}

#define PORT_BOND  6005
#define PORT_BOND2 6006

static struct zebra_if *bond_of_port(ifindex_t ifindex, const char *name, ifindex_t bridge)
{
	struct zebra_if *zif;

	rec_new(ifindex, name, ZEBRA_IF_BOND, bridge);
	zif = if_lookup_by_index_per_ns(zebra_ns_get(), ifindex)->info;
	zebra_evpn_if_init(zif);
	return zif;
}

static void segment_comes(struct zebra_if *zif)
{
	esi_t esi = { .val = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9 } };

	zebra_evpn_es_attach(zif, &esi);
}

/* The bond of a segment has a part as long as it holds the segment and is in the bridge */
static void port_of_a_segment(void)
{
	struct zevpn_dev_record *left = NULL, *r;
	struct zebra_if *zif, *other;
	int before;
	bool ok;

	/* no other port is asked for */
	zevpn_dev_walk(vxlan_walker, &left);
	darr_foreach_p (left, r)
		rec_del(r->ifindex, r->name);
	darr_free(left);
	port_wait(60000000);
	port_unread();
	port_back(1000);
	port_wait(60000000);

	before = question.count;
	rec_new(PORT_BR, "pbr1", ZEBRA_IF_BRIDGE, 0);
	rec_new(PORT_BR2, "pbr2", ZEBRA_IF_BRIDGE, 0);
	zif = bond_of_port(PORT_BOND, "pbo", PORT_BR);
	other = bond_of_port(PORT_BOND2, "pbo2", PORT_BR);
	port_wait(60000000);
	check("segment: a bond without one is not asked for", question.count == before);

	segment_comes(zif);
	port_run();
	check("segment: it comes to a bond that is a port already, and that is asked for at once",
	      port_asked(before, PORT_BOND));

	/* it leaves while the question is out, the bond stays a port */
	before = question.count;
	zebra_evpn_es_detach(zif->es_info.es);
	port_answer(&vlan_10, 0, 1000);
	port_wait(60000000);
	check("segment: it leaves with the look out, and the bond is not asked for any more",
	      question.count == before);

	/* it leaves and comes back while the question is out */
	segment_comes(zif);
	port_run();
	ok = port_asked(before, PORT_BOND);
	before = question.count;
	zebra_evpn_es_detach(zif->es_info.es);
	segment_comes(zif);
	port_run();
	ok = ok && question.count == before;
	port_answer(&vlan_10, 0, 1000);
	port_wait(4000);
	check("segment: it comes back with the look out, and the bond is asked for anew",
	      ok && port_asked(before, PORT_BOND));

	/* it goes to the bond beside it while the question is out */
	before = question.count;
	zebra_evpn_es_detach(zif->es_info.es);
	segment_comes(other);
	port_answer(&vlan_10, 0, 1000);
	port_wait(4000);
	check("segment: it goes to another bond with the look out, and that one is asked for",
	      port_asked(before, PORT_BOND2));
	port_answer(&vlan_10, 0, 1000);

	/* the bond of it leaves the bridge, and comes into another */
	before = question.count;
	rec_new(PORT_BOND2, "pbo2", ZEBRA_IF_BOND, 0);
	port_wait(60000000);
	ok = question.count == before;
	rec_new(PORT_BOND2, "pbo2", ZEBRA_IF_BOND, PORT_BR2);
	port_run();
	check("segment: its bond is asked for in a bridge alone",
	      ok && port_asked(before, PORT_BOND2));
	port_answer(&vlan_10, 0, 1000);
	zebra_evpn_es_detach(other->es_info.es);
}

/* What the filters of the segment stand on, and whether its loop was told since *changes */
static bool segment_has(const struct zebra_if *zif, bool seen, enum zevpn_rows_doubt doubt,
			vlanid_t pvid, vlanid_t untagged, uint64_t *changes, bool told)
{
	const struct zebra_evpn_es *es = zif->es_info.es;
	bool was_told = es->dp_changes.now != *changes;
	struct zebra_tc_vlans want = {};
	struct zevpn_dp_vlans vlans;

	*changes = es->dp_changes.now;
	if (untagged)
		zebra_tc_vlans_set(&want, untagged);
	zebra_evpn_es_dp_port(es, &vlans);
	return vlans.port_seen == seen && vlans.doubt == doubt && vlans.pvid == pvid &&
	       !memcmp(&vlans.untagged, &want, sizeof(want)) && was_told == told;
}

static void segment_is_told(void)
{
	static const struct one_vlan native = { 10, -1,
						BRIDGE_VLAN_INFO_PVID | BRIDGE_VLAN_INFO_UNTAGGED };
	static const struct one_vlan tagged = { 10, -1 };
	struct zebra_if *zif = bond_of_port(PORT_BOND, "pbo", PORT_BR);
	uint64_t changes;
	bool ok;

	port_wait(60000000);
	segment_comes(zif);
	port_run();
	changes = zif->es_info.es->dp_changes.now;
	ok = segment_has(zif, false, ZEVPN_ROWS_DOUBT_ASKED, 0, 0, &changes, false);
	port_answer(&native, 0, 1000);
	ok = ok && segment_has(zif, true, ZEVPN_ROWS_DOUBT_NONE, 10, 10, &changes, true);
	check("segment: with the first answer it has the PVID and what leaves untagged", ok);

	port_wait(30000000);
	/* the wait of a new forwarder is over with that */
	changes = zif->es_info.es->dp_changes.now;
	port_answer(&native, 0, 1000);
	check("segment: an answer that says the same again is no change",
	      segment_has(zif, true, ZEVPN_ROWS_DOUBT_NONE, 10, 10, &changes, false));

	port_bell(DPLANE_OP_VLAN_INSTALL, PORT_BOND);
	ok = segment_has(zif, true, ZEVPN_ROWS_DOUBT_ASKED, 10, 10, &changes, true);
	port_bell(DPLANE_OP_VLAN_INSTALL, PORT_BOND);
	check("segment: from the first message on it is in doubt, the next one tells nothing",
	      ok && segment_has(zif, true, ZEVPN_ROWS_DOUBT_ASKED, 10, 10, &changes, false));

	/* the look, and then one more message in front of its answer */
	port_wait(100000);
	port_bell(DPLANE_OP_VLAN_INSTALL, PORT_BOND);
	port_answer(&tagged, 0, 1000);
	ok = segment_has(zif, true, ZEVPN_ROWS_DOUBT_ASKED, 0, 0, &changes, true);
	port_wait(100000);
	port_answer(&tagged, 0, 1000);
	check("segment: a message behind the look keeps the doubt until the next answer",
	      ok && segment_has(zif, true, ZEVPN_ROWS_DOUBT_NONE, 0, 0, &changes, true));

	port_bell(DPLANE_OP_VLAN_DELETE, PORT_BOND);
	port_wait(100000);
	changes = zif->es_info.es->dp_changes.now;
	port_answer(NULL, -EIO, 1000);
	check("segment: a question that failed says so, what was seen stays",
	      segment_has(zif, true, ZEVPN_ROWS_DOUBT_FAILED, 0, 0, &changes, true));
	port_wait(1000000);
	port_answer(&native, 0, 1000);
	ok = segment_has(zif, true, ZEVPN_ROWS_DOUBT_NONE, 10, 10, &changes, true);

	rec_new(PORT_BOND, "pbo", ZEBRA_IF_BOND, PORT_BR2);
	check("segment: nothing seen in the one bridge counts in the next",
	      ok && segment_has(zif, false, ZEVPN_ROWS_DOUBT_ASKED, 0, 0, &changes, false));
	zebra_evpn_es_detach(zif->es_info.es);
}

/* The segment leaves its bond and comes back, and a peer keeps it meanwhile */
static void segment_forgets_its_lines(void)
{
	struct zebra_if *zif = bond_of_port(PORT_BOND, "pbo", PORT_BR);
	struct ipaddr peer = { .ipa_type = IPADDR_V4, .ipaddr_v4.s_addr = htonl(0x0a000007) };
	const struct zevpn_dp_verdict wrong = {
		.state = ZEVPN_DP_NOT_ENFORCED,
		.reason_count = 1,
		.reasons = { { .kind = ZEVPN_DP_REASON_FOREIGN, .device = PORT_BOND } },
	};
	unsigned int lines = 0, again = 0;
	struct zebra_evpn_es *es;
	esi_t esi;

	segment_comes(zif);
	es = zif->es_info.es;
	esi = es->esi;
	zebra_evpn_remote_es_add(&esi, &peer, ZAPI_ES_VTEP_FLAG_NEXT_HOP, 1);
	for (int i = 0; i < 2 * ZEVPN_DP_LASTING_PASSES; i++)
		lines += zevpn_dp_lasting_step(&es->dp_lasting, &wrong, true);
	zebra_evpn_es_detach(es);
	assert(zebra_evpn_es_find(&esi) == es);
	segment_comes(zif);
	for (int i = 0; i < 2 * ZEVPN_DP_LASTING_PASSES; i++)
		again += zevpn_dp_lasting_step(&es->dp_lasting, &wrong, true);
	check("segment: what lasts gets its line anew when it left this node and came back",
	      lines == 1 && again == 1);
	zebra_evpn_es_detach(es);
	zebra_evpn_remote_es_del(&esi, &peer, 1);
}

static void port_end_of_zebra(void)
{
	int before;

	port_wait(30000000);
	before = question.count;
	port_unread();
	atomic_store_explicit(&zrouter.in_shutdown, true, memory_order_relaxed);
	port_back(1000);
	rec_new(PORT_VX2, "pvy", ZEBRA_IF_VXLAN, PORT_BR);
	port_wait(60000000);
	check("port: no question goes out once zebra shuts down", question.count == before);
}

static void vxlan_ports(void)
{
	struct zevpn_dev_record *left = NULL, *r;
	struct timeval now;

	/* the ports of the cases before are not asked for */
	zevpn_dev_walk(vxlan_walker, &left);
	darr_foreach_p (left, r)
		rec_del(r->ifindex, r->name);
	darr_free(left);

	monotime(&now);
	clock_usec = now.tv_sec * INT64_C(1000000) + now.tv_usec;
	clock_held = true;
	port_run();
	port_seen_and_asked_again();
	port_not_taken();
	port_question_ends();
	port_reached_is_gone();
	port_moves();
	port_refused();
	port_many();
	undeclared_rings();
	undeclared_walk();
	unlisted_vrf_is_said();
	port_of_a_segment();
	segment_is_told();
	segment_forgets_its_lines();
	port_end_of_zebra();
}

static void device_record_terminate(void)
{
	struct zevpn_dev_record r;
	uint64_t refused = class_count(ZEVPN_DEV_REFUSED);

	zevpn_adapter_terminate();
	rec_new(5101, "late", ZEBRA_IF_DUMMY, 0);
	zevpn_adapter_terminate();
	check("record: after terminate no record is left and a context is refused, twice changes nothing",
	      !rec_of(5001, &r) && !rec_of(5101, &r) &&
		      class_count(ZEVPN_DEV_REFUSED) == refused + 1);
}

/*
 * Where an instance's tunnels start and which group they flood to, as its
 * readers have it: a link message of the VXLAN device is followed whichever
 * other change it carries beside.
 */
#define EP_UP (IFF_UP | IFF_RUNNING | IFF_LOWER_UP)

/* what a message says of a VXLAN device for one VNI: v6 for an IPv6 source, NULL for none */
struct ep_says {
	vni_t vni;
	const char *source;
	const char *group;
	enum zebra_slave_iftype slave;
	ifindex_t master;
	uint64_t change;
};

static void ep_vxlan(ifindex_t index, const char *name, const struct ep_says *says)
{
	struct zebra_dplane_ctx *ctx = dev_ctx(DPLANE_OP_INTF_INSTALL, AF_UNSPEC, index, name,
					       ZEBRA_IF_VXLAN, says->slave, says->master, EP_UP,
					       false);
	struct zebra_l2info_vxlan vxlan = { .vni_info.iftype = ZEBRA_VXLAN_IF_VNI };
	struct zevpn_link_facts f = {
		.vxlan_mode = ZEVPN_VXLAN_MODE_PER_VNI,
		.vni_fact = ZEVPN_FACT_VALUE,
		.vni = says->vni,
		.source_fact = says->source ? ZEVPN_FACT_VALUE : ZEVPN_FACT_NONE,
		.udp_port_fact = ZEVPN_FACT_VALUE,
		.udp_port = 4789,
		.remote_fact = says->group ? ZEVPN_FACT_VALUE : ZEVPN_FACT_NONE,
	};

	vxlan.vni_info.vni.vni = says->vni;
	if (says->source)
		assert(str2ipaddr(says->source, &vxlan.vtep_ip) == 0);
	if (says->group)
		assert(inet_pton(AF_INET, says->group, &vxlan.vni_info.vni.mcast_grp) == 1);
	f.source = vxlan.vtep_ip;
	f.remote = vxlan.vni_info.vni.mcast_grp;
	dplane_ctx_set_ifp_vxlan_info(ctx, &vxlan);
	dplane_ctx_set_ifp_link_facts(ctx, &f);
	dplane_ctx_set_ifp_change_flags(ctx, says->change);
	zebra_if_dplane_result(ctx);
	dplane_ctx_fini(&ctx);
}

/* The destination zebra last asked the kernel for with a remote MAC address */
static struct ipaddr ep_mac_dst;

/* What zebra has asked for of the rows of MACs, not answered yet */
static struct dplane_ctx_list_head ep_asked;

__typeof__(dplane_tagged_enqueue) __real_dplane_tagged_enqueue;
__typeof__(dplane_tagged_enqueue) __wrap_dplane_tagged_enqueue;

void __wrap_dplane_tagged_enqueue(struct zebra_dplane_ctx **ctx)
{
	if (!fdb_asked(*ctx)) {
		__real_dplane_tagged_enqueue(ctx);
		return;
	}
	dplane_ctx_enqueue_tail(&ep_asked, *ctx);
	*ctx = NULL;
}

/* zebra sends what is due and the kernel takes it all */
static void ep_mac_rows_settle(void)
{
	const struct zfdb_dev_wish *wish;
	struct zebra_dplane_ctx *ctx;

	zfdb_rows_take();
	while ((ctx = dplane_ctx_dequeue(&ep_asked))) {
		if (dplane_ctx_get_op(ctx) == DPLANE_OP_FDB_DEV_SET) {
			wish = &dplane_ctx_get_fdb_dev(ctx)->wish;
			if (wish->to == ZFDB_DEV_TO_ADDRESS)
				ep_mac_dst = wish->vtep;
		}
		fdb_answer(&ctx);
		zfdb_rows_take();
	}
}

static bool ep_mac_to(const char *want)
{
	char buf[INET6_ADDRSTRLEN];
	struct ipaddr ip;

	assert(str2ipaddr(want, &ip) == 0);
	ep_mac_rows_settle();
	if (!ipaddr_is_same(&ip, &ep_mac_dst))
		fprintf(stderr, "the kernel was asked for %s, not %s\n",
			ipaddr2str(&ep_mac_dst, buf, sizeof(buf)), want);
	return ipaddr_is_same(&ip, &ep_mac_dst);
}

static struct interface *ep_bridge(ifindex_t index, const char *name)
{
	dev_msg(DPLANE_OP_INTF_INSTALL, AF_UNSPEC, index, name, ZEBRA_IF_BRIDGE, 0, EP_UP, false);
	return if_lookup_by_index_per_ns(zebra_ns_get(), index);
}

/* An L2 instance on the VXLAN device of index. A replay takes the device's address and announces it. */
static struct zebra_evpn *ep_instance(vni_t vni, ifindex_t index)
{
	struct zebra_evpn *zevpn = zebra_evpn_add(vni);

	bind_to(zevpn, if_lookup_by_index_per_ns(zebra_ns_get(), index));
	zevpn_due_all(true);
	zevpn_look_due();
	assert(CHECK_FLAG(zevpn->flags, ZEVPN_READY_FOR_BGP));
	return zevpn;
}

/* The JSON answer of cmd has want at key, under object if that is not NULL */
static bool ep_shows(const char *cmd, const char *object, const char *key, const char *want)
{
	char *out = device_show_by(cmd);
	json_object *json = json_tokener_parse(out), *at = json, *value = NULL;
	const char *is;
	bool ok;

	if (object && !json_object_object_get_ex(json, object, &at))
		at = NULL;
	if (at)
		json_object_object_get_ex(at, key, &value);
	is = value ? json_object_get_string(value) : "absent";
	ok = strmatch(is, want);
	if (!ok)
		fprintf(stderr, "%s: %s is %s, not %s\n", cmd, key, is, want);
	json_object_put(json);
	XFREE(MTYPE_TMP, out);
	return ok;
}

static void endpoint_follows_a_message(void)
{
	struct ep_says says = { .vni = 7601,
				.source = "192.0.2.1",
				.group = "239.1.1.1",
				.slave = ZEBRA_IF_SLAVE_BRIDGE,
				.master = 7600 };
	static const char *const show = "show evpn vni 7601 json";
	static struct zebra_vrf zvrf_ep;
	uint32_t adds, dels;
	bool ok;

	bgp_session();
	evpn_goes(true);
	ep_bridge(7600, "epbr");
	ep_vxlan(7602, "epvx", &says);
	ep_instance(7601, 7602);
	says.source = "192.0.2.2";
	says.group = "239.1.1.2";
	ep_vxlan(7602, "epvx", &says);
	ok = ep_shows(show, NULL, "vtepIp", says.source);
	check("endpoint: a message with a new address and group is followed",
	      ep_shows(show, NULL, "mcastGroup", says.group) && ok);

	says.source = "192.0.2.3";
	says.group = "239.1.1.3";
	says.change = IFF_PROMISC;
	ep_vxlan(7602, "epvx", &says);
	ok = ep_shows(show, NULL, "vtepIp", says.source);
	check("endpoint: also one that says only the promiscuous flag changed",
	      ep_shows(show, NULL, "mcastGroup", says.group) && ok);

	zvrf_ep.vrf = vrf_get(7603, "ep-red");
	zvrf_ep.vrf->info = &zvrf_ep;
	zebra_vxlan_init_tables(&zvrf_ep);
	rec_new(7603, "ep-red", ZEBRA_IF_OTHER, 0);
	says.source = "192.0.2.4";
	says.group = "239.1.1.4";
	says.change = 0;
	says.slave = ZEBRA_IF_SLAVE_VRF;
	says.master = 7603;
	adds = bgp.vniadd_cnt;
	dels = bgp.vnidel_cnt;
	ep_vxlan(7602, "epvx", &says);
	check("endpoint: one that moves the device into a VRF withdraws the instance from its bridge",
	      bgp.vniadd_cnt == adds && bgp.vnidel_cnt == dels + 1 &&
		      !CHECK_FLAG(zebra_evpn_lookup(7601)->flags, ZEVPN_READY_FOR_BGP));
	check("endpoint: the show has the address the device has now",
	      ep_shows(show, "endpoint", "source", says.source));
	/* the kernel sends the same without a change behind it */
	ep_vxlan(7602, "epvx", &says);
	check("endpoint: the next message says nothing new",
	      bgp.vniadd_cnt == adds && bgp.vnidel_cnt == dels + 1);
	ok = ep_shows(show, NULL, "vtepIp", says.source);
	check("endpoint: and the instance has the new address and group",
	      ep_shows(show, NULL, "mcastGroup", says.group) && ok);

	l2_freed(zebra_evpn_lookup(7601));
	rec_del(7602, "epvx");
	evpn_goes(false);
}

/*
 * One router MAC behind two next hops: when the chosen one leaves, the
 * router MAC goes to the other, also after the tunnel source changed its
 * family since.
 */
static void rmac_follows_the_source_family(void)
{
	struct ep_says says = { .vni = 7611,
				.source = "2001:db8::1",
				.slave = ZEBRA_IF_SLAVE_BRIDGE,
				.master = 7600 };
	static const char *const show = "show evpn rmac vni 7611 json";
	static const char *const rmac = "00:00:5e:00:53:11";
	struct ethaddr mac = { .octet = { 0x00, 0x00, 0x5e, 0x00, 0x53, 0x11 } };
	struct ipaddr one, two;
	struct evpn_nh_holder host1 = { .vrf_id = VRF_DEFAULT, .table_id = RT_TABLE_MAIN };
	struct evpn_nh_holder host2 = host1;
	struct zebra_l3vni *zl3vni;
	bool ok;

	bgp_session();
	evpn_goes(true);
	zl3vni = zl3vni_add(&(struct zevpn_inst_key){ .kind = ZEVPN_INST_L3 }, 7611);
	zl3vni->vrf_id = VRF_DEFAULT;
	zvrf_default.l3vni = 7611;
	/* the device comes and takes the L3VNI, its bridge is the SVI */
	ep_vxlan(7612, "epl3", &says);
	assert(is_l3vni_oper_up(zl3vni));

	assert(str2ipaddr("::ffff:198.51.100.1", &one) == 0);
	assert(str2ipaddr("::ffff:198.51.100.2", &two) == 0);
	assert(str2prefix("203.0.113.1/32", &host1.p) && str2prefix("203.0.113.2/32", &host2.p));
	zebra_vxlan_evpn_vrf_route_add(VRF_DEFAULT, &mac, &one, &host1, 1);
	zebra_vxlan_evpn_vrf_route_add(VRF_DEFAULT, &mac, &two, &host2, 1);
	ok = ep_shows(show, rmac, "vtepIp", "::ffff:198.51.100.2");
	check("router MAC: an IPv6 source has the last next hop as it was sent",
	      ep_mac_to("::ffff:198.51.100.2") && ok);

	says.source = "192.0.2.1";
	ep_vxlan(7612, "epl3", &says);
	check("router MAC: the source is IPv4 now",
	      ep_shows("show evpn vni 7611 json", NULL, "localVtepIp", says.source));
	ok = ep_shows(show, rmac, "vtepIp", "198.51.100.2");
	check("router MAC: an IPv4 source has the next hop as IPv4",
	      ep_mac_to("198.51.100.2") && ok);
	zebra_vxlan_evpn_vrf_route_del(VRF_DEFAULT, &two, &host2);
	ok = ep_shows(show, rmac, "vtepIp", "198.51.100.1");
	check("router MAC: the chosen next hop left, the other one takes over",
	      ep_mac_to("198.51.100.1") && ok);
	zebra_vxlan_evpn_vrf_route_del(VRF_DEFAULT, &one, &host1);

	rec_del(7612, "epl3");
	zl3vni->vrf_id = VRF_UNKNOWN;
	zl3vni_del(zl3vni);
	zvrf_default.l3vni = 0;
	evpn_goes(false);
}

/* The segments' originator is the address of an instance that has one */
static void base_has_an_address(void)
{
	struct ep_says first = { .vni = 7621, .slave = ZEBRA_IF_SLAVE_BRIDGE, .master = 7600 };
	struct ep_says second = {
		.vni = 7622, .source = "192.0.2.22", .slave = ZEBRA_IF_SLAVE_BRIDGE, .master = 7625
	};
	static const char *const show = "show evpn json";

	bgp_session();
	evpn_goes(true);
	/* a bridge that does not filter has one L2 instance */
	ep_bridge(7625, "epbr2");
	ep_vxlan(7623, "epb1", &first);
	ep_vxlan(7624, "epb2", &second);
	ep_instance(7621, 7623);
	ep_instance(7622, 7624);
	check("segments: the originator is of the instance that has an address",
	      ep_shows(show, NULL, "esOriginatorIp", "192.0.2.22"));

	first.source = "192.0.2.21";
	ep_vxlan(7623, "epb1", &first);
	second.source = NULL;
	ep_vxlan(7624, "epb2", &second);
	check("segments: the instances' addresses come and go, the originator is of the one that has one",
	      ep_shows(show, NULL, "esOriginatorIp", "192.0.2.21"));

	second.source = "192.0.2.22";
	ep_vxlan(7624, "epb2", &second);
	first.source = NULL;
	ep_vxlan(7623, "epb1", &first);
	check("segments: the one they followed lost its address, the originator is of the other",
	      ep_shows(show, NULL, "esOriginatorIp", "192.0.2.22"));

	l2_freed(zebra_evpn_lookup(7621));
	l2_freed(zebra_evpn_lookup(7622));
	rec_del(7623, "epb1");
	rec_del(7624, "epb2");
	evpn_goes(false);
}

/*
 * An IP address that moves to a local host with another MAC twice, with the
 * EVPN VRF beside the default one: its settings of duplicate address
 * detection count, not those of the VRF the VXLAN device is in. evpn: that
 * VRF is selected still when the address moves.
 */
static bool ip_moves_here_twice(bool detect_evpn, bool detect_default, bool evpn)
{
	struct ethaddr mac = { .octet = { 0x00, 0x00, 0x5e, 0x00, 0x53, 0x31 } };
	struct ipaddr ip = { .ipa_type = IPADDR_V4, .ipaddr_v4.s_addr = htonl(0x0a090909) };
	bool of_default = zvrf_default.dup_addr_detect, found;
	struct zebra_neigh *n;
	struct zebra_evpn *zevpn;
	struct interface *br;

	bgp_session();
	evpn_declared(true);
	zevpn_domain_select(&zvrf_other);
	zvrf_other.dup_addr_detect = detect_evpn;
	zvrf_other.dad_max_moves = 2;
	zvrf_other.dad_time = 180;
	zvrf_default.dup_addr_detect = detect_default;
	zvrf_default.dad_max_moves = 2;
	zvrf_default.dad_time = 180;
	br = bridge_new();
	zevpn = zebra_evpn_add(7631);
	bind_to(zevpn, vxlan_new(7631, 60, br));
	l2_on_svi(zevpn, br);
	if (!evpn)
		zevpn_domain_select(NULL);

	zebra_evpn_local_neigh_update(zevpn, br, &ip, &mac, false, ZADDR_HOST_ANSWERED,
				      ZADDR_SPOKE);
	for (int i = 0; i < 2; i++) {
		n = zebra_evpn_neigh_lookup(zevpn, &ip);
		UNSET_FLAG(n->flags, ZEBRA_NEIGH_LOCAL);
		SET_FLAG(n->flags, ZEBRA_NEIGH_REMOTE);
		n->now = (struct zaddr_verdict){ .who = ZADDR_REMOTE };
		mac.octet[5]++;
		zebra_evpn_local_neigh_update(zevpn, br, &ip, &mac, false, ZADDR_HOST_ANSWERED,
					      ZADDR_SPOKE);
	}
	found = zebra_evpn_neigh_lookup(zevpn, &ip)->dad_duplicate;

	zebra_evpn_neigh_del_all(zevpn, 0, DEL_ALL_NEIGH, NULL);
	zebra_evpn_mac_del_all(zevpn, 0, 0, DEL_ALL_MAC, NULL);
	l2_freed(zevpn);
	zvrf_default.dup_addr_detect = of_default;
	evpn_goes(false);
	return found;
}

static void duplicates_by_the_evpn_vrf(void)
{
	check("duplicates: on in the EVPN VRF alone, a moving IP address is found",
	      ip_moves_here_twice(true, false, true));
	check("duplicates: off in the EVPN VRF alone, it is not",
	      !ip_moves_here_twice(false, true, true));
	check("duplicates: on in both, it is", ip_moves_here_twice(true, true, true));
	check("duplicates: off in both, it is not", !ip_moves_here_twice(false, false, true));
	check("duplicates: on in both and no EVPN VRF any more, it is not",
	      !ip_moves_here_twice(true, true, false));
}

/*
 * A local neighbor comes and goes whatever zebra has of the VRF the VXLAN
 * device is in: nothing of it is asked.
 */
static void neighbor_without_the_devices_vrf(void)
{
	struct ethaddr mac = { .octet = { 0x00, 0x00, 0x5e, 0x00, 0x53, 0x41 } };
	struct ipaddr ip = { .ipa_type = IPADDR_V4, .ipaddr_v4.s_addr = htonl(0x0a090908) };
	struct zebra_evpn *zevpn;
	struct interface *br, *vx;
	struct vrf *of_device;

	bgp_session();
	evpn_goes(true);
	br = bridge_new();
	vx = vxlan_new(7641, 60, br);
	zevpn = zebra_evpn_add(7641);
	bind_to(zevpn, vx);
	l2_on_svi(zevpn, br);
	of_device = vx->vrf;
	vx->vrf = vrf_get(7642, "ep-unknown");
	assert(!vx->vrf->info);

	zebra_evpn_local_neigh_update(zevpn, br, &ip, &mac, false, ZADDR_HOST_ANSWERED,
				      ZADDR_SPOKE);
	check("neighbor: it comes, zebra has nothing of its device's VRF",
	      zebra_evpn_neigh_lookup(zevpn, &ip));
	zebra_evpn_neigh_del_ip(zevpn, &ip);
	check("neighbor: and it goes",
	      !zebra_evpn_neigh_lookup(zevpn, &ip) && !hashcount(zevpn->mac_table));

	vx->vrf = of_device;
	zebra_evpn_neigh_del_all(zevpn, 0, DEL_ALL_NEIGH, NULL);
	zebra_evpn_mac_del_all(zevpn, 0, 0, DEL_ALL_MAC, NULL);
	l2_freed(zevpn);
	evpn_goes(false);
}

static unsigned int ra_key(const void *arg)
{
	return 0;
}

static void ra_run(void *arg)
{
}

/*
 * The nexthops over a device are over the interface of its new name. Where the
 * message with the name says that the device is down they are lost, as with any
 * other message that says so.
 */
static void renamed_with_a_nexthop(bool up)
{
	const char *what = up ? "rename: a nexthop over the device stays with it"
			      : "rename: a nexthop over the device is lost when it is down with it";
	struct nhg_hash_entry *nhe = zebra_nhg_alloc();
	const struct zebra_if *zif;

	dev_msg(DPLANE_OP_INTF_INSTALL, AF_UNSPEC, 5551, "rnold", ZEBRA_IF_OTHER, 0, EP_UP, false);
	nhe->id = 5551;
	nhe->ifp = zif_of("rnold")->ifp;
	nhe->nhg.nexthop = nexthop_from_ifindex(5551, VRF_DEFAULT);
	SET_FLAG(nhe->nhg.nexthop->flags, NEXTHOP_FLAG_ACTIVE | NEXTHOP_FLAG_FIB);
	SET_FLAG(nhe->flags, NEXTHOP_GROUP_VALID | NEXTHOP_GROUP_INSTALLED);
	nhg_connected_tree_add_nhe(&zif_of("rnold")->nhg_dependents, nhe);

	dev_msg(DPLANE_OP_INTF_INSTALL, AF_UNSPEC, 5551, "rnnew", ZEBRA_IF_OTHER, 0,
		up ? EP_UP : 0, false);
	zif = zif_of("rnnew");
	check(what, zif && nhe->ifp == zif->ifp && !zif_of("rnold") &&
			    !!CHECK_FLAG(nhe->flags, NEXTHOP_GROUP_VALID) == up &&
			    !!CHECK_FLAG(nhe->nhg.nexthop->flags, NEXTHOP_FLAG_ACTIVE) == up &&
			    (zif->ipv4_dead.from && !zif->ipv4_dead.to) == !up);

	nhg_connected_tree_del_nhe(&zif_of("rnnew")->nhg_dependents, nhe);
	zebra_nhg_free(nhe);
	link_ends("rnnew", 5551, ZEBRA_IF_OTHER, VRF_DEFAULT);
}

/*
 * A client holds the device down and a request to the kernel is out: that is of
 * the device, which goes on under the new name with all of it. The end of the
 * device ends it.
 */
static void renamed_while_held(bool up)
{
	const char *state = up ? "up" : "down";
	const struct zebra_if *zif;
	char name[128];

	dev_msg(DPLANE_OP_INTF_INSTALL, AF_UNSPEC, 5552, "rhold", ZEBRA_IF_MACVLAN, 0, EP_UP,
		false);
	zebra_if_pd_client(zif_of("rhold")->ifp, ZEBRA_PD_VRRP, ZEBRA_PD_EV_DOWN, 7);
	zif_of("rhold")->pd_req =
		(typeof(zif->pd_req)){ .seq = 77, .down = true, .outstanding = true };

	dev_msg(DPLANE_OP_INTF_INSTALL, AF_UNSPEC, 5552, "rhnew", ZEBRA_IF_MACVLAN, 0,
		up ? EP_UP : 0, false);
	zif = zif_of("rhnew");
	snprintfrr(name, sizeof(name), "rename: who holds a device down goes with it, %s", state);
	check(name, zif && !zif_of("rhold") &&
			    zif->pd.client[ZEBRA_PD_VRRP].ask == ZEBRA_PD_ASK_DOWN &&
			    zif->pd.client[ZEBRA_PD_VRRP].session == 7 &&
			    CHECK_FLAG(zif->protodown_rc, ZEBRA_PROTODOWN_VRRP));
	snprintfrr(name, sizeof(name), "rename: a protodown request that is out goes with it, %s",
		   state);
	check(name, zif->pd_req.outstanding && zif->pd_req.seq == 77 && zif->pd_req.down);

	/* its last hold is still to come when it gets its first name back */
	zebra_if_pd_client(zif->ifp, ZEBRA_PD_VRRP, ZEBRA_PD_EV_SESSION_END, 7);
	dev_msg(DPLANE_OP_INTF_INSTALL, AF_UNSPEC, 5552, "rhold", ZEBRA_IF_MACVLAN, 0,
		up ? EP_UP : 0, false);
	zif = zif_of("rhold");
	snprintfrr(name, sizeof(name), "rename: the last hold is still owed, %s", state);
	check(name, zif && zif->pd.last == ZEBRA_PD_LAST_IN);

	link_ends("rhold", 5552, ZEBRA_IF_MACVLAN, VRF_DEFAULT);
	dev_msg(DPLANE_OP_INTF_INSTALL, AF_UNSPEC, 5552, "rhold", ZEBRA_IF_MACVLAN, 0, EP_UP,
		false);
	zif = zif_of("rhold");
	snprintfrr(name, sizeof(name), "rename: a new device at the index owes nothing, %s", state);
	check(name, zif && !zif->pd.last && !zif->pd_req.outstanding);
	link_ends("rhold", 5552, ZEBRA_IF_MACVLAN, VRF_DEFAULT);
}

/* What hosts of a link were taught is the link's, whatever the name of its device is */
static void renamed_with_a_router(void)
{
	const struct rtadv_held router = { .kind = RTADV_HELD_ROUTER };
	struct rtadv_sender sender;

	dev_msg(DPLANE_OP_INTF_INSTALL, AF_UNSPEC, 5553, "rrold", ZEBRA_IF_OTHER, 0, EP_UP, false);
	rtadv_sender_init(&sender);
	rtadv_sender_bind(&sender, 5553);
	sender.holds.link = 5553;
	*darr_append(sender.holds.held) = router;

	dev_msg(DPLANE_OP_INTF_INSTALL, AF_UNSPEC, 5553, "rrnew", ZEBRA_IF_OTHER, 0, EP_UP, false);
	check("rename: what hosts were taught on the link is still known",
	      zif_of("rrnew") && sender.link == 5553 && sender.holds.link == 5553 &&
		      darr_len(sender.holds.held) == 1);
	link_ends("rrnew", 5553, ZEBRA_IF_OTHER, VRF_DEFAULT);
	check("rename: the end of the link ends that",
	      !sender.link && !sender.holds.link && !darr_len(sender.holds.held));
	rtadv_sender_fini(&sender);
}

#define SVD_BR	  5561
#define SVD_BR2	  5562
#define SVD_BR3	  5563
#define SVD_PORT  5564
#define SVD_FIRST 5700 /* its VNIs, their VLANs are 10, 20 and 30 */

static void port_bridge(const char *name, ifindex_t index)
{
	struct zebra_l2info_bridge bridge = { .bridge.vlan_aware = 1 };
	struct zebra_dplane_ctx *ctx = dev_ctx(DPLANE_OP_INTF_INSTALL, AF_UNSPEC, index, name,
					       ZEBRA_IF_BRIDGE, ZEBRA_IF_SLAVE_NONE, 0, EP_UP,
					       false);

	dplane_ctx_set_ifp_bridge_info(ctx, &bridge);
	zebra_if_dplane_result(ctx);
	dplane_ctx_fini(&ctx);
}

/* the single VXLAN device, a port of master */
static struct zebra_if *port_svd(const char *name, ifindex_t master)
{
	struct zebra_l2info_vxlan vxlan = { .vni_info.iftype = ZEBRA_VXLAN_IF_SVD };
	struct zebra_dplane_ctx *ctx = dev_ctx(DPLANE_OP_INTF_INSTALL, AF_UNSPEC, SVD_PORT, name,
					       ZEBRA_IF_VXLAN, ZEBRA_IF_SLAVE_BRIDGE, master,
					       EP_UP, false);

	dplane_ctx_set_ifp_vxlan_info(ctx, &vxlan);
	zebra_if_dplane_result(ctx);
	dplane_ctx_fini(&ctx);
	return zif_of(name);
}

/*
 * The device in a bridge with three VLANs, one with a group.
 */
static struct zebra_if *port_svd_mapped(void)
{
	struct hash *vnis = zebra_vxlan_vni_table_create();
	struct zebra_if *zif;

	port_bridge("ptbr", SVD_BR);
	zif = port_svd("ptold", SVD_BR);
	for (int i = 0; i < 3; i++) {
		struct zebra_vxlan_vni row = { .vni = SVD_FIRST + i, .access_vlan = 10 * (i + 1) };

		(void)hash_get(vnis, &row, zebra_vxlan_vni_alloc);
	}
	zebra_vxlan_if_vni_table_add_update(zif->ifp, vnis);
	zebra_vxlan_if_vni_find(zif, SVD_FIRST)->mcast_grp.s_addr = htonl(0xe0000101);
	return zif;
}

/* what zebra knows of each VNI of the device, whatever the name of that */
static bool port_vnis_kept(const struct zebra_if *zif)
{
	const struct zebra_vxlan_vni *vni[3];

	for (int i = 0; i < 3; i++) {
		vni[i] = zebra_vxlan_if_vni_find(zif, SVD_FIRST + i);
		if (!vni[i] || vni[i]->access_vlan != 10 * (i + 1))
			return false;
	}
	return vni[0]->mcast_grp.s_addr == htonl(0xe0000101);
}

static void port_ends(const char *name)
{
	rec_del(SVD_PORT, name);
	rec_del(SVD_BR, "ptbr");
}

static void port_renamed(void)
{
	size_t tables = tables_live();
	struct zebra_if *zif = port_svd_mapped();

	check("port: the state of the VNIs before the rename", port_vnis_kept(zif));
	zif = port_svd("ptnew", SVD_BR);
	check("port: renamed it has the state of each VNI",
	      zif && !zif_of("ptold") && port_vnis_kept(zif));
	port_ends("ptnew");
	check("port: renamed and deleted it leaves nothing", tables_live() == tables);
}

/* out of one bridge into another, before a message about its VLANs */
static void port_changes_bridge(void)
{
	size_t tables = tables_live();
	struct zebra_if *zif = port_svd_mapped();

	port_bridge("ptbr2", SVD_BR2);
	(void)port_svd("ptold", SVD_BR2);
	check("port: from bridge to bridge it keeps the state of its VNIs",
	      zif->brslave_info.br_if == if_lookup_by_index_per_ns(zebra_ns_get(), SVD_BR2) &&
		      port_vnis_kept(zif));

	(void)port_svd("ptold", SVD_BR3);
	check("port: until zebra knows the next bridge it is in the one it had",
	      zif->brslave_info.br_if == if_lookup_by_index_per_ns(zebra_ns_get(), SVD_BR2));
	port_bridge("ptbr3", SVD_BR3);
	check("port: and then in the next one alone",
	      zif->brslave_info.br_if == if_lookup_by_index_per_ns(zebra_ns_get(), SVD_BR3) &&
		      port_vnis_kept(zif));

	(void)port_svd("ptold", 0);
	check("port: out of its bridge it is in none", !zif->brslave_info.br_if);
	rec_del(SVD_BR3, "ptbr3");
	rec_del(SVD_BR2, "ptbr2");
	port_ends("ptold");
	check("port: moved and deleted it leaves nothing", tables_live() == tables);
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
	dplane_ctx_q_init(&ep_asked);
	zrouter.ra_wheel = wheel_init(zrouter.master, 1000, 1, ra_key, ra_run, NULL);
	zebra_rib_init();
	zrouter.nhgs = hash_create_size(8, zebra_nhg_hash_key, zebra_nhg_hash_equal, "groups");
	zrouter.nhgs_id = hash_create_size(8, zebra_nhg_id_key, zebra_nhg_hash_id_equal,
					   "groups by ID");
	zebra_evpn_init();
	zebra_vxlan_init();
	zebra_neigh_init();
	default_vrf();
	zebra_vty_init();

	facts_of_a_device();
	the_mark();
	access_bd_released_by_instance();
	access_bd_release_cost();
	device_end();
	device_end_kernel();
	device_end_by_type();
	bridge_vlan_table_end();
	index_cases();
	kind_owner_ends();
	kind_bridge_ports();
	kind_bridge_after_gre();
	kind_every_change();
	kind_bridge_up_deleted();
	renamed_with_a_nexthop(true);
	renamed_with_a_nexthop(false);
	renamed_while_held(true);
	renamed_while_held(false);
	renamed_with_a_router();
	port_renamed();
	port_changes_bridge();
	device_end_cost();
	free_walk();
	device_kind_by_type();
	mark_follows_answer();
	endpoint_follows_a_message();
	rmac_follows_the_source_family();
	base_has_an_address();
	/* before a segment is made: the first one turns the detection off for good */
	duplicates_by_the_evpn_vrf();
	neighbor_without_the_devices_vrf();
	register_refuses_none();
	mark_over_evpn_off();
	device_records();
	device_record_vrf_move();
	device_record_ignored();
	device_record_startup();
	device_record_intake_alone();
	device_record_cost();
	device_record_text();
	device_record_vxlan_facts();
	device_record_kind_facts();
	device_record_told();
	vxlan_ports();
	device_record_terminate();

	printf("end.\n");
	/* the dataplane's provider and the requests it queued stay: no thread runs it */
	_exit(failed);
}
