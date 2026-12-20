// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The adapter of zebra's EVPN instances (zebra/zebra_evpn_adapter.c) on
 * zebra's own objects: the facts of the remote MAC writes, the two pulls
 * with their change mark, the EVPN table's setter, and the remote MAC
 * install on an instance without a VXLAN device.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/rtnetlink.h>

#include "lib/frrevent.h"
#include "lib/privs.h"

#include "zebra/interface.h"
#include "zebra/rib.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_adapter.h"
#include "zebra/zebra_evpn_mac.h"
#include "zebra/zebra_mpls.h"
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
	zvrf_default.advertise_all_vni = 1;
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
	zvrf_default.advertise_all_vni = 0;
	ok = zevpn_l2_target(6001).facts.gap == ZEVPN_GAP_EVPN_OFF;
	zvrf_default.advertise_all_vni = 1;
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
	zvrf_default.advertise_all_vni = 0;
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

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	zrouter.master = event_master_create("test");
	zserv_client_list_init(&zrouter.client_list);
	zserv_stale_client_list_init(&zrouter.stale_client_list);
	zebra_rib_init();
	zebra_evpn_init();
	zebra_vxlan_init();
	default_vrf();

	facts_of_a_device();
	the_mark();
	install_without_device();

	printf("end.\n");
	return failed;
}
