// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What the gateway of a set with a standby has in the kernel.
 *
 * The bridge's own entry, and what the bridge's row of its MAC is told of it:
 * whether the entry holds the row, is on its way, or leaves it to a peer. Each
 * change of that is told once, at the moment it is known.
 *
 * The drop filter of a node that stands by: who judges one that an earlier
 * zebra left.
 *
 * The kernel is a stand-in, the interfaces are zebra's.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/if.h>
#include <linux/rtnetlink.h>

#include "zebra/zebra_services.c"

#include "lib/command.h"
#include "lib/debug.h"
#include "lib/lib_vty.h"
#include "lib/printfrr.h"
#include "lib/vty.h"

#include "zebra/debug.h"
#include "zebra/zebra_backend.h"
#include "zebra/zebra_evpn_fdb_wire.h"

/* what zebra/main.c has for the rest of zebra */
struct zebra_privs_t zserv_privs;
uint32_t rt_table_main_id = RT_TABLE_MAIN;
uint32_t rcvbufsize = 128 * 1024;

static int failed;
/* the rows were told to look at the entry this many times since the last check */
static unsigned int kicks;
static struct interface *br;
static const struct ethaddr addr = { { 0x00, 0x00, 0x5e, 0x00, 0x01, 0x0a } };

void zebra_main_router_started(void)
{
}

void zebra_finalize(struct event *event)
{
	_exit(1);
}

__typeof__(zfdb_kick_entry) __wrap_zfdb_kick_entry;
__typeof__(dplane_bridge_local_mac_update) __wrap_dplane_bridge_local_mac_update;
__typeof__(dplane_fdb_read_specific_mac) __wrap_dplane_fdb_read_specific_mac;
__typeof__(dplane_tc_qdisc_install) __wrap_dplane_tc_qdisc_install;
__typeof__(dplane_tc_filter_add) __wrap_dplane_tc_filter_add;
__typeof__(dplane_tc_filter_delete) __wrap_dplane_tc_filter_delete;
__typeof__(zebra_tc_filters_known) __wrap_zebra_tc_filters_known;
__typeof__(zebra_tc_filters_known_on) __wrap_zebra_tc_filters_known_on;

/* the kernel's filters are read */
static bool filters_known;

bool __wrap_zebra_tc_filters_known(void)
{
	return filters_known;
}

bool __wrap_zebra_tc_filters_known_on(ifindex_t ifindex)
{
	return filters_known;
}

enum zebra_dplane_result __wrap_dplane_tc_qdisc_install(struct zebra_tc_qdisc *qdisc)
{
	return ZEBRA_DPLANE_REQUEST_QUEUED;
}

enum zebra_dplane_result __wrap_dplane_tc_filter_add(struct zebra_tc_filter *filter)
{
	return ZEBRA_DPLANE_REQUEST_QUEUED;
}

enum zebra_dplane_result __wrap_dplane_tc_filter_delete(struct zebra_tc_filter *filter)
{
	return ZEBRA_DPLANE_REQUEST_QUEUED;
}

void __wrap_zfdb_kick_entry(const struct interface *br_if, vlanid_t vlan, const struct ethaddr *mac)
{
	/* the bridge domains further below have a bridge of their own */
	if (br_if != br)
		return;
	assert(br_if == br && vlan == 10 && memcmp(mac, &addr, ETH_ALEN) == 0);
	kicks++;
}

enum zebra_dplane_result
__wrap_dplane_bridge_local_mac_update(enum dplane_op_e op, const struct interface *br_ifp,
				      vlanid_t vid, const struct ethaddr *mac, uint32_t request)
{
	return ZEBRA_DPLANE_REQUEST_QUEUED;
}

enum zebra_dplane_result __wrap_dplane_fdb_read_specific_mac(struct zebra_ns *zns,
							     const struct interface *br_ifp,
							     const struct ethaddr *mac,
							     vlanid_t vid)
{
	return ZEBRA_DPLANE_REQUEST_QUEUED;
}

static void check(const char *name, enum zfdb_br_gateway want, bool want_unwanted, bool told)
{
	static const char *const states[] = { "none", "comes", "in" };
	enum zfdb_br_gateway now;
	bool unwanted, ok;

	now = zsvc_bridge_entry(br->ifindex, 10, &addr, &unwanted);
	ok = now == want && unwanted == want_unwanted && kicks == told;
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok) {
		printf("  got:  %s%s, told %u times\n  want: %s%s, told %u times\n", states[now],
		       unwanted ? " unwanted" : "", kicks, states[want],
		       want_unwanted ? " unwanted" : "", told);
		failed = 1;
	}
	kicks = 0;
}

static void entry(void)
{
	const struct zsvc_kobj key = {
		.kind = ZSVC_KE, .ifindex = br->ifindex, .vid = 10, .mac = addr
	};
	struct zsvc_kobj *o;
	bool unwanted;

	check("no gateway has it", ZFDB_BR_GATEWAY_NONE, false, false);
	o = zsvc_kobj_get(&key);
	zsvc_kobj_want(o, 1);
	check("it is wanted, the add is out", ZFDB_BR_GATEWAY_COMES, false, true);
	zsvc_kobj_want(o, 1);
	check("it is still wanted", ZFDB_BR_GATEWAY_COMES, false, false);
	zsvc_kobj_result(o, 0);
	check("the add is done", ZFDB_BR_GATEWAY_IN, false, true);
	zsvc_kobj_seen(o, ZSVC_K_IN, NULL);
	check("the kernel repeats it", ZFDB_BR_GATEWAY_IN, false, false);
	zsvc_kobj_seen(o, ZSVC_K_OUT, NULL);
	check("somebody deletes it", ZFDB_BR_GATEWAY_NONE, false, true);
	zsvc_kobj_want(o, 1);
	check("it is added anew", ZFDB_BR_GATEWAY_COMES, false, true);
	zsvc_kobj_result(o, ENOSPC);
	check("the add is refused", ZFDB_BR_GATEWAY_NONE, false, true);
	o->retry_at = 0;
	zsvc_kobj_want(o, 1);
	check("it is tried again", ZFDB_BR_GATEWAY_COMES, false, true);
	o->op_deadline = 0;
	zsvc_kobj_deadlines();
	check("there is no answer", ZFDB_BR_GATEWAY_NONE, false, true);
	zsvc_kobj_seen(o, ZSVC_K_IN, NULL);
	check("a read finds it", ZFDB_BR_GATEWAY_IN, false, true);

	o->asked = false;
	zsvc_kobj_want(o, 0);
	check("it is not wanted, the delete is out", ZFDB_BR_GATEWAY_NONE, true, true);
	zsvc_kobj_result(o, EBUSY);
	check("the delete is refused", ZFDB_BR_GATEWAY_NONE, true, false);
	o->asked = false;
	zsvc_kobj_want(o, 1);
	check("it is wanted again", ZFDB_BR_GATEWAY_IN, false, true);

	o->asked = false;
	zsvc_kobj_sweep();
	check("no set asks for it, the delete is out", ZFDB_BR_GATEWAY_NONE, true, true);
	zsvc_kobj_result(o, 0);
	check("the delete is done", ZFDB_BR_GATEWAY_NONE, true, true);
	zsvc_kobj_sweep();
	check("its object goes", ZFDB_BR_GATEWAY_NONE, false, true);

	/* a wish while the add is out: the entry comes, but nobody wants it */
	o = zsvc_kobj_get(&key);
	zsvc_kobj_want(o, 1);
	check("another one is wanted", ZFDB_BR_GATEWAY_COMES, false, true);
	o->asked = false;
	zsvc_kobj_want(o, 0);
	check("it is not, and the add is out", ZFDB_BR_GATEWAY_NONE, true, true);
	zsvc_kobj_result(o, 0);
	check("the add nobody wants is done", ZFDB_BR_GATEWAY_NONE, true, true);

	/* the other objects of a set have no row */
	o = zsvc_kobj_get(&(struct zsvc_kobj){ .kind = ZSVC_KA, .ifindex = br->ifindex });
	zsvc_kobj_seen(o, ZSVC_K_OUT, NULL);
	(void)zsvc_bridge_entry(br->ifindex, 10, &addr, &unwanted);
	check("an address of the set is seen", ZFDB_BR_GATEWAY_NONE, unwanted, false);
}

/* ---- bridge domains on a bridge ---- */

#define HANDLE (ZEBRA_TC_SVC_HANDLE_MIN | 0x10a)
#define VNI    1010
#define VLAN   10

static struct interface *bridge, *svi;
static struct zsvc_vpls *vpls;

static void say(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	failed |= !ok;
}

static struct interface *dev_new(const char *name, enum zebra_iftype type, struct interface *link)
{
	static ifindex_t next_index = 20;
	struct interface *ifp = if_get_by_name(name, VRF_DEFAULT, VRF_DEFAULT_NAME);
	struct zebra_if *zif = ifp->info;

	if_set_index(ifp, next_index++);
	zebra_ns_link_ifp(zebra_ns_get(), ifp);
	zif->zif_type = type;
	zif->link = link;
	SET_FLAG(ifp->status, ZEBRA_INTERFACE_ACTIVE);
	ifp->flags = IFF_UP | IFF_RUNNING | IFF_LOWER_UP;
	return ifp;
}

static struct interface *svi_new(const char *name, vlanid_t vid)
{
	struct interface *ifp = dev_new(name, ZEBRA_IF_VLAN, bridge);

	((struct zebra_if *)ifp->info)->l2info.vl.vid = vid;
	return ifp;
}

/* A bridge domain without an IRB, on the bridge by a VXLAN device of its own */
static struct zsvc_vpls *vpls_new(const char *name, const char *vxlan, vni_t vni, vlanid_t vid)
{
	struct interface *ifp = dev_new(vxlan, ZEBRA_IF_VXLAN, NULL);
	struct zebra_if *zif = ifp->info;
	struct zsvc_vpls *bd = XCALLOC(MTYPE_ZSVC_VPLS, sizeof(*bd));

	zif->l2info.vxl.vni_info.iftype = ZEBRA_VXLAN_IF_VNI;
	zif->l2info.vxl.vni_info.vni.vni = vni;
	zif->l2info.vxl.vni_info.vni.access_vlan = vid;
	zif->zif_slave_type = ZEBRA_IF_SLAVE_BRIDGE;
	zif->brslave_info.bridge_ifindex = bridge->ifindex;
	zif->brslave_info.br_if = bridge;

	strlcpy(bd->name, name, sizeof(bd->name));
	bd->svi_anycast = -1;
	darr_appendz(bd->domains)->vni = vni;
	zsvc_vni_ref(vni, bd);
	zsvc_vplss_add(&zsvc_vplss, bd);
	return bd;
}

static void filtering(bool on)
{
	((struct zebra_if *)bridge->info)->l2info.br.bridge.vlan_aware = on;
}

/* The kernel tells of a filter of zebra's that drops the MAC */
static void filter_found(const struct interface *ifp, uint32_t handle, const struct ethaddr *mac)
{
	struct zebra_tc_filter f;
	struct zebra_tc_filter_event ev = { .read = true, .filter = &f.filter };

	zsvc_tc_filter_init(&f, ifp->ifindex, handle, mac, 0);
	(void)zsvc_tc_filter_event(&ev);
}

static struct zsvc_kobj *filter_at(const struct interface *ifp, uint32_t handle)
{
	struct zsvc_kobj key = { .kind = ZSVC_KF, .ifindex = ifp->ifindex, .handle = handle };

	return zsvc_kobj_find(&key);
}

/* Whether zebra has asked the kernel to take the filter out, and has no answer yet */
static bool filter_goes(const struct interface *ifp, uint32_t handle)
{
	const struct zsvc_kobj *o = filter_at(ifp, handle);

	return o && o->op && !o->op_want;
}

static void pass(void)
{
	zsvc_irb_devices_run(NULL);
}

static void services_reset(void)
{
	while (darr_len(zsvc_deliveries)) {
		zsvc_delivery_free(zsvc_deliveries[0]);
		darr_remove(zsvc_deliveries, 0);
	}
	while (darr_len(zsvc_kobjs))
		zsvc_kobj_free(0);
	darr_reset(zsvc_dev_wishes);
	memset(&vpls->binding, 0, sizeof(vpls->binding));
	vpls->binding.state = ZSVC_SVI_NO_VXLAN;
	zrouter.mgmt_config_ready = false;
	filters_known = false;
}

/* A filter that an earlier zebra left, and no set is there that could want it */
static void filter_left_case(const char *name, bool filters, struct interface *at)
{
	char what[128];

	services_reset();
	filtering(filters);
	filter_found(at, HANDLE, &addr);
	pass();
	snprintfrr(what, sizeof(what), "%s: it stays until the configuration is there", name);
	say(what, filter_at(at, HANDLE) && !filter_at(at, HANDLE)->op);

	zrouter.mgmt_config_ready = true;
	pass();
	snprintfrr(what, sizeof(what), "%s: it stays until all filters are read", name);
	say(what, filter_at(at, HANDLE) && !filter_at(at, HANDLE)->op);

	filters_known = true;
	pass();
	snprintfrr(what, sizeof(what), "%s: then it goes", name);
	say(what, filter_goes(at, HANDLE));
	if (filter_goes(at, HANDLE))
		zsvc_kobj_result(filter_at(at, HANDLE), 0);
	pass();
	snprintfrr(what, sizeof(what), "%s: nothing of it is left to know", name);
	say(what, !filter_at(at, HANDLE));
}

static void filter_left(void)
{
	struct interface *other = dev_new("other0", ZEBRA_IF_OTHER, NULL);

	filter_left_case("a left filter, the bridge is the SVI", false, bridge);
	filter_left_case("a left filter, the SVI is above the bridge", true, svi);

	services_reset();
	filter_found(other, HANDLE, &addr);
	zrouter.mgmt_config_ready = true;
	filters_known = true;
	pass();
	say("a left filter on no SVI: it stays",
	    filter_at(other, HANDLE) && !filter_at(other, HANDLE)->op);
}

static const struct frr_yang_module_info *const modules[] = { ZEBRA_YANG_MODULES };

int main(int argc, char **argv)
{
	struct vrf *vrf;

	setvbuf(stdout, NULL, _IOLBF, 0);
	zrouter.master = event_master_create("test");
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(zrouter.master, false);
	lib_cmd_init();
	debug_init();
	nb_init(zrouter.master, modules, array_size(modules), false);
	zebra_if_init();
	vrf = vrf_get(VRF_DEFAULT, VRF_DEFAULT_NAME);
	(void)zebra_vrf_alloc(vrf);
	br = if_get_by_name("br", VRF_DEFAULT, VRF_DEFAULT_NAME);
	if_set_index(br, 7);
	zebra_ns_link_ifp(zebra_ns_get(), br);
	((struct zebra_if *)br->info)->zif_type = ZEBRA_IF_BRIDGE;

	entry();

	bridge = dev_new("br1", ZEBRA_IF_BRIDGE, NULL);
	svi = svi_new("br1.10", VLAN);
	vpls = vpls_new("one", "vx10", VNI, VLAN);
	filter_left();
	/* the interfaces and what the services queued stay */
	_exit(failed);
}