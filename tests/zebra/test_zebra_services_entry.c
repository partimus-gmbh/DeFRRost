// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The bridge's own entry of a gateway, and what the bridge's row of its MAC is
 * told of it: whether the entry holds the row, is on its way, or leaves it to
 * a peer. Each change of that is told once, at the moment it is known. The
 * kernel is a stand-in, the interfaces are zebra's.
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

void __wrap_zfdb_kick_entry(const struct interface *br_if, vlanid_t vlan, const struct ethaddr *mac)
{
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
	/* the interfaces and what the services queued stay */
	_exit(failed);
}
