// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * A bridge domain of a model bgpd waits for the RD index it claims
 * (bgpd/bgp_model_evpn.c, bgpd/bgp_rd_index.c), driven through the passes
 * of one commit as bgp_model.c runs them, on trees of the real schema, with
 * a base instance 65001 and no zebra:
 * - bd200 has the configured RD 10.0.0.2:k while the router-id is
 *   10.0.0.1: it claims nothing, and the commit reserves nothing for it;
 *   an ES fragment holds k;
 * - the router-id becomes 10.0.0.2: bd200's RD is router-id:k, it claims
 *   k, which the fragment holds: RD conflict naming the RD and the holder;
 * - the fragment releases k, with no commit in between: bd200 gets k and
 *   is no longer blocked (the grant's and the retry's events run at once
 *   here),
 * - a second fragment holds k2, bd200's RD becomes 10.0.0.2:k2: blocked
 *   again, it waits for k2. The router-id becomes 10.0.0.3: bd200's RD
 *   uses no index, so it waits for none, and the fragment's release of k2
 *   wakes nobody and gives k2 to nobody.
 *
 * The reservations follow the claims:
 * - with the router-id 10.0.0.2 bd200's RD 10.0.0.2:k3 reserves and
 *   claims k3, every other index is held, and a holder waits for any
 *   index;
 * - the router-id becomes 10.0.0.3: bd200's RD uses no index, it gives k3
 *   back and k3 is reserved no longer, so the waiter gets k3 with no
 *   commit in between.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "debug.h"
#include "lib_vty.h"
#include "command.h"
#include "frr_pthread.h"
#include "frrevent.h"
#include "json.h"
#include "linklist.h"
#include "northbound.h"
#include "printfrr.h"
#include "privs.h"
#include "vrf.h"
#include "vty.h"
#include "yang.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_model.h"
#include "bgpd/bgp_model_evpn.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_rd.h"
#include "bgpd/bgp_rd_index.h"

#include "tests/bgpd/test_bgp_model_evpn_claims.h"

struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

static const struct frr_yang_module_info *const modules[] = {
	&frr_bgp_cli_info,
	&frr_bgp_policy_cli_info,
};

static struct bgp *base;
static int failed;

/*
 * Stand-in for _event_add_event (--wrap): while run_now is set the event
 * runs at once, else it is scheduled as usual.
 */
static bool run_now;
/* the events that ran at once */
static unsigned int events_run;

void __wrap__event_add_event(const struct xref_eventsched *xref, struct event_loop *m,
			     void (*fn)(struct event *), void *arg, int val, struct event **tref)
{
	struct event ev = {};

	if (!run_now) {
		__real__event_add_event(xref, m, fn, arg, val, tref);
		return;
	}
	ev.master = m;
	ev.func = fn;
	ev.arg = arg;
	ev.u.val = val;
	/* one scheduled before (a release while run_now was off) is this one */
	if (tref)
		event_cancel(tref);
	events_run++;
	fn(&ev);
}

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/*
 * One commit of the tree with bd100 (rd auto-index 10) and bd200 with the
 * configured RD 10.0.0.2:index. The tree writes no router-id: the base
 * runs with the one the program sets (as zebra gives one).
 */
static void commit(unsigned int index)
{
	char json[1024];
	struct lyd_node *dnode = NULL;

	snprintfrr(json, sizeof(json),
		   "{\"frr-bgp:bgp\":{\"autonomous-system\":65001},"
		   "\"frr-services:services\":{\"domain\":[{\"name\":\"dc\",\"transport\":[\"vxlan\"]}],"
		   "\"l3vpn\":[{\"name\":\"RED\",\"vpls\":["
		   "{\"name\":\"bd100\",\"domain\":[{\"name\":\"dc\",\"evpn\":{\"vni\":100,"
		   "\"rd\":{\"auto-index\":10}}}]},"
		   "{\"name\":\"bd200\",\"domain\":[{\"name\":\"dc\",\"evpn\":{\"vni\":200,"
		   "\"rd\":{\"ipv4\":{\"administrator\":\"10.0.0.2\",\"assigned-number\":%u}}}}]}"
		   "]}]}}",
		   index);
	if (lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON, LYD_PARSE_STRICT,
			       LYD_VALIDATE_NO_STATE, &dnode)) {
		printf("cannot parse %s: %s\n", json, ly_last_errmsg());
		failed = 1;
		lyd_free_all(dnode);
		return;
	}
	bgp_model_evpn_reserve(dnode);
	bgp_model_evpn_release(dnode);
	bgp_model_evpn_apply(dnode);
	bgp_model_evpn_requests();
	lyd_free_all(dnode);
}

/*
 * The model's reason of vni and, for an RD conflict, the RD and its holder
 * as the show json has them ("" where absent). Prints what it found where
 * it differs.
 */
static bool reason_is(vni_t vni, const char *reason, const char *rd, const char *held_by)
{
	json_object *json = json_object_new_object();
	json_object *conflict, *field;
	const char *got_reason = "", *got_rd = "", *got_holder = "";
	bool ok;

	bgp_model_evpn_vni_json(vni, json);
	if (json_object_object_get_ex(json, "modelReason", &field))
		got_reason = json_object_get_string(field);
	if (json_object_object_get_ex(json, "rdConflict", &conflict)) {
		if (json_object_object_get_ex(conflict, "rd", &field))
			got_rd = json_object_get_string(field);
		if (json_object_object_get_ex(conflict, "heldBy", &field))
			got_holder = json_object_get_string(field);
	}
	ok = !strcmp(got_reason, reason) && !strcmp(got_rd, rd) && !strcmp(got_holder, held_by);
	if (!ok)
		printf("VNI %u: reason %s, rdConflict %s held by %s\n", vni, got_reason, got_rd,
		       got_holder);
	json_object_free(json);
	return ok;
}

/* index is held for an object of the tree (a bridge domain), claimed. */
static bool held_by_tree(uint16_t index)
{
	const struct bgp_rd_index_holder *holder = bgp_rd_index_holder(index);
	bool ok = holder && holder->kind == BGP_RD_INDEX_TREE && !holder->dynamic;

	if (!ok)
		printf("index %u: holder kind %d\n", index, holder ? (int)holder->kind : 0);
	return ok;
}

static void wait_cases(void)
{
	static int frag, frag2;
	struct in_addr router_id;
	char rd[RD_ADDRSTRLEN];
	uint16_t index = 0, index2 = 0;

	check("an ES fragment holds an index",
	      bgp_rd_index_alloc(&index, BGP_RD_INDEX_ES_FRAG, &frag) && index != 0);
	commit(index);
	check("a configured RD of another router-id claims nothing",
	      reason_is(200, "none", "", "") && !bgp_rd_index_reserved(index));

	inet_pton(AF_INET, "10.0.0.2", &router_id);
	bgp_router_id_static_set(base, router_id);
	snprintfrr(rd, sizeof(rd), "10.0.0.2:%u", index);
	check("the router-id moves the RD onto the fragment's index: blocked",
	      reason_is(200, "RD conflict", rd, "an ES fragment") &&
		      reason_is(100, "none", "", "") && bgp_rd_index_reserved(index));

	run_now = true;
	bgp_rd_index_release(index, &frag);
	run_now = false;
	check("the fragment's release gives the index to the bridge domain, no commit in between",
	      reason_is(200, "none", "", "") && held_by_tree(index));

	check("a second ES fragment holds another index",
	      bgp_rd_index_alloc(&index2, BGP_RD_INDEX_ES_FRAG, &frag2) && index2 != 0 &&
		      index2 != index);
	commit(index2);
	snprintfrr(rd, sizeof(rd), "10.0.0.2:%u", index2);
	check("the RD edited onto the second fragment's index: blocked",
	      reason_is(200, "RD conflict", rd, "an ES fragment") &&
		      bgp_rd_index_holder(index) == NULL);

	inet_pton(AF_INET, "10.0.0.3", &router_id);
	bgp_router_id_static_set(base, router_id);
	check("the router-id moves the RD off every index: no conflict",
	      reason_is(200, "none", "", ""));

	run_now = true;
	events_run = 0;
	bgp_rd_index_release(index2, &frag2);
	run_now = false;
	if (events_run)
		printf("the release of %u ran %u events\n", index2, events_run);
	check("a bridge domain whose RD uses no index waits for none: the release wakes nobody",
	      events_run == 0 && bgp_rd_index_holder(index2) == NULL &&
		      reason_is(200, "none", "", ""));
}

/* the index the waiter of the reservation cases got, 0: none */
static uint16_t granted_index;

static void test_holder_granted(void *object, uint16_t index)
{
	granted_index = index;
}

static void reservation_cases(void)
{
	static int filler, waiter;
	struct in_addr router_id;
	uint16_t index = 0, k3 = 30, i;
	unsigned int count = 0;

	inet_pton(AF_INET, "10.0.0.2", &router_id);
	bgp_router_id_static_set(base, router_id);
	commit(k3);
	check("a configured RD that is router-id:index reserves and claims it",
	      reason_is(200, "none", "", "") && held_by_tree(k3) && bgp_rd_index_reserved(k3));

	/* every index an allocation gives held, then one holder waits for any */
	while (bgp_rd_index_alloc(&index, BGP_RD_INDEX_TEST, &filler))
		count++;
	bgp_rd_index_release(0, &filler);
	bgp_rd_index_on_grant(BGP_RD_INDEX_TEST, test_holder_granted);
	granted_index = 0;
	check("with every other index held, a holder waits for any index",
	      count > 0 && !bgp_rd_index_alloc(&index, BGP_RD_INDEX_TEST, &waiter) &&
		      bgp_rd_index_waiting(&waiter, NULL));

	/* the grant as bgpd's event runs it, after the router-id change */
	inet_pton(AF_INET, "10.0.0.3", &router_id);
	bgp_router_id_static_set(base, router_id);
	bgp_rd_index_grant();
	if (granted_index != k3)
		printf("the waiter got %u, reserved %d\n", granted_index,
		       bgp_rd_index_reserved(k3));
	check("the router-id moves the RD off its index: it is reserved no longer, the waiter gets it",
	      !bgp_rd_index_reserved(k3) && granted_index == k3 &&
		      !bgp_rd_index_waiting(&waiter, NULL));

	bgp_rd_index_on_grant(BGP_RD_INDEX_TEST, NULL);
	bgp_rd_index_release(granted_index, &waiter);
	for (i = 1; i != 0; i++)
		bgp_rd_index_release(i, &filler);
}

int main(int argc, char **argv)
{
	as_t asn = 65001;
	struct in_addr router_id;

	setvbuf(stdout, NULL, _IONBF, 0);
	qobj_init();
	cmd_init(1);
	zlog_aux_init("NONE: ", LOG_ERR);
	zprivs_preinit(&bgpd_privs);
	zprivs_init(&bgpd_privs);
	master = event_master_create(NULL);
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	nb_init(master, modules, array_size(modules), false);
	bgp_model_mode_set();
	bgp_master_init(master, BGP_SOCKET_SNDBUF_SIZE, list_new());
	bgp_option_set(BGP_OPT_NO_LISTEN);
	vrf_init(NULL, NULL, NULL, NULL);
	frr_pthread_init();
	bgp_init(0);
	bgp_pthreads_run();

	if (bgp_get(&base, &asn, NULL, BGP_INSTANCE_TYPE_DEFAULT, NULL, ASNOTATION_PLAIN) < 0) {
		printf("no base instance\n");
		return 1;
	}
	inet_pton(AF_INET, "10.0.0.1", &router_id);
	bgp_router_id_static_set(base, router_id);

	wait_cases();
	reservation_cases();

	printf("end.\n");
	bgp_model_evpn_terminate();
	bgp_delete(base);
	bgp_pthreads_finish();
	zprivs_terminate(&bgpd_privs);
	return failed;
}
