// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * A bridge domain of a model bgpd waits for the RD index it claims
 * (bgpd/bgp_model_evpn.c, bgpd/bgp_rd_index.c), driven through the passes
 * of one commit as bgp_model.c runs them, on trees of the real schema, with
 * vrf default 65001 and no zebra:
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
 * Inside one commit the reservations stay those of its final tree when the
 * router-id changes in it. Each commit below changes the router-id and an
 * RD of the form router-id:k, k the lowest index an allocation gives; a
 * dynamic holder (an ES fragment, a model instance takes none) allocates
 * an index after the router-id of vrf default is set, then the EVPN
 * objects claim. The holder gets another index and the object holds k, as
 * a bgpd started with the final tree would have it:
 * - a new bridge domain bd300 with the RD of the new router-id;
 * - bd300's RD edited onto the next router-id, the same number;
 * - a new IP-VRF of RED with the RD of the next router-id;
 * - the router-id no longer written: zebra's, the start of the commit
 *   reserves the index of the RD under zebra's router-id already.
 *
 * An IP-VRF holds its RD only once it is derived: the IP-VRF of the tenant
 * RED (rd auto-index 40) is blocked by a test holder on 40, which gives
 * it back. The grant and the retry that follows are kept apart (the
 * events are put aside, not run, and the grant is run by itself): between
 * them the IP-VRF holds the index but its instance has not derived the RD
 * yet, and the gate of its IP prefix routes stays shut. After the retry
 * it is open, under 10.0.0.3:40. The default instance, for which the tree
 * declares no IP-VRF, holds no RD and its show says why: no IP-VRF is
 * declared, not that no RD index is free.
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
 * runs at once, while put_aside is set it is kept in aside[] for the
 * program to run (run_aside()), else it is scheduled as usual.
 */
static bool run_now;
/* the events that ran at once */
static unsigned int events_run;

static bool put_aside;
static struct event aside[8];
static unsigned int aside_count;

void __wrap__event_add_event(const struct xref_eventsched *xref, struct event_loop *m,
			     void (*fn)(struct event *), void *arg, int val, struct event **tref)
{
	struct event ev = {};

	if (put_aside) {
		if (aside_count < array_size(aside)) {
			aside[aside_count].master = m;
			aside[aside_count].func = fn;
			aside[aside_count].arg = arg;
			aside[aside_count].u.val = val;
			aside_count++;
		}
		return;
	}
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
 * configured RD 10.0.0.2:index. The tree writes no router-id: vrf default
 * runs with the one the program sets (as zebra gives one).
 */
static void commit(unsigned int index)
{
	char json[1024];
	struct lyd_node *dnode = NULL;

	snprintfrr(json, sizeof(json),
		   "{\"frr-services:services\":{\"domain\":[{\"name\":\"dc\",\"underlay-vrf\":\"default\",\"transport\":{\"vxlan\":{}}}],"
		   "\"vpls\":["
		   "{\"name\":\"bd100\",\"vrf\":\"RED\",\"domain\":[{\"name\":\"dc\",\"evpn\":{\"vni\":100,"
		   "\"rd\":{\"auto-index\":10}}}]},"
		   "{\"name\":\"bd200\",\"vrf\":\"RED\",\"domain\":[{\"name\":\"dc\",\"evpn\":{\"vni\":200,"
		   "\"rd\":{\"ipv4\":{\"administrator\":\"10.0.0.2\",\"assigned-number\":%u}}}}]}"
		   "]},\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"underlay\","
		   "\"frr-bgp:bgp\":{\"autonomous-system\":65001}},{\"name\":\"RED\",\"type\":\"tenant\"}]}",
		   index);
	if (lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON, LYD_PARSE_STRICT,
			       LYD_VALIDATE_NO_STATE, &dnode)) {
		printf("cannot parse %s: %s\n", json, ly_last_errmsg());
		failed = 1;
		lyd_free_all(dnode);
		return;
	}
	bgp_model_evpn_reserve(dnode);
	bgp_model_evpn_release(dnode, NULL);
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

/* The lowest index an allocation gives now. */
static uint16_t lowest_free(void)
{
	static int probe;
	uint16_t index = 0;

	bgp_rd_index_alloc(&index, BGP_RD_INDEX_TEST, &probe);
	bgp_rd_index_release(index, &probe);
	return index;
}

/*
 * One commit of the tree of commit() (bd200 with 10.0.0.2:30), the bridge
 * domains extra and red as the rest of the entry of RED,
 * which writes the router-id router_id (NULL: none), in the order
 * bgp_model.c runs one: the reservations, pass R, the router-id of vrf entry
 * default, a dynamic holder (a test holder, its index in *dynamic), the
 * EVPN objects. Whether index was reserved right after the
 * reservations of the commit's start.
 */
static bool commit_router_id(const char *router_id, const char *extra, const char *red,
			     uint16_t index, uint16_t *dynamic, void *instance)
{
	char json[2048];
	struct lyd_node *dnode = NULL;
	struct in_addr rid = {};
	bool reserved;

	snprintfrr(json, sizeof(json),
		   "{\"frr-services:services\":{\"domain\":[{\"name\":\"dc\",\"underlay-vrf\":\"default\",\"transport\":{\"vxlan\":{}}}],"
		   "\"vpls\":["
		   "{\"name\":\"bd100\",\"vrf\":\"RED\",\"domain\":[{\"name\":\"dc\",\"evpn\":{\"vni\":100,"
		   "\"rd\":{\"auto-index\":10}}}]},"
		   "{\"name\":\"bd200\",\"vrf\":\"RED\",\"domain\":[{\"name\":\"dc\",\"evpn\":{\"vni\":200,"
		   "\"rd\":{\"ipv4\":{\"administrator\":\"10.0.0.2\",\"assigned-number\":30}}}}]}"
		   "%s]},\"frr-vrf:vrf\":[{"
		   "\"name\":\"default\",\"type\":\"underlay\",\"frr-bgp:bgp\":{"
		   "\"autonomous-system\":65001%s%s%s}},{"
		   "\"name\":\"RED\",\"type\":\"tenant\"%s}]}",
		   extra, router_id ? ",\"router-id\":\"" : "", router_id ? router_id : "",
		   router_id ? "\"" : "", red);
	if (lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON, LYD_PARSE_STRICT,
			       LYD_VALIDATE_NO_STATE, &dnode)) {
		printf("cannot parse %s: %s\n", json, ly_last_errmsg());
		failed = 1;
		lyd_free_all(dnode);
		return false;
	}
	bgp_model_evpn_reserve(dnode);
	reserved = bgp_rd_index_reserved(index);
	bgp_model_evpn_release(dnode, NULL);
	if (router_id)
		inet_pton(AF_INET, router_id, &rid);
	bgp_router_id_static_set(base, rid);
	*dynamic = 0;
	bgp_rd_index_alloc(dynamic, BGP_RD_INDEX_TEST, instance);
	bgp_model_evpn_apply(dnode);
	bgp_model_evpn_requests();
	lyd_free_all(dnode);
	return reserved;
}

/* index is held for the IP-VRF of the tree, claimed. */
static bool held_by_ipvrf(uint16_t index)
{
	const struct bgp_rd_index_holder *holder = bgp_rd_index_holder(index);
	bool ok = holder && holder->kind == BGP_RD_INDEX_TREE_IPVRF && !holder->dynamic;

	if (!ok)
		printf("index %u: holder kind %d\n", index, holder ? (int)holder->kind : 0);
	return ok;
}

/* The commit's object holds index and the dynamic holder got another one. */
static bool instance_beside(uint16_t index, uint16_t dynamic)
{
	if (dynamic == index)
		printf("the dynamic holder of the commit got %u\n", dynamic);
	return dynamic != 0 && dynamic != index;
}

static void router_id_commit_cases(void)
{
	static int inst1, inst2, inst3, inst4;
	char extra[512], rd[RD_ADDRSTRLEN];
	struct in_addr zebra_id;
	uint16_t k, d1, d2, d3, d4;
	bool reserved;

	k = lowest_free();
	snprintfrr(extra, sizeof(extra),
		   ",{\"name\":\"bd300\",\"vrf\":\"RED\",\"domain\":[{\"name\":\"dc\",\"evpn\":{\"vni\":300,"
		   "\"rd\":{\"ipv4\":{\"administrator\":\"10.0.0.4\",\"assigned-number\":%u}}}}]}",
		   k);
	reserved = commit_router_id("10.0.0.4", extra, "", k, &d1, &inst1);
	check("a new bridge domain with the RD of the commit's router-id keeps its index",
	      reserved && instance_beside(k, d1) && reason_is(300, "none", "", "") &&
		      held_by_tree(k) && bgp_rd_index_reserved(k));

	snprintfrr(extra, sizeof(extra),
		   ",{\"name\":\"bd300\",\"vrf\":\"RED\",\"domain\":[{\"name\":\"dc\",\"evpn\":{\"vni\":300,"
		   "\"rd\":{\"ipv4\":{\"administrator\":\"10.0.0.5\",\"assigned-number\":%u}}}}]}",
		   k);
	reserved = commit_router_id("10.0.0.5", extra, "", k, &d2, &inst2);
	check("an RD edited onto the commit's router-id keeps its index",
	      reserved && instance_beside(k, d2) && reason_is(300, "none", "", "") &&
		      held_by_tree(k));

	bgp_rd_index_release(d1, &inst1);
	bgp_rd_index_release(d2, &inst2);
	/* bd300 goes, its index is free again */
	commit(30);
	k = lowest_free();
	snprintfrr(extra, sizeof(extra),
		   ",\"frr-services:l3vpn\":{\"domain\":[{\"name\":\"dc\",\"evpn\":{\"l3vni\":4000,"
		   "\"rd\":{\"ipv4\":{\"administrator\":\"10.0.0.6\",\"assigned-number\":%u}}}}]}",
		   k);
	reserved = commit_router_id("10.0.0.6", "", extra, k, &d3, &inst3);
	check("a new IP-VRF with the RD of the commit's router-id keeps its index",
	      reserved && instance_beside(k, d3) && held_by_ipvrf(k));
	bgp_rd_index_release(d3, &inst3);

	/* zebra's router-id, under the static one */
	inet_pton(AF_INET, "10.0.0.7", &zebra_id);
	base->router_id_zebra = zebra_id;
	k = lowest_free();
	snprintfrr(extra, sizeof(extra),
		   ",{\"name\":\"bd300\",\"vrf\":\"RED\",\"domain\":[{\"name\":\"dc\",\"evpn\":{\"vni\":300,"
		   "\"rd\":{\"ipv4\":{\"administrator\":\"10.0.0.7\",\"assigned-number\":%u}}}}]}",
		   k);
	reserved = commit_router_id(NULL, extra, "", k, &d4, &inst4);
	snprintfrr(rd, sizeof(rd), "10.0.0.7:%u", k);
	if (!reserved)
		printf("%s not reserved at the start of the commit\n", rd);
	check("a commit that drops the router-id reserves under zebra's from its start",
	      reserved && instance_beside(k, d4) && reason_is(300, "none", "", "") &&
		      held_by_tree(k));
	bgp_rd_index_release(d4, &inst4);

	/* back to the tree and the router-id of the cases before */
	inet_pton(AF_INET, "10.0.0.3", &zebra_id);
	bgp_router_id_static_set(base, zebra_id);
	base->router_id_zebra.s_addr = INADDR_ANY;
	commit(30);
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

	router_id_commit_cases();
}

/* The events put aside, in the order they came, each run once. */
static void run_aside(void)
{
	unsigned int i;

	for (i = 0; i < aside_count; i++)
		aside[i].func(&aside[i]);
	aside_count = 0;
}

/* A commit of a tree with the IP-VRF of RED alone, rd auto-index 40. */
static void commit_ipvrf(void)
{
	const char *json =
		"{\"frr-services:services\":{\"domain\":[{\"name\":\"dc\",\"underlay-vrf\":\"default\",\"transport\":{\"vxlan\":{}}}]},"
		"\"frr-vrf:vrf\":[{"
		"\"name\":\"default\",\"type\":\"underlay\",\"frr-bgp:bgp\":{"
		"\"autonomous-system\":65001}},{"
		"\"name\":\"RED\",\"type\":\"tenant\",\"frr-services:l3vpn\":{\"domain\":[{"
		"\"name\":\"dc\",\"evpn\":{"
		"\"l3vni\":4000,\"rd\":{\"auto-index\":40}}}]}}]}";
	struct lyd_node *dnode = NULL;

	if (lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON, LYD_PARSE_STRICT,
			       LYD_VALIDATE_NO_STATE, &dnode)) {
		printf("cannot parse %s: %s\n", json, ly_last_errmsg());
		failed = 1;
		lyd_free_all(dnode);
		return;
	}
	bgp_model_evpn_reserve(dnode);
	bgp_model_evpn_release(dnode, NULL);
	bgp_model_evpn_apply(dnode);
	bgp_model_evpn_requests();
	lyd_free_all(dnode);
}

/* The gate of red's IP prefix routes is shut, or open under router-id:index. */
static bool vrf_gate_is(struct bgp *red, bool open, const char *router_id, uint16_t index)
{
	struct prefix_rd want = {};
	struct prefix_rd *held = bgp_evpn_vrf_held_rd(red);
	char rd[RD_ADDRSTRLEN];
	struct in_addr rid;
	bool ok;

	inet_pton(AF_INET, router_id, &rid);
	form_auto_rd(rid, index, &want);
	ok = open ? held && !memcmp(held->val, want.val, sizeof(want.val)) : !held;
	if (!ok) {
		snprintfrr(rd, sizeof(rd), "%pRDP", &red->vrf_prd);
		printf("RED's gate %s, its RD %s\n", held ? "open" : "shut", rd);
	}
	return ok;
}

/* bgp holds no RD of an IP-VRF, and the show gives reason for it. */
static bool no_rd_reason_is(struct bgp *bgp, const char *reason)
{
	char buf[160];
	const char *got = bgp_evpn_vrf_rd_none(bgp, buf, sizeof(buf));
	bool ok = !bgp_evpn_vrf_held_rd(bgp) && got && !strcmp(got, reason);

	if (!ok)
		printf("%s: RD %s, reason '%s'\n", bgp->name_pretty,
		       bgp_evpn_vrf_held_rd(bgp) ? "held" : "none", got ? got : "");
	return ok;
}

static void ipvrf_cases(void)
{
	static int blocker;
	const struct bgp_rd_index_holder *holder;
	struct bgp *red = NULL;
	as_t asn = 65001;

	if (bgp_get(&red, &asn, "RED", BGP_INSTANCE_TYPE_VRF, NULL, ASNOTATION_PLAIN) < 0 || !red) {
		printf("no instance RED\n");
		failed = 1;
		return;
	}
	check("a test holder holds index 40", !bgp_rd_index_claim(40, BGP_RD_INDEX_TEST, &blocker));
	commit_ipvrf();
	check("the IP-VRF whose index another holder has holds no RD",
	      vrf_gate_is(red, false, "10.0.0.3", 40));

	put_aside = true;
	bgp_rd_index_release(40, &blocker);
	bgp_rd_index_grant();
	put_aside = false;
	holder = bgp_rd_index_holder(40);
	check("granted, before the retry: the IP-VRF holds the index, not yet an RD",
	      holder && holder->kind == BGP_RD_INDEX_TREE_IPVRF &&
		      vrf_gate_is(red, false, "10.0.0.3", 40));

	run_aside();
	check("after the retry the IP-VRF holds its RD, derived from the index",
	      vrf_gate_is(red, true, "10.0.0.3", 40));

	check("the default instance without an IP-VRF shows that none is declared",
	      no_rd_reason_is(base, "no IP-VRF is declared for it"));

	bgp_model_evpn_terminate();
	bgp_delete(red);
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
	bgp_master_init(master, BGP_SOCKET_SNDBUF_SIZE, list_new());
	bgp_option_set(BGP_OPT_NO_LISTEN);
	vrf_init(NULL, NULL, NULL, NULL);
	frr_pthread_init();
	bgp_init();
	bgp_pthreads_run();

	if (bgp_get(&base, &asn, NULL, BGP_INSTANCE_TYPE_DEFAULT, NULL, ASNOTATION_PLAIN) < 0) {
		printf("no default instance\n");
		return 1;
	}
	inet_pton(AF_INET, "10.0.0.1", &router_id);
	bgp_router_id_static_set(base, router_id);

	wait_cases();
	reservation_cases();
	ipvrf_cases();

	printf("end.\n");
	bgp_model_evpn_terminate();
	bgp_delete(base);
	bgp_pthreads_finish();
	zprivs_terminate(&bgpd_privs);
	return failed;
}
