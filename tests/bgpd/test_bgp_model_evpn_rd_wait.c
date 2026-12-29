// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * A segment gives the number of its RD to the configuration of a model bgpd
 * (bgpd/bgp_model_evpn.c, bgpd/bgp_rd_index.c), driven through the passes of
 * one commit as bgp_model.c runs them, on trees of the real schema, with vrf
 * default 65001, no written router-id and no zebra:
 * - bd200 has the configured RD 10.0.0.2:k while the router-id is 10.0.0.1 and
 *   a segment has k: it needs no number, the segment keeps k;
 * - the router-id becomes 10.0.0.2: bd200's RD is router-id:k, the segment
 *   gives way. The router-id becomes 10.0.0.3: the segment stays where it is;
 * - one commit sets the router-id 10.0.0.2 and moves bd200 off the segment's
 *   number: the RD of the old tree with the new router-id is of no commit, the
 *   segment stays;
 * - the IP-VRF of RED wants the segment's number. Without a router-id nobody
 *   has an RD, and the show says why. The IP-VRF has its RD again with one, as
 *   has the segment;
 * - behind the end of the objects a segment that goes asks for nothing.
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
#include "bgpd/bgp_commit_hold.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_model.h"
#include "bgpd/bgp_model_evpn.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_rd.h"

#include "tests/bgpd/test_bgp_evpn_attached.h"

struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

static const struct frr_yang_module_info *const modules[] = {
	&frr_bgp_cli_info,
	&frr_bgp_policy_cli_info,
};

static struct bgp *base;
static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

static void router_id_set(const char *address)
{
	struct in_addr router_id;

	inet_pton(AF_INET, address, &router_id);
	bgp_router_id_static_set(base, router_id);
}

/*
 * One commit of the tree with bd100 (rd auto-index 10) and bd200 with the
 * configured RD 10.0.0.2:index. The tree writes no router-id: vrf default
 * runs with the one the program sets, inside the commit where it is not NULL
 * (the rows of an instance come before the objects).
 */
static void commit(unsigned int index, const char *router_id)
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
	bgp_commit_hold_take();
	bgp_model_evpn_apply_begin();
	bgp_model_evpn_release(dnode, NULL);
	if (router_id)
		router_id_set(router_id);
	bgp_model_evpn_apply(dnode);
	bgp_commit_hold_release();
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

static esi_t esi = { .val = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9 } };

static void segment_add(void)
{
	struct ipaddr vtep = {};

	str2ipaddr("192.0.2.1", &vtep);
	bgp_evpn_local_es_add(base, &esi, vtep, true, 100, false, false, 0);
	bgp_model_evpn_rd_pass_due();
}

/* the number of the segment, 0: none */
static uint16_t segment_number(void)
{
	const struct bgp_evpn_es *es = test_evpn_segment(&esi);

	return es && es->es_base_frag && es->es_base_frag->rd_held ? es->es_base_frag->rd_id : 0;
}

static void router_id_cases(void)
{
	uint16_t number, moved;

	commit(1, NULL);
	segment_add();
	number = segment_number();
	check("a segment has a number", number > 10);
	commit(number, NULL);
	check("a configured RD of another router-id needs no number: the segment keeps it",
	      reason_is(200, "not published", "", "") && segment_number() == number);

	router_id_set("10.0.0.2");
	moved = segment_number();
	check("the router-id moves the RD onto the segment's number: the segment gives way",
	      reason_is(200, "not published", "", "") && reason_is(100, "not published", "", "") &&
		      moved && moved != number);

	router_id_set("10.0.0.3");
	check("the router-id moves the RD off it: the segment stays where it is",
	      reason_is(200, "not published", "", "") && segment_number() == moved);

	commit(moved, NULL);
	commit(20, "10.0.0.2");
	check("the RD leaves the number in the commit whose router-id it would meet: no move",
	      reason_is(200, "not published", "", "") && segment_number() == moved);
}

/* A commit of a tree with the IP-VRF of RED alone, rd auto-index index. */
static void commit_ipvrf(unsigned int index)
{
	char json[1024];
	struct lyd_node *dnode = NULL;

	snprintfrr(json, sizeof(json),
		   "{\"frr-services:services\":{\"domain\":[{\"name\":\"dc\",\"underlay-vrf\":\"default\",\"transport\":{\"vxlan\":{}}}]},"
		   "\"frr-vrf:vrf\":[{"
		   "\"name\":\"default\",\"type\":\"underlay\",\"frr-bgp:bgp\":{"
		   "\"autonomous-system\":65001}},{"
		   "\"name\":\"RED\",\"type\":\"tenant\",\"frr-services:l3vpn\":{\"domain\":[{"
		   "\"name\":\"dc\",\"evpn\":{"
		   "\"l3vni\":4000,\"rd\":{\"auto-index\":%u}}}]}}]}",
		   index);

	if (lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON, LYD_PARSE_STRICT,
			       LYD_VALIDATE_NO_STATE, &dnode)) {
		printf("cannot parse %s: %s\n", json, ly_last_errmsg());
		failed = 1;
		lyd_free_all(dnode);
		return;
	}
	bgp_commit_hold_take();
	bgp_model_evpn_apply_begin();
	bgp_model_evpn_release(dnode, NULL);
	bgp_model_evpn_apply(dnode);
	bgp_commit_hold_release();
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
	struct bgp *red = NULL;
	as_t asn = 65001;
	uint16_t number = segment_number(), moved;

	if (bgp_get(&red, &asn, "RED", BGP_INSTANCE_TYPE_VRF, NULL, ASNOTATION_PLAIN) < 0 || !red) {
		printf("no instance RED\n");
		failed = 1;
		return;
	}
	commit_ipvrf(number);
	moved = segment_number();
	check("the IP-VRF wants the segment's number: it has its RD, the segment another number",
	      vrf_gate_is(red, true, "10.0.0.2", number) && moved && moved != number);

	router_id_set("0.0.0.0");
	check("no router-id is known: neither has an RD, the IP-VRF shows why",
	      no_rd_reason_is(red, "no router ID is known") && !segment_number());
	router_id_set("10.0.0.4");
	check("a router-id comes: the IP-VRF has its RD, the segment another number again",
	      vrf_gate_is(red, true, "10.0.0.4", number) && segment_number() &&
		      segment_number() != number);

	check("the default instance without an IP-VRF shows that none is declared",
	      no_rd_reason_is(base, "no IP-VRF is declared for it"));

	bm->terminating = true;
	bgp_model_evpn_terminate();
	bgp_evpn_local_es_del(base, &esi);
	bgp_model_evpn_rd_pass_due();
	check("a segment goes behind the end of the objects: no pass", !test_evpn_segment(&esi));
	bgp_delete(red);
}

int main(int argc, char **argv)
{
	as_t asn = 65001;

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
	router_id_set("10.0.0.1");

	router_id_cases();
	ipvrf_cases();

	printf("end.\n");
	bm->terminating = true;
	bgp_model_evpn_terminate();
	bgp_delete(base);
	bgp_pthreads_finish();
	zprivs_terminate(&bgpd_privs);
	return failed;
}
