// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * "show bgp vrfs" with few and with many tenants: what it passes for one of
 * them does not grow with their number.
 *
 * - each instance is asked once for its open questions about next hops, though
 *   the show of each tells which other tables it waits for;
 * - whether a VRF has an IP-VRF of a domain is found by its name, not by a walk
 *   over the links of all tenants. The answers of all names, of an update that
 *   takes links away, and with none.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "debug.h"
#include "frr_pthread.h"
#include "frrevent.h"
#include "json.h"
#include "lib_vty.h"
#include "linklist.h"
#include "network.h"
#include "northbound.h"
#include "printfrr.h"
#include "privs.h"
#include "vrf.h"
#include "vty.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_evpn_domain.h"
#include "bgpd/bgp_model.h"
#include "bgpd/bgp_model_evpn.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_vty.h"

#include "tests/bgpd/test_bgp_show_vrfs.h"

struct zebra_privs_t bgpd_privs = {};

static struct event_loop *master;
static int failed;

static const struct frr_yang_module_info *const modules[] = {
	&frr_bgp_cli_info,
	&frr_bgp_policy_cli_info,
};

enum {
	FEW = 10,
	MANY = 100,
};

static as_t asn = 65001;
static struct bgp *tenant[MANY + 1];
/* the instances asked for an open question about a next hop */
static size_t asked;

const struct bgp_nexthop_cache *__wrap_bgp_nht_question_open(struct bgp *bgp)
{
	asked++;
	return __real_bgp_nht_question_open(bgp);
}

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

static void name_of(size_t i, char *name, size_t size)
{
	snprintfrr(name, size, "v%zu", i);
}

/* a domain links the tenants 1 to count but those that are not kept */
static void links(size_t count, bool (*kept)(size_t))
{
	struct bgp_evpn_domain *dom;
	char name[16];
	size_t i;

	bgp_evpn_domain_update_begin();
	dom = bgp_evpn_domain_declare("dc", VRF_DEFAULT_NAME, VRF_DEFAULT_NAME, false);
	/* from the last to the first: no order of the tree helps */
	for (i = count; i; i--) {
		name_of(i, name, sizeof(name));
		if (!kept || kept(i))
			bgp_evpn_domain_add_link(dom, 10000 + i, name, name);
	}
	bgp_evpn_domain_update_end();
}

static bool even(size_t i)
{
	return !(i % 2);
}

static bool none(size_t i)
{
	return false;
}

/* every name of the first count has the answer that kept says */
static bool answers(size_t count, bool (*kept)(size_t))
{
	bool ok = !bgp_evpn_domain_vrf_linked("v0") && !bgp_evpn_domain_vrf_linked("") &&
		  !bgp_evpn_domain_vrf_linked("v") && !bgp_evpn_domain_vrf_linked("zz");
	char name[16];
	size_t i;

	for (i = 1; i <= count; i++) {
		name_of(i, name, sizeof(name));
		ok = ok && bgp_evpn_domain_vrf_linked(name) == (!kept || kept(i));
		ok = ok && (!tenant[i] ||
			    bgp_model_evpn_ipvrf_declared(tenant[i]) == (!kept || kept(i)));
	}
	return ok;
}

static bool tenants_up_to(size_t count)
{
	char name[16];
	size_t i;

	for (i = 1; i <= count; i++) {
		if (tenant[i])
			continue;
		name_of(i, name, sizeof(name));
		if (bgp_get(&tenant[i], &asn, name, BGP_INSTANCE_TYPE_VRF, NULL,
			    ASNOTATION_PLAIN) < 0)
			return false;
	}
	return true;
}

/* the show runs and has count tenants beside vrf default */
static bool shown(const char *command, size_t count)
{
	struct vty *vty = vty_new();
	struct json_object *json, *vrfs;
	char *text;
	bool ok;

	vty->type = VTY_TERM;
	vty->node = ENABLE_NODE;
	asked = 0;
	ok = cmd_execute(vty, command, NULL, 0) == CMD_SUCCESS;
	text = buffer_getstr(vty->obuf);
	json = json_tokener_parse(text);
	ok = ok && json && json_object_object_get_ex(json, "vrfs", &vrfs) &&
	     (size_t)json_object_object_length(vrfs) == count + 1;
	json_object_put(json);
	XFREE(MTYPE_TMP, text);
	vty_close(vty);
	return ok;
}

/* the list of all instances has no words of the restart: it asks for none */
static bool listed(size_t count)
{
	struct vty *vty = vty_new();
	char *text, want[64];
	bool ok;

	vty->type = VTY_TERM;
	vty->node = ENABLE_NODE;
	asked = 0;
	ok = cmd_execute(vty, "show bgp vrfs", NULL, 0) == CMD_SUCCESS;
	text = buffer_getstr(vty->obuf);
	snprintfrr(want, sizeof(want), "(including default): %zu\r", count + 1);
	ok = ok && strstr(text, want);
	XFREE(MTYPE_TMP, text);
	vty_close(vty);
	return ok;
}

static void cases(void)
{
	size_t few, many, before;

	check("no link before the first update", !bgp_evpn_domain_vrf_linked("v1"));

	check("a few tenants", tenants_up_to(FEW));
	links(FEW, NULL);
	check("each of a few has its link", answers(FEW, NULL));
	before = bgp_evpn_domain_links_compared();
	check("the show has a few", shown("show bgp vrfs json", FEW));
	few = bgp_evpn_domain_links_compared() - before;
	printf("   %d tenants: %zu instances asked, %zu links compared\n", FEW, asked, few);
	check("a few: each instance is asked once", asked == FEW + 1);

	check("many tenants", tenants_up_to(MANY));
	links(MANY, NULL);
	check("each of many has its link", answers(MANY, NULL));
	before = bgp_evpn_domain_links_compared();
	check("the show has many", shown("show bgp vrfs json", MANY));
	many = bgp_evpn_domain_links_compared() - before;
	printf("   %d tenants: %zu instances asked, %zu links compared\n", MANY, asked, many);
	check("many: each instance is asked once", asked == MANY + 1);
	check("the list has many", listed(MANY));
	printf("   %d tenants: %zu instances asked for the list\n", MANY, asked);
	check("the list asks no instance", asked == 0);

	/* by a walk half of the links for each, with a search the logarithm of them */
	before = bgp_evpn_domain_links_compared();
	(void)answers(MANY, NULL);
	many = bgp_evpn_domain_links_compared() - before;
	printf("   %d names asked for: %zu links compared\n", 2 * MANY + 4, many);
	check("a VRF is found among many links by its name", many < (2 * MANY + 4) * 10);

	links(MANY, even);
	check("an update without half of the links", answers(MANY, even));
	links(MANY, none);
	check("an update without any", answers(MANY, none));
	links(MANY, NULL);
	bgp_evpn_domain_terminate();
	check("no link at the end", answers(MANY, none));
}

int main(int argc, char **argv)
{
	struct in_addr router_id;
	struct bgp *base;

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
		printf("no instance\n");
		return 1;
	}
	inet_pton(AF_INET, "10.0.0.1", &router_id);
	bgp_router_id_static_set(base, router_id);

	cases();

	bgp_pthreads_finish();
	zprivs_terminate(&bgpd_privs);
	return failed;
}
