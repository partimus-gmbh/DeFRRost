// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What zebra does about the route-maps that a commit changed: the routes of a
 * protocol and the tracked next hops of a VRF go through them again once, when
 * the delay is over, however many maps changed. Two VRFs are bound to four
 * maps. rib_update_table() and zebra_evaluate_rnh() are counted and not done.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/rtnetlink.h>

#include "command.h"
#include "policy_hold.h"
#include "privs.h"
#include "qobj.h"

#include "zebra/rib.h"
#include "zebra/zebra_rnh.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_routemap.h"
#include "zebra/zebra_vrf.h"

#include "tests/zebra/test_zebra_policy_step.h"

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

static struct zebra_vrf zvrfs[2];
static unsigned int rib_updates[ZEBRA_ROUTE_MAX + 1], evaluated[2];
/* those of multicast routing, always as many as those of unicast routing */
static unsigned int evaluated_multicast[2];
static int failed;

void __wrap_rib_update_table(struct route_table *table, enum rib_update_event event, int rtype)
{
	rib_updates[rtype]++;
}

void __wrap_zebra_evaluate_rnh(struct zebra_vrf *zvrf, afi_t afi, int force,
			       const struct prefix *p, safi_t safi)
{
	if (safi == SAFI_MULTICAST)
		evaluated_multicast[zvrf - zvrfs]++;
	else
		evaluated[zvrf - zvrfs]++;
}

static void counts_reset(void)
{
	memset(rib_updates, 0, sizeof(rib_updates));
	memset(evaluated, 0, sizeof(evaluated));
	memset(evaluated_multicast, 0, sizeof(evaluated_multicast));
}

static bool counts(unsigned int statics, unsigned int bgps, unsigned int first, unsigned int second)
{
	return rib_updates[ZEBRA_ROUTE_STATIC] == statics &&
	       rib_updates[ZEBRA_ROUTE_BGP] == bgps && evaluated[0] == first &&
	       evaluated[1] == second &&
	       !memcmp(evaluated, evaluated_multicast, sizeof(evaluated));
}

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (ok)
		return;
	printf("   routes of static %u, of BGP %u, next hops %u and %u, of multicast %u and %u\n",
	       rib_updates[ZEBRA_ROUTE_STATIC], rib_updates[ZEBRA_ROUTE_BGP], evaluated[0],
	       evaluated[1], evaluated_multicast[0], evaluated_multicast[1]);
	failed = 1;
}

static bool drained;

static void drain_end(struct event *event)
{
	drained = true;
}

/* Everything that is due now runs. */
static void drain(void)
{
	struct event event;

	drained = false;
	event_add_timer_msec(zrouter.master, drain_end, NULL, 50, NULL);
	while (!drained && event_fetch(zrouter.master, &event))
		event_call(&event);
}

/* A commit that changes the maps of the names. */
static void change(const char *one, const char *other)
{
	policy_hold_begin();
	route_map_notify_event(one);
	if (other)
		route_map_notify_event(other);
	policy_hold_end(NULL, NULL);
}

int main(int argc, char **argv)
{
	static const char *const maps[] = { "STATIC", "BGP", "TRACK-STATIC", "TRACK-BGP" };
	static const char *const vrf_names[] = { VRF_DEFAULT_NAME, "red" };
	struct vrf *vrfs[2];
	unsigned int i;

	qobj_init();
	cmd_init(0);
	zrouter.master = event_master_create("test zebra policy step");
	zebra_route_map_init();
	zebra_route_map_set_delay_timer(0);

	for (i = 0; i < 2; i++) {
		vrfs[i] = vrf_get(i ? 10 : VRF_DEFAULT, vrf_names[i]);
		vrfs[i]->info = &zvrfs[i];
		zvrfs[i].vrf = vrfs[i];
		zvrfs[i].table[AFI_IP][SAFI_UNICAST] = route_table_init();
	}
	for (i = 0; i < array_size(maps); i++)
		route_map_get(maps[i]);
	ip_protocol_rm_add(&zvrfs[0], "STATIC", ZEBRA_ROUTE_STATIC, AFI_IP, SAFI_UNICAST);
	ip_protocol_rm_add(&zvrfs[0], "BGP", ZEBRA_ROUTE_BGP, AFI_IP, SAFI_UNICAST);
	ip_nht_rm_add(&zvrfs[0], "TRACK-STATIC", ZEBRA_ROUTE_STATIC, AFI_IP);
	ip_nht_rm_add(&zvrfs[0], "TRACK-BGP", ZEBRA_ROUTE_BGP, AFI_IP);
	ip_nht_rm_add(&zvrfs[1], "TRACK-BGP", ZEBRA_ROUTE_BGP, AFI_IP);
	drain();

	counts_reset();
	change("STATIC", NULL);
	drain();
	check("a protocol's map is one pass of its routes", counts(1, 0, 0, 0));

	counts_reset();
	change("STATIC", "BGP");
	drain();
	check("the maps of two protocols are one pass for each", counts(1, 1, 0, 0));

	counts_reset();
	change("TRACK-BGP", NULL);
	drain();
	check("a map of two VRFs is one evaluation in each", counts(0, 0, 1, 1));

	counts_reset();
	change("TRACK-STATIC", "TRACK-BGP");
	drain();
	check("two maps of a VRF are one evaluation", counts(0, 0, 1, 1));

	zebra_route_map_set_delay_timer(100);
	counts_reset();
	change("STATIC", NULL);
	change("TRACK-BGP", NULL);
	drain();
	check("nothing goes through them again before the delay is over", counts(0, 0, 0, 0));

	policy_hold_begin();
	zebra_route_map_set_delay_timer(0);
	check("a delay set to zero evaluates nothing inside its commit", counts(0, 0, 0, 0));
	policy_hold_end(NULL, NULL);
	drain();
	check("behind it what waits goes once", counts(1, 0, 1, 1));
	drain();
	check("and never again", counts(1, 0, 1, 1));

	for (i = 0; i < 2; i++)
		zebra_routemap_vrf_delete(&zvrfs[i]);
	zebra_routemap_finish();
	route_map_finish();
	for (i = 0; i < 2; i++) {
		route_table_finish(zvrfs[i].table[AFI_IP][SAFI_UNICAST]);
		vrfs[i]->info = NULL;
	}
	event_master_free(zrouter.master);
	printf("end.\n");
	/* a leak report at exit ends the program without a flush */
	fflush(stdout);
	return failed;
}
