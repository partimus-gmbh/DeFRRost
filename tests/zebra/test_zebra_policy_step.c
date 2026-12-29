// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What zebra does about the route-maps that a commit changed: the routes of a
 * protocol and the tracked next hops of a VRF go through them again once, when
 * the delay is over, however many maps changed. Two VRFs are bound to four
 * maps. rib_update_table() and zebra_evaluate_rnh() are counted and not done.
 * A table is imported, for unicast and for multicast routes: how often its one
 * route is asked of the map of the import, zebra_import_table_route_map_check(),
 * is counted. The answer is no, rib_delete() is not done. A map that sets
 * something is bound at several places, the warnings in the log are counted.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/rtnetlink.h>

#include "command.h"
#include "policy_hold.h"
#include "privs.h"
#include "qobj.h"

#include "zebra/redistribute.h"
#include "zebra/rib.h"
#include "zebra/zebra_nhg.h"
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
/* the questions to the maps of the table imports, all and those of the last name */
static unsigned int imports_asked;
static char import_map[64];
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

route_map_result_t __wrap_zebra_import_table_route_map_check(int family,
							     const struct route_entry *re,
							     const struct prefix *p,
							     const struct nexthop *nexthop,
							     const char *rmap_name)
{
	imports_asked++;
	strlcpy(import_map, rmap_name, sizeof(import_map));
	return RMAP_DENYMATCH;
}

void __wrap_rib_delete(afi_t afi, safi_t safi, vrf_id_t vrf_id, int type, unsigned short instance,
		       uint32_t flags, const struct prefix *p, const struct prefix_ipv6 *src_p,
		       const struct nexthop *nh, uint32_t nhe_id, uint32_t table_id,
		       uint32_t metric, uint8_t distance, bool fromkernel)
{
}

static void counts_reset(void)
{
	imports_asked = 0;
	import_map[0] = '\0';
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

/* the warnings of a "set" that has no effect, by the use they name */
static unsigned int warned_tracking, warned_import;

static void warning_heard(struct zlog_target *zt, struct zlog_msg *msgs[], size_t count)
{
	const char *text;
	size_t len;

	for (size_t i = 0; i < count; i++) {
		text = zlog_msg_text(msgs[i], &len);
		if (!memmem(text, len, " has no effect there", 20))
			continue;
		if (memmem(text, len, " of next hop tracking:", 22))
			warned_tracking++;
		if (memmem(text, len, " of a table import:", 19))
			warned_import++;
	}
}

static struct zlog_target warnings = { .prio_min = LOG_WARNING, .logfn = warning_heard };

static bool drained;

static void drain_end(struct event *event)
{
	drained = true;
}

/* What is due within the milliseconds runs. */
static void drain_for(long msec)
{
	struct event event;

	drained = false;
	event_add_timer_msec(zrouter.master, drain_end, NULL, msec, NULL);
	while (!drained && event_fetch(zrouter.master, &event))
		event_call(&event);
}

/* Everything that is due now runs. */
static void drain(void)
{
	drain_for(50);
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

/* Table 10 with one route, imported for unicast and for multicast routes. */
static void import_cases(void)
{
	static struct nhg_hash_entry nhe;
	static struct route_entry re = { .type = ZEBRA_ROUTE_KERNEL,
					 .status = ROUTE_ENTRY_INSTALLED,
					 .nhe = &nhe };
	static rib_dest_t dest = { .selected_fib = &re };
	struct route_table *table;
	struct route_node *rn;
	struct prefix p;

	str2prefix("10.1.0.0/16", &p);
	table = zebra_vrf_get_table_with_table_id(AFI_IP, SAFI_UNICAST, VRF_DEFAULT, 10);
	rn = route_node_get(table, &p);
	rn->info = &dest;
	zebra_import_table(AFI_IP, SAFI_UNICAST, VRF_DEFAULT, 10, 15, "IMPORT", true);
	zebra_import_table(AFI_IP, SAFI_MULTICAST, VRF_DEFAULT, 10, 15, "IMPORT-MRIB", true);

	counts_reset();
	change("IMPORT", NULL);
	drain();
	check("the map of a table import is asked again, no other",
	      counts(0, 0, 0, 0) && imports_asked == 1 && !strcmp(import_map, "IMPORT"));

	counts_reset();
	change("IMPORT-MRIB", NULL);
	drain();
	check("the map of an import into the multicast table too",
	      counts(0, 0, 0, 0) && imports_asked == 1 && !strcmp(import_map, "IMPORT-MRIB"));

	counts_reset();
	change("IMPORT", "STATIC");
	drain();
	check("beside the map of a protocol it is asked once",
	      counts(1, 0, 0, 0) && imports_asked == 1);

	counts_reset();
	change("BGP", NULL);
	drain();
	check("a map of a protocol asks no import", counts(0, 1, 0, 0) && !imports_asked);

	/* the binding goes and its map changes: nobody is left who asks */
	zebra_import_table(AFI_IP, SAFI_UNICAST, VRF_DEFAULT, 10, 15, NULL, false);
	counts_reset();
	change("IMPORT", NULL);
	drain();
	check("the map of an import that is over asks nothing",
	      counts(0, 0, 0, 0) && !imports_asked);

	zebra_import_table(AFI_IP, SAFI_MULTICAST, VRF_DEFAULT, 10, 15, NULL, false);
	rn->info = NULL;
	route_unlock_node(rn);
}

/*
 * Two maps with a "set", which does nothing there. SETS is that of two
 * protocols and of the next hops of two VRFs and of two table imports,
 * SETS-TOO of one more protocol.
 */
static void warning_cases(void)
{
	static const char *const names[] = { "SETS", "SETS-TOO" };
	struct route_map_index *entry;
	unsigned int i;

	for (i = 0; i < array_size(names); i++) {
		entry = route_map_index_get(route_map_get(names[i]), RMAP_PERMIT, 10);
		if (route_map_add_set(entry, "src", "192.0.2.1") != RMAP_COMPILE_SUCCESS)
			failed = 1;
	}
	ip_nht_rm_add(&zvrfs[0], "SETS", ZEBRA_ROUTE_OSPF, AFI_IP);
	ip_nht_rm_add(&zvrfs[0], "SETS", ZEBRA_ROUTE_ISIS, AFI_IP);
	ip_nht_rm_add(&zvrfs[1], "SETS", ZEBRA_ROUTE_OSPF, AFI_IP);
	ip_nht_rm_add(&zvrfs[0], "SETS-TOO", ZEBRA_ROUTE_CONNECT, AFI_IP);
	zebra_add_import_table_route_map(AFI_IP, SAFI_UNICAST, "SETS", 11);
	zebra_add_import_table_route_map(AFI_IP, SAFI_UNICAST, "SETS", 12);
	drain();

	zlog_target_replace(NULL, &warnings);
	change("SETS", NULL);
	drain();
	check("a changed map that sets something is one warning for each use",
	      warned_tracking == 1 && warned_import == 1);

	warned_tracking = warned_import = 0;
	change("SETS", "SETS-TOO");
	drain();
	check("two of them are one for each map and use",
	      warned_tracking == 2 && warned_import == 1);

	warned_tracking = warned_import = 0;
	change("STATIC", NULL);
	drain();
	check("another map warns of nothing", !warned_tracking && !warned_import);
	zlog_target_replace(&warnings, NULL);
}

/* A binding to a name: the next hops are evaluated when it is another one. */
static void binding_cases(void)
{
	counts_reset();
	ip_nht_rm_add(&zvrfs[0], "TRACK-BGP", ZEBRA_ROUTE_BGP, AFI_IP);
	check("the name that a binding has evaluates nothing", counts(0, 0, 0, 0));

	counts_reset();
	ip_nht_rm_add(&zvrfs[0], "TRACK-STATIC", ZEBRA_ROUTE_BGP, AFI_IP);
	check("another name evaluates once", counts(0, 0, 1, 0));

	counts_reset();
	ip_nht_rm_del(&zvrfs[0], "TRACK-BGP", ZEBRA_ROUTE_BGP, AFI_IP);
	check("the end of a name that it has not is none", counts(0, 0, 0, 0));

	counts_reset();
	ip_nht_rm_del(&zvrfs[0], "TRACK-STATIC", ZEBRA_ROUTE_BGP, AFI_IP);
	check("the end of its name evaluates once", counts(0, 0, 1, 0));
	ip_nht_rm_add(&zvrfs[0], "TRACK-BGP", ZEBRA_ROUTE_BGP, AFI_IP);
}

int main(int argc, char **argv)
{
	static const char *const maps[] = { "STATIC", "BGP",	     "TRACK-STATIC", "TRACK-BGP",
					    "IMPORT", "IMPORT-MRIB", "STATIC-6",     "TRACK-6" };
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
		zvrfs[i].table[AFI_IP6][SAFI_UNICAST] = route_table_init();
	}
	for (i = 0; i < array_size(maps); i++)
		route_map_get(maps[i]);
	ip_protocol_rm_add(&zvrfs[0], "STATIC", ZEBRA_ROUTE_STATIC, AFI_IP, SAFI_UNICAST);
	ip_protocol_rm_add(&zvrfs[0], "BGP", ZEBRA_ROUTE_BGP, AFI_IP, SAFI_UNICAST);
	ip_nht_rm_add(&zvrfs[0], "TRACK-STATIC", ZEBRA_ROUTE_STATIC, AFI_IP);
	ip_nht_rm_add(&zvrfs[0], "TRACK-BGP", ZEBRA_ROUTE_BGP, AFI_IP);
	ip_nht_rm_add(&zvrfs[1], "TRACK-BGP", ZEBRA_ROUTE_BGP, AFI_IP);
	ip_protocol_rm_add(&zvrfs[1], "STATIC-6", ZEBRA_ROUTE_STATIC, AFI_IP6, SAFI_UNICAST);
	ip_nht_rm_add(&zvrfs[1], "TRACK-6", ZEBRA_ROUTE_BGP, AFI_IP6);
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

	counts_reset();
	change("STATIC-6", "TRACK-6");
	drain();
	check("the maps of IPv6 are asked for IPv6", counts(1, 0, 0, 1));

	SET_FLAG(vrfs[0]->status, VRF_ACTIVE);
	import_cases();
	warning_cases();
	binding_cases();

	/* the second change comes 600 ms behind the first, 400 ms before its delay is over */
	zebra_route_map_set_delay_timer(1);
	counts_reset();
	change("STATIC", NULL);
	drain_for(600);
	change("BGP", NULL);
	drain_for(700);
	check("each change starts the delay again", counts(0, 0, 0, 0));
	drain_for(600);
	check("then both maps are asked", counts(1, 1, 0, 0));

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
		route_table_finish(zvrfs[i].table[AFI_IP6][SAFI_UNICAST]);
		vrfs[i]->info = NULL;
	}
	event_master_free(zrouter.master);
	printf("end.\n");
	/* a leak report at exit ends the program without a flush */
	fflush(stdout);
	return failed;
}
