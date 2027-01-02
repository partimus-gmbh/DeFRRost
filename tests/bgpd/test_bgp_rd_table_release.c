// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The release of the table of an RD of a two-level RIB from its root
 * once the table has no node left (bgpd/bgp_table.c), on the IPv4 VPN and
 * the EVPN RIB of a default instance made by hand: every RIB of the
 * instance is an empty table, the destinations are made with
 * bgp_afi_node_get() and their locks stand in for the paths (an IPv4
 * prefix stands in for an EVPN one: the release does not read it). The
 * release event runs on a real event loop, one event at a time. The counts
 * of the memory types "BGP table" and "BGP node" show what is freed.
 */

#include <zebra.h>

#include "frrevent.h"
#include "hash.h"
#include "linklist.h"
#include "memory.h"
#include "prefix.h"
#include "printfrr.h"
#include "privs.h"
#include "qobj.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_memory.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_updgrp.h"

/* the batches of clearing of an instance, as bgpd.c declares their list */
DECLARE_DLIST(bgp_clearing_info, struct bgp_clearing_info, link);

/* bgpd's privileges are defined in bgp_main.c, which a test program does not link */
struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

static struct bgp bgp;
static size_t tables_before, nodes_before;

static char case_bad[2048];
static int failed;
/* printed before the name of a case: the mode of the RIB it runs on */
static const char *mode = "";

static void due(const char *what, long got, long want)
{
	size_t len = strlen(case_bad);

	if (got == want)
		return;
	snprintfrr(case_bad + len, sizeof(case_bad) - len, "  %s: %ld, not %ld\n", what, got, want);
}

static void begin(void)
{
	case_bad[0] = '\0';
}

static void end(const char *name)
{
	if (!case_bad[0]) {
		printf("rd table release, %s%s: OK\n", mode, name);
		return;
	}
	printf("rd table release, %s%s: failed\n%s", mode, name, case_bad);
	failed = 1;
}

static struct bgp_table *vpn(void)
{
	return bgp.rib[AFI_IP][SAFI_MPLS_VPN];
}

static struct bgp_table *evpn(void)
{
	return bgp.rib[AFI_L2VPN][SAFI_EVPN];
}

/*
 * The RIB the cases run on: the IPv4 VPN RIB, whose RDs are in a trie, and
 * the EVPN RIB, whose RDs are in a unique-mode table. The cases on EVPN
 * print the mode before their name.
 */
static struct bgp_table *(*rib)(void) = vpn;

static struct prefix_rd rd_of(uint16_t number)
{
	struct prefix_rd prd = { .family = AF_UNSPEC, .prefixlen = 64 };

	/* type 0: 65000:number */
	prd.val[2] = 65000 >> 8;
	prd.val[3] = 65000 & 0xff;
	prd.val[6] = number >> 8;
	prd.val[7] = number & 0xff;
	return prd;
}

/* The destination of prefix under the RD number of table, with one lock (a path's). */
static struct bgp_dest *dest_in(struct bgp_table *table, uint16_t number, const char *prefix)
{
	struct prefix_rd prd = rd_of(number);
	struct prefix p;

	if (str2prefix(prefix, &p) != 1)
		abort();
	return bgp_afi_node_get(table, table->afi, table->safi, &p, &prd);
}

static struct bgp_dest *dest_under(uint16_t number, const char *prefix)
{
	return dest_in(rib(), number, prefix);
}

/* The RD's table in table, borrowed; NULL if there is none. */
static struct bgp_table *rd_table_in(struct bgp_table *table, uint16_t number)
{
	struct prefix_rd prd = rd_of(number);

	return bgp_rd_table_lookup(table, &prd);
}

static struct bgp_table *rd_table(uint16_t number)
{
	return rd_table_in(rib(), number);
}

static bool rd_present_in(struct bgp_table *table, uint16_t number)
{
	return !!rd_table_in(table, number);
}

static bool rd_present(uint16_t number)
{
	return rd_present_in(rib(), number);
}

/* The locks of the RD's table (-1: no RD). */
static long rd_table_locks(uint16_t number)
{
	struct bgp_table *table = rd_table(number);

	return table ? table->lock : -1;
}

/* The holds on the RD's table beyond its root's (-1: no RD). */
static long rd_holds(uint16_t number)
{
	struct bgp_table *table = rd_table(number);

	return table ? (long)table->rd_holds : -1;
}

static long listed(void)
{
	return bgp_emptied_rd_tables_count(&bgp.emptied_rd_tables);
}

static long scheduled(void)
{
	return event_is_scheduled(bgp.t_emptied_rd_tables);
}

/* Run the release event if it is scheduled; 1 if it ran. */
static long run_release(void)
{
	struct event ev;
	bool ours;

	if (!event_is_scheduled(bgp.t_emptied_rd_tables))
		return 0;
	while (event_fetch(master, &ev)) {
		ours = ev.arg == &bgp;
		event_call(&ev);
		if (ours)
			return 1;
	}
	return 0;
}

/* What a case leaves: no RD, nothing listed, the tables and nodes of the start. */
static void nothing_left(void)
{
	due("the RDs of the VPN table", bgp_rd_tables_count(vpn()), 0);
	due("the RDs of the EVPN table", bgp_rd_tables_count(evpn()), 0);
	due("the tables on the list", listed(), 0);
	due("the release scheduled", scheduled(), 0);
	due("the holds the instance counts", bgp.rd_table_holds, 0);
	due("the tables allocated", MTYPE_BGP_TABLE->n_alloc, tables_before);
	due("the nodes allocated", MTYPE_BGP_NODE->n_alloc, nodes_before);
}

/*
 * The end of the instance takes its RD tables out of its RIBs, as
 * bgp_delete() does, and the frame is taken back for the next case.
 */
static void instance_end(void)
{
	SET_FLAG(bgp.flags, BGP_FLAG_DELETE_IN_PROGRESS);
	bgp_rd_tables_release_stop(&bgp);
	bgp_cleanup_routes(&bgp);
	UNSET_FLAG(bgp.flags, BGP_FLAG_DELETE_IN_PROGRESS);
}

static void frame_init(void)
{
	afi_t afi;
	safi_t safi;

	memset(&bgp, 0, sizeof(bgp));
	FOREACH_AFI_SAFI (afi, safi) {
		bgp.rib[afi][safi] = bgp_safi_two_level(safi) ? bgp_rd_root_init(&bgp, afi, safi)
							      : bgp_table_init(&bgp, afi, safi);
		/* no network is configured under an RD */
		if (bgp_safi_two_level(safi))
			bgp.static_routes[afi][safi] = bgp_rd_root_init(&bgp, afi, safi);
	}
	bgp_emptied_rd_tables_init(&bgp.emptied_rd_tables);
	bgp_clearing_info_init(&bgp.clearing_list);
	tables_before = MTYPE_BGP_TABLE->n_alloc;
	nodes_before = MTYPE_BGP_NODE->n_alloc;
}

static void frame_fini(void)
{
	afi_t afi;
	safi_t safi;

	SET_FLAG(bgp.flags, BGP_FLAG_DELETE_IN_PROGRESS);
	bgp_rd_tables_release_stop(&bgp);
	bgp_cleanup_routes(&bgp);
	FOREACH_AFI_SAFI (afi, safi) {
		bgp_table_finish(&bgp.rib[afi][safi]);
		if (bgp.static_routes[afi][safi])
			bgp_table_finish(&bgp.static_routes[afi][safi]);
	}
	bgp_emptied_rd_tables_fini(&bgp.emptied_rd_tables);
	bgp_clearing_info_fini(&bgp.clearing_list);
}

static void case_emptied_and_released(void)
{
	struct bgp_dest *dest;

	begin();
	dest = dest_under(1, "10.1.1.0/24");
	due("the table's locks with a destination", rd_table_locks(1), 1);
	due("the RD's holds with a destination", rd_holds(1), 0);
	bgp_dest_unlock_node(dest);
	due("the RD after its last destination, before the event", rd_present(1), 1);
	due("the tables on the list", listed(), 1);
	/* the list owns nothing: the RIB's hold is the table's only lock */
	due("the table's locks on the list", rd_table_locks(1), 1);
	due("the events run", run_release(), 1);
	due("the RD after the event", rd_present(1), 0);
	nothing_left();
	end("an emptied table goes out of its root in the event");
}

static void case_filled_again(void)
{
	struct bgp_dest *dest;

	begin();
	dest = dest_under(2, "10.2.1.0/24");
	bgp_dest_unlock_node(dest);
	dest = dest_under(2, "10.2.2.0/24");
	due("the events run", run_release(), 1);
	due("the RD filled again before the event", rd_present(2), 1);
	due("the table's locks after the event", rd_table_locks(2), 1);
	due("the RD's holds after the event", rd_holds(2), 0);
	due("the tables on the list", listed(), 0);
	bgp_dest_unlock_node(dest);
	due("the events run at the second emptying", run_release(), 1);
	due("the RD after the second emptying", rd_present(2), 0);
	nothing_left();
	end("a table filled again before the event stays");
}

/*
 * A walk of the RIB stands in an RD's table, with a hold of the table, when
 * a change it makes empties the table, and steps on, giving the hold back.
 */
static void case_walk_on_the_rd_node(void)
{
	struct bgp_table *walk;
	struct bgp_dest *dest;

	begin();
	dest = dest_under(3, "10.3.1.0/24");
	walk = rd_table(3);
	bgp_rd_table_hold(walk);
	bgp_dest_unlock_node(dest);
	due("the tables on the list while the walk holds the table", listed(), 0);
	bgp_rd_table_release(walk);
	due("the tables on the list after the walk", listed(), 1);
	due("the events run", run_release(), 1);
	due("the RD after the event", rd_present(3), 0);
	nothing_left();
	end("a table emptied under a walk that holds it goes in the event");
}

static void case_detached_on_the_list(void)
{
	struct bgp_dest *dest;

	begin();
	dest = dest_under(4, "10.4.1.0/24");
	bgp_dest_unlock_node(dest);
	due("the tables on the list", listed(), 1);
	instance_end();
	due("the RD after the cleanup", rd_present(4), 0);
	/* a detach takes the table off the list first: it goes at once */
	due("the tables on the list after the cleanup", listed(), 0);
	due("the tables allocated after the cleanup", MTYPE_BGP_TABLE->n_alloc, tables_before);
	run_release();
	nothing_left();
	end("a table detached while on the list leaves the list and goes at once");
}

static void case_two_in_one_turn(void)
{
	struct bgp_dest *first, *second;

	begin();
	first = dest_under(5, "10.5.1.0/24");
	second = dest_under(6, "10.6.1.0/24");
	bgp_dest_unlock_node(first);
	bgp_dest_unlock_node(second);
	due("the tables on the list", listed(), 2);
	due("the events run", run_release(), 1);
	due("the events scheduled after the one event", scheduled(), 0);
	due("the first RD", rd_present(5), 0);
	due("the second RD", rd_present(6), 0);
	nothing_left();
	end("two tables emptied in one turn go in one event");
}

static void case_emptied_twice(void)
{
	struct bgp_dest *dest;

	begin();
	dest = dest_under(7, "10.7.1.0/24");
	bgp_dest_unlock_node(dest);
	dest = dest_under(7, "10.7.0.0/16");
	bgp_dest_unlock_node(dest);
	due("the tables on the list", listed(), 1);
	due("the table's locks on the list", rd_table_locks(7), 1);
	due("the events run", run_release(), 1);
	due("the RD", rd_present(7), 0);
	nothing_left();
	end("a table emptied twice in one turn is on the list once");
}

static void case_deletion(void)
{
	struct bgp_dest *dest;

	begin();
	dest = dest_under(8, "10.8.1.0/24");
	bgp_dest_unlock_node(dest);
	due("the tables on the list", listed(), 1);
	SET_FLAG(bgp.flags, BGP_FLAG_DELETE_IN_PROGRESS);
	bgp_rd_tables_release_stop(&bgp);
	due("the tables on the list at the deletion", listed(), 0);
	due("the release scheduled at the deletion", scheduled(), 0);
	due("the table's locks at the deletion", rd_table_locks(8), 1);
	dest = dest_under(8, "10.8.2.0/24");
	bgp_dest_unlock_node(dest);
	due("the tables on the list emptied during the deletion", listed(), 0);
	due("the release scheduled during the deletion", scheduled(), 0);
	due("the RD emptied during the deletion", rd_present(8), 1);
	/* an instance of a VRF taken back: the flag is cleared again */
	UNSET_FLAG(bgp.flags, BGP_FLAG_DELETE_IN_PROGRESS);
	dest = dest_under(8, "10.8.3.0/24");
	bgp_dest_unlock_node(dest);
	due("the events run after the flag is cleared", run_release(), 1);
	due("the RD after the flag is cleared", rd_present(8), 0);
	nothing_left();
	end("nothing is listed while the instance is deleted, and again after");
}

static void case_holder_lets_go(void)
{
	struct bgp_dest *dest;
	struct bgp_table *held;

	begin();
	dest = dest_under(60, "10.60.1.0/24");
	held = rd_table(60);
	bgp_rd_table_hold(held);
	due("the holds the instance counts", bgp.rd_table_holds, 1);
	bgp_dest_unlock_node(dest);
	due("the events run", run_release(), 0);
	due("the RD whose table is held", rd_present(60), 1);
	due("the tables on the list after the event", listed(), 0);
	bgp_rd_table_release(held);
	due("the tables on the list when the holder lets go", listed(), 1);
	due("the release scheduled when the holder lets go", scheduled(), 1);
	due("the events run after the holder let go", run_release(), 1);
	due("the RD after the holder let go", rd_present(60), 0);
	nothing_left();
	end("a table a holder lets go goes in the next event");
}

static void case_late_give_back(void)
{
	struct prefix_rd prd = rd_of(61);
	struct bgp_dest *dest;
	struct bgp_table *held;

	begin();
	dest = dest_under(61, "10.61.1.0/24");
	held = rd_table(61);
	bgp_rd_table_hold(held);
	bgp_dest_unlock_node(dest);
	due("the events run", run_release(), 0);
	/* the end of the instance detaches the table its holder still holds */
	instance_end();
	due("the RD's table after the cleanup", rd_table_locks(61), -1);
	due("the RD after the cleanup", rd_present(61), 0);
	due("the RD of the detached table", !memcmp(&held->rd, &prd, sizeof(prd)), 1);
	due("the tables allocated before the late give back", MTYPE_BGP_TABLE->n_alloc,
	    tables_before + 1);
	bgp_rd_table_release(held);
	due("the RD after the late give back", rd_present(61), 0);
	due("the tables on the list after the late give back", listed(), 0);
	due("the release scheduled after the late give back", scheduled(), 0);
	nothing_left();
	end("a give back after the detach lists nothing and frees the table");
}

static void case_creation_abandoned(void)
{
	struct prefix_rd prd = rd_of(62);
	struct bgp_table *made;

	begin();
	made = bgp_rd_table_get(rib(), &prd);
	due("the RD after the get", rd_present(62), 1);
	due("the table found by the lookup", rd_table(62) == made, 1);
	due("the tables on the list while the maker holds it", listed(), 0);
	bgp_rd_table_release(made);
	due("the tables on the list when the maker gives up", listed(), 1);
	due("the events run", run_release(), 1);
	due("the RD after the event", rd_present(62), 0);
	nothing_left();
	end("a table made and given up without a destination goes in the event");
}

static void case_get_finds_the_listed(void)
{
	struct prefix_rd prd = rd_of(63);
	struct bgp_dest *dest;
	struct bgp_table *table, *found;

	begin();
	dest = dest_under(63, "10.63.1.0/24");
	table = bgp_dest_table(dest);
	bgp_dest_unlock_node(dest);
	due("the tables on the list", listed(), 1);
	found = bgp_rd_table_get(rib(), &prd);
	due("the table the get finds", found == table, 1);
	due("the events run while the get holds it", run_release(), 1);
	due("the RD held by the get after the event", rd_present(63), 1);
	due("the table's locks with the get's hold", rd_table_locks(63), 2);
	bgp_rd_table_release(found);
	due("the events run after the get gave it back", run_release(), 1);
	due("the RD after the get gave it back", rd_present(63), 0);
	nothing_left();
	end("a get finds an emptied table on the list and holds it");
}

static void case_more_than_one_event_takes(void)
{
	struct bgp_dest *dest;
	uint16_t number;

	begin();
	for (number = 0; number <= BGP_RD_TABLES_RELEASE_MAX; number++) {
		dest = dest_under(1000 + number, "10.9.1.0/24");
		bgp_dest_unlock_node(dest);
	}
	due("the tables on the list", listed(), BGP_RD_TABLES_RELEASE_MAX + 1);
	due("the events run", run_release(), 1);
	due("the tables on the list after the first event", listed(), 1);
	due("the release scheduled after the first event", scheduled(), 1);
	due("the RDs after the first event", bgp_rd_tables_count(rib()), 1);
	due("the events run for the rest", run_release(), 1);
	nothing_left();
	end("more tables than one event takes go in the next event");
}

/*
 * The budget of an event counts the tables it takes off the list, also the
 * ones it passes over: a held table among them takes a place.
 */
static void case_budget_counts_passed_over(void)
{
	struct bgp_dest *dest;
	struct bgp_table *held;
	uint16_t number;

	begin();
	for (number = 0; number <= BGP_RD_TABLES_RELEASE_MAX; number++) {
		dest = dest_under(2000 + number, "10.9.1.0/24");
		bgp_dest_unlock_node(dest);
	}
	/* held after it was listed: the event passes over it */
	held = rd_table(2000);
	bgp_rd_table_hold(held);
	due("the tables on the list", listed(), BGP_RD_TABLES_RELEASE_MAX + 1);
	due("the events run", run_release(), 1);
	due("the tables on the list after the first event", listed(), 1);
	due("the RDs after the first event, the held one among them", bgp_rd_tables_count(rib()),
	    2);
	due("the held RD after the first event", rd_present(2000), 1);
	bgp_rd_table_release(held);
	due("the events run for the rest", run_release(), 1);
	nothing_left();
	end("an event counts the held tables it passes over in its budget");
}

/*
 * A table that someone holds (as queued work holds a destination and its
 * table) outlives its detachment at the end of the instance, and numbers
 * the changes of its destinations itself from then on, the RIB's number
 * untouched.
 */
static void case_detached_held_numbers_its_own(void)
{
	struct bgp_dest *dest;
	struct bgp_table *table;
	uint64_t rib_version;

	begin();
	dest = dest_under(70, "10.70.1.0/24");
	table = bgp_dest_table(dest);
	bgp_dest_lock_node(dest);
	bgp_table_lock(table);
	bgp_bump_version(dest);
	rib_version = bgp_table_version(rib());
	instance_end();
	due("the RD after the cleanup", rd_present(70), 0);
	due("the table's own locks after the cleanup", table->lock, 1);
	/*
	 * Its own counter starts where it stood when the table was made, not
	 * at the RIB's: today the destination's next number is lower than its
	 * last. Nothing walks a detached table to compare them.
	 */
	bgp_bump_version(dest);
	due("the version of the destination in the detached table", (long)dest->version,
	    (long)bgp_table_version(table));
	due("the RIB's version after a change in the detached table",
	    (long)bgp_table_version(rib()), (long)rib_version);
	bgp_dest_unlock_node(dest);
	bgp_dest_unlock_node(dest);
	bgp_table_unlock(table);
	nothing_left();
	end("a held table detached at the end numbers its own changes");
}

/*
 * A batch of clearing that yields after each destination it examines
 * (bgp_clear_route_batch() is called again for each resume, in place of
 * its event) and names no peer: it changes nothing and holds nothing once
 * it is done, also not the top of a table it resumed in, the first RD's
 * node.
 */
static void case_clearing_resumes(void)
{
	struct bgp_dest *first, *second, *other;
	struct bgp_clearing_info *cinfo;
	uint32_t max_dests = bm->peer_clearing_batch_max_dests;

	begin();
	first = dest_under(50, "10.50.1.0/24");
	second = dest_under(50, "10.50.2.0/24");
	other = dest_under(51, "10.51.1.0/24");
	bm->peer_clearing_batch_max_dests = 1;
	bgp_clearing_batch_begin(&bgp);
	cinfo = bgp_clearing_info_first(&bgp.clearing_list);
	UNSET_FLAG(cinfo->flags, BGP_CLEARING_INFO_FLAG_OPEN);
	/* the first destination, then the second after a resume */
	bgp_clear_route_batch(cinfo);
	bgp_clear_route_batch(cinfo);
	due("the batch after two walks", bgp_clearing_info_count(&bgp.clearing_list), 1);
	/* the rest in one walk: the batch completes */
	bm->peer_clearing_batch_max_dests = max_dests;
	bgp_clear_route_batch(cinfo);
	due("the batches when the walk is done", bgp_clearing_info_count(&bgp.clearing_list), 0);
	due("the first RD's holds after the walks", rd_holds(50), 0);
	due("the first destination's locks after the walks", bgp_dest_get_lock_count(first), 1);
	bgp_dest_unlock_node(first);
	bgp_dest_unlock_node(second);
	bgp_dest_unlock_node(other);
	due("the events run", run_release(), 1);
	nothing_left();
	end("a batch of clearing that resumes holds nothing when it is done");
}

/*
 * A batch of clearing pauses after the first destination of an RD. The RD
 * goes and an earlier one comes before the batch goes on: it goes on at
 * the next RD and examines what is after its place only.
 */
static void case_clearing_resumes_after_its_rd_went(void)
{
	struct bgp_dest *first, *second, *other, *earlier;
	struct bgp_clearing_info *cinfo;
	uint32_t max_dests = bm->peer_clearing_batch_max_dests;

	begin();
	first = dest_under(53, "10.53.1.0/24");
	second = dest_under(53, "10.53.2.0/24");
	other = dest_under(54, "10.54.1.0/24");
	bm->peer_clearing_batch_max_dests = 1;
	bgp_clearing_batch_begin(&bgp);
	cinfo = bgp_clearing_info_first(&bgp.clearing_list);
	UNSET_FLAG(cinfo->flags, BGP_CLEARING_INFO_FLAG_OPEN);
	bgp_clear_route_batch(cinfo);
	due("the destinations examined in the first part", cinfo->total_counter, 1);
	/* the batch goes on below, not in its event */
	event_cancel(&cinfo->t_sched);
	bgp_dest_unlock_node(first);
	bgp_dest_unlock_node(second);
	due("the events run when the RD emptied", run_release(), 1);
	earlier = dest_under(52, "10.52.1.0/24");
	bgp_clear_route_batch(cinfo);
	event_cancel(&cinfo->t_sched);
	due("the destinations examined in two parts", cinfo->total_counter, 2);
	bm->peer_clearing_batch_max_dests = max_dests;
	bgp_clear_route_batch(cinfo);
	due("the batches when the walk is done", bgp_clearing_info_count(&bgp.clearing_list), 0);
	due("the holds of the next RD after the walk", rd_holds(54), 0);
	bgp_dest_unlock_node(other);
	bgp_dest_unlock_node(earlier);
	due("the events run", run_release(), 1);
	nothing_left();
	end("a batch of clearing goes on at the next RD after its RD went");
}

static void case_version_outlives_the_table(void)
{
	struct bgp_dest *first, *again, *other;
	uint64_t first_version, rib_version;

	begin();
	first = dest_under(9, "10.9.1.0/24");
	bgp_bump_version(first);
	bgp_bump_version(first);
	bgp_bump_version(first);
	first_version = first->version;
	rib_version = bgp_table_version(rib());
	due("the RIB's version after the changes under the RD", (long)rib_version,
	    (long)first_version);
	bgp_dest_unlock_node(first);
	due("the events run", run_release(), 1);
	due("the RD after the event", rd_present(9), 0);
	due("the RIB's version after the release", (long)bgp_table_version(rib()),
	    (long)rib_version);
	again = dest_under(9, "10.9.1.0/24");
	bgp_bump_version(again);
	due("the version of the destination under the RD made again", (long)again->version,
	    (long)first_version + 1);
	due("the version of the RD's table made again",
	    (long)bgp_table_version(bgp_dest_table(again)), (long)again->version);
	other = dest_under(10, "10.10.1.0/24");
	bgp_bump_version(other);
	due("the version of a destination under another RD", (long)other->version,
	    (long)again->version + 1);
	due("the RIB's version after the changes under two RDs", (long)bgp_table_version(rib()),
	    (long)other->version);
	bgp_dest_unlock_node(again);
	bgp_dest_unlock_node(other);
	due("the events run at the end", run_release(), 1);
	nothing_left();
	end("the RIB numbers its changes on across the release of an RD's table");
}

/*
 * An instance that goes down purges the routes it originates from its
 * one-level RIBs; the table of an RD of a two-level RIB is no path.
 */
static void case_purge_skips_rd_tables(void)
{
	static struct peer self;
	struct bgp_dest *vdest, *edest;

	begin();
	/* an instance with an AS, as a running one has */
	bgp.as = 65000;
	bgp.peer_self = &self;
	vdest = dest_in(vpn(), 3, "10.3.1.0/24");
	edest = dest_in(evpn(), 3, "10.3.1.0/24");
	bgp_purge_static_redist_routes(&bgp);
	due("the VPN RD after the purge", rd_present_in(vpn(), 3), 1);
	due("the EVPN RD after the purge", rd_present_in(evpn(), 3), 1);
	bgp.peer_self = NULL;
	bgp.as = 0;
	bgp_dest_unlock_node(vdest);
	bgp_dest_unlock_node(edest);
	due("the events run", run_release(), 1);
	nothing_left();
	end("the purge of an instance going down reads no RD's table as paths");
}

/*
 * Queued work (selection, the clearing of a peer) takes a destination and
 * the plain lock of its table, as bgp_process() and the clearing do.
 */
static struct bgp_table *queue_take(struct bgp_dest *dest)
{
	struct bgp_table *table = bgp_dest_table(dest);

	bgp_table_lock(table);
	bgp_dest_lock_node(dest);
	return table;
}

static void queue_give_back(struct bgp_dest *dest, struct bgp_table *table)
{
	bgp_dest_unlock_node(dest);
	bgp_table_unlock(table);
}

static void case_queue_holds(void)
{
	struct bgp_dest *dest;
	struct bgp_table *table;

	begin();
	dest = dest_under(70, "10.70.1.0/24");
	table = queue_take(dest);
	bgp_dest_unlock_node(dest);
	due("the holds of the queued destination's table", rd_holds(70), 1);
	/* the queue let go of its destination, not yet of its table */
	bgp_dest_unlock_node(dest);
	due("the tables on the list while the queue holds the table", listed(), 0);
	bgp_table_unlock(table);
	due("the tables on the list when the queue lets go", listed(), 1);
	due("the events run after the queue let go", run_release(), 1);
	due("the RD after the queue let go", rd_present(70), 0);
	nothing_left();
	end("queued work holds its destination's table like any holder");
}

static void case_queue_holds_at_the_end(void)
{
	struct bgp_dest *dest;
	struct bgp_table *table;

	begin();
	dest = dest_under(71, "10.71.1.0/24");
	table = queue_take(dest);
	bgp_dest_unlock_node(dest);
	instance_end();
	due("the RD after the cleanup", rd_present(71), 0);
	due("the holds the end left on the queued table", table->rd_holds, 1);
	due("the tables allocated while the queue holds one", MTYPE_BGP_TABLE->n_alloc,
	    tables_before + 1);
	queue_give_back(dest, table);
	nothing_left();
	end("a destination queued while the instance ends keeps its table to the queue");
}

static void case_named_holder_and_queue(void)
{
	struct bgp_dest *dest;
	struct bgp_table *table;

	begin();
	dest = dest_under(72, "10.72.1.0/24");
	table = rd_table(72);
	bgp_rd_table_hold(table);
	queue_take(dest);
	bgp_dest_unlock_node(dest);
	instance_end();
	due("the holds the instance counts at its end", bgp.rd_table_holds, 2);
	bgp_rd_table_release(table);
	due("the holds after the last named holder let go", table->rd_holds, 1);
	due("the tables allocated after the last named holder let go", MTYPE_BGP_TABLE->n_alloc,
	    tables_before + 1);
	queue_give_back(dest, table);
	nothing_left();
	end("the last named holder of a detached table leaves it to the queue that holds it");
}

int main(void)
{
	qobj_init();
	master = event_master_create(NULL);
	bgp_master_init(master, BGP_SOCKET_SNDBUF_SIZE, list_new());

	frame_init();
	for (int round = 0; round < 2; round++) {
		rib = round ? evpn : vpn;
		mode = round ? "in unique mode, " : "";
		case_emptied_and_released();
		case_filled_again();
		case_walk_on_the_rd_node();
		case_detached_on_the_list();
		case_two_in_one_turn();
		case_emptied_twice();
		case_deletion();
		case_holder_lets_go();
		case_late_give_back();
		case_creation_abandoned();
		case_get_finds_the_listed();
		case_more_than_one_event_takes();
		case_budget_counts_passed_over();
		case_clearing_resumes();
		case_clearing_resumes_after_its_rd_went();
		case_version_outlives_the_table();
		case_detached_held_numbers_its_own();
		case_queue_holds();
		case_queue_holds_at_the_end();
		case_named_holder_and_queue();
	}
	mode = "";
	case_purge_skips_rd_tables();
	frame_fini();

	return failed;
}
