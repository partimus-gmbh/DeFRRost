// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The work queue of route selection (bgp_process()) on two instances made
 * by hand: D, whose IPv4 VPN and IPv4 unicast RIBs hold the destinations,
 * and E, another instance that names itself when it marks a destination of
 * D, as the withdrawal of a VPN route that E's EVPN projected into D does.
 * Queueing takes a lock on the destination and one on its table. Every
 * discard of queued work gives both back and clears the mark that the
 * destination is queued, at every point of the destination's life: still
 * with a path, after its last path went, after the end of the instance
 * detached its RD's table. A destination is queued on the instance that
 * owns its table, whatever instance marks it, so the end of either
 * instance leaves the other's work alone. The worker is not run: the cases
 * look at what is queued and what is held.
 */

#include <zebra.h>

#include "frrevent.h"
#include "memory.h"
#include "prefix.h"
#include "printfrr.h"
#include "privs.h"
#include "qobj.h"
#include "workqueue.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_memory.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"

/* the batches of clearing of an instance, as bgpd.c declares their list */
DECLARE_DLIST(bgp_clearing_info, struct bgp_clearing_info, link);

/* bgpd's privileges are defined in bgp_main.c, which a test program does not link */
struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

static struct bgp d, e;
static char case_bad[2048];
static int failed;
static size_t nodes_before, tables_before;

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
		printf("process queue, %s: OK\n", name);
		return;
	}
	printf("process queue, %s: failed\n%s", name, case_bad);
	failed = 1;
}

static void instance_init(struct bgp *bgp, const char *name)
{
	afi_t afi;
	safi_t safi;

	memset(bgp, 0, sizeof(*bgp));
	bgp->name_pretty = (char *)name;
	FOREACH_AFI_SAFI (afi, safi)
		bgp->rib[afi][safi] = bgp_safi_two_level(safi) ? bgp_rd_root_init(bgp, afi, safi)
							       : bgp_table_init(bgp, afi, safi);
	bgp_emptied_rd_tables_init(&bgp->emptied_rd_tables);
	bgp_clearing_info_init(&bgp->clearing_list);
	bgp_process_queue_init(bgp);
}

/* What the end of an instance does to its queue: its work goes, the queue with it. */
static void instance_queue_end(struct bgp *bgp)
{
	if (bgp->process_queue)
		work_queue_free_and_null(&bgp->process_queue);
	if (bgp->mq) {
		bgp_meta_queue_free(bgp->mq);
		bgp->mq = NULL;
	}
}

static void instance_fini(struct bgp *bgp)
{
	afi_t afi;
	safi_t safi;

	instance_queue_end(bgp);
	SET_FLAG(bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS);
	bgp_rd_tables_release_stop(bgp);
	bgp_cleanup_routes(bgp);
	FOREACH_AFI_SAFI (afi, safi)
		bgp_table_finish(&bgp->rib[afi][safi]);
	bgp_rd_tables_release_fini(bgp);
	bgp_clearing_info_fini(&bgp->clearing_list);
}

static struct prefix_rd rd_of(uint16_t number)
{
	struct prefix_rd prd = { .family = AF_UNSPEC, .prefixlen = 64 };

	prd.val[2] = 65000 >> 8;
	prd.val[3] = 65000 & 0xff;
	prd.val[6] = number >> 8;
	prd.val[7] = number & 0xff;
	return prd;
}

/* A destination of D's IPv4 VPN RIB, with one lock that stands in for a path. */
static struct bgp_dest *vpn_dest(uint16_t number, const char *prefix)
{
	struct prefix_rd prd = rd_of(number);
	struct prefix p;

	if (str2prefix(prefix, &p) != 1)
		abort();
	return bgp_afi_node_get(d.rib[AFI_IP][SAFI_MPLS_VPN], AFI_IP, SAFI_MPLS_VPN, &p, &prd);
}

/* A destination of D's IPv4 unicast RIB, with one lock that stands in for a path. */
static struct bgp_dest *unicast_dest(const char *prefix)
{
	struct prefix p;

	if (str2prefix(prefix, &p) != 1)
		abort();
	return bgp_node_get(d.rib[AFI_IP][SAFI_UNICAST], &p);
}

static long queued(const struct bgp *bgp)
{
	return bgp->mq ? (long)bgp->mq->size : -1;
}

static long scheduled(const struct bgp_dest *dest)
{
	return !!CHECK_FLAG(dest->flags, BGP_NODE_PROCESS_SCHEDULED);
}

/* What every case leaves: the destinations (markers too) and tables of the start. */
static void nothing_left(void)
{
	due("the destinations allocated", (long)mtype_stats_alloc(MTYPE_BGP_NODE),
	    (long)nodes_before);
	due("the tables allocated", (long)mtype_stats_alloc(MTYPE_BGP_TABLE), (long)tables_before);
}

static void run_release(struct bgp *bgp)
{
	struct event ev;

	while (event_is_scheduled(bgp->t_emptied_rd_tables) && event_fetch(master, &ev))
		event_call(&ev);
}

/* Discarded at once: both locks back, the mark cleared, both queue kinds. */
static void case_discard_balanced(void)
{
	struct bgp_dest *other, *early;
	struct bgp_table *table;
	long table_locks;

	begin();
	other = unicast_dest("10.0.1.0/24");
	early = vpn_dest(1, "10.1.1.0/24");
	table = bgp_dest_table(early);
	table_locks = table->lock;
	bgp_process(&d, other, NULL, AFI_IP, SAFI_UNICAST);
	bgp_process_early(&d, early, NULL, AFI_IP, SAFI_MPLS_VPN);
	due("the work queued", queued(&d), 2);
	due("the locks of a queued destination", bgp_dest_get_lock_count(other), 2);
	due("the locks of the RD's table with queued work", table->lock, table_locks + 1);
	instance_queue_end(&d);
	due("the locks of the destination after the discard", bgp_dest_get_lock_count(other), 1);
	due("the destination still marked queued", scheduled(other), 0);
	due("the locks of the early destination after the discard", bgp_dest_get_lock_count(early),
	    1);
	due("the early destination still marked queued", scheduled(early), 0);
	due("the early destination still marked for the early queue",
	    !!CHECK_FLAG(early->flags, BGP_NODE_ZEBRA_ANNOUNCE_EARLY), 0);
	due("the locks of the RD's table after the discard", table->lock, table_locks);
	bgp_dest_unlock_node(other);
	bgp_dest_unlock_node(early);
	bgp_process_queue_init(&d);
	run_release(&d);
	nothing_left();
	end("work discarded gives back the destination and its table");
}

/* The last path went while queued: the discard frees the destination. */
static void case_discard_after_last_path(void)
{
	struct bgp_dest *dest;

	begin();
	dest = vpn_dest(2, "10.2.1.0/24");
	bgp_process(&d, dest, NULL, AFI_IP, SAFI_MPLS_VPN);
	bgp_dest_unlock_node(dest);
	due("the destination kept by the queue", bgp_dest_get_lock_count(dest), 1);
	instance_queue_end(&d);
	bgp_process_queue_init(&d);
	run_release(&d);
	nothing_left();
	end("work discarded after the last path frees the destination");
}

/*
 * The end of the instance detached the RD's table first: the discard
 * frees the destination and the table with it.
 */
static void case_discard_after_detach(void)
{
	struct bgp_dest *dest;
	struct bgp_table *table;

	begin();
	dest = vpn_dest(3, "10.3.1.0/24");
	table = bgp_dest_table(dest);
	bgp_process(&d, dest, NULL, AFI_IP, SAFI_MPLS_VPN);
	bgp_dest_unlock_node(dest);
	SET_FLAG(d.flags, BGP_FLAG_DELETE_IN_PROGRESS);
	bgp_rd_tables_release_stop(&d);
	bgp_cleanup_routes(&d);
	due("the detached table kept by the queue", table->lock, 1);
	instance_queue_end(&d);
	UNSET_FLAG(d.flags, BGP_FLAG_DELETE_IN_PROGRESS);
	bgp_process_queue_init(&d);
	nothing_left();
	end("work discarded after the RD's table was detached frees both");
}

/* An end-of-update marker owns itself: the discard frees it. */
static void case_discard_marker(void)
{
	begin();
	bgp_add_eoiu_mark(&d);
	due("the work queued", queued(&d), 1);
	instance_queue_end(&d);
	bgp_process_queue_init(&d);
	nothing_left();
	end("an end-of-update marker discarded is freed");
}

/* E marks a destination of D: it is D's work. */
static void case_owner_queues(void)
{
	struct bgp_dest *dest;

	begin();
	dest = vpn_dest(4, "10.4.1.0/24");
	bgp_process(&e, dest, NULL, AFI_IP, SAFI_MPLS_VPN);
	due("the work queued on the owner", queued(&d), 1);
	due("the work queued on the instance that marked it", queued(&e), 0);
	instance_queue_end(&d);
	instance_queue_end(&e);
	due("the locks of the destination after both ends", bgp_dest_get_lock_count(dest), 1);
	bgp_dest_unlock_node(dest);
	bgp_process_queue_init(&d);
	bgp_process_queue_init(&e);
	run_release(&d);
	nothing_left();
	end("a destination is queued on the instance that owns its table");
}

/* D ends first: its end takes back the work E marked for it. */
static void case_owner_ends_first(void)
{
	struct bgp_dest *dest;

	begin();
	dest = vpn_dest(5, "10.5.1.0/24");
	bgp_process(&e, dest, NULL, AFI_IP, SAFI_MPLS_VPN);
	instance_queue_end(&d);
	due("the destination marked queued after the owner's end", scheduled(dest), 0);
	due("the locks of the destination after the owner's end", bgp_dest_get_lock_count(dest), 1);
	due("the work left on the other instance", queued(&e), 0);
	instance_queue_end(&e);
	bgp_dest_unlock_node(dest);
	bgp_process_queue_init(&d);
	bgp_process_queue_init(&e);
	run_release(&d);
	nothing_left();
	end("the owner ending first takes back the work marked by another");
}

/* E ends first: the work stays the owner's, still queued and held. */
static void case_marker_ends_first(void)
{
	struct bgp_dest *dest;

	begin();
	dest = vpn_dest(6, "10.6.1.0/24");
	bgp_process(&e, dest, NULL, AFI_IP, SAFI_MPLS_VPN);
	instance_queue_end(&e);
	due("the work still queued on the owner", queued(&d), 1);
	due("the destination marked queued", scheduled(dest), 1);
	due("the locks of the destination", bgp_dest_get_lock_count(dest), 2);
	instance_queue_end(&d);
	due("the locks of the destination after the owner's end", bgp_dest_get_lock_count(dest), 1);
	bgp_dest_unlock_node(dest);
	bgp_process_queue_init(&d);
	bgp_process_queue_init(&e);
	run_release(&d);
	nothing_left();
	end("the marking instance ending first leaves the owner's work alone");
}

int main(void)
{
	/* each line out at once, also before an abort */
	setvbuf(stdout, NULL, _IOLBF, 0);
	qobj_init();
	master = event_master_create(NULL);
	bgp_master_init(master, BGP_SOCKET_SNDBUF_SIZE, list_new());
	instance_init(&d, "D");
	instance_init(&e, "E");
	nodes_before = mtype_stats_alloc(MTYPE_BGP_NODE);
	tables_before = mtype_stats_alloc(MTYPE_BGP_TABLE);

	case_discard_balanced();
	case_discard_after_last_path();
	case_discard_after_detach();
	case_discard_marker();
	case_owner_queues();
	case_owner_ends_first();
	case_marker_ends_first();

	instance_fini(&e);
	instance_fini(&d);
	return failed;
}
