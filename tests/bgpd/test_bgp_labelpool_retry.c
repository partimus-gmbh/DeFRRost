// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The label pool keeps asking for chunks
 * while requests wait, and the loss of bgpd's sessions to zebra lets no
 * label of the old allocation be used on. The two sessions share fate: a
 * loss is the loss of both (bgp_lp_event_zebra_down()), a connection
 * brings both back (bgp_lp_event_zebra_up()). The states a topotest
 * cannot hold at a known moment:
 *
 * - The pool is empty, one request waits, the block grows and no request
 *   comes: the run that serves the requests (bgp_sync_label_manager())
 *   asks for the next chunk itself.
 * - One label in use from a chunk that filled the block exactly, the size
 *   of the next chunk grown past the block, zebra goes and comes back with
 *   the same block: the label is invalidated at the loss, before the
 *   connection; at the connection the smallest chunk is asked for, and the
 *   request gets a label of the new session.
 * - zebra restarts again and again: each time the pool asks for one chunk
 *   that holds the labels in use. A grown size refused is followed by the
 *   smallest.
 * - Requests made while the sessions are away: the chunk the connection
 *   asks for serves them, no retry is left to ask for a second one (the
 *   upstream suite bgp_vpnv4_ebgp_vpn_auto counts one chunk).
 * - A grant queued from a free label when the sessions go, the queue not
 *   run before they are back: never delivered, the requester gets a label
 *   of the new session.
 * - Requests come after the connection and before the pool hears of it
 *   (the manual labels are reserved first, and their exports ask): the
 *   first chunk serves them all, the pool keeps it and gives it back.
 * - The first connection, a request served from the chunk another one got
 *   before the pool heard of it: no slot of the chunk stays used without
 *   a holder, it goes back when its requesters go.
 *
 * The process is the one of the classic CLI probes, without zebra: the
 * label manager is the stand-ins of test_bgp_labelpool_retry.h. The run
 * that serves the requests is a timer of the pool: it runs here by hand
 * when it is armed (fire_sync()), as do the queued callbacks. The
 * requesters are addresses of the program with the type of a VRF label
 * and a callback of the program.
 */

#include <zebra.h>

#include "frrevent.h"
#include "mpls.h"
#include "skiplist.h"
#include "workqueue.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_labelpool.h"

#include "tests/bgpd/test_bgp_cli_process.h"
#include "tests/bgpd/test_bgp_labelpool_retry.h"

#define REQUESTS   129
#define CHUNK_MIN  128
#define FIRST_FREE 1000

static int failed;
static const char *case_name;
static bool case_bad;

static void begin(const char *name)
{
	case_name = name;
	case_bad = false;
}

static void end(void)
{
	printf("%s: %s\n", case_name, case_bad ? "failed" : "OK");
	fflush(stdout);
	if (case_bad)
		failed = 1;
}

static void due(const char *what, bool holds)
{
	if (holds)
		return;
	printf("  not as due: %s\n", what);
	case_bad = true;
}

/* The label manager of the stand-ins: the block, what was asked. */
static bool manager_up = true;
static uint32_t block_left;
static uint32_t next_first = FIRST_FREE;
static int chunk_requests;
static uint32_t chunk_sizes[8];

bool __wrap_bgp_zebra_request_label_range(uint32_t base, uint32_t chunk_size, bool label_auto)
{
	uint32_t first;

	if (!manager_up)
		return false;
	if (!label_auto)
		return true;
	if (chunk_requests < (int)array_size(chunk_sizes))
		chunk_sizes[chunk_requests] = chunk_size;
	chunk_requests++;
	if (chunk_size > block_left)
		return false;
	block_left -= chunk_size;
	first = next_first;
	next_first += chunk_size;
	bgp_lp_event_chunk(first, first + chunk_size - 1);
	return true;
}

/* the ranges given back */
static int chunk_releases;
static uint32_t last_release_first;

void __wrap_bgp_zebra_release_label_range(uint32_t start, uint32_t end)
{
	chunk_releases++;
	last_release_first = start;
}

/* The requesters and what their callback was told. */
static struct vpn_policy requester[REQUESTS];
static mpls_label_t label_of[REQUESTS];
static int invalidations;
/* labels below grant_floor delivered: of a session that went */
static uint32_t grant_floor;
static int stale_grants;

static int granted(mpls_label_t label, void *labelid, bool allocated)
{
	struct vpn_policy *who = labelid;
	ptrdiff_t i = who - requester;

	if (i < 0 || i >= REQUESTS)
		return -1;
	if (!allocated) {
		invalidations++;
		label_of[i] = MPLS_LABEL_NONE;
		return 0;
	}
	if (label < grant_floor)
		stale_grants++;
	label_of[i] = label;
	return 0;
}

static void ask(int n)
{
	int i;

	for (i = 0; i < n; i++) {
		label_of[i] = MPLS_LABEL_NONE;
		bgp_lp_get(LP_TYPE_VRF, &requester[i], granted);
	}
}

static int served(int n)
{
	int i, count = 0;

	for (i = 0; i < n; i++)
		if (label_of[i] != MPLS_LABEL_NONE)
			count++;
	return count;
}

static size_t waiting(void)
{
	return bm->labelpool.requests.sh.count;
}

/*
 * Every queued callback, by hand, as the queue runs them; then the queue
 * is made again, empty (its items cannot be taken out one by one).
 */
static void run_callbacks(void)
{
	struct work_queue *wq = bm->labelpool.callback_q;
	wq_item_status (*workfunc)(struct work_queue *wq, void *data) = wq->spec.workfunc;
	void (*del_item_data)(struct work_queue *wq, void *data) = wq->spec.del_item_data;
	struct work_queue_item *item;

	STAILQ_FOREACH (item, &wq->items, wq)
		workfunc(wq, item->data);
	work_queue_free_and_null(&bm->labelpool.callback_q);
	/* as bgp_lp_init() makes it */
	wq = work_queue_new(bm->master, "label callbacks");
	wq->spec.workfunc = workfunc;
	wq->spec.del_item_data = del_item_data;
	wq->spec.max_retries = 0;
	bm->labelpool.callback_q = wq;
}

/* The run that serves the requests, when it is armed: true when it ran. */
static bool fire_sync(void)
{
	void (*func)(struct event *e);

	if (!bm->t_bgp_sync_label_manager)
		return false;
	func = bm->t_bgp_sync_label_manager->func;
	event_cancel(&bm->t_bgp_sync_label_manager);
	func(NULL);
	return true;
}

/* The armed runs, a few at most, each with the callbacks it queued. */
static void serve(void)
{
	int n;

	for (n = 0; n < 5 && fire_sync(); n++)
		run_callbacks();
}

/* The requesters cancel their requests: the pool holds nothing of them. */
static void cancel(int n)
{
	int i;

	for (i = 0; i < n; i++)
		bgp_vpn_lp_cancel(&requester[i]);
	run_callbacks();
	due("nothing left in the pool", skiplist_count(bm->labelpool.inuse) == 0 &&
						skiplist_count(bm->labelpool.ledger) == 0 &&
						waiting() == 0);
}

static void next_chunk_case(void)
{
	begin("an empty pool with a request waiting asks for the next chunk");
	chunk_requests = 0;
	block_left = CHUNK_MIN;
	ask(REQUESTS);
	run_callbacks();
	due("one chunk asked for and given", chunk_requests == 1 && chunk_sizes[0] == CHUNK_MIN);
	due("the chunk's requests served", served(REQUESTS) == CHUNK_MIN);
	due("one request waiting", waiting() == 1);

	/* the block grows, no new request comes */
	block_left = 4 * CHUNK_MIN;
	serve();
	due("the next chunk asked for", chunk_requests == 2);
	due("the waiting request served", served(REQUESTS) == REQUESTS && waiting() == 0);
	cancel(REQUESTS);
	end();
}

/* what the pool holds of the requesters and of zebra's chunks */
static bool pool_empty_of_labels(void)
{
	return skiplist_count(bm->labelpool.inuse) == 0 && listcount(bm->labelpool.chunks) == 0;
}

static void reconnect_case(void)
{
	mpls_label_t old;
	uint32_t new_first;

	begin("the loss invalidates the old labels at once, then the smallest chunk fits");
	chunk_requests = 0;
	block_left = CHUNK_MIN;
	ask(1);
	serve();
	old = label_of[0];
	due("a label of the first chunk", old != MPLS_LABEL_NONE);
	due("the next size grown past the block", bm->labelpool.next_chunksize > CHUNK_MIN);

	/* both sessions go: the label goes with them, before any connection */
	invalidations = 0;
	manager_up = false;
	bgp_lp_event_zebra_down();
	run_callbacks();
	due("the old label invalidated at the loss",
	    invalidations == 1 && label_of[0] == MPLS_LABEL_NONE);
	due("no label and no chunk of the old session left", pool_empty_of_labels());
	due("the requester waits for the next session", waiting() == 1);
	serve();
	due("nothing given while the sessions are away", label_of[0] == MPLS_LABEL_NONE);

	/* back with the same block */
	manager_up = true;
	block_left = CHUNK_MIN;
	new_first = next_first;
	invalidations = 0;
	chunk_requests = 0;
	bgp_lp_event_zebra_up();
	run_callbacks();
	due("nothing invalidated at the connection", invalidations == 0);
	due("the smallest asked for, not the grown size",
	    chunk_requests == 1 && chunk_sizes[0] == CHUNK_MIN);
	serve();
	due("a label of the new session", label_of[0] != MPLS_LABEL_NONE &&
						  label_of[0] >= new_first &&
						  label_of[0] < new_first + CHUNK_MIN);
	cancel(1);
	end();
}

static void connection_chunk_case(void)
{
	begin("the chunk of the connection serves the requests made while away");
	bgp_lp_event_zebra_down();
	chunk_requests = 0;
	block_left = 4 * CHUNK_MIN;
	manager_up = false;
	ask(5);
	due("nothing given while away", waiting() == 5 && served(5) == 0);
	due("the retry armed", bgp_lp_chunk_retry_armed());

	manager_up = true;
	bgp_lp_event_zebra_up();
	due("one chunk asked for", chunk_requests == 1);
	due("no retry left to ask for a second one", !bgp_lp_chunk_retry_armed());
	serve();
	due("the requests served", served(5) == 5 && waiting() == 0);
	due("one chunk in the pool", listcount(bm->labelpool.chunks) == 1);
	cancel(5);
	end();
}

/* zebra restarts: what the pool asks the next one for */
static void restart(uint32_t block)
{
	manager_up = false;
	bgp_lp_event_zebra_down();
	run_callbacks();
	manager_up = true;
	block_left = block;
	chunk_requests = 0;
	bgp_lp_event_zebra_up();
	run_callbacks();
	serve();
}

static void restarts_case(void)
{
	int i;

	begin("each of eight restarts asks for the labels in use, for no more each time");
	block_left = 64 * CHUNK_MIN;
	ask(1);
	serve();
	for (i = 0; i < 8; i++) {
		restart(1024 * CHUNK_MIN);
		due("one chunk, the smallest, for one label",
		    chunk_requests == 1 && chunk_sizes[0] == CHUNK_MIN && served(1) == 1);
	}
	cancel(1);

	ask(REQUESTS);
	serve();
	due("more labels than the smallest chunk has", served(REQUESTS) == REQUESTS);
	for (i = 0; i < 8; i++) {
		restart(1024 * CHUNK_MIN);
		due("one chunk that holds them all", chunk_requests == 1 &&
							     chunk_sizes[0] == 2 * CHUNK_MIN &&
							     served(REQUESTS) == REQUESTS);
	}

	restart(CHUNK_MIN);
	due("a block too small for it: the smallest asked for behind it",
	    chunk_requests >= 2 && chunk_sizes[0] == 2 * CHUNK_MIN &&
		    chunk_sizes[1] == CHUNK_MIN && served(REQUESTS) == CHUNK_MIN);
	cancel(REQUESTS);
	end();
}

static void queued_grant_case(void)
{
	uint32_t new_first;

	begin("a grant queued before the loss never arrives after the reconnection");
	chunk_requests = 0;
	block_left = 4 * CHUNK_MIN;
	ask(1);
	serve();
	due("a label of the first chunk", label_of[0] != MPLS_LABEL_NONE);

	/*
	 * a free label of the chunk: its grant is queued, then the sessions
	 * go and come back before the queue runs
	 */
	label_of[1] = MPLS_LABEL_NONE;
	bgp_lp_get(LP_TYPE_VRF, &requester[1], granted);
	bgp_lp_event_zebra_down();
	new_first = next_first;
	bgp_lp_event_zebra_up();
	grant_floor = new_first;
	stale_grants = 0;
	run_callbacks();
	due("the queued grant not delivered", stale_grants == 0 && label_of[1] == MPLS_LABEL_NONE);
	due("the delivered label invalidated", label_of[0] == MPLS_LABEL_NONE);

	serve();
	grant_floor = 0;
	due("no label of the old session delivered", stale_grants == 0);
	due("labels of the new session", label_of[0] >= new_first && label_of[0] < next_first &&
						 label_of[1] >= new_first &&
						 label_of[1] < next_first);
	cancel(2);
	end();
}

static void chunk_of_new_session_case(void)
{
	uint32_t given_first, given_end;

	begin("requests before the pool hears of the connection share one chunk");
	chunk_requests = 0;
	chunk_releases = 0;
	block_left = 4 * CHUNK_MIN;
	ask(1);
	serve();
	due("a label of the first chunk", label_of[0] != MPLS_LABEL_NONE);

	/* the sessions go and come back; two requests before the pool is told */
	bgp_lp_event_zebra_down();
	run_callbacks();
	chunk_requests = 0;
	given_first = next_first;
	label_of[1] = label_of[2] = MPLS_LABEL_NONE;
	bgp_lp_get(LP_TYPE_VRF, &requester[1], granted);
	bgp_lp_get(LP_TYPE_VRF, &requester[2], granted);
	given_end = next_first;
	due("one chunk of the new session given", chunk_requests == 1 && given_end > given_first);

	bgp_lp_event_zebra_up();
	run_callbacks();
	serve();
	due("no other chunk asked for", chunk_requests == 1);
	due("all served from that chunk",
	    label_of[0] >= given_first && label_of[0] < given_end && label_of[1] >= given_first &&
		    label_of[1] < given_end && label_of[2] >= given_first &&
		    label_of[2] < given_end);
	cancel(3);
	due("that chunk given back to zebra",
	    chunk_releases == 1 && last_release_first == given_first);
	end();
}

/*
 * bgpd starts: the pool has never heard of a session. A request gets the
 * first chunk before the pool hears of the connection, the next is served
 * from that chunk at once. The connection keeps both labels, and no slot
 * of the chunk stays used without a holder: it goes back with the last.
 */
static void first_connection_case(void)
{
	uint32_t given_first;

	begin("the first connection leaves no used slot without a holder");
	chunk_requests = 0;
	chunk_releases = 0;
	block_left = 4 * CHUNK_MIN;
	due("no label and no chunk in the pool", pool_empty_of_labels());
	given_first = next_first;
	ask(2);
	due("one chunk given", chunk_requests == 1);

	invalidations = 0;
	bgp_lp_event_zebra_up();
	run_callbacks();
	serve();
	due("nothing invalidated", invalidations == 0);
	due("both served from the chunk",
	    served(2) == 2 && label_of[0] >= given_first && label_of[1] >= given_first &&
		    label_of[0] < next_first && label_of[1] < next_first);
	due("one label of the pool per requester", skiplist_count(bm->labelpool.inuse) == 2);
	cancel(2);
	due("the chunk given back", chunk_releases == 1 && listcount(bm->labelpool.chunks) == 0);
	end();
}

/*
 * A request that needs a chunk gets it at once, and is
 * served by the next run. Cancelled before that run (a commit that asks
 * for a label, the next that drops it), its chunk goes back to zebra, not
 * only when a release empties a chunk.
 */
static void cancelled_before_served_case(void)
{
	begin("a chunk asked for a request cancelled before it was served goes back");
	chunk_requests = 0;
	chunk_releases = 0;
	block_left = CHUNK_MIN;
	due("no chunk in the pool before", listcount(bm->labelpool.chunks) == 0);
	ask(1);
	due("one chunk asked for and given",
	    chunk_requests == 1 && listcount(bm->labelpool.chunks) == 1);
	due("the request waits for the run", waiting() == 1 && served(1) == 0);
	cancel(1);
	due("the chunk given back", chunk_releases == 1 && listcount(bm->labelpool.chunks) == 0);
	serve();
	due("nothing served, no chunk asked for again",
	    served(1) == 0 && chunk_requests == 1 && listcount(bm->labelpool.chunks) == 0);
	end();
}

int main(void)
{
	cli_process_startup();

	first_connection_case();
	next_chunk_case();
	reconnect_case();
	connection_chunk_case();
	cancelled_before_served_case();
	restarts_case();
	queued_grant_case();
	chunk_of_new_session_case();

	cli_process_shutdown();
	return failed;
}
