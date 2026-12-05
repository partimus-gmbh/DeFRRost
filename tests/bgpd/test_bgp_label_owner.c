// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * No request of the label pool outlives its requester.
 * A requester whose labelid is memory of its own (the vpn_policy of an
 * instance, an entry of the bind cache of the VPN table) leaves nothing
 * behind in the pool when that memory goes: no request waiting for a
 * chunk, no ledger entry, no label in use, and no queued callback that
 * reaches it. A callback guarded only by a lookup of the VRF ID would reach
 * the next instance of the same VRF with the labelid of the one that ended.
 *
 * The process is the one of the classic CLI probes, without zebra: a
 * chunk is given by hand (bgp_lp_event_chunk()), and the queued callbacks
 * are run by hand, item by item, with the function of the queue. The
 * requests are made by hand with the type and labelid bgpd uses
 * (bgp_mplsvpn.c) and a callback of this program that records whom it was
 * called for. An instance that ends is held by an extra lock until its
 * case is over, so that the next instance of the VRF cannot take its
 * memory and its old labelid stays a distinct pointer (compared only,
 * never read).
 */

#include <zebra.h>

#include "command.h"
#include "mpls.h"
#include "prefix.h"
#include "skiplist.h"
#include "vector.h"
#include "vrf.h"
#include "vty.h"
#include "workqueue.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_labelpool.h"
#include "bgpd/bgp_mplsvpn.h"

#include "tests/bgpd/test_bgp_cli_process.h"

/* the VRF of the instances, made by hand with an ID: the callbacks look it up */
#define RED_ID 42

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

/* The lines one after the other in one session from the configuration node. */
static int lines(const char *const *line, int n)
{
	struct vty *vty = vty_new();
	int ret = CMD_SUCCESS;
	int i;

	vty->type = VTY_TERM;
	vty->node = CONFIG_NODE;
	for (i = 0; i < n && ret == CMD_SUCCESS; i++) {
		vector vline = cmd_make_strvec(line[i]);

		ret = cmd_execute_command(vline, vty, NULL, 0);
		cmd_free_strvec(vline);
	}
	vty_close(vty);
	return ret;
}

static int line(const char *one)
{
	return lines(&one, 1);
}

/* Whom the callback of this program was called for. */
static int calls_for_gone;
static void *gone;

static int record_cb(mpls_label_t label, void *labelid, bool allocated)
{
	(void)label;
	(void)allocated;
	if (labelid == gone)
		calls_for_gone++;
	return 0;
}

static bool in_ledger(void *labelid)
{
	void *lcb;

	return !skiplist_search(bm->labelpool.ledger, labelid, &lcb);
}

/* the labels of the chunks that are in use (which value a chunk gives is its own) */
static unsigned int labels_in_use(void)
{
	return skiplist_count(bm->labelpool.inuse);
}

/* the requests that wait for a chunk */
static size_t waiting(void)
{
	return bm->labelpool.requests.sh.count;
}

/* Every queued callback, by hand, as the queue runs them. */
static void run_callbacks(void)
{
	struct work_queue *wq = bm->labelpool.callback_q;
	struct work_queue_item *item;

	STAILQ_FOREACH (item, &wq->items, wq)
		wq->spec.workfunc(wq, item->data);
}

static struct bgp *red_made(void)
{
	static const char *const make[] = { "router bgp 65001 vrf RED" };
	struct bgp *red;

	due("the instance of RED being made", lines(make, 1) == CMD_SUCCESS);
	red = bgp_lookup_by_name("RED");
	due("the instance of RED being there", red != NULL);
	if (red)
		due("the instance of RED being in its VRF", red->vrf_id == RED_ID);
	return red;
}

/* A request that waits for a chunk (zebra is not there) when its instance ends. */
static void waiting_case(void)
{
	struct bgp *red;

	begin("a VRF label waiting for a chunk, the instance ends");
	red = red_made();
	if (!red) {
		end();
		return;
	}
	gone = &red->vpn_policy[AFI_IP];
	bgp_lp_get(LP_TYPE_VRF, gone, red->vrf_id, record_cb);
	due("the request waiting", waiting() == 1);
	due("the request in the ledger", in_ledger(gone));

	bgp_lock(red);
	due("the instance ending", line("no router bgp 65001 vrf RED") == CMD_SUCCESS);
	due("no request waiting behind it", waiting() == 0);
	due("no ledger entry of the ended instance", !in_ledger(gone));
	bgp_unlock(red);
	gone = NULL;
	end();
}

/*
 * A label from a chunk, its callback queued, when the instance ends; the
 * next instance of the VRF is there when the queue runs.
 */
static void queued_case(void)
{
	struct bgp *red, *again;

	begin("a VRF label with its callback queued, the instance ends and comes again");
	/* by hand: a chunk that zebra gave, counted as asked for */
	bm->labelpool.pending_count += 16;
	bgp_lp_event_chunk(16, 31);
	red = red_made();
	if (!red) {
		end();
		return;
	}
	gone = &red->vpn_policy[AFI_IP];
	bgp_lp_get(LP_TYPE_VRF, gone, red->vrf_id, record_cb);
	due("a label of the chunk in use", labels_in_use() == 1);
	due("the request in the ledger", in_ledger(gone));

	bgp_lock(red);
	due("the instance ending", line("no router bgp 65001 vrf RED") == CMD_SUCCESS);
	due("its label back in the chunk", labels_in_use() == 0);
	due("no ledger entry of the ended instance", !in_ledger(gone));
	again = red_made();
	due("another instance of the VRF", again && again != red);
	calls_for_gone = 0;
	run_callbacks();
	due("no callback for the ended instance", calls_for_gone == 0);
	due("the next instance of the VRF ending",
	    line("no router bgp 65001 vrf RED") == CMD_SUCCESS);
	bgp_unlock(red);
	gone = NULL;
	end();
}

/* An entry of the bind cache freed while its label is in flight. */
static void bind_case(void)
{
	struct bgp_mplsvpn_nh_label_bind_cache *bmnc;
	struct bgp *bgp;
	struct prefix p;

	begin("a label of the bind cache in flight, the entry is freed");
	due("the default instance being made", line("router bgp 65001") == CMD_SUCCESS);
	bgp = bgp_get_default();
	if (!bgp) {
		end();
		return;
	}
	/* by hand: a chunk again, the last label given back took the chunk with it */
	bm->labelpool.pending_count += 16;
	bgp_lp_event_chunk(16, 31);
	assert(str2prefix("192.0.2.9/32", &p));
	bmnc = bgp_mplsvpn_nh_label_bind_new(&bgp->mplsvpn_nh_label_bind, &p, 100);
	bmnc->bgp_vpn = bgp;
	bmnc->allocation_in_progress = true;
	gone = bmnc;
	bgp_lp_get(LP_TYPE_BGP_L3VPN_BIND, bmnc, bgp->vrf_id, record_cb);
	due("a label of the chunk in use", labels_in_use() == 1);

	bgp_mplsvpn_nh_label_bind_free(bmnc);
	due("the entry out of the cache",
	    bgp_mplsvpn_nh_label_bind_cache_count(&bgp->mplsvpn_nh_label_bind) == 0);
	due("its label back in the chunk", labels_in_use() == 0);
	due("no ledger entry of the freed entry", !in_ledger(gone));
	calls_for_gone = 0;
	run_callbacks();
	due("no callback for the freed entry", calls_for_gone == 0);
	gone = NULL;
	due("the default instance ending", line("no router bgp 65001") == CMD_SUCCESS);
	end();
}

int main(void)
{
	cli_process_startup();
	vrf_get(RED_ID, "RED");

	waiting_case();
	queued_case();
	bind_case();

	cli_process_shutdown();
	return failed;
}
