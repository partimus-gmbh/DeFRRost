// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The owner of the VPN export label (bgpd/bgp_vpn_label.c), the
 * states a topotest cannot hold or not at a known moment.
 *
 * - A manual label shared by both families of an instance is one range of
 *   the label manager, given back after its last user.
 * - A value an instance holds is not asked for by another instance: that
 *   one waits and gets the range when the holder lets it go, without the
 *   range going back to zebra in between.
 * - A range the label manager refuses is asked for again (the retry is
 *   armed); with the label manager away the connection asks
 *   (bgp_vpn_label_reserve_all()), also after zebra went and came back.
 * - An automatic label set to its own number by hand ends as a manual
 *   label with its range, the pool holding nothing of the policy.
 * - A per-next-hop policy gives its fallback per-VRF label back to the
 *   pool when the label changes, also while its request is in flight.
 * - A label granted while the VRF device of the instance went and came
 *   back with another ID reaches the instance.
 *
 * The process is the one of the classic CLI probes, without zebra: the
 * label manager is the stand-ins of test_bgp_vpn_label.h, a chunk of the
 * pool is given by hand (bgp_lp_event_chunk()), the queued callbacks run
 * by hand. There is no default instance, so a label that arrives leaks
 * nothing; the VRFs are made by hand with an ID.
 */

#include <zebra.h>

#include "command.h"
#include "mpls.h"
#include "printfrr.h"
#include "skiplist.h"
#include "vector.h"
#include "vrf.h"
#include "vty.h"
#include "workqueue.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_labelpool.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_vpn_label.h"

#include "tests/bgpd/test_bgp_cli_process.h"
#include "tests/bgpd/test_bgp_vpn_label.h"

#define RED_ID	    42
#define RED_ID_NEXT 43
#define BLUE_ID	    44
#define INST_RED    "router bgp 65001 vrf RED"
#define INST_BLUE   "router bgp 65001 vrf BLUE"
#define AF4	    "address-family ipv4 unicast"
#define AF6	    "address-family ipv6 unicast"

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

/* The label manager of the stand-ins. */
static bool manager_up = true;
static uint32_t refused = MPLS_LABEL_NONE;
static int requests, releases;
static uint32_t last_request, last_release;

bool __wrap_bgp_zebra_request_label_range(uint32_t base, uint32_t chunk_size, bool label_auto)
{
	/* the real one answers false without asking when not connected */
	if (label_auto || !manager_up)
		return false;
	requests++;
	last_request = base;
	return base != refused;
}

void __wrap_bgp_zebra_release_label_range(uint32_t start, uint32_t end)
{
	if (start != end)
		return;
	releases++;
	last_release = start;
}

static void counts_zero(void)
{
	requests = releases = 0;
	last_request = last_release = MPLS_LABEL_NONE;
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

/* One command in a family of an instance; due to succeed. */
static void af_line(const char *instance, const char *family, const char *line)
{
	const char *const seq[] = { instance, family, line };
	char what[160];

	snprintfrr(what, sizeof(what), "\"%s\" succeeding", line);
	due(what, lines(seq, 3) == CMD_SUCCESS);
}

static bool reserved(const struct bgp *bgp, afi_t afi)
{
	return CHECK_FLAG(bgp->vpn_policy[afi].flags, BGP_VPN_POLICY_TOVPN_LABEL_MANUAL_REG);
}

static bool in_ledger(const void *labelid)
{
	void *lcb;

	return !skiplist_search(bm->labelpool.ledger, (void *)labelid, &lcb);
}

static unsigned int labels_in_use(void)
{
	return skiplist_count(bm->labelpool.inuse);
}

static size_t waiting(void)
{
	return bm->labelpool.requests.sh.count;
}

/*
 * A chunk that zebra gave, by hand, counted as asked for. Given just
 * before the request it answers: a chunk with no label in
 * use goes back to zebra whenever a label or a request leaves the pool
 * while nothing waits (lp_chunks_give_back()), so one given before the
 * commands of a case would be gone at their first cancellation.
 */
static void chunk_given(void)
{
	bm->labelpool.pending_count += 16;
	bgp_lp_event_chunk(16, 31);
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

static struct bgp *red, *blue;

static void shared_case(void)
{
	begin("one range for a label of both families of an instance");
	counts_zero();
	af_line(INST_RED, AF4, "label vpn export 100");
	af_line(INST_RED, AF6, "label vpn export 100");
	due("one request of the range", requests == 1 && last_request == 100);
	due("IPv4 reserved", reserved(red, AFI_IP));
	due("IPv6 reserved", reserved(red, AFI_IP6));

	af_line(INST_RED, AF4, "no label vpn export");
	due("IPv4 no more reserved", !reserved(red, AFI_IP));
	due("IPv6 still reserved", reserved(red, AFI_IP6));
	due("the range kept for IPv6", releases == 0);

	af_line(INST_RED, AF6, "no label vpn export");
	due("IPv6 no more reserved", !reserved(red, AFI_IP6));
	due("the range given back after its last user", releases == 1 && last_release == 100);
	end();
}

static void taken_case(void)
{
	begin("a value another instance holds waits and is handed over");
	counts_zero();
	af_line(INST_RED, AF4, "label vpn export 100");
	af_line(INST_BLUE, AF4, "label vpn export 100");
	due("one request of the range", requests == 1);
	due("RED reserved", reserved(red, AFI_IP));
	due("BLUE waiting", !reserved(blue, AFI_IP));
	due("no retry for a value an instance holds", !bgp_vpn_label_retry_armed());

	af_line(INST_RED, AF4, "no label vpn export");
	due("BLUE reserved after RED let it go", reserved(blue, AFI_IP));
	due("the range not given back in between", releases == 0);
	due("the range not asked again", requests == 1);

	af_line(INST_BLUE, AF4, "no label vpn export");
	due("the range given back after BLUE", releases == 1 && last_release == 100);
	end();
}

static void refused_case(void)
{
	begin("a refused range is asked for again while zebra stays");
	counts_zero();
	refused = 200;
	af_line(INST_RED, AF4, "label vpn export 200");
	due("the range asked for", requests == 1 && last_request == 200);
	due("RED not reserved", !reserved(red, AFI_IP));
	due("the retry armed", bgp_vpn_label_retry_armed());

	refused = MPLS_LABEL_NONE;
	bgp_vpn_label_reserve_all();
	due("the range asked for again", requests == 2 && last_request == 200);
	due("RED reserved", reserved(red, AFI_IP));
	due("no retry left", !bgp_vpn_label_retry_armed());

	af_line(INST_RED, AF4, "no label vpn export");
	due("the range given back", releases == 1 && last_release == 200);
	end();
}

static void manager_away_case(void)
{
	begin("the label manager away: its connection asks");
	counts_zero();
	manager_up = false;
	af_line(INST_RED, AF4, "label vpn export 300");
	due("nothing asked", requests == 0);
	due("RED not reserved", !reserved(red, AFI_IP));

	manager_up = true;
	bgp_vpn_label_reserve_all();
	due("the range asked for at the connection", requests == 1 && last_request == 300);
	due("RED reserved", reserved(red, AFI_IP));
	due("no retry left", !bgp_vpn_label_retry_armed());

	bgp_vpn_label_zebra_lost();
	due("RED's reservation gone with zebra", !reserved(red, AFI_IP));
	bgp_vpn_label_reserve_all();
	due("the range asked for at the next connection", requests == 2);
	due("RED reserved again", reserved(red, AFI_IP));

	af_line(INST_RED, AF4, "no label vpn export");
	due("the range given back", releases == 1 && last_release == 300);
	end();
}

static void auto_to_number_case(void)
{
	struct vpn_policy *policy = &red->vpn_policy[AFI_IP];
	char line[64];
	uint32_t label;

	begin("an automatic label set to its own number by hand");
	counts_zero();
	af_line(INST_RED, AF4, "label vpn export auto");
	chunk_given();
	bgp_lp_get(LP_TYPE_VRF, policy, vpn_leak_label_callback);
	run_callbacks();
	label = policy->tovpn_label;
	due("a label of the chunk", label >= 16 && label <= 31);

	snprintfrr(line, sizeof(line), "label vpn export %u", label);
	af_line(INST_RED, AF4, line);
	due("the mode manual", !CHECK_FLAG(policy->flags, BGP_VPN_POLICY_TOVPN_LABEL_AUTO));
	due("the same number", policy->tovpn_label == label);
	due("its range asked for", requests == 1 && last_request == label);
	due("reserved", reserved(red, AFI_IP));
	due("nothing of the policy in the pool", !in_ledger(policy) && labels_in_use() == 0);

	af_line(INST_RED, AF4, "no label vpn export");
	due("the range given back", releases == 1 && last_release == label);
	end();
}

static void fallback_case(void)
{
	struct vpn_policy *policy = &red->vpn_policy[AFI_IP];

	begin("a per-next-hop policy gives its fallback per-VRF label back");
	counts_zero();
	af_line(INST_RED, AF4, "label vpn export allocation-mode per-nexthop");
	af_line(INST_RED, AF4, "label vpn export auto");
	/* the request of a route that falls back to the per-VRF label */
	chunk_given();
	bgp_lp_get(LP_TYPE_VRF, policy, vpn_leak_label_callback);
	run_callbacks();
	due("the fallback label held", in_ledger(policy) && labels_in_use() == 1);

	af_line(INST_RED, AF4, "label vpn export 300");
	due("the fallback label back in the pool", !in_ledger(policy) && labels_in_use() == 0);
	due("the manual label", policy->tovpn_label == 300 && reserved(red, AFI_IP));
	af_line(INST_RED, AF4, "no label vpn export");
	end();

	begin("a per-next-hop policy cancels its fallback request in flight");
	af_line(INST_RED, AF4, "label vpn export auto");
	/* no chunk: the request waits */
	bgp_lp_get(LP_TYPE_VRF, policy, vpn_leak_label_callback);
	due("the request waiting", waiting() == 1 && in_ledger(policy));

	af_line(INST_RED, AF4, "no label vpn export");
	due("no request waiting", waiting() == 0);
	due("no ledger entry of the policy", !in_ledger(policy));
	af_line(INST_RED, AF4, "no label vpn export allocation-mode per-nexthop");
	end();
}

static void vrf_device_case(void)
{
	struct vpn_policy *policy = &red->vpn_policy[AFI_IP];
	struct vrf *vrf;

	begin("a label granted while the VRF device came back with another ID");
	af_line(INST_RED, AF4, "label vpn export auto");
	chunk_given();
	bgp_lp_get(LP_TYPE_VRF, policy, vpn_leak_label_callback);
	due("a label of the chunk in use, its callback queued", labels_in_use() == 1);

	/* the device goes (bgp_vrf_disable()) and comes with another ID (bgp_vrf_enable()) */
	vrf = vrf_lookup_by_id(RED_ID);
	due("RED's VRF", vrf != NULL);
	if (vrf) {
		bgp_vrf_unlink(red, vrf);
		vrf_delete(vrf);
	}
	vrf = vrf_get(RED_ID_NEXT, "RED");
	bgp_vrf_link(red, vrf);
	due("RED in its new VRF", red->vrf_id == RED_ID_NEXT);

	run_callbacks();
	due("the label at RED", policy->tovpn_label >= 16 && policy->tovpn_label <= 31);
	due("the label still RED's in the pool", in_ledger(policy) && labels_in_use() == 1);

	af_line(INST_RED, AF4, "no label vpn export");
	due("the label back in the pool", !in_ledger(policy) && labels_in_use() == 0);
	end();
}

int main(void)
{
	static const char *const make[] = { INST_RED, INST_BLUE };

	cli_process_startup();
	vrf_get(RED_ID, "RED");
	vrf_get(BLUE_ID, "BLUE");
	if (lines(make, 1) != CMD_SUCCESS || lines(&make[1], 1) != CMD_SUCCESS) {
		printf("the instances could not be made\n");
		return 2;
	}
	red = bgp_lookup_by_name("RED");
	blue = bgp_lookup_by_name("BLUE");
	assert(red && blue && red->vrf_id == RED_ID);

	shared_case();
	taken_case();
	refused_case();
	manager_away_case();
	auto_to_number_case();
	fallback_case();
	vrf_device_case();

	cli_process_shutdown();
	return failed;
}
