// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The loop that keeps the tc filters of the Ethernet segments in the kernel.
 *
 * It holds what the functions of zebra_evpn_mh_dp_fsm.c decide from, sends the
 * looks and the writes they ask for and gives them the answers. What is to be
 * done is decided there alone.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/darr.h"
#include "lib/frrevent.h"
#include "lib/linklist.h"
#include "lib/monotime.h"

#include "zebra/debug.h"
#include "zebra/interface.h"
#include "zebra/rib.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_evpn_adapter.h"
#include "zebra/zebra_evpn_lease.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_evpn_mh_dp.h"
#include "zebra/zebra_evpn_mh_dp_fsm.h"
#include "zebra/zebra_evpn_teach_wire.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_tc.h"
#include "zebra/zebra_tc_miss_probe.h"

/* Unit programs shrink the sets, zebra's have every VLAN ID */
_Static_assert(ZEBRA_TC_VLAN_WORDS * 64 == VLANID_MAX + 1, "a VLAN ID is in no word of the set");

/* The looks of a pass, darrs of one entry for each device of its list. */
struct dp_looks {
	struct zebra_tc_look *looks;
	int64_t *records;
};

/*
 * The facts of now, darrs. They are made again behind a change. The devices are
 * read once a segment or the evidence of a device asks for them: without both
 * nothing is decided about any, and there can be thousands.
 */
struct dp_facts {
	bool stale;
	bool devs_read;
	struct zevpn_dp_dev *devs;
	struct zevpn_dp_es *ess;
	struct zevpn_dp_facts facts;
};

static struct {
	/* between init and stop */
	bool ready;
	bool started;
	uint8_t req_class;
	/* the time of the event that is handled */
	int64_t now;

	struct zevpn_dp_loop loop;
	/* only zevpn_dp_evidence_step() writes it */
	struct zevpn_dp_evidence evidence;
	/* what earlier zebras have left. It takes nothing any more behind the stop */
	struct zevpn_traces traces;
	bool traces_over;
	struct zevpn_dp_indexes indexes;
	struct dp_facts facts;

	/* the pass that runs, and the last one that ended, which pass points to */
	struct dp_looks run;
	int64_t run_began;
	struct dp_looks last;
	struct zevpn_dp_pass pass;

	/* the plan behind the last pass, until all of it was sent */
	struct zevpn_dp_sending sending;

	/*
	 * The devices of the pass that show many filters: each is asked behind the
	 * answer to the one before, big_out, so that the dataplane's thread reads
	 * the kernel's events in between. A darr in the order of the pass.
	 */
	ifindex_t *big;
	ifindex_t big_out;

	/* the last number a segment got for a change */
	uint64_t changes;
	bool echoed;

	/*
	 * A darr: the all-active segments the test of the kernel was told of, and whether
	 * their ports needed the filter for flooded frames in the last pass.
	 */
	struct dp_told {
		esi_t esi;
		bool needs;
	} *actives;
	/* the answers to that test when the pass began */
	unsigned int run_answers;

	/* what t_ring tells the loop, behind the handlers that ran */
	bool ring_change;
	bool ring_bell;
	struct event *t_ring;
	struct event *t_wake;
	/* what the passes have for the log, behind their writes */
	struct event *t_lines;
} dp;

static int64_t dp_now(void)
{
	struct timeval now;

	monotime(&now);
	return now.tv_sec * INT64_C(1000000) + now.tv_usec;
}

/* ---- facts ---- */

static enum zevpn_dp_kind dp_kind(const struct zevpn_dev_record *rec)
{
	if (rec->kind == ZEBRA_IF_BOND)
		return ZEVPN_DP_KIND_BOND;
	if (rec->kind == ZEBRA_IF_BRIDGE)
		return ZEVPN_DP_KIND_BRIDGE;
	if (rec->kind != ZEBRA_IF_VXLAN)
		return ZEVPN_DP_KIND_OTHER;
	switch (rec->facts.vxlan_mode) {
	case ZEVPN_VXLAN_MODE_SINGLE:
		return ZEVPN_DP_KIND_VXLAN_SINGLE;
	case ZEVPN_VXLAN_MODE_PER_VNI:
		return ZEVPN_DP_KIND_VXLAN_PER_VNI;
	case ZEVPN_VXLAN_MODE_UNKNOWN:
		break;
	}
	return ZEVPN_DP_KIND_VXLAN_UNKNOWN;
}

static void dp_fact_dev(const struct zevpn_dev_record *rec, void *arg)
{
	struct zevpn_dp_dev *dev = darr_appendz(dp.facts.devs);
	const struct zevpn_dev_record *master;

	dev->ifindex = rec->ifindex;
	dev->record = rec->incarnation;
	dev->kind = dp_kind(rec);
	if ((rec->kind == ZEBRA_IF_VLAN || rec->kind == ZEBRA_IF_MACVLAN) &&
	    rec->link_state == ZEVPN_LINK_INDEX)
		dev->lower = rec->link;
	switch (rec->attachment.state) {
	case ZEVPN_MASTER_NONE:
		dev->bridge_known = true;
		break;
	case ZEVPN_MASTER_BOUND:
		/* another device can have the number of a master that has gone */
		master = zevpn_dev_record_of(rec->attachment.master);
		if (!master || master->incarnation != rec->attachment.incarnation)
			break;
		dev->bridge_known = true;
		if (master->kind == ZEBRA_IF_BRIDGE)
			dev->bridge = master->ifindex;
		if (master->kind == ZEBRA_IF_BOND)
			dev->bond = master->ifindex;
		break;
	case ZEVPN_MASTER_UNSEEN:
	case ZEVPN_MASTER_LOST:
		break;
	}
	zebra_evpn_es_signal_rows(dev);
}

static int dp_es_by_port(const void *a, const void *b)
{
	const struct zevpn_dp_es *x = a, *y = b;

	return numcmp(x->port, y->port);
}

static void dp_fact_es(const struct zebra_evpn_es *es)
{
	const struct interface *ifp = es->zif->ifp;
	const struct zevpn_dev_record *rec = zevpn_dev_record_of(ifp->ifindex);
	const struct zebra_evpn_es_vtep *es_vtep;
	const struct listnode *node;
	struct zevpn_dp_es *fact = darr_appendz(dp.facts.ess);

	fact->esi = es->esi;
	fact->session = zebra_evpn_es_said_by(es);
	fact->port = ifp->ifindex;
	fact->port_known = rec && !strcmp(rec->name, ifp->name);
	fact->role = *zebra_evpn_es_role(es, NULL);
	zebra_evpn_es_dp_port(es, &fact->vlans);
	zebra_evpn_es_dp_answers(es, &fact->vlans);
	fact->closed = zebra_evpn_es_dp_closed(es);
	fact->changes = es->dp_changes.now;
	fact->changes_began = es->dp_changes.began;
	for (ALL_LIST_ELEMENTS_RO(es->es_vtep_list, node, es_vtep))
		if (es_vtep->facts.es_route &&
		    !CHECK_FLAG(es_vtep->flags, ZEBRA_EVPNES_VTEP_DEL_IN_PROG))
			fact->peer_routed = true;
}

/* The port that an earlier zebra left, once this one ends without a configuration */
static void dp_fact_left(const struct interface *ifp)
{
	const struct zevpn_dev_record *rec = zevpn_dev_record_of(ifp->ifindex);
	const struct zebra_if *zif = ifp->info;
	struct zevpn_dp_es *fact;

	if (zif->es_info.es)
		return;
	fact = darr_appendz(dp.facts.ess);
	fact->port = ifp->ifindex;
	fact->port_known = rec && !strcmp(rec->name, ifp->name);
	fact->closed = true;
	/* none of its VLANs opens, so nobody asks the kernel which ones it has */
	fact->vlans.port_seen = true;
}

static const struct zevpn_dp_facts *dp_facts(void)
{
	struct dp_facts *f = &dp.facts;
	const struct zebra_evpn_es *es;
	const struct listnode *node;
	bool devs_due;

	if (f->stale) {
		darr_reset(f->devs);
		f->devs_read = false;
		darr_reset(f->ess);
		for (ALL_LIST_ELEMENTS_RO(zmh_info->local_es_list, node, es))
			if (es->zif)
				dp_fact_es(es);
		zebra_evpn_lease_left(dp_fact_left);
		if (darr_len(f->ess))
			qsort(f->ess, darr_len(f->ess), sizeof(*f->ess), dp_es_by_port);
	}
	/* evidence can come without a change of the facts */
	devs_due = !f->devs_read && (darr_len(f->ess) || darr_len(dp.evidence.devs));
	if (!f->stale && !devs_due)
		return &f->facts;
	if (devs_due)
		zevpn_dev_walk(dp_fact_dev, NULL);
	f->devs_read |= devs_due;
	f->facts = (struct zevpn_dp_facts){
		.devs = f->devs,
		.dev_count = darr_len(f->devs),
		.ess = f->ess,
		.es_count = darr_len(f->ess),
		.miss = zebra_tc_miss_row_of(zebra_tc_miss_probe_state()->state),
	};
	f->stale = false;
	return &f->facts;
}

static struct zevpn_dp_start dp_start_facts(void)
{
	return (struct zevpn_dp_start){
		.configured = zrouter.mgmt_config_ready,
		.overlay = zmh_info->es_overlay,
		.echoed = dp.echoed,
		.queue_empty = zebra_rib_queue_evpn_empty(),
		/* only the start asks for it */
		.peers_here = dp.loop.start_over || zevpn_dp_start_peers(dp_facts(), &dp.evidence),
	};
}

/* ---- the loop ---- */

static void dp_looks_free(struct dp_looks *looks)
{
	struct zebra_tc_look *look;

	darr_foreach_p (looks->looks, look)
		zebra_tc_look_fini(look);
	darr_free(looks->looks);
	darr_free(looks->records);
}

/* The place of the device in the list, -1: it is not there */
static int dp_look_at(const struct dp_looks *looks, ifindex_t ifindex)
{
	int from = 0, to = darr_len(looks->looks);

	while (from < to) {
		int at = from + (to - from) / 2;

		if (looks->looks[at].ifindex == ifindex)
			return at;
		if (looks->looks[at].ifindex < ifindex)
			from = at + 1;
		else
			to = at;
	}
	return -1;
}

static void dp_evidence(enum zevpn_dp_evidence_event_kind kind)
{
	struct zevpn_dp_evidence_event event = { .kind = kind };

	zevpn_dp_evidence_step(&dp.evidence, &event);
}

static void dp_listed(ifindex_t ifindex)
{
	struct zevpn_dp_evidence_event event = {
		.kind = ZEVPN_DP_EVIDENCE_LISTED,
		.ifindex = ifindex,
		.record = zevpn_dev_live_incarnation(ifindex),
	};
	int at = dp_look_at(&dp.run, ifindex);

	zevpn_dp_evidence_step(&dp.evidence, &event);
	/* a look that is out is about the device as it was listed last */
	if (at >= 0)
		dp.run.records[at] = event.record;
}

static void dp_step(const struct zevpn_dp_loop_event *event);
static void dp_bell(void);

void zebra_evpn_mh_dp_trace_seen(ifindex_t ifindex, enum zevpn_trace what, bool there)
{
	if (!dp.traces_over)
		zevpn_trace_seen(&dp.traces, ifindex, zevpn_dev_live_incarnation(ifindex), what,
				 there);
}

void zebra_evpn_mh_dp_trace_written(ifindex_t ifindex, enum zevpn_trace what)
{
	if (!dp.traces_over)
		zevpn_trace_written(&dp.traces, ifindex, zevpn_dev_live_incarnation(ifindex), what);
}

bool zebra_evpn_mh_dp_trace_old(ifindex_t ifindex, enum zevpn_trace what)
{
	return zevpn_trace_old(&dp.traces, ifindex, zevpn_dev_live_incarnation(ifindex), what);
}

/* A look that went out for another device with that number says nothing of this one. */
static void dp_trace_look(const struct zebra_tc_look *look, int64_t record)
{
	const int at = dp_look_at(&dp.run, look->ifindex);

	if (!look->error && look->place != ZEBRA_TC_PLACE_UNKNOWN && at >= 0 &&
	    dp.run.records[at] == record)
		zebra_evpn_mh_dp_trace_seen(look->ifindex, ZEVPN_TRACE_OUT_OF_SYNC,
					    zevpn_dp_look_out_of_sync(look));
}

static void dp_looked(struct zebra_tc_look *look, int error)
{
	const struct zevpn_dev_record *rec = zevpn_dev_record_of(look->ifindex);
	struct zevpn_dp_evidence_event seen = {
		.kind = ZEVPN_DP_EVIDENCE_LOOK,
		.ifindex = look->ifindex,
		.record = rec ? rec->incarnation : 0,
		.bridge = rec && rec->kind == ZEBRA_IF_BRIDGE,
		.look = look,
	};
	struct zevpn_dp_loop_event looked = {
		.kind = ZEVPN_DP_LOOP_LOOKED,
		.ifindex = look->ifindex,
		.error = error,
	};

	look->error = error;
	zevpn_dp_evidence_step(&dp.evidence, &seen);
	dp_trace_look(look, seen.record);
	dp_step(&looked);
}

/* The look at the device tells a filter for each VLAN, as far as is known. */
static bool dp_look_big(ifindex_t ifindex)
{
	int at = dp_look_at(&dp.last, ifindex);

	return (at >= 0 && dp.last.looks[at].vlans) || zevpn_dp_accepts_sent(&dp.loop, ifindex);
}

/* A look that cannot be sent has answered with that, and the last answer ends the pass. */
static bool dp_look_send(ifindex_t ifindex)
{
	if (zevpn_req_tc(dp.req_class, DPLANE_TC_OWN_LOOK, ifindex, NULL))
		return true;
	dp_looked(&dp.run.looks[dp_look_at(&dp.run, ifindex)], ENODATA);
	return false;
}

static void dp_big_send(void)
{
	while (!dp.big_out && darr_len(dp.big)) {
		dp.big_out = dp.big[0];
		darr_remove(dp.big, 0);
		if (!dp_look_send(dp.big_out))
			dp.big_out = IFINDEX_INTERNAL;
	}
}

static void dp_pass_begin(void)
{
	struct zevpn_dp_loop_event event = { .kind = ZEVPN_DP_LOOP_PASS };
	struct zebra_evpn_es *es;
	struct listnode *node;
	ifindex_t *list = zevpn_dp_list(dp_facts(), &dp.evidence);
	ifindex_t *i;

	darr_foreach_p (list, i) {
		darr_appendz(dp.run.looks)->ifindex = *i;
		*darr_append(dp.run.records) = 0;
	}
	darr_foreach_p (list, i)
		dp_listed(*i);
	dp.run_began = dp.now;
	dp.run_answers = zebra_tc_miss_probe_count();
	for (ALL_LIST_ELEMENTS_RO(zmh_info->local_es_list, node, es))
		es->dp_changes.running = es->dp_changes.now;
	event.list = list;
	event.list_count = darr_len(list);
	dp_step(&event);
	/*
	 * The answers come behind this. The last one can be here when no look is
	 * taken: the pass has then ended, and nothing of the list is left.
	 */
	darr_foreach_p (list, i)
		if (dp_look_big(*i))
			darr_push(dp.big, *i);
	darr_foreach_p (list, i)
		if (!dp_look_big(*i))
			dp_look_send(*i);
	dp_big_send();
	darr_free(list);
}

static void dp_written(const struct zevpn_dp_write *write, int error, bool withdrawn)
{
	struct zevpn_dp_loop_event event = {
		.kind = ZEVPN_DP_LOOP_WRITTEN,
		.write = write,
		.withdrawn = withdrawn,
		.error = error,
	};

	dp_step(&event);
}

static enum dplane_tc_own_ask dp_ask(enum zevpn_dp_op op)
{
	switch (op) {
	case ZEVPN_DP_PUT:
		return DPLANE_TC_OWN_PUT;
	case ZEVPN_DP_DELETE:
		return DPLANE_TC_OWN_DELETE;
	case ZEVPN_DP_CLSACT:
		return DPLANE_TC_OWN_CLSACT;
	case ZEVPN_DP_VLANS:
		break;
	}
	return DPLANE_TC_OWN_VLANS;
}

static void dp_write_debug(const struct zevpn_dp_write *w)
{
	static const char *const ops[] = {
		[ZEVPN_DP_PUT] = "put",
		[ZEVPN_DP_DELETE] = "delete",
		[ZEVPN_DP_CLSACT] = "clsact",
	};

	zlog_debug("segment filters: %s on device %d, preference %u handle 0x%08x chain %u",
		   ops[w->op], w->ifindex, w->own.key.pref, w->own.key.handle, w->own.key.chain);
}

static struct zevpn_dp_view dp_view(void)
{
	return (struct zevpn_dp_view){
		.facts = dp_facts(),
		.evidence = &dp.evidence,
		.indexes = &dp.indexes,
		.pass = &dp.pass,
		.loop = &dp.loop,
	};
}

/* What the plan has left, up to a part that has to be answered first. */
static void dp_send(void)
{
	struct zevpn_dp_send_next next;
	struct zevpn_dp_view view;

	/* the last answer to a plan can end in the next pass, and in its plan */
	for (;;) {
		zevpn_dp_sending_next(&dp.sending, dp_facts(), DPLANE_TC_OWN_ACCEPTS, &next);
		switch (next.what) {
		case ZEVPN_DP_SEND_NONE:
			return;
		case ZEVPN_DP_SEND_ASK:
			view = dp_view();
			zevpn_dp_sending_ask(&dp.sending, &view, dp.now);
			break;
		case ZEVPN_DP_SEND_WRITE:
			if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
				dp_write_debug(&next.write);
			if (!zevpn_req_tc(dp.req_class, dp_ask(next.write.op), next.write.ifindex,
					  next.write.op == ZEVPN_DP_CLSACT ? NULL
									   : &next.write.own))
				dp_written(&next.write, ENODATA, false);
			break;
		case ZEVPN_DP_SEND_PART:
			if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
				zlog_debug("segment filters: %u accepts of VLANs come or go on device %d",
					   zebra_tc_vlans_count(next.part), next.write.ifindex);
			if (!zevpn_req_tc_vlans(dp.req_class, next.write.ifindex, next.part))
				zevpn_dp_sending_answered(&dp.sending, ENODATA);
			break;
		case ZEVPN_DP_SEND_DONE:
			dp_written(&next.write, next.error, next.withdrawn);
			break;
		}
	}
}

static void dp_accepts_answered(ifindex_t ifindex, const struct zebra_tc_vlans_result *result,
				int error)
{
	if (IS_ZEBRA_DEBUG_EVPN_MH_ES && error)
		zlog_debug("segment filters: accepts on device %d: %u taken, %u refused, the first of VLAN %u (%s), %u lost and %u not sent (%s)",
			   ifindex, result->taken, result->refused, result->refused_row.vid,
			   safe_strerror(result->refused_error), result->lost, result->unsent,
			   safe_strerror(result->lost_error));
	zevpn_dp_sending_answered(&dp.sending, error);
	dp_send();
}

static int dp_active_at(const esi_t *esi)
{
	for (unsigned int i = 0; i < darr_len(dp.actives); i++)
		if (!memcmp(&dp.actives[i].esi, esi, sizeof(*esi)))
			return i;
	return -1;
}

/*
 * An all-active segment is new once: it stays one while its port is in no bridge, or in
 * bypass, and goes with its configuration.
 */
static void dp_actives(const struct zevpn_dp_facts *facts, const struct zevpn_dp_picture *picture)
{
	struct zebra_evpn_es *es;
	struct listnode *node;
	unsigned int left = 0;

	for (unsigned int i = 0; i < darr_len(dp.actives); i++)
		for (unsigned int j = 0; j < facts->es_count; j++)
			if (!facts->ess[j].closed &&
			    !memcmp(&facts->ess[j].esi, &dp.actives[i].esi, sizeof(esi_t))) {
				dp.actives[left] = dp.actives[i];
				dp.actives[left++].needs = false;
				break;
			}
	darr_setlen(dp.actives, left);
	for (ALL_LIST_ELEMENTS_RO(zmh_info->local_es_list, node, es)) {
		const struct zevpn_dp_es *fact = zebra_evpn_mh_dp_es_of(facts, es);
		int at;

		if (!fact || !zevpn_dp_picture_active(picture, fact))
			continue;
		at = dp_active_at(&es->esi);
		if (at < 0) {
			at = darr_len(dp.actives);
			darr_appendz(dp.actives)->esi = es->esi;
			zebra_tc_miss_probe_segment(es->esi_str);
		}
		dp.actives[at].needs = true;
	}
}

void zebra_evpn_mh_dp_miss_show(struct vty *vty, const struct zebra_evpn_es *es, json_object *json)
{
	bool needs = false;

	for (unsigned int i = 0; i < darr_len(dp.actives); i++)
		needs |= dp.actives[i].needs &&
			 (!es || !memcmp(&dp.actives[i].esi, &es->esi, sizeof(es->esi)));
	if (needs)
		zebra_tc_miss_probe_show(vty, json, es ? " " : "");
}

/* The kernel was tested: the rows wanted at the ports are others now. */
static void dp_miss_answered(void)
{
	dp.facts.stale = true;
	dp_bell();
}

/*
 * A state that is not in force and lasts gets a line in the log, one for each
 * reason. What the filters do not cover gets one at once, and one when it is over.
 */
static void dp_judge(const struct zevpn_dp_view *view)
{
	const struct zevpn_dp_es *fact;
	struct zevpn_dp_picture picture;
	struct zevpn_dp_verdict verdict;
	enum zevpn_dp_warning warning;
	struct zebra_evpn_es *es;
	struct listnode *node;

	zevpn_dp_picture_make(&picture, view, dp.now);
	dp_actives(view->facts, &picture);
	for (ALL_LIST_ELEMENTS_RO(zmh_info->local_es_list, node, es)) {
		fact = zebra_evpn_mh_dp_es_of(view->facts, es);
		if (!fact)
			continue;
		zevpn_hosts_looked(es, &picture, fact);
		zevpn_dp_picture_verdict(&verdict, &picture, fact);
		zevpn_teach_looked(es, &picture, fact);
		if (zevpn_dp_lasting_step(&es->dp_lasting, &verdict, dp.loop.start_over))
			zebra_evpn_mh_dp_es_log(es, &verdict);
		if (zevpn_dp_waited_step(&es->dp_waited, &verdict, dp.now))
			zebra_evpn_mh_dp_es_closed(es, &verdict);
		warning = zevpn_dp_warned_step(&es->dp_warned, &verdict.uncovered);
		if (warning != ZEVPN_DP_WARNING_NONE)
			zebra_evpn_mh_dp_es_warn(es, &verdict.uncovered);
		zebra_evpn_mh_es_covered(es, zevpn_dp_covered_step(es->covered, &verdict, &picture,
								   fact));
	}
	zevpn_dp_picture_fini(&picture);
}

static void dp_lines_due(struct event *event)
{
	zebra_evpn_mh_dp_lines_write();
}

static void dp_pass_end(void)
{
	struct zevpn_dp_loop_event event = { .kind = ZEVPN_DP_LOOP_DECIDED };
	struct zevpn_dp_view view;
	struct zebra_evpn_es *es;
	struct zevpn_dp_plan plan = {};
	struct zevpn_dp_write *w;
	struct listnode *node;

	/* in front of the plan, which would open what the look shows as closed */
	for (ALL_LIST_ELEMENTS_RO(zmh_info->local_es_list, node, es))
		if (es->zif && zevpn_dp_was_closed(&dp.evidence, es->zif->ifp->ifindex))
			zebra_evpn_es_port_was_closed(es);

	dp_looks_free(&dp.last);
	dp.last = dp.run;
	memset(&dp.run, 0, sizeof(dp.run));
	dp.pass = (struct zevpn_dp_pass){
		.began = dp.run_began,
		.ended = dp.now,
		.looks = dp.last.looks,
		.look_count = darr_len(dp.last.looks),
		.records = dp.last.records,
	};
	for (ALL_LIST_ELEMENTS_RO(zmh_info->local_es_list, node, es))
		es->dp_changes.began = es->dp_changes.running;
	dp.facts.stale = true;

	view = dp_view();
	zebra_tc_miss_probe_pass(dp.run_answers, zevpn_dp_pass_has_miss(&dp.pass),
				 zevpn_dp_pass_whole(&view));
	event.index_due = zevpn_dp_index_step(&dp.indexes, view.facts, &dp.evidence, &dp.pass);
	zevpn_dp_decide(&plan, &view, dp.now);
	darr_foreach_p (plan.writes, w) {
		struct zevpn_dp_evidence_event put = {
			.kind = ZEVPN_DP_EVIDENCE_PUT,
			.ifindex = w->ifindex,
			.record = zevpn_dev_live_incarnation(w->ifindex),
			.own = &w->own,
		};
		struct zebra_tc_vlans_row row;
		struct zebra_tc_own accept;
		unsigned int next = 0;

		if (w->op == ZEVPN_DP_PUT) {
			zevpn_dp_evidence_step(&dp.evidence, &put);
			if (zevpn_dp_own_out_of_sync(&w->own))
				zebra_evpn_mh_dp_trace_written(w->ifindex, ZEVPN_TRACE_OUT_OF_SYNC);
		}
		if (w->op != ZEVPN_DP_VLANS)
			continue;
		/* they are alike in what they can do */
		while (zebra_tc_vlans_next(w->vlans, &next, &row))
			if (row.put && zebra_tc_own_make_accept(&accept, &row)) {
				put.own = &accept;
				zevpn_dp_evidence_step(&dp.evidence, &put);
				break;
			}
	}
	if (IS_ZEBRA_DEBUG_EVPN_MH_ES && (dp.pass.look_count || darr_len(plan.writes)))
		zlog_debug("segment filters: a pass over %u devices took %" PRId64 " us, %u writes",
			   dp.pass.look_count, dp.pass.ended - dp.pass.began,
			   (unsigned int)darr_len(plan.writes));
	dp_judge(&view);
	if (zebra_evpn_mh_dp_lines())
		event_add_event(zrouter.master, dp_lines_due, NULL, 0, &dp.t_lines);
	zebra_evpn_es_hold_pass(&view, dp.now);
	zebra_evpn_es_signal_pass(&view, dp.now);
	zebra_evpn_lease_pass(&view, dp.now);
	zevpn_teach_pass(dp.loop.start_over);
	zevpn_dp_sending_begin(&dp.sending, &plan, view.facts);
	event.plan = &dp.sending.plan;
	event.facts = view.facts;
	event.pass = &dp.pass;
	dp_step(&event);
	/* as the looks of a pass: the last answer ends the writes */
	dp_send();
}

static void dp_wake(struct event *event);

/* The loop is asked, and what it says is done at once */
static void dp_step(const struct zevpn_dp_loop_event *event)
{
	struct zevpn_dp_start start = dp_start_facts();
	enum zevpn_dp_todo todo = zevpn_dp_loop_step(&dp.loop, event, &start, dp.now);
	int64_t wait;

	if (dp.loop.start_over && !dp.evidence.start_over) {
		if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
			zlog_debug("segment filters: the start is over");
		dp_evidence(ZEVPN_DP_EVIDENCE_START_OVER);
	}
	event_cancel(&dp.t_wake);
	switch (todo) {
	case ZEVPN_DP_TODO_NONE:
		if (!dp.loop.wake)
			break;
		wait = MAX(dp.loop.wake - dp.now, 0);
		event_add_timer_msec(zrouter.master, dp_wake, NULL, (wait + 999) / 1000,
				     &dp.t_wake);
		break;
	case ZEVPN_DP_TODO_PASS:
		dp_pass_begin();
		break;
	case ZEVPN_DP_TODO_DECIDE:
		dp_pass_end();
		break;
	}
}

static void dp_tell(enum zevpn_dp_loop_event_kind kind)
{
	struct zevpn_dp_loop_event event = { .kind = kind };

	dp_step(&event);
}

static void dp_wake(struct event *event)
{
	dp.now = dp_now();
	dp_tell(ZEVPN_DP_LOOP_TIMER);
}

static void dp_ring(struct event *event)
{
	bool change = dp.ring_change, bell = dp.ring_bell;

	dp.now = dp_now();
	dp.ring_change = dp.ring_bell = false;
	if (change)
		dp_tell(ZEVPN_DP_LOOP_CHANGE);
	if (bell)
		dp_tell(ZEVPN_DP_LOOP_BELL);
	if (!change && !bell)
		dp_tell(ZEVPN_DP_LOOP_TIMER);
}

/* The loop is told behind the handler that runs now */
static void dp_ring_soon(void)
{
	if (dp.started)
		event_add_event(zrouter.master, dp_ring, NULL, 0, &dp.t_ring);
}

static void dp_bell(void)
{
	dp.ring_bell = true;
	dp_ring_soon();
}

/* The answer to a look or a write. What the context holds of it goes with it */
static void dp_answered(uint32_t id, struct zebra_dplane_ctx *ctx, void *arg)
{
	struct dplane_tc_own *own = dplane_ctx_get_tc_own(ctx);
	struct zevpn_dp_write write = { .ifindex = own->ifindex };
	struct zebra_tc_look *look;
	int at;

	if (!dp.ready)
		return;
	dp.now = dp_now();
	switch (own->ask) {
	case DPLANE_TC_OWN_LOOK:
		at = dp_look_at(&dp.run, own->ifindex);
		assert(at >= 0);
		look = &dp.run.looks[at];
		*look = own->look;
		memset(&own->look, 0, sizeof(own->look));
		look->ifindex = own->ifindex;
		if (own->ifindex == dp.big_out)
			dp.big_out = IFINDEX_INTERNAL;
		dp_looked(look, own->error ? own->error : look->error);
		dp_big_send();
		return;
	case DPLANE_TC_OWN_PUT:
		write.op = ZEVPN_DP_PUT;
		write.own = own->filter;
		break;
	case DPLANE_TC_OWN_DELETE:
		write.op = ZEVPN_DP_DELETE;
		write.own = own->filter;
		break;
	case DPLANE_TC_OWN_CLSACT:
		write.op = ZEVPN_DP_CLSACT;
		break;
	case DPLANE_TC_OWN_VLANS:
		dp_accepts_answered(own->ifindex, &own->result, own->error);
		return;
	}
	if (IS_ZEBRA_DEBUG_EVPN_MH_ES && own->error)
		zlog_debug("segment filters: a write on device %d, preference %u: %s",
			   own->ifindex, own->filter.key.pref, safe_strerror(own->error));
	dp_written(&write, own->error, false);
}

/* ---- the bells ---- */

static bool dp_vxlan_in(bool has, const struct zevpn_dev_record *rec, ifindex_t bridge)
{
	return has && rec->kind == ZEBRA_IF_VXLAN && rec->attachment.master == bridge;
}

/* The device is the segment's port, the master of that, or a VXLAN device beside it */
static bool dp_es_has(const struct zebra_evpn_es *es, ifindex_t ifindex,
		      const struct zevpn_dev_intake *in)
{
	const struct zevpn_dev_record *port = zevpn_dev_record_of(es->zif->ifp->ifindex);
	ifindex_t master = port ? port->attachment.master : IFINDEX_INTERNAL;

	if (ifindex == es->zif->ifp->ifindex)
		return true;
	return master != IFINDEX_INTERNAL &&
	       (ifindex == master || dp_vxlan_in(in->had_record, &in->before, master) ||
		dp_vxlan_in(in->has_record, &in->after, master));
}

static int dp_dev_changed(ifindex_t ifindex, const struct zevpn_dev_intake *in)
{
	struct zevpn_dp_evidence_event ended = {
		.kind = ZEVPN_DP_EVIDENCE_ENDED,
		.ifindex = ifindex,
	};
	struct zebra_evpn_es *es;
	struct listnode *node;

	if (in->had_record && (!in->has_record || in->before.incarnation != in->after.incarnation)) {
		zevpn_dp_evidence_step(&dp.evidence, &ended);
		zevpn_trace_ended(&dp.traces, ifindex);
	}
	for (ALL_LIST_ELEMENTS_RO(zmh_info->local_es_list, node, es))
		if (es->zif && dp_es_has(es, ifindex, in))
			es->dp_changes.now = ++dp.changes;
	dp.facts.stale = true;
	dp_bell();
	return 0;
}

/* Somebody else wrote at the hooks of a device: a bell if the passes ask it */
static void dp_tc_bell(ifindex_t ifindex)
{
	if (dp_look_at(&dp.run, ifindex) >= 0 || dp_look_at(&dp.last, ifindex) >= 0 ||
	    zevpn_dp_evidence_find(&dp.evidence, ifindex))
		dp_bell();
}

static int dp_tc_filter_event(const struct zebra_tc_filter_event *event)
{
	if (!event->read)
		dp_tc_bell(event->filter->ifindex);
	return 0;
}

static int dp_tc_place_changed(ifindex_t ifindex)
{
	dp_tc_bell(ifindex);
	return 0;
}

/* The kernel does not tell zebra what it wrote itself, for a client or for a gateway */
static int dp_tc_result(const struct zebra_tc_result *result)
{
	dp_tc_bell(result->ifindex);
	return 0;
}

static int dp_qdisc_listed(ifindex_t ifindex)
{
	dp_listed(ifindex);
	return 0;
}

static int dp_qdiscs_listed(bool done)
{
	dp_evidence(done ? ZEVPN_DP_EVIDENCE_QDISCS_READ : ZEVPN_DP_EVIDENCE_QDISCS_FAILED);
	dp_bell();
	return 0;
}

void zebra_evpn_mh_dp_es_changed(struct zebra_evpn_es *es)
{
	/* a peer can keep it, and what lasts when it comes back is told anew */
	if (!CHECK_FLAG(es->flags, ZEBRA_EVPNES_LOCAL)) {
		zevpn_dp_lasting_over(&es->dp_lasting);
		es->dp_warned = ZEVPN_DP_REASON_START;
		es->dp_waited = false;
	}
	es->dp_changes.now = ++dp.changes;
	dp.facts.stale = true;
	dp.ring_change = true;
	dp_ring_soon();
}

void zebra_evpn_mh_dp_start_bell(void)
{
	dp.facts.stale = true;
	if (!dp.loop.start_over)
		dp_ring_soon();
}

void zebra_evpn_mh_dp_look(void)
{
	dp.facts.stale = true;
	dp_bell();
}

void zebra_evpn_mh_dp_echoed(void)
{
	dp.echoed = true;
	zebra_evpn_mh_dp_start_bell();
}

void zebra_evpn_mh_dp_view(struct zevpn_dp_view *view, int64_t *now)
{
	*view = dp_view();
	*now = dp_now();
}

uint8_t zebra_evpn_mh_dp_index_of(const struct ipaddr *vtep)
{
	return dp.ready ? zevpn_dp_index_of(&dp.indexes, vtep) : 0;
}

/* ---- begin and end ---- */

void zebra_evpn_mh_dp_init(void)
{
	dp.req_class = zevpn_req_register(dp_answered, NULL);
	dp.indexes.pool = ZEBRA_TC_INDEX_MAX;
	dp.facts.stale = true;
	hook_register(zevpn_dev_changed, dp_dev_changed);
	hook_register(zebra_tc_qdisc_listed, dp_qdisc_listed);
	hook_register(zebra_tc_qdiscs_listed, dp_qdiscs_listed);
	hook_register(zebra_tc_filter_event, dp_tc_filter_event);
	hook_register(zebra_tc_ingress_deleted, dp_tc_place_changed);
	hook_register(zebra_tc_ingress_added, dp_tc_place_changed);
	hook_register(zebra_tc_result, dp_tc_result);
	zebra_tc_miss_probe_init(dp_miss_answered);
	dp.ready = true;
}

void zebra_evpn_mh_dp_start(void)
{
	if (!dp.ready || dp.started)
		return;
	zevpn_dp_loop_init(&dp.loop, dp_now());
	dp.started = true;
	dp_ring_soon();
}

void zebra_evpn_mh_dp_stop(void)
{
	if (!dp.ready)
		return;
	hook_unregister(zevpn_dev_changed, dp_dev_changed);
	hook_unregister(zebra_tc_qdisc_listed, dp_qdisc_listed);
	hook_unregister(zebra_tc_qdiscs_listed, dp_qdiscs_listed);
	hook_unregister(zebra_tc_filter_event, dp_tc_filter_event);
	hook_unregister(zebra_tc_ingress_deleted, dp_tc_place_changed);
	hook_unregister(zebra_tc_ingress_added, dp_tc_place_changed);
	hook_unregister(zebra_tc_result, dp_tc_result);
	event_cancel(&dp.t_ring);
	event_cancel(&dp.t_wake);
	event_cancel(&dp.t_lines);
	zebra_evpn_mh_dp_lines_write();
	zebra_tc_miss_probe_stop();
	zevpn_teach_end();
	if (dp.started)
		zevpn_dp_loop_fini(&dp.loop);
	dp_looks_free(&dp.run);
	dp_looks_free(&dp.last);
	zevpn_dp_sending_fini(&dp.sending);
	darr_free(dp.big);
	dp.big_out = IFINDEX_INTERNAL;
	darr_free(dp.evidence.devs);
	zevpn_traces_fini(&dp.traces);
	dp.traces_over = true;
	darr_free(dp.facts.devs);
	darr_free(dp.facts.ess);
	darr_free(dp.actives);
	memset(&dp.pass, 0, sizeof(dp.pass));
	dp.ready = dp.started = false;
}
