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
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_evpn_mh_dp.h"
#include "zebra/zebra_evpn_mh_dp_fsm.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_tc.h"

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

/* The accepts of a device: the requests they went into that are out, and the first error. */
struct dp_accepts {
	ifindex_t ifindex;
	unsigned int out;
	int error;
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
	struct zevpn_dp_indexes indexes;
	struct dp_facts facts;

	/* the pass that runs, and the last one that ended, which pass points to */
	struct dp_looks run;
	int64_t run_began;
	struct dp_looks last;
	struct zevpn_dp_pass pass;

	/* the accepts that are out, a darr by device */
	struct dp_accepts *accepts;

	/* the last number a segment got for a change */
	uint64_t changes;
	bool echoed;

	/* what t_ring tells the loop, behind the handlers that ran */
	bool ring_change;
	bool ring_bell;
	struct event *t_ring;
	struct event *t_wake;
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
		break;
	case ZEVPN_MASTER_UNSEEN:
	case ZEVPN_MASTER_LOST:
		break;
	}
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

	fact->port = ifp->ifindex;
	fact->port_known = rec && !strcmp(rec->name, ifp->name);
	fact->role = *zebra_evpn_es_role(es, NULL);
	fact->changes = es->dp_changes.now;
	fact->changes_began = es->dp_changes.began;
	for (ALL_LIST_ELEMENTS_RO(es->es_vtep_list, node, es_vtep))
		if (es_vtep->facts.es_route &&
		    !CHECK_FLAG(es_vtep->flags, ZEBRA_EVPNES_VTEP_DEL_IN_PROG))
			fact->peer_routed = true;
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
	};
	f->stale = false;
	return &f->facts;
}

static struct zevpn_dp_start dp_start_facts(void)
{
	return (struct zevpn_dp_start){
		.configured = zrouter.mgmt_config_ready,
		.originator = !ipaddr_is_zero(&zmh_info->es_originator_ip),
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
	dp_step(&looked);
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
		if (!zevpn_req_tc(dp.req_class, DPLANE_TC_OWN_LOOK, *i, NULL))
			dp_looked(&dp.run.looks[dp_look_at(&dp.run, *i)], ENODATA);
	darr_free(list);
}

static void dp_written(const struct zevpn_dp_write *write, int error)
{
	struct zevpn_dp_loop_event event = {
		.kind = ZEVPN_DP_LOOP_WRITTEN,
		.write = write,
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

	if (w->op == ZEVPN_DP_VLANS) {
		zlog_debug("segment filters: %u accepts of VLANs come or go on device %d",
			   zebra_tc_vlans_count(w->vlans), w->ifindex);
		return;
	}
	zlog_debug("segment filters: %s on device %d, preference %u handle 0x%08x chain %u",
		   ops[w->op], w->ifindex, w->own.key.pref, w->own.key.handle, w->own.key.chain);
}

/* The loop waits for one answer to the write, whatever it is cut into. */
static void dp_send_accepts(const struct zevpn_dp_write *w)
{
	struct zebra_tc_vlans_write rest[ZEBRA_TC_VLANS_PLACES], part[ZEBRA_TC_VLANS_PLACES];
	struct dp_accepts sent = { .ifindex = w->ifindex };

	memcpy(rest, w->vlans, sizeof(rest));
	while (zebra_tc_vlans_count(rest)) {
		zebra_tc_vlans_take(part, rest, DPLANE_TC_OWN_ACCEPTS);
		if (zevpn_req_tc_vlans(dp.req_class, w->ifindex, part))
			sent.out++;
		else
			sent.error = ENODATA;
	}
	if (sent.out)
		darr_push(dp.accepts, sent);
	else
		dp_written(w, sent.error);
}

static void dp_accepts_answered(ifindex_t ifindex, const struct zebra_tc_vlans_result *result,
				int error)
{
	struct zevpn_dp_write write = { .ifindex = ifindex, .op = ZEVPN_DP_VLANS };
	unsigned int at = 0;

	/* a pass writes a device's accepts once, and the next one begins behind the answers */
	while (at < darr_len(dp.accepts) && dp.accepts[at].ifindex != ifindex)
		at++;
	assert(at < darr_len(dp.accepts));
	if (IS_ZEBRA_DEBUG_EVPN_MH_ES && error)
		zlog_debug("segment filters: accepts on device %d: %u taken, %u refused, the first of VLAN %u (%s), %u lost and %u not sent (%s)",
			   ifindex, result->taken, result->refused, result->refused_row.vid,
			   safe_strerror(result->refused_error), result->lost, result->unsent,
			   safe_strerror(result->lost_error));
	if (!dp.accepts[at].error)
		dp.accepts[at].error = error;
	if (--dp.accepts[at].out)
		return;
	error = dp.accepts[at].error;
	darr_remove(dp.accepts, at);
	dp_written(&write, error);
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

static void dp_pass_end(void)
{
	struct zevpn_dp_loop_event event = { .kind = ZEVPN_DP_LOOP_DECIDED };
	struct zevpn_dp_view view;
	struct zebra_evpn_es *es;
	struct zevpn_dp_plan plan = {};
	struct zevpn_dp_write *w;
	struct listnode *node;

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

		if (w->op == ZEVPN_DP_PUT)
			zevpn_dp_evidence_step(&dp.evidence, &put);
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
	event.plan = &plan;
	event.facts = view.facts;
	event.pass = &dp.pass;
	dp_step(&event);
	/* as the looks of a pass: the last answer ends the writes */
	darr_foreach_p (plan.writes, w) {
		if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
			dp_write_debug(w);
		if (w->op == ZEVPN_DP_VLANS)
			dp_send_accepts(w);
		else if (!zevpn_req_tc(dp.req_class, dp_ask(w->op), w->ifindex,
				       w->op == ZEVPN_DP_CLSACT ? NULL : &w->own))
			dp_written(w, ENODATA);
	}
	zevpn_dp_plan_fini(&plan);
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
		dp_looked(look, own->error ? own->error : look->error);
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
	dp_written(&write, own->error);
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

	if (in->had_record && (!in->has_record || in->before.incarnation != in->after.incarnation))
		zevpn_dp_evidence_step(&dp.evidence, &ended);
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
	if (dp.started)
		zevpn_dp_loop_fini(&dp.loop);
	dp_looks_free(&dp.run);
	dp_looks_free(&dp.last);
	darr_free(dp.accepts);
	darr_free(dp.evidence.devs);
	darr_free(dp.facts.devs);
	darr_free(dp.facts.ess);
	memset(&dp.pass, 0, sizeof(dp.pass));
	dp.ready = dp.started = false;
}
