// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The port of an Ethernet segment whose VLANs open and close one by one, with
 * the loop that keeps its filters (zebra/zebra_evpn_mh_dp_fsm.c) and a model of
 * the kernel beside it.
 *
 * The model holds filters, walks a frame along them by preference and knows no
 * row of zebra by its meaning. zebra's side is called as its shell does it: a
 * look, a request, an answer at a time. Two things that happen are put at every
 * place of that: the answers of the VLANs change, the form, the segment goes,
 * the device is another one, somebody else deletes a filter, a request is
 * refused or ends in between, zebra is killed and begins anew.
 *
 * What has to hold: no message of zebra's lets a frame begin to pass that is to
 * stay stopped by what zebra knew when it sent it. A state that is told as
 * enforced is that of the filters. When nothing happens any more each frame
 * comes to where it is wished, and zebra writes nothing any more.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/darr.h"
#include "lib/ipaddr.h"

#include "zebra/zebra_evpn_mh_dp_fsm.h"

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

#define SEC ((int64_t)1000000)

/* ---- the kernel ---- */

enum { BR = 1, PORT, VX, DEVS = VX };

struct hooks {
	int64_t record;
	enum zevpn_dp_kind kind;
	enum zebra_tc_place place;
	/* a darr, as a look tells them */
	struct zebra_tc_seen *filters;
};

/* The VLANs: one of the first word that leaves untagged, one of the last */
enum { NATIVE, A, B, C, VLANS };
static const vlanid_t vids[VLANS] = { 64, 1, 63, 4094 };

/* The frames of a VLAN: what the site sends, and what leaves to it */
enum { ARRIVES, OF_NODE, UNICAST, OF_OVERLAY, OF_PEER, KINDS };
#define FRAME(kind, vlan) (1u << ((kind) * VLANS + (vlan)))

static struct ipaddr addr(uint8_t last)
{
	struct ipaddr a = { .ipa_type = IPADDR_V4 };

	a.ipaddr_v4.s_addr = htonl(0x0a000000 + last);
	return a;
}

struct frame {
	/* 0: no tag */
	vlanid_t tag;
	bool group;
	struct ipaddr vtep;
	uint32_t mark;
};

static int by_pref(const void *a, const void *b)
{
	const struct zebra_tc_seen *const *x = a, *const *y = b;

	return numcmp((*x)->key.pref, (*y)->key.pref);
}

static bool takes(const struct zebra_tc_seen *f, const struct frame *frame)
{
	const struct zebra_tc_content *c = &f->content;

	if (f->key.protocol != ETH_P_ALL &&
	    f->key.protocol != (frame->tag ? ETH_P_8021Q : ETH_P_IP))
		return false;
	switch (c->match) {
	case ZEBRA_TC_MATCH_ALL:
		return true;
	case ZEBRA_TC_MATCH_GROUP:
		return frame->group;
	case ZEBRA_TC_MATCH_TUNNEL_SRC:
		return ipaddr_is_same(&c->tunnel_src, &frame->vtep);
	case ZEBRA_TC_MATCH_VLAN:
		return frame->tag == c->vid;
	case ZEBRA_TC_MATCH_MARK:
		return (frame->mark & c->fw_mask) == f->key.handle;
	case ZEBRA_TC_MATCH_OTHER:
	case ZEBRA_TC_MATCH_MAC:
		break;
	}
	return false;
}

/* The frame at one hook. false: it is dropped. */
static bool walk(const struct hooks *h, enum tc_filter_parent hook, struct frame *frame)
{
	const struct zebra_tc_seen *order[64];
	unsigned int i, count = 0, chain = 0;

	for (i = 0; h->place == ZEBRA_TC_PLACE_CLSACT && i < darr_len(h->filters); i++)
		if (h->filters[i].key.parent == hook)
			order[count++] = &h->filters[i];
	qsort(order, count, sizeof(order[0]), by_pref);
	for (i = 0; i < count; i++) {
		if (order[i]->key.chain != chain || !takes(order[i], frame))
			continue;
		switch (order[i]->content.act) {
		case ZEBRA_TC_ACT_DROP:
			return false;
		case ZEBRA_TC_ACT_PASS:
			return true;
		case ZEBRA_TC_ACT_JUMP:
			chain = order[i]->content.chain;
			i = -1;
			break;
		case ZEBRA_TC_ACT_MARK:
			frame->mark = (frame->mark & ~order[i]->content.mark_mask) |
				      order[i]->content.mark;
			break;
		case ZEBRA_TC_ACT_OTHER:
			break;
		}
	}
	return true;
}

static uint32_t passing(const struct hooks devs[])
{
	uint32_t pass = 0;

	for (unsigned int v = 0; v < VLANS; v++)
		for (unsigned int kind = 0; kind < KINDS; kind++) {
			struct frame frame = {
				.tag = v == NATIVE ? 0 : vids[v],
				.group = kind != UNICAST,
			};
			bool passes = true;

			if (kind != ARRIVES && kind != OF_NODE) {
				frame.vtep = addr(kind == OF_PEER ? 31 : 99);
				passes = walk(&devs[VX], TC_FILTER_PARENT_CLSACT_INGRESS, &frame);
			}
			if (passes && walk(&devs[PORT],
					   kind == ARRIVES ? TC_FILTER_PARENT_CLSACT_INGRESS
							   : TC_FILTER_PARENT_CLSACT_EGRESS,
					   &frame))
				pass |= FRAME(kind, v);
		}
	return pass;
}

static int filter_find(const struct hooks *h, const struct zebra_tc_key *key)
{
	for (unsigned int i = 0; i < darr_len(h->filters); i++)
		if (h->filters[i].key.parent == key->parent &&
		    h->filters[i].key.chain == key->chain && h->filters[i].key.pref == key->pref &&
		    h->filters[i].key.handle == key->handle)
			return i;
	return -1;
}

static int kernel_put(struct hooks *h, const struct zebra_tc_own *own)
{
	struct zebra_tc_seen seen = {
		.key = own->key,
		.kind = own->kind,
		.content = own->content,
		.marks = own->content.act == ZEBRA_TC_ACT_MARK
				 ? zebra_tc_marks_of(own->content.mark_mask)
				 : ZEBRA_TC_MARKS_NOT,
	};
	int error = 0;

	if (h->place != ZEBRA_TC_PLACE_CLSACT)
		error = EINVAL;
	else if (filter_find(h, &own->key) >= 0)
		error = EEXIST;
	else
		darr_push(h->filters, seen);
	return error;
}

static int kernel_delete(struct hooks *h, const struct zebra_tc_own *own)
{
	int at = filter_find(h, &own->key);
	int error = at < 0 ? ENOENT : 0;

	if (!error)
		darr_remove(h->filters, at);
	return error;
}

/* ---- zebra beside it ---- */

/* what zebra is told of the segment */
struct wish {
	bool there;
	bool closed;
	bool forwards;
	/* bits by VLAN. evis is empty: each EVI has the answer of the segment */
	uint8_t answers;
	uint8_t evis;
};

/* a request on its way */
struct request {
	bool look;
	bool part;
	ifindex_t ifindex;
	struct zevpn_dp_write write;
	struct zebra_tc_vlans_write vlans[ZEBRA_TC_VLANS_PLACES];
	/* the frames that may begin to pass by it */
	uint32_t may_open;
};

enum becomes { RUNS, REFUSED, ENDS_HALFWAY, UNQUEUED };

struct world {
	struct hooks devs[DEVS + 1];
	/* somebody else wrote since the looks of the pass */
	bool disturbed;
	/* the filter of the port that somebody else has changed */
	struct zebra_tc_key changed;
	int64_t records;

	struct wish wish;
	/* the segment is not known yet */
	bool unknown;
	uint64_t changes, changes_run, changes_began;

	struct zevpn_dp_dev dev_facts[DEVS];
	struct zevpn_dp_es es_fact;
	struct zevpn_dp_facts facts;

	struct zevpn_dp_loop loop;
	struct zevpn_dp_evidence evidence;
	struct zevpn_dp_indexes indexes;
	struct zevpn_dp_sending sending;
	struct zevpn_dp_start start;
	struct zebra_tc_look looks[DEVS], seen[DEVS];
	int64_t listed[DEVS], listed_seen[DEVS];
	unsigned int look_count;
	struct zevpn_dp_pass pass;

	/* a darr, the first runs next */
	struct request *requests;
	enum becomes next;

	int64_t now;
	int64_t took;
	unsigned int passes;
	/* of the last pass */
	unsigned int writes;
	/* the times of the passes that wrote to the port, a darr */
	int64_t *tries;

	const char *red;
	/* the message it was, and the frames that began to pass */
	struct zebra_tc_own red_own;
	uint32_t red_frames;
};

static void redden(struct world *w, const char *what)
{
	if (!w->red)
		w->red = what;
}

/* The frames that are to pass by what zebra knows. */
static uint32_t wished(const struct world *w)
{
	uint32_t pass = 0;

	for (unsigned int v = 0; v < VLANS; v++) {
		bool open = (w->wish.answers & w->wish.evis) >> v & 1;

		if (!w->wish.evis && !w->wish.closed)
			open = w->wish.forwards;
		if (!w->wish.there || (w->wish.closed && open)) {
			for (unsigned int kind = 0; kind < KINDS; kind++)
				pass |= FRAME(kind, v);
			continue;
		}
		if (w->wish.closed)
			continue;
		pass |= FRAME(ARRIVES, v) | FRAME(OF_NODE, v) | FRAME(UNICAST, v);
		if (open)
			pass |= FRAME(OF_OVERLAY, v);
	}
	return pass;
}

static uint32_t frames_of(unsigned int kind)
{
	uint32_t frames = 0;

	for (unsigned int v = 0; v < VLANS; v++)
		frames |= FRAME(kind, v);
	return frames;
}

/* The port shows a filter of a closed one: in chain 0 in front of the jump. */
static bool shows_closed(const struct world *w)
{
	const struct hooks *h = &w->devs[PORT];

	for (unsigned int i = 0; i < darr_len(h->filters); i++)
		if (!h->filters[i].key.chain && h->filters[i].key.pref >= 17 &&
		    h->filters[i].key.pref <= 19)
			return true;
	return false;
}

/*
 * The frames that a message may let pass that is sent now. In all-active what a
 * peer sent holds nothing back, but where a filter of a closed port is shown. Nor
 * does anything there while one answer counts for all: what goes, goes beside what
 * comes, so what the overlay sent can pass between two messages of a pass.
 */
static uint32_t may_open(const struct world *w)
{
	uint32_t may = wished(w);

	/* what stands there may be of a segment that is not known yet */
	if (w->unknown)
		return 0;
	if (!w->wish.there || w->wish.closed || shows_closed(w))
		return may;
	may |= frames_of(OF_PEER);
	return w->wish.evis ? may : may | frames_of(OF_OVERLAY);
}

static struct zebra_tc_vlans vlans_of(uint8_t bits)
{
	struct zebra_tc_vlans vlans = {};

	for (unsigned int v = 0; v < VLANS; v++)
		if (bits >> v & 1)
			zebra_tc_vlans_set(&vlans, vids[v]);
	return vlans;
}

static const struct zevpn_dp_facts *facts_of(struct world *w)
{
	struct zevpn_dp_es *es = &w->es_fact;

	for (unsigned int i = 0; i < DEVS; i++)
		w->dev_facts[i] = (struct zevpn_dp_dev){
			.ifindex = i + 1,
			.record = w->devs[i + 1].record,
			.kind = w->devs[i + 1].kind,
			.bridge_known = true,
			.bridge = i + 1 == BR ? 0 : BR,
		};
	*es = (struct zevpn_dp_es){
		.port = PORT,
		.port_known = true,
		.role = { .role = w->wish.forwards ? ZEVPN_ROLE_DF : ZEVPN_ROLE_NOT_DF,
			  .reason = ZEVPN_ROLE_ELECTED,
			  .peer_count = 1,
			  .peers = { addr(31) } },
		.peer_routed = true,
		.closed = w->wish.closed,
		.vlans = { .answers = vlans_of(w->wish.answers),
			   .evis = vlans_of(w->wish.evis),
			   .port_seen = true,
			   .pvid = vids[NATIVE],
			   .untagged = vlans_of(1u << NATIVE) },
		.changes = w->changes,
		.changes_began = w->changes_began,
	};
	w->facts = (struct zevpn_dp_facts){
		.devs = w->dev_facts,
		.dev_count = DEVS,
		.ess = es,
		.es_count = w->wish.there && !w->unknown ? 1 : 0,
	};
	return &w->facts;
}

static struct zevpn_dp_view view_of(struct world *w)
{
	return (struct zevpn_dp_view){
		.facts = facts_of(w),
		.evidence = &w->evidence,
		.indexes = &w->indexes,
		.pass = &w->pass,
		.loop = &w->loop,
	};
}

static void step(struct world *w, const struct zevpn_dp_loop_event *event);

static void written(struct world *w, const struct zevpn_dp_write *write, int error)
{
	const struct zevpn_dp_loop_event event = { .kind = ZEVPN_DP_LOOP_WRITTEN,
						   .write = write,
						   .error = error };

	step(w, &event);
}

/* What goes out is on its way at once, in its order. */
static void send_plan(struct world *w)
{
	struct zevpn_dp_send_next next;

	for (;;) {
		struct request r = { .may_open = may_open(w) };

		zevpn_dp_sending_next(&w->sending, facts_of(w), 2, &next);
		r.ifindex = next.write.ifindex;
		r.write = next.write;
		r.part = next.what == ZEVPN_DP_SEND_PART;
		memcpy(r.vlans, next.part, sizeof(r.vlans));
		if (next.what == ZEVPN_DP_SEND_NONE)
			return;
		if (next.what == ZEVPN_DP_SEND_DONE) {
			written(w, &next.write, next.error);
		} else if (w->next == UNQUEUED) {
			w->next = RUNS;
			if (r.part)
				zevpn_dp_sending_answered(&w->sending, ENODATA);
			else
				written(w, &next.write, ENODATA);
		} else {
			for (unsigned int i = 0; r.part && i < darr_len(w->requests); i++)
				if (w->requests[i].part)
					redden(w, "two requests with accepts are out");
			darr_push(w->requests, r);
		}
	}
}

static void evidence(struct world *w, enum zevpn_dp_evidence_event_kind kind, ifindex_t ifindex)
{
	const struct zevpn_dp_evidence_event event = {
		.kind = kind,
		.ifindex = ifindex,
		.record = ifindex ? w->devs[ifindex].record : 0,
	};

	zevpn_dp_evidence_step(&w->evidence, &event);
}

static void pass_begin(struct world *w)
{
	struct zevpn_dp_loop_event event = { .kind = ZEVPN_DP_LOOP_PASS };
	ifindex_t *list = zevpn_dp_list(facts_of(w), &w->evidence);

	w->passes++;
	w->disturbed = false;
	w->changes_run = w->changes;
	w->look_count = 0;
	for (unsigned int i = 0; i < darr_len(list); i++) {
		struct request look = { .look = true, .ifindex = list[i] };

		evidence(w, ZEVPN_DP_EVIDENCE_LISTED, list[i]);
		w->looks[i] = (struct zebra_tc_look){ .ifindex = list[i] };
		w->listed[i] = w->devs[list[i]].record;
		w->look_count++;
		darr_push(w->requests, look);
	}
	event.list = list;
	event.list_count = darr_len(list);
	step(w, &event);
	darr_free(list);
}

static void looks_end(struct world *w)
{
	for (unsigned int i = 0; i < w->pass.look_count; i++)
		zebra_tc_look_fini(&w->seen[i]);
	w->pass.look_count = 0;
}

static bool key_same(const struct zebra_tc_key *a, const struct zebra_tc_key *b)
{
	return a->parent == b->parent && a->chain == b->chain && a->pref == b->pref &&
	       a->handle == b->handle;
}

/* A plan has one message for a key, and a drop of the site is not the one of the overlay. */
static void judge_plan(struct world *w, const struct zevpn_dp_plan *plan)
{
	for (unsigned int i = 0; i < darr_len(plan->writes); i++)
		for (unsigned int j = 0; j < i; j++) {
			const struct zevpn_dp_write *a = &plan->writes[i], *b = &plan->writes[j];

			if (a->ifindex == b->ifindex &&
			    (a->op == ZEVPN_DP_VLANS || a->op == ZEVPN_DP_CLSACT
				     ? a->op == b->op
				     : key_same(&a->own.key, &b->own.key)))
				redden(w, "two messages for one filter");
		}
}

static void pass_end(struct world *w)
{
	struct zevpn_dp_loop_event event = { .kind = ZEVPN_DP_LOOP_DECIDED };
	struct zevpn_dp_view view;
	struct zevpn_dp_plan plan;
	bool port = false;

	looks_end(w);
	memcpy(w->seen, w->looks, sizeof(w->seen));
	memcpy(w->listed_seen, w->listed, sizeof(w->listed));
	w->pass = (struct zevpn_dp_pass){
		.began = w->loop.began,
		.ended = w->now,
		.looks = w->seen,
		.look_count = w->look_count,
		.records = w->listed_seen,
	};
	w->took = w->loop.ended - w->loop.began;
	w->look_count = 0;
	w->changes_began = w->changes_run;
	view = view_of(w);
	event.index_due = zevpn_dp_index_step(&w->indexes, view.facts, &w->evidence, &w->pass);
	zevpn_dp_decide(&plan, &view, w->now);
	judge_plan(w, &plan);
	w->writes = darr_len(plan.writes) + darr_len(plan.needing);
	for (unsigned int i = 0; i < darr_len(plan.writes); i++) {
		const struct zevpn_dp_write *write = &plan.writes[i];
		struct zevpn_dp_evidence_event put = {
			.kind = ZEVPN_DP_EVIDENCE_PUT,
			.ifindex = write->ifindex,
			.record = w->devs[write->ifindex].record,
			.own = &write->own,
		};
		struct zebra_tc_vlans_row row;
		struct zebra_tc_own accept;
		unsigned int next = 0;

		port |= write->ifindex == PORT;
		if (write->op == ZEVPN_DP_PUT)
			zevpn_dp_evidence_step(&w->evidence, &put);
		while (write->op == ZEVPN_DP_VLANS &&
		       zebra_tc_vlans_next(write->vlans, &next, &row))
			if (row.put && zebra_tc_own_make_accept(&accept, &row)) {
				put.own = &accept;
				zevpn_dp_evidence_step(&w->evidence, &put);
			}
	}
	if (port)
		darr_push(w->tries, w->now);
	zevpn_dp_sending_begin(&w->sending, &plan, view.facts);
	event.plan = &w->sending.plan;
	event.facts = view.facts;
	event.pass = &w->pass;
	step(w, &event);
	send_plan(w);
}

static void step(struct world *w, const struct zevpn_dp_loop_event *event)
{
	enum zevpn_dp_todo todo;

	w->start.peers_here = zevpn_dp_start_peers(facts_of(w), &w->evidence);
	todo = zevpn_dp_loop_step(&w->loop, event, &w->start, w->now);
	if (w->loop.start_over && !w->evidence.start_over)
		evidence(w, ZEVPN_DP_EVIDENCE_START_OVER, 0);
	if (todo == ZEVPN_DP_TODO_PASS)
		pass_begin(w);
	else if (todo == ZEVPN_DP_TODO_DECIDE)
		pass_end(w);
}

static void tell(struct world *w, enum zevpn_dp_loop_event_kind kind)
{
	const struct zevpn_dp_loop_event event = { .kind = kind };

	step(w, &event);
}

/* ---- a request runs ---- */

static void look_runs(struct world *w, ifindex_t ifindex, int error)
{
	struct zevpn_dp_loop_event looked = { .kind = ZEVPN_DP_LOOP_LOOKED,
					      .ifindex = ifindex,
					      .error = error };
	struct zevpn_dp_evidence_event seen = {
		.kind = ZEVPN_DP_EVIDENCE_LOOK,
		.ifindex = ifindex,
		.record = w->devs[ifindex].record,
		.bridge = ifindex == BR,
	};
	struct zebra_tc_look *look = NULL;

	for (unsigned int i = 0; i < w->look_count; i++)
		if (w->looks[i].ifindex == ifindex)
			look = &w->looks[i];
	assert(look);
	look->error = error;
	if (!error)
		look->place = w->devs[ifindex].place;
	for (unsigned int i = 0; !error && i < darr_len(w->devs[ifindex].filters); i++) {
		struct zebra_tc_seen filter = w->devs[ifindex].filters[i];

		zebra_tc_look_add(look, &filter);
	}
	seen.look = look;
	zevpn_dp_evidence_step(&w->evidence, &seen);
	step(w, &looked);
}

/* One message arrives. What begins to pass by it may do so. */
static int message(struct world *w, const struct request *r, enum zevpn_dp_op op,
		   const struct zebra_tc_own *own)
{
	struct hooks *h = &w->devs[r->ifindex];
	uint32_t before = passing(w->devs);
	int at = filter_find(h, &own->key), error = 0;
	/* it goes whatever it did */
	bool changed = op == ZEVPN_DP_DELETE && at >= 0 && r->ifindex == PORT &&
		       key_same(&own->key, &w->changed);

	if (op == ZEVPN_DP_PUT)
		error = kernel_put(h, own);
	else if (op == ZEVPN_DP_DELETE)
		error = kernel_delete(h, own);
	else if (h->place == ZEBRA_TC_PLACE_NONE)
		h->place = ZEBRA_TC_PLACE_CLSACT;
	if (!w->red) {
		w->red_own = *own;
		w->red_frames = passing(w->devs) & ~before & ~r->may_open;
	}
	if (!w->disturbed && !changed && w->red_frames && !w->red)
		redden(w, op == ZEVPN_DP_PUT ? "a put lets a frame begin to pass"
					     : "a delete lets a frame begin to pass");
	return error;
}

static void request_runs(struct world *w)
{
	struct request r = w->requests[0];
	enum becomes is = w->next;
	int error = is == REFUSED ? ENOSPC : is == ENDS_HALFWAY ? EIO : 0;

	darr_remove(w->requests, 0);
	w->next = RUNS;
	if (r.look) {
		look_runs(w, r.ifindex, error);
		return;
	}
	if (r.part) {
		struct zebra_tc_vlans_row row;
		struct zebra_tc_own accept;
		unsigned int next = 0, left = is == REFUSED ? 0 : is == ENDS_HALFWAY ? 1 : 9;

		while (left && zebra_tc_vlans_next(r.vlans, &next, &row)) {
			int refused;

			if (!zebra_tc_own_make_accept(&accept, &row))
				redden(w, "an accept that cannot be made");
			refused = message(w, &r, row.put ? ZEVPN_DP_PUT : ZEVPN_DP_DELETE, &accept);
			error = error ? error : refused;
			left--;
		}
		zevpn_dp_sending_answered(&w->sending, error);
		send_plan(w);
		return;
	}
	if (!error)
		error = message(w, &r, r.write.op, &r.write.own);
	written(w, &r.write, error);
}

/* A thing at a time: a request that runs, or the time the loop waits for. */
static void world_step(struct world *w)
{
	w->now += 1000;
	if (darr_len(w->requests)) {
		request_runs(w);
		return;
	}
	if (w->loop.phase != ZEVPN_DP_IDLE)
		redden(w, "the loop waits for nothing");
	w->now = MAX(w->now, w->loop.wake);
	tell(w, ZEVPN_DP_LOOP_TIMER);
}

enum happens {
	OPENS,
	CLOSES,
	SPLITS,
	SPLITS_OTHERWISE,
	NOT_FORWARDER,
	FORWARDER,
	NO_VLAN,
	GOES,
	REPLACED,
	RIVAL_DELETES,
	RIVAL_DELETES_LAST,
	RIVAL_DELETES_DROP,
	RIVAL_CHANGES,
	RIVAL_CLSACT,
	IS_REFUSED,
	IS_HALF,
	IS_UNQUEUED,
	KILLED,
	HAPPENS,
};

static const char *const happens_names[HAPPENS] = {
	"closed, some open",
	"closed, others open",
	"all-active, some open",
	"all-active, others open",
	"all-active, not the forwarder",
	"all-active, the forwarder",
	"closed, all of it",
	"the segment goes",
	"another device",
	"the first filter is deleted",
	"the last filter is deleted",
	"a drop is deleted",
	"a filter is changed",
	"the clsact is deleted",
	"a request is refused",
	"a request ends halfway",
	"a request is not queued",
	"zebra is killed",
};

#define EVIS ((1u << VLANS) - 1)

static const struct wish wishes[] = {
	[OPENS] = { true, true, false, 1u << NATIVE | 1u << A | 1u << C, EVIS },
	[CLOSES] = { true, true, false, 1u << B | 1u << C, EVIS },
	[SPLITS] = { true, false, true, 1u << A | 1u << C, EVIS },
	[SPLITS_OTHERWISE] = { true, false, false, 1u << NATIVE | 1u << B, EVIS },
	[NOT_FORWARDER] = { true, false, false },
	[FORWARDER] = { true, false, true },
	[NO_VLAN] = { true, true, false, 0, EVIS },
	[GOES] = {},
};

/* ---- the world ---- */

static void zebra_begins(struct world *w)
{
	zevpn_dp_loop_init(&w->loop, w->now);
	memset(&w->evidence, 0, sizeof(w->evidence));
	memset(&w->indexes, 0, sizeof(w->indexes));
	w->indexes.pool = 3;
	w->start =
		(struct zevpn_dp_start){ .originator = true, .echoed = true, .queue_empty = true };
	for (ifindex_t i = BR; i <= DEVS; i++)
		if (w->devs[i].place == ZEBRA_TC_PLACE_CLSACT)
			evidence(w, ZEVPN_DP_EVIDENCE_LISTED, i);
	evidence(w, ZEVPN_DP_EVIDENCE_QDISCS_READ, 0);
	w->unknown = true;
	w->next = RUNS;
	w->changes_run = w->changes_began = 0;
	tell(w, ZEVPN_DP_LOOP_TIMER);
}

static void zebra_ends(struct world *w)
{
	zevpn_dp_loop_fini(&w->loop);
	darr_free(w->evidence.devs);
	zevpn_dp_sending_fini(&w->sending);
	looks_end(w);
	for (unsigned int i = 0; i < w->look_count; i++)
		zebra_tc_look_fini(&w->looks[i]);
	w->look_count = 0;
	darr_reset(w->requests);
}

static void configured(struct world *w)
{
	w->unknown = false;
	w->start.configured = true;
	w->changes++;
	tell(w, ZEVPN_DP_LOOP_CHANGE);
}

static void world_begin(struct world *w, enum happens from, bool per_vni)
{
	memset(w, 0, sizeof(*w));
	w->now = 1000 * SEC;
	w->wish = wishes[from];
	for (ifindex_t i = BR; i <= DEVS; i++)
		w->devs[i] = (struct hooks){ .record = i, .place = ZEBRA_TC_PLACE_NONE };
	w->records = DEVS;
	w->devs[BR].kind = ZEVPN_DP_KIND_BRIDGE;
	w->devs[PORT].kind = ZEVPN_DP_KIND_BOND;
	w->devs[VX].kind = per_vni ? ZEVPN_DP_KIND_VXLAN_PER_VNI : ZEVPN_DP_KIND_VXLAN_SINGLE;
	zebra_begins(w);
	configured(w);
}

static void world_end(struct world *w)
{
	zebra_ends(w);
	for (ifindex_t i = BR; i <= DEVS; i++)
		darr_free(w->devs[i].filters);
	darr_free(w->requests);
	darr_free(w->tries);
}

/* Nothing happens any more: each frame where it is wished, told so, and no write. */
static void settles(struct world *w)
{
	int64_t until = w->now + 100 * SEC;
	struct zevpn_dp_verdict verdict;
	struct zevpn_dp_view view;
	unsigned int passes = w->passes;

	while (!w->red && w->now < until)
		world_step(w);
	if (w->red)
		return;
	if (passing(w->devs) != wished(w))
		redden(w, "at rest a frame is not where it is wished");
	if (w->writes)
		redden(w, "at rest zebra still writes");
	if (w->passes - passes > 60)
		redden(w, "the loop spins");
	if (!w->wish.there) {
		for (ifindex_t i = BR; i <= DEVS; i++)
			if (darr_len(w->devs[i].filters))
				redden(w, "a filter without a segment");
		return;
	}
	view = view_of(w);
	zevpn_dp_verdict(&verdict, &view, &w->es_fact, w->now);
	if (verdict.state != ZEVPN_DP_ENFORCED)
		redden(w, "at rest the state is not \"enforced\"");
}

/* A state that is told as enforced, while no message is out, is that of the filters. */
static void judge_word(struct world *w)
{
	struct zevpn_dp_verdict verdict;
	struct zevpn_dp_view view;

	if (w->disturbed || w->unknown || !w->wish.there || darr_len(w->requests))
		return;
	view = view_of(w);
	zevpn_dp_verdict(&verdict, &view, &w->es_fact, w->now);
	if (verdict.state == ZEVPN_DP_ENFORCED && passing(w->devs) != wished(w))
		redden(w, "told as enforced, and a frame is elsewhere");
}

/* ---- what happens ---- */

static void rival(struct world *w, enum happens what)
{
	struct hooks *h = &w->devs[PORT];

	if (what == RIVAL_CLSACT) {
		h->place = ZEBRA_TC_PLACE_NONE;
		darr_reset(h->filters);
	} else if (!darr_len(h->filters)) {
		return;
	} else if (what == RIVAL_DELETES) {
		darr_remove(h->filters, 0);
	} else if (what == RIVAL_DELETES_DROP) {
		for (unsigned int i = 0; i < darr_len(h->filters); i++)
			if (h->filters[i].content.act == ZEBRA_TC_ACT_DROP) {
				darr_remove(h->filters, i);
				break;
			}
	} else if (what == RIVAL_DELETES_LAST) {
		darr_remove(h->filters, darr_len(h->filters) - 1);
	} else {
		h->filters[darr_len(h->filters) / 2].content.act = ZEBRA_TC_ACT_PASS;
		w->changed = h->filters[darr_len(h->filters) / 2].key;
	}
	w->disturbed = true;
	tell(w, ZEVPN_DP_LOOP_BELL);
}

static void happen(struct world *w, enum happens what)
{
	switch (what) {
	case OPENS:
	case CLOSES:
	case SPLITS:
	case SPLITS_OTHERWISE:
	case NOT_FORWARDER:
	case FORWARDER:
	case NO_VLAN:
	case GOES:
		w->wish = wishes[what];
		w->changes++;
		tell(w, ZEVPN_DP_LOOP_CHANGE);
		return;
	case REPLACED:
		evidence(w, ZEVPN_DP_EVIDENCE_ENDED, PORT);
		w->devs[PORT].record = ++w->records;
		w->devs[PORT].place = ZEBRA_TC_PLACE_NONE;
		darr_reset(w->devs[PORT].filters);
		w->disturbed = true;
		w->changes++;
		tell(w, ZEVPN_DP_LOOP_BELL);
		return;
	case RIVAL_DELETES:
	case RIVAL_DELETES_LAST:
	case RIVAL_DELETES_DROP:
	case RIVAL_CHANGES:
	case RIVAL_CLSACT:
		rival(w, what);
		return;
	case IS_REFUSED:
		w->next = REFUSED;
		return;
	case IS_HALF:
		w->next = ENDS_HALFWAY;
		return;
	case IS_UNQUEUED:
		w->next = UNQUEUED;
		return;
	case KILLED:
		zebra_ends(w);
		zebra_begins(w);
		return;
	case HAPPENS:
		return;
	}
}

static unsigned long runs;

/* From the wish at rest: one thing, some steps, another thing, and then nothing any more. */
static bool run(enum happens from, enum happens first, enum happens second, unsigned int between,
		bool per_vni)
{
	struct world w;
	bool known;

	runs++;
	world_begin(&w, from, per_vni);
	for (unsigned int i = 0; i < 60 && !w.red; i++)
		world_step(&w);
	happen(&w, first);
	for (unsigned int i = 0; i < between && !w.red; i++) {
		world_step(&w);
		judge_word(&w);
	}
	happen(&w, second);
	/* the configuration comes some steps behind the begin */
	for (unsigned int i = 0; i < 12 && !w.red; i++) {
		world_step(&w);
		judge_word(&w);
	}
	known = !w.unknown;
	if (!known)
		configured(&w);
	settles(&w);
	if (w.red)
		printf("  %s: %s, %u steps, %s%s: %s\n", happens_names[from], happens_names[first],
		       between, happens_names[second], per_vni ? ", a device for one VNI" : "",
		       w.red);
	if (w.red && w.red_frames)
		printf("    frames %05x, preference %u of chain %u, VLAN %u\n", w.red_frames,
		       w.red_own.key.pref, w.red_own.key.chain, w.red_own.content.vid);
	world_end(&w);
	return !w.red;
}

/* The steps between two things: each of the first passes, then some. */
static unsigned int stride = 7;

static bool every_two(enum happens from)
{
	unsigned int red = 0;

	for (unsigned int first = 0; first < HAPPENS; first++)
		for (unsigned int second = 0; second < HAPPENS; second++)
			for (unsigned int between = (first + second) % stride; between < 40;
			     between += stride)
				if (red < 5)
					red += !run(from, first, second, between, false);
	return !red;
}

/* All-active has no filter at a bridge with a device for one VNI, closed has all it needs. */
static bool per_vni(void)
{
	static const enum happens some[] = { OPENS,	    CLOSES,	   NO_VLAN,    REPLACED,
					     RIVAL_DELETES, RIVAL_CHANGES, IS_REFUSED, KILLED };
	bool ok = true;

	for (unsigned int i = 0; i < array_size(some); i++)
		for (unsigned int j = 0; j < array_size(some); j++)
			for (unsigned int between = (i + j) % stride; between < 20;
			     between += stride)
				ok = ok && run(OPENS, some[i], some[j], between, true);
	return ok;
}

/* Somebody opens the port behind each write: the next try is a second away at most. */
static bool rival_for_ever(enum happens wish, enum happens what)
{
	int64_t most = 0, until;
	struct world w;
	bool ok;

	world_begin(&w, wish, false);
	for (unsigned int i = 0; i < 60 && !w.red; i++)
		world_step(&w);
	darr_reset(w.tries);
	until = w.now + 300 * SEC;
	happen(&w, what);
	while (!w.red && w.now < until) {
		unsigned int tries = darr_len(w.tries);

		world_step(&w);
		if (darr_len(w.tries) > tries) {
			while (darr_len(w.requests) && !w.red)
				world_step(&w);
			happen(&w, what);
		}
	}
	for (unsigned int i = 0; i + 1 < darr_len(w.tries); i++)
		most = MAX(most, w.tries[i + 1] - w.tries[i]);
	ok = !w.red && darr_len(w.tries) > 200 && darr_len(w.tries) < 700 &&
	     most <= SEC + SEC / 4 + SEC / 10;
	if (!ok)
		printf("  %s, %s: %u tries, %" PRId64 " us between two, %s\n", happens_names[wish],
		       happens_names[what], darr_len(w.tries), most, w.red ? w.red : "");
	settles(&w);
	ok = ok && !w.red;
	world_end(&w);
	return ok;
}

int main(int argc, char **argv)
{
	/* "wide": each step between each two things, minutes */
	if (argc > 1 && !strcmp(argv[1], "wide"))
		stride = 1;
	check("closed with some open VLANs, every two things", every_two(OPENS));
	check("closed as a whole, every two things", every_two(NO_VLAN));
	check("all-active with answers that differ, every two things", every_two(SPLITS));
	check("all-active and not the forwarder, every two things", every_two(NOT_FORWARDER));
	check("closed beside a device for one VNI", per_vni());
	check("somebody deletes a drop again and again", rival_for_ever(OPENS, RIVAL_DELETES_DROP));
	check("somebody deletes the clsact again and again", rival_for_ever(OPENS, RIVAL_CLSACT));
	check("somebody deletes the clsact of an all-active port",
	      rival_for_ever(SPLITS_OTHERWISE, RIVAL_CLSACT));
	printf("%lu runs\n", runs);
	return failed;
}
