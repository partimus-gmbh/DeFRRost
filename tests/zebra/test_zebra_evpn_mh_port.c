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
 * refused or ends in between, zebra is killed and begins anew. And the VLANs of
 * the port: one leaves untagged, another one is the PVID, the port has another
 * bridge. The kernel's message about that comes in front of the next request or
 * some of them later, and zebra asks as it does (zebra/zebra_evpn_port.c), the
 * question stands among the other requests and can fail.
 *
 * And zebra begins anew at a port that the one before had closed, with a segment
 * that is all-active now. The first look at the port fails for a while, or zebra
 * hears late of the bond.
 *
 * What has to hold: no message of zebra's lets a frame begin to pass that is to
 * stay stopped by what zebra knew when it sent it, and none at all does while it
 * is in doubt about the VLANs of a closed port. A port that an earlier zebra had
 * closed lets nothing more through until bgpd frees it, whenever it is seen. The
 * jump for frames that the bridge floods is put only where the test of the kernel
 * saw it work, and one that is there goes when that says otherwise. No jump is in
 * front of the drops it leads to, and none is behind them when they go. A state that is told as
 * enforced is that of the filters. When nothing happens any more each frame
 * comes to where it is wished, and zebra writes nothing any more.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/if_bridge.h>
#include <linux/rtnetlink.h>

#include "lib/darr.h"
#include "lib/evpn_port_step.h"
#include "lib/ipaddr.h"
#include "lib/memory.h"

#include "zebra/zebra_evpn_mh_dp_fsm.h"
#include "zebra/zebra_evpn_port.h"

#include "tests/helpers/c/fork_alone.h"

DECLARE_MGROUP(ZEBRA);
DEFINE_MGROUP(ZEBRA, "zebra");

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

/*
 * The VLANs, the last one is the highest: one leaves untagged at first. On both sides of
 * the end of a word, or in words that are far from each other
 */
enum { NATIVE, A, B, C, VLANS };
static const vlanid_t vids_near[VLANS] = { 64, 1, 63, 4094 };
static const vlanid_t vids_far[VLANS] = { 2000, 1, 64, 4094 };
static const vlanid_t *vids = vids_near;

/* The frames of a VLAN: what the site sends, and what leaves to it */
enum { ARRIVES, OF_NODE, UNICAST, OF_OVERLAY, OF_PEER, KINDS };
#define FRAME(kind, vlan) (1u << ((kind) * VLANS + (vlan)))

/* What the bridge does with the VLANs of the port */
struct port {
	/* bits by VLAN: those whose frames leave without a tag */
	uint8_t untagged;
	/* the VLAN of a frame that comes without one */
	uint8_t pvid;
};

static const struct port port_at_first = { 1u << NATIVE, NATIVE };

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
	case ZEBRA_TC_MATCH_MISS:
		/* these frames have the group bit: the bridge floods the ones without it */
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
		/* a byte of LACP, which none of these frames is */
		case ZEBRA_TC_ACT_EDIT:
		case ZEBRA_TC_ACT_OTHER:
			break;
		}
	}
	return true;
}

static uint32_t passing(const struct hooks devs[], const struct port *port)
{
	uint32_t pass = 0;

	for (unsigned int v = 0; v < VLANS; v++)
		for (unsigned int kind = 0; kind < KINDS; kind++) {
			bool bare = kind == ARRIVES ? v == port->pvid : port->untagged >> v & 1;
			struct frame frame = {
				.tag = bare ? 0 : vids[v],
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
	/* zebra asks for the VLANs of the port, named by the number of its attachment */
	bool question;
	int64_t attachment;
	bool part;
	ifindex_t ifindex;
	struct zevpn_dp_write write;
	struct zebra_tc_vlans_write vlans[ZEBRA_TC_VLANS_PLACES];
	/* the frames that may begin to pass by it, and what they are for zebra */
	uint32_t may_open;
	struct port port;
	/* zebra did not know that when it sent it */
	bool doubt;
};

enum becomes { RUNS, REFUSED, ENDS_HALFWAY, UNQUEUED };

struct world {
	struct hooks devs[DEVS + 1];
	/* somebody else wrote since the looks of the pass */
	bool disturbed;
	/* the filter of the port that somebody else has changed */
	struct zebra_tc_key changed;
	int64_t records;

	/* the bridge, and the steps until its message about a change is there, 0: none */
	struct port port;
	unsigned int bell_in;
	/* zebra's look at it, if there is a segment. The question fails next time */
	struct zevpn_port_part part;
	struct zevpn_port_loop port_loop;
	int64_t attachments;
	bool question_fails;
	/* the bridge has answered, and zebra has it with the next step */
	bool answered;
	struct zevpn_port_id answer_for;
	struct zevpn_port_event answer;

	struct wish wish;
	/* what zebra knows of the kernel's word on flooded frames */
	enum zebra_tc_miss_row miss;
	/* the segment is not known yet */
	bool unknown;
	/* zebra locks the port by what it finds there, as its shell does */
	bool locks;
	struct evpn_port_lock lock;
	/* the looks at the port fail, or zebra has no record of the bond yet */
	bool port_unseen, port_unheard;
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

/*
 * The frames that are to pass by what zebra knows. Those that leave untagged look
 * alike: they pass where each of their VLANs is open.
 */
static uint32_t wished(const struct world *w, const struct port *port)
{
	bool bare_open = !(port->untagged & ~(w->wish.answers & w->wish.evis));
	uint32_t pass = 0;

	for (unsigned int v = 0; v < VLANS; v++) {
		bool open = (w->wish.answers & w->wish.evis) >> v & 1;

		if (!w->wish.evis && !w->wish.closed)
			open = w->wish.forwards;
		if (w->wish.closed && w->wish.there && open)
			pass |= FRAME(ARRIVES, v);
		if (w->wish.evis && port->untagged >> v & 1)
			open = bare_open;
		if (!w->wish.there || (w->wish.closed && open)) {
			for (unsigned int kind = 0; kind < KINDS; kind++)
				if (kind != ARRIVES || !w->wish.there)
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
 * peer sent holds nothing back, but where a filter of a closed port is shown.
 */
static uint32_t may_open(const struct world *w, const struct request *r)
{
	uint32_t may = wished(w, &r->port);

	/* what stands there may be of a segment that is not known yet */
	if (w->unknown)
		return 0;
	if (w->wish.there && (w->wish.closed || (w->wish.evis && shows_closed(w))))
		return r->doubt ? 0 : may;
	if (!w->wish.there || shows_closed(w))
		return may;
	return may | frames_of(OF_PEER);
}

static bool is_closed(const struct world *w)
{
	return w->wish.closed || (w->locks && evpn_port_closed(&w->lock, EVPN_ES_ENTRY_ALL_ACTIVE));
}

static int64_t record_of(const struct world *w, ifindex_t ifindex)
{
	return ifindex == PORT && w->port_unheard ? 0 : w->devs[ifindex].record;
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
	unsigned int count = 0;

	for (unsigned int i = 0; i < DEVS; i++)
		if (record_of(w, i + 1))
			w->dev_facts[count++] = (struct zevpn_dp_dev){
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
		.closed = is_closed(w),
		/* at a locked port nobody forwards */
		.vlans = { .answers = vlans_of(is_closed(w) == w->wish.closed ? w->wish.answers : 0),
			   .evis = vlans_of(w->wish.evis) },
		.changes = w->changes,
		.changes_began = w->changes_began,
	};
	zevpn_port_vlans(w->part.id.attachment ? &w->part : NULL, &es->vlans);
	w->facts = (struct zevpn_dp_facts){
		.devs = w->dev_facts,
		.dev_count = count,
		.ess = es,
		.es_count = w->wish.there && !w->unknown ? 1 : 0,
		.miss = w->miss,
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

/* The bridge as zebra last saw it, where that is not in doubt. Else as it is. */
static void request_port(const struct world *w, struct request *r)
{
	const struct zevpn_port_part *part = w->part.id.attachment ? &w->part : NULL;

	r->port = w->port;
	r->doubt = zevpn_port_doubt(part) != ZEVPN_ROWS_DOUBT_NONE;
	if (r->doubt)
		return;
	r->port = (struct port){ .pvid = VLANS };
	for (unsigned int v = 0; v < VLANS; v++) {
		const struct zevpn_port_row *row = zevpn_port_find_vlan(&part->facts, vids[v]);

		if (row && row->untagged)
			r->port.untagged |= 1u << v;
		if (part->facts.pvid == vids[v])
			r->port.pvid = v;
	}
}

/* What is planted into zebra's side, to see that this program finds it. */
static enum fault {
	FAULT_NONE,
	/* a jump is put in front of the drops */
	FAULT_JUMP_FIRST,
	/* the jump for flooded frames is put before the kernel was tested */
	FAULT_NO_ANSWER,
	/* what waited is sent as it was decided */
	FAULT_NOT_ASKED,
	/* the jump for flooded frames is not deleted */
	FAULT_NOT_DELETED,
	/* a drop is deleted in front of the jumps that lead to it */
	FAULT_DROP_FIRST,
	FAULTS,
} fault;

static bool jumps(const struct zevpn_dp_write *write)
{
	return write->ifindex == PORT && write->own.key.parent == TC_FILTER_PARENT_CLSACT_EGRESS &&
	       !write->own.key.chain && (write->own.key.pref == 20 || write->own.key.pref == 21);
}

static bool jumps_miss(const struct zevpn_dp_write *write)
{
	return jumps(write) && write->own.key.pref == 21;
}

static bool drops_behind(const struct zevpn_dp_write *write)
{
	return write->ifindex == PORT && write->op != ZEVPN_DP_VLANS &&
	       write->own.key.chain == ZEBRA_TC_CHAIN_DROP;
}

static void judge_miss(struct world *w, const struct zevpn_dp_write *write)
{
	if (write->op == ZEVPN_DP_PUT && jumps_miss(write) && w->miss != ZEBRA_TC_MISS_ROW_WANTED)
		redden(w, "a jump for flooded frames is put without the word of the kernel");
}

static void plant(struct zevpn_dp_plan *plan)
{
	const enum zevpn_dp_op op = fault == FAULT_JUMP_FIRST ? ZEVPN_DP_PUT : ZEVPN_DP_DELETE;
	unsigned int i;

	for (i = 0; i < darr_len(plan->writes); i++) {
		const struct zevpn_dp_write write = plan->writes[i];

		if (write.op != op)
			continue;
		if (fault == FAULT_NOT_DELETED && jumps_miss(&write)) {
			darr_remove(plan->writes, i);
			return;
		}
		if ((fault == FAULT_JUMP_FIRST && jumps(&write)) ||
		    (fault == FAULT_DROP_FIRST && drops_behind(&write))) {
			darr_remove(plan->writes, i);
			*darr_insert(plan->writes, 0) = write;
			return;
		}
	}
}

/* What goes out is on its way at once, in its order. */
static void send_plan(struct world *w)
{
	struct zevpn_dp_view view = view_of(w);
	struct zevpn_dp_send_next next;

	for (;;) {
		struct request r = {};

		request_port(w, &r);
		r.may_open = may_open(w, &r);
		zevpn_dp_sending_next(&w->sending, facts_of(w), 2, &next);
		if (next.what == ZEVPN_DP_SEND_ASK) {
			zevpn_dp_sending_ask(&w->sending, &view, w->now);
			if (fault != FAULT_NOT_ASKED)
				continue;
			for (unsigned int i = 0; i < darr_len(w->sending.unwanted); i++)
				w->sending.unwanted[i] = false;
			memset(w->sending.accepts, 0xff, sizeof(w->sending.accepts));
			continue;
		}
		r.ifindex = next.write.ifindex;
		r.write = next.write;
		r.part = next.what == ZEVPN_DP_SEND_PART;
		memcpy(r.vlans, next.part, sizeof(r.vlans));
		if (next.what == ZEVPN_DP_SEND_NONE)
			return;
		if (next.what == ZEVPN_DP_SEND_WRITE)
			judge_miss(w, &next.write);
		/* in the start a port that an earlier zebra had closed stays so */
		if (next.what == ZEVPN_DP_SEND_WRITE && next.write.op == ZEVPN_DP_PUT &&
		    next.write.ifindex == PORT && w->loop.start_over && !facts_of(w)->es_count)
			redden(w, "a filter goes out to a port that has left its segment");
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
		.record = ifindex ? record_of(w, ifindex) : 0,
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
		w->listed[i] = record_of(w, list[i]);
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

static bool port_looked(const struct world *w)
{
	const struct zevpn_dp_evidence_dev *dev = zevpn_dp_evidence_find(&w->evidence, PORT);

	return dev && dev->looked;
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
			if (a->op == ZEVPN_DP_PUT && b->op == a->op && drops_behind(a) && jumps(b))
				redden(w, "a jump is put in front of a drop");
			if (a->op == ZEVPN_DP_DELETE && b->op == a->op && drops_behind(b) &&
			    jumps(a))
				redden(w, "a drop is deleted in front of a jump");
		}
}

static void pass_end(struct world *w)
{
	struct zevpn_dp_loop_event event = { .kind = ZEVPN_DP_LOOP_DECIDED };
	struct zevpn_dp_view view;
	struct zevpn_dp_plan plan;
	bool port = false;

	if (w->locks && !w->unknown && zevpn_dp_was_closed(&w->evidence, PORT) &&
	    evpn_port_found_closed(&w->lock))
		w->changes++;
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
	if (fault == FAULT_NO_ANSWER && w->miss == ZEBRA_TC_MISS_ROW_KEPT)
		w->facts.miss = ZEBRA_TC_MISS_ROW_WANTED;
	zevpn_dp_decide(&plan, &view, w->now);
	plant(&plan);
	judge_plan(w, &plan);
	w->writes = darr_len(plan.writes) + darr_len(plan.needing);
	for (unsigned int i = 0; i < darr_len(plan.writes); i++) {
		const struct zevpn_dp_write *write = &plan.writes[i];
		struct zevpn_dp_evidence_event put = {
			.kind = ZEVPN_DP_EVIDENCE_PUT,
			.ifindex = write->ifindex,
			.record = record_of(w, write->ifindex),
			.own = &write->own,
		};
		struct zebra_tc_vlans_row row;
		struct zebra_tc_own accept;
		unsigned int next = 0;

		port |= write->ifindex == PORT;
		if (write->ifindex == PORT && !port_looked(w))
			redden(w, "a row is put at a port that no look has seen");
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
		.record = record_of(w, ifindex),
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
	/* in doubt it is that of now */
	const struct port *port = r->doubt ? &w->port : &r->port;
	uint32_t before = passing(w->devs, port);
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
		w->red_frames = passing(w->devs, port) & ~before & ~r->may_open;
	}
	if (!w->disturbed && !changed && w->red_frames && !w->red)
		redden(w, op == ZEVPN_DP_PUT ? "a put lets a frame begin to pass"
					     : "a delete lets a frame begin to pass");
	return error;
}

/* ---- zebra asks for the VLANs of the port ---- */

static void port_step(struct world *w, struct zevpn_port_event *event)
{
	const enum zevpn_rows_doubt before = zevpn_port_doubt(&w->part);
	struct zevpn_port_out out;

	out = zevpn_port_step(&w->part, event, w->port_loop.sent, w->now);
	if (!out.changed && zevpn_port_doubt(&w->part) == before)
		return;
	w->changes++;
	tell(w, ZEVPN_DP_LOOP_CHANGE);
}

/* The bond has a part as long as zebra has a segment for it. */
static void port_settle(struct world *w)
{
	bool wanted = w->wish.there && !w->unknown;

	if (wanted == !!w->part.id.attachment)
		return;
	if (wanted)
		zevpn_port_make(&w->part,
				&(struct zevpn_port_id){ .ifindex = PORT,
							 .incarnation = w->devs[PORT].record,
							 .attachment = w->attachments },
				w->now);
	else
		zevpn_port_end(&w->part);
}

/* The next question if it is due. INT64_MAX: something else has to come first */
static int64_t port_ask(struct world *w)
{
	struct zevpn_port_event asked = { .type = ZEVPN_PORT_EV_ASKED };
	const struct zevpn_port_part *const parts[] = { &w->part };
	struct request r = { .question = true, .attachment = w->part.id.attachment };
	struct zevpn_port_ask ask;

	zevpn_port_next(&w->port_loop, parts, w->part.id.attachment ? 1 : 0, w->now, &ask);
	if (!ask.count)
		return ask.at;
	zevpn_port_step(&w->part, &asked, w->now, w->now);
	zevpn_port_sent(&w->port_loop, w->now);
	darr_push(w->requests, r);
	return INT64_MAX;
}

/* What the bridge says of the port, as the kernel writes it. */
static void port_read(const struct port *port, struct zevpn_port_read *read)
{
	uint8_t bytes[NLMSG_LENGTH(sizeof(struct br_vlan_msg)) + VLANS * 24] = {};
	struct nlmsghdr *h = (struct nlmsghdr *)bytes;
	struct br_vlan_msg *bvm = NLMSG_DATA(h);

	h->nlmsg_len = NLMSG_LENGTH(sizeof(*bvm));
	h->nlmsg_type = RTM_NEWVLAN;
	bvm->family = AF_BRIDGE;
	bvm->ifindex = PORT;
	for (unsigned int vid = 0; vid <= vids[C]; vid++)
		for (unsigned int v = 0; v < VLANS; v++) {
			struct bridge_vlan_info info = { .vid = vid };
			struct rtattr *entry = (struct rtattr *)(bytes + h->nlmsg_len), *in;

			if (vids[v] != vid)
				continue;
			if (port->untagged >> v & 1)
				SET_FLAG(info.flags, BRIDGE_VLAN_INFO_UNTAGGED);
			if (port->pvid == v)
				SET_FLAG(info.flags, BRIDGE_VLAN_INFO_PVID);
			in = RTA_DATA(entry);
			in->rta_type = BRIDGE_VLANDB_ENTRY_INFO;
			in->rta_len = RTA_LENGTH(sizeof(info));
			memcpy(RTA_DATA(in), &info, sizeof(info));
			entry->rta_type = BRIDGE_VLANDB_ENTRY;
			entry->rta_len = RTA_LENGTH(RTA_ALIGN(in->rta_len));
			h->nlmsg_len += RTA_ALIGN(entry->rta_len);
		}
	read->ended = true;
	read->bad = zevpn_port_read(PORT, bytes, h->nlmsg_len, &read->facts);
	if (read->bad)
		check("the kernel's answer can be read", false);
}

static void question_runs(struct world *w, const struct request *r, bool reached, int error)
{
	const struct zevpn_port_id id = { .ifindex = PORT,
					  .incarnation = w->devs[PORT].record,
					  .attachment = r->attachment };
	struct zevpn_port_read reads[2] = { { .ended = true, .error = error },
					    { .ended = true, .error = error } };
	struct zevpn_port_verdict verdict;

	for (unsigned int i = 0; reached && !error && i < array_size(reads); i++)
		port_read(&w->port, &reads[i]);
	verdict = zevpn_port_pair(&reads[0], &reads[1]);
	w->answer = zevpn_port_result(reached, reached, &verdict, w->now);
	if (w->answer.type == ZEVPN_PORT_EV_TAKEN) {
		w->answer.facts = reads[0].facts;
		memset(&reads[0].facts, 0, sizeof(reads[0].facts));
	}
	w->answer_for = id;
	w->answered = true;
	zevpn_port_facts_free(&reads[0].facts);
	zevpn_port_facts_free(&reads[1].facts);
}

static void question_back(struct world *w)
{
	struct zevpn_port_event event = w->answer;

	w->answered = false;
	memset(&w->answer, 0, sizeof(w->answer));
	zevpn_port_back(&w->port_loop, 1000, w->now);
	if (zevpn_port_named(w->part.id.attachment ? &w->part : NULL, &w->answer_for))
		port_step(w, &event);
	zevpn_port_facts_free(&event.facts);
}

/* The bridge did something. Its message is there some steps later. */
static void port_changes(struct world *w)
{
	w->bell_in = 1 + w->records++ % 3 * 2;
}

static void port_bell(struct world *w)
{
	struct zevpn_port_event bell = { .type = ZEVPN_PORT_EV_BELL };

	if (w->part.id.attachment)
		port_step(w, &bell);
}

static void request_runs(struct world *w)
{
	struct request r = w->requests[0];
	enum becomes is = w->next;
	int error = is == REFUSED ? ENOSPC : is == ENDS_HALFWAY ? EIO : 0;

	darr_remove(w->requests, 0);
	if (r.question) {
		bool fails = w->question_fails;

		w->question_fails = false;
		question_runs(w, &r, is != UNQUEUED, fails ? ENODEV : 0);
		return;
	}
	w->next = RUNS;
	if (r.look) {
		look_runs(w, r.ifindex, r.ifindex == PORT && w->port_unseen ? EIO : error);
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
	int64_t due;

	w->now += 1000;
	if (w->bell_in && !--w->bell_in)
		port_bell(w);
	if (w->answered)
		question_back(w);
	due = port_ask(w);
	if (darr_len(w->requests)) {
		request_runs(w);
		return;
	}
	if (w->loop.phase != ZEVPN_DP_IDLE)
		redden(w, "the loop waits for nothing");
	/* a message or an answer on its way is there before a timer runs */
	if (w->bell_in || w->answered)
		return;
	if (due < w->loop.wake) {
		w->now = MAX(w->now, due);
		return;
	}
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
	UNTAGS,
	PVID_MOVES,
	OTHER_BRIDGE,
	RETURNS,
	QUESTION_FAILS,
	KERNEL_TELLS,
	KERNEL_TELLS_NOT,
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
	"another VLAN leaves untagged",
	"the PVID moves",
	"another bridge",
	"the segment leaves its bond and comes back",
	"the question for the VLANs fails",
	"the kernel was seen to tell of a flooded frame",
	"the kernel does not tell of a flooded frame",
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
	w->start = (struct zevpn_dp_start){ .overlay = true, .echoed = true, .queue_empty = true };
	for (ifindex_t i = BR; i <= DEVS; i++)
		if (w->devs[i].place == ZEBRA_TC_PLACE_CLSACT)
			evidence(w, ZEVPN_DP_EVIDENCE_LISTED, i);
	evidence(w, ZEVPN_DP_EVIDENCE_QDISCS_READ, 0);
	w->unknown = true;
	w->miss = ZEBRA_TC_MISS_ROW_KEPT;
	port_settle(w);
	memset(&w->port_loop, 0, sizeof(w->port_loop));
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
	zevpn_port_facts_free(&w->answer.facts);
	w->answered = false;
}

static void configured(struct world *w)
{
	w->unknown = false;
	port_settle(w);
	w->start.configured = true;
	w->changes++;
	tell(w, ZEVPN_DP_LOOP_CHANGE);
}

/* what is known of the kernel at first */
static enum zebra_tc_miss_row miss_from;

static void world_begin(struct world *w, enum happens from, bool per_vni)
{
	memset(w, 0, sizeof(*w));
	w->now = 1000 * SEC;
	w->wish = wishes[from];
	for (ifindex_t i = BR; i <= DEVS; i++)
		w->devs[i] = (struct hooks){ .record = i, .place = ZEBRA_TC_PLACE_NONE };
	w->records = DEVS;
	w->attachments = 1;
	w->port = port_at_first;
	w->devs[BR].kind = ZEVPN_DP_KIND_BRIDGE;
	w->devs[PORT].kind = ZEVPN_DP_KIND_BOND;
	w->devs[VX].kind = per_vni ? ZEVPN_DP_KIND_VXLAN_PER_VNI : ZEVPN_DP_KIND_VXLAN_SINGLE;
	zebra_begins(w);
	w->miss = miss_from;
	configured(w);
}

static void world_end(struct world *w)
{
	zebra_ends(w);
	for (ifindex_t i = BR; i <= DEVS; i++)
		darr_free(w->devs[i].filters);
	darr_free(w->requests);
	darr_free(w->tries);
	zevpn_port_end(&w->part);
}

/* The jump for flooded frames is there beside the one for broadcast, if the kernel tells of them. */
static void judge_miss_at_rest(struct world *w)
{
	bool jump = false, miss = false;

	for (unsigned int i = 0; i < darr_len(w->devs[PORT].filters); i++) {
		const struct zebra_tc_content *c = &w->devs[PORT].filters[i].content;

		jump |= c->match == ZEBRA_TC_MATCH_GROUP;
		miss |= c->match == ZEBRA_TC_MATCH_MISS;
	}
	if (miss && w->miss == ZEBRA_TC_MISS_ROW_GOES)
		redden(w, "at rest a jump for flooded frames is left");
	if (miss && !jump)
		redden(w, "at rest a jump for flooded frames is there alone");
	if (jump && !miss && w->miss == ZEBRA_TC_MISS_ROW_WANTED)
		redden(w, "at rest the jump for flooded frames is missing");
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
	if (passing(w->devs, &w->port) != wished(w, &w->port))
		redden(w, "at rest a frame is not where it is wished");
	if (w->writes)
		redden(w, "at rest zebra still writes");
	if (w->passes - passes > 60)
		redden(w, "the loop spins");
	judge_miss_at_rest(w);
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

	if (w->disturbed || w->bell_in || w->unknown || !w->wish.there || darr_len(w->requests))
		return;
	view = view_of(w);
	zevpn_dp_verdict(&verdict, &view, &w->es_fact, w->now);
	if (verdict.state == ZEVPN_DP_ENFORCED && passing(w->devs, &w->port) != wished(w, &w->port))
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

/* What was seen of the port ends, and the question that is out is of nobody. */
static void attached_anew(struct world *w)
{
	if (w->part.id.attachment)
		zevpn_port_end(&w->part);
	port_settle(w);
	w->changes++;
	tell(w, ZEVPN_DP_LOOP_CHANGE);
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
		port_settle(w);
		w->changes++;
		tell(w, ZEVPN_DP_LOOP_CHANGE);
		return;
	case UNTAGS:
		w->port.untagged ^= 1u << A;
		port_changes(w);
		return;
	case PVID_MOVES:
		w->port.pvid = w->port.pvid == NATIVE ? B : NATIVE;
		port_changes(w);
		return;
	case OTHER_BRIDGE:
		w->port = (struct port){ .untagged = 1u << A, .pvid = A };
		w->attachments++;
		attached_anew(w);
		return;
	case RETURNS:
		attached_anew(w);
		return;
	case QUESTION_FAILS:
		w->question_fails = true;
		return;
	case KERNEL_TELLS:
	case KERNEL_TELLS_NOT:
		w->miss = what == KERNEL_TELLS ? ZEBRA_TC_MISS_ROW_WANTED : ZEBRA_TC_MISS_ROW_GOES;
		tell(w, ZEVPN_DP_LOOP_BELL);
		return;
	case REPLACED:
		w->attachments++;
		w->port = port_at_first;
		evidence(w, ZEVPN_DP_EVIDENCE_ENDED, PORT);
		w->devs[PORT].record = ++w->records;
		w->devs[PORT].place = ZEBRA_TC_PLACE_NONE;
		darr_reset(w->devs[PORT].filters);
		w->disturbed = true;
		attached_anew(w);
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
/* a red run is what is looked for */
static bool quiet;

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
	if (w.red && !quiet)
		printf("  %s: %s, %u steps, %s%s: %s\n", happens_names[from], happens_names[first],
		       between, happens_names[second], per_vni ? ", a device for one VNI" : "",
		       w.red);
	if (w.red && !quiet && w.red_frames)
		printf("    frames %05x, preference %u of chain %u, VLAN %u\n", w.red_frames,
		       w.red_own.key.pref, w.red_own.key.chain, w.red_own.content.vid);
	world_end(&w);
	return !w.red;
}

/* The steps between two things: each of the first passes, then some. */
static unsigned int stride = 9;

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

/* The first, a middle and the last word of a set: a part of the steps between two things. */
/* The same where the kernel was tested before: the jump is there from the first pass on. */
static bool kernel_told(void)
{
	bool ok;

	miss_from = ZEBRA_TC_MISS_ROW_WANTED;
	ok = every_two(SPLITS) & every_two(NOT_FORWARDER);
	miss_from = ZEBRA_TC_MISS_ROW_GOES;
	ok &= every_two(NOT_FORWARDER);
	miss_from = ZEBRA_TC_MISS_ROW_KEPT;
	return ok;
}

/* Each of them is found by some run. */
static bool every_fault(void)
{
	static const enum happens firsts[] = { KERNEL_TELLS,	 KERNEL_TELLS_NOT, GOES,  SPLITS,
					       SPLITS_OTHERWISE, NOT_FORWARDER,	   CLOSES };
	bool ok = true;

	quiet = true;
	for (enum fault one = FAULT_NONE; one < FAULTS; one++) {
		bool found = false;

		fault = one;
		for (unsigned int told = 0; told < 2; told++)
			for (unsigned int i = 0; i < array_size(firsts); i++)
				for (unsigned int j = 0; j < array_size(firsts); j++)
					for (unsigned int b = 0; b < 40 && !found; b++) {
						miss_from = told ? ZEBRA_TC_MISS_ROW_WANTED
								 : ZEBRA_TC_MISS_ROW_KEPT;
						found = !run(SPLITS, firsts[i], firsts[j], b,
							     false);
					}
		if (found == (one != FAULT_NONE))
			continue;
		printf("  fault %u is %s\n", one,
		       found ? "found, and none was planted" : "not found");
		ok = false;
	}
	fault = FAULT_NONE;
	miss_from = ZEBRA_TC_MISS_ROW_KEPT;
	quiet = false;
	return ok;
}

static bool words_far_apart(void)
{
	const unsigned int whole = stride;
	bool ok;

	vids = vids_far;
	stride = 4 * whole;
	ok = every_two(OPENS);
	ok = every_two(SPLITS) && ok;
	stride = whole;
	vids = vids_near;
	return ok;
}

/* The bridge changes the VLANs of the port while zebra asks for them, at each step. */
static bool while_asked(void)
{
	unsigned int red = 0;

	for (enum happens first = UNTAGS; first < HAPPENS; first++)
		for (enum happens second = UNTAGS; second < HAPPENS; second++)
			for (unsigned int between = 0; between < 25; between++)
				if (red < 5)
					red += !run(OPENS, first, second, between, false);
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

/*
 * zebra begins anew, its segment is all-active and the port still closed. The port
 * is seen after some seconds: until then the looks fail, or the bond is not there
 * for zebra. The start ends meanwhile, or not.
 */
static bool closed_by_another(enum happens from, enum happens to, bool unheard, unsigned int secs)
{
	uint32_t before;
	struct world w;
	int64_t until;

	runs++;
	world_begin(&w, from, false);
	for (unsigned int i = 0; i < 60 && !w.red; i++)
		world_step(&w);
	before = passing(w.devs, &w.port);
	zebra_ends(&w);
	w.wish = wishes[to];
	w.locks = true;
	evpn_port_attach(&w.lock, EVPN_ES_ENTRY_ALL_ACTIVE);
	w.port_unheard = unheard;
	w.port_unseen = !unheard;
	zebra_begins(&w);
	if (unheard) {
		w.start.configured = true;
		tell(&w, ZEVPN_DP_LOOP_CHANGE);
	} else {
		configured(&w);
	}
	until = w.now + secs * SEC;
	for (unsigned int part = 0; part < 2; part++) {
		while (!w.red && w.now < until) {
			world_step(&w);
			if (passing(w.devs, &w.port) & ~before)
				redden(&w, "a port that was closed opens before bgpd frees it");
		}
		if (part)
			break;
		w.port_unheard = w.port_unseen = false;
		if (unheard)
			configured(&w);
		until = w.now + 100 * SEC;
	}
	if (!w.red && !w.lock.locked)
		redden(&w, "the port is not locked");
	evpn_port_hear(&w.lock, EVPN_ES_ENTRY_ALL_ACTIVE, EVPN_PORT_FREE, true);
	w.changes++;
	tell(&w, ZEVPN_DP_LOOP_CHANGE);
	settles(&w);
	if (w.red)
		printf("  %s, then %s, %s for %u s, the start %s over: %s\n", happens_names[from],
		       happens_names[to], unheard ? "unheard" : "unseen", secs,
		       w.loop.start_over ? "is" : "is not", w.red);
	world_end(&w);
	return !w.red;
}

static bool closed_before(bool unheard)
{
	static const enum happens froms[] = { OPENS, CLOSES, NO_VLAN };
	static const enum happens tos[] = { SPLITS, SPLITS_OTHERWISE, NOT_FORWARDER, FORWARDER };
	/* the start takes 60 s at most */
	static const unsigned int secs[] = { 0, 1, 2, 5, 30, 59, 61, 70, 300 };
	unsigned int red = 0;

	for (unsigned int i = 0; i < array_size(froms); i++)
		for (unsigned int j = 0; j < array_size(tos); j++)
			for (unsigned int k = 0; k < array_size(secs) && red < 5; k++)
				red += !closed_by_another(froms[i], tos[j], unheard, secs[k]);
	return !red;
}

/*
 * The same with a second thing behind it, before the port is seen or after: the bond is
 * another one, with no row of anybody, or the port gets another segment. The segment is
 * all-active, or it closes the port first and the other one is all-active.
 */
static bool closed_and_then(enum happens to, bool other_device, bool closes_first,
			    unsigned int then, unsigned int secs)
{
	uint32_t before;
	struct world w;
	int64_t begun;
	bool done = false, seen = false;

	runs++;
	world_begin(&w, OPENS, false);
	for (unsigned int i = 0; i < 60 && !w.red; i++)
		world_step(&w);
	before = passing(w.devs, &w.port);
	zebra_ends(&w);
	w.wish = wishes[closes_first ? CLOSES : to];
	w.locks = !closes_first;
	evpn_port_attach(&w.lock, EVPN_ES_ENTRY_ALL_ACTIVE);
	w.port_unseen = true;
	zebra_begins(&w);
	configured(&w);
	begun = w.now;
	while (!w.red && w.now < begun + (int64_t)(MAX(then, secs) + 100) * SEC) {
		if (!done && w.now >= begun + (int64_t)then * SEC) {
			done = true;
			w.wish = wishes[to];
			w.locks = true;
			evpn_port_attach(&w.lock, EVPN_ES_ENTRY_ALL_ACTIVE);
			w.attachments++;
			if (other_device)
				happen(&w, REPLACED);
			else
				attached_anew(&w);
		}
		if (!seen && w.now >= begun + (int64_t)secs * SEC) {
			seen = true;
			w.port_unseen = false;
		}
		world_step(&w);
		if (!other_device && !closes_first && passing(w.devs, &w.port) & ~before)
			redden(&w, "a port that was closed opens before bgpd frees it");
	}
	if (!w.red && other_device && w.lock.locked)
		redden(&w, "a device without a row of an earlier zebra is locked");
	if (!w.red && !other_device && !w.lock.locked)
		redden(&w, "the port is not locked");
	if (w.red)
		printf("red|%s|%s|%s|behind %u s, seen behind %u s|%s\n",
		       closes_first ? "closed by its first segment" : "all-active",
		       other_device ? "another device" : "another segment", happens_names[to],
		       then, secs, w.red);
	world_end(&w);
	return !w.red;
}

static bool closed_and_then_all(void)
{
	static const enum happens tos[] = { SPLITS, SPLITS_OTHERWISE, NOT_FORWARDER, FORWARDER };
	static const unsigned int secs[] = { 0, 1, 2, 5, 30, 61, 70 };
	bool ok = true;

	for (unsigned int i = 0; i < 4 * array_size(tos); i++)
		for (unsigned int j = 0; j < array_size(secs); j++)
			for (unsigned int k = 0; k < array_size(secs); k++)
				ok &= closed_and_then(tos[i / 4], i & 1, i & 2, secs[j], secs[k]);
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

static bool opens(void)
{
	return every_two(OPENS);
}

static bool no_vlan(void)
{
	return every_two(NO_VLAN);
}

static bool splits(void)
{
	return every_two(SPLITS);
}

static bool not_forwarder(void)
{
	return every_two(NOT_FORWARDER);
}

static bool closed_before_late(void)
{
	return closed_before(false);
}

static bool closed_before_unheard(void)
{
	return closed_before(true);
}

static bool rival_drop(void)
{
	return rival_for_ever(OPENS, RIVAL_DELETES_DROP);
}

static bool rival_clsact(void)
{
	return rival_for_ever(OPENS, RIVAL_CLSACT);
}

static bool rival_clsact_all_active(void)
{
	return rival_for_ever(SPLITS_OTHERWISE, RIVAL_CLSACT);
}

static const struct {
	const char *name;
	bool (*holds)(void);
} checks[] = {
	{ "closed with some open VLANs, every two things", opens },
	{ "closed as a whole, every two things", no_vlan },
	{ "all-active with answers that differ, every two things", splits },
	{ "all-active and not the forwarder, every two things", not_forwarder },
	{ "a kernel that was tested before, every two things", kernel_told },
	{ "each planted fault is found", every_fault },
	{ "VLANs 1, 2000 and 4094, every two things", words_far_apart },
	{ "the VLANs of the port change while zebra asks for them", while_asked },
	{ "closed beside a device for one VNI", per_vni },
	{ "an earlier zebra had closed the port, its first look is late", closed_before_late },
	{ "an earlier zebra had closed the port, its bond is heard of late",
	  closed_before_unheard },
	{ "an earlier zebra had closed the port, then another device or segment",
	  closed_and_then_all },
	{ "somebody deletes a drop again and again", rival_drop },
	{ "somebody deletes the clsact again and again", rival_clsact },
	{ "somebody deletes the clsact of an all-active port", rival_clsact_all_active },
};

static bool check_holds(unsigned int i)
{
	const bool holds = checks[i].holds();

	printf("%lu runs: %s\n", runs, checks[i].name);
	return holds;
}

int main(int argc, char **argv)
{
	bool right[array_size(checks)];

	/* "wide": each step between each two things, minutes */
	if (argc > 1 && !strcmp(argv[1], "wide"))
		stride = 1;
	/* minutes one behind the other */
	each_in_a_child(array_size(checks), 4, check_holds, right);
	for (unsigned int i = 0; i < array_size(checks); i++)
		check(checks[i].name, right[i]);
	return failed;
}
