// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 *
 * The association of a BGP instance with zebra, its lifetime id and its
 * requests (bgpd/bgp_zebra_assoc.h).
 */
#include <zebra.h>

#include "lib/jhash.h"
#include "lib/memory.h"
#include "lib/zclient.h"

#include "bgpd/bgp_memory.h"
#include "bgpd/bgp_zebra_assoc.h"

DEFINE_MTYPE_STATIC(BGPD, BGP_NHT_REQUEST, "BGP next hop request to zebra");

static int request_cmp(const struct bgp_nht_request *a, const struct bgp_nht_request *b)
{
	int cmp = prefix_cmp(&a->question.prefix, &b->question.prefix);

	if (cmp)
		return cmp;
	cmp = numcmp(a->question.connected, b->question.connected);
	if (cmp)
		return cmp;
	return numcmp(a->question.resolve_via_default, b->question.resolve_via_default);
}

DECLARE_RBTREE_UNIQ(bgp_nht_requests, struct bgp_nht_request, item, request_cmp);

static int ids_cmp(const struct bgp_zebra_assoc *a, const struct bgp_zebra_assoc *b)
{
	return numcmp(a->id, b->id);
}

static uint32_t ids_hash(const struct bgp_zebra_assoc *a)
{
	return jhash_2words((uint32_t)a->id, (uint32_t)(a->id >> 32), 0x5a55);
}

DECLARE_HASH(bgp_zebra_assoc_ids, struct bgp_zebra_assoc, ids_item, ids_cmp, ids_hash);

/* the process-wide id counter and the index of the living ids */
static uint64_t next_id = 1;
static struct bgp_zebra_assoc_ids_head living_ids = INIT_HASH(living_ids);

enum bgp_zebra_assoc_decision bgp_zebra_assoc_decide(const struct bgp_zebra_assoc_at *at,
						     enum bgp_zebra_assoc_event ev,
						     const struct bgp_zebra_assoc_ctx *ctx)
{
	bool living = at->state == BGP_ZEBRA_ASSOC_LIVING;

	if (at->state > BGP_ZEBRA_ASSOC_ENDED || ev >= BGP_ZA_EVENT_MAX)
		return BGP_ZA_ERROR;

	/* an association lives only on an id zebra knows, and only its requests are sent */
	if (living ? !ctx->known : at->sent)
		return BGP_ZA_ERROR;

	switch (ev) {
	case BGP_ZA_OPEN:
		if (at->state == BGP_ZEBRA_ASSOC_ENDED || (living && !ctx->same_record))
			return BGP_ZA_ERROR;
		return BGP_ZA_NOTHING;
	case BGP_ZA_HOLD:
		return at->holders == UINT32_MAX ? BGP_ZA_ERROR : BGP_ZA_NOTHING;
	case BGP_ZA_REGISTER:
		return living ? BGP_ZA_SEND : BGP_ZA_REFUSE;
	case BGP_ZA_RELEASE:
		if (at->holders == 0)
			return BGP_ZA_ERROR;
		return at->holders == 1 && at->sent ? BGP_ZA_SEND : BGP_ZA_NOTHING;
	case BGP_ZA_UNREGISTER:
		if (at->holders)
			return BGP_ZA_ERROR;
		return living ? BGP_ZA_SEND : BGP_ZA_REFUSE;
	case BGP_ZA_ID_CHANGE:
	case BGP_ZA_INSTANCE_END:
		/* the cancellation of a sent request, under the id that names the instance */
		return at->sent && ctx->named ? BGP_ZA_SEND : BGP_ZA_NOTHING;
	case BGP_ZA_CONN_DOWN:
	case BGP_ZA_CONN_UP:
	case BGP_ZA_EVENT_MAX:
		break;
	}
	return BGP_ZA_NOTHING;
}

/* the association ends in the state to: the id, and sent on its requests */
static void step_end(struct bgp_zebra_assoc_step *step, enum bgp_zebra_assoc_state to)
{
	step->id_ended = step->next.state == BGP_ZEBRA_ASSOC_LIVING;
	step->next.state = to;
	step->next.sent = false;
}

struct bgp_zebra_assoc_step bgp_zebra_assoc_commit(const struct bgp_zebra_assoc_at *at,
						   enum bgp_zebra_assoc_event ev,
						   const struct bgp_zebra_assoc_ctx *ctx,
						   enum bgp_zebra_assoc_result result)
{
	struct bgp_zebra_assoc_step step = { .next = *at };
	enum bgp_zebra_assoc_decision d = bgp_zebra_assoc_decide(at, ev, ctx);
	bool sent;

	if (d == BGP_ZA_ERROR || result >= BGP_ZA_RESULT_MAX) {
		step.error = true;
		return step;
	}
	/* a result follows its decision: a send's outcome only after SEND */
	if ((d == BGP_ZA_SEND) != (result != BGP_ZA_NOT_SENT)) {
		step.error = true;
		return step;
	}
	sent = result == BGP_ZA_OK || result == BGP_ZA_BUFFERED;

	switch (ev) {
	case BGP_ZA_OPEN:
		if (at->state == BGP_ZEBRA_ASSOC_NONE && ctx->connected && ctx->known) {
			step.next.state = BGP_ZEBRA_ASSOC_LIVING;
			step.id_opened = true;
		}
		break;
	case BGP_ZA_HOLD:
		step.next.holders++;
		break;
	case BGP_ZA_REGISTER:
		if (sent)
			step.next.sent = true;
		break;
	case BGP_ZA_RELEASE:
		step.next.holders--;
		if (step.next.holders == 0)
			step.next.sent = false;
		break;
	case BGP_ZA_UNREGISTER:
		if (sent)
			step.next.sent = false;
		break;
	case BGP_ZA_ID_CHANGE:
	case BGP_ZA_CONN_DOWN:
	case BGP_ZA_CONN_UP:
		if (at->state == BGP_ZEBRA_ASSOC_LIVING)
			step_end(&step, BGP_ZEBRA_ASSOC_NONE);
		break;
	case BGP_ZA_INSTANCE_END:
		step_end(&step, BGP_ZEBRA_ASSOC_ENDED);
		break;
	case BGP_ZA_EVENT_MAX:
		step.error = true;
		break;
	}
	return step;
}

bool bgp_nht_answer_check(uint64_t id, bool living)
{
	return id == 0 || living;
}

bool bgp_nht_question(const struct bgp_nht_entry_facts *facts, const struct prefix *p,
		      struct bgp_nht_question *q)
{
	if (facts->scoped || (facts->unspecified && !facts->import))
		return false;
	memset(q, 0, sizeof(*q));
	prefix_copy(&q->prefix, p);
	apply_mask(&q->prefix);
	q->connected = facts->connected;
	q->resolve_via_default = facts->exact;
	return true;
}

bool bgp_nht_answer_takes(const struct bgp_nht_taker *taker, uint32_t answer_color)
{
	/* a gateway address is never tracked for a network */
	if (!taker->same_question || (taker->import && taker->gateway))
		return false;
	if (taker->color == answer_color)
		return true;
	return answer_color == 0 && !taker->import;
}

struct bgp_nht_ask bgp_nht_ask_step(enum bgp_nht_holds holds, bool has_question, bool tracked_here,
				    bool marked)
{
	struct bgp_nht_ask ask = { .marked = marked };

	if (marked) {
		if (has_question)
			ask.error = holds != BGP_NHT_HOLDS_ITS_QUESTION;
		else
			ask.error = holds != BGP_NHT_HOLDS_NOTHING || !tracked_here;
		return ask;
	}
	if (has_question) {
		ask.hold = holds != BGP_NHT_HOLDS_ITS_QUESTION;
		ask.send_register = true;
		ask.release = holds == BGP_NHT_HOLDS_ANOTHER;
		return ask;
	}
	/* no question: nothing held is its own */
	if (holds != BGP_NHT_HOLDS_NOTHING)
		ask.release = true;
	else
		ask.track_here = tracked_here;
	return ask;
}

bool bgp_nht_ask_marks(const struct bgp_nht_ask *ask, enum bgp_zebra_assoc_result result)
{
	if (ask->marked || ask->track_here)
		return true;
	return ask->send_register && (result == BGP_ZA_OK || result == BGP_ZA_BUFFERED);
}

void bgp_zebra_assoc_init(struct bgp_zebra_assoc *a)
{
	memset(a, 0, sizeof(*a));
	a->state = BGP_ZEBRA_ASSOC_NONE;
	a->vrf_id = VRF_UNKNOWN;
	bgp_nht_requests_init(&a->requests);
}

void bgp_zebra_assoc_fini(struct bgp_zebra_assoc *a)
{
	assert(a->state != BGP_ZEBRA_ASSOC_LIVING);
	assert(bgp_nht_requests_count(&a->requests) == 0);
	bgp_nht_requests_fini(&a->requests);
}

/* the table's key of a question: its prefix with zebra's mask */
static void key_of(struct bgp_nht_request *key, const struct bgp_nht_question *q)
{
	key->question = *q;
	apply_mask(&key->question.prefix);
}

const struct bgp_nht_request *bgp_zebra_assoc_request(const struct bgp_zebra_assoc *a,
						      const struct bgp_nht_question *q)
{
	struct bgp_nht_request key = {};

	key_of(&key, q);
	return bgp_nht_requests_const_find(&a->requests, &key);
}

void bgp_zebra_assoc_requests_each(const struct bgp_zebra_assoc *a,
				   void (*fn)(const struct bgp_nht_request *request, void *arg),
				   void *arg)
{
	const struct bgp_nht_request *request;

	frr_each (bgp_nht_requests_const, &a->requests, request)
		fn(request, arg);
}

size_t bgp_zebra_assoc_sent_size(const struct bgp_zebra_assoc *a)
{
	const struct bgp_nht_request *request;
	size_t n = 0;

	frr_each (bgp_nht_requests_const, &a->requests, request)
		n += request->sent;
	return n;
}

static struct bgp_zebra_assoc_at at_request(const struct bgp_zebra_assoc *a,
					    const struct bgp_nht_request *request)
{
	struct bgp_zebra_assoc_at at = { .state = a->state };

	if (request) {
		at.holders = request->holders;
		at.sent = request->sent;
	}
	return at;
}

struct bgp_zebra_assoc_at bgp_zebra_assoc_at(const struct bgp_zebra_assoc *a,
					     const struct bgp_nht_question *q)
{
	return at_request(a, q ? bgp_zebra_assoc_request(a, q) : NULL);
}

/* these events are about one request */
static bool question_missing(enum bgp_zebra_assoc_event ev, const struct bgp_nht_question *q)
{
	return !q && (ev == BGP_ZA_HOLD || ev == BGP_ZA_REGISTER || ev == BGP_ZA_RELEASE ||
		      ev == BGP_ZA_UNREGISTER);
}

enum bgp_zebra_assoc_decision bgp_zebra_assoc_decide_question(const struct bgp_zebra_assoc *a,
							      enum bgp_zebra_assoc_event ev,
							      const struct bgp_nht_question *q,
							      const struct bgp_zebra_assoc_ctx *ctx)
{
	struct bgp_zebra_assoc_at at;

	if (question_missing(ev, q))
		return BGP_ZA_ERROR;
	at = bgp_zebra_assoc_at(a, q);
	return bgp_zebra_assoc_decide(&at, ev, ctx);
}

/* the request of q as at says, in the table while it has a holder or is sent */
static struct bgp_nht_request *request_write(struct bgp_zebra_assoc *a,
					     const struct bgp_nht_question *q,
					     const struct bgp_zebra_assoc_at *at)
{
	struct bgp_nht_request key = {}, *request;

	key_of(&key, q);
	request = bgp_nht_requests_find(&a->requests, &key);
	if (at->holders == 0 && !at->sent) {
		if (request) {
			bgp_nht_requests_del(&a->requests, request);
			XFREE(MTYPE_BGP_NHT_REQUEST, request);
		}
		return NULL;
	}
	if (!request) {
		request = XCALLOC(MTYPE_BGP_NHT_REQUEST, sizeof(*request));
		request->question = key.question;
		bgp_nht_requests_add(&a->requests, request);
	}
	request->holders = at->holders;
	request->sent = at->sent;
	return request;
}

/* the end of the id: no request is sent, one without a holder goes */
static void requests_unsent(struct bgp_zebra_assoc *a)
{
	struct bgp_nht_request *request;

	frr_each_safe (bgp_nht_requests, &a->requests, request) {
		request->sent = false;
		if (request->holders)
			continue;
		bgp_nht_requests_del(&a->requests, request);
		XFREE(MTYPE_BGP_NHT_REQUEST, request);
	}
}

struct bgp_nht_request *bgp_zebra_assoc_commit_question(struct bgp_zebra_assoc *a,
							enum bgp_zebra_assoc_event ev,
							const struct bgp_nht_question *q,
							const struct bgp_zebra_assoc_ctx *ctx,
							enum bgp_zebra_assoc_result result,
							vrf_id_t vrf_id, uint32_t conn)
{
	struct bgp_zebra_assoc_at at;
	struct bgp_zebra_assoc_step step;

	assert(!question_missing(ev, q));
	at = bgp_zebra_assoc_at(a, q);
	step = bgp_zebra_assoc_commit(&at, ev, ctx, result);
	assert(!step.error);

	if (step.id_ended) {
		requests_unsent(a);
		bgp_zebra_assoc_ids_del(&living_ids, a);
		a->id = 0;
		a->vrf_id = VRF_UNKNOWN;
		a->conn = 0;
	}

	if (step.id_opened) {
		/* an id never returns */
		assert(next_id != UINT64_MAX);
		a->id = next_id++;
		a->vrf_id = vrf_id;
		a->conn = conn;
		bgp_zebra_assoc_ids_add(&living_ids, a);
	}

	a->state = step.next.state;
	return q ? request_write(a, q, &step.next) : NULL;
}

void bgp_zebra_assoc_msg_question(const struct bgp_zebra_assoc *a, enum bgp_zebra_assoc_event ev,
				  const struct bgp_nht_question *q, struct bgp_zebra_assoc_msg *msg)
{
	memset(msg, 0, sizeof(*msg));
	msg->command = ev == BGP_ZA_REGISTER ? ZEBRA_NEXTHOP_REGISTER : ZEBRA_NEXTHOP_UNREGISTER;
	msg->vrf_id = a->vrf_id;
	msg->id = a->id;
	prefix_copy(&msg->prefix, &q->prefix);
	msg->connected = q->connected;
	msg->resolve_via_default = q->resolve_via_default;
}

/* the question of a caller that registers without holding */
static const struct bgp_nht_question *by_prefix(struct bgp_nht_question *q, const struct prefix *p)
{
	if (!p)
		return NULL;
	memset(q, 0, sizeof(*q));
	prefix_copy(&q->prefix, p);
	return q;
}

bool bgp_zebra_assoc_sent_has(const struct bgp_zebra_assoc *a, const struct prefix *p)
{
	struct bgp_nht_question q;
	const struct bgp_nht_request *request = bgp_zebra_assoc_request(a, by_prefix(&q, p));

	return request && request->sent;
}

enum bgp_zebra_assoc_decision bgp_zebra_assoc_decide_on(const struct bgp_zebra_assoc *a,
							enum bgp_zebra_assoc_event ev,
							const struct prefix *p,
							const struct bgp_zebra_assoc_ctx *ctx)
{
	struct bgp_nht_question q;

	return bgp_zebra_assoc_decide_question(a, ev, by_prefix(&q, p), ctx);
}

void bgp_zebra_assoc_commit_on(struct bgp_zebra_assoc *a, enum bgp_zebra_assoc_event ev,
			       const struct prefix *p, const struct bgp_zebra_assoc_ctx *ctx,
			       enum bgp_zebra_assoc_result result, vrf_id_t vrf_id, uint32_t conn)
{
	struct bgp_nht_question q;

	bgp_zebra_assoc_commit_question(a, ev, by_prefix(&q, p), ctx, result, vrf_id, conn);
}

void bgp_zebra_assoc_msg(const struct bgp_zebra_assoc *a, enum bgp_zebra_assoc_event ev,
			 const struct prefix *p, bool connected, bool resolve_via_default,
			 struct bgp_zebra_assoc_msg *msg)
{
	struct bgp_nht_question q;

	bgp_zebra_assoc_msg_question(a, ev, by_prefix(&q, p), msg);
	if (ev == BGP_ZA_REGISTER) {
		msg->connected = connected;
		msg->resolve_via_default = resolve_via_default;
	}
}

bool bgp_zebra_assoc_living(uint64_t id)
{
	struct bgp_zebra_assoc key = { .id = id };

	return id != 0 && bgp_zebra_assoc_ids_find(&living_ids, &key) != NULL;
}

void bgp_zebra_assoc_cancel(struct bgp_zebra_assoc *a, enum bgp_zebra_assoc_event ev,
			    const struct bgp_zebra_assoc_ctx *ctx, bgp_zebra_assoc_send_fn send,
			    void *arg)
{
	struct bgp_nht_request *request;
	struct bgp_zebra_assoc_msg msg;
	struct bgp_nht_question last;
	bool any = false;
	enum bgp_zebra_assoc_result result = BGP_ZA_NOT_SENT;

	assert(ev == BGP_ZA_ID_CHANGE || ev == BGP_ZA_INSTANCE_END);

	/* the requests and the record stay as they are until the last send */
	frr_each (bgp_nht_requests, &a->requests, request) {
		if (bgp_zebra_assoc_decide_question(a, ev, &request->question, ctx) != BGP_ZA_SEND)
			continue;
		bgp_zebra_assoc_msg_question(a, ev, &request->question, &msg);
		result = send(&msg, arg);
		last = request->question;
		any = true;
		if (result == BGP_ZA_FAILED)
			break;
	}

	bgp_zebra_assoc_commit_question(a, ev, any ? &last : NULL, ctx, result, VRF_UNKNOWN, 0);
}
