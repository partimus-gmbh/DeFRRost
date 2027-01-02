// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 *
 * The association of a BGP instance with zebra, its lifetime id and its
 * sent set (bgpd/bgp_zebra_assoc.h).
 */
#include <zebra.h>

#include "lib/jhash.h"
#include "lib/memory.h"
#include "lib/zclient.h"

#include "bgpd/bgp_memory.h"
#include "bgpd/bgp_zebra_assoc.h"

DEFINE_MTYPE_STATIC(BGPD, BGP_ZEBRA_ASSOC_PREFIX, "BGP zebra association prefix");

struct bgp_zebra_assoc_prefix {
	struct bgp_zebra_assoc_sent_item item;
	struct prefix p;
};

static int sent_cmp(const struct bgp_zebra_assoc_prefix *a, const struct bgp_zebra_assoc_prefix *b)
{
	return prefix_cmp(&a->p, &b->p);
}

DECLARE_RBTREE_UNIQ(bgp_zebra_assoc_sent, struct bgp_zebra_assoc_prefix, item, sent_cmp);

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

static bool at_living(enum bgp_zebra_assoc_at at)
{
	return at == BGP_ZA_LIVING_OUT || at == BGP_ZA_LIVING_IN;
}

enum bgp_zebra_assoc_decision bgp_zebra_assoc_decide(enum bgp_zebra_assoc_at at,
						     enum bgp_zebra_assoc_event ev,
						     const struct bgp_zebra_assoc_ctx *ctx)
{
	if (at >= BGP_ZA_AT_MAX || ev >= BGP_ZA_EVENT_MAX)
		return BGP_ZA_ERROR;

	/* an association lives only on an id zebra knows */
	if (at_living(at) && !ctx->known)
		return BGP_ZA_ERROR;

	switch (ev) {
	case BGP_ZA_OPEN:
		if (at == BGP_ZA_ENDED)
			return BGP_ZA_ERROR;
		if (at_living(at) && !ctx->same_record)
			return BGP_ZA_ERROR;
		return BGP_ZA_NOTHING;
	case BGP_ZA_REGISTER:
	case BGP_ZA_UNREGISTER:
		return at_living(at) ? BGP_ZA_SEND : BGP_ZA_REFUSE;
	case BGP_ZA_ID_CHANGE:
	case BGP_ZA_INSTANCE_END:
		/* the cancellation of a prefix in the set, under the id that names the instance */
		return at == BGP_ZA_LIVING_IN && ctx->named ? BGP_ZA_SEND : BGP_ZA_NOTHING;
	case BGP_ZA_CONN_DOWN:
	case BGP_ZA_CONN_UP:
	case BGP_ZA_EVENT_MAX:
		break;
	}
	return BGP_ZA_NOTHING;
}

struct bgp_zebra_assoc_step bgp_zebra_assoc_commit(enum bgp_zebra_assoc_at at,
						   enum bgp_zebra_assoc_event ev,
						   const struct bgp_zebra_assoc_ctx *ctx,
						   enum bgp_zebra_assoc_result result)
{
	struct bgp_zebra_assoc_step step = { .next = at, .set = BGP_ZA_SET_KEEP };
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
		if (at == BGP_ZA_NONE && ctx->connected && ctx->known) {
			step.next = BGP_ZA_LIVING_OUT;
			step.id_opened = true;
		}
		break;
	case BGP_ZA_REGISTER:
		if (d == BGP_ZA_SEND && sent) {
			step.next = BGP_ZA_LIVING_IN;
			step.set = BGP_ZA_SET_ADD;
		}
		break;
	case BGP_ZA_UNREGISTER:
		if (d == BGP_ZA_SEND && sent) {
			step.next = BGP_ZA_LIVING_OUT;
			step.set = BGP_ZA_SET_REMOVE;
		}
		break;
	case BGP_ZA_ID_CHANGE:
	case BGP_ZA_CONN_DOWN:
	case BGP_ZA_CONN_UP:
		if (at_living(at)) {
			step.next = BGP_ZA_NONE;
			step.id_ended = true;
			step.set = BGP_ZA_SET_EMPTY;
		}
		break;
	case BGP_ZA_INSTANCE_END:
		if (at_living(at)) {
			step.id_ended = true;
			step.set = BGP_ZA_SET_EMPTY;
		}
		step.next = BGP_ZA_ENDED;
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

void bgp_zebra_assoc_init(struct bgp_zebra_assoc *a)
{
	memset(a, 0, sizeof(*a));
	a->state = BGP_ZEBRA_ASSOC_NONE;
	a->vrf_id = VRF_UNKNOWN;
	bgp_zebra_assoc_sent_init(&a->sent);
}

static void sent_empty(struct bgp_zebra_assoc *a)
{
	struct bgp_zebra_assoc_prefix *item;

	while ((item = bgp_zebra_assoc_sent_pop(&a->sent)))
		XFREE(MTYPE_BGP_ZEBRA_ASSOC_PREFIX, item);
}

void bgp_zebra_assoc_fini(struct bgp_zebra_assoc *a)
{
	assert(a->state != BGP_ZEBRA_ASSOC_LIVING);
	sent_empty(a);
	bgp_zebra_assoc_sent_fini(&a->sent);
}

static void masked(struct prefix *out, const struct prefix *p)
{
	prefix_copy(out, p);
	apply_mask(out);
}

bool bgp_zebra_assoc_sent_has(const struct bgp_zebra_assoc *a, const struct prefix *p)
{
	struct bgp_zebra_assoc_prefix key = {};

	masked(&key.p, p);
	return bgp_zebra_assoc_sent_const_find(&a->sent, &key) != NULL;
}

size_t bgp_zebra_assoc_sent_size(const struct bgp_zebra_assoc *a)
{
	return bgp_zebra_assoc_sent_count(&a->sent);
}

enum bgp_zebra_assoc_at bgp_zebra_assoc_at(const struct bgp_zebra_assoc *a, const struct prefix *p)
{
	switch (a->state) {
	case BGP_ZEBRA_ASSOC_NONE:
		return BGP_ZA_NONE;
	case BGP_ZEBRA_ASSOC_LIVING:
		return p && bgp_zebra_assoc_sent_has(a, p) ? BGP_ZA_LIVING_IN : BGP_ZA_LIVING_OUT;
	case BGP_ZEBRA_ASSOC_ENDED:
		break;
	}
	return BGP_ZA_ENDED;
}

/* a register and an unregister name their prefix */
static bool prefix_missing(enum bgp_zebra_assoc_event ev, const struct prefix *p)
{
	return !p && (ev == BGP_ZA_REGISTER || ev == BGP_ZA_UNREGISTER);
}

enum bgp_zebra_assoc_decision bgp_zebra_assoc_decide_on(const struct bgp_zebra_assoc *a,
							enum bgp_zebra_assoc_event ev,
							const struct prefix *p,
							const struct bgp_zebra_assoc_ctx *ctx)
{
	if (prefix_missing(ev, p))
		return BGP_ZA_ERROR;
	return bgp_zebra_assoc_decide(bgp_zebra_assoc_at(a, p), ev, ctx);
}

static enum bgp_zebra_assoc_state state_of(enum bgp_zebra_assoc_at at)
{
	switch (at) {
	case BGP_ZA_NONE:
		return BGP_ZEBRA_ASSOC_NONE;
	case BGP_ZA_LIVING_OUT:
	case BGP_ZA_LIVING_IN:
		return BGP_ZEBRA_ASSOC_LIVING;
	case BGP_ZA_ENDED:
	case BGP_ZA_AT_MAX:
		break;
	}
	return BGP_ZEBRA_ASSOC_ENDED;
}

void bgp_zebra_assoc_commit_on(struct bgp_zebra_assoc *a, enum bgp_zebra_assoc_event ev,
			       const struct prefix *p, const struct bgp_zebra_assoc_ctx *ctx,
			       enum bgp_zebra_assoc_result result, vrf_id_t vrf_id, uint32_t conn)
{
	struct bgp_zebra_assoc_step step;
	struct bgp_zebra_assoc_prefix key = {}, *item;

	assert(!prefix_missing(ev, p));
	step = bgp_zebra_assoc_commit(bgp_zebra_assoc_at(a, p), ev, ctx, result);
	assert(!step.error);

	if (step.id_ended) {
		bgp_zebra_assoc_ids_del(&living_ids, a);
		a->id = 0;
		a->vrf_id = VRF_UNKNOWN;
		a->conn = 0;
	}

	switch (step.set) {
	case BGP_ZA_SET_KEEP:
		break;
	case BGP_ZA_SET_ADD:
		masked(&key.p, p);
		if (!bgp_zebra_assoc_sent_find(&a->sent, &key)) {
			item = XCALLOC(MTYPE_BGP_ZEBRA_ASSOC_PREFIX, sizeof(*item));
			item->p = key.p;
			bgp_zebra_assoc_sent_add(&a->sent, item);
		}
		break;
	case BGP_ZA_SET_REMOVE:
		masked(&key.p, p);
		item = bgp_zebra_assoc_sent_find(&a->sent, &key);
		if (item) {
			bgp_zebra_assoc_sent_del(&a->sent, item);
			XFREE(MTYPE_BGP_ZEBRA_ASSOC_PREFIX, item);
		}
		break;
	case BGP_ZA_SET_EMPTY:
		sent_empty(a);
		break;
	}

	if (step.id_opened) {
		/* an id never returns */
		assert(next_id != UINT64_MAX);
		a->id = next_id++;
		a->vrf_id = vrf_id;
		a->conn = conn;
		bgp_zebra_assoc_ids_add(&living_ids, a);
	}

	a->state = state_of(step.next);
}

void bgp_zebra_assoc_msg(const struct bgp_zebra_assoc *a, enum bgp_zebra_assoc_event ev,
			 const struct prefix *p, bool connected, bool resolve_via_default,
			 struct bgp_zebra_assoc_msg *msg)
{
	memset(msg, 0, sizeof(*msg));
	msg->command = ev == BGP_ZA_REGISTER ? ZEBRA_NEXTHOP_REGISTER : ZEBRA_NEXTHOP_UNREGISTER;
	msg->vrf_id = a->vrf_id;
	msg->id = a->id;
	prefix_copy(&msg->prefix, p);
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
	struct bgp_zebra_assoc_prefix *item;
	struct bgp_zebra_assoc_msg msg;
	struct prefix last;
	bool any = false;
	enum bgp_zebra_assoc_result result = BGP_ZA_NOT_SENT;

	assert(ev == BGP_ZA_ID_CHANGE || ev == BGP_ZA_INSTANCE_END);

	/* the set and the record stay as they are until the last send */
	frr_each (bgp_zebra_assoc_sent, &a->sent, item) {
		if (bgp_zebra_assoc_decide_on(a, ev, &item->p, ctx) != BGP_ZA_SEND)
			break;
		bgp_zebra_assoc_msg(a, ev, &item->p, false, false, &msg);
		result = send(&msg, arg);
		prefix_copy(&last, &item->p);
		any = true;
		if (result == BGP_ZA_FAILED)
			break;
	}

	bgp_zebra_assoc_commit_on(a, ev, any ? &last : NULL, ctx, result, VRF_UNKNOWN, 0);
}
