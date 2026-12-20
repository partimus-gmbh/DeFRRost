// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The realization seam of zebra's EVPN instances (zebra_evpn_adapter.h).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/jhash.h"
#include "lib/memory.h"

#include "zebra/rib.h"
#include "zebra/zebra_evpn_adapter_dev.h"
#include "zebra/zebra_evpn_req.h"

DEFINE_MTYPE_STATIC(ZEBRA, ZEVPN_BINDING, "EVPN instance binding");
DEFINE_MTYPE_STATIC(ZEBRA, ZEVPN_REQ_ID, "EVPN tagged request id");

DECLARE_DLIST(zevpn_bindings, struct zevpn_binding, item);

/* every live binding, usable before zebra's EVPN init */
static struct zevpn_bindings_head bindings = INIT_DLIST(bindings);

static struct zevpn_binding *binding_start(enum zevpn_inst_kind kind)
{
	struct zevpn_binding *binding = XCALLOC(MTYPE_ZEVPN_BINDING, sizeof(*binding));

	binding->kind = kind;
	zevpn_bindings_add_tail(&bindings, binding);
	return binding;
}

struct zevpn_binding *zevpn_binding_start_l2(struct zebra_evpn *zevpn)
{
	struct zevpn_binding *binding = binding_start(ZEVPN_INST_L2);

	binding->inst.l2 = zevpn;
	return binding;
}

struct zevpn_binding *zevpn_binding_start_l3(struct zebra_l3vni *zl3vni)
{
	struct zevpn_binding *binding = binding_start(ZEVPN_INST_L3);

	binding->inst.l3 = zl3vni;
	return binding;
}

void zevpn_binding_end(struct zevpn_binding **binding)
{
	if (!*binding)
		return;
	zevpn_bindings_del(&bindings, *binding);
	XFREE(MTYPE_ZEVPN_BINDING, *binding);
}

/* ---- tagged requests: the router over zevpn_req_step() ---- */

/* The most requester classes */
#define REQ_CLASSES 4

PREDECL_HASH(req_ids);

/* an id held by a class, LIVE or FORGOTTEN */
struct req_id {
	struct req_ids_item item;
	uint8_t cls;
	uint32_t id;
	enum zevpn_req_slot slot;
};

static int req_id_cmp(const struct req_id *a, const struct req_id *b)
{
	if (a->cls != b->cls)
		return numcmp(a->cls, b->cls);
	return numcmp(a->id, b->id);
}

static uint32_t req_id_hash(const struct req_id *a)
{
	return jhash_2words(a->cls, a->id, 0x7a91);
}

DECLARE_HASH(req_ids, struct req_id, item, req_id_cmp, req_id_hash);

static struct req_ids_head req_held = INIT_HASH(req_held);

static struct req_id *req_id_find(uint8_t cls, uint32_t id)
{
	struct req_id ref = { .cls = cls, .id = id };

	return req_ids_find(&req_held, &ref);
}

static enum zevpn_req_slot req_store_get(void *arg, uint8_t cls, uint32_t id)
{
	struct req_id *held = req_id_find(cls, id);

	return held ? held->slot : ZEVPN_REQ_FREE;
}

static void req_store_set(void *arg, uint8_t cls, uint32_t id, enum zevpn_req_slot slot)
{
	struct req_id *held = req_id_find(cls, id);

	if (slot == ZEVPN_REQ_FREE) {
		if (held) {
			req_ids_del(&req_held, held);
			XFREE(MTYPE_ZEVPN_REQ_ID, held);
		}
		return;
	}
	if (!held) {
		held = XCALLOC(MTYPE_ZEVPN_REQ_ID, sizeof(*held));
		held->cls = cls;
		held->id = id;
		req_ids_add(&req_held, held);
	}
	held->slot = slot;
}

static void req_store_clear(void *arg)
{
	struct req_id *held;

	while ((held = req_ids_pop(&req_held)))
		XFREE(MTYPE_ZEVPN_REQ_ID, held);
}

static struct zevpn_req_table req_table;
static bool req_table_made;

static struct {
	zevpn_req_result_fn result;
	void *arg;
} req_classes[REQ_CLASSES + 1];

static struct zevpn_req_table *req_table_get(void)
{
	static const struct zevpn_req_store store = {
		.get = req_store_get,
		.set = req_store_set,
		.clear = req_store_clear,
	};

	if (!req_table_made) {
		zevpn_req_table_init(&req_table, REQ_CLASSES, UINT32_MAX, &store);
		req_table_made = true;
	}
	return &req_table;
}

static struct zevpn_req_answer req_step(enum zevpn_req_event_kind kind, uint8_t cls, uint32_t id)
{
	struct zevpn_req_event event = { .kind = kind, .cls = cls, .id = id };

	return zevpn_req_step(req_table_get(), &event);
}

uint8_t zevpn_req_register(zevpn_req_result_fn result, void *arg)
{
	struct zevpn_req_answer ans = req_step(ZEVPN_REQ_REGISTER, 0, 0);

	if (ans.verdict != ZEVPN_REQ_DONE)
		return ZEVPN_REQ_CLASS_NONE;
	req_classes[ans.cls].result = result;
	req_classes[ans.cls].arg = arg;
	return ans.cls;
}

uint32_t zevpn_req_mac(uint8_t cls, enum dplane_op_e op, uint32_t update_flags,
		       const struct interface *ifp, const struct interface *br_ifp, vlanid_t vid,
		       const struct ethaddr *mac, vni_t vni, const struct ipaddr *vtep_ip,
		       bool sticky, uint32_t nhg_id)
{
	struct zevpn_req_answer ans = req_step(ZEVPN_REQ_RESERVE, cls, 0);
	struct zebra_dplane_ctx *ctx;

	if (ans.verdict != ZEVPN_REQ_DONE)
		return 0;
	ctx = dplane_tagged_mac_ctx(op, update_flags, ifp, br_ifp, vid, mac, vni, vtep_ip, sticky,
				    nhg_id, cls, ans.id);
	if (!ctx) {
		/* refused before publication: the id is FREE again, no result */
		req_step(ZEVPN_REQ_REFUSED, cls, ans.id);
		return 0;
	}
	dplane_tagged_enqueue(&ctx);
	return ans.id;
}

void zevpn_req_forget(uint8_t cls, uint32_t id)
{
	req_step(ZEVPN_REQ_FORGET, cls, id);
}

bool zevpn_req_route(struct zebra_dplane_ctx *ctx)
{
	uint8_t cls = dplane_ctx_get_tag_class(ctx);
	uint32_t id = dplane_ctx_get_tag_id(ctx);
	struct zevpn_req_answer ans;

	if (cls == ZEVPN_REQ_CLASS_NONE)
		return false;
	ans = req_step(ZEVPN_REQ_RESULT, cls, id);
	if (ans.verdict == ZEVPN_REQ_DELIVER && req_classes[cls].result)
		req_classes[cls].result(id, ctx, req_classes[cls].arg);
	return true;
}

uint64_t zevpn_req_discarded(uint8_t cls)
{
	struct zevpn_req_table *table = req_table_get();

	if (cls == ZEVPN_REQ_CLASS_NONE || cls > REQ_CLASSES)
		return table->discarded;
	return table->cls[cls].discarded;
}

uint32_t zevpn_req_held(uint8_t cls)
{
	struct zevpn_req_table *table = req_table_get();

	if (cls == ZEVPN_REQ_CLASS_NONE || cls > REQ_CLASSES)
		return 0;
	return table->cls[cls].held;
}

void zevpn_adapter_terminate(void)
{
	struct zevpn_binding *binding;

	while ((binding = zevpn_bindings_pop(&bindings)))
		XFREE(MTYPE_ZEVPN_BINDING, binding);

	req_step(ZEVPN_REQ_TERMINATE, 0, 0);
	memset(req_classes, 0, sizeof(req_classes));
}
