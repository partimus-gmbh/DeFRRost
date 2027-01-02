// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra Traffic Control (TC) main handling.
 *
 * Copyright (C) 2022 Shichu Yang
 */

#include <zebra.h>

#include <jhash.h>
#include <hash.h>
#include <memory.h>
#include <hook.h>

#include "darr.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_ns.h"
#include "zebra/interface.h"
#include "zebra/zebra_tc.h"
#include "zebra/debug.h"
#include "zebra/zapi_msg.h"

DEFINE_MTYPE_STATIC(ZEBRA, TC_QDISC, "TC queue discipline");
DEFINE_MTYPE_STATIC(ZEBRA, TC_CLASS, "TC class");
DEFINE_MTYPE_STATIC(ZEBRA, TC_FILTER, "TC filter");

DEFINE_HOOK(zebra_tc_filter_event, (const struct zebra_tc_filter_event *event), (event));
DEFINE_HOOK(zebra_tc_ingress_deleted, (ifindex_t ifindex), (ifindex));
DEFINE_HOOK(zebra_tc_ingress_added, (ifindex_t ifindex), (ifindex));
DEFINE_HOOK(zebra_tc_result, (const struct zebra_tc_result *result), (result));
DEFINE_HOOK(zebra_tc_filter_read_done, (ifindex_t ifindex, bool done), (ifindex, done));
DEFINE_HOOK(zebra_tc_reads_done, (), ());
DEFINE_HOOK(zebra_tc_read_ended, (), ());
DEFINE_HOOK(zebra_tc_qdisc_listed, (ifindex_t ifindex), (ifindex));
DEFINE_HOOK(zebra_tc_qdiscs_listed, (bool done), (done));

/*
 * The filters zebra knows are all there are only once every read of them
 * succeeded: the read of the qdiscs at startup, which reads the filters of
 * each device with ingress filters, and every read of a device's filters.
 * The reads that have not ended are kept from the start on: the read of
 * the qdiscs at startup is counted before it is asked for, a device's read
 * by its device. A read that failed, or that could not be asked for, is
 * asked for again after a backoff, as zebra's refused requests are: 0.2 s,
 * doubling up to 10 s. The filters of one device are known once the qdiscs
 * are and no read of that device is outstanding or failed.
 */
static unsigned int zebra_tc_qdisc_reads = 1;
static ifindex_t *zebra_tc_filter_reads; /* darr, one per outstanding read */
static bool zebra_tc_startup_read = true;
static bool zebra_tc_qdisc_failed;
static ifindex_t *zebra_tc_filter_failed; /* darr */
static struct event *zebra_tc_reread_ev;
static uint32_t zebra_tc_reread_ms;
/* the qdiscs an earlier zebra left are removed by the read at startup only */
static bool zebra_tc_sweep_qdiscs = true;

#define ZEBRA_TC_REREAD_MIN_MS 200
#define ZEBRA_TC_REREAD_MAX_MS 10000

const struct message tc_qdisc_kinds[] = {
	{ TC_QDISC_HTB, "htb" },
	{ TC_QDISC_NOQUEUE, "noqueue" },
	{ TC_QDISC_CLSACT, "clsact" },
	{ TC_QDISC_INGRESS, "ingress" },
	{ 0 },
};

const struct message tc_filter_kinds[] = {
	{TC_FILTER_BPF, "bpf"},
	{TC_FILTER_FLOW, "flow"},
	{TC_FILTER_FLOWER, "flower"},
	{TC_FILTER_U32, "u32"},
	{0},
};

const struct message *tc_class_kinds = tc_qdisc_kinds;

static uint32_t lookup_key(const struct message *mz, const char *msg,
			   uint32_t nf)
{
	static struct message nt = {0};
	uint32_t rz = nf ? nf : UINT32_MAX;
	const struct message *pnt;

	for (pnt = mz; memcmp(pnt, &nt, sizeof(struct message)); pnt++)
		if (strcmp(pnt->str, msg) == 0) {
			rz = pnt->key;
			break;
		}
	return rz;
}

const char *tc_qdisc_kind2str(uint32_t type)
{
	return lookup_msg(tc_qdisc_kinds, type, "Unrecognized QDISC Type");
}

enum tc_qdisc_kind tc_qdisc_str2kind(const char *type)
{
	return lookup_key(tc_qdisc_kinds, type, TC_QDISC_UNSPEC);
}

/*
 * A device has two places for a qdisc: its root, which holds one qdisc of
 * any root kind, and its clsact. A qdisc of zebra's table is one of the
 * two places of one device.
 */
void zebra_tc_init(void)
{
	zrouter.qdisc_hash = hash_create_size(8, zebra_tc_qdisc_hash_key,
					      zebra_tc_qdisc_hash_equal, "TC (qdisc) Hash");
	zrouter.class_hash = hash_create_size(8, zebra_tc_class_hash_key,
					      zebra_tc_class_hash_equal, "TC (classes) Hash");
	zrouter.filter_hash = hash_create_size(8, zebra_tc_filter_hash_key,
					       zebra_tc_filter_hash_equal, "TC (filter) Hash");
}

static bool tc_qdisc_in_clsact(const struct zebra_tc_qdisc *qdisc)
{
	return qdisc->qdisc.kind == TC_QDISC_CLSACT || qdisc->qdisc.kind == TC_QDISC_INGRESS;
}

uint32_t zebra_tc_qdisc_hash_key(const void *arg)
{
	const struct zebra_tc_qdisc *qdisc;
	uint32_t key;

	qdisc = arg;

	key = jhash_2words(qdisc->qdisc.ifindex, tc_qdisc_in_clsact(qdisc), 0);

	return key;
}

bool zebra_tc_qdisc_hash_equal(const void *arg1, const void *arg2)
{
	const struct zebra_tc_qdisc *q1, *q2;

	q1 = (const struct zebra_tc_qdisc *)arg1;
	q2 = (const struct zebra_tc_qdisc *)arg2;

	if (q1->qdisc.ifindex != q2->qdisc.ifindex)
		return false;

	if (tc_qdisc_in_clsact(q1) != tc_qdisc_in_clsact(q2))
		return false;

	return true;
}

struct tc_qdisc_ifindex_lookup {
	struct zebra_tc_qdisc *qdisc;
	ifindex_t ifindex;
	bool clsact;
};


static int tc_qdisc_lookup_ifindex_walker(struct hash_bucket *b, void *data)
{
	struct tc_qdisc_ifindex_lookup *lookup = data;
	struct zebra_tc_qdisc *qdisc = b->data;

	if (lookup->ifindex == qdisc->qdisc.ifindex && lookup->clsact == tc_qdisc_in_clsact(qdisc)) {
		lookup->qdisc = qdisc;
		return HASHWALK_ABORT;
	}

	return HASHWALK_CONTINUE;
}

static struct zebra_tc_qdisc *
tc_qdisc_lookup_ifindex(struct zebra_tc_qdisc *qdisc)
{
	struct tc_qdisc_ifindex_lookup lookup;

	lookup.ifindex = qdisc->qdisc.ifindex;
	lookup.clsact = tc_qdisc_in_clsact(qdisc);
	lookup.qdisc = NULL;
	hash_walk(zrouter.qdisc_hash, &tc_qdisc_lookup_ifindex_walker, &lookup);

	return lookup.qdisc;
}

static void *tc_qdisc_alloc_intern(void *arg)
{
	struct zebra_tc_qdisc *ztq;
	struct zebra_tc_qdisc *new;

	ztq = (struct zebra_tc_qdisc *)arg;

	new = XCALLOC(MTYPE_TC_QDISC, sizeof(*new));

	memcpy(new, ztq, sizeof(*ztq));

	return new;
}

void zebra_tc_qdisc_free(struct zebra_tc_qdisc *qdisc)
{
	XFREE(MTYPE_TC_QDISC, qdisc);
}

static struct zebra_tc_qdisc *tc_qdisc_free(struct zebra_tc_qdisc *hash_data,
					    bool free_data)
{
	hash_release(zrouter.qdisc_hash, hash_data);

	if (free_data) {
		zebra_tc_qdisc_free(hash_data);
		return NULL;
	}

	return hash_data;
}

static struct zebra_tc_qdisc *tc_qdisc_release(struct zebra_tc_qdisc *qdisc,
					       bool free_data)
{
	struct zebra_tc_qdisc *lookup;

	lookup = hash_lookup(zrouter.qdisc_hash, qdisc);

	if (!lookup)
		return NULL;

	return tc_qdisc_free(lookup, free_data);
}

/* A client says that it wants the qdisc, as somebody may have said before. */
static void tc_qdisc_wanted(struct zebra_tc_qdisc *qdisc)
{
	const struct zebra_tc_result result = {
		.op = DPLANE_OP_TC_QDISC_INSTALL,
		.session = qdisc->by.number,
		.done = true,
		.ifindex = qdisc->qdisc.ifindex,
	};

	switch (zebra_asked_again(&qdisc->asked)) {
	case ZEBRA_ASK:
		zebra_asked_by(&qdisc->asked, zebra_router_get_next_sequence());
		(void)dplane_tc_qdisc_install(qdisc);
		break;
	case ZEBRA_ASK_WAITS:
		break;
	case ZEBRA_ASK_INSTALLED:
		zsend_tc_notify_owner(&result);
		break;
	}
}

void zebra_tc_qdisc_install(struct zebra_tc_qdisc *qdisc)
{
	if (IS_ZEBRA_DEBUG_TC)
		zlog_debug("%s: install tc qdisc ifindex %d kind %s", __func__,
			   qdisc->qdisc.ifindex,
			   tc_qdisc_kind2str(qdisc->qdisc.kind));

	struct zebra_tc_qdisc *found;
	struct zebra_tc_qdisc *old;
	struct zebra_tc_qdisc *new;

	found = tc_qdisc_lookup_ifindex(qdisc);

	if (found) {
		if (!zebra_tc_qdisc_hash_equal(qdisc, found)) {
			old = tc_qdisc_release(found, false);
			(void)dplane_tc_qdisc_uninstall(old);
			new = hash_get(zrouter.qdisc_hash, qdisc,
				       tc_qdisc_alloc_intern);
			tc_qdisc_wanted(new);
			zebra_tc_qdisc_free(old);
		} else {
			found->by = qdisc->by;
			tc_qdisc_wanted(found);
		}
	} else {
		new = hash_get(zrouter.qdisc_hash, qdisc,
			       tc_qdisc_alloc_intern);
		tc_qdisc_wanted(new);
	}
}

void zebra_tc_qdisc_uninstall(struct zebra_tc_qdisc *qdisc)
{
	if (IS_ZEBRA_DEBUG_TC)
		zlog_debug("%s: uninstall tc qdisc ifindex %d kind %s",
			   __func__, qdisc->qdisc.ifindex,
			   tc_qdisc_kind2str(qdisc->qdisc.kind));

	(void)dplane_tc_qdisc_uninstall(qdisc);

	if (tc_qdisc_release(qdisc, true))
		zlog_debug("%s: tc qdisc being deleted we know nothing about",
			   __func__);
}

uint32_t zebra_tc_class_hash_key(const void *arg)
{
	const struct zebra_tc_class *class;
	uint32_t key;

	class = arg;

	key = jhash_2words(class->class.ifindex, class->class.handle, 0);

	return key;
}

bool zebra_tc_class_hash_equal(const void *arg1, const void *arg2)
{
	const struct zebra_tc_class *c1, *c2;

	c1 = (const struct zebra_tc_class *)arg1;
	c2 = (const struct zebra_tc_class *)arg2;

	if (c1->class.ifindex != c2->class.ifindex)
		return false;

	if (c1->class.handle != c2->class.handle)
		return false;

	return true;
}

static void *tc_class_alloc_intern(void *arg)
{
	struct zebra_tc_class *class;
	struct zebra_tc_class *new;

	class = (struct zebra_tc_class *)arg;

	new = XCALLOC(MTYPE_TC_CLASS, sizeof(*new));

	memcpy(new, class, sizeof(*class));

	return new;
}

void zebra_tc_class_free(struct zebra_tc_class *class)
{
	XFREE(MTYPE_TC_CLASS, class);
}

static struct zebra_tc_class *tc_class_free(struct zebra_tc_class *hash_data,
					    bool free_data)
{
	hash_release(zrouter.class_hash, hash_data);

	if (free_data) {
		zebra_tc_class_free(hash_data);
		return NULL;
	}

	return hash_data;
}

static struct zebra_tc_class *tc_class_release(struct zebra_tc_class *class,
					       bool free_data)
{
	struct zebra_tc_class *lookup;

	lookup = hash_lookup(zrouter.class_hash, class);

	if (!lookup)
		return NULL;

	return tc_class_free(lookup, free_data);
}

void zebra_tc_class_add(struct zebra_tc_class *class)
{
	if (IS_ZEBRA_DEBUG_TC)
		zlog_debug(
			"%s: add tc class ifindex %d handle %04x:%04x kind %s",
			__func__, class->class.ifindex,
			(class->class.handle & 0xffff0000u) >> 16,
			class->class.handle & 0x0000ffffu,
			tc_qdisc_kind2str(class->class.kind));

	struct zebra_tc_class *found;
	struct zebra_tc_class *new;
	struct zebra_asked asked;

	/*
	 * We find the class in the hash by (ifindex, handle) directly, and by
	 * testing their deep equality to seek out whether it's an update.
	 *
	 * Currently deep equality is not checked since it will be okay to
	 * update the totally same class again.
	 */
	found = hash_lookup(zrouter.class_hash, class);
	new = hash_get(zrouter.class_hash, class, tc_class_alloc_intern);
	/* who asks for it again has it, as it is asked for now */
	asked = new->asked;
	*new = *class;
	new->asked = asked;
	zebra_asked_by(&new->asked, zebra_router_get_next_sequence());

	if (found)
		(void)dplane_tc_class_update(new);
	else
		(void)dplane_tc_class_add(new);
}

void zebra_tc_class_delete(struct zebra_tc_class *class)
{
	if (IS_ZEBRA_DEBUG_TC)
		zlog_debug(
			"%s: delete tc class ifindex %d handle %04x:%04x kind %s",
			__func__, class->class.ifindex,
			(class->class.handle & 0xffff0000u) >> 16,
			class->class.handle & 0x0000ffffu,
			tc_qdisc_kind2str(class->class.kind));

	(void)dplane_tc_class_delete(class);

	if (tc_class_release(class, true))
		zlog_debug("%s: tc class being deleted we know nothing about",
			   __func__);
}

const char *tc_filter_kind2str(uint32_t type)
{
	return lookup_msg(tc_filter_kinds, type, "Unrecognized TFILTER Type");
}

enum tc_filter_kind tc_filter_str2kind(const char *type)
{
	return lookup_key(tc_filter_kinds, type, TC_FILTER_UNSPEC);
}

uint32_t zebra_tc_filter_hash_key(const void *arg)
{
	const struct zebra_tc_filter *filter;
	uint32_t key;

	filter = arg;

	key = jhash_3words(filter->filter.ifindex, filter->filter.handle,
			   (filter->filter.parent << 16) | filter->filter.priority, 0);

	return key;
}

bool zebra_tc_filter_hash_equal(const void *arg1, const void *arg2)
{
	const struct zebra_tc_filter *f1, *f2;

	f1 = (const struct zebra_tc_filter *)arg1;
	f2 = (const struct zebra_tc_filter *)arg2;

	/* the kernel's identity of a filter on a device */
	if (f1->filter.ifindex != f2->filter.ifindex)
		return false;

	if (f1->filter.parent != f2->filter.parent)
		return false;

	if (f1->filter.priority != f2->filter.priority)
		return false;

	if (f1->filter.handle != f2->filter.handle)
		return false;

	return true;
}

void zebra_tc_filter_free(struct zebra_tc_filter *filter)
{
	XFREE(MTYPE_TC_FILTER, filter);
}

static struct zebra_tc_filter *tc_filter_free(struct zebra_tc_filter *hash_data,
					      bool free_data)
{
	hash_release(zrouter.filter_hash, hash_data);

	if (free_data) {
		zebra_tc_filter_free(hash_data);
		return NULL;
	}

	return hash_data;
}

static struct zebra_tc_filter *tc_filter_release(struct zebra_tc_filter *filter,
						 bool free_data)
{
	struct zebra_tc_filter *lookup;

	lookup = hash_lookup(zrouter.filter_hash, filter);

	if (!lookup)
		return NULL;

	return tc_filter_free(lookup, free_data);
}

static void *tc_filter_alloc_intern(void *arg)
{
	struct zebra_tc_filter *ztf;
	struct zebra_tc_filter *new;

	ztf = (struct zebra_tc_filter *)arg;

	new = XCALLOC(MTYPE_TC_FILTER, sizeof(*new));

	memcpy(new, ztf, sizeof(*ztf));

	return new;
}

void zebra_tc_filter_add(struct zebra_tc_filter *filter)
{
	if (IS_ZEBRA_DEBUG_TC)
		zlog_debug(
			"%s: add tc filter ifindex %d priority %u handle %08x kind %s",
			__func__, filter->filter.ifindex,
			filter->filter.priority, filter->filter.handle,
			tc_filter_kind2str(filter->filter.kind));

	struct zebra_tc_filter *found;
	struct zebra_tc_filter *new;
	struct zebra_asked asked;

	found = hash_lookup(zrouter.filter_hash, filter);
	new = hash_get(zrouter.filter_hash, filter, tc_filter_alloc_intern);
	asked = new->asked;
	*new = *filter;
	new->asked = asked;
	zebra_asked_by(&new->asked, zebra_router_get_next_sequence());

	if (found)
		(void)dplane_tc_filter_update(new);
	else
		(void)dplane_tc_filter_add(new);
}

void zebra_tc_filter_delete(struct zebra_tc_filter *filter)
{
	if (IS_ZEBRA_DEBUG_PBR)
		zlog_debug(
			"%s: delete tc filter ifindex %d priority %u handle %08x kind %s",
			__func__, filter->filter.ifindex,
			filter->filter.priority, filter->filter.handle,
			tc_filter_kind2str(filter->filter.kind));

	(void)dplane_tc_filter_delete(filter);

	if (tc_filter_release(filter, true))
		zlog_debug("%s: tc filter being deleted we know nothing about",
			   __func__);
}

/*
 * Decision-side handler for TC qdisc kernel notifications. Runs in
 * the zebra master pthread off a DPLANE_OP_TC_QDISC_NOTIFY context
 * that the dplane thread parsed and translated into a generic
 * dplane_tc_qdisc_notify_e value. The dplane is purely the decoder;
 * all policy lives here.
 */
void zebra_tc_qdisc_handle_notify(struct zebra_dplane_ctx *ctx)
{
	enum dplane_tc_qdisc_notify_e notify_type = dplane_ctx_tc_qdisc_notify_get_type(ctx);
	uint32_t major = dplane_ctx_tc_qdisc_notify_get_major_handle(ctx);
	bool startup = dplane_ctx_get_startup(ctx);
	ifindex_t ifindex = dplane_ctx_tc_qdisc_notify_get_ifindex(ctx);
	int kind = dplane_ctx_tc_qdisc_notify_get_kind(ctx);
	struct zebra_tc_qdisc qdisc = { 0 };

	if (IS_ZEBRA_DEBUG_DPLANE)
		zlog_debug("%s: %s ifindex %d major 0x%x kind %s startup %d", __func__,
			   notify_type == DPLANE_TC_QDISC_NOTIFY_NEW ? "new" : "del", ifindex,
			   major, tc_qdisc_kind2str(kind), startup);

	if (notify_type == DPLANE_TC_QDISC_NOTIFY_DEL &&
	    (kind == TC_QDISC_CLSACT || kind == TC_QDISC_INGRESS)) {
		if (IS_ZEBRA_DEBUG_TC)
			zlog_debug("%s: tc ingress qdisc deleted: ifindex %d kind %s", __func__,
				   ifindex, tc_qdisc_kind2str(kind));
		hook_call(zebra_tc_ingress_deleted, ifindex);
		return;
	}

	if (notify_type == DPLANE_TC_QDISC_NOTIFY_NEW && !startup &&
	    (kind == TC_QDISC_INGRESS ||
	     (kind == TC_QDISC_CLSACT && dplane_ctx_tc_qdisc_notify_has_block(ctx)))) {
		hook_call(zebra_tc_ingress_added, ifindex);
		return;
	}

	/* the filters of a device that holds ingress filters, for their users */
	if (notify_type == DPLANE_TC_QDISC_NOTIFY_NEW && startup &&
	    (kind == TC_QDISC_CLSACT || kind == TC_QDISC_INGRESS)) {
		hook_call(zebra_tc_qdisc_listed, ifindex);
		zebra_tc_filter_read(ifindex);
		return;
	}

	/*
	 * Only act on new-qdisc notifications observed during the
	 * startup read: if the kernel still has a qdisc whose major
	 * handle matches zebra's "owned" value, that's a leftover from
	 * a previous zebra run and we should clean it up. Anything
	 * else (other major handles, deletes, post-startup
	 * notifications) is informational only.
	 */
	if (notify_type != DPLANE_TC_QDISC_NOTIFY_NEW || !startup ||
	    major != TC_QDISC_MAJOR_ZEBRA || !zebra_tc_sweep_qdiscs)
		return;

	qdisc.qdisc.ifindex = ifindex;
	qdisc.qdisc.kind = kind;

	dplane_tc_qdisc_uninstall(&qdisc);
}

static const char *tc_filter_parent2str(enum tc_filter_parent parent)
{
	switch (parent) {
	case TC_FILTER_PARENT_ZEBRA_HTB:
		return "zebra-htb";
	case TC_FILTER_PARENT_CLSACT_INGRESS:
		return "clsact-ingress";
	case TC_FILTER_PARENT_CLSACT_EGRESS:
		return "clsact-egress";
	case TC_FILTER_PARENT_OTHER:
		break;
	}

	return "other";
}

/*
 * Decision-side handler for TC filter kernel notifications, decoded by the
 * dplane thread. The consumers of the hook decide what an event means.
 */
void zebra_tc_filter_handle_notify(struct zebra_dplane_ctx *ctx)
{
	const struct tc_filter *filter = dplane_ctx_tc_filter_notify_get_filter(ctx);
	struct zebra_tc_filter_event event = {
		.read = dplane_ctx_get_startup(ctx),
		.deleted = dplane_ctx_tc_filter_notify_is_deleted(ctx),
		.chain = dplane_ctx_tc_filter_notify_get_chain(ctx),
		.filter = filter,
	};

	if (IS_ZEBRA_DEBUG_TC) {
		char mac[ETHER_ADDR_STRLEN + 16] = "";
		const char *what = event.deleted ? "deleted" : "new";

		if (event.read)
			what = "read";

		if (filter->kind == TC_FILTER_FLOWER &&
		    CHECK_FLAG(filter->u.flower.filter_bm, TC_FLOWER_DST_MAC))
			snprintfrr(mac, sizeof(mac), " dst-mac %pEA", &filter->u.flower.dst_mac);
		zlog_debug("%s: tc filter event: %s ifindex %d parent %s chain %u preference %u protocol 0x%04x handle 0x%08x kind %s%s",
			   __func__, what, filter->ifindex, tc_filter_parent2str(filter->parent),
			   event.chain, filter->priority, filter->protocol, filter->handle,
			   tc_filter_kind2str(filter->kind), mac);
	}

	hook_call(zebra_tc_filter_event, &event);
}

/*
 * The answer to a request of a ZAPI client to have an object. The last one is for who
 * wants the object now, and what the kernel does not have leaves the client's table with
 * it, so that the table holds what is installed. Any other is for who asked.
 */
static void tc_result_settle(struct zebra_tc_result *result, uint64_t request)
{
	switch (result->op) {
	case DPLANE_OP_TC_QDISC_INSTALL: {
		const struct zebra_tc_qdisc key = {
			.qdisc.ifindex = result->ifindex,
			.qdisc.kind = result->qdisc_kind,
		};
		struct zebra_tc_qdisc *qdisc = hash_lookup(zrouter.qdisc_hash, &key);

		if (!qdisc || !zebra_asked_answered(&qdisc->asked, request, result->done))
			return;
		result->session = qdisc->by.number;
		if (!qdisc->asked.installed)
			tc_qdisc_free(qdisc, true);
		break;
	}
	case DPLANE_OP_TC_CLASS_ADD:
	case DPLANE_OP_TC_CLASS_UPDATE: {
		const struct zebra_tc_class key = {
			.class.ifindex = result->ifindex,
			.class.handle = result->class_handle,
		};
		struct zebra_tc_class *class = hash_lookup(zrouter.class_hash, &key);

		if (!class || !zebra_asked_answered(&class->asked, request, result->done))
			return;
		result->session = class->by.number;
		if (!class->asked.installed)
			tc_class_free(class, true);
		break;
	}
	case DPLANE_OP_TC_FILTER_ADD:
	case DPLANE_OP_TC_FILTER_UPDATE: {
		const struct zebra_tc_filter key = { .filter = *result->filter };
		struct zebra_tc_filter *filter = hash_lookup(zrouter.filter_hash, &key);

		if (!filter || !zebra_asked_answered(&filter->asked, request, result->done))
			return;
		result->session = filter->by.number;
		if (!filter->asked.installed)
			tc_filter_free(filter, true);
		break;
	}
	default:
		break;
	}
}

void zebra_tc_dplane_result(struct zebra_dplane_ctx *ctx)
{
	struct tc_filter filter;
	struct zebra_tc_result result = {
		.op = dplane_ctx_get_op(ctx),
		.session = dplane_ctx_tc_get_session(ctx),
		.req_id = dplane_ctx_get_req_id(ctx),
		.done = dplane_ctx_get_status(ctx) == ZEBRA_DPLANE_REQUEST_SUCCESS,
		.ifindex = dplane_ctx_get_ifindex(ctx),
	};

	if (!result.done)
		result.error = dplane_ctx_get_errno(ctx);

	switch (result.op) {
	case DPLANE_OP_TC_QDISC_INSTALL:
	case DPLANE_OP_TC_QDISC_UNINSTALL:
		result.qdisc_kind = dplane_ctx_tc_qdisc_get_kind(ctx);
		break;
	case DPLANE_OP_TC_CLASS_ADD:
	case DPLANE_OP_TC_CLASS_DELETE:
	case DPLANE_OP_TC_CLASS_UPDATE:
		result.class_handle = dplane_ctx_tc_class_get_handle(ctx);
		break;
	case DPLANE_OP_TC_FILTER_ADD:
	case DPLANE_OP_TC_FILTER_DELETE:
	case DPLANE_OP_TC_FILTER_UPDATE:
		dplane_ctx_tc_filter_get_filter(ctx, &filter);
		result.filter = &filter;
		break;
	default:
		return;
	}

	if (IS_ZEBRA_DEBUG_TC)
		zlog_debug("%s: tc result: %s ifindex %d session %u: %s", __func__,
			   dplane_op2str(result.op), result.ifindex, result.session,
			   result.done ? "done" : safe_strerror(result.error));

	if (result.session) {
		tc_result_settle(&result, dplane_ctx_get_seq(ctx));
		zsend_tc_notify_owner(&result);
	}

	hook_call(zebra_tc_result, &result);
}

/* the end of a session, for one kind, and how many of it went */
struct zebra_tc_end {
	const struct zebra_client_end *end;
	unsigned long n;
};

static void zebra_tc_filter_end(struct hash_bucket *b, void *data)
{
	struct zebra_tc_filter *filter = b->data;
	struct zebra_tc_end *end = data;

	if (!zebra_client_end_takes(end->end, &filter->by))
		return;
	(void)dplane_tc_filter_delete(filter);
	tc_filter_free(filter, true);
	end->n++;
}

static void zebra_tc_class_end(struct hash_bucket *b, void *data)
{
	struct zebra_tc_class *class = b->data;
	struct zebra_tc_end *end = data;

	if (!zebra_client_end_takes(end->end, &class->by))
		return;
	(void)dplane_tc_class_delete(class);
	tc_class_free(class, true);
	end->n++;
}

/*
 * A qdisc for the ingress filters stays in the kernel: zebra has filters of its own
 * there, and the operator can have some, which would all go with it.
 */
static void zebra_tc_qdisc_end(struct hash_bucket *b, void *data)
{
	struct zebra_tc_qdisc *qdisc = b->data;
	struct zebra_tc_end *end = data;

	if (!zebra_client_end_takes(end->end, &qdisc->by))
		return;
	if (!tc_qdisc_in_clsact(qdisc))
		(void)dplane_tc_qdisc_uninstall(qdisc);
	tc_qdisc_free(qdisc, true);
	end->n++;
}

static unsigned long zebra_tc_end(struct hash *of_kind,
				  void (*one)(struct hash_bucket *b, void *data),
				  const struct zebra_client_end *end)
{
	struct zebra_tc_end tc_end = { .end = end };

	hash_iterate(of_kind, one, &tc_end);
	return tc_end.n;
}

unsigned long zebra_client_end_tc_filters(struct zserv *client, const struct zebra_client_end *end)
{
	return zebra_tc_end(zrouter.filter_hash, zebra_tc_filter_end, end);
}

unsigned long zebra_client_end_tc_classes(struct zserv *client, const struct zebra_client_end *end)
{
	return zebra_tc_end(zrouter.class_hash, zebra_tc_class_end, end);
}

unsigned long zebra_client_end_tc_qdiscs(struct zserv *client, const struct zebra_client_end *end)
{
	return zebra_tc_end(zrouter.qdisc_hash, zebra_tc_qdisc_end, end);
}

bool zebra_tc_filters_known(void)
{
	return !zebra_tc_qdisc_reads && !zebra_tc_qdisc_failed &&
	       !darr_len(zebra_tc_filter_reads) && !darr_len(zebra_tc_filter_failed);
}

static int zebra_tc_ifindex_at(const ifindex_t *a, ifindex_t ifindex)
{
	for (uint i = 0; i < darr_len(a); i++)
		if (a[i] == ifindex)
			return i;
	return -1;
}

bool zebra_tc_filters_known_on(ifindex_t ifindex)
{
	return !zebra_tc_qdisc_reads && !zebra_tc_qdisc_failed &&
	       zebra_tc_ifindex_at(zebra_tc_filter_reads, ifindex) < 0 &&
	       zebra_tc_ifindex_at(zebra_tc_filter_failed, ifindex) < 0;
}

/* A read ended or was dropped: once none is left, the filters are known. */
static void zebra_tc_reads_check(void)
{
	hook_call(zebra_tc_read_ended);
	if (!zebra_tc_filters_known())
		return;
	zebra_tc_reread_ms = 0;
	hook_call(zebra_tc_reads_done);
}

static void zebra_tc_qdisc_read_ended(void)
{
	if (zebra_tc_qdisc_reads)
		zebra_tc_qdisc_reads--;
	zebra_tc_reads_check();
}

static void zebra_tc_reread(struct event *ev);

static void zebra_tc_reread_arm(void)
{
	if (zebra_tc_reread_ev)
		return;
	zebra_tc_reread_ms = zebra_tc_reread_ms
				     ? MIN(zebra_tc_reread_ms * 2, ZEBRA_TC_REREAD_MAX_MS)
				     : ZEBRA_TC_REREAD_MIN_MS;
	event_add_timer_msec(zrouter.master, zebra_tc_reread, NULL, zebra_tc_reread_ms,
			     &zebra_tc_reread_ev);
}

static void zebra_tc_filter_failed_add(ifindex_t ifindex)
{
	if (zebra_tc_ifindex_at(zebra_tc_filter_failed, ifindex) >= 0)
		return;
	*darr_append(zebra_tc_filter_failed) = ifindex;
	zebra_tc_reread_arm();
}

static void zebra_tc_qdisc_ask(bool startup)
{
	if (dplane_tc_qdisc_read(zebra_ns_get(), startup) == ZEBRA_DPLANE_REQUEST_QUEUED) {
		if (!startup)
			zebra_tc_qdisc_reads++;
		return;
	}
	if (startup)
		zebra_tc_qdisc_reads--;
	zebra_tc_qdisc_failed = true;
	zebra_tc_reread_arm();
	hook_call(zebra_tc_qdiscs_listed, false);
}

void zebra_tc_qdisc_read(struct zebra_ns *zns)
{
	bool startup = zebra_tc_startup_read;

	zebra_tc_startup_read = false;
	zebra_tc_qdisc_ask(startup);
}

void zebra_tc_filter_read(ifindex_t ifindex)
{
	if (dplane_tc_filter_read(ifindex) == ZEBRA_DPLANE_REQUEST_QUEUED)
		*darr_append(zebra_tc_filter_reads) = ifindex;
	else
		zebra_tc_filter_failed_add(ifindex);
}

/*
 * The reads that failed, asked for again. A device that is gone has no
 * filters left to know.
 */
static void zebra_tc_reread(struct event *ev)
{
	ifindex_t *failed = zebra_tc_filter_failed;
	bool qdisc = zebra_tc_qdisc_failed;
	ifindex_t *i;

	zebra_tc_filter_failed = NULL;
	zebra_tc_qdisc_failed = false;
	if (qdisc)
		zebra_tc_qdisc_ask(false);
	darr_foreach_p (failed, i)
		if (if_lookup_by_index_per_ns(zebra_ns_get(), *i))
			zebra_tc_filter_read(*i);
	darr_free(failed);
	zebra_tc_reads_check();
}

void zebra_tc_reads_terminate(void)
{
	event_cancel(&zebra_tc_reread_ev);
	darr_free(zebra_tc_filter_failed);
	darr_free(zebra_tc_filter_reads);
}

void zebra_tc_qdisc_read_result(struct zebra_dplane_ctx *ctx)
{
	bool done = dplane_ctx_get_status(ctx) == ZEBRA_DPLANE_REQUEST_SUCCESS;

	if (IS_ZEBRA_DEBUG_TC)
		zlog_debug("%s: tc qdisc read: %s", __func__,
			   done ? "done" : safe_strerror(dplane_ctx_get_errno(ctx)));
	zebra_tc_sweep_qdiscs = false;
	if (!done) {
		zebra_tc_qdisc_failed = true;
		zebra_tc_reread_arm();
	}
	hook_call(zebra_tc_qdiscs_listed, done);
	zebra_tc_qdisc_read_ended();
}

void zebra_tc_filter_read_result(struct zebra_dplane_ctx *ctx)
{
	ifindex_t ifindex = dplane_ctx_get_ifindex(ctx);
	bool done = dplane_ctx_get_status(ctx) == ZEBRA_DPLANE_REQUEST_SUCCESS;
	int at = zebra_tc_ifindex_at(zebra_tc_filter_reads, ifindex);

	if (IS_ZEBRA_DEBUG_TC)
		zlog_debug("%s: tc filter read: ifindex %d: %s", __func__, ifindex,
			   done ? "done" : safe_strerror(dplane_ctx_get_errno(ctx)));

	if (!done)
		zebra_tc_filter_failed_add(ifindex);
	if (at >= 0)
		darr_remove(zebra_tc_filter_reads, at);
	hook_call(zebra_tc_filter_read_done, ifindex, done);
	zebra_tc_reads_check();
}
