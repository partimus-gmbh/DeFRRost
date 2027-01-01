// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra Traffic Control (TC) Data structures and definitions
 * These are public definitions referenced by multiple files.
 *
 * Copyright (C) 2022 Shichu Yang
 */

#ifndef _ZEBRA_TC_H
#define _ZEBRA_TC_H

#include <zebra.h>
#include "rt.h"
#include "tc.h"
#include "hook.h"
#include "zebra/zebra_client_kind.h"
#include "zebra/zebra_dplane.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Major handle value zebra uses for TC qdiscs that it owns. Used both
 * when programming new qdiscs and when deciding whether a qdisc seen
 * via the kernel notification path was previously installed by zebra
 * (so that it can be cleaned up at startup).
 */
#define TC_QDISC_MAJOR_ZEBRA (0xbeef0000u)

/* by: the ZAPI session that asked last, and is answered. Number 0: zebra asks for itself. */
struct zebra_tc_qdisc {
	struct zebra_sayer by;
	struct zebra_asked asked;

	struct tc_qdisc qdisc;
};

struct zebra_tc_class {
	struct zebra_sayer by;
	struct zebra_asked asked;

	struct tc_class class;
};

struct zebra_tc_filter {
	struct zebra_sayer by;
	struct zebra_asked asked;
	/* the requester's identity of the operation, in its result: 0 none */
	uint32_t req_id;
	/* tells the requester where the operation is, NULL if it does not ask */
	struct zreq_track *track;

	struct tc_filter filter;
};

/* the tables of what the clients asked for. zebra_router_terminate() frees them. */
void zebra_tc_init(void);

const char *tc_qdisc_kind2str(uint32_t type);
enum tc_qdisc_kind tc_qdisc_str2kind(const char *type);

uint32_t zebra_tc_qdisc_hash_key(const void *arg);
bool zebra_tc_qdisc_hash_equal(const void *arg1, const void *arg2);
void zebra_tc_qdisc_install(struct zebra_tc_qdisc *qdisc);
void zebra_tc_qdisc_uninstall(struct zebra_tc_qdisc *qdisc);
void zebra_tc_qdisc_free(struct zebra_tc_qdisc *qdisc);

uint32_t zebra_tc_class_hash_key(const void *arg);
bool zebra_tc_class_hash_equal(const void *arg1, const void *arg2);
void zebra_tc_class_add(struct zebra_tc_class *class);
void zebra_tc_class_delete(struct zebra_tc_class *class);
void zebra_tc_class_free(struct zebra_tc_class *class);

const char *tc_filter_kind2str(uint32_t type);
enum tc_filter_kind tc_filter_str2kind(const char *type);
void zebra_tc_filter_add(struct zebra_tc_filter *filter);
void zebra_tc_filter_delete(struct zebra_tc_filter *filter);
void zebra_tc_filter_free(struct zebra_tc_filter *filter);

void zebra_tc_filters_free(void *arg);
uint32_t zebra_tc_filter_hash_key(const void *arg);
bool zebra_tc_filter_hash_equal(const void *arg1, const void *arg2);

/*
 * Master-pthread handler for kernel-originated TC qdisc notifications
 * (DPLANE_OP_TC_QDISC_NOTIFY ctx).
 */
struct zebra_dplane_ctx;
void zebra_tc_qdisc_handle_notify(struct zebra_dplane_ctx *ctx);

/* the same for TC filter notifications (DPLANE_OP_TC_FILTER_NOTIFY ctx) */
void zebra_tc_filter_handle_notify(struct zebra_dplane_ctx *ctx);

/*
 * A filter added to or deleted from a device in the kernel, by anyone,
 * zebra included. filter carries ifindex, parent, priority, protocol,
 * handle, kind and for a flower filter with a destination MAC key the
 * MAC (TC_FLOWER_DST_MAC in u.flower.filter_bm). A deleted filter of
 * handle 0 stands for every filter of its priority and protocol.
 */
struct zebra_tc_filter_event {
	/* an entry of a read of the device's filters, not a change */
	bool read;
	bool deleted;
	uint32_t chain;
	const struct tc_filter *filter;
};

DECLARE_HOOK(zebra_tc_filter_event, (const struct zebra_tc_filter_event *event), (event));

/*
 * The read of a device's ingress filters ended: each filter it found came
 * before as an event with read set. done false: the read failed, and the
 * filters it found are not all there are.
 */
DECLARE_HOOK(zebra_tc_filter_read_done, (ifindex_t ifindex, bool done), (ifindex, done));

/* master pthread: the end of a read of a device's filters */
void zebra_tc_filter_read_result(struct zebra_dplane_ctx *ctx);

/*
 * The reads of the kernel's qdiscs (at startup, which reads the filters of
 * each device with ingress filters) and of a device's filters. While one
 * has not ended, or one failed and is not read again yet, the filters
 * zebra knows are not all there are: zebra knows them all again when
 * zebra_tc_reads_done is called. A failed read is read again by itself.
 */
void zebra_tc_qdisc_read(struct zebra_ns *zns);
void zebra_tc_filter_read(ifindex_t ifindex);
bool zebra_tc_filters_known(void);
/* The filters of ifindex are known: the qdiscs are, no read of it is out or failed. */
bool zebra_tc_filters_known_on(ifindex_t ifindex);
DECLARE_HOOK(zebra_tc_reads_done, (), ());
/* A read ended or was dropped: the filters of a device may be known now. */
DECLARE_HOOK(zebra_tc_read_ended, (), ());
void zebra_tc_reads_terminate(void);

/*
 * The read of the qdiscs at startup, for who asks which devices can have
 * filters of an earlier run of zebra: each one with a qdisc for them (a clsact
 * or a plain ingress qdisc) is told, then the end of the read. done false: it
 * failed, some devices may not have been told. It is read again, and tells all
 * of them again.
 */
DECLARE_HOOK(zebra_tc_qdisc_listed, (ifindex_t ifindex), (ifindex));
DECLARE_HOOK(zebra_tc_qdiscs_listed, (bool done), (done));

/* master pthread: the end of the read of the kernel's qdiscs */
void zebra_tc_qdisc_read_result(struct zebra_dplane_ctx *ctx);

/*
 * The result of a tc operation (DPLANE_OP_TC_QDISC_INSTALL to
 * DPLANE_OP_TC_FILTER_UPDATE). A ZAPI client that asked gets it as
 * ZEBRA_TC_NOTIFY_OWNER, the hook gets every result: a user takes those
 * of session 0 that it recognizes as its own.
 */
struct zebra_tc_result {
	enum dplane_op_e op;
	/* the number of the ZAPI session that asked, 0: zebra did */
	uint32_t session;
	uint32_t req_id; /* the filter's req_id */
	/* false: the kernel refused it, for the reason in error (an errno) */
	bool done;
	int error;

	ifindex_t ifindex;
	/* a qdisc's kind, a class's handle, a filter */
	int qdisc_kind;
	uint32_t class_handle;
	const struct tc_filter *filter;
};

DECLARE_HOOK(zebra_tc_result, (const struct zebra_tc_result *result), (result));

/* master pthread: the result of a tc operation */
void zebra_tc_dplane_result(struct zebra_dplane_ctx *ctx);

/*
 * The qdisc that held the ingress filters of a device (a clsact, or an
 * operator's plain ingress qdisc) was deleted, and its filters with it.
 * The kernel sends no delete event per filter.
 */
DECLARE_HOOK(zebra_tc_ingress_deleted, (ifindex_t ifindex), (ifindex));

/*
 * A device got a qdisc for its ingress that takes filters otherwise than a
 * plain clsact: a plain ingress qdisc, or a clsact with a shared block. Not
 * called for a plain clsact, which also a mere question about it makes the
 * kernel tell, nor for what the read at startup finds.
 */
DECLARE_HOOK(zebra_tc_ingress_added, (ifindex_t ifindex), (ifindex));

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_TC_H */
