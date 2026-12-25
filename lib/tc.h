// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Traffic Control (TC) main header
 * Copyright (C) 2022  Shichu Yang
 */

#ifndef _TC_H
#define _TC_H

#include <zebra.h>
#include "stream.h"
#include "prefix.h"

#ifdef __cplusplus
extern "C" {
#endif

#define TC_STR "Traffic Control\n"

/* qdisc definitions */

/* qdisc kind (same as class kinds) */
enum tc_qdisc_kind {
	TC_QDISC_UNSPEC,
	TC_QDISC_HTB,
	TC_QDISC_NOQUEUE,
	/*
	 * The classifier hooks of a device, ingress and egress, beside its
	 * root qdisc. The kernel gives every clsact the handle ffff:, so
	 * nobody can tell zebra's from an operator's: zebra creates one only
	 * where none exists and never deletes one.
	 */
	TC_QDISC_CLSACT,
	/*
	 * An operator's plain ingress qdisc, at the place of a clsact: it
	 * holds the ingress filters as a clsact does and zebra shares it in
	 * the same way. zebra decodes it, never creates or deletes one.
	 */
	TC_QDISC_INGRESS,
};

struct tc_qdisc_htb {
	/* currently no members */
};

struct tc_qdisc {
	ifindex_t ifindex;

	enum tc_qdisc_kind kind;
	union {
		struct tc_qdisc_htb htb;
	} u;
};

/* class definitions */

/* since classes share the same kinds of qdisc, duplicates omitted */
struct tc_class_htb {
	uint64_t rate;
	uint64_t ceil;
};

struct tc_class {
	ifindex_t ifindex;
	uint32_t handle;

	enum tc_qdisc_kind kind;
	union {
		struct tc_class_htb htb;
	} u;
};

/* filter definitions */

/* filter kinds */
enum tc_filter_kind {
	TC_FILTER_UNSPEC,
	TC_FILTER_BPF,
	TC_FILTER_FLOW,
	TC_FILTER_FLOWER,
	TC_FILTER_U32,
};

struct tc_bpf {
	/* TODO: fill in */
};

struct tc_flow {
	/* TODO: fill in */
};

/* what a flower filter does with a frame it matches */
enum tc_flower_action {
	/* hand it to class classid of zebra's htb root qdisc */
	TC_FLOWER_ACTION_CLASSIFY,
	/* drop it (a gact drop action) */
	TC_FLOWER_ACTION_DROP,
	/* anything else, read from the kernel only */
	TC_FLOWER_ACTION_OTHER,
};

struct tc_flower {
	enum tc_flower_action action;
	uint32_t classid;

#define TC_FLOWER_IP_PROTOCOL (1 << 0)
#define TC_FLOWER_SRC_IP (1 << 1)
#define TC_FLOWER_DST_IP (1 << 2)
#define TC_FLOWER_SRC_PORT (1 << 3)
#define TC_FLOWER_DST_PORT (1 << 4)
#define TC_FLOWER_DSFIELD (1 << 5)
#define TC_FLOWER_DST_MAC     (1 << 6)
/* read from the kernel only: a key or restriction not decoded above */
#define TC_FLOWER_OTHER (1 << 7)

	uint32_t filter_bm;

	uint8_t ip_proto;

	struct prefix src_ip;
	struct prefix dst_ip;

	uint16_t src_port_min;
	uint16_t src_port_max;
	uint16_t dst_port_min;
	uint16_t dst_port_max;

	uint8_t dsfield;
	uint8_t dsfield_mask;

	/* matched exactly */
	struct ethaddr dst_mac;
};

struct tc_u32 {
	/* TODO: fill in */
};

/* where on its device a filter sits */
enum tc_filter_parent {
	/* zebra's htb root qdisc */
	TC_FILTER_PARENT_ZEBRA_HTB,
	/* the ingress hook of the device's clsact qdisc */
	TC_FILTER_PARENT_CLSACT_INGRESS,
	/* the egress hook of the same clsact: no client's */
	TC_FILTER_PARENT_CLSACT_EGRESS,
	/* any other parent: only a filter seen in the kernel has it */
	TC_FILTER_PARENT_OTHER,
};

/* the protocol of a filter that matches every protocol (ETH_P_ALL) */
#define TC_PROTOCOL_ALL 0x0003

struct tc_filter {
	ifindex_t ifindex;
	enum tc_filter_parent parent;
	uint32_t handle;

	uint32_t priority;
	uint16_t protocol;

	enum tc_filter_kind kind;

	union {
		struct tc_bpf bpf;
		struct tc_flow flow;
		struct tc_flower flower;
		struct tc_u32 u32;
	} u;
};

/*
 * The result of a tc request (ZEBRA_TC_NOTIFY_OWNER), sent to the client
 * that asked for it.
 */
struct zapi_tc_notify {
	/* the command of the request: ZEBRA_TC_QDISC_INSTALL, ... */
	uint16_t request;
	/* false: the kernel refused it, for the reason in error (an errno) */
	bool done;
	uint32_t error;

	ifindex_t ifindex;
	/* the class or the filter, 0 for a qdisc */
	uint32_t handle;
	/* a filter's preference and protocol, 0 for a qdisc or a class */
	uint32_t priority;
	uint16_t protocol;
};

extern int tc_getrate(const char *str, uint64_t *rate);

extern int zapi_tc_qdisc_encode(uint8_t cmd, struct stream *s,
				struct tc_qdisc *qdisc);
extern int zapi_tc_class_encode(uint8_t cmd, struct stream *s,
				struct tc_class *class);
extern int zapi_tc_filter_encode(uint8_t cmd, struct stream *s,
				 struct tc_filter *filter);
extern void zapi_tc_notify_encode(struct stream *s, const struct zapi_tc_notify *note);
extern bool zapi_tc_notify_decode(struct stream *s, struct zapi_tc_notify *note);

#ifdef __cplusplus
}
#endif

#endif /* _TC_H */
