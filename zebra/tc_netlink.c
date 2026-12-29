// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra Traffic Control (TC) interaction with the kernel using netlink.
 *
 * Copyright (C) 2022 Shichu Yang
 */

#include <zebra.h>

#include <linux/gen_stats.h>
#include <linux/rtnetlink.h>
#include <linux/pkt_cls.h>
#include <linux/pkt_sched.h>
#include <linux/tc_act/tc_gact.h>
#include <linux/tc_act/tc_pedit.h>
#include <linux/tc_act/tc_skbedit.h>
#include <netinet/if_ether.h>
#include <sys/socket.h>

#include "if.h"
#include "prefix.h"
#include "vrf.h"

#include "zebra/zserv.h"
#include "zebra/zebra_ns.h"
#include "zebra/rt.h"
#include "zebra/interface.h"
#include "zebra/debug.h"
#include "zebra/kernel_netlink.h"
#include "zebra/tc_netlink.h"
#include "zebra/zebra_errors.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_tc.h"
#include "zebra/zebra_trace.h"
#include "lib/netlink_parser.h"

#define TC_FREQ_DEFAULT (100)

/* some magic number */
#define TC_MINOR_NOCLASS (0xffffu)

#define TIME_UNITS_PER_SEC (1000000)
#define xmittime(r, s) (TIME_UNITS_PER_SEC * ((double)(s) / (double)(r)))

static uint32_t tc_get_freq(void)
{
	int freq = 0;
	FILE *fp = fopen("/proc/net/psched", "r");

	if (fp) {
		uint32_t nom, denom;

		if (fscanf(fp, "%*08x%*08x%08x%08x", &nom, &denom) == 2) {
			if (nom == 1000000)
				freq = denom;
		}
		fclose(fp);
	}

	return freq == 0 ? TC_FREQ_DEFAULT : freq;
}

static void tc_calc_rate_table(struct tc_ratespec *ratespec, uint32_t *table,
			       uint32_t mtu)
{
	if (mtu == 0)
		mtu = 2047;

	int cell_log = -1;

	if (cell_log < 0) {
		cell_log = 0;
		while ((mtu >> cell_log) > 255)
			cell_log++;
	}

	for (int i = 0; i < 256; i++)
		table[i] = xmittime(ratespec->rate, (i + 1) << cell_log);

	ratespec->cell_align = -1;
	ratespec->cell_log = cell_log;
	ratespec->linklayer = TC_LINKLAYER_ETHERNET;
}

static int tc_flower_get_inet_prefix(const struct prefix *prefix,
				     struct inet_prefix *addr)
{
	addr->family = prefix->family;

	if (addr->family == AF_INET) {
		addr->bytelen = 4;
		addr->bitlen = prefix->prefixlen;
		addr->flags = 0;
		addr->flags |= PREFIXLEN_SPECIFIED;
		addr->flags |= ADDRTYPE_INET;
		memcpy(addr->data, prefix->u.val32, sizeof(prefix->u.val32));
	} else if (addr->family == AF_INET6) {
		addr->bytelen = 16;
		addr->bitlen = prefix->prefixlen;
		addr->flags = 0;
		addr->flags |= PREFIXLEN_SPECIFIED;
		addr->flags |= ADDRTYPE_INET;
		memcpy(addr->data, prefix->u.val, sizeof(prefix->u.val));
	} else {
		return -1;
	}

	return 0;
}

static int tc_flower_get_inet_mask(const struct prefix *prefix,
				   struct inet_prefix *addr)
{
	addr->family = prefix->family;

	if (addr->family == AF_INET) {
		addr->bytelen = 4;
		addr->bitlen = prefix->prefixlen;
		addr->flags = 0;
		addr->flags |= PREFIXLEN_SPECIFIED;
		addr->flags |= ADDRTYPE_INET;
	} else if (addr->family == AF_INET6) {
		addr->bytelen = 16;
		addr->bitlen = prefix->prefixlen;
		addr->flags = 0;
		addr->flags |= PREFIXLEN_SPECIFIED;
		addr->flags |= ADDRTYPE_INET;
	} else {
		return -1;
	}

	memset(addr->data, 0xff, addr->bytelen);

	int rest = prefix->prefixlen;

	for (int i = 0; i < addr->bytelen / 4; i++) {
		if (!rest) {
			addr->data[i] = 0;
		} else if (rest / 32 >= 1) {
			rest -= 32;
		} else {
			addr->data[i] <<= 32 - rest;
			addr->data[i] = htonl(addr->data[i]);
			rest = 0;
		}
	}

	return 0;
}

/*
 * The kernel's parent handle of a filter's place on its device, 0 for a
 * place zebra does not install filters at.
 */
static uint32_t tc_filter_parent_handle(enum tc_filter_parent parent)
{
	switch (parent) {
	case TC_FILTER_PARENT_ZEBRA_HTB:
		return TC_H_MAKE(TC_QDISC_MAJOR_ZEBRA, 0);
	case TC_FILTER_PARENT_CLSACT_INGRESS:
		return TC_H_MAKE(TC_H_CLSACT, TC_H_MIN_INGRESS);
	case TC_FILTER_PARENT_CLSACT_EGRESS:
		return TC_H_MAKE(TC_H_CLSACT, TC_H_MIN_EGRESS);
	case TC_FILTER_PARENT_OTHER:
		break;
	}

	return 0;
}

/*
 * Traffic control queue discipline encoding: zebra's root qdisc (htb,
 * noqueue) is created or replaced, a clsact only created where none is.
 */
static ssize_t netlink_qdisc_msg_encode(int cmd, struct zebra_dplane_ctx *ctx,
					void *data, size_t datalen)
{
	struct nlsock *nl;
	const char *kind_str = NULL;

	struct rtattr *nest;

	struct {
		struct nlmsghdr n;
		struct tcmsg t;
		char buf[0];
	} *req = data;

	if (datalen < sizeof(*req))
		return 0;

	nl = kernel_netlink_nlsock_lookup(dplane_ctx_get_ns_sock(ctx));

	memset(req, 0, sizeof(*req));

	req->n.nlmsg_len = NLMSG_LENGTH(sizeof(struct tcmsg));
	req->n.nlmsg_flags = NLM_F_CREATE | NLM_F_REQUEST;

	req->n.nlmsg_type = cmd;

	req->n.nlmsg_pid = nl->snl.nl_pid;

	req->t.tcm_family = AF_UNSPEC;
	req->t.tcm_ifindex = dplane_ctx_get_ifindex(ctx);
	req->t.tcm_info = 0;
	req->t.tcm_handle = 0;
	req->t.tcm_parent = TC_H_ROOT;

	/* an operator's, decoded only: zebra never creates one */
	if (dplane_ctx_tc_qdisc_get_kind(ctx) == TC_QDISC_INGRESS)
		return 0;

	if (dplane_ctx_tc_qdisc_get_kind(ctx) == TC_QDISC_CLSACT) {
		/*
		 * Shared with the operator's: an existing clsact answers
		 * EEXIST, which is success (netlink_error_is_expected()), and
		 * is never replaced. Never deleted (dplane_tc_qdisc_uninstall()).
		 */
		if (cmd != RTM_NEWQDISC)
			return 0;

		req->n.nlmsg_flags |= NLM_F_EXCL;
		req->t.tcm_parent = TC_H_CLSACT;
		req->t.tcm_handle = TC_H_MAKE(TC_H_CLSACT, 0);

		kind_str = dplane_ctx_tc_qdisc_get_kind_str(ctx);
		if (!nl_attr_put(&req->n, datalen, TCA_KIND, kind_str, strlen(kind_str) + 1))
			return 0;

		return NLMSG_ALIGN(req->n.nlmsg_len);
	}

	req->n.nlmsg_flags |= NLM_F_REPLACE;

	if (cmd == RTM_NEWQDISC) {
		req->t.tcm_handle = TC_H_MAKE(TC_QDISC_MAJOR_ZEBRA, 0);

		kind_str = dplane_ctx_tc_qdisc_get_kind_str(ctx);

		if (!nl_attr_put(&req->n, datalen, TCA_KIND, kind_str, strlen(kind_str) + 1))
			return 0;

		nest = nl_attr_nest(&req->n, datalen, TCA_OPTIONS);

		if (!nest)
			return 0;

		switch (dplane_ctx_tc_qdisc_get_kind(ctx)) {
		case TC_QDISC_HTB: {
			struct tc_htb_glob htb_glob = {
				.rate2quantum = 10,
				.version = 3,
				.defcls = TC_MINOR_NOCLASS};
			if (!nl_attr_put(&req->n, datalen, TCA_HTB_INIT, &htb_glob,
					 sizeof(htb_glob))) {
				return 0;
			}
			break;
		}
		case TC_QDISC_NOQUEUE:
			break;
		default:
			break;
			/* not implemented */
		}

		nl_attr_nest_end(&req->n, nest);
	} else {
		/* ifindex are enough for del/get qdisc */
	}

	return NLMSG_ALIGN(req->n.nlmsg_len);
}

/*
 * Traffic control class encoding
 */
static ssize_t netlink_tclass_msg_encode(int cmd, struct zebra_dplane_ctx *ctx,
					 void *data, size_t datalen)
{
	enum dplane_op_e op = dplane_ctx_get_op(ctx);

	struct nlsock *nl;
	const char *kind_str = NULL;

	struct rtattr *nest;

	struct {
		struct nlmsghdr n;
		struct tcmsg t;
		char buf[0];
	} *req = data;

	if (datalen < sizeof(*req))
		return 0;

	nl = kernel_netlink_nlsock_lookup(dplane_ctx_get_ns_sock(ctx));

	memset(req, 0, sizeof(*req));

	req->n.nlmsg_len = NLMSG_LENGTH(sizeof(struct tcmsg));
	req->n.nlmsg_flags = NLM_F_CREATE | NLM_F_REQUEST;

	if (op == DPLANE_OP_TC_CLASS_UPDATE)
		req->n.nlmsg_flags |= NLM_F_REPLACE;

	req->n.nlmsg_type = cmd;

	req->n.nlmsg_pid = nl->snl.nl_pid;

	req->t.tcm_family = AF_UNSPEC;
	req->t.tcm_ifindex = dplane_ctx_get_ifindex(ctx);

	req->t.tcm_handle = TC_H_MAKE(TC_QDISC_MAJOR_ZEBRA,
				      dplane_ctx_tc_class_get_handle(ctx));
	req->t.tcm_parent = TC_H_MAKE(TC_QDISC_MAJOR_ZEBRA, 0);
	req->t.tcm_info = 0;

	kind_str = dplane_ctx_tc_class_get_kind_str(ctx);

	if (op == DPLANE_OP_TC_CLASS_ADD || op == DPLANE_OP_TC_CLASS_UPDATE) {
		zlog_debug("netlink tclass encoder: op: %s kind: %s handle: %u",
			   op == DPLANE_OP_TC_CLASS_UPDATE ? "update" : "add",
			   kind_str, dplane_ctx_tc_class_get_handle(ctx));

		if (!nl_attr_put(&req->n, datalen, TCA_KIND, kind_str, strlen(kind_str) + 1))
			return 0;

		nest = nl_attr_nest(&req->n, datalen, TCA_OPTIONS);
		if (!nest)
			return 0;

		switch (dplane_ctx_tc_class_get_kind(ctx)) {
		case TC_QDISC_HTB: {
			struct tc_htb_opt htb_opt = {};

			uint64_t rate = dplane_ctx_tc_class_get_rate(ctx),
				 ceil = dplane_ctx_tc_class_get_ceil(ctx);

			uint64_t buffer, cbuffer;

			/* TODO: fetch mtu from interface */
			uint32_t mtu = 1500;

			uint32_t rtab[256];
			uint32_t ctab[256];

			ceil = MAX(rate, ceil);

			htb_opt.rate.rate = (rate >> 32 != 0) ? ~0U : rate;
			htb_opt.ceil.rate = (ceil >> 32 != 0) ? ~0U : ceil;

			buffer = rate / tc_get_freq() + mtu;
			cbuffer = ceil / tc_get_freq() + mtu;

			htb_opt.buffer = buffer;
			htb_opt.cbuffer = cbuffer;

			tc_calc_rate_table(&htb_opt.rate, rtab, mtu);
			tc_calc_rate_table(&htb_opt.ceil, ctab, mtu);

			htb_opt.ceil.mpu = htb_opt.rate.mpu = 0;
			htb_opt.ceil.overhead = htb_opt.rate.overhead = 0;

			if (rate >> 32 != 0) {
				if (!nl_attr_put(&req->n, datalen, TCA_HTB_RATE64, &rate,
						 sizeof(rate)))
					return 0;
			}

			if (ceil >> 32 != 0) {
				if (!nl_attr_put(&req->n, datalen, TCA_HTB_CEIL64, &ceil,
						 sizeof(ceil)))
					return 0;
			}

			if (!nl_attr_put(&req->n, datalen, TCA_HTB_PARMS, &htb_opt,
					 sizeof(htb_opt)))
				return 0;

			if (!nl_attr_put(&req->n, datalen, TCA_HTB_RTAB, rtab, sizeof(rtab)))
				return 0;
			if (!nl_attr_put(&req->n, datalen, TCA_HTB_CTAB, ctab, sizeof(ctab)))
				return 0;
			break;
		}
		default:
			break;
		}

		nl_attr_nest_end(&req->n, nest);
	}

	return NLMSG_ALIGN(req->n.nlmsg_len);
}

static int netlink_tfilter_flower_port_type(uint8_t ip_proto, bool src)
{
	if (ip_proto == IPPROTO_TCP)
		return src ? TCA_FLOWER_KEY_TCP_SRC : TCA_FLOWER_KEY_TCP_DST;
	else if (ip_proto == IPPROTO_UDP)
		return src ? TCA_FLOWER_KEY_UDP_SRC : TCA_FLOWER_KEY_UDP_DST;
	else if (ip_proto == IPPROTO_SCTP)
		return src ? TCA_FLOWER_KEY_SCTP_SRC : TCA_FLOWER_KEY_SCTP_DST;
	else
		return -1;
}

static int netlink_tfilter_flower_put_options(struct nlmsghdr *n, size_t datalen,
					      struct zebra_dplane_ctx *ctx)
{
	struct inet_prefix addr;
	uint32_t flags = 0, classid;
	uint16_t protocol = htons(dplane_ctx_tc_filter_get_eth_proto(ctx));
	uint32_t filter_bm = dplane_ctx_tc_filter_get_filter_bm(ctx);

	if (filter_bm & TC_FLOWER_SRC_IP) {
		const struct prefix *src_p =
			dplane_ctx_tc_filter_get_src_ip(ctx);

		if (tc_flower_get_inet_prefix(src_p, &addr) != 0)
			return -1;

		if (!nl_attr_put(n, datalen,
				 (addr.family == AF_INET) ? TCA_FLOWER_KEY_IPV4_SRC
							  : TCA_FLOWER_KEY_IPV6_SRC,
				 addr.data, addr.bytelen))
			return 0;

		if (tc_flower_get_inet_mask(src_p, &addr) != 0)
			return -1;

		if (!nl_attr_put(n, datalen,
				 (addr.family == AF_INET) ? TCA_FLOWER_KEY_IPV4_SRC_MASK
							  : TCA_FLOWER_KEY_IPV6_SRC_MASK,
				 addr.data, addr.bytelen))
			return 0;
	}

	if (filter_bm & TC_FLOWER_DST_IP) {
		const struct prefix *dst_p =
			dplane_ctx_tc_filter_get_dst_ip(ctx);

		if (tc_flower_get_inet_prefix(dst_p, &addr) != 0)
			return -1;

		if (!nl_attr_put(n, datalen,
				 (addr.family == AF_INET) ? TCA_FLOWER_KEY_IPV4_DST
							  : TCA_FLOWER_KEY_IPV6_DST,
				 addr.data, addr.bytelen))
			return 0;

		if (tc_flower_get_inet_mask(dst_p, &addr) != 0)
			return -1;

		if (!nl_attr_put(n, datalen,
				 (addr.family == AF_INET) ? TCA_FLOWER_KEY_IPV4_DST_MASK
							  : TCA_FLOWER_KEY_IPV6_DST_MASK,
				 addr.data, addr.bytelen))
			return 0;
	}

	if (filter_bm & TC_FLOWER_IP_PROTOCOL) {
		if (!nl_attr_put8(n, datalen, TCA_FLOWER_KEY_IP_PROTO,
				  dplane_ctx_tc_filter_get_ip_proto(ctx)))
			return 0;
	}

	if (filter_bm & TC_FLOWER_SRC_PORT) {
		uint16_t min, max;

		min = dplane_ctx_tc_filter_get_src_port_min(ctx);
		max = dplane_ctx_tc_filter_get_src_port_max(ctx);

		if (max > min) {
			if (!nl_attr_put16(n, datalen, TCA_FLOWER_KEY_PORT_SRC_MIN, htons(min)))
				return 0;
			if (!nl_attr_put16(n, datalen, TCA_FLOWER_KEY_PORT_SRC_MAX, htons(max)))
				return 0;
		} else {
			int type = netlink_tfilter_flower_port_type(
				dplane_ctx_tc_filter_get_ip_proto(ctx), true);

			if (type < 0)
				return -1;

			if (!nl_attr_put16(n, datalen, type, htons(min)))
				return 0;
		}
	}

	if (filter_bm & TC_FLOWER_DST_PORT) {
		uint16_t min = dplane_ctx_tc_filter_get_dst_port_min(ctx),
			 max = dplane_ctx_tc_filter_get_dst_port_max(ctx);

		if (max > min) {
			if (!nl_attr_put16(n, datalen, TCA_FLOWER_KEY_PORT_DST_MIN, htons(min)))
				return 0;

			if (!nl_attr_put16(n, datalen, TCA_FLOWER_KEY_PORT_DST_MAX, htons(max)))
				return 0;
		} else {
			int type = netlink_tfilter_flower_port_type(
				dplane_ctx_tc_filter_get_ip_proto(ctx), false);

			if (type < 0)
				return -1;

			if (!nl_attr_put16(n, datalen, type, htons(min)))
				return 0;
		}
	}

	if (filter_bm & TC_FLOWER_DSFIELD) {
		if (!nl_attr_put8(n, datalen, TCA_FLOWER_KEY_IP_TOS,
				  dplane_ctx_tc_filter_get_dsfield(ctx)))
			return 0;
		if (!nl_attr_put8(n, datalen, TCA_FLOWER_KEY_IP_TOS_MASK,
				  dplane_ctx_tc_filter_get_dsfield_mask(ctx)))
			return 0;
	}

	if (filter_bm & TC_FLOWER_DST_MAC) {
		static const uint8_t exact[ETH_ALEN] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };

		if (!nl_attr_put(n, datalen, TCA_FLOWER_KEY_ETH_DST,
				 dplane_ctx_tc_filter_get_dst_mac(ctx), ETH_ALEN))
			return 0;
		if (!nl_attr_put(n, datalen, TCA_FLOWER_KEY_ETH_DST_MASK, exact, ETH_ALEN))
			return 0;
	}

	switch (dplane_ctx_tc_filter_get_action(ctx)) {
	case TC_FLOWER_ACTION_CLASSIFY:
		classid = TC_H_MAKE(TC_QDISC_MAJOR_ZEBRA, dplane_ctx_tc_filter_get_classid(ctx));
		if (!nl_attr_put32(n, datalen, TCA_FLOWER_CLASSID, classid))
			return 0;
		break;
	case TC_FLOWER_ACTION_DROP: {
		struct tc_gact gact = { .action = TC_ACT_SHOT };
		struct rtattr *acts, *act, *opts;
		static const char kind[] = "gact";

		acts = nl_attr_nest(n, datalen, TCA_FLOWER_ACT);
		if (!acts)
			return 0;
		/* the first action of the list */
		act = nl_attr_nest(n, datalen, 1);
		if (!act)
			return 0;
		if (!nl_attr_put(n, datalen, TCA_ACT_KIND, kind, sizeof(kind)))
			return 0;
		opts = nl_attr_nest(n, datalen, TCA_ACT_OPTIONS);
		if (!opts)
			return 0;
		if (!nl_attr_put(n, datalen, TCA_GACT_PARMS, &gact, sizeof(gact)))
			return 0;
		nl_attr_nest_end(n, opts);
		nl_attr_nest_end(n, act);
		nl_attr_nest_end(n, acts);
		break;
	}
	case TC_FLOWER_ACTION_OTHER:
		/* what a read of the kernel reports, never asked for */
		return 0;
	}

	if (!nl_attr_put32(n, datalen, TCA_FLOWER_FLAGS, flags))
		return 0;

	/* a key on ETH_P_ALL would match no frame: all protocols means no key */
	if (dplane_ctx_tc_filter_get_eth_proto(ctx) != ETH_P_ALL &&
	    !nl_attr_put16(n, datalen, TCA_FLOWER_KEY_ETH_TYPE, protocol))
		return 0;

	return 1;
}

/*
 * Traffic control filter encoding
 */
static ssize_t netlink_tfilter_msg_encode(int cmd, struct zebra_dplane_ctx *ctx,
					  void *data, size_t datalen)
{
	enum dplane_op_e op = dplane_ctx_get_op(ctx);

	struct nlsock *nl;
	const char *kind_str = NULL;

	struct rtattr *nest;

	uint16_t priority;
	uint16_t protocol;

	struct {
		struct nlmsghdr n;
		struct tcmsg t;
		char buf[0];
	} *req = data;

	ssize_t ret = 0;

	if (datalen < sizeof(*req))
		return 0;

	nl = kernel_netlink_nlsock_lookup(dplane_ctx_get_ns_sock(ctx));

	memset(req, 0, sizeof(*req));

	req->n.nlmsg_len = NLMSG_LENGTH(sizeof(struct tcmsg));
	req->n.nlmsg_flags = NLM_F_CREATE | NLM_F_REQUEST;

	if (op == DPLANE_OP_TC_FILTER_UPDATE)
		req->n.nlmsg_flags |= NLM_F_REPLACE;

	req->n.nlmsg_type = cmd;

	req->n.nlmsg_pid = nl->snl.nl_pid;

	req->t.tcm_family = AF_UNSPEC;
	req->t.tcm_ifindex = dplane_ctx_get_ifindex(ctx);

	priority = dplane_ctx_tc_filter_get_priority(ctx);
	protocol = htons(dplane_ctx_tc_filter_get_eth_proto(ctx));

	req->t.tcm_info = TC_H_MAKE(priority << 16, protocol);
	req->t.tcm_handle = dplane_ctx_tc_filter_get_handle(ctx);
	req->t.tcm_parent = tc_filter_parent_handle(dplane_ctx_tc_filter_get_parent(ctx));
	if (!req->t.tcm_parent)
		return 0;

	kind_str = dplane_ctx_tc_filter_get_kind_str(ctx);

	if (op == DPLANE_OP_TC_FILTER_ADD || op == DPLANE_OP_TC_FILTER_UPDATE) {
		if (!nl_attr_put(&req->n, datalen, TCA_KIND, kind_str, strlen(kind_str) + 1))
			return 0;

		zlog_debug(
			"netlink tfilter encoder: op: %s priority: %u protocol: %u kind: %s handle: %u filter_bm: %u ip_proto: %u",
			op == DPLANE_OP_TC_FILTER_UPDATE ? "update" : "add",
			priority, protocol, kind_str,
			dplane_ctx_tc_filter_get_handle(ctx),
			dplane_ctx_tc_filter_get_filter_bm(ctx),
			dplane_ctx_tc_filter_get_ip_proto(ctx));

		nest = nl_attr_nest(&req->n, datalen, TCA_OPTIONS);
		if (!nest)
			return 0;

		switch (dplane_ctx_tc_filter_get_kind(ctx)) {
		case TC_FILTER_FLOWER: {
			ret = netlink_tfilter_flower_put_options(&req->n, datalen, ctx);
			if (ret <= 0)
				return 0;
			break;
		}
		default:
			break;
		}
		nl_attr_nest_end(&req->n, nest);
	}

	return NLMSG_ALIGN(req->n.nlmsg_len);
}

static ssize_t netlink_newqdisc_msg_encoder(struct zebra_dplane_ctx *ctx,
					    void *buf, size_t buflen)
{
	return netlink_qdisc_msg_encode(RTM_NEWQDISC, ctx, buf, buflen);
}

static ssize_t netlink_delqdisc_msg_encoder(struct zebra_dplane_ctx *ctx,
					    void *buf, size_t buflen)
{
	return netlink_qdisc_msg_encode(RTM_DELQDISC, ctx, buf, buflen);
}

static ssize_t netlink_newtclass_msg_encoder(struct zebra_dplane_ctx *ctx,
					     void *buf, size_t buflen)
{
	return netlink_tclass_msg_encode(RTM_NEWTCLASS, ctx, buf, buflen);
}

static ssize_t netlink_deltclass_msg_encoder(struct zebra_dplane_ctx *ctx,
					     void *buf, size_t buflen)
{
	return netlink_tclass_msg_encode(RTM_DELTCLASS, ctx, buf, buflen);
}

static ssize_t netlink_newtfilter_msg_encoder(struct zebra_dplane_ctx *ctx,
					      void *buf, size_t buflen)
{
	return netlink_tfilter_msg_encode(RTM_NEWTFILTER, ctx, buf, buflen);
}

static ssize_t netlink_deltfilter_msg_encoder(struct zebra_dplane_ctx *ctx,
					      void *buf, size_t buflen)
{
	return netlink_tfilter_msg_encode(RTM_DELTFILTER, ctx, buf, buflen);
}

enum netlink_msg_status
netlink_put_tc_qdisc_update_msg(struct nl_batch *bth,
				struct zebra_dplane_ctx *ctx)
{
	enum dplane_op_e op;
	enum netlink_msg_status ret;

	op = dplane_ctx_get_op(ctx);

	if (op == DPLANE_OP_TC_QDISC_INSTALL) {
		ret = netlink_batch_add_msg(
			bth, ctx, netlink_newqdisc_msg_encoder, false);
	} else if (op == DPLANE_OP_TC_QDISC_UNINSTALL) {
		ret = netlink_batch_add_msg(
			bth, ctx, netlink_delqdisc_msg_encoder, false);
	} else {
		return FRR_NETLINK_ERROR;
	}

	return ret;
}

enum netlink_msg_status
netlink_put_tc_class_update_msg(struct nl_batch *bth,
				struct zebra_dplane_ctx *ctx)
{
	enum dplane_op_e op;
	enum netlink_msg_status ret;

	op = dplane_ctx_get_op(ctx);

	if (op == DPLANE_OP_TC_CLASS_ADD || op == DPLANE_OP_TC_CLASS_UPDATE) {
		ret = netlink_batch_add_msg(
			bth, ctx, netlink_newtclass_msg_encoder, false);
	} else if (op == DPLANE_OP_TC_CLASS_DELETE) {
		ret = netlink_batch_add_msg(
			bth, ctx, netlink_deltclass_msg_encoder, false);
	} else {
		return FRR_NETLINK_ERROR;
	}

	return ret;
}

enum netlink_msg_status
netlink_put_tc_filter_update_msg(struct nl_batch *bth,
				 struct zebra_dplane_ctx *ctx)
{
	enum dplane_op_e op;
	enum netlink_msg_status ret;

	op = dplane_ctx_get_op(ctx);

	if (op == DPLANE_OP_TC_FILTER_ADD) {
		ret = netlink_batch_add_msg(
			bth, ctx, netlink_newtfilter_msg_encoder, false);
	} else if (op == DPLANE_OP_TC_FILTER_UPDATE) {
		/*
		 * Replace will fail if either filter type or the number of
		 * filter options is changed, so DEL then NEW
		 *
		 * TFILTER may have refs to TCLASS.
		 */

		(void)netlink_batch_add_msg(
			bth, ctx, netlink_deltfilter_msg_encoder, false);
		ret = netlink_batch_add_msg(
			bth, ctx, netlink_newtfilter_msg_encoder, false);
	} else if (op == DPLANE_OP_TC_FILTER_DELETE) {
		ret = netlink_batch_add_msg(
			bth, ctx, netlink_deltfilter_msg_encoder, false);
	} else {
		return FRR_NETLINK_ERROR;
	}

	return ret;
}

/*
 * Request queue discipline from the kernel
 */
static int netlink_request_qdiscs(const struct netlink_table *t, struct netlink_read *rd)
{
	struct {
		struct nlmsghdr n;
		struct tcmsg tc;
	} req;

	memset(&req, 0, sizeof(req));
	req.n.nlmsg_type = t->type;
	req.n.nlmsg_flags = NLM_F_ROOT | NLM_F_MATCH | NLM_F_REQUEST;
	req.n.nlmsg_len = NLMSG_LENGTH(sizeof(struct tcmsg));
	req.tc.tcm_family = t->family;

	return netlink_request(t->nl, &req, rd);
}

/* Request the filters at a hook of the device t->arg */
static int netlink_request_filters_at(const struct netlink_table *t, struct netlink_read *rd,
				      enum tc_filter_parent hook)
{
	struct {
		struct nlmsghdr n;
		struct tcmsg tc;
	} req;

	memset(&req, 0, sizeof(req));
	req.n.nlmsg_type = t->type;
	req.n.nlmsg_flags = NLM_F_ROOT | NLM_F_MATCH | NLM_F_REQUEST;
	req.n.nlmsg_len = NLMSG_LENGTH(sizeof(struct tcmsg));
	req.tc.tcm_family = t->family;
	req.tc.tcm_ifindex = t->arg;
	req.tc.tcm_parent = tc_filter_parent_handle(hook);

	return netlink_request(t->nl, &req, rd);
}

static int netlink_request_filters(const struct netlink_table *t, struct netlink_read *rd)
{
	return netlink_request_filters_at(t, rd, TC_FILTER_PARENT_CLSACT_INGRESS);
}

static int netlink_request_filters_egress(const struct netlink_table *t, struct netlink_read *rd)
{
	return netlink_request_filters_at(t, rd, TC_FILTER_PARENT_CLSACT_EGRESS);
}

int netlink_qdisc_change(struct nlmsghdr *h, int startup, void *arg)
{
	struct tcmsg *tcm;
	enum tc_qdisc_kind kind = TC_QDISC_UNSPEC;

	int len;
	struct rtattr *tb[TCA_MAX + 1];

	frrtrace(2, frr_zebra, netlink_tc_qdisc_change, h, startup);

	len = h->nlmsg_len - NLMSG_LENGTH(sizeof(struct tcmsg));

	if (len < 0) {
		flog_err(EC_ZEBRA_NETLINK_LENGTH_ERROR,
			 "%s: Message received from netlink is of a broken size %d %zu", __func__,
			 h->nlmsg_len, (size_t)NLMSG_LENGTH(sizeof(struct tcmsg)));
		return -1;
	}

	tcm = NLMSG_DATA(h);
	netlink_parse_rtattr(tb, TCA_MAX, TCA_RTA(tcm), len);

	if (RTA_DATA(tb[TCA_KIND]))
		kind = tc_qdisc_str2kind((const char *)RTA_DATA(tb[TCA_KIND]));

	enum dplane_tc_qdisc_notify_e notify_type = (h->nlmsg_type == RTM_NEWQDISC)
							    ? DPLANE_TC_QDISC_NOTIFY_NEW
							    : DPLANE_TC_QDISC_NOTIFY_DEL;

	/*
	 * Hand the decoded fields off to the zebra master pthread.
	 * The dplane thread is purely a decoder here -- the policy
	 * (e.g. cleaning up a leftover zebra-owned qdisc at startup)
	 * is decided by zebra_tc_qdisc_handle_notify() in the master
	 * thread.
	 */
	dplane_tc_qdisc_notify_enqueue(notify_type, !!startup, kind, tcm->tcm_ifindex,
				       TC_H_MAJ(tcm->tcm_handle),
				       tb[TCA_INGRESS_BLOCK] || tb[TCA_EGRESS_BLOCK]);

	return 0;
}

int netlink_tclass_change(struct nlmsghdr *h, int startup, void *arg)
{
	struct tcmsg *tcm;

	int len;
	struct rtattr *tb[TCA_MAX + 1];

	frrtrace(2, frr_zebra, netlink_tc_class_change, h, startup);

	len = h->nlmsg_len - NLMSG_LENGTH(sizeof(struct tcmsg));

	if (len < 0) {
		flog_err(EC_ZEBRA_NETLINK_LENGTH_ERROR,
			 "%s: Message received from netlink is of a broken size %d %zu", __func__,
			 h->nlmsg_len, (size_t)NLMSG_LENGTH(sizeof(struct tcmsg)));
		return -1;
	}

	tcm = NLMSG_DATA(h);
	netlink_parse_rtattr(tb, TCA_MAX, TCA_RTA(tcm), len);


	if (tb[TCA_OPTIONS] != NULL) {
		struct rtattr *options[TCA_HTB_MAX + 1];

		netlink_parse_rtattr_nested(options, TCA_HTB_MAX,
					    tb[TCA_OPTIONS]);

		/* TODO: more details */
		/* struct tc_htb_opt *opt = RTA_DATA(options[TCA_HTB_PARMS]); */
	}

	return 0;
}

/* The place of a filter seen in the kernel on its device. */
static enum tc_filter_parent tc_filter_parent_of(uint32_t handle)
{
	if (handle == tc_filter_parent_handle(TC_FILTER_PARENT_CLSACT_INGRESS))
		return TC_FILTER_PARENT_CLSACT_INGRESS;
	if (handle == tc_filter_parent_handle(TC_FILTER_PARENT_CLSACT_EGRESS))
		return TC_FILTER_PARENT_CLSACT_EGRESS;
	if (handle == tc_filter_parent_handle(TC_FILTER_PARENT_ZEBRA_HTB))
		return TC_FILTER_PARENT_ZEBRA_HTB;

	return TC_FILTER_PARENT_OTHER;
}

/* Whether a flower filter's actions are exactly one plain gact drop. */
static bool netlink_tfilter_drops(struct rtattr *act)
{
	struct rtattr *acts[TCA_ACT_MAX_PRIO + 1];
	struct rtattr *a[TCA_ACT_MAX + 1];
	struct rtattr *g[TCA_GACT_MAX + 1];
	const struct tc_gact *parms;
	uint n = 0;

	netlink_parse_rtattr_nested(acts, TCA_ACT_MAX_PRIO, act);
	for (uint i = 1; i <= TCA_ACT_MAX_PRIO; i++)
		n += !!acts[i];
	if (n != 1 || !acts[1])
		return false;
	netlink_parse_rtattr_nested(a, TCA_ACT_MAX, acts[1]);
	if (!a[TCA_ACT_KIND] || !a[TCA_ACT_OPTIONS] ||
	    strncmp(RTA_DATA(a[TCA_ACT_KIND]), "gact", RTA_PAYLOAD(a[TCA_ACT_KIND])))
		return false;
	netlink_parse_rtattr_nested(g, TCA_GACT_MAX, a[TCA_ACT_OPTIONS]);
	if (!g[TCA_GACT_PARMS] || RTA_PAYLOAD(g[TCA_GACT_PARMS]) < sizeof(*parms) ||
	    g[TCA_GACT_PROB])
		return false;
	parms = RTA_DATA(g[TCA_GACT_PARMS]);
	return parms->action == TC_ACT_SHOT;
}

/*
 * A flower filter as the kernel reports it: the destination MAC only when
 * it is matched whole, TC_FLOWER_OTHER for any other key or restriction
 * (another device, not in software), the action drop only when it is one
 * plain gact drop.
 */
static void netlink_tfilter_flower(struct tc_flower *fl, struct rtattr *options)
{
	static const uint8_t whole[ETH_ALEN] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
	struct rtattr *opts[TCA_FLOWER_MAX + 1];

	netlink_parse_rtattr_nested(opts, TCA_FLOWER_MAX, options);
	fl->action = opts[TCA_FLOWER_ACT] && netlink_tfilter_drops(opts[TCA_FLOWER_ACT])
			     ? TC_FLOWER_ACTION_DROP
			     : TC_FLOWER_ACTION_OTHER;
	for (int t = TCA_FLOWER_UNSPEC + 1; t <= TCA_FLOWER_MAX; t++) {
		if (!opts[t])
			continue;
		switch (t) {
		case TCA_FLOWER_KEY_ETH_DST:
			if (RTA_PAYLOAD(opts[t]) >= ETH_ALEN && opts[TCA_FLOWER_KEY_ETH_DST_MASK] &&
			    RTA_PAYLOAD(opts[TCA_FLOWER_KEY_ETH_DST_MASK]) >= ETH_ALEN &&
			    !memcmp(RTA_DATA(opts[TCA_FLOWER_KEY_ETH_DST_MASK]), whole, ETH_ALEN)) {
				memcpy(&fl->dst_mac, RTA_DATA(opts[t]), ETH_ALEN);
				fl->filter_bm |= TC_FLOWER_DST_MAC;
			} else
				fl->filter_bm |= TC_FLOWER_OTHER;
			break;
		case TCA_FLOWER_KEY_ETH_DST_MASK:
		case TCA_FLOWER_ACT:
		case TCA_FLOWER_CLASSID:
		case TCA_FLOWER_IN_HW_COUNT:
			break;
		case TCA_FLOWER_FLAGS:
			if (RTA_PAYLOAD(opts[t]) >= sizeof(uint32_t) &&
			    (*(uint32_t *)RTA_DATA(opts[t]) & TCA_CLS_FLAGS_SKIP_SW))
				fl->filter_bm |= TC_FLOWER_OTHER;
			break;
		default:
			fl->filter_bm |= TC_FLOWER_OTHER;
			break;
		}
	}
}

int netlink_tfilter_change(struct nlmsghdr *h, int startup, void *arg)
{
	struct tcmsg *tcm;
	struct tc_filter filter = {};
	uint32_t chain = 0;

	int len;
	struct rtattr *tb[TCA_MAX + 1];

	frrtrace(2, frr_zebra, netlink_tc_filter_change, h, startup);

	len = h->nlmsg_len - NLMSG_LENGTH(sizeof(struct tcmsg));

	if (len < 0) {
		flog_err(EC_ZEBRA_NETLINK_LENGTH_ERROR,
			 "%s: Message received from netlink is of a broken size %d %zu", __func__,
			 h->nlmsg_len, (size_t)NLMSG_LENGTH(sizeof(struct tcmsg)));
		return -1;
	}

	tcm = NLMSG_DATA(h);
	netlink_parse_rtattr(tb, TCA_MAX, TCA_RTA(tcm), len);

	/* a filter of a shared block names no device */
	if ((uint32_t)tcm->tcm_ifindex == TCM_IFINDEX_MAGIC_BLOCK)
		return 0;

	filter.ifindex = tcm->tcm_ifindex;
	filter.parent = tc_filter_parent_of(tcm->tcm_parent);
	filter.priority = TC_H_MAJ(tcm->tcm_info) >> 16;
	filter.protocol = ntohs(TC_H_MIN(tcm->tcm_info));
	filter.handle = tcm->tcm_handle;
	if (tb[TCA_KIND])
		filter.kind = tc_filter_str2kind((const char *)RTA_DATA(tb[TCA_KIND]));
	if (tb[TCA_CHAIN] && RTA_PAYLOAD(tb[TCA_CHAIN]) >= sizeof(uint32_t))
		chain = *(uint32_t *)RTA_DATA(tb[TCA_CHAIN]);

	if (filter.kind == TC_FILTER_FLOWER && tb[TCA_OPTIONS])
		netlink_tfilter_flower(&filter.u.flower, tb[TCA_OPTIONS]);

	/* decoded only: what an event means is decided in the main thread */
	dplane_tc_filter_notify_enqueue(h->nlmsg_type == RTM_DELTFILTER, !!startup, chain, &filter);

	return 0;
}

/*
 * zebra's own filters at the hooks of a clsact (zebra_tc_ident.h)
 */

struct tc_req {
	struct nlmsghdr n;
	struct tcmsg t;
	char buf[];
};

static bool tc_req_init(struct tc_req *req, size_t datalen, uint16_t type, uint16_t flags,
			ifindex_t ifindex)
{
	if (datalen < sizeof(*req))
		return false;
	memset(req, 0, sizeof(*req));
	req->n.nlmsg_len = NLMSG_LENGTH(sizeof(struct tcmsg));
	req->n.nlmsg_flags = NLM_F_REQUEST | flags;
	req->n.nlmsg_type = type;
	req->t.tcm_family = AF_UNSPEC;
	req->t.tcm_ifindex = ifindex;
	return true;
}

static const char *tc_own_kind(const struct zebra_tc_own *own)
{
	return own->kind == ZEBRA_TC_KIND_FW ? "fw" : "flower";
}

/* The key and the kind, which every write names whole. */
static bool tc_own_req(const struct zebra_tc_own *own, struct tc_req *req, size_t datalen,
		       uint16_t type, uint16_t flags, ifindex_t ifindex)
{
	const char *kind = tc_own_kind(own);

	/* a 0 is a wildcard to the kernel */
	assert(own->kind != ZEBRA_TC_KIND_OTHER && own->key.pref && own->key.protocol &&
	       own->key.handle);
	if (!tc_req_init(req, datalen, type, flags, ifindex))
		return false;
	req->t.tcm_parent = tc_filter_parent_handle(own->key.parent);
	req->t.tcm_info = TC_H_MAKE((uint32_t)own->key.pref << 16, htons(own->key.protocol));
	req->t.tcm_handle = own->key.handle;
	return nl_attr_put(&req->n, datalen, TCA_KIND, kind, strlen(kind) + 1) &&
	       nl_attr_put32(&req->n, datalen, TCA_CHAIN, own->key.chain);
}

/* The action pedit with one key, which is what the kernel tells again */
struct tc_edit_parms {
	struct tc_pedit_sel sel;
	struct tc_pedit_key key;
};
_Static_assert(offsetof(struct tc_edit_parms, key) == sizeof(struct tc_pedit_sel),
	       "the key stands behind the selector");

/* pedit writes words of four bytes, in the order of the frame: (word & mask) ^ val */
static struct tc_edit_parms tc_edit_make(const struct zebra_tc_content *c)
{
	struct tc_edit_parms parms = { .sel = { .action = TC_ACT_UNSPEC, .nkeys = 1 },
				       .key = { .mask = UINT32_MAX, .off = c->edit_at & ~3u } };

	((uint8_t *)&parms.key.mask)[c->edit_at & 3] = ~c->edit_mask;
	((uint8_t *)&parms.key.val)[c->edit_at & 3] = c->edit;
	return parms;
}

/* Into *c if the action writes one byte as zebra does. More keys, or a place of them, do more */
static void tc_edit_read(struct zebra_tc_content *c, const struct tc_edit_parms *parms)
{
	const uint8_t *mask = (const uint8_t *)&parms->key.mask;
	struct zebra_tc_content one = { .act = ZEBRA_TC_ACT_EDIT };
	struct tc_edit_parms same;
	unsigned int at = 0;

	while (at < 3 && mask[at] == UINT8_MAX)
		at++;
	if (parms->sel.nkeys != 1 || parms->sel.action != TC_ACT_UNSPEC || parms->sel.flags ||
	    parms->key.off > UINT8_MAX - 3)
		return;
	one.edit_at = parms->key.off + at;
	one.edit = ((const uint8_t *)&parms->key.val)[at];
	one.edit_mask = ~mask[at];
	same = tc_edit_make(&one);
	if (!one.edit_mask || (one.edit & ~one.edit_mask) ||
	    memcmp(&same.key, &parms->key, sizeof(same.key)))
		return;
	c->act = one.act;
	c->edit_at = one.edit_at;
	c->edit = one.edit;
	c->edit_mask = one.edit_mask;
}

static bool tc_own_put_action(struct nlmsghdr *n, size_t datalen, int type,
			      const struct zebra_tc_content *c)
{
	/* without counters per CPU, which nobody reads */
	const struct nla_bitfield32 flags = { .value = TCA_ACT_FLAGS_NO_PERCPU_STATS,
					      .selector = TCA_ACT_FLAGS_NO_PERCPU_STATS };
	const bool mark = c->act == ZEBRA_TC_ACT_MARK;
	const bool edit = c->act == ZEBRA_TC_ACT_EDIT;
	const char *kind = mark ? "skbedit" : edit ? "pedit" : "gact";
	struct rtattr *acts, *act, *opts;

	acts = nl_attr_nest(n, datalen, type);
	act = acts ? nl_attr_nest(n, datalen, 1) : NULL;
	if (!act || !nl_attr_put(n, datalen, TCA_ACT_KIND, kind, strlen(kind) + 1) ||
	    !nl_attr_put(n, datalen, TCA_ACT_FLAGS, &flags, sizeof(flags)))
		return false;
	opts = nl_attr_nest(n, datalen, TCA_ACT_OPTIONS);
	if (!opts)
		return false;
	if (mark) {
		const struct tc_skbedit parms = { .action = TC_ACT_UNSPEC };

		if (!nl_attr_put(n, datalen, TCA_SKBEDIT_PARMS, &parms, sizeof(parms)) ||
		    !nl_attr_put32(n, datalen, TCA_SKBEDIT_MARK, c->mark) ||
		    !nl_attr_put32(n, datalen, TCA_SKBEDIT_MASK, c->mark_mask))
			return false;
	} else if (edit) {
		const struct tc_edit_parms parms = tc_edit_make(c);

		if (!nl_attr_put(n, datalen, TCA_PEDIT_PARMS, &parms, sizeof(parms)))
			return false;
	} else {
		const struct tc_gact parms = {
			.action = c->act == ZEBRA_TC_ACT_JUMP	? TC_ACT_GOTO_CHAIN | (int)c->chain
				  : c->act == ZEBRA_TC_ACT_PASS ? TC_ACT_OK
								: TC_ACT_SHOT
		};

		if (!nl_attr_put(n, datalen, TCA_GACT_PARMS, &parms, sizeof(parms)))
			return false;
	}
	nl_attr_nest_end(n, opts);
	nl_attr_nest_end(n, act);
	nl_attr_nest_end(n, acts);
	return true;
}

static const uint8_t tc_mac_group[ETH_ALEN] = { 0x01 };
static const uint8_t tc_mac_whole[ETH_ALEN] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };

static bool tc_own_put_match(struct nlmsghdr *n, size_t datalen, const struct zebra_tc_content *c)
{
	struct in6_addr whole;

	switch (c->match) {
	case ZEBRA_TC_MATCH_OTHER:
		return false;
	case ZEBRA_TC_MATCH_ALL:
		return true;
	case ZEBRA_TC_MATCH_GROUP:
		return nl_attr_put(n, datalen, TCA_FLOWER_KEY_ETH_DST, tc_mac_group, ETH_ALEN) &&
		       nl_attr_put(n, datalen, TCA_FLOWER_KEY_ETH_DST_MASK, tc_mac_group, ETH_ALEN);
	case ZEBRA_TC_MATCH_MAC:
		return nl_attr_put(n, datalen, TCA_FLOWER_KEY_ETH_DST, &c->mac, ETH_ALEN) &&
		       nl_attr_put(n, datalen, TCA_FLOWER_KEY_ETH_DST_MASK, tc_mac_whole, ETH_ALEN);
	case ZEBRA_TC_MATCH_TUNNEL_SRC:
		memset(&whole, 0xff, sizeof(whole));
		if (IS_IPADDR_V4(&c->tunnel_src))
			return nl_attr_put(n, datalen, TCA_FLOWER_KEY_ENC_IPV4_SRC,
					   &c->tunnel_src.ipaddr_v4, IPV4_MAX_BYTELEN) &&
			       nl_attr_put(n, datalen, TCA_FLOWER_KEY_ENC_IPV4_SRC_MASK, &whole,
					   IPV4_MAX_BYTELEN);
		return nl_attr_put(n, datalen, TCA_FLOWER_KEY_ENC_IPV6_SRC,
				   &c->tunnel_src.ipaddr_v6, IPV6_MAX_BYTELEN) &&
		       nl_attr_put(n, datalen, TCA_FLOWER_KEY_ENC_IPV6_SRC_MASK, &whole,
				   IPV6_MAX_BYTELEN);
	case ZEBRA_TC_MATCH_VLAN:
		/* the kernel takes the ID in the order of the host and tells it so */
		return nl_attr_put16(n, datalen, TCA_FLOWER_KEY_ETH_TYPE, htons(ETH_P_8021Q)) &&
		       nl_attr_put16(n, datalen, TCA_FLOWER_KEY_VLAN_ID, c->vid);
	case ZEBRA_TC_MATCH_MISS:
		return nl_attr_put8(n, datalen, TCA_FLOWER_L2_MISS, 1);
	case ZEBRA_TC_MATCH_MARK:
		return nl_attr_put32(n, datalen, TCA_FW_MASK, c->fw_mask);
	}
	return false;
}

size_t netlink_tc_own_put(const struct zebra_tc_own *own, ifindex_t ifindex, void *data,
			  size_t datalen)
{
	const bool fw = own->kind == ZEBRA_TC_KIND_FW;
	struct tc_req *req = data;
	struct rtattr *nest;

	/* what a look tells of a filter that zebra cannot write */
	assert(own->content.act != ZEBRA_TC_ACT_OTHER &&
	       own->content.match != ZEBRA_TC_MATCH_OTHER &&
	       fw == (own->content.match == ZEBRA_TC_MATCH_MARK));
	if (!tc_own_req(own, req, datalen, RTM_NEWTFILTER, NLM_F_CREATE | NLM_F_EXCL, ifindex))
		return 0;
	nest = nl_attr_nest(&req->n, datalen, TCA_OPTIONS);
	if (!nest || !tc_own_put_match(&req->n, datalen, &own->content) ||
	    !tc_own_put_action(&req->n, datalen, fw ? TCA_FW_ACT : TCA_FLOWER_ACT, &own->content))
		return 0;
	nl_attr_nest_end(&req->n, nest);
	return NLMSG_ALIGN(req->n.nlmsg_len);
}

size_t netlink_tc_own_delete(const struct zebra_tc_own *own, ifindex_t ifindex, void *data,
			     size_t datalen)
{
	struct tc_req *req = data;

	if (!tc_own_req(own, req, datalen, RTM_DELTFILTER, 0, ifindex))
		return 0;
	return NLMSG_ALIGN(req->n.nlmsg_len);
}

size_t netlink_tc_own_get(const struct zebra_tc_own *own, ifindex_t ifindex, void *data,
			  size_t datalen)
{
	struct tc_req *req = data;

	if (!tc_own_req(own, req, datalen, RTM_GETTFILTER, 0, ifindex))
		return 0;
	return NLMSG_ALIGN(req->n.nlmsg_len);
}

size_t netlink_tc_clsact_put(ifindex_t ifindex, void *data, size_t datalen)
{
	static const char kind[] = "clsact";
	struct tc_req *req = data;

	if (!tc_req_init(req, datalen, RTM_NEWQDISC, NLM_F_CREATE | NLM_F_EXCL, ifindex))
		return 0;
	req->t.tcm_parent = TC_H_CLSACT;
	req->t.tcm_handle = TC_H_MAKE(TC_H_CLSACT, 0);
	if (!nl_attr_put(&req->n, datalen, TCA_KIND, kind, sizeof(kind)))
		return 0;
	return NLMSG_ALIGN(req->n.nlmsg_len);
}

size_t netlink_tc_place_get(ifindex_t ifindex, void *data, size_t datalen)
{
	struct tc_req *req = data;

	/* without the echo the kernel answers a get with nothing */
	if (!tc_req_init(req, datalen, RTM_GETQDISC, NLM_F_ECHO, ifindex))
		return 0;
	req->t.tcm_parent = TC_H_CLSACT;
	return NLMSG_ALIGN(req->n.nlmsg_len);
}

/*
 * The attributes of a filter in a look. Unlike netlink_parse_rtattr() this
 * tells an attribute beyond max (*unknown) and one that is cut (false).
 */
static bool tc_look_attrs(struct rtattr **tb, int max, struct rtattr *rta, int len, bool *unknown)
{
	memset(tb, 0, sizeof(*tb) * (max + 1));
	for (; RTA_OK(rta, len); rta = RTA_NEXT(rta, len)) {
		int type = rta->rta_type & NLA_TYPE_MASK;

		if (type > max)
			*unknown = true;
		else
			tb[type] = rta;
	}
	return len <= 0;
}

static bool tc_look_nested(struct rtattr **tb, int max, const struct rtattr *nest, bool *unknown)
{
	return tc_look_attrs(tb, max, RTA_DATA(nest), RTA_PAYLOAD(nest), unknown);
}

static bool tc_look_u32(const struct rtattr *rta, uint32_t *value)
{
	if (RTA_PAYLOAD(rta) < sizeof(*value))
		return false;
	memcpy(value, RTA_DATA(rta), sizeof(*value));
	return true;
}

/* Whether the attribute is the string word, or any string if that is NULL. */
static bool tc_look_str(const struct rtattr *rta, const char *word)
{
	if (!RTA_PAYLOAD(rta) || !memchr(RTA_DATA(rta), '\0', RTA_PAYLOAD(rta)))
		return false;
	return !word || !strcmp(RTA_DATA(rta), word);
}

/*
 * The last attributes known here, newer than those of the header this is built
 * with: how many devices hold an action, and a warning of a driver's.
 */
#define TC_LOOK_ACT_MAX 10
#define TC_LOOK_MAX	16
_Static_assert(TCA_ACT_MAX <= TC_LOOK_ACT_MAX && TCA_MAX <= TC_LOOK_MAX,
	       "attributes nobody has looked at");

/* TCA_STATS_PKT64, for a header that is older: only where 32 bits are too few */
#define TC_LOOK_STATS_PKT64 8

/* the kernel tells the octets and the packets without the hole behind them */
#define TC_LOOK_BASIC_LEN (offsetof(struct gnet_stats_basic, packets) + sizeof(uint32_t))

/* The frames the action counted, 0 where that is not told. */
static uint64_t tc_look_frames(const struct rtattr *rta)
{
	struct rtattr *a[TC_LOOK_ACT_MAX + 1], *s[TC_LOOK_STATS_PKT64 + 1];
	struct gnet_stats_basic basic;
	uint64_t frames;
	bool unknown;

	if (!tc_look_nested(a, TC_LOOK_ACT_MAX, rta, &unknown) || !a[TCA_ACT_STATS] ||
	    !tc_look_nested(s, TC_LOOK_STATS_PKT64, a[TCA_ACT_STATS], &unknown) ||
	    !s[TCA_STATS_BASIC] || RTA_PAYLOAD(s[TCA_STATS_BASIC]) < TC_LOOK_BASIC_LEN)
		return 0;
	if (s[TC_LOOK_STATS_PKT64] && RTA_PAYLOAD(s[TC_LOOK_STATS_PKT64]) >= sizeof(frames)) {
		memcpy(&frames, RTA_DATA(s[TC_LOOK_STATS_PKT64]), sizeof(frames));
		return frames;
	}
	memset(&basic, 0, sizeof(basic));
	memcpy(&basic, RTA_DATA(s[TCA_STATS_BASIC]), TC_LOOK_BASIC_LEN);
	return basic.packets;
}

/*
 * One action: what it does as far as zebra writes such a one, into *c, which
 * comes empty, and what it does to the mark. false: it cannot be read.
 */
static bool tc_look_action(struct zebra_tc_content *c, const struct rtattr *rta,
			   enum zebra_tc_marks *marks, bool *unknown)
{
	/* the actions that leave the mark as it is, whatever they hold */
	static const char *const quiet[] = {
		"gact", "mirred", "police", "vlan", "tunnel_key", "pedit",
	};
	struct rtattr *a[TC_LOOK_ACT_MAX + 1];

	*marks = ZEBRA_TC_MARKS_UNREADABLE;
	if (!tc_look_nested(a, TC_LOOK_ACT_MAX, rta, unknown) || !a[TCA_ACT_KIND] ||
	    !tc_look_str(a[TCA_ACT_KIND], NULL))
		return false;
	for (size_t i = 0; i < array_size(quiet); i++)
		if (tc_look_str(a[TCA_ACT_KIND], quiet[i]))
			*marks = ZEBRA_TC_MARKS_NOT;
	if (!a[TCA_ACT_OPTIONS])
		return false;

	if (tc_look_str(a[TCA_ACT_KIND], "gact")) {
		struct rtattr *g[TCA_GACT_MAX + 1];
		struct tc_gact parms;

		if (!tc_look_nested(g, TCA_GACT_MAX, a[TCA_ACT_OPTIONS], unknown) ||
		    !g[TCA_GACT_PARMS] || RTA_PAYLOAD(g[TCA_GACT_PARMS]) < sizeof(parms))
			return false;
		memcpy(&parms, RTA_DATA(g[TCA_GACT_PARMS]), sizeof(parms));
		if (g[TCA_GACT_PROB])
			return true;
		if (parms.action == TC_ACT_SHOT)
			c->act = ZEBRA_TC_ACT_DROP;
		else if (parms.action == TC_ACT_OK)
			c->act = ZEBRA_TC_ACT_PASS;
		else if (TC_ACT_EXT_CMP(parms.action, TC_ACT_GOTO_CHAIN)) {
			c->act = ZEBRA_TC_ACT_JUMP;
			c->chain = parms.action & TC_ACT_EXT_VAL_MASK;
		}
		return true;
	}
	if (tc_look_str(a[TCA_ACT_KIND], "pedit")) {
		struct rtattr *p[TCA_PEDIT_MAX + 1];
		struct tc_edit_parms parms;

		if (!tc_look_nested(p, TCA_PEDIT_MAX, a[TCA_ACT_OPTIONS], unknown))
			return false;
		/* the other form of the parameters has keys that zebra does not write */
		if (!p[TCA_PEDIT_PARMS] || RTA_PAYLOAD(p[TCA_PEDIT_PARMS]) < sizeof(parms))
			return !!p[TCA_PEDIT_PARMS_EX];
		memcpy(&parms, RTA_DATA(p[TCA_PEDIT_PARMS]), sizeof(parms));
		tc_edit_read(c, &parms);
		return true;
	}
	if (tc_look_str(a[TCA_ACT_KIND], "skbedit")) {
		struct rtattr *s[TCA_SKBEDIT_MAX + 1];
		struct tc_skbedit parms;
		uint32_t mask = UINT32_MAX;
		bool more = false;

		if (!tc_look_nested(s, TCA_SKBEDIT_MAX, a[TCA_ACT_OPTIONS], unknown) ||
		    !s[TCA_SKBEDIT_PARMS] || RTA_PAYLOAD(s[TCA_SKBEDIT_PARMS]) < sizeof(parms))
			return false;
		memcpy(&parms, RTA_DATA(s[TCA_SKBEDIT_PARMS]), sizeof(parms));
		if (!s[TCA_SKBEDIT_MARK]) {
			*marks = ZEBRA_TC_MARKS_NOT;
			return true;
		}
		if (!tc_look_u32(s[TCA_SKBEDIT_MARK], &c->mark) ||
		    (s[TCA_SKBEDIT_MASK] && !tc_look_u32(s[TCA_SKBEDIT_MASK], &mask)))
			return false;
		c->mark_mask = mask;
		*marks = zebra_tc_marks_of(mask);
		for (int t = TCA_SKBEDIT_UNSPEC + 1; t <= TCA_SKBEDIT_MAX; t++)
			more |= s[t] && t != TCA_SKBEDIT_TM && t != TCA_SKBEDIT_PARMS &&
				t != TCA_SKBEDIT_MARK && t != TCA_SKBEDIT_MASK &&
				t != TCA_SKBEDIT_PAD;
		if (parms.action == TC_ACT_UNSPEC && !more)
			c->act = ZEBRA_TC_ACT_MARK;
	}
	return true;
}

/*
 * The actions of a filter. Only a single one is what zebra writes. The mark is
 * told if one action alone writes it: which of several run, and what they leave
 * in it together, nobody can say here.
 */
static void tc_look_actions(struct zebra_tc_seen *seen, const struct rtattr *rta)
{
	struct zebra_tc_content *c = &seen->content;
	struct rtattr *acts[TCA_ACT_MAX_PRIO + 1];
	unsigned int count = 0, writers = 0;
	bool more = false;

	seen->marks = ZEBRA_TC_MARKS_UNREADABLE;
	if (!tc_look_nested(acts, TCA_ACT_MAX_PRIO, rta, &more) || more)
		return;
	seen->marks = ZEBRA_TC_MARKS_NOT;
	for (int i = 0; i <= TCA_ACT_MAX_PRIO; i++) {
		struct zebra_tc_content one = {};
		enum zebra_tc_marks marks;
		bool read;

		if (!acts[i])
			continue;
		read = tc_look_action(&one, acts[i], &marks, &seen->unknown);
		if (++count == 1)
			seen->frames = tc_look_frames(acts[i]);
		if (count == 1 && read) {
			c->act = one.act;
			c->chain = one.chain;
			c->edit_at = one.edit_at;
			c->edit = one.edit;
			c->edit_mask = one.edit_mask;
		} else {
			c->act = ZEBRA_TC_ACT_OTHER;
			c->chain = 0;
			c->edit_at = c->edit = c->edit_mask = 0;
		}

		if (marks == ZEBRA_TC_MARKS_NOT && !one.mark_mask)
			continue;
		if (++writers == 1) {
			c->mark = one.mark;
			c->mark_mask = one.mark_mask;
			seen->marks = marks;
			continue;
		}
		c->mark = 0;
		c->mark_mask = 0;
		if (seen->marks != ZEBRA_TC_MARKS_NOT || marks != ZEBRA_TC_MARKS_NOT)
			seen->marks = ZEBRA_TC_MARKS_UNREADABLE;
	}
}

/* A flower filter's match, ZEBRA_TC_MATCH_OTHER unless zebra writes such a one. */
static void tc_look_flower(struct zebra_tc_seen *seen, struct rtattr **o)
{
	struct zebra_tc_content *c = &seen->content;
	const struct rtattr *key = NULL, *mask = NULL;
	enum zebra_tc_match match = ZEBRA_TC_MATCH_ALL;
	uint32_t flags = 0;
	uint16_t vid;

	for (int t = TCA_FLOWER_UNSPEC + 1; t <= TCA_FLOWER_MAX; t++) {
		if (!o[t])
			continue;
		switch (t) {
		case TCA_FLOWER_ACT:
		case TCA_FLOWER_IN_HW_COUNT:
		case TCA_FLOWER_KEY_ETH_DST_MASK:
		case TCA_FLOWER_KEY_ENC_IPV4_SRC_MASK:
		case TCA_FLOWER_KEY_ENC_IPV6_SRC_MASK:
			continue;
		case TCA_FLOWER_FLAGS:
			/* of what is told about hardware only this counts */
			if (!tc_look_u32(o[t], &flags) || CHECK_FLAG(flags, TCA_CLS_FLAGS_SKIP_SW))
				return;
			continue;
		case TCA_FLOWER_KEY_ETH_DST:
		case TCA_FLOWER_KEY_ENC_IPV4_SRC:
		case TCA_FLOWER_KEY_ENC_IPV6_SRC:
		case TCA_FLOWER_KEY_VLAN_ID:
		case TCA_FLOWER_L2_MISS:
			/* zebra's have one key */
			if (key)
				return;
			key = o[t];
			match = t == TCA_FLOWER_KEY_ETH_DST   ? ZEBRA_TC_MATCH_MAC
				: t == TCA_FLOWER_KEY_VLAN_ID ? ZEBRA_TC_MATCH_VLAN
				: t == TCA_FLOWER_L2_MISS     ? ZEBRA_TC_MATCH_MISS
							      : ZEBRA_TC_MATCH_TUNNEL_SRC;
			if (match == ZEBRA_TC_MATCH_MAC || match == ZEBRA_TC_MATCH_TUNNEL_SRC)
				mask = o[t + 1];
			continue;
		default:
			return;
		}
	}

	if (match == ZEBRA_TC_MATCH_MAC) {
		if (!mask || RTA_PAYLOAD(key) < ETH_ALEN || RTA_PAYLOAD(mask) < ETH_ALEN)
			return;
		if (!memcmp(RTA_DATA(mask), tc_mac_group, ETH_ALEN)) {
			if (memcmp(RTA_DATA(key), tc_mac_group, ETH_ALEN))
				return;
			match = ZEBRA_TC_MATCH_GROUP;
		} else if (!memcmp(RTA_DATA(mask), tc_mac_whole, ETH_ALEN))
			memcpy(&c->mac, RTA_DATA(key), ETH_ALEN);
		else
			return;
	} else if (match == ZEBRA_TC_MATCH_TUNNEL_SRC) {
		const bool v4 = key == o[TCA_FLOWER_KEY_ENC_IPV4_SRC];
		const size_t len = v4 ? IPV4_MAX_BYTELEN : IPV6_MAX_BYTELEN;
		struct in6_addr whole;

		memset(&whole, 0xff, sizeof(whole));
		if (!mask || RTA_PAYLOAD(key) < len || RTA_PAYLOAD(mask) < len ||
		    memcmp(RTA_DATA(mask), &whole, len))
			return;
		c->tunnel_src.ipa_type = v4 ? IPADDR_V4 : IPADDR_V6;
		memcpy(&c->tunnel_src.ip, RTA_DATA(key), len);
	} else if (match == ZEBRA_TC_MATCH_VLAN) {
		if (RTA_PAYLOAD(key) < sizeof(vid))
			return;
		memcpy(&vid, RTA_DATA(key), sizeof(vid));
		c->vid = vid;
	} else if (match == ZEBRA_TC_MATCH_MISS) {
		/* 0 is a key too: what the bridge does not flood */
		if (RTA_PAYLOAD(key) < 1 || *(const uint8_t *)RTA_DATA(key) != 1)
			return;
	}
	c->match = match;
}

static void tc_look_fw(struct zebra_tc_seen *seen, struct rtattr **o)
{
	/* the kernel does not tell the mask of all bits */
	uint32_t mask = UINT32_MAX;

	for (int t = TCA_FW_UNSPEC + 1; t <= TCA_FW_MAX; t++)
		if (o[t] && t != TCA_FW_ACT && t != TCA_FW_MASK)
			return;
	if (o[TCA_FW_MASK] && !tc_look_u32(o[TCA_FW_MASK], &mask))
		return;
	seen->content.fw_mask = mask;
	seen->content.match = ZEBRA_TC_MATCH_MARK;
}

/* What a filter holds, by the attributes of its kind. */
static void tc_look_content(struct zebra_tc_seen *seen, const struct rtattr *kind,
			    const struct rtattr *options)
{
	/* the kinds of others whose actions can be read too */
	static const struct {
		const char *kind;
		int max;
		int act;
	} kinds[] = {
		{ "flower", TCA_FLOWER_MAX, TCA_FLOWER_ACT },
		{ "fw", TCA_FW_MAX, TCA_FW_ACT },
		{ "matchall", TCA_MATCHALL_MAX, TCA_MATCHALL_ACT },
		{ "u32", TCA_U32_MAX, TCA_U32_ACT },
		{ "basic", TCA_BASIC_MAX, TCA_BASIC_ACT },
	};
	struct rtattr *o[TCA_FLOWER_MAX + 1];

	/* the kernel's largest set of options, for which there is room */
	assert(TCA_FLOWER_MAX >= TCA_U32_MAX && TCA_FLOWER_MAX >= TCA_MATCHALL_MAX &&
	       TCA_FLOWER_MAX >= TCA_BASIC_MAX && TCA_FLOWER_MAX >= TCA_FW_MAX);

	seen->marks = ZEBRA_TC_MARKS_UNREADABLE;
	for (size_t i = 0; i < array_size(kinds); i++) {
		if (!tc_look_str(kind, kinds[i].kind))
			continue;
		if (!tc_look_nested(o, kinds[i].max, options, &seen->unknown))
			return;
		if (o[kinds[i].act])
			tc_look_actions(seen, o[kinds[i].act]);
		else
			seen->marks = ZEBRA_TC_MARKS_NOT;
		if (seen->kind == ZEBRA_TC_KIND_FLOWER)
			tc_look_flower(seen, o);
		else if (seen->kind == ZEBRA_TC_KIND_FW)
			tc_look_fw(seen, o);
		return;
	}
}

static int tc_look_fail(struct zebra_tc_look *look)
{
	if (!look->error)
		look->error = EBADMSG;
	return -1;
}

int netlink_tc_look_place(struct nlmsghdr *h, int startup, void *arg)
{
	struct zebra_tc_look *look = ((struct tc_look_read *)arg)->look;
	struct rtattr *tb[TC_LOOK_MAX + 1];
	const struct tcmsg *t = NLMSG_DATA(h);
	uint32_t block = 0;
	bool unknown = false;

	if (h->nlmsg_type != RTM_NEWQDISC || h->nlmsg_len < NLMSG_LENGTH(sizeof(*t)) ||
	    t->tcm_ifindex != look->ifindex || t->tcm_parent != TC_H_CLSACT ||
	    !tc_look_attrs(tb, TC_LOOK_MAX, TCA_RTA(t), TCA_PAYLOAD(h), &unknown) || !tb[TCA_KIND])
		return tc_look_fail(look);

	if (tb[TCA_INGRESS_BLOCK]) {
		if (!tc_look_u32(tb[TCA_INGRESS_BLOCK], &block))
			return tc_look_fail(look);
		look->shared_ingress = !!block;
	}
	if (tb[TCA_EGRESS_BLOCK]) {
		if (!tc_look_u32(tb[TCA_EGRESS_BLOCK], &block))
			return tc_look_fail(look);
		look->shared_egress = !!block;
	}
	if (tc_look_str(tb[TCA_KIND], "clsact"))
		look->place = ZEBRA_TC_PLACE_CLSACT;
	else if (tc_look_str(tb[TCA_KIND], "ingress"))
		look->place = ZEBRA_TC_PLACE_INGRESS;
	else
		return tc_look_fail(look);
	return 0;
}

void netlink_tc_look_hook(struct tc_look_read *r, enum tc_filter_parent hook)
{
	r->hook = hook;
	r->head_held = false;
	r->filled = false;
}

/*
 * A preference of a chain has one protocol and one kind at a time. With others
 * it is a new one, which came while the kernel told its filters.
 */
static bool tc_look_same_group(const struct zebra_tc_seen *a, const struct zebra_tc_seen *b)
{
	return a->key.chain == b->key.chain && a->key.pref == b->key.pref &&
	       a->key.protocol == b->key.protocol && a->kind == b->kind;
}

/* A head that no filter came behind stands for the preference. */
void netlink_tc_look_hook_end(struct tc_look_read *r)
{
	if (r->head_held)
		zebra_tc_look_add(r->look, &r->head);
	r->head_held = false;
}

int netlink_tc_look_filter(struct nlmsghdr *h, int startup, void *arg)
{
	struct tc_look_read *r = arg;
	struct zebra_tc_look *look = r->look;
	const struct tcmsg *t = NLMSG_DATA(h);
	struct rtattr *tb[TC_LOOK_MAX + 1];
	struct zebra_tc_seen seen = {};

	if (h->nlmsg_type != RTM_NEWTFILTER || h->nlmsg_len < NLMSG_LENGTH(sizeof(*t)) ||
	    t->tcm_ifindex != look->ifindex ||
	    !tc_look_attrs(tb, TC_LOOK_MAX, TCA_RTA(t), TCA_PAYLOAD(h), &seen.unknown) ||
	    !tb[TCA_KIND] || !tc_look_str(tb[TCA_KIND], NULL) || !tb[TCA_CHAIN] ||
	    !tc_look_u32(tb[TCA_CHAIN], &seen.key.chain))
		return tc_look_fail(look);
	/*
	 * On a plain ingress qdisc the kernel tells the hook that a request
	 * named last, whoever sent it.
	 */
	if (look->place != ZEBRA_TC_PLACE_INGRESS &&
	    t->tcm_parent != tc_filter_parent_handle(r->hook))
		return tc_look_fail(look);

	seen.key.parent = r->hook;
	seen.key.pref = TC_H_MAJ(t->tcm_info) >> 16;
	seen.key.protocol = ntohs(TC_H_MIN(t->tcm_info));
	seen.key.handle = t->tcm_handle;
	if (tc_look_str(tb[TCA_KIND], "flower"))
		seen.kind = ZEBRA_TC_KIND_FLOWER;
	else if (tc_look_str(tb[TCA_KIND], "fw"))
		seen.kind = ZEBRA_TC_KIND_FW;

	if (!tb[TCA_OPTIONS] && !seen.key.handle) {
		if (r->filled && tc_look_same_group(&r->filled_by, &seen))
			return 0;
		netlink_tc_look_hook_end(r);
		r->head = seen;
		r->head_held = true;
		return 0;
	}

	if (r->head_held && tc_look_same_group(&r->head, &seen))
		r->head_held = false;
	netlink_tc_look_hook_end(r);
	r->filled = true;
	r->filled_by = seen;
	if (tb[TCA_OPTIONS])
		tc_look_content(&seen, tb[TCA_KIND], tb[TCA_OPTIONS]);
	else
		seen.marks = ZEBRA_TC_MARKS_UNREADABLE;
	zebra_tc_look_add(look, &seen);
	return 0;
}

/* The largest request: a filter with the two addresses of an IPv6 match. */
union tc_own_buf {
	struct nlmsghdr n;
	char data[512];
};

/*
 * Send the request of rd with an acknowledgement and read what comes back: 0
 * or a negative errno.
 */
static int tc_own_talk(struct nlsock *nl, const struct zebra_dplane_info *dp_info,
		       union tc_own_buf *req, size_t len, struct netlink_read *rd,
		       netlink_parse_filter_t filter, void *arg)
{
	int err = 0;

	if (!len)
		return -EMSGSIZE;
	req->n.nlmsg_flags |= NLM_F_ACK;
	if (netlink_request(nl, req, rd) < 0)
		return rd->sock_err ? -rd->sock_err : -EINVAL;
	netlink_parse_read(filter, nl, dp_info, rd, false, arg, &err);
	return err ? err : netlink_read_result(rd);
}

/*
 * What stands at the ingress place, into look->place, asked with the number
 * seq. The kernel's word that nothing does, or
 * that there is no such device, is an answer. The place comes as a message of
 * its own before the acknowledgement. That alone says that nothing stands there
 * any more: a device that had a qdisc there keeps the place when it is deleted,
 * and the kernel leaves an empty one out of what it tells.
 */
static void tc_own_place(struct nlsock *nl, const struct zebra_dplane_info *dp_info, uint32_t seq,
			 struct zebra_tc_look *look)
{
	struct netlink_read rd = { .seq = seq, .expect = NETLINK_EXPECT_ONE };
	struct tc_look_read r = { .look = look };
	union tc_own_buf req;
	int err;

	err = tc_own_talk(nl, dp_info, &req, netlink_tc_place_get(look->ifindex, &req, sizeof(req)),
			  &rd, netlink_tc_look_place, &r);
	if (err == -ENOENT)
		look->place = ZEBRA_TC_PLACE_NONE;
	else if (err == -ENODEV)
		look->place = ZEBRA_TC_PLACE_NO_DEVICE;
	else if (err)
		look->error = -err;
	else if (look->place == ZEBRA_TC_PLACE_UNKNOWN && !look->error)
		look->place = ZEBRA_TC_PLACE_NONE;
	else {
		/* the acknowledgement: the kernel's last word, which counts too */
		rd = (struct netlink_read){ .seq = seq, .expect = NETLINK_EXPECT_ONE };
		netlink_parse_read(netlink_talk_filter, nl, dp_info, &rd, false, NULL, &err);
		if (!err)
			err = netlink_read_result(&rd);
		if (err && !look->error)
			look->error = -err;
	}
}

/* All filters of a hook, with NETLINK_TABLE_TRIES numbers from seq on. */
static void tc_own_hook(struct nlsock *nl, const struct zebra_dplane_info *dp_info, uint32_t seq,
			enum tc_filter_parent hook, struct tc_look_read *r)
{
	struct netlink_table t = {
		.what = "the tc filters of a hook",
		.nl = nl,
		.dp_info = dp_info,
		.seq = seq,
		.request = hook == TC_FILTER_PARENT_CLSACT_EGRESS ? netlink_request_filters_egress
								  : netlink_request_filters,
		.family = AF_UNSPEC,
		.type = RTM_GETTFILTER,
		.arg = r->look->ifindex,
		.filter = netlink_tc_look_filter,
		.filter_arg = r,
	};
	int err;

	netlink_tc_look_hook(r, hook);
	err = netlink_table_read(&t);
	if (err && !r->look->error)
		r->look->error = -err;
	netlink_tc_look_hook_end(r);
}

/*
 * The questions of a look are several, and the qdisc says how the filters are
 * read and which hooks there are. So it is asked for again behind them: if
 * another one stands there now, nobody can say whose filters were read.
 * Somebody who puts the first one back meanwhile is not noticed here, the
 * kernel tells every listener of the qdiscs that went.
 */
static void tc_own_look(struct nlsock *nl, const struct zebra_dplane_info *dp_info,
			struct zebra_tc_look *look)
{
	const uint32_t hooks_seq = dp_info->seq + 1;
	struct zebra_tc_look again = { .ifindex = look->ifindex };
	struct tc_look_read r = { .look = look };
	bool ingress, egress;

	tc_own_place(nl, dp_info, dp_info->seq, look);
	/* no question about filters tells that there is no qdisc */
	if (look->error ||
	    (look->place != ZEBRA_TC_PLACE_CLSACT && look->place != ZEBRA_TC_PLACE_INGRESS))
		return;
	ingress = !look->shared_ingress;
	egress = !look->shared_egress && look->place == ZEBRA_TC_PLACE_CLSACT;
	if (ingress)
		tc_own_hook(nl, dp_info, hooks_seq, TC_FILTER_PARENT_CLSACT_INGRESS, &r);
	if (!look->error && egress)
		tc_own_hook(nl, dp_info, hooks_seq + NETLINK_TABLE_TRIES,
			    TC_FILTER_PARENT_CLSACT_EGRESS, &r);
	if (look->error || (!ingress && !egress))
		return;

	tc_own_place(nl, dp_info, hooks_seq + 2 * NETLINK_TABLE_TRIES, &again);
	if (again.error)
		look->error = again.error;
	else if (!zebra_tc_look_same_place(look, &again))
		look->error = EAGAIN;
}

/* The accepts that are sent in one call. */
#define TC_ACCEPTS_TOGETHER 100

struct tc_accept_msg {
	struct zebra_tc_vlans_row row;
	bool said;
	int err;
};

static bool tc_accept_said(void *owner, struct nlmsghdr *h, int err)
{
	struct tc_accept_msg *msg = owner;

	/* the kernel answers a write with its word alone, 0 or an errno */
	if (h->nlmsg_type != NLMSG_ERROR)
		return false;
	msg->said = true;
	msg->err = err;
	return true;
}

/* What the call says of each of its messages. ret: 0, or why answers are missing. */
static void tc_accepts_result(struct zebra_tc_vlans_result *result,
			      const struct tc_accept_msg *owners, size_t n, int ret)
{
	for (size_t i = 0; i < n; i++) {
		if (!owners[i].said && ret) {
			result->lost++;
			continue;
		}
		if (!owners[i].said || !owners[i].err) {
			result->taken++;
			continue;
		}
		if (!result->refused++) {
			result->refused_error = owners[i].err;
			result->refused_row = owners[i].row;
		}
	}
	result->unsent -= n;
	result->lost_error = -ret;
}

/*
 * The accepts of a port, some in a call. The kernel works on them in their
 * order and only the last of a call asks for an answer: once that is there, one
 * in front of it without an error was taken. A call that fails is the last one.
 */
static int tc_own_vlans(struct nlsock *nl, const struct zebra_dplane_info *dp_info,
			struct dplane_tc_own *own)
{
	static union {
		struct nlmsghdr n;
		char data[TC_ACCEPTS_TOGETHER * sizeof(union tc_own_buf)];
	} buf;
	struct netlink_batch_msg msgs[TC_ACCEPTS_TOGETHER];
	struct tc_accept_msg owners[TC_ACCEPTS_TOGETHER];
	struct zebra_tc_vlans_row row;
	uint32_t seq = dp_info->seq;
	unsigned int next = 0;
	int ret = 0;

	while (!ret && own->result.unsent) {
		struct nlmsghdr *last = NULL;
		size_t len = 0, n = 0;

		while (n < TC_ACCEPTS_TOGETHER && zebra_tc_vlans_next(own->vlans, &next, &row)) {
			void *at = buf.data + len;
			struct zebra_tc_own filter;
			size_t size = 0;

			if (zebra_tc_own_make_accept(&filter, &row))
				size = row.put ? netlink_tc_own_put(&filter, own->ifindex, at,
								    sizeof(union tc_own_buf))
					       : netlink_tc_own_delete(&filter, own->ifindex, at,
								       sizeof(union tc_own_buf));
			assert(size);
			last = at;
			last->nlmsg_seq = seq;
			owners[n] = (struct tc_accept_msg){ .row = row };
			msgs[n] = (struct netlink_batch_msg){
				.seq = seq++,
				.owner = &owners[n],
				.offset = len,
			};
			n++;
			len += NLMSG_ALIGN(size);
		}
		assert(last);
		last->nlmsg_flags |= NLM_F_ACK;
		ret = netlink_talk_together(nl, &buf, len, msgs, n, tc_accept_said);
		tc_accepts_result(&own->result, owners, n, ret);
	}
	return zebra_tc_vlans_error(&own->result);
}

void kernel_tc_own(struct zebra_dplane_ctx *ctx)
{
	const struct zebra_dplane_info *dp_info = dplane_ctx_get_ns(ctx);
	struct nlsock *nl = kernel_netlink_nlsock_lookup(dplane_ctx_get_ns_sock(ctx));
	struct netlink_read rd = netlink_read_reserved(dp_info, NETLINK_EXPECT_ONE);
	struct dplane_tc_own *own = dplane_ctx_get_tc_own(ctx);
	union tc_own_buf req;
	size_t len = 0;

	/* no socket: the kernel is not asked */
	if (!nl)
		return;

	/* a refused write is told to who asked: another may have come before it */
	rd.errors_told = true;

	switch (own->ask) {
	case DPLANE_TC_OWN_LOOK:
		own->look.ifindex = own->ifindex;
		tc_own_look(nl, dp_info, &own->look);
		own->error = own->look.error;
		return;
	case DPLANE_TC_OWN_PUT:
		len = netlink_tc_own_put(&own->filter, own->ifindex, &req, sizeof(req));
		break;
	case DPLANE_TC_OWN_DELETE:
		len = netlink_tc_own_delete(&own->filter, own->ifindex, &req, sizeof(req));
		break;
	case DPLANE_TC_OWN_CLSACT:
		len = netlink_tc_clsact_put(own->ifindex, &req, sizeof(req));
		break;
	case DPLANE_TC_OWN_VLANS:
		own->error = tc_own_vlans(nl, dp_info, own);
		return;
	}
	own->error = -tc_own_talk(nl, dp_info, &req, len, &rd, netlink_talk_filter, NULL);
}

void kernel_read_tc_filters(struct zebra_dplane_ctx *ctx)
{
	const struct zebra_dplane_info *dp_info = dplane_ctx_get_ns(ctx);
	struct netlink_table t = {
		.what = "tc filters",
		.dp_info = dp_info,
		.seq = dp_info->seq,
		.request = netlink_request_filters,
		.family = AF_UNSPEC,
		.type = RTM_GETTFILTER,
		.arg = dplane_ctx_get_ifindex(ctx),
		.filter = netlink_tfilter_change,
		.startup = true,
	};
	struct nlsock *nl;
	int nl_err;

	nl = kernel_netlink_nlsock_lookup(dplane_ctx_get_ns_sock(ctx));
	if (!nl) {
		dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_FAILURE);
		return;
	}

	t.nl = nl;
	nl_err = netlink_table_read(&t);
	if (nl_err)
		dplane_ctx_set_errno(ctx, -nl_err);

	/* a read that did not get the whole dump failed, and passed no filter on */
	dplane_ctx_set_status(ctx, nl_err ? ZEBRA_DPLANE_REQUEST_FAILURE
					  : ZEBRA_DPLANE_REQUEST_SUCCESS);
}

void kernel_read_tc_qdisc(struct zebra_dplane_ctx *ctx)
{
	const struct zebra_dplane_info *dp_info = dplane_ctx_get_ns(ctx);
	struct netlink_table t = {
		.what = "qdiscs",
		.dp_info = dp_info,
		.seq = dp_info->seq,
		.request = netlink_request_qdiscs,
		.family = AF_UNSPEC,
		.type = RTM_GETQDISC,
		.filter = netlink_qdisc_change,
		.startup = true,
	};
	struct nlsock *nl;
	int nl_err;

	nl = kernel_netlink_nlsock_lookup(dplane_ctx_get_ns_sock(ctx));
	if (!nl) {
		dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_FAILURE);
		if (dplane_ctx_get_startup(ctx))
			zebra_dplane_startup_stage(ZEBRA_DPLANE_FINISHED_READING);
		return;
	}

	t.nl = nl;
	nl_err = netlink_table_read(&t);

	/* Pass any error reported by the kernel up to the main pthread. */
	if (nl_err)
		dplane_ctx_set_errno(ctx, -nl_err);

	/* a read that did not get the whole table failed, and took no qdisc */
	dplane_ctx_set_status(ctx, nl_err ? ZEBRA_DPLANE_REQUEST_FAILURE
					  : ZEBRA_DPLANE_REQUEST_SUCCESS);

	/*
	 * Signal that startup reads are finished, also after a failed read:
	 * zebra keeps no state from the qdiscs, a failed read is read again
	 * later (zebra_tc.c). Any platform-specific implementation of this
	 * function must do the same once it has finished reading all TC
	 * data, so that zebra can advance from ZEBRA_DPLANE_ADDRESSES_READ to
	 * ZEBRA_DPLANE_FINISHED_READING. A read again does not signal it.
	 */
	if (dplane_ctx_get_startup(ctx))
		zebra_dplane_startup_stage(ZEBRA_DPLANE_FINISHED_READING);
}
