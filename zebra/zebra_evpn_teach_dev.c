// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The pair of devices that the frames for the switches below segments go through:
 * the kernel's half
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/if.h>
#include <linux/if_ether.h>
#include <linux/if_link.h>
#include <linux/if_packet.h>
#include <linux/pkt_cls.h>
#include <linux/pkt_sched.h>
#include <linux/rtnetlink.h>
#include <linux/tc_act/tc_gact.h>
#include <linux/tc_act/tc_mirred.h>
#include <linux/tc_act/tc_skbedit.h>
#include <linux/veth.h>

#include "lib/log.h"
#include "lib/monotime.h"
#include "lib/netlink_parser.h"
#include "lib/privs.h"

#include "zebra/debug.h"
#include "zebra/kernel_netlink.h"
#include "zebra/zebra_evpn_teach.h"
#include "zebra/zebra_evpn_teach_dev.h"
#include "zebra/zebra_evpn_teach_pair.h"
#include "zebra/zebra_ns.h"

extern struct zebra_privs_t zserv_privs;

/* what is sent into the one comes in at the other */
#define DEV_INTO "frr-teach"
#define DEV_OUT	 "frr-teach-out"
#define DEV_TEXT "zebra teaches the switches of single-active segments"

/*
 * The mark of both ends: the kernel's number for a group of devices, which it sets as it
 * makes them. An alias can only come behind that, and a zebra that dies in between would
 * leave a pair that the next one takes for somebody else's.
 */
#define DEV_MARK 0x46525254u

/* the filter of a port, by the frame's mark, and behind them the drop of the rest */
#define PREF_PORT 1
#define PREF_DROP 2

static struct {
	struct zevpn_pair pair;
	/* counts how often the filters were made anew, never 0 */
	uint32_t made;
	/* fd is a socket at the end that is sent into, mark: what it has set */
	bool open;
	int fd;
	ifindex_t mark;
	struct ethaddr mac;
	/* one that the last look has proven to be zebra's */
	ifindex_t remove;
} td;

static int64_t dev_now(void)
{
	struct timeval now;

	monotime(&now);
	return now.tv_sec * INT64_C(1000) + now.tv_usec / 1000;
}

/* ---- the messages ---- */

struct dev_msg {
	struct nlmsghdr n;
	union {
		struct ifinfomsg ifi;
		struct tcmsg tcm;
	};
	char buf[512];
};

/* 0, or the errno. A message that did not fit is one of a programmer */
static int dev_talk(struct dev_msg *msg, uint16_t type, uint16_t flags,
		    netlink_parse_filter_t filter, void *arg)
{
	struct zebra_ns *zns = zebra_ns_get();
	int err = 0;

	if (zns->netlink_cmd.sock < 0)
		return ENOTCONN;
	msg->n.nlmsg_type = type;
	msg->n.nlmsg_flags = NLM_F_REQUEST | flags;
	msg->n.nlmsg_pid = zns->netlink_cmd.snl.nl_pid;
	if (netlink_talk(filter ? filter : netlink_talk_filter, &msg->n, NETLINK_EXPECT_ONE,
			 &zns->netlink_cmd, zns, false, arg, &err) < 0 ||
	    err)
		return err ? abs(err) : EIO;
	return 0;
}

static struct dev_msg link_msg(ifindex_t ifindex)
{
	return (struct dev_msg){ .n.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg)),
				 .ifi.ifi_index = ifindex };
}

static bool put_text(struct dev_msg *msg, int type, const char *text)
{
	return nl_attr_put(&msg->n, sizeof(*msg), type, text, strlen(text) + 1);
}

/* ---- the look ---- */

struct dev_link {
	struct zevpn_pair_link link;
	struct ethaddr mac;
};

static bool attr_u32(const struct rtattr *a, uint32_t *value)
{
	if (!a || RTA_PAYLOAD(a) < sizeof(*value))
		return false;
	memcpy(value, RTA_DATA(a), sizeof(*value));
	return true;
}

static int link_answer(struct nlmsghdr *h, int startup, void *arg)
{
	struct rtattr *tb[IFLA_MAX + 1], *info[IFLA_INFO_MAX + 1] = {};
	const int len = h->nlmsg_len - NLMSG_LENGTH(sizeof(struct ifinfomsg));
	struct ifinfomsg *ifi = NLMSG_DATA(h);
	struct dev_link *dev = arg;
	uint32_t group, peer;

	if (h->nlmsg_type != RTM_NEWLINK || len < 0)
		return 0;
	netlink_parse_rtattr(tb, IFLA_MAX, IFLA_RTA(ifi), len);
	if (tb[IFLA_LINKINFO])
		netlink_parse_rtattr_nested(info, IFLA_INFO_MAX, tb[IFLA_LINKINFO]);
	dev->link = (struct zevpn_pair_link){
		.there = true,
		.proven = info[IFLA_INFO_KIND] &&
			  RTA_PAYLOAD(info[IFLA_INFO_KIND]) >= sizeof("veth") &&
			  !memcmp(RTA_DATA(info[IFLA_INFO_KIND]), "veth", sizeof("veth")) &&
			  attr_u32(tb[IFLA_GROUP], &group) && group == DEV_MARK,
		.up = CHECK_FLAG(ifi->ifi_flags, IFF_UP),
		.enslaved = tb[IFLA_MASTER],
		.ifindex = ifi->ifi_index,
	};
	/* the number of an end in another namespace says nothing here */
	if (!tb[IFLA_LINK_NETNSID] && attr_u32(tb[IFLA_LINK], &peer))
		dev->link.peer = peer;
	if (tb[IFLA_ADDRESS] && RTA_PAYLOAD(tb[IFLA_ADDRESS]) == ETH_ALEN)
		memcpy(&dev->mac, RTA_DATA(tb[IFLA_ADDRESS]), ETH_ALEN);
	return 0;
}

/* 0 also when no device has the name */
static int link_read(struct dev_link *dev, const char *name)
{
	struct dev_msg msg = link_msg(IFINDEX_INTERNAL);
	int err;

	memset(dev, 0, sizeof(*dev));
	if (!put_text(&msg, IFLA_IFNAME, name))
		return EMSGSIZE;
	err = dev_talk(&msg, RTM_GETLINK, 0, link_answer, dev);
	return err == ENODEV ? 0 : err;
}

static bool link_gone(ifindex_t ifindex)
{
	struct dev_msg msg = link_msg(ifindex);
	struct dev_link dev;

	return dev_talk(&msg, RTM_GETLINK, 0, link_answer, &dev) == ENODEV;
}

static struct zevpn_pair_event dev_look(void)
{
	struct zevpn_pair_event ev = { .type = ZEVPN_PAIR_EV_SEEN };
	struct dev_link into, out;

	ev.error = link_read(&into, DEV_INTO);
	if (!ev.error)
		ev.error = link_read(&out, DEV_OUT);
	if (ev.error)
		return ev;
	ev.seen = zevpn_pair_judge(&into.link, &out.link, &td.remove);
	if (ev.seen == ZEVPN_PAIR_SEEN_WHOLE) {
		ev.into = into.link.ifindex;
		ev.out = out.link.ifindex;
		td.mac = into.mac;
	}
	return ev;
}

/* ---- the pair ---- */

static int pair_create(void)
{
	struct dev_msg msg = link_msg(IFINDEX_INTERNAL);
	struct ifinfomsg far = {};
	struct rtattr *info, *data, *peer;
	const size_t size = sizeof(msg);

	if (!put_text(&msg, IFLA_IFNAME, DEV_INTO) ||
	    !nl_attr_put32(&msg.n, size, IFLA_GROUP, DEV_MARK))
		return EMSGSIZE;
	info = nl_attr_nest(&msg.n, size, IFLA_LINKINFO);
	if (!info || !put_text(&msg, IFLA_INFO_KIND, "veth"))
		return EMSGSIZE;
	data = nl_attr_nest(&msg.n, size, IFLA_INFO_DATA);
	if (!data)
		return EMSGSIZE;
	/* the far end's own message is in there */
	peer = nl_attr_nest(&msg.n, size, VETH_INFO_PEER);
	if (!peer || NLMSG_ALIGN(msg.n.nlmsg_len) + sizeof(far) > size)
		return EMSGSIZE;
	memcpy((char *)&msg + NLMSG_ALIGN(msg.n.nlmsg_len), &far, sizeof(far));
	msg.n.nlmsg_len = NLMSG_ALIGN(msg.n.nlmsg_len) + sizeof(far);
	if (!put_text(&msg, IFLA_IFNAME, DEV_OUT) ||
	    !nl_attr_put32(&msg.n, size, IFLA_GROUP, DEV_MARK))
		return EMSGSIZE;
	nl_attr_nest_end(&msg.n, peer);
	nl_attr_nest_end(&msg.n, data);
	nl_attr_nest_end(&msg.n, info);
	return dev_talk(&msg, RTM_NEWLINK, NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL, NULL, NULL);
}

/* No address of its own, so no daemon has a route to it. A kernel without IPv6 makes none */
static int link_quiet(ifindex_t ifindex)
{
	struct dev_msg msg = link_msg(ifindex);
	struct rtattr *spec, *inet6;
	int err;

	spec = nl_attr_nest(&msg.n, sizeof(msg), IFLA_AF_SPEC);
	if (!spec)
		return EMSGSIZE;
	inet6 = nl_attr_nest(&msg.n, sizeof(msg), AF_INET6);
	if (!inet6 ||
	    !nl_attr_put8(&msg.n, sizeof(msg), IFLA_INET6_ADDR_GEN_MODE, IN6_ADDR_GEN_MODE_NONE))
		return EMSGSIZE;
	nl_attr_nest_end(&msg.n, inet6);
	nl_attr_nest_end(&msg.n, spec);
	err = dev_talk(&msg, RTM_SETLINK, NLM_F_ACK, NULL, NULL);
	return err == EAFNOSUPPORT ? 0 : err;
}

/* The kernel sets a link up before it takes the rest of a message, so this comes last */
static int link_up(ifindex_t ifindex)
{
	struct dev_msg msg = link_msg(ifindex);

	msg.ifi.ifi_flags = msg.ifi.ifi_change = IFF_UP;
	if (!put_text(&msg, IFLA_IFALIAS, DEV_TEXT))
		return EMSGSIZE;
	return dev_talk(&msg, RTM_SETLINK, NLM_F_ACK, NULL, NULL);
}

static int pair_make(void)
{
	struct dev_link into, out;
	int err = pair_create();

	if (!err)
		err = link_read(&into, DEV_INTO);
	if (!err)
		err = link_read(&out, DEV_OUT);
	if (err)
		return err;
	if (!into.link.proven || !out.link.proven)
		return ENODEV;
	err = link_quiet(into.link.ifindex);
	if (!err)
		err = link_quiet(out.link.ifindex);
	if (!err)
		err = link_up(into.link.ifindex);
	return err ? err : link_up(out.link.ifindex);
}

static int pair_remove(void)
{
	struct dev_msg msg = link_msg(td.remove);
	const int err = dev_talk(&msg, RTM_DELLINK, NLM_F_ACK, NULL, NULL);

	return err == ENODEV ? 0 : err;
}

/* ---- the filters at the far end ---- */

static struct dev_msg tc_msg(ifindex_t ifindex, uint32_t parent)
{
	return (struct dev_msg){ .n.nlmsg_len = NLMSG_LENGTH(sizeof(struct tcmsg)),
				 .tcm.tcm_ifindex = ifindex,
				 .tcm.tcm_parent = parent };
}

static struct dev_msg filter_msg(uint16_t pref, uint32_t handle)
{
	struct dev_msg msg = tc_msg(td.pair.seen_out, TC_H_MAKE(TC_H_CLSACT, TC_H_MIN_INGRESS));

	msg.tcm.tcm_info = pref ? TC_H_MAKE((uint32_t)pref << 16, htons(ETH_P_ALL)) : 0;
	msg.tcm.tcm_handle = handle;
	return msg;
}

/* One of the actions of a filter, by its place from 1 on */
static bool put_action(struct dev_msg *msg, int place, const char *kind, int parms_type,
		       const void *parms, size_t parms_size, int more_type, const uint32_t *more)
{
	struct rtattr *act = nl_attr_nest(&msg->n, sizeof(*msg), place), *opts;

	if (!act || !put_text(msg, TCA_ACT_KIND, kind))
		return false;
	opts = nl_attr_nest(&msg->n, sizeof(*msg), TCA_ACT_OPTIONS);
	if (!opts || !nl_attr_put(&msg->n, sizeof(*msg), parms_type, parms, parms_size))
		return false;
	if (more && !nl_attr_put32(&msg->n, sizeof(*msg), more_type, *more))
		return false;
	nl_attr_nest_end(&msg->n, opts);
	nl_attr_nest_end(&msg->n, act);
	return true;
}

static int filters_empty(void)
{
	const struct tc_gact drop = { .action = TC_ACT_SHOT };
	struct dev_msg qdisc = tc_msg(td.pair.seen_out, TC_H_CLSACT);
	struct dev_msg old = filter_msg(0, 0), rest = filter_msg(PREF_DROP, 1);
	struct rtattr *opts, *acts;
	int err;

	qdisc.tcm.tcm_handle = TC_H_MAKE(TC_H_CLSACT, 0);
	if (!put_text(&qdisc, TCA_KIND, "clsact"))
		return EMSGSIZE;
	err = dev_talk(&qdisc, RTM_NEWQDISC, NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL, NULL, NULL);
	/* it is there: without a number for the filter all of them go, or there is none */
	if (err == EEXIST) {
		err = dev_talk(&old, RTM_DELTFILTER, NLM_F_ACK, NULL, NULL);
		if (err == ENOENT)
			err = 0;
	}
	if (err)
		return err;

	if (!put_text(&rest, TCA_KIND, "matchall"))
		return EMSGSIZE;
	opts = nl_attr_nest(&rest.n, sizeof(rest), TCA_OPTIONS);
	acts = opts ? nl_attr_nest(&rest.n, sizeof(rest), TCA_MATCHALL_ACT) : NULL;
	if (!acts || !put_action(&rest, 1, "gact", TCA_GACT_PARMS, &drop, sizeof(drop), 0, NULL))
		return EMSGSIZE;
	nl_attr_nest_end(&rest.n, acts);
	nl_attr_nest_end(&rest.n, opts);
	return dev_talk(&rest, RTM_NEWTFILTER, NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL, NULL, NULL);
}

/*
 * The mark is the port's number. It is taken off in front of the redirect: a filter of the
 * port reads one of its own bits there, and an operator's may read any.
 */
static int filter_put(ifindex_t port)
{
	const struct tc_skbedit clear = { .action = TC_ACT_PIPE };
	const struct tc_mirred redirect = { .action = TC_ACT_STOLEN,
					    .eaction = TCA_EGRESS_REDIR,
					    .ifindex = port };
	struct dev_msg msg = filter_msg(PREF_PORT, port);
	const uint32_t none = 0;
	struct rtattr *opts, *acts;

	if (!put_text(&msg, TCA_KIND, "fw"))
		return EMSGSIZE;
	opts = nl_attr_nest(&msg.n, sizeof(msg), TCA_OPTIONS);
	acts = opts ? nl_attr_nest(&msg.n, sizeof(msg), TCA_FW_ACT) : NULL;
	if (!acts ||
	    !put_action(&msg, 1, "skbedit", TCA_SKBEDIT_PARMS, &clear, sizeof(clear),
			TCA_SKBEDIT_MARK, &none) ||
	    !put_action(&msg, 2, "mirred", TCA_MIRRED_PARMS, &redirect, sizeof(redirect), 0, NULL))
		return EMSGSIZE;
	nl_attr_nest_end(&msg.n, acts);
	nl_attr_nest_end(&msg.n, opts);
	return dev_talk(&msg, RTM_NEWTFILTER, NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE, NULL, NULL);
}

/* ---- the socket ---- */

static void socket_close(void)
{
	if (td.open)
		close(td.fd);
	td.open = false;
}

static int socket_open(ifindex_t ifindex)
{
	/* protocol 0: it reads nothing */
	const struct sockaddr_ll at = { .sll_family = AF_PACKET, .sll_ifindex = ifindex };
	int err = 0;

	socket_close();
	frr_with_privs (&zserv_privs) {
		td.fd = socket(AF_PACKET, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
		if (td.fd < 0)
			err = errno;
	}
	if (err)
		return err;
	td.open = true;
	td.mark = 0;
	if (bind(td.fd, (const struct sockaddr *)&at, sizeof(at)) < 0) {
		err = errno;
		socket_close();
	}
	return err;
}

/* ---- the owner ---- */

static const char *op_text(enum zevpn_pair_op op)
{
	switch (op) {
	case ZEVPN_PAIR_OP_NONE:
		break;
	case ZEVPN_PAIR_OP_LOOK:
		return "look for it";
	case ZEVPN_PAIR_OP_MAKE:
		return "make it";
	case ZEVPN_PAIR_OP_REMOVE:
		return "remove it";
	case ZEVPN_PAIR_OP_EMPTY:
		return "make its filters";
	}
	return "do nothing";
}

static void dev_event(struct zevpn_pair_event ev)
{
	const int before = td.pair.state == ZEVPN_PAIR_FAILED ? td.pair.error : 0;
	enum zevpn_pair_op op;

	while ((op = zevpn_pair_step(&td.pair, &ev, dev_now())) != ZEVPN_PAIR_OP_NONE) {
		if (op == ZEVPN_PAIR_OP_LOOK) {
			ev = dev_look();
		} else {
			ev = (struct zevpn_pair_event){ .type = ZEVPN_PAIR_EV_DONE };
			if (op == ZEVPN_PAIR_OP_MAKE)
				ev.error = pair_make();
			else if (op == ZEVPN_PAIR_OP_REMOVE)
				ev.error = pair_remove();
			else
				ev.error = filters_empty();
			if (op == ZEVPN_PAIR_OP_EMPTY && !ev.error)
				ev.error = socket_open(td.pair.seen_into);
			if (op == ZEVPN_PAIR_OP_EMPTY && !ev.error && !++td.made)
				td.made = 1;
		}
		/* a try that fails again says no more than the one before */
		if (ev.error && ev.error != before)
			zlog_warn("%s: cannot %s, the switches below single-active segments are not told of a VLAN that opens: %s",
				  DEV_INTO, op_text(op), safe_strerror(ev.error));
		else if (IS_ZEBRA_DEBUG_EVPN_MH_ES && op != ZEVPN_PAIR_OP_LOOK)
			zlog_debug("%s: %s: %s", DEV_INTO, op_text(op),
				   ev.error ? safe_strerror(ev.error) : "done");
	}
	if (td.pair.state != ZEVPN_PAIR_READY)
		socket_close();
}

static void dev_lost(int error)
{
	dev_event((struct zevpn_pair_event){ .type = ZEVPN_PAIR_EV_LOST, .error = error });
}

void zevpn_teach_dev_pass(bool wanted, bool settled)
{
	dev_event((struct zevpn_pair_event){
		.type = ZEVPN_PAIR_EV_PASS, .wanted = wanted, .settled = settled });
}

void zevpn_teach_dev_end(void)
{
	dev_event((struct zevpn_pair_event){ .type = ZEVPN_PAIR_EV_END });
}

uint32_t zevpn_teach_dev_ready(void)
{
	return td.pair.state == ZEVPN_PAIR_READY ? td.made : 0;
}

int64_t zevpn_teach_dev_again(void)
{
	return td.pair.state == ZEVPN_PAIR_FAILED ? td.pair.again : 0;
}

const char *zevpn_teach_dev_reason(char *buf, size_t size)
{
	switch (td.pair.state) {
	case ZEVPN_PAIR_READY:
		return NULL;
	case ZEVPN_PAIR_TAKEN:
		snprintfrr(buf, size, "%s or %s is a device that zebra has not made", DEV_INTO,
			   DEV_OUT);
		break;
	case ZEVPN_PAIR_FAILED:
		snprintfrr(buf, size, "%s: %s", DEV_INTO, safe_strerror(td.pair.error));
		break;
	case ZEVPN_PAIR_UNKNOWN:
	case ZEVPN_PAIR_NONE:
		snprintfrr(buf, size, "%s is not there yet", DEV_INTO);
		break;
	}
	return buf;
}

const struct ethaddr *zevpn_teach_dev_mac(void)
{
	return &td.mac;
}

/* ---- what goes through it ---- */

enum zevpn_teach_port zevpn_teach_dev_port(ifindex_t port)
{
	const int err = filter_put(port);

	if (IS_ZEBRA_DEBUG_EVPN_MH_ES && err)
		zlog_debug("%s: no filter for device %d: %s", DEV_INTO, port, safe_strerror(err));
	if (!err)
		return ZEVPN_TEACH_PORT_READY;
	/* the kernel says the same of a port that is gone and of a far end that is */
	if (err == ENODEV && link_gone(port))
		return ZEVPN_TEACH_PORT_GONE;
	dev_lost(err);
	return ZEVPN_TEACH_PORT_PAIR;
}

void zevpn_teach_dev_port_gone(ifindex_t port)
{
	struct dev_msg msg;

	if (td.pair.state != ZEVPN_PAIR_READY)
		return;
	msg = filter_msg(PREF_PORT, port);
	if (put_text(&msg, TCA_KIND, "fw"))
		(void)dev_talk(&msg, RTM_DELTFILTER, NLM_F_ACK, NULL, NULL);
}

unsigned int zevpn_teach_dev_send(ifindex_t port, const struct zevpn_teach_frame *frames,
				  unsigned int count)
{
	struct mmsghdr msgs[ZEVPN_TEACH_BURST] = {};
	struct iovec parts[ZEVPN_TEACH_BURST];
	int sent = 0, err = 0;

	count = MIN(count, array_size(msgs));
	if (!count || !td.open)
		return 0;
	for (unsigned int i = 0; i < count; i++) {
		parts[i].iov_base = (void *)frames[i].data;
		parts[i].iov_len = sizeof(frames[i].data);
		msgs[i].msg_hdr.msg_iov = &parts[i];
		msgs[i].msg_hdr.msg_iovlen = 1;
	}
	if (td.mark != port) {
		frr_with_privs (&zserv_privs) {
			if (setsockopt(td.fd, SOL_SOCKET, SO_MARK, &port, sizeof(port)) < 0)
				err = errno;
		}
		if (!err)
			td.mark = port;
	}
	if (!err) {
		sent = sendmmsg(td.fd, msgs, count, 0);
		if (sent < 0)
			err = errno;
	}
	if (err && err != EAGAIN && err != EWOULDBLOCK && err != ENOBUFS && err != EINTR)
		dev_lost(err);
	return sent > 0 ? sent : 0;
}
