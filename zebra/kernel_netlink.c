// SPDX-License-Identifier: GPL-2.0-or-later
/* Kernel communication using netlink interface.
 * Copyright (C) 1999 Kunihiro Ishiguro
 */

#include <zebra.h>
#include <fcntl.h>

#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/filter.h>
#include <linux/pkt_sched.h>

#include "linklist.h"
#include "if.h"
#include "log.h"
#include "prefix.h"
#include "connected.h"
#include "table.h"
#include "memory.h"
#include "rib.h"
#include "privs.h"
#include "nexthop.h"
#include "vrf.h"
#include "mpls.h"
#include "lib_errors.h"
#include "hash.h"
#include "lib/netlink_parser.h"

#include "zebra/zebra_router.h"
#include "zebra/zebra_ns.h"
#include "zebra/zebra_vrf.h"
#include "zebra/rt.h"
#include "zebra/debug.h"
#include "zebra/kernel_netlink.h"
#include "zebra/netlink_walk.h"
#include "zebra/rt_netlink.h"
#include "zebra/if_netlink.h"
#include "zebra/rule_netlink.h"
#include "zebra/tc_netlink.h"
#include "zebra/netconf_netlink.h"
#include "zebra/zebra_errors.h"
#include "zebra/ge_netlink.h"
#include "zebra/zebra_trace.h"

#ifndef SO_RCVBUFFORCE
#define SO_RCVBUFFORCE  (33)
#endif

/* Hack for GNU libc version 2. */
#ifndef MSG_TRUNC
#define MSG_TRUNC      0x20
#endif /* MSG_TRUNC */

#ifndef RTNL_FAMILY_IP6MR
#define RTNL_FAMILY_IP6MR 129
#endif

#ifndef RTPROT_MROUTED
#define RTPROT_MROUTED 17
#endif

#define NL_DEFAULT_BATCH_BUFSIZE (16 * NL_PKT_BUF_SIZE)

/*
 * We limit the batch's size to a number smaller than the length of the
 * underlying buffer since the last message that wouldn't fit the batch would go
 * over the upper boundary and then it would have to be encoded again into a new
 * buffer. If the difference between the limit and the length of the buffer is
 * big enough (bigger than the biggest Netlink message) then this situation
 * won't occur.
 */
#define NL_DEFAULT_BATCH_SEND_THRESHOLD (15 * NL_PKT_BUF_SIZE)

/*
 * RTNLGRP_BIT - Convert an RTNLGRP_* group constant to a bit position
 * for the nl_groups bitmask. RTNLGRP constants are 1-based bit numbers,
 * so shift by (group - 1). Only valid for groups with bit positions < 32;
 * groups >= 32 must use setsockopt(NETLINK_ADD_MEMBERSHIP) via ext_groups.
 */
#define FRR_NLGRP_BIT(g) ((uint32_t)1 << ((g)-1))

static const struct message nlmsg_str[] = {
	{ RTM_NEWROUTE, "RTM_NEWROUTE" },
	{ RTM_DELROUTE, "RTM_DELROUTE" },
	{ RTM_GETROUTE, "RTM_GETROUTE" },
	{ RTM_NEWLINK, "RTM_NEWLINK" },
	{ RTM_SETLINK, "RTM_SETLINK" },
	{ RTM_DELLINK, "RTM_DELLINK" },
	{ RTM_GETLINK, "RTM_GETLINK" },
	{ RTM_NEWADDR, "RTM_NEWADDR" },
	{ RTM_DELADDR, "RTM_DELADDR" },
	{ RTM_GETADDR, "RTM_GETADDR" },
	{ RTM_NEWNEIGH, "RTM_NEWNEIGH" },
	{ RTM_DELNEIGH, "RTM_DELNEIGH" },
	{ RTM_GETNEIGH, "RTM_GETNEIGH" },
	{ RTM_NEWRULE, "RTM_NEWRULE" },
	{ RTM_DELRULE, "RTM_DELRULE" },
	{ RTM_GETRULE, "RTM_GETRULE" },
	{ RTM_NEWNEXTHOP, "RTM_NEWNEXTHOP" },
	{ RTM_DELNEXTHOP, "RTM_DELNEXTHOP" },
	{ RTM_GETNEXTHOP, "RTM_GETNEXTHOP" },
	{ RTM_NEWNETCONF, "RTM_NEWNETCONF" },
	{ RTM_DELNETCONF, "RTM_DELNETCONF" },
	{ RTM_NEWTUNNEL, "RTM_NEWTUNNEL" },
	{ RTM_DELTUNNEL, "RTM_DELTUNNEL" },
	{ RTM_GETTUNNEL, "RTM_GETTUNNEL" },
	{ RTM_NEWQDISC, "RTM_NEWQDISC" },
	{ RTM_DELQDISC, "RTM_DELQDISC" },
	{ RTM_GETQDISC, "RTM_GETQDISC" },
	{ RTM_NEWTCLASS, "RTM_NEWTCLASS" },
	{ RTM_DELTCLASS, "RTM_DELTCLASS" },
	{ RTM_GETTCLASS, "RTM_GETTCLASS" },
	{ RTM_NEWTFILTER, "RTM_NEWTFILTER" },
	{ RTM_DELTFILTER, "RTM_DELTFILTER" },
	{ RTM_GETTFILTER, "RTM_GETTFILTER" },
	{ RTM_NEWVLAN, "RTM_NEWVLAN" },
	{ RTM_DELVLAN, "RTM_DELVLAN" },
	{ RTM_GETVLAN, "RTM_GETVLAN" },
	{ RTM_NEWCHAIN, "RTM_NEWCHAIN" },
	{ RTM_DELCHAIN, "RTM_DELCHAIN" },
	{ RTM_GETCHAIN, "RTM_GETCHAIN" },
	{ 0 }
};

static const struct message rtproto_str[] = {
	{RTPROT_REDIRECT, "redirect"},
	{RTPROT_KERNEL, "kernel"},
	{RTPROT_BOOT, "boot"},
	{RTPROT_STATIC, "static"},
	{RTPROT_GATED, "GateD"},
	{RTPROT_RA, "router advertisement"},
	{RTPROT_MRT, "MRT"},
	{RTPROT_ZEBRA, "Zebra"},
#ifdef RTPROT_BIRD
	{RTPROT_BIRD, "BIRD"},
#endif /* RTPROT_BIRD */
	{RTPROT_MROUTED, "mroute"},
	{RTPROT_BGP, "BGP"},
	{RTPROT_OSPF, "OSPF"},
	{RTPROT_ISIS, "IS-IS"},
	{RTPROT_ZSTATIC, "static"},
	{0}};

static const struct message family_str[] = {{AF_INET, "ipv4"},
					    {AF_INET6, "ipv6"},
					    {AF_BRIDGE, "bridge"},
					    {RTNL_FAMILY_IPMR, "ipv4MR"},
					    {RTNL_FAMILY_IP6MR, "ipv6MR"},
					    {0}};

static const struct message rttype_str[] = {{RTN_UNSPEC, "none"},
					    {RTN_UNICAST, "unicast"},
					    {RTN_LOCAL, "local"},
					    {RTN_BROADCAST, "broadcast"},
					    {RTN_ANYCAST, "anycast"},
					    {RTN_MULTICAST, "multicast"},
					    {RTN_BLACKHOLE, "blackhole"},
					    {RTN_UNREACHABLE, "unreachable"},
					    {RTN_PROHIBIT, "prohibited"},
					    {RTN_THROW, "throw"},
					    {RTN_NAT, "nat"},
					    {RTN_XRESOLVE, "resolver"},
					    {0}};

extern struct zebra_privs_t zserv_privs;

DEFINE_MTYPE_STATIC(ZEBRA, NL_BUF, "Zebra Netlink buffers");

/* Hashtable and mutex to allow lookup of nlsock structs by socket/fd value.
 * We have both the main and dplane pthreads using these structs, so we have
 * to protect the hash with a lock.
 */
static struct hash *nlsock_hash;
pthread_mutex_t nlsock_mutex;

/* Lock and unlock wrappers for nlsock hash */
#define NLSOCK_LOCK() pthread_mutex_lock(&nlsock_mutex)
#define NLSOCK_UNLOCK() pthread_mutex_unlock(&nlsock_mutex)

size_t nl_batch_tx_bufsize;
char *nl_batch_tx_buf;
/* the messages of the batch buffer, the dplane pthread's like the buffer */
static struct netlink_batch_msg *nl_batch_tx_msgs;
static size_t nl_batch_tx_msgs_size;

_Atomic uint32_t nl_batch_bufsize = NL_DEFAULT_BATCH_BUFSIZE;
_Atomic uint32_t nl_batch_send_threshold = NL_DEFAULT_BATCH_SEND_THRESHOLD;

struct nl_batch {
	void *buf;
	size_t bufsiz;
	size_t limit;

	void *buf_head;
	size_t curlen;
	size_t msgcnt;

	/* the messages in buf, msgcnt of them (netlink_batch_add_msg()) */
	struct netlink_batch_msg *msgs;
	size_t msgs_size;
	/* somebody asks for the context of one of them where it is */
	bool tracked;

	const struct zebra_dplane_info *zns;

	struct dplane_ctx_list_head ctx_list;

	/*
	 * Pointer to the queue of completed contexts outbound back
	 * towards the dataplane module.
	 */
	struct dplane_ctx_list_head *ctx_out_q;
};

void netlink_set_batch_buffer_size(uint32_t size, uint32_t threshold, bool set)
{
	if (!set) {
		size = NL_DEFAULT_BATCH_BUFSIZE;
		threshold = NL_DEFAULT_BATCH_SEND_THRESHOLD;
	}

	atomic_store_explicit(&nl_batch_bufsize, size, memory_order_relaxed);
	atomic_store_explicit(&nl_batch_send_threshold, threshold,
			      memory_order_relaxed);
}

void netlink_get_batch_buffer_size(uint32_t *size, uint32_t *threshold)
{
	*size = atomic_load_explicit(&nl_batch_bufsize, memory_order_relaxed);
	*threshold = atomic_load_explicit(&nl_batch_send_threshold, memory_order_relaxed);
}

int netlink_talk_filter(struct nlmsghdr *h, int startup, void *arg)
{
	/*
	 * This is an error condition that must be handled during
	 * development.
	 *
	 * The netlink_talk_filter function is used for communication
	 * down the netlink_cmd pipe and we are expecting
	 * an ack being received.  So if we get here
	 * then we did not receive the ack and instead
	 * received some other message in an unexpected
	 * way.
	 */
	zlog_debug("%s: ignoring message type 0x%04x(%s)", __func__, h->nlmsg_type,
		   nl_msg_type_to_str(h->nlmsg_type));
	return 0;
}

static int netlink_recvbuf(struct nlsock *nl, uint32_t newsize)
{
	uint32_t oldsize;
	socklen_t newlen = sizeof(newsize);
	socklen_t oldlen = sizeof(oldsize);
	int ret;

	ret = getsockopt(nl->sock, SOL_SOCKET, SO_RCVBUF, &oldsize, &oldlen);
	if (ret < 0) {
		flog_err_sys(EC_LIB_SOCKET,
			     "Can't get %s receive buffer size: %s", nl->name,
			     safe_strerror(errno));
		return -1;
	}

	/* Try force option (linux >= 2.6.14) and fall back to normal set */
	frr_with_privs(&zserv_privs) {
		ret = setsockopt(nl->sock, SOL_SOCKET, SO_RCVBUFFORCE,
				 &rcvbufsize, sizeof(rcvbufsize));
	}
	if (ret < 0)
		ret = setsockopt(nl->sock, SOL_SOCKET, SO_RCVBUF, &rcvbufsize,
				 sizeof(rcvbufsize));
	if (ret < 0) {
		flog_err_sys(EC_LIB_SOCKET,
			     "Can't set %s receive buffer size: %s", nl->name,
			     safe_strerror(errno));
		return -1;
	}

	ret = getsockopt(nl->sock, SOL_SOCKET, SO_RCVBUF, &newsize, &newlen);
	if (ret < 0) {
		flog_err_sys(EC_LIB_SOCKET,
			     "Can't get %s receive buffer size: %s", nl->name,
			     safe_strerror(errno));
		return -1;
	}
	return 0;
}

static const char *group2str(uint32_t group)
{
	switch (group) {
	case RTNLGRP_TUNNEL:
		return "RTNLGRP_TUNNEL";
	default:
		return "UNKNOWN";
	}
}

/* Make socket for Linux netlink interface. */
static int netlink_socket(struct nlsock *nl, unsigned long groups, uint32_t ext_groups[],
			  uint8_t ext_group_size, int nl_family)
{
	int ret;
	struct sockaddr_nl snl;
	int sock;
	int namelen;

	frr_with_privs(&zserv_privs) {
		sock = socket(AF_NETLINK, SOCK_RAW, nl_family);
		if (sock < 0) {
			flog_err(EC_LIB_SOCKET, "Can't open %s socket: %s", nl->name,
				 safe_strerror(errno));
			return -1;
		}

		memset(&snl, 0, sizeof(snl));
		snl.nl_family = AF_NETLINK;
		snl.nl_groups = groups;

		if (ext_group_size) {
			uint8_t i;

			for (i = 0; i < ext_group_size; i++) {
#if defined SOL_NETLINK
				ret = setsockopt(sock, SOL_NETLINK,
						 NETLINK_ADD_MEMBERSHIP,
						 &ext_groups[i],
						 sizeof(ext_groups[i]));
				if (ret < 0) {
					zlog_notice(
						"can't setsockopt NETLINK_ADD_MEMBERSHIP for group %s(%u), this linux kernel does not support it: %s(%d)",
						group2str(ext_groups[i]),
						ext_groups[i],
						safe_strerror(errno), errno);
				}
#else
				zlog_notice(
					"Unable to use NETLINK_ADD_MEMBERSHIP via SOL_NETLINK for %s(%u) since the linux kernel does not support the socket option",
					group2str(ext_groups[i]),
					ext_groups[i]);
#endif
			}
		}

		/* Bind the socket to the netlink structure for anything. */
		ret = bind(sock, (struct sockaddr *)&snl, sizeof(snl));
	}

	if (ret < 0) {
		flog_err(EC_LIB_SOCKET, "Can't bind %s socket to group 0x%x: %s", nl->name,
			 snl.nl_groups, safe_strerror(errno));
		close(sock);
		return -1;
	}

	/* multiple netlink sockets will have different nl_pid */
	namelen = sizeof(snl);
	ret = getsockname(sock, (struct sockaddr *)&snl, (socklen_t *)&namelen);
	if (ret < 0 || namelen != sizeof(snl)) {
		flog_err_sys(EC_LIB_SOCKET, "Can't get %s socket name: %s",
			     nl->name, safe_strerror(errno));
		close(sock);
		return -1;
	}

	nl->snl = snl;
	nl->sock = sock;
	nl->proto = nl_family;
	nl->buflen = NL_RCV_PKT_BUF_SIZE;
	nl->buf = XMALLOC(MTYPE_NL_BUF, nl->buflen);

	return ret;
}

/*
 * Dispatch an incoming netlink message; used by the dataplane pthread's
 * netlink event reader code.
 */
static int dplane_netlink_information_fetch(struct nlmsghdr *h, int startup, void *arg)
{
	/*
	 * Dispatch the incoming messages that the dplane pthread handles
	 */
	switch (h->nlmsg_type) {
	case RTM_NEWADDR:
	case RTM_DELADDR:
		return netlink_interface_addr_dplane(h, startup, arg);

	case RTM_NEWNEXTHOP:
	case RTM_DELNEXTHOP:
		return netlink_nexthop_change(h, startup, arg);

	case RTM_NEWRULE:
	case RTM_DELRULE:
		return netlink_rule_change(h, startup, arg);

	case RTM_NEWROUTE:
	case RTM_DELROUTE:
		return netlink_route_change(h, startup, arg);

	case RTM_NEWNETCONF:
	case RTM_DELNETCONF:
		return netlink_netconf_change(h, startup, arg);

		/* TODO -- other messages for the dplane socket and pthread */

	case RTM_NEWLINK:
	case RTM_DELLINK:
		return netlink_link_change(h, startup, arg);

	case RTM_NEWVLAN:
	case RTM_DELVLAN:
		return netlink_vlan_change(h, startup, arg);

	case RTM_NEWTUNNEL:
	case RTM_DELTUNNEL:
	case RTM_GETTUNNEL:
		return netlink_tunnel_change(h, startup, arg);

	case RTM_NEWNEIGH:
	case RTM_DELNEIGH:
	case RTM_GETNEIGH:
		netlink_row_told(h);
		return netlink_neigh_change(h);

	case RTM_NEWQDISC:
	case RTM_DELQDISC:
		return netlink_qdisc_change(h, startup, arg);
	case RTM_NEWTCLASS:
	case RTM_DELTCLASS:
		return netlink_tclass_change(h, startup, arg);
	case RTM_NEWTFILTER:
	case RTM_DELTFILTER:
		return netlink_tfilter_change(h, startup, arg);

	default:
		break;
	}

	return 0;
}

/*
 * Filter out messages from self that occur on listener socket,
 * caused by our actions on the command socket(s)
 *
 * When we add new Netlink message types we probably
 * do not need to add them here as that we are filtering
 * on the routes we actually care to receive( which is rarer
 * then the normal course of operations).  We are intentionally
 * allowing some messages from ourselves through
 * ( I'm looking at you Interface based netlink messages )
 * so that we only have to write one way to handle incoming
 * address add/delete and xxxNETCONF changes.
 */
static void netlink_install_filter(int sock, uint32_t pid, uint32_t dplane_pid)
{
	/*
	 * BPF_JUMP instructions and where you jump to are based upon
	 * 0 as being the next statement.  So count from 0.  Writing
	 * this down because every time I look at this I have to
	 * re-remember it.
	 */
	struct sock_filter filter[] = {
		/*
		 * Logic:
		 *   if (nlmsg_pid == pid ||
		 *       nlmsg_pid == dplane_pid) {
		 *       if (the incoming nlmsg_type ==
		 *           RTM_NEWADDR || RTM_DELADDR || RTM_NEWNETCONF ||
		 *           RTM_DELNETCONF)
		 *           keep this message
		 *       else
		 *           skip this message
		 *   } else
		 *       keep this netlink message
		 */
		/*
		 * 0: Load the nlmsg_pid into the BPF register
		 */
		BPF_STMT(BPF_LD | BPF_ABS | BPF_W,
			 offsetof(struct nlmsghdr, nlmsg_pid)),
		/*
		 * 1: Compare to pid
		 */
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, htonl(pid), 1, 0),
		/*
		 * 2: Compare to dplane pid
		 */
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, htonl(dplane_pid), 0, 6),
		/*
		 * 3: Load the nlmsg_type into BPF register
		 */
		BPF_STMT(BPF_LD | BPF_ABS | BPF_H,
			 offsetof(struct nlmsghdr, nlmsg_type)),
		/*
		 * 4: Compare to RTM_NEWADDR
		 */
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, htons(RTM_NEWADDR), 4, 0),
		/*
		 * 5: Compare to RTM_DELADDR
		 */
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, htons(RTM_DELADDR), 3, 0),
		/*
		 * 6: Compare to RTM_NEWNETCONF
		 */
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, htons(RTM_NEWNETCONF), 2,
			 0),
		/*
		 * 7: Compare to RTM_DELNETCONF
		 */
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, htons(RTM_DELNETCONF), 1,
			 0),
		/*
		 * 8: This is the end state of we want to skip the
		 *    message
		 */
		BPF_STMT(BPF_RET | BPF_K, 0),
		/* 9: This is the end state of we want to keep
		 *     the message
		 */
		BPF_STMT(BPF_RET | BPF_K, 0xffff),
	};

	struct sock_fprog prog = {
		.len = array_size(filter), .filter = filter,
	};

	if (setsockopt(sock, SOL_SOCKET, SO_ATTACH_FILTER, &prog, sizeof(prog))
	    < 0)
		flog_err_sys(EC_LIB_SOCKET, "Can't install socket filter: %s",
			     safe_strerror(errno));
}

/*
 * Please note, the assumption with this function is that the
 * flags passed in that are bit masked with type, we are implicitly
 * assuming that this is handling the NLA_F_NESTED ilk.
 */
void netlink_parse_rtattr_flags(struct rtattr **tb, int max, struct rtattr *rta,
				int len, unsigned short flags)
{
	unsigned short type;

	memset(tb, 0, sizeof(struct rtattr *) * (max + 1));
	while (RTA_OK(rta, len)) {
		type = rta->rta_type & ~flags;
		if ((type <= max) && (!tb[type]))
			tb[type] = rta;
		rta = RTA_NEXT(rta, len);
	}
}

bool netlink_attr_ipaddr(const struct rtattr *attr, int family, struct ipaddr *ip)
{
	size_t len = attr ? RTA_PAYLOAD(attr) : 0;

	memset(ip, 0, sizeof(*ip));
	if (len == IPV4_MAX_BYTELEN && family != AF_INET6)
		SET_IPADDR_V4(ip);
	else if (len == IPV6_MAX_BYTELEN && family != AF_INET)
		SET_IPADDR_V6(ip);
	else
		return false;
	memcpy(&ip->ip.addr, RTA_DATA(attr), len);
	return true;
}

const char *nl_msg_type_to_str(uint16_t msg_type)
{
	return lookup_msg(nlmsg_str, msg_type, "");
}

/*
 * Name a netlink message type with protocol context. GENL family IDs are
 * dynamically assigned from the same numeric range as RTM_* (both start at
 * NLMSG_MIN_TYPE / 16), so they must only be matched when the socket is
 * NETLINK_GENERIC — otherwise they shadow RTM types (e.g. family 37 vs
 * RTM_DELQDISC).
 */
const char *nl_msg_type_to_str_sock(uint16_t msg_type, int proto)
{
	int16_t fam;

	if (proto == NETLINK_GENERIC) {
		if (msg_type == GENL_ID_CTRL)
			return "GENL_CTRL";

		fam = genl_family_ethtool();
		if (fam >= 0 && msg_type == (uint16_t)fam)
			return "ETHTOOL";

		fam = genl_family_seg6();
		if (fam >= 0 && msg_type == (uint16_t)fam)
			return "SEG6";

		return "GENL";
	}

	return nl_msg_type_to_str(msg_type);
}

const char *nl_rtproto_to_str(uint8_t rtproto)
{
	return lookup_msg(rtproto_str, rtproto, "");
}

const char *nl_family_to_str(uint8_t family)
{
	return lookup_msg(family_str, family, "");
}

const char *nl_rttype_to_str(uint8_t rttype)
{
	return lookup_msg(rttype_str, rttype, "");
}

/*
 * Parse and log the extended ack attached to a netlink ACK/error message.
 * When @expected is true the error is a known, benign one (see
 * netlink_error_is_expected()) and the text is only logged when kernel
 * debugging is enabled.
 */
static void netlink_parse_extended_ack(struct nlmsghdr *h, int proto, bool expected)
{
	struct nlattr *tb[NLMSGERR_ATTR_MAX + 1] = {};
	const struct nlmsgerr *err = (const struct nlmsgerr *)NLMSG_DATA(h);
	const struct nlmsghdr *err_nlh = NULL;
	/* Length not including nlmsghdr */
	uint32_t len = 0;
	/* Inner error netlink message length */
	uint32_t inner_len = 0;
	const char *msg = NULL;
	uint32_t off = 0;

	if (!(h->nlmsg_flags & NLM_F_CAPPED))
		inner_len = (uint32_t)NLMSG_PAYLOAD(&err->msg, 0);

	len = (uint32_t)(NLMSG_PAYLOAD(h, sizeof(struct nlmsgerr)) - inner_len);

	netlink_parse_nlattr(tb, NLMSGERR_ATTR_MAX, ERR_NLA(err, inner_len),
			     len);

	if (tb[NLMSGERR_ATTR_MSG])
		msg = (const char *)NLA_DATA(tb[NLMSGERR_ATTR_MSG]);

	if (tb[NLMSGERR_ATTR_OFFS]) {
		off = *(uint32_t *)NLA_DATA(tb[NLMSGERR_ATTR_OFFS]);

		if (off > h->nlmsg_len) {
			flog_err(EC_ZEBRA_NETLINK_LENGTH_ERROR,
				 "Invalid offset for NLMSGERR_ATTR_OFFS");
		} else if (!(h->nlmsg_flags & NLM_F_CAPPED)) {
			/*
			 * Header of failed message
			 * we are not doing anything currently with it
			 * but noticing it for later.
			 */
			err_nlh = &err->msg;
			zlog_debug("%s: Received %s extended Ack", __func__,
				   nl_msg_type_to_str_sock(err_nlh->nlmsg_type, proto));
		}
	}

	if (msg && *msg != '\0') {
		bool is_err = !!err->error;

		/* Name the failed request so the error can be tied to the
		 * "Tx RTM_NEWNEIGH ... seq N" debug line that sent it (the
		 * kernel text has no MAC or nhid in it; FDB installs go
		 * through the dplane batch path, which does not log
		 * "netlink_talk"). The echoed nlmsghdr is present
		 * even when the kernel capped the ack (NLM_F_CAPPED only drops
		 * the request payload after the header).
		 */
		if (expected) {
			if (IS_ZEBRA_DEBUG_KERNEL)
				zlog_debug("Extended %s: %s", is_err ? "Error" : "Warning", msg);
		} else if (is_err)
			flog_err(EC_ZEBRA_NETLINK_EXTENDED_ERROR,
				 "Extended Error: %s (req type=%s seq=%u)", msg,
				 nl_msg_type_to_str_sock(err->msg.nlmsg_type, proto),
				 err->msg.nlmsg_seq);
		else
			flog_warn(EC_ZEBRA_NETLINK_EXTENDED_WARNING,
				  "Extended Warning: %s", msg);
	}
}

/*
 * netlink_send_msg - send a netlink message of a certain size.
 *
 * Returns -1 on error, with errno set to the sendmsg() failure. Otherwise, it
 * returns the number of bytes sent.
 */
static ssize_t netlink_send_msg(const struct nlsock *nl, void *buf,
				size_t buflen)
{
	struct sockaddr_nl snl = {};
	struct iovec iov = {};
	struct msghdr msg = {};
	ssize_t status;
	int save_errno = 0;

	iov.iov_base = buf;
	iov.iov_len = buflen;
	msg.msg_name = &snl;
	msg.msg_namelen = sizeof(snl);
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;

	snl.nl_family = AF_NETLINK;

	/* Send message to netlink interface. */
	frr_with_privs(&zserv_privs) {
		status = sendmsg(nl->sock, &msg, 0);
		save_errno = errno;
	}

	if (IS_ZEBRA_DEBUG_KERNEL_MSGDUMP_SEND) {
		zlog_debug("%s: >> netlink message dump [sent]", __func__);
		frrtrace(2, frr_zebra, netlink_send_msg, nl, msg);
#ifdef NETLINK_DEBUG
		nl_dump(nl, buf, buflen);
#else
		zlog_hexdump(buf, buflen);
#endif /* NETLINK_DEBUG */
	}

	if (status == -1) {
		flog_err_sys(EC_LIB_SOCKET, "%s error: %s", __func__,
			     safe_strerror(save_errno));
		/* The logging above may have clobbered errno. */
		errno = save_errno;
		return -1;
	}

	return status;
}

/*
 * netlink_recv_msg - receive a netlink message.
 *
 * Returns the number of bytes received, 0 if the read would block, or -1
 * with errno for an error of the socket. The kernel reports a pending
 * socket error once, to the call that comes first: the size probe's error
 * is the read's error (ENOBUFS: messages were dropped). Whoever asked for
 * the read decides what the error means, see netlink_parse_read().
 *
 * fits is set if every datagram that can come fits the buffer as it is made:
 * then the size is not probed, which is a call for each datagram.
 */
static int netlink_recv_msg(struct nlsock *nl, struct msghdr *msg, bool fits)
{
	struct iovec iov;
	int status, err;

	iov.iov_base = nl->buf;
	iov.iov_len = nl->buflen;
	msg->msg_iov = &iov;
	msg->msg_iovlen = 1;

	while (true) {
		int bytes = 0;

		if (!fits)
			bytes = recv(nl->sock, NULL, 0, MSG_PEEK | MSG_TRUNC);
		if (bytes < 0) {
			if (errno == EINTR)
				continue;
			if (errno == EWOULDBLOCK || errno == EAGAIN)
				return 0;
			status = -1;
			break;
		}

		if ((size_t)bytes > nl->buflen) {
			nl->buf = XREALLOC(MTYPE_NL_BUF, nl->buf, bytes);
			nl->buflen = bytes;
			iov.iov_base = nl->buf;
			iov.iov_len = nl->buflen;
		}

		status = recvmsg(nl->sock, msg, 0);
		if (status == -1 && errno == EINTR)
			continue;
		break;
	}

	if (status == -1) {
		/* nothing to read now. Any other errno is the caller's to decide on */
		if (errno == EWOULDBLOCK || errno == EAGAIN)
			return 0;
		err = errno;
		flog_err(EC_ZEBRA_RECVMSG_OVERRUN, "%s recvmsg: %s", nl->name, safe_strerror(err));
		errno = err;
		return -1;
	}

	if (status == 0) {
		flog_err_sys(EC_LIB_SOCKET, "%s EOF", nl->name);
		errno = ECONNRESET;
		return -1;
	}

	if (msg->msg_namelen != sizeof(struct sockaddr_nl)) {
		flog_err(EC_ZEBRA_NETLINK_LENGTH_ERROR,
			 "%s sender address length error: length %d", nl->name,
			 msg->msg_namelen);
		errno = EPROTO;
		return -1;
	}

	if (IS_ZEBRA_DEBUG_KERNEL_MSGDUMP_RECV) {
		zlog_debug("%s: << netlink message dump [recv]", __func__);
#ifdef NETLINK_DEBUG
		nl_dump(nl, nl->buf, status);
#else
		zlog_hexdump(nl->buf, status);
#endif /* NETLINK_DEBUG */
	}

	return status;
}

/*
 * Errors that occur because of races in link handling or because a type or
 * operation is not supported by the kernel (or by a given device). These are
 * expected and are only logged when kernel debugging is enabled. hdr is the
 * header of the request the kernel echoes, req the whole request as it was
 * sent, NULL if not known: the echo carries no more than the header.
 */
static bool netlink_error_is_expected(const struct nlsock *nl, const struct nlmsghdr *hdr,
				      const struct nlmsghdr *req, int errnum, bool is_cmd,
				      bool startup)
{
	int msg_type = hdr->nlmsg_type;

	if (!is_cmd)
		return false;

	/* rtnetlink message types only mean something on NETLINK_ROUTE sockets */
	if (nl->proto == NETLINK_ROUTE) {
		switch (msg_type) {
		case RTM_DELROUTE:
			return -errnum == ENODEV || -errnum == ESRCH;
		case RTM_NEWROUTE:
			return -errnum == ENETDOWN || -errnum == EEXIST;
		case RTM_DELNEXTHOP:
			return -errnum == ENOENT || -errnum == ESRCH;
		case RTM_DELNEIGH:
			/* an entry of a device that is gone went with it */
			return -errnum == ENOENT || -errnum == ENODEV;
		case RTM_NEWTUNNEL:
		case RTM_DELTUNNEL:
		case RTM_GETTUNNEL:
			return -errnum == EOPNOTSUPP;
		case RTM_GETVLAN:
			/*
			 * a port that has just left its bridge, a kernel without
			 * the dump: who asks has the errno and tells of it. The
			 * read at the start does not tell the kernel's words
			 */
			return !startup;
		case RTM_GETQDISC:
			/*
			 * a look at a device that has none, or that is gone. The
			 * read of all devices, as at the start, asks for no device
			 */
			return !startup && (-errnum == ENOENT || -errnum == ENODEV);
		case RTM_NEWTFILTER:
			/* zebra's own, put where the key is free: who asked has the errno */
			return !!(hdr->nlmsg_flags & NLM_F_EXCL);
		case RTM_NEWQDISC:
			/* a create only where none is (a clsact) found one */
			return -errnum == EEXIST && (hdr->nlmsg_flags & NLM_F_EXCL);
		case RTM_DELTFILTER: {
			const struct tcmsg *t;

			/* the filter is not there, which the delete asked for */
			if (-errnum == ENOENT)
				return true;
			/*
			 * The clsact is gone and its filters with it: the kernel
			 * answers that the parent is not there.
			 */
			if (!req || req->nlmsg_len < NLMSG_LENGTH(sizeof(*t)))
				return false;
			t = NLMSG_DATA(req);
			return -errnum == EINVAL &&
			       t->tcm_parent == TC_H_MAKE(TC_H_CLSACT, TC_H_MIN_INGRESS);
		}
		default:
			return false;
		}
	}

	/*
	 * ethtool generic netlink: devices without link settings (tunnels,
	 * tun/tap, wireguard, dummy, ...) answer ETHTOOL_MSG_LINKMODES_GET with
	 * EOPNOTSUPP, and an interface can disappear (ENODEV) while its speed
	 * query is in flight. Generic netlink message types are dynamically
	 * assigned family ids, so match on the protocol and resolved family.
	 */
	if (nl->proto == NETLINK_GENERIC && msg_type == genl_family_ethtool())
		return -errnum == EOPNOTSUPP || -errnum == ENODEV;

	return false;
}

/*
 * netlink_parse_error - parse a netlink error message
 *
 * Returns 1 if this message is acknowledgement, 0 if this error should be
 * ignored, -1 otherwise.
 *
 * req is the request as it was sent, NULL if not known: whether an error is
 * expected can depend on more than the header the kernel echoes.
 *
 * told is set if who sent the request tells of its errors: each is expected.
 *
 * If nl_errno is not NULL it is set to the errno (a positive value) reported
 * in the message, or 0 if the message is an ACK or could not be parsed. It is
 * set regardless of the return value, so callers can see the errno for errors
 * that are ignored as well.
 */
static int netlink_parse_error(const struct nlsock *nl, struct nlmsghdr *h,
			       const struct nlmsghdr *req, bool is_cmd, bool told, bool startup,
			       int *nl_errno)
{
	struct nlmsgerr *err = (struct nlmsgerr *)NLMSG_DATA(h);
	int errnum = err->error;
	int msg_type = err->msg.nlmsg_type;
	/* else the type is a number of generic netlink's, which can be the same */
	bool rtnl = nl->proto == NETLINK_ROUTE;
	bool expected;

	if (nl_errno)
		*nl_errno = 0;

	if (h->nlmsg_len < NLMSG_LENGTH(sizeof(struct nlmsgerr))) {
		flog_err(EC_ZEBRA_NETLINK_LENGTH_ERROR,
			 "%s error: message truncated", nl->name);
		return -1;
	}

	/* The kernel reports failures as a negative errno. */
	if (nl_errno && errnum < 0)
		*nl_errno = -errnum;

	/*
	 * Parse the extended information before we actually handle it. At this
	 * point in time we do not do anything other than report the issue.
	 */
	expected = errnum &&
		   (told || netlink_error_is_expected(nl, &err->msg, req, errnum, is_cmd, startup));

	if (h->nlmsg_flags & NLM_F_ACK_TLVS)
		netlink_parse_extended_ack(h, nl->proto, expected);

	/* If the error field is zero, then this is an ACK. */
	if (err->error == 0) {
		if (IS_ZEBRA_DEBUG_KERNEL) {
			zlog_debug("%s: %s ACK: type=%s(%u), seq=%u, pid=%u", __func__, nl->name,
				   nl_msg_type_to_str_sock(err->msg.nlmsg_type, nl->proto),
				   err->msg.nlmsg_type, err->msg.nlmsg_seq, err->msg.nlmsg_pid);
		}

		return 1;
	}

	/*
	 * Deal with errors that occur because of races in link handling
	 * or types are not supported in kernel.
	 */
	if (expected) {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("%s: error: %s type=%s(%u), seq=%u, pid=%u", nl->name,
				   safe_strerror(-errnum),
				   nl_msg_type_to_str_sock(msg_type, nl->proto), msg_type,
				   err->msg.nlmsg_seq, err->msg.nlmsg_pid);
		/*
		 * Route, nexthop, and tunnel races can be dropped. An ethtool
		 * speed query must still fail the read: a zero return leaves
		 * the speed unset, and the caller then stores 0 and schedules
		 * another query. netlink_get_interface_speed() maps a negative
		 * return plus EOPNOTSUPP/ENODEV to INTERFACE_SPEED_ERROR_READ.
		 */
		if (nl->proto == NETLINK_GENERIC && msg_type == genl_family_ethtool())
			return -1;
		return 0;
	}

	/*
	 * We see RTM_DELNEIGH when shutting down an interface with an IPv4
	 * link-local.  The kernel should have already deleted the neighbor so
	 * do not log these as an error.
	 */
	if (rtnl && (msg_type == RTM_DELNEIGH || (is_cmd && msg_type == RTM_NEWROUTE &&
						  (-errnum == ESRCH || -errnum == ENETUNREACH)))) {
		/*
		 * This is known to happen in some situations, don't log as
		 * error.
		 */
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("%s error: %s, type=%s(%u), seq=%u, pid=%u", nl->name,
				   safe_strerror(-errnum),
				   nl_msg_type_to_str_sock(msg_type, nl->proto), msg_type,
				   err->msg.nlmsg_seq, err->msg.nlmsg_pid);
	} else {
		if (!rtnl || !startup || (msg_type != RTM_GETNEXTHOP && msg_type != RTM_GETVLAN))
			flog_err(EC_ZEBRA_UNEXPECTED_MESSAGE,
				 "%s error: %s, type=%s(%u), seq=%u, pid=%u", nl->name,
				 safe_strerror(-errnum),
				 nl_msg_type_to_str_sock(msg_type, nl->proto), msg_type,
				 err->msg.nlmsg_seq, err->msg.nlmsg_pid);
	}

	return -1;
}

struct netlink_parse_error_arg {
	const struct nlsock *nl;
	bool is_cmd;
	bool told;
};

static int netlink_reply_error(void *arg, struct nlmsghdr *h, bool startup, int *nl_errno)
{
	const struct netlink_parse_error_arg *e = arg;

	return netlink_parse_error(e->nl, h, NULL, e->is_cmd, e->told, startup, nl_errno);
}

/*
 * Take the next datagram off nl and process it as a part of r. The result
 * is netlink_recv_msg()'s: 0 if none waits, -1 with errno for an error of
 * the socket. After a datagram *done and *ret are those of
 * netlink_reply_datagram().
 */
static int netlink_read_datagram(struct nlsock *nl, struct netlink_reply *r, bool *done, int *ret)
{
	struct sockaddr_nl snl;
	struct msghdr msg = { .msg_name = (void *)&snl, .msg_namelen = sizeof(snl) };
	int status = netlink_recv_msg(nl, &msg, false);

	if (status > 0)
		*ret = netlink_reply_datagram(r, (struct nlmsghdr *)nl->buf, status, snl.nl_pid,
					      !!(msg.msg_flags & MSG_TRUNC), done);
	return status;
}

/* The bytes a netlink socket holds unless it is told otherwise (net.core.rmem_default) */
#define NETLINK_BUFFER_DEFAULT 212992

/* One reading, see kernel_dplane_read(). *bytes: what was read, added */
static int read_events(struct zebra_dplane_info *info, size_t *bytes)
{
	struct nlsock *nl = kernel_netlink_nlsock_lookup(info->sock);
	struct netlink_parse_error_arg earg = { .nl = nl, .is_cmd = info->is_cmd };
	struct netlink_reply r = {
		.name = nl->name,
		.proto = nl->proto,
		.filter = dplane_netlink_information_fetch,
		.error = netlink_reply_error,
		.error_arg = &earg,
	};

	for (int n = 0; n < NETLINK_EVENTS_MAX; n++) {
		bool done;
		int ret;
		int status = netlink_read_datagram(nl, &r, &done, &ret);

		if (status == 0)
			return 0;
		/*
		 * Each datagram stands for itself: one that zebra cannot read
		 * (logged) does not end the reading of those behind it.
		 */
		if (status > 0) {
			*bytes += status;
			continue;
		}
		/*
		 * The kernel sends its events once and unasked. After an error
		 * of the socket (ENOBUFS: its buffer overran, events were
		 * dropped) zebra cannot tell what it missed and has no request
		 * to repeat: it stops, and reads the kernel's state again when
		 * it is started again.
		 */
		flog_err(EC_ZEBRA_RECVMSG_OVERRUN,
			 "%s: lost events of the kernel (%s), zebra stops to read its state again",
			 nl->name, safe_strerror(errno));
		frr_exit_with_buffer_flush(1);
	}
	return 1;
}

int kernel_dplane_read(struct zebra_dplane_info *info)
{
	size_t bytes = 0;

	return read_events(info, &bytes);
}

void kernel_dplane_read_waiting(struct zebra_dplane_info *info)
{
	uint32_t holds = 0;
	socklen_t len = sizeof(holds);
	size_t bytes = 0;
	uint64_t bound;

	if (!read_events(info, &bytes))
		return;
	/*
	 * A sender that never stops: what was there at the start is no more than
	 * the buffer. If the socket does not say its size, it is no more than
	 * twice what zebra has asked for, or than the kernel's default.
	 */
	if (getsockopt(info->sock, SOL_SOCKET, SO_RCVBUF, &holds, &len) < 0)
		bound = MAX(2 * (uint64_t)rcvbufsize, NETLINK_BUFFER_DEFAULT);
	else
		bound = holds;
	while (bytes < bound && read_events(info, &bytes))
		;
}

/*
 * netlink_parse_read
 *
 * Receive message from netlink interface and pass those information
 *  to the given function.
 *
 * filter  -> Function to call to read the results
 * nl      -> netlink socket information
 * zns     -> The zebra namespace data
 * startup -> Are we reading in under startup conditions? passed to
 *            the filter.
 * rd      -> The request whose reply is read, NULL: none
 *
 * An error of the socket fails the read (-1). The reply to a request then
 * counts as not read, with the socket's errno as the read's error
 * (netlink_read_result()): its owner decides on it as on an error the
 * kernel answered with. The kernel's events have a reader of their own
 * (kernel_dplane_read()).
 */
int netlink_parse_read(netlink_parse_filter_t filter, struct nlsock *nl,
		       const struct zebra_dplane_info *zns, struct netlink_read *rd, bool startup,
		       void *arg, int *nl_err)
{
	struct netlink_parse_error_arg earg = {
		.nl = nl,
		.is_cmd = zns->is_cmd,
		.told = rd && rd->errors_told,
	};
	struct netlink_reply r = {
		.name = nl->name,
		.proto = nl->proto,
		.filter = filter,
		.arg = arg,
		.startup = startup,
		.error = netlink_reply_error,
		.error_arg = &earg,
		.nl_err = nl_err,
		.rd = rd,
	};
	int status, ret;
	bool done;

	while (1) {
		status = netlink_read_datagram(nl, &r, &done, &ret);
		if (status == -1) {
			if (rd)
				rd->sock_err = errno;
			return netlink_reply_finish(&r, -1);
		} else if (status == 0)
			break;

		if (done)
			return ret;
	}
	return netlink_reply_finish(&r, r.ret);
}

int netlink_read_entry(netlink_parse_filter_t filter, struct nlsock *nl,
		       const struct zebra_dplane_info *dp_info, struct netlink_read *rd, int sent)
{
	int nl_err = 0;

	if (sent < 0)
		return rd->sock_err ? -rd->sock_err : -EINVAL;
	netlink_parse_read(filter, nl, dp_info, rd, false, NULL, &nl_err);
	return nl_err ? nl_err : netlink_read_result(rd);
}

/* The read of a table that is under way */
struct netlink_table_walk {
	struct netlink_table table;
	struct zebra_dplane_info dp_info;
	struct netlink_walk walk;
	/* the dump on the socket and its reply */
	struct netlink_read rd;
	struct netlink_parse_error_arg error_arg;
	struct netlink_reply reply;
	int nl_err;
	unsigned int settle_errors;
	/* the entries, those of dumps that ended whole up to kept, handed on up to given */
	char *data;
	size_t len, size, kept, given;
};

static int netlink_table_collect(struct nlmsghdr *h, int startup, void *arg)
{
	struct netlink_table_walk *w = arg;
	size_t len = NLMSG_ALIGN(h->nlmsg_len);

	if (w->len + len > w->size) {
		w->size = MAX(MAX(w->size * 2, w->len + len), (size_t)NL_RCV_PKT_BUF_SIZE);
		w->data = XREALLOC(MTYPE_NL_BUF, w->data, w->size);
	}
	memset(w->data + w->len, 0, len);
	memcpy(w->data + w->len, h, h->nlmsg_len);
	w->len += len;
	return 0;
}

struct netlink_table_walk *netlink_table_walk_begin(const struct netlink_table *t)
{
	struct netlink_table_walk *w = XCALLOC(MTYPE_NL_BUF, sizeof(*w));

	w->table = *t;
	w->dp_info = *t->dp_info;
	w->table.dp_info = &w->dp_info;
	w->walk.most = t->once ? 1 : NETLINK_TABLE_TRIES;
	netlink_walk_step(&w->walk, NETLINK_WALK_EV_BEGIN, 0, false);
	return w;
}

void netlink_table_walk_end(struct netlink_table_walk **w)
{
	XFREE(MTYPE_NL_BUF, (*w)->data);
	XFREE(MTYPE_NL_BUF, *w);
}

void netlink_table_walk_row_went(struct netlink_table_walk *w)
{
	netlink_walk_step(&w->walk, NETLINK_WALK_EV_ROW_WENT, 0, false);
}

bool netlink_table_walk_still(const struct netlink_table_walk *w)
{
	return netlink_walk_still(&w->walk);
}

/* A dump gave no table */
static void netlink_table_failed(struct netlink_table_walk *w, enum netlink_walk_event ev, int err)
{
	const struct netlink_table *t = &w->table;
	bool can_pass = dplane_read_errno_can_pass(-err);

	netlink_walk_step(&w->walk, ev, err, can_pass);
	if (w->walk.state == NETLINK_WALK_SETTLE || !can_pass || t->once)
		return;
	if (w->walk.state != NETLINK_WALK_OVER)
		zlog_info("%s: read %u of %s did not get the kernel's whole table (%s)%s",
			  t->nl->name, w->walk.asked, t->what, safe_strerror(-err),
			  w->walk.state == NETLINK_WALK_ASK ? ", reading it again" : "");
	else
		flog_warn(EC_ZEBRA_NETLINK_BAD_SEQUENCE,
			  "%s: none of %u reads of %s got the kernel's whole table (%s), none of it is taken",
			  t->nl->name, w->walk.asked, t->what, safe_strerror(-err));
}

static void netlink_table_ask(struct netlink_table_walk *w)
{
	const struct netlink_table *t = &w->table;

	w->len = w->kept;
	w->nl_err = 0;
	w->settle_errors = 0;
	w->rd = (struct netlink_read){ .seq = t->seq + w->walk.asked,
				       .expect = NETLINK_EXPECT_TABLE };
	w->error_arg = (struct netlink_parse_error_arg){ .nl = t->nl, .is_cmd = w->dp_info.is_cmd };
	w->reply = (struct netlink_reply){
		.name = t->nl->name,
		.proto = t->nl->proto,
		.filter = netlink_table_collect,
		.arg = w,
		.startup = t->startup,
		.error = netlink_reply_error,
		.error_arg = &w->error_arg,
		.nl_err = &w->nl_err,
		.rd = &w->rd,
	};
	if (t->request(t, &w->rd) >= 0) {
		netlink_walk_step(&w->walk, NETLINK_WALK_EV_ASKED, 0, false);
		return;
	}
	if (t->answered)
		*t->answered = false;
	netlink_table_failed(w, NETLINK_WALK_EV_NOT_ASKED,
			     w->rd.sock_err ? -w->rd.sock_err : -EINVAL);
}

static void netlink_table_take(struct netlink_table_walk *w)
{
	const struct netlink_table *t = &w->table;
	bool done = true;
	int ret, err, status = netlink_read_datagram(t->nl, &w->reply, &done, &ret);

	if (status > 0 && !done)
		return;
	if (status == -1)
		w->rd.sock_err = errno;
	/* nothing waits, or the socket's error: what came is all there is */
	if (status <= 0)
		netlink_reply_finish(&w->reply, -1);
	if (t->answered)
		*t->answered = w->rd.answered;
	err = w->nl_err ? w->nl_err : netlink_read_result(&w->rd);
	if (!err) {
		w->kept = w->len;
		netlink_walk_step(&w->walk, NETLINK_WALK_EV_WHOLE, 0, false);
		return;
	}
	/*
	 * Before its end the kernel goes on with a dump as the socket is read and
	 * refuses another one until then. After its answer, or on a socket that
	 * refuses, there is none.
	 */
	netlink_table_failed(w,
			     !w->rd.done && dplane_read_errno_can_pass(-err)
				     ? NETLINK_WALK_EV_BROKEN
				     : NETLINK_WALK_EV_FAILED,
			     err);
}

/* Take a datagram of a dump that failed, without waiting for it */
static void netlink_table_settle(struct netlink_table_walk *w)
{
	struct nlsock *nl = w->table.nl;
	ssize_t len = recv(nl->sock, nl->buf, nl->buflen, MSG_DONTWAIT);
	bool over = false;

	if (len < 0) {
		if (errno == EINTR)
			return;
		/* the dump's next error: it may still go on */
		over = errno == EWOULDBLOCK || errno == EAGAIN ||
		       ++w->settle_errors == NETLINK_TABLE_TRIES;
	}
	for (struct nlmsghdr *h = (struct nlmsghdr *)nl->buf; len > 0 && NLMSG_OK(h, (size_t)len);
	     h = NLMSG_NEXT(h, len))
		over = over || (h->nlmsg_type == NLMSG_DONE && h->nlmsg_seq == w->rd.seq);
	if (over)
		netlink_table_failed(w, NETLINK_WALK_EV_SETTLED, w->walk.err);
}

/* The entries handed on in one turn */
#define NETLINK_TABLE_GIVE 256

static void netlink_table_give(struct netlink_table_walk *w)
{
	const struct netlink_table *t = &w->table;

	for (int n = 0; n < NETLINK_TABLE_GIVE && w->given < w->kept; n++) {
		struct nlmsghdr *h = (struct nlmsghdr *)(w->data + w->given);

		w->given += NLMSG_ALIGN(h->nlmsg_len);
		if (t->filter(h, t->startup, t->filter_arg) < 0 && IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("%s: an entry of %s was not taken", t->nl->name, t->what);
	}
	if (w->given == w->kept)
		netlink_walk_step(&w->walk, NETLINK_WALK_EV_GIVEN, 0, false);
}

bool netlink_table_walk_waits(const struct netlink_table_walk *w, bool room)
{
	return netlink_walk_next(&w->walk, room) == NETLINK_WALK_PAUSE;
}

bool netlink_table_walk_turn(struct netlink_table_walk *w, bool room, int *err)
{
	switch (netlink_walk_next(&w->walk, room)) {
	case NETLINK_WALK_ASK:
		netlink_table_ask(w);
		break;
	case NETLINK_WALK_TAKE:
		netlink_table_take(w);
		break;
	case NETLINK_WALK_SETTLE:
		netlink_table_settle(w);
		break;
	case NETLINK_WALK_LISTEN:
		/* between two turns the caller has taken what the kernel told */
		netlink_walk_step(&w->walk, NETLINK_WALK_EV_LISTENED, 0, false);
		break;
	case NETLINK_WALK_GIVE:
		netlink_table_give(w);
		break;
	case NETLINK_WALK_PAUSE:
	case NETLINK_WALK_OVER:
		break;
	}
	*err = w->walk.err;
	return w->walk.state == NETLINK_WALK_OVER;
}

int netlink_table_read(const struct netlink_table *t)
{
	struct netlink_table_walk *w = netlink_table_walk_begin(t);
	int err;

	while (!netlink_table_walk_turn(w, true, &err))
		;
	netlink_table_walk_end(&w);
	return err;
}

bool netlink_startup_table(struct zebra_ns *zns, const struct netlink_table *t, const int *absent)
{
	struct zebra_dplane_info dp_info;
	struct netlink_table read = *t;
	int err;

	zebra_dplane_info_from_zns(&dp_info, zns, true /*is_cmd*/);
	read.dp_info = &dp_info;
	read.seq = netlink_seq_reserve(t->nl, NETLINK_TABLE_TRIES);
	read.startup = true;
	err = netlink_table_read(&read);
	if (!err)
		return true;
	for (; absent && *absent; absent++)
		if (err == -*absent)
			return false;
	netlink_startup_stop(t->what, err);
}

void netlink_startup_stop(const char *what, int err)
{
	flog_err(EC_ZEBRA_NETLINK_BAD_SEQUENCE,
		 "%s: the kernel's table could not be read (%s), zebra does not start without it",
		 what, safe_strerror(-err));
	frr_exit_with_buffer_flush(1);
}

uint32_t netlink_seq_reserve(struct nlsock *nl, unsigned int n)
{
	/* the dplane contexts' numbers are reserved by the main pthread */
	assert(!nl->ctx_seq ||
	       pthread_equal(pthread_self(), frr_event_loop_get_pthread_owner(zrouter.master)));

	return netlink_seq_take(nl, n);
}

struct netlink_read netlink_read_next(struct nlsock *nl, enum netlink_expect expect)
{
	return (struct netlink_read){ .seq = netlink_seq_reserve(nl, 1), .expect = expect };
}

struct netlink_read netlink_read_reserved(const struct zebra_dplane_info *dp_info,
					  enum netlink_expect expect)
{
	return (struct netlink_read){ .seq = dp_info->seq, .expect = expect };
}

/*
 * netlink_talk_info
 *
 * sendmsg() to netlink socket then recvmsg().
 * Calls netlink_parse_read to parse returned data
 *
 * filter   -> The filter to read final results from kernel
 * nlmsghdr -> The data to send to the kernel
 * dp_info -> The dataplane and netlink socket information
 * rd       -> The read of the reply, not a table
 * startup  -> Are we reading in under startup conditions
 *             This is passed through eventually to filter.
 */
static int netlink_talk_info(netlink_parse_filter_t filter, struct nlmsghdr *n,
			     struct zebra_dplane_info *dp_info, struct netlink_read *rd,
			     bool startup, void *arg, int *nl_err)
{
	struct nlsock *nl;

	nl = kernel_netlink_nlsock_lookup(dp_info->sock);
	netlink_read_stamp(rd, n, nl->snl.nl_pid);

	if (IS_ZEBRA_DEBUG_KERNEL)
		zlog_debug("netlink_talk: %s type %s(%u), len=%d seq=%u flags 0x%x", nl->name,
			   nl_msg_type_to_str_sock(n->nlmsg_type, nl->proto), n->nlmsg_type,
			   n->nlmsg_len, n->nlmsg_seq, n->nlmsg_flags);

	if (netlink_send_msg(nl, n, n->nlmsg_len) == -1) {
		rd->sock_err = errno;
		if (nl_err)
			*nl_err = -rd->sock_err;
		return -1;
	}

	/*
	 * Get reply from netlink socket: an acknowledgement, an error or the
	 * one answer, of this request.
	 */
	return netlink_parse_read(filter, nl, dp_info, rd, startup, arg, nl_err);
}

/*
 * Synchronous version of netlink_talk_info. Converts args to suit the
 * common version, which is suitable for both sync and async use.
 */
int netlink_talk(netlink_parse_filter_t filter, struct nlmsghdr *n, enum netlink_expect expect,
		 struct nlsock *nl, struct zebra_ns *zns, bool startup, void *arg, int *nl_err)
{
	struct zebra_dplane_info dp_info;
	struct netlink_read rd = netlink_read_next(nl, expect);

	/* Capture info in intermediate info struct */
	zebra_dplane_info_from_zns(&dp_info, zns, (nl == &(zns->netlink_cmd)));
	dp_info.seq = rd.seq;

	return netlink_talk_info(filter, n, &dp_info, &rd, startup, arg, nl_err);
}

/*
 * Synchronous version of netlink_talk_info. Converts args to suit the
 * common version, which is suitable for both sync and async use.
 */
int ge_netlink_talk(netlink_parse_filter_t filter, struct nlmsghdr *n, enum netlink_expect expect,
		    struct zebra_ns *zns, bool startup, void *arg, int *nl_err)
{
	struct zebra_dplane_info dp_info;
	struct netlink_read rd;

	if (zns->ge_netlink_cmd.sock < 0)
		return -1;

	/* the socket's own numbers, as its startup reads take them */
	rd = netlink_read_next(&zns->ge_netlink_cmd, expect);

	/* Capture info in intermediate info struct */
	dp_info.is_cmd = true;
	dp_info.sock = zns->ge_netlink_cmd.sock;
	dp_info.seq = rd.seq;

	return netlink_talk_info(filter, n, &dp_info, &rd, startup, arg, nl_err);
}

/* Issue request message to kernel via netlink socket. GET messages
 * are issued through this interface, with the sequence number of their
 * read.
 */
int netlink_request(struct nlsock *nl, void *req, struct netlink_read *rd)
{
	struct nlmsghdr *n = (struct nlmsghdr *)req;

	/* Check netlink socket. */
	if (nl->sock < 0) {
		flog_err_sys(EC_LIB_SOCKET, "%s socket isn't active.",
			     nl->name);
		rd->sock_err = EBADF;
		return -1;
	}

	/* Fill common fields for all requests. */
	netlink_read_stamp(rd, n, nl->snl.nl_pid);

	if (netlink_send_msg(nl, req, n->nlmsg_len) == -1) {
		rd->sock_err = errno;
		return -1;
	}

	return 0;
}

int netlink_talk_together(struct nlsock *nl, void *buf, size_t len,
			  const struct netlink_batch_msg *msgs, size_t n,
			  bool (*said)(void *owner, struct nlmsghdr *h, int err))
{
	struct sockaddr_nl snl;
	struct msghdr msg = { .msg_name = (void *)&snl, .msg_namelen = sizeof(snl) };
	const struct netlink_batch_msg *m;
	struct nlmsghdr *h;
	size_t hint = 0;
	int status, err;
	bool usable;

	for (size_t i = 0; i < n; i++)
		((struct nlmsghdr *)((char *)buf + msgs[i].offset))->nlmsg_pid = nl->snl.nl_pid;
	if (netlink_send_msg(nl, buf, len) == -1)
		return -errno;

	/* an answer is one entry, or an error with the request and some words */
	while ((status = netlink_recv_msg(nl, &msg, true)) > 0) {
		if (msg.msg_flags & MSG_TRUNC)
			return -EMSGSIZE;
		if (snl.nl_pid)
			continue;
		for (h = (struct nlmsghdr *)nl->buf;
		     status >= 0 && NLMSG_OK(h, (unsigned int)status); h = NLMSG_NEXT(h, status)) {
			/* some were lost, and nobody knows whose */
			if (h->nlmsg_type == NLMSG_OVERRUN)
				return -ENOBUFS;
			/* a late answer to an earlier request is none to these */
			m = netlink_batch_msg_of(msgs, n, h->nlmsg_seq, &hint);
			if (!m)
				continue;
			err = 0;
			/* an error without its errno: silence would say "taken" */
			if (h->nlmsg_type == NLMSG_ERROR &&
			    netlink_parse_error(nl, h, NULL, true, true, false, &err) != 1 && !err)
				return -EBADMSG;
			usable = said(m->owner, h, err);
			if (m == &msgs[n - 1])
				return usable ? 0 : -EBADMSG;
		}
		/* what is left is no message and can have been an error */
		if (status)
			return -EBADMSG;
	}
	return status < 0 ? -errno : -EIO;
}

/*
 * The kernel's answer to one message of the batch: an error fails the
 * message's context if the message counts, its errno is the context's
 * either way.
 */
static void nl_batch_reply(struct nl_batch *bth, struct nlsock *nl, struct nlmsghdr *h,
			   const struct netlink_batch_msg *m)
{
	const struct nlmsghdr *req = (const struct nlmsghdr *)((char *)bth->buf + m->offset);
	struct zebra_dplane_ctx *ctx = m->owner;
	/* who sent a tagged request has the errno, tells of it and tries again */
	const bool told = dplane_ctx_get_tag_class(ctx) != 0;
	int nl_errno;
	int err;

	if (h->nlmsg_type != NLMSG_ERROR) {
		/* neither the ack nor an error: unexpected */
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("%s: ignoring message type 0x%04x(%s)", __func__, h->nlmsg_type,
				   nl_msg_type_to_str(h->nlmsg_type));
		return;
	}

	err = netlink_parse_error(nl, h, req, bth->zns->is_cmd, told, false, &nl_errno);
	if (told && nl_errno &&
	    !netlink_error_is_expected(nl, req, req, -nl_errno, bth->zns->is_cmd, false))
		err = -1;
	if (!m->counts) {
		/* still decoded, for the operator to understand what is going on */
		zlog_debug("%s: netlink error message seq=%u %d, not counted", __func__,
			   h->nlmsg_seq, err);
		return;
	}

	/*
	 * Pass the errno up to the zebra main pthread via the context. Note
	 * that it is recorded even for errors that are not treated as
	 * failures (err == 0), the status remains the indication of success.
	 */
	if (nl_errno)
		dplane_ctx_set_errno(ctx, nl_errno);
	if (err == -1)
		dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_FAILURE);
	if (IS_ZEBRA_DEBUG_KERNEL)
		zlog_debug("%s: netlink error message seq=%u ", __func__, h->nlmsg_seq);
}

/*
 * Read the kernel's answers to the batch's messages, until the socket has
 * no more: each goes to the context of the message with its sequence
 * number (struct netlink_batch_msg), whatever the order of the contexts,
 * and a reply that is no message's of the batch changes nothing. The
 * contexts stay where they are, nl_batch_send() hands them on in order.
 * -1 with *recv_errno if the socket failed.
 */
static int nl_batch_read_resp(struct nl_batch *bth, struct nlsock *nl, int *recv_errno)
{
	struct sockaddr_nl snl;
	struct msghdr msg = {};
	size_t hint = 0;
	int status;

	msg.msg_name = (void *)&snl;
	msg.msg_namelen = sizeof(snl);

	while (true) {
		struct nlmsghdr *h;

		status = netlink_recv_msg(nl, &msg, false);
		if (status == -1) {
			*recv_errno = errno;
			return -1;
		}
		if (status == 0)
			return 0;

		for (h = (struct nlmsghdr *)nl->buf; NLMSG_OK(h, (unsigned int)status);
		     h = NLMSG_NEXT(h, status)) {
			const struct netlink_batch_msg *m;

			m = netlink_batch_msg_of(bth->msgs, bth->msgcnt, h->nlmsg_seq, &hint);
			if (!m) {
				if (IS_ZEBRA_DEBUG_KERNEL)
					zlog_debug("%s: skipping unassociated response, seq number %u",
						   __func__, h->nlmsg_seq);
				continue;
			}
			nl_batch_reply(bth, nl, h, m);
		}
	}
}

static void nl_batch_reset(struct nl_batch *bth)
{
	bth->buf_head = bth->buf;
	bth->curlen = 0;
	bth->msgcnt = 0;
	bth->tracked = false;
	bth->zns = NULL;

	dplane_ctx_q_init(&(bth->ctx_list));
}

static void nl_batch_init(struct nl_batch *bth,
			  struct dplane_ctx_list_head *ctx_out_q)
{
	/*
	 * If the size of the buffer has changed, free and then allocate a new
	 * one.
	 */
	size_t bufsize =
		atomic_load_explicit(&nl_batch_bufsize, memory_order_relaxed);
	if (bufsize != nl_batch_tx_bufsize) {
		if (nl_batch_tx_buf)
			XFREE(MTYPE_NL_BUF, nl_batch_tx_buf);

		nl_batch_tx_buf = XCALLOC(MTYPE_NL_BUF, bufsize);
		nl_batch_tx_bufsize = bufsize;
	}

	bth->buf = nl_batch_tx_buf;
	bth->msgs = nl_batch_tx_msgs;
	bth->bufsiz = bufsize;
	bth->limit = atomic_load_explicit(&nl_batch_send_threshold,
					  memory_order_relaxed);

	bth->ctx_out_q = ctx_out_q;

	nl_batch_reset(bth);
}

/*
 * The batch's messages did not all reach the kernel or their replies were
 * lost: each counted message fails its context, as a kernel error would.
 * A context that sent no message of the batch keeps its result.
 */
static void nl_batch_fail_msgs(struct nl_batch *bth, int err_errno)
{
	for (size_t i = 0; i < bth->msgcnt; i++) {
		const struct netlink_batch_msg *m = &bth->msgs[i];

		if (!m->counts)
			continue;
		dplane_ctx_set_status(m->owner, ZEBRA_DPLANE_REQUEST_FAILURE);
		if (err_errno)
			dplane_ctx_set_errno(m->owner, err_errno);
	}
}

/*
 * The message m goes to the kernel now. Of one that was withdrawn since it was
 * encoded the kernel gets a message that it passes over, and at most confirms.
 * The rest of the batch and the answers to it stay as they are.
 */
static void nl_batch_to_kernel(struct nl_batch *bth, const struct netlink_batch_msg *m)
{
	if (!dplane_ctx_is_withdrawn(m->owner)) {
		dplane_ctx_to_kernel(m->owner);
		return;
	}
	((struct nlmsghdr *)((char *)bth->buf + m->offset))->nlmsg_type = NLMSG_NOOP;
	dplane_ctx_set_status(m->owner, ZEBRA_DPLANE_REQUEST_FAILURE);
}

static void nl_batch_send(struct nl_batch *bth)
{
	struct zebra_dplane_ctx *ctx;
	int err_errno = 0;

	if (bth->curlen != 0 && bth->zns != NULL) {
		struct nlsock *nl =
			kernel_netlink_nlsock_lookup(bth->zns->sock);

		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("%s: %s, batch size=%zu, msg cnt=%zu",
				   __func__, nl->name, bth->curlen,
				   bth->msgcnt);

		/* not when they were encoded: a full batch was sent and answered since */
		for (size_t i = 0; bth->tracked && i < bth->msgcnt; i++)
			nl_batch_to_kernel(bth, &bth->msgs[i]);

		/*
		 * Through the messages' records, like a kernel error: they
		 * also reach a context still being encoded (a flush between
		 * the two messages of an update), which is not queued yet.
		 */
		if (netlink_send_msg(nl, bth->buf, bth->curlen) == -1)
			nl_batch_fail_msgs(bth, errno);
		else if (nl_batch_read_resp(bth, nl, &err_errno) == -1)
			nl_batch_fail_msgs(bth, err_errno);
	}

	/* Hand the contexts on in their order, each once, with its result. */
	while ((ctx = dplane_ctx_dequeue(&(bth->ctx_list))))
		dplane_ctx_enqueue_tail(bth->ctx_out_q, ctx);

	nl_batch_reset(bth);
}

enum netlink_msg_status netlink_batch_add_msg(
	struct nl_batch *bth, struct zebra_dplane_ctx *ctx,
	ssize_t (*msg_encoder)(struct zebra_dplane_ctx *, void *, size_t),
	bool ignore_res)
{
	uint32_t seq;
	ssize_t size;
	struct nlmsghdr *msgh;
	struct netlink_batch_msg *m;
	struct nlsock *nl = kernel_netlink_nlsock_lookup(dplane_ctx_get_ns_sock(ctx));

	if (!nl || nl->sock < 0 || !nl->buf)
		return FRR_NETLINK_ERROR;

	size = (*msg_encoder)(ctx, bth->buf_head, bth->bufsiz - bth->curlen);

	/*
	 * If there was an error while encoding the message (other than buffer
	 * overflow) then return an error.
	 */
	if (size < 0)
		return FRR_NETLINK_ERROR;

	/*
	 * If the message doesn't fit entirely in the buffer then send the batch
	 * and retry.
	 */
	if (size == 0) {
		nl_batch_send(bth);
		size = (*msg_encoder)(ctx, bth->buf_head,
				      bth->bufsiz - bth->curlen);
		/*
		 * If the message doesn't fit in the empty buffer then just
		 * return an error.
		 */
		if (size <= 0)
			return FRR_NETLINK_ERROR;
	}

	/* every message its own number, whether its error counts or not */
	seq = dplane_ctx_next_seq(ctx);
	if (!seq) {
		flog_err(EC_LIB_DEVELOPMENT, "%s: %s context sends more messages than it reserved",
			 __func__, dplane_op2str(dplane_ctx_get_op(ctx)));
		return FRR_NETLINK_ERROR;
	}

	msgh = (struct nlmsghdr *)bth->buf_head;
	msgh->nlmsg_seq = seq;
	msgh->nlmsg_pid = nl->snl.nl_pid;

	/* the message's context, before the message can be sent */
	if (bth->msgcnt == nl_batch_tx_msgs_size) {
		nl_batch_tx_msgs_size = nl_batch_tx_msgs_size ? 2 * nl_batch_tx_msgs_size : 64;
		nl_batch_tx_msgs = XREALLOC(MTYPE_NL_BUF, nl_batch_tx_msgs,
					    nl_batch_tx_msgs_size * sizeof(*nl_batch_tx_msgs));
	}
	bth->msgs = nl_batch_tx_msgs;
	m = &bth->msgs[bth->msgcnt];
	m->seq = seq;
	m->owner = ctx;
	m->counts = !ignore_res;
	m->offset = bth->curlen;
	bth->tracked = bth->tracked || dplane_ctx_is_tracked(ctx);

	bth->zns = dplane_ctx_get_ns(ctx);
	bth->buf_head = ((char *)bth->buf_head) + size;
	bth->curlen += size;
	bth->msgcnt++;

	return FRR_NETLINK_QUEUED;
}

static enum netlink_msg_status nl_put_msg(struct nl_batch *bth,
					  struct zebra_dplane_ctx *ctx)
{
	switch (dplane_ctx_get_op(ctx)) {

	case DPLANE_OP_ROUTE_INSTALL:
	case DPLANE_OP_ROUTE_UPDATE:
	case DPLANE_OP_ROUTE_DELETE:
		return netlink_put_route_update_msg(bth, ctx);

	case DPLANE_OP_NH_INSTALL:
	case DPLANE_OP_NH_UPDATE:
	case DPLANE_OP_NH_DELETE:
		return netlink_put_nexthop_update_msg(bth, ctx);

	case DPLANE_OP_LSP_INSTALL:
	case DPLANE_OP_LSP_UPDATE:
	case DPLANE_OP_LSP_DELETE:
		return netlink_put_lsp_update_msg(bth, ctx);

	case DPLANE_OP_PW_INSTALL:
	case DPLANE_OP_PW_UNINSTALL:
		return netlink_put_pw_update_msg(bth, ctx);

	case DPLANE_OP_ADDR_INSTALL:
	case DPLANE_OP_ADDR_UNINSTALL:
		return netlink_put_address_update_msg(bth, ctx);


	case DPLANE_OP_NEIGH_INSTALL:
	case DPLANE_OP_NEIGH_UPDATE:
	case DPLANE_OP_NEIGH_DELETE:
	case DPLANE_OP_VTEP_ADD:
	case DPLANE_OP_VTEP_DELETE:
	case DPLANE_OP_NEIGH_DISCOVER:
	case DPLANE_OP_NEIGH_IP_INSTALL:
	case DPLANE_OP_NEIGH_IP_DELETE:
		return netlink_put_neigh_update_msg(bth, ctx);

	case DPLANE_OP_RULE_ADD:
	case DPLANE_OP_RULE_DELETE:
	case DPLANE_OP_RULE_UPDATE:
		return netlink_put_rule_update_msg(bth, ctx);

	case DPLANE_OP_SYS_ROUTE_ADD:
	case DPLANE_OP_SYS_ROUTE_DELETE:
	case DPLANE_OP_ROUTE_NOTIFY:
	case DPLANE_OP_LSP_NOTIFY:
	case DPLANE_OP_BR_PORT_UPDATE:
		return FRR_NETLINK_SUCCESS;

	case DPLANE_OP_INTF_SPEED_GET:
	case DPLANE_OP_IPTABLE_ADD:
	case DPLANE_OP_IPTABLE_DELETE:
	case DPLANE_OP_IPSET_ADD:
	case DPLANE_OP_IPSET_DELETE:
	case DPLANE_OP_IPSET_ENTRY_ADD:
	case DPLANE_OP_IPSET_ENTRY_DELETE:
	case DPLANE_OP_STARTUP_STAGE:
	case DPLANE_OP_VLAN_INSTALL:
	case DPLANE_OP_VLAN_DELETE:
	case DPLANE_OP_FDB_READ:
	case DPLANE_OP_NEIGH_READ:
	case DPLANE_OP_TC_QDISC_READ:
	case DPLANE_OP_TC_FILTER_READ:
	case DPLANE_OP_PORT_VLAN_READ:
	case DPLANE_OP_TC_OWN:
	case DPLANE_OP_FDB_DEV_SET:
	case DPLANE_OP_INTF_PROTODOWN_READ:
	case DPLANE_OP_FDB_BR_SET:
	case DPLANE_OP_NEIGH_SET:
	case DPLANE_OP_NH_FDB_SET:
	/* news for a remote FIB: the kernel's rows have the two above */
	case DPLANE_OP_MAC_INSTALL:
	case DPLANE_OP_MAC_DELETE:
	case DPLANE_OP_TC_QDISC_NOTIFY:
	case DPLANE_OP_TC_FILTER_NOTIFY:
	case DPLANE_OP_TUNNEL_NOTIFY:
	case DPLANE_OP_NH_FDB_NOTIFY:
		return FRR_NETLINK_ERROR;

	case DPLANE_OP_INTF_ADDR_ADD:
	case DPLANE_OP_INTF_ADDR_DEL:
	case DPLANE_OP_NONE:
		return FRR_NETLINK_ERROR;

	case DPLANE_OP_INTF_NETCONFIG:
		return netlink_put_intf_netconfig(bth, ctx);

	case DPLANE_OP_INTF_INSTALL:
	case DPLANE_OP_INTF_UPDATE:
	case DPLANE_OP_INTF_DELETE:
		return netlink_put_intf_update_msg(bth, ctx);
	case DPLANE_OP_MACVLAN:
		return netlink_put_macvlan_msg(bth, ctx);

	case DPLANE_OP_TC_QDISC_INSTALL:
	case DPLANE_OP_TC_QDISC_UNINSTALL:
		return netlink_put_tc_qdisc_update_msg(bth, ctx);
	case DPLANE_OP_TC_CLASS_ADD:
	case DPLANE_OP_TC_CLASS_DELETE:
	case DPLANE_OP_TC_CLASS_UPDATE:
		return netlink_put_tc_class_update_msg(bth, ctx);
	case DPLANE_OP_TC_FILTER_ADD:
	case DPLANE_OP_TC_FILTER_DELETE:
	case DPLANE_OP_TC_FILTER_UPDATE:
		return netlink_put_tc_filter_update_msg(bth, ctx);

	case DPLANE_OP_SRV6_ENCAP_SRCADDR_SET:
		return netlink_put_sr_tunsrc_set_msg(bth, ctx);
	}

	return FRR_NETLINK_ERROR;
}

void kernel_update_multi(struct dplane_ctx_list_head *ctx_list)
{
	struct nl_batch batch;
	struct zebra_dplane_ctx *ctx;
	struct dplane_ctx_list_head handled_list;
	enum netlink_msg_status res;

	dplane_ctx_q_init(&handled_list);
	nl_batch_init(&batch, &handled_list);

	while (true) {
		ctx = dplane_ctx_dequeue(ctx_list);
		if (ctx == NULL)
			break;

		/*
		 * Skip-kernel ctxs are routed through work_list to preserve
		 * FIFO ordering for downstream providers. Ride them along in
		 * the batch's ordered ctx_list without encoding a netlink
		 * message: curlen/msgcnt stay untouched so batching efficiency
		 * is preserved, and the ctx is moved to handled_list in its
		 * correct FIFO position when the batch is drained.
		 */
		if (dplane_ctx_is_skip_kernel(ctx)) {
			dplane_ctx_enqueue_tail(&(batch.ctx_list), ctx);
			continue;
		}

		/* in its place, so what is behind it stays in order */
		if (dplane_ctx_is_withdrawn(ctx)) {
			dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_FAILURE);
			dplane_ctx_enqueue_tail(&(batch.ctx_list), ctx);
			continue;
		}

		/*
		 * Assume all messages will succeed and then mark only the ones
		 * that failed.
		 */
		dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_SUCCESS);

		res = nl_put_msg(&batch, ctx);

		dplane_ctx_enqueue_tail(&(batch.ctx_list), ctx);
		if (res == FRR_NETLINK_ERROR)
			dplane_ctx_set_status(ctx,
					      ZEBRA_DPLANE_REQUEST_FAILURE);

		if (batch.curlen > batch.limit)
			nl_batch_send(&batch);
	}

	nl_batch_send(&batch);

	dplane_ctx_q_init(ctx_list);
	dplane_ctx_list_append(ctx_list, &handled_list);
}

struct nlsock *kernel_netlink_nlsock_lookup(int sock)
{
	struct nlsock lookup, *retval;

	lookup.sock = sock;

	NLSOCK_LOCK();
	retval = hash_lookup(nlsock_hash, &lookup);
	NLSOCK_UNLOCK();

	return retval;
}

/* Insert nlsock entry into hash */
void kernel_netlink_nlsock_insert(struct nlsock *nls)
{
	NLSOCK_LOCK();
	(void)hash_get(nlsock_hash, nls, hash_alloc_intern);
	NLSOCK_UNLOCK();
}

/* Remove nlsock entry from hash */
static void kernel_netlink_nlsock_remove(struct nlsock *nls)
{
	NLSOCK_LOCK();
	(void)hash_release(nlsock_hash, nls);
	NLSOCK_UNLOCK();
}

static uint32_t kernel_netlink_nlsock_key(const void *arg)
{
	const struct nlsock *nl = arg;

	return nl->sock;
}

static bool kernel_netlink_nlsock_hash_equal(const void *arg1, const void *arg2)
{
	const struct nlsock *nl1 = arg1;
	const struct nlsock *nl2 = arg2;

	if (nl1->sock == nl2->sock)
		return true;

	return false;
}

/*
 * Set a netlink socket to non-blocking mode for integration with the
 * event loop. Uses flog_err_sys since this is a kernel/OS-level failure.
 */
static void netlink_set_nonblock(struct nlsock *nl)
{
	if (fcntl(nl->sock, F_SETFL, O_NONBLOCK) < 0)
		flog_err_sys(EC_LIB_SOCKET, "Can't set %s socket non-blocking: %s", nl->name,
			     safe_strerror(errno));
}

/*
 * Create, configure, and register a netlink socket. Consolidates the
 * common 5-step init pattern: format name, mark uncreated, create socket,
 * log on failure, and insert into the global nlsock hash.
 *
 * @name_prefix:    Prefix for socket name (e.g., "netlink-cmd")
 * @groups:         Bitmask of RTMGRP/RTNLGRP groups for nl_groups (< 32)
 * @ext_groups:     Array of RTNLGRP group IDs >= 32 for setsockopt subscription
 * @ext_group_size: Number of entries in ext_groups[]
 * @nl_family:      Netlink protocol family (NETLINK_ROUTE or NETLINK_GENERIC)
 * @warn_only:      true  -> log warning on failure, return -1 (non-fatal)
 *                  false -> log error on failure, caller should exit (fatal)
 *
 * Returns 0 on success, -1 on failure.
 */
static int kernel_init_nlsock(struct nlsock *nl, const char *name_prefix, unsigned long groups,
			      uint32_t ext_groups[], uint8_t ext_group_size, int nl_family,
			      bool warn_only)
{
	strlcpy(nl->name, name_prefix, sizeof(nl->name));
	nl->sock = -1;
	nl->proto = nl_family;

	if (netlink_socket(nl, groups, ext_groups, ext_group_size, nl_family) < 0) {
		if (warn_only)
			zlog_warn("Failure to create %s socket", nl->name);
		else
			flog_err(EC_LIB_SOCKET, "Failure to create %s socket", nl->name);
		return -1;
	}

	kernel_netlink_nlsock_insert(nl);
	return 0;
}

#if defined SOL_NETLINK
/*
 * Enable extended ACK messages on a netlink socket. Extended ACKs
 * (Linux 4.2+) provide richer error diagnostics including human-readable
 * error strings and offset information. Non-fatal on failure.
 *
 * @sock: Netlink socket file descriptor
 * @desc: Short socket description for log messages (e.g., "cmd", "dp")
 */
static void netlink_enable_ext_ack(int sock, const char *desc)
{
	int one = 1;

	if (setsockopt(sock, SOL_NETLINK, NETLINK_EXT_ACK, &one, sizeof(one)) < 0)
		zlog_notice("Registration for extended %s ACK failed: %d %s", desc, errno,
			    safe_strerror(errno));
}
#endif /* SOL_NETLINK */

/*
 * Initialize all netlink sockets and subsystem for a given network namespace.
 *
 * Creates four netlink sockets:
 *   netlink_cmd        - Outbound synchronous commands (main pthread)
 *   netlink_dplane_out - Outbound dataplane programming (dplane pthread)
 *   netlink_dplane_in  - Inbound link/addr/neigh/netconf/tc/nexthop/rule/tunnel/route
 *                        events (dplane pthread)
 *   ge_netlink_cmd     - Generic netlink commands (optional, non-fatal)
 *
 * Also configures: multicast group subscriptions, extended ACK, non-blocking
 * mode, receive buffer sizes, and BPF self-echo filters.
 */
void kernel_init(struct zebra_ns *zns)
{
	uint32_t dplane_groups, ext_groups;
#if defined SOL_NETLINK
	int one, ret, grp;
#endif

	/* ----------------------------------------------------------------
	 * Compute multicast group membership bitmasks.
	 * Groups < 32 go into nl_groups; groups >= 32 use ext_groups
	 * and are subscribed via setsockopt in netlink_socket().
	 * ----------------------------------------------------------------
	 */

	/* Dataplane inbound: link, neighbor, address, netconf, TC, nexthop, rule,
	 * unicast route. RTNLGRP_TUNNEL is group ID >= 32 and is subscribed via
	 * ext_groups.
	 */
	dplane_groups = RTMGRP_LINK | RTMGRP_NEIGH | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR |
			RTMGRP_IPV4_ROUTE | RTMGRP_IPV6_ROUTE |
			FRR_NLGRP_BIT(RTNLGRP_IPV4_NETCONF) | FRR_NLGRP_BIT(RTNLGRP_IPV6_NETCONF) |
			FRR_NLGRP_BIT(RTNLGRP_MPLS_NETCONF) | FRR_NLGRP_BIT(RTNLGRP_TC) |
			FRR_NLGRP_BIT(RTNLGRP_NEXTHOP) | FRR_NLGRP_BIT(RTNLGRP_IPV4_RULE) |
			FRR_NLGRP_BIT(RTNLGRP_IPV6_RULE);

	/* Extended group: bit position >= 32, requires setsockopt */
	ext_groups = RTNLGRP_TUNNEL;

	/* ----------------------------------------------------------------
	 * Create netlink sockets. The first four are critical (fatal on
	 * failure). The generic netlink socket is optional (warn-only).
	 * ----------------------------------------------------------------
	 */

	if (kernel_init_nlsock(&zns->netlink_cmd, "netlink-cmd", 0, NULL, 0, NETLINK_ROUTE,
			       false) < 0)
		frr_exit_with_buffer_flush(-1);

	if (kernel_init_nlsock(&zns->netlink_dplane_out, "netlink-dp", 0, NULL, 0, NETLINK_ROUTE,
			       false) < 0)
		frr_exit_with_buffer_flush(-1);
	zns->netlink_dplane_out.ctx_seq = true;

	if (kernel_init_nlsock(&zns->netlink_dplane_read, "netlink-dp-read", 0, NULL, 0,
			       NETLINK_ROUTE, false) < 0)
		frr_exit_with_buffer_flush(-1);

	if (kernel_init_nlsock(&zns->netlink_dplane_in, "netlink-dp-in", dplane_groups,
			       &ext_groups, 1, NETLINK_ROUTE, false) < 0)
		frr_exit_with_buffer_flush(-1);

	/* Generic netlink — non-fatal on failure */
	kernel_init_nlsock(&zns->ge_netlink_cmd, "generic-netlink-cmd", 0, NULL, 0,
			   NETLINK_GENERIC, true);

	/* ----------------------------------------------------------------
	 * Platform-specific socket options (SOL_NETLINK).
	 * ----------------------------------------------------------------
	 */
#if defined SOL_NETLINK

	/* Subscribe dplane inbound to BRVLAN group (bit >= 32) */
	grp = RTNLGRP_BRVLAN;
	ret = setsockopt(zns->netlink_dplane_in.sock, SOL_NETLINK,
			 NETLINK_ADD_MEMBERSHIP, &grp, sizeof(grp));
	if (ret < 0)
		zlog_notice("Registration for RTNLGRP_BRVLAN Membership failed: %d %s", errno,
			    safe_strerror(errno));

	/* Enable extended ACK on command and dplane output sockets */
	netlink_enable_ext_ack(zns->netlink_cmd.sock, "cmd");
	netlink_enable_ext_ack(zns->netlink_dplane_out.sock, "dp");
	netlink_enable_ext_ack(zns->netlink_dplane_read.sock, "dp-read");

	/* Enable extended ACK on generic netlink socket (uses flog_err
	 * per original behavior — protocol-level failures are significant).
	 */
	if (zns->ge_netlink_cmd.sock >= 0) {
		one = 1;

		ret = setsockopt(zns->ge_netlink_cmd.sock, SOL_NETLINK,
				 NETLINK_EXT_ACK, &one, sizeof(one));
		if (ret < 0)
			flog_err(EC_ZEBRA_NETLINK_EXT_ACK_FAILED,
				 "Registration for extended generic netlink cmd ACK failed: %d %s",
				 errno, safe_strerror(errno));
	}

	/* Enable capped ACK to reduce ACK payload size (Linux 4.2+) */
	{
		one = 1;

		ret = setsockopt(zns->netlink_dplane_out.sock, SOL_NETLINK, NETLINK_CAP_ACK, &one,
				 sizeof(one));
		if (ret < 0)
			zlog_notice(
				"Registration for reduced ACK packet size failed, probably running an early kernel");
	}
#endif /* SOL_NETLINK */

	/* ----------------------------------------------------------------
	 * Set all sockets to non-blocking mode for event loop integration.
	 * ----------------------------------------------------------------
	 */
	netlink_set_nonblock(&zns->netlink_cmd);
	netlink_set_nonblock(&zns->netlink_dplane_out);
	netlink_set_nonblock(&zns->netlink_dplane_read);
	netlink_set_nonblock(&zns->netlink_dplane_in);

	if (zns->ge_netlink_cmd.sock >= 0)
		netlink_set_nonblock(&zns->ge_netlink_cmd);

	/* ----------------------------------------------------------------
	 * Configure receive buffer sizes if specified via CLI.
	 * Larger buffers prevent message loss during high-volume bursts.
	 * ----------------------------------------------------------------
	 */
	if (rcvbufsize) {
		netlink_recvbuf(&zns->netlink_cmd, rcvbufsize);
		netlink_recvbuf(&zns->netlink_dplane_out, rcvbufsize);
		netlink_recvbuf(&zns->netlink_dplane_read, rcvbufsize);
		netlink_recvbuf(&zns->netlink_dplane_in, rcvbufsize);

		if (zns->ge_netlink_cmd.sock >= 0)
			netlink_recvbuf(&zns->ge_netlink_cmd, rcvbufsize);
	}

	/* ----------------------------------------------------------------
	 * Install a BPF filter on the inbound socket to suppress self-generated
	 * echo messages. Allows through: RTM_NEWADDR, RTM_DELADDR,
	 * RTM_NEWNETCONF, RTM_DELNETCONF (these must be processed
	 * regardless of origin to keep state in sync).
	 * ----------------------------------------------------------------
	 */
	netlink_install_filter(zns->netlink_dplane_in.sock,
			       zns->netlink_cmd.snl.nl_pid,
			       zns->netlink_dplane_out.snl.nl_pid);

	/* Initialize route and generic netlink subsystems */
	rt_netlink_init();
	ge_netlink_init(zns);
	netlink_neigh_mark_ask(zns);
}

/* Helper to clean up an nlsock */
static void kernel_nlsock_fini(struct nlsock *nls)
{
	if (nls && nls->sock >= 0) {
		kernel_netlink_nlsock_remove(nls);
		close(nls->sock);
		nls->sock = -1;
		XFREE(MTYPE_NL_BUF, nls->buf);
		nls->buflen = 0;
	}
}

void kernel_terminate(struct zebra_ns *zns, bool complete)
{
	kernel_nlsock_fini(&zns->netlink_cmd);

	kernel_nlsock_fini(&zns->netlink_dplane_in);

	kernel_nlsock_fini(&zns->ge_netlink_cmd);

	/* During zebra shutdown, we need to leave the dataplane socket
	 * around until all work is done.
	 */
	if (complete) {
		kernel_nlsock_fini(&zns->netlink_dplane_out);
		kernel_nlsock_fini(&zns->netlink_dplane_read);
	}
}

/*
 * Global init for platform-/OS-specific things
 */
void kernel_router_init(void)
{
	/* Init nlsock hash and lock */
	pthread_mutex_init(&nlsock_mutex, NULL);
	nlsock_hash = hash_create_size(8, kernel_netlink_nlsock_key,
				       kernel_netlink_nlsock_hash_equal,
				       "Netlink Socket Hash");
}

/*
 * Global deinit for platform-/OS-specific things
 */
void kernel_router_terminate(void)
{
	XFREE(MTYPE_NL_BUF, nl_batch_tx_buf);
	XFREE(MTYPE_NL_BUF, nl_batch_tx_msgs);
	nl_batch_tx_msgs_size = 0;

	pthread_mutex_destroy(&nlsock_mutex);

	hash_clean_and_free(&nlsock_hash, NULL);
}
