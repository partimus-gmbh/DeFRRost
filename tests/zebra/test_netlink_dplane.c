// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra's netlink requests through the production code, the startup reads
 * and the dplane pthread with its batches: the kernel is faked at
 * sendmsg(), recvmsg() and recv(). Checked: the sequence numbers the
 * messages carry, which context a reply belongs to, and the result each
 * context comes back with, and the link facts the parser gives a context.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <dlfcn.h>
#include <fcntl.h>
#include <sys/eventfd.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <net/if_arp.h>
#include <linux/if_bridge.h>
#include <linux/netconf.h>
#include <linux/nexthop.h>
#include <linux/genetlink.h>
#include <linux/if_link.h>
/* netinet/ip.h has struct iphdr already, as in zebra/if_netlink.c */
#define _LINUX_IP_H
#include <linux/if_tunnel.h>
#include <linux/if_ether.h>
#include <linux/pkt_cls.h>
#include <linux/pkt_sched.h>
#include <linux/rtnetlink.h>
#include <linux/seg6_genl.h>

#include "lib/darr.h"
#include "lib/frr_pthread.h"
#include "lib/frrevent.h"
#include "lib/if.h"
#include "lib/netlink_parser.h"
#include "lib/privs.h"
#include "lib/tc.h"

#include "zebra/ge_netlink.h"
#include "zebra/if_netlink.h"
#include "zebra/interface.h"
#include "zebra/kernel_netlink.h"
#include "zebra/netconf_netlink.h"
#include "zebra/rt.h"
#include "zebra/rt_netlink.h"
#include "zebra/rule_netlink.h"
#include "zebra/tc_netlink.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_evpn_adapter.h"
#include "zebra/zebra_evpn_device.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_ns.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_tc.h"
#include "zebra/zserv.h"

#include "tests/helpers/c/fork_alone.h"

/* what zebra/main.c has for the rest of zebra */
struct zebra_privs_t zserv_privs;
uint32_t rt_table_main_id = RT_TABLE_MAIN;
uint32_t rcvbufsize = 128 * 1024;

void zebra_main_router_started(void)
{
}

void zebra_finalize(struct event *event)
{
	_exit(1);
}

/*
 * The fake kernel. A socket's sent messages are logged, the responder
 * queues the replies as datagrams for recvmsg().
 */
#define FK_DGRAMS 128
#define FK_LOG	  1024

struct fk_msg {
	uint16_t type;
	uint16_t flags;
	uint32_t seq;
	uint32_t len;
	uint32_t handle; /* a TC filter's */
	int send;	 /* the sendmsg() it went out with */
};

struct fake_sock {
	struct nlsock *nl;
	char dgram[FK_DGRAMS][4096];
	size_t dlen[FK_DGRAMS];
	/* its end is cut off */
	bool cut[FK_DGRAMS];
	int head, tail;
	struct fk_msg log[FK_LOG];
	int nlog;
	int sends;
	/* the dump whose NLMSG_DONE is still to be read, 0: none */
	uint32_t dump_seq;
};

/*
 * The kernel's events on FK_IN beside its ring: how many wait, each a
 * datagram of a type zebra has no use for. EVENTS_ENDLESS: a sender that
 * never stops. The numbers count from 1 at the first event read since
 * events_set(), 0: none.
 */
#define EVENTS_ENDLESS -1
/* the most datagrams of one reading */
#define EVENTS_MAX 1000

static struct {
	int waiting;
	int per_write; /* what each message sent on FK_OUT brings */
	int fail_at;   /* in place of this event the socket has an error */
	int cut_at;    /* this event has bytes behind its message */
	int taken;
	int run, run_max;      /* taken since the last write, the most between two */
	int waiting_at_write;  /* the most that waited when a write went out */
	int waiting_at_answer; /* the most that waited when an answer was handed on */
} events;

enum { FK_OUT, FK_CMD, FK_GE, FK_IN, FK_READ, FK_N };

static struct fake_sock fk[FK_N];
static pthread_mutex_t fk_mtx = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t fk_cond = PTHREAD_COND_INITIALIZER;
static bool fk_gate_closed, fk_at_gate;
/* how long gate_hold() waits before it looks for the dplane pthread at the gate */
static useconds_t gate_delay;

/* the datagrams sent since zebra last got an answer, and the most of them */
static int unanswered, unanswered_max;

#define SEG6_ID	   30
#define ETHTOOL_ID 31
#define GATE	   99 /* a TC filter handle: its sendmsg() waits for the gate */

/* a message in the rest bytes left of a datagram, whose last one may lack its padding */
#define FK_MSG_OK(h, rest) ((rest) > 0 && NLMSG_OK(h, (unsigned int)(rest)))

/* the test's kernel for a message sent on f, under fk_mtx */
static void (*fk_respond)(struct fake_sock *f, const struct nlmsghdr *h);
/* a datagram was taken off f, under fk_mtx, NULL: nothing to do */
static void (*fk_took)(struct fake_sock *f);
/* a datagram with a message it matches is not sent: fk_errno, NULL: none */
static bool (*fk_send_fails)(const struct nlmsghdr *h);
/*
 * The socket's pending error, as after an overrun: the size probe
 * (recv(MSG_PEEK)) or the recvmsg() with this number since fk_clear()
 * fails with fk_errno and takes no datagram, 0: none. fk_peek_fails,
 * fk_recvmsg_fails: every size probe, every recvmsg() does.
 */
static int fk_peek_fail_at, fk_recvmsg_fail_at;
static int fk_peeks, fk_recvmsgs;
static bool fk_peek_fails, fk_recvmsg_fails;
/* the most bytes a socket can hold for zebra, 0: what the system says */
static uint32_t fk_rcvbuf;
/* the question for that size fails */
static bool fk_rcvbuf_fails;
/* the errno of a send, a probe or a receive made to fail: ENOBUFS from fk_clear() on */
static int fk_errno = ENOBUFS;

/*
 * The monotonic clock as zebra reads it: held at clock_usec, which only the
 * fake kernel and the scenario move, or the system's.
 */
static pthread_mutex_t clock_mtx = PTHREAD_MUTEX_INITIALIZER;
static bool clock_held;
static int64_t clock_usec;

/*
 * What withdrawn_late is for has gone while the batch with it is under way: once
 * the kernel is said to have the message in front of it, that of late_behind
 */
static struct zreq_track *late_behind, *withdrawn_late;

static void withdraw_late(void)
{
	if (late_behind && withdrawn_late && zreq_track_look(late_behind).place == ZREQ_SENT)
		zreq_track_withdraw(&withdrawn_late);
}

int clock_gettime(clockid_t id, struct timespec *ts)
{
	int64_t usec;
	bool held;

	withdraw_late();

	pthread_mutex_lock(&clock_mtx);
	held = clock_held;
	usec = clock_usec;
	pthread_mutex_unlock(&clock_mtx);
	if (id != CLOCK_MONOTONIC || !held)
		return syscall(SYS_clock_gettime, id, ts);
	ts->tv_sec = usec / 1000000;
	ts->tv_nsec = usec % 1000000 * 1000;
	return 0;
}

/* Move the held clock on. The time it has now. */
static int64_t clock_move(int64_t usec)
{
	int64_t now;

	pthread_mutex_lock(&clock_mtx);
	clock_usec += usec;
	now = clock_usec;
	pthread_mutex_unlock(&clock_mtx);
	return now;
}

static void clock_hold(void)
{
	struct timeval now;

	monotime(&now);
	pthread_mutex_lock(&clock_mtx);
	clock_usec = now.tv_sec * 1000000LL + now.tv_usec;
	clock_held = true;
	pthread_mutex_unlock(&clock_mtx);
}

static void clock_release(void)
{
	pthread_mutex_lock(&clock_mtx);
	clock_held = false;
	pthread_mutex_unlock(&clock_mtx);
}

static struct fake_sock *fk_of(int fd)
{
	for (int i = 0; i < FK_N; i++)
		if (fk[i].nl && fk[i].nl->sock == fd)
			return &fk[i];
	return NULL;
}

/* Queue a reply datagram of one message. */
static void fk_reply(struct fake_sock *f, uint16_t type, uint16_t flags, uint32_t seq,
		     const void *data, size_t len)
{
	struct nlmsghdr *h = (struct nlmsghdr *)f->dgram[f->tail];

	assert((f->tail + 1) % FK_DGRAMS != f->head);
	memset(h, 0, NLMSG_SPACE(len));
	h->nlmsg_len = NLMSG_LENGTH(len);
	h->nlmsg_type = type;
	h->nlmsg_flags = flags;
	h->nlmsg_seq = seq;
	if (len)
		memcpy(NLMSG_DATA(h), data, len);
	f->dlen[f->tail] = NLMSG_SPACE(len);
	f->cut[f->tail] = false;
	f->tail = (f->tail + 1) % FK_DGRAMS;
}

/* The datagram queued last comes without its end. */
static void fk_cut(struct fake_sock *f)
{
	int last = (f->tail + FK_DGRAMS - 1) % FK_DGRAMS;

	f->dlen[last] = NLMSG_HDRLEN;
	f->cut[last] = true;
}

static void fk_done(struct fake_sock *f, uint32_t seq, uint16_t flags)
{
	int err = 0;

	fk_reply(f, NLMSG_DONE, NLM_F_MULTI | flags, seq, &err, sizeof(err));
	f->dump_seq = seq;
}

/* A dump that ends with an error, as a VXLAN device without a VNI filter. */
static void fk_done_err(struct fake_sock *f, uint32_t seq, int err)
{
	fk_reply(f, NLMSG_DONE, NLM_F_MULTI, seq, &err, sizeof(err));
}

/* A link of the dump seq: RTM_NEWLINK with a name and an MTU. */
static void fk_link(struct fake_sock *f, uint32_t seq, int ifindex)
{
	struct {
		struct ifinfomsg ifi;
		char attrs[64];
	} m = { .ifi = { .ifi_family = AF_UNSPEC, .ifi_index = ifindex } };
	struct rtattr *a = (struct rtattr *)m.attrs;
	uint32_t mtu = 1500;
	char name[8];
	size_t nlen;

	nlen = snprintfrr(name, sizeof(name), "eth%d", ifindex) + 1;
	a->rta_type = IFLA_IFNAME;
	a->rta_len = RTA_LENGTH(nlen);
	memcpy(RTA_DATA(a), name, nlen);
	a = (struct rtattr *)((char *)a + RTA_ALIGN(a->rta_len));
	a->rta_type = IFLA_MTU;
	a->rta_len = RTA_LENGTH(sizeof(mtu));
	memcpy(RTA_DATA(a), &mtu, sizeof(mtu));
	fk_reply(f, RTM_NEWLINK, NLM_F_MULTI, seq, &m,
		 sizeof(m.ifi) + RTA_ALIGN(RTA_LENGTH(nlen)) + RTA_LENGTH(sizeof(mtu)));
}

/* The kernel's NLMSG_ERROR for h, err 0: the ACK. */
static void fk_error(struct fake_sock *f, const struct nlmsghdr *h, uint32_t seq, int err)
{
	struct nlmsgerr e = { .error = err, .msg = *h };

	e.msg.nlmsg_seq = seq;
	fk_reply(f, NLMSG_ERROR, 0, seq, &e, sizeof(e));
}

static void fk_family(struct fake_sock *f, const struct nlmsghdr *h)
{
	const struct genlmsghdr *g = NLMSG_DATA(h);
	const struct rtattr *a = (const struct rtattr *)((const char *)g + GENL_HDRLEN);
	const char *name = RTA_DATA(a);
	struct {
		struct genlmsghdr g;
		char attrs[64];
	} r = {};
	struct rtattr *at = (struct rtattr *)r.attrs;
	uint16_t id = strcmp(name, "SEG6") ? ETHTOOL_ID : SEG6_ID;

	r.g.cmd = CTRL_CMD_NEWFAMILY;
	at->rta_type = CTRL_ATTR_FAMILY_ID;
	at->rta_len = RTA_LENGTH(sizeof(id));
	memcpy(RTA_DATA(at), &id, sizeof(id));
	at = (struct rtattr *)((char *)at + RTA_ALIGN(at->rta_len));
	at->rta_type = CTRL_ATTR_FAMILY_NAME;
	at->rta_len = RTA_LENGTH(strlen(name) + 1);
	memcpy(RTA_DATA(at), name, strlen(name) + 1);
	fk_reply(f, GENL_ID_CTRL, 0, h->nlmsg_seq, &r,
		 GENL_HDRLEN + RTA_ALIGN(RTA_LENGTH(sizeof(id))) + RTA_LENGTH(strlen(name) + 1));
}

/* A kernel that works: a dump's DONE, the ACK asked for, nothing else. */
static void fk_default(struct fake_sock *f, const struct nlmsghdr *h)
{
	if (h->nlmsg_type == GENL_ID_CTRL) {
		fk_family(f, h);
		return;
	}
	if ((h->nlmsg_flags & NLM_F_DUMP) == NLM_F_DUMP)
		fk_done(f, h->nlmsg_seq, 0);
	else if (h->nlmsg_flags & NLM_F_ACK)
		fk_error(f, h, h->nlmsg_seq, 0);
}

static uint32_t tc_handle(const struct nlmsghdr *h)
{
	if (h->nlmsg_type != RTM_NEWTFILTER && h->nlmsg_type != RTM_DELTFILTER)
		return 0;
	return ((const struct tcmsg *)NLMSG_DATA(h))->tcm_handle;
}

ssize_t sendmsg(int fd, const struct msghdr *msg, int flags)
{
	static ssize_t (*real)(int, const struct msghdr *, int);
	struct fake_sock *f = fk_of(fd);
	char buf[65536];
	size_t len = 0;
	struct nlmsghdr *h;
	int rest;

	if (!f) {
		if (!real)
			real = dlsym(RTLD_NEXT, "sendmsg");
		return real(fd, msg, flags);
	}
	for (size_t i = 0; i < msg->msg_iovlen; i++) {
		assert(len + msg->msg_iov[i].iov_len <= sizeof(buf));
		memcpy(buf + len, msg->msg_iov[i].iov_base, msg->msg_iov[i].iov_len);
		len += msg->msg_iov[i].iov_len;
	}

	pthread_mutex_lock(&fk_mtx);
	rest = len;
	for (h = (struct nlmsghdr *)buf; FK_MSG_OK(h, rest); h = NLMSG_NEXT(h, rest))
		if (fk_send_fails && fk_send_fails(h)) {
			pthread_mutex_unlock(&fk_mtx);
			errno = fk_errno;
			return -1;
		}
	rest = len;
	for (h = (struct nlmsghdr *)buf; FK_MSG_OK(h, rest); h = NLMSG_NEXT(h, rest))
		if (tc_handle(h) == GATE)
			while (fk_gate_closed) {
				fk_at_gate = true;
				pthread_cond_broadcast(&fk_cond);
				pthread_cond_wait(&fk_cond, &fk_mtx);
			}
	f->sends++;
	unanswered++;
	if (f == &fk[FK_OUT]) {
		if (events.run > events.run_max)
			events.run_max = events.run;
		events.run = 0;
		if (events.waiting > events.waiting_at_write)
			events.waiting_at_write = events.waiting;
	}
	rest = len;
	for (h = (struct nlmsghdr *)buf; FK_MSG_OK(h, rest); h = NLMSG_NEXT(h, rest)) {
		assert(f->nlog < FK_LOG);
		f->log[f->nlog++] = (struct fk_msg){ h->nlmsg_type, h->nlmsg_flags, h->nlmsg_seq,
						     h->nlmsg_len,  tc_handle(h),   f->sends };
		fk_respond(f, h);
		if (f == &fk[FK_OUT] && events.waiting != EVENTS_ENDLESS)
			events.waiting += events.per_write;
	}
	pthread_cond_broadcast(&fk_cond);
	pthread_mutex_unlock(&fk_mtx);
	return len;
}

/* The next event of the kernel, as fk_take(). */
static ssize_t events_take(void *buf, size_t len, bool peek)
{
	struct {
		struct nlmsghdr h;
		char rest[4];
	} d = {};
	int number = events.taken + 1;

	if (!events.waiting) {
		errno = EAGAIN;
		return -1;
	}
	if (number == events.fail_at) {
		errno = ENOBUFS;
		return -1;
	}
	d.h.nlmsg_type = RTM_NEWADDRLABEL;
	d.h.nlmsg_len = sizeof(d.h);
	if (buf)
		memcpy(buf, &d, sizeof(d) < len ? sizeof(d) : len);
	if (!peek) {
		events.taken = number;
		if (events.waiting != EVENTS_ENDLESS)
			events.waiting--;
		events.run++;
		pthread_cond_broadcast(&fk_cond);
	}
	return number == events.cut_at ? sizeof(d) : sizeof(d.h);
}

/* The next reply datagram of f: its length, -1 and EAGAIN if none. */
static ssize_t fk_take(struct fake_sock *f, void *buf, size_t len, bool peek)
{
	size_t n;

	if (f->head == f->tail && f == &fk[FK_IN])
		return events_take(buf, len, peek);
	if (f->head == f->tail) {
		errno = EAGAIN;
		return -1;
	}
	n = f->dlen[f->head];
	if (buf)
		memcpy(buf, f->dgram[f->head], n < len ? n : len);
	if (!peek) {
		const struct nlmsghdr *h = (const struct nlmsghdr *)f->dgram[f->head];

		if (h->nlmsg_type == NLMSG_DONE && h->nlmsg_seq == f->dump_seq)
			f->dump_seq = 0;
		f->head = (f->head + 1) % FK_DGRAMS;
		if (fk_took)
			fk_took(f);
	}
	return n;
}

ssize_t recvmsg(int fd, struct msghdr *msg, int flags)
{
	static ssize_t (*real)(int, struct msghdr *, int);
	struct fake_sock *f = fk_of(fd);
	struct sockaddr_nl *snl = msg->msg_name;
	bool cut;
	ssize_t n;

	if (!f) {
		if (!real)
			real = dlsym(RTLD_NEXT, "recvmsg");
		return real(fd, msg, flags);
	}
	pthread_mutex_lock(&fk_mtx);
	if (fk_recvmsg_fails || ++fk_recvmsgs == fk_recvmsg_fail_at) {
		pthread_mutex_unlock(&fk_mtx);
		errno = fk_errno;
		return -1;
	}
	cut = f->head != f->tail && f->cut[f->head];
	n = fk_take(f, msg->msg_iov[0].iov_base, msg->msg_iov[0].iov_len, flags & MSG_PEEK);
	pthread_mutex_unlock(&fk_mtx);
	if (n >= 0) {
		memset(snl, 0, sizeof(*snl));
		snl->nl_family = AF_NETLINK;
		msg->msg_namelen = sizeof(*snl);
		msg->msg_flags = cut ? MSG_TRUNC : 0;
	}
	return n;
}

int getsockopt(int fd, int level, int name, void *value, socklen_t *len)
{
	static int (*real)(int, int, int, void *, socklen_t *);

	if (fk_rcvbuf_fails && fk_of(fd) && level == SOL_SOCKET && name == SO_RCVBUF) {
		errno = ENOBUFS;
		return -1;
	}
	if (fk_rcvbuf && fk_of(fd) && level == SOL_SOCKET && name == SO_RCVBUF) {
		memcpy(value, &fk_rcvbuf, sizeof(fk_rcvbuf));
		*len = sizeof(fk_rcvbuf);
		return 0;
	}
	if (!real)
		real = dlsym(RTLD_NEXT, "getsockopt");
	return real(fd, level, name, value, len);
}

ssize_t recv(int fd, void *buf, size_t len, int flags)
{
	static ssize_t (*real)(int, void *, size_t, int);
	struct fake_sock *f = fk_of(fd);
	ssize_t n;

	if (!f) {
		if (!real)
			real = dlsym(RTLD_NEXT, "recv");
		return real(fd, buf, len, flags);
	}
	pthread_mutex_lock(&fk_mtx);
	if ((flags & MSG_PEEK) && (fk_peek_fails || ++fk_peeks == fk_peek_fail_at)) {
		pthread_mutex_unlock(&fk_mtx);
		errno = fk_errno;
		return -1;
	}
	n = fk_take(f, buf, len, flags & MSG_PEEK);
	pthread_mutex_unlock(&fk_mtx);
	return n;
}

static void fk_setup(int i, struct nlsock *nl, const char *name, int proto, bool ctx_seq)
{
	/* a descriptor of its own that is never readable (the event socket is polled) */
	nl->sock = eventfd(0, 0);
	assert(nl->sock >= 0);
	strlcpy(nl->name, name, sizeof(nl->name));
	nl->proto = proto;
	nl->snl.nl_family = AF_NETLINK;
	nl->snl.nl_pid = 4242 + i;
	nl->buflen = 65536;
	nl->buf = calloc(1, nl->buflen);
	nl->ctx_seq = ctx_seq;
	fk[i].nl = nl;
	kernel_netlink_nlsock_insert(nl);
}

/* Forget what was sent and queued on every socket. */
static void fk_clear(void (*respond)(struct fake_sock *f, const struct nlmsghdr *h))
{
	pthread_mutex_lock(&fk_mtx);
	for (int i = 0; i < FK_N; i++) {
		fk[i].nlog = 0;
		fk[i].head = fk[i].tail = 0;
		fk[i].sends = 0;
		fk[i].dump_seq = 0;
	}
	fk_respond = respond;
	fk_took = NULL;
	fk_send_fails = NULL;
	fk_peek_fail_at = fk_recvmsg_fail_at = 0;
	fk_peeks = fk_recvmsgs = 0;
	fk_peek_fails = fk_recvmsg_fails = false;
	fk_errno = ENOBUFS;
	memset(&events, 0, sizeof(events));
	pthread_mutex_unlock(&fk_mtx);
}

/* The dplane's results: every context the dplane hands back to zebra. */
static struct dplane_ctx_list_head results;
static int nresults;
static pthread_mutex_t res_mtx = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t res_cond = PTHREAD_COND_INITIALIZER;

static int results_cb(struct dplane_ctx_list_head *q)
{
	struct zebra_dplane_ctx *ctx;

	pthread_mutex_lock(&fk_mtx);
	if (dplane_ctx_get_head(q)) {
		events.waiting_at_answer = MAX(events.waiting_at_answer, events.waiting);
		unanswered_max = MAX(unanswered_max, unanswered);
		unanswered = 0;
	}
	pthread_mutex_unlock(&fk_mtx);
	pthread_mutex_lock(&res_mtx);
	while ((ctx = dplane_ctx_dequeue(q))) {
		dplane_ctx_enqueue_tail(&results, ctx);
		nresults++;
	}
	pthread_cond_broadcast(&res_cond);
	pthread_mutex_unlock(&res_mtx);
	return 0;
}

/* Wait for n results, put them into ctxs in their order. */
static void take_results(struct zebra_dplane_ctx **ctxs, int n)
{
	struct timespec until;

	clock_gettime(CLOCK_REALTIME, &until);
	until.tv_sec += 10;
	pthread_mutex_lock(&res_mtx);
	while (nresults < n)
		assert(pthread_cond_timedwait(&res_cond, &res_mtx, &until) == 0);
	assert(nresults == n);
	for (int i = 0; i < n; i++)
		ctxs[i] = dplane_ctx_dequeue(&results);
	nresults = 0;
	pthread_mutex_unlock(&res_mtx);
}

static void pump_stop(struct event *event)
{
	bool *stop = EVENT_ARG(event);

	*stop = true;
}

/*
 * Run the main pthread's events, which the test otherwise does not, until
 * n results are in or 10 s passed: the dplane asks for a failed read
 * again from there.
 */
static void pump_main_until(int n)
{
	struct event *deadline = NULL;
	bool stop = false;
	struct event ev;

	event_add_timer(zrouter.master, pump_stop, &stop, 10, &deadline);
	while (!stop) {
		int have;

		pthread_mutex_lock(&res_mtx);
		have = nresults;
		pthread_mutex_unlock(&res_mtx);
		if (have >= n)
			break;
		if (event_fetch(zrouter.master, &ev))
			event_call(&ev);
	}
	event_cancel(&deadline);
}

static void free_results(struct zebra_dplane_ctx **ctxs, int n)
{
	for (int i = 0; i < n; i++)
		dplane_ctx_fini(&ctxs[i]);
}

static struct zebra_tc_filter filter(uint32_t handle)
{
	struct zebra_tc_filter f = {};

	f.filter.ifindex = 5;
	f.filter.handle = handle;
	f.filter.priority = 1;
	f.filter.protocol = ETH_P_IP;
	f.filter.kind = TC_FILTER_U32;
	return f;
}

/*
 * Close the gate and send the gate filter: back once the dplane pthread
 * waits at the gate in that filter's sendmsg(), so that what is queued
 * until gate_open() goes out as one batch after it. The gate is armed
 * before the filter is sent, the dplane pthread may be there first.
 */
static void gate_hold(void)
{
	struct zebra_tc_filter g = filter(GATE);
	struct timespec until;

	pthread_mutex_lock(&fk_mtx);
	fk_gate_closed = true;
	fk_at_gate = false;
	pthread_mutex_unlock(&fk_mtx);
	dplane_tc_filter_add(&g);
	if (gate_delay)
		usleep(gate_delay);
	clock_gettime(CLOCK_REALTIME, &until);
	until.tv_sec += 10;
	pthread_mutex_lock(&fk_mtx);
	while (!fk_at_gate)
		assert(pthread_cond_timedwait(&fk_cond, &fk_mtx, &until) == 0);
	pthread_mutex_unlock(&fk_mtx);
}

static void gate_open(void)
{
	pthread_mutex_lock(&fk_mtx);
	fk_gate_closed = false;
	pthread_cond_broadcast(&fk_cond);
	pthread_mutex_unlock(&fk_mtx);
}

static bool all_distinct(const struct fk_msg *log, int n)
{
	for (int i = 0; i < n; i++) {
		if (!log[i].seq)
			return false;
		for (int j = i + 1; j < n; j++)
			if (log[i].seq == log[j].seq)
				return false;
	}
	return true;
}

/*
 * The startup interface dump, then a TC filter update (two messages, DEL
 * and NEW) and another context: every message on netlink_dplane_out has
 * its own number.
 */
static void startup_then_contexts(void)
{
	struct zebra_ns *zns = zebra_ns_get();
	struct zebra_tc_filter u = filter(10), c = filter(11);
	struct zebra_dplane_ctx *r[2];

	fk_clear(fk_default);
	interface_lookup_netlink(zns);
	assert(fk[FK_OUT].nlog == 2);
	dplane_tc_filter_update(&u);
	dplane_tc_filter_add(&c);
	take_results(r, 2);

	assert(fk[FK_OUT].nlog == 5);
	assert(fk[FK_OUT].log[2].type == RTM_DELTFILTER && fk[FK_OUT].log[2].handle == 10);
	assert(fk[FK_OUT].log[3].type == RTM_NEWTFILTER && fk[FK_OUT].log[3].handle == 10);
	assert(fk[FK_OUT].log[4].handle == 11);
	assert(all_distinct(fk[FK_OUT].log, fk[FK_OUT].nlog));
	for (int i = 0; i < 2; i++)
		assert(dplane_ctx_get_status(r[i]) == ZEBRA_DPLANE_REQUEST_SUCCESS);
	free_results(r, 2);
}

/* the kernel answers filter 1 with a late DONE of the request before it, then EINVAL */
static void stale_then_einval(struct fake_sock *f, const struct nlmsghdr *h)
{
	if (tc_handle(h) == 1) {
		fk_done(f, h->nlmsg_seq - 1, 0);
		fk_error(f, h, h->nlmsg_seq, -EINVAL);
		return;
	}
	fk_default(f, h);
}

/*
 * One batch with filters 1 and 2: a late DONE of an earlier request, then
 * the EINVAL of filter 1. Filter 1 comes back once, failed with EINVAL,
 * filter 2 once, done. The gate holds the dplane pthread so that both go
 * out in one batch.
 */
static void stale_reply_in_batch(void)
{
	struct zebra_tc_filter a = filter(1), b = filter(2);
	struct zebra_dplane_ctx *r[3];

	fk_clear(stale_then_einval);
	gate_hold();
	dplane_tc_filter_add(&a);
	dplane_tc_filter_add(&b);
	gate_open();
	take_results(r, 3);

	assert(dplane_ctx_tc_filter_get_handle(r[0]) == GATE);
	assert(dplane_ctx_tc_filter_get_handle(r[1]) == 1);
	assert(dplane_ctx_get_status(r[1]) == ZEBRA_DPLANE_REQUEST_FAILURE);
	assert(dplane_ctx_get_errno(r[1]) == EINVAL);
	assert(dplane_ctx_tc_filter_get_handle(r[2]) == 2);
	assert(dplane_ctx_get_status(r[2]) == ZEBRA_DPLANE_REQUEST_SUCCESS);
	/* filters 1 and 2 went out together, after the gate */
	assert(fk[FK_OUT].nlog == 3 && fk[FK_OUT].log[1].send == fk[FK_OUT].log[2].send);
	free_results(r, 3);
}

enum srv6_answer { SRV6_ACK, SRV6_STALE_ACK, SRV6_EINVAL };
static enum srv6_answer srv6_answer;

static void srv6_kernel(struct fake_sock *f, const struct nlmsghdr *h)
{
	if (h->nlmsg_type != SEG6_ID) {
		fk_default(f, h);
		return;
	}
	switch (srv6_answer) {
	case SRV6_ACK:
		fk_error(f, h, h->nlmsg_seq, 0);
		break;
	case SRV6_STALE_ACK:
		fk_error(f, h, h->nlmsg_seq - 1, 0);
		break;
	case SRV6_EINVAL:
		fk_error(f, h, h->nlmsg_seq, -EINVAL);
		break;
	}
}

static uint16_t fail_type;
static bool fail_one_send(const struct nlmsghdr *h);

/* the kernel fails filter 3's message of type fail_type */
static void fail_one_half(struct fake_sock *f, const struct nlmsghdr *h)
{
	if (tc_handle(h) == 3 && h->nlmsg_type == fail_type) {
		fk_error(f, h, h->nlmsg_seq, -EEXIST);
		return;
	}
	fk_default(f, h);
}

/*
 * A batch buffer that holds the DEL of a TC filter update but not the NEW
 * after it: the batch goes out between the two. An error of either half
 * fails the update, which comes back once, and none if neither failed.
 */
static void flush_inside_update(void)
{
	struct zebra_tc_filter u = filter(3);
	uint16_t types[] = { RTM_DELTFILTER, RTM_NEWTFILTER, 0 };
	struct zebra_dplane_ctx *r[1];
	uint32_t del_len, new_len;

	/* the sizes of the two halves */
	fk_clear(fk_default);
	dplane_tc_filter_update(&u);
	take_results(r, 1);
	free_results(r, 1);
	del_len = NLMSG_ALIGN(fk[FK_OUT].log[0].len);
	new_len = NLMSG_ALIGN(fk[FK_OUT].log[1].len);
	assert(fk[FK_OUT].log[0].type == RTM_DELTFILTER &&
	       fk[FK_OUT].log[1].type == RTM_NEWTFILTER);
	netlink_set_batch_buffer_size(del_len + new_len - 4, del_len + new_len - 4, true);

	for (int i = 0; i < 3; i++) {
		fail_type = types[i];
		fk_clear(fail_one_half);
		dplane_tc_filter_update(&u);
		take_results(r, 1);
		assert(fk[FK_OUT].nlog == 2 && fk[FK_OUT].log[0].send != fk[FK_OUT].log[1].send);
		assert(fk[FK_OUT].log[0].seq != fk[FK_OUT].log[1].seq);
		if (fail_type) {
			assert(dplane_ctx_get_status(r[0]) == ZEBRA_DPLANE_REQUEST_FAILURE);
			assert(dplane_ctx_get_errno(r[0]) == EEXIST);
		} else
			assert(dplane_ctx_get_status(r[0]) == ZEBRA_DPLANE_REQUEST_SUCCESS);
		free_results(r, 1);
	}
	/* the send of either half fails instead */
	for (int i = 0; i < 2; i++) {
		fail_type = types[i];
		fk_clear(fk_default);
		fk_send_fails = fail_one_send;
		dplane_tc_filter_update(&u);
		take_results(r, 1);
		assert(dplane_ctx_tc_filter_get_handle(r[0]) == 3);
		assert(dplane_ctx_get_status(r[0]) == ZEBRA_DPLANE_REQUEST_FAILURE);
		assert(dplane_ctx_get_errno(r[0]) == ENOBUFS);
		free_results(r, 1);
	}
	netlink_set_batch_buffer_size(0, 0, false);
}

/* the send of the datagram with filter 4, or with filter 3's fail_type half, fails */
static bool fail_one_send(const struct nlmsghdr *h)
{
	return tc_handle(h) == 4 || (tc_handle(h) == 3 && h->nlmsg_type == fail_type);
}

/*
 * One batch with filter 4 and an SRv6 source address set, which sends no
 * message of the batch: the batch's send fails. Filter 4 fails with the
 * send's errno, the SRv6 set keeps its own result (done, its ACK came)
 * and its place after filter 4.
 */
static void send_failure_spares_others(void)
{
	struct zebra_tc_filter a = filter(4);
	struct in6_addr addr = { .s6_addr = { 0x20, 0x01, 0x0d, 0xb8, [15] = 4 } };
	struct zebra_dplane_ctx *r[3];

	fk_clear(srv6_kernel);
	srv6_answer = SRV6_ACK;
	assert(genl_resolve_family("SEG6") == 0);
	fk_send_fails = fail_one_send;
	gate_hold();
	dplane_tc_filter_add(&a);
	dplane_srv6_encap_srcaddr_set(&addr);
	gate_open();
	take_results(r, 3);

	assert(dplane_ctx_tc_filter_get_handle(r[0]) == GATE);
	assert(dplane_ctx_get_status(r[0]) == ZEBRA_DPLANE_REQUEST_SUCCESS);
	assert(dplane_ctx_get_op(r[1]) == DPLANE_OP_TC_FILTER_ADD);
	assert(dplane_ctx_tc_filter_get_handle(r[1]) == 4);
	assert(dplane_ctx_get_status(r[1]) == ZEBRA_DPLANE_REQUEST_FAILURE);
	assert(dplane_ctx_get_errno(r[1]) == ENOBUFS);
	assert(dplane_ctx_get_op(r[2]) == DPLANE_OP_SRV6_ENCAP_SRCADDR_SET);
	assert(dplane_ctx_get_status(r[2]) == ZEBRA_DPLANE_REQUEST_SUCCESS);
	free_results(r, 3);
}

/*
 * The gate scenarios with the dplane pthread at the gate before the test
 * looks for it there.
 */
static void gate_reached_first(void)
{
	gate_delay = 200 * 1000;
	stale_reply_in_batch();
	send_failure_spares_others();
	gate_delay = 0;
}

static int getlinks;

static bool is_link_dump(const struct nlmsghdr *h)
{
	return h->nlmsg_type == RTM_GETLINK &&
	       ((const struct ifinfomsg *)NLMSG_DATA(h))->ifi_family == AF_PACKET;
}

/*
 * The links change under the first dump: links 7 and 8, then the kernel
 * interrupts it. The next one has links 8 and 9.
 */
static void links_changed_under_dump(struct fake_sock *f, const struct nlmsghdr *h)
{
	if (!is_link_dump(h)) {
		fk_default(f, h);
		return;
	}
	if (getlinks++ == 0) {
		fk_link(f, h->nlmsg_seq, 7);
		fk_link(f, h->nlmsg_seq, 8);
		fk_done(f, h->nlmsg_seq, NLM_F_DUMP_INTR);
	} else {
		fk_link(f, h->nlmsg_seq, 8);
		fk_link(f, h->nlmsg_seq, 9);
		fk_done(f, h->nlmsg_seq, 0);
	}
}

static void links_interrupted_always(struct fake_sock *f, const struct nlmsghdr *h)
{
	if (is_link_dump(h)) {
		fk_link(f, h->nlmsg_seq, 7);
		fk_done(f, h->nlmsg_seq, NLM_F_DUMP_INTR);
		return;
	}
	fk_default(f, h);
}

static int link_sends_to_fail;

static bool fail_link_sends(const struct nlmsghdr *h)
{
	return is_link_dump(h) && link_sends_to_fail-- > 0;
}

static void no_link_is_sent(void)
{
	link_sends_to_fail = INT_MAX;
	fk_send_fails = fail_link_sends;
}

static int count_type(const struct fake_sock *f, uint16_t type)
{
	int n = 0;

	for (int i = 0; i < f->nlog; i++)
		n += f->log[i].type == type;
	return n;
}

/* Requests of rows: a whole table's have a socket of their own */
static int neigh_reads(void)
{
	return count_type(&fk[FK_OUT], RTM_GETNEIGH) + count_type(&fk[FK_READ], RTM_GETNEIGH);
}

/*
 * Run startup's read in a child, against kernel with the failures arm
 * sets (NULL: none): true if zebra stopped in it (exit 1).
 */
static bool stops_zebra(void (*kernel)(struct fake_sock *f, const struct nlmsghdr *h),
			void (*arm)(void), void (*read)(struct zebra_ns *zns))
{
	int status;
	pid_t pid;

	fflush(NULL);
	pid = fork_beside(dplane_get_thread_master(), 0);
	assert(pid >= 0);
	if (pid == 0) {
		fk_clear(kernel);
		if (arm)
			arm();
		read(zebra_ns_get());
		_exit(0); /* startup went on */
	}
	assert(waitpid(pid, &status, 0) == pid);
	assert(WIFEXITED(status));
	return WEXITSTATUS(status) == 1;
}

/*
 * The same for a read of the dplane pthread, which a forked child lacks:
 * a new process runs the scenario child (see main()), true if zebra
 * stopped in it (exit 1).
 */
static bool stops_zebra_process(const char *child)
{
	int status;
	pid_t pid;

	fflush(NULL);
	pid = fork();
	assert(pid >= 0);
	if (pid == 0) {
		execl("/proc/self/exe", "test_netlink_dplane", child, (char *)NULL);
		_exit(2);
	}
	assert(waitpid(pid, &status, 0) == pid);
	assert(WIFEXITED(status));
	return WEXITSTATUS(status) == 1;
}

/*
 * The startup interface read through its entry point, interface_list().
 * A link dump the kernel interrupted is read again, and zebra takes the
 * links of the complete read only, each once: none of the interrupted
 * one. Startup moves on once, after the complete read. A dump the kernel
 * keeps interrupting stops zebra (in a child, it exits), and startup does
 * not move on.
 */
static void startup_interrupted(void)
{
	struct zebra_dplane_ctx *r[3];

	getlinks = 0;
	fk_clear(links_changed_under_dump);
	interface_list(zebra_ns_get());
	take_results(r, 3);
	assert(dplane_ctx_get_op(r[0]) == DPLANE_OP_INTF_INSTALL);
	assert(dplane_ctx_get_ifindex(r[0]) == 8);
	assert(dplane_ctx_get_op(r[1]) == DPLANE_OP_INTF_INSTALL);
	assert(dplane_ctx_get_ifindex(r[1]) == 9);
	assert(dplane_ctx_get_op(r[2]) == DPLANE_OP_STARTUP_STAGE);
	assert(dplane_ctx_get_startup_spot(r[2]) == ZEBRA_DPLANE_INTERFACES_READ);
	free_results(r, 3);
	/* the links twice (the first interrupted), the bridges once */
	assert(count_type(&fk[FK_OUT], RTM_GETLINK) == 3 && getlinks == 2);
	assert(all_distinct(fk[FK_OUT].log, fk[FK_OUT].nlog));

	assert(stops_zebra(links_interrupted_always, NULL, interface_list));
}

/*
 * A request of the startup interface read that could not be sent: the
 * table is asked for again, and startup moves on once the links and the
 * bridges are read. A request that can never be sent stops zebra, startup
 * does not move on without the links.
 */
static void startup_send_fails(void)
{
	struct zebra_dplane_ctx *r[1];

	fk_clear(fk_default);
	link_sends_to_fail = 1;
	fk_send_fails = fail_link_sends;
	interface_list(zebra_ns_get());
	take_results(r, 1);
	assert(dplane_ctx_get_op(r[0]) == DPLANE_OP_STARTUP_STAGE);
	assert(dplane_ctx_get_startup_spot(r[0]) == ZEBRA_DPLANE_INTERFACES_READ);
	free_results(r, 1);
	/* the links and the bridges, both sent */
	assert(count_type(&fk[FK_OUT], RTM_GETLINK) == 2);

	assert(stops_zebra(fk_default, no_link_is_sent, interface_list));
}

/*
 * The links: 7 and 8 at first, 8 and 9 from then on. As the kernel, it
 * runs one dump on a socket: a request while the last dump is not read to
 * its end is refused, EBUSY.
 */
static void links_then_others(struct fake_sock *f, const struct nlmsghdr *h)
{
	if (!is_link_dump(h)) {
		fk_default(f, h);
		return;
	}
	if (f->dump_seq) {
		fk_error(f, h, h->nlmsg_seq, -EBUSY);
		return;
	}
	fk_link(f, h->nlmsg_seq, getlinks++ == 0 ? 7 : 8);
	fk_link(f, h->nlmsg_seq, getlinks == 1 ? 8 : 9);
	fk_done(f, h->nlmsg_seq, 0);
}

static void every_recvmsg_fails(void)
{
	fk_recvmsg_fails = true;
}

/*
 * The socket reports an error while the links are read, after the first
 * link: ENOBUFS, the kernel dropped part of the dump. Whether the size
 * probe or the receive gets the error, what was read of that dump does not
 * count and what is left of it is taken off the socket before the links
 * are asked for again, so the kernel does not refuse the request: zebra
 * takes the links of that read, each once, and startup moves on once. A
 * socket that fails every read stops zebra.
 */
static void table_read_overrun(bool probe)
{
	struct zebra_dplane_ctx *r[3];

	getlinks = 0;
	fk_clear(links_then_others);
	if (probe)
		fk_peek_fail_at = 2;
	else
		fk_recvmsg_fail_at = 2;
	interface_list(zebra_ns_get());
	take_results(r, 3);
	assert(dplane_ctx_get_op(r[0]) == DPLANE_OP_INTF_INSTALL);
	assert(dplane_ctx_get_ifindex(r[0]) == 8);
	assert(dplane_ctx_get_op(r[1]) == DPLANE_OP_INTF_INSTALL);
	assert(dplane_ctx_get_ifindex(r[1]) == 9);
	assert(dplane_ctx_get_op(r[2]) == DPLANE_OP_STARTUP_STAGE);
	assert(dplane_ctx_get_startup_spot(r[2]) == ZEBRA_DPLANE_INTERFACES_READ);
	free_results(r, 3);
	/* the links twice and none refused, the bridges once, each with its own number */
	assert(count_type(&fk[FK_OUT], RTM_GETLINK) == 3 && getlinks == 2);
	assert(all_distinct(fk[FK_OUT].log, fk[FK_OUT].nlog));
}

/* the socket has an error pending: the first size probe gets it */
static void socket_error_pending(void)
{
	fk_peek_fail_at = 1;
}

/* the same, with the errno of a datagram that does not fit */
static void event_datagram_cut(void)
{
	fk_peek_fail_at = 1;
	fk_errno = EMSGSIZE;
}

static void read_events(struct zebra_ns *zns)
{
	struct zebra_dplane_info info = { .sock = zns->netlink_dplane_in.sock };

	kernel_dplane_read(&info);
}

/*
 * The socket of the kernel's events: with nothing to read zebra goes on,
 * after an error of the socket (events were dropped) it stops, it cannot
 * ask for them again.
 */
static void events_lost(void)
{
	fk_clear(fk_default);
	read_events(zebra_ns_get());
	assert(stops_zebra(fk_default, socket_error_pending, read_events));
	/* a datagram that could not be received is a lost event like any other */
	assert(stops_zebra(fk_default, event_datagram_cut, read_events));
}

/* n events wait, one of them with bytes behind its message (0: none) */
static void events_set(int n, int cut_at)
{
	fk_clear(fk_default);
	pthread_mutex_lock(&fk_mtx);
	events.waiting = n;
	events.cut_at = cut_at;
	pthread_mutex_unlock(&fk_mtx);
}

/*
 * One reading of the kernel's events ends when none waits, or at its
 * bound, and says which. An event zebra cannot read does not end it.
 */
static void events_read_until_empty(void)
{
	struct zebra_dplane_info info = { .sock = zebra_ns_get()->netlink_dplane_in.sock };

	events_set(0, 0);
	assert(kernel_dplane_read(&info) == 0 && events.taken == 0);
	events_set(300, 0);
	assert(kernel_dplane_read(&info) == 0 && events.taken == 300);
	events_set(300, 7);
	assert(kernel_dplane_read(&info) == 0 && events.taken == 300);
	events_set(EVENTS_MAX + 5, 0);
	assert(kernel_dplane_read(&info) == 1 && events.taken == EVENTS_MAX);
	assert(kernel_dplane_read(&info) == 0 && events.taken == EVENTS_MAX + 5);
}

/* Wait until n events were read, false after 10 s without. */
static bool events_taken(int n)
{
	struct timespec until;
	bool taken;

	clock_gettime(CLOCK_REALTIME, &until);
	until.tv_sec += 10;
	pthread_mutex_lock(&fk_mtx);
	while (events.taken < n && !pthread_cond_timedwait(&fk_cond, &fk_mtx, &until))
		;
	taken = events.taken >= n;
	pthread_mutex_unlock(&fk_mtx);
	return taken;
}

/*
 * The dplane pthread reads the events of the namespace from now on. Its
 * socket never polls readable here, so what is read is read beside the
 * writes.
 */
static void events_on(void)
{
	struct timespec until;

	fk_clear(fk_default);
	zebra_dplane_ns_enable(zebra_ns_get(), true);
	/* its first request: the dplane pthread is up and has the namespace */
	clock_gettime(CLOCK_REALTIME, &until);
	until.tv_sec += 10;
	pthread_mutex_lock(&fk_mtx);
	while (!fk[FK_OUT].nlog)
		assert(pthread_cond_timedwait(&fk_cond, &fk_mtx, &until) == 0);
	pthread_mutex_unlock(&fk_mtx);
}

static void events_off(void)
{
	zebra_dplane_ns_enable(zebra_ns_get(), false);
	fk_clear(fk_default);
}

#define EVENTS_CTXS 240 /* more than two loops of the dplane pthread */

/*
 * EVENTS_CTXS contexts that wait for the dplane pthread together. Each
 * message of theirs brings per_write events, beside the waiting ones.
 */
static void events_write(int waiting, int per_write, int fail_at)
{
	pthread_mutex_lock(&fk_mtx);
	fk[FK_OUT].nlog = 0;
	pthread_mutex_unlock(&fk_mtx);
	gate_hold();
	for (int i = 0; i < EVENTS_CTXS; i++) {
		struct zebra_tc_filter c = filter(1000 + i);

		dplane_tc_filter_add(&c);
	}
	pthread_mutex_lock(&fk_mtx);
	events.waiting = waiting;
	events.per_write = per_write;
	events.fail_at = fail_at;
	events.run = events.run_max = events.waiting_at_write = events.waiting_at_answer = 0;
	pthread_mutex_unlock(&fk_mtx);
	gate_open();
}

/*
 * What a write brings back is on the socket before its answer, and zebra has
 * read it when it gets the answer: also more than one reading takes, but
 * never more than the socket can hold.
 */
static void events_in_front_of_answers(void)
{
	struct zebra_dplane_ctx *r[EVENTS_CTXS + 1];

	events_on();
	fk_rcvbuf = 100 * 1024 * 1024;
	events_write(0, 2, 0);
	take_results(r, EVENTS_CTXS + 1);
	assert(events_taken(2 * EVENTS_CTXS));
	free_results(r, EVENTS_CTXS + 1);
	assert(events.waiting_at_answer == 0);

	events_write(2 * EVENTS_MAX, 0, 0);
	take_results(r, EVENTS_CTXS + 1);
	assert(events_taken(2 * EVENTS_CTXS + 2 * EVENTS_MAX));
	free_results(r, EVENTS_CTXS + 1);
	assert(events.waiting_at_answer == 0);

	/* the size of the buffer is not known: all is read all the same */
	fk_rcvbuf_fails = true;
	events_write(2 * EVENTS_MAX, 0, 0);
	take_results(r, EVENTS_CTXS + 1);
	fk_rcvbuf_fails = false;
	assert(events_taken(2 * EVENTS_CTXS + 4 * EVENTS_MAX));
	free_results(r, EVENTS_CTXS + 1);
	assert(events.waiting_at_answer == 0);

	/* a sender that never stops: a second reading fills the bound */
	fk_rcvbuf = EVENTS_MAX * (NLMSG_HDRLEN + 4) + 1;
	events_write(EVENTS_ENDLESS, 0, 0);
	take_results(r, EVENTS_CTXS + 1);
	pthread_mutex_lock(&fk_mtx);
	assert(events.run_max == 2 * EVENTS_MAX);
	pthread_mutex_unlock(&fk_mtx);
	free_results(r, EVENTS_CTXS + 1);
	events_off();
	fk_rcvbuf = 0;
}

/*
 * What the dplane pthread's own writes bring back is read behind each
 * batch of them: when the next batch goes out, no more waits than one
 * batch (100 contexts) brought.
 */
static void events_read_after_batch(void)
{
	struct zebra_dplane_ctx *r[EVENTS_CTXS + 1];

	events_on();
	events_write(0, 2, 0);
	take_results(r, EVENTS_CTXS + 1);
	assert(events_taken(2 * EVENTS_CTXS));
	assert(events.waiting_at_write <= 2 * 100);
	for (int i = 0; i <= EVENTS_CTXS; i++)
		assert(dplane_ctx_get_status(r[i]) == ZEBRA_DPLANE_REQUEST_SUCCESS);
	free_results(r, EVENTS_CTXS + 1);
	events_off();
}

/*
 * A sender of events that never stops: the writes go on, a reading beside
 * them ends at its bound.
 */
static void events_never_end(void)
{
	struct zebra_dplane_ctx *r[EVENTS_CTXS + 1];

	events_on();
	fk_rcvbuf = EVENTS_MAX * NLMSG_HDRLEN;
	events_write(EVENTS_ENDLESS, 0, 0);
	take_results(r, EVENTS_CTXS + 1);
	assert(events_taken(2 * EVENTS_MAX));
	pthread_mutex_lock(&fk_mtx);
	assert(events.run_max == EVENTS_MAX);
	pthread_mutex_unlock(&fk_mtx);
	free_results(r, EVENTS_CTXS + 1);

	/* also if the size of the buffer is not known */
	fk_rcvbuf_fails = true;
	events_write(EVENTS_ENDLESS, 0, 0);
	take_results(r, EVENTS_CTXS + 1);
	fk_rcvbuf_fails = false;
	fk_rcvbuf = 0;
	free_results(r, EVENTS_CTXS + 1);
	events_off();
}

/* Events were dropped, which the reading beside the writes finds after 50. */
static void child_events_lost(void)
{
	events_on();
	events_write(60, 0, 51);
	events_taken(60);
	_exit(0); /* zebra went on */
}

static void events_lost_beside_writes(void)
{
	assert(stops_zebra_process("child_events_lost"));
}

/* Without the namespace, as in a shutdown, the writes go out and nothing is read. */
static void events_unread_without_ns(void)
{
	struct zebra_dplane_ctx *r[EVENTS_CTXS + 1];

	events_on();
	events_off();
	events_write(10, 0, 1);
	take_results(r, EVENTS_CTXS + 1);
	assert(events.taken == 0);
	free_results(r, EVENTS_CTXS + 1);
	fk_clear(fk_default);
}

static void overrun_at_probe(void)
{
	table_read_overrun(true);
}

static void overrun_at_receive(void)
{
	table_read_overrun(false);
	assert(stops_zebra(links_then_others, every_recvmsg_fails, interface_list));
}

static uint16_t refused_type;
static int refused_family, refused_errno;

/* the kernel refuses the dump of refused_type (for refused_family, 0: any) */
static void table_refused(struct fake_sock *f, const struct nlmsghdr *h)
{
	if (h->nlmsg_type == refused_type &&
	    (!refused_family || *(const uint8_t *)NLMSG_DATA(h) == refused_family)) {
		fk_error(f, h, h->nlmsg_seq, -refused_errno);
		return;
	}
	fk_default(f, h);
}

static void tunnels_einval(struct fake_sock *f, const struct nlmsghdr *h)
{
	if (h->nlmsg_type == RTM_GETTUNNEL) {
		fk_done_err(f, h->nlmsg_seq, -EINVAL);
		return;
	}
	fk_default(f, h);
}

static int request_tunnels(const struct netlink_table *t, struct netlink_read *rd)
{
	struct {
		struct nlmsghdr n;
		struct tunnel_msg tmsg;
	} req = {};

	req.n.nlmsg_len = NLMSG_LENGTH(sizeof(struct tunnel_msg));
	req.n.nlmsg_type = RTM_GETTUNNEL;
	req.n.nlmsg_flags = NLM_F_ROOT | NLM_F_MATCH | NLM_F_REQUEST;
	req.tmsg.family = PF_BRIDGE;
	return netlink_request(t->nl, &req, rd);
}

static int no_entry(struct nlmsghdr *h, int startup, void *arg)
{
	assert(!"an entry of a table the kernel does not have");
	return 0;
}

static const int einval_is_none[] = { EINVAL, 0 };

static void read_tunnels(struct zebra_ns *zns)
{
	const struct netlink_table t = {
		.what = "tunnels",
		.nl = &zns->netlink_cmd,
		.request = request_tunnels,
		.filter = no_entry,
	};

	/* EINVAL taken as "no such table", or no errno taken as that */
	assert(!netlink_startup_table(zns, &t, refused_errno ? NULL : einval_is_none));
}

/*
 * Tables a kernel may not have: zebra starts without them when the kernel
 * says so in the way it does for that table, and stops on any other
 * answer. Nexthop objects an older kernel does not know (EOPNOTSUPP), the
 * rules of an address family it was built without (EAFNOSUPPORT). A dump
 * may also say so in its last message: the kernel ends the tunnel dump of
 * a VXLAN device without a VNI filter with EINVAL there. zebra reads no
 * table of that kind (startup_no_tunnel_read), the reader takes it all the
 * same.
 */
static void startup_absent_tables(void)
{
	struct zebra_dplane_ctx *r[1];

	refused_type = RTM_GETNEXTHOP;
	refused_family = 0;
	refused_errno = EOPNOTSUPP;
	fk_clear(table_refused);
	netlink_nexthop_read(zebra_ns_get());
	take_results(r, 1);
	assert(dplane_ctx_get_startup_spot(r[0]) == ZEBRA_DPLANE_NEXTHOPS_READ);
	free_results(r, 1);
	assert(count_type(&fk[FK_CMD], RTM_GETNEXTHOP) == 1);
	refused_errno = EPERM;
	assert(stops_zebra(table_refused, NULL, netlink_nexthop_read));

	refused_type = RTM_GETRULE;
	refused_family = AF_INET6;
	refused_errno = EAFNOSUPPORT;
	fk_clear(table_refused);
	netlink_rules_read(zebra_ns_get());
	assert(count_type(&fk[FK_CMD], RTM_GETRULE) == 2);
	refused_errno = EPERM;
	assert(stops_zebra(table_refused, NULL, netlink_rules_read));
	/* the routes are no such table */
	refused_type = RTM_GETROUTE;
	refused_family = 0;
	refused_errno = EOPNOTSUPP;
	assert(stops_zebra(table_refused, NULL, netlink_route_read));

	refused_errno = 0;
	fk_clear(tunnels_einval);
	read_tunnels(zebra_ns_get());
	assert(count_type(&fk[FK_CMD], RTM_GETTUNNEL) == 1);
	refused_errno = EINVAL;
	assert(stops_zebra(tunnels_einval, NULL, read_tunnels));
}

/*
 * The tunnels of the VXLAN devices are not read at startup: nothing in
 * zebra takes anything from that read, and their changes come as events.
 * With a VXLAN device and a kernel that refuses the dump, zebra asks
 * nothing and goes on to the next stage.
 */
static void startup_no_tunnel_read(void)
{
	struct zebra_ns *zns = zebra_ns_get();
	struct zebra_dplane_ctx *r[1];
	struct interface ifp = { .name = "vxlan0", .ifindex = 7 };
	struct zebra_if zif = { .ifp = &ifp, .zif_type = ZEBRA_IF_VXLAN };

	ifp.info = &zif;
	zebra_ns_link_ifp(zns, &ifp);
	refused_type = RTM_GETTUNNEL;
	refused_family = 0;
	refused_errno = EPERM;
	assert(!stops_zebra(table_refused, NULL, interface_list_tunneldump));
	fk_clear(table_refused);
	interface_list_tunneldump(zns);
	take_results(r, 1);
	assert(dplane_ctx_get_startup_spot(r[0]) == ZEBRA_DPLANE_TUNNELS_READ);
	free_results(r, 1);
	assert(count_type(&fk[FK_CMD], RTM_GETTUNNEL) == 0);
	zebra_ns_unlink_ifp(&ifp);
	refused_errno = 0;
}

static int log_errors;

static void log_count_errors(struct zlog_target *zt, struct zlog_msg *msgs[], size_t nmsgs)
{
	for (size_t i = 0; i < nmsgs; i++)
		log_errors += zlog_msg_prio(msgs[i]) <= LOG_ERR;
}

static int request_one_byte(const struct netlink_table *t, struct netlink_read *rd)
{
	struct {
		struct nlmsghdr n;
		uint8_t family;
	} req = {};

	req.n.nlmsg_len = NLMSG_LENGTH(sizeof(req.family));
	req.n.nlmsg_type = t->type;
	req.n.nlmsg_flags = NLM_F_ROOT | NLM_F_MATCH | NLM_F_REQUEST;
	req.family = PF_BRIDGE;
	return netlink_request(t->nl, &req, rd);
}

/* The kernel refuses the dump of refused_type, and says why in words too. */
static void table_refused_in_words(struct fake_sock *f, const struct nlmsghdr *h)
{
	struct {
		struct nlmsgerr e;
		struct nlattr a;
		char text[8];
	} m = { .e = { .error = -refused_errno, .msg = *h },
		.a = { .nla_len = sizeof(m.a) + sizeof(m.text), .nla_type = NLMSGERR_ATTR_MSG },
		.text = "no port" };

	assert(h->nlmsg_type == refused_type);
	fk_reply(f, NLMSG_ERROR, NLM_F_CAPPED | NLM_F_ACK_TLVS, h->nlmsg_seq, &m, sizeof(m));
}

/*
 * The kernel refuses a dump of VLANs with an error message, as for a port
 * that has just left its bridge: the read has the errno and zebra logs no
 * error, its asker tells of it. So it is with a device that has no qdisc or
 * is gone, but not with the qdiscs of all devices, which are read as at the
 * start. A refused neighbor dump is logged, the
 * errno and the kernel's words. Of a dump of VLANs at the start, for which
 * nobody else tells the words, these are. A family of generic netlink can
 * have the number of any of these types: its errors are logged as ever.
 */
static void vlan_read_refused_quietly(void)
{
	struct zebra_ns *zns = zebra_ns_get();
	static struct zlog_target target = { .prio_min = LOG_ERR, .logfn = log_count_errors };
	static const struct {
		bool generic;
		uint16_t type;
		bool startup;
		int err;
		int errors;
	} dumps[] = {
		{ false, RTM_GETNEIGH, false, EINVAL, 2 },
		{ false, RTM_GETVLAN, false, EINVAL, 0 },
		{ false, RTM_GETVLAN, true, EINVAL, 1 },
		{ false, RTM_GETQDISC, false, ENOENT, 0 },
		{ false, RTM_GETQDISC, false, ENODEV, 0 },
		{ false, RTM_GETQDISC, true, ENOENT, 2 },
		{ false, RTM_GETQDISC, true, ENODEV, 2 },
		{ false, RTM_GETNEXTHOP, true, EINVAL, 1 },
		{ false, RTM_DELNEIGH, false, EINVAL, 1 },
		{ false, RTM_NEWROUTE, false, ESRCH, 1 },
		{ true, RTM_GETVLAN, false, EINVAL, 2 },
		{ true, RTM_GETVLAN, true, EINVAL, 2 },
		{ true, RTM_GETNEXTHOP, true, EINVAL, 2 },
		{ true, RTM_DELNEIGH, false, EINVAL, 2 },
		{ true, RTM_NEWROUTE, false, ESRCH, 2 },
	};
	struct zebra_dplane_info dp_info;
	int errors[array_size(dumps)];

	zebra_dplane_info_from_zns(&dp_info, zns, true);
	zlog_target_replace(NULL, &target);
	for (size_t i = 0; i < array_size(dumps); i++) {
		struct nlsock *nl = dumps[i].generic ? &zns->ge_netlink_cmd : &zns->netlink_cmd;
		const struct netlink_table t = {
			.what = "a table",
			.nl = nl,
			.dp_info = &dp_info,
			.seq = netlink_seq_reserve(nl, 1),
			.request = request_one_byte,
			.type = dumps[i].type,
			.filter = no_entry,
			.startup = dumps[i].startup,
			.once = true,
		};

		refused_type = dumps[i].type;
		refused_family = 0;
		refused_errno = dumps[i].err;
		fk_clear(table_refused_in_words);
		log_errors = 0;
		assert(netlink_table_read(&t) == -dumps[i].err);
		errors[i] = log_errors;
	}
	zlog_target_replace(&target, NULL);
	refused_errno = 0;
	for (size_t i = 0; i < array_size(dumps); i++)
		assert(errors[i] == dumps[i].errors);
}

static int netconfs;

static void netconf_interrupted_once(struct fake_sock *f, const struct nlmsghdr *h)
{
	if (h->nlmsg_type == RTM_GETNETCONF && netconfs++ == 0) {
		fk_done(f, h->nlmsg_seq, NLM_F_DUMP_INTR);
		return;
	}
	fk_default(f, h);
}

/*
 * The netconf settings, read on the dplane pthread's command socket with
 * numbers the main pthread reserved: an interrupted dump is read again
 * with the next of them.
 */
static void netconf_read(void)
{
	struct zebra_ns *zns = zebra_ns_get();
	uint32_t seq = netlink_seq_reserve(&zns->netlink_dplane_out, NETLINK_TABLE_TRIES);

	netconfs = 0;
	fk_clear(netconf_interrupted_once);
	netlink_netconf_read(zns->netlink_dplane_out.sock, seq);
	assert(fk[FK_OUT].nlog == 2);
	assert(fk[FK_OUT].log[0].seq == seq && fk[FK_OUT].log[1].seq == seq + 1);
}

static uint16_t dump_type;
static int dump_interrupts;

/* The MPLS input setting of interface 7, on: a netconf entry. */
static void fk_netconf(struct fake_sock *f, uint32_t seq)
{
	struct {
		struct netconfmsg ncm;
		char pad[3];
		char attrs[32];
	} m = { .ncm = { .ncm_family = AF_MPLS } };
	struct rtattr *a = (struct rtattr *)m.attrs;
	int32_t ifindex = 7, on = 1;

	a->rta_type = NETCONFA_IFINDEX;
	a->rta_len = RTA_LENGTH(sizeof(ifindex));
	memcpy(RTA_DATA(a), &ifindex, sizeof(ifindex));
	a = (struct rtattr *)((char *)a + RTA_ALIGN(a->rta_len));
	a->rta_type = NETCONFA_INPUT;
	a->rta_len = RTA_LENGTH(sizeof(on));
	memcpy(RTA_DATA(a), &on, sizeof(on));
	fk_reply(f, RTM_NEWNETCONF, NLM_F_MULTI, seq, &m,
		 NLMSG_ALIGN(sizeof(m.ncm)) + 2 * RTA_LENGTH(sizeof(on)));
}

/*
 * The kernel interrupts the first dump_interrupts dumps of dump_type, a
 * netconf dump after its entry.
 */
static void dump_interrupted(struct fake_sock *f, const struct nlmsghdr *h)
{
	if (h->nlmsg_type != dump_type) {
		fk_default(f, h);
		return;
	}
	if (dump_type == RTM_GETNETCONF)
		fk_netconf(f, h->nlmsg_seq);
	fk_done(f, h->nlmsg_seq, dump_interrupts-- > 0 ? NLM_F_DUMP_INTR : 0);
}

/* Wait until n messages of type went out on f. */
static void wait_sent(int sock, uint16_t type, int n)
{
	for (int i = 0; i < 1000; i++) {
		int have;

		pthread_mutex_lock(&fk_mtx);
		have = count_type(&fk[sock], type);
		pthread_mutex_unlock(&fk_mtx);
		if (have >= n)
			return;
		usleep(10 * 1000);
	}
	assert(!"the dplane pthread did not send its requests");
}

/*
 * The two startup reads of the dplane pthread through their entry points:
 * the netconf settings when the dplane starts to read from the kernel
 * (zebra_dplane_ns_enable()) and the neighbors (dplane_neigh_read()). An
 * interrupted dump is read again and zebra takes the settings of the whole
 * read, once. Dumps the kernel keeps interrupting stop zebra: it does not
 * start without either table.
 */
static void startup_netconf_read(void)
{
	struct zebra_ns *zns = zebra_ns_get();
	struct zebra_dplane_ctx *r[1];

	dump_type = RTM_GETNETCONF;
	dump_interrupts = 1;
	fk_clear(dump_interrupted);
	zebra_dplane_ns_enable(zns, true);
	take_results(r, 1);
	assert(dplane_ctx_get_op(r[0]) == DPLANE_OP_INTF_NETCONFIG);
	assert(dplane_ctx_get_ifindex(r[0]) == 7);
	assert(dplane_ctx_get_netconf_mpls(r[0]) == DPLANE_NETCONF_STATUS_ENABLED);
	free_results(r, 1);
	wait_sent(FK_OUT, RTM_GETNETCONF, 2);
	zebra_dplane_ns_enable(zns, false);
	assert(count_type(&fk[FK_OUT], RTM_GETNETCONF) == 2);
	assert(stops_zebra_process("child_netconf"));
}

static void startup_neigh_read(void)
{
	struct zebra_ns *zns = zebra_ns_get();
	struct zebra_dplane_ctx *r[1];

	dump_type = RTM_GETNEIGH;
	dump_interrupts = 1;
	fk_clear(dump_interrupted);
	dplane_neigh_read(zns, false);
	take_results(r, 1);
	assert(dplane_ctx_get_op(r[0]) == DPLANE_OP_NEIGH_READ);
	assert(dplane_ctx_get_status(r[0]) == ZEBRA_DPLANE_REQUEST_SUCCESS);
	free_results(r, 1);
	assert(neigh_reads() == 2);
	/* a read for the EVPN replay fails its context instead, the replay asks again */
	dump_interrupts = INT_MAX;
	fk_clear(dump_interrupted);
	dplane_neigh_read(zns, true);
	take_results(r, 1);
	assert(dplane_ctx_get_status(r[0]) == ZEBRA_DPLANE_REQUEST_FAILURE);
	free_results(r, 1);
	assert(stops_zebra_process("child_neigh"));
}

/* In a process of its own: every netconf dump is interrupted. zebra stops. */
static void child_netconf(void)
{
	dump_type = RTM_GETNETCONF;
	dump_interrupts = INT_MAX;
	fk_clear(dump_interrupted);
	zebra_dplane_ns_enable(zebra_ns_get(), true);
	sleep(20);
	_exit(0); /* startup went on */
}

/* In a process of its own: every neighbor dump is interrupted. zebra stops. */
static void child_neigh(void)
{
	dump_type = RTM_GETNEIGH;
	dump_interrupts = INT_MAX;
	fk_clear(dump_interrupted);
	dplane_neigh_read(zebra_ns_get(), false);
	sleep(20);
	_exit(0); /* startup went on */
}

static int reply_errno, reply_errors;

/* the kernel answers the first reply_errors link dumps with the error reply_errno */
static void links_refused_at_first(struct fake_sock *f, const struct nlmsghdr *h)
{
	if (!is_link_dump(h)) {
		fk_default(f, h);
		return;
	}
	if (reply_errors-- > 0) {
		fk_error(f, h, h->nlmsg_seq, -reply_errno);
		return;
	}
	fk_link(f, h->nlmsg_seq, 8);
	fk_link(f, h->nlmsg_seq, 9);
	fk_done(f, h->nlmsg_seq, 0);
}

/*
 * The kernel cannot start the link dump and says so in its reply, an
 * error message: no buffer, no memory, try again. That passes, the links
 * are asked for again: two requests, the links of the second, and startup
 * moves on once. An error that does not pass (EPERM) stops zebra at the
 * first reply.
 */
static void reply_error_passes(void)
{
	int errnos[] = { ENOBUFS, ENOMEM, EAGAIN };
	struct zebra_dplane_ctx *r[3];

	for (size_t i = 0; i < array_size(errnos); i++) {
		reply_errno = errnos[i];
		reply_errors = 1;
		fk_clear(links_refused_at_first);
		interface_list(zebra_ns_get());
		take_results(r, 3);
		assert(dplane_ctx_get_op(r[0]) == DPLANE_OP_INTF_INSTALL);
		assert(dplane_ctx_get_ifindex(r[0]) == 8);
		assert(dplane_ctx_get_op(r[1]) == DPLANE_OP_INTF_INSTALL);
		assert(dplane_ctx_get_ifindex(r[1]) == 9);
		assert(dplane_ctx_get_op(r[2]) == DPLANE_OP_STARTUP_STAGE);
		assert(dplane_ctx_get_startup_spot(r[2]) == ZEBRA_DPLANE_INTERFACES_READ);
		free_results(r, 3);
		/* the links twice, the bridges once */
		assert(count_type(&fk[FK_OUT], RTM_GETLINK) == 3);
	}
	reply_errno = EPERM;
	reply_errors = 1;
	assert(stops_zebra(links_refused_at_first, NULL, interface_list));
}

static void neigh_absent(struct fake_sock *f, const struct nlmsghdr *h)
{
	if (h->nlmsg_type == RTM_GETNEIGH) {
		fk_error(f, h, h->nlmsg_seq, -ENOENT);
		return;
	}
	fk_default(f, h);
}

/*
 * A read of one VLAN's neighbors, as a VNI asks for when it comes up, is
 * interrupted ten times in a row and fails. Its context does not come
 * back failed: the read is asked again, and comes back once, done, when
 * the kernel answers. A read the kernel answers with "no such entry" comes
 * back at once, failed with that errno, and is not asked again.
 */
static void scoped_read_asked_again(void)
{
	struct zebra_ns *zns = zebra_ns_get();
	struct interface vlan_if = { .ifindex = 7 };
	struct ipaddr ip = { .ipa_type = IPADDR_V4 };
	struct zebra_dplane_ctx *r[1];

	dump_type = RTM_GETNEIGH;
	dump_interrupts = NETLINK_TABLE_TRIES;
	fk_clear(dump_interrupted);
	dplane_neigh_read_for_vlan(zns, &vlan_if);
	pump_main_until(1);
	take_results(r, 1);
	assert(dplane_ctx_get_op(r[0]) == DPLANE_OP_NEIGH_READ);
	assert(dplane_ctx_get_status(r[0]) == ZEBRA_DPLANE_REQUEST_SUCCESS);
	free_results(r, 1);
	/* ten interrupted reads, then the one that the kernel answers */
	assert(neigh_reads() == NETLINK_TABLE_TRIES + 1);
	assert(all_distinct(fk[FK_OUT].log, fk[FK_OUT].nlog));

	fk_clear(neigh_absent);
	dplane_neigh_read_specific_ip(zns, &ip, &vlan_if);
	take_results(r, 1);
	assert(dplane_ctx_get_status(r[0]) == ZEBRA_DPLANE_REQUEST_FAILURE);
	assert(dplane_ctx_get_errno(r[0]) == ENOENT);
	free_results(r, 1);
	assert(neigh_reads() == 1);
}

/* The ways the error of a read comes to zebra. */
enum err_way {
	BY_SEND,    /* the request is not sent */
	BY_PROBE,   /* the size probe of the reply fails */
	BY_RECEIVE, /* the receive of the reply fails */
	BY_REPLY,   /* the kernel answers with the error */
	ERR_WAYS,
};

static int neigh_sends_to_fail;

static bool fail_neigh_sends(const struct nlmsghdr *h)
{
	return h->nlmsg_type == RTM_GETNEIGH && neigh_sends_to_fail-- > 0;
}

/*
 * The kernel answers the first reply_errors neighbor or FDB requests with
 * reply_errno, then with the end of the table, or for a single entry with
 * one zebra takes nothing from (it has no address).
 */
static void neigh_refused_at_first(struct fake_sock *f, const struct nlmsghdr *h)
{
	struct ndmsg ndm = { .ndm_family = AF_INET, .ndm_ifindex = 7, .ndm_type = RTN_UNICAST };

	if (h->nlmsg_type != RTM_GETNEIGH)
		fk_default(f, h);
	else if (reply_errors-- > 0)
		fk_error(f, h, h->nlmsg_seq, -reply_errno);
	else if ((h->nlmsg_flags & NLM_F_DUMP) == NLM_F_DUMP)
		fk_done(f, h->nlmsg_seq, 0);
	else
		fk_reply(f, RTM_NEWNEIGH, 0, h->nlmsg_seq, &ndm, sizeof(ndm));
}

/* A kernel that answers neighbor requests, but the next one fails with err, by way. */
static void neigh_fails_once(enum err_way way, int err)
{
	reply_errors = 0;
	fk_clear(neigh_refused_at_first);
	fk_errno = err;
	switch (way) {
	case BY_SEND:
		neigh_sends_to_fail = 1;
		fk_send_fails = fail_neigh_sends;
		break;
	case BY_PROBE:
		fk_peek_fail_at = 1;
		break;
	case BY_RECEIVE:
		fk_recvmsg_fail_at = 1;
		break;
	case BY_REPLY:
		reply_errno = err;
		reply_errors = 1;
		break;
	case ERR_WAYS:
		break;
	}
}

/* the scoped reads of the test: a neighbor, a VLAN's neighbors, a MAC, a bridge's MACs */
enum { READ_NEIGH, READ_NEIGHS, READ_MAC, READ_MACS, SCOPED_READS };

static void scoped_read(int which)
{
	static struct zebra_if br_zif;
	static struct interface br_if = { .ifindex = 9, .info = &br_zif };
	static struct interface port_if = { .ifindex = 7 };
	static const struct ipaddr ip = { .ipa_type = IPADDR_V4 };
	static const struct ethaddr mac = { .octet = { 2, 0, 0, 0, 0, 1 } };
	static const struct zebra_vlan_set vlans = {};
	struct zebra_ns *zns = zebra_ns_get();

	switch (which) {
	case READ_NEIGH:
		dplane_neigh_read_specific_ip(zns, &ip, &port_if);
		break;
	case READ_NEIGHS:
		dplane_neigh_read_for_vlan(zns, &port_if);
		break;
	case READ_MAC:
		dplane_fdb_read_specific_mac(zns, &br_if, &mac, 0);
		break;
	case READ_MACS:
		dplane_fdb_read_for_bridge(zns, &br_if, &vlans, 1);
		break;
	}
}

/*
 * The error of a scoped read is the read's own, whichever way it comes:
 * the request is not sent, the size probe or the receive of the reply
 * fails, or the kernel answers with it. One that cannot pass (EPERM)
 * comes back at once: the context failed with that errno, after one
 * request at most, and it is not asked again (a context that is asked
 * again does not come back failed). One that can pass (ENOBUFS) does not
 * come back: the read is asked again, and comes back once, done.
 */
static void scoped_read_keeps_errno(void)
{
	struct zebra_dplane_ctx *r[1];

	for (int which = 0; which < SCOPED_READS; which++)
		for (enum err_way way = 0; way < ERR_WAYS; way++) {
			/* the requests that came to the kernel before the error */
			int came = way != BY_SEND;

			neigh_fails_once(way, EPERM);
			scoped_read(which);
			take_results(r, 1);
			assert(dplane_ctx_get_status(r[0]) == ZEBRA_DPLANE_REQUEST_FAILURE);
			assert(dplane_ctx_get_errno(r[0]) == EPERM);
			free_results(r, 1);
			assert(neigh_reads() == came);

			/* the neighbor reads have a reply the test's zebra can take */
			if (which != READ_NEIGH && which != READ_NEIGHS)
				continue;
			neigh_fails_once(way, ENOBUFS);
			scoped_read(which);
			pump_main_until(1);
			take_results(r, 1);
			assert(dplane_ctx_get_status(r[0]) == ZEBRA_DPLANE_REQUEST_SUCCESS);
			free_results(r, 1);
			assert(neigh_reads() == came + 1);
		}
}

/*
 * The read of the whole forwarding table is the one that names no device: what
 * waits for the end of that one takes no other for it.
 */
static void bridge_reads_name_device(void)
{
	static const int of_bridge[] = { READ_MAC, READ_MACS };
	struct zebra_dplane_ctx *r[1];

	for (size_t i = 0; i < array_size(of_bridge); i++) {
		neigh_fails_once(BY_SEND, EPERM);
		scoped_read(of_bridge[i]);
		take_results(r, 1);
		assert(dplane_ctx_get_op(r[0]) == DPLANE_OP_FDB_READ);
		assert(dplane_ctx_get_macfdb_read_ifindex(r[0]) == 9);
		free_results(r, 1);
	}
}

/*
 * The errno of a receive that failed is the one the read's caller gets,
 * before anybody decides to ask again: EMSGSIZE, which the receive once
 * took for "nothing to read" (and the caller then for EIO), as ENOBUFS and
 * EPERM. For a single entry it is what netlink_read_entry() returns, which
 * a scoped reader puts into its context. For a table it is the errno of
 * the context of an EVPN replay read, which comes back failed and is not
 * asked again by the dplane: after ten reads for an errno that can pass,
 * after one for EPERM.
 */
static void receive_errno_reaches_caller(void)
{
	static const int errnos[] = { EMSGSIZE, ENOBUFS, EPERM };
	struct zebra_ns *zns = zebra_ns_get();
	struct zebra_dplane_info dp_info;
	struct zebra_dplane_ctx *r[1];

	zebra_dplane_info_from_zns(&dp_info, zns, true);
	for (size_t i = 0; i < array_size(errnos); i++)
		for (enum err_way way = BY_PROBE; way <= BY_RECEIVE; way++) {
			struct {
				struct nlmsghdr n;
				struct ndmsg ndm;
			} req = { .n = { .nlmsg_len = NLMSG_LENGTH(sizeof(struct ndmsg)),
					 .nlmsg_type = RTM_GETNEIGH,
					 .nlmsg_flags = NLM_F_REQUEST },
				  .ndm = { .ndm_family = AF_INET, .ndm_ifindex = 7 } };
			struct netlink_read rd;
			int sent;

			neigh_fails_once(way, errnos[i]);
			rd = netlink_read_next(&zns->netlink_cmd, NETLINK_EXPECT_ONE);
			sent = netlink_request(&zns->netlink_cmd, &req, &rd);
			assert(sent == 0);
			assert(netlink_read_entry(no_entry, &zns->netlink_cmd, &dp_info, &rd,
						  sent) == -errnos[i]);

			reply_errors = 0;
			fk_clear(neigh_refused_at_first);
			fk_errno = errnos[i];
			if (way == BY_PROBE)
				fk_peek_fails = true;
			else
				fk_recvmsg_fails = true;
			dplane_neigh_read(zns, true);
			take_results(r, 1);
			assert(dplane_ctx_get_status(r[0]) == ZEBRA_DPLANE_REQUEST_FAILURE);
			assert(dplane_ctx_get_errno(r[0]) == errnos[i]);
			free_results(r, 1);
			assert(neigh_reads() ==
			       (dplane_read_errno_can_pass(errnos[i]) ? NETLINK_TABLE_TRIES : 1));
		}
}

static void link_send_refused(void)
{
	link_sends_to_fail = 1;
	fk_send_fails = fail_link_sends;
	fk_errno = EPERM;
}

static void probe_refused(void)
{
	fk_peek_fail_at = 1;
	fk_errno = EPERM;
}

static void receive_refused(void)
{
	fk_recvmsg_fail_at = 1;
	fk_errno = EPERM;
}

/*
 * Startup's link read gets EPERM once, from the send, the size probe or
 * the receive: zebra stops as it does when the kernel answers with EPERM
 * (reply_error_passes()). It does not read again, which would work here:
 * the errno of the socket is the read's error, not one made up for it.
 */
static void startup_socket_refuses(void)
{
	assert(stops_zebra(fk_default, link_send_refused, interface_list));
	assert(stops_zebra(fk_default, probe_refused, interface_list));
	assert(stops_zebra(fk_default, receive_refused, interface_list));
}

/*
 * The SRv6 source address setter: an encode failure (no SEG6 family yet)
 * sends nothing and fails the context, then the startup GET and the
 * family lookups, then a set answered by its ACK, by another request's
 * ACK alone, or by an error. The generic netlink numbers are distinct.
 */
static void srv6_setter(void)
{
	struct in6_addr addr = { .s6_addr = { 0x20, 0x01, 0x0d, 0xb8, [15] = 1 } };
	enum srv6_answer answers[] = { SRV6_ACK, SRV6_STALE_ACK, SRV6_EINVAL };
	enum zebra_dplane_result want[] = { ZEBRA_DPLANE_REQUEST_SUCCESS,
					    ZEBRA_DPLANE_REQUEST_FAILURE,
					    ZEBRA_DPLANE_REQUEST_FAILURE };
	struct zebra_dplane_ctx *r[1];

	fk_clear(srv6_kernel);
	dplane_srv6_encap_srcaddr_set(&addr);
	take_results(r, 1);
	assert(dplane_ctx_get_status(r[0]) == ZEBRA_DPLANE_REQUEST_FAILURE);
	assert(fk[FK_GE].nlog == 0);
	free_results(r, 1);

	assert(genl_resolve_family("SEG6") == 0 && genl_family_seg6() == SEG6_ID);
	netlink_sr_tunsrc_read(zebra_ns_get());
	for (int i = 0; i < 3; i++) {
		srv6_answer = answers[i];
		dplane_srv6_encap_srcaddr_set(&addr);
		take_results(r, 1);
		assert(dplane_ctx_get_status(r[0]) == want[i]);
		free_results(r, 1);
	}
	/* the family lookup, the startup GET, three sets */
	assert(fk[FK_GE].nlog == 5);
	assert(all_distinct(fk[FK_GE].log, fk[FK_GE].nlog));
}

static int qdisc_interrupts;

/* the kernel interrupts the first qdisc_interrupts qdisc dumps */
static void qdisc_interrupted(struct fake_sock *f, const struct nlmsghdr *h)
{
	if (h->nlmsg_type == RTM_GETQDISC && qdisc_interrupts-- > 0) {
		fk_done(f, h->nlmsg_seq, NLM_F_DUMP_INTR);
		return;
	}
	fk_default(f, h);
}

/*
 * The startup qdisc read, a table read by a context: an interrupted dump
 * is read again, each read with a number of the context's own. If every
 * read is interrupted the context fails, and startup still moves on to
 * its last stage.
 */
static void qdisc_read(void)
{
	int interrupts[] = { 1, INT_MAX };
	struct zebra_tc_filter c = filter(13);
	struct zebra_dplane_ctx *r[3];

	for (int i = 0; i < 2; i++) {
		bool read = false, stage = false, whole = interrupts[i] == 1;

		qdisc_interrupts = interrupts[i];
		fk_clear(qdisc_interrupted);
		dplane_tc_qdisc_read(zebra_ns_get(), true);
		dplane_tc_filter_add(&c);
		take_results(r, 3);
		for (int j = 0; j < 3; j++) {
			if (dplane_ctx_get_op(r[j]) == DPLANE_OP_TC_QDISC_READ) {
				assert(dplane_ctx_get_status(r[j]) ==
				       (whole ? ZEBRA_DPLANE_REQUEST_SUCCESS
					      : ZEBRA_DPLANE_REQUEST_FAILURE));
				read = true;
			} else if (dplane_ctx_get_op(r[j]) == DPLANE_OP_STARTUP_STAGE) {
				assert(dplane_ctx_get_startup_spot(r[j]) ==
				       ZEBRA_DPLANE_FINISHED_READING);
				stage = true;
			}
		}
		assert(read && stage);
		free_results(r, 3);
		assert(count_type(&fk[FK_OUT], RTM_GETQDISC) == (whole ? 2 : NETLINK_TABLE_TRIES));
		/* the filter after it has a number none of the reads took */
		assert(all_distinct(fk[FK_OUT].log, fk[FK_OUT].nlog));
	}
}

/* the kernel interrupts every filter dump */
static void tfilter_interrupted(struct fake_sock *f, const struct nlmsghdr *h)
{
	if (h->nlmsg_type == RTM_GETTFILTER) {
		fk_done(f, h->nlmsg_seq, NLM_F_DUMP_INTR);
		return;
	}
	fk_default(f, h);
}

static bool have_result(void)
{
	bool have;

	pthread_mutex_lock(&res_mtx);
	have = nresults > 0;
	pthread_mutex_unlock(&res_mtx);
	return have;
}

static struct event *tick_ev;

static void tick(struct event *ev)
{
	event_add_timer_msec(zrouter.master, tick, NULL, 50, &tick_ev);
}

/* zebra's main loop runs until done() is true, at most 10 s. */
static void run_main_until(bool (*done)(void))
{
	int64_t end = monotime(NULL) + 10;
	struct event ev;

	tick(NULL);
	while (!done() && monotime(NULL) < end && event_fetch(zrouter.master, &ev))
		event_call(&ev);
	event_cancel(&tick_ev);
	assert(done());
}

/*
 * zebra knows the kernel's filters only once every read of them
 * succeeded. The startup read of the qdiscs that failed is no inventory:
 * it is read again by itself, that read names the devices as the first one
 * would have, and once it and theirs succeeded zebra knows them. A device's filter read that failed is none either, until it is
 * read again: here the device is gone, so nothing is left to read.
 * Another device's filters are known meanwhile, those of all are not.
 */
static unsigned int qdiscs_failed, qdiscs_done;
static ifindex_t qdisc_named;

static int qdiscs_listed_cb(bool done)
{
	if (done)
		qdiscs_done++;
	else
		qdiscs_failed++;
	return 0;
}

/* before the word that the read is done */
static int qdisc_named_cb(ifindex_t ifindex)
{
	assert(!qdisc_named && !qdiscs_done);
	qdisc_named = ifindex;
	return 0;
}

/* one device has a qdisc for filters */
static void qdisc_of_a_device(struct fake_sock *f, const struct nlmsghdr *h)
{
	struct {
		struct nlmsghdr n;
		struct tcmsg t;
		char attrs[32];
	} m = {};

	if (h->nlmsg_type != RTM_GETQDISC) {
		fk_default(f, h);
		return;
	}
	m.n.nlmsg_len = NLMSG_LENGTH(sizeof(m.t));
	m.t.tcm_ifindex = 4343;
	nl_attr_put(&m.n, sizeof(m), TCA_KIND, "clsact", sizeof("clsact"));
	fk_reply(f, RTM_NEWQDISC, NLM_F_MULTI, h->nlmsg_seq, &m.t, m.n.nlmsg_len - NLMSG_LENGTH(0));
	fk_done(f, h->nlmsg_seq, 0);
}

static void tc_reads_known(void)
{
	struct zebra_dplane_ctx *r[2];

	hook_register(zebra_tc_qdiscs_listed, qdiscs_listed_cb);
	hook_register(zebra_tc_qdisc_listed, qdisc_named_cb);

	qdisc_interrupts = INT_MAX;
	fk_clear(qdisc_interrupted);
	zebra_tc_qdisc_read(zebra_ns_get());
	take_results(r, 2);
	for (int j = 0; j < 2; j++)
		if (dplane_ctx_get_op(r[j]) == DPLANE_OP_TC_QDISC_READ) {
			assert(dplane_ctx_get_status(r[j]) == ZEBRA_DPLANE_REQUEST_FAILURE);
			zebra_tc_qdisc_read_result(r[j]);
		}
	free_results(r, 2);
	assert(!zebra_tc_filters_known());
	assert(!zebra_tc_filters_known_on(4343));
	assert(qdiscs_failed == 1 && !qdiscs_done && !qdisc_named);

	/* read again, whole: its one device, and no second end of the startup reads */
	fk_clear(qdisc_of_a_device);
	run_main_until(have_result);
	take_results(r, 2);
	assert(dplane_ctx_get_op(r[0]) == DPLANE_OP_TC_QDISC_NOTIFY);
	zebra_tc_qdisc_handle_notify(r[0]);
	assert(qdisc_named == 4343);
	assert(dplane_ctx_get_op(r[1]) == DPLANE_OP_TC_QDISC_READ);
	assert(dplane_ctx_get_status(r[1]) == ZEBRA_DPLANE_REQUEST_SUCCESS);
	zebra_tc_qdisc_read_result(r[1]);
	free_results(r, 2);
	assert(qdiscs_failed == 1 && qdiscs_done == 1);
	hook_unregister(zebra_tc_qdiscs_listed, qdiscs_listed_cb);
	hook_unregister(zebra_tc_qdisc_listed, qdisc_named_cb);
	/* and the filters of that device */
	assert(!zebra_tc_filters_known() && !zebra_tc_filters_known_on(4343));
	take_results(r, 1);
	assert(dplane_ctx_get_op(r[0]) == DPLANE_OP_TC_FILTER_READ);
	assert(dplane_ctx_get_ifindex(r[0]) == 4343);
	zebra_tc_filter_read_result(r[0]);
	free_results(r, 1);
	assert(zebra_tc_filters_known());

	assert(zebra_tc_filters_known_on(4242) && zebra_tc_filters_known_on(4343));

	fk_clear(tfilter_interrupted);
	zebra_tc_filter_read(4242);
	assert(!zebra_tc_filters_known());
	assert(!zebra_tc_filters_known_on(4242) && zebra_tc_filters_known_on(4343));
	take_results(r, 1);
	assert(dplane_ctx_get_status(r[0]) == ZEBRA_DPLANE_REQUEST_FAILURE);
	zebra_tc_filter_read_result(r[0]);
	free_results(r, 1);
	assert(!zebra_tc_filters_known());
	assert(!zebra_tc_filters_known_on(4242) && zebra_tc_filters_known_on(4343));
	run_main_until(zebra_tc_filters_known);
	assert(zebra_tc_filters_known_on(4242));
	assert(count_type(&fk[FK_OUT], RTM_GETTFILTER) == NETLINK_TABLE_TRIES);
}

/* A command without NLM_F_ACK that worked: nothing comes back, it succeeded. */
static void write_without_ack(void)
{
	struct zebra_tc_filter c = filter(12);
	struct zebra_dplane_ctx *r[1];

	fk_clear(fk_default);
	dplane_tc_filter_add(&c);
	take_results(r, 1);
	assert(!(fk[FK_OUT].log[0].flags & NLM_F_ACK));
	assert(dplane_ctx_get_status(r[0]) == ZEBRA_DPLANE_REQUEST_SUCCESS);
	free_results(r, 1);
}

/*
 * Tagged MAC requests: published through the kernel provider, their
 * results come back to the result loop's routing point and go to their
 * registration by (class, id), once. Contexts without a class are not the
 * router's: today's dispatch takes them.
 */
static struct vrf tag_vrf = { .vrf_id = VRF_DEFAULT };
static struct interface tag_vxlan = { .name = "vxlan9", .ifindex = 21, .vrf = &tag_vrf };
static struct interface tag_br = { .name = "br9", .ifindex = 22, .vrf = &tag_vrf };
static const struct ethaddr tag_mac = { .octet = { 2, 0, 0, 0, 9, 1 } };
/* 192.0.2.9, set by tag_class() */
static struct ipaddr tag_vtep = { .ipa_type = IPADDR_V4 };

static struct {
	uint32_t id;
	enum zebra_dplane_result status;
	int error;
} tag_got[4];
static int tag_ngot;

static void tag_result(uint32_t id, struct zebra_dplane_ctx *ctx, void *arg)
{
	assert(tag_ngot < (int)array_size(tag_got));
	assert(arg == &tag_got);
	tag_got[tag_ngot].id = id;
	tag_got[tag_ngot].status = dplane_ctx_get_status(ctx);
	tag_got[tag_ngot].error = dplane_ctx_get_errno(ctx);
	tag_ngot++;
}

static uint8_t tag_class(void)
{
	static uint8_t cls;

	if (!cls) {
		tag_vtep.ipaddr_v4.s_addr = htonl(0xc0000209);
		cls = zevpn_req_register(tag_result, &tag_got);
	}
	assert(cls != 0);
	return cls;
}

/* the results of n requests, each through the routing point as the loop does */
static void tag_route(int n, int routed)
{
	struct zebra_dplane_ctx *r[4];
	int taken = 0;

	assert(n <= 4);
	take_results(r, n);
	for (int i = 0; i < n; i++)
		taken += zevpn_req_route(r[i]);
	assert(taken == routed);
	free_results(r, n);
}

/* News for a remote FIB and a kernel FDB notification: no class */
static void untagged_mac_results(void)
{
	struct zebra_dplane_ctx *notif = dplane_ctx_alloc();

	tag_class();
	fk_clear(fk_default);
	tag_ngot = 0;
	assert(dplane_rem_mac_net_del(&tag_vxlan, &tag_br, &tag_mac, 9, &tag_vtep) ==
	       ZEBRA_DPLANE_REQUEST_QUEUED);
	tag_route(1, 0);
	/* a notification is built from a fresh context, as netlink parsing does */
	dplane_ctx_set_op(notif, DPLANE_OP_NEIGH_INSTALL);
	assert(!zevpn_req_route(notif));
	dplane_ctx_fini(&notif);
	assert(tag_ngot == 0);
}

/* The device's row that goes alone, as FPM is told: NTF_SELF, no NTF_MASTER */
static void device_only_mac(void)
{
	struct zebra_dplane_ctx *ctx;
	uint8_t buf[512];
	struct nlmsghdr *h = (struct nlmsghdr *)buf;
	struct ndmsg *ndm;
	struct rtattr *tb[NDA_MAX + 1] = {};
	ssize_t len;

	fk_clear(fk_default);
	assert(dplane_rem_mac_net_del(&tag_vxlan, &tag_br, &tag_mac, 9, &tag_vtep) ==
	       ZEBRA_DPLANE_REQUEST_QUEUED);
	take_results(&ctx, 1);
	assert(!fk[FK_OUT].nlog && dplane_ctx_is_skip_kernel(ctx));
	len = netlink_macfdb_update_ctx(ctx, buf, sizeof(buf));
	assert(len > 0);
	assert(h->nlmsg_type == RTM_DELNEIGH);
	ndm = NLMSG_DATA(h);
	assert(ndm->ndm_flags & NTF_SELF);
	assert(!(ndm->ndm_flags & NTF_MASTER));
	netlink_parse_rtattr_flags(tb, NDA_MAX,
				   (struct rtattr *)((char *)ndm + NLMSG_ALIGN(sizeof(*ndm))),
				   h->nlmsg_len - NLMSG_LENGTH(sizeof(*ndm)), 0);
	assert(tb[NDA_MASTER]);
	assert(*(uint32_t *)RTA_DATA(tb[NDA_MASTER]) == (uint32_t)tag_br.ifindex);
	free_results(&ctx, 1);
}

/*
 * The link facts zebra's parser gives a context, from messages built as the
 * kernel sends them and handed to the production parser.
 */
struct lmsg {
	struct nlmsghdr h;
	struct ifinfomsg ifi;
	char attrs[512];
};

static void lm_init(struct lmsg *m, uint16_t type, uint8_t family, int ifindex, const char *name,
		    bool mtu)
{
	memset(m, 0, sizeof(*m));
	m->h.nlmsg_type = type;
	m->h.nlmsg_len = NLMSG_LENGTH(sizeof(m->ifi));
	m->ifi.ifi_family = family;
	m->ifi.ifi_index = ifindex;
	assert(nl_attr_put(&m->h, sizeof(*m), IFLA_IFNAME, name, strlen(name) + 1));
	if (mtu)
		assert(nl_attr_put32(&m->h, sizeof(*m), IFLA_MTU, 1500));
}

static void lm_u32(struct lmsg *m, int type, uint32_t value)
{
	assert(nl_attr_put32(&m->h, sizeof(*m), type, value));
}

static void lm_str(struct lmsg *m, int type, const char *value)
{
	assert(nl_attr_put(&m->h, sizeof(*m), type, value, strlen(value) + 1));
}

/* A nest without NLA_F_NESTED, as the kernel writes IFLA_LINKINFO and its data. */
static struct rtattr *lm_nest(struct lmsg *m, int type)
{
	struct rtattr *nest = NLMSG_TAIL(&m->h);

	assert(nl_attr_put(&m->h, sizeof(*m), type, NULL, 0));
	return nest;
}

static void lm_nest_end(struct lmsg *m, struct rtattr *nest)
{
	nl_attr_nest_end(&m->h, nest);
}

/* IFLA_LINKINFO with the kind, the slave kind and an empty slave data, each if given. */
static void lm_kinds(struct lmsg *m, const char *kind, const char *slave_kind)
{
	struct rtattr *li = lm_nest(m, IFLA_LINKINFO);

	if (kind)
		lm_str(m, IFLA_INFO_KIND, kind);
	if (slave_kind) {
		lm_str(m, IFLA_INFO_SLAVE_KIND, slave_kind);
		lm_nest_end(m, lm_nest(m, IFLA_INFO_SLAVE_DATA));
	}
	lm_nest_end(m, li);
}

/* IFLA_LINKINFO of kind with its IFLA_INFO_DATA holding one u32 attribute or two. */
static void lm_kind_data(struct lmsg *m, const char *kind, int t1, uint32_t v1, int t2, uint32_t v2)
{
	struct rtattr *li = lm_nest(m, IFLA_LINKINFO);
	struct rtattr *data;

	lm_str(m, IFLA_INFO_KIND, kind);
	data = lm_nest(m, IFLA_INFO_DATA);
	if (t1)
		lm_u32(m, t1, v1);
	if (t2)
		lm_u32(m, t2, v2);
	lm_nest_end(m, data);
	lm_nest_end(m, li);
}

static struct zebra_dplane_ctx *lm_parse(struct lmsg *m)
{
	struct zebra_dplane_ctx *ctx;

	assert(netlink_link_change(&m->h, 0, NULL) == 0);
	take_results(&ctx, 1);
	return ctx;
}

static void lm_check_new(const struct zebra_dplane_ctx *ctx, int ifindex, uint8_t family)
{
	assert(dplane_ctx_get_op(ctx) == DPLANE_OP_INTF_INSTALL);
	assert(dplane_ctx_get_status(ctx) == ZEBRA_DPLANE_REQUEST_QUEUED);
	assert(dplane_ctx_get_ifindex(ctx) == ifindex);
	assert(dplane_ctx_get_ifp_family(ctx) == family);
}

/* The master and slave type of a bridge, VRF and bond port, and of a port without master. */
static void link_masters(void)
{
	struct lmsg m;
	struct zebra_dplane_ctx *ctx;

	lm_init(&m, RTM_NEWLINK, AF_UNSPEC, 31, "port31", true);
	lm_u32(&m, IFLA_MASTER, 30);
	lm_kinds(&m, NULL, "bridge");
	ctx = lm_parse(&m);
	lm_check_new(ctx, 31, AF_UNSPEC);
	assert(dplane_ctx_get_ifp_master_ifindex(ctx) == 30);
	assert(dplane_ctx_get_ifp_zif_slave_type(ctx) == ZEBRA_IF_SLAVE_BRIDGE);
	assert(dplane_ctx_get_ifp_bridge_ifindex(ctx) == 30);
	assert(dplane_ctx_get_ifp_bond_ifindex(ctx) == IFINDEX_INTERNAL);
	dplane_ctx_fini(&ctx);

	lm_init(&m, RTM_NEWLINK, AF_UNSPEC, 32, "port32", true);
	lm_u32(&m, IFLA_MASTER, 40);
	lm_kinds(&m, NULL, "vrf");
	ctx = lm_parse(&m);
	lm_check_new(ctx, 32, AF_UNSPEC);
	assert(dplane_ctx_get_ifp_master_ifindex(ctx) == 40);
	assert(dplane_ctx_get_ifp_zif_slave_type(ctx) == ZEBRA_IF_SLAVE_VRF);
	assert(dplane_ctx_get_ifp_vrf_id(ctx) == 40);
	assert(dplane_ctx_get_ifp_bridge_ifindex(ctx) == IFINDEX_INTERNAL);
	dplane_ctx_fini(&ctx);

	lm_init(&m, RTM_NEWLINK, AF_UNSPEC, 33, "port33", true);
	lm_u32(&m, IFLA_MASTER, 41);
	lm_kinds(&m, NULL, "bond");
	ctx = lm_parse(&m);
	lm_check_new(ctx, 33, AF_UNSPEC);
	assert(dplane_ctx_get_ifp_master_ifindex(ctx) == 41);
	assert(dplane_ctx_get_ifp_zif_slave_type(ctx) == ZEBRA_IF_SLAVE_BOND);
	assert(dplane_ctx_get_ifp_bond_ifindex(ctx) == 41);
	dplane_ctx_fini(&ctx);

	lm_init(&m, RTM_NEWLINK, AF_UNSPEC, 34, "port34", true);
	lm_kinds(&m, "dummy", NULL);
	ctx = lm_parse(&m);
	lm_check_new(ctx, 34, AF_UNSPEC);
	assert(dplane_ctx_get_ifp_master_ifindex(ctx) == IFINDEX_INTERNAL);
	assert(dplane_ctx_get_ifp_zif_slave_type(ctx) == ZEBRA_IF_SLAVE_NONE);
	dplane_ctx_fini(&ctx);
}

/* A port of a master kind zebra does not know: the master is the kernel's, the slave type OTHER. */
static void link_other_masters(void)
{
	static const char *const slave_kinds[] = { "team", "openvswitch", NULL };
	struct lmsg m;
	struct zebra_dplane_ctx *ctx;

	for (size_t i = 0; i < array_size(slave_kinds); i++) {
		lm_init(&m, RTM_NEWLINK, AF_UNSPEC, 44, "port44", true);
		lm_u32(&m, IFLA_MASTER, 50);
		if (slave_kinds[i])
			lm_kinds(&m, NULL, slave_kinds[i]);
		ctx = lm_parse(&m);
		lm_check_new(ctx, 44, AF_UNSPEC);
		assert(dplane_ctx_get_ifp_zif_slave_type(ctx) == ZEBRA_IF_SLAVE_OTHER);
		assert(dplane_ctx_get_ifp_master_ifindex(ctx) == 50);
		assert(dplane_ctx_get_ifp_bridge_ifindex(ctx) == IFINDEX_INTERNAL);
		assert(dplane_ctx_get_ifp_bond_ifindex(ctx) == IFINDEX_INTERNAL);
		assert(dplane_ctx_get_ifp_vrf_id(ctx) == VRF_DEFAULT);
		dplane_ctx_fini(&ctx);
	}
}

/*
 * An IFLA_MASTER too short for an index, whatever the port's kind: the
 * message is no observation of the port, which would have no master in it
 * or the bytes after the attribute as one. The next message is taken.
 */
static void link_master_short(void)
{
	static const char *const slave_kinds[] = { "bridge", "vrf", "bond", "team", NULL };
	static const uint8_t bytes[sizeof(ifindex_t)] = { 0x31, 0x32, 0x33, 0x34 };
	struct lmsg m;
	struct zebra_dplane_ctx *ctx;

	for (size_t i = 0; i < array_size(slave_kinds); i++) {
		for (size_t len = 0; len <= sizeof(bytes); len++) {
			lm_init(&m, RTM_NEWLINK, AF_UNSPEC, 45, "port45", true);
			if (slave_kinds[i])
				lm_kinds(&m, NULL, slave_kinds[i]);
			assert(nl_attr_put(&m.h, sizeof(m), IFLA_MASTER, bytes, len));
			/* what a read past the attribute finds */
			memset((uint8_t *)&m + m.h.nlmsg_len, 0x7f, sizeof(ifindex_t));
			assert(netlink_link_change(&m.h, 0, NULL) == 0);
			assert(have_result() == (len == sizeof(bytes)));
			if (len < sizeof(bytes))
				continue;
			take_results(&ctx, 1);
			lm_check_new(ctx, 45, AF_UNSPEC);
			assert(!memcmp(&(ifindex_t){ dplane_ctx_get_ifp_master_ifindex(ctx) },
				       bytes, sizeof(bytes)));
			dplane_ctx_fini(&ctx);
		}
	}
}

/* The generic link of a VLAN, the typed link of a VXLAN and of a GRE device. */
static void link_lower_links(void)
{
	struct lmsg m;
	struct zebra_dplane_ctx *ctx;

	lm_init(&m, RTM_NEWLINK, AF_UNSPEC, 35, "vlan100", true);
	lm_u32(&m, IFLA_LINK, 5);
	lm_kind_data(&m, "vlan", IFLA_VLAN_ID, 100, 0, 0);
	ctx = lm_parse(&m);
	lm_check_new(ctx, 35, AF_UNSPEC);
	assert(dplane_ctx_get_ifp_zif_type(ctx) == ZEBRA_IF_VLAN);
	assert(dplane_ctx_get_ifp_link_ifindex(ctx) == 5);
	assert(dplane_ctx_get_ifp_vlan_info(ctx)->vid == 100);
	dplane_ctx_fini(&ctx);

	/* the kernel sends a VXLAN device's link in its own data only */
	lm_init(&m, RTM_NEWLINK, AF_UNSPEC, 36, "vxlan1000", true);
	lm_kind_data(&m, "vxlan", IFLA_VXLAN_ID, 1000, IFLA_VXLAN_LINK, 7);
	ctx = lm_parse(&m);
	lm_check_new(ctx, 36, AF_UNSPEC);
	assert(dplane_ctx_get_ifp_zif_type(ctx) == ZEBRA_IF_VXLAN);
	assert(dplane_ctx_get_ifp_link_ifindex(ctx) == IFINDEX_INTERNAL);
	assert(dplane_ctx_get_ifp_vxlan_info(ctx)->ifindex_link == 7);
	assert(!dplane_ctx_get_ifp_link_other_ns(ctx));
	dplane_ctx_fini(&ctx);

	lm_init(&m, RTM_NEWLINK, AF_UNSPEC, 37, "gre1", true);
	lm_kind_data(&m, "gre", IFLA_GRE_LINK, 8, 0, 0);
	ctx = lm_parse(&m);
	lm_check_new(ctx, 37, AF_UNSPEC);
	assert(dplane_ctx_get_ifp_zif_type(ctx) == ZEBRA_IF_GRE);
	assert(dplane_ctx_get_ifp_link_ifindex(ctx) == IFINDEX_INTERNAL);
	assert(dplane_ctx_get_ifp_gre_info(ctx)->ifindex_link == 8);
	dplane_ctx_fini(&ctx);
}

/*
 * A link in another namespace, with and without the kind's data, and a
 * VXLAN device whose data lacks the VNI: zebra keeps no link index. A
 * single VXLAN device needs no VNI: its link is read.
 */
static void link_other_namespace(void)
{
	struct lmsg m;
	struct zebra_dplane_ctx *ctx;
	struct rtattr *li, *data;

	lm_init(&m, RTM_NEWLINK, AF_UNSPEC, 38, "vxlan1001", true);
	lm_u32(&m, IFLA_LINK, 9);
	lm_u32(&m, IFLA_LINK_NETNSID, 1);
	lm_kind_data(&m, "vxlan", IFLA_VXLAN_ID, 1001, IFLA_VXLAN_LINK, 7);
	ctx = lm_parse(&m);
	lm_check_new(ctx, 38, AF_UNSPEC);
	assert(dplane_ctx_get_ifp_link_ifindex(ctx) == IFINDEX_INTERNAL);
	assert(dplane_ctx_get_ifp_vxlan_info(ctx)->ifindex_link == IFINDEX_INTERNAL);
	assert(dplane_ctx_get_ifp_link_other_ns(ctx));
	dplane_ctx_fini(&ctx);

	lm_init(&m, RTM_NEWLINK, AF_UNSPEC, 39, "gre2", true);
	lm_u32(&m, IFLA_LINK_NETNSID, 1);
	lm_kind_data(&m, "gre", IFLA_GRE_LINK, 8, 0, 0);
	ctx = lm_parse(&m);
	lm_check_new(ctx, 39, AF_UNSPEC);
	assert(dplane_ctx_get_ifp_gre_info(ctx)->ifindex_link == IFINDEX_INTERNAL);
	dplane_ctx_fini(&ctx);

	lm_init(&m, RTM_NEWLINK, AF_UNSPEC, 40, "vlan101", true);
	lm_u32(&m, IFLA_LINK, 5);
	lm_u32(&m, IFLA_LINK_NETNSID, 1);
	lm_kind_data(&m, "vlan", IFLA_VLAN_ID, 101, 0, 0);
	ctx = lm_parse(&m);
	lm_check_new(ctx, 40, AF_UNSPEC);
	assert(dplane_ctx_get_ifp_link_ifindex(ctx) == IFINDEX_INTERNAL);
	dplane_ctx_fini(&ctx);

	/* no IFLA_INFO_DATA: the VXLAN info stays empty, the other namespace is told all the same */
	lm_init(&m, RTM_NEWLINK, AF_UNSPEC, 41, "vxlan1002", true);
	lm_u32(&m, IFLA_LINK_NETNSID, 1);
	lm_kinds(&m, "vxlan", NULL);
	ctx = lm_parse(&m);
	lm_check_new(ctx, 41, AF_UNSPEC);
	assert(dplane_ctx_get_ifp_link_ifindex(ctx) == IFINDEX_INTERNAL);
	assert(dplane_ctx_get_ifp_vxlan_info(ctx)->ifindex_link == IFINDEX_INTERNAL);
	assert(dplane_ctx_get_ifp_link_other_ns(ctx));
	dplane_ctx_fini(&ctx);

	/* no VNI: the parse of the data stops before the link */
	lm_init(&m, RTM_NEWLINK, AF_UNSPEC, 42, "vxlan1003", true);
	lm_kind_data(&m, "vxlan", IFLA_VXLAN_LINK, 7, 0, 0);
	ctx = lm_parse(&m);
	lm_check_new(ctx, 42, AF_UNSPEC);
	assert(dplane_ctx_get_ifp_vxlan_info(ctx)->ifindex_link == IFINDEX_INTERNAL);
	dplane_ctx_fini(&ctx);

	/* a single VXLAN device has no VNI of its own: its data parses with the link */
	lm_init(&m, RTM_NEWLINK, AF_UNSPEC, 43, "vxlan-svd", true);
	li = lm_nest(&m, IFLA_LINKINFO);
	lm_str(&m, IFLA_INFO_KIND, "vxlan");
	data = lm_nest(&m, IFLA_INFO_DATA);
	assert(nl_attr_put8(&m.h, sizeof(m), IFLA_VXLAN_COLLECT_METADATA, 1));
	lm_u32(&m, IFLA_VXLAN_LINK, 7);
	lm_nest_end(&m, data);
	lm_nest_end(&m, li);
	ctx = lm_parse(&m);
	lm_check_new(ctx, 43, AF_UNSPEC);
	assert(dplane_ctx_get_ifp_vxlan_info(ctx)->vni_info.iftype == ZEBRA_VXLAN_IF_SVD);
	assert(dplane_ctx_get_ifp_vxlan_info(ctx)->ifindex_link == 7);
	dplane_ctx_fini(&ctx);
}

/* The link-namespace mark for every kind, with and without the kind's data */
static void link_namespace_marked(void)
{
	static const char *const kinds[] = {
		"vlan", "vxlan",  "gre",  "gretap", "ip6gre",	 "ip6gretap", "macvlan",
		"veth", "bridge", "bond", "dummy",  "wireguard", NULL,
	};
	struct lmsg m;
	struct zebra_dplane_ctx *ctx;

	for (size_t i = 0; i < array_size(kinds); i++)
		for (int other = 0; other < 2; other++) {
			lm_init(&m, RTM_NEWLINK, AF_UNSPEC, 45, "dev45", true);
			lm_u32(&m, IFLA_LINK, 5);
			if (other)
				lm_u32(&m, IFLA_LINK_NETNSID, 1);
			if (kinds[i])
				lm_kinds(&m, kinds[i], NULL);
			ctx = lm_parse(&m);
			lm_check_new(ctx, 45, AF_UNSPEC);
			assert(dplane_ctx_get_ifp_link_other_ns(ctx) == !!other);
			assert(dplane_ctx_get_ifp_link_ifindex(ctx) ==
			       (other ? IFINDEX_INTERNAL : 5));
			dplane_ctx_fini(&ctx);
		}
}

/*
 * Whether a VXLAN or GRE kind's own data with its link was read: a VXLAN
 * device's data with its VNI, a single VXLAN device's without one, a GRE
 * device's; not a VXLAN device's without its VNI, not a message without
 * the data, never another kind.
 */
static void link_typed_read(void)
{
	struct lmsg m;
	struct zebra_dplane_ctx *ctx;
	struct rtattr *li, *data;

	lm_init(&m, RTM_NEWLINK, AF_UNSPEC, 46, "vxlan1004", true);
	lm_kind_data(&m, "vxlan", IFLA_VXLAN_ID, 1004, IFLA_VXLAN_LINK, 7);
	ctx = lm_parse(&m);
	assert(dplane_ctx_get_ifp_typed_link_read(ctx));
	dplane_ctx_fini(&ctx);

	lm_init(&m, RTM_NEWLINK, AF_UNSPEC, 46, "vxlan1004", true);
	lm_kind_data(&m, "vxlan", IFLA_VXLAN_LINK, 7, 0, 0);
	ctx = lm_parse(&m);
	assert(!dplane_ctx_get_ifp_typed_link_read(ctx));
	dplane_ctx_fini(&ctx);

	lm_init(&m, RTM_NEWLINK, AF_UNSPEC, 46, "vxlan-svd", true);
	li = lm_nest(&m, IFLA_LINKINFO);
	lm_str(&m, IFLA_INFO_KIND, "vxlan");
	data = lm_nest(&m, IFLA_INFO_DATA);
	assert(nl_attr_put8(&m.h, sizeof(m), IFLA_VXLAN_COLLECT_METADATA, 1));
	lm_u32(&m, IFLA_VXLAN_LINK, 7);
	lm_nest_end(&m, data);
	lm_nest_end(&m, li);
	ctx = lm_parse(&m);
	assert(dplane_ctx_get_ifp_typed_link_read(ctx));
	assert(dplane_ctx_get_ifp_vxlan_info(ctx)->ifindex_link == 7);
	dplane_ctx_fini(&ctx);

	lm_init(&m, RTM_NEWLINK, AF_UNSPEC, 46, "vxlan1004", true);
	lm_kinds(&m, "vxlan", NULL);
	ctx = lm_parse(&m);
	assert(!dplane_ctx_get_ifp_typed_link_read(ctx));
	dplane_ctx_fini(&ctx);

	/* in another namespace the data is read, the link is not kept */
	lm_init(&m, RTM_NEWLINK, AF_UNSPEC, 46, "vxlan1004", true);
	lm_u32(&m, IFLA_LINK_NETNSID, 1);
	lm_kind_data(&m, "vxlan", IFLA_VXLAN_ID, 1004, IFLA_VXLAN_LINK, 7);
	ctx = lm_parse(&m);
	assert(dplane_ctx_get_ifp_typed_link_read(ctx));
	assert(dplane_ctx_get_ifp_link_other_ns(ctx));
	assert(dplane_ctx_get_ifp_vxlan_info(ctx)->ifindex_link == IFINDEX_INTERNAL);
	dplane_ctx_fini(&ctx);

	lm_init(&m, RTM_NEWLINK, AF_UNSPEC, 47, "gre3", true);
	lm_kind_data(&m, "gre", IFLA_GRE_LINK, 8, 0, 0);
	ctx = lm_parse(&m);
	assert(dplane_ctx_get_ifp_typed_link_read(ctx));
	dplane_ctx_fini(&ctx);

	lm_init(&m, RTM_NEWLINK, AF_UNSPEC, 47, "gre3", true);
	lm_kinds(&m, "ip6gretap", NULL);
	ctx = lm_parse(&m);
	assert(!dplane_ctx_get_ifp_typed_link_read(ctx));
	dplane_ctx_fini(&ctx);

	lm_init(&m, RTM_NEWLINK, AF_UNSPEC, 48, "vlan102", true);
	lm_u32(&m, IFLA_LINK, 5);
	lm_kind_data(&m, "vlan", IFLA_VLAN_ID, 102, 0, 0);
	ctx = lm_parse(&m);
	assert(!dplane_ctx_get_ifp_typed_link_read(ctx));
	dplane_ctx_fini(&ctx);
}

/* One attribute of a kind's data: octets as they are, or a number in host order */
struct dattr {
	enum { D_END, D_RAW, D_U16, D_U32, D_SHORT, D_LONG } form;
	int type;
	uint32_t num;
	size_t len;
	const char *raw;
};

#define RAW(t, octets) { .form = D_RAW, .type = t, .len = sizeof(octets) - 1, .raw = octets }
#define EMPTY(t)       RAW(t, "")
#define U16(t, v)      { .form = D_U16, .type = t, .num = v }
#define U32(t, v)      { .form = D_U32, .type = t, .num = v }
/* malformed: shorter than its header, longer than what is left of the nest */
#define SHORT { .form = D_SHORT }
#define LONG  { .form = D_LONG }

#define PER_VNI	       RAW(IFLA_VXLAN_COLLECT_METADATA, "\0")
#define SINGLE	       RAW(IFLA_VXLAN_COLLECT_METADATA, "\1")
#define ID(v)	       U32(IFLA_VXLAN_ID, v)
#define LOCAL(octets)  RAW(IFLA_VXLAN_LOCAL, octets)
#define LOCAL6(octets) RAW(IFLA_VXLAN_LOCAL6, octets)
#define PORT(octets)   RAW(IFLA_VXLAN_PORT, octets)
#define GROUP(octets)  RAW(IFLA_VXLAN_GROUP, octets)
#define V4	       "\x0a\0\0\1"
#define V6	       "\x20\1\x0d\xb8\0\0\0\0\0\0\0\0\0\0\0\1"
#define ZERO4	       "\0\0\0\0"
#define ZERO16	       ZERO4 ZERO4 ZERO4 ZERO4

struct data_row {
	const char *kind;
	/* no IFLA_INFO_DATA */
	bool no_data;
	struct dattr data[6];
	/* the facts that are known, see facts_str() */
	const char *want;
};

static const struct data_row data_rows[] = {
	/* what the kernel sends for a device with one VNI and for a single one */
	{ "vxlan",
	  false,
	  { ID(100), GROUP("\xef\1\1\1"), LOCAL(V4), PER_VNI, PORT("\x12\xb5") },
	  "mode=per-vni vni=100 source=10.0.0.1 port=4789 remote=239.1.1.1" },
	{ "vxlan",
	  false,
	  { ID(0), LOCAL6(V6), SINGLE, PORT("\x12\xb5") },
	  "mode=single vni=none source=2001:db8::1 port=4789 remote=none" },
	/* no data says nothing, empty data that there is no source */
	{ "vxlan", true, {}, "" },
	{ "vxlan", false, {}, "source=none" },
	/* the mode: absent, without its octet, any octet but 0 */
	{ "vxlan", false, { ID(100), LOCAL(V4), GROUP(V4) }, "source=10.0.0.1" },
	{ "vxlan", false, { ID(100), EMPTY(IFLA_VXLAN_COLLECT_METADATA) }, "source=none" },
	{ "vxlan",
	  false,
	  { RAW(IFLA_VXLAN_COLLECT_METADATA, "\7") },
	  "mode=single vni=none source=none remote=none" },
	/* a single device has no VNI and no remote of one, whatever the data says */
	{ "vxlan",
	  false,
	  { SINGLE, ID(100), GROUP(V4) },
	  "mode=single vni=none source=none remote=none" },
	{ "vxlan",
	  false,
	  { SINGLE, RAW(IFLA_VXLAN_ID, "\1"), GROUP("\1") },
	  "mode=single vni=none source=none remote=none" },
	/* the VNI: zero, the last one, one more, too short, absent */
	{ "vxlan", false, { PER_VNI, ID(0) }, "mode=per-vni vni=none source=none remote=none" },
	{ "vxlan",
	  false,
	  { PER_VNI, ID(16777215) },
	  "mode=per-vni vni=16777215 source=none remote=none" },
	{ "vxlan", false, { PER_VNI, ID(16777216) }, "mode=per-vni source=none remote=none" },
	{ "vxlan",
	  false,
	  { PER_VNI, RAW(IFLA_VXLAN_ID, "\1\0") },
	  "mode=per-vni source=none remote=none" },
	{ "vxlan", false, { PER_VNI }, "mode=per-vni source=none remote=none" },
	/* the source: zero, a wrong length, both families */
	{ "vxlan", false, { LOCAL(ZERO4) }, "source=none" },
	{ "vxlan", false, { LOCAL6(ZERO16) }, "source=none" },
	{ "vxlan", false, { LOCAL("\x0a\0\0") }, "" },
	{ "vxlan", false, { LOCAL(V6) }, "" },
	{ "vxlan", false, { LOCAL6(V4) }, "" },
	{ "vxlan", false, { LOCAL6(V6), LOCAL(V4) }, "source=10.0.0.1" },
	{ "vxlan", false, { LOCAL6(V6), LOCAL(ZERO4) }, "source=none" },
	{ "vxlan", false, { LOCAL6(V6), LOCAL("\x0a") }, "" },
	{ "vxlan", false, { LOCAL6(V4), LOCAL(V4) }, "source=10.0.0.1" },
	/* the port: network order, zero, too short, the source range is another one */
	{ "vxlan", false, { PORT("\0\1") }, "source=none port=1" },
	{ "vxlan", false, { PORT("\1\0") }, "source=none port=256" },
	{ "vxlan", false, { PORT("\xff\xff") }, "source=none port=65535" },
	{ "vxlan", false, { PORT("\0\0") }, "source=none port=none" },
	{ "vxlan", false, { PORT("\x12") }, "source=none" },
	{ "vxlan", false, { RAW(IFLA_VXLAN_PORT_RANGE, "\1\1\1\1") }, "source=none" },
	/* the remote: unicast, zero, a wrong length, IPv6 only */
	{ "vxlan",
	  false,
	  { PER_VNI, GROUP("\x0a\0\0\x09") },
	  "mode=per-vni source=none remote=10.0.0.9" },
	{ "vxlan", false, { PER_VNI, GROUP(ZERO4) }, "mode=per-vni source=none remote=none" },
	{ "vxlan", false, { PER_VNI, GROUP("\x0a\0\0") }, "mode=per-vni source=none" },
	{ "vxlan",
	  false,
	  { PER_VNI, RAW(IFLA_VXLAN_GROUP6, V6) },
	  "mode=per-vni source=none remote=none" },
	/* a malformed attribute hides what is behind it: nothing is none by absence */
	{ "vxlan",
	  false,
	  { PER_VNI, ID(100), LOCAL(V4), PORT("\x12\xb5"), SHORT },
	  "mode=per-vni vni=100 source=10.0.0.1 port=4789" },
	{ "vxlan",
	  false,
	  { PER_VNI, ID(100), LOCAL(V4), PORT("\x12\xb5"), LONG },
	  "mode=per-vni vni=100 source=10.0.0.1 port=4789" },
	{ "vxlan", false, { PER_VNI, SHORT, ID(100), LOCAL(V4) }, "mode=per-vni" },
	{ "vxlan", false, { PER_VNI, LONG, ID(100), LOCAL(V4) }, "mode=per-vni" },
	{ "vxlan", false, { PER_VNI, GROUP(V4), LOCAL6(V6), SHORT }, "mode=per-vni remote=10.0.0.1" },
	{ "vxlan", false, { LOCAL(ZERO4), SHORT }, "source=none" },
	{ "vxlan", false, { SINGLE, SHORT }, "mode=single vni=none remote=none" },
	{ "vxlan", false, { SHORT }, "" },
	{ "bridge", true, {}, "" },
	{ "bridge", false, {}, "" },
	{ "bridge", false, { RAW(IFLA_BR_VLAN_FILTERING, "\0") }, "filtering=off" },
	{ "bridge", false, { RAW(IFLA_BR_VLAN_FILTERING, "\1") }, "filtering=on" },
	{ "bridge", false, { RAW(IFLA_BR_VLAN_FILTERING, "\2") }, "" },
	{ "bridge", false, { RAW(IFLA_BR_VLAN_FILTERING, "\xff") }, "" },
	{ "bridge", false, { EMPTY(IFLA_BR_VLAN_FILTERING) }, "" },
	{ "bridge", false, { RAW(IFLA_BR_VLAN_FILTERING, "\1"), SHORT }, "filtering=on" },
	{ "bridge", false, { SHORT, RAW(IFLA_BR_VLAN_FILTERING, "\1") }, "" },
	{ "vlan", true, {}, "" },
	{ "vlan", false, {}, "" },
	{ "vlan", false, { U16(IFLA_VLAN_ID, 0) }, "vlan=0" },
	{ "vlan", false, { U16(IFLA_VLAN_ID, 100) }, "vlan=100" },
	{ "vlan", false, { U16(IFLA_VLAN_ID, 4094) }, "vlan=4094" },
	{ "vlan", false, { U16(IFLA_VLAN_ID, 4095) }, "" },
	{ "vlan", false, { U16(IFLA_VLAN_ID, 4096) }, "" },
	{ "vlan", false, { RAW(IFLA_VLAN_ID, "\1") }, "" },
	{ "vlan", false, { SHORT, U16(IFLA_VLAN_ID, 100) }, "" },
	/* the data of another kind is not read as one of these */
	{ "dummy", false, { U32(IFLA_VXLAN_ID, 100), PER_VNI, LOCAL(V4) }, "" },
	{ "macvlan", false, { U32(IFLA_MACVLAN_MODE, MACVLAN_MODE_BRIDGE) }, "" },
};

static void lm_dattr(struct lmsg *m, const struct dattr *d)
{
	struct rtattr *rta = NLMSG_TAIL(&m->h);

	switch (d->form) {
	case D_END:
		break;
	case D_RAW:
		assert(nl_attr_put(&m->h, sizeof(*m), d->type, d->raw, d->len));
		break;
	case D_U16:
		assert(nl_attr_put16(&m->h, sizeof(*m), d->type, d->num));
		break;
	case D_U32:
		lm_u32(m, d->type, d->num);
		break;
	case D_SHORT:
	case D_LONG:
		rta->rta_type = IFLA_VXLAN_LOCAL;
		rta->rta_len = d->form == D_SHORT ? 3 : 200;
		m->h.nlmsg_len = NLMSG_ALIGN(m->h.nlmsg_len) + sizeof(*rta);
		break;
	}
}

/* The facts that are known, in one order, "none" or the value */
static const char *facts_str(const struct zevpn_link_facts *f, char *buf, size_t len)
{
	static const char *const filterings[] = { NULL, "off", "on" };
	static const char *const modes[] = { NULL, "per-vni", "single" };
	size_t n = 0;

	buf[0] = '\0';
#define KNOWN(fact, name, fmt, ...)                                                               \
	do {                                                                                      \
		if ((fact) == ZEVPN_FACT_NONE)                                                    \
			n += snprintfrr(buf + n, len - n, " %s=none", name);                      \
		else if ((fact) == ZEVPN_FACT_VALUE)                                              \
			n += snprintfrr(buf + n, len - n, " %s=" fmt, name, __VA_ARGS__);         \
	} while (0)
	KNOWN(f->mac_fact, "mac", "%pEA", &f->mac);
	KNOWN(f->vlan_id_fact, "vlan", "%u", f->vlan_id);
	if (f->filtering)
		n += snprintfrr(buf + n, len - n, " filtering=%s", filterings[f->filtering]);
	if (f->vxlan_mode)
		n += snprintfrr(buf + n, len - n, " mode=%s", modes[f->vxlan_mode]);
	KNOWN(f->vni_fact, "vni", "%u", f->vni);
	KNOWN(f->source_fact, "source", "%pIA", &f->source);
	KNOWN(f->udp_port_fact, "port", "%u", f->udp_port);
	KNOWN(f->remote_fact, "remote", "%pI4", &f->remote);
#undef KNOWN
	return n ? buf + 1 : buf;
}

/* A fact that is no value holds no octet of one */
static void check_no_stray_value(const struct zevpn_link_facts *f)
{
	static const struct ipaddr no_source;

	assert(f->mac_fact == ZEVPN_FACT_VALUE || is_zero_mac(&f->mac));
	assert(f->vlan_id_fact == ZEVPN_FACT_VALUE || !f->vlan_id);
	assert(f->vni_fact == ZEVPN_FACT_VALUE || !f->vni);
	assert(f->source_fact == ZEVPN_FACT_VALUE ||
	       !memcmp(&f->source, &no_source, sizeof(no_source)));
	assert(f->udp_port_fact == ZEVPN_FACT_VALUE || !f->udp_port);
	assert(f->remote_fact == ZEVPN_FACT_VALUE || !f->remote.s_addr);
}

static void facts_are(struct lmsg *m, const char *what, size_t row, const char *want)
{
	struct zebra_dplane_ctx *ctx = lm_parse(m);
	const struct zevpn_link_facts *f = dplane_ctx_get_ifp_link_facts(ctx);
	char buf[256];
	const char *have = facts_str(f, buf, sizeof(buf));

	if (strcmp(have, want))
		fprintf(stderr, "%s row %zu: \"%s\", not \"%s\"\n", what, row, have, want);
	assert(!strcmp(have, want));
	check_no_stray_value(f);
	dplane_ctx_fini(&ctx);
}

/*
 * What a link message says of a VXLAN device, a bridge and a VLAN device:
 * each fact by its own attribute, unknown where the message does not say
 * it or where it cannot be read.
 */
static void link_data_facts(void)
{
	struct lmsg m;
	struct rtattr *li, *data;

	for (size_t i = 0; i < array_size(data_rows); i++) {
		const struct data_row *r = &data_rows[i];

		lm_init(&m, RTM_NEWLINK, AF_UNSPEC, 49, "dev49", true);
		li = lm_nest(&m, IFLA_LINKINFO);
		lm_str(&m, IFLA_INFO_KIND, r->kind);
		if (!r->no_data) {
			data = lm_nest(&m, IFLA_INFO_DATA);
			for (size_t j = 0; j < array_size(r->data); j++)
				lm_dattr(&m, &r->data[j]);
			lm_nest_end(&m, data);
		}
		lm_nest_end(&m, li);
		facts_are(&m, "data", i, r->want);
	}
}

/*
 * The Ethernet address of a device of any kind. An address of another
 * length is none on a link that is not Ethernet, and unreadable on one
 * that is.
 */
static void link_mac_facts(void)
{
	static const struct {
		unsigned short hw_type;
		int len;
		const char *octets;
		const char *want;
	} rows[] = {
		{ ARPHRD_ETHER, 6, "\2\0\0\0\0\1", "mac=02:00:00:00:00:01" },
		{ ARPHRD_ETHER, 6, "\0\0\0\0\0\0", "mac=none" },
		{ ARPHRD_ETHER, 5, "\2\0\0\0\0", "" },
		{ ARPHRD_ETHER, 0, "", "" },
		{ ARPHRD_ETHER, 8, "\2\0\0\0\0\1\0\0", "" },
		{ ARPHRD_ETHER, -1, NULL, "" },
		{ ARPHRD_LOOPBACK, 6, "\0\0\0\0\0\0", "mac=none" },
		{ ARPHRD_IPGRE, 4, "\x0a\0\0\1", "mac=none" },
		{ ARPHRD_INFINIBAND, 20, "\2\0\0\0\0\1\2\3\4\5\6\7\x8\x9\xa\xb\xc\xd\xe\xf",
		  "mac=none" },
		{ ARPHRD_INFINIBAND, 32, V6 V6, "mac=none" },
		{ ARPHRD_IPGRE, -1, NULL, "" },
	};
	struct lmsg m;

	for (size_t i = 0; i < array_size(rows); i++) {
		lm_init(&m, RTM_NEWLINK, AF_UNSPEC, 50, "dev50", true);
		m.ifi.ifi_type = rows[i].hw_type;
		if (rows[i].len >= 0)
			assert(nl_attr_put(&m.h, sizeof(m), IFLA_ADDRESS, rows[i].octets,
					   rows[i].len));
		facts_are(&m, "address", i, rows[i].want);
	}
}

/* A message that is no install of AF_UNSPEC with its data says no fact. */
static void link_no_facts(void)
{
	static const struct {
		uint16_t type;
		uint8_t family;
	} rows[] = {
		{ RTM_NEWLINK, AF_BRIDGE },
		{ RTM_DELLINK, AF_BRIDGE },
		{ RTM_DELLINK, AF_UNSPEC },
	};
	struct lmsg m;

	for (size_t i = 0; i < array_size(rows); i++) {
		lm_init(&m, rows[i].type, rows[i].family, 51, "vxlan51", true);
		m.ifi.ifi_type = ARPHRD_ETHER;
		assert(nl_attr_put(&m.h, sizeof(m), IFLA_ADDRESS, "\2\0\0\0\0\1", 6));
		lm_kind_data(&m, "vxlan", IFLA_VXLAN_ID, 51, IFLA_VXLAN_LINK, 7);
		facts_are(&m, "message", i, "");
	}
}

#undef RAW
#undef EMPTY
#undef U16
#undef U32
#undef SHORT
#undef LONG
#undef PER_VNI
#undef SINGLE
#undef ID
#undef LOCAL
#undef LOCAL6
#undef PORT
#undef GROUP
#undef V4
#undef V6
#undef ZERO4
#undef ZERO16

/*
 * The operation and family of every message the parser passes: AF_BRIDGE
 * is an install from either message type, AF_INET6 and AF_UNSPEC follow the
 * type, and a delete carries no master.
 */
static void link_families(void)
{
	static const struct {
		uint16_t type;
		uint8_t family;
		enum dplane_op_e op;
	} rows[] = {
		{ RTM_NEWLINK, AF_BRIDGE, DPLANE_OP_INTF_INSTALL },
		{ RTM_DELLINK, AF_BRIDGE, DPLANE_OP_INTF_INSTALL },
		{ RTM_NEWLINK, AF_INET6, DPLANE_OP_INTF_INSTALL },
		{ RTM_DELLINK, AF_INET6, DPLANE_OP_INTF_DELETE },
		{ RTM_NEWLINK, AF_UNSPEC, DPLANE_OP_INTF_INSTALL },
		{ RTM_DELLINK, AF_UNSPEC, DPLANE_OP_INTF_DELETE },
	};
	struct lmsg m;
	struct zebra_dplane_ctx *ctx;

	for (size_t i = 0; i < array_size(rows); i++) {
		lm_init(&m, rows[i].type, rows[i].family, 31, "port31", true);
		lm_u32(&m, IFLA_MASTER, 30);
		lm_kinds(&m, NULL, "bridge");
		ctx = lm_parse(&m);
		assert(dplane_ctx_get_op(ctx) == rows[i].op);
		assert(dplane_ctx_get_status(ctx) == ZEBRA_DPLANE_REQUEST_QUEUED);
		assert(dplane_ctx_get_ifindex(ctx) == 31);
		assert(dplane_ctx_get_ifp_family(ctx) == rows[i].family);
		if (rows[i].op == DPLANE_OP_INTF_DELETE)
			assert(dplane_ctx_get_ifp_master_ifindex(ctx) == IFINDEX_INTERNAL);
		dplane_ctx_fini(&ctx);
	}
}

/*
 * What the kernel answers about the VLANs of a bridge port: msgs messages
 * for each read, then how it ends. The messages have bytes that name the
 * port, the read and the message, and an odd length: nothing on the way
 * to zebra looks into them. A request takes usec of the held clock.
 */
enum pv_end {
	PV_DONE,
	PV_NO_END,
	PV_ERROR_IN_DONE,
	PV_ERROR,
	/* the last message without its end, then as PV_DONE and PV_ERROR */
	PV_CUT,
	PV_CUT_AND_ERROR
};

struct pv_kernel_port {
	ifindex_t ifindex;
	int msgs;
	int64_t usec;
	/* the read with another end than PV_DONE, 0 or 1 */
	int bad_read;
	enum pv_end end;
	int err;
};

static const struct pv_kernel_port *pv_ports;
static size_t pv_nports;
/* the indexes asked for */
static ifindex_t pv_asked[FK_LOG];
static int pv_nasked;

struct pv_msg {
	struct br_vlan_msg bvm;
	uint8_t bytes[7];
};

static struct pv_msg pv_msg_of(ifindex_t ifindex, int read, int msg)
{
	struct pv_msg m = { .bvm = { .family = AF_BRIDGE, .ifindex = ifindex } };

	memset(m.bytes, 0xe0 + read, sizeof(m.bytes));
	m.bytes[0] = ifindex;
	m.bytes[6] = msg;
	return m;
}

#define PV_MSG_LEN (sizeof(struct br_vlan_msg) + 7)

static void port_vlans(struct fake_sock *f, const struct nlmsghdr *h)
{
	const struct br_vlan_msg *bvm = NLMSG_DATA(h);
	const struct rtattr *a =
		(const struct rtattr *)((const char *)h + NLMSG_SPACE(sizeof(*bvm)));
	const struct pv_kernel_port *p = NULL;
	int read = 0;

	if (h->nlmsg_type != RTM_GETVLAN) {
		fk_default(f, h);
		return;
	}
	/*
	 * One port's whole table, with statistics: only then no VLAN without a
	 * VNI is joined with one of VNI 1.
	 */
	assert((h->nlmsg_flags & NLM_F_DUMP) == NLM_F_DUMP && bvm->family == AF_BRIDGE);
	assert(h->nlmsg_len == NLMSG_SPACE(sizeof(*bvm)) + RTA_LENGTH(sizeof(uint32_t)));
	assert(a->rta_type == BRIDGE_VLANDB_DUMP_FLAGS &&
	       a->rta_len == RTA_LENGTH(sizeof(uint32_t)));
	assert(*(const uint32_t *)RTA_DATA(a) == BRIDGE_VLANDB_DUMPF_STATS);
	for (int i = 0; i < pv_nasked; i++)
		read += pv_asked[i] == (ifindex_t)bvm->ifindex;
	pv_asked[pv_nasked++] = bvm->ifindex;
	for (size_t i = 0; i < pv_nports; i++)
		if (pv_ports[i].ifindex == (ifindex_t)bvm->ifindex)
			p = &pv_ports[i];
	assert(p && read < DPLANE_PORT_VLAN_READS);
	clock_move(p->usec);
	for (int i = 0; i < p->msgs; i++) {
		struct pv_msg m = pv_msg_of(p->ifindex, read, i);

		fk_reply(f, RTM_NEWVLAN, NLM_F_MULTI, h->nlmsg_seq, &m, PV_MSG_LEN);
	}
	if (read == p->bad_read && (p->end == PV_CUT || p->end == PV_CUT_AND_ERROR))
		fk_cut(f);
	switch (read == p->bad_read ? p->end : PV_DONE) {
	case PV_DONE:
	case PV_CUT:
		fk_done(f, h->nlmsg_seq, 0);
		break;
	case PV_NO_END:
		break;
	case PV_ERROR_IN_DONE:
		fk_done_err(f, h->nlmsg_seq, -p->err);
		break;
	case PV_ERROR:
	case PV_CUT_AND_ERROR:
		fk_error(f, h, h->nlmsg_seq, -p->err);
		break;
	}
}

/* Ask for the n ports of the kernel. */
static void pv_ask(const struct pv_kernel_port *ports, size_t n)
{
	struct dplane_port_vlan_ask asks[DPLANE_PORT_VLAN_PORTS];

	assert(n <= array_size(asks));
	pv_ports = ports;
	pv_nports = n;
	pv_nasked = 0;
	for (size_t i = 0; i < n; i++)
		asks[i] =
			(struct dplane_port_vlan_ask){ .ifindex = ports[i].ifindex,
						       .incarnation = INT64_MAX - ports[i].ifindex,
						       .attachment = 1000 + ports[i].ifindex };
	assert(dplane_port_vlan_read(asks, n) == ZEBRA_DPLANE_REQUEST_QUEUED);
}

/* The ports of an answer, each the one asked for. */
static struct dplane_port_vlan *pv_answer(struct zebra_dplane_ctx *ctx)
{
	struct dplane_port_vlan *ports;
	unsigned int n;

	assert(dplane_ctx_get_op(ctx) == DPLANE_OP_PORT_VLAN_READ);
	ports = dplane_ctx_get_port_vlans(ctx, &n);
	assert(n == pv_nports);
	for (unsigned int i = 0; i < n; i++) {
		assert(ports[i].ask.ifindex == pv_ports[i].ifindex);
		assert(ports[i].ask.incarnation == INT64_MAX - pv_ports[i].ifindex);
		assert(ports[i].ask.attachment == 1000 + (int64_t)pv_ports[i].ifindex);
	}
	return ports;
}

/* The read is whole and has the kernel's messages, byte for byte. */
static void pv_whole(const struct dplane_port_vlan *p, int read, int msgs)
{
	const struct dplane_port_vlan_dump *d = &p->reads[read];
	const struct nlmsghdr *h = (const struct nlmsghdr *)d->msgs;
	size_t rest = d->len;

	assert(d->asked && d->answered && d->err == 0);
	for (int i = 0; i < msgs; i++) {
		struct pv_msg want = pv_msg_of(p->ask.ifindex, read, i);

		assert(rest >= NLMSG_SPACE(PV_MSG_LEN));
		assert(h->nlmsg_type == RTM_NEWVLAN && h->nlmsg_len == NLMSG_LENGTH(PV_MSG_LEN));
		assert(!memcmp(NLMSG_DATA(h), &want, PV_MSG_LEN));
		h = (const struct nlmsghdr *)((const char *)h + NLMSG_SPACE(PV_MSG_LEN));
		rest -= NLMSG_SPACE(PV_MSG_LEN);
	}
	assert(rest == 0);
}

static void pv_not_reached(const struct dplane_port_vlan *p)
{
	assert(!timerisset(&p->began));
	for (int i = 0; i < DPLANE_PORT_VLAN_READS; i++)
		assert(!p->reads[i].asked && !p->reads[i].err && !p->reads[i].len);
}

static int pv_count_blocks(void *arg, struct memgroup *mg, struct memtype *mt)
{
	if (mt && !strcmp(mt->name, "DPlane port VLANs"))
		*(size_t *)arg = mt->n_alloc;
	return 0;
}

static size_t pv_blocks(void)
{
	size_t n = SIZE_MAX;

	qmem_walk(pv_count_blocks, &n);
	return n;
}

/*
 * Two ports, one with an answer of three messages: each is read twice, the
 * second time right behind the first, with a number of its own for each
 * request. zebra gets the messages as the kernel sent them, when each
 * port's first read began and what the reads took. They are freed with the
 * context, whoever looked at them.
 */
static void port_vlans_read_twice(void)
{
	static const struct pv_kernel_port ports[] = {
		{ .ifindex = 7, .msgs = 3, .usec = 100 },
		{ .ifindex = 9, .msgs = 0, .usec = 30 },
	};
	const struct fk_msg *log = fk[FK_OUT].log;
	struct dplane_port_vlan *p;
	struct zebra_dplane_ctx *r[1];
	struct timeval apart;
	int64_t began;

	fk_clear(port_vlans);
	clock_hold();
	began = clock_move(0);
	pv_ask(ports, array_size(ports));
	take_results(r, 1);
	clock_release();
	p = pv_answer(r[0]);
	assert(pv_nasked == 4);
	assert(pv_asked[0] == 7 && pv_asked[1] == 7 && pv_asked[2] == 9 && pv_asked[3] == 9);
	for (int i = 1; i < 4; i++)
		assert(log[i].seq == log[0].seq + i);
	for (int i = 0; i < 2; i++) {
		pv_whole(&p[0], i, 3);
		pv_whole(&p[1], i, 0);
	}
	assert(p[0].began.tv_sec * 1000000LL + p[0].began.tv_usec == began);
	timersub(&p[1].began, &p[0].began, &apart);
	assert(apart.tv_sec == 0 && apart.tv_usec == 200);
	assert(dplane_ctx_get_port_vlan_read_usec(r[0]) == 260);
	/* the ports and the two reads with messages */
	assert(pv_blocks() == 3);
	free_results(r, 1);
	assert(pv_blocks() == 0);
}

/*
 * The most ports of one question have 64 numbers, reserved when it is
 * asked: the next context's number is behind them, and they do not go over
 * the number 0 when the count starts anew.
 */
static void port_vlans_numbers(void)
{
	struct zebra_ns *zns = zebra_ns_get();
	struct pv_kernel_port ports[DPLANE_PORT_VLAN_PORTS] = {};
	const int requests = DPLANE_PORT_VLAN_PORTS * DPLANE_PORT_VLAN_READS;
	const struct fk_msg *log = fk[FK_OUT].log;
	struct zebra_tc_filter c = filter(11);
	struct zebra_dplane_ctx *r[2];

	for (size_t i = 0; i < array_size(ports); i++)
		ports[i].ifindex = 7 + i;
	for (int wrap = 0; wrap < 2; wrap++) {
		if (wrap)
			zns->netlink_dplane_out.seq = UINT32_MAX - 10;
		fk_clear(port_vlans);
		clock_hold();
		pv_ask(ports, array_size(ports));
		dplane_tc_filter_add(&c);
		take_results(r, 2);
		clock_release();
		assert(fk[FK_OUT].nlog == requests + 1);
		assert(all_distinct(log, requests + 1));
		for (int i = 0; i <= requests; i++)
			assert(log[i].seq == log[0].seq + i);
		assert(!wrap || log[0].seq == 1);
		free_results(r, 2);
	}
}

/*
 * No port is started once the reads took 3 ms, but the first one is read
 * whatever it takes. The others come back as not reached.
 */
static void port_vlans_time(void)
{
	static const struct {
		int64_t usec; /* of one request */
		size_t ports, reached;
	} rows[] = {
		{ 0, 32, 32 },	{ 1000, 5, 2 }, { 1500, 5, 1 }, { 1499, 5, 2 },
		{ 46, 32, 32 }, { 50, 32, 30 }, { 9000, 3, 1 }, { 9000, 1, 1 },
	};
	struct pv_kernel_port ports[DPLANE_PORT_VLAN_PORTS];
	struct zebra_dplane_ctx *r[1];

	for (size_t i = 0; i < array_size(rows); i++) {
		struct dplane_port_vlan *p;

		for (size_t n = 0; n < rows[i].ports; n++)
			ports[n] = (struct pv_kernel_port){ .ifindex = 7 + n,
							    .msgs = 1,
							    .usec = rows[i].usec };
		fk_clear(port_vlans);
		clock_hold();
		pv_ask(ports, rows[i].ports);
		take_results(r, 1);
		clock_release();
		p = pv_answer(r[0]);
		for (size_t n = 0; n < rows[i].ports; n++) {
			if (n >= rows[i].reached) {
				pv_not_reached(&p[n]);
				continue;
			}
			pv_whole(&p[n], 0, 1);
			pv_whole(&p[n], 1, 1);
		}
		assert(pv_nasked == 2 * (int)rows[i].reached);
		assert(dplane_ctx_get_port_vlan_read_usec(r[0]) ==
		       2 * (int64_t)rows[i].reached * rows[i].usec);
		free_results(r, 1);
	}
}

/*
 * A read that ends with an error, without an end or with a part of it cut
 * off has the errno and no message, and says if the errno is one the kernel
 * reported. It is not asked again, also for an errno that can pass, and no
 * second read follows a first one that failed. The port behind it is read
 * as ever: what was left of the broken answer is off the socket.
 */
static void port_vlans_read_fails(void)
{
	static const struct {
		enum pv_end end;
		int err, want;
		bool answered;
	} rows[] = {
		{ PV_NO_END, 0, EIO, false },
		{ PV_ERROR_IN_DONE, EIO, EIO, true },
		{ PV_ERROR, EIO, EIO, true },
		{ PV_ERROR_IN_DONE, EINVAL, EINVAL, true },
		{ PV_ERROR_IN_DONE, ENODEV, ENODEV, true },
		{ PV_ERROR_IN_DONE, EINTR, EINTR, true },
		{ PV_ERROR, EINVAL, EINVAL, true },
		{ PV_ERROR, EOPNOTSUPP, EOPNOTSUPP, true },
		{ PV_ERROR, EBUSY, EBUSY, true },
		{ PV_CUT, 0, EMSGSIZE, false },
		{ PV_ERROR, EMSGSIZE, EMSGSIZE, true },
		{ PV_CUT_AND_ERROR, EINVAL, EINVAL, true },
	};
	struct zebra_dplane_ctx *r[1];

	for (size_t i = 0; i < array_size(rows); i++)
		for (int bad = 0; bad < 2; bad++) {
			const struct pv_kernel_port ports[] = {
				{ .ifindex = 7,
				  .msgs = 2,
				  .bad_read = bad,
				  .end = rows[i].end,
				  .err = rows[i].err },
				{ .ifindex = 9, .msgs = 1 },
			};
			struct dplane_port_vlan *p;

			fk_clear(port_vlans);
			clock_hold();
			pv_ask(ports, array_size(ports));
			take_results(r, 1);
			clock_release();
			p = pv_answer(r[0]);
			assert(p[0].reads[bad].asked && p[0].reads[bad].err == -rows[i].want);
			assert(p[0].reads[bad].answered == rows[i].answered);
			assert(p[0].reads[bad].len == 0);
			if (bad)
				pv_whole(&p[0], 0, 2);
			else
				assert(!p[0].reads[1].asked);
			pv_whole(&p[1], 0, 1);
			pv_whole(&p[1], 1, 1);
			assert(pv_nasked == bad + 3);
			free_results(r, 1);
		}
}

/* The question waits 15 s behind a write: that is no time of its reads. */
static void port_vlans_wait_in_queue(void)
{
	static const struct pv_kernel_port ports[] = { { .ifindex = 7, .msgs = 1, .usec = 40 } };
	struct zebra_dplane_ctx *r[2];
	int64_t asked;

	fk_clear(port_vlans);
	clock_hold();
	gate_hold();
	asked = clock_move(0);
	pv_ask(ports, array_size(ports));
	clock_move(15 * 1000000);
	gate_open();
	take_results(r, 2);
	clock_release();
	for (int i = 0; i < 2; i++) {
		const struct dplane_port_vlan *p;

		if (dplane_ctx_get_op(r[i]) != DPLANE_OP_PORT_VLAN_READ)
			continue;
		p = pv_answer(r[i]);
		assert(p->began.tv_sec * 1000000LL + p->began.tv_usec == asked + 15 * 1000000);
		assert(dplane_ctx_get_port_vlan_read_usec(r[i]) == 80);
	}
	free_results(r, 2);
}

/* ---- zebra's own tc filters ---- */

/* What the kernel has at the hooks of device 5, and how it answers. */
static struct {
	const char *kind; /* NULL: no qdisc, place_err says why */
	int place_err;
	/* what comes for the place: an acknowledgement alone, or nothing at all */
	bool silent;
	bool mute;
	bool shared[2];
	/* the hook's filters: an error, how many dumps are interrupted, a stray device */
	int hook_err[2];
	int interrupted[2];
	bool stray[2];
	bool empty[2];
	/* the acknowledgement behind the message about the place: an error, or none comes */
	int place_ack;
	bool no_ack;
	int write_err;
	/* a write is not answered at all */
	bool write_mute;
} tck;

static int tck_asked[2];
/* what somebody else does at the device once the place was told */
static void (*tck_then)(void);

static int tck_hook(const struct tcmsg *t)
{
	return t->tcm_parent == TC_H_MAKE(TC_H_CLSACT, TC_H_MIN_EGRESS);
}

/* The filter the hook has: the jump at the egress, a clear at the ingress. */
static struct zebra_tc_own tck_filter(int hook)
{
	struct zebra_tc_own own;

	assert(zebra_tc_own_make(&own, hook ? ZEBRA_TC_ROW_JUMP : ZEBRA_TC_ROW_CLEAR,
				 hook ? TC_FILTER_PARENT_CLSACT_EGRESS
				      : TC_FILTER_PARENT_CLSACT_INGRESS,
				 0, NULL));
	return own;
}

static void tck_place(struct fake_sock *f, const struct nlmsghdr *h)
{
	union {
		struct nlmsghdr n;
		char data[256];
	} m = {};
	struct tcmsg *t = NLMSG_DATA(&m.n);

	assert((h->nlmsg_flags & (NLM_F_ECHO | NLM_F_ACK)) == (NLM_F_ECHO | NLM_F_ACK));
	if (tck.mute)
		return;
	if (!tck.kind) {
		fk_error(f, h, h->nlmsg_seq, tck.place_err);
		return;
	}
	m.n.nlmsg_len = NLMSG_LENGTH(sizeof(*t));
	*t = *(const struct tcmsg *)NLMSG_DATA(h);
	nl_attr_put(&m.n, sizeof(m), TCA_KIND, tck.kind, strlen(tck.kind) + 1);
	for (int i = 0; i < 2; i++)
		if (tck.shared[i])
			nl_attr_put32(&m.n, sizeof(m), i ? TCA_EGRESS_BLOCK : TCA_INGRESS_BLOCK, 7);
	if (!tck.silent)
		fk_reply(f, RTM_NEWQDISC, 0, h->nlmsg_seq, t, m.n.nlmsg_len - NLMSG_HDRLEN);
	if (!tck.no_ack)
		fk_error(f, h, h->nlmsg_seq, tck.place_ack);
}

static void tck_filters(struct fake_sock *f, const struct nlmsghdr *h)
{
	const struct tcmsg *asked = NLMSG_DATA(h);
	const int hook = tck_hook(asked);
	const struct zebra_tc_own own = tck_filter(hook);
	union {
		struct nlmsghdr n;
		char data[512];
	} m;
	struct tcmsg *t = NLMSG_DATA(&m.n);

	tck_asked[hook]++;
	if (tck.hook_err[hook]) {
		fk_error(f, h, h->nlmsg_seq, tck.hook_err[hook]);
		return;
	}
	assert(netlink_tc_own_put(&own, asked->tcm_ifindex + tck.stray[hook], &m, sizeof(m)));
	if (!tck.empty[hook])
		fk_reply(f, RTM_NEWTFILTER, NLM_F_MULTI, h->nlmsg_seq, t,
			 m.n.nlmsg_len - NLMSG_HDRLEN);
	fk_done(f, h->nlmsg_seq, tck.interrupted[hook]-- > 0 ? NLM_F_DUMP_INTR : 0);
}

static void tc_own_kernel(struct fake_sock *f, const struct nlmsghdr *h)
{
	switch (h->nlmsg_type) {
	case RTM_GETQDISC: {
		void (*then)(void) = tck_then;

		tck_place(f, h);
		tck_then = NULL;
		if (then)
			then();
		break;
	}
	case RTM_GETTFILTER:
		tck_filters(f, h);
		break;
	case RTM_NEWQDISC:
	case RTM_NEWTFILTER:
	case RTM_DELTFILTER:
		assert(h->nlmsg_flags & NLM_F_ACK);
		if (!tck.write_mute)
			fk_error(f, h, h->nlmsg_seq, tck.write_err);
		break;
	default:
		fk_default(f, h);
		break;
	}
}

static void tck_reset(const char *kind)
{
	memset(&tck, 0, sizeof(tck));
	memset(tck_asked, 0, sizeof(tck_asked));
	tck_then = NULL;
	tck.kind = kind;
	fk_clear(tc_own_kernel);
}

static void tc_own_send(enum dplane_tc_own_ask ask, const struct zebra_tc_own *own, uint32_t id)
{
	struct zebra_dplane_ctx *ctx = dplane_tagged_tc_ctx(ask, 5, own, 1, id);

	assert(ctx);
	dplane_tagged_enqueue(&ctx);
	assert(!ctx);
}

static const struct dplane_tc_own *tc_own_answer(struct zebra_dplane_ctx *ctx, uint32_t id)
{
	assert(dplane_ctx_get_op(ctx) == DPLANE_OP_TC_OWN);
	assert(dplane_ctx_get_tag_class(ctx) == 1 && dplane_ctx_get_tag_id(ctx) == id);
	return dplane_ctx_get_tc_own(ctx);
}

/* One look with what tck holds: its errno, the look in *look if asked for. */
static int tc_look_once(struct zebra_tc_look *look)
{
	const struct dplane_tc_own *own;
	struct zebra_dplane_ctx *r[1];
	int err;

	tc_own_send(DPLANE_TC_OWN_LOOK, NULL, 9);
	take_results(r, 1);
	own = tc_own_answer(r[0], 9);
	err = own->error;
	assert(own->look.error == err && own->look.ifindex == 5);
	/* nothing is left on the socket for the next reader */
	assert(fk[FK_OUT].head == fk[FK_OUT].tail);
	if (look) {
		*look = own->look;
		look->own = NULL;
	}
	free_results(r, 1);
	return err;
}

static int tc_own_count(void *arg, struct memgroup *mg, struct memtype *mt)
{
	if (mt && !strcmp(mt->name, "DPlane own tc filters"))
		*(size_t *)arg = mt->n_alloc;
	return 0;
}

/*
 * A look asks for the qdisc, for the filters of both hooks and for the qdisc
 * again, each with a number of its own, and tells what stands at both hooks.
 * Its answer goes with the context.
 */
static void tc_look_both_hooks(void)
{
	const struct dplane_tc_own *own;
	struct zebra_dplane_ctx *r[1];
	size_t blocks = SIZE_MAX;

	tck_reset("clsact");
	tc_own_send(DPLANE_TC_OWN_LOOK, NULL, 3);
	take_results(r, 1);
	own = tc_own_answer(r[0], 3);
	assert(!own->error && own->look.place == ZEBRA_TC_PLACE_CLSACT);
	assert(darr_len(own->look.own) == 2 && !own->look.others_count);
	for (int i = 0; i < 2; i++) {
		struct zebra_tc_own want = tck_filter(i);

		assert(zebra_tc_fits(&want, &own->look.own[i]) == ZEBRA_TC_FIT_RIGHT);
	}
	assert(fk[FK_OUT].nlog == 4 && fk[FK_OUT].log[0].type == RTM_GETQDISC);
	assert(fk[FK_OUT].log[1].type == RTM_GETTFILTER);
	assert(fk[FK_OUT].log[3].type == RTM_GETQDISC);
	assert(all_distinct(fk[FK_OUT].log, 4));
	free_results(r, 1);
	qmem_walk(tc_own_count, &blocks);
	assert(blocks == 0);
}

/* Which hooks are asked depends on what stands at the ingress place. */
static void tc_look_places(void)
{
	struct zebra_tc_look look;

	tck_reset(NULL);
	tck.place_err = -ENOENT;
	assert(!tc_look_once(&look) && look.place == ZEBRA_TC_PLACE_NONE);
	tck_reset(NULL);
	tck.place_err = -ENODEV;
	assert(!tc_look_once(&look) && look.place == ZEBRA_TC_PLACE_NO_DEVICE);
	/* a qdisc that was deleted: the kernel says that the get went well, no more */
	tck_reset("clsact");
	tck.silent = true;
	assert(!tc_look_once(&look) && look.place == ZEBRA_TC_PLACE_NONE);
	assert(!tck_asked[0] && !tck_asked[1]);

	tck_reset("ingress");
	assert(!tc_look_once(&look) && look.place == ZEBRA_TC_PLACE_INGRESS);
	assert(tck_asked[0] == 1 && !tck_asked[1]);

	for (int shared = 1; shared < 4; shared++) {
		tck_reset("clsact");
		tck.shared[0] = shared & 1;
		tck.shared[1] = shared & 2;
		assert(!tc_look_once(&look) && look.place == ZEBRA_TC_PLACE_CLSACT);
		assert(look.shared_ingress == tck.shared[0] && look.shared_egress == tck.shared[1]);
		assert(tck_asked[0] == !tck.shared[0] && tck_asked[1] == !tck.shared[1]);
	}

	/* a dump without a filter: there is none at that hook */
	for (int hook = 0; hook < 2; hook++) {
		tck_reset("clsact");
		tck.empty[hook] = true;
		assert(!tc_look_once(&look) && look.place == ZEBRA_TC_PLACE_CLSACT);
		assert(tck_asked[0] == 1 && tck_asked[1] == 1 && !look.others_count);
	}
}

static void then_clsact(void)
{
	tck.kind = "clsact";
}

static void then_ingress(void)
{
	tck.kind = "ingress";
}

static void then_shared(void)
{
	tck.shared[1] = true;
}

static void then_deleted(void)
{
	tck.silent = true;
}

static void then_no_device(void)
{
	tck.kind = NULL;
	tck.place_err = -ENODEV;
}

static void then_no_ack(void)
{
	tck.no_ack = true;
}

/*
 * Somebody else changes what stands at the ingress place while zebra looks:
 * the filters that were read are not those of the qdisc that was told. A look
 * that asks for no filter has one question and cannot be of two.
 */
static void tc_look_of_two_qdiscs(void)
{
	static const struct {
		const char *kind;
		void (*then)(void);
	} rows[] = {
		{ "ingress", then_clsact },  { "clsact", then_ingress },
		{ "clsact", then_shared },   { "clsact", then_deleted },
		{ "ingress", then_deleted }, { "clsact", then_no_device },
	};

	for (size_t i = 0; i < array_size(rows); i++) {
		tck_reset(rows[i].kind);
		tck_then = rows[i].then;
		assert(tc_look_once(NULL) == EAGAIN);
		assert(tck_asked[0] == 1);
		/* the next look has what stands there now */
		assert(!tc_look_once(NULL));
	}
	tck_reset("clsact");
	tck_then = then_clsact;
	assert(!tc_look_once(NULL));

	tck_reset("clsact");
	tck.shared[0] = tck.shared[1] = true;
	tck_then = then_deleted;
	assert(!tc_look_once(NULL) && count_type(&fk[FK_OUT], RTM_GETQDISC) == 1);
}

/* The kernel tells the place, but its last word on the question is an error, or is missing. */
static void tc_look_place_ends_badly(void)
{
	tck_reset("clsact");
	tck.place_ack = -ENOBUFS;
	assert(tc_look_once(NULL) == ENOBUFS && !tck_asked[0]);
	tck_reset("clsact");
	tck.no_ack = true;
	assert(tc_look_once(NULL) == EIO && !tck_asked[0]);
	/* the first fault is the one that is told */
	tck_reset("htb");
	tck.place_ack = -ENOBUFS;
	assert(tc_look_once(NULL) == EBADMSG && !tck_asked[0]);
	/* so it is with the question behind the filters */
	tck_reset("clsact");
	tck_then = then_no_ack;
	assert(tc_look_once(NULL) == EIO && tck_asked[0] == 1 && tck_asked[1] == 1);
}

/* No part of a look that failed counts as an answer. */
static void tc_look_fails(void)
{
	tck_reset("clsact");
	tck.mute = true;
	assert(tc_look_once(NULL) == EIO && !tck_asked[0]);
	tck_reset(NULL);
	tck.place_err = -EPERM;
	assert(tc_look_once(NULL) == EPERM && !tck_asked[0]);
	tck_reset("htb");
	assert(tc_look_once(NULL) == EBADMSG && !tck_asked[0]);

	for (int hook = 0; hook < 2; hook++) {
		tck_reset("clsact");
		tck.hook_err[hook] = -ENOMEM;
		assert(tc_look_once(NULL) == ENOMEM);
		tck_reset("clsact");
		tck.stray[hook] = true;
		assert(tc_look_once(NULL) == EBADMSG);
		/* one that is interrupted is read again, and at the end given up */
		tck_reset("clsact");
		tck.interrupted[hook] = NETLINK_TABLE_TRIES - 1;
		assert(!tc_look_once(NULL));
		assert(tck_asked[hook] == NETLINK_TABLE_TRIES);
		assert(all_distinct(fk[FK_OUT].log, fk[FK_OUT].nlog));
		tck_reset("clsact");
		tck.interrupted[hook] = NETLINK_TABLE_TRIES;
		assert(tc_look_once(NULL));
	}
}

/* Writes and looks reach the kernel in their order, each has its answer. */
static void tc_writes(void)
{
	static const int errs[] = { 0, -EEXIST, -EINVAL, -ENODEV };
	const struct zebra_tc_own jump = tck_filter(1);
	const struct fk_msg *log = fk[FK_OUT].log;
	struct zebra_dplane_ctx *r[5];

	assert(!dplane_tagged_tc_ctx(DPLANE_TC_OWN_LOOK, 5, NULL, 0, 1));
	for (size_t e = 0; e < array_size(errs); e++) {
		tck_reset("clsact");
		tck.write_err = errs[e];
		tc_own_send(DPLANE_TC_OWN_CLSACT, NULL, 1);
		tc_own_send(DPLANE_TC_OWN_PUT, &jump, 2);
		tc_own_send(DPLANE_TC_OWN_LOOK, NULL, 3);
		tc_own_send(DPLANE_TC_OWN_DELETE, &jump, 4);
		tc_own_send(DPLANE_TC_OWN_LOOK, NULL, 5);
		take_results(r, 5);
		for (int i = 0; i < 5; i++)
			assert(tc_own_answer(r[i], i + 1)->error ==
			       (i == 2 || i == 4 ? 0 : -errs[e]));
		assert(fk[FK_OUT].nlog == 11 && all_distinct(log, 11));
		assert(log[0].type == RTM_NEWQDISC && log[1].type == RTM_NEWTFILTER);
		assert(log[1].flags == (NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL));
		assert(log[2].type == RTM_GETQDISC && log[6].type == RTM_DELTFILTER);
		assert(log[6].flags == (NLM_F_REQUEST | NLM_F_ACK));
		assert(log[7].type == RTM_GETQDISC);
		assert(fk[FK_OUT].head == fk[FK_OUT].tail);
		free_results(r, 5);
	}
}

/*
 * A write that the kernel refuses is told to who asked, and is no error line:
 * the hook, the filter or the device went, or somebody else has the key.
 */
static void tc_writes_refused_quietly(void)
{
	static struct zlog_target target = { .prio_min = LOG_ERR, .logfn = log_count_errors };
	static const int errs[] = { -ENOENT, -EINVAL, -ENODEV, -EEXIST };
	static const enum dplane_tc_own_ask asks[] = { DPLANE_TC_OWN_DELETE, DPLANE_TC_OWN_PUT,
						       DPLANE_TC_OWN_CLSACT };
	struct zebra_dplane_ctx *r[1];
	int errors[array_size(asks)][array_size(errs)][2];

	zlog_target_replace(NULL, &target);
	for (size_t a = 0; a < array_size(asks); a++)
		for (size_t e = 0; e < array_size(errs); e++)
			for (int hook = 0; hook < 2; hook++) {
				const struct zebra_tc_own own = tck_filter(hook);

				tck_reset("clsact");
				tck.write_err = errs[e];
				log_errors = 0;
				tc_own_send(asks[a], asks[a] == DPLANE_TC_OWN_CLSACT ? NULL : &own,
					    1);
				take_results(r, 1);
				assert(tc_own_answer(r[0], 1)->error == -errs[e]);
				free_results(r, 1);
				errors[a][e][hook] = log_errors;
			}
	zlog_target_replace(&target, NULL);
	for (size_t a = 0; a < array_size(asks); a++)
		for (size_t e = 0; e < array_size(errs); e++)
			assert(!errors[a][e][0] && !errors[a][e][1]);
}

/*
 * Each kind of request has one answer, also when there is none to tell: the kernel
 * says nothing at all, or the socket is not there. A look behind it shows that no
 * second one came, and that what was left unsaid is not taken for the next one's.
 */
static void tc_own_one_answer_each(void)
{
	static const enum dplane_tc_own_ask asks[] = { DPLANE_TC_OWN_LOOK, DPLANE_TC_OWN_PUT,
						       DPLANE_TC_OWN_DELETE, DPLANE_TC_OWN_CLSACT,
						       DPLANE_TC_OWN_VLANS };
	struct zebra_tc_vlans_write vlans[ZEBRA_TC_VLANS_PLACES] = {};
	const struct zebra_tc_own jump = tck_filter(1);
	struct zebra_ns *zns = zebra_ns_get();
	const int sock = zns->netlink_dplane_out.sock;
	struct zebra_dplane_ctx *r[2], *ctx;

	zebra_tc_vlans_set(&vlans[0].put, 10);
	for (size_t a = 0; a < array_size(asks); a++)
		for (int gone = 0; gone < 2; gone++) {
			const struct zebra_tc_own *own =
				asks[a] == DPLANE_TC_OWN_PUT || asks[a] == DPLANE_TC_OWN_DELETE
					? &jump
					: NULL;

			tck_reset("clsact");
			tck.mute = tck.write_mute = !gone;
			/* the context has the number of the socket it was made with */
			zns->netlink_dplane_out.sock = gone ? -2 : sock;
			if (asks[a] == DPLANE_TC_OWN_VLANS) {
				ctx = dplane_tagged_tc_vlans_ctx(5, vlans, 1, 1);
				dplane_tagged_enqueue(&ctx);
			} else {
				tc_own_send(asks[a], own, 1);
			}
			zns->netlink_dplane_out.sock = sock;
			take_results(r, 1);
			assert(tc_own_answer(r[0], 1)->error);
			free_results(r, 1);

			tck_reset("clsact");
			tc_own_send(DPLANE_TC_OWN_LOOK, NULL, 2);
			take_results(r, 1);
			assert(!tc_own_answer(r[0], 2)->error);
			free_results(r, 1);
		}
}

/* A request of a class: its result goes to the class once, or is dropped. */
static void tc_request_routed(void)
{
	const struct zebra_tc_own jump = tck_filter(1);
	const uint8_t cls = tag_class();
	const uint64_t dropped = zevpn_req_discarded(cls);
	uint32_t look, put;

	tck_reset("clsact");
	tag_ngot = 0;
	put = zevpn_req_tc(cls, DPLANE_TC_OWN_PUT, 5, &jump);
	look = zevpn_req_tc(cls, DPLANE_TC_OWN_LOOK, 5, NULL);
	assert(put && look && put != look && zevpn_req_held(cls) == 2);
	tag_route(2, 2);
	assert(tag_ngot == 2 && tag_got[0].id == put && tag_got[1].id == look);
	assert(!zevpn_req_held(cls));

	look = zevpn_req_tc(cls, DPLANE_TC_OWN_LOOK, 5, NULL);
	zevpn_req_forget(cls, look);
	tag_route(1, 1);
	assert(tag_ngot == 2 && zevpn_req_discarded(cls) == dropped + 1);

	/* no class of anybody: nothing is sent */
	tck_reset("clsact");
	assert(!zevpn_req_tc(0, DPLANE_TC_OWN_LOOK, 5, NULL));
	assert(!zevpn_req_tc(cls + 1, DPLANE_TC_OWN_LOOK, 5, NULL));
	assert(!fk[FK_OUT].nlog);
}

/*
 * The kernel tells of a new qdisc: who looks at the hooks of the device hears
 * of one that takes filters otherwise than a plain clsact, and of no other. The
 * read at the start tells of each qdisc that can have filters there.
 */
static ifindex_t tcq_added, tcq_deleted, tcq_listed;

static int tcq_listed_cb(ifindex_t ifindex)
{
	assert(!tcq_listed);
	tcq_listed = ifindex;
	return 0;
}

static int tcq_added_cb(ifindex_t ifindex)
{
	assert(!tcq_added);
	tcq_added = ifindex;
	return 0;
}

static int tcq_deleted_cb(ifindex_t ifindex)
{
	assert(!tcq_deleted);
	tcq_deleted = ifindex;
	return 0;
}

static void tc_qdisc_events(void)
{
	static const char *const kinds[] = { "clsact", "ingress", "noqueue", "fq_codel" };

	hook_register(zebra_tc_ingress_added, tcq_added_cb);
	hook_register(zebra_tc_ingress_deleted, tcq_deleted_cb);
	hook_register(zebra_tc_qdisc_listed, tcq_listed_cb);
	fk_clear(fk_default);
	/* bits: 1 deleted, 2 a block at the ingress, 4 one at the egress, 8 at the start */
	for (size_t k = 0; k < array_size(kinds); k++)
		for (int how = 0; how < 16; how++) {
			const bool del = how & 1, blocks = how & 6, start = how & 8;
			const bool hooks = k < 2;
			struct zebra_dplane_ctx *r[1];
			union {
				struct nlmsghdr n;
				char data[256];
			} m = {};
			struct tcmsg *t = NLMSG_DATA(&m.n);

			/* a read has no deleted ones */
			if (del && start)
				continue;
			m.n.nlmsg_type = del ? RTM_DELQDISC : RTM_NEWQDISC;
			m.n.nlmsg_len = NLMSG_LENGTH(sizeof(*t));
			t->tcm_ifindex = 5;
			nl_attr_put(&m.n, sizeof(m), TCA_KIND, kinds[k], strlen(kinds[k]) + 1);
			if (how & 2)
				nl_attr_put32(&m.n, sizeof(m), TCA_INGRESS_BLOCK, 7);
			if (how & 4)
				nl_attr_put32(&m.n, sizeof(m), TCA_EGRESS_BLOCK, 8);
			tcq_added = tcq_deleted = tcq_listed = 0;
			assert(!netlink_qdisc_change(&m.n, start, NULL));
			take_results(r, 1);
			zebra_tc_qdisc_handle_notify(r[0]);
			free_results(r, 1);
			assert(tcq_added ==
			       (hooks && !del && !start && (k == 1 || blocks) ? 5 : 0));
			assert(tcq_deleted == (hooks && del ? 5 : 0));
			assert(tcq_listed == (hooks && start ? 5 : 0));
			/* the start reads the filters of a device that can have some */
			if (start && hooks) {
				take_results(r, 1);
				free_results(r, 1);
			}
		}
	hook_unregister(zebra_tc_ingress_added, tcq_added_cb);
	hook_unregister(zebra_tc_ingress_deleted, tcq_deleted_cb);
	hook_unregister(zebra_tc_qdisc_listed, tcq_listed_cb);
}

/* ---- the VXLAN device's row of a MAC ---- */

/*
 * What the kernel says to one message of an operation: an errno, a row, or
 * nothing at all. A row is the answer of Linux 7.1.8 to a read by its key,
 * recorded behind the netlink header.
 */
#define FDB_SILENT (-1)

struct fdb_word {
	int err;
	const char *row;
};

/* a message that was sent, as far as it is about the row */
struct fdb_asked {
	uint16_t type;
	uint16_t flags;
	struct ndmsg ndm;
	bool has[NDA_MAX + 1];
	struct ethaddr mac;
	struct ipaddr dst;
	uint32_t group;
	/* a read names the VNI in one attribute, a write in another */
	uint32_t vni;
	uint32_t src_vni;
	uint8_t proto;
};

static struct fdb_asked fdb_asked[16];
static int fdb_nasked;
static const struct fdb_word *fdb_words;
static int fdb_nwords;
/* the answer carries the number of another request */
static bool fdb_other_number;

/* the one of the device that the operations of the test are for */
static int64_t device_life = 3;

/* device 7, VNI 100, MAC 00:00:5e:00:02:02, without the times at the end */
static const char fdb_row_address[] =
	"0700000007000000020012010a00020000005e0002020000080001000a00000208000b0064000000";
static const char fdb_row_sticky_group[] =
	"0700000007000000420042010a00020000005e000202000008000d000a00000008000b0064000000";
static const char fdb_row_own_path[] =
	"0700000007000000020012010a00020000005e0002020000080001000a00000206000600270f000008000700090300000800080005000000";
static const char fdb_row_v6_permanent[] =
	"0700000007000000800002010a00020000005e00020200001400010020010db8000000000000000000000002";
static const char fdb_row_v6_permanent_sticky[] =
	"0700000007000000800042010a00020000005e00020200001400010020010db8000000000000000000000002";
/* not recorded: the first one with another MAC */
static const char fdb_row_other_mac[] =
	"0700000007000000020012010a00020000005e0002030000080001000a00000208000b0064000000";
/* not recorded: the first one without its address, as a row to 0.0.0.0 is told */
static const char fdb_row_nowhere[] =
	"0700000007000000020012010a00020000005e000202000008000b0064000000";
/* not recorded: its address is 5 bytes long */
static const char fdb_row_unreadable[] =
	"0700000007000000020012010a00020000005e0002020000090001000a0000020000000008000b0064000000";

static void fdb_note(const struct nlmsghdr *h)
{
	struct fdb_asked *a = &fdb_asked[fdb_nasked];
	struct rtattr *tb[NDA_MAX + 1];
	struct ndmsg *ndm = NLMSG_DATA(h);

	assert(fdb_nasked < (int)array_size(fdb_asked));
	fdb_nasked++;
	memset(a, 0, sizeof(*a));
	a->type = h->nlmsg_type;
	a->flags = h->nlmsg_flags;
	a->ndm = *ndm;
	netlink_parse_rtattr(tb, NDA_MAX,
			     (struct rtattr *)((char *)ndm + NLMSG_ALIGN(sizeof(*ndm))),
			     h->nlmsg_len - NLMSG_LENGTH(sizeof(*ndm)));
	for (int i = 0; i <= NDA_MAX; i++)
		a->has[i] = tb[i];
	assert(tb[NDA_LLADDR]);
	memcpy(&a->mac, RTA_DATA(tb[NDA_LLADDR]), ETH_ALEN);
	if (tb[NDA_DST]) {
		a->dst.ipa_type = RTA_PAYLOAD(tb[NDA_DST]) == 4 ? IPADDR_V4 : IPADDR_V6;
		memcpy(&a->dst.ip.addr, RTA_DATA(tb[NDA_DST]), RTA_PAYLOAD(tb[NDA_DST]));
	}
	if (tb[NDA_NH_ID])
		a->group = *(uint32_t *)RTA_DATA(tb[NDA_NH_ID]);
	if (tb[NDA_VNI])
		a->vni = *(uint32_t *)RTA_DATA(tb[NDA_VNI]);
	if (tb[NDA_SRC_VNI])
		a->src_vni = *(uint32_t *)RTA_DATA(tb[NDA_SRC_VNI]);
	if (tb[NDA_PROTOCOL])
		a->proto = *(uint8_t *)RTA_DATA(tb[NDA_PROTOCOL]);
}

static size_t fdb_row_bytes(const char *hex, uint8_t body[256])
{
	size_t len = strlen(hex) / 2;
	unsigned int byte;

	assert(len <= 256);
	for (size_t i = 0; i < len; i++) {
		assert(sscanf(hex + 2 * i, "%2x", &byte) == 1);
		body[i] = byte;
	}
	return len;
}

static void fdb_reply_row(struct fake_sock *f, uint32_t seq, const char *hex)
{
	uint8_t body[256];
	size_t len = fdb_row_bytes(hex, body);

	fk_reply(f, RTM_NEWNEIGH, 0, seq, body, len);
}

static void fdb_kernel(struct fake_sock *f, const struct nlmsghdr *h)
{
	const struct ndmsg *ndm = NLMSG_DATA(h);
	const struct fdb_word *word;
	uint32_t seq = h->nlmsg_seq + (fdb_other_number ? 1000 : 0);

	/* what names the bridge or is a row of its own is no message of an operation */
	if ((h->nlmsg_type != RTM_GETNEIGH && h->nlmsg_type != RTM_NEWNEIGH &&
	     h->nlmsg_type != RTM_DELNEIGH) ||
	    (ndm->ndm_flags & (NTF_SELF | NTF_MASTER)) != NTF_SELF ||
	    (ndm->ndm_state & NUD_PERMANENT) || (h->nlmsg_flags & NLM_F_DUMP) == NLM_F_DUMP) {
		fk_default(f, h);
		return;
	}
	assert(fdb_nasked < fdb_nwords);
	word = &fdb_words[fdb_nasked];
	fdb_note(h);
	if (word->row)
		fdb_reply_row(f, seq, word->row);
	else if (word->err != FDB_SILENT)
		fk_error(f, h, seq, -word->err);
}

static void fdb_reset(const struct fdb_word *words, int n)
{
	fk_clear(fdb_kernel);
	fdb_nasked = 0;
	fdb_words = words;
	fdb_nwords = n;
	fdb_other_number = false;
}

static const struct zfdb_key fdb_key = {
	.ifindex = 7,
	.incarnation = 3,
	.vni = 100,
	.mac = { { 0x00, 0x00, 0x5e, 0x00, 0x02, 0x02 } },
};

static struct zfdb_dev_wish fdb_wish_address(const char *text)
{
	struct zfdb_dev_wish wish = { .to = ZFDB_DEV_TO_ADDRESS };

	assert(str2ipaddr(text, &wish.vtep) == 0);
	return wish;
}

/* zebra asks for the next hop to tag_vtep at a number, or for its end */
static void next_hop_send(bool wished)
{
	struct znh_operation op = { .kind = ZNH_HOP };
	struct zebra_dplane_ctx *ctx;

	if (wished)
		op.wish = (struct znh_wish){ .what = ZNH_HOP, .gateway = tag_vtep };
	ctx = dplane_tagged_nh_fdb_set_ctx(EVPN_NH_ID_TYPE_BIT | 41, &op, 1, 4100);
	dplane_tagged_enqueue(&ctx);
}

static void fdb_send(const struct zfdb_dev_wish *wish, bool ours, uint32_t id)
{
	struct zebra_dplane_ctx *ctx = dplane_tagged_fdb_dev_ctx(&fdb_key, wish, ours, 1, id);

	assert(ctx);
	dplane_tagged_enqueue(&ctx);
}

/* The answer: its outcome, and a failed one is a failed context */
static struct zfdb_dev_result fdb_answer(struct zebra_dplane_ctx *ctx, uint32_t id)
{
	const struct dplane_fdb_dev *op;

	assert(dplane_ctx_get_op(ctx) == DPLANE_OP_FDB_DEV_SET);
	assert(dplane_ctx_get_tag_class(ctx) == 1 && dplane_ctx_get_tag_id(ctx) == id);
	op = dplane_ctx_get_fdb_dev(ctx);
	assert(op->key.incarnation == 3 && op->key.vni == 100);
	assert((dplane_ctx_get_status(ctx) == ZEBRA_DPLANE_REQUEST_FAILURE) ==
	       zfdb_dev_failed(op->result.outcome));
	return op->result;
}

/* One that the kernel takes and one that it refuses, each to its id */
static void tagged_results(void)
{
	static const struct fdb_word words[] = { { 0 }, { ENOSPC }, { ENOENT } };
	const struct zfdb_dev_wish wish = fdb_wish_address("10.0.0.3");
	uint8_t cls = tag_class();
	uint32_t a, b;

	fdb_reset(words, array_size(words));
	tag_ngot = 0;
	a = zevpn_req_fdb_dev(cls, &fdb_key, &wish, false);
	assert(a != 0);
	tag_route(1, 1);
	b = zevpn_req_fdb_dev(cls, &fdb_key, &wish, false);
	assert(b != 0 && b != a);
	tag_route(1, 1);
	assert(tag_ngot == 2);
	assert(tag_got[0].id == a && tag_got[0].status == ZEBRA_DPLANE_REQUEST_SUCCESS);
	assert(tag_got[1].id == b && tag_got[1].status == ZEBRA_DPLANE_REQUEST_FAILURE);
	assert(zevpn_req_held(cls) == 0);
}

static void tagged_forgotten(void)
{
	static const struct fdb_word words[] = { { 0 } };
	const struct zfdb_dev_wish none = {};
	uint8_t cls = tag_class();
	uint64_t dropped = zevpn_req_discarded(cls);
	uint32_t a;

	fdb_reset(words, array_size(words));
	tag_ngot = 0;
	a = zevpn_req_fdb_dev(cls, &fdb_key, &none, true);
	assert(a != 0);
	zevpn_req_forget(cls, a);
	tag_route(1, 1);
	assert(tag_ngot == 0);
	assert(zevpn_req_discarded(cls) == dropped + 1);
	assert(zevpn_req_held(cls) == 0);
}

/* Of class 0, or of one that nobody registered: no id kept, nothing sent, no result */
static void tagged_refused(void)
{
	const struct zfdb_dev_wish none = {};
	uint8_t cls = tag_class();

	fdb_reset(NULL, 0);
	tag_ngot = 0;
	assert(zevpn_req_fdb_dev(0, &fdb_key, &none, true) == 0);
	assert(zevpn_req_fdb_dev(cls + 1, &fdb_key, &none, true) == 0);
	assert(zevpn_req_held(cls) == 0);
	assert(fk[FK_OUT].sends == 0 && fk[FK_OUT].nlog == 0);
	assert(tag_ngot == 0);
}

static struct zfdb_dev_result fdb_once(const struct zfdb_dev_wish *wish, bool ours,
				       const struct fdb_word *words, int n)
{
	struct zebra_dplane_ctx *r[1];
	struct zfdb_dev_result result;

	fdb_reset(words, n);
	fdb_send(wish, ours, 9);
	take_results(r, 1);
	result = fdb_answer(r[0], 9);
	free_results(r, 1);
	assert(fdb_nasked == n);
	return result;
}

/* What each message carries: the key, no VLAN, no bridge, and its marks */
static void fdb_dev_messages(void)
{
	static const struct fdb_word taken[] = { { 0 } };
	static const struct fdb_word four[] = {
		{ EEXIST },
		{ 0, fdb_row_sticky_group },
		{ 0 },
		{ 0 },
	};
	static const struct fdb_word put[] = { { 0, fdb_row_address }, { 0 } };
	const struct zfdb_dev_wish a = fdb_wish_address("10.0.0.3"),
				   six = fdb_wish_address("2001:db8::3"),
				   group = { .to = ZFDB_DEV_TO_GROUP,
					     .group = 77,
					     .is_static = true };
	const struct fdb_asked *m = fdb_asked;

	assert(!dplane_tagged_fdb_dev_ctx(&fdb_key, &a, false, 0, 1));

	assert(fdb_once(&a, false, four, 4).outcome == ZFDB_DEV_STANDS);
	assert(all_distinct(fk[FK_OUT].log, 4));
	for (int i = 0; i < 4; i++) {
		assert(m[i].ndm.ndm_family == AF_BRIDGE && m[i].ndm.ndm_ifindex == 7);
		assert(!memcmp(&m[i].mac, &fdb_key.mac, ETH_ALEN));
		assert(!m[i].has[NDA_VLAN] && !m[i].has[NDA_MASTER]);
		assert(!(m[i].ndm.ndm_flags & NTF_MASTER));
		if (i == 1)
			assert(m[i].vni == 100 && !m[i].has[NDA_SRC_VNI]);
		else
			assert(m[i].src_vni == 100 && !m[i].has[NDA_VNI] &&
			       m[i].proto == RTPROT_ZEBRA);
	}
	assert(m[0].type == RTM_NEWNEIGH &&
	       m[0].flags == (NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL));
	assert(m[0].ndm.ndm_state == NUD_REACHABLE &&
	       m[0].ndm.ndm_flags == (NTF_SELF | NTF_EXT_LEARNED));
	assert(ipaddr_is_same(&m[0].dst, &a.vtep) && !m[0].has[NDA_NH_ID]);
	assert(m[1].type == RTM_GETNEIGH && m[1].flags == NLM_F_REQUEST);
	/* a delete that names a destination would keep a row with another one */
	assert(m[2].type == RTM_DELNEIGH && m[2].flags == (NLM_F_REQUEST | NLM_F_ACK));
	assert(!m[2].has[NDA_DST] && !m[2].has[NDA_NH_ID]);
	assert(m[3].type == RTM_NEWNEIGH && m[3].flags == m[0].flags);

	assert(fdb_once(&a, true, put, 2).outcome == ZFDB_DEV_STANDS);
	assert(m[1].type == RTM_NEWNEIGH &&
	       m[1].flags == (NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE));

	assert(fdb_once(&six, false, taken, 1).outcome == ZFDB_DEV_STANDS);
	assert(ipaddr_is_same(&m[0].dst, &six.vtep));

	assert(fdb_once(&group, false, taken, 1).outcome == ZFDB_DEV_STANDS);
	assert(m[0].group == 77 && !m[0].has[NDA_DST]);
	assert(m[0].ndm.ndm_state == (NUD_REACHABLE | NUD_NOARP) &&
	       m[0].ndm.ndm_flags == (NTF_SELF | NTF_STICKY));
}

/* The row as the kernel tells it: what follows shows what was read */
static void fdb_dev_rows(void)
{
	static const struct fdb_word same[] = { { 0, fdb_row_address } };
	static const struct fdb_word path[] = { { 0, fdb_row_own_path }, { 0 } };
	static const struct fdb_word group[] = { { 0, fdb_row_sticky_group } };
	static const struct fdb_word other[] = { { 0, fdb_row_v6_permanent }, { 0 }, { 0 } };
	static const struct fdb_word mac[] = { { 0, fdb_row_other_mac } };
	static const struct fdb_word bad[] = { { 0, fdb_row_unreadable } };
	const struct zfdb_dev_wish a = fdb_wish_address("10.0.0.2"),
				   six = fdb_wish_address("2001:db8::2"),
				   ten = { .to = ZFDB_DEV_TO_GROUP, .group = 10, .is_static = true };
	static const struct fdb_word marked[] = { { 0, fdb_row_v6_permanent_sticky }, { 0 }, { 0 } };
	struct zfdb_dev_wish six_static = six;
	struct zfdb_dev_result result;

	six_static.is_static = true;

	assert(fdb_once(&a, true, same, 1).outcome == ZFDB_DEV_STANDS);
	assert(fdb_once(&a, true, path, 2).outcome == ZFDB_DEV_STANDS);
	assert(fdb_asked[1].flags & NLM_F_REPLACE);
	assert(fdb_once(&ten, true, group, 1).outcome == ZFDB_DEV_STANDS);
	/* the address is the wished one, the state and the marks are not */
	result = fdb_once(&six, true, other, 3);
	assert(result.outcome == ZFDB_DEV_STANDS && result.replaced);
	assert(fdb_asked[1].type == RTM_DELNEIGH && fdb_asked[2].flags & NLM_F_EXCL);
	/* the mark is right here, a row of zebra is not permanent */
	result = fdb_once(&six_static, true, marked, 3);
	assert(result.outcome == ZFDB_DEV_STANDS && !result.replaced);
	/* neither says anything about the key */
	assert(fdb_once(&a, true, mac, 1).outcome == ZFDB_DEV_NOT_KNOWN);
	assert(fdb_once(&a, true, bad, 1).outcome == ZFDB_DEV_NOT_KNOWN);
}

/* The errno of the kernel decides, and none of them is an error line */
static void fdb_dev_errors(void)
{
	static const struct fdb_word refused[] = { { ENOSPC }, { ENOENT } };
	static const struct fdb_word refused_put[] = { { 0, fdb_row_address }, { EINVAL }, { 0 } };
	static const struct fdb_word no_row[] = { { ENOENT } };
	static const struct fdb_word gone[] = { { ENODEV } };
	static const struct fdb_word left[] = { { 0, fdb_row_v6_permanent } };
	static const struct fdb_word silent[] = { { FDB_SILENT } };
	const struct zfdb_dev_wish none = {}, a = fdb_wish_address("10.0.0.3");
	struct zfdb_dev_result result;
	struct zebra_dplane_ctx *r[1];
	static struct zlog_target target = { .prio_min = LOG_ERR, .logfn = log_count_errors };

	log_errors = 0;
	zlog_target_replace(NULL, &target);

	result = fdb_once(&a, false, refused, 2);
	assert(result.outcome == ZFDB_DEV_REFUSED && result.err == ENOSPC);
	result = fdb_once(&a, true, refused_put, 3);
	assert(result.outcome == ZFDB_DEV_REFUSED && result.err == EINVAL);
	assert(fdb_once(&none, true, no_row, 1).outcome == ZFDB_DEV_NO_ROW);
	assert(fdb_once(&none, false, no_row, 1).outcome == ZFDB_DEV_NO_ROW);
	assert(fdb_once(&none, false, left, 1).outcome == ZFDB_DEV_LEFT);
	/* the reader takes this errno of a delete for a success */
	result = fdb_once(&none, true, gone, 1);
	assert(result.outcome == ZFDB_DEV_NOT_KNOWN && result.err == ENODEV);

	zlog_target_replace(&target, NULL);
	assert(log_errors == 0);

	assert(fdb_once(&a, false, silent, 1).outcome == ZFDB_DEV_NOT_KNOWN);

	/* an answer to another request is none to this one */
	fdb_reset(no_row, 1);
	fdb_other_number = true;
	fdb_send(&none, true, 9);
	take_results(r, 1);
	assert(fdb_answer(r[0], 9).outcome == ZFDB_DEV_NOT_KNOWN);
	free_results(r, 1);
}

/*
 * What is queued in front of the operation is in the kernel before it: the
 * group its row names. What is queued behind goes behind it: the end of the
 * group the row had. A read of a table is behind none of them.
 */
static void fdb_dev_order(void)
{
	static const uint16_t types[] = {
		RTM_NEWTFILTER,				    /* the gate */
		RTM_NEWNEXTHOP,				    /* a group */
		RTM_NEWNEIGH,	RTM_GETNEIGH, RTM_NEWNEIGH, /* an operation */
		RTM_DELNEXTHOP,				    /* a group */
		RTM_DELNEIGH,				    /* an operation */
	};
	static const struct fdb_word words[] = { { EEXIST }, { 0, fdb_row_address }, { 0 }, { 0 } };
	const struct zfdb_dev_wish a = fdb_wish_address("10.0.0.3"), none = {};
	const struct fk_msg *log = fk[FK_OUT].log;
	struct zebra_dplane_ctx *r[6];

	fdb_reset(words, array_size(words));
	gate_hold();
	next_hop_send(true);
	fdb_send(&a, false, 1);
	next_hop_send(false);
	assert(dplane_fdb_read(zebra_ns_get(), 0) == ZEBRA_DPLANE_REQUEST_QUEUED);
	fdb_send(&none, true, 2);
	gate_open();
	take_results(r, 6);
	assert(fk[FK_OUT].nlog == array_size(types));
	for (size_t i = 0; i < array_size(types); i++)
		assert(log[i].type == types[i]);
	/* the table, on a socket of its own */
	assert(fk[FK_READ].nlog == 1 && fk[FK_READ].log[0].type == RTM_GETNEIGH);
	free_results(r, 6);
}

/*
 * An operation that takes four messages wishes a group, the next one takes its
 * row away, the group ends and its number is another group's. All messages of
 * the first two are in front of the end, so no row gets to the other group.
 */
static void fdb_dev_group_ends(void)
{
	static const uint16_t types[] = {
		RTM_NEWTFILTER,				      /* the gate */
		RTM_NEWNEXTHOP,				      /* the group */
		RTM_NEWNEIGH,	RTM_GETNEIGH,		      /* the first operation */
		RTM_DELNEIGH,	RTM_NEWNEIGH,	RTM_DELNEIGH, /* and the second */
		RTM_DELNEXTHOP, RTM_NEWNEXTHOP,		      /* the other group */
		RTM_NEWNEIGH,				      /* a row of its own */
	};
	static const struct fdb_word words[] = { { EEXIST }, { 0, fdb_row_address },
						 { 0 },	     { 0 },
						 { 0 },	     { 0 } };
	const struct zfdb_dev_wish group = { .to = ZFDB_DEV_TO_GROUP, .group = 41 }, none = {};
	const struct fk_msg *log = fk[FK_OUT].log;
	struct zebra_dplane_ctx *r[7];

	fdb_reset(words, array_size(words));
	gate_hold();
	next_hop_send(true);
	fdb_send(&group, false, 1);
	fdb_send(&none, true, 2);
	next_hop_send(false);
	next_hop_send(true);
	fdb_send(&group, false, 3);
	gate_open();
	take_results(r, 7);
	assert(fk[FK_OUT].nlog == array_size(types));
	for (size_t i = 0; i < array_size(types); i++)
		assert(log[i].type == types[i]);
	free_results(r, 7);
}

/*
 * Operations on several MACs, from 1 on by the last byte. This kernel keeps
 * the rows itself: whether there is one, its VTEP, and whether it has
 * zebra's marks. What it says to a write is an errno per MAC.
 */
#define FDB_MACS 200

static struct fdb_dev_mac {
	uint8_t vtep; /* the last byte of 10.0.0.x, 0: no row */
	bool foreign;
	int refuses;
} fdb_macs[FDB_MACS];

/* the messages about rows as they came, the bridge's and neighbors too */
static struct fdb_many_msg {
	uint8_t mac;
	bool other; /* not the device's row */
	uint16_t type;
	uint16_t flags;
	int send;
} fdb_many[2 * FDB_MACS];
static int fdb_nmany;
/* the answer to this MAC's next message is lost and the socket says so, 0: none */
static uint8_t fdb_many_lose;
/* the row of this MAC comes without its end, 0: none */
static uint8_t fdb_many_cut;
/* what comes in place of the answer to this MAC's next message, or in front of it */
static uint8_t fdb_many_odd;
static enum fdb_odd {
	ODD_OVERRUN,	   /* its number on a message that says that some were lost */
	ODD_OTHER_ROW,	   /* its number on the row of another MAC */
	ODD_OVERRUN_ALONE, /* in front of it: some were lost, nobody's number */
	ODD_REMNANT,	   /* in front of it: bytes that are no message */
	ODD_N,
} fdb_many_odd_kind;

static void fdb_many_row(struct fake_sock *f, uint32_t seq, uint8_t mac)
{
	const struct fdb_dev_mac *row = &fdb_macs[mac];
	char hex[sizeof(fdb_row_address)];

	/* its state and its flags, the MAC, the address */
	snprintfrr(hex, sizeof(hex),
		   "0700000007000000%s0a00020000005e0002%02x0000080001000a0000%02x08000b0064000000",
		   row->foreign ? "80000201" : "02001201", mac, row->vtep);
	fdb_reply_row(f, seq, hex);
	if (mac == fdb_many_cut)
		fk_cut(f);
}

/* True if the message has no other answer */
static bool fdb_many_odd_answer(struct fake_sock *f, uint32_t seq)
{
	switch (fdb_many_odd_kind) {
	case ODD_OVERRUN:
		fk_reply(f, NLMSG_OVERRUN, 0, seq, NULL, 0);
		return true;
	case ODD_OTHER_ROW:
		fdb_macs[FDB_MACS - 1].vtep = 3;
		fdb_many_row(f, seq, FDB_MACS - 1);
		return true;
	case ODD_OVERRUN_ALONE:
		fk_reply(f, NLMSG_OVERRUN, 0, 0, NULL, 0);
		return false;
	case ODD_REMNANT:
		fk_reply(f, NLMSG_NOOP, 0, 0, NULL, 0);
		((struct nlmsghdr *)f->dgram[(f->tail + FK_DGRAMS - 1) % FK_DGRAMS])->nlmsg_len = 4;
		return false;
	case ODD_N:
		break;
	}
	return false;
}

static void fdb_many_kernel(struct fake_sock *f, const struct nlmsghdr *h)
{
	const struct ndmsg *ndm = NLMSG_DATA(h);
	struct rtattr *tb[NDA_MAX + 1];
	struct fdb_dev_mac *row;
	uint8_t mac;
	bool other;
	int err = 0;

	if (h->nlmsg_type != RTM_GETNEIGH && h->nlmsg_type != RTM_NEWNEIGH &&
	    h->nlmsg_type != RTM_DELNEIGH) {
		fk_default(f, h);
		return;
	}
	netlink_parse_rtattr(tb, NDA_MAX,
			     (struct rtattr *)((char *)ndm + NLMSG_ALIGN(sizeof(*ndm))),
			     h->nlmsg_len - NLMSG_LENGTH(sizeof(*ndm)));
	assert(tb[NDA_LLADDR]);
	mac = ((const uint8_t *)RTA_DATA(tb[NDA_LLADDR]))[5];
	assert(fdb_nmany < (int)array_size(fdb_many) && mac < FDB_MACS);
	/* the bridge's: a read of it names no device, a write its port or itself */
	other = ndm->ndm_family != AF_BRIDGE || !(ndm->ndm_flags & NTF_SELF) ||
		ndm->ndm_ifindex == tag_br.ifindex;
	fdb_many[fdb_nmany++] = (struct fdb_many_msg){ mac, other, h->nlmsg_type, h->nlmsg_flags,
						       f->sends };
	if (other && mac != fdb_many_lose) {
		/* it never has a row there */
		if (h->nlmsg_type == RTM_GETNEIGH)
			fk_error(f, h, h->nlmsg_seq, -ENOENT);
		else
			fk_default(f, h);
		return;
	}

	if (mac == fdb_many_lose) {
		/* behind the answers that wait */
		fk_recvmsg_fail_at = fk_recvmsgs + 1 + (f->tail + FK_DGRAMS - f->head) % FK_DGRAMS;
		fdb_many_lose = 0;
		return;
	}
	if (mac == fdb_many_odd) {
		fdb_many_odd = 0;
		if (fdb_many_odd_answer(f, h->nlmsg_seq))
			return;
	}
	row = &fdb_macs[mac];
	if (h->nlmsg_type == RTM_NEWNEIGH) {
		if (row->vtep && (h->nlmsg_flags & NLM_F_EXCL))
			err = EEXIST;
		else if (row->refuses)
			err = row->refuses;
		else
			*row = (struct fdb_dev_mac){
				.vtep = ((const uint8_t *)RTA_DATA(tb[NDA_DST]))[3],
			};
	} else if (!row->vtep) {
		err = ENOENT;
	} else if (h->nlmsg_type == RTM_DELNEIGH) {
		row->vtep = 0;
	} else {
		fdb_many_row(f, h->nlmsg_seq, mac);
		return;
	}
	/* as Linux does: a write that is taken is answered only if that is asked for */
	if (err || (h->nlmsg_flags & NLM_F_ACK))
		fk_error(f, h, h->nlmsg_seq, -err);
}

static void fdb_many_reset(void)
{
	fk_clear(fdb_many_kernel);
	memset(fdb_macs, 0, sizeof(fdb_macs));
	fdb_nmany = 0;
	fdb_many_lose = 0;
	fdb_many_cut = 0;
	fdb_many_odd = 0;
}

/* The row of the MAC to 10.0.0.vtep, 0: none, with the MAC as the request's number */
static void fdb_many_send(uint8_t mac, uint8_t vtep, bool ours)
{
	struct zfdb_key key = fdb_key;
	struct zfdb_dev_wish wish = {};
	struct zebra_dplane_ctx *ctx;

	key.mac.octet[5] = mac;
	key.incarnation = device_life;
	if (vtep) {
		wish = fdb_wish_address("10.0.0.0");
		wish.vtep.ipaddr_v4.s_addr |= htonl(vtep);
	}
	ctx = dplane_tagged_fdb_dev_ctx(&key, &wish, ours, 1, mac);
	assert(ctx);
	dplane_tagged_enqueue(&ctx);
}

static void fdb_many_neigh(uint8_t mac)
{
	struct ethaddr addr = fdb_key.mac;

	addr.octet[5] = mac;
	assert(dplane_local_neigh_add(&tag_br, &tag_vtep, &addr, false, true, false) ==
	       ZEBRA_DPLANE_REQUEST_QUEUED);
}

/* How the operation on the MAC ended, which has one result among the n */
static enum zfdb_dev_outcome fdb_many_outcome(struct zebra_dplane_ctx **r, int n, uint8_t mac)
{
	enum zfdb_dev_outcome outcome = ZFDB_DEV_OUTCOME_NONE;

	for (int i = 0; i < n; i++)
		if (dplane_ctx_get_op(r[i]) == DPLANE_OP_FDB_DEV_SET &&
		    dplane_ctx_get_tag_id(r[i]) == mac) {
			assert(outcome == ZFDB_DEV_OUTCOME_NONE);
			outcome = fdb_answer(r[i], mac).outcome;
		}
	return outcome;
}

/*
 * Operations on different MACs go to the kernel together: the first message
 * of each in one call, then the next of each that needs one. Neighbors
 * queued between them come behind the last. The kernel is asked for an
 * answer by the last message of a call alone, or by a look.
 */
static void fdb_dev_together(void)
{
	static const struct {
		struct fdb_dev_mac row;
		uint8_t vtep;
		bool ours;
		enum zfdb_dev_outcome outcome;
		uint8_t left;
		uint16_t msgs[4];
	} macs[] = {
		{ {}, 3, false, ZFDB_DEV_STANDS, 3, { RTM_NEWNEIGH } },
		{ { 3 }, 3, true, ZFDB_DEV_STANDS, 3, { RTM_GETNEIGH } },
		{ { 2 }, 3, true, ZFDB_DEV_STANDS, 3, { RTM_GETNEIGH, RTM_NEWNEIGH } },
		{ {}, 3, true, ZFDB_DEV_STANDS, 3, { RTM_GETNEIGH, RTM_NEWNEIGH } },
		{ { 2, true },
		  3,
		  false,
		  ZFDB_DEV_STANDS,
		  3,
		  { RTM_NEWNEIGH, RTM_GETNEIGH, RTM_DELNEIGH, RTM_NEWNEIGH } },
		{ { .refuses = ENOSPC },
		  3,
		  false,
		  ZFDB_DEV_REFUSED,
		  0,
		  { RTM_NEWNEIGH, RTM_GETNEIGH } },
		{ { 2, .refuses = EINVAL },
		  3,
		  true,
		  ZFDB_DEV_REFUSED,
		  0,
		  { RTM_GETNEIGH, RTM_NEWNEIGH, RTM_DELNEIGH } },
		{ { 2 }, 0, true, ZFDB_DEV_NO_ROW, 0, { RTM_DELNEIGH } },
		{ { 2, true }, 0, false, ZFDB_DEV_LEFT, 2, { RTM_GETNEIGH } },
	};
	const int n = array_size(macs);
	struct zebra_dplane_ctx *r[2 * array_size(macs) + 1];
	int others = 0, first, last;

	fdb_many_reset();
	for (int i = 0; i < n; i++)
		fdb_macs[i + 1] = macs[i].row;
	gate_hold();
	for (int i = 0; i < n; i++) {
		fdb_many_send(i + 1, macs[i].vtep, macs[i].ours);
		fdb_many_neigh(i + 1);
	}
	gate_open();
	take_results(r, 2 * n + 1);

	first = fdb_many[0].send;
	last = first;
	for (int i = 0; i < fdb_nmany; i++) {
		const struct fdb_many_msg *m = &fdb_many[i];

		if (m->other) {
			others++;
			continue;
		}
		assert(!others);
		last = m->send;
		/* the last of a call, or one that is answered anyway */
		assert(!!(m->flags & NLM_F_ACK) ==
		       ((fdb_many[i + 1].other || fdb_many[i + 1].send != m->send) &&
			m->type != RTM_GETNEIGH));
	}
	assert(others == n);
	/* four calls for those that get a destination, and then one for those that go */
	assert(last - first == 4);

	for (int i = 0; i < n; i++) {
		int asked = 0;

		for (int j = 0; j < fdb_nmany; j++)
			if (!fdb_many[j].other && fdb_many[j].mac == i + 1) {
				assert(fdb_many[j].type == macs[i].msgs[asked]);
				assert(fdb_many[j].send == first + (macs[i].vtep ? 0 : 4) + asked);
				asked++;
			}
		assert(asked == 4 || !macs[i].msgs[asked]);
		assert(fdb_many_outcome(r, 2 * n + 1, i + 1) == macs[i].outcome);
		assert(fdb_macs[i + 1].vtep == macs[i].left);
	}
	free_results(r, 2 * n + 1);
}

/*
 * What goes in front of what: a second operation on a MAC behind the first
 * with the bridge's row between them, the bridge's rows queued in front of
 * all operations, and a group behind the operation in front of it and in
 * front of the one behind it.
 */
static void fdb_dev_together_order(void)
{
	struct zebra_dplane_ctx *r[5];
	const struct fk_msg *log = fk[FK_OUT].log;
	const struct fdb_many_msg *m = fdb_many;

	/* the same MAC again, also on a new device with the index of the one before */
	for (int again = 0; again <= 1; again++) {
		fdb_many_reset();
		gate_hold();
		fdb_many_send(1, 3, false);
		fdb_many_send(2, 3, false);
		device_life += again;
		fdb_many_send(1, 0, false);
		gate_open();
		take_results(r, 4);
		assert(fdb_nmany == 4);
		assert(m[0].mac == 1 && m[1].mac == 2 && m[0].send == m[1].send);
		assert(m[2].send > m[1].send);
		assert(m[2].mac == 1 && m[2].type == RTM_GETNEIGH && m[3].type == RTM_DELNEIGH);
		assert(!fdb_macs[1].vtep && fdb_macs[2].vtep == 3);
		free_results(r, 4);
	}
	device_life = 3;

	/* a neighbor is passed */
	fdb_many_reset();
	gate_hold();
	fdb_many_send(1, 3, false);
	fdb_many_neigh(1);
	fdb_many_send(2, 3, false);
	gate_open();
	take_results(r, 4);
	assert(fdb_nmany == 3 && m[0].send == m[1].send && !m[1].other && m[2].other);
	free_results(r, 4);

	/* what may take rows along ends behind all rows that are sent with it */
	fdb_many_reset();
	fdb_macs[1].vtep = 2;
	gate_hold();
	fdb_many_send(1, 0, true);
	next_hop_send(false);
	fdb_many_send(2, 3, false);
	gate_open();
	take_results(r, 4);
	assert(fk[FK_OUT].nlog == 4);
	assert(log[1].type == RTM_NEWNEIGH && log[2].type == RTM_DELNEIGH);
	assert(log[3].type == RTM_DELNEXTHOP);
	assert(fdb_macs[2].vtep == 3);
	free_results(r, 4);
}

static bool fail_puts(const struct nlmsghdr *h)
{
	return h->nlmsg_type == RTM_NEWNEIGH && (h->nlmsg_flags & NLM_F_REPLACE);
}

/*
 * An answer that is lost is lost for the operations that wait for one: those
 * answered before go on. A write whose silence says "taken" says nothing
 * once the socket failed.
 */
static void fdb_dev_together_lost(void)
{
	struct zebra_dplane_ctx *r[5];

	/*
	 * looks: the third is not answered, or its answer is cut. The first two
	 * are followed by a put, with the fourth one's answer still unread.
	 */
	for (int cut = 0; cut < 2; cut++) {
		fdb_many_reset();
		gate_hold();
		if (cut)
			fdb_many_cut = 3;
		else
			fdb_many_lose = 3;
		for (int i = 1; i <= 4; i++) {
			fdb_macs[i].vtep = 2;
			fdb_many_send(i, 3, true);
		}
		gate_open();
		take_results(r, 5);
		fk_recvmsg_fail_at = 0;
		for (int i = 1; i <= 4; i++) {
			assert(fdb_many_outcome(r, 5, i) ==
			       (i < 3 ? ZFDB_DEV_STANDS : ZFDB_DEV_NOT_KNOWN));
			assert(fdb_macs[i].vtep == (i < 3 ? 3 : 2));
		}
		free_results(r, 5);
	}

	/* creates: one is refused, and the last, which is to say that all were read, has no answer */
	fdb_many_reset();
	fdb_macs[2].refuses = ENOSPC;
	gate_hold();
	fdb_many_lose = 3;
	for (int i = 1; i <= 3; i++)
		fdb_many_send(i, 3, false);
	gate_open();
	take_results(r, 4);
	fk_recvmsg_fail_at = 0;
	assert(fdb_many_outcome(r, 4, 1) == ZFDB_DEV_NOT_KNOWN);
	assert(fdb_many_outcome(r, 4, 2) == ZFDB_DEV_REFUSED);
	assert(fdb_many_outcome(r, 4, 3) == ZFDB_DEV_NOT_KNOWN);
	free_results(r, 4);

	/* a call that is not sent is no answer to any of its messages */
	fdb_many_reset();
	fdb_macs[1].vtep = 2;
	fdb_macs[2].vtep = 2;
	fdb_macs[3].vtep = 3;
	fk_send_fails = fail_puts;
	gate_hold();
	for (int i = 1; i <= 3; i++)
		fdb_many_send(i, 3, true);
	gate_open();
	take_results(r, 4);
	fk_send_fails = NULL;
	assert(fdb_many_outcome(r, 4, 1) == ZFDB_DEV_NOT_KNOWN);
	assert(fdb_many_outcome(r, 4, 2) == ZFDB_DEV_NOT_KNOWN);
	assert(fdb_many_outcome(r, 4, 3) == ZFDB_DEV_STANDS);
	free_results(r, 4);
}

/*
 * Only a usable answer to the last message says that all in front of it were
 * worked on. What comes with the number of a message and is none is no "taken"
 * of that message either, and behind bytes that are no message or a word that
 * some were lost an error can be missing.
 */
static void fdb_dev_together_unusable(void)
{
	struct zebra_dplane_ctx *r[4];

	/* the last is a create behind two others, or the look of a removal behind two deletes */
	for (int look = 0; look < 2; look++)
		for (int kind = 0; kind < ODD_N; kind++) {
			fdb_many_reset();
			fdb_macs[1].vtep = fdb_macs[2].vtep = look ? 2 : 0;
			gate_hold();
			fdb_many_odd = 3;
			fdb_many_odd_kind = kind;
			for (int i = 1; i <= 3; i++)
				fdb_many_send(i, look ? 0 : 3, look && i < 3);
			gate_open();
			take_results(r, 4);
			for (int i = 1; i <= 3; i++)
				assert(fdb_many_outcome(r, 4, i) == ZFDB_DEV_NOT_KNOWN);
			free_results(r, 4);
		}

	/* it is another one's than the last: that one alone is not known */
	fdb_many_reset();
	gate_hold();
	fdb_many_odd = 1;
	fdb_many_odd_kind = ODD_OTHER_ROW;
	for (int i = 1; i <= 3; i++)
		fdb_many_send(i, 3, false);
	gate_open();
	take_results(r, 4);
	for (int i = 1; i <= 3; i++)
		assert(fdb_many_outcome(r, 4, i) ==
		       (i == 1 ? ZFDB_DEV_NOT_KNOWN : ZFDB_DEV_STANDS));
	free_results(r, 4);
}

/* An operation that lost its answer names the error of the socket */
static void fdb_dev_lost_errno(void)
{
	struct zebra_dplane_ctx *r[3];

	fdb_many_reset();
	gate_hold();
	fdb_many_lose = 2;
	fdb_many_send(1, 3, false);
	fdb_many_send(2, 3, false);
	gate_open();
	take_results(r, 3);
	fk_recvmsg_fail_at = 0;
	assert(fdb_answer(r[1], 1).outcome == ZFDB_DEV_NOT_KNOWN);
	assert(fdb_answer(r[1], 1).err == ENOBUFS);
	assert(fdb_answer(r[2], 2).err == ENOBUFS);
	free_results(r, 3);
}

/* More operations than one call takes, or one round of the provider */
static void fdb_dev_together_many(void)
{
	static struct zebra_dplane_ctx *r[FDB_MACS];
	int in_call = 0, calls = 0;

	fdb_many_reset();
	gate_hold();
	for (int i = 1; i < FDB_MACS; i++)
		fdb_many_send(i, 3, false);
	gate_open();
	take_results(r, FDB_MACS);
	assert(fdb_nmany == FDB_MACS - 1);
	for (int i = 0; i < fdb_nmany; i++) {
		if (!i || fdb_many[i].send != fdb_many[i - 1].send) {
			in_call = 0;
			calls++;
		}
		in_call++;
		assert(in_call <= 64 && fdb_many[i].mac == i + 1);
		assert(fdb_many_outcome(r, FDB_MACS, i + 1) == ZFDB_DEV_STANDS);
	}
	assert(calls <= 8);
	free_results(r, FDB_MACS);
}

/*
 * What a remote FIB is told of a MAC's row in the bridge, whole and byte for
 * byte: device 21, bridge 22, VLAN 10, VNI 9, 192.0.2.9 or group 77.
 */
enum fib_word {
	FIB_NET = 0,
	FIB_NET_NO_VLAN,
	FIB_NET_STICKY,
	FIB_NET_GROUP,
	FIB_NET_V6,
	/* over a row on a port */
	FIB_NET_CLEARS,
	FIB_NET_GONE,
	FIB_NET_GONE_V6,
	/* of a group none is named */
	FIB_NET_GONE_GROUP,
	/* the device's row alone, and the bridge's alone */
	FIB_DEVICE_GONE,
	FIB_BRIDGE_GONE,
	FIB_PORT,
	FIB_PORT_INACTIVE,
	FIB_PORT_NO_VLAN,
	FIB_PORT_AGES,
	FIB_PORT_AGES_INACTIVE,
	FIB_PORT_GONE,
	/* the bridge's own entry of a gateway's MAC */
	FIB_ENTRY,
	FIB_ENTRY_NO_VLAN,
	FIB_ENTRY_GONE,
	FIB_WORDS,
};

static const char *const fib_bytes[FIB_WORDS] = {
	[FIB_NET] =
		"500000001c000105000000000000000007000000150000000200160005000c000b0000000a000200020000000901000008000100c0000209060005000a00000008000b00090000000800090016000000",
	[FIB_NET_NO_VLAN] =
		"480000001c000105000000000000000007000000150000000200160005000c000b0000000a000200020000000901000008000100c000020908000b00090000000800090016000000",
	[FIB_NET_STICKY] =
		"500000001c000105000000000000000007000000150000004200460005000c000b0000000a000200020000000901000008000100c0000209060005000a00000008000b00090000000800090016000000",
	[FIB_NET_GROUP] =
		"500000001c000105000000000000000007000000150000000200160005000c000b0000000a000200020000000901000008000d004d000000060005000a00000008000b00090000000800090016000000",
	[FIB_NET_V6] =
		"5c0000001c000105000000000000000007000000150000000200160005000c000b0000000a00020002000000090100001400010020010db8000000000000000000000009060005000a00000008000b00090000000800090016000000",
	[FIB_NET_CLEARS] =
		"600000001c000105000000000000000007000000150000000200160005000c000b0000000a000200020000000901000010000e8005000100000000000400020008000100c0000209060005000a00000008000b00090000000800090016000000",
	[FIB_NET_GONE] =
		"500000001d000100000000000000000007000000150000000200160005000c000b0000000a000200020000000901000008000100c0000209060005000a00000008000b00090000000800090016000000",
	[FIB_NET_GONE_V6] =
		"5c0000001d000100000000000000000007000000150000000200160005000c000b0000000a00020002000000090100001400010020010db8000000000000000000000009060005000a00000008000b00090000000800090016000000",
	[FIB_NET_GONE_GROUP] =
		"5c0000001d000100000000000000000007000000150000000200160005000c000b0000000a00020002000000090100001400010000000000000000000000000000000000060005000a00000008000b00090000000800090016000000",
	[FIB_DEVICE_GONE] =
		"480000001d000100000000000000000007000000150000000200120005000c000b0000000a000200020000000901000008000100c000020908000b00090000000800090016000000",
	[FIB_BRIDGE_GONE] =
		"500000001d000100000000000000000007000000150000000200140005000c000b0000000a000200020000000901000008000100c0000209060005000a00000008000b00090000000800090016000000",
	[FIB_PORT] =
		"640000001c000105000000000000000007000000150000004200040005000c000b0000000a000200020000000901000010000e800500010001000000040002001400010000000000000000000000000000000000060005000a0000000800090016000000",
	[FIB_PORT_INACTIVE] =
		"640000001c000105000000000000000007000000150000004200040005000c000b0000000a000200020000000901000010000e800500010003000000040002001400010000000000000000000000000000000000060005000a0000000800090016000000",
	[FIB_PORT_NO_VLAN] =
		"5c0000001c000105000000000000000007000000150000004200040005000c000b0000000a000200020000000901000010000e8005000100010000000400020014000100000000000000000000000000000000000800090016000000",
	[FIB_PORT_AGES] =
		"640000001c000105000000000000000007000000150000000200040005000c000b0000000a000200020000000901000010000e800500010000000000040002001400010000000000000000000000000000000000060005000a0000000800090016000000",
	[FIB_PORT_AGES_INACTIVE] =
		"640000001c000105000000000000000007000000150000000200040005000c000b0000000a000200020000000901000010000e800500010003000000040002001400010000000000000000000000000000000000060005000a0000000800090016000000",
	[FIB_PORT_GONE] =
		"640000001d000100000000000000000007000000150000000200040005000c000b0000000a000200020000000901000010000e800500010000000000040002001400010000000000000000000000000000000000060005000a0000000800090016000000",
	[FIB_ENTRY] =
		"540000001c000105000000000000000007000000160000008000020005000c000b0000000a00020002000000090100001400010000000000000000000000000000000000060005000a0000000800090016000000",
	[FIB_ENTRY_NO_VLAN] =
		"4c0000001c000105000000000000000007000000160000008000020005000c000b0000000a000200020000000901000014000100000000000000000000000000000000000800090016000000",
	[FIB_ENTRY_GONE] =
		"540000001d000100000000000000000007000000160000008000020005000c000b0000000a00020002000000090100001400010000000000000000000000000000000000060005000a0000000800090016000000",
};

static void fib_compare(size_t word, const void *data, size_t len)
{
	const uint8_t *bytes = data;
	char hex[512];

	assert(2 * len < sizeof(hex));
	for (size_t i = 0; i < len; i++)
		snprintfrr(hex + 2 * i, 3, "%02x", bytes[i]);
	if (strcmp(hex, fib_bytes[word])) {
		fprintf(stderr, "word %zu:\n%s, wanted\n%s\n", word, hex, fib_bytes[word]);
		exit(1);
	}
}

/* ---- the bridge's row of a MAC ---- */

/* What the kernel says to one message: an errno, or a row where port is set */
struct br_word {
	int err;
	struct zfdb_br_row row;
	/* another VLAN than the one that was asked for */
	uint16_t vlan;
	/* the VLAN has one byte, the activity has none */
	bool short_vlan;
	bool short_notify;
	/* or a device: what it is */
	const char *kind;
};

static const struct br_word *br_words;
static int br_nwords;
static char br_asked[512];

/* bridge 22, VLAN 10, the MAC of the cases before */
static struct zfdb_key br_key(uint8_t mac, uint16_t vlan)
{
	struct zfdb_key key = { .ifindex = 22, .incarnation = 3, .vlan = vlan };

	key.mac = fdb_key.mac;
	key.mac.octet[5] = mac;
	return key;
}

union row_msg {
	struct nlmsghdr n;
	char data[512];
};

/* A row of the bridge as the kernel tells it, in an answer or in a message of its own */
static union row_msg br_row_msg(const struct zfdb_br_row *row, uint16_t vlan, bool short_vlan,
				bool short_notify)
{
	union row_msg msg = { .n.nlmsg_len = NLMSG_LENGTH(sizeof(struct ndmsg)) };
	struct ndmsg *ndm = NLMSG_DATA(&msg.n);
	uint8_t notify = (row->watched ? FDB_NOTIFY_BIT : 0) |
			 (row->inactive ? FDB_NOTIFY_INACTIVE_BIT : 0);
	struct rtattr *nest;

	ndm->ndm_family = AF_BRIDGE;
	ndm->ndm_ifindex = row->port;
	ndm->ndm_state = row->state == ZFDB_BR_ROW_LOCAL    ? NUD_PERMANENT
			 : row->state == ZFDB_BR_ROW_STATIC ? NUD_NOARP
							    : NUD_REACHABLE;
	ndm->ndm_flags = (row->sticky ? NTF_STICKY : 0) | (row->extern_learn ? NTF_EXT_LEARNED : 0);
	nl_attr_put(&msg.n, sizeof(msg), NDA_LLADDR, &fdb_key.mac, ETH_ALEN);
	nl_attr_put32(&msg.n, sizeof(msg), NDA_MASTER, 22);
	if (vlan)
		nl_attr_put(&msg.n, sizeof(msg), NDA_VLAN, &vlan, short_vlan ? 1 : sizeof(vlan));
	if (notify) {
		nest = nl_attr_nest(&msg.n, sizeof(msg), NDA_FDB_EXT_ATTRS | NLA_F_NESTED);
		nl_attr_put(&msg.n, sizeof(msg), NFEA_ACTIVITY_NOTIFY, &notify, !short_notify);
		nl_attr_nest_end(&msg.n, nest);
	}
	return msg;
}

static void br_tell_row(struct fake_sock *f, uint16_t type, uint32_t seq,
			const struct zfdb_br_row *row, uint16_t vlan, bool short_vlan,
			bool short_notify)
{
	const union row_msg msg = br_row_msg(row, vlan, short_vlan, short_notify);

	fk_reply(f, type, 0, seq, NLMSG_DATA(&msg.n), msg.n.nlmsg_len - NLMSG_HDRLEN);
}

/* The message in words, and that nothing else is in it */
static uint16_t br_note(const struct nlmsghdr *h)
{
	const struct ndmsg *ndm = NLMSG_DATA(h);
	struct rtattr *tb[NDA_MAX + 1], *nfea[NFEA_MAX + 1] = {};
	bool put = h->nlmsg_type == RTM_NEWNEIGH, look = h->nlmsg_type == RTM_GETNEIGH;
	uint8_t notify = 0;
	uint16_t vlan;

	netlink_parse_rtattr_flags(tb, NDA_MAX,
				   (struct rtattr *)((char *)ndm + NLMSG_ALIGN(sizeof(*ndm))),
				   h->nlmsg_len - NLMSG_LENGTH(sizeof(*ndm)), NLA_F_NESTED);
	assert(ndm->ndm_family == AF_BRIDGE && tb[NDA_LLADDR]);
	assert(!memcmp(RTA_DATA(tb[NDA_LLADDR]), &fdb_key.mac, ETH_ALEN));
	assert(!tb[NDA_DST] && !tb[NDA_NH_ID] && !tb[NDA_VNI] && !tb[NDA_SRC_VNI]);
	vlan = tb[NDA_VLAN] ? *(uint16_t *)RTA_DATA(tb[NDA_VLAN]) : 0;
	assert(!tb[NDA_VLAN] || vlan);
	assert(look == !!tb[NDA_MASTER] && look == !tb[NDA_PROTOCOL]);
	if (look) {
		assert(*(uint32_t *)RTA_DATA(tb[NDA_MASTER]) == 22);
		assert(!ndm->ndm_ifindex && !ndm->ndm_flags && !ndm->ndm_state);
		snprintfrr(br_asked + strlen(br_asked), sizeof(br_asked) - strlen(br_asked),
			   "look v%u, ", vlan);
		return vlan;
	}
	assert(*(uint8_t *)RTA_DATA(tb[NDA_PROTOCOL]) == RTPROT_ZEBRA);
	assert((ndm->ndm_flags & (NTF_SELF | NTF_MASTER)) ==
	       (ndm->ndm_ifindex == 22 ? NTF_SELF : NTF_MASTER));
	assert(!!(h->nlmsg_flags & NLM_F_CREATE) == put &&
	       !!(h->nlmsg_flags & NLM_F_REPLACE) == put);
	assert(!!(ndm->ndm_state & (NUD_REACHABLE | NUD_PERMANENT)) == put);
	if (tb[NDA_FDB_EXT_ATTRS]) {
		netlink_parse_rtattr_nested(nfea, NFEA_MAX, tb[NDA_FDB_EXT_ATTRS]);
		assert(put && nfea[NFEA_ACTIVITY_NOTIFY] && nfea[NFEA_DONT_REFRESH]);
		notify = *(uint8_t *)RTA_DATA(nfea[NFEA_ACTIVITY_NOTIFY]);
		assert(notify & FDB_NOTIFY_BIT);
	}
	snprintfrr(br_asked + strlen(br_asked), sizeof(br_asked) - strlen(br_asked),
		   "%s p%d v%u%s%s%s%s%s%s, ", put ? "put" : "del", ndm->ndm_ifindex, vlan,
		   ndm->ndm_state & NUD_PERMANENT ? " local" : "",
		   ndm->ndm_state & NUD_NOARP ? " static" : "",
		   ndm->ndm_flags & NTF_STICKY ? " sticky" : "",
		   ndm->ndm_flags & NTF_EXT_LEARNED ? " learned" : "", notify ? " watched" : "",
		   notify & FDB_NOTIFY_INACTIVE_BIT ? " inactive" : "");
	return vlan;
}

/* The question for the device of a port, and the answer. "" is one without a kind */
static void br_tell_device(struct fake_sock *f, const struct nlmsghdr *h,
			   const struct br_word *word)
{
	const struct ifinfomsg *asks = NLMSG_DATA(h);
	const struct rtattr *mask = IFLA_RTA(asks);
	union {
		struct nlmsghdr n;
		char data[256];
	} msg = { .n.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg)) };
	struct ifinfomsg *ifi = NLMSG_DATA(&msg.n);
	struct rtattr *nest;

	/* a kernel that checks strictly takes nothing else */
	assert(asks->ifi_family == AF_UNSPEC && !asks->ifi_type && !asks->ifi_flags &&
	       !asks->ifi_change);
	assert(h->nlmsg_len == NLMSG_LENGTH(sizeof(*asks)) + RTA_LENGTH(sizeof(uint32_t)) &&
	       mask->rta_type == IFLA_EXT_MASK);
	snprintfrr(br_asked + strlen(br_asked), sizeof(br_asked) - strlen(br_asked), "kind p%d, ",
		   asks->ifi_index);
	assert(br_nwords > 0);
	br_nwords--;
	br_words++;
	if (!word->kind) {
		if (word->err != FDB_SILENT)
			fk_error(f, h, h->nlmsg_seq, -word->err);
		return;
	}
	ifi->ifi_index = asks->ifi_index;
	if (word->kind[0]) {
		nest = nl_attr_nest(&msg.n, sizeof(msg), IFLA_LINKINFO);
		nl_attr_put(&msg.n, sizeof(msg), IFLA_INFO_KIND, word->kind,
			    strlen(word->kind) + 1);
		nl_attr_nest_end(&msg.n, nest);
	}
	fk_reply(f, RTM_NEWLINK, 0, h->nlmsg_seq, ifi, msg.n.nlmsg_len - NLMSG_HDRLEN);
}

/* The table of a bridge: one row in each of these VLANs, 0 is a row without one */
static const uint16_t bridge_vlans[] = { 0, 10, 20, 30, VLANID_MAX };

static void bridge_kernel(struct fake_sock *f, const struct nlmsghdr *h)
{
	const struct zfdb_br_row row = { .port = 7 };

	assert(h->nlmsg_type == RTM_GETNEIGH && (h->nlmsg_flags & NLM_F_DUMP));
	for (size_t i = 0; i < array_size(bridge_vlans); i++)
		br_tell_row(f, RTM_NEWNEIGH, h->nlmsg_seq, &row, bridge_vlans[i], false, false);
	fk_done(f, h->nlmsg_seq, 0);
}

/* A read of the bridge br brings the rows of these VLANs (wanted: a bit for each), then its end */
static void bridge_read(const struct interface *br, const struct zebra_vlan_set *vlans,
			unsigned int wanted)
{
	struct zebra_dplane_ctx *r[array_size(bridge_vlans) + 1];
	int n = 0, all = __builtin_popcount(wanted) + 1;

	fk_clear(bridge_kernel);
	assert(dplane_fdb_read_for_bridge(zebra_ns_get(), br, vlans, 7) ==
	       ZEBRA_DPLANE_REQUEST_QUEUED);
	take_results(r, all);
	for (size_t i = 0; i < array_size(bridge_vlans); i++) {
		if (!(wanted & 1 << i))
			continue;
		assert(dplane_ctx_get_op(r[n]) == DPLANE_OP_NEIGH_INSTALL);
		assert(dplane_ctx_mac_get_vlan(r[n]) == bridge_vlans[i]);
		n++;
	}
	assert(dplane_ctx_get_op(r[n]) == DPLANE_OP_FDB_READ);
	assert(dplane_ctx_get_macfdb_read_number(r[n]) == 7);
	assert(dplane_ctx_get_status(r[n]) == ZEBRA_DPLANE_REQUEST_SUCCESS);
	free_results(r, all);
	assert(neigh_reads() == 1);
}

/*
 * One read of a bridge serves several VLANs: it lets the rows of each through
 * and of no other. All rows pass for VLAN 0, and on a bridge that is not
 * VLAN-aware, whose rows name none.
 */
static void bridge_read_vlans(void)
{
	struct zebra_if br_zif = { .zif_type = ZEBRA_IF_BRIDGE };
	const struct interface br_if = { .ifindex = 9, .info = &br_zif };
	struct zebra_vlan_set vlans = {};

	br_zif.l2info.br.bridge.vlan_aware = 1;
	bridge_read(&br_if, &vlans, 0);
	zebra_vlan_set_add(&vlans, 10);
	bridge_read(&br_if, &vlans, 1 << 1);
	zebra_vlan_set_add(&vlans, 30);
	zebra_vlan_set_add(&vlans, VLANID_MAX);
	bridge_read(&br_if, &vlans, 1 << 1 | 1 << 3 | 1 << 4);
	zebra_vlan_set_add(&vlans, 0);
	bridge_read(&br_if, &vlans, 0x1f);
	/* the next read of the whole table passes them all again */
	vlans = (struct zebra_vlan_set){};
	zebra_vlan_set_add(&vlans, 20);
	bridge_read(&br_if, &vlans, 1 << 2);
	br_zif.l2info.br.bridge.vlan_aware = 0;
	bridge_read(&br_if, &vlans, 0x1f);
}

static void br_kernel(struct fake_sock *f, const struct nlmsghdr *h)
{
	const struct br_word *word = br_words;
	uint16_t vlan;

	if (h->nlmsg_type == RTM_GETLINK && !(h->nlmsg_flags & NLM_F_DUMP)) {
		br_tell_device(f, h, word);
		return;
	}

	if ((h->nlmsg_type != RTM_GETNEIGH && h->nlmsg_type != RTM_NEWNEIGH &&
	     h->nlmsg_type != RTM_DELNEIGH) ||
	    (h->nlmsg_flags & NLM_F_DUMP) == NLM_F_DUMP) {
		fk_default(f, h);
		return;
	}
	vlan = br_note(h);
	assert(br_nwords > 0);
	br_nwords--;
	br_words++;
	if (word->row.port)
		br_tell_row(f, RTM_NEWNEIGH, h->nlmsg_seq, &word->row,
			    word->vlan ? word->vlan : vlan, word->short_vlan, word->short_notify);
	else if (word->err != FDB_SILENT)
		fk_error(f, h, h->nlmsg_seq, -word->err);
}

/* The row of a message of the kernel's own */
static struct dplane_fdb_row row_heard(union row_msg *msg, uint16_t type)
{
	struct zebra_dplane_ctx *r[1];
	struct dplane_fdb_row row;

	msg->n.nlmsg_type = type;
	assert(!netlink_neigh_change(&msg->n));
	take_results(r, 1);
	row = *dplane_ctx_mac_get_row(r[0]);
	free_results(r, 1);
	return row;
}

static struct dplane_fdb_row dev_row_heard(const char *hex, uint16_t type)
{
	union row_msg msg = {};

	msg.n.nlmsg_len = NLMSG_LENGTH(fdb_row_bytes(hex, NLMSG_DATA(&msg.n)));
	return row_heard(&msg, type);
}

/* The bytes that answer the looks of fdb_dev_rows(), as messages: they say the same */
static void fdb_dev_rows_heard(void)
{
	const struct zfdb_dev_wish a = fdb_wish_address("10.0.0.2"),
				   six = fdb_wish_address("2001:db8::2"),
				   ten = { .to = ZFDB_DEV_TO_GROUP, .group = 10, .is_static = true };
	struct zfdb_dev_wish six_static = six;
	const struct {
		const char *hex;
		const struct zfdb_dev_wish *wish;
		bool as_wished;
	} rows[] = {
		{ fdb_row_address, &a, true },
		{ fdb_row_own_path, &a, false },
		{ fdb_row_sticky_group, &ten, true },
		{ fdb_row_v6_permanent, &six, false },
		{ fdb_row_v6_permanent_sticky, &six_static, false },
	};
	struct dplane_fdb_row row;

	six_static.is_static = true;
	fk_clear(fk_default);
	for (size_t i = 0; i < array_size(rows); i++)
		for (int del = 0; del <= 1; del++) {
			row = dev_row_heard(rows[i].hex, del ? RTM_DELNEIGH : RTM_NEWNEIGH);
			assert(row.of == DPLANE_FDB_ROW_OF_DEVICE);
			assert(row.dev.to == rows[i].wish->to);
			assert(zfdb_dev_row_as_wished(&row.dev, rows[i].wish) == rows[i].as_wished);
		}
	row = dev_row_heard(fdb_row_own_path, RTM_NEWNEIGH);
	assert(row.dev.own_path && zfdb_dev_row_marked(&row.dev));
	/* a change of zebra's row by somebody else, and the end of such a row */
	for (int del = 0; del <= 1; del++) {
		row = dev_row_heard(fdb_row_nowhere, del ? RTM_DELNEIGH : RTM_NEWNEIGH);
		assert(row.of == DPLANE_FDB_ROW_OF_DEVICE && row.dev.to == ZFDB_DEV_TO_NONE);
		assert(!zfdb_dev_row_as_wished(&row.dev, &a));
	}
}

static void br_send(const struct zfdb_key *key, const struct zfdb_br_operation *op, uint32_t id)
{
	struct zebra_dplane_ctx *ctx = dplane_tagged_fdb_br_ctx(key, op, NULL, 0, 1, id);

	assert(ctx);
	dplane_tagged_enqueue(&ctx);
}

/* The answer. The context never fails in the kernel, whatever the outcome is */
static struct zfdb_br_result br_answer(struct zebra_dplane_ctx *ctx, uint32_t id)
{
	assert(dplane_ctx_get_op(ctx) == DPLANE_OP_FDB_BR_SET);
	assert(dplane_ctx_get_tag_class(ctx) == 1 && dplane_ctx_get_tag_id(ctx) == id);
	assert(dplane_ctx_get_fdb_br(ctx)->key.incarnation == 3);
	return dplane_ctx_get_fdb_br(ctx)->op.result;
}

/*
 * Each message with its attributes, and what is read of a row. Ports 7 and 8,
 * the VXLAN port 21, the bridge itself 22.
 */
static void fdb_br_messages(void)
{
	static const struct zfdb_br_row host = { .port = 7 },
					ours = { .port = 21, .extern_learn = true },
					sync = { .port = 7,
						 .state = ZFDB_BR_ROW_STATIC,
						 .watched = true };
	const struct {
		struct zfdb_br_operation op;
		struct br_word words[4];
		const char *asked;
		enum zfdb_br_outcome outcome;
		int err;
		bool no_vlan;
		bool inactive;
		bool unlearn_again;
	} cases[] = {
		/* a destination: new, sticky, over a host, right already */
		{ { .wish = { .want = ZFDB_BR_NET, .port = 21 } },
		  { { ENOENT }, { 0 } },
		  "look v10, put p21 v10 learned, ",
		  ZFDB_BR_STANDS },
		{ { .wish = { .want = ZFDB_BR_NET, .port = 21, .sticky = true } },
		  { { ENOENT }, { 0 } },
		  "look v10, put p21 v10 static sticky, ",
		  ZFDB_BR_STANDS },
		{ { .wish = { .want = ZFDB_BR_NET, .port = 21 } },
		  { { .row = host }, { 0 } },
		  "look v10, put p21 v10 learned, ",
		  ZFDB_BR_STANDS },
		{ { .wish = { .want = ZFDB_BR_NET, .port = 21 }, .vxlan = { 21 } },
		  { { .row = ours } },
		  "look v10, ",
		  ZFDB_BR_STANDS },
		/* other marks, and a local row on the port with zebra's */
		{ { .wish = { .want = ZFDB_BR_NET, .port = 21 }, .vxlan = { 21 } },
		  { { .row = { .port = 21, .state = ZFDB_BR_ROW_STATIC, .sticky = true } },
		    { 0 },
		    { 0 } },
		  "look v10, del p21 v10, put p21 v10 learned, ",
		  ZFDB_BR_STANDS },
		{ { .wish = { .want = ZFDB_BR_NET, .port = 21 }, .vxlan = { 21 } },
		  { { .row = { .port = 21, .state = ZFDB_BR_ROW_LOCAL, .extern_learn = true } },
		    { 0 },
		    { 0 } },
		  "look v10, del p21 v10, put p21 v10 learned, ",
		  ZFDB_BR_STANDS },
		/* the bridge's own entry: it may go, or not. One on a port may not */
		{ { .wish = { .want = ZFDB_BR_NET, .port = 21 }, .local_goes = true },
		  { { .row = { .port = 22, .state = ZFDB_BR_ROW_LOCAL } }, { 0 }, { 0 } },
		  "look v10, del p22 v10, put p21 v10 learned, ",
		  ZFDB_BR_STANDS },
		{ { .wish = { .want = ZFDB_BR_NET, .port = 21 } },
		  { { .row = { .port = 22, .state = ZFDB_BR_ROW_LOCAL } } },
		  "look v10, ",
		  ZFDB_BR_REFUSED },
		{ { .wish = { .want = ZFDB_BR_NET, .port = 21 }, .local_goes = true },
		  { { .row = { .port = 7, .state = ZFDB_BR_ROW_LOCAL } } },
		  "look v10, ",
		  ZFDB_BR_REFUSED },
		/* a gateway set asks for it, or gives it up */
		{ { .wish = { .want = ZFDB_BR_NET, .port = 21 }, .gateway = ZFDB_GW_ASK_ON },
		  { { 0 } },
		  "put p22 v10 local, ",
		  ZFDB_BR_OWN_ENTRY },
		{ { .wish = { .want = ZFDB_BR_NET, .port = 21 }, .gateway = ZFDB_GW_ASK_ON },
		  { { EINVAL }, { ENOENT }, { 0 } },
		  "put p22 v10 local, look v10, put p21 v10 learned, ",
		  ZFDB_BR_STANDS },
		{ { .wish = { .want = ZFDB_BR_NET, .port = 21, .sticky = true },
		    .gateway = ZFDB_GW_ASK_OFF },
		  { { .row = { .port = 22, .state = ZFDB_BR_ROW_LOCAL } }, { 0 } },
		  "look v10, put p21 v10 static sticky, ",
		  ZFDB_BR_STANDS },
		{ { .gateway = ZFDB_GW_ASK_OFF },
		  { { .row = { .port = 22, .state = ZFDB_BR_ROW_LOCAL } }, { 0 } },
		  "look v0, del p22 v0, ",
		  ZFDB_BR_NO_ROW,
		  .no_vlan = true },
		/* on a port, with and without a VLAN */
		{ { .wish = { .want = ZFDB_BR_ACCESS, .port = 7 } },
		  { { .row = host }, { 0 } },
		  "look v0, put p7 v0 static watched, ",
		  ZFDB_BR_STANDS,
		  .no_vlan = true },
		{ { .wish = { .want = ZFDB_BR_ACCESS, .port = 7, .inactive = true } },
		  { { ENOENT }, { 0 } },
		  "look v10, put p7 v10 static watched inactive, ",
		  ZFDB_BR_STANDS,
		  .inactive = true },
		{ { .wish = { .want = ZFDB_BR_ACCESS, .port = 7 } },
		  { { .row = { .port = 7,
			       .state = ZFDB_BR_ROW_STATIC,
			       .watched = true,
			       .inactive = true } },
		    { 0 },
		    { 0 } },
		  "look v10, put p7 v10 static, put p7 v10 static watched, ",
		  ZFDB_BR_STANDS },
		/* a host's */
		{ { .wish = { .want = ZFDB_BR_HOST, .port = 8 } },
		  { { .row = sync }, { 0 } },
		  "look v10, put p8 v10 watched, ",
		  ZFDB_BR_STANDS },
		/* it is let go, it goes */
		{ { .wish = { .want = ZFDB_BR_RELEASE }, .own = 21 },
		  { { 0 }, { .row = sync }, { .kind = "veth" }, { 0 } },
		  "del p21 v10, look v10, kind p7, put p7 v10 watched, ",
		  ZFDB_BR_LEFT },
		{ { .wish = { .want = ZFDB_BR_RELEASE }, .own = 21, .access = 7 },
		  { { 0 }, { .row = sync }, { 0 } },
		  "del p21 v10, look v10, put p7 v10 watched, ",
		  ZFDB_BR_LEFT },
		/* whose a row with marks is says the device of its port, which may have gone */
		{ { .wish = { .want = ZFDB_BR_RELEASE } },
		  { { .row = ours }, { .kind = "vxlan" }, { 0 } },
		  "look v10, kind p21, del p21 v10, ",
		  ZFDB_BR_NO_ROW },
		{ { .wish = { .want = ZFDB_BR_RELEASE } },
		  { { .row = { .port = 8, .state = ZFDB_BR_ROW_STATIC, .sticky = true } },
		    { .kind = "" } },
		  "look v10, kind p8, ",
		  ZFDB_BR_LEFT },
		{ { .wish = { .want = ZFDB_BR_RELEASE } },
		  { { .row = ours }, { ENODEV } },
		  "look v10, kind p21, ",
		  ZFDB_BR_NO_ROW },
		{ { .wish = { .want = ZFDB_BR_RELEASE } },
		  { { .row = ours }, { FDB_SILENT } },
		  "look v10, kind p21, ",
		  ZFDB_BR_NOT_KNOWN,
		  EIO },
		/* the bridge's own entry is never asked for */
		{ { .wish = { .want = ZFDB_BR_RELEASE } },
		  { { .row = { .port = 22, .state = ZFDB_BR_ROW_LOCAL, .extern_learn = true } } },
		  "look v10, ",
		  ZFDB_BR_LEFT },
		{ { .wish = { .want = ZFDB_BR_NONE }, .own = 21 },
		  { { 0 } },
		  "del p21 v10, ",
		  ZFDB_BR_NO_ROW },
		{ { .wish = { .want = ZFDB_BR_NONE }, .own = 21, .unlearn = 7 },
		  { { ENOENT }, { ENOENT }, { ENOENT } },
		  "del p7 v10, del p21 v10, look v10, ",
		  ZFDB_BR_NO_ROW },
		/* a host has taken it off the VXLAN port, with zebra's mark */
		{ { .wish = { .want = ZFDB_BR_NONE }, .own = 21 },
		  { { ENOENT }, { .row = { .port = 7, .watched = true } }, { 0 } },
		  "del p21 v10, look v10, del p7 v10, ",
		  ZFDB_BR_NO_ROW },
		/* a delete without a VLAN may have found a copy alone */
		{ { .wish = { .want = ZFDB_BR_NONE }, .own = 21, .all_vlans = true },
		  { { 0 }, { ENOENT } },
		  "del p21 v0, look v0, ",
		  ZFDB_BR_NO_ROW,
		  .no_vlan = true },
		{ { .wish = { .want = ZFDB_BR_NONE }, .own = 21, .unlearn = 7 },
		  { { EBUSY }, { 0 } },
		  "del p7 v10, del p21 v10, ",
		  ZFDB_BR_NO_ROW,
		  .unlearn_again = true },
		/* refused: what is there says something else and goes */
		{ { .wish = { .want = ZFDB_BR_ACCESS, .port = 8 } },
		  { { .row = sync }, { EPERM }, { 0 } },
		  "look v10, put p8 v10 static watched, del p7 v10, ",
		  ZFDB_BR_REFUSED,
		  EPERM },
		{ { .wish = { .want = ZFDB_BR_HOST, .port = 8 } },
		  { { ENOENT }, { EINVAL } },
		  "look v10, put p8 v10 watched, ",
		  ZFDB_BR_NO_PLACE,
		  EINVAL },
		/* no answer, and the row of another VLAN */
		{ { .wish = { .want = ZFDB_BR_NONE }, .unlearn = 7 },
		  { { FDB_SILENT } },
		  "del p7 v10, ",
		  ZFDB_BR_NOT_KNOWN,
		  EIO,
		  .unlearn_again = true },
		{ { .wish = { .want = ZFDB_BR_NONE } },
		  { { .row = host, .vlan = 11 } },
		  "look v10, ",
		  ZFDB_BR_NOT_KNOWN,
		  EBADMSG },
		/* attributes that are too short to be read */
		{ { .wish = { .want = ZFDB_BR_NONE } },
		  { { .row = host, .short_vlan = true } },
		  "look v10, ",
		  ZFDB_BR_NOT_KNOWN,
		  EBADMSG },
		{ { .wish = { .want = ZFDB_BR_ACCESS, .port = 7 } },
		  { { .row = sync, .short_notify = true } },
		  "look v10, ",
		  ZFDB_BR_NOT_KNOWN,
		  EBADMSG },
	};
	struct zebra_dplane_ctx *r[1];
	struct zfdb_br_result result;

	for (size_t i = 0; i < array_size(cases); i++) {
		const uint32_t vlan = !cases[i].no_vlan * 10;
		struct zfdb_key key = br_key(2, vlan);

		fk_clear(br_kernel);
		br_words = cases[i].words;
		br_nwords = array_size(cases[i].words);
		br_asked[0] = '\0';
		br_send(&key, &cases[i].op, 9);
		take_results(r, 1);
		result = br_answer(r[0], 9);
		free_results(r, 1);
		if (strcmp(br_asked, cases[i].asked) || result.outcome != cases[i].outcome ||
		    result.err != cases[i].err || result.inactive != cases[i].inactive ||
		    result.unlearn_again != cases[i].unlearn_again) {
			fprintf(stderr, "case %zu: %s%s, errno %d%s%s\n", i, br_asked,
				zfdb_br_outcome_name(result.outcome), result.err,
				result.inactive ? ", inactive" : "",
				result.unlearn_again ? ", unlearn again" : "");
			exit(1);
		}
	}
	assert(!dplane_tagged_fdb_br_ctx(&fdb_key, &cases[0].op, NULL, 0, 0, 1));
}

/* The row of the MAC to the VXLAN port, with the MAC as the request's number */
static void br_many_send(uint8_t mac, uint16_t vlan)
{
	const struct zfdb_br_operation op = { .wish = { .want = ZFDB_BR_NET, .port = 21 } };
	struct zfdb_key key = br_key(mac, vlan);

	br_send(&key, &op, mac);
}

/* The row of the MAC on the VXLAN port goes */
static void br_many_end(uint8_t mac, uint16_t vlan)
{
	const struct zfdb_br_operation op = { .wish = { .want = ZFDB_BR_NONE }, .own = 21 };
	struct zfdb_key key = br_key(mac, vlan);

	br_send(&key, &op, mac);
}

/* The messages in their order: one a word, the MAC with the kind. A space begins a call */
static const char *br_many_order(void)
{
	static char order[512];
	size_t len = 0;

	for (int i = 0; i < fdb_nmany; i++) {
		const struct fdb_many_msg *m = &fdb_many[i];

		assert(len + 16 < sizeof(order));
		len += snprintfrr(order + len, sizeof(order) - len, "%s%s%u%s",
				  i && m->send != m[-1].send ? " " : "", m->other ? "b" : "d",
				  m->mac,
				  m->type == RTM_GETNEIGH   ? "?"
				  : m->type == RTM_DELNEIGH ? "-"
							    : "+");
	}
	return order;
}

static void br_many_is(const char *want)
{
	const char *order = br_many_order();

	if (strcmp(order, want)) {
		fprintf(stderr, "%s, wanted %s\n", order, want);
		exit(1);
	}
}

/*
 * Operations of both kinds go to the kernel together, those on the devices'
 * rows in front. One that may touch the row of another one begins anew.
 */
static void fdb_br_together(void)
{
	struct zebra_dplane_ctx *r[80];
	struct zfdb_br_result result;

	/* two MACs, each with both rows, and what a removal of a row needs beside it */
	fdb_many_reset();
	fdb_macs[3].vtep = 3;
	gate_hold();
	br_many_send(1, 10);
	fdb_many_send(1, 3, false);
	br_many_send(2, 10);
	fdb_many_send(2, 3, false);
	fdb_many_send(3, 0, false);
	gate_open();
	take_results(r, 6);
	br_many_is("d1+d2+ b1?b2? b1+b2+ d3? d3-");
	/* handed on in the same order */
	for (int i = 1; i <= 5; i++)
		assert(dplane_ctx_get_op(r[i]) ==
		       (i == 3 || i == 4 ? DPLANE_OP_FDB_BR_SET : DPLANE_OP_FDB_DEV_SET));
	free_results(r, 6);

	/* a MAC goes: the bridge sends nothing there any more when the device's row goes */
	fdb_many_reset();
	gate_hold();
	fdb_many_send(1, 3, false);
	br_many_end(2, 10);
	fdb_many_send(2, 0, true);
	gate_open();
	take_results(r, 4);
	br_many_is("d1+ b2- d2-");
	free_results(r, 4);

	/* other VLANs are other rows, no VLAN is every one */
	fdb_many_reset();
	gate_hold();
	br_many_send(1, 10);
	br_many_send(1, 20);
	gate_open();
	take_results(r, 3);
	br_many_is("b1?b1? b1+b1+");
	free_results(r, 3);
	for (int first = 0; first <= 10; first += 10) {
		fdb_many_reset();
		gate_hold();
		br_many_send(1, first);
		br_many_send(2, 10);
		br_many_send(1, 10 - first);
		gate_open();
		take_results(r, 4);
		br_many_is("b1?b2? b1+b2+ b1? b1+");
		free_results(r, 4);
	}

	/* a second one on the device's row takes the bridge's in front of it along */
	fdb_many_reset();
	gate_hold();
	fdb_many_send(1, 3, false);
	br_many_send(1, 10);
	fdb_many_send(1, 0, true);
	gate_open();
	take_results(r, 4);
	br_many_is("d1+ b1? b1+ d1-");
	free_results(r, 4);

	/* a neighbor is passed, the row of the same MAC is not */
	fdb_many_reset();
	gate_hold();
	br_many_send(1, 10);
	fdb_many_neigh(5);
	br_many_send(2, 10);
	br_many_send(1, 10);
	gate_open();
	take_results(r, 5);
	br_many_is("b1?b2? b1+b2+ b5+ b1? b1+");
	free_results(r, 5);

	/* the answer to the second look is lost: the first one goes on */
	fdb_many_reset();
	gate_hold();
	fdb_many_lose = 2;
	for (int i = 1; i <= 3; i++)
		br_many_send(i, 10);
	gate_open();
	take_results(r, 4);
	fk_recvmsg_fail_at = 0;
	br_many_is("b1?b2?b3? b1+");
	for (int i = 1; i <= 3; i++) {
		result = br_answer(r[i], i);
		assert(result.outcome == (i == 1 ? ZFDB_BR_STANDS : ZFDB_BR_NOT_KNOWN));
	}
	free_results(r, 4);

	/* more than one call takes */
	fdb_many_reset();
	gate_hold();
	for (int i = 1; i <= 70; i++)
		br_many_send(i, 10);
	gate_open();
	take_results(r, 71);
	assert(fdb_nmany == 140);
	assert(fdb_many[63].send == fdb_many[0].send && fdb_many[64].type == RTM_NEWNEIGH);
	for (int i = 1; i <= 70; i++)
		assert(br_answer(r[i], i).outcome == ZFDB_BR_STANDS);
	free_results(r, 71);
}

/* What the socket for events has when a write is answered */
static void br_events_kernel(struct fake_sock *f, const struct nlmsghdr *h)
{
	static const struct zfdb_br_row told[] = {
		{ .port = 7, .state = ZFDB_BR_ROW_STATIC, .watched = true },
		{ .port = 7, .watched = true },
		{ .port = 7, .watched = true, .inactive = true },
		{ .port = 7 },
	};

	if (h->nlmsg_type == RTM_GETNEIGH && (h->nlmsg_flags & NLM_F_DUMP) == NLM_F_DUMP) {
		for (size_t i = 0; i < array_size(told); i++)
			br_tell_row(f, RTM_NEWNEIGH, h->nlmsg_seq, &told[i], 10, false, false);
		fk_done(f, h->nlmsg_seq, 0);
	} else if (h->nlmsg_type == RTM_GETNEIGH) {
		fk_error(f, h, h->nlmsg_seq, -ENOENT);
	} else {
		if (h->nlmsg_type == RTM_NEWNEIGH) {
			for (size_t i = 0; i < array_size(told); i++)
				br_tell_row(&fk[FK_IN], RTM_NEWNEIGH, 0, &told[i], 10, false,
					    false);
			br_tell_row(&fk[FK_IN], RTM_DELNEIGH, 0, &told[0], 0, false, false);
		}
		fk_default(f, h);
	}
}

/*
 * The messages of an operation are in zebra's queue in front of its answer. A
 * row says whether the kernel tells of its activity, also one that ages, and
 * whether a read brought it.
 */
static bool br_row_same(const struct zfdb_br_row *a, const struct zfdb_br_row *b)
{
	return a->port == b->port && a->state == b->state && a->sticky == b->sticky &&
	       a->extern_learn == b->extern_learn && a->watched == b->watched &&
	       a->inactive == b->inactive && a->on_bridge == b->on_bridge;
}

/* Each row of the bridge, as the answer to a look and as a message */
static void fdb_br_rows_heard(void)
{
	/* what it finds it takes away, and it does not ask for the port */
	const struct zfdb_br_operation op = { .wish = { .want = ZFDB_BR_NONE }, .access = 7 };
	const struct zfdb_key key = br_key(2, 10);
	struct zebra_dplane_ctx *r[1];
	const struct zfdb_br_row *found;
	struct dplane_fdb_row heard;

	for (int i = 0; i < 6 * 16; i++) {
		const struct br_word words[] = { { .row = {
			.port = i % 2 ? 22 : 7,
			.on_bridge = i % 2,
			.state = i / 2 % 3,
			.sticky = i / 6 & 1,
			.extern_learn = i / 6 & 2,
			.watched = i / 6 & 4,
			.inactive = i / 6 & 8,
		} }, { 0 } };
		union row_msg msg = br_row_msg(&words[0].row, 10, false, false);

		fk_clear(br_kernel);
		br_words = words;
		br_nwords = array_size(words);
		br_asked[0] = '\0';
		br_send(&key, &op, 9);
		take_results(r, 1);
		found = &dplane_ctx_get_fdb_br(r[0])->op.row;
		heard = row_heard(&msg, i % 4 ? RTM_NEWNEIGH : RTM_DELNEIGH);
		assert(heard.of == DPLANE_FDB_ROW_OF_BRIDGE);
		assert(br_row_same(&heard.br, &words[0].row) && br_row_same(&heard.br, found));
		free_results(r, 1);
	}
	for (int bad = 0; bad <= 1; bad++) {
		const struct zfdb_br_row row = { .port = 7, .watched = true };
		union row_msg msg = br_row_msg(&row, 10, false, bad);

		heard = row_heard(&msg, RTM_NEWNEIGH);
		assert(heard.of == (bad ? DPLANE_FDB_ROW_OF_NONE : DPLANE_FDB_ROW_OF_BRIDGE));
	}
}

/*
 * A request that somebody asks for is in the queue until the message goes, was
 * sent at that time, and has ended once its context has. So one of the bridge's
 * row, whose operation is not a message of the batch.
 */
static void request_tracked(void)
{
	const struct zfdb_br_operation op = { .wish = { .want = ZFDB_BR_ACCESS, .port = 7 } };
	struct zfdb_key key = br_key(2, 10);
	struct zebra_tc_filter a = filter(20);
	struct zreq_track *of_filter = zreq_track_new(), *of_row = zreq_track_new();
	struct zebra_dplane_ctx *row, *r[3];
	struct zreq_look look;
	int64_t sent;

	fk_clear(fk_default);
	clock_hold();
	gate_hold();
	a.track = of_filter;
	dplane_tc_filter_add(&a);
	row = dplane_tagged_fdb_br_ctx(&key, &op, NULL, 0, 1, 9);
	dplane_ctx_set_track(row, of_row);
	dplane_tagged_enqueue(&row);
	assert(zreq_track_look(of_filter).place == ZREQ_QUEUED);
	assert(zreq_track_look(of_row).place == ZREQ_QUEUED);

	sent = clock_move(15 * 1000000) / 1000;
	gate_open();
	take_results(r, 3);
	clock_release();
	look = zreq_track_look(of_filter);
	assert(look.place == ZREQ_SENT && look.sent == sent);
	look = zreq_track_look(of_row);
	assert(look.place == ZREQ_SENT && look.sent == sent);

	free_results(r, 3);
	assert(zreq_track_look(of_filter).place == ZREQ_DROPPED);
	assert(zreq_track_look(of_row).place == ZREQ_DROPPED);
	zreq_track_leave(&of_filter);
	zreq_track_leave(&of_row);
}

/* What is seen of the two while the kernel has the message of filter 20 */
static struct zreq_track *tracks[2];
static struct zreq_look seen_at_first[2];

static void slow_first(struct fake_sock *f, const struct nlmsghdr *h)
{
	if (tc_handle(h) == 20 && h->nlmsg_type == RTM_NEWTFILTER) {
		for (int i = 0; i < 2; i++)
			seen_at_first[i] = zreq_track_look(tracks[i]);
	}
	if (tc_handle(h) == 20)
		clock_move(5 * 1000000);
	fk_default(f, h);
}

/*
 * A message that does not fit into the batch any more sends what is in there
 * and waits for the answer: the kernel has the request behind that only then.
 * Of one with two messages it counts when the first one goes.
 */
static void request_tracked_behind_a_batch(void)
{
	struct zebra_tc_filter two[2] = { filter(20), filter(21) };
	struct zebra_dplane_ctx *r[3];
	struct zreq_look look;
	int64_t sent;
	uint32_t len;

	fk_clear(fk_default);
	dplane_tc_filter_add(&two[0]);
	take_results(r, 1);
	free_results(r, 1);
	len = NLMSG_ALIGN(fk[FK_OUT].log[0].len);

	for (int update = 0; update < 2; update++) {
		netlink_set_batch_buffer_size(len + 4, len + 4, true);
		fk_clear(slow_first);
		clock_hold();
		gate_hold();
		for (int i = 0; i < 2; i++) {
			tracks[i] = zreq_track_new();
			two[i].track = tracks[i];
			if (update && !i)
				dplane_tc_filter_update(&two[i]);
			else
				dplane_tc_filter_add(&two[i]);
		}
		sent = clock_move(1000000) / 1000;
		gate_open();
		take_results(r, 3);
		clock_release();
		netlink_set_batch_buffer_size(0, 0, false);

		assert(seen_at_first[0].place == ZREQ_SENT && seen_at_first[0].sent == sent);
		assert(seen_at_first[1].place == ZREQ_QUEUED);
		look = zreq_track_look(tracks[0]);
		assert(look.place == ZREQ_SENT && look.sent == sent);
		look = zreq_track_look(tracks[1]);
		assert(look.place == ZREQ_SENT && look.sent == sent + (update ? 10000 : 5000));
		free_results(r, 3);
		for (int i = 0; i < 2; i++)
			zreq_track_leave(&tracks[i]);
	}
}

/*
 * What a request that waits in the queue was for has gone: the kernel does not
 * get it, those around it go on in their order
 */
static void request_withdrawn(void)
{
	struct zebra_tc_filter f[3] = { filter(20), filter(21), filter(22) };
	struct zebra_dplane_ctx *r[4];

	fk_clear(fk_default);
	gate_hold();
	for (int i = 0; i < 3; i++) {
		f[i].track = zreq_track_new();
		dplane_tc_filter_add(&f[i]);
	}
	zreq_track_withdraw(&f[1].track);
	gate_open();
	take_results(r, 4);
	assert(fk[FK_OUT].nlog == 3);
	assert(fk[FK_OUT].log[1].handle == 20 && fk[FK_OUT].log[2].handle == 22);
	for (int i = 0; i < 3; i++) {
		assert(dplane_ctx_tc_filter_get_handle(r[1 + i]) == 20u + i);
		assert(dplane_ctx_get_status(r[1 + i]) ==
		       (i == 1 ? ZEBRA_DPLANE_REQUEST_FAILURE : ZEBRA_DPLANE_REQUEST_SUCCESS));
		zreq_track_leave(&f[i].track);
	}
	free_results(r, 4);
}

/* The same for one whose message is in the batch already */
static void request_withdrawn_in_a_batch(void)
{
	struct zebra_tc_filter f[4] = { filter(20), filter(21), filter(22), filter(23) };
	struct zebra_dplane_ctx *r[5];

	fk_clear(fk_default);
	gate_hold();
	for (int i = 0; i < 4; i++) {
		f[i].track = zreq_track_new();
		dplane_tc_filter_add(&f[i]);
	}
	late_behind = f[0].track;
	withdrawn_late = f[2].track;
	gate_open();
	take_results(r, 5);
	assert(!withdrawn_late);
	late_behind = NULL;
	for (int i = 0; i < fk[FK_OUT].nlog; i++)
		assert(fk[FK_OUT].log[i].handle != 22);
	assert(fk[FK_OUT].sends == 2);
	for (int i = 0; i < 4; i++) {
		assert(dplane_ctx_tc_filter_get_handle(r[1 + i]) == 20u + i);
		assert(dplane_ctx_get_status(r[1 + i]) ==
		       (i == 2 ? ZEBRA_DPLANE_REQUEST_FAILURE : ZEBRA_DPLANE_REQUEST_SUCCESS));
		if (i != 2)
			zreq_track_leave(&f[i].track);
	}
	free_results(r, 5);
}

/* A message with an address, or the number of a next hop, of len octets and what else it needs */
struct addr_msg {
	uint16_t type;
	uint8_t family;
	/* the attribute with it, the others of the message are right */
	uint16_t attr;
	size_t len;
};

/* A route with it, in the last of two next hops if the attribute is RTA_MULTIPATH */
static void route_msg_tell(const struct addr_msg *m, const uint8_t *octets)
{
	const struct rtmsg rtm = {
		.rtm_family = m->family,
		.rtm_dst_len = 32,
		.rtm_table = RT_TABLE_MAIN,
		.rtm_protocol = RTPROT_KERNEL,
		.rtm_type = RTN_UNICAST,
	};
	const size_t right = m->family == AF_INET ? IPV4_MAX_BYTELEN : IPV6_MAX_BYTELEN;
	const uint32_t oif = 7;
	union row_msg msg = { .n.nlmsg_len = NLMSG_LENGTH(sizeof(rtm)) };
	struct rtattr *hops;
	struct rtnexthop *hop;

	memcpy(NLMSG_DATA(&msg.n), &rtm, sizeof(rtm));
	if (m->attr != RTA_DST)
		nl_attr_put(&msg.n, sizeof(msg), RTA_DST, octets, right);
	if (m->attr != RTA_MULTIPATH) {
		nl_attr_put(&msg.n, sizeof(msg), RTA_OIF, &oif, sizeof(oif));
		nl_attr_put(&msg.n, sizeof(msg), m->attr, octets, m->len);
	} else {
		hops = nl_attr_nest(&msg.n, sizeof(msg), RTA_MULTIPATH);
		for (unsigned int i = 0; i < 2; i++) {
			hop = nl_attr_rtnh(&msg.n, sizeof(msg));
			hop->rtnh_ifindex = oif + i;
			nl_attr_put(&msg.n, sizeof(msg), RTA_GATEWAY, octets, i ? m->len : right);
			nl_attr_rtnh_end(&msg.n, hop);
		}
		nl_attr_nest_end(&msg.n, hops);
	}
	fk_reply(&fk[FK_IN], m->type, 0, 0, NLMSG_DATA(&msg.n), msg.n.nlmsg_len - NLMSG_HDRLEN);
}

static void addr_msg_tell(const struct addr_msg *m)
{
	static const uint8_t octets[128] = { 0x20, 0x01, 0x0d, 0xb8, 5, 6, 7, 8 };
	const struct ndmsg ndm = {
		.ndm_family = m->family,
		.ndm_ifindex = 7,
		.ndm_state = NUD_REACHABLE,
		.ndm_type = RTN_UNICAST,
		.ndm_flags = m->family == AF_BRIDGE ? NTF_SELF : 0,
	};
	const struct ifaddrmsg ifa = { .ifa_family = m->family,
				       .ifa_prefixlen = 24,
				       .ifa_index = 7 };
	const struct nhmsg nhm = { .nh_family = m->family, .nh_protocol = RTPROT_KERNEL };
	bool neigh = m->type == RTM_NEWNEIGH;
	union row_msg msg = { .n.nlmsg_len = NLMSG_LENGTH(neigh ? sizeof(ndm) : sizeof(ifa)) };

	if (m->type == RTM_NEWROUTE) {
		route_msg_tell(m, octets);
		return;
	}
	if (m->type == RTM_NEWNEXTHOP) {
		memcpy(NLMSG_DATA(&msg.n), &nhm, sizeof(nhm));
		msg.n.nlmsg_len = NLMSG_LENGTH(sizeof(nhm));
		nl_attr_put(&msg.n, sizeof(msg), NHA_BLACKHOLE, NULL, 0);
		/* the number of no group of a segment */
		nl_attr_put(&msg.n, sizeof(msg), m->attr, octets + 4, m->len);
		fk_reply(&fk[FK_IN], m->type, 0, 0, NLMSG_DATA(&msg.n),
			 msg.n.nlmsg_len - NLMSG_HDRLEN);
		return;
	}
	if (neigh)
		memcpy(NLMSG_DATA(&msg.n), &ndm, sizeof(ndm));
	else
		memcpy(NLMSG_DATA(&msg.n), &ifa, sizeof(ifa));
	if (neigh && m->attr != NDA_LLADDR)
		nl_attr_put(&msg.n, sizeof(msg), NDA_LLADDR, &fdb_key.mac, ETH_ALEN);
	if (neigh && m->attr != NDA_DST)
		nl_attr_put(&msg.n, sizeof(msg), NDA_DST, octets, IPV4_MAX_BYTELEN);
	if (!neigh && m->attr != IFA_ADDRESS)
		nl_attr_put(&msg.n, sizeof(msg), IFA_ADDRESS, octets, IPV4_MAX_BYTELEN);
	nl_attr_put(&msg.n, sizeof(msg), m->attr, octets, m->len);
	fk_reply(&fk[FK_IN], m->type, 0, 0, NLMSG_DATA(&msg.n), msg.n.nlmsg_len - NLMSG_HDRLEN);
}

static const struct addr_msg *addr_msg_told;
static const struct addr_msg addr_msg_right = { RTM_NEWNEIGH, AF_INET, NDA_DST, 4 };

static void addr_events_kernel(struct fake_sock *f, const struct nlmsghdr *h)
{
	if (h->nlmsg_type == RTM_GETNEIGH) {
		fk_error(f, h, h->nlmsg_seq, -ENOENT);
		return;
	}
	if (h->nlmsg_type == RTM_NEWNEIGH) {
		addr_msg_tell(addr_msg_told);
		addr_msg_tell(&addr_msg_right);
	}
	fk_default(f, h);
}

/*
 * An address has the length of its family, 4 or 16 octets in a row of a VXLAN
 * device, and the number of a next hop has 4. A message with one of another length says nothing, and the one behind
 * it is heard.
 */
static void addresses_of_a_wrong_length(void)
{
	static const struct addr_msg wrong[] = {
		{ RTM_NEWNEIGH, AF_INET, NDA_DST, 16 },
		{ RTM_NEWNEIGH, AF_INET, NDA_DST, 3 },
		{ RTM_NEWNEIGH, AF_INET6, NDA_DST, 4 },
		{ RTM_NEWNEIGH, AF_BRIDGE, NDA_DST, 3 },
		{ RTM_NEWNEIGH, AF_BRIDGE, NDA_DST, 8 },
		{ RTM_NEWADDR, AF_INET6, IFA_ADDRESS, 4 },
		{ RTM_NEWADDR, AF_INET, IFA_LOCAL, 16 },
		{ RTM_NEWADDR, AF_INET, IFA_BROADCAST, 2 },
		{ RTM_NEWNEIGH, AF_INET, NDA_DST, 40 },
		{ RTM_NEWNEIGH, AF_INET6, NDA_DST, 40 },
		{ RTM_NEWNEIGH, AF_BRIDGE, NDA_DST, 40 },
		{ RTM_NEWNEIGH, AF_INET, NDA_LLADDR, 128 },
		{ RTM_NEWNEXTHOP, AF_INET, NHA_ID, 0 },
		{ RTM_NEWNEXTHOP, AF_INET, NHA_ID, 2 },
		{ RTM_NEWNEXTHOP, AF_INET, NHA_ID, 8 },
		{ RTM_NEWROUTE, AF_INET, RTA_DST, 16 },
		{ RTM_NEWROUTE, AF_INET6, RTA_DST, 4 },
		{ RTM_NEWROUTE, AF_INET, RTA_PREFSRC, 2 },
		{ RTM_NEWROUTE, AF_INET, RTA_PREFSRC, 16 },
		{ RTM_NEWROUTE, AF_INET, RTA_PREFSRC, 128 },
		{ RTM_NEWROUTE, AF_INET6, RTA_PREFSRC, 4 },
		{ RTM_NEWROUTE, AF_INET6, RTA_PREFSRC, 128 },
		{ RTM_NEWROUTE, AF_INET, RTA_GATEWAY, 2 },
		{ RTM_NEWROUTE, AF_INET, RTA_GATEWAY, 16 },
		{ RTM_NEWROUTE, AF_INET6, RTA_GATEWAY, 4 },
		{ RTM_NEWROUTE, AF_INET6, RTA_GATEWAY, 20 },
	};
	static const struct addr_msg right[] = {
		{ RTM_NEWNEIGH, AF_INET, NDA_DST, 4 },
		{ RTM_NEWNEIGH, AF_INET6, NDA_DST, 16 },
		{ RTM_NEWNEIGH, AF_BRIDGE, NDA_DST, 4 },
		{ RTM_NEWNEIGH, AF_BRIDGE, NDA_DST, 16 },
		{ RTM_NEWADDR, AF_INET, IFA_LOCAL, 4 },
		{ RTM_NEWADDR, AF_INET6, IFA_ADDRESS, 16 },
		{ RTM_NEWADDR, AF_INET, IFA_BROADCAST, 4 },
		{ RTM_NEWNEIGH, AF_INET, NDA_LLADDR, 32 },
		{ RTM_NEWNEXTHOP, AF_INET, NHA_ID, 4 },
		{ RTM_NEWROUTE, AF_INET, RTA_DST, 4 },
		{ RTM_NEWROUTE, AF_INET6, RTA_DST, 16 },
		{ RTM_NEWROUTE, AF_INET, RTA_PREFSRC, 4 },
		{ RTM_NEWROUTE, AF_INET6, RTA_PREFSRC, 16 },
		{ RTM_NEWROUTE, AF_INET, RTA_GATEWAY, 4 },
		{ RTM_NEWROUTE, AF_INET6, RTA_GATEWAY, 16 },
		{ RTM_NEWROUTE, AF_INET, RTA_MULTIPATH, 4 },
	};
	const struct zfdb_br_operation op = { .wish = { .want = ZFDB_BR_ACCESS, .port = 7 } };
	struct zfdb_key key = br_key(2, 10);
	struct zebra_dplane_ctx *r[3];

	events_on();
	for (size_t i = 0; i < array_size(wrong) + array_size(right); i++) {
		bool heard = i >= array_size(wrong);

		addr_msg_told = heard ? &right[i - array_size(wrong)] : &wrong[i];
		printf("message %u family %u attribute %u, %zu octets\n", addr_msg_told->type,
		       addr_msg_told->family, addr_msg_told->attr, addr_msg_told->len);
		fflush(stdout);
		fk_clear(addr_events_kernel);
		br_send(&key, &op, 9);
		take_results(r, 2 + heard);
		assert(dplane_ctx_get_op(r[heard]) == DPLANE_OP_NEIGH_IP_INSTALL);
		assert(dplane_ctx_get_op(r[1 + heard]) == DPLANE_OP_FDB_BR_SET);
		free_results(r, 2 + heard);
	}
	events_off();
}

/* A next hop whose gateway has another length is none, the others of the route are heard */
static void gateway_of_a_wrong_length_beside_others(void)
{
	static const struct {
		struct addr_msg msg;
		unsigned int hops;
	} cases[] = {
		{ { RTM_NEWROUTE, AF_INET, RTA_MULTIPATH, 4 }, 2 },
		{ { RTM_NEWROUTE, AF_INET, RTA_MULTIPATH, 2 }, 1 },
		{ { RTM_NEWROUTE, AF_INET, RTA_MULTIPATH, 16 }, 1 },
		{ { RTM_NEWROUTE, AF_INET6, RTA_MULTIPATH, 16 }, 2 },
		{ { RTM_NEWROUTE, AF_INET6, RTA_MULTIPATH, 4 }, 1 },
		{ { RTM_NEWROUTE, AF_INET6, RTA_MULTIPATH, 20 }, 1 },
	};
	const struct zfdb_br_operation op = { .wish = { .want = ZFDB_BR_ACCESS, .port = 7 } };
	struct zfdb_key key = br_key(2, 10);
	struct zebra_dplane_ctx *r[3];

	events_on();
	for (size_t i = 0; i < array_size(cases); i++) {
		printf("family %u gateway of %zu octets\n", cases[i].msg.family, cases[i].msg.len);
		fflush(stdout);
		addr_msg_told = &cases[i].msg;
		fk_clear(addr_events_kernel);
		br_send(&key, &op, 9);
		take_results(r, 3);
		assert(dplane_ctx_get_op(r[0]) == DPLANE_OP_ROUTE_INSTALL);
		assert(nexthop_group_nexthop_num(dplane_ctx_get_ng(r[0])) == cases[i].hops);
		free_results(r, 3);
	}
	events_off();
}

static void fdb_br_events(void)
{
	const struct zfdb_br_operation op = { .wish = { .want = ZFDB_BR_ACCESS, .port = 7 } };
	struct zfdb_key key = br_key(2, 10);
	struct zebra_dplane_ctx *r[6];

	events_on();
	for (int read = 0; read <= 1; read++) {
		int rows = read ? 4 : 5;

		fk_clear(br_events_kernel);
		if (read)
			assert(dplane_fdb_read(zebra_ns_get(), 0) == ZEBRA_DPLANE_REQUEST_QUEUED);
		else
			br_send(&key, &op, 9);
		take_results(r, rows + 1);
		for (int i = 0; i < rows; i++) {
			assert(dplane_ctx_get_op(r[i]) ==
			       (i == 4 ? DPLANE_OP_NEIGH_DELETE : DPLANE_OP_NEIGH_INSTALL));
			assert(dplane_ctx_mac_get_of_read(r[i]) == !!read);
			assert(dplane_ctx_mac_get_dp_watched(r[i]) == (i != 3));
			assert(dplane_ctx_mac_get_dp_static(r[i]) == (i == 0 || i == 4));
			assert(dplane_ctx_mac_get_local_inactive(r[i]) == (i == 2));
		}
		if (!read)
			assert(br_answer(r[rows], 9).outcome == ZFDB_BR_STANDS);
		free_results(r, rows + 1);
	}
	events_off();
}

/* The words of an operation, encoded, against what the MAC operations say */
static void fib_br_words(void)
{
	const struct zfdb_dev_wish v4 = fdb_wish_address("192.0.2.9"),
				   v6 = fdb_wish_address("2001:db8::9"),
				   group = { .to = ZFDB_DEV_TO_GROUP, .group = 77 };
	const struct zfdb_br_told nothing = {}, port = { .what = ZFDB_BR_ACCESS, .port = 21 };
	const struct zfdb_br_told net = { .what = ZFDB_BR_NET, .port = 21, .vni = 9, .to = v4 };
	const struct zfdb_br_told own = { .what = ZFDB_BR_OWN };
	const struct zfdb_br_wish entry = { .want = ZFDB_BR_OWN };
	struct zfdb_br_told net_v6 = net, net_group = net, net_sticky = net;
	const struct zfdb_br_wish to = { .want = ZFDB_BR_NET, .port = 21, .vni = 9, .to = v4 };
	const struct zfdb_br_wish none = {}, on = { .want = ZFDB_BR_ACCESS, .port = 21 },
				  host = { .want = ZFDB_BR_HOST, .port = 21 };
	struct zfdb_br_wish to_v6 = to, to_group = to, to_sticky = to, on_inactive = on,
			    host_inactive = host;
	const struct {
		const struct zfdb_br_told *told;
		const struct zfdb_br_wish *wish;
		bool no_vlan;
		/* another key has told of the row since then, or this of the one that is wished */
		bool shared;
		const struct zfdb_br_told *last;
		/* the words */
		int n;
		size_t say[2];
	} cases[] = {
		{ &nothing, &to, .n = 1, .say = { FIB_NET } },
		{ &nothing, &to, .no_vlan = true, .n = 1, .say = { FIB_NET_NO_VLAN } },
		{ &nothing, &to_sticky, .n = 1, .say = { FIB_NET_STICKY } },
		{ &nothing, &to_group, .n = 1, .say = { FIB_NET_GROUP } },
		{ &net, &to_v6, .n = 1, .say = { FIB_NET_V6 } },
		{ &port, &to, .n = 1, .say = { FIB_NET_CLEARS } },
		{ &net, &none, .n = 1, .say = { FIB_NET_GONE } },
		{ &net_sticky, &none, .n = 1, .say = { FIB_NET_GONE } },
		{ &net_v6, &none, .n = 1, .say = { FIB_NET_GONE_V6 } },
		{ &net_group, &none, .n = 1, .say = { FIB_NET_GONE_GROUP } },
		{ &net_group, &to, .n = 2, .say = { FIB_NET_GONE_GROUP, FIB_NET } },
		{ &net, &none, .shared = true, .n = 1, .say = { FIB_BRIDGE_GONE } },
		{ &net, &to, .n = 0 },
		{ &net, &to, .shared = true, .last = &net, .n = 1, .say = { FIB_NET } },
		{ &nothing, &to, .last = &net_sticky, .n = 2, .say = { FIB_DEVICE_GONE, FIB_NET } },
		{ &nothing, &to_sticky, .last = &net, .n = 1, .say = { FIB_NET_STICKY } },
		{ &net, &on, .n = 2, .say = { FIB_DEVICE_GONE, FIB_PORT } },
		{ &nothing, &on_inactive, .n = 1, .say = { FIB_PORT_INACTIVE } },
		{ &nothing, &on, .no_vlan = true, .n = 1, .say = { FIB_PORT_NO_VLAN } },
		{ &port, &host, .n = 1, .say = { FIB_PORT_AGES } },
		{ &port, &host_inactive, .n = 1, .say = { FIB_PORT_AGES_INACTIVE } },
		{ &port, &none, .n = 1, .say = { FIB_PORT_GONE } },
		{ &nothing, &entry, .n = 1, .say = { FIB_ENTRY } },
		{ &nothing, &entry, .no_vlan = true, .n = 1, .say = { FIB_ENTRY_NO_VLAN } },
		{ &net, &entry, .n = 2, .say = { FIB_NET_GONE, FIB_ENTRY } },
		{ &port, &entry, .n = 2, .say = { FIB_PORT_GONE, FIB_ENTRY } },
		{ &own, &to, .n = 2, .say = { FIB_ENTRY_GONE, FIB_NET } },
		{ &own, &none, .n = 1, .say = { FIB_ENTRY_GONE } },
	};
	bool said[FIB_WORDS] = {};

	net_v6.to = to_v6.to = v6;
	net_group.to = to_group.to = group;
	net_sticky.sticky = to_sticky.sticky = true;
	on_inactive.inactive = host_inactive.inactive = true;

	for (size_t i = 0; i < array_size(cases); i++) {
		const uint32_t vlan = !cases[i].no_vlan * 10;
		struct dplane_fdb_br br = {
			.key = { .ifindex = 22, .vlan = vlan, .mac = tag_mac },
		};
		struct zfdb_br_others others = { .shared = cases[i].shared };
		struct zfdb_br_told told = *cases[i].told;

		if (cases[i].last)
			others.last = *cases[i].last;
		br.n_say = zfdb_br_words(&told, cases[i].wish, 0, &others, true, br.say);
		assert((int)br.n_say == cases[i].n);
		for (unsigned int j = 0; j < br.n_say; j++) {
			uint8_t buf[256] = {};
			ssize_t len = netlink_fdb_br_say_encode(&br, &br.say[j], buf, sizeof(buf));

			assert(len > 0);
			fib_compare(cases[i].say[j], buf, len);
			said[cases[i].say[j]] = true;
			/* it says so if there is no space */
			for (ssize_t space = 0; space < len; space += 4)
				assert(!netlink_fdb_br_say_encode(&br, &br.say[j], buf, space));
		}
	}
	for (size_t i = 0; i < FIB_WORDS; i++)
		assert(said[i]);
}

/* A provider in front of the kernel, and one behind it that counts what passes. */
/* ---- the neighbor row of an address on an SVI ---- */

struct neigh_word {
	int err;
	/* the kernel shows this row in place of an error, no MAC for one it resolves */
	bool row;
	uint8_t protocol;
	uint8_t flags;
	uint32_t ext_flags;
	uint16_t state;
	uint8_t mac;
	/* the answer is about the address behind the one that was asked for */
	bool other;
};

static const struct neigh_word *neigh_words;
static int neigh_nwords, neigh_nasked;
/* what was sent, in words */
static char neigh_asked[512];

static struct ethaddr neigh_mac(uint8_t mac)
{
	return (struct ethaddr){ { 2, 0, 0, 0, 0, mac } };
}

static struct zfdb_key neigh_key(const char *address)
{
	struct ipaddr ip = {};

	assert(!str2ipaddr(address, &ip));
	return zneigh_key(7, device_life, &ip);
}

static union row_msg neigh_row_msg(const struct neigh_word *word, const struct ipaddr *ip)
{
	union row_msg msg = { .n.nlmsg_len = NLMSG_LENGTH(sizeof(struct ndmsg)) };
	const struct ethaddr mac = neigh_mac(word->mac);
	struct ndmsg *ndm = NLMSG_DATA(&msg.n);

	ndm->ndm_family = ipaddr_family(ip);
	ndm->ndm_ifindex = 7;
	ndm->ndm_type = RTN_UNICAST;
	ndm->ndm_state = word->state;
	ndm->ndm_flags = word->flags;
	nl_attr_put(&msg.n, sizeof(msg), NDA_DST, &ip->ip.addr, IPADDRSZ(ip));
	if (word->mac)
		nl_attr_put(&msg.n, sizeof(msg), NDA_LLADDR, &mac, ETH_ALEN);
	if (word->protocol)
		nl_attr_put8(&msg.n, sizeof(msg), NDA_PROTOCOL, word->protocol);
	if (word->ext_flags)
		nl_attr_put32(&msg.n, sizeof(msg), NDA_EXT_FLAGS, word->ext_flags);
	return msg;
}

/* The message in words. What the kernel would refuse, or has no words here, is none */
static struct ipaddr neigh_note(const struct nlmsghdr *h)
{
	const struct ndmsg *ndm = NLMSG_DATA(h);
	bool write = h->nlmsg_type == RTM_NEWNEIGH;
	uint16_t how = h->nlmsg_flags & ~(NLM_F_REQUEST | NLM_F_ACK);
	size_t used = strlen(neigh_asked);
	struct rtattr *tb[NDA_MAX + 1];
	struct ipaddr ip = {};

	netlink_parse_rtattr(tb, NDA_MAX,
			     (struct rtattr *)((char *)ndm + NLMSG_ALIGN(sizeof(*ndm))),
			     h->nlmsg_len - NLMSG_LENGTH(sizeof(*ndm)));
	assert(ndm->ndm_ifindex == 7 && !ndm->ndm_pad1 && !ndm->ndm_pad2 && tb[NDA_DST]);
	ip.ipa_type = ndm->ndm_family == AF_INET ? IPADDR_V4 : IPADDR_V6;
	assert(RTA_PAYLOAD(tb[NDA_DST]) == (size_t)IPADDRSZ(&ip));
	memcpy(&ip.ip.addr, RTA_DATA(tb[NDA_DST]), IPADDRSZ(&ip));
	for (int i = 0; i <= NDA_MAX; i++)
		assert(!tb[i] || i == NDA_DST ||
		       (write && (i == NDA_LLADDR || i == NDA_PROTOCOL || i == NDA_EXT_FLAGS)));

	used += snprintfrr(neigh_asked + used, sizeof(neigh_asked) - used, "%s%s %pIA",
			   used ? ", " : "",
			   !write ? (h->nlmsg_type == RTM_GETNEIGH ? "look" : "delete")
			   : how == (NLM_F_CREATE | NLM_F_EXCL)	   ? "create"
			   : how == (NLM_F_CREATE | NLM_F_REPLACE) ? "put"
								   : "?",
			   &ip);
	if (!write) {
		assert(!how && !ndm->ndm_type && !ndm->ndm_state && !ndm->ndm_flags);
		return ip;
	}
	assert(ndm->ndm_type == RTN_UNICAST && tb[NDA_LLADDR] && tb[NDA_PROTOCOL]);
	assert(*(uint8_t *)RTA_DATA(tb[NDA_PROTOCOL]) == RTPROT_ZEBRA);
	assert(!(ndm->ndm_flags & ~(NTF_EXT_LEARNED | NTF_ROUTER)));
	assert(!tb[NDA_EXT_FLAGS] ||
	       *(uint32_t *)RTA_DATA(tb[NDA_EXT_FLAGS]) == NTF_E_MH_PEER_SYNC);
	snprintfrr(neigh_asked + used, sizeof(neigh_asked) - used, " %x %s%s%s%s",
		   ((uint8_t *)RTA_DATA(tb[NDA_LLADDR]))[5],
		   ndm->ndm_state == NUD_NOARP	     ? "noarp"
		   : ndm->ndm_state == NUD_REACHABLE ? "reachable"
		   : ndm->ndm_state == NUD_STALE     ? "stale"
		   : ndm->ndm_state == NUD_PROBE     ? "probe"
						     : "?",
		   ndm->ndm_flags & NTF_EXT_LEARNED ? " learned" : "",
		   tb[NDA_EXT_FLAGS] ? " synced" : "",
		   ndm->ndm_flags & NTF_ROUTER ? " router" : "");
	return ip;
}

static void neigh_kernel(struct fake_sock *f, const struct nlmsghdr *h)
{
	const struct ndmsg *ndm = NLMSG_DATA(h);
	const struct neigh_word *word;
	union row_msg msg;
	struct ipaddr ip;

	if ((h->nlmsg_type != RTM_GETNEIGH && h->nlmsg_type != RTM_NEWNEIGH &&
	     h->nlmsg_type != RTM_DELNEIGH) ||
	    ndm->ndm_family == AF_BRIDGE || (h->nlmsg_flags & NLM_F_DUMP) == NLM_F_DUMP) {
		fk_default(f, h);
		return;
	}
	assert(neigh_nasked < neigh_nwords);
	word = &neigh_words[neigh_nasked++];
	ip = neigh_note(h);
	if (word->row) {
		if (word->other)
			ip.ipaddr_v4.s_addr ^= htonl(1);
		msg = neigh_row_msg(word, &ip);
		fk_reply(f, RTM_NEWNEIGH, 0, h->nlmsg_seq, NLMSG_DATA(&msg.n),
			 msg.n.nlmsg_len - NLMSG_HDRLEN);
	} else if (word->err != FDB_SILENT) {
		fk_error(f, h, h->nlmsg_seq, -word->err);
	}
}

static void neigh_reset(const struct neigh_word *words, int n)
{
	fk_clear(neigh_kernel);
	neigh_words = words;
	neigh_nwords = n;
	neigh_nasked = 0;
	neigh_asked[0] = '\0';
}

static void neigh_send(const char *address, const struct zneigh_wish *wish, uint32_t id)
{
	const struct zfdb_key key = neigh_key(address);
	struct zebra_dplane_ctx *ctx = dplane_tagged_neigh_set_ctx(&key, wish, 1, id);

	assert(ctx);
	dplane_tagged_enqueue(&ctx);
}

static struct zfdb_dev_result neigh_answer(struct zebra_dplane_ctx *ctx, uint32_t id)
{
	const struct dplane_neigh_set *set;

	assert(dplane_ctx_get_op(ctx) == DPLANE_OP_NEIGH_SET);
	assert(dplane_ctx_get_tag_class(ctx) == 1 && dplane_ctx_get_tag_id(ctx) == id);
	set = dplane_ctx_get_neigh_set(ctx);
	assert(set->key.incarnation >= 3 && set->key.incarnation <= device_life);
	assert(set->key.ifindex == 7);
	assert((dplane_ctx_get_status(ctx) == ZEBRA_DPLANE_REQUEST_FAILURE) ==
	       zfdb_dev_failed(set->result.outcome));
	return set->result;
}

#define NEIGH_ROW(p, f, e, s, m)                                                                  \
	{ .row = true, .protocol = (p), .flags = (f), .ext_flags = (e), .state = (s), .mac = (m) }
#define NEIGH_REMOTE(m)	   NEIGH_ROW(RTPROT_ZEBRA, NTF_EXT_LEARNED, 0, NUD_NOARP, m)
#define NEIGH_SYNCED(s, m) NEIGH_ROW(RTPROT_ZEBRA, 0, NTF_E_MH_PEER_SYNC, s, m)

/* What each message carries, and that the row of an answer is read right */
static void neigh_messages(void)
{
	const struct zneigh_wish remote = { .want = ZNEIGH_WANT_REMOTE, .mac = neigh_mac(0xa) };
	const struct zneigh_wish router = { .want = ZNEIGH_WANT_REMOTE,
					    .router = true,
					    .mac = neigh_mac(0xa) };
	const struct zneigh_wish sync = { .want = ZNEIGH_WANT_SYNC, .mac = neigh_mac(0xa) };
	const struct zneigh_wish none = {}, kernel = { .want = ZNEIGH_WANT_KERNEL };
	const struct zneigh_wish asked = { .want = ZNEIGH_WANT_KERNEL, .ask = true };
	const struct {
		const struct zneigh_wish *wish;
		const char *address;
		struct neigh_word words[ZNEIGH_MSG_MAX];
		const char *asked;
		enum zfdb_dev_outcome outcome;
		int err;
	} lines[] = {
		{ &remote, "10.0.0.8", { { 0 } }, "create 10.0.0.8 a noarp learned", ZFDB_DEV_STANDS },
		{ &router,
		  "2001:db8::8",
		  { { 0 } },
		  "create 2001:db8::8 a noarp learned router",
		  ZFDB_DEV_STANDS },
		{ &sync,
		  "2001:db8::8",
		  { { 0 } },
		  "create 2001:db8::8 a stale synced",
		  ZFDB_DEV_STANDS },
		{ &remote,
		  "10.0.0.8",
		  { { EEXIST }, NEIGH_REMOTE(0xa) },
		  "create 10.0.0.8 a noarp learned, look 10.0.0.8",
		  ZFDB_DEV_STANDS },
		/* the kernel resolves it: a row without a MAC */
		{ &remote,
		  "10.0.0.8",
		  { { EEXIST }, NEIGH_ROW(0, 0, 0, NUD_INCOMPLETE, 0), { 0 } },
		  "create 10.0.0.8 a noarp learned, look 10.0.0.8, put 10.0.0.8 a noarp learned",
		  ZFDB_DEV_STANDS },
		{ &sync,
		  "10.0.0.8",
		  { { EEXIST }, NEIGH_ROW(0, 0, 0, NUD_REACHABLE, 0xa), { 0 } },
		  "create 10.0.0.8 a stale synced, look 10.0.0.8, put 10.0.0.8 a reachable synced",
		  ZFDB_DEV_STANDS },
		{ &sync,
		  "10.0.0.8",
		  { { EEXIST }, NEIGH_SYNCED(NUD_PROBE, 0xa) },
		  "create 10.0.0.8 a stale synced, look 10.0.0.8",
		  ZFDB_DEV_STANDS },
		{ &remote,
		  "2001:db8::8",
		  { { EINVAL }, { ENOENT } },
		  "create 2001:db8::8 a noarp learned, look 2001:db8::8",
		  ZFDB_DEV_REFUSED,
		  EINVAL },
		{ &remote,
		  "10.0.0.8",
		  { { EEXIST },
		    NEIGH_SYNCED(NUD_STALE, 0xb),
		    { ENOBUFS },
		    NEIGH_SYNCED(NUD_STALE, 0xb),
		    { 0 } },
		  "create 10.0.0.8 a noarp learned, look 10.0.0.8, put 10.0.0.8 a noarp learned, look 10.0.0.8, delete 10.0.0.8",
		  ZFDB_DEV_REFUSED,
		  ENOBUFS },
		/* the look has missed the row, or it went and another one came */
		{ &remote,
		  "10.0.0.8",
		  { { EEXIST }, { ENOENT }, { EEXIST }, NEIGH_REMOTE(0xa) },
		  "create 10.0.0.8 a noarp learned, look 10.0.0.8, create 10.0.0.8 a noarp learned, look 10.0.0.8",
		  ZFDB_DEV_STANDS },
		/* as many messages as an operation can have */
		{ &remote,
		  "10.0.0.8",
		  { { EEXIST },
		    { ENOENT },
		    { EEXIST },
		    NEIGH_SYNCED(NUD_STALE, 0xb),
		    { ENOBUFS },
		    NEIGH_SYNCED(NUD_STALE, 0xb),
		    { 0 } },
		  "create 10.0.0.8 a noarp learned, look 10.0.0.8, create 10.0.0.8 a noarp learned, look 10.0.0.8, put 10.0.0.8 a noarp learned, look 10.0.0.8, delete 10.0.0.8",
		  ZFDB_DEV_REFUSED,
		  ENOBUFS },
		{ &none,
		  "10.0.0.8",
		  { NEIGH_REMOTE(0xb), { 0 } },
		  "look 10.0.0.8, delete 10.0.0.8",
		  ZFDB_DEV_NO_ROW },
		{ &none, "10.0.0.8", { { ENOENT } }, "look 10.0.0.8", ZFDB_DEV_NO_ROW },
		/* the mark of another program, and a protocol that stayed */
		{ &none,
		  "10.0.0.8",
		  { NEIGH_ROW(RTPROT_STATIC, NTF_EXT_LEARNED, 0, NUD_NOARP, 0xb) },
		  "look 10.0.0.8",
		  ZFDB_DEV_LEFT },
		{ &kernel,
		  "10.0.0.8",
		  { NEIGH_ROW(RTPROT_STATIC, 0, NTF_E_MH_PEER_SYNC, NUD_STALE, 0xb) },
		  "look 10.0.0.8",
		  ZFDB_DEV_LEFT },
		{ &none,
		  "10.0.0.8",
		  { NEIGH_ROW(RTPROT_ZEBRA, 0, 0, NUD_STALE, 0xb) },
		  "look 10.0.0.8",
		  ZFDB_DEV_LEFT },
		{ &kernel,
		  "10.0.0.8",
		  { NEIGH_SYNCED(NUD_DELAY, 0xb), { 0 } },
		  "look 10.0.0.8, put 10.0.0.8 b stale",
		  ZFDB_DEV_LEFT },
		{ &asked,
		  "10.0.0.8",
		  { NEIGH_SYNCED(NUD_REACHABLE, 0xb), { 0 } },
		  "look 10.0.0.8, put 10.0.0.8 b probe",
		  ZFDB_DEV_LEFT },
		{ &none,
		  "10.0.0.8",
		  { { .row = true, .state = NUD_STALE, .mac = 0xb, .other = true } },
		  "look 10.0.0.8",
		  ZFDB_DEV_NOT_KNOWN,
		  EBADMSG },
	};
	const struct zfdb_key key = neigh_key("10.0.0.8");
	struct zebra_dplane_ctx *r[1];
	struct zfdb_dev_result result;
	int n;

	assert(!dplane_tagged_neigh_set_ctx(&key, &remote, 0, 1));
	for (size_t i = 0; i < array_size(lines); i++) {
		n = 1;
		for (const char *at = lines[i].asked; (at = strstr(at, ", ")); at++)
			n++;
		neigh_reset(lines[i].words, n);
		neigh_send(lines[i].address, lines[i].wish, 9);
		take_results(r, 1);
		result = neigh_answer(r[0], 9);
		free_results(r, 1);
		if (strcmp(neigh_asked, lines[i].asked) || result.outcome != lines[i].outcome ||
		    result.err != lines[i].err) {
			printf("line %zu: %s: outcome %d error %d\n", i, neigh_asked,
			       result.outcome, result.err);
			assert(!"the messages are other ones");
		}
	}
}

/* Several go together, a second one for an address begins behind the first */
static void neigh_together(void)
{
	static const struct neigh_word words[] = {
		{ 0 }, { EEXIST }, NEIGH_REMOTE(0xa), { ENOENT }
	};
	const struct zneigh_wish remote = { .want = ZNEIGH_WANT_REMOTE, .mac = neigh_mac(0xa) };
	const struct zneigh_wish none = {};
	/* the first one is the gate's */
	struct zebra_dplane_ctx *r[4];

	/* the SVI can be a new one with the index of the one before, which is the kernel's key */
	for (int again = 0; again <= 1; again++) {
		neigh_reset(words, array_size(words));
		gate_hold();
		neigh_send("10.0.0.8", &remote, 1);
		neigh_send("2001:db8::8", &remote, 2);
		device_life += again;
		neigh_send("10.0.0.8", &none, 3);
		gate_open();
		take_results(r, 4);
		assert(!strcmp(neigh_asked, "create 10.0.0.8 a noarp learned, "
					    "create 2001:db8::8 a noarp learned, look 2001:db8::8, "
					    "look 10.0.0.8"));
		assert(neigh_answer(r[1], 1).outcome == ZFDB_DEV_STANDS);
		assert(neigh_answer(r[2], 2).outcome == ZFDB_DEV_STANDS);
		assert(neigh_answer(r[3], 3).outcome == ZFDB_DEV_NO_ROW);
		free_results(r, 4);
	}
	device_life = 3;
}

/* Whose the row of a message is */
static void neigh_rows_heard(void)
{
	static const struct {
		struct neigh_word word;
		enum zneigh_whose whose;
		bool synced;
	} rows[] = {
		{ NEIGH_ROW(0, 0, 0, NUD_REACHABLE, 0xa), ZNEIGH_HOSTS },
		{ NEIGH_REMOTE(0xa), ZNEIGH_REMOTE },
		{ NEIGH_ROW(RTPROT_ZEBRA, NTF_EXT_LEARNED, NTF_E_MH_PEER_SYNC, NUD_NOARP, 0xa),
		  ZNEIGH_REMOTE, true },
		{ NEIGH_ROW(RTPROT_BGP, NTF_EXT_LEARNED, 0, NUD_NOARP, 0xa), ZNEIGH_HOSTS },
		{ NEIGH_SYNCED(NUD_STALE, 0xa), ZNEIGH_SYNC, true },
		{ NEIGH_ROW(RTPROT_BGP, 0, NTF_E_MH_PEER_SYNC, NUD_STALE, 0xa), ZNEIGH_HOSTS,
		  true },
		{ NEIGH_ROW(RTPROT_ZEBRA, 0, 0, NUD_STALE, 0xa), ZNEIGH_HOSTS },
		{ NEIGH_ROW(RTPROT_ZEBRA, NTF_EXT_LEARNED, 0, NUD_FAILED, 0xa), ZNEIGH_NOBODYS },
		{ NEIGH_ROW(0, 0, 0, NUD_INCOMPLETE, 0), ZNEIGH_NOBODYS },
	};
	const struct zfdb_key keys[] = { neigh_key("10.0.0.8"), neigh_key("2001:db8::8") };
	const struct ethaddr mac = neigh_mac(0xa);
	struct zebra_evpn_mh_info mh = {};
	struct zebra_dplane_ctx *r[1];
	struct zneigh_row row;
	union row_msg msg;

	fk_clear(fk_default);
	/* the parser asks how the segments are set up */
	zrouter.mh_info = &mh;
	for (size_t i = 0; i < array_size(rows) * array_size(keys); i++) {
		size_t at = i / array_size(keys);

		msg = neigh_row_msg(&rows[at].word, &keys[i % array_size(keys)].ip);
		msg.n.nlmsg_type = RTM_NEWNEIGH;
		assert(!netlink_neigh_change(&msg.n));
		take_results(r, 1);
		row = *dplane_ctx_neigh_get_row(r[0]);
		free_results(r, 1);
		assert(row.whose == rows[at].whose && row.synced == rows[at].synced &&
		       row.state == rows[at].word.state);
		assert(row.whose == ZNEIGH_NOBODYS || !memcmp(&row.mac, &mac, ETH_ALEN));
	}
	zrouter.mh_info = NULL;
}

/* ---- the FDB next hops and groups of segments ---- */

#define NH_HOP(id)   (EVPN_NH_ID_TYPE_BIT | (id))
#define NH_GROUP(id) (EVPN_NHG_ID_TYPE_BIT | (id))

/* The kernel's word to a message: an errno, 0 for yes, or the thing at the number */
struct nh_word {
	int err;
	enum znh_what what;
	/* of a next hop: 10.0.0.x, or 2001:db8::x */
	uint8_t gateway;
	bool ipv6;
	/* it has no FDB mark. The answer is about another number. The first member weighs more */
	bool no_fdb;
	bool other;
	bool weights;
	/* a next hop's address has a wrong length, a group's members too */
	bool broken;
	/* a group that hashes in another way */
	bool resilient;
	uint8_t members[4];
};

static const struct nh_word *nh_words;
static int nh_nwords, nh_nasked;
static char nh_asked[512];

static union row_msg nh_msg(const struct nh_word *word, uint32_t number)
{
	union row_msg msg = { .n.nlmsg_len = NLMSG_LENGTH(sizeof(struct nhmsg)) };
	struct nhmsg *nhm = NLMSG_DATA(&msg.n);
	struct nexthop_grp members[4] = {};
	uint16_t type = NEXTHOP_GRP_TYPE_RES;
	struct ipaddr gateway;
	size_t n;

	nhm->nh_protocol = RTPROT_ZEBRA;
	nl_attr_put32(&msg.n, sizeof(msg), NHA_ID, number ^ word->other);
	if (!word->no_fdb && word->what != ZNH_OTHER)
		nl_attr_put(&msg.n, sizeof(msg), NHA_FDB, NULL, 0);
	if (word->what == ZNH_HOP) {
		assert(!str2ipaddr(word->ipv6 ? "2001:db8::" : "10.0.0.0", &gateway));
		((uint8_t *)&gateway.ip.addr)[IPADDRSZ(&gateway) - 1] = word->gateway;
		nhm->nh_family = ipaddr_family(&gateway);
		nl_attr_put(&msg.n, sizeof(msg), NHA_GATEWAY, &gateway.ip.addr,
			    IPADDRSZ(&gateway) - word->broken);
	} else if (word->what == ZNH_GROUP) {
		for (n = 0; n < array_size(members) && word->members[n]; n++)
			members[n].id = NH_HOP(word->members[n]);
		members[0].weight = word->weights;
		nl_attr_put(&msg.n, sizeof(msg), NHA_GROUP, members,
			    n * sizeof(members[0]) - word->broken);
		if (word->resilient)
			nl_attr_put(&msg.n, sizeof(msg), NHA_GROUP_TYPE, &type, sizeof(type));
	} else {
		nl_attr_put(&msg.n, sizeof(msg), NHA_BLACKHOLE, NULL, 0);
	}
	return msg;
}

static const char *nh_name(uint32_t number)
{
	static char name[2][16];
	static int at;

	at = !at;
	snprintfrr(name[at], sizeof(name[at]), "%c%u", number & EVPN_NHG_ID_TYPE_BIT ? 'g' : 'h',
		   number & (EVPN_NH_ID_MAX - 1));
	return name[at];
}

/* The message in words. What has no words here is none that zebra may send */
static uint32_t nh_note(const struct nlmsghdr *h)
{
	const struct nhmsg *nhm = NLMSG_DATA(h);
	bool write = h->nlmsg_type == RTM_NEWNEXTHOP;
	uint16_t how = h->nlmsg_flags & ~(NLM_F_REQUEST | NLM_F_ACK);
	size_t used = strlen(nh_asked);
	const struct nexthop_grp *grp;
	struct rtattr *tb[NHA_MAX + 1];
	struct ipaddr ip = {};
	uint32_t number;

	netlink_parse_rtattr(tb, NHA_MAX, RTM_NHA(nhm), h->nlmsg_len - NLMSG_LENGTH(sizeof(*nhm)));
	assert(tb[NHA_ID] && RTA_PAYLOAD(tb[NHA_ID]) == sizeof(number));
	number = *(uint32_t *)RTA_DATA(tb[NHA_ID]);
	for (int i = 0; i <= NHA_MAX; i++)
		assert(!tb[i] || i == NHA_ID ||
		       (write && (i == NHA_FDB || i == NHA_GROUP || i == NHA_GATEWAY)));
	assert(!nhm->nh_scope && !nhm->resvd && !nhm->nh_flags);

	used += snprintfrr(nh_asked + used, sizeof(nh_asked) - used, "%s%s %s", used ? ", " : "",
			   !write ? (h->nlmsg_type == RTM_GETNEXTHOP ? "look" : "delete")
			   : how == (NLM_F_CREATE | NLM_F_EXCL) ? "create"
			   : how == NLM_F_REPLACE		? "put"
								: "?",
			   nh_name(number));
	if (!write) {
		assert(!how && !nhm->nh_family && !nhm->nh_protocol);
		return number;
	}
	assert(nhm->nh_protocol == RTPROT_ZEBRA && tb[NHA_FDB] && !RTA_PAYLOAD(tb[NHA_FDB]));
	assert(!tb[NHA_GROUP] == !!tb[NHA_GATEWAY]);
	if (tb[NHA_GATEWAY]) {
		ip.ipa_type = nhm->nh_family == AF_INET ? IPADDR_V4 : IPADDR_V6;
		assert(RTA_PAYLOAD(tb[NHA_GATEWAY]) == (size_t)IPADDRSZ(&ip));
		memcpy(&ip.ip.addr, RTA_DATA(tb[NHA_GATEWAY]), IPADDRSZ(&ip));
		snprintfrr(nh_asked + used, sizeof(nh_asked) - used, " to %pIA", &ip);
		return number;
	}
	assert(!nhm->nh_family);
	grp = RTA_DATA(tb[NHA_GROUP]);
	used += snprintfrr(nh_asked + used, sizeof(nh_asked) - used, " of");
	for (size_t i = 0; i < RTA_PAYLOAD(tb[NHA_GROUP]) / sizeof(*grp); i++) {
		assert(!grp[i].weight && !grp[i].resvd2);
		used += snprintfrr(nh_asked + used, sizeof(nh_asked) - used, " %s",
				   nh_name(grp[i].id));
	}
	return number;
}

static void nh_kernel(struct fake_sock *f, const struct nlmsghdr *h)
{
	const struct nh_word *word;
	union row_msg msg;
	uint32_t number;

	if (h->nlmsg_type != RTM_GETNEXTHOP && h->nlmsg_type != RTM_NEWNEXTHOP &&
	    h->nlmsg_type != RTM_DELNEXTHOP) {
		fk_default(f, h);
		return;
	}
	assert(nh_nasked < nh_nwords);
	word = &nh_words[nh_nasked++];
	number = nh_note(h);
	if (word->what != ZNH_NONE) {
		msg = nh_msg(word, number);
		fk_reply(f, RTM_NEWNEXTHOP, 0, h->nlmsg_seq, NLMSG_DATA(&msg.n),
			 msg.n.nlmsg_len - NLMSG_HDRLEN);
	} else if (word->err != FDB_SILENT) {
		fk_error(f, h, h->nlmsg_seq, -word->err);
	}
}

static void nh_reset(const struct nh_word *words, int n)
{
	fk_clear(nh_kernel);
	nh_words = words;
	nh_nwords = n;
	nh_nasked = 0;
	nh_asked[0] = '\0';
}

static struct znh_wish nh_to(const char *address)
{
	struct znh_wish wish = { .what = ZNH_HOP };

	assert(!str2ipaddr(address, &wish.gateway));
	return wish;
}

/* hints: "o" zebra's was there, "l" it may delete */
static void nh_send(uint32_t number, const struct znh_wish *wish, const char *hints, uint32_t id)
{
	const struct znh_operation op = {
		.kind = number & EVPN_NHG_ID_TYPE_BIT ? ZNH_GROUP : ZNH_HOP,
		.wish = *wish,
		.ours = strchr(hints, 'o'),
		.leave = strchr(hints, 'l'),
	};
	struct zebra_dplane_ctx *ctx = dplane_tagged_nh_fdb_set_ctx(number, &op, 1, id);

	assert(ctx);
	dplane_tagged_enqueue(&ctx);
}

static struct znh_result nh_answer(struct zebra_dplane_ctx *ctx, uint32_t number, uint32_t id)
{
	const struct dplane_nh_fdb_set *set;

	assert(dplane_ctx_get_op(ctx) == DPLANE_OP_NH_FDB_SET);
	assert(dplane_ctx_get_tag_class(ctx) == 1 && dplane_ctx_get_tag_id(ctx) == id);
	set = dplane_ctx_get_nh_fdb_set(ctx);
	assert(set->number == number);
	return set->op.result;
}

/* What each message carries, and that the thing of an answer is read right */
static void nh_fdb_messages(void)
{
	const struct znh_wish none = {}, v4 = nh_to("10.0.0.9"), v6 = nh_to("2001:db8::9");
	const struct znh_wish two = { .what = ZNH_GROUP,
				      .n = 2,
				      .members = { NH_HOP(1), NH_HOP(2) } };
	const struct {
		uint32_t number;
		const struct znh_wish *wish;
		const char *hints;
		struct nh_word words[ZNH_MSG_MAX];
		const char *asked;
		enum znh_outcome outcome;
		int err;
		/* of the kernel's group, as a look found it or a write made it */
		unsigned int members;
	} lines[] = {
		{ NH_HOP(5), &v4, "", { { 0 } }, "create h5 to 10.0.0.9", ZNH_MADE },
		{ NH_HOP(5), &v6, "", { { 0 } }, "create h5 to 2001:db8::9", ZNH_MADE },
		{ NH_GROUP(5), &two, "", { { 0 } }, "create g5 of h1 h2", ZNH_MADE, 0, 2 },
		{ NH_HOP(5), &v4, "o", { { .what = ZNH_HOP, .gateway = 9 } }, "look h5", ZNH_STANDS },
		{ NH_HOP(5),
		  &v6,
		  "o",
		  { { .what = ZNH_HOP, .gateway = 9, .ipv6 = true } },
		  "look h5",
		  ZNH_STANDS },
		{ NH_HOP(5),
		  &v4,
		  "o",
		  { { .what = ZNH_HOP, .gateway = 8 }, { 0 } },
		  "look h5, put h5 to 10.0.0.9",
		  ZNH_CHANGED },
		{ NH_GROUP(5),
		  &two,
		  "o",
		  { { .what = ZNH_GROUP, .members = { 2, 1 } } },
		  "look g5",
		  ZNH_STANDS,
		  0,
		  2 },
		{ NH_GROUP(5),
		  &two,
		  "o",
		  { { .what = ZNH_GROUP, .members = { 1, 2 }, .weights = true }, { 0 } },
		  "look g5, put g5 of h1 h2",
		  ZNH_CHANGED,
		  0,
		  2 },
		{ NH_GROUP(5),
		  &two,
		  "o",
		  { { .what = ZNH_GROUP, .members = { 1, 3 } }, { EINVAL }, { 0 } },
		  "look g5, put g5 of h1 h2, put g5 of h1",
		  ZNH_KEPT,
		  EINVAL,
		  1 },
		{ NH_GROUP(5),
		  &two,
		  "o",
		  { { .what = ZNH_GROUP, .members = { 1, 3 } }, { EINVAL }, { ENOENT } },
		  "look g5, put g5 of h1 h2, put g5 of h1",
		  ZNH_REFUSED,
		  EINVAL },
		{ NH_GROUP(5),
		  &two,
		  "o",
		  { { .what = ZNH_GROUP, .members = { 3 } }, { EINVAL } },
		  "look g5, put g5 of h1 h2",
		  ZNH_REFUSED,
		  EINVAL,
		  1 },
		{ NH_GROUP(5),
		  &two,
		  "o",
		  { { ENOENT }, { 0 } },
		  "look g5, create g5 of h1 h2",
		  ZNH_MADE,
		  0,
		  2 },
		/* what was found in front of the refusal is looked at again */
		{ NH_GROUP(5),
		  &two,
		  "o",
		  { { .what = ZNH_GROUP, .members = { 1 } },
		    { EINVAL },
		    { .what = ZNH_GROUP, .members = { 1 } } },
		  "look g5, put g5 of h1 h2, look g5",
		  ZNH_KEPT,
		  EINVAL,
		  1 },
		{ NH_GROUP(5),
		  &two,
		  "",
		  { { EEXIST },
		    { .what = ZNH_GROUP, .members = { 1 } },
		    { EINVAL },
		    { .what = ZNH_GROUP, .members = { 1, 3 } },
		    { 0 } },
		  "create g5 of h1 h2, look g5, put g5 of h1 h2, look g5, put g5 of h1",
		  ZNH_KEPT,
		  EINVAL,
		  1 },
		/* another kind of thing, one without the mark, a group that hashes otherwise */
		{ NH_GROUP(5),
		  &two,
		  "",
		  { { EEXIST }, { .what = ZNH_HOP, .gateway = 9 } },
		  "create g5 of h1 h2, look g5",
		  ZNH_IN_THE_WAY },
		{ NH_GROUP(5),
		  &two,
		  "l",
		  { { EEXIST }, { .what = ZNH_OTHER }, { 0 }, { 0 } },
		  "create g5 of h1 h2, look g5, delete g5, create g5 of h1 h2",
		  ZNH_MADE,
		  0,
		  2 },
		{ NH_GROUP(5),
		  &two,
		  "o",
		  { { .what = ZNH_GROUP, .members = { 1, 2 }, .no_fdb = true } },
		  "look g5",
		  ZNH_IN_THE_WAY },
		{ NH_GROUP(5),
		  &two,
		  "o",
		  { { .what = ZNH_GROUP, .members = { 1, 2 }, .resilient = true } },
		  "look g5",
		  ZNH_IN_THE_WAY },
		{ NH_HOP(5), &none, "", { { 0 } }, "delete h5", ZNH_ENDED },
		{ NH_GROUP(5), &none, "o", { { ENOENT } }, "delete g5", ZNH_ENDED },
		/* no answer, and ones that say nothing of the number */
		{ NH_HOP(5), &v4, "", { { FDB_SILENT } }, "create h5 to 10.0.0.9", ZNH_NOT_KNOWN, EIO },
		{ NH_HOP(5),
		  &v4,
		  "o",
		  { { .what = ZNH_HOP, .gateway = 9, .other = true } },
		  "look h5",
		  ZNH_NOT_KNOWN,
		  EBADMSG },
		{ NH_HOP(5),
		  &v4,
		  "o",
		  { { .what = ZNH_HOP, .gateway = 9, .broken = true } },
		  "look h5",
		  ZNH_NOT_KNOWN,
		  EBADMSG },
		{ NH_GROUP(5),
		  &two,
		  "o",
		  { { .what = ZNH_GROUP, .members = { 1, 2 }, .broken = true } },
		  "look g5",
		  ZNH_NOT_KNOWN,
		  EBADMSG },
	};
	struct zebra_dplane_ctx *r[1];
	struct znh_result result;
	bool ok = true;
	int n;

	for (size_t i = 0; i < array_size(lines); i++) {
		n = 1;
		for (const char *at = lines[i].asked; (at = strstr(at, ", ")); at++)
			n++;
		nh_reset(lines[i].words, n);
		nh_send(lines[i].number, lines[i].wish, lines[i].hints, 9);
		take_results(r, 1);
		result = nh_answer(r[0], lines[i].number, 9);
		free_results(r, 1);
		if (strcmp(nh_asked, lines[i].asked) || result.outcome != lines[i].outcome ||
		    result.err != lines[i].err || result.members.n != lines[i].members) {
			printf("line %zu: %s: outcome %d error %d members %u\n", i, nh_asked,
			       result.outcome, result.err, result.members.n);
			ok = false;
		}
	}
	fflush(stdout);
	assert(ok);
}

/*
 * Next hops go in front of groups, those in front of the rows, and the ends behind
 * all of them. A second operation at a number begins behind the first.
 */
static void nh_fdb_order(void)
{
	static const struct nh_word words[8] = {};
	const struct znh_wish none = {}, to = nh_to("10.0.0.9");
	const struct znh_wish one = { .what = ZNH_GROUP, .n = 1, .members = { NH_HOP(6) } };
	const struct zfdb_dev_wish row = { .to = ZFDB_DEV_TO_GROUP, .group = NH_GROUP(6) };
	const char *order =
		"create h6 to 10.0.0.9, create g6 of h6, delete g5, delete h5, delete g6";
	/* the first one is the gate's */
	struct zebra_dplane_ctx *r[7];
	unsigned int at_row = 0, at = 0;

	nh_reset(words, array_size(words));
	gate_hold();
	nh_send(NH_GROUP(5), &none, "", 1);
	nh_send(NH_HOP(5), &none, "", 2);
	fdb_send(&row, false, 3);
	nh_send(NH_GROUP(6), &one, "", 4);
	nh_send(NH_HOP(6), &to, "", 5);
	nh_send(NH_GROUP(6), &none, "", 6);
	gate_open();
	take_results(r, 7);
	free_results(r, 7);
	if (strcmp(nh_asked, order)) {
		printf("%s\n", nh_asked);
		assert(!"the order is another one");
	}
	for (int i = 0; i < fk[FK_OUT].nlog; i++) {
		if (fk[FK_OUT].log[i].type == RTM_NEWNEIGH)
			at_row = at;
		at += fk[FK_OUT].log[i].type == RTM_NEWNEXTHOP ||
		      fk[FK_OUT].log[i].type == RTM_DELNEXTHOP;
	}
	assert(at == 5 && at_row == 2);
}

/* What the kernel tells of zebra's numbers, by itself and in the read at the start */
static void nh_fdb_told(void)
{
	static const struct nh_word words[] = {
		{ .what = ZNH_HOP, .gateway = 9 },
		{ .what = ZNH_HOP, .gateway = 9, .ipv6 = true },
		{ .what = ZNH_GROUP, .members = { 1, 2 } },
		{ .what = ZNH_GROUP, .members = { 1, 2 }, .no_fdb = true },
		{ .what = ZNH_GROUP, .members = { 1, 2 }, .broken = true },
		{ .what = ZNH_OTHER },
	};
	static const enum znh_what found[] = {
		ZNH_HOP, ZNH_HOP, ZNH_GROUP, ZNH_OTHER, ZNH_OTHER, ZNH_OTHER,
	};
	const struct dplane_nh_fdb_told *told;
	struct zebra_dplane_ctx *r[1];
	union row_msg msg;

	fk_clear(fk_default);
	for (size_t i = 0; i < array_size(words); i++)
		for (int how = 0; how < 3; how++) {
			msg = nh_msg(&words[i], NH_GROUP(5));
			msg.n.nlmsg_type = how == 2 ? RTM_DELNEXTHOP : RTM_NEWNEXTHOP;
			assert(!netlink_nexthop_change(&msg.n, how == 1, NULL));
			take_results(r, 1);
			assert(dplane_ctx_get_op(r[0]) == DPLANE_OP_NH_FDB_NOTIFY);
			told = dplane_ctx_get_nh_fdb_told(r[0]);
			assert(told->number == NH_GROUP(5) && told->of_zebra);
			assert(told->read == (how == 1) && told->deleted == (how == 2));
			assert(told->found.what == (how == 2 ? ZNH_NONE : found[i]));
			assert(told->found.what != ZNH_GROUP ||
			       (told->found.members.n == 2 &&
				told->found.members.ids[1] == NH_HOP(2)));
			free_results(r, 1);
		}
}

static enum {
	FRONT_PASS,
	FRONT_SKIP,
	FRONT_FAIL,
	/* the end of a group, and the removal of a VXLAN device's row */
	FRONT_SKIP_ENDS,
} front;
static int behind;
/* so many passes of the pthread take longer than its share of the time */
static _Atomic int front_slow;

static bool front_skips_end(struct zebra_dplane_ctx *ctx)
{
	if (dplane_ctx_get_op(ctx) == DPLANE_OP_FDB_DEV_SET)
		return dplane_ctx_get_fdb_dev(ctx)->wish.to == ZFDB_DEV_TO_NONE;
	if (dplane_ctx_get_op(ctx) == DPLANE_OP_FDB_BR_SET)
		return dplane_ctx_get_fdb_br(ctx)->op.wish.want == ZFDB_BR_NONE;
	return dplane_ctx_get_op(ctx) == DPLANE_OP_NH_FDB_SET &&
	       znh_may_delete(&dplane_ctx_get_nh_fdb_set(ctx)->op);
}

static int front_process(struct zebra_dplane_provider *prov)
{
	struct zebra_dplane_ctx *ctx;

	if (front_slow) {
		front_slow--;
		usleep(2 * EVENT_YIELD_TIME_SLOT);
	}
	while ((ctx = dplane_provider_dequeue_in_ctx(prov))) {
		if (front == FRONT_SKIP || (front == FRONT_SKIP_ENDS && front_skips_end(ctx)))
			dplane_ctx_set_skip_kernel(ctx);
		if (front == FRONT_FAIL)
			dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_FAILURE);
		dplane_provider_enqueue_out_ctx(prov, ctx);
	}
	return 0;
}

static int behind_process(struct zebra_dplane_provider *prov)
{
	struct zebra_dplane_ctx *ctx;

	while ((ctx = dplane_provider_dequeue_in_ctx(prov))) {
		behind++;
		dplane_provider_enqueue_out_ctx(prov, ctx);
	}
	return 0;
}

static void other_providers(void)
{
	static bool there;

	if (there)
		return;
	there = true;
	dplane_provider_register("front", DPLANE_PRIO_PRE_KERNEL, DPLANE_PROV_FLAGS_DEFAULT, NULL,
				 front_process, NULL, NULL, NULL);
	dplane_provider_register("behind", DPLANE_PRIO_POSTPROCESS, DPLANE_PROV_FLAGS_DEFAULT,
				 NULL, behind_process, NULL, NULL, NULL);
}

/*
 * The answer does not pass the providers behind the kernel. A question
 * that a provider in front keeps from the kernel, or fails, comes back
 * once as well, with no port reached. Behind it only what needs these
 * providers: they cannot be taken out again.
 */
static void port_vlans_other_providers(void)
{
	static const struct pv_kernel_port ports[] = { { .ifindex = 7, .msgs = 1 },
						       { .ifindex = 9, .msgs = 1 } };
	struct zebra_dplane_ctx *r[1];

	other_providers();
	for (front = FRONT_PASS; front <= FRONT_FAIL; front++) {
		struct dplane_port_vlan *p;

		behind = 0;
		fk_clear(port_vlans);
		clock_hold();
		pv_ask(ports, array_size(ports));
		take_results(r, 1);
		clock_release();
		p = pv_answer(r[0]);
		for (int i = 0; i < 2; i++) {
			if (front != FRONT_PASS) {
				pv_not_reached(&p[i]);
				continue;
			}
			pv_whole(&p[i], 0, 1);
			pv_whole(&p[i], 1, 1);
		}
		assert(pv_nasked == (front == FRONT_PASS ? 4 : 0));
		assert(dplane_ctx_get_port_vlan_read_usec(r[0]) == 0);
		assert(!behind);
		free_results(r, 1);
	}
	front = FRONT_PASS;
}

/*
 * The answer about a tc filter does not pass the providers behind the kernel.
 * One that a provider in front kept from the kernel says so by its errno,
 * whatever its status is. It needs the providers of the scenario before it.
 */
static void tc_own_other_providers(void)
{
	const struct zebra_tc_own jump = tck_filter(1);
	struct zebra_dplane_ctx *r[2];

	for (front = FRONT_PASS; front <= FRONT_FAIL; front++) {
		behind = 0;
		tck_reset("clsact");
		tc_own_send(DPLANE_TC_OWN_PUT, &jump, 1);
		tc_own_send(DPLANE_TC_OWN_LOOK, NULL, 2);
		take_results(r, 2);
		for (int i = 0; i < 2; i++)
			assert(tc_own_answer(r[i], i + 1)->error ==
			       (front == FRONT_PASS ? 0 : ENODATA));
		assert(tc_own_answer(r[1], 2)->look.place ==
		       (front == FRONT_PASS ? ZEBRA_TC_PLACE_CLSACT : ZEBRA_TC_PLACE_UNKNOWN));
		assert(!fk[FK_OUT].nlog == (front != FRONT_PASS));
		assert(!behind);
		free_results(r, 2);
	}
	front = FRONT_PASS;
}

/*
 * An operation the kernel took passes the providers behind it, as each write
 * does, one that failed does not. The bridge's row is a context of its own:
 * either can be refused alone. Without the kernel the operation says so.
 */
static void fdb_dev_other_providers(void)
{
	static const struct fdb_word taken[] = { { 0 } }, refused[] = { { ENOSPC }, { ENOENT } };
	const struct zfdb_dev_wish a = fdb_wish_address("10.0.0.3");
	struct zebra_dplane_ctx *r[2];

	for (int i = 0; i < 2; i++) {
		behind = 0;
		fdb_reset(i ? refused : taken, i ? 2 : 1);
		fdb_send(&a, false, 1);
		fdb_many_neigh(5);
		take_results(r, 2);
		assert(behind == (i ? 1 : 2));
		free_results(r, 2);
	}
	for (front = FRONT_SKIP; front <= FRONT_FAIL; front++) {
		fdb_reset(NULL, 0);
		fdb_send(&a, false, 1);
		take_results(r, 1);
		assert(dplane_ctx_get_op(r[0]) == DPLANE_OP_FDB_DEV_SET);
		assert(dplane_ctx_get_fdb_dev(r[0])->result.outcome ==
		       (front == FRONT_SKIP ? ZFDB_DEV_NO_KERNEL : ZFDB_DEV_NOT_KNOWN));
		assert((dplane_ctx_get_status(r[0]) == ZEBRA_DPLANE_REQUEST_SUCCESS) ==
		       (front == FRONT_SKIP));
		assert(!fk[FK_OUT].nlog);
		free_results(r, 1);
	}
	front = FRONT_PASS;
}

/* The kernel takes a second for each read of filters */
static void second_for_each(struct fake_sock *f, const struct nlmsghdr *h)
{
	if (h->nlmsg_type == RTM_GETTFILTER)
		clock_move(1000000);
	fk_default(f, h);
}

/*
 * A queue of messages of which the kernel takes long for each: zebra has the
 * answer to one before the next but one is sent, not with the last of them.
 */
static void slow_messages_answer(void)
{
	struct zebra_dplane_ctx *r[21];

	fk_clear(second_for_each);
	clock_hold();
	gate_hold();
	for (int i = 0; i < 20; i++)
		dplane_tc_filter_read(10 + i);
	unanswered_max = 0;
	gate_open();
	take_results(r, 21);
	clock_release();
	for (int i = 0; i < 20; i++) {
		assert(dplane_ctx_get_op(r[1 + i]) == DPLANE_OP_TC_FILTER_READ);
		assert(dplane_ctx_get_ifindex(r[1 + i]) == 10 + i);
	}
	assert(unanswered_max <= 2);
	free_results(r, 21);
}

/* A provider in front of the kernel's skips it or fails, one behind it sees nothing */
static void neigh_other_providers(void)
{
	const struct zneigh_wish remote = { .want = ZNEIGH_WANT_REMOTE, .mac = neigh_mac(0xa) };
	struct zebra_dplane_ctx *r[1];

	other_providers();
	for (front = FRONT_SKIP; front <= FRONT_FAIL; front++) {
		neigh_reset(NULL, 0);
		neigh_send("10.0.0.8", &remote, 4);
		take_results(r, 1);
		assert(dplane_ctx_get_neigh_set(r[0])->result.outcome ==
		       (front == FRONT_SKIP ? ZFDB_DEV_NO_KERNEL : ZFDB_DEV_NOT_KNOWN));
		free_results(r, 1);
		assert(!neigh_nasked);
	}
	front = FRONT_PASS;
}

/* What is done is answered in its own pass, also when each pass is a slow one. */
static void slow_passes_answer(void)
{
	static const struct fdb_word taken[] = { { 0 } };
	const struct zfdb_dev_wish a = fdb_wish_address("10.0.0.3");
	struct zebra_dplane_ctx *r[1];

	fdb_reset(taken, 1);
	front_slow = 10;
	fdb_send(&a, false, 1);
	take_results(r, 1);
	assert(dplane_ctx_get_fdb_dev(r[0])->result.outcome == ZFDB_DEV_STANDS);
	/* one can have begun before the operation came */
	assert(front_slow >= 8);
	front_slow = 0;
	free_results(r, 1);
}

/*
 * What does not go to the kernel keeps its place among the operations that
 * do: a group ends what was collected, and an operation on a MAC is behind
 * the one in front of it on the same MAC.
 */
static void fdb_dev_skipped_order(void)
{
	struct zebra_dplane_ctx *r[5];

	other_providers();
	front = FRONT_SKIP_ENDS;
	fdb_many_reset();
	gate_hold();
	fdb_many_send(1, 3, false);
	next_hop_send(false);
	fdb_many_send(2, 3, false);
	gate_open();
	take_results(r, 4);
	assert(fdb_answer(r[1], 1).outcome == ZFDB_DEV_STANDS);
	assert(fdb_answer(r[2], 2).outcome == ZFDB_DEV_STANDS);
	/* what ends goes behind the rows */
	assert(dplane_ctx_get_op(r[3]) == DPLANE_OP_NH_FDB_SET);
	assert(fdb_nmany == 2 && fdb_many[0].send == fdb_many[1].send);
	free_results(r, 4);

	/* the removal of MAC 2 is skipped, then it has a VTEP and none again */
	fdb_many_reset();
	gate_hold();
	fdb_many_send(1, 3, false);
	fdb_many_send(2, 0, true);
	fdb_many_send(2, 3, false);
	fdb_many_send(2, 0, true);
	gate_open();
	take_results(r, 5);
	assert(fdb_answer(r[1], 1).outcome == ZFDB_DEV_STANDS);
	assert(fdb_answer(r[2], 2).outcome == ZFDB_DEV_NO_KERNEL);
	assert(fdb_answer(r[3], 2).outcome == ZFDB_DEV_STANDS);
	assert(fdb_answer(r[4], 2).outcome == ZFDB_DEV_NO_KERNEL);
	assert(fdb_nmany == 2 && fdb_macs[2].vtep == 3);
	free_results(r, 5);
	front = FRONT_PASS;
}

/*
 * A device's protodown in the kernel: a request changes it, a look for its
 * ifindex tells of it.
 */
static struct {
	bool flag;
	uint32_t reasons;
} pd_kernel;

/* what the answer of a look is made of */
struct pd_answer {
	const char *what;
	int ifindex; /* 0: the one asked for */
	int err;
	uint32_t seq_off;
	bool no_flag, no_value;
	int value_len; /* 0: the whole value */
	int behind;    /* bytes left over behind the last attribute */
	bool in_nest;  /* they are the nest's too */
	bool deleted;  /* RTM_DELLINK */
	bool ok;
};

static const struct pd_answer *pd_says;
static int pd_order[FK_LOG], pd_norder;

static void pd_link(struct fake_sock *f, const struct nlmsghdr *h, const struct pd_answer *a)
{
	const struct ifinfomsg *ifi = NLMSG_DATA(h);
	struct rtattr *nest;
	struct lmsg m;

	lm_init(&m, RTM_NEWLINK, AF_UNSPEC, a->ifindex ?: ifi->ifi_index, "vm4", true);
	m.ifi.ifi_flags = IFF_UP | IFF_LOWER_UP;
	if (!a->no_flag)
		assert(nl_attr_put8(&m.h, sizeof(m), IFLA_PROTO_DOWN, pd_kernel.flag));
	if (pd_kernel.reasons) {
		nest = lm_nest(&m, IFLA_PROTO_DOWN_REASON);
		if (!a->no_value)
			assert(nl_attr_put(&m.h, sizeof(m), IFLA_PROTO_DOWN_REASON_VALUE,
					   &pd_kernel.reasons,
					   a->value_len ?: (int)sizeof(pd_kernel.reasons)));
		if (a->in_nest)
			m.h.nlmsg_len += a->behind;
		lm_nest_end(&m, nest);
	}
	if (!a->in_nest)
		m.h.nlmsg_len += a->behind;
	fk_reply(f, a->deleted ? RTM_DELLINK : RTM_NEWLINK, 0, h->nlmsg_seq + a->seq_off, &m.ifi,
		 m.h.nlmsg_len - NLMSG_HDRLEN);
}

static void pd_kernel_answers(struct fake_sock *f, const struct nlmsghdr *h)
{
	const struct ifinfomsg *ifi = NLMSG_DATA(h);
	struct rtattr *tb[IFLA_MAX + 1], *reason[IFLA_PROTO_DOWN_REASON_MAX + 1];
	uint32_t mask, value;

	if (h->nlmsg_type != RTM_SETLINK && h->nlmsg_type != RTM_GETLINK) {
		fk_default(f, h);
		return;
	}
	assert(ifi->ifi_index == tag_vxlan.ifindex);
	pd_order[pd_norder++] = h->nlmsg_type;
	if (h->nlmsg_type == RTM_GETLINK) {
		static const struct pd_answer plain = {};

		assert(!(h->nlmsg_flags & (NLM_F_DUMP | NLM_F_ACK)));
		if (pd_says && pd_says->err)
			fk_error(f, h, h->nlmsg_seq, -pd_says->err);
		else
			pd_link(f, h, pd_says ?: &plain);
		return;
	}
	netlink_parse_rtattr(tb, IFLA_MAX, IFLA_RTA(ifi),
			     h->nlmsg_len - NLMSG_LENGTH(sizeof(*ifi)));
	netlink_parse_rtattr_nested(reason, IFLA_PROTO_DOWN_REASON_MAX, tb[IFLA_PROTO_DOWN_REASON]);
	mask = *(uint32_t *)RTA_DATA(reason[IFLA_PROTO_DOWN_REASON_MASK]);
	value = *(uint32_t *)RTA_DATA(reason[IFLA_PROTO_DOWN_REASON_VALUE]);
	pd_kernel.reasons = (pd_kernel.reasons & ~mask) | (value & mask);
	pd_kernel.flag = *(uint8_t *)RTA_DATA(tb[IFLA_PROTO_DOWN]);
}

/*
 * A look at a device's protodown shows what the requests before it did,
 * those that are only collected yet too, and not what one behind it does.
 * Another read in between changes none of it.
 */
static void protodown_look_order(void)
{
	static const struct pv_kernel_port port = { .ifindex = 31, .msgs = 1 };
	static const int order[] = { RTM_SETLINK, RTM_SETLINK, RTM_GETLINK, RTM_SETLINK,
				     RTM_GETLINK };
	struct dplane_port_vlan_ask ask = { .ifindex = port.ifindex };
	const uint32_t bit = 1u << if_netlink_get_frr_protodown_r_bit();
	struct zebra_dplane_ctx *r[7];
	int looks = 0, writes = 0;

	pd_kernel.flag = false;
	pd_kernel.reasons = 0;
	pd_norder = 0;
	pd_says = NULL;
	fk_clear(pd_kernel_answers);
	gate_hold();
	/* out, then in: a look that ran past them would show nothing on */
	dplane_intf_protodown(&tag_vxlan, false, false, 1);
	dplane_intf_protodown(&tag_vxlan, true, true, 2);
	assert(dplane_port_vlan_read(&ask, 1) == ZEBRA_DPLANE_REQUEST_QUEUED);
	assert(dplane_intf_protodown_read(&tag_vxlan, 41) == ZEBRA_DPLANE_REQUEST_QUEUED);
	dplane_intf_protodown(&tag_vxlan, false, false, 3);
	assert(dplane_intf_protodown_read(&tag_vxlan, 42) == ZEBRA_DPLANE_REQUEST_QUEUED);
	gate_open();
	take_results(r, 7);

	assert(pd_norder == (int)array_size(order));
	for (size_t i = 0; i < array_size(order); i++)
		assert(pd_order[i] == order[i]);
	for (int i = 0; i < 7; i++) {
		if (dplane_ctx_get_op(r[i]) == DPLANE_OP_INTF_UPDATE) {
			writes++;
			/* in the order they were made */
			assert(dplane_ctx_get_intf_pd_seq(r[i]) == (uint32_t)writes);
			continue;
		}
		if (dplane_ctx_get_op(r[i]) != DPLANE_OP_INTF_PROTODOWN_READ)
			continue;
		looks++;
		assert(dplane_ctx_get_intf_pd_seq(r[i]) == 40u + looks);
		assert(dplane_ctx_get_ifindex(r[i]) == tag_vxlan.ifindex);
		assert(dplane_ctx_get_ifp_protodown_set(r[i]));
		assert(dplane_ctx_get_ifp_protodown(r[i]) == (looks == 1));
		assert(dplane_ctx_get_ifp_rc_bitfield(r[i]) == (looks == 1 ? bit : 0));
		assert(dplane_ctx_get_ifp_flags(r[i]) & IFF_LOWER_UP);
	}
	assert(looks == 2 && writes == 3);
	free_results(r, 7);
}

/* A request can name the bits of the reason: only those change, all with one message */
static void protodown_bits(void)
{
	const uint32_t bit = 1u << if_netlink_get_frr_protodown_r_bit(), old = 1u << 3;
	struct zebra_dplane_ctx *r[5];
	int looks = 0;

	pd_kernel.flag = true;
	pd_kernel.reasons = old;
	pd_norder = 0;
	pd_says = NULL;
	fk_clear(pd_kernel_answers);
	gate_hold();
	dplane_intf_protodown_bits(&tag_vxlan, true, old | bit, bit, 1);
	assert(dplane_intf_protodown_read(&tag_vxlan, 51) == ZEBRA_DPLANE_REQUEST_QUEUED);
	dplane_intf_protodown_bits(&tag_vxlan, true, bit | old, old, 2);
	assert(dplane_intf_protodown_read(&tag_vxlan, 52) == ZEBRA_DPLANE_REQUEST_QUEUED);
	gate_open();
	take_results(r, 5);

	for (int i = 0; i < 5; i++) {
		if (dplane_ctx_get_op(r[i]) != DPLANE_OP_INTF_PROTODOWN_READ)
			continue;
		looks++;
		assert(dplane_ctx_get_ifp_protodown_set(r[i]));
		assert(dplane_ctx_get_ifp_rc_bitfield(r[i]) == (looks == 1 ? bit : old));
	}
	assert(looks == 2 && pd_norder == 4);
	free_results(r, 5);
}

static struct {
	struct nlmsghdr h;
	struct ifinfomsg ifi;
	char attrs[512];
} mvl_asked[8];
static int mvl_n;
/* what the kernel says to each */
static const int *mvl_says;

static void mvl_kernel_answers(struct fake_sock *f, const struct nlmsghdr *h)
{
	if (h->nlmsg_type != RTM_NEWLINK && h->nlmsg_type != RTM_SETLINK &&
	    h->nlmsg_type != RTM_DELLINK) {
		fk_default(f, h);
		return;
	}
	assert(mvl_n < (int)array_size(mvl_asked) && h->nlmsg_len <= sizeof(mvl_asked[0]));
	memcpy(&mvl_asked[mvl_n], h, h->nlmsg_len);
	if (mvl_says && mvl_says[mvl_n])
		fk_error(f, h, h->nlmsg_seq, -mvl_says[mvl_n]);
	else
		fk_error(f, h, h->nlmsg_seq, 0);
	mvl_n++;
}

static void mvl_attrs(int i, struct rtattr *tb[IFLA_MAX + 1])
{
	netlink_parse_rtattr(tb, IFLA_MAX, IFLA_RTA(&mvl_asked[i].ifi),
			     mvl_asked[i].h.nlmsg_len - NLMSG_LENGTH(sizeof(struct ifinfomsg)));
}

static const struct ethaddr mvl_mac = { { 0, 0, 0x5e, 0, 1, 10 } };

/* The kernel is asked for a macvlan on the parent, for its IFF_UP, and to take it away */
static void macvlan_messages(void)
{
	const struct dplane_macvlan_ask asks[] = {
		{ .act = DPLANE_MACVLAN_MAKE,
		  .name = "frr-v%d",
		  .parent = 31,
		  .mac = mvl_mac,
		  .number = 1 },
		{ .act = DPLANE_MACVLAN_MAKE,
		  .name = "frr-v%d",
		  .parent = 31,
		  .master = 32,
		  .mac = mvl_mac,
		  .number = 2 },
		{ .act = DPLANE_MACVLAN_UP, .name = "frr-v3", .ifindex = 33, .number = 3 },
		{ .act = DPLANE_MACVLAN_DELETE, .name = "frr-v4", .ifindex = 34, .number = 4 },
	};
	struct rtattr *tb[IFLA_MAX + 1], *info[IFLA_INFO_MAX + 1], *data[IFLA_MACVLAN_MAX + 1],
		*af[AF_INET6 + 1], *inet6[IFLA_INET6_MAX + 1];
	/* the first one is the gate's */
	struct zebra_dplane_ctx *all[1 + array_size(asks)], **r = all + 1;

	mvl_n = 0;
	mvl_says = NULL;
	fk_clear(mvl_kernel_answers);
	gate_hold();
	for (size_t i = 0; i < array_size(asks); i++)
		assert(dplane_macvlan_ask(&asks[i]) == ZEBRA_DPLANE_REQUEST_QUEUED);
	gate_open();
	take_results(all, array_size(all));

	assert(mvl_n == (int)array_size(asks));
	for (int i = 0; i < 2; i++) {
		mvl_attrs(i, tb);
		assert(mvl_asked[i].h.nlmsg_type == RTM_NEWLINK);
		/* never another device's change */
		assert(CHECK_FLAG(mvl_asked[i].h.nlmsg_flags, NLM_F_CREATE | NLM_F_EXCL) ==
		       (NLM_F_CREATE | NLM_F_EXCL));
		/* it comes down: it has no hold yet */
		assert(!mvl_asked[i].ifi.ifi_index && !mvl_asked[i].ifi.ifi_flags &&
		       !mvl_asked[i].ifi.ifi_change);
		assert(!strcmp(RTA_DATA(tb[IFLA_IFNAME]), "frr-v%d"));
		assert(*(uint32_t *)RTA_DATA(tb[IFLA_LINK]) == 31);
		assert(RTA_PAYLOAD(tb[IFLA_ADDRESS]) == ETH_ALEN &&
		       !memcmp(RTA_DATA(tb[IFLA_ADDRESS]), &mvl_mac, ETH_ALEN));
		if (asks[i].master)
			assert(*(ifindex_t *)RTA_DATA(tb[IFLA_MASTER]) == asks[i].master);
		else
			assert(!tb[IFLA_MASTER]);
		netlink_parse_rtattr_nested(info, IFLA_INFO_MAX, tb[IFLA_LINKINFO]);
		assert(!strcmp(RTA_DATA(info[IFLA_INFO_KIND]), "macvlan"));
		netlink_parse_rtattr_nested(data, IFLA_MACVLAN_MAX, info[IFLA_INFO_DATA]);
		assert(*(uint32_t *)RTA_DATA(data[IFLA_MACVLAN_MODE]) == MACVLAN_MODE_BRIDGE);
	}
	/* by the name: another device can have the ifindex. With both the kernel gives it the name */
	assert(mvl_asked[2].h.nlmsg_type == RTM_SETLINK && !mvl_asked[2].ifi.ifi_index);
	assert(mvl_asked[2].ifi.ifi_flags == IFF_UP && mvl_asked[2].ifi.ifi_change == IFF_UP);
	mvl_attrs(2, tb);
	assert(!strcmp(RTA_DATA(tb[IFLA_IFNAME]), "frr-v3"));
	/* the kernel gives it no link-local of its own once it has a carrier */
	netlink_parse_rtattr_nested(af, AF_INET6, tb[IFLA_AF_SPEC]);
	netlink_parse_rtattr_nested(inet6, IFLA_INET6_MAX, af[AF_INET6]);
	assert(*(uint8_t *)RTA_DATA(inet6[IFLA_INET6_ADDR_GEN_MODE]) == IN6_ADDR_GEN_MODE_NONE);
	assert(mvl_asked[3].h.nlmsg_type == RTM_DELLINK && !mvl_asked[3].ifi.ifi_index);
	mvl_attrs(3, tb);
	assert(!strcmp(RTA_DATA(tb[IFLA_IFNAME]), "frr-v4"));
	for (size_t i = 0; i < array_size(asks); i++) {
		assert(dplane_ctx_get_op(r[i]) == DPLANE_OP_MACVLAN);
		assert(dplane_ctx_get_status(r[i]) == ZEBRA_DPLANE_REQUEST_SUCCESS);
		assert(dplane_ctx_get_macvlan(r[i])->number == asks[i].number);
		assert(dplane_ctx_get_macvlan(r[i])->act == asks[i].act);
	}
	free_results(all, array_size(all));
}

/* Each request has an answer of its own, with the kernel's reason */
static void macvlan_refused(void)
{
	static const int says[] = { ENFILE, 0, ENODEV, EBUSY };
	static const enum dplane_macvlan_act acts[] = { DPLANE_MACVLAN_MAKE, DPLANE_MACVLAN_UP,
							DPLANE_MACVLAN_DELETE, DPLANE_MACVLAN_UP };
	struct zebra_dplane_ctx *all[1 + array_size(says)], **r = all + 1;

	mvl_n = 0;
	mvl_says = says;
	fk_clear(mvl_kernel_answers);
	gate_hold();
	for (size_t i = 0; i < array_size(says); i++) {
		const struct dplane_macvlan_ask ask = {
			.act = acts[i],
			.name = "frr-v%d",
			.ifindex = 40 + i,
			.parent = 31,
			.mac = mvl_mac,
			.number = 10 + i,
		};

		assert(dplane_macvlan_ask(&ask) == ZEBRA_DPLANE_REQUEST_QUEUED);
	}
	gate_open();
	take_results(all, array_size(all));
	for (size_t i = 0; i < array_size(says); i++) {
		assert(dplane_ctx_get_macvlan(r[i])->number == 10 + i);
		assert((dplane_ctx_get_status(r[i]) == ZEBRA_DPLANE_REQUEST_SUCCESS) == !says[i]);
		assert(!says[i] || dplane_ctx_get_errno(r[i]) == says[i]);
	}
	free_results(all, array_size(all));
	mvl_says = NULL;
}

/* What is a reading of a look, and what is none. */
static void protodown_look_answers(void)
{
	static const struct pd_answer answers[] = {
		{ .what = "whole", .ok = true },
		{ .what = "another device", .ifindex = 99 },
		{ .what = "no such device", .err = ENODEV },
		{ .what = "another request's", .seq_off = 1000 },
		{ .what = "a device that goes", .deleted = true },
		{ .what = "without the flag", .no_flag = true },
		{ .what = "reasons without a value", .no_value = true },
		{ .what = "half a value", .value_len = 2 },
		{ .what = "bytes behind the value", .behind = 4, .in_nest = true },
		{ .what = "bytes behind the attributes", .behind = 3 },
	};
	struct zebra_dplane_ctx *r[1];

	for (size_t i = 0; i < array_size(answers); i++) {
		pd_kernel.flag = true;
		pd_kernel.reasons = 0x120;
		pd_norder = 0;
		pd_says = &answers[i];
		fk_clear(pd_kernel_answers);
		assert(dplane_intf_protodown_read(&tag_vxlan, 50 + i) ==
		       ZEBRA_DPLANE_REQUEST_QUEUED);
		take_results(r, 1);
		if (dplane_ctx_get_ifp_protodown_set(r[0]) != answers[i].ok) {
			fprintf(stderr, "%s: %s\n", answers[i].what,
				answers[i].ok ? "no reading" : "taken as a reading");
			assert(!"wrong reading");
		}
		assert(dplane_ctx_get_intf_pd_seq(r[0]) == 50 + i);
		if (answers[i].ok)
			assert(dplane_ctx_get_ifp_protodown(r[0]) &&
			       dplane_ctx_get_ifp_rc_bitfield(r[0]) == 0x120);
		free_results(r, 1);
	}
	/* no reason at all is a reading */
	pd_kernel.reasons = 0;
	pd_says = NULL;
	fk_clear(pd_kernel_answers);
	assert(dplane_intf_protodown_read(&tag_vxlan, 70) == ZEBRA_DPLANE_REQUEST_QUEUED);
	take_results(r, 1);
	assert(dplane_ctx_get_ifp_protodown_set(r[0]) && !dplane_ctx_get_ifp_rc_bitfield(r[0]));
	free_results(r, 1);
}

static int pd_looks_sent;

static bool fail_every_seventh_look(const struct nlmsghdr *h)
{
	return h->nlmsg_type == RTM_GETLINK && ++pd_looks_sent % 7 == 0;
}

/*
 * Who looks waits for the answer and has no limit for it: every look that is
 * queued gets one, in the order they were made. Also more than the dataplane
 * takes at once, and those the kernel does not hear or does not answer.
 */
static void protodown_look_each_answered(void)
{
	enum { LOOKS = 230 };
	static struct zebra_dplane_ctx *r[LOOKS + 1];
	int seen = 0;

	assert(LOOKS > 2 * zebra_dplane_get_work_limit());
	pd_kernel.flag = true;
	pd_kernel.reasons = 0;
	pd_norder = pd_looks_sent = 0;
	pd_says = NULL;
	fk_clear(pd_kernel_answers);
	fk_send_fails = fail_every_seventh_look;
	gate_hold();
	for (int i = 1; i <= LOOKS; i++)
		assert(dplane_intf_protodown_read(&tag_vxlan, 100 + i) ==
		       ZEBRA_DPLANE_REQUEST_QUEUED);
	gate_open();
	take_results(r, LOOKS + 1);
	for (int i = 0; i <= LOOKS; i++) {
		if (dplane_ctx_get_op(r[i]) != DPLANE_OP_INTF_PROTODOWN_READ)
			continue;
		seen++;
		assert(dplane_ctx_get_intf_pd_seq(r[i]) == 100u + seen);
		assert(dplane_ctx_get_ifp_protodown_set(r[i]) == (seen % 7 != 0));
	}
	assert(seen == LOOKS);
	free_results(r, LOOKS + 1);

	/* the answer is lost on its way: at the probe of its size, at its receive */
	for (int i = 0; i < 2; i++) {
		pd_norder = 0;
		fk_clear(pd_kernel_answers);
		fk_peek_fails = i == 0;
		fk_recvmsg_fails = i == 1;
		assert(dplane_intf_protodown_read(&tag_vxlan, 90 + i) ==
		       ZEBRA_DPLANE_REQUEST_QUEUED);
		take_results(r, 1);
		assert(dplane_ctx_get_intf_pd_seq(r[0]) == 90u + i);
		assert(!dplane_ctx_get_ifp_protodown_set(r[0]));
		free_results(r, 1);
	}
	fk_clear(fk_default);
}

/*
 * The provider behind the kernel has each operation, also a refused one, and
 * in the order of the kernel. One that is kept from the kernel says so. Behind
 * that, and where one in front has failed, the row to unlearn may be there.
 */
static void fdb_br_other_providers(void)
{
	const struct zfdb_br_operation net = { .wish = { .want = ZFDB_BR_NET, .port = 21 },
					       .unlearn = 7 };
	const struct zfdb_br_operation none = { .own = 21 };
	static const struct br_word refused[] = { { ENOENT }, { ENOENT }, { ENOSPC }, {} };
	struct zfdb_key key = br_key(2, 10);
	struct zebra_dplane_ctx *r[5];
	struct zfdb_br_result result;

	other_providers();
	behind = 0;
	fk_clear(br_kernel);
	br_words = refused;
	br_nwords = array_size(refused);
	br_asked[0] = '\0';
	br_send(&key, &net, 1);
	take_results(r, 1);
	result = br_answer(r[0], 1);
	assert(result.outcome == ZFDB_BR_REFUSED && result.err == ENOSPC && behind == 1);
	assert(dplane_ctx_get_status(r[0]) == ZEBRA_DPLANE_REQUEST_SUCCESS);
	free_results(r, 1);

	for (front = FRONT_SKIP; front <= FRONT_FAIL; front++) {
		behind = 0;
		fk_clear(br_kernel);
		br_send(&key, &net, 1);
		take_results(r, 1);
		result = br_answer(r[0], 1);
		assert(!fk[FK_OUT].nlog);
		assert(result.outcome ==
		       (front == FRONT_SKIP ? ZFDB_BR_NO_KERNEL : ZFDB_BR_NOT_KNOWN));
		assert(result.unlearn_again);
		assert(behind == (front == FRONT_SKIP ? 1 : 0));
		free_results(r, 1);
	}

	/* the kernel does not get one that is skipped */
	for (front = FRONT_PASS; front <= FRONT_SKIP; front++) {
		struct zebra_dplane_ctx *ctx = dplane_tagged_fdb_br_ctx(&key, &net, NULL, 0, 1, 1);
		struct zreq_track *track = zreq_track_new();

		fk_clear(fk_default);
		dplane_ctx_set_track(ctx, track);
		dplane_tagged_enqueue(&ctx);
		take_results(r, 1);
		assert(zreq_track_look(track).place ==
		       (front == FRONT_PASS ? ZREQ_SENT : ZREQ_QUEUED));
		free_results(r, 1);
		zreq_track_leave(&track);
	}

	/* the removal is skipped between two that are not */
	front = FRONT_SKIP_ENDS;
	fdb_many_reset();
	gate_hold();
	br_many_send(2, 10);
	br_send(&key, &none, 5);
	br_many_send(2, 10);
	gate_open();
	take_results(r, 4);
	assert(br_answer(r[1], 2).outcome == ZFDB_BR_STANDS);
	assert(br_answer(r[2], 5).outcome == ZFDB_BR_NO_KERNEL);
	assert(br_answer(r[3], 2).outcome == ZFDB_BR_STANDS);
	br_many_is("b2? b2+ b2? b2+");
	free_results(r, 4);
	front = FRONT_PASS;
}

/* ---- other work while a whole table is read ---- */

#define TURNS_VLANS 41 /* one row in a VLAN, its number is the key */
#define TURNS_LIMIT (5 * 1000000LL)

/* The kernel's side of the dumps: a datagram follows each one that is taken */
static struct {
	const struct fake_sock *sock;
	uint32_t seq;
	int asked;	 /* dumps */
	int taken;	 /* datagrams of the dump under way */
	int at_write;	 /* so many were taken when a write came during a dump, 0: none came */
	int groups;	 /* writes of groups */
	int rows;	 /* writes of rows, neighbors not */
	int rows_before; /* those in front of the dump under way */
	bool ended;	 /* the dump has its end */
	bool for_write;	 /* it ends behind the first write, or at TURNS_LIMIT */
	bool goes_on;	 /* it ends when the test takes this back, or at TURNS_LIMIT */
	bool leaves; /* a row leaves the table during the first dump, which misses another one */
	bool moves;  /* a row gets another port */
	bool spoke; /* the host of a row has spoken before the dump, which zebra has not read yet */
	bool idles; /* and then the kernel says that it is silent, on another port */
	bool one;   /* a read of one row, whose host has spoken before it */
	int refuses; /* the read of a neighbor that zebra writes next: 0 or the errno of the write */
	bool silent; /* and the kernel does not say what is there then */
	int looks;
	bool neighbors; /* it is the table of neighbors */
	struct zfdb_key own; /* one that zebra writes, which is in it */
	struct timeval since;
} turns;

/* A neighbor that nobody writes */
static const struct ipaddr turns_other = { .ipa_type = IPADDR_V4, .ipaddr_v4.s_addr = 0x0100000a };

/* What zebra got: how much of each, and the place of the last one, from 1 on */
enum turns_kind {
	TURNS_READ,	/* the end of a read */
	TURNS_ROW,	/* a row of a read */
	TURNS_NEIGHBOR, /* the neighbor that zebra writes, as a row */
	TURNS_WORD,	/* the kernel's message about a row */
	TURNS_WRITTEN,	/* the answer to the write of the neighbor */
	TURNS_MAC,	/* the answer to an operation on a MAC's row */
	TURNS_GROUP,	/* the answer to the write of a group */
	TURNS_LINK,	/* the kernel's message about a link */
	TURNS_START,	/* the read of the qdiscs at the start, or that all is read */
	TURNS_GATE,	/* the write that gate_hold() stops */
	TURNS_KINDS,
};
static int turns_got[TURNS_KINDS], turns_place[TURNS_KINDS], turns_places;
/* The port of the row in each VLAN as zebra heard last, 0: none */
static int turns_port[TURNS_VLANS];
/* and how often a row of a read said so */
static int turns_rows[TURNS_VLANS];

static void turns_tell(struct fake_sock *f, uint16_t type, uint32_t seq, int port, uint16_t vlan)
{
	const struct zfdb_br_row row = { .port = port };

	br_tell_row(f, type, seq, &row, vlan, false, false);
}

static void turns_neighbor(struct fake_sock *f, uint32_t seq, ifindex_t ifindex,
			   const struct ipaddr *ip)
{
	union row_msg msg = { .n.nlmsg_len = NLMSG_LENGTH(sizeof(struct ndmsg)) };
	struct ndmsg *ndm = NLMSG_DATA(&msg.n);

	ndm->ndm_family = AF_INET;
	ndm->ndm_type = RTN_UNICAST;
	ndm->ndm_ifindex = ifindex;
	ndm->ndm_state = NUD_REACHABLE;
	nl_attr_put(&msg.n, sizeof(msg), NDA_DST, &ip->ipaddr_v4, IPV4_MAX_BYTELEN);
	nl_attr_put(&msg.n, sizeof(msg), NDA_LLADDR, &fdb_key.mac, ETH_ALEN);
	fk_reply(f, RTM_NEWNEIGH, 0, seq, ndm, msg.n.nlmsg_len - NLMSG_HDRLEN);
}

static void turns_kernel(struct fake_sock *f, const struct nlmsghdr *h)
{
	if (turns.refuses && h->nlmsg_type == RTM_NEWNEIGH) {
		fk_error(f, h, h->nlmsg_seq, -turns.refuses);
		return;
	}
	if (h->nlmsg_type != RTM_GETNEIGH) {
		if (h->nlmsg_type == RTM_NEWNEIGH && turns.asked && !turns.ended && !turns.at_write)
			turns.at_write = turns.taken;
		turns.groups += h->nlmsg_type == RTM_NEWNEXTHOP || h->nlmsg_type == RTM_DELNEXTHOP;
		turns.rows += (h->nlmsg_type == RTM_NEWNEIGH || h->nlmsg_type == RTM_DELNEIGH) &&
			      ((const struct ndmsg *)NLMSG_DATA(h))->ndm_family == AF_BRIDGE;
		fk_default(f, h);
		return;
	}
	if (turns.one) {
		assert((h->nlmsg_flags & NLM_F_DUMP) != NLM_F_DUMP);
		if (turns.own.ifindex != tag_br.ifindex) {
			if (turns.looks++ && turns.silent)
				fk_error(f, h, h->nlmsg_seq, -EIO);
			else
				turns_neighbor(f, h->nlmsg_seq, turns.own.ifindex, &turns.own.ip);
		} else if (turns.neighbors) {
			turns_neighbor(&fk[FK_IN], 0, tag_br.ifindex, &turns_other);
			turns_neighbor(f, h->nlmsg_seq, tag_br.ifindex, &turns_other);
		} else {
			turns_tell(&fk[FK_IN], RTM_NEWNEIGH, 0, 7, 20);
			turns_tell(f, RTM_NEWNEIGH, h->nlmsg_seq, 7, 20);
		}
		return;
	}
	/* a socket has one dump: the one before was taken to its end */
	assert(!turns.asked || turns.ended);
	turns.sock = f;
	turns.seq = h->nlmsg_seq;
	turns.taken = 0;
	turns.ended = false;
	turns.asked++;
	turns.rows_before = turns.rows;
	monotime(&turns.since);
	pthread_cond_broadcast(&fk_cond);
	if (turns.neighbors) {
		turns_neighbor(f, turns.seq, turns.own.ifindex, &turns.own.ip);
		turns_neighbor(f, turns.seq, tag_br.ifindex, &turns_other);
		return;
	}
	if (turns.spoke && turns.asked == 1)
		turns_tell(&fk[FK_IN], RTM_NEWNEIGH, 0, 7, 20);
	/* rows of the first dump, then what becomes of them */
	turns_tell(f, RTM_NEWNEIGH, turns.seq, turns.moves && turns.asked > 1 ? 8 : 7, 20);
	if (turns.leaves && turns.asked > 1)
		turns_tell(f, RTM_NEWNEIGH, turns.seq, 7, 30);
	else
		turns_tell(f, RTM_NEWNEIGH, turns.seq, 7, 10);
	if (turns.leaves && turns.asked == 1)
		turns_tell(&fk[FK_IN], RTM_DELNEIGH, 0, 7, 10);
	if (turns.moves && turns.asked == 1)
		turns_tell(&fk[FK_IN], RTM_NEWNEIGH, 0, 8, 20);
	if (turns.idles && turns.asked == 1)
		br_tell_row(&fk[FK_IN], RTM_NEWNEIGH, 0,
			    &(struct zfdb_br_row){ .port = 8, .watched = true, .inactive = true },
			    20, false, false);
}

static void turns_took(struct fake_sock *f)
{
	bool more;

	if (f != turns.sock || turns.ended)
		return;
	turns.taken++;
	pthread_cond_broadcast(&fk_cond);
	usleep(100);
	if (turns.for_write || turns.goes_on)
		more = !(turns.for_write && turns.at_write) &&
		       monotime_since(&turns.since, NULL) < TURNS_LIMIT;
	else
		more = turns.taken < 20;
	if (more) {
		if (turns.neighbors)
			turns_neighbor(f, turns.seq, tag_br.ifindex, &turns_other);
		else
			turns_tell(f, RTM_NEWNEIGH, turns.seq, 7, 40);
		return;
	}
	turns.ended = true;
	fk_done(f, turns.seq, 0);
}

static enum turns_kind turns_kind_of(const struct zebra_dplane_ctx *ctx)
{
	enum dplane_op_e op = dplane_ctx_get_op(ctx);
	vlanid_t vlan;

	if (op == DPLANE_OP_FDB_READ || op == DPLANE_OP_NEIGH_READ) {
		assert(dplane_ctx_get_status(ctx) == ZEBRA_DPLANE_REQUEST_SUCCESS);
		return TURNS_READ;
	}
	if (op == DPLANE_OP_TC_FILTER_ADD)
		return TURNS_GATE;
	if (op == DPLANE_OP_FDB_DEV_SET)
		return TURNS_MAC;
	if (op == DPLANE_OP_NEIGH_SET)
		return TURNS_WRITTEN;
	if (op == DPLANE_OP_NH_FDB_SET)
		return TURNS_GROUP;
	if (op == DPLANE_OP_INTF_INSTALL)
		return TURNS_LINK;
	if (op == DPLANE_OP_TC_QDISC_READ || op == DPLANE_OP_STARTUP_STAGE)
		return TURNS_START;
	if (op == DPLANE_OP_NEIGH_IP_INSTALL)
		return ipaddr_is_same(dplane_ctx_neigh_get_ipaddr(ctx), &turns.own.ip)
			       ? TURNS_NEIGHBOR
			       : TURNS_ROW;
	assert(op == DPLANE_OP_NEIGH_INSTALL || op == DPLANE_OP_NEIGH_DELETE);
	if (dplane_ctx_get_ifindex(ctx) == tag_br.ifindex)
		return TURNS_WRITTEN;
	vlan = dplane_ctx_mac_get_vlan(ctx);
	assert(vlan < TURNS_VLANS);
	turns_port[vlan] = op == DPLANE_OP_NEIGH_INSTALL ? (int)dplane_ctx_get_ifindex(ctx) : 0;
	turns_rows[vlan] += dplane_ctx_mac_get_of_read(ctx);
	return dplane_ctx_mac_get_of_read(ctx) ? TURNS_ROW : TURNS_WORD;
}

/* What waits for zebra, as the dataplane thread sees it: the test takes the results itself */
static _Atomic uint32_t results_waiting;

uint32_t __wrap_zebra_rib_dplane_results_count(void);
uint32_t __wrap_zebra_rib_dplane_results_count(void)
{
	return atomic_load(&results_waiting);
}

/* the operation on a next hop or group that was answered last */
static uint32_t turns_group_id;

/* Everything that zebra gets until it has n of the kind */
static void turns_until(enum turns_kind kind, int n)
{
	struct timespec until;

	clock_gettime(CLOCK_REALTIME, &until);
	until.tv_sec += 20;
	pthread_mutex_lock(&res_mtx);
	while (turns_got[kind] < n || nresults) {
		struct zebra_dplane_ctx *ctx;
		enum turns_kind got;

		while (!nresults)
			assert(pthread_cond_timedwait(&res_cond, &res_mtx, &until) == 0);
		ctx = dplane_ctx_dequeue(&results);
		nresults--;
		got = turns_kind_of(ctx);
		if (got == TURNS_GROUP)
			turns_group_id = dplane_ctx_get_tag_id(ctx);
		turns_got[got]++;
		turns_place[got] = ++turns_places;
		dplane_ctx_fini(&ctx);
	}
	pthread_mutex_unlock(&res_mtx);
}

static void turns_begin(void)
{
	static struct zebra_evpn_mh_info mh;

	/* its address, and what a neighbor's row is looked up in */
	tag_class();
	zrouter.mh_info = &mh;
	/* the kernel's messages are read */
	events_on();
	fk_clear(turns_kernel);
	fk_took = turns_took;
	memset(&turns, 0, sizeof(turns));
	memset(turns_port, 0, sizeof(turns_port));
	memset(turns_rows, 0, sizeof(turns_rows));
	memset(turns_got, 0, sizeof(turns_got));
	memset(turns_place, 0, sizeof(turns_place));
	turns_places = 0;
	turns.own.ifindex = tag_br.ifindex;
	turns.own.ip = tag_vtep;
}

static void turns_over(void)
{
	zrouter.mh_info = NULL;
	events_off();
}

/* A part of the dump is taken */
static void turns_read_runs(void)
{
	pthread_mutex_lock(&fk_mtx);
	while (!turns.taken)
		pthread_cond_wait(&fk_cond, &fk_mtx);
	pthread_mutex_unlock(&fk_mtx);
}

static void turns_read(void)
{
	assert((turns.neighbors
			? dplane_neigh_read_for_vlan(zebra_ns_get(), &tag_br)
			: dplane_fdb_read(zebra_ns_get(), 0)) == ZEBRA_DPLANE_REQUEST_QUEUED);
	turns_read_runs();
}

/* The kernel's side of the dump under way, as the test looks at it */
static void turns_look(int groups, int rows, bool goes_on)
{
	pthread_mutex_lock(&fk_mtx);
	assert(turns.groups == groups && turns.rows == rows);
	turns.goes_on = goes_on;
	pthread_mutex_unlock(&fk_mtx);
}

/*
 * What is no word about a host reaches the kernel and zebra while a table is
 * read. A row that zebra ends would hide another one from the dump: what can
 * end rows waits for the dump, and what has to be behind it.
 */
static void others_during_table_read(void)
{
	const struct zfdb_dev_wish wish = fdb_wish_address("10.0.0.3");
	struct lmsg m;

	turns_begin();
	turns.goes_on = true;
	turns_read();
	fdb_send(&wish, false, 1);
	next_hop_send(true);
	turns_until(TURNS_GROUP, 1);
	assert(!turns_got[TURNS_READ]);
	turns_look(1, 0, true);
	next_hop_send(false);
	lm_init(&m, RTM_NEWLINK, AF_UNSPEC, 31, "port31", true);
	pthread_mutex_lock(&fk_mtx);
	fk_reply(&fk[FK_IN], RTM_NEWLINK, 0, 0, &m.ifi, m.h.nlmsg_len - NLMSG_HDRLEN);
	pthread_mutex_unlock(&fk_mtx);
	/* a neighbor is in another table than the one that is read */
	fdb_many_neigh(1);
	pthread_mutex_lock(&fk_mtx);
	while (!turns.at_write)
		pthread_cond_wait(&fk_cond, &fk_mtx);
	pthread_mutex_unlock(&fk_mtx);
	turns_until(TURNS_LINK, 1);
	assert(!turns_got[TURNS_READ]);
	turns_look(1, 0, false);
	turns_until(TURNS_MAC, 1);
	turns_until(TURNS_GROUP, 2);
	turns_until(TURNS_WRITTEN, 1);
	turns_until(TURNS_READ, 1);
	turns_look(2, 1, false);
	/* what ends goes behind the rows */
	assert(fk[FK_OUT].log[fk[FK_OUT].nlog - 1].type == RTM_DELNEXTHOP);
	turns_over();
}

/*
 * A next hop that is somebody's group: with that its rows go. So the operation that
 * may delete it waits for the dump, and the one before it, that may not, does not.
 */
static void group_in_the_way_during_table_read(void)
{
	const struct znh_wish to = nh_to("10.0.0.9");

	turns_begin();
	turns.goes_on = true;
	turns_read();
	nh_send(NH_HOP(5), &to, "", 1);
	turns_until(TURNS_GROUP, 1);
	assert(!turns_got[TURNS_READ]);
	turns_look(1, 0, true);
	nh_send(NH_HOP(5), &to, "l", 2);
	/* it is taken, and one that may not delete passes it */
	nh_send(NH_HOP(6), &to, "", 3);
	turns_until(TURNS_GROUP, 2);
	assert(!turns_got[TURNS_READ] && turns_group_id == 3);
	turns_look(2, 0, false);
	turns_until(TURNS_GROUP, 3);
	assert(turns_group_id == 2);
	turns_until(TURNS_READ, 1);
	turns_look(3, 0, false);
	turns_over();
}

/* A write to another table than the one that is read is answered at once */
static void write_during_table_read(void)
{
	turns_begin();
	turns.for_write = true;
	turns_read();
	fdb_many_neigh(1);
	turns_until(TURNS_WRITTEN, 1);
	assert(turns.at_write > 0);
	turns_until(TURNS_READ, 1);
	assert(turns_got[TURNS_ROW] > 0);
	assert(turns_place[TURNS_ROW] < turns_place[TURNS_READ]);
	turns_over();
}

/*
 * A neighbor is not written while the neighbors are dumped. The row of the dump
 * is older than what is written then, and the kernel does not tell of that.
 */
static void neighbor_written_during_table_read(void)
{
	const struct zneigh_wish wish = { .want = ZNEIGH_WANT_REMOTE, .mac = neigh_mac(0xa) };
	const struct znh_wish to = nh_to("10.0.0.9");

	for (int tagged = 0; tagged < 2; tagged++) {
		turns_begin();
		turns.neighbors = true;
		turns.goes_on = true;
		if (tagged)
			turns.own = neigh_key("10.0.0.8");
		turns_read();
		if (tagged)
			neigh_send("10.0.0.8", &wish, 1);
		else
			fdb_many_neigh(1);
		/* the dump ends when the write waits for it: a next hop behind that is answered */
		nh_send(NH_HOP(6), &to, "", 2);
		turns_until(TURNS_GROUP, 1);
		assert(!turns_got[TURNS_READ] && !turns_got[TURNS_WRITTEN]);
		turns_look(1, 0, false);
		turns_until(TURNS_WRITTEN, 1);
		assert(!turns.at_write);
		turns_until(TURNS_READ, 1);
		assert(turns_got[TURNS_ROW] > 0 && !turns_got[TURNS_NEIGHBOR]);
		assert(turns_place[TURNS_ROW] < turns_place[TURNS_READ]);
		turns_over();
	}
}

/* What the kernel tells of a row during the read is zebra's last word on it */
static void row_changes_during_table_read(void)
{
	turns_begin();
	turns.moves = true;
	turns_read();
	turns_until(TURNS_WORD, 1);
	turns_until(TURNS_READ, 1);
	assert(turns.asked == 1);
	assert(turns_port[10] == 7 && turns_port[20] == 8);
	turns_over();

	/* a host has spoken there, or it has not */
	assert(turns_rows[10] == 1 && !turns_rows[20]);
	turns_begin();
	turns.idles = true;
	turns_read();
	turns_until(TURNS_READ, 1);
	assert(turns_port[20] == 8 && turns_rows[20] == 1 && !turns_got[TURNS_WORD]);
	turns_over();

	turns_begin();
	turns.leaves = true;
	turns_read();
	turns_until(TURNS_WORD, 1);
	turns_until(TURNS_READ, 1);
	assert(turns_port[10] == 0 && turns_port[20] == 7);
	turns_over();
}

/*
 * A host has spoken, and zebra begins a read before it has taken the kernel's
 * message. The read has the row too: zebra gets one of them, and the message does
 * not come behind the rows.
 */
static void row_told_before_table_read(void)
{
	turns_begin();
	turns.spoke = true;
	turns_read();
	turns_until(TURNS_READ, 1);
	assert(turns_port[10] == 7 && turns_port[20] == 7);
	assert(turns_got[TURNS_WORD] == 1 && !turns_rows[20]);
	assert(turns_place[TURNS_WORD] < turns_place[TURNS_ROW]);
	turns_over();
}

/* The same with a read of this row alone */
static void row_told_before_its_read(void)
{
	struct zebra_if br_zif = { .zif_type = ZEBRA_IF_BRIDGE };
	struct interface br_if = { .info = &br_zif, .ifindex = 22 };

	turns_begin();
	turns.one = true;
	dplane_fdb_read_specific_mac(zebra_ns_get(), &br_if, &fdb_key.mac, 20);
	turns_until(TURNS_READ, 1);
	assert(turns_got[TURNS_WORD] == 1 && !turns_got[TURNS_ROW]);
	assert(turns_place[TURNS_WORD] < turns_place[TURNS_READ]);
	turns_over();

	turns_begin();
	turns.one = turns.neighbors = true;
	dplane_neigh_read_specific_ip(zebra_ns_get(), &turns_other, &tag_br);
	turns_until(TURNS_READ, 1);
	assert(turns_got[TURNS_ROW] == 1);
	turns_over();
}

/*
 * The read of a neighbor, and in the same pass zebra writes it. The row that was
 * read is given up only when the kernel has what zebra wished. A host's row that
 * stays, or of which the answer says nothing, comes.
 */
static void neighbor_read_before_its_write(void)
{
	static const struct zneigh_wish remote = { .want = ZNEIGH_WANT_REMOTE,
						   .mac = { { 0, 0, 0, 0, 0, 0xa } } };
	static const struct zneigh_wish none = { .want = ZNEIGH_WANT_NONE };
	static const struct {
		const struct zneigh_wish *wish;
		int refuses;
		bool silent;
		int comes;
	} cases[] = {
		{ &remote, 0, false, 0 },
		{ &remote, ENOBUFS, false, 1 },
		{ &remote, ENOBUFS, true, 1 },
		{ &none, 0, false, 1 },
	};
	struct interface svi = { .name = "vlan7", .ifindex = 7, .vrf = &tag_vrf };

	for (size_t i = 0; i < array_size(cases); i++) {
		turns_begin();
		turns.one = true;
		turns.own = neigh_key("10.0.0.8");
		turns.refuses = cases[i].refuses;
		turns.silent = cases[i].silent;
		gate_hold();
		dplane_neigh_read_specific_ip(zebra_ns_get(), &turns.own.ip, &svi);
		neigh_send("10.0.0.8", cases[i].wish, 1);
		gate_open();
		turns_until(TURNS_WRITTEN, 1);
		turns_until(TURNS_READ, 1);
		assert(turns.looks == (i ? 2 : 1));
		assert(turns_got[TURNS_NEIGHBOR] == cases[i].comes);
		turns_over();
	}
}

/*
 * A row that leaves the table shifts the kernel's place in it: the row it passed
 * over comes too. The end of a row in another bridge shifts nothing.
 */
static void row_leaves_during_table_read(void)
{
	struct zebra_if br_zif = { .zif_type = ZEBRA_IF_BRIDGE };
	struct interface br_if = { .info = &br_zif };
	struct zebra_vlan_set vlans = {};

	turns_begin();
	turns.leaves = true;
	turns_read();
	turns_until(TURNS_READ, 1);
	assert(turns_port[30] == 7);
	assert(turns.asked == 2);
	turns_over();

	zebra_vlan_set_add(&vlans, 0);
	/* the row of the test is in the bridge 22 */
	for (br_if.ifindex = 21; br_if.ifindex < 23; br_if.ifindex++) {
		turns_begin();
		turns.leaves = true;
		assert(dplane_fdb_read_for_bridge(zebra_ns_get(), &br_if, &vlans, 7) ==
		       ZEBRA_DPLANE_REQUEST_QUEUED);
		turns_read_runs();
		turns_until(TURNS_READ, 1);
		assert(turns.asked == (br_if.ifindex == 22 ? 2 : 1));
		turns_over();
	}
}

/* Two reads: the second dump begins behind the end of the first, turns_kernel() */
static void table_reads_one_by_one(void)
{
	turns_begin();
	turns_read();
	assert(dplane_fdb_read(zebra_ns_get(), 0) == ZEBRA_DPLANE_REQUEST_QUEUED);
	turns_until(TURNS_READ, 2);
	assert(turns.asked == 2);
	turns_over();
}

/* Rows go on only while few results wait for zebra. The rest does not stop with them */
static void rows_need_room(void)
{
	turns_begin();
	atomic_store(&results_waiting, ZEBRA_DPLANE_RESULTS_MAX);
	turns_read();
	pthread_mutex_lock(&fk_mtx);
	while (!turns.ended)
		pthread_cond_wait(&fk_cond, &fk_mtx);
	pthread_mutex_unlock(&fk_mtx);
	for (int i = 1; i <= 5; i++) {
		next_hop_send(true);
		turns_until(TURNS_GROUP, i);
	}
	assert(!turns_got[TURNS_ROW] && !turns_got[TURNS_READ]);
	atomic_store(&results_waiting, 0);
	dplane_results_taken();
	turns_until(TURNS_READ, 1);
	assert(turns_got[TURNS_ROW] > 0 && turns_place[TURNS_ROW] < turns_place[TURNS_READ]);
	turns_over();
}

/*
 * The neighbors that zebra starts with hold up nothing but the last read of the
 * start, whose end says that zebra has read all.
 */
static void start_during_table_read(void)
{
	turns_begin();
	turns.neighbors = turns.goes_on = true;
	assert(dplane_neigh_read(zebra_ns_get(), 0) == ZEBRA_DPLANE_REQUEST_QUEUED);
	turns_read_runs();
	assert(dplane_tc_qdisc_read(zebra_ns_get(), true) == ZEBRA_DPLANE_REQUEST_QUEUED);
	next_hop_send(true);
	turns_until(TURNS_GROUP, 1);
	assert(!turns_got[TURNS_READ] && !turns_got[TURNS_START]);
	turns_look(1, 0, false);
	turns_until(TURNS_START, 1);
	assert(turns_got[TURNS_READ] == 1 && turns_got[TURNS_ROW] > 0);
	assert(turns_place[TURNS_READ] < turns_place[TURNS_START]);
	turns_over();
}

/*
 * The start's neighbors are dumped and wait for room: a write that comes now
 * stays behind one that had to wait for the dump.
 */
static void writes_stay_in_order_at_start(void)
{
	const struct fk_msg *end;

	turns_begin();
	turns.neighbors = turns.goes_on = true;
	atomic_store(&results_waiting, ZEBRA_DPLANE_RESULTS_MAX);
	assert(dplane_neigh_read(zebra_ns_get(), 0) == ZEBRA_DPLANE_REQUEST_QUEUED);
	turns_read_runs();
	assert(dplane_tc_qdisc_read(zebra_ns_get(), true) == ZEBRA_DPLANE_REQUEST_QUEUED);
	fdb_many_neigh(1);
	next_hop_send(true);
	turns_until(TURNS_GROUP, 1);
	turns_look(1, 0, false);
	pthread_mutex_lock(&fk_mtx);
	while (!turns.ended)
		pthread_cond_wait(&fk_cond, &fk_mtx);
	pthread_mutex_unlock(&fk_mtx);
	for (int i = 2; i <= 5; i++) {
		next_hop_send(true);
		turns_until(TURNS_GROUP, i);
	}
	assert(!turns_got[TURNS_READ]);
	assert(dplane_rem_neigh_delete(&tag_br, &tag_vtep) == ZEBRA_DPLANE_REQUEST_QUEUED);
	next_hop_send(true);
	turns_until(TURNS_GROUP, 6);
	atomic_store(&results_waiting, 0);
	dplane_results_taken();
	turns_until(TURNS_WRITTEN, 2);
	turns_until(TURNS_START, 1);
	assert(turns_place[TURNS_READ] < turns_place[TURNS_START]);
	pthread_mutex_lock(&fk_mtx);
	end = NULL;
	for (int i = 0; i < fk[FK_OUT].nlog; i++) {
		const struct fk_msg *m = &fk[FK_OUT].log[i];

		if (m->type == RTM_DELNEIGH)
			end = m;
		else if (m->type == RTM_NEWNEIGH)
			assert(!end);
	}
	assert(end);
	pthread_mutex_unlock(&fk_mtx);
	turns_over();
}

/*
 * A read begins behind the writes that waited for the one before it. They are more
 * than the passes take in which that one hands on its rows and ends.
 */
static void writes_between_table_reads(void)
{
	enum { WRITES = 800 };
	const struct zfdb_dev_wish wish = fdb_wish_address("10.0.0.3");

	turns_begin();
	turns.goes_on = true;
	turns_read();
	for (int i = 0; i < WRITES; i++)
		fdb_send(&wish, false, i + 1);
	assert(dplane_fdb_read(zebra_ns_get(), 0) == ZEBRA_DPLANE_REQUEST_QUEUED);
	turns_look(0, 0, false);
	turns_until(TURNS_READ, 2);
	turns_until(TURNS_MAC, WRITES);
	assert(turns.asked == 2);
	assert(turns.rows >= WRITES && turns.rows_before == turns.rows);
	turns_over();
}

/*
 * A write that is queued behind a read is written behind its dump, also if both
 * are taken in one pass. What was queued in front of the read is in the dump.
 */
static void writes_around_queued_table_read(void)
{
	const struct zfdb_dev_wish wish = fdb_wish_address("10.0.0.3");

	turns_begin();
	gate_hold();
	fdb_send(&wish, false, 1);
	assert(dplane_fdb_read(zebra_ns_get(), 0) == ZEBRA_DPLANE_REQUEST_QUEUED);
	fdb_send(&wish, false, 2);
	fdb_send(&wish, false, 3);
	gate_open();
	turns_until(TURNS_MAC, 3);
	turns_until(TURNS_READ, 1);
	assert(turns.asked == 1);
	assert(!turns.at_write);
	assert(turns.rows_before == 1 && turns.rows == 3);
	turns_over();
}

/* The same for a read that has to wait for the one before it */
static void writes_around_waiting_table_read(void)
{
	const struct zfdb_dev_wish wish = fdb_wish_address("10.0.0.3");

	turns_begin();
	turns.goes_on = true;
	turns_read();
	fdb_send(&wish, false, 1);
	assert(dplane_fdb_read(zebra_ns_get(), 0) == ZEBRA_DPLANE_REQUEST_QUEUED);
	fdb_send(&wish, false, 2);
	/* another table, and nothing waits for it */
	next_hop_send(true);
	turns_until(TURNS_GROUP, 1);
	turns_look(1, 0, false);
	turns_until(TURNS_MAC, 2);
	turns_until(TURNS_READ, 2);
	assert(turns.asked == 2);
	assert(turns.rows_before == 1 && turns.rows == 2);
	turns_over();
}

static const struct {
	const char *name;
	void (*run)(void);
} scenarios[] = {
	{ "startup_then_contexts", startup_then_contexts },
	{ "tagged_results", tagged_results },
	{ "tagged_forgotten", tagged_forgotten },
	{ "untagged_mac_results", untagged_mac_results },
	{ "device_only_mac", device_only_mac },
	{ "tagged_refused", tagged_refused },
	{ "write_without_ack", write_without_ack },
	{ "stale_reply_in_batch", stale_reply_in_batch },
	{ "flush_inside_update", flush_inside_update },
	{ "srv6_setter", srv6_setter },
	{ "qdisc_read", qdisc_read },
	{ "tc_reads_known", tc_reads_known },
	{ "send_failure_spares_others", send_failure_spares_others },
	{ "startup_interrupted", startup_interrupted },
	{ "startup_send_fails", startup_send_fails },
	{ "overrun_at_probe", overrun_at_probe },
	{ "overrun_at_receive", overrun_at_receive },
	{ "events_lost", events_lost },
	{ "events_read_until_empty", events_read_until_empty },
	{ "events_read_after_batch", events_read_after_batch },
	{ "events_never_end", events_never_end },
	{ "events_in_front_of_answers", events_in_front_of_answers },
	{ "events_lost_beside_writes", events_lost_beside_writes },
	{ "events_unread_without_ns", events_unread_without_ns },
	{ "reply_error_passes", reply_error_passes },
	{ "scoped_read_asked_again", scoped_read_asked_again },
	{ "scoped_read_keeps_errno", scoped_read_keeps_errno },
	{ "bridge_reads_name_device", bridge_reads_name_device },
	{ "receive_errno_reaches_caller", receive_errno_reaches_caller },
	{ "startup_socket_refuses", startup_socket_refuses },
	{ "startup_netconf_read", startup_netconf_read },
	{ "startup_neigh_read", startup_neigh_read },
	{ "startup_absent_tables", startup_absent_tables },
	{ "startup_no_tunnel_read", startup_no_tunnel_read },
	{ "vlan_read_refused_quietly", vlan_read_refused_quietly },
	{ "netconf_read", netconf_read },
	{ "gate_reached_first", gate_reached_first },
	{ "link_masters", link_masters },
	{ "link_other_masters", link_other_masters },
	{ "link_master_short", link_master_short },
	{ "link_lower_links", link_lower_links },
	{ "link_other_namespace", link_other_namespace },
	{ "link_namespace_marked", link_namespace_marked },
	{ "link_typed_read", link_typed_read },
	{ "link_data_facts", link_data_facts },
	{ "link_mac_facts", link_mac_facts },
	{ "link_no_facts", link_no_facts },
	{ "link_families", link_families },
	{ "port_vlans_read_twice", port_vlans_read_twice },
	{ "port_vlans_numbers", port_vlans_numbers },
	{ "port_vlans_time", port_vlans_time },
	{ "port_vlans_read_fails", port_vlans_read_fails },
	{ "port_vlans_wait_in_queue", port_vlans_wait_in_queue },
	{ "tc_look_both_hooks", tc_look_both_hooks },
	{ "tc_look_places", tc_look_places },
	{ "tc_look_of_two_qdiscs", tc_look_of_two_qdiscs },
	{ "tc_look_place_ends_badly", tc_look_place_ends_badly },
	{ "tc_look_fails", tc_look_fails },
	{ "tc_writes", tc_writes },
	{ "tc_writes_refused_quietly", tc_writes_refused_quietly },
	{ "tc_own_one_answer_each", tc_own_one_answer_each },
	{ "tc_request_routed", tc_request_routed },
	{ "tc_qdisc_events", tc_qdisc_events },
	{ "fdb_dev_messages", fdb_dev_messages },
	{ "fdb_dev_rows", fdb_dev_rows },
	{ "fdb_dev_errors", fdb_dev_errors },
	{ "fdb_dev_order", fdb_dev_order },
	{ "fdb_dev_group_ends", fdb_dev_group_ends },
	{ "fdb_dev_together", fdb_dev_together },
	{ "fdb_dev_together_order", fdb_dev_together_order },
	{ "fdb_dev_together_lost", fdb_dev_together_lost },
	{ "fdb_dev_together_unusable", fdb_dev_together_unusable },
	{ "fdb_dev_lost_errno", fdb_dev_lost_errno },
	{ "fdb_dev_together_many", fdb_dev_together_many },
	{ "protodown_look_order", protodown_look_order },
	{ "protodown_bits", protodown_bits },
	{ "macvlan_messages", macvlan_messages },
	{ "macvlan_refused", macvlan_refused },
	{ "protodown_look_answers", protodown_look_answers },
	{ "protodown_look_each_answered", protodown_look_each_answered },
	{ "fdb_br_messages", fdb_br_messages },
	{ "fdb_br_together", fdb_br_together },
	{ "fdb_br_events", fdb_br_events },
	{ "addresses_of_a_wrong_length", addresses_of_a_wrong_length },
	{ "gateway_of_a_wrong_length_beside_others", gateway_of_a_wrong_length_beside_others },
	{ "request_tracked", request_tracked },
	{ "request_tracked_behind_a_batch", request_tracked_behind_a_batch },
	{ "request_withdrawn", request_withdrawn },
	{ "request_withdrawn_in_a_batch", request_withdrawn_in_a_batch },
	{ "fdb_dev_rows_heard", fdb_dev_rows_heard },
	{ "bridge_read_vlans", bridge_read_vlans },
	{ "fdb_br_rows_heard", fdb_br_rows_heard },
	{ "fib_br_words", fib_br_words },
	{ "neigh_messages", neigh_messages },
	{ "neigh_together", neigh_together },
	{ "nh_fdb_messages", nh_fdb_messages },
	{ "nh_fdb_order", nh_fdb_order },
	{ "nh_fdb_told", nh_fdb_told },
	{ "group_in_the_way_during_table_read", group_in_the_way_during_table_read },
	{ "neigh_rows_heard", neigh_rows_heard },
	{ "port_vlans_other_providers", port_vlans_other_providers },
	{ "tc_own_other_providers", tc_own_other_providers },
	{ "fdb_dev_other_providers", fdb_dev_other_providers },
	{ "neigh_other_providers", neigh_other_providers },
	{ "slow_passes_answer", slow_passes_answer },
	{ "slow_messages_answer", slow_messages_answer },
	{ "fdb_dev_skipped_order", fdb_dev_skipped_order },
	{ "fdb_br_other_providers", fdb_br_other_providers },
	{ "others_during_table_read", others_during_table_read },
	{ "write_during_table_read", write_during_table_read },
	{ "neighbor_written_during_table_read", neighbor_written_during_table_read },
	{ "row_changes_during_table_read", row_changes_during_table_read },
	{ "row_told_before_table_read", row_told_before_table_read },
	{ "row_told_before_its_read", row_told_before_its_read },
	{ "neighbor_read_before_its_write", neighbor_read_before_its_write },
	{ "row_leaves_during_table_read", row_leaves_during_table_read },
	{ "table_reads_one_by_one", table_reads_one_by_one },
	{ "writes_between_table_reads", writes_between_table_reads },
	{ "writes_around_queued_table_read", writes_around_queued_table_read },
	{ "writes_around_waiting_table_read", writes_around_waiting_table_read },
	{ "rows_need_room", rows_need_room },
	{ "start_during_table_read", start_during_table_read },
	{ "writes_stay_in_order_at_start", writes_stay_in_order_at_start },
};

/* All scenarios in order, or the one named by the argument. */
int main(int argc, char **argv)
{
	struct zebra_ns *zns = zebra_ns_get();
	int ran = 0;

	/* no user to switch to, no capabilities: privs only nest */
	zprivs_preinit(&zserv_privs);
	zprivs_init(&zserv_privs);
	frr_pthread_init();
	zrouter.master = event_master_create("test");
	kernel_router_init();
	fk_respond = fk_default;
	fk_setup(FK_OUT, &zns->netlink_dplane_out, "netlink-dp", NETLINK_ROUTE, true);
	fk_setup(FK_READ, &zns->netlink_dplane_read, "netlink-dp-read", NETLINK_ROUTE, false);
	fk_setup(FK_CMD, &zns->netlink_cmd, "netlink-cmd", NETLINK_ROUTE, false);
	fk_setup(FK_GE, &zns->ge_netlink_cmd, "netlink-ge", NETLINK_GENERIC, false);
	fk_setup(FK_IN, &zns->netlink_dplane_in, "netlink-dp-in", NETLINK_ROUTE, false);
	dplane_ctx_q_init(&results);
	zebra_dplane_init(results_cb);
	zebra_dplane_start();

	/* the children of stops_zebra_process() */
	if (argc == 2 && !strcmp(argv[1], "child_netconf"))
		child_netconf();
	if (argc == 2 && !strcmp(argv[1], "child_neigh"))
		child_neigh();
	if (argc == 2 && !strcmp(argv[1], "child_events_lost"))
		child_events_lost();

	for (size_t i = 0; i < array_size(scenarios); i++)
		if (argc < 2 || !strcmp(argv[1], scenarios[i].name)) {
			scenarios[i].run();
			ran++;
		}
	/* a name that is no scenario's ran nothing: that is no pass */
	_exit(ran ? 0 : 2);
}
