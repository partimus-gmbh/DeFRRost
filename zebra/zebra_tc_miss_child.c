// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The process that tests with frames whether the kernel tells tc of a flooded
 * frame (zebra_tc_miss_child.h).
 *
 * NOTHING HERE MAY CALL ANYTHING BUT: syscall(), with errno, sigaction(),
 * sigemptyset(), sigprocmask(), _exit(), and memcpy() or memset(), which a
 * compiler puts in by itself. No allocation, no log, no assert(), nothing of lib/. The sanitizers
 * are off in here: their checks could take a lock.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/capability.h>
#include <linux/gen_stats.h>
#include <linux/if_bridge.h>
#include <linux/if_link.h>
#include <linux/if_packet.h>
#include <linux/pkt_cls.h>
#include <linux/rtnetlink.h>
#include <sched.h>
#include <sys/prctl.h>
#include <sys/syscall.h>

#include "zebra/zebra_tc_miss_child.h"

#define CHILD_CODE __attribute__((no_sanitize("address"), no_sanitize("undefined")))

CHILD_CODE uint8_t zebra_tc_miss_said_of(const struct zebra_tc_miss_counts *c)
{
	const uint32_t all = ZEBRA_TC_MISS_FRAMES;

	if (c->unknown_taken + c->unknown_left != all || c->known_taken + c->known_left != all)
		return ZEBRA_TC_MISS_SAID_OTHERS_TAKEN;
	if (c->unknown_taken == all && !c->known_taken)
		return ZEBRA_TC_MISS_SAID_RIGHT;
	if (!c->unknown_taken && !c->known_taken)
		return ZEBRA_TC_MISS_SAID_NONE_TAKEN;
	if (c->unknown_taken == all && c->known_taken == all)
		return ZEBRA_TC_MISS_SAID_ALL_TAKEN;
	return ZEBRA_TC_MISS_SAID_OTHERS_TAKEN;
}

/* larger than what the kernel tells of a veth device */
#define CHILD_BUF 16384

struct child {
	const struct zebra_tc_miss_plan *plan;
	int netlink;
	/* takes the frames behind the port with the filters */
	int far;
	uint8_t *buf;
};

CHILD_CODE static void say(const struct child *c, uint8_t said) __attribute__((noreturn));
CHILD_CODE static void say(const struct child *c, uint8_t said)
{
	/* one octet into an empty pipe: it is taken as a whole, or zebra has gone */
	syscall(SYS_write, c->plan->answer, &said, sizeof(said));
	_exit(0);
}

CHILD_CODE static void fail(const struct child *c, unsigned int step) __attribute__((noreturn));
CHILD_CODE static void fail(const struct child *c, unsigned int step)
{
	say(c, ZEBRA_TC_MISS_SAID_FAILED + step);
}

/* A signal does what it does to any process: zebra's handlers only set a flag. */
CHILD_CODE static void signals_default(void)
{
	struct sigaction action = { .sa_handler = SIG_DFL };
	sigset_t none;

	sigemptyset(&action.sa_mask);
	/* those that have no handler refuse it */
	for (int sig = 1; sig < NSIG; sig++)
		sigaction(sig, &action, NULL);
	sigemptyset(&none);
	sigprocmask(SIG_SETMASK, &none, NULL);
}

/* zebra lowers its capabilities and keeps them permitted. Without them unshare() says so. */
CHILD_CODE static void rights_raise(void)
{
	struct __user_cap_header_struct head = { .version = _LINUX_CAPABILITY_VERSION_3 };
	struct __user_cap_data_struct data[_LINUX_CAPABILITY_U32S_3] = {};

	if (syscall(SYS_capget, &head, data))
		return;
	for (unsigned int i = 0; i < _LINUX_CAPABILITY_U32S_3; i++)
		data[i].effective = data[i].permitted;
	syscall(SYS_capset, &head, data);
}

/*
 * The kernel ends the child with the thread that forked, which is zebra's main
 * one. It forgets that when the credentials change, so the rights came before.
 */
CHILD_CODE static void parent_watch(const struct child *c)
{
	if (syscall(SYS_prctl, PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0))
		fail(c, ZEBRA_TC_MISS_STEP_PARENT);
	if (syscall(SYS_getppid) != c->plan->parent)
		_exit(0);
}

CHILD_CODE static bool close_from_to(unsigned int from, unsigned int to)
{
#ifdef SYS_close_range
	return !syscall(SYS_close_range, from, to, 0);
#else
	return false;
#endif
}

/*
 * zebra's sockets are its own: a client has to see that zebra has gone. Without
 * close_range() nobody knows which are open, and there is no test. A kernel that knows
 * the key has that call (Linux 5.9).
 */
CHILD_CODE static void others_close(const struct child *c)
{
	const unsigned int answer = c->plan->answer;

	if ((answer && !close_from_to(0, answer - 1)) || !close_from_to(answer + 1, UINT_MAX))
		say(c, ZEBRA_TC_MISS_SAID_NOT_STARTED);
}

/* The answer to the message, NULL: none can be read. */
CHILD_CODE static const struct nlmsghdr *ask(const struct child *c,
					     const struct zebra_tc_miss_message *message)
{
	const struct nlmsghdr *req = (const void *)&c->plan->data[message->at];
	const struct nlmsghdr *ans = (const void *)c->buf;
	long len;

	if (syscall(SYS_sendto, c->netlink, req, message->len, 0, NULL, 0) != message->len)
		return NULL;
	do {
		len = syscall(SYS_recvfrom, c->netlink, c->buf, CHILD_BUF, 0, NULL, NULL);
		if (len < (long)sizeof(*ans) || ans->nlmsg_len < sizeof(*ans) ||
		    ans->nlmsg_len > (unsigned long)len)
			return NULL;
	} while (ans->nlmsg_seq != req->nlmsg_seq);
	return ans;
}

/* The errno of an acknowledgement, or -1. */
CHILD_CODE static int refused(const struct nlmsghdr *ans)
{
	if (!ans || ans->nlmsg_type != NLMSG_ERROR ||
	    ans->nlmsg_len < NLMSG_LENGTH(sizeof(struct nlmsgerr)))
		return -1;
	return -((const struct nlmsgerr *)NLMSG_DATA(ans))->error;
}

/* The attribute in the len octets from at on, NULL: it is not there. */
CHILD_CODE static const struct rtattr *attr_in(const void *at, unsigned int len, unsigned int type)
{
	const struct rtattr *rta = at;

	while (len >= sizeof(*rta) && rta->rta_len >= sizeof(*rta) && rta->rta_len <= len) {
		unsigned int size = RTA_ALIGN(rta->rta_len);

		if ((rta->rta_type & NLA_TYPE_MASK) == type)
			return rta;
		if (size >= len)
			break;
		len -= size;
		rta = (const void *)((const uint8_t *)rta + size);
	}
	return NULL;
}

CHILD_CODE static const struct rtattr *attr_nested(const struct rtattr *in, unsigned int type)
{
	return in ? attr_in(RTA_DATA(in), RTA_PAYLOAD(in), type) : NULL;
}

/* An attribute of a message whose own header has head octets. */
CHILD_CODE static const struct rtattr *attr_of(const struct nlmsghdr *ans, uint16_t type,
					       unsigned int head, unsigned int attr)
{
	const unsigned int from = NLMSG_LENGTH(NLMSG_ALIGN(head));

	if (!ans || ans->nlmsg_type != type || ans->nlmsg_len < from)
		return NULL;
	return attr_in((const uint8_t *)ans + from, ans->nlmsg_len - from, attr);
}

/* The state of the bridge's port, -1: it is not told. */
CHILD_CODE static int port_state(const struct child *c, const struct zebra_tc_miss_message *message)
{
	const struct rtattr *info = attr_of(ask(c, message), RTM_NEWLINK, sizeof(struct ifinfomsg),
					    IFLA_LINKINFO);
	const struct rtattr *state = attr_nested(attr_nested(info, IFLA_INFO_SLAVE_DATA),
						 IFLA_BRPORT_STATE);

	return state && RTA_PAYLOAD(state) >= 1 ? *(const uint8_t *)RTA_DATA(state) : -1;
}

CHILD_CODE static void rest(void)
{
	/* the forms of the kernel, whatever time_t is here */
#ifdef SYS_nanosleep
	const struct {
		long sec;
		long nsec;
	} time = { 0, 2000000 };

	syscall(SYS_nanosleep, &time, NULL);
#else
	const struct {
		int64_t sec;
		int64_t nsec;
	} time = { 0, 2000000 };

	syscall(SYS_clock_nanosleep_time64, 1 /* CLOCK_MONOTONIC */, 0, &time, NULL);
#endif
}

/* A port forwards once the kernel has seen its carrier: that can come behind the message. */
CHILD_CODE static void ports_forward(const struct child *c)
{
	const struct zebra_tc_miss_message *const ports[] = { &c->plan->ask_in, &c->plan->ask_out };

	for (unsigned int i = 0; i < 2; i++)
		for (;;) {
			int state = port_state(c, ports[i]);

			if (state == BR_STATE_FORWARDING)
				break;
			if (state < 0)
				fail(c, ZEBRA_TC_MISS_STEP_FORWARDS);
			rest();
		}
}

/* The frames a filter took. shown: whether the key was told, NULL: nobody asks. */
CHILD_CODE static uint32_t filter_took(const struct child *c,
				       const struct zebra_tc_miss_message *message, bool *shown)
{
	const struct rtattr *options = attr_of(ask(c, message), RTM_NEWTFILTER,
					       sizeof(struct tcmsg), TCA_OPTIONS);
	const struct rtattr *key = attr_nested(options, TCA_FLOWER_L2_MISS);
	const struct rtattr *stats =
		attr_nested(attr_nested(attr_nested(options, TCA_FLOWER_ACT), 1), TCA_ACT_STATS);
	const struct rtattr *basic = attr_nested(stats, TCA_STATS_BASIC);

	if (!basic || RTA_PAYLOAD(basic) < sizeof(uint64_t) + sizeof(uint32_t))
		fail(c, ZEBRA_TC_MISS_STEP_COUNT);
	if (shown)
		*shown = key && RTA_PAYLOAD(key) >= 1 && *(const uint8_t *)RTA_DATA(key) == 1;
	/* struct gnet_stats_basic: the octets, then the packets */
	return *(const uint32_t *)((const uint8_t *)RTA_DATA(basic) + sizeof(uint64_t));
}

/* The frames go out and are taken behind the other port: they passed its filters. */
CHILD_CODE static void frames_pass(const struct child *c, const uint8_t *frame)
{
	const struct sockaddr_ll to = {
		.sll_family = AF_PACKET,
		.sll_protocol = c->plan->protocol,
		.sll_ifindex = ZEBRA_TC_MISS_IN_FAR,
		.sll_halen = ETH_ALEN,
	};
	unsigned int i;

	for (i = 0; i < ZEBRA_TC_MISS_FRAMES; i++)
		if (syscall(SYS_sendto, c->far, frame, ZEBRA_TC_MISS_FRAME_LEN, 0, &to,
			    sizeof(to)) != ZEBRA_TC_MISS_FRAME_LEN)
			fail(c, ZEBRA_TC_MISS_STEP_SEND);
	for (i = 0; i < ZEBRA_TC_MISS_FRAMES; i++)
		if (syscall(SYS_recvfrom, c->far, c->buf, CHILD_BUF, 0, NULL, NULL) <= 0)
			fail(c, ZEBRA_TC_MISS_STEP_RECEIVE);
}

CHILD_CODE static void sockets_open(struct child *c)
{
	c->netlink = syscall(SYS_socket, AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
	/* without a protocol it takes no frame until it is bound to its device */
	c->far = syscall(SYS_socket, AF_PACKET, SOCK_RAW, 0);
	if (c->netlink < 0 || c->far < 0)
		fail(c, ZEBRA_TC_MISS_STEP_SOCKETS);
}

CHILD_CODE static void far_bind(const struct child *c)
{
	const struct sockaddr_ll at = {
		.sll_family = AF_PACKET,
		.sll_protocol = c->plan->protocol,
		.sll_ifindex = ZEBRA_TC_MISS_OUT_FAR,
	};

	if (syscall(SYS_bind, c->far, &at, sizeof(at)))
		fail(c, ZEBRA_TC_MISS_STEP_SOCKETS);
}

CHILD_CODE static void set_up(const struct child *c)
{
	for (unsigned int i = 0; i < c->plan->message_count; i++) {
		const struct zebra_tc_miss_message *message = &c->plan->messages[i];
		int error = refused(ask(c, message));

		if (!error || (message->kind == ZEBRA_TC_MISS_MESSAGE_MAY && error > 0))
			continue;
		/* so a kernel says that it does not know the key: any other error says nothing of it */
		if (message->kind == ZEBRA_TC_MISS_MESSAGE_KEY &&
		    (error == EINVAL || error == EOPNOTSUPP))
			say(c, ZEBRA_TC_MISS_SAID_REFUSED);
		fail(c, ZEBRA_TC_MISS_STEP_MESSAGE + i);
	}
}

CHILD_CODE void zebra_tc_miss_child(const struct zebra_tc_miss_plan *plan)
{
	const struct {
		struct {
			long sec;
			long usec;
		} interval, value;
	} end = { .value.sec = ZEBRA_TC_MISS_CHILD_SECONDS };
	uint8_t buf[CHILD_BUF] __attribute__((aligned(NLMSG_ALIGNTO)));
	struct child c = { .plan = plan, .buf = buf };
	struct zebra_tc_miss_counts counts = {};
	bool shown = false;
	uint32_t taken, left;

	signals_default();
	/* SIGALRM ends the process: no call below is waited for longer */
	syscall(SYS_setitimer, ITIMER_REAL, &end, NULL);
	rights_raise();
	parent_watch(&c);
	others_close(&c);
	if (syscall(SYS_unshare, CLONE_NEWNET)) {
		if (errno == EPERM)
			say(&c, ZEBRA_TC_MISS_SAID_NO_RIGHT);
		fail(&c, ZEBRA_TC_MISS_STEP_NAMESPACE);
	}
	sockets_open(&c);
	set_up(&c);
	far_bind(&c);
	ports_forward(&c);

	taken = filter_took(&c, &plan->ask_taken, &shown);
	left = filter_took(&c, &plan->ask_left, NULL);
	if (!shown)
		say(&c, ZEBRA_TC_MISS_SAID_NOT_SHOWN);
	frames_pass(&c, plan->to_unknown);
	counts.unknown_taken = filter_took(&c, &plan->ask_taken, NULL) - taken;
	counts.unknown_left = filter_took(&c, &plan->ask_left, NULL) - left;
	frames_pass(&c, plan->to_known);
	counts.known_taken = filter_took(&c, &plan->ask_taken, NULL) - taken - counts.unknown_taken;
	counts.known_left = filter_took(&c, &plan->ask_left, NULL) - left - counts.unknown_left;
	say(&c, zebra_tc_miss_said_of(&counts));
}
