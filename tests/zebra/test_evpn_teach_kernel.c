// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The pair of devices that the frames for the switches below segments go through, and the
 * kernel this program runs on: each call of its making is refused once, or done with the
 * answer lost, and the next try makes it whole. Whole is a pair that brings a frame out of
 * the port it is for. It needs the right to make a network namespace, and has no device
 * outside of it.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/if_packet.h>
#include <linux/rtnetlink.h>
#include <net/ethernet.h>
#include <poll.h>
#include <sched.h>

#include "lib/frr_pthread.h"
#include "lib/frrevent.h"
#include "lib/netlink_parser.h"
#include "lib/privs.h"

#include "zebra/kernel_netlink.h"
#include "zebra/rt.h"
#include "zebra/zebra_ns.h"
#include "zebra/zebra_router.h"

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

/* ---- the calls to the kernel ---- */

enum how {
	/* the kernel does nothing */
	REFUSED,
	/* it does what it is told, and the answer is an error */
	ANSWER_LOST,
	HOWS
};

/* the calls since the plan was made, and the one that fails, 0: none */
static int calls, fails;
static enum how how;

static bool planted(void)
{
	return ++calls == fails;
}

static int planted_talk(netlink_parse_filter_t filter, struct nlmsghdr *n,
			enum netlink_expect expect, struct nlsock *nl, struct zebra_ns *zns,
			bool startup, void *arg, int *err)
{
	const bool fault = planted();
	int ret = 0;

	if (!fault || how == ANSWER_LOST)
		ret = netlink_talk(filter, n, expect, nl, zns, startup, arg, err);
	if (!fault)
		return ret;
	*err = -EPERM;
	return -1;
}

static int planted_socket(int domain, int type, int protocol)
{
	if (!planted())
		return socket(domain, type, protocol);
	errno = EPERM;
	return -1;
}

static int planted_bind(int fd, const struct sockaddr *at, socklen_t size)
{
	if (!planted())
		return bind(fd, at, size);
	errno = EPERM;
	return -1;
}

#define netlink_talk planted_talk
#define socket	     planted_socket
#define bind	     planted_bind
#include "zebra/zebra_evpn_teach_dev.c"
#undef netlink_talk
#undef socket
#undef bind

/* ---- the node ---- */

static int failed;
static ifindex_t port;
static int far;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

static void run(const char *command)
{
	if (system(command)) {
		printf("cannot run %s\n", command);
		_exit(1);
	}
}

/* What comes in at the device */
static int listen_at(ifindex_t ifindex)
{
	const struct sockaddr_ll at = { .sll_family = AF_PACKET,
					.sll_protocol = htons(ETH_P_ALL),
					.sll_ifindex = ifindex };
	int s = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));

	assert(s >= 0 && !bind(s, (const struct sockaddr *)&at, sizeof(at)));
	return s;
}

/* A frame that is sent for the port comes out of it */
static bool frame_passes(void)
{
	static uint8_t number;
	struct pollfd wait = { .fd = far, .events = POLLIN };
	struct zevpn_teach_frame frame = {}, got;

	if (!zevpn_teach_dev_ready() || zevpn_teach_dev_port(port) != ZEVPN_TEACH_PORT_READY)
		return false;
	memset(frame.data, 0xff, ETH_ALEN);
	frame.data[ETH_ALEN] = 2;
	frame.data[2 * ETH_ALEN] = 0x88;
	frame.data[2 * ETH_ALEN + 1] = 0xb5;
	frame.data[2 * ETH_ALEN + 2] = ++number;
	if (zevpn_teach_dev_send(port, &frame, 1) != 1)
		return false;
	while (poll(&wait, 1, 1000) == 1)
		if (recv(far, &got, sizeof(got), 0) == sizeof(got) &&
		    !memcmp(&got, &frame, sizeof(got)))
			return true;
	return false;
}

static void plan(int call, enum how what)
{
	calls = 0;
	fails = call;
	how = what;
}

/* A try, also within the pause of the one before */
static bool try(void)
{
	td.pair.again = 1;
	zevpn_teach_dev_pass(true, true);
	return zevpn_teach_dev_ready();
}

/* zebra is another one, and the devices stay */
static void restart(void)
{
	socket_close();
	memset(&td, 0, sizeof(td));
}

/* ---- what the pair is made from ---- */

enum from { NOTHING, TAKEN_OVER, DAMAGED, FROMS };
static const char *const from_names[FROMS] = {
	[NOTHING] = "no pair",
	[TAKEN_OVER] = "the pair of the zebra before",
	[DAMAGED] = "a damaged pair",
};

static bool begin(enum from from)
{
	bool ok;

	plan(0, REFUSED);
	zevpn_teach_dev_end();
	restart();
	if (from == NOTHING)
		return true;
	ok = try() && frame_passes();
	if (from == DAMAGED)
		run("ip link set frr-teach-out down");
	restart();
	return ok;
}

/* Each call of the try fails once. again: it is a new zebra that tries again */
static bool each_call(enum from from, bool again)
{
	int call;

	for (enum how what = 0; what < HOWS; what++) {
		for (call = 1;; call++) {
			bool made;

			if (!begin(from))
				return false;
			plan(call, what);
			made = try();
			/* all calls of a try were refused once */
			if (calls < call)
				break;
			if (made && what == REFUSED) {
				printf("  call %d is refused, and the pair is ready\n", call);
				return false;
			}
			plan(0, REFUSED);
			if (again)
				restart();
			if (!try() || !frame_passes()) {
				printf("  call %d, how %d: not whole: %s\n", call, what,
				       safe_strerror(td.pair.error));
				return false;
			}
		}
		/* two looks, the making and the filters are more than these */
		if (call < (from == TAKEN_OVER ? 6 : 14)) {
			printf("  only %d calls\n", call - 1);
			return false;
		}
	}
	return true;
}

/* What the kernel says when all filters are to go and there is none */
static bool delete_of_none(void)
{
	bool ok = begin(NOTHING) && try();
	struct dev_msg first = filter_msg(0, 0), second = filter_msg(0, 0);

	ok = ok && !dev_talk(&first, RTM_DELTFILTER, NLM_F_ACK, NULL, NULL);
	return ok && !dev_talk(&second, RTM_DELTFILTER, NLM_F_ACK, NULL, NULL);
}

static bool port_goes(void)
{
	uint32_t made;
	bool ok = begin(NOTHING) && try() && frame_passes();

	made = zevpn_teach_dev_ready();
	/* a number that no device has */
	ok = ok && zevpn_teach_dev_port(1 << 20) == ZEVPN_TEACH_PORT_GONE;
	return ok && zevpn_teach_dev_ready() == made && frame_passes();
}

static bool pair_goes(void)
{
	bool ok = begin(NOTHING) && try() && frame_passes();

	run("ip link del frr-teach");
	ok = ok && zevpn_teach_dev_port(port) == ZEVPN_TEACH_PORT_PAIR;
	return ok && frame_passes();
}

int main(void)
{
	char name[128];

	if (unshare(CLONE_NEWNET)) {
		printf("no network namespace: %s\n", strerror(errno));
		return 1;
	}
	setvbuf(stdout, NULL, _IOLBF, 0);
	zprivs_preinit(&zserv_privs);
	zprivs_init(&zserv_privs);
	frr_pthread_init();
	zrouter.master = event_master_create("test");
	kernel_router_init();
	kernel_init(zebra_ns_get());
	run("ip link add port0 type veth peer name far0");
	run("ip link set port0 up");
	run("ip link set far0 up");
	port = if_nametoindex("port0");
	far = listen_at(if_nametoindex("far0"));

	check("all filters go, also where there is none", delete_of_none());
	for (enum from from = 0; from < FROMS; from++)
		for (int again = 0; again < 2; again++) {
			snprintfrr(name, sizeof(name), "from %s, %s", from_names[from],
				   again ? "a new zebra tries again" : "the next try");
			check(name, each_call(from, again));
		}
	check("a port that is gone is no fault of the pair", port_goes());
	check("a pair that is gone is made anew for the port", pair_goes());
	zevpn_teach_dev_end();
	check("nothing is left at the end",
	      !if_nametoindex("frr-teach") && !if_nametoindex("frr-teach-out"));
	fflush(stdout);
	_exit(failed);
}
