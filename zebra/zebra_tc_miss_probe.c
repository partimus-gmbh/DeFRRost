// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The test of the kernel for flooded frames, zebra's side: the messages for the
 * child, the fork, the answer, the end of the child, and the word for the log
 * and for the operator (zebra_tc_miss_probe.h).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <fcntl.h>
#include <linux/if_bridge.h>
#include <linux/if_link.h>
#include <linux/neighbour.h>
#include <linux/pkt_cls.h>
#include <linux/rtnetlink.h>
#include <linux/veth.h>
#include <net/if.h>
#include <sys/resource.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#ifdef HAVE_ZLIB
#include <zlib.h>
#endif

#include "lib/frrevent.h"
#include "lib/json.h"
#include "lib/log.h"
#include "lib/netlink_parser.h"
#include "lib/network.h"
#include "lib/printfrr.h"
#include "lib/vty.h"

#include "zebra/tc_netlink.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_tc_ident.h"
#include "zebra/zebra_tc_miss_child.h"
#include "zebra/zebra_tc_miss_probe.h"

/* An answer that is not there by then is none. The child ends by itself soon behind it. */
#define MISS_WAIT_MSEC 2000
/* The end of the child is asked for again, less often each time. */
#define MISS_REAP_MSEC 10
#define MISS_REAP_MAX  1000

static struct {
	void (*answered)(void);
	struct zebra_tc_miss miss;
	unsigned int count;

	/* the child that was not taken yet, 0: none. And the end of its pipe, or -1 */
	pid_t pid;
	int answer;
	unsigned int reap_wait;
	unsigned int reap_waited;

	struct event *t_start;
	struct event *t_answer;
	struct event *t_late;
	struct event *t_reap;
} probe = { .answer = -1 };

/* ---- the kernel's configuration ---- */

#ifdef HAVE_ZLIB
/* It reads a file that is not packed too. */
#define CONFIG_FILE		      gzFile
#define config_open(path)	      gzopen(path, "re")
#define config_line(file, line, size) gzgets(file, line, size)
#define config_close(file)	      gzclose(file)
#else
#define CONFIG_FILE		      FILE *
#define config_open(path)	      fopen(path, "re")
#define config_line(file, line, size) fgets(line, size, file)
#define config_close(file)	      fclose(file)
#endif

static enum zebra_tc_miss_config config_read(const char *path)
{
	enum zebra_tc_miss_config config = ZEBRA_TC_MISS_CONFIG_UNREADABLE;
	CONFIG_FILE file = config_open(path);
	bool begins = true;
	char line[1024];

	if (!file)
		return config;
	while (config_line(file, line, sizeof(line))) {
		size_t len = strlen(line);
		bool ends = len && line[len - 1] == '\n';

		/* of a line that has no room the rest is none of its own */
		if (begins && ends)
			config = zebra_tc_miss_config_read(config, line, len);
		begins = ends;
	}
	config_close(file);
	return config;
}

static enum zebra_tc_miss_config config_ask(void)
{
	enum zebra_tc_miss_config running = ZEBRA_TC_MISS_CONFIG_UNREADABLE, boot;
	struct utsname kernel;
	char path[PATH_MAX];

#ifdef HAVE_ZLIB
	running = config_read("/proc/config.gz");
	if (running == ZEBRA_TC_MISS_CONFIG_ON || running == ZEBRA_TC_MISS_CONFIG_OFF)
		return running;
#endif
	if (uname(&kernel))
		return running;
	snprintfrr(path, sizeof(path), "/boot/config-%s", kernel.release);
	boot = config_read(path);
	return boot == ZEBRA_TC_MISS_CONFIG_UNREADABLE ? running : boot;
}

/* ---- the answer ---- */

static void miss_log(const char *esi)
{
	char reason[256];

	zebra_tc_miss_reason(&probe.miss, reason, sizeof(reason));
	if (probe.miss.state == ZEBRA_TC_MISS_UNVERIFIED) {
		zlog_warn("%s%sunknown unicast of the overlay is not filtered at the ports of all-active Ethernet segments, a host can get its own frames back: not verified, %s",
			  esi ? esi : "", esi ? ": " : "", reason);
		return;
	}
	zlog_err("%s%sunknown unicast of the overlay is not filtered at the ports of all-active Ethernet segments, a host can get its own frames back: %s",
		 esi ? esi : "", esi ? ": " : "", reason);
}

static void miss_reap(struct event *event);

static void miss_reap_soon(void)
{
	event_add_timer_msec(zrouter.master, miss_reap, NULL, probe.reap_wait, &probe.t_reap);
}

static void miss_start_soon(void);

/* Whether the child is taken: nobody else asks for it. */
static bool miss_taken(void)
{
	pid_t pid = waitpid(probe.pid, NULL, WNOHANG);

	/* ECHILD: it is gone, and its number is another process's from now on */
	if (pid != probe.pid && (pid >= 0 || errno != ECHILD))
		return false;
	probe.pid = 0;
	return true;
}

/* The number is the child's for as long as it was not taken: see miss_fork(). */
static void miss_kill(void)
{
	if (probe.pid && !miss_taken())
		kill(probe.pid, SIGKILL);
}

/* The end of the pipe is there before that of the process is. */
static void miss_reap(struct event *event)
{
	if (miss_taken()) {
		if (probe.miss.testing)
			miss_start_soon();
		return;
	}
	probe.reap_waited += probe.reap_wait;
	if (probe.reap_waited >= MISS_WAIT_MSEC)
		kill(probe.pid, SIGKILL);
	probe.reap_wait = MIN(probe.reap_wait * 2, MISS_REAP_MAX);
	miss_reap_soon();
}

static void miss_ended(uint8_t said)
{
	struct zebra_tc_miss_event ended = { .kind = ZEBRA_TC_MISS_ENDED, .said = said };
	unsigned int todo;

	event_cancel(&probe.t_answer);
	event_cancel(&probe.t_late);
	if (probe.answer >= 0)
		close(probe.answer);
	probe.answer = -1;
	if (probe.pid) {
		probe.reap_wait = MISS_REAP_MSEC;
		probe.reap_waited = 0;
		miss_reap_soon();
	}
	if (zebra_tc_miss_said_nothing(said))
		ended.config = config_ask();
	todo = zebra_tc_miss_step(&probe.miss, &ended);
	probe.count++;
	if (CHECK_FLAG(todo, ZEBRA_TC_MISS_DO_LOG))
		miss_log(NULL);
	if (CHECK_FLAG(todo, ZEBRA_TC_MISS_DO_LOOK) && probe.answered)
		probe.answered();
}

static void miss_answer_read(struct event *event)
{
	uint8_t said = ZEBRA_TC_MISS_SAID_NOTHING;
	ssize_t len = read(probe.answer, &said, sizeof(said));

	if (len < 0 && ERRNO_IO_RETRY(errno)) {
		event_add_read(zrouter.master, miss_answer_read, NULL, probe.answer,
			       &probe.t_answer);
		return;
	}
	miss_ended(said);
}

static void miss_answer_late(struct event *event)
{
	uint8_t said = ZEBRA_TC_MISS_SAID_NOTHING;

	/* zebra itself can be late, and the answer is there */
	if (read(probe.answer, &said, sizeof(said)) != sizeof(said))
		miss_kill();
	miss_ended(said);
}

/* ---- the child ---- */

/* kept for experiments (IEEE 802) */
#define MISS_PROTOCOL 0x88b5

/* the filter for what the one with the key leaves */
#define MISS_PREF_LEFT 30

static const uint8_t miss_mac_from[ETH_ALEN] = { 0x02, 0, 0, 0, 0, 0x01 };
static const uint8_t miss_mac_known[ETH_ALEN] = { 0x02, 0, 0, 0, 0, 0x02 };
static const uint8_t miss_mac_unknown[ETH_ALEN] = { 0x02, 0, 0, 0, 0, 0x03 };

/* The messages are made one behind the other. A failure stays one. */
struct miss_maker {
	struct zebra_tc_miss_plan *plan;
	bool failed;
};

static struct nlmsghdr *maker_room(struct miss_maker *m, size_t *room)
{
	*room = sizeof(m->plan->data) - m->plan->data_len;
	return (struct nlmsghdr *)&m->plan->data[m->plan->data_len];
}

/* The message that is in the room now, len 0: it did not fit. */
static struct zebra_tc_miss_message maker_take(struct miss_maker *m, uint16_t flags, size_t len)
{
	struct zebra_tc_miss_message message = { .at = m->plan->data_len, .len = len };
	struct nlmsghdr *n = (struct nlmsghdr *)&m->plan->data[m->plan->data_len];

	if (!len || m->failed) {
		m->failed = true;
		return message;
	}
	SET_FLAG(n->nlmsg_flags, flags);
	/* no two alike, and none 0 */
	n->nlmsg_seq = message.at + 1;
	m->plan->data_len += NLMSG_ALIGN(len);
	return message;
}

static void maker_add(struct miss_maker *m, enum zebra_tc_miss_message_kind kind, size_t len)
{
	struct zebra_tc_miss_message message = maker_take(m, NLM_F_ACK, len);

	message.kind = kind;
	if (m->plan->message_count == ZEBRA_TC_MISS_MESSAGES)
		m->failed = true;
	else
		m->plan->messages[m->plan->message_count++] = message;
}

/* A message about a device, NULL: no room. */
static struct nlmsghdr *link_begin(struct miss_maker *m, uint16_t type, uint16_t flags,
				   int ifindex, bool up, size_t *room)
{
	struct nlmsghdr *n = maker_room(m, room);
	struct ifinfomsg *ifi;

	if (*room < NLMSG_SPACE(sizeof(*ifi)))
		return NULL;
	memset(n, 0, NLMSG_SPACE(sizeof(*ifi)));
	n->nlmsg_len = NLMSG_LENGTH(sizeof(*ifi));
	n->nlmsg_type = type;
	n->nlmsg_flags = NLM_F_REQUEST | flags;
	ifi = NLMSG_DATA(n);
	ifi->ifi_family = AF_UNSPEC;
	ifi->ifi_index = ifindex;
	if (up)
		ifi->ifi_flags = ifi->ifi_change = IFF_UP;
	return n;
}

static bool put_name(struct nlmsghdr *n, size_t room, const char *name)
{
	return nl_attr_put(n, room, IFLA_IFNAME, name, strlen(name) + 1);
}

static bool put_kind(struct nlmsghdr *n, size_t room, const char *kind)
{
	return nl_attr_put(n, room, IFLA_INFO_KIND, kind, strlen(kind));
}

/* It does not ask who listens, and has no spanning tree: nothing but the frames of the test. */
static size_t bridge_make(struct miss_maker *m)
{
	size_t room;
	struct nlmsghdr *n = link_begin(m, RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL,
					ZEBRA_TC_MISS_BRIDGE, false, &room);
	struct rtattr *info, *data;

	if (!n || !put_name(n, room, "bridge"))
		return 0;
	info = nl_attr_nest(n, room, IFLA_LINKINFO);
	if (!info || !put_kind(n, room, "bridge"))
		return 0;
	data = nl_attr_nest(n, room, IFLA_INFO_DATA);
	if (!data || !nl_attr_put32(n, room, IFLA_BR_STP_STATE, 0) ||
	    !nl_attr_put8(n, room, IFLA_BR_MCAST_SNOOPING, 0) ||
	    !nl_attr_put8(n, room, IFLA_BR_VLAN_FILTERING, 0))
		return 0;
	nl_attr_nest_end(n, data);
	nl_attr_nest_end(n, info);
	return n->nlmsg_len;
}

static size_t pair_make(struct miss_maker *m, int ifindex, const char *name, int far,
			const char *far_name)
{
	size_t room;
	struct nlmsghdr *n = link_begin(m, RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL, ifindex, false,
					&room);
	const struct ifinfomsg peer = { .ifi_family = AF_UNSPEC, .ifi_index = far };
	struct rtattr *info, *data, *end;

	if (!n || !put_name(n, room, name))
		return 0;
	info = nl_attr_nest(n, room, IFLA_LINKINFO);
	if (!info || !put_kind(n, room, "veth"))
		return 0;
	data = nl_attr_nest(n, room, IFLA_INFO_DATA);
	/* the header of the other end, then its attributes */
	end = data ? nl_attr_nest(n, room, VETH_INFO_PEER) : NULL;
	if (!end || NLMSG_ALIGN(n->nlmsg_len) + sizeof(peer) > room)
		return 0;
	memcpy((uint8_t *)n + NLMSG_ALIGN(n->nlmsg_len), &peer, sizeof(peer));
	n->nlmsg_len = NLMSG_ALIGN(n->nlmsg_len) + sizeof(peer);
	if (!put_name(n, room, far_name))
		return 0;
	nl_attr_nest_end(n, end);
	nl_attr_nest_end(n, data);
	nl_attr_nest_end(n, info);
	return n->nlmsg_len;
}

/* No address of IPv6 by itself, and so none of its frames. */
static size_t quiet_make(struct miss_maker *m, int ifindex)
{
	size_t room;
	struct nlmsghdr *n = link_begin(m, RTM_SETLINK, 0, ifindex, false, &room);
	struct rtattr *spec, *inet6;

	spec = n ? nl_attr_nest(n, room, IFLA_AF_SPEC) : NULL;
	inet6 = spec ? nl_attr_nest(n, room, AF_INET6) : NULL;
	if (!inet6 || !nl_attr_put8(n, room, IFLA_INET6_ADDR_GEN_MODE, IN6_ADDR_GEN_MODE_NONE))
		return 0;
	nl_attr_nest_end(n, inet6);
	nl_attr_nest_end(n, spec);
	return n->nlmsg_len;
}

static size_t up_make(struct miss_maker *m, int ifindex, bool port)
{
	size_t room;
	struct nlmsghdr *n = link_begin(m, RTM_SETLINK, 0, ifindex, true, &room);

	if (!n || (port && !nl_attr_put32(n, room, IFLA_MASTER, ZEBRA_TC_MISS_BRIDGE)))
		return 0;
	return n->nlmsg_len;
}

static size_t known_make(struct miss_maker *m)
{
	size_t room;
	struct nlmsghdr *n = maker_room(m, &room);
	struct ndmsg *ndm;

	if (room < NLMSG_SPACE(sizeof(*ndm)))
		return 0;
	memset(n, 0, NLMSG_SPACE(sizeof(*ndm)));
	n->nlmsg_len = NLMSG_LENGTH(sizeof(*ndm));
	n->nlmsg_type = RTM_NEWNEIGH;
	n->nlmsg_flags = NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL;
	ndm = NLMSG_DATA(n);
	ndm->ndm_family = AF_BRIDGE;
	ndm->ndm_ifindex = ZEBRA_TC_MISS_OUT;
	ndm->ndm_state = NUD_NOARP;
	ndm->ndm_flags = NTF_MASTER;
	return nl_attr_put(n, room, NDA_LLADDR, miss_mac_known, ETH_ALEN) ? n->nlmsg_len : 0;
}

/* The row of a segment's port, for the frames of the test alone, and one for what it leaves. */
static void filters_made(struct zebra_tc_own *taken, struct zebra_tc_own *left)
{
	zebra_tc_own_make(taken, ZEBRA_TC_ROW_JUMP_MISS, TC_FILTER_PARENT_CLSACT_EGRESS, 0, NULL);
	taken->key.protocol = MISS_PROTOCOL;
	*left = *taken;
	left->key.pref = MISS_PREF_LEFT;
	left->content = (struct zebra_tc_content){ .match = ZEBRA_TC_MATCH_ALL,
						   .act = ZEBRA_TC_ACT_PASS };
}

static void frame_make(uint8_t *frame, const uint8_t *to)
{
	const uint16_t protocol = htons(MISS_PROTOCOL);

	memset(frame, 0, ZEBRA_TC_MISS_FRAME_LEN);
	memcpy(frame, to, ETH_ALEN);
	memcpy(frame + ETH_ALEN, miss_mac_from, ETH_ALEN);
	memcpy(frame + 2 * ETH_ALEN, &protocol, sizeof(protocol));
}

static struct zebra_tc_miss_message link_ask(struct miss_maker *m, int ifindex)
{
	size_t room;
	const struct nlmsghdr *n = link_begin(m, RTM_GETLINK, 0, ifindex, false, &room);

	return maker_take(m, 0, n ? n->nlmsg_len : 0);
}

bool zebra_tc_miss_plan_make(struct zebra_tc_miss_plan *plan)
{
	const enum zebra_tc_miss_message_kind must = ZEBRA_TC_MISS_MESSAGE_MUST;
	struct miss_maker m = { .plan = plan };
	struct zebra_tc_own taken, left;
	void *at;
	size_t room;

	memset(plan, 0, sizeof(*plan));
	maker_add(&m, must, bridge_make(&m));
	maker_add(&m, must, pair_make(&m, ZEBRA_TC_MISS_IN, "in", ZEBRA_TC_MISS_IN_FAR, "in-far"));
	maker_add(&m, must,
		  pair_make(&m, ZEBRA_TC_MISS_OUT, "out", ZEBRA_TC_MISS_OUT_FAR, "out-far"));
	for (int i = ZEBRA_TC_MISS_BRIDGE; i <= ZEBRA_TC_MISS_OUT_FAR; i++)
		maker_add(&m, ZEBRA_TC_MISS_MESSAGE_MAY, quiet_make(&m, i));
	for (int i = ZEBRA_TC_MISS_BRIDGE; i <= ZEBRA_TC_MISS_OUT_FAR; i++)
		maker_add(&m, must,
			  up_make(&m, i, i == ZEBRA_TC_MISS_IN || i == ZEBRA_TC_MISS_OUT));
	maker_add(&m, must, known_make(&m));

	filters_made(&taken, &left);
	at = maker_room(&m, &room);
	maker_add(&m, must, netlink_tc_clsact_put(ZEBRA_TC_MISS_OUT, at, room));
	at = maker_room(&m, &room);
	maker_add(&m, must, netlink_tc_own_put(&left, ZEBRA_TC_MISS_OUT, at, room));
	at = maker_room(&m, &room);
	maker_add(&m, ZEBRA_TC_MISS_MESSAGE_KEY,
		  netlink_tc_own_put(&taken, ZEBRA_TC_MISS_OUT, at, room));

	plan->ask_in = link_ask(&m, ZEBRA_TC_MISS_IN);
	plan->ask_out = link_ask(&m, ZEBRA_TC_MISS_OUT);
	at = maker_room(&m, &room);
	plan->ask_taken = maker_take(&m, 0,
				     netlink_tc_own_get(&taken, ZEBRA_TC_MISS_OUT, at, room));
	at = maker_room(&m, &room);
	plan->ask_left = maker_take(&m, 0, netlink_tc_own_get(&left, ZEBRA_TC_MISS_OUT, at, room));

	plan->protocol = htons(MISS_PROTOCOL);
	frame_make(plan->to_unknown, miss_mac_unknown);
	frame_make(plan->to_known, miss_mac_known);
	return !m.failed;
}

/* false: errno says why. */
static bool miss_fork(void)
{
	static struct zebra_tc_miss_plan plan;
	struct sigaction keep = { .sa_handler = SIG_DFL };
	struct rlimit files;
	sigset_t all, before;
	int ends[2], error;
	pid_t pid;

	if (!zebra_tc_miss_plan_make(&plan)) {
		errno = ENOBUFS;
		return false;
	}
	if (pipe2(ends, O_CLOEXEC | O_NONBLOCK))
		return false;
	plan.answer = ends[1];
	plan.parent = getpid();
	plan.close_below = getrlimit(RLIMIT_NOFILE, &files) ? 1024 : MIN(files.rlim_cur, 65536U);

	/*
	 * A child that has ended keeps its number until miss_taken() has it. Not so with
	 * SIGCHLD ignored, which a process has from the one that started it: the kernel
	 * takes the child then, and probe.pid could be another process.
	 */
	sigemptyset(&keep.sa_mask);
	sigaction(SIGCHLD, &keep, NULL);

	/* no handler of zebra's runs in the child, which takes them out first */
	sigfillset(&all);
	pthread_sigmask(SIG_SETMASK, &all, &before);
	pid = fork();
	if (!pid)
		zebra_tc_miss_child(&plan);
	error = errno;
	pthread_sigmask(SIG_SETMASK, &before, NULL);
	close(ends[1]);
	if (pid < 0) {
		close(ends[0]);
		errno = error;
		return false;
	}
	probe.pid = pid;
	probe.answer = ends[0];
	return true;
}

static void miss_start(struct event *event)
{
	/* the last one is still to be taken, and that starts this one */
	if (probe.pid)
		return;
	if (!miss_fork()) {
		zlog_warn("the test for frames that are flooded was not started: %s",
			  safe_strerror(errno));
		miss_ended(ZEBRA_TC_MISS_SAID_NOT_STARTED);
		return;
	}
	event_add_read(zrouter.master, miss_answer_read, NULL, probe.answer, &probe.t_answer);
	event_add_timer_msec(zrouter.master, miss_answer_late, NULL, MISS_WAIT_MSEC, &probe.t_late);
}

static void miss_start_soon(void)
{
	event_add_event(zrouter.master, miss_start, NULL, 0, &probe.t_start);
}

/* ---- what the rest of zebra asks ---- */

void zebra_tc_miss_probe_init(void (*answered)(void))
{
	probe.answered = answered;
}

void zebra_tc_miss_probe_stop(void)
{
	event_cancel(&probe.t_start);
	event_cancel(&probe.t_answer);
	event_cancel(&probe.t_late);
	event_cancel(&probe.t_reap);
	if (probe.answer >= 0)
		close(probe.answer);
	probe.answer = -1;
	probe.answered = NULL;
	miss_kill();
	/* what is not gone yet goes to init with zebra's end */
	if (probe.pid)
		miss_taken();
}

void zebra_tc_miss_probe_segment(const char *esi)
{
	const struct zebra_tc_miss_event came = { .kind = ZEBRA_TC_MISS_SEGMENT };
	unsigned int todo = zebra_tc_miss_step(&probe.miss, &came);

	if (CHECK_FLAG(todo, ZEBRA_TC_MISS_DO_TEST))
		miss_start_soon();
	if (CHECK_FLAG(todo, ZEBRA_TC_MISS_DO_LOG))
		miss_log(esi);
}

void zebra_tc_miss_probe_pass(unsigned int count, bool left)
{
	const struct zebra_tc_miss_event pass = { .kind = ZEBRA_TC_MISS_PASS, .left = left };

	if (count == probe.count)
		zebra_tc_miss_step(&probe.miss, &pass);
}

unsigned int zebra_tc_miss_probe_count(void)
{
	return probe.count;
}

const struct zebra_tc_miss *zebra_tc_miss_probe_state(void)
{
	return &probe.miss;
}

void zebra_tc_miss_probe_show(struct vty *vty, struct json_object *json, const char *indent)
{
	const struct zebra_tc_miss *miss = &probe.miss;
	const bool alarm = zebra_tc_miss_alarm(miss->state);
	struct json_object *filter;
	char reason[256];

	zebra_tc_miss_reason(miss, reason, sizeof(reason));
	if (!json) {
		vty_out(vty, "%sUnknown unicast filter: %s%s (%s)%s\n", indent,
			alarm ? "ALARM, " : "", zebra_tc_miss_state2str(miss->state), reason,
			alarm && !miss->settled ? ", a filter of an earlier zebra is still there"
						: "");
		return;
	}
	filter = json_object_new_object();
	json_object_string_add(filter, "state", zebra_tc_miss_state2str(miss->state));
	json_object_string_add(filter, "checkedBy", zebra_tc_miss_by2str(miss->by));
	json_object_string_add(filter, "reason", reason);
	json_object_boolean_add(filter, "alarm", alarm);
	json_object_boolean_add(filter, "settled", miss->settled);
	json_object_object_add(json, "unknownUnicastFilter", filter);
}
