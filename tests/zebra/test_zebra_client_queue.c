// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra's clients in front of a full meta queue: how often zebra looks at
 * a client it can take nothing from, who goes on when there is room, and
 * that no message is lost or changes its place. The sessions are real ones,
 * accepted from a socket. Their pthreads are not started: the test runs
 * their event loops itself, so each order of events can be driven.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/rtnetlink.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/un.h>

#include "lib/frr_pthread.h"
#include "lib/frrevent.h"
#include "lib/hash.h"
#include "lib/libfrr.h"
#include "lib/northbound.h"
#include "lib/printfrr.h"
#include "lib/privs.h"
#include "lib/stream.h"
#include "lib/workqueue.h"
#include "lib/yang.h"
#include "lib/zclient.h"

#include "zebra/rib.h"
#include "zebra/zapi_msg.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_nb.h"
#include "zebra/zebra_pbr.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_tc.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zserv.h"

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

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

#define MSG_SIZE (ZEBRA_HEADER_SIZE + 5)
#define ROUNDS	 100
/* the messages of one peer */
#define MESSAGES_MAX 3000
/* more results than zebra lets wait beside a meta queue that runs */
#define RESULTS_MANY 2000

static struct zebra_vrf zvrf_default;

/* a daemon with a session to zebra, fd is -1 once it closed it */
struct peer {
	int fd;
	struct zserv *client;
	uint32_t sent;
	uint32_t handled;
	/* which of the messages sent queue nothing, by their number */
	bool direct[MESSAGES_MAX];
};

static struct peer peers[3];
static unsigned int npeers;

/* a message came in another order than it was sent, or after the close */
static bool disorder;

/* the peers whose messages were handled, in that order */
static char order[64];

/* The pthread of a session: the test runs its event loop. */
__typeof__(frr_pthread_run) __wrap_frr_pthread_run;
int __wrap_frr_pthread_run(struct frr_pthread *fpt, const pthread_attr_t *attr)
{
	return 0;
}

__typeof__(frr_pthread_stop) __wrap_frr_pthread_stop;
int __wrap_frr_pthread_stop(struct frr_pthread *fpt, void **result)
{
	return 0;
}

/*
 * A message puts as many items into the meta queue as it says. A's are of an
 * EVPN instance and go with A's session, those of the others go with the VRF.
 */
__typeof__(zserv_handle_commands) __wrap_zserv_handle_commands;
void __wrap_zserv_handle_commands(struct zserv *client, struct stream_fifo *fifo)
{
	struct ipaddr vtep = { .ipa_type = IPADDR_V4 };
	struct stream *msg;
	struct peer *p = NULL;
	size_t len;

	for (unsigned int i = 0; i < npeers; i++)
		if (peers[i].client == client)
			p = &peers[i];
	assert(p);

	while ((msg = stream_fifo_pop(fifo))) {
		if (stream_getl_from(msg, ZEBRA_HEADER_SIZE) != p->handled)
			disorder = true;
		p->handled++;
		len = strlen(order);
		if (len < sizeof(order) - 1)
			order[len] = 'A' + (p - peers);
		for (uint8_t n = stream_getc_from(msg, ZEBRA_HEADER_SIZE + 4); n; n--) {
			if (p == &peers[0])
				zebra_rib_queue_evpn_rem_vtep_add(VRF_DEFAULT, 1, 1, &vtep, 0,
								  client);
			else
				rib_add_gr_run(AFI_IP, VRF_DEFAULT, ZEBRA_ROUTE_SHARP, 0, 0, 0);
		}
		stream_free(msg);
	}
}

/* What the dataplane still has in front of it. */
static uint32_t dplane_queue_len;

__typeof__(dplane_get_in_queue_len) __wrap_dplane_get_in_queue_len;
uint32_t __wrap_dplane_get_in_queue_len(void)
{
	return dplane_queue_len;
}

/* where the dataplane's pthread hands back what is done */
static int (*hand_back)(struct dplane_ctx_list_head *done);

__typeof__(zebra_dplane_init) __wrap_zebra_dplane_init, __real_zebra_dplane_init;
void __wrap_zebra_dplane_init(int (*fp)(struct dplane_ctx_list_head *))
{
	hand_back = fp;
	__real_zebra_dplane_init(fp);
}

static void end_round(struct event *event)
{
	*(bool *)EVENT_ARG(event) = true;
}

/*
 * What is due on loop now runs, what that schedules waits for the next
 * round. The number of zserv_process_messages() calls among it.
 */
static unsigned int run_round(struct event_loop *loop)
{
	struct event ev;
	bool done = false;
	unsigned int calls = 0;

	event_add_event(loop, end_round, &done, 0, NULL);
	while (!done && event_fetch(loop, &ev)) {
		if (!strcmp(ev.xref->funcname, "zserv_process_messages"))
			calls++;
		event_call(&ev);
	}
	return calls;
}

/* The session is still one of zebra's. */
static bool listed(const struct peer *p)
{
	struct zserv *client;

	frr_each (zserv_client_list, &zrouter.client_list, client)
		if (client == p->client)
			return true;
	return false;
}

/* The session's pthread reads what is on the socket. */
static void run_reader(struct peer *p)
{
	/* the first round polls the socket, the second reads it */
	run_round(p->client->pthread->master);
	run_round(p->client->pthread->master);
}

/* One round of zebra's main pthread, the readers behind it. */
static unsigned int run_zebra(void)
{
	unsigned int calls = run_round(zrouter.master);

	for (unsigned int i = 0; i < npeers; i++) {
		if (listed(&peers[i]))
			run_reader(&peers[i]);
		else
			peers[i].client = NULL;
	}
	return calls;
}

/*
 * The calls until two rounds have none (a session that ends in the first
 * can let another client go on), UINT_MAX when that does not come.
 */
static unsigned int run_until_idle(void)
{
	unsigned int total = 0, quiet = 0, calls;

	for (unsigned int i = 0; i < ROUNDS; i++) {
		calls = run_zebra();
		quiet = calls ? 0 : quiet + 1;
		if (quiet == 2)
			return total;
		total += calls;
	}
	return UINT_MAX;
}

static void send_command(struct peer *p, unsigned int n, uint16_t command, uint8_t cost)
{
	struct stream *s = stream_new(MSG_SIZE);

	while (n--) {
		stream_reset(s);
		zclient_create_header(s, command, VRF_DEFAULT);
		assert(p->sent < MESSAGES_MAX);
		p->direct[p->sent] = command != ZEBRA_ROUTE_ADD;
		stream_putl(s, p->sent++);
		stream_putc(s, cost);
		stream_putw_at(s, 0, stream_get_endp(s));
		assert(write(p->fd, STREAM_DATA(s), MSG_SIZE) == MSG_SIZE);
	}
	stream_free(s);
	run_reader(p);
}

static void send_messages(struct peer *p, unsigned int n, uint8_t cost)
{
	send_command(p, n, ZEBRA_ROUTE_ADD, cost);
}

/* The messages of a command whose handler never queues anything. */
static void send_direct(struct peer *p, unsigned int n)
{
	send_command(p, n, ZEBRA_VRRP_REPORT, 0);
}

/*
 * The daemon goes. Its session's pthread sees it, unless it does not read
 * because of all the messages zebra has not taken yet.
 */
static void close_peer(struct peer *p)
{
	close(p->fd);
	p->fd = -1;
	run_reader(p);
}

/* The meta queue has room for one more: its first item is done. */
static void item_done(void)
{
	if (zebra_rib_meta_queue_size())
		zrouter.ribq->spec.workfunc(zrouter.ribq, zrouter.mq);
}

static void items_done(unsigned int n)
{
	while (n--)
		item_done();
}

static void all_done(void)
{
	while (zebra_rib_meta_queue_size())
		item_done();
}

/* The VRF goes. */
static void flush(void)
{
	meta_queue_free(zrouter.mq, &zvrf_default);
}

/* the limit of a commit, for the callback of zebra's configuration */
static uint32_t limit_configured;

__typeof__(yang_dnode_get_uint32) __wrap_yang_dnode_get_uint32;
uint32_t __wrap_yang_dnode_get_uint32(const struct lyd_node *dnode, const char *xpath_fmt, ...)
{
	return limit_configured;
}

static void set_limit(uint32_t limit)
{
	struct nb_cb_modify_args args = { .event = NB_EV_APPLY };

	limit_configured = limit;
	assert(zebra_zapi_packets_modify(&args) == NB_OK);
}

static char sockpath[64];

/* n daemons connect. A is bgpd, whose queued EVPN work goes with its session. */
static void start(unsigned int n, uint32_t limit)
{
	static const uint8_t protos[] = { ZEBRA_ROUTE_BGP, ZEBRA_ROUTE_OSPF, ZEBRA_ROUTE_ISIS };
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	struct zserv *client;

	assert(!zserv_client_list_count(&zrouter.client_list));
	set_limit(limit);
	disorder = false;
	memset(order, 0, sizeof(order));
	memset(peers, 0, sizeof(peers));
	strlcpy(addr.sun_path, sockpath, sizeof(addr.sun_path));
	for (npeers = 0; npeers < n; npeers++) {
		struct peer *p = &peers[npeers];

		p->fd = socket(AF_UNIX, SOCK_STREAM, 0);
		assert(p->fd >= 0);
		assert(!connect(p->fd, (struct sockaddr *)&addr, sizeof(addr)));
		while (zserv_client_list_count(&zrouter.client_list) == npeers)
			run_round(zrouter.master);
		frr_each (zserv_client_list, &zrouter.client_list, client)
			if (client->proto == 0)
				p->client = client;
		p->client->proto = protos[npeers];
	}
}

/* The daemons still there go, and what is queued. */
static void stop(void)
{
	for (unsigned int i = 0; i < npeers; i++)
		if (peers[i].fd >= 0)
			close_peer(&peers[i]);
	for (unsigned int i = 0; zserv_client_list_count(&zrouter.client_list); i++) {
		assert(i < ROUNDS);
		run_zebra();
		all_done();
	}
	all_done();
}

/* The queue is full and stays full: A has messages zebra cannot take. */
static void full_queue_is_not_asked_again(void)
{
	unsigned int calls = 0;

	start(2, 4);
	send_messages(&peers[0], 10, 1);
	run_until_idle();
	for (unsigned int i = 0; i < ROUNDS; i++)
		calls += run_zebra();
	check("a client in front of a full queue is not looked at again and again",
	      calls == 0 && peers[0].handled == 4 && !disorder);

	send_messages(&peers[1], 10, 1);
	run_until_idle();
	calls = 0;
	for (unsigned int i = 0; i < ROUNDS; i++)
		calls += run_zebra();
	check("neither are two clients in front of a full queue",
	      calls == 0 && peers[0].handled == 4 && peers[1].handled == 0 && !disorder);
	stop();
}

static void room_wakes_one_once(void)
{
	unsigned int calls;
	bool ok = true;

	start(2, 4);
	send_messages(&peers[0], 30, 1);
	run_until_idle();
	send_messages(&peers[1], 30, 1);
	run_until_idle();
	for (unsigned int i = 5; i <= 20; i++) {
		item_done();
		calls = run_until_idle();
		/* the call that takes the message, and one per read of more */
		ok = ok && calls <= 3 && peers[0].handled + peers[1].handled == i;
	}
	check("room for one message costs one call for it", ok && !disorder);
	stop();
}

static void waiting_clients_take_turns(void)
{
	bool ok = true;

	start(3, 4);
	for (unsigned int i = 0; i < npeers; i++) {
		send_messages(&peers[i], 40, 1);
		run_until_idle();
	}
	for (unsigned int i = 0; i < 40; i++) {
		item_done();
		run_until_idle();
	}
	for (unsigned int i = 0; i < npeers; i++)
		ok = ok && peers[i].handled >= 10;
	check("clients that wait take turns", ok && !disorder);

	/* the room of a whole batch goes round as well */
	for (unsigned int i = 0; i < 6; i++) {
		items_done(4);
		run_until_idle();
	}
	for (unsigned int i = 0; i < npeers; i++)
		ok = ok && peers[i].handled >= 18;
	check("clients that wait for a batch each take turns", ok && !disorder);
	stop();
}

/* A waits, B's first message comes when there is room again. */
static void later_client_waits_behind(void)
{
	start(2, 2);
	send_messages(&peers[0], 3, 1);
	run_until_idle();
	send_messages(&peers[1], 1, 1);
	item_done();
	run_until_idle();
	item_done();
	run_until_idle();
	check("a client that comes later does not pass one that waits",
	      !strcmp(order, "AAAB") && !disorder);
	stop();
}

/* The queue is full and stays full, A stands in line for it. */
static void direct_messages_do_not_wait(void)
{
	start(3, 4);
	send_messages(&peers[0], 10, 1);
	run_until_idle();
	send_direct(&peers[1], 3);
	run_until_idle();
	check("a message that queues nothing waits for no room and no other client",
	      !strcmp(order, "AAAABBB") && !disorder);

	/* C's second message has to wait, what comes behind it waits with it */
	send_direct(&peers[2], 1);
	send_messages(&peers[2], 1, 1);
	send_direct(&peers[2], 2);
	run_until_idle();
	check("it waits behind a message of its own client that does",
	      !strcmp(order, "AAAABBBC") && zebra_rib_meta_queue_size() == 4 && !disorder);

	/* A is the first in line, C the next */
	items_done(4);
	run_until_idle();
	check("the line stays as it is for those that need room",
	      !strcmp(order, "AAAABBBCAAAA") && !disorder);
	items_done(4);
	run_until_idle();
	check("what waited behind it comes with it, in the turn of its client",
	      !strcmp(order, "AAAABBBCAAAACCCAA") && !disorder);
	stop();
}

/* More messages wait than a turn may have, since the limit became lower. */
static void direct_turn_is_bounded(void)
{
	unsigned int calls;

	start(2, 8);
	send_direct(&peers[0], 8);
	send_direct(&peers[1], 3);
	set_limit(2);
	calls = run_until_idle();
	check("a client takes turns with others when it queues nothing",
	      !strcmp(order, "AABBAABAAAA") && calls <= ROUNDS / 4 && !disorder);
	stop();
}

/* All room is there again, no item is left whose end could wake anybody. */
static void flush_wakes(void)
{
	start(2, 4);
	send_messages(&peers[1], 6, 1);
	run_until_idle();
	send_messages(&peers[0], 2, 1);
	run_until_idle();
	flush();
	check("a flush of the queue lets the waiting clients go on",
	      run_until_idle() != UINT_MAX && peers[1].handled == 6 && peers[0].handled == 2 &&
		      !disorder);
	stop();
}

static void close_of_others(void)
{
	bool ok;

	/* what fills the queue is A's, and goes with A */
	start(2, 4);
	send_messages(&peers[0], 4, 1);
	run_until_idle();
	send_messages(&peers[1], 3, 1);
	run_until_idle();
	close_peer(&peers[0]);
	run_until_idle();
	check("the end of a session that filled the queue lets the next client go on",
	      peers[0].handled == 4 && peers[1].handled == 3 && !disorder);
	stop();

	/* the queue holds C's items, A and B wait. A is the one woken, and goes. */
	start(3, 4);
	send_messages(&peers[2], 4, 1);
	run_until_idle();
	send_messages(&peers[0], 3, 1);
	run_until_idle();
	send_messages(&peers[1], 1, 1);
	run_until_idle();
	close_peer(&peers[0]);
	item_done();
	run_until_idle();
	ok = peers[1].handled == 1;
	check("a client that goes when it is its turn leaves it to the next", ok && !disorder);
	stop();

	/* one in the middle goes, the queue still full */
	start(3, 4);
	send_messages(&peers[2], 5, 1);
	run_until_idle();
	send_messages(&peers[0], 3, 1);
	run_until_idle();
	send_messages(&peers[1], 1, 1);
	run_until_idle();
	close_peer(&peers[0]);
	run_until_idle();
	items_done(2);
	run_until_idle();
	check("the others keep their place when a waiting client goes",
	      !strcmp(order, "CCCCCB") && !disorder);
	stop();
}

static void messages_without_work(void)
{
	start(2, 4);
	send_messages(&peers[1], 4, 1);
	run_until_idle();
	send_messages(&peers[0], 20, 0);
	send_messages(&peers[1], 20, 0);
	run_until_idle();
	item_done();
	check("messages that queue nothing all go on with the first room",
	      run_until_idle() != UINT_MAX && peers[0].handled == 20 && peers[1].handled == 24 &&
		      !disorder);
	stop();
}

static void limit_is_raised(void)
{
	start(2, 2);
	send_messages(&peers[0], 6, 1);
	run_until_idle();
	send_messages(&peers[1], 3, 1);
	run_until_idle();
	set_limit(4);
	run_until_idle();
	check("a higher limit lets the first client go on at once",
	      !strcmp(order, "AAAA") && !disorder);
	set_limit(1);
	set_limit(20);
	run_until_idle();
	check("a limit above all that waits lets every client go on",
	      peers[0].handled == 6 && peers[1].handled == 3 && !disorder);
	stop();
}

static void run_queue_once(void)
{
	struct event ev;
	bool ran = false;

	while (!ran && event_fetch(zrouter.master, &ev)) {
		ran = !strcmp(ev.xref->funcname, "work_queue_run");
		event_call(&ev);
	}
}

/* Whether the queue runs though a result comes while zebra looks at the one before. */
static bool queue_runs_between_results(struct dplane_ctx_list_head *done)
{
	struct event ev;

	for (unsigned int i = 0; i < ROUNDS && event_fetch(zrouter.master, &ev); i++) {
		if (!strcmp(ev.xref->funcname, "work_queue_run")) {
			event_call(&ev);
			return true;
		}
		if (!strcmp(ev.xref->funcname, "rib_process_dplane_results"))
			hand_back(done);
		event_call(&ev);
	}
	return false;
}

/*
 * The meta queue stops in front of a full dataplane. It goes on when the
 * dataplane hands back what is done, the timer of the queue is far away.
 */
static void dataplane_makes_room(void)
{
	unsigned int retry = zrouter.ribq->spec.retry, hold = zrouter.ribq->spec.hold;
	struct dplane_ctx_list_head done;

	dplane_ctx_q_init(&done);
	zrouter.ribq->spec.retry = 600000;
	zrouter.ribq->spec.hold = 0;
	start(1, 4);
	send_messages(&peers[0], 10, 1);
	run_until_idle();

	dplane_queue_len = UINT32_MAX;
	work_queue_unplug(zrouter.ribq);
	run_queue_once();
	hand_back(&done);
	run_until_idle();
	check("the queue waits while the dataplane is full",
	      zebra_rib_meta_queue_size() == 4 && peers[0].handled == 4);

	dplane_queue_len = 0;
	hand_back(&done);
	for (unsigned int i = 0; i < ROUNDS; i++)
		run_zebra();
	check("the queue goes on when the dataplane hands back work",
	      zebra_rib_meta_queue_size() == 0 && peers[0].handled == 10 && !disorder);

	/* the dataplane's next result is there each time zebra looks at one */
	send_messages(&peers[0], 4, 1);
	dplane_queue_len = UINT32_MAX;
	run_zebra();
	work_queue_plug(zrouter.ribq);
	work_queue_unplug(zrouter.ribq);
	run_queue_once();
	dplane_queue_len = 0;
	hand_back(&done);
	check("the queue gets its turn between one result of the dataplane and the next",
	      queue_runs_between_results(&done));
	for (unsigned int i = 0; i < ROUNDS; i++)
		run_zebra();

	/* a queue that is stopped by hand stays so */
	send_messages(&peers[0], 4, 1);
	dplane_queue_len = UINT32_MAX;
	run_zebra();
	work_queue_plug(zrouter.ribq);
	work_queue_unplug(zrouter.ribq);
	run_queue_once();
	work_queue_plug(zrouter.ribq);
	dplane_queue_len = 0;
	hand_back(&done);
	run_until_idle();
	check("a plugged queue stays plugged",
	      !work_queue_is_scheduled(zrouter.ribq) && zebra_rib_meta_queue_size() == 4);
	stop();
	zrouter.ribq->spec.retry = retry;
	zrouter.ribq->spec.hold = hold;
}

/* What the dataplane has done waits for the thread that the meta queue holds */
static void results_wait(void)
{
	unsigned int retry = zrouter.ribq->spec.retry, hold = zrouter.ribq->spec.hold;
	struct dplane_ctx_list_head done;
	struct zebra_dplane_ctx *ctx;

	dplane_ctx_q_init(&done);
	/* zebra takes some of them in front of the queue's turn */
	for (unsigned int i = 0; i < RESULTS_MANY; i++) {
		ctx = dplane_ctx_alloc();
		dplane_ctx_set_op(ctx, DPLANE_OP_NONE);
		dplane_ctx_enqueue_tail(&done, ctx);
	}
	zrouter.ribq->spec.retry = 600000;
	zrouter.ribq->spec.hold = 0;
	start(1, 4);
	send_messages(&peers[0], 10, 1);
	run_until_idle();

	hand_back(&done);
	work_queue_unplug(zrouter.ribq);
	run_queue_once();
	check("the queue waits while too much of the dataplane's work waits for zebra",
	      zebra_rib_dplane_results_count() > RESULTS_MANY / 2 &&
		      zebra_rib_meta_queue_size() == 4 && peers[0].handled == 4);
	for (unsigned int i = 0; i < ROUNDS; i++)
		run_zebra();
	check("the queue goes on when zebra has taken it",
	      !zebra_rib_dplane_results_count() && zebra_rib_meta_queue_size() == 0 &&
		      peers[0].handled == 10 && !disorder);
	work_queue_plug(zrouter.ribq);
	stop();
	zrouter.ribq->spec.retry = retry;
	zrouter.ribq->spec.hold = hold;
}

/*
 * Every order of up to depth of these, on n clients. After each: zebra
 * comes to rest, at rest nobody waits while there is room and no message that
 * queues nothing is the next of its client, and with the items done one by one
 * all messages of the clients still there are
 * handled, each once and in order.
 */
enum step {
	STEP_ROUND,
	STEP_DONE,
	STEP_FLUSH,
	STEP_LIMIT,
	STEP_CLIENT,
};

enum client_step {
	SEND_ONE,
	SEND_MANY,
	SEND_NO_WORK,
	SEND_DIRECT,
	CLOSE,
	CLIENT_STEPS,
};

static void run_step(unsigned int step)
{
	struct peer *p;

	switch (step) {
	case STEP_ROUND:
		run_zebra();
		return;
	case STEP_DONE:
		item_done();
		return;
	case STEP_FLUSH:
		flush();
		return;
	case STEP_LIMIT:
		set_limit(zrouter.packets_to_process == 2 ? 3 : 2);
		return;
	}
	p = &peers[(step - STEP_CLIENT) / CLIENT_STEPS];
	if (p->fd < 0)
		return;
	switch ((step - STEP_CLIENT) % CLIENT_STEPS) {
	case SEND_ONE:
		send_messages(p, 1, 1);
		return;
	case SEND_MANY:
		send_messages(p, 5, 1);
		return;
	case SEND_NO_WORK:
		send_messages(p, 1, 0);
		return;
	case SEND_DIRECT:
		send_direct(p, 1);
		return;
	case CLOSE:
		close_peer(p);
		return;
	}
}

static bool all_handled(void)
{
	for (unsigned int i = 0; i < npeers; i++)
		if (peers[i].fd >= 0 && peers[i].handled != peers[i].sent)
			return false;
	return true;
}

static bool direct_waits(void)
{
	for (unsigned int i = 0; i < npeers; i++)
		if (peers[i].fd >= 0 && peers[i].handled != peers[i].sent &&
		    peers[i].direct[peers[i].handled])
			return true;
	return false;
}

/* What is wrong at the end of an order of steps, NULL for nothing. */
static const char *settles(void)
{
	while (true) {
		if (run_until_idle() == UINT_MAX)
			return "zebra does not come to rest";
		if (disorder)
			return "a message changed its place";
		if (all_handled())
			return NULL;
		if (direct_waits())
			return "a message that queues nothing waits";
		if (zebra_rib_meta_queue_size() < zrouter.packets_to_process)
			return "a client waits while there is room";
		if (!zebra_rib_meta_queue_size())
			return "a client waits in front of an empty queue";
		item_done();
	}
}

static void every_order(const char *name, unsigned int n, unsigned int depth)
{
	unsigned int nsteps = STEP_CLIENT + n * CLIENT_STEPS;
	unsigned int steps[8], len, i;
	unsigned long orders = 0;
	const char *wrong = NULL;

	for (len = 1; len <= depth && !wrong; len++) {
		memset(steps, 0, sizeof(steps));
		do {
			start(n, 2);
			for (i = 0; i < len; i++)
				run_step(steps[i]);
			wrong = settles();
			stop();
			orders++;
			if (wrong) {
				printf("steps");
				for (i = 0; i < len; i++)
					printf(" %u", steps[i]);
				printf(": %s\n", wrong);
				break;
			}
			for (i = 0; i < len && ++steps[i] == nsteps; i++)
				steps[i] = 0;
		} while (i < len);
	}
	printf("%lu orders\n", orders);
	check(name, !wrong);
}

static unsigned int nhg_id_key(const void *arg)
{
	return 0;
}

static bool nhg_id_equal(const void *a, const void *b)
{
	return a == b;
}

int main(int argc, char **argv)
{
	char dir[] = "/tmp/zebra-client-queue-XXXXXX";
	struct vrf *def;

	/* an event loop has room for every file descriptor there may be */
	struct rlimit files = { .rlim_cur = 128, .rlim_max = 128 };

	setrlimit(RLIMIT_NOFILE, &files);
	zlog_aux_init("NONE: ", ZLOG_DISABLED);
	zrouter.master = event_master_create("test");
	frr_pthread_init();
	zserv_client_list_init(&zrouter.client_list);
	zserv_stale_client_list_init(&zrouter.stale_client_list);
	zrouter.nhgs_id = hash_create(nhg_id_key, nhg_id_equal, "test NHGs");
	zebra_rib_init();
	zebra_pbr_init();
	zebra_tc_init();
	def = vrf_get(VRF_DEFAULT, VRF_DEFAULT_NAME);
	zvrf_default.vrf = def;
	def->info = &zvrf_default;
	zebra_vxlan_init();

	/* the test says when an item is done */
	work_queue_plug(zrouter.ribq);

	assert(mkdtemp(dir));
	snprintfrr(sockpath, sizeof(sockpath), "%s/zserv.api", dir);
	zserv_open(sockpath);
	zserv_start(sockpath);

	full_queue_is_not_asked_again();
	room_wakes_one_once();
	waiting_clients_take_turns();
	later_client_waits_behind();
	direct_messages_do_not_wait();
	direct_turn_is_bounded();
	flush_wakes();
	close_of_others();
	messages_without_work();
	limit_is_raised();
	dataplane_makes_room();
	results_wait();
	every_order("every order of four steps on two clients", 2, 4);
	every_order("every order of three steps on three clients", 3, 3);

	zserv_close();
	unlink(sockpath);
	rmdir(dir);
	printf("end.\n");
	return failed;
}
