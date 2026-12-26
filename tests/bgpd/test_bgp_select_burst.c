// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Messages of zebra's that change what is selected, through a socket and bgpd's own
 * reader, event loop and work queue: how many rounds of selection a burst costs. Each
 * message queues one entry on the instance it names and takes some time, as the end
 * of a link with its paths does. What a round gives to zebra takes time as well.
 */

#include <zebra.h>

#include <sys/un.h>

#include "frrevent.h"
#include "memory.h"
#include "monotime.h"
#include "network.h"
#include "printfrr.h"
#include "privs.h"
#include "qobj.h"
#include "stream.h"
#include "vrf.h"
#include "workqueue.h"
#include "zclient.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_zebra.h"

/* bgpd's privileges are defined in bgp_main.c, which a test program does not link */
struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

/* a message for the first instance, for the second one, and one that brings the next */
enum { FOR_D = 1, FOR_E, WITHOUT_END };

static struct bgp d, e;
static int zebra = -1;
static int failed;

/* how long the work of one message takes, and what a round is followed by */
static unsigned int message_ms, announcement_ms;
static struct event *t_announcement, *t_neighbor;

static struct {
	unsigned int sent, read, neighbor;
	/* the rounds of each, and what was not read when the first one ended */
	unsigned int rounds[2], unread;
	/* the first message was read, the first round ended */
	int64_t begin, first_round;
	/* messages that arrive during the next announcement */
	unsigned int behind;
} seen;

static int64_t now_us(void)
{
	return monotime_ns() / 1000;
}

static void says(const char *name, bool good)
{
	printf("select burst, %s: %s\n", name, good ? "OK" : "failed");
	if (!good)
		printf("  %u rounds of one instance, %u of the other, the first after %lld ms with %u of %u unread, the neighbor's turn came %u times\n",
		       seen.rounds[0], seen.rounds[1],
		       (long long)(seen.first_round - seen.begin) / 1000, seen.unread, seen.sent,
		       seen.neighbor);
	failed = failed || !good;
}

static void zebra_says(unsigned int what)
{
	struct stream *s = stream_new(ZEBRA_HEADER_SIZE);

	zclient_create_header(s, ZEBRA_ROUTER_ID_UPDATE, what);
	stream_putw_at(s, 0, stream_get_endp(s));
	if (write(zebra, STREAM_DATA(s), stream_get_endp(s)) != (ssize_t)stream_get_endp(s))
		abort();
	stream_free(s);
	seen.sent++;
}

static int bgpd_hears(ZAPI_CALLBACK_ARGS)
{
	if (!seen.read++)
		seen.begin = now_us();
	usleep(message_ms * 1000);
	bgp_add_eoiu_mark(vrf_id == FOR_E ? &e : &d);
	if (vrf_id == WITHOUT_END && !seen.rounds[0])
		zebra_says(WITHOUT_END);
	return 0;
}

static zclient_handler *const handlers[] = {
	[ZEBRA_ROUTER_ID_UPDATE] = bgpd_hears,
};

static void announcement(struct event *event)
{
	usleep(announcement_ms * 1000);
	for (; seen.behind; seen.behind--)
		zebra_says(FOR_D);
}

static void round_ends(struct work_queue *wq)
{
	if (!seen.rounds[0] && !seen.rounds[1]) {
		seen.first_round = now_us();
		seen.unread = seen.sent - seen.read;
	}
	seen.rounds[wq == e.process_queue]++;
	if (announcement_ms)
		event_add_event(master, announcement, NULL, 0, &t_announcement);
}

/* A neighbor that has something each 5 ms */
static void neighbor(struct event *event)
{
	if (!seen.rounds[0])
		seen.neighbor++;
	event_add_timer_msec(master, neighbor, NULL, 5, &t_neighbor);
}

static void instance_init(struct bgp *bgp, const char *name)
{
	memset(bgp, 0, sizeof(*bgp));
	bgp->name_pretty = (char *)name;
	bgp_process_queue_init(bgp);
	bgp->process_queue->spec.completion_func = round_ends;
	/* an entry is taken from the queue, and that is all of its work */
	SET_FLAG(bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS);
}

static bool at_rest(void)
{
	return seen.read == seen.sent && !seen.behind && work_queue_empty(d.process_queue) &&
	       work_queue_empty(e.process_queue) && !event_is_scheduled(t_announcement);
}

static void begin(unsigned int message, unsigned int announced)
{
	memset(&seen, 0, sizeof(seen));
	message_ms = message;
	announcement_ms = announced;
}

static void run(void)
{
	const int64_t start = now_us();
	struct event ev;

	event_add_timer_msec(master, neighbor, NULL, 5, &t_neighbor);
	while (!at_rest() && now_us() - start < 20 * 1000 * 1000 && event_fetch(master, &ev))
		event_call(&ev);
	event_cancel(&t_neighbor);
}

static bool connect_to_zebra(void)
{
	static const struct zclient_options options = { .auxiliary = true };
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	char dir[] = "/tmp/test_bgp_select_burst.XXXXXX";
	int listener;

	if (!mkdtemp(dir))
		return false;
	snprintfrr(addr.sun_path, sizeof(addr.sun_path), "%s/zserv.api", dir);
	listener = socket(AF_UNIX, SOCK_STREAM, 0);
	if (listener < 0 || bind(listener, (struct sockaddr *)&addr, sizeof(addr)) ||
	    listen(listener, 1))
		return false;
	memcpy(&zclient_addr, &addr, sizeof(addr));
	zclient_addr_len = sizeof(addr);

	bgp_zclient = zclient_new(master, &options, handlers, array_size(handlers));
	bgp_zclient->sock = -1;
	bgp_zclient->privs = &bgpd_privs;
	if (zclient_start(bgp_zclient))
		return false;
	zebra = accept(listener, NULL, NULL);
	close(listener);
	unlink(addr.sun_path);
	rmdir(dir);
	return zebra >= 0;
}

int main(void)
{
	unsigned long runs;
	struct event ev;
	bool good;

	/* each line out at once, also before an abort */
	setvbuf(stdout, NULL, _IOLBF, 0);
	qobj_init();
	master = event_master_create(NULL);
	bgp_master_init(master, BGP_SOCKET_SNDBUF_SIZE, list_new());
	instance_init(&d, "D");
	instance_init(&e, "E");
	if (!connect_to_zebra()) {
		printf("no connection: %s\n", safe_strerror(errno));
		return 1;
	}

	begin(0, 0);
	runs = d.process_queue->runs;
	zebra_says(FOR_D);
	run();
	says("one message is one round, and nothing waits",
	     seen.rounds[0] == 1 && d.process_queue->runs == runs + 1);

	begin(4, 0);
	for (unsigned int i = 0; i < 30; i++)
		zebra_says(FOR_D);
	run();
	says("a burst that has arrived is one round", seen.rounds[0] == 1 && !seen.unread);

	begin(4, 60);
	seen.behind = 30;
	zebra_says(FOR_D);
	run();
	says("a burst that arrived during an announcement is one round", seen.rounds[0] == 2);

	begin(4, 0);
	for (unsigned int i = 0; i < 30; i++)
		zebra_says(i & 1 ? FOR_E : FOR_D);
	run();
	says("a burst for two instances is one round of each",
	     seen.rounds[0] == 1 && seen.rounds[1] == 1);

	begin(2, 0);
	zebra_says(WITHOUT_END);
	run();
	says("zebra does not stop: the round comes with the end of the time",
	     seen.unread && seen.first_round - seen.begin >= 200 * 1000 &&
		     seen.first_round - seen.begin < 2000 * 1000);
	says("a neighbor has its turns while the selection waits", seen.neighbor >= 10);

	begin(4, 0);
	work_queue_plug(d.process_queue);
	for (unsigned int i = 0; i < 30; i++)
		zebra_says(FOR_D);
	while (seen.read < seen.sent && event_fetch(master, &ev))
		event_call(&ev);
	good = !seen.rounds[0];
	runs = d.process_queue->runs;
	work_queue_unplug(d.process_queue);
	run();
	says("a queue that is held is one round when it is let go",
	     good && seen.rounds[0] == 1 && d.process_queue->runs == runs + 1);

	begin(4, 0);
	runs = d.process_queue->runs;
	bm->terminating = true;
	for (unsigned int i = 0; i < 30; i++)
		zebra_says(FOR_D);
	while (!seen.rounds[0] && event_fetch(master, &ev))
		event_call(&ev);
	says("bgpd ends: nothing waits", d.process_queue->runs == runs + 1 && seen.unread);
	run();
	bm->terminating = false;

	begin(0, 0);
	runs = d.process_queue->runs;
	event_cancel(&bgp_zclient->t_read);
	zebra_says(FOR_D);
	bgp_add_eoiu_mark(&d);
	while (!seen.rounds[0] && event_fetch(master, &ev))
		event_call(&ev);
	says("nobody reads what zebra says: nothing waits", d.process_queue->runs == runs + 1);

	begin(0, 0);
	runs = d.process_queue->runs;
	zclient_stop(bgp_zclient);
	bgp_add_eoiu_mark(&d);
	run();
	says("no connection to zebra: nothing waits",
	     seen.rounds[0] == 1 && d.process_queue->runs == runs + 1);
	return failed;
}
