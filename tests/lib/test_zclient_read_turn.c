// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2027 Robin Christ for partimus GmbH
 */

/*
 * How much of what zebra sent a client takes in one turn of its event loop,
 * and what ends a turn.
 *
 * The program is zebra on the other side of the socket. It sends a batch of
 * numbered messages, lets the client have one read event and counts what reached
 * the daemon's handler. At the first, at a middle and at the last message of the
 * batch the handler does what a daemon's may: it ends the session, resets it,
 * connects again at once, frees the client, writes to a zebra that is gone, or
 * ends another session of the daemon. And the batch itself goes wrong there: a
 * message of which a part is missing, one longer than the client's buffer, one
 * with a length that can not be, a zebra that closes.
 *
 * The clock stands still but for what a handler takes of it, clock_gettime() is
 * replaced here.
 */

#include <zebra.h>

#include <signal.h>
#include <sys/socket.h>
#include <sys/un.h>

#include "lib/frrevent.h"
#include "lib/log.h"
#include "lib/printfrr.h"
#include "lib/stream.h"
#include "lib/vrf.h"
#include "lib/zclient.h"

#define BATCH 7

static bool all_ok = true;

static void result(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	fflush(stdout);
	if (!ok)
		all_ok = false;
}

static void die(const char *what)
{
	printf("%s: %s\n", what, safe_strerror(errno));
	exit(1);
}

static struct timespec now = { .tv_sec = 1000 };

int clock_gettime(clockid_t clock, struct timespec *ts)
{
	*ts = now;
	return 0;
}

static void time_passes(long usecs)
{
	now.tv_nsec += usecs * 1000;
	now.tv_sec += now.tv_nsec / 1000000000;
	now.tv_nsec %= 1000000000;
}

/* What the handler does at the message with the number act.at. */
enum act_kind {
	ACT_NONE,
	ACT_TAKES_LONG,
	ACT_STOP,
	ACT_RESET,
	ACT_CONNECT,
	ACT_FREE,
	ACT_WRITE_FAILS,
	ACT_STOP_OTHER,
};

static struct {
	enum act_kind kind;
	uint32_t at;
} act;

static struct event_loop *master;
static struct zclient *client, *other;
static int listener;
static int peer = -1, other_peer = -1;

static uint32_t handled, other_handled;
static bool in_order;

static int accept_client(void)
{
	int fd = accept(listener, NULL, NULL);

	if (fd < 0)
		die("accept");
	return fd;
}

static void connect_client(struct zclient *zclient)
{
	event_cancel(&zclient->t_connect);
	if (zclient_start(zclient) != 0)
		die("zclient_start");
}

static void do_act(void)
{
	switch (act.kind) {
	case ACT_NONE:
		break;
	case ACT_TAKES_LONG:
		time_passes(EVENT_YIELD_TIME_SLOT + 1);
		break;
	case ACT_STOP:
		zclient_stop(client);
		break;
	case ACT_RESET:
		zclient_reset(client);
		break;
	case ACT_CONNECT:
		zclient_stop(client);
		connect_client(client);
		break;
	case ACT_FREE:
		zclient_stop(client);
		zclient_free(client);
		client = NULL;
		break;
	case ACT_WRITE_FAILS:
		close(peer);
		peer = -1;
		stream_reset(client->obuf);
		zclient_create_header(client->obuf, ZEBRA_ROUTER_ID_ADD, VRF_DEFAULT);
		stream_putw_at(client->obuf, 0, stream_get_endp(client->obuf));
		if (zclient_send_message(client) != ZCLIENT_SEND_FAILURE)
			die("a write to nobody did not fail");
		break;
	case ACT_STOP_OTHER:
		zclient_stop(other);
		break;
	}
}

static int handle_message(ZAPI_CALLBACK_ARGS)
{
	uint32_t number = stream_getl(zclient->ibuf);

	if (zclient == other) {
		other_handled++;
		return 0;
	}
	if (number != handled)
		in_order = false;
	handled++;
	if (number == act.at)
		do_act();
	return 0;
}

static zclient_handler *const handlers[] = {
	[ZEBRA_ROUTER_ID_UPDATE] = handle_message,
};

static struct zclient *make_client(int *fd)
{
	struct zclient *zclient = zclient_new(master, &zclient_options_auxiliary, handlers,
					      array_size(handlers));

	zclient_init(zclient, ZEBRA_ROUTE_BGP, 0, NULL);
	connect_client(zclient);
	*fd = accept_client();
	return zclient;
}

static void session_start(enum act_kind kind, uint32_t at)
{
	act.kind = kind;
	act.at = at;
	handled = 0;
	other_handled = 0;
	in_order = true;
	client = make_client(&peer);
}

static void client_ends(struct zclient **zclient, int *fd)
{
	if (*zclient) {
		zclient_stop(*zclient);
		zclient_free(*zclient);
		*zclient = NULL;
	}
	if (*fd >= 0)
		close(*fd);
	*fd = -1;
}

static void session_end(void)
{
	client_ends(&client, &peer);
	client_ends(&other, &other_peer);
}

static void send_bytes(int fd, const uint8_t *data, size_t size)
{
	if (write(fd, data, size) != (ssize_t)size)
		die("write");
}

/* A message of size bytes, or as long as it has to be. */
static struct stream *message(uint32_t number, size_t size)
{
	struct stream *s = stream_new(MAX(size, (size_t)ZEBRA_SMALL_PACKET_SIZE));

	zclient_create_header(s, ZEBRA_ROUTER_ID_UPDATE, VRF_DEFAULT);
	stream_putl(s, number);
	while (stream_get_endp(s) < size)
		stream_putc(s, 0);
	stream_putw_at(s, 0, stream_get_endp(s));
	return s;
}

static void send_message(int fd, uint32_t number, size_t size)
{
	struct stream *s = message(number, size);

	send_bytes(fd, STREAM_DATA(s), stream_get_endp(s));
	stream_free(s);
}

static void send_messages(int fd, uint32_t first, uint32_t n)
{
	for (uint32_t i = first; i < first + n; i++)
		send_message(fd, i, 0);
}

static void event_runs(void)
{
	struct event ev;

	if (!event_fetch(master, &ev))
		die("no event");
	event_call(&ev);
}

static struct event *t_probe;

static void probe(struct event *event)
{
}

/* Nobody reads from a session that is over: the loop has nothing but the probe. */
static bool nothing_is_due(void)
{
	struct event ev;

	event_add_event(master, probe, NULL, 0, &t_probe);
	if (!event_fetch(master, &ev))
		die("no event");
	event_call(&ev);
	return ev.func == probe;
}

/* The client has a session, listens once, and takes what comes in order. */
static bool goes_on(void)
{
	const uint32_t before = handled;

	send_messages(peer, handled, 3);
	event_runs();
	if (handled != before + 3 || !in_order)
		return false;
	/* a second read event of the same socket would still be there */
	event_cancel(&client->t_read);
	send_messages(peer, handled, 1);
	return nothing_is_due() && handled == before + 3;
}

/* first, middle, last */
static const uint32_t places[] = { 0, BATCH / 2, BATCH - 1 };

static bool what_waits_is_taken(void)
{
	bool ok;

	session_start(ACT_NONE, 0);
	send_messages(peer, 0, BATCH);
	event_runs();
	ok = handled == BATCH && in_order && goes_on();
	session_end();
	return ok;
}

static bool at_place(uint32_t at, enum act_kind kind)
{
	bool ok;

	session_start(kind, at);
	if (kind == ACT_STOP_OTHER) {
		other = make_client(&other_peer);
		send_messages(other_peer, 0, BATCH);
	}
	send_messages(peer, 0, BATCH);
	while (handled == 0)
		event_runs();
	ok = in_order && handled == (kind == ACT_STOP_OTHER ? BATCH : at + 1);
	if (!ok) {
		session_end();
		return false;
	}

	switch (kind) {
	case ACT_NONE:
		break;
	case ACT_TAKES_LONG:
		/* the rest in the next turn, which has its own time */
		if (at + 1 < BATCH)
			event_runs();
		ok = handled == BATCH && goes_on();
		break;
	case ACT_STOP:
		ok = client->sock < 0 && !client->t_read && !client->t_connect && nothing_is_due();
		break;
	case ACT_RESET:
	case ACT_WRITE_FAILS:
		ok = client->sock < 0 && !client->t_read && client->t_connect;
		connect_client(client);
		if (peer >= 0)
			close(peer);
		peer = accept_client();
		ok = ok && goes_on();
		break;
	case ACT_CONNECT:
		close(peer);
		peer = accept_client();
		ok = client->sock >= 0 && goes_on();
		break;
	case ACT_FREE:
		ok = nothing_is_due();
		break;
	case ACT_STOP_OTHER:
		/* whichever had its turn first, the other one takes no more */
		ok = (other_handled == 0 || other_handled == BATCH) && !other->t_read && goes_on();
		break;
	}
	session_end();
	return ok;
}

static bool at_each_place(enum act_kind kind)
{
	bool ok = true;

	for (size_t i = 0; i < array_size(places); i++)
		ok = at_place(places[i], kind) && ok;
	return ok;
}

static bool a_part_waits(void)
{
	bool ok = true;

	for (size_t i = 0; i < array_size(places); i++) {
		const uint32_t n = places[i];
		struct stream *s = message(n, 0);

		/* cut in the header, behind it, and in the body */
		for (size_t cut = 1; cut < stream_get_endp(s); cut++) {
			session_start(ACT_NONE, 0);
			send_messages(peer, 0, n);
			send_bytes(peer, STREAM_DATA(s), cut);
			event_runs();
			ok = ok && handled == n;
			send_bytes(peer, STREAM_DATA(s) + cut, stream_get_endp(s) - cut);
			send_messages(peer, n + 1, 2);
			event_runs();
			ok = ok && handled == n + 3 && goes_on();
			session_end();
		}
		stream_free(s);
	}
	return ok;
}

static bool a_long_one_is_taken(void)
{
	bool ok = true;

	for (size_t i = 0; i < array_size(places); i++) {
		session_start(ACT_NONE, 0);
		for (uint32_t n = 0; n < BATCH; n++)
			send_message(peer, n, n == places[i] ? 3 * ZEBRA_MAX_PACKET_SIZ : 0);
		event_runs();
		ok = ok && handled == BATCH && goes_on();
		session_end();
	}
	return ok;
}

static bool a_wrong_length_ends_the_session(void)
{
	bool ok = true;

	for (size_t i = 0; i < array_size(places); i++) {
		struct stream *s = message(places[i], 0);

		session_start(ACT_NONE, 0);
		send_messages(peer, 0, places[i]);
		stream_putw_at(s, 0, ZEBRA_HEADER_SIZE - 1);
		send_bytes(peer, STREAM_DATA(s), stream_get_endp(s));
		send_messages(peer, places[i] + 1, BATCH - 1 - places[i]);
		event_runs();
		ok = ok && handled == places[i] && client->sock < 0 && !client->t_read &&
		     client->t_connect;
		stream_free(s);
		session_end();
	}
	return ok;
}

static bool zebra_closes(void)
{
	struct stream *s = message(0, 0);
	bool ok = true;

	for (size_t i = 0; i < array_size(places); i++) {
		/* behind a whole message and behind a part of one */
		for (int part = 0; part < 2; part++) {
			session_start(ACT_NONE, 0);
			send_messages(peer, 0, places[i]);
			if (part)
				send_bytes(peer, STREAM_DATA(s), stream_get_endp(s) - 1);
			close(peer);
			peer = -1;
			event_runs();
			/* the end can be read behind the part in a turn of its own */
			if (client->sock >= 0)
				event_runs();
			ok = ok && handled == places[i] && in_order && client->sock < 0 &&
			     !client->t_read && client->t_connect;
			session_end();
		}
	}
	stream_free(s);
	return ok;
}

int main(int argc, char **argv)
{
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	char dir[] = "/tmp/test_zclient_read_turn.XXXXXX";

	signal(SIGPIPE, SIG_IGN);
	if (!mkdtemp(dir))
		die("mkdtemp");
	snprintfrr(addr.sun_path, sizeof(addr.sun_path), "%s/zserv.api", dir);
	listener = socket(AF_UNIX, SOCK_STREAM, 0);
	if (listener < 0 || bind(listener, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
	    listen(listener, 2) != 0)
		die("listen");
	memcpy(&zclient_addr, &addr, sizeof(addr));
	zclient_addr_len = sizeof(addr);

	master = event_master_create(NULL);
	vrf_init(NULL, NULL, NULL, NULL);

	result("all that waits is taken in one turn", what_waits_is_taken());
	result("a turn that has used its time ends behind the message",
	       at_each_place(ACT_TAKES_LONG));
	result("a handler stops the client", at_each_place(ACT_STOP));
	result("a handler resets the client", at_each_place(ACT_RESET));
	result("a handler connects the client again", at_each_place(ACT_CONNECT));
	result("a handler frees the client", at_each_place(ACT_FREE));
	result("a write of a handler fails", at_each_place(ACT_WRITE_FAILS));
	result("a handler stops another client", at_each_place(ACT_STOP_OTHER));
	result("a message that came in part waits for its rest alone", a_part_waits());
	result("a message longer than the buffer is taken", a_long_one_is_taken());
	result("a length that can not be ends the session", a_wrong_length_ends_the_session());
	result("what zebra sent before it closed is taken", zebra_closes());

	close(listener);
	unlink(addr.sun_path);
	rmdir(dir);
	vrf_terminate();
	event_master_free(master);
	return all_ok ? 0 : 1;
}
