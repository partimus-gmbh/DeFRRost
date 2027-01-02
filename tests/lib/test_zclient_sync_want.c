// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2027 Robin Christ for partimus GmbH
 */

/*
 * The label manager session of a daemon that connects when a label is wanted
 * (zclient_share_fate_wanted()), and its one fate with the ordinary session.
 *
 * The program is the daemon, a thread of it is zebra. Every row of four steps is
 * walked: the ordinary session is asked to connect, a label is wanted, the one or the
 * other session ends, each while zebra answers, while it ends a session that
 * connects to the label manager, and while it is not there.
 *
 * Then a label range is asked for, and zebra gives it, does not give it, or answers
 * what can not be read: that one is no refusal, it ends the sessions.
 */

#include <zebra.h>

#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <sys/socket.h>
#include <sys/un.h>

#include "lib/frrevent.h"
#include "lib/label_hold.h"
#include "lib/log.h"
#include "lib/network.h"
#include "lib/printfrr.h"
#include "lib/stream.h"
#include "lib/zclient.h"

#define ROW    4
#define PEERS  8
#define HEADER ZEBRA_HEADER_SIZE

enum zebra_is { ZEBRA_ANSWERS, ZEBRA_ENDS_IT, ZEBRA_AWAY, ZEBRA_IS };
enum step { STEP_CONNECT, STEP_WANT, STEP_END, STEP_SYNC_ENDS, STEPS };

static const char *const zebra_names[] = { "answers", "ends it", "is away" };
static const char *const step_names[] = { "connect", "want", "end", "sync ends" };

static struct event_loop *master;
static struct zclient *client, *sync_client;
static struct sockaddr_un here, nowhere;

static int listener;
static atomic_bool ends_it;

/* What zebra answers to the question for a label range. */
enum chunk_answer { CHUNK_GIVEN, CHUNK_REFUSED, CHUNK_SHORT, CHUNK_BACKWARDS, CHUNK_NO_OWNER };
static atomic_int chunk_answer;

/* What the daemon heard. */
static unsigned int n_connected, n_disconnected;
static const char *wrong;

static void fail(const char *what)
{
	if (!wrong)
		wrong = what;
}

/* ---- zebra ---- */

struct peer {
	int sock;
	uint8_t buf[4096];
	size_t len;
};

/* The labels 100 to 199, whole or not. */
static bool zebra_chunk(struct peer *peer, const uint8_t *msg)
{
	/* the header, protocol, instance, keep, the first label and the last one */
	static const size_t sizes[] = {
		[CHUNK_GIVEN] = HEADER + 12,   [CHUNK_REFUSED] = HEADER + 3,
		[CHUNK_SHORT] = HEADER + 9,    [CHUNK_BACKWARDS] = HEADER + 12,
		[CHUNK_NO_OWNER] = HEADER + 1,
	};
	enum chunk_answer how = atomic_load(&chunk_answer);
	uint32_t first = htonl(how == CHUNK_BACKWARDS ? 199 : 100);
	uint32_t last = htonl(how == CHUNK_BACKWARDS ? 100 : 199);
	uint16_t len = htons(sizes[how]);
	uint8_t answer[HEADER + 12];

	memcpy(answer, msg, HEADER + 4);
	memcpy(answer, &len, sizeof(len));
	memcpy(answer + HEADER + 4, &first, sizeof(first));
	memcpy(answer + HEADER + 8, &last, sizeof(last));
	return write(peer->sock, answer, sizes[how]) == (ssize_t)sizes[how];
}

/* One message of a peer. False: its session ends. */
static bool zebra_message(struct peer *peer, const uint8_t *msg)
{
	uint8_t answer[HEADER + 4];
	uint16_t len = htons(sizeof(answer));

	if ((msg[8] << 8 | msg[9]) == ZEBRA_GET_LABEL_CHUNK)
		return zebra_chunk(peer, msg);
	if ((msg[8] << 8 | msg[9]) != ZEBRA_LABEL_MANAGER_CONNECT)
		return true;
	if (atomic_load(&ends_it))
		return false;
	/* the header, protocol and instance as they came, and the result */
	memcpy(answer, msg, HEADER + 3);
	memcpy(answer, &len, sizeof(len));
	answer[HEADER + 3] = 0;
	return write(peer->sock, answer, sizeof(answer)) == sizeof(answer);
}

static bool zebra_read(struct peer *peer)
{
	ssize_t got = read(peer->sock, peer->buf + peer->len, sizeof(peer->buf) - peer->len);
	size_t at = 0, len;

	if (got <= 0)
		return false;
	peer->len += got;
	while (peer->len - at >= HEADER) {
		len = peer->buf[at] << 8 | peer->buf[at + 1];
		if (len < HEADER || len > sizeof(peer->buf))
			return false;
		if (peer->len - at < len)
			break;
		if (!zebra_message(peer, peer->buf + at))
			return false;
		at += len;
	}
	memmove(peer->buf, peer->buf + at, peer->len - at);
	peer->len -= at;
	return true;
}

static void *zebra(void *arg)
{
	static struct peer peers[PEERS];
	struct pollfd fds[PEERS + 1];
	int sock;

	for (size_t i = 0; i < PEERS; i++)
		peers[i].sock = -1;
	while (true) {
		fds[PEERS] = (struct pollfd){ .fd = listener, .events = POLLIN };
		for (size_t i = 0; i < PEERS; i++)
			fds[i] = (struct pollfd){ .fd = peers[i].sock, .events = POLLIN };
		if (poll(fds, array_size(fds), -1) < 0)
			continue;
		for (size_t i = 0; i < PEERS; i++) {
			if (peers[i].sock < 0 || !fds[i].revents || zebra_read(&peers[i]))
				continue;
			close(peers[i].sock);
			peers[i].sock = -1;
		}
		if (!fds[PEERS].revents)
			continue;
		sock = accept(listener, NULL, NULL);
		/* the end of the program */
		if (sock < 0)
			return NULL;
		for (size_t i = 0; i < PEERS; i++) {
			if (peers[i].sock >= 0)
				continue;
			peers[i].sock = sock;
			peers[i].len = 0;
			sock = -1;
			break;
		}
		assert(sock < 0);
	}
}

/* ---- the daemon ---- */

static void daemon_connected(struct zclient *zclient)
{
	n_connected++;
	if ((sync_client->sock >= 0) == sync_client->unwanted)
		fail("the daemon hears of a session, and the other one is not as it is wanted");
}

static void daemon_disconnected(struct zclient *zclient)
{
	n_disconnected++;
	if (client->sock >= 0 || sync_client->sock >= 0)
		fail("the daemon hears of an end, and a session is there");
}

static void run_over(struct event *event)
{
	*(bool *)EVENT_ARG(event) = true;
}

/* All that is ready runs, and what that queues. No timer of a reconnection does. */
static void run(void)
{
	struct event event;
	bool over;

	for (int i = 0; i < 3; i++) {
		over = false;
		event_add_timer_msec(master, run_over, &over, 0, NULL);
		while (!over && event_fetch(master, &event))
			event_call(&event);
	}
}

static void zebra_is(enum zebra_is is)
{
	atomic_store(&ends_it, is == ZEBRA_ENDS_IT);
	memcpy(&zclient_addr, is == ZEBRA_AWAY ? &nowhere : &here, sizeof(here));
}

static void daemon_starts(void)
{
	client = zclient_new(master, &zclient_options_default, NULL, 0);
	zclient_init(client, ZEBRA_ROUTE_ISIS, 0, NULL);
	client->zebra_connected = daemon_connected;
	client->zebra_disconnected = daemon_disconnected;
	sync_client = zclient_new(master, &zclient_options_sync, NULL, 0);
	sync_client->sock = -1;
	sync_client->redist_default = ZEBRA_ROUTE_ISIS;
	sync_client->session_id = 1;
	zclient_share_fate_wanted(client, sync_client);
	/* zclient_init() has it connect by an event, here a step does */
	event_cancel(&client->t_connect);
	n_connected = 0;
	n_disconnected = 0;
}

static void daemon_ends(void)
{
	zclient_stop(client);
	zclient_free(client);
	zclient_free(sync_client);
}

/* False: it can not happen here. */
static bool do_step(enum step step, enum zebra_is is)
{
	struct label_chunk_answer {
		uint32_t start, end;
	} answer;

	switch (step) {
	case STEP_CONNECT:
		if (client->sock >= 0)
			return false;
		event_cancel(&client->t_connect);
		zclient_start(client);
		break;
	case STEP_WANT:
		zclient_sync_want(sync_client);
		break;
	case STEP_END:
		if (client->sock < 0 || is != ZEBRA_ANSWERS)
			return false;
		shutdown(client->sock, SHUT_RDWR);
		break;
	case STEP_SYNC_ENDS:
		if (sync_client->sock < 0 || is != ZEBRA_ANSWERS)
			return false;
		shutdown(sync_client->sock, SHUT_RDWR);
		if (lm_get_label_chunk(sync_client, 0, 100, 1, &answer.start, &answer.end) == 0)
			fail("an answer of a session that ended");
		break;
	case STEPS:
		return false;
	}
	run();
	return true;
}

static bool row(unsigned int number, unsigned int *walked)
{
	unsigned int steps[ROW], ups = 0, ends = 0;
	bool wanted = false, up = false, expect, done = true;

	for (int i = 0; i < ROW; i++) {
		steps[i] = number % (STEPS * ZEBRA_IS);
		number /= STEPS * ZEBRA_IS;
	}

	wrong = NULL;
	daemon_starts();
	for (int i = 0; i < ROW && done && !wrong; i++) {
		enum step step = steps[i] % STEPS;
		enum zebra_is is = steps[i] / STEPS;

		zebra_is(is);
		if (!do_step(step, is)) {
			done = false;
			break;
		}

		/* what is to be there now */
		switch (step) {
		case STEP_CONNECT:
			expect = is == ZEBRA_ANSWERS || (is == ZEBRA_ENDS_IT && !wanted);
			break;
		case STEP_WANT:
			expect = up && (wanted || is == ZEBRA_ANSWERS);
			wanted = true;
			break;
		case STEP_END:
		case STEP_SYNC_ENDS:
		case STEPS:
		default:
			expect = false;
			break;
		}
		ups += !up && expect;
		ends += up && !expect;
		up = expect;

		if ((client->sock >= 0) != up)
			fail(up ? "no ordinary session" : "an ordinary session");
		if ((sync_client->sock >= 0) != (up && wanted))
			fail(up && wanted ? "no label manager session" : "a label manager session");
		if (n_connected != ups || n_disconnected != ends)
			fail("the daemon did not hear once of each begin and each end");
		if (!up && (step != STEP_WANT || ends) && !client->t_connect)
			fail("nothing connects again");
	}
	if (done)
		(*walked)++;
	if (wrong) {
		printf("  %s:\n", wrong);
		for (int i = 0; i < ROW; i++)
			printf("    %s, zebra %s\n", step_names[steps[i] % STEPS],
			       zebra_names[steps[i] / STEPS]);
	}
	daemon_ends();
	return !wrong;
}

static bool chunk_answers(void)
{
	static const struct {
		const char *name;
		enum chunk_answer how;
		enum label_answer expect;
	} cases[] = {
		{ "the range", CHUNK_GIVEN, LABEL_ANSWER_GIVEN },
		{ "no range", CHUNK_REFUSED, LABEL_ANSWER_REFUSED },
		{ "a range that is cut off", CHUNK_SHORT, LABEL_ANSWER_LOST },
		{ "a range that ends before it begins", CHUNK_BACKWARDS, LABEL_ANSWER_LOST },
		{ "no instance", CHUNK_NO_OWNER, LABEL_ANSWER_LOST },
	};
	const struct label_range range = { 100, 199 };
	enum label_answer got;
	bool ok = true, up;

	for (size_t i = 0; i < array_size(cases); i++) {
		wrong = NULL;
		zebra_is(ZEBRA_ANSWERS);
		daemon_starts();
		zclient_start(client);
		run();

		atomic_store(&chunk_answer, cases[i].how);
		got = label_range_ask(sync_client, &range);
		run();
		up = cases[i].expect != LABEL_ANSWER_LOST;
		if (got != cases[i].expect)
			fail("another answer");
		if ((client->sock >= 0) != up || (sync_client->sock >= 0) != up)
			fail(up ? "the sessions ended" : "a session goes on");
		if (n_disconnected != !up)
			fail("the daemon did not hear of the end");

		/* and the next session is asked again */
		if (!up) {
			event_cancel(&client->t_connect);
			zclient_start(client);
			run();
		}
		atomic_store(&chunk_answer, CHUNK_GIVEN);
		if (label_range_ask(sync_client, &range) != LABEL_ANSWER_GIVEN)
			fail("no range afterwards");
		if (wrong) {
			printf("  zebra answers %s: %s\n", cases[i].name, wrong);
			ok = false;
		}
		daemon_ends();
	}
	return ok;
}

int main(int argc, char **argv)
{
	char dir[] = "/tmp/test_zclient_sync_want.XXXXXX";
	unsigned int rows = 1, walked = 0;
	pthread_t thread;
	bool ok = true, answers;

	if (!mkdtemp(dir)) {
		printf("mkdtemp: %s\n", safe_strerror(errno));
		return 1;
	}
	here.sun_family = nowhere.sun_family = AF_UNIX;
	snprintfrr(here.sun_path, sizeof(here.sun_path), "%s/zserv.api", dir);
	snprintfrr(nowhere.sun_path, sizeof(nowhere.sun_path), "%s/none", dir);
	listener = socket(AF_UNIX, SOCK_STREAM, 0);
	if (listener < 0 || bind(listener, (struct sockaddr *)&here, sizeof(here)) != 0 ||
	    listen(listener, PEERS) != 0) {
		printf("listen: %s\n", safe_strerror(errno));
		return 1;
	}
	zclient_addr_len = sizeof(here);
	signal(SIGPIPE, SIG_IGN);
	master = event_master_create(NULL);
	if (pthread_create(&thread, NULL, zebra, NULL) != 0)
		return 1;

	for (int i = 0; i < ROW; i++)
		rows *= STEPS * ZEBRA_IS;
	for (unsigned int i = 0; i < rows && ok; i++)
		ok = row(i, &walked);
	printf("  %u rows\n", walked);
	printf("both sessions are there, or none, as soon as a label is wanted: %s\n",
	       ok && walked ? "OK" : "failed");
	answers = chunk_answers();
	printf("an answer that can not be read ends the sessions: %s\n", answers ? "OK" : "failed");

	shutdown(listener, SHUT_RDWR);
	pthread_join(thread, NULL);
	close(listener);
	unlink(here.sun_path);
	rmdir(dir);
	event_master_free(master);
	return ok && walked && answers ? 0 : 1;
}
