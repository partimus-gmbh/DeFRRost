// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The writer of bgpd's I/O thread (bgp_process_writes()) beside a main thread that
 * hands it a message: whatever the writer is at when bgp_writes_on() is called, the
 * message leaves without another one behind it.
 *
 * The I/O thread runs as in the daemon, a socket pair is the session. The calls with
 * which the writer schedules or cancels its event, and the one with which it asks for
 * more updates once it found the queue empty, are stand-ins: at the one that a case
 * names, the I/O thread waits until the main thread has handed over the second message.
 * A writer that never makes such a call gets the second message after the first.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <fcntl.h>
#include <poll.h>
#include <semaphore.h>

#include "frr_pthread.h"
#include "memory.h"
#include "monotime.h"
#include "network.h"
#include "privs.h"
#include "sockunion.h"
#include "stream.h"
#include "vrf.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_io.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_packet.h"
#include "tests/bgpd/test_bgp_schema.h"

/* need these to link in libbgp */
struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

/* how long a message may take to the other end, and the writer to its call */
#define SOON_MS 1000

enum writer_call {
	BEFORE_ADD,
	AFTER_ADD,
	BEFORE_CANCEL,
	AFTER_CANCEL,
	AFTER_LOOK,
};

static struct {
	struct peer_connection *_Atomic connection;
	_Atomic enum writer_call at;
	/* set by the main thread, taken by whoever comes first */
	_Atomic bool armed;
	sem_t reached, handed_over;
} stop;

/* what the I/O thread says about the socket, and what it cancels */
static struct {
	sem_t error;
	_Atomic unsigned int cancels;
	/* one more error of the I/O thread, at the time that bgp_stop() ends the writer */
	bool late;
} told;

__typeof__(event_cancel) __real_event_cancel, __wrap_event_cancel;
__typeof__(event_cancel_async) __real_event_cancel_async, __wrap_event_cancel_async;
__typeof__(_event_add_event) __real__event_add_event, __wrap__event_add_event;
__typeof__(_event_add_read_write) __real__event_add_read_write, __wrap__event_add_read_write;
__typeof__(_event_add_timer_msec) __real__event_add_timer_msec, __wrap__event_add_timer_msec;

static void writer_at(enum writer_call call, struct event **ref)
{
	struct peer_connection *connection = stop.connection;

	if (!connection ||
	    ref != (call == AFTER_LOOK ? &connection->t_generate_updgrp_packets
				       : &connection->t_write) ||
	    !pthread_equal(pthread_self(), bgp_pth_io->thread) || call != stop.at)
		return;

	/* under the lock of the queue nobody can hand over anything */
	if (pthread_mutex_trylock(&connection->io_mtx) != 0)
		return;
	pthread_mutex_unlock(&connection->io_mtx);

	if (!atomic_exchange(&stop.armed, false))
		return;
	sem_post(&stop.reached);
	sem_wait(&stop.handed_over);
}

static bool ref_of_writer(struct event **ref)
{
	struct peer_connection *connection = stop.connection;

	return connection && ref == &connection->t_write;
}

void __wrap__event_add_event(const struct xref_eventsched *xref, struct event_loop *m,
			     void (*func)(struct event *), void *arg, int val, struct event **ref)
{
	__real__event_add_event(xref, m, func, arg, val, ref);
	if (func == bgp_event && val == TCP_fatal_error &&
	    pthread_equal(pthread_self(), bgp_pth_io->thread))
		sem_post(&told.error);
}

void __wrap_event_cancel_async(struct event_loop *m, struct event **ref, void *data)
{
	if (ref_of_writer(ref) && told.late) {
		struct peer_connection *connection = stop.connection;

		BGP_EVENT_ADD(connection, TCP_fatal_error);
		told.late = false;
	}
	__real_event_cancel_async(m, ref, data);
}

void __wrap_event_cancel(struct event **ref)
{
	if (ref_of_writer(ref) && pthread_equal(pthread_self(), bgp_pth_io->thread))
		atomic_fetch_add(&told.cancels, 1);
	writer_at(BEFORE_CANCEL, ref);
	__real_event_cancel(ref);
	writer_at(AFTER_CANCEL, ref);
}

void __wrap__event_add_read_write(const struct xref_eventsched *xref, struct event_loop *m,
				  void (*func)(struct event *), void *arg, int fd,
				  struct event **ref)
{
	writer_at(BEFORE_ADD, ref);
	__real__event_add_read_write(xref, m, func, arg, fd, ref);
	writer_at(AFTER_ADD, ref);
}

void __wrap__event_add_timer_msec(const struct xref_eventsched *xref, struct event_loop *m,
				  void (*func)(struct event *), void *arg, long timer,
				  struct event **ref)
{
	writer_at(AFTER_LOOK, ref);
	__real__event_add_timer_msec(xref, m, func, arg, timer, ref);
}

static int failed;

static void result(const char *name, bool ok)
{
	printf("io writes, %s: %s\n", name, ok ? "OK" : "failed!");
	if (!ok)
		failed = 1;
}

/* The octets that reach the other end until there are `want` or `ms` have passed. */
static size_t arrived(int fd, size_t want, int ms)
{
	struct timeval start;
	uint8_t buf[4096];
	size_t got = 0;

	monotime(&start);
	while (got < want) {
		const int left = ms - monotime_since(&start, NULL) / 1000;
		struct pollfd pfd = { .fd = fd, .events = POLLIN };
		ssize_t n;

		if (left <= 0 || poll(&pfd, 1, left) <= 0)
			break;
		n = read(fd, buf, MIN(sizeof(buf), want - got));
		if (n <= 0)
			break;
		got += n;
	}
	return got;
}

static void queue_shown(struct peer_connection *connection)
{
	frr_with_mutex (&connection->io_mtx) {
		printf("  %zu in the queue, the writer is %sscheduled\n",
		       stream_fifo_count_safe(connection->obuf), connection->t_write ? "" : "not ");
	}
}

static bool soon(sem_t *sem)
{
	struct timespec until;

	clock_gettime(CLOCK_REALTIME, &until);
	until.tv_sec += SOON_MS / 1000;
	return sem_timedwait(sem, &until) == 0;
}

/* Two messages, the second one handed over at one call of the writer for the first. */
static void second_message(const char *name, struct peer_connection *connection, int far,
			   enum writer_call at)
{
	bool reached, ok;

	stop.at = at;
	stop.connection = connection;
	atomic_store(&stop.armed, true);

	bgp_keepalive_send(connection);

	reached = soon(&stop.reached);
	if (!reached && !atomic_exchange(&stop.armed, false)) {
		sem_wait(&stop.reached);
		reached = true;
	}

	bgp_keepalive_send(connection);
	if (reached)
		sem_post(&stop.handed_over);

	ok = arrived(far, 2 * BGP_MSG_KEEPALIVE_MIN_SIZE, SOON_MS) ==
	     2 * BGP_MSG_KEEPALIVE_MIN_SIZE;
	result(name, ok);
	if (ok)
		return;

	queue_shown(connection);
	bgp_keepalive_send(connection);
	printf("  with one more message %zu octets come\n",
	       arrived(far, 2 * BGP_MSG_KEEPALIVE_MIN_SIZE, SOON_MS));
}

/* A socket without room: the message stays with the writer and leaves once there is room. */
static void full_socket(const char *name, struct peer_connection *connection, int far)
{
	uint8_t filler[1024] = {};
	size_t in = 0;
	ssize_t n;

	while ((n = write(connection->fd, filler, sizeof(filler))) > 0)
		in += n;
	bgp_keepalive_send(connection);
	in += BGP_MSG_KEEPALIVE_MIN_SIZE;
	result(name, arrived(far, in, SOON_MS) == in);
}

/* The other end is gone. The writer says it for each message, and cancels nothing. */
static void dead_socket(const char *name, struct peer_connection *connection)
{
	bool said = true;

	atomic_store(&told.cancels, 0);
	for (int i = 0; i < 2; i++) {
		bgp_keepalive_send(connection);
		said = soon(&told.error) && said;
	}
	/* returns behind the writer */
	bgp_writes_off(connection);
	result(name, said && !atomic_load(&told.cancels) && !connection->t_write);
}

static void time_is_over(struct event *event)
{
	*(bool *)EVENT_ARG(event) = true;
}

/*
 * The main thread takes the errors: the first one stops the session and drops those that
 * are queued. One that comes after that and before the end of the writer is taken while the
 * session is cleared, ahead of whatever starts the next one.
 */
static void late_error(const char *name, struct peer_connection *connection)
{
	/* the states in which the main thread takes an error */
	enum bgp_fsm_status in[3] = {};
	unsigned int errors = 0;
	bool over = false, closed = false;
	struct event event, *t_over = NULL;

	told.late = true;
	event_add_timer_msec(master, time_is_over, &over, 5 * SOON_MS, &t_over);
	while (!over && connection->status != Idle && event_fetch(master, &event)) {
		if (event.func == bgp_event && EVENT_VAL(&event) == TCP_fatal_error) {
			in[MIN(errors, 2U)] = connection->status;
			closed = connection->fd == -1;
			errors++;
		}
		event_call(&event);
	}
	event_cancel(&t_over);
	result(name, connection->status == Idle && errors == 2 && in[0] == Established &&
			     in[1] == Clearing && closed && !connection->t_write);
}

int main(int argc, char **argv)
{
	static as_t asn = 100;
	struct peer_connection *connection;
	union sockunion su;
	struct bgp *bgp;
	struct peer *peer;
	int ends[2];

	setvbuf(stdout, NULL, _IONBF, 0);
	qobj_init();
	cmd_init(1);
	zlog_aux_init("NONE: ", LOG_ERR);
	master = event_master_create(NULL);
	bgp_test_schema_load();
	bgp_master_init(master, BGP_SOCKET_SNDBUF_SIZE, list_new());
	bgp_option_set(BGP_OPT_NO_LISTEN);
	vrf_init(NULL, NULL, NULL, NULL);
	frr_pthread_init();
	bgp_init();
	bgp_pthreads_run();

	if (bgp_get(&bgp, &asn, NULL, BGP_INSTANCE_TYPE_DEFAULT, NULL, ASNOTATION_PLAIN) < 0)
		return 1;

	str2sockunion("192.0.2.2", &su);
	peer = peer_create(&su, NULL, bgp, asn, AS_SPECIFIED, NULL, true, NULL,
			   CONNECTION_OUTGOING);
	assert(peer);
	connection = peer->connection;
	connection->status = Established;

	sem_init(&stop.reached, 0, 0);
	sem_init(&stop.handed_over, 0, 0);
	sem_init(&told.error, 0, 0);
	signal(SIGPIPE, SIG_IGN);
	assert(socketpair(AF_UNIX, SOCK_STREAM, 0, ends) == 0);
	set_nonblocking(ends[0]);
	connection->fd = ends[0];

	second_message("a message before the writer schedules itself", connection, ends[1],
		       BEFORE_ADD);
	second_message("a message after the writer scheduled itself", connection, ends[1],
		       AFTER_ADD);
	second_message("a message before the writer cancels itself", connection, ends[1],
		       BEFORE_CANCEL);
	second_message("a message after the writer cancelled itself", connection, ends[1],
		       AFTER_CANCEL);
	second_message("a message after the writer found the queue empty", connection, ends[1],
		       AFTER_LOOK);
	full_socket("a message for a socket without room", connection, ends[1]);

	close(ends[1]);
	dead_socket("a message for a dead socket", connection);
	late_error("an error of the socket while the session stops", connection);
	stop.connection = NULL;

	bgp_delete(bgp);
	bgp_pthreads_finish();

	return failed;
}
