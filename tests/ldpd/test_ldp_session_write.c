// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2027 Robin Christ for partimus GmbH
 */

/*
 * The write event of an LDP transport connection: session_write() of
 * ldpd/packet.c, run by the event loop on a TCP connection whose other end
 * takes all, takes nothing more, or has reset it. A connection belongs to a
 * neighbor or, for the notification to a peer nobody has a neighbor for, to
 * nobody. AddressSanitizer finds a connection that is used behind its end.
 * What the code calls out to has a stand-in here.
 */

#include <zebra.h>

#include <fcntl.h>
#include <signal.h>

#include "frrevent.h"

#include "ldpd/ldpd.h"
#include "ldpd/ldpe.h"
#include "ldpd/log.h"

struct event_loop *master;
struct ldpd_global global;
struct ldpd_conf *leconf;
const char *log_procname = "test";
char *pkt_ptr;

static int failed;
static unsigned int closes;

/* The buffer of a connection and its event, as in ldpd/ldpd.c. */
void evbuf_init(struct evbuf *eb, int fd, void (*handler)(struct event *), void *arg)
{
	msgbuf_init(&eb->wbuf);
	eb->wbuf.fd = fd;
	eb->handler = handler;
	eb->arg = arg;
}

void evbuf_event_add(struct evbuf *eb)
{
	if (eb->wbuf.queued)
		event_add_write(master, eb->handler, eb->arg, eb->wbuf.fd, &eb->ev);
}

void evbuf_clear(struct evbuf *eb)
{
	event_cancel(&eb->ev);
	msgbuf_clear(&eb->wbuf);
	eb->wbuf.fd = -1;
}

/* A session comes up at once, its end is what NBR_ACT_CLOSE_SESSION does. */
int nbr_fsm(struct nbr *nbr, enum nbr_event event)
{
	if (event == NBR_EVT_MATCH_ADJ) {
		nbr->state = NBR_STA_OPER;
		return 0;
	}
	assert(event == NBR_EVT_CLOSE_SESSION && nbr->state == NBR_STA_OPER);
	nbr->state = NBR_STA_PRESENT;
	closes++;
	session_close(nbr);
	return 0;
}

int ldp_sync_fsm_nbr_event(struct nbr *nbr, enum ldp_sync_event event)
{
	return 0;
}

void nbr_stop_ktimer(struct nbr *nbr)
{
}

void nbr_stop_ktimeout(struct nbr *nbr)
{
}

void nbr_stop_itimeout(struct nbr *nbr)
{
}

void accept_unpause(void)
{
}

/* The rest of the file is not run. */
#define NOT_RUN(ret, name, ...)                                                                   \
	ret name(__VA_ARGS__)                                                                     \
	{                                                                                         \
		abort();                                                                          \
	}

NOT_RUN(void, accept_pause, void)
NOT_RUN(int, nbr_pending_connect, struct nbr *nbr)
NOT_RUN(int, nbr_session_active_role, struct nbr *nbr)
NOT_RUN(struct nbr *, nbr_find_addr, int af, union ldpd_addr *addr)
NOT_RUN(struct iface *, if_lookup, struct ldpd_conf *c, ifindex_t ifindex)
NOT_RUN(struct iface_af *, iface_af_get, struct iface *iface, int af)
NOT_RUN(in_addr_t, ldp_rtr_id_get, struct ldpd_conf *xconf)
NOT_RUN(int, sock_set_ipv4_mcast, struct iface *iface)
NOT_RUN(int, sock_set_ipv6_mcast, struct iface *iface)
NOT_RUN(void, sock_set_nonblock, int fd)
NOT_RUN(void, send_notification, struct tcp_conn *tcp, uint32_t status, uint32_t id, uint16_t type)
NOT_RUN(void, recv_hello, struct in_addr lsr_id, struct ldp_msg *msg, int af, union ldpd_addr *src,
	struct iface *iface, int multicast, char *buf, uint16_t len)
NOT_RUN(int, recv_init, struct nbr *nbr, char *buf, uint16_t len)
NOT_RUN(int, recv_keepalive, struct nbr *nbr, char *buf, uint16_t len)
NOT_RUN(int, recv_capability, struct nbr *nbr, char *buf, uint16_t len)
NOT_RUN(int, recv_address, struct nbr *nbr, char *buf, uint16_t len)
NOT_RUN(int, recv_labelmessage, struct nbr *nbr, char *buf, uint16_t len, uint16_t type)
NOT_RUN(int, recv_notification, struct nbr *nbr, char *buf, uint16_t len)

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

static void stop(struct event *event)
{
	*(bool *)EVENT_ARG(event) = true;
}

/* Run what is ready until nothing was for a moment that a timer ends. */
static void turn(void)
{
	struct event *timer = NULL, event;
	bool stopped = false;

	event_add_timer_msec(master, stop, &stopped, 20, &timer);
	while (!stopped && event_fetch(master, &event))
		event_call(&event);
}

#define MESSAGE 1000
/* messages that are more than the two ends of a connection hold */
#define MANY 1000

static void queue(struct tcp_conn *tcp, unsigned int messages)
{
	static const uint8_t octets[MESSAGE];

	while (messages--) {
		struct ibuf *buf = ibuf_open(sizeof(octets));

		assert(buf && !ibuf_add(buf, octets, sizeof(octets)));
		ibuf_close(&tcp->wbuf.wbuf, buf);
	}
	evbuf_event_add(&tcp->wbuf);
}

/* What the other end got since the last call. */
static size_t taken(int peer)
{
	static uint8_t octets[65536];
	size_t sum = 0;
	ssize_t n;

	while ((n = read(peer, octets, sizeof(octets))) > 0)
		sum += n;
	return sum;
}

/* The other end resets the connection, a write has an error from now on. */
static void reset(int peer)
{
	struct linger now = { .l_onoff = 1 };

	if (setsockopt(peer, SOL_SOCKET, SO_LINGER, &now, sizeof(now)) || close(peer))
		abort();
}

static bool is_open(int fd)
{
	return fcntl(fd, F_GETFD) != -1;
}

static struct tcp_conn *connection(struct nbr *nbr, int *peer)
{
	struct sockaddr_in sin = { .sin_family = AF_INET };
	socklen_t len = sizeof(sin);
	struct tcp_conn *tcp;
	int listener, fd, room = 16384;

	sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	listener = socket(AF_INET, SOCK_STREAM, 0);
	fd = socket(AF_INET, SOCK_STREAM, 0);
	if (listener == -1 || fd == -1 ||
	    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &room, sizeof(room)) ||
	    setsockopt(listener, SOL_SOCKET, SO_RCVBUF, &room, sizeof(room)) ||
	    bind(listener, (struct sockaddr *)&sin, len) || listen(listener, 1) ||
	    getsockname(listener, (struct sockaddr *)&sin, &len) ||
	    connect(fd, (struct sockaddr *)&sin, len) ||
	    (*peer = accept(listener, NULL, NULL)) == -1 || fcntl(fd, F_SETFL, O_NONBLOCK) ||
	    fcntl(*peer, F_SETFL, O_NONBLOCK))
		abort();
	close(listener);
	closes = 0;
	if (!nbr)
		return tcp_new(fd, NULL);

	memset(nbr, 0, sizeof(*nbr));
	nbr->state = NBR_STA_PRESENT;
	session_accept_nbr(nbr, fd);
	tcp = nbr->tcp;
	/* the read event sees the end of the other side too, the write event is to be the first */
	event_cancel(&tcp->rev);
	return tcp;
}

static void of_a_neighbor(void)
{
	struct nbr nbr;
	struct tcp_conn *tcp;
	size_t got = 0;
	int peer, fd;

	tcp = connection(&nbr, &peer);
	queue(tcp, 1);
	turn();
	check("session, all is sent", taken(peer) == MESSAGE && !closes && nbr.tcp == tcp &&
					      !tcp->wbuf.ev && !tcp->wbuf.wbuf.queued);

	queue(tcp, MANY);
	turn();
	check("session, the rest waits for room",
	      !closes && nbr.tcp == tcp && tcp->wbuf.ev && tcp->wbuf.wbuf.queued);
	for (int i = 0; i < 200 && got < MANY * MESSAGE; i++) {
		got += taken(peer);
		turn();
	}
	check("session, the rest is sent when there is room",
	      got == MANY * MESSAGE && !closes && nbr.tcp == tcp && !tcp->wbuf.ev);

	fd = tcp->fd;
	reset(peer);
	queue(tcp, 1);
	turn();
	check("session, a write error closes it",
	      closes == 1 && !nbr.tcp && nbr.state == NBR_STA_PRESENT && !is_open(fd));

	tcp = connection(&nbr, &peer);
	fd = tcp->fd;
	queue(tcp, MANY);
	turn();
	assert(tcp->wbuf.wbuf.queued);
	reset(peer);
	turn();
	check("session, a write error with more to send closes it",
	      closes == 1 && !nbr.tcp && nbr.state == NBR_STA_PRESENT && !is_open(fd));
}

static void of_nobody(void)
{
	struct tcp_conn *tcp;
	int peer, fd;

	tcp = connection(NULL, &peer);
	fd = tcp->fd;
	queue(tcp, 1);
	turn();
	check("no neighbor, closed when all is sent", taken(peer) == MESSAGE && !is_open(fd));
	close(peer);

	tcp = connection(NULL, &peer);
	fd = tcp->fd;
	queue(tcp, MANY);
	turn();
	check("no neighbor, the rest waits for room",
	      is_open(fd) && tcp->wbuf.ev && tcp->wbuf.wbuf.queued);
	reset(peer);
	turn();
	check("no neighbor, a write error closes it", !is_open(fd));
}

int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	signal(SIGPIPE, SIG_IGN);
	master = event_master_create(NULL);

	of_nobody();
	of_a_neighbor();

	event_master_free(master);
	return failed;
}
