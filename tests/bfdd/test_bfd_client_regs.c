// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The registrations bfdd holds for a client, over the client's users of one
 * session (lib/bfd.c). bfdd holds one registration per client and session,
 * however many of the client's users name the session: a registration
 * creates it or finds it, a deregistration ends it (bfdd/ptm_adapter.c).
 *
 * The program is the client's zebra and bfdd: lib writes its messages to a
 * socket, the program reads them with bfdd's decoder (bfdd/ptm_msg.c),
 * finds their session with bfdd's relation (lib/bfd_key.h) and keeps the
 * registrations as bfdd does. Two and three users and two gateways, every
 * sequence of five (two users) or four (three users) of these events after
 * all users monitor the first gateway:
 *
 * - a user monitors a gateway (its address set and installed): a
 *   registration, a change of the user's session when it monitored the
 *   other one, a change of its settings when it monitored this one;
 * - a user stops monitoring (uninstalled);
 * - a user goes (freed) and a new one takes its place;
 * - the event loop runs what lib scheduled;
 * - bfdd forgets the client and asks for its sessions again (bfdd
 *   restarts, or zebra restarts and the client connects again: both make
 *   bfdd drop the client's registrations and send it a replay).
 *
 * The users monitor single hop without interface, and again multi-hop
 * from one source, each user on an interface of its own: a multi-hop
 * registration carries no interface, so the users of a gateway are still
 * one session in bfdd.
 *
 * Whenever nothing is scheduled, bfdd holds a registration exactly for each
 * gateway some user monitors, the registration of a gateway stays the
 * same while a user that held it at the last check stays on it untouched,
 * and no deregistration arrives for a registration bfdd does not hold. At the end all users go: bfdd holds nothing. The
 * first sequence of each fault is printed.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <sys/socket.h>

#include "lib/bfd.h"
#include "lib/bfd_key.h"
#include "lib/frrevent.h"
#include "lib/network.h"
#include "lib/printfrr.h"
#include "lib/stream.h"
#include "lib/vrf.h"
#include "lib/zclient.h"

#include "bfdd/ptm_msg.h"

#define USERS_MAX 3
#define GATEWAYS  2
#define REGS_MAX  8
#define STEPS_MAX 5

static struct event_loop *loop;
static struct zclient *zc;
static int bfdd_end;

static struct in_addr gateway[GATEWAYS];
/* the users monitor multi-hop from source, each on an interface of its own */
static bool multi_hop;
static struct in_addr source;

/* bfdd's registrations of this client, each with the number it got at its start */
static struct {
	struct bfd_key key;
	unsigned int serial;
} regs[REGS_MAX];
static int nregs;
static unsigned int serials;
static const char *fault;

/*
 * the users: the gateway each monitors, -1 for none, and whether it stayed
 * on it untouched since the last check, where it was installed
 */
static struct {
	struct bfd_session_params *bsp;
	int gw;
	bool steady;
} users[USERS_MAX];
static int nusers;

/* per gateway: its registration at the last check, 0 for none */
static unsigned int was_serial[GATEWAYS];

static bool all_ok = true;

static void result(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	/* a sanitizer that ends the program at exit does not flush stdout */
	fflush(stdout);
	if (!ok)
		all_ok = false;
}

static void fail(const char *what)
{
	if (!fault)
		fault = what;
}

static void gateway_key(struct bfd_key *key, int gw)
{
	bfd_key_make(key, AF_INET, &gateway[gw], multi_hop ? &source : NULL, multi_hop, NULL,
		     VRF_DEFAULT_NAME, NULL);
}

static int reg_find(const struct bfd_key *key)
{
	for (int i = 0; i < nregs; i++)
		if (bfd_key_same(&regs[i].key, key))
			return i;
	return -1;
}

/* One message lib sent, as bfdd takes it. */
static void bfdd_take(uint16_t command, vrf_id_t vrf_id, struct stream *body)
{
	struct bfd_peer_cfg bpc;
	struct bfd_key key;
	uint32_t pid;
	int i;

	switch (command) {
	case ZEBRA_BFD_DEST_REGISTER:
	case ZEBRA_BFD_DEST_UPDATE:
	case ZEBRA_BFD_DEST_DEREGISTER:
		break;
	default:
		return;
	}
	if (ptm_msg_decode(body, &pid, &bpc) != PTM_MSG_OK) {
		fail("bfdd cannot read a message");
		return;
	}
	/* the key bfdd looks the session up with (bs_peer_find()) */
	bfd_key_make(&key, bpc.bpc_peer.sa_sin.sin_family, &bpc.bpc_peer.sa_sin.sin_addr,
		     &bpc.bpc_local.sa_sin.sin_addr, bpc.bpc_mhop, bpc.bpc_localif,
		     vrf_id_to_name(vrf_id), bpc.bfd_name);
	i = reg_find(&key);
	if (command == ZEBRA_BFD_DEST_DEREGISTER) {
		if (i < 0) {
			fail("a deregistration of a registration bfdd does not hold");
			return;
		}
		regs[i] = regs[--nregs];
		return;
	}
	if (i >= 0)
		return;
	if (nregs == REGS_MAX) {
		fail("more registrations than gateways");
		return;
	}
	regs[nregs].key = key;
	regs[nregs].serial = ++serials;
	nregs++;
}

/* Every message lib has written so far. */
static void bfdd_read(void)
{
	static uint8_t buf[65536];
	size_t have = 0, at = 0;
	ssize_t n;

	while ((n = read(bfdd_end, buf + have, sizeof(buf) - have)) > 0)
		have += n;

	while (have - at >= ZEBRA_HEADER_SIZE) {
		struct stream *s = stream_new(ZEBRA_MAX_PACKET_SIZ);
		uint16_t len, command;
		uint8_t marker, version;
		vrf_id_t vrf_id;

		stream_put(s, buf + at, MIN(have - at, (size_t)ZEBRA_MAX_PACKET_SIZ));
		len = stream_getw(s);
		marker = stream_getc(s);
		version = stream_getc(s);
		vrf_id = stream_getl(s);
		command = stream_getw(s);
		if (marker != ZEBRA_HEADER_MARKER || version != ZSERV_VERSION ||
		    len < ZEBRA_HEADER_SIZE || len > have - at) {
			fail("a message bfdd cannot frame");
			stream_free(s);
			return;
		}
		stream_set_endp(s, len);
		bfdd_take(command, vrf_id, s);
		stream_free(s);
		at += len;
	}
	if (at != have)
		fail("a message cut short");
}

static bool drained;

static void drain_end(struct event *e)
{
	drained = true;
}

/* Runs what lib scheduled: the end mark runs after everything scheduled before it. */
static void run_loop(void)
{
	struct event ev;

	drained = false;
	event_add_event(loop, drain_end, NULL, 0, NULL);
	while (!drained) {
		if (!event_fetch(loop, &ev)) {
			fail("the event loop stopped");
			return;
		}
		event_call(&ev);
	}
	bfdd_read();
}

static int wanted_count(int gw)
{
	int n = 0;

	for (int u = 0; u < nusers; u++)
		n += users[u].gw == gw;
	return n;
}

static bool steady_on(int gw)
{
	for (int u = 0; u < nusers; u++)
		if (users[u].gw == gw && users[u].steady)
			return true;
	return false;
}

/* What bfdd holds against what the users want, with nothing scheduled. */
static void check(void)
{
	struct bfd_key key;
	int i;

	for (i = 0; i < nregs; i++) {
		int g;

		for (g = 0; g < GATEWAYS; g++) {
			gateway_key(&key, g);
			if (bfd_key_same(&regs[i].key, &key) && wanted_count(g))
				break;
		}
		if (g == GATEWAYS)
			fail("bfdd holds a registration no user wants");
	}
	for (int g = 0; g < GATEWAYS; g++) {
		bool wanted = wanted_count(g) > 0;

		gateway_key(&key, g);
		i = reg_find(&key);
		if (wanted && i < 0)
			fail("a monitored gateway without a registration in bfdd");
		if (i >= 0 && steady_on(g) && regs[i].serial != was_serial[g])
			fail("a gateway a user stayed on lost its registration");
		was_serial[g] = i >= 0 ? regs[i].serial : 0;
	}
	for (int u = 0; u < nusers; u++)
		users[u].steady = users[u].gw >= 0;
}

static void user_new(int u)
{
	users[u].bsp = bfd_sess_new(NULL, NULL);
	users[u].gw = -1;
	users[u].steady = false;
}

static void monitor(int u, int gw)
{
	char ifname[IFNAMSIZ];

	if (multi_hop) {
		snprintfrr(ifname, sizeof(ifname), "eth%d", u);
		bfd_sess_set_interface(users[u].bsp, ifname);
		bfd_sess_set_hop_count(users[u].bsp, 254);
	}
	bfd_sess_set_ipv4_addrs(users[u].bsp, multi_hop ? &source : NULL, &gateway[gw]);
	bfd_sess_install(users[u].bsp);
	if (users[u].gw != gw)
		users[u].steady = false;
	users[u].gw = gw;
	/* a change of the session deregisters the old one at once */
	bfdd_read();
}

static void stop(int u)
{
	bfd_sess_uninstall(users[u].bsp);
	users[u].gw = -1;
	users[u].steady = false;
}

static void go(int u)
{
	bfd_sess_free(&users[u].bsp);
	user_new(u);
	bfdd_read();
}

static void bfdd_forgets(void)
{
	run_loop();
	nregs = 0;
	for (int u = 0; u < nusers; u++)
		users[u].steady = false;
	zclient_bfd_session_replay(ZEBRA_BFD_DEST_REPLAY, zc, 0, VRF_DEFAULT);
	run_loop();
}

/* The events of one sequence: per user monitor gateway 0, gateway 1, stop, go; then run, forget. */
static int nevents(void)
{
	return nusers * 4 + 2;
}

static void event_do(int e)
{
	if (e < nusers * 4) {
		int u = e / 4;

		switch (e % 4) {
		case 0:
			monitor(u, 0);
			break;
		case 1:
			monitor(u, 1);
			break;
		case 2:
			stop(u);
			break;
		default:
			go(u);
			break;
		}
		return;
	}
	if (e == nusers * 4)
		run_loop();
	else
		bfdd_forgets();
	check();
}

static void event_name(int e, char *buf, size_t len)
{
	static const char *const what[] = { "monitors 0", "monitors 1", "stops", "goes" };

	if (e < nusers * 4)
		snprintfrr(buf, len, "user %d %s", e / 4, what[e % 4]);
	else
		snprintfrr(buf, len, "%s", e == nusers * 4 ? "loop runs" : "bfdd forgets");
}

static void sequence_print(const int *seq, int steps)
{
	char name[32];

	printf("  after all users monitor 0:");
	for (int i = 0; i < steps; i++) {
		event_name(seq[i], name, sizeof(name));
		printf(" %s,", name);
	}
	printf(" all go: %s\n", fault);
}

/* Every sequence of steps events with n users; the first fault is printed. */
static bool space(int n, int steps)
{
	int seq[STEPS_MAX] = {};
	unsigned long count = 0;
	const char *seen[8] = {};
	bool ok = true;

	nusers = n;
	for (;;) {
		fault = NULL;
		nregs = 0;
		for (int g = 0; g < GATEWAYS; g++)
			was_serial[g] = 0;
		for (int u = 0; u < n; u++) {
			user_new(u);
			monitor(u, 0);
		}
		run_loop();
		check();
		for (int i = 0; i < steps && !fault; i++)
			event_do(seq[i]);
		run_loop();
		check();
		for (int u = 0; u < n; u++) {
			bfd_sess_free(&users[u].bsp);
			users[u].gw = -1;
		}
		bfdd_read();
		if (nregs)
			fail("bfdd holds a registration after all users went");
		count++;
		/* the first sequence of each fault */
		for (int k = 0; fault && k < (int)array_size(seen); k++) {
			if (seen[k] == fault)
				break;
			if (!seen[k]) {
				seen[k] = fault;
				ok = false;
				sequence_print(seq, steps);
				break;
			}
		}

		/* the next sequence */
		int i = steps - 1;

		while (i >= 0 && ++seq[i] == nevents())
			seq[i--] = 0;
		if (i < 0)
			break;
	}
	printf("%d users, %d events: %lu sequences\n", n, steps, count);
	return ok;
}

int main(int argc, char **argv)
{
	int sv[2];

	inet_pton(AF_INET, "10.0.1.2", &gateway[0]);
	inet_pton(AF_INET, "10.0.2.2", &gateway[1]);
	inet_pton(AF_INET, "10.0.9.1", &source);

	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
		printf("socketpair: %s\n", safe_strerror(errno));
		return 1;
	}
	bfdd_end = sv[1];
	set_nonblocking(bfdd_end);

	loop = event_master_create(NULL);
	vrf_init(NULL, NULL, NULL, NULL);
	zc = zclient_new(loop, &zclient_options_default, NULL, 0);
	zc->sock = sv[0];
	bfd_protocol_integration_init(zc, loop);
	bfdd_read();

	result("two users of one session: bfdd holds what they monitor", space(2, 5));
	result("three users of one session: bfdd holds what they monitor", space(3, 4));
	multi_hop = true;
	result("two users of one multi-hop session on two interfaces: bfdd holds what they monitor",
	       space(2, 5));
	result("three users of one multi-hop session on three interfaces: bfdd holds what they monitor",
	       space(3, 4));

	zc->sock = -1;
	zclient_free(zc);
	close(sv[0]);
	close(sv[1]);
	vrf_terminate();
	event_master_free(loop);

	return all_ok ? 0 : 1;
}
