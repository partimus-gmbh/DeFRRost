// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The registrations a client's library (lib/bfd.c) keeps for its users of
 * BFD sessions, read off the messages it sends to bfdd.
 *
 * The program has lib/bfd.c in itself: a sequence that comes to a place where
 * an earlier one stood, with nothing scheduled, everything the same in lib
 * and in the program and as many events to go, ends there, as the rest of it
 * ran already.
 *
 * The program is the client's zebra and bfdd: lib's zclient connects to a
 * socket of the program, the program reads lib's messages with bfdd's
 * decoder (bfdd/ptm_msg.c) and answers as zebra and bfdd would. Every
 * space below runs every sequence of five events for two users and of four
 * events for three, after all users monitored; at the end all users go.
 * The first sequence of each fault is printed. The spaces run in child
 * processes side by side.
 *
 * Counts: lib counts the installed users of one registration by its exact
 * tuple (VRF id, family, destination, source, multi-hop, the interface of
 * a single-hop registration). The program keeps bfdd's registrations by
 * the same tuple and checks, whenever nothing is scheduled: bfdd holds a
 * registration exactly for each tuple a user wants (configured, asked to
 * be installed, complete), a registration stays the same while a user that
 * held it at the last check stays on it, and no deregistration or update
 * arrives for a registration bfdd does not hold. Single-hop users without
 * interface (W), on eth0 and on eth1, and multi-hop users from source S or
 * T or from an automatic source: the source of zebra's resolution of the
 * gateway, which lib keeps in one cache entry for all such users while one
 * of them is configured (a new entry is unresolved). Events per user: install, update (other settings: profile, timers, and
 * a multi-hop user's interface and hop count, which its registration does
 * not carry), uninstall, free (a new user takes its place), tuple change
 * (the next interface or source); and the event loop runs, bfdd forgets the
 * client and asks for its sessions again (replay), shutdown (after it, lib
 * sends nothing), bfdd reports Up for every registration it holds (each
 * user that wants one is Up then); with automatic users also zebra
 * resolves the gateway through S, then through T (an answer), or not at
 * all (a loss), and lib's zclient reads that from its socket. The named
 * sequences also run users and zebra's answers in a VRF of their own.
 *
 * States: a change of a user's tuple forgets the state bfdd reported for
 * the old one (unknown until the next report) and calls the user's
 * identity callback; any other event but a report keeps the state and calls
 * no identity callback. Every report a user gets has the state it heard
 * last as its previous state, across tuple changes too: the first report
 * after one or more changes follows the state heard before the first. The
 * first reports are enumerated on their own: the state heard before, the
 * state reported, zero, one or two changes, the user installed or not when
 * bfdd reports.
 *
 * Selection: bfdd finds the session of a registration by its own relation
 * (lib/bfd_key.h), which puts users of one gateway with and without a
 * concrete field on one session. Kept apart from the counts: users that are
 * one session for bfdd, two gateways; whenever nothing is scheduled bfdd
 * holds a registration exactly for each gateway some user monitors.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>

#include "lib/bfd.h"
#include "lib/bfd_key.h"
#include "lib/frrevent.h"
#include "lib/if.h"
#include "lib/libfrr.h"
#include "lib/network.h"
#include "lib/printfrr.h"
#include "lib/stream.h"
#include "lib/vrf.h"
#include "lib/zclient.h"

/* the whole state of lib's part is read here, see struct place */
#include "lib/bfd.c"

#include "bfdd/ptm_msg.h"

#include "tests/helpers/c/fork_alone.h"

#define USERS_MAX 3
#define GATEWAYS  2
#define REGS_MAX  16
#define STEPS_MAX 5
#define FAULTS	  16

enum space_kind {
	/* bfdd's selection of a session, users that are one session */
	SELECTION,
	/* lib's count of the users of a tuple */
	COUNT,
};

/* the configuration a user of a count space monitors its gateway with */
enum shape {
	SHAPE_W,
	SHAPE_ETH0,
	SHAPE_ETH1,
	SHAPE_S,
	SHAPE_T,
	/* the source of the gateway's resolution, shared by all such users */
	SHAPE_AUTO,
};

static const char *const shape_names[] = { "W", "eth0", "eth1", "S", "T", "auto" };

/* zebra's resolution of the gateway as lib's cache entry holds it */
enum resolution {
	RESOLVED_NONE,
	RESOLVED_S,
	RESOLVED_T,
};

struct space {
	const char *name;
	enum space_kind kind;
	int users;
	int steps;
	bool multi_hop;
	enum shape shapes[USERS_MAX];
	/* the VRF of the users and of zebra's answers */
	vrf_id_t vrf_id;
};

/* what bfdd keys a count registration on: the exact tuple */
struct tuple {
	vrf_id_t vrf_id;
	int family;
	bool mhop;
	struct in_addr dst;
	struct in_addr src;
	char ifname[IFNAMSIZ];
};

/* the world of one child */
static const struct space *sp;
static struct event_loop *loop;
static struct zclient *zc;
static int zebra_end = -1;

static struct in_addr gateway[GATEWAYS];
static struct in_addr source_s, source_t;
/* the interfaces the gateway resolves through, with S and T as their addresses */
static const ifindex_t index_s = 10, index_t = 11;
/* a VRF of its own, with such interfaces of its own */
#define VRF_RED 5
static const ifindex_t index_red_s = 12, index_red_t = 13;

/* bfdd's registrations of this client, each with the number it got at its start */
static struct {
	struct bfd_key key;
	struct tuple tuple;
	unsigned int serial;
} regs[REGS_MAX];
static int nregs;
static unsigned int serials;
static bool shut_down;
/* lib's cache entry of the gateway: whether an automatic user holds one, its resolution */
static bool entry_held;
static enum resolution entry_resolution;
static unsigned int nht_answers;
static const char *fault;

/* whether a report is checked against the state the user heard last */
static bool heard_checked = true;

static struct user {
	struct bfd_session_params *bsp;
	/* selection: the gateway it monitors, -1 for none */
	int gw;
	/* count: its configuration, whether it was configured since it was made */
	enum shape shape;
	bool configured;
	/* whether its last request was an install */
	bool requested;
	/* the other settings */
	bool alt;
	/* where it stayed since the last check, the registration it held there */
	bool steady;
	unsigned int serial;
	/* the state it heard last, from a report */
	enum bfd_session_state heard;
	/* the reports it got, the last one */
	unsigned int reports;
	struct bfd_session_status last;
	/* the number of its session, counted at each new one */
	unsigned int generation;
	/* the identity callbacks it got */
	unsigned int identity_changes;
} users[USERS_MAX];

/* selection, per gateway: its registration at the last check, 0 for none */
static unsigned int was_serial[GATEWAYS];

static void fail(const char *what)
{
	if (!fault)
		fault = what;
}

/* --- the count model --- */

static bool shape_single_hop(enum shape shape)
{
	return shape <= SHAPE_ETH1;
}

static enum shape shape_next(enum shape shape)
{
	switch (shape) {
	case SHAPE_W:
		return SHAPE_ETH0;
	case SHAPE_ETH0:
		return SHAPE_ETH1;
	case SHAPE_ETH1:
		return SHAPE_W;
	case SHAPE_S:
		return SHAPE_T;
	case SHAPE_T:
		return SHAPE_AUTO;
	case SHAPE_AUTO:
		return SHAPE_S;
	}
	return shape;
}

/* The tuple lib holds for a user; false when the user was not configured. */
static bool user_tuple(int u, struct tuple *t)
{
	const struct user *us = &users[u];

	memset(t, 0, sizeof(*t));
	if (!us->configured)
		return false;
	t->vrf_id = sp->vrf_id;
	t->family = AF_INET;
	t->dst = gateway[0];
	t->mhop = !shape_single_hop(us->shape);
	switch (us->shape) {
	case SHAPE_W:
		break;
	case SHAPE_ETH0:
	case SHAPE_ETH1:
		strlcpy(t->ifname, shape_names[us->shape], sizeof(t->ifname));
		break;
	case SHAPE_S:
		t->src = source_s;
		break;
	case SHAPE_T:
		t->src = source_t;
		break;
	case SHAPE_AUTO:
		if (entry_resolution == RESOLVED_S)
			t->src = source_s;
		else if (entry_resolution == RESOLVED_T)
			t->src = source_t;
		break;
	}
	return true;
}

/* The cache entry exists while an automatic user is configured: a new one is unresolved. */
static void entry_track(void)
{
	bool held = false;

	for (int u = 0; u < sp->users; u++)
		if (users[u].configured && users[u].shape == SHAPE_AUTO)
			held = true;
	if (held && !entry_held)
		entry_resolution = RESOLVED_NONE;
	entry_held = held;
}

/* configured, asked to be installed, and complete: a multi-hop registration needs a source */
static bool user_wants(int u, struct tuple *t)
{
	return user_tuple(u, t) && users[u].requested && (!t->mhop || t->src.s_addr != INADDR_ANY);
}

static bool tuple_same(const struct tuple *a, const struct tuple *b)
{
	return a->vrf_id == b->vrf_id && a->family == b->family && a->mhop == b->mhop &&
	       a->dst.s_addr == b->dst.s_addr && a->src.s_addr == b->src.s_addr &&
	       strcmp(a->ifname, b->ifname) == 0;
}

/* --- bfdd --- */

static void gateway_key(struct bfd_key *key, int gw)
{
	bfd_key_make(key, AF_INET, &gateway[gw], sp->multi_hop ? &source_s : NULL, sp->multi_hop,
		     NULL, VRF_DEFAULT_NAME, NULL);
}

static int reg_find(const struct bfd_key *key, const struct tuple *t)
{
	for (int i = 0; i < nregs; i++) {
		if (sp->kind == SELECTION ? bfd_key_same(&regs[i].key, key)
					  : tuple_same(&regs[i].tuple, t))
			return i;
	}
	return -1;
}

/* the registrations that came since bfdd forgot */
static int registers;

/* One message lib sent, as bfdd takes it. */
static void bfdd_take(uint16_t command, vrf_id_t vrf_id, struct stream *body)
{
	struct bfd_peer_cfg bpc;
	struct bfd_key key;
	struct tuple t;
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
	if (shut_down) {
		fail("a message after shutdown");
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
	memset(&t, 0, sizeof(t));
	t.vrf_id = vrf_id;
	t.family = bpc.bpc_peer.sa_sin.sin_family;
	t.mhop = bpc.bpc_mhop;
	t.dst = bpc.bpc_peer.sa_sin.sin_addr;
	t.src = bpc.bpc_local.sa_sin.sin_addr;
	strlcpy(t.ifname, bpc.bpc_localif, sizeof(t.ifname));

	registers += command == ZEBRA_BFD_DEST_REGISTER;
	i = reg_find(&key, &t);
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
	if (command == ZEBRA_BFD_DEST_UPDATE && sp->kind == COUNT) {
		fail("an update of a registration bfdd does not hold");
		return;
	}
	if (nregs == REGS_MAX) {
		fail("more registrations than bfdd can keep");
		return;
	}
	regs[nregs].key = key;
	regs[nregs].tuple = t;
	regs[nregs].serial = ++serials;
	nregs++;
}

/* Every message lib has written so far. */
static void bfdd_read(void)
{
	static uint8_t buf[65536];
	static struct stream *s;
	size_t have = 0, at = 0;
	ssize_t n;

	if (!s)
		s = stream_new(ZEBRA_MAX_PACKET_SIZ);
	/* a read that leaves room has taken all there is */
	do {
		n = read(zebra_end, buf + have, sizeof(buf) - have);
		if (n > 0)
			have += n;
	} while (n > 0 && have == sizeof(buf));

	while (have - at >= ZEBRA_HEADER_SIZE) {
		uint16_t len, command;
		uint8_t marker, version;
		vrf_id_t vrf_id;

		stream_reset(s);
		stream_put(s, buf + at, MIN(have - at, (size_t)ZEBRA_MAX_PACKET_SIZ));
		len = stream_getw(s);
		marker = stream_getc(s);
		version = stream_getc(s);
		vrf_id = stream_getl(s);
		command = stream_getw(s);
		if (marker != ZEBRA_HEADER_MARKER || version != ZSERV_VERSION ||
		    len < ZEBRA_HEADER_SIZE || len > have - at) {
			fail("a message bfdd cannot frame");
			return;
		}
		stream_set_endp(s, len);
		bfdd_take(command, vrf_id, s);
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

/* --- the users --- */

/* lib reports a state: it follows the state the user heard last */
static void status_heard(struct bfd_session_params *bsp, const struct bfd_session_status *bss,
			 void *arg)
{
	struct user *us = arg;

	if (heard_checked && bss->previous_state != us->heard)
		fail("a report's previous state is not the state the user heard last");
	us->heard = bss->state;
	us->reports++;
	us->last = *bss;
}

/* lib tells a user its tuple changed: the state is forgotten by then */
static void identity_changed(struct bfd_session_params *bsp, void *arg)
{
	struct user *us = arg;

	if (bfd_sess_status(bsp) != BSS_UNKNOWN)
		fail("the identity callback runs before the state is forgotten");
	us->identity_changes++;
}

static void user_new(int u)
{
	struct user *us = &users[u];

	us->bsp = bfd_sess_new(status_heard, us);
	bfd_sess_set_identity_cb(us->bsp, identity_changed);
	us->heard = bfd_sess_status(us->bsp);
	us->generation++;
	us->gw = -1;
	us->configured = false;
	us->requested = false;
	us->alt = false;
	us->steady = false;
}

/* selection: a user monitors gateway gw */
static void monitor(int u, int gw)
{
	char ifname[IFNAMSIZ];

	if (sp->multi_hop) {
		snprintfrr(ifname, sizeof(ifname), "eth%d", u);
		bfd_sess_set_interface(users[u].bsp, ifname);
		bfd_sess_set_hop_count(users[u].bsp, 254);
	}
	bfd_sess_set_ipv4_addrs(users[u].bsp, sp->multi_hop ? &source_s : NULL, &gateway[gw]);
	bfd_sess_install(users[u].bsp);
	if (users[u].gw != gw)
		users[u].steady = false;
	users[u].gw = gw;
	/* a change of the session deregisters the old one at once */
	bfdd_read();
}

/* count: a user monitors the gateway with its shape and settings, as staticd configures it */
static void configure(int u)
{
	struct user *us = &users[u];
	struct bfd_session_params *bsp = us->bsp;
	bool single_hop = shape_single_hop(us->shape);
	const struct in_addr *src = NULL;
	char ifname[IFNAMSIZ];

	if (us->shape == SHAPE_S)
		src = &source_s;
	else if (us->shape == SHAPE_T)
		src = &source_t;

	bfd_sess_set_auto_source(bsp, us->shape == SHAPE_AUTO);
	bfd_sess_set_ipv4_addrs(bsp, src, &gateway[0]);
	if (single_hop)
		bfd_sess_set_interface(bsp, us->shape == SHAPE_W ? NULL : shape_names[us->shape]);
	else {
		/* not sent: a multi-hop registration carries no interface */
		snprintfrr(ifname, sizeof(ifname), "eth%d", us->alt ? u + USERS_MAX : u);
		bfd_sess_set_interface(bsp, ifname);
	}
	bfd_sess_set_profile(bsp, us->alt ? "slow" : NULL);
	bfd_sess_set_timers(bsp, us->alt ? 5 : 3, us->alt ? 600 : 300, us->alt ? 600 : 300);
	bfd_sess_set_vrf(bsp, sp->vrf_id);
	bfd_sess_set_hop_count(bsp, single_hop ? 1 : us->alt ? 253 : 254);
	bfd_sess_install(bsp);
	us->configured = true;
	us->requested = true;
	/* a change of the tuple deregisters the old one at once */
	bfdd_read();
}

/* --- checks, whenever nothing is scheduled --- */

static int wanted_count(int gw)
{
	int n = 0;

	for (int u = 0; u < sp->users; u++)
		n += users[u].gw == gw;
	return n;
}

static bool steady_on(int gw)
{
	for (int u = 0; u < sp->users; u++)
		if (users[u].gw == gw && users[u].steady)
			return true;
	return false;
}

static void check_selection(void)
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
		i = reg_find(&key, NULL);
		if (wanted && i < 0)
			fail("a monitored gateway without a registration in bfdd");
		if (i >= 0 && steady_on(g) && regs[i].serial != was_serial[g])
			fail("a gateway a user stayed on lost its registration");
		was_serial[g] = i >= 0 ? regs[i].serial : 0;
	}
	for (int u = 0; u < sp->users; u++)
		users[u].steady = users[u].gw >= 0;
}

static void check_count(void)
{
	struct tuple t;
	int i, u;

	for (i = 0; i < nregs; i++) {
		for (u = 0; u < sp->users; u++)
			if (user_wants(u, &t) && tuple_same(&t, &regs[i].tuple))
				break;
		if (u == sp->users)
			fail("bfdd holds a registration no user wants");
	}
	for (u = 0; u < sp->users; u++) {
		struct user *us = &users[u];

		if (!user_wants(u, &t)) {
			us->steady = false;
			continue;
		}
		i = reg_find(NULL, &t);
		if (i < 0) {
			fail("a wanted tuple without a registration in bfdd");
			us->steady = false;
			continue;
		}
		if (us->steady && regs[i].serial != us->serial)
			fail("a registration a user stayed on was replaced");
		us->serial = regs[i].serial;
		us->steady = true;
	}
}

static void check(void)
{
	if (shut_down)
		return;
	if (sp->kind == SELECTION)
		check_selection();
	else
		check_count();
}

/* --- events --- */

/*
 * bfdd or zebra is another one. What the users asked for just before has not gone
 * out: the events that would send it are behind the replay.
 */
static void bfdd_forgets_at_once(void)
{
	bfdd_read();
	nregs = 0;
	registers = 0;
	for (int u = 0; u < sp->users; u++)
		users[u].steady = false;
	zclient_bfd_session_replay(ZEBRA_BFD_DEST_REPLAY, zc, 0, VRF_DEFAULT);
	run_loop();
	if (registers > sp->users)
		fail("a user was registered twice");
}

static void bfdd_forgets(void)
{
	run_loop();
	bfdd_forgets_at_once();
}

/* bfdd reports a state for a registration it holds, as zebra passes it on */
static void bfdd_reports(const struct tuple *t, int state)
{
	struct stream *s = zc->ibuf;
	struct interface *ifp = NULL;

	if (t->ifname[0])
		ifp = if_lookup_by_name(t->ifname, t->vrf_id);
	stream_reset(s);
	stream_putl(s, ifp ? ifp->ifindex : 0);
	stream_putc(s, AF_INET);
	stream_put_in_addr(s, &t->dst);
	stream_putc(s, IPV4_MAX_BITLEN);
	stream_putl(s, state);
	stream_putc(s, AF_INET);
	stream_put_in_addr(s, &t->src);
	stream_putc(s, IPV4_MAX_BITLEN);
	/* no C bit, no name */
	stream_putc(s, 0);
	stream_putc(s, 0);
	zclient_bfd_session_update(ZEBRA_INTERFACE_BFD_DEST_UPDATE, zc, stream_get_endp(s),
				   t->vrf_id);
	stream_reset(s);
}

/* bfdd reports every registration it holds Up: each user that wants one is Up */
static void bfdd_reports_up(void)
{
	struct tuple t;

	run_loop();
	for (int i = 0; i < nregs; i++)
		bfdd_reports(&regs[i].tuple, BFD_STATUS_UP);
	if (shut_down)
		return;
	for (int u = 0; u < sp->users; u++)
		if (user_wants(u, &t) && reg_find(NULL, &t) >= 0 &&
		    bfd_sess_status(users[u].bsp) != BSS_UP)
			fail("a user of a registration bfdd reports Up is not Up");
}

/* lib's zclient has read one message zebra wrote: the client's NHT callback, as staticd's */
static void nht_update(struct vrf *vrf, struct prefix *match, struct zapi_route *route,
		       const struct zapi_nht_answer *answer)
{
	nht_answers++;
	bfd_nht_update(match, route);
}

/*
 * zebra resolves the gateway in vrf_id, through the interface of index
 * ifindex, or not at all (0), and lib's zclient reads it from its socket.
 */
static void zebra_resolves(vrf_id_t vrf_id, ifindex_t ifindex)
{
	struct stream *s = stream_new(ZEBRA_MAX_PACKET_SIZ);
	unsigned int seen = nht_answers;
	struct zapi_nexthop znh = {};
	struct event ev;
	size_t len;

	zclient_create_header(s, ZEBRA_NEXTHOP_UPDATE, vrf_id);
	stream_putl(s, 0);
	stream_putw(s, SAFI_UNICAST);
	/* the prefix lib asked for, the route it resolves through */
	stream_putw(s, AF_INET);
	stream_putc(s, IPV4_MAX_BITLEN);
	stream_put_in_addr(s, &gateway[0]);
	stream_putw(s, AF_INET);
	stream_putc(s, IPV4_MAX_BITLEN);
	stream_put_in_addr(s, &gateway[0]);
	zapi_nht_answer_header_encode(s, &(struct zapi_nht_answer){});
	stream_putc(s, ZEBRA_ROUTE_CONNECT);
	stream_putw(s, 0);
	stream_putc(s, 0);
	stream_putl(s, 0);
	stream_putw(s, ifindex ? 1 : 0);
	if (ifindex) {
		znh.type = NEXTHOP_TYPE_IFINDEX;
		znh.ifindex = ifindex;
		znh.vrf_id = vrf_id;
		zapi_nexthop_encode(s, &znh, 0, 0);
	}
	stream_putw_at(s, 0, stream_get_endp(s));
	len = stream_get_endp(s);
	if (write(zebra_end, STREAM_DATA(s), len) != (ssize_t)len)
		fail("zebra cannot write to lib");
	stream_free(s);
	while (!fault && nht_answers == seen) {
		if (zc->sock < 0 || !event_fetch(loop, &ev)) {
			fail("lib's zclient lost zebra");
			return;
		}
		event_call(&ev);
	}
	run_loop();
}

/* zebra resolves the gateway through the other source: S first, then T, then S again */
static void zebra_answers(void)
{
	bool to_s = entry_resolution != RESOLVED_S;

	run_loop();
	if (sp->vrf_id == VRF_RED)
		zebra_resolves(VRF_RED, to_s ? index_red_s : index_red_t);
	else
		zebra_resolves(VRF_DEFAULT, to_s ? index_s : index_t);
	if (entry_held)
		entry_resolution = to_s ? RESOLVED_S : RESOLVED_T;
}

/* zebra loses the gateway's resolution */
static void zebra_loses(void)
{
	run_loop();
	zebra_resolves(sp->vrf_id, 0);
	if (entry_held)
		entry_resolution = RESOLVED_NONE;
}

static void shutdown_begins(void)
{
	run_loop();
	bfd_protocol_integration_set_shutdown(true);
	shut_down = true;
}

struct global_event {
	const char *name;
	void (*run)(void);
};

static const struct global_event selection_events[] = {
	{ "loop runs", run_loop },
	{ "bfdd forgets", bfdd_forgets },
	{ "bfdd forgets at once", bfdd_forgets_at_once },
};

static const struct global_event count_events[] = {
	{ "loop runs", run_loop },
	{ "bfdd forgets", bfdd_forgets },
	{ "bfdd forgets at once", bfdd_forgets_at_once },
	{ "shutdown", shutdown_begins },
	{ "bfdd reports Up", bfdd_reports_up },
	/* the spaces with an automatic source only */
	{ "zebra answers", zebra_answers },
	{ "zebra loses", zebra_loses },
};

static int per_user(void)
{
	return sp->kind == SELECTION ? 4 : 5;
}

static const struct global_event *globals(int *n)
{
	if (sp->kind == SELECTION) {
		*n = array_size(selection_events);
		return selection_events;
	}
	*n = array_size(count_events);
	for (int u = 0; u < sp->users; u++)
		if (sp->shapes[u] == SHAPE_AUTO)
			return count_events;
	*n -= 2;
	return count_events;
}

static int nevents(void)
{
	int n;

	globals(&n);
	return sp->users * per_user() + n;
}

static void user_event(int u, int what)
{
	struct user *us = &users[u];

	if (sp->kind == SELECTION) {
		switch (what) {
		case 0:
		case 1:
			monitor(u, what);
			break;
		case 2:
			bfd_sess_uninstall(us->bsp);
			us->gw = -1;
			us->steady = false;
			break;
		default:
			bfd_sess_free(&us->bsp);
			user_new(u);
			bfdd_read();
			break;
		}
		return;
	}

	switch (what) {
	case 0:
		configure(u);
		break;
	case 1:
		us->alt = !us->alt;
		configure(u);
		break;
	case 2:
		bfd_sess_uninstall(us->bsp);
		us->requested = false;
		break;
	case 3:
		bfd_sess_free(&us->bsp);
		user_new(u);
		bfdd_read();
		break;
	default:
		us->shape = shape_next(us->shape);
		configure(u);
		break;
	}
}

/* the count users before an event */
struct before {
	struct tuple tuple[USERS_MAX];
	bool had[USERS_MAX];
	enum bfd_session_state state[USERS_MAX];
	unsigned int generation[USERS_MAX];
	unsigned int identity_changes[USERS_MAX];
};

static void before_take(struct before *b)
{
	for (int u = 0; u < sp->users; u++) {
		b->had[u] = user_tuple(u, &b->tuple[u]);
		b->state[u] = bfd_sess_status(users[u].bsp);
		b->generation[u] = users[u].generation;
		b->identity_changes[u] = users[u].identity_changes;
	}
}

/*
 * What an event did to each count user that stayed (was not freed): a change
 * of its tuple forgets the state bfdd reported (unknown, while the state the
 * user heard stays the previous state of its next report), calls its
 * identity callback and leaves the registration it stayed on; anything else
 * keeps the state unless bfdd reported one, and calls no identity callback.
 */
static void event_effects(const struct before *b, bool report)
{
	for (int u = 0; u < sp->users; u++) {
		struct user *us = &users[u];
		struct tuple after;
		bool has;

		if (us->generation != b->generation[u])
			continue;
		has = user_tuple(u, &after);
		if (has != b->had[u] || !tuple_same(&b->tuple[u], &after)) {
			if (bfd_sess_status(us->bsp) != BSS_UNKNOWN)
				fail("a tuple change kept the state bfdd reported");
			if (us->identity_changes == b->identity_changes[u])
				fail("a tuple change without an identity callback");
			us->steady = false;
		} else {
			if (!report && bfd_sess_status(us->bsp) != b->state[u])
				fail("the state changed without a tuple change or a report");
			if (us->identity_changes != b->identity_changes[u])
				fail("an identity callback without a tuple change");
		}
		if (!us->requested)
			us->steady = false;
	}
}

static void event_do(int e)
{
	const struct global_event *g;
	struct before b;
	bool report = false;
	int n;

	if (sp->kind == SELECTION) {
		if (e < sp->users * per_user()) {
			user_event(e / per_user(), e % per_user());
			return;
		}
		g = globals(&n);
		g[e - sp->users * per_user()].run();
		check();
		return;
	}

	before_take(&b);
	if (e < sp->users * per_user())
		user_event(e / per_user(), e % per_user());
	else {
		g = globals(&n);
		g = &g[e - sp->users * per_user()];
		report = g->run == bfdd_reports_up;
		g->run();
	}
	entry_track();
	event_effects(&b, report);
	if (e >= sp->users * per_user())
		check();
}

static void event_name(int e, char *buf, size_t len)
{
	static const char *const selection_what[] = { "monitors 0", "monitors 1", "stops", "goes" };
	static const char *const count_what[] = { "installs", "updates", "uninstalls", "goes",
						  "changes" };
	const struct global_event *g;
	int n;

	if (e < sp->users * per_user()) {
		int u = e / per_user(), what = e % per_user();

		snprintfrr(buf, len, "user %d %s", u,
			   sp->kind == SELECTION ? selection_what[what] : count_what[what]);
		return;
	}
	g = globals(&n);
	snprintfrr(buf, len, "%s", g[e - sp->users * per_user()].name);
}

static void sequence_print(const int *seq, int steps)
{
	char name[32];

	printf("  after all users monitor:");
	for (int i = 0; i < steps; i++) {
		event_name(seq[i], name, sizeof(name));
		printf(" %s,", name);
	}
	printf(" all go: %s\n", fault);
}

/* All users monitor, from a fresh start. */
static void sequence_begin(void)
{
	fault = NULL;
	nregs = 0;
	shut_down = false;
	entry_held = false;
	entry_resolution = RESOLVED_NONE;
	bfd_protocol_integration_set_shutdown(false);
	for (int g = 0; g < GATEWAYS; g++)
		was_serial[g] = 0;
	for (int u = 0; u < sp->users; u++) {
		user_new(u);
		users[u].shape = sp->shapes[u];
	}
	if (sp->kind == SELECTION) {
		for (int u = 0; u < sp->users; u++)
			monitor(u, 0);
	} else {
		struct before b;

		before_take(&b);
		for (int u = 0; u < sp->users; u++)
			configure(u);
		entry_track();
		event_effects(&b, false);
	}
	run_loop();
	check();
}

/* All users go. */
static void sequence_end(void)
{
	run_loop();
	check();
	for (int u = 0; u < sp->users; u++) {
		bfd_sess_free(&users[u].bsp);
		users[u].gw = -1;
	}
	bfdd_read();
	if (nregs && !shut_down)
		fail("bfdd holds a registration after all users went");
}

/*
 * Where a sequence stands while nothing is scheduled: all that lib keeps
 * (each user's session, the list's order, the cache entries), all that the
 * program keeps and reads again. Only two things are said in other words:
 * the number of a registration by the registration that has it, if there is
 * one, and the time of a report by whether there was one.
 */
struct place {
	/* the events still to run */
	int left;
	struct {
		struct bfd_session_arg args;
		struct bfd_session_status bss;
		bool changed;
		enum bfd_session_state heard;
		enum bfd_session_event lastev;
		bool installed;
		bool auto_source;
		int source;
		/* the place in lib's list */
		int nth;
	} sessions[USERS_MAX];
	struct {
		vrf_id_t vrf_id;
		struct prefix address;
		struct prefix source;
		bool valid;
		size_t refcount;
	} sources[USERS_MAX];
	bool lib_shuts_down;
	struct {
		int gw;
		enum shape shape;
		bool configured;
		bool requested;
		bool alt;
		bool steady;
		int reg;
		enum bfd_session_state heard;
	} users[USERS_MAX];
	int was[GATEWAYS];
	struct {
		struct bfd_key key;
		struct tuple tuple;
	} regs[REGS_MAX];
	int nregs;
	bool shut_down;
	bool entry_held;
	enum resolution entry_resolution;
};

static int reg_of(unsigned int serial)
{
	for (int i = 0; i < nregs; i++)
		if (regs[i].serial == serial)
			return i;
	return -1;
}

/* For users that have nothing scheduled. False: a message of lib is on its way. */
static bool place_of(struct place *at, int left)
{
	struct bfd_source_cache *source, *held;
	struct bfd_session_params *bsp;
	int unread, n;

	if (ioctl(zebra_end, FIONREAD, &unread) != 0 || unread)
		return false;
	memset(at, 0, sizeof(*at));
	at->left = left;
	for (int u = 0; u < sp->users; u++) {
		bsp = users[u].bsp;
		at->sessions[u].args = bsp->args;
		at->sessions[u].bss.state = bsp->bss.state;
		at->sessions[u].bss.previous_state = bsp->bss.previous_state;
		at->sessions[u].bss.remote_cbit = bsp->bss.remote_cbit;
		at->sessions[u].bss.last_event = bsp->bss.last_event != 0;
		at->sessions[u].changed = bsp->changed;
		at->sessions[u].heard = bsp->heard;
		at->sessions[u].lastev = bsp->lastev;
		at->sessions[u].installed = bsp->installed;
		at->sessions[u].auto_source = bsp->auto_source;
		held = bsp->source_cache;
		at->sessions[u].source = -1;
		n = 0;
		SLIST_FOREACH (source, &bsglobal.source_list, entry) {
			if (source == held)
				at->sessions[u].source = n;
			n++;
		}
		n = 0;
		TAILQ_FOREACH (bsp, &bsglobal.bsplist, entry) {
			if (bsp == users[u].bsp)
				at->sessions[u].nth = n;
			n++;
		}
		at->users[u].gw = users[u].gw;
		at->users[u].shape = users[u].shape;
		at->users[u].configured = users[u].configured;
		at->users[u].requested = users[u].requested;
		at->users[u].alt = users[u].alt;
		at->users[u].steady = users[u].steady;
		at->users[u].reg = reg_of(users[u].serial);
		at->users[u].heard = users[u].heard;
	}
	n = 0;
	SLIST_FOREACH (source, &bsglobal.source_list, entry) {
		if (n == USERS_MAX)
			return false;
		at->sources[n].vrf_id = source->vrf_id;
		at->sources[n].address = source->address;
		at->sources[n].source = source->source;
		at->sources[n].valid = source->valid;
		at->sources[n].refcount = source->refcount;
		n++;
	}
	at->lib_shuts_down = bsglobal.shutting_down;
	for (int g = 0; g < GATEWAYS; g++)
		at->was[g] = was_serial[g] ? reg_of(was_serial[g]) : -2;
	for (int i = 0; i < nregs; i++) {
		at->regs[i].key = regs[i].key;
		at->regs[i].tuple = regs[i].tuple;
	}
	at->nregs = nregs;
	at->shut_down = shut_down;
	at->entry_held = entry_held;
	at->entry_resolution = entry_resolution;
	return true;
}

/* The places of the space's sequences so far, in chains by their hash. */
#define CHAINS 4096
static struct seen {
	struct seen *next;
	uint32_t hash;
	struct place at;
} *chains[CHAINS];

/* Whether an earlier sequence stood where this one stands; it is there from now on. */
static bool place_seen(int left)
{
	struct seen *old, *new;

	for (int u = 0; u < sp->users; u++)
		if (users[u].bsp->installev)
			return false;
	new = XCALLOC(MTYPE_TMP, sizeof(*new));
	if (!place_of(&new->at, left)) {
		XFREE(MTYPE_TMP, new);
		return false;
	}
	new->hash = jhash(&new->at, sizeof(new->at), 0);
	for (old = chains[new->hash % CHAINS]; old; old = old->next)
		if (old->hash == new->hash && !memcmp(&old->at, &new->at, sizeof(new->at))) {
			XFREE(MTYPE_TMP, new);
			return true;
		}
	new->next = chains[new->hash % CHAINS];
	chains[new->hash % CHAINS] = new;
	return false;
}

/*
 * One sequence from the start, all users monitoring, to the end, all users
 * gone. The first `known` events are those of the sequence before. Returns
 * how many events ran: fewer than steps at a place that was seen.
 */
static int sequence_run(const int *seq, int steps, int known)
{
	int ran = steps;

	sequence_begin();
	for (int i = 0; i < steps && !fault; i++) {
		event_do(seq[i]);
		if (i >= known && i + 1 < steps && !fault && place_seen(steps - i - 1)) {
			ran = i + 1;
			break;
		}
	}
	sequence_end();
	return ran;
}

/*
 * Every sequence of the space's steps; the first sequence of each fault is
 * printed. Returns the number of sequences.
 */
static unsigned long space_run(bool *ok)
{
	int seq[STEPS_MAX] = {};
	unsigned long count = 0;
	const char *seen[FAULTS] = {};
	int steps = sp->steps, known = 0;

	for (;;) {
		int ran = sequence_run(seq, steps, known);
		unsigned long same = 1;

		/* those that begin with the events that ran */
		for (int i = ran; i < steps; i++)
			same *= nevents();
		count += same;
		for (int k = 0; fault && k < FAULTS; k++) {
			if (seen[k] == fault)
				break;
			if (!seen[k]) {
				seen[k] = fault;
				*ok = false;
				sequence_print(seq, steps);
				break;
			}
		}

		/* the next sequence */
		int i = ran - 1;

		while (i >= 0 && ++seq[i] == nevents())
			seq[i--] = 0;
		if (i < 0)
			break;
		known = i;
	}
	return count;
}

/* --- the world of one child: lib's zclient connected to the program --- */

static void interface_with_address(const char *name, vrf_id_t vrf_id, ifindex_t ifindex,
				   const char *address)
{
	struct interface *ifp = if_get_by_name(name, vrf_id, vrf_id_to_name(vrf_id));
	struct prefix p;

	if_set_index(ifp, ifindex);
	str2prefix(address, &p);
	connected_add_by_prefix(ifp, &p, NULL);
}

static void world_make(void)
{
	char dir[] = "/tmp/bfd-client-regs.XXXXXX";
	struct sockaddr_storage addr;
	socklen_t addr_len;
	char path[64];
	int lfd;

	inet_pton(AF_INET, "10.0.1.2", &gateway[0]);
	inet_pton(AF_INET, "10.0.2.2", &gateway[1]);
	inet_pton(AF_INET, "10.0.9.1", &source_s);
	inet_pton(AF_INET, "10.0.8.1", &source_t);

	/* the CPU time of each event is of no use here, and costs two system calls */
	cputime_enabled = false;
	loop = event_master_create(NULL);
	vrf_init(NULL, NULL, NULL, NULL);
	if_set_index(if_get_by_name("eth0", VRF_DEFAULT, VRF_DEFAULT_NAME), 2);
	if_set_index(if_get_by_name("eth1", VRF_DEFAULT, VRF_DEFAULT_NAME), 3);
	interface_with_address("up0", VRF_DEFAULT, index_s, "10.0.9.1/24");
	interface_with_address("up1", VRF_DEFAULT, index_t, "10.0.8.1/24");
	vrf_get(VRF_RED, "red");
	interface_with_address("up2", VRF_RED, index_red_s, "10.0.9.1/24");
	interface_with_address("up3", VRF_RED, index_red_t, "10.0.8.1/24");

	if (!mkdtemp(dir)) {
		printf("mkdtemp: %s\n", safe_strerror(errno));
		exit(1);
	}
	snprintfrr(path, sizeof(path), "%s/zserv.api", dir);
	frr_zclient_addr(&addr, &addr_len, path);
	lfd = socket(addr.ss_family, SOCK_STREAM, 0);
	if (lfd < 0 || bind(lfd, (struct sockaddr *)&addr, addr_len) != 0 || listen(lfd, 1) != 0) {
		printf("zebra socket: %s\n", safe_strerror(errno));
		exit(1);
	}
	zclient_addr = addr;
	zclient_addr_len = addr_len;

	zc = zclient_new(loop, &zclient_options_default, NULL, 0);
	zc->nexthop_update = nht_update;
	if (zclient_start(zc) != 0) {
		printf("zclient_start failed\n");
		exit(1);
	}
	zebra_end = accept(lfd, NULL, NULL);
	if (zebra_end < 0) {
		printf("accept: %s\n", safe_strerror(errno));
		exit(1);
	}
	set_nonblocking(zebra_end);
	close(lfd);
	unlink(path);
	rmdir(dir);

	bfd_protocol_integration_init(zc, loop);
	bfdd_read();
}

/* --- the parent: the spaces in children, results in order --- */

enum {
	SELECTION_2,
	SELECTION_3,
	SELECTION_MULTI_HOP_2,
	SELECTION_MULTI_HOP_3,
	SINGLE_HOP_2,
	SINGLE_HOP_3,
	MULTI_HOP_2,
	MULTI_HOP_3,
	MULTI_HOP_RED,
};

static const struct space spaces[] = {
	[SELECTION_2] = { "two users of one session: bfdd holds what they monitor", SELECTION, 2,
			  5, false },
	[SELECTION_3] = { "three users of one session: bfdd holds what they monitor", SELECTION, 3,
			  4, false },
	[SELECTION_MULTI_HOP_2] = { "two users of one multi-hop session on two interfaces: bfdd holds what they monitor",
				    SELECTION, 2, 5, true },
	[SELECTION_MULTI_HOP_3] = { "three users of one multi-hop session on three interfaces: bfdd holds what they monitor",
				    SELECTION, 3, 4, true },
	[SINGLE_HOP_2] = { "counts: single-hop users W and eth0",
			   COUNT,
			   2,
			   5,
			   false,
			   { SHAPE_W, SHAPE_ETH0 } },
	[SINGLE_HOP_3] = { "counts: single-hop users W, eth0 and eth1",
			   COUNT,
			   3,
			   4,
			   false,
			   { SHAPE_W, SHAPE_ETH0, SHAPE_ETH1 } },
	[MULTI_HOP_2] = { "counts: multi-hop users from an automatic source and S",
			  COUNT,
			  2,
			  5,
			  true,
			  { SHAPE_AUTO, SHAPE_S } },
	[MULTI_HOP_3] = { "counts: multi-hop users from an automatic source, S and an automatic source",
			  COUNT,
			  3,
			  4,
			  true,
			  { SHAPE_AUTO, SHAPE_S, SHAPE_AUTO } },
	/* for named sequences only */
	[MULTI_HOP_RED] = { "counts: multi-hop users in VRF red from an automatic source and S",
			    COUNT,
			    2,
			    0,
			    true,
			    { SHAPE_AUTO, SHAPE_S },
			    VRF_RED },
};

/* the events of a count space by name: a user's, and the space's own after them */
enum { INSTALLS, UPDATES, UNINSTALLS, GOES, CHANGES };
#define USER(u, what) ((u) * 5 + (what))
enum { LOOP = 100, FORGETS, SHUTDOWN, REPORTS_UP, ANSWERS, LOSES };

/* one sequence of a space, named for what it shows */
static const struct scenario {
	const char *name;
	int space;
	int seq[STEPS_MAX + 1];
} scenarios[] = {
	{ "a user without interface ends its registration while one on eth0 stays",
	  SINGLE_HOP_2,
	  { USER(0, UNINSTALLS), LOOP, -1 } },
	{ "a tuple change forgets Up", SINGLE_HOP_2, { LOOP, REPORTS_UP, USER(0, CHANGES), -1 } },
	{ "the first report after a tuple change follows the Up heard before it",
	  SINGLE_HOP_2,
	  { LOOP, REPORTS_UP, USER(0, CHANGES), REPORTS_UP, -1 } },
	{ "a tuple change calls the identity callback, a setting does not",
	  SINGLE_HOP_2,
	  { USER(0, CHANGES), USER(0, UPDATES), -1 } },
	{ "a multi-hop interface and hop count keep the registration and Up",
	  MULTI_HOP_2,
	  { LOOP, REPORTS_UP, USER(1, UPDATES), LOOP, -1 } },
	{ "a user joining a resolved source takes it",
	  MULTI_HOP_3,
	  { ANSWERS, USER(2, GOES), USER(2, INSTALLS), USER(0, GOES), USER(1, GOES), -1 } },
	{ "a new source installs only the users that asked",
	  MULTI_HOP_2,
	  { ANSWERS, USER(0, UNINSTALLS), LOOP, ANSWERS, -1 } },
	{ "a settings change keeps a learned source",
	  MULTI_HOP_2,
	  { USER(1, GOES), ANSWERS, USER(0, UPDATES), LOOP, -1 } },
	{ "zebra's answer in a VRF reaches the automatic users of that VRF",
	  MULTI_HOP_RED,
	  { ANSWERS, LOOP, USER(1, GOES), LOOP, -1 } },
	{ "a lost resolution ends the registration and clears the source",
	  MULTI_HOP_2,
	  { USER(1, GOES), ANSWERS, LOOP, LOSES, -1 } },
};

/* --- the first report after tuple changes, enumerated --- */

static const enum bfd_session_state heard_states[] = { BSS_UNKNOWN, BSS_ADMIN_DOWN, BSS_DOWN,
						       BSS_UP };
static const enum bfd_session_state reported_states[] = { BSS_ADMIN_DOWN, BSS_DOWN, BSS_UP };

/* bfdd reports a state for user u's tuple */
static void user_reported(int u, enum bfd_session_state state)
{
	struct tuple t;

	user_tuple(u, &t);
	bfdd_reports(&t, state);
}

/*
 * User 0 heard the state given (nothing for unknown), its tuple changes the
 * number of times given, and bfdd reports state while the user is installed
 * or, when it is not, again after it is installed. Without a change the
 * report is passed on when it is news, with the state heard as its previous
 * state. After a change lib holds unknown until the report: the report is
 * passed on, with the state heard before the first change as its previous
 * state. The report after it follows it.
 */
static void first_report(enum bfd_session_state heard, int changes, bool installed,
			 enum bfd_session_state state)
{
	struct user *us = &users[0];
	enum bfd_session_state next = state == BSS_UP ? BSS_DOWN : BSS_UP;
	bool passed_on = changes || state != heard;
	enum bfd_session_state previous;
	unsigned int reports;

	sequence_begin();
	/* nothing heard: the state a new session starts with */
	previous = heard == BSS_UNKNOWN ? us->heard : heard;
	if (heard != BSS_UNKNOWN)
		user_reported(0, heard);
	if (bfd_sess_status(us->bsp) != heard)
		fail("a report's state is not the user's state");
	/* the user leaves its registration at a change or an uninstall */
	for (int i = 0; i < changes; i++) {
		user_event(0, CHANGES);
		us->steady = false;
		run_loop();
	}
	if (changes && bfd_sess_status(us->bsp) != BSS_UNKNOWN)
		fail("a tuple change kept the state bfdd reported");
	if (!installed) {
		user_event(0, UNINSTALLS);
		us->steady = false;
		run_loop();
		reports = us->reports;
		user_reported(0, state);
		if (us->reports != reports)
			fail("a report reached a user that is not installed");
		if (bfd_sess_status(us->bsp) != (changes ? BSS_UNKNOWN : heard))
			fail("a report changed the state of a user that is not installed");
		user_event(0, INSTALLS);
		run_loop();
	}
	reports = us->reports;
	user_reported(0, state);
	if (bfd_sess_status(us->bsp) != state)
		fail("a report's state is not the user's state");
	if (!passed_on && us->reports != reports)
		fail("a report of the state the user heard was passed on");
	if (passed_on && us->reports != reports + 1)
		fail(changes ? "the first report after a tuple change was not passed on"
			     : "a new state was not passed on");
	if (passed_on && us->reports == reports + 1 && us->last.previous_state != previous)
		fail(changes ? "the first report after a tuple change does not follow the state heard before it"
			     : "a report does not follow the state heard");
	reports = us->reports;
	user_reported(0, next);
	if (us->reports != reports + 1 || us->last.previous_state != state)
		fail("the report after the first does not follow it");
	sequence_end();
}

/* Every first report; prints the first case of each fault. Returns the number of cases. */
static unsigned long first_reports_run(bool *ok)
{
	const int nheard = array_size(heard_states), nreported = array_size(reported_states);
	const char *seen[FAULTS] = {};
	unsigned long count = 0;

	heard_checked = false;
	for (int c = 0; c < nheard * 3 * 2 * nreported; c++) {
		enum bfd_session_state heard = heard_states[c / (3 * 2 * nreported)];
		int changes = c / (2 * nreported) % 3;
		bool installed = c / nreported % 2 == 0;
		enum bfd_session_state state = reported_states[c % nreported];

		first_report(heard, changes, installed, state);
		count++;
		for (int k = 0; fault && k < FAULTS; k++) {
			if (seen[k] == fault)
				break;
			if (!seen[k]) {
				seen[k] = fault;
				*ok = false;
				printf("  heard %s, %d tuple changes, %s, reported %s: %s\n",
				       bfd_get_status_str(heard), changes,
				       installed ? "installed" : "installed after a report",
				       bfd_get_status_str(state), fault);
				break;
			}
		}
	}
	return count;
}

/* one child: a space's sequences, or a named one */
struct job {
	pid_t pid;
	int status;
	FILE *out;
	int space;
	/* the named sequence, -1 for the space's own */
	int scenario;
	/* the first reports after tuple changes instead */
	bool first_reports;
};

static void scenario_run(const struct scenario *sc, bool *ok)
{
	int seq[STEPS_MAX], steps;

	for (steps = 0; sc->seq[steps] >= 0; steps++)
		seq[steps] = sc->seq[steps] >= LOOP
				     ? sp->users * per_user() + sc->seq[steps] - LOOP
				     : sc->seq[steps];
	sequence_run(seq, steps, steps);
	if (fault) {
		*ok = false;
		sequence_print(seq, steps);
	}
}

static void job_child(const struct job *j)
{
	bool ok = true;
	unsigned long count;

	dup2(fileno(j->out), STDOUT_FILENO);
	sp = &spaces[j->space];
	world_make();
	if (j->first_reports)
		count = first_reports_run(&ok);
	else if (j->scenario >= 0) {
		scenario_run(&scenarios[j->scenario], &ok);
		count = 1;
	} else
		count = space_run(&ok);
	printf("count %lu\n", count);
	fflush(stdout);
	/* no exit handlers: the parent's world is not the child's */
	_exit(ok ? 0 : 1);
}

/* to stdout for the pytest file, to stderr for the reader of its log */
__attribute__((format(printf, 1, 2))) static void report(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vfprintf(stdout, fmt, ap);
	va_end(ap);
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fflush(stdout);
}

static bool job_ok(const struct job *j)
{
	return WIFEXITED(j->status) && WEXITSTATUS(j->status) == 0;
}

/* Runs the jobs in children, at most parallel at a time; false when one could not start. */
static bool jobs_run(struct job *jobs, int njobs, int parallel)
{
	int running = 0, next = 0;

	while (next < njobs || running) {
		int status;
		pid_t pid;

		while (running < parallel && next < njobs) {
			struct job *j = &jobs[next++];

			j->out = tmpfile();
			if (!j->out) {
				printf("tmpfile: %s\n", safe_strerror(errno));
				return false;
			}
			fflush(stdout);
			j->pid = fork_alone();
			if (j->pid < 0) {
				printf("fork: %s\n", safe_strerror(errno));
				return false;
			}
			if (j->pid == 0)
				job_child(j);
			running++;
		}
		pid = wait(&status);
		if (pid < 0) {
			printf("wait: %s\n", safe_strerror(errno));
			return false;
		}
		for (int k = 0; k < next; k++)
			if (jobs[k].pid == pid) {
				jobs[k].status = status;
				running--;
			}
	}
	return true;
}

/* A named sequence's result, with its fault. */
static bool scenario_report(struct job *j)
{
	char line[512];
	bool ok = job_ok(j);

	rewind(j->out);
	while (fgets(line, sizeof(line), j->out))
		if (strncmp(line, "count ", 6))
			report("%s", line);
	fclose(j->out);
	report("%s (%s): %s\n", scenarios[j->scenario].name, spaces[j->space].name,
	       ok ? "OK" : "failed");
	return ok;
}

#define FIRST_REPORTS "the first report after tuple changes follows the state heard before them"

/* The first reports' result, with the first case of each fault. */
static bool first_reports_report(struct job *j)
{
	char line[512];
	unsigned long count = 0;
	bool ok = job_ok(j);

	rewind(j->out);
	while (fgets(line, sizeof(line), j->out))
		if (sscanf(line, "count %lu", &count) != 1)
			report("%s", line);
	fclose(j->out);
	report("%s: %lu cases\n", FIRST_REPORTS, count);
	report("%s: %s\n", FIRST_REPORTS, ok ? "OK" : "failed");
	return ok;
}

/* A space's result: the number of sequences, the first sequence of each fault. */
static bool space_report(int s, struct job *jobs, int njobs)
{
	char seen[FAULTS][128] = {};
	unsigned long count = 0, c;
	bool ok = true;
	char line[512];

	for (int k = 0; k < njobs; k++) {
		if (jobs[k].space != s || jobs[k].scenario >= 0 || jobs[k].first_reports)
			continue;
		if (!job_ok(&jobs[k]))
			ok = false;
		rewind(jobs[k].out);
		while (fgets(line, sizeof(line), jobs[k].out)) {
			const char *what = strstr(line, "all go: ");
			int f;

			if (sscanf(line, "count %lu", &c) == 1) {
				count += c;
				continue;
			}
			what = what ? what + strlen("all go: ") : line;
			for (f = 0; f < FAULTS && seen[f][0]; f++)
				if (strcmp(seen[f], what) == 0)
					break;
			if (f < FAULTS && seen[f][0])
				continue;
			if (f < FAULTS)
				strlcpy(seen[f], what, sizeof(seen[f]));
			report("%s", line);
		}
		fclose(jobs[k].out);
	}
	report("%s: %d users, %d events: %lu sequences\n", spaces[s].name, spaces[s].users,
	       spaces[s].steps, count);
	report("%s: %s\n", spaces[s].name, ok ? "OK" : "failed");
	return ok;
}

int main(int argc, char **argv)
{
	static struct job jobs[512];
	long cpus = sysconf(_SC_NPROCESSORS_ONLN);
	int njobs = 0;
	bool all_ok = true;

	for (int c = 0; c < (int)array_size(scenarios); c++)
		jobs[njobs++] = (struct job){ .space = scenarios[c].space, .scenario = c };
	jobs[njobs++] =
		(struct job){ .space = SINGLE_HOP_2, .scenario = -1, .first_reports = true };
	for (int s = 0; s < (int)array_size(spaces); s++)
		if (spaces[s].steps)
			jobs[njobs++] = (struct job){ .space = s, .scenario = -1 };

	if (!jobs_run(jobs, njobs, cpus < 2 ? 2 : cpus > 16 ? 16 : cpus))
		return 1;

	for (int k = 0; k < njobs; k++)
		if (jobs[k].scenario >= 0 && !scenario_report(&jobs[k]))
			all_ok = false;
	for (int k = 0; k < njobs; k++)
		if (jobs[k].first_reports && !first_reports_report(&jobs[k]))
			all_ok = false;
	for (int s = 0; s < (int)array_size(spaces); s++)
		if (spaces[s].steps && !space_report(s, jobs, njobs))
			all_ok = false;

	return all_ok ? 0 : 1;
}
