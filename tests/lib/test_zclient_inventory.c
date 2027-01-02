// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What a client keeps when zebra is another one than before: its VRFs, their
 * interfaces and the addresses of those are what the new zebra tells, all the rest has
 * ended, in the order zebra ends it itself.
 *
 * The program is zebra. A world is what the kernel has: a VRF RED or not, an interface
 * that is absent or in one of the two VRFs, under one of two names and one of two
 * indexes, with some of its addresses, and a second interface that is down. Each world
 * is followed by each other one, and for a smaller set the inventory between them
 * breaks off behind each of its messages. The same for the VRFs RED and BLUE under one of
 * two numbers each, with an interface in each, where no VRF contradicts what the client
 * has: that ends the daemon. A name can have another number, and a number another name,
 * once a zebra between the two did not name it. The client is lib's own reader and tables. The
 * program is its daemon as well and keeps what the hooks and the handlers say: that has
 * to be the world too, and nothing may end that is in both worlds.
 *
 * An address with another peer is another address, behind another zebra as in one session.
 *
 * An interface that stays has another link behind an add: from each state of a link to each
 * other one, by the flags, held protodown, link detection and PTM, behind another zebra and
 * in one session, in its VRF and moved. The daemon hears one up or one down, and none when
 * nothing changes, and what it has made of the hooks is what lib says of the interface.
 */

#include <zebra.h>

#include <linux/if.h>
#include <sys/socket.h>
#include <sys/un.h>

#include "lib/frrevent.h"
#include "lib/if.h"
#include "lib/log.h"
#include "lib/printfrr.h"
#include "lib/stream.h"
#include "lib/vrf.h"
#include "lib/vrf_zapi.h"
#include "lib/zclient.h"

#define RED	   "RED"
#define RED_ID	   10
#define OTHER_ID   11
#define N_VRFS	   2
#define UP_FLAGS   (IFF_UP | IFF_RUNNING | IFF_LOWER_UP)
#define N_NAMES	   3
#define N_ADDRS	   2
#define MAX_WORLDS 1024

static const char *const vrf_names[N_VRFS] = { RED, "BLUE" };
/* the last one is the second interface's */
static const char *const names[N_NAMES] = { "one", "two", "other" };
static const char *const addrs[N_ADDRS] = { "192.0.2.1/24", "2001:db8::1/64" };
/* the peer of the first address, 0 is none */
static const char *const peers[] = { NULL, "198.51.100.1", "198.51.100.2" };

struct device {
	bool there;
	int name;
	vrf_id_t vrf_id;
	ifindex_t ifindex;
	bool up;
	/* bits of addrs */
	unsigned int has;
	/* index of peers */
	int peer;
};

struct world {
	/* by vrf_names, 0 for one that is not there */
	vrf_id_t vrfs[N_VRFS];
	struct device devices[2];
};

static struct world worlds[MAX_WORLDS];
static size_t n_worlds;
/* those of them with one name and one index and without the second interface */
static size_t small[MAX_WORLDS];
static size_t n_small;

static bool all_ok = true;
static bool ok;

static struct event_loop *master;
static struct zclient *client;
static int listener;
static int peer = -1;

/* What the daemon knows by its hooks and handlers, by name. */
static struct device known[N_NAMES];
/* it went down as one that ends, still up by what lib has of it */
static bool went_down[N_NAMES];
/* by the hooks alone */
static bool link_up[N_NAMES];
static unsigned int n_up, n_down;
/* zebra says the state again: the daemon hears what it has */
static bool says_again;
/* in both worlds: must not end */
static struct device stays[N_NAMES];
static unsigned long n_ended, n_addresses_ended;

static void result(const char *name, bool good)
{
	printf("%s: %s\n", name, good ? "OK" : "failed");
	fflush(stdout);
	if (!good)
		all_ok = false;
}

static void fail(const char *what)
{
	if (ok)
		printf("  %s\n", what);
	ok = false;
}

static int name_index(const char *name)
{
	for (int i = 0; i < N_NAMES; i++)
		if (strmatch(names[i], name))
			return i;
	printf("no name %s\n", name);
	exit(1);
}

static unsigned int addr_bit(const struct prefix *p)
{
	struct prefix addr;

	for (int i = 0; i < N_ADDRS; i++)
		if (str2prefix(addrs[i], &addr) && prefix_same(&addr, p))
			return 1 << i;
	printf("no address %pFX\n", p);
	exit(1);
}

static int peer_of(const struct connected *ifc)
{
	struct in_addr addr;

	if (!ifc->destination || ifc->address->family != AF_INET)
		return 0;
	for (size_t i = 1; i < array_size(peers); i++)
		if (inet_pton(AF_INET, peers[i], &addr) == 1 &&
		    IPV4_ADDR_SAME(&addr, &ifc->destination->u.prefix4))
			return i;
	printf("no peer %pFX\n", ifc->destination);
	exit(1);
}

static bool same_place(const struct device *a, const struct device *b)
{
	return a->there && b->there && a->name == b->name && a->vrf_id == b->vrf_id &&
	       a->ifindex == b->ifindex;
}

/* The daemon. */
static int daemon_if_real(struct interface *ifp)
{
	int i = name_index(ifp->name);
	struct device now = {
		.there = true,
		.name = i,
		.vrf_id = ifp->vrf->vrf_id,
		.ifindex = ifp->ifindex,
	};

	if (known[i].there && !same_place(&known[i], &now))
		fail("an interface has another place, and the one before did not end");
	for (int other = 0; other < N_NAMES; other++)
		if (other != i && known[other].there && known[other].vrf_id == now.vrf_id &&
		    known[other].ifindex == now.ifindex)
			fail("two interfaces of a VRF with one index");
	now.has = known[i].has;
	now.peer = known[i].peer;
	/* a new one comes with its state, one that is known has the state it had */
	if (!known[i].there)
		link_up[i] = if_is_operative(ifp);
	known[i] = now;
	went_down[i] = false;
	return 0;
}

static int daemon_if_up(struct interface *ifp)
{
	int i = name_index(ifp->name);

	n_up++;
	if (!known[i].there)
		fail("an interface the daemon does not have goes up");
	if (!if_is_operative(ifp))
		fail("an interface goes up and is not");
	if (link_up[i] && !says_again)
		fail("an interface that is up goes up");
	link_up[i] = true;
	return 0;
}

static int daemon_if_down(struct interface *ifp)
{
	int i = name_index(ifp->name);

	if (!known[i].there)
		fail("an interface the daemon does not have goes down");
	if (!link_up[i] && !says_again)
		fail("an interface that is down goes down");
	n_down++;
	link_up[i] = false;
	went_down[i] = if_is_operative(ifp);
	return 0;
}

static int daemon_if_unreal(struct interface *ifp)
{
	int i = name_index(ifp->name);

	n_ended++;
	if (!known[i].there)
		fail("an interface ends twice");
	if (known[i].has)
		fail("an interface ends in front of its addresses");
	if (link_up[i])
		fail("an interface that is up ends without going down");
	if (stays[i].there)
		fail("an interface ends that zebra still has");
	known[i].there = false;
	return 0;
}

static int daemon_vrf_disable(struct vrf *vrf)
{
	for (int i = 0; i < N_NAMES; i++)
		if (known[i].there && known[i].vrf_id == vrf->vrf_id)
			fail("a VRF ends in front of its interfaces");
	return 0;
}

static int daemon_address_add(ZAPI_CALLBACK_ARGS)
{
	struct connected *ifc = zebra_interface_address_read(cmd, zclient->ibuf, vrf_id);
	struct device *device;
	unsigned int bit;

	if (!ifc) {
		fail("an address without its interface");
		return 0;
	}
	device = &known[name_index(ifc->ifp->name)];
	bit = addr_bit(ifc->address);
	if (bit == 1) {
		if (device->has & bit && device->peer != peer_of(ifc))
			fail("an address has another peer, and the one before did not end");
		device->peer = peer_of(ifc);
	}
	device->has |= bit;
	return 0;
}

static int daemon_address_delete(ZAPI_CALLBACK_ARGS)
{
	struct connected *ifc = zebra_interface_address_read(cmd, zclient->ibuf, vrf_id);
	unsigned int bit;
	int i;

	if (!ifc) {
		fail("the end of an address the daemon does not have");
		return 0;
	}
	i = name_index(ifc->ifp->name);
	bit = addr_bit(ifc->address);
	if (!known[i].there || !(known[i].has & bit))
		fail("an address ends that the daemon does not have");
	if (went_down[i])
		fail("an interface goes down in front of the end of its addresses");
	if (stays[i].has & bit)
		fail("an address ends that zebra still has");
	if (bit == 1 && known[i].peer != peer_of(ifc))
		fail("an address ends with another peer than it was told with");
	n_addresses_ended++;
	known[i].has &= ~bit;
	connected_free(&ifc);
	return 0;
}

static zclient_handler *const handlers[] = {
	[ZEBRA_INTERFACE_ADDRESS_ADD] = daemon_address_add,
	[ZEBRA_INTERFACE_ADDRESS_DELETE] = daemon_address_delete,
};

/* zebra */
static void client_reads(void)
{
	struct event ev;

	if (!event_fetch(master, &ev)) {
		printf("no read event of the client\n");
		exit(1);
	}
	event_call(&ev);
}

static void send_message(struct stream *s)
{
	stream_putw_at(s, 0, stream_get_endp(s));
	if (write(peer, STREAM_DATA(s), stream_get_endp(s)) != (ssize_t)stream_get_endp(s)) {
		printf("write: %s\n", safe_strerror(errno));
		exit(1);
	}
	stream_free(s);
	client_reads();
}

static void send_vrf_add(const char *name, vrf_id_t vrf_id)
{
	struct stream *s = stream_new(ZEBRA_MAX_PACKET_SIZ);
	struct vrf_data data = {};
	char vrfname[VRF_NAMSIZ] = {};

	strlcpy(vrfname, name, sizeof(vrfname));
	zclient_create_header(s, ZEBRA_VRF_ADD, vrf_id);
	stream_put(s, &data, sizeof(data));
	stream_put(s, vrfname, VRF_NAMSIZ);
	send_message(s);
}

static void send_mark(uint16_t command)
{
	struct stream *s = stream_new(ZEBRA_SMALL_PACKET_SIZE);

	zclient_create_header(s, command, VRF_DEFAULT);
	send_message(s);
}

/* What zebra says of a link. */
struct link {
	uint64_t flags;
	bool held, detects;
	bool ptm, ptm_ok;
};

static bool link_operative(const struct link *link)
{
	if (link->held || !(link->flags & IFF_UP))
		return false;
	return !link->detects || (link->flags == UP_FLAGS && (!link->ptm || link->ptm_ok));
}

static void send_state(uint16_t command, const struct device *device, const struct link *link)
{
	struct stream *s = stream_new(ZEBRA_MAX_PACKET_SIZ);
	char ifname[IFNAMSIZ] = {};

	strlcpy(ifname, names[device->name], sizeof(ifname));
	zclient_create_header(s, command, device->vrf_id);
	stream_put(s, ifname, IFNAMSIZ);
	stream_putl(s, device->ifindex);
	stream_putc(s, ZEBRA_INTERFACE_ACTIVE |
			       (link->detects ? ZEBRA_INTERFACE_LINKDETECTION : 0) |
			       (link->held ? ZEBRA_INTERFACE_HELD_DOWN : 0));
	stream_putq(s, link->flags);
	stream_putc(s, link->ptm);
	stream_putc(s, link->ptm_ok);
	/* metric, speed, txqlen, MTU twice, bandwidth, lower device, kind, link type */
	for (int i = 0; i < 9; i++)
		stream_putl(s, 0);
	stream_putl(s, 0); /* no hardware address */
	stream_putc(s, 0); /* no link parameters */
	send_message(s);
}

static void send_interface(const struct device *device)
{
	const struct link link = { .flags = device->up ? UP_FLAGS : IFF_UP, .detects = true };

	send_state(ZEBRA_INTERFACE_ADD, device, &link);
}

static void send_address(const struct device *device, int a)
{
	struct stream *s = stream_new(ZEBRA_SMALL_PACKET_SIZE);
	const char *with = a == 0 ? peers[device->peer] : NULL;
	struct in_addr to;
	struct prefix p;

	str2prefix(addrs[a], &p);
	zclient_create_header(s, ZEBRA_INTERFACE_ADDRESS_ADD, device->vrf_id);
	stream_putl(s, device->ifindex);
	stream_putc(s, with ? ZEBRA_IFA_PEER : 0);
	stream_putc(s, p.family);
	stream_put(s, &p.u.prefix, prefix_blen(&p));
	stream_putc(s, p.prefixlen);
	if (with && inet_pton(AF_INET, with, &to) == 1)
		stream_put(s, &to, sizeof(to));
	else
		stream_put(s, NULL, prefix_blen(&p));
	send_message(s);
}

/*
 * The answer to the hello and to the interface request of a new session. most: it
 * breaks off behind so many messages. Returns how many of them it sent.
 */
static int inventory(const struct world *world, int most)
{
	int n = 0;

	if (n < most) {
		send_vrf_add(VRF_DEFAULT_NAME, VRF_DEFAULT);
		n++;
	}
	for (int i = 0; i < N_VRFS; i++) {
		if (!world->vrfs[i] || n == most)
			continue;
		send_vrf_add(vrf_names[i], world->vrfs[i]);
		n++;
	}
	if (n < most) {
		send_mark(ZEBRA_VRF_INVENTORY_DONE);
		n++;
	}
	for (size_t i = 0; i < array_size(world->devices); i++) {
		const struct device *device = &world->devices[i];

		if (!device->there || n == most)
			continue;
		send_interface(device);
		n++;
		for (int a = 0; a < N_ADDRS; a++) {
			if (!(device->has & 1 << a) || n == most)
				continue;
			send_address(device, a);
			n++;
		}
	}
	if (n < most) {
		send_mark(ZEBRA_INTERFACE_INVENTORY_DONE);
		n++;
	}
	return n;
}

static void client_connects(void)
{
	event_cancel(&client->t_connect);
	if (zclient_start(client) != 0) {
		printf("zclient_start failed\n");
		exit(1);
	}
	peer = accept(listener, NULL, NULL);
	if (peer < 0) {
		printf("accept: %s\n", safe_strerror(errno));
		exit(1);
	}
}

static void client_loses(void)
{
	char asked[4096];

	/* a socket with something unread is reset, not closed */
	while (recv(peer, asked, sizeof(asked), MSG_DONTWAIT) > 0)
		;
	close(peer);
	peer = -1;
	client_reads();
	event_cancel(&client->t_connect);
}

static void client_starts(bool configured)
{
	memset(known, 0, sizeof(known));
	memset(went_down, 0, sizeof(went_down));
	memset(stays, 0, sizeof(stays));
	client = zclient_new(master, &zclient_options_vrf_state, handlers, array_size(handlers));
	zclient_init(client, ZEBRA_ROUTE_BGP, 0, NULL);
	event_cancel(&client->t_connect);

	if (!configured)
		return;
	for (int i = 0; i < N_VRFS; i++)
		SET_FLAG(vrf_get(VRF_UNKNOWN, vrf_names[i])->status, VRF_CONFIGURED);
	for (int i = 0; i < N_NAMES; i++)
		if_get_by_name(names[i], VRF_DEFAULT, VRF_DEFAULT_NAME)->configured = true;
}

static void client_goes(void)
{
	struct vrf *vrf;

	zclient_stop(client);
	zclient_free(client);
	close(peer);
	peer = -1;
	memset(known, 0, sizeof(known));
	for (int i = 0; i < N_VRFS; i++) {
		vrf = vrf_lookup_by_name(vrf_names[i]);
		if (!vrf)
			continue;
		if_terminate(vrf);
		UNSET_FLAG(vrf->status, VRF_CONFIGURED);
		vrf_delete(vrf);
	}
	if_terminate(vrf_lookup_by_id(VRF_DEFAULT));
}

/* The number is that of one VRF in both worlds. */
static bool same_vrf(const struct world *before, const struct world *after, vrf_id_t vrf_id)
{
	for (int i = 0; i < N_VRFS; i++)
		if (before->vrfs[i] == vrf_id && after->vrfs[i] == vrf_id)
			return true;
	return vrf_id == VRF_DEFAULT;
}

/* What is in both worlds, by name. */
static void both_have(const struct world *before, const struct world *after)
{
	memset(stays, 0, sizeof(stays));
	for (size_t i = 0; i < array_size(before->devices); i++) {
		const struct device *old = &before->devices[i], *new = &after->devices[i];

		if (!same_place(old, new) || !same_vrf(before, after, old->vrf_id))
			continue;
		stays[old->name] = *old;
		stays[old->name].has &= new->has;
		if (old->peer != new->peer)
			stays[old->name].has &= ~1U;
	}
}

/* Every table and the daemon have the world and no more. */
static void check_world(const struct world *world)
{
	struct vrf *vrf;
	struct interface *ifp;
	struct connected *ifc;
	unsigned int n = 0, n_there = 0;

	for (int i = 0; i < N_VRFS; i++) {
		vrf = vrf_lookup_by_name(vrf_names[i]);
		if (vrf && !CHECK_FLAG(vrf->status, VRF_ACTIVE))
			vrf = NULL;
		if (world->vrfs[i] ? !vrf || vrf_lookup_by_id(world->vrfs[i]) != vrf : !!vrf)
			fail("the client does not have zebra's VRFs");
	}
	RB_FOREACH (vrf, vrf_id_head, &vrfs_by_id)
		if (!same_vrf(world, world, vrf->vrf_id))
			fail("the client has a number that zebra does not have");

	RB_FOREACH (vrf, vrf_name_head, &vrfs_by_name)
		FOR_ALL_INTERFACES (vrf, ifp)
			n += ifp->ifindex != IFINDEX_INTERNAL;

	for (size_t i = 0; i < array_size(world->devices); i++) {
		const struct device *device = &world->devices[i];
		unsigned int has = 0;

		if (!device->there)
			continue;
		n_there++;
		ifp = if_lookup_by_index(device->ifindex, device->vrf_id);
		if (!ifp || !strmatch(ifp->name, names[device->name])) {
			fail("an interface is not in the tables as told");
			continue;
		}
		frr_each (if_connected, ifp->connected, ifc) {
			has |= addr_bit(ifc->address);
			if (addr_bit(ifc->address) == 1 && peer_of(ifc) != device->peer)
				fail("an address does not have the peer told");
		}
		if (has != device->has ||
		    if_connected_count(ifp->connected) != (size_t)__builtin_popcount(has))
			fail("the addresses of an interface are not those told");
		if (!same_place(&known[device->name], device) ||
		    known[device->name].has != device->has)
			fail("the daemon does not have an interface as told");
		if (if_is_operative(ifp) != device->up || link_up[device->name] != device->up)
			fail("the daemon does not have the link as told");
	}
	if (n != n_there)
		fail("the client has an interface that zebra does not have");
	for (int i = 0; i < N_NAMES; i++)
		n_there -= known[i].there;
	if (n_there)
		fail("the daemon has an interface that zebra does not have");
}

static void say_world(const char *when, const struct world *world)
{
	printf("  %s:", when);
	for (int i = 0; i < N_VRFS; i++)
		if (world->vrfs[i])
			printf(" %s %u", vrf_names[i], world->vrfs[i]);
	for (size_t i = 0; i < array_size(world->devices); i++)
		if (world->devices[i].there)
			printf(" %s(index %d, VRF %u, addresses %u, peer %d)",
			       names[world->devices[i].name], world->devices[i].ifindex,
			       world->devices[i].vrf_id, world->devices[i].has,
			       world->devices[i].peer);
	printf("\n");
}

/* One zebra behind the other. */
static bool two_worlds(const struct world *before, const struct world *after, bool configured)
{
	ok = true;
	client_starts(configured);
	client_connects();
	inventory(before, INT_MAX);
	check_world(before);
	client_loses();
	/* a client keeps all while no zebra is there */
	check_world(before);
	both_have(before, after);
	client_connects();
	inventory(after, INT_MAX);
	check_world(after);
	client_goes();
	if (!ok) {
		say_world("before", before);
		say_world("after", after);
	}
	return ok;
}

/* The inventory of between breaks off behind its message cut, then comes after. */
static bool broken_between(const struct world *before, const struct world *between, int cut,
			   const struct world *after, bool *whole)
{
	ok = true;
	client_starts(false);
	client_connects();
	inventory(before, INT_MAX);
	client_loses();
	both_have(before, between);
	client_connects();
	*whole = inventory(between, cut) < cut;
	client_loses();
	memset(stays, 0, sizeof(stays));
	client_connects();
	inventory(after, INT_MAX);
	check_world(after);
	client_goes();
	if (!ok) {
		say_world("before", before);
		say_world("broken", between);
		say_world("after", after);
	}
	return ok;
}

/* The second of two sessions names nothing: what is in the first ends at the mark alone. */
static bool ends_at_the_marks(void)
{
	const struct world full = {
		.vrfs = { RED_ID },
		.devices = { { .there = true, .vrf_id = RED_ID, .ifindex = 5, .up = true, .has = 1 },
			     { .there = true, .name = 2, .ifindex = 7, .has = 2 } },
	};
	const struct world one_vrf = { .devices = { [1] = full.devices[1] } };
	const struct world none = {};

	ok = true;
	client_starts(false);
	client_connects();
	inventory(&full, INT_MAX);
	client_loses();
	client_connects();
	send_vrf_add(VRF_DEFAULT_NAME, VRF_DEFAULT);
	check_world(&full);
	send_mark(ZEBRA_VRF_INVENTORY_DONE);
	check_world(&one_vrf);
	send_mark(ZEBRA_INTERFACE_INVENTORY_DONE);
	check_world(&none);
	client_goes();
	return ok;
}

/* One session: the address is told with each peer behind each other one. */
static bool another_peer(void)
{
	struct device device = { .there = true, .ifindex = 5, .up = true, .has = 3 };
	struct world world = { .devices = { device } };

	ok = true;
	client_starts(false);
	client_connects();
	inventory(&world, INT_MAX);
	for (size_t i = 0; i < array_size(peers); i++) {
		for (size_t j = 0; j < array_size(peers); j++) {
			device.peer = i;
			send_address(&device, 0);
			n_addresses_ended = 0;
			device.peer = j;
			send_address(&device, 0);
			if (n_addresses_ended != (i != j))
				fail("not one end for another peer, or one for the same");
			world.devices[0] = device;
			check_world(&world);
		}
	}
	client_goes();
	return ok;
}

/* The state of a link by its number, false behind the last one. */
static bool link_state(int n, struct link *link)
{
	static const uint64_t flags[] = { UP_FLAGS, IFF_UP, 0 };

	link->flags = flags[n % 3];
	n /= 3;
	link->held = n & 1;
	link->detects = !(n & 2);
	n /= 4;
	link->ptm = n > 0;
	link->ptm_ok = n > 1;
	return n < 3;
}

/* How an interface that zebra tells with the one link is told with the other one. */
static bool link_changes(const struct link *before, const struct link *after, bool new_session,
			 bool moved)
{
	struct device device = { .there = true, .ifindex = 5 };
	bool was = link_operative(before), is = link_operative(after);
	const struct link *links[] = { before, after };

	ok = true;
	client_starts(false);
	for (int i = 0; i < 2; i++) {
		if (i == 0 || new_session) {
			if (i)
				client_loses();
			client_connects();
			send_vrf_add(VRF_DEFAULT_NAME, VRF_DEFAULT);
			send_vrf_add(RED, RED_ID);
			send_mark(ZEBRA_VRF_INVENTORY_DONE);
		}
		device.vrf_id = i && moved ? RED_ID : VRF_DEFAULT;
		n_up = n_down = 0;
		send_state(ZEBRA_INTERFACE_ADD, &device, links[i]);
		if (link_up[0] != link_operative(links[i]))
			fail("the daemon does not have the link of the add");
		if (i == 0 && n_up + n_down)
			fail("a new interface goes up or down");
		if (i && !moved && (n_up != (!was && is) || n_down != (was && !is)))
			fail("not one up or down for one change");
		if (i == 0 || new_session)
			send_mark(ZEBRA_INTERFACE_INVENTORY_DONE);
	}
	n_up = n_down = 0;
	send_state(ZEBRA_INTERFACE_ADD, &device, after);
	if (n_up + n_down)
		fail("an interface goes up or down for the same link");
	says_again = true;
	for (int i = 0; i < 2; i++)
		send_state(is ? ZEBRA_INTERFACE_UP : ZEBRA_INTERFACE_DOWN, &device, after);
	says_again = false;
	if (link_up[0] != is)
		fail("the daemon does not have the link that is said again");
	client_goes();
	if (!ok)
		printf("  flags %llx%s%s PTM %d/%d, then flags %llx%s%s PTM %d/%d%s%s\n",
		       (unsigned long long)before->flags, before->held ? " held" : "",
		       before->detects ? "" : " no detection", before->ptm, before->ptm_ok,
		       (unsigned long long)after->flags, after->held ? " held" : "",
		       after->detects ? "" : " no detection", after->ptm, after->ptm_ok,
		       new_session ? ", another zebra" : "", moved ? ", moved" : "");
	return ok;
}

static bool every_link(bool new_session)
{
	struct link before, after;
	bool good = true;

	for (int i = 0; link_state(i, &before); i++)
		for (int j = 0; link_state(j, &after); j++)
			for (int moved = 0; moved < 2; moved++)
				good &= link_changes(&before, &after, new_session, moved);
	return good;
}

static void add_worlds(bool red, const struct device *first)
{
	struct world world = { .vrfs = { red ? RED_ID : 0 }, .devices = { *first } };

	if (!first->there || (first->name == 0 && first->ifindex == 5))
		small[n_small++] = n_worlds;
	worlds[n_worlds++] = world;
	world.devices[1] = (struct device){ .there = true, .name = 2, .ifindex = 7, .has = 1 };
	worlds[n_worlds++] = world;
	if (!red)
		return;
	world.devices[1].vrf_id = RED_ID;
	worlds[n_worlds++] = world;
}

static void list_worlds(void)
{
	for (int red = 0; red < 2; red++) {
		struct device device = {};

		add_worlds(red, &device);
		device.there = true;
		device.up = true;
		for (int n = 0; n < 2 * 2 * (red + 1) * (1 << N_ADDRS); n++) {
			device.name = n & 1;
			device.ifindex = n & 2 ? 5 : 6;
			device.has = n >> 2 & ((1 << N_ADDRS) - 1);
			device.vrf_id = n >> (2 + N_ADDRS) ? RED_ID : VRF_DEFAULT;
			add_worlds(red, &device);
		}
		device = (struct device){ .there = true, .ifindex = 5, .up = true, .has = 1 };
		for (device.peer = 1; device.peer < (int)array_size(peers); device.peer++)
			add_worlds(red, &device);
		device = (struct device){ .there = true, .ifindex = 5, .has = 1 };
		add_worlds(red, &device);
	}
}

static bool every_two_worlds(bool configured)
{
	bool good = true;

	for (size_t i = 0; i < n_worlds; i++)
		for (size_t j = 0; j < n_worlds; j++)
			good &= two_worlds(&worlds[i], &worlds[j], configured);
	return good;
}

static bool every_broken_inventory(void)
{
	bool good = true;

	for (size_t i = 0; i < n_small; i++)
		for (size_t j = 0; j < n_small; j++)
			for (size_t k = 0; k < n_small; k++) {
				bool whole = false;

				for (int cut = 0; !whole; cut++)
					good &= broken_between(&worlds[small[i]], &worlds[small[j]],
							       cut, &worlds[small[k]], &whole);
			}
	return good;
}

/* A name with another number, or a number with another name. */
static bool contradicts(const struct world *before, const struct world *after)
{
	for (int i = 0; i < N_VRFS; i++)
		if (after->vrfs[i] && ((before->vrfs[i] && before->vrfs[i] != after->vrfs[i]) ||
				       before->vrfs[!i] == after->vrfs[i]))
			return true;
	return false;
}

/*
 * RED and BLUE, each absent or under one of two numbers, with an interface in each that is
 * there. Each such world behind each other one, and each between two of them that breaks off
 * behind each of its messages.
 */
static bool every_vrf(void)
{
	static const vrf_id_t ids[] = { 0, RED_ID, OTHER_ID };
	struct world vrfs[array_size(ids) * array_size(ids)] = {};
	bool good = true, renumbered = false;
	size_t n = 0;

	for (size_t i = 0; i < array_size(ids) * array_size(ids); i++) {
		struct world *world = &vrfs[n];

		world->vrfs[0] = ids[i % array_size(ids)];
		world->vrfs[1] = ids[i / array_size(ids)];
		if (world->vrfs[0] && world->vrfs[0] == world->vrfs[1])
			continue;
		for (int v = 0; v < N_VRFS; v++)
			world->devices[v] = (struct device){
				.there = world->vrfs[v] != 0,
				.name = v,
				.vrf_id = world->vrfs[v],
				.ifindex = 5 + v,
				.up = true,
				.has = 1 << v,
			};
		n++;
	}
	for (size_t i = 0; i < n; i++)
		for (size_t j = 0; j < n; j++) {
			if (contradicts(&vrfs[i], &vrfs[j]))
				continue;
			good &= two_worlds(&vrfs[i], &vrfs[j], false);
			good &= two_worlds(&vrfs[i], &vrfs[j], true);
			for (size_t k = 0; k < n; k++) {
				const bool old = contradicts(&vrfs[i], &vrfs[k]);
				bool whole = false;

				if (contradicts(&vrfs[j], &vrfs[k]))
					continue;
				/* what the first one had ends with the whole inventory alone */
				for (int cut = old ? INT_MAX : 0; !whole; cut++)
					good &= broken_between(&vrfs[i], &vrfs[j], cut, &vrfs[k],
							       &whole);
				renumbered |= old;
			}
		}
	return good && renumbered;
}

int main(int argc, char **argv)
{
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	char dir[] = "/tmp/test_zclient_inventory.XXXXXX";

	if (!mkdtemp(dir)) {
		printf("mkdtemp: %s\n", safe_strerror(errno));
		return 1;
	}
	snprintfrr(addr.sun_path, sizeof(addr.sun_path), "%s/zserv.api", dir);
	listener = socket(AF_UNIX, SOCK_STREAM, 0);
	if (listener < 0 || bind(listener, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
	    listen(listener, 1) != 0) {
		printf("listen: %s\n", safe_strerror(errno));
		return 1;
	}
	memcpy(&zclient_addr, &addr, sizeof(addr));
	zclient_addr_len = sizeof(addr);

	master = event_master_create(NULL);
	vrf_init(NULL, NULL, daemon_vrf_disable, NULL);
	hook_register_prio(if_real, 0, daemon_if_real);
	hook_register_prio(if_up, 0, daemon_if_up);
	hook_register_prio(if_down, 0, daemon_if_down);
	hook_register_prio(if_unreal, 0, daemon_if_unreal);
	list_worlds();

	result("what the next zebra does not name ends at its marks", ends_at_the_marks());
	result("an address with another peer is another address", another_peer());
	result("every link behind every other, another zebra", every_link(true));
	result("every link behind every other, one session", every_link(false));
	n_ended = 0;
	result("every world behind every other", every_two_worlds(false) && n_ended > 0);
	result("the same with every name configured", every_two_worlds(true));
	result("an inventory that breaks off anywhere between two worlds",
	       every_broken_inventory());
	result("two VRFs, and a zebra between two that names one no more", every_vrf());

	close(listener);
	unlink(addr.sun_path);
	rmdir(dir);
	vrf_terminate();
	event_master_free(master);
	return all_ok ? 0 : 1;
}
