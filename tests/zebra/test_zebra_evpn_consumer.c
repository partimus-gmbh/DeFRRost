// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The device of a tenant without an L3VNI. First the word for every node with up
 * to two single VXLAN devices, against the rule read word by word. Then every
 * sequence of events, over a model: two indexes for devices, each replaced,
 * taken down, given another MAC or address. The endpoint, EVPN and the Linux
 * VRF with its number. Two routes with a router MAC each, to two VTEPs.
 *
 * The model's kernel drops the neighbors of a device that ends, goes down or gets
 * another MAC, and says nothing of it. Behind every event the consumer's device
 * has the neighbor of each route and no other device has one, and every route
 * leaves as it would if it was looked at now.
 */

#include <zebra.h>

#include "zebra/zebra_evpn_consumer.h"

#define DEVICES 2
#define ROUTES	2

struct device {
	bool there, up;
	uint8_t life, mac, source;
	/* the kernel's neighbors: the router MAC for each VTEP, 0: none */
	uint8_t rows[ROUTES];
};

/* what zebra holds of a next hop */
struct hop {
	uint8_t mac;
	/* the row it holds, as zebra has it: the device in one of its lives */
	bool holds;
	ifindex_t ifindex;
	uint8_t life;
};

struct world {
	struct device devices[DEVICES];
	uint8_t lives;
	bool evpn;
	/* the number of the VRF, 0: it is not there. The address of the endpoint, 0: none */
	uint8_t vrf, endpoint;
	/* the routes of the RIB: the router MAC, 0: there is none */
	uint8_t routes[ROUTES];
	/* the number of the VRF that they are in */
	uint8_t table;

	struct zevpn_consumer_stand held;
	struct hop hops[ROUTES];
	/* the way that the routes took when they were looked at last */
	struct zevpn_consumer_stand way;
};

enum fault {
	NONE,
	SAME_INDEX,
	FIRST_DEVICE,
	OLD_NUMBER,
	MAC_UNSEEN,
	SOURCE_UNSEEN,
	KEEPS_ROWS,
	NOT_SETTLED,
	NOT_HEARD,
	FAULTS,
};

static const char *const fault_names[FAULTS] = {
	[SAME_INDEX] = "a device replaced under its index counts as the same",
	[FIRST_DEVICE] = "the first of two devices is taken",
	[OLD_NUMBER] = "the next hops of the number before stay",
	[MAC_UNSEEN] = "another MAC of the device writes nothing",
	[SOURCE_UNSEEN] = "another address of the device is no reason to look",
	[KEEPS_ROWS] = "a device that is left keeps its neighbors",
	[NOT_SETTLED] = "routes in front of the VRF's number hold nothing",
	[NOT_HEARD] = "nobody hears that the kernel dropped a neighbor",
};

static enum fault fault;

static struct ipaddr address(uint8_t n)
{
	struct ipaddr ip = {};

	if (n) {
		ip.ipa_type = IPADDR_V4;
		ip.ipaddr_v4.s_addr = htonl(0x0a000000 + n);
	}
	return ip;
}

static struct zevpn_consumer_stand decide(const struct world *w)
{
	struct zevpn_consumer_device devices[DEVICES];
	struct zevpn_consumer_facts facts = {
		.evpn = w->evpn,
		.transport = true,
		.vrf_id = w->vrf ? w->vrf : VRF_UNKNOWN,
		.endpoint = { .source = address(w->endpoint), .udp_port = 4789 },
		.devices = devices,
	};

	for (unsigned int i = 0; i < DEVICES; i++) {
		const struct device *d = &w->devices[i];

		if (!d->there || (fault == FIRST_DEVICE && facts.n_devices))
			continue;
		devices[facts.n_devices++] = (struct zevpn_consumer_device){
			.id = { .ifindex = i + 1, .incarnation = d->life },
			.up = d->up,
			.source_fact = ZEVPN_FACT_VALUE,
			.source = address(d->source),
			.udp_port_fact = ZEVPN_FACT_VALUE,
			.udp_port = 4789,
			.mac = { .octet = { 2, 0, 0, 0, 0, d->mac } },
		};
	}
	return zevpn_consumer_decide(&facts);
}

/* the device of the consumer as the kernel has it, NULL if it is another life by now */
static struct device *kernel_device(struct world *w, ifindex_t ifindex, uint8_t life)
{
	struct device *d = ifindex ? &w->devices[ifindex - 1] : NULL;

	return d && d->there && d->life == life ? d : NULL;
}

static void row_write(struct world *w, unsigned int i, uint8_t mac)
{
	const struct hop *hop = &w->hops[i];
	struct device *d = kernel_device(w, hop->ifindex, hop->life);

	if (d && d->up)
		d->rows[i] = mac;
}

static void hop_release(struct world *w, unsigned int i)
{
	if (!w->hops[i].holds)
		return;
	if (fault != KEEPS_ROWS)
		row_write(w, i, 0);
	w->hops[i].holds = false;
}

static void hop_hold(struct world *w, unsigned int i)
{
	struct hop *hop = &w->hops[i];

	if (!hop->mac || w->held.word != ZEVPN_PLACE_UP)
		return;
	hop->holds = true;
	hop->ifindex = w->held.device.ifindex;
	hop->life = w->held.device.incarnation;
	row_write(w, i, hop->mac);
}

/* zebra's look at a route: does it hold a next hop of the tenant that is there now */
static void settle(struct world *w, unsigned int i)
{
	struct hop *hop = &w->hops[i];
	const bool own = w->held.vrf_id == w->table;

	if (own && w->routes[i]) {
		hop->mac = w->routes[i];
		hop_hold(w, i);
		return;
	}
	if (!own && w->routes[i])
		return;
	hop_release(w, i);
	hop->mac = 0;
}

static void look(struct world *w)
{
	const struct zevpn_consumer_stand now = decide(w);
	struct zevpn_consumer_moves m = zevpn_consumer_moves(&w->held, &now);

	if (fault == SAME_INDEX && w->held.device.ifindex == now.device.ifindex)
		m.release = m.hold = false;
	if (fault == OLD_NUMBER)
		m.forget = false;
	if (fault == MAC_UNSEEN)
		m.write = false;
	if (fault == SOURCE_UNSEEN && !m.release && !m.hold)
		m.look = false;
	if (fault == NOT_SETTLED)
		m.settle = false;

	for (unsigned int i = 0; i < ROUTES; i++) {
		if (m.release)
			hop_release(w, i);
		if (m.forget)
			w->hops[i].mac = 0;
	}
	w->held = now;
	for (unsigned int i = 0; i < ROUTES; i++) {
		if (m.hold)
			hop_hold(w, i);
		if (m.write && w->hops[i].holds)
			row_write(w, i, w->hops[i].mac);
		/* the walk is over the RIB: it finds what is there and nothing else */
		if (m.settle && w->routes[i])
			settle(w, i);
	}
	if (m.look)
		w->way = now;
}

static void rows_drop(struct device *d)
{
	memset(d->rows, 0, sizeof(d->rows));
}

/*
 * The kernel tells of each neighbor that it dropped, and the row's owner writes the
 * one that is held. No look has a part in it: the device can be what it was.
 */
static void rows_told(struct world *w)
{
	for (unsigned int i = 0; i < ROUTES; i++)
		if (fault != NOT_HEARD && w->hops[i].holds)
			row_write(w, i, w->hops[i].mac);
}

static const char *const event_names[] = {
	"device 1 comes",
	"device 1 goes",
	"device 1 is replaced",
	"device 1 goes down",
	"device 1 comes up",
	"device 1 has another mac",
	"device 1 at address 2",
	"device 1 at address 1",
	"device 2 comes",
	"device 2 goes",
	"no endpoint",
	"endpoint 1",
	"endpoint 2",
	"evpn off",
	"evpn on",
	"the vrf goes",
	"the vrf comes",
	"the vrf comes with another number",
	"route 1",
	"route 1 with another router mac",
	"route 1 goes",
	"route 2",
	"device 1 loses its neighbors and is as before",
};

static struct device device_new(struct world *w, uint8_t source)
{
	return (struct device){
		.there = true, .up = true, .life = ++w->lives, .mac = 1, .source = source
	};
}

static void vrf_is(struct world *w, uint8_t number)
{
	/* the routes in its tables go with the VRF, without a word of the consumer */
	if (w->vrf && w->vrf != number) {
		w->vrf = 0;
		look(w);
		memset(w->routes, 0, sizeof(w->routes));
	}
	w->vrf = number;
	/* bgpd's routes can be there first */
	if (number && w->table != number) {
		w->table = number;
		w->routes[0] = 0;
		w->routes[1] = 1;
	}
	look(w);
}

static void route_is(struct world *w, unsigned int i, uint8_t mac)
{
	if (!w->vrf)
		return;
	w->routes[i] = mac;
	settle(w, i);
}

static bool event_do(struct world *w, unsigned int event)
{
	struct device *d = &w->devices[0];

	switch (event) {
	case 0:
		if (d->there)
			return false;
		*d = device_new(w, 1);
		break;
	case 1:
		if (!d->there)
			return false;
		*d = (struct device){};
		break;
	case 2:
		/* gone and back in one step: zebra sees the new one alone */
		if (!d->there)
			return false;
		*d = device_new(w, 1);
		break;
	case 3:
		if (!d->up)
			return false;
		d->up = false;
		rows_drop(d);
		break;
	case 4:
		if (!d->there || d->up)
			return false;
		d->up = true;
		break;
	case 5:
		if (!d->there)
			return false;
		d->mac ^= 3;
		rows_drop(d);
		break;
	case 6:
	case 7:
		if (!d->there)
			return false;
		d->source = event == 6 ? 2 : 1;
		break;
	case 8:
		if (w->devices[1].there)
			return false;
		w->devices[1] = device_new(w, 2);
		break;
	case 9:
		if (!w->devices[1].there)
			return false;
		w->devices[1] = (struct device){};
		break;
	case 10:
	case 11:
	case 12:
		w->endpoint = event - 10;
		break;
	case 13:
	case 14:
		w->evpn = event == 14;
		break;
	case 15:
	case 16:
	case 17:
		vrf_is(w, event - 15);
		return true;
	case 18:
	case 19:
	case 20:
		route_is(w, 0, event == 20 ? 0 : event - 17);
		return true;
	case 21:
		route_is(w, 1, 1);
		return true;
	case 22:
		if (!d->up)
			return false;
		rows_drop(d);
		rows_told(w);
		break;
	}
	look(w);
	return true;
}

static bool same(const struct zevpn_consumer_stand *a, const struct zevpn_consumer_stand *b)
{
	return a->device.ifindex == b->device.ifindex &&
	       a->device.incarnation == b->device.incarnation && a->vrf_id == b->vrf_id &&
	       ipaddr_is_same(&a->source, &b->source);
}

static const char *wrong(const struct world *w)
{
	unsigned int fit = 0, on = 0;
	bool usable;

	for (unsigned int i = 0; i < DEVICES; i++) {
		const struct device *d = &w->devices[i];

		if (d->there && (!w->endpoint || w->endpoint == d->source)) {
			fit++;
			on = i;
		}
	}
	usable = w->evpn && w->vrf && fit == 1 && w->devices[on].up;
	if (usable != (w->held.word == ZEVPN_PLACE_UP))
		return "the consumer has not the one device that fits";
	for (unsigned int i = 0; i < DEVICES; i++)
		for (unsigned int r = 0; r < ROUTES; r++)
			if (w->devices[i].rows[r] != (usable && i == on ? w->routes[r] : 0))
				return "a device has not the neighbors of the routes";
	if (!same(&w->way, &w->held))
		return "the routes leave as they did before";
	return NULL;
}

static unsigned long walked;

static bool walk(const struct world *from, int left, const char *way)
{
	const char *what = wrong(from);
	struct world to;
	char text[600];

	walked++;
	if (what) {
		printf("%s: %s\n", way, what);
		return false;
	}
	if (!left)
		return true;
	for (unsigned int event = 0; event < array_size(event_names); event++) {
		to = *from;
		if (!event_do(&to, event))
			continue;
		snprintfrr(text, sizeof(text), "%s, %s", way, event_names[event]);
		if (!walk(&to, left - 1, text))
			return false;
	}
	return true;
}

/* A device in one of its shapes: 0 none, else what of it does not fit */
enum shape { ABSENT, FITS, DOWN, OTHER_ADDRESS, OTHER_PORT, UNREAD, OTHER_NS, SHAPES };

static struct zevpn_consumer_device device_as(enum shape shape, ifindex_t ifindex)
{
	return (struct zevpn_consumer_device){
		.id = { .ifindex = ifindex, .incarnation = 1 },
		.up = shape != DOWN,
		.link_other_ns = shape == OTHER_NS,
		.source_fact = shape == UNREAD ? ZEVPN_FACT_UNKNOWN : ZEVPN_FACT_VALUE,
		.source = address(shape == OTHER_ADDRESS ? 2 : 1),
		.udp_port_fact = ZEVPN_FACT_VALUE,
		.udp_port = shape == OTHER_PORT ? 1 : 4789,
	};
}

static enum zevpn_word word_expected(enum shape a, enum shape b, bool endpoint)
{
	static const enum zevpn_word alone[SHAPES] = {
		[ABSENT] = ZEVPN_PLACE_NO_VXLAN_DEVICE,
		[FITS] = ZEVPN_PLACE_UP,
		[DOWN] = ZEVPN_PLACE_VXLAN_DEVICE_DOWN,
		[OTHER_ADDRESS] = ZEVPN_PLACE_ENDPOINT_ADDRESS,
		[OTHER_PORT] = ZEVPN_PLACE_ENDPOINT_PORT,
		[UNREAD] = ZEVPN_PLACE_ENDPOINT_UNREAD,
		[OTHER_NS] = ZEVPN_PLACE_LINK_OTHER_NAMESPACE,
	};
	const bool fits_a = a == FITS || a == DOWN || (!endpoint && a != ABSENT && a != OTHER_NS);
	const bool fits_b = b == FITS || b == DOWN || (!endpoint && b != ABSENT && b != OTHER_NS);

	if (fits_a && fits_b)
		return ZEVPN_PLACE_AMBIGUOUS;
	if (fits_a || fits_b)
		return (fits_a ? a : b) == DOWN ? ZEVPN_PLACE_VXLAN_DEVICE_DOWN : ZEVPN_PLACE_UP;
	if (a != ABSENT && b != ABSENT)
		return ZEVPN_PLACE_NO_VXLAN_DEVICE;
	return alone[a != ABSENT ? a : b];
}

static bool words(void)
{
	for (unsigned int i = 0; i < SHAPES * SHAPES * 16; i++) {
		const enum shape a = i % SHAPES, b = i / SHAPES % SHAPES;
		const unsigned int bits = i / SHAPES / SHAPES;
		const bool evpn = bits & 1, transport = bits & 2, vrf = bits & 4, ep = bits & 8;
		struct zevpn_consumer_device devices[2];
		struct zevpn_consumer_facts facts = {
			.evpn = evpn,
			.transport = transport,
			.vrf_id = vrf ? 5 : VRF_UNKNOWN,
			.devices = devices,
		};
		enum zevpn_word expected = !evpn	? ZEVPN_PLACE_EVPN_DISABLED
					   : !transport ? ZEVPN_PLACE_TRANSPORT_DISABLED
					   : !vrf	? ZEVPN_PLACE_NO_VRF
							: word_expected(a, b, ep);
		struct zevpn_consumer_stand now;

		if (ep)
			facts.endpoint = (struct zevpn_inst_endpoint){ .source = address(1),
								       .udp_port = 4789 };
		if (a != ABSENT)
			devices[facts.n_devices++] = device_as(a, 1);
		if (b != ABSENT)
			devices[facts.n_devices++] = device_as(b, 2);
		now = zevpn_consumer_decide(&facts);
		if (now.word != expected || !!now.device.ifindex != (expected == ZEVPN_PLACE_UP)) {
			printf("shapes %d and %d, facts %x: %s\n", a, b, bits,
			       zevpn_word_name(now.word) ?: "up");
			return false;
		}
	}
	return true;
}

/* What was another one between two looks and is as before: no pass over the routes for it. */
static bool nothing_asked(void)
{
	static const struct zevpn_consumer_moves none;

	for (unsigned int i = 0; i < SHAPES * 4; i++) {
		const struct zevpn_consumer_device device = device_as(i / 4, 1);
		const struct zevpn_consumer_facts facts = {
			.evpn = i & 1,
			.transport = true,
			.vrf_id = i & 2 ? 5 : VRF_UNKNOWN,
			.devices = &device,
			.n_devices = i / 4 != ABSENT,
		};
		const struct zevpn_consumer_stand stand = zevpn_consumer_decide(&facts);
		const struct zevpn_consumer_moves moves = zevpn_consumer_moves(&stand, &stand);

		if (memcmp(&moves, &none, sizeof(none)))
			return false;
	}
	return true;
}

static bool say(const char *what, bool ok)
{
	printf("%s: %s\n", what, ok ? "OK" : "failed");
	return ok;
}

int main(int argc, char **argv)
{
	const int events = argc > 1 ? atoi(argv[1]) : 4;
	struct world start = { .evpn = true, .vrf = 1, .table = 1, .lives = 1 };
	bool ok = say("the word of every node with two devices", words());

	ok = say("a device and a vrf that are as before ask for nothing", nothing_asked()) && ok;
	start.devices[0] =
		(struct device){ .there = true, .up = true, .life = 1, .mac = 1, .source = 1 };
	start.held.vrf_id = VRF_UNKNOWN;
	start.held.word = ZEVPN_PLACE_NO_VRF;
	look(&start);
	route_is(&start, 0, 1);

	ok = say("every sequence of events", walk(&start, events, "start")) && ok;
	for (fault = NONE + 1; fault < FAULTS; fault++)
		ok = say(fault_names[fault], !walk(&start, 3, "start")) && ok;
	fprintf(stderr, "%lu worlds\n", walked);
	return !ok;
}
