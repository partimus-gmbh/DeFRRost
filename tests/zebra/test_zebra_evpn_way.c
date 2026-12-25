// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The way out of an EVPN next hop (zebra/zebra_evpn_way.c), held to the tables
 * of test_zebra_evpn_way.h, and walked: a named tenant, a VRF whose table has
 * leaked routes, the instance of a downstream VNI, five routes. From every
 * state at rest every event and every two events are run, the look at the
 * routes at every place between and in them. At the end each route leaves as
 * the tables say of the facts of then, and holds what they say.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "test_zebra_evpn_way.h"

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

static bool fits(int row, int value)
{
	return row == ANY || row == value;
}

/* a combination that zebra can have: without an L3VNI no VNI fits and no device is its own */
static bool possible(const struct way_row *f)
{
	if (f->instance == INSTANCE_NONE || (f->vrf && f->instance >= CONSUMER_UP))
		return f->own != OWN_FITS && !f->named_device;
	return f->vrf && (f->instance == INSTANCE_UP || !f->named_device);
}

static int row_of(const struct way_row *f)
{
	for (size_t i = 0; i < array_size(way_rows); i++) {
		const struct way_row *r = &way_rows[i];

		if (fits(r->vrf, f->vrf) && fits(r->instance, f->instance) &&
		    fits(r->own, f->own) && fits(r->target, f->target) &&
		    fits(r->named_device, f->named_device) &&
		    fits(r->table_device, f->table_device) &&
		    fits(r->target_device, f->target_device))
			return i;
	}
	return -1;
}

static bool holds_row(int instance, int own)
{
	for (size_t i = 0; i < array_size(hold_rows); i++)
		if (fits(hold_rows[i].instance, instance) && fits(hold_rows[i].own, own))
			return hold_rows[i].holds;
	assert(!"no row for a hold");
	return false;
}

/* What holds of every outcome, whatever row it is from */
static bool sound(const struct way_row *f, enum evpn_way out)
{
	bool tenant = f->vrf && f->instance == INSTANCE_UP && f->own == OWN_FITS;
	bool consumer = f->vrf && f->instance >= CONSUMER_UP && f->own == OWN_NONE;

	switch (out) {
	case EVPN_WAY_SVI:
		return tenant && !f->target && holds_row(f->instance, f->own);
	case EVPN_WAY_NAMED_DEVICE:
		return tenant && f->target && f->named_device && holds_row(f->instance, f->own);
	case EVPN_WAY_TABLE_DEVICE:
		return tenant && f->target && !f->named_device && f->table_device;
	case EVPN_WAY_TARGET_DEVICE:
		return tenant && f->target && !f->named_device && !f->table_device &&
		       f->target_device;
	case EVPN_WAY_NO_VRF:
		return !f->vrf;
	case EVPN_WAY_NO_L3VNI:
		return f->vrf && (f->instance == INSTANCE_NONE || f->instance >= CONSUMER_UP);
	case EVPN_WAY_VNI_MISMATCH:
		return (f->instance == INSTANCE_DOWN || f->instance == INSTANCE_UP) &&
		       f->own != OWN_FITS;
	case EVPN_WAY_L3VNI_DOWN:
		return f->instance == INSTANCE_DOWN;
	case EVPN_WAY_NO_DEVICE:
		return f->target && !f->named_device && !f->table_device && !f->target_device;
	case EVPN_WAY_CONSUMER_DEVICE:
		return consumer && f->target && f->instance == CONSUMER_UP &&
		       holds_row(f->instance, f->own);
	case EVPN_WAY_CONSUMER_DOWN:
		return consumer && f->instance == CONSUMER_DOWN;
	case EVPN_WAY_CONSUMER_FAMILY:
		return consumer && f->instance == CONSUMER_FAMILY;
	}
	return false;
}

#define OWN_VNI	  5000
#define OTHER_VNI 6000

static struct evpn_way_facts facts_of(const struct way_row *f)
{
	return (struct evpn_way_facts){
		.own = f->own == OWN_NONE   ? 0
		       : f->own == OWN_FITS ? OWN_VNI
					    : OTHER_VNI,
		.target = f->target,
		.vrf = f->vrf,
		.l3vni = f->instance == INSTANCE_DOWN || f->instance == INSTANCE_UP ? OWN_VNI : 0,
		.up = f->instance == INSTANCE_UP,
		.consumer = f->instance >= CONSUMER_UP,
		.consumer_up = f->instance == CONSUMER_UP || f->instance == CONSUMER_FAMILY,
		.consumer_reaches = f->instance != CONSUMER_FAMILY,
		.named_device = f->named_device,
		.table_device = f->table_device,
		.target_device = f->target_device,
	};
}

static void decisions(void)
{
	bool used[array_size(way_rows)] = {}, whole = true, right = true, all = true, same = true;
	unsigned int combinations = 0;
	struct evpn_way_facts facts;
	struct way_row f;

	for (unsigned int bits = 0; bits < 32; bits++)
		for (int instance = 0; instance < INSTANCES; instance++)
			for (int own = 0; own < OWNS; own++) {
				int row;

				f = (struct way_row){
					.vrf = !!(bits & 1),
					.instance = instance,
					.own = own,
					.target = !!(bits & 2),
					.named_device = !!(bits & 4),
					.table_device = !!(bits & 8),
					.target_device = !!(bits & 16),
				};
				if (!possible(&f))
					continue;
				combinations++;
				row = row_of(&f);
				if (row < 0) {
					whole = false;
					continue;
				}
				used[row] = true;
				right = right && sound(&f, way_rows[row].out);
				facts = facts_of(&f);
				same = same && evpn_way_decide(&facts) == way_rows[row].out;
				same = same &&
				       evpn_way_holds(facts.l3vni, facts.consumer, facts.own) ==
					       holds_row(instance, own);
			}
	for (size_t i = 0; i < array_size(used); i++)
		all = all && used[i];
	printf("%u combinations\n", combinations);
	check("every combination has a row", whole);
	check("every row decides a combination", all);
	check("every outcome is sound", right);
	check("the decision is the table's", same);
}

/* A look begins: what waited for it, and nothing waits any more */
static unsigned int take(unsigned int *waits)
{
	unsigned int work = *waits;

	*waits = 0;
	return work;
}

/* the queue: one item for a tenant, its work is taken in front of the look */
static bool pending_is(const struct pending_row *row)
{
	unsigned int items = 0, waits = 0, asked = 0;

	for (size_t i = 0; i < array_size(row->events) && row->events[i] != EVENT_END; i++) {
		enum way_event event = row->events[i];

		if (event == LOOK_BEGINS) {
			items--;
			if (take(&waits) != asked)
				return false;
			asked = 0;
		} else if (event != LOOK_ENDS) {
			items += evpn_way_ask(&waits, event_asks[event]);
			asked |= event_asks[event];
		}
	}
	return items == row->items && waits == row->work && waits == asked;
}

static struct evpn_way_offer an_offer(bool single)
{
	struct evpn_way_offer offer = {
		.up = true,
		.svi = { .ifindex = 10, .incarnation = 1 },
		.device = { .ifindex = 20, .incarnation = 1 },
		.device_vrf = VRF_DEFAULT,
		.source = { .ipa_type = IPADDR_V4 },
		.single = single,
	};

	offer.source.ipaddr_v4.s_addr = htonl(0x0a000001);
	return offer;
}

static void offer_change(struct evpn_way_offer *offer, enum offer_field field)
{
	switch (field) {
	case OFFER_UP:
		offer->up = !offer->up;
		break;
	case OFFER_SVI:
		offer->svi.incarnation++;
		break;
	case OFFER_DEVICE:
		offer->device.incarnation++;
		break;
	case OFFER_DEVICE_VRF:
		offer->device_vrf = 7;
		break;
	case OFFER_SOURCE:
		offer->source.ipaddr_v4.s_addr = htonl(0x0a000002);
		break;
	case OFFER_SINGLE:
		offer->single = !offer->single;
		break;
	case OFFER_FIELDS:
		break;
	}
}

/* each part alone, from both sides, and nothing of it while the L3VNI is down */
static bool offer_is(const struct offer_row *row)
{
	for (int single = 0; single <= 1; single++) {
		unsigned int asks = single ? row->single : row->own_device;
		struct evpn_way_offer held = an_offer(single), now = held;

		offer_change(&now, row->differs);
		if (evpn_way_offer_asks(&held, &now) != asks ||
		    evpn_way_offer_asks(&now, &held) != asks ||
		    evpn_way_offer_asks(&held, &held) || evpn_way_offer_asks(&now, &now))
			return false;
		if (row->differs == OFFER_UP)
			continue;
		held.up = now.up = false;
		if (evpn_way_offer_asks(&held, &now))
			return false;
	}
	return true;
}

static bool offers_are_there(void)
{
	bool seen[OFFER_FIELDS] = {};

	for (size_t i = 0; i < array_size(offer_rows); i++)
		seen[offer_rows[i].differs] = true;
	for (size_t i = 0; i < array_size(seen); i++)
		if (!seen[i])
			return false;
	return true;
}

/* ---- the walk ---- */

/* What the outside says. Red is the tenant that is named. */
struct world {
	bool vrf;
	int vni; /* of red's L3VNI, 0: none */
	bool up;
	int svi;
	int device;	/* 0: red's own, else which single one */
	int device_vrf; /* of a single one */
	int source;	/* of a single one */
	/* the table of the leaked routes belongs to a VRF with a single device, or to one without */
	bool table_lends;
	/* its L3VNI is up */
	bool lender_up;
	/* the L3VNI of the downstream VNI is up */
	bool target_up;
};

enum { DEVICE_OF_LENDER = 8, DEVICE_OF_TARGET = 9 };

/* The routes: one in red's table for each VNI red can have, and three leaks */
static const struct {
	int own;
	bool target;
	bool leaked;
} routes[] = {
	{ 1, false, false }, { 2, false, false }, { 1, false, true },
	{ 1, true, true },   { 0, true, true },
};
#define ROUTES array_size(routes)

/* What a route was decided to. The device and its parts are 0 where there is none. */
struct decided {
	enum evpn_way way;
	int ifindex;
	int vrf;
	int source;
};

struct zebra {
	struct decided route[ROUTES];
	bool there[ROUTES];
	bool holds[ROUTES]; /* in red's L3VNI */
	struct evpn_way_offer red, lender, target;
	unsigned int waits_red, waits_lender, waits_target;
};

static struct decided result_of(const struct world *w, enum evpn_way way)
{
	struct decided d = { .way = way };

	switch (way) {
	case EVPN_WAY_SVI:
		d.ifindex = 100 + w->svi;
		d.vrf = 1;
		break;
	case EVPN_WAY_NAMED_DEVICE:
		d.ifindex = w->device;
		d.vrf = w->device_vrf;
		d.source = w->source;
		break;
	case EVPN_WAY_TABLE_DEVICE:
		d.ifindex = DEVICE_OF_LENDER;
		break;
	case EVPN_WAY_TARGET_DEVICE:
		d.ifindex = DEVICE_OF_TARGET;
		break;
	case EVPN_WAY_NO_VRF:
	case EVPN_WAY_NO_L3VNI:
	case EVPN_WAY_VNI_MISMATCH:
	case EVPN_WAY_L3VNI_DOWN:
	case EVPN_WAY_NO_DEVICE:
	/* red never takes routes without an L3VNI */
	case EVPN_WAY_CONSUMER_DEVICE:
	case EVPN_WAY_CONSUMER_DOWN:
	case EVPN_WAY_CONSUMER_FAMILY:
		break;
	}
	return d;
}

/* What zebra decides now */
static struct decided decide(const struct world *w, size_t r)
{
	const struct evpn_way_facts facts = {
		.own = routes[r].own,
		.target = routes[r].target,
		.vrf = w->vrf,
		.l3vni = w->vni,
		.up = w->up,
		.named_device = w->up && w->device,
		.table_device = routes[r].leaked && w->table_lends && w->lender_up,
		.target_device = w->target_up,
	};

	return result_of(w, evpn_way_decide(&facts));
}

/* What the tables say of the same facts */
static struct decided expected(const struct world *w, size_t r)
{
	const struct way_row f = {
		.vrf = w->vrf,
		.instance = !w->vni ? INSTANCE_NONE
			    : w->up ? INSTANCE_UP
				    : INSTANCE_DOWN,
		.own = !routes[r].own		 ? OWN_NONE
		       : routes[r].own == w->vni ? OWN_FITS
						 : OWN_OTHER,
		.target = routes[r].target,
		.named_device = w->up && w->device,
		.table_device = routes[r].leaked && w->table_lends && w->lender_up,
		.target_device = w->target_up,
	};

	return result_of(w, way_rows[row_of(&f)].out);
}

static bool expected_hold(const struct world *w, size_t r)
{
	return holds_row(w->vni ? INSTANCE_UP : INSTANCE_NONE, !routes[r].own ? OWN_NONE
							       : routes[r].own == w->vni
								       ? OWN_FITS
								       : OWN_OTHER);
}

static struct evpn_way_offer offer_of(const struct world *w)
{
	struct evpn_way_offer offer = { .up = w->up };

	offer.svi.ifindex = 100 + w->svi;
	offer.device.ifindex = w->device;
	offer.device_vrf = w->device_vrf;
	offer.source.ipa_type = IPADDR_V4;
	offer.source.ipaddr_v4.s_addr = w->source;
	offer.single = w->device;
	return offer;
}

static struct evpn_way_offer offer_of_other(bool up)
{
	return (struct evpn_way_offer){ .up = up, .single = true };
}

/* An L3VNI is looked at: the offer it had and the one of now */
static void offered(struct evpn_way_offer *held, struct evpn_way_offer now, unsigned int *waits)
{
	evpn_way_ask(waits, evpn_way_offer_asks(held, &now));
	*held = now;
}

static void route_decide(struct zebra *z, const struct world *w, size_t r)
{
	z->route[r] = decide(w, r);
}

static void route_settle(struct zebra *z, const struct world *w, size_t r)
{
	z->holds[r] = z->there[r] && evpn_way_holds(w->vni, false, routes[r].own);
}

static void walk_routes(struct zebra *z, const struct world *w, unsigned int work, bool red)
{
	for (size_t r = 0; r < ROUTES; r++) {
		if (red && (work & EVPN_LOOK_SETTLE))
			route_settle(z, w, r);
		if (z->there[r] && ((red && (work & EVPN_LOOK_TENANT)) ||
				    ((work & EVPN_LOOK_ALL) && routes[r].target)))
			route_decide(z, w, r);
	}
}

/*
 * The items of the queue. behind: what comes in after the work was taken and
 * in front of the walk, which asks for the next look.
 */
struct step;
static void step_run(struct zebra *z, struct world *w, const struct step *step);

static void look(struct zebra *z, struct world *w, const struct step *behind)
{
	unsigned int red = take(&z->waits_red);
	unsigned int lender = take(&z->waits_lender);
	unsigned int target = take(&z->waits_target);

	if (behind)
		step_run(z, w, behind);
	walk_routes(z, w, red, true);
	walk_routes(z, w, lender, false);
	walk_routes(z, w, target, false);
}

enum step_kind {
	STEP_VRF, /* red's VRF goes, or is back under its number without an L3VNI */
	STEP_VNI, /* red gets this VNI, or none */
	STEP_UP,
	STEP_SVI,
	STEP_DEVICE,
	STEP_DEVICE_VRF,
	STEP_SOURCE,
	STEP_TABLE, /* another VRF takes the table of the leaks */
	STEP_LENDER,
	STEP_TARGET,
	STEP_ROUTE, /* a route comes or goes */
	STEP_KINDS,
};

struct step {
	enum step_kind kind;
	int value;
};

static const struct step steps[] = {
	{ STEP_VRF, 0 },    { STEP_VNI, 0 },	    { STEP_VNI, 1 },	{ STEP_VNI, 2 },
	{ STEP_UP, 0 },	    { STEP_SVI, 0 },	    { STEP_DEVICE, 0 }, { STEP_DEVICE, 1 },
	{ STEP_DEVICE, 2 }, { STEP_DEVICE_VRF, 0 }, { STEP_SOURCE, 0 }, { STEP_TABLE, 0 },
	{ STEP_LENDER, 0 }, { STEP_TARGET, 0 },	    { STEP_ROUTE, 0 },	{ STEP_ROUTE, 1 },
	{ STEP_ROUTE, 2 },  { STEP_ROUTE, 3 },	    { STEP_ROUTE, 4 },
};

static void tenant_lost(struct zebra *z, struct world *w)
{
	if (!w->vni)
		return;
	w->vni = 0;
	w->up = false;
	/* what it had goes with the tenant */
	memset(z->holds, 0, sizeof(z->holds));
	offered(&z->red, offer_of(w), &z->waits_red);
	evpn_way_ask(&z->waits_red, event_asks[TENANT_LOST]);
}

static void step_run(struct zebra *z, struct world *w, const struct step *step)
{
	switch (step->kind) {
	case STEP_VRF:
		if (w->vrf)
			tenant_lost(z, w);
		w->vrf = !w->vrf;
		evpn_way_ask(&z->waits_red, event_asks[w->vrf ? VRF_STARTS : VRF_ENDS]);
		break;
	case STEP_VNI:
		if (!w->vrf || step->value == w->vni)
			break;
		tenant_lost(z, w);
		if (!step->value)
			break;
		w->vni = step->value;
		evpn_way_ask(&z->waits_red, event_asks[TENANT_GAINED]);
		w->up = true;
		offered(&z->red, offer_of(w), &z->waits_red);
		break;
	case STEP_UP:
		if (!w->vni)
			break;
		w->up = !w->up;
		offered(&z->red, offer_of(w), &z->waits_red);
		break;
	case STEP_SVI:
		w->svi = 3 - w->svi;
		offered(&z->red, offer_of(w), &z->waits_red);
		break;
	case STEP_DEVICE:
		w->device = step->value;
		offered(&z->red, offer_of(w), &z->waits_red);
		break;
	case STEP_DEVICE_VRF:
		w->device_vrf = 7 - w->device_vrf;
		offered(&z->red, offer_of(w), &z->waits_red);
		break;
	case STEP_SOURCE:
		w->source = 3 - w->source;
		offered(&z->red, offer_of(w), &z->waits_red);
		break;
	case STEP_TABLE:
		/* the entries that name their tenant are decided again, no look is asked for */
		w->table_lends = !w->table_lends;
		for (size_t r = 0; r < ROUTES; r++)
			if (z->there[r] && routes[r].leaked)
				route_decide(z, w, r);
		break;
	case STEP_LENDER:
		w->lender_up = !w->lender_up;
		offered(&z->lender, offer_of_other(w->lender_up), &z->waits_lender);
		break;
	case STEP_TARGET:
		w->target_up = !w->target_up;
		offered(&z->target, offer_of_other(w->target_up), &z->waits_target);
		break;
	case STEP_ROUTE:
		z->there[step->value] = !z->there[step->value];
		route_settle(z, w, step->value);
		if (z->there[step->value])
			route_decide(z, w, step->value);
		break;
	case STEP_KINDS:
		break;
	}
}

static struct zebra at_rest(const struct world *w)
{
	struct zebra z = {
		.red = offer_of(w),
		.lender = offer_of_other(w->lender_up),
		.target = offer_of_other(w->target_up),
	};

	for (size_t r = 0; r < ROUTES; r++) {
		z.there[r] = true;
		z.route[r] = expected(w, r);
		z.holds[r] = expected_hold(w, r);
	}
	return z;
}

static bool is_right(const struct zebra *z, const struct world *w)
{
	for (size_t r = 0; r < ROUTES; r++) {
		struct decided d = expected(w, r);

		if (z->holds[r] != (z->there[r] && expected_hold(w, r)))
			return false;
		if (z->there[r] && (z->route[r].way != d.way || z->route[r].ifindex != d.ifindex ||
				    z->route[r].vrf != d.vrf || z->route[r].source != d.source))
			return false;
	}
	return !z->waits_red && !z->waits_lender && !z->waits_target;
}

/* where the look at the routes runs */
enum place { AT_THE_END, BETWEEN, IN_THE_LOOK, PLACES };

static bool two_steps(const struct world *start, const struct step *a, const struct step *b,
		      enum place place)
{
	struct zebra z = at_rest(start);
	struct world w = *start;

	step_run(&z, &w, a);
	if (place == BETWEEN)
		look(&z, &w, NULL);
	if (place == IN_THE_LOOK)
		look(&z, &w, b);
	else
		step_run(&z, &w, b);
	look(&z, &w, NULL);
	return is_right(&z, &w);
}

static bool one_step(const struct world *start, const struct step *a)
{
	struct zebra z = at_rest(start);
	struct world w = *start;

	step_run(&z, &w, a);
	look(&z, &w, NULL);
	return is_right(&z, &w);
}

/* every state that red can be in, times the two who lend */
static bool world_of(unsigned int n, struct world *w)
{
	*w = (struct world){
		.vrf = n & 1,
		.up = n & 2,
		.svi = n & 4 ? 1 : 2,
		.device_vrf = n & 8 ? 0 : 7,
		.source = n & 16 ? 1 : 2,
		.table_lends = n & 32,
		.lender_up = n & 64,
		.target_up = n & 128,
		.vni = (n >> 8) % 3,
		.device = (n >> 8) / 3,
	};
	return (w->vrf || !w->vni) && (w->vni || !w->up);
}

static void walk(void)
{
	unsigned long states = 0, runs = 0, wrong_one = 0, wrong[PLACES] = {};
	struct world w;

	for (unsigned int n = 0; n < 9 << 8; n++) {
		if (!world_of(n, &w))
			continue;
		states++;
		for (size_t a = 0; a < array_size(steps); a++) {
			runs++;
			wrong_one += !one_step(&w, &steps[a]);
			for (size_t b = 0; b < array_size(steps); b++)
				for (int place = 0; place < PLACES; place++) {
					runs++;
					wrong[place] += !two_steps(&w, &steps[a], &steps[b], place);
				}
		}
	}
	printf("%lu states, %lu runs, %lu wrong with one event, %lu, %lu and %lu with two\n",
	       states, runs, wrong_one, wrong[AT_THE_END], wrong[BETWEEN], wrong[IN_THE_LOOK]);
	check("each event leaves the routes right", !wrong_one);
	check("two events and one look", !wrong[AT_THE_END]);
	check("two events, a look between them", !wrong[BETWEEN]);
	check("an event while the look runs", !wrong[IN_THE_LOOK]);
}

int main(int argc, char **argv)
{
	bool asks = true;

	decisions();
	check("each part of an offer asks for a look", offers_are_there());
	for (size_t i = 0; i < array_size(offer_rows); i++)
		check(offer_rows[i].name, offer_is(&offer_rows[i]));
	for (int i = VRF_STARTS; i < LOOK_BEGINS; i++)
		asks = asks && event_asks[i];
	check("each event asks for a look", asks);
	for (size_t i = 0; i < array_size(pending_rows); i++)
		check(pending_rows[i].name, pending_is(&pending_rows[i]));
	walk();
	return failed;
}
