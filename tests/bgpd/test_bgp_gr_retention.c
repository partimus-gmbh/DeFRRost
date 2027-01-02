// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Whose routes zebra keeps over a restart of bgpd (bgp_gr_retention()).
 *
 * First the function over every input. Then an EVPN instance, a tenant and
 * zebra: from every state every event, and every other event behind it, each
 * also with a message to zebra that fails. While there is a connection zebra has
 * a record of exactly the instances whose routes it is to keep, which is said
 * here in words of the configuration. Then the same with one fault at a time,
 * and the check has to find it.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "bgpd/bgp_gr_table.h"

static bool failed;

static void result(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	failed |= !ok;
}

static void every_input(void)
{
	bool own = true, evpn = true, nothing = true;

	for (unsigned int bits = 0; bits < 64; bits++) {
		const struct bgp_gr_retention_facts facts = {
			.mode_restarter = bits & 1,
			.mode_written = bits & 2,
			.neighbors = bits & 4,
			.neighbor_restarter = bits & 8,
			.evpn_tenant = bits & 16,
			.evpn_retains = bits & 32,
		};
		enum bgp_gr_retention got = bgp_gr_retention(&facts);
		/* no neighbor and the mode, or a neighbor with it */
		bool itself = (bits & (1 | 4)) == 1 || (bits & (4 | 8)) == (4 | 8);
		bool follows = (bits & (2 | 16 | 32)) == (16 | 32);

		own &= (got == BGP_GR_RETAINS_BY_ITSELF) == itself;
		evpn &= (got == BGP_GR_RETAINS_BY_EVPN) == (!itself && follows);
		nothing &= (got == BGP_GR_RETAINS_NOTHING) == (!itself && !follows);
	}
	result("an instance retains by itself", own);
	result("a tenant follows the EVPN instance", evpn);
	result("nothing else retains", nothing);
}

/* ---- an EVPN instance and a tenant ---- */

enum mode { UNSET, HELPER, DISABLE, RESTARTER, MODES };
enum neighbors { NONE, WITHOUT, WITH, NEIGHBORS };
enum side { EVPN, TENANT, SIDES };

struct state {
	enum mode all, mode[SIDES];
	enum neighbors neighbors[SIDES];
	/* the VRF of the tenant is an IP-VRF of EVPN */
	bool attached;
	bool connection, record[SIDES];
};

enum fault {
	NO_FAULT,
	F_OWN_MODE_LEFT_OUT,
	F_EVERY_VRF_IS_TENANT,
	F_TENANT_NOT_ASKED,
	F_MODE_OF_ALL_COUNTS,
	F_MODE_OF_NEIGHBOR_COUNTS,
	F_NO_QUESTION_AT_CONNECT,
};

static enum fault fault;
static struct state s;
static bool message_fails;

static bool mode_is(const struct state *at, enum side side, enum mode mode)
{
	return at->mode[side] == mode || (at->mode[side] == UNSET && at->all == mode);
}

/* what the configuration asks for */
static bool to_be_kept(enum side side)
{
	bool own = false;

	switch (s.neighbors[side]) {
	case NONE:
		own = mode_is(&s, side, RESTARTER);
		break;
	case WITH:
		own = true;
		break;
	case WITHOUT:
	case NEIGHBORS:
		break;
	}
	if (own || side == EVPN || !s.attached || s.mode[side] != UNSET)
		return own;
	return to_be_kept(EVPN);
}

static bool retains(enum side side)
{
	struct bgp_gr_retention_facts facts = {
		.mode_restarter = mode_is(&s, side, RESTARTER),
		.mode_written = s.mode[side] != UNSET && fault != F_OWN_MODE_LEFT_OUT,
		.neighbors = s.neighbors[side] != NONE,
		.neighbor_restarter = s.neighbors[side] == WITH,
	};

	if (fault == F_MODE_OF_ALL_COUNTS && s.all != UNSET)
		facts.mode_written = true;
	if (fault == F_MODE_OF_NEIGHBOR_COUNTS && s.neighbors[side] != NONE)
		facts.mode_written = true;
	if (side == TENANT) {
		facts.evpn_tenant = s.attached || fault == F_EVERY_VRF_IS_TENANT;
		facts.evpn_retains = retains(EVPN);
	}
	return bgp_gr_retention(&facts) != BGP_GR_RETAINS_NOTHING;
}

static void tell(enum side side)
{
	if (!s.connection || retains(side) == s.record[side])
		return;
	if (message_fails) {
		message_fails = false;
		s.connection = false;
		s.record[EVPN] = s.record[TENANT] = false;
		return;
	}
	s.record[side] = !s.record[side];
}

/* something changed at an instance */
static void ask(enum side side)
{
	tell(side);
	if (side == EVPN && fault != F_TENANT_NOT_ASKED)
		tell(TENANT);
}

static void ask_all(void)
{
	tell(TENANT);
	tell(EVPN);
}

enum event {
	/* by a commit, whose end asks every instance */
	EV_ALL,
	EV_EVPN_MODE = EV_ALL + MODES,
	EV_TENANT_MODE = EV_EVPN_MODE + MODES,
	EV_ATTACHED = EV_TENANT_MODE + MODES,
	/* graceful restart at the neighbors, asked at the instance alone */
	EV_EVPN_NEIGHBORS,
	EV_TENANT_NEIGHBORS = EV_EVPN_NEIGHBORS + NEIGHBORS,
	EV_CONNECTION = EV_TENANT_NEIGHBORS + NEIGHBORS,
	EVENTS
};

static void happens(unsigned int event)
{
	if (event >= EV_CONNECTION) {
		s.connection = !s.connection;
		s.record[EVPN] = s.record[TENANT] = false;
		if (fault != F_NO_QUESTION_AT_CONNECT)
			ask_all();
	} else if (event >= EV_TENANT_NEIGHBORS) {
		s.neighbors[TENANT] = event - EV_TENANT_NEIGHBORS;
		ask(TENANT);
	} else if (event >= EV_EVPN_NEIGHBORS) {
		s.neighbors[EVPN] = event - EV_EVPN_NEIGHBORS;
		ask(EVPN);
	} else {
		if (event == EV_ATTACHED)
			s.attached = !s.attached;
		else if (event >= EV_TENANT_MODE)
			s.mode[TENANT] = event - EV_TENANT_MODE;
		else if (event >= EV_EVPN_MODE)
			s.mode[EVPN] = event - EV_EVPN_MODE;
		else
			s.all = event - EV_ALL;
		ask_all();
	}
}

static bool right(void)
{
	for (enum side side = 0; side < SIDES; side++)
		if (s.record[side] != (s.connection && to_be_kept(side)))
			return false;
	return true;
}

static void print_wrong(unsigned int one, int other)
{
	printf("  events %u, %d: all %d, EVPN %d/%d record %d, tenant %d/%d attached %d record %d\n",
	       one, other, s.all, s.mode[EVPN], s.neighbors[EVPN], s.record[EVPN], s.mode[TENANT],
	       s.neighbors[TENANT], s.attached, s.record[TENANT]);
}

/* false: a record is wrong somewhere */
static bool every_order_from(const struct state *from)
{
	for (unsigned int kind = 0; kind < EVENTS * EVENTS * 4; kind++) {
		unsigned int one = kind / 4 % EVENTS, other = kind / 4 / EVENTS;

		s = *from;
		message_fails = kind & 1;
		happens(one);
		if (!right()) {
			print_wrong(one, -1);
			return false;
		}
		message_fails = kind & 2;
		happens(other);
		if (!right()) {
			print_wrong(one, other);
			return false;
		}
	}
	return true;
}

static bool every_order(void)
{
	for (unsigned int n = 0; n < MODES * MODES * MODES * NEIGHBORS * NEIGHBORS * 4; n++) {
		unsigned int left = n;
		struct state from = {};

		from.all = left % MODES;
		left /= MODES;
		from.mode[EVPN] = left % MODES;
		left /= MODES;
		from.mode[TENANT] = left % MODES;
		left /= MODES;
		from.neighbors[EVPN] = left % NEIGHBORS;
		left /= NEIGHBORS;
		from.neighbors[TENANT] = left % NEIGHBORS;
		left /= NEIGHBORS;
		from.attached = left & 1;
		from.connection = left & 2;
		/* zebra has what is right there */
		s = from;
		from.record[EVPN] = s.connection && to_be_kept(EVPN);
		from.record[TENANT] = s.connection && to_be_kept(TENANT);
		if (!every_order_from(&from))
			return false;
	}
	return true;
}

int main(void)
{
	static const struct {
		enum fault fault;
		const char *name;
	} faults[] = {
		{ F_OWN_MODE_LEFT_OUT, "a tenant follows against its own mode" },
		{ F_EVERY_VRF_IS_TENANT, "a VRF without EVPN follows" },
		{ F_TENANT_NOT_ASKED, "the tenant is not asked when the EVPN instance changes" },
		{ F_MODE_OF_ALL_COUNTS, "the mode of all instances counts as the tenant's" },
		{ F_MODE_OF_NEIGHBOR_COUNTS, "the mode of a neighbor counts as the tenant's" },
		{ F_NO_QUESTION_AT_CONNECT, "nobody asks at the connect" },
	};

	every_input();
	result("the records at zebra in every order of events", every_order());
	for (size_t i = 0; i < array_size(faults); i++) {
		fault = faults[i].fault;
		result(faults[i].name, !every_order());
	}
	return failed;
}
