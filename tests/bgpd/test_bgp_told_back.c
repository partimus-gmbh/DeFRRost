// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Which neighbor is sent the routes that came from it: every one but a neighbor
 * with advertise-routes-back false, and one in another AS with allow-own-as
 * unlimited.
 *
 * Two neighbors in two other ASes and one in the own AS, a route from each. Their
 * settings go through every sequence of STEPS changes. After each one a neighbor has
 * all routes but its own where it is not told it, a change of the answer alone
 * announces its routes again, and the first two share an update group as long as both
 * are told all. The same with neighbors that are alone in their groups all the time.
 *
 * In a commit the answer can be another one for a while, and the neighbor is put into
 * an update group then: what counts is the setting at the end.
 *
 * A neighbor of labeled unicast has the setting beside those of unicast.
 *
 * A policy beside the setting that can allow it without a limit counts as the setting
 * does: by its binding, by a new body, and by both and another update group in one
 * commit.
 *
 * A neighbor that has to be alone in its update group is kept apart from another
 * one with the same settings by the comparison of the two groups too, not by the
 * hash alone, which can be the same for both.
 */

#include <zebra.h>

#include "frr_pthread.h"
#include "frrevent.h"
#include "memory.h"
#include "privs.h"
#include "sockunion.h"
#include "vrf.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_advertise.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_own_as.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_session_hold.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_updgrp.h"
#include "tests/bgpd/test_bgp_policies.h"
#include "tests/bgpd/test_bgp_schema.h"
#include "tests/bgpd/test_bgp_walks.h"

/* bgpd's privileges are defined in bgp_main.c, which a test program does not link */
struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

#define NEIGHBORS 3
#define STEPS	  3

static const struct {
	const char *address;
	as_t as;
} neighbors[NEIGHBORS] = {
	{ "192.0.2.1", 65001 },
	{ "192.0.2.2", 65002 },
	{ "192.0.2.3", 65000 },
};

static const struct own_as_allowance settings[] = {
	{ .kind = OWN_AS_NONE },
	{ .kind = OWN_AS_COUNT, .number = 3 },
	{ .kind = OWN_AS_ORIGIN },
	{ .kind = OWN_AS_UNLIMITED },
	{ .kind = OWN_AS_UNLIMITED, .only_consecutive = true },
};

static as_t asn = 65000;
static struct bgp *bgp;
static struct peer *peers[NEIGHBORS];
static struct bgp_dest *dests[NEIGHBORS];
/* each of them has an update group for itself, whatever it is told */
static bool all_alone;

static bool told_back(size_t neighbor, enum own_as_kind kind)
{
	return neighbors[neighbor].as == asn || kind != OWN_AS_UNLIMITED;
}

static struct peer_af *paf_of(size_t neighbor)
{
	return peer_af_find(peers[neighbor], AFI_IP, SAFI_UNICAST);
}

/* Whether the neighbor has the route once the queue is sent. */
static bool has(size_t neighbor, size_t route)
{
	struct bgp_adj_out *adj;

	RB_FOREACH (adj, bgp_adj_out_rb, &dests[route]->adj_out)
		if (adj->subgroup == PAF_SUBGRP(paf_of(neighbor)))
			return adj->adv ? !!adj->adv->baa : !!adj->attr;
	return false;
}

/* The stored routes are not read again here: the end of that asks for the table in any case. */
static void owed_end(struct peer_af *paf)
{
	bgp_soft_reconfig_table_task_cancel(bgp, NULL, paf->peer);
	bgp_announce_route_end(paf);
}

/* What the change of a setting makes the neighbor owed, at its time. */
static bool announced_again(size_t neighbor)
{
	struct peer_af *paf = paf_of(neighbor);
	bool due = paf->owed.what != BGP_OWED_NOTHING;

	owed_end(paf);
	if (due)
		subgroup_announce_route(PAF_SUBGRP(paf), false);
	walks_end();
	return due;
}

static bool as_wanted(const enum own_as_kind kinds[NEIGHBORS])
{
	bool one_group = PAF_SUBGRP(paf_of(0))->update_group == PAF_SUBGRP(paf_of(1))->update_group;
	bool ok = one_group == (!all_alone && told_back(0, kinds[0]) && told_back(1, kinds[1]));

	for (size_t i = 0; i < NEIGHBORS; i++)
		for (size_t route = 0; route < NEIGHBORS; route++)
			ok &= has(i, route) == (i != route || told_back(i, kinds[i]));
	return ok;
}

static void setting_write(size_t neighbor, const struct own_as_allowance *allowance)
{
	if (allowance->kind == OWN_AS_NONE)
		peer_allowas_in_unset(peers[neighbor], AFI_IP, SAFI_UNICAST);
	else
		peer_allowas_in_set(peers[neighbor], AFI_IP, SAFI_UNICAST, allowance, NULL);
}

/* Every sequence that begins with first at the first neighbor. */
static bool run_all(size_t first)
{
	const size_t events = NEIGHBORS * array_size(settings);
	size_t total = 1, wrong = 0;

	for (size_t i = 1; i < STEPS; i++)
		total *= events;
	for (size_t number = 0; number < total; number++) {
		enum own_as_kind kinds[NEIGHBORS] = {};
		size_t event = first, rest = number;
		bool ok = true;

		for (size_t i = 0; i < NEIGHBORS; i++) {
			setting_write(i, &settings[0]);
			announced_again(i);
		}
		ok &= as_wanted(kinds);
		for (size_t i = 0; i < STEPS; i++, event = rest % events, rest /= events) {
			size_t neighbor = event / array_size(settings);
			const struct own_as_allowance *to = &settings[event % array_size(settings)];
			bool before = told_back(neighbor, kinds[neighbor]);

			kinds[neighbor] = to->kind;
			setting_write(neighbor, to);
			ok &= announced_again(neighbor) ==
			      (told_back(neighbor, to->kind) != before);
			ok &= as_wanted(kinds);
		}
		wrong += !ok;
	}
	if (wrong)
		printf("  %zu of %zu sequences\n", wrong, total);
	return !wrong;
}

enum reason {
	ALONE_UNLIMITED,
	ALONE_LONESOUL,
	ALONE_MAX_PREFIX_OUT,
	ALONE_GRACEFUL_SHUTDOWN,
	ALONE_ORF,
	ALONE_COUNT
};

static const char *const reasons[ALONE_COUNT] = {
	[ALONE_UNLIMITED] = "allow-own-as unlimited",
	[ALONE_LONESOUL] = "advertise-routes-back false",
	[ALONE_MAX_PREFIX_OUT] = "a maximum of prefixes",
	[ALONE_GRACEFUL_SHUTDOWN] = "graceful shutdown",
	[ALONE_ORF] = "a prefix list from the neighbor",
};

static void reason_write(struct peer *peer, enum reason reason, bool on)
{
	uint64_t *af_flags = &peer->af_flags[AFI_IP][SAFI_UNICAST];
	const uint16_t orf = PEER_CAP_ORF_PREFIX_RM_ADV | PEER_CAP_ORF_PREFIX_SM_RCV;

	switch (reason) {
	case ALONE_UNLIMITED:
		peer->own_as[AFI_IP][SAFI_UNICAST].allowance.kind = on ? OWN_AS_UNLIMITED
								       : OWN_AS_NONE;
		break;
	case ALONE_LONESOUL:
		COND_FLAG(peer->flags, PEER_FLAG_LONESOUL, on);
		break;
	case ALONE_MAX_PREFIX_OUT:
		COND_FLAG(*af_flags, PEER_FLAG_MAX_PREFIX_OUT, on);
		peer->pmax_out[AFI_IP][SAFI_UNICAST] = on ? 10 : 0;
		break;
	case ALONE_GRACEFUL_SHUTDOWN:
		COND_FLAG(peer->flags, PEER_FLAG_GRACEFUL_SHUTDOWN, on);
		break;
	case ALONE_ORF:
		COND_FLAG(peer->af_cap[AFI_IP][SAFI_UNICAST], orf, on);
		break;
	case ALONE_COUNT:
		break;
	}
}

/* The groups of the first two neighbors, which have the same settings, as the table compares them. */
static bool groups_match(void)
{
	struct peer_af *paf = paf_of(0);

	for (size_t i = 0; i < 2; i++)
		update_group_adjust_peer(paf_of(i));
	return bgp->update_groups[paf->afid]->hash_cmp(PAF_SUBGRP(paf)->update_group,
						       PAF_SUBGRP(paf_of(1))->update_group);
}

static bool alone(enum reason reason)
{
	bool ok;

	for (size_t i = 0; i < 2; i++) {
		setting_write(i, &settings[0]);
		bgp_announce_route_end(paf_of(i));
		reason_write(peers[i], reason, false);
	}
	ok = groups_match();
	for (size_t i = 0; i < 2; i++)
		reason_write(peers[i], reason, true);
	ok &= !groups_match();
	for (size_t i = 0; i < 2; i++)
		reason_write(peers[i], reason, false);
	return ok & groups_match();
}

/* The same sequences, each neighbor with a maximum of prefixes. */
static bool run_all_alone(void)
{
	bool ok = true;

	all_alone = true;
	for (size_t i = 0; i < NEIGHBORS; i++)
		reason_write(peers[i], ALONE_MAX_PREFIX_OUT, true);
	for (size_t i = 0; i < array_size(settings); i++)
		ok &= run_all(i);
	for (size_t i = 0; i < NEIGHBORS; i++) {
		setting_write(i, &settings[0]);
		reason_write(peers[i], ALONE_MAX_PREFIX_OUT, false);
		update_group_adjust_peer(paf_of(i));
		announced_again(i);
	}
	all_alone = false;
	return ok;
}

/*
 * A commit in which the neighbor comes into an update group with the setting between,
 * and ends with another one. No setter is asked: a policy with a new body and a new
 * binding have the same effect.
 */
static bool commit(const struct own_as_allowance *before, const struct own_as_allowance *between,
		   const struct own_as_allowance *behind)
{
	struct own_as_allowance *own_as = &peers[0]->own_as[AFI_IP][SAFI_UNICAST].allowance;
	enum own_as_kind kinds[NEIGHBORS] = { before->kind };
	bool ok, due;

	for (size_t i = 0; i < NEIGHBORS; i++) {
		setting_write(i, i ? &settings[0] : before);
		announced_again(i);
	}
	ok = as_wanted(kinds);
	bgp_session_hold();
	*own_as = *between;
	update_group_adjust_peer(paf_of(0));
	*own_as = *behind;
	bgp_session_release();
	due = announced_again(0);
	kinds[0] = behind->kind;
	/* a setter compares with what is there */
	SET_FLAG(peers[0]->af_flags[AFI_IP][SAFI_UNICAST], PEER_FLAG_ALLOWAS_IN);
	return ok && as_wanted(kinds) &&
	       due == (told_back(0, before->kind) != told_back(0, behind->kind));
}

static bool commits(void)
{
	bool ok = true;

	for (size_t before = 0; before < array_size(settings); before++)
		for (size_t between = 0; between < array_size(settings); between++)
			for (size_t behind = 0; behind < array_size(settings); behind++)
				ok &= commit(&settings[before], &settings[between],
					     &settings[behind]);
	setting_write(0, &settings[0]);
	announced_again(0);
	return ok;
}

/* The policy beside the setting, NULL: none */
static const char *const policies[] = { NULL, "ACCEPTS", "TWO", "ANY" };

static void policy_bind(const struct own_as_allowance *allowance, const char *policy)
{
	peer_allowas_in_set(peers[0], AFI_IP, SAFI_UNICAST, allowance, policy);
}

static enum own_as_kind kind_with(const struct own_as_allowance *allowance, bool any)
{
	return any ? OWN_AS_UNLIMITED : allowance->kind;
}

static bool is_any(const char *policy)
{
	return policy && strmatch(policy, "ANY");
}

/* Every binding of the first neighbor to every other one. */
static bool policy_bindings(void)
{
	bool ok = true;

	for (size_t i = 1; i < array_size(settings); i++)
		for (size_t from = 0; from < array_size(policies); from++)
			for (size_t to = 0; to < array_size(policies); to++) {
				enum own_as_kind before = kind_with(&settings[i],
								    is_any(policies[from]));
				enum own_as_kind kinds[NEIGHBORS] = { before };

				policy_bind(&settings[i], policies[from]);
				announced_again(0);
				ok &= as_wanted(kinds);
				policy_bind(&settings[i], policies[to]);
				kinds[0] = kind_with(&settings[i], is_any(policies[to]));
				ok &= announced_again(0) ==
				      (told_back(0, before) != told_back(0, kinds[0]));
				ok &= as_wanted(kinds);
			}
	return ok;
}

static const char *const bodies[] = {
	"accept",
	"accept allow-own-as 2",
	"accept allow-own-as unlimited",
	"reject metric 7 accept allow-own-as unlimited",
};

static bool body_is_any(size_t body)
{
	return !!strstr(bodies[body], "unlimited");
}

/*
 * The policy of the binding gets another body. In the same commit, moved, the neighbor
 * comes into another update group while the old one is still there.
 */
static bool policy_bodies(bool moved)
{
	const struct own_as_allowance *two = &settings[1];
	bool ok = true;

	for (size_t from = 0; from < array_size(bodies); from++)
		for (size_t to = 0; to < array_size(bodies); to++) {
			enum own_as_kind before = kind_with(two, body_is_any(from));
			enum own_as_kind kinds[NEIGHBORS] = { before };

			policy_put("CHANGES", bodies[from]);
			policy_bind(two, NULL);
			policy_bind(two, "CHANGES");
			announced_again(0);
			ok &= as_wanted(kinds);
			if (moved) {
				bgp_session_hold();
				/* what a commit does to a neighbor that it changes besides */
				update_group_adjust_peer(paf_of(0));
			}
			policy_changed("CHANGES", bodies[to]);
			if (moved)
				bgp_session_release();
			kinds[0] = kind_with(two, body_is_any(to));
			ok &= announced_again(0) ==
			      (told_back(0, before) != told_back(0, kinds[0]));
			ok &= as_wanted(kinds);
		}
	return ok;
}

static void policies_end(void)
{
	setting_write(0, &settings[0]);
	announced_again(0);
}

/* A neighbor of labeled unicast: every change of its setting, which is in the slot of unicast. */
static bool labeled(void)
{
	union sockunion su;
	struct peer *peer;
	struct peer_af *paf;
	bool ok = true;

	str2sockunion("192.0.2.4", &su);
	peer = peer_create(&su, NULL, bgp, 65004, AS_SPECIFIED, NULL, true, NULL,
			   CONNECTION_OUTGOING);
	assert(peer);
	peer_activate(peer, AFI_IP, SAFI_LABELED_UNICAST);
	peer->afc_nego[AFI_IP][SAFI_LABELED_UNICAST] = 1;
	SET_FLAG(peer->af_flags[AFI_IP][SAFI_LABELED_UNICAST], PEER_FLAG_SOFT_RECONFIG);
	peer->connection->status = Established;
	paf = peer_af_find(peer, AFI_IP, SAFI_LABELED_UNICAST);
	update_group_adjust_peer(paf);
	for (size_t from = 0; from < array_size(settings); from++)
		for (size_t to = 0; to < array_size(settings); to++) {
			const bool other = (settings[from].kind == OWN_AS_UNLIMITED) !=
					   (settings[to].kind == OWN_AS_UNLIMITED);
			uint64_t group;

			peer_allowas_in_set(peer, AFI_IP, SAFI_UNICAST, &settings[from], NULL);
			owed_end(paf);
			group = PAF_SUBGRP(paf)->update_group->id;
			peer_allowas_in_set(peer, AFI_IP, SAFI_UNICAST, &settings[to], NULL);
			ok &= bgp_peer_told_back(peer, AFI_IP, SAFI_LABELED_UNICAST) ==
			      (settings[to].kind != OWN_AS_UNLIMITED);
			ok &= (paf->owed.what != BGP_OWED_NOTHING) == other;
			ok &= (PAF_SUBGRP(paf)->update_group->id != group) == other;
			owed_end(paf);
		}
	update_group_remove_peer_afs(peer);
	peer->connection->status = Idle;
	return ok;
}

static void route_make(size_t i)
{
	struct bgp_path_info *path;
	struct attr attr = {};
	struct prefix p;

	str2prefix("10.0.0.0/24", &p);
	p.u.prefix4.s_addr |= htonl((i + 1) << 8);
	dests[i] = bgp_node_get(bgp->rib[AFI_IP][SAFI_UNICAST], &p);
	bgp_attr_default_set(&attr, bgp, BGP_ORIGIN_IGP);
	aspath_unintern(&attr.aspath);
	attr.aspath = aspath_intern(aspath_str2aspath("65100", ASNOTATION_PLAIN));
	inet_pton(AF_INET, neighbors[i].address, &attr.nexthop);
	SET_FLAG(attr.flag, ATTR_FLAG_BIT(BGP_ATTR_NEXT_HOP));
	attr.mp_nexthop_global_in = attr.nexthop;
	attr.mp_nexthop_len = BGP_ATTR_NHLEN_IPV4;
	path = info_make(ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, 0, peers[i], bgp_attr_intern(&attr),
			 dests[i]);
	bgp_path_info_flags_init(path, BGP_PATH_VALID);
	bgp_path_info_add(dests[i], path);
	bgp_dest_select(dests[i], path);
}

static void start(void)
{
	if (bgp_get(&bgp, &asn, NULL, BGP_INSTANCE_TYPE_DEFAULT, NULL, ASNOTATION_PLAIN) < 0)
		exit(2);
	UNSET_FLAG(bgp->flags, BGP_FLAG_EBGP_REQUIRES_POLICY);
	for (size_t i = 0; i < NEIGHBORS; i++) {
		as_t as = neighbors[i].as;
		union sockunion su;

		str2sockunion(neighbors[i].address, &su);
		peers[i] = peer_create(&su, NULL, bgp, as, AS_SPECIFIED, NULL, true, NULL,
				       CONNECTION_OUTGOING);
		assert(peers[i]);
		peer_activate(peers[i], AFI_IP, SAFI_UNICAST);
		/* what it sent is asked for here, and not of a session */
		SET_FLAG(peers[i]->af_flags[AFI_IP][SAFI_UNICAST], PEER_FLAG_SOFT_RECONFIG);
		/* the route of the neighbor in the own AS goes to the others, theirs to it */
		SET_FLAG(peers[i]->af_flags[AFI_IP][SAFI_UNICAST], PEER_FLAG_REFLECTOR_CLIENT);
		peers[i]->afc_nego[AFI_IP][SAFI_UNICAST] = 1;
		peers[i]->connection->status = Established;
	}
	for (size_t i = 0; i < NEIGHBORS; i++)
		route_make(i);
	for (size_t i = 0; i < NEIGHBORS; i++) {
		update_group_adjust_peer(paf_of(i));
		subgroup_announce_route(PAF_SUBGRP(paf_of(i)), false);
	}
	walks_end();
}

static bool result(const char *name, bool ok)
{
	printf("told back, %s: %s\n", name, ok ? "OK" : "failed");
	return ok;
}

int main(int argc, char **argv)
{
	static const char *const names[] = { "unset", "a number", "origin", "unlimited",
					     "unlimited, side by side" };
	bool ok = true;

	setvbuf(stdout, NULL, _IOLBF, 0);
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
	start();

	for (size_t i = 0; i < array_size(settings); i++)
		ok &= result(names[i], run_all(i));
	ok &= result("each alone in its group", run_all_alone());
	ok &= result("another setting for a while in a commit", commits());
	ok &= result("labeled unicast", labeled());
	policy_put("ACCEPTS", "accept");
	policy_put("TWO", "accept allow-own-as 2");
	policy_put("ANY", "reject metric 7 accept allow-own-as unlimited");
	ok &= result("another policy beside the setting", policy_bindings());
	ok &= result("another body of the policy", policy_bodies(false));
	ok &= result("another body and another update group", policy_bodies(true));
	policies_end();
	for (enum reason reason = 0; reason < ALONE_COUNT; reason++) {
		bool apart = alone(reason);

		printf("alone in its group, %s: %s\n", reasons[reason], apart ? "OK" : "failed");
		ok &= apart;
	}

	for (size_t i = 0; i < NEIGHBORS; i++) {
		update_group_remove_peer_afs(peers[i]);
		peers[i]->connection->status = Idle;
		bgp_dest_unlock_node(dests[i]);
	}
	bgp_delete(bgp);
	bgp_pthreads_finish();
	return !ok;
}
