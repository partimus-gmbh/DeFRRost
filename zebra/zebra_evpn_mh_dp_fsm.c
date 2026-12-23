// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What this node does with the broadcast and multicast of an Ethernet
 * segment, decided without I/O.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/darr.h"

#include "zebra/zebra_evpn_mh_dp_fsm.h"

static bool role_peer_wins(const struct zevpn_role_facts *facts, const struct zevpn_role_peer *peer)
{
	if (peer->df_pref != facts->df_pref)
		return peer->df_pref > facts->df_pref;
	return ipaddr_cmp(&peer->vtep_ip, &facts->originator) < 0;
}

static void role_elect(const struct zevpn_role_facts *facts, struct zevpn_role_answer *answer)
{
	unsigned int i;

	answer->role = ZEVPN_ROLE_DF;
	answer->reason = ZEVPN_ROLE_ELECTED;
	for (i = 0; i < facts->peer_count; i++) {
		const struct zevpn_role_peer *peer = &facts->peers[i];

		if (peer->leaving || !peer->es_route)
			continue;
		if (peer->df_alg != EVPN_MH_DF_ALG_PREF) {
			answer->role = ZEVPN_ROLE_NOT_DF;
			answer->reason = ZEVPN_ROLE_ALGORITHM;
			return;
		}
		if (role_peer_wins(facts, peer))
			answer->role = ZEVPN_ROLE_NOT_DF;
	}
}

static void role_peers(const struct zevpn_role_facts *facts, struct zevpn_role_answer *answer)
{
	unsigned int i;

	for (i = 0; i < facts->peer_count; i++) {
		if (facts->peers[i].leaving)
			continue;
		if (answer->peer_count < ES_VTEP_MAX_CNT)
			answer->peers[answer->peer_count] = facts->peers[i].vtep_ip;
		answer->peer_count++;
	}
	if (zevpn_role_too_many_peers(answer))
		memset(answer->peers, 0, sizeof(answer->peers));
}

void zevpn_role_decide(const struct zevpn_role_facts *facts, struct zevpn_role_answer *answer)
{
	memset(answer, 0, sizeof(*answer));

	if (!facts->local) {
		answer->role = ZEVPN_ROLE_NONE;
		answer->reason = ZEVPN_ROLE_REMOTE;
		return;
	}
	if (facts->bypass || ipaddr_is_zero(&facts->originator)) {
		answer->role = ZEVPN_ROLE_DF;
		answer->reason = facts->bypass ? ZEVPN_ROLE_BYPASS : ZEVPN_ROLE_NOT_READY;
		return;
	}

	role_peers(facts, answer);
	if (!facts->up || facts->delay) {
		answer->role = ZEVPN_ROLE_NOT_DF;
		answer->reason = facts->up ? ZEVPN_ROLE_DELAY : ZEVPN_ROLE_DOWN;
		return;
	}
	role_elect(facts, answer);
}

const char *zevpn_role_reason_text(enum zevpn_role_reason reason)
{
	switch (reason) {
	case ZEVPN_ROLE_REMOTE:
		return "not local";
	case ZEVPN_ROLE_BYPASS:
		return "bypass";
	case ZEVPN_ROLE_NOT_READY:
		return "not ready";
	case ZEVPN_ROLE_DOWN:
		return "down";
	case ZEVPN_ROLE_DELAY:
		return "delay";
	case ZEVPN_ROLE_ALGORITHM:
		return "algorithm mismatch";
	case ZEVPN_ROLE_ELECTED:
		return "elected";
	}
	return "?";
}

static bool es_port_same(const struct zevpn_es_port *a, const struct zevpn_es_port *b)
{
	unsigned int i;

	if (a->non_df != b->non_df || a->backup_nhg != b->backup_nhg ||
	    a->peer_count != b->peer_count)
		return false;
	for (i = 0; i < a->peer_count; i++)
		if (!ipaddr_is_same(&a->peers[i], &b->peers[i]))
			return false;
	return true;
}

bool zevpn_es_port_step(struct zevpn_es_port *told, const struct zevpn_role_answer *answer,
			ifindex_t port, ifindex_t bridge, uint32_t backup_nhg)
{
	struct zevpn_es_port want = { .port = port, .bridge = bridge }, was = *told;

	if (was.port != port || was.bridge != bridge)
		memset(&was, 0, sizeof(was));
	if (port != IFINDEX_INTERNAL && bridge != IFINDEX_INTERNAL) {
		want.non_df = answer->role == ZEVPN_ROLE_NOT_DF;
		want.backup_nhg = backup_nhg;
		if (!zevpn_role_too_many_peers(answer)) {
			want.peer_count = answer->peer_count;
			memcpy(want.peers, answer->peers, sizeof(want.peers));
		}
	}
	*told = want;
	return !es_port_same(&was, &want);
}

void zevpn_dp_evidence_step(struct zevpn_dp_evidence *evidence,
			    const struct zevpn_dp_evidence_event *event)
{
}

const struct zevpn_dp_evidence_dev *zevpn_dp_evidence_find(const struct zevpn_dp_evidence *evidence,
							   ifindex_t ifindex)
{
	return NULL;
}

ifindex_t *zevpn_dp_list(const struct zevpn_dp_facts *facts,
			 const struct zevpn_dp_evidence *evidence)
{
	return NULL;
}

int64_t zevpn_dp_index_step(struct zevpn_dp_indexes *indexes, const struct zevpn_dp_facts *facts,
			    const struct zevpn_dp_evidence *evidence,
			    const struct zevpn_dp_pass *pass)
{
	return 0;
}

uint8_t zevpn_dp_index_of(const struct zevpn_dp_indexes *indexes, const struct ipaddr *vtep)
{
	return 0;
}

void zevpn_dp_plan_fini(struct zevpn_dp_plan *plan)
{
	darr_free(plan->writes);
	darr_free(plan->needing);
}

void zevpn_dp_decide(struct zevpn_dp_plan *plan, const struct zevpn_dp_view *view, int64_t now)
{
	memset(plan, 0, sizeof(*plan));
}

bool zevpn_dp_start_peers(const struct zevpn_dp_facts *facts,
			  const struct zevpn_dp_evidence *evidence)
{
	return false;
}

void zevpn_dp_loop_init(struct zevpn_dp_loop *loop, int64_t now)
{
	memset(loop, 0, sizeof(*loop));
	loop->started = now;
	loop->wake = now;
}

void zevpn_dp_loop_fini(struct zevpn_dp_loop *loop)
{
	darr_free(loop->devs);
	darr_free(loop->sent);
}

enum zevpn_dp_todo zevpn_dp_loop_step(struct zevpn_dp_loop *loop,
				      const struct zevpn_dp_loop_event *event,
				      const struct zevpn_dp_start *start, int64_t now)
{
	return ZEVPN_DP_TODO_NONE;
}

enum zevpn_dp_state zevpn_dp_reason_state(enum zevpn_dp_reason_kind kind)
{
	return ZEVPN_DP_NOT_ENFORCED;
}

void zevpn_dp_verdict(struct zevpn_dp_verdict *verdict, const struct zevpn_dp_view *view,
		      const struct zevpn_dp_es *es, int64_t now)
{
	memset(verdict, 0, sizeof(*verdict));
	verdict->state = ZEVPN_DP_NOT_ENFORCED;
}
