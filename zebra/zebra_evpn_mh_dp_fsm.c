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

/* ---- the devices of the facts ---- */

static bool vtep_none(const struct ipaddr *vtep)
{
	return vtep->ipa_type == IPADDR_NONE;
}

static const struct zevpn_dp_dev *facts_dev(const struct zevpn_dp_facts *facts, ifindex_t ifindex)
{
	unsigned int low = 0, high = facts->dev_count;

	while (low < high) {
		unsigned int mid = low + (high - low) / 2;

		if (facts->devs[mid].ifindex < ifindex)
			low = mid + 1;
		else
			high = mid;
	}
	if (low == facts->dev_count || facts->devs[low].ifindex != ifindex)
		return NULL;
	return &facts->devs[low];
}

static bool dev_vxlan(const struct zevpn_dp_dev *dev)
{
	return dev->kind == ZEVPN_DP_KIND_VXLAN_SINGLE ||
	       dev->kind == ZEVPN_DP_KIND_VXLAN_PER_VNI ||
	       dev->kind == ZEVPN_DP_KIND_VXLAN_UNKNOWN;
}

/* The bridge a device is in, IFINDEX_INTERNAL if it is in none or nobody knows. */
static ifindex_t dev_bridge(const struct zevpn_dp_dev *dev)
{
	return dev && dev->bridge_known ? dev->bridge : IFINDEX_INTERNAL;
}

/* The bridge of the segment's port, IFINDEX_INTERNAL as above. */
static ifindex_t es_bridge(const struct zevpn_dp_facts *facts, const struct zevpn_dp_es *es)
{
	return es->port_known ? dev_bridge(facts_dev(facts, es->port)) : IFINDEX_INTERNAL;
}

/* The peers that can be filtered. */
static unsigned int es_peers(const struct zevpn_dp_es *es)
{
	return zevpn_role_too_many_peers(&es->role) ? 0 : es->role.peer_count;
}

static bool look_good(const struct zebra_tc_look *look)
{
	return !look->error && look->place != ZEBRA_TC_PLACE_UNKNOWN;
}

/* ---- the content of a filter that was seen ---- */

/* It is what its row writes. A peer marker's address is taken as it is. */
static bool seen_of_row(const struct zebra_tc_seen *seen)
{
	struct zebra_tc_own own;

	return zebra_tc_own_make(&own, seen->id.row, seen->key.parent, seen->id.index,
				 &seen->content.tunnel_src) &&
	       zebra_tc_fits(&own, seen) != ZEBRA_TC_FIT_OTHER;
}

/* The index a peer marker writes that differs from its handle in that alone, else 0. */
static uint8_t seen_other_index(const struct zebra_tc_seen *seen)
{
	struct zebra_tc_seen as_marked = *seen;
	uint32_t mark = seen->content.mark;

	if (seen->id.row != ZEBRA_TC_ROW_PEER_MARKER || seen->marks != ZEBRA_TC_MARKS_BYTE ||
	    !CHECK_FLAG(mark, ZEBRA_TC_MARK_OVERLAY))
		return 0;
	as_marked.id.index = (mark & ~ZEBRA_TC_MARK_OVERLAY) >> ZEBRA_TC_MARK_SHIFT;
	as_marked.key.handle += as_marked.id.index - seen->id.index;
	return seen_of_row(&as_marked) ? as_marked.id.index : 0;
}

/* ---- the evidence ---- */

static void can_use(struct zevpn_dp_evidence_dev *dev, uint8_t index)
{
	SET_FLAG(dev->use[index / 32], 1u << (index % 32));
}

static void can_everything_but_mark(struct zevpn_dp_evidence_dev *dev)
{
	dev->drop = true;
	dev->clear = true;
	memset(dev->use, 0xff, sizeof(dev->use));
}

static void can_everything(struct zevpn_dp_evidence_dev *dev)
{
	can_everything_but_mark(dev);
	dev->mark = true;
}

static void can_nothing(struct zevpn_dp_evidence_dev *dev)
{
	dev->mark = false;
	dev->drop = false;
	dev->clear = false;
	memset(dev->use, 0, sizeof(dev->use));
}

static bool could_nothing(const struct zevpn_dp_evidence_dev *dev)
{
	for (size_t i = 0; i < array_size(dev->use); i++)
		if (dev->use[i])
			return false;
	return dev->seen && !dev->mark && !dev->drop && !dev->clear;
}

static void can_row(struct zevpn_dp_evidence_dev *dev, struct zebra_tc_row_id id)
{
	switch (id.row) {
	case ZEBRA_TC_ROW_NONE:
	case ZEBRA_TC_ROW_SVC_DROP:
		break;
	case ZEBRA_TC_ROW_MARKER:
		dev->mark = true;
		break;
	case ZEBRA_TC_ROW_PEER_MARKER:
		dev->mark = true;
		can_use(dev, id.index);
		break;
	case ZEBRA_TC_ROW_JUMP:
	case ZEBRA_TC_ROW_NON_DF_DROP:
		dev->drop = true;
		break;
	case ZEBRA_TC_ROW_BIAS_DROP:
		dev->drop = true;
		can_use(dev, id.index);
		break;
	case ZEBRA_TC_ROW_CLEAR:
		dev->clear = true;
		break;
	}
}

static void can_seen(struct zevpn_dp_evidence_dev *dev, const struct zebra_tc_seen *seen,
		     bool bridge)
{
	uint8_t other;

	if (seen->id.row == ZEBRA_TC_ROW_NONE || seen->id.row == ZEBRA_TC_ROW_SVC_DROP)
		return;
	if (seen_of_row(seen)) {
		can_row(dev, seen->id);
		return;
	}
	other = seen_other_index(seen);
	if (other) {
		can_row(dev, seen->id);
		can_use(dev, other);
		return;
	}
	/* or a damaged clear would wait for itself to go, as the last that could mark */
	if (seen->id.row == ZEBRA_TC_ROW_CLEAR && bridge)
		can_everything_but_mark(dev);
	else
		can_everything(dev);
}

/* Where the device is in the array, or would be. */
static unsigned int evidence_at(const struct zevpn_dp_evidence *evidence, ifindex_t ifindex)
{
	unsigned int low = 0, high = darr_len(evidence->devs);

	while (low < high) {
		unsigned int mid = low + (high - low) / 2;

		if (evidence->devs[mid].ifindex < ifindex)
			low = mid + 1;
		else
			high = mid;
	}
	return low;
}

const struct zevpn_dp_evidence_dev *zevpn_dp_evidence_find(const struct zevpn_dp_evidence *evidence,
							   ifindex_t ifindex)
{
	unsigned int at = evidence_at(evidence, ifindex);

	if (at == darr_len(evidence->devs) || evidence->devs[at].ifindex != ifindex)
		return NULL;
	return &evidence->devs[at];
}

static void evidence_look(struct zevpn_dp_evidence_dev *dev, const struct zebra_tc_look *look,
			  bool bridge)
{
	bool old_drop = false;

	can_nothing(dev);
	for (unsigned int i = 0; i < darr_len(look->own); i++) {
		can_seen(dev, &look->own[i], bridge);
		if (look->own[i].id.row == ZEBRA_TC_ROW_NON_DF_DROP && seen_of_row(&look->own[i]))
			old_drop = true;
	}
	dev->old_drop = old_drop && (dev->old_drop || !dev->looked);
	dev->seen = true;
	dev->looked = true;
}

static void evidence_dev_step(struct zevpn_dp_evidence *evidence,
			      const struct zevpn_dp_evidence_event *event)
{
	unsigned int at = evidence_at(evidence, event->ifindex);
	bool known = zevpn_dp_evidence_find(evidence, event->ifindex);
	struct zevpn_dp_evidence_dev *dev = known ? &evidence->devs[at] : NULL;
	bool ended = event->kind == ZEVPN_DP_EVIDENCE_ENDED;
	/* a device nobody has looked at under this number */
	bool another = !ended && event->record && (!dev || dev->record != event->record);
	bool look = event->kind == ZEVPN_DP_EVIDENCE_LOOK && !another;
	bool good = look && look_good(event->look);
	enum tc_filter_parent hook;

	if (!dev) {
		if (ended || (look && !good))
			return;
		dev = darr_insert(evidence->devs, at);
		*dev = (struct zevpn_dp_evidence_dev){ .ifindex = event->ifindex };
		can_everything(dev);
	}
	if (another) {
		dev->seen = false;
		can_everything(dev);
	}
	dev->record = ended ? 0 : event->record;

	if (event->kind == ZEVPN_DP_EVIDENCE_PUT)
		can_row(dev, zebra_tc_row_of(&event->own->key, event->own->kind, false, &hook));
	if (good)
		evidence_look(dev, event->look, event->bridge && event->record);
	if ((good || ended) && !dev->record && could_nothing(dev))
		darr_remove(evidence->devs, at);
}

void zevpn_dp_evidence_step(struct zevpn_dp_evidence *evidence,
			    const struct zevpn_dp_evidence_event *event)
{
	switch (event->kind) {
	case ZEVPN_DP_EVIDENCE_QDISCS_READ:
		evidence->qdiscs = ZEVPN_DP_QDISCS_READ;
		break;
	case ZEVPN_DP_EVIDENCE_QDISCS_FAILED:
		if (evidence->qdiscs != ZEVPN_DP_QDISCS_READ)
			evidence->qdiscs = ZEVPN_DP_QDISCS_FAILED;
		break;
	case ZEVPN_DP_EVIDENCE_LISTED:
	case ZEVPN_DP_EVIDENCE_ENDED:
	case ZEVPN_DP_EVIDENCE_PUT:
	case ZEVPN_DP_EVIDENCE_LOOK:
		evidence_dev_step(evidence, event);
		break;
	}
}

static void list_add(ifindex_t **list, ifindex_t ifindex)
{
	if (ifindex != IFINDEX_INTERNAL)
		darr_push(*list, ifindex);
}

static int ifindex_cmp(const void *a, const void *b)
{
	const ifindex_t *x = a, *y = b;

	return numcmp(*x, *y);
}

static void list_unique(ifindex_t **list)
{
	unsigned int from, to = 0;

	if (!darr_len(*list))
		return;
	qsort(*list, darr_len(*list), sizeof(**list), ifindex_cmp);
	for (from = 1; from < darr_len(*list); from++)
		if ((*list)[from] != (*list)[to])
			(*list)[++to] = (*list)[from];
	darr_setlen(*list, to + 1);
}

ifindex_t *zevpn_dp_list(const struct zevpn_dp_facts *facts,
			 const struct zevpn_dp_evidence *evidence)
{
	ifindex_t *list = NULL;
	unsigned int i, j;

	for (i = 0; i < facts->es_count; i++) {
		ifindex_t bridge = es_bridge(facts, &facts->ess[i]);

		list_add(&list, facts->ess[i].port);
		list_add(&list, bridge);
		for (j = 0; bridge != IFINDEX_INTERNAL && j < facts->dev_count; j++)
			if (dev_vxlan(&facts->devs[j]) && dev_bridge(&facts->devs[j]) == bridge)
				list_add(&list, facts->devs[j].ifindex);
	}
	for (i = 0; i < darr_len(evidence->devs); i++) {
		const struct zevpn_dp_evidence_dev *dev = &evidence->devs[i];

		if (could_nothing(dev))
			continue;
		list_add(&list, dev->ifindex);
		list_add(&list, dev_bridge(facts_dev(facts, dev->ifindex)));
	}
	list_unique(&list);
	return list;
}

/* ---- the indexes ---- */

uint8_t zevpn_dp_index_of(const struct zevpn_dp_indexes *indexes, const struct ipaddr *vtep)
{
	for (unsigned int i = 1; i <= indexes->pool; i++)
		if (!vtep_none(&indexes->idx[i].vtep) &&
		    ipaddr_is_same(&indexes->idx[i].vtep, vtep))
			return i;
	return 0;
}

static bool vtep_is_peer(const struct zevpn_dp_facts *facts, const struct ipaddr *vtep)
{
	for (unsigned int i = 0; i < facts->es_count; i++)
		for (unsigned int j = 0; j < es_peers(&facts->ess[i]); j++)
			if (ipaddr_is_same(&facts->ess[i].role.peers[j], vtep))
				return true;
	return false;
}

/*
 * The address the peer markers of the pass give the index, NULL if there is
 * none or if they give two.
 */
static const struct ipaddr *index_shown(const struct zevpn_dp_pass *pass, uint8_t index)
{
	const struct ipaddr *vtep = NULL;

	for (unsigned int i = 0; i < pass->look_count; i++) {
		const struct zebra_tc_look *look = &pass->looks[i];

		for (unsigned int j = 0; look_good(look) && j < darr_len(look->own); j++) {
			const struct zebra_tc_seen *seen = &look->own[j];

			if (seen->id.row != ZEBRA_TC_ROW_PEER_MARKER || seen->id.index != index ||
			    !seen_of_row(seen))
				continue;
			if (vtep && !ipaddr_is_same(vtep, &seen->content.tunnel_src))
				return NULL;
			vtep = &seen->content.tunnel_src;
		}
	}
	return vtep;
}

/* A device that was not read yet says nothing here, it only stops the giving. */
static bool index_used(const struct zevpn_dp_indexes *indexes, const struct zevpn_dp_facts *facts,
		       const struct zevpn_dp_evidence *evidence, uint8_t index)
{
	const struct ipaddr *vtep = &indexes->idx[index].vtep;

	for (unsigned int i = 0; i < darr_len(evidence->devs); i++)
		if (evidence->devs[i].seen && zevpn_dp_can_use(&evidence->devs[i], index))
			return true;
	return !vtep_none(vtep) && vtep_is_peer(facts, vtep);
}

static bool evidence_whole(const struct zevpn_dp_evidence *evidence)
{
	for (unsigned int i = 0; i < darr_len(evidence->devs); i++)
		if (!evidence->devs[i].seen)
			return false;
	return evidence->qdiscs == ZEVPN_DP_QDISCS_READ;
}

/* The index that is free longest and has rested, 0: none. */
static uint8_t index_rested(const struct zevpn_dp_indexes *indexes, int64_t now)
{
	uint8_t best = 0;

	for (unsigned int i = 1; i <= indexes->pool; i++) {
		const struct zevpn_dp_index *idx = &indexes->idx[i];

		if (idx->free_since && idx->free_passes >= ZEVPN_DP_INDEX_REST_PASSES &&
		    now - idx->free_since >= ZEVPN_DP_INDEX_REST &&
		    (!best || idx->free_since < indexes->idx[best].free_since))
			best = i;
	}
	return best;
}

static bool indexes_give(struct zevpn_dp_indexes *indexes, const struct zevpn_dp_facts *facts,
			 bool whole, int64_t now)
{
	bool waits = false;

	for (unsigned int i = 0; i < facts->es_count; i++) {
		const struct zevpn_dp_es *es = &facts->ess[i];

		for (unsigned int j = 0; j < es_peers(es); j++) {
			uint8_t index;

			if (zevpn_dp_index_of(indexes, &es->role.peers[j]))
				continue;
			index = whole ? index_rested(indexes, now) : 0;
			if (index)
				indexes->idx[index] = (struct zevpn_dp_index){
					.vtep = es->role.peers[j],
				};
			else
				waits = true;
		}
	}
	return waits;
}

int64_t zevpn_dp_index_step(struct zevpn_dp_indexes *indexes, const struct zevpn_dp_facts *facts,
			    const struct zevpn_dp_evidence *evidence,
			    const struct zevpn_dp_pass *pass)
{
	bool whole = evidence_whole(evidence);
	int64_t due = 0;
	unsigned int i;

	for (i = 1; i <= indexes->pool; i++) {
		const struct ipaddr *vtep;

		if (!vtep_none(&indexes->idx[i].vtep))
			continue;
		vtep = index_shown(pass, i);
		if (vtep && !zevpn_dp_index_of(indexes, vtep))
			indexes->idx[i].vtep = *vtep;
	}
	for (i = 1; i <= indexes->pool; i++) {
		struct zevpn_dp_index *idx = &indexes->idx[i];

		if (index_used(indexes, facts, evidence, i)) {
			idx->free_since = 0;
			idx->free_passes = 0;
		} else if (idx->free_since) {
			idx->free_passes++;
		} else {
			idx->free_since = pass->ended;
		}
	}
	if (!indexes_give(indexes, facts, whole, pass->ended) || !whole)
		return 0;
	for (i = 1; i <= indexes->pool; i++) {
		int64_t rested = indexes->idx[i].free_since + ZEVPN_DP_INDEX_REST;

		if (!indexes->idx[i].free_since)
			continue;
		rested = MAX(rested, pass->ended);
		due = due ? MIN(due, rested) : rested;
	}
	return due;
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
