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

/* ---- what is wanted ---- */

/* A device of the facts, and what this pass says of it. */
struct dp_dev {
	const struct zevpn_dp_dev *dev;
	/* the good look at it, NULL: none in this pass */
	const struct zebra_tc_look *look;
	/* the interface of a segment: nobody knows yet whether it is this device */
	bool port_unknown;
	/* a bridge: with a VXLAN device, with one that can have markers */
	bool vxlan;
	bool single;
	/* a bridge: with the port of a segment that needs filters */
	bool active;
	/* a bridge: both its clears were shown right */
	bool cleared;
};

struct dp_want {
	ifindex_t ifindex;
	struct zebra_tc_own own;
};

struct dp_ctx {
	const struct zevpn_dp_view *view;
	/* darrs: as the devices of the facts, and by device and key */
	struct dp_dev *devs;
	struct dp_want *wants;
	/* a marker gives the index an address, and the index did not take it over */
	bool disputed[ZEBRA_TC_INDEX_MAX + 1];
};

static struct dp_dev *ctx_dev(const struct dp_ctx *ctx, ifindex_t ifindex)
{
	const struct zevpn_dp_dev *dev = facts_dev(ctx->view->facts, ifindex);

	return dev ? &ctx->devs[dev - ctx->view->facts->devs] : NULL;
}

/* The bridge the device is in, NULL: in none, or nobody knows. */
static struct dp_dev *ctx_bridge(const struct dp_ctx *ctx, const struct zevpn_dp_dev *dev)
{
	ifindex_t bridge = dev_bridge(dev);

	return bridge == IFINDEX_INTERNAL ? NULL : ctx_dev(ctx, bridge);
}

static const struct zebra_tc_look *pass_look(const struct zevpn_dp_pass *pass, ifindex_t ifindex)
{
	unsigned int low = 0, high = pass->look_count;

	while (low < high) {
		unsigned int mid = low + (high - low) / 2;

		if (pass->looks[mid].ifindex < ifindex)
			low = mid + 1;
		else
			high = mid;
	}
	if (low == pass->look_count || pass->looks[low].ifindex != ifindex)
		return NULL;
	return &pass->looks[low];
}

static int key_cmp(const struct zebra_tc_key *a, const struct zebra_tc_key *b)
{
	if (a->parent != b->parent)
		return numcmp(a->parent, b->parent);
	if (a->chain != b->chain)
		return numcmp(a->chain, b->chain);
	if (a->pref != b->pref)
		return numcmp(a->pref, b->pref);
	if (a->protocol != b->protocol)
		return numcmp(a->protocol, b->protocol);
	return numcmp(a->handle, b->handle);
}

/* The filter of the key and kind that was shown, NULL: none. */
static const struct zebra_tc_seen *look_find(const struct zebra_tc_look *look,
					     const struct zebra_tc_own *own)
{
	for (unsigned int i = 0; i < darr_len(look->own); i++)
		if (look->own[i].kind == own->kind && !key_cmp(&look->own[i].key, &own->key))
			return &look->own[i];
	return NULL;
}

/* A filter for the egress on a plain ingress qdisc takes the frames that arrive. */
static bool seen_misplaced(const struct zebra_tc_look *look, const struct zebra_tc_seen *seen)
{
	return look->place == ZEBRA_TC_PLACE_INGRESS &&
	       seen->key.parent == TC_FILTER_PARENT_CLSACT_EGRESS;
}

/* The filter was shown where it has to be, with the content it has to have. */
static bool look_right(const struct zebra_tc_look *look, const struct zebra_tc_own *own)
{
	const struct zebra_tc_seen *seen = look_find(look, own);

	return seen && !seen_misplaced(look, seen) &&
	       zebra_tc_fits(own, seen) != ZEBRA_TC_FIT_OTHER;
}

static bool look_cleared(const struct zebra_tc_look *look)
{
	struct zebra_tc_own in, out;

	zebra_tc_own_make(&in, ZEBRA_TC_ROW_CLEAR, TC_FILTER_PARENT_CLSACT_INGRESS, 0, NULL);
	zebra_tc_own_make(&out, ZEBRA_TC_ROW_CLEAR, TC_FILTER_PARENT_CLSACT_EGRESS, 0, NULL);
	return look_right(look, &in) && look_right(look, &out);
}

/*
 * The segment needs filters: its port is a bond in a bridge with a VXLAN device,
 * outside bypass, and the node has an originator address.
 */
static bool es_active(const struct dp_ctx *ctx, const struct zevpn_dp_es *es)
{
	const struct dp_dev *port = es->port_known ? ctx_dev(ctx, es->port) : NULL;
	const struct dp_dev *bridge = port ? ctx_bridge(ctx, port->dev) : NULL;

	return bridge && bridge->vxlan && port->dev->kind == ZEVPN_DP_KIND_BOND &&
	       es->role.role != ZEVPN_ROLE_NONE && es->role.reason != ZEVPN_ROLE_BYPASS &&
	       es->role.reason != ZEVPN_ROLE_NOT_READY;
}

static void want_add(struct dp_ctx *ctx, ifindex_t ifindex, enum zebra_tc_row row,
		     enum tc_filter_parent hook, uint8_t index, const struct ipaddr *vtep)
{
	struct dp_want want = { .ifindex = ifindex };

	if (zebra_tc_own_make(&want.own, row, hook, index, vtep))
		darr_push(ctx->wants, want);
}

static void want_port(struct dp_ctx *ctx, const struct zevpn_dp_es *es)
{
	const enum tc_filter_parent hook = TC_FILTER_PARENT_CLSACT_EGRESS;
	bool drops = es->role.role == ZEVPN_ROLE_NOT_DF;

	if (drops)
		want_add(ctx, es->port, ZEBRA_TC_ROW_NON_DF_DROP, hook, 0, NULL);
	for (unsigned int i = 0; i < es_peers(es); i++) {
		uint8_t index = zevpn_dp_index_of(ctx->view->indexes, &es->role.peers[i]);

		if (!index)
			continue;
		want_add(ctx, es->port, ZEBRA_TC_ROW_BIAS_DROP, hook, index, NULL);
		drops = true;
	}
	if (drops)
		want_add(ctx, es->port, ZEBRA_TC_ROW_JUMP, hook, 0, NULL);
}

static void want_markers(struct dp_ctx *ctx, const struct zevpn_dp_es *es, ifindex_t ifindex)
{
	const enum tc_filter_parent hook = TC_FILTER_PARENT_CLSACT_INGRESS;

	want_add(ctx, ifindex, ZEBRA_TC_ROW_MARKER, hook, 0, NULL);
	for (unsigned int i = 0; i < es_peers(es); i++) {
		const struct ipaddr *vtep = &es->role.peers[i];
		uint8_t index = zevpn_dp_index_of(ctx->view->indexes, vtep);

		if (index)
			want_add(ctx, ifindex, ZEBRA_TC_ROW_PEER_MARKER, hook, index, vtep);
	}
}

/* Marks go in only where this pass showed that they are taken out again. */
static void want_es(struct dp_ctx *ctx, const struct zevpn_dp_es *es)
{
	const struct dp_dev *bridge = ctx_bridge(ctx, ctx_dev(ctx, es->port)->dev);
	ifindex_t ifindex = bridge->dev->ifindex;

	want_port(ctx, es);
	if (!bridge->single)
		return;
	want_add(ctx, ifindex, ZEBRA_TC_ROW_CLEAR, TC_FILTER_PARENT_CLSACT_INGRESS, 0, NULL);
	want_add(ctx, ifindex, ZEBRA_TC_ROW_CLEAR, TC_FILTER_PARENT_CLSACT_EGRESS, 0, NULL);
	for (unsigned int i = 0; bridge->cleared && i < darr_len(ctx->devs); i++) {
		const struct zevpn_dp_dev *dev = ctx->devs[i].dev;

		if (dev->kind == ZEVPN_DP_KIND_VXLAN_SINGLE && dev_bridge(dev) == ifindex)
			want_markers(ctx, es, dev->ifindex);
	}
}

static int want_cmp(const void *a, const void *b)
{
	const struct dp_want *x = a, *y = b;

	if (x->ifindex != y->ifindex)
		return numcmp(x->ifindex, y->ifindex);
	return key_cmp(&x->own.key, &y->own.key);
}

static void wants_unique(struct dp_ctx *ctx)
{
	unsigned int from, to = 0;

	if (!darr_len(ctx->wants))
		return;
	qsort(ctx->wants, darr_len(ctx->wants), sizeof(*ctx->wants), want_cmp);
	for (from = 1; from < darr_len(ctx->wants); from++)
		if (want_cmp(&ctx->wants[from], &ctx->wants[to]))
			ctx->wants[++to] = ctx->wants[from];
	darr_setlen(ctx->wants, to + 1);
}

/* The filter wanted at the key of what was seen, NULL: none. */
static const struct zebra_tc_own *want_find(const struct dp_ctx *ctx, ifindex_t ifindex,
					    const struct zebra_tc_seen *seen)
{
	const struct dp_want key = { .ifindex = ifindex, .own = { .key = seen->key } };
	const struct dp_want *want;

	if (!darr_len(ctx->wants))
		return NULL;
	want = bsearch(&key, ctx->wants, darr_len(ctx->wants), sizeof(key), want_cmp);
	return want ? &want->own : NULL;
}

static void ctx_devs(struct dp_ctx *ctx)
{
	const struct zevpn_dp_facts *facts = ctx->view->facts;
	unsigned int i;

	for (i = 0; i < facts->dev_count; i++) {
		struct dp_dev dev = { .dev = &facts->devs[i] };

		dev.look = pass_look(ctx->view->pass, facts->devs[i].ifindex);
		if (dev.look && !look_good(dev.look))
			dev.look = NULL;
		dev.cleared = dev.look && dev.dev->kind == ZEVPN_DP_KIND_BRIDGE &&
			      look_cleared(dev.look);
		darr_push(ctx->devs, dev);
	}
	for (i = 0; i < facts->dev_count; i++) {
		struct dp_dev *bridge = ctx_bridge(ctx, &facts->devs[i]);

		if (!bridge || !dev_vxlan(&facts->devs[i]))
			continue;
		bridge->vxlan = true;
		if (facts->devs[i].kind == ZEVPN_DP_KIND_VXLAN_SINGLE)
			bridge->single = true;
	}
	for (i = 0; i < facts->es_count; i++) {
		struct dp_dev *port = ctx_dev(ctx, facts->ess[i].port);

		if (port && !facts->ess[i].port_known)
			port->port_unknown = true;
		if (es_active(ctx, &facts->ess[i]))
			ctx_bridge(ctx, port->dev)->active = true;
	}
}

static void ctx_disputed(struct dp_ctx *ctx)
{
	const struct zevpn_dp_pass *pass = ctx->view->pass;

	for (unsigned int i = 0; i < pass->look_count; i++) {
		const struct zebra_tc_look *look = &pass->looks[i];

		for (unsigned int j = 0; look_good(look) && j < darr_len(look->own); j++) {
			const struct zebra_tc_seen *seen = &look->own[j];

			if (seen->id.row == ZEBRA_TC_ROW_PEER_MARKER && seen_of_row(seen) &&
			    vtep_none(&ctx->view->indexes->idx[seen->id.index].vtep))
				ctx->disputed[seen->id.index] = true;
		}
	}
}

static void ctx_init(struct dp_ctx *ctx, const struct zevpn_dp_view *view)
{
	memset(ctx, 0, sizeof(*ctx));
	ctx->view = view;
	ctx_devs(ctx);
	ctx_disputed(ctx);
	for (unsigned int i = 0; i < view->facts->es_count; i++)
		if (es_active(ctx, &view->facts->ess[i]))
			want_es(ctx, &view->facts->ess[i]);
	wants_unique(ctx);
}

static void ctx_fini(struct dp_ctx *ctx)
{
	darr_free(ctx->devs);
	darr_free(ctx->wants);
}

/* ---- what becomes of a filter that was shown ---- */

enum dp_fate {
	/* wanted, and as it has to be */
	DP_RIGHT,
	/* it is deleted */
	DP_GOES,
	/* a marker: whether its bridge clears the mark is not known in this pass */
	DP_UNDECIDED,
	/* it stays until the start is over */
	DP_START,
	/* a clear: it stays while something could mark */
	DP_WAITS,
	/* it stays while a fact of its device is not known */
	DP_NOT_KNOWN,
};

static bool row_marks(enum zebra_tc_row row)
{
	return row == ZEBRA_TC_ROW_MARKER || row == ZEBRA_TC_ROW_PEER_MARKER;
}

/* The kind of device has such a row. */
static bool row_of_kind(enum zebra_tc_row row, const struct zevpn_dp_dev *dev)
{
	if (row_marks(row))
		return dev_vxlan(dev);
	return dev->kind == (row == ZEBRA_TC_ROW_CLEAR ? ZEVPN_DP_KIND_BRIDGE : ZEVPN_DP_KIND_BOND);
}

static bool dp_dev_unknown(const struct dp_dev *dev)
{
	return !dev || dev->port_unknown || !dev->dev->bridge_known ||
	       dev->dev->kind == ZEVPN_DP_KIND_VXLAN_UNKNOWN;
}

/* This pass showed that a mark of the device is not taken out in its bridge. */
static bool dp_dev_uncleared(const struct dp_ctx *ctx, const struct dp_dev *dev)
{
	const struct dp_dev *bridge = dev ? ctx_bridge(ctx, dev->dev) : NULL;

	return bridge && bridge->look && !bridge->cleared;
}

static bool marker_undecided(const struct dp_ctx *ctx, const struct dp_dev *dev)
{
	const struct dp_dev *bridge = dev ? ctx_bridge(ctx, dev->dev) : NULL;

	return bridge && dev->dev->kind == ZEVPN_DP_KIND_VXLAN_SINGLE && bridge->active &&
	       !bridge->look;
}

/*
 * A filter zebra could have written for the indexes as they are. An index with
 * two addresses is nobody's, and an address has one index.
 */
static bool seen_possible(const struct dp_ctx *ctx, const struct zebra_tc_seen *seen)
{
	uint8_t index = seen->id.index;

	if (!seen_of_row(seen) || ctx->disputed[index])
		return false;
	return seen->id.row != ZEBRA_TC_ROW_PEER_MARKER ||
	       ipaddr_is_same(&ctx->view->indexes->idx[index].vtep, &seen->content.tunnel_src);
}

/*
 * Something could still mark in the bridge: *who, or IFINDEX_INTERNAL for the
 * read of the qdiscs that is not there yet.
 */
static bool clear_waits(const struct dp_ctx *ctx, ifindex_t bridge, ifindex_t *who)
{
	const struct zevpn_dp_evidence *evidence = ctx->view->evidence;

	*who = IFINDEX_INTERNAL;
	if (evidence->qdiscs != ZEVPN_DP_QDISCS_READ)
		return true;
	for (unsigned int i = 0; i < darr_len(evidence->devs); i++) {
		const struct zevpn_dp_evidence_dev *known = &evidence->devs[i];
		const struct zevpn_dp_dev *dev = facts_dev(ctx->view->facts, known->ifindex);

		if (!known->mark)
			continue;
		*who = known->ifindex;
		if (known->ifindex == bridge || !dev || !dev->bridge_known || dev->bridge == bridge)
			return true;
	}
	return false;
}

static enum dp_fate clear_fate(const struct dp_ctx *ctx, const struct dp_dev *dev, bool wanted,
			       const struct zebra_tc_seen *seen, ifindex_t *who)
{
	if (!dev)
		return DP_NOT_KNOWN;
	if (dev->dev->kind != ZEVPN_DP_KIND_BRIDGE)
		return DP_GOES;
	if (!wanted && seen_of_row(seen)) {
		if (dp_dev_unknown(dev))
			return DP_NOT_KNOWN;
		if (!ctx->view->loop->start_over)
			return DP_START;
	}
	return clear_waits(ctx, dev->dev->ifindex, who) ? DP_WAITS : DP_GOES;
}

static enum dp_fate seen_fate(const struct dp_ctx *ctx, const struct zebra_tc_look *look,
			      const struct zebra_tc_seen *seen, ifindex_t *who)
{
	const struct zebra_tc_own *want = want_find(ctx, look->ifindex, seen);
	const struct dp_dev *dev = ctx_dev(ctx, look->ifindex);
	const struct zevpn_dp_evidence_dev *known;
	enum zebra_tc_row row = seen->id.row;
	bool unknown = dp_dev_unknown(dev);

	if (row_marks(row) && marker_undecided(ctx, dev))
		return DP_UNDECIDED;
	if (want && !seen_misplaced(look, seen) && zebra_tc_fits(want, seen) != ZEBRA_TC_FIT_OTHER)
		return DP_RIGHT;
	if (row == ZEBRA_TC_ROW_CLEAR)
		return clear_fate(ctx, dev, want, seen, who);
	if (row == ZEBRA_TC_ROW_NON_DF_DROP && unknown && seen_of_row(seen))
		return DP_NOT_KNOWN;

	/* what nobody will want in this place, or what does harm there now */
	if (!seen_possible(ctx, seen) || seen_misplaced(look, seen) ||
	    (dev && !row_of_kind(row, dev->dev)) || (row_marks(row) && dp_dev_uncleared(ctx, dev)))
		return DP_GOES;
	if (unknown)
		return DP_NOT_KNOWN;
	if (ctx->view->loop->start_over)
		return DP_GOES;
	known = zevpn_dp_evidence_find(ctx->view->evidence, look->ifindex);
	if (row == ZEBRA_TC_ROW_NON_DF_DROP && !(known && known->old_drop))
		return DP_GOES;
	return DP_START;
}

/* ---- the plan of a pass ---- */

static struct zevpn_dp_tried_for tried_for(const struct zevpn_dp_facts *facts, ifindex_t ifindex)
{
	const struct zevpn_dp_dev *dev = facts_dev(facts, ifindex);
	struct zevpn_dp_tried_for tried = { .dev = { .ifindex = ifindex } };

	if (dev)
		tried.dev = *dev;
	for (unsigned int i = 0; i < facts->es_count; i++)
		if (facts->ess[i].port == ifindex)
			tried.es_changes = facts->ess[i].changes;
	return tried;
}

static bool tried_for_same(const struct zevpn_dp_tried_for *a, const struct zevpn_dp_tried_for *b)
{
	return a->es_changes == b->es_changes && a->dev.record == b->dev.record &&
	       a->dev.kind == b->dev.kind && a->dev.bridge_known == b->dev.bridge_known &&
	       a->dev.bridge == b->dev.bridge;
}

static struct zevpn_dp_loop_dev *loop_dev(const struct zevpn_dp_loop *loop, ifindex_t ifindex)
{
	for (unsigned int i = 0; i < darr_len(loop->devs); i++)
		if (loop->devs[i].ifindex == ifindex)
			return &loop->devs[i];
	return NULL;
}

/*
 * The time until which a write on the device is held, 0: it is not. A marker
 * without a clear does harm: its delete is held a second at most.
 */
static int64_t write_held(const struct zevpn_dp_view *view, ifindex_t ifindex, bool uncleared,
			  int64_t now)
{
	const struct zevpn_dp_loop_dev *dev = loop_dev(view->loop, ifindex);
	struct zevpn_dp_tried_for tried = tried_for(view->facts, ifindex);
	int64_t until;

	if (!dev || !tried_for_same(&dev->tried_for, &tried))
		return 0;
	until = dev->held_until;
	if (uncleared)
		until = MIN(until, dev->last_try + ZEVPN_DP_HOLD_MARKER);
	return now < until ? until : 0;
}

/* The write is the delete of a marker: the one kind a hold keeps shorter. */
static bool write_unmarks(const struct zevpn_dp_write *write)
{
	enum tc_filter_parent hook;

	return write->op == ZEVPN_DP_DELETE &&
	       row_marks(zebra_tc_row_of(&write->own.key, write->own.kind, false, &hook).row);
}

static void plan_delete(struct zevpn_dp_write **writes, const struct zebra_tc_look *look,
			const struct zebra_tc_seen *seen)
{
	struct zevpn_dp_write write = {
		.ifindex = look->ifindex,
		.op = ZEVPN_DP_DELETE,
		.own = { .key = seen->key, .kind = seen->kind },
	};

	/* a dump that was read while the filters changed can hold one twice */
	for (unsigned int i = 0; i < darr_len(*writes); i++)
		if ((*writes)[i].own.kind == seen->kind &&
		    !key_cmp(&(*writes)[i].own.key, &seen->key))
			return;
	darr_push(*writes, write);
}

static bool content_blocks(const struct zebra_tc_content *seen, const struct zebra_tc_own *own)
{
	if (own->kind == ZEBRA_TC_KIND_FW)
		return seen->fw_mask != own->content.fw_mask;
	return seen->match == own->content.match &&
	       ipaddr_is_same(&seen->tunnel_src, &own->content.tunnel_src);
}

/*
 * A filter with another handle keeps the kernel from taking this one: flower
 * takes a match once in a preference, fw one mask. It is deleted in this pass:
 * an address has one index, and each row one mask.
 */
static bool put_blocked(const struct zebra_tc_look *look, const struct zebra_tc_own *own)
{
	for (unsigned int i = 0; i < darr_len(look->own); i++) {
		const struct zebra_tc_seen *seen = &look->own[i];

		if (seen->key.parent == own->key.parent && seen->key.chain == own->key.chain &&
		    seen->key.pref == own->key.pref && seen->kind == own->kind &&
		    content_blocks(&seen->content, own))
			return true;
	}
	return false;
}

static bool hook_shared(const struct zebra_tc_look *look, enum tc_filter_parent hook)
{
	return hook == TC_FILTER_PARENT_CLSACT_INGRESS ? look->shared_ingress : look->shared_egress;
}

/* What the device needs, by what the look showed: a darr. */
static struct zevpn_dp_write *plan_dev(const struct dp_ctx *ctx, const struct zebra_tc_look *look)
{
	struct zevpn_dp_write *writes = NULL;
	unsigned int i;
	ifindex_t who;

	if (look->place == ZEBRA_TC_PLACE_NO_DEVICE)
		return NULL;
	for (i = 0; i < darr_len(look->own); i++)
		if (look->own[i].id.row != ZEBRA_TC_ROW_SVC_DROP &&
		    seen_fate(ctx, look, &look->own[i], &who) == DP_GOES)
			plan_delete(&writes, look, &look->own[i]);
	for (i = 0; i < darr_len(ctx->wants); i++) {
		const struct zebra_tc_own *own = &ctx->wants[i].own;
		struct zevpn_dp_write write = { .ifindex = look->ifindex };

		if (ctx->wants[i].ifindex != look->ifindex)
			continue;
		if (look->place == ZEBRA_TC_PLACE_NONE) {
			write.op = ZEVPN_DP_CLSACT;
			darr_push(writes, write);
			break;
		}
		if (look->place != ZEBRA_TC_PLACE_CLSACT || hook_shared(look, own->key.parent) ||
		    look_find(look, own) || put_blocked(look, own))
			continue;
		write.op = ZEVPN_DP_PUT;
		write.own = *own;
		darr_push(writes, write);
	}
	return writes;
}

void zevpn_dp_plan_fini(struct zevpn_dp_plan *plan)
{
	darr_free(plan->writes);
	darr_free(plan->needing);
}

void zevpn_dp_decide(struct zevpn_dp_plan *plan, const struct zevpn_dp_view *view, int64_t now)
{
	struct dp_ctx ctx;

	memset(plan, 0, sizeof(*plan));
	ctx_init(&ctx, view);
	for (unsigned int i = 0; i < view->pass->look_count; i++) {
		const struct zebra_tc_look *look = &view->pass->looks[i];
		struct zevpn_dp_write *writes = look_good(look) ? plan_dev(&ctx, look) : NULL;
		bool uncleared = dp_dev_uncleared(&ctx, ctx_dev(&ctx, look->ifindex));

		if (darr_len(writes))
			darr_push(plan->needing, look->ifindex);
		for (unsigned int j = 0; j < darr_len(writes); j++) {
			int64_t until = write_held(view, look->ifindex,
						   uncleared && write_unmarks(&writes[j]), now);

			if (!until)
				darr_push(plan->writes, writes[j]);
			else if (!plan->held_until || until < plan->held_until)
				plan->held_until = until;
		}
		darr_free(writes);
	}
	ctx_fini(&ctx);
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
