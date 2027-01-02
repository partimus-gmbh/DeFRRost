// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What this node does with the broadcast and multicast of an Ethernet
 * segment, decided without I/O.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/darr.h"
#include "lib/evpn_df_word.h"

#include "zebra/zebra_evpn_mh_dp_fsm.h"
#include "zebra/zebra_evpn_pace.h"

static void role_peers(const struct zevpn_role_facts *facts, struct zevpn_role_answer *answer)
{
	unsigned int i;

	for (i = 0; i < facts->peer_count; i++) {
		if (facts->peers[i].leaving || !facts->peers[i].es_route)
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
	enum evpn_df_extent extent;

	memset(answer, 0, sizeof(*answer));

	if (!facts->local) {
		answer->role = ZEVPN_ROLE_NONE;
		answer->reason = ZEVPN_ROLE_REMOTE;
		return;
	}
	if (facts->bypass) {
		answer->role = ZEVPN_ROLE_DF;
		answer->reason = ZEVPN_ROLE_BYPASS;
		return;
	}

	role_peers(facts, answer);
	answer->role = ZEVPN_ROLE_NOT_DF;
	if (!facts->up) {
		answer->reason = ZEVPN_ROLE_DOWN;
		return;
	}
	extent = evpn_df_extent(false, facts->evis, facts->evis_forwarding);
	if (extent == EVPN_DF_FOR_ALL)
		answer->role = ZEVPN_ROLE_DF;
	answer->some = extent == EVPN_DF_FOR_SOME;
	if (!facts->evis_announced)
		answer->reason = ZEVPN_ROLE_NO_EVI;
	else
		answer->reason = facts->evis_said ? ZEVPN_ROLE_ELECTED : ZEVPN_ROLE_NO_WORD;
	answer->said_all = answer->reason == ZEVPN_ROLE_ELECTED &&
			   facts->evis_said == facts->evis && !facts->evis_kept;
}

const char *zevpn_role_reason_text(enum zevpn_role_reason reason)
{
	switch (reason) {
	case ZEVPN_ROLE_REMOTE:
		return "not local";
	case ZEVPN_ROLE_BYPASS:
		return "bypass";
	case ZEVPN_ROLE_DOWN:
		return "down";
	case ZEVPN_ROLE_NO_EVI:
		return "no EVI";
	case ZEVPN_ROLE_NO_WORD:
		return "no word of bgpd";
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
		/* the port as a whole is closed only if each EVI is */
		want.non_df = answer->role == ZEVPN_ROLE_NOT_DF && !answer->some;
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

/* The segment whose port the device is, NULL: none. */
static const struct zevpn_dp_es *facts_es(const struct zevpn_dp_facts *facts, ifindex_t ifindex)
{
	for (unsigned int i = 0; i < facts->es_count; i++)
		if (facts->ess[i].port == ifindex)
			return &facts->ess[i];
	return NULL;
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

/*
 * The bridge at whose ports the filters of the device take part: it is that, with
 * the clears, or a VXLAN device there, with the markers. IFINDEX_INTERNAL: none.
 */
static ifindex_t dev_serves(const struct zevpn_dp_dev *dev)
{
	if (dev && dev->kind == ZEVPN_DP_KIND_BRIDGE)
		return dev->ifindex;
	return dev && dev_vxlan(dev) ? dev_bridge(dev) : IFINDEX_INTERNAL;
}

/* The bridge of the segment's port, IFINDEX_INTERNAL as above. */
static ifindex_t es_bridge(const struct zevpn_dp_facts *facts, const struct zevpn_dp_es *es)
{
	return es->port_known ? dev_bridge(facts_dev(facts, es->port)) : IFINDEX_INTERNAL;
}

/* The peers that can be filtered. */
static unsigned int es_peers(const struct zevpn_dp_es *es)
{
	if (es->closed)
		return 0;
	return zevpn_role_too_many_peers(&es->role) ? 0 : es->role.peer_count;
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

static bool look_good(const struct zebra_tc_look *look)
{
	return !look->error && look->place != ZEBRA_TC_PLACE_UNKNOWN;
}

/* ---- the looks that are out ---- */

void zevpn_dp_looks_add(struct zevpn_dp_looks *looks, ifindex_t ifindex)
{
	darr_appendz(looks->looks)->ifindex = ifindex;
	*darr_append(looks->records) = 0;
}

int zevpn_dp_looks_at(const struct zevpn_dp_looks *looks, ifindex_t ifindex)
{
	int from = 0, to = darr_len(looks->looks);

	while (from < to) {
		int at = from + (to - from) / 2;

		if (looks->looks[at].ifindex == ifindex)
			return at;
		if (looks->looks[at].ifindex < ifindex)
			from = at + 1;
		else
			to = at;
	}
	return -1;
}

void zevpn_dp_looks_sent(struct zevpn_dp_looks *looks, ifindex_t ifindex, int64_t record)
{
	looks->records[zevpn_dp_looks_at(looks, ifindex)] = record;
}

/* sent: the record when the look went out, now: the one that the device has */
static bool look_about(int64_t sent, int64_t now)
{
	return !now || sent == now;
}

bool zevpn_dp_looks_about(const struct zevpn_dp_looks *looks, ifindex_t ifindex, int64_t record)
{
	int at = zevpn_dp_looks_at(looks, ifindex);

	return at >= 0 && look_about(looks->records[at], record);
}

void zevpn_dp_looks_fini(struct zevpn_dp_looks *looks)
{
	struct zebra_tc_look *look;

	darr_foreach_p (looks->looks, look)
		zebra_tc_look_fini(look);
	darr_free(looks->looks);
	darr_free(looks->records);
}

/*
 * What the look shows is what the device of now has. Not so if another one had
 * its number when the pass asked: then nobody has looked at this one.
 */
static bool look_of_dev(const struct zevpn_dp_facts *facts, const struct zevpn_dp_pass *pass,
			const struct zebra_tc_look *look)
{
	const struct zevpn_dp_dev *dev = facts_dev(facts, look->ifindex);

	return !dev || look_about(pass->records[look - pass->looks], dev->record);
}

/* ---- the content of a filter that was seen ---- */

/* Whether it is what its row writes. A peer marker's address is taken as it is. */
static enum zebra_tc_fit seen_fit(const struct zebra_tc_seen *seen)
{
	struct zebra_tc_own own;

	return zebra_tc_own_make(&own, seen->id.row, seen->key.parent, seen->id.index,
				 &seen->content.tunnel_src)
		       ? zebra_tc_fits(&own, seen)
		       : ZEBRA_TC_FIT_OTHER;
}

static bool seen_of_row(const struct zebra_tc_seen *seen)
{
	return seen_fit(seen) != ZEBRA_TC_FIT_OTHER;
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
	dev->clear_marks = false;
	dev->drop = false;
	dev->clear = false;
	dev->lacp = false;
	memset(dev->use, 0, sizeof(dev->use));
}

static bool could_nothing(const struct zevpn_dp_evidence_dev *dev)
{
	for (size_t i = 0; i < array_size(dev->use); i++)
		if (dev->use[i])
			return false;
	return dev->seen && !dev->mark && !dev->drop && !dev->clear && !dev->lacp;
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
	case ZEBRA_TC_ROW_JUMP_MISS:
	case ZEBRA_TC_ROW_OVERLAY_ACCEPT:
	case ZEBRA_TC_ROW_OVERLAY_TAGGED_DROP:
	case ZEBRA_TC_ROW_NON_DF_DROP:
	case ZEBRA_TC_ROW_ACCEPT:
	case ZEBRA_TC_ROW_TAGGED_DROP:
	case ZEBRA_TC_ROW_ALL_DROP:
		dev->drop = true;
		break;
	case ZEBRA_TC_ROW_BIAS_DROP:
		dev->drop = true;
		can_use(dev, id.index);
		break;
	case ZEBRA_TC_ROW_CLEAR:
		dev->clear = true;
		break;
	case ZEBRA_TC_ROW_LACP_OUT_OF_SYNC:
	case ZEBRA_TC_ROW_LACP_SHORT_TIMEOUT:
		dev->lacp = true;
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
	/* a damaged clear marks, but none of its kind waits for it (clear_waits()) */
	if (seen->id.row == ZEBRA_TC_ROW_CLEAR && bridge) {
		can_everything_but_mark(dev);
		dev->clear_marks = true;
	} else
		can_everything(dev);
}

/* Of chain 0: only a port whose VLANs are closed has such a row. */
static bool row_closes(enum zebra_tc_row row)
{
	return row == ZEBRA_TC_ROW_ACCEPT || row == ZEBRA_TC_ROW_TAGGED_DROP ||
	       row == ZEBRA_TC_ROW_ALL_DROP;
}

static bool look_has_vlans(const struct zebra_tc_look *look, enum zebra_tc_vlan_place place)
{
	return look->vlans && (!zebra_tc_vlans_none(&look->vlans[place].right) ||
			       !zebra_tc_vlans_none(&look->vlans[place].other));
}

static bool row_of_lacp(enum zebra_tc_row row)
{
	return row == ZEBRA_TC_ROW_LACP_OUT_OF_SYNC || row == ZEBRA_TC_ROW_LACP_SHORT_TIMEOUT;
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

bool zevpn_dp_was_closed(const struct zevpn_dp_evidence *evidence, ifindex_t ifindex)
{
	const struct zevpn_dp_evidence_dev *dev = zevpn_dp_evidence_find(evidence, ifindex);

	return dev && dev->old_closed;
}

/* The device has a row that only a port has whose VLANs are closed. */
static bool look_closes(const struct zebra_tc_look *look)
{
	bool closes = look_has_vlans(look, ZEBRA_TC_VLANS_IN) ||
		      look_has_vlans(look, ZEBRA_TC_VLANS_OUT);

	for (unsigned int i = 0; i < darr_len(look->own); i++)
		closes |= row_closes(look->own[i].id.row);
	return closes;
}

static void evidence_look(struct zevpn_dp_evidence_dev *dev, const struct zebra_tc_look *look,
			  bool bridge)
{
	const bool closes = look_closes(look);
	bool drop = false, bias_drop = false;

	can_nothing(dev);
	for (unsigned int i = 0; i < darr_len(look->own); i++) {
		const struct zebra_tc_seen *own = &look->own[i];

		can_seen(dev, own, bridge);
		if ((own->id.row == ZEBRA_TC_ROW_NON_DF_DROP ||
		     own->id.row == ZEBRA_TC_ROW_OVERLAY_TAGGED_DROP) &&
		    seen_of_row(own))
			drop = true;
		else if (own->id.row == ZEBRA_TC_ROW_BIAS_DROP && seen_of_row(own))
			bias_drop = true;
	}
	for (unsigned int i = 0; i < darr_len(look->vlans); i++) {
		if (!zebra_tc_vlans_none(&look->vlans[i].right))
			dev->drop = true;
		if (!zebra_tc_vlans_none(&look->vlans[i].other))
			can_everything(dev);
	}
	dev->old_drop = drop && (dev->old_drop || !dev->looked);
	dev->old_bias_drop = bias_drop && (dev->old_bias_drop || !dev->looked);
	dev->old_closed = closes && (dev->old_closed || !dev->looked);
	dev->seen = true;
	dev->looked = true;
}

/* The device has ended, and nothing can be left of it. */
static bool dev_left(const struct zevpn_dp_evidence_dev *dev)
{
	return !dev->record && could_nothing(dev);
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

	if (!dev || dev_left(dev)) {
		if (ended || (look && !good))
			return;
		another = true;
	}
	if (!dev) {
		dev = darr_insert(evidence->devs, at);
		*dev = (struct zevpn_dp_evidence_dev){ .ifindex = event->ifindex };
	}
	/* an earlier zebra closed that device. One that got its record behind the look is the same */
	if (ended || (another && dev->record))
		dev->old_closed = false;
	if (another) {
		dev->seen = false;
		can_everything(dev);
	}
	dev->record = ended ? 0 : event->record;

	if (event->kind == ZEVPN_DP_EVIDENCE_PUT) {
		struct zebra_tc_row_id id = zebra_tc_row_of(&event->own->key, event->own->kind,
							    false, &hook);

		can_row(dev, id);
	}
	if (good)
		evidence_look(dev, event->look, event->bridge && event->record);
	if (evidence->start_over && dev_left(dev))
		darr_remove(evidence->devs, at);
}

static void evidence_start_over(struct zevpn_dp_evidence *evidence)
{
	evidence->start_over = true;
	for (unsigned int i = darr_len(evidence->devs); i; i--)
		if (dev_left(&evidence->devs[i - 1]))
			darr_remove(evidence->devs, i - 1);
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
	case ZEVPN_DP_EVIDENCE_START_OVER:
		evidence_start_over(evidence);
		break;
	case ZEVPN_DP_EVIDENCE_LISTED:
	case ZEVPN_DP_EVIDENCE_ENDED:
	case ZEVPN_DP_EVIDENCE_PUT:
	case ZEVPN_DP_EVIDENCE_LOOK:
		evidence_dev_step(evidence, event);
		break;
	}
}

void zevpn_dp_evidence_answer(struct zevpn_dp_evidence *evidence,
			      const struct zevpn_dp_looks *looks, const struct zebra_tc_look *look,
			      int64_t record, bool bridge)
{
	/* an answer about another device says no more than that this one is there */
	const struct zevpn_dp_evidence_event seen = {
		.kind = zevpn_dp_looks_about(looks, look->ifindex, record)
				? ZEVPN_DP_EVIDENCE_LOOK
				: ZEVPN_DP_EVIDENCE_LISTED,
		.ifindex = look->ifindex,
		.record = record,
		.bridge = bridge,
		.look = look,
	};

	zevpn_dp_evidence_step(evidence, &seen);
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
	for (i = 0; i < facts->dev_count; i++)
		if (facts->devs[i].out_of_sync || facts->devs[i].short_timeout)
			list_add(&list, facts->devs[i].ifindex);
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

/*
 * The facts have put the device into the list, or made another one of it, since
 * the pass asked: what it has nobody knows, so it can do everything.
 */
static bool dev_unasked(const struct zevpn_dp_facts *facts,
			const struct zevpn_dp_evidence *evidence, const struct zevpn_dp_pass *pass,
			ifindex_t ifindex)
{
	const struct zevpn_dp_evidence_dev *known = zevpn_dp_evidence_find(evidence, ifindex);
	const struct zevpn_dp_dev *dev = facts_dev(facts, ifindex);
	const struct zebra_tc_look *look = pass_look(pass, ifindex);

	if (dev)
		return !known || known->record != dev->record;
	/* without a record nothing is kept of a device that was seen to have nothing */
	return !known && !(look && look_good(look));
}

/* The device is in the bridge, is the bridge, or nobody knows where it is. */
static bool dev_near(const struct zevpn_dp_facts *facts, ifindex_t ifindex, ifindex_t bridge)
{
	const struct zevpn_dp_dev *dev = facts_dev(facts, ifindex);

	return ifindex == bridge || !dev || !dev->bridge_known || dev->bridge == bridge;
}

/*
 * A device of the list, by the facts of now, that was not asked yet, near the
 * bridge if one is given. IFINDEX_INTERNAL: none.
 */
static ifindex_t list_unasked(const struct zevpn_dp_facts *facts,
			      const struct zevpn_dp_evidence *evidence,
			      const struct zevpn_dp_pass *pass, ifindex_t bridge)
{
	ifindex_t *list = zevpn_dp_list(facts, evidence);
	ifindex_t found = IFINDEX_INTERNAL;

	for (unsigned int i = 0; i < darr_len(list) && found == IFINDEX_INTERNAL; i++)
		if ((bridge == IFINDEX_INTERNAL || dev_near(facts, list[i], bridge)) &&
		    dev_unasked(facts, evidence, pass, list[i]))
			found = list[i];
	darr_free(list);
	return found;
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

static bool es_has_peer(const struct zevpn_dp_es *es, const struct ipaddr *vtep)
{
	for (unsigned int i = 0; i < es_peers(es); i++)
		if (ipaddr_is_same(&es->role.peers[i], vtep))
			return true;
	return false;
}

static bool vtep_is_peer(const struct zevpn_dp_facts *facts, const struct ipaddr *vtep)
{
	for (unsigned int i = 0; i < facts->es_count; i++)
		if (es_has_peer(&facts->ess[i], vtep))
			return true;
	return false;
}

/*
 * A peer that is not in the list is none: one session of bgpd has said who forwards, and
 * the list holds all. When bgpd ends its peers go too, and none of them said so.
 */
static bool es_tells_peers(const struct zevpn_dp_es *es)
{
	return !es->closed && es->session && es->role.reason == ZEVPN_ROLE_ELECTED &&
	       !zevpn_role_too_many_peers(&es->role);
}

/* What was heard is of this segment, at this device, from the bgpd that speaks for it now. */
static bool heard_of_es(const struct zevpn_dp_heard *heard, const struct zevpn_dp_facts *facts,
			const struct zevpn_dp_es *es)
{
	const struct zevpn_dp_dev *dev = facts_dev(facts, heard->ifindex);

	return es && es->port == heard->ifindex && dev && dev->record == heard->record &&
	       es->session == heard->session && !memcmp(&es->esi, &heard->esi, sizeof(es->esi));
}

static bool heard_find(const struct zevpn_dp_loop *loop, const struct zevpn_dp_facts *facts,
		       const struct zevpn_dp_es *es, const struct ipaddr *vtep)
{
	const struct zevpn_dp_heard *heard;

	darr_foreach_p (loop->heard, heard)
		if (heard_of_es(heard, facts, es) && ipaddr_is_same(&heard->vtep, vtep))
			return true;
	return false;
}

/*
 * The address the peer markers of the pass give the index, NULL if there is
 * none or if they give two.
 */
static const struct ipaddr *index_shown(const struct zevpn_dp_facts *facts,
					const struct zevpn_dp_pass *pass, uint8_t index)
{
	const struct ipaddr *vtep = NULL;

	for (unsigned int i = 0; i < pass->look_count; i++) {
		const struct zebra_tc_look *look = &pass->looks[i];

		for (unsigned int j = 0;
		     look_good(look) && look_of_dev(facts, pass, look) && j < darr_len(look->own);
		     j++) {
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

static bool evidence_whole(const struct zevpn_dp_facts *facts,
			   const struct zevpn_dp_evidence *evidence,
			   const struct zevpn_dp_pass *pass)
{
	for (unsigned int i = 0; i < darr_len(evidence->devs); i++)
		if (!evidence->devs[i].seen)
			return false;
	return evidence->qdiscs == ZEVPN_DP_QDISCS_READ &&
	       list_unasked(facts, evidence, pass, IFINDEX_INTERNAL) == IFINDEX_INTERNAL;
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
	bool whole = evidence_whole(facts, evidence, pass);
	int64_t due = 0;
	unsigned int i;

	for (i = 1; i <= indexes->pool; i++) {
		const struct ipaddr *vtep;

		if (!vtep_none(&indexes->idx[i].vtep))
			continue;
		vtep = index_shown(facts, pass, i);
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

/* What the filters of a segment do not cover, the first device of each kind. */
struct dp_uncovered {
	ifindex_t per_vni;
	ifindex_t on_top;
	/* the bridge of on_top. Without that one: a bridge a device on the port is in */
	ifindex_t top_bridge;
	/* a device that could be one of them, nobody knows yet */
	ifindex_t unknown;
	/* a VXLAN device in a bridge nobody knows, which could be the segment's */
	ifindex_t unplaced;
};

static bool nobody_knows(const struct dp_uncovered *un)
{
	return un->unknown != IFINDEX_INTERNAL || un->unplaced != IFINDEX_INTERNAL;
}


struct dp_want {
	ifindex_t ifindex;
	struct zebra_tc_own own;
};

/* A device that can be a port, and what is decided of the rows that open and close VLANs there. */
struct dp_port {
	ifindex_t ifindex;
	/* the bridge it is in, IFINDEX_INTERNAL: in none, or nobody knows */
	ifindex_t bridge;
	struct zevpn_rows_plan rows;
	/* the indexes no VXLAN device there marks with: a drop of one stops nothing */
	uint32_t unmarked[ZEVPN_ROWS_INDEX_WORDS];
	/* a frame of a VLAN that is to be closed was not seen to be stopped */
	bool leaks;
	/* since when what it opens waits for the filters of its peers, 0: it does not */
	int64_t waits_since;
	/* the port was closed: it waits without an end, and this peer is told */
	bool waits_closed;
	struct ipaddr closed_for;
	/* the first peer that has not all of its filters there, NULL: each has */
	const struct ipaddr *bare;
	/* it lets the overlay's broadcast out */
	bool open;
	/* what an earlier run left waits there for what this one has still to hear */
	bool held;
};

struct dp_ctx {
	const struct zevpn_dp_view *view;
	int64_t now;
	/* darrs: as the devices of the facts, and by device and key */
	struct dp_dev *devs;
	struct dp_want *wants;
	/* a darr by ifindex */
	struct dp_port *ports;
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

static bool dp_dev_unknown(const struct dp_dev *dev)
{
	return !dev || dev->port_unknown || !dev->dev->bridge_known ||
	       dev->dev->kind == ZEVPN_DP_KIND_VXLAN_UNKNOWN;
}

/* The kernel lets no more devices stand on one another (MAX_NEST_DEV) */
#define DP_ON_TOP_MAX 8

enum dp_on_top {
	DP_NOT_ON_TOP,
	DP_IS_ON_TOP,
	/* one of those beneath the device is not known */
	DP_ON_TOP_UNKNOWN,
};

/* Whether the device takes frames that come to the port, by way of other devices or not. */
static enum dp_on_top dev_on_top(const struct zevpn_dp_facts *facts,
				 const struct zevpn_dp_dev *dev, ifindex_t port)
{
	for (unsigned int i = 0; i < DP_ON_TOP_MAX && dev->lower != IFINDEX_INTERNAL; i++) {
		if (dev->lower == port)
			return DP_IS_ON_TOP;
		dev = facts_dev(facts, dev->lower);
		if (!dev)
			return DP_ON_TOP_UNKNOWN;
	}
	return DP_NOT_ON_TOP;
}

static void first_is(ifindex_t *first, ifindex_t ifindex)
{
	if (*first == IFINDEX_INTERNAL)
		*first = ifindex;
}

/* The one place that says whether the filters can cover a segment as it is built. */
static struct dp_uncovered es_uncovered(const struct dp_ctx *ctx, const struct zevpn_dp_es *es)
{
	const struct zevpn_dp_facts *facts = ctx->view->facts;
	const ifindex_t bridge = es_bridge(facts, es);
	const struct dp_dev *port = es->port_known ? ctx_dev(ctx, es->port) : NULL;
	struct dp_uncovered un = {};

	if (dp_dev_unknown(port))
		un.unknown = es->port;
	for (unsigned int i = 0; port && i < facts->dev_count; i++) {
		const struct zevpn_dp_dev *dev = &facts->devs[i];
		enum dp_on_top on_top;
		const struct dp_dev *in;

		if (dev_vxlan(dev)) {
			if (!dev->bridge_known)
				first_is(&un.unplaced, dev->ifindex);
			else if (bridge == IFINDEX_INTERNAL || dev->bridge != bridge)
				continue;
			else if (dev->kind == ZEVPN_DP_KIND_VXLAN_PER_VNI)
				first_is(&un.per_vni, dev->ifindex);
			else if (dev->kind == ZEVPN_DP_KIND_VXLAN_UNKNOWN)
				first_is(&un.unknown, dev->ifindex);
			continue;
		}
		on_top = dev_on_top(facts, dev, es->port);
		if (on_top == DP_NOT_ON_TOP)
			continue;
		in = ctx_bridge(ctx, dev);
		if (!dev->bridge_known || (in && on_top == DP_ON_TOP_UNKNOWN))
			first_is(&un.unknown, dev->ifindex);
		if (!in || on_top == DP_ON_TOP_UNKNOWN || un.on_top != IFINDEX_INTERNAL)
			continue;
		if (in->vxlan)
			un.on_top = dev->ifindex;
		if (in->vxlan || un.top_bridge == IFINDEX_INTERNAL)
			un.top_bridge = in->dev->ifindex;
	}
	if (bridge == IFINDEX_INTERNAL && un.top_bridge == IFINDEX_INTERNAL)
		un.unplaced = IFINDEX_INTERNAL;
	return un;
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

static bool hook_shared(const struct zebra_tc_look *look, enum tc_filter_parent hook)
{
	return hook == TC_FILTER_PARENT_CLSACT_INGRESS ? look->shared_ingress : look->shared_egress;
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
 * The overlay's broadcast is told apart for the segment, by a mark: it is
 * all-active, its port is a bond in a bridge with a VXLAN device, outside
 * bypass.
 */
static bool es_active(const struct dp_ctx *ctx, const struct zevpn_dp_es *es)
{
	const struct dp_dev *port = es->port_known ? ctx_dev(ctx, es->port) : NULL;
	const struct dp_dev *bridge = port ? ctx_bridge(ctx, port->dev) : NULL;

	return !es->closed && bridge && bridge->vxlan && port->dev->kind == ZEVPN_DP_KIND_BOND &&
	       es->role.role != ZEVPN_ROLE_NONE && es->role.reason != ZEVPN_ROLE_BYPASS;
}

/* The drops of a place, one of each. */
static const struct {
	enum tc_filter_parent hook;
	enum zebra_tc_row tagged;
	enum zebra_tc_row all;
} drop_rows[ZEBRA_TC_VLANS_PLACES] = {
	[ZEBRA_TC_VLANS_IN] = { TC_FILTER_PARENT_CLSACT_INGRESS, ZEBRA_TC_ROW_TAGGED_DROP,
				ZEBRA_TC_ROW_ALL_DROP },
	[ZEBRA_TC_VLANS_OUT] = { TC_FILTER_PARENT_CLSACT_EGRESS, ZEBRA_TC_ROW_TAGGED_DROP,
				 ZEBRA_TC_ROW_ALL_DROP },
	[ZEBRA_TC_VLANS_CHAIN] = { TC_FILTER_PARENT_CLSACT_EGRESS,
				   ZEBRA_TC_ROW_OVERLAY_TAGGED_DROP, ZEBRA_TC_ROW_NON_DF_DROP },
};

/* Where the filter is such a drop: false if it is none. */
static bool drop_place(const struct zebra_tc_seen *seen, enum zebra_tc_vlan_place *place, bool *all)
{
	for (unsigned int p = 0; p < ZEBRA_TC_VLANS_PLACES; p++)
		if (drop_rows[p].hook == seen->key.parent &&
		    (seen->id.row == drop_rows[p].tagged || seen->id.row == drop_rows[p].all)) {
			*place = p;
			*all = seen->id.row == drop_rows[p].all;
			return true;
		}
	return false;
}

static void want_add(struct dp_ctx *ctx, ifindex_t ifindex, enum zebra_tc_row row,
		     enum tc_filter_parent hook, uint8_t index, const struct ipaddr *vtep)
{
	struct dp_want want = { .ifindex = ifindex };

	if (zebra_tc_own_make(&want.own, row, hook, index, vtep))
		darr_push(ctx->wants, want);
}

/* The jump for what the bridge floods: by what is known of the kernel now. */
static bool miss_wanted(const struct dp_ctx *ctx, const struct dp_port *port)
{
	const struct dp_dev *dev = ctx_dev(ctx, port->ifindex);
	struct zebra_tc_own own;

	switch (ctx->view->facts->miss) {
	case ZEBRA_TC_MISS_ROW_WANTED:
		return true;
	case ZEBRA_TC_MISS_ROW_KEPT:
		return dev && dev->look &&
		       zebra_tc_own_make(&own, ZEBRA_TC_ROW_JUMP_MISS,
					 TC_FILTER_PARENT_CLSACT_EGRESS, 0, NULL) &&
		       look_right(dev->look, &own);
	case ZEBRA_TC_MISS_ROW_GOES:
		break;
	}
	return false;
}

/* The rows of a port that are one of their kind. */
static void want_port(struct dp_ctx *ctx, const struct dp_port *port)
{
	const struct zevpn_dp_es *es = facts_es(ctx->view->facts, port->ifindex);
	const enum tc_filter_parent out = TC_FILTER_PARENT_CLSACT_EGRESS;

	for (unsigned int p = 0; p < ZEBRA_TC_VLANS_PLACES; p++) {
		if (port->rows.want[p].tagged)
			want_add(ctx, port->ifindex, drop_rows[p].tagged, drop_rows[p].hook, 0,
				 NULL);
		if (port->rows.want[p].all)
			want_add(ctx, port->ifindex, drop_rows[p].all, drop_rows[p].hook, 0, NULL);
	}
	if (port->rows.want_jump)
		want_add(ctx, port->ifindex, ZEBRA_TC_ROW_JUMP, out, 0, NULL);
	if (port->rows.want_jump && miss_wanted(ctx, port))
		want_add(ctx, port->ifindex, ZEBRA_TC_ROW_JUMP_MISS, out, 0, NULL);
	for (unsigned int i = 0; es && es_active(ctx, es) && i < es_peers(es); i++) {
		uint8_t index = zevpn_dp_index_of(ctx->view->indexes, &es->role.peers[i]);

		if (index)
			want_add(ctx, port->ifindex, ZEBRA_TC_ROW_BIAS_DROP, out, index, NULL);
	}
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
static void want_bridge(struct dp_ctx *ctx, const struct zevpn_dp_es *es)
{
	const struct dp_dev *bridge = ctx_bridge(ctx, ctx_dev(ctx, es->port)->dev);
	ifindex_t ifindex = bridge->dev->ifindex;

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

static void want_lacp(struct dp_ctx *ctx, const struct zevpn_dp_dev *dev)
{
	if (dev->out_of_sync)
		want_add(ctx, dev->ifindex, ZEBRA_TC_ROW_LACP_OUT_OF_SYNC,
			 TC_FILTER_PARENT_CLSACT_EGRESS, 0, NULL);
	if (dev->short_timeout)
		want_add(ctx, dev->ifindex, ZEBRA_TC_ROW_LACP_SHORT_TIMEOUT,
			 TC_FILTER_PARENT_CLSACT_INGRESS, 0, NULL);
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
		if (dev.look &&
		    (!look_good(dev.look) || !look_of_dev(facts, ctx->view->pass, dev.look)))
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

		for (unsigned int j = 0;
		     look_good(look) && look_of_dev(ctx->view->facts, pass, look) &&
		     j < darr_len(look->own);
		     j++) {
			const struct zebra_tc_seen *seen = &look->own[j];

			if (seen->id.row == ZEBRA_TC_ROW_PEER_MARKER && seen_of_row(seen) &&
			    vtep_none(&ctx->view->indexes->idx[seen->id.index].vtep))
				ctx->disputed[seen->id.index] = true;
		}
	}
}

static void ctx_fini(struct dp_ctx *ctx)
{
	darr_free(ctx->devs);
	darr_free(ctx->wants);
	darr_free(ctx->ports);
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
	/* it stays while nothing that was seen stops what it does */
	DP_STOPS,
};

static bool row_marks(enum zebra_tc_row row)
{
	return row == ZEBRA_TC_ROW_MARKER || row == ZEBRA_TC_ROW_PEER_MARKER;
}

/*
 * The device can be the port of a segment: a bond, or one that is in none. A member is
 * none: a row that closes it is in front of its bond, whose segment says what passes.
 */
static bool dev_carries(const struct zevpn_dp_dev *dev)
{
	return dev->kind == ZEVPN_DP_KIND_BOND ||
	       (dev->kind == ZEVPN_DP_KIND_OTHER && dev->bond == IFINDEX_INTERNAL);
}

/* The kind of device has such a row. */
static bool row_of_kind(enum zebra_tc_row row, const struct zevpn_dp_dev *dev)
{
	if (row_marks(row))
		return dev_vxlan(dev);
	/* the member of a bond is none of the others, and what is in no bond has no LACP */
	if (row_of_lacp(row))
		return dev->kind == ZEVPN_DP_KIND_OTHER &&
		       (!dev->bridge_known || dev->bond != IFINDEX_INTERNAL);
	return row == ZEBRA_TC_ROW_CLEAR ? dev->kind == ZEVPN_DP_KIND_BRIDGE : dev_carries(dev);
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

/* ---- the rows of a port ---- */

/* An index is left for a peer that has none: not each is that of a peer. */
static bool index_is_left(const struct dp_ctx *ctx)
{
	const struct zevpn_dp_indexes *indexes = ctx->view->indexes;

	for (unsigned int i = 1; i <= indexes->pool; i++)
		if (vtep_none(&indexes->idx[i].vtep) ||
		    !vtep_is_peer(ctx->view->facts, &indexes->idx[i].vtep))
			return true;
	return false;
}

/* A filter of somebody else can take a frame in front of the rows, or behind them. */
static void rows_see_foreign(struct zevpn_rows_seen seen[], const struct zebra_tc_key *key)
{
	const bool in = key->parent == TC_FILTER_PARENT_CLSACT_INGRESS;
	struct zevpn_rows_seen *at = &seen[in ? ZEBRA_TC_VLANS_IN : ZEBRA_TC_VLANS_OUT];
	struct zebra_tc_own last, jump;

	zebra_tc_own_make(&last, ZEBRA_TC_ROW_ALL_DROP, key->parent, 0, NULL);
	zebra_tc_own_make(&jump, ZEBRA_TC_ROW_JUMP, TC_FILTER_PARENT_CLSACT_EGRESS, 0, NULL);
	if (!in &&
	    (key->chain == ZEBRA_TC_CHAIN_DROP || (!key->chain && key->pref == jump.key.pref)))
		seen[ZEBRA_TC_VLANS_CHAIN].foreign = true;
	if (key->chain)
		return;
	if (key->pref <= last.key.pref)
		at->foreign = true;
	else
		at->foreign_behind = true;
}

static void rows_see_own(struct zevpn_rows_facts *f, const struct zebra_tc_seen *seen)
{
	struct zevpn_rows_seen *chain = &f->seen[ZEBRA_TC_VLANS_CHAIN];
	enum zebra_tc_fit fit = seen->id.row == ZEBRA_TC_ROW_SVC_DROP ? zebra_tc_svc_fits(seen)
								      : seen_fit(seen);
	bool right = fit != ZEBRA_TC_FIT_OTHER, unknown = fit == ZEBRA_TC_FIT_AS_KNOWN, all;
	enum zebra_tc_vlan_place place;

	if (drop_place(seen, &place, &all)) {
		struct zevpn_rows *rows = right ? &f->seen[place].right : &f->seen[place].other;

		*(all ? &rows->all : &rows->tagged) = true;
		f->seen[place].unknown |= unknown;
	} else if (seen->id.row == ZEBRA_TC_ROW_JUMP) {
		*(right ? &f->jump : &f->jump_other) = true;
		chain->unknown |= unknown;
	} else if (seen->id.row == ZEBRA_TC_ROW_BIAS_DROP) {
		chain->other_index |= !right;
		chain->unknown |= unknown;
	} else if (!right)
		rows_see_foreign(f->seen, &seen->key);
}

/* What the good look at the port showed, NULL: there was none. */
static void rows_see_port(struct zevpn_rows_facts *f, const struct zebra_tc_look *look)
{
	bool read = look &&
		    (look->place == ZEBRA_TC_PLACE_CLSACT || look->place == ZEBRA_TC_PLACE_NONE);
	unsigned int i;

	for (unsigned int p = 0; p < ZEBRA_TC_VLANS_PLACES; p++) {
		struct zevpn_rows_seen *seen = &f->seen[p];

		seen->unread = !read || hook_shared(look, drop_rows[p].hook);
		if (!read)
			continue;
		/* not all are told: they can be anywhere */
		seen->foreign = seen->foreign_behind = look->others_count > ZEBRA_TC_LOOK_OTHERS;
		if (!look->vlans)
			continue;
		seen->right.accept = look->vlans[p].right;
		seen->other.accept = look->vlans[p].other;
		seen->unknown = look->vlans[p].unknown;
	}
	for (i = 0; read && i < darr_len(look->own); i++)
		rows_see_own(f, &look->own[i]);
	for (i = 0; read && i < MIN(look->others_count, (unsigned int)ZEBRA_TC_LOOK_OTHERS); i++)
		rows_see_foreign(f->seen, &look->others[i].key);
}

/* A VXLAN device of the port's bridge that marks, or could. */
static struct zevpn_rows_dev rows_dev(const struct dp_ctx *ctx, const struct dp_dev *dev)
{
	const struct zebra_tc_look *look = dev->look;
	struct zevpn_rows_dev d = {};
	unsigned int i;

	if (!look || dev->dev->kind != ZEVPN_DP_KIND_VXLAN_SINGLE || look->shared_ingress ||
	    look->others_count > ZEBRA_TC_LOOK_OTHERS)
		return d;
	d.known = true;
	for (i = 0; i < look->others_count; i++)
		d.known &= look->others[i].key.parent != TC_FILTER_PARENT_CLSACT_INGRESS;
	for (i = 0; i < darr_len(look->own); i++) {
		const struct zebra_tc_seen *seen = &look->own[i];
		const uint32_t bit = 1u << (seen->id.index % 32);
		const struct zebra_tc_own *want;
		bool wanted;

		if (seen->key.parent != TC_FILTER_PARENT_CLSACT_INGRESS)
			continue;
		if (seen->id.row == ZEBRA_TC_ROW_SVC_DROP) {
			d.known &= zebra_tc_svc_fits(seen) != ZEBRA_TC_FIT_OTHER;
			continue;
		}
		if (!row_marks(seen->id.row) || !seen_possible(ctx, seen) ||
		    seen_fit(seen) != ZEBRA_TC_FIT_RIGHT) {
			d.known = false;
			continue;
		}
		want = want_find(ctx, look->ifindex, seen);
		wanted = marker_undecided(ctx, dev) ||
			 (want && zebra_tc_fits(want, seen) != ZEBRA_TC_FIT_OTHER);
		if (seen->id.row == ZEBRA_TC_ROW_MARKER) {
			d.marker = true;
			d.marker_wanted = wanted;
			continue;
		}
		d.marks[seen->id.index / 32] |= bit;
		if (wanted)
			d.marks_wanted[seen->id.index / 32] |= bit;
	}
	return d;
}

/* What is asked about a port, with the darrs it points to. */
struct dp_rows_facts {
	struct zevpn_rows_facts facts;
	struct zevpn_rows_dev *devs;
	struct zevpn_rows_vtep *vteps;
};

/* The peers of the segment, and what else has an index in the filters. es NULL: no peer. */
static void rows_vteps(struct dp_rows_facts *f, const struct dp_ctx *ctx,
		       const struct zevpn_dp_es *es, const struct zebra_tc_look *look)
{
	uint32_t drops[ZEVPN_ROWS_INDEX_WORDS] = {}, left[ZEVPN_ROWS_INDEX_WORDS] = {};
	unsigned int i, w;

	for (i = 0; look && i < darr_len(look->own); i++) {
		uint8_t index = look->own[i].id.index;

		if (look->own[i].id.row == ZEBRA_TC_ROW_BIAS_DROP && seen_of_row(&look->own[i]))
			SET_FLAG(drops[index / 32], 1u << (index % 32));
	}
	for (w = 0; w < ZEVPN_ROWS_INDEX_WORDS; w++) {
		left[w] = drops[w];
		for (i = 0; i < darr_len(f->devs); i++)
			left[w] |= f->devs[i].marks[w];
	}
	for (i = 0; es && i < es_peers(es); i++) {
		uint8_t index = zevpn_dp_index_of(ctx->view->indexes, &es->role.peers[i]);
		struct zevpn_rows_vtep vtep = {
			.peer = true,
			.index = index,
			.waits = !index && index_is_left(ctx),
			.drop = index && CHECK_FLAG(drops[index / 32], 1u << (index % 32)),
		};

		darr_push(f->vteps, vtep);
		if (index)
			UNSET_FLAG(left[index / 32], 1u << (index % 32));
	}
	if (es && zevpn_role_too_many_peers(&es->role)) {
		struct zevpn_rows_vtep all = { .peer = true };

		darr_push(f->vteps, all);
	}
	for (i = 1; i <= ZEBRA_TC_INDEX_MAX; i++) {
		struct zevpn_rows_vtep vtep = {
			.index = i,
			.drop = CHECK_FLAG(drops[i / 32], 1u << (i % 32)),
		};

		if (CHECK_FLAG(left[i / 32], 1u << (i % 32)))
			darr_push(f->vteps, vtep);
	}
}

/* Each EVI of the port has the answer of the segment, or there is none. */
static bool es_one_answer(const struct zevpn_dp_es *es)
{
	const bool forwards = es->role.role == ZEVPN_ROLE_DF;
	uint64_t others = 0;

	for (unsigned int i = 0; i < ZEBRA_TC_VLAN_WORDS; i++)
		others |= es->vlans.evis.w[i] &
			  (forwards ? ~es->vlans.answers.w[i] : es->vlans.answers.w[i]);
	return !others;
}

/*
 * This run knows what the port of the active segment may do, however long the start of the
 * node still lasts: one session of bgpd has said for each EVI there who forwards, and named
 * the other nodes. A drop that was left says that there was one, so without any something is
 * still to come, and so it is while a drop is there for a node that bgpd did not name in this
 * run: that one can be the forwarder. And an EVI can be missing until the configuration is
 * complete.
 */
static bool es_settled(const struct dp_ctx *ctx, const struct zevpn_dp_es *es,
		       const struct zevpn_rows_facts *rows)
{
	if (!ctx->view->loop->configured_since || !es_tells_peers(es) || !es_peers(es) ||
	    !es->role.said_all)
		return false;
	for (unsigned int i = 0; i < rows->vtep_count; i++) {
		const struct zevpn_rows_vtep *vtep = &rows->vteps[i];

		if (!vtep->peer && vtep->drop &&
		    !heard_find(ctx->view->loop, ctx->view->facts, es,
				&ctx->view->indexes->idx[vtep->index].vtep))
			return false;
	}
	return true;
}

/*
 * es NULL: the device is the port of no segment, or nobody knows yet of which. An
 * all-active one that tells no broadcast apart forwards for all.
 */
static void rows_facts(struct dp_rows_facts *f, const struct dp_ctx *ctx, const struct dp_dev *dev,
		       const struct zevpn_dp_es *es)
{
	const struct zevpn_dp_evidence_dev *known = zevpn_dp_evidence_find(ctx->view->evidence,
									   dev->dev->ifindex);
	bool active = es && es_active(ctx, es);
	ifindex_t bridge = dev_bridge(dev->dev);
	struct zevpn_rows_facts *rows = &f->facts;

	rows_see_port(rows, dev->look);
	for (unsigned int i = 0; bridge != IFINDEX_INTERNAL && i < darr_len(ctx->devs); i++) {
		enum zevpn_dp_kind kind = ctx->devs[i].dev->kind;

		if ((kind == ZEVPN_DP_KIND_VXLAN_SINGLE || kind == ZEVPN_DP_KIND_VXLAN_UNKNOWN) &&
		    dev_bridge(ctx->devs[i].dev) == bridge)
			*darr_append(f->devs) = rows_dev(ctx, &ctx->devs[i]);
	}
	rows_vteps(f, ctx, active ? es : NULL, dev->look);
	rows->devs = f->devs;
	rows->dev_count = darr_len(f->devs);
	rows->vteps = f->vteps;
	rows->vtep_count = darr_len(f->vteps);

	rows->segment = es;
	rows->start_over = !dp_dev_unknown(dev) &&
			   (ctx->view->loop->start_over || (active && es_settled(ctx, es, rows)));
	rows->left = dp_dev_unknown(dev) || (known && (known->old_drop || known->old_closed));
	rows->closed = es && es->closed;
	rows->forwards = !active || es->role.role == ZEVPN_ROLE_DF;
	/* one answer for all: no VLAN counts, and so nothing waits for the port's */
	if (!rows->closed && (!active || es_one_answer(es)))
		return;
	rows->answers = es->vlans.answers;
	rows->evis = es->vlans.evis;
	rows->port_seen = es->vlans.port_seen;
	rows->doubt = es->vlans.doubt;
	rows->pvid = es->vlans.pvid;
	rows->untagged = es->vlans.untagged;
	rows->whole_open = rows->closed && es->vlans.whole_open;
}

/*
 * All-active with one answer for all is none: the holds of its writes are those
 * of a filter that is only missing. What a peer sent does not count either.
 */
static bool port_leaks(const struct dp_port *port, const struct zevpn_rows_facts *facts)
{
	const enum zebra_tc_vlan_place chain = ZEBRA_TC_VLANS_CHAIN;
	const struct zevpn_rows_plan *rows = &port->rows;
	uint64_t leaks = 0;

	if (!facts->segment || (!facts->closed && zebra_tc_vlans_none(&facts->evis)))
		return false;
	if (!facts->closed) {
		for (unsigned int d = 0; d < facts->dev_count; d++)
			leaks |= !facts->devs[d].known || !facts->devs[d].marker;
		return leaks || rows->put[chain].tagged || rows->put[chain].all ||
		       !zebra_tc_vlans_none(&rows->del[chain].accept) ||
		       (rows->want_jump && !facts->jump);
	}
	if (facts->whole_open)
		return false;
	for (unsigned int i = 0; i < ZEBRA_TC_VLAN_WORDS; i++) {
		uint64_t shut = ~rows->want[ZEBRA_TC_VLANS_OUT].accept.w[i] & ~rows->closed.w[i];

		/* the tag 0 belongs to the native VLAN */
		leaks |= i ? shut : shut & ~UINT64_C(1);
	}
	return leaks;
}

static const struct ipaddr *port_bare(const struct zevpn_dp_es *es,
				      const struct zevpn_rows_facts *facts)
{
	/* the peers come first, in the order of the answer */
	for (unsigned int v = 0; v < facts->vtep_count && facts->vteps[v].peer; v++) {
		uint8_t index = facts->vteps[v].index;
		bool filtered = index && facts->jump && facts->vteps[v].drop;

		for (unsigned int d = 0; filtered && d < facts->dev_count; d++)
			filtered = CHECK_FLAG(facts->devs[d].marks[index / 32], 1u << (index % 32));
		if (!filtered)
			return &es->role.peers[v];
	}
	return NULL;
}

/* The plan a opens something that b does not. */
static bool rows_open_more(const struct zevpn_rows_plan *a, const struct zevpn_rows_plan *b)
{
	uint64_t more = 0;

	for (unsigned int p = 0; p < ZEBRA_TC_VLANS_PLACES; p++) {
		more |= a->del[p].tagged && !b->del[p].tagged;
		more |= a->del[p].all && !b->del[p].all;
		for (unsigned int i = 0; i < ZEBRA_TC_VLAN_WORDS; i++)
			more |= a->put[p].accept.w[i] & ~b->put[p].accept.w[i];
	}
	return more;
}

/* The port lets the overlay's broadcast out, in a VLAN at least. */
static bool port_open(const struct zevpn_rows_facts *facts)
{
	static const enum zebra_tc_vlan_place places[] = { ZEBRA_TC_VLANS_CHAIN,
							   ZEBRA_TC_VLANS_OUT };

	for (unsigned int i = 0; i < array_size(places); i++) {
		const struct zevpn_rows_seen *seen = &facts->seen[places[i]];

		if (seen->unread || ((seen->right.tagged || seen->right.all) &&
				     zebra_tc_vlans_none(&seen->right.accept)))
			return false;
	}
	return facts->forwards || !zebra_tc_vlans_none(&facts->answers);
}

static bool wait_over(const struct dp_port *port, int64_t now)
{
	return now - port->waits_since >= ZEVPN_DP_HOLD_SHORT;
}

/*
 * What the port opens waits for the filters of its peers, but not longer than what
 * keeps frames out is ever held: whatever keeps them away, without the port no node
 * lets the VLAN's broadcast in. The wait lasts until there is nothing to wait for,
 * so there is no second one behind it.
 *
 * A port that shows a row of a closed one can be a loop, so it waits without an end.
 * A missing filter is put again each second meanwhile, a device that cannot be read
 * is asked again, and the operator is told.
 */
static void port_decide(struct dp_port *port, const struct dp_ctx *ctx, const struct dp_dev *dev,
			const struct zevpn_dp_es *es, struct zevpn_rows_facts *facts)
{
	const struct zevpn_dp_loop *loop = ctx->view->loop;
	struct zevpn_rows_plan other;

	facts->peers_hold = ZEVPN_ROWS_PEERS_CLOSED;
	zevpn_rows_decide(&port->rows, facts);
	if (facts->closed || !facts->vtep_count || !facts->vteps[0].peer)
		return;
	facts->peers_hold = ZEVPN_ROWS_PEERS_NONE;
	zevpn_rows_decide(&other, facts);
	port->waits_closed = rows_open_more(&other, &port->rows);
	if (!port->waits_closed) {
		facts->peers_hold = ZEVPN_ROWS_PEERS_EVERY;
		zevpn_rows_decide(&other, facts);
		if (!rows_open_more(&port->rows, &other))
			return;
	}
	/* each peer's are there: something that is not zebra's stands in front of them */
	port->closed_for = port->bare ? *port->bare : es->role.peers[0];
	port->waits_since = ctx->now;
	for (unsigned int i = 0; i < darr_len(loop->waits); i++)
		if (loop->waits[i].ifindex == port->ifindex &&
		    loop->waits[i].record == dev->dev->record)
			port->waits_since = loop->waits[i].since;
	if (!port->waits_closed && !wait_over(port, ctx->now))
		port->rows = other;
}

/* The wants of the VXLAN devices have to be there: they say which markers stay. */
static void ctx_ports(struct dp_ctx *ctx)
{
	for (unsigned int i = 0; i < darr_len(ctx->devs); i++) {
		const struct dp_dev *dev = &ctx->devs[i];
		const struct zevpn_dp_es *es = facts_es(ctx->view->facts, dev->dev->ifindex);
		struct dp_rows_facts f = {};
		struct dp_port *port;

		/* a closed one needs no bridge, for the others nobody can say now what is wanted */
		if (es && (!es->port_known || (!es->closed && dp_dev_unknown(dev))))
			es = NULL;
		if (!dev_carries(dev->dev) ||
		    (!es && !(dev->look && (darr_len(dev->look->own) || dev->look->vlans))))
			continue;
		rows_facts(&f, ctx, dev, es);
		port = darr_appendz(ctx->ports);
		port->ifindex = dev->dev->ifindex;
		port->bridge = es ? dev_bridge(dev->dev) : IFINDEX_INTERNAL;
		port->bare = es ? port_bare(es, &f.facts) : NULL;
		port->open = port_open(&f.facts);
		port->held = f.facts.left && !f.facts.start_over;
		port_decide(port, ctx, dev, es, &f.facts);
		port->leaks = port_leaks(port, &f.facts);
		for (unsigned int w = 0; w < ZEVPN_ROWS_INDEX_WORDS; w++) {
			port->unmarked[w] = UINT32_MAX;
			for (unsigned int d = 0; d < darr_len(f.devs); d++)
				port->unmarked[w] &= f.devs[d].known ? ~f.devs[d].marks[w] : 0;
		}
		darr_free(f.devs);
		darr_free(f.vteps);
	}
}

/* NULL: it can be no port, or is one without a segment and without a filter of zebra's. */
static const struct dp_port *ctx_port(const struct dp_ctx *ctx, ifindex_t ifindex)
{
	for (unsigned int i = 0; i < darr_len(ctx->ports); i++)
		if (ctx->ports[i].ifindex == ifindex)
			return &ctx->ports[i];
	return NULL;
}

/*
 * A row of the path to the drops of a port is needed until something else stops
 * what it does. A marker is on the path of each segment's port in the bridge.
 */
static bool path_needed(const struct dp_ctx *ctx, const struct dp_dev *dev,
			const struct zebra_tc_row_id *id)
{
	const ifindex_t bridge = dev_bridge(dev->dev);

	for (unsigned int i = 0; i < darr_len(ctx->ports); i++) {
		const struct dp_port *port = &ctx->ports[i];

		if (id->row == ZEBRA_TC_ROW_BIAS_DROP &&
		    CHECK_FLAG(port->unmarked[id->index / 32], 1u << (id->index % 32)))
			continue;
		if (!port->rows.path_goes &&
		    (row_marks(id->row) ? bridge != IFINDEX_INTERNAL && port->bridge == bridge
					: port->ifindex == dev->dev->ifindex))
			return true;
	}
	return false;
}

static void ctx_init(struct dp_ctx *ctx, const struct zevpn_dp_view *view, int64_t now)
{
	unsigned int i;

	memset(ctx, 0, sizeof(*ctx));
	ctx->view = view;
	ctx->now = now;
	ctx_devs(ctx);
	ctx_disputed(ctx);
	for (i = 0; i < view->facts->es_count; i++)
		if (es_active(ctx, &view->facts->ess[i]))
			want_bridge(ctx, &view->facts->ess[i]);
	wants_unique(ctx);
	ctx_ports(ctx);
	for (i = 0; i < darr_len(ctx->ports); i++)
		want_port(ctx, &ctx->ports[i]);
	for (i = 0; i < view->facts->dev_count; i++)
		want_lacp(ctx, &view->facts->devs[i]);
	wants_unique(ctx);
}

/* ---- the fate of a filter ---- */

/* Its content is not that of its row, or not that of its index as it is now. */
static bool seen_other(const struct dp_ctx *ctx, const struct zebra_tc_seen *seen)
{
	const struct ipaddr *vtep = &ctx->view->indexes->idx[seen->id.index].vtep;

	return !seen_of_row(seen) ||
	       (seen->id.row == ZEBRA_TC_ROW_PEER_MARKER && !vtep_none(vtep) &&
		!ipaddr_is_same(vtep, &seen->content.tunnel_src));
}

/*
 * Something could still mark in the bridge: *who, or IFINDEX_INTERNAL for the
 * read of the qdiscs that is not there yet. What marks can be a damaged clear
 * of the bridge itself. Those wait for no such one, or they never go.
 */
static bool clear_waits(const struct dp_ctx *ctx, ifindex_t bridge, bool damaged, ifindex_t *who)
{
	const struct zevpn_dp_evidence *evidence = ctx->view->evidence;

	*who = IFINDEX_INTERNAL;
	if (evidence->qdiscs != ZEVPN_DP_QDISCS_READ)
		return true;
	for (unsigned int i = 0; i < darr_len(evidence->devs); i++) {
		const struct zevpn_dp_evidence_dev *known = &evidence->devs[i];
		bool one_of_those = damaged && known->ifindex == bridge;

		if (!known->mark && (!known->clear_marks || one_of_those))
			continue;
		if (!dev_near(ctx->view->facts, known->ifindex, bridge))
			continue;
		*who = known->ifindex;
		return true;
	}
	*who = list_unasked(ctx->view->facts, evidence, ctx->view->pass, bridge);
	return *who != IFINDEX_INTERNAL;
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
	return clear_waits(ctx, dev->dev->ifindex, !seen_of_row(seen), who) ? DP_WAITS : DP_GOES;
}

/* A drop of the port's rows that is not wanted, or has another content. */
static enum dp_fate drop_fate(const struct dp_port *port, const struct zebra_tc_seen *seen,
			      enum zebra_tc_vlan_place place, bool all)
{
	bool del = all ? port->rows.del[place].all : port->rows.del[place].tagged;

	/* nobody knows what a changed one does. In chain 0 it can be the last trace of a closed port */
	if (!seen_of_row(seen))
		return place == ZEBRA_TC_VLANS_CHAIN || del ? DP_GOES : DP_START;
	if (port->rows.path_goes)
		return DP_GOES;
	return port->held ? DP_START : DP_STOPS;
}

/*
 * The drop is for one peer, and that one was heard of in this run and has left the
 * segment. No other filter is for one alone: a peer's marker serves each segment of the
 * bridge, the jump leads to every drop, and any peer can be why all is dropped.
 */
static bool peer_left(const struct dp_ctx *ctx, ifindex_t ifindex, const struct zebra_tc_seen *seen)
{
	const struct zevpn_dp_es *es = facts_es(ctx->view->facts, ifindex);
	const struct ipaddr *vtep = &ctx->view->indexes->idx[seen->id.index].vtep;

	if (seen->id.row != ZEBRA_TC_ROW_BIAS_DROP || vtep_none(vtep) || !es ||
	    !es_active(ctx, es) || !es_tells_peers(es) || es_has_peer(es, vtep))
		return false;
	return heard_find(ctx->view->loop, ctx->view->facts, es, vtep);
}

static enum dp_fate seen_fate(const struct dp_ctx *ctx, const struct zebra_tc_look *look,
			      const struct zebra_tc_seen *seen, ifindex_t *who)
{
	const struct zebra_tc_own *want = want_find(ctx, look->ifindex, seen);
	const struct dp_dev *dev = ctx_dev(ctx, look->ifindex);
	const struct dp_port *port = ctx_port(ctx, look->ifindex);
	enum zebra_tc_row row = seen->id.row;
	bool unknown = dp_dev_unknown(dev), all;
	enum zebra_tc_vlan_place place;

	if (row_marks(row) && marker_undecided(ctx, dev))
		return DP_UNDECIDED;
	/* in a kernel that takes it for another one it can stop known unicast, so it waits for nothing */
	if (row == ZEBRA_TC_ROW_JUMP_MISS && ctx->view->facts->miss == ZEBRA_TC_MISS_ROW_GOES)
		return DP_GOES;
	if (want && !seen_misplaced(look, seen) && zebra_tc_fits(want, seen) != ZEBRA_TC_FIT_OTHER)
		return DP_RIGHT;
	if (row == ZEBRA_TC_ROW_CLEAR)
		return clear_fate(ctx, dev, want, seen, who);
	if (drop_place(seen, &place, &all)) {
		if (unknown && seen_of_row(seen))
			return DP_NOT_KNOWN;
		if (port && !seen_misplaced(look, seen))
			return drop_fate(port, seen, place, all);
	}

	/* what nobody will want in this place, or what does harm there now */
	if (!seen_possible(ctx, seen) || seen_misplaced(look, seen) ||
	    (dev && !row_of_kind(row, dev->dev)) || (row_marks(row) && dp_dev_uncleared(ctx, dev)))
		return DP_GOES;
	if (unknown)
		return DP_NOT_KNOWN;
	if (!ctx->view->loop->start_over && !peer_left(ctx, look->ifindex, seen) &&
	    !(row_of_lacp(row) && dev && dev->dev->sign_known))
		return DP_START;
	return path_needed(ctx, dev, &seen->id) ? DP_STOPS : DP_GOES;
}

/* ---- the plan of a pass ---- */

static struct zevpn_dp_tried_for tried_for(const struct zevpn_dp_facts *facts, ifindex_t ifindex)
{
	const struct zevpn_dp_dev *dev = facts_dev(facts, ifindex);
	const struct zevpn_dp_es *es = facts_es(facts, ifindex);
	struct zevpn_dp_tried_for tried = { .dev = { .ifindex = ifindex } };

	if (dev)
		tried.dev = *dev;
	if (es)
		tried.es_changes = es->changes;
	return tried;
}

static bool tried_for_same(const struct zevpn_dp_tried_for *a, const struct zevpn_dp_tried_for *b)
{
	return a->es_changes == b->es_changes && a->dev.record == b->dev.record &&
	       a->dev.kind == b->dev.kind && a->dev.bridge_known == b->dev.bridge_known &&
	       a->dev.bridge == b->dev.bridge && a->dev.out_of_sync == b->dev.out_of_sync &&
	       a->dev.short_timeout == b->dev.short_timeout && a->dev.bond == b->dev.bond;
}

static struct zevpn_dp_loop_dev *loop_dev(const struct zevpn_dp_loop *loop, ifindex_t ifindex)
{
	for (unsigned int i = 0; i < darr_len(loop->devs); i++)
		if (loop->devs[i].ifindex == ifindex)
			return &loop->devs[i];
	return NULL;
}

/* A clsact is a key of its own on its device, and so are the accepts. */
static bool write_same(const struct zevpn_dp_write *a, const struct zevpn_dp_write *b)
{
	return a->ifindex == b->ifindex &&
	       (a->op == ZEVPN_DP_CLSACT) == (b->op == ZEVPN_DP_CLSACT) &&
	       (a->op == ZEVPN_DP_VLANS) == (b->op == ZEVPN_DP_VLANS) &&
	       a->own.kind == b->own.kind && !key_cmp(&a->own.key, &b->own.key);
}

static struct zevpn_dp_sent *sent_find(const struct zevpn_dp_loop *loop,
				       const struct zevpn_dp_write *write)
{
	for (unsigned int i = 0; i < darr_len(loop->sent); i++)
		if (write_same(&loop->sent[i].write, write))
			return &loop->sent[i];
	return NULL;
}

/*
 * The time until which a write that is made again on the device is held, 0: it is
 * not. soon: what the write takes away does harm, so it is held a second at most.
 */
static int64_t write_held(const struct zevpn_dp_view *view, ifindex_t ifindex, bool soon,
			  int64_t now)
{
	const struct zevpn_dp_loop_dev *dev = loop_dev(view->loop, ifindex);
	struct zevpn_dp_tried_for tried = tried_for(view->facts, ifindex);
	int64_t until;

	if (!dev || !tried_for_same(&dev->tried_for, &tried))
		return 0;
	until = dev->held_until;
	if (soon)
		until = MIN(until, dev->last_try + ZEVPN_DP_HOLD_SHORT);
	return now < until ? until : 0;
}

/* The row of the key that the last decision left, NULL: none, or on another device. */
static const struct zevpn_dp_row *row_left(const struct zevpn_dp_view *view, ifindex_t ifindex,
					   const struct zebra_tc_own *own)
{
	const struct zevpn_dp_dev *dev = facts_dev(view->facts, ifindex);

	for (unsigned int i = 0; i < darr_len(view->loop->rows); i++) {
		const struct zevpn_dp_row *row = &view->loop->rows[i];

		if (row->ifindex == ifindex && row->record == (dev ? dev->record : 0) &&
		    row->own.kind == own->kind && !key_cmp(&row->own.key, &own->key))
			return row;
	}
	return NULL;
}

static bool own_same(const struct zebra_tc_own *a, const struct zebra_tc_own *b)
{
	const struct zebra_tc_content *x = &a->content, *y = &b->content;

	return a->kind == b->kind && !key_cmp(&a->key, &b->key) && x->match == y->match &&
	       ipaddr_is_same(&x->tunnel_src, &y->tunnel_src) && x->vid == y->vid &&
	       !memcmp(&x->mac, &y->mac, sizeof(x->mac)) && x->fw_mask == y->fw_mask &&
	       x->act == y->act && x->chain == y->chain && x->mark == y->mark &&
	       x->mark_mask == y->mark_mask && x->edit_at == y->edit_at && x->edit == y->edit &&
	       x->edit_mask == y->edit_mask;
}

/* struct zevpn_dp_write.again. The accepts have the changes of their segment in tried_for(). */
static bool write_again(const struct dp_ctx *ctx, const struct zevpn_dp_write *write)
{
	const struct zevpn_dp_view *view = ctx->view;
	const struct zevpn_dp_dev *dev = facts_dev(view->facts, write->ifindex);
	const struct zebra_tc_seen seen = { .key = write->own.key };
	const struct zevpn_dp_row *left;
	const struct zebra_tc_own *want;

	switch (write->op) {
	case ZEVPN_DP_VLANS:
		return true;
	case ZEVPN_DP_CLSACT:
		for (unsigned int i = 0; i < darr_len(view->loop->rows); i++)
			if (view->loop->rows[i].ifindex == write->ifindex &&
			    view->loop->rows[i].record == (dev ? dev->record : 0))
				return true;
		return sent_find(view->loop, write);
	case ZEVPN_DP_PUT:
		left = row_left(view, write->ifindex, &write->own);
		return left && left->wanted && own_same(&left->own, &write->own);
	case ZEVPN_DP_DELETE:
		break;
	}
	/* who left it here: nobody, a wish that is over, or somebody who changed a wanted one */
	left = row_left(view, write->ifindex, &write->own);
	want = want_find(ctx, write->ifindex, &seen);
	return !left || (left->wanted && want && own_same(&left->own, want));
}

/* The write is the delete of a marker: the one kind of delete a hold keeps shorter. */
static bool write_unmarks(const struct zevpn_dp_write *write)
{
	enum tc_filter_parent hook;

	return write->op == ZEVPN_DP_DELETE &&
	       row_marks(zebra_tc_row_of(&write->own.key, write->own.kind, false, &hook).row);
}

/* Every filter of zebra's keeps frames out, or leads to one that does, and needs the clsact. */
static bool write_shuts(const struct zevpn_dp_write *write)
{
	return write->op == ZEVPN_DP_PUT || write->op == ZEVPN_DP_CLSACT;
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

static bool row_jumps(enum zebra_tc_row row)
{
	return row == ZEBRA_TC_ROW_JUMP || row == ZEBRA_TC_ROW_JUMP_MISS;
}

/*
 * The jumps lead to the drops, and the marker of every VTEP takes the frames
 * that no peer's marker took: each needs the others of its device before it.
 */
static bool put_last(const struct zebra_tc_own *own)
{
	enum tc_filter_parent hook;
	enum zebra_tc_row row = zebra_tc_row_of(&own->key, own->kind, false, &hook).row;

	return row_jumps(row) || row == ZEBRA_TC_ROW_MARKER;
}

/* Those that nobody wants, or that are damaged. jumps: these alone, or the others. */
static void plan_deletes(struct zevpn_dp_write **writes, const struct dp_ctx *ctx,
			 const struct zebra_tc_look *look, bool jumps)
{
	ifindex_t who;

	for (unsigned int i = 0; i < darr_len(look->own); i++) {
		const struct zebra_tc_seen *seen = &look->own[i];

		if (seen->id.row != ZEBRA_TC_ROW_SVC_DROP && row_jumps(seen->id.row) == jumps &&
		    seen_fate(ctx, look, seen, &who) == DP_GOES)
			plan_delete(writes, look, seen);
	}
}

static void plan_puts(struct zevpn_dp_write **writes, const struct dp_ctx *ctx,
		      const struct zebra_tc_look *look, bool last)
{
	for (unsigned int i = 0; i < darr_len(ctx->wants); i++) {
		const struct zebra_tc_own *own = &ctx->wants[i].own;
		struct zevpn_dp_write write = {
			.ifindex = look->ifindex,
			.op = ZEVPN_DP_PUT,
			.own = *own,
		};

		if (ctx->wants[i].ifindex != look->ifindex || put_last(own) != last ||
		    hook_shared(look, own->key.parent) || look_find(look, own) ||
		    put_blocked(look, own))
			continue;
		darr_push(*writes, write);
	}
}

/* The accepts that are there and wanted by nobody: no port of a segment can be here. */
static void vlans_all_go(struct zebra_tc_vlans_write vlans[], const struct zebra_tc_look *look)
{
	for (unsigned int p = 0; p < ZEBRA_TC_VLANS_PLACES; p++)
		for (unsigned int i = 0; i < ZEBRA_TC_VLAN_WORDS; i++)
			vlans[p].del.w[i] = look->vlans[p].right.w[i] | look->vlans[p].other.w[i];
}

/* A place gets its first drop. Accepts in front of it cost the open VLANs nothing. */
static bool vlans_come_first(const struct zevpn_rows_plan *rows)
{
	const struct zevpn_rows *put = &rows->put[ZEBRA_TC_VLANS_CHAIN];

	return !zebra_tc_vlans_none(&put->accept) && (put->tagged || put->all);
}

/*
 * The accepts of the device, in one write. first: in front of the drops of the
 * pass, or behind them.
 */
static void plan_vlans(struct zevpn_dp_write **writes, const struct dp_ctx *ctx,
		       const struct zebra_tc_look *look, bool first)
{
	const struct dp_port *port = ctx_port(ctx, look->ifindex);
	const struct dp_dev *dev = ctx_dev(ctx, look->ifindex);
	struct zevpn_dp_write write = { .ifindex = look->ifindex, .op = ZEVPN_DP_VLANS };

	/* without a record nobody knows what it is */
	if (!port && (!look->vlans || !dev || dev_carries(dev->dev)))
		return;
	if (first != (port && vlans_come_first(&port->rows)))
		return;
	darr_append_nz(write.vlans, ZEBRA_TC_VLANS_PLACES);
	if (!port)
		vlans_all_go(write.vlans, look);
	for (unsigned int p = 0; port && p < ZEBRA_TC_VLANS_PLACES; p++) {
		write.vlans[p].put = port->rows.put[p].accept;
		write.vlans[p].del = port->rows.del[p].accept;
	}
	if (zebra_tc_vlans_count(write.vlans))
		darr_push(*writes, write);
	else
		darr_free(write.vlans);
}

static bool dev_wants(const struct dp_ctx *ctx, ifindex_t ifindex)
{
	for (unsigned int i = 0; i < darr_len(ctx->wants); i++)
		if (ctx->wants[i].ifindex == ifindex)
			return true;
	return false;
}

/* What the device needs, by what the look showed: a darr. */
static struct zevpn_dp_write *plan_dev(const struct dp_ctx *ctx, const struct zebra_tc_look *look)
{
	const struct zevpn_dp_write clsact = { .ifindex = look->ifindex, .op = ZEVPN_DP_CLSACT };
	struct zevpn_dp_write *writes = NULL;

	if (look->place == ZEBRA_TC_PLACE_NO_DEVICE)
		return NULL;
	/* nothing leads to a drop any more when that goes */
	plan_deletes(&writes, ctx, look, true);
	plan_deletes(&writes, ctx, look, false);
	if (look->place == ZEBRA_TC_PLACE_NONE && dev_wants(ctx, look->ifindex))
		darr_push(writes, clsact);
	if (look->place == ZEBRA_TC_PLACE_CLSACT) {
		plan_vlans(&writes, ctx, look, true);
		plan_puts(&writes, ctx, look, false);
		plan_puts(&writes, ctx, look, true);
		plan_vlans(&writes, ctx, look, false);
	}
	return writes;
}

/* The filter has a write among those of its device. */
static bool writes_have(const struct zevpn_dp_write *writes, enum zevpn_dp_op op,
			const struct zebra_tc_key *key, enum zebra_tc_kind kind)
{
	for (unsigned int i = 0; i < darr_len(writes); i++)
		if (writes[i].op == op && writes[i].own.kind == kind &&
		    !key_cmp(&writes[i].own.key, key))
			return true;
	return false;
}

/* What the next decision has to know of the device. writes: all it needs now, held or not. */
static void plan_rows(struct zevpn_dp_plan *plan, const struct dp_ctx *ctx,
		      const struct zebra_tc_look *look, const struct zevpn_dp_write *writes)
{
	const struct zevpn_dp_dev *dev = facts_dev(ctx->view->facts, look->ifindex);
	struct zevpn_dp_row row = { .ifindex = look->ifindex, .record = dev ? dev->record : 0 };
	unsigned int i;

	row.wanted = true;
	for (i = 0; i < darr_len(ctx->wants); i++) {
		row.own = ctx->wants[i].own;
		if (ctx->wants[i].ifindex == look->ifindex &&
		    (look_right(look, &row.own) ||
		     writes_have(writes, ZEVPN_DP_PUT, &row.own.key, row.own.kind)))
			darr_push(plan->rows, row);
	}
	row.wanted = false;
	for (i = 0; i < darr_len(look->own); i++) {
		const struct zebra_tc_seen *seen = &look->own[i];

		row.own = (struct zebra_tc_own){ .key = seen->key, .kind = seen->kind };
		if (seen->id.row != ZEBRA_TC_ROW_SVC_DROP && !want_find(ctx, look->ifindex, seen) &&
		    !writes_have(writes, ZEVPN_DP_DELETE, &seen->key, seen->kind))
			darr_push(plan->rows, row);
	}
}

/* Nobody could say this time what the device has: what was known of it stays. */
static void plan_rows_unread(struct zevpn_dp_plan *plan, const struct dp_ctx *ctx)
{
	const struct zevpn_dp_row *rows = ctx->view->loop->rows;

	for (unsigned int i = 0; i < darr_len(rows); i++) {
		const struct zevpn_dp_dev *dev = facts_dev(ctx->view->facts, rows[i].ifindex);
		const struct zebra_tc_look *look = pass_look(ctx->view->pass, rows[i].ifindex);

		if (dev && dev->record == rows[i].record &&
		    (!look || !look_good(look) ||
		     !look_of_dev(ctx->view->facts, ctx->view->pass, look)))
			darr_push(plan->rows, rows[i]);
	}
}

/* The write is not made before until, 0: now. */
static bool plan_held_back(struct zevpn_dp_plan *plan, int64_t until)
{
	if (until && (!plan->held_until || until < plan->held_until))
		plan->held_until = until;
	return until;
}

/*
 * The port has its segment, and nobody can say now whether it still waits: it was not
 * read, or its bridge is not known.
 */
static bool wait_goes_on(const struct dp_ctx *ctx, const struct zevpn_dp_wait *wait)
{
	const struct zebra_tc_look *look = pass_look(ctx->view->pass, wait->ifindex);
	const struct zevpn_dp_es *es = facts_es(ctx->view->facts, wait->ifindex);
	const struct dp_dev *dev = ctx_dev(ctx, wait->ifindex);

	if (!es || es->closed || !dev || dev->dev->record != wait->record)
		return false;
	return !look || !look_good(look) || !es->port_known || dp_dev_unknown(dev);
}

static void plan_wait(struct zevpn_dp_plan *plan, const struct zevpn_dp_wait *wait, int64_t now)
{
	int64_t until = wait->since + (wait->closed ? ZEVPN_DP_WAIT_TOLD : ZEVPN_DP_HOLD_SHORT);

	darr_push(plan->waits, *wait);
	/* a pass at the time when it is over, or has to be told */
	if (now >= until)
		return;
	plan_held_back(plan, until);
	if (!wait->closed)
		darr_push(plan->needing, wait->ifindex);
}

static void plan_waits(struct zevpn_dp_plan *plan, const struct dp_ctx *ctx)
{
	const struct zevpn_dp_wait *waits = ctx->view->loop->waits;

	for (unsigned int i = 0; i < darr_len(waits); i++)
		if (wait_goes_on(ctx, &waits[i]))
			plan_wait(plan, &waits[i], ctx->now);
	for (unsigned int i = 0; i < darr_len(ctx->ports); i++) {
		const struct dp_port *port = &ctx->ports[i];
		struct zevpn_dp_wait wait = { .ifindex = port->ifindex,
					      .record = ctx_dev(ctx, port->ifindex)->dev->record,
					      .since = port->waits_since,
					      .closed = port->waits_closed };

		if (!port->waits_since || wait_goes_on(ctx, &wait))
			continue;
		if (port->waits_closed)
			wait.peer = port->closed_for;
		plan_wait(plan, &wait, ctx->now);
	}
}

void zevpn_dp_plan_fini(struct zevpn_dp_plan *plan)
{
	struct zevpn_dp_write *write;

	darr_foreach_p (plan->writes, write)
		darr_free(write->vlans);
	darr_free(plan->writes);
	darr_free(plan->needing);
	darr_free(plan->rows);
	darr_free(plan->waits);
}

/* What is written there closes a port: it is that, its bridge or a VXLAN device there. */
static bool dev_closes(const struct dp_ctx *ctx, const struct dp_dev *dev)
{
	ifindex_t at = dev ? dev_serves(dev->dev) : IFINDEX_INTERNAL;

	for (unsigned int i = 0; dev && i < darr_len(ctx->ports); i++) {
		const struct dp_port *port = &ctx->ports[i];
		bool there = at != IFINDEX_INTERNAL && port->bridge == at;

		/* a closed one needs its own two hooks alone */
		if (port->leaks && (port->ifindex == dev->dev->ifindex ||
				    (there && port->rows.want[ZEBRA_TC_VLANS_CHAIN].all) ||
				    (there && port->rows.want[ZEBRA_TC_VLANS_CHAIN].tagged)))
			return true;
	}
	return false;
}

/* What opens can wait longer than what closes. false: nothing is left to write. */
static bool plan_vlans_split(struct zevpn_dp_plan *plan, struct zevpn_dp_write *write,
			     int64_t puts_until, int64_t dels_until)
{
	struct zebra_tc_vlans puts = {}, dels = {};

	for (unsigned int p = 0; p < ZEBRA_TC_VLANS_PLACES; p++)
		for (unsigned int i = 0; i < ZEBRA_TC_VLAN_WORDS; i++) {
			puts.w[i] |= write->vlans[p].put.w[i];
			dels.w[i] |= write->vlans[p].del.w[i];
		}
	if (!zebra_tc_vlans_none(&puts) && plan_held_back(plan, puts_until))
		for (unsigned int p = 0; p < ZEBRA_TC_VLANS_PLACES; p++)
			memset(&write->vlans[p].put, 0, sizeof(write->vlans[p].put));
	if (!zebra_tc_vlans_none(&dels) && plan_held_back(plan, dels_until))
		for (unsigned int p = 0; p < ZEBRA_TC_VLANS_PLACES; p++)
			memset(&write->vlans[p].del, 0, sizeof(write->vlans[p].del));
	return zebra_tc_vlans_count(write->vlans);
}

/* What the VXLAN devices need, or what all others do */
static void plan_devs(struct zevpn_dp_plan *plan, const struct dp_ctx *ctx, bool vxlan, int64_t now)
{
	const struct zevpn_dp_view *view = ctx->view;

	for (unsigned int i = 0; i < view->pass->look_count; i++) {
		const struct zebra_tc_look *look = &view->pass->looks[i];
		const struct dp_dev *dev = ctx_dev(ctx, look->ifindex);
		bool uncleared = dp_dev_uncleared(ctx, dev), closes = dev_closes(ctx, dev);
		struct zevpn_dp_write *writes;

		if ((dev && dev_vxlan(dev->dev)) != vxlan || !look_good(look) ||
		    !look_of_dev(view->facts, view->pass, look))
			continue;
		writes = plan_dev(ctx, look);
		if (darr_len(writes))
			darr_push(plan->needing, look->ifindex);
		plan_rows(plan, ctx, look, writes);
		for (unsigned int j = 0; j < darr_len(writes); j++) {
			bool soon = closes || write_shuts(&writes[j]) ||
				    (uncleared && write_unmarks(&writes[j]));
			int64_t until = 0;

			writes[j].again = write_again(ctx, &writes[j]);
			if (writes[j].again)
				until = write_held(view, look->ifindex, soon, now);

			if (writes[j].op == ZEVPN_DP_VLANS
				    ? plan_vlans_split(plan, &writes[j],
						       write_held(view, look->ifindex, false, now),
						       until)
				    : !plan_held_back(plan, until))
				darr_push(plan->writes, writes[j]);
			else
				darr_free(writes[j].vlans);
		}
		darr_free(writes);
	}
}

/* What drops by a mark at a port, and what clears it, is written before what marks. */
void zevpn_dp_decide(struct zevpn_dp_plan *plan, const struct zevpn_dp_view *view, int64_t now)
{
	struct dp_ctx ctx;

	memset(plan, 0, sizeof(*plan));
	ctx_init(&ctx, view, now);
	plan_devs(plan, &ctx, false, now);
	plan_devs(plan, &ctx, true, now);
	plan_rows_unread(plan, &ctx);
	plan_waits(plan, &ctx);
	list_unique(&plan->needing);
	ctx_fini(&ctx);
}

/* ---- what is sent of a plan ---- */

static struct zevpn_dp_stand stand_of(const struct zevpn_dp_facts *facts, ifindex_t ifindex)
{
	struct zevpn_dp_stand stand = { .dev = tried_for(facts, ifindex) };
	ifindex_t bridge = dev_serves(facts_dev(facts, ifindex));

	for (unsigned int i = 0; i < facts->es_count; i++) {
		const struct zevpn_dp_es *es = &facts->ess[i];

		if (es->port != ifindex &&
		    (bridge == IFINDEX_INTERNAL || es_bridge(facts, es) != bridge))
			continue;
		stand.es_count++;
		stand.es_newest = MAX(stand.es_newest, es->changes);
	}
	return stand;
}

static bool stand_same(const struct zevpn_dp_stand *a, const struct zevpn_dp_stand *b)
{
	return tried_for_same(&a->dev, &b->dev) && a->es_count == b->es_count &&
	       a->es_newest == b->es_newest;
}

/* The device the write was decided for is gone: nothing of it is there to be closed. */
static bool stand_gone(const struct zevpn_dp_stand *then, const struct zevpn_dp_stand *now)
{
	return then->dev.dev.record && then->dev.dev.record != now->dev.dev.record;
}

void zevpn_dp_sending_begin(struct zevpn_dp_sending *sending, struct zevpn_dp_plan *plan,
			    const struct zevpn_dp_facts *facts)
{
	zevpn_dp_sending_fini(sending);
	sending->plan = *plan;
	memset(plan, 0, sizeof(*plan));
	for (unsigned int i = 0; i < darr_len(sending->plan.writes); i++)
		darr_push(sending->stands, stand_of(facts, sending->plan.writes[i].ifindex));
	if (darr_len(sending->plan.writes))
		darr_append_nz(sending->unwanted, darr_len(sending->plan.writes));
}

/* Takes out of the write what must not be sent any more. false: nothing is left of it. */
static bool sending_keeps(struct zevpn_dp_write *write, const struct zevpn_dp_stand *then,
			  const struct zevpn_dp_facts *facts)
{
	struct zevpn_dp_stand now = stand_of(facts, write->ifindex);
	enum tc_filter_parent hook;

	if (stand_same(then, &now))
		return true;
	if (stand_gone(then, &now))
		return false;
	/* it closes nothing, and an old sign can take a host away from an open VLAN */
	if (row_of_lacp(zebra_tc_row_of(&write->own.key, write->own.kind, false, &hook).row))
		return false;
	if (write->op != ZEVPN_DP_VLANS)
		return write->op != ZEVPN_DP_DELETE;
	/* an accept that goes closes */
	for (unsigned int p = 0; p < ZEBRA_TC_VLANS_PLACES; p++)
		memset(&write->vlans[p].put, 0, sizeof(write->vlans[p].put));
	return zebra_tc_vlans_count(write->vlans);
}

/* What the write has left without the accepts that are not wanted now. false: nothing. */
static bool sending_vlans(const struct zevpn_dp_sending *sending,
			  const struct zevpn_dp_write *write,
			  struct zebra_tc_vlans_write vlans[ZEBRA_TC_VLANS_PLACES])
{
	memcpy(vlans, write->vlans, ZEBRA_TC_VLANS_PLACES * sizeof(vlans[0]));
	for (unsigned int p = 0; p < ZEBRA_TC_VLANS_PLACES; p++)
		for (unsigned int i = 0; i < ZEBRA_TC_VLAN_WORDS; i++)
			vlans[p].put.w[i] &= sending->accepts[p].w[i];
	return zebra_tc_vlans_count(vlans);
}

static bool ask_accepts(const struct dp_ctx *ctx, struct zevpn_dp_sending *sending,
			const struct zevpn_dp_write *write)
{
	const struct dp_port *port = ctx_port(ctx, write->ifindex);
	struct zebra_tc_vlans_write vlans[ZEBRA_TC_VLANS_PLACES];

	memset(sending->accepts, 0, sizeof(sending->accepts));
	for (unsigned int p = 0; port && p < ZEBRA_TC_VLANS_PLACES; p++)
		sending->accepts[p] = port->rows.want[p].accept;
	return sending_vlans(sending, write, vlans);
}

/* A write that puts something is wanted now. One that takes something away is not asked. */
static bool ask_wanted(const struct dp_ctx *ctx, struct zevpn_dp_sending *sending,
		       const struct zevpn_dp_write *write)
{
	const struct zebra_tc_seen seen = { .key = write->own.key };
	const struct zebra_tc_own *want;

	switch (write->op) {
	case ZEVPN_DP_PUT:
		want = want_find(ctx, write->ifindex, &seen);
		return want && own_same(want, &write->own);
	case ZEVPN_DP_CLSACT:
		return dev_wants(ctx, write->ifindex);
	case ZEVPN_DP_VLANS:
		return ask_accepts(ctx, sending, write);
	case ZEVPN_DP_DELETE:
		break;
	}
	return true;
}

void zevpn_dp_sending_ask(struct zevpn_dp_sending *sending, const struct zevpn_dp_view *view,
			  int64_t now)
{
	const unsigned int count = darr_len(sending->plan.writes);
	struct dp_ctx ctx;

	if (sending->out || sending->at >= count)
		return;
	ctx_init(&ctx, view, now);
	sending->asked = sending->at;
	while (sending->asked < count) {
		const unsigned int i = sending->asked++;
		const struct zevpn_dp_write *write = &sending->plan.writes[i];
		const bool vlans = write->op == ZEVPN_DP_VLANS;

		/* all of it was sent */
		if (vlans && !zebra_tc_vlans_count(write->vlans))
			continue;
		sending->unwanted[i] = !ask_wanted(&ctx, sending, write);
		/* a part goes out, and what is behind it has its turn behind the answer */
		if (vlans && !sending->unwanted[i])
			break;
	}
	ctx_fini(&ctx);
}

void zevpn_dp_sending_next(struct zevpn_dp_sending *sending, const struct zevpn_dp_facts *facts,
			   unsigned int max, struct zevpn_dp_send_next *next)
{
	struct zebra_tc_vlans_write wanted[ZEBRA_TC_VLANS_PLACES];
	struct zevpn_dp_write *write;
	bool vlans, left;

	memset(next, 0, sizeof(*next));
	if (sending->out || sending->at >= darr_len(sending->plan.writes))
		return;
	write = &sending->plan.writes[sending->at];
	vlans = write->op == ZEVPN_DP_VLANS;
	/* all of it was sent */
	left = !vlans || zebra_tc_vlans_count(write->vlans);
	if (left && sending->at >= sending->asked) {
		next->what = ZEVPN_DP_SEND_ASK;
		return;
	}
	if (left && (sending->unwanted[sending->at] ||
		     !sending_keeps(write, &sending->stands[sending->at], facts))) {
		left = false;
		next->withdrawn = !sending->sent;
		if (!sending->error)
			sending->error = ENODATA;
	}
	next->write = *write;
	next->write.vlans = NULL;
	if (left && vlans) {
		next->what = ZEVPN_DP_SEND_PART;
		sending_vlans(sending, write, wanted);
		zebra_tc_vlans_take(next->part, wanted, max);
		for (unsigned int p = 0; p < ZEBRA_TC_VLANS_PLACES; p++)
			for (unsigned int i = 0; i < ZEBRA_TC_VLAN_WORDS; i++) {
				write->vlans[p].put.w[i] &= ~next->part[p].put.w[i];
				write->vlans[p].del.w[i] &= ~next->part[p].del.w[i];
			}
		sending->out = sending->sent = true;
		return;
	}
	next->what = left ? ZEVPN_DP_SEND_WRITE : ZEVPN_DP_SEND_DONE;
	next->error = sending->error;
	sending->error = 0;
	sending->sent = false;
	sending->at++;
}

void zevpn_dp_sending_answered(struct zevpn_dp_sending *sending, int error)
{
	sending->out = false;
	/* what is wanted can be another thing by now */
	sending->asked = sending->at;
	if (!sending->error)
		sending->error = error;
}

void zevpn_dp_sending_fini(struct zevpn_dp_sending *sending)
{
	zevpn_dp_plan_fini(&sending->plan);
	darr_free(sending->stands);
	darr_free(sending->unwanted);
	memset(sending, 0, sizeof(*sending));
}

/* ---- the loop ---- */

bool zevpn_dp_start_peers(const struct zevpn_dp_facts *facts,
			  const struct zevpn_dp_evidence *evidence)
{
	for (unsigned int i = 0; i < facts->es_count; i++) {
		const struct zevpn_dp_es *es = &facts->ess[i];
		const struct zevpn_dp_evidence_dev *port;
		const struct zevpn_dp_dev *dev;

		/* one that is closed tells no peer apart */
		if (es->port == IFINDEX_INTERNAL || es->peer_routed || es->closed ||
		    es->role.reason == ZEVPN_ROLE_BYPASS)
			continue;
		port = zevpn_dp_evidence_find(evidence, es->port);
		dev = facts_dev(facts, es->port);
		if (!port || !port->seen || port->old_drop || port->old_bias_drop ||
		    (dev && dev->record != port->record))
			return false;
	}
	return true;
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
	darr_free(loop->rows);
	darr_free(loop->waits);
	darr_free(loop->heard);
}

static struct zevpn_dp_loop_dev *loop_dev_get(struct zevpn_dp_loop *loop, ifindex_t ifindex)
{
	struct zevpn_dp_loop_dev *dev = loop_dev(loop, ifindex);

	if (!dev) {
		dev = darr_appendz(loop->devs);
		dev->ifindex = ifindex;
	}
	return dev;
}

static void loop_dev_free(struct zevpn_dp_loop_dev *dev)
{
	dev->tries = 0;
	dev->last_try = 0;
	dev->hold = 0;
	dev->held_until = 0;
}

/* The last moment of the start, 0: without a configuration it does not end. */
static int64_t start_ends(const struct zevpn_dp_loop *loop)
{
	int64_t ends;

	if (!loop->configured_since)
		return 0;
	ends = MAX(loop->started, loop->configured_since) + ZEVPN_DP_START_MAX;
	if (loop->ready_since)
		ends = MIN(ends, loop->ready_since + ZEVPN_DP_START_SETTLE);
	return ends;
}

static void loop_start_step(struct zevpn_dp_loop *loop, const struct zevpn_dp_start *start,
			    int64_t now)
{
	int64_t ends;

	if (loop->start_over)
		return;
	if (start->configured && !loop->configured_since)
		loop->configured_since = now;
	loop->echoed = loop->echoed || start->echoed;
	loop->queue_drained = loop->queue_drained || (loop->echoed && start->queue_empty);
	if (!start->configured || !start->overlay || !loop->queue_drained || !start->peers_here)
		loop->ready_since = 0;
	else if (!loop->ready_since)
		loop->ready_since = now;
	ends = start_ends(loop);
	if (!ends || now < ends)
		return;
	loop->start_over = true;
	/* what the start kept goes now. A pass that runs is decided by it anyway */
	if (loop->phase == ZEVPN_DP_IDLE)
		loop->write_due = now;
}

static int64_t earlier(int64_t due, int64_t other)
{
	return other && other < due ? other : due;
}

static int64_t loop_due(const struct zevpn_dp_loop *loop)
{
	int64_t due = loop->ended + ZEVPN_DP_PERIOD;

	if (!loop->ended)
		return loop->started;
	if (loop->changed)
		due = earlier(due, loop->began + ZEVPN_DP_GAP);
	if (loop->bell)
		due = earlier(due, zevpn_pace_next(loop->began, loop->ended, ZEVPN_DP_GAP));
	due = earlier(due, loop->write_due);
	due = earlier(due, loop->index_due);
	for (unsigned int i = 0; i < darr_len(loop->devs); i++)
		due = earlier(due, loop->devs[i].look_due);
	/* whatever asks for it: the kernel's events and the routes wait for the passes */
	return MAX(due, loop->done + MIN(loop->done - loop->began, ZEVPN_DP_PAUSE_MAX));
}

/* No request is out: the next pass is due, or wake says when to ask again. */
static enum zevpn_dp_todo loop_idle(struct zevpn_dp_loop *loop, int64_t now)
{
	int64_t due = loop_due(loop);

	loop->wake = 0;
	if (now >= due)
		return ZEVPN_DP_TODO_PASS;
	if (!loop->start_over) {
		due = earlier(due, start_ends(loop));
		if (loop->echoed && !loop->queue_drained)
			due = earlier(due, now + ZEVPN_DP_START_ASK);
	}
	loop->wake = due;
	return ZEVPN_DP_TODO_NONE;
}

static bool list_has(const struct zevpn_dp_loop_event *event, ifindex_t ifindex)
{
	return event->list_count && bsearch(&ifindex, event->list, event->list_count,
					    sizeof(*event->list), ifindex_cmp);
}

/* The last look has answered, or there was none to send. */
static enum zevpn_dp_todo loop_looked_all(struct zevpn_dp_loop *loop, int64_t now)
{
	loop->phase = ZEVPN_DP_DECIDING;
	loop->ended = loop->done = now;
	return ZEVPN_DP_TODO_DECIDE;
}

static enum zevpn_dp_todo loop_pass(struct zevpn_dp_loop *loop,
				    const struct zevpn_dp_loop_event *event, int64_t now)
{
	loop->phase = ZEVPN_DP_LOOKING;
	loop->out = event->list_count;
	loop->wake = 0;
	loop->began = now;
	loop->changed = false;
	loop->bell = false;
	loop->write_due = 0;
	loop->index_due = 0;
	for (unsigned int i = 0; i < darr_len(loop->devs); i++) {
		struct zevpn_dp_loop_dev *dev = &loop->devs[i];

		dev->look_due = 0;
		if (list_has(event, dev->ifindex))
			continue;
		dev->look_hold = 0;
		dev->failed_since = 0;
	}
	return loop->out ? ZEVPN_DP_TODO_NONE : loop_looked_all(loop, now);
}

static enum zevpn_dp_todo loop_looked(struct zevpn_dp_loop *loop,
				      const struct zevpn_dp_loop_event *event, int64_t now)
{
	struct zevpn_dp_loop_dev *dev = event->error ? loop_dev_get(loop, event->ifindex)
						     : loop_dev(loop, event->ifindex);

	if (event->error) {
		dev->look_hold = zevpn_pace_hold(dev->look_hold, ZEVPN_DP_HOLD_MAX);
		dev->look_due = now + dev->look_hold;
		dev->needed = now;
		if (!dev->failed_since)
			dev->failed_since = now;
	} else if (dev) {
		dev->look_hold = 0;
		dev->failed_since = 0;
	}
	loop->out--;
	return loop->out ? ZEVPN_DP_TODO_NONE : loop_looked_all(loop, now);
}

/* The plan writes something again on the device: after some tries the next has to wait. */
static void loop_try(struct zevpn_dp_loop *loop, const struct zevpn_dp_tried_for *tried,
		     ifindex_t ifindex, int64_t now)
{
	struct zevpn_dp_loop_dev *dev = loop_dev_get(loop, ifindex);
	bool held = now < dev->held_until;

	dev->tried_for = *tried;
	dev->last_try = now;
	dev->needed = now;
	/* what is held shorter went by the hold, which stays as it is for the rest */
	if (held)
		return;
	dev->tries++;
	if (dev->tries < ZEVPN_DP_FREE_TRIES)
		return;
	dev->hold = zevpn_pace_hold(dev->hold, ZEVPN_DP_HOLD_MAX);
	dev->held_until = now + dev->hold;
}

static void loop_tries(struct zevpn_dp_loop *loop, const struct zevpn_dp_loop_event *event,
		       int64_t now)
{
	const struct zevpn_dp_plan *plan = event->plan;
	unsigned int i, kept = 0;

	for (i = 0; i < darr_len(plan->needing); i++) {
		struct zevpn_dp_loop_dev *dev = loop_dev(loop, plan->needing[i]);

		if (dev && now < dev->held_until)
			dev->needed = now;
	}
	for (i = 0; i < darr_len(loop->devs); i++) {
		struct zevpn_dp_loop_dev *dev = &loop->devs[i];
		struct zevpn_dp_tried_for tried = tried_for(event->facts, dev->ifindex);

		if (dev->tries && (!tried_for_same(&dev->tried_for, &tried) ||
				   now - dev->needed >= ZEVPN_DP_HOLD_FORGET))
			loop_dev_free(dev);
	}
	for (i = 0; i < darr_len(loop->devs); i++)
		if (loop->devs[i].tries || loop->devs[i].look_hold)
			loop->devs[kept++] = loop->devs[i];
	if (kept < darr_len(loop->devs))
		darr_setlen(loop->devs, kept);
}

bool zevpn_dp_accepts_sent(const struct zevpn_dp_loop *loop, ifindex_t ifindex)
{
	const struct zevpn_dp_write accepts = { .ifindex = ifindex, .op = ZEVPN_DP_VLANS };

	return sent_find(loop, &accepts);
}

/* The look showed what the write was to bring about. */
static bool sent_settled(const struct zevpn_dp_write *write, const struct zebra_tc_look *look)
{
	switch (write->op) {
	case ZEVPN_DP_PUT:
		return look_right(look, &write->own);
	case ZEVPN_DP_DELETE:
		return !look_find(look, &write->own);
	case ZEVPN_DP_CLSACT:
		return look->place != ZEBRA_TC_PLACE_NONE;
	case ZEVPN_DP_VLANS:
		/* others can be wanted now: it is done when the device needs nothing */
		break;
	}
	return false;
}

/* What came of a write is told until a look shows it done, or its facts are gone. */
static void loop_sent(struct zevpn_dp_loop *loop, const struct zevpn_dp_loop_event *event)
{
	const struct zevpn_dp_plan *plan = event->plan;
	unsigned int i, kept = 0;

	for (i = 0; i < darr_len(loop->sent); i++) {
		const struct zevpn_dp_sent *sent = &loop->sent[i];
		ifindex_t ifindex = sent->write.ifindex;
		const struct zebra_tc_look *look = pass_look(event->pass, ifindex);
		struct zevpn_dp_tried_for tried = tried_for(event->facts, ifindex);

		if (!tried_for_same(&sent->tried_for, &tried))
			continue;
		if (look && look_good(look) &&
		    (sent_settled(&sent->write, look) || !darr_len(plan->needing) ||
		     !bsearch(&ifindex, plan->needing, darr_len(plan->needing), sizeof(ifindex),
			      ifindex_cmp)))
			continue;
		loop->sent[kept++] = *sent;
	}
	if (kept < darr_len(loop->sent))
		darr_setlen(loop->sent, kept);
	for (i = 0; i < darr_len(plan->writes); i++) {
		struct zevpn_dp_sent *there = sent_find(loop, &plan->writes[i]);
		struct zevpn_dp_sent sent = {
			.write = plan->writes[i],
			.tried_for = tried_for(event->facts, plan->writes[i].ifindex),
		};

		/* the plan owns them */
		sent.write.vlans = NULL;
		/* the last answer stands until there is a new one */
		if (there)
			there->write = sent.write;
		else
			darr_push(loop->sent, sent);
	}
}

/* What the next decision has to know of this one. */
static void loop_rows(struct zevpn_dp_loop *loop, const struct zevpn_dp_plan *plan)
{
	const struct zevpn_dp_wait *wait;
	const struct zevpn_dp_row *row;

	darr_free(loop->rows);
	darr_foreach_p (plan->rows, row)
		darr_push(loop->rows, *row);
	darr_free(loop->waits);
	darr_foreach_p (plan->waits, wait)
		darr_push(loop->waits, *wait);
}

/*
 * The peers of the segments, for as long as the start lasts. Where bgpd does not say who
 * they are any more what was heard before counts no longer.
 */
static void loop_heard(struct zevpn_dp_loop *loop, const struct zevpn_dp_facts *facts)
{
	unsigned int left = 0;

	if (loop->start_over) {
		darr_free(loop->heard);
		return;
	}
	for (unsigned int i = 0; i < darr_len(loop->heard); i++) {
		const struct zevpn_dp_es *es = facts_es(facts, loop->heard[i].ifindex);

		if (heard_of_es(&loop->heard[i], facts, es) && es_tells_peers(es))
			loop->heard[left++] = loop->heard[i];
	}
	darr_setlen(loop->heard, left);
	for (unsigned int i = 0; i < facts->es_count; i++) {
		const struct zevpn_dp_es *es = &facts->ess[i];
		const struct zevpn_dp_dev *dev = es->port_known ? facts_dev(facts, es->port) : NULL;

		for (unsigned int p = 0; dev && es_tells_peers(es) && p < es_peers(es); p++) {
			const struct zevpn_dp_heard heard = {
				.ifindex = es->port,
				.record = dev->record,
				.esi = es->esi,
				.session = es->session,
				.vtep = es->role.peers[p],
			};

			if (!heard_find(loop, facts, es, &heard.vtep))
				darr_push(loop->heard, heard);
		}
	}
}

static void loop_decided(struct zevpn_dp_loop *loop, const struct zevpn_dp_loop_event *event,
			 int64_t now)
{
	loop_tries(loop, event, now);
	loop_sent(loop, event);
	loop_rows(loop, event->plan);
	loop_heard(loop, event->facts);
	loop->write_due = event->plan->held_until;
	loop->index_due = event->index_due;
	loop->counted = IFINDEX_INTERNAL;
	loop->out = darr_len(event->plan->writes);
	loop->phase = loop->out ? ZEVPN_DP_WRITING : ZEVPN_DP_IDLE;
}

/* Nobody was asked: what was to go is there still, left by the decision, and nothing was tried. */
static void loop_withdrawn(struct zevpn_dp_loop *loop, struct zevpn_dp_sent *sent)
{
	struct zevpn_dp_row row = {
		.ifindex = sent->write.ifindex,
		.record = sent->tried_for.dev.record,
		.own = { .key = sent->write.own.key, .kind = sent->write.own.kind },
	};

	if (sent->write.op == ZEVPN_DP_DELETE)
		darr_push(loop->rows, row);
	*sent = loop->sent[darr_len(loop->sent) - 1];
	darr_setlen(loop->sent, darr_len(loop->sent) - 1);
}

static void loop_written(struct zevpn_dp_loop *loop, const struct zevpn_dp_loop_event *event,
			 int64_t now)
{
	struct zevpn_dp_sent *sent = sent_find(loop, event->write);

	if (sent && event->withdrawn) {
		loop_withdrawn(loop, sent);
	} else if (sent) {
		/* one try of the time it was decided, for all writes of a device: they are side by side */
		if (sent->write.again && sent->write.ifindex != loop->counted) {
			loop_try(loop, &sent->tried_for, sent->write.ifindex, loop->ended);
			loop->counted = sent->write.ifindex;
		}
		sent->answered = true;
		sent->error = event->error;
	}
	loop->out--;
	if (loop->out)
		return;
	/* only a look says what is there now */
	loop->phase = ZEVPN_DP_IDLE;
	loop->write_due = loop->done = now;
}

enum zevpn_dp_todo zevpn_dp_loop_step(struct zevpn_dp_loop *loop,
				      const struct zevpn_dp_loop_event *event,
				      const struct zevpn_dp_start *start, int64_t now)
{
	loop_start_step(loop, start, now);
	switch (event->kind) {
	case ZEVPN_DP_LOOP_TIMER:
		break;
	case ZEVPN_DP_LOOP_CHANGE:
		loop->changed = true;
		break;
	case ZEVPN_DP_LOOP_BELL:
		loop->bell = true;
		break;
	case ZEVPN_DP_LOOP_PASS:
		if (loop->phase == ZEVPN_DP_IDLE)
			return loop_pass(loop, event, now);
		break;
	case ZEVPN_DP_LOOP_LOOKED:
		if (loop->phase == ZEVPN_DP_LOOKING)
			return loop_looked(loop, event, now);
		break;
	case ZEVPN_DP_LOOP_DECIDED:
		if (loop->phase == ZEVPN_DP_DECIDING)
			loop_decided(loop, event, now);
		break;
	case ZEVPN_DP_LOOP_WRITTEN:
		if (loop->phase == ZEVPN_DP_WRITING)
			loop_written(loop, event, now);
		break;
	}
	return loop->phase == ZEVPN_DP_IDLE ? loop_idle(loop, now) : ZEVPN_DP_TODO_NONE;
}

/* ---- what is told of a segment ---- */

enum zevpn_dp_state zevpn_dp_reason_state(enum zevpn_dp_reason_kind kind)
{
	switch (kind) {
	case ZEVPN_DP_REASON_START:
	case ZEVPN_DP_REASON_NOT_KNOWN:
	case ZEVPN_DP_REASON_VLANS_ASKED:
	case ZEVPN_DP_REASON_CHANGED:
		return ZEVPN_DP_IN_PROGRESS;
	case ZEVPN_DP_REASON_STALE:
	case ZEVPN_DP_REASON_UNREADABLE:
	case ZEVPN_DP_REASON_QDISCS:
	case ZEVPN_DP_REASON_VLANS_FAILED:
	case ZEVPN_DP_REASON_FOREIGN:
	case ZEVPN_DP_REASON_MANY_FOREIGN:
	case ZEVPN_DP_REASON_SHARED_BLOCK:
	case ZEVPN_DP_REASON_UNKNOWN_ATTRIBUTE:
		return ZEVPN_DP_UNKNOWN;
	case ZEVPN_DP_REASON_NOT_BRIDGED:
	case ZEVPN_DP_REASON_NO_VXLAN:
		return ZEVPN_DP_NONE;
	case ZEVPN_DP_REASON_STAYS_CLOSED:
		return ZEVPN_DP_ENFORCED;
	case ZEVPN_DP_REASON_STRAY:
	case ZEVPN_DP_REASON_BYPASS:
	case ZEVPN_DP_REASON_NO_BOND:
	case ZEVPN_DP_REASON_PER_VNI:
	case ZEVPN_DP_REASON_ON_TOP:
	case ZEVPN_DP_REASON_TOO_MANY_PEERS:
	case ZEVPN_DP_REASON_NO_INDEX:
	case ZEVPN_DP_REASON_NO_CLEAR:
	case ZEVPN_DP_REASON_MISSING:
	case ZEVPN_DP_REASON_MAX:
		break;
	}
	return ZEVPN_DP_NOT_ENFORCED;
}

static bool reason_hides_rows(enum zevpn_dp_reason_kind kind)
{
	switch (kind) {
	case ZEVPN_DP_REASON_START:
	case ZEVPN_DP_REASON_STALE:
	case ZEVPN_DP_REASON_UNREADABLE:
	case ZEVPN_DP_REASON_QDISCS:
	case ZEVPN_DP_REASON_STRAY:
	case ZEVPN_DP_REASON_VLANS_FAILED:
	case ZEVPN_DP_REASON_NOT_KNOWN:
	case ZEVPN_DP_REASON_VLANS_ASKED:
	case ZEVPN_DP_REASON_MISSING:
	case ZEVPN_DP_REASON_CHANGED:
		return true;
	case ZEVPN_DP_REASON_NOT_BRIDGED:
	case ZEVPN_DP_REASON_NO_VXLAN:
	case ZEVPN_DP_REASON_BYPASS:
	case ZEVPN_DP_REASON_NO_BOND:
	case ZEVPN_DP_REASON_PER_VNI:
	case ZEVPN_DP_REASON_ON_TOP:
	case ZEVPN_DP_REASON_TOO_MANY_PEERS:
	case ZEVPN_DP_REASON_NO_INDEX:
	case ZEVPN_DP_REASON_NO_CLEAR:
	case ZEVPN_DP_REASON_FOREIGN:
	case ZEVPN_DP_REASON_MANY_FOREIGN:
	case ZEVPN_DP_REASON_SHARED_BLOCK:
	case ZEVPN_DP_REASON_UNKNOWN_ATTRIBUTE:
	case ZEVPN_DP_REASON_STAYS_CLOSED:
	case ZEVPN_DP_REASON_MAX:
		break;
	}
	return false;
}

bool zevpn_dp_rows_seen(const struct zevpn_dp_verdict *verdict)
{
	for (unsigned int i = 0; i < verdict->reason_count; i++)
		if (reason_hides_rows(verdict->reasons[i].kind))
			return false;
	return true;
}

enum zebra_evpn_es_covered zevpn_dp_covered_form(enum zebra_evpn_es_covered now, bool was_closed,
						 bool closed)
{
	return closed && !was_closed ? ZEBRA_EVPN_ES_COVERED_NOT_KNOWN : now;
}

/* A verdict in the making. */
struct judge {
	const struct zevpn_dp_view *view;
	const struct zevpn_dp_es *es;
	struct zevpn_dp_verdict *verdict;
	int64_t now;
	/* the same for each segment */
	const struct dp_ctx *ctx;
	/* the links of the port's bond and their rows are left out */
	bool port_alone;
	/* the port with its record, NULL: not known. Its bridge, NULL: none, or not known */
	const struct dp_dev *port;
	const struct dp_dev *bridge;
	struct dp_uncovered un;
	/* darrs: the segment's devices, and the filters it needs itself */
	ifindex_t *devs;
	struct dp_want *wants;
};

/* The first of a kind is told: NULL if there is one. */
static struct zevpn_dp_reason *judge_say(struct judge *j, enum zevpn_dp_reason_kind kind,
					 ifindex_t device)
{
	struct zevpn_dp_verdict *verdict = j->verdict;
	struct zevpn_dp_reason *reason;

	for (unsigned int i = 0; i < verdict->reason_count; i++)
		if (verdict->reasons[i].kind == kind)
			return NULL;
	reason = &verdict->reasons[verdict->reason_count++];
	*reason = (struct zevpn_dp_reason){ .kind = kind, .device = device };
	return reason;
}

/* A filter for the device before it can hit the one that has the number now. */
static bool dev_replaced(const struct zevpn_dp_evidence_dev *known, const struct zevpn_dp_dev *dev)
{
	return dev && known->record != dev->record && !could_nothing(known);
}

/* NULL: the last pass did not ask the device. One that failed is one. */
static const struct zebra_tc_look *judge_look(const struct judge *j, ifindex_t ifindex)
{
	const struct zevpn_dp_pass *pass = j->view->pass;
	const struct zebra_tc_look *look = pass_look(pass, ifindex);

	return look && (!look_good(look) || look_of_dev(j->view->facts, pass, look)) ? look : NULL;
}

/* A link of the segment's bond that needs a row for LACP, or was seen with one. */
static bool judge_member(const struct judge *j, const struct zevpn_dp_dev *dev)
{
	const struct zevpn_dp_evidence_dev *known;

	if (j->port_alone || dev->bond == IFINDEX_INTERNAL || dev->bond != j->es->port)
		return false;
	known = zevpn_dp_evidence_find(j->view->evidence, dev->ifindex);
	return dev->out_of_sync || dev->short_timeout || (known && known->seen && known->lacp);
}

/*
 * The port and its links, its bridge, the VXLAN devices there, and what else could mark or
 * drop there.
 */
static void judge_devs(struct judge *j)
{
	const struct zevpn_dp_facts *facts = j->view->facts;
	const struct zevpn_dp_evidence *evidence = j->view->evidence;
	ifindex_t bridge = j->bridge ? j->bridge->dev->ifindex : IFINDEX_INTERNAL;
	unsigned int i;

	list_add(&j->devs, j->es->port);
	for (i = 0; i < facts->dev_count; i++)
		if (judge_member(j, &facts->devs[i]))
			list_add(&j->devs, facts->devs[i].ifindex);
	/* its own two hooks stop each frame, whatever comes to them */
	if (j->es->closed)
		return;
	list_add(&j->devs, bridge);
	for (i = 0; j->bridge && i < facts->dev_count; i++)
		if (dev_vxlan(&facts->devs[i]) && dev_bridge(&facts->devs[i]) == bridge)
			list_add(&j->devs, facts->devs[i].ifindex);
	for (i = 0; i < darr_len(evidence->devs); i++) {
		const struct zevpn_dp_evidence_dev *known = &evidence->devs[i];
		const struct zevpn_dp_dev *dev = facts_dev(facts, known->ifindex);

		if (!known->mark && !known->drop && !dev_replaced(known, dev))
			continue;
		/* one that nobody can place is in this bridge, if there is one */
		if (dev && dev->bridge_known ? !bridge || dev->bridge != bridge
					     : !bridge && !dp_dev_unknown(j->port))
			continue;
		darr_push_uniq(j->devs, known->ifindex);
	}
}

static void judge_init(struct judge *j)
{
	const struct dp_port *port;
	struct dp_ctx own;

	j->port = j->es->port_known ? ctx_dev(j->ctx, j->es->port) : NULL;
	j->bridge = j->port ? ctx_bridge(j->ctx, j->port->dev) : NULL;
	j->un = es_uncovered(j->ctx, j->es);
	judge_devs(j);
	port = ctx_port(j->ctx, j->es->port);
	if (!port || (!j->es->closed && !es_active(j->ctx, j->es)))
		return;
	own = *j->ctx;
	own.wants = NULL;
	if (!j->es->closed)
		want_bridge(&own, j->es);
	want_port(&own, port);
	for (unsigned int i = 0; i < j->view->facts->dev_count; i++)
		if (judge_member(j, &j->view->facts->devs[i]))
			want_lacp(&own, &j->view->facts->devs[i]);
	wants_unique(&own);
	j->wants = own.wants;
}

static void judge_fini(struct judge *j)
{
	darr_free(j->devs);
	darr_free(j->wants);
}

ifindex_t *zevpn_dp_es_devices(const struct zevpn_dp_view *view, const struct zevpn_dp_es *es)
{
	struct dp_ctx ctx;
	struct judge j = { .view = view, .es = es, .ctx = &ctx };
	ifindex_t *devs;

	ctx_init(&ctx, view, 0);
	judge_init(&j);
	devs = j.devs;
	j.devs = NULL;
	judge_fini(&j);
	ctx_fini(&ctx);
	return devs;
}

bool zevpn_dp_uncleared(const struct zevpn_dp_view *view, const struct zebra_tc_look *look)
{
	const struct zebra_tc_look *at_bridge;
	const struct zebra_tc_seen *seen;
	const struct zevpn_dp_dev *dev;
	bool marks = false;

	if (!look_good(look))
		return false;
	darr_foreach_p (look->own, seen)
		marks |= row_marks(seen->id.row);
	if (!marks)
		return false;
	dev = facts_dev(view->facts, look->ifindex);
	at_bridge = dev ? pass_look(view->pass, dev_bridge(dev)) : NULL;
	return !at_bridge || !look_good(at_bridge) || !look_cleared(at_bridge);
}

static bool judge_looks_old(struct judge *j)
{
	const struct zevpn_dp_loop *loop = j->view->loop;
	int64_t since = j->view->pass->ended ? j->view->pass->ended : loop->started;
	bool asked = j->view->evidence->qdiscs == ZEVPN_DP_QDISCS_ASKED;
	bool start = (!j->view->pass->ended || asked) && j->now - loop->started < ZEVPN_DP_STALE;

	if (start)
		judge_say(j, ZEVPN_DP_REASON_START, IFINDEX_INTERNAL);
	if (j->now - since >= ZEVPN_DP_STALE)
		judge_say(j, ZEVPN_DP_REASON_STALE, IFINDEX_INTERNAL)->since = since;
	return start;
}

static void judge_unreadable(struct judge *j, bool start)
{
	enum zevpn_dp_qdiscs qdiscs = j->view->evidence->qdiscs;

	for (unsigned int i = 0; i < darr_len(j->devs); i++) {
		const struct zebra_tc_look *look = judge_look(j, j->devs[i]);
		const struct zevpn_dp_loop_dev *dev = loop_dev(j->view->loop, j->devs[i]);
		struct zevpn_dp_reason *reason;

		if (!look || look_good(look))
			continue;
		reason = judge_say(j, ZEVPN_DP_REASON_UNREADABLE, j->devs[i]);
		if (!reason)
			break;
		reason->error = look->error ? look->error : EIO;
		reason->since = dev && dev->failed_since ? dev->failed_since : j->view->pass->ended;
	}
	if (j->es->closed)
		return;
	if (qdiscs == ZEVPN_DP_QDISCS_FAILED || (qdiscs == ZEVPN_DP_QDISCS_ASKED && !start))
		judge_say(j, ZEVPN_DP_REASON_QDISCS, IFINDEX_INTERNAL);
}

/* Why a filter is not as it was to be: by the last write to its key, or for a clsact. */
static void why_sent(const struct judge *j, struct zevpn_dp_reason *reason, ifindex_t ifindex,
		     const struct zebra_tc_own *own, bool missing)
{
	struct zevpn_dp_tried_for tried = tried_for(j->view->facts, ifindex);
	struct zevpn_dp_write write = {
		.ifindex = ifindex,
		.op = missing ? ZEVPN_DP_PUT : ZEVPN_DP_DELETE,
		.own = { .key = own->key, .kind = own->kind },
	};
	const struct zevpn_dp_sent *sent = sent_find(j->view->loop, &write);
	bool uncleared = write_unmarks(&write) &&
			 dp_dev_uncleared(j->ctx, ctx_dev(j->ctx, ifindex));

	if (!sent && missing) {
		write = (struct zevpn_dp_write){ .ifindex = ifindex, .op = ZEVPN_DP_CLSACT };
		sent = sent_find(j->view->loop, &write);
	}
	reason->held_until = write_held(j->view, ifindex,
					missing || uncleared ||
						dev_closes(j->ctx, ctx_dev(j->ctx, ifindex)),
					j->now);
	reason->why = ZEVPN_DP_WHY_IN_WORK;
	if (!sent || !sent->answered || !tried_for_same(&sent->tried_for, &tried))
		return;
	reason->why = sent->error ? ZEVPN_DP_WHY_ERROR : ZEVPN_DP_WHY_NO_ERROR;
	reason->error = sent->error;
}

static void why_missing(const struct judge *j, struct zevpn_dp_reason *reason,
			const struct zebra_tc_look *look, const struct zebra_tc_own *own)
{
	enum tc_filter_parent hook;
	struct zebra_tc_row_id id = zebra_tc_row_of(&own->key, own->kind, false, &hook);

	reason->pref = own->key.pref;
	if (id.index)
		reason->peer = j->view->indexes->idx[id.index].vtep;
	if (look->place == ZEBRA_TC_PLACE_NO_DEVICE)
		reason->why = ZEVPN_DP_WHY_NO_DEVICE;
	else if (look->place == ZEBRA_TC_PLACE_INGRESS)
		reason->why = ZEVPN_DP_WHY_PLAIN_INGRESS;
	else if (hook_shared(look, own->key.parent))
		reason->why = ZEVPN_DP_WHY_SHARED_BLOCK;
	else
		why_sent(j, reason, look->ifindex, own, true);
}

static bool vlans_first(const struct zebra_tc_vlans *vlans, vlanid_t *vid)
{
	for (*vid = 0; *vid < ZEBRA_TC_VLAN_WORDS * 64; (*vid)++)
		if (zebra_tc_vlans_has(vlans, *vid))
			return true;
	return false;
}

/* The VLANs that are open and leave without a tag. */
static struct zebra_tc_vlans vlans_untagged_open(const struct zevpn_dp_vlans *vlans)
{
	struct zebra_tc_vlans open;

	for (unsigned int i = 0; i < ZEBRA_TC_VLAN_WORDS; i++)
		open.w[i] = vlans->answers.w[i] & vlans->evis.w[i] & vlans->untagged.w[i];
	return open;
}

/* The drop of all stands where the one of what is tagged is enough: a VLAN pays for it. */
static void why_stops(const struct judge *j, struct zevpn_dp_reason *reason, enum zebra_tc_row row)
{
	const struct zebra_tc_vlans open = vlans_untagged_open(&j->es->vlans);

	if (row == ZEBRA_TC_ROW_NON_DF_DROP || row == ZEBRA_TC_ROW_ALL_DROP)
		reason->has_vid = vlans_first(&open, &reason->vid);
}

/* false: there is nothing to say about it */
static bool judge_stray_seen(struct judge *j, const struct zebra_tc_look *look,
			     const struct zebra_tc_seen *seen)
{
	const struct zebra_tc_own own = { .key = seen->key, .kind = seen->kind };
	ifindex_t who = IFINDEX_INTERNAL;
	enum dp_fate fate = seen->id.row == ZEBRA_TC_ROW_SVC_DROP
				    ? DP_RIGHT
				    : seen_fate(j->ctx, look, seen, &who);
	struct zevpn_dp_reason *reason;

	if (fate == DP_RIGHT || (fate == DP_UNDECIDED && !seen_other(j->ctx, seen)))
		return false;
	/* what only drops at the port of another segment is about that one alone */
	if (look->ifindex != j->es->port && !row_marks(seen->id.row) &&
	    seen->id.row != ZEBRA_TC_ROW_CLEAR && seen_of_row(seen) &&
	    facts_es(j->view->facts, look->ifindex))
		return false;
	reason = judge_say(j, ZEVPN_DP_REASON_STRAY, look->ifindex);
	if (!reason)
		return true;
	reason->pref = seen->key.pref;
	switch (fate) {
	case DP_START:
		reason->why = ZEVPN_DP_WHY_START;
		break;
	case DP_WAITS:
		reason->why = ZEVPN_DP_WHY_WAITS;
		reason->why_device = who;
		break;
	case DP_NOT_KNOWN:
		reason->why = ZEVPN_DP_WHY_NOT_KNOWN;
		break;
	case DP_STOPS:
		reason->why = ZEVPN_DP_WHY_STOPS;
		why_stops(j, reason, seen->id.row);
		break;
	case DP_GOES:
	case DP_RIGHT:
	case DP_UNDECIDED:
		why_sent(j, reason, look->ifindex, &own, false);
		break;
	}
	return true;
}

static void judge_strays(struct judge *j)
{
	for (unsigned int i = 0; i < darr_len(j->devs); i++) {
		const struct zebra_tc_look *look = judge_look(j, j->devs[i]);

		for (unsigned int k = 0; look && look_good(look) && k < darr_len(look->own); k++)
			if (judge_stray_seen(j, look, &look->own[k]))
				return;
	}
}

/* What the segment needs of its devices: where they are, and what they have. */
static void judge_devs_known(struct judge *j)
{
	for (unsigned int i = 0; i < darr_len(j->devs); i++) {
		const struct dp_dev *dev = ctx_dev(j->ctx, j->devs[i]);
		const struct zebra_tc_look *look = judge_look(j, j->devs[i]);

		/* in which bridge a closed port is makes no difference */
		if ((dp_dev_unknown(dev) && !(j->es->closed && j->devs[i] == j->es->port)) ||
		    !look || (look_good(look) && look->place == ZEBRA_TC_PLACE_NO_DEVICE))
			judge_say(j, ZEVPN_DP_REASON_NOT_KNOWN, j->devs[i]);
	}
}

static void judge_known(struct judge *j)
{
	if (dp_dev_unknown(j->port))
		judge_say(j, ZEVPN_DP_REASON_NOT_KNOWN, j->es->port);
	judge_devs_known(j);
	if (j->un.unknown != IFINDEX_INTERNAL)
		judge_say(j, ZEVPN_DP_REASON_NOT_KNOWN, j->un.unknown);
	/* it could be the only one that the frames reach */
	if (j->un.unplaced != IFINDEX_INTERNAL && j->un.on_top == IFINDEX_INTERNAL &&
	    (!j->bridge || !j->bridge->vxlan))
		judge_say(j, ZEVPN_DP_REASON_NOT_KNOWN, j->un.unplaced);
}

/* true: no filter is wanted for the segment. One in bypass can need them all the same */
static bool judge_none(struct judge *j)
{
	unsigned int before = j->verdict->reason_count;
	ifindex_t bridge = j->bridge ? j->bridge->dev->ifindex : j->un.top_bridge;

	/* frames that go through a device on the port need a filter as others do */
	if (j->un.on_top != IFINDEX_INTERNAL)
		bridge = IFINDEX_INTERNAL;
	else if (!dp_dev_unknown(j->port) && bridge == IFINDEX_INTERNAL)
		judge_say(j, ZEVPN_DP_REASON_NOT_BRIDGED, j->es->port);
	if (bridge != IFINDEX_INTERNAL && (!j->bridge || !j->bridge->vxlan))
		judge_say(j, ZEVPN_DP_REASON_NO_VXLAN, bridge);
	if (j->es->role.reason == ZEVPN_ROLE_BYPASS)
		judge_say(j, ZEVPN_DP_REASON_BYPASS, j->es->port);
	return j->verdict->reason_count > before;
}

static void judge_unsupported(struct judge *j)
{
	const struct zevpn_dp_es *es = j->es;
	struct zevpn_dp_reason *on_top;
	unsigned int i;

	if (j->port && j->port->dev->kind != ZEVPN_DP_KIND_BOND)
		judge_say(j, ZEVPN_DP_REASON_NO_BOND, es->port);
	if (j->un.per_vni != IFINDEX_INTERNAL)
		judge_say(j, ZEVPN_DP_REASON_PER_VNI, j->un.per_vni);
	if (j->un.on_top != IFINDEX_INTERNAL) {
		on_top = judge_say(j, ZEVPN_DP_REASON_ON_TOP, j->un.on_top);
		if (on_top)
			on_top->why_device = j->un.top_bridge;
	}
	if (zevpn_role_too_many_peers(&es->role))
		judge_say(j, ZEVPN_DP_REASON_TOO_MANY_PEERS, es->port)->count = es->role.peer_count;
	for (i = 0; i < es_peers(es); i++)
		if (!zevpn_dp_index_of(j->view->indexes, &es->role.peers[i])) {
			struct zevpn_dp_reason *reason = judge_say(j, ZEVPN_DP_REASON_NO_INDEX,
								   es->port);

			if (reason)
				reason->peer = es->role.peers[i];
		}
}

/* What the segment needs and a look did not show. The clears come before the rest. */
static void judge_missing(struct judge *j, bool clears)
{
	for (unsigned int i = 0; i < darr_len(j->wants); i++) {
		const struct dp_want *want = &j->wants[i];
		const struct zebra_tc_look *look = judge_look(j, want->ifindex);
		bool clear = j->bridge && want->ifindex == j->bridge->dev->ifindex;
		struct zevpn_dp_reason *reason;

		if (clear != clears || !look || !look_good(look) || look_right(look, &want->own))
			continue;
		reason = judge_say(j, clear ? ZEVPN_DP_REASON_NO_CLEAR : ZEVPN_DP_REASON_MISSING,
				   want->ifindex);
		if (!reason)
			return;
		why_missing(j, reason, look, &want->own);
	}
}

/*
 * The segment's frames go through the device: its port and its links, the bridge, a VXLAN
 * device there.
 */
static bool judge_passes(const struct judge *j, ifindex_t ifindex)
{
	const struct zevpn_dp_dev *dev = facts_dev(j->view->facts, ifindex);
	ifindex_t bridge = j->bridge ? j->bridge->dev->ifindex : IFINDEX_INTERNAL;

	if (dev && judge_member(j, dev))
		return true;
	if (ifindex == j->es->port || j->es->closed || bridge == IFINDEX_INTERNAL)
		return ifindex == j->es->port;
	return ifindex == bridge || (dev && dev_vxlan(dev) && dev_bridge(dev) == bridge);
}

/* A hook the segment's frames go through, and what was shown there. */
static void judge_hook(struct judge *j, ifindex_t ifindex, enum tc_filter_parent hook,
		       enum zevpn_dp_reason_kind kind)
{
	const struct zebra_tc_look *look = judge_look(j, ifindex);
	bool ingress = hook == TC_FILTER_PARENT_CLSACT_INGRESS;
	struct zevpn_dp_reason *reason = NULL;
	unsigned int i;

	if (!look || !look_good(look))
		return;
	if (kind == ZEVPN_DP_REASON_SHARED_BLOCK && hook_shared(look, hook))
		judge_say(j, kind, ifindex);
	if (kind == ZEVPN_DP_REASON_MANY_FOREIGN && look->others_count > ZEBRA_TC_LOOK_OTHERS)
		reason = judge_say(j, kind, ifindex);
	if (reason)
		reason->count = look->others_count;
	if (kind == ZEVPN_DP_REASON_FOREIGN)
		for (i = 0; i < MIN(look->others_count, (unsigned int)ZEBRA_TC_LOOK_OTHERS); i++) {
			if (look->others[i].key.parent != hook)
				continue;
			reason = judge_say(j, kind, ifindex);
			if (reason)
				reason->pref = look->others[i].key.pref;
		}
	/* the filter of a gateway's MAC is no other's while it has its content */
	for (i = 0; ingress && i < darr_len(look->own); i++) {
		enum zebra_tc_fit fit = zebra_tc_svc_fits(&look->own[i]);
		bool other = kind == ZEVPN_DP_REASON_FOREIGN && fit == ZEBRA_TC_FIT_OTHER;
		bool as_known = kind == ZEVPN_DP_REASON_UNKNOWN_ATTRIBUTE &&
				fit == ZEBRA_TC_FIT_AS_KNOWN;

		if (look->own[i].id.row != ZEBRA_TC_ROW_SVC_DROP || (!other && !as_known))
			continue;
		reason = judge_say(j, kind, ifindex);
		if (reason)
			reason->pref = look->own[i].key.pref;
	}
}

/* A filter of somebody else in front of a row for LACP can take its frames. */
static void judge_member_hooks(struct judge *j, enum zevpn_dp_reason_kind kind)
{
	for (unsigned int i = 0; i < darr_len(j->wants); i++) {
		const struct dp_want *want = &j->wants[i];
		const struct zevpn_dp_dev *dev = facts_dev(j->view->facts, want->ifindex);
		const struct zebra_tc_look *look = judge_look(j, want->ifindex);
		struct zevpn_dp_reason *reason;

		if (!dev || !judge_member(j, dev) || !look || !look_good(look))
			continue;
		if (kind == ZEVPN_DP_REASON_MANY_FOREIGN &&
		    look->others_count > ZEBRA_TC_LOOK_OTHERS) {
			reason = judge_say(j, kind, want->ifindex);
			if (reason)
				reason->count = look->others_count;
		}
		if (kind != ZEVPN_DP_REASON_FOREIGN)
			continue;
		for (unsigned int o = 0;
		     o < MIN(look->others_count, (unsigned int)ZEBRA_TC_LOOK_OTHERS); o++) {
			const struct zebra_tc_key *key = &look->others[o].key;

			if (key->parent != want->own.key.parent || key->pref > want->own.key.pref)
				continue;
			reason = judge_say(j, kind, want->ifindex);
			if (reason)
				reason->pref = key->pref;
		}
	}
}

static void judge_hooks(struct judge *j, enum zevpn_dp_reason_kind kind)
{
	const struct zevpn_dp_facts *facts = j->view->facts;
	ifindex_t bridge = j->bridge->dev->ifindex;

	judge_hook(j, j->es->port, TC_FILTER_PARENT_CLSACT_EGRESS, kind);
	judge_hook(j, bridge, TC_FILTER_PARENT_CLSACT_INGRESS, kind);
	judge_hook(j, bridge, TC_FILTER_PARENT_CLSACT_EGRESS, kind);
	for (unsigned int i = 0; i < facts->dev_count; i++)
		if (dev_vxlan(&facts->devs[i]) && dev_bridge(&facts->devs[i]) == bridge)
			judge_hook(j, facts->devs[i].ifindex, TC_FILTER_PARENT_CLSACT_INGRESS,
				   kind);
}

/* The segments of a bridge share its devices, and so what is wanted there for each. */
static void judge_attributes(struct judge *j)
{
	const struct zebra_tc_look *port = judge_look(j, j->es->port);

	for (unsigned int i = 0; i < darr_len(j->ctx->wants); i++) {
		const struct dp_want *want = &j->ctx->wants[i];
		const struct zebra_tc_look *look = judge_look(j, want->ifindex);
		const struct zebra_tc_seen *seen;
		struct zevpn_dp_reason *reason;

		if (!judge_passes(j, want->ifindex))
			continue;
		seen = look && look_good(look) ? look_find(look, &want->own) : NULL;
		if (!seen || zebra_tc_fits(&want->own, seen) != ZEBRA_TC_FIT_AS_KNOWN)
			continue;
		reason = judge_say(j, ZEVPN_DP_REASON_UNKNOWN_ATTRIBUTE, want->ifindex);
		if (reason)
			reason->pref = seen->key.pref;
	}
	for (unsigned int p = 0; p < ZEBRA_TC_VLANS_PLACES; p++) {
		const struct zebra_tc_vlans_row row = { .place = p, .vid = 1 };
		struct zevpn_dp_reason *reason;
		struct zebra_tc_own own;

		if (!port || !look_good(port) || !port->vlans || !port->vlans[p].unknown ||
		    !zebra_tc_own_make_accept(&own, &row))
			continue;
		reason = judge_say(j, ZEVPN_DP_REASON_UNKNOWN_ATTRIBUTE, j->es->port);
		if (reason)
			reason->pref = own.key.pref;
	}
}

/* Nobody answers for the VLANs of such a port, because it has none. */
static bool in_no_bridge(const struct dp_dev *port)
{
	return !dp_dev_unknown(port) && dev_bridge(port->dev) == IFINDEX_INTERNAL;
}

/* What is known of the port's VLANs, where it counts: closed, or the answers differ. */
static void judge_port_vlans(struct judge *j, enum zevpn_dp_reason_kind kind)
{
	const struct zevpn_dp_vlans *vlans = &j->es->vlans;
	const struct zebra_tc_vlans open = vlans_untagged_open(vlans);
	bool failed = vlans->doubt == ZEVPN_ROWS_DOUBT_FAILED;
	struct zevpn_dp_reason *reason;

	if (!j->es->closed && (!es_active(j->ctx, j->es) || es_one_answer(j->es)))
		return;
	if (vlans->port_seen && vlans->doubt == ZEVPN_ROWS_DOUBT_NONE)
		return;
	if (in_no_bridge(j->port))
		return;
	if (failed != (kind == ZEVPN_DP_REASON_VLANS_FAILED))
		return;
	reason = judge_say(j, kind, j->es->port);
	if (failed && reason)
		reason->has_vid = vlans_first(&open, &reason->vid);
}

/* The accepts of the port. stray: one that nobody wants, else one that is not there. */
static void judge_accepts(struct judge *j, bool stray)
{
	const struct zebra_tc_look *look = judge_look(j, j->es->port);
	const struct dp_port *port = ctx_port(j->ctx, j->es->port);
	const struct zevpn_dp_write write = { .ifindex = j->es->port, .op = ZEVPN_DP_VLANS };
	const struct zevpn_dp_sent *sent = sent_find(j->view->loop, &write);

	if (!port || !look || !look_good(look))
		return;
	for (unsigned int place = 0; place < ZEBRA_TC_VLANS_PLACES; place++) {
		struct zebra_tc_vlans_row row = { .place = place };
		struct zevpn_dp_reason *reason;
		struct zebra_tc_vlans vlans = port->rows.want[place].accept;
		struct zebra_tc_own own;

		for (unsigned int i = 0; i < ZEBRA_TC_VLAN_WORDS; i++) {
			const uint64_t want = vlans.w[i];
			const uint64_t right = look->vlans ? look->vlans[place].right.w[i] : 0;
			const uint64_t other = look->vlans ? look->vlans[place].other.w[i] : 0;

			vlans.w[i] = stray ? (right & ~want) | other : want & ~right;
		}
		if (!vlans_first(&vlans, &row.vid) || !zebra_tc_own_make_accept(&own, &row))
			continue;
		reason = judge_say(j, stray ? ZEVPN_DP_REASON_STRAY : ZEVPN_DP_REASON_MISSING,
				   j->es->port);
		if (!reason)
			continue;
		reason->has_vid = true;
		reason->vid = row.vid;
		reason->pref = own.key.pref;
		reason->held_until = write_held(j->view, j->es->port, stray && port->leaks, j->now);
		reason->why = ZEVPN_DP_WHY_IN_WORK;
		if (sent && sent->answered) {
			reason->why = sent->error ? ZEVPN_DP_WHY_ERROR : ZEVPN_DP_WHY_NO_ERROR;
			reason->error = sent->error;
		}
	}
}

/*
 * The pass showed of each VLAN that it is as it has to be. One that is open and
 * leaves without a tag beside a closed one is neither: it stays closed there.
 */
static bool closed_whole(const struct judge *j, const struct dp_port *port)
{
	const struct zevpn_rows *out = &port->rows.want[ZEBRA_TC_VLANS_OUT];

	for (vlanid_t vid = 1; vid < VLANID_MAX; vid++)
		if (!zebra_tc_vlans_has(&port->rows.closed, vid) &&
		    !zebra_tc_vlans_has(&port->rows.open, vid) &&
		    !(out->all && zebra_tc_vlans_has(&out->accept, vid) &&
		      zebra_tc_vlans_has(&j->es->vlans.untagged, vid)))
			return false;
	return true;
}

/*
 * A closed port needs no bridge, no VXLAN device and no mark, so none of the
 * reasons of the others is one here. What stands at its two hooks says it all.
 */
static void judge_closed(struct judge *j)
{
	const struct zebra_tc_look *look = judge_look(j, j->es->port);
	const struct dp_port *port = ctx_port(j->ctx, j->es->port);

	if (!j->port || !look || (look_good(look) && look->place == ZEBRA_TC_PLACE_NO_DEVICE))
		judge_say(j, ZEVPN_DP_REASON_NOT_KNOWN, j->es->port);
	judge_devs_known(j);
	if (j->port && !dev_carries(j->port->dev))
		judge_say(j, ZEVPN_DP_REASON_NO_BOND, j->es->port);
	judge_missing(j, false);
	judge_accepts(j, false);
	judge_member_hooks(j, ZEVPN_DP_REASON_FOREIGN);
	judge_member_hooks(j, ZEVPN_DP_REASON_MANY_FOREIGN);
	judge_attributes(j);
	/* a filter of an operator behind the drops is no harm */
	if (port && closed_whole(j, port))
		return;
	for (enum zevpn_dp_reason_kind kind = ZEVPN_DP_REASON_FOREIGN;
	     kind <= ZEVPN_DP_REASON_UNKNOWN_ATTRIBUTE; kind++) {
		judge_hook(j, j->es->port, TC_FILTER_PARENT_CLSACT_INGRESS, kind);
		judge_hook(j, j->es->port, TC_FILTER_PARENT_CLSACT_EGRESS, kind);
	}
	if (!j->verdict->reason_count && !in_no_bridge(j->port))
		judge_say(j, ZEVPN_DP_REASON_NOT_KNOWN, j->es->port);
}

/*
 * What the port does without the filters of a peer: it is open, or it stays closed.
 * Too many peers have no address here, they are a reason of their own.
 */
static void judge_peers(struct judge *j)
{
	const struct dp_port *port = ctx_port(j->ctx, j->es->port);
	const struct zevpn_dp_wait *waits = j->view->loop->waits;

	if (port && port->open && port->bare)
		j->verdict->open_without = *port->bare;
	if (port && port->waits_closed) {
		j->verdict->closed_without = port->closed_for;
		j->verdict->closed_since = port->waits_since;
	}
	for (unsigned int i = 0; i < darr_len(waits); i++) {
		if (waits[i].ifindex != j->es->port || !waits[i].closed ||
		    !wait_goes_on(j->ctx, &waits[i]))
			continue;
		j->verdict->closed_without = waits[i].peer;
		j->verdict->closed_since = waits[i].since;
	}
}

static struct zevpn_dp_uncovered judge_uncovered(const struct judge *j)
{
	/* a closed port tells no broadcast apart, so it needs no mark on any device */
	if (j->es->closed && j->un.on_top != IFINDEX_INTERNAL)
		return (struct zevpn_dp_uncovered){ .kind = ZEVPN_DP_REASON_STAYS_CLOSED,
						    .device = j->un.on_top,
						    .bridge = j->un.top_bridge };
	if (!j->es->closed && j->un.per_vni != IFINDEX_INTERNAL)
		return (struct zevpn_dp_uncovered){ .kind = ZEVPN_DP_REASON_PER_VNI,
						    .device = j->un.per_vni,
						    .bridge = j->bridge->dev->ifindex };
	if (j->un.on_top != IFINDEX_INTERNAL)
		return (struct zevpn_dp_uncovered){ .kind = ZEVPN_DP_REASON_ON_TOP,
						    .device = j->un.on_top,
						    .bridge = j->un.top_bridge };
	return (struct zevpn_dp_uncovered){ .kind = ZEVPN_DP_REASON_START,
					    .not_known = nobody_knows(&j->un) };
}

void zevpn_dp_picture_make(struct zevpn_dp_picture *picture, const struct zevpn_dp_view *view,
			   int64_t now)
{
	picture->ctx = NULL;
	ctx_init(darr_append(picture->ctx), view, now);
}

void zevpn_dp_picture_fini(struct zevpn_dp_picture *picture)
{
	ctx_fini(&picture->ctx[0]);
	darr_free(picture->ctx);
}

void zevpn_dp_verdict(struct zevpn_dp_verdict *verdict, const struct zevpn_dp_view *view,
		      const struct zevpn_dp_es *es, int64_t now)
{
	struct zevpn_dp_picture picture;

	zevpn_dp_picture_make(&picture, view, now);
	zevpn_dp_picture_verdict(verdict, &picture, es);
	zevpn_dp_picture_fini(&picture);
}

bool zevpn_dp_picture_closed(struct zebra_tc_vlans *closed, const struct zevpn_dp_picture *picture,
			     const struct zevpn_dp_es *es)
{
	const struct zevpn_dp_view *view = picture->ctx->view;
	const struct zebra_tc_look *look = pass_look(view->pass, es->port);
	const struct dp_port *port = ctx_port(picture->ctx, es->port);

	if (!es->closed || !port || !look || !look_good(look) ||
	    !look_of_dev(view->facts, view->pass, look))
		return false;
	*closed = port->rows.closed;
	return true;
}

static void picture_judge(struct zevpn_dp_verdict *verdict, const struct zevpn_dp_picture *picture,
			  const struct zevpn_dp_es *es, bool port_alone)
{
	const struct zevpn_dp_view *view = picture->ctx->view;
	struct judge j = { .view = view,
			   .es = es,
			   .verdict = verdict,
			   .now = picture->ctx->now,
			   .ctx = picture->ctx,
			   .port_alone = port_alone };
	bool start, none;

	memset(verdict, 0, sizeof(*verdict));
	verdict->seen_from = view->pass->began;
	verdict->seen_to = view->pass->ended;
	judge_init(&j);
	verdict->uncovered = judge_uncovered(&j);
	judge_peers(&j);

	/* in the order of enum zevpn_dp_reason_kind */
	start = judge_looks_old(&j);
	judge_unreadable(&j, start);
	judge_strays(&j);
	judge_accepts(&j, true);
	judge_port_vlans(&j, ZEVPN_DP_REASON_VLANS_FAILED);
	if (!es->closed)
		judge_known(&j);
	judge_port_vlans(&j, ZEVPN_DP_REASON_VLANS_ASKED);
	none = !es->closed && judge_none(&j);
	if (!es->closed)
		judge_unsupported(&j);
	if (es_active(j.ctx, es)) {
		judge_missing(&j, true);
		judge_missing(&j, false);
		judge_accepts(&j, false);
		judge_hooks(&j, ZEVPN_DP_REASON_FOREIGN);
		judge_member_hooks(&j, ZEVPN_DP_REASON_FOREIGN);
		judge_hooks(&j, ZEVPN_DP_REASON_MANY_FOREIGN);
		judge_member_hooks(&j, ZEVPN_DP_REASON_MANY_FOREIGN);
		judge_hooks(&j, ZEVPN_DP_REASON_SHARED_BLOCK);
		judge_attributes(&j);
		judge_hooks(&j, ZEVPN_DP_REASON_UNKNOWN_ATTRIBUTE);
	} else if (es->closed) {
		judge_closed(&j);
	}
	if (!none && view->pass->ended && es->changes != es->changes_began)
		judge_say(&j, ZEVPN_DP_REASON_CHANGED, es->port);
	if (es->closed && j.un.on_top != IFINDEX_INTERNAL)
		judge_say(&j, ZEVPN_DP_REASON_STAYS_CLOSED, j.un.on_top)->why_device =
			j.un.top_bridge;

	verdict->state = verdict->reason_count ? zevpn_dp_reason_state(verdict->reasons[0].kind)
					       : ZEVPN_DP_ENFORCED;
	judge_fini(&j);
}

void zevpn_dp_picture_verdict(struct zevpn_dp_verdict *verdict,
			      const struct zevpn_dp_picture *picture, const struct zevpn_dp_es *es)
{
	picture_judge(verdict, picture, es, false);
}

/* The rows that close the port were seen. One for LACP at a link of its bond closes nothing. */
bool zevpn_dp_picture_active(const struct zevpn_dp_picture *picture, const struct zevpn_dp_es *es)
{
	return es_active(picture->ctx, es);
}

bool zevpn_dp_pass_has_miss(const struct zevpn_dp_pass *pass)
{
	for (unsigned int i = 0; i < pass->look_count; i++) {
		const struct zebra_tc_look *look = &pass->looks[i];

		for (unsigned int j = 0; look_good(look) && j < darr_len(look->own); j++)
			if (look->own[j].id.row == ZEBRA_TC_ROW_JUMP_MISS)
				return true;
	}
	return false;
}

bool zevpn_dp_pass_whole(const struct zevpn_dp_view *view)
{
	/* before the qdiscs were read the list lacks what an earlier zebra left */
	bool whole = view->pass->ended && view->evidence->qdiscs == ZEVPN_DP_QDISCS_READ;
	ifindex_t *list = zevpn_dp_list(view->facts, view->evidence);

	for (unsigned int i = 0; whole && i < darr_len(list); i++) {
		const struct zebra_tc_look *look = pass_look(view->pass, list[i]);

		whole = look && look_good(look) && look_of_dev(view->facts, view->pass, look);
	}
	darr_free(list);
	return whole;
}

static bool port_is_closed(const struct zevpn_dp_picture *picture, const struct zevpn_dp_es *es)
{
	struct zevpn_dp_verdict verdict;

	picture_judge(&verdict, picture, es, true);
	return zevpn_dp_rows_seen(&verdict);
}

enum zebra_evpn_es_covered zevpn_dp_covered_step(enum zebra_evpn_es_covered now,
						 const struct zevpn_dp_verdict *verdict,
						 const struct zevpn_dp_picture *picture,
						 const struct zevpn_dp_es *es)
{
	if (verdict->uncovered.not_known)
		return now;
	if (now == ZEBRA_EVPN_ES_COVERED_NOT_KNOWN && es->closed && !port_is_closed(picture, es))
		return now;
	/* a VLAN that stays closed lets no broadcast through to double */
	return verdict->uncovered.kind == ZEVPN_DP_REASON_START ||
			       verdict->uncovered.kind == ZEVPN_DP_REASON_STAYS_CLOSED
		       ? ZEBRA_EVPN_ES_COVERED_BY_FILTERS
		       : ZEBRA_EVPN_ES_COVERED_NOT;
}

/* Of a closed port: the pass saw all as it has to be, with or without the links of its bond. */
static bool port_enforced(const struct zevpn_dp_view *view, const struct zevpn_dp_es *es,
			  int64_t now, bool port_alone)
{
	struct zevpn_dp_picture picture;
	struct zevpn_dp_verdict verdict;

	zevpn_dp_picture_make(&picture, view, now);
	picture_judge(&verdict, &picture, es, port_alone);
	zevpn_dp_picture_fini(&picture);
	return verdict.state == ZEVPN_DP_ENFORCED;
}

bool zevpn_dp_sign_seen(const struct zevpn_dp_view *view, ifindex_t ifindex, int64_t now)
{
	const struct zevpn_dp_es *es = facts_es(view->facts, ifindex);

	return es && es->closed && es->changes == es->changes_began &&
	       port_enforced(view, es, now, false);
}

bool zevpn_dp_look_out_of_sync(const struct zebra_tc_look *look)
{
	const struct zebra_tc_seen *seen;

	darr_foreach_p (look->own, seen)
		if (seen->id.row == ZEBRA_TC_ROW_LACP_OUT_OF_SYNC && !seen_misplaced(look, seen) &&
		    seen_of_row(seen))
			return true;
	return false;
}

bool zevpn_dp_own_out_of_sync(const struct zebra_tc_own *own)
{
	enum tc_filter_parent hook;

	return zebra_tc_row_of(&own->key, own->kind, false, &hook).row ==
	       ZEBRA_TC_ROW_LACP_OUT_OF_SYNC;
}

bool zevpn_dp_link_seen(const struct zevpn_dp_view *view, ifindex_t ifindex, bool *out_of_sync)
{
	const struct zebra_tc_look *look = pass_look(view->pass, ifindex);

	*out_of_sync = false;
	/* a number without a device can be on its way to another one */
	if (!look || !look_good(look) || !facts_dev(view->facts, ifindex) ||
	    !look_of_dev(view->facts, view->pass, look))
		return false;
	*out_of_sync = zevpn_dp_look_out_of_sync(look);
	return true;
}

bool zevpn_dp_picture_open(struct zebra_tc_vlans *open, const struct zevpn_dp_picture *picture,
			   const struct zevpn_dp_es *es)
{
	const struct zevpn_dp_view *view = picture->ctx->view;
	const struct zebra_tc_look *look = pass_look(view->pass, es->port);
	const struct dp_port *port = ctx_port(picture->ctx, es->port);

	if (!es->closed || !port || !look || !look_good(look) ||
	    !look_of_dev(view->facts, view->pass, look))
		return false;
	*open = port->rows.open;
	return true;
}

bool zevpn_dp_shut(const struct zevpn_dp_view *view, ifindex_t ifindex, int64_t now)
{
	const struct zebra_tc_look *look = pass_look(view->pass, ifindex);
	const struct zevpn_dp_es *es = facts_es(view->facts, ifindex);

	if (es && es->changes != es->changes_began)
		return false;
	if (es && es->closed) {
		if (es->vlans.whole_open || !zebra_tc_vlans_none(&es->vlans.answers))
			return false;
		/* a row for LACP that cannot be put leaves no VLAN open */
		return port_enforced(view, es, now, true);
	}
	/* the pass asks each device that can have a filter, once the qdiscs are read */
	if (!view->pass->ended || view->evidence->qdiscs != ZEVPN_DP_QDISCS_READ)
		return false;
	if (!look) {
		const struct zevpn_dp_evidence_dev *known = zevpn_dp_evidence_find(view->evidence,
										   ifindex);

		/* one that was seen without a filter is not asked again */
		return !known || could_nothing(known);
	}
	return look_good(look) && look_of_dev(view->facts, view->pass, look) && !look_closes(look);
}

void zevpn_dp_lasting_over(struct zevpn_dp_lasting *lasting)
{
	memset(lasting, 0, sizeof(*lasting));
}

static bool lasting_said(const struct zevpn_dp_lasting *lasting)
{
	for (unsigned int i = 0; i < MIN(lasting->said_count, ZEVPN_DP_LASTING_SAID); i++)
		if (lasting->said[i].kind == lasting->kind &&
		    lasting->said[i].device == lasting->device)
			return true;
	return false;
}

bool zevpn_dp_lasting_step(struct zevpn_dp_lasting *lasting,
			   const struct zevpn_dp_verdict *verdict, bool start_over)
{
	const struct zevpn_dp_reason *reason = &verdict->reasons[0];
	bool wrong = verdict->state == ZEVPN_DP_NOT_ENFORCED || verdict->state == ZEVPN_DP_UNKNOWN;
	unsigned int at;

	/* what is in progress says neither that it is over nor that it lasts */
	if (!start_over || !wrong || !verdict->reason_count ||
	    reason->kind == ZEVPN_DP_REASON_PER_VNI || reason->kind == ZEVPN_DP_REASON_ON_TOP) {
		lasting->passes = 0;
		if (verdict->state == ZEVPN_DP_ENFORCED || verdict->state == ZEVPN_DP_NONE)
			zevpn_dp_lasting_over(lasting);
		return false;
	}
	if (!lasting->passes || lasting->kind != reason->kind || lasting->device != reason->device)
		lasting->passes = 0;
	lasting->kind = reason->kind;
	lasting->device = reason->device;
	if (lasting->passes < ZEVPN_DP_LASTING_PASSES)
		lasting->passes++;
	if (lasting->passes < ZEVPN_DP_LASTING_PASSES || lasting_said(lasting))
		return false;
	at = lasting->said_count++ % ZEVPN_DP_LASTING_SAID;
	lasting->said[at].kind = reason->kind;
	lasting->said[at].device = reason->device;
	return true;
}

bool zevpn_dp_waited_step(bool *told, const struct zevpn_dp_verdict *verdict, int64_t now)
{
	if (!verdict->closed_since) {
		*told = false;
		return false;
	}
	if (*told || now - verdict->closed_since < ZEVPN_DP_WAIT_TOLD)
		return false;
	*told = true;
	return true;
}

enum zevpn_dp_warning zevpn_dp_warned_step(enum zevpn_dp_reason_kind *warned,
					   const struct zevpn_dp_uncovered *now)
{
	if (now->kind == *warned || now->not_known)
		return ZEVPN_DP_WARNING_NONE;
	*warned = now->kind;
	return now->kind == ZEVPN_DP_REASON_START ? ZEVPN_DP_WARNING_OVER : ZEVPN_DP_WARNING_BEGINS;
}
