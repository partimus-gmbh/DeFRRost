// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The tc filters that open and close single VLANs on the port of an Ethernet
 * segment.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_evpn_mh_rows.h"

/* What the facts ask for. */
struct wish {
	struct zevpn_rows want[ZEBRA_TC_VLANS_PLACES];
	bool jump;
	/* the form is closed, and arriving untagged frames pass */
	bool closed;
	bool native;
	/*
	 * The VLANs that have to stay stopped: all their frames if the form is
	 * closed, else the overlay's broadcast. from_peers: that of a peer, at a
	 * port that was closed before
	 */
	struct zebra_tc_vlans shut;
	struct zebra_tc_vlans from_peers;
};

/* The rows a frame walks through: those seen, or what a part of a pass leaves. */
struct standing {
	const struct zevpn_rows_facts *facts;
	struct zevpn_rows rows[ZEBRA_TC_VLANS_PLACES];
	/* what stands at the place was read, and each row there is one of ours */
	bool read[ZEBRA_TC_VLANS_PLACES];
	/* without the rows of the path that nobody wants */
	bool path_gone;
	/*
	 * Somebody's filter in front of the rows of chain 0 counts. What it does
	 * with a frame no pass changes, so only the words ask for it. One in the
	 * other chain always counts: a frame may come there anew.
	 */
	bool foreign;
	bool jump_wanted;
};

/* What becomes of the frames of 64 VLANs. Neither of both: nobody knows. */
struct fate {
	uint64_t stopped;
	uint64_t passes;
};

static uint64_t all_if(bool yes)
{
	return yes ? UINT64_MAX : 0;
}

static bool place_is_chain0(enum zebra_tc_vlan_place place)
{
	return place != ZEBRA_TC_VLANS_CHAIN;
}

static bool index_has(const uint32_t *words, uint8_t index)
{
	return CHECK_FLAG(words[index / 32], 1u << (index % 32));
}

static bool rows_none(const struct zevpn_rows *rows)
{
	return !rows->tagged && !rows->all && zebra_tc_vlans_none(&rows->accept);
}

/* A row of chain 0: only a port that was closed has one. */
static bool closed_before(const struct zevpn_rows_facts *facts, bool drop)
{
	for (unsigned int p = 0; p < ZEBRA_TC_VLANS_PLACES; p++) {
		const struct zevpn_rows_seen *seen = &facts->seen[p];

		if (!place_is_chain0(p))
			continue;
		if (seen->right.tagged || seen->right.all ||
		    (!drop && (!rows_none(&seen->right) || !rows_none(&seen->other))))
			return true;
	}
	return false;
}

/*
 * The VLANs that leave untagged look alike, so they are open together: only if
 * each of them is.
 */
static bool untagged_open(const struct zevpn_rows_facts *facts, const struct zebra_tc_vlans *open,
			  bool only_evis)
{
	uint64_t any = 0, shut = 0;

	if (!facts->port_seen || facts->doubt == ZEVPN_ROWS_DOUBT_FAILED)
		return false;
	for (unsigned int i = 0; i < ZEBRA_TC_VLAN_WORDS; i++) {
		uint64_t vlans = facts->untagged.w[i];

		if (only_evis)
			vlans &= facts->evis.w[i];
		any |= vlans;
		shut |= vlans & ~open->w[i];
	}
	return any && !shut;
}

/*
 * Each VLAN is closed but those with an EVI and the answer "forwarder". Where the
 * bridge is one domain that is each frame or none.
 */
static void wish_closed(struct wish *wish, const struct zevpn_rows_facts *facts)
{
	struct zevpn_rows *in = &wish->want[ZEBRA_TC_VLANS_IN];
	struct zevpn_rows *out = &wish->want[ZEBRA_TC_VLANS_OUT];
	struct zebra_tc_vlans open = {};

	if (facts->segment && facts->port_seen)
		for (unsigned int i = 0; i < ZEBRA_TC_VLAN_WORDS; i++)
			open.w[i] = facts->answers.w[i] & facts->evis.w[i];

	wish->closed = true;
	if (facts->segment && facts->whole_open) {
		wish->native = true;
		return;
	}
	wish->native = facts->pvid && facts->doubt != ZEVPN_ROWS_DOUBT_FAILED &&
		       zebra_tc_vlans_has(&open, facts->pvid);
	for (unsigned int i = 0; i < ZEBRA_TC_VLAN_WORDS; i++)
		wish->shut.w[i] = ~open.w[i];

	in->accept = open;
	in->tagged = true;
	in->all = !wish->native;
	if (wish->native)
		zebra_tc_vlans_set(&in->accept, 0);
	out->accept = open;
	out->tagged = true;
	out->all = !untagged_open(facts, &open, false);
}

/* Everything passes but the overlay's broadcast in VLANs others forward. */
static void wish_all_active(struct wish *wish, const struct zevpn_rows_facts *facts)
{
	struct zevpn_rows *chain = &wish->want[ZEBRA_TC_VLANS_CHAIN];
	/* without an EVI the answer of the segment is that of each VLAN */
	bool whole = zebra_tc_vlans_none(&facts->evis);
	/* a port that was closed can be a loop until they are there */
	bool peers_hold = facts->peers_hold == ZEVPN_ROWS_PEERS_EVERY ||
			  (facts->peers_hold == ZEVPN_ROWS_PEERS_CLOSED &&
			   closed_before(facts, false));
	struct zebra_tc_vlans open;

	for (unsigned int i = 0; i < ZEBRA_TC_VLAN_WORDS; i++) {
		open.w[i] = facts->answers.w[i] & facts->evis.w[i];
		wish->shut.w[i] = whole ? all_if(!facts->forwards) : facts->evis.w[i] & ~open.w[i];
		wish->from_peers.w[i] = !peers_hold ? 0 : whole ? UINT64_MAX : facts->evis.w[i];
	}
	if (!facts->forwards || !zebra_tc_vlans_none(&wish->shut)) {
		chain->accept = open;
		chain->tagged = untagged_open(facts, &open, true);
		chain->all = !chain->tagged;
		wish->jump = true;
	}
	for (unsigned int i = 0; i < facts->vtep_count; i++)
		if (facts->vteps[i].peer && facts->vteps[i].index)
			wish->jump = true;
}

static bool place_read(const struct zevpn_rows_seen *seen)
{
	return !seen->unread && !seen->unknown && !seen->other_index && rows_none(&seen->other);
}

static bool place_known(const struct standing *s, enum zebra_tc_vlan_place place)
{
	return s->read[place] &&
	       (!s->facts->seen[place].foreign || (!s->foreign && place_is_chain0(place)));
}

/* Takes the frames that a row of the place decides about out of *live. */
static void walk_place(struct fate *fate, uint64_t *live, const struct standing *s,
		       enum zebra_tc_vlan_place place, uint64_t tagged, unsigned int word)
{
	const struct zevpn_rows *rows = &s->rows[place];
	uint64_t hit;

	hit = *live & tagged & rows->accept.w[word];
	fate->passes |= hit;
	*live &= ~hit;
	hit = *live & (all_if(rows->all) | (tagged & all_if(rows->tagged)));
	fate->stopped |= hit;
	*live &= ~hit;
}

static struct fate walk_in(const struct standing *s, uint64_t tagged, unsigned int word)
{
	struct fate fate = {};
	uint64_t live = UINT64_MAX;

	if (!place_known(s, ZEBRA_TC_VLANS_IN))
		return fate;
	walk_place(&fate, &live, s, ZEBRA_TC_VLANS_IN, tagged, word);
	if (!s->facts->seen[ZEBRA_TC_VLANS_IN].foreign_behind)
		fate.passes |= live;
	return fate;
}

static bool dev_marks(const struct standing *s, const struct zevpn_rows_dev *dev)
{
	return dev->marker && (dev->marker_wanted || !s->path_gone);
}

static bool dev_marks_vtep(const struct standing *s, const struct zevpn_rows_dev *dev,
			   const struct zevpn_rows_vtep *vtep)
{
	return vtep->index && index_has(dev->marks, vtep->index) &&
	       (index_has(dev->marks_wanted, vtep->index) || !s->path_gone);
}

static bool vtep_dropped(const struct standing *s, const struct zevpn_rows_vtep *vtep)
{
	return vtep->drop && ((vtep->peer && s->jump_wanted) || !s->path_gone);
}

/* What the kernel said of the port's VLANs is what they are. */
static bool port_known(const struct zevpn_rows_facts *facts)
{
	return facts->port_seen && facts->doubt == ZEVPN_ROWS_DOUBT_NONE;
}

/* tagged: the VLANs that leave with their tag */
static struct fate walk_out_tagged(const struct standing *s, const struct zevpn_rows_dev *dev,
				   const struct zevpn_rows_vtep *vtep, unsigned int word,
				   uint64_t tagged)
{
	const struct zevpn_rows_facts *facts = s->facts;
	const struct zevpn_rows_seen *seen = facts->seen;
	uint64_t live = UINT64_MAX;
	struct fate fate = {};
	bool of_vtep;

	if (!place_known(s, ZEBRA_TC_VLANS_OUT))
		return fate;
	walk_place(&fate, &live, s, ZEBRA_TC_VLANS_OUT, tagged, word);
	if (facts->jump_other)
		return fate;
	if (!facts->jump || (s->path_gone && !s->jump_wanted)) {
		if (!seen[ZEBRA_TC_VLANS_OUT].foreign_behind)
			fate.passes |= live;
		return fate;
	}

	/* what has no group bit does not jump, and may meet what is behind */
	if (!dev && seen[ZEBRA_TC_VLANS_OUT].foreign_behind)
		return fate;
	if ((dev && !dev->known) || !place_known(s, ZEBRA_TC_VLANS_CHAIN))
		return fate;
	of_vtep = dev && vtep && dev_marks_vtep(s, dev, vtep);
	if (of_vtep && vtep_dropped(s, vtep)) {
		fate.stopped |= live;
		return fate;
	}
	if (of_vtep || (dev && dev_marks(s, dev)))
		walk_place(&fate, &live, s, ZEBRA_TC_VLANS_CHAIN, tagged, word);
	fate.passes |= live;
	return fate;
}

static void word_and(struct fate *all, struct fate one)
{
	all->stopped &= one.stopped;
	all->passes &= one.passes;
}

/*
 * A frame that leaves: broadcast of the overlay that came through dev from
 * vtep, or from one without an index (NULL). dev NULL: every other frame.
 */
static struct fate walk_out(const struct standing *s, const struct zevpn_rows_dev *dev,
			    const struct zevpn_rows_vtep *vtep, unsigned int word)
{
	const struct zevpn_rows_facts *facts = s->facts;
	struct fate fate;

	if (port_known(facts))
		return walk_out_tagged(s, dev, vtep, word, ~facts->untagged.w[word]);
	/* nobody knows who has a tag: with one and without */
	fate = walk_out_tagged(s, dev, vtep, word, UINT64_MAX);
	word_and(&fate, walk_out_tagged(s, dev, vtep, word, 0));
	return fate;
}

/* Of those that have to stay stopped, the ones after lets by or may let by. */
static uint64_t opened(struct fate before, struct fate after, uint64_t shut)
{
	return shut & ~before.passes & ~after.stopped;
}

/* A row that only an all-active port has whose VLANs have different answers. */
static bool split_before(const struct zevpn_rows_facts *facts)
{
	const struct zevpn_rows_seen *seen = &facts->seen[ZEBRA_TC_VLANS_CHAIN];

	return seen->right.tagged || !zebra_tc_vlans_none(&seen->right.accept) ||
	       seen->other.tagged || !zebra_tc_vlans_none(&seen->other.accept);
}

/*
 * Another node forwards all that the port has, and no VLAN is told apart or was. Its rows
 * wait only where they are known to stop something: beside a filter that stays in doubt
 * they would do so for good, each with its index.
 */
static bool only_known(const struct zevpn_rows_facts *facts)
{
	return !facts->closed && !facts->forwards && zebra_tc_vlans_none(&facts->evis) &&
	       !closed_before(facts, false) && !split_before(facts);
}

/*
 * The VLANs with a frame that has to stay stopped, is or may be stopped by the
 * rows before, and is not by the rows after. False: there is none.
 */
static bool opens(struct zebra_tc_vlans *vlans, const struct wish *wish,
		  const struct standing *before, const struct standing *after)
{
	const struct zevpn_rows_facts *facts = before->facts;
	bool was_closed = closed_before(facts, false), known = only_known(facts);
	uint64_t any = 0;

	for (unsigned int i = 0; i < ZEBRA_TC_VLAN_WORDS; i++) {
		uint64_t shut = wish->shut.w[i], bad = 0;

		if (wish->closed) {
			/* the tag 0 and no tag at all belong to the PVID */
			uint64_t in = i || !wish->native ? shut : shut & ~UINT64_C(1);

			bad |= opened(walk_in(before, UINT64_MAX, i),
				      walk_in(after, UINT64_MAX, i), in);
			if (!i && !wish->native)
				bad |= opened(walk_in(before, 0, i), walk_in(after, 0, i), 1);
			bad |= opened(walk_out(before, NULL, NULL, i),
				      walk_out(after, NULL, NULL, i), shut);
		}
		for (unsigned int d = 0; d < facts->dev_count; d++) {
			const struct zevpn_rows_dev *dev = &facts->devs[d];
			struct fate was = walk_out(before, dev, NULL, i);

			bad |= opened(was, walk_out(after, dev, NULL, i),
				      known ? shut & was.stopped : shut);
			for (unsigned int v = 0; v < facts->vtep_count; v++) {
				const struct zevpn_rows_vtep *vtep = &facts->vteps[v];
				/* for one that nothing can filter only a port waits that was closed */
				bool filtered = vtep->peer &&
						(vtep->index || vtep->waits || was_closed);
				struct fate then = walk_out(after, dev, vtep, i);
				uint64_t stay = filtered ? shut | wish->from_peers.w[i] : shut;

				was = walk_out(before, dev, vtep, i);
				bad |= opened(was, then, known ? stay & was.stopped : stay);
				/* what passes already does so until they are here, no longer */
				if (filtered && facts->peers_hold == ZEVPN_ROWS_PEERS_EVERY)
					bad |= wish->from_peers.w[i] & ~then.stopped;
			}
		}
		vlans->w[i] = bad;
		any |= bad;
	}
	return any;
}

static void accepts_less(struct zevpn_rows_plan *plan, const struct zebra_tc_vlans *vlans)
{
	for (unsigned int p = 0; p < ZEBRA_TC_VLANS_PLACES; p++)
		for (unsigned int i = 0; i < ZEBRA_TC_VLAN_WORDS; i++)
			plan->put[p].accept.w[i] &= ~vlans->w[i];
}

/*
 * The rows if every message of the plan that opens arrives and no other: an
 * accept that is to go still stands, a drop that is put does not yet.
 */
static void standing_opened(struct standing *after, const struct standing *before,
			    const struct wish *wish, const struct zevpn_rows_plan *plan)
{
	*after = *before;
	after->path_gone = plan->path_goes;
	for (unsigned int p = 0; p < ZEBRA_TC_VLANS_PLACES; p++) {
		struct zevpn_rows *rows = &after->rows[p];

		for (unsigned int i = 0; i < ZEBRA_TC_VLAN_WORDS; i++)
			rows->accept.w[i] |= plan->put[p].accept.w[i];
		if (plan->path_goes) {
			rows->tagged = rows->tagged && wish->want[p].tagged;
			rows->all = rows->all && wish->want[p].all;
		}
	}
}

/*
 * Leaves in the plan of what opens only what lets nothing by that has to stay
 * stopped: without some accepts, else without the deletes, and then without the
 * accepts of the VLANs that still would be opened. An accept lets by only frames
 * of its own VLAN.
 */
static void plan_openings(struct zevpn_rows_plan *plan, const struct wish *wish,
			  const struct standing *before)
{
	struct zevpn_rows accepts[ZEBRA_TC_VLANS_PLACES];
	struct zebra_tc_vlans vlans, still;
	struct standing after;

	if (!plan->path_goes && zebra_tc_vlans_none(&plan->put[ZEBRA_TC_VLANS_IN].accept) &&
	    zebra_tc_vlans_none(&plan->put[ZEBRA_TC_VLANS_OUT].accept) &&
	    zebra_tc_vlans_none(&plan->put[ZEBRA_TC_VLANS_CHAIN].accept))
		return;
	standing_opened(&after, before, wish, plan);
	if (!opens(&vlans, wish, before, &after))
		return;
	if (plan->path_goes) {
		memcpy(accepts, plan->put, sizeof(accepts));
		accepts_less(plan, &vlans);
		standing_opened(&after, before, wish, plan);
		if (!opens(&still, wish, before, &after))
			return;
		memcpy(plan->put, accepts, sizeof(accepts));
		plan->path_goes = false;
		standing_opened(&after, before, wish, plan);
		opens(&vlans, wish, before, &after);
	}
	accepts_less(plan, &vlans);
}

/* What closes: it always goes. What opens goes if plan_openings() leaves it. */
static void plan_place(struct zevpn_rows_plan *plan, const struct zevpn_rows_seen *seen,
		       enum zebra_tc_vlan_place place)
{
	const struct zevpn_rows *want = &plan->want[place];
	struct zevpn_rows *put = &plan->put[place], *del = &plan->del[place];
	/* one with another content can keep any accept out */
	bool blocked = !zebra_tc_vlans_none(&seen->other.accept);

	if (seen->unread)
		return;
	for (unsigned int i = 0; i < ZEBRA_TC_VLAN_WORDS; i++) {
		if (!blocked)
			put->accept.w[i] = want->accept.w[i] & ~seen->right.accept.w[i];
		del->accept.w[i] = (seen->right.accept.w[i] & ~want->accept.w[i]) |
				   seen->other.accept.w[i];
	}
	put->tagged = want->tagged && !seen->right.tagged && !seen->other.tagged;
	put->all = want->all && !seen->right.all && !seen->other.all;
	del->tagged = seen->other.tagged;
	del->all = seen->other.all;
}

/* The deletes of drops nobody wants, once it is said that they may go. */
static void plan_drops(struct zevpn_rows_plan *plan, const struct zevpn_rows_facts *facts)
{
	for (unsigned int p = 0; p < ZEBRA_TC_VLANS_PLACES; p++) {
		const struct zevpn_rows_seen *seen = &facts->seen[p];

		if (seen->unread)
			continue;
		plan->del[p].tagged |= seen->right.tagged && !plan->want[p].tagged;
		plan->del[p].all |= seen->right.all && !plan->want[p].all;
	}
}

/*
 * A closed port of an earlier run: its accepts, and rows with another content,
 * stand until a drop was seen. Else the last trace of it could go.
 */
static void plan_keep_trace(struct zevpn_rows_plan *plan, const struct zevpn_rows_facts *facts)
{
	bool put = false;

	for (unsigned int p = 0; p < ZEBRA_TC_VLANS_PLACES; p++)
		put = put || plan->put[p].tagged || plan->put[p].all;
	if (closed_before(facts, true) || !put)
		return;
	for (unsigned int p = 0; p < ZEBRA_TC_VLANS_PLACES; p++)
		if (place_is_chain0(p))
			memset(&plan->del[p], 0, sizeof(plan->del[p]));
}

/*
 * "Closed" only of a VLAN that is wished so: else its accept may be on its way.
 * "Open" not while a drop is: it can come in front of the accepts. And not where
 * no row is wanted while an accept goes: a drop behind it can outlast it.
 */
static void plan_words(struct zevpn_rows_plan *plan, const struct wish *wish,
		       const struct standing *seen)
{
	const struct zevpn_rows_facts *facts = seen->facts;
	bool drops = false;

	if (!facts->segment || !wish->closed || !port_known(facts))
		return;
	for (unsigned int p = 0; p < ZEBRA_TC_VLANS_PLACES; p++)
		drops = drops || plan->put[p].tagged || plan->put[p].all ||
			(facts->whole_open && !zebra_tc_vlans_none(&plan->del[p].accept));

	for (unsigned int i = 0; i < ZEBRA_TC_VLAN_WORDS; i++) {
		struct fate all = walk_in(seen, UINT64_MAX, i);

		if (facts->pvid && i == facts->pvid / 64) {
			uint64_t others = ~(UINT64_C(1) << (facts->pvid % 64));
			struct fate native = walk_in(seen, 0, i);
			struct fate prio = walk_in(seen, UINT64_MAX, 0);

			native.stopped = all_if(native.stopped & prio.stopped & 1) | others;
			native.passes = all_if(native.passes & prio.passes & 1) | others;
			word_and(&all, native);
		}
		word_and(&all, walk_out(seen, NULL, NULL, i));
		for (unsigned int d = 0; d < facts->dev_count; d++) {
			word_and(&all, walk_out(seen, &facts->devs[d], NULL, i));
			for (unsigned int v = 0; v < facts->vtep_count; v++)
				word_and(&all,
					 walk_out(seen, &facts->devs[d], &facts->vteps[v], i));
		}
		plan->closed.w[i] = all.stopped & wish->shut.w[i];
		if (!drops)
			plan->open.w[i] = all.passes & ~wish->shut.w[i];
	}
}

void zevpn_rows_decide(struct zevpn_rows_plan *plan, const struct zevpn_rows_facts *facts)
{
	struct standing seen = { .facts = facts };
	struct wish wish = {};
	/* the wish of what the run before has left may not be known yet */
	bool held = facts->left && !facts->start_over;

	memset(plan, 0, sizeof(*plan));
	if (!facts->segment && held && !closed_before(facts, false))
		return;
	if (facts->segment && !facts->closed)
		wish_all_active(&wish, facts);
	else if (facts->segment || held)
		wish_closed(&wish, facts);

	memcpy(plan->want, wish.want, sizeof(plan->want));
	plan->want_jump = wish.jump;
	for (unsigned int p = 0; p < ZEBRA_TC_VLANS_PLACES; p++) {
		seen.rows[p] = facts->seen[p].right;
		seen.read[p] = place_read(&facts->seen[p]);
		plan_place(plan, &facts->seen[p], p);
	}
	seen.jump_wanted = wish.jump;

	if (!facts->segment) {
		/* no VLAN is opened, and the path goes with the start */
		plan->path_goes = !held;
		if (held)
			plan_keep_trace(plan, facts);
	} else {
		plan->path_goes = facts->closed || !held;
		if (!port_known(facts) && (facts->closed || (!zebra_tc_vlans_none(&facts->evis) &&
							     closed_before(facts, false)))) {
			struct zebra_tc_vlans every;

			plan->path_goes = false;
			memset(&every, 0xff, sizeof(every));
			accepts_less(plan, &every);
		}
		plan_openings(plan, &wish, &seen);
	}
	if (plan->path_goes)
		plan_drops(plan, facts);

	seen.foreign = true;
	plan_words(plan, &wish, &seen);
}
