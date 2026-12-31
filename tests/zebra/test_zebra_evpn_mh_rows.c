// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The rows that open and close single VLANs on the port of an Ethernet
 * segment (zebra/zebra_evpn_mh_rows.c).
 *
 * The function has no memory, so it is asked for every set of rows a look can
 * show together with every set of facts, those included that no history leads
 * to. A list of filters in the order of the kernel's walk says what the rows do
 * with a frame. It knows no wish and shares nothing with the function.
 *
 * What has to hold, whatever part of a pass's messages arrives and in any
 * order: a frame that has to stay stopped does not begin to pass. A word that
 * was said stays true. And when nothing changes any more the loop comes to
 * rest, with the rows of the wish and every frame where it has it, also before
 * the start is over, but for what the run before has left. The put of a drop and the
 * delete of an accept never let a frame pass (this is checked first), so the
 * worst part of a pass is all that opens and nothing that closes.
 *
 * Built twice: with sets of one word for all states, and with those zebra has
 * for every 61st, there with VLAN IDs in the first and the last word.
 *
 * Faults: each is one wrong step around the function. It has to break a check,
 * or the checks see less than they say.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_evpn_mh_rows.h"

#include "tests/helpers/c/fork_alone.h"

#if ZEBRA_TC_VLAN_WORDS == 1
#define VID_N  1
#define VID_V  63
#define STRIDE 1
#else
#define VID_N  64
#define VID_V  4094
#define STRIDE 61
#endif

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* ---- faults ---- */

enum fault {
	FAULT_NONE,
	FAULT_ACCEPT_AT_ONCE,
	FAULT_DELETE_AT_ONCE,
	FAULT_PEER_MARKER_ALONE,
	FAULT_DOUBT_HIDDEN,
	FAULT_FAILED_AS_ASKED,
	FAULT_NO_EVI_FORGOTTEN,
	FAULT_REST_IS_SENT,
	FAULT_CLOSED_TOO_EARLY,
	FAULT_OPEN_TOO_EARLY,
	FAULT_TRACE_GOES,
	FAULT_INDEX_NEVER,
	FAULT_CHANGED_IS_RIGHT,
	FAULT_CHANGED_IS_NONE,
	FAULT_OTHERS_HIDDEN,
	FAULT_UNREAD_IS_WRITTEN,
	FAULT_ALL_IS_LEFT,
	FAULT_PEERS_NEVER_HOLD,
	FAULT_WITHOUT_FORGOTTEN,
};

static enum fault fault;

/* ---- the kernel ---- */

/* the VLANs: N is the PVID at first */
enum { N, V, VLANS };

/* one bit each, in the order of the function's places */
enum row {
	IN_N,
	IN_V,
	IN_PRIO,
	IN_TAGGED,
	IN_ALL,
	OUT_N,
	OUT_V,
	OUT_TAGGED,
	OUT_ALL,
	JUMP,
	INDEX_DROP,
	CHAIN_N,
	CHAIN_V,
	CHAIN_TAGGED,
	CHAIN_ALL,
	MARKER,
	PEER_MARKER,
	ROWS,
};

#define BIT(row) (1u << (row))
#define ACCEPTS                                                                                   \
	(BIT(IN_N) | BIT(IN_V) | BIT(IN_PRIO) | BIT(OUT_N) | BIT(OUT_V) | BIT(CHAIN_N) |          \
	 BIT(CHAIN_V))
#define HOOK_IN	 (BIT(OUT_N) - 1)
#define HOOK_OUT ((BIT(MARKER) - 1) & ~HOOK_IN)
#define CHAIN0	 (BIT(JUMP) - 1)
/* only where the answers of the VLANs differ */
#define SPLIT	  (BIT(CHAIN_N) | BIT(CHAIN_V) | BIT(CHAIN_TAGGED))
#define PATH	  (BIT(JUMP) | BIT(INDEX_DROP) | BIT(MARKER) | BIT(PEER_MARKER))
#define ONLY_TAGS (ACCEPTS | BIT(IN_TAGGED) | BIT(OUT_TAGGED) | BIT(CHAIN_TAGGED))

/* a frame's tag: a VLAN, the tag 0, or none */
enum { TAG_PRIO = VLANS, TAG_NONE };

enum at { AT_DEV, AT_IN, AT_OUT };
enum takes {
	TAKES_TAG,
	TAKES_TAGGED,
	TAKES_ALL,
	TAKES_GROUP,
	TAKES_PEER,
	TAKES_MARK,
	TAKES_INDEX,
	TAKES_MARK_TAGGED
};
enum does { PASS, DROP, TO_CHAIN, SET_MARK };

/* in the order a frame meets them: by hook, chain and preference */
static const struct filter {
	enum row row;
	enum at hook;
	bool chain;
	enum takes takes;
	int tag;
	enum does does;
	uint8_t mark;
} filters[] = {
	{ MARKER, AT_DEV, false, TAKES_ALL, 0, SET_MARK, 0x80 },
	{ PEER_MARKER, AT_DEV, false, TAKES_PEER, 0, SET_MARK, 0x81 },
	{ IN_N, AT_IN, false, TAKES_TAG, N, PASS },
	{ IN_V, AT_IN, false, TAKES_TAG, V, PASS },
	{ IN_PRIO, AT_IN, false, TAKES_TAG, TAG_PRIO, PASS },
	{ IN_TAGGED, AT_IN, false, TAKES_TAGGED, 0, DROP },
	{ IN_ALL, AT_IN, false, TAKES_ALL, 0, DROP },
	{ OUT_N, AT_OUT, false, TAKES_TAG, N, PASS },
	{ OUT_V, AT_OUT, false, TAKES_TAG, V, PASS },
	{ OUT_TAGGED, AT_OUT, false, TAKES_TAGGED, 0, DROP },
	{ OUT_ALL, AT_OUT, false, TAKES_ALL, 0, DROP },
	{ JUMP, AT_OUT, false, TAKES_GROUP, 0, TO_CHAIN },
	{ INDEX_DROP, AT_OUT, true, TAKES_INDEX, 0, DROP },
	{ CHAIN_N, AT_OUT, true, TAKES_TAG, N, PASS },
	{ CHAIN_V, AT_OUT, true, TAKES_TAG, V, PASS },
	{ CHAIN_TAGGED, AT_OUT, true, TAKES_MARK_TAGGED, 0, DROP },
	{ CHAIN_ALL, AT_OUT, true, TAKES_MARK, 0, DROP },
};

/* What a filter of somebody else, or one with a changed content, does. */
enum effect { NOTHING, LETS_PASS, DROPS, EFFECTS };

/* What stands on the port and on the VXLAN device. */
struct kernel {
	uint32_t rows;
	uint32_t changed;
	enum effect effect;
	/* somebody's filter at a place, and whether it is behind the rows */
	int foreign;
	bool behind;
	enum effect foreign_effect;
};

struct frame {
	enum at hook;
	int tag;
	bool group;
	bool overlay;
	bool peer;
};

static bool filter_takes(const struct filter *f, const struct frame *frame, uint8_t mark)
{
	switch (f->takes) {
	case TAKES_TAG:
		return frame->tag == f->tag;
	case TAKES_TAGGED:
		return frame->tag != TAG_NONE;
	case TAKES_ALL:
		return true;
	case TAKES_GROUP:
		return frame->group;
	case TAKES_PEER:
		return frame->peer;
	case TAKES_MARK:
		return mark & 0x80;
	case TAKES_INDEX:
		return mark == 0x81;
	case TAKES_MARK_TAGGED:
		return (mark & 0x80) && frame->tag != TAG_NONE;
	}
	return false;
}

/* The filter of somebody else at a place: true if it decides about the frame. */
static bool foreign_decides(const struct kernel *k, enum zebra_tc_vlan_place place, bool behind,
			    bool *passes)
{
	if (k->foreign != (int)place || k->behind != behind || k->foreign_effect == NOTHING)
		return false;
	*passes = k->foreign_effect == LETS_PASS;
	return true;
}

static bool walk_hook(const struct kernel *k, enum at hook, const struct frame *frame,
		      uint8_t *mark)
{
	enum zebra_tc_vlan_place place = hook == AT_IN ? ZEBRA_TC_VLANS_IN : ZEBRA_TC_VLANS_OUT;
	bool chain = false, passes;

	if (hook != AT_DEV && foreign_decides(k, place, false, &passes))
		return passes;
	for (size_t i = 0; i < array_size(filters); i++) {
		const struct filter *f = &filters[i];

		if (f->hook != hook || f->chain != chain)
			continue;
		if (k->changed & BIT(f->row)) {
			/* the protocol is a part of the key and stays */
			if (k->effect == NOTHING ||
			    ((ONLY_TAGS & BIT(f->row)) && frame->tag == TAG_NONE))
				continue;
			return k->effect == LETS_PASS;
		}
		if (!(k->rows & BIT(f->row)) || !filter_takes(f, frame, *mark))
			continue;
		if (f->does == PASS || f->does == DROP)
			return f->does == PASS;
		if (f->does == SET_MARK) {
			*mark = f->mark;
			continue;
		}
		chain = true;
		place = ZEBRA_TC_VLANS_CHAIN;
		if (foreign_decides(k, place, false, &passes))
			return passes;
	}
	if (hook != AT_DEV && foreign_decides(k, place, true, &passes))
		return passes;
	return true;
}

/*
 * The frames, one bit each. Arriving: with the tag N, V, 0 and without. Leaving
 * in N and in V: unicast, broadcast of this site, of the overlay, of a peer.
 */
#define ARRIVING(tag)	 (1u << (tag))
#define ARRIVING_ALL	 0xfu
#define LEAVING(v, kind) (1u << (4 + 4 * (v) + (kind)))
#define LEAVING_ALL(v)	 (0xfu << (4 + 4 * (v)))
#define FRAMES		 0xfffu
enum { UNICAST, OF_SITE, OF_OVERLAY, OF_PEER, KINDS };

/* The frames that pass. untagged: the VLANs that leave without a tag */
static uint32_t walk(const struct kernel *k, uint8_t untagged)
{
	uint32_t frames = 0;

	for (int tag = 0; tag <= TAG_NONE; tag++) {
		struct frame frame = { .hook = AT_IN, .tag = tag };
		uint8_t mark = 0;

		if (walk_hook(k, AT_IN, &frame, &mark))
			frames |= ARRIVING(tag);
	}
	for (int v = 0; v < VLANS; v++)
		for (int kind = 0; kind < KINDS; kind++) {
			struct frame frame = {
				.hook = AT_OUT,
				.tag = v,
				.group = kind != UNICAST,
				.overlay = kind >= OF_OVERLAY,
				.peer = kind == OF_PEER,
			};
			uint8_t mark = 0;

			if (frame.overlay)
				walk_hook(k, AT_DEV, &frame, &mark);
			if (untagged >> v & 1)
				frame.tag = TAG_NONE;
			if (walk_hook(k, AT_OUT, &frame, &mark))
				frames |= LEAVING(v, kind);
		}
	return frames;
}

/* the walk of rows alone, by the rows and the VLANs that leave untagged */
static uint16_t walked[1u << VLANS][1u << ROWS];

static void walk_all(void)
{
	for (uint32_t untagged = 0; untagged < 1u << VLANS; untagged++)
		for (uint32_t rows = 0; rows < 1u << ROWS; rows++) {
			struct kernel k = { .rows = rows, .foreign = -1 };

			walked[untagged][rows] = walk(&k, untagged);
		}
}

static uint32_t passing(const struct kernel *k, uint8_t untagged)
{
	if (!k->changed && k->foreign < 0)
		return walked[untagged][k->rows];
	return walk(k, untagged);
}

/* ---- the world: what zebra knows ---- */

enum form { CLOSED, ALL_ACTIVE, NO_SEGMENT, FORMS };
enum peer {
	/* a row of the index stands for a VTEP that has gone */
	NO_PEER,
	PEER_INDEXED,
	PEER_WAITS,
	/* and will get none */
	PEER_WITHOUT,
	PEERS,
};

/* sets of VLANs: bit N and bit V */
struct world {
	enum form form;
	uint8_t answers;
	uint8_t evis;
	/* closed: the bridge is one domain, and its EVI is open */
	bool forwards;
	uint8_t untagged;
	/* a VLAN, or VLANS for none */
	int pvid;
	bool port_seen;
	enum zevpn_rows_doubt doubt;
	bool start_over;
	/* the rows are those of the run before */
	bool left;
	enum peer peer;
	/* the port waits for its filters */
	bool peers_hold;
	/* a bit for each hook that cannot be read, IN and OUT */
	uint8_t unread;
	struct kernel k;
};

/* What the run before has left waits for the start. */
static bool held(const struct world *w)
{
	return w->left && !w->start_over;
}

/* An all-active port without a row of the time when its VLANs were closed. */
static bool never_closed(const struct world *w)
{
	return w->form == ALL_ACTIVE && !((w->k.rows | w->k.changed) & CHAIN0);
}

/* The frames that must not pass, and those that have to. The others: either. */
static void wished(const struct world *w, uint32_t *shut, uint32_t *open)
{
	uint8_t forward = w->answers & w->evis, evis = w->evis;
	bool together, all;

	*shut = *open = 0;
	if (w->form == NO_SEGMENT) {
		if (!held(w))
			*open = FRAMES;
		else if ((w->k.rows | w->k.changed) & CHAIN0)
			*shut = FRAMES;
		return;
	}
	if (w->form == CLOSED && w->forwards) {
		*open = FRAMES;
		return;
	}
	if (w->form == CLOSED) {
		/* the VLANs without a tag cannot be told apart */
		together = !(w->untagged & ~forward);
		for (int v = 0; v < VLANS; v++) {
			if (!(forward >> v & 1)) {
				*shut |= ARRIVING(v) | LEAVING_ALL(v);
				continue;
			}
			*open |= ARRIVING(v);
			if (!(w->untagged >> v & 1) || together)
				*open |= LEAVING_ALL(v);
		}
		if (w->doubt == ZEVPN_ROWS_DOUBT_FAILED) {
			/* nobody knows what has no tag */
			*shut |= ARRIVING(TAG_PRIO) | ARRIVING(TAG_NONE);
			for (int v = 0; v < VLANS; v++)
				if (w->untagged >> v & 1)
					*shut |= LEAVING_ALL(v);
		} else if (w->pvid < VLANS && forward >> w->pvid & 1)
			*open |= ARRIVING(TAG_PRIO) | ARRIVING(TAG_NONE);
		else
			*shut |= ARRIVING(TAG_PRIO) | ARRIVING(TAG_NONE);
		return;
	}

	if (!evis) {
		evis = BIT(VLANS) - 1;
		forward = w->forwards ? evis : 0;
	}
	*open = ARRIVING_ALL;
	together = !(w->untagged & evis & ~forward);
	all = w->forwards && !(evis & ~forward);
	for (int v = 0; v < VLANS; v++) {
		bool passes = forward >> v & 1;

		*open |= LEAVING(v, UNICAST) | LEAVING(v, OF_SITE);
		if (!(evis >> v & 1))
			continue;
		if (!passes)
			*shut |= LEAVING(v, OF_OVERLAY) | LEAVING(v, OF_PEER);
		else if (all || !(w->untagged >> v & 1) || together)
			*open |= LEAVING(v, OF_OVERLAY);
		/* one that nothing will ever filter keeps only a port closed that was */
		if (w->peer == PEER_INDEXED || w->peer == PEER_WAITS ||
		    (w->peer == PEER_WITHOUT && !never_closed(w)))
			*shut |= LEAVING(v, OF_PEER);
	}
}

/* ---- the function, between the bits and its own words ---- */

static const vlanid_t vids[VLANS] = { [N] = VID_N, [V] = VID_V };

static struct zebra_tc_vlans vlans_of(uint8_t bits)
{
	struct zebra_tc_vlans vlans = {};

	for (int v = 0; v < VLANS; v++)
		if (bits >> v & 1)
			zebra_tc_vlans_set(&vlans, vids[v]);
	return vlans;
}

static uint8_t bits_of(const struct zebra_tc_vlans *vlans)
{
	uint8_t bits = 0;

	for (int v = 0; v < VLANS; v++)
		if (zebra_tc_vlans_has(vlans, vids[v]))
			bits |= 1u << v;
	return bits;
}

static const enum row first_row[ZEBRA_TC_VLANS_PLACES] = { IN_N, OUT_N, CHAIN_N };
static const enum row tagged_row[ZEBRA_TC_VLANS_PLACES] = { IN_TAGGED, OUT_TAGGED, CHAIN_TAGGED };

static struct zevpn_rows place_of(uint32_t rows, enum zebra_tc_vlan_place place)
{
	struct zevpn_rows r = { .accept = vlans_of(rows >> first_row[place] & 3) };

	if (place == ZEBRA_TC_VLANS_IN && rows & BIT(IN_PRIO))
		zebra_tc_vlans_set(&r.accept, 0);
	r.tagged = rows >> tagged_row[place] & 1;
	r.all = rows >> (tagged_row[place] + 1) & 1;
	return r;
}

static uint32_t rows_of(const struct zevpn_rows places[])
{
	uint32_t rows = 0;

	for (unsigned int p = 0; p < ZEBRA_TC_VLANS_PLACES; p++) {
		rows |= (uint32_t)bits_of(&places[p].accept) << first_row[p];
		rows |= (uint32_t)places[p].tagged << tagged_row[p];
		rows |= (uint32_t)places[p].all << (tagged_row[p] + 1);
	}
	if (zebra_tc_vlans_has(&places[ZEBRA_TC_VLANS_IN].accept, 0))
		rows |= BIT(IN_PRIO);
	return rows;
}

/* What a pass writes and says. */
struct pass {
	uint32_t put;
	uint32_t del;
	uint8_t closed;
	uint8_t open;
	/* the rows the wish asks for, those of the path too */
	uint32_t want;
};

/* What stays as it is on the way to the drop of a peer, whatever is written. */
static const struct lasting {
	const char *what;
	/* the kernel refuses these rows */
	uint32_t refused;
	/* the function is told so of the VXLAN device, or of the chain of the drops */
	bool dev_unknown;
	bool attribute;
	bool foreign;
} lastings[] = {
	{ "the marker of every VTEP is refused", .refused = BIT(MARKER) },
	{ "the marker of the peer is refused", .refused = BIT(PEER_MARKER) },
	{ "the drop of the peer is refused", .refused = BIT(INDEX_DROP) },
	{ "a filter of an operator marks, or can", .dev_unknown = true },
	{ "an attribute is new", .attribute = true },
	{ "a filter of an operator among the drops", .foreign = true },
};
static const struct lasting *lasts;

static void facts_make(struct zevpn_rows_facts *f, struct zevpn_rows_dev *dev,
		       struct zevpn_rows_vtep vteps[2], const struct world *w)
{
	const struct kernel *k = &w->k;
	uint32_t rows = k->rows, changed = k->changed;

	if (fault == FAULT_CHANGED_IS_RIGHT)
		rows |= changed;
	if (fault == FAULT_CHANGED_IS_RIGHT || fault == FAULT_CHANGED_IS_NONE)
		changed = 0;

	memset(f, 0, sizeof(*f));
	memset(dev, 0, sizeof(*dev));
	memset(vteps, 0, 2 * sizeof(*vteps));
	for (unsigned int p = 0; p < ZEBRA_TC_VLANS_PLACES; p++) {
		struct zevpn_rows_seen *seen = &f->seen[p];

		seen->right = place_of(rows, p);
		seen->other = place_of(changed, p);
		if (fault != FAULT_UNREAD_IS_WRITTEN)
			seen->unread = w->unread >> (p != ZEBRA_TC_VLANS_IN) & 1;
		if (k->foreign == (int)p && fault != FAULT_OTHERS_HIDDEN) {
			/* behind the jump nobody looks for its preference */
			seen->foreign = !k->behind || p == ZEBRA_TC_VLANS_CHAIN;
			seen->foreign_behind = k->behind || p == ZEBRA_TC_VLANS_CHAIN;
		}
	}
	f->seen[ZEBRA_TC_VLANS_CHAIN].other_index = changed & BIT(INDEX_DROP);
	f->jump = rows & BIT(JUMP);
	f->jump_other = changed & BIT(JUMP);

	dev->known = !(changed & (BIT(MARKER) | BIT(PEER_MARKER)));
	dev->marker = rows & BIT(MARKER);
	dev->marker_wanted = w->form == ALL_ACTIVE;
	if (rows & BIT(PEER_MARKER))
		dev->marks[0] = 1u << 1;
	if (w->form == ALL_ACTIVE && w->peer == PEER_INDEXED)
		dev->marks_wanted[0] = 1u << 1;
	if (fault == FAULT_PEER_MARKER_ALONE && !dev->marker)
		dev->marks[0] = 0;

	if (lasts) {
		dev->known = !lasts->dev_unknown;
		f->seen[ZEBRA_TC_VLANS_CHAIN].unknown = lasts->attribute;
		f->seen[ZEBRA_TC_VLANS_CHAIN].foreign = lasts->foreign;
	}

	/* the peer, if it has not the index, and who has it */
	vteps[0].peer = w->peer == PEER_WAITS ||
			(w->peer == PEER_WITHOUT && fault != FAULT_WITHOUT_FORGOTTEN);
	vteps[0].waits = w->peer == PEER_WAITS && fault != FAULT_INDEX_NEVER;
	vteps[1].peer = w->peer == PEER_INDEXED;
	vteps[1].index = 1;
	vteps[1].drop = rows & BIT(INDEX_DROP);

	f->devs = dev;
	f->dev_count = 1;
	f->vteps = vteps;
	f->vtep_count = 2;
	f->segment = w->form != NO_SEGMENT;
	f->start_over = w->start_over;
	f->left = w->left || fault == FAULT_ALL_IS_LEFT;
	f->closed = w->form == CLOSED;
	f->whole_open = w->form == CLOSED && w->forwards;
	f->forwards = w->form == ALL_ACTIVE && w->forwards;
	f->peers_hold = w->peers_hold && fault != FAULT_PEERS_NEVER_HOLD ? ZEVPN_ROWS_PEERS_EVERY
									 : ZEVPN_ROWS_PEERS_CLOSED;
	f->answers = vlans_of(w->answers);
	f->evis = vlans_of(w->evis);
	f->port_seen = w->port_seen;
	f->doubt = w->doubt;
	if (fault == FAULT_DOUBT_HIDDEN)
		f->doubt = ZEVPN_ROWS_DOUBT_NONE;
	if (fault == FAULT_FAILED_AS_ASKED && f->doubt == ZEVPN_ROWS_DOUBT_FAILED)
		f->doubt = ZEVPN_ROWS_DOUBT_ASKED;
	if (w->port_seen) {
		f->pvid = w->pvid < VLANS ? vids[w->pvid] : 0;
		f->untagged = vlans_of(w->untagged);
		if (fault == FAULT_NO_EVI_FORGOTTEN)
			f->untagged = vlans_of(w->untagged & w->evis);
	}
}

/*
 * One pass. What the function leaves to its caller is done as the loop does:
 * the rows of the path that are wanted are put, a changed one is deleted.
 */
static void pass_make(struct pass *pass, const struct world *w)
{
	bool active = w->form == ALL_ACTIVE;
	uint32_t there = w->k.rows | w->k.changed, wanted = 0;
	struct zevpn_rows_facts facts;
	struct zevpn_rows_plan plan;
	struct zevpn_rows_vtep vteps[2];
	struct zevpn_rows_dev dev;

	facts_make(&facts, &dev, vteps, w);
	zevpn_rows_decide(&plan, &facts);
	pass->put = rows_of(plan.put);
	pass->del = rows_of(plan.del);
	pass->closed = bits_of(&plan.closed);
	pass->open = bits_of(&plan.open);

	if (fault == FAULT_ACCEPT_AT_ONCE)
		pass->put |= rows_of(plan.want) & ACCEPTS & ~there;
	if (fault == FAULT_DELETE_AT_ONCE) {
		plan.path_goes = true;
		pass->del |= w->k.rows & ~PATH & ~rows_of(plan.want);
	}
	if (fault == FAULT_TRACE_GOES && w->form == NO_SEGMENT)
		pass->del |= w->k.rows & CHAIN0 & ACCEPTS;
	if (fault == FAULT_OPEN_TOO_EARLY && w->form == CLOSED)
		pass->open = w->answers & w->evis;
	if (fault == FAULT_CLOSED_TOO_EARLY) {
		memset(&facts.answers, 0, sizeof(facts.answers));
		zevpn_rows_decide(&plan, &facts);
		pass->closed = bits_of(&plan.closed);
	}

	if (active)
		wanted = BIT(MARKER);
	if (plan.want_jump)
		wanted |= BIT(JUMP);
	if (active && w->peer == PEER_INDEXED)
		wanted |= BIT(INDEX_DROP) | BIT(PEER_MARKER);
	pass->put |= wanted & ~there;
	if (w->form != NO_SEGMENT || !held(w))
		pass->del |= w->k.changed & PATH;
	pass->want = rows_of(plan.want) | wanted;
	if (plan.path_goes)
		pass->del |= w->k.rows & PATH & ~wanted;
	if (w->unread & 2) {
		pass->put &= ~(BIT(JUMP) | BIT(INDEX_DROP));
		pass->del &= ~(BIT(JUMP) | BIT(INDEX_DROP));
	}
}

/* The messages of a pass that arrive. */
static void arrive(struct kernel *k, uint32_t put, uint32_t del)
{
	k->rows = (k->rows & ~del) | put;
	k->changed &= ~del;
}

static uint32_t opening_dels(const struct pass *pass, const struct world *w)
{
	return pass->del & w->k.rows & ~ACCEPTS;
}

/* ---- the checks ---- */

/* what broke first, told once behind the name of a check */
static bool told;

static bool broken(const struct world *w, const struct pass *pass, const char *what)
{
	if (fault == FAULT_NONE && !told)
		printf("  %s: form %d answers %d evis %d forwards %d untagged %d pvid %d seen %d doubt %d over %d left %d peer %d unread %d rows %#x changed %#x effect %d foreign %d %d %d: put %#x del %#x closed %d open %d\n",
		       what, w->form, w->answers, w->evis, w->forwards, w->untagged, w->pvid,
		       w->port_seen, w->doubt, w->start_over, w->left, w->peer, w->unread,
		       w->k.rows, w->k.changed, w->k.effect, w->k.foreign, w->k.behind,
		       w->k.foreign_effect, pass->put, pass->del, pass->closed, pass->open);
	told = true;
	return false;
}

/* The frames of a VLAN: those a word is about. */
static uint32_t frames_of(const struct world *w, int v)
{
	uint32_t frames = ARRIVING(v) | LEAVING_ALL(v);

	if (w->pvid == v)
		frames |= ARRIVING(TAG_PRIO) | ARRIVING(TAG_NONE);
	return frames;
}

/* An all-active port whose VLANs all have the answer of the segment. */
static bool as_one(const struct world *w)
{
	return w->form == ALL_ACTIVE && !w->evis;
}

/* Nothing holds a row back there, what its peers sent neither. */
static bool nothing_holds(const struct world *w)
{
	return never_closed(w) && !w->peers_hold;
}

/* A filter is there of which nobody can tell what it does. */
static bool in_the_dark(const struct world *w)
{
	return w->k.foreign >= 0 || w->k.changed || w->unread;
}

/* the frames of the peers in VLANs that are open for the others */
static uint32_t echo(uint32_t shut)
{
	uint32_t frames = 0;

	for (int v = 0; v < VLANS; v++)
		if (!(shut & LEAVING(v, OF_OVERLAY)))
			frames |= LEAVING(v, OF_PEER);
	return frames;
}

static bool in_doubt(const struct world *w)
{
	return !w->port_seen || w->doubt != ZEVPN_ROWS_DOUBT_NONE;
}

/*
 * Any part of the messages, and the words while they arrive. untagged is what
 * the kernel does: in doubt that can be another set than zebra's.
 */
static bool messages_right(const struct world *w, const struct pass *pass, uint8_t untagged)
{
	uint32_t there = w->k.rows | w->k.changed, dels = opening_dels(pass, w), shut, open;
	uint32_t before = passing(&w->k, untagged), opened, closing;
	struct world after = *w;

	wished(w, &shut, &open);
	if ((pass->put & there) || (pass->del & ~there))
		return broken(w, pass, "a message that does nothing");
	if ((w->unread & 1 && (pass->put | pass->del) & HOOK_IN) ||
	    (w->unread & 2 && (pass->put | pass->del) & HOOK_OUT))
		return broken(w, pass, "a message to a hook that cannot be read");
	if (w->form == NO_SEGMENT && held(w) && there & CHAIN0 && !(there & ~pass->del & CHAIN0))
		return broken(w, pass, "the last trace goes");
	if (w->form != NO_SEGMENT && in_doubt(w) && !never_closed(w) && !as_one(w) &&
	    (pass->put & ACCEPTS || dels || pass->closed || pass->open))
		return broken(w, pass, "opens or speaks in doubt");
	if (w->form == ALL_ACTIVE && held(w) && dels)
		return broken(w, pass, "a drop of the run before goes in the start");

	/* the worst: all that opens, and no more */
	arrive(&after.k, pass->put & ACCEPTS, dels);
	opened = passing(&after.k, untagged);
	if (nothing_holds(w)) {
		/* the filters for its peers can be missing for good */
		shut &= ~echo(shut);
		if (as_one(w) && w->forwards && !held(w) &&
		    w->k.rows & ~pass->want & ~pass->del & (w->unread & 2 ? ~HOOK_OUT : ~0u))
			return broken(w, pass, "a row nobody wants waits for something");
		if (pass->want & ACCEPTS & ~there & ~pass->put && !(w->unread & 2) &&
		    !(w->k.changed & ACCEPTS))
			return broken(w, pass, "an accept waits for something");
	}
	if (shut & ~before & opened && !(in_the_dark(w) && nothing_holds(w) && as_one(w)))
		return broken(w, pass, "lets pass what has to stay stopped");

	/* and what stops the most: all that closes */
	after = *w;
	arrive(&after.k, pass->put & ~ACCEPTS, pass->del & ~dels);
	closing = passing(&after.k, untagged);
	for (int v = 0; v < VLANS; v++) {
		uint32_t frames = frames_of(w, v);

		if (pass->closed >> v & 1 && (before | opened) & frames)
			return broken(w, pass, "\"closed\", and a frame passes");
		if (pass->open >> v & 1 && ~(before & closing) & frames)
			return broken(w, pass, "\"open\", and a frame is stopped");
	}
	return true;
}

static bool pass_right(const struct world *w, const struct pass *pass)
{
	if (!in_doubt(w))
		return messages_right(w, pass, w->untagged);
	for (uint8_t untagged = 0; untagged < 1u << VLANS; untagged++)
		if (!messages_right(w, pass, untagged))
			return false;
	return true;
}

/*
 * Nothing changes any more. An index that is to come does, and a question that
 * failed goes on failing. Nobody's filter is left out: then only the rest counts.
 */
static bool comes_to_rest(struct world w)
{
	/* a row somebody has changed goes at once, whatever it stopped */
	uint32_t shut, open, passes, began = w.k.changed ? ~0u : passing(&w.k, w.untagged);
	bool whole = w.form == CLOSED && w.forwards;
	uint8_t all = 0, forward = whole ? BIT(VLANS) - 1 : w.answers & w.evis;
	struct pass pass;
	int n;

	for (n = 0; n < 8; n++) {
		pass_make(&pass, &w);
		if (!pass.put && !pass.del && w.peer != PEER_WAITS)
			break;
		arrive(&w.k, pass.put, pass.del);
		if (w.peer == PEER_WAITS)
			w.peer = PEER_INDEXED;
	}
	if (n == 8)
		return broken(&w, &pass, "does not come to rest");
	if (w.k.foreign >= 0 || w.unread)
		return true;
	wished(&w, &shut, &open);
	passes = passing(&w.k, w.untagged);
	/* what a peer that nothing can filter sent, and passed before, goes on */
	if (w.form == ALL_ACTIVE && w.peer == PEER_WITHOUT)
		shut &= ~(began & echo(shut));
	/* no trace of a closed port: the start leaves all as it is */
	if (w.form == NO_SEGMENT && held(&w))
		w.k.changed &= shut ? ~PATH : 0;
	if (w.k.changed || shut & passes)
		return broken(&w, &pass, "at rest, and a frame passes that must not");
	if (w.form == ALL_ACTIVE && !w.forwards &&
	    !(w.k.rows & (BIT(CHAIN_TAGGED) | BIT(CHAIN_ALL))))
		return broken(&w, &pass, "at rest, and no drop where another node forwards");
	/* and so does one that was closed, for a peer that nothing will ever filter */
	if (w.form == ALL_ACTIVE && w.peer == PEER_WITHOUT && !never_closed(&w))
		return true;
	/* in the start and in doubt some stay closed */
	if ((in_doubt(&w) && !as_one(&w) && w.form != NO_SEGMENT) || held(&w))
		return true;
	if (open & ~passes)
		return broken(&w, &pass, "at rest, and a frame is stopped that must pass");
	if (w.k.rows != pass.want)
		return broken(&w, &pass, "at rest, and the rows are not those of the wish");
	if (w.form != CLOSED)
		return true;
	for (int v = 0; v < VLANS; v++)
		if (!(w.untagged >> v & 1) || !(w.untagged & ~forward))
			all |= 1u << v;
	if (pass.closed != (uint8_t)(~forward & 3) || pass.open != (forward & all))
		return broken(&w, &pass, "at rest, and a word is missing");
	return true;
}

/* Goes through the facts one after the other, false behind the last. */
static bool next_facts(struct world *w, unsigned int *at)
{
	enum form form = w->form;

	for (;; (*at)++) {
		unsigned int i = *at;

		memset(w, 0, sizeof(*w));
		w->form = form;
		w->k.foreign = -1;
		w->answers = i % 4, i /= 4;
		w->evis = i % 3 == 0 ? 3 : i % 3 == 1 ? 1 : 0, i /= 3;
		w->untagged = i % 3 == 0 ? 0 : i % 3 == 1 ? 1 : 3, i /= 3;
		w->pvid = i % 3, i /= 3;
		w->doubt = i % 3, i /= 3;
		w->port_seen = i % 2, i /= 2;
		w->start_over = i % 3 == 0, w->left = i % 3 == 1, i /= 3;
		w->forwards = i % 2, i /= 2;
		w->peer = i % PEERS, i /= PEERS;
		w->peers_hold = i % 2, i /= 2;
		if (i)
			return false;
		/* what makes no difference is taken once */
		if (!w->port_seen && (w->pvid || w->untagged))
			continue;
		if (form != ALL_ACTIVE && w->peer)
			continue;
		if (form == NO_SEGMENT && w->forwards)
			continue;
		/* a bridge that is one domain has no EVI of a VLAN */
		if (form == CLOSED && (w->forwards ? w->evis || w->answers : !w->evis))
			continue;
		if (w->peers_hold && ((w->peer != PEER_INDEXED && w->peer != PEER_WAITS) ||
				      (!w->evis && !w->forwards)))
			continue;
		if (form == CLOSED && !w->start_over)
			continue;
		if (form == ALL_ACTIVE &&
		    (w->pvid || w->doubt == ZEVPN_ROWS_DOUBT_FAILED ||
		     (held(w) && w->doubt != ZEVPN_ROWS_DOUBT_NONE) || (!w->evis && w->answers)))
			continue;
		if (form == NO_SEGMENT && (w->answers || w->evis != 3 || w->port_seen ||
					   w->doubt != ZEVPN_ROWS_DOUBT_ASKED))
			continue;
		(*at)++;
		return true;
	}
}

/*
 * Three sets of rows at the ingress stand for all: the two hooks meet only in
 * what goes together. But for a part of the others a closed port gets every set
 * there. A peer whose marker stands has its index.
 */
static bool rows_taken(const struct world *w, uint32_t rows)
{
	uint32_t in = rows & HOOK_IN;

	if (rows & BIT(PEER_MARKER) && (w->peer == PEER_WAITS || w->peer == PEER_WITHOUT))
		return false;
	return !in || in == HOOK_IN || in == BIT(IN_TAGGED) ||
	       (w->form != ALL_ACTIVE && (rows / (HOOK_IN + 1)) % 8 == w->answers % 8);
}

static bool closing_closes(void)
{
	for (uint32_t untagged = 0; untagged < 1u << VLANS; untagged++)
		for (uint32_t rows = 0; rows < 1u << ROWS; rows++)
			for (int row = 0; row < ROWS; row++) {
				uint32_t next = BIT(row) & ACCEPTS ? rows & ~BIT(row)
								   : rows | BIT(row);

				if (walked[untagged][next] & ~walked[untagged][rows])
					return false;
			}
	return true;
}

static bool every_state(enum form form)
{
	static uint8_t rested[1u << ROWS];
	struct world w = { .form = form };
	unsigned int at = 0, turn = 0;

	while (next_facts(&w, &at)) {
		/* nothing opens in doubt */
		unsigned int stride = STRIDE * (w.doubt == ZEVPN_ROWS_DOUBT_NONE ? 1 : 5);

		if (form == NO_SEGMENT)
			stride = 1;

		/* where the pass leads is looked at once for each set of facts */
		memset(rested, 0, sizeof(rested));
		for (uint32_t rows = turn++ % stride; rows < 1u << ROWS; rows += stride) {
			struct world after = w;
			struct pass pass;

			if (!rows_taken(&w, rows))
				continue;
			w.k.rows = after.k.rows = rows;
			pass_make(&pass, &w);
			if (!pass_right(&w, &pass))
				return false;
			arrive(&after.k, pass.put, pass.del);
			if (rested[after.k.rows])
				continue;
			rested[after.k.rows] = 1;
			if (!comes_to_rest(after))
				return false;
		}
	}
	return true;
}

static bool closed_every_state(void)
{
	return every_state(CLOSED);
}

static bool all_active_every_state(void)
{
	return every_state(ALL_ACTIVE);
}

static bool no_segment_every_state(void)
{
	return every_state(NO_SEGMENT);
}

/* every set of rows is too many here: the first is another one for each world */
#define STRIDE_OTHER 397

/* Each row changed by somebody, with each effect. Its own delete is let off. */
static bool changed_row(void)
{
	unsigned int turn = 0;

	for (enum form form = 0; form < FORMS; form++) {
		struct world w = { .form = form };
		unsigned int at = 0;

		while (next_facts(&w, &at)) {
			for (uint32_t i = turn++ % STRIDE_OTHER; i < ROWS * EFFECTS << ROWS;
			     i += STRIDE_OTHER * STRIDE) {
				uint32_t rows = i & (BIT(ROWS) - 1);
				uint32_t row = BIT((i >> ROWS) / EFFECTS);
				struct pass pass;

				if (rows & row || !rows_taken(&w, rows | row))
					continue;
				w.k = (struct kernel){ .rows = rows,
						       .changed = row,
						       .foreign = -1,
						       .effect = (i >> ROWS) % EFFECTS };
				pass_make(&pass, &w);
				if (!pass_right(&w, &pass) || !comes_to_rest(w))
					return false;
			}
		}
	}
	return true;
}

/* A filter of somebody else at each place, in front of the rows and behind. */
static bool foreign_filter(void)
{
	unsigned int turn = 0;

	for (enum form form = 0; form < NO_SEGMENT; form++) {
		struct world w = { .form = form };
		unsigned int at = 0;

		while (next_facts(&w, &at)) {
			for (uint32_t i = turn++ % STRIDE_OTHER;
			     i < ZEBRA_TC_VLANS_PLACES * 2 * EFFECTS << ROWS;
			     i += STRIDE_OTHER * STRIDE) {
				uint32_t rows = i & (BIT(ROWS) - 1), what = i >> ROWS;
				struct pass pass;

				if (!rows_taken(&w, rows))
					continue;
				w.k = (struct kernel){ .rows = rows,
						       .foreign_effect = what % EFFECTS,
						       .behind = what / EFFECTS % 2,
						       .foreign = what / EFFECTS / 2 };
				pass_make(&pass, &w);
				if (!pass_right(&w, &pass) || !comes_to_rest(w))
					return false;
			}
		}
	}
	return true;
}

/* A block of filters or a plain ingress qdisc: nothing is told, nothing sent. */
static bool unread_hook(void)
{
	unsigned int turn = 0;

	for (enum form form = 0; form < FORMS; form++) {
		struct world w = { .form = form };
		unsigned int at = 0;

		while (next_facts(&w, &at)) {
			for (uint32_t i = turn++ % STRIDE_OTHER; i < 3u << ROWS;
			     i += STRIDE_OTHER * STRIDE) {
				struct pass pass;

				w.k.rows = i & (BIT(ROWS) - 1);
				w.unread = 1 + (i >> ROWS);
				if (!rows_taken(&w, w.k.rows))
					continue;
				pass_make(&pass, &w);
				if (!pass_right(&w, &pass) || !comes_to_rest(w) || pass.closed ||
				    pass.open)
					return false;
			}
		}
	}
	return true;
}

/*
 * The node becomes the forwarder, for all or for one VLAN, and nobody else is
 * one any more: its drop goes or the accept comes, or the site gets no broadcast
 * for good. The echo of a peer is the smaller harm. A port whose VLANs were
 * closed waits, it can be the loop.
 */
static bool forwarder_with_lasting(void)
{
	bool ok = true;

	for (unsigned int i = 0; i < array_size(lastings); i++) {
		for (enum peer peer = 0; peer < PEERS; peer++) {
			struct world w = {
				.form = ALL_ACTIVE,
				.forwards = true,
				.peer = peer,
				.pvid = VLANS,
				.start_over = true,
				.k = { .foreign = -1 },
			};
			struct pass pass;

			lasts = &lastings[i];
			w.k.rows = (PATH | BIT(CHAIN_ALL)) & ~lasts->refused;
			pass_make(&pass, &w);
			if (!(pass.del & BIT(CHAIN_ALL)))
				ok = broken(&w, &pass, lasts->what);

			/* one VLAN, and nobody knows yet what leaves without a tag */
			w.evis = BIT(N) | BIT(V);
			w.answers = BIT(N);
			w.doubt = ZEVPN_ROWS_DOUBT_FAILED;
			pass_make(&pass, &w);
			if (!(pass.put & BIT(CHAIN_N)) || pass.del & BIT(CHAIN_ALL))
				ok = broken(&w, &pass, lasts->what);
			w.evis = w.answers = 0;
			w.doubt = ZEVPN_ROWS_DOUBT_NONE;

			w.k.rows |= BIT(OUT_ALL);
			pass_make(&pass, &w);
			/* the peer's marker does without the one of every VTEP */
			if (peer == PEER_INDEXED && lasts->refused != BIT(MARKER) &&
			    pass.del & BIT(OUT_ALL))
				ok = broken(&w, &pass, "a closed port opens");
		}
	}
	lasts = NULL;
	return ok;
}

/*
 * The limit: VLAN N leaves without a tag, V has another answer and leaves with
 * one. The drop of all has to go for N, and it may only where the drop of what is
 * tagged is known to stop V. Where that is not known for good, or not which VLANs
 * have a tag, N stays dark. Only answers that differ lead here.
 */
static bool untagged_beside_closed(void)
{
	static const struct {
		const char *what;
		struct lasting lasting;
		enum zevpn_rows_doubt doubt;
		bool dark;
	} states[] = {
		{ "nothing lasts", { NULL } },
		{ "the drop of the peer is refused", { .refused = BIT(INDEX_DROP) } },
		{ "a filter of an operator marks, or can", { .dev_unknown = true }, .dark = true },
		{ "a filter of an operator among the drops", { .foreign = true }, .dark = true },
		{ "an attribute is new", { .attribute = true }, .dark = true },
		{ "the question for the VLANs failed", { NULL }, ZEVPN_ROWS_DOUBT_FAILED, true },
	};
	bool ok = true;

	for (unsigned int i = 0; i < array_size(states); i++) {
		struct world w = {
			.form = ALL_ACTIVE,
			.answers = BIT(N),
			.evis = BIT(N) | BIT(V),
			.untagged = BIT(N),
			.pvid = N,
			.port_seen = true,
			.doubt = states[i].doubt,
			.start_over = true,
			.peer = PEER_INDEXED,
			.k = { .rows = PATH | BIT(CHAIN_ALL), .foreign = -1 },
		};
		struct pass pass;

		lasts = &states[i].lasting;
		for (int n = 0; n < 4; n++) {
			pass_make(&pass, &w);
			pass.put &= ~lasts->refused;
			arrive(&w.k, pass.put, pass.del);
		}
		if (!(w.k.rows & BIT(CHAIN_N)) || !!(w.k.rows & BIT(CHAIN_ALL)) != states[i].dark)
			ok = broken(&w, &pass, states[i].what);
	}
	lasts = NULL;
	return ok;
}

/* A wish of a port that was looked at. The number, below WISHES, tells it. */
#define WISHES 64
static bool wish_make(struct world *w, unsigned int i)
{
	memset(w, 0, sizeof(*w));
	w->k.foreign = -1;
	w->port_seen = w->start_over = true;
	w->untagged = 1 | (i % 2 << V), i /= 2;
	w->answers = i % 4, i /= 4;
	w->evis = i % 2 ? 3 : 1, i /= 2;
	w->form = i % 2 ? ALL_ACTIVE : CLOSED, i /= 2;
	w->peer = i % 2 ? PEER_INDEXED : NO_PEER, i /= 2;
	w->forwards = w->form == ALL_ACTIVE;
	/* a closed port tells no peer apart */
	if (w->form == CLOSED && w->peer != NO_PEER) {
		w->peer = NO_PEER;
		w->answers = w->evis = 0;
		w->forwards = true;
	}
	return !i;
}

/*
 * From the rest of each wish to each other one, any part of whose messages
 * arrives, and then to each third one. Of the messages still to be sent only
 * those that close go on. Any of them can be refused.
 */
static bool every_two_changes(void)
{
	/* where a third wish leads from a set of rows is looked at once */
	static uint8_t rested[WISHES][1u << ROWS];
	struct world first, second, third;

	memset(rested, 0, sizeof(rested));

	/* steps that have no divisor in common with the number of wishes */
	for (unsigned int a = 0; wish_make(&first, a); a += STRIDE > 1 ? 7 : 1) {
		struct pass pass = {};

		for (int n = 0; n < 8; n++) {
			pass_make(&pass, &first);
			arrive(&first.k, pass.put, pass.del);
		}
		if (pass.put || pass.del)
			return broken(&first, &pass, "does not come to rest");
		for (unsigned int b = 0; wish_make(&second, b); b += STRIDE > 1 ? 7 : 1) {
			uint32_t all, part;

			second.k = first.k;
			pass_make(&pass, &second);
			all = part = pass.put | pass.del;
			do {
				struct kernel k = second.k;
				uint32_t rest = all & ~part, dels = opening_dels(&pass, &second);

				arrive(&k, pass.put & part, pass.del & part);
				for (unsigned int c = 0; wish_make(&third, c);
				     c += STRIDE > 1 ? 5 : 1) {
					uint32_t shut, open, before, now;

					/* the bridge's setting does not change in here */
					if (third.untagged != second.untagged)
						continue;
					third.k = k;
					wished(&third, &shut, &open);
					before = passing(&third.k, third.untagged);
					if (fault != FAULT_REST_IS_SENT)
						rest &= ~(dels | (pass.put & ACCEPTS));
					arrive(&third.k, pass.put & rest, pass.del & rest);
					now = passing(&third.k, third.untagged);
					if (shut & ~before & now)
						return broken(&third, &pass, "the rest opens");
					if (rested[c][third.k.rows])
						continue;
					rested[c][third.k.rows] = 1;
					if (!comes_to_rest(third))
						return false;
				}
				part = (part - 1) & all;
			} while (part != all);
		}
	}
	return true;
}

/* What holds, and what a planted fault breaks. */
static const struct {
	const char *name;
	enum fault planted;
	bool (*test)(void);
} checks[] = {
	{ "rows: what closes lets no frame pass", FAULT_NONE, closing_closes },
	{ "rows: closed, every state", FAULT_NONE, closed_every_state },
	{ "rows: all-active, every state", FAULT_NONE, all_active_every_state },
	{ "rows: no segment, every state", FAULT_NONE, no_segment_every_state },
	{ "rows: a row somebody has changed", FAULT_NONE, changed_row },
	{ "rows: a filter of somebody else", FAULT_NONE, foreign_filter },
	{ "rows: a hook that cannot be read", FAULT_NONE, unread_hook },
	{ "rows: the forwarder's drop goes, whatever stays in the way of a peer's", FAULT_NONE,
	  forwarder_with_lasting },
	{ "rows: what leaves untagged beside a closed VLAN, and what keeps it dark", FAULT_NONE,
	  untagged_beside_closed },
	{ "rows: every two changes, any part of the messages", FAULT_NONE, every_two_changes },
	{ "fault: an accept does not ask", FAULT_ACCEPT_AT_ONCE, all_active_every_state },
	{ "fault: a delete does not ask", FAULT_DELETE_AT_ONCE, closed_every_state },
	{ "fault: a peer's marker alone does not count", FAULT_PEER_MARKER_ALONE,
	  closed_every_state },
	{ "fault: a doubt about the port is not told", FAULT_DOUBT_HIDDEN, closed_every_state },
	{ "fault: a question that failed leaves the native VLAN open", FAULT_FAILED_AS_ASKED,
	  closed_every_state },
	{ "fault: a VLAN without an EVI is forgotten", FAULT_NO_EVI_FORGOTTEN, closed_every_state },
	{ "fault: what opens is sent behind a change", FAULT_REST_IS_SENT, every_two_changes },
	{ "fault: \"closed\" while the accept is on its way", FAULT_CLOSED_TOO_EARLY,
	  closed_every_state },
	{ "fault: \"open\" before it was seen", FAULT_OPEN_TOO_EARLY, closed_every_state },
	{ "fault: the last trace of a closed port goes", FAULT_TRACE_GOES, no_segment_every_state },
	{ "fault: an index to come is none", FAULT_INDEX_NEVER, all_active_every_state },
	{ "fault: a changed row counts as right", FAULT_CHANGED_IS_RIGHT, changed_row },
	{ "fault: a changed row is not told", FAULT_CHANGED_IS_NONE, changed_row },
	{ "fault: a filter of somebody else is not told", FAULT_OTHERS_HIDDEN, foreign_filter },
	{ "fault: a hook that cannot be read is written", FAULT_UNREAD_IS_WRITTEN, unread_hook },
	{ "fault: what this run has written waits for the start", FAULT_ALL_IS_LEFT,
	  all_active_every_state },
	{ "fault: the filters for a peer are on their way, and nobody waits",
	  FAULT_PEERS_NEVER_HOLD, all_active_every_state },
	{ "fault: a closed port opens for a peer that nothing will filter",
	  FAULT_WITHOUT_FORGOTTEN, all_active_every_state },
};

static bool check_right(unsigned int i)
{
	fault = checks[i].planted;
	return checks[i].test() == (fault == FAULT_NONE);
}

int main(int argc, char **argv)
{
	bool right[array_size(checks)];

	walk_all();
	/* two minutes one behind the other */
	each_in_a_child(array_size(checks), 4, check_right, right);
	for (unsigned int i = 0; i < array_size(checks); i++)
		check(checks[i].name, right[i]);
	return failed;
}
