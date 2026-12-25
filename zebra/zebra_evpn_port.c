// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The VLANs of a VXLAN port as zebra has last seen them, without I/O.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/if_bridge.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>

#include "lib/memory.h"

#include "zebra/rib.h"
#include "zebra/zebra_evpn_mh_dp_fsm.h"
#include "zebra/zebra_evpn_pace.h"
#include "zebra/zebra_evpn_port.h"

DEFINE_MTYPE_STATIC(ZEBRA, ZEVPN_PORT_ROWS, "EVPN VXLAN port VLAN rows");
DEFINE_MTYPE_STATIC(ZEBRA, ZEVPN_PORT_VNIS, "EVPN VXLAN port VNI rows");

#define VLAN_FIRST 1
#define VLAN_LAST  4094

/*
 * The decoder
 */

/* Attributes one behind the other, up to the last byte */
struct attr_walk {
	const uint8_t *at;
	size_t left;
	enum zevpn_port_bad bad;
};

struct attr {
	unsigned int type;
	const uint8_t *value;
	size_t len;
};

static bool next_attr(struct attr_walk *w, struct attr *a)
{
	struct rtattr rta;
	size_t step;

	if (w->bad || w->left == 0)
		return false;
	if (w->left < sizeof(rta)) {
		w->bad = ZEVPN_PORT_BAD_ATTRIBUTES;
		return false;
	}
	memcpy(&rta, w->at, sizeof(rta));
	if (rta.rta_len < sizeof(rta) || rta.rta_len > w->left) {
		w->bad = ZEVPN_PORT_BAD_ATTRIBUTES;
		return false;
	}
	a->type = rta.rta_type & NLA_TYPE_MASK;
	a->value = w->at + RTA_LENGTH(0);
	a->len = rta.rta_len - RTA_LENGTH(0);
	/* the last one need not be padded */
	step = RTA_ALIGN(rta.rta_len);
	if (step > w->left)
		step = w->left;
	w->at += step;
	w->left -= step;
	return true;
}

/* The value of an attribute that may be there once and has size bytes */
static enum zevpn_port_bad take_value(const struct attr *a, bool *have, void *value, size_t size)
{
	if (*have)
		return ZEVPN_PORT_BAD_TWICE;
	if (a->len < size)
		return ZEVPN_PORT_BAD_SHORT;
	*have = true;
	memcpy(value, a->value, size);
	return ZEVPN_PORT_BAD_NONE;
}

struct entry {
	bool have_info;
	struct bridge_vlan_info info;
	bool have_end;
	uint16_t end;
	bool have_state;
	uint8_t state;
	bool have_tunnel;
	bool have_tunnel_id;
	uint32_t tunnel_id;
};

static enum zevpn_port_bad read_tunnel(const struct attr *nest, struct entry *e)
{
	struct attr_walk w = { .at = nest->value, .left = nest->len };
	struct attr a;

	if (e->have_tunnel)
		return ZEVPN_PORT_BAD_TWICE;
	e->have_tunnel = true;
	while (!w.bad && next_attr(&w, &a)) {
		if (a.type == BRIDGE_VLANDB_TINFO_ID)
			w.bad = take_value(&a, &e->have_tunnel_id, &e->tunnel_id,
					   sizeof(e->tunnel_id));
	}
	if (!w.bad && !e->have_tunnel_id)
		w.bad = ZEVPN_PORT_BAD_TUNNEL;
	return w.bad;
}

static enum zevpn_port_bad read_entry(const struct attr *nest, struct entry *e)
{
	struct attr_walk w = { .at = nest->value, .left = nest->len };
	struct attr a;

	memset(e, 0, sizeof(*e));
	while (!w.bad && next_attr(&w, &a)) {
		switch (a.type) {
		case BRIDGE_VLANDB_ENTRY_INFO:
			w.bad = take_value(&a, &e->have_info, &e->info, sizeof(e->info));
			break;
		case BRIDGE_VLANDB_ENTRY_RANGE:
			w.bad = take_value(&a, &e->have_end, &e->end, sizeof(e->end));
			break;
		case BRIDGE_VLANDB_ENTRY_STATE:
			w.bad = take_value(&a, &e->have_state, &e->state, sizeof(e->state));
			break;
		case BRIDGE_VLANDB_ENTRY_TUNNEL_INFO:
			w.bad = read_tunnel(&a, e);
			break;
		default:
			break;
		}
	}
	return w.bad;
}

static enum zevpn_vlan_state state_of(const struct entry *e)
{
	if (!e->have_state)
		return ZEVPN_VLAN_UNKNOWN;
	switch (e->state) {
	case BR_STATE_FORWARDING:
		return ZEVPN_VLAN_FORWARDING;
	case BR_STATE_BLOCKING:
		return ZEVPN_VLAN_BLOCKING;
	default:
		return ZEVPN_VLAN_OTHER;
	}
}

static enum zevpn_port_bad row_of(const struct entry *e, struct zevpn_port_row *row)
{
	if (!e->have_info || e->info.vid < VLAN_FIRST || e->info.vid > VLAN_LAST)
		return ZEVPN_PORT_BAD_VLAN;
	row->vlan = e->info.vid;
	row->end = e->info.vid;
	if (e->have_end) {
		if (e->end <= e->info.vid || e->end > VLAN_LAST)
			return ZEVPN_PORT_BAD_RANGE;
		if (e->info.flags & BRIDGE_VLAN_INFO_PVID)
			return ZEVPN_PORT_BAD_RANGE;
		row->end = e->end;
	}
	row->vni = 0;
	if (e->have_tunnel) {
		uint32_t more = row->end - row->vlan;

		if (e->tunnel_id < 1 || e->tunnel_id > VNI_MAX || more > VNI_MAX - e->tunnel_id)
			return ZEVPN_PORT_BAD_VNI;
		row->vni = e->tunnel_id;
	}
	row->state = state_of(e);
	row->untagged = CHECK_FLAG(e->info.flags, BRIDGE_VLAN_INFO_UNTAGGED);
	return ZEVPN_PORT_BAD_NONE;
}

/* The row goes on where the last one ends, and says the same */
static bool row_joins(const struct zevpn_port_row *last, const struct zevpn_port_row *row)
{
	if (row->vlan != last->end + 1 || row->state != last->state ||
	    row->untagged != last->untagged)
		return false;
	if (!row->vni || !last->vni)
		return row->vni == last->vni;
	return row->vni == last->vni + (last->end - last->vlan) + 1;
}

static enum zevpn_port_bad add_row(struct zevpn_port_facts *f, uint32_t *room,
				   const struct zevpn_port_row *row)
{
	struct zevpn_port_row *last = f->count ? &f->rows[f->count - 1] : NULL;

	if (last && row->vlan <= last->end)
		return ZEVPN_PORT_BAD_ORDER;
	if (last && row_joins(last, row)) {
		last->end = row->end;
		return ZEVPN_PORT_BAD_NONE;
	}
	if (f->count == *room) {
		*room = *room ? *room * 2 : 4;
		f->rows = XREALLOC(MTYPE_ZEVPN_PORT_ROWS, f->rows, *room * sizeof(*f->rows));
	}
	f->rows[f->count++] = *row;
	return ZEVPN_PORT_BAD_NONE;
}

static enum zevpn_port_bad read_message(ifindex_t ifindex, const uint8_t *body, size_t len,
					struct zevpn_port_facts *f, uint32_t *room)
{
	const size_t head = NLMSG_ALIGN(sizeof(struct br_vlan_msg));
	struct br_vlan_msg bvm;
	struct attr_walk w;
	struct attr a;

	if (len < head)
		return ZEVPN_PORT_BAD_MESSAGE;
	memcpy(&bvm, body, sizeof(bvm));
	if (bvm.family != AF_BRIDGE || bvm.ifindex != (uint32_t)ifindex)
		return ZEVPN_PORT_BAD_MESSAGE;

	w = (struct attr_walk){ .at = body + head, .left = len - head };
	while (!w.bad && next_attr(&w, &a)) {
		struct zevpn_port_row row = {};
		struct entry e;

		if (a.type != BRIDGE_VLANDB_ENTRY)
			continue;
		w.bad = read_entry(&a, &e);
		if (!w.bad)
			w.bad = row_of(&e, &row);
		if (w.bad)
			break;
		if (e.info.flags & BRIDGE_VLAN_INFO_PVID) {
			if (f->pvid)
				return ZEVPN_PORT_BAD_PVID;
			f->pvid = row.vlan;
		}
		w.bad = add_row(f, room, &row);
	}
	return w.bad;
}

static int vni_row_cmp(const void *a, const void *b)
{
	const struct zevpn_port_vni_row *x = a, *y = b;

	return numcmp(x->vni, y->vni);
}

static vni_t last_vni(const struct zevpn_port_row *row)
{
	return row->vni + (row->end - row->vlan);
}

static enum zevpn_port_bad sort_vnis(struct zevpn_port_facts *f)
{
	for (uint32_t i = 0; i < f->count; i++)
		if (f->rows[i].vni)
			f->vni_count++;
	if (!f->vni_count)
		return ZEVPN_PORT_BAD_NONE;
	f->vnis = XCALLOC(MTYPE_ZEVPN_PORT_VNIS, f->vni_count * sizeof(*f->vnis));
	for (uint32_t i = 0, n = 0; i < f->count; i++)
		if (f->rows[i].vni)
			f->vnis[n++] = (struct zevpn_port_vni_row){ f->rows[i].vni, i };
	qsort(f->vnis, f->vni_count, sizeof(*f->vnis), vni_row_cmp);
	for (uint32_t n = 1; n < f->vni_count; n++)
		if (f->vnis[n].vni <= last_vni(&f->rows[f->vnis[n - 1].row]))
			return ZEVPN_PORT_BAD_VNI_TWICE;
	return ZEVPN_PORT_BAD_NONE;
}

static enum zevpn_port_bad read_messages(ifindex_t ifindex, const uint8_t *at, size_t left,
					 struct zevpn_port_facts *f, uint32_t *room)
{
	if (left == 0)
		return ZEVPN_PORT_BAD_NO_MESSAGE;
	while (left > 0) {
		enum zevpn_port_bad bad;
		struct nlmsghdr h;
		size_t step;

		if (left < NLMSG_HDRLEN)
			return ZEVPN_PORT_BAD_MESSAGE;
		memcpy(&h, at, sizeof(h));
		if (h.nlmsg_len < NLMSG_HDRLEN || h.nlmsg_len > left || h.nlmsg_type != RTM_NEWVLAN)
			return ZEVPN_PORT_BAD_MESSAGE;
		bad = read_message(ifindex, at + NLMSG_HDRLEN, h.nlmsg_len - NLMSG_HDRLEN, f, room);
		if (bad)
			return bad;
		step = MIN((size_t)NLMSG_ALIGN(h.nlmsg_len), left);
		at += step;
		left -= step;
	}
	return sort_vnis(f);
}

enum zevpn_port_bad zevpn_port_read(ifindex_t ifindex, const void *msgs, size_t len,
				    struct zevpn_port_facts *facts)
{
	enum zevpn_port_bad bad;
	uint32_t room = 0;

	memset(facts, 0, sizeof(*facts));
	bad = read_messages(ifindex, msgs, len, facts, &room);
	if (bad)
		zevpn_port_facts_free(facts);
	return bad;
}

void zevpn_port_facts_free(struct zevpn_port_facts *facts)
{
	XFREE(MTYPE_ZEVPN_PORT_ROWS, facts->rows);
	XFREE(MTYPE_ZEVPN_PORT_VNIS, facts->vnis);
	memset(facts, 0, sizeof(*facts));
}

bool zevpn_port_facts_same(const struct zevpn_port_facts *a, const struct zevpn_port_facts *b)
{
	if (a->pvid != b->pvid || a->count != b->count)
		return false;
	for (uint32_t i = 0; i < a->count; i++) {
		const struct zevpn_port_row *x = &a->rows[i], *y = &b->rows[i];

		if (x->vlan != y->vlan || x->end != y->end || x->vni != y->vni ||
		    x->state != y->state || x->untagged != y->untagged)
			return false;
	}
	return true;
}

const struct zevpn_port_row *zevpn_port_find_vlan(const struct zevpn_port_facts *facts,
						  vlanid_t vlan)
{
	uint32_t low = 0, high = facts->count;

	while (low < high) {
		uint32_t mid = low + (high - low) / 2;
		const struct zevpn_port_row *row = &facts->rows[mid];

		if (vlan < row->vlan)
			high = mid;
		else if (vlan > row->end)
			low = mid + 1;
		else
			return row;
	}
	return NULL;
}

bool zevpn_port_blocks(const struct zevpn_port_facts *facts, vlanid_t vlan)
{
	const struct zevpn_port_row *row = zevpn_port_find_vlan(facts, vlan);

	return row && row->state != ZEVPN_VLAN_UNKNOWN && row->state != ZEVPN_VLAN_FORWARDING;
}

const struct zevpn_port_row *zevpn_port_find_vni(const struct zevpn_port_facts *facts, vni_t vni,
						 vlanid_t *vlan)
{
	uint32_t low = 0, high = facts->vni_count;

	while (low < high) {
		uint32_t mid = low + (high - low) / 2;
		const struct zevpn_port_row *row = &facts->rows[facts->vnis[mid].row];

		if (vni < row->vni) {
			high = mid;
		} else if (vni > last_vni(row)) {
			low = mid + 1;
		} else {
			*vlan = row->vlan + (vni - row->vni);
			return row;
		}
	}
	return NULL;
}

/*
 * The answer
 */

static struct zevpn_port_verdict verdict_of(const struct zevpn_port_read *r)
{
	struct zevpn_port_verdict v = {};

	if (r->error) {
		v.why = ZEVPN_PORT_WHY_ERROR;
		v.error = r->error;
	} else if (!r->ended) {
		v.why = ZEVPN_PORT_WHY_NO_END;
	} else if (r->bad) {
		v.why = ZEVPN_PORT_WHY_UNREADABLE;
		v.bad = r->bad;
	}
	return v;
}

struct zevpn_port_verdict zevpn_port_pair(const struct zevpn_port_read *first,
					  const struct zevpn_port_read *second)
{
	struct zevpn_port_verdict v = verdict_of(first);

	if (!v.why)
		v = verdict_of(second);
	if (!v.why && !zevpn_port_facts_same(&first->facts, &second->facts))
		v.why = ZEVPN_PORT_WHY_DIFFER;
	return v;
}

/*
 * The part
 */

void zevpn_port_make(struct zevpn_port_part *part, const struct zevpn_port_id *id, int64_t now)
{
	memset(part, 0, sizeof(*part));
	part->id = *id;
	part->due = now;
}

void zevpn_port_end(struct zevpn_port_part *part)
{
	zevpn_port_facts_free(&part->facts);
	memset(part, 0, sizeof(*part));
}

/* A look because of a message: not before the gap is over nor in the past */
static void look_soon(struct zevpn_port_part *part, int64_t now)
{
	int64_t soon = MAX(part->asked_at + ZEVPN_PORT_GAP, now);

	/* a message never moves the look away, a port never asked is due */
	if (part->asked)
		part->due = MIN(part->due, soon);
}

static void bell(struct zevpn_port_part *part, int64_t now)
{
	if (!part->why) {
		part->why = ZEVPN_PORT_WHY_BELL;
		part->doubt_since = now;
	}
	if (part->in_question) {
		/* it may tell of something behind the reads: wait for these */
		if (!part->rang) {
			part->rang = true;
			part->rang_at = now;
		}
		return;
	}
	/* a hold is not cut short */
	if (!part->hold)
		look_soon(part, now);
}

static void taken(struct zevpn_port_part *part, struct zevpn_port_event *event, int64_t sent,
		  int64_t now, struct zevpn_port_out *out)
{
	out->changed = !part->seen || !zevpn_port_facts_same(&part->facts, &event->facts);
	zevpn_port_facts_free(&part->facts);
	part->facts = event->facts;
	memset(&event->facts, 0, sizeof(event->facts));
	part->seen = true;
	part->seen_at = event->began;

	part->bad = ZEVPN_PORT_BAD_NONE;
	part->error = 0;
	part->unreadable = 0;
	part->hold = 0;
	part->asked = true;
	part->asked_at = sent;
	part->due = sent + ZEVPN_PORT_LOOK;
	if (part->rang) {
		part->why = ZEVPN_PORT_WHY_BELL;
		part->doubt_since = part->rang_at;
		look_soon(part, now);
	} else {
		part->why = ZEVPN_PORT_WHY_NONE;
		part->doubt_since = 0;
	}
}

/* The kernel answered, and nothing that can be read */
static bool why_failed(enum zevpn_port_why why)
{
	return why == ZEVPN_PORT_WHY_UNREADABLE || why == ZEVPN_PORT_WHY_ERROR ||
	       why == ZEVPN_PORT_WHY_NO_END;
}

static void not_taken(struct zevpn_port_part *part, const struct zevpn_port_verdict *verdict,
		      int64_t sent, int64_t now, struct zevpn_port_out *out)
{
	if (!part->why)
		part->doubt_since = now;
	/* a question that did not reach the port takes back nothing it has said */
	if (verdict->why != ZEVPN_PORT_WHY_NOT_READ || !why_failed(part->why)) {
		part->why = verdict->why;
		part->error = verdict->error;
	}
	if (verdict->why == ZEVPN_PORT_WHY_UNREADABLE) {
		part->bad = verdict->bad;
		out->tell_unreadable = !part->unreadable;
		if (part->unreadable < UINT32_MAX)
			part->unreadable++;
	}
	/* else the question did not reach the port */
	if (verdict->why != ZEVPN_PORT_WHY_NOT_READ) {
		part->asked = true;
		part->asked_at = sent;
	}
	part->hold = zevpn_pace_hold(part->hold, ZEVPN_PORT_HOLD_MAX);
	part->due = now + part->hold;
}

struct zevpn_port_out zevpn_port_step(struct zevpn_port_part *part, struct zevpn_port_event *event,
				      int64_t sent, int64_t now)
{
	struct zevpn_port_out out = {};

	switch (event->type) {
	case ZEVPN_PORT_EV_BELL:
		bell(part, now);
		return out;
	case ZEVPN_PORT_EV_ASKED:
		part->in_question = true;
		return out;
	case ZEVPN_PORT_EV_TAKEN:
		taken(part, event, sent, now, &out);
		break;
	case ZEVPN_PORT_EV_NOT_TAKEN:
		not_taken(part, &event->verdict, sent, now, &out);
		break;
	case ZEVPN_PORT_EV_NOT_REACHED:
		/* due since when it was */
		break;
	}
	part->in_question = false;
	part->rang = false;
	part->rang_at = 0;
	return out;
}

enum zevpn_rows_doubt zevpn_port_doubt(const struct zevpn_port_part *part)
{
	if (!part)
		return ZEVPN_ROWS_DOUBT_ASKED;
	if (why_failed(part->why))
		return ZEVPN_ROWS_DOUBT_FAILED;
	return part->seen && !part->why ? ZEVPN_ROWS_DOUBT_NONE : ZEVPN_ROWS_DOUBT_ASKED;
}

void zevpn_port_vlans(const struct zevpn_port_part *part, struct zevpn_dp_vlans *vlans)
{
	vlans->port_seen = part && part->seen;
	vlans->doubt = zevpn_port_doubt(part);
	vlans->pvid = 0;
	memset(&vlans->untagged, 0, sizeof(vlans->untagged));
	if (!vlans->port_seen)
		return;
	vlans->pvid = part->facts.pvid;
	for (uint32_t i = 0; i < part->facts.count; i++) {
		const struct zevpn_port_row *row = &part->facts.rows[i];

		for (unsigned int vid = row->vlan; row->untagged && vid <= row->end; vid++)
			zebra_tc_vlans_set(&vlans->untagged, vid);
	}
}

bool zevpn_port_named(const struct zevpn_port_part *part, const struct zevpn_port_id *id)
{
	return part && part->in_question && part->id.ifindex == id->ifindex &&
	       part->id.incarnation == id->incarnation && part->id.attachment == id->attachment;
}

struct zevpn_port_event zevpn_port_result(bool reached, bool any_reached,
					  const struct zevpn_port_verdict *verdict, int64_t began)
{
	struct zevpn_port_event event = {};

	if (!any_reached) {
		event.type = ZEVPN_PORT_EV_NOT_TAKEN;
		event.verdict.why = ZEVPN_PORT_WHY_NOT_READ;
	} else if (!reached) {
		event.type = ZEVPN_PORT_EV_NOT_REACHED;
	} else if (verdict->why) {
		event.type = ZEVPN_PORT_EV_NOT_TAKEN;
		event.verdict = *verdict;
	} else {
		event.type = ZEVPN_PORT_EV_TAKEN;
		event.began = began;
	}
	return event;
}

/*
 * The loop
 */

void zevpn_port_next(const struct zevpn_port_loop *loop,
		     const struct zevpn_port_part *const parts[], unsigned int count, int64_t now,
		     struct zevpn_port_ask *ask)
{
	int64_t first = INT64_MAX;

	ask->count = 0;
	ask->at = INT64_MAX;
	/* the end of the open question is the next event that matters */
	if (loop->stopped || loop->open)
		return;

	for (unsigned int i = 0; i < count; i++)
		first = MIN(first, parts[i]->due);
	if (first == INT64_MAX)
		return;
	if (MAX(first, loop->next) > now) {
		ask->at = MAX(first, loop->next);
		return;
	}

	for (unsigned int i = 0; i < count; i++) {
		unsigned int place;

		if (parts[i]->due > now)
			continue;
		/* behind those that are due as long, so the array breaks a tie */
		for (place = ask->count; place > 0; place--)
			if (parts[ask->which[place - 1]]->due <= parts[i]->due)
				break;
		if (place == ZEVPN_PORT_ASK_MAX)
			continue;
		if (ask->count < ZEVPN_PORT_ASK_MAX)
			ask->count++;
		memmove(&ask->which[place + 1], &ask->which[place],
			(ask->count - 1 - place) * sizeof(ask->which[0]));
		ask->which[place] = i;
	}
}

void zevpn_port_sent(struct zevpn_port_loop *loop, int64_t now)
{
	loop->open = true;
	loop->sent = now;
}

void zevpn_port_back(struct zevpn_port_loop *loop, int64_t read_time, int64_t now)
{
	loop->open = false;
	loop->next = zevpn_pace_next(now - read_time, now, 0);
}

/*
 * The reader
 */

enum zevpn_port_standing zevpn_port_standing(const struct zevpn_port_view *view)
{
	const struct zevpn_dev_attachment *a = &view->device->attachment;

	if (view->refused)
		return ZEVPN_PORT_REFUSED;
	if (a->state == ZEVPN_MASTER_NONE || view->device->slave_type != ZEBRA_IF_SLAVE_BRIDGE)
		return ZEVPN_PORT_NONE;
	if (a->state == ZEVPN_MASTER_UNSEEN)
		return ZEVPN_PORT_WAITING;
	/* before the kind: another device may have the index by now */
	if (a->state == ZEVPN_MASTER_LOST || !view->master ||
	    view->master->incarnation != a->incarnation)
		return ZEVPN_PORT_ENDED;
	if (view->master->kind != ZEBRA_IF_BRIDGE)
		return ZEVPN_PORT_CONTRADICTION;
	return ZEVPN_PORT_CURRENT;
}

/* The VLAN of the port's rows on its bridge */
static void row_vlan(const struct zevpn_port_view *view, struct zevpn_port_vni *answer)
{
	if (answer->standing == ZEVPN_PORT_NONE) {
		answer->row_vlan_fact = ZEVPN_FACT_NONE;
		return;
	}
	if (answer->standing != ZEVPN_PORT_CURRENT)
		return;
	switch (view->master->facts.filtering) {
	case ZEVPN_FILTERING_UNKNOWN:
		return;
	case ZEVPN_FILTERING_OFF:
		answer->row_vlan_fact = ZEVPN_FACT_VALUE;
		return;
	case ZEVPN_FILTERING_ON:
		answer->row_vlan_fact = answer->vlan_fact;
		answer->row_vlan = answer->vlan;
		return;
	}
}

/* The answer needs what was last seen: false if nothing was */
static bool use_seen(const struct zevpn_port_view *view, struct zevpn_port_vni *answer)
{
	const struct zevpn_port_part *part = view->part;

	if (!part || !part->seen)
		return false;
	answer->asked_again = part->why != ZEVPN_PORT_WHY_NONE;
	answer->from_seen = true;
	answer->seen_at = part->seen_at;
	return true;
}

static void vni_of_device(const struct zevpn_port_view *view, vni_t vni,
			  struct zevpn_port_vni *answer)
{
	const struct zevpn_link_facts *facts = &view->device->facts;
	const struct zevpn_port_row *row;

	answer->basis = ZEVPN_PORT_BY_DEVICE;
	if (facts->vni_fact == ZEVPN_FACT_UNKNOWN)
		return;
	if (facts->vni_fact == ZEVPN_FACT_NONE || facts->vni != vni) {
		answer->carries = ZEVPN_PORT_VNI_NO;
		return;
	}
	answer->carries = ZEVPN_PORT_VNI_ONE;
	if (answer->standing == ZEVPN_PORT_NONE) {
		answer->vlan_fact = ZEVPN_FACT_NONE;
	} else if (answer->standing == ZEVPN_PORT_CURRENT && use_seen(view, answer)) {
		row = zevpn_port_find_vlan(&view->part->facts, view->part->facts.pvid);
		answer->vlan_fact = row ? ZEVPN_FACT_VALUE : ZEVPN_FACT_NONE;
		answer->vlan = row ? view->part->facts.pvid : 0;
		answer->state = row ? row->state : ZEVPN_VLAN_UNKNOWN;
	}
	row_vlan(view, answer);
}

static void vni_of_rows(const struct zevpn_port_view *view, vni_t vni,
			struct zevpn_port_vni *answer)
{
	const struct zevpn_port_row *row;

	answer->basis = ZEVPN_PORT_BY_STANDING;
	switch (answer->standing) {
	case ZEVPN_PORT_REFUSED:
	case ZEVPN_PORT_WAITING:
	case ZEVPN_PORT_CONTRADICTION:
		return;
	case ZEVPN_PORT_NONE:
	case ZEVPN_PORT_ENDED:
		answer->carries = ZEVPN_PORT_VNI_NO;
		return;
	case ZEVPN_PORT_CURRENT:
		break;
	}
	answer->basis = ZEVPN_PORT_BY_SEEN;
	if (!use_seen(view, answer))
		return;
	row = zevpn_port_find_vni(&view->part->facts, vni, &answer->vlan);
	if (!row) {
		answer->carries = ZEVPN_PORT_VNI_NO;
		return;
	}
	answer->carries = ZEVPN_PORT_VNI_ONE;
	answer->vlan_fact = ZEVPN_FACT_VALUE;
	answer->state = row->state;
	row_vlan(view, answer);
}

bool zevpn_port_vni(const struct zevpn_port_view *view, vni_t vni, struct zevpn_port_vni *answer)
{
	memset(answer, 0, sizeof(*answer));
	if (vni < 1 || vni > VNI_MAX)
		return false;
	answer->standing = zevpn_port_standing(view);
	if (answer->standing == ZEVPN_PORT_REFUSED) {
		/* the record is older than the device */
		answer->basis = ZEVPN_PORT_BY_STANDING;
		return true;
	}
	switch (view->device->facts.vxlan_mode) {
	case ZEVPN_VXLAN_MODE_UNKNOWN:
		answer->basis = ZEVPN_PORT_BY_DEVICE;
		break;
	case ZEVPN_VXLAN_MODE_PER_VNI:
		vni_of_device(view, vni, answer);
		break;
	case ZEVPN_VXLAN_MODE_SINGLE:
		vni_of_rows(view, vni, answer);
		break;
	}
	return true;
}

/*
 * Names
 */

const char *zevpn_vlan_state_name(enum zevpn_vlan_state state)
{
	switch (state) {
	case ZEVPN_VLAN_UNKNOWN:
		return "unknown";
	case ZEVPN_VLAN_FORWARDING:
		return "forwarding";
	case ZEVPN_VLAN_BLOCKING:
		return "blocking";
	case ZEVPN_VLAN_OTHER:
		return "other";
	}
	return "?";
}

const char *zevpn_port_bad_name(enum zevpn_port_bad bad)
{
	switch (bad) {
	case ZEVPN_PORT_BAD_NONE:
		return "none";
	case ZEVPN_PORT_BAD_NO_MESSAGE:
		return "no message";
	case ZEVPN_PORT_BAD_MESSAGE:
		return "a message that is no answer about the port";
	case ZEVPN_PORT_BAD_ATTRIBUTES:
		return "attributes of a wrong length";
	case ZEVPN_PORT_BAD_SHORT:
		return "an attribute that is too short";
	case ZEVPN_PORT_BAD_TWICE:
		return "an attribute that is there twice";
	case ZEVPN_PORT_BAD_VLAN:
		return "an entry without a VLAN from 1 to 4094";
	case ZEVPN_PORT_BAD_RANGE:
		return "a wrong range of VLANs";
	case ZEVPN_PORT_BAD_ORDER:
		return "VLANs that do not rise";
	case ZEVPN_PORT_BAD_PVID:
		return "two PVIDs";
	case ZEVPN_PORT_BAD_TUNNEL:
		return "a tunnel part without an id";
	case ZEVPN_PORT_BAD_VNI:
		return "a tunnel id outside 1 to 16777215";
	case ZEVPN_PORT_BAD_VNI_TWICE:
		return "a VNI on two VLANs";
	}
	return "?";
}

const char *zevpn_port_why_name(enum zevpn_port_why why)
{
	switch (why) {
	case ZEVPN_PORT_WHY_NONE:
		return "none";
	case ZEVPN_PORT_WHY_BELL:
		return "a message";
	case ZEVPN_PORT_WHY_DIFFER:
		return "two reads that differ";
	case ZEVPN_PORT_WHY_UNREADABLE:
		return "unreadable";
	case ZEVPN_PORT_WHY_ERROR:
		return "an error of the kernel";
	case ZEVPN_PORT_WHY_NO_END:
		return "an answer that is not whole";
	case ZEVPN_PORT_WHY_NOT_READ:
		return "not read";
	}
	return "?";
}

const char *zevpn_port_standing_name(enum zevpn_port_standing standing)
{
	switch (standing) {
	case ZEVPN_PORT_NONE:
		return "none";
	case ZEVPN_PORT_REFUSED:
		return "refused";
	case ZEVPN_PORT_WAITING:
		return "waiting";
	case ZEVPN_PORT_ENDED:
		return "ended";
	case ZEVPN_PORT_CONTRADICTION:
		return "contradiction";
	case ZEVPN_PORT_CURRENT:
		return "current";
	}
	return "?";
}
