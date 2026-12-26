// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What a row on a VXLAN device says, and when to look for leftovers, without
 * I/O. See zebra_evpn_fdb_look.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/darr.h"
#include "lib/memory.h"

#include "zebra/zebra_evpn_fdb_look.h"

/* ---- what is heard ---- */

enum zfdb_heard_ring zfdb_heard(const struct zfdb_heard *heard)
{
	/* an echo */
	if (heard->row == ZFDB_HEARD_AS_SENT)
		return ZFDB_HEARD_NOTHING;

	switch (heard->sent) {
	case ZFDB_HEARD_SENT_NET:
		return ZFDB_HEARD_KEY;
	case ZFDB_HEARD_SENT_ACCESS:
		/* a key has one row: another one has taken its place */
		return heard->row == ZFDB_HEARD_NO_ROW ? ZFDB_HEARD_NOTHING : ZFDB_HEARD_KEY;
	case ZFDB_HEARD_SENT_NO_ROW:
		return heard->row == ZFDB_HEARD_MARKED ? ZFDB_HEARD_KEY : ZFDB_HEARD_NOTHING;
	case ZFDB_HEARD_SENT_BY_NOBODY:
		break;
	}

	/* until the start is over bgpd may still name what an earlier zebra left */
	if (heard->row != ZFDB_HEARD_MARKED || !heard->of_evpn ||
	    (!heard->known && !heard->started))
		return ZFDB_HEARD_NOTHING;
	return ZFDB_HEARD_BOTH_KEYS;
}

enum zfdb_heard_sent zfdb_heard_dev_sent(const struct zfdb_dev_wish *sent)
{
	if (!sent)
		return ZFDB_HEARD_SENT_BY_NOBODY;
	return sent->to == ZFDB_DEV_TO_NONE ? ZFDB_HEARD_SENT_NO_ROW : ZFDB_HEARD_SENT_NET;
}

enum zfdb_heard_row zfdb_heard_dev_row(const struct zfdb_dev_row *row,
				       const struct zfdb_dev_wish *sent)
{
	if (!row)
		return ZFDB_HEARD_NO_ROW;
	if (sent && zfdb_dev_row_as_wished(row, sent))
		return ZFDB_HEARD_AS_SENT;
	return zfdb_dev_row_marked(row) ? ZFDB_HEARD_MARKED : ZFDB_HEARD_UNMARKED;
}

enum zfdb_heard_sent zfdb_heard_br_sent(const struct zfdb_br_obj *obj)
{
	if (!obj)
		return ZFDB_HEARD_SENT_BY_NOBODY;
	/* it takes the place of the row beneath */
	if (obj->told.what == ZFDB_BR_OWN)
		return ZFDB_HEARD_SENT_NO_ROW;
	switch (obj->sent.want) {
	case ZFDB_BR_NET:
		return ZFDB_HEARD_SENT_NET;
	case ZFDB_BR_ACCESS:
		return ZFDB_HEARD_SENT_ACCESS;
	/* a host's row is the kernel's, zebra only puts it back */
	case ZFDB_BR_HOST:
	case ZFDB_BR_NONE:
	case ZFDB_BR_RELEASE:
	case ZFDB_BR_OWN:
		break;
	}
	return ZFDB_HEARD_SENT_NO_ROW;
}

enum zfdb_heard_row zfdb_heard_br_row(const struct zfdb_br_row *row, const struct zfdb_br_obj *obj)
{
	enum zfdb_heard_sent sent;

	if (!row)
		return ZFDB_HEARD_NO_ROW;
	sent = zfdb_heard_br_sent(obj);
	if ((sent == ZFDB_HEARD_SENT_NET || sent == ZFDB_HEARD_SENT_ACCESS) &&
	    zfdb_br_row_as_wished(row, &obj->sent))
		return ZFDB_HEARD_AS_SENT;
	return row->extern_learn || row->sticky ? ZFDB_HEARD_MARKED : ZFDB_HEARD_UNMARKED;
}

/* ---- the look ---- */

static enum zfdb_look_do look_read(struct zfdb_look *look)
{
	look->state = ZFDB_LOOK_READING;
	look->found = false;
	look->asked = false;
	return ZFDB_LOOK_DO_READ;
}

static enum zfdb_look_do look_pause(struct zfdb_look *look)
{
	look->state = ZFDB_LOOK_PAUSE;
	look->pause = look->pause ? MIN(look->pause * 2, ZFDB_LOOK_PAUSE_MAX) : ZFDB_LOOK_PAUSE_MIN;
	return ZFDB_LOOK_DO_PAUSE;
}

static enum zfdb_look_do look_over(struct zfdb_look *look)
{
	look->state = ZFDB_LOOK_OVER;
	look->pause = 0;
	return ZFDB_LOOK_DO_NOTHING;
}

/* A read ended. What was asked for while it was out it may have passed already */
static enum zfdb_look_do look_read_ends(struct zfdb_look *look, bool whole)
{
	if (look->asked)
		look->reads = 0;
	else if (whole)
		look->reads++;
	if (whole && look->reads >= (look->found ? ZFDB_LOOK_READS_MAX : ZFDB_LOOK_READS_MIN))
		return look_over(look);
	return look_pause(look);
}

enum zfdb_look_do zfdb_look_step(struct zfdb_look *look, enum zfdb_look_event event)
{
	if (event == ZFDB_LOOK_EV_STOP)
		return look_over(look);

	switch (look->state) {
	case ZFDB_LOOK_START:
		/* who asks has the look at the end of the start */
		if (event == ZFDB_LOOK_EV_STARTED)
			return look_read(look);
		break;
	case ZFDB_LOOK_READING:
		if (event == ZFDB_LOOK_EV_ASKED)
			look->asked = true;
		else if (event == ZFDB_LOOK_EV_FOUND)
			look->found = true;
		else if (event == ZFDB_LOOK_EV_READ || event == ZFDB_LOOK_EV_READ_FAILED)
			return look_read_ends(look, event == ZFDB_LOOK_EV_READ);
		break;
	case ZFDB_LOOK_PAUSE:
		if (event == ZFDB_LOOK_EV_ASKED)
			look->reads = 0;
		else if (event == ZFDB_LOOK_EV_PAUSE_ENDS)
			return look_read(look);
		break;
	case ZFDB_LOOK_OVER:
		if (event != ZFDB_LOOK_EV_ASKED)
			break;
		look->reads = 0;
		return look_pause(look);
	}
	return ZFDB_LOOK_DO_NOTHING;
}

const char *zfdb_look_state_name(enum zfdb_look_state state)
{
	switch (state) {
	case ZFDB_LOOK_START:
		return "waits";
	case ZFDB_LOOK_READING:
		return "reads";
	case ZFDB_LOOK_PAUSE:
		return "pauses";
	case ZFDB_LOOK_OVER:
		return "over";
	}
	return "unknown";
}

/* ---- the places that were left ---- */

static int place_cmp(const struct zfdb_place_key *a, const struct zfdb_place_key *b)
{
	return numcmp(a->ifindex, b->ifindex) ?: numcmp(a->incarnation, b->incarnation)
		       ?: numcmp(a->vni, b->vni)
		       ?: numcmp(a->vlan, b->vlan);
}

/* Where the place is, or belongs */
static unsigned int left_at(const struct zfdb_left *left, const struct zfdb_place_key *place)
{
	unsigned int low = 0, high = darr_len(left->places);

	while (low < high) {
		unsigned int mid = (low + high) / 2;

		if (place_cmp(&left->places[mid], place) < 0)
			low = mid + 1;
		else
			high = mid;
	}
	return low;
}

bool zfdb_left_has(const struct zfdb_left *left, const struct zfdb_place_key *place)
{
	unsigned int at = left_at(left, place);

	return at < darr_len(left->places) && !place_cmp(&left->places[at], place);
}

void zfdb_left_note(struct zfdb_left *left, struct zfdb_look *look,
		    const struct zfdb_place_key *place)
{
	if (look->state == ZFDB_LOOK_OVER || !place->incarnation || zfdb_left_has(left, place))
		return;
	*darr_insert(left->places, left_at(left, place)) = *place;
	/* it goes on already, so there is nothing to do for the caller */
	(void)zfdb_look_step(look, ZFDB_LOOK_EV_ASKED);
}

void zfdb_left_follow(struct zfdb_left *left, const struct zfdb_look *look)
{
	if (look->state == ZFDB_LOOK_OVER)
		darr_free(left->places);
}
