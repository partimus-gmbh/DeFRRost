// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The tc filters zebra keeps at the hooks of a clsact.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/darr.h"

#include "zebra/zebra_tc_ident.h"

#define AT_INGRESS (1 << TC_FILTER_PARENT_CLSACT_INGRESS)
#define AT_EGRESS  (1 << TC_FILTER_PARENT_CLSACT_EGRESS)

/*
 * One entry for each row, two for the peer marker's families. A row without a
 * protocol is for TC_PROTOCOL_ALL. With an index or a VLAN ID the handle is
 * first + number * step.
 */
static const struct tc_row {
	enum zebra_tc_row row;
	unsigned int hooks;
	uint32_t chain;
	uint16_t pref;
	uint32_t first;
	uint32_t step;
	enum zebra_tc_kind kind;
	enum ipaddr_type_t family;
	uint16_t protocol;
} rows[] = {
	{ ZEBRA_TC_ROW_MARKER, AT_INGRESS, 0, 17, 0x60000001, 0, ZEBRA_TC_KIND_FLOWER },
	{ ZEBRA_TC_ROW_PEER_MARKER, AT_INGRESS, 0, 18, 0x60010000, 1, ZEBRA_TC_KIND_FLOWER,
	  IPADDR_V4 },
	{ ZEBRA_TC_ROW_PEER_MARKER, AT_INGRESS, 0, 19, 0x60010000, 1, ZEBRA_TC_KIND_FLOWER,
	  IPADDR_V6 },
	{ ZEBRA_TC_ROW_JUMP, AT_EGRESS, 0, 20, 0x60030001, 0, ZEBRA_TC_KIND_FLOWER },
	{ ZEBRA_TC_ROW_JUMP_MISS, AT_EGRESS, 0, 21, 0x60030001, 0, ZEBRA_TC_KIND_FLOWER },
	{ ZEBRA_TC_ROW_BIAS_DROP, AT_EGRESS, ZEBRA_TC_CHAIN_DROP, 20, ZEBRA_TC_MARK_OVERLAY,
	  1u << ZEBRA_TC_MARK_SHIFT, ZEBRA_TC_KIND_FW },
	{ ZEBRA_TC_ROW_OVERLAY_ACCEPT, AT_EGRESS, ZEBRA_TC_CHAIN_DROP, 21, 0x60030001, 1,
	  ZEBRA_TC_KIND_FLOWER, .protocol = ETH_P_8021Q },
	{ ZEBRA_TC_ROW_OVERLAY_TAGGED_DROP, AT_EGRESS, ZEBRA_TC_CHAIN_DROP, 22,
	  ZEBRA_TC_MARK_OVERLAY, 0, ZEBRA_TC_KIND_FW, .protocol = ETH_P_8021Q },
	{ ZEBRA_TC_ROW_NON_DF_DROP, AT_EGRESS, ZEBRA_TC_CHAIN_DROP, 23, ZEBRA_TC_MARK_OVERLAY, 0,
	  ZEBRA_TC_KIND_FW },
	{ ZEBRA_TC_ROW_ACCEPT, AT_INGRESS | AT_EGRESS, 0, 17, 0x60030001, 1, ZEBRA_TC_KIND_FLOWER,
	  .protocol = ETH_P_8021Q },
	{ ZEBRA_TC_ROW_TAGGED_DROP, AT_INGRESS | AT_EGRESS, 0, 18, 0x60030001, 0,
	  ZEBRA_TC_KIND_FLOWER, .protocol = ETH_P_8021Q },
	{ ZEBRA_TC_ROW_ALL_DROP, AT_INGRESS | AT_EGRESS, 0, 19, 0x60030001, 0,
	  ZEBRA_TC_KIND_FLOWER },
	{ ZEBRA_TC_ROW_CLEAR, AT_INGRESS | AT_EGRESS, 0, 22, 0x60040001, 0, ZEBRA_TC_KIND_FLOWER },
	{ ZEBRA_TC_ROW_LACP_OUT_OF_SYNC, AT_EGRESS, 0, 24, 0x60050001, 0, ZEBRA_TC_KIND_FLOWER,
	  .protocol = ZEBRA_TC_PROTOCOL_SLOW },
	{ ZEBRA_TC_ROW_LACP_SHORT_TIMEOUT, AT_INGRESS, 0, 25, 0x60050002, 0, ZEBRA_TC_KIND_FLOWER,
	  .protocol = ZEBRA_TC_PROTOCOL_SLOW },
};

static uint16_t row_protocol(const struct tc_row *r)
{
	return r->protocol ? r->protocol : TC_PROTOCOL_ALL;
}

const char *zebra_tc_row2str(enum zebra_tc_row row)
{
	switch (row) {
	case ZEBRA_TC_ROW_NONE:
		return "none";
	case ZEBRA_TC_ROW_SVC_DROP:
		return "gateway-drop";
	case ZEBRA_TC_ROW_MARKER:
		return "marker";
	case ZEBRA_TC_ROW_PEER_MARKER:
		return "peer-marker";
	case ZEBRA_TC_ROW_JUMP:
		return "jump";
	case ZEBRA_TC_ROW_JUMP_MISS:
		return "jump-miss";
	case ZEBRA_TC_ROW_BIAS_DROP:
		return "bias-drop";
	case ZEBRA_TC_ROW_OVERLAY_ACCEPT:
		return "overlay-accept";
	case ZEBRA_TC_ROW_OVERLAY_TAGGED_DROP:
		return "overlay-tagged-drop";
	case ZEBRA_TC_ROW_NON_DF_DROP:
		return "non-df-drop";
	case ZEBRA_TC_ROW_ACCEPT:
		return "accept";
	case ZEBRA_TC_ROW_TAGGED_DROP:
		return "tagged-drop";
	case ZEBRA_TC_ROW_ALL_DROP:
		return "all-drop";
	case ZEBRA_TC_ROW_CLEAR:
		return "clear";
	case ZEBRA_TC_ROW_LACP_OUT_OF_SYNC:
		return "lacp-out-of-sync";
	case ZEBRA_TC_ROW_LACP_SHORT_TIMEOUT:
		return "lacp-short-timeout";
	}
	return "none";
}

static uint32_t index_mark(uint8_t index)
{
	return ZEBRA_TC_MARK_OVERLAY | (uint32_t)index << ZEBRA_TC_MARK_SHIFT;
}

static bool row_of_vlan(enum zebra_tc_row row)
{
	return row == ZEBRA_TC_ROW_ACCEPT || row == ZEBRA_TC_ROW_OVERLAY_ACCEPT;
}

/* number: the index or the VLAN ID of the row, 0 if it has neither */
static bool own_fill(struct zebra_tc_own *own, const struct tc_row *r, enum tc_filter_parent hook,
		     uint32_t number, const struct ipaddr *vtep)
{
	struct zebra_tc_content *c = &own->content;

	own->key.parent = hook;
	own->key.chain = r->chain;
	own->key.pref = r->pref;
	own->key.protocol = row_protocol(r);
	own->key.handle = r->first + number * r->step;
	own->kind = r->kind;

	switch (r->row) {
	case ZEBRA_TC_ROW_NONE:
	case ZEBRA_TC_ROW_SVC_DROP:
		return false;
	case ZEBRA_TC_ROW_MARKER:
		c->match = ZEBRA_TC_MATCH_ALL;
		c->act = ZEBRA_TC_ACT_MARK;
		c->mark = ZEBRA_TC_MARK_OVERLAY;
		c->mark_mask = ZEBRA_TC_MARK_FIELD;
		break;
	case ZEBRA_TC_ROW_PEER_MARKER:
		c->match = ZEBRA_TC_MATCH_TUNNEL_SRC;
		c->tunnel_src = *vtep;
		c->act = ZEBRA_TC_ACT_MARK;
		c->mark = index_mark(number);
		c->mark_mask = ZEBRA_TC_MARK_FIELD;
		break;
	case ZEBRA_TC_ROW_JUMP:
		c->match = ZEBRA_TC_MATCH_GROUP;
		c->act = ZEBRA_TC_ACT_JUMP;
		c->chain = ZEBRA_TC_CHAIN_DROP;
		break;
	case ZEBRA_TC_ROW_JUMP_MISS:
		c->match = ZEBRA_TC_MATCH_MISS;
		c->act = ZEBRA_TC_ACT_JUMP;
		c->chain = ZEBRA_TC_CHAIN_DROP;
		break;
	case ZEBRA_TC_ROW_BIAS_DROP:
		c->match = ZEBRA_TC_MATCH_MARK;
		c->fw_mask = ZEBRA_TC_MARK_FIELD;
		c->act = ZEBRA_TC_ACT_DROP;
		break;
	case ZEBRA_TC_ROW_OVERLAY_TAGGED_DROP:
	case ZEBRA_TC_ROW_NON_DF_DROP:
		c->match = ZEBRA_TC_MATCH_MARK;
		c->fw_mask = ZEBRA_TC_MARK_OVERLAY;
		c->act = ZEBRA_TC_ACT_DROP;
		break;
	case ZEBRA_TC_ROW_ACCEPT:
	case ZEBRA_TC_ROW_OVERLAY_ACCEPT:
		c->match = ZEBRA_TC_MATCH_VLAN;
		c->vid = number;
		c->act = ZEBRA_TC_ACT_PASS;
		break;
	case ZEBRA_TC_ROW_TAGGED_DROP:
	case ZEBRA_TC_ROW_ALL_DROP:
		c->match = ZEBRA_TC_MATCH_ALL;
		c->act = ZEBRA_TC_ACT_DROP;
		break;
	case ZEBRA_TC_ROW_CLEAR:
		c->match = ZEBRA_TC_MATCH_ALL;
		c->act = ZEBRA_TC_ACT_MARK;
		c->mark_mask = ZEBRA_TC_MARK_FIELD;
		break;
	case ZEBRA_TC_ROW_LACP_OUT_OF_SYNC:
	case ZEBRA_TC_ROW_LACP_SHORT_TIMEOUT:
		c->match = ZEBRA_TC_MATCH_ALL;
		c->act = ZEBRA_TC_ACT_EDIT;
		c->edit_at = ZEBRA_TC_LACP_STATE_AT;
		c->edit = r->row == ZEBRA_TC_ROW_LACP_SHORT_TIMEOUT ? ZEBRA_TC_LACP_SHORT : 0;
		c->edit_mask = r->row == ZEBRA_TC_ROW_LACP_SHORT_TIMEOUT
				       ? ZEBRA_TC_LACP_SHORT
				       : ZEBRA_TC_LACP_SYNC | ZEBRA_TC_LACP_COLLECTS |
						 ZEBRA_TC_LACP_DISTRIBUTES;
		break;
	}
	return true;
}

bool zebra_tc_own_make(struct zebra_tc_own *own, enum zebra_tc_row row, enum tc_filter_parent hook,
		       uint8_t index, const struct ipaddr *vtep)
{
	const struct tc_row *r = NULL;

	memset(own, 0, sizeof(*own));
	for (size_t i = 0; i < array_size(rows) && !r; i++)
		if (rows[i].row == row && CHECK_FLAG(rows[i].hooks, 1u << hook) &&
		    (row != ZEBRA_TC_ROW_PEER_MARKER || (vtep && vtep->ipa_type == rows[i].family)))
			r = &rows[i];
	if (!r || row_of_vlan(row) || (r->step ? !index || index > ZEBRA_TC_INDEX_MAX : index))
		return false;
	return own_fill(own, r, hook, index, vtep);
}

bool zebra_tc_own_make_vlan(struct zebra_tc_own *own, enum zebra_tc_row row,
			    enum tc_filter_parent hook, vlanid_t vid)
{
	memset(own, 0, sizeof(*own));
	/* 4095 is no VLAN ID */
	if (!row_of_vlan(row) || vid >= VLANID_MAX)
		return false;
	for (size_t i = 0; i < array_size(rows); i++)
		if (rows[i].row == row && CHECK_FLAG(rows[i].hooks, 1u << hook))
			return own_fill(own, &rows[i], hook, vid, NULL);
	return false;
}

/* Whether handle is one of the row's, and the index or the VLAN ID it names. */
static bool row_number(const struct tc_row *r, uint32_t handle, uint32_t *number)
{
	uint32_t at = handle - r->first;

	*number = r->step ? at / r->step : 0;
	if (row_of_vlan(r->row))
		return at < VLANID_MAX;
	if (!r->step)
		return !at;
	return !(at % r->step) && *number && *number <= ZEBRA_TC_INDEX_MAX;
}

struct zebra_tc_row_id zebra_tc_row_of(const struct zebra_tc_key *key, enum zebra_tc_kind kind,
				       bool one_hook, enum tc_filter_parent *hook)
{
	struct zebra_tc_row_id id = {};
	bool ingress = one_hook || key->parent == TC_FILTER_PARENT_CLSACT_INGRESS;

	*hook = key->parent;
	if (ingress && key->protocol == TC_PROTOCOL_ALL && !key->chain &&
	    key->pref == ZEBRA_TC_SVC_PREF && kind == ZEBRA_TC_KIND_FLOWER &&
	    key->handle >= ZEBRA_TC_SVC_HANDLE_MIN && key->handle <= ZEBRA_TC_SVC_HANDLE_MAX) {
		*hook = TC_FILTER_PARENT_CLSACT_INGRESS;
		id.row = ZEBRA_TC_ROW_SVC_DROP;
		return id;
	}

	for (size_t i = 0; i < array_size(rows); i++) {
		const struct tc_row *r = &rows[i];
		uint32_t number;

		if ((!one_hook && !CHECK_FLAG(r->hooks, 1u << key->parent)) ||
		    key->chain != r->chain || key->pref != r->pref || kind != r->kind ||
		    key->protocol != row_protocol(r) || !row_number(r, key->handle, &number))
			continue;
		id.row = r->row;
		if (row_of_vlan(r->row))
			id.vid = number;
		else
			id.index = number;
		if (one_hook)
			*hook = CHECK_FLAG(r->hooks, AT_INGRESS) ? TC_FILTER_PARENT_CLSACT_INGRESS
								 : TC_FILTER_PARENT_CLSACT_EGRESS;
		break;
	}
	return id;
}

enum zebra_tc_marks zebra_tc_marks_of(uint32_t mask)
{
	if (!(mask & ZEBRA_TC_MARK_FIELD))
		return ZEBRA_TC_MARKS_NOT;
	return (mask & ZEBRA_TC_MARK_FIELD) == ZEBRA_TC_MARK_FIELD ? ZEBRA_TC_MARKS_BYTE
								   : ZEBRA_TC_MARKS_UNREADABLE;
}

static enum zebra_tc_fit fit_known(const struct zebra_tc_seen *seen)
{
	return seen->unknown ? ZEBRA_TC_FIT_AS_KNOWN : ZEBRA_TC_FIT_RIGHT;
}

enum zebra_tc_fit zebra_tc_fits(const struct zebra_tc_own *own, const struct zebra_tc_seen *seen)
{
	const struct zebra_tc_content *w = &own->content, *s = &seen->content;

	if (own->key.parent != seen->key.parent || own->key.chain != seen->key.chain ||
	    own->key.pref != seen->key.pref || own->key.protocol != seen->key.protocol ||
	    own->key.handle != seen->key.handle || own->kind != seen->kind)
		return ZEBRA_TC_FIT_OTHER;
	if (s->match == ZEBRA_TC_MATCH_OTHER || s->act == ZEBRA_TC_ACT_OTHER ||
	    w->match != s->match || w->act != s->act)
		return ZEBRA_TC_FIT_OTHER;
	if (!ipaddr_is_same(&w->tunnel_src, &s->tunnel_src) || w->vid != s->vid ||
	    memcmp(&w->mac, &s->mac, sizeof(w->mac)) || w->fw_mask != s->fw_mask)
		return ZEBRA_TC_FIT_OTHER;
	if (w->chain != s->chain || w->mark != s->mark || w->mark_mask != s->mark_mask ||
	    w->edit_at != s->edit_at || w->edit != s->edit || w->edit_mask != s->edit_mask)
		return ZEBRA_TC_FIT_OTHER;
	return fit_known(seen);
}

enum zebra_tc_fit zebra_tc_svc_fits(const struct zebra_tc_seen *seen)
{
	if (seen->id.row != ZEBRA_TC_ROW_SVC_DROP || seen->content.match != ZEBRA_TC_MATCH_MAC ||
	    seen->content.act != ZEBRA_TC_ACT_DROP || is_zero_mac(&seen->content.mac) ||
	    CHECK_FLAG(seen->content.mac.octet[0], 1))
		return ZEBRA_TC_FIT_OTHER;
	return fit_known(seen);
}

bool zebra_tc_mh_reserved(const struct tc_filter *f, bool delete)
{
	bool pref = f->priority >= ZEBRA_TC_MH_PREF_MIN && f->priority <= ZEBRA_TC_MH_PREF_MAX;
	bool handle = f->handle >= ZEBRA_TC_MH_HANDLE_MIN && f->handle <= ZEBRA_TC_MH_HANDLE_MAX;

	if (f->parent != TC_FILTER_PARENT_CLSACT_INGRESS)
		return false;
	if (!delete)
		return pref || handle;
	return (pref || !f->priority) && (handle || !f->handle) &&
	       (f->protocol == TC_PROTOCOL_ALL || f->protocol == ETH_P_8021Q ||
		f->protocol == ZEBRA_TC_PROTOCOL_SLOW || !f->protocol);
}

bool zebra_tc_look_same_place(const struct zebra_tc_look *a, const struct zebra_tc_look *b)
{
	return a->place == b->place && a->shared_ingress == b->shared_ingress &&
	       a->shared_egress == b->shared_egress;
}

/* A VLAN that is told twice with two contents has another one. */
static void look_add_vlan(struct zebra_tc_look *look, const struct zebra_tc_seen *seen)
{
	enum zebra_tc_vlan_place place = seen->id.row == ZEBRA_TC_ROW_OVERLAY_ACCEPT
						 ? ZEBRA_TC_VLANS_CHAIN
					 : seen->key.parent == TC_FILTER_PARENT_CLSACT_INGRESS
						 ? ZEBRA_TC_VLANS_IN
						 : ZEBRA_TC_VLANS_OUT;
	uint64_t bit = UINT64_C(1) << (seen->id.vid % 64);
	unsigned int word = seen->id.vid / 64;
	struct zebra_tc_vlan_rows *at;
	struct zebra_tc_own own;
	enum zebra_tc_fit fit;

	if (!look->vlans)
		darr_append_nz(look->vlans, ZEBRA_TC_VLANS_PLACES);
	at = &look->vlans[place];
	zebra_tc_own_make_vlan(&own, seen->id.row, seen->key.parent, seen->id.vid);
	fit = zebra_tc_fits(&own, seen);
	if (fit == ZEBRA_TC_FIT_OTHER)
		at->other.w[word] |= bit;
	else
		at->right.w[word] |= bit;
	at->right.w[word] &= ~at->other.w[word];
	at->unknown |= fit == ZEBRA_TC_FIT_AS_KNOWN;
}

void zebra_tc_look_add(struct zebra_tc_look *look, struct zebra_tc_seen *seen)
{
	enum tc_filter_parent hook;

	seen->id = zebra_tc_row_of(&seen->key, seen->kind, look->place == ZEBRA_TC_PLACE_INGRESS,
				   &hook);
	if (seen->id.row != ZEBRA_TC_ROW_NONE) {
		seen->key.parent = hook;
		if (row_of_vlan(seen->id.row))
			look_add_vlan(look, seen);
		else
			*darr_append(look->own) = *seen;
		return;
	}
	if (look->others_count < ZEBRA_TC_LOOK_OTHERS)
		look->others[look->others_count] = *seen;
	else if (seen->marks != ZEBRA_TC_MARKS_NOT)
		look->others_marking++;
	look->others_count++;
}

void zebra_tc_look_fini(struct zebra_tc_look *look)
{
	darr_free(look->own);
	darr_free(look->vlans);
}

bool zebra_tc_vlans_next(const struct zebra_tc_vlans_write write[], unsigned int *next,
			 struct zebra_tc_vlans_row *row)
{
	/* the deletes of each place, then the puts of each */
	const unsigned int ids = ZEBRA_TC_VLAN_WORDS * 64, places = ZEBRA_TC_VLANS_PLACES;

	for (; *next < 2 * places * ids; (*next)++) {
		const struct zebra_tc_vlans_write *at = &write[*next / ids % places];
		const struct zebra_tc_vlans *set = *next < places * ids ? &at->del : &at->put;
		vlanid_t vid = *next % ids;

		if (!zebra_tc_vlans_has(set, vid))
			continue;
		*row = (struct zebra_tc_vlans_row){
			.put = set == &at->put,
			.place = *next / ids % places,
			.vid = vid,
		};
		(*next)++;
		return true;
	}
	return false;
}

unsigned int zebra_tc_vlans_count(const struct zebra_tc_vlans_write write[])
{
	struct zebra_tc_vlans_row row;
	unsigned int next = 0, count = 0;

	while (zebra_tc_vlans_next(write, &next, &row))
		count++;
	return count;
}

void zebra_tc_vlans_take(struct zebra_tc_vlans_write part[], struct zebra_tc_vlans_write rest[],
			 unsigned int max)
{
	struct zebra_tc_vlans_row row;
	unsigned int next = 0;

	memset(part, 0, ZEBRA_TC_VLANS_PLACES * sizeof(part[0]));
	while (max-- && zebra_tc_vlans_next(rest, &next, &row)) {
		zebra_tc_vlans_set(row.put ? &part[row.place].put : &part[row.place].del, row.vid);
		zebra_tc_vlans_unset(row.put ? &rest[row.place].put : &rest[row.place].del,
				     row.vid);
	}
}

bool zebra_tc_own_make_accept(struct zebra_tc_own *own, const struct zebra_tc_vlans_row *row)
{
	return zebra_tc_own_make_vlan(own,
				      row->place == ZEBRA_TC_VLANS_CHAIN
					      ? ZEBRA_TC_ROW_OVERLAY_ACCEPT
					      : ZEBRA_TC_ROW_ACCEPT,
				      row->place == ZEBRA_TC_VLANS_IN
					      ? TC_FILTER_PARENT_CLSACT_INGRESS
					      : TC_FILTER_PARENT_CLSACT_EGRESS,
				      row->vid);
}

int zebra_tc_vlans_error(const struct zebra_tc_vlans_result *result)
{
	if (result->lost || result->unsent)
		return result->lost_error;
	return result->refused_error;
}
