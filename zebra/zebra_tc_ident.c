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
 * One entry for each row, two for the peer marker's families. Every row is
 * for TC_PROTOCOL_ALL. With an index the handle is first + index * step.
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
} rows[] = {
	{ ZEBRA_TC_ROW_MARKER, AT_INGRESS, 0, 17, 0x60000001, 0, ZEBRA_TC_KIND_FLOWER },
	{ ZEBRA_TC_ROW_PEER_MARKER, AT_INGRESS, 0, 18, 0x60010000, 1, ZEBRA_TC_KIND_FLOWER,
	  IPADDR_V4 },
	{ ZEBRA_TC_ROW_PEER_MARKER, AT_INGRESS, 0, 19, 0x60010000, 1, ZEBRA_TC_KIND_FLOWER,
	  IPADDR_V6 },
	{ ZEBRA_TC_ROW_JUMP, AT_EGRESS, 0, 20, 0x60030001, 0, ZEBRA_TC_KIND_FLOWER },
	{ ZEBRA_TC_ROW_BIAS_DROP, AT_EGRESS, ZEBRA_TC_CHAIN_DROP, 20, ZEBRA_TC_MARK_OVERLAY,
	  1u << ZEBRA_TC_MARK_SHIFT, ZEBRA_TC_KIND_FW },
	{ ZEBRA_TC_ROW_NON_DF_DROP, AT_EGRESS, ZEBRA_TC_CHAIN_DROP, 21, ZEBRA_TC_MARK_OVERLAY, 0,
	  ZEBRA_TC_KIND_FW },
	{ ZEBRA_TC_ROW_CLEAR, AT_INGRESS | AT_EGRESS, 0, 22, 0x60040001, 0, ZEBRA_TC_KIND_FLOWER },
};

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
	case ZEBRA_TC_ROW_BIAS_DROP:
		return "bias-drop";
	case ZEBRA_TC_ROW_NON_DF_DROP:
		return "non-df-drop";
	case ZEBRA_TC_ROW_CLEAR:
		return "clear";
	}
	return "none";
}

static uint32_t index_mark(uint8_t index)
{
	return ZEBRA_TC_MARK_OVERLAY | (uint32_t)index << ZEBRA_TC_MARK_SHIFT;
}

bool zebra_tc_own_make(struct zebra_tc_own *own, enum zebra_tc_row row, enum tc_filter_parent hook,
		       uint8_t index, const struct ipaddr *vtep)
{
	struct zebra_tc_content *c = &own->content;
	const struct tc_row *r = NULL;

	memset(own, 0, sizeof(*own));
	for (size_t i = 0; i < array_size(rows) && !r; i++)
		if (rows[i].row == row && CHECK_FLAG(rows[i].hooks, 1u << hook) &&
		    (row != ZEBRA_TC_ROW_PEER_MARKER || (vtep && vtep->ipa_type == rows[i].family)))
			r = &rows[i];
	if (!r || (r->step ? !index || index > ZEBRA_TC_INDEX_MAX : index))
		return false;

	own->key.parent = hook;
	own->key.chain = r->chain;
	own->key.pref = r->pref;
	own->key.protocol = TC_PROTOCOL_ALL;
	own->key.handle = r->first + index * r->step;
	own->kind = r->kind;

	switch (row) {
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
		c->mark = index_mark(index);
		c->mark_mask = ZEBRA_TC_MARK_FIELD;
		break;
	case ZEBRA_TC_ROW_JUMP:
		c->match = ZEBRA_TC_MATCH_GROUP;
		c->act = ZEBRA_TC_ACT_JUMP;
		c->chain = ZEBRA_TC_CHAIN_DROP;
		break;
	case ZEBRA_TC_ROW_BIAS_DROP:
		c->match = ZEBRA_TC_MATCH_MARK;
		c->fw_mask = ZEBRA_TC_MARK_FIELD;
		c->act = ZEBRA_TC_ACT_DROP;
		break;
	case ZEBRA_TC_ROW_NON_DF_DROP:
		c->match = ZEBRA_TC_MATCH_MARK;
		c->fw_mask = ZEBRA_TC_MARK_OVERLAY;
		c->act = ZEBRA_TC_ACT_DROP;
		break;
	case ZEBRA_TC_ROW_CLEAR:
		c->match = ZEBRA_TC_MATCH_ALL;
		c->act = ZEBRA_TC_ACT_MARK;
		c->mark_mask = ZEBRA_TC_MARK_FIELD;
		break;
	}
	return true;
}

struct zebra_tc_row_id zebra_tc_row_of(const struct zebra_tc_key *key, enum zebra_tc_kind kind,
				       bool one_hook, enum tc_filter_parent *hook)
{
	struct zebra_tc_row_id id = {};
	bool ingress = one_hook || key->parent == TC_FILTER_PARENT_CLSACT_INGRESS;

	*hook = key->parent;
	if (key->protocol != TC_PROTOCOL_ALL)
		return id;

	if (ingress && !key->chain && key->pref == ZEBRA_TC_SVC_PREF &&
	    kind == ZEBRA_TC_KIND_FLOWER && key->handle >= ZEBRA_TC_SVC_HANDLE_MIN &&
	    key->handle <= ZEBRA_TC_SVC_HANDLE_MAX) {
		*hook = TC_FILTER_PARENT_CLSACT_INGRESS;
		id.row = ZEBRA_TC_ROW_SVC_DROP;
		return id;
	}

	for (size_t i = 0; i < array_size(rows); i++) {
		const struct tc_row *r = &rows[i];
		uint32_t at = key->handle - r->first;

		if ((!one_hook && !CHECK_FLAG(r->hooks, 1u << key->parent)) ||
		    key->chain != r->chain || key->pref != r->pref || kind != r->kind)
			continue;
		if (r->step ? at % r->step || !(at / r->step) || at / r->step > ZEBRA_TC_INDEX_MAX
			    : at)
			continue;
		id.row = r->row;
		id.index = r->step ? at / r->step : 0;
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
	    w->vlan_ethtype != s->vlan_ethtype || memcmp(&w->mac, &s->mac, sizeof(w->mac)) ||
	    w->fw_mask != s->fw_mask)
		return ZEBRA_TC_FIT_OTHER;
	if (w->chain != s->chain || w->mark != s->mark || w->mark_mask != s->mark_mask)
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
	       (f->protocol == TC_PROTOCOL_ALL || !f->protocol);
}

bool zebra_tc_look_same_place(const struct zebra_tc_look *a, const struct zebra_tc_look *b)
{
	return a->place == b->place && a->shared_ingress == b->shared_ingress &&
	       a->shared_egress == b->shared_egress;
}

void zebra_tc_look_add(struct zebra_tc_look *look, struct zebra_tc_seen *seen)
{
	enum tc_filter_parent hook;

	seen->id = zebra_tc_row_of(&seen->key, seen->kind, look->place == ZEBRA_TC_PLACE_INGRESS,
				   &hook);
	if (seen->id.row != ZEBRA_TC_ROW_NONE) {
		seen->key.parent = hook;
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
}
