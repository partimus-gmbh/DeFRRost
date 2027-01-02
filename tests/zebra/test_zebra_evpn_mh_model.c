// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * A kernel for the tests of a segment's filters, and what judges them
 * (test_zebra_evpn_mh_model.h).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"

#include "test_zebra_evpn_mh_model.h"

#define INGRESS TC_FILTER_PARENT_CLSACT_INGRESS
#define EGRESS	TC_FILTER_PARENT_CLSACT_EGRESS

#define MARK_BYTE    0xff000000u
#define MARK_OVERLAY 0x80000000u
#define MARK_INDEX   0x7f000000u
#define CHAIN_DROPS  17

static bool addr_none(const struct ipaddr *ip)
{
	return ip->ipa_type == IPADDR_NONE;
}

static bool addr_same(const struct ipaddr *a, const struct ipaddr *b)
{
	if (a->ipa_type != b->ipa_type)
		return false;
	if (a->ipa_type == IPADDR_V4)
		return a->ipaddr_v4.s_addr == b->ipaddr_v4.s_addr;
	return addr_none(a) || !memcmp(&a->ipaddr_v6, &b->ipaddr_v6, sizeof(a->ipaddr_v6));
}

/* ---- devices ---- */

void mdl_link_make(struct mdl_kernel *k, ifindex_t ifindex, enum mdl_kind kind, bool external)
{
	mdl_link_delete(k, ifindex);
	k->topo.links[ifindex].kind = kind;
	k->topo.links[ifindex].external = external;
	k->topo.links[ifindex].made = ++k->topo.made;
	k->hooks[ifindex].place = ZEBRA_TC_PLACE_NONE;
}

void mdl_link_delete(struct mdl_kernel *k, ifindex_t ifindex)
{
	unsigned int i;

	assert(ifindex > 0 && ifindex < MDL_DEVS);
	memset(&k->topo.links[ifindex], 0, sizeof(k->topo.links[ifindex]));
	memset(&k->hooks[ifindex], 0, sizeof(k->hooks[ifindex]));
	k->hooks[ifindex].place = ZEBRA_TC_PLACE_NO_DEVICE;
	for (i = 1; i < MDL_DEVS; i++)
		if (k->topo.links[i].master == ifindex)
			k->topo.links[i].master = 0;
}

void mdl_link_move(struct mdl_kernel *k, ifindex_t ifindex, ifindex_t master)
{
	assert(k->topo.links[ifindex].kind != MDL_NO_DEVICE);
	k->topo.links[ifindex].master = master;
}

ifindex_t mdl_bridge_of(const struct mdl_topo *t, ifindex_t ifindex)
{
	ifindex_t master = t->links[ifindex].master;

	return master && t->links[master].kind == MDL_BRIDGE ? master : 0;
}

/* ---- hooks ---- */

void mdl_place_set(struct mdl_kernel *k, ifindex_t ifindex, enum zebra_tc_place place,
		   bool shared_ingress, bool shared_egress)
{
	struct mdl_hooks *h = &k->hooks[ifindex];

	assert(k->topo.links[ifindex].kind != MDL_NO_DEVICE);
	memset(h, 0, sizeof(*h));
	h->place = place;
	h->shared_ingress = shared_ingress;
	h->shared_egress = shared_egress;
}

/* the two filters are at one hook: a plain ingress qdisc has no other */
static bool one_place(const struct mdl_hooks *h, const struct mdl_filter *a,
		      const struct mdl_filter *b)
{
	return (h->place == ZEBRA_TC_PLACE_INGRESS || a->key.parent == b->key.parent) &&
	       a->key.chain == b->key.chain && a->key.pref == b->key.pref;
}

/* the two take the same frames, which flower has once in a preference */
static bool same_match(const struct zebra_tc_content *a, const struct zebra_tc_content *b)
{
	return a->match == b->match && a->match != ZEBRA_TC_MATCH_OTHER &&
	       addr_same(&a->tunnel_src, &b->tunnel_src) && a->vid == b->vid &&
	       !memcmp(&a->mac, &b->mac, sizeof(a->mac));
}

static int hook_refuses(const struct mdl_hooks *h, enum tc_filter_parent parent)
{
	if (h->place == ZEBRA_TC_PLACE_NO_DEVICE)
		return ENODEV;
	if (h->place == ZEBRA_TC_PLACE_NONE)
		return EINVAL;
	if (parent == INGRESS || h->place == ZEBRA_TC_PLACE_INGRESS ? h->shared_ingress
								    : h->shared_egress)
		return EOPNOTSUPP;
	return 0;
}

static int put(struct mdl_hooks *h, const struct mdl_filter *f)
{
	unsigned int i;

	/* a preference has one kind and one protocol */
	for (i = 0; i < h->count; i++)
		if (one_place(h, &h->filters[i], f) &&
		    (h->filters[i].kind != f->kind ||
		     h->filters[i].key.protocol != f->key.protocol))
			return EINVAL;
	for (i = 0; i < h->count; i++)
		if (one_place(h, &h->filters[i], f) && h->filters[i].key.handle == f->key.handle)
			return EEXIST;
	for (i = 0; i < h->count; i++) {
		if (!one_place(h, &h->filters[i], f))
			continue;
		if (f->kind == ZEBRA_TC_KIND_FW &&
		    h->filters[i].content.fw_mask != f->content.fw_mask)
			return EINVAL;
		if (f->kind == ZEBRA_TC_KIND_FLOWER &&
		    same_match(&h->filters[i].content, &f->content))
			return EEXIST;
	}
	assert(h->count < MDL_FILTERS);
	h->filters[h->count++] = *f;
	return 0;
}

static int delete(struct mdl_hooks *h, const struct mdl_req *req, struct mdl_change *change)
{
	struct mdl_filter named = req->filter;
	int refused = ENOENT;
	unsigned int i;

	/* without a chain it is one in chain 0 */
	if (req->no_chain)
		named.key.chain = 0;
	for (i = 0; i < h->count; i++) {
		const struct mdl_filter *f = &h->filters[i];

		if (!one_place(h, f, &named) ||
		    (named.key.protocol && f->key.protocol != named.key.protocol))
			continue;
		if (!req->no_kind && f->kind != named.kind) {
			refused = EINVAL;
			continue;
		}
		if (f->key.handle != named.key.handle)
			continue;
		if (change) {
			change->filter = true;
			change->what = *f;
		}
		h->filters[i] = h->filters[--h->count];
		memset(&h->filters[h->count], 0, sizeof(h->filters[0]));
		return 0;
	}
	return refused;
}

int mdl_request(struct mdl_kernel *k, const struct mdl_req *req, struct mdl_change *change)
{
	struct mdl_hooks *h = &k->hooks[req->ifindex];
	int error;

	if (change)
		memset(change, 0, sizeof(*change));
	if (req->op == MDL_CLSACT) {
		if (h->place == ZEBRA_TC_PLACE_NO_DEVICE)
			return ENODEV;
		if (h->place != ZEBRA_TC_PLACE_NONE)
			return EEXIST;
		h->place = ZEBRA_TC_PLACE_CLSACT;
		if (change)
			change->clsact = true;
		return 0;
	}
	error = hook_refuses(h, req->filter.key.parent);
	if (error)
		return error;
	if (req->op == MDL_DELETE)
		return delete (h, req, change);
	error = put(h, &req->filter);
	if (!error && change) {
		change->filter = true;
		change->what = req->filter;
	}
	return error;
}

/* ---- a look ---- */

/* a dump of one hook: a plain ingress qdisc shows all it has at either */
static void dump(const struct mdl_hooks *h, enum tc_filter_parent parent, struct mdl_look *look)
{
	bool one = h->place == ZEBRA_TC_PLACE_INGRESS;
	unsigned int i;

	if (h->place != ZEBRA_TC_PLACE_CLSACT && !one)
		return;
	/* the filters of a block name no device */
	if (one || parent == INGRESS ? h->shared_ingress : h->shared_egress) {
		look->error = EBADMSG;
		return;
	}
	for (i = 0; i < h->count; i++) {
		if (!one && h->filters[i].key.parent != parent)
			continue;
		assert(look->shown.count < MDL_FILTERS);
		look->shown.filters[look->shown.count] = h->filters[i];
		look->shown.filters[look->shown.count++].key.parent = parent;
	}
}

void mdl_look_step(const struct mdl_kernel *k, struct mdl_look *look)
{
	const struct mdl_hooks *h = &k->hooks[look->ifindex];

	assert(look->steps < 3);
	switch (look->steps++) {
	case 0:
		memset(&look->shown, 0, sizeof(look->shown));
		look->shown.place = h->place;
		look->shown.shared_ingress = h->shared_ingress;
		look->shown.shared_egress = h->shared_egress;
		look->shown.crowd = h->crowd;
		break;
	case 1:
		if ((look->shown.place == ZEBRA_TC_PLACE_CLSACT ||
		     look->shown.place == ZEBRA_TC_PLACE_INGRESS) &&
		    !look->shown.shared_ingress)
			dump(h, INGRESS, look);
		break;
	case 2:
		if (look->shown.place == ZEBRA_TC_PLACE_CLSACT && !look->shown.shared_egress)
			dump(h, EGRESS, look);
		break;
	}
}

static enum zebra_tc_marks marks_told(const struct mdl_filter *f)
{
	if (f->unreadable)
		return ZEBRA_TC_MARKS_UNREADABLE;
	if (f->content.act != ZEBRA_TC_ACT_MARK || !(f->content.mark_mask & MARK_BYTE))
		return ZEBRA_TC_MARKS_NOT;
	return (f->content.mark_mask & MARK_BYTE) == MARK_BYTE ? ZEBRA_TC_MARKS_BYTE
							       : ZEBRA_TC_MARKS_UNREADABLE;
}

void mdl_look_tell(const struct mdl_look *look, struct zebra_tc_look *told)
{
	unsigned int i;

	memset(told, 0, sizeof(*told));
	told->ifindex = look->ifindex;
	told->error = look->error;
	if (told->error)
		return;
	assert(look->steps == 3);
	told->place = look->shown.place;
	told->shared_ingress = look->shown.shared_ingress;
	told->shared_egress = look->shown.shared_egress;
	for (i = 0; i < look->shown.count; i++) {
		const struct mdl_filter *f = &look->shown.filters[i];
		struct zebra_tc_seen seen = {
			.key = f->key,
			.kind = f->kind,
			.content = f->content,
			.marks = marks_told(f),
			.unknown = f->unknown,
		};

		zebra_tc_look_add(told, &seen);
	}
	told->others_count += look->shown.crowd;
}

/* ---- the filters of a segment ---- */

/* by enum mdl_row. A row of a peer has a handle for each index behind the one here */
static const struct {
	enum tc_filter_parent parent;
	uint32_t chain;
	uint16_t pref;
	uint32_t handle;
	uint32_t step;
	enum zebra_tc_kind kind;
} mdl_rows[] = {
	[MDL_MARKER] = { INGRESS, 0, 17, 0x60000001, 0, ZEBRA_TC_KIND_FLOWER },
	/* 19 for a peer with an IPv6 address */
	[MDL_PEER_MARKER] = { INGRESS, 0, 18, 0x60010000, 1, ZEBRA_TC_KIND_FLOWER },
	[MDL_JUMP] = { EGRESS, 0, 20, 0x60030001, 0, ZEBRA_TC_KIND_FLOWER },
	[MDL_BIAS_DROP] = { EGRESS, CHAIN_DROPS, 20, 0x80000000, 0x01000000, ZEBRA_TC_KIND_FW },
	[MDL_NON_DF_DROP] = { EGRESS, CHAIN_DROPS, 23, 0x80000000, 0, ZEBRA_TC_KIND_FW },
	[MDL_CLEAR_IN] = { INGRESS, 0, 22, 0x60040001, 0, ZEBRA_TC_KIND_FLOWER },
	[MDL_CLEAR_OUT] = { EGRESS, 0, 22, 0x60040001, 0, ZEBRA_TC_KIND_FLOWER },
};

struct mdl_filter mdl_row_make(enum mdl_row row, uint8_t index, const struct ipaddr *vtep)
{
	struct mdl_filter f = {};
	struct zebra_tc_content *c = &f.content;

	assert(row > MDL_ROW_NONE && row < array_size(mdl_rows));
	assert(!mdl_rows[row].step == !index && index <= MDL_INDEX_MAX);
	f.key.parent = mdl_rows[row].parent;
	f.key.chain = mdl_rows[row].chain;
	f.key.pref = mdl_rows[row].pref;
	f.key.protocol = TC_PROTOCOL_ALL;
	f.key.handle = mdl_rows[row].handle + index * mdl_rows[row].step;
	f.kind = mdl_rows[row].kind;
	if (index)
		f.put_for = *vtep;

	switch (row) {
	case MDL_ROW_NONE:
		break;
	case MDL_MARKER:
		c->match = ZEBRA_TC_MATCH_ALL;
		c->act = ZEBRA_TC_ACT_MARK;
		c->mark = MARK_OVERLAY;
		c->mark_mask = MARK_BYTE;
		break;
	case MDL_PEER_MARKER:
		if (vtep->ipa_type == IPADDR_V6)
			f.key.pref = 19;
		c->match = ZEBRA_TC_MATCH_TUNNEL_SRC;
		c->tunnel_src = *vtep;
		c->act = ZEBRA_TC_ACT_MARK;
		c->mark = MARK_OVERLAY + index * 0x01000000u;
		c->mark_mask = MARK_BYTE;
		break;
	case MDL_JUMP:
		c->match = ZEBRA_TC_MATCH_GROUP;
		c->act = ZEBRA_TC_ACT_JUMP;
		c->chain = CHAIN_DROPS;
		break;
	case MDL_BIAS_DROP:
		c->match = ZEBRA_TC_MATCH_MARK;
		c->fw_mask = MARK_BYTE;
		c->act = ZEBRA_TC_ACT_DROP;
		break;
	case MDL_NON_DF_DROP:
		c->match = ZEBRA_TC_MATCH_MARK;
		c->fw_mask = MARK_OVERLAY;
		c->act = ZEBRA_TC_ACT_DROP;
		break;
	case MDL_CLEAR_IN:
	case MDL_CLEAR_OUT:
		c->match = ZEBRA_TC_MATCH_ALL;
		c->act = ZEBRA_TC_ACT_MARK;
		c->mark_mask = MARK_BYTE;
		break;
	}
	return f;
}

enum mdl_row mdl_row_of(const struct mdl_filter *f, bool one_hook, uint8_t *index)
{
	unsigned int row;

	*index = 0;
	if (f->key.protocol != TC_PROTOCOL_ALL)
		return MDL_ROW_NONE;
	for (row = MDL_MARKER; row < array_size(mdl_rows); row++) {
		bool pref = f->key.pref == mdl_rows[row].pref ||
			    (row == MDL_PEER_MARKER && f->key.pref == 19);
		uint32_t at = f->key.handle - mdl_rows[row].handle;

		if ((!one_hook && f->key.parent != mdl_rows[row].parent) || !pref ||
		    f->key.chain != mdl_rows[row].chain || f->kind != mdl_rows[row].kind)
			continue;
		if (!mdl_rows[row].step) {
			if (!at)
				return row;
			continue;
		}
		if (at && at % mdl_rows[row].step == 0 && at / mdl_rows[row].step <= MDL_INDEX_MAX) {
			*index = at / mdl_rows[row].step;
			return row;
		}
	}
	return MDL_ROW_NONE;
}

const struct mdl_filter *mdl_row_find(const struct mdl_hooks *h, enum mdl_row row, uint8_t index)
{
	unsigned int i;
	uint8_t at;

	for (i = 0; i < h->count; i++)
		if (mdl_row_of(&h->filters[i], false, &at) == row && at == index)
			return &h->filters[i];
	return NULL;
}

bool mdl_filter_same(const struct mdl_filter *a, const struct mdl_filter *b)
{
	const struct zebra_tc_content *x = &a->content, *y = &b->content;

	return a->key.parent == b->key.parent && a->key.chain == b->key.chain &&
	       a->key.pref == b->key.pref && a->key.protocol == b->key.protocol &&
	       a->key.handle == b->key.handle && a->kind == b->kind && !a->unreadable &&
	       !b->unreadable && same_match(x, y) && x->fw_mask == y->fw_mask &&
	       x->act == y->act && x->act != ZEBRA_TC_ACT_OTHER && x->chain == y->chain &&
	       x->mark == y->mark && x->mark_mask == y->mark_mask;
}

/* ---- a node ---- */

bool mdl_bridge_external(const struct mdl_topo *t, ifindex_t bridge)
{
	unsigned int i;

	for (i = 1; i < MDL_DEVS; i++)
		if (t->links[i].kind == MDL_VXLAN && t->links[i].external &&
		    mdl_bridge_of(t, i) == bridge)
			return true;
	return false;
}

bool mdl_es_active(const struct mdl_topo *t, const struct mdl_node *node, const struct mdl_es *es)
{
	ifindex_t bridge;
	unsigned int i;

	if (!es->port || es->bypass || t->links[es->port].kind != MDL_BOND)
		return false;
	bridge = mdl_bridge_of(t, es->port);
	if (!bridge)
		return false;
	for (i = 1; i < MDL_DEVS; i++)
		if (t->links[i].kind == MDL_VXLAN && mdl_bridge_of(t, i) == bridge)
			return true;
	return false;
}

bool mdl_bridge_active(const struct mdl_topo *t, const struct mdl_node *node, ifindex_t bridge)
{
	unsigned int i;

	for (i = 0; i < MDL_ES; i++)
		if (mdl_es_active(t, node, &node->es[i]) &&
		    mdl_bridge_of(t, node->es[i].port) == bridge)
			return true;
	return false;
}

static bool es_has_peer(const struct mdl_es *es, const struct ipaddr *vtep)
{
	unsigned int i;

	if (es->peer_count > MDL_PEERS_FILTERED)
		return false;
	for (i = 0; i < es->peer_count; i++)
		if (addr_same(&es->peers[i], vtep))
			return true;
	return false;
}

static bool bridge_has_peer(const struct mdl_topo *t, const struct mdl_node *node,
			    ifindex_t bridge, const struct ipaddr *vtep)
{
	unsigned int i;

	for (i = 0; i < MDL_ES; i++)
		if (mdl_es_active(t, node, &node->es[i]) &&
		    mdl_bridge_of(t, node->es[i].port) == bridge && es_has_peer(&node->es[i], vtep))
			return true;
	return false;
}

/* the last index that has an address, for the loops over them */
static unsigned int index_last(const struct mdl_indexes *indexes)
{
	unsigned int i = MDL_INDEX_MAX;

	while (i && addr_none(&indexes->of[i]))
		i--;
	return i;
}

unsigned int mdl_wish(const struct mdl_topo *t, const struct mdl_node *node,
		      const struct mdl_indexes *indexes, ifindex_t ifindex,
		      struct mdl_filter wish[MDL_FILTERS])
{
	const struct mdl_link *link = &t->links[ifindex];
	unsigned int i, e, count = 0, last = index_last(indexes);

	if (link->kind == MDL_BRIDGE && mdl_bridge_active(t, node, ifindex) &&
	    mdl_bridge_external(t, ifindex)) {
		wish[count++] = mdl_row_make(MDL_CLEAR_IN, 0, NULL);
		wish[count++] = mdl_row_make(MDL_CLEAR_OUT, 0, NULL);
	}
	if (link->kind == MDL_VXLAN && link->external && mdl_bridge_of(t, ifindex) &&
	    mdl_bridge_active(t, node, mdl_bridge_of(t, ifindex))) {
		wish[count++] = mdl_row_make(MDL_MARKER, 0, NULL);
		for (i = 1; i <= last; i++) {
			if (addr_none(&indexes->of[i]) ||
			    !bridge_has_peer(t, node, mdl_bridge_of(t, ifindex), &indexes->of[i]))
				continue;
			assert(count < MDL_FILTERS);
			wish[count++] = mdl_row_make(MDL_PEER_MARKER, i, &indexes->of[i]);
		}
	}
	for (e = 0; e < MDL_ES; e++) {
		const struct mdl_es *es = &node->es[e];

		if (es->port != ifindex || !mdl_es_active(t, node, es))
			continue;
		for (i = 1; i <= last; i++) {
			if (addr_none(&indexes->of[i]) || !es_has_peer(es, &indexes->of[i]))
				continue;
			assert(count < MDL_FILTERS - 2);
			wish[count++] = mdl_row_make(MDL_BIAS_DROP, i, &indexes->of[i]);
		}
		if (es->not_df)
			wish[count++] = mdl_row_make(MDL_NON_DF_DROP, 0, NULL);
		if (count)
			wish[count++] = mdl_row_make(MDL_JUMP, 0, NULL);
	}
	return count;
}

bool mdl_wish_met(const struct mdl_topo *t, const struct mdl_node *node,
		  const struct mdl_indexes *indexes, ifindex_t ifindex,
		  const struct mdl_hooks *hooks)
{
	struct mdl_filter wish[MDL_FILTERS];
	unsigned int i, j, met = 0, count = mdl_wish(t, node, indexes, ifindex, wish);
	uint8_t index;

	for (i = 0; i < hooks->count; i++) {
		if (mdl_row_of(&hooks->filters[i], hooks->place == ZEBRA_TC_PLACE_INGRESS,
			       &index) == MDL_ROW_NONE)
			continue;
		for (j = 0; j < count; j++)
			if (mdl_filter_same(&hooks->filters[i], &wish[j]))
				break;
		if (j == count)
			return false;
		met++;
	}
	/* a hook has a key once */
	return met == count;
}

/* ---- the oracle ---- */

/* what the filter takes, of frames that arrive on a device that tells the tunnel or not */
static bool takes(const struct mdl_filter *f, const struct mdl_frame *frame, uint32_t mark,
		  bool tunnel, struct mdl_fate *fate)
{
	/* another protocol: the frames of the oracle have none */
	if (f->key.protocol != TC_PROTOCOL_ALL)
		fate->any = true;
	switch (f->content.match) {
	case ZEBRA_TC_MATCH_OTHER:
		fate->any = true;
		return true;
	case ZEBRA_TC_MATCH_ALL:
		return true;
	case ZEBRA_TC_MATCH_GROUP:
		return frame->group;
	case ZEBRA_TC_MATCH_TUNNEL_SRC:
		return tunnel && addr_same(&f->content.tunnel_src, &frame->vtep);
	case ZEBRA_TC_MATCH_MARK:
		return (mark & f->content.fw_mask) == f->key.handle;
	case ZEBRA_TC_MATCH_VLAN:
	case ZEBRA_TC_MATCH_MAC:
	case ZEBRA_TC_MATCH_MISS:
		/* the frames have no tag, and no address a filter or the bridge could know */
		return false;
	}
	return false;
}

static void walk_chain(const struct mdl_hooks *h, enum tc_filter_parent parent, uint32_t chain,
		       const struct mdl_frame *frame, bool tunnel, struct mdl_fate *fate,
		       unsigned int jumps)
{
	unsigned int i;
	int pref = -1;

	if (jumps > 3) {
		fate->any = true;
		return;
	}
	for (;;) {
		const struct mdl_filter *next = NULL, *f = NULL;

		/* the next preference, and the first of its filters that takes the frame */
		for (i = 0; i < h->count; i++) {
			const struct mdl_filter *at = &h->filters[i];

			if (at->key.parent == parent && at->key.chain == chain &&
			    at->key.pref > pref && (!next || at->key.pref < next->key.pref))
				next = at;
		}
		if (!next)
			return;
		pref = next->key.pref;
		for (i = 0; i < h->count; i++) {
			const struct mdl_filter *at = &h->filters[i];

			if (at->key.parent == parent && at->key.chain == chain &&
			    at->key.pref == pref && (!f || at->key.handle < f->key.handle) &&
			    takes(at, frame, fate->mark, tunnel, fate))
				f = at;
		}
		if (!f)
			continue;
		if (f->unreadable)
			fate->any = true;
		switch (f->content.act) {
		case ZEBRA_TC_ACT_OTHER:
			fate->any = true;
			break;
		case ZEBRA_TC_ACT_DROP:
			fate->dropped = true;
			return;
		case ZEBRA_TC_ACT_PASS:
			return;
		case ZEBRA_TC_ACT_JUMP:
			/* nothing behind the chain: a frame it does not take passes */
			walk_chain(h, parent, f->content.chain, frame, tunnel, fate, jumps + 1);
			return;
		case ZEBRA_TC_ACT_MARK:
			fate->mark = (fate->mark & ~f->content.mark_mask) |
				     (f->content.mark & f->content.mark_mask);
			break;
		/* a byte of LACP, which none of these frames is */
		case ZEBRA_TC_ACT_EDIT:
			break;
		}
	}
}

static void walk_hook(const struct mdl_topo *t, const struct mdl_hooks *hooks, ifindex_t ifindex,
		      enum tc_filter_parent parent, const struct mdl_frame *frame,
		      struct mdl_fate *fate)
{
	const struct mdl_hooks *h = &hooks[ifindex];
	bool tunnel = t->links[frame->in].kind == MDL_VXLAN && t->links[frame->in].external;

	if (fate->dropped)
		return;
	if (h->place == ZEBRA_TC_PLACE_UNKNOWN)
		fate->any = true;
	if (h->place == ZEBRA_TC_PLACE_INGRESS) {
		struct mdl_hooks one = *h;
		unsigned int i;

		/* all it has runs on arriving frames */
		if (parent == EGRESS)
			return;
		if (h->shared_ingress)
			fate->any = true;
		for (i = 0; i < one.count; i++)
			one.filters[i].key.parent = INGRESS;
		walk_chain(&one, INGRESS, 0, frame, tunnel, fate, 0);
		return;
	}
	if (h->place != ZEBRA_TC_PLACE_CLSACT)
		return;
	if (parent == INGRESS ? h->shared_ingress : h->shared_egress)
		fate->any = true;
	walk_chain(h, parent, 0, frame, tunnel, fate, 0);
}

struct mdl_fate mdl_walk_port(const struct mdl_topo *t, const struct mdl_hooks *hooks,
			      const struct mdl_frame *frame, ifindex_t port)
{
	struct mdl_fate fate = { .mark = frame->mark };
	bool node = frame->in == mdl_bridge_of(t, port);

	assert(node || mdl_bridge_of(t, frame->in) == mdl_bridge_of(t, port));
	walk_hook(t, hooks, frame->in, node ? EGRESS : INGRESS, frame, &fate);
	walk_hook(t, hooks, port, EGRESS, frame, &fate);
	return fate;
}

struct mdl_fate mdl_walk_routing(const struct mdl_topo *t, const struct mdl_hooks *hooks,
				 const struct mdl_frame *frame)
{
	struct mdl_fate fate = { .mark = frame->mark };

	walk_hook(t, hooks, frame->in, INGRESS, frame, &fate);
	walk_hook(t, hooks, mdl_bridge_of(t, frame->in), INGRESS, frame, &fate);
	return fate;
}

/* the frame reaches the port or not, and the routing without a mark */
static bool frame_right(const struct mdl_topo *t, const struct mdl_hooks *hooks,
			const struct mdl_frame *frame, ifindex_t port, bool leaves)
{
	struct mdl_fate fate;

	if (frame->in != port) {
		fate = mdl_walk_port(t, hooks, frame, port);
		if (fate.any || fate.dropped == leaves)
			return false;
	}
	if (t->links[frame->in].kind == MDL_BRIDGE)
		return true;
	fate = mdl_walk_routing(t, hooks, frame);
	return !fate.any && !fate.dropped && !(fate.mark & MARK_BYTE);
}

bool mdl_promise_kept(const struct mdl_topo *t, const struct mdl_hooks *hooks,
		      const struct mdl_node *node, const struct mdl_es *es)
{
	ifindex_t bridge = mdl_bridge_of(t, es->port);
	unsigned int i, e, p;

	for (i = 1; i < MDL_DEVS; i++) {
		struct mdl_frame frame = { .in = i };

		if ((ifindex_t)i != bridge &&
		    (t->links[i].kind == MDL_NO_DEVICE || mdl_bridge_of(t, i) != bridge))
			continue;
		for (int group = 0; group <= 1; group++) {
			frame.group = group;
			if (t->links[i].kind != MDL_VXLAN) {
				if (!frame_right(t, hooks, &frame, es->port, true))
					return false;
				continue;
			}
			/* a VTEP that is in no segment of this node: 198.51.100.99 */
			memset(&frame.vtep, 0, sizeof(frame.vtep));
			frame.vtep.ipa_type = IPADDR_V4;
			frame.vtep.ipaddr_v4.s_addr = htonl(0xc6336463);
			if (!frame_right(t, hooks, &frame, es->port, !group || !es->not_df))
				return false;
			for (e = 0; e < MDL_ES; e++)
				for (p = 0; p < node->es[e].peer_count; p++) {
					frame.vtep = node->es[e].peers[p];
					if (!frame_right(t, hooks, &frame, es->port,
							 !group || (!es->not_df &&
								    !es_has_peer(es, &frame.vtep))))
						return false;
				}
		}
	}
	return true;
}

static bool frame_leaks(const struct mdl_topo *t, const struct mdl_hooks *before,
			const struct mdl_hooks *now, ifindex_t port, ifindex_t in,
			const struct ipaddr *vtep)
{
	const struct mdl_frame frame = { .in = in, .vtep = *vtep, .group = true };
	struct mdl_fate was = mdl_walk_port(t, before, &frame, port);
	struct mdl_fate is = mdl_walk_port(t, now, &frame, port);

	return was.dropped && !was.any && !is.dropped && !is.any;
}

bool mdl_leak_begins(const struct mdl_topo *t, const struct mdl_hooks *before,
		     const struct mdl_hooks *now, const struct mdl_node *node,
		     const struct mdl_es *es)
{
	/* a VTEP that is in no segment of this node */
	struct ipaddr other = { .ipa_type = IPADDR_V4, .ipaddr_v4.s_addr = htonl(0xc6336463) };
	bool filtered = es->peer_count <= MDL_PEERS_FILTERED;
	ifindex_t i;
	unsigned int n;

	if (!mdl_es_active(t, node, es))
		return false;
	for (i = 1; i < MDL_DEVS; i++) {
		if (t->links[i].kind != MDL_VXLAN ||
		    mdl_bridge_of(t, i) != mdl_bridge_of(t, es->port))
			continue;
		for (n = 0; (es->not_df || filtered) && n < es->peer_count; n++)
			if (frame_leaks(t, before, now, es->port, i, &es->peers[n]))
				return true;
		if (!es->not_df)
			continue;
		if (frame_leaks(t, before, now, es->port, i, &other))
			return true;
		/* one that was a peer until now has its marker still */
		for (n = 0; n < before[i].count; n++)
			if (before[i].filters[n].content.match == ZEBRA_TC_MATCH_TUNNEL_SRC &&
			    frame_leaks(t, before, now, es->port, i,
					&before[i].filters[n].content.tunnel_src))
				return true;
	}
	return false;
}

/* ---- the book ---- */

struct mdl_can mdl_can_everything(void)
{
	struct mdl_can can = {
		.mark = true,
		.drop = true,
		.clear = true,
		/* index 0 is none */
		.index = { ~1ull, ~0ull },
	};

	return can;
}

void mdl_can_add(struct mdl_can *can, const struct mdl_can *more)
{
	can->mark |= more->mark;
	can->drop |= more->drop;
	can->clear |= more->clear;
	can->index[0] |= more->index[0];
	can->index[1] |= more->index[1];
}

bool mdl_can_index(const struct mdl_can *can, uint8_t index)
{
	return (can->index[index / 64] >> (index % 64)) & 1;
}

static void can_use(struct mdl_can *can, uint8_t index)
{
	if (index)
		can->index[index / 64] |= 1ull << (index % 64);
}

/*
 * One frame without a mark and one with each mark an index can have run
 * through the filter alone. They are of those it takes.
 */
struct mdl_can mdl_filter_can(const struct mdl_filter *f)
{
	struct mdl_can can = {};
	struct mdl_frame frame = { .group = true, .vtep = f->content.tunnel_src };
	struct mdl_hooks alone = { .place = ZEBRA_TC_PLACE_CLSACT, .count = 1 };
	struct mdl_fate fate = {};
	unsigned int index;

	if (f->unreadable || f->content.match == ZEBRA_TC_MATCH_OTHER ||
	    f->content.act == ZEBRA_TC_ACT_OTHER ||
	    (f->content.act == ZEBRA_TC_ACT_MARK && (f->content.mark_mask & MARK_BYTE) &&
	     (f->content.mark_mask & MARK_BYTE) != MARK_BYTE))
		return mdl_can_everything();
	alone.filters[0] = *f;
	/* it takes the frames of a tag or of an address: here each of them */
	if (f->content.match == ZEBRA_TC_MATCH_VLAN || f->content.match == ZEBRA_TC_MATCH_MAC)
		alone.filters[0].content.match = ZEBRA_TC_MATCH_ALL;

	walk_chain(&alone, f->key.parent, f->key.chain, &frame, true, &fate, 0);
	can.drop = fate.dropped;
	if (fate.mark & MARK_BYTE) {
		can.mark = true;
		if (fate.mark & MARK_OVERLAY)
			can_use(&can, (fate.mark & MARK_INDEX) >> 24);
	}
	if (can.drop)
		return can;
	for (index = 0; index <= MDL_INDEX_MAX; index++) {
		uint32_t mark = MARK_OVERLAY + index * 0x01000000u;

		memset(&fate, 0, sizeof(fate));
		fate.mark = mark;
		if (f->content.match == ZEBRA_TC_MATCH_MARK &&
		    (mark & f->content.fw_mask) != f->key.handle)
			continue;
		walk_chain(&alone, f->key.parent, f->key.chain, &frame, true, &fate, 0);
		if (fate.dropped) {
			can.drop = true;
			/* a drop of all marks is about no index */
			if (f->content.fw_mask & MARK_INDEX)
				can_use(&can, index);
		} else if (!(fate.mark & MARK_BYTE)) {
			can.clear = true;
		}
		/* what it writes does not depend on what was there */
		if (f->content.match != ZEBRA_TC_MATCH_MARK)
			break;
	}
	return can;
}

/* a filter of a segment, whoever put it there */
static bool of_segment(const struct mdl_hooks *h, const struct mdl_filter *f, uint8_t *index)
{
	return mdl_row_of(f, h && h->place == ZEBRA_TC_PLACE_INGRESS, index) != MDL_ROW_NONE;
}

void mdl_book_start(struct mdl_book *book)
{
	memset(book, 0, sizeof(*book));
}

void mdl_book_list(struct mdl_book *book, const struct mdl_kernel *k)
{
	unsigned int i;

	book->listed = true;
	for (i = 1; i < MDL_DEVS; i++)
		if ((k->hooks[i].place == ZEBRA_TC_PLACE_CLSACT ||
		     k->hooks[i].place == ZEBRA_TC_PLACE_INGRESS) &&
		    book->devs[i].looked != k->topo.links[i].made)
			book->devs[i].everything = true;
}

static void book_in(struct mdl_book *book, const struct mdl_topo *t, ifindex_t ifindex)
{
	struct mdl_book_dev *dev = &book->devs[ifindex];

	if (dev->made == t->links[ifindex].made)
		return;
	dev->made = t->links[ifindex].made;
	if (dev->looked != dev->made)
		dev->everything = true;
}

void mdl_book_topo(struct mdl_book *book, const struct mdl_topo *t, const struct mdl_node *node)
{
	unsigned int e, i;

	/* another device has the number: a put for the one before can hit it */
	for (i = 1; i < MDL_DEVS; i++)
		if (t->links[i].kind != MDL_NO_DEVICE && book->devs[i].count &&
		    book->devs[i].looked != t->links[i].made)
			book->devs[i].everything = true;

	for (e = 0; e < MDL_ES; e++) {
		ifindex_t port = node->es[e].port, bridge;

		if (!port || t->links[port].kind == MDL_NO_DEVICE)
			continue;
		book_in(book, t, port);
		bridge = mdl_bridge_of(t, port);
		if (!bridge)
			continue;
		book_in(book, t, bridge);
		for (i = 1; i < MDL_DEVS; i++)
			if (t->links[i].kind == MDL_VXLAN && mdl_bridge_of(t, i) == bridge)
				book_in(book, t, i);
	}
}

static void book_add(struct mdl_book_dev *dev, const struct mdl_filter *f)
{
	unsigned int i;

	for (i = 0; i < dev->count; i++)
		if (mdl_filter_same(&dev->filters[i], f) &&
		    addr_same(&dev->filters[i].put_for, &f->put_for))
			return;
	assert(dev->count < MDL_BOOK);
	dev->can[dev->count] = mdl_filter_can(f);
	dev->filters[dev->count++] = *f;
}

void mdl_book_put(struct mdl_book *book, ifindex_t ifindex, const struct mdl_filter *f)
{
	book_add(&book->devs[ifindex], f);
}

/* an answer was about the filter */
static void book_use(struct mdl_book *book, const struct mdl_filter *f, uint8_t index, int64_t now,
		     uint32_t pass)
{
	struct mdl_can can = mdl_filter_can(f);
	unsigned int i;

	can_use(&can, index);
	for (i = 1; i <= MDL_INDEX_MAX; i++)
		if (mdl_can_index(&can, i)) {
			book->used[i] = now;
			book->used_pass[i] = pass;
		}
}

void mdl_book_answer(struct mdl_book *book, const struct mdl_req *req, int64_t now, uint32_t pass)
{
	uint8_t index;

	if (req->op == MDL_CLSACT || !of_segment(NULL, &req->filter, &index) || !index)
		return;
	book->used[index] = now;
	book->used_pass[index] = pass;
}

void mdl_book_look(struct mdl_book *book, const struct mdl_topo *told, const struct mdl_look *look,
		   int64_t now, uint32_t pass)
{
	struct mdl_book_dev *dev = &book->devs[look->ifindex];
	unsigned int i;
	uint8_t index;

	if (look->error)
		return;
	dev->everything = false;
	dev->looked = told->links[look->ifindex].made;
	dev->count = 0;
	memset(dev->filters, 0, sizeof(dev->filters));
	for (i = 0; i < look->shown.count; i++) {
		if (!of_segment(&look->shown, &look->shown.filters[i], &index))
			continue;
		book_add(dev, &look->shown.filters[i]);
		book_use(book, &look->shown.filters[i], index, now, pass);
	}
}

struct mdl_can mdl_book_can(const struct mdl_book *book, const struct mdl_topo *t,
			    ifindex_t ifindex, bool clear_mark)
{
	const struct mdl_book_dev *dev = &book->devs[ifindex];
	struct mdl_can all = {};
	unsigned int i;

	if (dev->everything)
		return mdl_can_everything();
	for (i = 0; i < dev->count; i++) {
		struct mdl_can can = dev->can[i];

		if (!clear_mark && t->links[ifindex].kind == MDL_BRIDGE &&
		    dev->filters[i].key.pref == 22)
			can.mark = false;
		mdl_can_add(&all, &can);
	}
	return all;
}

bool mdl_book_other(const struct mdl_book *book, ifindex_t ifindex, uint8_t index,
		    const struct ipaddr *vtep)
{
	const struct mdl_book_dev *dev = &book->devs[ifindex];
	unsigned int i;

	if (dev->everything)
		return true;
	for (i = 0; i < dev->count; i++) {
		if (mdl_can_index(&dev->can[i], index) &&
		    !addr_same(&dev->filters[i].put_for, vtep))
			return true;
	}
	return false;
}