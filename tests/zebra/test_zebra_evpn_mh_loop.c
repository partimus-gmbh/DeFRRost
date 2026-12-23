// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The filters of a segment's port against a kernel of this test's own
 * (test_zebra_evpn_mh_model.h).
 *
 * First the kernel and its judges themselves: the kernel refuses what a real
 * one was seen to refuse, and the oracle, the wish and the book say of single
 * filters what is known of them.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"

#include "test_zebra_evpn_mh_model.h"

#define INGRESS TC_FILTER_PARENT_CLSACT_INGRESS
#define EGRESS	TC_FILTER_PARENT_CLSACT_EGRESS

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* a check of several needs says which one was not met */
#define NEED(what)                                                                                \
	do {                                                                                      \
		if (!(what)) {                                                                    \
			printf("line %d: %s\n", __LINE__, #what);                                 \
			return false;                                                             \
		}                                                                                 \
	} while (0)

/* ---- the world of the checks ---- */

/* the devices, by number */
enum { BR = 1, VX, PORT, ACC, OTHER_BR, OTHER_VX };

/* 192.0.2.last, all zeros for 0 */
static struct ipaddr addr(uint8_t last)
{
	struct ipaddr ip = {};

	if (last) {
		ip.ipa_type = IPADDR_V4;
		ip.ipaddr_v4.s_addr = htonl(0xc0000200 | last);
	}
	return ip;
}

static const struct ipaddr *peer(uint8_t last)
{
	static struct ipaddr ips[2];
	static unsigned int at;

	at = !at;
	ips[at] = addr(last);
	return &ips[at];
}

/* A bridge with an external VXLAN device, an access port and the port of a segment. */
static void world_make(struct mdl_kernel *k)
{
	unsigned int i;

	memset(k, 0, sizeof(*k));
	for (i = 1; i < MDL_DEVS; i++)
		k->hooks[i].place = ZEBRA_TC_PLACE_NO_DEVICE;
	mdl_link_make(k, BR, MDL_BRIDGE, false);
	mdl_link_make(k, VX, MDL_VXLAN, true);
	mdl_link_make(k, PORT, MDL_BOND, false);
	mdl_link_make(k, ACC, MDL_PLAIN, false);
	mdl_link_move(k, VX, BR);
	mdl_link_move(k, PORT, BR);
	mdl_link_move(k, ACC, BR);
}

static int request(struct mdl_kernel *k, enum mdl_op op, ifindex_t ifindex,
		   const struct mdl_filter *f)
{
	struct mdl_req req = { .op = op, .ifindex = ifindex };

	if (f)
		req.filter = *f;
	return mdl_request(k, &req, NULL);
}

static int put(struct mdl_kernel *k, ifindex_t ifindex, struct mdl_filter f)
{
	return request(k, MDL_PUT, ifindex, &f);
}

static int take(struct mdl_kernel *k, ifindex_t ifindex, struct mdl_filter f)
{
	return request(k, MDL_DELETE, ifindex, &f);
}

static struct mdl_filter row(enum mdl_row which)
{
	return mdl_row_make(which, 0, NULL);
}

static struct mdl_look look_at(const struct mdl_kernel *k, ifindex_t ifindex)
{
	struct mdl_look look = { .ifindex = ifindex };

	while (look.steps < 3)
		mdl_look_step(k, &look);
	return look;
}

/* ---- the kernel ---- */

static bool kernel_places(void)
{
	struct mdl_kernel k;
	enum mdl_row which;
	unsigned int at;

	world_make(&k);
	for (which = MDL_MARKER; which <= MDL_CLEAR_OUT; which++) {
		at = which == MDL_PEER_MARKER || which == MDL_BIAS_DROP;
		NEED(put(&k, OTHER_BR, mdl_row_make(which, at, peer(2))) == ENODEV);
		NEED(take(&k, OTHER_BR, mdl_row_make(which, at, peer(2))) == ENODEV);
		NEED(put(&k, PORT, mdl_row_make(which, at, peer(2))) == EINVAL);
		NEED(take(&k, PORT, mdl_row_make(which, at, peer(2))) == EINVAL);
	}
	NEED(request(&k, MDL_CLSACT, OTHER_BR, NULL) == ENODEV);
	NEED(request(&k, MDL_CLSACT, PORT, NULL) == 0);
	NEED(request(&k, MDL_CLSACT, PORT, NULL) == EEXIST);
	NEED(take(&k, PORT, row(MDL_JUMP)) == ENOENT);
	NEED(put(&k, PORT, row(MDL_JUMP)) == 0);

	/* the filters go with the qdisc, and with the device */
	mdl_place_set(&k, PORT, ZEBRA_TC_PLACE_NONE, false, false);
	NEED(request(&k, MDL_CLSACT, PORT, NULL) == 0 && k.hooks[PORT].count == 0);
	NEED(put(&k, PORT, row(MDL_JUMP)) == 0);
	at = k.topo.links[PORT].made;
	mdl_link_make(&k, PORT, MDL_PLAIN, false);
	NEED(k.hooks[PORT].place == ZEBRA_TC_PLACE_NONE && k.hooks[PORT].count == 0);
	NEED(k.topo.links[PORT].made != at && mdl_bridge_of(&k.topo, PORT) == 0);

	/* a bridge that goes leaves its ports */
	mdl_link_delete(&k, BR);
	NEED(mdl_bridge_of(&k.topo, VX) == 0 && k.topo.links[VX].kind == MDL_VXLAN);
	return true;
}

static bool kernel_taken_keys(void)
{
	struct mdl_kernel k;
	struct mdl_filter f;

	world_make(&k);
	NEED(request(&k, MDL_CLSACT, PORT, NULL) == 0 && request(&k, MDL_CLSACT, VX, NULL) == 0);
	NEED(put(&k, VX, row(MDL_MARKER)) == 0);
	NEED(put(&k, VX, row(MDL_MARKER)) == EEXIST);
	f = row(MDL_MARKER);
	f.content.mark = 0;
	NEED(put(&k, VX, f) == EEXIST);
	NEED(k.hooks[VX].count == 1 && k.hooks[VX].filters[0].content.mark == 0x80000000);
	NEED(take(&k, VX, f) == 0 && put(&k, VX, f) == 0);

	/* the same frames under another handle */
	NEED(put(&k, VX, mdl_row_make(MDL_PEER_MARKER, 1, peer(2))) == 0);
	NEED(put(&k, VX, mdl_row_make(MDL_PEER_MARKER, 2, peer(2))) == EEXIST);
	NEED(put(&k, VX, mdl_row_make(MDL_PEER_MARKER, 2, peer(3))) == 0);

	/* a preference has one mask, one kind and one protocol */
	NEED(put(&k, PORT, mdl_row_make(MDL_BIAS_DROP, 1, peer(2))) == 0);
	f = mdl_row_make(MDL_BIAS_DROP, 2, peer(3));
	f.content.fw_mask = 0xf0000000;
	NEED(put(&k, PORT, f) == EINVAL);
	f = mdl_row_make(MDL_BIAS_DROP, 2, peer(3));
	f.kind = ZEBRA_TC_KIND_OTHER;
	NEED(put(&k, PORT, f) == EINVAL);
	f = mdl_row_make(MDL_BIAS_DROP, 2, peer(3));
	f.key.protocol = 0x0800;
	NEED(put(&k, PORT, f) == EINVAL);
	/* the jump has the same preference in another chain */
	NEED(put(&k, PORT, row(MDL_JUMP)) == 0);
	NEED(put(&k, PORT, mdl_row_make(MDL_BIAS_DROP, 2, peer(3))) == 0);
	return true;
}

static bool kernel_deletes(void)
{
	struct mdl_req req = { .op = MDL_DELETE, .ifindex = PORT };
	struct mdl_change change;
	struct mdl_filter other;
	struct mdl_kernel k;

	/* without its chain the delete of a drop takes what has its key in chain 0 */
	world_make(&k);
	NEED(request(&k, MDL_CLSACT, PORT, NULL) == 0);
	req.filter = mdl_row_make(MDL_BIAS_DROP, 1, peer(2));
	other = req.filter;
	other.key.chain = 0;
	NEED(put(&k, PORT, req.filter) == 0 && put(&k, PORT, other) == 0);
	req.no_chain = true;
	NEED(mdl_request(&k, &req, &change) == 0);
	NEED(change.filter && change.what.key.chain == 0 && k.hooks[PORT].count == 1);
	NEED(mdl_request(&k, &req, &change) == ENOENT && !change.filter);
	req.no_chain = false;
	NEED(mdl_request(&k, &req, &change) == 0 && change.what.key.chain == 17);

	/* with the kind it does not take a filter of another one */
	other = req.filter;
	other.kind = ZEBRA_TC_KIND_OTHER;
	NEED(put(&k, PORT, other) == 0);
	NEED(mdl_request(&k, &req, &change) == EINVAL && k.hooks[PORT].count == 1);
	req.no_kind = true;
	NEED(mdl_request(&k, &req, &change) == 0 && k.hooks[PORT].count == 0);

	/* nor can it tell the mask */
	other = req.filter;
	other.content.fw_mask = 0xffffffff;
	req.no_kind = false;
	NEED(put(&k, PORT, other) == 0 && mdl_request(&k, &req, &change) == 0);
	NEED(change.what.content.fw_mask == 0xffffffff);
	return true;
}

static bool kernel_plain_ingress(void)
{
	struct mdl_kernel k;
	struct mdl_filter f = row(MDL_JUMP);
	struct mdl_look look;

	world_make(&k);
	mdl_place_set(&k, PORT, ZEBRA_TC_PLACE_INGRESS, false, false);
	NEED(request(&k, MDL_CLSACT, PORT, NULL) == EEXIST);
	NEED(put(&k, PORT, f) == 0);
	look = look_at(&k, PORT);
	NEED(!look.error && look.shown.count == 1);
	NEED(look.shown.filters[0].key.parent == INGRESS);
	NEED(take(&k, PORT, f) == 0 && k.hooks[PORT].count == 0);

	/* a clsact has taken the place: the filter of its ingress is another one */
	mdl_place_set(&k, PORT, ZEBRA_TC_PLACE_CLSACT, false, false);
	f.key.parent = INGRESS;
	NEED(put(&k, PORT, f) == 0);
	NEED(take(&k, PORT, row(MDL_JUMP)) == ENOENT && k.hooks[PORT].count == 1);
	return true;
}

static bool kernel_shared_block(void)
{
	struct mdl_kernel k;
	struct mdl_look look = { .ifindex = BR };

	world_make(&k);
	mdl_place_set(&k, BR, ZEBRA_TC_PLACE_CLSACT, true, false);
	NEED(put(&k, BR, row(MDL_CLEAR_IN)) == EOPNOTSUPP);
	NEED(take(&k, BR, row(MDL_CLEAR_IN)) == EOPNOTSUPP);
	NEED(put(&k, BR, row(MDL_CLEAR_OUT)) == 0);
	look = look_at(&k, BR);
	NEED(!look.error && look.shown.shared_ingress && !look.shown.shared_egress);
	NEED(look.shown.count == 1);

	/* a block that came behind the first question shows filters without a device */
	mdl_place_set(&k, BR, ZEBRA_TC_PLACE_CLSACT, false, false);
	look = (struct mdl_look){ .ifindex = BR };
	mdl_look_step(&k, &look);
	mdl_place_set(&k, BR, ZEBRA_TC_PLACE_CLSACT, true, false);
	mdl_look_step(&k, &look);
	NEED(look.error);
	return true;
}

/* a look is a mixture of three moments */
static bool kernel_look_in_steps(void)
{
	struct mdl_kernel k;
	struct mdl_look look = { .ifindex = PORT };
	struct zebra_tc_look told;
	struct mdl_filter f = row(MDL_MARKER);

	world_make(&k);
	look = look_at(&k, PORT);
	NEED(look.shown.place == ZEBRA_TC_PLACE_NONE && !look.shown.count);
	look = look_at(&k, OTHER_BR);
	NEED(look.shown.place == ZEBRA_TC_PLACE_NO_DEVICE && !look.error);

	/* put at the ingress behind its question: not shown, one at the egress is */
	NEED(request(&k, MDL_CLSACT, PORT, NULL) == 0);
	look = (struct mdl_look){ .ifindex = PORT };
	mdl_look_step(&k, &look);
	mdl_look_step(&k, &look);
	NEED(put(&k, PORT, f) == 0 && put(&k, PORT, row(MDL_JUMP)) == 0);
	mdl_look_step(&k, &look);
	NEED(look.shown.count == 1 && mdl_row_find(&look.shown, MDL_JUMP, 0));

	/* the qdisc goes between: what is asked then is empty */
	look = (struct mdl_look){ .ifindex = PORT };
	mdl_look_step(&k, &look);
	mdl_place_set(&k, PORT, ZEBRA_TC_PLACE_NONE, false, false);
	mdl_look_step(&k, &look);
	mdl_look_step(&k, &look);
	NEED(!look.error && look.shown.place == ZEBRA_TC_PLACE_CLSACT && !look.shown.count);

	/* zebra gets the rows apart from the filters of others */
	NEED(request(&k, MDL_CLSACT, PORT, NULL) == 0 && put(&k, PORT, row(MDL_JUMP)) == 0);
	f = row(MDL_JUMP);
	f.key.pref = 5;
	NEED(put(&k, PORT, f) == 0);
	look = look_at(&k, PORT);
	mdl_look_tell(&look, &told);
	NEED(!told.error && told.place == ZEBRA_TC_PLACE_CLSACT && told.others_count == 1);
	NEED(darr_len(told.own) == 1 && told.own[0].id.row == ZEBRA_TC_ROW_JUMP);
	zebra_tc_look_fini(&told);
	return true;
}

/* ---- the oracle and the wish ---- */

/* the segment has the peers .2 and .3 under the indexes 1 and 2 */
static struct mdl_node node_make(bool not_df)
{
	struct mdl_node node = { .originator = true };

	node.es[0].port = PORT;
	node.es[0].not_df = not_df;
	node.es[0].peer_count = 2;
	node.es[0].peers[0] = addr(2);
	node.es[0].peers[1] = addr(3);
	return node;
}

static struct mdl_indexes indexes_make(void)
{
	struct mdl_indexes indexes = {};

	indexes.of[1] = addr(2);
	indexes.of[2] = addr(3);
	return indexes;
}

/* every filter the node needs, on each device */
static void world_fill(struct mdl_kernel *k, const struct mdl_node *node)
{
	struct mdl_indexes indexes = indexes_make();
	struct mdl_filter wish[MDL_FILTERS];
	unsigned int i, n, count;

	for (i = 1; i < MDL_DEVS; i++) {
		count = mdl_wish(&k->topo, node, &indexes, i, wish);
		if (count && request(k, MDL_CLSACT, i, NULL))
			assert(!"a clsact is refused");
		for (n = 0; n < count; n++)
			if (put(k, i, wish[n]))
				assert(!"a filter of the wish is refused");
	}
}

/* the six rows of the table, two of them for each of two peers, the clear at two hooks */
static bool oracle_right_filters(void)
{
	static const struct {
		ifindex_t at;
		enum mdl_row which;
		uint8_t index;
		bool df;
	} rows[] = {
		{ VX, MDL_MARKER, 0, true },	     { VX, MDL_PEER_MARKER, 1, true },
		{ VX, MDL_PEER_MARKER, 2, true },    { PORT, MDL_JUMP, 0, true },
		{ PORT, MDL_BIAS_DROP, 1, true },    { PORT, MDL_BIAS_DROP, 2, true },
		{ BR, MDL_CLEAR_IN, 0, true },	     { BR, MDL_CLEAR_OUT, 0, true },
		{ PORT, MDL_NON_DF_DROP, 0, false },
	};
	struct mdl_indexes indexes = indexes_make();
	unsigned int not_df, i, found;
	struct mdl_kernel full;
	struct mdl_node node;

	for (not_df = 0; not_df <= 1; not_df++) {
		world_make(&full);
		node = node_make(not_df);
		NEED(!mdl_promise_kept(&full.topo, full.hooks, &node, &node.es[0]));
		world_fill(&full, &node);
		NEED(mdl_promise_kept(&full.topo, full.hooks, &node, &node.es[0]));
		NEED(full.hooks[VX].count == 3 && full.hooks[BR].count == 2);
		NEED(full.hooks[PORT].count == 3 + not_df && full.hooks[ACC].count == 0);
		for (i = 0, found = 0; i < array_size(rows); i++) {
			const struct mdl_filter *f = mdl_row_find(&full.hooks[rows[i].at],
								  rows[i].which, rows[i].index);
			struct mdl_kernel less = full;
			/* the marked frame of a socket, which the bridge's egress clears */
			struct mdl_frame frame = { .in = BR, .group = true, .mark = 0x81000005 };
			struct mdl_fate fate;
			bool kept;

			NEED(!!f == (rows[i].df || not_df));
			if (!f)
				continue;
			found++;
			NEED(take(&less, rows[i].at, *f) == 0);
			NEED(!mdl_wish_met(&less.topo, &node, &indexes, rows[i].at,
					   &less.hooks[rows[i].at]));
			kept = mdl_promise_kept(&less.topo, less.hooks, &node, &node.es[0]);
			fate = mdl_walk_port(&less.topo, less.hooks, &frame, PORT);
			if (rows[i].which == MDL_CLEAR_OUT)
				NEED(kept && fate.dropped);
			/* the drop of all takes what the peer's own rows would, and needs no other */
			else if (not_df ? rows[i].which == MDL_PEER_MARKER ||
						  rows[i].which == MDL_BIAS_DROP
					: rows[i].which == MDL_MARKER)
				NEED(kept);
			else
				NEED(!kept && !fate.dropped && fate.mark == 5);
		}
		NEED(found == 8 + not_df);
		for (i = 1; i < MDL_DEVS; i++)
			NEED(mdl_wish_met(&full.topo, &node, &indexes, i, &full.hooks[i]));
	}
	return true;
}

/* one filter more, or one with other content */
static bool oracle_wrong_filters(void)
{
	struct mdl_node node = node_make(false), closed = node_make(true);
	struct mdl_indexes indexes = indexes_make();
	struct mdl_kernel full, k;
	struct mdl_filter f;

	world_make(&full);
	world_fill(&full, &node);

	/* the forwarder keeps a drop of all */
	k = full;
	NEED(put(&k, PORT, row(MDL_NON_DF_DROP)) == 0);
	NEED(!mdl_promise_kept(&k.topo, k.hooks, &node, &node.es[0]));
	NEED(mdl_promise_kept(&k.topo, k.hooks, &closed, &closed.es[0]));
	NEED(!mdl_wish_met(&k.topo, &node, &indexes, PORT, &k.hooks[PORT]));

	/* a marker or a drop on the access port */
	k = full;
	NEED(request(&k, MDL_CLSACT, ACC, NULL) == 0 && put(&k, ACC, row(MDL_MARKER)) == 0);
	NEED(mdl_promise_kept(&k.topo, k.hooks, &node, &node.es[0]));
	NEED(put(&k, PORT, row(MDL_NON_DF_DROP)) == 0);
	NEED(!mdl_promise_kept(&k.topo, k.hooks, &closed, &closed.es[0]));
	NEED(take(&k, ACC, row(MDL_MARKER)) == 0);
	NEED(mdl_promise_kept(&k.topo, k.hooks, &closed, &closed.es[0]));
	f = row(MDL_JUMP);
	f.key.parent = INGRESS;
	f.content = (struct zebra_tc_content){ .match = ZEBRA_TC_MATCH_ALL,
					       .act = ZEBRA_TC_ACT_DROP };
	NEED(put(&k, ACC, f) == 0);
	NEED(!mdl_promise_kept(&k.topo, k.hooks, &closed, &closed.es[0]));

	/* the clear at the bridge's egress writes the mark: the node's own broadcast stays */
	k = full;
	f = row(MDL_CLEAR_OUT);
	NEED(take(&k, BR, f) == 0);
	f.content.mark = 0x81000000;
	NEED(put(&k, BR, f) == 0);
	NEED(!mdl_promise_kept(&k.topo, k.hooks, &node, &node.es[0]));
	NEED(!mdl_wish_met(&k.topo, &node, &indexes, BR, &k.hooks[BR]));

	/* the index of a peer stands for an address outside */
	k = full;
	f = mdl_row_make(MDL_PEER_MARKER, 1, peer(2));
	NEED(take(&k, VX, f) == 0);
	NEED(put(&k, VX, mdl_row_make(MDL_PEER_MARKER, 1, peer(9))) == 0);
	NEED(!mdl_promise_kept(&k.topo, k.hooks, &node, &node.es[0]));

	/* nobody can say what it does */
	k = full;
	f = row(MDL_MARKER);
	NEED(take(&k, VX, f) == 0);
	f.content.act = ZEBRA_TC_ACT_OTHER;
	f.unreadable = true;
	NEED(put(&k, VX, f) == 0);
	NEED(!mdl_promise_kept(&k.topo, k.hooks, &node, &node.es[0]));

	/* a jump leads behind all other filters of the hook */
	k = full;
	f = row(MDL_JUMP);
	f.key.pref = 40;
	f.content = (struct zebra_tc_content){ .match = ZEBRA_TC_MATCH_GROUP,
					       .act = ZEBRA_TC_ACT_DROP };
	NEED(put(&k, PORT, f) == 0);
	NEED(mdl_promise_kept(&k.topo, k.hooks, &node, &node.es[0]));

	/* a plain ingress qdisc runs the port's drops on frames that arrive */
	k = full;
	mdl_place_set(&k, PORT, ZEBRA_TC_PLACE_INGRESS, false, false);
	NEED(put(&k, PORT, row(MDL_JUMP)) == 0 && put(&k, PORT, row(MDL_NON_DF_DROP)) == 0);
	NEED(!mdl_promise_kept(&k.topo, k.hooks, &closed, &closed.es[0]));
	return true;
}

static bool wish_of_nodes(void)
{
	struct mdl_indexes indexes = indexes_make();
	struct mdl_filter wish[MDL_FILTERS];
	struct mdl_node node = node_make(true);
	struct mdl_kernel k;
	unsigned int i, count;

#define WISH(at) mdl_wish(&k.topo, &node, &indexes, at, wish)
	world_make(&k);
	NEED(WISH(PORT) == 4 && WISH(VX) == 3 && WISH(BR) == 2 && WISH(ACC) == 0);
	node.es[0].not_df = false;
	NEED(WISH(PORT) == 3);
	node.es[0].peer_count = 0;
	NEED(WISH(PORT) == 0 && WISH(VX) == 1 && WISH(BR) == 2);
	/* more peers than there can be filters for: the drop of all is left */
	node.es[0].not_df = true;
	node.es[0].peer_count = 11;
	for (i = 0; i < 11; i++)
		node.es[0].peers[i] = addr(2 + i);
	NEED(WISH(PORT) == 2 && WISH(VX) == 1);
	node = node_make(true);
	/* a peer without an index */
	indexes.of[2] = addr(0);
	NEED(WISH(PORT) == 3 && WISH(VX) == 2);

	node.originator = false;
	for (i = 1, count = 0; i < MDL_DEVS; i++)
		count += WISH(i);
	NEED(!count);
	node = node_make(true);
	node.es[0].bypass = true;
	NEED(WISH(PORT) == 0 && WISH(VX) == 0 && WISH(BR) == 0);
	node = node_make(true);
	mdl_link_move(&k, PORT, 0);
	NEED(WISH(PORT) == 0 && WISH(VX) == 0 && WISH(BR) == 0);
	world_make(&k);
	k.topo.links[VX].external = false;
	NEED(WISH(PORT) == 3 && WISH(VX) == 0 && WISH(BR) == 0);
	mdl_link_delete(&k, VX);
	NEED(WISH(PORT) == 0 && WISH(BR) == 0);
	world_make(&k);
	mdl_link_make(&k, PORT, MDL_PLAIN, false);
	mdl_link_move(&k, PORT, BR);
	NEED(WISH(PORT) == 0 && WISH(VX) == 0 && WISH(BR) == 0);
#undef WISH
	return true;
}

/* ---- the book ---- */

static bool can_be(struct mdl_can can, bool mark, bool drop, bool clear, unsigned int index)
{
	struct mdl_can want = { .mark = mark, .drop = drop, .clear = clear };

	if (index)
		want.index[index / 64] = 1ull << (index % 64);
	return can.mark == want.mark && can.drop == want.drop && can.clear == want.clear &&
	       can.index[0] == want.index[0] && can.index[1] == want.index[1];
}

static bool can_be_all(struct mdl_can can)
{
	return can.mark && can.drop && can.clear && can.index[0] == ~1ull && can.index[1] == ~0ull;
}

static bool book_filters(void)
{
	struct mdl_filter f;

	f = row(MDL_MARKER);
	NEED(can_be(mdl_filter_can(&f), true, false, false, 0));
	f = mdl_row_make(MDL_PEER_MARKER, 100, peer(2));
	NEED(can_be(mdl_filter_can(&f), true, false, false, 100));
	f = mdl_row_make(MDL_BIAS_DROP, 100, peer(2));
	NEED(can_be(mdl_filter_can(&f), false, true, false, 100));
	f = row(MDL_NON_DF_DROP);
	NEED(can_be(mdl_filter_can(&f), false, true, false, 0));
	f = row(MDL_CLEAR_IN);
	NEED(can_be(mdl_filter_can(&f), false, false, true, 0));
	/* alone it leads nowhere */
	f = row(MDL_JUMP);
	NEED(can_be(mdl_filter_can(&f), false, false, false, 0));

	/* at the key of a clear, but it marks */
	f = row(MDL_CLEAR_IN);
	f.content.mark = 0x83000000;
	NEED(can_be(mdl_filter_can(&f), true, false, false, 3));
	/* the marker of one index writes another */
	f = mdl_row_make(MDL_PEER_MARKER, 1, peer(2));
	f.content.mark = 0x82000000;
	NEED(can_be(mdl_filter_can(&f), true, false, false, 2));
	/* a mark elsewhere in the word is none of these */
	f = row(MDL_MARKER);
	f.content.mark = 0x00000001;
	f.content.mark_mask = 0x00ffffff;
	NEED(can_be(mdl_filter_can(&f), false, false, false, 0));

	/* what nobody can run */
	f = row(MDL_MARKER);
	f.content.mark_mask = 0xf0000000;
	NEED(can_be_all(mdl_filter_can(&f)));
	f = row(MDL_MARKER);
	f.unreadable = true;
	NEED(can_be_all(mdl_filter_can(&f)));
	f = row(MDL_JUMP);
	f.content.match = ZEBRA_TC_MATCH_OTHER;
	NEED(can_be_all(mdl_filter_can(&f)));
	return true;
}

static struct mdl_can book_of(const struct mdl_book *book, const struct mdl_kernel *k,
			      ifindex_t ifindex)
{
	return mdl_book_can(book, &k->topo, ifindex, true);
}

static bool book_devices(void)
{
	struct mdl_node node = node_make(true);
	struct mdl_book book;
	struct mdl_kernel k;
	struct mdl_look look;
	struct mdl_filter f;
	ifindex_t i;

	/* a start: the segment's devices could have everything, an access port nothing */
	world_make(&k);
	mdl_link_make(&k, OTHER_BR, MDL_BRIDGE, false);
	mdl_link_make(&k, OTHER_VX, MDL_VXLAN, true);
	mdl_link_move(&k, OTHER_VX, OTHER_BR);
	mdl_book_start(&book);
	mdl_book_topo(&book, &k.topo, &node);
	for (i = 1; i < MDL_DEVS; i++)
		if (i == BR || i == VX || i == PORT)
			NEED(can_be_all(book_of(&book, &k, i)));
		else
			NEED(can_be(book_of(&book, &k, i), false, false, false, 0));

	/* the list names a device with a qdisc, but not one that was looked at */
	NEED(request(&k, MDL_CLSACT, ACC, NULL) == 0 && request(&k, MDL_CLSACT, VX, NULL) == 0);
	look = look_at(&k, VX);
	mdl_book_look(&book, &k.topo, &look, 0, 1);
	NEED(!book.listed);
	mdl_book_list(&book, &k);
	NEED(book.listed && can_be_all(book_of(&book, &k, ACC)));
	NEED(can_be(book_of(&book, &k, VX), false, false, false, 0));

	/* a put counts when it is sent, and until a look that shows the filter gone */
	f = mdl_row_make(MDL_PEER_MARKER, 1, peer(2));
	mdl_book_put(&book, VX, &f);
	NEED(can_be(book_of(&book, &k, VX), true, false, false, 1));
	NEED(mdl_book_other(&book, VX, 1, peer(3)) && !mdl_book_other(&book, VX, 1, peer(2)));
	NEED(!mdl_book_other(&book, VX, 2, peer(3)));
	look = look_at(&k, VX);
	look.error = EIO;
	mdl_book_look(&book, &k.topo, &look, 5, 2);
	NEED(can_be(book_of(&book, &k, VX), true, false, false, 1) && book.used[1] == 0);
	look.error = 0;
	mdl_book_look(&book, &k.topo, &look, 5, 2);
	NEED(can_be(book_of(&book, &k, VX), false, false, false, 0) && book.used[1] == 0);

	/* the index is in use up to the last answer that was about it */
	NEED(put(&k, VX, f) == 0);
	look = look_at(&k, VX);
	mdl_book_look(&book, &k.topo, &look, 7, 3);
	NEED(book.used[1] == 7 && book.used_pass[1] == 3 && book.used[2] == 0);
	mdl_book_answer(&book, &(struct mdl_req){ .op = MDL_DELETE, .filter = f }, 9, 4);
	NEED(book.used[1] == 9 && book.used_pass[1] == 4);
	NEED(can_be(book_of(&book, &k, VX), true, false, false, 1));

	/* another device under the number, and one that comes into the segment's bridge */
	mdl_link_make(&k, VX, MDL_VXLAN, true);
	mdl_link_move(&k, VX, BR);
	mdl_book_topo(&book, &k.topo, &node);
	NEED(can_be_all(book_of(&book, &k, VX)));
	mdl_link_move(&k, OTHER_VX, BR);
	mdl_book_topo(&book, &k.topo, &node);
	NEED(can_be_all(book_of(&book, &k, OTHER_VX)));
	mdl_link_move(&k, OTHER_VX, OTHER_BR);
	mdl_book_topo(&book, &k.topo, &node);
	NEED(can_be_all(book_of(&book, &k, OTHER_VX)));
	NEED(can_be(book_of(&book, &k, OTHER_BR), false, false, false, 0));

	/* a mark at the key of a clear, on a bridge and elsewhere */
	f = row(MDL_CLEAR_IN);
	f.content.mark = 0x80000000;
	for (i = BR; i <= VX; i++) {
		if (k.hooks[i].place == ZEBRA_TC_PLACE_NONE)
			NEED(request(&k, MDL_CLSACT, i, NULL) == 0);
		NEED(put(&k, i, f) == 0);
		look = look_at(&k, i);
		mdl_book_look(&book, &k.topo, &look, 10, 5);
		NEED(mdl_book_can(&book, &k.topo, i, true).mark);
		NEED(mdl_book_can(&book, &k.topo, i, false).mark == (i == VX));
	}
	return true;
}

int main(void)
{
	check("kernel: what a place takes", kernel_places());
	check("kernel: a put at a taken key", kernel_taken_keys());
	check("kernel: what a delete reaches", kernel_deletes());
	check("kernel: a plain ingress qdisc", kernel_plain_ingress());
	check("kernel: a shared block", kernel_shared_block());
	check("kernel: a look in three steps", kernel_look_in_steps());
	check("oracle: the right filters, and each one missing", oracle_right_filters());
	check("oracle: wrong filters", oracle_wrong_filters());
	check("wish: which filters a node needs", wish_of_nodes());
	check("book: what a filter can do", book_filters());
	check("book: what a device can do", book_devices());
	return failed;
}
