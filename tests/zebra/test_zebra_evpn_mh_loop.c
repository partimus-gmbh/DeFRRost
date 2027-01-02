// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The filters of a segment's port (zebra/zebra_evpn_mh_dp_fsm.c) against a
 * kernel of this test's own (test_zebra_evpn_mh_model.h).
 *
 * First the kernel and its judges themselves: the kernel refuses what a real
 * one was seen to refuse, and the oracle, the wish and the book say of single
 * filters what is known of them.
 *
 * Then zebra's functions run beside that kernel as their caller will run them:
 * a look in its three steps, a write that runs and answers, and the time
 * between. Worlds are contents: what the devices have when a pass begins.
 * Paths are orders: what somebody does between two steps, some of them written
 * down, the others all up to a length. After each step these are judged, by
 * number in the text of a failure:
 *
 *  1 a state is said when it holds, and "enforced" keeps the promise
 *  2 no mark without its clear
 *  3 a marker whose clear is missing goes at once
 *  4 an index stands for one address
 *  5 a write changes a filter of zebra's or makes a clsact, nothing else
 *  6 no look is out together with a write
 *  7 when nobody interferes, all is in place after six passes at most
 *  8 a write is not tried again and again
 *  9 the start keeps what an earlier run wrote, as long as it has to
 * 10 one node of a segment forwards: in test_zebra_evpn_mh_dp.c
 * 11 a pass asks each device that matters, every thirty seconds at least
 * 12 the evidence says no less than the book
 * 13 a filter that a change needs goes out in the pass that saw the change. One
 *    that somebody took out, or the kernel refused, waits a second at most. What was
 *    never sent was no try
 * 14 a port opens behind the filters of its segment's peers or a second after it
 *    may open, whichever is first and whatever keeps them out. While nobody knows
 *    its bridge the second goes on
 * 15 where another node forwards, no write lets a frame pass that was stopped and has to
 *    stay so, whatever became of the writes before it
 *
 * Faults: each is one wrong step around a function. It has to break its own
 * condition, on a path that keeps all of them without it.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"

#include "zebra/zebra_evpn_mh_dp_fsm.h"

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
	struct mdl_node node = { .overlay = true };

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
	unsigned int i;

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

	/* alone and without a word: closed */
	node.es[0].peer_count = 0;
	node.es[0].not_df = true;
	NEED(WISH(PORT) == 2 && WISH(VX) == 1 && WISH(BR) == 2);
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

/* ---- zebra beside the kernel ---- */

#define MSEC 1000
#define SEC  1000000

/* the writes behind one pass */
#define WRITES 40
/* the last tries of a device that are kept */
#define TRIES 72

/* the pool of indexes of most worlds */
#define POOL 3

/* A wrong step around one of zebra's functions, or around a request. */
enum fault {
	FAULT_NONE,
	FAULT_OLD_DROP_UNSAID,
	FAULT_STRAY_UNSAID,
	FAULT_UNREAD_UNSAID,
	FAULT_FOREIGN_UNSAID,
	FAULT_CHANGE_UNSAID,
	FAULT_CHANGE_BACK_UNSAID,
	FAULT_ALWAYS_UNKNOWN,
	FAULT_PORT_LEFT_OUT,
	FAULT_LAST_CLEAR,
	FAULT_CLEAR_BESIDE_MARKERS,
	FAULT_MOVED_IN,
	FAULT_PUT_NOT_ENTERED,
	FAULT_FAILED_EMPTIES,
	FAULT_CLEAR_KEY,
	FAULT_START_KEEPS_MARKER,
	FAULT_MARKER_HELD_LONG,
	FAULT_FIRST_DELETE_OUT,
	FAULT_FREE_AT_ONCE,
	FAULT_UNREAD_FORGOTTEN,
	FAULT_PLAIN_FORGOTTEN,
	FAULT_MARK_NOT_READ,
	FAULT_PART_OF_BYTE,
	FAULT_GIVEN_EARLY,
	FAULT_REST_EARLY,
	FAULT_TWO_KEEP_ONE,
	FAULT_NO_KIND,
	FAULT_NO_CHAIN,
	FAULT_WRONG_PARENT,
	FAULT_FIRST_ANSWER,
	FAULT_CLEAR_NEVER,
	FAULT_SECOND_INDEX_STAYS,
	FAULT_CLEAR_WAITS_ELSEWHERE,
	FAULT_CLEAR_WAITS_ON_VXLAN,
	FAULT_UNDECIDED_FOR_EVER,
	FAULT_LOOK_SETS_BACK,
	FAULT_UNQUEUED_NOT_COUNTED,
	FAULT_INDEX_DUE_AGAIN,
	FAULT_NO_HOLD,
	FAULT_START_WITHOUT_CONFIG,
	FAULT_OLD_DROP_FOR_EVER,
	FAULT_OLD_DROP_NOT_ASKED,
	FAULT_BRIDGE_FAILED_MISSING,
	FAULT_OWN_DROP_HELD,
	FAULT_START_KEEPS_LEFT,
	FAULT_TOLD_BY_ANOTHER,
	FAULT_SILENCE_IS_A_WORD,
	FAULT_SEGMENT_NOT_NAMED,
	FAULT_SESSION_NOT_NAMED,
	FAULT_START_KEEPS_STRAY,
	FAULT_BIAS_NOT_OLD,
	FAULT_OLD_BY_LATER,
	FAULT_OLD_NEVER,
	FAULT_BELL_SETS_BACK,
	FAULT_BRIDGE_LEFT_OUT,
	FAULT_CHANGE_IS_A_TRY,
	FAULT_UNDONE_HELD_LONG,
	FAULT_OPENS_IN_FRONT,
	FAULT_WAITS_FOR_EVER,
	FAULT_WAITS_AGAIN,
	FAULT_WAIT_FORGOTTEN,
	FAULT_WITHDRAWN_COUNTS,
	FAULT_DROP_GOES_IN_FRONT,
};

static enum fault fault;

/* A pass that has ended. The copies of a state share it. */
struct passed {
	unsigned int refs;
	struct zevpn_dp_pass pass;
	struct mdl_look looks[MDL_DEVS];
	struct zebra_tc_look told[MDL_DEVS];
	/* the record each device had when it was listed */
	int64_t listed[MDL_DEVS];
};

/* what becomes of the next request */
enum becomes {
	RUNS,
	/* the kernel says no, a look fails in its first question */
	REFUSED,
	/* a provider passes it over and answers success */
	SKIPPED,
	UNQUEUED,
	/* what it was decided from changed before it was sent */
	WITHDRAWN,
};

/* what a verdict of a segment stands on */
struct digest {
	struct mdl_es es;
	bool overlay;
	struct mdl_link port;
	bool unplaced;
	uint32_t bridge;
	uint32_t vxlans[MDL_DEVS];
};

struct sys {
	/* what is there */
	struct mdl_kernel k;
	struct mdl_node node;
	/* the segment has a peer with an ES route */
	bool routed[MDL_ES];
	/* bgpd is not there, and says nothing of the segment and its peers */
	bool silent[MDL_ES];
	/* the sessions of bgpd that were there before the one of now */
	uint32_t sessions;

	/* what zebra heard of it. A device in no bridge it knows has no master here */
	struct mdl_topo heard;
	bool unplaced[MDL_DEVS];
	/* the write that is answered next was never sent */
	bool withdrawn;
	bool modeless[MDL_DEVS];
	/* what happens is not told, until this is taken back */
	bool deaf;

	/* zebra */
	struct zevpn_dp_loop loop;
	struct zevpn_dp_evidence evidence;
	struct zevpn_dp_indexes indexes;
	struct zevpn_dp_start start;
	uint64_t changes[MDL_ES];
	uint64_t changes_run[MDL_ES];
	uint64_t changes_began[MDL_ES];
	struct digest digests[MDL_ES];
	struct digest digests_run[MDL_ES];
	struct digest digests_began[MDL_ES];
	struct passed *last;

	/* the requests that are out: the looks of a pass, or the writes behind it */
	uint8_t list_count;
	uint8_t looked;
	struct mdl_look looks[MDL_DEVS];
	/* the record of each when it was listed */
	uint32_t listed[MDL_DEVS];
	unsigned int write_count;
	unsigned int ran;
	unsigned int answered;
	/* what the writes were decided for */
	struct mdl_node decided;
	struct mdl_topo decided_topo;
	/* when the last answer came */
	int64_t done;
	struct zevpn_dp_write writes[WRITES];
	struct ipaddr put_for[WRITES];
	int errors[WRITES];
	/* the steps until the start's list of qdiscs is read, 0: it was */
	unsigned int qdiscs_in;
	bool qdiscs_fail;

	/* what is done to requests */
	enum becomes next;
	enum becomes looks_of[MDL_DEVS];
	enum becomes writes_of[MDL_DEVS];
	int64_t slow;
	bool puts_refused;

	/* the clock, and what judges */
	int64_t now;
	int64_t began;
	int64_t run_since;
	uint32_t passes;
	struct mdl_book book;
	struct mdl_indexes of;
	/* only runs of zebra have written */
	bool pure;
	/* the pass in which somebody last did something */
	uint32_t disturbed;
	/* somebody else was at its filters since the last look at it began */
	bool touched[MDL_DEVS];
	/* the last pass decided nothing */
	bool idle_pass;
	/* it wanted to write, a hold may have kept it back */
	unsigned int needing;
	bool failed_look;
	/* something came since the last pass began */
	bool bell;
	/* the passes in a row that nothing asked for */
	unsigned int spins;
	/* the model's own start: how long what it waits for holds, and since when it could end */
	bool over;
	bool drained;
	int64_t ready_since;
	int64_t configured_since;
	/* each good look since the start showed the drop of all, and there was one */
	bool old[MDL_DEVS];
	/* the same of a drop of what a peer sent */
	bool old_bias[MDL_DEVS];
	bool good[MDL_DEVS];
	/* a good look since the start did not */
	bool gone[MDL_DEVS];
	/*
	 * The peers this run was told of at the segment and its port, by the last number of
	 * the address, and the device that was the port then
	 */
	uint32_t came[MDL_ES];
	ifindex_t came_at[MDL_ES];
	uint32_t came_on[MDL_ES];
	/* and the session that told of them */
	uint32_t came_by[MDL_ES];
	/* the last tries of a write, without a change of the device's facts between */
	int64_t tries[MDL_DEVS][TRIES];
	unsigned int tried[MDL_DEVS];
	/* the last try to delete a marker that had no clear, and to put a filter again */
	int64_t no_clear[MDL_DEVS];
	int64_t put_again[MDL_DEVS];
	int64_t put_last[MDL_DEVS];
	/* the wanted filters that were there at the last decision or put by it, and on which device */
	struct mdl_filter stood[MDL_DEVS][MDL_FILTERS];
	uint8_t stood_count[MDL_DEVS];
	uint32_t stood_on[MDL_DEVS];
	/*
	 * Since when each decision left a segment's port closed for its peers' filters
	 * alone, 0: the last one did not. drop_from: since when it shows the drop of a
	 * forwarder and a filter is missing, whatever else keeps it
	 */
	int64_t waits_from[MDL_ES];
	int64_t drop_from[MDL_ES];
};

/* the first condition that was broken, 0: none */
static int red;
/* a bit for each condition that was broken */
static unsigned int reds;
static char red_text[200];
static unsigned long passes_seen, steps_seen, verdicts_seen;

static void redden(int condition, int line, const char *what)
{
	reds |= 1u << condition;
	if (red)
		return;
	red = condition;
	snprintfrr(red_text, sizeof(red_text), "condition %d, line %d: %s", condition, line, what);
}

#define JUDGE(condition, what)                                                                    \
	do {                                                                                      \
		if (!(what))                                                                      \
			redden(condition, __LINE__, #what);                                       \
	} while (0)

#define DARR_COPY(type, to, from)                                                                 \
	do {                                                                                      \
		type *copied = NULL;                                                              \
		if (darr_len(from)) {                                                             \
			darr_append_n(copied, darr_len(from));                                    \
			memcpy(copied, from, darr_len(from) * sizeof(*copied));                   \
		}                                                                                 \
		(to) = copied;                                                                    \
	} while (0)

static void sys_copy(struct sys *to, const struct sys *from)
{
	*to = *from;
	DARR_COPY(struct zevpn_dp_loop_dev, to->loop.devs, from->loop.devs);
	DARR_COPY(struct zevpn_dp_sent, to->loop.sent, from->loop.sent);
	DARR_COPY(struct zevpn_dp_row, to->loop.rows, from->loop.rows);
	DARR_COPY(struct zevpn_dp_wait, to->loop.waits, from->loop.waits);
	DARR_COPY(struct zevpn_dp_heard, to->loop.heard, from->loop.heard);
	DARR_COPY(struct zevpn_dp_evidence_dev, to->evidence.devs, from->evidence.devs);
	if (to->last)
		to->last->refs++;
}

static void passed_drop(struct passed *p)
{
	unsigned int i;

	if (!p || --p->refs)
		return;
	for (i = 0; i < p->pass.look_count; i++)
		zebra_tc_look_fini(&p->told[i]);
	free(p);
}

static void zebra_fini(struct sys *s)
{
	zevpn_dp_loop_fini(&s->loop);
	darr_free(s->evidence.devs);
	passed_drop(s->last);
	s->last = NULL;
}

struct facts {
	struct zevpn_dp_dev devs[MDL_DEVS];
	struct zevpn_dp_es ess[MDL_ES];
	struct zevpn_dp_facts facts;
};

static enum zevpn_dp_kind kind_told(const struct sys *s, ifindex_t ifindex)
{
	const struct mdl_link *link = &s->heard.links[ifindex];

	switch (link->kind) {
	case MDL_BRIDGE:
		return ZEVPN_DP_KIND_BRIDGE;
	case MDL_BOND:
		return ZEVPN_DP_KIND_BOND;
	case MDL_VXLAN:
		if (s->modeless[ifindex])
			return ZEVPN_DP_KIND_VXLAN_UNKNOWN;
		return link->external ? ZEVPN_DP_KIND_VXLAN_SINGLE : ZEVPN_DP_KIND_VXLAN_PER_VNI;
	case MDL_NO_DEVICE:
	case MDL_PLAIN:
	case MDL_VRF:
		break;
	}
	return ZEVPN_DP_KIND_OTHER;
}

static struct zevpn_role_answer role_told(const struct mdl_es *es, bool silent)
{
	struct zevpn_role_answer role = { .role = ZEVPN_ROLE_DF };

	if (es->bypass) {
		role.reason = ZEVPN_ROLE_BYPASS;
		return role;
	}
	role.role = es->not_df ? ZEVPN_ROLE_NOT_DF : ZEVPN_ROLE_DF;
	role.reason = silent && fault != FAULT_SILENCE_IS_A_WORD ? ZEVPN_ROLE_NO_WORD
								 : ZEVPN_ROLE_ELECTED;
	role.said_all = role.reason == ZEVPN_ROLE_ELECTED;
	role.peer_count = es->peer_count;
	if (es->peer_count <= ES_VTEP_MAX_CNT)
		memcpy(role.peers, es->peers, es->peer_count * sizeof(es->peers[0]));
	return role;
}

static void facts_make(const struct sys *s, struct facts *f)
{
	unsigned int i;

	memset(f, 0, sizeof(*f));
	for (i = 1; i < MDL_DEVS; i++) {
		if (s->heard.links[i].kind == MDL_NO_DEVICE)
			continue;
		f->devs[f->facts.dev_count++] = (struct zevpn_dp_dev){
			.ifindex = i,
			.record = s->heard.links[i].made,
			.kind = kind_told(s, i),
			.bridge_known = !s->unplaced[i],
			.bridge = mdl_bridge_of(&s->heard, i),
		};
	}
	for (i = 0; i < MDL_ES; i++) {
		const struct mdl_es *es = &s->node.es[i];

		if (!es->port)
			continue;
		f->ess[f->facts.es_count++] = (struct zevpn_dp_es){
			.esi.val[0] = fault == FAULT_SEGMENT_NOT_NAMED ? 0 : i + 1,
			.session = fault == FAULT_SESSION_NOT_NAMED ? 1 : s->sessions + 1,
			.port = es->port,
			.port_known = s->heard.links[es->port].kind != MDL_NO_DEVICE,
			.role = role_told(es, s->silent[i]),
			.peer_routed = s->routed[i],
			.changes = s->changes[i],
			.changes_began = s->changes_began[i],
		};
	}
	f->facts.devs = f->devs;
	f->facts.ess = f->ess;
}

/* ---- zebra's functions, each with its wrong steps around it ---- */

/* what a planted fault remembers of a path */
static struct {
	struct facts began;
	struct mdl_look clears;
	bool clears_seen;
	int64_t index_shown[POOL + 1];
	int64_t last_try[MDL_DEVS];
	uint32_t first_out;
	/* the puts of a device's peer markers, and the last one */
	unsigned int puts[MDL_DEVS];
	int64_t last_put[MDL_DEVS];
} planted;

static const struct mdl_look *shown(const struct sys *s, ifindex_t ifindex);
static bool peers_dropped(const struct sys *s, const struct mdl_es *es, bool surely);
static bool plan_deletes(const struct zevpn_dp_plan *plan, ifindex_t d, const struct mdl_filter *f);
static bool clears_right(const struct sys *s, ifindex_t bridge);
static bool in_the_way(const struct sys *s, ifindex_t ifindex, const struct mdl_filter *f);
static struct mdl_filter filter_of(const struct zevpn_dp_write *w);
static const struct mdl_filter *shown_at(const struct mdl_look *look, const struct mdl_filter *f);

static struct zevpn_dp_evidence_dev *evidence_of(struct sys *s, ifindex_t ifindex)
{
	unsigned int i;

	for (i = 0; i < darr_len(s->evidence.devs); i++)
		if (s->evidence.devs[i].ifindex == ifindex)
			return &s->evidence.devs[i];
	return NULL;
}

static void z_evidence(struct sys *s, const struct zevpn_dp_evidence_event *event)
{
	struct zevpn_dp_evidence_event wrong = *event;
	struct zebra_tc_look look = { .ifindex = event->ifindex, .place = ZEBRA_TC_PLACE_CLSACT };
	struct zevpn_dp_evidence_dev *dev;
	unsigned int i;

	if (fault == FAULT_PUT_NOT_ENTERED && event->kind == ZEVPN_DP_EVIDENCE_PUT)
		return;
	if (event->kind == ZEVPN_DP_EVIDENCE_LOOK) {
		if (fault == FAULT_FAILED_EMPTIES && event->look->error)
			wrong.look = &look;
		if (fault == FAULT_CLEAR_KEY)
			wrong.bridge = true;
		/* a copy that reads less */
		if ((fault == FAULT_MARK_NOT_READ || fault == FAULT_PART_OF_BYTE) &&
		    !event->look->error) {
			look = *event->look;
			look.own = NULL;
			for (i = 0; i < darr_len(event->look->own); i++) {
				struct zebra_tc_seen seen = event->look->own[i];

				if (fault == FAULT_PART_OF_BYTE &&
				    seen.marks == ZEBRA_TC_MARKS_UNREADABLE)
					continue;
				if (seen.id.row == ZEBRA_TC_ROW_PEER_MARKER)
					seen.content.mark = 0x80000000 +
							    seen.id.index * 0x01000000u;
				*darr_append(look.own) = seen;
			}
			wrong.look = &look;
		}
	}
	zevpn_dp_evidence_step(&s->evidence, &wrong);
	darr_free(look.own);

	dev = evidence_of(s, event->ifindex);
	if (fault == FAULT_UNREAD_FORGOTTEN && event->kind == ZEVPN_DP_EVIDENCE_LISTED && dev &&
	    !dev->seen) {
		wrong.kind = ZEVPN_DP_EVIDENCE_LOOK;
		wrong.look = &look;
		look.own = NULL;
		zevpn_dp_evidence_step(&s->evidence, &wrong);
	}
	if (!dev || event->kind != ZEVPN_DP_EVIDENCE_LOOK)
		return;
	if (fault == FAULT_CLEAR_KEY)
		dev->clear_marks = false;
	if (fault == FAULT_OLD_NEVER)
		dev->old_drop = false;
	if (fault == FAULT_OLD_BY_LATER)
		for (i = 0; i < darr_len(event->look->own); i++)
			if (event->look->own[i].id.row == ZEBRA_TC_ROW_NON_DF_DROP)
				dev->old_drop = true;
}

static ifindex_t *z_list(struct sys *s, const struct facts *f)
{
	ifindex_t *list = zevpn_dp_list(&f->facts, &s->evidence), *less = NULL;
	unsigned int i, e;

	planted.began = *f;
	if (fault != FAULT_PORT_LEFT_OUT && fault != FAULT_BRIDGE_LEFT_OUT)
		return list;
	for (i = 0; i < darr_len(list); i++) {
		bool of_port = false;

		for (e = 0; e < MDL_ES; e++)
			of_port |= s->node.es[e].port &&
				   (s->node.es[e].port == list[i] ||
				    mdl_bridge_of(&s->heard, s->node.es[e].port) == list[i]);
		if (fault == FAULT_PORT_LEFT_OUT && of_port && !mdl_bridge_of(&s->heard, list[i]) &&
		    s->heard.links[list[i]].kind != MDL_BRIDGE)
			continue;
		if (fault == FAULT_BRIDGE_LEFT_OUT && !of_port &&
		    s->heard.links[list[i]].kind == MDL_BRIDGE)
			continue;
		*darr_append(less) = list[i];
	}
	darr_free(list);
	return less;
}

/* the evidence of some devices alone */
static struct zevpn_dp_evidence evidence_less(const struct sys *s)
{
	struct zevpn_dp_evidence less = { .qdiscs = s->evidence.qdiscs };
	unsigned int i;

	for (i = 0; i < darr_len(s->evidence.devs); i++) {
		ifindex_t d = s->evidence.devs[i].ifindex;

		if (fault == FAULT_PLAIN_FORGOTTEN && s->heard.links[d].kind == MDL_PLAIN)
			continue;
		*darr_append(less.devs) = s->evidence.devs[i];
		/* what the first look showed alone is entered */
		if (fault == FAULT_GIVEN_EARLY && i)
			memset(less.devs[i].use, 0, sizeof(less.devs[i].use));
	}
	return less;
}

static bool lives(const struct sys *s, const struct ipaddr *vtep)
{
	unsigned int e, i;

	for (e = 0; e < MDL_ES; e++)
		for (i = 0; i < s->node.es[e].peer_count; i++)
			if (ipaddr_is_same(vtep, &s->node.es[e].peers[i]))
				return true;
	return false;
}

/* the first right marker of the index in the last pass */
static const struct mdl_filter *marker_of(const struct sys *s, unsigned int index)
{
	unsigned int i;

	for (i = 0; i < s->last->pass.look_count; i++) {
		const struct mdl_filter *f = NULL;

		if (!s->last->looks[i].error)
			f = mdl_row_find(&s->last->looks[i].shown, MDL_PEER_MARKER, index);
		if (f)
			return f;
	}
	return NULL;
}

static int64_t z_index(struct sys *s, const struct facts *f)
{
	struct zevpn_dp_evidence less = {};
	struct zevpn_dp_index *idx = s->indexes.idx;
	unsigned int i, e, p;
	int64_t due;

	if (fault == FAULT_PLAIN_FORGOTTEN || fault == FAULT_GIVEN_EARLY)
		less = evidence_less(s);
	due = zevpn_dp_index_step(&s->indexes, &f->facts, less.devs ? &less : &s->evidence,
				  &s->last->pass);
	darr_free(less.devs);

	for (i = 1; i <= POOL; i++) {
		if (fault == FAULT_TWO_KEEP_ONE && idx[i].vtep.ipa_type == IPADDR_NONE &&
		    marker_of(s, i))
			idx[i].vtep = marker_of(s, i)->content.tunnel_src;
		/* from the end of the last pass that saw it */
		if (fault == FAULT_REST_EARLY && idx[i].free_since == s->now &&
		    planted.index_shown[i]) {
			idx[i].free_since = planted.index_shown[i];
			idx[i].free_passes++;
		}
		if (marker_of(s, i))
			planted.index_shown[i] = s->now;
	}
	for (e = 0; fault == FAULT_FREE_AT_ONCE && e < MDL_ES; e++)
		for (p = 0; p < s->node.es[e].peer_count; p++) {
			if (zevpn_dp_index_of(&s->indexes, &s->node.es[e].peers[p]))
				continue;
			for (i = 1; i <= POOL && lives(s, &idx[i].vtep); i++)
				;
			if (i <= POOL)
				idx[i].vtep = s->node.es[e].peers[p];
		}
	return due;
}

/* the fault leaves this write out of the plan */
static bool left_out(const struct sys *s, const struct zevpn_dp_write *w)
{
	ifindex_t d = w->ifindex, bridge = mdl_bridge_of(&s->heard, d), i;
	struct mdl_filter f = filter_of(w);
	bool marker = f.key.pref >= 17 && f.key.pref <= 19, clear = f.key.pref == 22;

	if (w->op == ZEVPN_DP_PUT && f.key.pref == 18 &&
	    (fault == FAULT_CHANGE_IS_A_TRY || fault == FAULT_UNDONE_HELD_LONG)) {
		if (planted.puts[d] >= 4 && s->now < planted.last_put[d] + 10 * (int64_t)SEC)
			return true;
		planted.puts[d]++;
		planted.last_put[d] = s->now;
	}
	if (w->op != ZEVPN_DP_DELETE)
		return false;
	switch ((int)fault) {
	case FAULT_WAITS_FOR_EVER:
		return f.key.pref == 23 && !peers_dropped(s, &s->node.es[0], false);
	case FAULT_START_KEEPS_MARKER:
		return marker && !s->loop.start_over;
	case FAULT_MARKER_HELD_LONG:
		return marker && planted.last_try[d] && s->now < planted.last_try[d] + 5 * SEC;
	case FAULT_FIRST_DELETE_OUT:
		if (marker && !planted.first_out)
			planted.first_out = s->passes;
		return marker && planted.first_out == s->passes;
	case FAULT_CLEAR_NEVER:
		return clear && s->heard.links[d].kind == MDL_BRIDGE;
	case FAULT_SECOND_INDEX_STAYS:
		return marker && in_the_way(s, d, shown_at(shown(s, d), &f));
	case FAULT_CLEAR_WAITS_ELSEWHERE:
		for (i = 1; clear && i < MDL_DEVS; i++)
			if (s->heard.links[i].kind == MDL_VXLAN && mdl_bridge_of(&s->heard, i) &&
			    mdl_bridge_of(&s->heard, i) != d)
				return true;
		return false;
	case FAULT_CLEAR_WAITS_ON_VXLAN:
		return clear && s->heard.links[d].kind == MDL_VXLAN;
	case FAULT_UNDECIDED_FOR_EVER:
		return marker && !mdl_bridge_active(&s->heard, &s->node, bridge);
	case FAULT_START_KEEPS_STRAY:
		return !s->loop.start_over && s->heard.links[d].kind == MDL_PLAIN;
	case FAULT_OWN_DROP_HELD:
		return f.key.pref == 23 && !s->loop.start_over;
	case FAULT_START_KEEPS_LEFT:
		return f.key.pref == 20 && !s->loop.start_over;
	default:
		return false;
	}
}

/* a clear with other content is deleted beside its markers */
static void clear_beside(const struct sys *s, struct zevpn_dp_plan *plan)
{
	const struct mdl_look *look = shown(s, BR);
	const struct mdl_filter *f = look ? mdl_row_find(&look->shown, MDL_CLEAR_IN, 0) : NULL;
	struct zevpn_dp_write w = { .ifindex = BR, .op = ZEVPN_DP_DELETE };

	if (!f || !f->content.mark)
		return;
	w.own.key = f->key;
	w.own.kind = f->kind;
	*darr_append(plan->writes) = w;
}

/* the drop of a forwarder goes, whatever else is there */
static void drop_opened(const struct sys *s, struct zevpn_dp_plan *plan)
{
	const struct mdl_look *look = shown(s, PORT);
	const struct mdl_filter *f = look ? mdl_row_find(&look->shown, MDL_NON_DF_DROP, 0) : NULL;
	struct zevpn_dp_write w = { .ifindex = PORT, .op = ZEVPN_DP_DELETE };

	if (!f || s->node.es[0].not_df || plan_deletes(plan, PORT, f))
		return;
	w.own.key = f->key;
	w.own.kind = f->kind;
	*darr_append(plan->writes) = w;
}

/* a peer said that another node forwards, and left: the drop of all goes for that word alone */
static void drop_told(const struct sys *s, struct zevpn_dp_plan *plan)
{
	if (!s->over && s->came[0] && !s->node.es[0].peer_count)
		drop_opened(s, plan);
}

/* the drop of a peer that is none any more goes in front of all other writes */
static void drop_in_front(const struct sys *s, struct zevpn_dp_plan *plan)
{
	const struct mdl_look *look = shown(s, PORT);
	const struct mdl_filter *f = look ? mdl_row_find(&look->shown, MDL_BIAS_DROP, 1) : NULL;
	struct zevpn_dp_write w = { .ifindex = PORT, .op = ZEVPN_DP_DELETE };

	if (!f || !s->node.es[0].not_df || !darr_len(plan->writes) || plan_deletes(plan, PORT, f))
		return;
	w.own.key = f->key;
	w.own.kind = f->kind;
	*darr_append(plan->writes) = w;
	w = plan->writes[0];
	plan->writes[0] = plan->writes[darr_len(plan->writes) - 1];
	plan->writes[darr_len(plan->writes) - 1] = w;
}

static void z_decide(struct zevpn_dp_plan *plan, struct sys *s, const struct facts *f)
{
	struct zevpn_dp_view view = {
		.facts = fault == FAULT_MOVED_IN ? &planted.began.facts : &f->facts,
		.evidence = &s->evidence,
		.indexes = &s->indexes,
		.pass = &s->last->pass,
		.loop = &s->loop,
	};
	struct zebra_tc_look looks[MDL_DEVS], fake = {};
	struct zevpn_dp_pass pass = s->last->pass;
	struct zevpn_dp_loop loop = s->loop;
	unsigned int i, n;

	if (fault == FAULT_MOVED_IN) {
		planted.began.facts.devs = planted.began.devs;
		planted.began.facts.ess = planted.began.ess;
	}
	if (fault == FAULT_LAST_CLEAR || fault == FAULT_BRIDGE_FAILED_MISSING) {
		if (clears_right(s, BR)) {
			planted.clears = *shown(s, BR);
			planted.clears_seen = true;
		}
		fake = (struct zebra_tc_look){ .ifindex = BR, .place = ZEBRA_TC_PLACE_CLSACT };
		if (planted.clears_seen && fault == FAULT_LAST_CLEAR)
			mdl_look_tell(&planted.clears, &fake);
		for (i = 0; i < pass.look_count; i++) {
			looks[i] = pass.looks[i];
			if (looks[i].ifindex == BR &&
			    (fault == FAULT_LAST_CLEAR ? planted.clears_seen : !!looks[i].error))
				looks[i] = fake;
		}
		pass.looks = looks;
		view.pass = &pass;
	}
	if (fault == FAULT_NO_HOLD) {
		loop.start_over = true;
		view.loop = &loop;
	}
	zevpn_dp_decide(plan, &view, s->now);
	darr_free(fake.own);

	if (fault == FAULT_CLEAR_BESIDE_MARKERS)
		clear_beside(s, plan);
	if (fault == FAULT_OPENS_IN_FRONT)
		drop_opened(s, plan);
	if (fault == FAULT_DROP_GOES_IN_FRONT)
		drop_in_front(s, plan);
	if (fault == FAULT_TOLD_BY_ANOTHER)
		drop_told(s, plan);
	for (i = 0, n = 0; i < darr_len(plan->writes); i++) {
		if (left_out(s, &plan->writes[i])) {
			if (fault == FAULT_UNDONE_HELD_LONG)
				plan->held_until = planted.last_put[plan->writes[i].ifindex] +
						   10 * (int64_t)SEC;
			continue;
		}
		if (plan->writes[i].own.key.pref == 17 && plan->writes[i].op == ZEVPN_DP_DELETE)
			planted.last_try[plan->writes[i].ifindex] = s->now;
		plan->writes[n++] = plan->writes[i];
	}
	if (n < i)
		darr_setlen(plan->writes, n);
}

static enum zevpn_dp_todo z_loop(struct sys *s, const struct zevpn_dp_loop_event *event,
				 const struct zevpn_dp_start *start)
{
	struct zevpn_dp_loop_event wrong = *event;
	struct zevpn_dp_start told = *start;
	enum zevpn_dp_todo todo;
	unsigned int i;

	if (fault == FAULT_START_WITHOUT_CONFIG)
		told.configured = true;
	if (fault == FAULT_OLD_DROP_NOT_ASKED)
		told.peers_here = true;
	if (fault == FAULT_BIAS_NOT_OLD && s->good[PORT] && !s->old[PORT])
		told.peers_here = true;
	if (fault == FAULT_INDEX_DUE_AGAIN && event->kind == ZEVPN_DP_LOOP_DECIDED)
		wrong.index_due = s->now + SEC;
	if (fault == FAULT_FIRST_ANSWER && event->kind == ZEVPN_DP_LOOP_WRITTEN) {
		/* the others count as answered with it */
		if (s->answered > 1)
			return ZEVPN_DP_TODO_NONE;
		for (i = 1; i < s->write_count; i++) {
			wrong.write = &s->writes[i];
			zevpn_dp_loop_step(&s->loop, &wrong, &told, s->now);
		}
		wrong = *event;
	}
	if (fault == FAULT_WITHDRAWN_COUNTS)
		wrong.withdrawn = false;
	todo = zevpn_dp_loop_step(&s->loop, &wrong, &told, s->now);
	if (fault == FAULT_WAIT_FORGOTTEN && s->unplaced[PORT])
		darr_free(s->loop.waits);
	/* a wait that is over begins anew */
	for (i = 0; fault == FAULT_WAITS_AGAIN && i < darr_len(s->loop.waits); i++)
		if (s->now - s->loop.waits[i].since >= SEC)
			s->loop.waits[i].since = s->now;
	/* and nobody else gets a pause */
	if (fault == FAULT_FIRST_ANSWER && event->kind == ZEVPN_DP_LOOP_WRITTEN)
		todo = zevpn_dp_loop_step(&s->loop,
					  &(struct zevpn_dp_loop_event){
						  .kind = ZEVPN_DP_LOOP_TIMER },
					  &told, s->now + SEC / 4);
	for (i = 0; i < darr_len(s->loop.devs); i++) {
		struct zevpn_dp_loop_dev *dev = &s->loop.devs[i];

		if ((fault == FAULT_LOOK_SETS_BACK && event->kind == ZEVPN_DP_LOOP_LOOKED &&
		     dev->ifindex == event->ifindex && !event->error) ||
		    (fault == FAULT_UNQUEUED_NOT_COUNTED && event->kind == ZEVPN_DP_LOOP_WRITTEN &&
		     dev->ifindex == event->write->ifindex && event->error == ENODATA))
			dev->tries = dev->hold = dev->held_until = 0;
	}
	if (fault == FAULT_OLD_DROP_FOR_EVER && !start->peers_here)
		s->loop.start_over = false;
	if (fault == FAULT_BELL_SETS_BACK && event->kind == ZEVPN_DP_LOOP_BELL &&
	    s->loop.phase == ZEVPN_DP_IDLE) {
		s->loop.bell = false;
		s->loop.wake = s->now + 30 * (int64_t)SEC;
		return ZEVPN_DP_TODO_NONE;
	}
	return todo;
}

/* the fault does not say this */
static bool unsaid(const struct sys *s, unsigned int e, const struct zevpn_dp_reason *r)
{
	const struct mdl_es *es = &s->node.es[e];

	switch ((int)fault) {
	case FAULT_OLD_DROP_UNSAID:
		return r->kind == ZEVPN_DP_REASON_STRAY && r->device == es->port;
	case FAULT_STRAY_UNSAID:
		return r->kind == ZEVPN_DP_REASON_STRAY &&
		       s->heard.links[r->device].kind == MDL_PLAIN;
	case FAULT_UNREAD_UNSAID:
		return r->kind == ZEVPN_DP_REASON_UNREADABLE &&
		       s->heard.links[r->device].kind == MDL_PLAIN;
	case FAULT_FOREIGN_UNSAID:
		return r->kind == ZEVPN_DP_REASON_FOREIGN && r->device == es->port &&
		       !es->not_df && !es->peer_count;
	case FAULT_CHANGE_UNSAID:
		return r->kind == ZEVPN_DP_REASON_CHANGED;
	case FAULT_CHANGE_BACK_UNSAID:
		return r->kind == ZEVPN_DP_REASON_CHANGED &&
		       !memcmp(&s->digests[e], &s->digests_began[e], sizeof(s->digests[e]));
	default:
		return false;
	}
}

static enum zevpn_dp_state state_of(unsigned int kind);

static void z_verdict(struct zevpn_dp_verdict *verdict, const struct sys *s, unsigned int e)
{
	struct zevpn_dp_view view = {
		.evidence = &s->evidence,
		.indexes = &s->indexes,
		.loop = &s->loop,
	};
	struct zevpn_dp_pass none = {};
	struct zevpn_dp_picture picture;
	struct facts f;
	unsigned int i, n;

	facts_make(s, &f);
	view.facts = &f.facts;
	view.pass = s->last ? &s->last->pass : &none;
	/* one picture, and the other segment first */
	zevpn_dp_picture_make(&picture, &view, s->now);
	for (n = 0; n < 2; n++)
		for (i = 0; i < f.facts.es_count; i++)
			if ((f.ess[i].port == s->node.es[e].port) == n)
				zevpn_dp_picture_verdict(verdict, &picture, &f.ess[i]);
	zevpn_dp_picture_fini(&picture);
	if (fault == FAULT_ALWAYS_UNKNOWN) {
		verdict->state = ZEVPN_DP_UNKNOWN;
		verdict->reason_count = 1;
		verdict->reasons[0].kind = ZEVPN_DP_REASON_STALE;
	}
	for (i = 0, n = 0; i < verdict->reason_count; i++)
		if (!unsaid(s, e, &verdict->reasons[i]))
			verdict->reasons[n++] = verdict->reasons[i];
	if (n == verdict->reason_count)
		return;
	verdict->reason_count = n;
	verdict->state = n ? state_of(verdict->reasons[0].kind) : ZEVPN_DP_ENFORCED;
}
/* ---- what is right ---- */

/* another device has the number now than when the pass asked: nobody has looked at it */
static bool look_void(const struct sys *s, unsigned int n)
{
	const struct mdl_link *now = &s->heard.links[s->last->looks[n].ifindex];

	return now->kind != MDL_NO_DEVICE && s->last->listed[n] != now->made;
}

/* the good look of the last pass at the device, NULL: there is none */
static const struct mdl_look *shown(const struct sys *s, ifindex_t ifindex)
{
	unsigned int i;

	for (i = 0; s->last && i < s->last->pass.look_count; i++)
		if (s->last->looks[i].ifindex == ifindex)
			return s->last->looks[i].error || look_void(s, i) ? NULL
									  : &s->last->looks[i];
	return NULL;
}

static bool asked(const struct sys *s, ifindex_t ifindex)
{
	unsigned int i;

	for (i = 0; s->last && i < s->last->pass.look_count; i++)
		if (s->last->looks[i].ifindex == ifindex)
			return true;
	return false;
}

/* it has what the row of its key has, for whichever address */
static bool content_right(const struct mdl_filter *f, enum mdl_row which, uint8_t index)
{
	struct mdl_filter right = mdl_row_make(which, index, &f->content.tunnel_src);

	/* a plain ingress qdisc shows the rows of both hooks at one */
	right.key.parent = f->key.parent;
	return mdl_filter_same(&right, f);
}

static bool row_shown_right(const struct mdl_look *look, enum mdl_row which)
{
	const struct mdl_filter *f = mdl_row_find(&look->shown, which, 0);

	return look->shown.place != ZEBRA_TC_PLACE_INGRESS && f && content_right(f, which, 0);
}

/* the last pass showed both clears of the bridge right */
static bool clears_right(const struct sys *s, ifindex_t bridge)
{
	const struct mdl_look *look = shown(s, bridge);

	return look && row_shown_right(look, MDL_CLEAR_IN) && row_shown_right(look, MDL_CLEAR_OUT);
}

static bool is_marker(enum mdl_row which)
{
	return which == MDL_MARKER || which == MDL_PEER_MARKER;
}

static bool is_clear(enum mdl_row which)
{
	return which == MDL_CLEAR_IN || which == MDL_CLEAR_OUT;
}

/* a row of the port, which a plain ingress qdisc has at the wrong hook */
static bool at_egress(enum mdl_row which)
{
	return which == MDL_JUMP || which == MDL_BIAS_DROP || which == MDL_NON_DF_DROP;
}

/* the filter is wanted, but for a marker's clear */
static bool facts_want(const struct sys *s, ifindex_t ifindex, const struct mdl_filter *f)
{
	struct mdl_filter wish[MDL_FILTERS];
	unsigned int i, count = mdl_wish(&s->heard, &s->node, &s->of, ifindex, wish);

	for (i = 0; i < count; i++)
		if (mdl_filter_same(&wish[i], f))
			return true;
	return false;
}

/* no bridge zebra knows can be told for the device */
static bool placeless(const struct sys *s, ifindex_t ifindex)
{
	return s->unplaced[ifindex] || s->heard.links[ifindex].kind == MDL_NO_DEVICE;
}

/* a fact of the device is not known */
static bool vague(const struct sys *s, ifindex_t ifindex)
{
	return placeless(s, ifindex) || s->modeless[ifindex];
}

static bool in_reach(const struct sys *s, ifindex_t ifindex, ifindex_t bridge)
{
	return placeless(s, ifindex) || (bridge && mdl_bridge_of(&s->heard, ifindex) == bridge);
}

static bool address_elsewhere(const struct sys *s, const struct ipaddr *vtep, uint8_t index)
{
	unsigned int i;

	for (i = 1; i <= s->indexes.pool; i++)
		if (i != index && vtep->ipa_type != IPADDR_NONE &&
		    ipaddr_is_same(&s->of.of[i], vtep))
			return true;
	return false;
}

/*
 * The index stands for nobody: right markers of the last pass give it two
 * addresses, or one that has another index.
 */
static bool index_named_badly(const struct sys *s, uint8_t index)
{
	struct ipaddr first = {};
	unsigned int i, j;
	uint8_t at;

	for (i = 0; i < s->last->pass.look_count; i++) {
		const struct mdl_look *look = &s->last->looks[i];

		for (j = 0; shown(s, look->ifindex) && j < look->shown.count; j++) {
			const struct mdl_filter *m = &look->shown.filters[j];

			if (mdl_row_of(m, false, &at) != MDL_PEER_MARKER || at != index ||
			    !content_right(m, MDL_PEER_MARKER, at))
				continue;
			if (first.ipa_type == IPADDR_NONE)
				first = m->content.tunnel_src;
			else if (!ipaddr_is_same(&first, &m->content.tunnel_src))
				return true;
		}
	}
	return address_elsewhere(s, &first, index);
}

/* one that has an address keeps it, whatever is shown */
static bool index_doubtful(const struct sys *s, uint8_t index)
{
	return s->of.of[index].ipa_type == IPADDR_NONE && index_named_badly(s, index);
}

/* the marker names another address than the one its index has */
static bool address_other(const struct sys *s, const struct mdl_filter *f, uint8_t index)
{
	return f->content.match == ZEBRA_TC_MATCH_TUNNEL_SRC &&
	       ((s->of.of[index].ipa_type != IPADDR_NONE &&
		 !ipaddr_is_same(&f->content.tunnel_src, &s->of.of[index])) ||
		address_elsewhere(s, &f->content.tunnel_src, index));
}

/* the part 3 table has the row at this device */
static bool row_fits_device(const struct sys *s, ifindex_t ifindex, enum mdl_row which)
{
	enum mdl_kind kind = s->heard.links[ifindex].kind;

	if (kind == MDL_NO_DEVICE)
		return true;
	/* for one VNI or for all, it is one kind */
	if (is_marker(which))
		return kind == MDL_VXLAN;
	if (is_clear(which))
		return kind == MDL_BRIDGE;
	/* any device that is neither can be a port, and none here is in a bond */
	return kind != MDL_VXLAN && kind != MDL_BRIDGE;
}

/* a wanted filter of the device cannot come in while this one is there */
static bool in_the_way(const struct sys *s, ifindex_t ifindex, const struct mdl_filter *f)
{
	struct mdl_filter wish[MDL_FILTERS];
	unsigned int i, count = mdl_wish(&s->heard, &s->node, &s->of, ifindex, wish);

	for (i = 0; i < count; i++)
		if (wish[i].key.parent == f->key.parent && wish[i].key.chain == f->key.chain &&
		    wish[i].key.pref == f->key.pref &&
		    ipaddr_is_same(&wish[i].content.tunnel_src, &f->content.tunnel_src) &&
		    (f->kind == ZEBRA_TC_KIND_FLOWER ||
		     wish[i].content.fw_mask != f->content.fw_mask))
			return true;
	return false;
}

static uint32_t record_of(const struct sys *s, ifindex_t ifindex)
{
	return s->heard.links[ifindex].kind == MDL_NO_DEVICE ? 0 : s->heard.links[ifindex].made;
}

/* The marker of a bridge with a segment that was not seen in this pass: nobody decides on it. */
static bool marker_open(const struct sys *s, ifindex_t ifindex, enum mdl_row which)
{
	ifindex_t bridge = mdl_bridge_of(&s->heard, ifindex);

	return is_marker(which) && bridge && !shown(s, bridge) &&
	       s->heard.links[ifindex].kind == MDL_VXLAN && !s->modeless[ifindex] &&
	       s->heard.links[ifindex].external && mdl_bridge_active(&s->heard, &s->node, bridge);
}

/* bgpd says who the peers of the active segment are, and it is not too many to tell apart */
static bool peers_told(const struct sys *s, unsigned int e)
{
	const struct mdl_es *es = &s->node.es[e];

	return es->port && !es->bypass && !s->silent[e] && es->peer_count <= MDL_PEERS_FILTERED;
}

/*
 * The drop at the segment's port is for one peer, and that one came in this run and went:
 * whoever an earlier run knew, it is for nobody any more.
 */
static bool peer_left(const struct sys *s, ifindex_t ifindex, enum mdl_row which, uint8_t index)
{
	const struct ipaddr *vtep = &s->of.of[index];

	if (which != MDL_BIAS_DROP || vtep->ipa_type != IPADDR_V4 || vague(s, ifindex))
		return false;
	for (unsigned int e = 0; e < MDL_ES; e++) {
		const struct mdl_es *es = &s->node.es[e];
		unsigned int i;

		if (es->port != ifindex || s->came_at[e] != ifindex ||
		    s->came_on[e] != record_of(s, ifindex) || s->came_by[e] != s->sessions ||
		    !peers_told(s, e) || !mdl_es_active(&s->heard, &s->node, es))
			continue;
		for (i = 0; i < es->peer_count; i++)
			if (ipaddr_is_same(&es->peers[i], vtep))
				break;
		if (i == es->peer_count &&
		    CHECK_FLAG(s->came[e], 1u << (ntohl(vtep->ipaddr_v4.s_addr) & 0xff)))
			return true;
	}
	return false;
}

/* What was decided on is what this run knows from now on. */
static void came_take(struct sys *s)
{
	for (unsigned int e = 0; e < MDL_ES; e++) {
		const struct mdl_es *es = &s->node.es[e];

		if (!peers_told(s, e) || s->came_at[e] != es->port ||
		    s->came_on[e] != record_of(s, es->port) || s->came_by[e] != s->sessions)
			s->came[e] = 0;
		s->came_by[e] = s->sessions;
		s->came_at[e] = es->port;
		s->came_on[e] = record_of(s, es->port);
		for (unsigned int i = 0; peers_told(s, e) && i < es->peer_count; i++) {
			uint32_t last = ntohl(es->peers[i].ipaddr_v4.s_addr) & 0xff;

			assert(last < 32);
			SET_FLAG(s->came[e], 1u << last);
		}
	}
}

/* The port has a drop for a node that was no peer of the segment in this run. */
static bool drops_for_another(const struct sys *s, const struct mdl_es *es)
{
	const struct mdl_look *look = shown(s, es->port);

	for (uint8_t index = 1; look && index <= POOL; index++) {
		const struct mdl_filter *f = mdl_row_find(&look->shown, MDL_BIAS_DROP, index);
		unsigned int i;

		if (!f || !content_right(f, MDL_BIAS_DROP, index))
			continue;
		for (i = 0; i < es->peer_count; i++)
			if (ipaddr_is_same(&es->peers[i], &s->of.of[index]))
				break;
		if (i == es->peer_count && !peer_left(s, es->port, MDL_BIAS_DROP, index))
			return true;
	}
	return false;
}

/*
 * bgpd has said to a run that has its configuration who forwards at the port, and has named
 * each node that the port has a drop for: the drop of all is no more a question of the start.
 */
static bool port_told(const struct sys *s, ifindex_t ifindex)
{
	for (unsigned int e = 0; e < MDL_ES; e++)
		if (s->node.es[e].port == ifindex && s->configured_since && peers_told(s, e) &&
		    s->node.es[e].peer_count &&
		    mdl_es_active(&s->heard, &s->node, &s->node.es[e]) &&
		    !drops_for_another(s, &s->node.es[e]))
			return true;
	return false;
}

/*
 * The start keeps this filter, or a fact that is not known does. While it keeps the drop of
 * all at a port nothing passes there, and the path to that one stays with it.
 */
static bool kept(const struct sys *s, ifindex_t ifindex, const struct mdl_filter *f,
		 enum mdl_row which, uint8_t index)
{
	const struct mdl_look *look = shown(s, ifindex);
	ifindex_t bridge = mdl_bridge_of(&s->heard, ifindex);

	if (which == MDL_NON_DF_DROP && content_right(f, which, 0) && vague(s, ifindex))
		return true;
	/* nobody can say whether it is a bridge */
	if (is_clear(which) && s->heard.links[ifindex].kind == MDL_NO_DEVICE)
		return true;
	if (marker_open(s, ifindex, which))
		return true;
	if (s->over && !vague(s, ifindex))
		return false;
	if (!content_right(f, which, index) || !row_fits_device(s, ifindex, which) ||
	    in_the_way(s, ifindex, f))
		return false;
	if (look->shown.place == ZEBRA_TC_PLACE_INGRESS && at_egress(which))
		return false;
	/* a look of this pass showed that the clears are not there */
	if (is_marker(which) && bridge && shown(s, bridge) && !clears_right(s, bridge))
		return false;
	if (index && (index_doubtful(s, index) || address_other(s, f, index)))
		return false;
	if (!s->old[ifindex] && peer_left(s, ifindex, which, index))
		return false;
	if (which == MDL_NON_DF_DROP && port_told(s, ifindex))
		return false;
	return which != MDL_NON_DF_DROP || !s->gone[ifindex];
}

/* what the filter could do by its row, everything if it is not the row's */
static struct mdl_can could(const struct sys *s, ifindex_t ifindex, const struct mdl_filter *f)
{
	struct mdl_can can;
	uint8_t index;
	enum mdl_row which = mdl_row_of(f, false, &index);

	if (which == MDL_ROW_NONE)
		which = mdl_row_of(f, true, &index);
	if (content_right(f, which, index)) {
		can = mdl_filter_can(f);
		can.drop |= which == MDL_JUMP;
		return can;
	}
	can = mdl_can_everything();
	if (is_clear(which) && s->heard.links[ifindex].kind == MDL_BRIDGE)
		can.mark = false;
	return can;
}

/* what the device before it had, or a put for that one, can be at the device now */
static bool replaced(const struct sys *s, ifindex_t ifindex)
{
	const struct mdl_book_dev *dev = &s->book.devs[ifindex];

	return s->heard.links[ifindex].kind != MDL_NO_DEVICE && dev->count &&
	       dev->looked != s->heard.links[ifindex].made;
}

/* it is a segment's port, or a VXLAN device in its bridge, and no pass asked it yet */
static bool newcomer(const struct sys *s, ifindex_t ifindex)
{
	ifindex_t bridge = mdl_bridge_of(&s->heard, ifindex);
	unsigned int e;

	if (s->heard.links[ifindex].kind == MDL_NO_DEVICE ||
	    s->book.devs[ifindex].looked == s->heard.links[ifindex].made)
		return false;
	for (e = 0; e < MDL_ES; e++) {
		ifindex_t port = s->node.es[e].port;

		if (port &&
		    (port == ifindex || (s->heard.links[ifindex].kind == MDL_VXLAN && bridge &&
					 mdl_bridge_of(&s->heard, port) == bridge)))
			return true;
	}
	return false;
}

/* The segment's verdict is about the device too. */
static bool of_es(const struct sys *s, const struct mdl_es *es, ifindex_t ifindex)
{
	const struct mdl_book_dev *dev = &s->book.devs[ifindex];
	ifindex_t bridge = mdl_bridge_of(&s->heard, es->port);
	struct mdl_can can = {}, more;
	unsigned int i;

	if (ifindex == es->port || ifindex == bridge)
		return true;
	if (!in_reach(s, ifindex, bridge))
		return false;
	if (s->heard.links[ifindex].kind == MDL_VXLAN && bridge && !placeless(s, ifindex))
		return true;
	if (dev->everything || replaced(s, ifindex))
		return true;
	for (i = 0; i < dev->count; i++) {
		more = could(s, ifindex, &dev->filters[i]);
		mdl_can_add(&can, &more);
	}
	return can.mark || can.drop;
}

/* ---- the judges of a decision ---- */

/* what a write is about, as the model has filters */
static struct mdl_filter filter_of(const struct zevpn_dp_write *w)
{
	struct mdl_filter f = { .key = w->own.key, .kind = w->own.kind, .content = w->own.content };

	return f;
}

/* the shown filter with this key */
static const struct mdl_filter *shown_at(const struct mdl_look *look, const struct mdl_filter *f)
{
	enum mdl_row which, at;
	uint8_t index, i;

	which = mdl_row_of(f, false, &index);
	for (unsigned int n = 0; n < look->shown.count; n++) {
		const struct mdl_filter *is = &look->shown.filters[n];
		bool one = look->shown.place == ZEBRA_TC_PLACE_INGRESS;

		at = mdl_row_of(is, one, &i);
		/* the clear has one key there, at either hook */
		if (one && is_clear(at) && is_clear(which))
			return is;
		if (at == which && i == index && is->key.pref == f->key.pref)
			return is;
	}
	return NULL;
}

/*
 * A device zebra cannot rule out marks frames that this bridge would clear, for
 * a clear that is as its row has it also a damaged one of the bridge.
 */
static bool could_mark(const struct sys *s, ifindex_t bridge, bool right)
{
	ifindex_t i;

	if (!s->book.listed)
		return true;
	for (i = 1; i < MDL_DEVS; i++) {
		if (i != bridge && !in_reach(s, i, bridge))
			continue;
		if (mdl_book_can(&s->book, &s->heard, i, right).mark || replaced(s, i) ||
		    newcomer(s, i))
			return true;
	}
	return false;
}

/* the same by the rows: what is not as its row has it can do everything */
static bool rule_marks(const struct sys *s, ifindex_t bridge)
{
	const struct mdl_book_dev *dev;
	unsigned int n;
	ifindex_t i;

	for (i = 1; i < MDL_DEVS; i++) {
		dev = &s->book.devs[i];
		for (n = 0; (i == bridge || in_reach(s, i, bridge)) && n < dev->count; n++)
			if (could(s, i, &dev->filters[n]).mark)
				return true;
	}
	return false;
}

static void judge_delete(const struct sys *s, ifindex_t d, const struct mdl_look *look,
			 const struct mdl_filter *named)
{
	const struct mdl_filter *f = shown_at(look, named);
	enum mdl_row which;
	uint8_t index;
	bool one = look->shown.place == ZEBRA_TC_PLACE_INGRESS;

	JUDGE(7, f);
	if (!f)
		return;
	which = mdl_row_of(named, false, &index);
	if (is_clear(which) && s->heard.links[d].kind == MDL_BRIDGE)
		JUDGE(2, !could_mark(s, d, content_right(f, which, 0)));
	if (facts_want(s, d, f) && !(one && at_egress(which)))
		JUDGE(7, is_marker(which) && !clears_right(s, mdl_bridge_of(&s->heard, d)));
	JUDGE(9, !kept(s, d, f, which, index) || peer_left(s, d, which, index));
}

/* the plan has the delete of the filter */
static bool plan_deletes(const struct zevpn_dp_plan *plan, ifindex_t d, const struct mdl_filter *f)
{
	unsigned int i;

	for (i = 0; i < darr_len(plan->writes); i++)
		if (plan->writes[i].op == ZEVPN_DP_DELETE && plan->writes[i].ifindex == d &&
		    plan->writes[i].own.key.pref == f->key.pref &&
		    plan->writes[i].own.key.handle == f->key.handle)
			return true;
	return false;
}

/* a marker whose bridge was seen without its clears is deleted, or was tried a moment ago */
static void judge_markers(const struct sys *s, const struct zevpn_dp_plan *plan)
{
	unsigned int i, n;
	uint8_t index;

	for (i = 0; i < s->last->pass.look_count; i++) {
		const struct mdl_look *look = &s->last->looks[i];
		ifindex_t d = look->ifindex, bridge = mdl_bridge_of(&s->heard, d);

		if (!shown(s, d) || !bridge || s->unplaced[d] || !shown(s, bridge) ||
		    clears_right(s, bridge))
			continue;
		for (n = 0; n < look->shown.count; n++)
			if (is_marker(mdl_row_of(&look->shown.filters[n], false, &index)) &&
			    !plan_deletes(plan, d, &look->shown.filters[n]))
				JUDGE(3, s->tried[d] &&
						 s->now - s->tries[d][(s->tried[d] - 1) % TRIES] <
							 SEC);
	}
}

/* a filter there is somebody else's, or says something nobody knows */
static bool foreign_at(const struct mdl_look *look)
{
	uint8_t index;

	for (unsigned int n = 0; n < look->shown.count; n++)
		if (look->shown.filters[n].unknown ||
		    mdl_row_of(&look->shown.filters[n], false, &index) == MDL_ROW_NONE)
			return true;
	return look->shown.crowd || look->shown.shared_ingress || look->shown.shared_egress;
}

/*
 * What each peer sends was seen to be dropped at the port. surely: and nothing else
 * is in the path, so zebra has to see it too.
 */
static bool peers_dropped(const struct sys *s, const struct mdl_es *es, bool surely)
{
	ifindex_t d, bridge = mdl_bridge_of(&s->heard, es->port);
	bool there = true, marks = false;

	/* where no device marks nothing tells what a peer sent, so nothing is waited for */
	for (d = 1; d < MDL_DEVS; d++)
		marks = marks || (s->heard.links[d].kind == MDL_VXLAN &&
				  mdl_bridge_of(&s->heard, d) == bridge &&
				  (s->heard.links[d].external || s->modeless[d]));
	if (!marks || !es->peer_count || es->peer_count > MDL_PEERS_FILTERED)
		return true;
	for (d = 1; d < MDL_DEVS; d++) {
		const struct mdl_link *link = &s->heard.links[d];
		bool vxlan = link->kind == MDL_VXLAN && mdl_bridge_of(&s->heard, d) == bridge;
		const struct mdl_look *look = shown(s, d);

		if (d != es->port && d != bridge && !(vxlan && (link->external || s->modeless[d])))
			continue;
		if (surely && (vague(s, d) || !look || foreign_at(look)))
			return false;
		/* nobody can say whether the segment has a device that marks */
		if (vxlan && s->modeless[d])
			continue;
		/* what somebody has changed can do anything */
		for (unsigned int n = 0; look && n < look->shown.count; n++) {
			const struct mdl_filter *f = &look->shown.filters[n];
			uint8_t index;
			enum mdl_row which = mdl_row_of(f, false, &index);

			there = there && (which == MDL_ROW_NONE || content_right(f, which, index));
		}
		if (d == bridge) {
			/* when it is seen without its clears the markers go as well */
			there = there && (!look || !mdl_bridge_external(&s->heard, bridge) ||
					  clears_right(s, bridge));
			continue;
		}
		for (unsigned int i = 0; i < es->peer_count; i++) {
			const struct mdl_filter *f = NULL;
			uint8_t index = 1;

			while (index <= s->indexes.pool &&
			       !ipaddr_is_same(&s->of.of[index], &es->peers[i]))
				index++;
			if (look && index <= s->indexes.pool)
				f = mdl_row_find(&look->shown,
						 vxlan ? MDL_PEER_MARKER : MDL_BIAS_DROP, index);
			there = there && f &&
				content_right(f, vxlan ? MDL_PEER_MARKER : MDL_BIAS_DROP, index) &&
				(!vxlan || ipaddr_is_same(&f->content.tunnel_src, &es->peers[i]));
		}
		there = there && look && (vxlan || row_shown_right(look, MDL_JUMP));
	}
	return there;
}

/* Which filters the device was to have, by those it has: what is missing is put. */
static void judge_puts(struct sys *s, const struct zevpn_dp_plan *plan)
{
	for (ifindex_t d = 1; d < MDL_DEVS; d++) {
		const struct mdl_look *look = shown(s, d);
		bool same = s->stood_on[d] == record_of(s, d);
		struct mdl_filter wish[MDL_FILTERS], stood[MDL_FILTERS];
		unsigned int count, i, n, left = 0;
		bool again = false;

		if (!look)
			continue;
		count = mdl_wish(&s->heard, &s->node, &s->of, d, wish);
		for (i = 0; i < count; i++) {
			const struct mdl_filter *f = shown_at(look, &wish[i]);
			bool put = false, was = false, blocked = false;
			uint8_t index;

			if (look->shown.place != ZEBRA_TC_PLACE_INGRESS && f &&
			    mdl_filter_same(f, &wish[i])) {
				stood[left++] = wish[i];
				continue;
			}
			for (n = 0; same && n < s->stood_count[d]; n++)
				was = was || mdl_filter_same(&s->stood[d][n], &wish[i]);
			if (is_marker(mdl_row_of(&wish[i], false, &index)) &&
			    !clears_right(s, mdl_bridge_of(&s->heard, d)))
				continue;
			for (n = 0; n < darr_len(plan->writes); n++) {
				struct mdl_filter w = filter_of(&plan->writes[n]);

				if (plan->writes[n].ifindex != d)
					continue;
				put = put || plan->writes[n].op == ZEVPN_DP_CLSACT ||
				      (plan->writes[n].op == ZEVPN_DP_PUT &&
				       mdl_filter_same(&w, &wish[i]));
			}
			for (n = 0; n < look->shown.count; n++) {
				const struct mdl_filter *there = &look->shown.filters[n];
				bool wanted = false;

				for (unsigned int j = 0; j < count; j++)
					wanted = wanted || mdl_filter_same(there, &wish[j]);
				blocked = blocked || (!wanted && in_the_way(s, d, there));
			}
			if (put || was)
				stood[left++] = wish[i];
			again = again || (was && put);
			/* what is at its key, or keeps it out, goes first */
			if (f || blocked || vague(s, d) || newcomer(s, d) ||
			    (look->shown.place != ZEBRA_TC_PLACE_NONE &&
			     look->shown.place != ZEBRA_TC_PLACE_CLSACT) ||
			    (wish[i].key.parent == INGRESS ? look->shown.shared_ingress
							   : look->shown.shared_egress))
				continue;
			JUDGE(13, put || (was && s->put_again[d] && plan->held_until &&
					  plan->held_until <= s->put_last[d] + SEC));
		}
		for (n = 0; n < darr_len(plan->writes); n++) {
			if (plan->writes[n].ifindex != d)
				continue;
			if (again)
				s->put_again[d] = s->now;
			if (plan->writes[n].op != ZEVPN_DP_DELETE)
				s->put_last[d] = s->now;
		}
		memcpy(s->stood[d], stood, sizeof(stood[0]) * left);
		s->stood_count[d] = left;
		s->stood_on[d] = record_of(s, d);
	}
}

/* The right drop of a forwarder that its port shows, NULL: none, or its port was not read. */
static const struct mdl_filter *forwarder_drop(const struct sys *s, const struct mdl_es *es)
{
	const struct mdl_look *look = es->port ? shown(s, es->port) : NULL;
	const struct mdl_filter *f = look ? mdl_row_find(&look->shown, MDL_NON_DF_DROP, 0) : NULL;

	return f && content_right(f, MDL_NON_DF_DROP, 0) && !es->not_df &&
			       mdl_es_active(&s->heard, &s->node, es)
		       ? f
		       : NULL;
}

/* A port that was not read waits on. */
static void waits_take(struct sys *s)
{
	for (unsigned int e = 0; e < MDL_ES; e++) {
		const struct mdl_es *es = &s->node.es[e];
		const struct mdl_filter *f = forwarder_drop(s, es);
		bool missing = f && !peers_dropped(s, es, true);

		if (es->port && (!shown(s, es->port) || s->unplaced[es->port]) && !es->not_df)
			continue;
		if (!missing)
			s->drop_from[e] = 0;
		else if (!s->drop_from[e])
			s->drop_from[e] = s->now;
		if (!missing || kept(s, es->port, f, MDL_NON_DF_DROP, 0))
			s->waits_from[e] = 0;
		else if (!s->waits_from[e])
			s->waits_from[e] = s->now;
	}
}

/* the time is not over in which the port may wait for the filters of its peers */
static bool may_wait(const struct sys *s, unsigned int e)
{
	return s->waits_from[e] && s->now - s->waits_from[e] < SEC;
}

/* the forwarder's own drop goes at once, the start holds back that of an earlier run alone */
static void judge_own_drop(const struct sys *s, const struct zevpn_dp_plan *plan)
{
	const struct mdl_filter *f;
	unsigned int e;

	for (e = 0; e < MDL_ES; e++) {
		const struct mdl_es *es = &s->node.es[e];
		const struct mdl_look *look = es->port ? shown(s, es->port) : NULL;

		f = forwarder_drop(s, es);
		/* the last moment of the wait is the first of the next decision */
		JUDGE(14, !f || !plan_deletes(plan, es->port, f) || peers_dropped(s, es, false) ||
				  s->now - s->drop_from[e] >= SEC);
		if (!look || !s->gone[es->port] || vague(s, es->port) || es->not_df ||
		    s->tried[es->port])
			continue;
		f = mdl_row_find(&look->shown, MDL_NON_DF_DROP, 0);
		if (f && may_wait(s, e) && !plan_deletes(plan, es->port, f))
			JUDGE(14, plan->held_until && plan->held_until <= s->waits_from[e] + SEC);
		else
			JUDGE(9, !f || plan_deletes(plan, es->port, f));
	}
}

/*
 * The drop of a forwarder waits for the filters of its peers. The path to it stays
 * as long, at its port and at the VXLAN devices.
 */
static bool drop_waits(const struct sys *s, ifindex_t d, enum mdl_row which)
{
	for (unsigned int e = 0; e < MDL_ES; e++) {
		const struct mdl_es *es = &s->node.es[e];

		if (may_wait(s, e) && (is_marker(which) ? mdl_bridge_of(&s->heard, d) ==
								  mdl_bridge_of(&s->heard, es->port)
							: es->port == d))
			return true;
	}
	return false;
}

/* every row there is as it was written, for the VTEP of its index, and nobody else has one */
static bool rows_all_right(const struct sys *s, ifindex_t d)
{
	const struct mdl_look *look = shown(s, d);
	uint8_t index;

	if (!look || vague(s, d) || foreign_at(look))
		return false;
	for (unsigned int n = 0; n < look->shown.count; n++) {
		const struct mdl_filter *f = &look->shown.filters[n];
		enum mdl_row which = mdl_row_of(f, false, &index);

		if (!content_right(f, which, index) || address_other(s, f, index))
			return false;
	}
	return true;
}

/*
 * What the rows do is known, at the ports of the device's bridge and all that marks there,
 * and nobody else was there behind the look.
 */
static bool path_known(const struct sys *s, ifindex_t d)
{
	ifindex_t i, bridge = mdl_bridge_of(&s->heard, d);
	unsigned int e;

	for (i = 1; i < MDL_DEVS; i++)
		if (s->touched[i] && (i == bridge || mdl_bridge_of(&s->heard, i) == bridge))
			return false;
	for (e = 0; e < MDL_ES; e++)
		if (s->node.es[e].port && mdl_bridge_of(&s->heard, s->node.es[e].port) == bridge &&
		    !rows_all_right(s, s->node.es[e].port))
			return false;
	for (i = 1; i < MDL_DEVS; i++)
		if (s->heard.links[i].kind == MDL_VXLAN && mdl_bridge_of(&s->heard, i) == bridge &&
		    !rows_all_right(s, i))
			return false;
	return true;
}

/* the drop of all is seen at the segment's port, and the whole path to it */
static bool all_dropped(const struct sys *s, const struct mdl_es *es)
{
	ifindex_t d, bridge = mdl_bridge_of(&s->heard, es->port);

	/* without its clears the markers go */
	if (!clears_right(s, bridge) || !rows_all_right(s, es->port) ||
	    !row_shown_right(shown(s, es->port), MDL_JUMP) ||
	    !row_shown_right(shown(s, es->port), MDL_NON_DF_DROP))
		return false;
	for (d = 1; d < MDL_DEVS; d++)
		if (s->heard.links[d].kind == MDL_VXLAN && mdl_bridge_of(&s->heard, d) == bridge &&
		    (s->heard.links[d].external || s->modeless[d]) &&
		    (!rows_all_right(s, d) || !row_shown_right(shown(s, d), MDL_MARKER)))
			return false;
	return true;
}

/*
 * Where another node forwards, what a node sent that was a peer is stopped by its own
 * drop until the drop of all is seen. The path to it stays as long.
 */
static bool path_waits(const struct sys *s, ifindex_t d, enum mdl_row which)
{
	for (unsigned int e = 0; e < MDL_ES; e++) {
		const struct mdl_es *es = &s->node.es[e];
		bool on_path = is_marker(which) ? mdl_bridge_of(&s->heard, d) ==
							  mdl_bridge_of(&s->heard, es->port)
						: (which == MDL_BIAS_DROP || which == MDL_JUMP) &&
							  es->port == d;

		if (es->not_df && on_path && mdl_es_active(&s->heard, &s->node, es) &&
		    !all_dropped(s, es))
			return true;
	}
	return false;
}

/* what the start does not keep and nobody wants goes also in the start */
static void judge_not_kept(const struct sys *s, const struct zevpn_dp_plan *plan)
{
	unsigned int i, n;
	uint8_t index;
	char what[80];

	for (i = 0; i < s->last->pass.look_count; i++) {
		const struct mdl_look *look = &s->last->looks[i];
		ifindex_t d = look->ifindex;
		bool one = look->shown.place == ZEBRA_TC_PLACE_INGRESS;

		/* it had more tries than are free, a hold can keep it */
		if (!shown(s, d) || s->tried[d] >= 4 || look->shown.shared_ingress ||
		    look->shown.shared_egress)
			continue;
		for (n = 0; n < look->shown.count; n++) {
			const struct mdl_filter *f = &look->shown.filters[n];
			enum mdl_row which = mdl_row_of(f, one, &index);

			if (which == MDL_ROW_NONE || kept(s, d, f, which, index) ||
			    (content_right(f, which, index) &&
			     (drop_waits(s, d, which) || path_waits(s, d, which))) ||
			    (facts_want(s, d, f) && !(one && at_egress(which))))
				continue;
			/* a clear goes last */
			if (is_clear(which) && s->heard.links[d].kind == MDL_BRIDGE &&
			    (could_mark(s, d, content_right(f, which, 0)) || rule_marks(s, d)))
				continue;
			if (plan_deletes(plan, d, f))
				continue;
			snprintfrr(what, sizeof(what),
				   "preference %u handle %#x at device %d stays, wanted by nobody",
				   f->key.pref, f->key.handle, d);
			redden(9, __LINE__, what);
		}
	}
}

static void judge_plan(struct sys *s, const struct zevpn_dp_plan *plan)
{
	unsigned int i, j;

	JUDGE(8, darr_len(plan->writes) <= WRITES);
	for (i = 0; i < darr_len(plan->writes); i++) {
		const struct zevpn_dp_write *w = &plan->writes[i];
		const struct mdl_look *look = shown(s, w->ifindex);
		struct mdl_filter f = filter_of(w);
		uint8_t index;

		JUDGE(5, look);
		if (!look)
			continue;
		for (j = 0; j < i; j++)
			JUDGE(5, plan->writes[j].ifindex != w->ifindex ||
					 (w->op != ZEVPN_DP_CLSACT &&
					  plan->writes[j].op != ZEVPN_DP_CLSACT &&
					  memcmp(&plan->writes[j].own.key, &w->own.key,
						 sizeof(w->own.key))));
		if (w->op == ZEVPN_DP_CLSACT) {
			struct mdl_filter wish[MDL_FILTERS] = {};

			JUDGE(5, look->shown.place == ZEBRA_TC_PLACE_NONE);
			JUDGE(7, mdl_wish(&s->heard, &s->node, &s->of, w->ifindex, wish));
			continue;
		}
		JUDGE(5, mdl_row_of(&f, false, &index) != MDL_ROW_NONE);
		if (w->op == ZEVPN_DP_DELETE) {
			judge_delete(s, w->ifindex, look, &f);
			continue;
		}
		JUDGE(5, look->shown.place == ZEBRA_TC_PLACE_CLSACT);
		JUDGE(7, facts_want(s, w->ifindex, &f));
		if (is_marker(mdl_row_of(&f, false, &index)))
			JUDGE(2, clears_right(s, mdl_bridge_of(&s->heard, w->ifindex)));
	}
	judge_markers(s, plan);
	waits_take(s);
	judge_own_drop(s, plan);
	judge_not_kept(s, plan);
}

/*
 * The tries of each device in any minute, 70 for one whose markers have no clear,
 * or where a filter that keeps frames out is put again and again
 */
static void judge_tries(struct sys *s, const struct zevpn_dp_plan *plan)
{
	unsigned int i, n, count, most;
	bool tried[MDL_DEVS] = {}, marker[MDL_DEVS] = {};
	uint8_t index;

	for (i = 0; i < darr_len(plan->writes); i++) {
		struct mdl_filter f = filter_of(&plan->writes[i]);
		ifindex_t d = plan->writes[i].ifindex;

		tried[d] = true;
		if (plan->writes[i].op == ZEVPN_DP_DELETE &&
		    is_marker(mdl_row_of(&f, false, &index)) &&
		    !clears_right(s, mdl_bridge_of(&s->heard, d)))
			marker[d] = true;
	}
	for (i = 1; i < MDL_DEVS; i++) {
		if (!tried[i])
			continue;
		s->tries[i][s->tried[i]++ % TRIES] = s->now;
		most = MIN(s->tried[i], (unsigned int)TRIES);
		for (n = 0, count = 0; n < most; n++)
			if (s->now - s->tries[i][n] < 60 * (int64_t)SEC)
				count++;
		if (marker[i])
			s->no_clear[i] = s->now;
		JUDGE(8,
		      count <= ((s->no_clear[i] && s->now - s->no_clear[i] < 60 * (int64_t)SEC) ||
						(s->put_again[i] &&
						 s->now - s->put_again[i] < 60 * (int64_t)SEC)
					? 70
					: 15));
	}
}

/* the indexes as they were and as they are now */
static void judge_index(const struct sys *s, const struct mdl_indexes *was)
{
	unsigned int i, j, n;
	uint8_t at;

	for (i = 1; i <= s->indexes.pool; i++) {
		const struct ipaddr *to = &s->of.of[i];
		bool taken = false;

		for (j = 1; j < i && to->ipa_type != IPADDR_NONE; j++)
			JUDGE(4, !ipaddr_is_same(&s->of.of[j], to));
		if (ipaddr_is_same(&was->of[i], to) || to->ipa_type == IPADDR_NONE)
			continue;
		/* a marker of the pass says whose the index is, and no other one does */
		for (j = 0; was->of[i].ipa_type == IPADDR_NONE && j < s->last->pass.look_count; j++)
			for (n = 0; n < s->last->looks[j].shown.count &&
				    !s->last->looks[j].error && !look_void(s, j);
			     n++) {
				const struct mdl_filter *f = &s->last->looks[j].shown.filters[n];

				if (mdl_row_of(f, false, &at) == MDL_PEER_MARKER && at == i &&
				    content_right(f, MDL_PEER_MARKER, at) &&
				    ipaddr_is_same(&f->content.tunnel_src, to))
					taken = true;
			}
		if (taken) {
			JUDGE(4, !index_named_badly(s, i));
			continue;
		}
		JUDGE(4, s->book.listed);
		for (j = 1; j < MDL_DEVS; j++)
			JUDGE(4, !mdl_book_other(&s->book, j, i, to));
		if (s->book.used_pass[i]) {
			JUDGE(4, s->now - s->book.used[i] >= SEC);
			JUDGE(4, s->passes >= s->book.used_pass[i] + 3);
		}
	}
}

static void name_add(struct ipaddr names[], bool *twice, unsigned int index,
		     const struct ipaddr *vtep)
{
	if (index > POOL || vtep->ipa_type == IPADDR_NONE)
		return;
	if (names[index].ipa_type != IPADDR_NONE && !ipaddr_is_same(&names[index], vtep))
		*twice = true;
	names[index] = *vtep;
}

/*
 * An index stands for two addresses, in the kernel or by what is on its way
 * there. asked_only: not at devices the last pass did not ask.
 */
static bool index_named_twice(const struct sys *s, bool asked_only)
{
	struct ipaddr names[POOL + 1] = {};
	bool twice = false;
	unsigned int i, n;
	uint8_t index;

	for (i = 1; i < MDL_DEVS; i++)
		for (n = 0; n < s->k.hooks[i].count && (!asked_only || asked(s, i)); n++) {
			const struct mdl_filter *f = &s->k.hooks[i].filters[n];
			bool one = s->k.hooks[i].place == ZEBRA_TC_PLACE_INGRESS;

			/* at rest a drop that stands is the one that is wanted for its index */
			if (mdl_row_of(f, one, &index) == MDL_ROW_NONE ||
			    (asked_only && mdl_row_of(f, one, &index) == MDL_BIAS_DROP))
				continue;
			name_add(names, &twice, index, &f->put_for);
			if (f->content.act == ZEBRA_TC_ACT_MARK)
				name_add(names, &twice, (f->content.mark >> 24) & 0x7f,
					 &f->put_for);
		}
	for (i = s->ran; i < s->write_count; i++) {
		struct mdl_filter f = filter_of(&s->writes[i]);

		if (s->writes[i].op == ZEVPN_DP_PUT && mdl_row_of(&f, false, &index))
			name_add(names, &twice, index, &s->put_for[i]);
	}
	return twice;
}

/* zebra's evidence says no less of a listed device than the book */
static void judge_evidence(const struct sys *s)
{
	const struct zevpn_dp_evidence_dev *is;
	struct mdl_can can;
	unsigned int i, n;

	if (fault != FAULT_NONE)
		return;
	for (i = 0; i < s->list_count; i++) {
		ifindex_t d = s->looks[i].ifindex;

		/* zebra lists it anew in the next pass */
		if (s->listed[i] != record_of(s, d))
			continue;
		can = mdl_book_can(&s->book, &s->heard, d, false);
		is = zevpn_dp_evidence_find(&s->evidence, d);
		if (is && !is->seen)
			continue;
		if (!is) {
			JUDGE(12, !can.mark && !can.drop && !can.clear && !can.index[0] &&
					  !can.index[1]);
			continue;
		}
		JUDGE(12, is->mark || !can.mark);
		JUDGE(12, is->drop || !can.drop);
		JUDGE(12, is->clear || !can.clear);
		for (n = 1; n <= MDL_INDEX_MAX; n++)
			JUDGE(12, zevpn_dp_can_use(is, n) || !mdl_can_index(&can, n));
	}
}

/* ---- the judge of a verdict ---- */

#define ROW(kind) (1u << (ZEVPN_DP_REASON_##kind))
/* what is asked only when something is wanted */
#define ROWS_WANTED                                                                               \
	(ROW(NO_CLEAR) | ROW(MISSING) | ROW(FOREIGN) | ROW(MANY_FOREIGN) | ROW(SHARED_BLOCK) |    \
	 ROW(UNKNOWN_ATTRIBUTE) | ROW(CHANGED))
#define ROWS_SHORT (ROW(NO_BOND) | ROW(PER_VNI) | ROW(TOO_MANY_PEERS) | ROW(NO_INDEX))

/* a jump or a drop as zebra writes it */
static bool only_drops(const struct mdl_filter *f, enum mdl_row which, uint8_t index)
{
	return !is_marker(which) && !is_clear(which) && content_right(f, which, index);
}

static bool port_of_other(const struct sys *s, const struct mdl_es *es, ifindex_t d)
{
	unsigned int e;

	for (e = 0; e < MDL_ES; e++)
		if (&s->node.es[e] != es && s->node.es[e].port == d)
			return true;
	return false;
}

/* it has another content than its row, or than its index has now */
static bool content_other(const struct sys *s, const struct mdl_filter *f, enum mdl_row which,
			  uint8_t index)
{
	return !content_right(f, which, index) ||
	       (which == MDL_PEER_MARKER && s->of.of[index].ipa_type != IPADDR_NONE &&
		!ipaddr_is_same(&f->content.tunnel_src, &s->of.of[index]));
}

/* A filter of zebra's was shown that is not wanted, or that has another content. */
static uint32_t rows_stray(const struct sys *s, const struct mdl_es *es,
			   const struct mdl_look *look)
{
	ifindex_t d = look->ifindex, bridge = mdl_bridge_of(&s->heard, d);
	bool one = look->shown.place == ZEBRA_TC_PLACE_INGRESS;
	uint32_t rows = 0;
	unsigned int n;
	uint8_t index;

	for (n = 0; n < look->shown.count; n++) {
		const struct mdl_filter *f = &look->shown.filters[n];
		enum mdl_row which = mdl_row_of(f, one, &index);
		bool wanted = facts_want(s, d, f) && !(one && at_egress(which));

		if (which == MDL_ROW_NONE)
			continue;
		/* undecided is not "not wanted" */
		if (marker_open(s, d, which))
			wanted = !content_other(s, f, which, index);
		else if (is_marker(which) && !clears_right(s, bridge))
			wanted = false;
		/* what only drops at the port of another segment is about that one alone */
		if (!wanted && !(port_of_other(s, es, d) && only_drops(f, which, index)))
			rows |= ROW(STRAY);
	}
	return rows;
}

/* what the hooks of a device show that is of somebody else */
static uint32_t rows_foreign(const struct sys *s, const struct mdl_look *look, bool in, bool out)
{
	bool one = look->shown.place == ZEBRA_TC_PLACE_INGRESS;
	unsigned int n, others = look->shown.crowd;
	uint32_t rows = 0;
	uint8_t index;

	for (n = 0; n < look->shown.count; n++) {
		const struct mdl_filter *f = &look->shown.filters[n];
		bool at_in = f->key.parent == INGRESS;
		bool gateway = at_in && f->key.pref == 16 && !f->key.chain &&
			       f->key.handle >> 24 >= 0x5e && f->key.handle >> 24 <= 0x5f &&
			       f->kind == ZEBRA_TC_KIND_FLOWER &&
			       f->key.protocol == TC_PROTOCOL_ALL;

		if (mdl_row_of(f, one, &index) != MDL_ROW_NONE) {
			if (f->unknown && facts_want(s, look->ifindex, f) &&
			    (!is_marker(mdl_row_of(f, one, &index)) ||
			     clears_right(s, mdl_bridge_of(&s->heard, look->ifindex))))
				rows |= ROW(UNKNOWN_ATTRIBUTE);
			continue;
		}
		if (!gateway)
			others++;
		if (gateway && !f->unknown && f->content.match == ZEBRA_TC_MATCH_MAC &&
		    f->content.act == ZEBRA_TC_ACT_DROP && !(f->content.mac.octet[0] & 1))
			continue;
		/* all that a plain ingress qdisc has counts as ingress */
		if (one || at_in ? in : out)
			rows |= ROW(FOREIGN);
	}
	if (others > 16)
		rows |= ROW(MANY_FOREIGN);
	if ((in && look->shown.shared_ingress) || (out && look->shown.shared_egress))
		rows |= ROW(SHARED_BLOCK);
	return rows;
}

/* the filters of the segment's own peers and those of no peer */
static bool of_own_peer(const struct mdl_es *es, const struct mdl_filter *f)
{
	unsigned int i;

	for (i = 0; i < es->peer_count; i++)
		if (ipaddr_is_same(&es->peers[i], &f->put_for))
			return true;
	return f->put_for.ipa_type == IPADDR_NONE;
}

static uint32_t rows_missing(const struct sys *s, const struct mdl_es *es,
			     const struct mdl_look *look)
{
	struct mdl_filter wish[MDL_FILTERS];
	unsigned int i, n, count;
	uint8_t index;

	count = mdl_wish(&s->heard, &s->node, &s->of, look->ifindex, wish);
	for (i = 0; i < count; i++) {
		if (is_clear(mdl_row_of(&wish[i], false, &index)) || !of_own_peer(es, &wish[i]) ||
		    (is_marker(mdl_row_of(&wish[i], false, &index)) &&
		     !clears_right(s, mdl_bridge_of(&s->heard, look->ifindex))))
			continue;
		for (n = 0; n < look->shown.count; n++)
			if (mdl_filter_same(&wish[i], &look->shown.filters[n]))
				break;
		if (n == look->shown.count)
			return ROW(MISSING);
	}
	return 0;
}

static bool look_failed(const struct sys *s, ifindex_t d)
{
	unsigned int i;

	for (i = 0; s->last && i < s->last->pass.look_count; i++)
		if (s->last->looks[i].ifindex == d)
			return s->last->looks[i].error;
	return false;
}

/* The rows of the table that hold for the segment: each is said, and no other. */
static uint32_t rows_right(const struct sys *s, unsigned int e)
{
	const struct mdl_es *es = &s->node.es[e];
	const enum mdl_kind kind = s->heard.links[es->port].kind;
	ifindex_t d, bridge = mdl_bridge_of(&s->heard, es->port);
	bool active = mdl_es_active(&s->heard, &s->node, es);
	bool known = kind != MDL_NO_DEVICE && !s->unplaced[es->port];
	bool vxlan = false;
	uint32_t rows = 0;
	unsigned int i;

	if ((!s->last || s->qdiscs_in) && s->now - s->run_since < 60 * (int64_t)SEC)
		rows |= ROW(START);
	if (s->now - (s->last ? s->last->pass.ended : s->run_since) >= 60 * (int64_t)SEC)
		rows |= ROW(STALE);
	if (s->qdiscs_in ? !(rows & ROW(START)) : !s->book.listed)
		rows |= ROW(QDISCS);

	for (d = 1; d < MDL_DEVS; d++) {
		const struct mdl_look *look = shown(s, d);
		bool own = d == es->port || d == bridge ||
			   (bridge && s->heard.links[d].kind == MDL_VXLAN &&
			    mdl_bridge_of(&s->heard, d) == bridge);

		if (own && s->heard.links[d].kind == MDL_VXLAN) {
			vxlan = true;
			if (!s->heard.links[d].external && !s->modeless[d])
				rows |= ROW(PER_VNI);
		}
		if (!of_es(s, es, d))
			continue;
		if (vague(s, d) || (!look && !look_failed(s, d)) ||
		    (look && look->shown.place == ZEBRA_TC_PLACE_NO_DEVICE))
			rows |= ROW(NOT_KNOWN);
		if (look_failed(s, d))
			rows |= ROW(UNREADABLE);
		if (!look)
			continue;
		rows |= rows_stray(s, es, look);
		if (own && active)
			rows |= rows_foreign(s, look, d != es->port, d == es->port || d == bridge) |
				rows_missing(s, es, look);
	}
	if (!known)
		rows |= ROW(NOT_KNOWN);

	if (known && !bridge)
		rows |= ROW(NOT_BRIDGED);
	if (known && bridge && !vxlan)
		rows |= ROW(NO_VXLAN);
	/* one that nobody can place could be in the bridge */
	for (d = 1; known && bridge && !vxlan && d < MDL_DEVS; d++)
		if (s->heard.links[d].kind == MDL_VXLAN && s->unplaced[d])
			rows |= ROW(NOT_KNOWN);
	if (es->bypass)
		rows |= ROW(BYPASS);
	else if (es->peer_count > MDL_PEERS_FILTERED)
		rows |= ROW(TOO_MANY_PEERS);
	if (kind != MDL_NO_DEVICE && kind != MDL_BOND)
		rows |= ROW(NO_BOND);
	for (i = 0; i < es->peer_count && !(rows & (ROW(BYPASS) | ROW(TOO_MANY_PEERS))); i++) {
		unsigned int n;

		for (n = 1; n <= s->indexes.pool; n++)
			if (ipaddr_is_same(&s->of.of[n], &es->peers[i]))
				break;
		if (n > s->indexes.pool)
			rows |= ROW(NO_INDEX);
	}
	if (active && mdl_bridge_external(&s->heard, bridge) && shown(s, bridge) &&
	    !clears_right(s, bridge))
		rows |= ROW(NO_CLEAR);
	if (s->last && s->changes[e] != s->changes_began[e])
		rows |= ROW(CHANGED);

	/* one of the three is the reason that nothing is wanted: only the next row is asked */
	if (rows & (ROW(NOT_BRIDGED) | ROW(NO_VXLAN) | ROW(BYPASS)))
		rows &= ~ROWS_WANTED;
	return rows;
}

static enum zevpn_dp_state state_of(unsigned int kind)
{
	switch (kind) {
	case ZEVPN_DP_REASON_START:
	case ZEVPN_DP_REASON_NOT_KNOWN:
	case ZEVPN_DP_REASON_CHANGED:
		return ZEVPN_DP_IN_PROGRESS;
	case ZEVPN_DP_REASON_STALE:
	case ZEVPN_DP_REASON_UNREADABLE:
	case ZEVPN_DP_REASON_QDISCS:
	case ZEVPN_DP_REASON_FOREIGN:
	case ZEVPN_DP_REASON_MANY_FOREIGN:
	case ZEVPN_DP_REASON_SHARED_BLOCK:
	case ZEVPN_DP_REASON_UNKNOWN_ATTRIBUTE:
		return ZEVPN_DP_UNKNOWN;
	case ZEVPN_DP_REASON_NOT_BRIDGED:
	case ZEVPN_DP_REASON_NO_VXLAN:
		return ZEVPN_DP_NONE;
	}
	return ZEVPN_DP_NOT_ENFORCED;
}

/* the filters of a segment alone: what others have is in another row of the table, or allowed */
static void hooks_own(struct mdl_hooks *own, const struct mdl_hooks *is)
{
	unsigned int i;
	uint8_t index;

	own->place = is->place;
	for (i = 0; i < is->count; i++)
		if (mdl_row_of(&is->filters[i], is->place == ZEBRA_TC_PLACE_INGRESS, &index) !=
		    MDL_ROW_NONE)
			own->filters[own->count++] = is->filters[i];
}

/* "Enforced" was said: every frame is treated as promised by what the looks showed */
static void judge_enforced(const struct sys *s, const struct mdl_es *es)
{
	ifindex_t d, bridge = mdl_bridge_of(&s->heard, es->port);
	struct mdl_hooks hooks[MDL_DEVS] = {};
	struct mdl_can can;

	JUDGE(1, s->book.listed);
	for (d = 1; d < MDL_DEVS; d++) {
		if (shown(s, d))
			hooks_own(&hooks[d], &shown(s, d)->shown);
		else
			hooks[d].place = ZEBRA_TC_PLACE_NONE;
		can = mdl_book_can(&s->book, &s->heard, d, true);
		JUDGE(1, !in_reach(s, d, bridge) || shown(s, d) || (!can.mark && !can.drop));
	}
	JUDGE(1, mdl_promise_kept(&s->heard, hooks, &s->node, es));
}

static void judge_verdict(const struct sys *s)
{
	struct zevpn_dp_verdict verdict;
	unsigned int e, i;
	uint32_t said, rows;

	for (e = 0; e < MDL_ES; e++) {
		if (!s->node.es[e].port)
			continue;
		verdicts_seen++;
		z_verdict(&verdict, s, e);
		rows = rows_right(s, e);
		for (i = 0, said = 0; i < verdict.reason_count; i++) {
			unsigned int kind = verdict.reasons[i].kind;

			JUDGE(1, kind < ZEVPN_DP_REASON_MAX && !(said >> kind));
			said |= 1u << kind;
		}
		if (said != rows) {
			char text[80];

			snprintfrr(text, sizeof(text), "es %u: said %x, holds %x", e, said, rows);
			redden(1, __LINE__, text);
		}
		JUDGE(1, verdict.state == (verdict.reason_count ? state_of(verdict.reasons[0].kind)
								: ZEVPN_DP_ENFORCED));
		if (verdict.state != ZEVPN_DP_ENFORCED)
			continue;
		JUDGE(1, s->last && verdict.seen_from == s->last->pass.began &&
				 verdict.seen_to == s->last->pass.ended);
		if (s->last)
			judge_enforced(s, &s->node.es[e]);
	}
}

/* ---- the run of zebra ---- */

static void sys_event(struct sys *s, const struct zevpn_dp_loop_event *event);

/* what zebra knows of the segments has changed or not since it was asked last */
static void digest(struct sys *s)
{
	unsigned int e, i;

	for (e = 0; e < MDL_ES; e++) {
		const struct mdl_es *es = &s->node.es[e];
		ifindex_t bridge = mdl_bridge_of(&s->heard, es->port);
		struct digest now;

		memset(&now, 0, sizeof(now));
		now.es = *es;
		now.overlay = s->node.overlay;
		now.port = s->heard.links[es->port];
		now.unplaced = s->unplaced[es->port];
		if (bridge)
			now.bridge = s->heard.links[bridge].made;
		for (i = 1; bridge && i < MDL_DEVS; i++)
			if (s->heard.links[i].kind == MDL_VXLAN &&
			    mdl_bridge_of(&s->heard, i) == bridge)
				now.vxlans[i] = s->heard.links[i].made * 4 +
						s->heard.links[i].external * 2 + s->modeless[i];
		if (memcmp(&now, &s->digests[e], sizeof(now))) {
			s->changes[e]++;
			/* a try counts for the facts of its time */
			s->tried[es->port] = 0;
			s->digests[e] = now;
		}
	}
}

/* the links as zebra gets to know them */
static void links_take(struct sys *s)
{
	struct mdl_topo was = s->heard;
	unsigned int i;

	s->heard = s->k.topo;
	for (i = 1; i < MDL_DEVS; i++) {
		if (s->unplaced[i])
			s->heard.links[i].master = 0;
		if (s->modeless[i])
			s->heard.links[i].external = false;
		if (was.links[i].made != s->heard.links[i].made ||
		    was.links[i].master != s->heard.links[i].master || vague(s, i))
			s->tried[i] = 0;
	}
}

static void hear(struct sys *s)
{
	unsigned int i;

	if (s->deaf)
		return;
	for (i = 1; i < MDL_DEVS; i++)
		if (s->heard.links[i].kind != MDL_NO_DEVICE &&
		    s->heard.links[i].made != s->k.topo.links[i].made) {
			struct zevpn_dp_evidence_event ended = {
				.kind = ZEVPN_DP_EVIDENCE_ENDED,
				.ifindex = i,
			};

			z_evidence(s, &ended);
		}
	links_take(s);
	digest(s);
	s->bell = true;
	sys_event(s, &(struct zevpn_dp_loop_event){ .kind = ZEVPN_DP_LOOP_BELL });
	judge_verdict(s);
}

/* the role, the peers, the address or bypass is another one */
static void change(struct sys *s)
{
	digest(s);
	s->disturbed = s->passes;
	s->bell = true;
	sys_event(s, &(struct zevpn_dp_loop_event){ .kind = ZEVPN_DP_LOOP_CHANGE });
	judge_verdict(s);
}

/* a tc event of a device came */
static void bell(struct sys *s, ifindex_t ifindex)
{
	s->pure = false;
	s->disturbed = s->passes;
	s->touched[ifindex] = true;
	if (s->deaf || !asked(s, ifindex))
		return;
	s->bell = true;
	sys_event(s, &(struct zevpn_dp_loop_event){ .kind = ZEVPN_DP_LOOP_BELL });
}

static void evidence_listed(struct sys *s, ifindex_t ifindex)
{
	struct zevpn_dp_evidence_event listed = {
		.kind = ZEVPN_DP_EVIDENCE_LISTED,
		.ifindex = ifindex,
		.record = record_of(s, ifindex),
	};

	z_evidence(s, &listed);
}

/* the answer to the start's question for all qdiscs */
static void qdiscs_answer(struct sys *s)
{
	struct zevpn_dp_evidence_event read = { .kind = ZEVPN_DP_EVIDENCE_QDISCS_READ };
	unsigned int i;

	if (s->qdiscs_fail) {
		read.kind = ZEVPN_DP_EVIDENCE_QDISCS_FAILED;
		z_evidence(s, &read);
		return;
	}
	for (i = 1; i < MDL_DEVS; i++)
		if (s->k.hooks[i].place == ZEBRA_TC_PLACE_CLSACT ||
		    s->k.hooks[i].place == ZEBRA_TC_PLACE_INGRESS)
			evidence_listed(s, i);
	mdl_book_list(&s->book, &s->k);
	z_evidence(s, &read);
	s->bell = true;
	sys_event(s, &(struct zevpn_dp_loop_event){ .kind = ZEVPN_DP_LOOP_BELL });
}

static bool in_list(const struct sys *s, ifindex_t ifindex)
{
	unsigned int i;

	for (i = 0; i < s->list_count; i++)
		if (s->looks[i].ifindex == ifindex)
			return true;
	return false;
}

/* the devices a pass has to ask, and when it is sent at the latest */
static void judge_pass(const struct sys *s)
{
	ifindex_t d, bridge;
	unsigned int e;

	JUDGE(6, s->answered == s->write_count);
	for (e = 0; e < MDL_ES; e++) {
		ifindex_t port = s->node.es[e].port;

		if (!port || s->heard.links[port].kind == MDL_NO_DEVICE)
			continue;
		bridge = mdl_bridge_of(&s->heard, port);
		JUDGE(11, in_list(s, port));
		JUDGE(11, !bridge || in_list(s, bridge));
		for (d = 1; bridge && d < MDL_DEVS; d++)
			JUDGE(11, s->heard.links[d].kind != MDL_VXLAN ||
					  mdl_bridge_of(&s->heard, d) != bridge || in_list(s, d));
	}
	for (d = 1; d < MDL_DEVS; d++) {
		struct mdl_can can = mdl_book_can(&s->book, &s->heard, d, true);

		if (!can.mark && !can.drop && !can.clear && !can.index[0] && !can.index[1])
			continue;
		bridge = mdl_bridge_of(&s->heard, d);
		JUDGE(11, in_list(s, d));
		JUDGE(11, !bridge || in_list(s, bridge));
	}
}

static void pass_begin(struct sys *s)
{
	struct zevpn_dp_loop_event event = { .kind = ZEVPN_DP_LOOP_PASS };
	unsigned int i, looked = s->looked, count = s->list_count;
	struct facts f;
	ifindex_t *list;

	mdl_book_topo(&s->book, &s->heard, &s->node);
	facts_make(s, &f);
	list = z_list(s, &f);
	JUDGE(6, looked == count);
	JUDGE(11, darr_len(list) < MDL_DEVS);
	s->list_count = 0;
	for (i = 0; i < darr_len(list) && i < MDL_DEVS; i++) {
		JUDGE(11, !i || list[i - 1] < list[i]);
		evidence_listed(s, list[i]);
		s->looks[s->list_count] = (struct mdl_look){ .ifindex = list[i] };
		s->listed[s->list_count++] = record_of(s, list[i]);
	}
	s->looked = 0;
	judge_pass(s);
	passes_seen++;
	s->passes++;
	s->began = s->now;
	s->bell = false;
	memcpy(s->changes_run, s->changes, sizeof(s->changes));
	memcpy(s->digests_run, s->digests, sizeof(s->digests));
	event.list = list;
	event.list_count = s->list_count;
	sys_event(s, &event);
	darr_free(list);
	judge_evidence(s);
}

static void indexes_take(struct sys *s)
{
	unsigned int i;

	for (i = 1; i <= s->indexes.pool; i++)
		s->of.of[i] = s->indexes.idx[i].vtep;
}

/* all looks have answered */
static void pass_decide(struct sys *s)
{
	struct zevpn_dp_loop_event event = { .kind = ZEVPN_DP_LOOP_DECIDED };
	struct passed *p = calloc(1, sizeof(*p));
	struct mdl_indexes was;
	struct zevpn_dp_plan plan;
	struct facts f;
	unsigned int i;

	JUDGE(6, s->looked == s->list_count);
	p->refs = 1;
	p->pass.began = s->began;
	p->pass.ended = s->now;
	p->pass.looks = p->told;
	p->pass.records = p->listed;
	p->pass.look_count = s->list_count;
	for (i = 0; i < s->list_count; i++) {
		p->looks[i] = s->looks[i];
		p->listed[i] = s->listed[i];
		mdl_look_tell(&s->looks[i], &p->told[i]);
	}
	passed_drop(s->last);
	s->last = p;
	memcpy(s->changes_began, s->changes_run, sizeof(s->changes_began));
	memcpy(s->digests_began, s->digests_run, sizeof(s->digests_began));
	facts_make(s, &f);

	was = s->of;
	event.index_due = z_index(s, &f);
	indexes_take(s);
	judge_index(s, &was);

	z_decide(&plan, s, &f);
	s->decided = s->node;
	s->decided_topo = s->heard;
	judge_plan(s, &plan);
	judge_puts(s, &plan);
	judge_tries(s, &plan);
	came_take(s);
	s->write_count = s->ran = s->answered = 0;
	for (i = 0; i < darr_len(plan.writes) && i < WRITES; i++) {
		const struct zevpn_dp_write *w = &plan.writes[i];
		struct mdl_filter own = filter_of(w);
		uint8_t index = 0;

		s->writes[i] = *w;
		memset(&s->put_for[i], 0, sizeof(s->put_for[i]));
		s->errors[i] = 0;
		s->write_count++;
		if (w->op == ZEVPN_DP_CLSACT)
			continue;
		mdl_row_of(&own, false, &index);
		if (index)
			s->put_for[i] = s->of.of[index];
		if (w->op == ZEVPN_DP_PUT) {
			struct zevpn_dp_evidence_event put_event = {
				.kind = ZEVPN_DP_EVIDENCE_PUT,
				.ifindex = w->ifindex,
				.record = record_of(s, w->ifindex),
				.own = &w->own,
			};

			own.put_for = s->put_for[i];
			mdl_book_put(&s->book, w->ifindex, &own);
			z_evidence(s, &put_event);
		}
	}
	s->idle_pass = !s->write_count;
	s->needing = darr_len(plan.needing);
	event.plan = &plan;
	event.facts = &f.facts;
	event.pass = &p->pass;
	if (!red || fault != FAULT_NONE) {
		judge_evidence(s);
		if (s->pure)
			JUDGE(4, !index_named_twice(s, false));
	}
	sys_event(s, &event);
	zevpn_dp_plan_fini(&plan);
	judge_verdict(s);
}

/* the start as this file has it, asked with the same knowledge */
static void judge_start(struct sys *s, const struct zevpn_dp_start *start)
{
	bool ready, peers = true;
	unsigned int e;

	for (e = 0; e < MDL_ES; e++) {
		const struct mdl_es *es = &s->node.es[e];

		if (es->port && !es->bypass &&
		    (s->old[es->port] || s->old_bias[es->port] || !s->good[es->port]) &&
		    !s->routed[e])
			peers = false;
	}
	if (fault == FAULT_NONE)
		JUDGE(9, start->peers_here == peers);
	if (!s->over) {
		if (!s->start.configured)
			s->configured_since = 0;
		else if (!s->configured_since)
			s->configured_since = s->now;
		if (s->start.echoed && s->start.queue_empty)
			s->drained = true;
		ready = s->start.configured && s->start.overlay && s->drained && peers;
		if (!ready)
			s->ready_since = 0;
		else if (!s->ready_since)
			s->ready_since = s->now;
		if (s->start.configured &&
		    ((ready && s->now - s->ready_since >= 3 * (int64_t)SEC) ||
		     s->now - MAX(s->configured_since, s->run_since) >= 60 * (int64_t)SEC))
			s->over = true;
	}
	JUDGE(9, s->loop.start_over == s->over);
}

/* nothing is out: when is the next pass */
static void judge_wake(const struct sys *s)
{
	int64_t wake = s->loop.wake;
	/* a quarter of a second behind the last answer can be for others */
	int64_t soon = MAX(s->now, s->done + SEC / 4);
	unsigned int i, n;
	uint8_t index;

	JUDGE(8, wake > 0);
	if (!s->last)
		return;
	JUDGE(11, wake <= MAX(soon, s->last->pass.ended + 30 * (int64_t)SEC));
	for (i = 0; i < s->last->pass.look_count; i++) {
		const struct mdl_look *look = &s->last->looks[i];
		ifindex_t d = look->ifindex, bridge = mdl_bridge_of(&s->heard, d);

		if (look->error)
			JUDGE(3, wake <= MAX(soon, s->last->pass.ended + 10 * (int64_t)SEC));
		else if (bridge && shown(s, bridge) && !clears_right(s, bridge))
			for (n = 0; n < look->shown.count; n++)
				if (is_marker(mdl_row_of(&look->shown.filters[n], false, &index)))
					JUDGE(3, s->tried[d] == 0 ||
							 wake <= MAX(soon,
								     s->tries[d][(s->tried[d] - 1) %
										 TRIES] +
									     SEC));
	}
}

static void sys_event(struct sys *s, const struct zevpn_dp_loop_event *event)
{
	struct zevpn_dp_start start = s->start;
	enum zevpn_dp_todo todo;
	struct facts f;

	facts_make(s, &f);
	start.peers_here = zevpn_dp_start_peers(&f.facts, &s->evidence);
	todo = z_loop(s, event, &start);
	if (s->loop.start_over && !s->evidence.start_over)
		z_evidence(s, &(struct zevpn_dp_evidence_event){
				      .kind = ZEVPN_DP_EVIDENCE_START_OVER });
	judge_start(s, &start);
	if (red && fault == FAULT_NONE)
		return;
	switch (todo) {
	case ZEVPN_DP_TODO_NONE:
		if (s->looked == s->list_count && s->answered == s->write_count &&
		    event->kind != ZEVPN_DP_LOOP_PASS)
			judge_wake(s);
		break;
	case ZEVPN_DP_TODO_PASS:
		/* one that nothing asked for: not many before the thirty seconds are over */
		if (s->idle_pass && s->last && !s->bell && !s->failed_look && !s->needing &&
		    s->now < s->last->pass.ended + 30 * (int64_t)SEC)
			s->spins++;
		else
			s->spins = 0;
		JUDGE(8, s->spins <= 2 * POOL);
		pass_begin(s);
		break;
	case ZEVPN_DP_TODO_DECIDE:
		pass_decide(s);
		break;
	}
}

/* the start is where zebra begins with nothing but the kernel */
static void zebra_start(struct sys *s)
{
	unsigned int i, n;

	zebra_fini(s);
	for (i = 1; i < MDL_DEVS; i++)
		for (n = 0; n < s->k.hooks[i].count; n++)
			s->k.hooks[i].filters[n].before = true;
	memset(&s->indexes, 0, sizeof(s->indexes));
	memset(&s->evidence, 0, sizeof(s->evidence));
	memset(&s->of, 0, sizeof(s->of));
	s->indexes.pool = POOL;
	s->list_count = s->looked = 0;
	s->write_count = s->ran = s->answered = 0;
	s->passes = s->disturbed = s->spins = 0;
	s->needing = 0;
	memset(s->stood_count, 0, sizeof(s->stood_count));
	memset(s->put_again, 0, sizeof(s->put_again));
	memset(s->waits_from, 0, sizeof(s->waits_from));
	memset(s->drop_from, 0, sizeof(s->drop_from));
	memset(s->came, 0, sizeof(s->came));
	s->idle_pass = s->failed_look = false;
	s->over = s->drained = false;
	s->ready_since = s->configured_since = 0;
	memset(s->old, 0, sizeof(s->old));
	memset(s->old_bias, 0, sizeof(s->old_bias));
	memset(s->good, 0, sizeof(s->good));
	memset(s->gone, 0, sizeof(s->gone));
	s->run_since = s->now;
	s->qdiscs_in = 2;
	mdl_book_start(&s->book);
	links_take(s);
	digest(s);
	s->bell = true;
	zevpn_dp_loop_init(&s->loop, s->now);
}

/* a node with all its messages there, whose segments have peers with ES routes */
static void sys_init(struct sys *s, const struct mdl_node *node)
{
	unsigned int e;

	zebra_fini(s);
	memset(s, 0, sizeof(*s));
	s->now = 1000 * (int64_t)SEC;
	s->node = *node;
	for (e = 0; e < MDL_ES; e++)
		s->routed[e] = node->es[e].peer_count;
	s->start = (struct zevpn_dp_start){
		.configured = true,
		.overlay = node->overlay,
		.echoed = true,
		.queue_empty = true,
	};
	s->pure = true;
	world_make(&s->k);
}

/* what becomes of a request to the device */
static enum becomes becomes_of(struct sys *s, enum becomes of_device)
{
	enum becomes is = s->next ? s->next : of_device;

	s->next = RUNS;
	return is;
}

static void look_answer(struct sys *s, struct mdl_look *look)
{
	ifindex_t d = look->ifindex;
	struct zevpn_dp_evidence_event seen = {
		.kind = ZEVPN_DP_EVIDENCE_LOOK,
		.ifindex = d,
		.record = record_of(s, d),
		.bridge = s->heard.links[d].kind == MDL_BRIDGE,
	};
	struct zebra_tc_look told;

	look->steps = 3;
	s->done = s->now;
	s->looked++;
	mdl_look_tell(look, &told);
	seen.look = &told;
	/* the start can list the device that has the number now, that is no look at it */
	if (record_of(s, d) && s->listed[s->looked - 1] != record_of(s, d))
		seen.kind = ZEVPN_DP_EVIDENCE_LISTED;
	z_evidence(s, &seen);
	zebra_tc_look_fini(&told);
	/* a device that was made again meanwhile is not the one that was asked */
	if (s->listed[s->looked - 1] == record_of(s, d)) {
		mdl_book_look(&s->book, &s->heard, look, s->now, s->passes);
		if (!look->error) {
			const struct mdl_filter *f = mdl_row_find(&look->shown, MDL_NON_DF_DROP, 0);
			bool has = f && content_right(f, MDL_NON_DF_DROP, 0), bias = false;

			for (unsigned int n = 0; n < look->shown.count; n++) {
				uint8_t index;

				f = &look->shown.filters[n];
				bias |= mdl_row_of(f, false, &index) == MDL_BIAS_DROP &&
					content_right(f, MDL_BIAS_DROP, index);
			}
			s->old_bias[d] = bias && (s->old_bias[d] || !s->good[d]);
			s->old[d] = has && (s->old[d] || !s->good[d]);
			s->good[d] = true;
			s->gone[d] |= !has;
		}
	} else if (record_of(s, d)) {
		/* it is in the list, and nobody has looked at it */
		s->book.devs[d].everything = true;
	}
	if (look->error)
		s->failed_look = true;
	judge_evidence(s);
	sys_event(s, &(struct zevpn_dp_loop_event){
			     .kind = ZEVPN_DP_LOOP_LOOKED, .ifindex = d, .error = look->error });
}

static void look_run(struct sys *s)
{
	struct mdl_look *look = &s->looks[s->looked];

	if (!look->steps) {
		enum becomes is = becomes_of(s, s->looks_of[look->ifindex]);

		if (!s->looked)
			s->failed_look = false;
		s->touched[look->ifindex] = false;
		if (is != RUNS) {
			look->error = is == REFUSED ? EIO : ENODATA;
			look_answer(s, look);
			return;
		}
	}
	mdl_look_step(&s->k, look);
	if (look->steps == 3 || look->error)
		look_answer(s, look);
}

/* the request a write is sent as */
static struct mdl_req req_of(const struct sys *s, unsigned int n)
{
	const struct zevpn_dp_write *w = &s->writes[n];
	struct mdl_req req = { .ifindex = w->ifindex, .filter = filter_of(w) };

	req.op = w->op == ZEVPN_DP_PUT	    ? MDL_PUT
		 : w->op == ZEVPN_DP_DELETE ? MDL_DELETE
					    : MDL_CLSACT;
	req.filter.put_for = s->put_for[n];
	if (w->op == ZEVPN_DP_DELETE) {
		req.no_kind = fault == FAULT_NO_KIND;
		req.no_chain = fault == FAULT_NO_CHAIN;
		if (fault == FAULT_WRONG_PARENT && shown(s, w->ifindex) &&
		    shown(s, w->ifindex)->shown.place == ZEBRA_TC_PLACE_INGRESS)
			req.filter.key.parent = INGRESS;
	}
	return req;
}

/*
 * What may open all the same: the delete of a marker without its clear (3), that of a
 * filter that is not as its row has it, whatever it did, and any where nobody can tell what
 * the rows do.
 */
static bool may_open(const struct sys *s, const struct mdl_req *req,
		     const struct mdl_hooks before[])
{
	uint8_t index;
	enum mdl_row which = mdl_row_of(&req->filter, false, &index);
	const struct mdl_filter *f = mdl_row_find(&before[req->ifindex], which, index);

	if (req->op != MDL_DELETE || !f)
		return false;
	return !content_right(f, which, index) || address_other(s, f, index) ||
	       !path_known(s, req->ifindex) ||
	       (is_marker(which) && !clears_right(s, mdl_bridge_of(&s->heard, req->ifindex)));
}

/* what has to stay off a port by what the write was decided for, and by what is so now */
static void judge_opens(const struct sys *s, const struct mdl_req *req,
			const struct mdl_hooks before[])
{
	char what[80];
	unsigned int e;

	/* a device that came, went or moved meanwhile: what would open for that is not sent */
	if (memcmp(&s->decided_topo, &s->k.topo, sizeof(s->k.topo)))
		return;
	snprintfrr(what, sizeof(what), "%s at device %d, preference %u handle %#x, opens",
		   req->op == MDL_DELETE ? "a delete" : "a put", req->ifindex,
		   req->filter.key.pref, req->filter.key.handle);
	for (e = 0; e < MDL_ES; e++)
		if (s->decided.es[e].not_df &&
		    mdl_leak_begins(&s->k.topo, before, s->k.hooks, &s->decided,
				    &s->decided.es[e]) &&
		    mdl_leak_begins(&s->k.topo, before, s->k.hooks, &s->node, &s->node.es[e]) &&
		    !may_open(s, req, before))
			redden(15, __LINE__, what);
}

/* the writes run one behind the other, each is answered before the next runs */
static void write_run(struct sys *s)
{
	struct zevpn_dp_loop_event written = { .kind = ZEVPN_DP_LOOP_WRITTEN };
	const struct zevpn_dp_write *of_plan;
	struct zevpn_dp_write answer;
	struct mdl_req req = req_of(s, s->answered);
	struct mdl_change changed;
	struct mdl_hooks before[MDL_DEVS];
	enum becomes is;
	uint8_t index;
	bool one;

	if (s->ran == s->answered) {
		is = becomes_of(s, s->writes_of[req.ifindex]);
		if (s->puts_refused && req.op == MDL_PUT)
			is = REFUSED;
		one = s->k.hooks[req.ifindex].place == ZEBRA_TC_PLACE_INGRESS;
		if (is == RUNS) {
			memcpy(before, s->k.hooks, sizeof(before));
			s->errors[s->ran] = mdl_request(&s->k, &req, &changed);
			judge_opens(s, &req, before);
			if (changed.filter)
				JUDGE(5, mdl_row_of(&changed.what, one, &index) != MDL_ROW_NONE);
		} else {
			s->errors[s->ran] = is == REFUSED ? EPERM : ENODATA;
			s->withdrawn = is == WITHDRAWN;
			s->disturbed = s->passes;
		}
		s->ran++;
		if (s->pure)
			JUDGE(4, !index_named_twice(s, false));
		if (is != UNQUEUED && is != WITHDRAWN)
			return;
	}
	s->now += s->slow;
	mdl_book_answer(&s->book, &req, s->now, s->passes);
	/* the kernel's answer has what was asked, and nothing that the plan knew beside it */
	of_plan = &s->writes[s->answered];
	answer = (struct zevpn_dp_write){
		.ifindex = of_plan->ifindex,
		.op = of_plan->op,
		.own = of_plan->own,
	};
	written.write = &answer;
	written.error = s->errors[s->answered];
	written.withdrawn = s->withdrawn;
	s->withdrawn = false;
	s->done = s->now;
	s->answered++;
	sys_event(s, &written);
}

/* One step: a question of a look, a write that runs or answers, or the time the loop waits for. */
static void sys_step(struct sys *s)
{
	steps_seen++;
	if (red && fault == FAULT_NONE)
		return;
	if (s->qdiscs_in && !--s->qdiscs_in)
		qdiscs_answer(s);
	s->now += MSEC;
	if (s->looked < s->list_count) {
		look_run(s);
	} else if (s->answered < s->write_count) {
		write_run(s);
	} else {
		s->now = MAX(s->now, s->loop.wake);
		sys_event(s, &(struct zevpn_dp_loop_event){ .kind = ZEVPN_DP_LOOP_TIMER });
	}
}

/* ---- what somebody else does ---- */

static void rival_put(struct sys *s, ifindex_t d, struct mdl_filter f)
{
	if (s->k.hooks[d].place == ZEBRA_TC_PLACE_NONE)
		mdl_place_set(&s->k, d, ZEBRA_TC_PLACE_CLSACT, false, false);
	/* what stands there gives way */
	take(&s->k, d, f);
	put(&s->k, d, f);
	bell(s, d);
}

static void rival_take(struct sys *s, ifindex_t d, struct mdl_filter f)
{
	take(&s->k, d, f);
	bell(s, d);
}

static void rival_place(struct sys *s, ifindex_t d, enum zebra_tc_place place, bool in, bool out)
{
	mdl_place_set(&s->k, d, place, in, out);
	bell(s, d);
}

static void rival_move(struct sys *s, ifindex_t d, ifindex_t master)
{
	mdl_link_move(&s->k, d, master);
	s->disturbed = s->passes;
	hear(s);
}

/* something the start waits for is there, or not any more */
static void start_told(struct sys *s)
{
	sys_event(s, &(struct zevpn_dp_loop_event){ .kind = ZEVPN_DP_LOOP_TIMER });
}

/* ---- the end of a path ---- */

/* the segment is active and one of its peers has no index */
static bool peer_waits(const struct sys *s)
{
	unsigned int e, i, n;

	for (e = 0; e < MDL_ES; e++) {
		const struct mdl_es *es = &s->node.es[e];

		if (!mdl_es_active(&s->heard, &s->node, es) || es->peer_count > MDL_PEERS_FILTERED)
			continue;
		for (i = 0; i < es->peer_count; i++) {
			for (n = 1; n <= s->indexes.pool; n++)
				if (ipaddr_is_same(&s->of.of[n], &es->peers[i]))
					break;
			if (n > s->indexes.pool)
				return true;
		}
	}
	return false;
}

/* nobody else writes, zebra knows all, everything answers, nothing is in the way */
static bool quiet(const struct sys *s)
{
	unsigned int i, n;
	uint8_t index;

	if (!s->over || !s->book.listed || s->deaf || s->next || peer_waits(s))
		return false;
	for (i = 1; i < MDL_DEVS; i++) {
		struct mdl_filter wish[MDL_FILTERS] = {};

		if (s->unplaced[i] || s->modeless[i] || s->looks_of[i] || s->writes_of[i])
			return false;
		if (!mdl_wish(&s->heard, &s->node, &s->of, i, wish))
			continue;
		if (s->k.hooks[i].place == ZEBRA_TC_PLACE_INGRESS ||
		    s->k.hooks[i].shared_ingress || s->k.hooks[i].shared_egress)
			return false;
		for (n = 0; n < s->k.hooks[i].count; n++)
			if (mdl_row_of(&s->k.hooks[i].filters[n], false, &index) == MDL_ROW_NONE)
				return false;
	}
	for (i = 0; i < darr_len(s->loop.devs); i++)
		if (s->loop.devs[i].held_until > s->now)
			return false;
	return true;
}

/* what a state can say when all is quiet. An attribute zebra does not know stays */
#define ROWS_REST                                                                                 \
	(ROWS_SHORT | ROW(NOT_BRIDGED) | ROW(NO_VXLAN) | ROW(BYPASS) | ROW(UNKNOWN_ATTRIBUTE))

/* all that is wanted is there and nothing else of zebra's, and the states say so */
static void judge_rest(const struct sys *s)
{
	unsigned int i;

	for (i = 1; i < MDL_DEVS; i++) {
		struct mdl_filter wish[MDL_FILTERS];

		/* a device nobody asks can have what others put there behind zebra's back */
		if (!s->pure && !asked(s, i) && !mdl_wish(&s->heard, &s->node, &s->of, i, wish))
			continue;
		JUDGE(7, mdl_wish_met(&s->heard, &s->node, &s->of, i, &s->k.hooks[i]));
	}
	JUDGE(4, !index_named_twice(s, !s->pure));
	judge_verdict(s);
	for (i = 0; i < MDL_ES; i++)
		if (s->node.es[i].port)
			JUDGE(1, !(rows_right(s, i) & ~ROWS_REST));
}

/* the most steps until all is quiet, with a start of 60 s */
#define STEPS 4000

/* Run on until nothing is to be done. False: a condition is broken. */
static bool settle(struct sys *s)
{
	unsigned int n = 0, decided = 0;
	uint32_t seen;

	while (!quiet(s) && n++ < STEPS && (!red || fault != FAULT_NONE))
		sys_step(s);
	JUDGE(7, n < STEPS);
	/* a pass that was out when it became quiet does not count */
	seen = s->passes;
	while (n++ < STEPS && (!red || fault != FAULT_NONE)) {
		bool out = s->looked < s->list_count;

		sys_step(s);
		if (!out || s->looked < s->list_count || s->passes == seen)
			continue;
		if (s->idle_pass && !s->needing)
			break;
		/* a hold that began meanwhile keeps something back */
		decided = quiet(s) ? decided + 1 : 0;
		JUDGE(7, decided <= 6);
	}
	JUDGE(7, n < STEPS);
	judge_rest(s);
	return !red;
}

/* ---- paths that are written down ---- */

static struct ipaddr vtep(uint8_t last)
{
	return addr(last);
}

static void peers_set(struct mdl_es *es, uint8_t a, uint8_t b, uint8_t c)
{
	const uint8_t lasts[] = { a, b, c };
	unsigned int i;

	memset(es->peers, 0, sizeof(es->peers));
	es->peer_count = 0;
	for (i = 0; i < 3; i++)
		if (lasts[i])
			es->peers[es->peer_count++] = vtep(lasts[i]);
}

/* one segment, with the peers named */
static struct mdl_node node_of(bool not_df, uint8_t a, uint8_t b, uint8_t c)
{
	struct mdl_node node = { .overlay = true };

	node.es[0].port = PORT;
	node.es[0].not_df = not_df;
	peers_set(&node.es[0], a, b, c);
	return node;
}

/* zebra started on an empty kernel and wrote all it needs */
static void run_begin(struct sys *s, bool not_df, uint8_t a, uint8_t b, uint8_t c)
{
	struct mdl_node node = node_of(not_df, a, b, c);

	sys_init(s, &node);
	s->routed[0] = true;
	zebra_start(s);
	settle(s);
}

/* the kernel has what another run wrote for the node was, and zebra starts */
static void run_again(struct sys *s, bool was_not_df, const struct mdl_node *node)
{
	struct mdl_node was = *node;

	sys_init(s, node);
	s->routed[0] = true;
	was.es[0].not_df = was_not_df;
	peers_set(&was.es[0], 2, 3, 0);
	world_fill(&s->k, &was);
}

static void steps(struct sys *s, unsigned int count)
{
	while (count-- && (!red || fault != FAULT_NONE))
		sys_step(s);
}

/* run for so long, to the end of the step that reaches it */
static void run_for(struct sys *s, int64_t time)
{
	int64_t until = s->now + time;
	unsigned int n = 0;

	while (s->now < until && n++ < STEPS && (!red || fault != FAULT_NONE)) {
		/* nothing is out and nothing is due before that */
		if (s->looked == s->list_count && s->answered == s->write_count &&
		    s->loop.wake > until)
			s->now = until;
		else
			sys_step(s);
	}
	JUDGE(7, n < STEPS);
}

/* until the looks of a pass are out, or until its writes are */
static void until_looks(struct sys *s)
{
	unsigned int n = 0;

	while (s->looked == s->list_count && n++ < STEPS && (!red || fault != FAULT_NONE))
		sys_step(s);
}

static void until_decided(struct sys *s)
{
	unsigned int n = 0;

	until_looks(s);
	while (s->looked < s->list_count && n++ < STEPS && (!red || fault != FAULT_NONE))
		sys_step(s);
}

static struct mdl_filter clear_that_marks(void)
{
	struct mdl_filter f = row(MDL_CLEAR_IN);

	f.content.mark = 0x80000000;
	return f;
}

static void path_quiet(struct sys *s)
{
	run_begin(s, true, 2, 3, 0);
	run_for(s, 100 * (int64_t)SEC);
	settle(s);
}

/* the drop of the run before, at a node that is the forwarder now */
static void path_old_drop(struct sys *s)
{
	struct mdl_node node = node_of(false, 2, 3, 0);

	run_again(s, true, &node);
	zebra_start(s);
	settle(s);
}

/* it goes as soon as bgpd has said who forwards, however long the start still lasts */
static void path_old_drop_until_said(struct sys *s)
{
	struct mdl_node node = node_of(true, 2, 3, 0);

	run_again(s, true, &node);
	s->silent[0] = true;
	s->start.echoed = false;
	zebra_start(s);
	run_for(s, 5 * SEC);
	JUDGE(9, !s->over && mdl_row_find(&s->k.hooks[PORT], MDL_NON_DF_DROP, 0));
	s->silent[0] = false;
	s->node.es[0].not_df = false;
	change(s);
	run_for(s, 2 * SEC);
	JUDGE(9, !s->over && !mdl_row_find(&s->k.hooks[PORT], MDL_NON_DF_DROP, 0));
	s->start.echoed = true;
	start_told(s);
	settle(s);
}

/* it stays while one of the nodes that the port has drops for was not heard of */
static void path_old_drop_one_peer(struct sys *s)
{
	struct mdl_node node = node_of(false, 2, 0, 0);

	run_again(s, true, &node);
	s->start.echoed = false;
	zebra_start(s);
	run_for(s, 5 * SEC);
	JUDGE(9, !s->over && mdl_row_find(&s->k.hooks[PORT], MDL_NON_DF_DROP, 0));
	peers_set(&s->node.es[0], 2, 3, 0);
	change(s);
	run_for(s, 2 * SEC);
	JUDGE(9, !s->over && !mdl_row_find(&s->k.hooks[PORT], MDL_NON_DF_DROP, 0));
	s->start.echoed = true;
	start_told(s);
	settle(s);
}

static void path_stray_on_access_port(struct sys *s)
{
	struct mdl_node node = node_of(true, 2, 3, 0);

	run_again(s, true, &node);
	mdl_place_set(&s->k, ACC, ZEBRA_TC_PLACE_CLSACT, false, false);
	put(&s->k, ACC, row(MDL_MARKER));
	zebra_start(s);
	settle(s);
}

static void path_access_port_unread(struct sys *s)
{
	struct mdl_node node = node_of(true, 2, 3, 0);

	run_again(s, true, &node);
	mdl_place_set(&s->k, ACC, ZEBRA_TC_PLACE_CLSACT, false, false);
	put(&s->k, ACC, row(MDL_MARKER));
	s->looks_of[ACC] = REFUSED;
	zebra_start(s);
	run_for(s, 20 * SEC);
	s->looks_of[ACC] = RUNS;
	settle(s);
}

static void path_foreign_filter(struct sys *s)
{
	struct mdl_filter f = row(MDL_JUMP);

	f.key.pref = 5;
	run_begin(s, false, 0, 0, 0);
	rival_put(s, PORT, f);
	run_for(s, 2 * SEC);
	rival_take(s, PORT, f);
	settle(s);
}

static void path_role_changes(struct sys *s)
{
	run_begin(s, true, 2, 3, 0);
	until_looks(s);
	steps(s, 2);
	s->node.es[0].not_df = false;
	change(s);
	settle(s);
}

static void path_role_changes_back(struct sys *s)
{
	run_begin(s, true, 2, 3, 0);
	until_looks(s);
	steps(s, 2);
	s->node.es[0].not_df = false;
	change(s);
	steps(s, 1);
	s->node.es[0].not_df = true;
	change(s);
	settle(s);
}

/* the last peer goes, and with it the word that this node is the forwarder */
static void path_last_peer_and_role(struct sys *s)
{
	run_begin(s, false, 2, 3, 0);
	s->node.es[0].not_df = true;
	peers_set(&s->node.es[0], 0, 0, 0);
	change(s);
	settle(s);
}

/* the same, and the kernel refuses each put for a while */
static void path_last_peer_and_role_refused(struct sys *s)
{
	run_begin(s, false, 2, 3, 0);
	s->node.es[0].not_df = true;
	peers_set(&s->node.es[0], 0, 0, 0);
	change(s);
	s->puts_refused = true;
	run_for(s, 20 * SEC);
	s->puts_refused = false;
	settle(s);
}

/* the port leaves the bridge, what it has loses its last filter, and it comes back */
static void path_port_leaves(struct sys *s)
{
	run_begin(s, true, 2, 3, 0);
	rival_move(s, PORT, 0);
	settle(s);
	run_for(s, 40 * SEC);
	rival_move(s, PORT, BR);
	settle(s);
}

static void path_clear_and_marker_deleted(struct sys *s)
{
	run_begin(s, true, 2, 3, 0);
	rival_take(s, BR, row(MDL_CLEAR_IN));
	rival_take(s, VX, row(MDL_MARKER));
	settle(s);
}

static void path_clear_marks(struct sys *s)
{
	run_begin(s, true, 2, 3, 0);
	rival_put(s, BR, clear_that_marks());
	settle(s);
}

/* a device zebra never asked comes into the bridge while a pass is out that lets the clear go */
static void path_device_moves_in(struct sys *s)
{
	unsigned int late;

	for (late = 1; late < 12; late++) {
		run_begin(s, true, 2, 3, 0);
		mdl_link_make(&s->k, OTHER_VX, MDL_VXLAN, true);
		hear(s);
		mdl_place_set(&s->k, OTHER_VX, ZEBRA_TC_PLACE_CLSACT, false, false);
		put(&s->k, OTHER_VX, row(MDL_MARKER));
		rival_put(s, BR, clear_that_marks());
		until_decided(s);
		until_looks(s);
		steps(s, late);
		rival_move(s, OTHER_VX, BR);
		settle(s);
	}
}

/* a marker is put, the look behind it fails, and its clear is damaged */
static void path_put_and_unread(struct sys *s)
{
	run_begin(s, true, 0, 0, 0);
	rival_take(s, VX, row(MDL_MARKER));
	until_decided(s);
	s->looks_of[VX] = REFUSED;
	rival_put(s, BR, clear_that_marks());
	run_for(s, 5 * SEC);
	s->looks_of[VX] = RUNS;
	settle(s);
}

static void path_marker_unread(struct sys *s)
{
	run_begin(s, true, 2, 3, 0);
	s->looks_of[VX] = REFUSED;
	rival_put(s, BR, clear_that_marks());
	run_for(s, 5 * SEC);
	s->looks_of[VX] = RUNS;
	settle(s);
}

/* a clear on an access port writes the mark and cannot be deleted, the one on the bridge is wrong */
static void path_clear_on_access_port(struct sys *s)
{
	struct mdl_node node = node_of(true, 2, 3, 0);

	run_again(s, true, &node);
	mdl_place_set(&s->k, ACC, ZEBRA_TC_PLACE_CLSACT, false, false);
	put(&s->k, ACC, clear_that_marks());
	take(&s->k, BR, row(MDL_CLEAR_IN));
	put(&s->k, BR, clear_that_marks());
	s->writes_of[ACC] = REFUSED;
	zebra_start(s);
	run_for(s, 10 * SEC);
	s->writes_of[ACC] = RUNS;
	settle(s);
}

/* the run before was stopped between a marker and its clear */
static void path_start_without_clear(struct sys *s)
{
	struct mdl_node node = node_of(true, 2, 3, 0);

	run_again(s, true, &node);
	take(&s->k, BR, row(MDL_CLEAR_OUT));
	s->start.echoed = false;
	zebra_start(s);
	run_for(s, 10 * SEC);
	s->start.echoed = true;
	start_told(s);
	settle(s);
}

/* the markers cannot be deleted, and the bridge does not take the clear */
static void path_marker_stays(struct sys *s)
{
	run_begin(s, true, 2, 3, 0);
	s->writes_of[VX] = REFUSED;
	s->writes_of[BR] = REFUSED;
	rival_take(s, BR, row(MDL_CLEAR_IN));
	run_for(s, 50 * SEC);
	s->writes_of[VX] = s->writes_of[BR] = RUNS;
	settle(s);
}

static void path_peer_replaced(struct sys *s)
{
	run_begin(s, true, 2, 3, 4);
	peers_set(&s->node.es[0], 5, 3, 4);
	change(s);
	settle(s);
}

/* the start finds markers of peers that are gone and cannot read their device */
static void path_new_peers_unread_marker(struct sys *s)
{
	struct mdl_node node = node_of(true, 5, 6, 0);

	run_again(s, true, &node);
	s->looks_of[VX] = REFUSED;
	zebra_start(s);
	run_for(s, 20 * SEC);
	s->looks_of[VX] = RUNS;
	settle(s);
}

/* the access port has this filter from before, which cannot be deleted for a while. A peer comes */
static void index_on_access_port(struct sys *s, struct mdl_filter f)
{
	struct mdl_node node = node_of(true, 2, 3, 0);

	run_again(s, true, &node);
	mdl_place_set(&s->k, ACC, ZEBRA_TC_PLACE_CLSACT, false, false);
	put(&s->k, ACC, f);
	s->pure = false;
	s->writes_of[ACC] = REFUSED;
	zebra_start(s);
	run_for(s, 5 * SEC);
	peers_set(&s->node.es[0], 2, 3, 4);
	change(s);
	run_for(s, 20 * SEC);
	s->writes_of[ACC] = RUNS;
	settle(s);
}

static void path_index_on_access_port(struct sys *s)
{
	index_on_access_port(s, mdl_row_make(MDL_PEER_MARKER, 3, peer(9)));
}

static void path_index_in_the_mark(struct sys *s)
{
	struct mdl_filter f = mdl_row_make(MDL_PEER_MARKER, 1, peer(9));

	f.content.mark = 0x83000000;
	index_on_access_port(s, f);
}

static void path_part_of_byte(struct sys *s)
{
	struct mdl_filter f = row(MDL_MARKER);

	f.content.mark_mask = 0x0f000000;
	index_on_access_port(s, f);
}

/* A peer comes for one whose filters need one and a half seconds to go. Two quick passes follow. */
static void path_slow_delete(struct sys *s)
{
	run_begin(s, true, 2, 3, 4);
	peers_set(&s->node.es[0], 5, 3, 4);
	s->slow = 1500 * MSEC;
	change(s);
	until_decided(s);
	while (s->answered < s->write_count && (!red || fault != FAULT_NONE))
		sys_step(s);
	s->slow = 0;
	until_decided(s);
	bell(s, PORT);
	until_decided(s);
	bell(s, PORT);
	settle(s);
}

/* two devices name another address each under one index. One delete is refused */
static void path_two_addresses(struct sys *s)
{
	struct mdl_node node = node_of(true, 2, 3, 0);

	run_again(s, true, &node);
	mdl_link_make(&s->k, OTHER_VX, MDL_VXLAN, true);
	mdl_link_move(&s->k, OTHER_VX, BR);
	mdl_place_set(&s->k, OTHER_VX, ZEBRA_TC_PLACE_CLSACT, false, false);
	put(&s->k, OTHER_VX, mdl_row_make(MDL_PEER_MARKER, 1, peer(9)));
	s->pure = false;
	s->writes_of[OTHER_VX] = REFUSED;
	zebra_start(s);
	run_for(s, 5 * SEC);
	s->writes_of[OTHER_VX] = RUNS;
	settle(s);
}

/* the filter of another kind comes to the key between the look and the delete */
static void path_other_kind(struct sys *s)
{
	struct mdl_filter f = row(MDL_NON_DF_DROP), other = f;

	other.kind = ZEBRA_TC_KIND_OTHER;
	run_begin(s, true, 0, 0, 0);
	s->node.es[0].not_df = false;
	change(s);
	until_decided(s);
	rival_take(s, PORT, f);
	mdl_request(&s->k, &(struct mdl_req){ .op = MDL_PUT, .ifindex = PORT, .filter = other },
		    NULL);
	run_for(s, 2 * SEC);
	take(&s->k, PORT, other);
	settle(s);
}

/* another one has its filter in chain 0, where the drop stands in chain 17 */
static void path_other_chain(struct sys *s)
{
	struct mdl_filter other = row(MDL_NON_DF_DROP);

	other.key.chain = 0;
	run_begin(s, true, 0, 0, 0);
	rival_put(s, PORT, other);
	s->node.es[0].not_df = false;
	change(s);
	run_for(s, 2 * SEC);
	rival_take(s, PORT, other);
	settle(s);
}

/* the jump stands on a plain ingress qdisc. A clsact with a filter at its ingress takes the place */
static void path_place_changes(struct sys *s)
{
	struct mdl_filter other = row(MDL_JUMP);

	other.key.parent = INGRESS;
	run_begin(s, false, 2, 0, 0);
	rival_place(s, PORT, ZEBRA_TC_PLACE_INGRESS, false, false);
	put(&s->k, PORT, row(MDL_JUMP));
	until_decided(s);
	rival_place(s, PORT, ZEBRA_TC_PLACE_CLSACT, false, false);
	put(&s->k, PORT, other);
	run_for(s, 2 * SEC);
	rival_take(s, PORT, other);
	settle(s);
}

/* one address has two indexes, by two devices of the run before */
static void path_second_index(struct sys *s)
{
	struct mdl_node node = node_of(true, 2, 3, 0);

	run_again(s, true, &node);
	mdl_link_make(&s->k, OTHER_VX, MDL_VXLAN, true);
	mdl_link_move(&s->k, OTHER_VX, BR);
	mdl_place_set(&s->k, OTHER_VX, ZEBRA_TC_PLACE_CLSACT, false, false);
	put(&s->k, OTHER_VX, mdl_row_make(MDL_PEER_MARKER, 3, peer(2)));
	s->pure = false;
	zebra_start(s);
	settle(s);
}

static void path_vxlan_elsewhere(struct sys *s)
{
	run_begin(s, true, 2, 3, 0);
	mdl_link_make(&s->k, OTHER_BR, MDL_BRIDGE, false);
	mdl_link_make(&s->k, OTHER_VX, MDL_VXLAN, true);
	mdl_link_move(&s->k, OTHER_VX, OTHER_BR);
	hear(s);
	rival_put(s, BR, clear_that_marks());
	settle(s);
}

/* a clear on one of two VXLAN devices, right in itself or with a mark */
static void path_clear_on_vxlan(struct sys *s)
{
	unsigned int marks;

	for (marks = 0; marks <= 1; marks++) {
		run_begin(s, true, 2, 3, 0);
		mdl_link_make(&s->k, OTHER_VX, MDL_VXLAN, true);
		mdl_link_move(&s->k, OTHER_VX, BR);
		hear(s);
		settle(s);
		rival_put(s, OTHER_VX, marks ? clear_that_marks() : row(MDL_CLEAR_IN));
		settle(s);
	}
}

static void path_no_segment_left(struct sys *s)
{
	run_begin(s, true, 2, 3, 0);
	rival_move(s, PORT, 0);
	settle(s);
}

/* the marker's device goes to a bridge without a segment. That bridge is asked too */
static void path_marker_moves(struct sys *s)
{
	run_begin(s, true, 2, 3, 0);
	mdl_link_make(&s->k, OTHER_BR, MDL_BRIDGE, false);
	hear(s);
	s->writes_of[VX] = REFUSED;
	rival_move(s, VX, OTHER_BR);
	run_for(s, 5 * SEC);
	s->writes_of[VX] = RUNS;
	settle(s);
}

static void path_first_writes(struct sys *s)
{
	run_begin(s, true, 2, 3, 0);
}

/* somebody deletes the clear whenever it is there, for more than two minutes */
static void path_rival_never_stops(struct sys *s)
{
	int64_t until;

	run_begin(s, true, 2, 3, 0);
	until = s->now + 130 * (int64_t)SEC;
	while (s->now < until && (!red || fault != FAULT_NONE)) {
		if (mdl_row_find(&s->k.hooks[BR], MDL_CLEAR_IN, 0))
			rival_take(s, BR, row(MDL_CLEAR_IN));
		sys_step(s);
	}
	settle(s);
}

/* the same with writes that never get into the queue */
static void path_never_queued(struct sys *s)
{
	run_begin(s, true, 2, 3, 0);
	s->writes_of[PORT] = UNQUEUED;
	rival_take(s, PORT, row(MDL_JUMP));
	run_for(s, 130 * (int64_t)SEC);
	s->writes_of[PORT] = RUNS;
	settle(s);
}

/* more peers than indexes, all of which are in use */
static void path_no_free_index(struct sys *s)
{
	run_begin(s, true, 2, 3, 4);
	s->node.es[0].peers[s->node.es[0].peer_count++] = vtep(5);
	change(s);
	run_for(s, 100 * (int64_t)SEC);
	peers_set(&s->node.es[0], 5, 3, 4);
	change(s);
	settle(s);
}

/* a write answers when the next pass has been due for a second */
static void path_late_answer(struct sys *s)
{
	run_begin(s, true, 2, 3, 0);
	s->slow = 31 * (int64_t)SEC;
	rival_take(s, PORT, row(MDL_JUMP));
	run_for(s, 40 * (int64_t)SEC);
	s->slow = 0;
	settle(s);
}

/* an answer does not come: after a minute nothing is known */
static void path_no_answer(struct sys *s)
{
	run_begin(s, true, 2, 3, 0);
	rival_take(s, PORT, row(MDL_JUMP));
	until_decided(s);
	s->now += 59 * (int64_t)SEC;
	judge_verdict(s);
	s->now += 2 * (int64_t)SEC;
	judge_verdict(s);
}

/* the old drop of a node that is the forwarder now, with no word of its configuration */
static void path_no_configuration(struct sys *s)
{
	struct mdl_node node = node_of(false, 2, 3, 0);
	int64_t until;

	run_again(s, true, &node);
	s->start.configured = false;
	s->start.echoed = false;
	zebra_start(s);
	until = s->now + 200 * (int64_t)SEC;
	run_for(s, 200 * (int64_t)SEC);
	JUDGE(9,
	      !s->over && s->now >= until && mdl_row_find(&s->k.hooks[PORT], MDL_NON_DF_DROP, 0));
	/* sixty seconds from now on, not from the start */
	s->start.configured = true;
	start_told(s);
	run_for(s, 58 * (int64_t)SEC);
	JUDGE(9, !s->over);
	run_for(s, 4 * (int64_t)SEC);
	JUDGE(9, s->over);
	settle(s);
}

/* the old drop says that there was a peer: the start waits for it, up to a minute */
static void path_old_drop_without_peer(struct sys *s)
{
	struct mdl_node node = node_of(false, 0, 0, 0);
	unsigned int comes;

	for (comes = 0; comes <= 1; comes++) {
		run_again(s, true, &node);
		s->routed[0] = false;
		zebra_start(s);
		run_for(s, 30 * SEC);
		JUDGE(9, !s->over);
		if (comes) {
			s->routed[0] = true;
			start_told(s);
			run_for(s, 5 * SEC);
			JUDGE(9, s->over);
		} else {
			run_for(s, 32 * (int64_t)SEC);
			JUDGE(9, s->over);
		}
		settle(s);
	}
}

static bool keeps_bias(const struct sys *s)
{
	return mdl_row_find(&s->k.hooks[PORT], MDL_BIAS_DROP, 1) &&
	       mdl_row_find(&s->k.hooks[PORT], MDL_BIAS_DROP, 2);
}

/*
 * The forwarder's drops of what its peers sent say the same: bgpd started too,
 * and hears of them long after its echo, or never.
 */
static void path_forwarder_without_peer(struct sys *s)
{
	struct mdl_node node = node_of(false, 0, 0, 0);
	unsigned int comes;

	for (comes = 0; comes <= 1; comes++) {
		run_again(s, false, &node);
		s->routed[0] = false;
		zebra_start(s);
		run_for(s, 30 * SEC);
		JUDGE(9, !s->over && keeps_bias(s));
		if (comes) {
			s->routed[0] = true;
			peers_set(&s->node.es[0], 2, 3, 0);
			change(s);
			JUDGE(9, keeps_bias(s));
			run_for(s, 5 * SEC);
			JUDGE(9, s->over && keeps_bias(s));
		} else {
			run_for(s, 32 * (int64_t)SEC);
			JUDGE(9, s->over);
		}
		settle(s);
	}
}

/* zebra starts behind an earlier run that knew the peers .2 and .3, and waits for long */
static void start_waits(struct sys *s, bool was_not_df, bool not_df, uint8_t a, uint8_t b)
{
	struct mdl_node node = node_of(not_df, a, b, 0);

	run_again(s, was_not_df, &node);
	s->routed[0] = a || b;
	s->start.echoed = false;
	zebra_start(s);
	run_for(s, 2 * SEC);
}

static void peers_are(struct sys *s, bool not_df, uint8_t a, uint8_t b)
{
	s->node.es[0].not_df = not_df;
	peers_set(&s->node.es[0], a, b, 0);
	s->routed[0] = a || b;
	change(s);
}

static bool port_has(const struct sys *s, enum mdl_row which, uint8_t index)
{
	return mdl_row_find(&s->k.hooks[PORT], which, index);
}

static void start_ends_now(struct sys *s)
{
	s->start.echoed = true;
	start_told(s);
	settle(s);
}

/*
 * A peer comes in the start and goes in it, the other one stays or did not come yet. Its
 * drop goes at once, that of the other one and the path to it stay.
 */
static void path_peer_leaves_in_start(struct sys *s)
{
	for (unsigned int other = 0; other <= 1; other++) {
		start_waits(s, false, false, 2, other ? 3 : 0);
		JUDGE(9, keeps_bias(s));
		peers_are(s, false, 0, other ? 3 : 0);
		run_for(s, 2 * SEC);
		JUDGE(9, !s->over && !port_has(s, MDL_BIAS_DROP, 1));
		JUDGE(9, port_has(s, MDL_BIAS_DROP, 2) && port_has(s, MDL_JUMP, 0));
		start_ends_now(s);
	}
}

/* The same, and for a while the kernel does not delete it. */
static void path_peer_leaves_in_start_refused(struct sys *s)
{
	start_waits(s, false, false, 2, 3);
	s->writes_of[PORT] = REFUSED;
	peers_are(s, false, 0, 3);
	run_for(s, 8 * SEC);
	JUDGE(9, keeps_bias(s));
	s->writes_of[PORT] = RUNS;
	run_for(s, 15 * SEC);
	JUDGE(9, !s->over && !port_has(s, MDL_BIAS_DROP, 1) && port_has(s, MDL_BIAS_DROP, 2));
	start_ends_now(s);
}

/*
 * The earlier run did not forward. One of its peers comes with the word that another node
 * forwards, and goes: this node is the forwarder of those it knows. The other peer was not
 * heard of yet and can be the forwarder, so all that came from the overlay is dropped on.
 */
static void path_told_by_another(struct sys *s)
{
	start_waits(s, true, true, 0, 0);
	peers_are(s, true, 0, 3);
	run_for(s, 2 * SEC);
	peers_are(s, false, 0, 0);
	run_for(s, 5 * SEC);
	JUDGE(9, !s->over && port_has(s, MDL_NON_DF_DROP, 0) && port_has(s, MDL_JUMP, 0) &&
			 port_has(s, MDL_BIAS_DROP, 1));
	start_ends_now(s);
}

/* bgpd ends in the start and its peers go with it, then a new one says who forwards. */
static void path_bgpd_ends_in_start(struct sys *s)
{
	start_waits(s, false, false, 2, 3);
	s->silent[0] = true;
	peers_are(s, true, 0, 0);
	run_for(s, 2 * SEC);
	JUDGE(9, !s->over && keeps_bias(s));
	s->silent[0] = false;
	peers_are(s, false, 0, 0);
	run_for(s, 2 * SEC);
	JUDGE(9, !s->over && keeps_bias(s));
	start_ends_now(s);
}

/*
 * bgpd ends and another one says who forwards, and no decision was made in between. What the
 * first one told of a peer does not say that it has left: the new one does not name it, or
 * names it and takes that back before anybody looked. Once a decision saw it there with the
 * new one, its drop goes when it leaves.
 */
static void path_another_bgpd_in_start(struct sys *s)
{
	enum { NOT_NAMED, NAMED_UNSEEN, NAMED, ENDS };

	for (unsigned int peer = 0; peer < ENDS; peer++) {
		start_waits(s, false, false, 2, 3);
		s->sessions++;
		if (peer != NOT_NAMED)
			peers_are(s, false, 2, 3);
		if (peer == NAMED)
			run_for(s, 2 * SEC);
		peers_are(s, false, 0, 3);
		run_for(s, 2 * SEC);
		JUDGE(9, !s->over && port_has(s, MDL_BIAS_DROP, 2) && port_has(s, MDL_JUMP, 0));
		JUDGE(9, port_has(s, MDL_BIAS_DROP, 1) == (peer != NAMED));
		start_ends_now(s);
	}
}

/* The port becomes that of another segment, whose peers are to be heard of. */
static void path_port_of_another_segment(struct sys *s)
{
	start_waits(s, false, false, 2, 3);
	s->node.es[1] = s->node.es[0];
	peers_set(&s->node.es[1], 3, 0, 0);
	s->routed[1] = true;
	s->node.es[0].port = 0;
	change(s);
	run_for(s, 2 * SEC);
	JUDGE(9, !s->over && keeps_bias(s));
	start_ends_now(s);
}

/* The peer was one of two segments, and leaves one before it is heard of at the other. */
static void path_peer_of_two_segments(struct sys *s)
{
	struct mdl_node node = node_of(false, 2, 0, 0), was;

	node.es[1].port = ACC;
	sys_init(s, &node);
	s->routed[1] = false;
	mdl_link_make(&s->k, ACC, MDL_BOND, false);
	mdl_link_move(&s->k, ACC, BR);
	was = node;
	peers_set(&was.es[0], 2, 3, 0);
	peers_set(&was.es[1], 2, 3, 0);
	world_fill(&s->k, &was);
	s->start.echoed = false;
	zebra_start(s);
	run_for(s, 2 * SEC);
	peers_are(s, false, 0, 0);
	run_for(s, 2 * SEC);
	JUDGE(9, !s->over && !port_has(s, MDL_BIAS_DROP, 1) &&
			 mdl_row_find(&s->k.hooks[ACC], MDL_BIAS_DROP, 1) &&
			 mdl_row_find(&s->k.hooks[VX], MDL_PEER_MARKER, 1));
	start_ends_now(s);
}

/* what happens to the peers .2 and .3 of an earlier run while the start waits */
struct order {
	bool was_not_df;
	bool refused;
	/* the kernel says no while this one happens */
	unsigned int refused_at;
	unsigned int nth;
};

#define ORDER_STEPS 5

/*
 * In each step one of the two peers comes or goes, or the role changes. What an earlier run
 * dropped for a peer that did not come yet stays, and so does the drop of all. That one goes
 * when this node forwards, each of them came and one is here.
 */
static void order_run(struct sys *s, const struct order *order)
{
	bool here[2] = {}, came[2] = {}, not_df = false, old = order->was_not_df;
	unsigned int nth = order->nth, step, p;

	start_waits(s, order->was_not_df, false, 0, 0);
	for (step = 0; step < ORDER_STEPS; step++, nth /= 3) {
		if (nth % 3 < 2) {
			here[nth % 3] = !here[nth % 3];
			came[nth % 3] = true;
		} else {
			not_df = !not_df;
		}
		if (order->refused)
			s->writes_of[PORT] = step == order->refused_at ? REFUSED : RUNS;
		peers_are(s, not_df, here[0] ? 2 : 0, here[1] ? 3 : 0);
		run_for(s, 2 * SEC);
		JUDGE(9, !s->over && port_has(s, MDL_JUMP, 0));
		old = old && (not_df || !came[0] || !came[1] || (!here[0] && !here[1]));
		JUDGE(9, !old || port_has(s, MDL_NON_DF_DROP, 0));
		JUDGE(9, order->refused || port_has(s, MDL_NON_DF_DROP, 0) == (not_df || old));
		for (p = 0; p < 2; p++) {
			bool there = port_has(s, MDL_BIAS_DROP, p + 1);

			JUDGE(9, came[p] || there);
			if (order->refused)
				continue;
			JUDGE(9, !here[p] || there);
			JUDGE(9, order->was_not_df || !came[p] || here[p] || !there);
		}
	}
	s->writes_of[PORT] = RUNS;
	start_ends_now(s);
}

/* Every order in which the two peers come and go and the role changes. */
static bool every_order(void)
{
	static struct sys s;
	struct order order = {};
	unsigned int orders = 1, i, kind;

	for (i = 0; i < ORDER_STEPS; i++)
		orders *= 3;
	red = 0;
	for (kind = 0; kind < 2 * (ORDER_STEPS + 1); kind++)
		for (order.nth = 0; order.nth < orders; order.nth++) {
			order.was_not_df = kind % 2;
			order.refused = kind / 2;
			order.refused_at = kind / 2 - 1;
			order_run(&s, &order);
			zebra_fini(&s);
			if (red) {
				printf("order %u, an earlier forwarder %d, refused %d at %u: %s\n",
				       order.nth, !order.was_not_df, order.refused,
				       order.refused_at, red_text);
				return false;
			}
		}
	return true;
}

static void path_start_bridge_unread(struct sys *s)
{
	struct mdl_node node = node_of(true, 2, 3, 0);

	run_again(s, true, &node);
	s->looks_of[BR] = REFUSED;
	zebra_start(s);
	run_for(s, 10 * SEC);
	s->looks_of[BR] = RUNS;
	settle(s);
}

/* the drop of this run goes with the role, also while the start waits */
static void path_own_drop(struct sys *s)
{
	struct mdl_node node = node_of(true, 2, 3, 0);

	sys_init(s, &node);
	s->start.echoed = false;
	zebra_start(s);
	run_for(s, 5 * SEC);
	s->node.es[0].not_df = false;
	change(s);
	run_for(s, 5 * SEC);
	JUDGE(9, !s->over && !mdl_row_find(&s->k.hooks[PORT], MDL_NON_DF_DROP, 0));
	s->start.echoed = true;
	start_told(s);
	settle(s);
}

/*
 * The first good look shows an old drop or not. Somebody takes it away, zebra
 * puts its own. From then on nothing tells the two apart.
 */
static void path_two_histories(struct sys *s)
{
	struct zevpn_dp_evidence_dev was = {}, *now;
	unsigned int old;

	for (old = 0; old <= 1; old++) {
		/* the other peer is not heard of, so an old drop would wait for it */
		struct mdl_node node = node_of(true, 2, 0, 0);

		if (old) {
			run_again(s, true, &node);
		} else {
			run_again(s, true, &node);
			take(&s->k, PORT, row(MDL_NON_DF_DROP));
		}
		s->start.echoed = false;
		zebra_start(s);
		run_for(s, 5 * SEC);
		if (old) {
			rival_take(s, PORT, row(MDL_NON_DF_DROP));
			until_decided(s);
		}
		run_for(s, 5 * SEC);
		JUDGE(9, mdl_row_find(&s->k.hooks[PORT], MDL_NON_DF_DROP, 0));
		now = evidence_of(s, PORT);
		if (!old && now)
			was = *now;
		JUDGE(9, now && now->old_drop == was.old_drop && now->drop == was.drop);
		s->node.es[0].not_df = false;
		change(s);
		run_for(s, SEC);
		JUDGE(9, !s->over && !mdl_row_find(&s->k.hooks[PORT], MDL_NON_DF_DROP, 0));
		s->start.echoed = true;
		start_told(s);
		settle(s);
	}
}

/* an event every ten seconds */
static void path_bells(struct sys *s)
{
	unsigned int i;

	run_begin(s, true, 2, 3, 0);
	for (i = 0; i < 6; i++) {
		s->now += 10 * SEC;
		bell(s, PORT);
		steps(s, 4);
	}
	settle(s);
}

/* a filter comes behind the ingress question of the last look at a device that leaves the list */
static void path_behind_the_question(struct sys *s)
{
	run_begin(s, true, 2, 3, 0);
	mdl_link_make(&s->k, OTHER_VX, MDL_VXLAN, true);
	mdl_link_move(&s->k, OTHER_VX, BR);
	hear(s);
	settle(s);
	rival_move(s, OTHER_VX, 0);
	until_decided(s);
	until_looks(s);
	while (s->looked < s->list_count && s->looks[s->looked].ifindex != OTHER_VX &&
	       (!red || fault != FAULT_NONE))
		sys_step(s);
	steps(s, 2);
	mdl_place_set(&s->k, OTHER_VX, ZEBRA_TC_PLACE_CLSACT, false, false);
	put(&s->k, OTHER_VX, row(MDL_MARKER));
	s->pure = false;
	settle(s);
	/* it stays there until the device comes into a segment's bridge again */
	rival_move(s, OTHER_VX, BR);
	settle(s);
}

/* the clear is damaged while nobody can say which bridge a device with a marker is in */
static void path_unplaced_device(struct sys *s)
{
	run_begin(s, true, 2, 3, 0);
	mdl_link_make(&s->k, OTHER_VX, MDL_VXLAN, true);
	mdl_link_move(&s->k, OTHER_VX, BR);
	hear(s);
	settle(s);
	s->unplaced[OTHER_VX] = true;
	s->looks_of[OTHER_VX] = REFUSED;
	hear(s);
	rival_put(s, BR, clear_that_marks());
	run_for(s, 5 * SEC);
	s->unplaced[OTHER_VX] = false;
	s->looks_of[OTHER_VX] = RUNS;
	hear(s);
	settle(s);
}

typedef void (*path_fn)(struct sys *s);

/* the peers go and come back, more often in a minute than a device has free tries */
static void path_peers_come_and_go(struct sys *s)
{
	run_begin(s, false, 2, 3, 0);
	for (unsigned int i = 0; i < 8; i++) {
		peers_set(&s->node.es[0], i % 2 ? 2 : 0, i % 2 ? 3 : 0, 0);
		change(s);
		run_for(s, 2 * SEC);
	}
	settle(s);
}

/* the segment gets its peers, and a moment later its node becomes the forwarder */
static void opened_after(struct sys *s, unsigned int count)
{
	run_begin(s, true, 0, 0, 0);
	peers_set(&s->node.es[0], 2, 3, 0);
	change(s);
	steps(s, count);
	s->node.es[0].not_df = false;
	change(s);
}

static void path_opens_with_new_peers(struct sys *s)
{
	for (unsigned int i = 0; i < 24; i++) {
		opened_after(s, i);
		settle(s);
	}
}

/* The port of the new forwarder opens in a second and the time of some passes. */
static void opens_soon(struct sys *s)
{
	run_for(s, SEC + SEC / 2);
	JUDGE(14, !mdl_row_find(&s->k.hooks[PORT], MDL_NON_DF_DROP, 0));
}

/* no filter for a peer comes in, for one reason after the other: it opens all the same */
static void path_opens_without_filters(struct sys *s)
{
	struct mdl_filter f = row(MDL_JUMP);

	/* the kernel refuses them on one device */
	for (ifindex_t d = BR; d <= VX; d++) {
		run_begin(s, true, 0, 0, 0);
		s->writes_of[d] = REFUSED;
		peers_set(&s->node.es[0], 2, 3, 0);
		s->node.es[0].not_df = false;
		change(s);
		opens_soon(s);
		s->writes_of[d] = RUNS;
		settle(s);
	}

	/* somebody else's stands in front of them */
	f.key.parent = INGRESS;
	f.key.pref = 5;
	run_begin(s, true, 2, 3, 0);
	rival_put(s, VX, f);
	rival_take(s, VX, mdl_row_make(MDL_PEER_MARKER, 1, peer(2)));
	s->node.es[0].not_df = false;
	change(s);
	opens_soon(s);
	rival_take(s, VX, f);
	settle(s);
}

/* a device cannot be read, the port's bridge or one elsewhere: no index is given then */
static void path_opens_without_a_read(struct sys *s)
{
	for (ifindex_t d = BR; d < MDL_DEVS; d++) {
		if (d == PORT)
			continue;
		run_begin(s, true, 0, 0, 0);
		s->looks_of[d] = REFUSED;
		change(s);
		run_for(s, SEC);
		peers_set(&s->node.es[0], 2, 3, 0);
		s->node.es[0].not_df = false;
		change(s);
		opens_soon(s);
		s->looks_of[d] = RUNS;
		settle(s);
	}
}

/* other peers have every index */
static void path_opens_without_an_index(struct sys *s)
{
	run_begin(s, true, 2, 3, 4);
	peers_set(&s->node.es[0], 5, 6, 7);
	s->node.es[0].not_df = false;
	change(s);
	opens_soon(s);
	settle(s);
}

/* the tries of an old wish say nothing of the filters for the new one */
static void path_opens_behind_old_tries(struct sys *s)
{
	run_begin(s, false, 0, 0, 0);
	s->writes_of[PORT] = REFUSED;
	s->node.es[0].not_df = true;
	change(s);
	run_for(s, 5 * SEC);
	s->writes_of[PORT] = RUNS;
	run_for(s, 12 * SEC);
	s->writes_of[PORT] = REFUSED;
	peers_set(&s->node.es[0], 2, 3, 0);
	change(s);
	run_for(s, 5 * SEC);
	s->writes_of[PORT] = RUNS;
	s->node.es[0].not_df = false;
	change(s);
	settle(s);
}

/* nobody knows the port's bridge for a pass, or for some: it is the same wait */
static void path_opens_behind_an_unknown_bridge(struct sys *s)
{
	static const unsigned int passes[] = { 1, 10 };

	for (unsigned int i = 0; i < array_size(passes); i++) {
		int64_t began;

		run_begin(s, true, 0, 0, 0);
		s->writes_of[VX] = REFUSED;
		peers_set(&s->node.es[0], 2, 3, 0);
		s->node.es[0].not_df = false;
		change(s);
		began = s->now;
		run_for(s, SEC / 2);
		s->unplaced[PORT] = true;
		for (unsigned int n = 0; n < passes[i]; n++) {
			hear(s);
			until_decided(s);
		}
		s->unplaced[PORT] = false;
		hear(s);
		/* it is over at the next look, or a second behind the first begin */
		run_for(s, MAX(began + SEC, s->now) + SEC / 4 - s->now);
		JUDGE(14, !mdl_row_find(&s->k.hooks[PORT], MDL_NON_DF_DROP, 0));
		s->writes_of[VX] = RUNS;
		settle(s);
	}
}

/* a delete is taken back before it is sent, more often than a device has free tries */
static void path_withdrawn(struct sys *s)
{
	run_begin(s, true, 2, 3, 0);
	s->writes_of[VX] = WITHDRAWN;
	peers_set(&s->node.es[0], 0, 0, 0);
	for (unsigned int i = 0; i < 8; i++) {
		change(s);
		until_decided(s);
		JUDGE(13, s->write_count);
		while (s->answered < s->write_count && (!red || fault != FAULT_NONE))
			sys_step(s);
	}
	s->writes_of[VX] = RUNS;
	settle(s);
}

/* the kernel keeps the drop: behind the one wait there is no second one */
static void path_opens_when_it_can(struct sys *s)
{
	run_begin(s, true, 0, 0, 0);
	s->writes_of[VX] = REFUSED;
	s->writes_of[PORT] = REFUSED;
	peers_set(&s->node.es[0], 2, 3, 0);
	s->node.es[0].not_df = false;
	change(s);
	run_for(s, 3 * SEC);
	s->writes_of[PORT] = RUNS;
	run_for(s, 12 * SEC);
	JUDGE(14, !mdl_row_find(&s->k.hooks[PORT], MDL_NON_DF_DROP, 0));
	s->writes_of[VX] = RUNS;
	settle(s);
}

/* somebody takes a peer's marker out again and again */
static void path_rival_of_a_marker(struct sys *s)
{
	int64_t until;

	run_begin(s, false, 2, 3, 0);
	until = s->now + 130 * (int64_t)SEC;
	while (s->now < until && (!red || fault != FAULT_NONE)) {
		if (mdl_row_find(&s->k.hooks[VX], MDL_PEER_MARKER, 1))
			rival_take(s, VX, mdl_row_make(MDL_PEER_MARKER, 1, peer(2)));
		sys_step(s);
	}
	settle(s);
}

static const struct {
	const char *name;
	path_fn run;
} paths[] = {
	{ "quiet", path_quiet },
	{ "old drop", path_old_drop },
	{ "old drop until said", path_old_drop_until_said },
	{ "old drop, one peer", path_old_drop_one_peer },
	{ "stray on access port", path_stray_on_access_port },
	{ "access port unread", path_access_port_unread },
	{ "foreign filter", path_foreign_filter },
	{ "role changes", path_role_changes },
	{ "role changes back", path_role_changes_back },
	{ "last peer and role", path_last_peer_and_role },
	{ "last peer and role, puts refused", path_last_peer_and_role_refused },
	{ "port leaves", path_port_leaves },
	{ "clear and marker deleted", path_clear_and_marker_deleted },
	{ "clear marks", path_clear_marks },
	{ "device moves in", path_device_moves_in },
	{ "put and unread", path_put_and_unread },
	{ "marker unread", path_marker_unread },
	{ "clear on access port", path_clear_on_access_port },
	{ "start without clear", path_start_without_clear },
	{ "marker stays", path_marker_stays },
	{ "peer replaced", path_peer_replaced },
	{ "new peers unread marker", path_new_peers_unread_marker },
	{ "index on access port", path_index_on_access_port },
	{ "index in the mark", path_index_in_the_mark },
	{ "part of byte", path_part_of_byte },
	{ "slow delete", path_slow_delete },
	{ "two addresses", path_two_addresses },
	{ "other kind", path_other_kind },
	{ "other chain", path_other_chain },
	{ "place changes", path_place_changes },
	{ "second index", path_second_index },
	{ "vxlan elsewhere", path_vxlan_elsewhere },
	{ "clear on vxlan", path_clear_on_vxlan },
	{ "no segment left", path_no_segment_left },
	{ "marker moves", path_marker_moves },
	{ "first writes", path_first_writes },
	{ "rival never stops", path_rival_never_stops },
	{ "never queued", path_never_queued },
	{ "no free index", path_no_free_index },
	{ "late answer", path_late_answer },
	{ "no answer", path_no_answer },
	{ "no configuration", path_no_configuration },
	{ "old drop without peer", path_old_drop_without_peer },
	{ "forwarder without peer", path_forwarder_without_peer },
	{ "peer leaves in the start", path_peer_leaves_in_start },
	{ "peer leaves in the start, the delete is refused", path_peer_leaves_in_start_refused },
	{ "told by another peer", path_told_by_another },
	{ "bgpd ends in the start", path_bgpd_ends_in_start },
	{ "another bgpd in the start", path_another_bgpd_in_start },
	{ "port of another segment", path_port_of_another_segment },
	{ "peer of two segments", path_peer_of_two_segments },
	{ "start bridge unread", path_start_bridge_unread },
	{ "own drop", path_own_drop },
	{ "two histories", path_two_histories },
	{ "bells", path_bells },
	{ "behind the question", path_behind_the_question },
	{ "unplaced device", path_unplaced_device },
	{ "peers come and go", path_peers_come_and_go },
	{ "opens with new peers", path_opens_with_new_peers },
	{ "opens without filters", path_opens_without_filters },
	{ "opens without a read", path_opens_without_a_read },
	{ "opens without an index", path_opens_without_an_index },
	{ "opens behind old tries", path_opens_behind_old_tries },
	{ "opens when it can", path_opens_when_it_can },
	{ "opens behind an unknown bridge", path_opens_behind_an_unknown_bridge },
	{ "withdrawn", path_withdrawn },
	{ "rival of a marker", path_rival_of_a_marker },
};

/* The path keeps every condition. */
static bool path_kept(path_fn run)
{
	static struct sys s;

	red = 0;
	reds = 0;
	memset(&planted, 0, sizeof(planted));
	run(&s);
	zebra_fini(&s);
	return !red;
}

static bool every_path(void)
{
	unsigned int i;
	bool ok = true;

	for (i = 0; i < array_size(paths); i++)
		if (!path_kept(paths[i].run)) {
			printf("%s: %s\n", paths[i].name, red_text);
			ok = false;
		}
	return ok;
}

/* what is planted: the condition it has to break, on a path that keeps it otherwise */
static const struct {
	enum fault fault;
	uint8_t condition;
	path_fn run;
	const char *name;
} faults[] = {
	{ FAULT_OLD_DROP_UNSAID, 1, path_old_drop_until_said,
	  "an old drop is left out of the state" },
	{ FAULT_STRAY_UNSAID, 1, path_stray_on_access_port,
	  "a marker on an access port is left out" },
	{ FAULT_UNREAD_UNSAID, 1, path_access_port_unread,
	  "an access port that cannot be read is left out" },
	{ FAULT_FOREIGN_UNSAID, 1, path_foreign_filter,
	  "the filter of another at a forwarder without peers is left out" },
	{ FAULT_CHANGE_UNSAID, 1, path_role_changes, "the role changed during the pass" },
	{ FAULT_CHANGE_BACK_UNSAID, 1, path_role_changes_back,
	  "the role changed during the pass and back" },
	{ FAULT_ALWAYS_UNKNOWN, 1, path_quiet, "the answer is always unknown" },
	{ FAULT_PORT_LEFT_OUT, 1, path_port_leaves,
	  "the port of a segment without a bridge is not looked at" },
	{ FAULT_LAST_CLEAR, 2, path_clear_and_marker_deleted, "the clear of the last pass counts" },
	{ FAULT_CLEAR_BESIDE_MARKERS, 2, path_clear_marks,
	  "a wrong clear goes beside its markers" },
	{ FAULT_MOVED_IN, 2, path_device_moves_in,
	  "a device that moved in during the pass is not asked" },
	{ FAULT_PUT_NOT_ENTERED, 2, path_put_and_unread, "a put is not entered" },
	{ FAULT_FAILED_EMPTIES, 2, path_marker_unread, "a failed look empties the evidence" },
	{ FAULT_CLEAR_KEY, 2, path_clear_on_access_port,
	  "a mark at the key of a clear counts as a clear" },
	{ FAULT_START_KEEPS_MARKER, 3, path_start_without_clear,
	  "the start keeps a marker without a clear" },
	{ FAULT_MARKER_HELD_LONG, 3, path_marker_stays, "a marker without a clear is held long" },
	{ FAULT_FIRST_DELETE_OUT, 3, path_clear_and_marker_deleted,
	  "the first delete of a marker is left out" },
	{ FAULT_FREE_AT_ONCE, 4, path_peer_replaced, "an index is free when the peer goes" },
	{ FAULT_UNREAD_FORGOTTEN, 4, path_new_peers_unread_marker,
	  "a device that cannot be read is forgotten" },
	{ FAULT_PLAIN_FORGOTTEN, 4, path_index_on_access_port,
	  "only VXLAN devices and bonds use an index" },
	{ FAULT_MARK_NOT_READ, 4, path_index_in_the_mark, "the index in the mark is not read" },
	{ FAULT_PART_OF_BYTE, 4, path_part_of_byte, "a part of the byte counts as nothing" },
	{ FAULT_GIVEN_EARLY, 4, path_index_on_access_port,
	  "an index is given before all looks are entered" },
	{ FAULT_REST_EARLY, 4, path_slow_delete,
	  "the rest of an index begins at the last look that showed it" },
	{ FAULT_TWO_KEEP_ONE, 4, path_two_addresses, "an index with two addresses keeps one" },
	{ FAULT_NO_KIND, 5, path_other_kind, "a delete does not name the kind" },
	{ FAULT_NO_CHAIN, 5, path_other_chain, "a delete does not name the chain" },
	{ FAULT_WRONG_PARENT, 5, path_place_changes,
	  "a delete on a plain ingress qdisc names the ingress" },
	{ FAULT_FIRST_ANSWER, 6, path_first_writes, "the next look goes with the first answer" },
	{ FAULT_CLEAR_NEVER, 7, path_clear_marks, "a wrong clear is never repaired" },
	{ FAULT_SECOND_INDEX_STAYS, 7, path_second_index, "a second index of an address stays" },
	{ FAULT_CLEAR_WAITS_ELSEWHERE, 7, path_vxlan_elsewhere,
	  "a clear waits for a device in another bridge" },
	{ FAULT_CLEAR_WAITS_ON_VXLAN, 7, path_clear_on_vxlan,
	  "a clear on a VXLAN device waits for markers" },
	{ FAULT_UNDECIDED_FOR_EVER, 7, path_no_segment_left,
	  "a marker without a segment stays undecided" },
	{ FAULT_LOOK_SETS_BACK, 8, path_rival_never_stops,
	  "a look sets the count of the tries back" },
	{ FAULT_UNQUEUED_NOT_COUNTED, 8, path_never_queued,
	  "a write that was not queued is not counted" },
	{ FAULT_INDEX_DUE_AGAIN, 8, path_no_free_index,
	  "an index that is still held asks for a pass each second" },
	{ FAULT_NO_HOLD, 9, path_old_drop_one_peer, "the start keeps nothing" },
	{ FAULT_START_WITHOUT_CONFIG, 9, path_no_configuration,
	  "the sixty seconds run without a configuration" },
	{ FAULT_OLD_DROP_FOR_EVER, 9, path_old_drop_without_peer,
	  "an old drop holds the start for good" },
	{ FAULT_OLD_DROP_NOT_ASKED, 9, path_old_drop_without_peer,
	  "an old drop does not hold the start" },
	{ FAULT_BIAS_NOT_OLD, 9, path_forwarder_without_peer,
	  "a forwarder's old drops do not hold the start" },
	{ FAULT_BRIDGE_FAILED_MISSING, 9, path_start_bridge_unread,
	  "a failed look at the bridge is a missing clear" },
	{ FAULT_OWN_DROP_HELD, 9, path_own_drop, "the start keeps the drop of this run" },
	{ FAULT_START_KEEPS_LEFT, 9, path_peer_leaves_in_start,
	  "the start keeps the drop for a peer that left in it" },
	{ FAULT_TOLD_BY_ANOTHER, 9, path_told_by_another,
	  "one peer's word takes away the drop of all" },
	{ FAULT_SILENCE_IS_A_WORD, 9, path_bgpd_ends_in_start, "a peer left because bgpd ended" },
	{ FAULT_SEGMENT_NOT_NAMED, 9, path_port_of_another_segment,
	  "a peer left the segment that had the port before" },
	{ FAULT_SESSION_NOT_NAMED, 9, path_another_bgpd_in_start,
	  "a peer left that another bgpd told of" },
	{ FAULT_START_KEEPS_STRAY, 9, path_stray_on_access_port,
	  "the start keeps a marker on an access port" },
	{ FAULT_OLD_BY_LATER, 9, path_two_histories, "a later look makes a drop an old one" },
	{ FAULT_OLD_NEVER, 9, path_old_drop_one_peer, "no drop is an old one" },
	{ FAULT_BELL_SETS_BACK, 11, path_bells, "a bell sets the thirty seconds back" },
	{ FAULT_BRIDGE_LEFT_OUT, 11, path_marker_moves,
	  "the bridge of a marker that moved is not asked" },
	{ FAULT_PORT_LEFT_OUT, 11, path_port_leaves,
	  "the port of a segment without a bridge is not asked" },
	{ FAULT_CHANGE_IS_A_TRY, 13, path_peers_come_and_go, "a change counts as a try" },
	{ FAULT_UNDONE_HELD_LONG, 13, path_rival_of_a_marker,
	  "what somebody takes out is held for ten seconds" },
	{ FAULT_OPENS_IN_FRONT, 14, path_opens_with_new_peers,
	  "the port opens in front of its peers' filters" },
	{ FAULT_WAITS_AGAIN, 14, path_opens_when_it_can, "a wait that is over begins anew" },
	{ FAULT_WAITS_FOR_EVER, 14, path_opens_without_filters,
	  "the port waits for filters that do not come" },
	{ FAULT_WAIT_FORGOTTEN, 14, path_opens_behind_an_unknown_bridge,
	  "an unknown bridge ends the wait" },
	{ FAULT_WITHDRAWN_COUNTS, 13, path_withdrawn, "what was never sent is a try" },
	{ FAULT_DROP_GOES_IN_FRONT, 15, path_last_peer_and_role,
	  "an old drop goes in front of the one that takes its frames" },
};

static void every_fault(void)
{
	unsigned int i;
	char name[160];
	bool sound;

	for (i = 0; i < array_size(faults); i++) {
		sound = path_kept(faults[i].run);
		fault = faults[i].fault;
		path_kept(faults[i].run);
		fault = FAULT_NONE;
		snprintfrr(name, sizeof(name), "fault: %s, condition %d", faults[i].name,
			   faults[i].condition);
		if (sound && !((reds >> faults[i].condition) & 1))
			printf("broken instead: %x %s\n", reds, red ? red_text : "nothing");
		check(name, sound && (reds >> faults[i].condition) & 1);
	}
}

/* ---- worlds: every content, one pass ---- */

/* what a key has */
enum has { ABSENT, RIGHT, UNKNOWN, OTHER, HAS_MAX };

static const struct {
	ifindex_t at;
	enum mdl_row which;
	uint8_t index;
} keys[] = {
	{ BR, MDL_CLEAR_IN, 0 },    { BR, MDL_CLEAR_OUT, 0 },	{ VX, MDL_MARKER, 0 },
	{ VX, MDL_PEER_MARKER, 1 }, { VX, MDL_PEER_MARKER, 2 }, { PORT, MDL_JUMP, 0 },
	{ PORT, MDL_BIAS_DROP, 1 }, { PORT, MDL_BIAS_DROP, 2 }, { PORT, MDL_NON_DF_DROP, 0 },
};

/* the filter of a key, and one that has another content there */
static struct mdl_filter key_filter(unsigned int key, enum has has, unsigned int variant)
{
	uint8_t index = keys[key].index;
	struct mdl_filter f = mdl_row_make(keys[key].which, index, peer(index ? index + 1 : 0));

	f.unknown = has == UNKNOWN;
	if (has != OTHER)
		return f;
	switch (keys[key].which) {
	case MDL_ROW_NONE:
		break;
	case MDL_MARKER:
		f.content.mark = variant ? 0x81000000 : 0;
		break;
	case MDL_PEER_MARKER:
		if (variant) {
			f.content.mark = 0x83000000;
		} else {
			f.content.tunnel_src = addr(9);
			f.put_for = addr(9);
		}
		break;
	case MDL_JUMP:
		f.content.act = ZEBRA_TC_ACT_DROP;
		f.content.chain = 0;
		break;
	case MDL_BIAS_DROP:
	case MDL_NON_DF_DROP:
		/* the mask is that of the preference, so it is the action */
		f.content.act = variant ? ZEBRA_TC_ACT_OTHER : ZEBRA_TC_ACT_MARK;
		f.unreadable = variant;
		f.content.mark_mask = variant ? 0 : 0x000000ff;
		break;
	case MDL_CLEAR_IN:
	case MDL_CLEAR_OUT:
		f.content.mark = variant ? 0x82000000 : 0x80000000;
		break;
	}
	return f;
}

/* Two bits for each key, enum has. False: a kernel cannot have that. */
static bool contents_set(struct mdl_kernel *k, uint32_t contents, unsigned int variant)
{
	unsigned int i;

	for (i = 0; i < array_size(keys); i++) {
		enum has has = (contents >> (2 * i)) & 3;
		ifindex_t at = keys[i].at;
		struct mdl_filter f;

		if (has == ABSENT)
			continue;
		if (k->hooks[at].place == ZEBRA_TC_PLACE_NONE)
			mdl_place_set(k, at, ZEBRA_TC_PLACE_CLSACT, false, false);
		f = key_filter(i, has, variant);
		f.before = true;
		if (k->hooks[at].place != ZEBRA_TC_PLACE_CLSACT || put(k, at, f))
			return false;
	}
	return true;
}

#define CONTENTS (1u << (2 * array_size(keys)))

/* every key has the same */
static uint32_t contents_all(enum has has)
{
	uint32_t contents = 0;
	unsigned int i;

	for (i = 0; i < array_size(keys); i++)
		contents |= (uint32_t)has << (2 * i);
	return contents;
}

/* the contents near to nothing and near to all right: two keys at most have another one */
static bool contents_near(uint32_t contents)
{
	unsigned int i, absent = 0, right = 0;

	for (i = 0; i < array_size(keys); i++) {
		absent += ((contents >> (2 * i)) & 3) == ABSENT;
		right += ((contents >> (2 * i)) & 3) == RIGHT;
	}
	return absent + 1 >= array_size(keys) || right + 2 >= array_size(keys);
}

/* More than two keys have an attribute zebra does not know. To all but the state it is as none. */
static bool contents_strange(uint32_t contents)
{
	unsigned int i, unknown = 0;

	for (i = 0; i < array_size(keys); i++)
		unknown += ((contents >> (2 * i)) & 3) == UNKNOWN;
	return unknown > 2;
}

static unsigned long worlds, settled;

/* one pass from the state base with the kernel of s, and on to the end if wanted. s is used up */
static bool world_run(struct sys *s, bool on)
{
	unsigned int n = 0;
	uint32_t pass = s->passes;

	worlds++;
	while (s->looked == s->list_count && n++ < 20 && !red)
		sys_step(s);
	while (s->looked < s->list_count && n++ < 100 && !red)
		sys_step(s);
	JUDGE(11, s->passes > pass);
	if (on && !red) {
		settled++;
		settle(s);
	}
	zebra_fini(s);
	return !red;
}

/* zebra has begun and has read no device of the segments yet. over: the start is over all the same */
static void base_make(struct sys *s, const struct mdl_node *node, bool over)
{
	unsigned int i, n = 0;

	sys_init(s, node);
	s->routed[0] = s->routed[1] = true;
	for (i = 1; i < MDL_DEVS; i++)
		s->looks_of[i] = REFUSED;
	s->start.echoed = over;
	zebra_start(s);
	while ((s->over != over || s->looked < s->list_count || s->qdiscs_in) && n++ < STEPS &&
	       !red)
		sys_step(s);
	for (i = 1; i < MDL_DEVS; i++)
		s->looks_of[i] = RUNS;
	JUDGE(9, n < STEPS);
}

static void world_name(const char *what, uint32_t a, unsigned int b, unsigned int c)
{
	printf("%s %x %u %u: %s\n", what, a, b, c, red_text);
}

/* every so many of the contents is run in the start */
#define CONTENTS_START_STEP 53

/* all contents of the nine keys, for a node of one role or the other, behind the start and in it */
static bool world_contents(void)
{
	static struct sys base, s;
	unsigned int kind;
	uint32_t contents;

	for (kind = 0; kind < 4; kind++) {
		struct mdl_node node = node_of(kind & 1, 2, 3, 0);

		red = 0;
		base_make(&base, &node, kind & 2);
		for (contents = 0; contents < CONTENTS && !red; contents++) {
			unsigned int mix = contents * 2654435761u, variant = mix >> 31;
			bool near = contents_near(contents);

			/* behind the start each has one role, in it a part of them does */
			if (!near &&
			    (((mix >> 30) & 1) != (kind & 1) || contents_strange(contents) ||
			     (!(kind & 2) && contents % CONTENTS_START_STEP)))
				continue;
			sys_copy(&s, &base);
			s.pure = false;
			if (!contents_set(&s.k, contents, variant)) {
				zebra_fini(&s);
				continue;
			}
			/* the start is over after it, so all of it can settle */
			s.start.echoed = true;
			if (!world_run(&s, near))
				world_name("contents", contents, kind, variant);
		}
		zebra_fini(&base);
		if (red)
			return false;
	}
	return true;
}

/* what a look at a device gives */
enum looks { GOOD, FAILED, GONE, BARE, PLAIN, BLOCK_IN, BLOCK_OUT, LOOKS_MAX };

static void looks_set(struct sys *s, ifindex_t d, enum looks looks)
{
	switch (looks) {
	case GOOD:
	case LOOKS_MAX:
		break;
	case FAILED:
		s->looks_of[d] = REFUSED;
		break;
	case GONE:
		/* zebra has not heard of it */
		mdl_link_delete(&s->k, d);
		break;
	case BARE:
		mdl_place_set(&s->k, d, ZEBRA_TC_PLACE_NONE, false, false);
		break;
	case PLAIN: {
		struct mdl_hooks was = s->k.hooks[d];
		unsigned int i;

		mdl_place_set(&s->k, d, ZEBRA_TC_PLACE_INGRESS, false, false);
		for (i = 0; i < was.count; i++)
			put(&s->k, d, was.filters[i]);
		break;
	}
	case BLOCK_IN:
	case BLOCK_OUT: {
		struct mdl_hooks was = s->k.hooks[d];
		unsigned int i;

		mdl_place_set(&s->k, d, ZEBRA_TC_PLACE_CLSACT, looks == BLOCK_IN,
			      looks == BLOCK_OUT);
		for (i = 0; i < was.count; i++)
			put(&s->k, d, was.filters[i]);
		break;
	}
	}
}

/* the facts of a node beside the two of world_contents() */
static struct mdl_node node_kind(unsigned int kind)
{
	struct mdl_node node = node_of(kind & 1, 2, 3, 0);
	unsigned int i;

	switch (kind / 2) {
	case 1:
		peers_set(&node.es[0], 0, 0, 0);
		break;
	case 2:
		node.es[0].bypass = true;
		break;
	case 3:
		node.overlay = false;
		peers_set(&node.es[0], 0, 0, 0);
		break;
	case 4:
		/* others than those of the filters */
		peers_set(&node.es[0], 3, 4, 0);
		break;
	case 5:
		node.es[0].peer_count = MDL_PEERS;
		for (i = 0; i < MDL_PEERS; i++)
			node.es[0].peers[i] = addr(2 + i);
		break;
	}
	return node;
}

#define NODE_KINDS 12

/* the facts of the devices */
enum links {
	AS_IS,
	PORT_OUT,
	PORT_UNPLACED,
	PORT_NO_BOND,
	VX_OUT,
	VX_UNPLACED,
	VX_NO_MODE,
	VX_PER_VNI,
	BRIDGE_IS_VRF,
	LINKS_MAX,
};

static void links_set(struct sys *s, enum links links)
{
	switch (links) {
	case AS_IS:
	case LINKS_MAX:
		return;
	case PORT_OUT:
		mdl_link_move(&s->k, PORT, 0);
		break;
	case PORT_UNPLACED:
		s->unplaced[PORT] = true;
		break;
	case PORT_NO_BOND:
		s->k.topo.links[PORT].kind = MDL_PLAIN;
		break;
	case VX_OUT:
		mdl_link_move(&s->k, VX, 0);
		break;
	case VX_UNPLACED:
		s->unplaced[VX] = true;
		break;
	case VX_NO_MODE:
		s->modeless[VX] = true;
		break;
	case VX_PER_VNI:
		s->k.topo.links[VX].external = false;
		break;
	case BRIDGE_IS_VRF:
		s->k.topo.links[BR].kind = MDL_VRF;
		break;
	}
	hear(s);
}

/* a filter of somebody else, 0: none */
static void foreign_set(struct mdl_kernel *k, unsigned int kind)
{
	static const ifindex_t at[] = { 0, PORT, PORT, VX, VX, BR, BR, ACC, VX, BR, VX, BR, PORT };
	struct mdl_filter f = row(MDL_JUMP);
	ifindex_t d = kind < array_size(at) ? at[kind] : 0;

	if (!d)
		return;
	f.key.pref = 5;
	f.key.handle = 1;
	f.key.parent = kind % 2 ? EGRESS : INGRESS;
	if (kind >= 8) {
		/* a gateway MAC's drop: at two devices as it is written, at two with a group MAC */
		f = (struct mdl_filter){ .kind = ZEBRA_TC_KIND_FLOWER };
		f.key = (struct zebra_tc_key){ INGRESS, 0, 16, TC_PROTOCOL_ALL, 0x5e000001 };
		f.content.match = ZEBRA_TC_MATCH_MAC;
		f.content.mac.octet[0] = kind >= 10;
		f.content.mac.octet[5] = 1;
		f.content.act = ZEBRA_TC_ACT_DROP;
	}
	if (k->hooks[d].place == ZEBRA_TC_PLACE_NONE)
		mdl_place_set(k, d, ZEBRA_TC_PLACE_CLSACT, false, false);
	put(k, d, f);
	if (kind == 12)
		k->hooks[d].crowd = 16;
}

#define FOREIGNS 13

/* the contents that meet every look and every fact: nothing, all right, and one key that is not */
static uint32_t contents_few(unsigned int nth)
{
	unsigned int key = (nth - 2) / 2;

	if (nth < 2)
		return contents_all(nth ? RIGHT : ABSENT);
	return (contents_all(RIGHT) & ~(3u << (2 * key))) |
	       ((nth % 2 ? OTHER : ABSENT) << (2 * key));
}

#define CONTENTS_FEW (2 + 2 * array_size(keys))

struct surroundings {
	unsigned int node;
	enum links links;
	enum looks looks[3];
	unsigned int foreign;
	unsigned int contents;
	bool over;
};

static bool world_one(const struct sys *base, const struct surroundings *w)
{
	static struct sys s;
	ifindex_t d;

	red = 0;
	sys_copy(&s, base);
	s.pure = false;
	s.start.echoed = true;
	contents_set(&s.k, contents_few(w->contents), w->contents / 2 % 2);
	foreign_set(&s.k, w->foreign);
	for (d = BR; d <= PORT; d++)
		looks_set(&s, d, w->looks[d - BR]);
	if (w->links != AS_IS && w->looks[0] != GONE && w->looks[1] != GONE && w->looks[2] != GONE)
		links_set(&s, w->links);
	if (world_run(&s, false))
		return true;
	printf("node %u, links %u, looks %u %u %u, foreign %u, contents %u, %s: %s\n", w->node,
	       w->links, w->looks[0], w->looks[1], w->looks[2], w->foreign, w->contents,
	       w->over ? "over" : "start", red_text);
	return false;
}

/* every node with every fact of the devices, every look and every foreign filter, two at a time */
static bool world_surroundings(void)
{
	static struct sys base;
	struct surroundings w;
	unsigned int over, n;
	bool ok = true;

	for (over = 0; over <= 1 && ok; over++)
		for (w.node = 0; w.node < NODE_KINDS && ok; w.node++) {
			struct mdl_node node = node_kind(w.node);

			red = 0;
			w = (struct surroundings){ .node = w.node, .over = over };
			base_make(&base, &node, over);
			for (w.contents = 0; w.contents < CONTENTS_FEW && ok; w.contents++) {
				/* all looks at the three devices */
				for (n = 0; n < LOOKS_MAX * LOOKS_MAX * LOOKS_MAX && ok; n++) {
					if (w.node >= 2 && n % 23)
						continue;
					w.looks[0] = n % LOOKS_MAX;
					w.looks[1] = n / LOOKS_MAX % LOOKS_MAX;
					w.looks[2] = n / LOOKS_MAX / LOOKS_MAX;
					ok = world_one(&base, &w);
				}
				memset(w.looks, 0, sizeof(w.looks));
				for (w.foreign = 1; w.foreign < FOREIGNS && ok; w.foreign++)
					ok = world_one(&base, &w);
				w.foreign = 0;
				for (n = LOOKS_MAX * 3; n < LINKS_MAX * LOOKS_MAX * 3 && ok; n++) {
					w.links = n / (LOOKS_MAX * 3);
					w.looks[n % 3] = n / 3 % LOOKS_MAX;
					ok = world_one(&base, &w);
					w.looks[n % 3] = GOOD;
				}
				w.links = AS_IS;
			}
			zebra_fini(&base);
		}
	return ok;
}

/* ---- the world of marker and clear ---- */

/* the devices of the second world: a second bridge without a segment and a VXLAN device for one VNI */
enum { PER_VNI = OTHER_VX + 1 };

static void place_of(struct sys *s, ifindex_t d, unsigned int place)
{
	static const ifindex_t masters[] = { BR, OTHER_BR, 0, BR };

	mdl_link_move(&s->k, d, masters[place]);
	s->unplaced[d] = place == 3;
}

/* none, right, other */
static void pair_set(struct mdl_kernel *k, ifindex_t bridge, unsigned int has)
{
	if (!has)
		return;
	mdl_place_set(k, bridge, ZEBRA_TC_PLACE_CLSACT, false, false);
	put(k, bridge, has == 2 ? clear_that_marks() : row(MDL_CLEAR_IN));
	put(k, bridge, row(MDL_CLEAR_OUT));
}

static void marker_set(struct mdl_kernel *k, ifindex_t d, unsigned int has)
{
	struct mdl_filter f = row(MDL_MARKER);

	if (!has)
		return;
	if (has == 2)
		f.content.mark_mask = 0x0f000000;
	mdl_place_set(k, d, ZEBRA_TC_PLACE_CLSACT, false, false);
	put(k, d, f);
	if (has == 1)
		put(k, d, mdl_row_make(MDL_PEER_MARKER, 1, peer(2)));
}

/* every so many of the world is run */
#define WORLD_TWO_STEP	 97
#define WORLD_THREE_STEP 401

#define WORLD_TWO (4 * 4 * 3 * 3 * 3 * 3 * 3 * 6 * 5 * 2)

static bool world_two_nth(uint32_t nth, bool on)
{
	static struct sys s;
	struct mdl_node node = node_of(nth & 1, 2, 3, 0);
	uint32_t n = nth;
	unsigned int over, places[4], has[4], stray, unread;
	struct mdl_filter f;

#define PICK(count) (at = n % (count), n /= (count), at)
	unsigned int at;

	over = PICK(2);
	places[0] = PICK(4);
	places[1] = PICK(4);
	places[2] = PICK(3);
	has[0] = PICK(3);
	has[1] = PICK(3);
	has[2] = PICK(3);
	has[3] = PICK(3);
	stray = PICK(6);
	unread = PICK(5);
	places[3] = (nth / 7) % 4;
#undef PICK

	red = 0;
	sys_init(&s, &node);
	s.routed[0] = true;
	s.pure = false;
	mdl_link_make(&s.k, OTHER_BR, MDL_BRIDGE, false);
	mdl_link_make(&s.k, OTHER_VX, MDL_VXLAN, true);
	mdl_link_make(&s.k, PER_VNI, MDL_VXLAN, false);
	place_of(&s, VX, places[0]);
	place_of(&s, OTHER_VX, places[1]);
	place_of(&s, PER_VNI, places[2]);
	place_of(&s, ACC, places[3]);
	pair_set(&s.k, BR, has[0]);
	pair_set(&s.k, OTHER_BR, has[1]);
	marker_set(&s.k, VX, has[2]);
	marker_set(&s.k, OTHER_VX, has[3]);
	if (stray)
		mdl_place_set(&s.k, ACC, ZEBRA_TC_PLACE_CLSACT, false, false);
	f = stray == 1	 ? row(MDL_MARKER)
	    : stray == 2 ? row(MDL_JUMP)
	    : stray == 3 ? row(MDL_CLEAR_IN)
	    : stray == 4 ? clear_that_marks()
			 : row(MDL_NON_DF_DROP);
	if (stray)
		put(&s.k, ACC, f);
	if (unread)
		s.looks_of[unread == 1	 ? VX
			   : unread == 2 ? OTHER_VX
			   : unread == 3 ? ACC
					 : BR] = REFUSED;
	if (over) {
		/* only what the start waits for is there at once: three seconds on */
		s.start.echoed = true;
	} else {
		s.start.echoed = false;
	}
	zebra_start(&s);
	run_for(&s, over ? 4 * SEC : 500 * MSEC);
	if (on && !red) {
		memset(s.unplaced, 0, sizeof(s.unplaced));
		memset(s.looks_of, 0, sizeof(s.looks_of));
		s.start.echoed = true;
		hear(&s);
		settled++;
		settle(&s);
	}
	worlds++;
	zebra_fini(&s);
	if (red)
		world_name("bridges", nth, on, 0);
	return !red;
}

/* A part of them, evenly taken: the step has no factor in common with their number. */
static bool world_bridges(void)
{
	uint32_t n;

	for (n = 0; n < WORLD_TWO; n += WORLD_TWO_STEP)
		if (!world_two_nth(n, true))
			return false;
	return true;
}

/* ---- the world of the indexes ---- */

/* what a VXLAN device has at the key of an index */
static void index_filter(struct mdl_kernel *k, ifindex_t d, unsigned int index, unsigned int has)
{
	struct mdl_filter f = mdl_row_make(MDL_PEER_MARKER, index, peer(has <= 3 ? has + 1 : 9));

	switch (has) {
	case 0:
		return;
	case 4:
		/* the index of another one in the mark */
		f.content.mark = 0x80000000 + (index % POOL + 1) * 0x01000000;
		break;
	case 5:
		f.content.mark_mask = 0xf0000000;
		break;
	case 6:
		f.content.act = ZEBRA_TC_ACT_OTHER;
		f.unreadable = true;
		break;
	}
	if (k->hooks[d].place == ZEBRA_TC_PLACE_NONE)
		mdl_place_set(k, d, ZEBRA_TC_PLACE_CLSACT, false, false);
	/* two of one address in one preference are refused: then there is one */
	put(k, d, f);
}

#define WORLD_THREE (7 * 7 * 7 * 7 * 7 * 7 * 4)

static bool world_three_nth(uint32_t nth, bool on)
{
	static struct sys s;
	struct mdl_node node = node_of(false, 2, 3, 0);
	uint32_t n = nth;
	unsigned int i;

	/* two segments that share a peer, or have the three between them */
	node.es[1] = node.es[0];
	node.es[1].port = OTHER_BR;
	node.es[1].not_df = true;
	peers_set(&node.es[1], 3, nth & 1 ? 4 : 0, 0);
	red = 0;
	sys_init(&s, &node);
	s.routed[0] = s.routed[1] = true;
	s.pure = false;
	mdl_link_make(&s.k, OTHER_BR, MDL_BOND, false);
	mdl_link_move(&s.k, OTHER_BR, BR);
	mdl_link_make(&s.k, OTHER_VX, MDL_VXLAN, true);
	mdl_link_move(&s.k, OTHER_VX, BR);
	for (i = 0; i < 6; i++, n /= 7)
		index_filter(&s.k, i < 3 ? VX : OTHER_VX, i % 3 + 1, n % 7);
	pair_set(&s.k, BR, 1);
	if (n & 1) {
		mdl_place_set(&s.k, PORT, ZEBRA_TC_PLACE_CLSACT, false, false);
		for (i = 1; i <= POOL; i++)
			put(&s.k, PORT, mdl_row_make(MDL_BIAS_DROP, i, peer(9 - i)));
	}
	if (n & 2)
		s.looks_of[OTHER_VX] = REFUSED;
	zebra_start(&s);
	run_for(&s, 500 * MSEC);
	if (on && !red) {
		s.looks_of[OTHER_VX] = RUNS;
		settled++;
		settle(&s);
	}
	worlds++;
	zebra_fini(&s);
	if (red)
		world_name("indexes", nth, on, 0);
	return !red;
}

static bool world_indexes(void)
{
	uint32_t n;

	for (n = 0; n < WORLD_THREE; n += WORLD_THREE_STEP)
		if (!world_three_nth(n, true))
			return false;
	return true;
}

/* every so many of the paths of two and of three acts is run */
#define TWO_ACTS_STEP	1201
#define THREE_ACTS_STEP 3001
/* and of these every so many second acts */
#define SECOND_ACT_STEP 211

/* ---- paths of others, all of them up to a length ---- */

/* the acts of somebody else, or of fate, between two steps */
enum {
	/* one for each key: its filter goes, its filter has another content */
	ACT_TAKE,
	ACT_OTHER = ACT_TAKE + array_size(keys),
	ACT_BARE_BR = ACT_OTHER + array_size(keys),
	ACT_BARE_VX,
	ACT_BARE_PORT,
	ACT_PLAIN_BR,
	ACT_PLAIN_VX,
	ACT_PLAIN_PORT,
	ACT_BLOCK_BR,
	/* out of the bridge, or into it */
	ACT_MOVE_VX,
	ACT_MOVE_PORT,
	/* another device under the number */
	ACT_NEW_VX,
	ACT_NEW_PORT,
	ACT_NUMBER_REUSED,
	ACT_ROLE,
	ACT_PEER_GOES,
	ACT_PEER_REPLACED,
	ACT_STRAY_MARKER,
	ACT_STRAY_CLEAR,
	ACT_FOREIGN,
	/* what becomes of the next request */
	ACT_REFUSED,
	ACT_SKIPPED,
	ACT_UNQUEUED,
	ACT_RESTART,
	/* zebra hears nothing from here on */
	ACT_DEAF,
	ACTS,
};

static bool act_again(struct sys *s, ifindex_t d, enum mdl_kind kind, ifindex_t master)
{
	mdl_link_make(&s->k, d, kind, kind == MDL_VXLAN);
	mdl_link_move(&s->k, d, master);
	s->disturbed = s->passes;
	hear(s);
	return true;
}

static bool act_place(struct sys *s, ifindex_t d, enum zebra_tc_place place, bool shared)
{
	if (s->k.topo.links[d].kind == MDL_NO_DEVICE ||
	    (s->k.hooks[d].place == place && s->k.hooks[d].shared_ingress == shared))
		return false;
	rival_place(s, d, place, shared, false);
	return true;
}

/* False: it would change nothing. */
static bool act_do(struct sys *s, unsigned int act)
{
	struct mdl_es *es = &s->node.es[0];

	if (act < ACT_BARE_BR) {
		unsigned int key = act % array_size(keys);
		ifindex_t at = keys[key].at;
		struct mdl_filter f = key_filter(key, act < ACT_OTHER ? RIGHT : OTHER, 0);

		if (!mdl_row_find(&s->k.hooks[at], keys[key].which, keys[key].index))
			return false;
		if (act < ACT_OTHER)
			rival_take(s, at, f);
		else
			rival_put(s, at, f);
		return true;
	}
	switch (act) {
	case ACT_BARE_BR:
	case ACT_BARE_VX:
	case ACT_BARE_PORT:
		return act_place(s, BR + (act - ACT_BARE_BR), ZEBRA_TC_PLACE_NONE, false);
	case ACT_PLAIN_BR:
	case ACT_PLAIN_VX:
	case ACT_PLAIN_PORT:
		return act_place(s, BR + (act - ACT_PLAIN_BR), ZEBRA_TC_PLACE_INGRESS, false);
	case ACT_BLOCK_BR:
		return act_place(s, BR, ZEBRA_TC_PLACE_CLSACT, true);
	case ACT_MOVE_VX:
		rival_move(s, VX, s->k.topo.links[VX].master ? 0 : BR);
		return true;
	case ACT_MOVE_PORT:
		rival_move(s, PORT, s->k.topo.links[PORT].master ? 0 : BR);
		return true;
	case ACT_NEW_VX:
		return act_again(s, VX, MDL_VXLAN, BR);
	case ACT_NEW_PORT:
		return act_again(s, PORT, MDL_BOND, BR);
	case ACT_NUMBER_REUSED:
		return act_again(s, VX, MDL_PLAIN, 0);
	case ACT_ROLE:
		es->not_df = !es->not_df;
		change(s);
		return true;
	case ACT_PEER_GOES:
		if (es->peer_count == 1)
			peers_set(es, 2, 3, 0);
		else
			es->peer_count = 1;
		change(s);
		return true;
	case ACT_PEER_REPLACED:
		es->peers[0] = vtep(ipaddr_is_same(&es->peers[0], peer(2)) ? 4 : 2);
		change(s);
		return true;
	case ACT_STRAY_MARKER:
		rival_put(s, ACC, mdl_row_make(MDL_PEER_MARKER, 1, peer(4)));
		return true;
	case ACT_STRAY_CLEAR:
		rival_put(s, ACC, clear_that_marks());
		return true;
	case ACT_FOREIGN:
		foreign_set(&s->k, 1);
		bell(s, PORT);
		return true;
	case ACT_REFUSED:
	case ACT_SKIPPED:
	case ACT_UNQUEUED:
		s->next = REFUSED + (act - ACT_REFUSED);
		return true;
	case ACT_RESTART:
		zebra_start(s);
		return true;
	case ACT_DEAF:
		if (s->deaf)
			return false;
		s->deaf = true;
		return true;
	}
	return false;
}

/* what is in zebra's way goes again, and it hears of all */
static void heal(struct sys *s)
{
	struct mdl_filter f = row(MDL_JUMP);
	ifindex_t d;

	s->deaf = false;
	for (d = BR; d <= PORT; d++)
		if (s->k.hooks[d].place == ZEBRA_TC_PLACE_INGRESS || s->k.hooks[d].shared_ingress)
			rival_place(s, d, ZEBRA_TC_PLACE_NONE, false, false);
	f.key.pref = 5;
	f.key.handle = 1;
	take(&s->k, PORT, f);
	hear(s);
}

static struct {
	unsigned int at;
	unsigned int act;
} acts_done[3];

static unsigned long searched[3];

/*
 * From here on: up to window steps, one of the acts behind each, and so on for
 * the acts that are left. Each path then runs to its end.
 */
static bool search(const struct sys *from, unsigned int done, unsigned int count,
		   const unsigned int window[], const unsigned int stride[])
{
	struct sys *s = malloc(sizeof(*s)), *t = malloc(sizeof(*t));
	unsigned int at, act, i;

	sys_copy(s, from);
	for (at = 0; at < window[done] && !red; at++) {
		for (act = 0; act < ACTS && !red; act++) {
			/* a part of the longer ones */
			if (searched[done]++ % stride[done])
				continue;
			sys_copy(t, s);
			acts_done[done].at = at;
			acts_done[done].act = act;
			if (act_do(t, act)) {
				if (done + 1 < count) {
					search(t, done + 1, count, window, stride);
				} else {
					worlds++;
					settled++;
					steps(t, 1);
					heal(t);
					settle(t);
				}
			}
			if (red && done + 1 == count) {
				printf("acts");
				for (i = 0; i < count; i++)
					printf(" %u after %u", acts_done[i].act, acts_done[i].at);
				printf(": %s\n", red_text);
			}
			zebra_fini(t);
		}
		sys_step(s);
		if (red && at < window[done]) {
			printf("acts");
			for (i = 0; i < done; i++)
				printf(" %u after %u", acts_done[i].act, acts_done[i].at);
			printf(", then %u: %s\n", at, red_text);
			break;
		}
	}
	zebra_fini(s);
	free(s);
	free(t);
	return !red;
}

/* before zebra's first pass, or when all is in place */
static void search_base(struct sys *s, bool not_df, bool settled_before, bool again)
{
	struct mdl_node node = node_of(not_df, 2, 3, 0);

	run_again(s, true, &node);
	if (!again) {
		sys_init(s, &node);
		s->routed[0] = true;
	}
	zebra_start(s);
	if (settled_before)
		settle(s);
}

static bool searches(unsigned int count, const unsigned int window[], const unsigned int stride[])
{
	static struct sys s;
	unsigned int kind;

	red = 0;
	for (kind = 0; kind < 6 && !red; kind++) {
		search_base(&s, kind & 1, kind / 2 == 1, kind / 2 == 2);
		if (!search(&s, 0, count, window, stride))
			printf("from the start %u, of %u acts\n", kind, count);
		zebra_fini(&s);
	}
	return !red;
}

/* paths the search found once: the start, then each act and the steps in front of it */
static const struct {
	unsigned int kind;
	unsigned int count;
	unsigned int acts[3][2];
} found[] = {
	/* the bond is made again during a pass, under a drop this run puts there */
	{ 1, 3, { { ACT_NEW_PORT, 16 }, { ACT_FOREIGN, 4 }, { ACT_NUMBER_REUSED, 3 } } },
	{ 1, 3, { { ACT_NEW_PORT, 16 }, { ACT_FOREIGN, 4 }, { ACT_ROLE, 3 } } },
	/* the VXLAN device's number goes to another device while indexes rest */
	{ 5, 3, { { ACT_OTHER + 6, 18 }, { ACT_NUMBER_REUSED, 9 }, { ACT_PEER_REPLACED, 3 } } },
};

static bool paths_found(void)
{
	static struct sys s;
	unsigned int i, n;

	red = 0;
	for (i = 0; i < array_size(found) && !red; i++) {
		search_base(&s, found[i].kind & 1, found[i].kind / 2 == 1, found[i].kind / 2 == 2);
		for (n = 0; n < found[i].count; n++) {
			steps(&s, found[i].acts[n][1]);
			act_do(&s, found[i].acts[n][0]);
		}
		steps(&s, 1);
		heal(&s);
		settle(&s);
		zebra_fini(&s);
		if (red)
			printf("path %u: %s\n", i, red_text);
	}
	return !red;
}

static bool one_act(void)
{
	return searches(1, (const unsigned int[]){ 90 }, (const unsigned int[]){ 1 });
}

static bool two_acts(void)
{
	return searches(2, (const unsigned int[]){ 60, 24 },
			(const unsigned int[]){ 1, TWO_ACTS_STEP });
}

static bool three_acts(void)
{
	return searches(3, (const unsigned int[]){ 40, 14, 14 },
			(const unsigned int[]){ 1, SECOND_ACT_STEP, THREE_ACTS_STEP });
}

int main(void)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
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
	check("paths: each one that is written down", every_path());
	check("paths: two peers of an earlier run in every order", every_order());
	check("worlds: all contents of the nine keys", world_contents());
	check("worlds: each look and each fact", world_surroundings());
	check("worlds: markers and clears of two bridges", world_bridges());
	check("worlds: indexes of two devices", world_indexes());
	check("search: one act of others", one_act());
	check("search: two acts of others", two_acts());
	check("search: three acts of others", three_acts());
	check("search: the paths it found once", paths_found());
	every_fault();
	printf("%lu worlds, %lu to their end, %lu passes, %lu steps, %lu verdicts\n", worlds,
	       settled, passes_seen, steps_seen, verdicts_seen);
	return failed;
}
