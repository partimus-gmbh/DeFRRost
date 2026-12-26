// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * A kernel for the tests of a segment's filters: devices under numbers, what
 * stands at the hooks of a clsact, and a look at them in its three steps. It
 * refuses what the kernels of the case suite bgp_evpn_mh_kernel refuse.
 *
 * Beside it three judges, none of which asks zebra:
 * - the oracle walks a frame through the hooks. It knows no wish.
 * - the wish says which filters a node's segments need.
 * - the book says what the filters of a device could still do, by the last
 *   whole look at it and by what was put since.
 *
 * All of it can be copied: a test keeps a state by assignment.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _TEST_ZEBRA_EVPN_MH_MODEL_H
#define _TEST_ZEBRA_EVPN_MH_MODEL_H

#include <zebra.h>

#include "zebra/zebra_tc_ident.h"

/* ---- devices ---- */

enum mdl_kind {
	MDL_NO_DEVICE,
	MDL_BRIDGE,
	MDL_BOND,
	MDL_VXLAN,
	/* any other device: a port nobody bonds */
	MDL_PLAIN,
	MDL_VRF,
};

/* the numbers of devices are 1 to MDL_DEVS - 1 */
#define MDL_DEVS 9

struct mdl_link {
	enum mdl_kind kind;
	/* MDL_VXLAN: one device for all VNIs, which tells the tunnel source */
	bool external;
	/* 0: none */
	ifindex_t master;
	/* another one for each device that is made */
	uint32_t made;
};

struct mdl_topo {
	struct mdl_link links[MDL_DEVS];
	uint32_t made;
};

/* A number that is taken gets a new device, whose qdisc and filters are gone. */
struct mdl_kernel;
void mdl_link_make(struct mdl_kernel *k, ifindex_t ifindex, enum mdl_kind kind, bool external);
/* The ports of a bridge that goes are in none. */
void mdl_link_delete(struct mdl_kernel *k, ifindex_t ifindex);
void mdl_link_move(struct mdl_kernel *k, ifindex_t ifindex, ifindex_t master);

/* the bridge a device is in, 0: none, also below a master of another kind */
ifindex_t mdl_bridge_of(const struct mdl_topo *t, ifindex_t ifindex);

/* ---- hooks ---- */

struct mdl_filter {
	struct zebra_tc_key key;
	enum zebra_tc_kind kind;
	struct zebra_tc_content content;
	/* what it does to the mark cannot be told: the act is ZEBRA_TC_ACT_OTHER */
	bool unreadable;
	/* it has an attribute zebra does not know */
	bool unknown;
	/* it stood there before this run of zebra */
	bool before;
	/* peer marker and bias drop: whose the index was when it was put */
	struct ipaddr put_for;
};

#define MDL_FILTERS 12

struct mdl_hooks {
	enum zebra_tc_place place;
	bool shared_ingress;
	bool shared_egress;
	uint8_t count;
	struct mdl_filter filters[MDL_FILTERS];
	/* filters of others beside these, which are only counted */
	uint8_t crowd;
};

struct mdl_kernel {
	struct mdl_topo topo;
	struct mdl_hooks hooks[MDL_DEVS];
};

/* What somebody does by hand. Whatever stood at the place is gone. */
void mdl_place_set(struct mdl_kernel *k, ifindex_t ifindex, enum zebra_tc_place place,
		   bool shared_ingress, bool shared_egress);

enum mdl_op {
	MDL_CLSACT,
	/* with NLM_F_EXCL */
	MDL_PUT,
	MDL_DELETE,
};

struct mdl_req {
	enum mdl_op op;
	ifindex_t ifindex;
	/* a delete looks at the key and, but for no_kind, at the kind alone */
	struct mdl_filter filter;
	/* MDL_DELETE: the message does not have the attribute */
	bool no_chain;
	bool no_kind;
};

/* what a request changed */
struct mdl_change {
	/* a clsact was made */
	bool clsact;
	/* the filter came or went, as it stood there */
	bool filter;
	struct mdl_filter what;
};

/* 0 or the errno of the answer. change may be NULL. */
int mdl_request(struct mdl_kernel *k, const struct mdl_req *req, struct mdl_change *change);

/* ---- a look ---- */

struct mdl_look {
	ifindex_t ifindex;
	/* the questions that were answered, 3: all */
	uint8_t steps;
	int error;
	struct mdl_hooks shown;
};

/* The next question of the look: the qdisc, the ingress, the egress. */
void mdl_look_step(const struct mdl_kernel *k, struct mdl_look *look);

/* The look as zebra gets it. zebra_tc_look_fini() ends it. */
void mdl_look_tell(const struct mdl_look *look, struct zebra_tc_look *told);

/* ---- the filters of a segment ---- */

enum mdl_row {
	MDL_ROW_NONE,
	MDL_MARKER,
	MDL_PEER_MARKER,
	MDL_JUMP,
	MDL_BIAS_DROP,
	MDL_NON_DF_DROP,
	MDL_CLEAR_IN,
	MDL_CLEAR_OUT,
};

#define MDL_INDEX_MAX 127

/* The right filter of a row. index and vtep for the two rows of a peer. */
struct mdl_filter mdl_row_make(enum mdl_row row, uint8_t index, const struct ipaddr *vtep);

/* The row whose key and kind a filter has. one_hook: at a plain ingress qdisc. */
enum mdl_row mdl_row_of(const struct mdl_filter *f, bool one_hook, uint8_t *index);

/* the filter of a row at the device, NULL: none */
const struct mdl_filter *mdl_row_find(const struct mdl_hooks *h, enum mdl_row row, uint8_t index);

/* it is what mdl_row_make() makes, but for an unknown attribute and the book's own fields */
bool mdl_filter_same(const struct mdl_filter *a, const struct mdl_filter *b);

/* ---- a node ---- */

#define MDL_ES	  2
#define MDL_PEERS 11

struct mdl_es {
	/* 0: the segment is not there */
	ifindex_t port;
	bool bypass;
	bool not_df;
	uint8_t peer_count;
	struct ipaddr peers[MDL_PEERS];
};

struct mdl_node {
	bool overlay;
	struct mdl_es es[MDL_ES];
};

/* the address of each index, all zeros: none */
struct mdl_indexes {
	struct ipaddr of[MDL_INDEX_MAX + 1];
};

/* The most split horizon peers a segment can have filters for. */
#define MDL_PEERS_FILTERED 10

/* The segment has a wish: a bond that is not in bypass, in a bridge with a VXLAN device. */
bool mdl_es_active(const struct mdl_topo *t, const struct mdl_node *node, const struct mdl_es *es);

/* The bridge has the port of an active segment. */
bool mdl_bridge_active(const struct mdl_topo *t, const struct mdl_node *node, ifindex_t bridge);

/* The bridge has an external VXLAN device. */
bool mdl_bridge_external(const struct mdl_topo *t, ifindex_t bridge);

/* The filters the device needs once the bridge clears the mark. The count. */
unsigned int mdl_wish(const struct mdl_topo *t, const struct mdl_node *node,
		      const struct mdl_indexes *indexes, ifindex_t ifindex,
		      struct mdl_filter wish[MDL_FILTERS]);

/* The device has every filter of its wish and no other with the key of a row. */
bool mdl_wish_met(const struct mdl_topo *t, const struct mdl_node *node,
		  const struct mdl_indexes *indexes, ifindex_t ifindex,
		  const struct mdl_hooks *hooks);

/* ---- the oracle ---- */

struct mdl_frame {
	/* the device it arrives on, or the bridge the node sends it from */
	ifindex_t in;
	/* the tunnel source, for one that arrives on a VXLAN device */
	struct ipaddr vtep;
	/* broadcast or multicast */
	bool group;
	uint32_t mark;
};

struct mdl_fate {
	bool dropped;
	/* a filter was met that nobody can run: anything can have happened */
	bool any;
	uint32_t mark;
};

/* The frame as it leaves on port, by way of the bridge both are in. */
struct mdl_fate mdl_walk_port(const struct mdl_topo *t, const struct mdl_hooks *hooks,
			      const struct mdl_frame *frame, ifindex_t port);

/* The frame as the node's routing gets it from the bridge device. */
struct mdl_fate mdl_walk_routing(const struct mdl_topo *t, const struct mdl_hooks *hooks,
				 const struct mdl_frame *frame);

/*
 * Every frame of the bridge of an active segment meets what is promised, with
 * these hooks: nothing from the segment's own VTEPs and, unless the node is
 * the forwarder, nothing from the overlay goes to all on the port. Every
 * other frame passes, and the routing sees no mark.
 */
bool mdl_promise_kept(const struct mdl_topo *t, const struct mdl_hooks *hooks,
		      const struct mdl_node *node, const struct mdl_es *es);

/*
 * A frame of the overlay that goes to all and has to stay off the port was
 * stopped by the hooks before, and passes with those of now.
 */
bool mdl_leak_begins(const struct mdl_topo *t, const struct mdl_hooks *before,
		     const struct mdl_hooks *now, const struct mdl_node *node,
		     const struct mdl_es *es);

/* ---- the book ---- */

/* what a filter, or a device, could do */
struct mdl_can {
	bool mark;
	bool drop;
	bool clear;
	/* a bit for each index it could write or drop by */
	uint64_t index[2];
};

struct mdl_can mdl_filter_can(const struct mdl_filter *f);
struct mdl_can mdl_can_everything(void);
void mdl_can_add(struct mdl_can *can, const struct mdl_can *more);
bool mdl_can_index(const struct mdl_can *can, uint8_t index);

#define MDL_BOOK 16

struct mdl_book_dev {
	/* nothing is known of the filters of an earlier time */
	bool everything;
	/* the device it was a part of a segment's bridge as, 0: never */
	uint32_t made;
	uint8_t count;
	struct mdl_filter filters[MDL_BOOK];
	/* mdl_filter_can() of each */
	struct mdl_can can[MDL_BOOK];
	/* there was a whole look at the device that is there now */
	uint32_t looked;
};

struct mdl_book {
	struct mdl_book_dev devs[MDL_DEVS];
	/* the start's list of qdiscs was read */
	bool listed;
	/* when an answer last touched the index, and the passes that had begun then */
	int64_t used[MDL_INDEX_MAX + 1];
	uint32_t used_pass[MDL_INDEX_MAX + 1];
};

/* zebra starts: the book is empty, the kernel stays. */
void mdl_book_start(struct mdl_book *book);
/* The start's list of qdiscs is here: it names each device that has one. */
void mdl_book_list(struct mdl_book *book, const struct mdl_kernel *k);
/* Devices or segments changed, as far as messages told it. */
void mdl_book_topo(struct mdl_book *book, const struct mdl_topo *t, const struct mdl_node *node);
/* A put is sent. */
void mdl_book_put(struct mdl_book *book, ifindex_t ifindex, const struct mdl_filter *f);
/* A write was answered. */
void mdl_book_answer(struct mdl_book *book, const struct mdl_req *req, int64_t now, uint32_t pass);
/* A look was answered. told: the device as zebra knows it. A failed one changes nothing. */
void mdl_book_look(struct mdl_book *book, const struct mdl_topo *told, const struct mdl_look *look,
		   int64_t now, uint32_t pass);

/*
 * What the device could do. clear_mark: also what a filter at the key of a
 * clear of a bridge marks, else that is left out.
 */
struct mdl_can mdl_book_can(const struct mdl_book *book, const struct mdl_topo *t,
			    ifindex_t ifindex, bool clear_mark);

/* The address a filter of the device could use the index for is another than vtep. */
bool mdl_book_other(const struct mdl_book *book, ifindex_t ifindex, uint8_t index,
		    const struct ipaddr *vtep);

#endif /* _TEST_ZEBRA_EVPN_MH_MODEL_H */
