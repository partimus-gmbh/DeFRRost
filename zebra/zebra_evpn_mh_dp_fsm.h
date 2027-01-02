// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What this node does with the broadcast and multicast of an Ethernet
 * segment, decided without I/O: its role, the nodes whose frames the
 * segment's port must not send back, what the port's dataplane is told, and
 * the tc filters that carry it out.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_MH_DP_FSM_H
#define _ZEBRA_EVPN_MH_DP_FSM_H

#include <zebra.h>

#include "lib/evpn_df_word.h"
#include "lib/if.h"
#include "lib/ipaddr.h"
#include "lib/prefix.h"
#include "lib/vxlan.h"

#include "zebra/zebra_evpn_mh_rows.h"
#include "zebra/zebra_tc_ident.h"
#include "zebra/zebra_tc_miss.h"

#ifdef __cplusplus
extern "C" {
#endif

enum zevpn_role {
	/* the segment is not on this node */
	ZEVPN_ROLE_NONE,
	/* designated forwarder: sends the overlay's broadcast to the port */
	ZEVPN_ROLE_DF,
	ZEVPN_ROLE_NOT_DF,
};

enum zevpn_role_reason {
	ZEVPN_ROLE_REMOTE,
	/* the bond forwards without LACP, the segment is not advertised */
	ZEVPN_ROLE_BYPASS,
	ZEVPN_ROLE_DOWN,
	/* bgpd was told of no EVI: there is nobody to forward for */
	ZEVPN_ROLE_NO_EVI,
	/* bgpd has not said for one EVI who forwards */
	ZEVPN_ROLE_NO_WORD,
	/* by bgpd, for each EVI */
	ZEVPN_ROLE_ELECTED,
};

/* another node of the segment */
struct zevpn_role_peer {
	struct ipaddr vtep_ip;
	/* it is on its way out and is not filtered */
	bool leaving;
	/* its ES route is here. Only then it sends for the segment */
	bool es_route;
};

struct zevpn_role_facts {
	bool local;
	bool bypass;
	bool up;
	/*
	 * The EVIs at the port, those bgpd was told of, those it has a word for, those of
	 * them whose word is kept from a session that is over, and those this node
	 * forwards for
	 */
	unsigned int evis;
	unsigned int evis_announced;
	unsigned int evis_said;
	unsigned int evis_kept;
	unsigned int evis_forwarding;
	unsigned int peer_count;
	const struct zevpn_role_peer *peers;
};

struct zevpn_role_answer {
	/* designated forwarder if this node is that for each EVI */
	enum zevpn_role role;
	enum zevpn_role_reason reason;
	/* it is not, but it is for some of the EVIs (zebra_evpn_es_dp_answers()) */
	bool some;
	/* ELECTED, each EVI at the port has a word, and none is kept from a session that is over */
	bool said_all;
	/*
	 * The split horizon peers, those with an ES route: broadcast that comes
	 * from them does not go to the port, whatever the role is. Above ES_VTEP_MAX_CNT there are too
	 * many to filter, then peers holds none.
	 */
	unsigned int peer_count;
	struct ipaddr peers[ES_VTEP_MAX_CNT];
};

/*
 * The first that applies decides, in the order of enum zevpn_role_reason. It
 * needs no bridge.
 */
extern void zevpn_role_decide(const struct zevpn_role_facts *facts,
			      struct zevpn_role_answer *answer);

extern const char *zevpn_role_reason_text(enum zevpn_role_reason reason);

static inline bool zevpn_role_too_many_peers(const struct zevpn_role_answer *answer)
{
	return answer->peer_count > ES_VTEP_MAX_CNT;
}

/* What the dataplane was told of a segment's bridge port, all zeros at first */
struct zevpn_es_port {
	/* the device it was told of, IFINDEX_INTERNAL: the kernel has none */
	ifindex_t port;
	/* IFINDEX_INTERNAL: in none, there is nothing to tell */
	ifindex_t bridge;
	bool non_df;
	uint32_t backup_nhg;
	unsigned int peer_count;
	struct ipaddr peers[ES_VTEP_MAX_CNT];
};

/*
 * The device port is in bridge, or in none, and is to have the role of answer
 * and the nexthop group backup_nhg behind it. True: the dataplane has to be
 * told *told, which is what it knows from now on. Another device has nothing
 * set, and so has one that comes into a bridge.
 */
extern bool zevpn_es_port_step(struct zevpn_es_port *told, const struct zevpn_role_answer *answer,
			       ifindex_t port, ifindex_t bridge, uint32_t backup_nhg);

/*
 * The filters of the segments (zebra_tc_ident.h), kept by one loop for the
 * node: a pass looks at every device of its list, then it is decided what is
 * to be written, and the next pass sees what came of it. The functions below
 * are the whole of what is decided. The caller sends the looks and the writes,
 * and calls them in this order:
 *
 *   zevpn_dp_loop_step() says PASS: zevpn_dp_list(), an evidence event LISTED
 *   for each device of it, the loop event PASS, then one look per device.
 *   Each answer: zevpn_dp_evidence_answer(), then the loop event LOOKED.
 *   zevpn_dp_loop_step() says DECIDE: zevpn_dp_index_step(),
 *   zevpn_dp_decide(), the evidence event PUT for each put, the loop event
 *   DECIDED, then zevpn_dp_sending_next() until it has nothing more: what it
 *   says goes out, and zevpn_dp_sending_ask() where it says so. Each answer:
 *   the loop event WRITTEN, once for each write.
 *
 * Times are monotonic and in microseconds, 0 is none. Arrays of devices are
 * sorted by ifindex, each device once.
 */

/* What is known of the kind of a device. */
enum zevpn_dp_kind {
	/* none that has a filter of a segment */
	ZEVPN_DP_KIND_OTHER,
	ZEVPN_DP_KIND_BOND,
	ZEVPN_DP_KIND_BRIDGE,
	/* takes the VNI from the packet's metadata: the one kind with markers */
	ZEVPN_DP_KIND_VXLAN_SINGLE,
	ZEVPN_DP_KIND_VXLAN_PER_VNI,
	/* a VXLAN device, no message said yet which of the two */
	ZEVPN_DP_KIND_VXLAN_UNKNOWN,
};

/* A device zebra has a record of. */
struct zevpn_dp_dev {
	ifindex_t ifindex;
	/* the number of the record: another one is another device. Never 0 */
	int64_t record;
	enum zevpn_dp_kind kind;
	/* false: nobody can say in which bridge the device is, or whether. No more of the bond */
	bool bridge_known;
	/* IFINDEX_INTERNAL: in none. Else a device of kind bridge */
	ifindex_t bridge;
	/* the bond it is a member of, IFINDEX_INTERNAL: of none */
	ifindex_t bond;
	/* a VLAN or MACVLAN device: the one beneath, whose frames it takes. Else IFINDEX_INTERNAL */
	ifindex_t lower;
	/* a member of a segment's bond: the rows for LACP it needs (struct zevpn_signal_wish) */
	bool out_of_sync;
	bool short_timeout;
	/* and no others: nothing that is still to be heard of in the start can want one */
	bool sign_known;
};

/* The VLANs of a segment's port, as in struct zevpn_rows_facts. */
struct zevpn_dp_vlans {
	/* the VLANs whose EVI has the answer "forwarder", and those with an EVI */
	struct zebra_tc_vlans answers;
	struct zebra_tc_vlans evis;
	/* a closed port: its bridge is one bridge domain, and the EVI of that is open */
	bool whole_open;
	/* what the kernel said of the port. An all-active one without an EVI needs none of it */
	bool port_seen;
	enum zevpn_rows_doubt doubt;
	vlanid_t pvid;
	struct zebra_tc_vlans untagged;
};

/* A segment of this node. */
struct zevpn_dp_es {
	esi_t esi;
	/* the session of bgpd that said who forwards and who the peers are, 0: none, or several */
	uint32_t session;
	/* the interface that holds it */
	ifindex_t port;
	/* name and index of the interface are those of a record, of any kind */
	bool port_known;
	struct zevpn_role_answer role;
	/* another node of the segment is known by its ES route */
	bool peer_routed;
	/*
	 * Each VLAN of the port is closed both ways unless it is opened, in a
	 * bridge or not. The frames of the other nodes are not told apart then.
	 * Else the segment is all-active.
	 */
	bool closed;
	struct zevpn_dp_vlans vlans;
	/*
	 * Counts each change of what a verdict of this segment stands on: role,
	 * reason, peers, port, bridge, and the VXLAN devices there with their
	 * records. changes_began is what it was when the last pass that ended
	 * began. A segment that came later has another number there.
	 */
	uint64_t changes;
	uint64_t changes_began;
};

struct zevpn_dp_facts {
	const struct zevpn_dp_dev *devs;
	unsigned int dev_count;
	const struct zevpn_dp_es *ess;
	unsigned int es_count;
	/* the jump for what the bridge floods, by what is known of the kernel */
	enum zebra_tc_miss_row miss;
};

/* The last pass that ended: a look for each device of its list. */
struct zevpn_dp_pass {
	/* the first look was sent, the last answer came. ended 0: none yet */
	int64_t began;
	int64_t ended;
	const struct zebra_tc_look *looks;
	unsigned int look_count;
	/* of struct zevpn_dp_looks, as looks */
	const int64_t *records;
};

/*
 * The looks of a pass, darrs of one entry for each device of its list, by ifindex. A look is about
 * the device that had the number when it went out. One that zebra hears of later under the same
 * number was not looked at, whatever names it meanwhile. All zeros at first.
 */
struct zevpn_dp_looks {
	struct zebra_tc_look *looks;
	/* the record of the device when its look went out, 0: none, or it is not out yet */
	int64_t *records;
};

/* The devices come by ifindex. */
extern void zevpn_dp_looks_add(struct zevpn_dp_looks *looks, ifindex_t ifindex);
/* The place of the device, -1: it is not there */
extern int zevpn_dp_looks_at(const struct zevpn_dp_looks *looks, ifindex_t ifindex);
/* The look at the device goes out. */
extern void zevpn_dp_looks_sent(struct zevpn_dp_looks *looks, ifindex_t ifindex, int64_t record);
/* The look is about the device that has the record now. record 0: zebra knows none there */
extern bool zevpn_dp_looks_about(const struct zevpn_dp_looks *looks, ifindex_t ifindex,
				 int64_t record);
extern void zevpn_dp_looks_fini(struct zevpn_dp_looks *looks);

/*
 * What a filter of zebra's on a device could do. It is what the last good
 * look showed and what was put since, and the only memory of filters.
 */
struct zevpn_dp_evidence_dev {
	ifindex_t ifindex;
	/* the device's record when this was last asked, 0: it had none */
	int64_t record;
	/* a good look came since the record was made. Without one it can do all */
	bool seen;
	/* a good look came since the loop started, whichever device had the number */
	bool looked;
	/*
	 * It has the drop of a node that is not DF, with the content zebra
	 * writes, and every good look since the start of the loop showed it: an
	 * earlier run of zebra put it there.
	 */
	bool old_drop;
	/* the same of a drop of what a peer sent: the node had a peer then */
	bool old_bias_drop;
	/*
	 * the same of a row that only a port has whose VLANs are closed. It ends with the
	 * device. This run puts nothing at a device before a good look
	 */
	bool old_closed;

	/* write the mark's byte */
	bool mark;
	/* the same, by a clear of this bridge that has another content than its row's */
	bool clear_marks;
	/* drop, or lead to the drops */
	bool drop;
	/* clear the mark's byte */
	bool clear;
	/* change what LACP sends or receives */
	bool lacp;
	/* write the mark of an index or drop by it: bit index % 32 of index / 32 */
	uint32_t use[(ZEBRA_TC_INDEX_MAX + 1) / 32];
};

static inline bool zevpn_dp_can_use(const struct zevpn_dp_evidence_dev *dev, uint8_t index)
{
	return CHECK_FLAG(dev->use[index / 32], 1u << (index % 32));
}

/* zebra's first read of all qdiscs. It names the devices of an earlier run. */
enum zevpn_dp_qdiscs {
	ZEVPN_DP_QDISCS_ASKED,
	/* it failed and is asked again */
	ZEVPN_DP_QDISCS_FAILED,
	ZEVPN_DP_QDISCS_READ,
};

struct zevpn_dp_evidence {
	/* until it is read, one more device could be in every bridge and do all */
	enum zevpn_dp_qdiscs qdiscs;
	/* a device without a record and without a filter is forgotten */
	bool start_over;
	/* a darr */
	struct zevpn_dp_evidence_dev *devs;
};

enum zevpn_dp_evidence_event_kind {
	/* the device is in the list of a pass, or the read of the qdiscs named it */
	ZEVPN_DP_EVIDENCE_LISTED,
	/* its record has ended */
	ZEVPN_DP_EVIDENCE_ENDED,
	/* a put is about to be queued: it counts whatever its answer will be */
	ZEVPN_DP_EVIDENCE_PUT,
	/* the answer of a look */
	ZEVPN_DP_EVIDENCE_LOOK,
	/* the read of the qdiscs. READ comes behind the last LISTED of it */
	ZEVPN_DP_EVIDENCE_QDISCS_FAILED,
	ZEVPN_DP_EVIDENCE_QDISCS_READ,
	/*
	 * start_over of the loop was set. Until then each number that was looked
	 * at is kept: a drop another device shows there is none of an earlier run.
	 */
	ZEVPN_DP_EVIDENCE_START_OVER,
};

struct zevpn_dp_evidence_event {
	enum zevpn_dp_evidence_event_kind kind;
	/* not for the QDISCS events and START_OVER */
	ifindex_t ifindex;
	/* the record the device has now, 0: none */
	int64_t record;
	/* LOOK: the record says that it is a bridge */
	bool bridge;
	/* LOOK */
	const struct zebra_tc_look *look;
	/* PUT */
	const struct zebra_tc_own *own;
};

/*
 * A good look, one that says "no such device" too, replaces what the device
 * could do by what the filters shown can do: that of its row if the content is
 * the row's, both indexes for a peer marker whose mark has another one than its
 * handle, everything for any other content. At the key of a clear on a bridge
 * another content can do everything too, its mark is told apart. A look that failed changes
 * nothing, and neither does one of a device whose record is another one than
 * when it was listed: it can do everything until the next.
 */
extern void zevpn_dp_evidence_step(struct zevpn_dp_evidence *evidence,
				   const struct zevpn_dp_evidence_event *event);

/*
 * The answer to one of the looks that are out: the event LOOK, or LISTED for a look that is about
 * another device than the one that has the number now. record: of that one, bridge: it is one.
 */
extern void zevpn_dp_evidence_answer(struct zevpn_dp_evidence *evidence,
				     const struct zevpn_dp_looks *looks,
				     const struct zebra_tc_look *look, int64_t record, bool bridge);

/* NULL: nothing is known of a filter there. */
extern const struct zevpn_dp_evidence_dev *
zevpn_dp_evidence_find(const struct zevpn_dp_evidence *evidence, ifindex_t ifindex);

/*
 * The port has rows of an earlier zebra that only a closed port has. It is what the
 * first look at the port showed, whenever that came: the start can be over.
 */
extern bool zevpn_dp_was_closed(const struct zevpn_dp_evidence *evidence, ifindex_t ifindex);

/*
 * The devices a pass asks, a darr the caller frees: every port of a segment,
 * its bridge and the VXLAN devices there, every member of a bond that needs rows
 * for LACP, every device that could do something and the bridge it is in.
 */
extern ifindex_t *zevpn_dp_list(const struct zevpn_dp_facts *facts,
				const struct zevpn_dp_evidence *evidence);

/* An index of a VTEP in the mark. */
struct zevpn_dp_index {
	/* all zeros: it has none. It stays when the VTEP goes, until another gets it */
	struct ipaddr vtep;
	/* the end of the first pass in a row that found it unused, 0: it is used */
	int64_t free_since;
	/* the passes since then that found it so too */
	unsigned int free_passes;
};

struct zevpn_dp_indexes {
	/* the indexes 1 to pool are given, at most ZEBRA_TC_INDEX_MAX */
	uint8_t pool;
	/* by index, 0 is not used */
	struct zevpn_dp_index idx[ZEBRA_TC_INDEX_MAX + 1];
};

/* an index is given again this long and this many passes after it was free */
#define ZEVPN_DP_INDEX_REST	   1000000
#define ZEVPN_DP_INDEX_REST_PASSES 2

/*
 * At the end of a pass, when all its looks are in the evidence. An index
 * without an address takes over that of the peer markers that name it, none if
 * they give it two. Then the peers of the segments without an index get the
 * ones that are free longest. Returns when the next pass is due for a peer that
 * still waits: 0 if none does, or if only what holds the indexes can help.
 */
extern int64_t zevpn_dp_index_step(struct zevpn_dp_indexes *indexes,
				   const struct zevpn_dp_facts *facts,
				   const struct zevpn_dp_evidence *evidence,
				   const struct zevpn_dp_pass *pass);

/* 0: the VTEP has none */
extern uint8_t zevpn_dp_index_of(const struct zevpn_dp_indexes *indexes, const struct ipaddr *vtep);

enum zevpn_dp_op {
	ZEVPN_DP_PUT,
	/* names parent, chain, preference, protocol, handle and kind of own */
	ZEVPN_DP_DELETE,
	/* own is all zeros */
	ZEVPN_DP_CLSACT,
	/* the accepts of a device, one write for all. own is all zeros */
	ZEVPN_DP_VLANS,
};

struct zevpn_dp_write {
	ifindex_t ifindex;
	enum zevpn_dp_op op;
	struct zebra_tc_own own;
	/* VLANS: a darr by enum zebra_tc_vlan_place, only in a plan. Else NULL */
	struct zebra_tc_vlans_write *vlans;
	/*
	 * The wish for it is not new: somebody took back what was there or was
	 * put, or the kernel refused it. Only these count as tries and are held.
	 */
	bool again;
};

/* A filter of a device as a decision left it. */
struct zevpn_dp_row {
	ifindex_t ifindex;
	/* the record of the device: another one is another device */
	int64_t record;
	struct zebra_tc_own own;
	/* wanted, and it was there or was put. Else nobody wants it, and it had to stay */
	bool wanted;
};

/*
 * A port keeps something closed for the filters of its peers, or did for as long as
 * it may. It goes on while nobody can say what the port has, or in which bridge it is.
 */
struct zevpn_dp_wait {
	ifindex_t ifindex;
	int64_t record;
	int64_t since;
	/* the port was closed, and the peer it is told with (closed_without) */
	bool closed;
	struct ipaddr peer;
};

/* A peer of the port's segment, told by bgpd in this run of zebra. It can have gone since. */
struct zevpn_dp_heard {
	ifindex_t ifindex;
	int64_t record;
	esi_t esi;
	/* that told of it: another one that does not name it can still hear of it */
	uint32_t session;
	struct ipaddr vtep;
};

/* What is written behind a pass. */
struct zevpn_dp_plan {
	/* a darr in the order they go out, at most one write for a key */
	struct zevpn_dp_write *writes;
	/* a darr by ifindex: the devices that need a write, those under a hold too */
	ifindex_t *needing;
	/* a darr: what the next decision tells a new wish by */
	struct zevpn_dp_row *rows;
	/* a darr */
	struct zevpn_dp_wait *waits;
	/* the first of the holds that keep a write back ends, 0: none does */
	int64_t held_until;
};

extern void zevpn_dp_plan_fini(struct zevpn_dp_plan *plan);

/* What the loop does now. */
enum zevpn_dp_phase {
	/* no request is out */
	ZEVPN_DP_IDLE,
	/* the looks of a pass are out */
	ZEVPN_DP_LOOKING,
	/* all looks have answered, nothing is decided yet */
	ZEVPN_DP_DECIDING,
	/* the writes are out */
	ZEVPN_DP_WRITING,
};

/* The facts a write was tried for: others let it be tried anew. */
struct zevpn_dp_tried_for {
	struct zevpn_dp_dev dev;
	/* the changes of the segment whose port the device is */
	uint64_t es_changes;
};

/* What a write was decided from: its device, and the segments there. */
struct zevpn_dp_stand {
	struct zevpn_dp_tried_for dev;
	/* the segment whose port it is, those of the bridge it serves: how many, the newest change */
	unsigned int es_count;
	uint64_t es_newest;
};

struct zevpn_dp_view;

/*
 * A plan on its way out, in its order. Its accepts go in parts, each behind the
 * answer to the one before it, and what comes behind them in the plan waits. A
 * write that opens is not sent any more when what it was decided from changed, and
 * one that puts something not when it is not wanted any more: at a port that has
 * left its segment a drop stops what nobody asked it to. It was no try then: only
 * the answer to a write counts one. The next pass decides anew what is not sent.
 */
struct zevpn_dp_sending {
	struct zevpn_dp_plan plan;
	/* a darr as plan.writes */
	struct zevpn_dp_stand *stands;
	unsigned int at;
	/*
	 * What zevpn_dp_sending_ask() found: from `at' on the writes in front of `asked' that
	 * nobody wants, a darr as plan.writes, and the accepts that are wanted at the device
	 * of the last of them. It holds for one run, until the answer to a part.
	 */
	unsigned int asked;
	bool *unwanted;
	struct zebra_tc_vlans accepts[ZEBRA_TC_VLANS_PLACES];
	/* of the accepts at `at': a part is out, one was sent, and the first error */
	bool out;
	bool sent;
	int error;
};

enum zevpn_dp_send {
	/* an answer comes first, or nothing is left */
	ZEVPN_DP_SEND_NONE,
	/* zevpn_dp_sending_ask() comes first */
	ZEVPN_DP_SEND_ASK,
	/* the write, as it is */
	ZEVPN_DP_SEND_WRITE,
	/* the sets, for the device of the write */
	ZEVPN_DP_SEND_PART,
	/* nothing (more) of the write: error is the answer to it */
	ZEVPN_DP_SEND_DONE,
};

struct zevpn_dp_send_next {
	enum zevpn_dp_send what;
	/* without its sets */
	struct zevpn_dp_write write;
	struct zebra_tc_vlans_write part[ZEBRA_TC_VLANS_PLACES];
	int error;
	/* DONE: nothing of it was sent, what it was decided from has changed */
	bool withdrawn;
};

/* The sending is empty, or its plan is done. It takes *plan over. */
extern void zevpn_dp_sending_begin(struct zevpn_dp_sending *sending, struct zevpn_dp_plan *plan,
				   const struct zevpn_dp_facts *facts);
/*
 * The writes that can go out now, up to a part of accepts, are asked for again: whether what
 * they put is wanted by the view of now. What is behind them is asked at its own turn, so
 * nothing is turned down for a view that changes once more.
 */
extern void zevpn_dp_sending_ask(struct zevpn_dp_sending *sending,
				 const struct zevpn_dp_view *view, int64_t now);
/* Asked until it says NONE, and again behind the answer to a part. facts are those of now. */
extern void zevpn_dp_sending_next(struct zevpn_dp_sending *sending,
				  const struct zevpn_dp_facts *facts, unsigned int max,
				  struct zevpn_dp_send_next *next);
/* The part that is out has answered: 0 or an errno, ENODATA if it could not be queued. */
extern void zevpn_dp_sending_answered(struct zevpn_dp_sending *sending, int error);
extern void zevpn_dp_sending_fini(struct zevpn_dp_sending *sending);

/* A device the loop has a wait or a count for. */
struct zevpn_dp_loop_dev {
	ifindex_t ifindex;
	/* the looks that failed in a row: the wait behind the last, and its end */
	int64_t look_hold;
	int64_t look_due;
	int64_t failed_since;
	/* the plans that wrote something again, and when the last one did */
	unsigned int tries;
	int64_t last_try;
	/* the hold behind the last try, and its end */
	int64_t hold;
	int64_t held_until;
	/* the last pass in which it needed a write again, or could not be read */
	int64_t needed;
	struct zevpn_dp_tried_for tried_for;
};

/* A write as the last plan that had it, and what came of it. The answer does not change it. */
struct zevpn_dp_sent {
	struct zevpn_dp_write write;
	struct zevpn_dp_tried_for tried_for;
	bool answered;
	/* of the last answer: 0 or an errno, ENODATA if the kernel was not asked */
	int error;
};

struct zevpn_dp_loop {
	enum zevpn_dp_phase phase;
	/* the answers that are missing */
	unsigned int out;
	/* idle: when the event TIMER is due, 0: an answer comes first */
	int64_t wake;

	int64_t started;
	/* of the pass that runs, and of the last that ended */
	int64_t began;
	int64_t ended;
	/* when the last of its looks and writes has answered */
	int64_t done;
	/* came since the last pass began */
	bool changed;
	bool bell;
	/* of the last plan and the last index step */
	int64_t write_due;
	int64_t index_due;

	/*
	 * The start: filters nobody wants yet are kept until it is over, for a peer that
	 * is still to be heard of. The drop by index is for one peer alone: it goes when
	 * that one was heard of and has left the segment. The drops of a node that is not
	 * DF are for one port: they go when bgpd has said all of that.
	 */
	bool start_over;
	/* a darr, of the start alone. In doubt a peer is not in it, and its drop stays */
	struct zevpn_dp_heard *heard;
	int64_t configured_since;
	bool echoed;
	bool queue_drained;
	int64_t ready_since;

	/* darrs, by ifindex, and in no order */
	struct zevpn_dp_loop_dev *devs;
	struct zevpn_dp_sent *sent;
	/* darrs, of the last plan */
	struct zevpn_dp_row *rows;
	struct zevpn_dp_wait *waits;
	/* the device whose try the last write of the plan was, IFINDEX_INTERNAL: none yet */
	ifindex_t counted;
};

/* a pass is sent this long after the last one ended at the latest */
#define ZEVPN_DP_PERIOD 30000000
/* the pause behind the begin of a pass (a change), or behind its end (a bell) */
#define ZEVPN_DP_GAP 100000
/* a pass waits as long as the one before took with its writes, up to here */
#define ZEVPN_DP_PAUSE_MAX 250000
/*
 * The tries of a device before its writes are held, and the longest hold. What a
 * change of the wish needs is no try and never held.
 */
#define ZEVPN_DP_FREE_TRIES 4
#define ZEVPN_DP_HOLD_MAX   10000000
/*
 * The longest hold of what keeps frames out: every put, a marker that has no
 * clear, and what closes a VLAN that is open. And the longest time a port waits
 * for the filters of its peers before it opens without them
 */
#define ZEVPN_DP_HOLD_SHORT 1000000
/* a port that was closed and waits so long for the filters of a peer is told in the log */
#define ZEVPN_DP_WAIT_TOLD 10000000
/* without a write for so long a device is tried freely again */
#define ZEVPN_DP_HOLD_FORGET 60000000
/* what the start waits for has to hold for so long, and how long it waits */
#define ZEVPN_DP_START_SETTLE 3000000
#define ZEVPN_DP_START_MAX    60000000
/* zebra's queue is asked so often in the start */
#define ZEVPN_DP_START_ASK 1000000
/* a state is not known when the last pass ended this long ago */
#define ZEVPN_DP_STALE 60000000

/* What the start waits for, as it is now. Each change is a loop event. */
struct zevpn_dp_start {
	/* mgmtd's configuration is complete */
	bool configured;
	/* an instance serves: bgpd is told of the segments, and can say who forwards */
	bool overlay;
	/* bgpd's EVPN_REPLAY_SYNC was echoed since the loop started */
	bool echoed;
	/* zebra's queue of EVPN messages is empty at this moment */
	bool queue_empty;
	/* zevpn_dp_start_peers() */
	bool peers_here;
};

/*
 * Each port of a segment outside bypass that has an old drop, or was not read
 * yet, has a peer with an ES route: the drop says that there was one.
 */
extern bool zevpn_dp_start_peers(const struct zevpn_dp_facts *facts,
				 const struct zevpn_dp_evidence *evidence);

enum zevpn_dp_loop_event_kind {
	/* the time wake has come, or something of struct zevpn_dp_start changed */
	ZEVPN_DP_LOOP_TIMER,
	/* a role, the peers or bypass changed */
	ZEVPN_DP_LOOP_CHANGE,
	/* a device record changed, or a tc event came */
	ZEVPN_DP_LOOP_BELL,
	/* a pass begins, its looks are sent behind this */
	ZEVPN_DP_LOOP_PASS,
	/* a look answered, or could not be queued */
	ZEVPN_DP_LOOP_LOOKED,
	/* the plan of the pass is there, its writes are sent behind this */
	ZEVPN_DP_LOOP_DECIDED,
	/* a write answered, or could not be queued */
	ZEVPN_DP_LOOP_WRITTEN,
};

struct zevpn_dp_loop_event {
	enum zevpn_dp_loop_event_kind kind;
	/* PASS: the devices */
	const ifindex_t *list;
	unsigned int list_count;
	/* LOOKED */
	ifindex_t ifindex;
	/* LOOKED, WRITTEN: 0 or an errno */
	int error;
	/*
	 * WRITTEN: one of the plan, by its device, op and filter. The answer knows no more
	 * of it. withdrawn: nobody was asked, so it was no try. One that could not be
	 * queued is one, or it would be tried without a pause
	 */
	const struct zevpn_dp_write *write;
	bool withdrawn;
	/* DECIDED: with the facts and the pass it was made from */
	const struct zevpn_dp_plan *plan;
	const struct zevpn_dp_facts *facts;
	const struct zevpn_dp_pass *pass;
	/* DECIDED: what zevpn_dp_index_step() returned */
	int64_t index_due;
};

/* What the caller does next, at once. */
enum zevpn_dp_todo {
	ZEVPN_DP_TODO_NONE,
	/* begin a pass */
	ZEVPN_DP_TODO_PASS,
	/* the pass has ended: decide */
	ZEVPN_DP_TODO_DECIDE,
};

extern void zevpn_dp_loop_init(struct zevpn_dp_loop *loop, int64_t now);
extern void zevpn_dp_loop_fini(struct zevpn_dp_loop *loop);

/* Accepts of VLANs were written to the device, and what came of it is not settled. */
extern bool zevpn_dp_accepts_sent(const struct zevpn_dp_loop *loop, ifindex_t ifindex);

/* No look goes out while a write is, and no write while a look is. */
extern enum zevpn_dp_todo zevpn_dp_loop_step(struct zevpn_dp_loop *loop,
					     const struct zevpn_dp_loop_event *event,
					     const struct zevpn_dp_start *start, int64_t now);

/* All that is known, for a decision and for a verdict. */
struct zevpn_dp_view {
	const struct zevpn_dp_facts *facts;
	const struct zevpn_dp_evidence *evidence;
	const struct zevpn_dp_indexes *indexes;
	const struct zevpn_dp_pass *pass;
	const struct zevpn_dp_loop *loop;
};

/*
 * The plan for the pass that has just ended: what is wanted by the facts of
 * now, compared with what its looks showed. *plan is written anew.
 */
extern void zevpn_dp_decide(struct zevpn_dp_plan *plan, const struct zevpn_dp_view *view,
			    int64_t now);

enum zevpn_dp_state {
	ZEVPN_DP_IN_PROGRESS,
	ZEVPN_DP_UNKNOWN,
	ZEVPN_DP_NOT_ENFORCED,
	/* the segment needs no filter */
	ZEVPN_DP_NONE,
	ZEVPN_DP_ENFORCED,
};

/* The first that applies gives the state, in this order. */
enum zevpn_dp_reason_kind {
	/* in progress: no pass has ended, or the qdiscs are not read, for less than a minute */
	ZEVPN_DP_REASON_START,
	/* unknown: no pass has ended since `since' */
	ZEVPN_DP_REASON_STALE,
	/* unknown: device cannot be read: error, since `since' */
	ZEVPN_DP_REASON_UNREADABLE,
	/* unknown: the qdiscs cannot be read, or gave no answer for a minute */
	ZEVPN_DP_REASON_QDISCS,
	/* not enforced: a filter nobody wants at pref on device stays: why */
	ZEVPN_DP_REASON_STRAY,
	/* unknown: the kernel does not tell the VLANs of the port */
	ZEVPN_DP_REASON_VLANS_FAILED,
	/* in progress: device is not known yet, had no look or was not there */
	ZEVPN_DP_REASON_NOT_KNOWN,
	/* in progress: the kernel is asked for the VLANs of the port */
	ZEVPN_DP_REASON_VLANS_ASKED,
	/* none: the port is in no bridge */
	ZEVPN_DP_REASON_NOT_BRIDGED,
	/* none: no VXLAN device in the bridge device */
	ZEVPN_DP_REASON_NO_VXLAN,
	/* not enforced, up to MISSING */
	/* the port is in bypass, and its frames go on without a filter */
	ZEVPN_DP_REASON_BYPASS,
	/* device is no bond, and cannot be the port of this segment */
	ZEVPN_DP_REASON_NO_BOND,
	/* device is a VXLAN device for one VNI */
	ZEVPN_DP_REASON_PER_VNI,
	/* device stands on the port, and is itself in the bridge why_device with a VXLAN device */
	ZEVPN_DP_REASON_ON_TOP,
	/* count peers, more than can be filtered */
	ZEVPN_DP_REASON_TOO_MANY_PEERS,
	/* a peer has no index */
	ZEVPN_DP_REASON_NO_INDEX,
	/* the mark is not cleared at the bridge device: why */
	ZEVPN_DP_REASON_NO_CLEAR,
	/* the filter at pref on device: why */
	ZEVPN_DP_REASON_MISSING,
	/* unknown, up to UNKNOWN_ATTRIBUTE: a filter of another at pref on device */
	ZEVPN_DP_REASON_FOREIGN,
	/* count filters of others on device, not all are told */
	ZEVPN_DP_REASON_MANY_FOREIGN,
	/* a hook of device has the filters of a block */
	ZEVPN_DP_REASON_SHARED_BLOCK,
	/* the filter at pref on device has an attribute zebra does not know */
	ZEVPN_DP_REASON_UNKNOWN_ATTRIBUTE,
	/* in progress: a fact changed since the pass began */
	ZEVPN_DP_REASON_CHANGED,
	/*
	 * enforced: device stands on the closed port and is in the bridge why_device with a
	 * VXLAN device. No EVI of the segment opens its VLAN
	 */
	ZEVPN_DP_REASON_STAYS_CLOSED,

	ZEVPN_DP_REASON_MAX,
};

/* Why a filter stays or is missing. */
enum zevpn_dp_why {
	ZEVPN_DP_WHY_NONE,
	/* no write for it has been answered yet */
	ZEVPN_DP_WHY_IN_WORK,
	/* the last write was refused with error */
	ZEVPN_DP_WHY_ERROR,
	/* the last write was answered well and is not to be seen */
	ZEVPN_DP_WHY_NO_ERROR,
	/* a plain ingress qdisc is in the place of the clsact */
	ZEVPN_DP_WHY_PLAIN_INGRESS,
	ZEVPN_DP_WHY_SHARED_BLOCK,
	ZEVPN_DP_WHY_NO_DEVICE,
	/* kept until the start is over */
	ZEVPN_DP_WHY_START,
	/*
	 * the clear of a bridge waits for why_device, which could mark, or for
	 * the read of the qdiscs (IFINDEX_INTERNAL)
	 */
	ZEVPN_DP_WHY_WAITS,
	/* kept while a fact of the device is not known */
	ZEVPN_DP_WHY_NOT_KNOWN,
	/* kept while nothing that was seen stops what this one does: the VLAN stays closed */
	ZEVPN_DP_WHY_STOPS,
};

struct zevpn_dp_reason {
	enum zevpn_dp_reason_kind kind;
	ifindex_t device;
	uint16_t pref;
	/* STRAY, MISSING: of this peer, or of this VLAN, if it is of one */
	struct ipaddr peer;
	bool has_vid;
	vlanid_t vid;
	unsigned int count;
	int64_t since;
	enum zevpn_dp_why why;
	int error;
	ifindex_t why_device;
	/* IN_WORK, ERROR, NO_ERROR: the next try is then, 0: no hold */
	int64_t held_until;
};

/*
 * How the segment's frames get to a VXLAN device in a way that its filters do
 * not cover. This stands on the facts alone, whatever the looks showed.
 */
struct zevpn_dp_uncovered {
	/*
	 * START: in none. PER_VNI or ON_TOP: past the filters of an all-active port.
	 * STAYS_CLOSED: not at all, the port is closed. With the device and the bridge it is in
	 */
	enum zevpn_dp_reason_kind kind;
	ifindex_t device;
	ifindex_t bridge;
	/* START: a device is not known yet, so nobody can say that there is none */
	bool not_known;
};

struct zevpn_dp_verdict {
	enum zevpn_dp_state state;
	/* the first gives the state. One of each kind, for the first device that has it */
	unsigned int reason_count;
	struct zevpn_dp_reason reasons[ZEVPN_DP_REASON_MAX];
	struct zevpn_dp_uncovered uncovered;
	/*
	 * The port lets broadcast of the overlay out, and not all filters for what
	 * this peer sends are there: a host gets that back. IPADDR_NONE: no such peer
	 */
	struct ipaddr open_without;
	/*
	 * The port was closed and stays so for the filters of this peer, since then. 0:
	 * it does not. IPADDR_NONE: for those of more peers than can be filtered
	 */
	struct ipaddr closed_without;
	int64_t closed_since;
	/* the pass it stands on */
	int64_t seen_from;
	int64_t seen_to;
};

/* A state lasts when so many passes in a row gave the same reason for it. */
#define ZEVPN_DP_LASTING_PASSES 4
/* The reasons, each with its device, that are known to have a line. */
#define ZEVPN_DP_LASTING_SAID 8

/* What the log says of the state of a segment's filters, a pass at a time. */
struct zevpn_dp_lasting {
	/* the reason of the last pass, and the passes in a row that had it */
	enum zevpn_dp_reason_kind kind;
	ifindex_t device;
	unsigned int passes;
	/* what has a line since the filters were in force. The next one takes the oldest's place */
	struct {
		enum zevpn_dp_reason_kind kind;
		ifindex_t device;
	} said[ZEVPN_DP_LASTING_SAID];
	unsigned int said_count;
};

/* What lasted is over, or the segment is not on this node any more. */
extern void zevpn_dp_lasting_over(struct zevpn_dp_lasting *lasting);

/*
 * The verdict of a pass that has ended. true: the filters are not in force, or
 * nobody knows, it lasts, and no line has said so yet for this reason. What the
 * filters do not cover has the lines of zevpn_dp_warned_step().
 */
extern bool zevpn_dp_lasting_step(struct zevpn_dp_lasting *lasting,
				  const struct zevpn_dp_verdict *verdict, bool start_over);

/*
 * The verdict of a pass that has ended. true: the port stays closed for the filters
 * of a peer for ZEVPN_DP_WAIT_TOLD, and no line has said so yet. *told: one has.
 */
extern bool zevpn_dp_waited_step(bool *told, const struct zevpn_dp_verdict *verdict, int64_t now);

/* The operator is told once when it begins, and once when it is over. */
enum zevpn_dp_warning {
	ZEVPN_DP_WARNING_NONE,
	ZEVPN_DP_WARNING_BEGINS,
	ZEVPN_DP_WARNING_OVER,
};

/*
 * *warned is the kind the operator knows of, START: none. A pass has ended, and
 * *now is what its verdict says. Another kind begins anew, another device of the
 * same kind does not, and what is not known yet changes nothing.
 */
extern enum zevpn_dp_warning zevpn_dp_warned_step(enum zevpn_dp_reason_kind *warned,
						  const struct zevpn_dp_uncovered *now);

/*
 * Whether the filters of the segment es, one of the view's facts, are in force.
 * Its devices are its port, its bridge, the VXLAN devices there, and each other
 * device that could mark or drop and is in this bridge or in one nobody knows.
 */
extern void zevpn_dp_verdict(struct zevpn_dp_verdict *verdict, const struct zevpn_dp_view *view,
			     const struct zevpn_dp_es *es, int64_t now);

/*
 * The same for more than one segment of the view: what does not depend on the segment, each
 * device with its look and what is wanted there, is put together once. The view has to stay
 * as it is until _fini().
 */
struct dp_ctx;
struct zevpn_dp_picture {
	/* a darr of one */
	struct dp_ctx *ctx;
};
extern void zevpn_dp_picture_make(struct zevpn_dp_picture *picture,
				  const struct zevpn_dp_view *view, int64_t now);
extern void zevpn_dp_picture_verdict(struct zevpn_dp_verdict *verdict,
				     const struct zevpn_dp_picture *picture,
				     const struct zevpn_dp_es *es);
/*
 * The VLANs that no frame passes at the port of the segment, in neither direction, by the
 * last pass and with the port as it is now. One that nobody has tagged there counts too.
 * False if nobody can say, or if the form of the port is another one.
 */
extern bool zevpn_dp_picture_closed(struct zebra_tc_vlans *closed,
				    const struct zevpn_dp_picture *picture,
				    const struct zevpn_dp_es *es);
extern void zevpn_dp_picture_fini(struct zevpn_dp_picture *picture);
/*
 * The VLANs that each frame passes at the port of the segment, in both directions, by the
 * last pass and with the port as it is now. False if nobody can say, or if the port is not
 * one whose VLANs are closed unless they are opened.
 */
extern bool zevpn_dp_picture_open(struct zebra_tc_vlans *open,
				  const struct zevpn_dp_picture *picture,
				  const struct zevpn_dp_es *es);

/*
 * A port whose VLANs are closed unless they are opened: the last pass saw in the kernel
 * that each is closed, and none is to be opened. Any other device: the pass saw no row
 * of such a port there. False as long as nobody can say.
 */
extern bool zevpn_dp_shut(const struct zevpn_dp_view *view, ifindex_t ifindex, int64_t now);
/* The same of a port, and the links of its bond have the rows for LACP that they need. */
extern bool zevpn_dp_sign_seen(const struct zevpn_dp_view *view, ifindex_t ifindex, int64_t now);

/* The row that takes a link out of sync for LACP: a look shows it at the device, a write puts it. */
extern bool zevpn_dp_look_out_of_sync(const struct zebra_tc_look *look);
extern bool zevpn_dp_own_out_of_sync(const struct zebra_tc_own *own);
/*
 * The last pass has read the filters of the link of a bond, else false. *out_of_sync: the one
 * that takes it out of sync for LACP is there.
 */
extern bool zevpn_dp_link_seen(const struct zevpn_dp_view *view, ifindex_t ifindex,
			       bool *out_of_sync);

extern enum zevpn_dp_state zevpn_dp_reason_state(enum zevpn_dp_reason_kind kind);

/*
 * The pass saw each row that the segment wants, and none that opens more. A filter of
 * another beside them can make the state unknown, and no later pass knows more of it.
 */
extern bool zevpn_dp_rows_seen(const struct zevpn_dp_verdict *verdict);

/*
 * Whether the filters can cover a segment as it is built, by the last pass that knew. Of a
 * port that they close nobody knows until a pass has seen that they do.
 */
enum zebra_evpn_es_covered {
	ZEBRA_EVPN_ES_COVERED_NOT_KNOWN,
	ZEBRA_EVPN_ES_COVERED_BY_FILTERS,
	ZEBRA_EVPN_ES_COVERED_NOT,
};

/* behind a pass, with its verdict of the segment */
extern enum zebra_evpn_es_covered zevpn_dp_covered_step(enum zebra_evpn_es_covered now,
							const struct zevpn_dp_verdict *verdict,
							const struct zevpn_dp_picture *picture,
							const struct zevpn_dp_es *es);
/*
 * The port is one whose VLANs are closed unless they are opened from now on, or no longer,
 * by its entry or by its lock: what covers an open port does not close it.
 */
extern enum zebra_evpn_es_covered zevpn_dp_covered_form(enum zebra_evpn_es_covered now,
							bool was_closed, bool closed);

/* Unknown unicast of the overlay has to be filtered at its port as broadcast is. */
extern bool zevpn_dp_picture_active(const struct zevpn_dp_picture *picture,
				    const struct zevpn_dp_es *es);
/* A port shows the jump for what the bridge floods. */
extern bool zevpn_dp_pass_has_miss(const struct zevpn_dp_pass *pass);
/* Each device that can have a filter, by the view of now, was read in the pass. */
extern bool zevpn_dp_pass_whole(const struct zevpn_dp_view *view);
/* The devices of the segment that its verdict is about, a darr the caller frees. */
extern ifindex_t *zevpn_dp_es_devices(const struct zevpn_dp_view *view,
				      const struct zevpn_dp_es *es);

/*
 * The device of look, one of the last pass, has a filter that writes the mark,
 * and this pass did not show both clears at the bridge it is in, or it is in none.
 */
extern bool zevpn_dp_uncleared(const struct zevpn_dp_view *view, const struct zebra_tc_look *look);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_MH_DP_FSM_H */
