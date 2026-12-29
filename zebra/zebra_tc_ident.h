// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The tc filters zebra keeps at the hooks of a clsact: their keys, what
 * they hold, and what a filter seen in the kernel is to zebra. No I/O.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_TC_IDENT_H
#define _ZEBRA_TC_IDENT_H

#include <zebra.h>

#include "lib/ipaddr.h"
#include "lib/prefix.h"
#include "lib/tc.h"
#include "lib/vlan.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * zebra keeps the preferences 16 to 31 of the ingress of a clsact, and two
 * ranges of handles. An operator's filters stand elsewhere.
 *
 * 16: the drop filters that keep a gateway MAC of an SVI to this node
 * (zebra_services.c).
 * 17 to 31: the filters of a multihoming segment's port, its bridge and the
 * VXLAN devices there. Those at the egress stand in the same range.
 */
#define ZEBRA_TC_SVC_PREF	16
#define ZEBRA_TC_SVC_HANDLE_MIN 0x5e000000u
#define ZEBRA_TC_SVC_HANDLE_MAX 0x5fffffffu
#define ZEBRA_TC_MH_PREF_MIN	17
#define ZEBRA_TC_MH_PREF_MAX	31
#define ZEBRA_TC_MH_HANDLE_MIN	0x60000000u
#define ZEBRA_TC_MH_HANDLE_MAX	0x60ffffffu

/*
 * The byte of a packet's mark that tells where the frame came from: this
 * bit for the overlay, and with it the index of the VTEP that sent it.
 */
#define ZEBRA_TC_MARK_FIELD   0xff000000u
#define ZEBRA_TC_MARK_OVERLAY 0x80000000u
#define ZEBRA_TC_MARK_SHIFT   24
/* the VTEPs a mark can name: 1 to this */
#define ZEBRA_TC_INDEX_MAX 127

/*
 * A set of the VLAN IDs of a tag. 0 is the tag that has a priority alone. A
 * unit program that goes through millions of sets builds them with one word.
 */
#ifndef ZEBRA_TC_VLAN_WORDS
#define ZEBRA_TC_VLAN_WORDS 64
#endif
struct zebra_tc_vlans {
	uint64_t w[ZEBRA_TC_VLAN_WORDS];
};

static inline bool zebra_tc_vlans_has(const struct zebra_tc_vlans *vlans, vlanid_t vid)
{
	return vlans->w[vid / 64] >> (vid % 64) & 1;
}

static inline void zebra_tc_vlans_set(struct zebra_tc_vlans *vlans, vlanid_t vid)
{
	vlans->w[vid / 64] |= UINT64_C(1) << (vid % 64);
}

static inline void zebra_tc_vlans_unset(struct zebra_tc_vlans *vlans, vlanid_t vid)
{
	vlans->w[vid / 64] &= ~(UINT64_C(1) << (vid % 64));
}

static inline bool zebra_tc_vlans_none(const struct zebra_tc_vlans *vlans)
{
	uint64_t any = 0;

	for (unsigned int i = 0; i < ZEBRA_TC_VLAN_WORDS; i++)
		any |= vlans->w[i];
	return !any;
}

/*
 * The places of a segment's port that have a table of rows for VLANs. A frame
 * meets them in this order: the accept of its VLAN, the drop of what is tagged,
 * the drop of all.
 */
enum zebra_tc_vlan_place {
	/* chain 0 of the ingress, for each arriving frame */
	ZEBRA_TC_VLANS_IN,
	/* chain 0 of the egress, for each leaving frame, in front of the jump */
	ZEBRA_TC_VLANS_OUT,
	/*
	 * ZEBRA_TC_CHAIN_DROP behind the drops by index: the drops take only
	 * what has the mark of the overlay
	 */
	ZEBRA_TC_VLANS_CHAIN,
	ZEBRA_TC_VLANS_PLACES,
};

/* The chain of the port's drops, which only the two jumps lead to. */
#define ZEBRA_TC_CHAIN_DROP 17

/* The place of a filter: what a request names it by, beside its kind. */
struct zebra_tc_key {
	enum tc_filter_parent parent;
	uint32_t chain;
	uint16_t pref;
	uint16_t protocol; /* an EtherType, TC_PROTOCOL_ALL for every one */
	uint32_t handle;
};

enum zebra_tc_kind {
	/* seen only: any kind zebra does not write */
	ZEBRA_TC_KIND_OTHER,
	ZEBRA_TC_KIND_FLOWER,
	ZEBRA_TC_KIND_FW,
};

/* The frames a filter takes, of those of its protocol. */
enum zebra_tc_match {
	/* seen only: what zebra does not write or cannot read */
	ZEBRA_TC_MATCH_OTHER,
	/* flower without a key: every frame */
	ZEBRA_TC_MATCH_ALL,
	/* flower: the group bit of the destination MAC is set */
	ZEBRA_TC_MATCH_GROUP,
	/* flower: decapsulated from a tunnel whose source is tunnel_src */
	ZEBRA_TC_MATCH_TUNNEL_SRC,
	/*
	 * flower: a VLAN ID in a tag of 802.1Q. The write has to name the type
	 * too: without it the kernel takes the filter and matches any VLAN. It
	 * tells the ID only of a filter that had a type, and never which.
	 */
	ZEBRA_TC_MATCH_VLAN,
	/* flower: the whole destination MAC */
	ZEBRA_TC_MATCH_MAC,
	/*
	 * flower: the bridge floods the frame, for it has no entry for its address,
	 * and it is no broadcast. Written only where the kernel was seen to tell
	 * that (zebra_tc_miss.h)
	 */
	ZEBRA_TC_MATCH_MISS,
	/* fw: the mark under fw_mask is the filter's handle */
	ZEBRA_TC_MATCH_MARK,
};

/* What a filter does with a frame it takes. */
enum zebra_tc_act {
	/* seen only */
	ZEBRA_TC_ACT_OTHER,
	ZEBRA_TC_ACT_DROP,
	/* let it pass: no later filter of the hook sees it */
	ZEBRA_TC_ACT_PASS,
	/* go to chain */
	ZEBRA_TC_ACT_JUMP,
	/* write mark under mark_mask, then on to the next filter */
	ZEBRA_TC_ACT_MARK,
	/* write edit under edit_mask into one byte of the frame, then on to the next filter */
	ZEBRA_TC_ACT_EDIT,
};

/* What a filter holds. A field its match and act do not name is 0. */
struct zebra_tc_content {
	enum zebra_tc_match match;
	struct ipaddr tunnel_src;
	vlanid_t vid;
	struct ethaddr mac;
	uint32_t fw_mask;

	enum zebra_tc_act act;
	uint32_t chain;
	uint32_t mark;
	uint32_t mark_mask;
	/* the byte, counted from the header behind the MACs and the EtherType */
	uint8_t edit_at;
	uint8_t edit;
	uint8_t edit_mask;
};

/* A filter zebra writes. */
struct zebra_tc_own {
	struct zebra_tc_key key;
	enum zebra_tc_kind kind;
	struct zebra_tc_content content;
};

/* The filters zebra keeps, by what they are for. */
enum zebra_tc_row {
	/* none: a filter of somebody else */
	ZEBRA_TC_ROW_NONE,
	/* a gateway MAC of an SVI (zebra_services.c) */
	ZEBRA_TC_ROW_SVC_DROP,
	/* VXLAN device: a frame from the overlay */
	ZEBRA_TC_ROW_MARKER,
	/* VXLAN device: a frame from the VTEP of an index */
	ZEBRA_TC_ROW_PEER_MARKER,
	/* port: broadcast and multicast to the drops */
	ZEBRA_TC_ROW_JUMP,
	/* port: what the bridge floods to the drops, unknown unicast among it */
	ZEBRA_TC_ROW_JUMP_MISS,
	/* port: the drop of what the VTEP of an index sent */
	ZEBRA_TC_ROW_BIAS_DROP,
	/* port: what came from the overlay in a VLAN passes */
	ZEBRA_TC_ROW_OVERLAY_ACCEPT,
	/* port: the drop of what came from the overlay and has a tag */
	ZEBRA_TC_ROW_OVERLAY_TAGGED_DROP,
	/* port: the drop of all that came from the overlay */
	ZEBRA_TC_ROW_NON_DF_DROP,
	/* port, both hooks: every frame of a VLAN passes */
	ZEBRA_TC_ROW_ACCEPT,
	/* port, both hooks: the drop of every frame with a tag */
	ZEBRA_TC_ROW_TAGGED_DROP,
	/* port, both hooks: the drop of every frame */
	ZEBRA_TC_ROW_ALL_DROP,
	/* bridge device, both hooks: no mark into the routing */
	ZEBRA_TC_ROW_CLEAR,
	/*
	 * member of a port that is a bond, egress: in what LACP sends the link is
	 * out of sync, so the host sends nothing here (zebra_evpn_mh_signal.h)
	 */
	ZEBRA_TC_ROW_LACP_OUT_OF_SYNC,
	/* member of such a port, ingress: what LACP receives asks for a frame each second */
	ZEBRA_TC_ROW_LACP_SHORT_TIMEOUT,
};

/*
 * The state of the sender in a frame of LACP, a byte: where it is, and its bits
 * (IEEE 802.1AX). The rows for it take every frame of the slow protocols,
 * for no match of flower tells them apart: marker frames have nothing there, but
 * those of Ethernet OAM do.
 */
#define ZEBRA_TC_LACP_STATE_AT	  18
#define ZEBRA_TC_LACP_SHORT	  0x02
#define ZEBRA_TC_LACP_SYNC	  0x08
#define ZEBRA_TC_LACP_COLLECTS	  0x10
#define ZEBRA_TC_LACP_DISTRIBUTES 0x20
/* the frames of LACP and of its neighbors */
#define ZEBRA_TC_PROTOCOL_SLOW 0x8809

struct zebra_tc_row_id {
	enum zebra_tc_row row;
	/* PEER_MARKER, BIAS_DROP: 1 to ZEBRA_TC_INDEX_MAX, else 0 */
	uint8_t index;
	/* ACCEPT, OVERLAY_ACCEPT: the VLAN ID of the tag, else 0 */
	vlanid_t vid;
};

const char *zebra_tc_row2str(enum zebra_tc_row row);

/*
 * The filter of a segment's row: hook is that of the bridge device for the
 * clear, and the row's one hook for every other. index as in struct
 * zebra_tc_row_id, vtep the address of a peer marker. false: no such row.
 */
bool zebra_tc_own_make(struct zebra_tc_own *own, enum zebra_tc_row row, enum tc_filter_parent hook,
		       uint8_t index, const struct ipaddr *vtep);

/*
 * The row of a place: that of a VLAN's accept with the VLAN ID vid, 0 for the
 * tag that has a priority alone, or that of a drop, which has no vid. false: no
 * such row.
 */
bool zebra_tc_own_make_vlan(struct zebra_tc_own *own, enum zebra_tc_row row,
			    enum tc_filter_parent hook, vlanid_t vid);

/*
 * The row whose key and kind these are, whoever put the filter there. one_hook:
 * the device has a plain ingress qdisc, where a filter put for either hook
 * stands at the one there is: the hook then is no part of the key, and *hook
 * is set to that of the row, which a delete names.
 */
struct zebra_tc_row_id zebra_tc_row_of(const struct zebra_tc_key *key, enum zebra_tc_kind kind,
				       bool one_hook, enum tc_filter_parent *hook);

/* What a filter can do to the mark's byte ZEBRA_TC_MARK_FIELD. */
enum zebra_tc_marks {
	ZEBRA_TC_MARKS_NOT,
	/* one action writes the mark, with the whole byte: content.mark says what */
	ZEBRA_TC_MARKS_BYTE,
	/*
	 * It writes a part of the byte, or nobody can tell what it does. If
	 * several actions write the mark, content has that of none of them.
	 */
	ZEBRA_TC_MARKS_UNREADABLE,
};

/* A filter seen in the kernel. */
struct zebra_tc_seen {
	/* the parent is that of the row, also on a plain ingress qdisc */
	struct zebra_tc_key key;
	enum zebra_tc_kind kind;
	struct zebra_tc_row_id id;
	struct zebra_tc_content content;
	enum zebra_tc_marks marks;
	/* the frames its first action counted, when it was looked at */
	uint64_t frames;
	/*
	 * It has an attribute this zebra does not know: the rest is as told
	 * here, and what the attribute means nobody can say.
	 */
	bool unknown;
};

/* What a mark action that writes mark under mask does to the byte. */
enum zebra_tc_marks zebra_tc_marks_of(uint32_t mask);

enum zebra_tc_fit {
	ZEBRA_TC_FIT_OTHER,
	/* right in all zebra knows, with an attribute it does not know */
	ZEBRA_TC_FIT_AS_KNOWN,
	ZEBRA_TC_FIT_RIGHT,
};

/* Whether what was seen is the filter own, key, kind and content. */
enum zebra_tc_fit zebra_tc_fits(const struct zebra_tc_own *own, const struct zebra_tc_seen *seen);

/*
 * Whether what was seen is a drop filter of zebra_services.c with the
 * content it writes: the drop of the frames to one unicast MAC.
 */
enum zebra_tc_fit zebra_tc_svc_fits(const struct zebra_tc_seen *seen);

/*
 * Whether a client's request for a filter reaches what zebra keeps for a
 * segment. An add does at a preference or with a handle of the ranges. A
 * delete does if it can name a filter there: 0 names every preference,
 * handle or protocol, and those filters are for every protocol, for 802.1Q or for
 * the slow protocols.
 * A client can so take out a filter of its own that has another protocol.
 */
bool zebra_tc_mh_reserved(const struct tc_filter *f, bool delete);

/* What stands at the ingress place of a device. */
enum zebra_tc_place {
	ZEBRA_TC_PLACE_UNKNOWN,
	/* no qdisc: no filter either */
	ZEBRA_TC_PLACE_NONE,
	/* an ingress and an egress hook */
	ZEBRA_TC_PLACE_CLSACT,
	/* one hook, for arriving frames: it takes a filter for the egress too */
	ZEBRA_TC_PLACE_INGRESS,
	ZEBRA_TC_PLACE_NO_DEVICE,
};

/* The accepts at one place: up to 4,095, so they are sets and no filters. */
struct zebra_tc_vlan_rows {
	/* by VLAN ID: with the content of the row, and with another one */
	struct zebra_tc_vlans right;
	struct zebra_tc_vlans other;
	/* one of right has an attribute this zebra does not know */
	bool unknown;
};

/* The accepts that are to come and to go at one place. */
struct zebra_tc_vlans_write {
	struct zebra_tc_vlans put;
	struct zebra_tc_vlans del;
};

/* One of them. */
struct zebra_tc_vlans_row {
	bool put;
	enum zebra_tc_vlan_place place;
	vlanid_t vid;
};

/* What became of them. An accept that is in none of the counts has not been sent yet. */
struct zebra_tc_vlans_result {
	unsigned int taken;
	/* the kernel said no: to the first one with this errno */
	unsigned int refused;
	int refused_error;
	struct zebra_tc_vlans_row refused_row;
	/* nobody knows which of these arrived, and why */
	unsigned int lost;
	int lost_error;
	/* behind those: the kernel was not asked */
	unsigned int unsent;
};

/*
 * The rows of write[], a set for each place, in the order they are sent: *next
 * is where to look from and moves behind the one that is told. It begins as 0.
 * What closes a VLAN is in front of what opens one. False: there is none.
 */
bool zebra_tc_vlans_next(const struct zebra_tc_vlans_write write[], unsigned int *next,
			 struct zebra_tc_vlans_row *row);
unsigned int zebra_tc_vlans_count(const struct zebra_tc_vlans_write write[]);
/* Moves the first max rows of rest[] into part[]. */
void zebra_tc_vlans_take(struct zebra_tc_vlans_write part[], struct zebra_tc_vlans_write rest[],
			 unsigned int max);
bool zebra_tc_own_make_accept(struct zebra_tc_own *own, const struct zebra_tc_vlans_row *row);
/* The errno for all of them, 0: each was taken. */
int zebra_tc_vlans_error(const struct zebra_tc_vlans_result *result);

/* The most filters of others that a look tells one by one. */
#define ZEBRA_TC_LOOK_OTHERS 16

/* A look at the hooks of one device. */
struct zebra_tc_look {
	ifindex_t ifindex;
	/*
	 * 0: the look is whole. Else an errno, and the rest is not to be used.
	 * EBADMSG for an answer that could not be read, EIO for one that did not
	 * come, ENODATA if the kernel was not asked, EAGAIN if another qdisc
	 * stood there at the end than at the start.
	 */
	int error;
	enum zebra_tc_place place;
	/* the hook has the filters of a block, which are not looked at */
	bool shared_ingress;
	bool shared_egress;
	/* every filter with the key and the kind of a row but an accept, a darr */
	struct zebra_tc_seen *own;
	/* the accepts, a darr by enum zebra_tc_vlan_place, NULL: there is none */
	struct zebra_tc_vlan_rows *vlans;
	/*
	 * The first ZEBRA_TC_LOOK_OTHERS filters of others, the number of all,
	 * and of those not told here the number that can write the mark's byte.
	 * A preference that was made without a filter is one, with handle 0.
	 */
	struct zebra_tc_seen others[ZEBRA_TC_LOOK_OTHERS];
	unsigned int others_count;
	unsigned int others_marking;
};

/* Whether both looks found the same at the ingress place, a shared block too. */
bool zebra_tc_look_same_place(const struct zebra_tc_look *a, const struct zebra_tc_look *b);

/* Take a filter that was read into the look: its row, or somebody else's. */
void zebra_tc_look_add(struct zebra_tc_look *look, struct zebra_tc_seen *seen);

/* What the look holds of its own memory. */
void zebra_tc_look_fini(struct zebra_tc_look *look);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_TC_IDENT_H */
