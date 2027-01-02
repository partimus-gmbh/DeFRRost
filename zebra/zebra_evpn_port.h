// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The VLANs of a port as zebra has last seen them, without I/O.
 *
 * A VXLAN device in a bridge has a port part, and so has the bond of an
 * Ethernet segment there. It belongs to one attachment
 * of the device and holds what the kernel answered when it was last asked:
 * the VLANs with their VNIs and states and the PVID, with the time of that
 * answer. The kernel is asked twice, the second time right behind the
 * first. The part takes an answer only if both reads ended, can be read and
 * say the same, and it takes it as a whole. Two equal reads are no proof: a
 * change that falls into each of them can make both wrong alike, and the
 * next answer repairs that.
 *
 * One question is out at a time for all parts, it names those that have been
 * due for longest. The part itself says that the open question names it, so
 * that name ends with the part. A message of the kernel about a port only
 * makes the part due earlier. Nothing depends on it: every part is due again
 * a fixed time after it was asked.
 *
 * The caller keeps the parts and the loop, sends the questions and arms the
 * timer. An array of parts and a time go into each decision, and the same
 * input gives the same answer. Times are microseconds of the monotonic
 * clock.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_PORT_H
#define _ZEBRA_EVPN_PORT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "zebra/zebra_evpn_device.h"
#include "zebra/zebra_evpn_mh_rows.h"

#ifdef __cplusplus
extern "C" {
#endif

/* the most ports one question names */
#define ZEVPN_PORT_ASK_MAX 32
/* a port is asked again this long after it was asked */
#define ZEVPN_PORT_LOOK 30000000
/* a message makes a port due this long after it was asked */
#define ZEVPN_PORT_GAP 100000
/* the longest hold of a port whose answers are not taken */
#define ZEVPN_PORT_HOLD_MAX 1000000

/* The state of a VLAN on the port */
enum zevpn_vlan_state {
	/* the answer does not say */
	ZEVPN_VLAN_UNKNOWN = 0,
	ZEVPN_VLAN_FORWARDING,
	ZEVPN_VLAN_BLOCKING,
	/* disabled, listening, learning or one this code does not know */
	ZEVPN_VLAN_OTHER,
};

struct zevpn_dp_vlans;

/* VLANs in a row with one state, one way to leave, and no VNI or VNIs in a row */
struct zevpn_port_row {
	vlanid_t vlan;
	/* the last VLAN, itself for a single one */
	vlanid_t end;
	/* the VNI of the first VLAN, 0 for none */
	vni_t vni;
	enum zevpn_vlan_state state;
	/* the bridge sends their frames there without a tag */
	bool untagged;
};

struct zevpn_port_vni_row {
	/* the first VNI of the row, and the row */
	vni_t vni;
	uint32_t row;
};

/*
 * What a read says of a port. The rows rise and are as long as they can
 * be, so two reads say the same if and only if their rows are equal,
 * however the kernel cut its ranges.
 */
struct zevpn_port_facts {
	/* 0 for none */
	vlanid_t pvid;
	uint32_t count;
	uint32_t vni_count;
	struct zevpn_port_row *rows;
	/* the rows with a VNI, by VNI */
	struct zevpn_port_vni_row *vnis;
};

/* The first thing of a read that cannot be read */
enum zevpn_port_bad {
	ZEVPN_PORT_BAD_NONE = 0,
	/* no message at all: a port without VLANs still has one */
	ZEVPN_PORT_BAD_NO_MESSAGE,
	/* a message cut short, of another type or family or about another port */
	ZEVPN_PORT_BAD_MESSAGE,
	/* attributes that do not fill their message or nest */
	ZEVPN_PORT_BAD_ATTRIBUTES,
	/* an attribute too short for its value */
	ZEVPN_PORT_BAD_SHORT,
	/* an attribute there twice */
	ZEVPN_PORT_BAD_TWICE,
	/* an entry without a VLAN, or a VLAN outside 1 to 4094 */
	ZEVPN_PORT_BAD_VLAN,
	/* a range that does not end behind its start, or that has the PVID flag */
	ZEVPN_PORT_BAD_RANGE,
	/* VLANs that do not rise */
	ZEVPN_PORT_BAD_ORDER,
	/* a second PVID */
	ZEVPN_PORT_BAD_PVID,
	/* a tunnel part without an id */
	ZEVPN_PORT_BAD_TUNNEL,
	/* a tunnel id that is no VNI, to the end of its range */
	ZEVPN_PORT_BAD_VNI,
	/* a VNI on two VLANs */
	ZEVPN_PORT_BAD_VNI_TWICE,
};

#define ZEVPN_PORT_BADS (ZEVPN_PORT_BAD_VNI_TWICE + 1)

/* Why a part has a reason to doubt what it has last seen */
enum zevpn_port_why {
	ZEVPN_PORT_WHY_NONE = 0,
	/* a message of the kernel about the port */
	ZEVPN_PORT_WHY_BELL,
	/* the two reads differ */
	ZEVPN_PORT_WHY_DIFFER,
	/* one of them cannot be read */
	ZEVPN_PORT_WHY_UNREADABLE,
	/* the kernel answered with an error */
	ZEVPN_PORT_WHY_ERROR,
	/* an answer that broke off or of which a part was cut */
	ZEVPN_PORT_WHY_NO_END,
	/* the question came back, or was never queued, and no port was read */
	ZEVPN_PORT_WHY_NOT_READ,
};

#define ZEVPN_PORT_WHYS (ZEVPN_PORT_WHY_NOT_READ + 1)

/* One read of a port, as decoded */
struct zevpn_port_read {
	/* the kernel's whole answer has come, or its error */
	bool ended;
	/* the kernel's error, 0 for none */
	int error;
	enum zevpn_port_bad bad;
	/* empty unless the read ended without an error and can be read */
	struct zevpn_port_facts facts;
};

/* What two reads right behind each other give */
struct zevpn_port_verdict {
	/* none: the answer is taken */
	enum zevpn_port_why why;
	/* why unreadable */
	enum zevpn_port_bad bad;
	/* why error */
	int error;
};

/* What a question names, and what a part is found by when it comes back */
struct zevpn_port_id {
	ifindex_t ifindex;
	int64_t incarnation;
	/* the number of the attachment */
	int64_t attachment;
};

struct zevpn_port_part {
	struct zevpn_port_id id;

	/* false: not seen yet, and the facts are empty */
	bool seen;
	struct zevpn_port_facts facts;
	/* when the first of the two reads began */
	int64_t seen_at;

	/* asked again since when and why, none while there is no doubt */
	enum zevpn_port_why why;
	int64_t doubt_since;
	/* of the last answer if it was the kernel's error */
	int error;
	/* unreadable answers since the last one that was taken, and why the last of them was */
	uint32_t unreadable;
	enum zevpn_port_bad bad;

	/* when the last question that reached the port was sent */
	bool asked;
	int64_t asked_at;
	/* when the port is to be asked */
	int64_t due;
	/* the length of the hold, 0 for none: due is its end */
	int64_t hold;

	/* the open question names this part */
	bool in_question;
	/* the first message since that question was sent */
	bool rang;
	int64_t rang_at;
};

enum zevpn_port_event_type {
	/* a message of the kernel about the port */
	ZEVPN_PORT_EV_BELL,
	/* a question that names the port is sent */
	ZEVPN_PORT_EV_ASKED,
	/* that question is back: with an answer that is taken */
	ZEVPN_PORT_EV_TAKEN,
	/* with one that is not, or no port of it was read */
	ZEVPN_PORT_EV_NOT_TAKEN,
	/* another port was read, this one was not */
	ZEVPN_PORT_EV_NOT_REACHED,
};

#define ZEVPN_PORT_EVENTS (ZEVPN_PORT_EV_NOT_REACHED + 1)

struct zevpn_port_event {
	enum zevpn_port_event_type type;
	/* taken: the part gets the facts, the event has none behind it */
	struct zevpn_port_facts facts;
	/* taken: when the first read began */
	int64_t began;
	/* not taken: the reason */
	struct zevpn_port_verdict verdict;
};

/* What the caller has to do behind a step */
struct zevpn_port_out {
	/* a taken answer that says something new, the first one too */
	bool changed;
	/* the first unreadable answer since one was taken: worth a log line */
	bool tell_unreadable;
};

/* The loop that asks: one for all parts */
struct zevpn_port_loop {
	/* zebra is shutting down: no question goes out any more */
	bool stopped;
	/* a question is out, sent at that time */
	bool open;
	int64_t sent;
	/* no question before this time */
	int64_t next;
};

/* The next question, or when there will be one */
struct zevpn_port_ask {
	/* the parts to name, by their place in the array, longest due first */
	unsigned int count;
	unsigned int which[ZEVPN_PORT_ASK_MAX];
	/* count 0: when to look again, INT64_MAX for not before another event */
	int64_t at;
};

/*
 * Decodes the messages of one read, one behind the other as the kernel
 * aligns them. The answer is about the whole read: with anything but none
 * the facts are empty.
 */
extern enum zevpn_port_bad zevpn_port_read(ifindex_t ifindex, const void *msgs, size_t len,
					   struct zevpn_port_facts *facts);

extern void zevpn_port_facts_free(struct zevpn_port_facts *facts);
extern bool zevpn_port_facts_same(const struct zevpn_port_facts *a,
				  const struct zevpn_port_facts *b);
/* The row of a VLAN or of a VNI, NULL for none. A VNI gives its VLAN too */
extern const struct zevpn_port_row *zevpn_port_find_vlan(const struct zevpn_port_facts *facts,
							 vlanid_t vlan);
extern const struct zevpn_port_row *zevpn_port_find_vni(const struct zevpn_port_facts *facts,
							vni_t vni, vlanid_t *vlan);
/*
 * The kernel lets no frame of the VLAN through: its state is known and is not
 * "forwarding". A VLAN that the port does not have, or not yet, is none of those.
 */
extern bool zevpn_port_blocks(const struct zevpn_port_facts *facts, vlanid_t vlan);

/* What the two reads give. The reads keep their facts */
extern struct zevpn_port_verdict zevpn_port_pair(const struct zevpn_port_read *first,
						 const struct zevpn_port_read *second);

/* A new part: not seen yet and due now */
extern void zevpn_port_make(struct zevpn_port_part *part, const struct zevpn_port_id *id,
			    int64_t now);
/* Frees what the part holds. Its place in the open question ends with it */
extern void zevpn_port_end(struct zevpn_port_part *part);

/*
 * One event of a part. sent is when the open question was sent, or is sent
 * now for the event asked.
 */
extern struct zevpn_port_out zevpn_port_step(struct zevpn_port_part *part,
					     struct zevpn_port_event *event, int64_t sent,
					     int64_t now);

/*
 * What the filters of a segment may stand on, NULL for no part: from the first
 * message about the port, or before the first answer, the question is out, and
 * it failed when the kernel gave no answer that can be read.
 */
extern enum zevpn_rows_doubt zevpn_port_doubt(const struct zevpn_port_part *part);
/*
 * port_seen, doubt, pvid and untagged of *vlans, all from the one answer that
 * the part took last. The rest of it stays.
 */
extern void zevpn_port_vlans(const struct zevpn_port_part *part, struct zevpn_dp_vlans *vlans);

/* The part, or NULL for none, is still the one that the open question named */
extern bool zevpn_port_named(const struct zevpn_port_part *part, const struct zevpn_port_id *id);

/*
 * The event of a named part when its question is back. reached: its reads
 * were made and gave verdict. any_reached: those of some port of the
 * question were. The facts are left to the caller.
 */
extern struct zevpn_port_event zevpn_port_result(bool reached, bool any_reached,
						 const struct zevpn_port_verdict *verdict,
						 int64_t began);

/*
 * The next question. The caller sends it, gives each part named the event
 * asked and calls zevpn_port_sent().
 */
extern void zevpn_port_next(const struct zevpn_port_loop *loop,
			    const struct zevpn_port_part *const parts[], unsigned int count,
			    int64_t now, struct zevpn_port_ask *ask);
extern void zevpn_port_sent(struct zevpn_port_loop *loop, int64_t now);
/*
 * The question ends, before any of its ports is looked at. read_time is
 * what its reads took, 0 if there were none.
 */
extern void zevpn_port_back(struct zevpn_port_loop *loop, int64_t read_time, int64_t now);

/* What the device is to its bridge */
enum zevpn_port_standing {
	/* in no bridge */
	ZEVPN_PORT_NONE = 0,
	/* the counter was at its end when the attachment changed */
	ZEVPN_PORT_REFUSED,
	/* no record of the master yet */
	ZEVPN_PORT_WAITING,
	/* the bridge it was in is gone */
	ZEVPN_PORT_ENDED,
	/* the master is no bridge */
	ZEVPN_PORT_CONTRADICTION,
	ZEVPN_PORT_CURRENT,
};

#define ZEVPN_PORT_STANDINGS (ZEVPN_PORT_CURRENT + 1)

/* A VXLAN device as a reader sees it */
struct zevpn_port_view {
	const struct zevpn_dev_record *device;
	/* the live record at the index of its master, NULL for none */
	const struct zevpn_dev_record *master;
	/* NULL for none */
	const struct zevpn_port_part *part;
	/* the last change of its attachment was refused */
	bool refused;
};

extern enum zevpn_port_standing zevpn_port_standing(const struct zevpn_port_view *view);

enum zevpn_port_carries {
	ZEVPN_PORT_VNI_UNKNOWN = 0,
	ZEVPN_PORT_VNI_NO,
	ZEVPN_PORT_VNI_ONE,
};

enum zevpn_port_basis {
	/* the facts of the device's own record */
	ZEVPN_PORT_BY_DEVICE = 0,
	ZEVPN_PORT_BY_STANDING,
	/* what was last seen of the port */
	ZEVPN_PORT_BY_SEEN,
};

/* Whether the device carries a VNI, and where */
struct zevpn_port_vni {
	enum zevpn_port_carries carries;
	enum zevpn_port_basis basis;
	enum zevpn_port_standing standing;

	/*
	 * The answer, the VLAN or the state comes from what was last seen
	 * at that time. The device's facts and the standing are of now and
	 * have no time.
	 */
	bool from_seen;
	int64_t seen_at;
	/* from_seen: the part has a reason to doubt it */
	bool asked_again;

	/* carries one: the VLAN of the port, and its state */
	enum zevpn_fact vlan_fact;
	vlanid_t vlan;
	enum zevpn_vlan_state state;
	/* carries one: the VLAN of the port's rows on the bridge, 0 is one */
	enum zevpn_fact row_vlan_fact;
	vlanid_t row_vlan;
};

/* False for a VNI outside 1 to 16777215, which has no answer */
extern bool zevpn_port_vni(const struct zevpn_port_view *view, vni_t vni,
			   struct zevpn_port_vni *answer);

extern const char *zevpn_vlan_state_name(enum zevpn_vlan_state state);
extern const char *zevpn_port_bad_name(enum zevpn_port_bad bad);
extern const char *zevpn_port_why_name(enum zevpn_port_why why);
extern const char *zevpn_port_standing_name(enum zevpn_port_standing standing);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_PORT_H */
