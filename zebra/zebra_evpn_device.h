// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * A kernel device's record, kept by its index, changed by one step
 * without I/O. The caller keeps the records and the two counters, hands
 * the step an event with the record of its index and the live incarnation
 * at its master index, stores what the step answers and applies the
 * table action of the answer to the other records.
 *
 * A record is made by the first authoritative NEW of an index without
 * one (an install of family AF_UNSPEC) and ended by the next
 * authoritative DELETE (a delete of family AF_UNSPEC). That span is an
 * incarnation: its number comes from a counter that never gives a value
 * twice. Every authoritative NEW replaces the facts of the record. The
 * attachment names the master by index and state: none, unseen (no
 * record held the index at the NEW and no delete of it came since), lost
 * (unseen until a delete of that index came) or bound to the incarnation
 * that held the index. Its number is new at a make and whenever a NEW
 * changes the master's index, state or incarnation, and only then.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_DEVICE_H
#define _ZEBRA_EVPN_DEVICE_H

#include <stdbool.h>
#include <stdint.h>

#include "lib/if.h"
#include "zebra/interface.h"

#ifdef __cplusplus
extern "C" {
#endif

/* The operation of a queued interface context */
enum zevpn_dev_op {
	ZEVPN_DEV_OP_INSTALL,
	ZEVPN_DEV_OP_UPDATE,
	ZEVPN_DEV_OP_DELETE,
};

enum zevpn_master_state {
	/* no master */
	ZEVPN_MASTER_NONE = 0,
	/* no record held the master's index at the NEW, no delete of it since */
	ZEVPN_MASTER_UNSEEN,
	/* unseen until a delete of the master's index came: never bound */
	ZEVPN_MASTER_LOST,
	/* bound to the incarnation that held the master's index */
	ZEVPN_MASTER_BOUND,
};

enum zevpn_link_state {
	/* no lower link */
	ZEVPN_LINK_NONE = 0,
	/* a lower link in this namespace, by its index */
	ZEVPN_LINK_INDEX,
	/* the device's kind holds its link in its own data, which was not read */
	ZEVPN_LINK_UNKNOWN,
	/* the lower link is in another namespace: its index means nothing here */
	ZEVPN_LINK_OTHER_NS,
};

struct zevpn_dev_attachment {
	ifindex_t master;
	enum zevpn_master_state state;
	/* bound: the master's incarnation, else 0 */
	int64_t incarnation;
	int64_t number;
};

struct zevpn_dev_record {
	ifindex_t ifindex;
	/* from 1 up, never given twice */
	int64_t incarnation;
	/* the make came from zebra's start dump */
	bool made_at_startup;
	char name[IFNAMSIZ];
	enum zebra_iftype kind;
	enum zebra_slave_iftype slave_type;
	uint32_t flags;
	struct zevpn_dev_attachment attachment;
	enum zevpn_link_state link_state;
	/* link state index: the lower link's index, else 0 */
	ifindex_t link;
};

/*
 * An event: a queued interface context's operation, family and index, and
 * for an install the facts it carries.
 */
struct zevpn_dev_event {
	enum zevpn_dev_op op;
	uint8_t family;
	ifindex_t ifindex;
	bool startup;
	char name[IFNAMSIZ];
	enum zebra_iftype kind;
	enum zebra_slave_iftype slave_type;
	uint32_t flags;
	/* the kernel's master index, 0 for none */
	ifindex_t master;
	/* the lower link is in another namespace */
	bool link_other_ns;
	/* the kind's own data with its link was read (VXLAN and GRE kinds) */
	bool typed_link_read;
	/* the link of the kind's own data, and the generic link */
	ifindex_t typed_link;
	ifindex_t generic_link;
};

/* The last value each counter gave, 0 before the first */
struct zevpn_dev_counters {
	int64_t incarnation;
	int64_t attachment;
};

enum zevpn_dev_class {
	/* a record made */
	ZEVPN_DEV_MADE,
	/* a record ended */
	ZEVPN_DEV_ENDED,
	/* a NEW of a record that changed its attachment */
	ZEVPN_DEV_ATTACHMENT,
	/* a NEW that changed the kind, the attachment as before */
	ZEVPN_DEV_KIND,
	/* a NEW that changed the name, attachment and kind as before */
	ZEVPN_DEV_RENAMED,
	/* a NEW that changed another fact only */
	ZEVPN_DEV_UPDATED,
	/* a NEW that changed nothing */
	ZEVPN_DEV_UNCHANGED,
	/* an authoritative DELETE of an index without a record */
	ZEVPN_DEV_UNKNOWN_DELETE,
	/* another family or a queued update: no fact, no lifetime change */
	ZEVPN_DEV_IGNORED,
	/* an index of 0 or less, a negative master or the device its own master */
	ZEVPN_DEV_INVALID,
	/* a counter has no value left: nothing changed */
	ZEVPN_DEV_EXHAUSTED,
	/* after terminate */
	ZEVPN_DEV_REFUSED,
};

#define ZEVPN_DEV_CLASSES (ZEVPN_DEV_REFUSED + 1)

/* What a NEW of an existing record changed, one flag per dimension */
#define ZEVPN_DEV_CHG_ATTACHMENT 0x01
#define ZEVPN_DEV_CHG_KIND	 0x02
#define ZEVPN_DEV_CHG_NAME	 0x04
#define ZEVPN_DEV_CHG_SLAVE_TYPE 0x08
#define ZEVPN_DEV_CHG_FLAGS	 0x10
#define ZEVPN_DEV_CHG_LINK	 0x20
#define ZEVPN_DEV_CHANGES	 6

enum zevpn_dev_action {
	ZEVPN_DEV_ACT_NONE = 0,
	/* drop every record */
	ZEVPN_DEV_ACT_CLEAR_TABLE,
	/* every unseen attachment to the index binds to the incarnation */
	ZEVPN_DEV_ACT_RESOLVE,
	/* every unseen attachment to the index is lost */
	ZEVPN_DEV_ACT_INVALIDATE,
};

struct zevpn_dev_out {
	enum zevpn_dev_class dev_class;
	/* a set of ZEVPN_DEV_CHG_ flags */
	uint32_t changes;
	/* the record of the event's index after the step, if there is one */
	bool has_record;
	struct zevpn_dev_record record;
	struct zevpn_dev_counters counters;
	enum zevpn_dev_action action;
	ifindex_t action_ifindex;
	int64_t action_incarnation;
};

/*
 * The step. record is the record of the event's index or NULL,
 * master_incarnation the incarnation of the live record at the event's
 * master index or 0 for none.
 */
extern struct zevpn_dev_out zevpn_dev_step(bool terminated, const struct zevpn_dev_record *record,
					   int64_t master_incarnation,
					   struct zevpn_dev_counters counters,
					   const struct zevpn_dev_event *event);

/* Terminate: the table action, none when it was terminated already */
extern enum zevpn_dev_action zevpn_dev_terminate(bool terminated);

/* An unseen attachment bound to the master's incarnation, its number kept */
extern struct zevpn_dev_attachment zevpn_dev_resolve(struct zevpn_dev_attachment attachment,
						     int64_t incarnation);

/* An unseen attachment lost, its number kept */
extern struct zevpn_dev_attachment zevpn_dev_invalidate(struct zevpn_dev_attachment attachment);

/* The counter's next value, or 0 with the counter unchanged at INT64_MAX */
extern int64_t zevpn_dev_next(int64_t *counter);

/* The lower link an install's facts give */
extern void zevpn_dev_lower_link(const struct zevpn_dev_event *event, enum zevpn_link_state *state,
				 ifindex_t *link);

extern const char *zevpn_dev_class_name(enum zevpn_dev_class dev_class);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_DEVICE_H */
