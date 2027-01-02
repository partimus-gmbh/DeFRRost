// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Who holds an incoming label among the FECs of one VRF.
 *
 * A FEC wants a label from its configured binding, and from its clients: the
 * label a client registered, or the label its label index derives from the
 * global label block. The book decides from what all FECs want which label
 * each holds, without I/O:
 *
 * - A FEC without a configured binding holds the label its clients want.
 *   Such FECs are not weighed against each other: two of them that want one
 *   label both hold it.
 * - A configured binding holds its label while no FEC without a configured
 *   binding wants that label, and it is the only binding of the label. Else
 *   it waits, and its FEC holds the label its clients want, as if it had no
 *   binding, unless that label is its own binding's or another binding
 *   holds it: then its FEC holds no label.
 * - The null labels are no one's: every FEC that wants one holds it.
 *
 * What a FEC holds is a function of what all FECs want, so it does not
 * depend on the order in which they came to want it.
 *
 * Changes are collected (fec_label_want(), fec_label_drop()) and applied
 * together (fec_label_settle()): first every label a FEC no longer holds is
 * retired, then each FEC takes the label it holds now, and each FEC that
 * still holds a retired label puts its forwarding there again.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_FEC_LABEL_H
#define _ZEBRA_FEC_LABEL_H

#include "lib/mpls.h"
#include "lib/typesafe.h"

#ifdef __cplusplus
extern "C" {
#endif

PREDECL_HASH(fec_label_users);
PREDECL_DLIST(fec_label_holders);
PREDECL_DLIST(fec_label_bound);
PREDECL_DLIST(fec_label_queue);

/* What one FEC wants, MPLS_INVALID_LABEL for nothing */
struct fec_label_want {
	/* the label of the FEC's configured binding */
	mpls_label_t configured;
	/* the label of its clients: registered, or derived from an index */
	mpls_label_t client;
};

/* The part of a FEC the book keeps */
struct fec_label_owner {
	struct fec_label_want want;
	/* the label the FEC holds */
	mpls_label_t held;

	/* the users entry of held */
	struct fec_label_users *holding;
	struct fec_label_holders_item holders_item;
	/* in the book's list of FECs with a configured binding */
	struct fec_label_bound_item bound_item;
	bool bound;
	/* waiting for the next settle */
	struct fec_label_queue_item queue_item;
	bool queued;
	/* goes at the next settle */
	bool dropped;
	/* during a settle: the label held before, and whether it changes */
	mpls_label_t before;
	bool changes;
};

/* The FECs that want or hold one label */
struct fec_label_users {
	mpls_label_t label;
	/* FECs without a configured binding whose clients want the label */
	uint32_t client;
	/* configured bindings of the label */
	uint32_t configured;
	/* the FECs that hold the label */
	struct fec_label_holders_head holders;
	/* retired during the running settle */
	bool retired;

	struct fec_label_users_item item;
};

struct fec_label_book {
	struct fec_label_users_head labels;
	struct fec_label_bound_head bound;
	struct fec_label_queue_head queue;
};

/* What a settle does to the FECs, arg is the settle's */
struct fec_label_ops {
	/* label is no longer held by owner: its forwarding there goes */
	void (*retire)(struct fec_label_owner *owner, mpls_label_t label, void *arg);
	/* owner holds label (MPLS_INVALID_LABEL for none) instead of before */
	void (*take)(struct fec_label_owner *owner, mpls_label_t before, mpls_label_t label,
		     void *arg);
	/* owner still holds label, which was retired: its forwarding again */
	void (*reinstall)(struct fec_label_owner *owner, mpls_label_t label, void *arg);
	/* owner was dropped and is out of the book: it may be freed */
	void (*dropped)(struct fec_label_owner *owner, void *arg);
};

void fec_label_book_init(struct fec_label_book *book);
/* Frees the book's own entries. The owners are not touched. */
void fec_label_book_fini(struct fec_label_book *book);

void fec_label_owner_init(struct fec_label_owner *owner);

/* owner wants want now. It takes effect at the next settle. */
void fec_label_want(struct fec_label_book *book, struct fec_label_owner *owner,
		    const struct fec_label_want *want);

/* owner wants nothing and goes at the next settle (ops->dropped). */
void fec_label_drop(struct fec_label_book *book, struct fec_label_owner *owner);

/* Apply the changes since the last settle, see above. */
void fec_label_settle(struct fec_label_book *book, const struct fec_label_ops *ops, void *arg);

/* The label owner would hold, from what the book knows all FECs want */
mpls_label_t fec_label_decide(const struct fec_label_book *book, const struct fec_label_want *want);

/* owner's configured binding waits: another FEC holds its label */
bool fec_label_waits(const struct fec_label_book *book, const struct fec_label_owner *owner);

/* A FEC that holds label, NULL for none */
const struct fec_label_owner *fec_label_holder(const struct fec_label_book *book,
					       mpls_label_t label);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_FEC_LABEL_H */
