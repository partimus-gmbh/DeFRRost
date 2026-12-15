// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Who holds an incoming label among the FECs of one VRF, see
 * zebra_fec_label.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/memory.h"

#include "zebra/zebra_fec_label.h"

DEFINE_MGROUP(FEC_LABEL, "zebra FEC labels");
DEFINE_MTYPE_STATIC(FEC_LABEL, FEC_LABEL_USERS, "FEC label users");

static int fec_label_users_cmp(const struct fec_label_users *a, const struct fec_label_users *b)
{
	return numcmp(a->label, b->label);
}

static uint32_t fec_label_users_hash(const struct fec_label_users *users)
{
	return users->label;
}

DECLARE_HASH(fec_label_users, struct fec_label_users, item, fec_label_users_cmp,
	     fec_label_users_hash);
DECLARE_DLIST(fec_label_holders, struct fec_label_owner, holders_item);
DECLARE_DLIST(fec_label_bound, struct fec_label_owner, bound_item);
DECLARE_DLIST(fec_label_queue, struct fec_label_owner, queue_item);

/* The null labels are no one's */
static bool fec_label_shared(mpls_label_t label)
{
	return label < MPLS_LABEL_UNRESERVED_MIN;
}

static struct fec_label_users *users_lookup(const struct fec_label_book *book, mpls_label_t label)
{
	struct fec_label_users key = { .label = label };

	return (struct fec_label_users *)fec_label_users_const_find(&book->labels, &key);
}

static struct fec_label_users *users_get(struct fec_label_book *book, mpls_label_t label)
{
	struct fec_label_users *users = users_lookup(book, label);

	if (users)
		return users;
	users = XCALLOC(MTYPE_FEC_LABEL_USERS, sizeof(*users));
	users->label = label;
	fec_label_holders_init(&users->holders);
	fec_label_users_add(&book->labels, users);
	return users;
}

/* The entry goes when nothing refers to it */
static void users_put(struct fec_label_book *book, struct fec_label_users *users)
{
	if (users->client || users->configured || users->retired ||
	    fec_label_holders_count(&users->holders))
		return;
	fec_label_users_del(&book->labels, users);
	fec_label_holders_fini(&users->holders);
	XFREE(MTYPE_FEC_LABEL_USERS, users);
}

/* Count want in (one = 1) or out (one = -1) of the users of its labels */
static void fec_label_count(struct fec_label_book *book, const struct fec_label_want *want, int one)
{
	struct fec_label_users *users;

	if (want->configured != MPLS_INVALID_LABEL) {
		users = users_get(book, want->configured);
		users->configured += one;
		users_put(book, users);
	} else if (want->client != MPLS_INVALID_LABEL) {
		users = users_get(book, want->client);
		users->client += one;
		users_put(book, users);
	}
}

/* A configured binding of label holds it */
static bool fec_label_bound_holds(const struct fec_label_book *book, mpls_label_t label)
{
	const struct fec_label_users *users = users_lookup(book, label);

	return users && users->client == 0 && users->configured == 1;
}

mpls_label_t fec_label_decide(const struct fec_label_book *book, const struct fec_label_want *want)
{
	mpls_label_t configured = want->configured, client = want->client;

	if (configured == MPLS_INVALID_LABEL)
		return client;
	if (fec_label_shared(configured) || fec_label_bound_holds(book, configured))
		return configured;

	/* the binding waits: the clients' label, if it is free of bindings */
	if (client == MPLS_INVALID_LABEL || client == configured)
		return MPLS_INVALID_LABEL;
	if (fec_label_shared(client) || !fec_label_bound_holds(book, client))
		return client;
	return MPLS_INVALID_LABEL;
}

bool fec_label_waits(const struct fec_label_book *book, const struct fec_label_owner *owner)
{
	mpls_label_t configured = owner->want.configured;

	return configured != MPLS_INVALID_LABEL && !fec_label_shared(configured) &&
	       !fec_label_bound_holds(book, configured);
}

const struct fec_label_owner *fec_label_holder(const struct fec_label_book *book,
					       mpls_label_t label)
{
	const struct fec_label_users *users = users_lookup(book, label);

	return users ? fec_label_holders_const_first(&users->holders) : NULL;
}

void fec_label_book_init(struct fec_label_book *book)
{
	fec_label_users_init(&book->labels);
	fec_label_bound_init(&book->bound);
	fec_label_queue_init(&book->queue);
}

void fec_label_book_fini(struct fec_label_book *book)
{
	struct fec_label_users *users;
	struct fec_label_owner *owner;

	while ((owner = fec_label_queue_pop(&book->queue)))
		owner->queued = false;
	while ((owner = fec_label_bound_pop(&book->bound)))
		owner->bound = false;
	while ((users = fec_label_users_pop(&book->labels))) {
		while ((owner = fec_label_holders_pop(&users->holders)))
			owner->holding = NULL;
		fec_label_holders_fini(&users->holders);
		XFREE(MTYPE_FEC_LABEL_USERS, users);
	}
	fec_label_users_fini(&book->labels);
	fec_label_bound_fini(&book->bound);
	fec_label_queue_fini(&book->queue);
}

void fec_label_owner_init(struct fec_label_owner *owner)
{
	memset(owner, 0, sizeof(*owner));
	owner->want.configured = MPLS_INVALID_LABEL;
	owner->want.client = MPLS_INVALID_LABEL;
	owner->held = MPLS_INVALID_LABEL;
	owner->before = MPLS_INVALID_LABEL;
}

static void fec_label_queue_one(struct fec_label_book *book, struct fec_label_owner *owner)
{
	if (owner->queued)
		return;
	owner->queued = true;
	fec_label_queue_add_tail(&book->queue, owner);
}

void fec_label_want(struct fec_label_book *book, struct fec_label_owner *owner,
		    const struct fec_label_want *want)
{
	struct fec_label_owner *bound;
	bool counts_change;

	owner->dropped = false;
	fec_label_queue_one(book, owner);

	if (owner->want.configured == want->configured && owner->want.client == want->client)
		return;

	/* the counts change unless only the client's label of a bound FEC does */
	counts_change = owner->want.configured != want->configured ||
			want->configured == MPLS_INVALID_LABEL;

	fec_label_count(book, &owner->want, -1);
	owner->want = *want;
	fec_label_count(book, &owner->want, 1);

	if (want->configured != MPLS_INVALID_LABEL && !owner->bound) {
		owner->bound = true;
		fec_label_bound_add_tail(&book->bound, owner);
	} else if (want->configured == MPLS_INVALID_LABEL && owner->bound) {
		owner->bound = false;
		fec_label_bound_del(&book->bound, owner);
	}

	/* what a binding holds is read from the counts */
	if (counts_change)
		frr_each (fec_label_bound, &book->bound, bound)
			fec_label_queue_one(book, bound);
}

void fec_label_drop(struct fec_label_book *book, struct fec_label_owner *owner)
{
	struct fec_label_want none = {
		.configured = MPLS_INVALID_LABEL,
		.client = MPLS_INVALID_LABEL,
	};

	fec_label_want(book, owner, &none);
	owner->dropped = true;
}

void fec_label_settle(struct fec_label_book *book, const struct fec_label_ops *ops, void *arg)
{
	struct fec_label_users *users;
	struct fec_label_owner *owner;
	mpls_label_t label;

	/* what each FEC holds now, read before anything moves */
	frr_each (fec_label_queue, &book->queue, owner) {
		label = fec_label_decide(book, &owner->want);
		owner->before = owner->held;
		owner->changes = label != owner->held;
		owner->held = label;
	}

	/* every label a FEC no longer holds is retired */
	frr_each (fec_label_queue, &book->queue, owner) {
		if (!owner->changes || owner->before == MPLS_INVALID_LABEL)
			continue;
		users = owner->holding;
		fec_label_holders_del(&users->holders, owner);
		owner->holding = NULL;
		users->retired = true;
		ops->retire(owner, owner->before, arg);
	}

	/* then each FEC takes what it holds now */
	frr_each (fec_label_queue, &book->queue, owner) {
		if (!owner->changes)
			continue;
		if (owner->held != MPLS_INVALID_LABEL) {
			owner->holding = users_get(book, owner->held);
			fec_label_holders_add_tail(&owner->holding->holders, owner);
		}
		ops->take(owner, owner->before, owner->held, arg);
	}

	/* a FEC that holds a retired label, unchanged, forwards there again */
	frr_each_safe (fec_label_users, &book->labels, users) {
		if (!users->retired)
			continue;
		frr_each (fec_label_holders, &users->holders, owner)
			if (!owner->changes)
				ops->reinstall(owner, users->label, arg);
		users->retired = false;
		users_put(book, users);
	}

	while ((owner = fec_label_queue_pop(&book->queue))) {
		owner->queued = false;
		owner->changes = false;
		owner->before = MPLS_INVALID_LABEL;
		if (owner->dropped) {
			owner->dropped = false;
			ops->dropped(owner, arg);
		}
	}
}
