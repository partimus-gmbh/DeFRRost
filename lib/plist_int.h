// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Prefix list internal definitions.
 * Copyright (C) 1999 Kunihiro Ishiguro
 */

#ifndef _QUAGGA_PLIST_INT_H
#define _QUAGGA_PLIST_INT_H

#include "policy_object.h"

#ifdef __cplusplus
extern "C" {
#endif

struct pltrie_table;

/* The list of a name (lib/policy_object.h): one object, also while nothing defines the name. */
struct prefix_list {
	struct policy_object obj;
	char *name;

	int count;
	int rangecount;

	struct prefix_list_entry *head;
	struct prefix_list_entry *tail;

	struct pltrie_table *trie;
};

/* Each prefix-list's entry. */
struct prefix_list_entry {
	int64_t seq;

	int le;
	int ge;

	enum prefix_list_type type;

	bool any;
	struct prefix prefix;

	unsigned long refcnt;
	unsigned long hitcnt;

	struct prefix_list_entry *next;
	struct prefix_list_entry *prev;

	/* up the chain for best match search */
	struct prefix_list_entry *next_best;
};

extern void prefix_list_entry_free(struct prefix_list_entry *pentry);
/*
 * The entry with the sequence, NULL for none. The search begins at from, an
 * entry of the list or NULL for its first one: whoever asks in the order of
 * the sequences goes through the list once.
 */
extern struct prefix_list_entry *prefix_list_entry_find(const struct prefix_list *plist,
							struct prefix_list_entry *from,
							int64_t seq);
/* Entries came or went (policy_object_edit()): the hook, then the maps with the list. */
extern void prefix_list_changed(struct prefix_list *plist);

#ifdef __cplusplus
}
#endif

#endif /* _QUAGGA_PLIST_INT_H */
