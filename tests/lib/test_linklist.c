// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * listnode_add_sort(): an item goes behind all that are not greater, items
 * of one key stay in the order they came, and items that come in ascending
 * order cost one comparison each.
 */

#include <zebra.h>

#include "linklist.h"
#include "memory.h"

#define KEYS  4
#define ITEMS 6
#define MANY  4000

struct item {
	unsigned int key;
	unsigned int came;
};

static unsigned int compared;
static int failed;

static int item_cmp(void *a, void *b)
{
	const struct item *ia = a, *ib = b;

	compared++;
	return (int)ia->key - (int)ib->key;
}

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* list has n items by (key, came), and its links agree in both directions. */
static bool ordered(const struct list *list, unsigned int n)
{
	const struct listnode *node, *prev = NULL;
	const struct item *item, *last = NULL;
	unsigned int seen = 0;

	for (node = list->head; node; prev = node, node = node->next, seen++) {
		item = node->data;
		if (node->prev != prev)
			return false;
		if (last && (last->key > item->key ||
			     (last->key == item->key && last->came >= item->came)))
			return false;
		last = item;
	}
	return list->tail == prev && seen == n && listcount(list) == n;
}

int main(int argc, char **argv)
{
	static struct item many[MANY];
	struct item items[ITEMS];
	unsigned int sequences = 1, wrong = 0, left;
	struct list *list;

	for (unsigned int i = 0; i < ITEMS; i++)
		sequences *= KEYS;
	for (unsigned int s = 0; s < sequences; s++) {
		list = list_new();
		list->cmp = item_cmp;
		left = s;
		for (unsigned int i = 0; i < ITEMS; i++, left /= KEYS) {
			items[i] = (struct item){ .key = left % KEYS, .came = i };
			listnode_add_sort(list, &items[i]);
			if (!ordered(list, i + 1))
				wrong++;
		}
		list_delete(&list);
	}
	printf("%u sequences of %u items, %u wrong lists\n", sequences, ITEMS, wrong);
	check("every sequence of items: sorted, equal ones in the order they came", !wrong);

	list = list_new();
	list->cmp = item_cmp;
	compared = 0;
	for (unsigned int i = 0; i < MANY; i++) {
		many[i] = (struct item){ .key = i / 2, .came = i };
		listnode_add_sort(list, &many[i]);
	}
	printf("%u items in ascending order: %u comparisons\n", MANY, compared);
	check("items in ascending order: each compared once at most",
	      ordered(list, MANY) && compared <= MANY);
	list_delete(&list);
	return failed;
}
