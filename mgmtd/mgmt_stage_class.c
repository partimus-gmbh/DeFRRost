// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The staging class of mgmtd's installed commands (mgmtd/mgmt_stage_class.h).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/hash.h"
#include "lib/jhash.h"
#include "lib/memory.h"
#include "mgmtd/mgmt_stage_class.h"

/* The entries of one node and command string */
struct class_key {
	enum node_type node;
	char *string; /* whitespace runs as one space */
	const struct mgmt_stage_class_entry *entry;
	size_t count;
};

static struct hash *classes;

/* A command string as the table keys it: whitespace runs as one space */
static char *class_string(const char *s)
{
	char *out = XMALLOC(MTYPE_TMP, strlen(s) + 1);
	char *o = out;
	bool space = false;

	for (; isspace((unsigned char)*s); s++)
		;
	for (; *s; s++) {
		if (isspace((unsigned char)*s)) {
			space = true;
			continue;
		}
		if (space)
			*o++ = ' ';
		space = false;
		*o++ = *s;
	}
	*o = '\0';
	return out;
}

static unsigned int class_key_hash(const void *p)
{
	const struct class_key *k = p;

	return jhash(k->string, strlen(k->string), k->node);
}

static bool class_key_equal(const void *a, const void *b)
{
	const struct class_key *x = a, *y = b;

	return x->node == y->node && !strcmp(x->string, y->string);
}

static void *class_key_alloc(void *p)
{
	struct class_key *k = XMALLOC(MTYPE_TMP, sizeof(*k));

	*k = *(struct class_key *)p;
	k->string = XSTRDUP(MTYPE_TMP, k->string);
	return k;
}

static struct class_key *class_find(enum node_type node, const char *string)
{
	struct class_key key = { .node = node };
	struct class_key *found;

	if (!classes) {
		classes = hash_create(class_key_hash, class_key_equal, "mgmtd staging classes");
		for (size_t i = 0; i < mgmt_stage_class_table_len; i++) {
			const struct mgmt_stage_class_entry *e = &mgmt_stage_class_table[i];

			key.node = e->node;
			key.string = class_string(e->string);
			key.entry = e;
			found = hash_get(classes, &key, class_key_alloc);
			found->count++;
			XFREE(MTYPE_TMP, key.string);
		}
	}
	key.node = node;
	key.string = class_string(string);
	found = hash_lookup(classes, &key);
	XFREE(MTYPE_TMP, key.string);
	return found;
}

const struct mgmt_stage_class_entry *mgmt_stage_class_lookup(enum node_type node,
							     const struct cmd_element *el)
{
	struct class_key *found = class_find(node, el->string);

	/* two entries for one element: it has no class */
	return found && found->count == 1 ? found->entry : NULL;
}

size_t mgmt_stage_class_count(enum node_type node, const char *string)
{
	struct class_key *found = class_find(node, string);

	return found ? found->count : 0;
}

static void class_key_free(void *p)
{
	struct class_key *k = p;

	XFREE(MTYPE_TMP, k->string);
	XFREE(MTYPE_TMP, k);
}

void mgmt_stage_class_fini(void)
{
	hash_clean_and_free(&classes, class_key_free);
}
