// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The chains of policies, see policy_chain.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "jhash.h"
#include "memory.h"
#include "policy_chain.h"

DEFINE_MTYPE_STATIC(LIB, POLICY_CHAIN, "policy chain");
DEFINE_MTYPE_STATIC(LIB, POLICY_CHAIN_TEXT, "policy chain text");

/* There is one object for each name, and a chain holds its own: the pointers say it all. */
static int chain_cmp(const struct policy_chain *a, const struct policy_chain *b)
{
	unsigned int i;

	if (a->count != b->count)
		return numcmp(a->count, b->count);
	for (i = 0; i < a->count; i++)
		if (a->policies[i] != b->policies[i])
			return numcmp((uintptr_t)a->policies[i], (uintptr_t)b->policies[i]);
	return 0;
}

DECLARE_RBTREE_UNIQ(policy_chains, struct policy_chain, item, chain_cmp);

static struct policy_chains_head chains = INIT_RBTREE_UNIQ(chains);

static char *chain_text(const char *const *names, size_t count)
{
	size_t i, len = 0;
	char *text;

	for (i = 0; i < count; i++)
		len += strlen(names[i]) + 1;
	text = XCALLOC(MTYPE_POLICY_CHAIN_TEXT, len);
	for (i = 0; i < count; i++) {
		if (i)
			strlcat(text, " ", len);
		strlcat(text, names[i], len);
	}
	return text;
}

static void chain_free(struct policy_chain *chain)
{
	unsigned int i;

	for (i = 0; i < chain->count; i++)
		policy_object_release(chain->policies[i]);
	XFREE(MTYPE_POLICY_CHAIN_TEXT, chain->text);
	XFREE(MTYPE_POLICY_CHAIN, chain);
}

struct policy_chain *policy_chain_hold_names(enum policy_kind kind, const char *const *names,
					     size_t count)
{
	struct policy_chain *chain, *there;
	size_t i;

	if (!count)
		return NULL;
	chain = XCALLOC(MTYPE_POLICY_CHAIN, sizeof(*chain) + count * sizeof(chain->policies[0]));
	chain->count = count;
	for (i = 0; i < count; i++)
		chain->policies[i] = policy_object_hold_name(kind, 0, POLICY_SPACE_CONFIG,
							     names[i]);
	there = policy_chains_add(&chains, chain);
	if (there) {
		chain_free(chain);
		return policy_chain_hold(there);
	}
	chain->text = chain_text(names, count);
	return policy_chain_hold(chain);
}

struct policy_chain *policy_chain_hold(struct policy_chain *chain)
{
	if (chain)
		chain->holds++;
	return chain;
}

void policy_chain_release(struct policy_chain *chain)
{
	if (!chain)
		return;
	assert(chain->holds > 0);
	if (--chain->holds)
		return;
	policy_chains_del(&chains, chain);
	chain_free(chain);
}

struct policy_chain *policy_chain_hold_copy(struct policy_chain *chain)
{
	if (chain)
		chain->copies++;
	return policy_chain_hold(chain);
}

void policy_chain_release_copy(struct policy_chain *chain)
{
	if (chain) {
		assert(chain->copies > 0);
		chain->copies--;
	}
	policy_chain_release(chain);
}

unsigned int policy_chain_uses(const struct policy_object *obj)
{
	struct policy_chain *chain;
	/* not the holds of a change that somebody still acts on (policy_release.h) */
	unsigned int uses = obj->holds - obj->waiting - obj->touched - obj->kept, i;

	/* a chain has one hold for all its holders */
	frr_each (policy_chains, &chains, chain)
		for (i = 0; i < chain->count; i++)
			if (chain->policies[i] == obj)
				uses += chain->holds - chain->copies - 1;
	return uses;
}

bool policy_chain_any(const struct policy_chain *chain,
		      bool (*ask)(const struct policy_object *obj))
{
	unsigned int i;

	for (i = 0; chain && i < chain->count; i++)
		if (ask(chain->policies[i]))
			return true;
	return false;
}

uint32_t policy_chain_hash(const struct policy_chain *chain, uint32_t key)
{
	unsigned int i;

	for (i = 0; chain && i < chain->count; i++)
		key = jhash(chain->policies[i]->name, strlen(chain->policies[i]->name), key);
	return key;
}
