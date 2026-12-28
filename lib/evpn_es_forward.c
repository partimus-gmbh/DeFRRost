// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/* See evpn_es_forward.h. */

#include <zebra.h>

#include "lib/evpn_es_forward.h"
#include "lib/memory.h"

DEFINE_MTYPE_STATIC(LIB, EVPN_ES_WORD, "EVPN closed nodes of a segment");

bool evpn_es_say(unsigned int *said, bool *says, bool single_active)
{
	enum evpn_es_mode before = evpn_es_mode(*said);

	if (*says == single_active)
		return false;

	*says = single_active;
	if (single_active)
		(*said)++;
	else
		(*said)--;
	return evpn_es_mode(*said) != before;
}

enum evpn_es_mode evpn_es_mode(unsigned int said)
{
	return said ? EVPN_ES_SINGLE_ACTIVE : EVPN_ES_ALL_ACTIVE;
}

enum evpn_es_part evpn_es_part(bool in_segment, bool in_evi, const struct evpn_ho_said *said)
{
	if (!in_segment)
		return EVPN_ES_GONE;
	if (!in_evi)
		return EVPN_ES_OUT;
	if (said->l2 != EVPN_HO_L2_ONE)
		return EVPN_ES_SILENT;
	if (said->p)
		return EVPN_ES_PRIMARY;
	return said->b ? EVPN_ES_BACKUP : EVPN_ES_SHUT;
}

static bool part_is_closed(enum evpn_es_part part)
{
	return part == EVPN_ES_OUT || part == EVPN_ES_SHUT;
}

static int closed_cmp(const void *a, const void *b)
{
	return ipaddr_cmp(a, b);
}

void evpn_es_word_make(struct evpn_es_word *word, enum evpn_es_mode mode,
		       const struct evpn_es_voice *voices, size_t count)
{
	const struct ipaddr *first = NULL, *second = NULL, *family = NULL;
	unsigned int active = 0, backups = 0, closed = 0;

	evpn_es_word_clear(word);
	if (mode == EVPN_ES_ALL_ACTIVE)
		return;

	for (size_t i = 0; i < count; i++) {
		const struct ipaddr *node = voices[i].node;

		if (voices[i].part == EVPN_ES_GONE)
			continue;
		if (family && family->ipa_type != node->ipa_type)
			return;
		family = node;
		active++;
		if (voices[i].part == EVPN_ES_PRIMARY) {
			if (!first || ipaddr_cmp(node, first) < 0)
				first = node;
		} else if (voices[i].part == EVPN_ES_BACKUP) {
			second = node;
			backups++;
		} else if (part_is_closed(voices[i].part)) {
			closed++;
		}
	}
	if (backups != 1 || active == (first ? 2 : 1))
		second = NULL;
	if (first || !second)
		closed = 0;
	if (closed > EVPN_ES_CLOSED_MAX)
		return;

	if (first)
		word->first = *first;
	if (second)
		word->second = *second;
	word->rest = active >= 3 && ((first && !second) || closed);
	if (!closed)
		return;
	word->closed = XCALLOC(MTYPE_EVPN_ES_WORD, closed * sizeof(*word->closed));
	for (size_t i = 0; i < count; i++)
		if (part_is_closed(voices[i].part))
			word->closed[word->closed_count++] = *voices[i].node;
	qsort(word->closed, closed, sizeof(*word->closed), closed_cmp);
}

void evpn_es_word_clear(struct evpn_es_word *word)
{
	XFREE(MTYPE_EVPN_ES_WORD, word->closed);
	*word = (struct evpn_es_word){};
}

void evpn_es_word_copy(struct evpn_es_word *to, const struct evpn_es_word *from)
{
	evpn_es_word_clear(to);
	*to = *from;
	to->closed = NULL;
	if (!from->closed_count)
		return;
	to->closed = XCALLOC(MTYPE_EVPN_ES_WORD, from->closed_count * sizeof(*to->closed));
	memcpy(to->closed, from->closed, from->closed_count * sizeof(*to->closed));
}

bool evpn_es_word_is_none(const struct evpn_es_word *word)
{
	return IS_IPADDR_NONE(&word->first) && IS_IPADDR_NONE(&word->second);
}

bool evpn_es_word_is_same(const struct evpn_es_word *a, const struct evpn_es_word *b)
{
	if (!ipaddr_is_same(&a->first, &b->first) || !ipaddr_is_same(&a->second, &b->second) ||
	    a->rest != b->rest || a->closed_count != b->closed_count)
		return false;
	for (size_t i = 0; i < a->closed_count; i++)
		if (!ipaddr_is_same(&a->closed[i], &b->closed[i]))
			return false;
	return true;
}

struct evpn_es_way evpn_es_way(const struct ipaddr *reporter, const struct evpn_es_word *word)
{
	struct evpn_es_way way = { .to = *reporter };

	if (!word)
		return way;
	if (!IS_IPADDR_NONE(&word->first))
		way.to = word->first;
	else
		for (size_t i = 0; i < word->closed_count; i++)
			if (ipaddr_is_same(&word->closed[i], reporter))
				way.to = word->second;
	if (!IS_IPADDR_NONE(&word->second) && !ipaddr_is_same(&word->second, &way.to))
		way.then = word->second;
	else if (word->rest && !ipaddr_is_same(reporter, &way.to))
		way.then = *reporter;
	return way;
}

bool evpn_es_way_is_same(const struct evpn_es_way *a, const struct evpn_es_way *b)
{
	return ipaddr_is_same(&a->to, &b->to) && ipaddr_is_same(&a->then, &b->then);
}

void evpn_es_see(struct evpn_es_seen *seen, const struct evpn_es_way *way,
		 const struct ipaddr *member)
{
	if (ipaddr_is_same(&way->to, member)) {
		seen->to = true;
		return;
	}
	if (ipaddr_is_same(&way->then, member)) {
		seen->then = true;
		return;
	}
	seen->others++;
	seen->other = member;
}

enum evpn_es_answer evpn_es_forward(enum evpn_es_mode mode, const struct evpn_es_seen *seen)
{
	if (mode == EVPN_ES_ALL_ACTIVE)
		return seen->to || seen->then || seen->others ? EVPN_ES_TO_ALL : EVPN_ES_TO_NONE;
	if (seen->to)
		return EVPN_ES_TO_FIRST;
	if (seen->then)
		return EVPN_ES_TO_SECOND;
	/* of several others nobody says which one forwards */
	return seen->others == 1 && !seen->member ? EVPN_ES_TO_ONLY_OTHER : EVPN_ES_TO_NONE;
}

const struct ipaddr *evpn_es_forward_to(enum evpn_es_answer answer, const struct evpn_es_way *way,
					const struct evpn_es_seen *seen)
{
	switch (answer) {
	case EVPN_ES_TO_FIRST:
		return &way->to;
	case EVPN_ES_TO_SECOND:
		return &way->then;
	case EVPN_ES_TO_ONLY_OTHER:
		return seen->other;
	case EVPN_ES_TO_NONE:
	case EVPN_ES_TO_ALL:
		break;
	}
	return NULL;
}

enum evpn_es_reason evpn_es_reason(const struct ipaddr *node, const struct ipaddr *reporter,
				   const struct evpn_es_word *word)
{
	if (word && ipaddr_is_same(node, &word->first))
		return EVPN_ES_SAYS_PRIMARY;
	if (word && ipaddr_is_same(node, &word->second))
		return EVPN_ES_SAYS_BACKUP;
	return ipaddr_is_same(node, reporter) ? EVPN_ES_REPORTS_HOST : EVPN_ES_ONLY_OTHER_NODE;
}

uint8_t evpn_es_forward_step(enum evpn_es_mode mode, const struct ipaddr *has,
			     const struct ipaddr *to)
{
	if (mode == EVPN_ES_ALL_ACTIVE)
		return EVPN_ES_STEP_HOSTS;
	if (!has && !to)
		return 0;
	if (!has)
		return EVPN_ES_STEP_SEND | EVPN_ES_STEP_HOSTS;
	if (!to)
		return EVPN_ES_STEP_HOSTS | EVPN_ES_STEP_DELETE;
	return ipaddr_is_same(has, to) ? 0 : EVPN_ES_STEP_SEND;
}
