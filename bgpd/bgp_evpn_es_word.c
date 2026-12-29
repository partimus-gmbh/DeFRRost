// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/* See bgp_evpn_es_word.h. */

#include <zebra.h>

#include "lib/evpn_es_forward.h"
#include "lib/linklist.h"
#include "lib/memory.h"
#include "lib/typesafe.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_copy.h"
#include "bgpd/bgp_evpn_es_word.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_route.h"

DEFINE_MTYPE_STATIC(BGPD, BGP_EVPN_ES_WORD, "BGP EVPN ES word of a bridge domain");

static int word_cmp(const struct bgp_evpn_es_word *a, const struct bgp_evpn_es_word *b)
{
	return memcmp(&a->esi, &b->esi, sizeof(esi_t));
}

DECLARE_RBTREE_UNIQ(bgp_evpn_es_words, struct bgp_evpn_es_word, item, word_cmp);
DECLARE_DLIST(bgp_evpn_es_words_due, struct bgp_evpn_es_word, due);
DECLARE_DLIST(bgp_evpn_es_words_bds, struct evpn_bd, es_words.item);
DECLARE_DLIST(bgp_evpn_es_words_segments, struct bgp_evpn_es, word_mark);
DECLARE_DLIST(bgp_evpn_es_words_sources, struct bgp_copy_source, word_mark);

/* The marks of all, and whether the turn waits in the queue. */
static struct {
	struct bgp_evpn_es_words_segments_head segments;
	struct bgp_evpn_es_words_bds_head bds;
	struct bgp_evpn_es_words_sources_head sources;
	const struct bgp_evpn_es_words_ops *ops;
	bool queued;
} turn = {
	.segments = INIT_DLIST(turn.segments),
	.bds = INIT_DLIST(turn.bds),
	.sources = INIT_DLIST(turn.sources),
};

void bgp_evpn_es_words_ops_set(const struct bgp_evpn_es_words_ops *ops)
{
	turn.ops = ops;
}

bool bgp_evpn_es_words_wait(void)
{
	return bgp_evpn_es_words_segments_count(&turn.segments) ||
	       bgp_evpn_es_words_bds_count(&turn.bds) ||
	       bgp_evpn_es_words_sources_count(&turn.sources);
}

static void turn_queue(void)
{
	if (turn.queued || !turn.ops)
		return;
	turn.queued = true;
	turn.ops->queue(false);
}

void bgp_evpn_es_words_connected(void)
{
	if (bgp_evpn_es_words_wait())
		turn_queue();
}

/* The marks. */

static void bd_mark(struct evpn_bd *vpn)
{
	if (!bgp_evpn_es_words_bds_anywhere(vpn))
		bgp_evpn_es_words_bds_add_tail(&turn.bds, vpn);
	turn_queue();
}

static struct bgp_evpn_es_word *word_find(const struct evpn_bd *vpn, const esi_t *esi)
{
	struct bgp_evpn_es_word key = { .esi = *esi };

	return bgp_evpn_es_words_find((struct bgp_evpn_es_words_head *)&vpn->es_words.words, &key);
}

static void word_mark(struct evpn_bd *vpn, const esi_t *esi)
{
	struct bgp_evpn_es_word *word = word_find(vpn, esi);

	if (!word) {
		word = XCALLOC(MTYPE_BGP_EVPN_ES_WORD, sizeof(*word));
		word->esi = *esi;
		bgp_evpn_es_words_add(&vpn->es_words.words, word);
	}
	if (!bgp_evpn_es_words_due_anywhere(word))
		bgp_evpn_es_words_due_add_tail(&vpn->es_words.due, word);
	bd_mark(vpn);
}

static void segment_mark(struct bgp_evpn_es *es)
{
	if (!bgp_evpn_es_words_segments_anywhere(es))
		bgp_evpn_es_words_segments_add_tail(&turn.segments, es);
	turn_queue();
}

void bgp_evpn_es_word_evi_ends(struct bgp_evpn_es_evi *es_evi)
{
	word_mark(es_evi->vpn, &es_evi->es->esi);
}

/* Each of its EVIs has ended before, and has a mark of its own. */
void bgp_evpn_es_word_segment_ends(struct bgp_evpn_es *es)
{
	if (bgp_evpn_es_words_segments_anywhere(es))
		bgp_evpn_es_words_segments_del(&turn.segments, es);
}

void bgp_evpn_es_words_ask_all(struct evpn_bd *vpn)
{
	vpn->es_words.ask_all = true;
	bd_mark(vpn);
}

/* A route without a segment has one way. When it gets a segment its import asks. */
void bgp_evpn_es_word_copies_changed(struct bgp_copy_source *record)
{
	if (!turn.ops || !bgp_evpn_is_esi_valid(bgp_evpn_attr_get_esi(record->source->attr)))
		return;
	if (!bgp_evpn_es_words_sources_anywhere(record))
		bgp_evpn_es_words_sources_add_tail(&turn.sources, record);
	turn_queue();
}

void bgp_evpn_es_word_copies_end(struct bgp_copy_source *record)
{
	if (bgp_evpn_es_words_sources_anywhere(record))
		bgp_evpn_es_words_sources_del(&turn.sources, record);
}

/* The setters: the one place where an input loses its const. */

static bool flag_set(const bool *input, bool value)
{
	if (*input == value)
		return false;
	*(bool *)input = value;
	return true;
}

bool bgp_evpn_es_vtep_active_set(struct bgp_evpn_es_vtep *es_vtep, bool active)
{
	if (!flag_set(&es_vtep->active, active))
		return false;
	segment_mark(es_vtep->es);
	return true;
}

bool bgp_evpn_es_evi_vtep_active_set(struct bgp_evpn_es_evi_vtep *evi_vtep, bool active)
{
	if (!flag_set(&evi_vtep->active, active))
		return false;
	word_mark(evi_vtep->es_evi->vpn, &evi_vtep->es_evi->es->esi);
	return true;
}

bool bgp_evpn_es_evi_vtep_said_set(struct bgp_evpn_es_evi_vtep *evi_vtep,
				   const struct evpn_ho_said *said)
{
	const struct evpn_ho_said *had = &evi_vtep->said;

	if (had->l2 == said->l2 && had->p == said->p && had->b == said->b)
		return false;
	*(struct evpn_ho_said *)had = *said;
	word_mark(evi_vtep->es_evi->vpn, &evi_vtep->es_evi->es->esi);
	return true;
}

bool bgp_evpn_es_evi_vtep_ead_count(struct bgp_evpn_es_evi_vtep *evi_vtep, uint32_t ead,
				    bool single_active)
{
	bool had = CHECK_FLAG(evi_vtep->flags, BGP_EVPN_EVI_VTEP_EAD_PER_ES);
	bool has = CHECK_FLAG(ead, BGP_EVPN_EVI_VTEP_EAD_PER_ES);
	struct bgp_evpn_es *es = evi_vtep->es_evi->es;

	UNSET_FLAG(evi_vtep->flags, BGP_EVPN_EVI_VTEP_EAD);
	SET_FLAG(evi_vtep->flags, ead);
	if (had != has)
		*(unsigned int *)&es->ead_es_cnt += has ? 1 : -1;
	if (!evpn_es_say((unsigned int *)&es->single_active_cnt, (bool *)&evi_vtep->single_active,
			 has && single_active))
		return false;
	segment_mark(es);
	return true;
}

bool bgp_evpn_es_own_mode_set(struct bgp_evpn_es *es, bool single_active)
{
	if (!evpn_es_say((unsigned int *)&es->single_active_cnt, (bool *)&es->says_single_active,
			 single_active))
		return false;
	segment_mark(es);
	return true;
}

/* The words. */

void bgp_evpn_es_words_bd_init(struct evpn_bd *vpn)
{
	bgp_evpn_es_words_init(&vpn->es_words.words);
	bgp_evpn_es_words_due_init(&vpn->es_words.due);
}

const struct evpn_es_word *bgp_evpn_es_word_kept(const struct evpn_bd *vpn, const esi_t *esi)
{
	const struct bgp_evpn_es_word *word = word_find(vpn, esi);

	return word && !evpn_es_word_is_none(&word->kept) ? &word->kept : NULL;
}

bool bgp_evpn_es_word_is_due(const struct bgp_evpn_es_evi *es_evi)
{
	const struct bgp_evpn_es_word *word = word_find(es_evi->vpn, &es_evi->es->esi);

	return bgp_evpn_es_words_segments_anywhere(es_evi->es) ||
	       (word && bgp_evpn_es_words_due_anywhere(word));
}

bool bgp_evpn_es_word_is_new(const struct evpn_bd *vpn, const esi_t *esi)
{
	const struct bgp_evpn_es_word *word = word_find(vpn, esi);

	return word && word->changed;
}

static void word_free(struct evpn_bd *vpn, struct bgp_evpn_es_word *word)
{
	if (bgp_evpn_es_words_due_anywhere(word))
		bgp_evpn_es_words_due_del(&vpn->es_words.due, word);
	bgp_evpn_es_words_del(&vpn->es_words.words, word);
	evpn_es_word_clear(&word->kept);
	evpn_es_word_clear(&word->next);
	XFREE(MTYPE_BGP_EVPN_ES_WORD, word);
}

/* What the inputs of now make of it. An EVI that has ended has none. */
static void word_make(struct evpn_bd *vpn, const esi_t *esi, struct evpn_es_word *word)
{
	struct bgp_evpn_es *es = bgp_evpn_es_find(vpn->mac_table->bgp, esi);
	struct bgp_evpn_es_evi *es_evi = es ? bgp_evpn_es_evi_find(es, vpn) : NULL;
	const struct bgp_evpn_es_evi_vtep *evi_vtep;
	const struct bgp_evpn_es_vtep *es_vtep;
	struct evpn_es_voice *voices;
	const struct listnode *node;
	size_t count = 0;

	evpn_es_word_clear(word);
	if (!es_evi || !listcount(es->es_vtep_list))
		return;

	voices = XCALLOC(MTYPE_TMP, listcount(es->es_vtep_list) * sizeof(*voices));
	for (ALL_LIST_ELEMENTS_RO(es->es_vtep_list, node, es_vtep)) {
		evi_vtep = bgp_evpn_es_evi_vtep_find(es_evi, es_vtep->vtep_ip);
		voices[count].node = &es_vtep->vtep_ip;
		voices[count++].part = evpn_es_part(es_vtep->active, evi_vtep && evi_vtep->active,
						    evi_vtep ? &evi_vtep->said : NULL);
	}
	evpn_es_word_make(word, evpn_es_mode(es->single_active_cnt), voices, count);
	XFREE(MTYPE_TMP, voices);
}

/* The turn. */

struct bgp_evpn_es_words_sent bgp_evpn_es_words_sent(enum zclient_send_status status)
{
	switch (status) {
	case ZCLIENT_SEND_SUCCESS:
		return (struct bgp_evpn_es_words_sent){ .kept = true, .goes_on = true };
	case ZCLIENT_SEND_BUFFERED:
		return (struct bgp_evpn_es_words_sent){ .kept = true, .again = true };
	case ZCLIENT_SEND_FAILURE:
		break;
	}
	return (struct bgp_evpn_es_words_sent){};
}

/* The words of one message. */
struct words_message {
	struct bgp_evpn_es_word *words[BGP_EVPN_ES_WORDS_MESSAGE];
	size_t count;
	size_t closed;
};

/* As many closed nodes as one message has room for beside its words. */
static bool message_has_room(const struct words_message *message,
			     const struct bgp_evpn_es_word *word)
{
	return message->count < array_size(message->words) &&
	       message->closed + word->next.closed_count <= BGP_EVPN_ES_WORDS_MESSAGE_CLOSED;
}

static enum zclient_send_status message_send(struct evpn_bd *vpn, struct words_message *message)
{
	enum zclient_send_status status;
	struct bgp_evpn_es_words_sent sent;

	if (!message->count)
		return ZCLIENT_SEND_SUCCESS;
	status = turn.ops->tell(vpn, message->words, message->count);
	sent = bgp_evpn_es_words_sent(status);
	for (size_t i = 0; i < message->count; i++) {
		struct bgp_evpn_es_word *word = message->words[i];

		if (sent.kept) {
			evpn_es_word_clear(&word->kept);
			word->kept = word->next;
			word->next = (struct evpn_es_word){};
			word->changed = true;
		} else {
			evpn_es_word_clear(&word->next);
			bgp_evpn_es_words_due_add_tail(&vpn->es_words.due, word);
		}
	}
	message->count = 0;
	message->closed = 0;
	return status;
}

/* The due words of vpn, until a message is not taken at once. */
static enum zclient_send_status bd_words(struct evpn_bd *vpn, size_t *words)
{
	struct bgp_evpn_es_words_due_head *due = &vpn->es_words.due;
	enum zclient_send_status status = ZCLIENT_SEND_SUCCESS;
	struct bgp_evpn_es_word *word;
	struct words_message message = {};

	while (status == ZCLIENT_SEND_SUCCESS && (word = bgp_evpn_es_words_due_first(due))) {
		word_make(vpn, &word->esi, &word->next);
		if (evpn_es_word_is_same(&word->next, &word->kept)) {
			bgp_evpn_es_words_due_del(due, word);
			evpn_es_word_clear(&word->next);
			if (evpn_es_word_is_none(&word->kept))
				word_free(vpn, word);
			continue;
		}
		if (!message_has_room(&message, word)) {
			/* it stays the first that is due */
			evpn_es_word_clear(&word->next);
			status = message_send(vpn, &message);
			continue;
		}
		bgp_evpn_es_words_due_del(due, word);
		message.words[message.count++] = word;
		message.closed += word->next.closed_count;
		(*words)++;
	}
	if (status == ZCLIENT_SEND_SUCCESS)
		status = message_send(vpn, &message);
	return status;
}

static enum zclient_send_status bd_turn(struct evpn_bd *vpn, size_t *words, size_t *hosts)
{
	struct bgp_evpn_bd_words *of = &vpn->es_words;
	struct bgp_evpn_es_word *word;
	enum zclient_send_status status;
	bool changed = false, all = of->ask_all;

	bgp_evpn_es_words_bds_del(&turn.bds, vpn);
	of->ask_all = false;
	status = bd_words(vpn, words);

	frr_each (bgp_evpn_es_words, &of->words, word)
		changed |= word->changed;
	if (changed || all)
		*hosts += turn.ops->ask_hosts(vpn, all);
	frr_each_safe (bgp_evpn_es_words, &of->words, word) {
		word->changed = false;
		if (evpn_es_word_is_none(&word->kept) && !bgp_evpn_es_words_due_anywhere(word))
			word_free(vpn, word);
	}
	if (bgp_evpn_es_words_due_count(&of->due) && !bgp_evpn_es_words_bds_anywhere(vpn))
		bgp_evpn_es_words_bds_add_tail(&turn.bds, vpn);
	return status;
}

/* Its mark is one for each of its EVIs of now. */
static void segment_turn(struct bgp_evpn_es *es)
{
	const struct bgp_evpn_es_evi *es_evi;
	const struct listnode *node;

	bgp_evpn_es_words_segments_del(&turn.segments, es);
	for (ALL_LIST_ELEMENTS_RO(es->es_evi_list, node, es_evi))
		word_mark(es_evi->vpn, &es->esi);
}

enum zclient_send_status bgp_evpn_es_words_turn(void)
{
	enum zclient_send_status status = ZCLIENT_SEND_SUCCESS;
	struct bgp_evpn_es_words_sent sent = { .goes_on = true };
	struct bgp_copy_source *source;
	struct bgp_evpn_es *es;
	struct evpn_bd *vpn;
	size_t words = 0, hosts = 0;

	/* a mark that comes while it runs asks for no turn: what is left does below */
	turn.queued = true;

	while ((es = bgp_evpn_es_words_segments_first(&turn.segments)))
		segment_turn(es);
	while (sent.goes_on && words < BGP_EVPN_ES_WORDS_TURN_WORDS &&
	       hosts < BGP_EVPN_ES_WORDS_TURN_HOSTS &&
	       (vpn = bgp_evpn_es_words_bds_first(&turn.bds))) {
		status = bd_turn(vpn, &words, &hosts);
		sent = bgp_evpn_es_words_sent(status);
	}
	while (sent.goes_on && !bgp_evpn_es_words_bds_count(&turn.bds) &&
	       hosts < BGP_EVPN_ES_WORDS_TURN_HOSTS &&
	       (source = bgp_evpn_es_words_sources_pop(&turn.sources))) {
		turn.ops->ask_source(source->source);
		hosts++;
	}
	turn.ops->asked();

	turn.queued = bgp_evpn_es_words_wait() && (sent.goes_on || sent.again);
	if (turn.queued)
		turn.ops->queue(true);
	if (!bgp_evpn_es_words_wait())
		turn.ops->done();
	return status;
}

/*
 * A message out of the turn, each word as its next one says. Nobody waits for the
 * answer: where it fails the connection ends, and all is said again in the next one.
 */
static void message_say(struct evpn_bd *vpn, struct words_message *message)
{
	if (message->count)
		(void)turn.ops->tell(vpn, message->words, message->count);
	for (size_t i = 0; i < message->count; i++)
		message->words[i]->next = (struct evpn_es_word){};
	message->count = 0;
	message->closed = 0;
}

void bgp_evpn_es_words_replay(struct evpn_bd *vpn)
{
	struct words_message message = {};
	struct bgp_evpn_es_word *word;

	frr_each (bgp_evpn_es_words, &vpn->es_words.words, word) {
		if (evpn_es_word_is_none(&word->kept))
			continue;
		/* lent, the kept one stays the owner */
		word->next = word->kept;
		if (!message_has_room(&message, word))
			message_say(vpn, &message);
		message.words[message.count++] = word;
		message.closed += word->next.closed_count;
	}
	message_say(vpn, &message);
}

void bgp_evpn_es_words_bd_end(struct evpn_bd *vpn)
{
	struct bgp_evpn_bd_words *of = &vpn->es_words;
	struct bgp_evpn_es_word *word;
	struct words_message message = {};

	of->ask_all = false;
	if (bgp_evpn_es_words_bds_anywhere(vpn))
		bgp_evpn_es_words_bds_del(&turn.bds, vpn);
	frr_each (bgp_evpn_es_words, &of->words, word) {
		if (evpn_es_word_is_none(&word->kept))
			continue;
		if (!message_has_room(&message, word))
			message_say(vpn, &message);
		message.words[message.count++] = word;
	}
	message_say(vpn, &message);
	while ((word = bgp_evpn_es_words_first(&of->words)))
		word_free(vpn, word);
}
