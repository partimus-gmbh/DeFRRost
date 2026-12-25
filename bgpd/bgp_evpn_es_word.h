// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The words of the EVIs of the Ethernet segments (lib/evpn_es_forward.h): what
 * they are made of, where the made ones are kept, and the one turn that
 * compares.
 *
 * A word is made of the mode of the segment, its active nodes, which of them
 * are active in the EVI, and what these say of it. These inputs are const in
 * their structs: only the setters here write them. A setter compares, and what
 * differs is marked. So nobody can change an input and leave the word that is
 * made of it.
 *
 * A mark on a segment stands with the segment, that of an EVI in the bridge
 * domain by the ESI, that of a received route on its record of copies. None
 * holds a pointer to something that can end before it.
 *
 * The first mark puts the turn at the tail of the queue to zebra, behind the
 * routes that wait there. It makes the marked words again. One that differs
 * from the kept one is told to zebra and kept, and the hosts behind it are
 * asked for their way. Nothing else changes a kept word.
 */

#ifndef _FRR_BGP_EVPN_ES_WORD_H
#define _FRR_BGP_EVPN_ES_WORD_H

#include "lib/evpn_es_forward.h"
#include "lib/typesafe.h"
#include "lib/vxlan.h"
#include "lib/zclient.h"

struct bgp_copy_source;
struct bgp_evpn_es;
struct bgp_evpn_es_evi;
struct bgp_evpn_es_evi_vtep;
struct bgp_evpn_es_vtep;
struct bgp_path_info;
struct evpn_bd;

PREDECL_RBTREE_UNIQ(bgp_evpn_es_words);
PREDECL_DLIST(bgp_evpn_es_words_due);
PREDECL_DLIST(bgp_evpn_es_words_bds);
PREDECL_DLIST(bgp_evpn_es_words_segments);
PREDECL_DLIST(bgp_evpn_es_words_sources);

/* Of one segment in one bridge domain. It ends when it is none and not marked. */
struct bgp_evpn_es_word {
	struct bgp_evpn_es_words_item item;
	esi_t esi;
	/* what zebra has, or will hear when the instance is told again */
	struct evpn_es_word kept;
	/* marked: on the list of the bridge domain */
	struct bgp_evpn_es_words_due_item due;
	/* within the turn: what it is told to be, and that its hosts are to be asked */
	struct evpn_es_word next;
	bool changed;
};

/* The words of a bridge domain. */
struct bgp_evpn_bd_words {
	struct bgp_evpn_es_words_head words;
	struct bgp_evpn_es_words_due_head due;
	/* another tenant: each host is to be asked */
	bool ask_all;
	/* on the list of the turn while one is due or ask_all */
	struct bgp_evpn_es_words_bds_item item;
};

extern void bgp_evpn_es_words_bd_init(struct evpn_bd *vpn);
/* All words of the bridge domain end, zebra is told, and no mark of it is left. */
extern void bgp_evpn_es_words_bd_end(struct evpn_bd *vpn);

/* zebra has a new instance, or one that asks: the kept words are said, those that are due too. */
extern void bgp_evpn_es_words_replay(struct evpn_bd *vpn);

/* The kept word, NULL for none. */
extern const struct evpn_es_word *bgp_evpn_es_word_kept(const struct evpn_bd *vpn,
							const esi_t *esi);
/*
 * What the word of the EVI is made of has changed since, and the turn that makes
 * it again is still to come. Without that the kept word, or that there is none, is
 * what the inputs of now make.
 */
extern bool bgp_evpn_es_word_is_due(const struct bgp_evpn_es_evi *es_evi);
/* Within the turn, for ask_hosts(): the kept word is a new one. */
extern bool bgp_evpn_es_word_is_new(const struct evpn_bd *vpn, const esi_t *esi);

/* The setters. True: it differs. */

extern bool bgp_evpn_es_vtep_active_set(struct bgp_evpn_es_vtep *es_vtep, bool active);
extern bool bgp_evpn_es_evi_vtep_active_set(struct bgp_evpn_es_evi_vtep *evi_vtep, bool active);
/* What the VTEP says in its A-D per EVI route, none without the route. */
extern bool bgp_evpn_es_evi_vtep_said_set(struct bgp_evpn_es_evi_vtep *evi_vtep,
					  const struct evpn_ho_said *said);
/* What this node says of the mode, as long as it is a node of es. True: es has another mode. */
extern bool bgp_evpn_es_own_mode_set(struct bgp_evpn_es *es, bool single_active);
/*
 * The A-D routes the VNI has of the VTEP are those of ead now, single_active is
 * what the one per ES says of the segment: written to the entry and to the counts
 * of the segment. True: the mode of the segment is another one with it.
 */
extern bool bgp_evpn_es_evi_vtep_ead_count(struct bgp_evpn_es_evi_vtep *evi_vtep, uint32_t ead,
					   bool single_active);

/* What ends or moves. */

/* The last A-D route of the EVI went, or its VNI goes. */
extern void bgp_evpn_es_word_evi_ends(struct bgp_evpn_es_evi *es_evi);
extern void bgp_evpn_es_word_segment_ends(struct bgp_evpn_es *es);
/* Each host of it is to be asked: the bridge domain has another tenant, or none, or no words. */
extern void bgp_evpn_es_words_ask_all(struct evpn_bd *vpn);
/* A copy of the received route came, is withdrawn or goes, or its record ends. */
extern void bgp_evpn_es_word_copies_changed(struct bgp_copy_source *record);
extern void bgp_evpn_es_word_copies_end(struct bgp_copy_source *record);

/* What becomes of the words of a message, by how it was sent. */
struct bgp_evpn_es_words_sent {
	/* zebra has them or will read them: they are kept, and their hosts asked */
	bool kept;
	/* the turn sends the next message */
	bool goes_on;
	/* what is left gets another turn. If not, the next connect gives it one. */
	bool again;
};
extern struct bgp_evpn_es_words_sent bgp_evpn_es_words_sent(enum zclient_send_status status);

/* What the turn needs of others. */
struct bgp_evpn_es_words_ops {
	/* put the turn at the tail of the queue to zebra. behind: from within the turn itself */
	void (*queue)(bool behind);
	/* one message to zebra: each word is to be word->next, none ends it */
	enum zclient_send_status (*tell)(struct evpn_bd *vpn,
					 struct bgp_evpn_es_word *const *words, size_t count);
	/* the hosts of vpn on the segments of changed words, or all. How many. */
	size_t (*ask_hosts)(struct evpn_bd *vpn, bool all);
	/* the copies of one received route in the tenants */
	void (*ask_source)(struct bgp_path_info *source);
	/* behind the last question of the turn */
	void (*asked)(void);
	/* no mark is left */
	void (*done)(void);
};

/* Bounds of one message, which has a record for each word. */
#define BGP_EVPN_ES_WORDS_MESSAGE	 100
#define BGP_EVPN_ES_WORDS_MESSAGE_CLOSED 512

/* Bounds of one turn. A bridge domain is not cut. */
#define BGP_EVPN_ES_WORDS_TURN_WORDS 1000
#define BGP_EVPN_ES_WORDS_TURN_HOSTS 10000

extern void bgp_evpn_es_words_ops_set(const struct bgp_evpn_es_words_ops *ops);
extern enum zclient_send_status bgp_evpn_es_words_turn(void);
/* A mark waits: zebra has not heard all words, or a host not its way. */
extern bool bgp_evpn_es_words_wait(void);
/* zebra is there again, behind a message that failed. */
extern void bgp_evpn_es_words_connected(void);

#endif /* _FRR_BGP_EVPN_ES_WORD_H */
