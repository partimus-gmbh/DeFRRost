// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What the nodes of a single-active Ethernet segment say of an EVI, see
 * bgp_evpn_handover.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/darr.h"
#include "lib/evpn_df_word.h"
#include "lib/frrevent.h"
#include "lib/jhash.h"
#include "lib/linklist.h"
#include "lib/memory.h"
#include "lib/monotime.h"
#include "lib/network.h"
#include "lib/typesafe.h"
#include "lib/vty.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_df.h"
#include "bgpd/bgp_evpn_farewell.h"
#include "bgpd/bgp_evpn_handover.h"
#include "bgpd/bgp_evpn_import_pass.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_path_walk.h"
#include "bgpd/bgp_rd.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"

DEFINE_MTYPE_STATIC(BGPD, EVPN_HANDOVER, "BGP EVPN handover record");
DEFINE_MTYPE_STATIC(BGPD, EVPN_HANDOVER_MEMBER, "BGP EVPN handover member");
DEFINE_MTYPE_STATIC(BGPD, EVPN_HANDOVER_WORD, "BGP EVPN handover word of a path");
DEFINE_MTYPE_STATIC(BGPD, EVPN_HANDOVER_PATH, "BGP EVPN handover path");
DEFINE_MTYPE_STATIC(BGPD, EVPN_HANDOVER_SEGMENT, "BGP EVPN handover segment");

PREDECL_DLIST(words_of_member);
PREDECL_DLIST(words_of_path);
PREDECL_SORTLIST_UNIQ(members);
PREDECL_RBTREE_NONUNIQ(records);
PREDECL_DLIST(records_due);
PREDECL_DLIST(segments_due);
PREDECL_HASH(segments);
PREDECL_HASH(paths);

/* A path that says something to at least one record. */
struct handover_path {
	struct paths_item item;
	/* it is in the global table as long as this one is here */
	const struct bgp_path_info *path;
	struct words_of_path_head words;
};

struct bgp_evpn_handover_word {
	struct words_of_member_item of_member;
	struct words_of_path_item of_path;
	struct handover_member *member;
	struct handover_path *path;
	struct evpn_ho_wire wire;
	/* a question or an answer in it does not count, and which octets it had then */
	bool ignored;
	uint32_t octets;
};

/* A node with at least one path, or that had one within EVPN_HO_WAIT_MS. */
struct handover_member {
	struct members_item item;
	struct ipaddr next_hop;
	struct bgp_evpn_handover *record;
	struct words_of_member_head words;
	/* what those that ended said */
	struct evpn_ho_left left;
	/* a path of it came, said something else or ended last, in ms */
	int64_t changed_at;
};

struct bgp_evpn_handover {
	struct records_item item;
	struct bgp_evpn_es_evi *es_evi;
	struct handover_segment *segment;
	/* of the EVI in the election, the key among the records of the segment */
	uint32_t number;
	struct evpn_ho_wire says;
	struct evpn_ho_state state;
	/* the record began then */
	int64_t since;
	/* the first route waits (evpn_ho_first_waits()) */
	bool first_waits;
	/* the count of the last word that zebra was given, 0: none in this life of the EVI there */
	uint32_t told;
	/* the last report, and whether a step had it */
	uint32_t report;
	bool reported;
	/* evpn_ho_holds() for the ES route that is to go out */
	bool holds;
	/* when the next step is due, 0: it is not by time */
	int64_t wake;
	/* asking: it waits for this node */
	bool waits;
	struct ipaddr waits_for;
	/* evpn_ho_asks_long(), counted at the segment */
	bool asks_long;
	/* kept closed, for this node numbers the EVI differently and that elects. Counted too */
	bool differs;
	struct ipaddr differs_from;
	uint32_t other_number;
	/* the route may say something else */
	struct records_due_item due;
	/* within sharing_of(): another EVI with the same route targets */
	struct bgp_evpn_handover *shares_with;
	struct members_head members;
};

/* A segment with at least one record. */
struct handover_segment {
	struct segments_item item;
	struct bgp_evpn_es *es;
	struct records_head records;
	/* all paths are to be asked again, for whom they speak */
	struct segments_due_item due;
	/* two EVIs take the same route targets, and the log knows */
	bool shares;
	/* so many records ask for long, and the log knows of some */
	unsigned int asks_long;
	bool long_logged;
	/* the same for the records that are kept closed by a number */
	unsigned int differ;
	bool differ_logged;
};

static int member_cmp(const struct handover_member *a, const struct handover_member *b)
{
	return ipaddr_cmp(&a->next_hop, &b->next_hop);
}

static int record_cmp(const struct bgp_evpn_handover *a, const struct bgp_evpn_handover *b)
{
	return numcmp(a->number, b->number);
}

static uint32_t pointer_hash(const void *pointer)
{
	return jhash(&pointer, sizeof(pointer), 0x9f3a11c7);
}

static int segment_cmp(const struct handover_segment *a, const struct handover_segment *b)
{
	return numcmp((uintptr_t)a->es, (uintptr_t)b->es);
}

static uint32_t segment_hash(const struct handover_segment *segment)
{
	return pointer_hash(segment->es);
}

static int path_cmp(const struct handover_path *a, const struct handover_path *b)
{
	return numcmp((uintptr_t)a->path, (uintptr_t)b->path);
}

static uint32_t path_hash(const struct handover_path *path)
{
	return pointer_hash(path->path);
}

DECLARE_DLIST(words_of_member, struct bgp_evpn_handover_word, of_member);
DECLARE_DLIST(words_of_path, struct bgp_evpn_handover_word, of_path);
DECLARE_SORTLIST_UNIQ(members, struct handover_member, item, member_cmp);
DECLARE_RBTREE_NONUNIQ(records, struct bgp_evpn_handover, item, record_cmp);
DECLARE_DLIST(records_due, struct bgp_evpn_handover, due);
DECLARE_DLIST(segments_due, struct handover_segment, due);
DECLARE_HASH(segments, struct handover_segment, item, segment_cmp, segment_hash);
DECLARE_HASH(paths, struct handover_path, item, path_cmp, path_hash);

static struct segments_head segments = INIT_HASH(segments);
static struct paths_head paths = INIT_HASH(paths);

/* What the next event does. */
static struct records_due_head to_say = INIT_DLIST(to_say);
static struct segments_due_head to_ask = INIT_DLIST(to_ask);
static struct event *t_say;
static struct event *t_ask;

static int64_t now_ms(void)
{
	return monotime_ns() / 1000000;
}

static struct handover_segment *segment_of(const struct bgp_evpn_es *es)
{
	const struct handover_segment key = { .es = (struct bgp_evpn_es *)es };

	return segments_find(&segments, &key);
}

/* ------------------------------------------------------------------ */
/* the paths of the others                                            */
/* ------------------------------------------------------------------ */

static struct handover_path *path_of(const struct bgp_path_info *path)
{
	const struct handover_path key = { .path = path };

	return paths_find(&paths, &key);
}

const struct bgp_evpn_handover_word *
bgp_evpn_handover_of_path(const struct bgp_path_info *path,
			  const struct bgp_evpn_handover_word *after)
{
	const struct handover_path *of;

	if (after)
		return words_of_path_const_next(&after->path->words, after);
	of = path_of(path);
	return of ? words_of_path_const_first(&of->words) : NULL;
}

struct bgp_evpn_handover *bgp_evpn_handover_word_record(const struct bgp_evpn_handover_word *word)
{
	return word->member->record;
}

const struct ipaddr *bgp_evpn_handover_word_next_hop(const struct bgp_evpn_handover_word *word)
{
	return &word->member->next_hop;
}

static struct bgp_evpn_handover_word *word_find(const struct bgp_evpn_handover *record,
						const struct bgp_path_info *path,
						const struct ipaddr *next_hop)
{
	struct handover_path *of = path_of(path);
	struct bgp_evpn_handover_word *word;

	if (!of)
		return NULL;
	frr_each (words_of_path, &of->words, word)
		if (word->member->record == record &&
		    !ipaddr_cmp(&word->member->next_hop, next_hop))
			return word;
	return NULL;
}

static void member_end(struct handover_member *member)
{
	members_del(&member->record->members, member);
	words_of_member_fini(&member->words);
	XFREE(MTYPE_EVPN_HANDOVER_MEMBER, member);
}

/*
 * The one place that takes a word away: from its member and its path. The path ends with its
 * last one, the member stays for its time: it can be open for as long as it takes to close.
 */
static void word_end(struct bgp_evpn_handover_word *word)
{
	struct handover_member *member = word->member;
	struct handover_path *path = word->path;

	words_of_member_del(&member->words, word);
	words_of_path_del(&path->words, word);
	XFREE(MTYPE_EVPN_HANDOVER_WORD, word);

	member->changed_at = now_ms();
	if (!words_of_path_count(&path->words)) {
		paths_del(&paths, path);
		words_of_path_fini(&path->words);
		XFREE(MTYPE_EVPN_HANDOVER_PATH, path);
	}
}

static struct handover_member *member_get(struct bgp_evpn_handover *record,
					  const struct ipaddr *next_hop)
{
	const struct handover_member key = { .next_hop = *next_hop };
	struct handover_member *member = members_find(&record->members, &key);

	if (member)
		return member;
	member = XCALLOC(MTYPE_EVPN_HANDOVER_MEMBER, sizeof(*member));
	member->next_hop = *next_hop;
	member->record = record;
	words_of_member_init(&member->words);
	members_add(&record->members, member);
	return member;
}

static struct handover_path *path_get(const struct bgp_path_info *path)
{
	struct handover_path *of = path_of(path);

	if (of)
		return of;
	of = XCALLOC(MTYPE_EVPN_HANDOVER_PATH, sizeof(*of));
	of->path = path;
	words_of_path_init(&of->words);
	paths_add(&paths, of);
	return of;
}

static struct evpn_ho_wire wire_of(const struct attr *attr, bool *ignored)
{
	const struct ecommunity *ecom = bgp_attr_get_ecommunity(attr);

	return evpn_ho_wire_decode(ecom ? ecom->val : NULL,
				   ecom ? ecom->size * ECOMMUNITY_SIZE : 0, ignored);
}

/* What tells the questions and answers of one route from those of another. */
static uint32_t octets_hash(const struct attr *attr)
{
	const struct ecommunity *ecom = bgp_attr_get_ecommunity(attr);
	uint32_t hash = 0;

	for (uint32_t i = 0; ecom && i < ecom->size; i++) {
		const uint8_t *value = ecom->val + i * ECOMMUNITY_SIZE;

		if (value[0] == EVPN_HO_COMMUNITY_TYPE)
			hash = jhash(value, ECOMMUNITY_SIZE, hash);
	}
	return hash;
}

static bool wire_same(const struct evpn_ho_wire *a, const struct evpn_ho_wire *b)
{
	return a->said.l2 == b->said.l2 && a->said.p == b->said.p && a->said.b == b->said.b &&
	       a->mark == b->mark && a->question == b->question && a->answer == b->answer &&
	       a->bye == b->bye;
}

static struct evpn_ho_path path_said(const struct evpn_ho_wire *wire)
{
	return (struct evpn_ho_path){
		.mark = wire->mark,
		.p = wire->said.p,
		.question = wire->question,
		.answer = wire->answer,
		.bye = wire->bye,
	};
}

/* What each path of the member says, to be freed. count: how many they are */
static struct evpn_ho_path *paths_said(const struct handover_member *member, unsigned int *count)
{
	const struct bgp_evpn_handover_word *word;
	struct evpn_ho_path *said;

	*count = 0;
	said = XCALLOC(MTYPE_TMP, MAX(words_of_member_count(&member->words), 1U) * sizeof(*said));
	frr_each (words_of_member_const, &member->words, word)
		said[(*count)++] = path_said(&word->wire);
	return said;
}

/* In front of a word of the member that comes, says something else, or ends: now is NULL. */
static void member_leaves_behind(struct handover_member *member,
				 const struct bgp_evpn_handover_word *word,
				 const struct evpn_ho_wire *now)
{
	const struct evpn_ho_path says = now ? path_said(now) : (struct evpn_ho_path){};
	const struct bgp_evpn_handover_word *other;
	struct evpn_ho_path *said;
	unsigned int count, at = 0;

	said = paths_said(member, &count);
	frr_each (words_of_member_const, &member->words, other) {
		if (other == word)
			break;
		at++;
	}
	evpn_ho_leaves_behind(&member->left, said, count, at, now ? &says : NULL,
			      member->record->number);
	XFREE(MTYPE_TMP, said);
}

void bgp_evpn_handover_write(struct bgp_evpn_handover *record, struct bgp_path_info *path,
			     const struct ipaddr *next_hop)
{
	struct bgp_evpn_handover_word *word = word_find(record, path, next_hop);
	const uint32_t octets = octets_hash(path->attr);
	const bool is_new = !word;
	struct handover_member *member;
	struct evpn_ho_wire wire;
	bool ignored;

	wire = wire_of(path->attr, &ignored);
	member = member_get(record, next_hop);
	if (is_new || !wire_same(&wire, &word->wire))
		member_leaves_behind(member, word, &wire);
	if (is_new) {
		word = XCALLOC(MTYPE_EVPN_HANDOVER_WORD, sizeof(*word));
		word->member = member;
		word->path = path_get(path);
		words_of_member_add_tail(&word->member->words, word);
		words_of_path_add_tail(&word->path->words, word);
	}
	if (ignored && (is_new || octets != word->octets))
		record->es_evi->es->handover_ignored++;
	if (is_new || !wire_same(&wire, &word->wire)) {
		word->member->changed_at = now_ms();
		bgp_evpn_df_evi_ask(record->es_evi);
	}
	word->wire = wire;
	word->ignored = ignored;
	word->octets = octets;
}

void bgp_evpn_handover_end(struct bgp_evpn_handover *record, const struct bgp_path_info *path,
			   const struct ipaddr *next_hop)
{
	struct bgp_evpn_handover_word *word = word_find(record, path, next_hop);

	if (!word)
		return;
	member_leaves_behind(word->member, word, NULL);
	word_end(word);
	bgp_evpn_df_evi_ask(record->es_evi);
}

/* The first record of the segment with this number, or NULL. */
static struct bgp_evpn_handover *record_numbered(struct handover_segment *segment, uint32_t number)
{
	const struct bgp_evpn_handover key = { .number = number };
	struct bgp_evpn_handover *record = records_find_gteq(&segment->records, &key);

	return record && record->number == number ? record : NULL;
}

/* The EVI takes the path by one of its route targets. */
static bool record_takes(struct bgp *bgp, const struct bgp_evpn_handover *record,
			 const struct ecommunity *ecom)
{
	struct list *evis[EVPN_RT_WAYS];

	for (uint32_t i = 0; i < ecom->size; i++) {
		evpn_evis_of_rt(bgp, ecom, i, evis);
		for (size_t way = 0; way < array_size(evis); way++)
			if (evis[way] && listnode_lookup(evis[way], record->es_evi->vpn->evi))
				return true;
	}
	return false;
}

/* The record of an EVI at es, NULL: it has none. */
static struct bgp_evpn_handover *record_of(struct bgp_evpn_es *es, struct evpn_evi *evi)
{
	const struct bgp_evpn_es_evi *es_evi = bgp_evpn_es_evi_find(es, evi->bd);

	return es_evi ? es_evi->handover : NULL;
}

/* The segment with a record that a route with the key evp in bgp can speak for, or NULL. */
static struct handover_segment *segment_of_route(const struct bgp *bgp,
						 const struct prefix_evpn *evp)
{
	const struct bgp_evpn_es *es;

	if (evp->prefix.route_type != BGP_EVPN_AD_ROUTE ||
	    evp->prefix.ead_addr.eth_tag != BGP_EVPN_AD_EVI_ETH_TAG || !segments_count(&segments))
		return NULL;
	es = bgp_evpn_es_find(&evp->prefix.ead_addr.esi);
	return es && bgp_evpn_local_es_bgp(es) == bgp ? segment_of(es) : NULL;
}

/*
 * What the answer stands on beside the path: the records of the segment and their numbers, the
 * import route targets of its EVIs, and the address of this node. Whoever sets one of them has
 * the paths asked again (segment_ask_again()): no route comes for it. What is read here in
 * addition needs the same.
 */
void bgp_evpn_handover_wants(struct bgp *bgp, const struct prefix_evpn *evp,
			     const struct bgp_path_info *path,
			     void (*want)(void *arg, struct bgp_evpn_handover *record,
					  const struct ipaddr *next_hop),
			     void *arg)
{
	const struct ecommunity *ecom = bgp_attr_get_ecommunity(path->attr);
	struct bgp_evpn_handover *record;
	struct handover_segment *segment = segment_of_route(bgp, evp);
	struct list *evis[EVPN_RT_WAYS];
	struct ipaddr next_hop;
	struct prefix_evpn key;
	struct evpn_ho_wire wire;
	struct listnode *node;
	struct evpn_evi *evi;
	bool ignored, named = false;

	if (!segment || !ecom)
		return;
	next_hop = evpn_type1_prefix_vni_ip_copy(&key, evp, path->attr)->prefix.ead_addr.ip;
	/* another node does not speak for this one */
	if (IS_IPADDR_NONE(&next_hop) || !ipaddr_cmp(&next_hop, &segment->es->originator_ip))
		return;

	wire = wire_of(path->attr, &ignored);
	record = wire.mark ? record_numbered(segment, evpn_ho_names(wire.question)) : NULL;
	for (; record && record->number == evpn_ho_names(wire.question);
	     record = records_next(&segment->records, record)) {
		if (!record_takes(bgp, record, ecom))
			continue;
		want(arg, record, &next_hop);
		named = true;
	}
	if (named)
		return;
	for (uint32_t i = 0; i < ecom->size; i++) {
		evpn_evis_of_rt(bgp, ecom, i, evis);
		for (size_t way = 0; way < array_size(evis); way++)
			for (ALL_LIST_ELEMENTS_RO(evis[way], node, evi)) {
				record = record_of(segment->es, evi);
				if (record)
					want(arg, record, &next_hop);
			}
	}
}

/* ------------------------------------------------------------------ */
/* two EVIs with the same route targets                               */
/* ------------------------------------------------------------------ */

/* record and the first other EVI of the segment that imports by an entry of evis know each other. */
static void shares_by(struct bgp_evpn_handover *record, struct list *evis)
{
	struct bgp_evpn_handover *other;
	struct listnode *node;
	struct evpn_evi *evi;

	for (ALL_LIST_ELEMENTS_RO(evis, node, evi)) {
		other = record_of(record->es_evi->es, evi);
		if (!other || other == record)
			continue;
		if (!record->shares_with)
			record->shares_with = other;
		if (!other->shares_with)
			other->shares_with = record;
		return;
	}
}

/*
 * By each import route target of the EVI. A full one is met by those that import by its
 * local administrator alone, but not the other way round. So both sides are told: of those
 * in one list each finds another by itself.
 */
static void shares_look(struct bgp_evpn_handover *record)
{
	struct bgp *bgp = bgp_evpn_local_es_bgp(record->es_evi->es);
	const struct evpn_evi *evi = record->es_evi->vpn->evi;
	const struct bgp_evpn_effective_wildcard_rt *wildcard;
	const struct bgp_evpn_l2vni_wildcard_irt_node *node;
	const struct bgp_evpn_effective_fq_rt *rt;
	struct list *evis[EVPN_RT_WAYS];

	frr_each (bgp_evpn_effective_fq_rt_slu_const, &evi->effective_fq_import_rts, rt) {
		const struct ecommunity one = { .size = 1,
						.unit_size = ECOMMUNITY_SIZE,
						.val = (uint8_t *)rt->ecom_val.val };

		evpn_evis_of_rt(bgp, &one, 0, evis);
		for (size_t way = 0; way < array_size(evis); way++)
			shares_by(record, evis[way]);
	}
	frr_each (bgp_evpn_effective_wildcard_rt_slu_const, &evi->effective_wildcard_import_rts,
		  wildcard) {
		const struct bgp_evpn_l2vni_wildcard_irt_node key = {
			.local_admin_nbo = wildcard->local_admin_nbo,
		};

		node = bgp_evpn_l2vni_wildcard_irt_const_find(&bgp->evpn_attachment
								       ->l2vni_wildcard_irt_nodes,
							      &key);
		if (node)
			shares_by(record, node->evis);
	}
}

/* The first two, and how many share with some other one. */
struct sharing {
	const struct bgp_evpn_handover *first;
	const struct bgp_evpn_handover *second;
	unsigned int count;
};

static struct sharing sharing_of(struct handover_segment *segment)
{
	struct bgp_evpn_handover *record;
	struct sharing sharing = {};

	frr_each (records, &segment->records, record)
		record->shares_with = NULL;
	frr_each (records, &segment->records, record)
		shares_look(record);
	frr_each (records, &segment->records, record) {
		if (!record->shares_with)
			continue;
		if (!sharing.count++) {
			sharing.first = record;
			sharing.second = record->shares_with;
		}
	}
	return sharing;
}

static void sharing_look(struct handover_segment *segment)
{
	const struct sharing sharing = sharing_of(segment);
	const bool shared = segment->shares;

	segment->shares = sharing.count;
	if (segment->shares && !shared)
		zlog_warn("ES %s: VNI %u and VNI %u of this segment take the same route targets",
			  segment->es->esi_str, sharing.first->es_evi->vpn->vni,
			  sharing.second->es_evi->vpn->vni);
}

/* ------------------------------------------------------------------ */
/* the paths that are there already                                   */
/* ------------------------------------------------------------------ */

/* One look for the key of the routes in the table of each RD, whatever number of EVIs asks. */
static void segment_ask(struct handover_segment *segment)
{
	struct bgp *bgp = bgp_evpn_local_es_bgp(segment->es);
	struct bgp_table *rib = bgp->rib[AFI_L2VPN][SAFI_EVPN];
	struct bgp_path_info *path;
	struct bgp_path_walk walk;
	struct bgp_table *table;
	struct ipaddr no_ip = {};
	struct prefix_evpn key;
	struct bgp_rd_iter rds;
	struct bgp_dest *dest;

	/* the key has no next hop in it (bgp_evpn_type1_route_process()) */
	ipaddr_set_v4(&no_ip, (struct in_addr){ .s_addr = INADDR_ANY });
	build_evpn_type1_prefix(&key, BGP_EVPN_AD_EVI_ETH_TAG, &segment->es->esi, no_ip);
	for (table = rib ? bgp_rd_first(&rds, rib) : NULL; table; table = bgp_rd_next(&rds)) {
		dest = bgp_node_lookup(table, (const struct prefix *)&key);
		if (!dest)
			continue;
		bgp_path_walk_start(&walk, dest);
		while ((path = bgp_path_walk_next(&walk)))
			bgp_evpn_import_pass(path, EVPN_IMPORT_UPDATE, evpn_import_members);
		bgp_dest_unlock_node(dest);
	}
	sharing_look(segment);
}

static void ask_now(void)
{
	struct handover_segment *segment;

	event_cancel(&t_ask);
	while ((segment = segments_due_pop(&to_ask)))
		segment_ask(segment);
}

static void ask_event(struct event *event)
{
	ask_now();
}

static void segment_ask_again(struct handover_segment *segment)
{
	if (!segments_due_anywhere(segment))
		segments_due_add_tail(&to_ask, segment);
	if (!bm->terminating)
		event_add_event(bm->master, ask_event, NULL, 0, &t_ask);
}

void bgp_evpn_handover_address_changed(const struct bgp_evpn_es *es)
{
	struct handover_segment *segment = segment_of(es);
	struct bgp_evpn_handover *record;

	if (!segment)
		return;
	segment_ask_again(segment);
	frr_each (records, &segment->records, record)
		bgp_evpn_df_evi_waits_anew(record->es_evi);
}

void bgp_evpn_handover_targets_changed(struct evpn_bd *bd)
{
	struct bgp_evpn_es_evi *es_evi;

	RB_FOREACH (es_evi, bgp_es_evi_rb_head, &bd->es_evi_rb_tree)
		if (es_evi->handover) {
			segment_ask_again(es_evi->handover->segment);
			/* one that went a moment ago can be one that was never read */
			bgp_evpn_df_evi_waits_anew(es_evi);
		}
}

void bgp_evpn_handover_fill(void)
{
	ask_now();
}

/* ------------------------------------------------------------------ */
/* what this node says                                                */
/* ------------------------------------------------------------------ */

static void say_event(struct event *event)
{
	struct bgp_evpn_handover *record;

	while ((record = records_due_pop(&to_say))) {
		bgp_evpn_es_evi_say(record->es_evi);
		if (records_due_count(&to_say) && event_should_yield(event)) {
			event_add_event(bm->master, say_event, NULL, 0, &t_say);
			return;
		}
	}
}

static void record_say(struct bgp_evpn_handover *record)
{
	if (!records_due_anywhere(record))
		records_due_add_tail(&to_say, record);
	if (!bm->terminating)
		event_add_event(bm->master, say_event, NULL, 0, &t_say);
}

size_t bgp_evpn_handover_said(const struct bgp_evpn_es_evi *es_evi,
			      uint8_t out[EVPN_HO_WIRE_OCTETS])
{
	const struct bgp_evpn_handover *record = es_evi->handover;

	if (!record || !es_evi->es->out.single_active)
		return 0;
	return evpn_ho_wire_encode(&record->says, out);
}

/* ------------------------------------------------------------------ */
/* the steps (lib/evpn_handover.h)                                    */
/* ------------------------------------------------------------------ */

/* What the member says by all its paths. */
static struct evpn_ho_member member_word(const struct handover_member *member)
{
	const struct bgp_evpn_handover *record = member->record;
	struct evpn_ho_member heard = {};
	struct evpn_ho_path *said;
	unsigned int count;

	said = paths_said(member, &count);
	evpn_ho_hear(&heard, said, count, &member->left, record->number, record->state.question);
	XFREE(MTYPE_TMP, said);
	return heard;
}

bool bgp_evpn_handover_has_left(const struct bgp_evpn_es_evi *es_evi, const struct ipaddr *next_hop)
{
	const struct handover_member key = { .next_hop = *next_hop }, *member;
	const struct bgp_evpn_handover_word *word;
	bool any;

	member = es_evi->handover ? members_const_find(&es_evi->handover->members, &key) : NULL;
	if (!member)
		return false;
	/* each look at an EVI asks for each member, and hardly ever is a goodbye there */
	any = member->left.bye;
	frr_each (words_of_member_const, &member->words, word)
		any |= word->wire.bye;
	return any && member_word(member).bye;
}

static const char *where_text(enum evpn_ho_where where)
{
	switch (where) {
	case EVPN_HO_CLOSING:
		return "closing";
	case EVPN_HO_CLOSED:
		return "closed";
	case EVPN_HO_ASKING:
		return "asking";
	case EVPN_HO_OPEN:
		return "open";
	}
	return "?";
}

/* It is at the segment under another number, and a path that names either speaks for others now. */
static void record_renumber(struct bgp_evpn_handover *record, uint32_t v)
{
	struct handover_member *member;

	if (record->number == v)
		return;
	/* a goodbye that ended named the number of before */
	frr_each (members, &record->members, member)
		member->left.bye = false;
	records_del(&record->segment->records, record);
	record->number = v;
	records_add(&record->segment->records, record);
	evpn_ho_renumber(&record->state, v);
	segment_ask_again(record->segment);
}

/*
 * What the members say, a darr. A node that is elected and has said nothing of the EVI is one
 * more of them, winner has its place.
 */
static struct evpn_ho_member *members_heard(struct bgp_evpn_handover *record,
					    const struct bgp_evpn_handover_look *look, int *winner)
{
	const struct ipaddr *self = &record->es_evi->es->originator_ip;
	struct evpn_ho_member *heard = NULL;
	struct handover_member *member;

	*winner = look->self ? EVPN_HO_SELF : EVPN_HO_NOBODY;
	frr_each_safe (members, &record->members, member) {
		struct evpn_ho_member one;

		if (!words_of_member_count(&member->words) &&
		    look->now >= member->changed_at + EVPN_HO_WAIT_MS) {
			member_end(member);
			continue;
		}
		one = member_word(member);
		one.heard = true;
		one.changed_at = member->changed_at;
		one.lower = ipaddr_cmp(&member->next_hop, self) < 0;
		if (look->other && !ipaddr_cmp(&member->next_hop, look->other))
			*winner = darr_len(heard);
		darr_push(heard, one);
	}
	if (look->other && *winner == EVPN_HO_NOBODY) {
		*winner = darr_len(heard);
		darr_push(heard, (struct evpn_ho_member){});
	}
	return heard;
}

/* The member with the place that members_heard() gave it. */
static const struct handover_member *member_at(const struct bgp_evpn_handover *record, int place)
{
	const struct handover_member *member;

	frr_each (members_const, &record->members, member)
		if (!place--)
			return member;
	return NULL;
}

static int64_t sooner(int64_t wake, int64_t other)
{
	return !wake || (other && other < wake) ? other : wake;
}

/* When the next step is due by time: out is of this one. */
static int64_t record_wake(const struct bgp_evpn_handover *record,
			   const struct bgp_evpn_handover_look *look, const struct evpn_ho_out *out)
{
	/* while this node waits for the others the end of that asks for the step */
	int64_t wake = look->waited ? out->wake : 0;

	if (record->first_waits)
		wake = sooner(wake, record->since + EVPN_HO_WAIT_MS);
	if (record->state.where == EVPN_HO_ASKING && !record->asks_long)
		wake = sooner(wake, record->state.asked_at + EVPN_HO_LONG_MS);
	return wake;
}

/* The question that asks nothing and names the EVI. */
static uint64_t question_or_none(const struct bgp_evpn_handover *record, uint64_t question)
{
	return evpn_ho_asks(question) ? question : evpn_ho_number(record->number, 0);
}

static struct evpn_ho_wire goodbye(const struct bgp_evpn_handover *record)
{
	return (struct evpn_ho_wire){
		.said = { .l2 = EVPN_HO_L2_ONE },
		.mark = true,
		.question = question_or_none(record, record->state.last),
		.bye = true,
	};
}

uint64_t bgp_evpn_handover_goodbye(struct bgp_evpn_es_evi *es_evi)
{
	struct bgp_evpn_handover *record = es_evi->handover;

	record->says = goodbye(record);
	return record->state.last;
}

/* The route by what the step left. */
static void record_says(struct bgp_evpn_handover *record,
			const struct bgp_evpn_handover_look *look, const struct evpn_ho_out *out)
{
	const bool waited = record->first_waits;
	struct evpn_ho_wire says = {
		.said = {
			.l2 = EVPN_HO_L2_ONE,
			.p = out->p,
			/* with "closed", so that one route says both */
			.b = look->backup && look->may && out->differs == EVPN_HO_NOBODY &&
			     !out->p,
		},
		.mark = true,
		.question = question_or_none(record, out->question),
		.answer = out->answer,
	};

	if (bgp_evpn_farewell_is_out(record->es_evi))
		says = goodbye(record);

	record->first_waits = waited &&
			      evpn_ho_first_waits(&record->state, record->since, look->now);
	if (!wire_same(&says, &record->says) || waited != record->first_waits)
		record_say(record);
	record->says = says;
	/* the election knows this node by its route */
	if (waited != record->first_waits)
		bgp_evpn_df_evi_ask(record->es_evi);
}

void bgp_evpn_handover_step(struct bgp_evpn_es_evi *es_evi,
			    const struct bgp_evpn_handover_look *look)
{
	struct bgp_evpn_handover *record = es_evi->handover;
	const struct handover_member *member;
	struct evpn_ho_member *heard;
	struct evpn_ho_facts facts;
	struct evpn_ho_out out;
	enum evpn_ho_where was;
	uint64_t last;

	if (!record)
		return;
	record_renumber(record, look->number);
	was = record->state.where;
	last = record->state.last ? record->state.last
				  : evpn_ho_number(record->number, frr_weak_random());
	facts = (struct evpn_ho_facts){
		.now = look->now,
		.own_since = look->waited ? look->now - EVPN_HO_WAIT_MS : look->now,
		.may = look->may,
		.by_number = look->by_number,
		/* zebra has the EVI in another life, and no word for that */
		.forgot = record->told && es_evi->df.told == EVPN_DF_WORD_NONE,
		.reported = record->reported,
		.report = record->report,
		.fresh = evpn_ho_next(last, frr_weak_random()),
	};
	heard = members_heard(record, look, &facts.winner);
	facts.members = heard;
	facts.count = darr_len(heard);
	if (facts.forgot)
		record->told = 0;
	record->reported = false;
	evpn_ho_step(&record->state, &facts, &out);

	member = member_at(record, out.differs);
	record->segment->differ -= record->differs;
	record->differs = member;
	record->segment->differ += record->differs;
	if (record->differs) {
		record->differs_from = member->next_hop;
		record->other_number = heard[out.differs].other;
	}
	record->holds = look->changes && facts.winner >= 0 &&
			evpn_ho_holds(&record->state, facts.winner, heard[facts.winner].mark);
	darr_free(heard);

	member = member_at(record, out.waits_for);
	record->waits = record->state.where == EVPN_HO_ASKING && member;
	if (record->waits)
		record->waits_for = member->next_hop;
	record->segment->asks_long -= record->asks_long;
	record->asks_long = evpn_ho_asks_long(&record->state, look->now);
	record->segment->asks_long += record->asks_long;
	record_says(record, look, &out);
	/* it is given up and closed by now, or is not given up any more, or is back behind that */
	if (bgp_evpn_farewell_due(es_evi, evpn_ho_is_closed(&record->state)) ||
	    bgp_evpn_es_evi_misses(es_evi))
		record_say(record);
	record->wake = record_wake(record, look, &out);

	if (out.gives_way)
		zlog_notice("ES %s VNI %u: closed, for another node was open already and this one was too",
			    es_evi->es->esi_str, es_evi->vpn->vni);
	if (BGP_DEBUG(evpn_mh, EVPN_MH_ES) && record->state.where != was)
		zlog_debug("ES %s VNI %u: %s, was %s, word %u", es_evi->es->esi_str,
			   es_evi->vpn->vni, where_text(record->state.where), where_text(was),
			   record->state.word);
}

bool bgp_evpn_handover_first_waits(const struct bgp_evpn_es_evi *es_evi)
{
	return es_evi->handover && es_evi->handover->first_waits;
}

enum evpn_df_word bgp_evpn_handover_word(const struct bgp_evpn_es_evi *es_evi, uint32_t *count)
{
	const struct bgp_evpn_handover *record = es_evi->handover;

	*count = record ? record->state.word : 0;
	return record && record->state.where == EVPN_HO_OPEN ? EVPN_DF_WORD_OPEN : EVPN_DF_WORD_NOT;
}

bool bgp_evpn_handover_unsaid(const struct bgp_evpn_es_evi *es_evi)
{
	const struct bgp_evpn_handover *record = es_evi->handover;

	return record ? record->told != record->state.word : es_evi->df.told != EVPN_DF_WORD_NOT;
}

void bgp_evpn_handover_told(struct bgp_evpn_es_evi *es_evi, uint32_t count)
{
	if (es_evi->handover)
		es_evi->handover->told = count;
}

bool bgp_evpn_handover_closed(struct bgp_evpn_es_evi *es_evi, uint32_t count)
{
	struct bgp_evpn_handover *record = es_evi->handover;

	/* an older one says nothing of the word of now */
	if (!record || count != record->state.word)
		return false;
	record->report = count;
	record->reported = true;
	bgp_evpn_df_evi_ask(es_evi);
	return true;
}

bool bgp_evpn_handover_is_closed(const struct bgp_evpn_es_evi *es_evi)
{
	return es_evi->handover && evpn_ho_is_closed(&es_evi->handover->state);
}

bool bgp_evpn_handover_awaits_report(const struct bgp_evpn_es_evi *es_evi)
{
	const struct bgp_evpn_handover *record = es_evi->handover;

	return record && (record->state.where == EVPN_HO_CLOSING || record->state.due);
}

bool bgp_evpn_handover_holds(const struct bgp_evpn_es_evi *es_evi)
{
	return es_evi->handover && es_evi->handover->holds;
}

unsigned int bgp_evpn_handover_rest(const struct bgp_evpn_es_evi *es_evi, int64_t now)
{
	const struct bgp_evpn_handover *record = es_evi->handover;

	return record && record->wake ? MAX(record->wake - now, 1) : 0;
}

bool bgp_evpn_handover_due(const struct bgp_evpn_es_evi *es_evi, int64_t now)
{
	const struct bgp_evpn_handover *record = es_evi->handover;

	return record && record->wake && now >= record->wake;
}

/* Why the record waits for the member, to buf. */
static const char *waits_text(const struct bgp_evpn_handover *record, char *buf, size_t len)
{
	const struct handover_member key = { .next_hop = record->waits_for };
	const struct handover_member *member = members_const_find(&record->members, &key);
	struct evpn_ho_facts facts = { .now = now_ms(), .count = 1 };
	struct evpn_ho_member heard;
	const char *text;
	int64_t due;

	if (!member)
		return "it went";
	heard = member_word(member);
	heard.heard = true;
	heard.changed_at = member->changed_at;
	facts.members = &heard;
	evpn_ho_clear(&record->state, &facts, 0, &due);
	if (!heard.here)
		text = "it went";
	else if (heard.p)
		text = "it says it is open";
	else if (heard.question)
		text = "it asks too";
	else if (heard.mark)
		text = "it says it is closed and does not answer";
	else
		text = heard.differs ? "it has another number for the EVI"
				     : "it says nothing of a handover";
	if (due)
		snprintfrr(buf, len, "%s, %" PRId64 " ms left", text, due - facts.now);
	else
		snprintfrr(buf, len, "%s, no limit", text);
	return buf;
}

/* Whether no record of the segment asks for long any more, and the log is told of that once. */
static void long_ends(struct handover_segment *segment)
{
	if (segment->asks_long || !segment->long_logged)
		return;
	segment->long_logged = false;
	zlog_notice("ES %s: no VNI waits for another node any more", segment->es->esi_str);
}

/* The same for the records that are kept closed by a number. */
static void differ_ends(struct handover_segment *segment)
{
	if (segment->differ || !segment->differ_logged)
		return;
	segment->differ_logged = false;
	zlog_notice("ES %s: no VNI is kept closed for its number at another node any more",
		    segment->es->esi_str);
}

static void differ_look(struct handover_segment *segment)
{
	const struct bgp_evpn_handover *record;

	differ_ends(segment);
	if (!segment->differ || segment->differ_logged)
		return;
	segment->differ_logged = true;
	frr_each (records_const, &segment->records, record)
		if (record->differs)
			break;
	if (record)
		zlog_warn("ES %s: %u VNIs are kept closed, the number of an EVI elects and another node has a different one: %u for VNI %u here, %u at %pIA",
			  segment->es->esi_str, segment->differ, record->number,
			  record->es_evi->vpn->vni, record->other_number, &record->differs_from);
}

void bgp_evpn_handover_stepped(const struct bgp_evpn_es *es)
{
	struct handover_segment *segment = segment_of(es);
	const struct bgp_evpn_handover *record;
	char why[96];

	if (!segment)
		return;
	differ_look(segment);
	long_ends(segment);
	if (!segment->asks_long || segment->long_logged)
		return;
	segment->long_logged = true;
	frr_each (records_const, &segment->records, record)
		if (record->asks_long && record->waits)
			break;
	if (record)
		zlog_warn("ES %s: %u VNIs wait to be opened here for more than %u s, VNI %u for %pIA: %s",
			  es->esi_str, segment->asks_long, EVPN_HO_LONG_MS / 1000,
			  record->es_evi->vpn->vni, &record->waits_for,
			  waits_text(record, why, sizeof(why)));
}

static struct handover_segment *segment_get(struct bgp_evpn_es *es)
{
	struct handover_segment *segment = segment_of(es);

	if (segment)
		return segment;
	segment = XCALLOC(MTYPE_EVPN_HANDOVER_SEGMENT, sizeof(*segment));
	segment->es = es;
	records_init(&segment->records);
	segments_add(&segments, segment);
	return segment;
}

static void record_begin(struct bgp_evpn_es_evi *es_evi)
{
	struct bgp_evpn_handover *record = XCALLOC(MTYPE_EVPN_HANDOVER, sizeof(*record));
	uint64_t last;

	record->es_evi = es_evi;
	record->segment = segment_get(es_evi->es);
	members_init(&record->members);
	record->since = now_ms();
	evpn_ho_start(&record->state, record->since);
	record->first_waits = true;
	record->number = bgp_evpn_df_evi_number(es_evi);
	/* it is back while its goodbye is out: the counts go on */
	last = bgp_evpn_farewell_last(es_evi);
	if (evpn_ho_asks(last))
		record->state.last = evpn_ho_number(record->number, last);
	/* a question that asks nothing: the mark, with the name of the EVI */
	record->says = (struct evpn_ho_wire){
		.said = { .l2 = EVPN_HO_L2_ONE, .p = true },
		.mark = true,
		.question = evpn_ho_number(record->number, 0),
	};
	records_add(&record->segment->records, record);
	es_evi->handover = record;
	segment_ask_again(record->segment);
	bgp_evpn_df_evi_waits_anew(es_evi);
}

static void record_end(struct bgp_evpn_handover *record)
{
	struct handover_segment *segment = record->segment;
	struct handover_member *member;
	size_t words;

	while ((member = members_first(&record->members))) {
		for (words = words_of_member_count(&member->words); words; words--)
			word_end(words_of_member_first(&member->words));
		member_end(member);
	}
	segment->asks_long -= record->asks_long;
	long_ends(segment);
	segment->differ -= record->differs;
	differ_ends(segment);
	members_fini(&record->members);
	if (records_due_anywhere(record))
		records_due_del(&to_say, record);
	records_del(&segment->records, record);
	record->es_evi->handover = NULL;
	XFREE(MTYPE_EVPN_HANDOVER, record);
	if (!records_due_count(&to_say))
		event_cancel(&t_say);

	if (records_count(&segment->records)) {
		/* a path that names the EVI that went can speak for another one now */
		segment_ask_again(segment);
		return;
	}
	if (segments_due_anywhere(segment))
		segments_due_del(&to_ask, segment);
	segments_del(&segments, segment);
	records_fini(&segment->records);
	XFREE(MTYPE_EVPN_HANDOVER_SEGMENT, segment);
	if (!segments_due_count(&to_ask))
		event_cancel(&t_ask);
}

void bgp_evpn_handover_settle(struct bgp_evpn_es_evi *es_evi, bool stays)
{
	const bool wanted = stays && CHECK_FLAG(es_evi->flags, BGP_EVPNES_EVI_LOCAL) &&
			    bgp_evpn_df_one_forwarder(es_evi->es);

	if (wanted && !es_evi->handover)
		record_begin(es_evi);
	else if (!wanted && es_evi->handover)
		record_end(es_evi->handover);
}

void bgp_evpn_handover_evi_ends(struct bgp_evpn_es_evi *es_evi)
{
	if (es_evi->handover)
		record_end(es_evi->handover);
}

bool bgp_evpn_handover_mode_moved(const struct bgp_evpn_es *es)
{
	return !!segment_of(es) != bgp_evpn_df_one_forwarder(es);
}

/* ------------------------------------------------------------------ */
/* the shows                                                          */
/* ------------------------------------------------------------------ */

#define NUMBER_LEN sizeof("0000.0000.0000")

static const char *number_text(char *buf, uint64_t number)
{
	snprintfrr(buf, NUMBER_LEN, "%04x.%04x.%04x", (unsigned int)(number >> 32) & 0xffff,
		   (unsigned int)(number >> 16) & 0xffff, (unsigned int)number & 0xffff);
	return buf;
}

static void numbers_json(json_object *json, bool mark, uint64_t question, uint64_t answer)
{
	char number[NUMBER_LEN];

	json_object_boolean_add(json, "mark", mark);
	if (mark)
		json_object_string_add(json, "question", number_text(number, question));
	if (evpn_ho_asks(answer))
		json_object_string_add(json, "answer", number_text(number, answer));
}

static void numbers_show(struct vty *vty, bool mark, uint64_t question, uint64_t answer)
{
	char number[NUMBER_LEN];

	if (!mark)
		vty_out(vty, ", no mark");
	else
		vty_out(vty, ", %s %s", evpn_ho_asks(question) ? "question" : "asks nothing",
			number_text(number, question));
	if (evpn_ho_asks(answer))
		vty_out(vty, ", answer %s", number_text(number, answer));
}

static const char *l2_text(enum evpn_ho_l2 l2)
{
	switch (l2) {
	case EVPN_HO_L2_NONE:
		return "none";
	case EVPN_HO_L2_ONE:
		return "one";
	case EVPN_HO_L2_SEVERAL:
		return "several";
	}
	return "?";
}

static json_object *word_json(const struct bgp_evpn_handover_word *word)
{
	const struct bgp_path_info *path = word->path->path;
	const struct bgp_table *table = bgp_dest_table(path->net);
	json_object *json = json_object_new_object();
	char rd[RD_ADDRSTRLEN];

	json_object_string_addf(json, "peer", "%pSU", &path->peer->connection->su);
	json_object_int_add(json, "addpathId", path->addpath_rx_id);
	json_object_string_add(json, "rd",
			       prefix_rd2str(&table->rd, rd, sizeof(rd), table->bgp->asnotation));
	json_object_string_add(json, "layer2Attributes", l2_text(word->wire.said.l2));
	json_object_boolean_add(json, "primary", word->wire.said.p);
	json_object_boolean_add(json, "backup", word->wire.said.b);
	numbers_json(json, word->wire.mark, word->wire.question, word->wire.answer);
	json_object_boolean_add(json, "goodbye", word->wire.bye);
	json_object_boolean_add(json, "ignored", word->ignored);
	json_object_boolean_add(json, "nextHopResolved", CHECK_FLAG(path->flags, BGP_PATH_VALID));
	json_object_boolean_add(json, "stale", CHECK_FLAG(path->flags, BGP_PATH_STALE));
	return json;
}

static void word_show(struct vty *vty, const struct bgp_evpn_handover_word *word)
{
	const struct bgp_path_info *path = word->path->path;
	const struct bgp_table *table = bgp_dest_table(path->net);
	char rd[RD_ADDRSTRLEN];

	vty_out(vty, "     from %pBP", path->peer);
	if (path->addpath_rx_id)
		vty_out(vty, " path %u", path->addpath_rx_id);
	vty_out(vty, " RD %s: ", prefix_rd2str(&table->rd, rd, sizeof(rd), table->bgp->asnotation));
	if (word->wire.said.l2 == EVPN_HO_L2_ONE)
		vty_out(vty, "primary %s, backup %s", word->wire.said.p ? "yes" : "no",
			word->wire.said.b ? "yes" : "no");
	else
		vty_out(vty, "%s",
			word->wire.said.l2 == EVPN_HO_L2_NONE
				? "no L2 attributes"
				: "several L2 attributes that differ, none counts");
	numbers_show(vty, word->wire.mark, word->wire.question, word->wire.answer);
	vty_out(vty, "%s%s, %s%s\n", word->wire.bye ? ", goodbye" : "",
		word->ignored ? ", some ignored" : "",
		CHECK_FLAG(path->flags, BGP_PATH_VALID) ? "valid" : "next hop not resolved",
		CHECK_FLAG(path->flags, BGP_PATH_STALE) ? ", stale" : "");
}

static json_object *member_json(const struct handover_member *member)
{
	const struct evpn_ho_member heard = member_word(member);
	const struct bgp_evpn_handover_word *word;
	json_object *json = json_object_new_object();
	json_object *json_words = json_object_new_array();

	json_object_string_addf(json, "nextHop", "%pIA", &member->next_hop);
	json_object_boolean_add(json, "primary", heard.p);
	numbers_json(json, heard.mark, heard.question, heard.answer);
	json_object_boolean_add(json, "gaveUp", heard.bye);
	json_object_int_add(json, "changedMsecsAgo", now_ms() - member->changed_at);
	frr_each (words_of_member_const, &member->words, word)
		json_object_array_add(json_words, word_json(word));
	json_object_object_add(json, "paths", json_words);
	return json;
}

static void member_show(struct vty *vty, const struct handover_member *member)
{
	const struct evpn_ho_member heard = member_word(member);
	const struct bgp_evpn_handover_word *word;
	char number[NUMBER_LEN];

	vty_out(vty, "   %pIA: %s", &member->next_hop,
		heard.p ? "says it is open" : "does not say it is open");
	if (!heard.mark)
		vty_out(vty, ", no mark");
	if (evpn_ho_asks(heard.question))
		vty_out(vty, ", asks with %s", number_text(number, heard.question));
	if (evpn_ho_asks(heard.answer))
		vty_out(vty, ", answered %s", number_text(number, heard.answer));
	if (heard.bye)
		vty_out(vty, ", gave the EVI up");
	vty_out(vty, ", since %" PRId64 " s\n", (now_ms() - member->changed_at) / 1000);
	frr_each (words_of_member_const, &member->words, word)
		word_show(vty, word);
}

void bgp_evpn_handover_evi_show(struct vty *vty, struct bgp_evpn_es_evi *es_evi, json_object *json)
{
	const struct bgp_evpn_handover *record = es_evi->handover;
	const struct handover_member *member;
	json_object *json_handover, *json_says, *json_members, *json_differs;
	char why[96];

	if (!record)
		return;
	ask_now();
	if (!json) {
		vty_out(vty, " Handover: this node says primary %s, backup %s",
			record->says.said.p ? "yes" : "no", record->says.said.b ? "yes" : "no");
		numbers_show(vty, record->says.mark, record->says.question, record->says.answer);
		vty_out(vty, "%s%s\n   %s for %" PRId64 " s%s\n",
			record->says.bye ? ", goodbye" : "",
			record->first_waits ? ", not sent before it is seen closed" : "",
			where_text(record->state.where), (now_ms() - record->state.said_at) / 1000,
			record->state.due ? ", zebra has not seen it closed" : "");
		if (record->waits)
			vty_out(vty, "   waits for %pIA: %s\n", &record->waits_for,
				waits_text(record, why, sizeof(why)));
		if (record->differs)
			vty_out(vty,
				"   kept closed: the number of the EVI elects, it is %u here and %u at %pIA\n",
				record->number, record->other_number, &record->differs_from);
		frr_each (members_const, &record->members, member)
			if (words_of_member_count(&member->words))
				member_show(vty, member);
		return;
	}
	json_handover = json_object_new_object();
	json_object_string_add(json_handover, "state", where_text(record->state.where));
	json_object_int_add(json_handover, "stateMsecs", now_ms() - record->state.said_at);
	json_object_boolean_add(json_handover, "reportAwaited", record->state.due);
	json_object_boolean_add(json_handover, "routeAwaitsReport", record->first_waits);
	if (record->waits) {
		json_object_string_addf(json_handover, "waitsFor", "%pIA", &record->waits_for);
		json_object_string_add(json_handover, "waitsForReason",
				       waits_text(record, why, sizeof(why)));
	}
	if (record->differs) {
		json_differs = json_object_new_object();
		json_object_string_addf(json_differs, "nextHop", "%pIA", &record->differs_from);
		json_object_int_add(json_differs, "number", record->other_number);
		json_object_int_add(json_differs, "ownNumber", record->number);
		json_object_object_add(json_handover, "keptClosedByNumber", json_differs);
	}
	json_says = json_object_new_object();
	json_object_boolean_add(json_says, "primary", record->says.said.p);
	json_object_boolean_add(json_says, "backup", record->says.said.b);
	numbers_json(json_says, record->says.mark, record->says.question, record->says.answer);
	json_object_boolean_add(json_says, "goodbye", record->says.bye);
	json_object_object_add(json_handover, "says", json_says);
	json_members = json_object_new_array();
	frr_each (members_const, &record->members, member)
		if (words_of_member_count(&member->words))
			json_object_array_add(json_members, member_json(member));
	json_object_object_add(json_handover, "members", json_members);
	json_object_object_add(json, "handover", json_handover);
}

void bgp_evpn_handover_es_show(struct vty *vty, struct bgp_evpn_es *es, json_object *json)
{
	json_object *json_handover, *json_sharing, *json_vnis;
	const struct bgp_evpn_handover *record;
	struct handover_segment *segment;
	unsigned int in[EVPN_HO_OPEN + 1] = {};
	const struct bgp_evpn_es_evi *open;
	struct sharing sharing;
	json_object *json_waits;
	char waits[32];
	unsigned int goodbyes = bgp_evpn_farewells_count(es);

	/* a disabled segment has them still and no handover any more */
	if (json)
		json_object_int_add(json, "goodbyes", goodbyes);
	else if (goodbyes)
		vty_out(vty, " Goodbye: the routes of %u VNIs say it, and go within a second\n",
			goodbyes);
	ask_now();
	segment = segment_of(es);
	if (!segment)
		return;
	open = bgp_evpn_df_es_waits(es, waits, sizeof(waits));
	sharing = sharing_of(segment);
	frr_each (records_const, &segment->records, record)
		in[record->state.where]++;
	if (!json) {
		vty_out(vty,
			" Handover: %u VNIs are open, %u closing, %u closed, %u ask, %u of them for more than %u s\n",
			in[EVPN_HO_OPEN], in[EVPN_HO_CLOSING], in[EVPN_HO_CLOSED],
			in[EVPN_HO_ASKING], segment->asks_long, EVPN_HO_LONG_MS / 1000);
		vty_out(vty,
			"   %u routes with a question, an answer or a goodbye that does not count\n",
			es->handover_ignored);
		if (waits[0] && open)
			vty_out(vty, "   Not announced yet: %s waits for VNI %u to close\n", waits,
				open->vpn->vni);
		else if (waits[0])
			vty_out(vty, "   Not announced yet: %s\n", waits);
		if (segment->differ)
			vty_out(vty,
				"   %u VNIs are kept closed, another node has a different number for the EVI\n",
				segment->differ);
		if (sharing.count)
			vty_out(vty,
				"   VNI %u and VNI %u of this segment take the same route targets, %u VNIs share theirs\n",
				sharing.first->es_evi->vpn->vni, sharing.second->es_evi->vpn->vni,
				sharing.count);
		return;
	}
	json_handover = json_object_new_object();
	json_object_int_add(json_handover, "ignored", es->handover_ignored);
	for (enum evpn_ho_where where = EVPN_HO_CLOSING; where <= EVPN_HO_OPEN; where++)
		json_object_int_add(json_handover, where_text(where), in[where]);
	json_object_int_add(json_handover, "waitsLong", segment->asks_long);
	json_object_int_add(json_handover, "keptClosedByNumber", segment->differ);
	if (waits[0]) {
		json_waits = json_object_new_object();
		json_object_string_add(json_waits, "for", waits);
		if (open)
			json_object_int_add(json_waits, "vni", open->vpn->vni);
		json_object_object_add(json_handover, "waits", json_waits);
	}
	if (sharing.count) {
		json_sharing = json_object_new_object();
		json_vnis = json_object_new_array();
		json_object_array_add(json_vnis,
				      json_object_new_int64(sharing.first->es_evi->vpn->vni));
		json_object_array_add(json_vnis,
				      json_object_new_int64(sharing.second->es_evi->vpn->vni));
		json_object_object_add(json_sharing, "firstVnis", json_vnis);
		json_object_int_add(json_sharing, "vnis", sharing.count);
		json_object_object_add(json_handover, "sameRouteTargets", json_sharing);
	}
	json_object_object_add(json, "handover", json_handover);
}
