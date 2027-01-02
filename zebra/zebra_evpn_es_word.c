// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/hash.h"
#include "lib/linklist.h"
#include "lib/memory.h"
#include "lib/stream.h"
#include "lib/zapi_evpn.h"

#include "zebra/debug.h"
#include "zebra/rib.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_es_word.h"
#include "zebra/zebra_evpn_mac.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_evpn_vxlan.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan.h"

DEFINE_MTYPE_STATIC(ZEBRA, ZEVPN_ES_WORD, "EVPN word of an Ethernet segment");

struct zebra_evpn_es_word {
	struct zebra_evpn_es_words_item item;
	esi_t esi;
	struct evpn_es_word word;
	/* the session that said it last (rib_session_is_stale()) */
	uint32_t session;
};

static int word_cmp(const struct zebra_evpn_es_word *a, const struct zebra_evpn_es_word *b)
{
	return memcmp(&a->esi, &b->esi, sizeof(a->esi));
}

DECLARE_RBTREE_UNIQ(zebra_evpn_es_words, struct zebra_evpn_es_word, item, word_cmp);

const struct evpn_es_word *zebra_evpn_es_word_find(const struct zebra_evpn *zevpn, const esi_t *esi)
{
	const struct zebra_evpn_es_word key = { .esi = *esi };
	const struct zebra_evpn_es_word *w = zebra_evpn_es_words_const_find(&zevpn->es_words, &key);

	return w ? &w->word : NULL;
}

static void host_ask(struct hash_bucket *bucket, void *arg)
{
	struct zebra_mac *mac = bucket->data;
	const struct zebra_evpn_es *es = arg;

	if (mac->es == es)
		zebra_evpn_mac_fwd_changed(mac);
}

/*
 * The MACs of the instance on the segment go by its word: by the shorter of the
 * two lists they are in, that of the segment has the MACs of all instances.
 */
static void hosts_changed(struct zebra_evpn *zevpn, const esi_t *esi)
{
	struct zebra_evpn_es *es = zebra_evpn_es_find(esi);
	struct listnode *node;
	struct zebra_mac *mac;

	if (!es || !zevpn->mac_table)
		return;
	if (hashcount(zevpn->mac_table) < listcount(es->mac_list)) {
		hash_iterate(zevpn->mac_table, host_ask, es);
		return;
	}
	for (ALL_LIST_ELEMENTS_RO(es->mac_list, node, mac))
		if (mac->zevpn == zevpn)
			zebra_evpn_mac_fwd_changed(mac);
}

void zebra_evpn_es_word_set(struct zebra_evpn *zevpn, const esi_t *esi,
			    const struct evpn_es_word *word, uint32_t session)
{
	const struct zebra_evpn_es_word key = { .esi = *esi };
	struct zebra_evpn_es_word *w = zebra_evpn_es_words_find(&zevpn->es_words, &key);
	char buf[ESI_STR_LEN];

	if (!w && !word)
		return;
	if (IS_ZEBRA_DEBUG_EVPN_MH_ES) {
		esi_to_str(esi, buf, sizeof(buf));
		if (word)
			zlog_debug("VNI %u es %s: bgpd names %pIA, then %pIA, %u closed",
				   zevpn->vni, buf, &word->first, &word->second,
				   word->closed_count);
		else
			zlog_debug("VNI %u es %s: bgpd names no node any more", zevpn->vni, buf);
	}
	if (!word) {
		zebra_evpn_es_words_del(&zevpn->es_words, w);
		hosts_changed(zevpn, &w->esi);
		evpn_es_word_clear(&w->word);
		XFREE(MTYPE_ZEVPN_ES_WORD, w);
		return;
	}
	if (!w) {
		w = XCALLOC(MTYPE_ZEVPN_ES_WORD, sizeof(*w));
		w->esi = *esi;
		zebra_evpn_es_words_add(&zevpn->es_words, w);
	}
	w->session = session;
	if (evpn_es_word_is_same(&w->word, word))
		return;
	evpn_es_word_copy(&w->word, word);
	hosts_changed(zevpn, &w->esi);
}

void zebra_evpn_es_words_end(struct zebra_evpn *zevpn, int64_t cut, unsigned int *left)
{
	struct zebra_evpn_es_word *w;

	frr_each_safe (zebra_evpn_es_words, &zevpn->es_words, w) {
		if (!rib_session_is_stale(w->session, cut))
			continue;
		if (zebra_evpn_sweep_turn_over(left))
			return;
		zebra_evpn_es_word_set(zevpn, &w->esi, NULL, 0);
		zebra_evpn_sweep_row_ends(left);
	}
}

void zebra_evpn_es_word_said(vni_t vni, const esi_t *esi, const struct evpn_es_word *word,
			     uint32_t session)
{
	struct zebra_evpn *zevpn = zebra_evpn_lookup(vni);

	if (zevpn)
		zebra_evpn_es_word_set(zevpn, esi, word, session);
}

static bool record_read(struct stream *s, bool add, esi_t *esi, struct evpn_es_word *word)
{
	return add ? zapi_evpn_es_word_decode(s, esi, word) : stream_get2(esi, s, sizeof(*esi));
}

void zebra_evpn_es_forwarders_zapi(ZAPI_HANDLER_ARGS)
{
	bool add = hdr->command == ZEBRA_EVPN_ES_FORWARDERS_ADD;
	const char *what = add ? "EVPN_ES_FORWARDERS_ADD" : "EVPN_ES_FORWARDERS_DEL";
	struct zapi_evpn_name name;
	struct evpn_es_word word = {};
	uint64_t incarnation;
	uint16_t count;
	esi_t esi;
	bool whole;

	if (!zebra_evpn_on_vrf(zvrf)) {
		if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
			zlog_debug("Recv %s for non-EVPN VRF %u", what, zvrf_id(zvrf));
		return;
	}
	if (!zevpn_client_owns(client) || !zapi_evpn_name_decode(msg, &name))
		return;
	incarnation = zevpn_msg_applied(ZAPI_EVPN_L2, &name, what);
	if (!incarnation)
		return;

	/* the records in front of one that is cut stand */
	whole = stream_getw2(msg, &count);
	for (; whole && count; count--) {
		whole = record_read(msg, add, &esi, &word);
		if (whole)
			zebra_rib_queue_evpn_es_word(name.wire.vni, incarnation, &esi,
						     add ? &word : NULL, client);
	}
	if (!whole)
		zlog_err("%s of VNI %u from %s ends in a record, or one of them has no word", what,
			 name.wire.vni, zebra_route_string(client->proto));
}

void zebra_evpn_es_words_begin(struct zebra_evpn *zevpn)
{
	zebra_evpn_es_words_init(&zevpn->es_words);
}

void zebra_evpn_es_words_finish(struct zebra_evpn *zevpn)
{
	zebra_evpn_es_words_end(zevpn, RIB_CUT_ALL, NULL);
	zebra_evpn_es_words_fini(&zevpn->es_words);
}
