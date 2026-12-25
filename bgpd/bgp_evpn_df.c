// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "frrevent.h"
#include "json.h"
#include "log.h"
#include "vty.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_df.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_model_evpn.h"
#include "bgpd/bgp_route.h"

/* ------------------------------------------------------------------ */
/* what this node has set                                             */
/* ------------------------------------------------------------------ */

/* darr, sorted by the ESI */
static struct bgp_evpn_df_conf *df_confs;

static int df_conf_cmp(const void *a, const void *b)
{
	const struct bgp_evpn_df_conf *one = a, *two = b;

	return memcmp(&one->esi, &two->esi, sizeof(one->esi));
}

static int df_range_cmp(const void *a, const void *b)
{
	const struct bgp_evpn_df_range *one = a, *two = b;

	return numcmp(one->start, two->start);
}

static bool df_conf_same(const struct bgp_evpn_df_conf *one, const struct bgp_evpn_df_conf *two)
{
	const size_t ranges = darr_len(one->ranges);

	return one->alg == two->alg && one->pref == two->pref && ranges == darr_len(two->ranges) &&
	       (!ranges || !memcmp(one->ranges, two->ranges, ranges * sizeof(*one->ranges)));
}

static void df_confs_free(struct bgp_evpn_df_conf *confs)
{
	struct bgp_evpn_df_conf *conf;

	darr_foreach_p (confs, conf)
		darr_free(conf->ranges);
	darr_free(confs);
}

const struct bgp_evpn_df_conf *bgp_evpn_df_conf_find(const esi_t *esi)
{
	const struct bgp_evpn_df_conf key = { .esi = *esi };

	if (!darr_len(df_confs))
		return NULL;
	return bsearch(&key, df_confs, darr_len(df_confs), sizeof(key), df_conf_cmp);
}

static void df_conf_changed(const esi_t *esi)
{
	struct bgp_evpn_es *es = bgp_mh_info ? bgp_evpn_es_find(esi) : NULL;

	if (es && bgp_evpn_is_es_local(es))
		bgp_evpn_es_settle(es);
}

void bgp_evpn_df_confs_set(struct bgp_evpn_df_conf *confs)
{
	struct bgp_evpn_df_conf *was = df_confs, *conf;
	size_t w = 0, n = 0;
	int order;

	darr_foreach_p (confs, conf)
		if (conf->ranges)
			qsort(conf->ranges, darr_len(conf->ranges), sizeof(*conf->ranges),
			      df_range_cmp);
	if (confs)
		qsort(confs, darr_len(confs), sizeof(*confs), df_conf_cmp);
	/* all of them are in place before the first segment asks for its own */
	df_confs = confs;
	while (w < darr_len(was) || n < darr_len(confs)) {
		if (w == darr_len(was))
			order = 1;
		else if (n == darr_len(confs))
			order = -1;
		else
			order = df_conf_cmp(&was[w], &confs[n]);
		if (order || !df_conf_same(&was[w], &confs[n]))
			df_conf_changed(order < 0 ? &was[w].esi : &confs[n].esi);
		w += order <= 0;
		n += order >= 0;
	}
	df_confs_free(was);
}

/*
 * The number of an EVI in the election: the `evi' of its bridge domain, else its
 * VLAN ID. 0: it has none, and is elected as 0.
 */
static uint32_t df_evi_number(const struct bgp_evpn_es_evi *es_evi)
{
	const uint32_t evi = bgp_model_evpn_vni_evi(es_evi->vpn->vni);

	return evi ? evi : (uint32_t)es_evi->df_vid;
}

/* The lowest preference forwards for the EVI with the number v. */
static bool df_conf_lowest(const struct bgp_evpn_df_conf *conf, uint32_t v)
{
	const struct bgp_evpn_df_range *range;

	darr_foreach_p (conf->ranges, range)
		if (v >= range->start && v <= range->end)
			return true;
	return false;
}

/* ------------------------------------------------------------------ */
/* what the ES routes say                                             */
/* ------------------------------------------------------------------ */

struct evpn_df_say bgp_evpn_df_conf_say(const struct bgp_evpn_df_conf *conf)
{
	const bool by_pref = conf->alg == EVPN_DF_ALG_HIGHEST || conf->alg == EVPN_DF_ALG_LOWEST;

	return (struct evpn_df_say){ .alg = conf->alg, .pref = by_pref ? conf->pref : 0 };
}

struct evpn_df_say bgp_evpn_df_attr_say(const struct attr *attr)
{
	const struct ecommunity *ecom = bgp_attr_get_ecommunity(attr);
	const struct evpn_df_say nothing = {};
	struct evpn_df_say say = {};
	unsigned int count = 0;

	for (uint32_t i = 0; ecom && i < ecom->size; i++)
		count += evpn_df_say_decode(ecom->val + i * ecom->unit_size, &say);
	return count == 1 ? say : nothing;
}

struct df_members {
	/* darr, in the order of the table */
	struct evpn_df_member *members;
	/* this node, EVPN_DF_NONE while its route is not in the table */
	unsigned int own;
};

/*
 * The members are the selected ES routes in the table of es, each by its
 * originator address. This node is the one whose path it is itself, whoever
 * else sends a route with its address.
 */
static struct df_members df_members_get(struct bgp_evpn_es *es)
{
	struct bgp *bgp = bgp_evpn_local_es_bgp(es);
	struct df_members m = { .own = EVPN_DF_NONE };
	const struct bgp_path_info *pi;
	const struct prefix_evpn *p;
	struct evpn_df_member *member;
	struct bgp_dest *dest;

	for (dest = bgp_table_top(es->route_table); dest; dest = bgp_route_next(dest)) {
		p = (const struct prefix_evpn *)bgp_dest_get_prefix(dest);
		pi = bgp_dest_selected(dest);
		if (p->prefix.route_type != BGP_EVPN_ES_ROUTE || !pi ||
		    CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
			continue;
		if (pi == bgp_evpn_published_path(bgp, dest, bgp_evpn_publisher_es(es)))
			m.own = darr_len(m.members);
		member = darr_append(m.members);
		member->originator = p->prefix.es_addr.ip;
		member->say = bgp_evpn_df_attr_say(pi->attr);
	}
	return m;
}

/* The answer for one EVI, or with v 0 what does not depend on the EVI. */
static struct evpn_df_answer df_elect(const struct bgp_evpn_es *es, const struct df_members *m,
				      uint32_t v, bool lowest)
{
	struct evpn_df_answer answer;

	evpn_df_elect(m->members, darr_len(m->members), &es->esi, v, lowest, &answer);
	return answer;
}

/* ------------------------------------------------------------------ */
/* the words for it                                                   */
/* ------------------------------------------------------------------ */

#define DF_NAME_LEN 16

static const char *df_alg_name(uint8_t alg, char buf[DF_NAME_LEN])
{
	switch (alg) {
	case EVPN_DF_ALG_MODULO:
		return "modulo";
	case EVPN_DF_ALG_HRW:
		return "hrw";
	case EVPN_DF_ALG_HIGHEST:
		return "preference";
	case EVPN_DF_ALG_LOWEST:
		return "lowest-preference";
	}
	snprintfrr(buf, DF_NAME_LEN, "algorithm %u", alg);
	return buf;
}

#define DF_BITS 16

/* bit: as the RFCs count, 0 is the highest */
static uint16_t df_bit(unsigned int bit)
{
	return 1U << (DF_BITS - 1 - bit);
}

static const char *df_bit_name(unsigned int bit, char buf[DF_NAME_LEN])
{
	if (df_bit(bit) == EVPN_DF_CAP_DONT_PREEMPT)
		return "DP";
	if (df_bit(bit) == EVPN_DF_CAP_AC_INFLUENCED)
		return "AC-DF";
	snprintfrr(buf, DF_NAME_LEN, "bit %u", bit);
	return buf;
}

static const char *df_reason_text(enum evpn_df_reason reason)
{
	switch (reason) {
	case EVPN_DF_NO_MEMBER:
		return "no node announces the segment";
	case EVPN_DF_AGREED:
		return "all say it";
	case EVPN_DF_ALGS_DIFFER:
		return "the algorithms differ";
	case EVPN_DF_ALG_UNKNOWN:
		return "all say an algorithm this node does not have";
	case EVPN_DF_HRW_CAPS_DIFFER:
		return "the capabilities differ, which hrw does not allow";
	}
	assert(!"Reached end of function we should never hit");
}

/*
 * How the others differ from this node, NULL (no darr) if none does. Any
 * difference between two members is one between this node and one of them.
 */
static char *df_mismatch_text(const struct df_members *m, const struct evpn_df_answer *answer)
{
	const struct evpn_df_member *own = &m->members[m->own], *member;
	char one[DF_NAME_LEN], two[DF_NAME_LEN];
	char *text = NULL;

	darr_foreach_p (m->members, member) {
		if (member->say.alg != own->say.alg)
			darr_in_strcatf(text, "%s%pIA says %s, this node %s", text ? "; " : "",
					&member->originator, df_alg_name(member->say.alg, one),
					df_alg_name(own->say.alg, two));
		for (unsigned int bit = 0; bit < DF_BITS; bit++) {
			if (!CHECK_FLAG(member->say.caps ^ own->say.caps, df_bit(bit)))
				continue;
			darr_in_strcatf(text, "%s%pIA %s %s, this node %s", text ? "; " : "",
					&member->originator,
					CHECK_FLAG(member->say.caps, df_bit(bit)) ? "says"
										  : "does not say",
					df_bit_name(bit, one),
					CHECK_FLAG(own->say.caps, df_bit(bit)) ? "does"
									       : "does not");
		}
	}
	if (text)
		darr_in_strcatf(text, " (%s: %s)",
				answer->reason == EVPN_DF_AGREED ? "kept" : "fallback",
				df_alg_name(answer->alg, one));
	return text;
}

/* ------------------------------------------------------------------ */
/* the log                                                            */
/* ------------------------------------------------------------------ */

void bgp_evpn_df_told_fini(struct bgp_evpn_df_told *told)
{
	darr_free(told->mismatch);
	told->elected = false;
}

enum bgp_evpn_df_news bgp_evpn_df_tell(struct bgp_evpn_df_told *told, bool member,
				       const char *mismatch, uint8_t alg)
{
	enum bgp_evpn_df_news news = BGP_EVPN_DF_NEWS_NONE;

	if (!member)
		return news;
	if (mismatch) {
		if (!told->mismatch || strcmp(told->mismatch, mismatch))
			news = BGP_EVPN_DF_NEWS_MISMATCH;
	} else if (told->mismatch) {
		news = BGP_EVPN_DF_NEWS_MISMATCH_OVER;
	} else if (told->elected && told->alg != alg) {
		news = BGP_EVPN_DF_NEWS_ALGORITHM;
	}
	if (news == BGP_EVPN_DF_NEWS_MISMATCH)
		darr_in_strdup(told->mismatch, mismatch);
	else if (news == BGP_EVPN_DF_NEWS_MISMATCH_OVER)
		darr_free(told->mismatch);
	told->elected = true;
	told->alg = alg;
	return news;
}

static void df_log(struct bgp_evpn_es *es)
{
	struct df_members m = df_members_get(es);
	const struct evpn_df_answer answer = df_elect(es, &m, 0, false);
	const bool member = m.own != EVPN_DF_NONE;
	char *mismatch = member ? df_mismatch_text(&m, &answer) : NULL;
	char name[DF_NAME_LEN];

	switch (bgp_evpn_df_tell(&es->df_told, member, mismatch, answer.alg)) {
	case BGP_EVPN_DF_NEWS_NONE:
		break;
	case BGP_EVPN_DF_NEWS_MISMATCH:
		zlog_warn("ES %s: mismatch in the election of the forwarder: %s", es->esi_str,
			  mismatch);
		break;
	case BGP_EVPN_DF_NEWS_MISMATCH_OVER:
		zlog_notice("ES %s: the mismatch in the election of the forwarder is over, all say %s",
			    es->esi_str, df_alg_name(answer.alg, name));
		break;
	case BGP_EVPN_DF_NEWS_ALGORITHM:
		zlog_info("ES %s: the forwarder is elected by %s now", es->esi_str,
			  df_alg_name(answer.alg, name));
		break;
	}
	darr_free(mismatch);
	darr_free(m.members);
}

void bgp_evpn_df_es_add(struct bgp_evpn_es *es, uint64_t number, bool known)
{
	const bool same = known && es->df_number == number;
	struct bgp_evpn_es_evi *es_evi;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(es->es_evi_list, node, es_evi))
		evpn_df_teller_segment(&es_evi->df, same);
	es->df_number = number;
	bgp_evpn_df_mark(es);
}

void bgp_evpn_df_evi_add(struct bgp_evpn_es_evi *es_evi, const struct zapi_evpn_es_evi *told,
			 bool known)
{
	evpn_df_teller_add(&es_evi->df, told->number, told->held, known);
	es_evi->df_vid = told->vid;
	bgp_evpn_df_mark(es_evi->es);
}

void bgp_evpn_df_es_end(struct bgp_evpn_es *es)
{
	es->df_marked = false;
	es->df_number = 0;
	bgp_evpn_df_told_fini(&es->df_told);
}

static struct event *t_df_pass;

/* One look at each marked segment, however many of its routes changed in this turn. */
static void df_pass(struct event *event)
{
	struct bgp_evpn_es *es;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(bgp_mh_info->local_es_list, node, es)) {
		if (!es->df_marked)
			continue;
		es->df_marked = false;
		df_log(es);
	}
}

void bgp_evpn_df_mark(struct bgp_evpn_es *es)
{
	if (!bgp_evpn_is_es_local(es))
		return;
	es->df_marked = true;
	event_add_event(bm->master, df_pass, NULL, 0, &t_df_pass);
}

void bgp_evpn_df_finish(void)
{
	event_cancel(&t_df_pass);
	df_confs_free(df_confs);
	df_confs = NULL;
}

/* ------------------------------------------------------------------ */
/* the shows                                                          */
/* ------------------------------------------------------------------ */

static bool df_differs(const struct evpn_df_answer *answer)
{
	return answer->reason == EVPN_DF_ALGS_DIFFER || answer->caps_differ;
}

bool bgp_evpn_df_mismatched(struct bgp_evpn_es *es)
{
	struct evpn_df_answer answer;
	struct df_members m;

	if (!bgp_evpn_is_es_local(es))
		return false;
	m = df_members_get(es);
	answer = df_elect(es, &m, 0, false);
	darr_free(m.members);
	return df_differs(&answer);
}

static json_object *df_caps_json(uint16_t caps)
{
	json_object *json = json_object_new_array();
	char name[DF_NAME_LEN];

	for (unsigned int bit = 0; bit < DF_BITS; bit++)
		if (CHECK_FLAG(caps, df_bit(bit)))
			json_array_string_add(json, df_bit_name(bit, name));
	return json;
}

/* The members of m that say bit, or that do not. */
static json_object *df_who_json(const struct df_members *m, unsigned int bit, bool says)
{
	json_object *json = json_object_new_array();
	const struct evpn_df_member *member;

	darr_foreach_p (m->members, member)
		if (CHECK_FLAG(member->say.caps, df_bit(bit)) == (says ? df_bit(bit) : 0))
			json_array_string_addf(json, "%pIA", &member->originator);
	return json;
}

static void df_mismatch_json(const struct df_members *m, const struct evpn_df_answer *answer,
			     json_object *json)
{
	json_object *json_mismatch, *json_list, *json_one;
	const struct evpn_df_member *member;
	char name[DF_NAME_LEN];

	if (!df_differs(answer))
		return;
	json_mismatch = json_object_new_object();
	if (answer->reason == EVPN_DF_ALGS_DIFFER) {
		json_list = json_object_new_array();
		darr_foreach_p (m->members, member) {
			json_one = json_object_new_object();
			json_object_string_addf(json_one, "originator", "%pIA",
						&member->originator);
			json_object_string_add(json_one, "algorithm",
					       df_alg_name(member->say.alg, name));
			json_object_array_add(json_list, json_one);
		}
		json_object_object_add(json_mismatch, "algorithms", json_list);
	}
	if (answer->caps_differ) {
		json_list = json_object_new_array();
		for (unsigned int bit = 0; bit < DF_BITS; bit++) {
			if (!CHECK_FLAG(answer->caps_differ, df_bit(bit)))
				continue;
			json_one = json_object_new_object();
			json_object_string_add(json_one, "capability", df_bit_name(bit, name));
			json_object_object_add(json_one, "saidBy", df_who_json(m, bit, true));
			json_object_object_add(json_one, "notSaidBy", df_who_json(m, bit, false));
			json_object_array_add(json_list, json_one);
		}
		json_object_object_add(json_mismatch, "capabilities", json_list);
	}
	json_object_string_add(json_mismatch, "inUse", df_alg_name(answer->alg, name));
	json_object_boolean_add(json_mismatch, "fallback", answer->reason != EVPN_DF_AGREED);
	json_object_object_add(json, "mismatch", json_mismatch);
}

void bgp_evpn_df_mismatch_json(struct bgp_evpn_es *es, json_object *json)
{
	struct evpn_df_answer answer;
	struct df_members m;

	if (!bgp_evpn_is_es_local(es))
		return;
	m = df_members_get(es);
	answer = df_elect(es, &m, 0, false);
	df_mismatch_json(&m, &answer, json);
	darr_free(m.members);
}

/* Whether this node's ES route is in the table, and what keeps it out. */
static const char *df_own_route(const struct bgp_evpn_es *es, const struct df_members *m)
{
	if (m->own != EVPN_DF_NONE)
		return "out";
	if (!bgp_evpn_df_conf_find(&es->esi))
		return "no entry";
	if (!CHECK_FLAG(es->flags, BGP_EVPNES_OPER_UP))
		return "down";
	if (CHECK_FLAG(es->flags, BGP_EVPNES_BYPASS))
		return "LACP bypass";
	if (!es->es_base_frag || !es->es_base_frag->rd_held)
		return "no RD";
	return "not yet";
}

void bgp_evpn_df_es_json(struct bgp_evpn_es *es, json_object *json)
{
	const struct bgp_evpn_df_conf *conf = bgp_evpn_df_conf_find(&es->esi);
	json_object *json_df, *json_list, *json_one;
	const struct bgp_evpn_df_range *range;
	struct evpn_df_answer answer;
	char name[DF_NAME_LEN];
	struct df_members m;

	if (!bgp_evpn_is_es_local(es))
		return;
	m = df_members_get(es);
	answer = df_elect(es, &m, 0, false);
	json_df = json_object_new_object();
	if (conf) {
		json_object_string_add(json_df, "algorithm", df_alg_name(conf->alg, name));
		json_object_int_add(json_df, "preference", conf->pref);
		json_list = json_object_new_array();
		darr_foreach_p (conf->ranges, range) {
			json_one = json_object_new_object();
			json_object_int_add(json_one, "start", range->start);
			json_object_int_add(json_one, "end", range->end);
			json_object_array_add(json_list, json_one);
		}
		json_object_object_add(json_df, "lowestPreferenceRanges", json_list);
	}
	json_object_string_add(json_df, "ownRoute", df_own_route(es, &m));
	if (answer.reason != EVPN_DF_NO_MEMBER)
		json_object_string_add(json_df, "inUse", df_alg_name(answer.alg, name));
	json_object_string_add(json_df, "reason", df_reason_text(answer.reason));
	json_list = json_object_new_array();
	for (unsigned int i = 0; i < darr_len(m.members); i++) {
		json_one = json_object_new_object();
		json_object_string_addf(json_one, "originator", "%pIA", &m.members[i].originator);
		json_object_boolean_add(json_one, "thisNode", i == m.own);
		json_object_string_add(json_one, "algorithm",
				       df_alg_name(m.members[i].say.alg, name));
		json_object_int_add(json_one, "preference", m.members[i].say.pref);
		json_object_object_add(json_one, "capabilities",
				       df_caps_json(m.members[i].say.caps));
		json_object_array_add(json_list, json_one);
	}
	json_object_object_add(json_df, "members", json_list);
	json_object_object_add(json, "election", json_df);
	darr_free(m.members);
}

/* The mismatch as text, by member: who says it and who does not. */
static void df_mismatch_show(struct vty *vty, const struct df_members *m,
			     const struct evpn_df_answer *answer)
{
	const struct evpn_df_member *member;
	char name[DF_NAME_LEN];
	const char *sep = " ";

	if (!df_differs(answer))
		return;
	vty_out(vty, " Mismatch:");
	if (answer->reason == EVPN_DF_ALGS_DIFFER)
		darr_foreach_p (m->members, member) {
			vty_out(vty, "%s%pIA says %s", sep, &member->originator,
				df_alg_name(member->say.alg, name));
			sep = ", ";
		}
	for (unsigned int bit = 0; bit < DF_BITS; bit++) {
		if (!CHECK_FLAG(answer->caps_differ, df_bit(bit)))
			continue;
		darr_foreach_p (m->members, member) {
			vty_out(vty, "%s%pIA %s %s", sep, &member->originator,
				CHECK_FLAG(member->say.caps, df_bit(bit)) ? "says" : "does not say",
				df_bit_name(bit, name));
			sep = ", ";
		}
	}
	vty_out(vty, " (%s: %s)\n", answer->reason == EVPN_DF_AGREED ? "kept" : "fallback",
		df_alg_name(answer->alg, name));
}

void bgp_evpn_df_es_show(struct vty *vty, struct bgp_evpn_es *es)
{
	const struct bgp_evpn_df_conf *conf = bgp_evpn_df_conf_find(&es->esi);
	const struct bgp_evpn_df_range *range;
	struct evpn_df_answer answer;
	char name[DF_NAME_LEN];
	struct df_members m;

	if (!bgp_evpn_is_es_local(es))
		return;
	m = df_members_get(es);
	answer = df_elect(es, &m, 0, false);
	if (conf) {
		vty_out(vty, " Election configured: %s, preference %u%s\n",
			df_alg_name(conf->alg, name), conf->pref,
			bgp_evpn_df_conf_say(conf).pref == conf->pref ? "" : " (without effect)");
		darr_foreach_p (conf->ranges, range)
			vty_out(vty, "  lowest preference for EVIs %u to %u\n", range->start,
				range->end);
		if (conf->ranges)
			vty_out(vty, "  the ranges of the other nodes are not known\n");
	}
	vty_out(vty, " Election in use: %s (%s)\n",
		answer.reason == EVPN_DF_NO_MEMBER ? "-" : df_alg_name(answer.alg, name),
		df_reason_text(answer.reason));
	vty_out(vty, " Own ES route: %s\n", df_own_route(es, &m));
	df_mismatch_show(vty, &m, &answer);
	for (unsigned int i = 0; i < darr_len(m.members); i++) {
		vty_out(vty, "  %pIA%s: %s, preference %u, capabilities", &m.members[i].originator,
			i == m.own ? " (this node)" : "", df_alg_name(m.members[i].say.alg, name),
			m.members[i].say.pref);
		if (!m.members[i].say.caps)
			vty_out(vty, " none");
		for (unsigned int bit = 0; bit < DF_BITS; bit++)
			if (CHECK_FLAG(m.members[i].say.caps, df_bit(bit)))
				vty_out(vty, " %s", df_bit_name(bit, name));
		vty_out(vty, "\n");
	}
	darr_free(m.members);
}

void bgp_evpn_df_evi_show(struct vty *vty, struct bgp_evpn_es_evi *es_evi, json_object *json)
{
	const struct bgp_evpn_df_conf *conf = bgp_evpn_df_conf_find(&es_evi->es->esi);
	const uint32_t v = df_evi_number(es_evi);
	const bool lowest = conf && df_conf_lowest(conf, v);
	struct evpn_df_answer answer;
	json_object *json_df;
	char name[DF_NAME_LEN];
	struct df_members m;

	if (!bgp_evpn_is_es_local(es_evi->es) || !CHECK_FLAG(es_evi->flags, BGP_EVPNES_EVI_LOCAL))
		return;
	m = df_members_get(es_evi->es);
	answer = df_elect(es_evi->es, &m, v, lowest);
	if (json) {
		json_df = json_object_new_object();
		if (v) {
			json_object_int_add(json_df, "number", v);
			json_object_boolean_add(json_df, "lowestPreferenceRange", lowest);
		}
		if (answer.reason != EVPN_DF_NO_MEMBER)
			json_object_string_add(json_df, "inUse", df_alg_name(answer.alg, name));
		if (answer.forwarder != EVPN_DF_NONE)
			json_object_string_addf(json_df, "primary", "%pIA",
						&m.members[answer.forwarder].originator);
		if (answer.backup != EVPN_DF_NONE)
			json_object_string_addf(json_df, "backup", "%pIA",
						&m.members[answer.backup].originator);
		json_object_object_add(json, "election", json_df);
	} else {
		vty_out(vty, " Election:");
		if (v)
			vty_out(vty, " EVI %u,", v);
		if (answer.reason == EVPN_DF_NO_MEMBER)
			vty_out(vty, " %s", df_reason_text(answer.reason));
		else
			vty_out(vty, " by %s%s", df_alg_name(answer.alg, name),
				lowest && answer.alg == EVPN_DF_ALG_HIGHEST ? ", the lowest" : "");
		if (!v)
			vty_out(vty, ", without a number of its own it is elected as 0");
		if (answer.forwarder != EVPN_DF_NONE)
			vty_out(vty, ", primary %pIA", &m.members[answer.forwarder].originator);
		if (answer.backup != EVPN_DF_NONE)
			vty_out(vty, ", backup %pIA", &m.members[answer.backup].originator);
		vty_out(vty, "\n");
	}
	darr_free(m.members);
}
