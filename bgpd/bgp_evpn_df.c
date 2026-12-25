// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "frrevent.h"
#include "json.h"
#include "log.h"
#include "stream.h"
#include "vty.h"
#include "zapi_evpn.h"
#include "zclient.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_df.h"
#include "bgpd/bgp_evpn_first_routes.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_gr_words.h"
#include "bgpd/bgp_model_evpn.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_zebra.h"

DECLARE_DLIST(bgp_evpn_df_marks, struct bgp_evpn_es_evi, df_mark);

/* ------------------------------------------------------------------ */
/* what this node has set                                             */
/* ------------------------------------------------------------------ */

/* darr, sorted by the ESI */
static struct bgp_evpn_df_conf *df_confs;

/* The last answer of bgp_evpn_df_route_held(): when it is yes, each pass asks for a new one. */
static bool df_eor_held;
static void df_pass_ask(void);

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

/* A commit that changes one of these means a move, and ends what this node took over. */
static bool df_conf_same_say(const struct bgp_evpn_df_conf *one, const struct bgp_evpn_df_conf *two)
{
	return one->alg == two->alg && one->pref == two->pref &&
	       one->non_revertive == two->non_revertive;
}

static bool df_conf_same(const struct bgp_evpn_df_conf *one, const struct bgp_evpn_df_conf *two)
{
	const size_t ranges = darr_len(one->ranges);

	return df_conf_same_say(one, two) && one->ac_influenced == two->ac_influenced &&
	       one->entry == two->entry && ranges == darr_len(two->ranges) &&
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

static void df_own_look(struct bgp_evpn_es *es, bool conf_changed);

enum evpn_es_entry bgp_evpn_df_entry(const esi_t *esi)
{
	const struct bgp_evpn_df_conf *conf = bgp_evpn_df_conf_find(esi);

	return conf ? conf->entry : EVPN_ES_ENTRY_ALL_ACTIVE;
}

static void df_conf_changed(const esi_t *esi, bool say)
{
	struct bgp_evpn_es *es = bgp_mh_info ? bgp_evpn_es_find(esi) : NULL;

	if (!es || !bgp_evpn_is_es_local(es))
		return;
	df_own_look(es, say);
	bgp_evpn_es_settle(es);
	bgp_evpn_es_members_look(es);
	/* a range changes no route */
	bgp_evpn_df_mark(es);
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
			df_conf_changed(order < 0 ? &was[w].esi : &confs[n].esi,
					order || !df_conf_same_say(&was[w], &confs[n]));
		w += order <= 0;
		n += order >= 0;
	}
	if (df_eor_held)
		df_pass_ask();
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

/*
 * Why this node does not say AC-DF, NULL: it does. One that sends no A-D routes per
 * EVI, or was told that the others send none, does not ask them to go by these. These
 * two settings do not hold for a single-active segment (bgp_evpn_es_evi_routes_used()).
 */
static const char *df_ac_unsaid(const struct bgp_evpn_df_conf *conf)
{
	if (!conf->ac_influenced)
		return "ac-influenced is off";
	if (conf->entry == EVPN_ES_ENTRY_SINGLE_ACTIVE)
		return NULL;
	if (!bgp_mh_info->enable_ead_evi_tx)
		return "ead-evi-send is off";
	if (!bgp_mh_info->enable_ead_evi_rx)
		return "ead-evi-receive is off";
	return NULL;
}

static bool df_has_preference(const struct bgp_evpn_df_conf *conf)
{
	return conf->alg == EVPN_DF_ALG_HIGHEST || conf->alg == EVPN_DF_ALG_LOWEST;
}

static struct evpn_df_own_conf df_own_conf(const struct bgp_evpn_df_conf *conf)
{
	return (struct evpn_df_own_conf){
		.alg = conf->alg,
		.pref = conf->pref,
		.non_revertive = conf->non_revertive,
		.both_ends = darr_len(conf->ranges),
	};
}

struct evpn_df_say bgp_evpn_df_own_say(const struct bgp_evpn_es *es)
{
	const struct bgp_evpn_df_conf *conf = bgp_evpn_df_conf_find(&es->esi);
	const struct evpn_df_own_conf own_conf = df_own_conf(conf);
	struct evpn_df_say say = evpn_df_own_say(&es->df_own, &own_conf);

	if (!df_ac_unsaid(conf))
		SET_FLAG(say.caps, EVPN_DF_CAP_AC_INFLUENCED);
	return say;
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
	/* darr, for each the next hop of its routes. An A-D route does not name its node */
	struct ipaddr *next_hops;
	/* this node, EVPN_DF_NONE while its route is not in the table */
	unsigned int own;
	/* one of them says AC-DF */
	bool ac_df;
	/* the A-D routes of the others are not all selected, after a restart */
	bool table_waits;
	/* one of them is another node, or a node is known by its A-D routes alone */
	bool other;
};

static bool df_table_waits(const struct bgp_evpn_es *es)
{
	return bgp_gr_table_waits(bgp_evpn_local_es_bgp(es), AFI_L2VPN, SAFI_EVPN);
}

static void df_members_free(struct df_members *m)
{
	darr_free(m->members);
	darr_free(m->next_hops);
}

/*
 * The members are the selected ES routes in the table of es, each by its
 * originator address. This node is the one whose path it is itself, whoever
 * else sends a route with its address. While it waits it is none for itself: the others
 * have its route to know its frames, and it takes no role from it.
 */
static struct df_members df_members_get(struct bgp_evpn_es *es)
{
	struct bgp *bgp = bgp_evpn_local_es_bgp(es);
	struct df_members m = { .own = EVPN_DF_NONE, .table_waits = df_table_waits(es) };
	const struct bgp_path_info *pi;
	const struct prefix_evpn *p;
	struct evpn_df_member *member;
	struct prefix_evpn key;
	struct bgp_dest *dest;

	for (dest = bgp_table_top(es->route_table); dest; dest = bgp_route_next(dest)) {
		p = (const struct prefix_evpn *)bgp_dest_get_prefix(dest);
		pi = bgp_dest_selected(dest);
		if (p->prefix.route_type != BGP_EVPN_ES_ROUTE || !pi ||
		    CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
			continue;
		if (pi == bgp_evpn_published_path(bgp, dest, bgp_evpn_publisher_es(es))) {
			if (es->df_own.state == EVPN_DF_OWN_WAITS)
				continue;
			m.own = darr_len(m.members);
		}
		member = darr_append(m.members);
		member->originator = p->prefix.es_addr.ip;
		member->say = bgp_evpn_df_attr_say(pi->attr);
		/* what does not depend on the EVI is asked of all */
		member->routes = true;
		m.ac_df |= !!CHECK_FLAG(member->say.caps, EVPN_DF_CAP_AC_INFLUENCED);
		evpn_type1_prefix_vni_ip_copy(&key, p, pi->attr);
		*darr_append(m.next_hops) = key.prefix.ead_addr.ip;
	}
	m.other = darr_len(m.members) > (m.own != EVPN_DF_NONE) || listcount(es->es_vtep_list);
	return m;
}

/* The two Ethernet A-D routes by which a member stands for an EVI. */
struct df_routes {
	bool per_es;
	bool per_evi;
	enum evpn_df_seen seen;
};

/* A route of another node is selected in the table of the bridge domain of es_evi. */
static bool df_route_here(const struct bgp_evpn_es_evi *es_evi, uint32_t tag,
			  const struct ipaddr *next_hop)
{
	const struct bgp_path_info *pi;
	struct bgp_dest *dest;
	struct prefix_evpn p;

	build_evpn_type1_prefix(&p, tag, &es_evi->es->esi, *next_hop);
	dest = bgp_node_lookup(es_evi->vpn->ip_table, (const struct prefix *)&p);
	if (!dest)
		return false;
	pi = bgp_dest_selected(dest);
	bgp_dest_unlock_node(dest);
	return pi && !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED);
}

/*
 * What member i has for the EVI. This node's own are out, whether its own bridge
 * domain imports them or not: a route is out when what it is of holds its RD.
 */
static struct df_routes df_routes_of(const struct bgp_evpn_es_evi *es_evi,
				     const struct df_members *m, unsigned int i)
{
	struct df_routes routes;

	if (i == m->own) {
		routes.per_es = es_evi->es_frag && es_evi->es_frag->rd_held;
		routes.per_evi = CHECK_FLAG(es_evi->es->flags, BGP_EVPNES_ADV_EVI) &&
				 evpn_bd_is_live(es_evi->vpn) && evpn_bd_held_rd(es_evi->vpn);
	} else {
		routes.per_es = df_route_here(es_evi, BGP_EVPN_AD_ES_ETH_TAG, &m->next_hops[i]);
		routes.per_evi = df_route_here(es_evi, BGP_EVPN_AD_EVI_ETH_TAG, &m->next_hops[i]);
	}
	routes.seen = evpn_df_seen(routes.per_es, routes.per_evi, m->table_waits && i != m->own);
	return routes;
}

/* The members as they are for one EVI. Without AC-DF their routes do not count. */
static void df_members_look(struct df_members *m, const struct bgp_evpn_es_evi *es_evi)
{
	if (!m->ac_df)
		return;
	for (unsigned int i = 0; i < darr_len(m->members); i++)
		m->members[i].routes = df_routes_of(es_evi, m, i).seen != EVPN_DF_SEEN_NOT;
}

/* The answer for one EVI, or with v 0 what does not depend on the EVI. */
static struct evpn_df_answer df_elect(const struct bgp_evpn_es *es, const struct df_members *m,
				      uint32_t v, bool lowest)
{
	const struct bgp_evpn_df_conf *conf = bgp_evpn_df_conf_find(&es->esi);
	struct evpn_df_answer answer;

	evpn_df_elect(m->members, darr_len(m->members), &es->esi, v, lowest, &answer);
	/*
	 * A node that has the setting and took over a preference does not say it, for as
	 * long as another one is better. One that lacks it knows that by itself.
	 */
	if (conf && conf->non_revertive)
		UNSET_FLAG(answer.caps_differ, EVPN_DF_CAP_DONT_PREEMPT);
	return answer;
}

/* ------------------------------------------------------------------ */
/* the words for it                                                   */
/* ------------------------------------------------------------------ */

const char *bgp_evpn_df_alg_name(uint8_t alg, char buf[BGP_EVPN_DF_NAME_LEN])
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
	snprintfrr(buf, BGP_EVPN_DF_NAME_LEN, "algorithm %u", alg);
	return buf;
}

#define DF_BITS 16

/* bit: as the RFCs count, 0 is the highest */
static uint16_t df_bit(unsigned int bit)
{
	return 1U << (DF_BITS - 1 - bit);
}

static const char *df_bit_name(unsigned int bit, char buf[BGP_EVPN_DF_NAME_LEN])
{
	if (df_bit(bit) == EVPN_DF_CAP_DONT_PREEMPT)
		return "DP";
	if (df_bit(bit) == EVPN_DF_CAP_AC_INFLUENCED)
		return "AC-DF";
	snprintfrr(buf, BGP_EVPN_DF_NAME_LEN, "bit %u", bit);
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
 * A node that does not follow AC-DF counts all members, one that does counts those
 * that stand. With modulo and three members each list can have another forwarder.
 */
static bool df_two_possible(const struct df_members *m, const struct evpn_df_answer *answer)
{
	return CHECK_FLAG(answer->caps_differ, EVPN_DF_CAP_AC_INFLUENCED) &&
	       answer->alg == EVPN_DF_ALG_MODULO && darr_len(m->members) > 2;
}

/*
 * How the others differ from this node, NULL (no darr) if none does. Any
 * difference between two members is one between this node and one of them. A
 * piece for the algorithm and one for each capability that some node says and
 * another does not, each with the first member that differs in it and how many
 * more do: the show has all of them.
 */
static char *df_mismatch_text(const struct df_members *m, const struct evpn_df_answer *answer)
{
	const struct evpn_df_member *own = &m->members[m->own], *other = NULL, *member;
	char one[BGP_EVPN_DF_NAME_LEN], two[BGP_EVPN_DF_NAME_LEN];
	unsigned int count = 0;
	char *text = NULL;

	darr_foreach_p (m->members, member)
		if (member->say.alg != own->say.alg && !count++)
			other = member;
	if (count)
		darr_in_strcatf(text, "%pIA says %s, this node %s", &other->originator,
				bgp_evpn_df_alg_name(other->say.alg, one),
				bgp_evpn_df_alg_name(own->say.alg, two));
	if (count > 1)
		darr_in_strcatf(text, ", %u more nodes differ", count - 1);
	/* DP and AC-DF are the first of the bits that have a name */
	for (unsigned int bit = 0; bit < DF_BITS; bit++) {
		if (!CHECK_FLAG(answer->caps_differ, df_bit(bit)))
			continue;
		count = 0;
		darr_foreach_p (m->members, member)
			if (CHECK_FLAG(member->say.caps ^ own->say.caps, df_bit(bit)) && !count++)
				other = member;
		if (!count)
			continue;
		darr_in_strcatf(text, "%s%pIA %s %s, this node %s", text ? "; " : "",
				&other->originator,
				CHECK_FLAG(other->say.caps, df_bit(bit)) ? "says" : "does not say",
				df_bit_name(bit, one),
				CHECK_FLAG(own->say.caps, df_bit(bit)) ? "does" : "does not");
		if (count > 1)
			darr_in_strcatf(text, ", %u more nodes differ", count - 1);
	}
	if (text)
		darr_in_strcatf(text, " (%s: %s%s%s)",
				answer->reason == EVPN_DF_AGREED ? "kept" : "fallback",
				bgp_evpn_df_alg_name(answer->alg, one),
				answer->ac_df ? ", AC-DF is in use" : "",
				df_two_possible(m, answer) ? ", two nodes can forward" : "");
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

static void df_log(struct bgp_evpn_es *es, const struct df_members *m)
{
	const struct evpn_df_answer answer = df_elect(es, m, 0, false);
	const bool member = m->own != EVPN_DF_NONE;
	char *mismatch = member ? df_mismatch_text(m, &answer) : NULL;
	char name[BGP_EVPN_DF_NAME_LEN];

	switch (bgp_evpn_df_tell(&es->df_told, member, mismatch, answer.alg)) {
	case BGP_EVPN_DF_NEWS_NONE:
		break;
	case BGP_EVPN_DF_NEWS_MISMATCH:
		zlog_warn("ES %s: mismatch in the election of the forwarder: %s", es->esi_str,
			  mismatch);
		break;
	case BGP_EVPN_DF_NEWS_MISMATCH_OVER:
		zlog_notice("ES %s: the mismatch in the election of the forwarder is over, all say %s",
			    es->esi_str, bgp_evpn_df_alg_name(answer.alg, name));
		break;
	case BGP_EVPN_DF_NEWS_ALGORITHM:
		zlog_info("ES %s: the forwarder is elected by %s now", es->esi_str,
			  bgp_evpn_df_alg_name(answer.alg, name));
		break;
	}
	darr_free(mismatch);
}

void bgp_evpn_df_es_add(struct bgp_evpn_es *es, uint64_t number, bool known)
{
	const bool same = known && es->df_number == number;
	struct bgp_evpn_es_evi *es_evi;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(es->es_evi_list, node, es_evi))
		evpn_df_teller_segment(&es_evi->df, same);
	es->df_number = number;
	if (!known)
		es->df_peers_due = true;
	bgp_evpn_df_mark(es);
}

void bgp_evpn_df_evi_add(struct bgp_evpn_es_evi *es_evi, const struct zapi_evpn_es_evi *told,
			 bool known)
{
	evpn_df_teller_add(&es_evi->df, told->number, told->older, known);
	es_evi->df_vid = told->vid;
	bgp_evpn_df_mark(es_evi->es);
}

void bgp_evpn_df_newest(const esi_t *esi, uint64_t newest)
{
	struct bgp_evpn_es *es = bgp_evpn_es_find(esi);

	if (!es || !bgp_evpn_is_es_local(es))
		return;
	es->df_newest = newest;
	bgp_evpn_df_mark(es);
}

void bgp_evpn_df_es_end(struct bgp_evpn_es *es)
{
	bgp_evpn_df_own_away(es);
	es->df_newest = 0;
	es->port_lock = (struct evpn_port_lock){};
	es->df_marked = es->df_waits = es->df_retry = false;
	es->df_number = 0;
	es->df_peers_due = false;
	es->df_first = (struct evpn_df_timer){};
	event_cancel(&es->t_df_wait);
	bgp_evpn_df_told_fini(&es->df_told);
}

/* ------------------------------------------------------------------ */
/* the word to zebra (lib/evpn_df_word.h)                             */
/* ------------------------------------------------------------------ */

/* EVIs whose waits end this close to each other have one look */
#define DF_WAIT_GATHER_MS 50
/* zebra reads what is in front of its socket, and nothing else says that it did */
#define DF_BUFFER_LOOK_MS 10

static struct event *t_df_pass;
/* zebra keeps words that this process cannot replace before its table is complete */
static bool df_table_awaited;

static uint64_t df_now(void)
{
	return monotime_ns() / 1000000;
}

static void df_wait_over(struct event *event)
{
	bgp_evpn_df_mark(EVENT_ARG(event));
}

/* The next look at es in rest ms, for the wait of an EVI or the end of the beginning. 0: none. */
static void df_wait_arm(struct bgp_evpn_es *es, unsigned int rest)
{
	event_cancel(&es->t_df_wait);
	if (rest)
		event_add_timer_msec(bm->master, df_wait_over, es, MAX(rest, DF_WAIT_GATHER_MS),
				     &es->t_df_wait);
}

struct df_word {
	struct bgp_evpn_es_evi *es_evi;
	enum evpn_df_word word;
	/* it is in a message */
	bool encoded;
};

/* The seconds for which zebra keeps the words of a node that is alone, behind this bgpd's end. */
static uint16_t df_keep_sec(const struct bgp *bgp)
{
	return MIN(bgp->rib_stale_time, EVPN_DF_KEEP_SEC);
}

/* In a message without a word: the words of before stand, and it counts for them too. */
void bgp_evpn_df_keep_say(const struct bgp *bgp)
{
	struct stream *s = bgp_zclient ? bgp_zclient->obuf : NULL;
	const esi_t of_all = {};

	if (!s || bm->terminating || bgp != bgp_get_evpn() || !bgp_zebra_evpn_connected())
		return;
	stream_reset(s);
	zclient_create_header(s, ZEBRA_EVPN_ES_ROLE, bgp->vrf_id);
	stream_put(s, &of_all, sizeof(of_all));
	stream_putw(s, df_keep_sec(bgp));
	stream_putw(s, 0);
	stream_putw_at(s, 0, stream_get_endp(s));
	zclient_send_message(bgp_zclient);
}

/*
 * Say words, of EVIs of es, with as many in a message as fit. False: not all of
 * them went out. A word that did is told, also one that waits in the socket's buffer.
 * No other one is: its EVI has no bridge domain in the configuration, and the commit
 * that brings one asks for the pass.
 */
/*
 * The words that waited in front of the socket are in it, or went with the connection:
 * then zebra names what it has again.
 */
static struct event *t_df_buffer;

static void df_buffer_look(struct event *event)
{
	struct bgp_evpn_es *es;
	struct listnode *node;
	bool out = false;

	if (!bgp_mh_info)
		return;
	for (ALL_LIST_ELEMENTS_RO(bgp_mh_info->local_es_list, node, es)) {
		if (!es->df_buffered)
			continue;
		if (bgp_zebra_evpn_mark_out(es->df_buffered)) {
			es->df_buffered = 0;
			out = true;
		} else
			event_add_timer_msec(bm->master, df_buffer_look, NULL, DF_BUFFER_LOOK_MS,
					     &t_df_buffer);
	}
	if (out)
		bgp_evpn_df_ask();
}

static bool df_say(struct bgp_evpn_es *es, struct df_word *words)
{
	struct bgp *bgp = bgp_evpn_local_es_bgp(es);
	struct stream *s = bgp_zclient->obuf;
	unsigned int from = 0, at = 0;
	struct zapi_evpn_es_role role;
	enum zclient_send_status sent;
	unsigned int count;
	size_t count_at;
	bool all = true, old;

	while (from < darr_len(words)) {
		stream_reset(s);
		zclient_create_header(s, ZEBRA_EVPN_ES_ROLE, bgp->vrf_id);
		stream_put(s, &es->esi, sizeof(es->esi));
		stream_putw(s, df_keep_sec(bgp));
		count_at = stream_get_endp(s);
		stream_putw(s, 0);
		count = 0;
		old = false;
		for (at = from; at < darr_len(words) && at - from < UINT16_MAX &&
				STREAM_WRITEABLE(s) >= ZAPI_EVPN_ES_ROLE_MAX;
		     at++) {
			const struct bgp_evpn_es_evi *es_evi = words[at].es_evi;

			words[at].encoded = bgp_model_evpn_vni_name(es_evi->vpn->vni, &role.name);
			if (!words[at].encoded) {
				all = false;
				continue;
			}
			role.number = evpn_df_life(es->df_number, es_evi->df.number);
			role.word = words[at].word;
			old |= evpn_df_unsaid(&es_evi->df);
			zapi_evpn_es_role_encode(s, &role);
			count++;
		}
		stream_putw_at(s, count_at, count);
		stream_putw_at(s, 0, stream_get_endp(s));
		if (BGP_DEBUG(evpn_mh, EVPN_MH_ES))
			zlog_debug("Tx %u words of the election at ES %s", count, es->esi_str);
		sent = count ? zclient_send_message(bgp_zclient) : ZCLIENT_SEND_SUCCESS;
		if (sent == ZCLIENT_SEND_FAILURE)
			return false;
		if (sent == ZCLIENT_SEND_BUFFERED && old) {
			es->df_buffered = bgp_zebra_evpn_mark();
			event_add_timer_msec(bm->master, df_buffer_look, NULL, DF_BUFFER_LOOK_MS,
					     &t_df_buffer);
		}
		for (; from < at; from++)
			if (words[from].encoded)
				evpn_df_teller_told(&words[from].es_evi->df, words[from].word);
	}
	return all;
}

/* Whether the members m elect this node for the EVI, and whether it stands for it. */
static bool df_elected(const struct bgp_evpn_es_evi *es_evi, struct df_members *m, bool *stands)
{
	const struct bgp_evpn_df_conf *conf = bgp_evpn_df_conf_find(&es_evi->es->esi);
	const uint32_t v = df_evi_number(es_evi);
	struct evpn_df_answer answer;

	df_members_look(m, es_evi);
	answer = df_elect(es_evi->es, m, v, conf && df_conf_lowest(conf, v));
	*stands = m->own != EVPN_DF_NONE && (m->members[m->own].routes || !answer.ac_df);
	return m->own != EVPN_DF_NONE && answer.forwarder == m->own;
}

static enum evpn_df_word df_word_by(bool elected)
{
	return elected ? EVPN_DF_WORD_FORWARDER : EVPN_DF_WORD_NOT;
}

/* All neighbors have told all they have (bgp_evpn_df_neighbors_look()). */
static bool df_neighbors_told;

/* What the words of a segment stand on, but for what is each EVI's own. */
static struct evpn_df_tell_facts df_tell_facts(const struct bgp_evpn_es *es)
{
	return (struct evpn_df_tell_facts){
		.stale = CHECK_FLAG(es->flags, BGP_EVPNES_ZEBRA_STALE),
		.rd_awaited = !(es->es_base_frag && es->es_base_frag->rd_held) &&
			      bgp_model_evpn_rd_pass_waits(),
		.table_waits = df_table_waits(es),
		.returns = es->df_back,
	};
}

static struct evpn_df_tell_facts df_evi_tell_facts(const struct evpn_df_tell_facts *segment,
						   const struct bgp_evpn_es_evi *es_evi,
						   const struct df_members *m)
{
	struct evpn_df_tell_facts facts = *segment;

	facts.stale |= !!CHECK_FLAG(es_evi->flags, BGP_EVPNES_EVI_ZEBRA_STALE);
	facts.import_waits = m->ac_df && bgp_evpn_import_waits(es_evi->vpn);
	facts.wait = es_evi->df_wait.wait;
	facts.other = m->other;
	facts.sure = df_neighbors_told && !bgp_evpn_import_waits(es_evi->vpn);
	return facts;
}

static void df_evi_mark(struct bgp_evpn_es_evi *es_evi)
{
	if (!bgp_evpn_df_marks_anywhere(es_evi))
		bgp_evpn_df_marks_add_tail(&es_evi->es->df_marks, es_evi);
}

static void df_evi_unmark(struct bgp_evpn_es_evi *es_evi)
{
	if (bgp_evpn_df_marks_anywhere(es_evi))
		bgp_evpn_df_marks_del(&es_evi->es->df_marks, es_evi);
}

void bgp_evpn_df_es_new(struct bgp_evpn_es *es)
{
	bgp_evpn_df_marks_init(&es->df_marks);
}

void bgp_evpn_df_es_free(struct bgp_evpn_es *es)
{
	bgp_evpn_df_marks_fini(&es->df_marks);
}

void bgp_evpn_df_evi_free(struct bgp_evpn_es_evi *es_evi)
{
	df_evi_unmark(es_evi);
}

/* ------------------------------------------------------------------ */
/* what this node says of itself                                      */
/* ------------------------------------------------------------------ */

bool bgp_evpn_df_own_waits(const struct bgp_evpn_es *es)
{
	const struct bgp_evpn_df_conf *conf = bgp_evpn_df_conf_find(&es->esi);

	return conf && conf->non_revertive && es->df_own.state == EVPN_DF_OWN_AWAY;
}

static void df_back_ends(struct bgp_evpn_es *es)
{
	es->df_back = 0;
	event_cancel(&es->t_df_back);
}

void bgp_evpn_df_own_out(struct bgp_evpn_es *es)
{
	/* the wait goes on behind the route that says so */
	if (es->df_own.state == EVPN_DF_OWN_WAITS)
		return;
	df_back_ends(es);
	if (es->df_own.state == EVPN_DF_OWN_AWAY)
		es->df_own.state = EVPN_DF_OWN_CONFIGURED;
}

void bgp_evpn_df_own_away(struct bgp_evpn_es *es)
{
	/* it can be the forwarder already, and is none while its route could not be out */
	if (es->df_back)
		bgp_evpn_df_mark(es);
	df_back_ends(es);
	es->df_own = (struct evpn_df_own){};
	if (df_eor_held)
		df_pass_ask();
}

static void df_back_over(struct event *event)
{
	bgp_evpn_df_mark(EVENT_ARG(event));
}

/* It could be out from now on: a node that took the role before has said so by then. */
void bgp_evpn_df_own_ask(struct bgp_evpn_es *es)
{
	if (es->df_back)
		return;
	es->df_back = df_now();
	event_add_timer_msec(bm->master, df_back_over, es, EVPN_DF_WAIT_MS, &es->t_df_back);
	bgp_evpn_df_mark(es);
}

/* zebra holds a word from before for an EVI of es, and this bgpd has not said its own. */
static bool df_es_unsaid(const struct bgp_evpn_es *es)
{
	const struct bgp_evpn_es_evi *es_evi;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(es->es_evi_list, node, es_evi))
		if (CHECK_FLAG(es_evi->flags, BGP_EVPNES_EVI_LOCAL) && evpn_df_unsaid(&es_evi->df))
			return true;
	return false;
}

/*
 * Whether the ES route is held (evpn_df_old_stands()). Whatever ends one of the facts asks
 * for the pass, which looks at each segment that waits to be back: the end of the replay,
 * a word that got out, an EVI that goes, the end of the restart at zebra.
 */
static bool df_old_stands(const struct bgp_evpn_es *es)
{
	const struct evpn_df_old_facts facts = {
		.connected = bgp_zebra_evpn_connected(),
		.replay_open = bgp_model_evpn_replay_names(),
		.unsaid = df_es_unsaid(es),
		.buffered = es->df_buffered,
	};

	return evpn_df_old_stands(&facts);
}

/*
 * The step of this node by what the others say. The settle asks for it where the ES route
 * comes back, and sends what it says.
 */
static void df_own_look(struct bgp_evpn_es *es, bool conf_changed)
{
	const struct bgp_evpn_df_conf *conf = bgp_evpn_df_conf_find(&es->esi);
	struct evpn_df_own_facts facts = {
		.may_be_out = true,
		.knows_others = bgp_evpn_first_routes_in() && es->df_back &&
				df_now() - es->df_back >= EVPN_DF_WAIT_MS,
		.conf_changed = conf_changed,
		.old_stands = es->df_own.state == EVPN_DF_OWN_AWAY && df_old_stands(es),
		.originator = es->originator_ip,
	};
	struct evpn_df_member *others = NULL;
	struct evpn_df_own_conf own_conf;
	struct evpn_df_own own;
	struct df_members m;

	/* one that is away and does not wait is not out, or goes out with what is configured */
	if (!conf || (es->df_own.state == EVPN_DF_OWN_AWAY && !es->df_back) ||
	    (es->df_own.state == EVPN_DF_OWN_CONFIGURED && !conf_changed))
		return;
	m = df_members_get(es);
	for (unsigned int i = 0; i < darr_len(m.members); i++)
		if (i != m.own)
			*darr_append(others) = m.members[i];
	facts.others = others;
	facts.count = darr_len(others);
	own_conf = df_own_conf(conf);
	own = evpn_df_own_step(&es->df_own, &own_conf, &facts);
	darr_free(others);
	df_members_free(&m);
	if (own.state == es->df_own.state && own.pref == es->df_own.pref)
		return;
	es->df_own = own;
	bgp_evpn_es_settle(es);
}

/* One look at a segment, or at some of its EVIs. */
struct df_look {
	struct bgp_evpn_es *es;
	struct df_members *m;
	struct evpn_df_tell_facts segment;
	bool connected;
	const struct evpn_df_received *received;
	uint64_t now;
	/* darr: what is said */
	struct df_word *words;
	/* the ms until the first wait of an EVI that was looked at is over, 0: none runs */
	unsigned int rest;
	/* zebra held a word that is said now */
	bool held;
};

static unsigned int df_sooner(unsigned int rest, unsigned int other)
{
	return !rest || (other && other < rest) ? other : rest;
}

/*
 * Compute the word of es_evi. One that is another one than before is said, or waits
 * until what holds it back is over.
 */
static void df_evi_look(struct df_look *look, struct bgp_evpn_es_evi *es_evi)
{
	struct evpn_df_tell_facts facts;
	struct df_word one = { .es_evi = es_evi };
	bool elected, stands;

	df_evi_unmark(es_evi);
	elected = df_elected(es_evi, look->m, &stands);
	evpn_df_wait_look(&es_evi->df_wait, &look->es->df_first, false, stands, look->received,
			  look->now);
	facts = df_evi_tell_facts(&look->segment, es_evi, look->m);
	one.word = evpn_df_due(&es_evi->df, &facts, df_word_by(elected));
	/*
	 * Closed for its wait alone, or by an import that could bring another node: the
	 * end of that asks again.
	 */
	es_evi->df_waits = (elected && !evpn_df_opens(one.word)) ||
			   bgp_evpn_import_waits(es_evi->vpn);
	if (one.word != es_evi->df.told) {
		if (look->connected && evpn_df_may_tell(&es_evi->df, &facts, one.word)) {
			look->held |= evpn_df_unsaid(&es_evi->df);
			darr_push(look->words, one);
		} else {
			es_evi->df_waits = true;
		}
	}
	look->es->df_waits |= es_evi->df_waits;
}

/* All EVIs, or those that are marked or wait. Whether the beginning is over needs each of them. */
static void df_look_through(struct df_look *look, bool all)
{
	struct bgp_evpn_es *es = look->es;
	unsigned int evis = 0, served = 0;
	struct bgp_evpn_es_evi *es_evi;
	struct listnode *node;

	es->df_waits = false;
	for (ALL_LIST_ELEMENTS_RO(es->es_evi_list, node, es_evi)) {
		if (!CHECK_FLAG(es_evi->flags, BGP_EVPNES_EVI_LOCAL))
			continue;
		if (all || es_evi->df_waits || bgp_evpn_df_marks_anywhere(es_evi))
			df_evi_look(look, es_evi);
		look->rest = df_sooner(look->rest, evpn_df_wait_rest(&es_evi->df_wait, look->now));
		evis++;
		served += es_evi->df_wait.wait == EVPN_DF_WAIT_OVER &&
			  !bgp_evpn_import_waits(es_evi->vpn);
	}
	evpn_df_first_end(&es->df_first, evis, served,
			  !look->segment.table_waits && !bgp_model_evpn_replay_open());
	es->df_waits |= es->df_first.wait == EVPN_DF_WAIT_RUNS;
	/* the beginning ends by its time too, where no EVI waits and nothing asks for a pass */
	df_wait_arm(es, df_sooner(look->rest, evpn_df_first_rest(&es->df_first, look->now)));
}

/* The marked EVIs alone: a route of one of thousands costs a look at one. */
static void df_look_at_marked(struct df_look *look)
{
	struct bgp_evpn_es *es = look->es;
	struct bgp_evpn_es_evi *es_evi;

	while ((es_evi = bgp_evpn_df_marks_first(&es->df_marks))) {
		df_evi_look(look, es_evi);
		look->rest = df_sooner(look->rest, evpn_df_wait_rest(&es_evi->df_wait, look->now));
	}
	/* the others have their times in the timer that runs */
	if (look->rest && (!event_is_scheduled(es->t_df_wait) ||
			   look->rest < event_timer_remain_msec(es->t_df_wait)))
		df_wait_arm(es, look->rest);
}

/*
 * Compute what zebra is to know of the EVIs of es, and say what is another word than
 * before. Without a zebra nothing is said, but the waits go on. Returns whether zebra
 * held a word that is said now.
 */
static bool df_tell_zebra(struct bgp_evpn_es *es, struct df_members *m, bool all, bool retry,
			  const struct evpn_df_received *received)
{
	struct df_look look = {
		.es = es,
		.m = m,
		.segment = df_tell_facts(es),
		.connected = bgp_zebra_evpn_connected(),
		.received = received,
		.now = df_now(),
	};

	const enum evpn_df_wait first = es->df_first.wait;

	/* also where all words are said: who counts is another one behind the wait */
	df_table_awaited |= look.segment.table_waits;
	evpn_df_first_look(&es->df_first, m->own != EVPN_DF_NONE,
			   !bgp_evpn_local_es_bgp(es)->main_peers_update_hold, look.now);
	if (all || retry || es->df_first.wait != first)
		df_look_through(&look, all);
	else
		df_look_at_marked(&look);
	/*
	 * A zebra that has just named the segment may have refused the peers, or
	 * not know them yet. It has to tell their frames apart before it opens.
	 */
	if (look.words && es->df_peers_due) {
		bgp_evpn_es_peers_say(es);
		es->df_peers_due = false;
	}
	if (look.words && !df_say(es, look.words))
		es->df_marked = true;
	darr_free(look.words);
	return look.held;
}

static bool df_session_up(const struct peer *peer)
{
	return peer_established(peer->connection) && peer->afc_nego[AFI_L2VPN][SAFI_EVPN];
}

/* What was read up to then is parsed, of each neighbor with EVPN. */
static uint64_t df_parsed_until(const struct bgp *bgp)
{
	const uint64_t now = df_now();
	const struct listnode *node;
	uint64_t until = now, left;
	struct peer *peer;

	for (ALL_LIST_ELEMENTS_RO(bgp->peer, node, peer)) {
		if (!df_session_up(peer))
			continue;
		frr_with_mutex (&peer->connection->io_mtx) {
			left = peer->connection->ibuf->count;
		}
		until = MIN(until, evpn_df_read_look(&peer->evpn_read,
						     peer->connection->packets_taken, left, now));
	}
	return until;
}

/*
 * One look at each marked segment, however many of its routes changed in this turn.
 * Between two of them the loop gets its turn.
 */
static void df_pass(struct event *event)
{
	struct bgp_evpn_es *es;
	struct listnode *node;
	struct df_members m;
	bool held = false, asked = false, all, retry, words_first;
	struct evpn_df_received received = { .until = UINT64_MAX };
	struct bgp *bgp = bgp_get_evpn();

	for (ALL_LIST_ELEMENTS_RO(bgp_mh_info->local_es_list, node, es)) {
		if (!es->df_marked && !es->df_retry && !bgp_evpn_df_marks_count(&es->df_marks))
			continue;
		if (event_should_yield(event)) {
			df_pass_ask();
			break;
		}
		all = es->df_marked;
		retry = es->df_retry;
		es->df_marked = es->df_retry = false;
		/*
		 * In front of the election, which is by what this node says from here on. Behind
		 * a graceful restart zebra hears first that the role is gone: with the new route
		 * another node takes it. Nobody waits for zebra to have done it, so both can
		 * forward for as long as at each other change of the role.
		 */
		words_first = es->df_own.state == EVPN_DF_OWN_AWAY && df_es_unsaid(es);
		if (!words_first)
			df_own_look(es, false);
		m = df_members_get(es);
		/* it is in the word of each EVI, whichever of them asked */
		all |= m.other != es->df_other || df_neighbors_told != es->df_sure;
		es->df_other = m.other;
		es->df_sure = df_neighbors_told;
		if (all)
			df_log(es, &m);
		/*
		 * An EVI waits for it in the beginning of its segment alone. One question in a
		 * pass: nothing is parsed or answered while it runs, and an EVI whose 3 s end
		 * behind the time of the question waits for the next one.
		 */
		if (!asked && bgp && es->df_first.wait == EVPN_DF_WAIT_RUNS) {
			received.until = df_parsed_until(bgp);
			/* behind that answer an ES or A-D route counts at once */
			received.owed = bgp_nht_election_waits_since(bgp);
			asked = true;
		}
		held |= df_tell_zebra(es, &m, all, retry, &received);
		df_members_free(&m);
		if (words_first)
			df_own_look(es, false);
	}
	/* the end of the restart waits for these words, and the End-of-RIB for the ES routes */
	if (held || df_eor_held)
		bgp_gr_words_ask();
}

static void df_pass_ask(void)
{
	if (bm->terminating || !bgp_mh_info)
		return;
	event_add_event(bm->master, df_pass, NULL, 0, &t_df_pass);
}

void bgp_evpn_df_ask(void)
{
	struct bgp_evpn_es *es;
	struct listnode *node;

	if (!bgp_mh_info)
		return;
	for (ALL_LIST_ELEMENTS_RO(bgp_mh_info->local_es_list, node, es))
		/* one that waits to be back can have no EVI that waits */
		es->df_retry |= es->df_waits || es->df_back;
	df_pass_ask();
}

void bgp_evpn_df_mark(struct bgp_evpn_es *es)
{
	if (!bgp_evpn_is_es_local(es))
		return;
	es->df_marked = true;
	df_pass_ask();
}

void bgp_evpn_df_mark_all(void)
{
	struct bgp_evpn_es *es;
	struct listnode *node;

	if (!bgp_mh_info)
		return;
	for (ALL_LIST_ELEMENTS_RO(bgp_mh_info->local_es_list, node, es))
		bgp_evpn_df_mark(es);
}

/* Whether one of them gave its End-of-RIB, and what came in front of it does not count yet. */
static bool df_neighbors_count(struct bgp *bgp)
{
	bool waits = false, open = false, asked = false, marker;
	const struct listnode *node;
	struct peer *peer;

	for (ALL_LIST_ELEMENTS_RO(bgp->peer, node, peer)) {
		marker = df_session_up(peer) && CHECK_FLAG(peer->af_sflags[AFI_L2VPN][SAFI_EVPN],
							   PEER_STATUS_EOR_RECEIVED);
		if (marker && !peer->evpn_told && !asked) {
			open = bgp_nht_election_waits_since(bgp);
			asked = true;
		}
		if (!df_session_up(peer))
			peer->evpn_read = (struct evpn_df_read){};
		peer->evpn_told = evpn_df_neighbor_told(peer->evpn_told, marker, open);
		waits |= marker && !peer->evpn_told;
	}
	return waits;
}

/* A neighbor that gives no End-of-RIB leaves it open whether it knows another node. */
static bool df_neighbors_have_told(const struct bgp *bgp)
{
	const struct listnode *node;
	const struct peer *peer;
	bool any = false;

	for (ALL_LIST_ELEMENTS_RO(bgp->peer, node, peer)) {
		if (!df_session_up(peer))
			continue;
		if (!peer->evpn_told)
			return false;
		any = true;
	}
	return any;
}

static struct event *t_df_neighbors;
/* who ends the work that is open tells nobody */
static struct event *t_df_neighbors_again;

static void df_neighbors_changed(struct event *event)
{
	bgp_evpn_df_neighbors_look();
}

void bgp_evpn_df_neighbors_look(void)
{
	struct bgp *bgp = bgp_get_evpn();
	const bool waits = bgp && df_neighbors_count(bgp);
	const bool told = bgp && df_neighbors_have_told(bgp);

	event_cancel(&t_df_neighbors_again);
	if (waits && !bm->terminating)
		event_add_timer_msec(bm->master, df_neighbors_changed, NULL, EVPN_DF_WORK_LOOK_MS,
				     &t_df_neighbors_again);
	bgp_evpn_first_routes_heed();
	if (told == df_neighbors_told)
		return;
	df_neighbors_told = told;
	bgp_evpn_df_mark_all();
}

void bgp_evpn_df_neighbors_ask(void)
{
	if (bm->terminating)
		return;
	event_add_event(bm->master, df_neighbors_changed, NULL, 0, &t_df_neighbors);
}

void bgp_evpn_df_instance_moved(void)
{
	const struct bgp *bgp = bgp_get_evpn();
	const struct listnode *node;
	struct peer *peer;

	if (bgp)
		for (ALL_LIST_ELEMENTS_RO(bgp->peer, node, peer))
			peer->evpn_told = false;
	bgp_evpn_first_routes_finish();
	df_neighbors_told = false;
	bgp_evpn_df_neighbors_look();
	bgp_evpn_df_mark_all();
}

void bgp_evpn_df_route_look(struct evpn_bd *vpn, const struct prefix_evpn *evp)
{
	struct bgp_evpn_es_evi *es_evi;
	struct bgp_evpn_es *es;

	if (evp->prefix.route_type != BGP_EVPN_AD_ROUTE)
		return;
	es = bgp_evpn_es_find(&evp->prefix.ead_addr.esi);
	if (!es || !bgp_evpn_is_es_local(es))
		return;
	es_evi = bgp_evpn_es_evi_find(es, vpn);
	if (!es_evi || !CHECK_FLAG(es_evi->flags, BGP_EVPNES_EVI_LOCAL))
		return;
	df_evi_mark(es_evi);
	df_pass_ask();
}

void bgp_evpn_df_bd_mark(struct evpn_bd *vpn)
{
	struct bgp_evpn_es_evi *es_evi;

	RB_FOREACH (es_evi, bgp_es_evi_rb_head, &vpn->es_evi_rb_tree)
		if (CHECK_FLAG(es_evi->flags, BGP_EVPNES_EVI_LOCAL))
			df_evi_mark(es_evi);
	df_pass_ask();
}

void bgp_evpn_df_table_look(bool waits)
{
	if (waits || !df_table_awaited)
		return;
	df_table_awaited = false;
	bgp_evpn_df_mark_all();
}

bool bgp_evpn_df_route_held(void)
{
	const bool open = !bgp_zebra_evpn_connected() || bgp_model_evpn_replay_names();
	const struct bgp_evpn_df_conf *conf;
	struct bgp_evpn_es *es;

	df_eor_held = false;
	darr_foreach_p (df_confs, conf) {
		if (!conf->non_revertive)
			continue;
		es = bgp_mh_info ? bgp_evpn_es_find(&conf->esi) : NULL;
		if (!es || !bgp_evpn_is_es_local(es))
			/* zebra can still name it, with a word from before */
			df_eor_held |= open;
		else if (es->df_own.state == EVPN_DF_OWN_AWAY)
			df_eor_held |= open || (CHECK_FLAG(es->flags, BGP_EVPNES_OPER_UP) &&
						df_old_stands(es));
	}
	return df_eor_held;
}

bool bgp_evpn_df_words_unsaid(void)
{
	const struct bgp_evpn_es *es;
	struct listnode *node;

	if (!bgp_mh_info)
		return false;
	for (ALL_LIST_ELEMENTS_RO(bgp_mh_info->local_es_list, node, es))
		if (df_es_unsaid(es))
			return true;
	return false;
}

/*
 * The end of bgpd takes nothing back: whether its words stay is what zebra
 * decides at the end of the session, as for all that it said.
 */
void bgp_evpn_df_evi_end(struct bgp_evpn_es_evi *es_evi)
{
	const struct df_word words[] = { { es_evi, EVPN_DF_WORD_NONE } };
	struct df_word *none = NULL;

	if (!bm->terminating && bgp_zebra_evpn_connected()) {
		darr_push(none, words[0]);
		df_say(es_evi->es, none);
		darr_free(none);
	}
	es_evi->df = (struct evpn_df_teller){};
	es_evi->df_wait = (struct evpn_df_timer){};
	df_evi_unmark(es_evi);
	/* its word can be the last one that held the ES route */
	if (es_evi->es->df_back)
		bgp_evpn_df_mark(es_evi->es);
	es_evi->df_waits = false;
	es_evi->df_vid = 0;
}

void bgp_evpn_df_finish(void)
{
	event_cancel(&t_df_pass);
	event_cancel(&t_df_buffer);
	event_cancel(&t_df_neighbors);
	event_cancel(&t_df_neighbors_again);
	bgp_evpn_first_routes_finish();
	df_neighbors_told = false;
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
	df_members_free(&m);
	return df_differs(&answer);
}

static json_object *df_caps_json(uint16_t caps)
{
	json_object *json = json_object_new_array();
	char name[BGP_EVPN_DF_NAME_LEN];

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
	char name[BGP_EVPN_DF_NAME_LEN];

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
					       bgp_evpn_df_alg_name(member->say.alg, name));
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
	json_object_string_add(json_mismatch, "inUse", bgp_evpn_df_alg_name(answer->alg, name));
	json_object_boolean_add(json_mismatch, "fallback", answer->reason != EVPN_DF_AGREED);
	json_object_boolean_add(json_mismatch, "acDfInUse", answer->ac_df);
	json_object_boolean_add(json_mismatch, "twoForwardersPossible", df_two_possible(m, answer));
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
	df_members_free(&m);
}

/* Whether this node's ES route is in the table, and what keeps it out. */
static const char *df_own_route(const struct bgp_evpn_es *es, const struct df_members *m)
{
	if (m->own != EVPN_DF_NONE)
		return "out";
	if (es->df_own.state == EVPN_DF_OWN_WAITS)
		return bgp_evpn_first_routes_in()
			       ? "out, takes no role yet, and waits for the ES routes of the others"
			       : "out, takes no role yet, and waits for the first routes of the neighbors";
	if (!bgp_evpn_df_conf_find(&es->esi))
		return "no entry";
	if (!CHECK_FLAG(es->flags, BGP_EVPNES_OPER_UP))
		return "down";
	if (CHECK_FLAG(es->flags, BGP_EVPNES_BYPASS))
		return "LACP bypass";
	if (!es->es_base_frag || !es->es_base_frag->rd_held)
		return "no RD";
	if (bgp_evpn_df_own_waits(es) && df_old_stands(es))
		return "back, zebra still has roles from before the restart";
	if (bgp_evpn_df_own_waits(es))
		return bgp_evpn_first_routes_in()
			       ? "back, and waits for the ES routes of the others"
			       : "back, and waits for the first routes of the neighbors";
	return "not yet";
}

static const char *df_wait_text(enum evpn_df_wait wait)
{
	switch (wait) {
	case EVPN_DF_WAIT_BEFORE:
		return "not begun";
	case EVPN_DF_WAIT_RUNS:
		return "runs";
	case EVPN_DF_WAIT_WORK:
		return "for what is received and does not count yet";
	case EVPN_DF_WAIT_OVER:
		return "over";
	}
	return "?";
}

static const char *df_hold_text(enum evpn_df_hold hold)
{
	switch (hold) {
	case EVPN_DF_HOLD_NONE:
		return "the next pass";
	case EVPN_DF_HOLD_STALE:
		return "zebra, which is new and has not named it again";
	case EVPN_DF_HOLD_RD:
		return "the RD of the segment";
	case EVPN_DF_HOLD_IMPORT:
		return "the import of the routes into its bridge domain";
	case EVPN_DF_HOLD_TABLE:
		return "the routes of the neighbors after a restart";
	case EVPN_DF_HOLD_WAIT:
		return "the routes of the other nodes of the segment";
	case EVPN_DF_HOLD_OWN:
		return "its own routes, it was alone before bgpd started";
	}
	return "?";
}

/* What keeps word from being said, or that nothing does. */
static const char *df_awaits(const struct bgp_evpn_es_evi *es_evi,
			     const struct evpn_df_tell_facts *facts, enum evpn_df_word word)
{
	const enum evpn_df_hold hold = evpn_df_hold(&es_evi->df, facts, word);
	struct zapi_evpn_name name;

	if (!bgp_zebra_evpn_connected())
		return "the connection to zebra";
	if (hold == EVPN_DF_HOLD_NONE && !bgp_model_evpn_vni_name(es_evi->vpn->vni, &name))
		return "its bridge domain in the configuration";
	return df_hold_text(hold);
}

/* The seconds until the table of the segments gives up what it waits for, 0: no timer runs. */
static unsigned long df_table_rest(const struct bgp_evpn_es *es)
{
	const struct graceful_restart_info *gr_info =
		&bgp_evpn_local_es_bgp(es)->gr_info[AFI_L2VPN][SAFI_EVPN];

	return MAX(event_timer_remain_second(gr_info->t_select_deferral),
		   event_timer_remain_second(gr_info->t_select_deferral_tier2));
}

#define FIRST_ROUTES_WHY_LEN 80

/* The wait of its EVIs in one: the longest one that runs, and the ms left of it. */
static enum evpn_df_wait df_wait_of(const struct bgp_evpn_es *es, unsigned int *rest)
{
	const struct bgp_evpn_es_evi *es_evi;
	const uint64_t now = df_now();
	struct listnode *node;
	bool work = false;

	*rest = 0;
	for (ALL_LIST_ELEMENTS_RO(es->es_evi_list, node, es_evi)) {
		if (es_evi->df_wait.wait == EVPN_DF_WAIT_WORK)
			work = true;
		else
			*rest = MAX(*rest, evpn_df_wait_rest(&es_evi->df_wait, now));
	}
	if (*rest)
		return EVPN_DF_WAIT_RUNS;
	if (work)
		return EVPN_DF_WAIT_WORK;
	return es->df_first.wait == EVPN_DF_WAIT_BEFORE ? EVPN_DF_WAIT_BEFORE : EVPN_DF_WAIT_OVER;
}

static void df_wait_json(const struct bgp_evpn_es *es, json_object *json)
{
	char why[FIRST_ROUTES_WHY_LEN];
	unsigned int rest;

	json_object_boolean_add(json, "firstRoutesIn", bgp_evpn_first_routes_in());
	bgp_evpn_first_routes_why(why, sizeof(why));
	if (why[0])
		json_object_string_add(json, "firstRoutesWait", why);
	json_object_string_add(json, "wait", df_wait_text(df_wait_of(es, &rest)));
	if (rest)
		json_object_int_add(json, "waitRemainingSec", (rest + 999) / 1000);
	json_object_boolean_add(json, "tableWaits", df_table_waits(es));
	if (df_table_rest(es))
		json_object_int_add(json, "tableRemainingSec", df_table_rest(es));
}

static void df_wait_show(struct vty *vty, const struct bgp_evpn_es *es)
{
	char why[FIRST_ROUTES_WHY_LEN];
	unsigned int rest;

	bgp_evpn_first_routes_why(why, sizeof(why));
	vty_out(vty, " First routes of the neighbors: %s\n", why[0] ? why : "in");
	vty_out(vty, " Wait for the other nodes: %s", df_wait_text(df_wait_of(es, &rest)));
	if (rest)
		vty_out(vty, ", %u s left", (rest + 999) / 1000);
	vty_out(vty, "\n");
	if (!df_table_waits(es))
		return;
	vty_out(vty, " Restart: the routes of the neighbors are awaited");
	if (df_table_rest(es))
		vty_out(vty, ", %lu s at most", df_table_rest(es));
	vty_out(vty, "\n");
}

/*
 * The other nodes that say Don't Preempt or do not, whichever is not as the setting of
 * this node: a state that is there in normal operation too, a node that took a preference
 * over does not say it. darr of the places in m.
 */
static unsigned int *df_dont_preempt_others(const struct bgp_evpn_df_conf *conf,
					    const struct df_members *m)
{
	unsigned int *others = NULL;

	if (!conf || !df_has_preference(conf))
		return NULL;
	for (unsigned int i = 0; i < darr_len(m->members); i++)
		if (i != m->own && conf->non_revertive != !!CHECK_FLAG(m->members[i].say.caps,
								       EVPN_DF_CAP_DONT_PREEMPT))
			*darr_append(others) = i;
	return others;
}

static void df_dont_preempt_json(const struct bgp_evpn_df_conf *conf, const struct df_members *m,
				 json_object *json)
{
	unsigned int *others = df_dont_preempt_others(conf, m), *i;
	json_object *json_list;

	if (!others)
		return;
	json_list = json_object_new_array();
	darr_foreach_p (others, i)
		json_array_string_addf(json_list, "%pIA", &m->members[*i].originator);
	json_object_object_add(json, conf->non_revertive ? "dontPreemptNotFrom" : "dontPreemptFrom",
			       json_list);
	darr_free(others);
}

static void df_dont_preempt_show(struct vty *vty, const struct bgp_evpn_df_conf *conf,
				 const struct df_members *m)
{
	unsigned int *others = df_dont_preempt_others(conf, m), *i;

	if (!others)
		return;
	vty_out(vty, conf->non_revertive ? "  no Don't Preempt from"
					 : "  Don't Preempt without non-revertive here, from");
	darr_foreach_p (others, i)
		vty_out(vty, "%s %pIA", i == others ? "" : ",", &m->members[*i].originator);
	vty_out(vty, "\n");
	darr_free(others);
}

void bgp_evpn_df_es_json(struct bgp_evpn_es *es, json_object *json)
{
	const struct bgp_evpn_df_conf *conf = bgp_evpn_df_conf_find(&es->esi);
	json_object *json_df, *json_list, *json_one;
	const struct bgp_evpn_df_range *range;
	struct evpn_df_answer answer;
	char name[BGP_EVPN_DF_NAME_LEN];
	struct df_members m;

	if (!bgp_evpn_is_es_local(es))
		return;
	m = df_members_get(es);
	answer = df_elect(es, &m, 0, false);
	json_df = json_object_new_object();
	if (conf) {
		json_object_string_add(json_df, "algorithm", bgp_evpn_df_alg_name(conf->alg, name));
		json_object_int_add(json_df, "preference", conf->pref);
		json_list = json_object_new_array();
		darr_foreach_p (conf->ranges, range) {
			json_one = json_object_new_object();
			json_object_int_add(json_one, "start", range->start);
			json_object_int_add(json_one, "end", range->end);
			json_object_array_add(json_list, json_one);
		}
		json_object_object_add(json_df, "lowestPreferenceRanges", json_list);
		if (df_ac_unsaid(conf))
			json_object_string_add(json_df, "acDfNotSaid", df_ac_unsaid(conf));
	}
	json_object_boolean_add(json_df, "acDfInUse", m.ac_df);
	json_object_string_add(json_df, "ownRoute", df_own_route(es, &m));
	json_object_boolean_add(json_df, "nonRevertive", conf && conf->non_revertive);
	json_object_boolean_add(json_df, "preferenceTaken", es->df_own.state == EVPN_DF_OWN_TAKEN);
	if (es->df_own.state == EVPN_DF_OWN_TAKEN || es->df_own.state == EVPN_DF_OWN_WAITS)
		json_object_int_add(json_df, "preferenceInUse", es->df_own.pref);
	df_dont_preempt_json(conf, &m, json_df);
	df_wait_json(es, json_df);
	if (answer.reason != EVPN_DF_NO_MEMBER)
		json_object_string_add(json_df, "inUse", bgp_evpn_df_alg_name(answer.alg, name));
	json_object_string_add(json_df, "reason", df_reason_text(answer.reason));
	json_list = json_object_new_array();
	for (unsigned int i = 0; i < darr_len(m.members); i++) {
		json_one = json_object_new_object();
		json_object_string_addf(json_one, "originator", "%pIA", &m.members[i].originator);
		json_object_boolean_add(json_one, "thisNode", i == m.own);
		json_object_string_add(json_one, "algorithm",
				       bgp_evpn_df_alg_name(m.members[i].say.alg, name));
		json_object_int_add(json_one, "preference", m.members[i].say.pref);
		json_object_object_add(json_one, "capabilities",
				       df_caps_json(m.members[i].say.caps));
		json_object_array_add(json_list, json_one);
	}
	json_object_object_add(json_df, "members", json_list);
	json_object_object_add(json, "election", json_df);
	df_members_free(&m);
}

/* The mismatch as text, by member: who says it and who does not. */
static void df_mismatch_show(struct vty *vty, const struct df_members *m,
			     const struct evpn_df_answer *answer)
{
	const struct evpn_df_member *member;
	char name[BGP_EVPN_DF_NAME_LEN];
	const char *sep = " ";

	if (!df_differs(answer))
		return;
	vty_out(vty, " Mismatch:");
	if (answer->reason == EVPN_DF_ALGS_DIFFER)
		darr_foreach_p (m->members, member) {
			vty_out(vty, "%s%pIA says %s", sep, &member->originator,
				bgp_evpn_df_alg_name(member->say.alg, name));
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
	vty_out(vty, " (%s: %s%s%s)\n", answer->reason == EVPN_DF_AGREED ? "kept" : "fallback",
		bgp_evpn_df_alg_name(answer->alg, name), answer->ac_df ? ", AC-DF is in use" : "",
		df_two_possible(m, answer) ? ", two nodes can forward" : "");
}

void bgp_evpn_df_es_show(struct vty *vty, struct bgp_evpn_es *es)
{
	const struct bgp_evpn_df_conf *conf = bgp_evpn_df_conf_find(&es->esi);
	const struct bgp_evpn_df_range *range;
	struct evpn_df_answer answer;
	char name[BGP_EVPN_DF_NAME_LEN];
	struct df_members m;

	if (!bgp_evpn_is_es_local(es))
		return;
	m = df_members_get(es);
	answer = df_elect(es, &m, 0, false);
	if (conf) {
		vty_out(vty, " Election configured: %s, preference %u%s\n",
			bgp_evpn_df_alg_name(conf->alg, name), conf->pref,
			df_has_preference(conf) ? "" : " (without effect)");
		if (conf->non_revertive)
			vty_out(vty, "  non-revertive%s\n",
				es->df_own.state == EVPN_DF_OWN_TAKEN
					? ": another node was in charge when this one came"
					: "");
		if (es->df_own.state == EVPN_DF_OWN_TAKEN)
			vty_out(vty, "  preference in use: %u, that of the node in charge\n",
				es->df_own.pref);
		if (es->df_own.state == EVPN_DF_OWN_WAITS)
			vty_out(vty, "  preference in use: %u, no role is taken with it\n",
				es->df_own.pref);
		df_dont_preempt_show(vty, conf, &m);
		darr_foreach_p (conf->ranges, range)
			vty_out(vty, "  lowest preference for EVIs %u to %u\n", range->start,
				range->end);
		if (conf->ranges)
			vty_out(vty, "  the ranges of the other nodes are not known\n");
	}
	vty_out(vty, " Election in use: %s (%s)\n",
		answer.reason == EVPN_DF_NO_MEMBER ? "-" : bgp_evpn_df_alg_name(answer.alg, name),
		df_reason_text(answer.reason));
	vty_out(vty, " AC-DF: %s%s%s\n", m.ac_df ? "in use" : "not in use",
		conf && df_ac_unsaid(conf) ? ", not said by this node: " : "",
		conf && df_ac_unsaid(conf) ? df_ac_unsaid(conf) : "");
	vty_out(vty, " Own ES route: %s\n", df_own_route(es, &m));
	df_wait_show(vty, es);
	df_mismatch_show(vty, &m, &answer);
	for (unsigned int i = 0; i < darr_len(m.members); i++) {
		vty_out(vty, "  %pIA%s: %s, preference %u, capabilities", &m.members[i].originator,
			i == m.own ? " (this node)" : "",
			bgp_evpn_df_alg_name(m.members[i].say.alg, name), m.members[i].say.pref);
		if (!m.members[i].say.caps)
			vty_out(vty, " none");
		for (unsigned int bit = 0; bit < DF_BITS; bit++)
			if (CHECK_FLAG(m.members[i].say.caps, df_bit(bit)))
				vty_out(vty, " %s", df_bit_name(bit, name));
		vty_out(vty, "\n");
	}
	df_members_free(&m);
}

static const char *df_told_text(const struct evpn_df_teller *teller)
{
	switch (teller->told) {
	case EVPN_DF_WORD_FORWARDER:
	case EVPN_DF_WORD_ALONE:
		return "forwarder";
	case EVPN_DF_WORD_OPEN:
		return "forwarder, alone";
	case EVPN_DF_WORD_NOT:
		return "not forwarder";
	case EVPN_DF_WORD_NONE:
		break;
	}
	return teller->older != EVPN_DF_OLDER_NONE
		       ? "nothing yet, it keeps what it was told before the restart"
		       : "nothing yet";
}

/* What zebra was told last, for which life, and what another word waits for. */
static void df_told_show(struct vty *vty, const struct bgp_evpn_es_evi *es_evi,
			 struct df_members *m, json_object *json)
{
	const struct evpn_df_tell_facts segment = df_tell_facts(es_evi->es);
	const struct evpn_df_tell_facts facts = df_evi_tell_facts(&segment, es_evi, m);
	const uint64_t number = evpn_df_life(es_evi->es->df_number, es_evi->df.number);
	const bool alone = es_evi->df.told == EVPN_DF_WORD_ALONE;
	const char *awaits = NULL;
	enum evpn_df_word word;
	bool stands;

	word = evpn_df_due(&es_evi->df, &facts, df_word_by(df_elected(es_evi, m, &stands)));
	if (word != es_evi->df.told)
		awaits = df_awaits(es_evi, &facts, word);
	if (json) {
		json_object_string_add(json, "told", df_told_text(&es_evi->df));
		json_object_boolean_add(json, "toldAlone", alone);
		json_object_int_add(json, "toldNumber", number);
		if (awaits)
			json_object_string_add(json, "waitsFor", awaits);
		return;
	}
	vty_out(vty, " Told zebra: %s%s, number %" PRIu64, df_told_text(&es_evi->df),
		alone ? ", alone" : "", number);
	if (awaits)
		vty_out(vty, ", waits for %s", awaits);
	vty_out(vty, "\n");
}

/*
 * Who stands for the EVI, and which route of one that does not is missing. Of one whose
 * routes are not known neither can be said, but that it stands where no route is asked for.
 */
static void df_stand_show(struct vty *vty, const struct bgp_evpn_es_evi *es_evi,
			  const struct df_members *m, json_object *json)
{
	json_object *json_list = json ? json_object_new_array() : NULL, *json_one;
	struct df_routes routes;
	bool stands, known;

	for (unsigned int i = 0; i < darr_len(m->members); i++) {
		routes = df_routes_of(es_evi, m, i);
		known = routes.seen != EVPN_DF_SEEN_UNKNOWN;
		stands = !m->ac_df || routes.seen == EVPN_DF_SEEN_BOTH;
		if (json) {
			json_one = json_object_new_object();
			json_object_string_addf(json_one, "originator", "%pIA",
						&m->members[i].originator);
			json_object_string_addf(json_one, "nextHop", "%pIA", &m->next_hops[i]);
			json_object_boolean_add(json_one, "routesKnown", known);
			if (known) {
				json_object_boolean_add(json_one, "adPerEs", routes.per_es);
				json_object_boolean_add(json_one, "adPerEvi", routes.per_evi);
			}
			if (known || stands)
				json_object_boolean_add(json_one, "stands", stands);
			json_object_array_add(json_list, json_one);
			continue;
		}
		if (!known) {
			vty_out(vty, "  %pIA%s routes not selected yet\n",
				&m->members[i].originator, stands ? " stands," : "");
			continue;
		}
		vty_out(vty, "  %pIA%s", &m->members[i].originator,
			stands ? " stands" : " does not stand");
		if (!routes.per_es || !routes.per_evi)
			vty_out(vty, ", no A-D route %s with next hop %pIA",
				routes.per_es	 ? "per EVI"
				: routes.per_evi ? "per ES"
						 : "per ES and none per EVI",
				&m->next_hops[i]);
		vty_out(vty, "\n");
	}
	if (json)
		json_object_object_add(json, "members", json_list);
}

void bgp_evpn_df_evi_show(struct vty *vty, struct bgp_evpn_es_evi *es_evi, json_object *json)
{
	const struct bgp_evpn_df_conf *conf = bgp_evpn_df_conf_find(&es_evi->es->esi);
	const uint32_t v = df_evi_number(es_evi);
	const bool lowest = conf && df_conf_lowest(conf, v);
	struct evpn_df_answer answer;
	json_object *json_df;
	char name[BGP_EVPN_DF_NAME_LEN];
	struct df_members m;

	if (!bgp_evpn_is_es_local(es_evi->es) || !CHECK_FLAG(es_evi->flags, BGP_EVPNES_EVI_LOCAL))
		return;
	m = df_members_get(es_evi->es);
	df_members_look(&m, es_evi);
	answer = df_elect(es_evi->es, &m, v, lowest);
	if (json) {
		json_df = json_object_new_object();
		if (v) {
			json_object_int_add(json_df, "number", v);
			json_object_boolean_add(json_df, "lowestPreferenceRange", lowest);
		}
		if (answer.reason != EVPN_DF_NO_MEMBER)
			json_object_string_add(json_df, "inUse",
					       bgp_evpn_df_alg_name(answer.alg, name));
		if (answer.forwarder != EVPN_DF_NONE)
			json_object_string_addf(json_df, "primary", "%pIA",
						&m.members[answer.forwarder].originator);
		if (answer.backup != EVPN_DF_NONE)
			json_object_string_addf(json_df, "backup", "%pIA",
						&m.members[answer.backup].originator);
		df_stand_show(vty, es_evi, &m, json_df);
		df_told_show(vty, es_evi, &m, json_df);
		json_object_object_add(json, "election", json_df);
	} else {
		vty_out(vty, " Election:");
		if (v)
			vty_out(vty, " EVI %u,", v);
		if (answer.reason == EVPN_DF_NO_MEMBER)
			vty_out(vty, " %s", df_reason_text(answer.reason));
		else
			vty_out(vty, " by %s%s", bgp_evpn_df_alg_name(answer.alg, name),
				lowest && answer.alg == EVPN_DF_ALG_HIGHEST ? ", the lowest" : "");
		if (!v)
			vty_out(vty, ", without a number of its own it is elected as 0");
		if (answer.forwarder != EVPN_DF_NONE)
			vty_out(vty, ", primary %pIA", &m.members[answer.forwarder].originator);
		if (answer.backup != EVPN_DF_NONE)
			vty_out(vty, ", backup %pIA", &m.members[answer.backup].originator);
		vty_out(vty, "\n");
		df_stand_show(vty, es_evi, &m, NULL);
		df_told_show(vty, es_evi, &m, NULL);
	}
	df_members_free(&m);
}
