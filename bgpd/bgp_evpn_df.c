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
#include "bgpd/bgp_evpn_farewell.h"
#include "bgpd/bgp_evpn_handover.h"
#include "bgpd/bgp_evpn_lease.h"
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
static void df_evi_mark(struct bgp_evpn_es_evi *es_evi);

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
	       one->port_active == two->port_active && one->port_mode == two->port_mode &&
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

static bool df_own_look(struct bgp_evpn_es *es, bool conf_changed);

enum evpn_es_entry bgp_evpn_df_entry(const esi_t *esi)
{
	const struct bgp_evpn_df_conf *conf = bgp_evpn_df_conf_find(esi);

	return conf ? conf->entry : EVPN_ES_ENTRY_ALL_ACTIVE;
}

/*
 * The mode is another one, or the segment is enabled: it begins anew. The others
 * have to hear of it, and to close, before a port of this node opens.
 */
static void df_begins_anew(struct bgp_evpn_es *es)
{
	struct bgp_evpn_es_evi *es_evi;
	struct listnode *node;

	es->df_first = es->port_wait = (struct evpn_df_timer){};
	for (ALL_LIST_ELEMENTS_RO(es->es_evi_list, node, es_evi))
		es_evi->df_wait = (struct evpn_df_timer){};
}

/* The local segment esi, NULL without one. Its port has it in one domain at most. */
static struct bgp_evpn_es *df_local_es(const esi_t *esi)
{
	struct bgp_evpn_attachment *att = NULL;
	struct bgp_evpn_es *es;

	while ((att = bgp_evpn_attachment_next(att))) {
		es = bgp_evpn_es_find(att->transport, esi);
		if (es && bgp_evpn_is_es_local(es))
			return es;
	}
	return NULL;
}

/* was, now: the two entries of the segment, NULL without one */
static void df_conf_changed(const struct bgp_evpn_df_conf *was, const struct bgp_evpn_df_conf *now)
{
	const esi_t *esi = now ? &now->esi : &was->esi;
	struct bgp_evpn_es *es = df_local_es(esi);

	if (!es)
		return;
	if (now && (!was || was->entry != now->entry))
		df_begins_anew(es);
	(void)df_own_look(es, !was || !now || !df_conf_same_say(was, now));
	bgp_evpn_es_settle(es);
	bgp_evpn_es_members_look(es);
	/* a range changes no route */
	bgp_evpn_df_mark(es);
}

static bool df_confs_single_active(const struct bgp_evpn_df_conf *confs)
{
	const struct bgp_evpn_df_conf *conf;

	darr_foreach_p (confs, conf)
		if (conf->entry == EVPN_ES_ENTRY_SINGLE_ACTIVE)
			return true;
	return false;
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
	bgp_evpn_lease_want(df_confs_single_active(confs));
	while (w < darr_len(was) || n < darr_len(confs)) {
		if (w == darr_len(was))
			order = 1;
		else if (n == darr_len(confs))
			order = -1;
		else
			order = df_conf_cmp(&was[w], &confs[n]);
		if (order || !df_conf_same(&was[w], &confs[n]))
			df_conf_changed(order > 0 ? NULL : &was[w], order < 0 ? NULL : &confs[n]);
		w += order <= 0;
		n += order >= 0;
	}
	if (df_eor_held)
		df_pass_ask();
	df_confs_free(was);
}

uint32_t bgp_evpn_df_evi_number(const struct bgp_evpn_es_evi *es_evi)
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
static const char *df_ac_unsaid(const struct bgp_evpn_es *es, const struct bgp_evpn_df_conf *conf)
{
	const struct bgp_evpn_settings *settings = bgp_evpn_es_settings(es);

	if (!conf->ac_influenced)
		return "ac-influenced is off";
	/* an EVI that goes at one node does not move the port (RFC 9786 section 3.5) */
	if (conf->port_active)
		return "mode port-active";
	if (conf->entry == EVPN_ES_ENTRY_SINGLE_ACTIVE)
		return NULL;
	if (!settings->enable_ead_evi_tx)
		return "ead-evi-send is off";
	if (!settings->enable_ead_evi_rx)
		return "ead-evi-receive is off";
	return NULL;
}

static bool df_has_preference(const struct bgp_evpn_df_conf *conf)
{
	return conf->alg == EVPN_DF_ALG_HIGHEST || conf->alg == EVPN_DF_ALG_LOWEST;
}

static bool df_same_say(const struct evpn_df_say *one, const struct evpn_df_say *two)
{
	return one->alg == two->alg && one->pref == two->pref && one->caps == two->caps;
}

bool bgp_evpn_df_one_forwarder(const struct bgp_evpn_es *es)
{
	return bgp_evpn_df_entry(&es->esi) == EVPN_ES_ENTRY_SINGLE_ACTIVE ||
	       (es->out.out && es->out.single_active);
}

static struct evpn_df_own_conf df_own_conf(const struct bgp_evpn_es *es,
					   const struct bgp_evpn_df_conf *conf)
{
	return (struct evpn_df_own_conf){
		.alg = conf->alg,
		.pref = conf->pref,
		.non_revertive = conf->non_revertive,
		.both_ends = darr_len(conf->ranges),
		.single_active = bgp_evpn_df_one_forwarder(es),
	};
}

/* What the ES route is to say by the settings and by what the others say. */
static struct evpn_df_say df_wished(const struct bgp_evpn_es *es)
{
	const struct bgp_evpn_df_conf *conf = bgp_evpn_df_conf_find(&es->esi);
	const struct evpn_df_own_conf own_conf = df_own_conf(es, conf);
	struct evpn_df_say say = evpn_df_own_say(&es->df_own, &own_conf);

	if (!df_ac_unsaid(es, conf))
		SET_FLAG(say.caps, EVPN_DF_CAP_AC_INFLUENCED);
	if (conf->port_active && conf->port_mode)
		SET_FLAG(say.caps, EVPN_DF_CAP_PORT_MODE);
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

static enum evpn_df_mode df_entry_mode(enum evpn_es_entry entry)
{
	return entry == EVPN_ES_ENTRY_SINGLE_ACTIVE ? EVPN_DF_MODE_SINGLE_ACTIVE
						    : EVPN_DF_MODE_ALL_ACTIVE;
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
	/* darr, what each says of the mode, in whatever EVI it was heard */
	enum evpn_df_mode *modes;
	/* darr, the attribute that says so: its route per ES has the same one in each EVI */
	const struct attr **said_in;
	/* it was asked for in each EVI */
	bool asked_all;
	/* this node's route is to say something else than it does */
	bool changes;
	struct evpn_df_say wished;
};

static bool df_table_waits(const struct bgp_evpn_es *es)
{
	return bgp_gr_table_waits(bgp_evpn_local_es_bgp(es), AFI_L2VPN, SAFI_EVPN);
}

static void df_members_free(struct df_members *m)
{
	darr_free(m->members);
	darr_free(m->next_hops);
	darr_free(m->modes);
	darr_free(m->said_in);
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
	bool port_mode = true;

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
		port_mode &= !!CHECK_FLAG(member->say.caps, EVPN_DF_CAP_PORT_MODE);
		evpn_type1_prefix_vni_ip_copy(&key, p, pi->attr);
		*darr_append(m.next_hops) = key.prefix.ead_addr.ip;
		darr_push(m.modes, EVPN_DF_MODE_UNHEARD);
		darr_push(m.said_in, NULL);
	}
	/* as evpn_df_elect() has it */
	m.ac_df &= !port_mode;
	if (m.own != EVPN_DF_NONE) {
		m.modes[m.own] = df_entry_mode(bgp_evpn_df_entry(&es->esi));
		if (bgp_evpn_df_conf_find(&es->esi) && es->df_own.state != EVPN_DF_OWN_AWAY) {
			m.wished = df_wished(es);
			m.changes = !df_same_say(&m.wished, &es->df_said);
		}
	}
	m.other = darr_len(m.members) > (m.own != EVPN_DF_NONE) || listcount(es->es_vtep_list);
	return m;
}

/* The two Ethernet A-D routes by which a member stands for an EVI. */
struct df_routes {
	bool per_es;
	bool per_evi;
	enum evpn_df_seen seen;
	/* what the one per ES says */
	enum evpn_df_mode mode;
};

/* The route of another node that is selected in the table of the bridge domain of es_evi. */
static const struct bgp_path_info *df_route_here(const struct bgp_evpn_es_evi *es_evi,
						 uint32_t tag, const struct ipaddr *next_hop)
{
	const struct bgp_path_info *pi;
	struct bgp_dest *dest;
	struct prefix_evpn p;

	build_evpn_type1_prefix(&p, tag, &es_evi->es->esi, *next_hop);
	dest = bgp_node_lookup(es_evi->vpn->ip_table, (const struct prefix *)&p);
	if (!dest)
		return NULL;
	pi = bgp_dest_selected(dest);
	bgp_dest_unlock_node(dest);
	return pi && !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED) ? pi : NULL;
}

/* The mode in the route per ES of member i, of whichever EVI it is. */
static enum evpn_df_mode df_mode_said(struct df_members *m, unsigned int i, const struct attr *attr)
{
	if (m->said_in[i] != attr) {
		m->said_in[i] = attr;
		m->modes[i] = bgp_attr_esi_single_active(attr) ? EVPN_DF_MODE_SINGLE_ACTIVE
							       : EVPN_DF_MODE_ALL_ACTIVE;
	}
	return m->modes[i];
}

/*
 * What member i has for the EVI. This node's own are out, whether its own bridge
 * domain imports them or not: a route is out when what it is of holds its RD, and the one
 * per ES only when the host takes frames from the port too. The others go by it as well.
 */
static struct df_routes df_routes_of(const struct bgp_evpn_es_evi *es_evi, struct df_members *m,
				     unsigned int i)
{
	const struct bgp_path_info *per_es;
	struct df_routes routes;

	if (i == m->own) {
		routes.per_es = es_evi->es_frag && es_evi->es_frag->rd_held &&
				!CHECK_FLAG(es_evi->es->flags, BGP_EVPNES_WAITS);
		routes.per_evi = CHECK_FLAG(es_evi->es->flags, BGP_EVPNES_ADV_EVI) &&
				 evpn_bd_is_live(es_evi->vpn) && evpn_bd_held_rd(es_evi->vpn) &&
				 !bgp_evpn_handover_first_waits(es_evi);
		routes.mode = m->modes[i];
	} else {
		per_es = df_route_here(es_evi, BGP_EVPN_AD_ES_ETH_TAG, &m->next_hops[i]);
		routes.per_es = per_es;
		routes.per_evi = df_route_here(es_evi, BGP_EVPN_AD_EVI_ETH_TAG, &m->next_hops[i]);
		routes.mode = per_es ? df_mode_said(m, i, per_es->attr) : EVPN_DF_MODE_UNHEARD;
	}
	routes.seen = evpn_df_seen(routes.per_es, routes.per_evi, m->table_waits && i != m->own);
	return routes;
}

/*
 * The members as they are for one EVI: the mode of each, and whether it stands. One that said
 * goodbye does not, its route is about to go. Without AC-DF their routes do not count for
 * that, nor what they say with them. Returns those of this node.
 */
static struct df_routes df_members_look(struct df_members *m, const struct bgp_evpn_es_evi *es_evi)
{
	struct df_routes routes, own = {};

	for (unsigned int i = 0; i < darr_len(m->members); i++) {
		routes = df_routes_of(es_evi, m, i);
		m->members[i].mode = routes.mode;
		m->members[i].routes = !m->ac_df || routes.seen != EVPN_DF_SEEN_NOT;
		if (i == m->own)
			own = routes;
		else if (m->ac_df && bgp_evpn_handover_has_left(es_evi, &m->next_hops[i]))
			m->members[i].routes = false;
	}
	return own;
}

/*
 * What each member says of the mode, for who reads it. A route per ES says one mode
 * for all its EVIs, so any EVI that both have tells it, and behind a look at all of them
 * nobody is asked again. Whether the port is closed for it is counted by EVI (df_find()).
 * Returns whether one differs.
 */
static bool df_modes_look(const struct bgp_evpn_es *es, struct df_members *m)
{
	const enum evpn_es_entry entry = bgp_evpn_df_entry(&es->esi);
	const struct bgp_evpn_es_evi *es_evi;
	bool differs = false;
	struct listnode *node;

	for (unsigned int i = 0; i < darr_len(m->members); i++) {
		for (ALL_LIST_ELEMENTS_RO(es->es_evi_list, node, es_evi)) {
			if (m->asked_all || m->modes[i] != EVPN_DF_MODE_UNHEARD)
				break;
			if (CHECK_FLAG(es_evi->flags, BGP_EVPNES_EVI_LOCAL))
				df_routes_of(es_evi, m, i);
		}
		differs |= m->modes[i] != EVPN_DF_MODE_UNHEARD &&
			   m->modes[i] != df_entry_mode(entry);
	}
	m->asked_all = true;
	return differs && entry != EVPN_ES_ENTRY_DISABLED;
}

static const char *df_mode_text(enum evpn_df_mode mode)
{
	switch (mode) {
	case EVPN_DF_MODE_UNHEARD:
		return "not heard";
	case EVPN_DF_MODE_ALL_ACTIVE:
		return "all-active";
	case EVPN_DF_MODE_SINGLE_ACTIVE:
		return "single-active";
	}
	return "?";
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

static int df_who(const struct df_members *m, const struct evpn_df_answer *answer)
{
	if (answer->forwarder == EVPN_DF_NONE)
		return EVPN_HO_NOBODY;
	return answer->forwarder == m->own ? EVPN_HO_SELF : (int)answer->forwarder;
}

/*
 * Who counts as elected while this node's route does not say yet what it is to say
 * (evpn_ho_winner()). wished: the answer is the one by what it is to say.
 */
static struct evpn_df_answer df_elect_both(const struct bgp_evpn_es *es, struct df_members *m,
					   uint32_t v, bool lowest, bool *wished)
{
	struct evpn_df_answer said = df_elect(es, m, v, lowest), other;
	struct evpn_df_say say;

	*wished = false;
	if (!m->changes)
		return said;
	say = m->members[m->own].say;
	m->members[m->own].say = m->wished;
	other = df_elect(es, m, v, lowest);
	m->members[m->own].say = say;
	*wished = evpn_ho_winner(df_who(m, &other), df_who(m, &said)) == df_who(m, &other);
	return *wished ? other : said;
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
	if (df_bit(bit) == EVPN_DF_CAP_PORT_MODE)
		return "port-mode";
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

/* The members with another mode than this node, behind *text (darr). differs: there is one. */
static void df_modes_text(const struct bgp_evpn_es *es, const struct df_members *m, bool differs,
			  char **text)
{
	const enum evpn_df_mode own = df_entry_mode(bgp_evpn_df_entry(&es->esi));

	if (!differs)
		return;
	for (unsigned int i = 0; i < darr_len(m->members); i++)
		if (m->modes[i] != EVPN_DF_MODE_UNHEARD && m->modes[i] != own)
			darr_in_strcatf(*text, "%s%pIA says %s, this node %s", *text ? "; " : "",
					&m->members[i].originator, df_mode_text(m->modes[i]),
					df_mode_text(own));
	darr_in_strcat(*text, own == EVPN_DF_MODE_ALL_ACTIVE
				      ? " (the port is closed)"
				      : " (closed for the EVIs that both have)");
}

/*
 * How the others differ from this node, NULL (no darr) if none does. Any
 * difference between two members is one between this node and one of them. A
 * piece for the algorithm and one for each capability that some node says and
 * another does not, each with the first member that differs in it and how many
 * more do: the show has all of them.
 */
static char *df_mismatch_text(const struct bgp_evpn_es *es, struct df_members *m,
			      const struct evpn_df_answer *answer)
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
	df_modes_text(es, m, df_modes_look(es, m), &text);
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

static void df_log(struct bgp_evpn_es *es, struct df_members *m)
{
	const struct evpn_df_answer answer = df_elect(es, m, 0, false);
	const bool member = m->own != EVPN_DF_NONE;
	char *mismatch = member ? df_mismatch_text(es, m, &answer) : NULL;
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

void bgp_evpn_df_es_add(struct bgp_evpn_es *es, uint64_t number, uint64_t newest, bool known)
{
	const bool same = known && es->df_number == number;
	struct bgp_evpn_es_evi *es_evi;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(es->es_evi_list, node, es_evi))
		evpn_df_teller_segment(&es_evi->df, same);
	es->df_number = number;
	es->df_newest = newest;
	if (!known) {
		es->df_peers_due = true;
		es->port_told_set = false;
	}
	bgp_evpn_df_mark(es);
}

void bgp_evpn_df_evi_add(struct bgp_evpn_es_evi *es_evi, const struct zapi_evpn_es_evi *told,
			 bool known)
{
	evpn_df_teller_add(&es_evi->df, told->number, told->older, known);
	es_evi->df_vid = told->vid;
	/* the others have nothing of it, and thousands can come one by one */
	df_evi_mark(es_evi);
	df_pass_ask();
}

static void df_pass_ask(void);

void bgp_evpn_df_newest(const struct bgp *bgp, const esi_t *esi, uint64_t newest)
{
	struct bgp_evpn_es *es = bgp_evpn_es_find(bgp, esi);

	if (!es || !bgp_evpn_is_es_local(es))
		return;
	es->df_newest = newest;
	/* the answers for the EVIs do not stand on it, that for the port does */
	es->df_port_marked = true;
	df_pass_ask();
}

void bgp_evpn_df_zebra_ends(struct bgp_evpn_es *es)
{
	es->df_newest = 0;
	/* what this node asks and says of its EVIs stands on a zebra that has them */
	bgp_evpn_df_mark(es);
}

void bgp_evpn_df_es_end(struct bgp_evpn_es *es)
{
	bgp_evpn_df_own_away(es);
	es->df_newest = 0;
	es->port_locked = false;
	es->port_told_set = false;
	es->port_facts = (struct evpn_port_facts){};
	es->port_wait = (struct evpn_df_timer){};
	es->df_marked = es->df_waits = es->df_retry = es->df_port_marked = false;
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
/* a word, or what may open at all, stands on the table to be complete */
static bool df_table_awaited;

/* What an entry says once its segment is at the port, for the waits that begin with it. */
static const struct evpn_df_timer df_begun = { .wait = EVPN_DF_WAIT_RUNS };

/*
 * A neighbor without a session can be the node that serves. Where one node alone may be open
 * it is waited for as long as zebra holds the ports of a node that boots. A segment that all
 * have open does not ask for it: zebra holds its port, if it is to wait.
 */
static enum bgp_evpn_absent df_absent_wait(const struct bgp_evpn_es *es)
{
	return bgp_evpn_df_entry(&es->esi) == EVPN_ES_ENTRY_ALL_ACTIVE ? BGP_EVPN_ABSENT_SHORT
								       : BGP_EVPN_ABSENT_LONG;
}

/*
 * The peers of this node have sent what they had when its sessions began, and that is
 * in the tables of the bridge domains. So a port that opens has heard of an open one:
 * a node with an ES route and no A-D routes there does not serve the EVI, instead of
 * not being seen yet. Behind a restart it is so once the table has ended its wait.
 */
static enum evpn_first_routes df_first_routes(const struct bgp_evpn_es *es, bool table_waits)
{
	const enum evpn_first_routes state = bgp_evpn_first_routes(df_absent_wait(es));

	return table_waits ? MIN(state, EVPN_FIRST_ROUTES_HEARD) : state;
}

static uint64_t df_now(void)
{
	return monotime_ns() / 1000000;
}

/* A look at those whose time it is. The others have waits of their own. */
static void df_wait_over(struct event *event)
{
	struct bgp_evpn_es *es = EVENT_ARG(event);

	es->df_retry = true;
	df_pass_ask();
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
	/* of a single-active segment (bgp_evpn_handover_word()) */
	uint32_t count;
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
	const struct zapi_evpn_es_roles none = { .keep_sec = df_keep_sec(bgp) };

	if (!s || bm->terminating || !bgp->evpn_attachment || !bgp_zebra_evpn_connected())
		return;
	stream_reset(s);
	zclient_create_header(s, ZEBRA_EVPN_ES_ROLE, bgp->vrf_id);
	zapi_evpn_es_roles_encode(s, &none);
	stream_putw_at(s, 0, stream_get_endp(s));
	zclient_send_message(bgp_zclient);
}

/* Say the word for the port, unless zebra has it with all that it stands on. */
static bool df_say_port(struct bgp_evpn_es *es, enum evpn_port_word word, bool member)
{
	const struct zapi_evpn_es_port port = {
		.newest = es->df_newest,
		.word = word,
		.member = member,
		.shared = es->port_shared,
	};
	struct stream *s = bgp_zclient->obuf;

	/* the message that names the segment has a number, and the word is for one */
	if (!es->df_newest)
		return false;
	if (es->port_told_set && es->port_told.newest == port.newest &&
	    es->port_told.word == word && es->port_told.member == member &&
	    es->port_told.shared == port.shared)
		return true;
	stream_reset(s);
	zclient_create_header(s, ZEBRA_EVPN_ES_PORT, bgp_evpn_local_es_bgp(es)->vrf_id);
	stream_put(s, &es->esi, sizeof(es->esi));
	zapi_evpn_es_port_encode(s, &port);
	stream_putw_at(s, 0, stream_get_endp(s));
	if (BGP_DEBUG(evpn_mh, EVPN_MH_ES))
		zlog_debug("Tx port of ES %s: %s, number %" PRIu64 "%s%s", es->esi_str,
			   evpn_port_word_text(word), port.newest, member ? ", a member" : "",
			   port.shared ? ", its VLANs are shared" : "");
	if (zclient_send_message(bgp_zclient) == ZCLIENT_SEND_FAILURE)
		return false;
	es->port_told = port;
	es->port_told_set = true;
	return true;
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
	bool out = false;

	for (es = bgp_evpn_local_es_next(NULL); es; es = bgp_evpn_local_es_next(es)) {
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

/* breaks: that of bgp_evpn_lease_breaks() in front of what the words stand on */
static bool df_say(struct bgp_evpn_es *es, struct df_word *words, uint32_t breaks)
{
	struct bgp *bgp = bgp_evpn_local_es_bgp(es);
	const struct zapi_evpn_es_roles roles = {
		.esi = es->esi,
		.keep_sec = df_keep_sec(bgp),
		.breaks = breaks,
	};
	struct stream *s = bgp_zclient->obuf;
	unsigned int from = 0, at = 0;
	struct zapi_evpn_es_role role = {};
	enum zclient_send_status sent;
	unsigned int count;
	size_t count_at;
	bool all = true, old;

	while (from < darr_len(words)) {
		stream_reset(s);
		zclient_create_header(s, ZEBRA_EVPN_ES_ROLE, bgp->vrf_id);
		count_at = zapi_evpn_es_roles_encode(s, &roles);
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
			role.count = words[at].count;
			old |= evpn_df_unsaid(&es_evi->df);
			zapi_evpn_es_role_encode(s, &role);
			count++;
		}
		zapi_evpn_es_roles_count(s, count_at, count);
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
			if (words[from].encoded) {
				evpn_df_teller_told(&words[from].es_evi->df, words[from].word);
				bgp_evpn_handover_told(words[from].es_evi, words[from].count);
			}
	}
	return all;
}

/* What the pass finds for one EVI. */
struct df_finding {
	/* of an all-active segment */
	enum evpn_df_word word;
	/* of a single-active one: this node is elected, and what it is and knows lets it be open */
	bool elected;
	bool may;
	/* its wait goes on while this node stands for the EVI */
	bool stands;
	/* elected and other are by what this node's route is to say, and it does not yet */
	bool changes;
	/* another node says the other mode */
	bool differs;
	/* the number of the EVI decides who is elected */
	bool by_number;
	/* the next hop of another node that forwards, NULL without one */
	const struct ipaddr *other;
	/* the number it was elected by, and that this node is the backup */
	uint32_t number;
	bool backup;
};

/* What this node does for the EVI by the members m. */
static struct df_finding df_find(const struct bgp_evpn_es_evi *es_evi, struct df_members *m)
{
	const struct bgp_evpn_df_conf *conf = bgp_evpn_df_conf_find(&es_evi->es->esi);
	const uint32_t v = bgp_evpn_df_evi_number(es_evi);
	struct evpn_port_evi_facts facts = {
		.entry = bgp_evpn_df_entry(&es_evi->es->esi),
		.first_routes = df_first_routes(es_evi->es, m->table_waits),
		.open = es_evi->df.told == EVPN_DF_WORD_OPEN,
	};
	struct df_finding found = { .number = v };
	struct evpn_df_answer answer;
	struct df_routes own;

	facts.held = bgp_evpn_lease_may_open(facts.open);
	own = df_members_look(m, es_evi);
	answer = df_elect_both(es_evi->es, m, v, conf && df_conf_lowest(conf, v), &found.changes);
	/* a disabled segment closes by itself, whatever the others say */
	facts.differs = facts.entry != EVPN_ES_ENTRY_DISABLED &&
			evpn_df_modes_differ(m->members, darr_len(m->members), m->own,
					     df_entry_mode(facts.entry));
	found.differs = facts.differs;
	/* one node for the whole port is elected without a number */
	found.by_number = !answer.port_mode &&
			  (answer.alg == EVPN_DF_ALG_MODULO || answer.alg == EVPN_DF_ALG_HRW ||
			   (conf && darr_len(conf->ranges)));
	if (answer.forwarder != EVPN_DF_NONE && answer.forwarder != m->own)
		found.other = &m->next_hops[answer.forwarder];
	if (m->own != EVPN_DF_NONE) {
		facts.elected = answer.forwarder == m->own;
		found.may = es_evi->es->out_step.may &&
			    facts.entry == EVPN_ES_ENTRY_SINGLE_ACTIVE && !facts.differs &&
			    facts.held && evpn_port_evi_heard(&facts);
		found.backup = answer.backup == m->own;
		found.stands = m->members[m->own].routes;
		/* its wait begins with the last of what the others have to hear, and to say */
		if (facts.entry == EVPN_ES_ENTRY_SINGLE_ACTIVE)
			found.stands = own.per_es && own.per_evi && facts.held &&
				       evpn_port_evi_heard(&facts);
	}
	found.elected = facts.elected;
	found.word = evpn_port_evi_word(&facts);
	return found;
}

/* All neighbors have told all they have (bgp_evpn_df_neighbors_look()). */
static bool df_neighbors_told;

/* What the words of a segment stand on, but for what is each EVI's own. */
static struct evpn_df_tell_facts df_tell_facts(const struct bgp_evpn_es *es)
{
	const enum evpn_es_entry entry = bgp_evpn_df_entry(&es->esi);

	return (struct evpn_df_tell_facts){
		.single_active = entry == EVPN_ES_ENTRY_SINGLE_ACTIVE,
		.stale = CHECK_FLAG(es->flags, BGP_EVPNES_ZEBRA_STALE),
		.rd_awaited = !(es->es_base_frag && es->es_base_frag->rd_held) &&
			      bgp_model_evpn_rd_pass_waits(),
		.table_waits = df_table_waits(es),
		.returns = entry == EVPN_ES_ENTRY_ALL_ACTIVE && es->df_back,
	};
}

static struct evpn_df_tell_facts df_evi_tell_facts(const struct evpn_df_tell_facts *segment,
						   const struct bgp_evpn_es_evi *es_evi,
						   const struct df_members *m)
{
	struct evpn_df_tell_facts facts = *segment;

	facts.stale |= !!CHECK_FLAG(es_evi->flags, BGP_EVPNES_EVI_ZEBRA_STALE);
	/* who else has the EVI, and the mode it says, are in the table of the bridge domain */
	facts.import_waits = (m->ac_df || facts.single_active) &&
			     bgp_evpn_import_waits(es_evi->vpn);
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

void bgp_evpn_df_evi_ask(struct bgp_evpn_es_evi *es_evi)
{
	df_evi_mark(es_evi);
	df_pass_ask();
}

void bgp_evpn_df_evi_waits_anew(struct bgp_evpn_es_evi *es_evi)
{
	es_evi->df_wait = (struct evpn_df_timer){};
	bgp_evpn_df_evi_ask(es_evi);
}

bool bgp_evpn_df_evi_closed(struct bgp_evpn_es_evi *es_evi, uint64_t number, uint32_t count)
{
	return number == evpn_df_life(es_evi->es->df_number, es_evi->df.number) &&
	       bgp_evpn_handover_closed(es_evi, count);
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

/*
 * What the ES route is to say is not decided: this node is away, and does not know yet
 * whether another one is in charge, or can not open yet. The route waits for df_own_look().
 */
static bool df_own_waits(const struct bgp_evpn_es *es)
{
	const struct bgp_evpn_df_conf *conf = bgp_evpn_df_conf_find(&es->esi);

	return conf && (conf->non_revertive || bgp_evpn_df_one_forwarder(es)) &&
	       es->df_own.state == EVPN_DF_OWN_AWAY;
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
	/* the next route has another key or comes later: what this one said is no answer then */
	es->df_says = false;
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

/* What was received and may not count yet. */
struct df_received {
	struct evpn_df_received what;
	bool asked;
};

/*
 * For a wait that goes on. One question in a pass: nothing is parsed or answered while it
 * runs, and a wait whose 3 s end behind the time of the question goes on until the next one.
 */
static void df_received_look(struct df_received *received, const struct evpn_df_timer *wait)
{
	const struct bgp_evpn_attachment *att = bgp_evpn_attachment_next(NULL);

	if ((wait->wait != EVPN_DF_WAIT_RUNS && wait->wait != EVPN_DF_WAIT_WORK) ||
	    received->asked || !att)
		return;
	received->what.until = df_parsed_until(att->transport);
	/* behind that answer an ES or A-D route counts at once */
	received->what.owed = bgp_nht_election_waits_since(att->transport);
	received->asked = true;
}

/* What the word for the port stands on, but for the EVIs. rest: the ms of its wait, 0: over */
static struct evpn_port_facts df_port_look(struct bgp_evpn_es *es, bool connected, bool may_leave,
					   struct df_received *received, uint64_t now,
					   unsigned int *rest)
{
	struct evpn_port_facts facts = {
		.entry = bgp_evpn_df_entry(&es->esi),
		.replayed = connected && !bgp_model_evpn_replay_open(),
		.first_routes = df_first_routes(es, df_table_waits(es)),
	};

	df_received_look(received, &es->port_wait);
	evpn_df_wait_look(&es->port_wait, &df_begun, true,
			  facts.first_routes == EVPN_FIRST_ROUTES_IN && may_leave, &received->what,
			  now);
	*rest = evpn_df_wait_rest(&es->port_wait, now);
	/* without an entry nobody can say that the port may open, nor while the routes say the other mode */
	facts.waits = es->port_wait.wait != EVPN_DF_WAIT_OVER ||
		      !bgp_evpn_df_conf_find(&es->esi) ||
		      (bgp_evpn_df_one_forwarder(es) && !es->out_step.may);
	return facts;
}

/*
 * Say what is new: what closes the port or an EVI first, then what opens, and last
 * that the port is free, which stands on all of it. zebra reads it in this order.
 * Whether the word for the port was said now or before.
 */
static void df_say_all(struct bgp_evpn_es *es, enum evpn_port_word port, bool member,
		       struct df_word *closes, struct df_word *opens, uint32_t breaks)
{
	const bool shuts = port == EVPN_PORT_SHUT;
	bool said = !shuts || df_say_port(es, port, member), all;

	/*
	 * A zebra that has just named the segment may have refused the peers, or
	 * not know them yet. It has to tell their frames apart before it opens.
	 */
	if (es->df_peers_due && (closes || opens)) {
		bgp_evpn_es_peers_say(es);
		es->df_peers_due = false;
	}
	all = df_say(es, closes, breaks);
	all = df_say(es, opens, breaks) && all;
	if (!shuts)
		said = all && df_say_port(es, port, member);
	es->df_marked |= !all || !said;
}

static enum evpn_ho_port df_es_port(const struct bgp_evpn_es *es)
{
	if (bgp_evpn_df_one_forwarder(es) &&
	    (!bgp_zebra_evpn_connected() || bgp_model_evpn_replay_open() ||
	     CHECK_FLAG(es->flags, BGP_EVPNES_ZEBRA_STALE)))
		return EVPN_HO_PORT_UNKNOWN;
	return CHECK_FLAG(es->flags, BGP_EVPNES_OPER_UP) &&
			       !CHECK_FLAG(es->flags, BGP_EVPNES_BYPASS)
		       ? EVPN_HO_PORT_UP
		       : EVPN_HO_PORT_DOWN;
}

/*
 * The ES route is out or can come at once: the segment has an RD, its port is up and it is
 * enabled. Without that there is no role to decide, whatever the others say.
 */
static bool df_es_can_come(const struct bgp_evpn_es *es)
{
	return es->es_base_frag && es->es_base_frag->rd_held &&
	       df_es_port(es) == EVPN_HO_PORT_UP &&
	       bgp_evpn_df_entry(&es->esi) != EVPN_ES_ENTRY_DISABLED;
}

/*
 * The step of this node by what the others say, for the route that the settle or the step of
 * the segment sends behind it. The settle asks for it where the ES route comes back. Whether
 * the state is another one.
 */
static bool df_own_look(struct bgp_evpn_es *es, bool conf_changed)
{
	const struct bgp_evpn_df_conf *conf = bgp_evpn_df_conf_find(&es->esi);
	const bool one = bgp_evpn_df_one_forwarder(es);
	const bool time_over = es->df_back && df_now() - es->df_back >= EVPN_DF_WAIT_MS;
	struct evpn_df_own_facts facts = {
		.may_be_out = true,
		/* the port of one forwarder waits for the table too (df_first_routes()) */
		.knows_others = bgp_evpn_first_routes_in(df_absent_wait(es)) &&
				(time_over || (one && conf && !conf->non_revertive)) &&
				!(one && df_table_waits(es)),
		.cut = one && bgp_evpn_first_routes(df_absent_wait(es)) == EVPN_FIRST_ROUTES_NONE,
		.conf_changed = conf_changed,
		.old_stands = es->df_own.state == EVPN_DF_OWN_AWAY && df_old_stands(es),
		.originator = es->originator_ip,
	};
	struct evpn_df_member *others = NULL;
	struct evpn_df_own_conf own_conf;
	struct evpn_df_own own;
	struct df_members m;

	/* one that is away and does not wait is not out, or goes out with what is configured */
	if (!conf ||
	    (es->df_own.state == EVPN_DF_OWN_AWAY && !es->df_back && conf->non_revertive) ||
	    (es->df_own.state == EVPN_DF_OWN_AWAY && !es->df_back &&
	     (!one || !df_es_can_come(es))) ||
	    (es->df_own.state == EVPN_DF_OWN_CONFIGURED && !conf_changed && !facts.cut))
		return false;
	m = df_members_get(es);
	for (unsigned int i = 0; i < darr_len(m.members); i++)
		if (i != m.own)
			*darr_append(others) = m.members[i];
	facts.others = others;
	facts.count = darr_len(others);
	own_conf = df_own_conf(es, conf);
	own = evpn_df_own_step(&es->df_own, &own_conf, &facts);
	darr_free(others);
	df_members_free(&m);
	if (own.state == es->df_own.state && own.pref == es->df_own.pref)
		return false;
	/* it had a role, and waits from now on */
	if (own.state == EVPN_DF_OWN_WAITS && es->df_own.state != EVPN_DF_OWN_AWAY &&
	    es->df_own.state != EVPN_DF_OWN_WAITS)
		bgp_evpn_df_own_ask(es);
	es->df_own = own;
	return true;
}

/* ------------------------------------------------------------------ */
/* what the routes of a segment say                                   */
/* ------------------------------------------------------------------ */

bool bgp_evpn_df_es_ended(const struct bgp_evpn_es *es)
{
	return !CHECK_FLAG(es->flags, BGP_EVPNES_LOCAL) ||
	       CHECK_FLAG(es->flags, BGP_EVPNES_ENDS) || !bgp_evpn_df_conf_find(&es->esi);
}

static enum evpn_ho_evi df_evi_at_port(const struct bgp_evpn_es_evi *es_evi)
{
	if (!es_evi || !CHECK_FLAG(es_evi->flags, BGP_EVPNES_EVI_LOCAL))
		return EVPN_HO_EVI_GONE;
	return CHECK_FLAG(es_evi->flags, BGP_EVPNES_EVI_ZEBRA_STALE) ? EVPN_HO_EVI_UNKNOWN
								     : EVPN_HO_EVI_AT_PORT;
}

enum evpn_ho_use bgp_evpn_df_es_use(const struct bgp_evpn_es *es,
				    const struct bgp_evpn_es_evi *es_evi)
{
	const struct evpn_ho_es_facts facts = {
		.port = df_es_port(es),
		.disabled = bgp_evpn_df_entry(&es->esi) == EVPN_ES_ENTRY_DISABLED,
	};

	return evpn_ho_use(df_evi_at_port(es_evi), &facts);
}

/* An EVI at the port that is not known to be closed, NULL: there is none. */
static const struct bgp_evpn_es_evi *df_es_not_closed(const struct bgp_evpn_es *es)
{
	const struct bgp_evpn_es_evi *es_evi;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(es->es_evi_list, node, es_evi))
		if (CHECK_FLAG(es_evi->flags, BGP_EVPNES_EVI_LOCAL) &&
		    !bgp_evpn_handover_is_closed(es_evi))
			return es_evi;
	return NULL;
}

/* An EVI for which the ES route may not say yet what it is to say, NULL: there is none. */
static const struct bgp_evpn_es_evi *df_es_holds(const struct bgp_evpn_es *es)
{
	const struct bgp_evpn_es_evi *es_evi;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(es->es_evi_list, node, es_evi))
		if (bgp_evpn_handover_holds(es_evi))
			return es_evi;
	return NULL;
}

/*
 * The mode that the routes of es say is new, and one node forwards from now on. That is a
 * start: whether this node takes a role goes by what it knows now, not by when it took it.
 * Its ES route stays out, and says a preference without a role where it has to wait.
 */
static void df_own_anew(struct bgp_evpn_es *es)
{
	df_back_ends(es);
	bgp_evpn_df_own_ask(es);
	es->df_own = (struct evpn_df_own){ .state = EVPN_DF_OWN_WAITS };
	(void)df_own_look(es, false);
}

enum evpn_ho_es_does bgp_evpn_df_es_step(struct bgp_evpn_es *es)
{
	const enum evpn_es_entry entry = bgp_evpn_df_entry(&es->esi);
	const bool one = bgp_evpn_df_one_forwarder(es), may = es->out_step.may;
	const struct evpn_ho_es was = es->out;
	struct evpn_ho_es_facts facts = {
		.now = df_now(),
		.port = df_es_port(es),
		.disabled = entry == EVPN_ES_ENTRY_DISABLED,
		.single_active = entry == EVPN_ES_ENTRY_SINGLE_ACTIVE,
	};
	/* without an RD there is no ES route, and so no role to decide */
	const bool keyed = es->es_base_frag && es->es_base_frag->rd_held;
	struct evpn_df_say wished;
	bool away;

	/* what is left of it is a port as any other, so nobody waits for its EVIs */
	if (bgp_evpn_df_es_ended(es)) {
		es->out = (struct evpn_ho_es){};
		es->out_step = (struct evpn_ho_es_out){};
		es->df_says = false;
		return was.out ? EVPN_HO_ES_WITHDRAWS : EVPN_HO_ES_KEEPS;
	}
	/* no time to wait for the others: what it says goes out with its other routes */
	if (one && es->df_own.state == EVPN_DF_OWN_AWAY && df_es_can_come(es))
		(void)df_own_look(es, false);
	wished = df_wished(es);
	away = !keyed || df_own_waits(es);
	facts.changed = !away && (!es->df_says || !df_same_say(&wished, &es->df_said));
	/* with several forwarders no other node waits for this one, and it for none */
	facts.closed = !one || ((evpn_ho_es_leaves(&facts) ||
				 es->out.single_active != facts.single_active) &&
				!df_es_not_closed(es));
	/* one that was not elected by its route gives no role up with it */
	facts.held = one && facts.changed && es->df_says &&
		     es->df_own.state != EVPN_DF_OWN_WAITS &&
		     (!df_same_say(&wished, &es->df_looked) || df_es_holds(es));
	evpn_ho_es_step(&es->out, &facts, &es->out_step);
	if (keyed && was.out && es->out_step.does == EVPN_HO_ES_ANNOUNCES && es->out.single_active) {
		df_own_anew(es);
		wished = df_wished(es);
		away = df_own_waits(es);
	}

	if (away || es->out_step.does == EVPN_HO_ES_WITHDRAWS)
		es->df_says = false;
	else if (es->out_step.does == EVPN_HO_ES_ANNOUNCES ||
		 es->out_step.does == EVPN_HO_ES_CHANGES) {
		es->df_says = true;
		es->df_said = wished;
	}
	if (!one)
		return es->out_step.does;
	/* the others have to hear of the mode, and to close, before a port of this node opens */
	if (es->out_step.does == EVPN_HO_ES_ANNOUNCES && was.out)
		df_begins_anew(es);
	if (es->out_step.does != EVPN_HO_ES_KEEPS || es->out_step.may != may)
		bgp_evpn_df_mark(es);
	es->df_waits |= !es->out_step.may;
	return es->out_step.does;
}

const struct bgp_evpn_es_evi *bgp_evpn_df_es_waits(const struct bgp_evpn_es *es, char *why,
						   size_t len)
{
	const enum evpn_es_entry entry = bgp_evpn_df_entry(&es->esi);
	const struct bgp_evpn_df_conf *conf = bgp_evpn_df_conf_find(&es->esi);
	const struct bgp_evpn_es_evi *es_evi;
	struct evpn_df_say wished;

	snprintfrr(why, len, "%s", "");
	if (!es->out_step.waits || !conf)
		return NULL;
	if (entry == EVPN_ES_ENTRY_DISABLED || df_es_port(es) == EVPN_HO_PORT_DOWN ||
	    es->out.single_active != (entry == EVPN_ES_ENTRY_SINGLE_ACTIVE)) {
		snprintfrr(why, len, "%s",
			   entry == EVPN_ES_ENTRY_DISABLED	  ? "disable"
			   : df_es_port(es) == EVPN_HO_PORT_DOWN  ? "port down"
			   : conf->port_active			  ? "port-active"
			   : entry == EVPN_ES_ENTRY_SINGLE_ACTIVE ? "single-active"
								  : "all-active");
		return df_es_not_closed(es);
	}
	es_evi = df_es_holds(es);
	wished = df_wished(es);
	if (df_has_preference(conf))
		snprintfrr(why, len, "preference %u", wished.pref);
	else
		snprintfrr(why, len, "%s", "df-election");
	return es_evi;
}

/* One look at a segment, or at some of its EVIs. */
struct df_look {
	struct bgp_evpn_es *es;
	struct df_members *m;
	struct evpn_df_tell_facts segment;
	bool connected;
	struct df_received *received;
	uint64_t now;
	/* darr: what is said, by whether it opens */
	struct df_word *closes, *opens;
	/* the ms until the first wait of the port or of an EVI looked at is over, 0: none runs */
	unsigned int rest;
	/* zebra held a word that is said now */
	bool held;
	/* the breaks when the look began */
	uint32_t breaks;
};

static unsigned int df_sooner(unsigned int rest, unsigned int other)
{
	return !rest || (other && other < rest) ? other : rest;
}

/* What the word for the port stands on, of each EVI: the segment has the sums. */
static void df_evi_bits(struct bgp_evpn_es_evi *es_evi, bool differs, bool waits)
{
	struct bgp_evpn_es *es = es_evi->es;

	es->df_evis_differ += (unsigned int)differs - es_evi->df_differs;
	es->df_evis_wait += (unsigned int)waits - es_evi->df_waits;
	es_evi->df_differs = differs;
	es_evi->df_waits = waits;
}

/*
 * The step of an EVI of a single-active segment. Its word stands on a question to the other
 * nodes and on their answers, so a word that opens is right when it is there: nothing of
 * evpn_df_hold() holds it.
 */
static void df_evi_hand_over(struct df_look *look, struct bgp_evpn_es_evi *es_evi,
			     const struct df_finding *found)
{
	const bool stale = look->segment.stale ||
			   CHECK_FLAG(es_evi->flags, BGP_EVPNES_EVI_ZEBRA_STALE);
	const bool import_waits = bgp_evpn_import_waits(es_evi->vpn);
	struct df_word one = { .es_evi = es_evi };
	struct bgp_evpn_handover_look what = {
		.now = look->now,
		.number = found->number,
		.self = found->elected,
		.other = found->other,
		.backup = found->backup,
		.may = found->may && look->connected && !stale && !bgp_evpn_farewell_is_out(es_evi),
		.by_number = found->by_number,
		.changes = found->changes,
	};
	bool waits;

	df_received_look(look->received, &es_evi->df_wait);
	evpn_df_wait_look(&es_evi->df_wait, &look->es->df_first, true, found->stands,
			  &look->received->what, look->now);
	what.waited = es_evi->df_wait.wait == EVPN_DF_WAIT_OVER && !import_waits &&
		      !look->segment.rd_awaited && !look->segment.table_waits;
	bgp_evpn_handover_step(es_evi, &what);
	/* one that waits for another node has decided: the port does not wait with it */
	waits = import_waits || (what.self && !what.waited);
	if (bgp_evpn_handover_unsaid(es_evi)) {
		one.word = bgp_evpn_handover_word(es_evi, &one.count);
		if (!look->connected || stale) {
			waits = true;
		} else {
			look->held |= evpn_df_unsaid(&es_evi->df);
			if (evpn_df_opens(one.word))
				darr_push(look->opens, one);
			else
				darr_push(look->closes, one);
		}
	}
	df_evi_bits(es_evi, found->differs, waits);
	look->es->df_waits |= es_evi->df_waits;
}

/* The ms until the next look at es_evi for the time alone, 0: none is due. */
static unsigned int df_evi_rest(const struct bgp_evpn_es_evi *es_evi, uint64_t now)
{
	return df_sooner(evpn_df_wait_rest(&es_evi->df_wait, now),
			 bgp_evpn_handover_rest(es_evi, now));
}

/*
 * Compute the word of es_evi. One that is another one than before is said, or waits
 * until what holds it back is over.
 */
static void df_evi_look(struct df_look *look, struct bgp_evpn_es_evi *es_evi)
{
	struct evpn_df_tell_facts facts;
	struct df_word one = { .es_evi = es_evi };
	struct df_finding found;
	bool waits;

	df_evi_unmark(es_evi);
	found = df_find(es_evi, look->m);
	if (es_evi->handover) {
		df_evi_hand_over(look, es_evi, &found);
		return;
	}
	/* it waits for what was received in the beginning of its segment alone */
	evpn_df_wait_look(&es_evi->df_wait, &look->es->df_first, false, found.stands,
			  &look->received->what, look->now);
	facts = df_evi_tell_facts(&look->segment, es_evi, look->m);
	one.word = evpn_df_due(&es_evi->df, &facts, found.word);
	/*
	 * Closed for its wait alone, or by an import that could bring another node: the
	 * end of that asks again.
	 */
	waits = (evpn_df_opens(found.word) && !evpn_df_opens(one.word)) ||
		bgp_evpn_import_waits(es_evi->vpn);
	if (one.word != es_evi->df.told) {
		if (look->connected && evpn_df_may_tell(&es_evi->df, &facts, one.word)) {
			look->held |= evpn_df_unsaid(&es_evi->df);
			if (evpn_df_opens(one.word))
				darr_push(look->opens, one);
			else
				darr_push(look->closes, one);
		} else {
			waits = true;
		}
	}
	df_evi_bits(es_evi, found.differs, waits);
	look->es->df_waits |= es_evi->df_waits;
}

/*
 * All EVIs, or those that are marked, wait, or had their time. Whether the beginning is over
 * needs each of them.
 */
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
		if (all || es_evi->df_waits || bgp_evpn_df_marks_anywhere(es_evi) ||
		    evpn_df_wait_due(&es_evi->df_wait, look->now) ||
		    bgp_evpn_handover_due(es_evi, look->now))
			df_evi_look(look, es_evi);
		look->rest = df_sooner(look->rest, df_evi_rest(es_evi, look->now));
		evis++;
		served += es_evi->df_wait.wait == EVPN_DF_WAIT_OVER &&
			  !bgp_evpn_import_waits(es_evi->vpn);
	}
	evpn_df_first_end(&es->df_first, evis, served,
			  !look->segment.table_waits && !bgp_model_evpn_replay_open());
	look->m->asked_all |= all;
	if (all)
		es->df_looked = look->m->changes ? look->m->wished : es->df_said;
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
		look->rest = df_sooner(look->rest, df_evi_rest(es_evi, look->now));
	}
	/* the others have their times in the timer that runs */
	if (look->rest && (!event_is_scheduled(es->t_df_wait) ||
			   look->rest < event_timer_remain_msec(es->t_df_wait)))
		df_wait_arm(es, look->rest);
}

/*
 * A port-active segment: another node does not say port mode. Then the nodes elect by EVI,
 * and zebra tells the host nothing. A node that is not asked to say it is vouched for by
 * the settings here.
 */
static bool df_port_shared(const struct bgp_evpn_es *es, const struct df_members *m)
{
	const struct bgp_evpn_df_conf *conf = bgp_evpn_df_conf_find(&es->esi);

	if (!conf || !conf->port_active || !conf->port_mode)
		return false;
	for (unsigned int i = 0; i < darr_len(m->members); i++)
		if (i != m->own && !CHECK_FLAG(m->members[i].say.caps, EVPN_DF_CAP_PORT_MODE))
			return true;
	return false;
}

/*
 * Compute what zebra is to know of es and its EVIs, and say what is another word than
 * before. Without a zebra nothing is said, but the waits go on. Returns whether zebra
 * held a word that is said now.
 */
static bool df_tell_zebra(struct bgp_evpn_es *es, struct df_members *m, bool all, bool retry,
			  struct df_received *received)
{
	struct df_look look = {
		.es = es,
		.m = m,
		.segment = df_tell_facts(es),
		.connected = bgp_zebra_evpn_connected(),
		.received = received,
		.now = df_now(),
		.breaks = bgp_evpn_lease_breaks(),
	};
	const bool may_leave = !bgp_evpn_local_es_bgp(es)->main_peers_update_hold;
	const enum evpn_df_wait first = es->df_first.wait;
	const int64_t wake = es->out_step.wake;
	struct evpn_port_facts port = df_port_look(es, look.connected, may_leave, received,
						   look.now, &look.rest);
	enum evpn_port_word word;

	if (wake)
		look.rest = df_sooner(look.rest, wake > (int64_t)look.now ? wake - look.now : 1);
	/* also where all words are said: who counts is another one behind the wait */
	df_table_awaited |= look.segment.table_waits;
	evpn_df_first_look(&es->df_first, m->own != EVPN_DF_NONE, may_leave, look.now);
	if (all || retry || es->df_first.wait != first)
		df_look_through(&look, all);
	else
		df_look_at_marked(&look);
	port.differ = es->df_evis_differ;
	port.undecided = es->df_evis_wait;
	word = evpn_port_say(&port);
	es->port_facts = port;
	es->port_shared = df_port_shared(es, m);
	/* what ends the reason for that asks for the pass */
	es->df_waits |= word == EVPN_PORT_WAIT;

	if (look.connected)
		df_say_all(es, word, m->own != EVPN_DF_NONE, look.closes, look.opens, look.breaks);
	darr_free(look.closes);
	darr_free(look.opens);
	return look.held;
}

/*
 * One look at each marked segment, however many of its routes changed in this turn.
 * Between two of them the loop gets its turn.
 */
static void df_pass(struct event *event)
{
	struct bgp_evpn_es *es;
	struct df_members m;
	bool held = false, all, retry, words_first, differed, moved;
	struct df_received received = { .what.until = UINT64_MAX };

	bgp_evpn_handover_fill();
	for (es = bgp_evpn_local_es_next(NULL); es; es = bgp_evpn_local_es_next(es)) {
		if (!es->df_marked && !es->df_retry && !es->df_port_marked &&
		    !bgp_evpn_df_marks_count(&es->df_marks))
			continue;
		if (event_should_yield(event)) {
			df_pass_ask();
			break;
		}
		all = es->df_marked;
		retry = es->df_retry;
		es->df_marked = es->df_retry = es->df_port_marked = false;
		/*
		 * In front of the election, which is by what this node says from here on. Behind
		 * a graceful restart zebra hears first that the role is gone: with the new route
		 * another node takes it. Nobody waits for zebra to have done it, so both can
		 * forward for as long as at each other change of the role.
		 */
		words_first = es->df_own.state == EVPN_DF_OWN_AWAY && df_es_unsaid(es);
		moved = !words_first && df_own_look(es, false);
		/* with several forwarders no EVI has to close in front of the route */
		if (moved && !bgp_evpn_df_one_forwarder(es)) {
			bgp_evpn_es_settle(es);
			moved = false;
		}
		m = df_members_get(es);
		/* it is in the word of each EVI, whichever of them asked */
		all |= moved || m.other != es->df_other || df_neighbors_told != es->df_sure;
		es->df_other = m.other;
		es->df_sure = df_neighbors_told;
		df_received_look(&received, &es->df_first);
		differed = es->port_facts.differ;
		held |= df_tell_zebra(es, &m, all, retry, &received);
		if (all || differed != !!es->port_facts.differ)
			df_log(es, &m);
		bgp_evpn_handover_stepped(es);
		df_members_free(&m);
		if (words_first)
			moved = df_own_look(es, false);
		if (moved)
			bgp_evpn_es_settle(es);
		else
			bgp_evpn_es_follow(es);
		bgp_evpn_es_left_out_look(es);
		/* behind the words: a host goes by the port as it is from here on */
		bgp_evpn_es_hosts_look(es->route_table->bgp, &es->esi);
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

	for (es = bgp_evpn_local_es_next(NULL); es; es = bgp_evpn_local_es_next(es))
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

	for (es = bgp_evpn_local_es_next(NULL); es; es = bgp_evpn_local_es_next(es))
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
	const struct bgp_evpn_attachment *att = bgp_evpn_attachment_next(NULL);
	const bool waits = att && df_neighbors_count(att->transport);
	const bool told = att && df_neighbors_have_told(att->transport);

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
	const struct bgp_evpn_attachment *att = bgp_evpn_attachment_next(NULL);
	const struct listnode *node;
	struct peer *peer;

	if (att)
		for (ALL_LIST_ELEMENTS_RO(att->transport->peer, node, peer))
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
	es = bgp_evpn_es_find(vpn->mac_table->bgp, &evp->prefix.ead_addr.esi);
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
	bgp_evpn_first_routes_table_look(waits);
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
		es = df_local_es(&conf->esi);
		if (!es)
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

	for (es = bgp_evpn_local_es_next(NULL); es; es = bgp_evpn_local_es_next(es))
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
		df_say(es_evi->es, none, bgp_evpn_lease_breaks());
		darr_free(none);
	}
	es_evi->df = (struct evpn_df_teller){};
	es_evi->df_wait = (struct evpn_df_timer){};
	df_evi_unmark(es_evi);
	/* its word can be the last one that held the ES route */
	if (es_evi->es->df_back)
		bgp_evpn_df_mark(es_evi->es);
	df_evi_bits(es_evi, false, false);
	es_evi->df_vid = 0;
	/* what the port was closed for can have been this EVI */
	es_evi->es->df_port_marked = true;
	bgp_evpn_df_ask();
}

void bgp_evpn_df_finish(void)
{
	bgp_evpn_first_routes_finish();
	event_cancel(&t_df_pass);
	event_cancel(&t_df_buffer);
	event_cancel(&t_df_neighbors);
	event_cancel(&t_df_neighbors_again);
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
	bool differs;

	if (!bgp_evpn_is_es_local(es))
		return bgp_evpn_es_mode_mismatch(es);
	m = df_members_get(es);
	answer = df_elect(es, &m, 0, false);
	differs = df_differs(&answer) || df_modes_look(es, &m);
	df_members_free(&m);
	return differs;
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

static json_object *df_modes_json(const struct df_members *m)
{
	json_object *json = json_object_new_array(), *json_one;

	for (unsigned int i = 0; i < darr_len(m->members); i++) {
		json_one = json_object_new_object();
		json_object_string_addf(json_one, "originator", "%pIA", &m->members[i].originator);
		json_object_string_add(json_one, "mode", df_mode_text(m->modes[i]));
		json_object_array_add(json, json_one);
	}
	return json;
}

static void df_mismatch_json(const struct bgp_evpn_es *es, struct df_members *m,
			     const struct evpn_df_answer *answer, json_object *json)
{
	const bool modes = df_modes_look(es, m);
	json_object *json_mismatch, *json_list, *json_one;
	const struct evpn_df_member *member;
	char name[BGP_EVPN_DF_NAME_LEN];

	if (!df_differs(answer) && !modes)
		return;
	json_mismatch = json_object_new_object();
	if (modes)
		json_object_object_add(json_mismatch, "modes", df_modes_json(m));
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
	json_object *json_mismatch;
	struct evpn_df_answer answer;
	struct df_members m;

	if (!bgp_evpn_is_es_local(es)) {
		if (!bgp_evpn_es_mode_mismatch(es))
			return;
		/* who says what is with each VTEP */
		json_mismatch = json_object_new_object();
		json_object_boolean_true_add(json_mismatch, "modesOfThePeers");
		json_object_object_add(json, "mismatch", json_mismatch);
		return;
	}
	m = df_members_get(es);
	answer = df_elect(es, &m, 0, false);
	df_mismatch_json(es, &m, &answer, json);
	df_members_free(&m);
}

/* Whether this node's ES route is in the table, and what keeps it out. */
static const char *df_own_route(const struct bgp_evpn_es *es, const struct df_members *m)
{
	if (m->own != EVPN_DF_NONE)
		return "out";
	if (es->df_own.state == EVPN_DF_OWN_WAITS)
		return !bgp_evpn_first_routes_in(df_absent_wait(es))
			       ? "out, takes no role yet, and waits for the first routes of the neighbors"
		       : df_table_waits(es)
			       ? "out, takes no role yet, and waits for the routes behind the restart"
			       : "out, takes no role yet, and waits for the ES routes of the others";
	if (!bgp_evpn_df_conf_find(&es->esi))
		return "no entry";
	if (!CHECK_FLAG(es->flags, BGP_EVPNES_OPER_UP))
		return "down";
	if (CHECK_FLAG(es->flags, BGP_EVPNES_BYPASS))
		return "LACP bypass";
	if (!es->es_base_frag || !es->es_base_frag->rd_held)
		return "no RD";
	if (df_own_waits(es) && df_old_stands(es))
		return "back, zebra still has roles from before the restart";
	if (df_own_waits(es))
		return !bgp_evpn_first_routes_in(df_absent_wait(es))
			       ? "back, and waits for the first routes of the neighbors"
		       : df_table_waits(es) ? "back, and waits for the routes behind the restart"
					    : "back, and waits for the ES routes of the others";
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
	if (hold == EVPN_DF_HOLD_NONE && facts->single_active)
		return evpn_df_opens(word) ? "the other nodes of the segment, see the handover"
					   : "the question of another node, see the handover";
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

/* What an operator is told: a port that is down can be one that zebra holds for the long wait. */
static enum bgp_evpn_absent df_shown_wait(const struct bgp_evpn_es *es)
{
	return CHECK_FLAG(es->flags, BGP_EVPNES_OPER_UP) ? df_absent_wait(es)
							 : BGP_EVPN_ABSENT_LONG;
}

/*
 * While something waits for the routes of the neighbors: the next one behind node that is
 * configured and did not send them all. The table has a time of its own for them.
 */
static const struct peer *df_awaited(const struct bgp_evpn_es *es, const struct listnode **node)
{
	const struct bgp_evpn_attachment *att = bgp_evpn_attachment_next(NULL);
	const enum bgp_evpn_absent shown = df_shown_wait(es);
	const bool table = df_table_waits(es);
	const struct peer *peer;

	if (!att || (bgp_evpn_first_routes_in(shown) && !table))
		return NULL;
	for (*node = *node ? listnextnode(*node) : listhead(att->transport->peer); *node;
	     *node = listnextnode(*node)) {
		peer = listgetdata(*node);
		if (!table && !CHECK_FLAG(peer->evpn_awaited, 1U << shown))
			continue;
		/* one out of a range is a neighbor while its session is up */
		if (df_session_up(peer)
			    ? !peer->evpn_told
			    : peer->afc[AFI_L2VPN][SAFI_EVPN] && peer_is_config_node(peer) &&
				      !CHECK_FLAG(peer->flags, PEER_FLAG_SHUTDOWN))
			return peer;
	}
	return NULL;
}

static void df_wait_json(const struct bgp_evpn_es *es, json_object *json)
{
	const enum bgp_evpn_absent shown = df_shown_wait(es);
	char why[FIRST_ROUTES_WHY_LEN];
	const struct listnode *node = NULL;
	json_object *json_peers = NULL, *json_peer;
	const struct peer *peer;
	unsigned int rest;

	while ((peer = df_awaited(es, &node))) {
		if (!json_peers)
			json_peers = json_object_new_array();
		json_peer = json_object_new_object();
		json_object_string_add(json_peer, "peer", peer->host);
		json_object_boolean_add(json_peer, "established", df_session_up(peer));
		json_object_array_add(json_peers, json_peer);
	}
	if (json_peers)
		json_object_object_add(json, "awaitedNeighbors", json_peers);

	json_object_boolean_add(json, "firstRoutesIn", bgp_evpn_first_routes_in(shown));
	bgp_evpn_first_routes_why(shown, why, sizeof(why));
	if (why[0])
		json_object_string_add(json, "firstRoutesWait", why);
	if (bgp_evpn_first_routes_rest(shown))
		json_object_int_add(json, "firstRoutesRemainingSec",
				    bgp_evpn_first_routes_rest(shown));
	json_object_string_add(json, "wait", df_wait_text(df_wait_of(es, &rest)));
	if (rest)
		json_object_int_add(json, "waitRemainingSec", (rest + 999) / 1000);
	json_object_boolean_add(json, "tableWaits", df_table_waits(es));
	if (df_table_rest(es))
		json_object_int_add(json, "tableRemainingSec", df_table_rest(es));
}

static void df_wait_show(struct vty *vty, const struct bgp_evpn_es *es)
{
	const enum bgp_evpn_absent shown = df_shown_wait(es);
	char why[FIRST_ROUTES_WHY_LEN];
	const struct listnode *node = NULL;
	const struct peer *peer;
	unsigned int rest;

	bgp_evpn_first_routes_why(shown, why, sizeof(why));
	vty_out(vty, " First routes of the neighbors: %s", why[0] ? why : "in");
	if (bgp_evpn_first_routes_rest(shown))
		vty_out(vty, ", %u s at most", bgp_evpn_first_routes_rest(shown));
	vty_out(vty, "\n");
	while ((peer = df_awaited(es, &node)))
		vty_out(vty, "  awaited: %s, %s\n", peer->host,
			df_session_up(peer) ? "did not send its End-of-RIB" : "has no session");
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

/* Why the word for the port is the one it is, in the order in which that is decided. */
static const char *df_port_why(const struct bgp_evpn_es *es)
{
	const struct evpn_port_facts *facts = &es->port_facts;

	if (facts->entry == EVPN_ES_ENTRY_DISABLED)
		return "the segment is disabled";
	if (facts->entry == EVPN_ES_ENTRY_SINGLE_ACTIVE)
		return "single-active, each EVI has its own word";
	if (facts->differ)
		return "another node says single-active";
	if (!facts->replayed)
		return "zebra has not told all that it has";
	if (facts->first_routes != EVPN_FIRST_ROUTES_IN)
		return "the first routes of the neighbors are not in";
	if (facts->undecided)
		return "some EVIs wait for their routes";
	if (facts->waits)
		return "the other nodes have to hear of this one";
	return "all-active";
}

static void df_port_json(const struct bgp_evpn_es *es, json_object *json)
{
	const enum evpn_es_entry entry = bgp_evpn_df_entry(&es->esi);
	const struct bgp_evpn_df_conf *conf = bgp_evpn_df_conf_find(&es->esi);
	json_object *json_port = json_object_new_object();

	json_object_string_add(json, "mode", df_mode_text(df_entry_mode(entry)));
	json_object_boolean_add(json, "disabled", entry == EVPN_ES_ENTRY_DISABLED);
	if (conf && conf->port_active) {
		json_object_boolean_true_add(json, "portActive");
		json_object_boolean_add(json, "portShared", es->port_shared);
	}
	json_object_string_add(json_port, "word",
			       es->port_told_set ? evpn_port_word_text(es->port_told.word)
						 : "nothing yet");
	json_object_string_add(json_port, "why", df_port_why(es));
	json_object_int_add(json_port, "number", es->port_told.newest);
	json_object_int_add(json_port, "evisWithOtherMode", es->port_facts.differ);
	json_object_int_add(json_port, "evisWaiting", es->port_facts.undecided);
	json_object_boolean_add(json_port, "locked", es->port_locked);
	json_object_object_add(json, "port", json_port);
}

static void df_port_show(struct vty *vty, const struct bgp_evpn_es *es)
{
	const enum evpn_es_entry entry = bgp_evpn_df_entry(&es->esi);
	const struct bgp_evpn_df_conf *conf = bgp_evpn_df_conf_find(&es->esi);
	const char *form = "";

	if (conf && conf->port_active)
		form = es->port_shared
			       ? ", port-active: not in use, a node does not say port-mode, the nodes share the VLANs"
			       : ", port-active";
	vty_out(vty, " Mode: %s%s\n",
		entry == EVPN_ES_ENTRY_DISABLED ? "disabled" : df_mode_text(df_entry_mode(entry)),
		form);
	vty_out(vty, " Told zebra of the port: %s, number %" PRIu64 " (%s",
		es->port_told_set ? evpn_port_word_text(es->port_told.word) : "nothing yet",
		es->port_told.newest, df_port_why(es));
	if (es->port_facts.differ)
		vty_out(vty, ", %u EVIs with another mode", es->port_facts.differ);
	if (es->port_facts.undecided)
		vty_out(vty, ", %u EVIs wait", es->port_facts.undecided);
	vty_out(vty, ")\n");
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
		if (df_ac_unsaid(es, conf))
			json_object_string_add(json_df, "acDfNotSaid", df_ac_unsaid(es, conf));
	}
	df_port_json(es, json_df);
	json_object_boolean_add(json_df, "acDfInUse", m.ac_df);
	json_object_boolean_add(json_df, "portModeInUse", answer.port_mode);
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
static void df_mismatch_show(struct vty *vty, const struct bgp_evpn_es *es, struct df_members *m,
			     const struct evpn_df_answer *answer)
{
	char *modes = NULL;
	const struct evpn_df_member *member;
	char name[BGP_EVPN_DF_NAME_LEN];
	const char *sep = " ";

	df_modes_text(es, m, df_modes_look(es, m), &modes);
	if (modes)
		vty_out(vty, " Mismatch: %s\n", modes);
	darr_free(modes);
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
		conf && df_ac_unsaid(es, conf) ? ", not said by this node: " : "",
		conf && df_ac_unsaid(es, conf) ? df_ac_unsaid(es, conf) : "");
	vty_out(vty, " Own ES route: %s\n", df_own_route(es, &m));
	df_wait_show(vty, es);
	df_port_show(vty, es);
	df_mismatch_show(vty, es, &m, &answer);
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
		return "forwarder, port open";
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
	const enum evpn_df_word word = evpn_df_due(&es_evi->df, &facts, df_find(es_evi, m).word);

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
			  struct df_members *m, json_object *json)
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
				json_object_string_add(json_one, "mode", df_mode_text(routes.mode));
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
		if (routes.per_es)
			vty_out(vty, ", %s", df_mode_text(routes.mode));
		vty_out(vty, "\n");
	}
	if (json)
		json_object_object_add(json, "members", json_list);
}

void bgp_evpn_df_evi_show(struct vty *vty, struct bgp_evpn_es_evi *es_evi, json_object *json)
{
	const struct bgp_evpn_df_conf *conf = bgp_evpn_df_conf_find(&es_evi->es->esi);
	const uint32_t v = bgp_evpn_df_evi_number(es_evi);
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
		if (!v && !answer.port_mode)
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
	bgp_evpn_handover_evi_show(vty, es_evi, json);
}
