// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_df.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_evpn_private.h"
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

void bgp_evpn_df_finish(void)
{
	df_confs_free(df_confs);
	df_confs = NULL;
}
