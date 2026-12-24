// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What zebra is told of a remote VTEP of an Ethernet segment
 * (bgp_evpn_es_told.h).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zclient.h"

#include "bgpd/bgp_evpn_es_told.h"

struct evpn_es_vtep_told evpn_es_vtep_to_tell(const struct evpn_es_vtep_known *known)
{
	struct evpn_es_vtep_told told = { .there = known->es_route || known->active };

	if (!told.there)
		return told;
	if (known->es_route) {
		SET_FLAG(told.flags, ZAPI_ES_VTEP_FLAG_ESR_RXED);
		told.df_alg = known->df_alg;
		told.df_pref = known->df_pref;
	}
	if (known->active)
		SET_FLAG(told.flags, ZAPI_ES_VTEP_FLAG_NEXT_HOP);
	if (known->single_active)
		SET_FLAG(told.flags, ZAPI_ES_VTEP_FLAG_SINGLE_ACTIVE);
	return told;
}

enum evpn_es_vtep_word evpn_es_vtep_news(const struct evpn_es_vtep_told *before,
					 const struct evpn_es_vtep_told *now)
{
	if (!now->there)
		return before->there ? EVPN_ES_VTEP_DEL : EVPN_ES_VTEP_NO_NEWS;
	if (before->there && before->flags == now->flags && before->df_alg == now->df_alg &&
	    before->df_pref == now->df_pref)
		return EVPN_ES_VTEP_NO_NEWS;
	return EVPN_ES_VTEP_ADD;
}
