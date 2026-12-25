// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The election of the forwarder of a local Ethernet segment, around the
 * function of lib/evpn_df_election.h: what this node has set, and what an ES
 * route says.
 */

#ifndef _FRR_BGP_EVPN_DF_H
#define _FRR_BGP_EVPN_DF_H

#include "lib/evpn_df_election.h"

struct attr;

/* EVIs for which the lowest preference forwards, both ends among them */
struct bgp_evpn_df_range {
	uint32_t start;
	uint32_t end;
};

/* An entry ethernet-segment of the services, as far as the election reads it. */
struct bgp_evpn_df_conf {
	esi_t esi;
	enum evpn_df_alg alg;
	uint16_t pref;
	/* darr, in the order of their starts, no two overlap */
	struct bgp_evpn_df_range *ranges;
};

/*
 * The entries of the commit that is applied, a darr in any order that is taken
 * over. The routes of each local segment whose entry came, went or changed follow.
 */
extern void bgp_evpn_df_confs_set(struct bgp_evpn_df_conf *confs);
/* NULL: the segment has no entry, so it is not announced */
extern const struct bgp_evpn_df_conf *bgp_evpn_df_conf_find(const esi_t *esi);

/* What this node's ES route says under conf. */
extern struct evpn_df_say bgp_evpn_df_conf_say(const struct bgp_evpn_df_conf *conf);
/* What an ES route with attr says. One without the community, or with several, says nothing. */
extern struct evpn_df_say bgp_evpn_df_attr_say(const struct attr *attr);

extern void bgp_evpn_df_finish(void);

#endif /* _FRR_BGP_EVPN_DF_H */
