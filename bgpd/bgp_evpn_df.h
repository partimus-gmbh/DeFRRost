// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The election of the forwarder of a local Ethernet segment, around the
 * function of lib/evpn_df_election.h: what an ES route says.
 */

#ifndef _FRR_BGP_EVPN_DF_H
#define _FRR_BGP_EVPN_DF_H

#include "lib/evpn_df_election.h"

struct attr;

/* What an ES route with attr says. One without the community, or with several, says nothing. */
extern struct evpn_df_say bgp_evpn_df_attr_say(const struct attr *attr);

#endif /* _FRR_BGP_EVPN_DF_H */
