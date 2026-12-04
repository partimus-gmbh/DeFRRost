// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The values of the well-known communities. A header of its own, without
 * the attribute code of bgp_community.h: mgmtd compiles the rules of the
 * BGP match lists (bgpd/bgp_model_rules.c), which compare a well-known
 * community with a numbered one by its value.
 *
 * The values are those of bgp_community.h:
 * Copyright (C) 1998 Kunihiro Ishiguro
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_BGP_COMMUNITY_WELLKNOWN_H
#define _FRR_BGP_COMMUNITY_WELLKNOWN_H

#define COMMUNITY_GSHUT			     0xFFFF0000
#define COMMUNITY_ACCEPT_OWN		     0xFFFF0001
#define COMMUNITY_ROUTE_FILTER_TRANSLATED_v4 0xFFFF0002
#define COMMUNITY_ROUTE_FILTER_v4	     0xFFFF0003
#define COMMUNITY_ROUTE_FILTER_TRANSLATED_v6 0xFFFF0004
#define COMMUNITY_ROUTE_FILTER_v6	     0xFFFF0005
#define COMMUNITY_LLGR_STALE		     0xFFFF0006
#define COMMUNITY_NO_LLGR		     0xFFFF0007
#define COMMUNITY_ACCEPT_OWN_NEXTHOP	     0xFFFF0008
#define COMMUNITY_BLACKHOLE		     0xFFFF029A
#define COMMUNITY_NO_EXPORT		     0xFFFFFF01
#define COMMUNITY_NO_ADVERTISE		     0xFFFFFF02
#define COMMUNITY_NO_EXPORT_SUBCONFED	     0xFFFFFF03
#define COMMUNITY_LOCAL_AS		     0xFFFFFF03
#define COMMUNITY_NO_PEER		     0xFFFFFF04

#endif /* _FRR_BGP_COMMUNITY_WELLKNOWN_H */
