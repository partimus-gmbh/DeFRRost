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

/*
 * The keyword the text of a community attribute spells the well-known
 * community comval with, and its JSON name into json_name; NULL for a
 * community that is not well-known (its text is "%u:%u").
 */
extern const char *community_wellknown_text(uint32_t comval, const char **json_name);

/*
 * Whether name reads as a community: as a text the community or large
 * community attribute spells one of its own values with, which is what
 * `match alias` compares an alias with where a value has no alias. That is
 * a well-known keyword of community_wellknown_text() or digits and colons
 * with at least one colon (any count of numbers, any range: a superset of
 * "%u:%u" and "%u:%u:%u"). No alias may have such a name, in the classic
 * command and in the model: `match alias NAME` would mean an alias and a
 * community's own spelling at once.
 */
extern bool community_alias_name_reads_as_community(const char *name);

/* The refusal of such a name, its argument the name. */
#define COMMUNITY_ALIAS_READS_AS_COMMUNITY "The alias %s reads as a community"

#endif /* _FRR_BGP_COMMUNITY_WELLKNOWN_H */
