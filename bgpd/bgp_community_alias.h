// SPDX-License-Identifier: GPL-2.0-or-later
/* BGP community, large-community aliasing.
 *
 * Copyright (C) 2021 Donatas Abraitis <donatas.abraitis@gmail.com>
 */

#include "bgpd/bgp_lcommunity.h"

#ifndef FRR_BGP_COMMUNITY_ALIAS_H
#define FRR_BGP_COMMUNITY_ALIAS_H

/* An alias and the community or large community ("65001:1", "1:2:3") that has it. */
struct community_alias_value {
	const char *alias;
	const char *community;
};

extern void bgp_community_alias_init(void);
extern void bgp_community_alias_finish(void);
/*
 * The aliases become values, in one step: two names can change places. The
 * route-maps that match an alias that comes, goes or gets another community
 * are told. Of two values with one alias, or with one community, the first
 * one counts.
 */
extern void bgp_community_aliases_replace(const struct community_alias_value *values, size_t count);
extern int bgp_community_alias_write(struct vty *vty);
extern const char *bgp_community2alias(const char *community);
extern const char *bgp_alias2community(const char *name);
extern char *bgp_community2alias_str(const char *str);
/* Changes whenever an alias is set or removed: a kept text with aliases is made anew. */
extern uint32_t bgp_community_alias_generation(void);
extern void bgp_community_alias_command_completion_setup(void);

#endif /* FRR_BGP_COMMUNITY_ALIAS_H */
