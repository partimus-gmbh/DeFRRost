// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Prefix list functions.
 * Copyright (C) 1999 Kunihiro Ishiguro
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The outbound route filters that a BGP neighbor sends (RFC 5292), as prefix
 * lists: bgpd gives each a name and adds and removes the entries as they come.
 * The prefix lists of /policy are sets of prefixes (policy_prefix_set.h).
 */

#ifndef _FRR_ORF_PREFIX_LIST_H
#define _FRR_ORF_PREFIX_LIST_H

#include <zebra.h>

#include "prefix.h"
#include "vty.h"

#ifdef __cplusplus
extern "C" {
#endif

enum prefix_list_type {
	PREFIX_DENY,
	PREFIX_PERMIT,
};

struct prefix_list;

struct orf_prefix {
	uint32_t seq;
	uint8_t ge;
	uint8_t le;
	struct prefix p;
};

/* The verdict of the entry with the lowest number that matches. NULL denies. */
extern enum prefix_list_type prefix_list_apply(struct prefix_list *plist,
					       union prefixconstptr object);

/* The list of the name, NULL without one. */
extern struct prefix_list *prefix_bgp_orf_lookup(afi_t afi, const char *name);
/*
 * Add the entry to the list of the name, which is made when it is the first,
 * or (set is 0) take it out. CMD_SUCCESS, or the entry is not possible, is there
 * already or is not there.
 */
extern int prefix_bgp_orf_set(char *name, afi_t afi, struct orf_prefix *orfp, int permit, int set);
extern void prefix_bgp_orf_remove_all(afi_t afi, char *name);
/* The count of the entries. vty is NULL for the count alone. */
extern int prefix_bgp_show_prefix_list(struct vty *vty, afi_t afi, char *name, bool use_json);

/* Free every list, at the end of the process. */
extern void prefix_list_reset(void);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_ORF_PREFIX_LIST_H */
