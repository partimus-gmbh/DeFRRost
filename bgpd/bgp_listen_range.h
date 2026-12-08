// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The listen ranges of an instance and the count of its dynamic neighbors.
 *
 * A listen range lets a connection from an address that no neighbor is
 * configured for make a dynamic neighbor with the settings of a peer-group.
 * The ranges belong to the instance: one table per instance
 * (bgp->listen_ranges), each entry a prefix, the name of its peer-group and
 * the password of that group (NULL: none). The table does not need a bgpd
 * peer-group, so a configuration that has none fills it the same way. Every
 * reader of ranges reads this table only: the lookup at the accept, the
 * TCP MD5 keys of the listeners, whether an instance wants a listener, the
 * shows and the written configuration.
 *
 * Order: the entries are kept by the name of their group (strcmp), within
 * a group the IPv4 ranges before the IPv6 ones, each in the order they
 * were added. Every walk and every lookup goes in this order.
 *
 * Keys: while an entry has a password, its prefix has that key on every
 * listener that serves the instance (bgp_md5_set_prefix()). The table sets
 * the key when an entry is added or its password changes, and removes it
 * when the entry goes. A listener made later takes the keys from the table.
 *
 * Overlap: the table refuses the same prefix twice. It does not refuse a
 * range that contains another or lies in another: that is a rule of the
 * configuration, which asks bgp_listen_range_overlap().
 *
 * The dynamic neighbors do not belong to the table: removing an entry
 * leaves them, its caller decides what becomes of them.
 */

#ifndef _FRR_BGP_LISTEN_RANGE_H
#define _FRR_BGP_LISTEN_RANGE_H

#include "linklist.h"
#include "prefix.h"

#include "bgpd/bgpd.h"

struct bgp_listen_range {
	/* host bits zero: the caller masks it */
	struct prefix prefix;
	char *group;
	char *password;
};

/* Every entry of bgp, in the order of the table: for (BGP_LISTEN_RANGES(...)) */
#define BGP_LISTEN_RANGES(bgp, node, range)                                                       \
	ALL_LIST_ELEMENTS_RO((bgp)->listen_ranges, (node), (range))

/* Make the empty table of a new instance, and free it with the instance. */
extern void bgp_listen_range_init(struct bgp *bgp);
extern void bgp_listen_range_finish(struct bgp *bgp);

/*
 * Add prefix for group with password (NULL: none). 0 when it is added or
 * already there for group (then nothing changes, also not its password),
 * BGP_ERR_DYNAMIC_NEIGHBORS_RANGE_EXISTS when another group has it.
 */
extern int bgp_listen_range_add(struct bgp *bgp, const struct prefix *prefix, const char *group,
				const char *password);
/*
 * Remove prefix of group and its key. 0, or
 * BGP_ERR_DYNAMIC_NEIGHBORS_RANGE_NOT_FOUND when group has not got it
 * (also when another group has it): nothing changed.
 */
extern int bgp_listen_range_del(struct bgp *bgp, const struct prefix *prefix, const char *group);
/* Remove every entry of group (NULL: of every group) and their keys. */
extern void bgp_listen_range_del_group(struct bgp *bgp, const char *group);
/* The password of every entry of group, and their keys. NULL: none. */
extern void bgp_listen_range_password_set(struct bgp *bgp, const char *group, const char *password);

/*
 * The first entry in the order of the table whose prefix contains the host
 * prefix host, or NULL. Where the configuration refuses overlap it is the
 * only one.
 */
extern const struct bgp_listen_range *bgp_listen_range_lookup(const struct bgp *bgp,
							      const struct prefix *host);
/* As bgp_listen_range_lookup(), among the entries of group only. */
extern const struct bgp_listen_range *
bgp_listen_range_lookup_group(const struct bgp *bgp, const char *group, const struct prefix *host);
/* The entry with exactly prefix, of any group, or NULL. */
extern const struct bgp_listen_range *bgp_listen_range_find(const struct bgp *bgp,
							    const struct prefix *prefix);
/*
 * The first entry in the order of the table whose prefix contains prefix or
 * lies in it (the same prefix too), or NULL.
 */
extern const struct bgp_listen_range *bgp_listen_range_overlap(const struct bgp *bgp,
							       const struct prefix *prefix);
/* The number of entries of group (NULL: of every group) in afi (AFI_UNSPEC: all). */
extern unsigned int bgp_listen_range_count(const struct bgp *bgp, const char *group, afi_t afi);

/*
 * The count of the dynamic neighbors of an instance, against
 * bgp->dynamic_neighbors_limit. A dynamic neighbor takes its place when it
 * is made (bgp_dynamic_neighbor_count_up()) and gives it back when it is
 * deleted (peer_delete(), whatever group it has or has not). Lowering the
 * limit ends no neighbor: the count may stay above it until neighbors go.
 */
/* Whether one more dynamic neighbor fits under the limit. */
extern bool bgp_dynamic_neighbor_room(const struct bgp *bgp);
/* One more, answers the count. */
extern int bgp_dynamic_neighbor_count_up(struct bgp *bgp);
/* One fewer, never below zero, answers the count. */
extern int bgp_dynamic_neighbor_count_down(struct bgp *bgp);

#endif /* _FRR_BGP_LISTEN_RANGE_H */
