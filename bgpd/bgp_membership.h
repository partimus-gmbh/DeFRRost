// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The logical group of a model neighbor. A model neighbor is a peer in
 * no bgpd peer-group (peer->group NULL): its settings are resolved from the
 * tree. What still needs the group is its name: the conditions
 * received-from group and sent-to group of a policy, the update groups (members of different groups
 * are never in one), show and clear by group, the counts and the
 * completion. Those readers ask peer_group_name(), which answers for both a
 * bgpd group and a membership, so classic answers as for a bgpd group.
 *
 * A membership belongs to one instance and is listed in bgp->memberships.
 * It is kept alive by references: the instance's list, each member and
 * each update group whose configuration copies a member. So a name read
 * through an update group stays readable after the membership was deleted.
 */

#ifndef _FRR_BGP_MEMBERSHIP_H
#define _FRR_BGP_MEMBERSHIP_H

#include "linklist.h"

#include "bgpd/bgpd.h"

struct bgp_membership {
	char *name;
	struct bgp *bgp;
	/* the peers with this membership, without a reference of their own */
	struct list *members;
	/* the list of the instance (while listed), each member, each update group */
	unsigned int refcnt;
};

/*
 * A new membership name of bgp (none of that name may exist), or the one
 * of that name. Deleting it makes every member leave first.
 */
extern struct bgp_membership *bgp_membership_new(struct bgp *bgp, const char *name);
extern struct bgp_membership *bgp_membership_lookup(struct bgp *bgp, const char *name);
extern void bgp_membership_delete(struct bgp_membership *membership);
/* Every membership of bgp, at the end of the instance (no member left). */
extern void bgp_membership_delete_all(struct bgp *bgp);

extern struct bgp_membership *bgp_membership_lock(struct bgp_membership *membership);
extern void bgp_membership_unlock(struct bgp_membership **membership);

/*
 * Set, change or clear (NULL) the membership of peer, a configured peer in
 * no bgpd peer-group of the instance of the membership. A change moves the
 * peer per active address family to the update group of its new
 * membership (update_group_adjust_peer()) and runs its inbound policy again
 * (peer_on_policy_change()). The VPN exports and imports whose route-map
 * reads a group are decided again. It never acts on the session.
 */
extern void peer_membership_set(struct peer *peer, struct bgp_membership *membership);
/* For peer_delete(): the peer leaves its membership, without the update groups. */
extern void peer_membership_drop(struct peer *peer);

/* The name of the group of peer: its bgpd peer-group, else its membership, else NULL. */
extern const char *peer_group_name(const struct peer *peer);

#endif /* _FRR_BGP_MEMBERSHIP_H */
