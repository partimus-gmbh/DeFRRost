// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Prefix list functions.
 * Copyright (C) 1999 Kunihiro Ishiguro
 */

#ifndef _QUAGGA_PLIST_H
#define _QUAGGA_PLIST_H

#include <zebra.h>

#include "stream.h"
#include "vty.h"

#ifdef __cplusplus
extern "C" {
#endif

enum prefix_list_type {
	PREFIX_DENY,
	PREFIX_PERMIT,
};

struct policy_object;
struct prefix_list;
struct prefix_list_entry;

/*
 * The spaces of the names (lib/policy_object.h): 0 is the configuration.
 * bgpd keeps the lists its neighbors send as outbound filters in one of
 * their own, and whoever makes lists of his own takes a new one: nobody
 * else finds them, no hook runs for them, and he frees them himself. A map
 * names a list of the configuration only.
 */
#define PREFIX_LIST_SPACE_ORF 1
extern unsigned int prefix_list_space_new(void);

struct orf_prefix {
	uint32_t seq;
	uint8_t ge;
	uint8_t le;
	struct prefix p;
};

/* Prototypes. */
extern void prefix_list_init(void);
extern void prefix_list_reset(void);
/*
 * Free every prefix-list, the ORF lists too, at the exit of the process
 * (frr_fini()), without calling the daemon's hooks.
 */
extern void prefix_list_terminate(void);
extern void prefix_list_add_hook(void (*func)(struct prefix_list *plst));
extern void prefix_list_delete_hook(void (*func)(struct prefix_list *plist));

extern const char *prefix_list_name(struct prefix_list *plist);
/* The list as an object, for the set of a release step (policy_release.h). */
extern const struct policy_object *prefix_list_object(const struct prefix_list *plist);
extern afi_t prefix_list_afi(struct prefix_list *plist);
extern struct prefix_list *prefix_list_lookup(afi_t afi, const char *name);
/*
 * Hold the list of the configuration with the name, for a user that is bound
 * to it: the list is the same one until prefix_list_release(), also while
 * nothing defines the name. prefix_list_apply() denies then, as it does for
 * NULL. Never NULL.
 */
extern struct prefix_list *prefix_list_hold(afi_t afi, const char *name);
/* End the hold of plist (NULL: nothing). */
extern void prefix_list_release(struct prefix_list *plist);
/* The list a user holds, NULL while nothing defines it, or when he holds none. */
extern struct prefix_list *prefix_list_live(struct prefix_list *plist);
/* The binding *held is to the name from now on, NULL or "" for none. */
extern void prefix_list_bind(struct prefix_list **held, afi_t afi, const char *name);
/* Whether an entry of plist has this prefix, whatever its action and range. */
extern bool prefix_list_holds(const struct prefix_list *plist, const struct prefix *prefix);

/*
 * prefix_list_apply_which_prefix
 *
 * Allow calling function to learn which prefix
 * caused the DENY or PERMIT.
 *
 * If no pointer is sent in, do not return anything.
 * If it is a empty plist return a NULL pointer.
 *
 * address_mode = the "prefix" being passed in is really an address, match
 * regardless of prefix length (i.e. ge/le are ignored.)  prefix->prefixlen
 * must be /32.
 */
extern enum prefix_list_type
prefix_list_apply_ext(struct prefix_list *plist,
		      const struct prefix_list_entry **matches,
		      union prefixconstptr prefix,
		      bool address_mode);
#define prefix_list_apply(A, B) \
	prefix_list_apply_ext((A), NULL, (B), false)

extern struct prefix_list *prefix_bgp_orf_lookup(afi_t afi, const char *name);
extern struct stream *prefix_bgp_orf_entry(struct stream *s, struct prefix_list *plist,
					   uint8_t init_flag, uint8_t permit_flag,
					   uint8_t deny_flag);
extern int prefix_bgp_orf_set(char *name, afi_t afi, struct orf_prefix *orfp, int permit, int set);
extern void prefix_bgp_orf_remove_all(afi_t afi, char *name);
extern int prefix_bgp_show_prefix_list(struct vty *vty, afi_t afi, char *name,
				       bool use_json);

extern struct prefix_list *prefix_list_get(afi_t afi, unsigned int space, const char *name);
extern void prefix_list_delete(struct prefix_list *plist);
extern int64_t prefix_new_seq_get(struct prefix_list *plist);

extern struct prefix_list_entry *prefix_list_entry_new(void);
extern void prefix_list_entry_delete(struct prefix_list *plist,
				     struct prefix_list_entry *pentry,
				     int update_list);
extern struct prefix_list_entry *
prefix_list_entry_lookup(struct prefix_list *plist, struct prefix *prefix,
			 enum prefix_list_type type, int64_t seq, int le,
			 int ge);

#ifdef __cplusplus
}
#endif

#endif /* _QUAGGA_PLIST_H */
