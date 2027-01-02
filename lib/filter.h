// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Route filtering function.
 * Copyright (C) 1998 Kunihiro Ishiguro
 */

#ifndef _ZEBRA_FILTER_H
#define _ZEBRA_FILTER_H

#include "if.h"
#include "policy_object.h"
#include "prefix.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Maximum ACL name length */
#define ACL_NAMSIZ                128

/** Cisco host wildcard mask. */
#define CISCO_HOST_WILDCARD_MASK  "0.0.0.0"
/** Cisco host wildcard binary mask. */
#define CISCO_BIN_HOST_WILDCARD_MASK INADDR_ANY

/** Cisco any wildcard mask. */
#define CISCO_ANY_WILDCARD_MASK   "255.255.255.255"
/** Cisco binary any wildcard mask. */
#define CISCO_BIN_ANY_WILDCARD_MASK INADDR_NONE

/* Filter direction.  */
#define FILTER_IN                 0
#define FILTER_OUT                1
#define FILTER_MAX                2

/* Filter type is made by `permit', `deny' and `dynamic'. */
enum filter_type { FILTER_DENY, FILTER_PERMIT, FILTER_DYNAMIC };

struct filter_cisco {
	/* Cisco access-list */
	int extended;
	/* Use IPv6 */
	bool ipv6;

	union {
		/* basic */
		struct {
			struct in_addr addr;
			struct in_addr addr_mask;
		};
		/* basic IPv6 */
		struct {
			struct in6_addr addr6;
			struct in6_addr addr6_mask;
		};
		/* "pseudo-prefix-list-mode", aka WTF mode */
		struct {
			struct in_addr addr;
			struct in_addr addr_mask;
			struct in_addr mask;
			struct in_addr mask_mask;
		} wtf;
		/* source / destination address matching */
		struct {
			struct in_addr src;
			struct in_addr src_mask;
			struct in_addr dst;
			struct in_addr dst_mask;
		} sadr;
		/* source /destination IPv6 address matching */
		struct {
			struct in6_addr src;
			struct in6_addr src_mask;
			struct in6_addr dst;
			struct in6_addr dst_mask;
		} sadr6;
	};
};

struct filter_zebra {
	/* If this filter is "exact" match then this flag is set. */
	int exact;

	/* Prefix information. */
	struct prefix prefix;
};

/* Forward declaration of access-list struct. */
struct access_list;

/* Filter element of access list */
struct filter {
	/* For doubly linked list. */
	struct filter *next;
	struct filter *prev;

	/* Filter type information. */
	enum filter_type type;

	/* Sequence number */
	int64_t seq;

	/* Cisco access-list */
	int cisco;

	union {
		struct filter_cisco cfilter;
		struct filter_zebra zfilter;
	} u;
};

/* The list of a name (lib/policy_object.h): one object, also while nothing defines the name. */
struct access_list {
	struct policy_object obj;
	char *name;

	struct filter *head;
	struct filter *tail;
};

/* Master structure of access_list. */
struct access_master {
	/* Hook function which is executed when new access_list is added. */
	void (*add_hook)(struct access_list *);

	/* Hook function which is executed when access_list is deleted. */
	void (*delete_hook)(struct access_list *);
};


/* Prototypes for access-list. */
extern void access_list_init(void);
extern void access_list_init_new(bool in_backend);

extern void access_list_reset(void);
/*
 * Free every access-list at the exit of the process (frr_fini()), without
 * calling the daemon's hooks: what they would update may be gone.
 */
extern void access_list_terminate(void);
/* Also beside the step of a daemon, then without the lists of MAC addresses (policy_hold.h). */
extern void access_list_add_hook(void (*func)(struct access_list *));
extern void access_list_delete_hook(void (*func)(struct access_list *));
extern struct access_list *access_list_lookup(afi_t afi, const char *name);
/*
 * Hold the list of the name, for a user that is bound to it: the list is the
 * same one until access_list_release(), also while nothing defines the name.
 * access_list_apply() denies then, as it does for NULL. Never NULL.
 */
extern struct access_list *access_list_hold(afi_t afi, const char *name);
/* End the hold of access (NULL: nothing). */
extern void access_list_release(struct access_list *access);
/* The list a user holds, NULL while nothing defines it, or when he holds none. */
static inline struct access_list *access_list_live(struct access_list *access)
{
	return access && access->obj.present ? access : NULL;
}
/* The binding *held is to the name from now on, NULL or "" for none. */
extern void access_list_bind(struct access_list **held, afi_t afi, const char *name);
extern enum filter_type access_list_apply(struct access_list *access,
					  const void *object);
extern enum filter_type access_list_apply_sadr(struct access_list *access, union prefixconstptr src,
					       union prefixconstptr dst, struct filter **match);

struct access_list *access_list_get(afi_t afi, const char *name);
void access_list_delete(struct access_list *access);
struct filter *filter_new(void);
/*
 * The entry with the sequence, NULL for none. The search begins at from, an
 * entry of the list or NULL for its first one: whoever asks in the order of
 * the sequences goes through the list once.
 */
struct filter *access_list_filter_find(const struct access_list *access, struct filter *from,
				       int64_t seq);
/* Entries came or went (policy_object_edit()): the hook, then the maps with the list. */
void access_list_changed(struct access_list *access);

extern const struct frr_yang_module_info frr_filter_info;
extern const struct frr_yang_module_info frr_filter_cli_info;


/* filter_nb.c */
enum yang_access_list_type {
	YALT_IPV4 = 0,
	YALT_IPV6 = 1,
	YALT_MAC = 2,
};

enum yang_prefix_list_type {
	YPLT_IPV4 = 0,
	YPLT_IPV6 = 1,
};

enum yang_prefix_list_action {
	YPLA_DENY = 0,
	YPLA_PERMIT = 1,
};

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_FILTER_H */
