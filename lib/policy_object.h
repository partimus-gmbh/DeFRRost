// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * One object per name for route-maps and the lists they and the daemons read.
 *
 * There is one object for each kind, address family, space and name. A
 * change exchanges what the object holds, never the object: whoever holds
 * it has a pointer that is good until he releases it and reads the newest
 * content through it. A name can be held before anything defines it and
 * after its definition is gone, the object is not `present` then and each
 * reader answers that as he answers a name that names nothing.
 *
 * The object goes when nothing defines it and nobody holds it.
 *
 * A change is an edit: a part of the content goes out, another comes in,
 * and the engine of the kind links and unlinks them. The engine decides
 * what a part is, the whole content (a route-map) or one entry (a
 * prefix-list, where one entry of many changes).
 *
 * In a commit (policy_commit_begin()) the edits are kept in their order.
 * Its end frees what went out, so what a reader took from the old content
 * is good until then. Outside of a commit it goes at once. An edit is final:
 * a commit that applies is not refused any more.
 *
 * This file knows no engine, no tree and no hook.
 */

#ifndef _FRR_POLICY_OBJECT_H
#define _FRR_POLICY_OBJECT_H

#include <stdbool.h>

#include "typesafe.h"

#ifdef __cplusplus
extern "C" {
#endif

/* The kinds of policy objects. */
enum policy_kind {
	POLICY_ROUTE_MAP,
	POLICY_ACCESS_LIST,
	POLICY_PREFIX_LIST,
	/* the kinds of bgpd, which is their engine */
	POLICY_AS_PATH_LIST,
	POLICY_COMMUNITY_LIST,
	POLICY_LARGE_COMMUNITY_LIST,
	POLICY_EXT_COMMUNITY_LIST,
	POLICY_COMMUNITY_ALIAS,
	/* the names of /policy (policy_config.h) */
	POLICY_STATEMENT,
	POLICY_PREFIXES,
	POLICY_MACS,
	POLICY_COMMUNITIES,
	POLICY_COMMUNITY_PATTERNS,
	POLICY_COMMUNITY_NAMED,
	POLICY_LARGE_COMMUNITIES,
	POLICY_LARGE_COMMUNITY_PATTERNS,
	POLICY_LARGE_COMMUNITY_NAMED,
	POLICY_EXT_COMMUNITIES,
	POLICY_EXT_COMMUNITY_PATTERNS,
	/* the Linux name of a VRF that a statement asks for */
	POLICY_VRF,
	/* the first value that is not a kind */
	POLICY_KIND_END,
};

/* The longest name of frr-policy (object-name), without the end of the text. */
#define POLICY_NAME_MAX 128

/* The space of the names an operator configures. */
#define POLICY_SPACE_CONFIG 0
/* Those of /policy, for a kind that other configuration names too. */
#define POLICY_SPACE_POLICY 1

PREDECL_RBTREE_UNIQ(policy_objects);

/* The first member of the engine's own struct. */
struct policy_object {
	struct policy_objects_item item;

	enum policy_kind kind;
	/* the afi_t of a list, 0 for a kind without address families */
	int afi;
	unsigned int space;
	char *name;

	/* something defines the name now */
	bool present;
	/* what the operator wrote beside it, NULL for nothing */
	char *remark;
	/* the holders, and the edits of the commit that is open */
	unsigned int holds;
	/*
	 * In the set of the release step that is open, in that of the next one,
	 * in one that is kept for a later reader (policy_release.h).
	 */
	bool touched, waiting, kept;
};

struct policy_object_ops {
	/* the engine's struct, zeroed but for obj->name, a copy of name */
	struct policy_object *(*object_new)(const char *name);
	/* the engine's struct, which has no content any more, and its name */
	void (*object_free)(struct policy_object *obj);
	/* unlink out and link in, each NULL for none */
	void (*exchange)(struct policy_object *obj, void *out, void *in);
	/* a part that is not linked any more */
	void (*part_free)(struct policy_object *obj, void *part);
};

/* The engine of a kind, before the first object of it. */
extern void policy_object_ops_set(enum policy_kind kind, const struct policy_object_ops *ops);

/* The object, present or not, NULL when there is none. */
extern struct policy_object *policy_object_find(enum policy_kind kind, int afi, unsigned int space,
						const char *name);
/*
 * The object behind obj of the same kind, afi and space, in the order of
 * the names, present or not. The first one for a NULL obj.
 */
extern struct policy_object *policy_object_next(enum policy_kind kind, int afi, unsigned int space,
						const struct policy_object *obj);

/* Hold the object of the name, which is made when there is none. */
extern struct policy_object *policy_object_hold_name(enum policy_kind kind, int afi,
						     unsigned int space, const char *name);
/* One more holder of obj, which is returned. */
extern struct policy_object *policy_object_hold(struct policy_object *obj);
/* End one hold of obj (NULL: nothing), which may be gone afterwards. */
extern void policy_object_release(struct policy_object *obj);

/* Something defines the name: the object is present. */
extern struct policy_object *policy_object_define(enum policy_kind kind, int afi,
						  unsigned int space, const char *name);
/*
 * Nothing defines obj any more. The caller took its content out before. The
 * object may be gone afterwards.
 */
extern void policy_object_undefine(struct policy_object *obj);
/* The remark of obj, a copy, NULL for none. It goes with the definition. */
extern void policy_object_remark_set(struct policy_object *obj, const char *remark);
/* Exchange the part out of obj by the part in, each NULL for none. */
extern void policy_object_edit(struct policy_object *obj, void *out, void *in);

/* One commit at a time, closed by its end. */
extern void policy_commit_begin(void);
extern void policy_commit_end(void);
extern bool policy_commit_open(void);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_POLICY_OBJECT_H */
