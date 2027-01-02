// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The values of the profile blocks of the YANG modules (frr-defaults.yang):
 * "the value of this leaf in the active profile".
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_DEFAULTS_YANG_H
#define _FRR_DEFAULTS_YANG_H

#include <stdbool.h>
#include <stdint.h>

#include "compiler.h"

#ifdef __cplusplus
extern "C" {
#endif

struct lysc_node;
struct frr_profile_leaf;

/* The type a caller reads a leaf as. */
enum frr_profile_type {
	/* type boolean */
	FRR_PROFILE_BOOL,
	/* type uint8 to uint64 */
	FRR_PROFILE_UINT,
	/* any type: the value in the leaf's canonical form */
	FRR_PROFILE_STRING,
};

/*
 * A leaf a caller reads, named once by its schema path (the data path
 * without predicates, a module prefix where the module changes, e.g.
 * "/frr-bgp:bgp/view/neighbor-defaults/timers/holdtime"). The reader
 * resolves every registered key when the daemon's modules are loaded: a key
 * whose leaf does not exist, has no profile block or is not of the type
 * fails the start of the daemon. A lookup through a key costs no search.
 */
struct frr_profile_key {
	const char *xpath;
	enum frr_profile_type type;

	/* the reader's: the leaf, NULL until resolved */
	const struct frr_profile_leaf *leaf;
	struct frr_profile_key *next;
};

extern void frr_profile_key_register(struct frr_profile_key *key);
extern void frr_profile_key_unregister(struct frr_profile_key *key);

/* A key of the daemon (or of lib), registered before main(). */
#define FRR_PROFILE_KEY(name, keytype, path)                                                      \
	static struct frr_profile_key name = {                                                    \
		.xpath = (path),                                                                  \
		.type = (keytype),                                                                \
	};                                                                                        \
	static void _profile_key_init_##name(void) __attribute__((_CONSTRUCTOR(1100)));           \
	static void _profile_key_init_##name(void)                                                \
	{                                                                                         \
		frr_profile_key_register(&name);                                                  \
	}                                                                                         \
	MACRO_REQUIRE_SEMICOLON() /* end */

/* The value of the key's leaf in the active profile. The key's type. */
extern bool frr_profile_bool(const struct frr_profile_key *key);
extern uint64_t frr_profile_uint(const struct frr_profile_key *key);
extern const char *frr_profile_string(const struct frr_profile_key *key);

/*
 * For code that walks schema trees: the leaf of a compiled node, NULL when
 * it has no profile block. A leaf of a grouping is compiled once per use,
 * each node answers. The node's own type decides which value function fits.
 */
extern const struct frr_profile_leaf *frr_profile_leaf_of(const struct lysc_node *snode);
extern bool frr_profile_leaf_bool(const struct frr_profile_leaf *leaf);
extern uint64_t frr_profile_leaf_uint(const struct frr_profile_leaf *leaf);
extern const char *frr_profile_leaf_string(const struct frr_profile_leaf *leaf);

/*
 * The value of the leaf in the named profile, whichever is active, in the
 * leaf's canonical form. An unknown name reads as traditional, as for
 * frr_profile_activate(). For code that shows the data of a datastore,
 * whose profile is the one the datastore holds.
 */
extern const char *frr_profile_leaf_string_in(const struct frr_profile_leaf *leaf,
					      const char *profile);

/*
 * True for a node that is a leaf with profile blocks or holds one below it
 * (a container, list, choice or case on the way to it). For a walk that
 * looks for the profile leaves only where they are.
 */
extern bool frr_profile_leaves_below(const struct lysc_node *snode);

/*
 * Walk the compiled schema of the YANG context once: every leaf with a
 * profile block, the value of each profile (a profile without a block takes
 * its base profile's, up to traditional), then the registered keys. Every
 * fault is reported: a block of an unknown profile, a leaf without a
 * traditional block, a value that does not parse as the leaf's type, a key
 * that does not resolve. fault is called for each (NULL: logged). Returns
 * the number of faults, the reader holds what is sound. nb_init() calls it
 * and stops the daemon on a fault. A second call starts over.
 */
extern unsigned int frr_profile_load(void (*fault)(const char *msg, void *arg), void *arg);

/* Before the YANG context goes (yang_terminate()): no node is kept. */
extern void frr_profile_unload(void);

/* The profiles the modules know, NULL-terminated, valid while loaded. */
extern const char *const *frr_profile_names(void);

/*
 * The active profile changed (frr_defaults_profile_set()). An unknown name
 * (no load yet, or no such identity) reads as traditional.
 */
extern void frr_profile_activate(const char *name);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_DEFAULTS_YANG_H */
