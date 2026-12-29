// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What the policy hold (policy_hold.h) asks of the engines of route-maps,
 * access-lists and prefix-lists when it is released.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_POLICY_HOLD_ENGINES_H
#define _FRR_POLICY_HOLD_ENGINES_H

#include "policy_hold.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * The engine of kind runs in this process (on) or no longer (off). A
 * change of a transaction is recorded only for an engine that runs: mgmtd
 * and other processes that load the modules without the engines record
 * nothing from their transactions. What an engine records itself
 * (policy_hold_record()) is always released: it has the object, so it
 * runs, also in a process that never called its init (pbrd keeps
 * prefix-lists without prefix_list_init()).
 */
extern void policy_hold_engine_set(enum policy_kind kind, bool on);

/*
 * released is called, once per name, for each list or alias of kind that the
 * engine recorded, before the maps that name it. NULL: nobody but the maps is
 * told. For the kinds whose engine is not of the library.
 */
extern void policy_hold_list_released_set(enum policy_kind kind,
					  void (*released)(const char *name));

/*
 * The access-list afi/name changed: its add hook gets the list when it
 * exists, else its delete hook gets the list kept since its deletion. The
 * kept list is freed.
 */
extern void access_list_hold_release(int afi, const char *name);
/* The same for the prefix-list afi/name. */
extern void prefix_list_hold_release(int afi, const char *name);

/*
 * The map name changed: the add hook when it exists and existed_before is
 * false, the event hook when it exists, else the delete hook when it
 * existed before or was kept. A kept map is freed unless a delayed update
 * waits for it.
 */
extern void route_map_hold_release(const char *name, bool existed_before);

/* fn for every map whose entries name the list kind/name. */
extern void route_map_hold_dependents(enum policy_kind kind, const char *name,
				      void (*fn)(const char *map, void *arg), void *arg);
/* fn for every map whose entries call the map name. */
extern void route_map_hold_callers(const char *name, void (*fn)(const char *map, void *arg),
				   void *arg);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_POLICY_HOLD_ENGINES_H */
