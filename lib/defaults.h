// SPDX-License-Identifier: ISC
/*
 * FRR switchable defaults.
 * Copyright (C) 2017-2019  David Lamparter for NetDEF, Inc.
 */

#ifndef _FRR_DEFAULTS_H
#define _FRR_DEFAULTS_H

#include "hook.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * The active profile, a name of the profile identities of frr-defaults.
 * The leaf /frr-defaults:defaults/profile sets it (defaults_nb.c), and only
 * it: a daemon or a test does not set it on its own.
 *
 * The values a profile gives are the profile blocks of the YANG modules,
 * read through defaults_yang.h.
 */
/* the size of a buffer that holds the name of a profile */
#define FRR_PROFILE_NAME_SIZE 64
extern void frr_defaults_profile_set(const char *profile);
/* the end of a transaction: announce a change it made (frr_defaults_change) */
extern void frr_defaults_change_flush(void);
extern const char *frr_defaults_profile(void);

/*
 * Called after frr_defaults_profile_set() changed the profile, once the
 * reader (defaults_yang.h) holds the values of the new one. A change by a
 * transaction is announced when the transaction ended, its running tree in
 * place. A daemon evaluates here what depends on the value of an unset
 * leaf.
 */
DECLARE_HOOK(frr_defaults_change, (), ());

#ifdef __cplusplus
}
#endif

#endif /* _FRR_DEFAULTS_H */
