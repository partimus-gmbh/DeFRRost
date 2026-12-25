// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */
#ifndef _FX_ZEBRA_H
#define _FX_ZEBRA_H

#include "log.h"

#define CHECK_FLAG(V, F) ((V) & (F))
#define SET_FLAG(V, F)	 ((V) |= (F))
#define UNSET_FLAG(V, F) ((V) &= ~(F))

#ifdef __cplusplus
#define fx_cast(l, r) ((decltype(l))(r))
#else
#define fx_cast(l, r) (r)
#endif

#ifdef FX_BIG
#define FX_LIMIT 4096
#else
#define FX_LIMIT 16
#endif

#define FX_NAME(x) fx_##x

#endif /* _FX_ZEBRA_H */
