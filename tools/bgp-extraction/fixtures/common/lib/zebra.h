// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 *
 * Fixture of tools/bgp-extraction/test_gate.py, never compiled.
 */
#include <stdint.h>
#include <stdbool.h>

typedef enum { AFI_UNSPEC = 0, AFI_IP = 1, AFI_IP6 = 2, AFI_MAX = 3 } afi_t;

#define CHECK_FLAG(V, F) ((V) & (F))
