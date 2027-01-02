// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 *
 * Fixture of tools/bgp-extraction/test_gate.py, never compiled.
 */
struct vty;

#define VTY_DECLVAR_CONTEXT(structname, ptr)                                                      \
	struct structname *ptr = VTY_GET_CONTEXT(structname);                                     \
	VTY_CHECK_CONTEXT(ptr);
