// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 *
 * Fixture of tools/bgp-extraction/test_gate.py, never compiled.
 */
struct bgp {
	uint32_t metric[AFI_MAX];
	bool frozen;
};

extern void fx_refresh(struct bgp *bgp, afi_t afi);
extern void fx_record(struct bgp *bgp, uint32_t value);
extern bool fx_peek(const struct bgp *bgp);
