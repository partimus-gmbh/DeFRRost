// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The stand-ins of tests/bgpd/test_bgp_self_macs.c, which the linker puts in place of
 * the functions of their names (--wrap, tests/bgpd/subdir.am).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _TEST_BGP_SELF_MACS_H
#define _TEST_BGP_SELF_MACS_H

struct ethaddr;
struct hash;
struct hash_bucket;

extern void __wrap_bgp_evpn_self_mac_changed(const struct ethaddr *mac);
extern void __real_hash_iterate(struct hash *hash, void (*func)(struct hash_bucket *, void *),
				void *arg);
extern void __wrap_hash_iterate(struct hash *hash, void (*func)(struct hash_bucket *, void *),
				void *arg);

#endif /* _TEST_BGP_SELF_MACS_H */
