// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The reads of a bridge's forwarding table for the bridge domains that start
 * on it, without I/O.
 *
 * A host that was on an access port before its bridge domain had an instance
 * was heard when nobody wanted it, and one that is silent is never told again.
 * So an instance that starts, or gets another VLAN or bridge, asks for the
 * rows of its VLAN. The kernel can only give the table of a whole bridge, and
 * a large one takes it a good part of a second, during which no row is
 * written. So all VLANs of a bridge that ask share one read:
 *
 * - One read of a bridge at a time. It serves the VLANs that had asked when it
 *   began, and lets only their rows through.
 * - A VLAN that asks while a read is under way waits for the next one, also
 *   one the read serves: its rows may have come when it had no instance.
 * - A read ends once, by its own number: done, or refused for good, where the
 *   full read that follows brings the hosts of every instance. One that fails
 *   for a passing cause is asked again by the dataplane and stays under way.
 * - An instance that goes takes nothing back: rows of a VLAN without one are
 *   passed over. Of a bridge that goes nothing is asked any more
 *   (zfdb_read_forget()), its read under way ends like any other.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_FDB_READ_H
#define _ZEBRA_EVPN_FDB_READ_H

#include "zebra/zebra_vlan_set.h"

#ifdef __cplusplus
extern "C" {
#endif

/* The reads of one bridge */
struct zfdb_read {
	/* the VLANs that wait for a read to begin; 0: every row of the bridge */
	struct zebra_vlan_set asked;
	/* the number of the read under way, 0: none */
	uint32_t number;
};

/* What a caller does next */
enum zfdb_read_next {
	/* nothing: a read is under way, or nobody waits */
	ZFDB_READ_WAIT,
	/* zfdb_read_begin() */
	ZFDB_READ_BEGIN,
};

/* The instance of a VLAN wants its rows */
extern enum zfdb_read_next zfdb_read_ask(struct zfdb_read *r, vlanid_t vid);

/*
 * The read with this number, not 0, goes out for the VLANs it returns in vlans.
 * False: none is due.
 */
extern bool zfdb_read_begin(struct zfdb_read *r, uint32_t number, struct zebra_vlan_set *vlans);

/* It could not go out: its VLANs wait as before */
extern void zfdb_read_unsent(struct zfdb_read *r, const struct zebra_vlan_set *vlans);

/* The read with this number ended, behind its rows. Another one's end is nothing */
extern enum zfdb_read_next zfdb_read_done(struct zfdb_read *r, uint32_t number);

/* Nobody waits any more: the bridge is gone, or a read of everything is still to begin */
extern void zfdb_read_forget(struct zfdb_read *r);

/* Nothing is asked and nothing is under way */
extern bool zfdb_read_idle(const struct zfdb_read *r);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_FDB_READ_H */
