// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The reads of a bridge's forwarding table for the bridge domains that start
 * on it, without I/O. See zebra_evpn_fdb_read.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_evpn_fdb_read.h"

static enum zfdb_read_next next(const struct zfdb_read *r)
{
	return r->number || zebra_vlan_set_empty(&r->asked) ? ZFDB_READ_WAIT : ZFDB_READ_BEGIN;
}

enum zfdb_read_next zfdb_read_ask(struct zfdb_read *r, vlanid_t vid)
{
	zebra_vlan_set_add(&r->asked, vid);
	return next(r);
}

bool zfdb_read_begin(struct zfdb_read *r, uint32_t number, struct zebra_vlan_set *vlans)
{
	if (next(r) != ZFDB_READ_BEGIN)
		return false;
	*vlans = r->asked;
	r->asked = (struct zebra_vlan_set){};
	r->number = number;
	return true;
}

void zfdb_read_unsent(struct zfdb_read *r, const struct zebra_vlan_set *vlans)
{
	zebra_vlan_set_join(&r->asked, vlans);
	r->number = 0;
}

enum zfdb_read_next zfdb_read_done(struct zfdb_read *r, uint32_t number)
{
	if (!r->number || r->number != number)
		return ZFDB_READ_WAIT;
	r->number = 0;
	return next(r);
}

void zfdb_read_forget(struct zfdb_read *r)
{
	r->asked = (struct zebra_vlan_set){};
}

bool zfdb_read_idle(const struct zfdb_read *r)
{
	return !r->number && zebra_vlan_set_empty(&r->asked);
}
