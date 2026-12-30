// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The octets of the BGP D-PATH attribute: see bgp_dpath_wire.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "bgpd/bgp_dpath_wire.h"

enum bgp_dpath_fault bgp_dpath_wire_check(const uint8_t *octets, size_t size)
{
	return BGP_DPATH_SOUND;
}

const char *bgp_dpath_fault_str(enum bgp_dpath_fault fault)
{
	return "";
}

struct bgp_dpath_wire *bgp_dpath_wire_read(const uint8_t *octets, size_t size)
{
	return NULL;
}

struct bgp_dpath_wire *bgp_dpath_wire_prepend(const struct bgp_dpath_wire *in,
					      const struct bgp_dpath_domain *domain)
{
	return NULL;
}

struct bgp_dpath_wire *bgp_dpath_wire_intern(struct bgp_dpath_wire *wire)
{
	return wire;
}

void bgp_dpath_wire_unintern(struct bgp_dpath_wire **wire)
{
	*wire = NULL;
}

size_t bgp_dpath_wire_count(void)
{
	return 0;
}

uint32_t bgp_dpath_wire_key(const struct bgp_dpath_wire *wire)
{
	return 0;
}

const struct bgp_dpath *bgp_dpath_of(const struct bgp_dpath_wire *wire)
{
	static const struct bgp_dpath none;

	return &none;
}

bool bgp_dpath_family(afi_t afi, safi_t safi)
{
	return false;
}

bool bgp_dpath_update_refused(const struct bgp_dpath_update *update)
{
	return false;
}
