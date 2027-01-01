// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The octets of the BGP D-PATH attribute: see bgp_dpath_wire.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "jhash.h"
#include "memory.h"

#include "bgpd/bgp_dpath_wire.h"
#include "bgpd/bgp_memory.h"

DEFINE_MTYPE(BGPD, BGP_DPATH, "BGP D-PATH");

static int dpath_wire_cmp(const struct bgp_dpath_wire *a, const struct bgp_dpath_wire *b)
{
	return numcmp(a->size, b->size) ?: memcmp(a->octets, b->octets, a->size)
						   ?: numcmp(a->path.written, b->path.written);
}

uint32_t bgp_dpath_wire_key(const struct bgp_dpath_wire *wire)
{
	return jhash(wire->octets, wire->size, 0x6d3f8a21);
}

DECLARE_HASH(bgp_dpath_wires, struct bgp_dpath_wire, item, dpath_wire_cmp, bgp_dpath_wire_key);

static struct bgp_dpath_wires_head dpath_wires = INIT_HASH(dpath_wires);

static size_t dpath_segment_size(uint8_t domains)
{
	return 1 + (size_t)domains * BGP_DPATH_DOMAIN_SIZE;
}

enum bgp_dpath_fault bgp_dpath_wire_check(const uint8_t *octets, size_t size)
{
	size_t at = 0;

	if (size < BGP_DPATH_MIN_SIZE)
		return BGP_DPATH_TOO_SHORT;
	while (at < size) {
		if (size - at < BGP_DPATH_MIN_SIZE)
			return BGP_DPATH_SHORT_REST;
		if (!octets[at])
			return BGP_DPATH_EMPTY_SEGMENT;
		if (dpath_segment_size(octets[at]) > size - at)
			return BGP_DPATH_OVER_END;
		at += dpath_segment_size(octets[at]);
	}
	return BGP_DPATH_SOUND;
}

const char *bgp_dpath_fault_str(enum bgp_dpath_fault fault)
{
	switch (fault) {
	case BGP_DPATH_SOUND:
		return "sound";
	case BGP_DPATH_TOO_SHORT:
		return "shorter than 8 octets";
	case BGP_DPATH_EMPTY_SEGMENT:
		return "a domain segment without a domain";
	case BGP_DPATH_OVER_END:
		return "a domain segment longer than the attribute";
	case BGP_DPATH_SHORT_REST:
		return "less than 8 octets behind the last domain segment";
	case BGP_DPATH_FAULTS:
		break;
	}
	assert(!"a fault of a D-PATH without words");
}

static struct bgp_dpath_domain dpath_domain_get(const uint8_t *octets)
{
	return (struct bgp_dpath_domain){
		.id.global_admin = (uint32_t)octets[0] << 24 | (uint32_t)octets[1] << 16 |
				   (uint32_t)octets[2] << 8 | octets[3],
		.id.local_admin = (uint16_t)(octets[4] << 8 | octets[5]),
		.isf = octets[6],
	};
}

static void dpath_domain_put(uint8_t *octets, const struct bgp_dpath_domain *domain)
{
	octets[0] = domain->id.global_admin >> 24;
	octets[1] = domain->id.global_admin >> 16;
	octets[2] = domain->id.global_admin >> 8;
	octets[3] = domain->id.global_admin;
	octets[4] = domain->id.local_admin >> 8;
	octets[5] = domain->id.local_admin;
	octets[6] = domain->isf;
}

/* A value for size sound octets, which the caller writes before dpath_wire_index() */
static struct bgp_dpath_wire *dpath_wire_new(size_t size)
{
	struct bgp_dpath_wire *wire = XCALLOC(MTYPE_BGP_DPATH, sizeof(*wire));

	wire->size = size;
	wire->octets = XMALLOC(MTYPE_BGP_DPATH, size);
	return wire;
}

/* The domains of the octets of wire */
static void dpath_wire_index(struct bgp_dpath_wire *wire)
{
	struct bgp_dpath_domain *domains;
	size_t at, count = 0;

	for (at = 0; at < wire->size; at += dpath_segment_size(wire->octets[at]))
		count += wire->octets[at];
	domains = XCALLOC(MTYPE_BGP_DPATH, count * sizeof(*domains));
	wire->path.length = count;
	wire->path.domain = domains;
	for (at = 0; at < wire->size; at += dpath_segment_size(wire->octets[at]))
		for (size_t i = 0; i < wire->octets[at]; i++)
			*domains++ = dpath_domain_get(wire->octets + at + 1 +
						      i * BGP_DPATH_DOMAIN_SIZE);
}

static void dpath_wire_free(struct bgp_dpath_wire *wire)
{
	struct bgp_dpath_domain *domains = (struct bgp_dpath_domain *)wire->path.domain;

	XFREE(MTYPE_BGP_DPATH, domains);
	XFREE(MTYPE_BGP_DPATH, wire->octets);
	XFREE(MTYPE_BGP_DPATH, wire);
}

struct bgp_dpath_wire *bgp_dpath_wire_read(const uint8_t *octets, size_t size)
{
	struct bgp_dpath_wire *wire;

	if (size > UINT16_MAX || bgp_dpath_wire_check(octets, size) != BGP_DPATH_SOUND)
		return NULL;
	wire = dpath_wire_new(size);
	memcpy(wire->octets, octets, size);
	dpath_wire_index(wire);
	return wire;
}

struct bgp_dpath_wire *bgp_dpath_wire_dup(const struct bgp_dpath_wire *wire)
{
	struct bgp_dpath_wire *dup = bgp_dpath_wire_read(wire->octets, wire->size);

	dup->path.written = wire->path.written;
	return dup;
}

struct bgp_dpath_wire *bgp_dpath_wire_prepend(const struct bgp_dpath_wire *in,
					      const struct bgp_dpath_domain *domain)
{
	/* the first segment takes 255 domains, the next one opens another segment */
	const uint8_t first = in && in->octets[0] < UINT8_MAX ? in->octets[0] : 0;
	const uint8_t *behind = in ? in->octets + (first ? 1 : 0) : NULL;
	const size_t left = in ? in->size - (first ? 1 : 0) : 0;
	struct bgp_dpath_wire *wire;

	if (BGP_DPATH_MIN_SIZE + left > UINT16_MAX)
		return NULL;
	wire = dpath_wire_new(BGP_DPATH_MIN_SIZE + left);
	wire->octets[0] = first + 1;
	dpath_domain_put(wire->octets + 1, domain);
	if (left)
		memcpy(wire->octets + BGP_DPATH_MIN_SIZE, behind, left);
	dpath_wire_index(wire);
	wire->path.written = bgp_dpath_of(in)->written + 1;
	return wire;
}

struct bgp_dpath_wire *bgp_dpath_wire_intern(struct bgp_dpath_wire *wire)
{
	struct bgp_dpath_wire *shared = wire;

	if (!wire->refcnt) {
		shared = bgp_dpath_wires_add(&dpath_wires, wire);
		if (shared)
			dpath_wire_free(wire);
		else
			shared = wire;
	}
	shared->refcnt++;
	return shared;
}

void bgp_dpath_wire_unintern(struct bgp_dpath_wire **wire)
{
	struct bgp_dpath_wire *gone = *wire;

	*wire = NULL;
	if (!gone)
		return;
	/* one without a reference was never shared */
	if (gone->refcnt) {
		if (--gone->refcnt)
			return;
		bgp_dpath_wires_del(&dpath_wires, gone);
	}
	dpath_wire_free(gone);
}

size_t bgp_dpath_wire_count(void)
{
	return bgp_dpath_wires_count(&dpath_wires);
}

const struct bgp_dpath *bgp_dpath_of(const struct bgp_dpath_wire *wire)
{
	static const struct bgp_dpath none;

	return wire ? &wire->path : &none;
}

bool bgp_dpath_family(afi_t afi, safi_t safi)
{
	if (safi == SAFI_EVPN)
		return afi == AFI_L2VPN;
	return safi == SAFI_MPLS_VPN && (afi == AFI_IP || afi == AFI_IP6);
}

bool bgp_dpath_update_refused(const struct bgp_dpath_update *update)
{
	return update->nlri || (update->mp_reach && !bgp_dpath_family(update->afi, update->safi));
}
