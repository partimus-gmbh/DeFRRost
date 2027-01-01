// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What the show commands say about the D-PATH of a path: see bgp_dpath_show.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "memory.h"
#include "printfrr.h"

#include "bgpd/bgp_dpath_show.h"

/* "4294967295:65535:ipvpn " */
#define DPATH_DOMAIN_TEXT 24

/* The type of a domain is for the operator: a word where it has one */
static const char *dpath_isf_word(uint8_t isf)
{
	switch (isf) {
	case BGP_DPATH_ISF_LOCAL:
		return "local";
	case BGP_DPATH_ISF_EVPN:
		return "evpn";
	case BGP_DPATH_ISF_IPVPN:
		return "ipvpn";
	}
	return NULL;
}

/* The domains with a space between them, their types as words or as numbers */
static void dpath_domains(struct fbuf *buf, const struct bgp_dpath *path, bool words)
{
	for (uint16_t i = 0; i < path->length; i++) {
		const struct bgp_dpath_domain *domain = &path->domain[i];
		const char *word = words ? dpath_isf_word(domain->isf) : NULL;

		bprintfrr(buf, "%s%u:%u:", i ? " " : "", domain->id.global_admin,
			  domain->id.local_admin);
		if (word)
			bprintfrr(buf, "%s", word);
		else
			bprintfrr(buf, "%u", domain->isf);
	}
}

static bool dpath_shown_looped(const struct bgp_dpath_shown *shown)
{
	return shown->tenant && bgp_dpath_looped(bgp_dpath_of(shown->wire), shown->tenant);
}

static const char *dpath_origin_word(const struct bgp_dpath_from *from)
{
	switch (from->origin) {
	case BGP_DPATH_HOME:
		return "home";
	case BGP_DPATH_THIS_DOMAIN:
		return "thisDomain";
	case BGP_DPATH_BY_GATEWAY:
		return from->leaked ? "leakedHere" : "gateway";
	case BGP_DPATH_NOT_KNOWN:
	case BGP_DPATH_ORIGINS:
		break;
	}
	return "notKnown";
}

/* Each segment with its domains, as they stand in the attribute */
static json_object *dpath_segments_json(const struct bgp_dpath_wire *wire)
{
	json_object *json_segments = json_object_new_array();
	const struct bgp_dpath_domain *domain = wire->path.domain;

	for (size_t at = 0; at < wire->size; at += 1 + wire->octets[at] * BGP_DPATH_DOMAIN_SIZE) {
		json_object *json_segment = json_object_new_object();
		json_object *json_domains = json_object_new_array();

		for (uint8_t i = 0; i < wire->octets[at]; i++, domain++) {
			json_object *json_domain = json_object_new_object();

			json_object_int_add(json_domain, "globalAdmin", domain->id.global_admin);
			json_object_int_add(json_domain, "localAdmin", domain->id.local_admin);
			json_object_int_add(json_domain, "isfSafiType", domain->isf);
			json_object_array_add(json_domains, json_domain);
		}
		json_object_object_add(json_segment, "domains", json_domains);
		json_object_array_add(json_segments, json_segment);
	}
	return json_segments;
}

void bgp_dpath_show_json(json_object *json_path, const struct bgp_dpath_shown *shown)
{
	const struct bgp_dpath *path = bgp_dpath_of(shown->wire);

	if (path->length) {
		const size_t size = path->length * DPATH_DOMAIN_TEXT + 1;
		char *text = XCALLOC(MTYPE_TMP, size);
		struct fbuf buf = { .buf = text, .pos = text, .len = size - 1 };
		json_object *json_dpath = json_object_new_object();

		dpath_domains(&buf, path, false);
		json_object_string_add(json_dpath, "string", text);
		json_object_int_add(json_dpath, "length", path->length);
		json_object_object_add(json_dpath, "segments", dpath_segments_json(shown->wire));
		if (path->written)
			json_object_int_add(json_dpath, "writtenHere", path->written);
		json_object_object_add(json_path, "dPath", json_dpath);
		XFREE(MTYPE_TMP, text);
	}
	if (!shown->tenant || !shown->tenant->has_id)
		return;
	json_object_string_add(json_path, "dPathOrigin", dpath_origin_word(&shown->from));
	if (dpath_shown_looped(shown))
		json_object_string_addf(json_path, "dPathLoopedBy", "%u:%u",
					shown->tenant->id.global_admin,
					shown->tenant->id.local_admin);
}

char *bgp_dpath_show_text(const struct bgp_dpath_shown *shown)
{
	const struct bgp_dpath *path = bgp_dpath_of(shown->wire);
	const size_t size = path->length * DPATH_DOMAIN_TEXT + 128;
	struct fbuf buf;
	char *text;

	/* the domains say all: a path without one is at home or of this domain */
	if (!path->length)
		return NULL;
	text = XCALLOC(MTYPE_TMP, size);
	buf = (struct fbuf){ .buf = text, .pos = text, .len = size - 1 };
	bprintfrr(&buf, "      D-PATH: ");
	dpath_domains(&buf, path, true);
	if (path->written)
		bprintfrr(&buf, ", %u written here", path->written);
	if (dpath_shown_looped(shown))
		bprintfrr(&buf, ", looped: %u:%u is of this VRF, not leaked and not announced",
			  shown->tenant->id.global_admin, shown->tenant->id.local_admin);
	bprintfrr(&buf, "\n");
	return text;
}

const char *bgp_dpath_door_word(enum bgp_dpath_door door)
{
	switch (door) {
	case BGP_DPATH_REFUSED_LOOPED:
		return "domainPathLoop";
	case BGP_DPATH_REFUSED_NOT_KNOWN:
		return "domainPathNotKnown";
	case BGP_DPATH_REFUSED_NOT_SELECTED:
		return "domainPathNotBest";
	case BGP_DPATH_AS_IT_IS:
	case BGP_DPATH_WITH_DOMAIN:
	case BGP_DPATH_DOORS:
		break;
	}
	return NULL;
}
