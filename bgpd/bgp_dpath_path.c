// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * D-PATH and the paths of a table: see bgp_dpath_path.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "json.h"
#include "vty.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_copy.h"
#include "bgpd/bgp_dpath_path.h"
#include "bgpd/bgp_dpath_show.h"
#include "bgpd/bgp_dpath_wire.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_path.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"

enum bgp_dpath_way bgp_dpath_way_of(const struct bgp_path_info *path)
{
	const struct bgp_path_info_extra_vrfleak *leak = path->extra ? path->extra->vrfleak : NULL;

	if (!leak || !leak->parent)
		return path->sub_type == BGP_ROUTE_IMPORTED ? BGP_DPATH_WAY_NOT_KNOWN
							    : BGP_DPATH_WAY_MADE_HERE;
	switch ((enum bgp_copy_kind)leak->link.kind) {
	case BGP_COPY_EVPN_IMPORT:
		return BGP_DPATH_WAY_FABRIC;
	case BGP_COPY_VRF_IMPORT:
		return bgp_path_info_leaked(path) ? BGP_DPATH_WAY_LEAKED : BGP_DPATH_WAY_VPN;
	case BGP_COPY_VPN_EXPORT:
	case BGP_COPY_ES_IMPORT:
	case BGP_COPY_TYPE5_EXPORT:
	case BGP_COPY_VPN_PROJECTION:
		break;
	}
	return BGP_DPATH_WAY_NOT_KNOWN;
}

/* The aggregate of path knows it from its contributors. One that is gone does not. */
static struct bgp_dpath_from dpath_from_aggregate(const struct bgp_path_info *path)
{
	const struct bgp_table *table = bgp_dest_table(path->net);
	struct bgp_dpath_from from = { .origin = BGP_DPATH_NOT_KNOWN };
	const struct bgp_aggregate *aggregate;
	struct bgp_dest *dest;

	dest = bgp_node_lookup(table->bgp->aggregate[table->afi][table->safi],
			       bgp_dest_get_prefix(path->net));
	if (!dest)
		return from;
	aggregate = bgp_dest_get_bgp_aggregate_info(dest);
	if (aggregate)
		from = aggregate->dpath.from;
	bgp_dest_unlock_node(dest);
	return from;
}

struct bgp_dpath_from bgp_dpath_from_of(const struct bgp_path_info *path)
{
	if (path->sub_type == BGP_ROUTE_AGGREGATE)
		return dpath_from_aggregate(path);
	return bgp_dpath_from(bgp_dpath_way_of(path), bgp_dpath_of(bgp_attr_get_dpath(path->attr)));
}

int bgp_dpath_path_cmp(const struct bgp *bgp, safi_t safi, const struct bgp_path_info *a,
		       const struct bgp_path_info *b)
{
	static const struct bgp_dpath_tenant nobody = {};
	const struct bgp_dpath_tenant *tenant = safi == SAFI_UNICAST ? &bgp->dpath : &nobody;
	const struct bgp_dpath_wire *a_path = bgp_attr_get_dpath(a->attr);
	const struct bgp_dpath_wire *b_path = bgp_attr_get_dpath(b->attr);
	struct bgp_dpath_from a_from, b_from;

	if (!tenant->has_id && a_path == b_path)
		return 0;
	a_from = bgp_dpath_from_of(a);
	b_from = bgp_dpath_from_of(b);
	return bgp_dpath_cmp(tenant, &a_from, bgp_dpath_of(a_path), &b_from, bgp_dpath_of(b_path));
}

enum bgp_dpath_door bgp_dpath_path_leak(const struct bgp *source, const struct bgp_path_info *path,
					struct attr *attr)
{
	const struct bgp_dpath_from from = bgp_dpath_from_of(path);
	struct bgp_dpath_wire *in = bgp_attr_get_dpath(attr), *out;
	struct bgp_dpath_domain mark;
	enum bgp_dpath_door door;

	door = bgp_dpath_leak(&source->dpath, &from, bgp_dpath_of(in), &mark);
	if (door != BGP_DPATH_WITH_DOMAIN)
		return door;
	out = bgp_dpath_wire_prepend(in, &mark);
	/* longer than an attribute can be: a route that can not have the domain does not leave */
	if (!out)
		return BGP_DPATH_REFUSED_NOT_KNOWN;
	bgp_attr_set_dpath(attr, out);
	if (in && !in->refcnt)
		bgp_dpath_wire_unintern(&in);
	return door;
}

static enum bgp_dpath_door dpath_path_announce(const struct bgp *tenant,
					       const struct bgp_path_info *path)
{
	const struct bgp_dpath_from from = bgp_dpath_from_of(path);

	return bgp_dpath_announce(&tenant->dpath, &from,
				  bgp_dpath_of(bgp_attr_get_dpath(path->attr)),
				  bgp_path_is_selected(path));
}

bool bgp_dpath_path_stays(const struct bgp *tenant, const struct bgp_path_info *path)
{
	return dpath_path_announce(tenant, path) != BGP_DPATH_AS_IT_IS;
}

void bgp_dpath_path_show(struct vty *vty, struct json_object *json_path, const struct bgp *bgp,
			 safi_t safi, const struct bgp_path_info *path, const struct attr *attr)
{
	/* a path that is not in a table is one that a neighbor sent or gets */
	const bool of_tenant = safi == SAFI_UNICAST && path->net && bgp->dpath.has_id;
	struct bgp_dpath_shown shown = { .wire = bgp_attr_get_dpath(attr) };
	const char *not_announced = NULL, *not_leaked = NULL;
	struct bgp_dpath_domain mark;
	char *text;

	if (of_tenant) {
		shown.tenant = &bgp->dpath;
		shown.from = bgp_dpath_from_of(path);
		if (bgp_dpath_way_of(path) != BGP_DPATH_WAY_FABRIC)
			not_announced = bgp_dpath_door_word(dpath_path_announce(bgp, path));
		if (bgp_dpath_way_of(path) != BGP_DPATH_WAY_LEAKED)
			not_leaked = bgp_dpath_door_word(bgp_dpath_leak(&bgp->dpath, &shown.from,
									bgp_dpath_of(shown.wire),
									&mark));
	}
	if (json_path) {
		bgp_dpath_show_json(json_path, &shown);
		if (not_announced)
			json_object_string_add(json_path, "dPathNotAnnounced", not_announced);
		if (not_leaked)
			json_object_string_add(json_path, "dPathNotLeaked", not_leaked);
		return;
	}
	text = bgp_dpath_show_text(&shown);
	if (text)
		vty_out(vty, "%s", text);
	XFREE(MTYPE_TMP, text);
	if (not_announced || not_leaked)
		vty_out(vty, "      D-PATH keeps it here:%s%s%s%s%s%s%s\n",
			not_announced ? " not announced (" : "", not_announced ?: "",
			not_announced ? ")" : "", not_announced && not_leaked ? "," : "",
			not_leaked ? " not leaked (" : "", not_leaked ?: "", not_leaked ? ")" : "");
}

void bgp_dpath_tenant_set(struct bgp *tenant, const struct bgp_dpath_tenant *want)
{
	if (tenant->dpath.has_id == want->has_id &&
	    tenant->dpath.id.global_admin == want->id.global_admin &&
	    tenant->dpath.id.local_admin == want->id.local_admin)
		return;
	tenant->dpath = *want;
	bgp_aggregate_domain_changed(tenant);
	for (afi_t afi = AFI_IP; afi <= AFI_IP6; afi++) {
		/* the selection asks the announcement into the fabric again */
		bgp_recalculate_afi_safi_bestpaths(tenant, afi, SAFI_UNICAST);
		vpn_leak_postchange(BGP_VPN_POLICY_DIR_TOVPN, afi, bgp_get_default(), tenant);
	}
}

int bgp_dpath_length_cmp(const struct bgp_path_info *a, const struct bgp_path_info *b)
{
	return numcmp(bgp_dpath_of(bgp_attr_get_dpath(a->attr))->length,
		      bgp_dpath_of(bgp_attr_get_dpath(b->attr))->length);
}
