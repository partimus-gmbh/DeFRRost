// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What a policy reads and writes when bgpd asks it about a route.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "policy_statement.h"

#include "bgpd/bgp_policy_object.h"

void bgp_policy_object_over(struct bgp_policy_object *obj, struct bgp_dest *dest,
			    const struct bgp_path_info *source, struct peer *peer,
			    struct peer *from, struct attr *working)
{
	const struct bgp_path_info_extra_evpn *evpn = NULL;

	memset(&obj->path, 0, sizeof(obj->path));
	obj->extra = (struct bgp_path_info_extra){};
	obj->path.peer = peer;
	obj->path.from = from;
	obj->path.net = dest;
	obj->path.extra = &obj->extra;
	bgp_path_info_attr_init(&obj->path, working);
	/* a neighbor beside the sender is the receiver */
	obj->received_from = from ? from : peer;
	obj->sent_to = from ? peer : NULL;
	obj->stored = NULL;
	obj->next_hop_set = false;
	if (source) {
		bgp_path_info_flags_copy(&obj->path, source);
		obj->path.type = source->type;
		obj->path.sub_type = source->sub_type;
		/* for bgp_path_igp_metric() to read by: the object is on no list of the entry */
		obj->path.nexthop = source->nexthop;
		if (source->extra) {
			obj->extra = *source->extra;
			evpn = source->extra->evpn;
		}
	}

	/* bgp_path_info_extra_get() makes this part for a path of an EVPN table that lacks it */
	obj->evpn = evpn ? *evpn : (struct bgp_path_info_extra_evpn){};
	if (evpn || (dest && bgp_dest_get_prefix(dest)->family == AF_EVPN))
		obj->extra.evpn = &obj->evpn;
}

void bgp_policy_object_make(struct bgp_policy_object *obj, struct bgp_dest *dest,
			    const struct bgp_path_info *source, struct peer *peer,
			    struct peer *from, const struct attr *attr)
{
	bgp_attr_working_copy(&obj->attr, attr);
	bgp_policy_object_over(obj, dest, source, peer, from, &obj->attr);
}

void bgp_policy_object_take(struct bgp_policy_object *obj, struct attr *to)
{
	assert(obj->path.attr == &obj->attr);
	bgp_attr_working_copy_take(to, &obj->attr);
}

void bgp_policy_object_drop(struct bgp_policy_object *obj)
{
	assert(obj->path.attr == &obj->attr);
	bgp_attr_working_copy_drop(&obj->attr);
}

static void *object_copy(const void *object)
{
	return (void *)object;
}

static void object_take(void *object, void *copy)
{
}

static void object_drop(void *copy)
{
}

const struct policy_route_ops bgp_policy_route_ops = {
	.copy = object_copy,
	.take = object_take,
	.drop = object_drop,
};
