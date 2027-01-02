// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which of the other nodes of an Ethernet segment are there
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/darr.h"

#include "zebra/zebra_evpn_es_others.h"

static void add(struct zevpn_es_others *others, const struct ipaddr *vtep_ip, bool there,
		int64_t now_msec)
{
	*darr_append(others->nodes) = (struct zask_other){
		.there = there,
		.since_msec = now_msec,
	};
	*darr_append(others->vtep_ips) = *vtep_ip;
}

static void forget(struct zevpn_es_others *others, uint32_t at)
{
	darr_remove(others->nodes, at);
	darr_remove(others->vtep_ips, at);
}

void zevpn_es_others_begin(struct zevpn_es_others *others, int64_t now_msec)
{
	const struct ipaddr nobody = { .ipa_type = IPADDR_NONE };

	*others = (struct zevpn_es_others){};
	add(others, &nobody, false, now_msec);
}

void zevpn_es_others_end(struct zevpn_es_others *others)
{
	darr_free(others->nodes);
	darr_free(others->vtep_ips);
}

bool zevpn_es_others_hear(struct zevpn_es_others *others, const struct ipaddr *vtep_ip, bool there,
			  int64_t now_msec, int64_t long_msec)
{
	bool known = false, other = false;

	for (uint32_t i = darr_len(others->nodes); i--;) {
		struct zask_other *node = &others->nodes[i];

		if (ipaddr_is_same(&others->vtep_ips[i], vtep_ip)) {
			known = true;
			other = node->there != there;
			if (other)
				*node = (struct zask_other){ .there = there,
							     .since_msec = now_msec };
		} else if (!node->there && (now_msec - node->since_msec >= long_msec ||
					    (there && IS_IPADDR_NONE(&others->vtep_ips[i])))) {
			forget(others, i);
		}
	}
	if (known || !there)
		return other;
	add(others, vtep_ip, true, now_msec);
	return true;
}
