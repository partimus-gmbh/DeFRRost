// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The state of the groups of /frr-vrrp:vrrp that is the protocol's
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */
#include <zebra.h>

#include "lib/northbound.h"
#include "lib/printfrr.h"
#include "lib/yang_wrappers.h"

#include "vrrp.h"
#include "vrrp_backend.h"

/*
 * The election of the leaf's family, which for IPv4 can be the one over IPv6. NULL: it runs
 * nothing, or has none of the family
 */
static const struct vrrp_router *election(const struct nb_cb_get_elem_args *args)
{
	const struct vrrp_vrouter *vr = args->list_entry;
	/* no name of an interface has a slash */
	const bool ipv6 = strstr(args->xpath, "/ipv6/");
	const struct vrrp_router *r = ipv6 ? vr->v6 : vrrp_ip4_router(vr);

	if (!r->number || (ipv6 && !r->addrs->count))
		return NULL;
	return r;
}

static struct yang_data *source_elem(struct nb_cb_get_elem_args *args)
{
	const struct vrrp_router *r = election(args);

	return r && !ipaddr_is_zero(&r->src) ? yang_data_new_ip(args->xpath, &r->src) : NULL;
}

static struct yang_data *priority_elem(struct nb_cb_get_elem_args *args)
{
	const struct vrrp_router *r = election(args);

	return r ? yang_data_new_uint8(args->xpath, r->priority) : NULL;
}

static struct yang_data *interval_elem(struct nb_cb_get_elem_args *args)
{
	const struct vrrp_router *r = election(args);

	return r ? yang_data_new_uint16(args->xpath, r->master_adver_interval) : NULL;
}

static struct yang_data *skew_elem(struct nb_cb_get_elem_args *args)
{
	const struct vrrp_router *r = election(args);

	return r ? yang_data_new_uint16(args->xpath, r->skew_time) : NULL;
}

static struct yang_data *transitions_elem(struct nb_cb_get_elem_args *args)
{
	const struct vrrp_router *r = election(args);

	return r ? yang_data_new_uint64(args->xpath, r->stats.trans_cnt) : NULL;
}

static struct yang_data *sent_elem(struct nb_cb_get_elem_args *args)
{
	const struct vrrp_router *r = election(args);

	return r ? yang_data_new_uint64(args->xpath, r->stats.adver_tx_cnt) : NULL;
}

static struct yang_data *received_elem(struct nb_cb_get_elem_args *args)
{
	const struct vrrp_router *r = election(args);

	return r ? yang_data_new_uint64(args->xpath, r->stats.adver_rx_cnt) : NULL;
}

static const void *group_get_next(struct nb_cb_get_next_args *args)
{
	return vrrp_group_next(args->list_entry);
}

static int group_get_keys(struct nb_cb_get_keys_args *args)
{
	const struct vrrp_vrouter *vr = args->list_entry;

	args->keys->num = 2;
	strlcpy(args->keys->key[0], vr->interface, sizeof(args->keys->key[0]));
	snprintfrr(args->keys->key[1], sizeof(args->keys->key[1]), "%u", vr->vrid);
	return NB_OK;
}

static const void *group_lookup_entry(struct nb_cb_lookup_entry_args *args)
{
	return vrrp_group_find(args->keys->key[0], strtoul(args->keys->key[1], NULL, 10));
}

#define GROUP "/frr-vrrp:vrrp/group"

/* zebra has the configuration, and the state of the devices */
const struct frr_yang_module_info frr_vrrp_state_info = {
	.name = "frr-vrrp",
	.ignore_cfg_cbs = true,
	.nodes = {
		{
			.xpath = GROUP,
			.cbs.get_next = group_get_next,
			.cbs.get_keys = group_get_keys,
			.cbs.lookup_entry = group_lookup_entry,
		},
		{
			.xpath = GROUP "/ipv4/source-address",
			.cbs.get_elem = source_elem,
		},
		{
			.xpath = GROUP "/ipv4/effective-priority",
			.cbs.get_elem = priority_elem,
		},
		{
			.xpath = GROUP "/ipv4/master-advertisement-interval",
			.cbs.get_elem = interval_elem,
		},
		{
			.xpath = GROUP "/ipv4/skew-time",
			.cbs.get_elem = skew_elem,
		},
		{
			.xpath = GROUP "/ipv4/counters/state-transitions",
			.cbs.get_elem = transitions_elem,
		},
		{
			.xpath = GROUP "/ipv4/counters/advertisements-sent",
			.cbs.get_elem = sent_elem,
		},
		{
			.xpath = GROUP "/ipv4/counters/advertisements-received",
			.cbs.get_elem = received_elem,
		},
		{
			.xpath = GROUP "/ipv4/state",
			.cbs.flags = F_NB_CB_STATE_ELSEWHERE,
		},
		{
			.xpath = GROUP "/ipv4/state-detail",
			.cbs.flags = F_NB_CB_STATE_ELSEWHERE,
		},
		{
			.xpath = GROUP "/ipv4/virtual-mac",
			.cbs.flags = F_NB_CB_STATE_ELSEWHERE,
		},
		{
			.xpath = GROUP "/ipv4/device",
			.cbs.flags = F_NB_CB_STATE_ELSEWHERE,
		},
		{
			.xpath = GROUP "/ipv6/source-address",
			.cbs.get_elem = source_elem,
		},
		{
			.xpath = GROUP "/ipv6/effective-priority",
			.cbs.get_elem = priority_elem,
		},
		{
			.xpath = GROUP "/ipv6/master-advertisement-interval",
			.cbs.get_elem = interval_elem,
		},
		{
			.xpath = GROUP "/ipv6/skew-time",
			.cbs.get_elem = skew_elem,
		},
		{
			.xpath = GROUP "/ipv6/counters/state-transitions",
			.cbs.get_elem = transitions_elem,
		},
		{
			.xpath = GROUP "/ipv6/counters/advertisements-sent",
			.cbs.get_elem = sent_elem,
		},
		{
			.xpath = GROUP "/ipv6/counters/advertisements-received",
			.cbs.get_elem = received_elem,
		},
		{
			.xpath = GROUP "/ipv6/state",
			.cbs.flags = F_NB_CB_STATE_ELSEWHERE,
		},
		{
			.xpath = GROUP "/ipv6/state-detail",
			.cbs.flags = F_NB_CB_STATE_ELSEWHERE,
		},
		{
			.xpath = GROUP "/ipv6/virtual-mac",
			.cbs.flags = F_NB_CB_STATE_ELSEWHERE,
		},
		{
			.xpath = GROUP "/ipv6/device",
			.cbs.flags = F_NB_CB_STATE_ELSEWHERE,
		},
		{
			.xpath = NULL,
		},
	},
};
