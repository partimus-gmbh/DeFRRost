// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The one owner of the devices with a virtual router's MAC: its requests and messages
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_dplane.h"
#include "zebra/zebra_tc.h"
#include "zebra/zebra_vown_wire.h"

DEFINE_HOOK(zvown_word, (const struct zvown_word *word), (word));

void zvown_init(void)
{
}

void zvown_terminate(void)
{
	if (zvown_count())
		hook_call(zvown_word, NULL);
}

void zvown_start(void)
{
}

void zvown_configure(ifindex_t parent, ifindex_t bridge, vlanid_t vlan,
		     const struct zvown_want *wants)
{
}

void zvown_configured(void)
{
}

void zvown_pass(void)
{
}

unsigned int zvown_count(void)
{
	return 0;
}

void zvown_link_told(ifindex_t ifindex)
{
}

void zvown_hold_told(const struct zebra_dplane_ctx *ctx)
{
}

void zvown_addr_told(ifindex_t ifindex, const struct prefix *p, bool present, uint32_t flags)
{
}

bool zvown_look_answer(const struct zebra_dplane_ctx *ctx)
{
	return false;
}

bool zvown_addr_answer(const struct zebra_dplane_ctx *ctx)
{
	return false;
}

int zvown_filter_answer(const struct zebra_tc_result *r)
{
	return 0;
}

int zvown_filter_told(const struct zebra_tc_filter_event *ev)
{
	return 0;
}

int zvown_filters_deleted(ifindex_t ifindex)
{
	return 0;
}

bool zvown_has(ifindex_t ifindex)
{
	return false;
}

bool zvown_has_addr(ifindex_t ifindex, const struct prefix *p)
{
	return false;
}

void zvown_session(void)
{
}

void zvown_session_lost(void)
{
}

void zvown_vrrpd_ends(void)
{
}

void zvown_role(ifindex_t parent, uint32_t run, enum vown_role role)
{
}

void zvown_ended(ifindex_t parent, uint32_t run)
{
}

void zvown_silent(ifindex_t parent, uint32_t run)
{
}

void zvown_ends(void (*then)(bool closed))
{
}

void zvown_show(struct vty *vty, struct json_object *json)
{
}
