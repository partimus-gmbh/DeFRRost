// SPDX-License-Identifier: GPL-2.0-or-later
/* BGP Nexthop Group Support
 * Copyright (C) 2023 NVIDIA Corporation
 * Copyright (C) 2023 6WIND
 */

#include <zebra.h>

#include <bgpd/bgpd.h>
#include <bgpd/bgp_debug.h>
#include <bgpd/bgp_nhg.h>


/****************************************************************************
 * L3 NHGs are used for fast failover of nexthops in the dplane. These are
 * the APIs for allocating L3 NHG ids. Management of the L3 NHG itself is
 * left to the application using it.
 * PS: Currently EVPN host routes is the only app using L3 NHG for fast
 * failover of remote ES links.
 ***************************************************************************/
/* The one owner of the numbers: one means the same group as long as bgpd lives */
static struct nhg_numbers bgp_nhg_numbers;

/* XXX - currently we do nothing on the callbacks */
static void bgp_nhg_add_cb(const char *name)
{
}

static void bgp_nhg_modify_cb(const struct nexthop_group_cmd *nhgc)
{
}

static void bgp_nhg_add_nexthop_cb(const struct nexthop_group_cmd *nhgc,
				   const struct nexthop *nhop)
{
}

static void bgp_nhg_del_nexthop_cb(const struct nexthop_group_cmd *nhgc,
				   const struct nexthop *nhop)
{
}

static void bgp_nhg_del_cb(const char *name)
{
}

static void bgp_nhg_zebra_init(void)
{
	static bool bgp_nhg_zebra_inited;

	if (bgp_nhg_zebra_inited)
		return;

	bgp_nhg_zebra_inited = true;
	nexthop_group_init(bgp_nhg_add_cb, bgp_nhg_modify_cb,
			   bgp_nhg_add_nexthop_cb, bgp_nhg_del_nexthop_cb,
			   bgp_nhg_del_cb);
}

void bgp_nhg_init(void)
{
	/* zebra says the numbers, bgp_nhg_window_told() */
	bgp_nhg_numbers = (struct nhg_numbers){};
}

void bgp_nhg_finish(void)
{
	nhg_numbers_fini(&bgp_nhg_numbers);
}

bool bgp_nhg_window_told(struct nhg_window window)
{
	if (!nhg_numbers_told(&bgp_nhg_numbers, window))
		return false;

	if (BGP_DEBUG(nht, NHT) || BGP_DEBUG(evpn_mh, EVPN_MH_ES))
		zlog_debug("bgp nhg range %u - %u", window.first, window.last);
	return true;
}

struct nhg_window bgp_nhg_window(void)
{
	return bgp_nhg_numbers.window;
}

uint32_t bgp_nhg_id_alloc(void)
{
	bgp_nhg_zebra_init();
	return nhg_numbers_draw(&bgp_nhg_numbers);
}

void bgp_nhg_id_free(uint32_t nhg_id)
{
	nhg_numbers_give_back(&bgp_nhg_numbers, nhg_id);
}
