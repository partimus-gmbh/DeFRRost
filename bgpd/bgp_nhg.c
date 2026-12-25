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

/* who has none and needs some, and the event that asks them */
static struct bgp_nhg_waiters_head bgp_nhg_waiters;
static struct event *t_bgp_nhg_waiters;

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
	bgp_nhg_waiters_init(&bgp_nhg_waiters);
}

void bgp_nhg_finish(void)
{
	event_cancel(&t_bgp_nhg_waiters);
	while (bgp_nhg_waiters_pop(&bgp_nhg_waiters))
		;
	nhg_numbers_fini(&bgp_nhg_numbers);
}

void bgp_nhg_window_told(struct nhg_window window)
{
	if (!nhg_numbers_told(&bgp_nhg_numbers, window))
		return;

	if (BGP_DEBUG(nht, NHT) || BGP_DEBUG(evpn_mh, EVPN_MH_ES))
		zlog_debug("bgp nhg range %u - %u", window.first, window.last);
	bgp_nhg_wait_serve(&bgp_nhg_waiters);
}

struct nhg_window bgp_nhg_window(void)
{
	return bgp_nhg_numbers.window;
}

uint32_t bgp_nhg_id_alloc(void)
{
	uint32_t nhg_id;

	bgp_nhg_zebra_init();
	nhg_id = nhg_numbers_draw(&bgp_nhg_numbers);
	/* the rest of a number that was given back can end with that draw */
	return nhg_id ? nhg_id : nhg_numbers_draw(&bgp_nhg_numbers);
}

static void bgp_nhg_waiters_serve(struct event *event)
{
	bgp_nhg_wait_serve(&bgp_nhg_waiters);
}

void bgp_nhg_id_free(uint32_t nhg_id)
{
	nhg_numbers_give_back(&bgp_nhg_numbers, nhg_id);
	/* not at once: the caller can be in the middle of the end of its owner */
	if (bgp_nhg_waiters_count(&bgp_nhg_waiters))
		event_add_event(bm->master, bgp_nhg_waiters_serve, NULL, 0, &t_bgp_nhg_waiters);
}

bool bgp_nhg_ids_draw(uint32_t *nhg_id, uint32_t *v6_nhg_id)
{
	*nhg_id = bgp_nhg_id_alloc();
	*v6_nhg_id = *nhg_id ? bgp_nhg_id_alloc() : 0;
	if (*v6_nhg_id)
		return true;

	/* nobody can take it either, so nobody is asked */
	nhg_numbers_give_back(&bgp_nhg_numbers, *nhg_id);
	*nhg_id = 0;
	return false;
}

bool bgp_nhg_ask(struct bgp_nhg_waiter *w)
{
	return bgp_nhg_wait_ask(&bgp_nhg_waiters, w);
}

void bgp_nhg_leave(struct bgp_nhg_waiter *w)
{
	bgp_nhg_wait_leave(&bgp_nhg_waiters, w);
}
