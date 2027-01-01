// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What MinLSArrival keeps out (RFC 2328 section 13, steps (5) (a) and (8)): a
 * more recent LSA has to wait only when the database copy itself was received
 * in the last MinLSArrival, and an older one is not answered when the database
 * copy has just gone out. And what a neighbor sends of an own LSA is not asked
 * for any more.
 *
 * Copyright (c) 2027 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "frrevent.h"
#include "libospf.h"
#include "linklist.h"
#include "memory.h"
#include "privs.h"

#include "ospf6d/ospf6_proto.h"
#include "ospf6d/ospf6_lsa.h"
#include "ospf6d/ospf6_lsdb.h"
#include "ospf6d/ospf6_top.h"
#include "ospf6d/ospf6_area.h"
#include "ospf6d/ospf6_interface.h"
#include "ospf6d/ospf6_neighbor.h"
#include "ospf6d/ospf6_flood.h"
#include "ospf6d/ospf6d.h"

/* longer than the program runs */
#define MIN_ARRIVAL_MS 60000
#define LONG_AGO       100 /* seconds */

#define BODY_LEN 12

struct event_loop *master;
struct zebra_privs_t ospf6d_privs;

static const in_addr_t us = 0x01010101, neighbor = 0x02020202, second = 0x04040404,
		       third = 0x03030303;

static struct ospf6 *ospf6;
static struct ospf6_neighbor *from, *other;
static bool queue_ran;
static int failures;

static void check(const char *what, bool ok)
{
	printf("%s: %s\n", what, ok ? "OK" : "failed!");
	if (!ok)
		failures++;
}

struct instance {
	struct ospf6_lsa_header header;
	uint8_t body[BODY_LEN];
};

static struct instance instance(uint32_t id, in_addr_t router, uint32_t seq, uint16_t age)
{
	struct instance lsa = {
		.header = {
			.age = htons(age),
			.type = htons(OSPF6_LSTYPE_AS_EXTERNAL),
			.id = htonl(id),
			.adv_router = router,
			.seqnum = htonl(OSPF_INITIAL_SEQUENCE_NUMBER + seq),
			.length = htons(sizeof(lsa)),
		},
	};

	ospf6_lsa_checksum(&lsa.header);
	return lsa;
}

static void received(uint32_t id, in_addr_t router, uint32_t seq, uint16_t age)
{
	struct instance lsa = instance(id, router, seq, age);

	ospf6_receive_lsa(from, &lsa.header);
}

static void originated(uint32_t id, uint32_t seq)
{
	struct instance made = instance(id, us, seq, 0);
	struct ospf6_lsa *lsa = ospf6_lsa_create(&made.header);

	lsa->lsdb = ospf6->lsdb;
	ospf6_lsa_originate(ospf6, lsa);
}

static struct ospf6_lsa *copy(uint32_t id, in_addr_t router)
{
	return ospf6_lsdb_lookup(htons(OSPF6_LSTYPE_AS_EXTERNAL), htonl(id), router, ospf6->lsdb);
}

static bool has(uint32_t id, in_addr_t router, uint32_t seq)
{
	struct ospf6_lsa *lsa = copy(id, router);

	return lsa && lsa->header->seqnum == htonl(OSPF_INITIAL_SEQUENCE_NUMBER + seq);
}

static void long_ago(struct ospf6_lsa *lsa)
{
	if (timerisset(&lsa->received))
		lsa->received.tv_sec -= LONG_AGO;
	lsa->installed.tv_sec -= LONG_AGO;
}

static bool answered(uint32_t id, in_addr_t router)
{
	return ospf6_lsdb_lookup(htons(OSPF6_LSTYPE_AS_EXTERNAL), htonl(id), router,
				 from->lsupdate_list) != NULL;
}

static void end_of_queue(struct event *event)
{
	queue_ran = true;
}

/* The refreshes that wait are run, what would send is not. */
static void refreshes(void)
{
	struct event event;

	queue_ran = false;
	event_add_event(master, end_of_queue, NULL, 0, NULL);
	while (!queue_ran && event_fetch(master, &event))
		if (event.func == ospf6_lsa_refresh || event.func == end_of_queue)
			event_call(&event);
}

static void test_own(void)
{
	originated(1, 0);
	received(1, us, 5, 10);
	check("own instance just made, a newer one comes back: taken", has(1, us, 5));
	refreshes();
	check("own instance just made, a newer one comes back: made again above it", has(1, us, 6));

	originated(2, 0);
	received(2, us, 5, OSPF_LSA_MAXAGE);
	check("own instance just made, a newer one comes back at MaxAge: taken", has(2, us, 5));
	refreshes();
	check("own instance just made, a newer one comes back at MaxAge: made again above it",
	      has(2, us, 6));

	originated(3, 0);
	received(3, us, 5, 10);
	received(3, us, 8, 10);
	check("own instance just received: a newer one waits", has(3, us, 5));
	received(3, us, 8, OSPF_LSA_MAXAGE);
	check("own instance just received: a newer one at MaxAge waits", has(3, us, 5));
	refreshes();
	received(3, us, 8, 10);
	check("own instance made again above a received one: a newer one is taken", has(3, us, 8));
}

static void test_others(void)
{
	received(1, third, 1, 10);
	received(1, third, 2, 10);
	check("another router's instance just received: a newer one waits", has(1, third, 1));
	long_ago(copy(1, third));
	received(1, third, 2, 10);
	check("another router's instance received long ago: a newer one is taken",
	      has(1, third, 2));

	/* The neighbor is in Loading, so the one at MaxAge stays in the database. */
	received(2, third, 1, 10);
	long_ago(copy(2, third));
	ospf6_lsa_premature_aging(copy(2, third));
	received(2, third, 2, 10);
	check("another router's instance received long ago, aged out now: a newer one is taken",
	      has(2, third, 2));

	received(3, third, 2, OSPF_LSA_MAXAGE);
	long_ago(copy(3, third));
	received(3, third, 1, 10);
	check("an instance at MaxAge gives way to one that lives", has(3, third, 1));
	received(3, third, 3, 10);
	check("an instance that took the place of one at MaxAge: a newer one waits",
	      has(3, third, 1));
}

static void test_older(void)
{
	originated(4, 5);
	received(4, us, 1, 10);
	check("own instance just made: an older one is not answered",
	      has(4, us, 5) && !answered(4, us));
	long_ago(copy(4, us));
	received(4, us, 1, 10);
	check("own instance made long ago: an older one is answered",
	      has(4, us, 5) && answered(4, us));
}

static bool asked_for(struct ospf6_neighbor *on, uint32_t id)
{
	return ospf6_lsdb_lookup(htons(OSPF6_LSTYPE_AS_EXTERNAL), htonl(id), us,
				 on->request_list) != NULL;
}

static void asks_for(struct ospf6_neighbor *on, uint32_t id, uint32_t seq)
{
	struct instance lsa = instance(id, us, seq, 10);

	ospf6_lsdb_add(ospf6_lsa_create_headeronly(&lsa.header), on->request_list);
}

static void test_request(void)
{
	asks_for(from, 5, 5);
	received(5, us, 4, 10);
	check("an own LSA is asked for, an older one comes: asked for still", asked_for(from, 5));
	long_ago(copy(5, us));
	received(5, us, 6, 10);
	check("an own LSA is asked for and comes: not asked for again", !asked_for(from, 5));
	refreshes();

	asks_for(from, 7, 5);
	asks_for(other, 7, 5);
	received(7, us, 5, 10);
	check("two neighbors are asked for an own LSA, one sends it: neither is asked again",
	      !asked_for(from, 7) && !asked_for(other, 7));
	refreshes();

	/* Nothing is made above it then. */
	ospf6->gr_info.restart_in_progress = true;
	asks_for(from, 6, 5);
	received(6, us, 5, 10);
	check("an own LSA comes in an own graceful restart: not asked for again",
	      has(6, us, 5) && !asked_for(from, 6));
	ospf6->gr_info.restart_in_progress = false;
}

int main(void)
{
	struct ospf6_interface *oi;
	struct ospf6_area *area;

	master = event_master_create(NULL);

	ospf6 = XCALLOC(MTYPE_TMP, sizeof(*ospf6));
	ospf6->router_id = us;
	ospf6->lsa_minarrival = MIN_ARRIVAL_MS;
	ospf6->area_list = list_new();
	ospf6->lsdb = ospf6_lsdb_create(ospf6);
	ospf6->lsdb_self = ospf6_lsdb_create(ospf6);

	area = XCALLOC(MTYPE_TMP, sizeof(*area));
	area->ospf6 = ospf6;
	area->if_list = list_new();
	OSPF6_OPT_SET(area->options, OSPF6_OPT_E);
	listnode_add(ospf6->area_list, area);

	oi = XCALLOC(MTYPE_TMP, sizeof(*oi));
	oi->area = area;
	oi->type = OSPF_IFTYPE_POINTOPOINT;
	oi->state = OSPF6_INTERFACE_POINTTOPOINT;
	oi->rxmt_interval = OSPF6_INTERFACE_RXMT_INTERVAL;
	oi->neighbor_list = list_new();
	oi->interface = XCALLOC(MTYPE_TMP, sizeof(struct interface));
	oi->lsupdate_list = ospf6_lsdb_create(oi);
	oi->lsack_list = ospf6_lsdb_create(oi);
	listnode_add(area->if_list, oi);

	from = ospf6_neighbor_create(neighbor, oi);
	from->state = OSPF6_NEIGHBOR_LOADING;
	other = ospf6_neighbor_create(second, oi);
	other->state = OSPF6_NEIGHBOR_LOADING;

	test_own();
	test_others();
	test_older();
	test_request();

	listnode_delete(oi->neighbor_list, from);
	ospf6_neighbor_delete(from);
	listnode_delete(oi->neighbor_list, other);
	ospf6_neighbor_delete(other);
	event_cancel(&oi->thread_send_lsupdate);
	event_cancel(&oi->thread_send_lsack);
	event_cancel(&ospf6->maxage_remover);
	ospf6_lsdb_delete(oi->lsupdate_list);
	ospf6_lsdb_delete(oi->lsack_list);
	ospf6_lsdb_delete(ospf6->lsdb);
	ospf6_lsdb_delete(ospf6->lsdb_self);
	XFREE(MTYPE_TMP, oi->interface);
	list_delete(&oi->neighbor_list);
	XFREE(MTYPE_TMP, oi);
	list_delete(&area->if_list);
	XFREE(MTYPE_TMP, area);
	list_delete(&ospf6->area_list);
	XFREE(MTYPE_TMP, ospf6);
	event_master_free(master);
	return failures ? 1 : 0;
}
