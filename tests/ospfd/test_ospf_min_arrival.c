// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What MinLSArrival keeps out (RFC 2328 section 13, step (5) (a)): a more recent
 * LSA has to wait only when the database copy itself was received in the last
 * MinLSArrival. And what follows when an own opaque LSA comes back flushed. An
 * application of opaque LSAs stands for what this router originates.
 *
 * Copyright (c) 2027 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "frrevent.h"
#include "if.h"
#include "log.h"
#include "prefix.h"
#include "privs.h"
#include "vrf.h"
#include "vty.h"
#include "zclient.h"

#include "ospfd/ospfd.h"
#include "ospfd/ospf_flood.h"
#include "ospfd/ospf_interface.h"
#include "ospfd/ospf_ism.h"
#include "ospfd/ospf_lsa.h"
#include "ospfd/ospf_lsdb.h"
#include "ospfd/ospf_neighbor.h"
#include "ospfd/ospf_opaque.h"
#include "ospfd/ospf_vty.h"

/* longer than the program runs */
#define MIN_ARRIVAL_MS 60000
#define LONG_AGO       100 /* seconds */

/* as a distance from the first number */
#define MAX_SEQ ((uint32_t)OSPF_MAX_SEQUENCE_NUMBER - (uint32_t)OSPF_INITIAL_SEQUENCE_NUMBER)

#define OPAQUE_TYPE_TEST 200
#define BODY_LEN	 8

struct event_loop *master;
struct zebra_privs_t ospfd_privs;

static struct ospf *ospf;
static struct ospf_area *area;
static struct ospf_neighbor *nbr;
static struct in_addr us, third;
static bool application_silent;
static bool queue_ran;
static int made;
static int failures;

static void check(const char *what, bool ok)
{
	printf("%s: %s\n", what, ok ? "OK" : "failed!");
	if (!ok)
		failures++;
}

static struct ospf_lsa *instance(uint32_t id, struct in_addr router, uint32_t seq, uint16_t age)
{
	struct ospf_lsa *lsa = ospf_lsa_new_and_data(OSPF_LSA_HEADER_SIZE + BODY_LEN);

	lsa->data->ls_age = htons(age);
	lsa->data->type = OSPF_OPAQUE_AREA_LSA;
	lsa->data->id.s_addr = htonl(SET_OPAQUE_LSID(OPAQUE_TYPE_TEST, id));
	lsa->data->adv_router = router;
	lsa->data->ls_seqnum = htonl(OSPF_INITIAL_SEQUENCE_NUMBER + seq);
	lsa->data->length = htons(lsa->size);
	memset((char *)lsa->data + OSPF_LSA_HEADER_SIZE, 0, BODY_LEN);
	ospf_lsa_checksum(lsa->data);
	lsa->area = area;
	return lsa;
}

static struct ospf_lsa *originated(uint32_t id, uint32_t seq)
{
	struct ospf_lsa *lsa = instance(id, us, seq, OSPF_LSA_INITIAL_AGE);

	SET_FLAG(lsa->flags, OSPF_LSA_SELF | OSPF_LSA_SELF_CHECKED);
	return ospf_lsa_install(ospf, NULL, lsa);
}

static struct ospf_lsa *refreshed(struct ospf_lsa *lsa)
{
	made++;
	if (application_silent)
		return NULL;
	return originated(GET_OPAQUE_ID(ntohl(lsa->data->id.s_addr)),
			  ntohl(lsa->data->ls_seqnum) + 1 - OSPF_INITIAL_SEQUENCE_NUMBER);
}

static struct ospf_lsa *copy(uint32_t id, struct in_addr router)
{
	struct in_addr lsid = { .s_addr = htonl(SET_OPAQUE_LSID(OPAQUE_TYPE_TEST, id)) };

	return ospf_lsdb_lookup_by_id(area->lsdb, OSPF_OPAQUE_AREA_LSA, lsid, router);
}

static bool has(uint32_t id, struct in_addr router, uint32_t seq)
{
	struct ospf_lsa *lsa = copy(id, router);

	return lsa && lsa->data->ls_seqnum == htonl(OSPF_INITIAL_SEQUENCE_NUMBER + seq);
}

static void received(uint32_t id, struct in_addr router, uint32_t seq, uint16_t age)
{
	struct ospf_lsa *lsa = instance(id, router, seq, age);

	if (ospf_flood(ospf, nbr, copy(id, router), lsa) < 0)
		ospf_lsa_discard(lsa);
}

static void test_own(void)
{
	originated(1, 0);
	received(1, us, 5, 10);
	check("first own instance just made, a newer one comes back: made again above it",
	      has(1, us, 6));

	originated(2, 1);
	received(2, us, 5, 10);
	check("later own instance just made, a newer one comes back: made again above it",
	      has(2, us, 6));

	application_silent = true;
	received(3, us, 0, OSPF_LSA_INITIAL_AGE);
	received(3, us, 5, 10);
	check("own instance just received: a newer one waits", has(3, us, 0));
	application_silent = false;
}

static void test_others(void)
{
	received(1, third, 1, 10);
	received(1, third, 2, 10);
	check("another router's instance just received: a newer one waits", has(1, third, 1));
	copy(1, third)->tv_recv.tv_sec -= LONG_AGO;
	received(1, third, 2, 10);
	check("another router's instance received long ago: a newer one is taken",
	      has(1, third, 2));
}

/* An own LSA comes at MaxAge, the way the packet takes. */
static void flushed(uint32_t id, uint32_t seq)
{
	struct ospf_lsa *lsa = instance(id, us, seq, OSPF_LSA_MAXAGE);

	made = 0;
	ospf_opaque_self_flushed_lsa_received(nbr, copy(id, us), lsa);
	ospf_lsa_discard(lsa);
}

static void end_of_queue(struct event *event)
{
	queue_ran = true;
}

/* Runs what is due now: the delay of a refresh is 0 here. */
static void due(void)
{
	struct event event;

	queue_ran = false;
	event_add_timer_msec(master, end_of_queue, NULL, 50, NULL);
	while (!queue_ran && event_fetch(master, &event))
		event_call(&event);
}

static void test_flushed(void)
{
	struct ospf_lsa *req, *asked;

	originated(4, 1);
	flushed(4, 5);
	check("own instance, a newer one comes flushed: made again above it at once",
	      has(4, us, 6) && made == 1);

	originated(5, 1);
	ospf_opaque_lsa_refresh_schedule(copy(5, us));
	flushed(5, 5);
	due();
	check("own instance that waits for its refresh, a newer one comes flushed: made once",
	      has(5, us, 6) && made == 1);

	originated(6, 1);
	flushed(6, MAX_SEQ);
	check("own instance, one with the last number comes flushed: nothing goes above it",
	      has(6, us, 1) && !IS_LSA_MAXAGE(copy(6, us)));
	due();
	check("own instance, one with the last number comes flushed: the own numbers go on",
	      has(6, us, 2) && !IS_LSA_MAXAGE(copy(6, us)));

	req = instance(7, us, 5, 10);
	asked = ospf_ls_request_new(req->data);
	ospf_ls_request_add(nbr, asked);
	ospf_lsa_discard(asked);
	flushed(7, 5);
	check("an own LSA is asked for and comes flushed: not asked for again",
	      ospf_ls_request_lookup(nbr, req) == NULL);
	ospf_lsa_discard(req);
}

int main(void)
{
	struct in_addr area_id = { .s_addr = OSPF_AREA_BACKBONE };
	struct ospf_interface *oi;
	struct interface *ifp;
	struct prefix *p;

	master = event_master_create(NULL);
	cmd_init(1);
	vty_init(master, false);
	zlog_aux_init("NONE: ", ZLOG_DISABLED);
	vrf_init(NULL, NULL, NULL, NULL);
	ospf_master_init(master);
	ospf_if_init();
	ospf_vty_init();
	ospf_opaque_init();
	ospf_zclient = zclient_new(master, &zclient_options_default, NULL, 0);
	ospf_register_opaque_functab(OSPF_OPAQUE_AREA_LSA, OPAQUE_TYPE_TEST, NULL, NULL, NULL,
				     NULL, NULL, NULL, NULL, NULL, NULL, refreshed, NULL, NULL);

	inet_aton("192.0.2.1", &us);
	inet_aton("192.0.2.3", &third);
	ospf = ospf_new_alloc(0, VRF_DEFAULT_NAME);
	ospf->router_id = us;
	ospf->min_ls_arrival = MIN_ARRIVAL_MS;
	ospf->min_ls_interval = 0;
	area = ospf_area_new(ospf, area_id);
	listnode_add_sort(ospf->areas, area);

	ifp = if_get_by_name("eth0", VRF_DEFAULT, VRF_DEFAULT_NAME);
	p = prefix_new();
	p->family = AF_INET;
	p->prefixlen = 24;
	inet_aton("10.0.0.1", &p->u.prefix4);
	oi = ospf_if_new(ospf, ifp, p);
	oi->area = area;
	oi->type = OSPF_IFTYPE_POINTOPOINT;
	oi->state = ISM_PointToPoint;
	nbr = ospf_nbr_new(oi);
	inet_aton("192.0.2.2", &nbr->router_id);
	nbr->state = NSM_Loading;

	test_own();
	test_others();
	test_flushed();
	return failures ? 1 : 0;
}
