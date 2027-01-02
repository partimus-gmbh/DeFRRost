// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Summary-LSAs of networks with the same address and another mask (RFC 2328,
 * appendix E): the network with the shorter mask takes the Link State ID over
 * and the other one gets an ID with its host bits set. Each LSA keeps the
 * mask and the metric of its network.
 */

#include <zebra.h>

#include "command.h"
#include "frrevent.h"
#include "linklist.h"
#include "log.h"
#include "prefix.h"
#include "printfrr.h"
#include "privs.h"
#include "vrf.h"

#include "ospfd/ospfd.h"
#include "ospfd/ospf_abr.h"
#include "ospfd/ospf_asbr.h"
#include "ospfd/ospf_lsa.h"
#include "ospfd/ospf_lsdb.h"

/* need these to link in libfrrospf */
struct event_loop *master;
struct zebra_privs_t ospfd_privs;

static int failed;

/* The Summary-LSA with ID id has the mask and the metric. */
static void lsa_due(const char *name, struct ospf_area *area, const char *id, uint8_t masklen,
		    uint32_t metric)
{
	const struct summary_lsa *sl;
	struct ospf_lsa *lsa;
	struct in_addr addr;

	inet_pton(AF_INET, id, &addr);
	lsa = ospf_lsdb_lookup_by_id(area->lsdb, OSPF_SUMMARY_LSA, addr, area->ospf->router_id);
	sl = lsa ? (const struct summary_lsa *)lsa->data : NULL;
	if (sl && ip_masklen(sl->mask) == masklen && get_metric((uint8_t *)sl->metric) == metric) {
		printf("%s: OK\n", name);
		return;
	}
	if (sl)
		printf("%s: failed, /%d metric %u\n", name, ip_masklen(sl->mask),
		       get_metric((uint8_t *)sl->metric));
	else
		printf("%s: failed, no LSA\n", name);
	failed = 1;
}

static void originate(struct ospf_area *area, const char *prefix, uint32_t metric)
{
	struct prefix_ipv4 p;

	if (str2prefix_ipv4(prefix, &p) != 1)
		abort();
	ospf_summary_lsa_originate(&p, metric, area);
}

int main(void)
{
	struct ospf_area *area;
	struct in_addr id;
	struct ospf *ospf;

	setvbuf(stdout, NULL, _IONBF, 0);
	master = event_master_create(NULL);
	cmd_init(1);
	zlog_aux_init("NONE: ", LOG_ERR);
	vrf_init(NULL, NULL, NULL, NULL);
	ospf_master_init(master);

	ospf = ospf_new_alloc(0, VRF_DEFAULT_NAME);
	inet_pton(AF_INET, "10.255.0.4", &id);
	ospf->router_id = id;
	inet_pton(AF_INET, "0.0.0.1", &id);
	area = ospf_area_new(ospf, id);
	listnode_add_sort(ospf->areas, area);

	/* the longer mask second: no ID changes */
	originate(area, "10.8.0.0/14", 256);
	originate(area, "10.8.0.0/16", 257);
	lsa_due("longer mask second, first network", area, "10.8.0.0", 14, 256);
	lsa_due("longer mask second, second network", area, "10.8.255.255", 16, 257);

	/* the shorter mask second: it takes the ID of the first */
	originate(area, "10.16.0.0/16", 256);
	originate(area, "10.16.0.0/12", 0x010203);
	lsa_due("shorter mask second, first network", area, "10.16.255.255", 16, 256);
	lsa_due("shorter mask second, second network", area, "10.16.0.0", 12, 0x010203);
	return failed;
}
