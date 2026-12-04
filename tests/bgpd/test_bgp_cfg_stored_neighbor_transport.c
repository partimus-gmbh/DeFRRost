// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Direct cases of setters that store and then report a refusal or a failed
 * later step (test_bgp_cfg_stored.c, whose frame test_bgp_cfg_stored.h
 * describes) for the neighbor area: the transport, the timers and the
 * identity of a neighbor.
 *
 * One setter stores and then refuses: the removal of ttl-security, whose
 * callee writes the hop count and then asks peer_ebgp_multihop_unset(). Its
 * case is a member of a group with ttl-security (the hop count it takes from
 * the group is not BGP_GTSM_HOPS_DISABLED) whose TTL is not MAXTTL. The
 * other cases take the raw result of setters on paths where bgpd.c refuses
 * before its first write: behind the checks of the classic CLI, or for an
 * input that the command line cannot give. Each peer is a zeroed structure
 * with the fields the callee reads set by hand. Compared: the result, the
 * text, every byte of the peer (and of the group and its conf).
 *
 * local-as refuses the AS of the instance before its first write of the
 * configuration, but after PEER_IS_MULTIHOP(), which computes the sort of
 * the peer and caches it (peer_sort()): the external peer of the two
 * local-as cases has the sort cached or another one.
 */

#include <zebra.h>

#include "bgpd/bgpd.h"
#include "bgpd/bgp_neighbor_cfg.h"

#include "tests/bgpd/test_bgp_cfg_stored.h"

#define TTLHACK "% ebgp-multihop and ttl-security cannot be configured together\n"
#define INVALID "% Invalid value\n"
#define SAME_AS "% Cannot have local-as same as BGP AS number\n"

static struct peer peer;
static struct peer peer_due;

static struct peer *transport_peer(const char *name)
{
	struct bgp *bgp = stored_begin(name);

	memset(&peer, 0, sizeof(peer));
	peer.bgp = bgp;
	return &peer;
}

/* Take what is due after the setter: the peer as it is now. */
static void transport_due_as_now(void)
{
	memcpy(&peer_due, &peer, sizeof(peer));
}

static void transport_end(enum bgp_cfg_result got, enum bgp_cfg_result want,
			  struct bgp_cfg_out *out, const char *text)
{
	stored_due("the result", got, want);
	stored_text_due(out, text);
	stored_due("the peer being other than due", memcmp(&peer, &peer_due, sizeof(peer)) != 0,
		   false);
	bgp_cfg_out_fini(out);
	stored_end();
}

static void transport_ttl_security_removal(void)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	static struct peer conf, conf_before;
	static struct peer_group group, group_before;
	struct peer *p = transport_peer("nv, ttl-security removal refused behind the write");

	memset(&conf, 0, sizeof(conf));
	conf.gtsm_hops = 5;
	memset(&group, 0, sizeof(group));
	group.conf = &conf;
	p->group = &group;
	p->sort = BGP_PEER_EBGP;
	p->gtsm_hops = 3;
	p->ttl = 1;
	memcpy(&conf_before, &conf, sizeof(conf));
	memcpy(&group_before, &group, sizeof(group));
	transport_due_as_now();
	/* the hop count of the group, in place */
	peer_due.gtsm_hops = 5;
	transport_end(bgp_neighbor_ttl_security_unset(p, &out), BGP_CFG_STORED_REFUSED, &out,
		      TTLHACK);
	stored_begin("nv, ttl-security removal leaves the group");
	stored_due("the group being changed", memcmp(&group, &group_before, sizeof(group)) != 0,
		   false);
	stored_due("the conf being changed", memcmp(&conf, &conf_before, sizeof(conf)) != 0, false);
	stored_end();
}

/*
 * The setter of local-as given the AS of the instance (65001), behind the
 * check of the classic CLI, for an external peer (AS 65002, local AS
 * 65001) whose cached sort is cached_sort: the cached sort is written
 * (kept), nothing else.
 */
static void transport_local_as_refused(const char *name, enum bgp_peer_sort cached_sort)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct peer *p = transport_peer(name);

	p->bgp->as = 65001;
	p->as_type = AS_SPECIFIED;
	p->as = 65002;
	p->local_as = 65001;
	p->sort = cached_sort;
	transport_due_as_now();
	peer_due.sort = BGP_PEER_EBGP;
	transport_end(bgp_neighbor_local_as_set(p, 65001, true, true, true, "65001", &out),
		      BGP_CFG_REFUSED, &out, SAME_AS);
}

void cfg_stored_cases_neighbor_transport(void)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct peer *p;

	transport_ttl_security_removal();

	/* behind the check of the classic CLI: ttl-security on the peer */
	p = transport_peer("neighbor transport, ebgp-multihop refused by bgpd.c");
	p->gtsm_hops = 3;
	p->ttl = 1;
	transport_due_as_now();
	transport_end(bgp_neighbor_ebgp_multihop_set(p, 2, &out), BGP_CFG_REFUSED, &out, TTLHACK);

	/* behind the rule of the classic CLI */
	p = transport_peer("neighbor transport, timers refused by bgpd.c");
	transport_due_as_now();
	transport_end(bgp_neighbor_timers_set(p, 60, 2, &out), BGP_CFG_REFUSED, &out, INVALID);

	/* no check: a configured ebgp-multihop, before the first write */
	p = transport_peer("neighbor transport, ttl-security refused by bgpd.c");
	p->cfg_ttl = 2;
	transport_due_as_now();
	transport_end(bgp_neighbor_ttl_security_set(p, 2, &out), BGP_CFG_REFUSED, &out, TTLHACK);

	/* values that the command line cannot give */
	p = transport_peer("neighbor transport, timers connect refused by bgpd.c");
	transport_due_as_now();
	transport_end(bgp_neighbor_timers_connect_set(p, 65536, &out), BGP_CFG_REFUSED, &out,
		      INVALID);

	p = transport_peer("neighbor transport, advertisement-interval refused by bgpd.c");
	transport_due_as_now();
	transport_end(bgp_neighbor_advertise_interval_set(p, 601, &out), BGP_CFG_REFUSED, &out,
		      INVALID);

	transport_local_as_refused("neighbor transport, local-as refused by bgpd.c", BGP_PEER_EBGP);
	transport_local_as_refused("neighbor transport, local-as refused by bgpd.c writes the cached sort",
				   BGP_PEER_UNSPECIFIED);
}
