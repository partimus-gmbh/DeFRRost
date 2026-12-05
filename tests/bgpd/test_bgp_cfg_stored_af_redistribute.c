// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Direct cases of setters that store and then report a refusal or a failed
 * later step (test_bgp_cfg_stored.c, whose frame test_bgp_cfg_stored.h
 * describes) for the redistribution, maximum-paths, prefer-global
 * and upa of an address family (bgp_af_cfg.h).
 *
 * The setter of the redistribute commands (bgp_af_redistribute_set())
 * writes the entry, its route-map and its metric, and then asks
 * bgp_redistribute_set() (bgp_zebra.c) to register it. The
 * setter answers the warning when the entry was there before and nothing
 * of it changed, whatever bgp_redistribute_set() answers (which is
 * CMD_WARNING when it finds the registration in place). The classic CLI
 * maps that to the code of a refusal. The cases here take the raw result.
 * bgp_redistribute_set() is a stand-in in this program (the list
 * test_bgp_cfg_stored_wraps_af_redistribute): it records its
 * arguments and answers what the case chose, the function itself does not
 * run (it reads the process's zclient, which this program has not made).
 * Outside the cases of this file the function itself runs.
 *
 * The instance is a zeroed structure with an empty table of IPv4 unicast,
 * which the metric step walks. Compared: the result, the one call of the
 * stand-in with its arguments (whether a step changed the entry is due from
 * the fixture), and the entry's fields read raw (the list of the type, its
 * one entry, the instance number, the name and the map of the route-map,
 * the flag and the value of the metric).
 */

#include <zebra.h>

#include "command.h"
#include "linklist.h"
#include "memory.h"
#include "routemap.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_af_cfg.h"
#include "bgpd/bgp_cfg.h"
#include "bgpd/bgp_memory.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_zebra.h"

#include "tests/bgpd/test_bgp_cfg_stored.h"

extern int __wrap_bgp_redistribute_set(struct bgp *bgp, afi_t afi, int type,
				       unsigned short instance, bool changed);
extern int __real_bgp_redistribute_set(struct bgp *bgp, afi_t afi, int type,
				       unsigned short instance, bool changed);

/* The stand-in: armed by a case of this file, with its answer and its record. */
static struct {
	bool armed;
	int answer;
	int calls;
	struct bgp *bgp;
	afi_t afi;
	int type;
	unsigned short instance;
	bool changed;
} redistribute_registration;

int __wrap_bgp_redistribute_set(struct bgp *bgp, afi_t afi, int type, unsigned short instance,
				bool changed)
{
	if (!redistribute_registration.armed)
		return __real_bgp_redistribute_set(bgp, afi, type, instance, changed);

	redistribute_registration.calls++;
	redistribute_registration.bgp = bgp;
	redistribute_registration.afi = afi;
	redistribute_registration.type = type;
	redistribute_registration.instance = instance;
	redistribute_registration.changed = changed;
	return redistribute_registration.answer;
}

/* A case's instance: zeroed, with an empty table of IPv4 unicast. */
static struct bgp *redistribute_begin(const char *name)
{
	struct bgp *bgp = stored_begin(name);

	bgp->rib[AFI_IP][SAFI_UNICAST] = bgp_table_init(bgp, AFI_IP, SAFI_UNICAST);
	return bgp;
}

#define REDISTRIBUTE_GIVE BGP_AF_REDISTRIBUTE_GIVE
#define REDISTRIBUTE_KEEP BGP_AF_REDISTRIBUTE_KEEP

/* The setter with the stand-in answering answer: its raw result. */
static enum bgp_cfg_result redistribute_redist_set(struct bgp *bgp, int answer,
						   enum bgp_af_redistribute_option rmap_option,
						   const char *rmap_name,
						   enum bgp_af_redistribute_option metric_option,
						   uint32_t metric)
{
	enum bgp_cfg_result ret;

	memset(&redistribute_registration, 0, sizeof(redistribute_registration));
	redistribute_registration.armed = true;
	redistribute_registration.answer = answer;
	ret = bgp_af_redistribute_set(bgp, AFI_IP, ZEBRA_ROUTE_CONNECT, 0, rmap_option, rmap_name,
				      NULL, metric_option, metric, false);
	redistribute_registration.armed = false;
	return ret;
}

/* The one call of the stand-in, for the connected routes of IPv4. */
static void redistribute_call_due(struct bgp *bgp, bool changed)
{
	stored_due("the calls of bgp_redistribute_set()", redistribute_registration.calls, 1);
	stored_due("its instance being another", redistribute_registration.bgp != bgp, false);
	stored_due("its afi", redistribute_registration.afi, AFI_IP);
	stored_due("its type", redistribute_registration.type, ZEBRA_ROUTE_CONNECT);
	stored_due("its instance of the protocol", redistribute_registration.instance, 0);
	stored_due("whether a step changed the entry", redistribute_registration.changed, changed);
}

/* The entry of the connected routes of IPv4, read raw. */
static void redistribute_entry_due(struct bgp *bgp, const char *rmap_name, uint32_t metric)
{
	struct list *list = bgp->redist[AFI_IP][ZEBRA_ROUTE_CONNECT];
	struct bgp_redist *red;

	stored_due("the list of the type missing", list == NULL, false);
	if (!list)
		return;
	stored_due("the entries of the type", listcount(list), 1);
	if (listcount(list) != 1)
		return;
	red = listgetdata(listhead(list));
	stored_due("the instance of the entry", red->instance, 0);
	stored_due("the route-map's name missing", red->rmap.name == NULL, false);
	if (red->rmap.name)
		stored_due("the route-map's name being another", strcmp(red->rmap.name, rmap_name),
			   0);
	stored_due("the route-map found", red->rmap.map != NULL, false);
	stored_due("the metric's flag", red->redist_metric_flag, 1);
	stored_due("the metric", red->redist_metric, metric);
}

/* The case's result, then what it made goes: every entry of every type, and the table. */
static void redistribute_end(struct bgp *bgp)
{
	struct listnode *node, *nnode;
	struct bgp_redist *red;
	afi_t afi;
	int type;

	stored_end();
	for (afi = AFI_IP; afi < AFI_MAX; afi++)
		for (type = 0; type < ZEBRA_ROUTE_MAX; type++) {
			if (!bgp->redist[afi][type])
				continue;
			for (ALL_LIST_ELEMENTS(bgp->redist[afi][type], node, nnode, red)) {
				XFREE(MTYPE_ROUTE_MAP_NAME, red->rmap.name);
				XFREE(MTYPE_BGP_REDIST, red);
			}
			list_delete(&bgp->redist[afi][type]);
		}
	bgp_table_finish(&bgp->rib[AFI_IP][SAFI_UNICAST]);
}

/*
 * The setters of maximum-paths refuse behind their call of
 * bgp_mpath.c, which answers an error before its write for a peer_type
 * other than eBGP and iBGP (the classic handlers pass neither). The raw
 * result is a plain refusal: the values of the family as they were, read
 * raw, and the text. The recalculation is not reached (the zeroed instance
 * has no tables, a recalculation would end the program).
 */
static void fd2_maxpaths_refused(const char *name, bool set, enum bgp_peer_sort peer_type,
				 const char *text)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct bgp *bgp = stored_begin(name);
	struct bgp_maxpaths_cfg *maxpaths = &bgp->maxpaths[AFI_IP][SAFI_UNICAST];
	enum bgp_cfg_result ret;

	maxpaths->maxpaths_ebgp = 7;
	maxpaths->maxpaths_ibgp = 8;
	maxpaths->same_clusterlen = false;
	if (set)
		ret = bgp_af_maximum_paths_set(bgp, AFI_IP, SAFI_UNICAST, peer_type, 3, true, &out);
	else
		ret = bgp_af_maximum_paths_unset(bgp, AFI_IP, SAFI_UNICAST, peer_type, &out);
	stored_due("the result", ret, BGP_CFG_REFUSED);
	stored_text_due(&out, text);
	stored_due("ebgp", maxpaths->maxpaths_ebgp, 7);
	stored_due("ibgp", maxpaths->maxpaths_ibgp, 8);
	stored_due("cluster", maxpaths->same_clusterlen, false);
	bgp_cfg_out_fini(&out);
	stored_end();
}

void cfg_stored_cases_af_redistribute(void)
{
	struct bgp *bgp;

	fd2_maxpaths_refused("af redistribute, maximum-paths set refused behind bgp_maximum_paths_set()",
			     true, BGP_PEER_INTERNAL,
			     "% Failed to set maximum-paths ibgp 3 for afi 1, safi 1\n");
	fd2_maxpaths_refused("af redistribute, maximum-paths unset refused behind bgp_maximum_paths_unset()",
			     false, BGP_PEER_CONFED,
			     "% Failed to unset maximum-paths ibgp 0 for afi 1, safi 1\n");

	/*
	 * a new entry: both steps change it, the registration is found in
	 * place (a new entry is not given again, success)
	 */
	bgp = redistribute_begin(
		"af redistribute, redistribute stored, then the registration found in place");
	stored_due("the result",
		   redistribute_redist_set(bgp, CMD_WARNING, REDISTRIBUTE_GIVE, "RM",
					   REDISTRIBUTE_GIVE, 10),
		   BGP_CFG_OK);
	redistribute_call_due(bgp, true);
	redistribute_entry_due(bgp, "RM", 10);
	redistribute_end(bgp);

	/* the same values again: nothing changes, the registration is in place */
	bgp = redistribute_begin(
		"af redistribute, redistribute unchanged, the registration found in place");
	stored_due("the result of the first call",
		   redistribute_redist_set(bgp, CMD_SUCCESS, REDISTRIBUTE_GIVE, "RM",
					   REDISTRIBUTE_GIVE, 10),
		   BGP_CFG_OK);
	stored_due("the result",
		   redistribute_redist_set(bgp, CMD_WARNING, REDISTRIBUTE_GIVE, "RM",
					   REDISTRIBUTE_GIVE, 10),
		   BGP_CFG_STORED_WARNED);
	redistribute_call_due(bgp, false);
	redistribute_entry_due(bgp, "RM", 10);
	redistribute_end(bgp);

	/* the form that keeps what it does not name: nothing changes */
	bgp = redistribute_begin(
		"af redistribute, redistribute keeping both, the registration found in place");
	stored_due("the result of the first call",
		   redistribute_redist_set(bgp, CMD_SUCCESS, REDISTRIBUTE_GIVE, "RM",
					   REDISTRIBUTE_GIVE, 10),
		   BGP_CFG_OK);
	stored_due("the result",
		   redistribute_redist_set(bgp, CMD_WARNING, REDISTRIBUTE_KEEP, NULL,
					   REDISTRIBUTE_KEEP, 0),
		   BGP_CFG_STORED_WARNED);
	redistribute_call_due(bgp, false);
	redistribute_entry_due(bgp, "RM", 10);
	redistribute_end(bgp);

	/* registered: success */
	bgp = redistribute_begin("af redistribute, redistribute stored and registered");
	stored_due("the result",
		   redistribute_redist_set(bgp, CMD_SUCCESS, REDISTRIBUTE_GIVE, "RM",
					   REDISTRIBUTE_GIVE, 10),
		   BGP_CFG_OK);
	redistribute_call_due(bgp, true);
	redistribute_entry_due(bgp, "RM", 10);
	redistribute_end(bgp);

	/*
	 * given again without a registration (an instance without a VRF ID,
	 * or before zebra connected): the same warning as with one
	 */
	bgp = redistribute_begin("af redistribute, redistribute unchanged, no registration");
	stored_due("the result of the first call",
		   redistribute_redist_set(bgp, CMD_SUCCESS, REDISTRIBUTE_GIVE, "RM",
					   REDISTRIBUTE_GIVE, 10),
		   BGP_CFG_OK);
	stored_due("the result",
		   redistribute_redist_set(bgp, CMD_SUCCESS, REDISTRIBUTE_GIVE, "RM",
					   REDISTRIBUTE_GIVE, 10),
		   BGP_CFG_STORED_WARNED);
	redistribute_call_due(bgp, false);
	redistribute_entry_due(bgp, "RM", 10);
	redistribute_end(bgp);
}
