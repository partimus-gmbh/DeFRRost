// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Direct cases of setters whose raw result the classic CLI cannot show
 * (test_bgp_cfg_stored.c, whose frame test_bgp_cfg_stored.h describes),
 * for the commands that act on the process: a setter that warns behind a
 * call, where the classic result code is the one of a refusal and of a
 * stored state alike.
 *
 * The two setters of the local MAC of a VNI call a function. The setting
 * warns when it answers negative. The removal does not: a negative answer
 * means the VNI is not there or not live, which holds no route to
 * withdraw, and the removal succeeds without a text. Each function has a
 * stand-in in THIS program (see test_bgp_cfg_stored_wraps_instance_process
 * in tests/bgpd/subdir.am), which records its arguments and answers what
 * the case tells it to. The setters store nothing of their own: the
 * warning is a plain one, with the call made.
 *
 * The setter of the alias of a community has three results: taken, a plain
 * warning that changes neither alias table, and a warning behind the
 * deletion of an entry, with the same text as the plain one. The cases
 * make the alias tables of the process, give the setters, read both tables
 * directly and end the tables.
 */

#include <zebra.h>

#include "hash.h"
#include "ipaddr.h"
#include "prefix.h"
#include "printfrr.h"
#include "vxlan.h"
#include "zclient.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_community_alias.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_global_cfg.h"

#include "tests/bgpd/test_bgp_cfg_stored.h"
/* the prototypes of the two stand-ins, which the probe has too */
#include "tests/bgpd/test_bgp_instance_cli_process.h"

/* A local MAC of a VNI as its two functions get it. */
struct macip {
	int calls;
	struct bgp *bgp;
	vni_t vni;
	bool has_mac;
	struct ethaddr mac;
	bool has_ip;
	enum ipaddr_type_t ip_type;
	/* the address behind the type is all zero */
	bool ip_zero;
	/* the giving only */
	uint8_t flags;
	uint8_t arp_nd;
	uint32_t seq;
	esi_t *esi;
	/* the taking only */
	int state;
};

/* What both stand-ins answer, and what the last call of each got. */
static int macip_answer;
static struct macip macip_add, macip_del;

static void macip_of(struct macip *macip, struct bgp *bgp, vni_t vni, const struct ethaddr *mac,
		     const struct ipaddr *ip)
{
	static const struct ipaddr none;

	macip->calls++;
	macip->bgp = bgp;
	macip->vni = vni;
	macip->has_mac = mac != NULL;
	if (mac)
		macip->mac = *mac;
	macip->has_ip = ip != NULL;
	if (ip) {
		macip->ip_type = ip->ipa_type;
		macip->ip_zero = !memcmp(&ip->ip, &none.ip, sizeof(ip->ip));
	}
}

int __wrap_bgp_evpn_local_macip_add(struct bgp *bgp, vni_t vni, struct ethaddr *mac,
				    struct ipaddr *ip, uint8_t flags, uint8_t arp_nd, uint32_t seq,
				    esi_t *esi)
{
	macip_of(&macip_add, bgp, vni, mac, ip);
	macip_add.flags = flags;
	macip_add.arp_nd = arp_nd;
	macip_add.seq = seq;
	macip_add.esi = esi;
	return macip_answer;
}

int __wrap_bgp_evpn_local_macip_del(struct bgp *bgp, vni_t vni, struct ethaddr *mac,
				    struct ipaddr *ip, int state)
{
	macip_of(&macip_del, bgp, vni, mac, ip);
	macip_del.state = state;
	return macip_answer;
}

/*
 * One of the two setters of the local MAC with one answer of its call:
 * the raw result, the text, the one call with its arguments, and the
 * instance, which the setter leaves as it was.
 */
static void local_mac_case(const char *name, bool no, int answer, enum bgp_cfg_result want,
			   const char *text)
{
	static const struct ethaddr mac = { { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 } };
	/* static: the structure is large */
	static struct bgp before;
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct bgp *bgp = stored_begin(name);
	const struct macip *got = no ? &macip_del : &macip_add;

	memset(&macip_add, 0, sizeof(macip_add));
	memset(&macip_del, 0, sizeof(macip_del));
	macip_answer = answer;
	bgp->inst_type = BGP_INSTANCE_TYPE_DEFAULT;
	memcpy(&before, bgp, sizeof(before));

	if (no)
		stored_due("the result", bgp_global_local_mac_unset(bgp, 100, mac, &out), want);
	else
		stored_due("the result", bgp_global_local_mac_set(bgp, 100, mac, 7, &out), want);
	stored_text_due(&out, text);
	bgp_cfg_out_fini(&out);

	stored_due("the number of local MACs given", macip_add.calls, !no);
	stored_due("the number of local MACs taken", macip_del.calls, no);
	stored_due("the call being for another instance", got->bgp != bgp, false);
	stored_due("the VNI of the call", got->vni, 100);
	stored_due("the presence of a MAC address", got->has_mac, true);
	stored_due("the MAC address being another", memcmp(&got->mac, &mac, sizeof(mac)) != 0,
		   false);
	stored_due("the presence of an IP address", got->has_ip, true);
	stored_due("the kind of the IP address", got->ip_type, IPADDR_NONE);
	stored_due("the IP address being all zero", got->ip_zero, true);
	if (no) {
		stored_due("the state of the call", got->state, ZEBRA_NEIGH_ACTIVE);
	} else {
		stored_due("the flags of the call", got->flags, 0);
		stored_due("the ARP and ND flags of the call", got->arp_nd, 0);
		stored_due("the sequence number of the call", got->seq, 7);
		stored_due("another ESI than the one of all zero", got->esi != zero_esi, false);
	}
	stored_due("the instance being changed", memcmp(bgp, &before, sizeof(before)) != 0, false);
	macip_answer = 0;
	stored_end();
}

#define HAS_ALIAS     "community (65000:1) already has this alias (A)\n"
#define HAS_COMMUNITY "alias (B) already has this community (65000:2)\n"

/*
 * The entry that the table of the communities has under community, and
 * the one that the table of the aliases has under alias, each looked up as
 * a command gives the key: in a structure of all zero. want_alias is the
 * alias the first is due to hold and want_community the community the
 * second is due to hold, NULL: no such entry is due.
 */
static void entries_due(const char *community, const char *want_alias, const char *alias,
			const char *want_community)
{
	const struct community_alias *found;
	struct community_alias key;
	char what[96];

	memset(&key, 0, sizeof(key));
	strlcpy(key.community, community, sizeof(key.community));
	found = bgp_ca_community_lookup(&key);
	snprintfrr(what, sizeof(what), "the presence of the community %s in its table", community);
	stored_due(what, found != NULL, want_alias != NULL);
	if (found && want_alias) {
		snprintfrr(what, sizeof(what), "the alias of the community %s being another",
			   community);
		stored_due(what, strcmp(found->alias, want_alias) != 0, false);
	}

	memset(&key, 0, sizeof(key));
	strlcpy(key.alias, alias, sizeof(key.alias));
	found = bgp_ca_alias_lookup(&key);
	snprintfrr(what, sizeof(what), "the presence of the alias %s in its table", alias);
	stored_due(what, found != NULL, want_community != NULL);
	if (found && want_community) {
		snprintfrr(what, sizeof(what), "the community of the alias %s being another",
			   alias);
		stored_due(what, strcmp(found->community, want_community) != 0, false);
	}
}

/* The setter once: its raw result and its one text, NULL for none. */
static void alias_set_due(const char *community, const char *alias, enum bgp_cfg_result want,
			  const char *text)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

	stored_due("the result", bgp_global_community_alias_set(community, alias, &out), want);
	stored_text_due(&out, text);
	bgp_cfg_out_fini(&out);
}

/*
 * A pair that nothing stands in the way of is taken. The same pair again
 * and another alias for its community are plain warnings: both tables
 * hold what they held.
 */
static void alias_plain_case(void)
{
	stored_begin("community alias set, a pair, the pair again, another alias for it");
	bgp_community_alias_init();

	alias_set_due("65000:1", "A", BGP_CFG_OK, NULL);
	entries_due("65000:1", "A", "A", "65000:1");
	stored_due("the entries of the table of the aliases", hashcount(bgp_ca_alias_hash), 1);

	alias_set_due("65000:1", "A", BGP_CFG_WARNED, HAS_ALIAS);
	entries_due("65000:1", "A", "A", "65000:1");
	stored_due("the entries of the table of the aliases", hashcount(bgp_ca_alias_hash), 1);

	alias_set_due("65000:1", "B", BGP_CFG_WARNED,
		      "alias (A) already has this community (65000:1)\n");
	entries_due("65000:1", "A", "A", "65000:1");
	entries_due("65000:1", "A", "B", NULL);
	stored_due("the entries of the table of the aliases", hashcount(bgp_ca_alias_hash), 1);

	bgp_community_alias_finish();
	stored_end();
}

/*
 * Two pairs, then the removal of the first community with an alias. With
 * an alias that no community has (left_behind), the entry of the alias A
 * stays behind in the table of the aliases: the setter for the second
 * community with the alias A deletes that entry and then warns, which is
 * BGP_CFG_STORED_WARNED, and a second call finds nothing to delete and
 * warns plainly. With the alias A itself nothing stays behind, and the
 * same call with the same text is a plain warning that changes nothing.
 */
static void alias_warned_case(const char *name, bool left_behind)
{
	stored_begin(name);
	bgp_community_alias_init();

	alias_set_due("65000:1", "A", BGP_CFG_OK, NULL);
	alias_set_due("65000:2", "B", BGP_CFG_OK, NULL);
	stored_due("the result of the removal",
		   bgp_global_community_alias_unset("65000:1", left_behind ? "X" : "A"),
		   BGP_CFG_OK);
	entries_due("65000:1", NULL, "A", left_behind ? "65000:1" : NULL);
	entries_due("65000:2", "B", "B", "65000:2");
	stored_due("the entries of the table of the aliases before the call",
		   hashcount(bgp_ca_alias_hash), left_behind ? 2 : 1);

	alias_set_due("65000:2", "A", left_behind ? BGP_CFG_STORED_WARNED : BGP_CFG_WARNED,
		      HAS_COMMUNITY);
	entries_due("65000:1", NULL, "A", NULL);
	entries_due("65000:2", "B", "B", "65000:2");
	stored_due("the entries of the table of the aliases after the call",
		   hashcount(bgp_ca_alias_hash), 1);

	/* again: no entry of the alias is left to delete */
	alias_set_due("65000:2", "A", BGP_CFG_WARNED, HAS_COMMUNITY);
	entries_due("65000:1", NULL, "A", NULL);
	entries_due("65000:2", "B", "B", "65000:2");
	stored_due("the entries of the table of the aliases after the second call",
		   hashcount(bgp_ca_alias_hash), 1);

	bgp_community_alias_finish();
	stored_end();
}

void cfg_stored_cases_instance_process(void)
{
	local_mac_case("local MAC set, the call succeeds", false, 0, BGP_CFG_OK, NULL);
	local_mac_case("local MAC set, the call fails", false, -1, BGP_CFG_WARNED,
		       "Internal error\n");
	local_mac_case("local MAC removal, the call succeeds", true, 0, BGP_CFG_OK, NULL);
	local_mac_case("local MAC removal, the call finds no live VNI and the removal succeeds",
		       true, -1, BGP_CFG_OK, NULL);

	alias_plain_case();
	alias_warned_case("community alias set, an alias left behind is deleted before the warning",
			  true);
	alias_warned_case("community alias set, nothing left behind and the same warning", false);
}
