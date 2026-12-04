// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Direct cases of the two setters that make and end an instance
 * (test_bgp_cfg_stored.c, whose frame test_bgp_cfg_stored.h describes):
 * the raw result, which the classic CLI cannot show where a refusal comes
 * behind a deletion (the same command code as a plain refusal).
 *
 * bgp_global_instance_unset() walks the instances of the process before
 * a default instance ends. The cases give it a process of their own,
 * which is nothing but zeroed structures with the fields of the case set
 * by hand, and bgp_delete() has a stand-in in THIS program (see
 * test_bgp_cfg_stored_wraps_instance_lifecycle in tests/bgpd/subdir.am): it records the
 * instance, the number of instances and whether the setter had a text at
 * the call, and then takes the instance out of the list of the process.
 * Where that instance is the EVPN instance of the process it hands that
 * over as the function itself does (the default instance of the list for
 * another instance, none for a default instance), without the reference
 * counts. Nothing of the instance is torn down. What the function itself
 * does to an instance is seen in test_bgp_instance_life.c.
 *
 * The setter is for an instance whose check answered OK: every case asks
 * bgp_global_instance_unset_check() for its instance first and compares
 * that it does, without a text. The facts of an instance are ones that go
 * together: no L3VNI in the instance of the call, and one of the two ways
 * a VRF advertises an address family in EVPN at a time.
 *
 * bgp_global_instance_set() refuses behind bgp_lookup_by_as_name_type()
 * and bgp_get_vty(). Both have a stand-in here that answers what the case
 * tells it to. Neither runs the function: an answer is a return shape
 * that the stand-in gives, with the writes that the function makes on
 * that return (see the stand-in of the lookup). Each keeps the arguments
 * of its own last call, a text that does not fit its record fails the
 * case, and the texts of an output are compared one by one, with their
 * number. Two of the four refusals have no path in the functions of
 * today: their cases are INJECTED answers and say so in their names.
 */

#include <zebra.h>

#include "linklist.h"
#include "printfrr.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_cfg.h"
#include "bgpd/bgp_memory.h"
#include "bgpd/bgp_global_cfg.h"

#include "tests/bgpd/test_bgp_cfg_stored.h"
/* the prototypes of the stand-ins, which the program of the two commands has too */
#include "tests/bgpd/test_bgp_instance_cli_lifecycle.h"

#define MISMATCH  "BGP instance name and AS number mismatch\n"
#define RUNNING	  "BGP instance is already running; AS is "
#define DEPENDENT "% Cannot delete default BGP instance. Dependent VRF instances exist\n"
/* BGP_PRIVATE_AS_MAX and BGP_AS4_MAX */
#define RESERVED "Reserved AS used (65535|4294967295); AS is "

/* The process of a case and its instances. */
#define INSTANCES 5
static struct bgp_master process;
/* static: the structures are large */
static struct bgp instances[INSTANCES], instances_before[INSTANCES];

/* The texts of out are these n, each a text of its own, and no other. */
static void texts_due(const struct bgp_cfg_out *out, const char *const *want, int n)
{
	const struct bgp_cfg_out_chunk *chunk;
	char what[64];
	int i = 0;

	for (chunk = out->first; chunk; chunk = chunk->next, i++) {
		if (i >= n)
			continue;
		snprintfrr(what, sizeof(what), "text %d being another", i);
		stored_due(what, strcmp(chunk->text, want[i]) != 0, false);
	}
	stored_due("the number of texts", i, n);
}

/* Stand-in for the end of an instance. */
#define DELETIONS 4
static struct {
	const struct bgp_cfg_out *out;
	int calls;
	struct bgp *bgp[DELETIONS];
	unsigned int instances[DELETIONS];
	bool had_text[DELETIONS];
} deleted;

int __wrap_bgp_delete(struct bgp *bgp)
{
	if (deleted.calls < DELETIONS) {
		deleted.bgp[deleted.calls] = bgp;
		deleted.instances[deleted.calls] = listcount(bm->bgp);
		deleted.had_text[deleted.calls] = deleted.out && deleted.out->first;
	}
	deleted.calls++;
	listnode_delete(bm->bgp, bgp);
	if (bm->bgp_evpn == bgp)
		bm->bgp_evpn = bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT ? NULL
									   : bgp_get_default();
	return 0;
}

/* Every fact of an instance of a VRF that the walk asks about. */
struct fact {
	const char *what;
	afi_t afi;
	safi_t safi;
	uint64_t flag;
	bool l3vni;
	/* holds only while the default instance is the EVPN instance */
	bool evpn;
};

static const struct fact facts[] = {
	{ "imports IPv4 from the VPN table", AFI_IP, SAFI_UNICAST,
	  BGP_CONFIG_MPLSVPN_TO_VRF_IMPORT },
	{ "imports IPv6 from the VPN table", AFI_IP6, SAFI_UNICAST,
	  BGP_CONFIG_MPLSVPN_TO_VRF_IMPORT },
	{ "exports IPv4 to the VPN table", AFI_IP, SAFI_UNICAST, BGP_CONFIG_VRF_TO_MPLSVPN_EXPORT },
	{ "exports IPv6 to the VPN table", AFI_IP6, SAFI_UNICAST,
	  BGP_CONFIG_VRF_TO_MPLSVPN_EXPORT },
	{ "exports IPv4 to a VRF", AFI_IP, SAFI_UNICAST, BGP_CONFIG_VRF_TO_VRF_EXPORT },
	{ "exports IPv6 to a VRF", AFI_IP6, SAFI_UNICAST, BGP_CONFIG_VRF_TO_VRF_EXPORT },
	{ "has an L3VNI", AFI_IP, SAFI_UNICAST, 0, true },
	{ "advertises IPv4 unicast in EVPN", AFI_L2VPN, SAFI_EVPN, BGP_L2VPN_EVPN_ADV_IPV4_UNICAST,
	  false, true },
	{ "advertises IPv4 unicast in EVPN with a gateway", AFI_L2VPN, SAFI_EVPN,
	  BGP_L2VPN_EVPN_ADV_IPV4_UNICAST_GW_IP, false, true },
	{ "advertises IPv6 unicast in EVPN", AFI_L2VPN, SAFI_EVPN, BGP_L2VPN_EVPN_ADV_IPV6_UNICAST,
	  false, true },
	{ "advertises IPv6 unicast in EVPN with a gateway", AFI_L2VPN, SAFI_EVPN,
	  BGP_L2VPN_EVPN_ADV_IPV6_UNICAST_GW_IP, false, true },
};

static void fact_set(struct bgp *bgp, const struct fact *fact)
{
	SET_FLAG(bgp->af_flags[fact->afi][fact->safi], fact->flag);
	if (fact->l3vni)
		bgp->l3vni = 4711;
}

/*
 * What an instance of a case is: its kind, whether it carries the mark of
 * one that EVPN made, and the facts it has (bits over the table above).
 */
struct member {
	enum bgp_instance_type inst_type;
	bool marked;
	uint32_t facts;
};

#define ALL_FACTS ((1u << array_size(facts)) - 1)
#define FACT(i)	  (1u << (i))
/*
 * Two sets of facts that one instance can have at a time, as controls:
 * every fact with the advertisement without a gateway in both address
 * families, and every fact with the one with a gateway in both. The two
 * address families choose their kind of advertisement each for itself
 * (bgpd/bgp_evpn_vty.c, the handler of `advertise ipv4|ipv6 unicast`), so
 * these are two of the four largest sets.
 */
#define FACT_L3VNI	 FACT(6)
#define FACTS_NO_GATEWAY (ALL_FACTS & ~(FACT(8) | FACT(10)))
#define FACTS_GATEWAY	 (ALL_FACTS & ~(FACT(7) | FACT(9)))

/*
 * One call of the setter for instance `target` of a process with these
 * members, in this order. evpn: the member that is the EVPN instance of
 * the process, -1 for none. ends: the members that are due to end, in
 * the order of their deletions, n_ends of them.
 */
static void unset_call(const char *call, int target, enum bgp_cfg_result want, const char *texts,
		       const int *ends, int n_ends, unsigned int instances_before_call)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct bgp_cfg_out check_out = BGP_CFG_OUT_INIT;
	char what[128];
	enum bgp_cfg_result checked;
	int i;

	memset(&deleted, 0, sizeof(deleted));
	deleted.out = &out;
	memcpy(instances_before, instances, sizeof(instances));
	/* what the setter asks of its caller */
	snprintfrr(what, sizeof(what), "the check in front of %s", call);
	checked = bgp_global_instance_unset_check(&instances[target], &check_out);
	stored_due(what, checked, BGP_CFG_OK);
	snprintfrr(what, sizeof(what), "the check in front of %s having a text", call);
	stored_due(what, check_out.first != NULL, false);
	bgp_cfg_out_fini(&check_out);
	/* the setter is for an instance that its check let through: no call without that */
	if (checked != BGP_CFG_OK)
		return;
	snprintfrr(what, sizeof(what), "the result of %s", call);
	stored_due(what, bgp_global_instance_unset(&instances[target], &out), want);
	/* a removal has one text or none */
	texts_due(&out, &texts, texts[0] ? 1 : 0);
	bgp_cfg_out_fini(&out);
	snprintfrr(what, sizeof(what), "the number of deletions of %s", call);
	stored_due(what, deleted.calls, n_ends);
	for (i = 0; i < n_ends && i < deleted.calls && i < DELETIONS; i++) {
		snprintfrr(what, sizeof(what), "deletion %d of %s being of another instance", i,
			   call);
		stored_due(what, deleted.bgp[i] != &instances[ends[i]], false);
		snprintfrr(what, sizeof(what), "the number of instances at deletion %d of %s", i,
			   call);
		stored_due(what, deleted.instances[i], instances_before_call - i);
		snprintfrr(what, sizeof(what), "a text being there at deletion %d of %s", i, call);
		stored_due(what, deleted.had_text[i], false);
	}
	/* the stand-in writes no instance: none may differ, ended or not */
	snprintfrr(what, sizeof(what), "an instance being changed by %s", call);
	stored_due(what, memcmp(instances, instances_before, sizeof(instances)) != 0, false);
}

/* The instances that the process has left are these, in this order. */
static void left_due(const char *when, const int *left, int n_left)
{
	struct listnode *node = listhead(process.bgp);
	char what[128];
	int i;

	snprintfrr(what, sizeof(what), "the number of instances %s", when);
	stored_due(what, listcount(process.bgp), n_left);
	for (i = 0; i < n_left; i++) {
		snprintfrr(what, sizeof(what), "instance %d of the list %s being another", i, when);
		stored_due(what, !node || listgetdata(node) != &instances[left[i]], false);
		if (node)
			node = listnextnode(node);
	}
}

static struct bgp_master *process_begin(const char *name, const struct member *members, int n,
					int evpn)
{
	struct bgp_master *kept = bm;
	size_t f;
	int i;

	stored_begin(name);
	memset(&process, 0, sizeof(process));
	memset(instances, 0, sizeof(instances));
	process.bgp = list_new();
	for (i = 0; i < n; i++) {
		instances[i].inst_type = members[i].inst_type;
		if (members[i].marked)
			SET_FLAG(instances[i].vrf_flags, BGP_VRF_AUTO);
		for (f = 0; f < array_size(facts); f++)
			if (members[i].facts & FACT(f))
				fact_set(&instances[i], &facts[f]);
		listnode_add(process.bgp, &instances[i]);
	}
	if (evpn >= 0)
		process.bgp_evpn = &instances[evpn];
	bm = &process;
	return kept;
}

static void process_end(struct bgp_master *kept)
{
	stored_due("the process pointer being another", bm != &process, false);
	bm = kept;
	list_delete(&process.bgp);
	stored_end();
}

/* One call: the result, the deletions in their order and what is left. */
static void unset_case(const char *name, const struct member *members, int n, int evpn, int target,
		       enum bgp_cfg_result want, const char *texts, const int *ends, int n_ends,
		       const int *left, int n_left)
{
	struct bgp_master *kept = process_begin(name, members, n, evpn);

	unset_call("the call", target, want, texts, ends, n_ends, n);
	left_due("after the call", left, n_left);
	process_end(kept);
}

#define M_DEFAULT   { BGP_INSTANCE_TYPE_DEFAULT, false, 0 }
#define M_VRF(f)    { BGP_INSTANCE_TYPE_VRF, false, (f) }
#define M_MARKED(f) { BGP_INSTANCE_TYPE_VRF, true, (f) }
#define M_VIEW(f)   { BGP_INSTANCE_TYPE_VIEW, false, (f) }

static void unset_cases(void)
{
	static const struct member alone[] = { M_DEFAULT };
	static const struct member others[] = { M_DEFAULT, M_VIEW(FACTS_NO_GATEWAY), M_VRF(0) };
	static const struct member others_gw[] = { M_DEFAULT, M_VIEW(FACTS_GATEWAY), M_VRF(0) };
	static const struct member ordered[] = { M_DEFAULT, M_MARKED(0), M_VRF(FACT(0)),
						 M_MARKED(0), M_VRF(0) };
	static const struct member marked_all[] = { M_DEFAULT, M_MARKED(FACTS_NO_GATEWAY) };
	static const struct member marked_all_gw[] = { M_DEFAULT, M_MARKED(FACTS_GATEWAY) };
	/* the marked VRF, then a VRF that advertises IPv4 unicast in EVPN */
	static const struct member handover[] = { M_DEFAULT, M_MARKED(0), M_VRF(FACT(7)) };
	/*
	 * A marked VRF, a VRF with every fact but an L3VNI, a view, and a VRF
	 * that holds the default instance: the walk of a default instance
	 * ends member 1 and is refused by member 2.
	 */
	static const struct member of_vrf[] = { M_DEFAULT, M_MARKED(0),
						M_VRF(FACTS_NO_GATEWAY & ~FACT_L3VNI), M_VIEW(0),
						M_VRF(FACT(0)) };
	static const int none[] = { 0 };
	static const int first[] = { 0 };
	static const int marked_first[] = { 1 };
	static const int marked_then_default[] = { 1, 0 };
	static const int both_marked_then_default[] = { 1, 3, 0 };
	static const int left_12[] = { 1, 2 };
	static const int left_0234[] = { 0, 2, 3, 4 };
	static const int left_24[] = { 2, 4 };
	static const int left_02[] = { 0, 2 };
	static const int left_2[] = { 2 };
	static const int left_012[] = { 0, 1, 2 };
	static const int left_0124[] = { 0, 1, 2, 4 };
	static const int left_0134[] = { 0, 1, 3, 4 };
	static const int the_vrf[] = { 2 };
	static const int the_view[] = { 3 };
	struct member holder[2] = { M_DEFAULT, M_VRF(0) };
	struct member other_owner[3] = { M_DEFAULT, M_VRF(0), M_VRF(0) };
	struct bgp_master *kept;
	char name[160];
	size_t f;

	unset_case("instance removal, a default instance alone", alone, 1, 0, 0, BGP_CFG_OK, "",
		   first, 1, none, 0);
	unset_case("instance removal, a view with every fact, none with a gateway, and a VRF without one",
		   others, 3, 0, 0, BGP_CFG_OK, "", first, 1, left_12, 2);
	unset_case("instance removal, a view with every fact, with a gateway, and a VRF without one",
		   others_gw, 3, 0, 0, BGP_CFG_OK, "", first, 1, left_12, 2);

	/* each fact alone refuses, with nothing ended: a plain refusal */
	for (f = 0; f < array_size(facts); f++) {
		holder[1].facts = FACT(f);
		snprintfrr(name, sizeof(name), "instance removal, a VRF that %s", facts[f].what);
		unset_case(name, holder, 2, 0, 0, BGP_CFG_REFUSED, DEPENDENT, none, 0, left_012, 2);
	}
	/* what a VRF advertises in EVPN holds only the EVPN instance of the process */
	for (f = 0; f < array_size(facts); f++) {
		if (!facts[f].evpn)
			continue;
		holder[1].facts = FACT(f);
		snprintfrr(name, sizeof(name),
			   "instance removal, a VRF that %s, the process has no EVPN instance",
			   facts[f].what);
		unset_case(name, holder, 2, -1, 0, BGP_CFG_OK, "", first, 1, marked_first, 1);
	}
	/*
	 * Another instance than the default one is the EVPN instance of the
	 * process and stays it: what the VRF advertises does not hold the
	 * default instance. A walk that asked only whether the process has
	 * an EVPN instance would refuse here.
	 */
	for (f = 0; f < array_size(facts); f++) {
		if (!facts[f].evpn)
			continue;
		other_owner[1].facts = FACT(f);
		snprintfrr(name, sizeof(name),
			   "instance removal, a VRF that %s, another VRF is the EVPN instance",
			   facts[f].what);
		unset_case(name, other_owner, 3, 2, 0, BGP_CFG_OK, "", first, 1, left_12, 2);
	}

	/*
	 * The walk ends the first marked VRF and stops at the VRF that
	 * holds: the result says that an instance is gone. Again: nothing
	 * is ended in front of the refusal, which is a plain one now. With
	 * the fact gone, the second marked VRF and the default instance end.
	 */
	kept = process_begin("instance removal, a marked VRF, a VRF that holds, a marked VRF, a VRF",
			     ordered, 5, 0);
	unset_call("the first call", 0, BGP_CFG_STORED_REFUSED, DEPENDENT, marked_first, 1, 5);
	left_due("after the first call", left_0234, 4);
	unset_call("the second call", 0, BGP_CFG_REFUSED, DEPENDENT, none, 0, 4);
	left_due("after the second call", left_0234, 4);
	UNSET_FLAG(instances[2].af_flags[facts[0].afi][facts[0].safi], facts[0].flag);
	unset_call("the third call", 0, BGP_CFG_OK, "", both_marked_then_default + 1, 2, 4);
	left_due("after the third call", left_24, 2);
	process_end(kept);

	unset_case("instance removal, a marked VRF with every fact, none with a gateway",
		   marked_all, 2, 0, 0, BGP_CFG_OK, "", marked_then_default, 2, none, 0);
	unset_case("instance removal, a marked VRF with every fact, with a gateway", marked_all_gw,
		   2, 0, 0, BGP_CFG_OK, "", marked_then_default, 2, none, 0);

	/*
	 * A deletion of the walk changes what a later instance is asked
	 * with: the marked VRF is the EVPN instance of the process, and its
	 * end hands that to the default instance. The VRF behind it
	 * advertises in EVPN, which holds the default instance from then on.
	 */
	unset_case("instance removal, the marked VRF is the EVPN instance, a VRF that advertises",
		   handover, 3, 1, 0, BGP_CFG_STORED_REFUSED, DEPENDENT, marked_first, 1, left_02,
		   2);
	unset_case("instance removal, no EVPN instance, a marked VRF, a VRF that advertises",
		   handover, 3, -1, 0, BGP_CFG_OK, "", marked_then_default, 2, left_2, 1);

	/*
	 * An instance that is no default instance ends without a walk: the
	 * marked VRF stays and the VRF that holds is not asked. The same
	 * members with the default instance as the one of the call: there
	 * the walk ends the marked VRF and is refused.
	 */
	unset_case("instance removal, the instance of a VRF, a marked VRF and a VRF that holds stay",
		   of_vrf, 5, 0, 2, BGP_CFG_OK, "", the_vrf, 1, left_0134, 4);
	unset_case("instance removal, a view, a marked VRF and a VRF that holds stay", of_vrf, 5,
		   0, 3, BGP_CFG_OK, "", the_view, 1, left_0124, 4);
	unset_case("instance removal, the same instances and the default instance, the walk runs",
		   of_vrf, 5, 0, 0, BGP_CFG_STORED_REFUSED, DEPENDENT, marked_first, 1, left_0234,
		   4);
}

/* The arguments of one call of a function that finds or makes an instance. */
struct found_args {
	as_t as;
	char as_pretty[32];
	char name[32];
	bool has_name;
	enum bgp_instance_type inst_type;
	enum asnotation_mode asnotation;
	bool force_config;
};

/* Stand-ins for the two functions that find and make an instance. */
static struct {
	int lookup_answer;
	struct bgp *lookup_gives;
	int lookups;
	int make_answer;
	struct bgp *make_gives;
	int makes;
	/* the arguments of the last call of each, the lookup's are not the making's */
	struct found_args lookup, make;
	/*
	 * the lookup was handed the storage of the spelling that the
	 * instance it gives holds, where a copy was due
	 */
	bool lookup_got_own_spelling;
} found;

static void found_text(char *to, size_t size, const char *from)
{
	if (strlcpy(to, from ? from : "", size) >= size)
		stored_due("a text of a call that does not fit its record", true, false);
}

static void found_take(struct found_args *args, as_t as, const char *as_pretty, const char *name,
		       enum bgp_instance_type inst_type, enum asnotation_mode asnotation)
{
	args->as = as;
	found_text(args->as_pretty, sizeof(args->as_pretty), as_pretty);
	args->has_name = name != NULL;
	found_text(args->name, sizeof(args->name), name);
	args->inst_type = inst_type;
	args->asnotation = asnotation;
}

/*
 * What it writes is what the function writes on the return it stands for
 * (bgp_lookup_by_as_name_type() in bgpd/bgpd.c): with an instance and the
 * answer of a mismatch, the instance and its number through the two
 * pointers (the name has another number). With that answer and no
 * instance, nothing (the same number, another kind). With the answer of
 * success and no instance, NULL through the pointer (no instance of the
 * name). What the function changes in an instance it takes over or takes
 * back is not copied: no case here gets that far.
 */
int __wrap_bgp_lookup_by_as_name_type(struct bgp **bgp_val, as_t *as, const char *as_pretty,
				      enum asnotation_mode asnotation, const char *name,
				      enum bgp_instance_type inst_type, bool force_config)
{
	found.lookups++;
	found_take(&found.lookup, *as, as_pretty, name, inst_type, asnotation);
	found.lookup.force_config = force_config;
	/* the real function can free the spelling of an instance it takes back */
	if (found.lookup_gives && as_pretty == found.lookup_gives->as_pretty)
		found.lookup_got_own_spelling = true;
	if (found.lookup_gives) {
		*bgp_val = found.lookup_gives;
		if (found.lookup_answer == BGP_ERR_INSTANCE_MISMATCH)
			*as = found.lookup_gives->as;
	} else if (found.lookup_answer == BGP_SUCCESS) {
		*bgp_val = NULL;
	}
	return found.lookup_answer;
}

int __wrap_bgp_get_vty(struct bgp **bgp, as_t *as, const char *name,
		       enum bgp_instance_type inst_type, const char *as_pretty,
		       enum asnotation_mode asnotation)
{
	found.makes++;
	found_take(&found.make, *as, as_pretty, name, inst_type, asnotation);
	if (found.make_gives)
		*bgp = found.make_gives;
	return found.make_answer;
}

/* The arguments of a call are the ones the case gave the setter. */
static void found_args_due(const char *who, const struct found_args *args, as_t as,
			   const char *as_pretty)
{
	char what[96];

	snprintfrr(what, sizeof(what), "the number of %s", who);
	stored_due(what, args->as, as);
	snprintfrr(what, sizeof(what), "the number as it was given of %s being another", who);
	stored_due(what, strcmp(args->as_pretty, as_pretty) != 0, false);
	snprintfrr(what, sizeof(what), "the name of %s being another", who);
	stored_due(what, !args->has_name || strcmp(args->name, "BLUE") != 0, false);
	snprintfrr(what, sizeof(what), "the kind of %s", who);
	stored_due(what, args->inst_type, BGP_INSTANCE_TYPE_VRF);
	snprintfrr(what, sizeof(what), "the notation of %s", who);
	stored_due(what, args->asnotation, ASNOTATION_DOT);
}

/*
 * A refusal of the setter that finds or makes an instance: the answers of
 * the two functions, the raw result, the texts, the calls with the
 * arguments of each, and that the instance the function gave and the
 * caller's pointer are as they were. The number is given to the setter in
 * its plain spelling.
 */
static void set_refused_case(const char *name, as_t as, int lookup_answer, bool lookup_gives,
			     int make_answer, int makes, const char *const *texts, int n_texts)
{
	/* static: the structure is large */
	static struct bgp before, untouched;
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct bgp *bgp = &untouched;
	struct bgp *given;
	char pretty[] = "65001";
	char spelling[16];

	given = stored_begin(name);
	given->as = 65001;
	given->as_pretty = pretty;
	memcpy(&before, given, sizeof(before));
	memset(&found, 0, sizeof(found));
	found.lookup_answer = lookup_answer;
	found.lookup_gives = lookup_gives ? given : NULL;
	found.make_answer = make_answer;
	snprintfrr(spelling, sizeof(spelling), "%u", as);

	stored_due("the result",
		   bgp_global_instance_set(as, spelling, "BLUE", BGP_INSTANCE_TYPE_VRF,
					   ASNOTATION_DOT, &bgp, &out),
		   BGP_CFG_REFUSED);
	texts_due(&out, texts, n_texts);
	bgp_cfg_out_fini(&out);
	stored_due("the number of lookups", found.lookups, 1);
	stored_due("the number of calls that make an instance", found.makes, makes);
	/* the lookup of every case, also where the making follows it */
	found_args_due("the lookup", &found.lookup, as, spelling);
	stored_due("the lookup of an instance that EVPN made", found.lookup.force_config, true);
	if (makes)
		found_args_due("the making", &found.make, as, spelling);
	stored_due("the instance of the lookup being changed",
		   memcmp(&before, given, sizeof(before)) != 0, false);
	stored_due("the pointer of the caller being written", bgp != &untouched, false);
	stored_end();
}

/*
 * A caller without a vty may hand the setter the spelling that the
 * instance itself holds. An instance that is taken back frees its
 * spelling inside the lookup, and one that carries the mark of one that
 * EVPN made frees it behind the lookup, each before it stores the one it
 * is given. So the setter works on a copy from before the lookup: the
 * lookup's stand-in says whether it was handed the instance's own storage,
 * and the instance has the same text afterwards. With no copy at all the
 * sanitizer of the test build ends the program at the read of the freed
 * text, before the case is printed. The stand-in answers that the
 * instance is there and changes nothing in it. A view, so that neither
 * the listening socket nor the VPN export is asked for.
 */
static void set_own_spelling_case(void)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct bgp *bgp = NULL;
	struct bgp *given;
	char view[] = "GREEN";

	given = stored_begin("instance set, the spelling is the one the marked instance holds");
	given->as = 65077;
	given->name = view;
	given->as_pretty = XSTRDUP(MTYPE_BGP_NAME, "0.65077");
	given->inst_type = BGP_INSTANCE_TYPE_VIEW;
	SET_FLAG(given->vrf_flags, BGP_VRF_AUTO);
	memset(&found, 0, sizeof(found));
	found.lookup_answer = BGP_INSTANCE_EXISTS;
	found.lookup_gives = given;

	stored_due("the result",
		   bgp_global_instance_set(65077, given->as_pretty, "GREEN", BGP_INSTANCE_TYPE_VIEW,
					   ASNOTATION_UNDEFINED, &bgp, &out),
		   BGP_CFG_OK);
	texts_due(&out, NULL, 0);
	bgp_cfg_out_fini(&out);
	stored_due("the instance of the caller being another", bgp != given, false);
	stored_due("the number of lookups", found.lookups, 1);
	stored_due("the number of calls that make an instance", found.makes, 0);
	stored_due("the lookup being handed the spelling the instance holds",
		   found.lookup_got_own_spelling, false);
	stored_due("the number of the lookup", found.lookup.as, 65077);
	stored_due("the number as it was given of the lookup being another",
		   strcmp(found.lookup.as_pretty, "0.65077") != 0, false);
	stored_due("the name of the lookup being another",
		   !found.lookup.has_name || strcmp(found.lookup.name, "GREEN") != 0, false);
	stored_due("the kind of the lookup", found.lookup.inst_type, BGP_INSTANCE_TYPE_VIEW);
	stored_due("the notation of the lookup", found.lookup.asnotation, ASNOTATION_UNDEFINED);
	stored_due("the lookup of an instance that EVPN made", found.lookup.force_config, true);
	stored_due("the spelling missing", given->as_pretty == NULL, false);
	if (given->as_pretty)
		stored_due("the spelling of the instance being another",
			   strcmp(given->as_pretty, "0.65077") != 0, false);
	stored_due("the mark of an instance that EVPN made",
		   !!CHECK_FLAG(given->vrf_flags, BGP_VRF_AUTO), false);
	XFREE(MTYPE_BGP_NAME, given->as_pretty);
	stored_end();
}

/* The storage a caller keeps the spelling in, which it reuses when it is handed a text. */
static char reused[16];

static void reuse_tell(void *arg, const char *text, size_t len)
{
	strlcpy(reused, "65000", sizeof(reused));
}

/*
 * The note of a reserved number is handed to the caller before the lookup.
 * A caller that reuses the storage of the spelling then must not change
 * what the setter looks up and stores: the copy is taken before the note.
 */
static void set_reused_spelling_case(void)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_TO(reuse_tell, NULL);
	struct bgp *bgp = NULL;
	struct bgp *given;
	char view[] = "GREEN";

	given = stored_begin("instance set, the caller reuses the spelling when it gets the note");
	given->as = 65535;
	given->name = view;
	given->as_pretty = XSTRDUP(MTYPE_BGP_NAME, "1");
	given->inst_type = BGP_INSTANCE_TYPE_VIEW;
	SET_FLAG(given->vrf_flags, BGP_VRF_AUTO);
	memset(&found, 0, sizeof(found));
	found.lookup_answer = BGP_INSTANCE_EXISTS;
	found.lookup_gives = given;
	strlcpy(reused, "65535", sizeof(reused));

	stored_due("the result",
		   bgp_global_instance_set(65535, reused, "GREEN", BGP_INSTANCE_TYPE_VIEW,
					   ASNOTATION_UNDEFINED, &bgp, &out),
		   BGP_CFG_OK);
	bgp_cfg_out_fini(&out);
	stored_due("the storage of the caller not being reused", strcmp(reused, "65000") != 0,
		   false);
	stored_due("the number as it was given of the lookup being another",
		   strcmp(found.lookup.as_pretty, "65535") != 0, false);
	stored_due("the spelling missing", given->as_pretty == NULL, false);
	if (given->as_pretty)
		stored_due("the spelling of the instance being another",
			   strcmp(given->as_pretty, "65535") != 0, false);
	XFREE(MTYPE_BGP_NAME, given->as_pretty);
	stored_end();
}

static void set_cases(void)
{
	static const char *const number[] = { MISMATCH, RUNNING "65001\n" };
	static const char *const kind[] = { MISMATCH, RUNNING "unknown\n" };
	static const char *const reserved_number[] = { RESERVED "65535\n", MISMATCH,
						       RUNNING "65001\n" };
	static const char *const reserved_kind[] = { RESERVED "4294967295\n", MISMATCH,
						     RUNNING "unknown\n" };
	static const char *const as_there[] = { "BGP is already running; AS is 65001\n" };
	static const char *const as_unknown[] = { "BGP is already running; AS is unknown\n" };
	static const char *const not_found[] = { "BGP instance not found\n" };

	/* the two return shapes of the lookup that refuse today, given by the stand-in */
	set_refused_case("instance set, the name has another number", 65009,
			 BGP_ERR_INSTANCE_MISMATCH, true, 0, 0, number, 2);
	set_refused_case("instance set, the name has another kind", 65009,
			 BGP_ERR_INSTANCE_MISMATCH, false, 0, 0, kind, 2);
	set_refused_case("instance set, a reserved number and the name has another number", 65535,
			 BGP_ERR_INSTANCE_MISMATCH, true, 0, 0, reserved_number, 3);
	set_refused_case("instance set, a reserved number and the name has another kind",
			 4294967295, BGP_ERR_INSTANCE_MISMATCH, false, 0, 0, reserved_kind, 3);
	/* no function answers like this today */
	set_refused_case("instance set, INJECTED: the lookup answers a mismatch of the number",
			 65009, BGP_ERR_AS_MISMATCH, true, 0, 0, as_there, 1);
	set_refused_case("instance set, INJECTED: the same without an instance", 65009,
			 BGP_ERR_AS_MISMATCH, false, 0, 0, as_unknown, 1);
	set_refused_case("instance set, INJECTED: the making answers a mismatch of the number",
			 65009, BGP_SUCCESS, false, BGP_ERR_AS_MISMATCH, 1, as_unknown, 1);
	set_refused_case("instance set, INJECTED: the making answers a mismatch of the kind",
			 65009, BGP_SUCCESS, false, BGP_ERR_INSTANCE_MISMATCH, 1, kind, 2);
	set_refused_case("instance set, INJECTED: the making gives no instance", 65009,
			 BGP_SUCCESS, false, BGP_SUCCESS, 1, not_found, 1);
	set_own_spelling_case();
	set_reused_spelling_case();
}

void cfg_stored_cases_instance_lifecycle(void)
{
	unset_cases();
	set_cases();
}
