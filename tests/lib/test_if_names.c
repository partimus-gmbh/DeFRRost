// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * An interface found by its name alone, in whatever VRF it is
 * (if_lookup_by_name_all_vrf()):
 *
 * - among the interfaces of many VRFs it takes as many comparisons of names
 *   as a search does, not one search for each VRF;
 * - one name in several VRFs gives the interface of the first VRF by name;
 * - it follows an interface that changes its VRF or goes. One in a VRF
 *   without a name is not found.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <dlfcn.h>

#include "command.h"
#include "if.h"
#include "printfrr.h"
#include "vrf.h"

static int failed;
/* comparisons of two names: this program's if_cmp_name_func() is the library's too */
static size_t compared;

int if_cmp_name_func(const char *p1, const char *p2)
{
	static int (*real)(const char *, const char *);

	if (!real)
		real = dlsym(RTLD_NEXT, "if_cmp_name_func");
	compared++;
	return real(p1, p2);
}

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

enum {
	FEW = 10,
	MANY = 100,
};

/* the VRFs first to last with an interface each */
static bool vrfs(unsigned int first, unsigned int last)
{
	char vrf[VRF_NAMSIZ], name[IFNAMSIZ];
	unsigned int i;
	bool ok = true;

	for (i = first; i <= last; i++) {
		snprintfrr(vrf, sizeof(vrf), "v%u", i);
		snprintfrr(name, sizeof(name), "br%u", i);
		ok = ok && vrf_get(i, vrf) && if_get_by_name(name, i, vrf);
	}
	return ok;
}

/* the comparisons for a name nobody has */
static size_t cost_of_none(void)
{
	size_t before = compared;

	if (if_lookup_by_name_all_vrf("nobody"))
		return SIZE_MAX;
	return compared - before;
}

static bool each_in_its_vrf(unsigned int last)
{
	struct interface *ifp;
	char name[IFNAMSIZ];
	unsigned int i;

	for (i = 1; i <= last; i++) {
		snprintfrr(name, sizeof(name), "br%u", i);
		ifp = if_lookup_by_name_all_vrf(name);
		if (!ifp || strcmp(ifp->name, name) || ifp->vrf->vrf_id != i)
			return false;
	}
	return true;
}

static struct interface *lo_of(const char *vrf)
{
	return if_lookup_by_name("lo", vrf_lookup_by_name(vrf)->vrf_id);
}

/* the one that is found is that of the first VRF by name that has it */
static void one_name_in_several(void)
{
	static const char *const order[] = { "ns3", "ns20", "ns1", "ns2" };
	struct interface *ifp;
	bool ok = true;
	size_t i;

	/* the VRFs get their names behind the interfaces: a name that is found is not made again */
	for (i = 0; i < array_size(order); i++) {
		(void)vrf_get(500 + i, NULL);
		ok = ok && if_get_by_name("lo", 500 + i, NULL)->vrf->vrf_id == 500 + i;
	}
	for (i = 0; i < array_size(order); i++)
		(void)vrf_get(500 + i, order[i]);
	check("four VRFs have one name",
	      ok && lo_of("ns1") && lo_of("ns2") && lo_of("ns3") && lo_of("ns20"));
	check("the first VRF by name", if_lookup_by_name_all_vrf("lo") == lo_of("ns1"));
	ifp = lo_of("ns1");
	if_delete(&ifp);
	check("the next one when that is gone", if_lookup_by_name_all_vrf("lo") == lo_of("ns2"));
	ifp = lo_of("ns2");
	if_delete(&ifp);
	check("then the third", if_lookup_by_name_all_vrf("lo") == lo_of("ns20"));
	ifp = lo_of("ns20");
	if_delete(&ifp);
	ifp = lo_of("ns3");
	if_delete(&ifp);
	check("none is left", !if_lookup_by_name_all_vrf("lo"));
}

static void follows(void)
{
	struct interface *ifp = if_lookup_by_name_all_vrf("br5");

	if_update_to_new_vrf(ifp, 7);
	check("an interface that changed its VRF",
	      if_lookup_by_name_all_vrf("br5") == ifp && ifp->vrf->vrf_id == 7);
	check("the message for its VRF finds the same",
	      if_get_by_name("br5", 5, "v5") == ifp && ifp->vrf->vrf_id == 5);
	if_delete(&ifp);
	check("an interface that is gone", !if_lookup_by_name_all_vrf("br5"));

	ifp = if_lookup_by_name_all_vrf("br6");
	if_update_to_new_vrf(ifp, 1000);
	check("one in a VRF without a name is not found",
	      ifp->vrf->vrf_id == 1000 && !ifp->vrf->name[0] && !if_lookup_by_name_all_vrf("br6"));
	(void)vrf_get(1000, "late");
	check("once the VRF has a name it is", if_lookup_by_name_all_vrf("br6") == ifp);
	if_update_to_new_vrf(ifp, 6);

	check("no name and one that is too long",
	      !if_lookup_by_name_all_vrf(NULL) && !if_lookup_by_name_all_vrf("") &&
		      !if_lookup_by_name_all_vrf("a-name-of-sixteen"));
}

int main(int argc, char **argv)
{
	size_t few, many;

	setvbuf(stdout, NULL, _IONBF, 0);
	qobj_init();
	cmd_init(1);
	vrf_init(NULL, NULL, NULL, NULL);

	check("a few VRFs with an interface each", vrfs(1, FEW));
	few = cost_of_none();
	check("the names are compared by this program's function", few > 0);
	check("each of a few in its VRF", each_in_its_vrf(FEW));
	check("many VRFs with an interface each", vrfs(FEW + 1, MANY));
	many = cost_of_none();
	printf("   a name nobody has: %zu comparisons in %d VRFs, %zu in %d\n", few, FEW, many,
	       MANY);
	check("a name costs a search among all, not one in each VRF", many < 20);
	check("each of many in its VRF", each_in_its_vrf(MANY));
	one_name_in_several();
	follows();
	vrf_terminate();
	return failed;
}
