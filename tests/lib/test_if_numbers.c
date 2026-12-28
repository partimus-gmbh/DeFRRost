// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * An interface found by its number alone, in whatever VRF it is
 * (if_lookup_by_index()):
 *
 * - it asks for no VRF but those of the interfaces with the number, however
 *   many VRFs there are;
 * - after every sequence of what gives, moves and takes a number, and of what
 *   gives and takes the number of a VRF, the answer is that of a search in one
 *   VRF after the other in the order of their numbers. Two interfaces can have
 *   one number, in two VRFs or, one of them refused, in one.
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
/* VRFs asked for by number: this program's vrf_lookup_by_id() is the library's too */
static size_t asked;

struct vrf *vrf_lookup_by_id(vrf_id_t vrf_id)
{
	static struct vrf *(*real)(vrf_id_t);

	if (!real)
		real = dlsym(RTLD_NEXT, "vrf_lookup_by_id");
	asked++;
	return real(vrf_id);
}

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* What the lookup has to give: the first of the VRFs, in order of their numbers, that has it */
static struct interface *search_each_vrf(ifindex_t ifindex, unsigned int *held)
{
	struct interface key = { .ifindex = ifindex };
	struct interface *ifp, *first = NULL;
	struct vrf *vrf;

	*held = 0;
	if (ifindex == IFINDEX_INTERNAL)
		return NULL;
	RB_FOREACH (vrf, vrf_id_head, &vrfs_by_id) {
		ifp = RB_FIND(if_index_head, &vrf->ifaces_by_index, &key);
		if (!ifp)
			continue;
		(*held)++;
		if (!first)
			first = ifp;
	}
	return first;
}

enum {
	FEW = 10,
	MANY = 100,
};

/* the VRFs first to last with an interface each, whose number is 1000 above the VRF's */
static bool vrfs(unsigned int first, unsigned int last)
{
	char vrf[VRF_NAMSIZ], name[IFNAMSIZ];
	unsigned int i;
	bool ok = true;

	for (i = first; i <= last; i++) {
		snprintfrr(vrf, sizeof(vrf), "v%u", i);
		snprintfrr(name, sizeof(name), "br%u", i);
		ok = ok && vrf_get(i, vrf) && !if_set_index(if_get_by_name(name, i, vrf), 1000 + i);
	}
	return ok;
}

/* the VRFs asked for a number, SIZE_MAX if the answer is not the one of vrf_id (0: nobody) */
static size_t cost_of(ifindex_t ifindex, vrf_id_t vrf_id)
{
	size_t before = asked;
	struct interface *ifp = if_lookup_by_index(ifindex, VRF_DEFAULT);

	if (vrf_id ? !ifp || ifp->vrf->vrf_id != vrf_id : !!ifp)
		return SIZE_MAX;
	return asked - before;
}

static void vrfs_end(unsigned int last)
{
	struct interface *ifp;
	struct vrf *vrf;
	unsigned int i;

	for (i = 1; i <= last; i++) {
		vrf = vrf_lookup_by_id(i);
		while ((ifp = RB_ROOT(if_name_head, &vrf->ifaces_by_name)))
			if_delete(&ifp);
		vrf_delete(vrf);
	}
}

/*
 * Two interfaces, two numbers and two VRFs. A VRF is configured, so it stays
 * with its interfaces while it has no number, and can come back with one that
 * is below or above the other's, or with the other's, which is refused.
 */
#define LENGTH 4

static const char *const vrf_names[] = { "red", "blue" };
static const char *const if_name[] = { "eth1", "eth2" };

struct step {
	enum { SET, MOVE, ENDS, STARTS, VRF_ENDS, VRF_NUMBER } what;
	unsigned int who;
	unsigned int to;
};

static const struct step steps[] = {
	{ SET, 0, 0 },	      { SET, 0, 7 },	    { SET, 0, 8 },	  { SET, 1, 0 },
	{ SET, 1, 7 },	      { SET, 1, 8 },	    { MOVE, 0, 0 },	  { MOVE, 0, 1 },
	{ MOVE, 1, 0 },	      { MOVE, 1, 1 },	    { ENDS, 0, 0 },	  { ENDS, 1, 0 },
	{ STARTS, 0, 0 },     { STARTS, 1, 1 },	    { VRF_ENDS, 0, 0 },	  { VRF_ENDS, 1, 0 },
	{ VRF_NUMBER, 0, 3 }, { VRF_NUMBER, 0, 9 }, { VRF_NUMBER, 1, 3 }, { VRF_NUMBER, 1, 5 },
};

/* at the start each interface has its number in its VRF, both the same one */
static const struct step start[] = {
	{ VRF_NUMBER, 0, 3 }, { VRF_NUMBER, 1, 5 }, { STARTS, 0, 0 },
	{ STARTS, 1, 1 },     { SET, 0, 7 },	    { SET, 1, 7 },
};

static struct interface *ifs[2];
static struct vrf *pair[2];
/* what the sequences came through: a wrong answer, one number in two VRFs, a refused holder */
static size_t wrong, wrong_midway, several, refused, answers;

static bool same_answers(void)
{
	struct interface *ifp;
	unsigned int held;
	bool same = true;

	for (ifindex_t ifindex = 0; ifindex <= 9; ifindex++) {
		ifp = search_each_vrf(ifindex, &held);
		same = same && if_lookup_by_index(ifindex, VRF_UNKNOWN) == ifp;
		answers += !!ifp;
		several += held > 1;
	}
	return same;
}

/* A VRF's number has ended and it still says it */
static int midway(struct vrf *vrf)
{
	if (!same_answers())
		wrong_midway++;
	return 0;
}

static void take(const struct step *s)
{
	struct interface *ifp = ifs[s->who];

	switch (s->what) {
	case SET:
		if (ifp)
			(void)if_set_index(ifp, s->to);
		break;
	case MOVE:
		if (ifp && pair[s->to]->vrf_id != VRF_UNKNOWN)
			if_update_to_new_vrf(ifp, pair[s->to]->vrf_id);
		break;
	case ENDS:
		if (ifp)
			if_delete(&ifs[s->who]);
		break;
	case STARTS:
		if (!ifp)
			ifs[s->who] = if_get_by_name(if_name[s->who], VRF_UNKNOWN,
						     vrf_names[s->to]);
		break;
	case VRF_ENDS:
		vrf_delete(pair[s->who]);
		break;
	case VRF_NUMBER:
		(void)vrf_update(s->to, vrf_names[s->who]);
		break;
	}
}

static bool is_refused(const struct interface *ifp)
{
	return ifp && ifp->ifindex != IFINDEX_INTERNAL &&
	       RB_FIND(if_index_head, &ifp->vrf->ifaces_by_index, ifp) != ifp;
}

static void sequence(const unsigned int *at)
{
	bool same;

	for (size_t i = 0; i < array_size(start); i++)
		take(&start[i]);
	same = same_answers();
	for (size_t i = 0; i < LENGTH; i++) {
		take(&steps[at[i]]);
		same = same_answers() && same;
		refused += is_refused(ifs[0]) || is_refused(ifs[1]);
	}
	if (!same && !wrong++) {
		printf("   the first wrong one:");
		for (size_t i = 0; i < LENGTH; i++)
			printf(" %u", at[i]);
		printf("\n");
	}
	for (size_t i = 0; i < array_size(ifs); i++)
		if (ifs[i])
			if_delete(&ifs[i]);
	for (size_t i = 0; i < array_size(pair); i++)
		vrf_delete(pair[i]);
}

static void every_sequence(void)
{
	unsigned int at[LENGTH] = {};
	size_t count = 0, i;

	hook_register(vrf_number_ended, midway);
	for (i = 0; i < array_size(pair); i++) {
		pair[i] = vrf_get(VRF_UNKNOWN, vrf_names[i]);
		SET_FLAG(pair[i]->status, VRF_CONFIGURED);
	}
	do {
		sequence(at);
		count++;
		for (i = 0; i < LENGTH && ++at[i] == array_size(steps); i++)
			at[i] = 0;
	} while (i < LENGTH);
	hook_unregister(vrf_number_ended, midway);

	printf("   %zu sequences: %zu answers, %zu times one number in two VRFs, %zu times a refused interface\n",
	       count, answers, several, refused);
	check("the sequences come through both kinds of one number twice",
	      answers && several && refused);
	check("after every sequence the answer of a search in each VRF", !wrong);
	check("the same while a VRF loses its number", !wrong_midway);
	for (i = 0; i < array_size(pair); i++) {
		UNSET_FLAG(pair[i]->status, VRF_CONFIGURED);
		vrf_delete(pair[i]);
	}
}

int main(int argc, char **argv)
{
	size_t few, many;

	setvbuf(stdout, NULL, _IONBF, 0);
	qobj_init();
	cmd_init(1);
	vrf_init(NULL, NULL, NULL, NULL);

	check("a few VRFs with an interface each", vrfs(1, FEW));
	few = cost_of(1000 + FEW, FEW);
	check("the VRFs are asked for by this program's function", few > 0 && few != SIZE_MAX);
	check("many VRFs with an interface each", vrfs(FEW + 1, MANY));
	many = cost_of(1000 + MANY, MANY);
	printf("   the number of the last VRF's: %zu VRFs asked of %d, %zu of %d\n", few, FEW,
	       many, MANY);
	check("a number asks for one VRF, not for each", many == 1);
	many = cost_of(9999, 0);
	printf("   a number nobody has: %zu VRFs asked of %d\n", many, MANY);
	check("a number nobody has asks for none", many == 0);
	vrfs_end(MANY);
	every_sequence();
	vrf_terminate();
	return failed;
}
