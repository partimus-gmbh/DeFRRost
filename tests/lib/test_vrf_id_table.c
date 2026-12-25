// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */
/*
 * The tables that give a VRF for its number and an interface for its index
 * refuse an object whose key another object holds. The
 * refused object may still go away or move on, and whatever it does, the
 * table goes on giving every object it holds.
 */
#include <zebra.h>

#include "if.h"
#include "printfrr.h"
#include "vrf.h"

/* the VRFs the tables hold besides the ones a case is about */
#define FIRST_ID 10
#define NVRFS	 12
/* the one of them that moves, in the middle of the tree */
#define MOVING_ID 12
#define FREE_ID	  30

static int fail;

static void result(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		fail = 1;
}

/* the default VRF and all others are given for their number, in order */
static bool vrfs_whole(void)
{
	struct vrf *vrf;
	vrf_id_t id, last = VRF_DEFAULT;
	char name[VRF_NAMSIZ + 1];

	vrf = vrf_lookup_by_id(VRF_DEFAULT);
	if (!vrf || !strmatch(vrf->name, VRF_DEFAULT_NAME))
		return false;
	for (id = FIRST_ID; id < FIRST_ID + NVRFS; id++) {
		if (id == MOVING_ID)
			continue;
		snprintfrr(name, sizeof(name), "vrf%u", id);
		vrf = vrf_lookup_by_id(id);
		if (!vrf || !strmatch(vrf->name, name))
			return false;
	}
	RB_FOREACH (vrf, vrf_id_head, &vrfs_by_id) {
		if (vrf->vrf_id != VRF_DEFAULT && vrf->vrf_id <= last)
			return false;
		last = vrf->vrf_id;
	}
	return true;
}

/* the VRF whose number another one holds, never in the table */
static void refused_new(void)
{
	struct vrf *vrf;

	vrf = vrf_get(VRF_UNKNOWN, "NEW");
	vrf_get(FIRST_ID + 1, "NEW");
	result("number: a held number stays with its VRF", vrfs_whole());
	vrf_delete(vrf);
	result("number: the delete of a VRF the table never held leaves the table", vrfs_whole());
}

/* the VRF that left the table for a number another one holds */
static void refused_moved(void)
{
	struct vrf *vrf = vrf_lookup_by_id(MOVING_ID);

	vrf_update(FIRST_ID + 1, vrf->name);
	result("number: a move to a held number leaves it with its VRF", vrfs_whole());
	vrf_update(FREE_ID, vrf->name);
	result("number: the next move leaves the table and is found",
	       vrfs_whole() && vrf_lookup_by_id(FREE_ID) == vrf);
	vrf_update(FIRST_ID + 1, vrf->name);
	vrf_delete(vrf);
	result("number: the delete of a VRF the table refused leaves the table", vrfs_whole());
}

/* an interface that comes to a VRF where another one has its index */
static void refused_interface(void)
{
	struct interface *own, *other, *guest;

	own = if_get_by_name("eth0", FIRST_ID, NULL);
	if_set_index(own, 2);
	other = if_get_by_name("eth1", FIRST_ID, NULL);
	if_set_index(other, 3);
	guest = if_get_by_name("eth2", FIRST_ID + 1, NULL);
	if_set_index(guest, 2);

	if_update_to_new_vrf(guest, FIRST_ID);
	result("interface: a held index stays with its interface",
	       if_lookup_by_index(2, FIRST_ID) == own && if_lookup_by_index(3, FIRST_ID) == other);
	if_delete(&guest);
	result("interface: the delete of an interface the table refused leaves the table",
	       if_lookup_by_index(2, FIRST_ID) == own && if_lookup_by_index(3, FIRST_ID) == other);
	if_delete(&own);
	if_delete(&other);
}

int main(int argc, char **argv)
{
	char name[VRF_NAMSIZ + 1];
	vrf_id_t id;

	setvbuf(stdout, NULL, _IOLBF, 0);
	vrf_init(NULL, NULL, NULL, NULL);
	for (id = FIRST_ID; id < FIRST_ID + NVRFS; id++) {
		snprintfrr(name, sizeof(name), "vrf%u", id);
		vrf_get(id, name);
	}

	refused_interface();
	refused_moved();
	refused_new();

	vrf_terminate();
	return fail;
}
