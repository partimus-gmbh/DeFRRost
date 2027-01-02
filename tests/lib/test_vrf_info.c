// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */
/*
 * vrf_lookup_by_info(): the VRF that holds a daemon's data, found by the
 * value of the pointer alone. A daemon that keeps such a pointer asks
 * whether a VRF still holds it before it reads through it. The data here
 * is made and freed by the VRF hooks, as zebra's zebra_vrf is.
 */
#include <zebra.h>

#include "if.h"
#include "memory.h"
#include "vrf.h"

DEFINE_MGROUP(TEST_VRF_INFO, "test_vrf_info");
DEFINE_MTYPE_STATIC(TEST_VRF_INFO, TEST_VRF_DATA, "a daemon's data of a VRF");

static int fail;

static void result(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		fail = 1;
}

/* the daemon's data of a VRF: made with the VRF */
static int data_new(struct vrf *vrf)
{
	vrf->info = XCALLOC(MTYPE_TEST_VRF_DATA, sizeof(int));
	return 0;
}

/* freed and cleared in the VRF's delete, as zebra_vrf_delete() does */
static int data_delete(struct vrf *vrf)
{
	XFREE(MTYPE_TEST_VRF_DATA, vrf->info);
	return 0;
}

int main(int argc, char **argv)
{
	struct vrf *red, *cfg, *nameless, *hidden;
	struct interface *ifp;
	void *info;

	vrf_init(data_new, NULL, NULL, data_delete);

	red = vrf_get(10, "RED");
	result("info: a live VRF's data finds its VRF",
	       red && red->info && vrf_lookup_by_info(red->info) == red);

	info = red->info;
	vrf_delete(red);
	/* right after the delete, no VRF made in between */
	result("info: the data a deleted VRF held finds nothing", !vrf_lookup_by_info(info));

	cfg = vrf_get(11, "CFG");
	SET_FLAG(cfg->status, VRF_CONFIGURED);
	vrf_delete(cfg);
	result("info: a VRF kept by its configuration without an ID is found",
	       cfg->vrf_id == VRF_UNKNOWN && cfg->info && vrf_lookup_by_info(cfg->info) == cfg);

	nameless = vrf_get(12, NULL);
	result("info: a VRF with an ID and no name is found",
	       nameless && !nameless->name[0] && vrf_lookup_by_info(nameless->info) == nameless);

	/* a VRF without a name that leaves the ID list while it holds an interface */
	hidden = vrf_get(13, NULL);
	ifp = if_get_by_name("eth13", 13, NULL);
	info = hidden->info;
	vrf_delete(hidden);
	result("info: a VRF in neither list finds nothing, its data alive",
	       ifp && hidden->info == info && !vrf_lookup_by_info(info));
	if_delete(&ifp);
	vrf_delete(hidden);

	result("info: no data finds nothing", !vrf_lookup_by_info(NULL));

	UNSET_FLAG(cfg->status, VRF_CONFIGURED);
	vrf_terminate();
	return fail;
}
