// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The way out of an EVPN next hop that names its tenant, as tables: which
 * interface it leaves by, which routes hold a VTEP in a tenant's L3VNI, what
 * asks for a look at the routes, and how the requests that wait add up.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _TEST_ZEBRA_EVPN_WAY_H
#define _TEST_ZEBRA_EVPN_WAY_H

#define ANY -1

/* The L3VNI of the VRF that the next hop names */
enum way_instance { INSTANCE_NONE, INSTANCE_DOWN, INSTANCE_UP, INSTANCES };

/* The next hop's own identity, beside the VNI that the tenant's L3VNI has now */
enum way_own { OWN_NONE, OWN_OTHER, OWN_FITS, OWNS };

enum way_out {
	OUT_SVI,	   /* the SVI of the named tenant's L3VNI */
	OUT_NAMED_DEVICE,  /* the single VXLAN device of the named tenant's L3VNI */
	OUT_TABLE_DEVICE,  /* that of the VRF which the route's table belongs to */
	OUT_TARGET_DEVICE, /* that of the L3VNI which has the downstream VNI here */
	/* none, and why */
	OUT_NO_VRF,
	OUT_NO_L3VNI,
	OUT_VNI_MISMATCH,
	OUT_WORD, /* the L3VNI's own reason */
	OUT_NO_DEVICE,
	OUTS,
};

struct way_row {
	/* the number that the next hop names leads to a VRF that is up */
	int vrf;
	int instance;
	int own;
	/* a downstream VNI */
	int target;
	/* who has a single VXLAN device whose L3VNI is up */
	int named_device;
	int table_device;
	int target_device;
	enum way_out out;
};

/* the first row that matches decides */
static const struct way_row way_rows[] = {
	/* nobody stands in for a tenant that is gone */
	{ 0, ANY, ANY, ANY, ANY, ANY, ANY, OUT_NO_VRF },

	/* a tenant without an L3VNI: a downstream VNI alone, on a device that is lent */
	{ 1, INSTANCE_NONE, OWN_OTHER, ANY, ANY, ANY, ANY, OUT_NO_L3VNI },
	{ 1, INSTANCE_NONE, OWN_NONE, 0, ANY, ANY, ANY, OUT_NO_L3VNI },
	{ 1, INSTANCE_NONE, OWN_NONE, 1, ANY, 1, ANY, OUT_TABLE_DEVICE },
	{ 1, INSTANCE_NONE, OWN_NONE, 1, ANY, 0, 1, OUT_TARGET_DEVICE },
	{ 1, INSTANCE_NONE, OWN_NONE, 1, ANY, 0, 0, OUT_NO_DEVICE },

	/* the VNI that the tenant had before, or none while it has one: nobody lends either */
	{ 1, ANY, OWN_NONE, ANY, ANY, ANY, ANY, OUT_VNI_MISMATCH },
	{ 1, ANY, OWN_OTHER, ANY, ANY, ANY, ANY, OUT_VNI_MISMATCH },
	{ 1, INSTANCE_DOWN, OWN_FITS, ANY, ANY, ANY, ANY, OUT_WORD },

	{ 1, INSTANCE_UP, OWN_FITS, 0, ANY, ANY, ANY, OUT_SVI },
	/* the named tenant's device has the neighbor */
	{ 1, INSTANCE_UP, OWN_FITS, 1, 1, ANY, ANY, OUT_NAMED_DEVICE },
	{ 1, INSTANCE_UP, OWN_FITS, 1, 0, 1, ANY, OUT_TABLE_DEVICE },
	{ 1, INSTANCE_UP, OWN_FITS, 1, 0, 0, 1, OUT_TARGET_DEVICE },
	{ 1, INSTANCE_UP, OWN_FITS, 1, 0, 0, 0, OUT_NO_DEVICE },
};

/*
 * A path of a route in the RIB holds its VTEP in the L3VNI of the tenant that
 * it names, and gives it its router MAC, whatever its own way out is.
 */
struct hold_row {
	int instance;
	int own;
	bool holds;
};

static const struct hold_row hold_rows[] = {
	{ INSTANCE_NONE, ANY, false },
	{ ANY, OWN_NONE, false },
	{ ANY, OWN_OTHER, false },
	{ ANY, OWN_FITS, true },
};

/* What a look does. Each request adds to what waits, none takes the place of another. */
#define LOOK_TENANT 0x1 /* the routes that name the tenant */
#define LOOK_ALL    0x2 /* the routes with a downstream VNI too, whomever they name */
#define LOOK_SETTLE 0x4 /* first the holds of the tenant's routes, from the RIB */

/* What an L3VNI offered at its last look, beside what it offers now */
enum offer_field {
	OFFER_UP,
	OFFER_SVI,
	OFFER_DEVICE,
	OFFER_DEVICE_VRF,
	OFFER_SOURCE,
	OFFER_SINGLE,
	OFFER_FIELDS,
};

struct offer_row {
	const char *name;
	enum offer_field differs;
	/* what it asks for where the device is a single one, or was, and where it is not */
	unsigned int single;
	unsigned int own_device;
};

/* only what is up offers: between two looks at which it is down nothing differs */
static const struct offer_row offer_rows[] = {
	{ "goes up or down", OFFER_UP, LOOK_TENANT | LOOK_ALL, LOOK_TENANT },
	{ "another SVI", OFFER_SVI, LOOK_TENANT, LOOK_TENANT },
	{ "another VXLAN device", OFFER_DEVICE, LOOK_TENANT | LOOK_ALL, 0 },
	{ "the VXLAN device in another VRF", OFFER_DEVICE_VRF, LOOK_TENANT | LOOK_ALL, 0 },
	{ "another source or group", OFFER_SOURCE, LOOK_TENANT | LOOK_ALL, 0 },
	{ "a single device or one of its own", OFFER_SINGLE, LOOK_TENANT | LOOK_ALL,
	  LOOK_TENANT | LOOK_ALL },
};

/* The events that ask without an offer, with an L3VNI in the VRF or without one */
enum way_event {
	EVENT_END, /* of a row */
	VRF_STARTS,
	VRF_ENDS,
	NUMBER_PASSES, /* the VRF's number leads to another VRF */
	TENANT_LOST,
	TENANT_GAINED,
	OFFER_DIFFERS,
	SINGLE_OFFER_DIFFERS,
	LOOK_BEGINS,
	LOOK_ENDS,
	WAY_EVENTS,
};

static const unsigned int event_asks[WAY_EVENTS] = {
	[VRF_STARTS] = LOOK_TENANT,
	[VRF_ENDS] = LOOK_TENANT,
	[NUMBER_PASSES] = LOOK_TENANT,
	[TENANT_LOST] = LOOK_TENANT,
	[TENANT_GAINED] = LOOK_TENANT | LOOK_SETTLE,
	[OFFER_DIFFERS] = LOOK_TENANT,
	[SINGLE_OFFER_DIFFERS] = LOOK_TENANT | LOOK_ALL,
};

struct pending_row {
	const char *name;
	enum way_event events[6];
	/* items in the queue, and the work of the one that waits, behind the events */
	unsigned int items;
	unsigned int work;
};

static const struct pending_row pending_rows[] = {
	{ "one request", { OFFER_DIFFERS }, 1, LOOK_TENANT },
	{ "a second request waits with the first", { VRF_STARTS, OFFER_DIFFERS }, 1, LOOK_TENANT },
	{ "a gain behind a request that waits",
	  { TENANT_LOST, TENANT_GAINED },
	  1,
	  LOOK_TENANT | LOOK_SETTLE },
	{ "a request behind a gain that waits",
	  { TENANT_GAINED, OFFER_DIFFERS },
	  1,
	  LOOK_TENANT | LOOK_SETTLE },
	{ "all routes behind a gain that waits",
	  { TENANT_GAINED, SINGLE_OFFER_DIFFERS },
	  1,
	  LOOK_TENANT | LOOK_ALL | LOOK_SETTLE },
	{ "a gain behind all routes",
	  { SINGLE_OFFER_DIFFERS, TENANT_GAINED },
	  1,
	  LOOK_TENANT | LOOK_ALL | LOOK_SETTLE },
	{ "the VRF ends while a gain waits",
	  { TENANT_GAINED, TENANT_LOST, VRF_ENDS },
	  1,
	  LOOK_TENANT | LOOK_SETTLE },
	{ "nothing is left behind a look", { TENANT_GAINED, LOOK_BEGINS, LOOK_ENDS }, 0, 0 },
	{ "a request while the look runs",
	  { OFFER_DIFFERS, LOOK_BEGINS, TENANT_GAINED, LOOK_ENDS },
	  1,
	  LOOK_TENANT | LOOK_SETTLE },
};

#endif /* _TEST_ZEBRA_EVPN_WAY_H */
