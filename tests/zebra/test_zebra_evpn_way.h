// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The way out of an EVPN next hop that names its tenant, as tables: which
 * interface it leaves by, which routes hold a VTEP in a tenant's L3VNI, what
 * asks for a look at the routes, and how the requests that wait add up. The
 * program holds zebra/zebra_evpn_way.c to them.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _TEST_ZEBRA_EVPN_WAY_H
#define _TEST_ZEBRA_EVPN_WAY_H

#include "zebra/zebra_evpn_way.h"

#define ANY -1

/*
 * The L3VNI of the VRF that the next hop names. CONSUMER: it takes routes without
 * one and has its device, has none, or one whose address is of another family.
 */
enum way_instance {
	INSTANCE_NONE,
	INSTANCE_DOWN,
	INSTANCE_UP,
	CONSUMER_UP,
	CONSUMER_DOWN,
	CONSUMER_FAMILY,
	INSTANCES
};

/* The next hop's own identity, beside the VNI that the tenant's L3VNI has now */
enum way_own { OWN_NONE, OWN_OTHER, OWN_FITS, OWNS };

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
	enum evpn_way out;
};

/* the first row that matches decides */
static const struct way_row way_rows[] = {
	/* nobody stands in for a tenant that is gone */
	{ 0, ANY, ANY, ANY, ANY, ANY, ANY, EVPN_WAY_NO_VRF },

	/* nobody lends a device to a VRF that takes no routes */
	{ 1, INSTANCE_NONE, ANY, ANY, ANY, ANY, ANY, EVPN_WAY_NO_L3VNI },

	/* a tenant without an L3VNI: a downstream VNI alone, on its own device alone */
	{ 1, CONSUMER_UP, OWN_OTHER, ANY, ANY, ANY, ANY, EVPN_WAY_NO_L3VNI },
	{ 1, CONSUMER_DOWN, OWN_OTHER, ANY, ANY, ANY, ANY, EVPN_WAY_NO_L3VNI },
	{ 1, CONSUMER_FAMILY, OWN_OTHER, ANY, ANY, ANY, ANY, EVPN_WAY_NO_L3VNI },
	{ 1, CONSUMER_UP, OWN_NONE, 0, ANY, ANY, ANY, EVPN_WAY_NO_L3VNI },
	{ 1, CONSUMER_DOWN, OWN_NONE, 0, ANY, ANY, ANY, EVPN_WAY_NO_L3VNI },
	{ 1, CONSUMER_FAMILY, OWN_NONE, 0, ANY, ANY, ANY, EVPN_WAY_NO_L3VNI },
	{ 1, CONSUMER_UP, OWN_NONE, 1, ANY, ANY, ANY, EVPN_WAY_CONSUMER_DEVICE },
	{ 1, CONSUMER_DOWN, OWN_NONE, 1, ANY, ANY, ANY, EVPN_WAY_CONSUMER_DOWN },
	{ 1, CONSUMER_FAMILY, OWN_NONE, 1, ANY, ANY, ANY, EVPN_WAY_CONSUMER_FAMILY },

	/* the VNI that the tenant had before, or none while it has one: nobody lends either */
	{ 1, ANY, OWN_NONE, ANY, ANY, ANY, ANY, EVPN_WAY_VNI_MISMATCH },
	{ 1, ANY, OWN_OTHER, ANY, ANY, ANY, ANY, EVPN_WAY_VNI_MISMATCH },
	{ 1, INSTANCE_DOWN, OWN_FITS, ANY, ANY, ANY, ANY, EVPN_WAY_L3VNI_DOWN },

	{ 1, INSTANCE_UP, OWN_FITS, 0, ANY, ANY, ANY, EVPN_WAY_SVI },
	/* the named tenant's device has the neighbor */
	{ 1, INSTANCE_UP, OWN_FITS, 1, 1, ANY, ANY, EVPN_WAY_NAMED_DEVICE },
	{ 1, INSTANCE_UP, OWN_FITS, 1, 0, 1, ANY, EVPN_WAY_TABLE_DEVICE },
	{ 1, INSTANCE_UP, OWN_FITS, 1, 0, 0, 1, EVPN_WAY_TARGET_DEVICE },
	{ 1, INSTANCE_UP, OWN_FITS, 1, 0, 0, 0, EVPN_WAY_NO_DEVICE },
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
	{ INSTANCE_NONE, ANY, false },	   { CONSUMER_UP, OWN_NONE, true },
	{ CONSUMER_DOWN, OWN_NONE, true }, { CONSUMER_FAMILY, OWN_NONE, true },
	{ CONSUMER_UP, ANY, false },	   { CONSUMER_DOWN, ANY, false },
	{ CONSUMER_FAMILY, ANY, false },   { ANY, OWN_NONE, false },
	{ ANY, OWN_OTHER, false },	   { ANY, OWN_FITS, true },
};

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

/*
 * Only what is up offers: between two looks at which it is down nothing differs.
 * A device of one VNI is offered to nobody.
 */
static const struct offer_row offer_rows[] = {
	{ "goes up or down", OFFER_UP, EVPN_LOOK_TENANT | EVPN_LOOK_ALL, EVPN_LOOK_TENANT },
	{ "another SVI", OFFER_SVI, EVPN_LOOK_TENANT, EVPN_LOOK_TENANT },
	{ "another VXLAN device", OFFER_DEVICE, EVPN_LOOK_TENANT | EVPN_LOOK_ALL, 0 },
	{ "the VXLAN device in another VRF", OFFER_DEVICE_VRF, EVPN_LOOK_TENANT | EVPN_LOOK_ALL,
	  0 },
	{ "another source", OFFER_SOURCE, EVPN_LOOK_TENANT | EVPN_LOOK_ALL, 0 },
	{ "a single device or one of its own", OFFER_SINGLE, EVPN_LOOK_TENANT | EVPN_LOOK_ALL,
	  EVPN_LOOK_TENANT | EVPN_LOOK_ALL },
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
	[VRF_STARTS] = EVPN_LOOK_TENANT,
	[VRF_ENDS] = EVPN_LOOK_TENANT,
	[NUMBER_PASSES] = EVPN_LOOK_TENANT,
	[TENANT_LOST] = EVPN_LOOK_TENANT,
	[TENANT_GAINED] = EVPN_LOOK_TENANT | EVPN_LOOK_SETTLE,
	[OFFER_DIFFERS] = EVPN_LOOK_TENANT,
	[SINGLE_OFFER_DIFFERS] = EVPN_LOOK_TENANT | EVPN_LOOK_ALL,
};

struct pending_row {
	const char *name;
	enum way_event events[6];
	/* items in the queue, and the work of the one that waits, behind the events */
	unsigned int items;
	unsigned int work;
};

static const struct pending_row pending_rows[] = {
	{ "one request", { OFFER_DIFFERS }, 1, EVPN_LOOK_TENANT },
	{ "a second request waits with the first",
	  { VRF_STARTS, OFFER_DIFFERS },
	  1,
	  EVPN_LOOK_TENANT },
	{ "a gain behind a request that waits",
	  { TENANT_LOST, TENANT_GAINED },
	  1,
	  EVPN_LOOK_TENANT | EVPN_LOOK_SETTLE },
	{ "a request behind a gain that waits",
	  { TENANT_GAINED, OFFER_DIFFERS },
	  1,
	  EVPN_LOOK_TENANT | EVPN_LOOK_SETTLE },
	{ "all routes behind a gain that waits",
	  { TENANT_GAINED, SINGLE_OFFER_DIFFERS },
	  1,
	  EVPN_LOOK_TENANT | EVPN_LOOK_ALL | EVPN_LOOK_SETTLE },
	{ "a gain behind all routes",
	  { SINGLE_OFFER_DIFFERS, TENANT_GAINED },
	  1,
	  EVPN_LOOK_TENANT | EVPN_LOOK_ALL | EVPN_LOOK_SETTLE },
	{ "the VRF ends while a gain waits",
	  { TENANT_GAINED, TENANT_LOST, VRF_ENDS },
	  1,
	  EVPN_LOOK_TENANT | EVPN_LOOK_SETTLE },
	{ "nothing is left behind a look", { TENANT_GAINED, LOOK_BEGINS, LOOK_ENDS }, 0, 0 },
	{ "a request while the look runs",
	  { OFFER_DIFFERS, LOOK_BEGINS, TENANT_GAINED, LOOK_ENDS },
	  1,
	  EVPN_LOOK_TENANT | EVPN_LOOK_SETTLE },
};

#endif /* _TEST_ZEBRA_EVPN_WAY_H */
