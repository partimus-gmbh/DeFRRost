// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The VXLAN device and tunnel source of a downstream VNI nexthop
 * (zebra/zebra_dvni_src.c).
 *
 * The rows of the rule are checked by name first. Then every combination
 * of the facts is walked: whether the search found a device, whether the
 * route's VRF has an L3VNI, 0 to 3 operative single VXLAN devices, the
 * family of the device's local address (none, IPv4, IPv6) and of the
 * remote VTEP (none, IPv4, IPv6). Each outcome is compared with the rule
 * as a table here, written apart from the code under test, and checked
 * for what holds of every outcome: an inactive nexthop has no device and
 * no source, an active one has a device, a set source has a local address
 * of the remote VTEP's family, and every outcome but a set source has a
 * reason.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_dvni_src.h"

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

static const int families[] = { AF_UNSPEC, AF_INET, AF_INET6 };

static const char *family_name(int family)
{
	switch (family) {
	case AF_INET:
		return "IPv4";
	case AF_INET6:
		return "IPv6";
	}
	return "none";
}

static const char *device_name(enum dvni_device device)
{
	switch (device) {
	case DVNI_DEVICE_NONE:
		return "none";
	case DVNI_DEVICE_FOUND:
		return "found";
	case DVNI_DEVICE_SOLE_SVD:
		return "sole SVD";
	}
	return "?";
}

static bool is(struct dvni_src_facts facts, enum dvni_device device, bool active,
	       enum nexthop_tunnel_src_status status)
{
	struct dvni_src_outcome outcome = dvni_src_decide(&facts);

	if (outcome.device == device && outcome.active == active && outcome.status == status)
		return true;
	fprintf(stderr,
		"  found %d l3vni %d svds %u local %s remote %s: %s %s %s, expected %s %s %s\n",
		facts.device_found, facts.vrf_has_l3vni, facts.svd_devices,
		family_name(facts.local_family), family_name(facts.remote_family),
		device_name(outcome.device), outcome.active ? "active" : "inactive",
		nexthop_tunnel_src_status2str(outcome.status), device_name(device),
		active ? "active" : "inactive", nexthop_tunnel_src_status2str(status));
	return false;
}

#define FACTS(found, l3vni, svds, local, remote)                                                  \
	((struct dvni_src_facts){ .device_found = (found),                                        \
				  .vrf_has_l3vni = (l3vni),                                       \
				  .svd_devices = (svds),                                          \
				  .local_family = (local),                                        \
				  .remote_family = (remote) })

/* The rule as a table: the first row that matches decides. -1 matches any value. */
struct row {
	int found, l3vni, svds, local, remote;
	enum dvni_device device;
	bool active;
	enum nexthop_tunnel_src_status status;
};

#define ANY  -1
#define MANY 2 /* 2 and more */
/* a family of the local address that is the remote's, or another one */
#define SAME  100
#define OTHER 101

static const struct row rule[] = {
	/* no device found, the VRF has an L3VNI: no fallback */
	{ 0, 1, ANY, ANY, ANY, DVNI_DEVICE_NONE, false, NEXTHOP_TUNNEL_SRC_NO_DEVICE },
	/* no device found, no L3VNI: the only SVD, none without one, none of several */
	{ 0, 0, 0, ANY, ANY, DVNI_DEVICE_NONE, false, NEXTHOP_TUNNEL_SRC_NO_DEVICE },
	{ 0, 0, MANY, ANY, ANY, DVNI_DEVICE_NONE, false, NEXTHOP_TUNNEL_SRC_AMBIGUOUS_DEVICE },
	{ 0, 0, 1, AF_UNSPEC, ANY, DVNI_DEVICE_SOLE_SVD, true,
	  NEXTHOP_TUNNEL_SRC_NO_LOCAL_ADDRESS },
	{ 0, 0, 1, SAME, ANY, DVNI_DEVICE_SOLE_SVD, true, NEXTHOP_TUNNEL_SRC_SET },
	{ 0, 0, 1, OTHER, ANY, DVNI_DEVICE_SOLE_SVD, true, NEXTHOP_TUNNEL_SRC_FAMILY_MISMATCH },
	/* a device found: it is used whatever the VRF and the SVDs */
	{ 1, ANY, ANY, AF_UNSPEC, ANY, DVNI_DEVICE_FOUND, true,
	  NEXTHOP_TUNNEL_SRC_NO_LOCAL_ADDRESS },
	{ 1, ANY, ANY, SAME, ANY, DVNI_DEVICE_FOUND, true, NEXTHOP_TUNNEL_SRC_SET },
	{ 1, ANY, ANY, OTHER, ANY, DVNI_DEVICE_FOUND, true, NEXTHOP_TUNNEL_SRC_FAMILY_MISMATCH },
};

static bool row_matches(const struct row *row, const struct dvni_src_facts *f)
{
	if (row->found != ANY && row->found != f->device_found)
		return false;
	if (row->l3vni != ANY && row->l3vni != f->vrf_has_l3vni)
		return false;
	if (row->svds == MANY ? f->svd_devices < 2
			      : (row->svds != ANY && (unsigned int)row->svds != f->svd_devices))
		return false;
	switch (row->local) {
	case ANY:
		return true;
	case SAME:
		return f->local_family != AF_UNSPEC && f->local_family == f->remote_family;
	case OTHER:
		return f->local_family != AF_UNSPEC && f->local_family != f->remote_family;
	}
	return row->local == f->local_family;
}

static const struct row *rule_row(const struct dvni_src_facts *facts)
{
	for (size_t i = 0; i < array_size(rule); i++)
		if (row_matches(&rule[i], facts))
			return &rule[i];
	return NULL;
}

/* What holds of every outcome, whatever the rule */
static bool sound(const struct dvni_src_facts *f, const struct dvni_src_outcome *o)
{
	if (o->status == NEXTHOP_TUNNEL_SRC_NONE)
		return false;
	if (!o->active)
		return o->device == DVNI_DEVICE_NONE && o->status != NEXTHOP_TUNNEL_SRC_SET;
	if (o->device == DVNI_DEVICE_NONE)
		return false;
	if (o->device == DVNI_DEVICE_SOLE_SVD &&
	    (f->device_found || f->vrf_has_l3vni || f->svd_devices != 1))
		return false;
	if (o->device == DVNI_DEVICE_FOUND && !f->device_found)
		return false;
	if (o->status == NEXTHOP_TUNNEL_SRC_SET)
		return f->local_family != AF_UNSPEC && f->local_family == f->remote_family;
	return true;
}

/* One combination of the facts: the rule's outcome, and a sound one */
static bool one_combination(const struct dvni_src_facts *f)
{
	struct dvni_src_outcome o = dvni_src_decide(f);
	const struct row *row = rule_row(f);
	bool ok = true;

	if (!row) {
		fprintf(stderr, "  no row of the rule matches\n");
		return false;
	}
	if (!is(*f, row->device, row->active, row->status))
		ok = false;
	if (!sound(f, &o)) {
		fprintf(stderr,
			"  found %d l3vni %d svds %u local %s remote %s: outcome not sound\n",
			f->device_found, f->vrf_has_l3vni, f->svd_devices,
			family_name(f->local_family), family_name(f->remote_family));
		ok = false;
	}
	return ok;
}

/* found (2), L3VNI (2), SVDs 0 to 3 (4), local (3) and remote (3) family */
#define COMBINATIONS (2 * 2 * 4 * 3 * 3)

static bool every_combination(void)
{
	bool ok = true;

	for (unsigned int i = 0; i < COMBINATIONS; i++) {
		struct dvni_src_facts f = FACTS(i / 72 % 2, i / 36 % 2, i / 9 % 4,
						families[i / 3 % 3], families[i % 3]);

		if (!one_combination(&f))
			ok = false;
	}
	return ok;
}

int main(int argc, char **argv)
{
	check("a device found: its local address of the remote's family is the source",
	      is(FACTS(true, true, 0, AF_INET, AF_INET), DVNI_DEVICE_FOUND, true,
		 NEXTHOP_TUNNEL_SRC_SET) &&
		      is(FACTS(true, false, 3, AF_INET6, AF_INET6), DVNI_DEVICE_FOUND, true,
			 NEXTHOP_TUNNEL_SRC_SET));
	check("a device found without a local address: active, no source",
	      is(FACTS(true, true, 1, AF_UNSPEC, AF_INET), DVNI_DEVICE_FOUND, true,
		 NEXTHOP_TUNNEL_SRC_NO_LOCAL_ADDRESS));
	check("a local address of the other family: active, no source",
	      is(FACTS(true, true, 1, AF_INET6, AF_INET), DVNI_DEVICE_FOUND, true,
		 NEXTHOP_TUNNEL_SRC_FAMILY_MISMATCH) &&
		      is(FACTS(true, false, 1, AF_INET, AF_INET6), DVNI_DEVICE_FOUND, true,
			 NEXTHOP_TUNNEL_SRC_FAMILY_MISMATCH) &&
		      is(FACTS(true, false, 1, AF_INET, AF_UNSPEC), DVNI_DEVICE_FOUND, true,
			 NEXTHOP_TUNNEL_SRC_FAMILY_MISMATCH));
	check("no device found in a VRF with an L3VNI: inactive, the SVDs are not asked",
	      is(FACTS(false, true, 1, AF_INET, AF_INET), DVNI_DEVICE_NONE, false,
		 NEXTHOP_TUNNEL_SRC_NO_DEVICE));
	check("no device found in a VRF without an L3VNI: the only SVD",
	      is(FACTS(false, false, 1, AF_INET, AF_INET), DVNI_DEVICE_SOLE_SVD, true,
		 NEXTHOP_TUNNEL_SRC_SET) &&
		      is(FACTS(false, false, 1, AF_UNSPEC, AF_INET6), DVNI_DEVICE_SOLE_SVD, true,
			 NEXTHOP_TUNNEL_SRC_NO_LOCAL_ADDRESS));
	check("no device found, no L3VNI, no SVD: inactive",
	      is(FACTS(false, false, 0, AF_UNSPEC, AF_INET), DVNI_DEVICE_NONE, false,
		 NEXTHOP_TUNNEL_SRC_NO_DEVICE));
	check("no device found, no L3VNI, several SVDs: inactive, none guessed",
	      is(FACTS(false, false, 2, AF_INET, AF_INET), DVNI_DEVICE_NONE, false,
		 NEXTHOP_TUNNEL_SRC_AMBIGUOUS_DEVICE) &&
		      is(FACTS(false, false, 3, AF_INET, AF_INET), DVNI_DEVICE_NONE, false,
			 NEXTHOP_TUNNEL_SRC_AMBIGUOUS_DEVICE));
	check("every combination of the facts follows the rule", every_combination());

	return failed;
}
