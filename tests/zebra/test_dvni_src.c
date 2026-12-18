// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The VXLAN device and tunnel source of a downstream VNI nexthop
 * (zebra/zebra_dvni_src.c).
 *
 * The rows of the rule are checked by name first. Then every combination
 * of the facts is walked: for each of the three devices the search may be
 * offered (the L3VNI of the route's VRF, the L3VNI of the route's VNI, the
 * L3VNI of the VRF named for the nexthop) whether it is offered and the
 * family of its local address (none, IPv4, IPv6); whether the route's VRF
 * has an L3VNI; 0 to 3 operative single VXLAN devices and the family of
 * the local address of the only one; the family of the remote VTEP. Each
 * outcome is compared with the rule as tables here, written apart from the
 * code under test, and checked for what holds of every outcome: an
 * inactive nexthop has no device and no source, an active one has a device
 * that was offered and that no earlier rule beat, a set source is a local
 * address of the remote VTEP's family, and every outcome but a set source
 * has a reason. Each outcome is then written onto a nexthop an earlier
 * resolution left on another device: an inactive one leaves no device on
 * it, an active one exactly its own device and source.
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

static int family_index(int family)
{
	switch (family) {
	case AF_INET:
		return 1;
	case AF_INET6:
		return 2;
	}
	return 0;
}

static const char *family_name(int family)
{
	static const char *const names[] = { "none", "IPv4", "IPv6" };

	return names[family_index(family)];
}

static const char *device_name(enum dvni_device device)
{
	switch (device) {
	case DVNI_DEVICE_NONE:
		return "none";
	case DVNI_DEVICE_VRF_L3VNI:
		return "VRF L3VNI";
	case DVNI_DEVICE_LABEL_L3VNI:
		return "label L3VNI";
	case DVNI_DEVICE_NAMED_VRF_L3VNI:
		return "named VRF L3VNI";
	case DVNI_DEVICE_SOLE_SVD:
		return "sole SVD";
	}
	return "?";
}

static void print_facts(const struct dvni_src_facts *f)
{
	fprintf(stderr, "  vrf %d/%s label %d/%s named %d/%s l3vni %d svds %u sole %s remote %s",
		f->vrf_l3vni.offered, family_name(f->vrf_l3vni.local_family),
		f->label_l3vni.offered, family_name(f->label_l3vni.local_family),
		f->named_vrf_l3vni.offered, family_name(f->named_vrf_l3vni.local_family),
		f->vrf_has_l3vni, f->svd_devices, family_name(f->sole_local_family),
		family_name(f->remote_family));
}

static bool is(const struct dvni_src_facts *facts, enum dvni_device device, bool active,
	       enum nexthop_tunnel_src_status status)
{
	struct dvni_src_outcome outcome = dvni_src_decide(facts);

	if (outcome.device == device && outcome.active == active && outcome.status == status)
		return true;
	print_facts(facts);
	fprintf(stderr, ": %s %s %s, expected %s %s %s\n", device_name(outcome.device),
		outcome.active ? "active" : "inactive",
		nexthop_tunnel_src_status2str(outcome.status), device_name(device),
		active ? "active" : "inactive", nexthop_tunnel_src_status2str(status));
	return false;
}

#define OFFER(family) ((struct dvni_src_candidate){ .offered = true, .local_family = (family) })
#define NO_OFFER      ((struct dvni_src_candidate){ .offered = false })

static struct dvni_src_facts facts(struct dvni_src_candidate vrf, struct dvni_src_candidate label,
				   struct dvni_src_candidate named, bool l3vni, unsigned int svds,
				   int sole, int remote)
{
	struct dvni_src_facts f = {
		.vrf_l3vni = vrf,
		.label_l3vni = label,
		.named_vrf_l3vni = named,
		.vrf_has_l3vni = l3vni,
		.svd_devices = svds,
		.sole_local_family = sole,
		.remote_family = remote,
	};

	return f;
}

/*
 * The rule as tables. The device: the first row that matches decides, -1
 * matches any value. Its source: by the family of its local address and of
 * the remote VTEP.
 */
struct row {
	int vrf, label, named, l3vni, svds;
	enum dvni_device device;
	/* the status of an inactive outcome */
	enum nexthop_tunnel_src_status inactive;
};

#define ANY  -1
#define MANY 2 /* 2 and more */

static const struct row rule[] = {
	/* the search, in its order: the first device offered */
	{ 1, ANY, ANY, ANY, ANY, DVNI_DEVICE_VRF_L3VNI },
	{ 0, 1, ANY, ANY, ANY, DVNI_DEVICE_LABEL_L3VNI },
	{ 0, 0, 1, ANY, ANY, DVNI_DEVICE_NAMED_VRF_L3VNI },
	/* none offered, the VRF has an L3VNI: no fallback */
	{ 0, 0, 0, 1, ANY, DVNI_DEVICE_NONE, NEXTHOP_TUNNEL_SRC_NO_DEVICE },
	/* none offered, no L3VNI: the only SVD, none without one, none of several */
	{ 0, 0, 0, 0, 0, DVNI_DEVICE_NONE, NEXTHOP_TUNNEL_SRC_NO_DEVICE },
	{ 0, 0, 0, 0, MANY, DVNI_DEVICE_NONE, NEXTHOP_TUNNEL_SRC_AMBIGUOUS_DEVICE },
	{ 0, 0, 0, 0, 1, DVNI_DEVICE_SOLE_SVD },
};

/* [local][remote], each none, IPv4, IPv6 */
static const enum nexthop_tunnel_src_status source_rule[3][3] = {
	{ NEXTHOP_TUNNEL_SRC_NO_LOCAL_ADDRESS, NEXTHOP_TUNNEL_SRC_NO_LOCAL_ADDRESS,
	  NEXTHOP_TUNNEL_SRC_NO_LOCAL_ADDRESS },
	{ NEXTHOP_TUNNEL_SRC_FAMILY_MISMATCH, NEXTHOP_TUNNEL_SRC_SET,
	  NEXTHOP_TUNNEL_SRC_FAMILY_MISMATCH },
	{ NEXTHOP_TUNNEL_SRC_FAMILY_MISMATCH, NEXTHOP_TUNNEL_SRC_FAMILY_MISMATCH,
	  NEXTHOP_TUNNEL_SRC_SET },
};

static bool field_matches(int row, int value)
{
	if (row == MANY)
		return value >= 2;
	return row == ANY || row == value;
}

static const struct row *rule_row(const struct dvni_src_facts *f)
{
	for (size_t i = 0; i < array_size(rule); i++) {
		const struct row *r = &rule[i];

		if (field_matches(r->vrf, f->vrf_l3vni.offered) &&
		    field_matches(r->label, f->label_l3vni.offered) &&
		    field_matches(r->named, f->named_vrf_l3vni.offered) &&
		    field_matches(r->l3vni, f->vrf_has_l3vni) &&
		    field_matches(r->svds, (int)f->svd_devices))
			return r;
	}
	return NULL;
}

/* The family of the local address of the device the rule chose */
static int chosen_family(const struct dvni_src_facts *f, enum dvni_device device)
{
	switch (device) {
	case DVNI_DEVICE_VRF_L3VNI:
		return f->vrf_l3vni.local_family;
	case DVNI_DEVICE_LABEL_L3VNI:
		return f->label_l3vni.local_family;
	case DVNI_DEVICE_NAMED_VRF_L3VNI:
		return f->named_vrf_l3vni.local_family;
	case DVNI_DEVICE_SOLE_SVD:
		return f->sole_local_family;
	case DVNI_DEVICE_NONE:
		break;
	}
	return AF_UNSPEC;
}

/* What holds of every outcome, whatever the rule */
static bool sound(const struct dvni_src_facts *f, const struct dvni_src_outcome *o)
{
	bool any_offered = f->vrf_l3vni.offered || f->label_l3vni.offered ||
			   f->named_vrf_l3vni.offered;

	if (o->status == NEXTHOP_TUNNEL_SRC_NONE)
		return false;
	if (!o->active)
		return o->device == DVNI_DEVICE_NONE && o->status != NEXTHOP_TUNNEL_SRC_SET &&
		       !any_offered;
	switch (o->device) {
	case DVNI_DEVICE_NONE:
		return false;
	case DVNI_DEVICE_VRF_L3VNI:
		if (!f->vrf_l3vni.offered)
			return false;
		break;
	case DVNI_DEVICE_LABEL_L3VNI:
		if (!f->label_l3vni.offered || f->vrf_l3vni.offered)
			return false;
		break;
	case DVNI_DEVICE_NAMED_VRF_L3VNI:
		if (!f->named_vrf_l3vni.offered || f->vrf_l3vni.offered || f->label_l3vni.offered)
			return false;
		break;
	case DVNI_DEVICE_SOLE_SVD:
		if (any_offered || f->vrf_has_l3vni || f->svd_devices != 1)
			return false;
		break;
	}
	if (o->status == NEXTHOP_TUNNEL_SRC_SET)
		return chosen_family(f, o->device) != AF_UNSPEC &&
		       chosen_family(f, o->device) == f->remote_family;
	return true;
}

#define NAMED_VRF 5

/* A nexthop an earlier resolution left on a device, with a source */
static void earlier_resolution(struct nexthop *nh)
{
	memset(nh, 0, sizeof(*nh));
	nh->type = NEXTHOP_TYPE_IPV4_IFINDEX;
	nh->gate.ipv4.s_addr = htonl(0x0a0a0a02);
	nh->named_vrf_id = NAMED_VRF;
	nh->vrf_id = 7;
	nh->ifindex = 99;
	assert(str2ipaddr("192.0.2.9", &nh->tunnel_src) == 0);
	nh->tunnel_src_status = NEXTHOP_TUNNEL_SRC_SET;
}

/*
 * The outcome written onto a nexthop an earlier resolution left on another
 * device: active, the nexthop holds the outcome's device and its source
 * only when set; inactive, no field names a device: no interface, the VRF
 * the owner named, no source. The request itself (type, gateway, named VRF)
 * is never touched.
 */
static bool applied(const struct dvni_src_facts *f, const struct dvni_src_outcome *o)
{
	struct dvni_src_device device = { .ifindex = 42, .vrf_id = 3 };
	int family = chosen_family(f, o->device);
	struct nexthop nh;
	bool ok;

	if (family == AF_INET)
		assert(str2ipaddr("10.10.10.1", &device.source) == 0);
	else if (family == AF_INET6)
		assert(str2ipaddr("2001:db8::1", &device.source) == 0);

	earlier_resolution(&nh);
	dvni_src_apply(&nh, o, o->active ? &device : NULL);

	ok = nh.tunnel_src_status == o->status && nh.type == NEXTHOP_TYPE_IPV4_IFINDEX &&
	     nh.gate.ipv4.s_addr == htonl(0x0a0a0a02) && nh.named_vrf_id == NAMED_VRF;
	if (!o->active)
		ok = ok && nh.ifindex == 0 && nh.vrf_id == NAMED_VRF &&
		     nh.tunnel_src.ipa_type == IPADDR_NONE;
	else if (o->status == NEXTHOP_TUNNEL_SRC_SET)
		ok = ok && nh.ifindex == 42 && nh.vrf_id == 3 &&
		     ipaddr_is_same(&nh.tunnel_src, &device.source);
	else
		ok = ok && nh.ifindex == 42 && nh.vrf_id == 3 &&
		     nh.tunnel_src.ipa_type == IPADDR_NONE;
	if (!ok) {
		char buf[INET6_ADDRSTRLEN];

		print_facts(f);
		fprintf(stderr, ": %s written as ifindex %d vrf %u source %s status %s\n",
			o->active ? "active" : "inactive", nh.ifindex, nh.vrf_id,
			ipaddr2str(&nh.tunnel_src, buf, sizeof(buf)),
			nexthop_tunnel_src_status2str(nh.tunnel_src_status));
	}
	return ok;
}

/* One combination of the facts: the rule's outcome, a sound one, written right */
static bool one_combination(const struct dvni_src_facts *f)
{
	struct dvni_src_outcome o = dvni_src_decide(f);
	const struct row *row = rule_row(f);
	enum nexthop_tunnel_src_status status;
	bool ok = true;

	if (!row) {
		print_facts(f);
		fprintf(stderr, ": no row of the rule matches\n");
		return false;
	}
	if (row->device == DVNI_DEVICE_NONE)
		status = row->inactive;
	else
		status = source_rule[family_index(chosen_family(f, row->device))]
				    [family_index(f->remote_family)];
	if (!is(f, row->device, row->device != DVNI_DEVICE_NONE, status))
		ok = false;
	if (!sound(f, &o)) {
		print_facts(f);
		fprintf(stderr, ": outcome not sound\n");
		ok = false;
	}
	if (!applied(f, &o))
		ok = false;
	return ok;
}

/*
 * Three candidates of 2 x 3 (offered, local family), L3VNI (2), SVDs 0 to
 * 3 (4), the family of the only SVD (3) and of the remote VTEP (3)
 */
#define CANDIDATES   6
#define COMBINATIONS (CANDIDATES * CANDIDATES * CANDIDATES * 2 * 4 * 3 * 3)

static struct dvni_src_candidate candidate(unsigned int i)
{
	struct dvni_src_candidate c = { .offered = i / 3, .local_family = families[i % 3] };

	return c;
}

static unsigned int every_combination(void)
{
	unsigned int checked = 0;

	for (unsigned int i = 0; i < COMBINATIONS; i++) {
		unsigned int n = i;
		int remote = families[n % 3];
		int sole = families[(n /= 3) % 3];
		unsigned int svds = (n /= 3) % 4;
		bool l3vni = (n /= 4) % 2;
		struct dvni_src_candidate named = candidate((n /= 2) % CANDIDATES);
		struct dvni_src_candidate label = candidate((n /= CANDIDATES) % CANDIDATES);
		struct dvni_src_candidate vrf = candidate((n /= CANDIDATES) % CANDIDATES);
		struct dvni_src_facts f = facts(vrf, label, named, l3vni, svds, sole, remote);

		if (!one_combination(&f))
			return 0;
		checked++;
	}
	return checked;
}

int main(int argc, char **argv)
{
	struct dvni_src_facts f;
	unsigned int checked;

	f = facts(OFFER(AF_INET), OFFER(AF_INET6), OFFER(AF_INET6), true, 3, AF_INET6, AF_INET);
	check("the route's VRF's L3VNI offers its device: it wins over every other",
	      is(&f, DVNI_DEVICE_VRF_L3VNI, true, NEXTHOP_TUNNEL_SRC_SET));
	f = facts(NO_OFFER, OFFER(AF_INET), OFFER(AF_INET6), true, 2, AF_INET, AF_INET);
	check("else the L3VNI of the route's VNI lends its device, also to a VRF with an L3VNI",
	      is(&f, DVNI_DEVICE_LABEL_L3VNI, true, NEXTHOP_TUNNEL_SRC_SET));
	f = facts(NO_OFFER, NO_OFFER, OFFER(AF_INET6), false, 2, AF_INET, AF_INET6);
	check("else the L3VNI of the VRF named for the nexthop, whatever the SVDs",
	      is(&f, DVNI_DEVICE_NAMED_VRF_L3VNI, true, NEXTHOP_TUNNEL_SRC_SET));
	f = facts(OFFER(AF_UNSPEC), NO_OFFER, NO_OFFER, true, 1, AF_INET, AF_INET);
	check("a device without a local address: active, no source",
	      is(&f, DVNI_DEVICE_VRF_L3VNI, true, NEXTHOP_TUNNEL_SRC_NO_LOCAL_ADDRESS));
	f = facts(NO_OFFER, OFFER(AF_INET6), NO_OFFER, true, 1, AF_INET, AF_INET);
	check("a local address of the other family: active, no source",
	      is(&f, DVNI_DEVICE_LABEL_L3VNI, true, NEXTHOP_TUNNEL_SRC_FAMILY_MISMATCH));
	f = facts(NO_OFFER, NO_OFFER, NO_OFFER, true, 1, AF_INET, AF_INET);
	check("nothing offered in a VRF with an L3VNI: inactive, the SVDs are not asked",
	      is(&f, DVNI_DEVICE_NONE, false, NEXTHOP_TUNNEL_SRC_NO_DEVICE));
	f = facts(NO_OFFER, NO_OFFER, NO_OFFER, false, 1, AF_INET, AF_INET);
	check("nothing offered in a VRF without an L3VNI: the only SVD",
	      is(&f, DVNI_DEVICE_SOLE_SVD, true, NEXTHOP_TUNNEL_SRC_SET));
	f = facts(NO_OFFER, NO_OFFER, NO_OFFER, false, 0, AF_UNSPEC, AF_INET);
	check("nothing offered, no L3VNI, no SVD: inactive",
	      is(&f, DVNI_DEVICE_NONE, false, NEXTHOP_TUNNEL_SRC_NO_DEVICE));
	f = facts(NO_OFFER, NO_OFFER, NO_OFFER, false, 2, AF_INET, AF_INET);
	check("nothing offered, no L3VNI, several SVDs: inactive, none guessed",
	      is(&f, DVNI_DEVICE_NONE, false, NEXTHOP_TUNNEL_SRC_AMBIGUOUS_DEVICE));
	f = facts(NO_OFFER, NO_OFFER, NO_OFFER, false, 2, AF_INET, AF_INET);
	check("an inactive outcome leaves no device of an earlier resolution on the nexthop",
	      applied(&f,
		      &(struct dvni_src_outcome){ .device = DVNI_DEVICE_NONE,
						  .status = NEXTHOP_TUNNEL_SRC_AMBIGUOUS_DEVICE }));
	f = facts(OFFER(AF_INET), NO_OFFER, NO_OFFER, true, 0, AF_UNSPEC, AF_INET6);
	check("an active outcome without a source writes its device and no source",
	      applied(&f,
		      &(struct dvni_src_outcome){ .device = DVNI_DEVICE_VRF_L3VNI,
						  .active = true,
						  .status = NEXTHOP_TUNNEL_SRC_FAMILY_MISMATCH }));
	checked = every_combination();
	printf("%u combinations checked\n", checked);
	check("every combination of the facts follows the rule", checked == COMBINATIONS);

	return failed;
}
