// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Who holds zebra's settings of a VRF, an l3vpn's router (frr-router) or
 * frr-zebra's settings of the VRF (the classic commands), and what zebra
 * must change to make a VRF hold what the configuration wants. Without
 * I/O: the callers read the configuration and zebra's VRFs, and carry out
 * the changes.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_VRF_SETTINGS_H_
#define _ZEBRA_VRF_SETTINGS_H_

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* A setting of a VRF, per family where it has one */
enum zvs_kind {
	ZVS_ROUTER_ID,
	ZVS_RESOLVE_VIA_DEFAULT,
	/* the route-map of a protocol for tracked nexthops */
	ZVS_NHT_FILTER,
	/* the route-map of a protocol for the routes zebra installs */
	ZVS_INSTALL_FILTER,
	ZVS_FEC_NEXTHOP_RESOLUTION,
};

/* a VRF name of frr-vrf, the longest a setting can name */
#define ZVS_VRF_SIZE 36
/* the longest protocol name of a filter, "openfabric" */
#define ZVS_PROTOCOL_SIZE 16
/* the protocol of a filter for every protocol without one of its own */
#define ZVS_ALL_PROTOCOLS "any"

/*
 * One setting of one VRF. The VRF, the kind, the family and the protocol
 * name it, the value is what it holds, in its canonical form.
 */
struct zvs_setting {
	char vrf[ZVS_VRF_SIZE];
	enum zvs_kind kind;
	/* the family of a per-family setting, false (IPv4) for the others */
	bool ipv6;
	/* a filter's protocol, empty for the other kinds */
	char protocol[ZVS_PROTOCOL_SIZE];
	const char *value;
	/* where zebra applied it: the generation of the VRF, see zvs_vrf */
	uint64_t generation;
	/* the caller's, for messages: the node that holds the setting */
	const void *holder;
};

/*
 * A VRF zebra has. Its generation changes when zebra makes the VRF again,
 * so a setting applied to an earlier one is known to be gone with it.
 */
struct zvs_vrf {
	const char *name;
	uint64_t generation;
};

enum zvs_op_kind {
	/* apply wanted[index] to its VRF and hold it as applied */
	ZVS_OP_SET,
	/* take applied[index] back from its VRF: the VRF holds no value then */
	ZVS_OP_UNSET,
	/* drop applied[index] without a change in zebra */
	ZVS_OP_FORGET,
};

struct zvs_op {
	enum zvs_op_kind kind;
	unsigned int index;
};

/* Whether a and b are the same setting of the same VRF, values aside. */
extern bool zvs_same(const struct zvs_setting *a, const struct zvs_setting *b);

/* The setting of list (a darr) that is the same as s, NULL if none is. */
extern const struct zvs_setting *zvs_find(const struct zvs_setting *list,
					  const struct zvs_setting *s);

/*
 * What zebra must change (appended to the darr *ops: every UNSET and
 * FORGET, then every SET) so that each VRF holds what the l3vpns want:
 * - wanted: the settings of the l3vpns' routers, each on its l3vpn's VRF;
 * - classic: the settings frr-zebra holds for a VRF, which its own
 *   callbacks apply. A setting goes to the classic side when the
 *   l3vpn's goes and the classic one comes in the same commit: then it is
 *   only forgotten, never taken back over the classic value;
 * - vrfs: the VRFs zebra has, a wanted setting of another VRF is held
 *   until its VRF appears;
 * - applied: what zebra applied of wanted before, with the generation of
 *   the VRF, so what went with its VRF is applied again to the next one.
 * All lists are darrs. wanted and classic share no setting (the rule of one
 * model at a time). Where they do, the classic one is kept.
 */
extern void zvs_plan(const struct zvs_setting *wanted, const struct zvs_setting *classic,
		     const struct zvs_vrf *vrfs, const struct zvs_setting *applied,
		     struct zvs_op **ops);

/*
 * applied after zebra carried out ops, which zvs_plan() made from the same
 * wanted, vrfs and applied: an UNSET or FORGET entry goes, a SET one comes
 * with its own copy of the value and the generation of its VRF.
 */
extern void zvs_applied_update(struct zvs_setting **applied, const struct zvs_setting *wanted,
			       const struct zvs_vrf *vrfs, const struct zvs_op *ops);

/* Free applied and the values it holds. */
extern void zvs_applied_free(struct zvs_setting **applied);

/*
 * The first setting of wanted that classic holds too, NULL if none is, and
 * the classic one in *other.
 */
extern const struct zvs_setting *zvs_first_shared(const struct zvs_setting *wanted,
						  const struct zvs_setting *classic,
						  const struct zvs_setting **other);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_VRF_SETTINGS_H_ */
