// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The link of a bridge domain (an entry of /frr-services:services/vpls) to
 * its tenant (the /frr-vrf:vrf entry its leaf vrf names) in zebra, as a
 * transition without I/O.
 *
 * The tenant is a fixed value of the bridge domain, as its VNI is: a
 * bridge domain that changes its tenant ends and starts again (RETIRE,
 * then MAKE), so the VNI's owner, its sets and its binding go and come.
 * The bridge domain holds its tenant's object while it names it (HOLD,
 * RELEASE): the object lives while its entry is configured or a bridge
 * domain holds it, so a commit that removes the entry and moves the
 * bridge domain away in either order of the finishes frees it once, after
 * the last hold. A bridge domain whose tenant is not configured when the
 * commit ends (refused by the leafref, so a defect) is not bound to any
 * device (FAIL): it fails closed.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_BD_TENANT_H
#define _ZEBRA_BD_TENANT_H

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

enum zsvc_bd_kind {
	ZSVC_BD_ABSENT,
	ZSVC_BD_L2,	/* no tenant: a pure layer 2 bridge domain */
	ZSVC_BD_TENANT, /* the tenant named by tenant */
};

struct zsvc_bd_state {
	enum zsvc_bd_kind kind;
	/* the tenant's name with ZSVC_BD_TENANT, the caller's string; else NULL */
	const char *tenant;
};

enum zsvc_bd_event_kind {
	/* the commit has the bridge domain, its tenant in the event (NULL: none) */
	ZSVC_BD_EV_APPLY,
	/* the commit removed the bridge domain */
	ZSVC_BD_EV_DELETE,
	/* the entry of tenant is no longer configured, the commit goes on */
	ZSVC_BD_EV_TENANT_END,
	/* the entry of tenant is configured, again or for the first time */
	ZSVC_BD_EV_TENANT_DECLARED,
	/* the Linux VRF of tenant changed */
	ZSVC_BD_EV_TENANT_LINUX,
	/* the commit ended without the entry of tenant */
	ZSVC_BD_EV_TENANT_MISSING,
};

struct zsvc_bd_event {
	enum zsvc_bd_event_kind kind;
	const char *tenant;
};

/* actions, in the order the caller runs them */
#define ZSVC_BD_RETIRE	0x01 /* the delete path: VNI owner, sets and binding go */
#define ZSVC_BD_RELEASE 0x02 /* let go of the tenant the step names in release */
#define ZSVC_BD_HOLD	0x04 /* take the tenant the step names in hold, making its object if needed */
#define ZSVC_BD_MAKE	0x08 /* the create path from the configuration */
#define ZSVC_BD_REBUILD 0x10 /* the configuration again, in place */
#define ZSVC_BD_REBIND	0x20 /* look at the devices again */
#define ZSVC_BD_FAIL	0x40 /* log that the tenant is missing: no device is bound */

struct zsvc_bd_step {
	struct zsvc_bd_state state;
	unsigned int actions; /* ZSVC_BD_* */
	const char *hold;     /* with ZSVC_BD_HOLD */
	const char *release;  /* with ZSVC_BD_RELEASE */
};

/*
 * The state after event in state, and what the caller does for it. Pure:
 * names are compared, never kept beyond the result.
 */
extern struct zsvc_bd_step zsvc_bd_tenant_step(struct zsvc_bd_state state,
					       struct zsvc_bd_event event);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_BD_TENANT_H */
