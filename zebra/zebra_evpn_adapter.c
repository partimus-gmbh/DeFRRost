// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The realization seam of zebra's EVPN instances (zebra_evpn_adapter.h).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/memory.h"

#include "zebra/rib.h"
#include "zebra/zebra_evpn_adapter_dev.h"

DEFINE_MTYPE_STATIC(ZEBRA, ZEVPN_BINDING, "EVPN instance binding");

DECLARE_DLIST(zevpn_bindings, struct zevpn_binding, item);

/* every live binding, usable before zebra's EVPN init */
static struct zevpn_bindings_head bindings = INIT_DLIST(bindings);

static struct zevpn_binding *binding_start(enum zevpn_inst_kind kind)
{
	struct zevpn_binding *binding = XCALLOC(MTYPE_ZEVPN_BINDING, sizeof(*binding));

	binding->kind = kind;
	zevpn_bindings_add_tail(&bindings, binding);
	return binding;
}

struct zevpn_binding *zevpn_binding_start_l2(struct zebra_evpn *zevpn)
{
	struct zevpn_binding *binding = binding_start(ZEVPN_INST_L2);

	binding->inst.l2 = zevpn;
	return binding;
}

struct zevpn_binding *zevpn_binding_start_l3(struct zebra_l3vni *zl3vni)
{
	struct zevpn_binding *binding = binding_start(ZEVPN_INST_L3);

	binding->inst.l3 = zl3vni;
	return binding;
}

void zevpn_binding_end(struct zevpn_binding **binding)
{
	if (!*binding)
		return;
	zevpn_bindings_del(&bindings, *binding);
	XFREE(MTYPE_ZEVPN_BINDING, *binding);
}

void zevpn_adapter_terminate(void)
{
	struct zevpn_binding *binding;

	while ((binding = zevpn_bindings_pop(&bindings)))
		XFREE(MTYPE_ZEVPN_BINDING, binding);
}
