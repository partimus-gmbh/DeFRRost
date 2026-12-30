// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The hold of a segment's port, with the devices it is for
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_admin_if.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_evpn_mh_dp.h"
#include "zebra/zebra_evpn_mh_dp_fsm.h"
#include "zebra/zebra_evpn_mh_hold_if.h"

void zebra_evpn_es_hold_look(struct zebra_evpn_es *es, const struct zebra_if *port)
{
	const struct zebra_if_lacp lacp = zebra_if_bond_speaks_lacp(port);

	if (lacp.unknown || es->hold.no_lacp == !lacp.speaks)
		return;
	es->hold.no_lacp = !lacp.speaks;
	zebra_evpn_mh_dp_es_changed(es);
}

void zebra_evpn_es_hold_end(struct zebra_evpn_es *es)
{
	es->hold = (struct zebra_evpn_es_hold){};
}

/*
 * The bond of the node sends as often as the host asks for, and Linux asks for a frame each
 * 30 s unless it is told otherwise. So a host would hear that late that it is to use another
 * node. The row that lets the bond read "each second" has to be there before: the next frame
 * is due by what the host sent last.
 */
void zebra_evpn_es_hold_rows(const struct zebra_evpn_es *es, struct zevpn_dp_dev *dev)
{
	dev->short_timeout |= !es->hold.no_lacp;
}
