// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * BGPd - Mac hash header
 * Copyright (C) 2018 Cumulus Networks, Inc.
 *               Donald Sharp
 */
#ifndef __BGP_MAC_H__
#define __BGP_MAC_H__

void bgp_mac_init(void);
void bgp_mac_finish(void);

/*
 * Functions to add/delete the mac entry from the appropriate
 * bgp hash's.  Additionally to do some additional processing
 * to allow the win/loss to be processed.
 *
 * Each message of zebra's that names a MAC of an interface is an add, also
 * the one that it is down: lib has the new MAC in ifp then, and nobody else
 * says what the interface had before.
 */
void bgp_mac_add_mac_entry(struct interface *ifp);
void bgp_mac_del_mac_entry(struct interface *ifp);

void bgp_mac_dump_table(struct vty *vty);

bool bgp_mac_exist(const struct ethaddr *mac);

/*
 * What gives a route of this node its router MAC is another now. The announced MACs are
 * gathered anew, once behind all that changes in one go.
 */
void bgp_mac_announced_ask(void);

/*
 * The last gathering found a MAC. If not, only one who has a written router MAC has a
 * reason to ask: a change of anybody else changes nothing.
 */
bool bgp_mac_announced_any(void);

#endif
