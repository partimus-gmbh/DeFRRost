// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * One pass computes from all neighbors which interfaces need router
 * advertisements, compares that with what this connection to zebra was told,
 * and sends the difference (the rules: bgp_ra.h). Whatever can change the need
 * of a neighbor only schedules the pass, so nobody sends a start or a stop for
 * one neighbor and forgets the others.
 */

#ifndef _FRR_BGP_RA_PASS_H
#define _FRR_BGP_RA_PASS_H

#ifdef __cplusplus
extern "C" {
#endif

struct interface;

/* The need of a neighbor may have changed: the pass runs, once for all changes until then */
extern void bgp_ra_schedule(void);

/* zebra has reported ifp on this connection, ifp goes, the connection is lost */
extern void bgp_ra_interface_reported(struct interface *ifp);
extern void bgp_ra_interface_gone(struct interface *ifp);
extern void bgp_ra_zebra_lost(void);

/*
 * One of the things bgpd needs to know its neighbors has come: the first
 * connection to zebra, the first configuration of mgmtd, the end of a load.
 * bgpd has settled some time after the last of them.
 */
extern void bgp_ra_settle_wait(void);

/* bgpd ends, its instances are gone: what it asked for ends */
extern void bgp_ra_finish(void);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_BGP_RA_PASS_H */
