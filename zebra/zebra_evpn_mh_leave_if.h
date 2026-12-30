// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * A stop is asked for: what zebra does with its Ethernet segments, and tells the script
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */
#ifndef _ZEBRA_EVPN_MH_LEAVE_IF_H
#define _ZEBRA_EVPN_MH_LEAVE_IF_H

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/* In the run directory, for the stop script: what it says is in zebra_evpn_mh_leave.h */
#define ZEVPN_LEAVE_FILE "evpn-served"

/* A stop is asked for. What each segment does then is up to its hold: zebra_evpn_mh_hold.h */
extern bool zebra_evpn_mh_leaves(void);
/* The script does not wait any more */
extern bool zebra_evpn_mh_leaves_late(void);

/*
 * Something changed of what the file goes by: a segment that comes or goes, that is served or
 * is not, that its host has left, another node of it, bgpd, a VLAN whose end is told. It is
 * looked at in an event.
 */
extern void zebra_evpn_mh_leave_bell(void);

/* SIGUSR2: the stop script asks */
extern void zebra_evpn_mh_leave_asked(void);
/* zebra ends: in front of all that it does with a port for that */
extern void zebra_evpn_mh_leave_ends(void);
extern void zebra_evpn_mh_leave_init(void);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_MH_LEAVE_IF_H */
