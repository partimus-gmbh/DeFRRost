// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Settings of the kernel that are the operator's and can spoil what a virtual router does
 *
 * Copyright (c) 2027 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_HOST_SETTING_H
#define _ZEBRA_HOST_SETTING_H

#include <stdbool.h>
#include <stddef.h>

#include "lib/if.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * zebra reads these settings of the interfaces beside a virtual router, tells of a value that
 * is in its way, in the log and in state-detail, and writes none of them.
 */
enum zhost_rule {
	/* arp_ignore: the interface answers ARP for the addresses of other ones with its MAC */
	ZHOST_ARP_ANSWERS,
	/* rp_filter: it drops IPv4 packets whose way back is another interface */
	ZHOST_RPF_STRICT,
};

/* ---- what a value means, and when that is news ---- */

/* What was read last: which settings are to be changed, all of them, and their values */
struct zhost_state {
	bool of_all, of_own; /* that of "all", that of the interface. None: nothing is bad */
	int all, own;	     /* 0 of one that is not to be changed */
};

enum zhost_news { ZHOST_NO_NEWS, ZHOST_BAD, ZHOST_GOOD };

extern bool zhost_bad(const struct zhost_state *s);
/*
 * error: the errno of a setting that cannot be read, which says nothing. The same bad value is
 * news when it moves from "all" to the interface or back: the operator has another one to set
 */
extern enum zhost_news zhost_step(struct zhost_state *s, enum zhost_rule rule, int error, int all,
				  int own);
/* Of a bad state: what the interface does, the setting, its value and what to set */
extern void zhost_text(const struct zhost_state *s, enum zhost_rule rule, const char *ifname,
		       char *buf, size_t len);

/* ---- the interfaces that are looked at ---- */

/*
 * In each pass over the virtual routers: that of ifindex counts for those on parent, which can
 * be the same one. It is read when it is new. zhost_wanted() ends the pass: what it did not
 * name is forgotten
 */
extern void zhost_want(ifindex_t parent, ifindex_t ifindex, enum zhost_rule rule);
extern void zhost_wanted(void);
/* There is something to forget */
extern bool zhost_any(void);
/* Read those on parent again. The kernel tells of no change of arp_ignore */
extern void zhost_look(ifindex_t parent, enum zhost_rule rule);
/* The kernel tells of rp_filter: of an interface or DPLANE_NETCONF_IFINDEX_ALL */
extern void zhost_rp_filter_told(ifindex_t ifindex);
/* The interface is deleted: another one can get its ifindex */
extern void zhost_gone(ifindex_t ifindex);
/*
 * Look, and say what is bad now. False: nothing. No text is cut: what has no room is counted,
 * ZHOST_DETAIL has room for one
 */
#define ZHOST_DETAIL 440
extern bool zhost_detail(ifindex_t parent, enum zhost_rule rule, char *buf, size_t len);
extern void zhost_fini(void);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_HOST_SETTING_H */
