// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The administrative state of a link in the kernel: the one writer of it
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_ADMIN_IF_H
#define _ZEBRA_ADMIN_IF_H

#include "zebra/zebra_admin.h"

#ifdef __cplusplus
extern "C" {
#endif

struct interface;
struct zebra_if;
struct json_object;
struct vty;

/*
 * A link is set up and down nowhere else. The reasons and what follows from
 * them are zebra/zebra_admin.h's. A write is done and answered before these
 * return, on the main thread.
 */

/* reason wants ifp down from now on, or no longer */
extern void zebra_if_admin_want(struct interface *ifp, enum zebra_admin_reason reason, bool on);
/* an address needs the link up. Not against a shutdown or a hold */
extern void zebra_if_admin_raise(struct interface *ifp);
/*
 * FOUND, LINK, JUDGED, LEFT or GONE, see zebra/zebra_admin.h. LEFT: ifp is no
 * member of its bond any more, and its bond is not asked.
 */
extern void zebra_if_admin_event(struct interface *ifp, enum zebra_admin_event_type type);
/* zebra's start is over: the links are read and the configuration is applied */
extern void zebra_if_admin_start(void);
extern bool zebra_if_admin_started(void);
/* ifp ends in zebra, the link stays as it is */
extern void zebra_if_admin_fini(struct interface *ifp);

/*
 * Something can pass the bond ifp though zebra knows no member with a link, by
 * what the kernel says of it now. members: zebra knows some, then it is so if the
 * bond looks at their links itself and has not given them up yet. If it knows none
 * the bond's carrier says it: a bond that has no member has none. True also if
 * there is no answer.
 */
extern bool zebra_if_bond_can_pass(const struct interface *ifp, bool members);

/* By what the kernel says now */
struct zebra_if_lacp {
	/* it did not answer about the port: the others are false, and say nothing */
	bool unknown;
	bool speaks; /* the port is a bond with LACP */
	/*
	 * Of one of its members that has a carrier. What the kernel did not say of a member counts
	 * as a host that is there, sends by it, and takes nothing
	 */
	bool partner;	     /* it hears one */
	bool partner_said;   /* the kernel has said so of a member */
	bool partner_unread; /* it did not say so or the opposite of a member */
	bool host_takes;     /* the bond gives it frames, and the host says that it takes them */
	bool host_sends;     /* the host says that it sends by it */
	bool hear_each_other; /* the member hears the host, and the host says that it hears it */
	bool hear_unread;     /* the kernel did not say that of a member */
};
extern struct zebra_if_lacp zebra_if_bond_lacp(const struct zebra_if *port);
/* The same without a look at the members: nothing is said of them */
extern struct zebra_if_lacp zebra_if_bond_speaks_lacp(const struct zebra_if *port);

/*
 * By what the kernel says now: whether each link of the port is set down, and whether none
 * has a carrier. False both if one of them brings no answer.
 */
extern void zebra_if_links_down(const struct zebra_if *port, bool *down, bool *no_link);

/* What the kernel has of an earlier zebra at the port of a segment. No answer: false. */
struct zebra_if_marks {
	/* the port has served */
	bool served;
	/* a link of the port was set down for a hold */
	bool held;
	/* no mark: each link is set down now, whoever did it, and one of them has a carrier */
	bool down, carrier;
};
extern struct zebra_if_marks zebra_if_marks(const struct zebra_if *port);
/* The mark of a port that has served, put or taken off */
/* 0, or the errno: the kernel refused it, or gave no answer. */
extern int zebra_if_served_set(const struct interface *ifp, bool on);

/* What holds the link of ifp down beside the operator, nothing if nothing does. */
extern void zebra_if_admin_show(struct vty *vty, const struct interface *ifp);
extern void zebra_if_admin_show_json(struct json_object *json, const struct interface *ifp);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_ADMIN_IF_H */
