// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The one owner of the devices with a virtual router's MAC
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_VOWN_H
#define _ZEBRA_VOWN_H

#include <stdbool.h>
#include <stdint.h>

#include "lib/prefix.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * An election of vrrpd decides whether this node is the gateway for one or two
 * virtual MACs. Each has a macvlan on the same parent, the SVI. What makes this node
 * the gateway is in the kernel: the macvlan is not held by its protodown, it has the
 * addresses, the bridge has an entry for the MAC, and no filter on the SVI drops the
 * frames for it. All of that is written by the caller of vown_step(), from what that
 * function says, and by nobody else.
 *
 * One struct vown has the elections and devices of one parent. vown_step() takes an
 * event and says what is to be done. It does no I/O and reads no clock.
 *
 * What is wanted follows from the configuration and the election each time. What was
 * asked for and what the kernel has shown are kept apart, for each object. Only an
 * answer that was asked for after the last thing that was heard of the object counts
 * as shown.
 *
 * A device is known by its ifindex and its MAC, and one that is made again is
 * another one. Its record stays until the kernel has shown that nothing of zebra's is
 * left, also when no configuration has it any longer. The caller keeps the records in
 * a file, written before the first request about a device goes, and hands them to the
 * next zebra (VOWN_EV_FOUND).
 *
 * vrrpd is told four things and does nothing by itself:
 *  RUN   take part in the election
 *  OPEN  this node is the gateway: advertise from now on
 *  HELD  the devices are held or gone: say goodbye (priority 0)
 *  SHUT  the devices do not serve, but they are not held: say nothing any more
 */

/* the most MACs of one election: an IPv6 one that elects for IPv4 too can have two */
#define VOWN_LEGS 2
/* no value: nothing is shown, nothing is asked, nothing was refused */
#define VOWN_NONE UINT32_MAX

enum vown_obj {
	/* of the device, by its ifindex */
	VOWN_HOLD, /* 1: FRR's reason is on and the carrier is off */
	VOWN_ADDR, /* the number of the list of addresses that it has, 0: none of zebra's */
	/* of the MAC on the parent, by the MAC: they outlive the device */
	VOWN_ENTRY,  /* 1: the bridge's own entry is in */
	VOWN_FILTER, /* 1: the drop filter on the parent is in */
	VOWN_LINK,   /* 1: make the device, 0: delete it. What is there VOWN_EV_LINK tells */
	VOWN_OBJS,
};

struct vown_known {
	uint32_t shown; /* what the kernel has shown */
	uint32_t asked; /* the request that is out: one at a time, also over the end of the device */
	uint32_t no;	/* what the kernel refused last, not asked for before VOWN_EV_RETRY */
	bool crossed; /* something was heard of it since it was asked: the answer tells nothing */
};

struct vown_dev {
	bool used;
	uint32_t ifindex; /* 0: there is no device with the MAC, or not yet */
	struct ethaddr mac;
	bool there;   /* the kernel has told of it, and not of its end */
	bool made;    /* zebra made it and deletes it. An operator's is let go of */
	uint32_t vrf; /* it is in, of one that zebra made */
	bool leaves;  /* it is closed, nobody wants it: what is zebra's goes */
	bool stuck;   /* its filter did not go when it was to, and has not gone since */
	/* zebra made it, and another one is the one with the MAC: it is deleted, no more */
	bool surplus;
	struct vown_known obj[VOWN_OBJS];
};

/* What the configuration wants of an election */
struct vown_want {
	bool on;   /* it is configured */
	bool able; /* and can run: the parent, its source address and what else it needs are there */
	bool make; /* zebra makes a device that is not there */
	/* the parent's. One that zebra made is deleted and made anew in it, an operator's stays */
	uint32_t vrf;
	bool ipv6; /* it advertises over IPv6. Each family has its own group numbers */
	uint8_t vrid;
	uint8_t n;
	struct {
		struct ethaddr mac;
		uint32_t addrs;	  /* the number of its list of addresses, never 0 */
		uint32_t ifindex; /* of the device the kernel has with the MAC, 0: none */
		bool standby;	  /* a backup routes what is sent to the MAC */
		/* it has no address: the advertisements come from it, no host sends to the MAC */
		bool bare;
	} leg[VOWN_LEGS];
	uint32_t soft; /* what vrrpd changes in a run that goes on: priority, interval and the like */
};

enum vown_role {
	VOWN_INITIALIZE,
	VOWN_BACKUP,
	VOWN_MASTER,
};

struct vown_elect {
	bool used;
	struct vown_want want;
	/* what vrrpd runs: its number, 0: it runs nothing, and what it was made of */
	uint32_t run;
	struct vown_want runs;
	enum vown_role role; /* what vrrpd said of this run last. It says each change */
	bool open_told;	     /* OPEN went since */
	bool back_told;	     /* it was told to step back, and has not said that it did */
	bool end_told;	     /* the last word of this run went */
	bool end;	     /* the run ends, whatever is configured */
	bool broken;	     /* a master that could not open: closed until VOWN_EV_RETRY */
};

struct vown {
	struct vown_elect *elect;
	unsigned int n_elect;
	/* the caller leaves room: VOWN_LEGS unused for each election and one more */
	struct vown_dev *dev;
	unsigned int n_dev;
	uint32_t run_last;
	bool config;  /* the configuration is in: what it does not name is let go of */
	bool session; /* vrrpd is there and has said what it runs */
	bool vrrpd_ends;
	bool absent; /* no vrrpd has come for longer than one needs, so none runs anything */
	bool ends;   /* zebra ends */
};

enum vown_ev_type {
	/* the kernel */
	/*
	 * ifindex, mac, there, made, vrf: a device of the parent came, went, or has another MAC
	 * or VRF. made: it has the name that zebra gave it
	 */
	VOWN_EV_LINK,
	VOWN_EV_NEWS,	/* obj, ifindex or mac: it is no longer what was shown or asked */
	VOWN_EV_ANSWER, /* obj, ifindex and mac of the record, ok: of the request that is out */
	/* zebra */
	VOWN_EV_WANT, /* want: of each election, all of one commit */
	/*
	 * ifindex, mac, there, made, vrf: a record of the zebra before. Also a device that no
	 * record names and that vrrpd still runs on, in front of VOWN_EV_RUNS, or that has a
	 * name of zebra's and a MAC that is wanted, in front of VOWN_EV_WANT
	 */
	VOWN_EV_FOUND,
	/*
	 * ifindex, mac: a device that zebra made, which is no longer the one with the MAC
	 * (VOWN_EV_LINK has told so), or never was. It is not open: the other one is up
	 */
	VOWN_EV_SURPLUS,
	VOWN_EV_RETRY, /* the wait after a refusal is over */
	VOWN_EV_ENDS,  /* zebra is told to end */
	VOWN_EV_LATE,  /* and has waited for long enough */
	/* vrrpd */
	VOWN_EV_RUNS,	    /* elect, run, role, want: what it still runs of the zebra before */
	VOWN_EV_SESSION,    /* it has said all of them */
	VOWN_EV_LOST,	    /* its session closed */
	VOWN_EV_ABSENT,	    /* there is no session, for longer than vrrpd needs to connect */
	VOWN_EV_ROLE,	    /* elect, run, role */
	VOWN_EV_ENDED,	    /* elect, run */
	VOWN_EV_VRRPD_ENDS, /* it is told to end */
	VOWN_EV_SILENT,	    /* elect: a master has not renewed its word in time, vrrpd hangs */
};

struct vown_ev {
	enum vown_ev_type type;
	enum vown_obj obj;
	uint32_t ifindex;
	struct ethaddr mac;
	bool there, made, ok;
	bool surplus; /* of LINK when it is gone, and of an answer: it is about such a device */
	uint32_t vrf;
	const struct vown_want *want;
	unsigned int elect;
	uint32_t run;
	enum vown_role role;
};

enum vown_act_type {
	VOWN_ACT_ASK, /* obj, value of dev: a request to the kernel */
	VOWN_ACT_RUN, /* elect, run: with what is in runs. Of a run that goes on: soft has changed */
	VOWN_ACT_OPEN, /* elect, run */
	VOWN_ACT_HELD, /* elect, run, ends */
	VOWN_ACT_SHUT, /* elect, run, ends */
	VOWN_ACT_END,  /* zebra can end. ok: no device was left open, or beside another one */
};

struct vown_act {
	enum vown_act_type type;
	enum vown_obj obj;
	unsigned int dev, elect;
	uint32_t value, run;
	bool ends; /* the run is over with that, else vrrpd is backup again */
	bool ok;
};

/* more than one step can say: an ask for each object and three words for each election */
#define VOWN_ACTS(u) ((u)->n_dev * VOWN_OBJS + (u)->n_elect * 3 + 1)

/* acts has room for VOWN_ACTS(). Returns how many there are, to be done in that order */
extern unsigned int vown_step(struct vown *u, const struct vown_ev *ev, struct vown_act *acts);

/* Something is waiting for VOWN_EV_RETRY */
extern bool vown_waits(const struct vown *u);

/* What the kernel refuses of dev, or VOWN_OBJS: for the operator to see */
extern enum vown_obj vown_refused(const struct vown_dev *dev);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_VOWN_H */
