// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The one owner of the devices with a virtual router's MAC: its requests and messages
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_VOWN_WIRE_H
#define _ZEBRA_VOWN_WIRE_H

#include <stdbool.h>
#include <stdint.h>

#include "lib/hook.h"
#include "lib/if.h"
#include "lib/json.h"
#include "lib/prefix.h"
#include "lib/vlan.h"
#include "lib/zclient.h"

#include "zebra/zebra_vown.h"
#include "zebra/zebra_vown_name.h"

#ifdef __cplusplus
extern "C" {
#endif

struct zebra_dplane_ctx;
struct zebra_tc_filter_event;
struct zebra_tc_result;
struct vty;

/*
 * What stands around vown_step(): one struct vown for each parent, what it says is asked
 * of the kernel and of vrrpd, and what those say is told to it. Nobody else writes the
 * protodown, the addresses, the bridge's own entry and the drop filter of such a device.
 */

#define ZVOWN_NAMSIZ 256

/* An election as it is configured */
struct zvown_want {
	char name[ZVOWN_NAMSIZ]; /* no two on one parent have the same */
	/* for vrrpd's show alone: the gateway of /services that it is for */
	char vpls[ZAPI_SVC_NAMSIZ], tenant[ZAPI_SVC_NAMSIZ], set[ZAPI_SVC_NAMSIZ];
	/* or the number of the group of /vrrp on the parent, 0: it is no group's */
	uint8_t group;
	/* without the numbers of the lists, the ifindexes and soft: they are filled in here */
	struct vown_want want;
	struct prefix *addrs[VOWN_LEGS]; /* darr */
	/* what vrrpd changes in a run that goes on */
	uint8_t version;
	uint8_t priority;
	uint16_t interval; /* centiseconds */
	bool preempt;
	bool checksum_pseudo;
};

/* One of the words for vrrpd. The number of a run is given once in the life of a zebra */
struct zvown_word {
	enum vown_act_type type;
	ifindex_t parent;
	uint32_t run;
	bool ends;
	/* what it runs, of VOWN_ACT_RUN */
	const struct zvown_want *want;
};
DECLARE_HOOK(zvown_word, (const struct zvown_word *word), (word));

extern void zvown_init(void);
extern void zvown_terminate(void);
/* The kernel's devices are read. What the zebra before left is closed */
extern void zvown_start(void);

/*
 * The elections of a parent, wants is a darr and stays the caller's. bridge and vlan: where
 * the bridge has its own entry for a MAC, bridge 0: nowhere
 */
extern void zvown_configure(ifindex_t parent, ifindex_t bridge, vlanid_t vlan,
			    const struct zvown_want *wants);
/*
 * In front of the first zvown_configure() of a pass: elections that are configured and whose
 * parent is not known. What there is for one of their MACs stays closed where it is
 */
extern void zvown_unplaced(const struct zvown_want *wants);
/* Each parent that has some was named since the last call, the others have none */
extern void zvown_configured(void);

/* In each pass over the services: the words for the bridge's own entries, and their answers */
extern void zvown_pass(void);
/* How many parents there are */
extern unsigned int zvown_count(void);

/* ---- the kernel ---- */

/*
 * The macvlan on the parent that has the MAC, 0: none. The kernel lets several with one MAC be
 * there and one be up. Whoever asks which one counts gets it from here, a gateway without an
 * election too. One that zebra is about to delete is none
 */
extern ifindex_t zvown_dev(ifindex_t parent, const struct ethaddr *mac);
/* The device is as interface.c has it now, or it is gone */
extern void zvown_link_told(ifindex_t ifindex);
/* A link message, behind zvown_link_told(): what it says of the protodown */
extern void zvown_hold_told(const struct zebra_dplane_ctx *ctx);
extern void zvown_addr_told(ifindex_t ifindex, const struct prefix *p, bool present,
			    uint32_t flags);
/* The answers to requests. True: it was one of the owner's */
extern bool zvown_look_answer(const struct zebra_dplane_ctx *ctx);
extern bool zvown_addr_answer(const struct zebra_dplane_ctx *ctx);
extern void zvown_link_answer(const struct zebra_dplane_ctx *ctx);
/* Of the hooks of zebra_tc.h */
extern int zvown_filter_answer(const struct zebra_tc_result *r);
extern int zvown_filter_told(const struct zebra_tc_filter_event *ev);
extern int zvown_filters_deleted(ifindex_t ifindex);

/* The device is the owner's, and p is one of the addresses that it puts there */
extern bool zvown_has(ifindex_t ifindex);
extern bool zvown_has_addr(ifindex_t ifindex, const struct prefix *p);
/* The length that the address p had last on the device with the MAC, 0: it is not known */
extern uint8_t zvown_addr_length(ifindex_t parent, const struct ethaddr *mac,
				 const struct prefix *p);
/* The device is one of the owner's: whether it is to be held, and is shown to be as wanted */
extern bool zvown_hold(ifindex_t ifindex, bool *down, bool *so);
/* What is below the parent with the MAC, the bridge's entry and the filter, is the owner's */
extern bool zvown_has_mac(ifindex_t parent, const struct ethaddr *mac);
/* The device is one that zebra made for a virtual router */
extern bool zvown_made(ifindex_t ifindex);
/* What the kernel has shown of the device with the MAC, false: the owner has none for it */
struct zvown_shown {
	ifindex_t ifindex; /* 0: there is no device */
	bool held;	   /* FRR's protodown is on */
	bool whole;	   /* it has the addresses, the entry is in and the filter is out */
	const char *elect; /* the election that has it, NULL: none */
};
extern bool zvown_shown(ifindex_t parent, const struct ethaddr *mac, struct zvown_shown *shown);
/* The same by the handle of the filter on the parent */
extern bool zvown_has_filter(ifindex_t parent, uint32_t handle);

/* ---- what the gateways ask ---- */

/* The election of the name, NULL: there is none */
extern const struct vown_elect *zvown_elect(ifindex_t parent, const char *name);
/* What vrrpd said why it is in initialize, or "" */
extern const char *zvown_elect_why(ifindex_t parent, const char *name);

/* What becomes of the frames for a virtual MAC on this node */
enum zvown_frames {
	ZVOWN_NONE,    /* the MAC is not the owner's */
	ZVOWN_CLOSED,  /* no entry is asked for, or the filter is in */
	ZVOWN_OPENING, /* the entry is asked for, or the filter is not shown to be out */
	ZVOWN_ROUTES,  /* the entry is in and the filter is out, the device is held: a backup */
	ZVOWN_SERVES,  /* and the device is open */
};
extern enum zvown_frames zvown_frames(ifindex_t parent, const struct ethaddr *mac);
/* What the kernel refuses of the MAC and its device, into buf. False: nothing */
extern bool zvown_trouble(ifindex_t parent, const struct ethaddr *mac, char *buf, size_t len);

/* ---- vrrpd ---- */

/* It runs that of the zebra before: want of what, with the ifindexes, and its addresses */
extern void zvown_runs(ifindex_t parent, uint32_t run, enum vown_role role,
		       const struct zvown_want *what);
/* It is there and has said all that it runs */
extern void zvown_session(void);
extern void zvown_session_lost(void);
extern void zvown_vrrpd_ends(void);
/* why: it is in initialize for that, else "" */
extern void zvown_role(ifindex_t parent, uint32_t run, enum vown_role role, const char *why);
extern void zvown_ended(ifindex_t parent, uint32_t run);
/* The master has sent an advertisement. One that says so no longer hangs, its device is closed */
extern void zvown_renewed(ifindex_t parent, uint32_t run);
/* It has not renewed its word in time */
extern void zvown_silent(ifindex_t parent, uint32_t run);

/* zebra ends: then() is called once each device is closed, or closed false after the wait */
extern void zvown_ends(void (*then)(bool closed));

extern void zvown_show(struct vty *vty, struct json_object *json);

/* ---- the files, zebra_vown_file.c ---- */

struct zvown_file_dev {
	ifindex_t ifindex; /* 0: of one that zebra made, or was about to, and not heard of */
	struct ethaddr mac;
	char name[IFNAMSIZ]; /* empty: not known */
	bool made;
	uint32_t reasons;     /* the bits of the protodown reason that zebra has set on it */
	struct prefix *addrs; /* darr: what zebra has put on it */
};

struct zvown_file_entry {
	struct ethaddr mac;
	ifindex_t bridge;
	vlanid_t vlan;
};

/* The drop filter of a MAC on the parent */
struct zvown_file_filter {
	struct ethaddr mac;
	uint32_t handle;
};

/* What zebra has in the kernel below one parent: a file of its own, for the next zebra */
struct zvown_file {
	ifindex_t parent;
	struct zvown_file_dev *devs;	   /* darr */
	struct zvown_file_entry *entries;  /* darr */
	struct zvown_file_filter *filters; /* darr */
};

/* a darr */
extern char *zvown_file_text(const struct zvown_file *file);
/* false: it is no whole file */
extern bool zvown_file_parse(struct zvown_file *file, const char *text);
extern void zvown_file_free(struct zvown_file *file);
/* 0 or the errno. The old file stands until the new one is whole, NULL: it goes */
extern int zvown_file_write(ifindex_t parent, const char *text);
/* Each file that there is, one that is not whole is told of and left */
extern void zvown_file_each(void (*cb)(const struct zvown_file *file));

/* net.ipv4.conf.IFNAME.KNOB, of the kernel. 0 or the errno */
extern int zvown_sysctl_get(const char *ifname, const char *knob, int *value);
extern int zvown_sysctl_set(const char *ifname, const char *knob, int value);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_VOWN_WIRE_H */
