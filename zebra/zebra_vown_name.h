// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The name by which zebra knows a device that it has made for a virtual router
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_VOWN_NAME_H
#define _ZEBRA_VOWN_NAME_H

#include <net/if.h>
#include <stdbool.h>
#include <stdint.h>

#include "lib/prefix.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * zebra makes a device for a MAC on a parent, and deletes it when nobody wants it. A device
 * that somebody else has made is never deleted, whatever its name and its MAC are.
 *
 * zebra picks the whole name, and a name is picked once in the life of a zebra. The caller
 * has a line with it in its file before the request goes. The kernel makes the device with
 * that name, or it says that another one has it. A device is zebra's by that answer and by
 * nothing less: one with the name can have come from somebody else just before. From that
 * answer on the name and the parent say which one it is, whatever MAC it has by then: one with
 * another MAC than the one that was asked for is still zebra's, and it is deleted. The request
 * ends with that and not before: until then one with the MAC can come.
 *
 * To the next zebra the line says whose the device is. Of one that was heard of it has the
 * ifindex, and the device has this ifindex, this name and this parent. Of one that was asked
 * for it can not have the ifindex: the device has this name, this parent and this MAC. A
 * device that no line is about is somebody else's, also where the file is lost.
 *
 * Nothing here does I/O.
 */

/* A device as the kernel tells of it, or as a line of the file has it */
struct vname_dev {
	uint32_t ifindex; /* of a line: 0, the device was asked for and not heard of */
	uint32_t parent;
	struct ethaddr mac;
	char name[IFNAMSIZ];
};

enum vname_state {
	VNAME_IDLE, /* nothing is out */
	VNAME_OUT,  /* the kernel is asked, and has not answered */
	VNAME_DONE, /* it has made the device, and has not told of it */
};

/* The device that zebra asks for */
struct vname {
	enum vname_state state;
	/* the ifindex: 0, or of the one that can be it. Of VNAME_DONE that has another MAC */
	struct vname_dev dev;
	bool gone;	      /* there was one that can have been it, and it is no longer */
};

enum vname_whose {
	VNAME_OTHERS, /* somebody else's */
	VNAME_WAITS,  /* the answer says whose it is */
	VNAME_ZEBRAS,
};

/* The number in a name that zebra can have picked, else 0 */
extern uint32_t vname_number(const char *name);

/*
 * The next name, which nobody has. last: the number of the one that was picked last, or the
 * highest one of the files. False: there is none
 */
extern bool vname_pick(uint32_t *last, bool (*taken)(const char *name), char *name, size_t len);

/* The request goes, its line is in the file */
extern void vname_ask(struct vname *n, uint32_t parent, const struct ethaddr *mac,
		      const char *name);

/*
 * The kernel tells of a device that is not known to be zebra's: it is as in is. VNAME_ZEBRAS
 * and still VNAME_DONE: it has another MAC. It is deleted by its name, but no line of the file
 * says that it is zebra's: a next zebra can not ask the kernel's answer any more
 */
extern enum vname_whose vname_told(struct vname *n, const struct vname_dev *is);

/* A device is gone, or it is on another parent by now */
extern void vname_gone(struct vname *n, uint32_t ifindex);

/*
 * The kernel answers. ifindex: of the device that waited for that, or 0. It is zebra's if
 * the return value says so. again: the device was made, and it is no longer. In VNAME_DONE
 * the caller asks vname_told() once more about those that it knows
 */
extern enum vname_whose vname_answer(struct vname *n, bool ok, uint32_t *ifindex, bool *again);

/*
 * The kernel has deleted what had the name, or there was nothing. True: that ends the request,
 * and the device that it made is no longer there
 */
extern bool vname_deleted(struct vname *n, const char *name);

/* Zebra's device has the name that zebra gave it */
extern bool vname_stays(const struct vname_dev *made, const struct vname_dev *is);

/* The line of the zebra before is about the device */
extern bool vname_found(const struct vname_dev *line, const struct vname_dev *is);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_VOWN_NAME_H */
