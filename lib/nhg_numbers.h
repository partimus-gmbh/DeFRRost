// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The numbers a daemon gives to its next-hop groups, without I/O.
 *
 * zebra knows a group by its number alone, and it keeps groups longer than
 * the daemon that made them lives: a kept route of a graceful restart stands
 * on one. So a number has one meaning for as long as zebra may have something
 * of it:
 * - zebra says, once for a session, in which stretch of the daemon's range it
 *   holds no group (nhg_window());
 * - the daemon counts up in the first such window it is told, for as long as
 *   it lives (struct nhg_numbers), and begins again at the window's begin;
 * - a number that is given back rests, so that the count passes at least half
 *   of the window before the number means something else.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_NHG_NUMBERS_H
#define _FRR_NHG_NUMBERS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The numbers from first to last. No group has the number 0: 0, 0 is none. */
struct nhg_window {
	uint32_t first;
	uint32_t last;
};

/*
 * The longest stretch of range without a number of held, of several the
 * first. Cut to its first longest numbers. None if every number is held.
 *
 * held: count numbers in ascending order, those outside of range too, and one
 * may be there more than once.
 */
extern struct nhg_window nhg_window(const uint32_t *held, size_t count, struct nhg_window range,
				    uint32_t longest);

/* The numbers of a daemon, all 0 before it is told a window. */
struct nhg_numbers {
	struct nhg_window window;
	/* where the count is, from the begin of the window */
	uint32_t next;
	/* of each number of the window: is it free, drawn or at rest */
	uint8_t *state;
};

/*
 * zebra said this window. The first one counts, a later one changes nothing,
 * for what it said means the same to zebra in each session. None (0, 0) is no
 * window. true: there are numbers from now on.
 */
extern bool nhg_numbers_told(struct nhg_numbers *numbers, struct nhg_window window);

/* A number nobody has, 0 when there is none: no window yet, or all are taken. */
extern uint32_t nhg_numbers_draw(struct nhg_numbers *numbers);

/* A number is not needed any more. Nothing happens for one that is not drawn. */
extern void nhg_numbers_give_back(struct nhg_numbers *numbers, uint32_t number);

/* The daemon ends. */
extern void nhg_numbers_fini(struct nhg_numbers *numbers);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_NHG_NUMBERS_H */
