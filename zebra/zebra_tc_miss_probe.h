// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra's word on whether the kernel tells tc of a frame that the bridge floods
 * because it does not know its address: it has a child process test that with
 * frames (zebra_tc_miss_child.h), and reads the kernel's configuration where no
 * test could run.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_TC_MISS_PROBE_H
#define _ZEBRA_TC_MISS_PROBE_H

#include "zebra/zebra_tc_miss.h"

#ifdef __cplusplus
extern "C" {
#endif

struct json_object;
struct vty;
struct zebra_tc_miss_plan;

/* answered: called from a handler of its own when the state is another one. */
extern void zebra_tc_miss_probe_init(void (*answered)(void));
/* At zebra's end. A child that is there is killed, and nobody waits for it. */
extern void zebra_tc_miss_probe_stop(void);

/* An all-active segment that was not there before, with its ESI for the log. */
extern void zebra_tc_miss_probe_segment(const char *esi);

/*
 * A pass over the ports has ended. count: what zebra_tc_miss_probe_count() said
 * when it began. left: a port shows a filter that the state does not want. whole:
 * every port that can have one was read.
 */
extern void zebra_tc_miss_probe_pass(unsigned int count, bool left, bool whole);
/* Another number behind each answer. */
extern unsigned int zebra_tc_miss_probe_count(void);

extern const struct zebra_tc_miss *zebra_tc_miss_probe_state(void);

/* "unknownUnicastFilter" into json, or a line behind indent. */
extern void zebra_tc_miss_probe_show(struct vty *vty, struct json_object *json, const char *indent);

/* What a child needs, for the unit program that runs one. false: it has no room. */
extern bool zebra_tc_miss_plan_make(struct zebra_tc_miss_plan *plan);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_TC_MISS_PROBE_H */
