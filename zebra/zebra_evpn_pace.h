// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * When a reader of the kernel's tables may ask again, without I/O.
 *
 * A reader asks the dataplane thread one question at a time. Behind each
 * answer it waits for a multiple of the time the reads took, so that its
 * reads leave most of that thread to other work, and an answer it could not
 * use makes it wait longer each time in a row.
 *
 * Times are microseconds of the monotonic clock.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_PACE_H
#define _ZEBRA_EVPN_PACE_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* the pause behind an answer, as a multiple of its read time */
#define ZEVPN_PACE_FACTOR 4
/* a read time counts up to here: a longer one means the thread was held up */
#define ZEVPN_PACE_READ_MAX 250000
/* the hold of the first answer in a row that could not be used */
#define ZEVPN_PACE_HOLD_FIRST 200000

/*
 * The earliest time of the next question. began and ended enclose the read
 * time alone, not the time the question waited in a queue. gap is the least
 * pause.
 */
extern int64_t zevpn_pace_next(int64_t began, int64_t ended, int64_t gap);

/* The hold behind one of last, 0 for none: doubled each time, up to limit */
extern int64_t zevpn_pace_hold(int64_t last, int64_t limit);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_PACE_H */
