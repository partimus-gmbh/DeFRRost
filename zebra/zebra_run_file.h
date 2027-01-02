// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Files in the run directory by which zebra tells the stop script something
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */
#ifndef _ZEBRA_RUN_FILE_H
#define _ZEBRA_RUN_FILE_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * When this process began, in ticks since the boot, 0: the kernel does not say. A file names
 * its zebra by the number of the process and by this, as a number is given out again.
 */
extern uint64_t zebra_process_began(void);
/* buf has MAXPATHLEN */
extern const char *zebra_run_file_path(char *buf, const char *name);
/* 0 or the errno. The old file stands until the new one is whole */
extern int zebra_run_file_write(const char *path, const char *text);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_RUN_FILE_H */
