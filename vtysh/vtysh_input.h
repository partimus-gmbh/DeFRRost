// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The input of a load, read once before vtysh forks: every vtysh reads the same
 * bytes, also from a pipe, and nothing is sent of a file that could not be read
 * whole.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_VTYSH_INPUT_H_
#define _FRR_VTYSH_INPUT_H_

#include <stddef.h>
#include <stdio.h>

#include "vtysh/vtysh_load.h"

#ifdef __cplusplus
extern "C" {
#endif

struct vtysh_input {
	/* of MTYPE_TMP, NULL when it was not read */
	char *data;
	size_t len;
	enum vtysh_input_answer answer;
};

/*
 * The whole input, once. CMD_SUCCESS, CMD_ERR_NO_FILE when the file does
 * not open, else CMD_WARNING_CONFIG_FAILED: a read that failed, or an
 * input that is not loaded (vtysh_load_input_ask()). Why is told on
 * standard error.
 */
extern int vtysh_input_read(const char *path, struct vtysh_input *in);

/*
 * Whether the file at path would be loaded, without a daemon. Why not is told
 * as vtysh_input_read() does.
 */
extern enum vtysh_input_answer vtysh_input_check(const char *path);

/* A stream over the input, NULL with errno. */
extern FILE *vtysh_input_open(const struct vtysh_input *in);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_VTYSH_INPUT_H_ */
