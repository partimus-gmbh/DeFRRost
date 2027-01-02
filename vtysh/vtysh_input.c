// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The input of a load (vtysh/vtysh_input.h).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "memory.h"
#include "vtysh/vtysh_input.h"

int vtysh_input_read(const char *path, struct vtysh_input *in)
{
	size_t cap = 4096, n;
	char why[BUFSIZ];
	FILE *fp;

	in->len = 0;
	in->answer = VTYSH_INPUT_NOT_READ;
	fp = fopen(path, "r");
	if (fp == NULL) {
		fprintf(stderr, "%% Can't open configuration file %s due to '%s'.\n", path,
			safe_strerror(errno));
		return CMD_ERR_NO_FILE;
	}
	in->data = XMALLOC(MTYPE_TMP, cap);
	while ((n = fread(in->data + in->len, 1, cap - in->len, fp)) > 0) {
		in->len += n;
		if (in->len == cap) {
			cap *= 2;
			in->data = XREALLOC(MTYPE_TMP, in->data, cap);
		}
	}
	if (ferror(fp)) {
		fprintf(stderr, "%% Could not read the configuration file %s: %s\n", path,
			safe_strerror(errno));
		fclose(fp);
		XFREE(MTYPE_TMP, in->data);
		return CMD_WARNING_CONFIG_FAILED;
	}
	fclose(fp);
	in->answer = vtysh_load_input_ask(path, in->data, in->len, why, sizeof(why));
	if (in->answer != VTYSH_INPUT_TAKEN) {
		fprintf(stderr, "%% %s\n", why);
		XFREE(MTYPE_TMP, in->data);
		return CMD_WARNING_CONFIG_FAILED;
	}
	return CMD_SUCCESS;
}

enum vtysh_input_answer vtysh_input_check(const char *path)
{
	struct vtysh_input in = {};

	vtysh_input_read(path, &in);
	XFREE(MTYPE_TMP, in.data);
	return in.answer;
}

/* A stream over the input; an empty one has no bytes to give fmemopen(). */
FILE *vtysh_input_open(const struct vtysh_input *in)
{
	if (!in->len)
		return fopen("/dev/null", "r");
	return fmemopen(in->data, in->len, "r");
}
