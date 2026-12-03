// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The output of bgpd's configuration API (struct bgp_cfg_out) and what the
 * classic CLI prints of it (bgp_cfg_vty_result()): a new output is empty,
 * the chunks come out in the order they were added, and a chunk of any
 * length comes out whole. Each case compares all bytes the vty got.
 */

#include <zebra.h>

#include "buffer.h"
#include "command.h"
#include "memory.h"
#include "privs.h"
#include "vty.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_cfg.h"
#include "bgpd/bgp_vty.h"

/* Satisfy link requirements from including bgpd.h */
struct zebra_privs_t bgpd_privs = {};

static int failed;

static void result(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* All bytes the vty got since the last call. */
static char *emitted(struct vty *vty)
{
	char *bytes = buffer_getstr(vty->obuf);

	buffer_reset(vty->obuf);
	return bytes;
}

/* The vty got no byte since the last call. */
static bool nothing(struct vty *vty)
{
	char *got = emitted(vty);
	bool ok = !got || !got[0];

	XFREE(MTYPE_TMP, got);
	return ok;
}

/* The vty got exactly want, the command result is cmd, and out is ended. */
static bool printed(struct vty *vty, struct bgp_cfg_out *out, enum bgp_cfg_result ret, int cmd,
		    const char *want)
{
	int got_cmd = bgp_cfg_vty_result(vty, ret, out);
	char *got = emitted(vty);
	bool ok = got_cmd == cmd && strlen(got) == strlen(want) && !strcmp(got, want) &&
		  !out->first && !out->last;

	if (!ok)
		printf("result %d, %zu bytes '%s' where result %d, %zu bytes '%s' were due\n",
		       got_cmd, strlen(got), got, cmd, strlen(want), want);
	XFREE(MTYPE_TMP, got);
	return ok;
}

int main(int argc, char **argv)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct vty *vty = vty_new();
	char filler[301];
	char want[400];
	size_t i;

	/*
	 * The vty keeps the bytes as they are given, in its output buffer,
	 * and never tries to write them to a peer.
	 */
	vty->type = VTY_FILE;
	vty->vty_buf_threshold = SIZE_MAX;

	result("empty after init", !out.first && !out.last);
	result("empty prints nothing", printed(vty, &out, BGP_CFG_OK, CMD_SUCCESS, ""));

	bgp_cfg_out_add(&out, "one\n");
	bgp_cfg_out_add(&out, "two %d\n", 2);
	bgp_cfg_out_add(&out, "three");
	result("three chunks in a list",
	       out.first && out.first->next && out.first->next->next == out.last &&
		       !out.last->next && out.first->len == 4 && !strcmp(out.last->text, "three"));
	result("order kept", printed(vty, &out, BGP_CFG_REFUSED, CMD_WARNING_CONFIG_FAILED,
				     "one\ntwo 2\nthree"));

	/* One formatted chunk of 307 bytes, then a second chunk. */
	for (i = 0; i < sizeof(filler) - 1; i++)
		filler[i] = 'a' + i % 26;
	filler[sizeof(filler) - 1] = '\0';
	strlcpy(want, "% VRF ", sizeof(want));
	strlcat(want, filler, sizeof(want));
	strlcat(want, "\n% Failed\n", sizeof(want));
	bgp_cfg_out_add(&out, "%% VRF %s\n", filler);
	bgp_cfg_out_add(&out, "%% Failed\n");
	result("long chunk has its length", out.first->len == 307 && out.first->len > 255);
	result("long chunk whole, next chunk behind it",
	       printed(vty, &out, BGP_CFG_WARNED, CMD_WARNING, want));

	result("ended output is empty again",
	       printed(vty, &out, BGP_CFG_NO_MATCH, CMD_ERR_NO_MATCH, ""));

	result("stored, then warned", printed(vty, &out, BGP_CFG_STORED_WARNED, CMD_WARNING, ""));

	bgp_cfg_out_add(&out, "Remove it first\n");
	result("stored, then refused", printed(vty, &out, BGP_CFG_STORED_REFUSED,
					       CMD_WARNING_CONFIG_FAILED, "Remove it first\n"));

	/* A handler on whose path nothing can add a text has no output: nothing is printed. */
	result("no output, accepted",
	       bgp_cfg_vty_result(vty, BGP_CFG_OK, NULL) == CMD_SUCCESS && nothing(vty));
	result("no output, refused",
	       bgp_cfg_vty_result(vty, BGP_CFG_REFUSED, NULL) == CMD_WARNING_CONFIG_FAILED &&
		       nothing(vty));
	result("no output, warned",
	       bgp_cfg_vty_result(vty, BGP_CFG_WARNED, NULL) == CMD_WARNING && nothing(vty));
	result("no output, no match",
	       bgp_cfg_vty_result(vty, BGP_CFG_NO_MATCH, NULL) == CMD_ERR_NO_MATCH && nothing(vty));
	result("no output, stored then warned",
	       bgp_cfg_vty_result(vty, BGP_CFG_STORED_WARNED, NULL) == CMD_WARNING && nothing(vty));
	result("no output, stored then refused",
	       bgp_cfg_vty_result(vty, BGP_CFG_STORED_REFUSED, NULL) == CMD_WARNING_CONFIG_FAILED &&
		       nothing(vty));

	bgp_cfg_out_add(&out, "freed by fini\n");
	bgp_cfg_out_fini(&out);
	result("fini empties", !out.first && !out.last);

	vty_close(vty);
	return failed;
}
