// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The output of bgpd's configuration API (struct bgp_cfg_out) and what the
 * classic CLI prints of it (bgp_cfg_vty_result()): a new output is empty,
 * the chunks come out in the order they were added, and a chunk of any
 * length comes out whole. Each case compares all bytes the vty got. And
 * the output that hands its texts on: each text arrives when it is added,
 * whole and once, none is kept, and what a handler prints between two
 * texts lies between them.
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

/* What an output handed on, text by text. */
static struct {
	int calls;
	void *arg[4];
	size_t len[4];
	char text[4][400];
} told;

static void tell(void *arg, const char *text, size_t len)
{
	if (told.calls < 4) {
		told.arg[told.calls] = arg;
		told.len[told.calls] = len;
		strlcpy(told.text[told.calls], text, sizeof(told.text[0]));
	}
	told.calls++;
}

/* The n-th text handed on is want, with its length, for the argument arg. */
static bool told_was(int n, void *arg, const char *want)
{
	return told.calls > n && told.arg[n] == arg && told.len[n] == strlen(want) &&
	       !strcmp(told.text[n], want);
}

int main(int argc, char **argv)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct bgp_cfg_out on = BGP_CFG_OUT_TO(tell, &told);
	struct vty *vty = vty_new();
	struct bgp_cfg_out to_vty = BGP_CFG_VTY_OUT(vty);
	char *got;
	int code;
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
	/* the code of bgpd.c that two classic handlers returned as their own */
	code = bgp_cfg_vty_result(vty, BGP_CFG_FLAG_CONFLICT, NULL);
	result("no output, flag conflict", code == BGP_ERR_PEER_FLAG_CONFLICT && nothing(vty));

	bgp_cfg_out_add(&out, "freed by fini\n");
	bgp_cfg_out_fini(&out);
	result("fini empties", !out.first && !out.last);

	/* The output that hands its texts on. */
	result("handing on: nothing told before a text", told.calls == 0);
	bgp_cfg_out_add(&on, "one\n");
	result("handing on: a text arrives when it is added",
	       told.calls == 1 && told_was(0, &told, "one\n"));
	bgp_cfg_out_add(&on, "two %d\n", 2);
	bgp_cfg_out_add(&on, "%% VRF %s\n", filler);
	strlcpy(want, "% VRF ", sizeof(want));
	strlcat(want, filler, sizeof(want));
	strlcat(want, "\n", sizeof(want));
	result("handing on: each text once, in order, a long one whole",
	       told.calls == 3 && told_was(0, &told, "one\n") && told_was(1, &told, "two 2\n") &&
		       told_was(2, &told, want) && told.len[2] == 307);
	result("handing on: no text is kept", !on.first && !on.last);
	bgp_cfg_out_fini(&on);
	bgp_cfg_out_add(&on, "after fini\n");
	result("handing on: fini changes nothing",
	       told.calls == 4 && told_was(3, &told, "after fini\n") && !on.first && !on.last);

	/* The output of a classic handler prints when a text is added. */
	bgp_cfg_out_add(&to_vty, "first\n");
	got = emitted(vty);
	result("vty output: a text is printed when it is added", !strcmp(got, "first\n"));
	XFREE(MTYPE_TMP, got);
	bgp_cfg_out_add(&to_vty, "second\n");
	vty_out(vty, "the handler's own\n");
	bgp_cfg_out_add(&to_vty, "third\n");
	result("vty output: what the handler prints lies between the texts",
	       printed(vty, &to_vty, BGP_CFG_OK, CMD_SUCCESS,
		       "second\nthe handler's own\nthird\n"));
	result("vty output: the result prints no text again",
	       printed(vty, &to_vty, BGP_CFG_REFUSED, CMD_WARNING_CONFIG_FAILED, ""));

	vty_close(vty);
	return failed;
}
