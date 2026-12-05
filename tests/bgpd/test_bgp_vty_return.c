// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What the classic CLI answers for a result code of bgpd's configuration
 * functions (bgp_vty_return()): the text and the command result for every
 * number from CODE_FIRST to CODE_LAST, the codes, the gaps between them
 * and the numbers beyond them. The texts are typed here from the function
 * as classic bgpd prints it. And the text alone, as the function
 * without a vty gives it (bgp_cfg_error_text()).
 */

#include <zebra.h>

#include "buffer.h"
#include "command.h"
#include "memory.h"
#include "printfrr.h"
#include "privs.h"
#include "vty.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_cfg.h"
#include "bgpd/bgp_vty.h"

/* Satisfy link requirements from including bgpd.h */
struct zebra_privs_t bgpd_privs = {};

#define CODE_FIRST (-40)
#define CODE_LAST  4

/* The codes that have a text. Every other number has none and succeeds. */
static const struct {
	int code;
	const char *text;
} texts[] = {
	{ -1, "Invalid value" },
	{ -2, "Invalid flag" },
	{ -3, "Confederation AS specified is the same AS as our AS." },
	{ -5, "Specify remote-as or peer-group remote AS first" },
	{ -6, "Cannot change the peer-group. Deconfigure first" },
	{ -7, "Peer is not a member of this peer-group" },
	{ -9, "BGP is already running." },
	{ -10, "Can't set override-capability and strict-capability-match at the same time" },
	{ -11, "Peer-group has been shutdown. Activate the peer-group first" },
	{ -12, "Prefix/distribute list can not co-exist" },
	{ -13, "Invalid command. Not an internal neighbor" },
	{ -14, "remove-private-AS cannot be configured for IBGP peers" },
	{ -15, "AFI/SAFI specified is not currently configured." },
	{ -16, "No configuration already specified for soft reconfiguration." },
	{ -17, "Instance specified does not match the current instance." },
	{ -19, "Cannot have local-as same as BGP AS number" },
	{ -20, "Error while applying TCP-Sig to session(s)" },
	{ -21, "ebgp-multihop and ttl-security cannot be configured together" },
	{ -22, "ttl-security only allowed for EBGP peers" },
	{ -23, "Interface specified is not being used for interface based peer." },
	{ -25, "as-override cannot be configured for IBGP peers" },
	{ -26, "Invalid limit for number of dynamic neighbors" },
	{ -27, "Dynamic neighbor listen range already exists" },
	{ -28, "Range specified cannot be deleted because it is not part of current config." },
	{ -29, "Operation not allowed on a dynamic neighbor" },
	{ -30, "Operation not allowed on a directly connected neighbor" },
	{ -31, "Cannot activate peer for both 'ipv4 unicast' and 'ipv4 labeled-unicast'" },
	{ -32, "The Graceful Restart command used is not valid at this moment." },
	{ -33, "The Graceful Restart Operation failed due to an err." },
	{ -35, "Invalid role name" },
	{ -36, "External roles can be set only on eBGP session" },
	{ -37,
	  "The address is a neighbor of another BGP instance of the default VRF: the base instance and its views share the listening socket, an address there is a neighbor of one of them" },
};

static int failed;

/* The answer that is due for code: "" and success without a text. */
static const char *due(int code, char *answer, size_t size)
{
	size_t i;

	answer[0] = '\0';
	for (i = 0; i < array_size(texts); i++)
		if (texts[i].code == code)
			snprintfrr(answer, size, "%% %s\n", texts[i].text);
	return answer;
}

/* text on one line: a line feed shows as a backslash and an n. */
static const char *shown(const char *text, char *line, size_t size)
{
	size_t n = 0;

	for (; *text && n + 3 < size; text++) {
		if (*text == '\n') {
			line[n++] = '\\';
			line[n++] = 'n';
		} else {
			line[n++] = *text;
		}
	}
	line[n] = '\0';
	return line;
}

/* A case's line, and what was found under it when the case failed. */
static void found(bool ok, int result, const char *got, const char *want)
{
	char got_line[400], want_line[400];

	if (!ok)
		printf("  result %d and '%s' where '%s' was due\n", result,
		       shown(got, got_line, sizeof(got_line)),
		       shown(want, want_line, sizeof(want_line)));
}

static void result(const char *what, int code, bool ok)
{
	printf("%s %d: %s\n", what, code, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

int main(int argc, char **argv)
{
	struct vty *vty = vty_new();
	char want[400];
	char *got;
	int code, cmd;
	bool ok;

	/* the vty keeps the bytes as they are given and writes them nowhere */
	vty->type = VTY_FILE;
	vty->vty_buf_threshold = SIZE_MAX;

	for (code = CODE_FIRST; code <= CODE_LAST; code++) {
		due(code, want, sizeof(want));
		cmd = bgp_vty_return(vty, code);
		got = buffer_getstr(vty->obuf);
		buffer_reset(vty->obuf);
		ok = !strcmp(got, want) &&
		     cmd == (want[0] ? CMD_WARNING_CONFIG_FAILED : CMD_SUCCESS);
		result("code", code, ok);
		found(ok, cmd, got, want);
		XFREE(MTYPE_TMP, got);
	}

	/* the text alone, without a vty: what the CLI prints between "% " and the newline */
	for (code = CODE_FIRST; code <= CODE_LAST; code++) {
		const char *text = bgp_cfg_error_text(code);
		char line[400];

		due(code, want, sizeof(want));
		snprintfrr(line, sizeof(line), text ? "%% %s\n" : "%s", text ? text : "");
		ok = !strcmp(line, want) && !!text == !!want[0];
		result("without a vty, code", code, ok);
		found(ok, text != NULL, line, want);
	}

	vty_close(vty);
	return failed;
}
