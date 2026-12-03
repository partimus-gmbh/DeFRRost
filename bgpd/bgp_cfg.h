// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The result type of bgpd's configuration API: the check and setter
 * functions that the configuration front ends call (bgp_*_cfg.c). None of
 * them knows a vty.
 */

#ifndef _FRR_BGP_CFG_H
#define _FRR_BGP_CFG_H

#include "compiler.h"

/*
 * What a check or a setter says, and what a caller may conclude from it.
 *
 * A check (a rule or a classic adapter) changes no configuration, whatever
 * it says. It may add a text.
 *
 * BGP_CFG_OK: the setter did what its command does in the classic CLI.
 * That can be nothing: the value was in place, or the classic CLI keeps
 * what is there.
 *
 * BGP_CFG_REFUSED, BGP_CFG_WARNED, BGP_CFG_NO_MATCH: a refusal. The setter
 * left the configuration of BGP as it was. It may have added a text. The
 * classic CLI handlers returned three different codes for a refusal, the
 * values keep them apart so that the handlers still do. A caller that has
 * only "refused" treats the three alike.
 *
 * BGP_CFG_STORED_WARNED, BGP_CFG_STORED_REFUSED: no refusal. The local
 * state that the setter documents is in place, as it may have been before
 * the call, and the setter reports that a later step failed or that a rule
 * asked after the local change refused to go on. Which step that is, what
 * is known about it and what a second call does is said at the setter.
 *
 * No value is a changed bit. None says that the call changed something.
 * Of the results of a setter, only a refusal says that the configuration
 * of BGP is as it was.
 */
enum bgp_cfg_result {
	BGP_CFG_OK = 0,
	/* refused, CMD_WARNING_CONFIG_FAILED in the classic CLI */
	BGP_CFG_REFUSED,
	/* refused, CMD_WARNING in the classic CLI */
	BGP_CFG_WARNED,
	/* refused, CMD_ERR_NO_MATCH in the classic CLI */
	BGP_CFG_NO_MATCH,
	/* stored, then a later step failed, CMD_WARNING in the classic CLI */
	BGP_CFG_STORED_WARNED,
	/* stored, then refused, CMD_WARNING_CONFIG_FAILED in the classic CLI */
	BGP_CFG_STORED_REFUSED,
};

/*
 * What a check or a setter has to tell: the text of a refusal, or the
 * notes of an accepted change, as the bytes the classic CLI prints, with
 * their newlines. An ordered list of text chunks that grows, so that
 * neither the number of texts nor the length of one has a bound.
 *
 * The caller owns it: it declares the output with BGP_CFG_OUT_INIT and
 * ends it with bgp_cfg_out_fini() after showing the chunks in order. A
 * check or a setter only appends. An output that got no chunk says
 * nothing, there is no text left from an earlier call in it.
 */
struct bgp_cfg_out_chunk {
	struct bgp_cfg_out_chunk *next;
	size_t len;
	/* len bytes and a terminating NUL */
	char text[];
};

struct bgp_cfg_out {
	struct bgp_cfg_out_chunk *first;
	struct bgp_cfg_out_chunk *last;
};

/* The empty output, for the declaration of every output. Holds no memory. */
#define BGP_CFG_OUT_INIT { .first = NULL, .last = NULL }

/* Free the chunks of out. out is empty afterwards and can be used again. */
extern void bgp_cfg_out_fini(struct bgp_cfg_out *out);
/* Append one chunk of any length behind the chunks out has. */
extern void bgp_cfg_out_add(struct bgp_cfg_out *out, const char *fmt, ...) PRINTFRR(2, 3);

#endif /* _FRR_BGP_CFG_H */
