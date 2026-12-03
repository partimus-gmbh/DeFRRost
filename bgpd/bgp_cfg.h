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
 * What a check or a setter says.
 *
 * A check (a rule or a classic adapter) changes nothing, whatever it says.
 *
 * A setter that says BGP_CFG_OK or BGP_CFG_STORED_WARNED has stored what
 * it was given. The second is not a refusal: the value is in place and a
 * step behind the write failed, for example a message to another daemon.
 * A caller that takes it for a refusal believes that nothing changed, and
 * is wrong.
 *
 * The three other values are refusals. The classic CLI handlers returned
 * three different codes for a refusal, the values keep them apart so that
 * the handlers still do. A caller that has only "refused" treats the
 * three alike. A setter refuses before its first write, unless the comment
 * at its refusal says that state changed before it (one does today,
 * bgp_vpn_sid_per_vrf_export_unset()).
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
