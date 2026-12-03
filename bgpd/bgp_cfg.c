// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "memory.h"
#include "printfrr.h"

#include "bgpd/bgp_cfg.h"
#include "bgpd/bgp_memory.h"

DEFINE_MTYPE_STATIC(BGPD, BGP_CFG_OUT, "BGP configuration API output");

void bgp_cfg_out_fini(struct bgp_cfg_out *out)
{
	struct bgp_cfg_out_chunk *chunk;

	while ((chunk = out->first)) {
		out->first = chunk->next;
		XFREE(MTYPE_BGP_CFG_OUT, chunk);
	}
	out->last = NULL;
}

void bgp_cfg_out_add(struct bgp_cfg_out *out, const char *fmt, ...)
{
	struct bgp_cfg_out_chunk *chunk;
	va_list ap;
	ssize_t len;

	/* The length first: a chunk is as long as its text. */
	va_start(ap, fmt);
	len = vsnprintfrr(NULL, 0, fmt, ap);
	va_end(ap);
	assert(len >= 0);

	chunk = XCALLOC(MTYPE_BGP_CFG_OUT, sizeof(*chunk) + len + 1);
	chunk->len = len;
	va_start(ap, fmt);
	vsnprintfrr(chunk->text, len + 1, fmt, ap);
	va_end(ap);

	if (out->tell) {
		out->tell(out->arg, chunk->text, chunk->len);
		XFREE(MTYPE_BGP_CFG_OUT, chunk);
		return;
	}

	if (out->last)
		out->last->next = chunk;
	else
		out->first = chunk;
	out->last = chunk;
}
