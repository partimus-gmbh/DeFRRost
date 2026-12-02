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

/* Room for the longest text a check or a setter returns. */
#define BGP_CFG_MSG_LEN 256

/*
 * What a check or a setter says. Anything but BGP_CFG_OK is a refusal.
 * The classic CLI handlers returned three different codes for a refusal,
 * the three values keep them apart so that the handlers still do. A caller
 * that has only "refused" treats the three alike.
 */
enum bgp_cfg_result {
	BGP_CFG_OK = 0,
	/* refused, CMD_WARNING_CONFIG_FAILED in the classic CLI */
	BGP_CFG_REFUSED,
	/* refused, CMD_WARNING in the classic CLI */
	BGP_CFG_WARNED,
	/* refused, CMD_ERR_NO_MATCH in the classic CLI */
	BGP_CFG_NO_MATCH,
};

/*
 * Write the text of a refusal, or a note of an accepted change, for the
 * caller to show: the bytes the classic CLI prints, with their newline.
 * msg may be NULL for a caller that shows nothing.
 */
extern void bgp_cfg_msg(char *msg, size_t msg_len, const char *fmt, ...) PRINTFRR(3, 4);

#endif /* _FRR_BGP_CFG_H */
