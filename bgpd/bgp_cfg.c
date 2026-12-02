// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "printfrr.h"

#include "bgpd/bgp_cfg.h"

void bgp_cfg_msg(char *msg, size_t msg_len, const char *fmt, ...)
{
	va_list ap;

	if (!msg || !msg_len)
		return;

	va_start(ap, fmt);
	vsnprintfrr(msg, msg_len, fmt, ap);
	va_end(ap);
}
