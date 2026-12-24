// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Stand-ins that decide nothing, for test_evpn_l3_bind.c until zebra has the
 * functions.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include "tests/zebra/test_evpn_l3_bind.h"

const char *zevpn_l3_word_name(enum zevpn_l3_word word)
{
	return NULL;
}

struct zevpn_l3_place zevpn_l3_decide(const struct zevpn_l3_facts *f)
{
	return (struct zevpn_l3_place){ .word = ZEVPN_L3_NO_VRF };
}

enum zevpn_l3_tell zevpn_l3_tell(const struct zevpn_l3_told *told, uint32_t session,
				 const struct zevpn_l3_content *now, bool up, bool requested)
{
	return ZEVPN_L3_TELL_NOTHING;
}

struct zevpn_l3_moves zevpn_l3_moves(const struct zevpn_l3_stand *held,
				     const struct zevpn_l3_stand *now)
{
	return (struct zevpn_l3_moves){};
}
