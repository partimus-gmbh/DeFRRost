// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The stand-in of test_zebra_evpn_member.c (--wrap=NAME, see
 * tests/zebra/subdir.am): zserv_send_message() applies the IP prefix
 * messages zebra sends to what bgpd holds, and sends nothing.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_TEST_ZEBRA_EVPN_MEMBER_H
#define _FRR_TEST_ZEBRA_EVPN_MEMBER_H

#include <zebra.h>

struct stream;
struct zserv;

extern int __wrap_zserv_send_message(struct zserv *client, struct stream *msg);

#endif /* _FRR_TEST_ZEBRA_EVPN_MEMBER_H */
