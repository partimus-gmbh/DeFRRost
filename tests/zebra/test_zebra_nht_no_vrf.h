// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-in of test_zebra_nht_no_vrf.c (--wrap=NAME, the list is in
 * tests/zebra/subdir.am): zserv_send_message() records the command, the
 * VRF id and the error of each message zebra sends to the client, and
 * sends nothing.
 */

#ifndef _FRR_TEST_ZEBRA_NHT_NO_VRF_H
#define _FRR_TEST_ZEBRA_NHT_NO_VRF_H

#include <zebra.h>

struct stream;
struct zserv;

extern int __wrap_zserv_send_message(struct zserv *client, struct stream *msg);

#endif /* _FRR_TEST_ZEBRA_NHT_NO_VRF_H */
