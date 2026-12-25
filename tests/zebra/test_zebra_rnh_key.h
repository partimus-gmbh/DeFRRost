// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-ins of test_zebra_rnh_key.c (--wrap=NAME, the list is in
 * tests/zebra/subdir.am):
 * - zserv_send_message() records each answer zebra sends to a session and
 *   sends nothing;
 * - zebra_pw_update() is counted and then runs;
 * - dplane_pw_install() and dplane_pw_uninstall() are counted and set the
 *   pseudowire's status as a dataplane that did it at once.
 */

#ifndef _FRR_TEST_ZEBRA_RNH_KEY_H
#define _FRR_TEST_ZEBRA_RNH_KEY_H

#include <zebra.h>

#include "zebra/zebra_dplane.h"

struct stream;
struct zebra_pw;
struct zserv;

extern int __wrap_zserv_send_message(struct zserv *client, struct stream *msg);
extern void __real_zebra_pw_update(struct zebra_pw *pw);
extern void __wrap_zebra_pw_update(struct zebra_pw *pw);
extern enum zebra_dplane_result __wrap_dplane_pw_install(struct zebra_pw *pw);
extern enum zebra_dplane_result __wrap_dplane_pw_uninstall(struct zebra_pw *pw);

#endif /* _FRR_TEST_ZEBRA_RNH_KEY_H */
