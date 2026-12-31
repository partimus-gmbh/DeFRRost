// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra's words: the runs of the elections
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef __VRRP_WORDS_H__
#define __VRRP_WORDS_H__

#include <stdbool.h>
#include <stdint.h>

#include "lib/if.h"
#include "lib/zclient.h"

struct vrrp_router;

/*
 * vrrpd has no configuration of a virtual router: zebra says what to run, on which devices
 * and with which addresses, and when it ends. A run goes on through a new session with
 * zebra, which is told of it and takes it over.
 */
extern void vrrp_words_read(const struct zapi_vrrp_word *word);
/* A session with zebra begins */
extern void vrrp_words_session(void);
/* The router's role is another one, or zebra waits for it */
extern void vrrp_words_tell(const struct vrrp_router *r, bool end);
/* It has sent an advertisement */
extern void vrrp_words_renew(const struct vrrp_router *r);
/* vrrpd is told to end: gone() is called behind the last word of each run, or after a while */
extern void vrrp_words_end(void (*gone)(void));

#endif /* __VRRP_WORDS_H__ */
