// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * bgpd as a backend of mgmtd for the BGP model (frr-bgp).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_BGP_MODEL_H
#define _FRR_BGP_MODEL_H

#include "northbound.h"

struct event_loop;

/*
 * A bgpd runs in one of two modes, chosen at start and fixed for its
 * life. Classic (the default): every BGP configuration command,
 * and nothing of BGP is configured through the model. Model (the start
 * option --model): bgpd is a backend of mgmtd for frr-bgp, no classic BGP
 * configuration command is installed, and bgpd writes no BGP
 * configuration text: the model holds it.
 */
extern bool bgp_model_mode(void);

/* Choose the model mode. Before frr_init() and before any command is installed. */
extern void bgp_model_mode_set(void);

/* In model mode: connect to mgmtd as the backend of the BGP model. */
extern void bgp_model_init(struct event_loop *master);

/* At exit: end the connection to mgmtd, before the instances go. */
extern void bgp_model_terminate(void);

extern const struct frr_yang_module_info frr_bgp_info;

#endif /* _FRR_BGP_MODEL_H */
