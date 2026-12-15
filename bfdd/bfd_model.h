// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The BFD model of the fork (frr-bfd): the profiles and the S-BFD reflector
 * under /frr-bfd:bfd, the sessions of each l3vpn under its frr-bfd:bfd.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_BFD_MODEL_H_
#define _FRR_BFD_MODEL_H_

#ifdef __cplusplus
extern "C" {
#endif

#define BFD_MODEL_TOP	   "/frr-bfd:bfd"
#define BFD_MODEL_L3VPN	   "/frr-services:services/l3vpn"
#define BFD_MODEL_SESSIONS BFD_MODEL_L3VPN "/frr-bfd:bfd"

/* frr-bfd in mgmtd: the module without callbacks, with the rules below. */
extern const struct frr_yang_module_info frr_bfd_cli_info;

#ifdef __cplusplus
}
#endif

#endif /* _FRR_BFD_MODEL_H_ */
