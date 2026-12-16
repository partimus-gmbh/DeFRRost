// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * frr-key-chain, the key chains of the MD-CLI.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "keychain.h"
#include "northbound.h"

/* the algorithms beyond HMAC-SHA-256 need OpenSSL */
static const char *const key_chain_features[] = {
#ifdef CRYPTO_OPENSSL
	"openssl-algorithms",
#endif
	NULL,
};

const struct frr_yang_module_info frr_key_chain_nb_info = {
	.name = "frr-key-chain",
	.ignore_cfg_cbs = true,
	.features = (const char **)key_chain_features,
	.nodes = { { .xpath = NULL } },
};
