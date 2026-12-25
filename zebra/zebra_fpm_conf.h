// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The FPM settings of the configuration, as zebra hands them to the module
 * dplane_fpm_nl. The module registers itself as their consumer when it
 * loads. Without it, zebra refuses a commit that sets an FPM leaf, and
 * keeps the settings of a configuration committed before without
 * applying them (nb_runtime_check()).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_FPM_CONF_H_
#define _ZEBRA_FPM_CONF_H_

#include <stdbool.h>
#include <sys/socket.h>

#ifdef __cplusplus
extern "C" {
#endif

struct zebra_fpm_conf {
	/* a server is configured: addr holds it, else addr is zeroed */
	bool server;
	struct sockaddr_storage addr;
	bool use_nhg;
	bool use_route_replace;
};


/* The module's consumer of the settings, NULL when it unloads. */
extern void zebra_fpm_conf_consumer_set(void (*apply)(const struct zebra_fpm_conf *conf));

/* Whether a consumer of the FPM settings runs. */
extern bool zebra_fpm_conf_consumed(void);

/*
 * Hand conf to the consumer, if one runs. Without one, a conf that sets
 * something is not applied, and zebra says so once.
 */
extern void zebra_fpm_conf_apply(const struct zebra_fpm_conf *conf);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_FPM_CONF_H_ */
