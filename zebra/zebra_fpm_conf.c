// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The FPM settings of the configuration (zebra_fpm_conf.h).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/log.h"

#include "zebra/zebra_fpm_conf.h"

static void (*fpm_conf_consumer)(const struct zebra_fpm_conf *conf);

void zebra_fpm_conf_consumer_set(void (*apply)(const struct zebra_fpm_conf *conf))
{
	fpm_conf_consumer = apply;
}

bool zebra_fpm_conf_consumed(void)
{
	return fpm_conf_consumer != NULL;
}

void zebra_fpm_conf_apply(const struct zebra_fpm_conf *conf)
{
	static bool said;

	if (fpm_conf_consumer) {
		fpm_conf_consumer(conf);
		return;
	}
	if (said || (!conf->server && conf->use_nhg && conf->use_route_replace))
		return;
	zlog_err(
		"FPM settings not applied: zebra runs without the module dplane_fpm_nl, which takes them");
	said = true;
}
