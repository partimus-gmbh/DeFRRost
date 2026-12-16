// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The FPM settings of the configuration (zebra_fpm_conf.h).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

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
	if (fpm_conf_consumer)
		fpm_conf_consumer(conf);
}
