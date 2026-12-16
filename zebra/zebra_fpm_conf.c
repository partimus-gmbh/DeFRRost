// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The FPM settings of the configuration (zebra_fpm_conf.h).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/libfrr.h"
#include "lib/yang.h"

#include "zebra/zebra_fpm_conf.h"

static void (*fpm_conf_consumer)(const struct zebra_fpm_conf *conf);

/* the value of the boolean leaf name of fpm, its default (true) when absent */
static bool fpm_conf_flag(const struct lyd_node *fpm, const char *name)
{
	if (!yang_dnode_exists(fpm, name))
		return true;
	return yang_dnode_get_bool(fpm, "%s", name);
}

void zebra_fpm_conf_read(const struct lyd_node *fpm, struct zebra_fpm_conf *conf)
{
	const struct lyd_node *server = yang_dnode_get(fpm, "server");
	struct sockaddr_in *sin;
	struct sockaddr_in6 *sin6;
	struct ipaddr address;
	uint16_t port = FPM_DEFAULT_PORT;

	memset(conf, 0, sizeof(*conf));
	conf->use_nhg = fpm_conf_flag(fpm, "use-next-hop-groups");
	conf->use_route_replace = fpm_conf_flag(fpm, "use-route-replace");
	if (!server)
		return;

	yang_dnode_get_ip(&address, server, "address");
	if (yang_dnode_exists(server, "port"))
		port = yang_dnode_get_uint16(server, "port");

	switch (address.ipa_type) {
	case IPADDR_V4:
		sin = (struct sockaddr_in *)&conf->addr;
		sin->sin_family = AF_INET;
		sin->sin_port = htons(port);
		sin->sin_addr = address.ipaddr_v4;
		conf->server = true;
		break;
	case IPADDR_V6:
		sin6 = (struct sockaddr_in6 *)&conf->addr;
		sin6->sin6_family = AF_INET6;
		sin6->sin6_port = htons(port);
		sin6->sin6_addr = address.ipaddr_v6;
		conf->server = true;
		break;
	case IPADDR_NONE:
		break;
	}
}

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
