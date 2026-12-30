// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The names of /policy, one object for each.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "memory.h"
#include "policy_config.h"

DEFINE_MTYPE_STATIC(LIB, POLICY_CONFIG, "Policy name");
DEFINE_MTYPE_STATIC(LIB, POLICY_CONFIG_TEXT, "Policy name text");

static struct policy_object *config_new(const char *name)
{
	struct policy_config *config = XCALLOC(MTYPE_POLICY_CONFIG, sizeof(*config));

	config->obj.name = XSTRDUP(MTYPE_POLICY_CONFIG_TEXT, name);
	return &config->obj;
}

static void config_free(struct policy_object *obj)
{
	struct policy_config *config = policy_config_of(obj);

	XFREE(MTYPE_POLICY_CONFIG_TEXT, config->obj.name);
	XFREE(MTYPE_POLICY_CONFIG, config);
}

static const struct policy_object_ops config_ops = { config_new, config_free };

static void __attribute__((_CONSTRUCTOR(1000))) policy_config_setup(void)
{
	for (enum policy_kind kind = POLICY_STATEMENT; kind <= POLICY_VRF; kind++)
		policy_object_ops_set(kind, &config_ops);
}

struct policy_config *policy_config_find(enum policy_kind kind, const char *name)
{
	return NULL;
}

struct policy_config *policy_config_define(enum policy_kind kind, const char *name)
{
	return NULL;
}

void policy_config_undefine(struct policy_config *config)
{
}

void policy_config_end(void)
{
}

void policy_config_prefixes_set(struct policy_config *config, struct policy_prefix_set *set)
{
}

void policy_config_values_set(struct policy_config *config, struct policy_value_set *values)
{
}

void policy_config_patterns_set(struct policy_config *config, struct policy_pattern_set *patterns)
{
}

bool policy_config_vrf_set(struct policy_config *config, const char *linux_name)
{
	return false;
}

void policy_config_statement_set(struct policy_config *config, struct policy_body *body,
				 struct policy_object **names)
{
}

void policy_config_settle(void)
{
}
