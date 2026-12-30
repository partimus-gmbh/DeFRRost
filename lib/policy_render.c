// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * From the tree of /policy to the contents of its names.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "policy_render.h"

void policy_render_commit(const struct policy_daemon *daemon, const struct nb_config_cbs *changes,
			  const struct lyd_node *tree)
{
}

const struct policy_render_row *policy_render_row_of(const struct policy_render_row *rows,
						     bool from, const char *path)
{
	return NULL;
}

void *policy_render_value(struct policy_render *render, size_t size)
{
	return NULL;
}

struct policy_config *policy_render_name(struct policy_render *render, enum policy_kind kind,
					 const char *name)
{
	return NULL;
}

void policy_render_held(struct policy_render *render, struct policy_object *obj)
{
}

void policy_render_cannot(struct policy_render *render, const struct lyd_node *node,
			  const char *why)
{
}

bool policy_make_none(struct policy_render *render, const struct lyd_node *node, void **value)
{
	return false;
}

bool policy_make_uint32(struct policy_render *render, const struct lyd_node *node, void **value)
{
	return false;
}

bool policy_make_metric_type(struct policy_render *render, const struct lyd_node *node,
			     void **value)
{
	return false;
}

bool policy_make_protocol(struct policy_render *render, const struct lyd_node *node, void **value)
{
	return false;
}

bool policy_make_text(struct policy_render *render, const struct lyd_node *node, void **value)
{
	return false;
}

bool policy_make_address(struct policy_render *render, const struct lyd_node *node, void **value)
{
	return false;
}

bool policy_make_prefix_list(struct policy_render *render, const struct lyd_node *node,
			     void **value)
{
	return false;
}

bool policy_make_mac_list(struct policy_render *render, const struct lyd_node *node, void **value)
{
	return false;
}

bool policy_make_community_alias(struct policy_render *render, const struct lyd_node *node,
				 void **value)
{
	return false;
}

bool policy_make_large_community_alias(struct policy_render *render, const struct lyd_node *node,
				       void **value)
{
	return false;
}

bool policy_make_vrf(struct policy_render *render, const struct lyd_node *node, void **value)
{
	return false;
}

struct policy_value_set *policy_render_communities(const struct lyd_node *node,
						   enum policy_kind kind)
{
	return NULL;
}

const char *policy_render_leaf(const struct lyd_node *node, const char *name)
{
	return NULL;
}

const struct lyd_node *policy_render_child(const struct lyd_node *node, const char *name)
{
	return NULL;
}
