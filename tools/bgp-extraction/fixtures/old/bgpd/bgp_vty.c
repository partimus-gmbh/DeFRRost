// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 *
 * Fixture of tools/bgp-extraction/test_gate.py, never compiled.
 */
#include <zebra.h>
#include "command.h"
#include "vty.h"
#include "zlog.h"
#include "bgpd/bgp_cfg.h"
#include "bgpd/fx.h"

static void fx_note(struct bgp *bgp)
{
	fx_record(bgp, 0);
}

/* Print the chunks of out in their order and end out. */
static void bgp_cfg_vty_out(struct vty *vty, struct bgp_cfg_out *out)
{
	const struct bgp_cfg_out_chunk *chunk;

	for (chunk = out->first; chunk; chunk = chunk->next)
		vty_out(vty, "%s", chunk->text);
	bgp_cfg_out_fini(out);
}

/*
 * What a check or a setter of the configuration API said, for the vty: its
 * text and the command result the classic CLI gave for it. The last call
 * of a handler: it ends out, the handler's output.
 */
int bgp_cfg_vty_result(struct vty *vty, enum bgp_cfg_result ret, struct bgp_cfg_out *out)
{
	bgp_cfg_vty_out(vty, out);

	switch (ret) {
	case BGP_CFG_OK:
		return CMD_SUCCESS;
	case BGP_CFG_REFUSED:
		return CMD_WARNING_CONFIG_FAILED;
	case BGP_CFG_WARNED:
		return CMD_WARNING;
	case BGP_CFG_NO_MATCH:
		return CMD_ERR_NO_MATCH;
	}

	assert(!"Reached end of function where we did not expect to");
	return CMD_WARNING_CONFIG_FAILED;
}

DEFPY(fx_metric,
      fx_metric_cmd,
      "[no] fx ipv6 metric",
      NO_STR
      "Fixture\n"
      "IPv6\n"
      "Metric\n")
{
	VTY_DECLVAR_CONTEXT(bgp, bgp);
	uint32_t metric = 20;

	if (no) {
		if (bgp->metric[AFI_IP6] == 0)
			return CMD_WARNING;
		bgp->metric[AFI_IP6] = 0;
		fx_refresh(bgp, AFI_IP6);
	} else {
		if (bgp->frozen)
			return CMD_WARNING_CONFIG_FAILED;
		bgp->metric[AFI_IP6] = metric + 5;
		fx_refresh(bgp, AFI_IP6);
	}

	return CMD_SUCCESS;
}

ALIAS(fx_metric,
      fx_metric_alias_cmd,
      "[no] fx ipv6 cost",
      NO_STR
      "Fixture\n"
      "IPv6\n"
      "Metric\n")

DEFUN(fx_alias,
      fx_alias_cmd,
      "fx alias",
      "Fixture\n"
      "Alias\n")
{
	VTY_DECLVAR_CONTEXT(bgp, bgp);
	uint32_t value = 1;
	uint32_t *p = &value;

	*p = 7;
	fx_record(bgp, value);
	return CMD_SUCCESS;
}

void fx_vty_init(void)
{
	install_element(BGP_NODE, &fx_metric_cmd);
	install_element(BGP_NODE, &fx_metric_alias_cmd);
	install_element(BGP_NODE, &fx_alias_cmd);
}
