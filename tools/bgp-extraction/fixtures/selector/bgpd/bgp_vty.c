// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 *
 * Handlers for the selector's tests: the ones named fx_ok_ are of the
 * class, every other one has the reason its name says.
 */
#include <zebra.h>

#include "bgpd/bgpd.h"
#include "bgpd/bgp_zebra.h"
#include "bgpd/bgp_cfg.h"
#include "bgpd/fx_vty_only.h"

#define FX_FILE_VALUE 7

static void fx_helper(struct bgp *bgp)
{
	bgp->timer = 1;
}

int bgp_cfg_vty_result(struct vty *vty, enum bgp_cfg_result ret, struct bgp_cfg_out *out)
{
	switch (ret) {
	case BGP_CFG_OK:
		return CMD_SUCCESS;
	case BGP_CFG_REFUSED:
		return CMD_WARNING_CONFIG_FAILED;
	case BGP_CFG_WARNED:
		return CMD_WARNING;
	}
	return CMD_WARNING_CONFIG_FAILED;
}

DEFUN (fx_ok_flag,
       fx_ok_flag_cmd,
       "fx flag",
       "Fixture\n")
{
	VTY_DECLVAR_CONTEXT(bgp, bgp);
	SET_FLAG(bgp->flags, FX_FLAG_A);
	return CMD_SUCCESS;
}

ALIAS (fx_ok_flag,
       fx_ok_flag_alias_cmd,
       "fx flag-alias",
       "Fixture\n")

DEFUN (fx_ok_field,
       fx_ok_field_cmd,
       "no fx timer [(1-10)]",
       "Fixture\n")
{
	VTY_DECLVAR_CONTEXT(bgp, bgp);
	bgp->timer = FX_DEFAULT_TIMER;
	return CMD_SUCCESS;
}

DEFUN (fx_ok_flag_call,
       fx_ok_flag_call_cmd,
       "fx flag-call",
       "Fixture\n")
{
	VTY_DECLVAR_CONTEXT(bgp, bgp);
	UNSET_FLAG(bgp->flags, FX_FLAG_A);
	fx_recalc(bgp);
	return CMD_SUCCESS;
}

DEFUN (fx_ok_late_warning,
       fx_ok_late_warning_cmd,
       "no fx stale-time [(1-3600)]",
       "Fixture\n")
{
	VTY_DECLVAR_CONTEXT(bgp, bgp);

	bgp->timer = FX_DEFAULT_TIMER;
	/* Send the update */
	if (fx_zebra_update(bgp))
		return CMD_WARNING;

	return CMD_SUCCESS;
}

DEFUN (fx_ok_branch,
       fx_ok_branch_cmd,
       "fx branch",
       "Fixture\n")
{
	VTY_DECLVAR_CONTEXT(bgp, bgp);
	if (!CHECK_FLAG(bgp->flags, FX_FLAG_A)) {
		SET_FLAG(bgp->flags, FX_FLAG_A);
		fx_recalc(bgp);
	}
	return CMD_SUCCESS;
}

DEFUN (fx_ok_loop,
       fx_ok_loop_cmd,
       "fx loop",
       "Fixture\n")
{
	VTY_DECLVAR_CONTEXT(bgp, bgp);
	struct fx_peer *peer;
	int i;

	bgp->timer = 0;
	for (i = 0; i < 4; i++) {
		peer = fx_cast(peer, bgp->peers[i]);
		fx_peer_reset(peer);
	}
	return CMD_SUCCESS;
}

DEFPY (fx_ok_defpy_unused,
       fx_ok_defpy_unused_cmd,
       "no fx hold [(1-10)$secs]",
       "Fixture\n")
{
	VTY_DECLVAR_CONTEXT(bgp, bgp);
	bgp->timer = 0;
	return CMD_SUCCESS;
}

DEFUN (fx_unproved_macro,
       fx_unproved_macro_cmd,
       "fx unproved-macro",
       "Fixture\n")
{
	VTY_DECLVAR_CONTEXT(bgp, bgp);
	FX_NAME(recalc)(bgp);
	return CMD_SUCCESS;
}

DEFUN (fx_conditional_macro,
       fx_conditional_macro_cmd,
       "fx conditional-macro",
       "Fixture\n")
{
	VTY_DECLVAR_CONTEXT(bgp, bgp);
	bgp->timer = FX_LIMIT;
	return CMD_SUCCESS;
}

DEFUN (fx_log,
       fx_log_cmd,
       "fx log",
       "Fixture\n")
{
	VTY_DECLVAR_CONTEXT(bgp, bgp);
	bgp->timer = 0;
	zlog_info("timer cleared");
	return CMD_SUCCESS;
}

DEFUN (fx_wrapped_file_name,
       fx_wrapped_file_name_cmd,
       "fx wrapped-file-name",
       "Fixture\n")
{
	VTY_DECLVAR_CONTEXT(bgp, bgp);
	bgp->timer = 0;
	FX_TRACE(0);
	return CMD_SUCCESS;
}

DEFUN (fx_compiler_name,
       fx_compiler_name_cmd,
       "fx compiler-name",
       "Fixture\n")
{
	VTY_DECLVAR_CONTEXT(bgp, bgp);
	bgp->timer = __FILE_NAME__[0];
	return CMD_SUCCESS;
}

DEFUN (fx_captured_local,
       fx_captured_local_cmd,
       "fx captured-local",
       "Fixture\n")
{
	int value = 3;

	VTY_DECLVAR_CONTEXT(bgp, bgp);

	bgp->timer = value;
	return CMD_SUCCESS;
}

DEFPY (fx_binding,
       fx_binding_cmd,
       "fx timer (1-10)$secs",
       "Fixture\n")
{
	VTY_DECLVAR_CONTEXT(bgp, bgp);
	bgp->timer = secs;
	return CMD_SUCCESS;
}

DEFPY (fx_binding_no,
       fx_binding_no_cmd,
       "[no] fx toggle",
       "Fixture\n")
{
	VTY_DECLVAR_CONTEXT(bgp, bgp);
	if (no)
		UNSET_FLAG(bgp->flags, FX_FLAG_A);
	else
		SET_FLAG(bgp->flags, FX_FLAG_A);
	return CMD_SUCCESS;
}

DEFUN (fx_argv,
       fx_argv_cmd,
       "fx stale-time (1-3600)",
       "Fixture\n")
{
	VTY_DECLVAR_CONTEXT(bgp, bgp);
	int idx_number = 2;

	bgp->timer = strtoul(argv[idx_number]->arg, NULL, 10);
	return CMD_SUCCESS;
}

DEFUN (fx_vty_use,
       fx_vty_use_cmd,
       "fx vty-use",
       "Fixture\n")
{
	VTY_DECLVAR_CONTEXT(bgp, bgp);
	bgp->timer = vty->node;
	return CMD_SUCCESS;
}

DEFUN (fx_message,
       fx_message_cmd,
       "fx message",
       "Fixture\n")
{
	VTY_DECLVAR_CONTEXT(bgp, bgp);
	bgp->timer = 0;
	vty_out(vty, "%% timer cleared\n");
	return CMD_SUCCESS;
}

DEFUN (fx_conditional_code,
       fx_conditional_code_cmd,
       "fx conditional-code",
       "Fixture\n")
{
	VTY_DECLVAR_CONTEXT(bgp, bgp);
#ifdef FX_BIG
	bgp->timer = 1;
#else
	bgp->timer = 2;
#endif
	return CMD_SUCCESS;
}

#ifdef FX_BIG
DEFUN (fx_conditional_definition,
       fx_conditional_definition_cmd,
       "fx conditional-definition",
       "Fixture\n")
{
	VTY_DECLVAR_CONTEXT(bgp, bgp);
	bgp->timer = 1;
	return CMD_SUCCESS;
}
#endif

DEFUN (fx_local_static,
       fx_local_static_cmd,
       "fx local-static",
       "Fixture\n")
{
	VTY_DECLVAR_CONTEXT(bgp, bgp);
	static uint32_t calls;

	bgp->timer = ++calls;
	return CMD_SUCCESS;
}

DEFUN (fx_static_helper,
       fx_static_helper_cmd,
       "fx static-helper",
       "Fixture\n")
{
	VTY_DECLVAR_CONTEXT(bgp, bgp);
	fx_helper(bgp);
	return CMD_SUCCESS;
}

DEFUN (fx_file_macro,
       fx_file_macro_cmd,
       "fx file-macro",
       "Fixture\n")
{
	VTY_DECLVAR_CONTEXT(bgp, bgp);
	bgp->timer = FX_FILE_VALUE;
	return CMD_SUCCESS;
}

DEFUN (fx_other_header,
       fx_other_header_cmd,
       "fx other-header",
       "Fixture\n")
{
	VTY_DECLVAR_CONTEXT(bgp, bgp);
	fx_vty_side(bgp);
	return CMD_SUCCESS;
}

DEFUN (fx_check,
       fx_check_cmd,
       "fx check",
       "Fixture\n")
{
	VTY_DECLVAR_CONTEXT(bgp, bgp);
	if (bgp->timer)
		return CMD_WARNING;
	bgp->timer = FX_DEFAULT_TIMER;
	return CMD_SUCCESS;
}

DEFUN (fx_late_refusal,
       fx_late_refusal_cmd,
       "fx late-refusal",
       "Fixture\n")
{
	VTY_DECLVAR_CONTEXT(bgp, bgp);
	bgp->timer = 0;
	if (fx_zebra_update(bgp))
		return CMD_WARNING_CONFIG_FAILED;
	return CMD_SUCCESS;
}

DEFUN (fx_computed_return,
       fx_computed_return_cmd,
       "fx computed-return",
       "Fixture\n")
{
	VTY_DECLVAR_CONTEXT(bgp, bgp);
	bgp->timer = 0;
	return fx_zebra_update(bgp);
}

DEFUN (fx_no_lookup,
       fx_no_lookup_cmd,
       "fx no-lookup",
       "Fixture\n")
{
	fx_recalc(NULL);
	return CMD_SUCCESS;
}

DEFUN (fx_other_lookup,
       fx_other_lookup_cmd,
       "fx other-lookup",
       "Fixture\n")
{
	VTY_DECLVAR_CONTEXT(fx_peer, peer);
	fx_peer_reset(peer);
	return CMD_SUCCESS;
}

DEFUN (fx_c_library,
       fx_c_library_cmd,
       "fx c-library",
       "Fixture\n")
{
	VTY_DECLVAR_CONTEXT(bgp, bgp);
	bgp->timer = strlen("abc");
	return CMD_SUCCESS;
}

DEFPY (fx_macro_block,
       fx_macro_block_cmd,
       "fx macro-block " FX_WORDS,
       "Fixture\n")
{
	VTY_DECLVAR_CONTEXT(bgp, bgp);
	FX_EACH(bgp)
	{
		fx_recalc(bgp);
	}
	return CMD_SUCCESS;
}
