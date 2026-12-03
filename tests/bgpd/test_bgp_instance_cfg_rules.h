// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What the files of test_bgp_instance_cfg_rules share
 * (test_bgp_instance_cfg_rules_<group>.c hold the rules of further groups
 * of commands). A case begins with its name, compares what it finds with
 * what is due and ends, which prints "<name>: OK" or the lines of what was
 * not as due.
 */

#ifndef _FRR_TEST_BGP_INSTANCE_CFG_RULES_H
#define _FRR_TEST_BGP_INSTANCE_CFG_RULES_H

#include "bgpd/bgp_cfg.h"

extern void rules_begin(const char *name);
extern void rules_due(const char *what, uint64_t got, uint64_t want);
extern void rules_end(void);
/* The one text of out is want, or out is empty when want is NULL. out ends. */
extern void rules_text_due(struct bgp_cfg_out *out, const char *want);

extern void instance_cfg_rules_cases_identity(void);
extern void instance_cfg_rules_cases_restart_notes(void);
extern void instance_cfg_rules_cases_soft_clear(void);

#endif /* _FRR_TEST_BGP_INSTANCE_CFG_RULES_H */
