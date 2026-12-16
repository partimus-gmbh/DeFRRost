// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Logging - VTY library
 * Copyright (C) 2019 Cumulus Networks, Inc.
 *                    Stephen Worley
 */

#ifndef __LOG_VTY_H__
#define __LOG_VTY_H__

#include "lib/hook.h"
#include "lib/log_plan.h"

#ifdef __cplusplus
extern "C" {
#endif

struct vty;
struct lyd_node;

extern void log_cmd_init(void);
extern void log_config_write(struct vty *vty);
extern int log_level_match(const char *s);
extern void log_show_syslog(struct vty *vty);
extern const char *log_lev2sev(const char *level);

extern int facility_match(const char *str);
extern const char *facility_name(int facility);

DECLARE_HOOK(zlog_rotate, (), ());
extern void zlog_rotate(void);

DECLARE_HOOK(zlog_cli_show, (struct vty * vty), (vty));

/* Default logging level in the YANG model */
extern const int log_default_lvl;

/* Internal logging state */
extern uint logmsgs_with_persist_bt;
/* The destinations of the start options (log_plan.h) */
extern struct log_start log_start;
extern struct zlog_cfg_file zt_file_cmdline;
extern struct zlog_cfg_file zt_file;
extern struct zlog_cfg_filterfile zt_filterfile;
extern struct zlog_cfg_file zt_stdout_file;
extern struct zlog_cfg_5424 zt_stdout_journald;
extern bool stdout_journald_in_use;

/*
 * The daemon's log targets as the logging settings last applied and the
 * start options make them (log_plan_make()). False when a file cannot be
 * opened, errmsg (may be NULL) says which.
 */
extern bool log_targets_apply(char *errmsg, size_t errmsg_len);

/*
 * The record format of the logging settings last applied (before any: the
 * build's timestamp precision), whichever destination is on. What
 * 'show logging' prints and the live monitor sends.
 */
extern void log_format_get(struct log_format *format);

/*
 * Apply the logging settings of tree, the whole configuration (NULL:
 * empty): frr-system's logging when it holds something, else
 * frr-logging's. A file that cannot be opened is logged, errmsg (may be
 * NULL) says which.
 */
extern void log_settings_apply_tree(const struct lyd_node *tree, char *errmsg, size_t errmsg_len);

void clear_cmdline_targets(void);

extern struct frr_yang_module_info frr_logging_cli_info;

#ifdef __cplusplus
}
#endif

#endif /* __LOG_VTY_H__ */
