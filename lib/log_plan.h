// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The log destinations of a daemon as one function of what it was told:
 * the logging settings of the configuration (frr-system's or frr-logging's
 * tree, read into struct log_settings) and the destinations of its start
 * options (--log, --log-level, --command-log-always). Without I/O: the
 * caller reads the inputs and applies the plan to the zlog targets
 * (lib/log_nb.c).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_LOG_PLAN_H
#define _FRR_LOG_PLAN_H

#include "log.h"
#include "zlog.h"

#ifdef __cplusplus
extern "C" {
#endif

#define LOG_PLAN_PATH_MAX 4096

/* A destination that writes to a file: none when prio is ZLOG_DISABLED */
struct log_file_dest {
	int prio;
	char path[LOG_PLAN_PATH_MAX];
};

/* The logging settings of the configuration */
struct log_settings {
	/* the lowest priority each takes, ZLOG_DISABLED: no such destination */
	int stdout_prio;
	int syslog_prio;
	int facility;
	struct log_file_dest file;
	struct log_file_dest filtered;
	/* the texts a debug message of the filtered file contains */
	unsigned int ntexts;
	char texts[ZLOG_FILTERS_MAX][ZLOG_FILTER_LENGTH_MAX + 1];
	/* what a message carries and how it is written */
	uint8_t ts_subsec;
	bool record_priority;
	bool record_severity;
	bool error_category;
	bool unique_id;
	bool immediate;
	bool commands;
};

/* The destinations of the start options, ZLOG_DISABLED where there is none */
struct log_start {
	int stdout_prio;
	int syslog_prio;
	struct log_file_dest file;
	/* --command-log-always */
	bool commands;
};

enum log_target_kind {
	LOG_TARGET_STDOUT,
	LOG_TARGET_SYSLOG,
	LOG_TARGET_FILE,
	LOG_TARGET_FILTERED,
	/* the file of the start option --log file: */
	LOG_TARGET_START_FILE,
	LOG_TARGET_MAX,
};

/* How a destination outside syslog writes a message */
struct log_format {
	uint8_t ts_subsec;
	bool record_priority;
	bool record_severity;
};

/* A destination of the daemon: none when prio is ZLOG_DISABLED */
struct log_target {
	int prio;
	/* the file of a file destination, NULL for the others */
	const char *path;
	/* the format, all zero for syslog */
	struct log_format format;
};

/*
 * What the daemon logs to and how. Paths and texts point into the inputs
 * of log_plan_make(), which must outlive the plan.
 */
struct log_plan {
	struct log_target target[LOG_TARGET_MAX];
	int facility;
	unsigned int ntexts;
	const char (*texts)[ZLOG_FILTER_LENGTH_MAX + 1];
	bool error_category;
	bool unique_id;
	bool immediate;
	/* every command is logged */
	bool commands;
};

/*
 * The settings of an empty configuration: no destination, the format
 * with ts_subsec digits, the YANG defaults for the rest.
 */
extern void log_settings_init(struct log_settings *settings, uint8_t ts_subsec);

/* No start option: no destination and no command logging. */
extern void log_start_init(struct log_start *start);

/*
 * 'clear log cmdline-targets': the destinations of the start options go,
 * --command-log-always stays, it is not a destination.
 */
extern void log_start_clear(struct log_start *start);

/*
 * The record format of settings: how every file and the standard output
 * write a message, whichever of them is on, and what 'show logging' and
 * the live monitor report.
 */
extern void log_settings_format(const struct log_settings *settings, struct log_format *format);

/*
 * The plan of settings and start: the standard output and syslog take
 * every message either of the two asks for, the configuration's files and
 * the start option's file each on its own, every file and the standard
 * output in the format of the settings, the start option's file included.
 * Commands are logged when either asks for it.
 */
extern void log_plan_make(const struct log_settings *settings, const struct log_start *start,
			  struct log_plan *plan);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_LOG_PLAN_H */
