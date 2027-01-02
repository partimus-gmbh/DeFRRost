// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The log destinations as a function of the settings and the start
 * options, see log_plan.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "log_plan.h"

void log_settings_init(struct log_settings *settings, uint8_t ts_subsec)
{
	memset(settings, 0, sizeof(*settings));
	settings->stdout_prio = ZLOG_DISABLED;
	settings->syslog_prio = ZLOG_DISABLED;
	settings->facility = LOG_DAEMON;
	settings->file.prio = ZLOG_DISABLED;
	settings->filtered.prio = ZLOG_DISABLED;
	settings->ts_subsec = ts_subsec;
	settings->error_category = true;
	settings->unique_id = true;
}

void log_start_init(struct log_start *start)
{
	memset(start, 0, sizeof(*start));
	start->stdout_prio = ZLOG_DISABLED;
	start->syslog_prio = ZLOG_DISABLED;
	start->file.prio = ZLOG_DISABLED;
}

void log_start_clear(struct log_start *start)
{
	bool commands = start->commands;

	log_start_init(start);
	start->commands = commands;
}

/* A file destination in plan's format, none without a path. */
static void log_plan_file(struct log_target *target, const struct log_file_dest *dest,
			  const struct log_format *format)
{
	if (dest->prio == ZLOG_DISABLED || !dest->path[0]) {
		target->prio = ZLOG_DISABLED;
		return;
	}
	target->prio = dest->prio;
	target->path = dest->path;
	target->format = *format;
}

void log_settings_format(const struct log_settings *settings, struct log_format *format)
{
	format->ts_subsec = settings->ts_subsec;
	format->record_priority = settings->record_priority;
	format->record_severity = settings->record_severity;
}

void log_plan_make(const struct log_settings *settings, const struct log_start *start,
		   struct log_plan *plan)
{
	struct log_format format;
	struct log_target *target;

	log_settings_format(settings, &format);
	memset(plan, 0, sizeof(*plan));

	/* a higher priority value is a less severe message: the one that takes more */
	target = &plan->target[LOG_TARGET_STDOUT];
	target->prio = MAX(settings->stdout_prio, start->stdout_prio);
	if (target->prio != ZLOG_DISABLED)
		target->format = format;

	plan->target[LOG_TARGET_SYSLOG].prio = MAX(settings->syslog_prio, start->syslog_prio);
	plan->facility = settings->facility;

	log_plan_file(&plan->target[LOG_TARGET_FILE], &settings->file, &format);
	log_plan_file(&plan->target[LOG_TARGET_FILTERED], &settings->filtered, &format);
	log_plan_file(&plan->target[LOG_TARGET_START_FILE], &start->file, &format);
	if (plan->target[LOG_TARGET_FILTERED].prio != ZLOG_DISABLED) {
		plan->ntexts = settings->ntexts;
		plan->texts = settings->texts;
	}

	plan->error_category = settings->error_category;
	plan->unique_id = settings->unique_id;
	plan->immediate = settings->immediate;
	plan->commands = settings->commands || start->commands;
}
