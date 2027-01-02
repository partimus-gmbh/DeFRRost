// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The log destinations as a function of the settings and the start options
 * (lib/log_plan.c), over the space of both: every destination of the
 * settings absent or present with a severity, a file path changed, the
 * filtered file with and without texts, each option on and off, and the
 * start options present or not, each combination planned and checked
 * against what each destination must be. Then 'clear log cmdline-targets'
 * on every combination: what it removes and what it leaves.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "log_plan.h"
#include "printfrr.h"

static int failed;

/* One group of cases: its name, how many ran and how many failed. */
struct group {
	const char *name;
	unsigned long ran;
	unsigned long bad;
};

static void expect(struct group *group, bool ok, const char *what, unsigned long combo)
{
	group->ran++;
	if (ok)
		return;
	if (!group->bad)
		printf("%s: first failure in combination %lu: %s\n", group->name, combo, what);
	group->bad++;
}

static void report(const struct group *group)
{
	printf("%s (%lu checks): %s\n", group->name, group->ran,
	       group->ran && !group->bad ? "OK" : "failed");
	if (!group->ran || group->bad)
		failed = 1;
}

/* the priorities a destination may take, ZLOG_DISABLED for none */
static const int prios[] = { ZLOG_DISABLED, LOG_ERR, LOG_NOTICE, LOG_DEBUG };
static const char *const paths[] = { "/var/log/frr/a.log", "/var/log/frr/b.log" };

/* The variant of the settings: one value per dimension */
struct variant {
	unsigned int stdout_prio, syslog_prio, file, filtered, ts, record_priority,
		record_severity, error_category, unique_id, immediate, commands;
	unsigned int start_stdout, start_syslog, start_file, start_commands;
};

/*
 * The settings and the start options of variant v: a file is absent (0)
 * or present at a priority with the first or the second path, the
 * filtered file is absent or present with 1 or 100 texts. The texts
 * themselves are written once, before the walk.
 */
static void variant_build(const struct variant *v, struct log_settings *settings,
			  struct log_start *start)
{
	settings->stdout_prio = prios[v->stdout_prio];
	settings->syslog_prio = prios[v->syslog_prio];
	settings->facility = v->syslog_prio % 2 ? LOG_LOCAL0 : LOG_DAEMON;
	settings->file.prio = ZLOG_DISABLED;
	settings->file.path[0] = '\0';
	if (v->file) {
		settings->file.prio = prios[1 + (v->file - 1) % 3];
		strlcpy(settings->file.path, paths[(v->file - 1) / 3], sizeof(settings->file.path));
	}
	settings->filtered.prio = v->filtered ? LOG_DEBUG : ZLOG_DISABLED;
	settings->ntexts = v->filtered == 1 ? 1 : v->filtered == 2 ? ZLOG_FILTERS_MAX : 0;
	settings->ts_subsec = v->ts;
	settings->record_priority = v->record_priority;
	settings->record_severity = v->record_severity;
	settings->error_category = v->error_category;
	settings->unique_id = v->unique_id;
	settings->immediate = v->immediate;
	settings->commands = v->commands;

	start->stdout_prio = prios[v->start_stdout];
	start->syslog_prio = prios[v->start_syslog];
	start->file.prio = v->start_file ? prios[v->start_file] : ZLOG_DISABLED;
	start->commands = v->start_commands;
}

/* The more verbose of two priorities, by the meaning of the values. */
static int takes_more(int a, int b)
{
	if (a == ZLOG_DISABLED)
		return b;
	if (b == ZLOG_DISABLED)
		return a;
	return a > b ? a : b;
}

static bool format_is(const struct log_target *target, const struct log_settings *settings)
{
	return target->format.ts_subsec == settings->ts_subsec &&
	       target->format.record_priority == settings->record_priority &&
	       target->format.record_severity == settings->record_severity;
}

/* A file target as the destination asks: present with its path or absent. */
static bool file_is(const struct log_target *target, const struct log_file_dest *dest,
		    const struct log_settings *settings)
{
	if (dest->prio == ZLOG_DISABLED)
		return target->prio == ZLOG_DISABLED;
	return target->prio == dest->prio && target->path && !strcmp(target->path, dest->path) &&
	       format_is(target, settings);
}

static struct group g_stdout = { "the standard output takes what either asks for" };
static struct group g_syslog = { "syslog takes what either asks for, with the facility" };
static struct group g_file = { "the log file as the settings say, path and severity" };
static struct group g_filtered = { "the filtered file with its texts, none without it" };
static struct group g_start_file = { "the start option's file in the format of the settings" };
static struct group g_options = { "error category, unique id, immediate as set" };
static struct group g_commands = { "commands logged when the settings or the start option say" };
static struct group g_clear_removes = { "clear removes every destination of the start options" };
static struct group g_clear_leaves = { "clear leaves the destinations of the settings" };
static struct group g_clear_commands = { "clear leaves the start option's command logging" };

static void check_plan(const struct log_settings *settings, const struct log_start *start,
		       const struct log_plan *plan, unsigned long combo)
{
	const struct log_target *t;
	int want;

	t = &plan->target[LOG_TARGET_STDOUT];
	want = takes_more(settings->stdout_prio, start->stdout_prio);
	expect(&g_stdout, t->prio == want && (want == ZLOG_DISABLED || format_is(t, settings)),
	       "stdout", combo);

	t = &plan->target[LOG_TARGET_SYSLOG];
	expect(&g_syslog,
	       t->prio == takes_more(settings->syslog_prio, start->syslog_prio) &&
		       plan->facility == settings->facility && !t->path,
	       "syslog", combo);

	expect(&g_file, file_is(&plan->target[LOG_TARGET_FILE], &settings->file, settings), "file",
	       combo);

	t = &plan->target[LOG_TARGET_FILTERED];
	if (settings->filtered.prio == ZLOG_DISABLED)
		expect(&g_filtered, t->prio == ZLOG_DISABLED && plan->ntexts == 0,
		       "no filtered file", combo);
	else
		expect(&g_filtered,
		       file_is(t, &settings->filtered, settings) &&
			       plan->ntexts == settings->ntexts &&
			       !strcmp(plan->texts[plan->ntexts - 1],
				       settings->texts[settings->ntexts - 1]),
		       "filtered file", combo);

	expect(&g_start_file, file_is(&plan->target[LOG_TARGET_START_FILE], &start->file, settings),
	       "start file", combo);

	expect(&g_options,
	       plan->error_category == settings->error_category &&
		       plan->unique_id == settings->unique_id &&
		       plan->immediate == settings->immediate,
	       "options", combo);
	expect(&g_commands, plan->commands == (settings->commands || start->commands), "commands",
	       combo);
}

/* clear log cmdline-targets on the combination: removes the start's, leaves the rest */
static void check_clear(const struct log_settings *settings, const struct log_start *start,
			const struct log_plan *before, unsigned long combo)
{
	struct log_start cleared = *start;
	struct log_plan plan;
	const struct log_target *t;

	log_start_clear(&cleared);
	log_plan_make(settings, &cleared, &plan);

	expect(&g_clear_removes,
	       plan.target[LOG_TARGET_START_FILE].prio == ZLOG_DISABLED &&
		       plan.target[LOG_TARGET_STDOUT].prio == settings->stdout_prio &&
		       plan.target[LOG_TARGET_SYSLOG].prio == settings->syslog_prio,
	       "start destinations", combo);
	t = &plan.target[LOG_TARGET_FILE];
	expect(&g_clear_leaves,
	       t->prio == before->target[LOG_TARGET_FILE].prio &&
		       t->path == before->target[LOG_TARGET_FILE].path &&
		       plan.target[LOG_TARGET_FILTERED].prio ==
			       before->target[LOG_TARGET_FILTERED].prio &&
		       plan.ntexts == before->ntexts &&
		       (settings->stdout_prio == ZLOG_DISABLED ||
			format_is(&plan.target[LOG_TARGET_STDOUT], settings)),
	       "settings destinations", combo);
	expect(&g_clear_commands, cleared.commands == start->commands, "command logging", combo);
}

/*
 * The variant of combination number combo, false past the last: each
 * dimension takes its values in turn, the last one fastest. The start
 * options take none or one value each (the second index of their prios).
 */
static bool variant_of(unsigned long combo, struct variant *v)
{
	unsigned int *const dims[] = {
		&v->start_commands,
		&v->start_file,
		&v->start_syslog,
		&v->start_stdout,
		&v->commands,
		&v->immediate,
		&v->unique_id,
		&v->error_category,
		&v->record_severity,
		&v->record_priority,
		&v->ts,
		&v->filtered,
		&v->file,
		&v->syslog_prio,
		&v->stdout_prio,
	};
	static const unsigned int sizes[] = { 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 7, 3, 7, 4, 4 };
	/* the value of the start options for their second step */
	static const unsigned int start_step[] = { 1, 3, 2, 3 };

	for (size_t i = 0; i < array_size(sizes); i++) {
		*dims[i] = combo % sizes[i];
		if (i < array_size(start_step))
			*dims[i] *= start_step[i];
		combo /= sizes[i];
	}
	return combo == 0;
}

int main(int argc, char **argv)
{
	struct variant v;
	unsigned long combo = 0;
	struct log_settings *settings = XCALLOC(MTYPE_TMP, sizeof(*settings));
	struct log_start *start = XCALLOC(MTYPE_TMP, sizeof(*start));
	struct log_plan plan;

	log_settings_init(settings, 0);
	strlcpy(settings->filtered.path, "/var/log/frr/f.log", sizeof(settings->filtered.path));
	for (unsigned int i = 0; i < ZLOG_FILTERS_MAX; i++)
		snprintfrr(settings->texts[i], sizeof(settings->texts[i]), "text%u", i);
	log_start_init(start);
	strlcpy(start->file.path, "/tmp/frr/start.log", sizeof(start->file.path));

	for (combo = 0; variant_of(combo, &v); combo++) {
		variant_build(&v, settings, start);
		log_plan_make(settings, start, &plan);
		check_plan(settings, start, &plan, combo);
		check_clear(settings, start, &plan, combo);
	}

	printf("combinations: %lu\n", combo);
	report(&g_stdout);
	report(&g_syslog);
	report(&g_file);
	report(&g_filtered);
	report(&g_start_file);
	report(&g_options);
	report(&g_commands);
	report(&g_clear_removes);
	report(&g_clear_leaves);
	report(&g_clear_commands);

	XFREE(MTYPE_TMP, settings);
	XFREE(MTYPE_TMP, start);
	printf("end.\n");
	return failed;
}
