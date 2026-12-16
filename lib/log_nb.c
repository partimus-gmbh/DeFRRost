// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * June 8 2025, Christian Hopps <chopps@labn.net>
 *
 * Copyright (c) 2025, LabN Consulting, L.L.C.
 *
 */
#include <zebra.h>
#include "lib/command.h"
#include "lib/darr.h"
#include "lib/libfrr.h"
#include "lib/northbound.h"
#include "lib/lib_errors.h"
#include "lib/log.h"
#include "lib/log_plan.h"
#include "lib/log_vty.h"
#include "lib/vty.h"
#include "lib/yang.h"
// #include "lib/zlog_targets.h"
#include "lib/zlog_5424.h"

/* Default logging level in the YANG model */
const int log_default_lvl = LOG_DEBUG;

/* The destinations of the start options (--log, --log-level) */
struct log_start log_start = {
	.stdout_prio = ZLOG_DISABLED,
	.syslog_prio = ZLOG_DISABLED,
	.file.prio = ZLOG_DISABLED,
};

/*
 * The logging settings of the configuration as last applied, from
 * frr-system or frr-logging. Before any configuration: no destination,
 * the build's timestamp precision.
 */
static struct log_settings log_settings;
static bool log_settings_set;

static struct log_settings *log_settings_get(void)
{
	if (!log_settings_set) {
		log_settings_init(&log_settings, LOG_TIMESTAMP_PRECISION);
		log_settings_set = true;
	}
	return &log_settings;
}

void log_format_get(struct log_format *format)
{
	log_settings_format(log_settings_get(), format);
}

/* The message ids the configuration logs with a backtrace */
static char **log_backtraces;

static void log_file_errmsg(char *errmsg, size_t errmsg_len, const char *fname, int err)
{
	if (errmsg && errmsg_len)
		snprintf(errmsg, errmsg_len, "%% Can't open log file %s: %s", fname,
			 safe_strerror(err));
}

/*
 * The full path of the log file fname into path: a relative name is taken
 * from the working directory. False when it cannot be made, errmsg says why.
 */
static bool log_file_path(const char *fname, char *path, size_t path_len, char *errmsg,
			  size_t errmsg_len)
{
	char cwd[MAXPATHLEN + 1];
	int pr;

	if (IS_DIRECTORY_SEP(*fname)) {
		if (strlcpy(path, fname, path_len) < path_len)
			return true;
		log_file_errmsg(errmsg, errmsg_len, fname, ENAMETOOLONG);
		return false;
	}
	cwd[MAXPATHLEN] = '\0';
	if (getcwd(cwd, MAXPATHLEN) == NULL) {
		log_file_errmsg(errmsg, errmsg_len, fname, errno);
		return false;
	}
	pr = snprintf(path, path_len, "%s/%s", cwd, fname);
	if (pr < 0 || (unsigned int)pr >= path_len) {
		log_file_errmsg(errmsg, errmsg_len, fname, ENAMETOOLONG);
		return false;
	}
	return true;
}

/*
 * Log to the file of full path fullpath at loglevel. A file that cannot be
 * opened changes nothing: the target keeps the file and the level it had,
 * and errmsg says why.
 */
static bool set_log_file(struct zlog_cfg_file *target, const char *fullpath, int loglevel,
			 char *errmsg, size_t errmsg_len)
{
	int old_level;

	old_level = target->prio_min;
	target->prio_min = loglevel;
	if (!zlog_file_set_filename(target, fullpath)) {
		log_file_errmsg(errmsg, errmsg_len, fullpath, errno);
		target->prio_min = old_level;
		return false;
	}
	return true;
}

/*
 * Apply a change of the level or the format to a file target. The target keeps
 * the file it has open, so this fails only for a target that had none.
 */
static bool apply_log_file(struct zlog_cfg_file *target, char *errmsg, size_t errmsg_len)
{
	if (zlog_file_set_other(target))
		return true;
	log_file_errmsg(errmsg, errmsg_len, target->filename ? target->filename : "", errno);
	return false;
}

/* Whether the file target writes as the format says. */
static bool log_format_is(const struct zlog_cfg_file *zcf, const struct log_format *format)
{
	return zcf->ts_subsec == format->ts_subsec &&
	       zcf->record_priority == format->record_priority &&
	       zcf->record_severity == format->record_severity;
}

/*
 * A file target as planned: none, or its file at its priority in its
 * format. A file that cannot be opened leaves the target on the file it
 * had, errmsg says why.
 */
static bool log_file_target_apply(struct zlog_cfg_file *zcf, const struct log_target *target,
				  char *errmsg, size_t errmsg_len)
{
	char path[MAXPATHLEN + 1];
	bool same_file;

	if (target->prio == ZLOG_DISABLED) {
		if (zcf->prio_min == ZLOG_DISABLED)
			return true;
		zcf->prio_min = ZLOG_DISABLED;
		zlog_file_set_other(zcf);
		return true;
	}
	/* the target holds the full path of its file, the plan the name as given */
	if (!log_file_path(target->path, path, sizeof(path), errmsg, errmsg_len))
		return false;
	same_file = zcf->filename && !strcmp(zcf->filename, path);
	if (same_file && zcf->prio_min == target->prio && log_format_is(zcf, &target->format))
		return true;
	zcf->ts_subsec = target->format.ts_subsec;
	zcf->record_priority = target->format.record_priority;
	zcf->record_severity = target->format.record_severity;
	if (!same_file)
		return set_log_file(zcf, path, target->prio, errmsg, errmsg_len);
	zcf->prio_min = target->prio;
	return apply_log_file(zcf, errmsg, errmsg_len);
}

/* The standard output as planned, on the journal or on the file. */
static void log_stdout_apply(const struct log_target *target)
{
	if (stdout_journald_in_use) {
		if (zt_stdout_journald.prio_min == target->prio)
			return;
		zt_stdout_journald.prio_min = target->prio;
		zlog_5424_apply_meta(&zt_stdout_journald);
		return;
	}
	if (zt_stdout_file.prio_min == target->prio &&
	    log_format_is(&zt_stdout_file, &target->format))
		return;
	zt_stdout_file.prio_min = target->prio;
	zt_stdout_file.ts_subsec = target->format.ts_subsec;
	zt_stdout_file.record_priority = target->format.record_priority;
	zt_stdout_file.record_severity = target->format.record_severity;
	zlog_file_set_other(&zt_stdout_file);
}

/*
 * A file target as planned. Every file that cannot be opened is logged,
 * errmsg says why for the first.
 */
static void log_file_target_report(struct zlog_cfg_file *zcf, const struct log_target *target,
				   bool *ok, char *errmsg, size_t errmsg_len)
{
	char why[MAXPATHLEN + 64] = "";

	if (log_file_target_apply(zcf, target, why, sizeof(why)))
		return;
	zlog_warn("logging: %s", why);
	if (*ok && errmsg && errmsg_len)
		strlcpy(errmsg, why, errmsg_len);
	*ok = false;
}

bool log_targets_apply(char *errmsg, size_t errmsg_len)
{
	const struct log_settings *settings = log_settings_get();
	struct log_plan plan;
	bool ok = true;

	log_plan_make(settings, &log_start, &plan);

	log_stdout_apply(&plan.target[LOG_TARGET_STDOUT]);
	if (zlog_syslog_get_prio_min() != plan.target[LOG_TARGET_SYSLOG].prio)
		zlog_syslog_set_prio_min(plan.target[LOG_TARGET_SYSLOG].prio);
	if (zlog_syslog_get_facility() != plan.facility)
		zlog_syslog_set_facility(plan.facility);
	log_file_target_report(&zt_file, &plan.target[LOG_TARGET_FILE], &ok, errmsg, errmsg_len);
	log_file_target_report(&zt_filterfile.parent, &plan.target[LOG_TARGET_FILTERED], &ok,
			       errmsg, errmsg_len);
	log_file_target_report(&zt_file_cmdline, &plan.target[LOG_TARGET_START_FILE], &ok, errmsg,
			       errmsg_len);

	zlog_filter_clear();
	for (unsigned int i = 0; i < plan.ntexts; i++)
		zlog_filter_add(plan.texts[i]);
	zlog_set_prefix_ec(plan.error_category);
	zlog_set_prefix_xid(plan.unique_id);
	zlog_set_immediate(plan.immediate);
	vty_log_commands = plan.commands;
	return ok;
}

/* The message of uid logs with a backtrace (on) or without. */
static void log_backtrace_set(const char *uid, bool on)
{
	struct xrefdata search, *xrd;
	struct xrefdata_logmsg *xrdl;

	strlcpy(search.uid, uid, sizeof(search.uid));
	xrd = xrefdata_uid_find(&xrefdata_uid, &search);
	if (!xrd || xrd->xref->type != XREFT_LOGMSG)
		return;
	xrdl = container_of(xrd, struct xrefdata_logmsg, xrefdata);
	if (on && !(xrdl->fl_print_bt & LOGMSG_FLAG_PERSISTENT)) {
		xrdl->fl_print_bt |= LOGMSG_FLAG_PERSISTENT;
		logmsgs_with_persist_bt++;
	} else if (!on && (xrdl->fl_print_bt & LOGMSG_FLAG_PERSISTENT)) {
		xrdl->fl_print_bt &= ~LOGMSG_FLAG_PERSISTENT;
		logmsgs_with_persist_bt--;
	}
}

/*
 * The messages of the entries of list below parent (their key leaf key)
 * log with a backtrace, those of the last configuration that are not
 * among them no longer. A daemon that has no message of an id ignores it.
 */
static void log_backtraces_apply(const struct lyd_node *parent, const char *list, const char *key)
{
	const struct lyd_node *entry;
	char **uid;

	darr_foreach_p (log_backtraces, uid) {
		log_backtrace_set(*uid, false);
		darr_free(*uid);
	}
	darr_reset(log_backtraces);
	LY_LIST_FOR (parent ? lyd_child(parent) : NULL, entry) {
		if (strcmp(entry->schema->name, list))
			continue;
		*darr_append(log_backtraces) = darr_strdup(yang_dnode_get_string(entry, "%s", key));
	}
	darr_foreach_p (log_backtraces, uid)
		log_backtrace_set(*uid, true);
}

/* The priority of a severity leaf (ietf-syslog-types), debug when unset. */
static int log_severity(const struct lyd_node *dnode, const char *xpath)
{
	if (!yang_dnode_exists(dnode, xpath))
		return log_default_lvl;
	return log_level_match(yang_dnode_get_string(dnode, "%s", xpath));
}

/* A facility identity of ietf-syslog-types. */
static int log_facility(const struct lyd_node *dnode, const char *xpath)
{
	const char *name, *colon;
	int facility;

	if (!yang_dnode_exists(dnode, xpath))
		return LOG_DAEMON;
	name = yang_dnode_get_string(dnode, "%s", xpath);
	colon = strchr(name, ':');
	facility = facility_match(colon ? colon + 1 : name);
	return facility < 0 ? LOG_DAEMON : facility;
}

static bool log_bool(const struct lyd_node *dnode, const char *xpath, bool unset)
{
	return yang_dnode_exists(dnode, xpath) ? yang_dnode_get_bool(dnode, "%s", xpath) : unset;
}

/* A file destination at path of dnode with its priority, none without path. */
static void log_file_dest_read(struct log_file_dest *dest, const struct lyd_node *dnode,
			       const char *path, const char *severity)
{
	dest->prio = ZLOG_DISABLED;
	dest->path[0] = '\0';
	if (!dnode || !yang_dnode_exists(dnode, path))
		return;
	strlcpy(dest->path, yang_dnode_get_string(dnode, "%s", path), sizeof(dest->path));
	dest->prio = log_severity(dnode, severity);
}

/* The texts of the leaf-list name below parent. */
static void log_texts_read(struct log_settings *settings, const struct lyd_node *parent,
			   const char *name)
{
	const struct lyd_node *text;

	settings->ntexts = 0;
	LY_LIST_FOR (parent ? lyd_child(parent) : NULL, text) {
		if (strcmp(text->schema->name, name) || settings->ntexts >= ZLOG_FILTERS_MAX)
			continue;
		strlcpy(settings->texts[settings->ntexts++], yang_dnode_get_string(text, NULL),
			sizeof(settings->texts[0]));
	}
}

/* The settings of frr-system's logging container. */
static void log_settings_read_system(struct log_settings *settings, const struct lyd_node *logging)
{
	const struct lyd_node *filtered = yang_dnode_get(logging, "filtered-file");

	log_settings_init(settings, 0);
	if (yang_dnode_exists(logging, "stdout"))
		settings->stdout_prio = log_severity(logging, "stdout/severity");
	if (yang_dnode_exists(logging, "syslog")) {
		settings->syslog_prio = log_severity(logging, "syslog/severity");
		settings->facility = log_facility(logging, "syslog/facility");
	}
	log_file_dest_read(&settings->file, logging, "file/path", "file/severity");
	log_file_dest_read(&settings->filtered, logging, "filtered-file/path",
			   "filtered-file/severity");
	log_texts_read(settings, filtered, "debug-text");
	if (yang_dnode_exists(logging, "timestamp-precision"))
		settings->ts_subsec = yang_dnode_get_uint8(logging, "timestamp-precision");
	settings->record_priority = log_bool(logging, "record-priority", false);
	settings->record_severity = log_bool(logging, "record-severity", false);
	settings->error_category = log_bool(logging, "error-category", true);
	settings->unique_id = log_bool(logging, "unique-id", true);
	settings->immediate = log_bool(logging, "immediate", false);
	settings->commands = log_bool(logging, "commands", false);
}

/*
 * The settings of frr-logging's tree (NULL: empty). The file of this
 * daemon's entry of daemon-file stands for the log file.
 */
static void log_settings_read_logging(struct log_settings *settings, const struct lyd_node *logging)
{
	const struct lyd_node *own = NULL;

	log_settings_init(settings, 0);
	if (!logging)
		return;
	if (yang_dnode_exists(logging, "stdout"))
		settings->stdout_prio = log_severity(logging, "stdout/level");
	if (yang_dnode_exists(logging, "syslog"))
		settings->syslog_prio = log_severity(logging, "syslog/level");
	settings->facility = log_facility(logging, "facility");
	log_file_dest_read(&settings->file, logging, "file/filename", "file/level");
	if (yang_dnode_existsf(logging, "daemon-file[daemon='%s']", frr_get_progname()))
		own = yang_dnode_getf(logging, "daemon-file[daemon='%s']", frr_get_progname());
	if (own)
		log_file_dest_read(&settings->file, own, "filename", "level");
	log_file_dest_read(&settings->filtered, logging, "filtered-file/filename",
			   "filtered-file/level");
	log_texts_read(settings, logging, "filter-text");
	if (yang_dnode_exists(logging, "timestamp-precision"))
		settings->ts_subsec = yang_dnode_get_uint8(logging, "timestamp-precision");
	settings->record_priority = log_bool(logging, "record-priority", false);
	settings->record_severity = log_bool(logging, "record-severity", false);
	settings->error_category = log_bool(logging, "error-category", true);
	settings->unique_id = log_bool(logging, "unique-id", true);
	settings->immediate = log_bool(logging, "immediate-mode", false);
}

void log_settings_apply_tree(const struct lyd_node *tree, char *errmsg, size_t errmsg_len)
{
	const struct lyd_node *system = NULL, *logging = NULL;
	struct log_settings settings;

	if (tree) {
		system = yang_dnode_get(tree, "/frr-system:system/logging");
		logging = yang_dnode_get(tree, "/frr-logging:logging");
	}
	/*
	 * Read aside and taken over at once: the live monitor reads the format
	 * from the settings in whichever thread logs.
	 */
	if (yang_dnode_first_set(system)) {
		log_settings_read_system(&settings, system);
		log_backtraces_apply(system, "backtrace", "message-id");
	} else {
		log_settings_read_logging(&settings, logging);
		log_backtraces_apply(logging, "uid-backtrace", "uid");
	}
	*log_settings_get() = settings;
	log_targets_apply(errmsg, errmsg_len);
}

/*
 * XPath: /frr-logging:logging
 *
 * The logging is one object: the destinations are made from the whole
 * tree, frr-system's or frr-logging's, whichever holds it.
 */
static void logging_apply_finish(struct nb_cb_apply_finish_args *args)
{
	log_settings_apply_tree(args->tree, args->errmsg, args->errmsg_len);
}

void command_setup_early_logging(const char *dest, const char *level)
{
	int nlevel;
	const char *sep;
	int len;
	char type[8];

	if (level) {
		nlevel = log_level_match(level);

		if (nlevel == ZLOG_DISABLED) {
			fprintf(stderr, "invalid log level \"%s\"\n", level);
			exit(1);
		}
	} else
		nlevel = log_default_lvl;

	if (!dest)
		return;

	sep = strchr(dest, ':');
	len = sep ? (int)(sep - dest) : (int)strlen(dest);

	snprintfrr(type, sizeof(type), "%.*s", len, dest);

	if (strcmp(type, "stdout") == 0) {
		log_start.stdout_prio = nlevel;
		log_targets_apply(NULL, 0);
		return;
	}
	if (strcmp(type, "syslog") == 0) {
		log_start.syslog_prio = nlevel;
		log_targets_apply(NULL, 0);
		return;
	}
	if (strcmp(type, "file") == 0 && sep) {
		char errmsg[MAXPATHLEN + 64];

		sep++;
		/* the working directory of the start names a relative file */
		if (!log_file_path(sep, log_start.file.path, sizeof(log_start.file.path), errmsg,
				   sizeof(errmsg))) {
			fprintf(stderr, "Unable to set log file: %s\n", errmsg);
			return;
		}
		log_start.file.prio = nlevel;
		if (!log_targets_apply(errmsg, sizeof(errmsg))) {
			fprintf(stderr, "Unable to set log file: %s\n", errmsg);
			log_start.file.prio = ZLOG_DISABLED;
		}
		return;
	}
	if (strcmp(type, "monitor") == 0 && sep) {
		struct zlog_live_cfg cfg = {};
		unsigned long fd;
		char *endp;

		sep++;
		fd = strtoul(sep, &endp, 10);
		if (!*sep || *endp) {
			fprintf(stderr, "invalid monitor fd \"%s\"\n", sep);
			exit(1);
		}

		zlog_live_open_fd(&cfg, nlevel, fd);
		zlog_live_disown(&cfg);
		return;
	}

	fprintf(stderr, "invalid log target \"%s\" (\"%s\")\n", type, dest);
	exit(1);
}

/*
 * XPath: /frr-logging:logging/clear-cmdline-targets
 */
static int clear_cmdline_targets_rpc(struct nb_cb_rpc_args *args)
{
	clear_cmdline_targets();
	return NB_OK;
}


/*
 * frr-logging is one object below its container. The nodes below it are
 * listed for the commands that show them (frr_logging_cli_info), they take
 * no callbacks of their own.
 */
struct frr_yang_module_info frr_logging_nb_info = {
	.name = "frr-logging",
	.nodes = {
		{
			.xpath = "/frr-logging:clear-cmdline-targets",
			.cbs.rpc = clear_cmdline_targets_rpc,
		},
		{
			.xpath = "/frr-logging:logging",
			.cbs = {
				.flags = F_NB_CB_FINISH_OBJECT,
				.apply_finish = logging_apply_finish,
			},
		},
		{ .xpath = "/frr-logging:logging/stdout" },
		{ .xpath = "/frr-logging:logging/stdout/level" },
		{ .xpath = "/frr-logging:logging/syslog" },
		{ .xpath = "/frr-logging:logging/syslog/level" },
		{ .xpath = "/frr-logging:logging/file/filename" },
		{ .xpath = "/frr-logging:logging/file/level" },
		{ .xpath = "/frr-logging:logging/filtered-file/filename" },
		{ .xpath = "/frr-logging:logging/filtered-file/level" },
		{ .xpath = "/frr-logging:logging/filter-text" },
		{ .xpath = "/frr-logging:logging/daemon-file" },
		{ .xpath = "/frr-logging:logging/daemon-file/filename" },
		{ .xpath = "/frr-logging:logging/daemon-file/level" },
		{ .xpath = "/frr-logging:logging/facility" },
		{ .xpath = "/frr-logging:logging/record-priority" },
		{ .xpath = "/frr-logging:logging/record-severity" },
		{ .xpath = "/frr-logging:logging/timestamp-precision" },
		{ .xpath = "/frr-logging:logging/error-category" },
		{ .xpath = "/frr-logging:logging/unique-id" },
		{ .xpath = "/frr-logging:logging/immediate-mode" },
		{ .xpath = "/frr-logging:logging/uid-backtrace" },
		{ .xpath = NULL },
	},
};
