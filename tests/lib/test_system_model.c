// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * frr-system applied by lib, commit by commit, beside frr-host:
 * - the name, the domain and allow-reserved-ranges take effect, unset
 *   gives back the system's name, and a switch to frr-host's
 *   allow-reserved-ranges and back in one commit leaves the settings of
 *   the model that holds them;
 * - the logging is made from the whole tree: a log file with a severity
 *   and the timestamp precision, which also reaches the file of the start
 *   option --log file:, a path changed, the filtered file and its texts,
 *   the message options, command logging, and the file, stdout and the
 *   filtered file changed together in one commit;
 * - 'clear log cmdline-targets', frr-system's RPC clear-cmdline-targets,
 *   removes the start option's file and leaves the configuration's;
 * - the record format that 'show logging' prints and the live monitor
 *   sends is the configuration's also without a log file;
 * - allow-reserved-ranges as a validator reads it from a tree, for each
 *   state of the leaf of either model (unset, false, true): frr-system's
 *   when set, else frr-host's, never the value the process applied.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <sys/utsname.h>

#include "command.h"
#include "debug.h"
#include "frrevent.h"
#include "host_nb.h"
#include "lib_vty.h"
#include "log.h"
#include "log_vty.h"
#include "northbound.h"
#include "printfrr.h"
#include "system_model.h"
#include "vty.h"
#include "yang.h"
#include "zlog_live.h"
#include "zlog_targets.h"

static struct event_loop *master;

static const struct frr_yang_module_info *const modules[] = {
	&frr_system_nb_info,
};

static int failed;
static char dir[64];

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* Run an RPC of frr-system without input through its callback. */
static void rpc(const char *xpath)
{
	const struct nb_node *node = nb_node_find(xpath);
	char errmsg[BUFSIZ] = "";

	check(xpath,
	      node && node->cbs.rpc &&
		      nb_callback_rpc(node, xpath, NULL, NULL, errmsg, sizeof(errmsg)) == NB_OK);
}

/* Commit json as the whole configuration. */
static void commit(const char *json)
{
	struct nb_context context = { .client = NB_CLIENT_CLI };
	struct lyd_node *dnode = NULL;
	struct nb_config *candidate;
	char errmsg[BUFSIZ] = {};
	int ret;

	if (lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON, LYD_PARSE_STRICT,
			       LYD_VALIDATE_NO_STATE, &dnode)) {
		printf("   libyang refuses %s: %s\n", json, ly_last_errmsg());
		exit(1);
	}
	candidate = nb_config_new(dnode);
	ret = nb_candidate_commit(context, candidate, errmsg, sizeof(errmsg));
	if (ret != NB_OK && ret != NB_ERR_NO_CHANGES)
		printf("   refused: %s %s\n", nb_err_name(ret), errmsg);
	nb_config_free(candidate);
}

/* Commit the json of fmt, its arguments the test's directory. */
PRINTFRR(1, 2) static void commitf(const char *fmt, ...)
{
	char json[2048];
	va_list ap;

	va_start(ap, fmt);
	vsnprintfrr(json, sizeof(json), fmt, ap);
	va_end(ap);
	commit(json);
}

/* Whether the file target writes path at prio with precision ts. */
static bool file_is(const struct zlog_cfg_file *zcf, const char *name, int prio, int ts)
{
	char path[128];

	snprintfrr(path, sizeof(path), "%s/%s", dir, name);
	return zcf->prio_min == prio && zcf->filename && !strcmp(zcf->filename, path) &&
	       zcf->ts_subsec == ts;
}

static bool host_name_is(const char *name)
{
	return host.name && !strcmp(host.name, name);
}

static void host_cases(void)
{
	struct utsname names;

	uname(&names);
	commit("{\"frr-system:system\": {"
	       "\"name\": \"r1\", \"domain-name\": \"example.net\", \"allow-reserved-ranges\": true}}");
	check("host: name, domain and reserved ranges set",
	      host_name_is("r1") && host.domainname && !strcmp(host.domainname, "example.net") &&
		      host.allow_reserved_ranges);
	commit("{\"frr-system:system\": {\"name\": \"r2\", \"allow-reserved-ranges\": false}}");
	check("host: name changed, domain removed, reserved ranges set to the default",
	      host_name_is("r2") && !host.allow_reserved_ranges);
	commit("{\"frr-host:host\": {\"allow-reserved-ranges\": true}}");
	check("host: from frr-system to frr-host in one commit",
	      host_name_is(names.nodename) && host.allow_reserved_ranges);
	commit("{\"frr-system:system\": {\"name\": \"r3\"}}");
	check("host: from frr-host to frr-system in one commit", host_name_is("r3"));
	commit("{}");
	check("host: name removed gives back the system's", host_name_is(names.nodename));
}

/* The tree of json, validated (its defaults made), not committed. */
static struct lyd_node *tree(const char *json)
{
	struct lyd_node *dnode = NULL;

	if (lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON, LYD_PARSE_STRICT,
			       LYD_VALIDATE_NO_STATE, &dnode) ||
	    !dnode) {
		printf("   libyang refuses %s: %s\n", json, ly_last_errmsg());
		exit(1);
	}
	return dnode;
}

static void reserved_cases(void)
{
	static const char *const states[] = { NULL, "false", "true" };
	char json[256], name[128];
	struct lyd_node *dnode;
	bool want;

	for (size_t sys = 0; sys < array_size(states); sys++)
		for (size_t old = 0; old < array_size(states); old++) {
			snprintfrr(json, sizeof(json), "{%s%s%s%s%s%s%s}",
				   states[sys]
					   ? "\"frr-system:system\": {\"allow-reserved-ranges\": "
					   : "",
				   states[sys] ?: "", states[sys] ? "}" : "",
				   states[sys] && states[old] ? ", " : "",
				   states[old] ? "\"frr-host:host\": {\"allow-reserved-ranges\": "
					       : "",
				   states[old] ?: "", states[old] ? "}" : "");
			want = states[sys] ? !strcmp(states[sys], "true")
					   : states[old] && !strcmp(states[old], "true");
			dnode = tree(json);
			snprintfrr(name, sizeof(name),
				   "reserved ranges: frr-system %s, frr-host %s",
				   states[sys] ?: "unset", states[old] ?: "unset");
			/* the value the process applied is the opposite: not read */
			host.allow_reserved_ranges = !want;
			check(name, system_allow_reserved_ranges(dnode) == want);
			lyd_free_all(dnode);
		}
	host.allow_reserved_ranges = false;
}

#define SYS_LOGGING(body) "{\"frr-system:system\": {\"logging\": {" body "}}}"

static void logging_cases(void)
{
	char start[128], texts[256];

	snprintfrr(start, sizeof(start), "file:%s/start.log", dir);
	command_setup_early_logging(start, "informational");
	check("logging: the start option's file",
	      file_is(&zt_file_cmdline, "start.log", LOG_INFO, LOG_TIMESTAMP_PRECISION));

	commitf(SYS_LOGGING(
			"\"file\": {"
			"\"path\": \"%s/a.log\", \"severity\": \"warning\"}, \"timestamp-precision\": 6"),
		dir);
	check("logging: a log file with a severity and the precision",
	      file_is(&zt_file, "a.log", LOG_WARNING, 6));
	check("logging: the precision reaches the start option's file",
	      file_is(&zt_file_cmdline, "start.log", LOG_INFO, 6));

	commitf(SYS_LOGGING(
			"\"file\": {"
			"\"path\": \"%s/b.log\"}, \"timestamp-precision\": 6, \"record-priority\": true, \"error-category\": false, \"unique-id\": false, \"commands\": true"),
		dir);
	check("logging: the path changed, the severity at its default",
	      file_is(&zt_file, "b.log", LOG_DEBUG, 6) && zt_file.record_priority);
	check("logging: record priority reaches the start option's file",
	      zt_file_cmdline.record_priority);
	check("logging: the message options and command logging",
	      !zlog_get_prefix_ec() && !zlog_get_prefix_xid() && vty_log_commands);

	commitf(SYS_LOGGING("\"file\": {\"path\": \"%s/b.log\"}, \"filtered-file\": {"
			    "\"path\": \"%s/f.log\", \"debug-text\": [\"alpha\", \"beta\"]}"),
		dir, dir);
	zlog_filter_dump(texts, sizeof(texts));
	check("logging: the filtered file and its texts",
	      file_is(&zt_filterfile.parent, "f.log", LOG_DEBUG, 0) && strstr(texts, "alpha") &&
		      strstr(texts, "beta"));
	check("logging: options removed take their defaults",
	      zlog_get_prefix_ec() && zlog_get_prefix_xid() && !vty_log_commands &&
		      !zt_file.record_priority && zt_file_cmdline.ts_subsec == 0);

	commitf(SYS_LOGGING("\"file\": {\"path\": \"%s/c.log\"}, \"stdout\": {"
			    "}, \"timestamp-precision\": 3"),
		dir);
	texts[0] = '\0';
	zlog_filter_dump(texts, sizeof(texts));
	check("logging: the file and stdout made, the filtered file removed in one commit",
	      file_is(&zt_file, "c.log", LOG_DEBUG, 3) &&
		      zt_filterfile.parent.prio_min == ZLOG_DISABLED && !texts[0] &&
		      zt_stdout_file.prio_min == LOG_DEBUG);

	commitf(SYS_LOGGING("\"file\": {\"path\": \"%s/a.log\", \"severity\": \"error\"}"), dir);
	check("logging: the file's severity set, stdout removed in one commit",
	      file_is(&zt_file, "a.log", LOG_ERR, 0) && zt_stdout_file.prio_min == ZLOG_DISABLED);

	rpc("/frr-system:clear-cmdline-targets");
	check("logging: clear removes the start option's file",
	      zt_file_cmdline.prio_min == ZLOG_DISABLED);
	check("logging: clear leaves the configuration's file",
	      file_is(&zt_file, "a.log", LOG_ERR, 0));

	commit("{}");
	check("logging: all removed",
	      zt_file.prio_min == ZLOG_DISABLED && zt_file_cmdline.prio_min == ZLOG_DISABLED);
}

/* What 'show logging' prints, NULL when it fails. Free with XFREE(MTYPE_TMP). */
static char *show_logging(void)
{
	struct vty *vty = vty_new();
	char *out = NULL;

	vty->type = VTY_TERM;
	vty->node = ENABLE_NODE;
	if (cmd_execute(vty, "show logging", NULL, 0) == CMD_SUCCESS)
		out = buffer_getstr(vty->obuf);
	vty_close(vty);
	return out;
}

/* Whether 'show logging' prints every line of lines. */
static bool shows(const char *const lines[])
{
	char *out = show_logging();
	bool ok = out != NULL;

	for (; ok && *lines; lines++)
		ok = strstr(out, *lines) != NULL;
	if (!ok)
		printf("   show logging:\n%s\n", out ? out : "(failed)");
	XFREE(MTYPE_TMP, out);
	return ok;
}

/* The precision of a message the live monitor sends, -1 for none. */
static int live_precision(void)
{
	struct zlog_live_cfg live = {};
	union {
		struct zlog_live_hdr hdr;
		char buf[4096];
	} msg;
	int sockets[2];
	ssize_t len;

	if (socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sockets))
		return -1;
	zlog_live_open_fd(&live, LOG_DEBUG, sockets[1]);
	zlog_info("a message for the live monitor");
	len = recv(sockets[0], &msg, sizeof(msg), MSG_DONTWAIT);
	zlog_live_close(&live);
	close(sockets[0]);
	return len >= (ssize_t)sizeof(msg.hdr) ? msg.hdr.ts_subsec : -1;
}

/*
 * The record format is the configuration's whatever file the daemon logs
 * to: here only the start option's file, none of the configuration.
 */
static void record_format_cases(void)
{
	char start[128];

	snprintfrr(start, sizeof(start), "file:%s/start.log", dir);
	command_setup_early_logging(start, "informational");

	commit(SYS_LOGGING(
		"\"timestamp-precision\": 6, \"record-priority\": true, \"record-severity\": true"));
	check("record format: frr-system's without a log file, shown",
	      shows((const char *const[]){ "Timestamp precision: 6", "Record priority: enabled",
					   "Record severity: enabled", NULL }));
	check("record format: frr-system's without a log file, the live monitor's",
	      live_precision() == 6);
	check("record format: frr-system's without a log file, the start option's file",
	      file_is(&zt_file_cmdline, "start.log", LOG_INFO, 6));

	commit(SYS_LOGGING("\"timestamp-precision\": 3"));
	check("record format: changed without a log file, shown",
	      shows((const char *const[]){ "Timestamp precision: 3", "Record priority: disabled",
					   "Record severity: disabled", NULL }));
	check("record format: changed without a log file, the live monitor's",
	      live_precision() == 3);

	commit("{}");
	clear_cmdline_targets();
}

int main(int argc, char **argv)
{
	snprintfrr(dir, sizeof(dir), "/tmp/test_system_model.XXXXXX");
	if (!mkdtemp(dir)) {
		perror("mkdtemp");
		return 1;
	}

	master = event_master_create(NULL);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	nb_init(master, modules, array_size(modules), false);

	host_cases();
	logging_cases();
	record_format_cases();
	reserved_cases();

	printf("end.\n");

	for (const char *const *name = (const char *const[]){ "a.log", "b.log", "c.log", "f.log",
							      "start.log", NULL };
	     *name; name++) {
		char path[128];

		snprintfrr(path, sizeof(path), "%s/%s", dir, *name);
		unlink(path);
	}
	rmdir(dir);

	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return failed;
}
