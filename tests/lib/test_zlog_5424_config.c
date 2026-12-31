// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The configuration of the extended log targets (lib/zlog_5424_cli.c): what
 * a daemon writes for a target is what its file reader takes, and makes the
 * same target again. A file that a target creates has the mode of the target.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <sys/stat.h>

#include "buffer.h"
#include "command.h"
#include "debug.h"
#include "frrevent.h"
#include "lib_vty.h"
#include "memory.h"
#include "printfrr.h"
#include "vty.h"

#define MAX_LINES 8

/* The lines below a target, each as it is written. */
static const struct {
	const char *name;
	const char *lines[MAX_LINES];
} targets[] = {
	{ "no destination", {} },
	{ "a file", { "destination file /nowhere/a.log" } },
	{ "a file of a user",
	  { "destination file /nowhere/a.log create user root group root mode 0640" } },
	{ "a file with a mode", { "destination file /nowhere/a.log create mode 0644" } },
	{ "a file that is there", { "destination file /nowhere/a.log no-create format rfc3164" } },
	{ "a pipe", { "destination fifo /nowhere/a.pipe format local-syslogd" } },
	{ "a pipe of a user",
	  { "destination fifo /nowhere/a.pipe create user root group root mode 0640" } },
	{ "a unix socket", { "destination unix /nowhere/a.sock format rfc5424" } },
	{ "a unix socket of the journal", { "destination unix /nowhere/a.sock format journald" } },
	{ "the journal", { "destination journald" } },
	{ "syslog", { "destination syslog" } },
	{ "syslog in the new format", { "destination syslog supports-rfc5424" } },
	{ "the output", { "destination stdout" } },
	{ "the error output", { "destination stderr format rfc3164" } },
	{ "a descriptor", { "destination fd 9" } },
	{ "a descriptor of the environment", { "destination fd envvar LOG_FD format rfc3164" } },
	{ "the metadata",
	  { "destination file /nowhere/a.log", "priority warnings", "facility local3",
	    "structured-data code-location", "structured-data version",
	    "no structured-data unique-id", "no structured-data error-category",
	    "structured-data format-args" } },
	{ "the time",
	  { "destination file /nowhere/a.log", "timestamp precision 3", "timestamp local-time" } },
};

static const char *const priorities[] = {
	"emergencies", "alerts",	"critical",	 "errors",
	"warnings",    "notifications", "informational",
};

static const char *const facilities[] = {
	"kern",	  "user",   "mail",   "auth",	"syslog", "lpr",    "news",   "uucp",	"cron",
	"local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7",
};

static int failed;
static struct vty *vty;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* What the vty printed since the last call, to free with XFREE(MTYPE_TMP) */
static char *output(void)
{
	char *out = buffer_getstr(vty->obuf);

	buffer_reset(vty->obuf);
	return out;
}

/*
 * Run the lines as a daemon's file reader does. A target is opened when its
 * node is left, which no text here does.
 */
static bool load(char *text)
{
	unsigned int line = 0;
	char *out;
	FILE *fp;
	int ret;

	vty->node = CONFIG_NODE;
	fp = fmemopen(text, strlen(text), "r");
	if (!fp) {
		perror("fmemopen");
		exit(1);
	}
	ret = config_from_file(vty, fp, &line);
	fclose(fp);
	vty->node = CONFIG_NODE;
	out = output();
	if (ret != CMD_SUCCESS || *out)
		printf("   result %d at line %u of:\n%s   it says: %s\n", ret, line, text, out);
	XFREE(MTYPE_TMP, out);
	return ret == CMD_SUCCESS;
}

static char *written(void)
{
	struct cmd_node *node = vector_lookup(cmdvec, EXTLOG_NODE);

	node->config_write(vty);
	return output();
}

static bool removed(void)
{
	char line[] = "no log extended-syslog probe\n";
	char *out;
	bool ok;

	ok = load(line);
	out = written();
	ok = ok && !*out;
	XFREE(MTYPE_TMP, out);
	return ok;
}

/* A target of these lines is written with each of them, and read again as the same. */
static bool round_trip(const char *const *lines, size_t n)
{
	char text[1024] = "log extended-syslog probe\n", line[256];
	char *first, *second;
	bool ok;

	for (size_t i = 0; i < n && lines[i]; i++) {
		snprintfrr(line, sizeof(line), " %s\n", lines[i]);
		strlcat(text, line, sizeof(text));
	}
	ok = load(text);
	first = written();
	if (strncmp(first, text, strcspn(text, "\n") + 1)) {
		printf("   the target is written as: %s", first);
		ok = false;
	}
	for (size_t i = 0; i < n && lines[i]; i++) {
		snprintfrr(line, sizeof(line), " %s\n", lines[i]);
		if (strstr(first, line))
			continue;
		printf("   not written: %s", line);
		ok = false;
	}
	ok = removed() && ok;
	ok = load(first) && ok;
	second = written();
	if (strcmp(first, second)) {
		printf("   written first:\n%s   and then:\n%s", first, second);
		ok = false;
	}
	XFREE(MTYPE_TMP, first);
	XFREE(MTYPE_TMP, second);
	return removed() && ok;
}

static bool each_word(const char *command, const char *const *words, size_t n)
{
	bool ok = true;

	for (size_t i = 0; i < n; i++) {
		char line[64];
		const char *const lines[] = { line };

		snprintfrr(line, sizeof(line), "%s %s", command, words[i]);
		ok = round_trip(lines, 1) && ok;
	}
	return ok;
}

/* The file of a target is there once its node is left. */
static bool creates_file(void)
{
	char dir[] = "/tmp/test_zlog_5424.XXXXXX", path[64], text[256];
	struct stat st;
	bool ok;

	if (!mkdtemp(dir)) {
		perror("mkdtemp");
		exit(1);
	}
	snprintfrr(path, sizeof(path), "%s/a.log", dir);
	snprintfrr(text, sizeof(text),
		   "log extended-syslog probe\n destination file %s create mode 0640\nexit\n",
		   path);
	ok = load(text);
	if (stat(path, &st)) {
		perror(path);
		ok = false;
	} else if ((st.st_mode & 0777) != 0640) {
		printf("   the mode of the file: %04o\n", st.st_mode & 0777);
		ok = false;
	}
	ok = removed() && ok;
	unlink(path);
	rmdir(dir);
	return ok;
}

int main(int argc, char **argv)
{
	struct event_loop *master = event_master_create(NULL);

	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(master, false);
	lib_cmd_init();
	debug_init();

	setvbuf(stdout, NULL, _IOLBF, 0);
	vty = vty_new();
	vty->type = VTY_FILE;
	vty->wfd = -1;
	vty->vty_buf_threshold = SIZE_MAX;

	for (size_t i = 0; i < array_size(targets); i++) {
		char name[128];

		snprintfrr(name, sizeof(name), "a written target is read again: %s",
			   targets[i].name);
		check(name, round_trip(targets[i].lines, MAX_LINES));
	}
	check("a written target is read again: each priority",
	      each_word("priority", priorities, array_size(priorities)));
	check("a written target is read again: each facility",
	      each_word("facility", facilities, array_size(facilities)));
	check("a target creates its file with its mode", creates_file());
	return failed;
}
