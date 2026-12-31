// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Whether a daemon goes on behind its configuration file (frr_config_fork()):
 * with one that it reads, an empty one too, and without one. A file with a routing
 * policy in the format before /policy ends it before its first line, and so does a
 * backup in that format, and a file that is there and cannot be read whole. The
 * backup takes the place of a file that is not there, never of another one.
 *
 * fread() below takes the place of libc's for libfrr, and fails when asked to.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <dlfcn.h>
#include <sys/stat.h>
#include <sys/wait.h>

#include "command.h"
#include "debug.h"
#include "frrevent.h"
#include "lib_vty.h"
#include "libfrr.h"
#include "northbound.h"
#include "printfrr.h"
#include "lib/version.h"
#include "vty.h"

#include "tests/helpers/c/fork_alone.h"

/* clang-format off */
FRR_DAEMON_INFO(test_frr_config_read, TEST,
	.proghelp = "A daemon and its configuration file.",
);
/* clang-format on */

#define READ	"probe a\n"
#define SAVED	"probe b\n"
#define SECTION "yang-config json\n"
#define OLD	"{\"frr-route-map:lib\": {\"route-map\": [{\"name\": \"A\"}]}}\n"

static const struct config_case {
	const char *what;
	/* NULL: not there */
	const char *file;
	const char *backup;
	/* the lines that are run, then "." for a daemon that goes on */
	const char *trace;
	int status;
	/* the octets that the file gives before it fails, 0: all of them */
	size_t cut;
} cases[] = {
	{ "a daemon goes on with a file that it reads", READ, NULL, "a.", 0 },
	{ "its backup is not read beside the file", READ, SAVED, "a.", 0 },
	{ "it goes on without a file", NULL, NULL, ".", 0 },
	{ "it goes on with an empty file", "", NULL, ".", 0 },
	{ "a file that reads in part ends it, with no line run", READ READ, NULL, "", 1, 10 },
	{ "no backup takes the place of a file that reads in part", READ READ, SAVED, "", 1, 10 },
	{ "the backup is read in place of a file that is not there", NULL, SAVED, "b.", 0 },
	{ "a file in the old format ends it, with no line run", READ SECTION OLD, NULL, "", 1 },
	{ "no backup takes the place of a file in the old format", READ SECTION OLD, SAVED, "", 1 },
	{ "a backup in the old format ends it, with no line run", NULL, SAVED SECTION OLD, "", 1 },
};

static char dir[MAXPATHLEN], file[MAXPATHLEN + 16], backup[MAXPATHLEN + 16];
static int trace_fd;
static size_t cut;

size_t fread(void *buf, size_t size, size_t n, FILE *fp)
{
	static size_t (*real)(void *, size_t, size_t, FILE *);
	size_t got;

	if (!real)
		real = dlsym(RTLD_NEXT, "fread");
	if (!cut || size != 1)
		return real(buf, size, n, fp);
	setvbuf(fp, NULL, _IONBF, 0);
	got = real(buf, 1, cut, fp);
	cut = 0;
	/* each read behind this one fails */
	close(fileno(fp));
	return got;
}

static void traced(const char *what)
{
	if (write(trace_fd, what, strlen(what)) < 0)
		_exit(3);
}

DEFUN (probe,
       probe_cmd,
       "probe WORD",
       "A line of the test\n"
       "Its word\n")
{
	traced(argv[1]->arg);
	return CMD_SUCCESS;
}

static int goes_on(struct event_loop *loop)
{
	traced(".");
	return 0;
}

static void put(const char *path, const char *text)
{
	FILE *out;

	unlink(path);
	if (!text)
		return;
	out = fopen(path, "w");
	if (!out || fputs(text, out) < 0 || fclose(out))
		printf("  %s: %s\n", path, safe_strerror(errno));
}

/* The start of the daemon up to the end of its configuration, which -C ends the process at. */
static void daemon_run(char **argv)
{
	struct event_loop *master;

	frr_preinit(&test_frr_config_read_di, 1, argv);
	test_frr_config_read_di.dryrun = true;
	test_frr_config_read_di.config_file = file;
	test_frr_config_read_di.backup_config_file = backup;
	master = event_master_create(NULL);
	cmd_init(1);
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	nb_init(master, NULL, 0, false);
	install_element(CONFIG_NODE, &probe_cmd);
	hook_register(frr_config_post, goes_on);
	frr_config_fork();
	_exit(2);
}

static bool case_holds(const struct config_case *one, char **argv)
{
	char trace[64] = "";
	int fds[2], status = 0;
	ssize_t len;
	pid_t child;
	bool ok;

	put(file, one->file);
	put(backup, one->backup);
	fflush(stdout);
	if (pipe(fds))
		return false;
	child = fork_alone();
	if (child == 0) {
		close(fds[0]);
		trace_fd = fds[1];
		cut = one->cut;
		daemon_run(argv);
	}
	close(fds[1]);
	len = read(fds[0], trace, sizeof(trace) - 1);
	/* each write is one of the lines, and the end of the process is the end */
	while (len > 0 && strlen(trace) < sizeof(trace) - 1)
		len = read(fds[0], trace + strlen(trace), sizeof(trace) - 1 - strlen(trace));
	close(fds[0]);
	ok = child > 0 && waitpid(child, &status, 0) == child && WIFEXITED(status) &&
	     WEXITSTATUS(status) == one->status && strmatch(trace, one->trace);
	if (!ok)
		printf("  \"%s\", status 0x%x\n", trace, status);
	return ok;
}

int main(int argc, char **argv)
{
	const char *tmp = getenv("TMPDIR");
	int failed = 0;

	snprintfrr(dir, sizeof(dir), "%s/frr-config-read-XXXXXX", tmp ? tmp : "/tmp");
	if (!mkdtemp(dir)) {
		printf("%s: %s\n", dir, safe_strerror(errno));
		return 1;
	}
	snprintfrr(file, sizeof(file), "%s/testd.conf", dir);
	snprintfrr(backup, sizeof(backup), "%s/backup.conf", dir);
	for (size_t i = 0; i < array_size(cases); i++) {
		bool ok = case_holds(&cases[i], argv);

		printf("%s: %s\n", cases[i].what, ok ? "OK" : "failed");
		failed |= !ok;
	}
	put(file, NULL);
	put(backup, NULL);
	rmdir(dir);
	return failed;
}
