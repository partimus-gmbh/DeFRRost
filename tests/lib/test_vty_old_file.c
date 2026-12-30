// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What a daemon does with the lines of its configuration file, at its start
 * and at a reload, whatever the file is: read, read in part, not there, or with
 * a routing policy in the format before /policy. No line of the last one is run,
 * in front of its section or not, and none of a file that was not read whole. A
 * reload leaves what runs unless the file is there, was read whole and is not
 * refused.
 *
 * fmemopen() and fread() below take the place of libc's for libfrr, and fail
 * when asked to.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <dlfcn.h>
#include <sys/stat.h>

#include "command.h"
#include "debug.h"
#include "frrevent.h"
#include "lib_vty.h"
#include "northbound.h"
#include "policy_file.h"
#include "printfrr.h"
#include "vty.h"
#include "zlog.h"

#define LINES	"probe a\nprobe b\n"
#define SECTION "yang-config json\n"
#define OLD	"{\"frr-route-map:lib\": {\"route-map\": [{\"name\": \"A\"}]}}\n"
#define CUT_SAID "/ldpd.conf after line 1, nothing of it is run: Bad file descriptor"
#define NEW	"{\"frr-policy:policy\": {\"policy-statement\": [{\"name\": \"A\"}]}}\n"

enum place {
	PLACE_FILE,
	/* the file is not there, its backup is */
	PLACE_BACKUP,
	PLACE_NOWHERE,
	/* it opens and does not read */
	PLACE_DIRECTORY,
	/* it reads until the middle of its second line */
	PLACE_CUT,
	/* it reads, and there is no stream over what was read */
	PLACE_NO_STREAM,
};

struct file_case {
	const char *what;
	const char *text;
	/* 0: that of the string */
	size_t len;
	enum place place;
	/* the lines that are run */
	const char *lines;
	enum policy_file_answer answer;
	/* in the log of an old file, and of one that is not read */
	const char *said;
};

static const struct file_case cases[] = {
	{ "lines alone", LINES, .lines = " a b" },
	{ "a file without its last line end", "probe a\nprobe b", .lines = " a b" },
	{ "an empty file", "" },
	{ "a policy behind the lines", LINES SECTION NEW, .lines = " a b" },
	{ "an old name in a line in front of the section",
	  "! \"import-route-map\": \"A\"\n" LINES SECTION NEW, .lines = " a b" },
	{ "a NUL byte in a line", "probe a\0 c\nprobe b\n", 19, .lines = " a b" },
	{ "no file", .place = PLACE_NOWHERE, .answer = POLICY_FILE_NOT_THERE },
	{ "a file that does not read", .place = PLACE_DIRECTORY, .answer = POLICY_FILE_NOT_READ,
	  .said = "/ldpd.conf after line 0, nothing of it is run: Is a directory" },
	{ "a file that reads in part", LINES, .place = PLACE_CUT, .answer = POLICY_FILE_NOT_READ,
	  .said = CUT_SAID },
	{ "a file with an old policy that reads in part", LINES SECTION OLD, .place = PLACE_CUT,
	  .answer = POLICY_FILE_NOT_READ, .said = CUT_SAID },
	{ "a file without a stream", LINES, .place = PLACE_NO_STREAM,
	  .answer = POLICY_FILE_NOT_READ, .said = "/ldpd.conf: Cannot allocate memory" },
	{ "a backup", LINES, .place = PLACE_BACKUP, .lines = " a b" },
	{ "an old policy behind the lines", LINES SECTION OLD, .answer = POLICY_FILE_OLD_FORMAT,
	  .said = "(\"frr-route-map:lib\" in line 4)" },
	{ "an old policy without a line", SECTION "\n" OLD, .answer = POLICY_FILE_OLD_FORMAT,
	  .said = "(\"frr-route-map:lib\" in line 3)" },
	{ "an old policy in the backup", LINES SECTION OLD, .place = PLACE_BACKUP,
	  .answer = POLICY_FILE_OLD_FORMAT, .said = "(\"frr-route-map:lib\" in line 4)" },
};

static char dir[MAXPATHLEN], path[MAXPATHLEN + 16], saved[MAXPATHLEN + 32];
/* what happened, in its order */
static char trace[256];
static char logged[4096];
static bool no_stream;
/* what the next file gives before it fails, 0: all of it */
static size_t cut;

FILE *fmemopen(void *buf, size_t size, const char *mode)
{
	static FILE *(*real)(void *, size_t, const char *);

	if (!real)
		real = dlsym(RTLD_NEXT, "fmemopen");
	if (!no_stream)
		return real(buf, size, mode);
	errno = ENOMEM;
	return NULL;
}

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

DEFUN_HIDDEN(probe, probe_cmd,
	     "probe WORD",
	     "Write down that this line ran\n"
	     "Its name\n")
{
	strlcat(trace, " ", sizeof(trace));
	strlcat(trace, argv[1]->arg, sizeof(trace));
	return CMD_SUCCESS;
}

static void before(void)
{
	strlcat(trace, " before", sizeof(trace));
}

static void after(void)
{
	strlcat(trace, " after", sizeof(trace));
}

static void catch_log(struct zlog_target *target, struct zlog_msg *msgs[], size_t count)
{
	size_t len;
	const char *text;

	for (size_t i = 0; i < count; i++) {
		text = zlog_msg_text(msgs[i], &len);
		snprintfrr(logged + strlen(logged), sizeof(logged) - strlen(logged), "%.*s\n",
			   (int)len, text);
	}
}

static void put_file(const struct file_case *one)
{
	const size_t len = one->len ?: strlen(one->text ?: "");
	FILE *fp;

	switch (one->place) {
	case PLACE_NOWHERE:
		return;
	case PLACE_DIRECTORY:
		assert(!mkdir(path, 0700));
		return;
	case PLACE_FILE:
	case PLACE_BACKUP:
	case PLACE_NO_STREAM:
	case PLACE_CUT:
		break;
	}
	fp = fopen(one->place == PLACE_BACKUP ? saved : path, "w");
	assert(fp);
	assert(fwrite(one->text, 1, len, fp) == len);
	assert(!fclose(fp));
}

static bool ran(const struct file_case *one, const char *how, const char *want)
{
	if (strmatch(trace, want))
		return true;
	printf("   %s, %s: \"%s\" in place of \"%s\"\n", one->what, how, trace, want);
	return false;
}

/* what is said names the file, and is said for a refused file and an unread one alone */
static bool said(const struct file_case *one)
{
	const bool refused = one->answer == POLICY_FILE_OLD_FORMAT;
	const char *old = "routing policy in the format before /policy";
	bool ok = refused == !!strstr(logged, old);

	if (refused)
		ok = ok && strstr(logged, path) && strstr(logged, "Convert it with: ");
	if (one->said)
		ok = ok && strstr(logged, one->said);
	if (!ok)
		printf("   %s: said \"%s\"\n", one->what, logged);
	return ok;
}

/* A backup takes the place of its file unless it is refused, which leaves both as they were. */
static bool placed(const struct file_case *one, const char *how)
{
	const bool refused = one->answer == POLICY_FILE_OLD_FORMAT;
	bool ok;

	if (one->place != PLACE_BACKUP)
		return true;
	ok = !access(saved, F_OK) && !access(path, F_OK) == !refused;
	if (refused)
		ok = ok && strstr(logged, saved) && !strstr(logged, "can't open");
	if (!ok)
		printf("   %s, %s: the file is %sthere, said \"%s\"\n", one->what, how,
		       access(path, F_OK) ? "not " : "", logged);
	return ok;
}

static bool case_holds(const struct file_case *one)
{
	const char *lines = one->lines ?: "";
	const size_t part = one->place == PLACE_CUT ? strlen("probe a\nprob") : 0;
	const bool again = one->answer == POLICY_FILE_READ;
	enum policy_file_answer answer;
	char around[256] = "";
	bool ok;

	put_file(one);
	no_stream = one->place == PLACE_NO_STREAM;
	trace[0] = logged[0] = '\0';
	cut = part;
	answer = vty_load_config(NULL, path, NULL);
	ok = ran(one, "a start", lines) & said(one) & placed(one, "a start");
	if (answer != one->answer) {
		printf("   %s: answer %d\n", one->what, answer);
		ok = false;
	}

	if (again)
		snprintfrr(around, sizeof(around), " before%s after", lines);
	trace[0] = logged[0] = '\0';
	cut = part;
	vty_reload_config(path, NULL, before, after);
	ok &= ran(one, "a reload", around) & said(one) & placed(one, "a reload");
	if (!!strstr(logged, "what runs stays") == again) {
		printf("   %s, a reload: said \"%s\"\n", one->what, logged);
		ok = false;
	}

	trace[0] = '\0';
	cut = part;
	vty_reload_config(path, NULL, NULL, NULL);
	ok &= ran(one, "a reload with nothing around it", lines);

	/* false is what lets a daemon look for a backup */
	trace[0] = '\0';
	cut = part;
	ok &= vty_read_config(NULL, path, NULL) == (one->answer != POLICY_FILE_NOT_THERE);
	no_stream = false;

	remove(path);
	remove(saved);
	return ok;
}

static int failed;

static void check(const char *what, bool ok)
{
	printf("%s: %s\n", what, ok ? "OK" : "failed!");
	if (!ok)
		failed++;
}

int main(int argc, char **argv)
{
	struct event_loop *master = event_master_create(NULL);
	struct zlog_target *target;
	char cwd[MAXPATHLEN - 32];
	bool ok = true;

	assert(getcwd(cwd, sizeof(cwd)));
	snprintfrr(dir, sizeof(dir), "%s/test_vty_old_file.XXXXXX", cwd);
	assert(mkdtemp(dir));
	snprintfrr(path, sizeof(path), "%s/ldpd.conf", dir);
	snprintfrr(saved, sizeof(saved), "%s%s", path, CONF_BACKUP_EXT);

	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	nb_init(master, NULL, 0, false);
	install_element(CONFIG_NODE, &probe_cmd);

	target = zlog_target_clone(MTYPE_TMP, NULL, sizeof(*target));
	target->prio_min = LOG_DEBUG;
	target->logfn = catch_log;
	zlog_target_replace(NULL, target);

	for (size_t i = 0; i < array_size(cases); i++)
		ok &= case_holds(&cases[i]);
	check("no line of an old file is run and what runs stays", ok);

	zlog_target_free(MTYPE_TMP, zlog_target_replace(target, NULL));
	rmdir(dir);
	vty_terminate();
	nb_terminate();
	cmd_terminate();
	event_master_free(master);
	return failed;
}
