// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which files are read for a load (vtysh/vtysh_input.h), the bytes that a load
 * gets of them, and what vtysh --check-format says of each: its exit status and
 * its lines on standard error.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <fcntl.h>
#include <sys/stat.h>

#include "command.h"
#include "memory.h"
#include "printfrr.h"
#include "vtysh/vtysh_input.h"

#define LINES	"interface lo\n"
#define SECTION "yang-config json\n"
#define OLD	"{\"frr-route-map:lib\": {}}\n"
#define NEW	"{\"frr-policy:policy\": {}}\n"

static const struct input_case {
	const char *what;
	/* NULL: it is not there */
	const char *text;
	/* 0: that of the string */
	size_t len;
	/* comment lines in front of text */
	unsigned int lines_before;
	/* it opens and does not read */
	bool directory;
	enum vtysh_input_answer answer;
	int status;
	/* what is said, NULL: nothing */
	const char *says;
} cases[] = {
	{ "lines", LINES },
	{ "an empty file", "" },
	{ "a policy of today", LINES SECTION NEW },
	{ "a file longer than the first buffer", LINES SECTION NEW, .lines_before = 5000 },
	{ "an old policy", LINES SECTION OLD, .answer = VTYSH_INPUT_OLD_FORMAT,
	  .status = CMD_WARNING_CONFIG_FAILED,
	  .says = "% frr.conf: routing policy in the format before /policy (\"frr-route-map:lib\" in line 3). Nothing of it was loaded.\n"
		  "Convert it with: frr-convert frr.conf\n" },
	{ "an old policy behind the first buffer", LINES SECTION OLD, .lines_before = 5000,
	  .answer = VTYSH_INPUT_OLD_FORMAT, .status = CMD_WARNING_CONFIG_FAILED,
	  .says = "% frr.conf: routing policy in the format before /policy (\"frr-route-map:lib\" in line 5003). Nothing of it was loaded.\n"
		  "Convert it with: frr-convert frr.conf\n" },
	{ "no file", NULL, .answer = VTYSH_INPUT_NOT_READ, .status = CMD_ERR_NO_FILE,
	  .says = "% Can't open configuration file frr.conf due to 'No such file or directory'.\n" },
	{ "a file that does not read", NULL, .directory = true, .answer = VTYSH_INPUT_NOT_READ,
	  .status = CMD_WARNING_CONFIG_FAILED,
	  .says = "% Could not read the configuration file frr.conf: Is a directory\n" },
	{ "a file with a NUL byte", LINES "\0\n", 15, .answer = VTYSH_INPUT_NOT_READ,
	  .status = CMD_WARNING_CONFIG_FAILED,
	  .says = "% Could not read the configuration file frr.conf: it holds a NUL byte\n" },
};

/* in a directory of its own */
static const char path[] = "frr.conf", errors[] = "errors";

/* The file at path, and its bytes. */
static char *put_file(const struct input_case *one, size_t *len)
{
	const size_t text_len = one->len ?: strlen(one->text ?: "");
	char *data = XCALLOC(MTYPE_TMP, one->lines_before * 2 + text_len + 1);
	FILE *fp;

	*len = one->lines_before * 2 + text_len;
	if (one->directory)
		assert(!mkdir(path, 0700));
	if (!one->text)
		return data;
	for (unsigned int i = 0; i < one->lines_before; i++)
		memcpy(data + i * 2, "!\n", 2);
	memcpy(data + one->lines_before * 2, one->text, text_len);
	fp = fopen(path, "w");
	assert(fp);
	assert(fwrite(data, 1, *len, fp) == *len);
	assert(!fclose(fp));
	return data;
}

/* What the check writes to standard error, which is a file meanwhile. */
static enum vtysh_input_answer check_said(char *said, size_t size)
{
	enum vtysh_input_answer answer;
	int saved = dup(STDERR_FILENO), fd = open(errors, O_RDWR | O_CREAT | O_TRUNC, 0600);
	ssize_t len;

	assert(saved >= 0 && fd >= 0);
	assert(dup2(fd, STDERR_FILENO) >= 0);
	answer = vtysh_input_check(path);
	fflush(stderr);
	assert(dup2(saved, STDERR_FILENO) >= 0);
	len = pread(fd, said, size - 1, 0);
	assert(len >= 0);
	said[len] = '\0';
	close(fd);
	close(saved);
	return answer;
}

static bool case_holds(const struct input_case *one)
{
	struct vtysh_input in = {};
	char said[2048], *data, *again;
	enum vtysh_input_answer answer;
	size_t len;
	bool ok;
	FILE *fp;
	int status;

	data = put_file(one, &len);
	answer = check_said(said, sizeof(said));
	ok = answer == one->answer && strmatch(said, one->says ?: "");
	if (!ok)
		printf("  %s: answer %d, said \"%s\"\n", one->what, answer, said);

	status = vtysh_input_read(path, &in);
	if (status != one->status || in.answer != one->answer || !!in.data != !status) {
		printf("  %s: read as %d with answer %d\n", one->what, status, in.answer);
		ok = false;
	}
	if (!status) {
		again = XCALLOC(MTYPE_TMP, len + 1);
		fp = vtysh_input_open(&in);
		assert(fp);
		if (in.len != len || fread(again, 1, len + 1, fp) != len ||
		    memcmp(again, data, len)) {
			printf("  %s: %zu other bytes\n", one->what, in.len);
			ok = false;
		}
		fclose(fp);
		XFREE(MTYPE_TMP, again);
	}
	XFREE(MTYPE_TMP, in.data);
	XFREE(MTYPE_TMP, data);
	remove(path);
	return ok;
}

int main(int argc, char **argv)
{
	const char *tmp = getenv("TMPDIR");
	char dir[MAXPATHLEN];
	int failed = 0;

	snprintfrr(dir, sizeof(dir), "%s/vtysh-input-XXXXXX", tmp ? tmp : "/tmp");
	assert(mkdtemp(dir));
	assert(!chdir(dir));
	for (size_t i = 0; i < array_size(cases); i++) {
		if (case_holds(&cases[i])) {
			printf("%s: OK\n", cases[i].what);
		} else {
			printf("%s: failed!\n", cases[i].what);
			failed = 1;
		}
	}
	remove(errors);
	rmdir(dir);
	return failed;
}
