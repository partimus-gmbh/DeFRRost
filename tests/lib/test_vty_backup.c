// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * vty_open_config() with a configuration file that is not there and a
 * backup FILE.sav that is: the backup becomes the configuration whole or
 * not at all.
 *
 * write() and close() below take the place of libc's for libfrr. They
 * misbehave for the copy's destination only (the one regular file open for
 * writing), the way a file system may:
 * - a write takes a part of a chunk and the next one takes the rest
 * - a write takes a part of a chunk and the next one fails
 * - a write is interrupted by a signal before it took anything
 * - a write fails
 * - close() reports that data was lost
 *
 * After each case the test prints whether a configuration was opened, what
 * the primary path holds, whether the backup is as it was and how many
 * other files were left behind.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <dirent.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <sys/stat.h>

#include "command.h"
#include "printfrr.h"
#include "vty.h"

enum fault {
	FAULT_NONE,
	/* the second write takes one byte, the following ones work */
	FAULT_SHORT_THEN_REST,
	/* the second write takes one byte, the following ones fail */
	FAULT_SHORT_THEN_ERROR,
	/* the second write is interrupted once */
	FAULT_INTERRUPTED,
	/* the second write fails */
	FAULT_WRITE_ERROR,
	/* close() closes and says that it failed */
	FAULT_CLOSE_ERROR,
};

static enum fault fault;
static unsigned int writes;

/* The copy's destination is the only regular file libfrr writes here. */
static bool is_destination(int fd)
{
	struct stat st;
	int flags;

	if (fault == FAULT_NONE || fd <= STDERR_FILENO)
		return false;
	flags = fcntl(fd, F_GETFL);
	if (flags < 0 || (flags & O_ACCMODE) == O_RDONLY)
		return false;
	return fstat(fd, &st) == 0 && S_ISREG(st.st_mode);
}

ssize_t write(int fd, const void *buf, size_t count)
{
	static ssize_t (*real)(int, const void *, size_t);

	if (!real)
		real = dlsym(RTLD_NEXT, "write");
	if (!is_destination(fd))
		return real(fd, buf, count);

	writes++;
	switch (fault) {
	case FAULT_SHORT_THEN_REST:
		if (writes == 2)
			return real(fd, buf, 1);
		break;
	case FAULT_SHORT_THEN_ERROR:
		if (writes == 2)
			return real(fd, buf, 1);
		if (writes > 2) {
			errno = ENOSPC;
			return -1;
		}
		break;
	case FAULT_INTERRUPTED:
		if (writes == 2) {
			errno = EINTR;
			return -1;
		}
		break;
	case FAULT_WRITE_ERROR:
		if (writes == 2) {
			errno = ENOSPC;
			return -1;
		}
		break;
	case FAULT_NONE:
	case FAULT_CLOSE_ERROR:
		break;
	}
	return real(fd, buf, count);
}

int close(int fd)
{
	static int (*real)(int);
	bool fail;

	if (!real)
		real = dlsym(RTLD_NEXT, "close");
	fail = fault == FAULT_CLOSE_ERROR && is_destination(fd);
	if (real(fd) != 0)
		return -1;
	if (fail) {
		errno = EIO;
		return -1;
	}
	return 0;
}

/* Two chunks of the copy: the second write is the last one. */
#define BACKUP_SIZE 1024

static char backup[BACKUP_SIZE];
static char dir[MAXPATHLEN];
static char primary[MAXPATHLEN];
static char saved[MAXPATHLEN];

/* -1: no such file, otherwise its size, *same when it holds the backup */
static long file_state(const char *path, bool *same)
{
	char data[BACKUP_SIZE + 1];
	ssize_t len;
	int fd;

	*same = false;
	fd = open(path, O_RDONLY);
	if (fd < 0)
		return -1;
	len = read(fd, data, sizeof(data));
	close(fd);
	*same = len == BACKUP_SIZE && !memcmp(data, backup, BACKUP_SIZE);
	return len;
}

static unsigned int other_files(void)
{
	unsigned int count = 0;
	struct dirent *entry;
	DIR *d = opendir(dir);

	while (d && (entry = readdir(d))) {
		if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, ".."))
			continue;
		if (!strcmp(entry->d_name, "frr.conf") || !strcmp(entry->d_name, "frr.conf.sav"))
			continue;
		count++;
	}
	if (d)
		closedir(d);
	return count;
}

static void run(const char *name, enum fault f)
{
	enum policy_file_answer answer;
	FILE *fp;
	bool same;
	long len;

	unlink(primary);

	writes = 0;
	fault = f;
	fp = vty_open_config(primary, NULL, &answer);
	fault = FAULT_NONE;
	if (fp)
		fclose(fp);

	printf("%s\n", name);
	printf("   configuration: %s\n", fp ? "opened" : "none");
	len = file_state(primary, &same);
	if (len < 0)
		printf("   primary: absent\n");
	else if (same)
		printf("   primary: the backup\n");
	else
		printf("   primary: %ld bytes that are not the backup\n", len);
	file_state(saved, &same);
	printf("   backup: %s\n", same ? "intact" : "changed");
	printf("   other files: %u\n", other_files());
	fflush(stdout);
}

int main(int argc, char **argv)
{
	char cwd[MAXPATHLEN];
	int fd;

	if (!getcwd(cwd, sizeof(cwd)))
		return 1;
	snprintfrr(dir, sizeof(dir), "%s/test_vty_backup.XXXXXX", cwd);
	if (!mkdtemp(dir))
		return 1;
	snprintfrr(primary, sizeof(primary), "%s/frr.conf", dir);
	snprintfrr(saved, sizeof(saved), "%s%s", primary, CONF_BACKUP_EXT);

	for (int i = 0; i < BACKUP_SIZE; i++)
		backup[i] = i % 64 == 63 ? '\n' : 'a' + i % 26;
	fd = open(saved, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	if (fd < 0 || write(fd, backup, BACKUP_SIZE) != BACKUP_SIZE || close(fd) != 0)
		return 1;

	run("the copy works", FAULT_NONE);
	run("a write takes a part of a chunk, the next one the rest", FAULT_SHORT_THEN_REST);
	run("a write takes a part of a chunk, the next one fails", FAULT_SHORT_THEN_ERROR);
	run("a write is interrupted", FAULT_INTERRUPTED);
	run("a write fails", FAULT_WRITE_ERROR);
	run("close fails", FAULT_CLOSE_ERROR);

	unlink(primary);
	unlink(saved);
	rmdir(dir);
	printf("end.\n");
	return 0;
}
