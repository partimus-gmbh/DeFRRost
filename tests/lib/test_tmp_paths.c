// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The files FRR makes in directories every user can write to: the directory
 * of the crash log below a base like /var/tmp/frr (zlog_tmpdir_open()) and
 * the dump of the memory statistics at exit (log_memstats()), with what a
 * user can have put there before.
 *
 * The daemons do this as root and give the directories to their user.
 * chown() and its siblings have a stand-in here that records the inode that
 * would change its owner. Those of fchmod() and geteuid() play a base that
 * belongs to another user, and a directory in it that does.
 */

#include <zebra.h>

#include <dirent.h>
#include <fcntl.h>
#include <glob.h>
#include <sys/stat.h>
#include <sys/syscall.h>

#include "log.h"
#include "memory.h"
#include "zlog.h"

static int failed;
static char top[32];
static ino_t given[8];
static size_t ngiven;
static bool chmod_refused;
static bool not_the_owner;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

static int give(int err, const struct stat *st)
{
	if (err)
		return err;
	assert(ngiven < array_size(given));
	given[ngiven++] = st->st_ino;
	return 0;
}

int chown(const char *path, uid_t uid, gid_t gid)
{
	struct stat st;

	return give(stat(path, &st), &st);
}

int fchown(int fd, uid_t uid, gid_t gid)
{
	struct stat st;

	return give(fstat(fd, &st), &st);
}

int fchownat(int fd, const char *path, uid_t uid, gid_t gid, int flags)
{
	struct stat st;

	return give(*path ? fstatat(fd, path, &st, flags & AT_SYMLINK_NOFOLLOW) : fstat(fd, &st),
		    &st);
}

int fchmod(int fd, mode_t mode)
{
	if (chmod_refused) {
		errno = EPERM;
		return -1;
	}
	return syscall(SYS_fchmod, fd, mode);
}

uid_t geteuid(void)
{
	return syscall(SYS_geteuid) + not_the_owner;
}

static bool was_given(const char *path)
{
	struct stat st;

	if (stat(path, &st))
		return false;
	for (size_t i = 0; i < ngiven; i++)
		if (given[i] == st.st_ino)
			return true;
	return false;
}

static const char *in_top(const char *name)
{
	static char buf[4][128];
	static unsigned int next;
	char *to = buf[next++ % array_size(buf)];

	snprintfrr(to, sizeof(buf[0]), "%s/%s", top, name);
	return to;
}

static bool is_dir(const char *path, mode_t mode)
{
	struct stat st;

	return !lstat(path, &st) && S_ISDIR(st.st_mode) && (st.st_mode & 07777) == mode;
}

static bool is_empty(const char *path)
{
	DIR *dir = opendir(path);
	size_t n = 0;

	assert(dir);
	while (readdir(dir))
		n++;
	closedir(dir);
	return n == 2;
}

/* The directory "run" below the base name; whether there is one. */
static bool opened(const char *base)
{
	struct stat st;
	int fd;

	ngiven = 0;
	fd = zlog_tmpdir_open(in_top(base), "run", getuid(), getgid());
	if (fd < 0)
		return false;
	assert(!fstat(fd, &st) && S_ISDIR(st.st_mode));
	close(fd);
	return true;
}

static void tmpdir_cases(void)
{
	check("no base is there: both directories are made and given away",
	      opened("new") && is_dir(in_top("new"), 0700) && is_dir(in_top("new/run"), 0700) &&
		      was_given(in_top("new")) && was_given(in_top("new/run")));
	check("the directory of the process is there: it is not used",
	      !opened("new") && !was_given(in_top("new/run")));
	assert(!rmdir(in_top("new/run")));
	check("the base is there: the directory is made in it",
	      opened("new") && is_dir(in_top("new/run"), 0700));

	assert(!mkdir(in_top("victim"), 0755) && !symlink(in_top("victim"), in_top("link")));
	check("the base is a link to a directory: that one stays as it is",
	      !opened("link") && !was_given(in_top("victim")) && is_empty(in_top("victim")));

	assert(!symlink(in_top("nowhere"), in_top("dangling")));
	check("the base is a link to nothing: nothing is made",
	      !opened("dangling") && !ngiven && access(in_top("nowhere"), F_OK));

	assert(!mkdir(in_top("open"), 0700) && !chmod(in_top("open"), 0777));
	check("the base is open to every user: it is closed",
	      opened("open") && is_dir(in_top("open"), 0700));

	assert(!mkdir(in_top("package"), 0755));
	chmod_refused = true;
	check("the base has a mode that cannot be changed: the directory is made in it",
	      opened("package") && is_dir(in_top("package"), 0755) &&
		      is_dir(in_top("package/run"), 0700));
	chmod_refused = false;

	assert(!mkdir(in_top("shared"), 0700));
	not_the_owner = true;
	check("the directory in the base is another user's: it is not used",
	      !opened("shared") && !was_given(in_top("shared/run")));
	not_the_owner = false;
}

static void memstats_cases(void)
{
	char name[128], pattern[128];
	const char *victim = in_top("file");
	void *leak = XMALLOC(MTYPE_TMP, 1);
	struct stat st = {};
	glob_t found;
	time_t now;
	FILE *fp;

	log_memstats("tmp-paths", true);
	snprintfrr(pattern, sizeof(pattern), "/tmp/frr-memstats-tmp-paths-%ld-*", (long)getpid());
	check("the dump at exit makes a file of its own, for its user alone",
	      !glob(pattern, 0, NULL, &found) && found.gl_pathc == 1 &&
		      !lstat(found.gl_pathv[0], &st) && S_ISREG(st.st_mode) && st.st_size > 0 &&
		      (st.st_mode & 0777) == 0600);
	if (st.st_ino)
		unlink(found.gl_pathv[0]);
	globfree(&found);

	fp = fopen(victim, "w");
	assert(fp && fputs("text", fp) >= 0 && !fclose(fp));
	now = time(NULL);
	for (int i = 0; i < 10; i++) {
		snprintfrr(name, sizeof(name), "/tmp/frr-memstats-tmp-linked-%ld-%ld",
			   (long)getpid(), (long)now + i);
		assert(!symlink(victim, name));
	}
	log_memstats("tmp-linked", true);
	check("a link at the name of the dump: its target stays as it is",
	      !stat(victim, &st) && st.st_size == 4);
	for (int i = 0; i < 10; i++) {
		snprintfrr(name, sizeof(name), "/tmp/frr-memstats-tmp-linked-%ld-%ld",
			   (long)getpid(), (long)now + i);
		unlink(name);
	}
	unlink(victim);
	XFREE(MTYPE_TMP, leak);
}

int main(void)
{
	static const char *const made[] = {
		"new/run", "new",	  "link",    "victim",	   "dangling", "open/run",
		"open",	   "package/run", "package", "shared/run", "shared",
	};

	setvbuf(stdout, NULL, _IONBF, 0);
	umask(0022);
	zlog_aux_init("NONE: ", ZLOG_DISABLED);
	strlcpy(top, "/tmp/frr-test-XXXXXX", sizeof(top));
	if (!mkdtemp(top)) {
		perror(top);
		return 1;
	}

	tmpdir_cases();
	memstats_cases();

	for (size_t i = 0; i < array_size(made); i++)
		if (rmdir(in_top(made[i])))
			unlink(in_top(made[i]));
	rmdir(top);
	return failed;
}
