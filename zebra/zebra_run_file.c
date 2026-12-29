// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Files in the run directory by which zebra tells the stop script something
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <fcntl.h>

#include "lib/libfrr.h"
#include "lib/network.h"

#include "zebra/zebra_run_file.h"

const char *zebra_run_file_path(char *buf, const char *name)
{
	snprintfrr(buf, MAXPATHLEN, "%s/%s", frr_runstatedir, name);
	return buf;
}

uint64_t zebra_process_began(void)
{
	char stat[1024], *field;
	ssize_t len;
	int fd;

	fd = open("/proc/self/stat", O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return 0;
	len = readn(fd, (uint8_t *)stat, sizeof(stat) - 1);
	close(fd);
	stat[MAX(len, 0)] = '\0';
	/* the second one, a name in parentheses, can have blanks. It is the 22nd */
	field = strrchr(stat, ')');
	for (unsigned int i = 2; field && i < 22; i++) {
		field = strchr(field, ' ');
		field = field ? field + 1 : NULL;
	}
	return field ? strtoull(field, NULL, 10) : 0;
}

int zebra_run_file_write(const char *path, const char *text)
{
	const size_t len = strlen(text);
	char made[MAXPATHLEN + 4];
	int fd, error = 0;

	snprintfrr(made, sizeof(made), "%s.new", path);
	if (unlink(made) < 0 && errno != ENOENT)
		error = errno;
	fd = error ? -1 : open(made, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0640);
	if (fd < 0) {
		error = error ? error : errno;
	} else {
		ssize_t put = writen(fd, (const uint8_t *)text, len);

		if (put != (ssize_t)len)
			error = put < 0 ? errno : ENOSPC;
		if (close(fd) < 0 && !error)
			error = errno;
		if (!error && rename(made, path) < 0)
			error = errno;
		if (error)
			unlink(made);
	}
	return error;
}
