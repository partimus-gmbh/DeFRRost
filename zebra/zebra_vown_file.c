// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What zebra has in the kernel for virtual routers, in files for the next zebra
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>

#include "lib/darr.h"
#include "lib/libfrr.h"
#include "lib/network.h"
#include "lib/printfrr.h"
#include "lib/privs.h"

#include "zebra/zebra_vown_wire.h"

extern struct zebra_privs_t zserv_privs;

#define FILE_DIR "zebra-virtual-routers"
/* more than any parent has */
#define FILE_MAX (1024 * 1024)

/*
 * A line for each thing, the words with a blank between them, so that a shell reads it as
 * well. "end" is the last line of a whole file.
 *
 *  parent IFINDEX
 *  device IFINDEX MAC made|found REASONS [NAME]
 *  address IFINDEX MAC PREFIX
 *  entry MAC BRIDGE VLAN
 *  filter MAC HANDLE
 *  end
 */
char *zvown_file_text(const struct zvown_file *file)
{
	char *text = NULL;

	darr_in_strcatf(text, "parent %u\n", file->parent);
	for (unsigned int i = 0; i < darr_len(file->devs); i++) {
		const struct zvown_file_dev *d = &file->devs[i];

		darr_in_strcatf(text, "device %u %pEA %s 0x%x%s%s\n", d->ifindex, &d->mac,
				d->made ? "made" : "found", d->reasons, d->name[0] ? " " : "",
				d->name);
		for (unsigned int a = 0; a < darr_len(d->addrs); a++)
			darr_in_strcatf(text, "address %u %pEA %pFX\n", d->ifindex, &d->mac,
					&d->addrs[a]);
	}
	for (unsigned int i = 0; i < darr_len(file->entries); i++)
		darr_in_strcatf(text, "entry %pEA %u %u\n", &file->entries[i].mac,
				file->entries[i].bridge, file->entries[i].vlan);
	for (unsigned int i = 0; i < darr_len(file->filters); i++)
		darr_in_strcatf(text, "filter %pEA %u\n", &file->filters[i].mac,
				file->filters[i].handle);
	darr_in_strcat(text, "end\n");
	return text;
}

static bool file_line(struct zvown_file *file, const char *line)
{
	char mac[32], word[64], name[IFNAMSIZ] = "";
	unsigned int ifindex, vlan, reasons;

	if (sscanf(line, "parent %u", &ifindex) == 1) {
		file->parent = ifindex;
		return true;
	}
	if (sscanf(line, "device %u %31s %63s %x %15s", &ifindex, mac, word, &reasons, name) >= 4) {
		struct zvown_file_dev *d = darr_appendz(file->devs);

		d->ifindex = ifindex;
		d->made = strmatch(word, "made");
		d->reasons = reasons;
		strlcpy(d->name, name, sizeof(d->name));
		return prefix_str2mac(mac, &d->mac);
	}
	if (sscanf(line, "address %u %31s %63s", &ifindex, mac, word) == 3) {
		struct ethaddr of;
		struct prefix p;

		if (!prefix_str2mac(mac, &of) || !str2prefix(word, &p))
			return false;
		for (unsigned int i = 0; i < darr_len(file->devs); i++)
			if (file->devs[i].ifindex == (ifindex_t)ifindex &&
			    !memcmp(&file->devs[i].mac, &of, sizeof(of))) {
				*darr_append(file->devs[i].addrs) = p;
				return true;
			}
		return false;
	}
	if (sscanf(line, "entry %31s %u %u", mac, &ifindex, &vlan) == 3) {
		struct zvown_file_entry *e = darr_appendz(file->entries);

		e->bridge = ifindex;
		e->vlan = vlan;
		return prefix_str2mac(mac, &e->mac);
	}
	if (sscanf(line, "filter %31s %u", mac, &ifindex) == 2) {
		struct zvown_file_filter *f = darr_appendz(file->filters);

		f->handle = ifindex;
		return prefix_str2mac(mac, &f->mac);
	}
	return false;
}

bool zvown_file_parse(struct zvown_file *file, const char *text)
{
	char line[128];

	memset(file, 0, sizeof(*file));
	while (*text) {
		const char *end = strchr(text, '\n');

		if (!end || (size_t)(end - text) >= sizeof(line))
			return false;
		memcpy(line, text, end - text);
		line[end - text] = '\0';
		text = end + 1;
		if (strmatch(line, "end"))
			return file->parent && !*text;
		if (!file_line(file, line))
			return false;
	}
	return false;
}

void zvown_file_free(struct zvown_file *file)
{
	for (unsigned int i = 0; i < darr_len(file->devs); i++)
		darr_free(file->devs[i].addrs);
	darr_free(file->devs);
	darr_free(file->entries);
	darr_free(file->filters);
}

int zvown_file_write(ifindex_t parent, const char *text)
{
	char path[MAXPATHLEN], made[MAXPATHLEN + 4];
	int fd, error = 0;
	ssize_t put;

	snprintfrr(path, sizeof(path), "%s/" FILE_DIR, frr_runstatedir);
	if (text && mkdir(path, 0750) < 0 && errno != EEXIST)
		return errno;
	snprintfrr(path, sizeof(path), "%s/" FILE_DIR "/%u", frr_runstatedir, parent);
	if (!text)
		return unlink(path) < 0 && errno != ENOENT ? errno : 0;
	snprintfrr(made, sizeof(made), "%s.new", path);
	if (unlink(made) < 0 && errno != ENOENT)
		return errno;
	fd = open(made, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0640);
	if (fd < 0)
		return errno;
	put = writen(fd, (const uint8_t *)text, strlen(text));
	if (put != (ssize_t)strlen(text))
		error = put < 0 ? errno : ENOSPC;
	if (close(fd) < 0 && !error)
		error = errno;
	if (!error && rename(made, path) < 0)
		error = errno;
	if (error)
		unlink(made);
	return error;
}

static void file_read(const char *path, void (*cb)(const struct zvown_file *file))
{
	struct zvown_file file = {};
	char *text = NULL;
	struct stat st;
	ssize_t len = -1;
	int fd;

	fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW);
	if (fd >= 0 && !fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_size < FILE_MAX) {
		darr_append_nz(text, st.st_size + 1);
		len = readn(fd, (uint8_t *)text, st.st_size);
	}
	if (fd >= 0)
		close(fd);
	if (len >= 0 && zvown_file_parse(&file, text))
		cb(&file);
	else
		zlog_warn("%s is no whole file of a virtual router's devices, nothing is known from it",
			  path);
	zvown_file_free(&file);
	darr_free(text);
}

void zvown_file_each(void (*cb)(const struct zvown_file *file))
{
	char dir[MAXPATHLEN], path[MAXPATHLEN + NAME_MAX + 2];
	const struct dirent *e;
	char **names = NULL;
	DIR *d;

	snprintfrr(dir, sizeof(dir), "%s/" FILE_DIR, frr_runstatedir);
	d = opendir(dir);
	if (!d)
		return;
	/* what is read is written anew, so the names first */
	while ((e = readdir(d)))
		if (e->d_name[0] != '.' && strspn(e->d_name, "0123456789") == strlen(e->d_name))
			*darr_append(names) = darr_strdup(e->d_name);
	closedir(d);
	for (unsigned int i = 0; i < darr_len(names); i++) {
		snprintfrr(path, sizeof(path), "%s/%s", dir, names[i]);
		file_read(path, cb);
		darr_free(names[i]);
	}
	darr_free(names);
}

/* ---- the settings of a device ---- */

int zvown_sysctl_get(const char *ifname, const char *knob, int *value)
{
	char path[MAXPATHLEN];
	int error = 0;
	FILE *f;

	snprintfrr(path, sizeof(path), "/proc/sys/net/ipv4/conf/%s/%s", ifname, knob);
	f = fopen(path, "r");
	if (!f)
		return errno;
	errno = 0;
	if (fscanf(f, "%d", value) != 1)
		error = errno ?: EINVAL;
	fclose(f);
	return error;
}

int zvown_sysctl_set(const char *ifname, const char *knob, int value)
{
	char path[MAXPATHLEN];
	int error = 0;
	FILE *f;

	snprintfrr(path, sizeof(path), "/proc/sys/net/ipv4/conf/%s/%s", ifname, knob);
	frr_with_privs (&zserv_privs) {
		f = fopen(path, "w");
		if (!f || fprintf(f, "%d\n", value) < 0)
			error = errno;
		/* what the kernel says of the value comes with the write that this does */
		if (f && fclose(f) && !error)
			error = errno;
	}
	return error;
}
