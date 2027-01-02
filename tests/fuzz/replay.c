// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * main() of a fuzzing harness in a build without libFuzzer: gives each
 * file named on the command line, and each file of each directory named
 * there, to the harness. The name is printed first, so the last line of
 * the output names the input that ended the process.
 */
#include <zebra.h>

#include <dirent.h>
#include <sys/stat.h>

#include "printfrr.h"

#include "tests/fuzz/fuzz.h"

static size_t replayed;

static void replay_file(const char *path)
{
	struct stat st;
	uint8_t *data;
	FILE *f;

	printf("%s\n", path);
	fflush(stdout);

	f = fopen(path, "rb");
	if (!f || fstat(fileno(f), &st)) {
		perror(path);
		exit(2);
	}

	/* its exact size on the heap: AddressSanitizer sees a read past it */
	data = malloc(st.st_size);
	if ((!data && st.st_size) || fread(data, 1, st.st_size, f) != (size_t)st.st_size) {
		fprintf(stderr, "%s: cannot read\n", path);
		exit(2);
	}
	fclose(f);

	LLVMFuzzerTestOneInput(data, st.st_size);
	free(data);
	replayed++;
}

static void replay_dir(const char *dir)
{
	struct dirent **names;
	int n;

	n = scandir(dir, &names, NULL, alphasort);
	if (n < 0) {
		perror(dir);
		exit(2);
	}

	for (int i = 0; i < n; i++) {
		char path[PATH_MAX];

		if (names[i]->d_name[0] != '.') {
			snprintfrr(path, sizeof(path), "%s/%s", dir, names[i]->d_name);
			replay_file(path);
		}
		free(names[i]);
	}
	free(names);
}

int main(int argc, char **argv)
{
	struct stat st;

	if (argc < 2) {
		fprintf(stderr, "usage: %s FILE|DIRECTORY...\n", argv[0]);
		return 2;
	}

	LLVMFuzzerInitialize(&argc, &argv);

	for (int i = 1; i < argc; i++) {
		if (stat(argv[i], &st)) {
			perror(argv[i]);
			return 2;
		}
		if (S_ISDIR(st.st_mode))
			replay_dir(argv[i]);
		else
			replay_file(argv[i]);
	}

	printf("%zu inputs replayed\n", replayed);
	return 0;
}
