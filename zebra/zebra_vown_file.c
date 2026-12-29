// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What zebra has in the kernel for virtual routers, in files for the next zebra
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_vown_wire.h"

char *zvown_file_text(const struct zvown_file *file)
{
	return NULL;
}

bool zvown_file_parse(struct zvown_file *file, const char *text)
{
	return false;
}

void zvown_file_free(struct zvown_file *file)
{
}

int zvown_file_write(ifindex_t parent, const char *text)
{
	return 0;
}

void zvown_file_each(void (*cb)(const struct zvown_file *file))
{
}
