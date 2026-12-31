// SPDX-License-Identifier: GPL-2.0-or-later
/* AS regular expression routine
 * Copyright (C) 1999 Kunihiro Ishiguro
 */

#include <zebra.h>

#include "log.h"
#include "command.h"
#include "memory.h"
#include "queue.h"
#include "filter.h"
#include "frregex_real.h"

#include "bgpd.h"
#include "bgp_aspath.h"
#include "bgp_regex.h"

/* The expansion of `_' is in bgp_regex_compile() (bgpd/bgp_model_rules.c). */
struct frregex *bgp_regcomp(const char *regstr)
{
	struct frregex *regex;

	regex = XMALLOC(MTYPE_BGP_REGEXP, sizeof(*regex));

	if (!bgp_regex_compile(regex, regstr)) {
		XFREE(MTYPE_BGP_REGEXP, regex);
		return NULL;
	}

	return regex;
}

int bgp_regexec(struct frregex *regex, struct aspath *aspath)
{
	return regexec(&regex->real, aspath_print(aspath), 0, NULL, 0);
}

void bgp_regex_free(struct frregex *regex)
{
	regfree(&regex->real);
	XFREE(MTYPE_BGP_REGEXP, regex);
}
