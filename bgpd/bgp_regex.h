// SPDX-License-Identifier: GPL-2.0-or-later
/* AS regular expression routine
 * Copyright (C) 1999 Kunihiro Ishiguro
 */

#ifndef _FRR_BGP_REGEX_H
#define _FRR_BGP_REGEX_H

#include <zebra.h>

struct frregex;
struct aspath;

extern void bgp_regex_free(struct frregex *regex);
extern struct frregex *bgp_regcomp(const char *str);
extern int bgp_regexec(struct frregex *regex, struct aspath *aspath);

/*
 * In bgpd/bgp_model_rules.c, which mgmtd compiles too, so that mgmtd
 * refuses an expression as bgpd does. Both link the regex library that
 * configure adds to LIBS, and lib/frregex_real.h picks its header.
 */

/*
 * regstr with '_' expanded is compiled into regex (storage of the caller):
 * whether it compiles. A regex that compiled is freed with regfree().
 */
extern bool bgp_regex_compile(struct frregex *regex, const char *regstr);

/* Whether an AS path expression has only the characters bgpd allows. */
extern bool config_bgp_aspath_validate(const char *regstr);

/*
 * What bgpd refuses of the expression of an AS path list entry, in its
 * order: the text without the expression, which follows it after a space.
 * NULL: nothing.
 */
extern const char *bgp_as_path_regex_refusal(const char *regstr);

#endif /* _FRR_BGP_REGEX_H */
