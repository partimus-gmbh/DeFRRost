// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/* See evpn_es_forward.h. */

#include <zebra.h>

#include "lib/evpn_es_forward.h"

bool evpn_es_say(unsigned int *said, bool *says, bool single_active)
{
	enum evpn_es_mode before = evpn_es_mode(*said);

	if (*says == single_active)
		return false;

	*says = single_active;
	if (single_active)
		(*said)++;
	else
		(*said)--;
	return evpn_es_mode(*said) != before;
}

enum evpn_es_mode evpn_es_mode(unsigned int said)
{
	return said ? EVPN_ES_SINGLE_ACTIVE : EVPN_ES_ALL_ACTIVE;
}

void evpn_es_see(struct evpn_es_seen *seen, const struct ipaddr *reporter,
		 const struct ipaddr *member)
{
	if (ipaddr_is_same(reporter, member)) {
		seen->reporter = true;
		return;
	}
	seen->others++;
	seen->other = member;
}

enum evpn_es_answer evpn_es_forward(enum evpn_es_mode mode, const struct evpn_es_seen *seen)
{
	if (mode == EVPN_ES_ALL_ACTIVE)
		return seen->reporter || seen->others ? EVPN_ES_TO_ALL : EVPN_ES_TO_NONE;
	if (seen->reporter)
		return EVPN_ES_TO_REPORTER;
	/* of several others nobody says which one forwards */
	return seen->others == 1 ? EVPN_ES_TO_BACKUP : EVPN_ES_TO_NONE;
}

const struct ipaddr *evpn_es_forward_to(enum evpn_es_answer answer, const struct ipaddr *reporter,
					const struct evpn_es_seen *seen)
{
	switch (answer) {
	case EVPN_ES_TO_REPORTER:
		return reporter;
	case EVPN_ES_TO_BACKUP:
		return seen->other;
	case EVPN_ES_TO_NONE:
	case EVPN_ES_TO_ALL:
		break;
	}
	return NULL;
}

uint8_t evpn_es_forward_step(enum evpn_es_mode mode, const struct ipaddr *has,
			     const struct ipaddr *to)
{
	if (mode == EVPN_ES_ALL_ACTIVE)
		return EVPN_ES_STEP_HOSTS;
	if (!has && !to)
		return 0;
	if (!has)
		return EVPN_ES_STEP_SEND | EVPN_ES_STEP_HOSTS;
	if (!to)
		return EVPN_ES_STEP_HOSTS | EVPN_ES_STEP_DELETE;
	return ipaddr_is_same(has, to) ? 0 : EVPN_ES_STEP_SEND;
}
