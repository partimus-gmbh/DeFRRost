// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/evpn_port_step.h"

enum evpn_es_entry evpn_es_entry(bool single_active, bool disabled)
{
	if (disabled)
		return EVPN_ES_ENTRY_DISABLED;
	return single_active ? EVPN_ES_ENTRY_SINGLE_ACTIVE : EVPN_ES_ENTRY_ALL_ACTIVE;
}

const char *evpn_port_word_text(enum evpn_port_word word)
{
	switch (word) {
	case EVPN_PORT_WAIT:
		return "wait";
	case EVPN_PORT_SHUT:
		return "shut";
	case EVPN_PORT_FREE:
		return "free";
	}
	return "unknown";
}

enum evpn_port_word evpn_port_say(const struct evpn_port_facts *facts)
{
	if (facts->entry != EVPN_ES_ENTRY_ALL_ACTIVE || facts->differ)
		return EVPN_PORT_SHUT;
	if (!facts->replayed || facts->waits || facts->first_routes != EVPN_FIRST_ROUTES_IN ||
	    facts->undecided)
		return EVPN_PORT_WAIT;
	return EVPN_PORT_FREE;
}

static bool lock_set(struct evpn_port_lock *lock, bool locked)
{
	const bool was = lock->locked;

	lock->locked = locked;
	return was != locked;
}

void evpn_port_attach(struct evpn_port_lock *lock, enum evpn_es_entry entry)
{
	lock->locked = entry != EVPN_ES_ENTRY_ALL_ACTIVE;
	lock->freed = false;
}

bool evpn_port_entry(struct evpn_port_lock *lock, enum evpn_es_entry entry)
{
	return entry != EVPN_ES_ENTRY_ALL_ACTIVE && lock_set(lock, true);
}

bool evpn_port_hear(struct evpn_port_lock *lock, enum evpn_es_entry entry,
		    enum evpn_port_word word, bool newest)
{
	switch (word) {
	case EVPN_PORT_WAIT:
		break;
	case EVPN_PORT_SHUT:
		return lock_set(lock, true);
	case EVPN_PORT_FREE:
		if (entry != EVPN_ES_ENTRY_ALL_ACTIVE || !newest)
			break;
		lock->freed = true;
		return lock_set(lock, false);
	}
	return false;
}

bool evpn_port_word_counts(uint64_t told, uint64_t newest)
{
	return told && newest >= told;
}

bool evpn_port_found_closed(struct evpn_port_lock *lock)
{
	return !lock->freed && lock_set(lock, true);
}

bool evpn_port_closed(const struct evpn_port_lock *lock, enum evpn_es_entry entry)
{
	return entry != EVPN_ES_ENTRY_ALL_ACTIVE || lock->locked;
}

bool evpn_port_forwards(const struct evpn_port_lock *lock, enum evpn_es_entry entry,
			enum evpn_df_word word)
{
	switch (entry) {
	case EVPN_ES_ENTRY_ALL_ACTIVE:
		return !lock->locked &&
		       (word == EVPN_DF_WORD_FORWARDER || word == EVPN_DF_WORD_ALONE);
	case EVPN_ES_ENTRY_SINGLE_ACTIVE:
		return word == EVPN_DF_WORD_OPEN;
	case EVPN_ES_ENTRY_DISABLED:
		break;
	}
	return false;
}

bool evpn_port_evi_heard(const struct evpn_port_evi_facts *facts)
{
	return facts->first_routes == EVPN_FIRST_ROUTES_IN ||
	       (facts->first_routes == EVPN_FIRST_ROUTES_HEARD && facts->open);
}

enum evpn_df_word evpn_port_evi_word(const struct evpn_port_evi_facts *facts)
{
	if (!facts->elected || facts->differs)
		return EVPN_DF_WORD_NOT;
	switch (facts->entry) {
	case EVPN_ES_ENTRY_ALL_ACTIVE:
		return EVPN_DF_WORD_FORWARDER;
	case EVPN_ES_ENTRY_SINGLE_ACTIVE:
		return facts->held && evpn_port_evi_heard(facts) ? EVPN_DF_WORD_OPEN
								 : EVPN_DF_WORD_NOT;
	case EVPN_ES_ENTRY_DISABLED:
		break;
	}
	return EVPN_DF_WORD_NOT;
}
