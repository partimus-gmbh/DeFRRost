// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Who has an address of a gateway set (zebra_services_addr.h).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_services_addr.h"

bool zsvc_addr_is_stray(const struct zsvc_addr_on *a)
{
	return !a->claimed && !a->gone && !a->other;
}

enum zsvc_word zsvc_addr_word(enum zsvc_word word, const struct zsvc_addr_on *a, bool elsewhere)
{
	return word == ZSVC_WORD_IN && !a->in && elsewhere ? ZSVC_WORD_WAIT : word;
}

enum zsvc_release zsvc_addr_release(struct zsvc_addr_on *a)
{
	if (a->out) {
		a->late = a->late || (a->other && a->add);
		return ZSVC_RELEASE_WAIT;
	}
	if (!a->gone && (!a->other || a->late))
		return ZSVC_RELEASE_TAKE;
	a->late = false;
	return ZSVC_RELEASE_DONE;
}

bool zsvc_addr_may_stay(const struct zsvc_addr_on *a)
{
	struct zsvc_addr_on next = *a;

	return a->claimed && zsvc_addr_release(&next) != ZSVC_RELEASE_DONE;
}

bool zsvc_addr_same_place(const struct zsvc_addr_place *p)
{
	return p->same_svi || (p->left && !p->decided);
}
