// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The name by which zebra knows a device that it has made for a virtual router
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/printfrr.h"

#include "zebra/zebra_vown_name.h"

/*
 * Each rule that a promise hangs on has a name. A test that builds this file with
 * another VNAME_RULE() leaves one out and shows what comes of it.
 */
#ifndef VNAME_RULE
#define VNAME_RULE(name) true
#endif

#define VNAME_BASE "frr-v"

/* nine digits: with them the name has room in IFNAMSIZ */
#ifndef VNAME_MAX
#define VNAME_MAX 999999999
#endif

static bool name_same(const struct vname_dev *a, const struct vname_dev *b)
{
	return !strcmp(a->name, b->name);
}

static bool mac_same(const struct vname_dev *a, const struct vname_dev *b)
{
	return !memcmp(&a->mac, &b->mac, sizeof(a->mac));
}

uint32_t vname_number(const char *name)
{
	uint32_t number = 0;

	if (strncmp(name, VNAME_BASE, strlen(VNAME_BASE)))
		return 0;
	name += strlen(VNAME_BASE);
	/* as it is printed: no zero in front */
	if (*name == '0')
		return 0;
	for (; *name; name++) {
		if (*name < '0' || *name > '9' || number > VNAME_MAX / 10)
			return 0;
		number = number * 10 + (*name - '0');
	}
	return number <= VNAME_MAX ? number : 0;
}

bool vname_pick(uint32_t *last, bool (*taken)(const char *name), char *name, size_t len)
{
	uint32_t number = VNAME_RULE(PICKED_ONCE) ? *last : 0;

	for (uint32_t i = 0; i < VNAME_MAX; i++) {
		number = number % VNAME_MAX + 1;
		snprintfrr(name, len, VNAME_BASE "%u", number);
		if (taken(name) && VNAME_RULE(PICKED_IS_FREE))
			continue;
		*last = number;
		return true;
	}
	return false;
}

void vname_ask(struct vname *n, uint32_t parent, const struct ethaddr *mac, const char *name)
{
	*n = (struct vname){ .state = VNAME_OUT, .dev = { .parent = parent, .mac = *mac } };
	strlcpy(n->dev.name, name, sizeof(n->dev.name));
}

static bool parent_same(const struct vname_dev *a, const struct vname_dev *b)
{
	return a->parent == b->parent || !VNAME_RULE(THE_PARENT_COUNTS);
}

static bool is_named(const struct vname_dev *line, const struct vname_dev *is)
{
	return line->name[0] && name_same(line, is) && parent_same(line, is);
}

/*
 * Nothing says that the kernel made it. The MAC as well: somebody can have given the name to
 * another one
 */
static bool is_asked(const struct vname_dev *line, const struct vname_dev *is)
{
	return is_named(line, is) && (mac_same(line, is) || !VNAME_RULE(ASKED_HAS_THE_MAC));
}

enum vname_whose vname_told(struct vname *n, const struct vname_dev *is)
{
	if (n->state == VNAME_IDLE)
		return VNAME_OTHERS;
	/* what waits is known by its ifindex: its MAC can be another one by now */
	if (n->state == VNAME_OUT && n->dev.ifindex && n->dev.ifindex == is->ifindex) {
		if (name_same(&n->dev, is) && n->dev.parent == is->parent)
			return VNAME_WAITS;
		vname_gone(n, is->ifindex);
		return VNAME_OTHERS;
	}
	if ((n->dev.ifindex && n->state == VNAME_OUT) || n->gone || !is_named(&n->dev, is))
		return VNAME_OTHERS;
	if (!is_asked(&n->dev, is)) {
		/*
		 * Once the kernel has made it, somebody can have changed its MAC. It is not one
		 * that got the name later: the kernel tells of the two in their order
		 */
		if (n->state != VNAME_DONE || n->dev.ifindex || !VNAME_RULE(MADE_HAS_ANY_MAC))
			return VNAME_OTHERS;
		/* or it had the name before, and is gone: then the one with the MAC comes yet */
		n->dev.ifindex = is->ifindex;
		if (!VNAME_RULE(THE_OTHER_CAN_COME))
			n->state = VNAME_IDLE;
		return VNAME_ZEBRAS;
	}
	if (n->state == VNAME_DONE || !VNAME_RULE(THE_ANSWER_SAYS)) {
		n->state = VNAME_IDLE;
		n->dev.ifindex = 0;
		return VNAME_ZEBRAS;
	}
	n->dev.ifindex = is->ifindex;
	return VNAME_WAITS;
}

void vname_gone(struct vname *n, uint32_t ifindex)
{
	if (n->state != VNAME_OUT || !ifindex || n->dev.ifindex != ifindex)
		return;
	n->dev.ifindex = 0;
	n->gone = VNAME_RULE(GONE_IS_KEPT);
}

enum vname_whose vname_answer(struct vname *n, bool ok, uint32_t *ifindex, bool *again)
{
	*ifindex = n->dev.ifindex;
	*again = false;
	if (n->state != VNAME_OUT) {
		*ifindex = 0;
		return VNAME_OTHERS;
	}
	n->state = VNAME_IDLE;
	n->dev.ifindex = 0;
	if (!ok)
		return VNAME_OTHERS;
	if (*ifindex)
		return VNAME_ZEBRAS;
	*again = n->gone;
	if (!n->gone)
		n->state = VNAME_DONE;
	return VNAME_WAITS;
}

bool vname_deleted(struct vname *n, const char *name)
{
	if (n->state != VNAME_DONE || strcmp(n->dev.name, name))
		return false;
	n->state = VNAME_IDLE;
	n->dev.ifindex = 0;
	return true;
}

bool vname_stays(const struct vname_dev *made, const struct vname_dev *is)
{
	return made->ifindex == is->ifindex && made->parent == is->parent &&
	       (name_same(made, is) || !VNAME_RULE(NAME_IS_KEPT));
}

bool vname_found(const struct vname_dev *line, const struct vname_dev *is)
{
	if (!line->ifindex)
		return is_asked(line, is);
	return (line->ifindex == is->ifindex || !VNAME_RULE(HEARD_HAS_THE_IFINDEX)) &&
	       line->name[0] && (name_same(line, is) || !VNAME_RULE(HEARD_HAS_THE_NAME)) &&
	       parent_same(line, is);
}
