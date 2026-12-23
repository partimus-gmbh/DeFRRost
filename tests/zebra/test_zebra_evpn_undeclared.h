// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The VNIs of the kernel that nobody declares, as planned: the difference of
 * two lists, and what one look at it logs. zebra has neither function yet:
 * with one there it takes the place of the one here, and the program that
 * includes this judges it.
 */

#ifndef _TEST_ZEBRA_EVPN_UNDECLARED_H
#define _TEST_ZEBRA_EVPN_UNDECLARED_H

#include "lib/vxlan.h"

/* VNIs in rising order, each once. The caller owns the room. */
struct zevpn_vnis {
	vni_t *vni;
	size_t n;
};

/* What a look gives. The caller gives room: as much as the list has for lines
 * and waiting, for logged as much as the list and the old one together.
 */
struct zevpn_undeclared_step {
	/* the VNIs to log now */
	struct zevpn_vnis lines;
	/* the two sets the next look gets */
	struct zevpn_vnis waiting;
	struct zevpn_vnis logged;
	/* there has to be another look */
	bool again;
};

/* The VNIs of all that are not in without. out has room for all of them. */
static inline void zevpn_vnis_minus(const struct zevpn_vnis *all, const struct zevpn_vnis *without,
				    struct zevpn_vnis *out)
{
	size_t w = 0;

	out->n = 0;
	for (size_t i = 0; i < all->n; i++) {
		while (w < without->n && without->vni[w] < all->vni[i])
			w++;
		if (w == without->n || without->vni[w] != all->vni[i])
			out->vni[out->n++] = all->vni[i];
	}
}

/* The list: what the devices carry and the applied configuration does not name. */
static inline void zevpn_undeclared(const struct zevpn_vnis *carried,
				    const struct zevpn_vnis *declared, struct zevpn_vnis *list)
{
	zevpn_vnis_minus(carried, declared, list);
}

/*
 * One look. ready: mgmtd's first configuration is applied. domain: an EVPN
 * domain is declared. Without either nothing is logged and nothing waits, and
 * what was logged stays so.
 */
static inline void zevpn_undeclared_look(const struct zevpn_vnis *list,
					 const struct zevpn_vnis *declared,
					 const struct zevpn_vnis *waiting,
					 const struct zevpn_vnis *logged, bool ready, bool domain,
					 struct zevpn_undeclared_step *step)
{
	size_t w = 0, l = 0;

	step->lines.n = 0;
	step->waiting.n = 0;
	step->logged.n = 0;
	step->again = false;

	if (!ready || !domain) {
		for (l = 0; l < logged->n; l++)
			step->logged.vni[step->logged.n++] = logged->vni[l];
		return;
	}

	/* the logged ones without those declared now, and the new ones in their place */
	for (size_t i = 0, d = 0; i < list->n || l < logged->n;) {
		vni_t vni;

		if (l == logged->n || (i < list->n && list->vni[i] < logged->vni[l])) {
			vni = list->vni[i++];
			while (w < waiting->n && waiting->vni[w] < vni)
				w++;
			if (w == waiting->n || waiting->vni[w] != vni) {
				step->waiting.vni[step->waiting.n++] = vni;
				continue;
			}
			step->lines.vni[step->lines.n++] = vni;
		} else {
			vni = logged->vni[l++];
			if (i < list->n && list->vni[i] == vni)
				i++;
			while (d < declared->n && declared->vni[d] < vni)
				d++;
			if (d < declared->n && declared->vni[d] == vni)
				continue;
		}
		step->logged.vni[step->logged.n++] = vni;
	}
	step->again = step->waiting.n > 0;
}

#endif /* _TEST_ZEBRA_EVPN_UNDECLARED_H */
