// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The VNIs of the kernel that nobody declares, without I/O, see
 * zebra_evpn_undeclared.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_evpn_undeclared.h"

void zevpn_undeclared(const struct zevpn_vnis *carried, const struct zevpn_vnis *declared,
		      struct zevpn_vnis *list)
{
	size_t d = 0;

	list->n = 0;
	for (size_t i = 0; i < carried->n; i++) {
		while (d < declared->n && declared->vni[d] < carried->vni[i])
			d++;
		if (d == declared->n || declared->vni[d] != carried->vni[i])
			list->vni[list->n++] = carried->vni[i];
	}
}

void zevpn_undeclared_look(const struct zevpn_vnis *list, const struct zevpn_vnis *declared,
			   const struct zevpn_vnis *waiting, const struct zevpn_vnis *logged,
			   bool ready, bool domain, struct zevpn_undeclared_step *step)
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
