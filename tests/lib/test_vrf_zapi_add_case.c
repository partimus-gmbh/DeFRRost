// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * vrf_zapi_add_case() names what a VRF add of zebra says beside a client's
 * two VRF indexes. The program builds every view: each state of the VRF found
 * by name with each state of the VRF found by number, with and without a
 * number in the message, and compares the answer with two tables written by
 * hand. Then the messages that decide alone, the rule of the default VRF
 * beside vrf_get(), and the text of the log line.
 */

#include <zebra.h>

#include "lib/printfrr.h"
#include "lib/vrf.h"
#include "lib/vrf_zapi.h"

#define ID    10
#define OTHER 20

static bool all_ok = true;

static void result(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	fflush(stdout);
	if (!ok)
		all_ok = false;
}

/* the VRF found by the name */
enum named {
	N_ABSENT,
	N_NO_ID,
	N_NO_ID_ENABLED,
	N_ID,
	N_ID_LOST, /* its number does not find it */
	N_OTHER,
	N_OTHER_LOST,
	N_MAX,
};

/* the VRF found by the number: the same one or another, and its name */
enum holder {
	H_NONE,
	H_SAME,
	H_SAME_LOST, /* its name does not find it */
	H_SAME_UNNAMED,
	H_SAME_ALIAS, /* it has another name than the one that found it */
	H_SAME_ALIAS_LOST,
	H_OTHER_UNNAMED,
	H_OTHER_TWIN, /* another VRF with the name of the message */
	H_OTHER_TWIN_LOST,
	H_OTHER,
	H_OTHER_LOST,
	H_MAX,
};

/* a view that indexes that agree cannot give */
#define XX VRF_ADD_IMPOSSIBLE

/* clang-format off */
static const enum vrf_add_case with_id[N_MAX][H_MAX] = {
	[N_ABSENT] = {
		VRF_ADD_NEW,
		XX, XX, XX, XX, XX,
		VRF_ADD_FIRST_NAME, XX, XX, VRF_ADD_RENAME, XX,
	},
	[N_NO_ID] = {
		VRF_ADD_TAKE,
		XX, XX, XX, XX, XX,
		VRF_ADD_HELD_ID, XX, XX, VRF_ADD_HELD_ID, XX,
	},
	[N_NO_ID_ENABLED] = {
		XX,
		XX, XX, XX, XX, XX,
		XX, XX, XX, XX, XX,
	},
	[N_ID] = {
		XX,
		VRF_ADD_SAME, XX, XX, XX, XX,
		XX, XX, XX, XX, XX,
	},
	[N_ID_LOST] = {
		XX,
		XX, XX, XX, XX, XX,
		XX, XX, XX, XX, XX,
	},
	[N_OTHER] = {
		VRF_ADD_OTHER_ID,
		XX, XX, XX, XX, XX,
		VRF_ADD_BOTH, XX, XX, VRF_ADD_BOTH, XX,
	},
	[N_OTHER_LOST] = {
		XX,
		XX, XX, XX, XX, XX,
		XX, XX, XX, XX, XX,
	},
};

/* no VRF is found by a number the message does not have */
static const enum vrf_add_case without_id[N_MAX][H_MAX] = {
	[N_ABSENT] =        { VRF_ADD_NO_ID, XX, XX, XX, XX, XX, XX, XX, XX, XX, XX },
	[N_NO_ID] =         { VRF_ADD_NO_ID, XX, XX, XX, XX, XX, XX, XX, XX, XX, XX },
	[N_NO_ID_ENABLED] = { VRF_ADD_NO_ID, XX, XX, XX, XX, XX, XX, XX, XX, XX, XX },
	[N_ID] =            { VRF_ADD_NO_ID, XX, XX, XX, XX, XX, XX, XX, XX, XX, XX },
	[N_ID_LOST] =       { XX,            XX, XX, XX, XX, XX, XX, XX, XX, XX, XX },
	[N_OTHER] =         { VRF_ADD_NO_ID, XX, XX, XX, XX, XX, XX, XX, XX, XX, XX },
	[N_OTHER_LOST] =    { XX,            XX, XX, XX, XX, XX, XX, XX, XX, XX, XX },
};
/* clang-format on */

/* wanted: the name the VRF by name is looked up by */
static struct vrf_add_view view_of(vrf_id_t vrf_id, const char *name, const char *wanted,
				   enum named n, enum holder h)
{
	struct vrf_add_view view = {
		.vrf_id = vrf_id,
		.name = name,
	};

	view.by_name.vrf_id = VRF_UNKNOWN;
	switch (n) {
	case N_ABSENT:
	case N_MAX:
		break;
	case N_NO_ID:
	case N_NO_ID_ENABLED:
		view.by_name.present = true;
		view.by_name.enabled = n == N_NO_ID_ENABLED;
		break;
	case N_ID:
	case N_ID_LOST:
		view.by_name.present = true;
		view.by_name.vrf_id = vrf_id == VRF_UNKNOWN ? ID : vrf_id;
		view.by_name.found_by_id = n == N_ID;
		break;
	case N_OTHER:
	case N_OTHER_LOST:
		view.by_name.present = true;
		view.by_name.vrf_id = OTHER;
		view.by_name.found_by_id = n == N_OTHER;
		break;
	}

	if (h == H_NONE || h == H_MAX)
		return view;
	view.by_id.holder = h >= H_OTHER_UNNAMED ? VRF_ADD_HOLDER_OTHER : VRF_ADD_HOLDER_SAME;
	view.by_id.found_by_name = h == H_SAME || h == H_SAME_ALIAS || h == H_OTHER_TWIN ||
				   h == H_OTHER;
	if (h == H_SAME || h == H_SAME_LOST || h == H_OTHER_TWIN || h == H_OTHER_TWIN_LOST)
		view.by_id.name = wanted;
	else if (h != H_SAME_UNNAMED && h != H_OTHER_UNNAMED)
		view.by_id.name = "BLUE";
	return view;
}

static bool table_holds(vrf_id_t vrf_id, const char *name, const char *wanted,
			const enum vrf_add_case table[N_MAX][H_MAX])
{
	bool ok = true;

	for (int n = 0; n < N_MAX; n++) {
		for (int h = 0; h < H_MAX; h++) {
			struct vrf_add_view view = view_of(vrf_id, name, wanted, n, h);
			enum vrf_add_case got = vrf_zapi_add_case(&view);

			if (got != table[n][h]) {
				printf("  %s %u named %d holder %d: %d, not %d\n", name, vrf_id, n,
				       h, got, table[n][h]);
				ok = false;
			}

			/* an empty name is no name, whatever is said to find it */
			if (h != H_SAME_UNNAMED && h != H_OTHER_UNNAMED)
				continue;
			view.by_id.name = "";
			view.by_id.found_by_name = true;
			if (vrf_zapi_add_case(&view) != table[n][h]) {
				printf("  empty name, named %d holder %d\n", n, h);
				ok = false;
			}
		}
	}
	return ok;
}

/* The message decides alone: every view of it has the one answer. */
static bool message_decides(vrf_id_t vrf_id, const char *name, enum vrf_add_case expected)
{
	for (int n = 0; n < N_MAX; n++) {
		for (int h = 0; h < H_MAX; h++) {
			struct vrf_add_view view = view_of(vrf_id, name, "RED", n, h);

			if (vrf_zapi_add_case(&view) != expected)
				return false;
		}
	}
	return true;
}

/* vrf_zapi_add_name() answers what vrf_get() does with the message. */
static bool name_rule_as_vrf_get(vrf_id_t vrf_id, const char *name)
{
	const char *wanted = vrf_zapi_add_name(vrf_id, name);
	struct vrf *vrf = vrf_get(vrf_id, name);

	if (!wanted)
		return vrf == NULL;
	return vrf && strmatch(vrf->name, wanted);
}

static bool line_is(const struct vrf_add_view *view, enum vrf_add_case add_case,
		    enum vrf_zapi_action action, const char *expected)
{
	char line[512];

	if (vrf_zapi_add_case(view) != add_case) {
		printf("  the view is of case %d\n", vrf_zapi_add_case(view));
		return false;
	}
	vrf_zapi_add_line(line, sizeof(line), view, add_case, action, "bgpd");
	if (strmatch(line, expected))
		return true;
	printf("  %s\n", line);
	return false;
}

int main(int argc, char **argv)
{
	struct vrf_add_view view;
	char small[16];

	result("every view of an add with a number", table_holds(ID, "RED", "RED", with_id));
	result("every view of an add without a number",
	       table_holds(VRF_UNKNOWN, "RED", "RED", without_id));
	result("every view of the default VRF under another name",
	       table_holds(VRF_DEFAULT, "core", VRF_DEFAULT_NAME, with_id));

	result("an add without a name", message_decides(ID, "", VRF_ADD_NO_NAME) &&
						message_decides(VRF_UNKNOWN, "", VRF_ADD_NO_NAME) &&
						message_decides(VRF_DEFAULT, "", VRF_ADD_NO_NAME));
	result("the name of the default VRF with another number",
	       message_decides(ID, VRF_DEFAULT_NAME, VRF_ADD_DEFAULT_NAME));

	vrf_init(NULL, NULL, NULL, NULL);
	result("the default VRF's rule is the one of vrf_get()",
	       name_rule_as_vrf_get(VRF_DEFAULT, VRF_DEFAULT_NAME) &&
		       name_rule_as_vrf_get(VRF_DEFAULT, "core") &&
		       name_rule_as_vrf_get(ID, VRF_DEFAULT_NAME) &&
		       name_rule_as_vrf_get(VRF_UNKNOWN, VRF_DEFAULT_NAME) &&
		       name_rule_as_vrf_get(ID, "RED") &&
		       name_rule_as_vrf_get(VRF_UNKNOWN, "BLUE"));
	vrf_terminate();

	view = view_of(ID, "GREEN", "GREEN", N_ABSENT, H_OTHER);
	result("the line of a known number with a new name",
	       line_is(&view, VRF_ADD_RENAME, VRF_ZAPI_END,
		       "VRF add \"GREEN\" id 10 contradicts VRF \"BLUE\" id 10: bgpd ends now, a new bgpd takes zebra's VRFs (exit status 75)"));
	view = view_of(ID, "none", "none", N_OTHER, H_NONE);
	result("the line of a known name with a new number",
	       line_is(&view, VRF_ADD_OTHER_ID, VRF_ZAPI_DROP,
		       "VRF add \"none\" id 10 contradicts VRF \"none\" id 20: not applied, bgpd goes on"));
	view = view_of(ID, "GREEN", "GREEN", N_NO_ID, H_OTHER);
	result("the line of a configured name with a held number",
	       line_is(&view, VRF_ADD_HELD_ID, VRF_ZAPI_APPLY,
		       "VRF add \"GREEN\" id 10 contradicts VRF \"BLUE\" id 10 beside VRF \"GREEN\" no number: bgpd goes on"));
	view = view_of(ID, "GREEN", "GREEN", N_OTHER, H_OTHER_UNNAMED);
	result("the line of a known name and a number held by a VRF without a name",
	       line_is(&view, VRF_ADD_BOTH, VRF_ZAPI_APPLY,
		       "VRF add \"GREEN\" id 10 contradicts VRF unnamed id 10 beside VRF \"GREEN\" id 20: bgpd goes on"));
	view = view_of(VRF_UNKNOWN, "GREEN", "GREEN", N_ABSENT, H_NONE);
	result("the line of an add without a number",
	       line_is(&view, VRF_ADD_NO_ID, VRF_ZAPI_APPLY,
		       "VRF add \"GREEN\" no number tells no VRF, found by name: absent: bgpd goes on"));
	view = view_of(ID, "GREEN", "GREEN", N_ID, H_NONE);
	result("the line of indexes that disagree",
	       line_is(&view, VRF_ADD_IMPOSSIBLE, VRF_ZAPI_END,
		       "VRF add \"GREEN\" id 10 meets VRF indexes that disagree, found by name: VRF \"GREEN\" id 10, found by number: absent: bgpd ends now, a new bgpd takes zebra's VRFs (exit status 75)"));

	memset(small, 'x', sizeof(small));
	vrf_zapi_add_line(small, sizeof(small) - 1, &view, VRF_ADD_IMPOSSIBLE, VRF_ZAPI_END,
			  "bgpd");
	result("a line longer than its buffer is cut",
	       strmatch(small, "VRF add \"GREEN") && small[sizeof(small) - 1] == 'x');

	return all_ok ? 0 : 1;
}
