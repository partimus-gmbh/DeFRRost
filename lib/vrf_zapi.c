// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/vrf_zapi.h"

#include "lib/printfrr.h"

const char *vrf_zapi_add_name(vrf_id_t vrf_id, const char *name)
{
	if (vrf_id == VRF_DEFAULT)
		return VRF_DEFAULT_NAME;
	if (vrf_id != VRF_UNKNOWN && strmatch(name, VRF_DEFAULT_NAME))
		return NULL;
	return name;
}

static bool vrf_name_given(const char *name)
{
	return name && name[0] != '\0';
}

/*
 * One pair of indexes that agree cannot give the view, name is the one the
 * VRF by name was looked up by.
 */
static bool vrf_add_view_impossible(const struct vrf_add_view *view, const char *name)
{
	bool named = view->by_name.present;
	bool named_has_id = named && view->by_name.vrf_id != VRF_UNKNOWN;
	bool held = view->by_id.holder != VRF_ADD_HOLDER_NONE;
	bool holder_named = held && vrf_name_given(view->by_id.name);
	bool holder_has_name = holder_named && strmatch(view->by_id.name, name);

	/* one index has a VRF that the other one does not find */
	if (named_has_id && !view->by_name.found_by_id)
		return true;
	if (holder_named && !view->by_id.found_by_name)
		return true;

	/* no VRF is found by a number that is none */
	if (view->vrf_id == VRF_UNKNOWN)
		return held;

	/* only a VRF with a number is enabled */
	if (named && !named_has_id && view->by_name.enabled)
		return true;

	if (view->by_id.holder == VRF_ADD_HOLDER_SAME)
		return !named || view->by_name.vrf_id != view->vrf_id || !holder_has_name;

	/* the holder is another VRF or absent: it has neither name nor number of the first */
	return (named && view->by_name.vrf_id == view->vrf_id) || holder_has_name;
}

enum vrf_add_case vrf_zapi_add_case(const struct vrf_add_view *view)
{
	const char *name;
	bool held = view->by_id.holder != VRF_ADD_HOLDER_NONE;

	if (!vrf_name_given(view->name))
		return VRF_ADD_NO_NAME;

	name = vrf_zapi_add_name(view->vrf_id, view->name);
	if (!name)
		return VRF_ADD_DEFAULT_NAME;

	if (vrf_add_view_impossible(view, name))
		return VRF_ADD_IMPOSSIBLE;

	if (view->vrf_id == VRF_UNKNOWN)
		return VRF_ADD_NO_ID;

	if (view->by_id.holder == VRF_ADD_HOLDER_SAME)
		return VRF_ADD_SAME;

	if (!view->by_name.present) {
		if (!held)
			return VRF_ADD_NEW;
		return vrf_name_given(view->by_id.name) ? VRF_ADD_RENAME : VRF_ADD_FIRST_NAME;
	}

	if (view->by_name.vrf_id == VRF_UNKNOWN)
		return held ? VRF_ADD_HELD_ID : VRF_ADD_TAKE;

	return held ? VRF_ADD_BOTH : VRF_ADD_OTHER_ID;
}

static void vrf_line_vrf(struct fbuf *fb, const char *name, vrf_id_t vrf_id)
{
	if (vrf_name_given(name))
		bprintfrr(fb, "VRF \"%s\" ", name);
	else
		bprintfrr(fb, "VRF unnamed ");

	if (vrf_id == VRF_UNKNOWN)
		bprintfrr(fb, "no number");
	else
		bprintfrr(fb, "id %u", vrf_id);
}

static void vrf_line_by_name(struct fbuf *fb, const struct vrf_add_view *view)
{
	if (view->by_name.present)
		vrf_line_vrf(fb, vrf_zapi_add_name(view->vrf_id, view->name), view->by_name.vrf_id);
	else
		bprintfrr(fb, "absent");
}

static void vrf_line_by_id(struct fbuf *fb, const struct vrf_add_view *view)
{
	if (view->by_id.holder != VRF_ADD_HOLDER_NONE)
		vrf_line_vrf(fb, view->by_id.name, view->vrf_id);
	else
		bprintfrr(fb, "absent");
}

void vrf_zapi_add_line(char *buf, size_t len, const struct vrf_add_view *view,
		       enum vrf_add_case add_case, enum vrf_zapi_action action, const char *daemon)
{
	struct fbuf fb = { .buf = buf, .pos = buf, .len = len - 1 };

	bprintfrr(&fb, "VRF add \"%s\" ", view->name);
	if (view->vrf_id == VRF_UNKNOWN)
		bprintfrr(&fb, "no number");
	else
		bprintfrr(&fb, "id %u", view->vrf_id);

	switch (add_case) {
	case VRF_ADD_RENAME:
		bprintfrr(&fb, " contradicts ");
		vrf_line_by_id(&fb, view);
		break;
	case VRF_ADD_OTHER_ID:
		bprintfrr(&fb, " contradicts ");
		vrf_line_by_name(&fb, view);
		break;
	case VRF_ADD_HELD_ID:
	case VRF_ADD_BOTH:
		bprintfrr(&fb, " contradicts ");
		vrf_line_by_id(&fb, view);
		bprintfrr(&fb, " beside ");
		vrf_line_by_name(&fb, view);
		break;
	case VRF_ADD_NO_ID:
		bprintfrr(&fb, " tells no VRF, found by name: ");
		vrf_line_by_name(&fb, view);
		break;
	case VRF_ADD_IMPOSSIBLE:
		bprintfrr(&fb, " meets VRF indexes that disagree, found by name: ");
		vrf_line_by_name(&fb, view);
		bprintfrr(&fb, ", found by number: ");
		vrf_line_by_id(&fb, view);
		break;
	case VRF_ADD_NO_NAME:
	case VRF_ADD_DEFAULT_NAME:
	case VRF_ADD_SAME:
	case VRF_ADD_NEW:
	case VRF_ADD_TAKE:
	case VRF_ADD_FIRST_NAME:
		break;
	}

	switch (action) {
	case VRF_ZAPI_END:
		bprintfrr(&fb, ": %s ends now, a new %s takes zebra's VRFs (exit status %d)",
			  daemon, daemon, VRF_ZAPI_EXIT_STATUS);
		break;
	case VRF_ZAPI_DROP:
		bprintfrr(&fb, ": not applied, %s goes on", daemon);
		break;
	case VRF_ZAPI_APPLY:
		bprintfrr(&fb, ": %s goes on", daemon);
		break;
	}

	*fb.pos = '\0';
}

static bool vrf_add_pairs_anew(enum vrf_add_case add_case)
{
	switch (add_case) {
	case VRF_ADD_IMPOSSIBLE:
	case VRF_ADD_RENAME:
	case VRF_ADD_OTHER_ID:
	case VRF_ADD_HELD_ID:
	case VRF_ADD_BOTH:
		return true;
	case VRF_ADD_NO_NAME:
	case VRF_ADD_DEFAULT_NAME:
	case VRF_ADD_NO_ID:
	case VRF_ADD_SAME:
	case VRF_ADD_NEW:
	case VRF_ADD_TAKE:
	case VRF_ADD_FIRST_NAME:
		break;
	}
	return false;
}

struct zclient_vrf_result zclient_vrf_step(enum zclient_vrf_state state,
					   enum zclient_vrf_event event,
					   enum vrf_add_case add_case, bool ends, bool logged)
{
	struct zclient_vrf_result result = {
		.state = state,
		.logged = logged,
		.action = VRF_ZAPI_APPLY,
	};

	switch (event) {
	case ZCLIENT_VRF_ADD:
		if (vrf_add_pairs_anew(add_case)) {
			if (ends)
				result.action = state == ZCLIENT_VRF_FIRST ? VRF_ZAPI_DROP
									   : VRF_ZAPI_END;
			result.line = !logged || result.action == VRF_ZAPI_END;
		} else if (add_case == VRF_ADD_NO_ID) {
			result.line = !logged;
		}
		result.logged = logged || result.line;
		break;
	case ZCLIENT_VRF_DELETE:
		break;
	case ZCLIENT_VRF_MARK:
	/* the next zebra may be another one: what this session told may be over */
	case ZCLIENT_VRF_LOST:
		result.state = ZCLIENT_VRF_KNOWN;
		break;
	}
	return result;
}

uint32_t zapi_session_next(uint32_t session)
{
	session++;
	return session == ZAPI_SESSION_NONE ? session + 1 : session;
}

bool zapi_told_ends(enum zapi_told_event event, uint32_t told, uint32_t session)
{
	if (told == ZAPI_SESSION_NONE)
		return false;

	switch (event) {
	case ZAPI_TOLD_SAME:
		break;
	case ZAPI_TOLD_OTHER:
		return true;
	case ZAPI_TOLD_ALL:
		return told != session;
	}
	return false;
}

enum zapi_told_link zapi_told_link(uint32_t told, bool was, bool is)
{
	if (told == ZAPI_SESSION_NONE || was == is)
		return ZAPI_LINK_SAME;
	return is ? ZAPI_LINK_UP : ZAPI_LINK_DOWN;
}
