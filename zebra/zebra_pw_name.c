// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Who holds the name of a pseudowire (zebra_pw_name.h).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include "zebra/zebra_pw_name.h"

enum pw_name_action pw_name_next(enum pw_name_holder holder, bool configured,
				 enum pw_name_event event, bool stopping)
{
	switch (event) {
	case PW_NAME_STATIC_SET:
		if (holder == PW_NAME_CLIENT)
			return PW_NAME_STATIC_WAIT;
		if (holder == PW_NAME_STATIC)
			return PW_NAME_STATIC_CHANGE;
		return stopping ? PW_NAME_NONE : PW_NAME_STATIC_TAKE;
	case PW_NAME_STATIC_UNSET:
		return holder == PW_NAME_STATIC ? PW_NAME_STATIC_DROP : PW_NAME_NONE;
	case PW_NAME_CLIENT_ADD:
		if (holder != PW_NAME_FREE || stopping)
			return PW_NAME_CLIENT_REFUSE;
		return PW_NAME_CLIENT_TAKE;
	case PW_NAME_CLIENT_GONE:
		if (holder != PW_NAME_CLIENT)
			return PW_NAME_NONE;
		if (configured && !stopping)
			return PW_NAME_CLIENT_DROP_STATIC_TAKE;
		return PW_NAME_CLIENT_DROP;
	}
	return PW_NAME_NONE;
}

enum pw_name_holder pw_name_holder_after(enum pw_name_holder holder, enum pw_name_action action)
{
	switch (action) {
	case PW_NAME_STATIC_TAKE:
	case PW_NAME_STATIC_CHANGE:
	case PW_NAME_CLIENT_DROP_STATIC_TAKE:
		return PW_NAME_STATIC;
	case PW_NAME_STATIC_DROP:
	case PW_NAME_CLIENT_DROP:
		return PW_NAME_FREE;
	case PW_NAME_CLIENT_TAKE:
		return PW_NAME_CLIENT;
	case PW_NAME_NONE:
	case PW_NAME_STATIC_WAIT:
	case PW_NAME_CLIENT_REFUSE:
		break;
	}
	return holder;
}
