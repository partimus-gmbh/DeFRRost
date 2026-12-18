// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */
#ifndef _FX_LOG_H
#define _FX_LOG_H

extern void fx_note(const char *where, int value);

#define zlog_info(...)	fx_log(__func__, __VA_ARGS__)
#define FX_TRACE(value) fx_note(__FILE__, value)

#endif /* _FX_LOG_H */
