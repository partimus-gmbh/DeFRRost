// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 *
 * Fixture of tools/bgp-extraction/test_gate.py, never compiled.
 */
#define _zlog_ecref(ec_, prio, msg, ...)                                                          \
	_zlog_ref(__FILE__, __LINE__, __func__, prio, msg, ##__VA_ARGS__)
#define zlog_debug(...) _zlog_ecref(0, LOG_DEBUG, __VA_ARGS__)
