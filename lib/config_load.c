// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The load request of a configuration file and its answer, without I/O
 * (lib/config_load.h).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "config_load.h"

const char *config_load_refusal_name(enum config_load_refusal refusal)
{
	return "?";
}

size_t config_load_frame_begin(char *buf, enum config_load_mode mode,
			       enum config_load_direct direct)
{
	return 0;
}

size_t config_load_frame_chunk(char *buf, unsigned long seq, const uint8_t *data, size_t len)
{
	return 0;
}

size_t config_load_frame_submit(char *buf, const uint8_t *payload, size_t len)
{
	return 0;
}

void config_load_rx_init(struct config_load_rx *rx)
{
	memset(rx, 0, sizeof(*rx));
}

void config_load_rx_reset(struct config_load_rx *rx)
{
	config_load_rx_init(rx);
}

enum config_load_rx_event config_load_rx_frame(struct config_load_rx *rx, const char *line)
{
	return CONFIG_LOAD_RX_NOT_MINE;
}

enum config_load_rx_event config_load_rx_other(struct config_load_rx *rx)
{
	return CONFIG_LOAD_RX_NOT_MINE;
}

size_t config_load_record(char *buf, size_t len, unsigned long number,
			  enum config_load_record_kind kind, const char *text)
{
	return 0;
}

void config_load_iter_init(struct config_load_iter *it, const uint8_t *buf, size_t len)
{
	memset(it, 0, sizeof(*it));
}

int config_load_iter_next(struct config_load_iter *it, struct config_load_record *rec)
{
	return -1;
}

bool config_load_payload_check(const uint8_t *buf, size_t len)
{
	return false;
}

size_t config_load_answer_encode(const struct config_load_answer *a, char *buf)
{
	return 0;
}

bool config_load_answer_decode(const char *line, struct config_load_answer *a)
{
	return false;
}
