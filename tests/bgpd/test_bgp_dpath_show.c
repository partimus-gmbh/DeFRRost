// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What the show commands say about a D-PATH (bgpd/bgp_dpath_show.c).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "json.h"
#include "memory.h"
#include "printfrr.h"

#include "bgpd/bgp_dpath_show.h"

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* {length=2, <6500:2:IPVPN>,<6500:1:EVPN>}, and the same with a segment for each domain */
static const uint8_t one_segment[] = { 2, 0, 0, 0x19, 0x64, 0, 2, 128, 0, 0, 0x19, 0x64, 0, 1, 70 };
static const uint8_t two_segments[] = { 1, 0, 0, 0x19, 0x64, 0, 2, 128,
					1, 0, 0, 0x19, 0x64, 0, 1, 70 };
/* the highest numbers and a type without a name, then a domain that is at home */
static const uint8_t wide[] = { 2, 255, 255, 255, 255, 255, 255, 255, 0, 0, 0, 7, 0, 0, 0 };

static const struct bgp_dpath_tenant has_1 = { true, { 6500, 1 } }, has_9 = { true, { 6500, 9 } },
				     no_id = { false, { 6500, 1 } };

/* wire goes with it */
static void shown_wire(const char *name, struct bgp_dpath_wire *wire,
		       const struct bgp_dpath_tenant *tenant, struct bgp_dpath_from from,
		       const char *want_json, const char *want_text)
{
	const struct bgp_dpath_shown shown = { .wire = wire, .tenant = tenant, .from = from };
	json_object *json = json_object_new_object();
	const char *got_json;
	char *got_text, line[128];

	bgp_dpath_show_json(json, &shown);
	got_json = json_object_to_json_string_ext(json, JSON_C_TO_STRING_PLAIN);
	if (strcmp(got_json, want_json))
		printf("got %s\nfor %s\n", got_json, want_json);
	snprintfrr(line, sizeof(line), "%s, JSON", name);
	check(line, !strcmp(got_json, want_json));

	got_text = bgp_dpath_show_text(&shown);
	if (!got_text != !want_text || (want_text && strcmp(got_text, want_text)))
		printf("got '%s'\nfor '%s'\n", got_text ?: "", want_text ?: "");
	snprintfrr(line, sizeof(line), "%s, text", name);
	check(line, !got_text == !want_text && (!want_text || !strcmp(got_text, want_text)));

	XFREE(MTYPE_TMP, got_text);
	json_object_free(json);
	bgp_dpath_wire_unintern(&wire);
}

static void shown_case(const char *name, const uint8_t *octets, size_t size,
		       const struct bgp_dpath_tenant *tenant, struct bgp_dpath_from from,
		       const char *want_json, const char *want_text)
{
	shown_wire(name, octets ? bgp_dpath_wire_read(octets, size) : NULL, tenant, from,
		   want_json, want_text);
}

#define DOMAIN(global, local, isf)                                                                \
	"{\"globalAdmin\":" global ",\"localAdmin\":" local ",\"isfSafiType\":" isf "}"
#define EXAMPLE_STRING "\"dPath\":{\"string\":\"6500:2:128 6500:1:70\",\"length\":2,\"segments\":"
#define ONE_SEGMENT                                                                               \
	EXAMPLE_STRING                                                                            \
	"[{\"domains\":[" DOMAIN("6500", "2", "128") "," DOMAIN("6500", "1", "70") "]}]}"
#define TWO_SEGMENTS                                                                              \
	EXAMPLE_STRING                                                                            \
	"[{\"domains\":[" DOMAIN("6500", "2", "128") "]},"                                        \
						     "{\"domains\":[" DOMAIN("6500", "1",         \
									     "70") "]}]}"
#define EXAMPLE_TEXT "      D-PATH: 6500:2:ipvpn 6500:1:evpn"

/* The first domain of a leak on this router: the octets do not say that it is */
static void written_case(void)
{
	const struct bgp_dpath_from leaked = { .origin = BGP_DPATH_BY_GATEWAY, .leaked = true };
	const uint8_t of_1[] = { 1, 0, 0, 0x19, 0x64, 0, 1, 70 };
	struct bgp_dpath_wire *came = bgp_dpath_wire_read(of_1, sizeof(of_1)), *wire;

	wire = bgp_dpath_wire_prepend(came,
				      &(struct bgp_dpath_domain){ .id = { 6500, 2 }, .isf = 128 });
	shown_wire("written here", wire, &has_9, leaked,
		   "{" EXAMPLE_STRING "[{\"domains\":[" DOMAIN("6500", "2", "128") "," DOMAIN(
			   "6500", "1",
			   "70") "]}],\"writtenHere\":1},\"dPathOrigin\":\"leakedHere\"}",
		   EXAMPLE_TEXT ", 1 written here\n");
	bgp_dpath_wire_unintern(&came);
}

/* The longest text that a domain has, 255 times in each of 8 segments */
static void long_case(void)
{
	const size_t size = 8 * (1 + 255 * BGP_DPATH_DOMAIN_SIZE);
	uint8_t *octets = malloc(size);
	struct bgp_dpath_wire *wire;
	json_object *json = json_object_new_object(), *json_dpath, *json_string;
	const char *string = "";
	char *text;

	memset(octets, 255, size);
	wire = bgp_dpath_wire_read(octets, size);
	bgp_dpath_show_json(json, &(struct bgp_dpath_shown){ .wire = wire });
	if (json_object_object_get_ex(json, "dPath", &json_dpath) &&
	    json_object_object_get_ex(json_dpath, "string", &json_string))
		string = json_object_get_string(json_string);
	/* 2040 domains of "4294967295:65535:255" and what is between them */
	check("a long one, JSON", strlen(string) == 2040 * 21 - 1);
	text = bgp_dpath_show_text(&(struct bgp_dpath_shown){ .wire = wire });
	check("a long one, text", text && strlen(text) == strlen("      D-PATH: ") + 2040 * 21 &&
					  text[strlen(text) - 1] == '\n');
	XFREE(MTYPE_TMP, text);
	json_object_free(json);
	bgp_dpath_wire_unintern(&wire);
	free(octets);
}

int main(void)
{
	const struct bgp_dpath_from none = {}, home = { .origin = BGP_DPATH_HOME },
				    fabric = { .origin = BGP_DPATH_THIS_DOMAIN,
					       .crossed_fabric = true },
				    gateway = { .origin = BGP_DPATH_BY_GATEWAY,
						.crossed_fabric = true },
				    leaked = { .origin = BGP_DPATH_BY_GATEWAY, .leaked = true };
	bool words = true;

	shown_case("a path of a table without a tenant", one_segment, sizeof(one_segment), NULL,
		   none, "{" ONE_SEGMENT "}", EXAMPLE_TEXT "\n");
	shown_case("the segments as they came", two_segments, sizeof(two_segments), NULL, none,
		   "{" TWO_SEGMENTS "}", EXAMPLE_TEXT "\n");
	shown_case("the highest numbers", wide, sizeof(wide), NULL, none,
		   "{\"dPath\":{\"string\":\"4294967295:65535:255 7:0:0\",\"length\":2,\"segments\":[{"
		   "\"domains\":[" DOMAIN("4294967295", "65535", "255") "," DOMAIN("7", "0",
										   "0") "]}]}}",
		   "      D-PATH: 4294967295:65535:255 7:0:local\n");
	/* as without any D-PATH in bgpd */
	shown_case("nothing, no tenant", NULL, 0, NULL, none, "{}", NULL);
	shown_case("nothing, a tenant without an id", NULL, 0, &no_id, fabric, "{}", NULL);
	shown_case("a tenant without an id", one_segment, sizeof(one_segment), &no_id, gateway,
		   "{" ONE_SEGMENT "}", EXAMPLE_TEXT "\n");

	shown_case("at home", NULL, 0, &has_1, home, "{\"dPathOrigin\":\"home\"}", NULL);
	shown_case("of this domain", NULL, 0, &has_1, fabric, "{\"dPathOrigin\":\"thisDomain\"}",
		   NULL);
	shown_case("not known", NULL, 0, &has_1, none, "{\"dPathOrigin\":\"notKnown\"}", NULL);
	shown_case("by a gateway", one_segment, sizeof(one_segment), &has_9, gateway,
		   "{" ONE_SEGMENT ",\"dPathOrigin\":\"gateway\"}", EXAMPLE_TEXT "\n");
	shown_case("leaked here", one_segment, sizeof(one_segment), &has_9, leaked,
		   "{" ONE_SEGMENT ",\"dPathOrigin\":\"leakedHere\"}", EXAMPLE_TEXT "\n");
	shown_case("looped", one_segment, sizeof(one_segment), &has_1, gateway,
		   "{" ONE_SEGMENT ",\"dPathOrigin\":\"gateway\",\"dPathLoopedBy\":\"6500:1\"}",
		   EXAMPLE_TEXT ", looped: 6500:1 is of this VRF, not leaked and not announced\n");
	written_case();
	long_case();

	for (enum bgp_dpath_door a = 0; a < BGP_DPATH_DOORS; a++) {
		const char *word = bgp_dpath_door_word(a);

		words &= !word == (a == BGP_DPATH_AS_IT_IS || a == BGP_DPATH_WITH_DOMAIN);
		for (enum bgp_dpath_door b = 0; word && b < a; b++)
			words &= !bgp_dpath_door_word(b) || strcmp(word, bgp_dpath_door_word(b));
	}
	check("a word for each closed door", words);
	return failed;
}
