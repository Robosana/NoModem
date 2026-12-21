/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Host tests for the RRC/NAS fields the monitor needs.
 * cc -std=c11 -Wall -Wextra -ffunction-sections -fdata-sections -I. \
 *    s3_lte_dl.c s3_lte_nas.c tests/monitor_parse_test.c -Wl,--gc-sections -o monitor_parse_test */
#include <stdio.h>
#include <string.h>

#include "s3_lte_dl.h"
#include "s3_lte_nas.h"

static int failures;

#define CHECK(cond) do { \
	if (!(cond)) { \
		fprintf(stderr, "FAIL %s:%d: %s\n", __func__, __LINE__, #cond); \
		failures++; \
	} \
} while (0)

struct bits {
	unsigned char data[16];
	size_t at;
};

static void put(struct bits *b, unsigned value, unsigned count)
{
	for (unsigned i = count; i-- > 0;) {
		if (value & (1U << i)) b->data[b->at / 8] |= 0x80U >> (b->at % 8);
		b->at++;
	}
}

/* DL-DCCH header (c1, RRCConnectionRelease, transaction 0), criticalExtensions c1/r8. */
static void release_header(struct bits *b, unsigned optional, unsigned cause)
{
	put(b, 0, 1);
	put(b, S3_LTE_RRC_DL_CONNECTION_RELEASE, 4);
	put(b, 0, 2);
	put(b, 0, 1); /* criticalExtensions c1 */
	put(b, 0, 2); /* rrcConnectionRelease-r8 */
	put(b, optional, 3);
	put(b, cause, 2);
}

static void test_release_redirect(void)
{
	static const struct {
		unsigned choice;
		unsigned expected;
	} cases[] = {
		{0, S3_LTE_REDIRECT_EUTRA},
		{1, S3_LTE_REDIRECT_GERAN},
		{2, S3_LTE_REDIRECT_UTRA},
		{3, S3_LTE_REDIRECT_UTRA},
		{4, S3_LTE_REDIRECT_CDMA2000},
		{5, S3_LTE_REDIRECT_CDMA2000},
	};
	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		struct bits b = {0};
		release_header(&b, 4, 1);
		put(&b, 0, 1); /* root choice */
		put(&b, cases[i].choice, 3);
		struct s3_lte_rrc_release release;
		CHECK(s3_lte_rrc_connection_release(b.data, (b.at + 7) / 8, &release) == 0);
		CHECK(release.transaction == 0);
		CHECK(release.cause == 1);
		CHECK(release.redirect == cases[i].expected);
	}
}

static void test_release_no_redirect(void)
{
	struct bits b = {0};
	release_header(&b, 0, 1);
	struct s3_lte_rrc_release release;
	CHECK(s3_lte_rrc_connection_release(b.data, (b.at + 7) / 8, &release) == 0);
	CHECK(release.redirect == S3_LTE_REDIRECT_NONE);
}

static void test_release_extended_redirect(void)
{
	struct bits b = {0};
	release_header(&b, 4, 0);
	put(&b, 1, 1); /* extension */
	struct s3_lte_rrc_release release;
	CHECK(s3_lte_rrc_connection_release(b.data, (b.at + 7) / 8, &release) == 0);
	CHECK(release.redirect == S3_LTE_REDIRECT_OTHER);
}

static void test_identity_type(void)
{
	static const unsigned char identity_imsi[] = {0x07, 0x55, 0x01};
	static const unsigned char identity_imei[] = {0x07, 0x55, 0x02};
	struct s3_lte_nas_dl msg;
	CHECK(s3_lte_nas_parse(identity_imsi, sizeof(identity_imsi), &msg) == 0);
	CHECK(msg.type == S3_LTE_EMM_IDENTITY_REQUEST);
	CHECK(msg.identity_type == 1);
	CHECK(s3_lte_nas_parse(identity_imei, sizeof(identity_imei), &msg) == 0);
	CHECK(msg.identity_type == 2);
}

static void test_nas_null_cipher_fields(void)
{
	/* EMM Security Mode Command: EEA0/EIA2, KSI 0, two capability octets. */
	static const unsigned char smc[] = {0x07, 0x5d, 0x02, 0x00, 0x02, 0xa0, 0x20};
	struct s3_lte_nas_dl msg;
	CHECK(s3_lte_nas_parse(smc, sizeof(smc), &msg) == 0);
	CHECK(msg.type == S3_LTE_EMM_SECURITY_MODE_COMMAND);
	CHECK(msg.eea == 0);
	CHECK(msg.eia == 2);
}

int main(void)
{
	test_release_redirect();
	test_release_no_redirect();
	test_release_extended_redirect();
	test_identity_type();
	test_nas_null_cipher_fields();
	if (failures) {
		fprintf(stderr, "%d test(s) failed\n", failures);
		return 1;
	}
	puts("monitor parsers: all tests passed");
	return 0;
}