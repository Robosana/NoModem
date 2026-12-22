/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* cc -std=c11 -Wall -Wextra -Werror -Iinclude lte_passive.c tests/passive_test.c -o passive_test */
#include <stdio.h>
#include <string.h>

#include "lte_passive.h"

static int failures;
static struct lte_passive_alert seen[32];
static int seen_count;

#define CHECK(cond) do { \
	if (!(cond)) { \
		fprintf(stderr, "FAIL %s:%d: %s\n", __func__, __LINE__, #cond); \
		failures++; \
	} \
} while (0)

static struct lte_passive_config config(void)
{
	return (struct lte_passive_config){
		.learn_scans = 1,
		.confirm_scans = 2,
		.missing_scans = 2,
		.signal_spike_db = 12,
		.strong_new_db = 10,
		.report_other_plmns = false,
		.ignore_test_plmn = true,
	};
}

static struct lte_passive_cell cell(uint32_t khz, uint16_t pci, uint16_t mcc, uint16_t mnc,
				    uint16_t tac, uint32_t cell_id)
{
	struct lte_passive_cell c = {
		.khz = khz,
		.pci = pci,
		.tac = tac,
		.cell_id = cell_id,
		.signal_db_x10 = -600,
		.snr_db_x10 = 100,
		.prb = 50,
		.band = 1,
		.ports = 2,
		.nplmn = 1,
		.si_messages = 3,
		.si_value_tag = 1,
		.sib_types = LTE_PASSIVE_SIB_BIT(3) | LTE_PASSIVE_SIB_BIT(5),
		.sib1 = true,
		.si_valid = true,
		.plmn[0] = {.mcc = mcc, .mnc = mnc, .mnc_digits = 3},
	};
	return c;
}

static void collect(const struct lte_passive_alert *alert, void *arg)
{
	(void)arg;
	if (seen_count < (int)(sizeof(seen) / sizeof(seen[0]))) seen[seen_count] = *alert;
	seen_count++;
}

static void scan_flags(struct lte_passive *p, const struct lte_passive_cell *cells, size_t count,
		       bool complete, bool baseline_ok)
{
	seen_count = 0;
	memset(seen, 0, sizeof(seen));
	lte_passive_observe_scan_ex(p, cells, count, complete, baseline_ok, collect, NULL);
}

static void scan_ex(struct lte_passive *p, const struct lte_passive_cell *cells, size_t count,
		    bool complete)
{
	scan_flags(p, cells, count, complete, complete);
}

static void scan(struct lte_passive *p, const struct lte_passive_cell *cells, size_t count)
{
	scan_flags(p, cells, count, true, true);
}

static int has_code(uint8_t code)
{
	for (int i = 0; i < seen_count && i < (int)(sizeof(seen) / sizeof(seen[0])); i++) {
		if (seen[i].code == code) return 1;
	}
	return 0;
}

static const struct lte_passive_alert *find_code(uint8_t code)
{
	for (int i = 0; i < seen_count && i < (int)(sizeof(seen) / sizeof(seen[0])); i++) {
		if (seen[i].code == code) return &seen[i];
	}
	return NULL;
}

static void test_baseline_and_identity_change(void)
{
	struct lte_passive p;
	struct lte_passive_config cfg = config();
	struct lte_passive_cell c = cell(2140000, 37, 310, 260, 100, 1234);
	struct lte_passive_cell changed = cell(2140000, 37, 310, 260, 100, 9999);

	lte_passive_init(&p, &cfg);
	scan(&p, &c, 1);
	CHECK(lte_passive_learning(&p) == false);
	CHECK(seen_count == 0);
	scan(&p, &c, 1);
	CHECK(seen_count == 0);
	scan(&p, &changed, 1);
	CHECK(has_code(LTE_PASSIVE_ALERT_IDENTITY_CHANGED));
	CHECK(find_code(LTE_PASSIVE_ALERT_IDENTITY_CHANGED)->severity == LTE_PASSIVE_HIGH);
	scan(&p, &changed, 1);
	CHECK(!has_code(LTE_PASSIVE_ALERT_IDENTITY_CHANGED));
}

static void test_new_cell_confirmation(void)
{
	struct lte_passive p;
	struct lte_passive_config cfg = config();
	struct lte_passive_cell base = cell(2140000, 37, 310, 260, 100, 1234);
	struct lte_passive_cell added = cell(2145000, 41, 310, 260, 100, 5678);

	lte_passive_init(&p, &cfg);
	scan(&p, &base, 1);
	scan(&p, (struct lte_passive_cell[]){base, added}, 2);
	CHECK(!has_code(LTE_PASSIVE_ALERT_NEW_CELL));
	scan(&p, (struct lte_passive_cell[]){base, added}, 2);
	CHECK(has_code(LTE_PASSIVE_ALERT_NEW_CELL));
	CHECK(find_code(LTE_PASSIVE_ALERT_NEW_CELL)->severity == LTE_PASSIVE_LOW);
}

static void test_duplicate_and_strong_new_cell(void)
{
	struct lte_passive p;
	struct lte_passive_config cfg = config();
	struct lte_passive_cell base = cell(2140000, 37, 310, 260, 100, 1234);
	struct lte_passive_cell clone = cell(2145000, 41, 310, 260, 100, 1234);

	lte_passive_init(&p, &cfg);
	scan(&p, &base, 1);
	scan(&p, (struct lte_passive_cell[]){base, clone}, 2);
	scan(&p, (struct lte_passive_cell[]){base, clone}, 2);
	CHECK(has_code(LTE_PASSIVE_ALERT_DUPLICATE_IDENTITY));
	CHECK(find_code(LTE_PASSIVE_ALERT_DUPLICATE_IDENTITY)->severity == LTE_PASSIVE_MEDIUM);

	struct lte_passive_cell strong = cell(2145000, 41, 310, 260, 100, 5678);
	strong.signal_db_x10 = -400;
	lte_passive_init(&p, &cfg);
	scan(&p, &base, 1);
	scan(&p, (struct lte_passive_cell[]){base, strong}, 2);
	scan(&p, (struct lte_passive_cell[]){base, strong}, 2);
	CHECK(has_code(LTE_PASSIVE_ALERT_STRONG_NEW_CELL));
	CHECK(find_code(LTE_PASSIVE_ALERT_STRONG_NEW_CELL)->severity == LTE_PASSIVE_MEDIUM);
}

static void test_signal_spike_and_missing(void)
{
	struct lte_passive p;
	struct lte_passive_config cfg = config();
	struct lte_passive_cell base = cell(2140000, 37, 310, 260, 100, 1234);
	struct lte_passive_cell loud = base;
	loud.signal_db_x10 = -400;

	lte_passive_init(&p, &cfg);
	scan(&p, &base, 1);
	scan(&p, &loud, 1);
	CHECK(has_code(LTE_PASSIVE_ALERT_SIGNAL_SPIKE));
	CHECK(find_code(LTE_PASSIVE_ALERT_SIGNAL_SPIKE)->severity == LTE_PASSIVE_LOW);

	lte_passive_init(&p, &cfg);
	scan(&p, &base, 1);
	scan(&p, &base, 0);
	CHECK(!has_code(LTE_PASSIVE_ALERT_CELL_MISSING));
	scan(&p, &base, 0);
	CHECK(has_code(LTE_PASSIVE_ALERT_CELL_MISSING));
	CHECK(find_code(LTE_PASSIVE_ALERT_CELL_MISSING)->severity == LTE_PASSIVE_INFORMATIONAL);
}

static void test_sib_indicators(void)
{
	struct lte_passive p;
	struct lte_passive_config cfg = config();
	struct lte_passive_cell base = cell(2140000, 37, 310, 260, 100, 1234);
	base.si_messages = 1;
	base.sib_types = LTE_PASSIVE_SIB_BIT(3) | LTE_PASSIVE_SIB_BIT(6) | LTE_PASSIVE_SIB_BIT(7);

	lte_passive_init(&p, &cfg);
	scan(&p, &base, 1);
	scan(&p, &base, 1);
	CHECK(has_code(LTE_PASSIVE_ALERT_SIB_INCOMPLETE));
	CHECK(has_code(LTE_PASSIVE_ALERT_SIB_LEGACY));

	struct lte_passive_cell changed = base;
	changed.sib_types = LTE_PASSIVE_SIB_BIT(3) | LTE_PASSIVE_SIB_BIT(5);
	scan(&p, &changed, 1);
	CHECK(has_code(LTE_PASSIVE_ALERT_SIB_SCHEDULE_CHANGED));
}

static void test_empty_partial_and_enrichment(void)
{
	struct lte_passive p;
	struct lte_passive_config cfg = config();
	struct lte_passive_cell base = cell(2140000, 37, 310, 260, 100, 1234);

	lte_passive_init(&p, &cfg);
	scan_ex(&p, &base, 0, false);
	CHECK(lte_passive_learning(&p));
	scan_flags(&p, &base, 1, false, true);
	CHECK(!lte_passive_learning(&p));
	CHECK(lte_passive_baseline_count(&p) == 1);

	/* A complete empty survey leaves an empty baseline; later cells are reported, not trusted. */
	lte_passive_init(&p, &cfg);
	scan(&p, &base, 0);
	CHECK(!lte_passive_learning(&p));
	CHECK(lte_passive_baseline_count(&p) == 0);
	scan(&p, &base, 1);
	CHECK(!has_code(LTE_PASSIVE_ALERT_NEW_CELL));
	scan(&p, &base, 1);
	CHECK(has_code(LTE_PASSIVE_ALERT_NEW_CELL));
	CHECK(find_code(LTE_PASSIVE_ALERT_NEW_CELL)->severity == LTE_PASSIVE_LOW);

	/* A partial empty scan proves nothing absent; complete empty scans still do. */
	lte_passive_init(&p, &cfg);
	scan(&p, &base, 1);
	scan_ex(&p, &base, 0, false);
	CHECK(!has_code(LTE_PASSIVE_ALERT_CELL_MISSING));
	scan(&p, &base, 0);
	CHECK(!has_code(LTE_PASSIVE_ALERT_CELL_MISSING));
	scan(&p, &base, 0);
	CHECK(has_code(LTE_PASSIVE_ALERT_CELL_MISSING));

	/* A baseline without MIB/SIB1 is enriched, not reported as a radio/identity change. */
	struct lte_passive_cell weak = cell(2140000, 37, 310, 260, 100, 1234);
	weak.sib1 = false;
	weak.si_valid = false;
	weak.nplmn = 0;
	weak.prb = 0;
	weak.ports = 0;
	struct lte_passive_cell full = cell(2140000, 37, 310, 260, 100, 1234);
	lte_passive_init(&p, &cfg);
	scan(&p, &weak, 1);
	scan(&p, &full, 1);
	CHECK(!has_code(LTE_PASSIVE_ALERT_RADIO_CHANGED));
	CHECK(!has_code(LTE_PASSIVE_ALERT_IDENTITY_CHANGED));

	struct lte_passive_cell changed = full;
	changed.cell_id = 9999;
	scan(&p, &changed, 1);
	CHECK(has_code(LTE_PASSIVE_ALERT_IDENTITY_CHANGED));

	/* A decoded TAC/cell ID is evidence even when the baseline PLMN was not decodable. */
	struct lte_passive_cell no_plmn = full;
	no_plmn.nplmn = 0;
	no_plmn.plmn[0].mcc = UINT16_MAX;
	lte_passive_init(&p, &cfg);
	scan(&p, &no_plmn, 1);
	scan(&p, &changed, 1);
	CHECK(has_code(LTE_PASSIVE_ALERT_IDENTITY_CHANGED));
	lte_passive_init(&p, &cfg);
	scan(&p, &no_plmn, 1);
	scan(&p, &full, 1);
	CHECK(!has_code(LTE_PASSIVE_ALERT_IDENTITY_CHANGED));

	/* The confirming sighting supplies the identity for new-cell classification. */
	struct lte_passive_cell blind = cell(2145000, 41, 310, 260, 100, 5678);
	blind.sib1 = false;
	blind.si_valid = false;
	blind.nplmn = 0;
	struct lte_passive_cell added = cell(2145000, 41, 310, 260, 100, 5678);
	lte_passive_init(&p, &cfg);
	scan(&p, &base, 1);
	scan(&p, (struct lte_passive_cell[]){base, blind}, 2);
	CHECK(!has_code(LTE_PASSIVE_ALERT_NEW_CELL));
	scan(&p, (struct lte_passive_cell[]){base, added}, 2);
	CHECK(has_code(LTE_PASSIVE_ALERT_NEW_CELL));

	/* If the confirming sighting lacks SIB1, classification waits for a later full sighting. */
	lte_passive_init(&p, &cfg);
	scan(&p, &base, 1);
	scan(&p, (struct lte_passive_cell[]){base, added}, 2);
	scan(&p, (struct lte_passive_cell[]){base, blind}, 2);
	CHECK(!has_code(LTE_PASSIVE_ALERT_NEW_CELL));
	scan(&p, (struct lte_passive_cell[]){base, added}, 2);
	CHECK(has_code(LTE_PASSIVE_ALERT_NEW_CELL));

	/* Empty baseline: an identity-less confirmation alerts once, not again when SIB1 arrives. */
	lte_passive_init(&p, &cfg);
	scan(&p, &base, 0);
	scan(&p, (struct lte_passive_cell[]){base, blind}, 2);
	scan(&p, (struct lte_passive_cell[]){base, blind}, 2);
	CHECK(has_code(LTE_PASSIVE_ALERT_NEW_CELL));
	scan(&p, (struct lte_passive_cell[]){base, added}, 2);
	CHECK(!has_code(LTE_PASSIVE_ALERT_NEW_CELL));
}

static void test_clock_and_band_anomalies(void)
{
	struct lte_passive p;
	struct lte_passive_config cfg = config();
	struct lte_passive_cell a = cell(2140000, 37, 310, 260, 100, 1234);
	struct lte_passive_cell b = cell(2145000, 41, 310, 260, 100, 5678);
	struct lte_passive_cell c = cell(2150000, 55, 310, 260, 100, 9012);
	a.xtal_ok = b.xtal_ok = c.xtal_ok = true;
	a.ppb = b.ppb = c.ppb = 1000;
	struct lte_passive_cell cells[] = {a, b, c};

	lte_passive_init(&p, &cfg);
	scan(&p, cells, 3);
	struct lte_passive_cell outlier[] = {a, b, c};
	outlier[2].ppb = 10000;
	scan(&p, outlier, 3);
	CHECK(has_code(LTE_PASSIVE_ALERT_CLOCK_OUTLIER));
	CHECK(find_code(LTE_PASSIVE_ALERT_CLOCK_OUTLIER)->severity == LTE_PASSIVE_INFORMATIONAL);

	struct lte_passive_cell mismatch = a;
	mismatch.sib_band = 3;
	lte_passive_init(&p, &cfg);
	scan(&p, &a, 1);
	scan(&p, &mismatch, 1);
	CHECK(has_code(LTE_PASSIVE_ALERT_BAND_MISMATCH));
	CHECK(find_code(LTE_PASSIVE_ALERT_BAND_MISMATCH)->severity == LTE_PASSIVE_LOW);

	/* Overlapping bands: SIB1 band 4 is valid on a frequency also used by band 1. */
	struct lte_passive_cell overlap = a;
	overlap.band_mask = (1ULL << 1) | (1ULL << 4);
	overlap.sib_band = 4;
	lte_passive_init(&p, &cfg);
	scan(&p, &a, 1);
	scan(&p, &overlap, 1);
	CHECK(!has_code(LTE_PASSIVE_ALERT_BAND_MISMATCH));
	overlap.sib_band = 3;
	scan(&p, &overlap, 1);
	CHECK(has_code(LTE_PASSIVE_ALERT_BAND_MISMATCH));

	/* Extreme API inputs must not overflow the clock statistics. */
	struct lte_passive_cell extreme[] = {a, b, c};
	extreme[0].xtal_ok = extreme[1].xtal_ok = extreme[2].xtal_ok = true;
	extreme[0].ppb = INT32_MIN;
	extreme[1].ppb = 0;
	extreme[2].ppb = INT32_MAX;
	lte_passive_init(&p, &cfg);
	scan(&p, extreme, 3);
	scan(&p, extreme, 3);
	CHECK(has_code(LTE_PASSIVE_ALERT_CLOCK_OUTLIER));
}

static void test_other_and_test_plmns(void)
{
	struct lte_passive p;
	struct lte_passive_config cfg = config();
	struct lte_passive_cell base = cell(2140000, 37, 310, 260, 100, 1234);
	struct lte_passive_cell other = cell(2145000, 41, 311, 480, 200, 5678);

	lte_passive_init(&p, &cfg);
	scan(&p, &base, 1);
	scan(&p, (struct lte_passive_cell[]){base, other}, 2);
	scan(&p, (struct lte_passive_cell[]){base, other}, 2);
	CHECK(!has_code(LTE_PASSIVE_ALERT_NEW_CELL));

	cfg.report_other_plmns = true;
	lte_passive_init(&p, &cfg);
	scan(&p, &base, 1);
	scan(&p, (struct lte_passive_cell[]){base, other}, 2);
	scan(&p, (struct lte_passive_cell[]){base, other}, 2);
	CHECK(has_code(LTE_PASSIVE_ALERT_NEW_CELL));

	struct lte_passive_cell test = cell(2140000, 37, 1, 1, 100, 1234);
	test.plmn[0].mnc_digits = 2;
	cfg.ignore_test_plmn = false;
	lte_passive_init(&p, &cfg);
	scan(&p, &test, 1);
	scan(&p, &test, 1);
	CHECK(has_code(LTE_PASSIVE_ALERT_TEST_PLMN));
}

int main(void)
{
	test_baseline_and_identity_change();
	test_new_cell_confirmation();
	test_duplicate_and_strong_new_cell();
	test_signal_spike_and_missing();
	test_sib_indicators();
	test_clock_and_band_anomalies();
	test_other_and_test_plmns();
	test_empty_partial_and_enrichment();
	if (failures) {
		fprintf(stderr, "%d test(s) failed\n", failures);
		return 1;
	}
	puts("lte_passive: all tests passed");
	return 0;
}