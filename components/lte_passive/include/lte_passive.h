/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* SIM-less, receive-only cell anomaly heuristics. Pure C: no radio, OS, or allocation. */
#ifndef LTE_PASSIVE_H_
#define LTE_PASSIVE_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define LTE_PASSIVE_MAX_CELLS 64
#define LTE_PASSIVE_MAX_PLMNS 6
#define LTE_PASSIVE_SIB_BIT(n) (1UL << (n))

enum lte_passive_severity {
	LTE_PASSIVE_INFORMATIONAL = 0,
	LTE_PASSIVE_LOW = 1,
	LTE_PASSIVE_MEDIUM = 2,
	LTE_PASSIVE_HIGH = 3,
};

enum lte_passive_alert_code {
	LTE_PASSIVE_ALERT_NONE = 0,
	LTE_PASSIVE_ALERT_NEW_CELL,
	LTE_PASSIVE_ALERT_STRONG_NEW_CELL,
	LTE_PASSIVE_ALERT_DUPLICATE_IDENTITY,
	LTE_PASSIVE_ALERT_IDENTITY_CHANGED,
	LTE_PASSIVE_ALERT_RADIO_CHANGED,
	LTE_PASSIVE_ALERT_SIGNAL_SPIKE,
	LTE_PASSIVE_ALERT_CELL_MISSING,
	LTE_PASSIVE_ALERT_TEST_PLMN,
	LTE_PASSIVE_ALERT_SIB_INCOMPLETE,
	LTE_PASSIVE_ALERT_SIB_LEGACY,
	LTE_PASSIVE_ALERT_SIB_SCHEDULE_CHANGED,
	LTE_PASSIVE_ALERT_CLOCK_OUTLIER,
	LTE_PASSIVE_ALERT_BAND_MISMATCH,
};

struct lte_passive_plmn {
	uint16_t mcc, mnc;
	uint8_t mnc_digits;
};

struct lte_passive_cell {
	uint32_t khz;
	uint16_t pci;
	uint16_t tac;
	uint32_t cell_id;
	int16_t signal_db_x10;
	int16_t snr_db_x10;
	uint16_t prb;
	uint8_t band;
	uint8_t sib_band;
	uint64_t band_mask; /* bit n: the scanned frequency belongs to band n (1-63) */
	uint8_t ports;
	uint8_t nplmn;
	uint8_t si_messages;
	uint8_t si_value_tag;
	uint32_t sib_types;
	int32_t ppb;
	bool sib1;
	bool si_valid;
	bool barred;
	bool tdd;
	bool sib_tdd;
	bool xtal_ok;
	struct lte_passive_plmn plmn[LTE_PASSIVE_MAX_PLMNS];
};

struct lte_passive_config {
	uint8_t learn_scans;
	uint8_t confirm_scans;
	uint8_t missing_scans;
	int16_t signal_spike_db;
	int16_t strong_new_db;
	bool report_other_plmns;
	bool ignore_test_plmn;
};

struct lte_passive_alert {
	uint8_t severity;
	uint8_t code;
	uint32_t khz;
	uint16_t pci;
	uint16_t tac;
	uint32_t cell_id;
	int16_t signal_db_x10;
	char message[160];
};

struct lte_passive_entry {
	uint8_t used;
	uint16_t flags;
	uint8_t seen_count;
	uint8_t missing_count;
	uint32_t first_scan;
	uint32_t last_scan;
	int32_t signal_ema_x10;
	struct lte_passive_cell base;
	struct lte_passive_cell last;
};

struct lte_passive {
	struct lte_passive_config config;
	struct lte_passive_entry entries[LTE_PASSIVE_MAX_CELLS];
	uint32_t scans;
	uint32_t alerts;
	uint8_t learn_remaining;
	bool learning;
};

typedef void (*lte_passive_alert_fn)(const struct lte_passive_alert *alert, void *arg);

void lte_passive_init(struct lte_passive *passive, const struct lte_passive_config *config);
void lte_passive_observe_scan(struct lte_passive *passive, const struct lte_passive_cell *cells,
			      size_t count, lte_passive_alert_fn callback, void *arg);
/* As above, with scan quality: complete=false does not age missing cells; baseline_ok=false does not
 * finish learning. A complete empty scan may establish an empty baseline. */
void lte_passive_observe_scan_ex(struct lte_passive *passive, const struct lte_passive_cell *cells,
				 size_t count, bool complete, bool baseline_ok,
				 lte_passive_alert_fn callback, void *arg);
bool lte_passive_learning(const struct lte_passive *passive);
uint32_t lte_passive_alert_count(const struct lte_passive *passive);
uint32_t lte_passive_baseline_count(const struct lte_passive *passive);
const char *lte_passive_severity_name(uint8_t severity);
const char *lte_passive_alert_name(uint8_t code);

#ifdef __cplusplus
}
#endif

#endif /* LTE_PASSIVE_H_ */