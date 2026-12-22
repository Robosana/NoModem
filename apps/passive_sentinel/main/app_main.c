/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Passive Sentinel: repeated receive-only scans, baseline cell anomalies and SIB indicators. No SIM. */
#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_log.h"
#include "esp_system.h"

#include <esp_sdr/esp_sdr.h>

#include "board_xtal.h"
#include "lte_passive.h"
#include "scan.h"
#include "sdr_os.h"

#ifndef CONFIG_PASSIVE_SENTINEL_BAND
#define CONFIG_PASSIVE_SENTINEL_BAND 0
#endif
#ifndef CONFIG_PASSIVE_SENTINEL_INTERVAL_S
#define CONFIG_PASSIVE_SENTINEL_INTERVAL_S 30
#endif
#ifndef CONFIG_PASSIVE_SENTINEL_LEARN_SCANS
#define CONFIG_PASSIVE_SENTINEL_LEARN_SCANS 1
#endif
#ifndef CONFIG_PASSIVE_SENTINEL_CONFIRM_SCANS
#define CONFIG_PASSIVE_SENTINEL_CONFIRM_SCANS 2
#endif
#ifndef CONFIG_PASSIVE_SENTINEL_MISSING_SCANS
#define CONFIG_PASSIVE_SENTINEL_MISSING_SCANS 3
#endif
#ifndef CONFIG_PASSIVE_SENTINEL_SIGNAL_SPIKE_DB
#define CONFIG_PASSIVE_SENTINEL_SIGNAL_SPIKE_DB 12
#endif
#ifndef CONFIG_PASSIVE_SENTINEL_STRONG_NEW_DB
#define CONFIG_PASSIVE_SENTINEL_STRONG_NEW_DB 10
#endif
#ifndef CONFIG_PASSIVE_SENTINEL_REPORT_OTHER_PLMNS
#define CONFIG_PASSIVE_SENTINEL_REPORT_OTHER_PLMNS 0
#endif
#ifndef CONFIG_PASSIVE_SENTINEL_IGNORE_TEST_PLMN
#define CONFIG_PASSIVE_SENTINEL_IGNORE_TEST_PLMN 1
#endif

#define MONITOR_CORE 1
#define P sdr_console_printf

static const int32_t all_ranges[][2] = {
	{1840000, 1880000}, {1930000, 2020000}, {2110000, 2200000}, {2350000, 2360000}, {2620000, 2690000},
};

static struct cell cells[SCAN_CELLS_MAX];
static struct lte_passive_cell passive_cells[SCAN_CELLS_MAX];
static struct lte_passive passive;
static bool crystal_stored;
static bool last_complete = true;

static size_t json_escape(char *out, size_t size, const char *text)
{
	size_t at = 0;
	if (!size) return 0;
	for (const unsigned char *p = (const unsigned char *)text; *p && at + 2 < size; p++) {
		if (*p == '"' || *p == '\\') {
			out[at++] = '\\';
			out[at++] = (char)*p;
		} else if (*p >= 0x20 && *p < 0x7f) {
			out[at++] = (char)*p;
		} else {
			if (at + 6 >= size) break;
			at += (size_t)snprintf(out + at, size - at, "\\u%04x", (unsigned)*p);
		}
	}
	out[at] = 0;
	return at;
}

static void map_cell(struct lte_passive_cell *out, const struct cell *in)
{
	memset(out, 0, sizeof(*out));
	out->khz = in->khz > 0 ? (uint32_t)in->khz : 0;
	out->pci = (uint16_t)in->pci;
	out->signal_db_x10 = (int16_t)lroundf(in->signal_db * 10.0f);
	out->snr_db_x10 = (int16_t)lroundf(in->snr_db * 10.0f);
	out->prb = (uint16_t)in->nprb;
	out->band = (uint8_t)in->band;
	out->band_mask = scan_band_mask(in->khz);
	out->ports = (uint8_t)in->ports;
	out->ppb = in->ppb;
	out->tdd = in->layout >= CS_TDD_NORMAL;
	out->xtal_ok = in->xtal_ok;
	out->sib1 = in->sib1;
	out->si_valid = in->sib1 && in->si.si_messages > 0;
	if (!in->sib1) return;
	out->tac = (uint16_t)in->si.tac;
	out->cell_id = in->si.cell_id;
	out->barred = in->si.barred;
	out->sib_band = (uint8_t)in->si.band;
	out->sib_tdd = in->si.tdd;
	out->si_messages = (uint8_t)in->si.si_messages;
	out->si_value_tag = (uint8_t)in->si.si_value_tag;
	out->sib_types = in->si.sib_types;
	out->nplmn = in->si.nplmn > 0 ? (uint8_t)in->si.nplmn : 0;
	if (out->nplmn > LTE_PASSIVE_MAX_PLMNS) out->nplmn = LTE_PASSIVE_MAX_PLMNS;
	for (unsigned i = 0; i < out->nplmn; i++) {
		out->plmn[i].mcc = in->si.plmn[i].mcc < 0 ? UINT16_MAX : (uint16_t)in->si.plmn[i].mcc;
		out->plmn[i].mnc = (uint16_t)in->si.plmn[i].mnc;
		out->plmn[i].mnc_digits = (uint8_t)in->si.plmn[i].mnc_digits;
	}
}

static void print_plmns(const struct cell *c)
{
	P("[");
	for (int i = 0; i < c->si.nplmn && i < 6; i++) {
		P("%s\"%03d-%0*d\"", i ? "," : "", c->si.plmn[i].mcc, c->si.plmn[i].mnc_digits,
		  c->si.plmn[i].mnc);
	}
	P("]");
}

static void print_sib_types(uint32_t types)
{
	bool first = true;
	P("[");
	for (unsigned i = 0; i < 32; i++) {
		if (!(types & (1UL << i))) continue;
		P("%s%u", first ? "" : ",", i);
		first = false;
	}
	P("]");
}

static void print_cell(const struct cell *c, unsigned scan, bool learning)
{
	P("PASSIVE_OBS {\"type\":\"cell\",\"mode\":\"passive\",\"phase\":\"%s\",\"scan\":%u,"
	  "\"khz\":%ld,\"pci\":%d,\"band\":%d,\"prb\":%d,\"ports\":%d,\"tdd\":%s,"
	  "\"signal_db\":%.1f,\"snr_db\":%.1f,\"ppb\":%ld,\"xtal_ok\":%s,\"sib1\":%s",
	  learning ? "learning" : "monitoring", scan, (long)c->khz, c->pci, c->band,
	  c->nprb, c->ports, c->layout >= CS_TDD_NORMAL ? "true" : "false", c->signal_db,
	  c->snr_db, (long)c->ppb, c->xtal_ok ? "true" : "false", c->sib1 ? "true" : "false");
	if (c->sib1) {
		P(",\"plmn\":");
		print_plmns(c);
		P(",\"tac\":%u,\"cell_id\":%u,\"barred\":%s,\"sib_band\":%d,\"sib_tdd\":%s,"
		  "\"si_messages\":%u,\"si_value_tag\":%u,\"sib_types\":", c->si.tac, c->si.cell_id,
		  c->si.barred ? "true" : "false", c->si.band, c->si.tdd ? "true" : "false",
		  c->si.si_messages, c->si.si_value_tag);
		print_sib_types(c->si.sib_types);
	}
	P("}\n");
}

static void print_alert(const struct lte_passive_alert *alert, void *arg)
{
	(void)arg;
	char message[192];
	json_escape(message, sizeof(message), alert->message);
	const int signal = alert->signal_db_x10;
	const int whole = signal / 10;
	const int fraction = abs(signal % 10);
	P("PASSIVE_ALERT {\"severity\":\"%s\",\"severity_id\":%u,\"code\":%u,\"name\":\"%s\","
	  "\"message\":\"%s\",\"khz\":%lu,\"pci\":%u,\"tac\":%u,\"cell_id\":%lu,"
	  "\"signal_db\":%s%d.%d}\n", lte_passive_severity_name(alert->severity),
	  (unsigned)alert->severity, (unsigned)alert->code, lte_passive_alert_name(alert->code),
	  message, (unsigned long)alert->khz, (unsigned)alert->pci, (unsigned)alert->tac,
	  (unsigned long)alert->cell_id, signal < 0 && whole == 0 ? "-" : "", whole, fraction);
}

static void status(const char *state, unsigned scan_cells)
{
	P("PASSIVE_STATUS {\"mode\":\"passive\",\"state\":\"%s\",\"scan\":%lu,\"cells\":%u,"
	  "\"baseline\":%lu,\"alerts\":%lu,\"complete\":%s}\n", state, (unsigned long)passive.scans,
	  scan_cells, (unsigned long)lte_passive_baseline_count(&passive),
	  (unsigned long)passive.alerts, last_complete ? "true" : "false");
}

static int configured_ranges(int32_t ranges[][2])
{
	if (CONFIG_PASSIVE_SENTINEL_BAND == 0) {
		const int count = (int)(sizeof(all_ranges) / sizeof(all_ranges[0]));
		memcpy(ranges, all_ranges, sizeof(all_ranges));
		return count;
	}
	if (scan_band_range(CONFIG_PASSIVE_SENTINEL_BAND, &ranges[0][0], &ranges[0][1]) != 0) return 0;
	return 1;
}

static void calibrate(int n)
{
	enum { tolerance_ppb = 1000 };
	int32_t values[SCAN_CELLS_MAX];
	int count = 0;
	for (int i = 0; i < n; i++) {
		if (!cells[i].xtal_ok || cells[i].ppb < -SCAN_XTAL_MAX_PPB ||
		    cells[i].ppb > SCAN_XTAL_MAX_PPB) continue;
		const int32_t ppb = cells[i].ppb;
		int at = count++;
		while (at > 0 && values[at - 1] > ppb) {
			values[at] = values[at - 1];
			at--;
		}
		values[at] = ppb;
	}
	if (!count) return;
	const int32_t ppb = values[count / 2];
	int32_t stored = 0;
	const bool have = board_xtal_load(&stored) == 0;
	const int64_t delta = (int64_t)stored - ppb;
	if (!have || delta > tolerance_ppb || delta < -tolerance_ppb) (void)board_xtal_store(ppb);
	crystal_stored = true;
	(void)esp_sdr_set_freq_corr_ppb(ppb);
}

static void monitor_task(void *arg)
{
	(void)arg;
	int32_t ranges[5][2];
	const int nranges = configured_ranges(ranges);
	if (!nranges) {
		last_complete = false;
		status("error", 0);
		P("passive_sentinel: no supported frequencies for band %d\n", CONFIG_PASSIVE_SENTINEL_BAND);
		vTaskDelete(NULL);
		return;
	}

	int32_t ppb = 0;
	crystal_stored = board_xtal_load(&ppb) == 0;
	int rc = esp_sdr_set_freq_corr_ppb(ppb);
	if (rc == 0) rc = esp_sdr_init();
	if (rc == 0) rc = esp_sdr_rx_set_lpf(0);
	if (rc == 0) rc = esp_sdr_rx_set_gain(40);
	if (rc == 0) rc = scan_init();
	if (rc != 0) {
		last_complete = false;
		status("error", 0);
		P("passive_sentinel: start failed (%d)\n", rc);
		vTaskDelete(NULL);
		return;
	}

	const struct lte_passive_config config = {
		.learn_scans = CONFIG_PASSIVE_SENTINEL_LEARN_SCANS,
		.confirm_scans = CONFIG_PASSIVE_SENTINEL_CONFIRM_SCANS,
		.missing_scans = CONFIG_PASSIVE_SENTINEL_MISSING_SCANS,
		.signal_spike_db = CONFIG_PASSIVE_SENTINEL_SIGNAL_SPIKE_DB,
		.strong_new_db = CONFIG_PASSIVE_SENTINEL_STRONG_NEW_DB,
		.report_other_plmns = CONFIG_PASSIVE_SENTINEL_REPORT_OTHER_PLMNS,
		.ignore_test_plmn = CONFIG_PASSIVE_SENTINEL_IGNORE_TEST_PLMN,
	};
	lte_passive_init(&passive, &config);
	P("passive_sentinel: receive only, no SIM; band %d, baseline scans %d\n",
	  CONFIG_PASSIVE_SENTINEL_BAND, CONFIG_PASSIVE_SENTINEL_LEARN_SCANS);

	for (;;) {
		status("scanning", 0);
		struct scan_report report;
		const int n = scan_run_ex(ranges, nranges, crystal_stored ? 3 : CS_SHIFTS_WIDE,
					  cells, SCAN_CELLS_MAX, &report);
		last_complete = report.complete;
		const bool learning = lte_passive_learning(&passive);
		for (int i = 0; i < n; i++) map_cell(&passive_cells[i], &cells[i]);
		lte_passive_observe_scan_ex(&passive, passive_cells, (size_t)n, report.complete,
					    report.baseline_ok, print_alert, NULL);
		for (int i = 0; i < n; i++) print_cell(&cells[i], passive.scans, learning);
		if (!report.complete)
			P("passive_sentinel: partial scan (stopped %d, table full %d, tune failures %d, "
			  "capture failures %d)\n", (int)report.stopped, (int)report.table_full,
			  report.tune_failures, report.capture_failures);
		if (lte_passive_learning(&passive) && n == 0)
			P("passive_sentinel: baseline not established (no cells)\n");
		status(lte_passive_learning(&passive) ? "learning" : "monitoring", (unsigned)n);
		calibrate(n);
		P("PASSIVE_STATUS {\"mode\":\"passive\",\"state\":\"idle\",\"scan\":%lu,\"alerts\":%lu,"
		  "\"complete\":%s}\n", (unsigned long)passive.scans, (unsigned long)passive.alerts,
		  last_complete ? "true" : "false");
		vTaskDelay(pdMS_TO_TICKS(CONFIG_PASSIVE_SENTINEL_INTERVAL_S * 1000));
	}
}

void app_main(void)
{
	sdr_os_init();
	esp_log_set_vprintf(sdr_console_vprintf);
	if (xTaskCreatePinnedToCore(monitor_task, "passive", 16384, NULL, 5, NULL, MONITOR_CORE) != pdPASS) {
		P("passive_sentinel: no memory for the monitor task\n");
	}
}