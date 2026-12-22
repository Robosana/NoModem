/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include "lte_passive.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

enum entry_flags {
	entry_trusted = 1 << 0,
	entry_confirmed = 1 << 1,
	entry_alert_new = 1 << 2,
	entry_alert_missing = 1 << 3,
	entry_alert_identity = 1 << 4,
	entry_alert_radio = 1 << 5,
	entry_alert_signal = 1 << 6,
	entry_alert_sib_incomplete = 1 << 7,
	entry_alert_plmn = 1 << 8,
	entry_alert_sib_legacy = 1 << 9,
	entry_alert_sib_schedule = 1 << 10,
	entry_alert_clock = 1 << 11,
	entry_alert_band = 1 << 12,
};

static const struct lte_passive_config defaults = {
	.learn_scans = 1,
	.confirm_scans = 2,
	.missing_scans = 3,
	.signal_spike_db = 12,
	.strong_new_db = 10,
	.report_other_plmns = false,
	.ignore_test_plmn = true,
};

static bool plmn_valid(const struct lte_passive_plmn *plmn)
{
	return plmn->mcc != UINT16_MAX && (plmn->mnc_digits == 2 || plmn->mnc_digits == 3);
}

static bool plmn_equal(const struct lte_passive_plmn *a, const struct lte_passive_plmn *b)
{
	return a->mcc == b->mcc && a->mnc == b->mnc && a->mnc_digits == b->mnc_digits;
}

static bool identity_valid(const struct lte_passive_cell *cell)
{
	return cell->sib1 && cell->nplmn > 0 && plmn_valid(&cell->plmn[0]);
}

static bool identity_equal(const struct lte_passive_cell *a, const struct lte_passive_cell *b)
{
	return identity_valid(a) && identity_valid(b) && plmn_equal(&a->plmn[0], &b->plmn[0]) &&
	       a->tac == b->tac && a->cell_id == b->cell_id;
}

static struct lte_passive_entry *find_radio(struct lte_passive *passive,
					    const struct lte_passive_cell *cell)
{
	struct lte_passive_entry *best = NULL;
	uint32_t best_delta = UINT32_MAX;
	for (size_t i = 0; i < LTE_PASSIVE_MAX_CELLS; i++) {
		struct lte_passive_entry *entry = &passive->entries[i];
		if (!entry->used || entry->base.pci != cell->pci) continue;
		const uint32_t delta = entry->base.khz > cell->khz ? entry->base.khz - cell->khz
							       : cell->khz - entry->base.khz;
		if (delta <= 300 && delta < best_delta) {
			best = entry;
			best_delta = delta;
		}
	}
	return best;
}

static struct lte_passive_entry *find_identity(struct lte_passive *passive,
					       const struct lte_passive_cell *cell,
					       const struct lte_passive_entry *except)
{
	if (!identity_valid(cell)) return NULL;
	for (size_t i = 0; i < LTE_PASSIVE_MAX_CELLS; i++) {
		struct lte_passive_entry *entry = &passive->entries[i];
		if (entry == except || !entry->used || !(entry->flags & entry_trusted)) continue;
		if (identity_equal(&entry->base, cell)) return entry;
	}
	return NULL;
}

static struct lte_passive_entry *free_entry(struct lte_passive *passive)
{
	struct lte_passive_entry *oldest = NULL;
	for (size_t i = 0; i < LTE_PASSIVE_MAX_CELLS; i++) {
		struct lte_passive_entry *entry = &passive->entries[i];
		if (!entry->used) return entry;
		if (!(entry->flags & entry_trusted) &&
		    (!oldest || entry->last_scan < oldest->last_scan)) {
			oldest = entry;
		}
	}
	if (oldest) memset(oldest, 0, sizeof(*oldest));
	return oldest;
}

static bool known_plmn(const struct lte_passive *passive, const struct lte_passive_cell *cell)
{
	for (size_t i = 0; i < LTE_PASSIVE_MAX_CELLS; i++) {
		const struct lte_passive_entry *entry = &passive->entries[i];
		if (!entry->used || !(entry->flags & entry_trusted) || !entry->base.sib1) continue;
		for (unsigned j = 0; j < entry->base.nplmn && j < LTE_PASSIVE_MAX_PLMNS; j++) {
			for (unsigned k = 0; k < cell->nplmn && k < LTE_PASSIVE_MAX_PLMNS; k++) {
				if (plmn_valid(&entry->base.plmn[j]) && plmn_valid(&cell->plmn[k]) &&
				    plmn_equal(&entry->base.plmn[j], &cell->plmn[k])) {
					return true;
				}
			}
		}
	}
	return false;
}

static int strongest_known_signal(const struct lte_passive *passive, const struct lte_passive_cell *cell)
{
	int strongest = -32768;
	for (size_t i = 0; i < LTE_PASSIVE_MAX_CELLS; i++) {
		const struct lte_passive_entry *entry = &passive->entries[i];
		if (!entry->used || !(entry->flags & entry_trusted)) continue;
		bool same_plmn = false;
		for (unsigned j = 0; j < entry->base.nplmn && j < LTE_PASSIVE_MAX_PLMNS; j++) {
			for (unsigned k = 0; k < cell->nplmn && k < LTE_PASSIVE_MAX_PLMNS; k++) {
				if (plmn_valid(&entry->base.plmn[j]) && plmn_valid(&cell->plmn[k]) &&
				    plmn_equal(&entry->base.plmn[j], &cell->plmn[k])) {
					same_plmn = true;
				}
			}
		}
		if (same_plmn && entry->base.signal_db_x10 > strongest) {
			strongest = entry->base.signal_db_x10;
		}
	}
	return strongest;
}

static void emit(struct lte_passive *passive, lte_passive_alert_fn callback, void *arg,
		 uint8_t severity, uint8_t code, const struct lte_passive_cell *cell,
		 const char *format, ...)
{
	struct lte_passive_alert alert = {
		.severity = severity,
		.code = code,
		.khz = cell ? cell->khz : 0,
		.pci = cell ? cell->pci : 0,
		.tac = cell ? cell->tac : 0,
		.cell_id = cell ? cell->cell_id : 0,
		.signal_db_x10 = cell ? cell->signal_db_x10 : 0,
	};
	va_list ap;
	va_start(ap, format);
	(void)vsnprintf(alert.message, sizeof(alert.message), format, ap);
	va_end(ap);
	passive->alerts++;
	if (callback) callback(&alert, arg);
}

static void plmn_text(const struct lte_passive_plmn *plmn, char *out, size_t size)
{
	if (!plmn_valid(plmn)) {
		(void)snprintf(out, size, "unknown");
		return;
	}
	if (plmn->mnc_digits == 2) {
		(void)snprintf(out, size, "%03u-%02u", (unsigned)plmn->mcc % 1000U,
			       (unsigned)plmn->mnc % 100U);
	} else {
		(void)snprintf(out, size, "%03u-%03u", (unsigned)plmn->mcc % 1000U,
			       (unsigned)plmn->mnc % 1000U);
	}
}

static void copy_plmns(struct lte_passive_cell *dst, const struct lte_passive_cell *src)
{
	dst->nplmn = src->nplmn;
	memcpy(dst->plmn, src->plmn, sizeof(dst->plmn));
}

static void copy_identity(struct lte_passive_cell *dst, const struct lte_passive_cell *src)
{
	dst->sib1 = src->sib1;
	dst->tac = src->tac;
	dst->cell_id = src->cell_id;
	dst->barred = src->barred;
	dst->sib_band = src->sib_band;
	dst->sib_tdd = src->sib_tdd;
	copy_plmns(dst, src);
}

static void copy_schedule(struct lte_passive_cell *dst, const struct lte_passive_cell *src)
{
	dst->si_messages = src->si_messages;
	dst->si_value_tag = src->si_value_tag;
	dst->sib_types = src->sib_types;
}

/* Learning: keep the richest metadata seen so far; an incomplete later scan must not erase it. */
static void merge_baseline(struct lte_passive_cell *base, const struct lte_passive_cell *obs)
{
	const bool same = identity_valid(base) && identity_valid(obs) && identity_equal(base, obs);
	base->khz = obs->khz;
	base->pci = obs->pci;
	base->signal_db_x10 = obs->signal_db_x10;
	base->snr_db_x10 = obs->snr_db_x10;
	base->ppb = obs->ppb;
	base->xtal_ok = obs->xtal_ok;
	base->band = obs->band;
	base->tdd = obs->tdd;
	if (obs->band_mask) base->band_mask = obs->band_mask;
	if (obs->prb) {
		base->prb = obs->prb;
		base->ports = obs->ports;
	}
	if (!obs->sib1) return;
	copy_identity(base, obs);
	if (obs->si_valid) {
		copy_schedule(base, obs);
		base->si_valid = true;
	} else if (!same) {
		base->si_valid = false;
	}
}

/* Monitoring: fill fields the baseline could not decode, without treating that enrichment as a change. */
static void fill_missing(struct lte_passive_cell *base, const struct lte_passive_cell *obs)
{
	if (!base->band_mask && obs->band_mask) base->band_mask = obs->band_mask;
	if (!base->prb && obs->prb) {
		base->prb = obs->prb;
		base->ports = obs->ports;
	}
	if (!base->sib1 && obs->sib1) {
		copy_identity(base, obs);
		base->si_valid = obs->si_valid;
		if (obs->si_valid) copy_schedule(base, obs);
		return;
	}
	if (!base->sib1 || !obs->sib1 || base->tac != obs->tac || base->cell_id != obs->cell_id)
		return;
	/* Same decoded cell: fill a PLMN list the baseline could not decode, but never overwrite a
	 * different TAC/cell ID (that is the identity-change evidence). */
	if (!identity_valid(base) && identity_valid(obs)) {
		copy_plmns(base, obs);
		if (obs->si_valid) {
			copy_schedule(base, obs);
			base->si_valid = true;
		}
		return;
	}
	if (identity_valid(base) && identity_valid(obs) && plmn_equal(&base->plmn[0], &obs->plmn[0]) &&
	    !base->si_valid && obs->si_valid) {
		copy_schedule(base, obs);
		base->si_valid = true;
	}
}

static void check_plmn(struct lte_passive *passive, struct lte_passive_entry *entry,
		       lte_passive_alert_fn callback, void *arg)
{
	if (passive->config.ignore_test_plmn || (entry->flags & entry_alert_plmn)) return;
	for (unsigned i = 0; i < entry->last.nplmn && i < LTE_PASSIVE_MAX_PLMNS; i++) {
		const struct lte_passive_plmn *plmn = &entry->last.plmn[i];
		if (!plmn_valid(plmn)) continue;
		if (plmn->mcc == 0 || plmn->mcc == 999 || (plmn->mcc == 1 && plmn->mnc == 1)) {
			char text[16];
			plmn_text(plmn, text, sizeof(text));
			emit(passive, callback, arg, LTE_PASSIVE_INFORMATIONAL, LTE_PASSIVE_ALERT_TEST_PLMN,
			     &entry->last, "Cell broadcasts test/reserved PLMN %s", text);
			entry->flags |= entry_alert_plmn;
			return;
		}
	}
}

static void check_sib(struct lte_passive *passive, struct lte_passive_entry *entry,
		      lte_passive_alert_fn callback, void *arg)
{
	const struct lte_passive_cell *cell = &entry->last;
	if (!cell->sib1 || !cell->si_valid) return;
	if (cell->si_messages < 2 && !(entry->flags & entry_alert_sib_incomplete)) {
		emit(passive, callback, arg, LTE_PASSIVE_INFORMATIONAL, LTE_PASSIVE_ALERT_SIB_INCOMPLETE,
		     cell, "SIB1 schedules only %u follow-up SI message(s)", (unsigned)cell->si_messages);
		entry->flags |= entry_alert_sib_incomplete;
	}
	if ((cell->sib_types & (LTE_PASSIVE_SIB_BIT(6) | LTE_PASSIVE_SIB_BIT(7))) &&
	    !(entry->flags & entry_alert_sib_legacy)) {
		emit(passive, callback, arg, LTE_PASSIVE_INFORMATIONAL, LTE_PASSIVE_ALERT_SIB_LEGACY,
		     cell, "Cell broadcasts legacy reselection SIBs%s%s",
		     (cell->sib_types & LTE_PASSIVE_SIB_BIT(6)) ? " SIB6/3G" : "",
		     (cell->sib_types & LTE_PASSIVE_SIB_BIT(7)) ? " SIB7/2G" : "");
		entry->flags |= entry_alert_sib_legacy;
	}
}

struct clock_stats {
	bool valid;
	int64_t median;
	int64_t mad;
};

static struct clock_stats clock_stats(const struct lte_passive_cell *cells, size_t count)
{
	struct clock_stats stats = {0};
	int32_t values[LTE_PASSIVE_MAX_CELLS];
	size_t n = 0;
	for (size_t i = 0; i < count && n < LTE_PASSIVE_MAX_CELLS; i++) {
		if (!cells[i].xtal_ok) continue;
		int32_t value = cells[i].ppb;
		size_t at = n++;
		while (at > 0 && values[at - 1] > value) {
			values[at] = values[at - 1];
			at--;
		}
		values[at] = value;
	}
	if (n < 3) return stats;
	stats.valid = true;
	stats.median = values[n / 2];
	int64_t deviations[LTE_PASSIVE_MAX_CELLS];
	for (size_t i = 0; i < n; i++) {
		int64_t delta = values[i] > stats.median ? (int64_t)values[i] - stats.median
						: stats.median - values[i];
		size_t at = i;
		while (at > 0 && deviations[at - 1] > delta) {
			deviations[at] = deviations[at - 1];
			at--;
		}
		deviations[at] = delta;
	}
	stats.mad = deviations[n / 2];
	return stats;
}

static void check_clock(struct lte_passive *passive, struct lte_passive_entry *entry,
			const struct clock_stats *stats, lte_passive_alert_fn callback, void *arg)
{
	if (!stats->valid || !entry->last.xtal_ok || (entry->flags & entry_alert_clock)) return;
	int64_t threshold = stats->mad > 10000 ? 30000 : 3 * stats->mad;
	if (threshold < 3000) threshold = 3000;
	const int64_t delta = entry->last.ppb > stats->median ? (int64_t)entry->last.ppb - stats->median
						       : stats->median - entry->last.ppb;
	if (delta <= threshold) return;
	emit(passive, callback, arg, LTE_PASSIVE_INFORMATIONAL, LTE_PASSIVE_ALERT_CLOCK_OUTLIER,
	     &entry->last, "Cell clock estimate %ld ppb differs from the scan median %ld ppb",
	     (long)entry->last.ppb, (long)stats->median);
	entry->flags |= entry_alert_clock;
}

static void check_band(struct lte_passive *passive, struct lte_passive_entry *entry,
		       lte_passive_alert_fn callback, void *arg)
{
	if (!entry->last.sib1 || (entry->flags & entry_alert_band)) return;
	bool band_mismatch = false;
	if (entry->last.sib_band > 0 && entry->last.sib_band < 64 && entry->last.band > 0) {
		if (entry->last.band_mask)
			band_mismatch = !(entry->last.band_mask & (1ULL << entry->last.sib_band));
		else
			band_mismatch = entry->last.sib_band != entry->last.band;
	}
	if (!band_mismatch && entry->last.sib_tdd == entry->last.tdd) return;
	emit(passive, callback, arg, LTE_PASSIVE_LOW, LTE_PASSIVE_ALERT_BAND_MISMATCH,
	     &entry->last, "SIB1 band/duplex (band %u, %s) is inconsistent with the scanned frequency (band %u, %s)",
	     (unsigned)entry->last.sib_band, entry->last.sib_tdd ? "TDD" : "FDD",
	     (unsigned)entry->last.band, entry->last.tdd ? "TDD" : "FDD");
	entry->flags |= entry_alert_band;
}

static bool alert_new_cell(struct lte_passive *passive, struct lte_passive_entry *entry,
			    lte_passive_alert_fn callback, void *arg)
{
	const struct lte_passive_cell *cell = &entry->last;
	const struct lte_passive_entry *duplicate = find_identity(passive, cell, entry);
	if (duplicate) {
		char text[16];
		plmn_text(&cell->plmn[0], text, sizeof(text));
		emit(passive, callback, arg, LTE_PASSIVE_MEDIUM, LTE_PASSIVE_ALERT_DUPLICATE_IDENTITY,
		     cell, "Cell identity %s TAC %u cell %lu also appears at %lu.%03lu MHz PCI %u",
		     text, (unsigned)cell->tac, (unsigned long)cell->cell_id,
		     (unsigned long)(duplicate->base.khz / 1000),
		     (unsigned long)(duplicate->base.khz % 1000), duplicate->base.pci);
		return true;
	}
	const bool known = known_plmn(passive, cell);
	const bool empty_baseline = lte_passive_baseline_count(passive) == 0;
	if (!known && !passive->config.report_other_plmns && !empty_baseline) return false;
	const int strongest = strongest_known_signal(passive, cell);
	if (known && strongest != -32768 &&
	    cell->signal_db_x10 > strongest + passive->config.strong_new_db * 10) {
		emit(passive, callback, arg, LTE_PASSIVE_MEDIUM, LTE_PASSIVE_ALERT_STRONG_NEW_CELL,
		     cell, "New cell on a known PLMN is %d.%d dB stronger than the baseline",
		     (cell->signal_db_x10 - strongest) / 10, (cell->signal_db_x10 - strongest) % 10);
		return true;
	}
	if (!known && empty_baseline) {
		emit(passive, callback, arg, LTE_PASSIVE_LOW, LTE_PASSIVE_ALERT_NEW_CELL, cell,
		     "New cell observed with an empty trusted baseline at %lu.%03lu MHz PCI %u",
		     (unsigned long)(cell->khz / 1000), (unsigned long)(cell->khz % 1000), cell->pci);
		return true;
	}
	emit(passive, callback, arg, known ? LTE_PASSIVE_LOW : LTE_PASSIVE_INFORMATIONAL,
	     LTE_PASSIVE_ALERT_NEW_CELL, cell, "New %scell observed at %lu.%03lu MHz PCI %u",
	     known ? "" : "other-PLMN ", (unsigned long)(cell->khz / 1000),
	     (unsigned long)(cell->khz % 1000), cell->pci);
	return true;
}

static void process_existing(struct lte_passive *passive, struct lte_passive_entry *entry,
			     const struct lte_passive_cell *cell, const struct clock_stats *clock,
			     lte_passive_alert_fn callback, void *arg)
{
	const bool was_confirmed = (entry->flags & entry_confirmed) != 0;
	entry->last = *cell;
	entry->last_scan = passive->scans;
	entry->missing_count = 0;
	entry->flags &= (uint16_t)~entry_alert_missing;
	if (entry->seen_count < UINT8_MAX) entry->seen_count++;

	if (!was_confirmed) {
		if (entry->seen_count < passive->config.confirm_scans) return;
		entry->flags |= entry_confirmed;
		if (!(entry->flags & entry_alert_new)) {
			const bool emitted = alert_new_cell(passive, entry, callback, arg);
			if (emitted || identity_valid(&entry->last)) entry->flags |= entry_alert_new;
		}
		check_plmn(passive, entry, callback, arg);
		check_sib(passive, entry, callback, arg);
		check_clock(passive, entry, clock, callback, arg);
		check_band(passive, entry, callback, arg);
		return;
	}
	if (!(entry->flags & entry_trusted)) {
		/* Confirmation without SIB1 is not a classification: retry when metadata arrives. */
		if (!(entry->flags & entry_alert_new)) {
			const bool emitted = alert_new_cell(passive, entry, callback, arg);
			if (emitted || identity_valid(&entry->last)) entry->flags |= entry_alert_new;
		}
		check_plmn(passive, entry, callback, arg);
		check_sib(passive, entry, callback, arg);
		check_clock(passive, entry, clock, callback, arg);
		check_band(passive, entry, callback, arg);
		return;
	}

	fill_missing(&entry->base, cell);

	const bool identity_changed = entry->base.sib1 && cell->sib1 &&
		(entry->base.tac != cell->tac || entry->base.cell_id != cell->cell_id ||
		 (identity_valid(&entry->base) && identity_valid(cell) &&
		  !plmn_equal(&entry->base.plmn[0], &cell->plmn[0])));
	if (identity_changed && !(entry->flags & entry_alert_identity)) {
		char old_plmn[16], new_plmn[16];
		plmn_text(&entry->base.plmn[0], old_plmn, sizeof(old_plmn));
		plmn_text(&cell->plmn[0], new_plmn, sizeof(new_plmn));
		emit(passive, callback, arg, LTE_PASSIVE_HIGH, LTE_PASSIVE_ALERT_IDENTITY_CHANGED,
		     cell, "Cell at %lu.%03lu MHz PCI %u changed identity: %s TAC %u cell %lu -> %s TAC %u cell %lu",
		     (unsigned long)(cell->khz / 1000), (unsigned long)(cell->khz % 1000), cell->pci,
		     old_plmn, (unsigned)entry->base.tac, (unsigned long)entry->base.cell_id,
		     new_plmn, (unsigned)cell->tac, (unsigned long)cell->cell_id);
		entry->flags |= entry_alert_identity;
	}

	const bool radio_changed = entry->base.band != cell->band ||
		(entry->base.prb && cell->prb && entry->base.prb != cell->prb) ||
		(entry->base.ports && cell->ports && entry->base.ports != cell->ports) ||
		(entry->base.sib1 && cell->sib1 && entry->base.barred != cell->barred);
	if (radio_changed && !(entry->flags & entry_alert_radio)) {
		emit(passive, callback, arg, LTE_PASSIVE_LOW, LTE_PASSIVE_ALERT_RADIO_CHANGED,
		     cell, "Cell radio parameters changed (band %u/%u, PRB %u/%u, ports %u/%u, barred %u/%u)",
		     (unsigned)entry->base.band, (unsigned)cell->band, (unsigned)entry->base.prb,
		     (unsigned)cell->prb, (unsigned)entry->base.ports, (unsigned)cell->ports,
		     (unsigned)entry->base.barred, (unsigned)cell->barred);
		entry->flags |= entry_alert_radio;
	}

	if (cell->sib1 && cell->si_valid && entry->base.sib1 && entry->base.si_valid &&
	    (cell->si_messages != entry->base.si_messages || cell->sib_types != entry->base.sib_types) &&
	    !(entry->flags & entry_alert_sib_schedule)) {
		emit(passive, callback, arg, LTE_PASSIVE_INFORMATIONAL,
		     LTE_PASSIVE_ALERT_SIB_SCHEDULE_CHANGED, cell,
		     "Cell SI schedule changed (SI messages %u/%u, SIB mask 0x%lx/0x%lx)",
		     (unsigned)entry->base.si_messages, (unsigned)cell->si_messages,
		     (unsigned long)entry->base.sib_types, (unsigned long)cell->sib_types);
		entry->flags |= entry_alert_sib_schedule;
	}
	check_plmn(passive, entry, callback, arg);
	check_sib(passive, entry, callback, arg);
	check_clock(passive, entry, clock, callback, arg);
	check_band(passive, entry, callback, arg);

	const int32_t threshold = passive->config.signal_spike_db * 10;
	const bool spike = cell->signal_db_x10 > entry->signal_ema_x10 + threshold;
	entry->signal_ema_x10 = (entry->signal_ema_x10 * 7 + cell->signal_db_x10) / 8;
	if (spike && !(entry->flags & entry_alert_signal)) {
		emit(passive, callback, arg, LTE_PASSIVE_LOW, LTE_PASSIVE_ALERT_SIGNAL_SPIKE,
		     cell, "Cell signal rose by more than %d dB from its baseline",
		     passive->config.signal_spike_db);
		entry->flags |= entry_alert_signal;
	} else if (cell->signal_db_x10 < entry->signal_ema_x10 + threshold / 2) {
		entry->flags &= (uint16_t)~entry_alert_signal;
	}
}

static void process_new(struct lte_passive *passive, const struct lte_passive_cell *cell,
			const struct clock_stats *clock, lte_passive_alert_fn callback, void *arg)
{
	struct lte_passive_entry *entry = free_entry(passive);
	if (!entry) return;
	memset(entry, 0, sizeof(*entry));
	entry->used = 1;
	entry->first_scan = entry->last_scan = passive->scans;
	entry->seen_count = 1;
	entry->signal_ema_x10 = cell->signal_db_x10;
	entry->base = *cell;
	entry->last = *cell;
	if (passive->config.confirm_scans <= 1) {
		entry->flags = entry_confirmed;
		const bool emitted = alert_new_cell(passive, entry, callback, arg);
		if (emitted || identity_valid(&entry->last)) entry->flags |= entry_alert_new;
		check_plmn(passive, entry, callback, arg);
		check_sib(passive, entry, callback, arg);
		check_clock(passive, entry, clock, callback, arg);
		check_band(passive, entry, callback, arg);
	}
}

void lte_passive_init(struct lte_passive *passive, const struct lte_passive_config *config)
{
	if (!passive) return;
	memset(passive, 0, sizeof(*passive));
	passive->config = config ? *config : defaults;
	if (!passive->config.learn_scans) passive->config.learn_scans = 1;
	if (!passive->config.confirm_scans) passive->config.confirm_scans = 1;
	if (!passive->config.missing_scans) passive->config.missing_scans = 1;
	passive->learn_remaining = passive->config.learn_scans;
	passive->learning = true;
}

void lte_passive_observe_scan_ex(struct lte_passive *passive, const struct lte_passive_cell *cells,
				 size_t count, bool complete, bool baseline_ok,
				 lte_passive_alert_fn callback, void *arg)
{
	if (!passive || (!cells && count)) return;
	passive->scans++;

	if (passive->learning) {
		for (size_t i = 0; i < count; i++) {
			struct lte_passive_entry *entry = find_radio(passive, &cells[i]);
			if (!entry) {
				entry = free_entry(passive);
				if (!entry) continue;
				memset(entry, 0, sizeof(*entry));
				entry->used = 1;
				entry->first_scan = passive->scans;
				entry->base = cells[i];
			} else {
				merge_baseline(&entry->base, &cells[i]);
			}
			entry->flags = entry_trusted | entry_confirmed;
			entry->seen_count = 1;
			entry->missing_count = 0;
			entry->last_scan = passive->scans;
			entry->signal_ema_x10 = cells[i].signal_db_x10;
			entry->last = cells[i];
		}
		/* A stopped scan is not a site survey. A complete empty scan is: it leaves an empty baseline,
	 * and any cell appearing later is reported rather than silently trusted. */
		if (baseline_ok && (count > 0 || complete)) {
			if (passive->learn_remaining > 0) passive->learn_remaining--;
			if (!passive->learn_remaining) passive->learning = false;
		}
		return;
	}

	const struct clock_stats clock = clock_stats(cells, count);
	for (size_t i = 0; i < count; i++) {
		struct lte_passive_entry *entry = find_radio(passive, &cells[i]);
		if (entry) process_existing(passive, entry, &cells[i], &clock, callback, arg);
		else process_new(passive, &cells[i], &clock, callback, arg);
	}

	if (!complete) return; /* positive sightings count, but a partial scan proves nothing absent */
	for (size_t i = 0; i < LTE_PASSIVE_MAX_CELLS; i++) {
		struct lte_passive_entry *entry = &passive->entries[i];
		if (!entry->used || entry->last_scan == passive->scans) continue;
		if (entry->missing_count < UINT8_MAX) entry->missing_count++;
		if (!(entry->flags & entry_trusted)) {
			if (entry->missing_count > passive->config.confirm_scans + 1) {
				memset(entry, 0, sizeof(*entry));
			}
			continue;
		}
		if (entry->missing_count >= passive->config.missing_scans &&
		    !(entry->flags & entry_alert_missing)) {
			emit(passive, callback, arg, LTE_PASSIVE_INFORMATIONAL,
			     LTE_PASSIVE_ALERT_CELL_MISSING, &entry->base,
			     "Baseline cell has been absent for %u scans", (unsigned)entry->missing_count);
			entry->flags |= entry_alert_missing;
		}
	}
}

void lte_passive_observe_scan(struct lte_passive *passive, const struct lte_passive_cell *cells,
			      size_t count, lte_passive_alert_fn callback, void *arg)
{
	lte_passive_observe_scan_ex(passive, cells, count, true, true, callback, arg);
}

bool lte_passive_learning(const struct lte_passive *passive)
{
	return passive && passive->learning;
}

uint32_t lte_passive_alert_count(const struct lte_passive *passive)
{
	return passive ? passive->alerts : 0;
}

uint32_t lte_passive_baseline_count(const struct lte_passive *passive)
{
	if (!passive) return 0;
	uint32_t count = 0;
	for (size_t i = 0; i < LTE_PASSIVE_MAX_CELLS; i++) {
		if (passive->entries[i].used && (passive->entries[i].flags & entry_trusted)) count++;
	}
	return count;
}

const char *lte_passive_severity_name(uint8_t severity)
{
	switch (severity) {
	case LTE_PASSIVE_INFORMATIONAL: return "informational";
	case LTE_PASSIVE_LOW: return "low";
	case LTE_PASSIVE_MEDIUM: return "medium";
	case LTE_PASSIVE_HIGH: return "high";
	default: return "unknown";
	}
}

const char *lte_passive_alert_name(uint8_t code)
{
	switch (code) {
	case LTE_PASSIVE_ALERT_NEW_CELL: return "new_cell";
	case LTE_PASSIVE_ALERT_STRONG_NEW_CELL: return "strong_new_cell";
	case LTE_PASSIVE_ALERT_DUPLICATE_IDENTITY: return "duplicate_identity";
	case LTE_PASSIVE_ALERT_IDENTITY_CHANGED: return "identity_changed";
	case LTE_PASSIVE_ALERT_RADIO_CHANGED: return "radio_changed";
	case LTE_PASSIVE_ALERT_SIGNAL_SPIKE: return "signal_spike";
	case LTE_PASSIVE_ALERT_CELL_MISSING: return "cell_missing";
	case LTE_PASSIVE_ALERT_TEST_PLMN: return "test_plmn";
	case LTE_PASSIVE_ALERT_SIB_INCOMPLETE: return "incomplete_sib";
	case LTE_PASSIVE_ALERT_SIB_LEGACY: return "legacy_sib";
	case LTE_PASSIVE_ALERT_SIB_SCHEDULE_CHANGED: return "sib_schedule_changed";
	case LTE_PASSIVE_ALERT_CLOCK_OUTLIER: return "clock_outlier";
	case LTE_PASSIVE_ALERT_BAND_MISMATCH: return "band_mismatch";
	default: return "unknown";
	}
}