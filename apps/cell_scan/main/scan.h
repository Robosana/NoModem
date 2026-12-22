/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* cell_scan: the scan (scan.c) and SIB1's fields (sib1.c). */
#ifndef SCAN_H_
#define SCAN_H_

#include <stdbool.h>
#include <stdint.h>

#include "cell_search.h"

struct sib1_info {
	int nplmn, band;
	struct {
		int mcc, mnc, mnc_digits;
	} plmn[6];
	unsigned tac, cell_id;
	unsigned si_messages, si_value_tag;
	uint32_t sib_types;
	bool barred, tdd;
};
int sib1_cell(const uint8_t *b, int size, struct sib1_info *out);

struct cell {
	int32_t khz;		/* the raster point */
	int pci, sf, band;
	enum cs_layout layout;
	float signal_db, snr_db, cfo_hz, sss;
	uint64_t t_pss;		/* cycle count at the PSS's useful part (subframe sf) */
	int nprb, ports, sfn;	/* nprb 0: no MIB */
	int32_t ppb;		/* the crystal value this cell gives (with a MIB) */
	bool xtal_ok;		/* ppb from the CRS sync (precise), not only the PSS */
	bool weak;		/* a weak SSS: kept only with a MIB */
	bool sib1;
	struct sib1_info si;
};

#define SCAN_CELLS_MAX 32
#define SCAN_XTAL_MAX_PPB 25000 /* boards are about 10 ppm off; beyond 25 the raster point may be the wrong one */
struct scan_report {
	bool complete;          /* every requested raster point was searched, with no stop or full table */
	bool baseline_ok;       /* no early stop: this scan may finish baseline learning */
	bool stopped;           /* a key press or a full cell table ended the scan early */
	bool table_full;
	int tune_failures;      /* raster points the radio could not tune */
	int capture_failures;   /* raster points with no captured burst */
};

/* Scan [lo, hi] kHz ranges on the 100 kHz raster; the cells (by frequency) into out, their count. The PSS search
 * spans +-shifts x 4.9 kHz (CS_SHIFTS_WIDE: an unknown crystal) and narrows once a MIB gives the crystal. */
int scan_run(const int32_t (*ranges)[2], int nranges, int shifts, struct cell *out, int max);
int scan_run_ex(const int32_t (*ranges)[2], int nranges, int shifts, struct cell *out, int max,
		struct scan_report *report);
/* Signal meter: a line per PSS round (about a second) for cell pci (-1: the strongest) at khz until a key comes. */
void scan_lock(int32_t khz, int pci, int shifts);
/* Synthetic cells through the search on the chip: wrong ones, time per burst. */
void scan_selftest(void);
/* Non-zero: the scan prints each burst (power, PSS per root), each SSS verdict and each MIB try (`diag`). */
extern int scan_diag;
int scan_init(void);
/* The band of a downlink frequency (the common one when bands overlap), 0 if none. */
int scan_band(int32_t khz);
/* Bit n: the frequency is in band n (bands 1-63; 0 for an unknown frequency). */
uint64_t scan_band_mask(int32_t khz);
/* The part of a band's downlink the radio tunes (1840-2780 MHz), as kHz; 0, or -1 if unsupported. */
int scan_band_range(int band, int32_t *lo, int32_t *hi);

/* The crystal: the strongest cell's offset measured again (4 subframes); 0 and *ppb, or -1 (no cell with a MIB). */
int scan_xtal_measure(const struct cell *cells, int n, int32_t *ppb, int *which);
void scan_print(const struct cell *c, int n);
#endif
