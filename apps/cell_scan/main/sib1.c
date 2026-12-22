/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* SIB1's cell fields (36.331 SystemInformationBlockType1, UPER): every PLMN, TAC, cell identity, barred, band. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "scan.h"

static unsigned bits(const uint8_t *b, size_t size, size_t *pos, int count, bool *bad)
{
	unsigned v = 0;
	for (; count > 0; count--, (*pos)++) {
		if (*pos >= size * 8) {
			*bad = true;
			return 0;
		}
		v = (v << 1) | ((b[*pos / 8] >> (7 - *pos % 8)) & 1U);
	}
	return v;
}

static int digits(const uint8_t *b, size_t size, size_t *pos, int n, bool *bad)
{
	int v = 0;
	for (int i = 0; i < n; i++) v = 10 * v + (int)bits(b, size, pos, 4, bad);
	return v;
}

int sib1_cell(const uint8_t *b, int size, struct sib1_info *out)
{
	size_t pos = 0;
	bool bad = false;
	if (!out) return -1;
	*out = (struct sib1_info){0};
	if (!b || size <= 0 || (size_t)size > SIZE_MAX / 8) return -1;
	if (bits(b, size, &pos, 2, &bad) != 1) return -1; /* BCCH-DL-SCH: c1, systemInformationBlockType1 */
	const unsigned optional = bits(b, size, &pos, 3, &bad); /* p-Max, tdd-Config, nonCriticalExtension */
	const bool csg = bits(b, size, &pos, 1, &bad);
	out->nplmn = (int)bits(b, size, &pos, 3, &bad) + 1;
	if (out->nplmn > 6) return -1; /* PLMN-IdentityList: 1..6 */
	for (int i = 0, mcc = -1; i < out->nplmn; i++) {
		if (bits(b, size, &pos, 1, &bad)) mcc = digits(b, size, &pos, 3, &bad); /* absent: the previous one */
		const int n = (int)bits(b, size, &pos, 1, &bad) + 2;
		out->plmn[i].mcc = mcc;
		out->plmn[i].mnc = digits(b, size, &pos, n, &bad);
		out->plmn[i].mnc_digits = n;
		(void)bits(b, size, &pos, 1, &bad); /* cellReservedForOperatorUse */
	}
	out->tac = bits(b, size, &pos, 16, &bad);
	out->cell_id = bits(b, size, &pos, 28, &bad);
	out->barred = bits(b, size, &pos, 1, &bad) == 0;
	(void)bits(b, size, &pos, 2, &bad); /* intraFreqReselection, csg-Indication */
	if (csg) (void)bits(b, size, &pos, 27, &bad);
	const bool level_offset = bits(b, size, &pos, 1, &bad);
	(void)bits(b, size, &pos, 6, &bad); /* q-RxLevMin */
	if (level_offset) (void)bits(b, size, &pos, 3, &bad);
	if (optional & 4) (void)bits(b, size, &pos, 6, &bad); /* p-Max */
	out->band = (int)bits(b, size, &pos, 6, &bad) + 1; /* 64: a band above 64, in an extension (not read) */
	out->tdd = (optional & 2) != 0;

	if (bad) return -1;

	/* SchedulingInfoList: SIB2 is implicit; each following SI message lists SIB-Type values. */
	static const uint8_t sib_number[16] = {3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18};
	const unsigned si_messages = bits(b, size, &pos, 5, &bad) + 1;
	uint32_t sib_types = 0;
	for (unsigned i = 0; i < si_messages; i++) {
		const unsigned period = bits(b, size, &pos, 3, &bad); /* si-Periodicity */
		if (period > 6) bad = true;
		const unsigned count = bits(b, size, &pos, 5, &bad); /* SIB-MappingInfo: 0..maxSIB-1 */
		for (unsigned j = 0; j < count; j++) {
			if (bits(b, size, &pos, 1, &bad)) { /* extended SIB-Type */
				const unsigned ext = bits(b, size, &pos, 7, &bad);
				if (ext & 0x40) { /* long normally-small form: not valid for SIB-Type */
					bad = true;
					break;
				}
				continue;
			}
			const unsigned type = bits(b, size, &pos, 4, &bad);
			if (type < 16) sib_types |= 1UL << sib_number[type];
		}
	}
	if (out->tdd) (void)bits(b, size, &pos, 7, &bad);
	const unsigned window = bits(b, size, &pos, 3, &bad); /* si-WindowLength */
	if (window > 6) bad = true;
	const unsigned si_value_tag = bits(b, size, &pos, 5, &bad);
	if (bad) return 0; /* identity is valid; leave scheduling fields zeroed */
	out->si_messages = si_messages;
	out->sib_types = sib_types;
	out->si_value_tag = si_value_tag;
	return 0;
}
