/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Host test for SIB1 identity and scheduling fields. Vector: Rayhunter telcom-parser tests. */
#include <stdio.h>

#include "scan.h"

int main(void)
{
	static const unsigned char sib1[] = {
		0x48, 0x4c, 0x46, 0x90, 0x10, 0x60, 0x00, 0x18, 0xfd, 0x1a, 0x92, 0x07,
		0xe2, 0x21, 0x03, 0x10, 0x8a, 0xc2, 0x1b, 0xdc, 0x09, 0x80, 0x22, 0x92,
		0xcd, 0xd2, 0x00, 0x00,
	};
	struct sib1_info si;
	if (sib1_cell(NULL, 0, &si) == 0 || sib1_cell(sib1, 0, &si) == 0 ||
	    sib1_cell(sib1, sizeof(sib1), NULL) == 0 || sib1_cell(sib1, 4, &si) == 0) {
		fputs("SIB1 invalid-argument handling failed\n", stderr);
		return 1;
	}
	if (sib1_cell(sib1, sizeof(sib1), &si) != 0) {
		fputs("SIB1 parse failed\n", stderr);
		return 1;
	}
	if (si.plmn[0].mcc != 311 || si.plmn[0].mnc != 480 || si.plmn[0].mnc_digits != 3 ||
	    si.tac != 1536 || si.cell_id != 1637658 || si.barred || si.si_messages != 3 ||
	    si.sib_types != 0x138 || si.si_value_tag != 29) {
		fprintf(stderr, "unexpected SIB1: PLMN %d-%d TAC %u cell %u SI %u SIBs 0x%lx tag %u\n",
			si.plmn[0].mcc, si.plmn[0].mnc, si.tac, si.cell_id, si.si_messages,
			(unsigned long)si.sib_types, si.si_value_tag);
		return 1;
	}
	puts("cell_scan: SIB1 identity and scheduling fields passed");
	return 0;
}