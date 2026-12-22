/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Host test for SIB1's identity fields. Vector: telcom-parser/tests/lte_rrc_test.rs (Rayhunter).
 * cc -std=c11 -Wall -Wextra -Werror -ffunction-sections -fdata-sections -Iinclude -I. \
 *    system_info.c tests/system_info_test.c -Wl,--gc-sections -o system_info_test */
#include <stdio.h>

#include <esp_sdr/dl_decode.h>

int main(void)
{
	static const unsigned char sib1[] = {
		0x48, 0x4c, 0x46, 0x90, 0x10, 0x60, 0x00, 0x18, 0xfd, 0x1a, 0x92, 0x07,
		0xe2, 0x21, 0x03, 0x10, 0x8a, 0xc2, 0x1b, 0xdc, 0x09, 0x80, 0x22, 0x92,
		0xcd, 0xd2, 0x00, 0x00,
	};
	struct esp_sdr_sib1_cell cell;
	if (esp_sdr_sib1_parse(sib1, sizeof(sib1), &cell) != 0) {
		fputs("SIB1 parse failed\n", stderr);
		return 1;
	}
	if (cell.mcc != 311 || cell.mnc != 480 || cell.mnc_digits != 3 || cell.tac != 1536 ||
	    cell.cell_id != 1637658 || cell.barred || cell.si_messages != 3 ||
	    cell.sib_types != 0x138 || cell.si_value_tag != 29) {
		fprintf(stderr, "unexpected SIB1: PLMN %d-%d (%d digits), TAC %u, cell %u, barred %d, "
			"SI %u, SIBs 0x%lx, tag %u\n", cell.mcc, cell.mnc, cell.mnc_digits, cell.tac,
			cell.cell_id, cell.barred, cell.si_messages, (unsigned long)cell.sib_types,
			cell.si_value_tag);
		return 1;
	}
	puts("system_info: SIB1 identity fields passed");
	return 0;
}