/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Host tests for the control-plane heuristics: cc -std=c11 -Wall -Wextra -Iinclude lte_monitor.c tests/monitor_test.c */
#include <stdio.h>
#include <string.h>

#include "lte_monitor.h"

static int failures;

#define CHECK(cond) do { \
	if (!(cond)) { \
		fprintf(stderr, "FAIL %s:%d: %s\n", __func__, __LINE__, #cond); \
		failures++; \
	} \
} while (0)

static struct lte_monitor_observation obs(uint8_t type)
{
	return (struct lte_monitor_observation){
		.type = type, .eea = 0xff, .eia = 0xff, .mcc = UINT16_MAX,
	};
}

static void home(struct lte_monitor *m, uint16_t mcc, uint16_t mnc, uint8_t digits)
{
	struct lte_monitor_observation cell = obs(LTE_MONITOR_OBS_CELL_INFO);
	lte_monitor_init(m);
	lte_monitor_set_home_plmn(m, mcc, mnc, digits);
	cell.mcc = mcc;
	cell.mnc = mnc;
	cell.mnc_digits = digits;
	CHECK(!lte_monitor_observe(m, &cell, NULL));
}

static void test_null_ciphers(void)
{
	struct lte_monitor m;
	struct lte_monitor_alert alert;
	struct lte_monitor_observation o = obs(LTE_MONITOR_OBS_NAS_SECURITY_MODE_COMMAND);

	lte_monitor_init(&m);
	o.eea = 0;
	CHECK(lte_monitor_observe(&m, &o, &alert));
	CHECK(alert.severity == LTE_MONITOR_HIGH);
	CHECK(alert.code == LTE_MONITOR_ALERT_NAS_NULL_CIPHER);

	o = obs(LTE_MONITOR_OBS_RRC_SECURITY_MODE_COMMAND);
	o.eea = 0;
	CHECK(lte_monitor_observe(&m, &o, &alert));
	CHECK(alert.severity == LTE_MONITOR_HIGH);
	CHECK(alert.code == LTE_MONITOR_ALERT_RRC_NULL_CIPHER);

	o.eea = 2;
	CHECK(!lte_monitor_observe(&m, &o, &alert));
}

static void test_redirect(void)
{
	struct lte_monitor m;
	struct lte_monitor_alert alert;
	struct lte_monitor_observation o = obs(LTE_MONITOR_OBS_RRC_CONNECTION_RELEASE);

	lte_monitor_init(&m);
	o.redirect = LTE_MONITOR_REDIRECT_GERAN;
	CHECK(lte_monitor_observe(&m, &o, &alert));
	CHECK(alert.severity == LTE_MONITOR_HIGH);
	CHECK(alert.code == LTE_MONITOR_ALERT_2G_REDIRECT);

	lte_monitor_init(&m);
	o.redirect = LTE_MONITOR_REDIRECT_EUTRA;
	CHECK(lte_monitor_observe(&m, &o, &alert));
	CHECK(alert.severity == LTE_MONITOR_INFORMATIONAL);
	CHECK(alert.code == LTE_MONITOR_ALERT_REDIRECT_INFO);

	lte_monitor_init(&m);
	o.redirect = LTE_MONITOR_REDIRECT_NONE;
	CHECK(!lte_monitor_observe(&m, &o, &alert));
}

static void test_identity_after_auth(void)
{
	struct lte_monitor m;
	struct lte_monitor_alert alert;
	home(&m, 310, 260, 3);

	struct lte_monitor_observation attach = obs(LTE_MONITOR_OBS_ATTACH_REQUEST);
	struct lte_monitor_observation auth = obs(LTE_MONITOR_OBS_NAS_AUTHENTICATION_RESPONSE);
	struct lte_monitor_observation identity = obs(LTE_MONITOR_OBS_NAS_IDENTITY_REQUEST);
	identity.identity_type = 1;

	CHECK(!lte_monitor_observe(&m, &attach, &alert));
	CHECK(!lte_monitor_observe(&m, &auth, &alert));
	CHECK(lte_monitor_observe(&m, &identity, &alert));
	CHECK(alert.severity == LTE_MONITOR_HIGH);
	CHECK(alert.code == LTE_MONITOR_ALERT_IDENTITY_AFTER_AUTH);
}

static void test_identity_disconnect(void)
{
	struct lte_monitor m;
	struct lte_monitor_alert alert;
	struct lte_monitor_observation attach = obs(LTE_MONITOR_OBS_ATTACH_REQUEST);
	struct lte_monitor_observation identity = obs(LTE_MONITOR_OBS_NAS_IDENTITY_REQUEST);
	struct lte_monitor_observation release = obs(LTE_MONITOR_OBS_RRC_CONNECTION_RELEASE);
	release.redirect = LTE_MONITOR_REDIRECT_NONE;

	home(&m, 310, 260, 3);
	CHECK(!lte_monitor_observe(&m, &attach, &alert));
	CHECK(!lte_monitor_observe(&m, &identity, &alert));
	CHECK(lte_monitor_observe(&m, &release, &alert));
	CHECK(alert.severity == LTE_MONITOR_HIGH);
	CHECK(alert.code == LTE_MONITOR_ALERT_IDENTITY_DISCONNECT_HOME);

	home(&m, 310, 260, 3);
	lte_monitor_set_home_plmn(&m, 311, 480, 3);
	CHECK(!lte_monitor_observe(&m, &attach, &alert));
	CHECK(!lte_monitor_observe(&m, &identity, &alert));
	CHECK(lte_monitor_observe(&m, &release, &alert));
	CHECK(alert.severity == LTE_MONITOR_LOW);
	CHECK(alert.code == LTE_MONITOR_ALERT_IDENTITY_DISCONNECT_ROAMING);
}

static void test_identity_valid_reject(void)
{
	struct lte_monitor m;
	struct lte_monitor_alert alert;
	struct lte_monitor_observation attach = obs(LTE_MONITOR_OBS_ATTACH_REQUEST);
	struct lte_monitor_observation identity = obs(LTE_MONITOR_OBS_NAS_IDENTITY_REQUEST);
	struct lte_monitor_observation reject = obs(LTE_MONITOR_OBS_NAS_ATTACH_REJECT);
	reject.cause = 8;

	home(&m, 1, 1, 2);
	CHECK(!lte_monitor_observe(&m, &attach, &alert));
	CHECK(!lte_monitor_observe(&m, &identity, &alert));
	CHECK(lte_monitor_observe(&m, &reject, &alert));
	CHECK(alert.severity == LTE_MONITOR_LOW);
	CHECK(alert.code == LTE_MONITOR_ALERT_IDENTITY_VALID_REJECT);
}

static void test_identity_timeout(void)
{
	struct lte_monitor m;
	struct lte_monitor_alert alert;
	struct lte_monitor_observation attach = obs(LTE_MONITOR_OBS_ATTACH_REQUEST);
	struct lte_monitor_observation identity = obs(LTE_MONITOR_OBS_NAS_IDENTITY_REQUEST);
	struct lte_monitor_observation other = obs(LTE_MONITOR_OBS_NAS_OTHER);

	lte_monitor_init(&m);
	CHECK(!lte_monitor_observe(&m, &attach, &alert));
	CHECK(!lte_monitor_observe(&m, &identity, &alert));
	for (int i = 0; i < 49; i++) CHECK(!lte_monitor_observe(&m, &other, &alert));
	CHECK(lte_monitor_observe(&m, &other, &alert));
	CHECK(alert.severity == LTE_MONITOR_INFORMATIONAL);
	CHECK(alert.code == LTE_MONITOR_ALERT_IDENTITY_TIMEOUT);
}

static void test_normal_attach(void)
{
	struct lte_monitor m;
	struct lte_monitor_alert alert;
	struct lte_monitor_observation attach = obs(LTE_MONITOR_OBS_ATTACH_REQUEST);
	struct lte_monitor_observation auth = obs(LTE_MONITOR_OBS_NAS_AUTHENTICATION_REQUEST);
	struct lte_monitor_observation smc = obs(LTE_MONITOR_OBS_NAS_SECURITY_MODE_COMMAND);
	struct lte_monitor_observation accept = obs(LTE_MONITOR_OBS_NAS_ATTACH_ACCEPT);
	smc.eea = 2;
	smc.eia = 2;

	home(&m, 1, 1, 2);
	CHECK(!lte_monitor_observe(&m, &attach, &alert));
	CHECK(!lte_monitor_observe(&m, &auth, &alert));
	CHECK(!lte_monitor_observe(&m, &smc, &alert));
	CHECK(!lte_monitor_observe(&m, &accept, &alert));
	CHECK(m.alerts == 0);
}

int main(void)
{
	test_null_ciphers();
	test_redirect();
	test_identity_after_auth();
	test_identity_disconnect();
	test_identity_valid_reject();
	test_identity_timeout();
	test_normal_attach();
	if (failures) {
		fprintf(stderr, "%d test(s) failed\n", failures);
		return 1;
	}
	puts("lte_monitor: all tests passed");
	return 0;
}