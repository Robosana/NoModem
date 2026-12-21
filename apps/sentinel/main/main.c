/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* sentinel: the attached UE's RRC/NAS control plane, observed without user traffic. Rayhunter-inspired
 * heuristics run on the board and print JSON lines for tools/sentinel/sentinel.py. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "esp_event.h"
#include "esp_log.h"
#include "esp_netif.h"

#include "lab_shell.h"
#include "lte_netif.h"
#include "lte_monitor.h"
#include "sdr_os.h"

void lab_console_start(void);

static struct lte_monitor monitor;
static volatile bool linked;

static size_t json_escape(char *out, size_t size, const char *text)
{
	size_t at = 0;
	if (!size) return 0;
	for (const unsigned char *p = (const unsigned char *)text; *p && at + 2 < size; p++) {
		unsigned char c = *p;
		if (c == '"' || c == '\\') {
			out[at++] = '\\';
			out[at++] = (char)c;
		} else if (c >= 0x20 && c < 0x7f) {
			out[at++] = (char)c;
		} else {
			if (at + 6 >= size) break;
			at += (size_t)snprintf(out + at, size - at, "\\u%04x", (unsigned)c);
		}
	}
	out[at] = 0;
	return at;
}

static void print_observation(const struct lte_monitor_observation *obs)
{
	char plmn[16] = "";
	if (obs->mcc != UINT16_MAX && (obs->mnc_digits == 2 || obs->mnc_digits == 3)) {
		(void)snprintf(plmn, sizeof(plmn), "%03u-%0*u", (unsigned)obs->mcc,
			       (int)obs->mnc_digits, (unsigned)obs->mnc);
	}
	sdr_console_printf("SENTINEL_OBS {"
			  "\"type\":\"%s\",\"type_id\":%u,\"eea\":%u,\"eia\":%u,"
			  "\"identity_type\":%u,\"identity\":\"%s\",\"cause\":%u,"
			  "\"redirect\":%u,\"integrity\":%u,\"local\":%u,\"plmn\":\"%s\","
			  "\"pci\":%u,\"dl_khz\":%lu,\"cell_id\":%lu,\"tac\":%u}\n",
			  lte_monitor_observation_name(obs->type), (unsigned)obs->type,
			  (unsigned)obs->eea, (unsigned)obs->eia, (unsigned)obs->identity_type,
			  lte_monitor_identity_name(obs->identity_type), (unsigned)obs->cause,
			  (unsigned)obs->redirect, (unsigned)obs->integrity, (unsigned)obs->local, plmn,
			  (unsigned)obs->pci, (unsigned long)obs->dl_khz, (unsigned long)obs->cell_id,
			  (unsigned)obs->tac);
}

static void on_monitor(void *arg, const struct lte_monitor_observation *obs)
{
	(void)arg;
	struct lte_monitor_alert alert;
	const bool raised = lte_monitor_observe(&monitor, obs, &alert);
	print_observation(obs);
	if (raised) {
		char message[160];
		json_escape(message, sizeof(message), alert.message);
		sdr_console_printf("SENTINEL_ALERT {"
				  "\"severity\":\"%s\",\"severity_id\":%u,\"code\":%u,"
				  "\"message\":\"%s\"}\n",
				  lte_monitor_severity_name(alert.severity), (unsigned)alert.severity,
				  (unsigned)alert.code, message);
	}
}

static void status(const char *state)
{
	sdr_console_printf("SENTINEL_STATUS {\"state\":\"%s\",\"alerts\":%lu}\n", state,
			   (unsigned long)monitor.alerts);
}

static void on_event(void *arg, esp_event_base_t base, int32_t id, void *data)
{
	(void)arg;
	if (base != LTE_EVENT) return;
	switch (id) {
	case LTE_EVENT_STARTED:
		status("started");
		break;
	case LTE_EVENT_CONNECTING: {
		const struct lte_event_connecting *event = data;
		sdr_console_printf("SENTINEL_STATUS {\"state\":\"connecting\",\"attempt\":%u,"
				  "\"fails\":%u,\"alerts\":%lu}\n",
				  event ? (unsigned)event->attempt : 0U,
				  event ? (unsigned)event->fails : 0U, (unsigned long)monitor.alerts);
		break;
	}
	case LTE_EVENT_CONNECTED:
		linked = true;
		status("monitoring");
		break;
	case LTE_EVENT_DISCONNECTED: {
		const struct lte_event_disconnected *event = data;
		char reason[96];
		linked = false;
		json_escape(reason, sizeof(reason), event ? lte_ue_err_text(event->reason) : "unknown");
		sdr_console_printf("SENTINEL_STATUS {\"state\":\"disconnected\",\"reason\":\"%s\","
				  "\"stage\":%d,\"retry\":%u,\"alerts\":%lu}\n", reason,
				  event ? (int)event->stage : 0, event && event->retry ? 1U : 0U,
				  (unsigned long)monitor.alerts);
		break;
	}
	case LTE_EVENT_STOPPED:
		linked = false;
		status("stopped");
		break;
	default:
		break;
	}
}

static void configure_home_plmn(void)
{
	const char *text = CONFIG_SENTINEL_HOME_PLMN;
	unsigned mcc = 0, mnc = 0;
	const char *dash = strchr(text, '-');
	const size_t digits = dash ? strlen(dash + 1) : 0;
	if (!dash || sscanf(text, "%3u-%3u", &mcc, &mnc) != 2 || mcc > 999 || mnc > 999 ||
	    (digits != 2 && digits != 3) || dash[1] == 0 || dash[1] == '-') {
		lte_monitor_set_home_plmn(&monitor, UINT16_MAX, 0, 0);
		return;
	}
	lte_monitor_set_home_plmn(&monitor, (uint16_t)mcc, (uint16_t)mnc, (uint8_t)digits);
}

void app_main(void)
{
	lte_monitor_init(&monitor);
	configure_home_plmn();
	ESP_ERROR_CHECK(esp_netif_init());
	ESP_ERROR_CHECK(esp_event_loop_create_default());

	struct lte_netif_config config = LTE_NETIF_CONFIG_DEFAULT();
	config.monitor = on_monitor;
	config.dead_link_s = 0; /* no user packets: the silent-link watch has nothing to measure */
	esp_netif_t *lte = lte_netif_create(&config);
	if (!lte) {
		sdr_console_printf("SENTINEL_STATUS {\"state\":\"error\",\"reason\":\"out of memory\"}\n");
		return;
	}
	ESP_ERROR_CHECK(esp_event_handler_instance_register(LTE_EVENT, ESP_EVENT_ANY_ID, on_event, NULL, NULL));

	lab_console_start();
	sdr_console_printf("SENTINEL_STATUS {\"state\":\"waiting_for_sim\",\"home_plmn\":\"%s\"}\n",
			   CONFIG_SENTINEL_HOME_PLMN);
	while (!lte_netif_has_sim()) vTaskDelay(pdMS_TO_TICKS(200));
	if (lte_netif_start(lte) != ESP_OK) {
		sdr_console_printf("SENTINEL_STATUS {\"state\":\"error\",\"reason\":\"start failed\"}\n");
		return;
	}
	for (;;) {
		vTaskDelay(pdMS_TO_TICKS(60000));
		status(linked ? "monitoring" : "disconnected");
	}
}

/* ---- The lab's USB console for SoftSIM upload (apps/lab_shell.c), as in lte_sockets. ---- */

static int sim_install(const char *hex, size_t len)
{
	return lte_netif_set_sim_profile(hex, len) == ESP_OK ? 0 : -1;
}

static const char *sim_clear(void)
{
	return lte_netif_set_sim(NULL) == ESP_OK ? "SoftSIM profile empty" : "SoftSIM busy: the LTE library runs";
}

static bool no_more(char **w, int n)
{
	(void)w;
	(void)n;
	return false;
}

static const struct lab_shell shell = {
	.stamp = LTE_BUILD_STAMP,
	.sim_install = sim_install,
	.sim_loaded = lte_netif_has_sim,
	.sim_clear = sim_clear,
	.run = no_more,
};

static void console_task(void *arg)
{
	(void)arg;
	lab_shell_run(&shell);
}

void lab_console_start(void)
{
	sdr_os_init();
	esp_log_set_vprintf(sdr_console_vprintf);
	if (xTaskCreatePinnedToCore(console_task, "console", 4096, NULL, 2, NULL, 0) != pdPASS) {
		sdr_console_printf("sentinel: no memory for the console task\n");
	}
}