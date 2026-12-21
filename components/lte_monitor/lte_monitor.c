/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* The subset of Rayhunter's analyzers that NoModem's attached RRC/NAS path can feed. */
#include "lte_monitor.h"

#include <stdio.h>
#include <string.h>

enum monitor_state {
	state_unattached = 0,
	state_attach_request,
	state_identity_request,
	state_auth_accept,
	state_disconnect,
};

static bool plmn_equal(uint16_t amcc, uint16_t amnc, uint8_t adigits, uint16_t bmcc, uint16_t bmnc,
		       uint8_t bdigits)
{
	return amcc == bmcc && amnc == bmnc && adigits == bdigits;
}

static bool home_network(const struct lte_monitor *monitor)
{
	return monitor->home_plmn_valid && monitor->cell_plmn_valid &&
	       plmn_equal(monitor->home_mcc, monitor->home_mnc, monitor->home_mnc_digits,
			  monitor->cell_mcc, monitor->cell_mnc, monitor->cell_mnc_digits);
}

static bool raise_alert(struct lte_monitor *monitor, struct lte_monitor_alert *alert,
			uint8_t severity, uint8_t code, const char *message)
{
	if (!alert) return false;
	alert->severity = severity;
	alert->code = code;
	(void)snprintf(alert->message, sizeof(alert->message), "%s", message);
	monitor->alerts++;
	return true;
}

static bool identity_timeout(struct lte_monitor *monitor, struct lte_monitor_alert *alert)
{
	if (monitor->state != state_identity_request) return false;
	if (monitor->identity_packets < UINT16_MAX) monitor->identity_packets++;
	if (monitor->identity_packets < 50) return false;
	monitor->identity_packets = 0;
	return raise_alert(monitor, alert, LTE_MONITOR_INFORMATIONAL,
			   LTE_MONITOR_ALERT_IDENTITY_TIMEOUT,
			   "Identity request had no authentication follow-up");
}

static bool identity_transition(struct lte_monitor *monitor, uint8_t next,
				struct lte_monitor_alert *alert)
{
	const uint8_t previous = monitor->state;
	bool raised = false;

	if (next == state_auth_accept) {
		monitor->identity_packets = 0;
	} else if (next == state_identity_request) {
		if (previous == state_auth_accept) {
			raised = raise_alert(monitor, alert, LTE_MONITOR_HIGH,
					      LTE_MONITOR_ALERT_IDENTITY_AFTER_AUTH,
					      "Identity requested after authentication");
		} else if (previous == state_disconnect) {
			raised = raise_alert(monitor, alert, LTE_MONITOR_HIGH,
					      LTE_MONITOR_ALERT_IDENTITY_WITHOUT_ATTACH,
					      "Identity requested without an attach request");
		}
		monitor->identity_packets = 0;
	} else if (previous == state_identity_request && next == state_disconnect) {
		if (home_network(monitor)) {
			raised = raise_alert(monitor, alert, LTE_MONITOR_HIGH,
					      LTE_MONITOR_ALERT_IDENTITY_DISCONNECT_HOME,
					      "Disconnected after identity request without authentication on the home network");
		} else {
			raised = raise_alert(monitor, alert, LTE_MONITOR_LOW,
					      LTE_MONITOR_ALERT_IDENTITY_DISCONNECT_ROAMING,
					      "Disconnected after identity request without authentication (possible roaming false positive)");
		}
	}
	monitor->state = next;
	return raised;
}

void lte_monitor_init(struct lte_monitor *monitor)
{
	if (!monitor) return;
	memset(monitor, 0, sizeof(*monitor));
}

void lte_monitor_set_home_plmn(struct lte_monitor *monitor, uint16_t mcc, uint16_t mnc,
			       uint8_t mnc_digits)
{
	if (!monitor) return;
	monitor->home_plmn_valid = mcc != UINT16_MAX && (mnc_digits == 2 || mnc_digits == 3);
	monitor->home_mcc = mcc;
	monitor->home_mnc = mnc;
	monitor->home_mnc_digits = mnc_digits;
}

bool lte_monitor_observe(struct lte_monitor *monitor, const struct lte_monitor_observation *obs,
			 struct lte_monitor_alert *alert)
{
	if (!monitor || !obs) return false;
	if (alert) *alert = (struct lte_monitor_alert){0};

	switch (obs->type) {
	case LTE_MONITOR_OBS_CELL_INFO:
		monitor->cell_plmn_valid = obs->mcc != UINT16_MAX &&
			(obs->mnc_digits == 2 || obs->mnc_digits == 3);
		monitor->cell_mcc = obs->mcc;
		monitor->cell_mnc = obs->mnc;
		monitor->cell_mnc_digits = obs->mnc_digits;
		return false;
	case LTE_MONITOR_OBS_NAS_SECURITY_MODE_COMMAND:
		if (obs->eea == 0) {
			return raise_alert(monitor, alert, LTE_MONITOR_HIGH,
					    LTE_MONITOR_ALERT_NAS_NULL_CIPHER,
					    "NAS security mode command requested null cipher (EEA0)");
		}
		return identity_timeout(monitor, alert);
	case LTE_MONITOR_OBS_RRC_SECURITY_MODE_COMMAND:
		if (obs->eea == 0) {
			return raise_alert(monitor, alert, LTE_MONITOR_HIGH,
					    LTE_MONITOR_ALERT_RRC_NULL_CIPHER,
					    "RRC security mode command requested null cipher (EEA0)");
		}
		return identity_timeout(monitor, alert);
	case LTE_MONITOR_OBS_RRC_CONNECTION_RELEASE:
		if (obs->redirect == LTE_MONITOR_REDIRECT_GERAN ||
		    obs->redirect == LTE_MONITOR_REDIRECT_GERAN_FREQ) {
			(void)identity_transition(monitor, state_disconnect, NULL);
			return raise_alert(monitor, alert, LTE_MONITOR_HIGH,
					    LTE_MONITOR_ALERT_2G_REDIRECT,
					    "Connection released with redirect to 2G (GERAN)");
		}
		{
			bool raised = identity_transition(monitor, state_disconnect, alert);
			if (!raised && obs->redirect != LTE_MONITOR_REDIRECT_NONE) {
				return raise_alert(monitor, alert, LTE_MONITOR_INFORMATIONAL,
						    LTE_MONITOR_ALERT_REDIRECT_INFO,
						    "Connection released with a non-2G redirected carrier");
			}
			return raised;
		}
	case LTE_MONITOR_OBS_ATTACH_REQUEST:
	case LTE_MONITOR_OBS_RRC_CONNECTION_REQUEST:
		(void)identity_transition(monitor, state_attach_request, alert);
		return false;
	case LTE_MONITOR_OBS_NAS_AUTHENTICATION_RESPONSE:
	case LTE_MONITOR_OBS_NAS_ATTACH_COMPLETE:
		(void)identity_transition(monitor, state_auth_accept, alert);
		return false;
	case LTE_MONITOR_OBS_NAS_ATTACH_REJECT:
		if (obs->cause == 8) { /* EPS services and non-EPS services not allowed: common with inactive SIMs */
			if (monitor->state == state_identity_request) {
				monitor->state = state_disconnect;
				return raise_alert(monitor, alert, LTE_MONITOR_LOW,
						    LTE_MONITOR_ALERT_IDENTITY_VALID_REJECT,
						    "Identity requested without authentication; likely a valid reject for an inactive SIM");
			}
		}
		(void)identity_transition(monitor, state_disconnect, alert);
		return false;
	case LTE_MONITOR_OBS_NAS_SERVICE_REJECT:
	case LTE_MONITOR_OBS_NAS_DETACH_REQUEST:
	case LTE_MONITOR_OBS_NAS_TAU_REJECT:
		(void)identity_transition(monitor, state_disconnect, alert);
		return false;
	case LTE_MONITOR_OBS_NAS_IDENTITY_REQUEST:
		return identity_transition(monitor, state_identity_request, alert);
	default:
		break;
	}

	return identity_timeout(monitor, alert);
}

const char *lte_monitor_severity_name(uint8_t severity)
{
	switch (severity) {
	case LTE_MONITOR_INFORMATIONAL: return "informational";
	case LTE_MONITOR_LOW: return "low";
	case LTE_MONITOR_MEDIUM: return "medium";
	case LTE_MONITOR_HIGH: return "high";
	default: return "unknown";
	}
}

const char *lte_monitor_observation_name(uint8_t type)
{
	switch (type) {
	case LTE_MONITOR_OBS_CELL_INFO: return "cell_info";
	case LTE_MONITOR_OBS_ATTACH_REQUEST: return "attach_request";
	case LTE_MONITOR_OBS_RRC_CONNECTION_REQUEST: return "rrc_connection_request";
	case LTE_MONITOR_OBS_RRC_SECURITY_MODE_COMMAND: return "rrc_security_mode_command";
	case LTE_MONITOR_OBS_RRC_CONNECTION_RECONFIGURATION: return "rrc_connection_reconfiguration";
	case LTE_MONITOR_OBS_RRC_CONNECTION_RELEASE: return "rrc_connection_release";
	case LTE_MONITOR_OBS_NAS_IDENTITY_REQUEST: return "nas_identity_request";
	case LTE_MONITOR_OBS_NAS_AUTHENTICATION_REQUEST: return "nas_authentication_request";
	case LTE_MONITOR_OBS_NAS_AUTHENTICATION_RESPONSE: return "nas_authentication_response";
	case LTE_MONITOR_OBS_NAS_SECURITY_MODE_COMMAND: return "nas_security_mode_command";
	case LTE_MONITOR_OBS_NAS_ATTACH_ACCEPT: return "nas_attach_accept";
	case LTE_MONITOR_OBS_NAS_ATTACH_COMPLETE: return "nas_attach_complete";
	case LTE_MONITOR_OBS_NAS_ATTACH_REJECT: return "nas_attach_reject";
	case LTE_MONITOR_OBS_NAS_SERVICE_REJECT: return "nas_service_reject";
	case LTE_MONITOR_OBS_NAS_DETACH_REQUEST: return "nas_detach_request";
	case LTE_MONITOR_OBS_NAS_TAU_REJECT: return "nas_tau_reject";
	case LTE_MONITOR_OBS_NAS_PDN_CONNECTIVITY_REJECT: return "nas_pdn_connectivity_reject";
	case LTE_MONITOR_OBS_NAS_OTHER: return "nas_other";
	default: return "unknown";
	}
}

const char *lte_monitor_identity_name(uint8_t identity_type)
{
	switch (identity_type) {
	case 1: return "IMSI";
	case 2: return "IMEI";
	case 3: return "IMEISV";
	case 4: return "TMSI";
	case 5: return "TMGI";
	case 6: return "GUTI";
	default: return "unknown";
	}
}