# NoModem Sentinel (experimental)

NoModem Sentinel is a **Rayhunter-inspired, attached-UE control-plane monitor**. It watches the RRC/NAS
messages of NoModem's own LTE session and raises the same kinds of warnings as several Rayhunter
heuristics. It is not a drop-in Rayhunter replacement.

## What it can and cannot do

Rayhunter runs on a Qualcomm-based hotspot and reads that modem's control-plane traffic through DIAG.
It observes the hotspot's normal network service, stores captures, and analyzes them in real time.

NoModem Sentinel uses NoModem's own LTE stack:

- **Can:** observe NoModem's own RRC connection, NAS attach/identity/authentication/security messages,
  selected ciphering algorithms, and RRC connection releases.
- **Cannot:** passively monitor other phones, decode another UE's encrypted traffic, follow a redirect to
  2G/3G, or capture on a phone-like always-connected idle/paging state. NoModem has no 2G/3G stack.
- **One configured cell per build:** the connected 10 MHz path accepts only the compile-time frequency,
  PCI and 50-PRB/2-port cell (`lte_ue_connect()`).
- **SoftSIM required:** connected mode needs a provisioned IMSI/K/OPc and transmits. A cell-site simulator
  may reject a test SIM before the interesting messages arrive.
- **Links are short:** NoModem reconnects roughly every minute. Observations are per connection attempt,
  not a continuous modem trace.
- **No PCAP export:** Sentinel records structured control-plane observations as JSONL, not raw RRC/NAS
  captures. It deliberately does not log keys, RAND/AUTN, IMSI, or user packets.

An alert is an indicator for investigation, not proof of surveillance. EEA0 (null cipher) and redirects
can have legitimate network explanations.

## Implemented heuristics

| Sentinel check | Rayhunter counterpart | Severity |
| - | - | - |
| Identity requested after authentication | `imsi_requested` | High |
| Identity requested without an attach request | `imsi_requested` | High |
| Identity request followed by disconnect without authentication, home PLMN | `imsi_requested` | High |
| Same, on another/unknown PLMN (possible roaming false positive) | `imsi_requested` | Low |
| Identity request followed by Attach Reject cause 8 | `imsi_requested` | Low |
| 50 observations after an identity request without authentication follow-up | `imsi_requested` | Informational |
| NAS Security Mode Command selects EEA0 | `nas_null_cipher` | High |
| RRC SecurityModeCommand selects EEA0 | `null_cipher` | High |
| RRCConnectionRelease redirects to GERAN (2G) | `connection_redirect_2g_downgrade` | High |
| RRCConnectionRelease redirects to another RAT | `connection_redirect_2g_downgrade` | Informational |

Not implemented in this attached-UE monitor: SIB6/7 priority downgrades, incomplete-SIB checks,
handover/SCG variants of the null cipher check, and the optional no-NAS-messages watchdog. They need
broadcast SI parsing or RRC fields that NoModem does not currently expose. For SIM-less cell-history and
SIB1 scheduling indicators, see [Passive Sentinel](passive-sentinel.md).

## Build and run (lab only)

The default Sentinel image **cannot transmit**. It still builds, but `lte_netif_start()` refuses with
`ESP_ERR_NOT_ALLOWED`.

To use the attached-UE monitor you need the same controlled setup as `apps/lte_sockets`:

1. A shielded or cabled test cell you are authorized to use, permission to transmit on its frequencies,
   and a SoftSIM profile provisioned in that cell's core network.
2. `private/lab_cell/sdkconfig.cell` and the cell's generated tables, as in
   [Getting started](getting-started.md).
3. A home PLMN (optional, but needed for the higher-severity home-network identity warning):
   `idf.py menuconfig` → **NoModem Sentinel** → `SENTINEL_HOME_PLMN`, for example `310-260`.

Then build and flash with transmission explicitly enabled for that lab:

```sh
cd apps/sentinel
LTE_SENTINEL_LAB=1 idf.py set-target esp32s3
LTE_SENTINEL_LAB=1 idf.py build flash
python3 ../../scripts/load_sim.py --port /dev/ttyACM0 ../../private/sim/profile.txt
```

Do not use `LTE_SENTINEL_LAB=1` on a public operator network. Receiving the broadcast scanner is one
thing; transmitting as a UE is another. Follow the same legal and RF-safety rules as the rest of NoModem.

## Host dashboard

The firmware prints `SENTINEL_OBS`, `SENTINEL_ALERT`, and `SENTINEL_STATUS` JSON lines on the USB
console. The host dashboard turns them into a green/red status line, an alert table, recent observations,
and a downloadable JSONL log:

```sh
# Live from a serial capture (USB-CDC boards often work with `cat /dev/ttyACM0`):
cat /dev/ttyACM0 | python3 tools/sentinel/sentinel.py --port 8080

# Or from a saved console log:
python3 tools/sentinel/sentinel.py --port 8080 console.log
```

Open <http://127.0.0.1:8080>. The default log file is `sentinel-log.jsonl`; use `--no-log` to disable
it. The dashboard uses only the Python standard library.

**Privacy:** observations include PLMN, TAC, cell identity and frequency, which together reveal your
approximate location. Keep the log local and redact it before sharing, as with `cell_scan` output.

## Tests

The heuristic state machines and the new UPER/NAS field parsers are host-tested, so no radio or ESP-IDF
is needed:

```sh
cc -std=c11 -Wall -Wextra -Werror -Icomponents/lte_monitor/include \
  components/lte_monitor/lte_monitor.c components/lte_monitor/tests/monitor_test.c \
  -o /tmp/monitor_test && /tmp/monitor_test

cd components/lte_ue
cc -std=c11 -Wall -Wextra -Werror -ffunction-sections -fdata-sections -I. \
  s3_lte_dl.c s3_lte_nas.c tests/monitor_parse_test.c -Wl,--gc-sections \
  -o /tmp/monitor_parse_test && /tmp/monitor_parse_test

cd ../lte_phy
cc -std=c11 -Wall -Wextra -Werror -ffunction-sections -fdata-sections \
  -Itests/include -Iinclude -I. system_info.c tests/system_info_test.c \
  -Wl,--gc-sections -o /tmp/system_info_test && /tmp/system_info_test

cd ../../tools/sentinel
python3 -m unittest -v test_sentinel.py
```

## Relationship to Rayhunter

This is a clean C implementation of a subset of Rayhunter's detection ideas, adapted to NoModem's
metadata-only RRC/NAS events. It is not affiliated with or endorsed by EFF. Rayhunter itself remains the
appropriate tool when you need a supported hotspot, continuous control-plane capture, PCAP evidence, and
the full analyzer set.