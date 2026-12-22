# NoModem Passive Sentinel (experimental)

Passive Sentinel is a **SIM-less, receive-only cell anomaly detector**. It repeatedly runs NoModem's LTE
scanner, learns the cells visible at a site, and reports changes that deserve investigation. It never attaches to
a network, has no SoftSIM support, and its build fails if transmit code is linked.

It is not an IMSI-catcher proof. It cannot see other phones' dedicated RRC/NAS messages, identity requests,
security-mode commands, or connection-release redirects. Those checks remain the job of the attached-UE
[NoModem Sentinel](sentinel.md) in a controlled lab, or Rayhunter on supported hardware.

## Choosing the right monitor

| You want | App | Needs |
|---|---|---|
| A one-off list of the cells in reach | `apps/cell_scan` | A board |
| Repeated SIM-less cell-history and broadcast-SI anomaly indicators | `apps/passive_sentinel` | A board |
| Attached-UE RRC/NAS checks: identity requests, null cipher, redirects | `apps/sentinel` | A SoftSIM and a controlled lab cell |

## What it detects

Passive Sentinel combines two kinds of evidence:

1. **Cell identity and RF history** (all cells the scanner can see):
   - A new cell on a PLMN already present in the baseline.
   - A new cell much stronger than the baseline cells of that PLMN.
   - The same PLMN/TAC/cell identity appearing on a second frequency/PCI.
   - The same frequency/PCI changing PLMN, TAC, or cell identity.
   - Bandwidth, port-count, band, or barred-state changes.
   - A large signal increase on a baseline cell.
   - A baseline cell disappearing for several scans.
   - A cell whose frequency-error estimate is an outlier relative to the other cells in the same scan.
   - SIB1 band/duplex fields inconsistent with the scanned radio.
2. **Broadcast system-information indicators** (for the scanner's supported 10 MHz, two-port FDD cells):
   - SIB1 schedules fewer than two follow-up SI messages (Rayhunter's incomplete-SIB indicator).
   - SIB6 or SIB7 is scheduled, meaning 3G/2G reselection information is present.
   - SIB1's SI message count or aggregate SIB3-SIB18 schedule changes.
   - Test/reserved PLMNs, when enabled.

SIB6/SIB7 presence is only informational. This version does **not** yet compare SIB3/SIB5 LTE reselection
priorities against SIB6/SIB7 legacy priorities, so it does not claim Rayhunter's full downgrade heuristic.

## Alert severity

| Severity | Examples | Meaning |
|---|---|---|
| High | Cell identity changed on the same frequency/PCI | Strong anomaly; investigate before trusting the cell |
| Medium | Duplicate cell identity; unusually strong new cell | Suspicious, but topology and radio propagation can explain it |
| Low | New cell on a known PLMN; radio parameter change; signal spike; band/duplex mismatch | Useful evidence, especially when several occur together |
| Informational | Missing cell; incomplete SIB; SIB6/SIB7 presence; SI schedule change; clock outlier | Context and supporting evidence; not an alert on its own |

An alert is not proof of surveillance. New cells, changed parameters, and disappearances are normal when moving,
during network maintenance, or in areas with overlapping coverage. Start the baseline only in a location you
trust, and prefer a fixed site.

Common benign explanations:

| Observation | What else can cause it |
|---|---|
| New or missing cell | Coverage changes, maintenance, a new sector, movement, obstruction, or a partial scan |
| Identity changed | Network replanning, a shared site, or a bad SIB1 decode |
| Signal spike | Antenna movement, propagation changes, or receiver gain changes |
| SIB6/SIB7 present | Normal 2G/3G reselection information; this is informational on its own |
| Clock outlier | Weak-signal estimation error, interference, or a genuine clock difference |
| Band/duplex mismatch | Overlapping band allocations are handled, but malformed or unsupported SIB1 fields can still mislead |

## Build and run

You need an ESP32-S3 board with 4 MB flash or more and ESP-IDF 6.1.1. No SIM, lab cell, `private/` files, or
transmit permission are needed.

```sh
. ~/esp/esp-idf-v6.1.1/export.sh
cd apps/passive_sentinel
idf.py set-target esp32s3
idf.py menuconfig       # optional: Passive Sentinel
idf.py build flash
```

The post-build check rejects the image if any `esp_sdr_dac_*` or `esp_sdr_tx_*` symbol is linked. The firmware
uses `CONFIG_LTE_PHY_ANY_CELL=y` and does not include `lte_netif`, `lte_ue`, or SoftSIM code.

Useful menuconfig settings:

| Setting | Default | Purpose |
|---|---:|---|
| `PASSIVE_SENTINEL_BAND` | 0 | 0 scans every supported FDD range; otherwise one band |
| `PASSIVE_SENTINEL_INTERVAL_S` | 30 | Delay after each completed scan |
| `PASSIVE_SENTINEL_LEARN_SCANS` | 1 | Initial scans used to build the trusted baseline |
| `PASSIVE_SENTINEL_CONFIRM_SCANS` | 2 | Sightings required before reporting a new cell |
| `PASSIVE_SENTINEL_MISSING_SCANS` | 3 | Missed scans before reporting a baseline cell absent |
| `PASSIVE_SENTINEL_SIGNAL_SPIKE_DB` | 12 | Signal-rise threshold |
| `PASSIVE_SENTINEL_STRONG_NEW_DB` | 10 | Margin over the strongest baseline cell on that PLMN |
| `PASSIVE_SENTINEL_REPORT_OTHER_PLMNS` | off | Also report new cells on previously unseen PLMNs |
| `PASSIVE_SENTINEL_IGNORE_TEST_PLMN` | on | Suppress test/reserved PLMN reports in lab environments |

A full all-band scan takes minutes, not seconds. A single-band scan is much faster. The scanner is not a
continuous receiver: it dwells on one raster point at a time and can miss short transmissions.

## Host dashboard

The firmware prints `PASSIVE_OBS`, `PASSIVE_ALERT`, and `PASSIVE_STATUS` JSON lines. The existing Sentinel
standard-library dashboard understands them:

```sh
# from the repository root, with the board's USB console on /dev/ttyACM0
cat /dev/ttyACM0 | python3 tools/sentinel/sentinel.py --port 8080
```

Alternatively, use `idf.py monitor` piped to the same command. Open <http://127.0.0.1:8080>. The default log is
`sentinel-log.jsonl`; use `--no-log` to disable it.

The first scan is the trusted baseline by default. A scan stopped early does not finish baseline learning, and
a scan with tuning or capture gaps does not age missing cells. A complete empty survey establishes an empty
baseline; any cell appearing later is reported rather than silently trusted. Baseline state is RAM-only and is
rebuilt after reset. If a cell changes identity, the original baseline is retained so the change is not silently
learned as normal.

**Privacy:** observations contain PLMN, TAC, cell identity, and frequency, which can reveal your location. Keep
logs local and redact them before sharing.

## Example output

Example values, from a fixed site:

```text
PASSIVE_STATUS {"mode":"passive","state":"learning","scan":1,"cells":2,"baseline":2,"alerts":0,"complete":true}
PASSIVE_OBS {"type":"cell","mode":"passive","phase":"learning","scan":1,"khz":2140000,"pci":37,"band":1,"prb":50,"ports":2,"tdd":false,"signal_db":-47.8,"snr_db":9.6,"ppb":9636,"xtal_ok":true,"sib1":true,"plmn":["310-260"],"tac":100,"cell_id":1234,"barred":false,"sib_band":1,"sib_tdd":false,"si_messages":3,"si_value_tag":29,"sib_types":[3,4,5,8]}
PASSIVE_STATUS {"mode":"passive","state":"monitoring","scan":2,"cells":2,"baseline":2,"alerts":0,"complete":true}
PASSIVE_ALERT {"severity":"high","severity_id":3,"code":4,"name":"identity_changed","message":"Cell at 2140.000 MHz PCI 37 changed identity: 310-260 TAC 100 cell 1234 -> 310-260 TAC 100 cell 9999","khz":2140000,"pci":37,"tac":100,"cell_id":9999,"signal_db":-47.8}
```

`complete:false` means the scan had tuning or capture gaps; positive sightings still count, but missing-cell
accounting is paused. `baseline` is the number of trusted cells, and `alerts` is the total including informational
ones. The dashboard's alert count includes only low, medium and high severity.

## Tests

The anomaly engine and SIB1 scheduling parser are host-tested without radio hardware or ESP-IDF:

```sh
cd components/lte_passive
cc -std=c11 -Wall -Wextra -Werror -Iinclude lte_passive.c tests/passive_test.c -o /tmp/passive_test
/tmp/passive_test

cd ../../apps/cell_scan
cc -std=c11 -Wall -Wextra -Werror -Imain tests/sib1_test.c main/sib1.c -o /tmp/sib1_test
/tmp/sib1_test

cd ../../tools/sentinel
python3 -m unittest -v test_sentinel.py
```

## Limits

- SIB1 identity and scheduling details are currently decoded only for FDD normal-CP, 10 MHz/50-PRB, two-port
  cells. Other cells still contribute PSS/SSS, MIB width/ports, signal, and SNR observations.
- One radio cannot watch every frequency continuously. Short or intermittent transmissions can be missed.
- There is no paging, PCCH, ETWS/CMAS, 2G/3G, or other-UE traffic decoder.
- No alert should be treated as conclusive. Correlate repeated observations, multiple cells, and independent
  tools before drawing conclusions.