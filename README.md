# Parser and Detection Pack for Sophos XGS Firewall — Google SecOps

**Publisher:** Valiant Systems Group Limited
**Parser version:** 3.2.0
**Platform:** Google Security Operations (SecOps / Chronicle) SIEM
**Content type:** Custom parser + YARA-L 2.0 detection rules

> This integration normalises Sophos XGS firewall logs into UDM and adds ready-made YARA-L rules to detect blocked and high-severity threats.

Sophos and Sophos XGS are trademarks of Sophos Ltd. This content was built independently by Valiant Systems Group Limited and is not made or endorsed by Sophos.

---

## Contents

1. [Overview](#overview)
2. [What's in this repository](#whats-in-this-repository)
3. [Prerequisites](#prerequisites)
4. [Architecture](#architecture)
5. [Step 1 — Configure syslog on the Sophos XGS](#step-1--configure-syslog-on-the-sophos-xgs)
6. [Step 2 — Create the custom log type in Google SecOps](#step-2--create-the-custom-log-type-in-google-secops)
7. [Step 3 — Configure the Bindplane forwarder](#step-3--configure-the-bindplane-forwarder)
8. [Step 4 — Install and validate the parser](#step-4--install-and-validate-the-parser)
9. [Step 5 — Deploy the detection rules](#step-5--deploy-the-detection-rules)
10. [UDM field mapping](#udm-field-mapping)
11. [Validation queries](#validation-queries)
12. [Troubleshooting](#troubleshooting)
13. [Known limitations](#known-limitations)
14. [Support and licence](#support-and-licence)

---

## Overview

Google SecOps includes a prebuilt Sophos firewall parser (`SOPHOS_FIREWALL`). This pack is an alternative for teams that want:

- **Full UDM mapping of Sophos XGS syslog**, including NAT addresses, device serial/asset ID, firewall rule IDs and protocol details.
- **Built-in IP enrichment.** Every source and destination address is classified as IPv4/IPv6 and public/private, which makes "internal to external" detections simple to write.
- **A set of ready-made YARA-L 2.0 detection rules** that rely on the field names this parser produces.

The parser has been validated against live traffic from a Sophos XGS2100 for these event types:

| Sophos log component | Status |
|---|---|
| Firewall / Appliance Access | Validated (text and numeric protocol values) |
| IPS / Intrusion Prevention | Validated |
| Content Filtering / HTTP (web filter) | Tested |

---

## What's in this repository

```
.
├── README.md                          ← this document
├── parser/
│   └── sophos_xgs_firewall_parser.conf    ← custom parser (v3.2.0)
├── rules/
│   └── sophos_*.yaral                 ← YARA-L 2.0 detection rules
├── samples/
│   └── sample_logs.txt                ← sanitised example raw logs
└── LICENSE
```

---

## Prerequisites

| Requirement | Notes |
|---|---|
| Google SecOps (SIEM) tenant | You need permission to create log types, parsers and rules |
| Sophos XGS firewall | SFOS with syslog forwarding enabled |
| A log forwarder | These instructions use the **Bindplane** agent (OpenTelemetry collector) on a small Linux host. Any forwarder that can send to SecOps with a custom log type label will work. |
| Network path | The firewall must be able to reach the forwarder on the syslog port (UDP 5140 in this guide) |

---

## Architecture

```
┌──────────────┐  syslog (UDP 5140, RFC 3164)  ┌──────────────────────┐   Ingestion API    ┌──────────────────┐
│  Sophos XGS  │ ───────────────────────────▶  │  Linux log forwarder │ ─────────────────▶ │  Google SecOps   │
│   firewall   │                               │  (Bindplane agent)   │  log_type =        │  custom parser   │
└──────────────┘                               └──────────────────────┘  SOPHOS_XGS_       │  → UDM → rules   │
                                                                         FIREWALL_CUSTOM   └──────────────────┘
```

---

## Step 1 — Configure syslog on the Sophos XGS

1. In the Sophos XGS web admin console, go to **System services → Log settings**.
2. Under **Syslog servers**, click **Add**.
3. Enter these settings:
   - **Name:** `SecOps-Forwarder`
   - **IP address / domain:** the IP address of your forwarder host
   - **Port:** `5140`
   - **Protocol:** UDP
   - **Facility:** `DAEMON` (or your usual choice)
   - **Severity level:** `Information`
   - **Format:** Device standard format
4. Save the server. Then, under **Log settings**, tick the log components you want to send to it. At a minimum, tick **Firewall**, **IPS** and **Web filter / Content filtering**.
5. On the forwarder, check that traffic is arriving:

   ```bash
   sudo tcpdump -i any -n udp port 5140 -c 10
   ```

---

## Step 2 — Create the custom log type in Google SecOps

1. In SecOps, go to **SIEM Settings → Available Log Types** (the wording may differ slightly between SecOps versions).
2. Create a new custom log type named exactly:

   ```
   SOPHOS_XGS_FIREWALL_CUSTOM
   ```

3. Note the name exactly as written. You'll use it in the forwarder configuration and in the parser.

> The parser creation wizard needs at least one raw log already ingested under this log type, so finish Step 3 before Step 4.

---

## Step 3 — Configure the Bindplane forwarder

These steps assume the Bindplane agent is already installed on the Linux host and connected to your SecOps tenant.

1. **Source:** add a **Syslog** source to the agent's configuration:
   - Protocol: `RFC 3164`
   - Transport: `UDP`
   - Listen address / port: `0.0.0.0:5140`
2. **Processor:** add a **Google SecOps Standardization** processor and set:
   - Log type: `SOPHOS_XGS_FIREWALL_CUSTOM`
3. **Destination:** in your **Google SecOps** destination, set:
   - **Fallback Log Type:** `SOPHOS_XGS_FIREWALL_CUSTOM`

   > ⚠️ **Important:** if the fallback log type is left as `SOPHOS_FIREWALL`, your logs will go to Google's prebuilt parser rather than this one, and the custom log type will show **Feed Count 0**.

4. Save and roll out the configuration. Then restart the agent:

   ```bash
   sudo systemctl restart observiq-otel-collector
   sudo systemctl status observiq-otel-collector
   ```

5. Confirm the configuration the agent is running contains `log_type: SOPHOS_XGS_FIREWALL_CUSTOM`. In SecOps, the log type's **Last Ingested** time should update within a few minutes.

---

## Step 4 — Install and validate the parser

1. Go to **SIEM Settings → Parsers** and click **Create Parser** (or **Add Parser**).
2. Choose the log type `SOPHOS_XGS_FIREWALL_CUSTOM`.
3. Choose to write the parser code yourself, then paste in the whole of `parser/sophos_xgs_firewall_parser.conf`.
4. Click **Preview UDM Output** and run it against several of the raw logs the wizard pulls in. Test at least one each of:
   - a firewall allow/deny event
   - an IPS event
   - a web filter / content filtering event
   - an event with a NAT address set
5. Check that there are no errors and that `additional.fields` contains `parser_version = "3.2.0"`.
6. Click **Validate**. Once the status shows **PASSED**, click **Submit** to activate the parser.

Newly ingested logs will be parsed from this point on. Logs ingested earlier aren't parsed again.

---

## Step 5 — Deploy the detection rules

1. Go to **Detection → Rules & Detections → Rules Editor**.
2. For each file in `rules/`:
   1. Click **New** and paste in the rule.
   2. Click **Save**. The editor checks the syntax when you save.
   3. Use **Run Test** over the last 24 hours to see what the rule would have caught.
   4. Turn on **Live Rule**. Turn on **Alerting** only after you've tuned the rule for your environment.
3. Review any thresholds, allow-lists and reference lists the rules use (each rule's `meta` section lists them), and adjust them to suit your network.

> The rules require this parser. They use fields such as `principal.ip`, `target.ip`, `security_result.action` and `security_result.severity`, and the `additional.fields` IP scope labels.

---

## UDM field mapping

### Core mapping

| Sophos XGS field | UDM field | Notes |
|---|---|---|
| `timestamp` / `date` + `time` | `metadata.event_timestamp` | Converted to UTC. Local timezone offsets such as BST are handled. |
| `log_type` / `log_component` | `metadata.event_type`, `metadata.product_event_type` | e.g. `NETWORK_CONNECTION` for firewall events |
| `src_ip` | `principal.ip` | Repeated field (merged) |
| `src_port` | `principal.port` | |
| `src_mac` | `principal.mac` | Repeated field (merged) |
| `src_trans_ip` / NAT source | `principal.nat_ip` | Repeated field (merged) |
| `dst_ip` | `target.ip` | Repeated field (merged) |
| `dst_port` | `target.port` | |
| `dst_mac` | `target.mac` | |
| `dst_trans_ip` / NAT destination | `target.nat_ip` | Repeated field (merged) |
| `protocol` | `network.ip_protocol` | Handles both text (`TCP`, `UDP`) and numeric (`6`, `17`) values |
| `device_name` | `intermediary.hostname` | The firewall's hostname |
| `device_serial_id` | `intermediary.asset_id` | Format: `Sophos:<serial>` |
| `fw_rule_id` | `security_result.rule_id` | |
| `log_subtype` / `status` | `security_result.action` | `ALLOW` / `BLOCK` |
| `severity` / `priority` | `security_result.severity` | |
| `url`, `domain` (web filter) | `target.url`, `target.hostname` | |
| `user_name` | `principal.user.userid` | When present |
| — | `metadata.vendor_name` = `Sophos`, `metadata.product_name` = `XGS Firewall` | Static values |

### Enrichment (`additional.fields`)

| Key | Example value | Description |
|---|---|---|
| `src_ip_scope` | `private` / `public` | Classification of the source IP |
| `dst_ip_scope` | `private` / `public` | Classification of the destination IP |
| `protocol_raw` | `UDP` / `17` | The original protocol value, kept for audit |
| `parser_version` | `3.2.0` | Shows which parser version produced the event |

Private ranges recognised: RFC 1918 (`10/8`, `172.16/12`, `192.168/16`), loopback, link-local (`169.254/16`, `fe80::/10`) and IPv6 ULA (`fc00::/7`).

---

## Validation queries

Run these in **SIEM Search (UDM search)** to check that parsing works:

```
// All parsed Sophos XGS events
metadata.log_type = "SOPHOS_XGS_FIREWALL_CUSTOM"

// Blocked traffic
metadata.log_type = "SOPHOS_XGS_FIREWALL_CUSTOM" AND security_result.action = "BLOCK"

// Internal hosts talking to the internet
metadata.log_type = "SOPHOS_XGS_FIREWALL_CUSTOM"
  AND additional.fields["src_ip_scope"] = "private"
  AND additional.fields["dst_ip_scope"] = "public"

// Events from a specific firewall
intermediary.hostname = "<your-firewall-hostname>"
```

To check how many events are still unparsed, use **Raw Log Search** filtered on the log type and compare the count with the UDM results.

---

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| Parser wizard says *no raw log ingested* | Nothing has been sent under the custom log type yet | Complete Step 3 and confirm **Last Ingested** has updated |
| Log type shows **Feed Count 0** while traffic is flowing | The Bindplane destination's fallback log type is still `SOPHOS_FIREWALL` | Change it to `SOPHOS_XGS_FIREWALL_CUSTOM` and restart the agent |
| `received non-slice or non-array raw output for repeated field` | A repeated UDM field (`ip`, `mac`, `nat_ip`) is being set with `replace` | Use parser v3.2.0 or later, which uses `merge` for every repeated field |
| Timestamps are an hour out | DST/timezone handling | Set the Sophos appliance clock and timezone correctly. The parser converts local time to UTC. |
| Nothing at the forwarder | Firewall can't reach it, or a host firewall is blocking it | Check with `tcpdump` (Step 1) and allow UDP 5140 inbound on the forwarder |

---

## Known limitations

- Validated against the Sophos XGS2100 running SFOS. Other XGS models use the same log format and should work, but haven't been tested.
- Only syslog in **device standard format** is supported. CEF and Sophos Central API logs are not supported.
- `security_result.category` values are mapped where there is a clear match. Check them against the current UDM `SecurityCategory` enum for your SecOps version.
- Detection rule thresholds are starting points and need tuning for each environment.

---

## Support and licence

**Publisher:** Valiant Systems Group Limited, Bradford, West Yorkshire, United Kingdom
**Issues:** please raise a GitHub issue on this repository.

Released under the licence in [`LICENSE`](LICENSE). This content is provided as is, with no warranty. Test it in a non-production tenant before deploying it to production.
