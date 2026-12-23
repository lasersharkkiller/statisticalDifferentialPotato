# LAPSUS$ - GTI profile

Generated 2026-12-22 from Google Threat Intelligence curated collections.
Matched GTI collection **LAPSUS$** ($(@{id=threat-actor--b359e3ec-2fda-5d54-88e9-00fa043e544b; type=collection; links=; attributes=; context_attributes=}.id)), validated against name/alt_names.

| Field | Value |
|---|---|
| GTI name | LAPSUS$ |
| Alt names |  |
| Source region |  |
| Targeted regions | CA; FR; DE; IT; LB; NL; ES; SE; AE; GB; US |
| Targeted industries | Defense; Construction; Education; Finance; Government, Administration; Health; Oil and Gas; Pharmacy; Retail; Technology; Telecoms |
| Motivations | @{description=; value=Financial Gain; confidence=crowdsourced; first_seen=; last_seen=} |
| First / last seen | 1767052800 / 1780185600 |
| Counters | files 0; domains 1; ips 0; urls 0; refs 0 |

## Description

*Last Updated: 2026-12-07*
*Disclaimer: This profile was automatically generated using AI from observed data leak site (DLS) telemetry, sensitive-source reporting, reports from Google Threat Intelligence Group (GTIG), and open-source reporting.*

### 1. Executive Summary

**LAPSUS\$** is a prolific extortion brand specializing in multifaceted extortion attacks. Operating as a data-theft extortion cluster rather than a traditional Ransomware-as-a-Service (RaaS) platform, LAPSUS\$ employs a strategy focused on data exfiltration and subsequent public disclosure via its dedicated data leak sites (DLS) to pressure victims into paying ransoms. GTIG attributes the late-2025 onward **Lapsus[.]by** extortion brand to a financially motivated data-theft extortion cluster with a likely loose affiliation with ShinyHunters, and assesses that it is not associated with the original Lapsus$ (Lapsus Group) cluster. Since December 2025, the operation has disclosed 20 victims across 11 distinct countries, demonstrating a global reach with a particular focus on Technology, Retail, and Financial Services sectors. Notably, 30.0% of their disclosed victims belong to critical infrastructure sectors, including Healthcare, Finance, and Government, highlighting a willingness to target sensitive entities. The brand exhibits a steady operational cadence, averaging approximately 4 victims per month, with a significant surge in activity observed in March 2026.

### 2. Observed DLS Telemetry & Operational Metrics

| Metric | Value |
|:---|:---|
| Extortion Brand Name | LAPSUS$ |
| Total Disclosed Victims | 20 |
| Observed DLS Window | 2025-12-30 to 2026-05-31 (153 calendar days · 13 active disclosure days, ~5.0 months) |
| Operational Cadence | ~4.0 victims / month (~0.9 victims / week) |
| Peak Activity Surge | 2026-03 with 6 disclosures (30.0% of total volume) |
| Recent Activity Trend | 4 claims in last 30 days of observed activity (ending 2026-05-31, vs 4 prior) |
| Global Breadth | 11 distinct countries impacted |
| Top Targeted Regions | France (25.0%), United States (20.0%), Netherlands (5.0%), United Arab Emirates (5.0%), Spain (5.0%) |
| Top Targeted Sectors | Technology (25.0%), Retail (15.0%), Financial Services (10.0%), Telecommunications (5.0%), Healthcare (5.0%) |
| Critical Infrastructure Exposure | 30.0% (6 disclosures) across Healthcare, Energy, Finance, and Government |

### 3. Data Leak Site (DLS) Infrastructure

**Total Observed DLS Domains:** 3 (sorted by observed activity window)

| Infrastructure Role | Onion / Clearnet Domain | Observed Activity Window | Operational Status & Notes |
| :--- | :--- | :--- | :--- |
| Historical Primary DLS | `lapsus[.]by` | 2026-03-06 to 2026-05-31 | Historical / Inactive (12 observed victim disclosures) |
| Historical DLS Mirror | `mwojud552brg7rl3obqjvv2funhwpg6acdsuuoeytq7365kmaeoi4gqd[.]onion` | 2026-03-26 to 2026-03-26 | Historical / Inactive (2 observed victim disclosures) |
| Historical DLS Mirror | `lapsus[.]sh` | 2025-12-30 to 2026-01-22 | Historical / Inactive (6 observed victim disclosures) |


