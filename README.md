# `@syzygy-pqc/eu-crcf-carbon-verify`

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-10b981.svg)](./LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0%20(Node%2022%20crypto)-06b6d4.svg)](./package.json)
[![Node.js >=22](https://img.shields.io/badge/node-%3E%3D22-3b82f6.svg)](https://nodejs.org)

**Zero-Dependency Apache-2.0 (€0 Forever)** offline CLI & ESM verifier (`20` fail-closed rules: `CRCF-01..20`) for **EU Carbon Removals and Carbon Farming Regulation `(EU) 2024/3012`** and **Commission Delegated Regulation `(EU) 2026/2617`** (applicable `17 Dec 2026`), plus **Delegated Regulation `(EU) 2026/285`** (permanent removals) and **Implementing Regulation `(EU) 2025/2358`** (certification schemes & ISO 17065 audits).

> **Regulatory Honesty Disclosure:** SYZYGY provides technical QU.A.L.ITY audit, biogeochemical physics validation, and tamper-evident cryptographic provenance infrastructure. SYZYGY is **not** an EU Commission-recognized certification scheme under Implementing Regulation `(EU) 2025/2358`. Carbon farming units are strictly **temporary by design**.

## What `CRCF-01..20` Verifies Offline (0 Network Calls · 0 External Dependencies)

| Profile | Rules | Key Statutory & Physical Enforcement |
| :--- | :--- | :--- |
| **`quality`** | `CRCF-01..06` | EU Member State scope, `>= 0.5 ha` afforestation, `>= 5 yr` carbon farming / `>= 35 yr` products / `>= 200 yr` permanent minimums, `>= 3 yr` historical baseline, additionality (`2023–2027` early-mover window), mandatory `Art. 7(2)` biodiversity co-benefit (`(EU) 2024/1991`), ISO 17065 & scheme honesty. |
| **`temporary-units`** | `CRCF-07..12` | Mandatory `unitDurability: "TEMPORARY"` tagging for carbon farming & product units, hard EU ETS compliance-offset separation veto, conservative **`>= 8.0%`** uncertainty discount (`(EU) 2026/2617 Annex Sec. 2.5`), segregated reversal liability buffer pool/insurance (`>= 10%` std / `>= 15%` peatland/high-risk), deterministic net-unit anti-inflation reconciliation, double-counting & geolocation hash guard. |
| **`flux-permanence`** | `CRCF-13..16` | Mineral-soil RothC SOC rate (`<= 8.0 tCO2e/ha/yr`) & `>= 30 cm` core depth; peatland rewetting water-table (`-20..+5 cm`) & `CH₄`/`N₂O`/`CO₂` GWP100 trade-off; biochar permanence (`H/Corg <= 0.40`, `>= 450°C` pyrolysis per `(EU) 2026/285`); ERW basalt stoichiometry (`<= 0.30 tCO2/t`) & Ni/Cr leachate guard. |
| **`integrity`** | `CRCF-17..20` | Constant-time `SHA-512||SHA3-512` canonical digest (`crypto.timingSafeEqual`), domain-separated `SHA3-256` (`0x00`/`0x01`) soil-core/telemetry Merkle root, PQC archival commitment dimensions (`ML-DSA-87` `4,627 B` / `SLH-DSA-256s` `29,792 B` + non-CMVP disclosure), and `>= 10 yr` archive retention. |

## Quickstart (`yarn` / `node`)

```bash
yarn add @syzygy-pqc/eu-crcf-carbon-verify

# 1. Run built-in 20-rule self-test + 4 adversarial rejections
yarn eu-crcf-carbon-verify --self-test

# 2. Audit an EU CRCF project JSON bundle & emit OASIS SARIF 2.1.0 or CycloneDX 1.6 CBOM
yarn eu-crcf-carbon-verify --verify ./project-bundle.json --sarif
yarn eu-crcf-carbon-verify --verify ./project-bundle.json --cbom
```

## License

Apache-2.0 — Copyright 2026 **Syzygy Holdings B.V.** (Netherlands, standalone EU commercial entity). See [`LICENSE`](./LICENSE) and [`NOTICE`](./NOTICE).
