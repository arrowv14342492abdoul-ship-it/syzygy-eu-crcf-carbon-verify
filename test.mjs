/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Adversarial & Unit Verification Suite (28 tests) for @syzygy-pqc/eu-crcf-carbon-verify@1.0.0
 * Runnable via both `node test.mjs` and `node --test test.mjs`.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  CRCF_RULE_CATALOG,
  CRCF_STATUTORY_CONSTANTS,
  PACKAGE_NAME,
  PACKAGE_VERSION,
  buildGoldenCrcfBundle,
  computeCrcfUnitAccounting,
  computeTelemetryMerkleRootHex,
  dualHashCommit,
  generateCycloneDxCbom,
  generateSarifReport,
  stripIntegrityForTranscript,
  verifyCrcfBundle,
} from './index.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.join(__dirname, 'bin/cli.mjs');

const CANONICAL_LICENSE_SHA256 = 'cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30';
const CANONICAL_LIC_CLIENT_SHA256 = '7a14fbe29e17a40706239d961ae396a412741d275e82761c9d6c5e99c3da5222';

function failRule(bundle, ruleId) {
  const res = verifyCrcfBundle(bundle);
  assert.equal(res.ok, false, `Expected failure on ${ruleId}`);
  const hit = res.rules.find((r) => r.ruleId === ruleId);
  assert.ok(hit && hit.passed === false, `Expected rule ${ruleId} to fail`);
}

test('01. Golden EU CRCF carbon-farming mineral-soil bundle PASSES all 20/20 rules', () => {
  const golden = buildGoldenCrcfBundle();
  const res = verifyCrcfBundle(golden);
  assert.equal(res.ok, true);
  assert.equal(res.verdict, 'EU_CRCF_QUALITY_VERIFIED');
  assert.equal(res.passedCount, 20);
  assert.equal(res.failedCount, 0);
  assert.equal(res.unitAccounting.computedIssuableNetUnitsTco2e, 1161.6);
});

test('02. CRCF-01 rejects non-EU Member State & afforestation < 0.5 ha', () => {
  failRule(buildGoldenCrcfBundle({ memberState: 'US' }), 'CRCF-01');
  failRule(buildGoldenCrcfBundle({ activityCategory: 'carbon_farming_afforestation', areaHa: 0.3 }), 'CRCF-01');
});

test('03. CRCF-02 rejects carbon farming < 5 yr, product storage < 35 yr, permanent < 200 yr', () => {
  failRule(buildGoldenCrcfBundle({ monitoringPeriodYears: 4 }), 'CRCF-02');
  failRule(buildGoldenCrcfBundle({ activityCategory: 'product_carbon_storage_35yr', monitoringPeriodYears: 25 }), 'CRCF-02');
  failRule(buildGoldenCrcfBundle({ activityCategory: 'permanent_biochar', monitoringPeriodYears: 100 }), 'CRCF-02');
});

test('04. CRCF-03 rejects baseline history < 3 yr or non-positive net benefit', () => {
  failRule(buildGoldenCrcfBundle({ quantification: { baselineHistoryYears: 2 } }), 'CRCF-03');
  failRule(buildGoldenCrcfBundle({ quantification: { grossRemovalsOrReductionsTco2e: 200, baselineTco2e: 250 } }), 'CRCF-03');
});

test('05. CRCF-04 enforces additionality, CAP anti-double-funding & 2023-2027 early-mover window honesty', () => {
  failRule(buildGoldenCrcfBundle({ additionality: { noCapDoubleFunding: false } }), 'CRCF-04');
  // Early mover (2025 start) passes even when financialIncentiveDemonstrated=false
  const earlyOk = verifyCrcfBundle(
    buildGoldenCrcfBundle({ activityStartDateIso: '2025-06-01', additionality: { financialIncentiveDemonstrated: false } }),
  );
  assert.equal(earlyOk.ok, true);
  // Post-2027 start without financial incentive fails CRCF-04
  failRule(
    buildGoldenCrcfBundle({ activityStartDateIso: '2028-02-01', additionality: { financialIncentiveDemonstrated: false } }),
    'CRCF-04',
  );
});

test('06. CRCF-05 rejects carbon farming missing mandatory Art. 7(2) biodiversity co-benefit or DNSH', () => {
  failRule(buildGoldenCrcfBundle({ sustainability: { biodiversityCoBenefitVerified: false } }), 'CRCF-05');
  failRule(buildGoldenCrcfBundle({ sustainability: { dnshWaterSoilFoodVerified: false } }), 'CRCF-05');
});

test('07. CRCF-06 rejects unverified Commission-recognized scheme claim & missing non-recognized honesty disclosure', () => {
  failRule(buildGoldenCrcfBundle({ claimedCommissionRecognizedScheme: true, euRegistrySchemeId: null }), 'CRCF-06');
  failRule(buildGoldenCrcfBundle({ nonRecognizedSchemeDisclosureIncluded: false }), 'CRCF-06');
  failRule(buildGoldenCrcfBundle({ iso17065AuditBodyAccredited: false }), 'CRCF-06');
});

test('08. CRCF-07 HARD VETO: carbon farming unit mislabeled PERMANENT instead of TEMPORARY', () => {
  failRule(buildGoldenCrcfBundle({ unitDurability: 'PERMANENT' }), 'CRCF-07');
  failRule(buildGoldenCrcfBundle({ unitExpiryIso: '' }), 'CRCF-07');
});

test('09. CRCF-08 HARD VETO: temporary carbon farming or biochar unit claiming EU ETS compliance offset', () => {
  failRule(buildGoldenCrcfBundle({ claimedEuEtsComplianceOffset: true }), 'CRCF-08');
});

test('10. CRCF-09 HARD VETO: uncertainty discount < 8.0% ((EU) 2026/2617 Annex Sec. 2.5) or below model uncertainty', () => {
  failRule(buildGoldenCrcfBundle({ quantification: { uncertaintyDiscountPct: 7.5 } }), 'CRCF-09');
  failRule(buildGoldenCrcfBundle({ quantification: { modelUncertaintyPct: 14.0, uncertaintyDiscountPct: 10.0 } }), 'CRCF-09');
});

test('11. CRCF-10 HARD VETO: reversal liability buffer below 10% std / 15% peatland or unsegregated buffer pool', () => {
  failRule(buildGoldenCrcfBundle({ liability: { reversalBufferContributionPct: 8.0 } }), 'CRCF-10');
  failRule(buildGoldenCrcfBundle({ liability: { bufferPoolSegregatedByDateRegionActivity: false } }), 'CRCF-10');
  failRule(buildGoldenCrcfBundle({ liability: { highReversalRiskZone: true, reversalBufferContributionPct: 12.0 } }), 'CRCF-10');
});

test('12. CRCF-11 HARD VETO: credit inflation when claimed issuable units exceed net post-discount/buffer value', () => {
  failRule(buildGoldenCrcfBundle({ quantification: { claimedIssuableUnitsTco2e: 1300.0 } }), 'CRCF-11');
});

test('13. CRCF-12 rejects double-counting or missing parcel geolocation SHA-256', () => {
  failRule(buildGoldenCrcfBundle({ registryTracking: { doubleCountingCheckPassed: false } }), 'CRCF-12');
  failRule(buildGoldenCrcfBundle({ registryTracking: { parcelGeolocationSha256: 'not-a-hash' } }), 'CRCF-12');
});

test('14. CRCF-13 rejects implausible mineral soil SOC rate (> 8.0 tCO2e/ha/yr) or shallow core (< 30 cm)', () => {
  failRule(buildGoldenCrcfBundle({ fluxPhysics: { mineralSoilAnnualRateTco2ePerHaYr: 14.5 } }), 'CRCF-13');
  failRule(buildGoldenCrcfBundle({ fluxPhysics: { soilCoreSamplingDepthCm: 15 } }), 'CRCF-13');
});

test('15. CRCF-14 validates peatland rewetting water table [-20..+5 cm] & CH4 multi-GHG subtraction', () => {
  const peatGood = buildGoldenCrcfBundle({
    activityCategory: 'carbon_farming_peatland_rewetting',
    liability: { highReversalRiskZone: true, reversalBufferContributionPct: 16.0 },
    quantification: { claimedIssuableUnitsTco2e: 1108.8 }, // 1500 * 0.88 * 0.84
    fluxPhysics: { peatlandWaterTableCm: -8, peatlandMultiGhgCh4Subtracted: true },
  });
  assert.equal(verifyCrcfBundle(peatGood).ok, true);
  failRule(
    buildGoldenCrcfBundle({
      activityCategory: 'carbon_farming_peatland_rewetting',
      liability: { highReversalRiskZone: true, reversalBufferContributionPct: 16.0 },
      quantification: { claimedIssuableUnitsTco2e: 1108.8 },
      fluxPhysics: { peatlandWaterTableCm: -45, peatlandMultiGhgCh4Subtracted: false },
    }),
    'CRCF-14',
  );
});

test('16. CRCF-15 validates permanent biochar H/Corg <= 0.40 & >= 450 C pyrolysis ((EU) 2026/285)', () => {
  const biocharGood = buildGoldenCrcfBundle({
    activityCategory: 'permanent_biochar',
    monitoringPeriodYears: 250,
    unitDurability: 'PERMANENT',
    quantification: { uncertaintyDiscountPct: 10.0, modelUncertaintyPct: 8.0, claimedIssuableUnitsTco2e: 1200.0 },
    liability: { reversalBufferContributionPct: 5.0 },
    fluxPhysics: { biocharHCorgRatio: 0.34, biocharPyrolysisTempC: 580 },
  });
  assert.equal(verifyCrcfBundle(biocharGood).ok, true);
  failRule(
    buildGoldenCrcfBundle({
      activityCategory: 'permanent_biochar',
      monitoringPeriodYears: 250,
      unitDurability: 'PERMANENT',
      fluxPhysics: { biocharHCorgRatio: 0.62, biocharPyrolysisTempC: 380 },
    }),
    'CRCF-15',
  );
});

test('17. CRCF-16 rejects inflated ERW basalt stoichiometry (> 0.30 tCO2/t) or heavy-metal leachate failure', () => {
  failRule(buildGoldenCrcfBundle({ fluxPhysics: { erwStoichiometricTco2PerTonne: 0.55, erwHeavyMetalLeachateCompliant: true } }), 'CRCF-16');
  failRule(buildGoldenCrcfBundle({ fluxPhysics: { erwStoichiometricTco2PerTonne: 0.22, erwHeavyMetalLeachateCompliant: false } }), 'CRCF-16');
});

test('18. CRCF-17 detects 1-byte post-seal transcript tampering via SHA-512||SHA3-512', () => {
  const tampered = buildGoldenCrcfBundle();
  tampered.areaHa = 421.0;
  failRule(tampered, 'CRCF-17');
});

test('19. CRCF-18 detects 1-byte telemetry leaf tampering via SHA3-256 Merkle root', () => {
  const tampered = buildGoldenCrcfBundle();
  tampered.telemetryLeaves[0].socPct = 9.99;
  // Re-seal dual digest ONLY (leaving stale Merkle root) to isolate CRCF-18
  tampered.integrity.dualDigestHex = dualHashCommit(stripIntegrityForTranscript(tampered)).combinedHex;
  failRule(tampered, 'CRCF-18');
});

test('20. CRCF-19 rejects corrupted PQC archival commitment metadata or missing non-CMVP honesty notice', () => {
  failRule(
    buildGoldenCrcfBundle({
      integrity: {
        ...buildGoldenCrcfBundle().integrity,
        pqcCommitment: { publicKeyFingerprintSha512: 'deadbeef', declaredMlDsa87SigBytes: 64, declaredSlhDsa256sSigBytes: 64, nonCmvpHonestyNotice: '' },
      },
    }),
    'CRCF-19',
  );
});

test('21. CRCF-20 rejects archive retention < 10 yr or invalid issuedAtIso', () => {
  failRule(buildGoldenCrcfBundle({ registryTracking: { archiveRetentionYears: 5 } }), 'CRCF-20');
  failRule(buildGoldenCrcfBundle({ registryTracking: { issuedAtIso: 'not-a-date' } }), 'CRCF-20');
});

test('22. Profile filtering runs only requested subset of rules', () => {
  const g = buildGoldenCrcfBundle();
  const r = verifyCrcfBundle(g, { profile: 'temporary-units' });
  assert.equal(r.ok, true);
  assert.equal(r.totalRules, 6);
  assert.equal(CRCF_RULE_CATALOG.length, 20);
});

test('23. SARIF 2.1.0 & CycloneDX 1.6 CBOM exporters emit valid schema payloads', () => {
  const g = buildGoldenCrcfBundle();
  const okSarif = generateSarifReport(verifyCrcfBundle(g), 'bundle.json');
  assert.equal(okSarif.version, '2.1.0');
  assert.equal(okSarif.runs[0].results.length, 0);

  const badSarif = generateSarifReport(verifyCrcfBundle(buildGoldenCrcfBundle({ unitDurability: 'PERMANENT' })), 'bad.json');
  assert.ok(badSarif.runs[0].results.some((r) => r.ruleId === 'CRCF-07'));

  const cbom = generateCycloneDxCbom(g);
  assert.equal(cbom.bomFormat, 'CycloneDX');
  assert.equal(cbom.specVersion, '1.6');
  assert.ok(cbom.components.some((c) => c.name === 'SHA-512||SHA3-512'));
});

test('24. Deterministic unit accounting formula exact', () => {
  const acct = computeCrcfUnitAccounting(buildGoldenCrcfBundle());
  assert.equal(acct.netPreDiscountTco2e, 1500);
  assert.equal(acct.uncertaintyDeductionTco2e, 180);
  assert.equal(acct.afterUncertaintyTco2e, 1320);
  assert.equal(acct.reversalBufferWithheldTco2e, 158.4);
  assert.equal(acct.computedIssuableNetUnitsTco2e, 1161.6);
});

test('25. Telemetry Merkle root is deterministic and sensitive to leaf ordering', () => {
  const g = buildGoldenCrcfBundle();
  const r1 = computeTelemetryMerkleRootHex(g.telemetryLeaves);
  const r2 = computeTelemetryMerkleRootHex([...g.telemetryLeaves].reverse());
  assert.equal(r1.length, 64);
  assert.notEqual(r1, r2);
});

test('26. CLI --self-test --json, --verify, --sarif, --cbom & --version work end-to-end', () => {
  const ver = execFileSync(process.execPath, [CLI_PATH, '--version', '--quiet'], { encoding: 'utf8' }).trim();
  assert.equal(ver, PACKAGE_VERSION);
  const st = JSON.parse(execFileSync(process.execPath, [CLI_PATH, '--self-test', '--json', '--quiet'], { encoding: 'utf8' }));
  assert.equal(st.ok, true);
  assert.equal(st.rulesPassed, '20/20');

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'syz-crcf-'));
  try {
    const okPath = path.join(tmpDir, 'ok.json');
    const badPath = path.join(tmpDir, 'bad.json');
    fs.writeFileSync(okPath, JSON.stringify(buildGoldenCrcfBundle(), null, 2));
    fs.writeFileSync(badPath, JSON.stringify(buildGoldenCrcfBundle({ unitDurability: 'PERMANENT' }), null, 2));

    const sarif = JSON.parse(execFileSync(process.execPath, [CLI_PATH, '--verify', okPath, '--sarif', '--quiet'], { encoding: 'utf8' }));
    assert.equal(sarif.version, '2.1.0');
    assert.equal(sarif.runs[0].results.length, 0);

    const cbom = JSON.parse(execFileSync(process.execPath, [CLI_PATH, '--verify', okPath, '--cbom', '--quiet'], { encoding: 'utf8' }));
    assert.equal(cbom.bomFormat, 'CycloneDX');

    assert.throws(() => execFileSync(process.execPath, [CLI_PATH, '--verify', badPath, '--quiet'], { stdio: 'pipe' }));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('27. Canonical shared LICENSE & _syzygyLicenseClient.mjs bit-for-bit SHA-256 parity (standalone fallback)', () => {
  const licHash = crypto.createHash('sha256').update(fs.readFileSync(path.join(__dirname, 'LICENSE'))).digest('hex');
  const clientHash = crypto.createHash('sha256').update(fs.readFileSync(path.join(__dirname, 'bin/_syzygyLicenseClient.mjs'))).digest('hex');
  const sharedLic = path.resolve(__dirname, '../_shared/LICENSE-2.0-OFFICIAL.txt');
  const sharedClient = path.resolve(__dirname, '../_shared/syzygyLicenseClient.mjs');
  const expLic = fs.existsSync(sharedLic) ? crypto.createHash('sha256').update(fs.readFileSync(sharedLic)).digest('hex') : CANONICAL_LICENSE_SHA256;
  const expClient = fs.existsSync(sharedClient) ? crypto.createHash('sha256').update(fs.readFileSync(sharedClient)).digest('hex') : CANONICAL_LIC_CLIENT_SHA256;
  assert.equal(licHash, expLic);
  assert.equal(clientHash, expClient);
});

test('28. Zero-dependency, packaging & honesty hygiene checks', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(__dirname, 'package.json'), 'utf8'));
  assert.equal(pkg.name, PACKAGE_NAME);
  assert.equal(pkg.version, PACKAGE_VERSION);
  assert.deepEqual(Object.keys(pkg.dependencies || {}), []);
  assert.equal(pkg.bin['eu-crcf-carbon-verify'].startsWith('./'), false);
  assert.match(CRCF_STATUTORY_CONSTANTS.nonRecognizedSchemeNotice, /NOT an EU Commission-recognized certification scheme/);
});
