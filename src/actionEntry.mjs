/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * GitHub Actions Node 24 entry point for @syzygy-pqc/eu-crcf-carbon-verify (zero external deps).
 */

import fs from 'node:fs';
import path from 'node:path';
import {
  buildGoldenCrcfBundle,
  generateCycloneDxCbom,
  generateSarifReport,
  verifyCrcfBundle,
} from './index.mjs';

const bundleInput = (process.env.INPUT_BUNDLE || '').trim();
const profile = (process.env.INPUT_PROFILE || 'all').trim();
const sarifOut = (process.env.INPUT_SARIF_OUT || process.env['INPUT_SARIF-OUT'] || '').trim();
const cbomOut = (process.env.INPUT_CBOM_OUT || process.env['INPUT_CBOM-OUT'] || '').trim();

const bundle = bundleInput ? JSON.parse(fs.readFileSync(path.resolve(bundleInput), 'utf8')) : buildGoldenCrcfBundle();
const result = verifyCrcfBundle(bundle, { profile });

if (sarifOut) {
  fs.writeFileSync(path.resolve(sarifOut), JSON.stringify(generateSarifReport(result, bundleInput || 'golden-crcf.json'), null, 2), 'utf8');
}
if (cbomOut) {
  fs.writeFileSync(path.resolve(cbomOut), JSON.stringify(generateCycloneDxCbom(bundle), null, 2), 'utf8');
}

const summary = {
  ok: result.ok,
  verdict: result.verdict,
  passed: `${result.passedCount}/${result.totalRules}`,
  issuableNetUnitsTco2e: result.unitAccounting.computedIssuableNetUnitsTco2e,
};

if (process.env.GITHUB_OUTPUT) {
  fs.appendFileSync(process.env.GITHUB_OUTPUT, `verdict=${result.verdict}\npassed=${result.passedCount}/${result.totalRules}\n`, 'utf8');
}
console.log(JSON.stringify(summary));
process.exit(result.ok ? 0 : 1);
