#!/usr/bin/env node
/* SYZYGY_W87_LICENSE_PLG_HOOK */
import {
  resolveSyzygyLicense as __syzResolveLic,
  verifySyzygyLicenseOffline as __syzVerifyLic,
  formatCiAttestationBadge as __syzFmtBadge,
  emitProUpgradeCta as __syzEmitCta,
} from './_syzygyLicenseClient.mjs';
try {
  const __syzArgv = process.argv.slice(2);
  const __syzJson =
    __syzArgv.includes('--json') ||
    __syzArgv.includes('--sarif') ||
    __syzArgv.includes('--cbom') ||
    __syzArgv.some((a) => a.startsWith('--format=json') || a.startsWith('--format=sarif') || a.startsWith('--format=cbom'));
  const __syzQuiet = __syzArgv.includes('--quiet') || process.env.SYZYGY_QUIET === '1';
  const __syzLic = __syzResolveLic(__syzArgv, process.env);
  if (__syzLic.present && __syzLic.certificate) {
    const __syzV = __syzVerifyLic(__syzLic.certificate, { crlObj: __syzLic.crl, env: process.env });
    const __syzBadge = __syzFmtBadge(__syzV);
    if (__syzBadge && !__syzJson && !__syzQuiet) process.stderr.write(`${__syzBadge}\n`);
  }
  process.on('exit', (code) => {
    try {
      __syzEmitCta({
        pkgSlug: 'eu-crcf-carbon-verify',
        starterSkuId: 'syz-crcf-scheme-starter-mo',
        cliffSlug: 'eu-crcf-2026-2617',
        quiet: __syzQuiet,
        jsonMode: __syzJson,
        exitCode: typeof code === 'number' ? code : 0,
      });
    } catch {}
  });
} catch {}
/* END_SYZYGY_W87_LICENSE_PLG_HOOK */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/eu-crcf-carbon-verify v1.0.0 CLI (Zero Runtime Dependencies)
 * EU CRCF Regulation (EU) 2024/3012 + Delegated Regulation (EU) 2026/2617 QU.A.L.ITY Verifier.
 */

import fs from 'node:fs';
import path from 'node:path';
import {
  PACKAGE_NAME,
  PACKAGE_VERSION,
  buildGoldenCrcfBundle,
  generateCycloneDxCbom,
  generateSarifReport,
  verifyCrcfBundle,
} from '../src/index.mjs';

const BOOL_FLAGS = new Set(['self-test', 'selftest', 'json', 'sarif', 'cbom', 'quiet', 'help', 'version']);

function parseArgs(argv) {
  const pos = [];
  const flags = {};
  for (let i = 0; i < argv.length; i += 1) {
    const t = argv[i];
    if (!t.startsWith('--')) {
      pos.push(t);
      continue;
    }
    const eq = t.indexOf('=');
    if (eq > 2) {
      flags[t.slice(2, eq)] = t.slice(eq + 1);
    } else {
      const k = t.slice(2);
      const next = argv[i + 1];
      if (!BOOL_FLAGS.has(k) && next !== undefined && !next.startsWith('--')) {
        flags[k] = next;
        i += 1;
      } else {
        flags[k] = true;
      }
    }
  }
  return { pos, flags };
}

const { pos, flags } = parseArgs(process.argv.slice(2));

if (flags.version || pos[0] === '-v' || pos[0] === '--version') {
  console.log(PACKAGE_VERSION);
  process.exit(0);
}

if (flags['self-test'] || flags.selftest || pos[0] === 'selftest') {
  const golden = buildGoldenCrcfBundle();
  const passRes = verifyCrcfBundle(golden);
  const badTemp = verifyCrcfBundle(buildGoldenCrcfBundle({ unitDurability: 'PERMANENT' }));
  const badUnc = verifyCrcfBundle(buildGoldenCrcfBundle({ quantification: { uncertaintyDiscountPct: 3.0 } }));
  const badBuf = verifyCrcfBundle(buildGoldenCrcfBundle({ liability: { reversalBufferContributionPct: 2.0 } }));
  const tampered = JSON.parse(JSON.stringify(golden));
  tampered.quantification.claimedIssuableUnitsTco2e = 9999;
  const badTamper = verifyCrcfBundle(tampered);

  const ok =
    passRes.ok &&
    passRes.passedCount === 20 &&
    !badTemp.ok &&
    !badUnc.ok &&
    !badBuf.ok &&
    !badTamper.ok;

  if (flags.json) {
    console.log(
      JSON.stringify(
        {
          ok,
          status: ok ? 'SELF_TEST_PASS' : 'SELF_TEST_FAIL',
          packageName: PACKAGE_NAME,
          version: PACKAGE_VERSION,
          rulesPassed: `${passRes.passedCount}/${passRes.totalRules}`,
          adversarialRejections: 4,
          computedIssuableNetUnitsTco2e: passRes.unitAccounting.computedIssuableNetUnitsTco2e,
        },
        null,
        2,
      ),
    );
  } else {
    console.log(
      ok
        ? `[SELF_TEST_PASS] ${PACKAGE_NAME}@${PACKAGE_VERSION} — 20/20 EU CRCF (EU) 2024/3012 + (EU) 2026/2617 rules PASS + 4/4 adversarial vetoes confirmed (0 runtime deps).`
        : '[SELF_TEST_FAIL] EU CRCF self-test failed.',
    );
  }
  process.exit(ok ? 0 : 1);
}

const verifyTarget =
  typeof flags.verify === 'string'
    ? flags.verify
    : typeof flags['verify-bundle'] === 'string'
      ? flags['verify-bundle']
      : pos[0] === 'verify' && pos[1]
        ? pos[1]
        : null;

if (verifyTarget) {
  try {
    const bundle = JSON.parse(fs.readFileSync(path.resolve(verifyTarget), 'utf8'));
    const profile = typeof flags.profile === 'string' ? flags.profile : 'all';
    const result = verifyCrcfBundle(bundle, { profile });
    if (flags.sarif) {
      console.log(JSON.stringify(generateSarifReport(result, verifyTarget), null, 2));
    } else if (flags.cbom) {
      console.log(JSON.stringify(generateCycloneDxCbom(bundle), null, 2));
    } else {
      console.log(JSON.stringify(result, null, 2));
    }
    process.exit(result.ok ? 0 : 1);
  } catch (err) {
    console.error(`[ERROR] Failed to verify "${verifyTarget}": ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  }
}

console.log(`${PACKAGE_NAME} v${PACKAGE_VERSION} (Apache-2.0 · Zero Runtime Dependencies)

Usage:
  eu-crcf-carbon-verify --self-test [--json] [--quiet]
  eu-crcf-carbon-verify --verify <bundle.json> [--profile all|quality|temporary-units|flux-permanence|integrity] [--sarif|--cbom|--json]
  eu-crcf-carbon-verify --version
`);
