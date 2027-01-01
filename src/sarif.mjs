/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * OASIS SARIF 2.1.0 emitter for @syzygy-pqc/eu-crcf-carbon-verify (zero external deps).
 */

import { CRCF_RULE_CATALOG, PACKAGE_NAME, PACKAGE_VERSION } from './rules.mjs';

export function generateSarifReport(verificationResult, artifactUri = 'crcf-bundle.json') {
  const results = (verificationResult?.rules || [])
    .filter((r) => !r.passed)
    .map((r) => ({
      ruleId: r.ruleId,
      level: r.severity === 'WARN' ? 'warning' : 'error',
      message: { text: r.message },
      locations: [{ physicalLocation: { artifactLocation: { uri: artifactUri } } }],
    }));

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: PACKAGE_NAME,
            version: PACKAGE_VERSION,
            organization: 'Syzygy Holdings B.V.',
            informationUri: 'https://github.com/arrowv14342492abdoul-ship-it/syzygy-eu-crcf-carbon-verify',
            rules: CRCF_RULE_CATALOG.map((r) => ({
              id: r.id,
              shortDescription: { text: r.title },
            })),
          },
        },
        invocations: [{ executionSuccessful: Boolean(verificationResult?.ok) }],
        results,
      },
    ],
  };
}
