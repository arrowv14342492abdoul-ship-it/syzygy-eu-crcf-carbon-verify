/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * OWASP CycloneDX 1.6 CBOM emitter for @syzygy-pqc/eu-crcf-carbon-verify (zero external deps).
 */

import crypto from 'node:crypto';
import { PACKAGE_NAME, PACKAGE_VERSION } from './rules.mjs';

export function generateCycloneDxCbom(bundle) {
  const projectId = String(bundle?.projectId || 'eu-crcf-project');
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: `urn:uuid:${crypto.randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      tools: {
        components: [
          {
            type: 'application',
            name: PACKAGE_NAME,
            version: PACKAGE_VERSION,
            publisher: 'Syzygy Holdings B.V.',
          },
        ],
      },
      component: {
        type: 'application',
        'bom-ref': `crcf/${projectId}`,
        name: projectId,
        properties: [
          { name: 'syzygy:regulation', value: 'EU-2024-3012+EU-2026-2617' },
          { name: 'syzygy:unit-durability', value: String(bundle?.unitDurability || 'TEMPORARY') },
          { name: 'syzygy:runtime-dependencies', value: '0' },
        ],
      },
    },
    components: [
      {
        type: 'cryptographic-asset',
        'bom-ref': 'crypto/sha512-sha3-512',
        name: 'SHA-512||SHA3-512',
        version: 'FIPS-180-4+FIPS-202',
        cryptoProperties: {
          assetType: 'algorithm',
          algorithmProperties: { primitive: 'hash', parameterSetIdentifier: '512' },
        },
      },
      {
        type: 'cryptographic-asset',
        'bom-ref': 'crypto/sha3-256-merkle',
        name: 'SHA3-256',
        version: 'FIPS-202',
        cryptoProperties: {
          assetType: 'algorithm',
          algorithmProperties: { primitive: 'hash', parameterSetIdentifier: '256' },
        },
      },
    ],
    dependencies: [
      {
        ref: `crcf/${projectId}`,
        dependsOn: ['crypto/sha512-sha3-512', 'crypto/sha3-256-merkle'],
      },
    ],
  };
}
