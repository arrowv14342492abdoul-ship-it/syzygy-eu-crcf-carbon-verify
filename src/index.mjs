/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/eu-crcf-carbon-verify v1.0.0 — Public ESM API Barrel (Zero Runtime Dependencies)
 */

export {
  CRCF_RULE_CATALOG,
  CRCF_STATUTORY_CONSTANTS,
  EU_MEMBER_STATES,
  PACKAGE_NAME,
  PACKAGE_VERSION,
  VALID_ACTIVITY_CATEGORIES,
  buildGoldenCrcfBundle,
  canonicalizeJson,
  computeCrcfUnitAccounting,
  computeTelemetryMerkleRootHex,
  dualHashCommit,
  stripIntegrityForTranscript,
  timingSafeEqualHex,
  verifyCrcfBundle,
} from './rules.mjs';
export { generateSarifReport } from './sarif.mjs';
export { generateCycloneDxCbom } from './cbom.mjs';
