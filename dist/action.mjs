// packages/syzygy-eu-crcf-carbon-verify/src/actionEntry.mjs
import fs from "node:fs";
import path from "node:path";

// packages/syzygy-eu-crcf-carbon-verify/src/rules.mjs
import crypto from "node:crypto";
var PACKAGE_NAME = "@syzygy-pqc/eu-crcf-carbon-verify";
var PACKAGE_VERSION = "1.0.0";
var CRCF_STATUTORY_CONSTANTS = Object.freeze({
  frameworkRegulation: "Regulation (EU) 2024/3012 (in force 26 Dec 2024)",
  carbonFarmingDelegatedReg: "Commission Delegated Regulation (EU) 2026/2617 (applicable 17 Dec 2026)",
  permanentRemovalDelegatedReg: "Commission Delegated Regulation (EU) 2026/285 (3 Feb 2026)",
  schemesImplementingReg: "Commission Implementing Regulation (EU) 2025/2358 (20 Nov 2025)",
  minCarbonFarmingYears: 5,
  minProductStorageYears: 35,
  minPermanentRemovalYears: 200,
  minAfforestationAreaHa: 0.5,
  minBaselineHistoryYears: 3,
  minConservativeUncertaintyDiscountPct: 8,
  minStandardReversalBufferPct: 10,
  minHighRiskReversalBufferPct: 15,
  earlyMoverWindowStartIso: "2023-01-01",
  earlyMoverWindowEndIso: "2027-12-31",
  maxMineralSocRateTco2ePerHaYr: 8,
  minSoilCoreDepthCm: 30,
  maxBiocharHCorgRatio: 0.4,
  minBiocharPyrolysisC: 450,
  maxErwStoichiometricTco2PerTonneBasalt: 0.3,
  minArchiveRetentionYears: 10,
  mlDsa87SigBytes: 4627,
  slhDsa256sSigBytes: 29792,
  nonRecognizedSchemeNotice: "SYZYGY provides technical QU.A.L.ITY verification and cryptographic provenance infrastructure only; it is NOT an EU Commission-recognized certification scheme under Implementing Regulation (EU) 2025/2358."
});
var VALID_ACTIVITY_CATEGORIES = Object.freeze([
  "carbon_farming_mineral_soil",
  "carbon_farming_peatland_rewetting",
  "carbon_farming_afforestation",
  "permanent_biochar",
  "permanent_daccs_bioccs",
  "product_carbon_storage_35yr"
]);
var EU_MEMBER_STATES = Object.freeze(
  /* @__PURE__ */ new Set([
    "AT",
    "BE",
    "BG",
    "HR",
    "CY",
    "CZ",
    "DK",
    "EE",
    "FI",
    "FR",
    "DE",
    "GR",
    "HU",
    "IE",
    "IT",
    "LV",
    "LT",
    "LU",
    "MT",
    "NL",
    "PL",
    "PT",
    "RO",
    "SK",
    "SI",
    "ES",
    "SE"
  ])
);
function canonicalizeJson(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((v) => canonicalizeJson(v)).join(",")}]`;
  const keys = Object.keys(value).filter((k) => value[k] !== void 0).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJson(value[k])}`).join(",")}}`;
}
function dualHashCommit(payload, domain = "SYZ-EU-CRCF-2026-2617") {
  const canonical = typeof payload === "string" ? payload : canonicalizeJson(payload);
  const sha512Hex = crypto.createHash("sha512").update(`SYZYGY-V2-SHA2:${domain}:${canonical}`, "utf8").digest("hex");
  const sha3_512Hex = crypto.createHash("sha3-512").update(`SYZYGY-V2-SHA3:${domain}:${canonical}`, "utf8").digest("hex");
  return {
    algorithm: "SHA-512||SHA3-512",
    domain,
    sha512Hex,
    sha3_512Hex,
    combinedHex: `${sha512Hex}${sha3_512Hex}`
  };
}
function timingSafeEqualHex(aHex, bHex) {
  if (typeof aHex !== "string" || typeof bHex !== "string") return false;
  const a = aHex.trim().toLowerCase().replace(/^0x/, "");
  const b = bHex.trim().toLowerCase().replace(/^0x/, "");
  if (!a.length || a.length !== b.length || a.length % 2 !== 0) return false;
  if (!/^[0-9a-f]+$/.test(a) || !/^[0-9a-f]+$/.test(b)) return false;
  return crypto.timingSafeEqual(Buffer.from(a, "hex"), Buffer.from(b, "hex"));
}
function computeTelemetryMerkleRootHex(leaves) {
  if (!Array.isArray(leaves) || leaves.length === 0) return "";
  let level = leaves.map(
    (leaf) => crypto.createHash("sha3-256").update(Buffer.from([0])).update(canonicalizeJson(leaf), "utf8").digest()
  );
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = i + 1 < level.length ? level[i + 1] : level[i];
      next.push(
        crypto.createHash("sha3-256").update(Buffer.from([1])).update(left).update(right).digest()
      );
    }
    level = next;
  }
  return level[0].toString("hex");
}
function stripIntegrityForTranscript(bundle2) {
  const clone = JSON.parse(JSON.stringify(bundle2 || {}));
  delete clone.integrity;
  return clone;
}
function computeCrcfUnitAccounting(bundle2) {
  const q = bundle2?.quantification || {};
  const gross = Number(q.grossRemovalsOrReductionsTco2e ?? 0);
  const baseline = Number(q.baselineTco2e ?? 0);
  const activityEm = Number(q.activityEmissionsTco2e ?? 0);
  const leakage = Number(q.leakageTco2e ?? 0);
  const uncPct = Number(q.uncertaintyDiscountPct ?? 0);
  const bufPct = Number(bundle2?.liability?.reversalBufferContributionPct ?? 0);
  const netPreDiscount = gross - baseline - activityEm - leakage;
  const afterUncertainty = netPreDiscount > 0 ? netPreDiscount * (1 - uncPct / 100) : 0;
  const bufferWithheld = afterUncertainty > 0 ? afterUncertainty * (bufPct / 100) : 0;
  const issuableNetUnits = Math.max(0, afterUncertainty - bufferWithheld);
  return {
    netPreDiscountTco2e: Number(netPreDiscount.toFixed(4)),
    uncertaintyDeductionTco2e: Number(Math.max(0, netPreDiscount - afterUncertainty).toFixed(4)),
    afterUncertaintyTco2e: Number(afterUncertainty.toFixed(4)),
    reversalBufferWithheldTco2e: Number(bufferWithheld.toFixed(4)),
    computedIssuableNetUnitsTco2e: Number(issuableNetUnits.toFixed(4))
  };
}
var CRCF_RULE_CATALOG = Object.freeze([
  { id: "CRCF-01", profile: "quality", title: "EU CRCF Activity Category, EU Member State & >= 0.5 ha Afforestation Scope" },
  { id: "CRCF-02", profile: "quality", title: "Minimum Activity/Storage Period (>=5y Carbon Farming, >=35y Products, >=200y Permanent)" },
  { id: "CRCF-03", profile: "quality", title: "Standardized Historical Baseline (>= 3 yr records) & Positive Net Climate Benefit" },
  { id: "CRCF-04", profile: "quality", title: "Regulatory & Financial Additionality (2023-2027 Early-Mover Exemption Honesty)" },
  { id: "CRCF-05", profile: "quality", title: "Mandatory Biodiversity Co-Benefit (Art. 7(2) / (EU) 2024/1991) & DNSH" },
  { id: "CRCF-06", profile: "quality", title: "ISO 17065 Third-Party Audit & Non-Recognized Scheme Honesty ((EU) 2025/2358)" },
  { id: "CRCF-07", profile: "temporary-units", title: "Mandatory Temporary-Unit Tagging for Carbon Farming & Product Units" },
  { id: "CRCF-08", profile: "temporary-units", title: "Hard EU ETS Compliance-Offset Separation Guard (No Temporary Units in ETS)" },
  { id: "CRCF-09", profile: "temporary-units", title: "Conservative Uncertainty Discount (>= 8.0%, (EU) 2026/2617 Annex Sec. 2.5)" },
  { id: "CRCF-10", profile: "temporary-units", title: "Reversal Liability Buffer Pool / Insurance (>= 10% Standard / >= 15% High-Risk)" },
  { id: "CRCF-11", profile: "temporary-units", title: "Deterministic Net Certified Unit Reconciliation (Anti-Credit-Inflation Gate)" },
  { id: "CRCF-12", profile: "temporary-units", title: "Double-Counting Prevention, Parcel Geolocation Hash & Reversal Protocol" },
  { id: "CRCF-13", profile: "flux-permanence", title: "Mineral Soil RothC SOC Plausibility (<= 8.0 tCO2e/ha/yr) & >= 30 cm Core Depth" },
  { id: "CRCF-14", profile: "flux-permanence", title: "Peatland Rewetting Water-Table (-20..+5 cm) & Multi-GHG CH4/N2O/CO2 Balance" },
  { id: "CRCF-15", profile: "flux-permanence", title: "Biochar Molar Permanence (H/Corg <= 0.40) & >= 450 C Pyrolysis ((EU) 2026/285)" },
  { id: "CRCF-16", profile: "flux-permanence", title: "Enhanced Rock Weathering (ERW) Stoichiometric Cap (<= 0.30 tCO2/t) & Heavy-Metal Guard" },
  { id: "CRCF-17", profile: "integrity", title: "Dual-Family Canonical Digest Verification (SHA-512 || SHA3-512 timingSafeEqual)" },
  { id: "CRCF-18", profile: "integrity", title: "Domain-Separated SHA3-256 Telemetry Merkle Root Verification" },
  { id: "CRCF-19", profile: "integrity", title: "Post-Quantum Archival Commitment Metadata (ML-DSA-87 / SLH-DSA-256s + Non-CMVP Honesty)" },
  { id: "CRCF-20", profile: "integrity", title: "Immutable Monitoring Audit Trail & >= 10-Year Archive Retention" }
]);
function buildGoldenCrcfBundle(overrides = {}) {
  const base = {
    schemaVersion: "1.0.0-eu-crcf-bundle",
    projectId: "NL-FRIESLAND-CARBON-FARM-2027-01",
    operatorName: "Noord-Nederland Regenerative Soil Cooperative",
    memberState: "NL",
    activityCategory: "carbon_farming_mineral_soil",
    areaHa: 420,
    activityStartDateIso: "2026-03-01",
    monitoringPeriodYears: 10,
    unitType: "carbon_farming_sequestration",
    unitDurability: "TEMPORARY",
    unitExpiryIso: "2036-03-01",
    claimedEuEtsComplianceOffset: false,
    claimedCommissionRecognizedScheme: false,
    euRegistrySchemeId: null,
    iso17065AuditBodyAccredited: true,
    nonRecognizedSchemeDisclosureIncluded: true,
    quantification: {
      baselineHistoryYears: 5,
      grossRemovalsOrReductionsTco2e: 1850,
      baselineTco2e: 210,
      activityEmissionsTco2e: 95,
      leakageTco2e: 45,
      modelUncertaintyPct: 9.5,
      uncertaintyDiscountPct: 12,
      claimedIssuableUnitsTco2e: 1161.6
      // (1850-210-95-45)=1500 -> *0.88=1320 -> *0.88(12% buf)=1161.6
    },
    additionality: {
      beyondLegalMandate: true,
      noCapDoubleFunding: true,
      financialIncentiveDemonstrated: true
    },
    sustainability: {
      biodiversityCoBenefitVerified: true,
      natureRestoration2024_1991Aligned: true,
      dnshWaterSoilFoodVerified: true
    },
    liability: {
      mechanism: "BUFFER_POOL",
      bufferPoolSegregatedByDateRegionActivity: true,
      highReversalRiskZone: false,
      reversalBufferContributionPct: 12,
      reversalCancellationProtocolActive: true
    },
    registryTracking: {
      parcelGeolocationSha256: crypto.createHash("sha256").update("NL-FRIESLAND-PARCEL-POLYGON-01").digest("hex"),
      doubleCountingCheckPassed: true,
      monitoringPeriodNonOverlapping: true,
      archiveRetentionYears: 15,
      issuedAtIso: "2026-12-31T12:00:00Z"
    },
    fluxPhysics: {
      mineralSoilAnnualRateTco2ePerHaYr: 3.57,
      soilCoreSamplingDepthCm: 35,
      peatlandWaterTableCm: null,
      peatlandMultiGhgCh4Subtracted: true,
      biocharHCorgRatio: null,
      biocharPyrolysisTempC: null,
      erwStoichiometricTco2PerTonne: null,
      erwHeavyMetalLeachateCompliant: true
    },
    telemetryLeaves: [
      { coreId: "CORE-NL-01", depthCm: 35, socPct: 3.42, bulkDensityGcm3: 1.28, tsIso: "2026-11-12T09:00:00Z" },
      { coreId: "CORE-NL-02", depthCm: 35, socPct: 3.58, bulkDensityGcm3: 1.25, tsIso: "2026-11-12T09:15:00Z" },
      { coreId: "CORE-NL-03", depthCm: 35, socPct: 3.39, bulkDensityGcm3: 1.3, tsIso: "2026-11-12T09:30:00Z" },
      { coreId: "CORE-NL-04", depthCm: 35, socPct: 3.61, bulkDensityGcm3: 1.24, tsIso: "2026-11-12T09:45:00Z" }
    ]
  };
  const merged = {
    ...base,
    ...overrides,
    quantification: { ...base.quantification, ...overrides.quantification || {} },
    additionality: { ...base.additionality, ...overrides.additionality || {} },
    sustainability: { ...base.sustainability, ...overrides.sustainability || {} },
    liability: { ...base.liability, ...overrides.liability || {} },
    registryTracking: { ...base.registryTracking, ...overrides.registryTracking || {} },
    fluxPhysics: { ...base.fluxPhysics, ...overrides.fluxPhysics || {} }
  };
  const dual = dualHashCommit(stripIntegrityForTranscript(merged));
  const merkleRoot = computeTelemetryMerkleRootHex(merged.telemetryLeaves);
  const keyFp = crypto.createHash("sha512").update("SYZ-CRCF-ARCHIVAL-KEY-COMMITMENT-V1").digest("hex");
  return {
    ...merged,
    integrity: {
      dualDigestAlgorithm: dual.algorithm,
      dualDigestHex: dual.combinedHex,
      telemetryMerkleRootHex: merkleRoot,
      pqcCommitment: {
        scheme: "FIPS-204-ML-DSA-87+FIPS-205-SLH-DSA-SHAKE-256s-COMMITMENT",
        publicKeyFingerprintSha512: keyFp,
        declaredMlDsa87SigBytes: CRCF_STATUTORY_CONSTANTS.mlDsa87SigBytes,
        declaredSlhDsa256sSigBytes: CRCF_STATUTORY_CONSTANTS.slhDsa256sSigBytes,
        nonCmvpHonestyNotice: "Cryptographic commitment envelope for offline PQC verification; zero-dependency CLI does not claim FIPS 140-3 CMVP certification."
      },
      ...overrides.integrity || {}
    }
  };
}
function verifyCrcfBundle(bundle2, options = {}) {
  const profile2 = String(options.profile || "all").toLowerCase();
  const results = [];
  const pushRule = (id, passed, severity, message) => {
    const meta = CRCF_RULE_CATALOG.find((r) => r.id === id);
    if (profile2 !== "all" && meta && meta.profile !== profile2) return;
    results.push({
      ruleId: id,
      profile: meta?.profile || "unknown",
      title: meta?.title || id,
      passed: Boolean(passed),
      severity: passed ? "PASS" : severity,
      message
    });
  };
  const cat = String(bundle2?.activityCategory || "");
  const isCarbonFarming = cat.startsWith("carbon_farming_");
  const isProductStorage = cat === "product_carbon_storage_35yr";
  const isPermanent = cat.startsWith("permanent_");
  const areaHa = Number(bundle2?.areaHa ?? 0);
  const validCat = VALID_ACTIVITY_CATEGORIES.includes(cat);
  const validMs = EU_MEMBER_STATES.has(String(bundle2?.memberState || "").toUpperCase());
  const afforestAreaOk = cat !== "carbon_farming_afforestation" || areaHa >= CRCF_STATUTORY_CONSTANTS.minAfforestationAreaHa;
  pushRule(
    "CRCF-01",
    validCat && validMs && afforestAreaOk && areaHa > 0,
    "ERROR",
    validCat && validMs && afforestAreaOk ? `Valid EU CRCF activity "${cat}" in EU Member State ${bundle2?.memberState} (${areaHa} ha).` : `Invalid EU CRCF scope/category/Member State or afforestation < 0.5 ha (cat=${cat}, MS=${bundle2?.memberState}, ha=${areaHa}).`
  );
  const years = Number(bundle2?.monitoringPeriodYears ?? 0);
  const minYears = isCarbonFarming ? CRCF_STATUTORY_CONSTANTS.minCarbonFarmingYears : isProductStorage ? CRCF_STATUTORY_CONSTANTS.minProductStorageYears : CRCF_STATUTORY_CONSTANTS.minPermanentRemovalYears;
  pushRule(
    "CRCF-02",
    years >= minYears,
    "ERROR",
    years >= minYears ? `Monitoring/storage period ${years} yr satisfies >= ${minYears} yr statutory floor.` : `Monitoring/storage period ${years} yr violates statutory minimum of ${minYears} yr for ${cat}.`
  );
  const acct = computeCrcfUnitAccounting(bundle2);
  const baseHist = Number(bundle2?.quantification?.baselineHistoryYears ?? 0);
  pushRule(
    "CRCF-03",
    baseHist >= CRCF_STATUTORY_CONSTANTS.minBaselineHistoryYears && acct.netPreDiscountTco2e > 0,
    "ERROR",
    baseHist >= 3 && acct.netPreDiscountTco2e > 0 ? `Historical baseline ${baseHist} yr (>=3 yr) & net pre-discount benefit ${acct.netPreDiscountTco2e} tCO2e.` : `Baseline history (${baseHist} yr < 3 yr) or non-positive net benefit (${acct.netPreDiscountTco2e} tCO2e).`
  );
  const add = bundle2?.additionality || {};
  const startIso = String(bundle2?.activityStartDateIso || "");
  const inEarlyMoverWindow = startIso >= CRCF_STATUTORY_CONSTANTS.earlyMoverWindowStartIso && startIso <= CRCF_STATUTORY_CONSTANTS.earlyMoverWindowEndIso;
  const incentiveOk = Boolean(add.financialIncentiveDemonstrated) || inEarlyMoverWindow;
  pushRule(
    "CRCF-04",
    Boolean(add.beyondLegalMandate) && Boolean(add.noCapDoubleFunding) && incentiveOk,
    "ERROR",
    Boolean(add.beyondLegalMandate) && Boolean(add.noCapDoubleFunding) && incentiveOk ? `Additionality verified (beyond mandate, zero CAP double-funding, earlyMoverWindow=${inEarlyMoverWindow}).` : "Additionality failed: mandatory practice, CAP double-funding, or missing financial incentive outside 2023-2027 window."
  );
  const sust = bundle2?.sustainability || {};
  const bioOk = !isCarbonFarming || Boolean(sust.biodiversityCoBenefitVerified);
  pushRule(
    "CRCF-05",
    bioOk && Boolean(sust.dnshWaterSoilFoodVerified),
    "ERROR",
    bioOk && Boolean(sust.dnshWaterSoilFoodVerified) ? "Art. 7(2) biodiversity co-benefit & DNSH sustainability criteria satisfied." : "Missing mandatory Art. 7(2) biodiversity co-benefit or DNSH water/soil/food compliance."
  );
  const falseRecognizedClaim = Boolean(bundle2?.claimedCommissionRecognizedScheme) && !(typeof bundle2?.euRegistrySchemeId === "string" && /^EU-CRCF-SCHEME-[A-Z0-9-]{4,}$/.test(bundle2.euRegistrySchemeId));
  const schemeHonest = Boolean(bundle2?.iso17065AuditBodyAccredited) && Boolean(bundle2?.nonRecognizedSchemeDisclosureIncluded) && !falseRecognizedClaim;
  pushRule(
    "CRCF-06",
    schemeHonest,
    "ERROR",
    schemeHonest ? "ISO 17065 audit readiness & non-recognized scheme honesty disclosure verified ((EU) 2025/2358)." : "Failed ISO 17065 readiness, missing non-recognized scheme honesty disclosure, or unverified EU Commission scheme claim."
  );
  const durability = String(bundle2?.unitDurability || "").toUpperCase();
  const expiryOk = typeof bundle2?.unitExpiryIso === "string" && /^\d{4}-\d{2}-\d{2}/.test(bundle2.unitExpiryIso);
  const durabilityOk = isCarbonFarming || isProductStorage ? durability === "TEMPORARY" && expiryOk : durability === "PERMANENT";
  pushRule(
    "CRCF-07",
    durabilityOk,
    "ERROR",
    durabilityOk ? `Unit durability honestly tagged "${durability}"${isCarbonFarming ? ` (expiry ${bundle2?.unitExpiryIso})` : ""}.` : `Unit durability violation: ${cat} MUST be tagged "${isCarbonFarming || isProductStorage ? "TEMPORARY" : "PERMANENT"}" with valid expiry.`
  );
  const etsSafe = !(Boolean(bundle2?.claimedEuEtsComplianceOffset) && (isCarbonFarming || isProductStorage || cat === "permanent_biochar"));
  pushRule(
    "CRCF-08",
    etsSafe,
    "ERROR",
    etsSafe ? "EU ETS separation enforced (temporary carbon-farming / biochar / product units excluded from compliance offsets)." : "VETO: Temporary carbon-farming, product, or biochar units CANNOT claim EU ETS compliance offset eligibility."
  );
  const uncPct = Number(bundle2?.quantification?.uncertaintyDiscountPct ?? 0);
  const modelUncPct = Number(bundle2?.quantification?.modelUncertaintyPct ?? 0);
  const minUnc = isCarbonFarming ? CRCF_STATUTORY_CONSTANTS.minConservativeUncertaintyDiscountPct : 0;
  const uncOk = uncPct >= minUnc && uncPct >= modelUncPct && uncPct <= 50;
  pushRule(
    "CRCF-09",
    uncOk,
    "ERROR",
    uncOk ? `Conservative uncertainty discount ${uncPct}% satisfies >= ${Math.max(minUnc, modelUncPct)}% ((EU) 2026/2617 Annex Sec. 2.5).` : `Insufficient uncertainty discount ${uncPct}% (must be >= ${Math.max(minUnc, modelUncPct)}% and <= 50%).`
  );
  const liab = bundle2?.liability || {};
  const validMech = liab.mechanism === "BUFFER_POOL" || liab.mechanism === "REVERSAL_INSURANCE";
  const highRisk = Boolean(liab.highReversalRiskZone) || cat === "carbon_farming_peatland_rewetting";
  const minBuf = isPermanent ? 5 : highRisk ? CRCF_STATUTORY_CONSTANTS.minHighRiskReversalBufferPct : CRCF_STATUTORY_CONSTANTS.minStandardReversalBufferPct;
  const bufPct = Number(liab.reversalBufferContributionPct ?? 0);
  const segOk = liab.mechanism !== "BUFFER_POOL" || Boolean(liab.bufferPoolSegregatedByDateRegionActivity);
  const liabOk = validMech && bufPct >= minBuf && segOk && Boolean(liab.reversalCancellationProtocolActive);
  pushRule(
    "CRCF-10",
    liabOk,
    "ERROR",
    liabOk ? `Reversal liability ${liab.mechanism} (${bufPct}% >= ${minBuf}%) segregated & cancellation protocol active.` : `Reversal liability violation: need >= ${minBuf}% buffer/insurance, segregated pool & active cancellation protocol.`
  );
  const claimedNet = Number(bundle2?.quantification?.claimedIssuableUnitsTco2e ?? -1);
  const reconcileOk = claimedNet >= 0 && claimedNet <= acct.computedIssuableNetUnitsTco2e + 0.01;
  pushRule(
    "CRCF-11",
    reconcileOk,
    "ERROR",
    reconcileOk ? `Claimed issuable units (${claimedNet} tCO2e) <= deterministic net (${acct.computedIssuableNetUnitsTco2e} tCO2e).` : `Credit inflation veto: claimed ${claimedNet} tCO2e exceeds net computed ${acct.computedIssuableNetUnitsTco2e} tCO2e after uncertainty & buffer.`
  );
  const reg = bundle2?.registryTracking || {};
  const geoOk = typeof reg.parcelGeolocationSha256 === "string" && /^[0-9a-f]{64}$/i.test(reg.parcelGeolocationSha256);
  const trackOk = geoOk && Boolean(reg.doubleCountingCheckPassed) && Boolean(reg.monitoringPeriodNonOverlapping);
  pushRule(
    "CRCF-12",
    trackOk,
    "ERROR",
    trackOk ? "Parcel geolocation SHA-256, non-overlapping monitoring & double-counting prevention verified." : "Missing parcel geolocation hash or failed double-counting / non-overlapping monitoring check."
  );
  const fp = bundle2?.fluxPhysics || {};
  const mineralOk = cat !== "carbon_farming_mineral_soil" || Number(fp.mineralSoilAnnualRateTco2ePerHaYr ?? 99) <= CRCF_STATUTORY_CONSTANTS.maxMineralSocRateTco2ePerHaYr && Number(fp.soilCoreSamplingDepthCm ?? 0) >= CRCF_STATUTORY_CONSTANTS.minSoilCoreDepthCm;
  pushRule(
    "CRCF-13",
    mineralOk,
    "ERROR",
    mineralOk ? "Mineral-soil SOC rate & >= 30 cm core depth physically plausible." : `Mineral-soil SOC implausible (> 8.0 tCO2e/ha/yr) or sampling depth < 30 cm.`
  );
  const peatWt = fp.peatlandWaterTableCm;
  const peatOk = cat !== "carbon_farming_peatland_rewetting" || typeof peatWt === "number" && peatWt >= -20 && peatWt <= 5 && Boolean(fp.peatlandMultiGhgCh4Subtracted);
  pushRule(
    "CRCF-14",
    peatOk,
    "ERROR",
    peatOk ? "Peatland rewetting water-table (-20..+5 cm) & CH4/N2O/CO2 GWP100 balance verified." : "Peatland rewetting requires water table in [-20, +5] cm and explicit CH4 methane trade-off subtraction."
  );
  const biocharOk = cat !== "permanent_biochar" || typeof fp.biocharHCorgRatio === "number" && fp.biocharHCorgRatio > 0 && fp.biocharHCorgRatio <= CRCF_STATUTORY_CONSTANTS.maxBiocharHCorgRatio && Number(fp.biocharPyrolysisTempC ?? 0) >= CRCF_STATUTORY_CONSTANTS.minBiocharPyrolysisC;
  pushRule(
    "CRCF-15",
    biocharOk,
    "ERROR",
    biocharOk ? "Biochar H/Corg <= 0.40 & pyrolysis >= 450 C permanence threshold verified ((EU) 2026/285)." : "Biochar permanence veto: requires molar H/Corg <= 0.40 and pyrolysis temperature >= 450 C."
  );
  const erwRate = fp.erwStoichiometricTco2PerTonne;
  const erwOk = erwRate === null || erwRate === void 0 || typeof erwRate === "number" && erwRate >= 0 && erwRate <= CRCF_STATUTORY_CONSTANTS.maxErwStoichiometricTco2PerTonneBasalt && Boolean(fp.erwHeavyMetalLeachateCompliant);
  pushRule(
    "CRCF-16",
    erwOk,
    "ERROR",
    erwOk ? "ERW basalt stoichiometry (<= 0.30 tCO2/t) & Ni/Cr heavy-metal leachate limits satisfied." : "ERW veto: stoichiometric claim > 0.30 tCO2/t basalt or heavy-metal leachate violation."
  );
  const integ = bundle2?.integrity || {};
  const expectedDual = dualHashCommit(stripIntegrityForTranscript(bundle2));
  const dualOk = timingSafeEqualHex(expectedDual.combinedHex, integ.dualDigestHex || "");
  pushRule(
    "CRCF-17",
    dualOk,
    "ERROR",
    dualOk ? "Canonical SHA-512||SHA3-512 dual-family transcript digest verified (constant-time)." : "TAMPER DETECTED: SHA-512||SHA3-512 canonical transcript digest mismatch."
  );
  const recomputedMerkle = computeTelemetryMerkleRootHex(bundle2?.telemetryLeaves || []);
  const merkleOk = Boolean(recomputedMerkle) && timingSafeEqualHex(recomputedMerkle, integ.telemetryMerkleRootHex || "");
  pushRule(
    "CRCF-18",
    merkleOk,
    "ERROR",
    merkleOk ? `SHA3-256 telemetry Merkle root verified over ${(bundle2?.telemetryLeaves || []).length} MRV leaves.` : "TAMPER DETECTED: Telemetry SHA3-256 Merkle root mismatch or missing MRV leaves."
  );
  const pqc = integ.pqcCommitment || {};
  const pqcOk = typeof pqc.publicKeyFingerprintSha512 === "string" && /^[0-9a-f]{128}$/i.test(pqc.publicKeyFingerprintSha512) && Number(pqc.declaredMlDsa87SigBytes) === CRCF_STATUTORY_CONSTANTS.mlDsa87SigBytes && Number(pqc.declaredSlhDsa256sSigBytes) === CRCF_STATUTORY_CONSTANTS.slhDsa256sSigBytes && typeof pqc.nonCmvpHonestyNotice === "string" && pqc.nonCmvpHonestyNotice.length >= 20;
  pushRule(
    "CRCF-19",
    pqcOk,
    "ERROR",
    pqcOk ? "PQC archival commitment metadata (ML-DSA-87 4,627 B / SLH-DSA-256s 29,792 B + non-CMVP notice) verified." : "Invalid PQC archival commitment fingerprint, signature byte dimensions, or missing non-CMVP honesty notice."
  );
  const retYears = Number(reg.archiveRetentionYears ?? 0);
  const tsOk = Number.isFinite(Date.parse(String(reg.issuedAtIso || "")));
  pushRule(
    "CRCF-20",
    retYears >= CRCF_STATUTORY_CONSTANTS.minArchiveRetentionYears && tsOk,
    "ERROR",
    retYears >= 10 && tsOk ? `Immutable monitoring archive retention ${retYears} yr (>= 10 yr) & valid ISO timestamp.` : `Archive retention (${retYears} yr < 10 yr) or invalid issuedAtIso timestamp.`
  );
  const failedCount = results.filter((r) => !r.passed).length;
  const passedCount = results.length - failedCount;
  return {
    ok: failedCount === 0,
    verdict: failedCount === 0 ? "EU_CRCF_QUALITY_VERIFIED" : "EU_CRCF_AUDIT_FAILED",
    packageName: PACKAGE_NAME,
    packageVersion: PACKAGE_VERSION,
    profile: profile2,
    passedCount,
    failedCount,
    totalRules: results.length,
    unitAccounting: acct,
    nonRecognizedSchemeNotice: CRCF_STATUTORY_CONSTANTS.nonRecognizedSchemeNotice,
    rules: results
  };
}

// packages/syzygy-eu-crcf-carbon-verify/src/sarif.mjs
function generateSarifReport(verificationResult, artifactUri = "crcf-bundle.json") {
  const results = (verificationResult?.rules || []).filter((r) => !r.passed).map((r) => ({
    ruleId: r.ruleId,
    level: r.severity === "WARN" ? "warning" : "error",
    message: { text: r.message },
    locations: [{ physicalLocation: { artifactLocation: { uri: artifactUri } } }]
  }));
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: PACKAGE_NAME,
            version: PACKAGE_VERSION,
            organization: "Syzygy Holdings B.V.",
            informationUri: "https://github.com/arrowv14342492abdoul-ship-it/syzygy-eu-crcf-carbon-verify",
            rules: CRCF_RULE_CATALOG.map((r) => ({
              id: r.id,
              shortDescription: { text: r.title }
            }))
          }
        },
        invocations: [{ executionSuccessful: Boolean(verificationResult?.ok) }],
        results
      }
    ]
  };
}

// packages/syzygy-eu-crcf-carbon-verify/src/cbom.mjs
import crypto2 from "node:crypto";
function generateCycloneDxCbom(bundle2) {
  const projectId = String(bundle2?.projectId || "eu-crcf-project");
  return {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    serialNumber: `urn:uuid:${crypto2.randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: (/* @__PURE__ */ new Date()).toISOString(),
      tools: {
        components: [
          {
            type: "application",
            name: PACKAGE_NAME,
            version: PACKAGE_VERSION,
            publisher: "Syzygy Holdings B.V."
          }
        ]
      },
      component: {
        type: "application",
        "bom-ref": `crcf/${projectId}`,
        name: projectId,
        properties: [
          { name: "syzygy:regulation", value: "EU-2024-3012+EU-2026-2617" },
          { name: "syzygy:unit-durability", value: String(bundle2?.unitDurability || "TEMPORARY") },
          { name: "syzygy:runtime-dependencies", value: "0" }
        ]
      }
    },
    components: [
      {
        type: "cryptographic-asset",
        "bom-ref": "crypto/sha512-sha3-512",
        name: "SHA-512||SHA3-512",
        version: "FIPS-180-4+FIPS-202",
        cryptoProperties: {
          assetType: "algorithm",
          algorithmProperties: { primitive: "hash", parameterSetIdentifier: "512" }
        }
      },
      {
        type: "cryptographic-asset",
        "bom-ref": "crypto/sha3-256-merkle",
        name: "SHA3-256",
        version: "FIPS-202",
        cryptoProperties: {
          assetType: "algorithm",
          algorithmProperties: { primitive: "hash", parameterSetIdentifier: "256" }
        }
      }
    ],
    dependencies: [
      {
        ref: `crcf/${projectId}`,
        dependsOn: ["crypto/sha512-sha3-512", "crypto/sha3-256-merkle"]
      }
    ]
  };
}

// packages/syzygy-eu-crcf-carbon-verify/src/actionEntry.mjs
var bundleInput = (process.env.INPUT_BUNDLE || "").trim();
var profile = (process.env.INPUT_PROFILE || "all").trim();
var sarifOut = (process.env.INPUT_SARIF_OUT || process.env["INPUT_SARIF-OUT"] || "").trim();
var cbomOut = (process.env.INPUT_CBOM_OUT || process.env["INPUT_CBOM-OUT"] || "").trim();
var bundle = bundleInput ? JSON.parse(fs.readFileSync(path.resolve(bundleInput), "utf8")) : buildGoldenCrcfBundle();
var result = verifyCrcfBundle(bundle, { profile });
if (sarifOut) {
  fs.writeFileSync(path.resolve(sarifOut), JSON.stringify(generateSarifReport(result, bundleInput || "golden-crcf.json"), null, 2), "utf8");
}
if (cbomOut) {
  fs.writeFileSync(path.resolve(cbomOut), JSON.stringify(generateCycloneDxCbom(bundle), null, 2), "utf8");
}
var summary = {
  ok: result.ok,
  verdict: result.verdict,
  passed: `${result.passedCount}/${result.totalRules}`,
  issuableNetUnitsTco2e: result.unitAccounting.computedIssuableNetUnitsTco2e
};
if (process.env.GITHUB_OUTPUT) {
  fs.appendFileSync(process.env.GITHUB_OUTPUT, `verdict=${result.verdict}
passed=${result.passedCount}/${result.totalRules}
`, "utf8");
}
console.log(JSON.stringify(summary));
process.exit(result.ok ? 0 : 1);
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/eu-crcf-carbon-verify v1.0.0 — 20 Fail-Closed EU CRCF QU.A.L.ITY Rules (`CRCF-01..20`)
 * Zero runtime dependencies (`node:crypto` built-ins ONLY).
 *
 * Statutory Baselines:
 *  - Regulation (EU) 2024/3012 (EU CRCF, entered into force 26 Dec 2024)
 *  - Commission Implementing Regulation (EU) 2025/2358 (20 Nov 2025 — certification schemes, ISO 17065 bodies & audits)
 *  - Commission Delegated Regulation (EU) 2026/285 (3 Feb 2026 — permanent carbon removal methodologies)
 *  - Commission Delegated Regulation (EU) 2026/2617 (adopted 9 Jul 2026, OJ 27 Nov 2026, applicable 17 Dec 2026 — carbon farming methodologies)
 *
 * Honesty Lock:
 *  - Carbon farming units (`carbon_farming_sequestration` & `soil_emission_reduction`) are TEMPORARY by design.
 *  - SYZYGY provides technical QU.A.L.ITY audit & cryptographic provenance tooling and is NOT an EU Commission-recognized certification scheme.
 */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * OASIS SARIF 2.1.0 emitter for @syzygy-pqc/eu-crcf-carbon-verify (zero external deps).
 */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * OWASP CycloneDX 1.6 CBOM emitter for @syzygy-pqc/eu-crcf-carbon-verify (zero external deps).
 */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/eu-crcf-carbon-verify v1.0.0 — Public ESM API Barrel (Zero Runtime Dependencies)
 */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * GitHub Actions Node 24 entry point for @syzygy-pqc/eu-crcf-carbon-verify (zero external deps).
 */
