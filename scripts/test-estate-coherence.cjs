const assert = require('node:assert/strict');
const engine = require('../js/wire-engine.js');

const FOCUSED_ARCHETYPES = ['enterprise-identity', 'public-web', 'cloud-saas', 'cicd-secrets'];
const PERIMETER_GROUPS = new Set([
  'vpn-gateway', 'ivanti-connect', 'globalprotect', 'netscaler',
  'citrix-gateway', 'f5-gateway', 'fortinet-vpn', 'cisco-asa',
  'sonicwall-sma', 'sophos-fw', 'zyxel-atp', 'checkpoint-gw', 'kemp-loadmaster'
]);
const WAF_GROUPS = new Set(['waf-mgmt', 'f5-waf', 'cloudflare-waf', 'aws-waf', 'fortiweb-waf', 'imperva-waf']);
const IDP_GROUPS = new Set(['idp-server', 'okta-idp', 'entra-id', 'keycloak-idp', 'workspace-one', 'adfs-idp']);
const SIEM_GROUPS = new Set(['soc-console', 'splunk-siem', 'elastic-siem', 'sentinel-siem', 'qradar-siem', 'wazuh-siem']);

function jaccard(a, b) {
  const inter = [...a].filter(x => b.has(x)).length;
  const union = new Set([...a, ...b]).size;
  return union === 0 ? 0 : inter / union;
}

function run() {
  let totalChecked = 0;
  let minFocusedCount = Infinity;
  let maxFocusedCount = 0;
  const archetypeGroupUnions = new Map();

  for (const archetypeId of FOCUSED_ARCHETYPES) {
    const groupSet = new Set();
    for (let seed = 1; seed <= 100; seed++) {
      const estate = engine.generateEstate({ seed, archetypeId, generationMode: 'authored_walkthrough' });
      const vEst = engine.validateEstate(estate);
      assert.equal(vEst.valid, true, `${archetypeId} seed=${seed} validateEstate failed: ${vEst.errors?.join('; ')}`);
      const vWalk = engine.validateWalkthrough(estate);
      assert.equal(vWalk.valid, true, `${archetypeId} seed=${seed} validateWalkthrough failed: ${vWalk.errors?.join('; ')}`);

      const count = estate.assets.length;
      minFocusedCount = Math.min(minFocusedCount, count);
      maxFocusedCount = Math.max(maxFocusedCount, count);
      assert(count >= 12 && count <= 24, `${archetypeId} seed=${seed} expected compact asset count in [12,24], got ${count}`);

      const perimeterVendors = new Set(estate.assets.filter(a => a.layerIdx === 0 && PERIMETER_GROUPS.has(a.groupId)).map(a => a.groupId));
      assert(perimeterVendors.size <= 2, `${archetypeId} seed=${seed} too many distinct perimeter VPN/gateway appliances (${perimeterVendors.size}): ${[...perimeterVendors].join(', ')}`);

      const wafs = estate.assets.filter(a => WAF_GROUPS.has(a.groupId));
      const idps = estate.assets.filter(a => IDP_GROUPS.has(a.groupId));
      const siems = estate.assets.filter(a => SIEM_GROUPS.has(a.groupId));
      assert(wafs.length <= 1, `${archetypeId} seed=${seed} multiple WAF vendors: ${wafs.map(w => w.groupId)}`);
      assert(idps.length <= 1, `${archetypeId} seed=${seed} multiple IdP vendors: ${idps.map(i => i.groupId)}`);
      assert(siems.length <= 1, `${archetypeId} seed=${seed} multiple SIEM vendors: ${siems.map(s => s.groupId)}`);

      for (const a of estate.assets) groupSet.add(a.groupId);
      totalChecked += 1;
    }
    archetypeGroupUnions.set(archetypeId, groupSet);
  }

  for (let seed = 1; seed <= 50; seed++) {
    const estate = engine.generateEstate({ seed, archetypeId: 'full-enterprise', generationMode: 'authored_walkthrough' });
    assert.equal(engine.validateEstate(estate).valid, true, `full-enterprise seed=${seed} validateEstate failed`);
    assert.equal(engine.validateWalkthrough(estate).valid, true, `full-enterprise seed=${seed} validateWalkthrough failed`);
    totalChecked += 1;
  }

  // Pairwise archetype distinctiveness (sampled per seed 1)
  const sampleSets = FOCUSED_ARCHETYPES.map(id => {
    const e = engine.generateEstate({ seed: 1, archetypeId: id, generationMode: 'authored_walkthrough' });
    return [id, new Set(e.assets.map(a => a.groupId))];
  });
  let maxPairJaccard = 0;
  for (let i = 0; i < sampleSets.length; i++) {
    for (let j = i + 1; j < sampleSets.length; j++) {
      const score = jaccard(sampleSets[i][1], sampleSets[j][1]);
      maxPairJaccard = Math.max(maxPairJaccard, score);
      assert(score < 0.45, `Expected low overlap between ${sampleSets[i][0]} and ${sampleSets[j][0]}, got Jaccard=${score.toFixed(3)}`);
    }
  }

  // Calibrated human_led vs agentic parameter transparency
  assert.equal(engine.POLICY_PROFILES.human_led.triageDelaySec, 900);
  assert.equal(engine.POLICY_PROFILES.human_led.maxConcurrentInvestigations, 1);
  assert.equal(engine.POLICY_PROFILES.agentic.triageDelaySec, 25);
  assert.equal(engine.POLICY_PROFILES.agentic.maxConcurrentInvestigations, 4);

  console.log(`PASS estate coherence: ${totalChecked} estates validated (focused=${minFocusedCount}-${maxFocusedCount} assets, max pair Jaccard=${maxPairJaccard.toFixed(3)})`);
}

run();
