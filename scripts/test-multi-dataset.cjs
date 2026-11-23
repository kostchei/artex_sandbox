const assert = require('node:assert/strict');
const engine = require('../js/wire-engine');

function fixture(unknown = false) {
  const estate = engine.generateEstate({seed:2, generationMode:'authored_walkthrough', preferredIngress:'ivanti-connect'});
  for (const asset of estate.assets) asset.egress = {responseExportAllowed:true, cloudUploadAllowed:true};
  const first = estate.datasets.find(dataset => dataset.ownerAssetId === 'db-rds-1');
  estate.datasets.push({...structuredClone(first), id:'second-readable', records:unknown ? null : 333, bytes:333000},
    {...structuredClone(first), id:'read-only', records:10, bytes:1000, allowedOperations:['read']},
    {...structuredClone(first), id:'unreadable', records:777, bytes:777000, allowedOperations:['export']});
  return estate;
}

for (const actor of ['artex', 'lockbit']) {
  for (const unknown of [false, true]) {
    const estate = fixture(unknown), snapshot = JSON.stringify(estate);
    const run = engine.simulateWireRun(estate, 'baseline', actor);
    const read = run.events.find(event => event.targetId === 'db-rds-1' && event.isProtectedRead);
    assert.equal(read.dataFound.datasets.length, 3, 'All readable datasets retained; unreadable data excluded');
    assert.equal(read.dataFound.records, unknown ? null : 3700);
    assert.equal(read.dataFound.knownRecords, unknown ? 3367 : 3700);
    assert.equal(read.dataFound.unknownRecordCounts, unknown ? 1 : 0);
    assert.equal(read.dataFound.bytes, 3771568);
    const exports = run.events.filter(event => event.targetId === read.targetId && event.actionKind === 'data_exfiltration' && event.outcome === 'succeeded');
    assert.equal(exports.length, 2, 'Each read/exportable dataset exported exactly once');
    assert.deepEqual(exports.map(event => event.dataTransfer.datasetId).sort(), ['dataset-db-rds-1', 'second-readable']);
    assert(exports.every(event => event.startSec >= read.timeSec));
    assert.deepEqual(run, engine.simulateWireRun(estate, 'baseline', actor), 'Replay is deterministic');
    assert.equal(JSON.stringify(estate), snapshot, 'Inputs unchanged');
    const replay = engine.importManifest(engine.exportWirePlayback(estate, actor, run));
    assert(replay.ok, replay.errors?.join('; ') || replay.reason);
    assert.deepEqual(replay.replayed.events, run.events);

    // Both exports must respect the same actual collection-host egress policy.
    for (const asset of estate.assets) asset.egress = {responseExportAllowed:false, cloudUploadAllowed:false};
    const blocked = engine.simulateWireRun(estate, 'baseline', actor);
    assert.equal(blocked.summary.exfiltratedDatasets.length, 0);
    assert.equal(blocked.events.filter(event => event.actionKind === 'data_exfiltration' && event.outcome === 'blocked').length, 2);
  }
}
const partial = engine.summarizeDatasetVolumes([
  {datasetId:'known', records:20, bytes:null}, {datasetId:'unknown', records:null, bytes:100},
  {datasetId:'known', records:20, bytes:null}
]);
assert.equal(partial.datasets.length, 2, 'Repeated evidence for one dataset is not double counted');
assert.equal(partial.records, null);assert.equal(partial.knownRecords, 20);
assert.equal(partial.bytes, null);assert.equal(partial.knownBytes, 100);
console.log('PASS: per-dataset reads/exports, partial unknown volumes, scoped egress, deterministic replay and manifests.');
