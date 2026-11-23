const assert=require('node:assert/strict');
const d=require('../js/run-discovery');
const e=require('../js/wire-engine');
const asset=(id,isExternalEntry=false)=>({id,isExternalEntry});
const edge=(id,sourceId,targetId)=>({id,sourceId,targetId});
const estate={assets:[asset('entry',true),asset('public-unused',true),asset('app'),asset('failed'),asset('canceled'),asset('in-flight'),asset('unreachable'),asset('policy-only'),asset('unused')],
  relationships:[edge('entry-app','entry','app'),edge('app-failed','app','failed'),edge('app-canceled','app','canceled'),edge('app-flight','app','in-flight'),edge('unused-edge','app','unused')]};
const run={events:[
  {targetId:'entry',outcome:'succeeded',startSec:0,timeSec:0},
  {sourceId:'entry',targetId:'app',relationshipId:'entry-app',outcome:'blocked',startSec:10,timeSec:20},
  {sourceId:'app',targetId:'failed',relationshipId:'app-failed',outcome:'ineligible',startSec:20,timeSec:30,reason:'No modeled access established'},
  {sourceId:'app',targetId:'canceled',relationshipId:'app-canceled',outcome:'suppressed',suppressionPhase:'queued',startSec:30,timeSec:30},
  {sourceId:'app',targetId:'in-flight',relationshipId:'app-flight',outcome:'suppressed',suppressionPhase:'in_flight',startSec:25,timeSec:28},
  {sourceId:'app',targetId:'unreachable',outcome:'ineligible',startSec:20,timeSec:30,reason:'Required source capability is not established.'},
  {targetId:'policy-only',outcome:'ineligible',policySkipped:true,startSec:0,timeSec:100},
  {targetId:'public-unused',outcome:'ineligible',startSec:0,timeSec:0},
],controls:[{targetId:'unused',scope:'entry',control:'enforced',timeSec:35}]};
const snapshot=JSON.stringify({estate,run});
const plan=d.create(estate,run);
assert.deepEqual(plan.assetIds,['entry','public-unused','app','failed','in-flight']);
assert.deepEqual(plan.relationshipIds,['entry-app','app-failed','app-flight']);
assert.deepEqual(d.at(plan,0,false).assetIds,['entry','public-unused']);
assert.deepEqual(d.at(plan,9).assetIds,['entry','public-unused']);
assert.deepEqual(d.at(plan,10).assetIds,['entry','public-unused','app'],'Target appears at probe start, before its outcome');
assert.deepEqual(d.at(plan,20).assetIds,['entry','public-unused','app','failed']);
assert.deepEqual(d.at(plan,25).assetIds,['entry','public-unused','app','failed','in-flight']);
assert(!d.observed({...run.events[2],outcome:'revisit'}));
assert.equal(JSON.stringify({estate,run}),snapshot);
const empty=d.create(estate,{events:[],controls:run.controls});
assert.deepEqual(empty.assetIds,['entry','public-unused'],'Public surfaces remain known; a control cannot disclose untouched internals');
const foothold={targetId:'entry',outcome:'succeeded',grantedCapability:'app_exec'};
const denied={sourceId:'entry',targetId:'app',outcome:'ineligible',startSec:1,timeSec:2,reason:'Credential lacks execute permission.'};
assert.equal(d.lateralStatus(estate,{events:[]}),null,'No foothold must not be described as failed lateral movement');
assert.match(d.lateralStatus(estate,{events:[foothold]}).detail,/No usable outgoing route/);
const failed=d.lateralStatus(estate,{events:[foothold,denied]});
assert.match(failed.summary,/Lateral movement failed/);assert.match(failed.detail,/lacks execute permission/);
assert.match(d.lateralStatus(estate,{events:[foothold,{...denied,policySkipped:true}]}).detail,/No supported lateral method/);
const moved={...denied,outcome:'succeeded',grantedCapability:'app_exec'};
assert.equal(d.lateralStatus(estate,{events:[foothold,denied,moved]}),null,'Recovered credentials can resolve an earlier failure');
assert.match(d.lateralStatus(estate,{events:[foothold,moved,{...denied,targetId:'failed'}]}).summary,/Further lateral movement failed/);
assert.match(d.lateralStatus(estate,{events:[foothold],summary:{truncated:true}}).summary,/exploration incomplete/);
assert.match(d.lateralStatus(estate,{events:[foothold],summary:{containedSessions:1}}).detail,/contained/);
assert.match(d.lateralStatus(estate,{events:[foothold,{...denied,sourceId:'entry',targetId:'entry',actionKind:'encryption',outcome:'succeeded'}]}).summary,/No lateral movement established/);
assert.match(d.lateralStatus(estate,{events:[foothold,{...foothold,targetId:'public-unused',technique:'T1133'},denied,
  {...foothold,actionKind:'encryption',technique:'T1486'}]}).summary,/Lateral movement failed/,
  'Separate external RDP entry and successful local encryption do not establish lateral movement');
for(let seed=1;seed<=15;seed++) {
  const scenario=e.generateEstate({seed,seedExercise:true});
  const before=JSON.stringify(scenario);
  const sharedInitial=scenario.assets.filter(a=>a.isExternalEntry).map(a=>a.id);
  for(const actor of ['lockbit','conti','blackcat','hive','revil','artex'])for(const mode of ['baseline','patch','soc','combined']) {
    const result=e.simulateWireRun(scenario,mode,actor),original=JSON.stringify(result);
    const p=d.create(scenario,result);
    assert.deepEqual(p.initialAssetIds,sharedInitial,'Every gang and defense starts from the same estate-owned visibility');
    const final=d.at(p,Infinity);
    assert.equal(new Set(final.assetIds).size,p.assetIds.length);
    assert(p.initialAssetIds.every(id=>scenario.assets.some(a=>a.id===id&&a.isExternalEntry)));
    for(const event of result.events.filter(d.observed)) {
      assert(final.known.has(event.targetId));
      if(event.relationshipId)assert(final.relationshipIds.includes(event.relationshipId));
    }
    const points=[...new Set([0,...Object.values(p.assetTimes)])].sort((a,b)=>a-b);
    let known=new Set();
    for(const time of points) {
      const next=d.at(p,time).known;
      assert([...known].every(id=>next.has(id)),'Knowledge grows monotonically within a run');known=next;
    }
    assert.equal(JSON.stringify(result),original,'Display planning cannot change events, time, budgets or outcomes');
  }
  assert.equal(JSON.stringify(scenario),before);
}
// Shared controller workspace links derive strictly from observed source/exfil events.
const ctrlEstate={assets:[asset('edge-a',true),asset('edge-dead',true),asset('app-a'),asset('db-a')]};
const ctrlRun={events:[
  {targetId:'edge-dead',outcome:'succeeded',startSec:0,timeSec:5,grantedCapability:'account_session'},
  {targetId:'edge-a',outcome:'succeeded',startSec:0,timeSec:10,acquiredCredentials:[{id:'c1',label:'Log token'}]},
  {sourceId:'edge-a',targetId:'app-a',outcome:'succeeded',startSec:10,timeSec:20,credentialUsed:{id:'c1',label:'Log token',sourceAssetId:'edge-a'}},
  {sourceId:'app-a',targetId:'db-a',outcome:'succeeded',startSec:20,timeSec:30,isProtectedRead:true,
    credentialUsed:{id:'c1',label:'Log token',sourceAssetId:'edge-a'}},
  {sourceId:'db-a',targetId:'db-a',outcome:'succeeded',startSec:30,timeSec:40,actionKind:'data_exfiltration',
    dataTransfer:{datasetId:'ds1',dataset:'Customer DB',records:120,bytes:4096,destination:'Attacker-controlled workspace'}}
]};
assert.deepEqual(d.controllerLinks(ctrlEstate,ctrlRun,40,false),[],'No controller links before run starts');
assert.deepEqual(d.controllerLinks(ctrlEstate,ctrlRun,5,true),[],'Dead-end edge hit without data/creds creates no controller link');
const at10=d.controllerLinks(ctrlEstate,ctrlRun,10,true);
assert.deepEqual(at10.map(l=>[l.assetId,l.direction,l.kind]),[['edge-a','to_controller','credential_source']]);
const at30=d.controllerLinks(ctrlEstate,ctrlRun,30,true);
assert.deepEqual(at30.map(l=>[l.assetId,l.direction,l.kind]),[
  ['edge-a','to_controller','credential_source'],
  ['db-a','from_controller','shared_credential'],
  ['db-a','to_controller','data_read']
],'Cross-branch credential use links from controller while sensitive read links back');
const at40=d.controllerLinks(ctrlEstate,ctrlRun,40,true);
assert.deepEqual(at40.map(l=>[l.assetId,l.direction,l.kind]),[
  ['edge-a','to_controller','credential_source'],
  ['db-a','from_controller','shared_credential'],
  ['db-a','to_controller','exfil']
],'Completed export upgrades the data store return link to exfil without duplicating it');
console.log('PASS discovery: external start, timed growth, failed probes, queued/in-flight containment, no policy/unused leaks, controller links, immutable model and 360 run views');
