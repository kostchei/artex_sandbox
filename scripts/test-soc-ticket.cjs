const assert = require('node:assert/strict');
const {title, controlTitle} = require('../js/soc-ticket.js');
const event = {outcome:'succeeded', actionKind:'valid_credential', grantedCapability:'data_read', isProtectedRead:true,
  credentialUsed:{kind:'db_credential', permissions:['read']}};
assert.equal(title(event), 'Database account accessed sensitive data');
assert.equal(title({...event, credentialUsed:{kind:'service_account'}}), 'Service account accessed sensitive data');
assert.equal(title({...event, credentialUsed:{kind:'domain_admin'}}), 'Privileged account accessed sensitive data');
assert.equal(title({...event, credentialUsed:{kind:'department_user', permissions:['read']}}), 'Account accessed sensitive data');
assert.equal(title({...event, isProtectedRead:false, grantedCapability:'app_exec', credentialUsed:{kind:'local_admin'}}), 'Privileged account used for remote execution');
assert.equal(title({...event, outcome:'blocked'}), 'Database account access to sensitive data blocked');
assert.equal(title({...event, outcome:'suppressed'}), 'Database account access to sensitive data stopped by containment');
assert.equal(title({...event, actionKind:'cve', finding:{cveId:'CVE-example'}}), 'Service exploited to gain access');
assert.equal(title({...event, actionKind:'data_exfiltration', outcome:'blocked'}), 'Outbound data transfer blocked');
assert.equal(title({...event, actionKind:'data_exfiltration'}), 'Outbound data transfer completed');
assert.equal(title({...event, actionKind:'data_exfiltration', outcome:'suppressed'}), 'Outbound data transfer stopped by containment');
assert.equal(title({...event, actionKind:'data_exfiltration', outcome:'ineligible'}), 'Outbound data transfer could not be established');
assert.equal(title({...event, actionKind:'data_exfiltration', outcome:'conditional'}), 'Outbound data transfer outcome unresolved');
assert.equal(title({...event, actionKind:'data_exfiltration', outcome:'budget_exhausted'}), 'Outbound data transfer evaluation incomplete');
assert.equal(title({...event, isProtectedRead:false}), 'Database account read data');
assert.equal(controlTitle({control:'signal', source:'data-transfer'}), 'Outbound data transfer detected');
assert.equal(controlTitle({control:'signal', source:'canary'}), 'Canary interaction detected');
assert.equal(controlTitle({control:'decision', source:'data-transfer'}), 'SOAR containment approved');
assert.equal(controlTitle({kind:'response_proposal', control:'decision'}), 'SOAR response proposed');
assert.equal(controlTitle({control:'conditional'}), 'Intervention ordering unresolved');
assert.equal(controlTitle({control:'unresolved'}), 'SOAR confirmation pending');
assert.equal(controlTitle({control:'enforced', source:'data-transfer'}), 'SOAR containment effective');
assert.equal(controlTitle({control:'failed', source:'data-transfer'}), 'SOAR enforcement failed');
assert.equal(controlTitle({control:'denied', source:'data-transfer'}), 'SOAR lacks response authority');
assert.equal(title({...event, actionKind:'phishing_attachment'}), 'Email attachment executed on endpoint');
assert.equal(title({...event, actionKind:'diagnostic_access'}), 'Credentials exposed through diagnostic logs');
assert.equal(title({...event, actionKind:'password_spray'}), 'Successful sign-in after password spraying');
assert.equal(title({outcome:'alert_only', grantedCapability:'decoy_alert'}), 'Canary resource accessed');
assert.equal(title({outcome:'succeeded', finding:{kind:'anonymous_access'}}), 'Unauthenticated service access observed');
for (const credentialUsed of [null, {kind:'db_credential'}, {kind:'service_account'}, {kind:'domain_admin'}]) {
  assert(!/first|hours|unusual|new device/i.test(title({...event, credentialUsed})), 'Do not invent account baselines or wall-clock context');
}
console.log('PASS: defender ticket titles identify account roles, activity and outcomes without inventing behavioral context.');
