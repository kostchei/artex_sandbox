const assert = require('node:assert/strict');
const {title, controlTitle} = require('../js/soc-ticket.js');
const event = {outcome:'succeeded', actionKind:'valid_credential', grantedCapability:'data_read', isProtectedRead:true,
  credentialUsed:{kind:'db_credential', permissions:['read']}};
assert.equal(title(event), 'DLP Alert: Database account read sensitive dataset');
assert.equal(title({...event, credentialUsed:{kind:'service_account'}}), 'DLP Alert: Service account read sensitive dataset');
assert.equal(title({...event, credentialUsed:{kind:'domain_admin'}}), 'DLP Alert: Privileged account read sensitive dataset');
assert.equal(title({...event, credentialUsed:{kind:'department_user', permissions:['read']}}), 'DLP Alert: Account read sensitive dataset');
assert.equal(title({...event, isProtectedRead:false, grantedCapability:'app_exec', credentialUsed:{kind:'local_admin'}}), 'EDR Alert: Remote execution under Privileged account');
assert.equal(title({...event, outcome:'blocked'}), 'WAF/Policy Block: Database account access to sensitive data');
assert.equal(title({...event, outcome:'suppressed'}), 'SOAR Mitigation: Database account access to sensitive data halted');
assert.equal(title({...event, actionKind:'cve', finding:{cveId:'CVE-example'}}), 'SIEM Alert: Suspected exploit activity (CVE-example)');
assert.equal(title({...event, actionKind:'data_exfiltration', outcome:'blocked'}), 'WAF/Policy Block: Outbound data transfer');
assert.equal(title({...event, actionKind:'data_exfiltration'}), 'Outbound data transfer completed');
assert.equal(title({...event, actionKind:'data_exfiltration', outcome:'suppressed'}), 'SOAR Mitigation: Outbound data transfer halted');
assert.equal(title({...event, actionKind:'data_exfiltration', outcome:'ineligible'}), 'Outbound data transfer could not be established');
assert.equal(title({...event, actionKind:'data_exfiltration', outcome:'conditional'}), 'Pending Triage: Outbound data transfer outcome unresolved');
assert.equal(title({...event, actionKind:'data_exfiltration', outcome:'budget_exhausted'}), 'Incomplete Trace: Outbound data transfer evaluation capped');
assert.equal(title({...event, isProtectedRead:false}), 'SIEM Alert: Database account queried datastore');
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
assert.equal(title({...event, actionKind:'diagnostic_access'}), 'Secret Alert: Credentials exposed in diagnostic logs');
assert.equal(title({...event, actionKind:'password_spray'}), 'IAM Alert: Sign-in following password spray');
assert.equal(title({outcome:'alert_only', grantedCapability:'decoy_alert'}), 'Canary resource accessed');
assert.equal(title({outcome:'succeeded', finding:{kind:'anonymous_access'}}), 'IDS Alert: Unauthenticated service access detected');
for (const credentialUsed of [null, {kind:'db_credential'}, {kind:'service_account'}, {kind:'domain_admin'}]) {
  assert(!/first|hours|unusual|new device/i.test(title({...event, credentialUsed})), 'Do not invent account baselines or wall-clock context');
}
console.log('PASS: defender ticket titles identify account roles, activity and outcomes without inventing behavioral context.');
