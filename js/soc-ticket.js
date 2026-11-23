// Defender-facing descriptions of illustrative events, grounded in modeled evidence.
(function(root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.SocTicket = api;
})(typeof globalThis === 'object' ? globalThis : this, () => {
  function accountName(credential) {
    if (!credential) return 'Account';
    const roles = [credential.kind, credential.scope];
    const permissions = credential.permissions || [];
    if (roles.some(role => ['local_admin', 'domain_admin', 'admin', 'administrator'].includes(role)) ||
        permissions.some(permission => ['admin', 'administrate', 'manage_users'].includes(permission))) return 'Privileged account';
    if (['service_account', 'deployment_service'].includes(credential.kind)) return 'Service account';
    if (credential.kind === 'api_token') return 'API token';
    if (credential.kind === 'db_credential') return 'Database account';
    return 'Account';
  }

  function title(event) {
    const finding = event.finding || {};
    const success = event.outcome === 'succeeded';
    const action = event.actionKind || finding.kind;
    const account = accountName(event.credentialUsed);
    if (action === 'data_exfiltration' && event.outcome === 'ineligible') return 'Outbound data transfer could not be established';
    let activity;
    if (action === 'data_exfiltration') activity = 'Outbound data transfer';
    else if (action === 'encryption') activity = 'Endpoint file encryption';
    else if (action === 'persistence') activity = 'Endpoint startup modification';
    else if (action === 'phishing_attachment') activity = 'Email attachment execution';
    else if (event.outcome === 'alert_only' || event.grantedCapability === 'decoy_alert') return 'Canary resource accessed';
    else if (action === 'diagnostic_access') activity = 'Credential exposure in diagnostic logs';
    else if (action === 'password_spray') activity = 'Password spraying';
    else if (finding.cveId || action === 'cve' || action === 'cve_authenticated') activity = 'Service exploit';
    else if (finding.kind === 'anonymous_access') activity = 'Unauthenticated service access';
    else if (finding.category === 'external_misconfiguration') activity = 'Access through exposed service';
    else if (event.isProtectedRead) activity = `${account} access to sensitive data`;
    else if (event.grantedCapability === 'data_read') activity = `${account} data access`;
    else if (event.credentialUsed && event.grantedCapability === 'app_exec') activity = `${account} remote execution`;
    else if (event.credentialUsed) activity = `${account} authentication`;
    else activity = 'Service access';

    if (event.outcome === 'blocked') return `WAF/Policy Block: ${activity}`;
    if (event.outcome === 'suppressed') return `SOAR Mitigation: ${activity} halted`;
    if (event.outcome === 'conditional') return `Pending Triage: ${activity} outcome unresolved`;
    if (event.outcome === 'budget_exhausted') return `Incomplete Trace: ${activity} evaluation capped`;
    if (!success) return `Failed Attempt: ${activity}`;
    if (action === 'data_exfiltration') return 'Outbound data transfer completed';
    if (action === 'encryption') return 'EDR Alert: Endpoint file encryption detected';
    if (action === 'persistence') return 'EDR Alert: Registry startup modification detected';
    if (action === 'phishing_attachment') return 'Email attachment executed on endpoint';
    if (action === 'diagnostic_access') return 'Secret Alert: Credentials exposed in diagnostic logs';
    if (action === 'password_spray') return 'IAM Alert: Sign-in following password spray';
    if (finding.cveId || action === 'cve' || action === 'cve_authenticated') {
      return finding.cveId
        ? `SIEM Alert: Suspected exploit activity (${finding.cveId})`
        : 'SIEM Alert: Suspected service exploit activity';
    }
    if (event.isProtectedRead) return `DLP Alert: ${account} read sensitive dataset`;
    if (event.grantedCapability === 'data_read') return `SIEM Alert: ${account} queried datastore`;
    if (event.credentialUsed && event.grantedCapability === 'app_exec') return `EDR Alert: Remote execution under ${account}`;
    if (event.credentialUsed) return `IAM Alert: Service session opened by ${account}`;
    return `IDS Alert: ${activity} detected`;
  }
  function controlTitle(event) {
    if (event.control === 'denied') return 'SOAR lacks response authority';
    if (event.control === 'failed') return 'SOAR enforcement failed';
    if (event.control === 'enforced') return 'SOAR containment effective';
    if (event.control === 'decision') return event.kind ? 'SOAR response proposed' : 'SOAR containment approved';
    if (event.control === 'investigation') return 'SOAR investigation completed';
    if (event.control === 'conditional') return 'Intervention ordering unresolved';
    if (event.control === 'unresolved') return 'SOAR confirmation pending';
    if (event.source === 'canary') return 'Canary interaction detected';
    if (event.source === 'endpoint') return 'Suspicious endpoint activity detected';
    if (event.source === 'data-transfer') return 'Outbound data transfer detected';
    return event.source === 'sensor' ? 'Suspicious activity detected' : 'Suspicious boundary activity detected';
  }
  return {title, controlTitle};
});
