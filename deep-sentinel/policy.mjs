// Reference decision engine only; no OS enforcement.
export function decide(request, grant, now, capabilities = []) {
  const channels = ['camera','microphone','screen','location','internet','bluetooth','usb','nfc','telephony'];
  if (!request || !channels.includes(request.channel) || !Number.isFinite(now))
    return {decision:'deny', enforcement:'unverified', reason:'invalid request'};
  const enforcement = capabilities.includes(request.channel) ? 'adapter-reported' : 'unsupported';
  const valid = grant && typeof request.app === 'string' && request.app.length > 0 &&
    grant.app === request.app && grant.channel === request.channel &&
    typeof request.purpose === 'string' && request.purpose.length > 0 &&
    grant.purpose === request.purpose && grant.ownerApproved === true &&
    Number.isFinite(grant.issuedAt) && Number.isFinite(grant.expiresAt) &&
    grant.issuedAt <= now && now < grant.expiresAt &&
    grant.expiresAt - grant.issuedAt <= 300000 &&
    request.locked === false && request.foreground === true &&
    (request.channel !== 'internet' || (typeof request.destination === 'string' &&
      request.destination.length > 0 && grant.destination === request.destination));
  return {decision: valid ? 'allow' : 'deny', enforcement, reason:valid ? 'matching temporary grant' : 'no valid grant'};
}
