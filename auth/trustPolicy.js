import { unixNow } from './identityService.js';

export function externalAuthorization(provider, mapped) {
  const policy = provider.policy;
  if (policy.mode === 'identity_only') return { asns: [], activeAsn: null, expiresAt: mapped.expiresAt };
  const asns = mapped.asns.filter(asn => !policy.deniedAsns.includes(asn) &&
    (!policy.allowedAsns || policy.allowedAsns.includes(asn)));
  if (!asns.length) return null;
  if (asns.includes(mapped.primaryAsn)) {
    asns.splice(asns.indexOf(mapped.primaryAsn), 1);
    asns.unshift(mapped.primaryAsn);
  }
  return {
    asns,
    activeAsn: asns.length === 1 ? asns[0] : null,
    expiresAt: Math.min(mapped.expiresAt, unixNow() + policy.ttl),
  };
}
