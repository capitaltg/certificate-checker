export type ChainRole = 'End entity' | 'Intermediate CA' | 'Root CA';

/**
 * What a certificate does in a chain. The first is always the server's own certificate; after that, a
 * self-signed one is a root and anything else an intermediate. Self-signed means the same test the API
 * uses (no authority key, or the certificate's own) plus matching names.
 */
export function chainRole(certificate: any, index: number): ChainRole {
  if (index === 0) {
    return 'End entity';
  }
  const c = certificate;
  const ownKey = !c.authorityKeyIdentifier || c.authorityKeyIdentifier === c.subjectKeyIdentifier;
  return ownKey && c.subjectDn === c.issuerDn ? 'Root CA' : 'Intermediate CA';
}
