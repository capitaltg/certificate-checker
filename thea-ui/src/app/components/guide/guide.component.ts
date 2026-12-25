import { Component, ChangeDetectionStrategy } from '@angular/core';

/** A message the checker can show, what it means and how to fix it. */
export interface Finding {
  /** The message as the checker shows it; `…` stands for a host name or other detail. */
  message: string;
  meaning: string;
  fix: string;
}

export interface FindingGroup {
  id: string;
  title: string;
  intro: string;
  findings: Finding[];
}

export const FINDING_GROUPS: FindingGroup[] = [
  {
    id: 'chain-findings',
    title: 'Chain findings',
    intro: 'Shown in the warning box above a chain. They are about how the certificates fit together.',
    findings: [
      {
        message: 'Chain is not anchored by trusted certificate authority',
        meaning: 'No certificate the server sent names a root in the trust store as its issuer (by authority key '
          + 'identifier), so a client cannot build a path to something it already trusts. Most often the server sends only its own '
          + 'certificate and leaves out the intermediate. It also happens with a private or internal CA, or a '
          + 'self-signed server certificate, or certificates without key identifiers.',
        fix: 'Configure the server to send its certificate followed by the intermediates your CA provides (often a '
          + 'file called fullchain, chain or ca-bundle). If the CA is private, that is expected here: every client '
          + 'must add your root to its own trust store.',
      },
      {
        message: 'Invalid certificate chain; mismatched subject and authority key identifiers',
        meaning: 'For some certificate in the chain, the next one\'s subject key identifier does not match its '
          + 'authority key identifier, so it does not look like its issuer. (If either of those identifiers is '
          + 'missing, issuer and subject names are compared instead.) Usually the certificates are in the '
          + 'wrong order, or one is the wrong intermediate, such as an old one from before the CA changed it. A '
          + 'duplicated certificate or an extra unrelated one can also cause it.',
        fix: 'If "Chain contains duplicate certificates" is also shown, fix that first. Send the certificates in order: server certificate first, then the CA that issued it, then that CA\'s '
          + 'issuer. Use the intermediate bundle that came with this certificate, not one saved from an earlier '
          + 'one.',
      },
      {
        message: 'Chain contains duplicate certificates',
        meaning: 'The same certificate appears more than once. It usually comes from joining two files that both '
          + 'contain the intermediate, e.g. a full chain and a separate chain file.',
        fix: 'Remove the repeated certificate from the file the server reads.',
      },
      {
        message: 'Chain contains expired certificate',
        meaning: 'At least one certificate in the chain is past its end date. Clients reject a chain they need an '
          + 'expired certificate for.',
        fix: 'See which certificate is marked expired below the warning. Renew the server certificate, or get the '
          + 'current intermediate from your CA.',
      },
      {
        message: 'Intermediate CA certificate expires within 90 days',
        meaning: 'A certificate after the server\'s own expires within 90 days, or already has. If it is an '
          + 'intermediate, the chain breaks when it expires, even though the server certificate is still valid.',
        fix: 'For an intermediate, get the replacement from your CA and update the chain file before the date; '
          + 'renewing the server certificate usually brings it. If it is a root the server doesn\'t need to send, '
          + 'remove it from the chain.',
      },
      {
        message: 'Chain contains self-signed trust anchor certificate',
        meaning: 'The server also sends the root. Clients only trust a root they already have, so sending it adds '
          + 'nothing but extra bytes on every connection, and some tools handle it badly.',
        fix: 'Remove the root from the chain file and keep the server certificate and intermediates. If the '
          + 'flagged certificate is a cross-signed intermediate rather than the root itself (its issuer is a '
          + 'different CA), keep it.',
      },
    ],
  },
  {
    id: 'certificate-findings',
    title: 'Certificate findings',
    intro: 'Shown as red labels on a single certificate in the chain.',
    findings: [
      {
        message: 'Certificate is expired',
        meaning: 'The certificate\'s end date has passed.',
        fix: 'Renew it. For a CA certificate, get the current one from the CA.',
      },
      {
        message: 'Certificate does not contain any subject alternative names',
        meaning: 'The server certificate names no host in its subject alternative names (SANs). Browsers and most '
          + 'other clients only match the host name against SANs and ignore the common name, so they will '
          + 'reject it.',
        fix: 'Reissue the certificate with every host name it serves listed as a SAN.',
      },
      {
        message: 'Certificate is a self-signed trust anchor',
        meaning: 'This certificate looks like a root from the trust store: its key is a trusted one and it names '
          + 'itself as issuer or has no authority key identifier. It is the per-certificate side of "Chain contains self-signed trust anchor '
          + 'certificate".',
        fix: 'Remove it from the chain the server sends. If it is a cross-signed intermediate rather than the root '
          + 'itself (its issuer is a different CA), keep it.',
      },
      {
        message: 'Certificate is signed with weak algorithm …',
        meaning: 'The certificate is signed with SHA-1, MD5 or MD2 (e.g. SHA1withRSA or SHA1withECDSA). Collisions '
          + 'can be produced for these hashes, which makes such signatures forgeable, and browsers no longer accept '
          + 'them on server or intermediate certificates. A root\'s own signature is never checked, so on a root '
          + 'this does not matter. Older results show this as "Certificate uses weak SHA1 algorithm for signing".',
        fix: 'Reissue it with a SHA-256 or stronger signature. If it is the root, just remove it from the chain.',
      },
      {
        message: 'Certificate uses weak … key',
        meaning: 'The certificate\'s key is an RSA key under 2048 bits or an EC key under 256 bits. Keys that short '
          + 'can be broken, and CAs and browsers no longer accept them.',
        fix: 'Generate a new key of at least 2048-bit RSA or P-256 EC, and reissue the certificate with it.',
      },
      {
        message: 'Certificate expires in …',
        meaning: 'The server certificate has less than 30 days or a quarter of its lifetime left, whichever is '
          + 'shorter. Automated renewal (e.g. Let\'s Encrypt at 30 days left on a 90-day certificate) normally '
          + 'happens before that, so this usually means renewal has failed, or a manual renewal is due.',
        fix: 'Renew the certificate and install it. If renewal is automated, check why it did not run.',
      },
      {
        message: 'Certificate is not yet valid',
        meaning: 'The certificate\'s start date is in the future, so clients reject it until then. Usually a new '
          + 'certificate was installed too early, or the clock on the machine that made it was wrong.',
        fix: 'Wait until the start date, or put back the previous certificate until then.',
      },
      {
        message: 'Certificate is valid for … days, longer than the …-day limit for certificates issued on or after …',
        meaning: 'The server certificate lasts longer than the CA/Browser Forum allows for a certificate issued '
          + 'when it was: 398 days from September 2020, 200 days from March 15, 2026, 100 days from March 15, '
          + '2027 and 47 days from March 15, 2029. Browsers reject a publicly trusted certificate that breaks the '
          + 'limit. Private CAs are not bound by it, so it is only checked for chains that reach a trusted root.',
        fix: 'Reissue the certificate with a shorter validity period, and automate renewal if you have not.',
      },
    ],
  },
  {
    id: 'connection-findings',
    title: 'Connection findings',
    intro: 'Come from connecting to the server, before or during the TLS handshake. Some appear without any '
      + 'certificates, because the checker never got that far.',
    findings: [
      {
        message: '… is an unknown host',
        meaning: 'The name does not resolve in DNS from where the checker runs.',
        fix: 'Check the spelling. For an internal name, run the checker on a network that can resolve it.',
      },
      {
        message: 'Unable to connect to …',
        meaning: 'Nothing accepted a connection on the port checked (443 unless you gave one). The server may be '
          + 'down, or a firewall blocks the checker.',
        fix: 'Check that the service is listening on that port and reachable from the checker.',
      },
      {
        message: 'Failed to connect due to timeout',
        meaning: 'The server did not answer in time, often because a firewall silently drops the traffic.',
        fix: 'Check firewall and security group rules between the checker and the server.',
      },
      {
        message: 'Server does not support TLS connection',
        meaning: 'The checker got no certificates and no clearer error. Often something answered but did not '
          + 'speak TLS, e.g. plain HTTP on that port, but the check is inconclusive.',
        fix: 'Check that the port is set up for HTTPS and try again.',
      },
      {
        message: 'Server is not configured to respond to requests to …',
        meaning: 'The client names the host it wants during the handshake (SNI). The server has no certificate '
          + 'set up for that name and refused.',
        fix: 'Add the host name to the server or load balancer configuration, with a certificate that covers it.',
      },
      {
        message: 'No subject alternative DNS name matching … found',
        meaning: 'The certificate does not cover this host name. Similar messages start with "No subject '
          + 'alternative names" or "No name matching".',
        fix: 'Reissue the certificate with this host name as a SAN, or make sure the server picks the right '
          + 'certificate for it.',
      },
      {
        message: 'Certificate has been revoked, reason: …',
        meaning: 'The CA has withdrawn the server certificate, e.g. because its key leaked. Clients that check '
          + 'revocation refuse it. The checker checks only the server certificate, not the CAs above it.',
        fix: 'Get a new certificate with a new key and install it right away.',
      },
      {
        message: 'Unable to determine revocation status due to network error',
        meaning: 'The checker could not reach the CA\'s revocation service (OCSP or CRL). This says nothing '
          + 'about the certificate itself.',
        fix: 'Usually nothing; try again. If it persists from an internal network, the checker may need outbound '
          + 'access to the CA.',
      },
      {
        message: 'Other handshake errors',
        meaning: 'Any other error from the TLS handshake is shown as the TLS library reports it. "Received fatal '
          + 'alert: handshake_failure", "protocol_version" or "No appropriate protocol" mean the server and checker '
          + 'share no TLS version or cipher, typical of a server that only allows TLS 1.0 or 1.1. "Certificates do '
          + 'not conform to algorithm constraints" means a certificate uses a key or signature too weak to '
          + 'accept, such as a short RSA key or an MD5 signature.',
        fix: 'Enable TLS 1.2 and 1.3 with modern ciphers, or reissue the weak certificate. The checker connects '
          + 'as a Java client, so a server that only allows very old or unusual settings fails here.',
      },
    ],
  },
];

@Component({
  selector: 'app-guide',
  templateUrl: './guide.component.html',
  changeDetection: ChangeDetectionStrategy.OnPush,
  standalone: false,
})
export class GuideComponent {
  readonly groups = FINDING_GROUPS;
}
