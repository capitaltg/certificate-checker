import { Component, Input, OnInit, Output, ChangeDetectionStrategy } from '@angular/core';

import { chainRole } from '../certificate/chain-role';

@Component({
    selector: 'app-certificate-chain',
    templateUrl: './certificate-chain.component.html',
    changeDetection: ChangeDetectionStrategy.Eager,
    standalone: false
})
export class CertificateChainComponent implements OnInit {

  @Input() chain: any;

  constructor() { }

  ngOnInit() { }

  getWarnings(certificates: any[]) {
    return certificates.map(certificate => certificate.warnings).reduce( (list, value) => list.concat(value), [] );
  }

  /** e.g. "the server's certificate (end entity) and 2 intermediate certificates", using the badges' roles. */
  describeContents(certificates: any[]): string {
    const roles = certificates.map((certificate, i) => chainRole(certificate, i));
    const count = (role: string, noun: string) => {
      const n = roles.filter(r => r === role).length;
      return n === 0 ? [] : [`${n} ${noun} certificate${n === 1 ? '' : 's'}`];
    };
    const others = [...count('Intermediate CA', 'intermediate'), ...count('Root CA', 'root')];
    const parts = ["the server's certificate (end entity)", ...others];
    return parts.length === 1 ? parts[0] : `${parts.slice(0, -1).join(', ')} and ${parts[parts.length - 1]}`;
  }

}
