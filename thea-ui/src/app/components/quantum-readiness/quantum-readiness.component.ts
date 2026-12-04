import { Component, Input, ChangeDetectionStrategy } from '@angular/core';

/** Shape of the API's postQuantum object (null for chains checked before it existed). */
export interface PostQuantumResult {
  status: 'READY' | 'PARTIAL' | 'NOT_READY' | 'UNKNOWN';
  tls13Supported: boolean | null;
  supportedGroups: string[] | null;
  preferredGroup: string | null;
}

export interface ChainNotice {
  code: string;
  message: string;
  link: string | null;
}

interface Badge { label: string; css: string; }

// Black text: Flatly's white badge text is below WCAG AA contrast on these backgrounds.
const PQ_BADGES: Record<PostQuantumResult['status'], Badge> = {
  READY: { label: 'Ready', css: 'bg-success text-black' },
  PARTIAL: { label: 'Partial', css: 'bg-warning text-black' },
  NOT_READY: { label: 'Not ready', css: 'bg-danger text-black' },
  UNKNOWN: { label: 'Unknown', css: 'bg-secondary text-black' },
};

export const P256_NOTICE = 'CHROME_P256_CA_DISTRUST';
/** The hybrid group Chrome, Firefox and Safari offer. */
export const BROWSER_GROUP = 'X25519MLKEM768';
const LIMITED: Badge = { label: 'Limited', css: 'bg-warning text-black' };

/**
 * One compact card for the chain's quantum-related checks: post-quantum key exchange, and
 * Chrome's planned distrust of ECDSA P-256 CA keys. Details fold away until asked for.
 */
@Component({
    selector: 'app-quantum-readiness',
    templateUrl: './quantum-readiness.component.html',
    changeDetection: ChangeDetectionStrategy.Eager,
    standalone: false
})
export class QuantumReadinessComponent {

  /** Keep in step with PostQuantumProbe.PQ_GROUPS in thea-api. */
  static readonly TESTED_GROUPS = ['X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024'];
  static readonly PQ_LEARN_MORE_URL = 'https://developers.cloudflare.com/ssl/post-quantum-cryptography/';
  static readonly CA_BADGES: Record<'affected' | 'clear', Badge> = {
    affected: { label: 'Action needed', css: 'bg-warning text-black' },
    clear: { label: 'Not affected', css: 'bg-success text-black' },
  };

  @Input() chain: any;

  readonly testedGroups = QuantumReadinessComponent.TESTED_GROUPS.join(', ');
  readonly pqLearnMoreUrl = QuantumReadinessComponent.PQ_LEARN_MORE_URL;

  get postQuantum(): PostQuantumResult | null {
    return this.chain?.postQuantum ?? null;
  }

  get caNotice(): ChainNotice | null {
    return (this.chain?.notices as ChainNotice[] | undefined)?.find(notice => notice?.code === P256_NOTICE) ?? null;
  }

  /**
   * Only say the CA keys are fine when the API checked them, i.e. followed the chain to a trusted
   * root. A chain can fail for other reasons (e.g. sending its root) and still have been checked.
   */
  get caKeysClear(): boolean {
    return !this.caNotice && this.chain?.caKeysChecked === true;
  }

  get caBadge(): Badge {
    return QuantumReadinessComponent.CA_BADGES[this.caNotice ? 'affected' : 'clear'];
  }

  /**
   * Ready, but only with groups browsers don't offer (e.g. SecP384r1MLKEM1024), so browsers still
   * get classic key exchange.
   */
  get browserGroupMissing(): boolean {
    const pq = this.postQuantum;
    // Without the list of supported groups we can't tell, so don't claim it.
    return pq?.status === 'READY' && Array.isArray(pq.supportedGroups) && pq.supportedGroups.length > 0
      && pq.preferredGroup !== BROWSER_GROUP && !pq.supportedGroups.includes(BROWSER_GROUP);
  }

  get pqBadge(): Badge {
    if (this.browserGroupMissing) {
      return LIMITED;
    }
    return (this.postQuantum && PQ_BADGES[this.postQuantum.status]) || PQ_BADGES.UNKNOWN;
  }

  /** The supported groups as text, or '' when there are none. */
  get groups(): string {
    return this.postQuantum?.supportedGroups?.join(', ') ?? '';
  }

  get groupsLabel(): string {
    if (this.groups) {
      return this.groups;
    }
    return this.postQuantum?.status === 'UNKNOWN' ? 'Unknown' : 'None found';
  }

  get preferredLabel(): string {
    if (this.postQuantum?.preferredGroup) {
      return this.postQuantum.preferredGroup;
    }
    return this.postQuantum?.tls13Supported === false ? 'Not applicable' : 'Unknown';
  }

  get tls13Label(): string {
    const supported = this.postQuantum?.tls13Supported;
    return supported === true ? 'Yes' : supported === false ? 'No' : 'Unknown';
  }
}
