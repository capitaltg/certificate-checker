import { ComponentFixture, TestBed, waitForAsync } from '@angular/core/testing';

import { ChainNotice, PostQuantumResult, QuantumReadinessComponent } from './quantum-readiness.component';

describe('QuantumReadinessComponent', () => {
  let fixture: ComponentFixture<QuantumReadinessComponent>;

  beforeEach(waitForAsync(() => {
    TestBed.configureTestingModule({ declarations: [QuantumReadinessComponent] }).compileComponents();
  }));

  const P256: ChainNotice = {
    code: 'CHROME_P256_CA_DISTRUST',
    message: 'Chrome plans to stop trusting this chain on March 15, 2027 because Example CA uses an ECDSA P-256 key.',
    link: 'https://blog.google/security/keeping-https-connections-safe-in-chrome/',
  };

  /** notices null = a result from an API without notices (no field at all). */
  function render(postQuantum: PostQuantumResult | null, notices: ChainNotice[] | null = [],
    caKeysChecked: boolean | null = true): HTMLElement {
    fixture = TestBed.createComponent(QuantumReadinessComponent);
    fixture.componentInstance.chain = { hostname: 'example.com', postQuantum, notices: notices ?? undefined,
      caKeysChecked: notices === null ? undefined : caKeysChecked ?? undefined };
    fixture.detectChanges();
    return fixture.nativeElement;
  }

  const pq = (status: PostQuantumResult['status'], tls13Supported: boolean | null, supportedGroups: string[] | null,
    preferredGroup: string | null): PostQuantumResult => ({ status, tls13Supported, supportedGroups, preferredGroup });

  const text = (el: HTMLElement, test: string) =>
    el.querySelector(`[data-test="${test}"]`)?.textContent.replace(/\s+/g, ' ').trim();

  it('renders nothing for chains checked before either check existed', () => {
    expect(render(null, null).querySelector('[data-test="quantum-readiness"]')).toBeNull();
  });

  it('is one card with a row per check, details folded away', () => {
    const el = render(pq('READY', true, ['X25519MLKEM768'], 'X25519MLKEM768'), [P256]);
    expect(el.querySelectorAll('.card').length).toBe(1);
    expect(el.querySelector('[data-test="pq-row"]')).toBeTruthy();
    expect(el.querySelector('[data-test="ca-row"]')).toBeTruthy();
    expect((el.querySelector('[data-test="pq-details"]') as HTMLDetailsElement).open).toBeFalse();
  });

  it('shows a ready endpoint', () => {
    const el = render(pq('READY', true, ['X25519MLKEM768'], 'X25519MLKEM768'));
    expect(text(el, 'pq-badge')).toBe('Ready');
    expect(el.querySelector('[data-test="pq-badge"]').classList).toContain('bg-success');
    expect(text(el, 'pq-summary')).toBe('Picks X25519MLKEM768 when a client offers it.');
    expect(text(el, 'pq-tls13')).toBe('Yes');
    const link = el.querySelector('[data-test="pq-details"] a[target="_blank"]');
    expect(link.getAttribute('href')).toMatch(/^https:\/\//);
    expect(link.getAttribute('rel')).toContain('noopener');
    expect(link.getAttribute('aria-label')).toContain('post-quantum');
  });

  it('warns when post-quantum is supported but classic is preferred', () => {
    const el = render(pq('PARTIAL', true, ['X25519MLKEM768'], 'x25519'));
    expect(text(el, 'pq-badge')).toBe('Partial');
    expect(el.querySelector('[data-test="pq-badge"]').classList).toContain('bg-warning');
    expect(text(el, 'pq-summary')).toContain('Supports X25519MLKEM768 but prefers x25519');
    expect(text(el, 'pq-groups')).toBe('X25519MLKEM768');
  });

  it('copes with a partial result without a preferred group', () => {
    expect(text(render(pq('PARTIAL', true, ['X25519MLKEM768'], null)), 'pq-summary'))
      .toContain('Supports X25519MLKEM768 but prefers a classic group, so clients');
  });

  it('copes with missing fields', () => {
    expect(text(render(pq('PARTIAL', true, null, 'x25519')), 'pq-summary'))
      .toContain('Supports post-quantum key exchange but prefers x25519');
    const ready = render(pq('READY', true, null, null));
    expect(text(ready, 'pq-summary')).toBe('Supports post-quantum key exchange.');
    expect(text(ready, 'pq-preferred')).toBe('Unknown');
  });

  it('falls back to Unknown for a status it does not know', () => {
    const el = render(pq('SOMETHING_NEW' as any, null, [], null));
    expect(text(el, 'pq-badge')).toBe('Unknown');
    expect(text(el, 'pq-summary')).toContain('Inconclusive');
  });

  it('explains a missing TLS 1.3', () => {
    const el = render(pq('NOT_READY', false, [], null));
    expect(text(el, 'pq-badge')).toBe('Not ready');
    expect(el.querySelector('[data-test="pq-badge"]').classList).toContain('bg-danger');
    expect(text(el, 'pq-summary')).toContain('No TLS 1.3');
    expect(text(el, 'pq-groups')).toBe('None found');
    expect(text(el, 'pq-preferred')).toBe('Not applicable');
  });

  it('explains a TLS 1.3 server without post-quantum groups', () => {
    const el = render(pq('NOT_READY', true, [], 'x25519'));
    expect(text(el, 'pq-summary')).toBe('Accepts none of the post-quantum groups checked.');
    expect(el.textContent).toContain('X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024');
    expect(text(el, 'pq-preferred')).toBe('x25519');
  });

  it('is honest when the probe could not tell', () => {
    const el = render(pq('UNKNOWN', null, [], null));
    expect(text(el, 'pq-tls13')).toBe('Unknown');
    expect(text(el, 'pq-summary')).toContain('Inconclusive');
    expect(text(el, 'pq-groups')).toBe('Unknown');
  });

  it('does not call a server ready for browsers when it lacks the group browsers use', () => {
    const el = render(pq('READY', true, ['SecP384r1MLKEM1024'], 'SecP384r1MLKEM1024'));
    expect(text(el, 'pq-badge')).toBe('Limited');
    expect(el.querySelector('[data-test="pq-badge"]').classList).toContain('bg-warning');
    expect(text(el, 'pq-summary')).toContain('Supports SecP384r1MLKEM1024, but not X25519MLKEM768, the group browsers use');
    // without the list of groups it can't tell, so it doesn't claim it
    expect(text(render(pq('READY', true, null, 'SecP384r1MLKEM1024')), 'pq-badge')).toBe('Ready');
    // it supports the browser group too, it just prefers another
    expect(text(render(pq('READY', true, ['X25519MLKEM768', 'SecP384r1MLKEM1024'], 'SecP384r1MLKEM1024')), 'pq-badge'))
      .toBe('Ready');
  });

  it('does not claim anything about TLS 1.3 when every offer was refused', () => {
    const el = render(pq('NOT_READY', null, [], null));
    expect(text(el, 'pq-summary')).toBe('Accepts none of the post-quantum groups checked.');
    expect(text(el, 'pq-tls13')).toBe('Unknown');
    expect(text(el, 'pq-preferred')).toBe('Unknown');
  });

  it('labels the details for screen readers', () => {
    expect(text(render(pq('READY', true, ['X25519MLKEM768'], 'X25519MLKEM768')), 'pq-details'))
      .toContain('Key exchange details');
  });

  it('reports confirmed groups even when the preference is unknown', () => {
    const el = render(pq('UNKNOWN', true, ['X25519MLKEM768'], null));
    expect(text(el, 'pq-summary')).toContain("Supports X25519MLKEM768; the check couldn't tell which group it prefers");
  });

  it('flags a P-256 CA with a link', () => {
    const el = render(null, [P256]);
    expect(el.querySelector('[data-test="pq-row"]')).toBeNull();
    expect(text(el, 'ca-badge')).toBe('Action needed');
    expect(el.querySelector('[data-test="ca-badge"]').classList).toContain('bg-warning');
    expect(text(el, 'ca-summary')).toContain('because Example CA uses an ECDSA P-256 key');
    expect(el.querySelector('[data-test="ca-summary"] a').getAttribute('href')).toContain('blog.google');
  });

  it('says CA keys are fine only when the API checked them', () => {
    expect(text(render(null, []), 'ca-badge')).toBe('Not affected');
    // the API couldn't follow the chain to a trusted root, so a missing notice proves nothing
    expect(render(null, [], false).querySelector('[data-test="quantum-readiness"]')).toBeNull();
    expect(render(pq('READY', true, ['X25519MLKEM768'], 'X25519MLKEM768'), [], null)
      .querySelector('[data-test="ca-row"]')).toBeNull();
    // other notices don't count against the CA keys
    expect(text(render(null, [{ code: 'SOMETHING_ELSE', message: 'x', link: null }]), 'ca-badge')).toBe('Not affected');
    // results from an API without notices
    expect(render(pq('READY', true, ['X25519MLKEM768'], 'X25519MLKEM768'), null)
      .querySelector('[data-test="ca-row"]')).toBeNull();
  });
});
