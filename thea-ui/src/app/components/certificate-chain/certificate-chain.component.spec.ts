import { waitForAsync, ComponentFixture, TestBed } from '@angular/core/testing';
import { NgbModule } from '@ng-bootstrap/ng-bootstrap';
import { RouterTestingModule } from '@angular/router/testing';
import { provideHttpClientTesting } from '@angular/common/http/testing';

import { CertificateChainComponent } from './certificate-chain.component';
import { CertificateComponent } from '../certificate/certificate.component';
import { QuantumReadinessComponent } from '../quantum-readiness/quantum-readiness.component';
import { provideHttpClient, withInterceptorsFromDi, withXhr } from '@angular/common/http';

describe('CertificateChainComponent', () => {
  let component: CertificateChainComponent;
  let fixture: ComponentFixture<CertificateChainComponent>;

  beforeEach(waitForAsync(() => {
    TestBed.configureTestingModule({
    declarations: [
        CertificateChainComponent,
        CertificateComponent,
        QuantumReadinessComponent
    ],
    imports: [NgbModule,
        RouterTestingModule],
    providers: [provideHttpClient(withXhr(), withInterceptorsFromDi()), provideHttpClientTesting()]
})
    .compileComponents();
  }));

  beforeEach(() => {
    fixture = TestBed.createComponent(CertificateChainComponent);
    component = fixture.componentInstance;
    fixture.detectChanges();
  });

  it('should create', () => {
    expect(component).toBeTruthy();
  });

  const chainWith = (notices: any[]) => ({
    hostname: 'example.com', timestamp: '2026-12-04T00:00:00Z', warnings: [], notices,
    certificates: [{ warnings: [], keyType: 'ECPublicKey', keyCurve: 'P-256', keyLength: 256, subjectAlternativeNames: [] }]
  });

  it('shows the quantum readiness card alongside the success message', () => {
    component.chain = { ...chainWith([{ code: 'CHROME_P256_CA_DISTRUST', message: 'Chrome plans to stop trusting this chain.',
      link: 'https://blog.google/' }]), success: true };
    fixture.detectChanges();
    const el: HTMLElement = fixture.nativeElement;
    expect(el.querySelector('[data-test="ca-summary"]')?.textContent).toContain('Chrome plans to stop trusting this chain.');
    expect(el.querySelector('.alert-success')).toBeTruthy();
  });

  it('still rates CA keys for a chain that failed for another reason', () => {
    component.chain = { ...chainWith([]), success: false, caKeysChecked: true,
      warnings: ['Chain contains self-signed trust anchor certificate'] };
    fixture.detectChanges();
    const el: HTMLElement = fixture.nativeElement;
    expect(el.querySelector('[data-test="ca-badge"]')?.textContent).toContain('Not affected');
    expect(el.querySelector('.alert-success')).toBeNull();
  });

  it('links warnings to their explanations in the guide', () => {
    component.chain = { ...chainWith([]), warnings: ['Chain contains duplicate certificates'] };
    fixture.detectChanges();
    const link: HTMLAnchorElement = fixture.nativeElement.querySelector('[data-test="findings-help"]');
    expect(link.getAttribute('href')).toBe('/guide#findings');
  });

  it('links certificate labels to the guide when the chain itself has no warnings', () => {
    const chain = chainWith([]);
    chain.certificates[0].warnings = ['Certificate does not contain any subject alternative names'];
    component.chain = chain;
    fixture.detectChanges();
    const link: HTMLAnchorElement = fixture.nativeElement.querySelector('[data-test="findings-help"]');
    expect(link.getAttribute('href')).toBe('/guide#certificate-findings');
  });

  it('shows the curve of EC keys instead of their bit length', () => {
    component.chain = chainWith([]);
    fixture.detectChanges();
    expect(fixture.nativeElement.textContent).toContain('ECPublicKey P-256');
    expect(fixture.nativeElement.textContent).not.toContain('256 bit');
  });

  it('shows the bit length of RSA keys', () => {
    component.chain = { ...chainWith([]), certificates: [{ warnings: [], keyType: 'RSAPublicKey', keyLength: 2048,
      subjectAlternativeNames: [] }] };
    fixture.detectChanges();
    expect(fixture.nativeElement.textContent).toContain('RSAPublicKey (2048 bit)');
  });

  const leaf = { warnings: [], subjectAlternativeNames: [], subjectDn: 'CN=example.com', issuerDn: 'CN=Issuing CA',
    subjectKeyIdentifier: 'L', authorityKeyIdentifier: 'I' };
  const intermediate = { warnings: [], subjectAlternativeNames: [], subjectDn: 'CN=Issuing CA', issuerDn: 'CN=Root',
    subjectKeyIdentifier: 'I', authorityKeyIdentifier: 'R' };
  const root = { warnings: [], subjectAlternativeNames: [], subjectDn: 'CN=Root', issuerDn: 'CN=Root',
    subjectKeyIdentifier: 'R', authorityKeyIdentifier: 'R' };

  it('names what a properly configured chain contains', () => {
    component.chain = { ...chainWith([]), certificates: [leaf, intermediate, { ...intermediate, subjectDn: 'CN=Other CA' }] };
    fixture.detectChanges();
    expect(fixture.nativeElement.querySelector('.alert-success').textContent)
      .toContain("It contains the server's certificate (end entity) and 2 intermediate certificates.");
  });

  it('counts a single intermediate and a root separately', () => {
    expect(component.describeContents([leaf, intermediate, root]))
      .toBe("the server's certificate (end entity), 1 intermediate certificate and 1 root certificate");
  });

  it('describes a chain with only the server certificate', () => {
    expect(component.describeContents([leaf])).toBe("the server's certificate (end entity)");
  });
});
