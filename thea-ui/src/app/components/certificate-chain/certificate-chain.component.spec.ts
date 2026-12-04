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
});
