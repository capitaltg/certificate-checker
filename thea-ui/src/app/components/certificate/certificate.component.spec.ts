import { waitForAsync, ComponentFixture, TestBed } from '@angular/core/testing';
import { NgbModule } from '@ng-bootstrap/ng-bootstrap';
import { RouterTestingModule } from '@angular/router/testing';
import { provideHttpClientTesting } from '@angular/common/http/testing';
import { CommonModule } from '@angular/common';

import { CertificateComponent } from './certificate.component';
import { provideHttpClient, withInterceptorsFromDi, withXhr } from '@angular/common/http';

describe('CertificateComponent', () => {
  let component: CertificateComponent;
  let fixture: ComponentFixture<CertificateComponent>;

  beforeEach(waitForAsync(() => {
    TestBed.configureTestingModule({
    declarations: [
        CertificateComponent,
    ],
    imports: [NgbModule,
        RouterTestingModule,
        CommonModule],
    providers: [provideHttpClient(withXhr(), withInterceptorsFromDi()), provideHttpClientTesting()]
})
    .compileComponents();
  }));

  beforeEach(() => {
    fixture = TestBed.createComponent(CertificateComponent);
    component = fixture.componentInstance;

    component.certificate = {
      sha256: 'TestSHA',
      subjectAlternativeNames: [],
    };

    fixture.detectChanges();
  });

  it('should create', () => {
    expect(component).toBeTruthy();
  });

  it('labels the first certificate as the end entity, even when it is a self-signed CA', () => {
    component.index = 0;
    component.certificate = { certificateAuthority: true, subjectDn: 'CN=a', issuerDn: 'CN=a' };
    expect(component.chainRole()).toBe('End entity');
  });

  it('labels a later certificate issued by someone else as an intermediate', () => {
    component.index = 1;
    component.certificate = { subjectDn: 'CN=a', issuerDn: 'CN=b', subjectKeyIdentifier: 'A1', authorityKeyIdentifier: 'B1' };
    expect(component.chainRole()).toBe('Intermediate CA');
  });

  it('labels a later intermediate without basic constraints or an authority key as an intermediate', () => {
    component.index = 1;
    component.certificate = { certificateAuthority: false, subjectDn: 'CN=a', issuerDn: 'CN=b' };
    expect(component.chainRole()).toBe('Intermediate CA');
  });

  it('labels a later self-signed certificate as a root', () => {
    component.index = 2;
    component.certificate = { subjectDn: 'CN=a', issuerDn: 'CN=a', subjectKeyIdentifier: 'A1', authorityKeyIdentifier: 'A1' };
    expect(component.chainRole()).toBe('Root CA');
  });

  it('labels a key-rollover certificate signed by the old key as an intermediate', () => {
    component.index = 1;
    component.certificate = { subjectDn: 'CN=a', issuerDn: 'CN=a', subjectKeyIdentifier: 'NEW', authorityKeyIdentifier: 'OLD' };
    expect(component.chainRole()).toBe('Intermediate CA');
  });

  it('shows the role badge in the chain header', () => {
    component.certificate = { sha256: 'x', subjectAlternativeNames: [], warnings: [], certificateAuthority: true,
      subjectDn: 'CN=a', issuerDn: 'CN=b' };
    component.index = 1;
    fixture.detectChanges();
    expect(fixture.nativeElement.textContent).toContain('Intermediate CA');
  });
});
