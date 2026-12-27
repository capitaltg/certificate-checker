import { ComponentFixture, TestBed, waitForAsync } from '@angular/core/testing';
import { RouterTestingModule } from '@angular/router/testing';

import { FINDING_GROUPS, GuideComponent } from './guide.component';

describe('GuideComponent', () => {
  let fixture: ComponentFixture<GuideComponent>;
  let el: HTMLElement;

  beforeEach(waitForAsync(() => {
    TestBed.configureTestingModule({
      declarations: [GuideComponent],
      imports: [RouterTestingModule],
    }).compileComponents();
  }));

  beforeEach(() => {
    fixture = TestBed.createComponent(GuideComponent);
    fixture.detectChanges();
    el = fixture.nativeElement;
  });

  it('explains every finding with what it means and how to fix it', () => {
    const shown = Array.from(el.querySelectorAll('[data-test="finding-message"]')).map(e => e.textContent.trim());
    const all = FINDING_GROUPS.flatMap(g => g.findings);
    expect(shown).toEqual(all.map(f => f.message));
    all.forEach(f => {
      expect(f.meaning).toBeTruthy();
      expect(f.fix).toBeTruthy();
    });
  });

  // These must match what the API reports word for word, so a reader can find the message they saw.
  it('uses the exact messages of the chain and certificate checks', () => {
    const messages = FINDING_GROUPS.flatMap(g => g.findings).map(f => f.message);
    [
      'Chain is not anchored by trusted certificate authority',
      'Invalid certificate chain; mismatched subject and authority key identifiers',
      'Chain contains duplicate certificates',
      'Chain contains expired certificate',
      'Intermediate CA certificate expires within 90 days',
      'Chain contains self-signed trust anchor certificate',
      'Certificate is expired',
      'Certificate does not contain any subject alternative names',
      'Certificate is a self-signed trust anchor',
      'Certificate is not yet valid',
    ].forEach(m => expect(messages).toContain(m));
  });

  // Messages with a detail in them, as the API reports them; "…" in the guide stands for the detail.
  it('matches the messages of checks that name a detail', () => {
    const patterns = FINDING_GROUPS.flatMap(g => g.findings).map(f => f.message)
      .filter(m => m.includes('…'))
      .map(m => new RegExp('^' + m.split('…').map(p => p.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('.+') + '$'));
    [
      'Certificate is signed with weak algorithm SHA1withECDSA',
      'Certificate uses weak 1024-bit RSA key',
      'Certificate expires in 12 days',
      'Certificate expires in less than a day',
      'Certificate is valid for 365 days, longer than the 200-day limit for certificates issued on or after March 15, 2026',
    ].forEach(m => expect(patterns.some(p => p.test(m))).withContext(m).toBeTrue());
  });

  it('has a section for each entry in the table of contents', () => {
    const fragments = Array.from(el.querySelectorAll('nav a')).map(a => a.getAttribute('href').split('#')[1]);
    expect(fragments.length).toBeGreaterThan(0);
    fragments.forEach(f => expect(el.querySelector('#' + f)).withContext(f).toBeTruthy());
  });

  it('shows the same role labels as the chain view', () => {
    const diagram = el.querySelector('[data-test="chain-diagram"]').textContent;
    ['End entity', 'Intermediate CA', 'Root CA', 'Trusted anchor certificate'].forEach(l => expect(diagram).toContain(l));
  });
});
