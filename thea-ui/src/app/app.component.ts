import { Component, ChangeDetectionStrategy } from '@angular/core';
import { AppConfigService, AuthService } from './services';

@Component({
    selector: 'app-root',
    templateUrl: './app.component.html',
    changeDetection: ChangeDetectionStrategy.Eager,
    standalone: false
})
export class AppComponent {

  constructor(private auth: AuthService,
    appConfigService: AppConfigService) {
    appConfigService.load();
  }

}
