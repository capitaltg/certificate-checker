import { Component, OnInit, ChangeDetectionStrategy } from '@angular/core';
import { AuthService } from '../../services/auth.service';
import { AppConfigService } from '../../services';

@Component({
    selector: 'app-navbar',
    templateUrl: './app-navbar.component.html',
    changeDetection: ChangeDetectionStrategy.Eager,
    standalone: false
})
export class AppNavbarComponent implements OnInit {

  public collapsed = true;
  appConfigService: AppConfigService;
  auth: AuthService;

  constructor(private authService: AuthService,
    appConfigService: AppConfigService) {
    this.auth = authService;
    this.appConfigService = appConfigService;
  }

  ngOnInit() {
  }

  login() {
    this.auth.login();
  }

}
