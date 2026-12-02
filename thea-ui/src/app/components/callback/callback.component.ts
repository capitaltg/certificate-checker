import { Component, OnInit, ChangeDetectionStrategy } from '@angular/core';

@Component({
    selector: 'app-callback',
    templateUrl: './callback.component.html',
    changeDetection: ChangeDetectionStrategy.Eager,
    standalone: false
})
export class CallbackComponent implements OnInit {

  ngOnInit() {
  }

}
