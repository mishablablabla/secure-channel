import { Component, inject } from '@angular/core';
import { AuthService } from '../core/auth.service';

@Component({
  selector: 'app-home',
  template: `
    <section class="card">
      <h1>Захищений канал</h1>
      <p>Обмін зашифрованими повідомленнями з Web API. Вхід – через OpenID Connect (Keycloak).</p>
      <button type="button" (click)="auth.register()">Зареєструватися</button>
      <button type="button" class="primary" (click)="auth.login()">Увійти</button>
      @if (auth.error()) { <p class="error" role="alert">{{ auth.error() }}</p> }
    </section>
  `,
})
export class HomePage {
  protected readonly auth = inject(AuthService);
}
