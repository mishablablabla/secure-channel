import { Injectable, signal } from '@angular/core';
import Keycloak from 'keycloak-js';
import { config } from './config';

@Injectable({ providedIn: 'root' })
export class AuthService {
  private readonly keycloak = new Keycloak(config.keycloak);
  readonly authenticated = signal(false);
  readonly error = signal('');

  async init(): Promise<void> {
    // check-sso повертається на головну, тому запам'ятовуємо, що гість відкривав захищену сторінку.
    if (window.location.pathname === '/app') sessionStorage.setItem('wantsApp', '1');
    try {
      // Authorization Code Flow + PKCE (S256).
      // redirectUri – завжди головна сторінка: інші адреси не зареєстровані в Keycloak.
      const ok = await this.keycloak.init({
        onLoad: 'check-sso', pkceMethod: 'S256', checkLoginIframe: false, redirectUri: config.redirectUri,
      });
      this.authenticated.set(ok);
      const wantedProtectedPage = sessionStorage.getItem('wantsApp');
      sessionStorage.removeItem('wantsApp');
      if (!ok && wantedProtectedPage) await this.login();
    } catch {
      this.error.set('Keycloak недоступний. Запустіть docker compose up -d keycloak.');
    }
  }

  /** Ім'я користувача – з ID token. */
  get userName(): string {
    const id = this.keycloak.idTokenParsed;
    return id?.['name'] || id?.['preferred_username'] || '';
  }

  login = () => this.keycloak.login({ redirectUri: config.redirectUri });
  register = () => this.keycloak.register({ redirectUri: config.redirectUri });
  logout = () => this.keycloak.logout({ redirectUri: config.redirectUri });

  async accessToken(): Promise<string | undefined> {
    try {
      await this.keycloak.updateToken(30);
    } catch {
      await this.login();
    }
    return this.keycloak.token;
  }
}
