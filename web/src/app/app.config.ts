import { provideHttpClient, withInterceptors } from '@angular/common/http';
import { ApplicationConfig, inject, provideAppInitializer, provideZoneChangeDetection } from '@angular/core';
import { provideRouter } from '@angular/router';
import { routes } from './app.routes';
import { AuthService } from './core/auth.service';
import { authInterceptor, logInterceptor } from './core/http-log';

export const appConfig: ApplicationConfig = {
  providers: [
    provideZoneChangeDetection({ eventCoalescing: true }),
    provideAppInitializer(() => inject(AuthService).init()),
    provideRouter(routes),
    // Порядок важливий: журнал бачить запит уже з заголовком Authorization.
    provideHttpClient(withInterceptors([authInterceptor, logInterceptor])),
  ],
};
