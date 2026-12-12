import { inject } from '@angular/core';
import { CanActivateFn, Router, Routes } from '@angular/router';
import { AuthService } from './core/auth.service';
import { HomePage } from './pages/home';
import { WorkspacePage } from './pages/workspace';

/** Гість, який відкрив захищену сторінку напряму, переходить до входу. */
const authenticated: CanActivateFn = () => {
  const auth = inject(AuthService);
  if (auth.authenticated()) return true;
  void auth.login();
  return false;
};

const guestOnly: CanActivateFn = () =>
  inject(AuthService).authenticated() ? inject(Router).parseUrl('/app') : true;

export const routes: Routes = [
  { path: '', component: HomePage, canActivate: [guestOnly] },
  { path: 'app', component: WorkspacePage, canActivate: [authenticated] },
  { path: '**', redirectTo: '' },
];
