import { HttpContextToken, HttpErrorResponse, HttpHeaders, HttpInterceptorFn, HttpResponse } from '@angular/common/http';
import { inject, Injectable, signal } from '@angular/core';
import { from, switchMap, tap } from 'rxjs';
import { AuthService } from './auth.service';
import { config } from './config';

/** Відкритий текст і розшифрована відповідь для запису /api/messages. */
export interface MessageNote {
  plainText: string;
  decryptedReply?: string;
}
export const MESSAGE_NOTE = new HttpContextToken<MessageNote | null>(() => null);

export interface Exchange {
  number: number;
  method: string;
  url: string;
  requestHeaders: [string, string][];
  requestBody: unknown;
  status?: number;
  durationMs?: number;
  responseHeaders: [string, string][];
  responseBody?: unknown;
  note: MessageNote | null;
}

const SECRET_FIELDS = /^(key|iv|privatekey|access_token|refresh_token|id_token)$/i;

function mask(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(mask);
  if (value && typeof value === 'object') {
    return Object.fromEntries(
      Object.entries(value).map(([k, v]) => [k, SECRET_FIELDS.test(k) ? '[приховано]' : mask(v)]),
    );
  }
  return value;
}

const headerList = (headers: HttpHeaders): [string, string][] =>
  headers.keys().map((name) => [name, name.toLowerCase() === 'authorization' ? 'Bearer [приховано]' : headers.getAll(name)!.join(', ')]);

@Injectable({ providedIn: 'root' })
export class HttpLog {
  readonly entries = signal<Exchange[]>([]);
  private counter = 0;

  add(entry: Omit<Exchange, 'number'>): number {
    const number = ++this.counter;
    this.entries.update((list) => [...list, { ...entry, number }]);
    return number;
  }

  patch(number: number, changes: Partial<Exchange>): void {
    this.entries.update((list) => list.map((e) => (e.number === number ? { ...e, ...changes } : e)));
  }

  setReply(note: MessageNote, reply: string): void {
    this.entries.update((list) =>
      list.map((e) => (e.note === note && e.status === 200 ? { ...e, note: { ...note, decryptedReply: reply } } : e)),
    );
  }

  clear(): void {
    this.entries.set([]);
  }
}

/** Додає Bearer-токен лише до власного API. */
export const authInterceptor: HttpInterceptorFn = (req, next) => {
  if (!req.url.startsWith(config.apiUrl)) return next(req);
  return from(inject(AuthService).accessToken()).pipe(
    switchMap((token) => next(token ? req.clone({ setHeaders: { Authorization: `Bearer ${token}` } }) : req)),
  );
};

/** Один запис журналу – одна пара запит–відповідь, у порядку надсилання. */
export const logInterceptor: HttpInterceptorFn = (req, next) => {
  if (!req.url.startsWith(config.apiUrl)) return next(req);
  const log = inject(HttpLog);
  const started = performance.now();
  const headers = req.body != null ? req.headers.set('Content-Type', req.detectContentTypeHeader() ?? '') : req.headers;
  const number = log.add({
    method: req.method,
    url: req.urlWithParams,
    requestHeaders: headerList(headers),
    requestBody: mask(req.body),
    responseHeaders: [],
    note: req.context.get(MESSAGE_NOTE),
  });
  const done = (status: number, headers: HttpHeaders, body: unknown) =>
    log.patch(number, {
      status,
      durationMs: Math.round(performance.now() - started),
      responseHeaders: headerList(headers),
      responseBody: mask(body),
    });

  return next(req).pipe(
    tap({
      next: (event) => {
        if (event instanceof HttpResponse) done(event.status, event.headers, event.body);
      },
      error: (e: HttpErrorResponse) => done(e.status, e.headers, e.error),
    }),
  );
};
