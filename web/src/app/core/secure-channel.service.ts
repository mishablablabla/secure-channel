import { HttpClient, HttpContext, HttpErrorResponse } from '@angular/common/http';
import { inject, Injectable, signal } from '@angular/core';
import { firstValueFrom } from 'rxjs';
import { config } from './config';
import { AesKey, aesDecrypt, aesEncrypt, generateAesKey, rsaEncrypt, sha256 } from './crypto';
import { HttpLog, MESSAGE_NOTE, MessageNote } from './http-log';

export interface SessionInfo {
  sessionId: string;
  isValid: boolean;
  expiresAt: string;
}
interface SecureMessage {
  data: string;
  hash: string;
}

const SESSION_EXPIRED = 440;

@Injectable({ providedIn: 'root' })
export class SecureChannelService {
  private readonly http = inject(HttpClient);
  private readonly log = inject(HttpLog);
  private session: { id: string; key: AesKey } | null = null;
  readonly sessionId = signal('');

  sessions(): Promise<SessionInfo[]> {
    return firstValueFrom(this.http.get<SessionInfo[]>(`${config.apiUrl}/api/sessions`));
  }

  async send(text: string): Promise<{ reply: string; renewed: boolean }> {
    const note: MessageNote = { plainText: text };
    let renewed = false;
    let session = this.session ?? (await this.createSession());
    let response: SecureMessage;
    try {
      response = await this.post(session, text, note);
    } catch (error) {
      if (!(error instanceof HttpErrorResponse) || error.status !== SESSION_EXPIRED) throw error;
      // Сесія прострочена: створюємо нову та надсилаємо ще раз.
      session = await this.createSession();
      renewed = true;
      response = await this.post(session, text, note);
    }
    const reply = await aesDecrypt(session.key, response.data);
    if ((await sha256(reply)) !== response.hash) throw new Error('Порушено цілісність відповіді сервера');
    this.log.setReply(note, reply);
    return { reply, renewed };
  }

  private async createSession() {
    const keyResponse = await firstValueFrom(
      this.http.get(`${config.apiUrl}/api/crypto-keys/rsa-public-key`, { responseType: 'text', observe: 'response' }),
    );
    const key = generateAesKey();
    const id = crypto.randomUUID();
    const data = await rsaEncrypt(keyResponse.body!, JSON.stringify({ sessionId: id, key: key.key, iv: key.iv }));
    await firstValueFrom(
      this.http.post(`${config.apiUrl}/api/sessions`, { data }, {
        headers: { 'x-rsa-id': keyResponse.headers.get('x-rsa-id')! },
      }),
    );
    this.session = { id, key };
    this.sessionId.set(id);
    return this.session;
  }

  private async post(session: { id: string; key: AesKey }, text: string, note: MessageNote): Promise<SecureMessage> {
    const body: SecureMessage = { data: await aesEncrypt(session.key, text), hash: await sha256(text) };
    return firstValueFrom(
      this.http.post<SecureMessage>(`${config.apiUrl}/api/messages`, body, {
        headers: { 'x-session-id': session.id },
        context: new HttpContext().set(MESSAGE_NOTE, note),
      }),
    );
  }
}
