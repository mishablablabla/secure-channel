import { DatePipe, JsonPipe } from '@angular/common';
import { Component, inject, OnInit, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { AuthService } from '../core/auth.service';
import { HttpLog } from '../core/http-log';
import { SecureChannelService, SessionInfo } from '../core/secure-channel.service';

@Component({
  selector: 'app-workspace',
  imports: [DatePipe, JsonPipe, FormsModule],
  templateUrl: './workspace.html',
})
export class WorkspacePage implements OnInit {
  protected readonly auth = inject(AuthService);
  protected readonly channel = inject(SecureChannelService);
  protected readonly log = inject(HttpLog);

  protected message = 'Тестове повідомлення';
  protected readonly reply = signal('');
  protected readonly status = signal('');
  protected readonly busy = signal(false);
  protected readonly sessions = signal<SessionInfo[]>([]);

  ngOnInit(): void {
    void this.loadSessions();
  }

  async send(): Promise<void> {
    if (!this.message.trim() || this.busy()) return;
    this.busy.set(true);
    this.status.set('');
    this.reply.set('');
    try {
      const { reply, renewed } = await this.channel.send(this.message);
      this.reply.set(reply);
      if (renewed) this.status.set('Сесія була прострочена (440): створено нову й повторено надсилання.');
      await this.loadSessions();
    } catch (error) {
      this.status.set(`Помилка: ${(error as Error).message}`);
    } finally {
      this.busy.set(false);
    }
  }

  async loadSessions(): Promise<void> {
    try {
      this.sessions.set(await this.channel.sessions());
    } catch (error) {
      this.status.set(`Помилка: ${(error as Error).message}`);
    }
  }
}
