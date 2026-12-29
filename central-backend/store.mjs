import crypto from 'crypto';
import fs from 'fs';
import path from 'path';

/**
 * تخزين JSON بذرية (ملف مؤقت + rename) مع عزل كامل لكل عيادة عبر clinicId.
 * تنبيه: مناسب لبيئة تجريبية بنسخة خادم واحدة فقط؛ الإنتاج الكبير يحتاج قاعدة بيانات لاحقًا.
 */

const KEY_HEX_REGEX = /^[0-9a-fA-F]{64}$/;
const IV_LEN = 12;
const TAG_LEN = 16;

export function parseEncryptionKey(hexKey) {
  if (typeof hexKey !== 'string' || !KEY_HEX_REGEX.test(hexKey.trim())) {
    throw new Error(
      'CENTRAL_ENCRYPTION_KEY مفقود أو غير صالح: يجب أن يكون مفتاحًا سداسي عشري بطول 64 محرفًا (32 بايت hex).'
    );
  }
  return Buffer.from(hexKey.trim(), 'hex');
}

export function encryptSecret(plaintext, keyBuffer) {
  const iv = crypto.randomBytes(IV_LEN);
  const cipher = crypto.createCipheriv('aes-256-gcm', keyBuffer, iv);
  const encrypted = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([iv, tag, encrypted]).toString('base64');
}

export function decryptSecret(encoded, keyBuffer) {
  const buf = Buffer.from(encoded, 'base64');
  if (buf.length < IV_LEN + TAG_LEN + 1) {
    throw new Error('ENCRYPTED_SECRET_INVALID');
  }
  const iv = buf.subarray(0, IV_LEN);
  const tag = buf.subarray(IV_LEN, IV_LEN + TAG_LEN);
  const ciphertext = buf.subarray(IV_LEN + TAG_LEN);
  const decipher = crypto.createDecipheriv('aes-256-gcm', keyBuffer, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
}

export function sha256Hex(value) {
  return crypto.createHash('sha256').update(String(value), 'utf8').digest('hex');
}

export function timingSafeEqualHex(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  if (a.length !== b.length || a.length === 0) return false;
  if (!/^[0-9a-fA-F]+$/.test(a) || !/^[0-9a-fA-F]+$/.test(b)) return false;
  const bufA = Buffer.from(a.toLowerCase(), 'hex');
  const bufB = Buffer.from(b.toLowerCase(), 'hex');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export function timingSafeEqualText(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length || bufA.length === 0) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * قناع للعرض فقط — يولّده الخادم ولا يعيد الرمز الخام أبدًا.
 */
export function maskToken(token) {
  if (typeof token !== 'string' || token.length < 8) return '••••••••';
  return `••••••${token.slice(-4)}`;
}

export function normalizeDigits(raw) {
  return typeof raw === 'string' ? raw.replace(/\D/g, '') : '';
}

const STATUS_RANK = {
  sending: 1,
  sent: 2,
  delivered: 3,
  read: 4,
  failed: 0,
};

export function canAdvanceStatus(currentStatus, nextStatus) {
  if (!nextStatus || !(nextStatus in STATUS_RANK)) return false;
  if (!currentStatus || !(currentStatus in STATUS_RANK)) return true;
  if (currentStatus === 'read') return false;
  if (currentStatus === 'delivered' && nextStatus === 'sent') return false;
  if (currentStatus === 'sent' && nextStatus === 'sending') return false;
  if (nextStatus === 'failed') {
    // لا نُرجع الرسائل التي وصلت أو قُرئت إلى failed
    return currentStatus === 'sending' || currentStatus === 'sent';
  }
  return STATUS_RANK[nextStatus] > STATUS_RANK[currentStatus];
}

function atomicWriteJson(filePath, data) {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmpPath = `${filePath}.${process.pid}.${Date.now()}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  fs.writeFileSync(tmpPath, JSON.stringify(data, null, 2), { encoding: 'utf8', mode: 0o600 });
  fs.renameSync(tmpPath, filePath);
}

function readJsonOrDefault(filePath, defaultValue) {
  try {
    if (!fs.existsSync(filePath)) return defaultValue;
    const raw = fs.readFileSync(filePath, 'utf8');
    if (!raw.trim()) return defaultValue;
    return JSON.parse(raw);
  } catch {
    return defaultValue;
  }
}

export class CentralStore {
  constructor(dataDir, encryptionKey) {
    this.dataDir = path.resolve(dataDir);
    this.encryptionKey = encryptionKey;
    fs.mkdirSync(this.dataDir, { recursive: true, mode: 0o700 });

    this.clinicsFile = path.join(this.dataDir, 'clinics.json');
    this.conversationsFile = path.join(this.dataDir, 'conversations.json');
    this.messagesFile = path.join(this.dataDir, 'messages.json');

    this.clinics = readJsonOrDefault(this.clinicsFile, []);
    this.conversations = readJsonOrDefault(this.conversationsFile, []);
    this.messages = readJsonOrDefault(this.messagesFile, []);
  }

  _persistClinics() {
    atomicWriteJson(this.clinicsFile, this.clinics);
  }

  _persistConversations() {
    atomicWriteJson(this.conversationsFile, this.conversations);
  }

  _persistMessages() {
    atomicWriteJson(this.messagesFile, this.messages);
  }

  createClinic({ clinicId, name }) {
    const cleanId =
      typeof clinicId === 'string' && /^[a-zA-Z0-9_-]{3,64}$/.test(clinicId.trim())
        ? clinicId.trim()
        : `cln_${crypto.randomBytes(6).toString('hex')}`;

    if (this.clinics.some((c) => c.clinicId === cleanId)) {
      const err = new Error('CLINIC_EXISTS');
      err.status = 409;
      throw err;
    }

    const apiKey = `cwk_${crypto.randomBytes(24).toString('hex')}`;
    const record = {
      clinicId: cleanId,
      name: typeof name === 'string' ? name.trim().slice(0, 120) : '',
      apiKeyHash: sha256Hex(apiKey),
      phoneNumberId: null,
      businessAccountId: null,
      accessTokenEnc: null,
      tokenMasked: null,
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    };
    this.clinics.push(record);
    this._persistClinics();
    return { clinicId: cleanId, apiKey };
  }

  authenticateClinic(bearerToken) {
    if (typeof bearerToken !== 'string' || !bearerToken.trim()) return null;
    const candidateHash = sha256Hex(bearerToken.trim());
    let matched = null;
    // مقارنة زمنية آمنة عبر كل السجلات لتفادي تسريب أي توقيت
    for (const clinic of this.clinics) {
      if (timingSafeEqualHex(candidateHash, clinic.apiKeyHash)) {
        matched = clinic;
      }
    }
    return matched ? { clinicId: matched.clinicId } : null;
  }

  getClinicRecord(clinicId) {
    return this.clinics.find((c) => c.clinicId === clinicId) || null;
  }

  findClinicByPhoneNumberId(phoneNumberId) {
    if (!phoneNumberId) return null;
    const target = String(phoneNumberId).trim();
    return this.clinics.find((c) => c.phoneNumberId && c.phoneNumberId === target) || null;
  }

  getLinkPublic(clinicId) {
    const clinic = this.getClinicRecord(clinicId);
    if (!clinic) return null;
    const hasCredentials = Boolean(
      clinic.phoneNumberId && clinic.businessAccountId && clinic.accessTokenEnc
    );
    return {
      linked: hasCredentials,
      phoneNumberId: clinic.phoneNumberId || undefined,
      businessAccountId: clinic.businessAccountId || undefined,
      tokenMasked: clinic.tokenMasked || undefined,
      updatedAt: clinic.updatedAt,
    };
  }

  getDecryptedCredentials(clinicId) {
    const clinic = this.getClinicRecord(clinicId);
    if (!clinic || !clinic.phoneNumberId || !clinic.accessTokenEnc) return null;
    return {
      clinicId: clinic.clinicId,
      phoneNumberId: clinic.phoneNumberId,
      businessAccountId: clinic.businessAccountId || '',
      accessToken: decryptSecret(clinic.accessTokenEnc, this.encryptionKey),
    };
  }

  setLinkCredentials(clinicId, { phoneNumberId, businessAccountId, accessToken }) {
    const clinic = this.getClinicRecord(clinicId);
    if (!clinic) return null;
    const phoneConflict = this.clinics.find(
      (c) => c.clinicId !== clinicId && c.phoneNumberId === phoneNumberId
    );
    if (phoneConflict) {
      const err = new Error('PHONE_NUMBER_IN_USE');
      err.status = 409;
      throw err;
    }

    clinic.phoneNumberId = phoneNumberId;
    clinic.businessAccountId = businessAccountId;
    clinic.accessTokenEnc = encryptSecret(accessToken, this.encryptionKey);
    clinic.tokenMasked = maskToken(accessToken);
    clinic.updatedAt = new Date().toISOString();
    this._persistClinics();
    return this.getLinkPublic(clinicId);
  }

  deleteLinkCredentials(clinicId) {
    const clinic = this.getClinicRecord(clinicId);
    if (!clinic) return null;
    clinic.phoneNumberId = null;
    clinic.businessAccountId = null;
    clinic.accessTokenEnc = null;
    clinic.tokenMasked = null;
    clinic.updatedAt = new Date().toISOString();
    this._persistClinics();
    return this.getLinkPublic(clinicId);
  }

  _ensureConversation(clinicId, phone, displayName, timestampIso) {
    const normalized = normalizeDigits(phone);
    let conv = this.conversations.find(
      (c) => c.clinicId === clinicId && normalizeDigits(c.phone) === normalized
    );
    if (!conv) {
      conv = {
        id: `conv_${crypto.randomBytes(6).toString('hex')}`,
        clinicId,
        phone: normalized,
        displayName: displayName || undefined,
        contactKind: 'unknown',
        lastMessage: '',
        lastMessageAt: timestampIso || new Date().toISOString(),
        unreadCount: 0,
        updatedAt: timestampIso || new Date().toISOString(),
      };
      this.conversations.push(conv);
    } else if (displayName && !conv.displayName) {
      conv.displayName = displayName;
    }
    return conv;
  }

  _summarizeMessage(msg) {
    if (msg.type === 'text') return (msg.text || '').trim();
    if (msg.type === 'image') return msg.text ? `📷 ${msg.text}` : '📷 صورة';
    if (msg.type === 'video') return msg.text ? `🎥 ${msg.text}` : '🎥 فيديو';
    if (msg.type === 'voice') return '🎤 رسالة صوتية';
    if (msg.mediaMeta?.filename) return `📄 ${msg.mediaMeta.filename}`;
    return '📄 ملف مرفق';
  }

  listConversations(clinicId, sinceIso) {
    const sinceMs = sinceIso ? Date.parse(sinceIso) : NaN;
    return this.conversations
      .filter((c) => {
        if (c.clinicId !== clinicId) return false;
        if (!Number.isNaN(sinceMs)) {
          return Date.parse(c.updatedAt || c.lastMessageAt) > sinceMs;
        }
        return true;
      })
      .sort((a, b) => Date.parse(b.lastMessageAt) - Date.parse(a.lastMessageAt))
      .map((c) => ({ ...c }));
  }

  getConversation(clinicId, conversationId) {
    const conv = this.conversations.find(
      (c) => c.clinicId === clinicId && c.id === conversationId
    );
    return conv ? { ...conv } : null;
  }

  getMessages(clinicId, conversationId, sinceIso) {
    const conv = this.conversations.find(
      (c) => c.clinicId === clinicId && c.id === conversationId
    );
    if (!conv) return null;
    const sinceMs = sinceIso ? Date.parse(sinceIso) : NaN;
    return this.messages
      .filter((m) => {
        if (m.clinicId !== clinicId || m.conversationId !== conversationId) return false;
        if (!Number.isNaN(sinceMs)) {
          return Date.parse(m.updatedAt || m.timestamp) > sinceMs;
        }
        return true;
      })
      .sort((a, b) => Date.parse(a.timestamp) - Date.parse(b.timestamp))
      .map((m) => ({ ...m }));
  }

  getLastIncomingTimestampMs(clinicId, conversationId) {
    let latestMs = null;
    for (const m of this.messages) {
      if (m.clinicId !== clinicId || m.conversationId !== conversationId) continue;
      if (m.direction !== 'in') continue;
      const ms = Date.parse(m.timestamp);
      if (!Number.isNaN(ms) && (latestMs === null || ms > latestMs)) {
        latestMs = ms;
      }
    }
    return latestMs;
  }

  hasOutgoingByClientMessageId(clinicId, clientMessageId) {
    if (!clientMessageId) return null;
    const existing = this.messages.find(
      (m) => m.clinicId === clinicId && m.clientMessageId && m.clientMessageId === clientMessageId
    );
    return existing ? { ...existing } : null;
  }

  markConversationRead(clinicId, conversationId) {
    const conv = this.conversations.find(
      (c) => c.clinicId === clinicId && c.id === conversationId
    );
    if (!conv) return null;
    const now = new Date().toISOString();
    conv.unreadCount = 0;
    conv.updatedAt = now;
    let msgChanged = false;
    for (const m of this.messages) {
      if (
        m.clinicId === clinicId &&
        m.conversationId === conversationId &&
        m.direction === 'in' &&
        m.status !== 'read'
      ) {
        m.status = 'read';
        m.updatedAt = now;
        msgChanged = true;
      }
    }
    this._persistConversations();
    if (msgChanged) this._persistMessages();
    return { ...conv };
  }

  recordIncomingMessage(clinicId, { waMessageId, fromPhone, displayName, type, text, mediaMeta, timestampIso }) {
    if (!waMessageId) return { duplicate: false, message: null };
    const existing = this.messages.find(
      (m) => m.clinicId === clinicId && m.waMessageId === waMessageId
    );
    if (existing) {
      return { duplicate: true, message: { ...existing } };
    }

    const ts = timestampIso || new Date().toISOString();
    const now = new Date().toISOString();
    const conv = this._ensureConversation(clinicId, fromPhone, displayName, ts);

    const msg = {
      id: `msg_${crypto.randomBytes(8).toString('hex')}`,
      clinicId,
      conversationId: conv.id,
      waMessageId,
      clientMessageId: null,
      direction: 'in',
      type,
      text: text || '',
      mediaMeta: mediaMeta || undefined,
      timestamp: ts,
      updatedAt: now,
      status: 'delivered',
      errorReason: undefined,
    };

    this.messages.push(msg);
    conv.lastMessage = this._summarizeMessage(msg);
    if (Date.parse(ts) >= Date.parse(conv.lastMessageAt)) {
      conv.lastMessageAt = ts;
    }
    conv.unreadCount = (conv.unreadCount || 0) + 1;
    conv.updatedAt = now;

    this._persistMessages();
    this._persistConversations();
    return { duplicate: false, message: { ...msg } };
  }

  createOrGetOutgoingMessage(clinicId, { conversationId, toPhone, clientMessageId, type, text, mediaMeta, templateMeta }) {
    const existing = this.messages.find(
      (m) => m.clinicId === clinicId && m.clientMessageId && m.clientMessageId === clientMessageId
    );
    if (existing) {
      return { duplicate: true, message: { ...existing } };
    }

    let conv = null;
    if (conversationId) {
      conv = this.conversations.find(
        (c) => c.clinicId === clinicId && c.id === conversationId
      );
    }
    if (!conv && toPhone) {
      conv = this._ensureConversation(clinicId, toPhone, undefined, new Date().toISOString());
    }
    if (!conv) return { duplicate: false, message: null, error: 'CONVERSATION_NOT_FOUND' };

    const now = new Date().toISOString();
    const msg = {
      id: `msg_${crypto.randomBytes(8).toString('hex')}`,
      clinicId,
      conversationId: conv.id,
      waMessageId: null,
      clientMessageId,
      direction: 'out',
      type,
      text: text || '',
      mediaMeta: mediaMeta ? { ...mediaMeta } : undefined,
      templateMeta: templateMeta ? { ...templateMeta } : undefined,
      timestamp: now,
      updatedAt: now,
      status: 'sending',
      errorReason: undefined,
    };

    this.messages.push(msg);
    conv.lastMessage = this._summarizeMessage(msg);
    conv.lastMessageAt = now;
    conv.updatedAt = now;

    this._persistMessages();
    this._persistConversations();
    return { duplicate: false, message: { ...msg }, toPhone: conv.phone };
  }

  updateOutgoingAfterSend(clinicId, messageId, { waMessageId, status, errorReason, mediaMetaPatch }) {
    const msg = this.messages.find((m) => m.clinicId === clinicId && m.id === messageId);
    if (!msg) return null;
    const now = new Date().toISOString();
    if (waMessageId) msg.waMessageId = waMessageId;
    if (mediaMetaPatch && typeof mediaMetaPatch === 'object') {
      msg.mediaMeta = { ...(msg.mediaMeta || {}), ...mediaMetaPatch };
    }
    if (status && canAdvanceStatus(msg.status, status)) {
      msg.status = status;
    }
    if (errorReason !== undefined) {
      msg.errorReason = errorReason ? String(errorReason).slice(0, 180) : undefined;
    }
    msg.updatedAt = now;
    this._persistMessages();

    const conv = this.conversations.find(
      (c) => c.clinicId === clinicId && c.id === msg.conversationId
    );
    if (conv) {
      conv.updatedAt = now;
      this._persistConversations();
    }
    return { ...msg };
  }

  applyWebhookStatusUpdate(clinicId, { waMessageId, nextStatus, errorReason }) {
    const msg = this.messages.find(
      (m) => m.clinicId === clinicId && m.waMessageId === waMessageId
    );
    if (!msg) return { updated: false, reason: 'NOT_FOUND' };
    if (!canAdvanceStatus(msg.status, nextStatus)) {
      return { updated: false, reason: 'NO_REGRESSION' };
    }
    const now = new Date().toISOString();
    msg.status = nextStatus;
    if (nextStatus === 'failed' && errorReason) {
      msg.errorReason = String(errorReason).slice(0, 180);
    }
    msg.updatedAt = now;
    this._persistMessages();

    const conv = this.conversations.find(
      (c) => c.clinicId === clinicId && c.id === msg.conversationId
    );
    if (conv) {
      conv.updatedAt = now;
      this._persistConversations();
    }
    return { updated: true, messageId: msg.id, status: msg.status };
  }
}
