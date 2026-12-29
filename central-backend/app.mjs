import { execFileSync, spawn } from 'node:child_process';
import crypto from 'crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import express from 'express';
import ffmpegStatic from 'ffmpeg-static';
import multer from 'multer';
import {
  CentralStore,
  normalizeDigits,
  parseEncryptionKey,
  timingSafeEqualText,
} from './store.mjs';

const NUMERIC_ID_REGEX = /^\d{8,20}$/;
const CUSTOMER_SERVICE_WINDOW_MS = 24 * 60 * 60 * 1000;
const OUTSIDE_WINDOW_MESSAGE =
  'انقضت 24 ساعة على آخر رسالة من المريض؛ لا يمكن إرسال ملفات أو صوت. انتظر أن يراسلك أولاً.';

const MB = 1024 * 1024;
const DEFAULT_MAX_IMAGE_BYTES = 5 * MB;
const DEFAULT_MAX_VIDEO_BYTES = 16 * MB;
const DEFAULT_MAX_VOICE_BYTES = 16 * MB;
const DEFAULT_MAX_DOCUMENT_BYTES = 25 * MB;
const META_HARD_MAX_DOCUMENT_BYTES = 100 * MB;

const ALLOWED_IMAGE_MIMES = ['image/jpeg', 'image/png'];
const ALLOWED_VIDEO_MIMES = ['video/mp4', 'video/3gp', 'video/3gpp'];
const ALLOWED_VOICE_UPLOAD_MIMES = ['audio/ogg', 'audio/webm', 'audio/mp4'];
const ALLOWED_DOCUMENT_MIMES = [
  'text/plain',
  'application/pdf',
  'application/msword',
  'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  'application/vnd.ms-excel',
  'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
  'application/vnd.ms-powerpoint',
  'application/vnd.openxmlformats-officedocument.presentationml.presentation',
];

const MIME_TO_EXT = {
  'image/jpeg': '.jpg',
  'image/png': '.png',
  'video/mp4': '.mp4',
  'video/3gp': '.3gp',
  'video/3gpp': '.3gp',
  'audio/ogg': '.ogg',
  'audio/webm': '.webm',
  'audio/mp4': '.m4a',
  'audio/mpeg': '.mp3',
  'audio/aac': '.aac',
  'audio/amr': '.amr',
  'text/plain': '.txt',
  'application/pdf': '.pdf',
  'application/msword': '.doc',
  'application/vnd.openxmlformats-officedocument.wordprocessingml.document': '.docx',
  'application/vnd.ms-excel': '.xls',
  'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet': '.xlsx',
  'application/vnd.ms-powerpoint': '.ppt',
  'application/vnd.openxmlformats-officedocument.presentationml.presentation': '.pptx',
};

function normalizeMime(raw) {
  return String(raw || '')
    .split(';')[0]
    .trim()
    .toLowerCase();
}

function resolveDocumentMaxBytes(rawValue) {
  const parsed = Number(rawValue);
  if (!Number.isFinite(parsed) || parsed <= 0) return DEFAULT_MAX_DOCUMENT_BYTES;
  return Math.min(Math.floor(parsed), META_HARD_MAX_DOCUMENT_BYTES);
}

function sanitizeFilename(raw, fallbackExt = '') {
  const base = path.basename(String(raw || 'document').replace(/[\r\n\0]/g, '')).trim();
  const safe = base.replace(/[<>:"/\\|?*]/g, '_').slice(0, 140);
  if (safe) return safe;
  return `document${fallbackExt}`;
}

function hasPrefix(buf, bytes) {
  if (!Buffer.isBuffer(buf) || buf.length < bytes.length) return false;
  for (let i = 0; i < bytes.length; i++) {
    if (buf[i] !== bytes[i]) return false;
  }
  return true;
}

function hasFtypHeader(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 8) return false;
  return buf.subarray(4, 8).toString('ascii') === 'ftyp';
}

function matchesMagicBytes(buf, baseMime) {
  if (!Buffer.isBuffer(buf) || buf.length === 0) return false;
  switch (baseMime) {
    case 'image/jpeg':
      return hasPrefix(buf, [0xff, 0xd8, 0xff]);
    case 'image/png':
      return hasPrefix(buf, [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
    case 'video/mp4':
    case 'video/3gp':
    case 'video/3gpp':
    case 'audio/mp4':
      return hasFtypHeader(buf);
    case 'audio/ogg':
      return hasPrefix(buf, [0x4f, 0x67, 0x67, 0x53]); // OggS
    case 'audio/webm':
      return hasPrefix(buf, [0x1a, 0x45, 0xdf, 0xa3]); // EBML
    case 'audio/mpeg':
      return (
        hasPrefix(buf, [0x49, 0x44, 0x33]) || // ID3
        (buf.length >= 2 && buf[0] === 0xff && (buf[1] & 0xe0) === 0xe0)
      );
    case 'audio/aac':
      return (
        hasPrefix(buf, [0x41, 0x44, 0x49, 0x46]) || // ADIF
        (buf.length >= 2 && buf[0] === 0xff && (buf[1] & 0xf6) === 0xf0)
      );
    case 'audio/amr':
      return hasPrefix(buf, [0x23, 0x21, 0x41, 0x4d, 0x52]); // #!AMR
    case 'application/pdf':
      return hasPrefix(buf, [0x25, 0x50, 0x44, 0x46]); // %PDF
    case 'application/vnd.openxmlformats-officedocument.wordprocessingml.document':
    case 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet':
    case 'application/vnd.openxmlformats-officedocument.presentationml.presentation':
      return (
        hasPrefix(buf, [0x50, 0x4b, 0x03, 0x04]) ||
        hasPrefix(buf, [0x50, 0x4b, 0x05, 0x06]) ||
        hasPrefix(buf, [0x50, 0x4b, 0x07, 0x08])
      );
    case 'application/msword':
    case 'application/vnd.ms-excel':
    case 'application/vnd.ms-powerpoint':
      return hasPrefix(buf, [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]);
    case 'text/plain': {
      for (let i = 0; i < buf.length; i++) {
        if (buf[i] === 0x00) return false;
      }
      try {
        new TextDecoder('utf-8', { fatal: true }).decode(buf);
        return true;
      } catch {
        return false;
      }
    }
    default:
      return false;
  }
}

export function buildVoiceFfmpegArgs(inFile, outFile) {
  return [
    '-y',
    '-i', inFile,
    '-vn',
    '-ac', '1',
    '-af', 'asetpts=N/SR/TB',
    '-c:a', 'libopus',
    '-b:a', '32k',
    '-f', 'ogg',
    outFile,
  ];
}

function detectFfmpegWithLibopus() {
  const envPath = process.env.CENTRAL_FFMPEG_PATH
    ? String(process.env.CENTRAL_FFMPEG_PATH).trim()
    : '';
  const candidate = envPath || (typeof ffmpegStatic === 'string' ? ffmpegStatic : '');
  if (!candidate || !fs.existsSync(candidate)) {
    return null;
  }
  try {
    const out = execFileSync(candidate, ['-hide_banner', '-encoders'], {
      timeout: 5000,
      stdio: ['ignore', 'pipe', 'pipe'],
      encoding: 'utf8',
    });
    if (out && /\blibopus\b/.test(out)) {
      return candidate;
    }
    return null;
  } catch {
    return null;
  }
}

function runFfmpegToOggOpus(ffmpegBin, inputBuffer, inputExt) {
  const token = `${process.pid}_${Date.now()}_${crypto.randomBytes(8).toString('hex')}`;
  const safeExt = /^\.[a-z0-9]{1,8}$/i.test(inputExt) ? inputExt : '.bin';
  const inFile = path.join(os.tmpdir(), `wa_in_${token}${safeExt}`);
  const outFile = path.join(os.tmpdir(), `wa_out_${token}.ogg`);

  const cleanup = () => {
    try { if (fs.existsSync(inFile)) fs.unlinkSync(inFile); } catch { /* ignore */ }
    try { if (fs.existsSync(outFile)) fs.unlinkSync(outFile); } catch { /* ignore */ }
  };

  return new Promise((resolve, reject) => {
    try {
      fs.writeFileSync(inFile, inputBuffer, { mode: 0o600 });
    } catch (writeErr) {
      cleanup();
      return reject(writeErr);
    }

    let settled = false;
    const finish = (err, data) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      cleanup();
      if (err) reject(err);
      else resolve(data);
    };

    let proc;
    try {
      proc = spawn(ffmpegBin, buildVoiceFfmpegArgs(inFile, outFile), {
        stdio: ['ignore', 'ignore', 'pipe'],
        shell: false,
      });
    } catch (spawnErr) {
      return finish(spawnErr);
    }

    const timer = setTimeout(() => {
      try { proc.kill('SIGKILL'); } catch { /* ignore */ }
      finish(new Error('FFMPEG_TIMEOUT'));
    }, 30000);

    // استنزاف stderr دون تخزين أو تسجيل محتوى الملف
    proc.stderr?.on('data', () => {});

    proc.on('error', () => {
      finish(new Error('FFMPEG_CONVERSION_FAILED'));
    });

    proc.on('close', (code) => {
      if (settled) return;
      if (code !== 0) {
        return finish(new Error('FFMPEG_CONVERSION_FAILED'));
      }
      try {
        const converted = fs.readFileSync(outFile);
        if (!converted || converted.length === 0 || !hasPrefix(converted, [0x4f, 0x67, 0x67, 0x53])) {
          return finish(new Error('FFMPEG_INVALID_OUTPUT'));
        }
        return finish(null, converted);
      } catch (readErr) {
        return finish(readErr);
      }
    });
  });
}

function mapMediaInputType(rawType) {
  const t = String(rawType || '').trim().toLowerCase();
  if (t === 'image') return { uiType: 'image', metaType: 'image' };
  if (t === 'video') return { uiType: 'video', metaType: 'video' };
  if (t === 'file') return { uiType: 'file', metaType: 'document' };
  if (t === 'voice') return { uiType: 'voice', metaType: 'audio' };
  return null;
}

function getSafeMediaMetaForResponse(metaType, buffer, safeMime, safeFilename, caption = '') {
  if (metaType === 'document') {
    return {
      mime: safeMime,
      size: buffer.length,
      filename: safeFilename,
      ...(caption ? { caption } : {}),
    };
  }
  if (metaType === 'audio') {
    return {
      mime: safeMime,
      size: buffer.length,
      filename: safeFilename,
    };
  }
  return {
    mime: safeMime,
    size: buffer.length,
    filename: safeFilename,
    ...(caption ? { caption } : {}),
  };
}

function isMediaInlineAllowed(mime) {
  const base = normalizeMime(mime);
  return base.startsWith('image/') || base.startsWith('audio/') || base.startsWith('video/');
}

function sanitizeLogReason(reason, secrets = []) {
  let text = String(reason || '').slice(0, 160);
  for (const s of secrets) {
    if (s && typeof s === 'string' && s.length >= 6) {
      text = text.split(s).join('[REDACTED]');
    }
  }
  return text;
}

function defaultLogger(event, meta = {}) {
  // يسجّل الأحداث التقنية فقط (دون أسرار أو نصوص رسائل أو أرقام هواتف كاملة)
  const payload = {
    ts: new Date().toISOString(),
    event,
    ...meta,
  };
  console.log(JSON.stringify(payload));
}

function verifyWebhookSignature(rawBody, signatureHeader, appSecret) {
  if (!appSecret || !Buffer.isBuffer(rawBody) || typeof signatureHeader !== 'string') {
    return false;
  }
  const match = /^sha256=([0-9a-fA-F]{64})$/.exec(signatureHeader.trim());
  if (!match) return false;
  const expectedHex = crypto
    .createHmac('sha256', appSecret)
    .update(rawBody)
    .digest('hex');
  const providedBuf = Buffer.from(match[1].toLowerCase(), 'hex');
  const expectedBuf = Buffer.from(expectedHex.toLowerCase(), 'hex');
  if (providedBuf.length !== expectedBuf.length) return false;
  return crypto.timingSafeEqual(providedBuf, expectedBuf);
}

function extractIncomingMediaMeta(msg) {
  if (msg.type === 'image' && msg.image) {
    return {
      mediaId: msg.image.id,
      mime: msg.image.mime_type || 'image/jpeg',
      size: msg.image.file_size || undefined,
      caption: msg.image.caption || '',
      filename: undefined,
    };
  }
  if (msg.type === 'document' && msg.document) {
    return {
      mediaId: msg.document.id,
      mime: msg.document.mime_type || 'application/octet-stream',
      size: msg.document.file_size || undefined,
      caption: msg.document.caption || '',
      filename: msg.document.filename || 'document',
    };
  }
  if (msg.type === 'audio' && msg.audio) {
    return {
      mediaId: msg.audio.id,
      mime: msg.audio.mime_type || 'audio/ogg',
      size: msg.audio.file_size || undefined,
      caption: '',
      filename: undefined,
    };
  }
  if (msg.type === 'video' && msg.video) {
    return {
      mediaId: msg.video.id,
      mime: msg.video.mime_type || 'video/mp4',
      size: msg.video.file_size || undefined,
      caption: msg.video.caption || '',
      filename: undefined,
    };
  }
  return null;
}

function mapWaTypeToLocal(waType) {
  if (waType === 'image') return 'image';
  if (waType === 'document') return 'file';
  if (waType === 'audio') return 'voice';
  if (waType === 'video') return 'video';
  return 'text';
}

const INTERNATIONAL_PHONE_REGEX = /^[1-9]\d{7,14}$/;
const TEMPLATES_CACHE_TTL_MS = 5 * 60 * 1000;
const TEMPLATES_MAX_PAGES = 5;
const DEFAULT_TEMPLATE_MAX_PER_MINUTE = 20;

function resolveTemplateMaxPerMinute(rawValue) {
  const parsed = Number(rawValue);
  if (!Number.isFinite(parsed) || parsed <= 0) return DEFAULT_TEMPLATE_MAX_PER_MINUTE;
  return Math.floor(parsed);
}

function classifyMetaTemplate(raw) {
  const name = String(raw?.name || '').trim();
  const language = String(raw?.language || '').trim();
  const category = String(raw?.category || '').trim();
  const parameterFormat = String(raw?.parameter_format || 'POSITIONAL').trim().toUpperCase();
  const components = Array.isArray(raw?.components) ? raw.components : [];
  const bodyComp = components.find((c) => String(c?.type || '').toUpperCase() === 'BODY');
  const headerComp = components.find((c) => String(c?.type || '').toUpperCase() === 'HEADER');
  const buttonsComp = components.find((c) => String(c?.type || '').toUpperCase() === 'BUTTONS');
  const bodyText = typeof bodyComp?.text === 'string' ? bodyComp.text : '';

  const unsupported = (reason) => ({
    name,
    language,
    category,
    bodyText,
    variableCount: 0,
    supported: false,
    unsupportedReason: reason,
  });

  if (!name || !language) {
    return unsupported('بيانات القالب غير مكتملة.');
  }

  if (parameterFormat === 'NAMED') {
    return unsupported('المتغيرات المسمّاة (named) غير مدعومة حالياً.');
  }
  if (parameterFormat !== 'POSITIONAL') {
    return unsupported('صيغة المتغيرات غير مدعومة حالياً.');
  }

  // رفض المكونات الخاصة المعقّدة
  for (const c of components) {
    const t = String(c?.type || '').toUpperCase();
    if (t && !['HEADER', 'BODY', 'FOOTER', 'BUTTONS'].includes(t)) {
      return unsupported('نوع مكوّن القالب غير مدعوم حالياً.');
    }
  }

  if (headerComp) {
    const fmt = String(headerComp.format || 'TEXT').toUpperCase();
    if (fmt !== 'TEXT') {
      return unsupported('رأس القالب من نوع وسائط أو موقع غير مدعوم حالياً.');
    }
    const headerText = typeof headerComp.text === 'string' ? headerComp.text : '';
    if (/\{\{[^}]+\}\}/.test(headerText)) {
      return unsupported('رأس القالب يحتوي على متغيرات غير مدعومة حالياً.');
    }
  }

  if (buttonsComp && Array.isArray(buttonsComp.buttons)) {
    for (const btn of buttonsComp.buttons) {
      const btnType = String(btn?.type || '').toUpperCase();
      const btnUrl = typeof btn?.url === 'string' ? btn.url : '';
      const hasExample = btn?.example !== undefined && btn?.example !== null;
      if (btnType === 'URL' && (/\{\{[^}]+\}\}/.test(btnUrl) || hasExample)) {
        return unsupported('يحتوي القالب على زر برابط متغيّر غير مدعوم حالياً.');
      }
      if (btnType === 'COPY_CODE' || btnType === 'FLOW' || btnType === 'MPM' || btnType === 'CATALOG' || hasExample) {
        return unsupported('يحتوي القالب على زر تفاعلي أو متغيّر غير مدعوم حالياً.');
      }
    }
  }

  if (!bodyComp || typeof bodyComp.text !== 'string') {
    return unsupported('القالب لا يحتوي على نص أساسي (BODY).');
  }

  const tokenMatches = Array.from(bodyText.matchAll(/\{\{([^}]*)\}\}/g));
  const indices = new Set();
  for (const match of tokenMatches) {
    const inner = String(match[1] || '').trim();
    if (!/^[1-9]\d*$/.test(inner)) {
      return unsupported('يحتوي نص القالب على متغيرات مسمّاة أو غير صالحة.');
    }
    indices.add(Number(inner));
  }

  const sorted = Array.from(indices).sort((a, b) => a - b);
  for (let i = 0; i < sorted.length; i++) {
    if (sorted[i] !== i + 1) {
      return unsupported('متغيرات نص القالب غير متسلسلة (يجب أن تبدأ من {{1}} بالتسلسل).');
    }
  }

  return {
    name,
    language,
    category,
    bodyText,
    variableCount: sorted.length,
    supported: true,
  };
}

function validateTemplateVariableValue(val) {
  if (typeof val !== 'string') return false;
  if (val.length > 200) return false;
  if (val.trim().length === 0) return false;
  if (/[\r\n\t]/.test(val)) return false;
  if (/ {5,}/.test(val)) return false;
  return true;
}

function renderTemplateBody(bodyText, variables) {
  return String(bodyText || '').replace(/\{\{([1-9]\d*)\}\}/g, (_match, rawIdx) => {
    const idx = Number(rawIdx) - 1;
    return variables[idx] !== undefined ? variables[idx] : _match;
  });
}

const TEMPLATES_ALL_CACHE_TTL_MS = 2 * 60 * 1000;
const DEFAULT_TEMPLATE_CREATE_MAX_PER_HOUR = 20;
const TEMPLATE_NAME_REGEX = /^[a-z0-9_]{1,512}$/;
const ALLOWED_CREATE_TEMPLATE_CATEGORIES = new Set(['UTILITY', 'MARKETING']);
const SUPPORTED_TEMPLATE_LANGUAGES = new Set([
  'ar',
  'ar_EG',
  'ar_AE',
  'ar_LB',
  'ar_MA',
  'ar_QA',
  'fr',
  'en',
  'en_US',
  'en_GB',
  'en_AU',
  'en_AE',
  'en_IN',
]);
const TEMPLATE_HEADER_MAX_LEN = 60;
const TEMPLATE_BODY_MAX_LEN = 1024;
const TEMPLATE_FOOTER_MAX_LEN = 60;
const TEMPLATE_BUTTON_TEXT_MAX_LEN = 25;
const TEMPLATE_BUTTON_URL_MAX_LEN = 2000;
const TEMPLATE_BUTTON_PHONE_MAX_LEN = 20;
const TEMPLATE_MAX_BUTTONS = 10;
const TEMPLATE_BUTTON_PHONE_REGEX = /^\+[1-9]\d{7,14}$/;

function resolveTemplateCreateMaxPerHour(rawValue) {
  const parsed = Number(rawValue);
  if (!Number.isFinite(parsed) || parsed <= 0) return DEFAULT_TEMPLATE_CREATE_MAX_PER_HOUR;
  return Math.floor(parsed);
}

function mapRawMetaTemplateToDetail(raw) {
  const classified = classifyMetaTemplate(raw);
  const components = Array.isArray(raw?.components) ? raw.components : [];
  const headerComp = components.find((c) => String(c?.type || '').toUpperCase() === 'HEADER');
  const footerComp = components.find((c) => String(c?.type || '').toUpperCase() === 'FOOTER');
  const buttonsComp = components.find((c) => String(c?.type || '').toUpperCase() === 'BUTTONS');

  const headerText =
    headerComp && String(headerComp.format || 'TEXT').toUpperCase() === 'TEXT' && typeof headerComp.text === 'string'
      ? headerComp.text
      : undefined;
  const footerText = footerComp && typeof footerComp.text === 'string' ? footerComp.text : undefined;
  const buttons =
    buttonsComp && Array.isArray(buttonsComp.buttons)
      ? buttonsComp.buttons.map((b) => ({
          type: String(b?.type || '').toUpperCase(),
          text: typeof b?.text === 'string' ? b.text : '',
          ...(typeof b?.url === 'string' ? { url: b.url } : {}),
          ...(typeof b?.phone_number === 'string' ? { phoneNumber: b.phone_number } : {}),
        }))
      : [];

  const rawRejected = typeof raw?.rejected_reason === 'string' ? raw.rejected_reason.trim() : '';
  const rejectedReason = rawRejected && rawRejected.toUpperCase() !== 'NONE' ? rawRejected : undefined;

  let createdTime;
  if (typeof raw?.created_time === 'string' && raw.created_time.trim()) {
    createdTime = raw.created_time.trim();
  } else if (typeof raw?.created_time === 'number' && Number.isFinite(raw.created_time)) {
    createdTime = new Date(raw.created_time * (raw.created_time < 1e12 ? 1000 : 1)).toISOString();
  }

  return {
    id: raw?.id !== undefined && raw?.id !== null ? String(raw.id) : '',
    name: classified.name,
    status: raw?.status !== undefined && raw?.status !== null ? String(raw.status) : 'UNKNOWN',
    category: classified.category,
    language: classified.language,
    bodyText: classified.bodyText,
    ...(headerText !== undefined ? { headerText } : {}),
    ...(footerText !== undefined ? { footerText } : {}),
    buttons,
    variableCount: classified.variableCount,
    supported: classified.supported,
    ...(classified.unsupportedReason ? { unsupportedReason: classified.unsupportedReason } : {}),
    ...(rejectedReason ? { rejectedReason } : {}),
    ...(createdTime ? { createdTime } : {}),
  };
}

function validateAndBuildCreateTemplatePayload(body) {
  const fail = (code, message) => ({ ok: false, status: 400, code, message });
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return fail('INVALID_PAYLOAD', 'صيغة بيانات القالب غير صالحة.');
  }

  const name = typeof body.name === 'string' ? body.name.trim() : '';
  if (!TEMPLATE_NAME_REGEX.test(name)) {
    return fail(
      'INVALID_TEMPLATE_NAME',
      'اسم القالب غير صالح: يجب أن يحتوي على أحرف إنجليزية صغيرة وأرقام وشرطة سفلية (_) فقط وبحد أقصى 512 حرفاً.'
    );
  }

  const language = typeof body.language === 'string' ? body.language.trim() : '';
  if (!SUPPORTED_TEMPLATE_LANGUAGES.has(language)) {
    return fail(
      'UNSUPPORTED_LANGUAGE',
      'رمز اللغة غير مدعوم. اختر لغة رسمية معتمدة من القائمة (العربية، الفرنسية، أو الإنجليزية).'
    );
  }

  const category = typeof body.category === 'string' ? body.category.trim().toUpperCase() : '';
  if (!ALLOWED_CREATE_TEMPLATE_CATEGORIES.has(category)) {
    return fail(
      'INVALID_CATEGORY',
      'تصنيف القالب غير مسموح. يُسمح فقط بـ UTILITY أو MARKETING في هذه المرحلة.'
    );
  }

  const allowCategoryChange = body.allowCategoryChange === true;

  // Optional text header (no variables)
  const components = [];
  if (body.header !== undefined && body.header !== null) {
    if (typeof body.header !== 'object' || Array.isArray(body.header)) {
      return fail('INVALID_HEADER', 'صيغة رأس القالب غير صالحة.');
    }
    const headerText = typeof body.header.text === 'string' ? body.header.text.trim() : '';
    if (headerText) {
      if (headerText.length > TEMPLATE_HEADER_MAX_LEN) {
        return fail('INVALID_HEADER', `رأس القالب يتجاوز الحد الأقصى (${TEMPLATE_HEADER_MAX_LEN} حرفاً).`);
      }
      if (/\{\{[^}]*\}\}/.test(headerText) || headerText.includes('{{') || headerText.includes('}}')) {
        return fail('INVALID_HEADER', 'رأس القالب لا يجب أن يحتوي على متغيرات في هذه المرحلة.');
      }
      components.push({
        type: 'HEADER',
        format: 'TEXT',
        text: headerText,
      });
    }
  }

  // Required body
  if (!body.body || typeof body.body !== 'object' || Array.isArray(body.body)) {
    return fail('INVALID_BODY', 'نص القالب الأساسي (BODY) مطلوب.');
  }
  const bodyText = typeof body.body.text === 'string' ? body.body.text.trim() : '';
  if (!bodyText) {
    return fail('INVALID_BODY', 'نص القالب الأساسي لا يمكن أن يكون فارغاً.');
  }
  if (bodyText.length > TEMPLATE_BODY_MAX_LEN) {
    return fail('INVALID_BODY', `نص القالب الأساسي يتجاوز الحد الأقصى (${TEMPLATE_BODY_MAX_LEN} حرفاً).`);
  }

  // Detect broken braces
  const strippedValidTokens = bodyText.replace(/\{\{[1-9]\d*\}\}/g, '');
  if (strippedValidTokens.includes('{{') || strippedValidTokens.includes('}}')) {
    return fail(
      'INVALID_BODY_VARIABLES',
      'صيغة المتغيرات في نص القالب غير صالحة. استخدم الصيغة الموضعية مثل {{1}} و {{2}} فقط.'
    );
  }

  const matches = Array.from(bodyText.matchAll(/\{\{([1-9]\d*)\}\}/g));
  const indices = matches.map((m) => Number(m[1]));
  const uniqueIndices = new Set(indices);
  if (indices.length !== uniqueIndices.size) {
    return fail('INVALID_BODY_VARIABLES', 'يوجد تكرار غير صالح لأحد المتغيرات في نص القالب.');
  }
  const sorted = Array.from(uniqueIndices).sort((a, b) => a - b);
  for (let i = 0; i < sorted.length; i++) {
    if (sorted[i] !== i + 1) {
      return fail(
        'INVALID_BODY_VARIABLES',
        'ترقيم المتغيرات في نص القالب يجب أن يكون متسلسلاً بدءاً من {{1}} دون فجوات.'
      );
    }
  }

  const variableCount = sorted.length;
  if (variableCount > 0) {
    // Reject leading or trailing variable (with optional trailing punctuation check? Keep exact Meta leading/trailing check)
    if (/^\{\{[1-9]\d*\}\}/.test(bodyText)) {
      return fail('INVALID_BODY_VARIABLES', 'لا يجوز أن يبدأ نص القالب بمتغير. أضف نصاً ثابتاً قبله.');
    }
    if (/\{\{[1-9]\d*\}\}$/.test(bodyText)) {
      return fail('INVALID_BODY_VARIABLES', 'لا يجوز أن ينتهي نص القالب بمتغير. أضف نصاً ثابتاً بعده.');
    }
    const staticText = bodyText.replace(/\{\{[1-9]\d*\}\}/g, ' ').replace(/\s+/g, ' ').trim();
    const staticWords = staticText ? staticText.split(' ').filter((w) => w.length > 0).length : 0;
    const staticChars = staticText.replace(/\s/g, '').length;
    if (staticWords < variableCount || staticChars < variableCount * 5) {
      return fail(
        'TOO_MANY_VARIABLES',
        'عدد المتغيرات كبير جداً مقارنة بطول النص الثابت. أضف نصاً توضيحياً كافياً حول المتغيرات.'
      );
    }
  }

  const rawExamples = body.body.examples === undefined ? [] : body.body.examples;
  if (!Array.isArray(rawExamples)) {
    return fail('INVALID_BODY_EXAMPLES', 'صيغة أمثلة المتغيرات غير صالحة.');
  }
  if (rawExamples.length !== variableCount) {
    return fail(
      'INVALID_BODY_EXAMPLES',
      `عدد أمثلة المتغيرات (${rawExamples.length}) يجب أن يساوي عدد المتغيرات في النص (${variableCount}).`
    );
  }
  const cleanExamples = [];
  for (let i = 0; i < rawExamples.length; i++) {
    const val = rawExamples[i];
    if (!validateTemplateVariableValue(val)) {
      return fail(
        'INVALID_BODY_EXAMPLES',
        `مثال المتغير {{${i + 1}}} غير صالح: يجب أن يكون نصاً غير فارغ بطول 200 حرف كحد أقصى وبلا سطر جديد أو tab أو أكثر من 4 مسافات متتالية.`
      );
    }
    cleanExamples.push(val);
  }

  const bodyComponent = {
    type: 'BODY',
    text: bodyText,
    ...(variableCount > 0 ? { example: { body_text: [cleanExamples] } } : {}),
  };
  components.push(bodyComponent);

  // Optional footer (no variables)
  if (body.footer !== undefined && body.footer !== null) {
    if (typeof body.footer !== 'object' || Array.isArray(body.footer)) {
      return fail('INVALID_FOOTER', 'صيغة التذييل غير صالحة.');
    }
    const footerText = typeof body.footer.text === 'string' ? body.footer.text.trim() : '';
    if (footerText) {
      if (footerText.length > TEMPLATE_FOOTER_MAX_LEN) {
        return fail('INVALID_FOOTER', `تذييل القالب يتجاوز الحد الأقصى (${TEMPLATE_FOOTER_MAX_LEN} حرفاً).`);
      }
      if (/\{\{[^}]*\}\}/.test(footerText) || footerText.includes('{{') || footerText.includes('}}')) {
        return fail('INVALID_FOOTER', 'تذييل القالب لا يجب أن يحتوي على متغيرات.');
      }
      components.push({
        type: 'FOOTER',
        text: footerText,
      });
    }
  }

  // Optional buttons (max 10)
  if (body.buttons !== undefined && body.buttons !== null) {
    if (!Array.isArray(body.buttons)) {
      return fail('INVALID_BUTTONS', 'صيغة الأزرار غير صالحة.');
    }
    if (body.buttons.length > TEMPLATE_MAX_BUTTONS) {
      return fail('INVALID_BUTTONS', `الحد الأقصى لعدد الأزرار هو ${TEMPLATE_MAX_BUTTONS}.`);
    }
    if (body.buttons.length > 0) {
      const builtButtons = [];
      for (let i = 0; i < body.buttons.length; i++) {
        const btn = body.buttons[i];
        if (!btn || typeof btn !== 'object' || Array.isArray(btn)) {
          return fail('INVALID_BUTTONS', `الزر رقم ${i + 1} غير صالح.`);
        }
        const btnType = typeof btn.type === 'string' ? btn.type.trim().toUpperCase() : '';
        const btnText = typeof btn.text === 'string' ? btn.text.trim() : '';
        if (!btnText || btnText.length > TEMPLATE_BUTTON_TEXT_MAX_LEN) {
          return fail(
            'INVALID_BUTTONS',
            `نص الزر رقم ${i + 1} مطلوب ويجب ألا يتجاوز ${TEMPLATE_BUTTON_TEXT_MAX_LEN} حرفاً.`
          );
        }
        if (btnType === 'QUICK_REPLY') {
          builtButtons.push({ type: 'QUICK_REPLY', text: btnText });
        } else if (btnType === 'PHONE_NUMBER') {
          const rawPhone = typeof btn.phoneNumber === 'string' ? btn.phoneNumber.trim().replace(/[\s\-().]/g, '') : '';
          const normalizedPhone = rawPhone.startsWith('+') ? rawPhone : rawPhone ? `+${rawPhone}` : '';
          if (
            !normalizedPhone ||
            normalizedPhone.length > TEMPLATE_BUTTON_PHONE_MAX_LEN ||
            !TEMPLATE_BUTTON_PHONE_REGEX.test(normalizedPhone)
          ) {
            return fail(
              'INVALID_BUTTONS',
              `رقم الهاتف في الزر رقم ${i + 1} غير صالح. استخدم الصيغة الدولية مثل +213550112233.`
            );
          }
          builtButtons.push({
            type: 'PHONE_NUMBER',
            text: btnText,
            phone_number: normalizedPhone,
          });
        } else if (btnType === 'URL') {
          const rawUrl = typeof btn.url === 'string' ? btn.url.trim() : '';
          if (!rawUrl || rawUrl.length > TEMPLATE_BUTTON_URL_MAX_LEN) {
            return fail('INVALID_BUTTONS', `رابط الزر رقم ${i + 1} مطلوب ويجب ألا يتجاوز ${TEMPLATE_BUTTON_URL_MAX_LEN} حرفاً.`);
          }
          if (/\{\{[^}]*\}\}/.test(rawUrl) || rawUrl.includes('{{') || rawUrl.includes('}}')) {
            return fail('INVALID_BUTTONS', `رابط الزر رقم ${i + 1} لا يجب أن يحتوي على متغيرات في هذه المرحلة.`);
          }
          let parsedUrl;
          try {
            parsedUrl = new URL(rawUrl);
          } catch {
            return fail('INVALID_BUTTONS', `رابط الزر رقم ${i + 1} غير صالح.`);
          }
          if (parsedUrl.protocol !== 'https:') {
            return fail('INVALID_BUTTONS', `رابط الزر رقم ${i + 1} يجب أن يبدأ بـ https:// فقط.`);
          }
          builtButtons.push({
            type: 'URL',
            text: btnText,
            url: rawUrl,
          });
        } else {
          return fail('INVALID_BUTTONS', `نوع الزر رقم ${i + 1} غير مدعوم. يُسمح فقط بـ QUICK_REPLY أو PHONE_NUMBER أو URL.`);
        }
      }
      components.push({
        type: 'BUTTONS',
        buttons: builtButtons,
      });
    }
  }

  return {
    ok: true,
    name,
    payload: {
      name,
      language,
      category,
      parameter_format: 'POSITIONAL',
      allow_category_change: allowCategoryChange,
      components,
    },
  };
}

function mapMetaTemplateCreateError(httpStatus, metaErrorObj, secrets = []) {
  const errCode = metaErrorObj?.code;
  const errSubcode = metaErrorObj?.error_subcode;
  const rawMessage = String(metaErrorObj?.error_user_msg || metaErrorObj?.message || `META_HTTP_${httpStatus}`);
  const cleanReason = sanitizeLogReason(rawMessage, secrets);
  const lower = rawMessage.toLowerCase();

  let message = cleanReason;
  let code = 'META_TEMPLATE_CREATE_FAILED';

  if (errCode === 190) {
    code = 'INVALID_META_TOKEN';
    message = 'رمز الوصول (Access Token) منتهي الصلاحية أو غير صالح. يرجى تحديث بيانات الربط.';
  } else if (errCode === 10 || errCode === 200 || lower.includes('whatsapp_business_management') || lower.includes('permission')) {
    code = 'META_PERMISSION_DENIED';
    message = 'الرمز المستخدم لا يملك صلاحية whatsapp_business_management اللازمة لإنشاء القوالب.';
  } else if (errSubcode === 2388024 || errSubcode === 2388023 || lower.includes('already exists')) {
    code = 'TEMPLATE_DUPLICATE';
    message = 'يوجد قالب آخر بنفس الاسم واللغة في حساب WhatsApp Business الخاص بالعيادة.';
  } else if (errSubcode === 2388019 || errCode === 4 || errCode === 17 || errCode === 80007 || lower.includes('limit exceeded') || lower.includes('rate limit')) {
    code = 'META_RATE_LIMIT';
    message = 'تم تجاوز حد إنشاء القوالب المسموح من Meta في الحساب حالياً. حاول مرة أخرى لاحقاً.';
  } else if (
    errSubcode === 2388047 ||
    errSubcode === 2388072 ||
    errSubcode === 2388293 ||
    errSubcode === 2388299 ||
    errCode === 132007 ||
    lower.includes('policy') ||
    lower.includes('violat')
  ) {
    code = 'TEMPLATE_POLICY_VIOLATION';
    message = `رفضت Meta محتوى أو تنسيق القالب لمخالفة سياساتها: ${cleanReason}`;
  }

  return {
    code,
    message,
    reason: cleanReason,
    ...(errCode !== undefined ? { metaCode: errCode } : {}),
    ...(errSubcode !== undefined ? { metaSubcode: errSubcode } : {}),
  };
}

export function createCentralApp(config = {}) {
  const {
    dataDir = process.env.CENTRAL_DATA_DIR,
    adminToken = process.env.CENTRAL_ADMIN_TOKEN,
    encryptionKeyHex = process.env.CENTRAL_ENCRYPTION_KEY,
    metaAppSecret = process.env.META_APP_SECRET,
    verifyToken = process.env.WHATSAPP_VERIFY_TOKEN,
    graphApiVersion = process.env.WHATSAPP_GRAPH_API_VERSION,
    graphApiBaseUrl = process.env.GRAPH_API_BASE_URL || 'https://graph.facebook.com',
    maxDocumentBytes = process.env.WHATSAPP_MAX_DOCUMENT_BYTES,
    templateMaxPerMinute = process.env.WHATSAPP_TEMPLATE_MAX_PER_MINUTE,
    templateCreateMaxPerHour = process.env.WHATSAPP_TEMPLATE_CREATE_MAX_PER_HOUR,
    convertToOggOpus,
    voiceConversionAvailable,
    logger = defaultLogger,
    fetchImpl = fetch,
  } = config;

  if (!dataDir || !String(dataDir).trim()) {
    throw new Error('CENTRAL_DATA_DIR مفقود: يرجى تحديد مجلد بيانات الخادم المركزي.');
  }

  const encryptionKey = parseEncryptionKey(encryptionKeyHex);
  const store = new CentralStore(dataDir, encryptionKey);
  const cleanGraphBase = String(graphApiBaseUrl).replace(/\/+$/, '');
  const cleanGraphVersion = graphApiVersion ? String(graphApiVersion).trim().replace(/^\/+|\/+$/g, '') : '';

  const resolvedDocMaxBytes = resolveDocumentMaxBytes(maxDocumentBytes);
  const maxOverallUploadBytes = Math.max(
    DEFAULT_MAX_IMAGE_BYTES,
    DEFAULT_MAX_VIDEO_BYTES,
    DEFAULT_MAX_VOICE_BYTES,
    resolvedDocMaxBytes
  );
  const mediaUpload = multer({
    storage: multer.memoryStorage(),
    limits: { fileSize: maxOverallUploadBytes, files: 1, fields: 10 },
  });

  const detectedFfmpegBin =
    typeof convertToOggOpus === 'function' ? null : detectFfmpegWithLibopus();
  const isVoiceConversionEnabled =
    typeof voiceConversionAvailable === 'boolean'
      ? voiceConversionAvailable
      : typeof convertToOggOpus === 'function'
        ? true
        : Boolean(detectedFfmpegBin);

  const convertVoiceBuffer = async (buffer, inputExt) => {
    if (typeof convertToOggOpus === 'function') {
      return convertToOggOpus(buffer, inputExt);
    }
    if (!detectedFfmpegBin) {
      const err = new Error('VOICE_CONVERSION_UNAVAILABLE');
      err.code = 'VOICE_CONVERSION_UNAVAILABLE';
      throw err;
    }
    return runFfmpegToOggOpus(detectedFfmpegBin, buffer, inputExt);
  };

  const capabilitiesPayload = {
    media: {
      image: true,
      video: true,
      file: true,
      voice: isVoiceConversionEnabled,
    },
    voiceConversion: isVoiceConversionEnabled,
    limits: {
      imageBytes: DEFAULT_MAX_IMAGE_BYTES,
      videoBytes: DEFAULT_MAX_VIDEO_BYTES,
      audioBytes: DEFAULT_MAX_VOICE_BYTES,
      documentBytes: resolvedDocMaxBytes,
    },
    allowedDocumentMimes: ALLOWED_DOCUMENT_MIMES,
  };

  const resolvedTemplateMaxPerMin = resolveTemplateMaxPerMinute(templateMaxPerMinute);
  const resolvedTemplateCreateMaxPerHour = resolveTemplateCreateMaxPerHour(templateCreateMaxPerHour);
  const templatesCache = new Map(); // clinicId -> { templates, fetchedAt, expiresAt }
  const templatesAllCache = new Map(); // clinicId -> { templates, fetchedAt, expiresAt }
  const templateRateBuckets = new Map(); // clinicId -> number[] (timestamps in ms)
  const templateCreateRateBuckets = new Map(); // clinicId -> number[] (timestamps in ms)

  const invalidateTemplateCaches = (clinicId) => {
    templatesCache.delete(clinicId);
    templatesAllCache.delete(clinicId);
  };

  const checkTemplateRateLimit = (clinicId) => {
    const now = Date.now();
    const cutoff = now - 60_000;
    const list = (templateRateBuckets.get(clinicId) || []).filter((ts) => ts > cutoff);
    if (list.length >= resolvedTemplateMaxPerMin) {
      templateRateBuckets.set(clinicId, list);
      return false;
    }
    list.push(now);
    templateRateBuckets.set(clinicId, list);
    return true;
  };

  const checkTemplateCreateRateLimit = (clinicId) => {
    const now = Date.now();
    const cutoff = now - 60 * 60_000;
    const list = (templateCreateRateBuckets.get(clinicId) || []).filter((ts) => ts > cutoff);
    if (list.length >= resolvedTemplateCreateMaxPerHour) {
      templateCreateRateBuckets.set(clinicId, list);
      return false;
    }
    list.push(now);
    templateCreateRateBuckets.set(clinicId, list);
    return true;
  };

  const fetchApprovedTemplatesForClinic = async (clinicId, creds, { forceRefresh = false } = {}) => {
    const cached = templatesCache.get(clinicId);
    if (!forceRefresh && cached && cached.expiresAt > Date.now()) {
      return { templates: cached.templates, cached: true, fetchedAt: cached.fetchedAt };
    }

    const allTemplates = [];
    let afterCursor = null;
    let pagesFetched = 0;

    while (pagesFetched < TEMPLATES_MAX_PAGES) {
      const qs = new URLSearchParams({
        fields: 'name,status,category,language,components,parameter_format',
        status: 'APPROVED',
        limit: '100',
      });
      if (afterCursor) qs.set('after', afterCursor);

      const url = buildGraphUrl(`${encodeURIComponent(creds.businessAccountId)}/message_templates?${qs.toString()}`);
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 12000);
      let resp;
      let data;
      try {
        resp = await fetchImpl(url, {
          method: 'GET',
          headers: { Authorization: `Bearer ${creds.accessToken}` },
          signal: controller.signal,
        });
        data = await resp.json().catch(() => ({}));
      } catch (err) {
        const reason = sanitizeLogReason(
          err?.name === 'AbortError' ? 'TEMPLATES_TIMEOUT' : 'TEMPLATES_UNREACHABLE',
          [creds.accessToken]
        );
        const wrapped = new Error(reason);
        wrapped.code = 'TEMPLATES_FETCH_FAILED';
        throw wrapped;
      } finally {
        clearTimeout(timer);
      }

      if (!resp.ok || !Array.isArray(data?.data)) {
        const reason = sanitizeLogReason(
          data?.error?.message || `META_TEMPLATES_HTTP_${resp.status}`,
          [creds.accessToken]
        );
        const wrapped = new Error(reason);
        wrapped.code = 'TEMPLATES_FETCH_FAILED';
        wrapped.httpStatus = resp.status;
        throw wrapped;
      }

      for (const rawTpl of data.data) {
        if (String(rawTpl?.status || '').toUpperCase() === 'APPROVED') {
          allTemplates.push(classifyMetaTemplate(rawTpl));
        }
      }

      pagesFetched++;
      const nextAfter = data?.paging?.cursors?.after;
      const hasNext = Boolean(data?.paging?.next && nextAfter);
      if (!hasNext) break;
      afterCursor = String(nextAfter);
    }

    const fetchedAt = new Date().toISOString();
    templatesCache.set(clinicId, {
      templates: allTemplates,
      fetchedAt,
      expiresAt: Date.now() + TEMPLATES_CACHE_TTL_MS,
    });
    return { templates: allTemplates, cached: false, fetchedAt };
  };

  const fetchAllTemplatesForClinic = async (clinicId, creds, { forceRefresh = false } = {}) => {
    const cached = templatesAllCache.get(clinicId);
    if (!forceRefresh && cached && cached.expiresAt > Date.now()) {
      return { templates: cached.templates, cached: true, fetchedAt: cached.fetchedAt };
    }

    const allTemplates = [];
    let afterCursor = null;
    let pagesFetched = 0;

    while (pagesFetched < TEMPLATES_MAX_PAGES) {
      const qs = new URLSearchParams({
        fields: 'id,name,status,category,language,components,parameter_format,rejected_reason',
        limit: '100',
      });
      if (afterCursor) qs.set('after', afterCursor);

      const url = buildGraphUrl(`${encodeURIComponent(creds.businessAccountId)}/message_templates?${qs.toString()}`);
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 12000);
      let resp;
      let data;
      try {
        resp = await fetchImpl(url, {
          method: 'GET',
          headers: { Authorization: `Bearer ${creds.accessToken}` },
          signal: controller.signal,
        });
        data = await resp.json().catch(() => ({}));
      } catch (err) {
        const reason = sanitizeLogReason(
          err?.name === 'AbortError' ? 'TEMPLATES_TIMEOUT' : 'TEMPLATES_UNREACHABLE',
          [creds.accessToken]
        );
        const wrapped = new Error(reason);
        wrapped.code = 'TEMPLATES_FETCH_FAILED';
        throw wrapped;
      } finally {
        clearTimeout(timer);
      }

      if (!resp.ok || !Array.isArray(data?.data)) {
        const reason = sanitizeLogReason(
          data?.error?.message || `META_TEMPLATES_HTTP_${resp.status}`,
          [creds.accessToken]
        );
        const wrapped = new Error(reason);
        wrapped.code = 'TEMPLATES_FETCH_FAILED';
        wrapped.httpStatus = resp.status;
        throw wrapped;
      }

      for (const rawTpl of data.data) {
        allTemplates.push(mapRawMetaTemplateToDetail(rawTpl));
      }

      pagesFetched++;
      const nextAfter = data?.paging?.cursors?.after;
      const hasNext = Boolean(data?.paging?.next && nextAfter);
      if (!hasNext) break;
      afterCursor = String(nextAfter);
    }

    const fetchedAt = new Date().toISOString();
    templatesAllCache.set(clinicId, {
      templates: allTemplates,
      fetchedAt,
      expiresAt: Date.now() + TEMPLATES_ALL_CACHE_TTL_MS,
    });
    return { templates: allTemplates, cached: false, fetchedAt };
  };

  const checkCustomerServiceWindow = (clinicId, conversationId, toPhone) => {
    let targetConvId = conversationId ? String(conversationId) : null;
    if (!targetConvId && toPhone) {
      const norm = normalizeDigits(String(toPhone));
      const convs = store.listConversations(clinicId);
      const matched = convs.find((c) => normalizeDigits(c.phone) === norm);
      targetConvId = matched ? matched.id : null;
    }
    if (!targetConvId) {
      return { open: false, missingConversation: !conversationId ? false : true };
    }
    const conv = store.getConversation(clinicId, targetConvId);
    if (!conv) {
      return { open: false, missingConversation: true };
    }
    const lastInMs = store.getLastIncomingTimestampMs(clinicId, conv.id);
    if (lastInMs === null || Date.now() - lastInMs > CUSTOMER_SERVICE_WINDOW_MS) {
      return { open: false, missingConversation: false };
    }
    return { open: true, conversationId: conv.id, toPhone: conv.phone };
  };

  const buildGraphUrl = (pathSuffix) => {
    if (!cleanGraphVersion) {
      const err = new Error('WHATSAPP_GRAPH_API_VERSION غير مضبوط على الخادم المركزي.');
      err.code = 'GRAPH_VERSION_MISSING';
      throw err;
    }
    return `${cleanGraphBase}/${cleanGraphVersion}/${pathSuffix.replace(/^\/+/, '')}`;
  };

  const app = express();
  app.disable('x-powered-by');

  // === Webhook Verification & Ingestion (RAW body before JSON parser) ===
  app.get('/webhooks/whatsapp', (req, res) => {
    const mode = String(req.query['hub.mode'] || '');
    const token = String(req.query['hub.verify_token'] || '');
    const challenge = String(req.query['hub.challenge'] || '');

    if (!verifyToken) {
      logger('WEBHOOK_VERIFY', { result: 'NOT_CONFIGURED' });
      return res.status(503).send('Verify token not configured');
    }

    if (mode === 'subscribe' && timingSafeEqualText(token, verifyToken)) {
      logger('WEBHOOK_VERIFY', { result: 'OK' });
      return res.status(200).type('text/plain').send(challenge);
    }

    logger('WEBHOOK_VERIFY', { result: 'DENIED' });
    return res.status(403).send('Forbidden');
  });

  app.post(
    '/webhooks/whatsapp',
    express.raw({ type: 'application/json', limit: '5mb' }),
    (req, res) => {
      const rawBody = req.body;
      const signature = req.headers['x-hub-signature-256'];

      if (!verifyWebhookSignature(rawBody, signature, metaAppSecret)) {
        logger('WEBHOOK_EVENT', { result: 'INVALID_SIGNATURE' });
        return res.status(401).json({ error: 'INVALID_SIGNATURE' });
      }

      let payload;
      try {
        payload = JSON.parse(rawBody.toString('utf8'));
      } catch {
        logger('WEBHOOK_EVENT', { result: 'INVALID_JSON' });
        return res.status(400).json({ error: 'INVALID_JSON' });
      }

      // معالجة متزامنة سريعة داخل الذاكرة/ملف محلي ثم رد 200 فورًا
      let processedMessages = 0;
      let duplicateMessages = 0;
      let processedStatuses = 0;
      let ignoredEvents = 0;

      const entries = Array.isArray(payload?.entry) ? payload.entry : [];
      for (const entry of entries) {
        const changes = Array.isArray(entry?.changes) ? entry.changes : [];
        for (const change of changes) {
          const value = change?.value || {};
          const phoneNumberId = value?.metadata?.phone_number_id;
          const clinic = store.findClinicByPhoneNumberId(phoneNumberId);
          if (!clinic) {
            ignoredEvents++;
            continue;
          }

          const contacts = Array.isArray(value.contacts) ? value.contacts : [];
          const contactNameByWaId = new Map();
          for (const c of contacts) {
            if (c?.wa_id && c?.profile?.name) {
              contactNameByWaId.set(String(c.wa_id), String(c.profile.name).slice(0, 100));
            }
          }

          const messages = Array.isArray(value.messages) ? value.messages : [];
          for (const msg of messages) {
            const waMessageId = msg?.id;
            const fromPhone = msg?.from;
            if (!waMessageId || !fromPhone) continue;

            const mediaMeta = extractIncomingMediaMeta(msg);
            const localType = mapWaTypeToLocal(msg.type);
            const text =
              msg.type === 'text'
                ? String(msg.text?.body || '')
                : mediaMeta?.caption || '';
            const timestampIso = msg.timestamp
              ? new Date(Number(msg.timestamp) * 1000).toISOString()
              : new Date().toISOString();

            const result = store.recordIncomingMessage(clinic.clinicId, {
              waMessageId: String(waMessageId),
              fromPhone: String(fromPhone),
              displayName: contactNameByWaId.get(String(fromPhone)),
              type: localType,
              text,
              mediaMeta: mediaMeta || undefined,
              timestampIso,
            });

            if (result.duplicate) {
              duplicateMessages++;
            } else {
              processedMessages++;
              logger('WEBHOOK_MESSAGE_IN', {
                clinicId: clinic.clinicId,
                type: localType,
                result: 'STORED',
              });
            }
          }

          const statuses = Array.isArray(value.statuses) ? value.statuses : [];
          for (const st of statuses) {
            const waMessageId = st?.id;
            const status = st?.status;
            if (!waMessageId || !status) continue;
            const errReason =
              Array.isArray(st.errors) && st.errors[0]?.title
                ? sanitizeLogReason(st.errors[0].title)
                : undefined;

            const upd = store.applyWebhookStatusUpdate(clinic.clinicId, {
              waMessageId: String(waMessageId),
              nextStatus: String(status),
              errorReason: errReason,
            });
            if (upd.updated) {
              processedStatuses++;
              logger('WEBHOOK_STATUS_UPDATE', {
                clinicId: clinic.clinicId,
                status: upd.status,
                result: 'UPDATED',
              });
            }
          }
        }
      }

      logger('WEBHOOK_EVENT', {
        result: 'OK',
        messages: processedMessages,
        duplicates: duplicateMessages,
        statuses: processedStatuses,
        ignored: ignoredEvents,
      });
      return res.status(200).json({ received: true });
    }
  );

  // JSON parser لبقية المسارات فقط
  app.use(express.json({ limit: '1mb' }));

  // Health check عام (بلا أسرار أو بيانات عيادات)
  app.get('/health', (_req, res) => {
    res.json({ ok: true, service: 'whatsapp-central-backend' });
  });

  // === Admin middleware ===
  const requireAdmin = (req, res, next) => {
    if (!adminToken) {
      logger('ADMIN_AUTH', { result: 'NOT_CONFIGURED' });
      return res.status(503).json({ error: 'CENTRAL_ADMIN_TOKEN_NOT_CONFIGURED' });
    }
    const header = req.headers.authorization || '';
    const token = header.startsWith('Bearer ') ? header.slice(7).trim() : '';
    if (!timingSafeEqualText(token, adminToken)) {
      logger('ADMIN_AUTH', { result: 'DENIED' });
      return res.status(401).json({ error: 'UNAUTHORIZED' });
    }
    next();
  };

  // === Clinic Auth middleware (always derives clinicId from key hash, never from body/query) ===
  const requireClinic = (req, res, next) => {
    const header = req.headers.authorization || '';
    const token = header.startsWith('Bearer ') ? header.slice(7).trim() : '';
    const auth = store.authenticateClinic(token);
    if (!auth) {
      logger('CLINIC_AUTH', { result: 'DENIED' });
      return res.status(401).json({ error: 'INVALID_CLINIC_KEY' });
    }
    req.clinicId = auth.clinicId;
    next();
  };

  // === Admin: Create clinic (returns raw API key once only) ===
  app.post('/admin/clinics', requireAdmin, (req, res) => {
    try {
      const { clinicId, name } = req.body || {};
      const created = store.createClinic({ clinicId, name });
      logger('CLINIC_CREATED', { clinicId: created.clinicId, result: 'OK' });
      return res.status(201).json(created);
    } catch (err) {
      const status = err?.status || 500;
      logger('CLINIC_CREATED', { result: 'ERROR', status });
      return res.status(status).json({ error: err?.message || 'CREATE_FAILED' });
    }
  });

  // === Clinic API (/v1/*) ===
  app.get('/v1/auth/check', requireClinic, (req, res) => {
    logger('AUTH_CHECK', { clinicId: req.clinicId, result: 'OK' });
    res.json({ ok: true, clinicId: req.clinicId });
  });

  app.get('/v1/whatsapp/link', requireClinic, (req, res) => {
    const link = store.getLinkPublic(req.clinicId);
    res.json(link);
  });

  app.put('/v1/whatsapp/link', requireClinic, (req, res) => {
    const { phoneNumberId, businessAccountId, accessToken } = req.body || {};
    const cleanPhoneId = String(phoneNumberId || '').trim();
    const cleanBusinessId = String(businessAccountId || '').trim();
    const cleanToken = String(accessToken || '').trim();

    if (!NUMERIC_ID_REGEX.test(cleanPhoneId) || !NUMERIC_ID_REGEX.test(cleanBusinessId)) {
      return res.status(400).json({ error: 'INVALID_IDS' });
    }
    if (cleanToken.length < 20 || /\s/.test(cleanToken)) {
      return res.status(400).json({ error: 'INVALID_ACCESS_TOKEN' });
    }

    try {
      const updated = store.setLinkCredentials(req.clinicId, {
        phoneNumberId: cleanPhoneId,
        businessAccountId: cleanBusinessId,
        accessToken: cleanToken,
      });
      logger('LINK_SAVED', { clinicId: req.clinicId, result: 'OK' });
      return res.json(updated);
    } catch (err) {
      const status = err?.status || 500;
      logger('LINK_SAVED', { clinicId: req.clinicId, result: 'ERROR', status });
      return res.status(status).json({ error: err?.message || 'LINK_SAVE_FAILED' });
    }
  });

  app.delete('/v1/whatsapp/link', requireClinic, (req, res) => {
    const updated = store.deleteLinkCredentials(req.clinicId);
    logger('LINK_DELETED', { clinicId: req.clinicId, result: 'OK' });
    res.json(updated);
  });

  app.post('/v1/whatsapp/link/test', requireClinic, async (req, res) => {
    const creds = store.getDecryptedCredentials(req.clinicId);
    if (!creds) {
      logger('LINK_TEST', { clinicId: req.clinicId, result: 'NOT_LINKED' });
      return res.status(400).json({ ok: false, code: 'NOT_LINKED' });
    }

    let url;
    try {
      url = buildGraphUrl(`${encodeURIComponent(creds.phoneNumberId)}?fields=id,display_phone_number,verified_name`);
    } catch (err) {
      logger('LINK_TEST', { clinicId: req.clinicId, result: 'VERSION_MISSING' });
      return res.status(503).json({ ok: false, code: err.code || 'GRAPH_VERSION_MISSING' });
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 10000);
    try {
      const resp = await fetchImpl(url, {
        method: 'GET',
        headers: { Authorization: `Bearer ${creds.accessToken}` },
        signal: controller.signal,
      });
      const body = await resp.json().catch(() => ({}));
      if (!resp.ok || !body?.id) {
        const reason = sanitizeLogReason(body?.error?.message || `HTTP_${resp.status}`, [creds.accessToken]);
        logger('LINK_TEST', { clinicId: req.clinicId, result: 'META_FAILED', status: resp.status });
        return res.status(502).json({
          ok: false,
          code: resp.status === 401 || resp.status === 403 ? 'INVALID_META_TOKEN' : 'META_ERROR',
          reason,
        });
      }
      logger('LINK_TEST', { clinicId: req.clinicId, result: 'OK' });
      return res.json({
        ok: true,
        phoneNumberId: String(body.id),
        verifiedName: body.verified_name ? String(body.verified_name) : undefined,
      });
    } catch (err) {
      logger('LINK_TEST', { clinicId: req.clinicId, result: 'NETWORK_ERROR' });
      return res.status(502).json({
        ok: false,
        code: 'META_UNREACHABLE',
        reason: sanitizeLogReason(err?.name === 'AbortError' ? 'TIMEOUT' : 'CONNECTION_FAILED', [creds.accessToken]),
      });
    } finally {
      clearTimeout(timer);
    }
  });

  app.get('/v1/conversations', requireClinic, (req, res) => {
    const since = typeof req.query.since === 'string' ? req.query.since : undefined;
    const conversations = store.listConversations(req.clinicId, since);
    res.json({ conversations });
  });

  app.get('/v1/conversations/:id/messages', requireClinic, (req, res) => {
    const since = typeof req.query.since === 'string' ? req.query.since : undefined;
    const messages = store.getMessages(req.clinicId, req.params.id, since);
    if (messages === null) {
      return res.status(404).json({ error: 'CONVERSATION_NOT_FOUND' });
    }
    res.json({ messages });
  });

  app.post('/v1/conversations/:id/read', requireClinic, (req, res) => {
    const updated = store.markConversationRead(req.clinicId, req.params.id);
    if (!updated) {
      return res.status(404).json({ error: 'CONVERSATION_NOT_FOUND' });
    }
    res.json({ ok: true, conversation: updated });
  });

  app.get('/v1/capabilities', requireClinic, (_req, res) => {
    res.json(capabilitiesPayload);
  });

  app.post('/v1/messages/send', requireClinic, async (req, res) => {
    const { conversationId, toPhone, clientMessageId, type = 'text', text } = req.body || {};
    const cleanClientId = String(clientMessageId || '').trim();
    if (!cleanClientId || cleanClientId.length > 120) {
      return res.status(400).json({ error: 'CLIENT_MESSAGE_ID_REQUIRED' });
    }

    if (type !== 'text') {
      return res.status(501).json({
        error: 'MEDIA_SEND_NOT_IMPLEMENTED',
        message: 'لإرسال الوسائط استخدم المسار /v1/messages/send-media.',
      });
    }

    const cleanText = String(text || '').trim();
    if (!cleanText || cleanText.length > 4096) {
      return res.status(400).json({ error: 'INVALID_TEXT' });
    }

    const created = store.createOrGetOutgoingMessage(req.clinicId, {
      conversationId: conversationId ? String(conversationId) : undefined,
      toPhone: toPhone ? String(toPhone) : undefined,
      clientMessageId: cleanClientId,
      type: 'text',
      text: cleanText,
    });

    if (created.error === 'CONVERSATION_NOT_FOUND') {
      return res.status(404).json({ error: 'CONVERSATION_NOT_FOUND' });
    }
    if (created.duplicate) {
      logger('MESSAGE_SEND', { clinicId: req.clinicId, type: 'text', result: 'DUPLICATE' });
      return res.status(200).json({ message: created.message, duplicate: true });
    }

    const creds = store.getDecryptedCredentials(req.clinicId);
    if (!creds) {
      const failed = store.updateOutgoingAfterSend(req.clinicId, created.message.id, {
        status: 'failed',
        errorReason: 'WHATSAPP_NOT_LINKED',
      });
      logger('MESSAGE_SEND', { clinicId: req.clinicId, result: 'NOT_LINKED' });
      return res.status(400).json({ message: failed, error: 'NOT_LINKED' });
    }

    let url;
    try {
      url = buildGraphUrl(`${encodeURIComponent(creds.phoneNumberId)}/messages`);
    } catch (err) {
      const failed = store.updateOutgoingAfterSend(req.clinicId, created.message.id, {
        status: 'failed',
        errorReason: err.code || 'GRAPH_VERSION_MISSING',
      });
      return res.status(503).json({ message: failed, error: err.code || 'GRAPH_VERSION_MISSING' });
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 12000);
    try {
      const metaResp = await fetchImpl(url, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${creds.accessToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          messaging_product: 'whatsapp',
          recipient_type: 'individual',
          to: created.toPhone,
          type: 'text',
          text: { preview_url: false, body: cleanText },
        }),
        signal: controller.signal,
      });

      const metaData = await metaResp.json().catch(() => ({}));
      if (!metaResp.ok || !metaData?.messages?.[0]?.id) {
        const reason = sanitizeLogReason(
          metaData?.error?.message || `META_HTTP_${metaResp.status}`,
          [creds.accessToken]
        );
        const failed = store.updateOutgoingAfterSend(req.clinicId, created.message.id, {
          status: 'failed',
          errorReason: reason,
        });
        logger('MESSAGE_SEND', { clinicId: req.clinicId, result: 'META_FAILED', status: metaResp.status });
        return res.status(502).json({ message: failed, error: reason });
      }

      const waMessageId = String(metaData.messages[0].id);
      const sent = store.updateOutgoingAfterSend(req.clinicId, created.message.id, {
        waMessageId,
        status: 'sent',
      });
      logger('MESSAGE_SEND', { clinicId: req.clinicId, result: 'SENT' });
      return res.status(200).json({ message: sent });
    } catch (err) {
      const reason = sanitizeLogReason(
        err?.name === 'AbortError' ? 'META_TIMEOUT' : 'META_UNREACHABLE',
        [creds.accessToken]
      );
      const failed = store.updateOutgoingAfterSend(req.clinicId, created.message.id, {
        status: 'failed',
        errorReason: reason,
      });
      logger('MESSAGE_SEND', { clinicId: req.clinicId, result: 'NETWORK_ERROR' });
      return res.status(502).json({ message: failed, error: reason });
    } finally {
      clearTimeout(timer);
    }
  });

  app.post('/v1/messages/send-media', requireClinic, (req, res) => {
    mediaUpload.single('file')(req, res, async (uploadErr) => {
      if (uploadErr) {
        if (uploadErr.code === 'LIMIT_FILE_SIZE') {
          return res.status(413).json({
            error: 'FILE_TOO_LARGE',
            code: 'FILE_TOO_LARGE',
            message: 'حجم الملف يتجاوز الحد الأقصى المسموح به.',
          });
        }
        return res.status(400).json({
          error: 'UPLOAD_FAILED',
          code: 'UPLOAD_FAILED',
          message: 'تعذّر استلام الملف المرفق.',
        });
      }

      // (أ) التحقق من الحقول الأساسية وملكية المحادثة للعيادة
      const file = req.file;
      const { conversationId, clientMessageId, type: rawType, caption } = req.body || {};
      const cleanClientId = String(clientMessageId || '').trim();
      const cleanConvId = String(conversationId || '').trim();
      const mappedType = mapMediaInputType(rawType);

      if (!cleanClientId || cleanClientId.length > 120) {
        return res.status(400).json({
          error: 'CLIENT_MESSAGE_ID_REQUIRED',
          code: 'CLIENT_MESSAGE_ID_REQUIRED',
          message: 'معرّف الرسالة مطلوب.',
        });
      }
      if (!cleanConvId) {
        return res.status(400).json({
          error: 'CONVERSATION_ID_REQUIRED',
          code: 'CONVERSATION_ID_REQUIRED',
          message: 'معرّف المحادثة مطلوب.',
        });
      }
      if (!mappedType) {
        return res.status(400).json({
          error: 'INVALID_MEDIA_TYPE',
          code: 'INVALID_MEDIA_TYPE',
          message: 'نوع الوسيط غير صالح.',
        });
      }
      if (caption !== undefined && (typeof caption !== 'string' || caption.length > 1024)) {
        return res.status(400).json({
          error: 'INVALID_CAPTION',
          code: 'INVALID_CAPTION',
          message: 'يجب ألا يتجاوز التعليق 1024 حرفاً.',
        });
      }
      if (!file || !Buffer.isBuffer(file.buffer) || file.buffer.length === 0) {
        return res.status(400).json({
          error: 'FILE_REQUIRED',
          code: 'FILE_REQUIRED',
          message: 'يرجى إرفاق ملف غير فارغ.',
        });
      }

      const conv = store.getConversation(req.clinicId, cleanConvId);
      if (!conv) {
        return res.status(404).json({
          error: 'CONVERSATION_NOT_FOUND',
          code: 'CONVERSATION_NOT_FOUND',
          message: 'المحادثة غير موجودة.',
        });
      }

      const { uiType, metaType } = mappedType;

      // (ب) إعادة المحاولة بنفس clientMessageId تعيد السجل السابق دون إعادة الرفع أو الإرسال
      const existing = store.hasOutgoingByClientMessageId(req.clinicId, cleanClientId);
      if (existing) {
        logger('MEDIA_SEND', { clinicId: req.clinicId, type: metaType, size: file.buffer.length, result: 'DUPLICATE' });
        return res.status(200).json({ message: existing, duplicate: true });
      }

      // (ج) التحقق من ربط بيانات WhatsApp Business وإصدار Graph API
      const creds = store.getDecryptedCredentials(req.clinicId);
      if (!creds) {
        return res.status(400).json({
          error: 'NOT_LINKED',
          code: 'NOT_LINKED',
          message: 'بيانات WhatsApp Business غير مربوطة.',
        });
      }

      let uploadEndpoint;
      let messagesEndpoint;
      try {
        uploadEndpoint = buildGraphUrl(`${encodeURIComponent(creds.phoneNumberId)}/media`);
        messagesEndpoint = buildGraphUrl(`${encodeURIComponent(creds.phoneNumberId)}/messages`);
      } catch (err) {
        const code = err.code || 'GRAPH_VERSION_MISSING';
        return res.status(503).json({
          error: code,
          code,
          message: 'متغير WHATSAPP_GRAPH_API_VERSION غير مضبوط على الخادم المركزي.',
        });
      }

      // (د) التحقق من الحجم، الصيغة (MIME)، والبصمة السحرية / UTF-8
      const baseMime = normalizeMime(file.mimetype);
      const maxBytes =
        metaType === 'image'
          ? DEFAULT_MAX_IMAGE_BYTES
          : metaType === 'video'
            ? DEFAULT_MAX_VIDEO_BYTES
            : metaType === 'audio'
              ? DEFAULT_MAX_VOICE_BYTES
              : resolvedDocMaxBytes;

      if (file.buffer.length > maxBytes) {
        logger('MEDIA_SEND', { clinicId: req.clinicId, type: metaType, size: file.buffer.length, result: 'TOO_LARGE' });
        return res.status(413).json({
          error: 'FILE_TOO_LARGE',
          code: 'FILE_TOO_LARGE',
          message: `حجم الملف يتجاوز الحد الأقصى المسموح (${Math.round(maxBytes / MB)} MB).`,
        });
      }

      const allowedList =
        metaType === 'image'
          ? ALLOWED_IMAGE_MIMES
          : metaType === 'video'
            ? ALLOWED_VIDEO_MIMES
            : metaType === 'audio'
              ? ALLOWED_VOICE_UPLOAD_MIMES
              : ALLOWED_DOCUMENT_MIMES;

      if (!allowedList.includes(baseMime)) {
        logger('MEDIA_SEND', { clinicId: req.clinicId, type: metaType, size: file.buffer.length, result: 'UNSUPPORTED_MIME' });
        return res.status(415).json({
          error: 'UNSUPPORTED_MEDIA_TYPE',
          code: 'UNSUPPORTED_MEDIA_TYPE',
          message: 'صيغة الملف غير مدعومة من WhatsApp Cloud API.',
        });
      }

      if (!matchesMagicBytes(file.buffer, baseMime)) {
        logger('MEDIA_SEND', { clinicId: req.clinicId, type: metaType, size: file.buffer.length, result: 'MAGIC_MISMATCH' });
        return res.status(415).json({
          error: 'INVALID_FILE_SIGNATURE',
          code: 'INVALID_FILE_SIGNATURE',
          message: 'محتوى الملف لا يطابق صيغته المعلنة.',
        });
      }

      // (هـ) التحقق من نافذة خدمة العملاء (24 ساعة) قبل حفظ أي رسالة أو استدعاء Meta
      const winCheck = checkCustomerServiceWindow(req.clinicId, cleanConvId, null);
      if (!winCheck.open) {
        logger('MEDIA_SEND', { clinicId: req.clinicId, type: metaType, size: file.buffer.length, result: 'OUTSIDE_WINDOW' });
        return res.status(409).json({
          error: 'OUTSIDE_CUSTOMER_SERVICE_WINDOW',
          code: 'OUTSIDE_CUSTOMER_SERVICE_WINDOW',
          message: OUTSIDE_WINDOW_MESSAGE,
        });
      }

      // (و) التحقق من توفر محوّل الصوت للرسائل الصوتية
      if (metaType === 'audio' && !isVoiceConversionEnabled) {
        logger('MEDIA_SEND', { clinicId: req.clinicId, type: 'audio', size: file.buffer.length, result: 'CONVERTER_UNAVAILABLE' });
        return res.status(503).json({
          error: 'VOICE_CONVERSION_UNAVAILABLE',
          code: 'VOICE_CONVERSION_UNAVAILABLE',
          message: 'تحويل الرسائل الصوتية غير متاح حالياً على الخادم المركزي.',
        });
      }

      // (ز) إنشاء سجل الرسالة بحالة sending ثم التحويل/الرفع/الإرسال
      const cleanCaption =
        metaType !== 'audio' && typeof caption === 'string'
          ? caption.trim().slice(0, 1024)
          : '';
      let uploadBuffer = file.buffer;
      let uploadMime =
        metaType === 'audio'
          ? 'audio/ogg'
          : baseMime === 'video/3gp'
            ? 'video/3gpp'
            : baseMime;
      let uploadFilename =
        metaType === 'audio'
          ? 'voice.ogg'
          : sanitizeFilename(file.originalname, MIME_TO_EXT[baseMime] || '');

      const created = store.createOrGetOutgoingMessage(req.clinicId, {
        conversationId: winCheck.conversationId,
        toPhone: winCheck.toPhone,
        clientMessageId: cleanClientId,
        type: uiType,
        text: cleanCaption,
        mediaMeta: getSafeMediaMetaForResponse(metaType, uploadBuffer, uploadMime, uploadFilename, cleanCaption),
      });

      if (created.error === 'CONVERSATION_NOT_FOUND') {
        return res.status(404).json({
          error: 'CONVERSATION_NOT_FOUND',
          code: 'CONVERSATION_NOT_FOUND',
          message: 'المحادثة غير موجودة.',
        });
      }
      if (created.duplicate) {
        logger('MEDIA_SEND', { clinicId: req.clinicId, type: metaType, size: uploadBuffer.length, result: 'DUPLICATE' });
        return res.status(200).json({ message: created.message, duplicate: true });
      }

      // تحويل الصوت دائماً إلى OGG/OPUS أحادي القناة عبر ffmpeg (حتى لو كان OGG مسبقاً)
      if (metaType === 'audio') {
        try {
          const inputExt = MIME_TO_EXT[baseMime] || '.bin';
          const converted = await convertVoiceBuffer(file.buffer, inputExt);
          if (!Buffer.isBuffer(converted) || converted.length === 0 || !hasPrefix(converted, [0x4f, 0x67, 0x67, 0x53])) {
            throw new Error('VOICE_CONVERSION_INVALID_OUTPUT');
          }
          if (converted.length > DEFAULT_MAX_VOICE_BYTES) {
            const reason = 'حجم الرسالة الصوتية بعد التحويل يتجاوز 16 MB.';
            const failed = store.updateOutgoingAfterSend(req.clinicId, created.message.id, {
              status: 'failed',
              errorReason: reason,
            });
            logger('MEDIA_SEND', { clinicId: req.clinicId, type: 'audio', size: converted.length, result: 'TOO_LARGE_AFTER_CONVERT' });
            return res.status(413).json({ message: failed, error: reason, code: 'FILE_TOO_LARGE' });
          }
          uploadBuffer = converted;
          uploadMime = 'audio/ogg';
          uploadFilename = 'voice.ogg';
          store.updateOutgoingAfterSend(req.clinicId, created.message.id, {
            mediaMetaPatch: { mime: uploadMime, size: uploadBuffer.length, filename: uploadFilename },
          });
        } catch {
          const reason = 'تعذّر تحويل الرسالة الصوتية إلى صيغة OGG/OPUS.';
          const failed = store.updateOutgoingAfterSend(req.clinicId, created.message.id, {
            status: 'failed',
            errorReason: reason,
          });
          logger('MEDIA_SEND', { clinicId: req.clinicId, type: 'audio', size: file.buffer.length, result: 'CONVERSION_FAILED' });
          return res.status(502).json({ message: failed, error: reason, code: 'VOICE_CONVERSION_FAILED' });
        }
      }

      // 1) رفع الوسيط إلى Meta Graph API (مهلة 60 ثانية)
      const uploadController = new AbortController();
      const uploadTimer = setTimeout(() => uploadController.abort(), 60000);
      let uploadedMediaId = null;
      try {
        const formData = new FormData();
        formData.append('messaging_product', 'whatsapp');
        formData.append('type', uploadMime);
        formData.append(
          'file',
          new Blob([uploadBuffer], { type: uploadMime }),
          uploadFilename
        );

        const uploadResp = await fetchImpl(uploadEndpoint, {
          method: 'POST',
          headers: { Authorization: `Bearer ${creds.accessToken}` },
          body: formData,
          signal: uploadController.signal,
        });
        const uploadData = await uploadResp.json().catch(() => ({}));
        if (!uploadResp.ok || !uploadData?.id) {
          const reason = sanitizeLogReason(
            uploadData?.error?.message || `META_UPLOAD_HTTP_${uploadResp.status}`,
            [creds.accessToken]
          );
          const failed = store.updateOutgoingAfterSend(req.clinicId, created.message.id, {
            status: 'failed',
            errorReason: reason,
          });
          logger('MEDIA_UPLOAD', {
            clinicId: req.clinicId,
            type: metaType,
            size: uploadBuffer.length,
            result: 'META_FAILED',
            status: uploadResp.status,
          });
          return res.status(502).json({ message: failed, error: reason, code: 'META_UPLOAD_FAILED' });
        }
        uploadedMediaId = String(uploadData.id);
      } catch (err) {
        const reason = sanitizeLogReason(
          err?.name === 'AbortError' ? 'META_UPLOAD_TIMEOUT' : 'META_UNREACHABLE',
          [creds.accessToken]
        );
        const failed = store.updateOutgoingAfterSend(req.clinicId, created.message.id, {
          status: 'failed',
          errorReason: reason,
        });
        logger('MEDIA_UPLOAD', {
          clinicId: req.clinicId,
          type: metaType,
          size: uploadBuffer.length,
          result: 'NETWORK_ERROR',
        });
        return res.status(502).json({ message: failed, error: reason, code: 'META_UPLOAD_ERROR' });
      } finally {
        clearTimeout(uploadTimer);
      }

      // 2) إرسال رسالة الوسيط عبر Meta Messages API (مهلة 20 ثانية)
      const mediaPayload =
        metaType === 'audio'
          ? { id: uploadedMediaId, voice: true }
          : metaType === 'document'
            ? {
                id: uploadedMediaId,
                ...(cleanCaption ? { caption: cleanCaption } : {}),
                ...(uploadFilename ? { filename: uploadFilename } : {}),
              }
            : {
                id: uploadedMediaId,
                ...(cleanCaption ? { caption: cleanCaption } : {}),
              };

      const sendController = new AbortController();
      const sendTimer = setTimeout(() => sendController.abort(), 20000);
      try {
        const msgResp = await fetchImpl(messagesEndpoint, {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${creds.accessToken}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            messaging_product: 'whatsapp',
            recipient_type: 'individual',
            to: created.toPhone,
            type: metaType,
            [metaType]: mediaPayload,
          }),
          signal: sendController.signal,
        });
        const msgData = await msgResp.json().catch(() => ({}));
        if (!msgResp.ok || !msgData?.messages?.[0]?.id) {
          const reason = sanitizeLogReason(
            msgData?.error?.message || `META_HTTP_${msgResp.status}`,
            [creds.accessToken]
          );
          const failed = store.updateOutgoingAfterSend(req.clinicId, created.message.id, {
            status: 'failed',
            errorReason: reason,
            mediaMetaPatch: { mediaId: uploadedMediaId },
          });
          logger('MEDIA_SEND', {
            clinicId: req.clinicId,
            type: metaType,
            size: uploadBuffer.length,
            result: 'META_FAILED',
            status: msgResp.status,
          });
          return res.status(502).json({ message: failed, error: reason, code: 'META_SEND_FAILED' });
        }

        const waMessageId = String(msgData.messages[0].id);
        const sent = store.updateOutgoingAfterSend(req.clinicId, created.message.id, {
          waMessageId,
          status: 'sent',
          mediaMetaPatch: { mediaId: uploadedMediaId },
        });
        logger('MEDIA_SEND', {
          clinicId: req.clinicId,
          type: metaType,
          size: uploadBuffer.length,
          result: 'SENT',
        });
        return res.status(200).json({ message: sent });
      } catch (err) {
        const reason = sanitizeLogReason(
          err?.name === 'AbortError' ? 'META_TIMEOUT' : 'META_UNREACHABLE',
          [creds.accessToken]
        );
        const failed = store.updateOutgoingAfterSend(req.clinicId, created.message.id, {
          status: 'failed',
          errorReason: reason,
          mediaMetaPatch: { mediaId: uploadedMediaId },
        });
        logger('MEDIA_SEND', {
          clinicId: req.clinicId,
          type: metaType,
          size: uploadBuffer.length,
          result: 'NETWORK_ERROR',
        });
        return res.status(502).json({ message: failed, error: reason, code: 'META_SEND_ERROR' });
      } finally {
        clearTimeout(sendTimer);
      }
    });
  });

  // === WhatsApp Approved Templates (Meta) ===
  app.get('/v1/whatsapp/templates', requireClinic, async (req, res) => {
    const creds = store.getDecryptedCredentials(req.clinicId);
    if (!creds || !creds.businessAccountId) {
      return res.status(400).json({
        error: 'NOT_LINKED',
        code: 'NOT_LINKED',
        message: 'بيانات WhatsApp Business غير مربوطة أو معرّف حساب الأعمال مفقود.',
      });
    }

    const forceRefresh = req.query.refresh === '1';
    try {
      const result = await fetchApprovedTemplatesForClinic(req.clinicId, creds, { forceRefresh });
      logger('TEMPLATES_LIST', {
        clinicId: req.clinicId,
        count: result.templates.length,
        cached: result.cached,
        result: 'OK',
      });
      return res.status(200).json(result);
    } catch (err) {
      if (err?.code === 'GRAPH_VERSION_MISSING') {
        return res.status(503).json({
          error: 'GRAPH_VERSION_MISSING',
          code: 'GRAPH_VERSION_MISSING',
          message: 'متغير WHATSAPP_GRAPH_API_VERSION غير مضبوط على الخادم المركزي.',
        });
      }
      const reason = sanitizeLogReason(err?.message || 'TEMPLATES_FETCH_FAILED', [creds.accessToken]);
      logger('TEMPLATES_LIST', {
        clinicId: req.clinicId,
        result: 'META_FAILED',
        status: err?.httpStatus,
      });
      return res.status(502).json({
        error: 'TEMPLATES_FETCH_FAILED',
        code: 'TEMPLATES_FETCH_FAILED',
        message: reason,
      });
    }
  });

  // === WhatsApp Template Management (All Statuses & Create) ===
  app.get('/v1/whatsapp/templates/all', requireClinic, async (req, res) => {
    const creds = store.getDecryptedCredentials(req.clinicId);
    if (!creds || !creds.businessAccountId) {
      return res.status(400).json({
        error: 'NOT_LINKED',
        code: 'NOT_LINKED',
        message: 'بيانات WhatsApp Business غير مربوطة أو معرّف حساب الأعمال مفقود.',
      });
    }

    const forceRefresh = req.query.refresh === '1';
    const statusFilter =
      typeof req.query.status === 'string' ? req.query.status.trim().toUpperCase() : '';
    try {
      const result = await fetchAllTemplatesForClinic(req.clinicId, creds, { forceRefresh });
      const filtered = statusFilter
        ? result.templates.filter((t) => String(t.status || '').toUpperCase() === statusFilter)
        : result.templates;
      logger('TEMPLATES_LIST_ALL', {
        clinicId: req.clinicId,
        count: filtered.length,
        cached: result.cached,
        result: 'OK',
      });
      return res.status(200).json({
        templates: filtered,
        cached: result.cached,
        fetchedAt: result.fetchedAt,
      });
    } catch (err) {
      if (err?.code === 'GRAPH_VERSION_MISSING') {
        return res.status(503).json({
          error: 'GRAPH_VERSION_MISSING',
          code: 'GRAPH_VERSION_MISSING',
          message: 'متغير WHATSAPP_GRAPH_API_VERSION غير مضبوط على الخادم المركزي.',
        });
      }
      const reason = sanitizeLogReason(err?.message || 'TEMPLATES_FETCH_FAILED', [creds.accessToken]);
      logger('TEMPLATES_LIST_ALL', {
        clinicId: req.clinicId,
        result: 'META_FAILED',
        status: err?.httpStatus,
      });
      return res.status(502).json({
        error: 'TEMPLATES_FETCH_FAILED',
        code: 'TEMPLATES_FETCH_FAILED',
        message: reason,
      });
    }
  });

  app.post('/v1/whatsapp/templates', requireClinic, express.json({ limit: '20kb' }), async (req, res) => {
    const body = req.body && typeof req.body === 'object' ? req.body : {};
    if (Buffer.byteLength(JSON.stringify(body), 'utf8') > 20 * 1024) {
      return res.status(413).json({
        error: 'PAYLOAD_TOO_LARGE',
        code: 'PAYLOAD_TOO_LARGE',
        message: 'حجم طلب إنشاء القالب يتجاوز الحد المسموح.',
      });
    }

    const validated = validateAndBuildCreateTemplatePayload(body);
    if (!validated.ok) {
      return res.status(validated.status).json({
        error: validated.code,
        code: validated.code,
        message: validated.message,
      });
    }

    const creds = store.getDecryptedCredentials(req.clinicId);
    if (!creds || !creds.businessAccountId) {
      return res.status(400).json({
        error: 'NOT_LINKED',
        code: 'NOT_LINKED',
        message: 'بيانات WhatsApp Business غير مربوطة أو معرّف حساب الأعمال مفقود.',
      });
    }

    if (!checkTemplateCreateRateLimit(req.clinicId)) {
      logger('TEMPLATE_CREATE', {
        clinicId: req.clinicId,
        templateName: validated.name,
        result: 'RATE_LIMITED',
      });
      return res.status(429).json({
        error: 'RATE_LIMITED',
        code: 'RATE_LIMITED',
        message: 'تم تجاوز الحد الأقصى المسموح لإنشاء القوالب الجديدة لهذه العيادة في الساعة.',
      });
    }

    let createUrl;
    try {
      createUrl = buildGraphUrl(`${encodeURIComponent(creds.businessAccountId)}/message_templates`);
    } catch {
      return res.status(503).json({
        error: 'GRAPH_VERSION_MISSING',
        code: 'GRAPH_VERSION_MISSING',
        message: 'متغير WHATSAPP_GRAPH_API_VERSION غير مضبوط على الخادم المركزي.',
      });
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 15000);
    try {
      const metaResp = await fetchImpl(createUrl, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${creds.accessToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(validated.payload),
        signal: controller.signal,
      });
      const metaData = await metaResp.json().catch(() => ({}));
      if (!metaResp.ok || !metaData?.id) {
        const mapped = mapMetaTemplateCreateError(metaResp.status, metaData?.error, [creds.accessToken]);
        logger('TEMPLATE_CREATE', {
          clinicId: req.clinicId,
          templateName: validated.name,
          result: 'META_FAILED',
          status: metaResp.status,
        });
        return res.status(502).json({
          error: mapped.code,
          code: mapped.code,
          message: mapped.message,
          reason: mapped.reason,
          ...(mapped.metaCode !== undefined ? { metaCode: mapped.metaCode } : {}),
          ...(mapped.metaSubcode !== undefined ? { metaSubcode: mapped.metaSubcode } : {}),
        });
      }

      invalidateTemplateCaches(req.clinicId);
      logger('TEMPLATE_CREATE', {
        clinicId: req.clinicId,
        templateName: validated.name,
        result: 'OK',
      });
      return res.status(201).json({
        id: String(metaData.id),
        status: metaData.status ? String(metaData.status) : 'PENDING',
        category: metaData.category ? String(metaData.category) : validated.payload.category,
      });
    } catch (err) {
      const reason = sanitizeLogReason(
        err?.name === 'AbortError' ? 'META_TIMEOUT' : 'META_UNREACHABLE',
        [creds.accessToken]
      );
      logger('TEMPLATE_CREATE', {
        clinicId: req.clinicId,
        templateName: validated.name,
        result: 'NETWORK_ERROR',
      });
      return res.status(502).json({
        error: 'META_TEMPLATE_CREATE_ERROR',
        code: 'META_TEMPLATE_CREATE_ERROR',
        message: 'تعذّر الاتصال بخادم Meta لإرسال القالب. حاول مرة أخرى بعد قليل.',
        reason,
      });
    } finally {
      clearTimeout(timer);
    }
  });

  app.post('/v1/messages/send-template', requireClinic, express.json({ limit: '10kb' }), async (req, res) => {
    const body = req.body && typeof req.body === 'object' ? req.body : {};
    const {
      clientMessageId,
      conversationId,
      toPhone,
      templateName,
      languageCode,
      variables = [],
    } = body;

    if (Buffer.byteLength(JSON.stringify(body), 'utf8') > 10 * 1024) {
      return res.status(413).json({
        error: 'PAYLOAD_TOO_LARGE',
        code: 'PAYLOAD_TOO_LARGE',
        message: 'حجم طلب القالب يتجاوز الحد المسموح.',
      });
    }

    const cleanClientId = typeof clientMessageId === 'string' ? clientMessageId.trim() : '';
    const hasConvId = conversationId !== undefined && conversationId !== null && String(conversationId).trim() !== '';
    const hasToPhone = toPhone !== undefined && toPhone !== null && String(toPhone).trim() !== '';
    const cleanConvId = hasConvId ? String(conversationId).trim() : '';
    const cleanToPhone = hasToPhone ? String(toPhone).trim() : '';
    const cleanTemplateName = typeof templateName === 'string' ? templateName.trim() : '';
    const cleanLanguageCode = typeof languageCode === 'string' ? languageCode.trim() : '';

    if (!cleanClientId || cleanClientId.length > 120) {
      return res.status(400).json({
        error: 'CLIENT_MESSAGE_ID_REQUIRED',
        code: 'CLIENT_MESSAGE_ID_REQUIRED',
        message: 'معرّف الرسالة مطلوب.',
      });
    }
    if ((hasConvId && hasToPhone) || (!hasConvId && !hasToPhone)) {
      return res.status(400).json({
        error: 'INVALID_RECIPIENT',
        code: 'INVALID_RECIPIENT',
        message: 'يجب تحديد conversationId أو toPhone (واحد فقط).',
      });
    }
    if (!cleanTemplateName || cleanTemplateName.length > 512 || !cleanLanguageCode || cleanLanguageCode.length > 32) {
      return res.status(400).json({
        error: 'INVALID_TEMPLATE',
        code: 'INVALID_TEMPLATE',
        message: 'اسم القالب ولغته مطلوبان.',
      });
    }
    if (!Array.isArray(variables)) {
      return res.status(400).json({
        error: 'INVALID_TEMPLATE_VARIABLES',
        code: 'INVALID_TEMPLATE_VARIABLES',
        message: 'صيغة متغيرات القالب غير صالحة.',
      });
    }

    // التحقق من الرقم أو المحادثة
    let targetPhone = '';
    let resolvedConvId = undefined;
    if (hasToPhone) {
      if (!INTERNATIONAL_PHONE_REGEX.test(cleanToPhone)) {
        return res.status(400).json({
          error: 'INVALID_PHONE',
          code: 'INVALID_PHONE',
          message: 'رقم الهاتف غير صالح. يجب أن يكون دولياً بأرقام فقط دون + ودون 00 (8 إلى 15 رقماً).',
        });
      }
      targetPhone = cleanToPhone;
    } else {
      const conv = store.getConversation(req.clinicId, cleanConvId);
      if (!conv) {
        return res.status(404).json({
          error: 'CONVERSATION_NOT_FOUND',
          code: 'CONVERSATION_NOT_FOUND',
          message: 'المحادثة غير موجودة.',
        });
      }
      resolvedConvId = conv.id;
      targetPhone = normalizeDigits(conv.phone);
      if (!INTERNATIONAL_PHONE_REGEX.test(targetPhone)) {
        return res.status(400).json({
          error: 'INVALID_PHONE',
          code: 'INVALID_PHONE',
          message: 'رقم الهاتف المرتبط بالمحادثة غير صالح للإرسال.',
        });
      }
    }

    // إعادة المحاولة بنفس clientMessageId تعيد السجل السابق دون إعادة الإرسال
    const existing = store.hasOutgoingByClientMessageId(req.clinicId, cleanClientId);
    if (existing) {
      logger('TEMPLATE_SEND', { clinicId: req.clinicId, templateName: cleanTemplateName, result: 'DUPLICATE' });
      return res.status(200).json({ message: existing, duplicate: true });
    }

    // التحقق من وجود الربط الكامل
    const creds = store.getDecryptedCredentials(req.clinicId);
    if (!creds || !creds.businessAccountId || !creds.phoneNumberId) {
      return res.status(400).json({
        error: 'NOT_LINKED',
        code: 'NOT_LINKED',
        message: 'بيانات WhatsApp Business غير مربوطة بالكامل.',
      });
    }

    // حد المعدل لكل عيادة
    if (!checkTemplateRateLimit(req.clinicId)) {
      logger('TEMPLATE_SEND', { clinicId: req.clinicId, templateName: cleanTemplateName, result: 'RATE_LIMITED' });
      return res.status(429).json({
        error: 'RATE_LIMITED',
        code: 'RATE_LIMITED',
        message: 'تم تجاوز الحد الأقصى المسموح لرسائل القوالب في الدقيقة. يرجى الانتظار قليلاً.',
      });
    }

    let messagesUrl;
    try {
      messagesUrl = buildGraphUrl(`${encodeURIComponent(creds.phoneNumberId)}/messages`);
    } catch {
      return res.status(503).json({
        error: 'GRAPH_VERSION_MISSING',
        code: 'GRAPH_VERSION_MISSING',
        message: 'متغير WHATSAPP_GRAPH_API_VERSION غير مضبوط على الخادم المركزي.',
      });
    }

    // التحقق من وجود القالب وموافقته ودعمه ضمن قائمة العيادة المعتمدة
    let approvedTemplates;
    try {
      const tplRes = await fetchApprovedTemplatesForClinic(req.clinicId, creds, { forceRefresh: false });
      approvedTemplates = tplRes.templates;
    } catch (err) {
      const reason = sanitizeLogReason(err?.message || 'TEMPLATES_FETCH_FAILED', [creds.accessToken]);
      logger('TEMPLATE_SEND', { clinicId: req.clinicId, templateName: cleanTemplateName, result: 'TEMPLATES_FETCH_FAILED' });
      return res.status(502).json({
        error: 'TEMPLATES_FETCH_FAILED',
        code: 'TEMPLATES_FETCH_FAILED',
        message: reason,
      });
    }

    const matchedTpl = approvedTemplates.find(
      (t) => t.name === cleanTemplateName && t.language === cleanLanguageCode
    );
    if (!matchedTpl) {
      return res.status(404).json({
        error: 'TEMPLATE_NOT_FOUND',
        code: 'TEMPLATE_NOT_FOUND',
        message: 'القالب غير موجود أو غير معتمد من Meta لهذه العيادة.',
      });
    }
    if (!matchedTpl.supported) {
      return res.status(400).json({
        error: 'TEMPLATE_UNSUPPORTED',
        code: 'TEMPLATE_UNSUPPORTED',
        message: matchedTpl.unsupportedReason || 'هذا القالب غير مدعوم للإرسال حالياً.',
      });
    }

    if (variables.length !== matchedTpl.variableCount || !variables.every(validateTemplateVariableValue)) {
      return res.status(400).json({
        error: 'INVALID_TEMPLATE_VARIABLES',
        code: 'INVALID_TEMPLATE_VARIABLES',
        message: 'قيم متغيرات القالب غير صالحة (يجب أن تكون غير فارغة، بطول 200 حرف كحد أقصى، بدون سطر جديد أو tab أو أكثر من 4 مسافات متتالية).',
      });
    }

    const renderedText = renderTemplateBody(matchedTpl.bodyText, variables);
    const created = store.createOrGetOutgoingMessage(req.clinicId, {
      conversationId: resolvedConvId,
      toPhone: resolvedConvId ? undefined : targetPhone,
      clientMessageId: cleanClientId,
      type: 'text',
      text: renderedText,
      templateMeta: {
        name: matchedTpl.name,
        language: matchedTpl.language,
        category: matchedTpl.category,
      },
    });

    if (created.error === 'CONVERSATION_NOT_FOUND') {
      return res.status(404).json({
        error: 'CONVERSATION_NOT_FOUND',
        code: 'CONVERSATION_NOT_FOUND',
        message: 'المحادثة غير موجودة.',
      });
    }
    if (created.duplicate) {
      logger('TEMPLATE_SEND', { clinicId: req.clinicId, templateName: matchedTpl.name, result: 'DUPLICATE' });
      return res.status(200).json({ message: created.message, duplicate: true });
    }

    const templatePayload = {
      name: matchedTpl.name,
      language: { code: matchedTpl.language },
      ...(variables.length > 0
        ? {
            components: [
              {
                type: 'body',
                parameters: variables.map((v) => ({ type: 'text', text: v })),
              },
            ],
          }
        : {}),
    };

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 15000);
    try {
      const metaResp = await fetchImpl(messagesUrl, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${creds.accessToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          messaging_product: 'whatsapp',
          recipient_type: 'individual',
          to: created.toPhone,
          type: 'template',
          template: templatePayload,
        }),
        signal: controller.signal,
      });

      const metaData = await metaResp.json().catch(() => ({}));
      if (!metaResp.ok || !metaData?.messages?.[0]?.id) {
        const reason = sanitizeLogReason(
          metaData?.error?.message || `META_HTTP_${metaResp.status}`,
          [creds.accessToken]
        );
        const failed = store.updateOutgoingAfterSend(req.clinicId, created.message.id, {
          status: 'failed',
          errorReason: reason,
        });
        logger('TEMPLATE_SEND', {
          clinicId: req.clinicId,
          templateName: matchedTpl.name,
          result: 'META_FAILED',
          status: metaResp.status,
        });
        return res.status(502).json({
          message: failed,
          error: reason,
          code: 'META_TEMPLATE_SEND_FAILED',
        });
      }

      const waMessageId = String(metaData.messages[0].id);
      const sent = store.updateOutgoingAfterSend(req.clinicId, created.message.id, {
        waMessageId,
        status: 'sent',
      });
      logger('TEMPLATE_SEND', {
        clinicId: req.clinicId,
        templateName: matchedTpl.name,
        result: 'SENT',
      });
      return res.status(200).json({ message: sent });
    } catch (err) {
      const reason = sanitizeLogReason(
        err?.name === 'AbortError' ? 'META_TIMEOUT' : 'META_UNREACHABLE',
        [creds.accessToken]
      );
      const failed = store.updateOutgoingAfterSend(req.clinicId, created.message.id, {
        status: 'failed',
        errorReason: reason,
      });
      logger('TEMPLATE_SEND', {
        clinicId: req.clinicId,
        templateName: matchedTpl.name,
        result: 'NETWORK_ERROR',
      });
      return res.status(502).json({
        message: failed,
        error: reason,
        code: 'META_TEMPLATE_SEND_ERROR',
      });
    } finally {
      clearTimeout(timer);
    }
  });

  app.get('/v1/media/:mediaId', requireClinic, async (req, res) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Content-Security-Policy', 'sandbox');
    const mediaId = String(req.params.mediaId || '').trim();
    if (!/^[a-zA-Z0-9_-]{3,128}$/.test(mediaId)) {
      return res.status(400).json({ error: 'INVALID_MEDIA_ID' });
    }
    const creds = store.getDecryptedCredentials(req.clinicId);
    if (!creds) {
      return res.status(400).json({ error: 'NOT_LINKED' });
    }

    let metaUrl;
    try {
      metaUrl = buildGraphUrl(encodeURIComponent(mediaId));
    } catch (err) {
      return res.status(503).json({ error: err.code || 'GRAPH_VERSION_MISSING' });
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 15000);
    try {
      const infoResp = await fetchImpl(metaUrl, {
        headers: { Authorization: `Bearer ${creds.accessToken}` },
        signal: controller.signal,
      });
      const info = await infoResp.json().catch(() => ({}));
      if (!infoResp.ok || !info?.url) {
        logger('MEDIA_FETCH', { clinicId: req.clinicId, result: 'INFO_FAILED', status: infoResp.status });
        return res.status(502).json({ error: 'MEDIA_LOOKUP_FAILED' });
      }

      let mediaDownloadUrl;
      try {
        const parsedMedia = new URL(String(info.url));
        const baseOrigin = new URL(cleanGraphBase).origin;
        if (parsedMedia.protocol !== 'https:' && parsedMedia.origin !== baseOrigin) {
          throw new Error('INVALID_MEDIA_URL');
        }
        mediaDownloadUrl = parsedMedia.toString();
      } catch {
        logger('MEDIA_FETCH', { clinicId: req.clinicId, result: 'INVALID_MEDIA_URL' });
        return res.status(502).json({ error: 'INVALID_MEDIA_URL' });
      }

      const binResp = await fetchImpl(mediaDownloadUrl, {
        headers: { Authorization: `Bearer ${creds.accessToken}` },
        signal: controller.signal,
      });
      if (!binResp.ok) {
        logger('MEDIA_FETCH', { clinicId: req.clinicId, result: 'BIN_FAILED', status: binResp.status });
        return res.status(502).json({ error: 'MEDIA_DOWNLOAD_FAILED' });
      }

      const arrayBuf = await binResp.arrayBuffer();
      const mime = info.mime_type || binResp.headers.get('content-type') || 'application/octet-stream';
      res.setHeader('Content-Type', mime);
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader('Content-Security-Policy', 'sandbox');
      res.setHeader('Cache-Control', 'private, max-age=86400');
      if (!isMediaInlineAllowed(mime)) {
        res.setHeader('Content-Disposition', 'attachment');
      }
      logger('MEDIA_FETCH', { clinicId: req.clinicId, result: 'OK' });
      return res.status(200).send(Buffer.from(arrayBuf));
    } catch {
      logger('MEDIA_FETCH', { clinicId: req.clinicId, result: 'NETWORK_ERROR' });
      return res.status(502).json({ error: 'MEDIA_FETCH_ERROR' });
    } finally {
      clearTimeout(timer);
    }
  });

  // Fallback خطأ آمن بلا تسريب أسرار
  app.use((err, _req, res, _next) => {
    logger('UNHANDLED_ERROR', { result: 'ERROR', status: 500 });
    res.status(500).json({ error: 'INTERNAL_ERROR' });
  });

  return { app, store };
}
