import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import express from 'express';
import { buildVoiceFfmpegArgs, createCentralApp } from '../app.mjs';

function listen(serverOrApp) {
  return new Promise((resolve) => {
    const srv = serverOrApp.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      resolve({ server: srv, url: `http://127.0.0.1:${addr.port}` });
    });
  });
}

function closeServer(srv) {
  return new Promise((resolve) => srv.close(() => resolve()));
}

function signBody(rawBody, secret) {
  const digest = crypto.createHmac('sha256', secret).update(rawBody).digest('hex');
  return `sha256=${digest}`;
}

async function runTests() {
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'wa-central-test-'));
  const encKey = crypto.randomBytes(32).toString('hex');
  const adminToken = 'test-admin-token-0123456789';
  const appSecret = 'test-meta-app-secret-0123456789';
  const verifyToken = 'test-verify-token-0123456789';
  const secretTokenA = 'EAAG_SUPER_SECRET_TOKEN_CLINIC_A_987654321';
  const secretTokenB = 'EAAG_SUPER_SECRET_TOKEN_CLINIC_B_123456789';
  const logs = [];

  // Mock Meta Graph API server
  const mockGraphApp = express();
  mockGraphApp.use(express.json());
  let mockMetaCalls = [];
  let mediaUploadCounter = 1;
  let storedMockMedia = new Map();
  let templateFetchCount = 0;
  let forceNextTemplateSendFail = false;
  let nextTemplateCreateMockError = null;
  let lastTemplateCreatePayload = null;
  mockGraphApp.post('/v99.0/:wabaId/message_templates', (req, res) => {
    mockMetaCalls.push({ method: 'POST', path: req.path, body: req.body });
    if (nextTemplateCreateMockError) {
      const errObj = nextTemplateCreateMockError;
      nextTemplateCreateMockError = null;
      return res.status(400).json({ error: errObj });
    }
    if (req.headers.authorization !== `Bearer ${secretTokenA}` || req.params.wabaId !== '2222222222') {
      return res.status(401).json({ error: { code: 10, message: 'Missing whatsapp_business_management permission' } });
    }
    lastTemplateCreatePayload = req.body;
    return res.status(200).json({
      id: `tpl_meta_${Date.now()}`,
      status: 'PENDING',
      category: req.body.category,
    });
  });
  mockGraphApp.get('/v99.0/:wabaId/message_templates', (req, res) => {
    templateFetchCount++;
    mockMetaCalls.push({ method: 'GET', path: req.path, query: req.query });
    if (req.headers.authorization !== `Bearer ${secretTokenA}` || req.params.wabaId !== '2222222222') {
      return res.status(401).json({ error: { message: 'Unauthorized templates' } });
    }
    if (req.query.after === 'CURSOR_PAGE_2') {
      return res.json({
        data: [
          {
            id: 'tpl_id_named',
            name: 'named_not_supported',
            status: 'APPROVED',
            category: 'UTILITY',
            language: 'ar',
            parameter_format: 'NAMED',
            components: [{ type: 'BODY', text: 'مرحباً {{patient_name}}' }],
          },
          {
            id: 'tpl_id_hdr_img',
            name: 'header_image_unsupported',
            status: 'APPROVED',
            category: 'MARKETING',
            language: 'ar',
            parameter_format: 'POSITIONAL',
            components: [
              { type: 'HEADER', format: 'IMAGE' },
              { type: 'BODY', text: 'عرض خاص' },
            ],
          },
          {
            id: 'tpl_id_btn_dyn',
            name: 'button_dynamic_unsupported',
            status: 'APPROVED',
            category: 'UTILITY',
            language: 'ar',
            parameter_format: 'POSITIONAL',
            components: [
              { type: 'BODY', text: 'اضغط هنا' },
              {
                type: 'BUTTONS',
                buttons: [{ type: 'URL', text: 'رابط', url: 'https://example.com/{{1}}' }],
              },
            ],
          },
          {
            id: 'tpl_id_rejected',
            name: 'rejected_hidden',
            status: 'REJECTED',
            category: 'UTILITY',
            language: 'ar',
            rejected_reason: 'PROMOTIONAL',
            components: [{ type: 'BODY', text: 'مرفوض' }],
          },
          {
            id: 'tpl_id_unknown',
            name: 'appeal_status_tpl',
            status: 'IN_APPEAL',
            category: 'UTILITY',
            language: 'ar',
            components: [{ type: 'BODY', text: 'قيد الاستئناف' }],
          },
        ],
        paging: { cursors: { after: 'CURSOR_END' } },
      });
    }
    return res.json({
      data: [
        {
          id: 'tpl_id_appt',
          name: 'appointment_reminder',
          status: 'APPROVED',
          category: 'UTILITY',
          language: 'ar',
          parameter_format: 'POSITIONAL',
          components: [{ type: 'BODY', text: 'مرحباً {{1}}، موعدك يوم {{2}}.' }],
        },
        {
          id: 'tpl_id_welcome',
          name: 'clinic_welcome',
          status: 'APPROVED',
          category: 'UTILITY',
          language: 'ar',
          parameter_format: 'POSITIONAL',
          components: [{ type: 'BODY', text: 'أهلاً بك في العيادة!' }],
        },
        {
          id: 'tpl_id_pending',
          name: 'pending_hidden',
          status: 'PENDING',
          category: 'UTILITY',
          language: 'ar',
          components: [{ type: 'BODY', text: 'قيد المراجعة' }],
        },
      ],
      paging: {
        cursors: { after: 'CURSOR_PAGE_2' },
        next: `${mockGraph.url}/v99.0/2222222222/message_templates?after=CURSOR_PAGE_2`,
      },
    });
  });
  mockGraphApp.get('/v99.0/:phoneId', (req, res) => {
    if (req.params.phoneId === 'MEDIA_PDF_1') {
      return res.json({
        id: 'MEDIA_PDF_1',
        mime_type: 'application/pdf',
        url: `${mockGraph.url}/mock-download/MEDIA_PDF_1`,
      });
    }
    if (req.params.phoneId === 'MEDIA_OGG_1') {
      return res.json({
        id: 'MEDIA_OGG_1',
        mime_type: 'audio/ogg',
        url: `${mockGraph.url}/mock-download/MEDIA_OGG_1`,
      });
    }
    mockMetaCalls.push({ method: 'GET', path: req.path, auth: req.headers.authorization });
    if (req.headers.authorization === `Bearer ${secretTokenA}` && req.params.phoneId === '1111111111') {
      return res.json({ id: '1111111111', verified_name: 'Clinic A Test' });
    }
    return res.status(401).json({ error: { message: 'Invalid OAuth access token' } });
  });
  mockGraphApp.get('/mock-download/:mediaId', (req, res) => {
    const item = storedMockMedia.get(req.params.mediaId);
    if (!item) return res.status(404).end();
    res.setHeader('Content-Type', item.mime);
    return res.status(200).send(item.buffer);
  });
  mockGraphApp.post('/v99.0/:phoneId/media', (req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      mockMetaCalls.push({
        method: 'POST',
        path: req.path,
        contentType: req.headers['content-type'] || '',
        hasMessagingProduct: raw.includes('messaging_product') && raw.includes('whatsapp'),
      });
      if (req.headers.authorization !== `Bearer ${secretTokenA}`) {
        return res.status(401).json({ error: { message: 'Unauthorized' } });
      }
      const id = `MEDIA_UP_${mediaUploadCounter++}`;
      return res.json({ id });
    });
  });
  mockGraphApp.post('/v99.0/:phoneId/messages', (req, res) => {
    mockMetaCalls.push({ method: 'POST', path: req.path, body: req.body });
    if (forceNextTemplateSendFail && req.body?.type === 'template') {
      forceNextTemplateSendFail = false;
      return res.status(400).json({ error: { message: 'Mock Meta template failure' } });
    }
    if (req.headers.authorization === `Bearer ${secretTokenA}`) {
      const id = `wamid.OUT_${1000 + mockMetaCalls.length}`;
      return res.json({ messages: [{ id }] });
    }
    return res.status(401).json({ error: { message: `Invalid token ${secretTokenB}` } });
  });
  const mockGraph = await listen(mockGraphApp);

  storedMockMedia.set('MEDIA_PDF_1', {
    mime: 'application/pdf',
    buffer: Buffer.from('%PDF-1.4 mock pdf content'),
  });
  storedMockMedia.set('MEDIA_OGG_1', {
    mime: 'audio/ogg',
    buffer: Buffer.concat([Buffer.from('OggS'), Buffer.alloc(24, 1)]),
  });

  let converterCalls = 0;
  const { app, store } = createCentralApp({
    dataDir: tempDir,
    adminToken,
    encryptionKeyHex: encKey,
    metaAppSecret: appSecret,
    verifyToken,
    graphApiVersion: 'v99.0',
    graphApiBaseUrl: mockGraph.url,
    convertToOggOpus: async (_buf, _ext) => {
      converterCalls++;
      return Buffer.concat([
        Buffer.from('OggS\x00\x02'),
        Buffer.alloc(20, 0),
        Buffer.from('OpusHead\x01\x01', 'ascii'),
        Buffer.alloc(16, 2),
      ]);
    },
    logger: (event, meta) => logs.push(JSON.stringify({ event, ...meta })),
  });
  const central = await listen(app);

  try {
    // 0. Invalid encryption key fails startup immediately
    assert.throws(
      () => createCentralApp({ dataDir: tempDir, encryptionKeyHex: 'short' }),
      /CENTRAL_ENCRYPTION_KEY/
    );

    // 1. Webhook GET verify token (valid & invalid)
    const verifyOk = await fetch(
      `${central.url}/webhooks/whatsapp?hub.mode=subscribe&hub.verify_token=${verifyToken}&hub.challenge=ch_12345`
    );
    assert.equal(verifyOk.status, 200);
    assert.equal(await verifyOk.text(), 'ch_12345');

    const verifyBad = await fetch(
      `${central.url}/webhooks/whatsapp?hub.mode=subscribe&hub.verify_token=wrong&hub.challenge=ch_12345`
    );
    assert.equal(verifyBad.status, 403);

    // 2. Admin create two clinics A and B (and reject unauthorized)
    const unauthAdmin = await fetch(`${central.url}/admin/clinics`, { method: 'POST' });
    assert.equal(unauthAdmin.status, 401);

    const clinicAResp = await fetch(`${central.url}/admin/clinics`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ clinicId: 'clinic-a', name: 'Clinic A' }),
    });
    assert.equal(clinicAResp.status, 201);
    const clinicA = await clinicAResp.json();

    const clinicBResp = await fetch(`${central.url}/admin/clinics`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ clinicId: 'clinic-b', name: 'Clinic B' }),
    });
    assert.equal(clinicBResp.status, 201);
    const clinicB = await clinicBResp.json();

    // 3. Auth check & clinicId derived strictly from bearer key
    const authA = await fetch(`${central.url}/v1/auth/check`, {
      headers: { Authorization: `Bearer ${clinicA.apiKey}` },
    });
    assert.equal(authA.status, 200);
    assert.equal((await authA.json()).clinicId, 'clinic-a');

    const authBad = await fetch(`${central.url}/v1/auth/check`, {
      headers: { Authorization: 'Bearer wrong-key' },
    });
    assert.equal(authBad.status, 401);

    // 4. Link credentials for A and B
    const putA = await fetch(`${central.url}/v1/whatsapp/link`, {
      method: 'PUT',
      headers: { Authorization: `Bearer ${clinicA.apiKey}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        phoneNumberId: '1111111111',
        businessAccountId: '2222222222',
        accessToken: secretTokenA,
      }),
    });
    assert.equal(putA.status, 200);
    const putABody = await putA.json();
    assert.equal(putABody.linked, true);
    assert.ok(!JSON.stringify(putABody).includes(secretTokenA), 'Raw token must not appear in PUT response');

    const putB = await fetch(`${central.url}/v1/whatsapp/link`, {
      method: 'PUT',
      headers: { Authorization: `Bearer ${clinicB.apiKey}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        phoneNumberId: '3333333333',
        businessAccountId: '4444444444',
        accessToken: secretTokenB,
      }),
    });
    assert.equal(putB.status, 200);

    // GET link returns masked token only
    const getA = await (
      await fetch(`${central.url}/v1/whatsapp/link`, {
        headers: { Authorization: `Bearer ${clinicA.apiKey}` },
      })
    ).json();
    assert.ok(!JSON.stringify(getA).includes(secretTokenA), 'Raw token must not appear in GET response');
    assert.ok(getA.tokenMasked && getA.tokenMasked.includes('4321'));

    // Disk check: token encrypted on disk, raw API key absent on disk
    const clinicsDisk = fs.readFileSync(path.join(tempDir, 'clinics.json'), 'utf8');
    assert.ok(!clinicsDisk.includes(secretTokenA), 'Token A must be encrypted on disk');
    assert.ok(!clinicsDisk.includes(secretTokenB), 'Token B must be encrypted on disk');
    assert.ok(!clinicsDisk.includes(clinicA.apiKey), 'API key A must be hashed on disk');

    // 5. Real link test against mock Meta server
    const testA = await fetch(`${central.url}/v1/whatsapp/link/test`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${clinicA.apiKey}` },
    });
    assert.equal(testA.status, 200);
    assert.equal((await testA.json()).ok, true);

    const testB = await fetch(`${central.url}/v1/whatsapp/link/test`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${clinicB.apiKey}` },
    });
    assert.equal(testB.status, 502);

    // 6. Webhook POST signature verification (bad -> 401, good -> 200)
    const incomingPayload = {
      entry: [
        {
          changes: [
            {
              value: {
                metadata: { phone_number_id: '1111111111' },
                contacts: [{ wa_id: '213550000111', profile: { name: 'Patient A' } }],
                messages: [
                  {
                    id: 'wamid.IN_1',
                    from: '213550000111',
                    timestamp: String(Math.floor(Date.now() / 1000)),
                    type: 'text',
                    text: { body: 'Hello from patient A' },
                  },
                ],
              },
            },
          ],
        },
      ],
    };
    const rawIncoming = Buffer.from(JSON.stringify(incomingPayload), 'utf8');

    const badSigResp = await fetch(`${central.url}/webhooks/whatsapp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Hub-Signature-256': 'sha256=' + '0'.repeat(64),
      },
      body: rawIncoming,
    });
    assert.equal(badSigResp.status, 401);

    const goodSigResp = await fetch(`${central.url}/webhooks/whatsapp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Hub-Signature-256': signBody(rawIncoming, appSecret),
      },
      body: rawIncoming,
    });
    assert.equal(goodSigResp.status, 200);

    // Duplicate webhook re-delivery must NOT create a second message
    const dupSigResp = await fetch(`${central.url}/webhooks/whatsapp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Hub-Signature-256': signBody(rawIncoming, appSecret),
      },
      body: rawIncoming,
    });
    assert.equal(dupSigResp.status, 200);

    // 7. Tenant isolation: Clinic A sees 1 conversation/1 message; Clinic B sees 0
    const convsA = (
      await (
        await fetch(`${central.url}/v1/conversations`, {
          headers: { Authorization: `Bearer ${clinicA.apiKey}` },
        })
      ).json()
    ).conversations;
    assert.equal(convsA.length, 1);

    const convsB = (
      await (
        await fetch(`${central.url}/v1/conversations`, {
          headers: { Authorization: `Bearer ${clinicB.apiKey}` },
        })
      ).json()
    ).conversations;
    assert.equal(convsB.length, 0);

    const msgsA = (
      await (
        await fetch(`${central.url}/v1/conversations/${convsA[0].id}/messages`, {
          headers: { Authorization: `Bearer ${clinicA.apiKey}` },
        })
      ).json()
    ).messages;
    assert.equal(msgsA.length, 1);

    const crossRead = await fetch(
      `${central.url}/v1/conversations/${convsA[0].id}/messages`,
      { headers: { Authorization: `Bearer ${clinicB.apiKey}` } }
    );
    assert.equal(crossRead.status, 404);

    // 8. Outgoing send + idempotent clientMessageId + non-regressing status updates
    const send1 = await (
      await fetch(`${central.url}/v1/messages/send`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${clinicA.apiKey}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          conversationId: convsA[0].id,
          clientMessageId: 'cli-msg-001',
          type: 'text',
          text: 'Reply from clinic A',
        }),
      })
    ).json();
    assert.equal(send1.message.status, 'sent');
    const firstOutWaId = send1.message.waMessageId;
    assert.ok(firstOutWaId && firstOutWaId.startsWith('wamid.OUT_'));

    const sendRetry = await (
      await fetch(`${central.url}/v1/messages/send`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${clinicA.apiKey}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          conversationId: convsA[0].id,
          clientMessageId: 'cli-msg-001',
          type: 'text',
          text: 'Reply from clinic A',
        }),
      })
    ).json();
    assert.equal(sendRetry.duplicate, true);

    // Advance status: sent -> read, then attempt regression read -> delivered (must stay read)
    const statusReadRaw = Buffer.from(
      JSON.stringify({
        entry: [
          {
            changes: [
              {
                value: {
                  metadata: { phone_number_id: '1111111111' },
                  statuses: [{ id: firstOutWaId, status: 'read' }],
                },
              },
            ],
          },
        ],
      })
    );
    assert.equal(
      (
        await fetch(`${central.url}/webhooks/whatsapp`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-Hub-Signature-256': signBody(statusReadRaw, appSecret),
          },
          body: statusReadRaw,
        })
      ).status,
      200
    );

    const statusDeliveredRaw = Buffer.from(
      JSON.stringify({
        entry: [
          {
            changes: [
              {
                value: {
                  metadata: { phone_number_id: '1111111111' },
                  statuses: [{ id: firstOutWaId, status: 'delivered' }],
                },
              },
            ],
          },
        ],
      })
    );
    assert.equal(
      (
        await fetch(`${central.url}/webhooks/whatsapp`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-Hub-Signature-256': signBody(statusDeliveredRaw, appSecret),
          },
          body: statusDeliveredRaw,
        })
      ).status,
      200
    );

    const msgsAfterStatus = (
      await (
        await fetch(`${central.url}/v1/conversations/${convsA[0].id}/messages`, {
          headers: { Authorization: `Bearer ${clinicA.apiKey}` },
        })
      ).json()
    ).messages;
    const outMsg = msgsAfterStatus.find((m) => m.waMessageId === firstOutWaId);
    assert.equal(outMsg.status, 'read', 'Status must NOT regress from read to delivered');

    // 9. JSON /v1/messages/send still returns explicit 501 for non-text
    const mediaSend = await fetch(`${central.url}/v1/messages/send`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${clinicA.apiKey}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        conversationId: convsA[0].id,
        clientMessageId: 'cli-msg-media',
        type: 'image',
      }),
    });
    assert.equal(mediaSend.status, 501);

    // 10. Capabilities endpoint exact shape & buildVoiceFfmpegArgs check
    const ffArgs = buildVoiceFfmpegArgs('/tmp/in.webm', '/tmp/out.ogg');
    assert.ok(ffArgs.includes('-ac') && ffArgs[ffArgs.indexOf('-ac') + 1] === '1');
    assert.ok(ffArgs.includes('-af') && ffArgs[ffArgs.indexOf('-af') + 1] === 'asetpts=N/SR/TB');
    assert.ok(ffArgs.includes('-c:a') && ffArgs[ffArgs.indexOf('-c:a') + 1] === 'libopus');

    const capsResp = await fetch(`${central.url}/v1/capabilities`, {
      headers: { Authorization: `Bearer ${clinicA.apiKey}` },
    });
    assert.equal(capsResp.status, 200);
    const caps = await capsResp.json();
    assert.deepEqual(caps.media, { image: true, video: true, file: true, voice: true });
    assert.equal(caps.voiceConversion, true);
    assert.equal(caps.limits.imageBytes, 5 * 1024 * 1024);
    assert.equal(caps.limits.videoBytes, 16 * 1024 * 1024);
    assert.equal(caps.limits.audioBytes, 16 * 1024 * 1024);
    assert.ok(caps.limits.documentBytes >= 25 * 1024 * 1024 || caps.limits.documentBytes > 0);
    assert.ok(Array.isArray(caps.allowedDocumentMimes) && caps.allowedDocumentMimes.includes('application/pdf'));

    // 11. Media upload tests (image JPEG/PNG, video MP4, document PDF, voice OGG mono & WebM conversion)
    const sensitiveFilename = 'SECRET_PATIENT_XRAY_999.jpg';
    const sensitiveCaption = 'SECRET_DIAGNOSIS_CAPTION_XYZ';
    const validJpeg = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46]);
    const validPng = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00]);
    const validMp4 = Buffer.from([0x00, 0x00, 0x00, 0x18, 0x66, 0x74, 0x79, 0x70, 0x6d, 0x70, 0x34, 0x32]);
    const validPdf = Buffer.from('%PDF-1.4\n1 0 obj\n<<>>\nendobj\n');
    const validMonoOggOpus = Buffer.concat([
      Buffer.from('OggS\x00\x02'),
      Buffer.alloc(20, 0),
      Buffer.from('OpusHead\x01\x01', 'ascii'),
      Buffer.alloc(12, 3),
    ]);
    const validWebm = Buffer.from([0x1a, 0x45, 0xdf, 0xa3, 0x9f, 0x42, 0x86, 0x81]);

    const sendMediaForm = async (apiKey, fields, fileBuf, fileMime, fileName) => {
      const fd = new FormData();
      for (const [k, v] of Object.entries(fields)) fd.append(k, String(v));
      fd.append('file', new Blob([fileBuf], { type: fileMime }), fileName);
      return fetch(`${central.url}/v1/messages/send-media`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${apiKey}` },
        body: fd,
      });
    };

    // 11a. JPEG image
    const imgResp = await sendMediaForm(
      clinicA.apiKey,
      {
        conversationId: convsA[0].id,
        clientMessageId: 'cli-img-001',
        type: 'image',
        caption: sensitiveCaption,
      },
      validJpeg,
      'image/jpeg',
      sensitiveFilename
    );
    assert.equal(imgResp.status, 200);
    const imgData = await imgResp.json();
    assert.equal(imgData.message.status, 'sent');
    assert.equal(imgData.message.type, 'image');
    assert.ok(imgData.message.mediaMeta?.mediaId);

    // 11b. Idempotent retry must NOT call Meta again
    const callsBeforeRetry = mockMetaCalls.length;
    const imgRetryResp = await sendMediaForm(
      clinicA.apiKey,
      {
        conversationId: convsA[0].id,
        clientMessageId: 'cli-img-001',
        type: 'image',
        caption: sensitiveCaption,
      },
      validJpeg,
      'image/jpeg',
      sensitiveFilename
    );
    assert.equal(imgRetryResp.status, 200);
    assert.equal((await imgRetryResp.json()).duplicate, true);
    assert.equal(mockMetaCalls.length, callsBeforeRetry);

    // 11c. PNG image, MP4 video, PDF document
    const pngResp = await sendMediaForm(
      clinicA.apiKey,
      { conversationId: convsA[0].id, clientMessageId: 'cli-png-001', type: 'image' },
      validPng,
      'image/png',
      'tooth.png'
    );
    assert.equal(pngResp.status, 200);

    const mp4Resp = await sendMediaForm(
      clinicA.apiKey,
      { conversationId: convsA[0].id, clientMessageId: 'cli-mp4-001', type: 'video', caption: 'demo' },
      validMp4,
      'video/mp4',
      'clip.mp4'
    );
    assert.equal(mp4Resp.status, 200);

    const pdfResp = await sendMediaForm(
      clinicA.apiKey,
      { conversationId: convsA[0].id, clientMessageId: 'cli-pdf-001', type: 'file', caption: 'report' },
      validPdf,
      'application/pdf',
      'SECRET_REPORT_NAME.pdf'
    );
    assert.equal(pdfResp.status, 200);
    const pdfCall = mockMetaCalls.find((c) => c.body?.type === 'document');
    assert.ok(pdfCall);
    assert.equal(pdfCall.body.document.filename, 'SECRET_REPORT_NAME.pdf');

    // 11d. Mono OGG/OPUS voice MUST still invoke converter and sends voice:true without caption
    const converterBeforeOgg = converterCalls;
    const oggResp = await sendMediaForm(
      clinicA.apiKey,
      { conversationId: convsA[0].id, clientMessageId: 'cli-voice-ogg', type: 'voice', caption: 'MUST_DROP' },
      validMonoOggOpus,
      'audio/ogg',
      'voice.ogg'
    );
    assert.equal(oggResp.status, 200);
    assert.equal(converterCalls, converterBeforeOgg + 1, 'Mono OGG/OPUS must ALWAYS invoke converter');
    const audioCall = mockMetaCalls.find((c) => c.body?.type === 'audio');
    assert.equal(audioCall.body.audio.voice, true);
    assert.equal(audioCall.body.audio.caption, undefined);

    // 11e. WebM voice triggers converter
    const webmResp = await sendMediaForm(
      clinicA.apiKey,
      { conversationId: convsA[0].id, clientMessageId: 'cli-voice-webm', type: 'voice' },
      validWebm,
      'audio/webm',
      'voice.webm'
    );
    assert.equal(webmResp.status, 200);
    assert.equal(converterCalls, converterBeforeOgg + 2, 'WebM voice must invoke converter');

    // 11f. Reject unsupported MIME (SVG), fake magic bytes, invalid UTF-8 text/plain, and oversize image (>5MB)
    const svgResp = await sendMediaForm(
      clinicA.apiKey,
      { conversationId: convsA[0].id, clientMessageId: 'cli-svg-bad', type: 'image' },
      Buffer.from('<svg></svg>'),
      'image/svg+xml',
      'bad.svg'
    );
    assert.equal(svgResp.status, 415);

    const fakeJpgResp = await sendMediaForm(
      clinicA.apiKey,
      { conversationId: convsA[0].id, clientMessageId: 'cli-fake-jpg', type: 'image' },
      Buffer.from('not really a jpeg file'),
      'image/jpeg',
      'fake.jpg'
    );
    assert.equal(fakeJpgResp.status, 415);

    const invalidUtf8Resp = await sendMediaForm(
      clinicA.apiKey,
      { conversationId: convsA[0].id, clientMessageId: 'cli-bad-utf8', type: 'file' },
      Buffer.from([0x61, 0x62, 0xff, 0xfe, 0x63]),
      'text/plain',
      'bad.txt'
    );
    assert.equal(invalidUtf8Resp.status, 415);

    const bigJpg = Buffer.concat([validJpeg, Buffer.alloc(5 * 1024 * 1024 + 10, 0)]);
    const bigJpgResp = await sendMediaForm(
      clinicA.apiKey,
      { conversationId: convsA[0].id, clientMessageId: 'cli-big-jpg', type: 'image' },
      bigJpg,
      'image/jpeg',
      'huge.jpg'
    );
    assert.equal(bigJpgResp.status, 413);

    // 11g. Tenant isolation on media send
    const crossMediaResp = await sendMediaForm(
      clinicB.apiKey,
      { conversationId: convsA[0].id, clientMessageId: 'cli-cross-media', type: 'image' },
      validJpeg,
      'image/jpeg',
      'cross.jpg'
    );
    assert.equal(crossMediaResp.status, 404);

    // 12. 24-hour customer service window check: blocks send-media (409), does NOT block text /send
    const oldIncomingIso = new Date(Date.now() - 25 * 60 * 60 * 1000).toISOString();
    const oldRec = store.recordIncomingMessage(clinicA.clinicId, {
      waMessageId: 'wamid.OLD_1',
      fromPhone: '213550000999',
      displayName: 'Old Patient',
      type: 'text',
      text: 'Old msg',
      timestampIso: oldIncomingIso,
    });
    const oldConvId = oldRec.message.conversationId;
    const callsBeforeOldMedia = mockMetaCalls.length;
    const msgCountBeforeOldMedia = store.getMessages(clinicA.clinicId, oldConvId).length;

    const oldMediaSend = await sendMediaForm(
      clinicA.apiKey,
      { conversationId: oldConvId, clientMessageId: 'cli-old-media', type: 'image' },
      validJpeg,
      'image/jpeg',
      'blocked.jpg'
    );
    assert.equal(oldMediaSend.status, 409);
    const oldMediaBody = await oldMediaSend.json();
    assert.equal(oldMediaBody.error, 'OUTSIDE_CUSTOMER_SERVICE_WINDOW');
    assert.equal(oldMediaBody.code, 'OUTSIDE_CUSTOMER_SERVICE_WINDOW');
    assert.ok(typeof oldMediaBody.message === 'string' && oldMediaBody.message.length > 0);
    assert.equal(mockMetaCalls.length, callsBeforeOldMedia, 'Meta must NOT be called outside 24h window for media');
    assert.equal(
      store.getMessages(clinicA.clinicId, oldConvId).length,
      msgCountBeforeOldMedia,
      'No failed outgoing message should be stored when media is blocked by 24h window'
    );

    // Text /v1/messages/send must keep original behavior (NOT blocked by 24h window)
    const oldTextSend = await fetch(`${central.url}/v1/messages/send`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${clinicA.apiKey}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        conversationId: oldConvId,
        clientMessageId: 'cli-old-text',
        type: 'text',
        text: 'Text remains unaffected',
      }),
    });
    assert.equal(oldTextSend.status, 200);
    assert.equal((await oldTextSend.json()).message.status, 'sent');

    // 13. Voice converter unavailable returns 503 without calling Meta
    const noConvDir = fs.mkdtempSync(path.join(os.tmpdir(), 'wa-central-noconv-'));
    const noConvSetup = createCentralApp({
      dataDir: noConvDir,
      adminToken,
      encryptionKeyHex: encKey,
      metaAppSecret: appSecret,
      verifyToken,
      graphApiVersion: 'v99.0',
      graphApiBaseUrl: mockGraph.url,
      voiceConversionAvailable: false,
      logger: () => {},
    });
    const noConvServer = await listen(noConvSetup.app);
    try {
      const c = noConvSetup.store.createClinic({ clinicId: 'nc-clinic', name: 'NC' });
      noConvSetup.store.setLinkCredentials(c.clinicId, {
        phoneNumberId: '1111111111',
        businessAccountId: '2222222222',
        accessToken: secretTokenA,
      });
      const rec = noConvSetup.store.recordIncomingMessage(c.clinicId, {
        waMessageId: 'wamid.NC_1',
        fromPhone: '213550000777',
        type: 'text',
        text: 'Hi',
        timestampIso: new Date().toISOString(),
      });
      const callsBefore = mockMetaCalls.length;
      const fd = new FormData();
      fd.append('conversationId', rec.message.conversationId);
      fd.append('clientMessageId', 'cli-nc-webm');
      fd.append('type', 'voice');
      fd.append('file', new Blob([validWebm], { type: 'audio/webm' }), 'voice.webm');
      const ncResp = await fetch(`${noConvServer.url}/v1/messages/send-media`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${c.apiKey}` },
        body: fd,
      });
      assert.equal(ncResp.status, 503);
      assert.equal((await ncResp.json()).error, 'VOICE_CONVERSION_UNAVAILABLE');
      assert.equal(mockMetaCalls.length, callsBefore);
    } finally {
      await closeServer(noConvServer.server);
      fs.rmSync(noConvDir, { recursive: true, force: true });
    }

    // 14. GET /v1/media/:mediaId security headers (including error responses)
    const pdfFetch = await fetch(`${central.url}/v1/media/MEDIA_PDF_1`, {
      headers: { Authorization: `Bearer ${clinicA.apiKey}` },
    });
    assert.equal(pdfFetch.status, 200);
    assert.equal(pdfFetch.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(pdfFetch.headers.get('content-security-policy'), 'sandbox');
    assert.equal(pdfFetch.headers.get('cache-control'), 'private, max-age=86400');
    assert.equal(pdfFetch.headers.get('content-disposition'), 'attachment');

    const badMediaFetch = await fetch(`${central.url}/v1/media/x!`, {
      headers: { Authorization: `Bearer ${clinicA.apiKey}` },
    });
    assert.equal(badMediaFetch.status, 400);
    assert.equal(badMediaFetch.headers.get('content-security-policy'), 'sandbox');
    assert.equal(badMediaFetch.headers.get('x-content-type-options'), 'nosniff');

    // 15. Approved Template listing (pagination + filtering + cache/refresh) and Template Sending
    const tplFetchBefore = templateFetchCount;
    const tplsResp = await fetch(`${central.url}/v1/whatsapp/templates`, {
      headers: { Authorization: `Bearer ${clinicA.apiKey}` },
    });
    assert.equal(tplsResp.status, 200);
    const tplsBody = await tplsResp.json();
    assert.equal(templateFetchCount, tplFetchBefore + 2, 'Must follow paging.cursors.after across 2 pages');
    assert.equal(tplsBody.cached, false);
    const tplNames = tplsBody.templates.map((t) => t.name);
    assert.ok(tplNames.includes('appointment_reminder'));
    assert.ok(tplNames.includes('clinic_welcome'));
    assert.ok(tplNames.includes('named_not_supported'));
    assert.ok(tplNames.includes('header_image_unsupported'));
    assert.ok(tplNames.includes('button_dynamic_unsupported'));
    assert.ok(!tplNames.includes('pending_hidden'), 'PENDING templates must be filtered out');
    assert.ok(!tplNames.includes('rejected_hidden'), 'REJECTED templates must be filtered out');

    const apptTpl = tplsBody.templates.find((t) => t.name === 'appointment_reminder');
    assert.equal(apptTpl.supported, true);
    assert.equal(apptTpl.variableCount, 2);
    assert.equal(tplsBody.templates.find((t) => t.name === 'clinic_welcome').variableCount, 0);
    assert.equal(tplsBody.templates.find((t) => t.name === 'named_not_supported').supported, false);
    assert.equal(tplsBody.templates.find((t) => t.name === 'header_image_unsupported').supported, false);
    assert.equal(tplsBody.templates.find((t) => t.name === 'button_dynamic_unsupported').supported, false);

    // Cache hit (no extra Meta calls)
    const tplsCached = await (
      await fetch(`${central.url}/v1/whatsapp/templates`, {
        headers: { Authorization: `Bearer ${clinicA.apiKey}` },
      })
    ).json();
    assert.equal(tplsCached.cached, true);
    assert.equal(templateFetchCount, tplFetchBefore + 2);

    // Refresh bypasses cache
    const tplsRefreshed = await (
      await fetch(`${central.url}/v1/whatsapp/templates?refresh=1`, {
        headers: { Authorization: `Bearer ${clinicA.apiKey}` },
      })
    ).json();
    assert.equal(tplsRefreshed.cached, false);
    assert.equal(templateFetchCount, tplFetchBefore + 4);

    // 15a. Send template to NEW international phone
    const sensitiveTplPhone = '213550778899';
    const sensitiveTplVar1 = 'SECRET_PATIENT_NAME_TPL';
    const sensitiveTplVar2 = 'SECRET_APPT_DATE_2026';
    const tplSendNew = await fetch(`${central.url}/v1/messages/send-template`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${clinicA.apiKey}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        toPhone: sensitiveTplPhone,
        clientMessageId: 'cli-tpl-new-1',
        templateName: 'appointment_reminder',
        languageCode: 'ar',
        variables: [sensitiveTplVar1, sensitiveTplVar2],
      }),
    });
    assert.equal(tplSendNew.status, 200);
    const tplNewData = await tplSendNew.json();
    assert.equal(tplNewData.message.status, 'sent');
    assert.equal(tplNewData.message.templateMeta?.name, 'appointment_reminder');
    assert.equal(tplNewData.message.text, `مرحباً ${sensitiveTplVar1}، موعدك يوم ${sensitiveTplVar2}.`);

    const lastTplCall = [...mockMetaCalls].reverse().find((c) => c.body?.type === 'template');
    assert.ok(lastTplCall);
    assert.equal(lastTplCall.body.to, sensitiveTplPhone);
    assert.deepEqual(lastTplCall.body.template, {
      name: 'appointment_reminder',
      language: { code: 'ar' },
      components: [
        {
          type: 'body',
          parameters: [
            { type: 'text', text: sensitiveTplVar1 },
            { type: 'text', text: sensitiveTplVar2 },
          ],
        },
      ],
    });

    // 15b. Idempotency with same clientMessageId does not call Meta again
    const callsBeforeTplRetry = mockMetaCalls.length;
    const tplRetry = await fetch(`${central.url}/v1/messages/send-template`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${clinicA.apiKey}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        toPhone: sensitiveTplPhone,
        clientMessageId: 'cli-tpl-new-1',
        templateName: 'appointment_reminder',
        languageCode: 'ar',
        variables: [sensitiveTplVar1, sensitiveTplVar2],
      }),
    });
    assert.equal(tplRetry.status, 200);
    assert.equal((await tplRetry.json()).duplicate, true);
    assert.equal(mockMetaCalls.length, callsBeforeTplRetry);

    // 15c. Send 0-variable template into existing expired conversation
    const tplSendConv = await fetch(`${central.url}/v1/messages/send-template`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${clinicA.apiKey}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        conversationId: oldConvId,
        clientMessageId: 'cli-tpl-conv-1',
        templateName: 'clinic_welcome',
        languageCode: 'ar',
        variables: [],
      }),
    });
    assert.equal(tplSendConv.status, 200);
    const tplConvCall = [...mockMetaCalls].reverse().find((c) => c.body?.template?.name === 'clinic_welcome');
    assert.ok(tplConvCall);
    assert.deepEqual(tplConvCall.body.template, {
      name: 'clinic_welcome',
      language: { code: 'ar' },
    });

    // 15d. Validation failures
    for (const badPhone of ['+213550112233', '00213550112233', '0550112233', '12345']) {
      const r = await fetch(`${central.url}/v1/messages/send-template`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${clinicA.apiKey}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          toPhone: badPhone,
          clientMessageId: `cli-bad-ph-${badPhone}`,
          templateName: 'clinic_welcome',
          languageCode: 'ar',
          variables: [],
        }),
      });
      assert.equal(r.status, 400, `Bad phone ${badPhone} must fail with 400`);
      assert.equal((await r.json()).code, 'INVALID_PHONE');
    }

    const bothRecipients = await fetch(`${central.url}/v1/messages/send-template`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${clinicA.apiKey}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        conversationId: oldConvId,
        toPhone: '213550112233',
        clientMessageId: 'cli-both-rec',
        templateName: 'clinic_welcome',
        languageCode: 'ar',
        variables: [],
      }),
    });
    assert.equal(bothRecipients.status, 400);

    const wrongVarCount = await fetch(`${central.url}/v1/messages/send-template`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${clinicA.apiKey}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        toPhone: '213550112233',
        clientMessageId: 'cli-wrong-vars',
        templateName: 'appointment_reminder',
        languageCode: 'ar',
        variables: ['only one'],
      }),
    });
    assert.equal(wrongVarCount.status, 400);
    assert.equal((await wrongVarCount.json()).code, 'INVALID_TEMPLATE_VARIABLES');

    for (const badVal of ['line1\nline2', 'col1\tcol2', 'five     spaces', '   ']) {
      const r = await fetch(`${central.url}/v1/messages/send-template`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${clinicA.apiKey}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          toPhone: '213550112233',
          clientMessageId: `cli-bad-var-${Buffer.from(badVal).toString('hex')}`,
          templateName: 'appointment_reminder',
          languageCode: 'ar',
          variables: [badVal, 'ok'],
        }),
      });
      assert.equal(r.status, 400, `Forbidden variable value must fail: ${JSON.stringify(badVal)}`);
      assert.equal((await r.json()).code, 'INVALID_TEMPLATE_VARIABLES');
    }

    const unapprovedTpl = await fetch(`${central.url}/v1/messages/send-template`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${clinicA.apiKey}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        toPhone: '213550112233',
        clientMessageId: 'cli-unapproved',
        templateName: 'pending_hidden',
        languageCode: 'ar',
        variables: [],
      }),
    });
    assert.equal(unapprovedTpl.status, 404);
    assert.equal((await unapprovedTpl.json()).code, 'TEMPLATE_NOT_FOUND');

    const unsupportedTpl = await fetch(`${central.url}/v1/messages/send-template`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${clinicA.apiKey}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        toPhone: '213550112233',
        clientMessageId: 'cli-unsupported',
        templateName: 'named_not_supported',
        languageCode: 'ar',
        variables: [],
      }),
    });
    assert.equal(unsupportedTpl.status, 400);
    assert.equal((await unsupportedTpl.json()).code, 'TEMPLATE_UNSUPPORTED');

    // 15e. Tenant isolation on send-template
    const crossTpl = await fetch(`${central.url}/v1/messages/send-template`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${clinicB.apiKey}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        conversationId: oldConvId,
        clientMessageId: 'cli-cross-tpl',
        templateName: 'clinic_welcome',
        languageCode: 'ar',
        variables: [],
      }),
    });
    assert.equal(crossTpl.status, 404);

    // 15f. Meta failure returns 502 with failed message object
    forceNextTemplateSendFail = true;
    const tplFailResp = await fetch(`${central.url}/v1/messages/send-template`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${clinicA.apiKey}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        toPhone: '213550112233',
        clientMessageId: 'cli-tpl-fail-1',
        templateName: 'clinic_welcome',
        languageCode: 'ar',
        variables: [],
      }),
    });
    assert.equal(tplFailResp.status, 502);
    const tplFailBody = await tplFailResp.json();
    assert.equal(tplFailBody.message?.status, 'failed');
    assert.ok(typeof tplFailBody.error === 'string' && tplFailBody.error.length > 0);
    assert.ok(typeof tplFailBody.code === 'string' && tplFailBody.code.length > 0);

    // 15g. Rate limit (2 per minute max)
    const rateDir = fs.mkdtempSync(path.join(os.tmpdir(), 'wa-central-rate-'));
    const rateSetup = createCentralApp({
      dataDir: rateDir,
      adminToken,
      encryptionKeyHex: encKey,
      metaAppSecret: appSecret,
      verifyToken,
      graphApiVersion: 'v99.0',
      graphApiBaseUrl: mockGraph.url,
      templateMaxPerMinute: 2,
      logger: () => {},
    });
    const rateServer = await listen(rateSetup.app);
    try {
      const rc = rateSetup.store.createClinic({ clinicId: 'rate-clinic', name: 'Rate' });
      rateSetup.store.setLinkCredentials(rc.clinicId, {
        phoneNumberId: '1111111111',
        businessAccountId: '2222222222',
        accessToken: secretTokenA,
      });
      const r1 = await fetch(`${rateServer.url}/v1/messages/send-template`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${rc.apiKey}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          toPhone: '213550112244',
          clientMessageId: 'rl-1',
          templateName: 'clinic_welcome',
          languageCode: 'ar',
          variables: [],
        }),
      });
      const r2 = await fetch(`${rateServer.url}/v1/messages/send-template`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${rc.apiKey}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          toPhone: '213550112244',
          clientMessageId: 'rl-2',
          templateName: 'clinic_welcome',
          languageCode: 'ar',
          variables: [],
        }),
      });
      const r3 = await fetch(`${rateServer.url}/v1/messages/send-template`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${rc.apiKey}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          toPhone: '213550112244',
          clientMessageId: 'rl-3',
          templateName: 'clinic_welcome',
          languageCode: 'ar',
          variables: [],
        }),
      });
      assert.equal(r1.status, 200);
      assert.equal(r2.status, 200);
      assert.equal(r3.status, 429);
      assert.equal((await r3.json()).code, 'RATE_LIMITED');
    } finally {
      await closeServer(rateServer.server);
      fs.rmSync(rateDir, { recursive: true, force: true });
    }

    // 15h. Template Management: GET /v1/whatsapp/templates/all & POST /v1/whatsapp/templates
    const allTplsResp = await fetch(`${central.url}/v1/whatsapp/templates/all`, {
      headers: { Authorization: `Bearer ${clinicA.apiKey}` },
    });
    assert.equal(allTplsResp.status, 200);
    const allTplsBody = await allTplsResp.json();
    assert.equal(allTplsBody.cached, false);
    const allNames = allTplsBody.templates.map((t) => t.name);
    assert.ok(allNames.includes('appointment_reminder'));
    assert.ok(allNames.includes('pending_hidden'), 'All endpoint must include PENDING templates');
    assert.ok(allNames.includes('rejected_hidden'), 'All endpoint must include REJECTED templates');
    assert.ok(allNames.includes('appeal_status_tpl'), 'Unknown status templates must be returned as-is');
    const rejTpl = allTplsBody.templates.find((t) => t.name === 'rejected_hidden');
    assert.equal(rejTpl.rejectedReason, 'PROMOTIONAL');
    assert.equal(rejTpl.id, 'tpl_id_rejected');
    assert.equal(allTplsBody.templates.find((t) => t.name === 'appeal_status_tpl').status, 'IN_APPEAL');

    // Filter ?status=PENDING + cache hit
    const pendingOnly = await (
      await fetch(`${central.url}/v1/whatsapp/templates/all?status=PENDING`, {
        headers: { Authorization: `Bearer ${clinicA.apiKey}` },
      })
    ).json();
    assert.equal(pendingOnly.cached, true);
    assert.equal(pendingOnly.templates.length, 1);
    assert.equal(pendingOnly.templates[0].name, 'pending_hidden');

    // Valid template creation with header, body + 2 vars + examples, footer, and 3 buttons
    const secretCreateBody = 'مرحباً SECRET_BODY_TEXT {{1}} نذكرك بموعدك يوم {{2}} في العيادة.';
    const secretExample1 = 'SECRET_EXAMPLE_VAL_ONE';
    const secretExample2 = 'SECRET_EXAMPLE_VAL_TWO';
    const createOkResp = await fetch(`${central.url}/v1/whatsapp/templates`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${clinicA.apiKey}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: 'clinic_appt_v2',
        language: 'ar',
        category: 'UTILITY',
        allowCategoryChange: true,
        header: { text: 'تذكير موعد' },
        body: { text: secretCreateBody, examples: [secretExample1, secretExample2] },
        footer: { text: 'عيادة الأسنان' },
        buttons: [
          { type: 'QUICK_REPLY', text: 'تأكيد' },
          { type: 'PHONE_NUMBER', text: 'اتصال', phoneNumber: '+213550112233' },
          { type: 'URL', text: 'الموقع', url: 'https://example.com/clinic' },
        ],
      }),
    });
    assert.equal(createOkResp.status, 201);
    const createOkData = await createOkResp.json();
    assert.equal(createOkData.status, 'PENDING');
    assert.equal(createOkData.category, 'UTILITY');
    assert.ok(createOkData.id);
    assert.equal(lastTemplateCreatePayload.name, 'clinic_appt_v2');
    assert.equal(lastTemplateCreatePayload.language, 'ar');
    assert.equal(lastTemplateCreatePayload.category, 'UTILITY');
    assert.equal(lastTemplateCreatePayload.parameter_format, 'POSITIONAL');
    assert.equal(lastTemplateCreatePayload.allow_category_change, true);
    const createdBodyComp = lastTemplateCreatePayload.components.find((c) => c.type === 'BODY');
    assert.deepEqual(createdBodyComp.example, { body_text: [[secretExample1, secretExample2]] });

    // Both caches must be invalidated after successful creation
    const afterCreateApproved = await (
      await fetch(`${central.url}/v1/whatsapp/templates`, {
        headers: { Authorization: `Bearer ${clinicA.apiKey}` },
      })
    ).json();
    assert.equal(afterCreateApproved.cached, false);
    const afterCreateAll = await (
      await fetch(`${central.url}/v1/whatsapp/templates/all`, {
        headers: { Authorization: `Bearer ${clinicA.apiKey}` },
      })
    ).json();
    assert.equal(afterCreateAll.cached, false);

    // Invalid create cases -> all 400
    const badCreateCases = [
      { label: 'bad name uppercase', payload: { name: 'BadName', language: 'ar', category: 'UTILITY', body: { text: 'مرحباً بكم', examples: [] } } },
      { label: 'unsupported lang', payload: { name: 'ok_name', language: 'xx_YY', category: 'UTILITY', body: { text: 'مرحباً بكم', examples: [] } } },
      { label: 'auth category', payload: { name: 'ok_name', language: 'ar', category: 'AUTHENTICATION', body: { text: 'مرحباً بكم', examples: [] } } },
      { label: 'leading var', payload: { name: 'ok_name', language: 'ar', category: 'UTILITY', body: { text: '{{1}} مرحباً بكم في العيادة', examples: ['أحمد'] } } },
      { label: 'trailing var', payload: { name: 'ok_name', language: 'ar', category: 'UTILITY', body: { text: 'مرحباً بكم في العيادة {{1}}', examples: ['أحمد'] } } },
      { label: 'gap in vars', payload: { name: 'ok_name', language: 'ar', category: 'UTILITY', body: { text: 'مرحباً {{1}} وموعدك يوم {{3}} في العيادة', examples: ['أحمد', 'الأحد'] } } },
      { label: 'missing examples', payload: { name: 'ok_name', language: 'ar', category: 'UTILITY', body: { text: 'مرحباً {{1}} في عيادتنا', examples: [] } } },
      { label: 'newline in example', payload: { name: 'ok_name', language: 'ar', category: 'UTILITY', body: { text: 'مرحباً {{1}} في عيادتنا', examples: ['أحمد\nمحمد'] } } },
      { label: '5 spaces in example', payload: { name: 'ok_name', language: 'ar', category: 'UTILITY', body: { text: 'مرحباً {{1}} في عيادتنا', examples: ['أحمد     محمد'] } } },
      { label: 'header with var', payload: { name: 'ok_name', language: 'ar', category: 'UTILITY', header: { text: 'مرحباً {{1}}' }, body: { text: 'نص صالح للرسالة', examples: [] } } },
      { label: 'http button url', payload: { name: 'ok_name', language: 'ar', category: 'UTILITY', body: { text: 'نص صالح للرسالة', examples: [] }, buttons: [{ type: 'URL', text: 'رابط', url: 'http://example.com' }] } },
      { label: 'too many buttons', payload: { name: 'ok_name', language: 'ar', category: 'UTILITY', body: { text: 'نص صالح للرسالة', examples: [] }, buttons: Array.from({ length: 11 }, (_, i) => ({ type: 'QUICK_REPLY', text: `زر${i}` })) } },
    ];
    for (const tc of badCreateCases) {
      const r = await fetch(`${central.url}/v1/whatsapp/templates`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${clinicA.apiKey}`, 'Content-Type': 'application/json' },
        body: JSON.stringify(tc.payload),
      });
      assert.equal(r.status, 400, `Expected 400 for ${tc.label}, got ${r.status}`);
      const b = await r.json();
      assert.ok(b.code && b.error && typeof b.message === 'string');
    }

    // Meta error mappings (permission, duplicate, hourly limit)
    for (const tc of [
      { mockErr: { code: 10, message: 'No whatsapp_business_management permission' }, expectCode: 'META_PERMISSION_DENIED' },
      { mockErr: { code: 100, error_subcode: 2388024, message: 'Template already exists' }, expectCode: 'TEMPLATE_DUPLICATE' },
      { mockErr: { code: 100, error_subcode: 2388019, message: 'Template limit exceeded' }, expectCode: 'META_RATE_LIMIT' },
    ]) {
      nextTemplateCreateMockError = tc.mockErr;
      const r = await fetch(`${central.url}/v1/whatsapp/templates`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${clinicA.apiKey}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: 'meta_err_test',
          language: 'ar',
          category: 'UTILITY',
          body: { text: 'نص رسالة اختبارية صالحة', examples: [] },
        }),
      });
      assert.equal(r.status, 502);
      const b = await r.json();
      assert.equal(b.code, tc.expectCode);
      assert.ok(typeof b.message === 'string' && b.message.length > 0);
    }

    // Tenant isolation: clinic B cannot list/create using clinic A's WABA
    const isoB = await fetch(`${central.url}/v1/whatsapp/templates/all`, {
      headers: { Authorization: `Bearer ${clinicB.apiKey}` },
    });
    assert.equal(isoB.status, 502);

    // Hourly create rate limit (max 2 per hour)
    const createRateDir = fs.mkdtempSync(path.join(os.tmpdir(), 'wa-central-tpl-crate-'));
    const createRateSetup = createCentralApp({
      dataDir: createRateDir,
      adminToken,
      encryptionKeyHex: encKey,
      metaAppSecret: appSecret,
      verifyToken,
      graphApiVersion: 'v99.0',
      graphApiBaseUrl: mockGraph.url,
      templateCreateMaxPerHour: 2,
      logger: () => {},
    });
    const createRateSrv = await listen(createRateSetup.app);
    try {
      const cc = createRateSetup.store.createClinic({ clinicId: 'crate-clinic', name: 'CRate' });
      createRateSetup.store.setLinkCredentials(cc.clinicId, {
        phoneNumberId: '1111111111',
        businessAccountId: '2222222222',
        accessToken: secretTokenA,
      });
      const mk = (name) =>
        fetch(`${createRateSrv.url}/v1/whatsapp/templates`, {
          method: 'POST',
          headers: { Authorization: `Bearer ${cc.apiKey}`, 'Content-Type': 'application/json' },
          body: JSON.stringify({
            name,
            language: 'ar',
            category: 'UTILITY',
            body: { text: 'نص رسالة اختبارية صالحة', examples: [] },
          }),
        });
      assert.equal((await mk('tpl_r_1')).status, 201);
      assert.equal((await mk('tpl_r_2')).status, 201);
      const r3 = await mk('tpl_r_3');
      assert.equal(r3.status, 429);
      assert.equal((await r3.json()).code, 'RATE_LIMITED');
    } finally {
      await closeServer(createRateSrv.server);
      fs.rmSync(createRateDir, { recursive: true, force: true });
    }

    // 16. Logs must never leak secrets, filenames, captions, message bodies, template variables, template creation text/examples, or full phone numbers
    const joinedLogs = logs.join('\n');
    for (const forbidden of [
      secretTokenA,
      secretTokenB,
      clinicA.apiKey,
      clinicB.apiKey,
      appSecret,
      verifyToken,
      sensitiveFilename,
      sensitiveCaption,
      'SECRET_REPORT_NAME.pdf',
      'Hello from patient A',
      'Reply from clinic A',
      '213550000111',
      sensitiveTplPhone,
      sensitiveTplVar1,
      sensitiveTplVar2,
      secretCreateBody,
      secretExample1,
      secretExample2,
    ]) {
      assert.ok(!joinedLogs.includes(forbidden), `Log leaked sensitive value: ${forbidden}`);
    }

    console.log('CENTRAL_BACKEND_TESTS_PASSED', {
      mockMetaCalls: mockMetaCalls.length,
      converterCalls,
      logEntries: logs.length,
      templateFetchCount,
    });
  } finally {
    await closeServer(central.server);
    await closeServer(mockGraph.server);
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
}

runTests().catch((err) => {
  console.error('CENTRAL_BACKEND_TESTS_FAILED:', err);
  process.exit(1);
});
