/**
 * Minka Lab — Cloudflare Pages & Workers Entry Point (_worker.js)
 *
 * 1. Procesa POST /api/register para almacenar registros en D1 y enviar alertas.
 * 2. Para el resto de rutas, sirve los archivos estáticos mediante env.ASSETS.fetch()
 *    con cabeceras de seguridad HTTP estándar.
 */

const ALLOWED_ORIGINS = new Set([
  "https://minkalab.net",
  "https://www.minkalab.net",
]);

const MAX_BODY_BYTES = 8192;
const RATE_LIMIT_WINDOW_SEC = 600; // 10 minutos
const RATE_LIMIT_MAX_REQ = 5;
const ISOLATE_RATE_BUCKETS = new Map();

const SECURITY_HEADERS = {
  "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
  "Content-Security-Policy":
    "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.tailwindcss.com; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' data: https://fonts.gstatic.com; img-src 'self' data: https:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
};

function getCorsHeaders(request) {
  const origin = (request.headers.get("Origin") || "").trim();
  const headers = {
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Vary": "Origin",
  };
  if (ALLOWED_ORIGINS.has(origin)) {
    headers["Access-Control-Allow-Origin"] = origin;
  }
  return headers;
}

function withSecurityHeaders(response) {
  const headers = new Headers(response.headers);
  for (const [k, v] of Object.entries(SECURITY_HEADERS)) {
    if (!headers.has(k)) {
      headers.set(k, v);
    }
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

async function checkRateLimit(clientIp) {
  const nowSec = Math.floor(Date.now() / 1000);
  const bucketKey = `${clientIp}:${Math.floor(nowSec / RATE_LIMIT_WINDOW_SEC)}`;

  // 1. In-isolate fast counter
  const currentMem = (ISOLATE_RATE_BUCKETS.get(bucketKey) || 0) + 1;
  if (ISOLATE_RATE_BUCKETS.size > 500) {
    ISOLATE_RATE_BUCKETS.clear();
  }
  ISOLATE_RATE_BUCKETS.set(bucketKey, currentMem);
  if (currentMem > RATE_LIMIT_MAX_REQ) {
    return false;
  }

  // 2. Edge Cache counter (persists across short isolate recycles on same colo)
  if (typeof caches !== "undefined" && caches.default) {
    try {
      const cacheReq = new Request(
        `https://minkalab.internal/rl/${encodeURIComponent(bucketKey)}`,
        { method: "GET" }
      );
      const cached = await caches.default.match(cacheReq);
      const prevCount = cached ? Number(await cached.text()) || 0 : 0;
      const nextCount = Math.max(prevCount + 1, currentMem);
      ISOLATE_RATE_BUCKETS.set(bucketKey, nextCount);
      if (nextCount > RATE_LIMIT_MAX_REQ) {
        return false;
      }
      await caches.default.put(
        cacheReq,
        new Response(String(nextCount), {
          headers: { "Cache-Control": `public, max-age=${RATE_LIMIT_WINDOW_SEC}` },
        })
      );
    } catch {
      // Fallback to in-isolate counter on cache error
    }
  }

  return true;
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    // Ruta de la API de registro
    if (url.pathname === "/api/register") {
      const corsHeaders = getCorsHeaders(request);

      if (request.method === "OPTIONS") {
        return new Response(null, {
          status: 204,
          headers: {
            ...SECURITY_HEADERS,
            ...corsHeaders,
            "Access-Control-Max-Age": "86400",
          },
        });
      }

      if (request.method === "POST") {
        return handleRegister(request, env, corsHeaders);
      }

      return new Response(JSON.stringify({ error: "Método no permitido" }), {
        status: 405,
        headers: { "Content-Type": "application/json", ...SECURITY_HEADERS, ...corsHeaders },
      });
    }

    // Servir activos estáticos del sitio (HTML, CSS, JS, imágenes, etc.)
    if (env.ASSETS && typeof env.ASSETS.fetch === "function") {
      const assetResp = await env.ASSETS.fetch(request);
      return withSecurityHeaders(assetResp);
    }

    return withSecurityHeaders(await fetch(request));
  },
};

async function handleRegister(request, env, corsHeaders) {
  const jsonHeaders = {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    ...SECURITY_HEADERS,
    ...corsHeaders,
  };

  try {
    // 0. Enforce Origin check when browser sends an Origin header
    const origin = (request.headers.get("Origin") || "").trim();
    if (origin && !ALLOWED_ORIGINS.has(origin)) {
      return new Response(
        JSON.stringify({ error: "Origen no autorizado." }),
        { status: 403, headers: jsonHeaders }
      );
    }

    // 1. Per-IP Rate Limiting
    const clientIp = request.headers.get("cf-connecting-ip") || "unknown";
    const withinLimit = await checkRateLimit(clientIp);
    if (!withinLimit) {
      return new Response(
        JSON.stringify({ error: "Demasiadas solicitudes. Por favor intenta nuevamente en unos minutos." }),
        { status: 429, headers: { ...jsonHeaders, "Retry-After": String(RATE_LIMIT_WINDOW_SEC) } }
      );
    }

    // 2. Enforce strict body size limit before parsing JSON
    const contentLength = Number(request.headers.get("content-length") || 0);
    if (contentLength > MAX_BODY_BYTES) {
      return new Response(
        JSON.stringify({ error: "Solicitud demasiado grande." }),
        { status: 413, headers: jsonHeaders }
      );
    }
    const rawText = await request.text();
    if (rawText.length > MAX_BODY_BYTES) {
      return new Response(
        JSON.stringify({ error: "Solicitud demasiado grande." }),
        { status: 413, headers: jsonHeaders }
      );
    }

    let data;
    try {
      data = JSON.parse(rawText);
    } catch {
      return new Response(
        JSON.stringify({ error: "Formato JSON inválido." }),
        { status: 400, headers: jsonHeaders }
      );
    }

    if (!data || typeof data !== "object") {
      return new Response(
        JSON.stringify({ error: "Datos de registro inválidos." }),
        { status: 400, headers: jsonHeaders }
      );
    }

    // 3. Detección Anti-Spam (Honeypot)
    if (typeof data.website_url_trap === "string" && data.website_url_trap.trim() !== "") {
      return new Response(JSON.stringify({ success: true, message: "OK" }), {
        status: 200,
        headers: jsonHeaders,
      });
    }

    const nombre = String(data.nombre || "").trim().slice(0, 120);
    const contacto = String(data.contacto || "").trim().slice(0, 160);
    const ubicacion = String(data.ubicacion || "").trim().slice(0, 120);
    const rol = String(data.rol || "").trim().slice(0, 80);

    // 4. Validación de campos mínimos obligatorios
    if (!nombre || !contacto) {
      return new Response(
        JSON.stringify({ error: "Nombre y datos de contacto son obligatorios." }),
        { status: 400, headers: jsonHeaders }
      );
    }

    const userAgent = (request.headers.get("user-agent") || "Desconocido").slice(0, 256);
    const fechaHora = new Date().toISOString();

    // 5. Almacenamiento en Cloudflare D1
    let dbSuccess = false;

    if (env.DB) {
      try {
        await env.DB.prepare(
          `INSERT INTO registros (nombre, contacto, ubicacion, rol, ip, user_agent, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)`
        )
          .bind(nombre, contacto, ubicacion, rol, clientIp, userAgent, fechaHora)
          .run();
        dbSuccess = true;
      } catch (dbErr) {
        console.error("Error al insertar en D1:", dbErr);
      }
    } else {
      console.warn("env.DB no está vinculado en Cloudflare.");
    }

    // 6. Credenciales estrictamente desde Cloudflare Worker Secrets
    const resendApiKey = env.RESEND_API_KEY ? env.RESEND_API_KEY.trim() : null;
    const telegramToken = env.TELEGRAM_BOT_TOKEN ? env.TELEGRAM_BOT_TOKEN.trim() : null;
    const telegramChatId = env.TELEGRAM_CHAT_ID ? env.TELEGRAM_CHAT_ID.trim() : null;

    const notificationPromises = [];

    // 6.A Telegram Bot
    if (telegramToken && telegramChatId) {
      const telegramText =
        `🤝 *Nuevo Registro en Minka Lab*\n\n` +
        `👤 *Nombre:* ${escapeTelegramMarkdown(nombre)}\n` +
        `📱 *Contacto:* ${escapeTelegramMarkdown(contacto)}\n` +
        `📍 *Ubicación:* ${escapeTelegramMarkdown(ubicacion || "No especificada")}\n` +
        `🎯 *Rol / Interés:* ${escapeTelegramMarkdown(rol || "No especificado")}\n` +
        `🕒 *Fecha:* ${escapeTelegramMarkdown(new Date().toLocaleString("es-BO", { timeZone: "America/La_Paz" }))}\n` +
        `💾 *Guardado en D1:* ${dbSuccess ? "Sí" : "No"}`;

      notificationPromises.push(
        (async () => {
          try {
            const res = await fetch(`https://api.telegram.org/bot${telegramToken}/sendMessage`, {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({
                chat_id: telegramChatId,
                text: telegramText,
                parse_mode: "Markdown",
              }),
            });
            if (!res.ok) {
              console.error(`Telegram Error (${res.status})`);
            }
          } catch (telErr) {
            console.error("Excepción al conectar con Telegram:", telErr);
          }
        })()
      );
    }

    // 6.B Notificación vía Resend API
    if (resendApiKey) {
      const fromAddress = env.FROM_EMAIL ? env.FROM_EMAIL.trim() : "Minka Lab <notificaciones@minkalab.net>";
      const toAddress = env.NOTIFY_EMAIL ? env.NOTIFY_EMAIL.trim() : "contact@minkalab.net";

      const emailHtml = `
        <div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; padding: 24px; color: #212529; background-color: #f8f9fa;">
          <div style="background-color: #ffffff; padding: 24px; border-radius: 6px; border-left: 4px solid #fab648; box-shadow: 0 2px 8px rgba(0,0,0,0.05);">
            <h2 style="color: #a8650c; margin-top: 0;">Nuevo Registro en Súmate / Voluntariado</h2>
            <p>Se ha recibido una nueva solicitud a través del sitio web:</p>
            <table style="width: 100%; border-collapse: collapse; margin-top: 16px;">
              <tr style="border-bottom: 1px solid #e9ecef;"><td style="padding: 10px 0; font-weight: 600; width: 140px;">Nombre:</td><td>${escapeHtml(nombre)}</td></tr>
              <tr style="border-bottom: 1px solid #e9ecef;"><td style="padding: 10px 0; font-weight: 600;">Contacto:</td><td>${escapeHtml(contacto)}</td></tr>
              <tr style="border-bottom: 1px solid #e9ecef;"><td style="padding: 10px 0; font-weight: 600;">Ubicación:</td><td>${escapeHtml(ubicacion || "No especificada")}</td></tr>
              <tr style="border-bottom: 1px solid #e9ecef;"><td style="padding: 10px 0; font-weight: 600;">Rol de Interés:</td><td>${escapeHtml(rol || "No especificado")}</td></tr>
              <tr><td style="padding: 10px 0; font-weight: 600;">Guardado en D1:</td><td>${dbSuccess ? "✅ Exitoso" : "⚠️ Error / No configurado"}</td></tr>
            </table>
            <div style="margin-top: 24px; font-size: 0.85rem; color: #6c757d; border-top: 1px solid #e9ecef; padding-top: 12px;">
              Minka Lab Initiative &bull; <a href="https://minkalab.net" style="color: #00767c;">minkalab.net</a>
            </div>
          </div>
        </div>
      `;

      notificationPromises.push(
        (async () => {
          try {
            const res = await fetch("https://api.resend.com/emails", {
              method: "POST",
              headers: {
                Authorization: `Bearer ${resendApiKey}`,
                "Content-Type": "application/json",
              },
              body: JSON.stringify({
                from: fromAddress,
                to: [toAddress],
                subject: `[Minka Lab] Nuevo Registro: ${nombre} (${rol})`,
                html: emailHtml,
              }),
            });
            if (!res.ok) {
              console.error(`Resend API Error (HTTP ${res.status})`);
            }
          } catch (resendErr) {
            console.error("Excepción al conectar con Resend:", resendErr);
          }
        })()
      );
    }

    // 6.C Notificación vía Cloudflare Email Routing binding (si está vinculado send_email)
    if (env.SEND_EMAIL) {
      try {
        const { EmailMessage } = await import("cloudflare:email");
        const rawMime = [
          `From: ${env.FROM_EMAIL || "notificaciones@minkalab.net"}`,
          `To: ${env.NOTIFY_EMAIL || "contact@minkalab.net"}`,
          `Subject: =?UTF-8?B?${btoa(unescape(encodeURIComponent(`[Minka Lab] Nuevo Registro: ${nombre}`)))}?=`,
          `Content-Type: text/plain; charset=UTF-8`,
          ``,
          `Nuevo Registro en Minka Lab:`,
          `• Nombre: ${nombre}`,
          `• Contacto: ${contacto}`,
          `• Ubicación: ${ubicacion || "No especificada"}`,
          `• Rol: ${rol}`,
          `• Fecha: ${new Date().toLocaleString("es-BO", { timeZone: "America/La_Paz" })}`,
        ].join("\r\n");

        const message = new EmailMessage(
          env.FROM_EMAIL || "notificaciones@minkalab.net",
          env.NOTIFY_EMAIL || "contact@minkalab.net",
          rawMime
        );
        notificationPromises.push(
          env.SEND_EMAIL.send(message).catch((e) => {
            console.error("Error en env.SEND_EMAIL:", e);
          })
        );
      } catch (emailErr) {
        console.warn("No se pudo usar cloudflare:email:", emailErr);
      }
    }

    await Promise.allSettled(notificationPromises);

    return new Response(
      JSON.stringify({
        success: true,
        message: "¡Registro recibido con éxito!",
      }),
      {
        status: 200,
        headers: jsonHeaders,
      }
    );
  } catch (error) {
    console.error("Error general en handleRegister:", error);
    return new Response(
      JSON.stringify({ error: "Ocurrió un error al procesar el registro." }),
      { status: 500, headers: jsonHeaders }
    );
  }
}

function escapeTelegramMarkdown(str) {
  return (str || "").replace(/[_*[\]()~`>#+\-=|{}.!]/g, "\\$&");
}

function escapeHtml(str) {
  return (str || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}
