
const AUTH_URL =
  "https://bereans-shield-auth-preview.sbwest4082.workers.dev";

const COOKIE_NAME = "__Host-bereans_home_session";

function json(data, status = 200, headers = {}) {
  return Response.json(data, {
    status,
    headers: {
      "Cache-Control": "no-store",
      ...headers
    }
  });
}

function getToken(request) {
  const cookies = request.headers.get("Cookie") || "";

  const matches = cookies
    .split(";")
    .map(value => value.trim())
    .filter(value => value.startsWith(COOKIE_NAME + "="));

  if (matches.length !== 1) {
    return null;
  }

  const token = matches[0].slice(COOKIE_NAME.length + 1);

  return /^[a-f0-9]{64}$/.test(token)
    ? token
    : null;
}

function sessionCookie(token, maxAge) {
  return `${COOKIE_NAME}=${token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`;
}

function clearCookie() {
  return sessionCookie("", 0);
}

async function authRequest(env, path, options = {}) {
  return env.AUTH_SERVICE.fetch(
    AUTH_URL + path,
    {
      ...options,
      redirect: "manual"
    }
  );
}

const SSO_HOME_ORIGIN =
  "https://bereans-shield-home-preview.sbwest4082.workers.dev";

const SSO_BIBLE_CALLBACK =
  "https://bereans-bible-study-preview.sbwest4082.workers.dev/auth/callback";

function validateSSORequest(params) {
  const required = [
    "client_id",
    "redirect_uri",
    "state",
    "code_challenge",
    "code_challenge_method"
  ];

  for (const key of params.keys()) {
    if (!required.includes(key)) {
      return null;
    }
  }

  for (const key of required) {
    if (params.getAll(key).length !== 1) {
      return null;
    }
  }

  const clientId = params.get("client_id");
  const redirectUri = params.get("redirect_uri");
  const state = params.get("state");
  const challenge = params.get("code_challenge");
  const method = params.get("code_challenge_method");

  if (clientId !== "bible-study") {
    return null;
  }

  if (redirectUri !== SSO_BIBLE_CALLBACK) {
    return null;
  }

  if (!/^[a-f0-9]{64}$/.test(state)) {
    return null;
  }

  if (!/^[A-Za-z0-9_-]{43}$/.test(challenge)) {
    return null;
  }

  if (method !== "S256") {
    return null;
  }

  return {
    client_id: clientId,
    redirect_uri: redirectUri,
    state,
    code_challenge: challenge,
    code_challenge_method: method
  };
}

function ssoResponseHeaders() {
  return new Headers({
    "Cache-Control": "no-store, private",
    "Pragma": "no-cache",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Content-Security-Policy":
      "default-src 'none'; " +
      "frame-ancestors 'none'; " +
      "base-uri 'none'; " +
      "form-action 'self'"
  });
}

function ssoError(message, status = 400) {
  const headers = ssoResponseHeaders();

  headers.set(
    "Content-Type",
    "application/json; charset=utf-8"
  );

  return new Response(
    JSON.stringify({ error: message }),
    { status, headers }
  );
}

function escapeSSOHtml(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

const SSO_TRANSACTION_COOKIE =
  "__Host-bereans_home_sso_transaction";

function createSSOTransaction() {
  const bytes = crypto.getRandomValues(
    new Uint8Array(32)
  );

  return Array.from(bytes, byte =>
    byte.toString(16).padStart(2, "0")
  ).join("");
}

function readSSOTransaction(request) {
  const header = request.headers.get("Cookie") || "";

  const matches = header
    .split(";")
    .map(value => value.trim())
    .filter(value =>
      value.startsWith(SSO_TRANSACTION_COOKIE + "=")
    );

  if (matches.length !== 1) {
    return null;
  }

  const token = matches[0].slice(
    SSO_TRANSACTION_COOKIE.length + 1
  );

  return /^[a-f0-9]{64}$/.test(token)
    ? token
    : null;
}

function ssoTransactionCookie(token) {
  if (!/^[a-f0-9]{64}$/.test(token)) {
    throw new Error("Invalid transaction token");
  }

  return `${SSO_TRANSACTION_COOKIE}=${token}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=300`;
}

function clearSSOTransaction() {
  return `${SSO_TRANSACTION_COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0`;
}

async function signSSOTransaction(
  secret, token, params, expiresAt
) {
  if (typeof secret !== "string" || secret.length < 32) {
    throw new Error("SSO secret unavailable");
  }

  if (!/^[a-f0-9]{64}$/.test(token)) {
    throw new Error("Invalid transaction token");
  }

  if (!Number.isSafeInteger(expiresAt)) {
    throw new Error("Invalid expiration");
  }

  const encoder = new TextEncoder();

  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );

  const payload = JSON.stringify([
    "bereans-home-sso-transaction-v1",
    token,
    params.client_id,
    params.redirect_uri,
    params.state,
    params.code_challenge,
    params.code_challenge_method,
    expiresAt
  ]);

  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    encoder.encode(payload)
  );

  return Array.from(
    new Uint8Array(signature),
    byte => byte.toString(16).padStart(2, "0")
  ).join("");
}

async function verifySSOTransaction(
  secret, token, params, expiresAt, signature
) {
  try {
    if (!/^[a-f0-9]{64}$/.test(signature || "")) {
      return false;
    }

    const now = Math.floor(Date.now() / 1000);

    if (!Number.isSafeInteger(expiresAt) ||
        expiresAt <= now ||
        expiresAt > now + 300) {
      return false;
    }

    const expected = await signSSOTransaction(
      secret, token, params, expiresAt
    );

    const encoder = new TextEncoder();

    return crypto.subtle.timingSafeEqual(
      encoder.encode(expected),
      encoder.encode(signature)
    );
  } catch {
    return false;
  }
}

async function ssoLanding(request, env) {
  if (request.method !== "GET") {
    return ssoError("Method not allowed", 405);
  }

  const url = new URL(request.url);

  if (url.origin !== SSO_HOME_ORIGIN) {
    return ssoError("Invalid origin", 403);
  }

  const params = validateSSORequest(url.searchParams);

  if (!params) {
    return ssoError("Invalid authorization request", 400);
  }

  try {
    const token = createSSOTransaction();

    const expiresAt =
      Math.floor(Date.now() / 1000) + 300;

    const signature = await signSSOTransaction(
      env.SSO_HOME_SECRET,
      token,
      params,
      expiresAt
    );

    const fields = {
      ...params,
      expires_at: String(expiresAt),
      signature
    };

    const inputs = Object.entries(fields)
      .map(([name, value]) =>
        `<input type="hidden" name="${escapeSSOHtml(name)}" value="${escapeSSOHtml(value)}">`
      )
      .join("\n");

    const html = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Bereans Shield - Secure Authorization</title>
</head>
<body>
<main>
<h1>Bereans Shield</h1>
<p>FAITH &bull; TRUTH &bull; PROTECTION</p>
<h2>Continue to Bible Study</h2>
<p>Authorize Bible Study to use your Bereans Shield account.</p>
<form method="POST" action="/auth/authorize">
${inputs}
<button type="submit">Continue to Bible Study</button>
</form>
<p><a href="/">Cancel and return Home</a></p>
</main>
</body>
</html>`;

    const headers = ssoResponseHeaders();

    headers.set(
      "Referrer-Policy",
      "strict-origin"
    );

    headers.set(
      "Content-Security-Policy",
      "default-src 'none'; " +
      "frame-ancestors 'none'; " +
      "base-uri 'none'; " +
      "form-action 'self' " + SSO_BIBLE_CALLBACK
    );

    headers.set(
      "Content-Type",
      "text/html; charset=utf-8"
    );

    headers.append(
      "Set-Cookie",
      ssoTransactionCookie(token)
    );

    return new Response(html, {
      status: 200,
      headers
    });
  } catch {
    return ssoError("Authorization unavailable", 503);
  }
}

async function validateSSOPost(request, env) {
  if (request.method !== "POST") {
    return { error: ssoError("Method not allowed", 405) };
  }

  const url = new URL(request.url);

  if (url.origin !== SSO_HOME_ORIGIN ||
      request.headers.get("Origin") !== SSO_HOME_ORIGIN) {
    return { error: ssoError("Invalid origin", 403) };
  }

  if (url.search) {
    return { error: ssoError("Invalid request", 400) };
  }

  const contentType = (
    request.headers.get("Content-Type") || ""
  ).split(";")[0].trim().toLowerCase();

  if (contentType !== "application/x-www-form-urlencoded") {
    return { error: ssoError("Unsupported content type", 415) };
  }

  const token = readSSOTransaction(request);

  if (!token) {
    return { error: ssoError("Invalid transaction", 403) };
  }

  try {
    if (!request.body) {
      return { error: ssoError("Invalid request", 400) };
    }

    const reader = request.body.getReader();
    const decoder = new TextDecoder("utf-8", { fatal: true });

    let body = "";
    let size = 0;

    while (true) {
      const { done, value } = await reader.read();

      if (done) break;

      size += value.byteLength;

      if (size > 4096) {
        await reader.cancel();
        return { error: ssoError("Request too large", 413) };
      }

      body += decoder.decode(value, { stream: true });
    }

    body += decoder.decode();

    const fields = new URLSearchParams(body);

    if (fields.getAll("expires_at").length !== 1 ||
        fields.getAll("signature").length !== 1) {
      return { error: ssoError("Invalid transaction", 400) };
    }

    const expiration = fields.get("expires_at");
    const signature = fields.get("signature");

    if (!/^[0-9]{10}$/.test(expiration)) {
      return { error: ssoError("Invalid expiration", 400) };
    }

    const expiresAt = Number(expiration);

    fields.delete("expires_at");
    fields.delete("signature");

    const params = validateSSORequest(fields);

    if (!params) {
      return {
        error: ssoError("Invalid authorization request", 400)
      };
    }

    const valid = await verifySSOTransaction(
      env.SSO_HOME_SECRET,
      token,
      params,
      expiresAt,
      signature
    );

    if (!valid) {
      return { error: ssoError("Invalid transaction", 403) };
    }

    return {
      params,
      token,
      expiresAt
    };
  } catch {
    return { error: ssoError("Invalid request", 400) };
  }
}

function finishSSOResponse(response) {
  const headers = new Headers(response.headers);

  headers.append(
    "Set-Cookie",
    clearSSOTransaction()
  );

  return new Response(response.body, {
    status: response.status,
    headers
  });
}

async function ssoAuthorize(request, env) {
  const transaction = await validateSSOPost(request, env);

  if (transaction.error) {
    return transaction.error;
  }

  const token = getToken(request);

  if (!token) {
    return finishSSOResponse(
      ssoError("Please sign in to Bereans Shield Home and try again", 401)
    );
  }

  if (!env.AUTH_SERVICE ||
      typeof env.SSO_HOME_SECRET !== "string" ||
      env.SSO_HOME_SECRET.length < 32) {
    return finishSSOResponse(
      ssoError("Authorization unavailable", 503)
    );
  }

  const params = transaction.params;

  try {
    const upstream = await authRequest(
      env,
      "/auth/sso/authorize",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Authorization": "Bearer " + token,
          "X-SSO-Client-Secret": env.SSO_HOME_SECRET
        },
        body: JSON.stringify({
          client_id: params.client_id,
          redirect_uri: params.redirect_uri,
          code_challenge: params.code_challenge,
          code_challenge_method: params.code_challenge_method,
          transaction_id: transaction.token,
          transaction_expires_at: transaction.expiresAt
        })
      }
    );

    if (upstream.status === 401) {
      return finishSSOResponse(
        ssoError("Please sign in to Bereans Shield Home and try again", 401)
      );
    }

    if (upstream.status === 403) {
      return finishSSOResponse(
        ssoError("Authorization denied", 403)
      );
    }

    if (upstream.status === 409) {
      return finishSSOResponse(
        ssoError("Authorization already used. Please try again.", 409)
      );
    }

    if (upstream.status === 429) {
      return finishSSOResponse(
        ssoError("Too many requests. Please try again later.", 429)
      );
    }

    if (upstream.status !== 200) {
      return finishSSOResponse(
        ssoError("Authorization unavailable", 503)
      );
    }

    const data = await upstream.json();
    const expiration = Date.parse(data?.expires_at);
    const now = Date.now();

    if (data?.status !== "authorized" ||
        typeof data.code !== "string" ||
        !/^[a-f0-9]{64}$/.test(data.code) ||
        !Number.isFinite(expiration) ||
        expiration <= now ||
        expiration > now + 60000) {
      return finishSSOResponse(
        ssoError("Invalid authorization response", 503)
      );
    }

    const callback = new URL(SSO_BIBLE_CALLBACK);

    callback.searchParams.set("code", data.code);
    callback.searchParams.set("state", params.state);

    const headers = ssoResponseHeaders();

    headers.set("Location", callback.toString());

    return finishSSOResponse(
      new Response(null, {
        status: 303,
        headers
      })
    );

  } catch {
    return finishSSOResponse(
      ssoError("Authorization unavailable", 503)
    );
  }
}

async function enforceHomeSSORateLimit(request, env) {
  const clientIP = request.headers.get("CF-Connecting-IP");

  if (!clientIP ||
      clientIP.length > 45 ||
      !/^[0-9a-fA-F:.]+$/.test(clientIP)) {
    return ssoError("Authorization unavailable", 503);
  }

  const isLanding = request.method === "GET";

  const limiter = isLanding
    ? env.SSO_LANDING_RATE_LIMITER
    : env.SSO_AUTHORIZE_RATE_LIMITER;

  if (!limiter || typeof limiter.limit !== "function") {
    return ssoError("Authorization unavailable", 503);
  }

  try {
    const result = await limiter.limit({
      key: (isLanding ? "landing:" : "authorize:") + clientIP
    });

    if (result?.success !== true) {
      const response = ssoError(
        "Too many requests. Please try again later.",
        429
      );

      response.headers.set("Retry-After", "60");

      return response;
    }

    return null;

  } catch {
    return ssoError("Authorization unavailable", 503);
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/auth/authorize") {
      if (request.method === "GET" ||
          request.method === "POST") {
        const limited = await enforceHomeSSORateLimit(
          request,
          env
        );

        if (limited) {
          return limited;
        }
      }

      if (request.method === "GET") {
        return ssoLanding(request, env);
      }

      if (request.method === "POST") {
        return ssoAuthorize(request, env);
      }

      const response = ssoError("Method not allowed", 405);
      response.headers.set("Allow", "GET, POST");
      return response;
    }

    if (url.pathname === "/auth" ||
        url.pathname.startsWith("/auth/")) {
      return ssoError("Not found", 404);
    }

    if (url.pathname === "/api/health") {
      return json({
        service: "Bereans Shield Home",
        status: "online",
        authentication: env.AUTH_SERVICE
          ? "configured"
          : "pending",
        version: "1.2"
      });
    }

    if (url.pathname === "/api/auth/status") {
      if (request.method !== "GET") {
        return json({
          message: "Method not allowed."
        }, 405);
      }

      try {
        const response = await authRequest(
          env,
          "/auth/status"
        );

        const data = await response.json();

        return json({
          service: "Bereans Shield Home",
          authentication_connected: response.ok,
          authentication_ready:
            response.ok &&
            data.configuration === "ready"
        }, response.ok ? 200 : 503);

      } catch {
        return json({
          authentication_connected: false,
          authentication_ready: false
        }, 503);
      }
    }

    if (
      url.pathname === "/api/auth/login" ||
      url.pathname === "/api/auth/logout"
    ) {
      if (request.method !== "POST") {
        return json({
          message: "Method not allowed."
        }, 405);
      }

      if (
        request.headers.get("Origin") !== url.origin
      ) {
        return json({
          message: "Unauthorized request."
        }, 403);
      }
    }

    if (url.pathname === "/api/auth/login") {
      try {
        
        if (
          !env.AUTH_SECRET ||
          !env.LOGIN_PROXY_SECRET ||
          env.LOGIN_PROXY_SECRET.length < 32
        ) {
          return json({
            message: "Authentication unavailable."
          }, 503);
        }

        const clientIP = (
          request.headers.get("CF-Connecting-IP") || ""
        ).trim();

        if (
          !clientIP ||
          clientIP.length > 45 ||
          !/^[0-9a-fA-F:.]+$/.test(clientIP)
        ) {
          return json({
            message: "Authentication unavailable."
          }, 503);
        }


        if (!env.LOGIN_RATE_LIMITER) {
          return json({
            message: "Authentication unavailable."
          }, 503);
        }

        const { success } =
          await env.LOGIN_RATE_LIMITER.limit({
            key: "login:" + clientIP
          });

        if (!success) {
          return json({
            message: "Too many attempts. Try again later."
          }, 429);
        }

        const contentType =
          request.headers.get("Content-Type") || "";

        if (
          contentType.split(";")[0].trim() !==
          "application/json"
        ) {
          return json({
            message: "Invalid request format."
          }, 415);
        }

        const reader = request.body?.getReader();

        if (!reader) {
          return json({
            message: "Invalid request."
          }, 400);
        }

        const decoder = new TextDecoder();
        let raw = "";
        let size = 0;

        while (true) {
          const { done, value } = await reader.read();

          if (done) break;

          size += value.byteLength;

          if (size > 4096) {
            await reader.cancel();

            return json({
              message: "Request too large."
            }, 413);
          }

          raw += decoder.decode(value, {
            stream: true
          });
        }

        raw += decoder.decode();

        let body;

        try {
          body = JSON.parse(raw);
        } catch {
          return json({
            message: "Invalid request."
          }, 400);
        }

        const email =
          typeof body?.email === "string"
            ? body.email.trim().toLowerCase()
            : "";

        const password = body?.password;

        if (
          !email ||
          email.length > 254 ||
          !email.includes("@") ||
          typeof password !== "string" ||
          password.length < 12 ||
          password.length > 128
        ) {
          return json({
            message: "Invalid email or password."
          }, 400);
        }

        const response = await authRequest(
          env,
          "/auth/login",
          {
            method: "POST",
            headers: {
              "Authorization":
                `Bearer ${env.AUTH_SECRET}`,
              "Content-Type": "application/json",
              "X-Bereans-Proxy-Secret":
                env.LOGIN_PROXY_SECRET,
              "X-Bereans-Client-IP":
                clientIP
            },
            body: JSON.stringify({
              email,
              password
            })
          }
        );

        if (!response.ok) {
          if (response.status === 429) {
            return json({
              message: "Too many attempts. Try again later."
            }, 429);
          }

          return json({
            message: "Sign-in unsuccessful."
          }, response.status >= 500 ? 503 : 401);
        }

        const data = await response.json();

        if (
          data.status !== "authenticated" ||
          !/^[a-f0-9]{64}$/.test(
            data.session_token || ""
          )
        ) {
          return json({
            message: "Authentication unavailable."
          }, 503);
        }

        const maxAge = Math.min(
          86400,
          Math.floor(
            (Date.parse(data.expires_at) - Date.now())
            / 1000
          )
        );

        if (!Number.isFinite(maxAge) || maxAge <= 0) {
          return json({
            message: "Invalid session."
          }, 503);
        }

        const oldToken = getToken(request);

        if (
          oldToken &&
          oldToken !== data.session_token
        ) {
          try {
            await authRequest(env, "/auth/logout", {
              method: "POST",
              headers: {
                "Authorization": `Bearer ${oldToken}`
              }
            });
          } catch {
            // The previous session may remain active.
          }
        }

        return json({
          authenticated: true,
          display_name: data.display_name
        }, 200, {
          "Set-Cookie": sessionCookie(
            data.session_token,
            maxAge
          )
        });

      } catch {
        return json({
          message: "Authentication unavailable."
        }, 503);
      }
    }

    if (url.pathname === "/api/auth/session") {
      if (request.method !== "GET") {
        return json({
          message: "Method not allowed."
        }, 405);
      }

      const token = getToken(request);

      if (!token) {
        return json({
          authenticated: false
        }, 401);
      }

      try {
        const response = await authRequest(
          env,
          "/auth/session",
          {
            headers: {
              "Authorization": `Bearer ${token}`
            }
          }
        );

        if (
          response.status === 401 ||
          response.status === 403
        ) {
          return json({
            authenticated: false
          }, 401, {
            "Set-Cookie": clearCookie()
          });
        }

        if (!response.ok) {
          return json({
            authenticated: false,
            message: "Session validation unavailable."
          }, 503);
        }

        const data = await response.json();

        if (
          data.status !== "authenticated" ||
          data.email_verified !== true ||
          data.account_status !== "active"
        ) {
          return json({
            authenticated: false
          }, 401, {
            "Set-Cookie": clearCookie()
          });
        }

        return json({
          authenticated: true,
          display_name: data.display_name
        });

      } catch {
        return json({
          authenticated: false,
          message: "Session validation unavailable."
        }, 503);
      }
    }

    if (url.pathname === "/api/auth/logout") {
      const token = getToken(request);

      if (token) {
        try {
          const response = await authRequest(
            env,
            "/auth/logout",
            {
              method: "POST",
              headers: {
                "Authorization": `Bearer ${token}`
              }
            }
          );

          if (!response.ok) {
            throw new Error("Logout failed");
          }

        } catch {
          return json({
            authenticated: false,
            message: "Local session cleared. Central revocation not confirmed."
          }, 503, {
            "Set-Cookie": clearCookie()
          });
        }
      }

      return json({
        authenticated: false,
        message: "Signed out."
      }, 200, {
        "Set-Cookie": clearCookie()
      });
    }

    if (url.pathname.startsWith("/api/")) {
      return json({
        message: "Endpoint not found."
      }, 404);
    }

    return env.ASSETS.fetch(request);
  }
};








