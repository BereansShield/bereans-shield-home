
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

  const token = cookies
    .split(";")
    .map(value => value.trim())
    .find(value => value.startsWith(COOKIE_NAME + "="))
    ?.slice(COOKIE_NAME.length + 1);

  return /^[a-f0-9]{64}$/.test(token || "")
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

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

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

