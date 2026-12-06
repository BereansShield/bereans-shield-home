
export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/api/health") {
      return Response.json(
        {
          service: "Bereans Shield Home",
          status: "online",
          authentication: "pending",
          version: "1.0"
        },
        {
          headers: {
            "Cache-Control": "no-store"
          }
        }
      );
    }

    if (url.pathname.startsWith("/api/")) {
      return Response.json(
        { message: "Endpoint not found." },
        { status: 404 }
      );
    }

    return env.ASSETS.fetch(request);
  }
};
