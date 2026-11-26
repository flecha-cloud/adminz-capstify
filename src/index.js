
export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/api/health") {
      try {
        const result = await env.DB.prepare(`
          SELECT name
          FROM sqlite_master
          WHERE type = 'table'
          ORDER BY name
        `).all();

        return Response.json({
          success: true,
          app: "Capstify-Admin Z",
          database: "connected",
          tables: result.results
        });
      } catch (error) {
        return Response.json({
          success: false,
          database: "error",
          message: error.message
        }, { status: 500 });
      }
    }

    return new Response(`
      <!DOCTYPE html>
      <html lang="id">
      <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <meta name="theme-color" content="#17191F">
        <title>Capstify-Admin Z</title>
        <style>
          body {
            background: #17191F;
            color: #F4F4F5;
            font-family: Arial, sans-serif;
            display: grid;
            place-items: center;
            min-height: 100vh;
            margin: 0;
          }
          main {
            background: #22252D;
            padding: 30px;
            border-radius: 18px;
            text-align: center;
            max-width: 320px;
          }
          h1 { color: #A78BFA; }
          p { color: #A1A1AA; }
        </style>
      </head>
      <body>
        <main>
          <h1>Capstify-Admin Z</h1>
          <p>Sales Management System</p>
          <p>Minimalist Dark Matte</p>
          <p>Database connection test ready.</p>
        </main>
      </body>
      </html>
    `, {
      headers: { "Content-Type": "text/html; charset=UTF-8" }
    });
  }
};
