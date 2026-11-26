
export default {
  async fetch(request, env, ctx) {
    const html = `<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <meta name="theme-color" content="#17191F">
  <title>Capstify-Admin Z</title>
  <style>
    body {
      margin: 0;
      min-height: 100vh;
      display: grid;
      place-items: center;
      background: #17191F;
      color: #F4F4F5;
      font-family: Arial, sans-serif;
      text-align: center;
    }
    main {
      background: #22252D;
      padding: 35px;
      border-radius: 18px;
      max-width: 320px;
    }
    h1 { color: #A78BFA; }
    p { color: #A1A1AA; }
  </style>
</head>
<body>
  <main>
    <h1>Capstify-Admin Z</h1>
    <p>Sistem Administrasi dan Manajemen Penjualan</p>
    <p>Worker berhasil dijalankan.</p>
  </main>
</body>
</html>`;

    return new Response(html, {
      headers: {
        "Content-Type": "text/html; charset=UTF-8"
      }
    });
  }
};
