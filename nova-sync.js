// À inclure sur le site public : <script src="nova-sync.js"></script>
window.NovaAPI = {
  products: () => fetch('/api/products').then(r => r.json()),
  order: (data) => fetch('/api/orders', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(data) }).then(async r => { const j = await r.json(); if (!r.ok) throw new Error(j.error); return j; }),
  track: (id, email) => fetch('/api/track?id=' + encodeURIComponent(id) + '&email=' + encodeURIComponent(email)).then(r => r.json()),
};
