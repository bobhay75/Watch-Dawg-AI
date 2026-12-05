const escapes = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
const escape = (value) => String(value).replace(/[&<>"']/g, (character) => escapes[character]);

const outcomes = {
  pending: "Outcome pending or unknown",
  unconfirmed: "Delivery unconfirmed",
  http_response: "HTTP response observed"
};

export function renderReceiptHistory({ receipts, nextCursor }, route) {
  const entries = receipts.map((receipt) => `
    <article>
      <h2>${escape(receipt.purpose)}</h2>
      <dl>
        <dt>Sender</dt><dd>${escape(receipt.actor)}</dd>
        <dt>Recipient</dt><dd>${escape(receipt.recipient)}</dd>
        <dt>Destination</dt><dd>${escape(receipt.destination)}</dd>
        <dt>Requested at (UTC)</dt><dd>${escape(new Date(receipt.initiated_at).toISOString())}</dd>
        <dt>Data</dt><dd>${escape(receipt.data_category)} · ${escape(receipt.bytes)} bytes</dd>
        <dt>Outcome</dt><dd>${escape(outcomes[receipt.state])}${receipt.http_status === null ? "" : ` (${escape(receipt.http_status)})`}</dd>
        <dt>Receipt ID</dt><dd>${escape(receipt.id)}</dd>
        <dt>Payload SHA-256</dt><dd>${escape(receipt.body_sha256)}</dd>
      </dl>
    </article>`).join("");
  const next = nextCursor ? `<p><a href="${escape(route)}?before=${encodeURIComponent(nextCursor)}">Older receipts</a></p>` : "";
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Transfer receipts · Trust-Worthy AI</title>
<style>
body { color: #142630; background: #f3f7f8; font: 1rem/1.5 system-ui, sans-serif; margin: 0; }
main { max-width: 46rem; margin: auto; padding: 1.25rem; }
article { background: white; border: 1px solid #bdccd1; border-radius: .5rem; padding: 1rem; margin-block: 1rem; overflow-wrap: anywhere; }
h2 { font-size: 1.15rem; margin-top: 0; }
dt { font-weight: 650; }
dd { margin: 0 0 .5rem; }
a { color: #005966; }
</style></head>
<body><main><h1>Transfer receipts</h1>
<p>Track outbound requests recorded by Trust-Worthy AI. An HTTP response indicates that the endpoint responded. Delivery and viewing can require separate confirmation.</p>
${entries || "<p>No transfer receipts for this account yet.</p>"}${next}
</main></body></html>`;
}
