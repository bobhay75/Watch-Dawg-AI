# Fraud Sentinel v1 — authorized, local, read-only

This private-ledger JavaScript extension complements the existing Python public-expenditure research tools (see FRAUD-SENTINEL.md). This offline rules engine identifies review candidates, not criminal intent. It does
not verify identities, authenticate invoices or prove fraud. Only inspect records
you own or have permission to inspect. Never commit real exports or reports to GitHub.

Run `npm run fraud:audit -- /private/export.json`. Exit 0 means no rule matches;
2 means review; 1 means rejected input. Stdout is a JSON report; no network calls,
account access, payment actions, or external writes occur. Redirect only to a
private destination if persistence is needed. Limit: 10 MiB / 10,000 records.

Synthetic example (integer minor units; this v1 expects separately approved
amounts for each payment, including any separately approved split payments):

```json
{
  "records": [{
    "organization_id": "demo-organization",
    "source_id": "demo-processor",
    "account_id": "demo-account",
    "payment_id": "demo-payment",
    "vendor_id": "demo-vendor",
    "invoice_id": "demo-invoice",
    "merchant_id": "demo-recipient",
    "amount_cents": 3300,
    "currency": "USD",
    "status": "completed",
    "evidence_ref": "demo-settlement-record",
    "expected": {
      "amount_cents": 3300,
      "currency": "USD",
      "merchant_id": "demo-recipient",
      "evidence_ref": "demo-approval-record"
    }
  }]
}
```

Identifiers must be consistent across exports and are case-sensitive with
surrounding whitespace ignored for matching. Payment IDs are scoped by
organization/source/account. Invoices are scoped by organization/vendor.
Reused invoice IDs are ambiguous: exports may overlap or an invoice may have
multiple legitimate installments. Confirm against independent source records.
Non-completed statuses require reconciliation; they are not fraud findings.
The engine does not infer currency conversion, settlement fees or actual funds movement.

Report findings contain zero-based row indexes, not raw financial identifiers.
The SHA-256 digest is an integrity comparison for the canonical JSON, not source
authentication or anonymization; keep the report private too. References merely
identify user-supplied records, not verified originals.

Ledger correction planning now excludes duplicated explicit IDs; even older
approved plans cannot apply changes to those rows. Existing ledger arithmetic
keeps both observed rows and never silently deduplicates. Legacy ledger rows
without explicit IDs remain supported; the standalone audit flags missing IDs.

Tests: `node --test fraud-sentinel.test.mjs` or `npm test`.

Next gate: authorized, independently reconciled PayPal and accounting exports,
with normalization of source-specific statuses/IDs and verified payment and
invoice references. Trust-Worthy corroboration and hosted integrations are not
part of v1. No live customer data is included.
