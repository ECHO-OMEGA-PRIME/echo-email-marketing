# Echo Email Marketing

> Email marketing platform for ECHO Prime — lists and contacts, campaigns, drip
> automations, AI-generated content, open/click tracking, and analytics.
> Multi-tenant with Stripe billing. A Cloudflare Worker.

Private to Echo Prime Technologies.

## Flow

Build **lists** of **contacts** (import supported), design **templates**, and send
**campaigns** — or run **automations** (drip sequences) that **enroll** contacts.
AI helps **generate content** and **subject** lines. Opens and clicks are
**tracked**; **analytics** roll it up. Subscribe / unsubscribe and a public view
are token-based.

## API (auth: `X-Echo-API-Key`; track/subscribe/unsubscribe are public)

**Lists & contacts** — `lists`, `contacts` (+ `contacts/import`, `contacts/:id`),
`subscribe`, `unsubscribe/:contact`
**Campaigns** — `campaigns` (+ `campaigns/:id`), `templates`
**Automations** — `automations` (+ `:id/activate`, `:id/deactivate`, `:id/enroll`)
**AI** — `ai/generate-content`, `ai/generate-subject`
**Tracking** — `track/open/:campaign`, `track/click/:campaign`
**Analytics** — `analytics/overview`, `analytics/growth`, `analytics/campaign/:id`
**Billing (Stripe)** — `plans`, `plans/upgrade`, `webhooks/stripe`, `admin/migrate-stripe`
**Tenancy & meta** — `tenants` (+ `:id`), `status`, `health`

Each resource path responds to `GET` (list/read) and `POST` (create), plus
`PUT`/`DELETE` on `/:id` where applicable.

## Develop

```bash
npm install
npx wrangler dev       # local Worker
npx wrangler deploy    # deploy
```

Stripe keys, the email provider, and the D1 binding live in `wrangler.toml` / the
Cloudflare dashboard. `.gitignore` excludes `node_modules`. Never commit secrets.

## License

Proprietary — © Echo Prime Technologies. All rights reserved.
