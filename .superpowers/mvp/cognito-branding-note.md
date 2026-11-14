# Cognito managed login branding (not applied)

- `infra/mvp/cognito.tf`: pool tier LITE → ESSENTIALS. Domain `managed_login_version` 1 → 2, with `depends_on` on the
  brandings. Classic `aws_cognito_user_pool_ui_customization.brand` removed. New
  `aws_cognito_managed_login_branding.client` for_each {web, mcp}.
- Assets and settings are in `infra/mvp/cognito/`: `branding.json`, the logo (light/dark) and the background SVG
  (light/dark). The color mode follows the browser (DYNAMIC).
- The AWS provider is already 6.73.0 and has the resource, so no version bump. `terraform validate` passes in a scratch
  copy.
- Apply order, risks, rollback and the URLs to check after apply: `infra/mvp/cognito/README.md`.
- Cost: Essentials is free up to 10k MAU/month, then $0.015/MAU.
