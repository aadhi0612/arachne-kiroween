# Cognito managed login branding (Arachne)

The hosted auth pages (sign in, sign up, confirm code, forgot/reset password) use **managed login (v2)** with one
branding style per app client (`web`, `mcp`), both from the same files:

| File | Use |
| --- | --- |
| `branding.json` | Settings document (RRGGBBAA colors). `colorSchemeMode = "DYNAMIC"` follows the browser's light/dark setting. Light: ground `#f1fbfa`, ink `#0e3a3d`, coral `#ff5a3c` primary, teal `#0f9d8a` links. Dark: `#0a1819` page, `#0f2224` card, `#e6f4f3` text, `#8fb3b3` muted, `#1c3a3c` lines, coral primary, aqua `#46c9bf` accents. |
| `logo.png` / `logo-dark.png` | `FORM_LOGO` (LIGHT / DARK). Dark = same mark with ink recolored to `#e6f4f3`. |
| `background-light.svg` / `background-dark.svg` | `PAGE_BACKGROUND` (LIGHT / DARK): radial wash + 48px grid + web motif, as on the landing page. |
| `login.css` | **Not used by v2.** Kept only for the classic-UI rollback below. |

Managed login cannot change fonts or text, so the landing page's monospace letter-spaced labels can't be reproduced.
Branding is applied to the Cognito-hosted pages only; it does not affect the OIDC flow, client IDs, or callback URLs.

## Prerequisites (in `cognito.tf`)

- `user_pool_tier = "ESSENTIALS"` (was `LITE`). Managed login requires Essentials or Plus. Pricing: Lite and
  Essentials both include **10,000 MAU/month free** (direct/social sign-in, per account). Above that, Essentials costs
  **$0.015/MAU**. Plus has no free tier. Changing the tier is an in-place update (`~`) of the pool. The pool has
  `deletion_protection = "ACTIVE"`, so a replace (`-/+`) can't go through. If the plan shows a replace, stop.
- `aws_cognito_user_pool_domain.this.managed_login_version = 2`, with `depends_on` on both brandings.

## Apply order and risk

Terraform order (from the dependencies): pool tier → `aws_cognito_managed_login_branding.client["web"|"mcp"]` →
domain switches to v2. The classic `aws_cognito_user_pool_ui_customization.brand` is destroyed in the same run.

- **Expected: one apply.** On a v2 domain, a client with no style gets an error page instead of a login form. Creating
  the styles before switching the domain avoids that gap.
- **Unverified:** whether `CreateManagedLoginBranding` is accepted while the domain is still v1. If the apply fails
  there, the domain is still v1 and login still works (classic UI, unstyled once the customization is gone). Then do
  a two-step apply:
  1. Remove `depends_on` from the domain and run `terraform apply` again. The domain flips to v2 and the brandings are
     created right after it, with a few seconds of unstyled/error pages.
  2. Or flip the domain alone: `terraform apply -target=aws_cognito_user_pool_domain.this`, then run a full
     `terraform apply` right away.
- **Unverified (server-side only, `terraform validate` can't check them):** the `branding.json` keys and values,
  especially `colorSchemeMode = "DYNAMIC"` and the border radii (12/8), and acceptance of the SVG backgrounds. If
  Cognito rejects the settings, the branding create fails before the domain flips (safe).
- The plan should show the two clients **unchanged** (no client-ID/secret change). If it shows anything else, stop.

## What to check after apply

Domain: `https://arachne-withaadhi.auth.us-east-1.amazoncognito.com`. The paths are the same as in the classic UI.

```
# web client (site), via the app: https://arachne.withaadhi.com/auth/login -> Cognito /oauth2/authorize -> /login
AUTH='client_id=27ei5hfpmvg8v5235bhhbqjti2&response_type=code&scope=openid+email+profile&redirect_uri=https%3A%2F%2Farachne.withaadhi.com%2Fauth%2Fcallback'
https://arachne-withaadhi.auth.us-east-1.amazoncognito.com/login?$AUTH
https://arachne-withaadhi.auth.us-east-1.amazoncognito.com/signup?$AUTH
https://arachne-withaadhi.auth.us-east-1.amazoncognito.com/forgotPassword?$AUTH
# redirect-only, reached through the flows above: /confirm (sign-up code), /resendcode, /confirmforgotPassword (reset code + new password)
# email-link verification: /confirmUser ; sign-out: /logout?client_id=...&logout_uri=https%3A%2F%2Farachne.withaadhi.com%2F

# mcp client (public, PKCE): same paths with
client_id=5qd3pckk2b4cnhmeg7asuuebta&redirect_uri=http%3A%2F%2Flocalhost%3A8976%2Fcallback
```

Checklist:
1. `aws cognito-idp describe-user-pool --user-pool-id us-east-1_iQNDXLqAE --query UserPool.UserPoolTier` gives `ESSENTIALS`.
2. `aws cognito-idp describe-user-pool-domain --domain arachne-withaadhi --query DomainDescription.ManagedLoginVersion` gives `2`.
3. `aws cognito-idp describe-managed-login-branding-by-client --user-pool-id us-east-1_iQNDXLqAE --client-id <id>`
   returns a style for **both** client IDs.
4. Open `/login`, `/signup` and `/forgotPassword` in light and in dark OS mode. Check the background, logo and coral button.
5. Do a full site sign-in end to end (`/auth/login` → Cognito → `/auth/callback`). Then sign up a test address and
   enter the email code on `/confirm`. Check that the app still accepts the ID token (`email_verified = true`).
6. MFA is `OFF` in this pool, so there are no MFA pages to check.

## Rollback to the classic hosted UI (one change)

In `cognito.tf`, set `managed_login_version = 1`, drop the domain's `depends_on`, and re-add the old block below. You
can keep or delete `aws_cognito_managed_login_branding.client`; it is ignored on a v1 domain. Keep
`user_pool_tier = "ESSENTIALS"` for the rollback (Lite works too, but drop the brandings first in that case).

```hcl
resource "aws_cognito_user_pool_ui_customization" "brand" {
  user_pool_id = aws_cognito_user_pool.this.id
  css          = file("${path.module}/cognito/login.css")
  image_file   = filebase64("${path.module}/cognito/logo.png")

  depends_on = [aws_cognito_user_pool_domain.this]
}
```
