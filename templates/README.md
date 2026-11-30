# Ready-to-use target templates

Legal, self-hosted practice targets so you can try the agent the minute you clone.
Each folder has a `scope.yaml` (the authorization contract) and a `profile.json`
(register/login flow hints). **Run these on your own machine only.**

## OWASP Juice Shop (easiest start — clean JSON API)
```bash
docker run --rm -p 3000:3000 bkimminich/juice-shop
```
```bash
python run_agent.py \
  --scope templates/juice-shop/scope.yaml \
  --profile templates/juice-shop/profile.json \
  --start-url http://localhost:3000/ \
  --goal "Create two accounts and test basket/order endpoints for IDOR" \
  --tui --yes
```
Juice Shop returns a JWT in the login body — the profile's `token_json_path`
(`authentication.token`) teaches the identity layer to carry it as a Bearer token.
Good IDOR targets: `/api/Baskets/{id}`, `/rest/basket/{id}`, `/api/Feedbacks/{id}`.

## DVWA (form login + CSRF token → use the browser handoff)
```bash
docker run --rm -it -p 4280:80 vulnerables/web-dvwa   # then log in once, set Security = Low
```
DVWA's login form carries an anti-CSRF `user_token`, so let a real browser handle it:
`profile.json` includes a `_browser_handoff_example` action script for the
`browser_handoff` tool (needs `pip install playwright && playwright install chromium`).
Then point `check_reflected_xss` / `check_blind_oast` at the `_*_target` URLs listed
in the profile.

## Make your own
Copy either folder, change the hosts in `scope.yaml` to the program you're
authorized to test, and adjust the register/login URLs in `profile.json`. The
agent can only ever touch hosts your `scope.yaml` authorizes.
