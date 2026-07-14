# Legal Disclaimer & Authorized-Use Policy

**Netrik is a penetration-testing tool intended exclusively for authorized
security assessments.** Read this before you run it.

## Authorized use only

You may use Netrik **only** against systems, networks, and services that:

- you **own**, or
- you have **explicit, written authorization** to test (e.g. a signed
  penetration-testing agreement, statement of work, or engagement scope).

Scanning, probing, enumerating, or accessing computer systems without
authorization is **illegal** in most jurisdictions (for example, the U.S.
Computer Fraud and Abuse Act, the U.K. Computer Misuse Act, India's Information
Technology Act, and equivalent laws worldwide). Even "read-only" or
"detection-only" activity can be unlawful without permission.

## No warranty, no liability

Netrik is provided **"as is", without warranty of any kind**, as stated in the
[MIT License](LICENSE). The author(s) and contributors accept **no liability**
for any direct or indirect damage, service disruption, data loss, legal
consequence, or other harm arising from the use or misuse of this software. By
using Netrik you accept full and sole responsibility for your actions.

## Stay within scope

Even with authorization:

- Keep every action **within the agreed scope** (targets, IP ranges, time
  windows, and permitted test types).
- Netrik defaults to **detection/validation-only** behaviour and avoids
  destructive actions, but you remain responsible for confirming that each
  check is acceptable for the target environment (for example, verifying
  account-lockout policy before enabling `--creds`).
- Some checks generate network traffic that monitoring tools may flag —
  coordinate with the asset owner / blue team as your rules of engagement
  require.

## Third-party data (AI advisor)

The optional AI advisor (`--ai` / `--ai-only` / the dashboard) can transmit scan
data — IP addresses, ports, service banners, and finding text — to the LLM
provider you choose. When you use a **hosted** provider (e.g. Anthropic or
OpenAI), that data leaves your environment and is processed under **their** terms
and privacy policy. Do not send client or engagement data to a third party
without authorization; use a local (`openai-compatible`) endpoint to keep data
on-premises. Your API key is never stored by Netrik, but you are responsible for
its safekeeping and for any usage costs.

## Responsible use

By downloading, installing, or running Netrik you acknowledge that you have read
and understood this disclaimer and agree to use the software lawfully,
ethically, and only where you are authorized to do so.
