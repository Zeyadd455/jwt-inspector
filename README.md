# JWT Inspector

Decode a JSON Web Token, read its claims in plain language, verify its signature
against a key, and see the specific mistakes that make a token dangerous.
Single page, no build step, no backend.

**Live demo:** https://zeyadd455.github.io/jwt-inspector/

## How it was made

Built with AI assistance and reviewed line by line by me. I chose the risk
checks, verified the signature paths against tokens generated independently in
Python, and tested the failure cases (wrong key, tampered signature, `alg: none`)
before publishing.

## Why this exists

I am studying penetration testing, and broken token validation is one of the
most common findings in web application assessments: a service accepts
`alg: none`, accepts an HMAC token signed with its own public key, or trusts a
`jku` header. Most online decoders stop at showing the JSON. This one explains
what the claims mean and flags the weaknesses, so the next step is obvious.

## What it checks

| Check | Severity |
| --- | --- |
| `alg` is `none`, or missing | critical |
| Key material in the header (`jku`, `x5u`, `jwk`) | high |
| Symmetric algorithm alongside a header key reference (algorithm confusion) | high |
| Sensitive-looking fields in the payload (password, api_key, ssn, ...) | high |
| No `exp` claim | medium |
| Lifetime over 24 hours | medium |
| No `aud` claim | medium |
| Expired token | info |
| No `iss` or `nbf` claim | info |
| Token larger than 4 KB | info |

## Signature verification

Verification runs in the browser through WebCrypto, so nothing leaves the tab.

- `HS256`, `HS384`, `HS512`: paste the shared secret.
- `RS256/384/512`, `PS256/384/512`: paste a PEM public key (`-----BEGIN PUBLIC KEY-----`).
- `ES256/384/512`: same, an EC public key in SPKI PEM.

The tool reports whether the signature matches that key. It does not tell you
whether the key itself is trustworthy: a valid signature over claims you did not
expect is still a problem.

## Running it

Open `index.html`. That is the whole install. For WebCrypto over a local server:

```bash
git clone https://github.com/Zeyadd455/jwt-inspector.git
cd jwt-inspector
python3 -m http.server 8000
```

## Interface

English and Arabic, with full right-to-left layout. The language toggle is in
the header.

## Privacy

No backend, no analytics, no network requests. The token and key you paste stay
in the tab and disappear when it closes. A real token is a bearer credential:
anyone who copies it can usually use it, so treat this page like a password
field, and do not paste production tokens into any decoder you do not control.

## Known limits

- Signed tokens only. An encrypted token (JWE, five parts) is recognised and
  reported, but its contents are not decrypted.
- The risk checks are heuristics about the token itself. They cannot see how the
  server verifies it, which is where most of these attacks actually land.
- Nothing here proves a token was issued by the service it claims to come from.

## Licence

MIT. See [LICENSE](LICENSE).
