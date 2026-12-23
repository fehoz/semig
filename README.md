# semig: JWT weakness check

semig tests a signed web token (a JWT) for the mistakes that let someone forge or abuse it. Everything happens offline: the token is never sent anywhere.

**Use it on tokens from systems you own or are authorised to assess.** A recovered secret lets its holder impersonate any user of that system.

## Checks, by severity

**High**
- `alg` is `none`, or a signature is missing.
- The HMAC secret (HS256, HS384, HS512) is in the candidate list.
- The header supplies its own key or key location (`jwk`, `jku`, `x5u`).
- `kid` looks like a path traversal or injection attempt.

**Medium**
- No numeric `exp`, or a lifetime longer than one day.
- A claim name that suggests a password, secret, card number, SSN or API key.

**Low and info**
- `iss` or `aud` is absent.
- The token has expired or is not yet valid.
- No candidate secret matched.

## Sample audit

`sample.jwt` was signed with a famously bad secret:

```console
$ node jwtaudit.mjs sample.jwt
```

```text
header: {"alg":"HS256","typ":"JWT"}
claims: {"sub":"user-1","role":"admin","password":"x"}

HIGH   HMAC secret recovered: "changeme" (anyone can forge tokens)
MEDIUM no numeric exp claim: the token never expires
MEDIUM claim "password" looks sensitive; payloads are readable by anyone
LOW    no iss claim
LOW    no aud claim
```

The exit status is `1` when there is any high finding, `0` otherwise, and `2` if the input is not a token it can read.

## Cracking

Ten very common secrets are always tried. Add your own list, one candidate per line, with `-w words.txt`. This is a straightforward loop in Node, fine for wordlists of modest size; it does not mutate words or use a GPU. "None matched" means only that the secret was not in your list. A short or guessable secret can still be weak.

## Input

Pass the token as an argument, as a file name, or on standard input. A leading `Bearer ` is ignored in file and stdin input. Prefer stdin for real tokens, so they stay out of shell history. `--json` returns the decoded header, claims and findings.

```console
$ node jwtaudit.mjs sample.jwt --json
```

## Out of scope

The tool does not verify RS, ES, PS or EdDSA signatures, so it cannot tell you whether an asymmetric token is genuine. Encrypted tokens (five-part JWE) are rejected. Algorithm confusion, where a server accepts HS256 signed with its public key, depends on server behaviour and cannot be detected from a token alone. Test that against the verifier itself.

One file, `jwtaudit.mjs`, Node 20+, no dependencies.

## Acting on results

For a recovered secret, rotate it now and treat existing sessions as compromised; use at least 32 random bytes for the replacement. For `alg: none` or header-supplied keys, fix the verifier: it should accept a fixed list of algorithms and keys from its own configuration, never from the token. For missing `exp`, `iss` or `aud`, set them when issuing and reject tokens without them when verifying. Then run the audit again on a freshly issued token to confirm the findings are gone.
