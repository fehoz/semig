#!/usr/bin/env node
// semig: test a signed web token (JWT) for common weaknesses, offline.
import { createHmac, timingSafeEqual } from "node:crypto";
import { readFileSync } from "node:fs";
import { parseArgs } from "node:util";

const COMMON = ["secret", "password", "123456", "changeme", "jwt_secret", "your-256-bit-secret", "key", "test", "admin", "supersecret"];
const HMAC = { HS256: "sha256", HS384: "sha384", HS512: "sha512" };

function decodePart(part, label) {
  if (!/^[A-Za-z0-9_-]+$/.test(part)) throw new Error(`${label} is not base64url`);
  let value;
  try { value = JSON.parse(Buffer.from(part, "base64url").toString("utf8")); }
  catch { throw new Error(`${label} is not JSON`); }
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error(`${label} is not a JSON object`);
  return value;
}

export function parseToken(token) {
  const parts = token.trim().replace(/^Bearer\s+/i, "").split(".");
  if (parts.length === 5) throw new Error("this is an encrypted token (JWE); only signed tokens are supported");
  if (parts.length !== 3) throw new Error("expected three dot-separated parts");
  return { header: decodePart(parts[0], "header"), claims: decodePart(parts[1], "payload"), signed: `${parts[0]}.${parts[1]}`, signature: parts[2] };
}

export function crack({ signed, signature }, alg, candidates) {
  const given = Buffer.from(signature, "base64url");
  for (const secret of candidates) {
    const mac = createHmac(HMAC[alg], secret).update(signed).digest();
    if (mac.length === given.length && timingSafeEqual(mac, given)) return secret;
  }
  return null;
}

export function audit(token, words, now = Date.now() / 1000) {
  const t = parseToken(token);
  const { header, claims } = t;
  const out = [];
  const add = (severity, text) => out.push({ severity, text });
  const alg = String(header.alg ?? "");
  if (alg.toLowerCase() === "none") add("high", "alg is none: the token carries no signature");
  else if (!t.signature) add("high", `alg is ${alg || "missing"} but the signature is empty`);
  if (HMAC[alg] && t.signature) {
    const secret = crack(t, alg, words);
    if (secret !== null) add("high", `HMAC secret recovered: ${JSON.stringify(secret)} (anyone can forge tokens)`);
    else add("info", `${alg}: none of ${words.length} candidate secrets matched`);
  }
  for (const field of ["jku", "x5u", "jwk"]) {
    if (field in header) add("high", `header carries "${field}": verifiers must not trust a key supplied by the token`);
  }
  if (typeof header.kid === "string" && /\.\.|['";|]|^\//.test(header.kid)) add("high", "kid contains path or injection characters");
  if (typeof claims.exp !== "number") add("medium", "no numeric exp claim: the token never expires");
  else if (claims.exp < now) add("info", "token has expired");
  else {
    const life = claims.exp - (typeof claims.iat === "number" ? claims.iat : now);
    if (life > 86400) add("medium", `lifetime is ${Math.round(life / 86400)} day(s)`);
  }
  if (typeof claims.nbf === "number" && claims.nbf > now) add("info", "not valid yet (nbf is in the future)");
  for (const claim of ["iss", "aud"]) if (!(claim in claims)) add("low", `no ${claim} claim`);
  for (const name of Object.keys(claims)) {
    if (/pass(word|wd)?$|secret|ssn|card|api_?key/i.test(name)) add("medium", `claim "${name}" looks sensitive; payloads are readable by anyone`);
  }
  const rank = { high: 0, medium: 1, low: 2, info: 3 };
  return { header, claims, findings: out.sort((a, b) => rank[a.severity] - rank[b.severity]) };
}

function main() {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: { wordlist: { type: "string", short: "w" }, json: { type: "boolean" } },
  });
  const source = positionals[0] ?? "-";
  const token = source.includes(".") && source.split(".").length === 3 && source.startsWith("ey")
    ? source : readFileSync(source === "-" ? 0 : source, "utf8");
  const words = [...COMMON];
  if (values.wordlist) words.push(...readFileSync(values.wordlist, "utf8").split(/\r?\n/).filter(Boolean));
  const result = audit(token, words);
  if (values.json) console.log(JSON.stringify(result, null, 2));
  else {
    console.log(`header: ${JSON.stringify(result.header)}\nclaims: ${JSON.stringify(result.claims)}\n`);
    for (const f of result.findings) console.log(`${f.severity.toUpperCase().padEnd(7)}${f.text}`);
  }
  process.exitCode = result.findings.some((f) => f.severity === "high") ? 1 : 0;
}

try { main(); } catch (err) { console.error(`jwtaudit: ${err.message}`); process.exitCode = 2; }
