import { createPublicKey, verify } from "node:crypto";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
function ok(value) {
  if (!value) throw Error("Unverified rate card");
}
export function verifyRate({ card, signature }, trust) {
  const now = Math.floor(Date.now() / 1000);
  ok(Array.isArray(card) && card.length === 8);
  const [v, provider, model, seq, issued, expires, input, output] = card;
  ok(
    v === "agent-rates.usd.v1" &&
      [provider, model].every(
        (s) =>
          typeof s === "string" &&
          /^[a-zA-Z0-9][a-zA-Z0-9_./:-]{0,95}$/.test(s),
      ),
  );
  ok(provider === trust.provider && model === trust.model);
  ok(
    [seq, issued, expires, input, output, trust.minSequence].every(
      (n) => Number.isSafeInteger(n) && n >= 1,
    ),
  );
  ok(
    seq >= trust.minSequence &&
      issued <= now &&
      expires > now &&
      expires - issued <= 86400,
  );
  ok(input <= 1e12 && output <= 1e12);
  const key = createPublicKey(trust.publicKey);
  ok(
    key.asymmetricKeyType === "ed25519" &&
      typeof signature === "string" &&
      /^[A-Za-z0-9+/]{86}==$/.test(signature),
  );
  const raw = Buffer.from(signature, "base64");
  ok(
    raw.toString("base64") === signature &&
      verify(null, Buffer.from(JSON.stringify(card)), key, raw),
  );
  return {
    schema: "agent-rates.checked.v1",
    provider,
    model,
    seq,
    expires,
    tokenRouter: { input_micro_per_1m: input, output_micro_per_1m: output },
    sovereignSpend: {
      input_usd_per_mtok: input / 1000000,
      output_usd_per_mtok: output / 1000000,
    },
    policyChanged: false,
    scope:
      "Uncached input and output only. No cache rates, tool fees or spend authorisation.",
  };
}
if (
  process.argv[1] &&
  pathToFileURL(process.argv[1]).href === import.meta.url
) {
  try {
    const trust = JSON.parse(readFileSync(process.argv[2], "utf8"));
    let n = 0;
    const chunks = [];
    for await (const c of process.stdin) {
      if ((n += c.length) > 8192) throw Error();
      chunks.push(c);
    }
    console.log(
      JSON.stringify(
        verifyRate(JSON.parse(Buffer.concat(chunks).toString()), trust),
      ),
    );
  } catch {
    console.error("NO_VERIFIED_RATE");
    process.exitCode = 2;
  }
}
