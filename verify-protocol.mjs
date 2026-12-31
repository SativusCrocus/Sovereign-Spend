import { test } from "node:test";
import assert from "node:assert/strict";
import { verifyRate } from "./web/check-v1.mjs";
import { sign, generateKeyPairSync } from "node:crypto";
test("enforce signer, audience, validity, revision and unit conversion", () => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const trust = {
    publicKey: publicKey.export({ type: "spki", format: "pem" }),
    provider: "example",
    model: "local-policy",
    minSequence: 8,
  };
  const now = Math.floor(Date.now() / 1000);
  const card = [
    "agent-rates.usd.v1",
    trust.provider,
    trust.model,
    8,
    now - 30,
    now + 60,
    250000,
    1250000,
  ];
  const signed = (c) => ({
    card: c,
    signature: sign(null, Buffer.from(JSON.stringify(c)), privateKey).toString(
      "base64",
    ),
  });
  const input = signed(card),
    r = verifyRate(input, trust);
  assert.equal(r.sovereignSpend.input_usd_per_mtok, 0.25);
  assert.equal(r.tokenRouter.output_micro_per_1m, 1250000);
  for (const [i, v] of [
    [0, "unknown"],
    [1, "other"],
    [2, "other"],
    [3, 7],
    [4, now + 120],
    [5, now - 1],
    [6, 0],
    [7, -2],
  ])
    assert.throws(() => verifyRate(signed(card.with(i, v)), trust));
  assert.throws(() => verifyRate({ ...input, card: card.with(6, 10) }, trust));
  assert.throws(() => verifyRate({ ...input, signature: "" }, trust));
});
