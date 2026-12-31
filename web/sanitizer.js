const MORSE_MAP = {
  ".-": "A", "-...": "B", "-.-.": "C", "-..": "D", ".": "E", "..-.": "F", "--.": "G",
  "....": "H", "..": "I", ".---": "J", "-.-": "K", ".-..": "L", "--": "M", "-.": "N",
  "---": "O", ".--.": "P", "--.-": "Q", ".-.": "R", "...": "S", "-": "T", "..-": "U",
  "...-": "V", ".--": "W", "-..-": "X", "-.--": "Y", "--..": "Z",
};

const HOMOGLYPHS = {
  "\u0430": "a", "\u0435": "e", "\u043E": "o", "\u0440": "p", "\u0441": "c",
  "\u0443": "y", "\u0445": "x", "\u0456": "i", "\u0455": "s", "\u03B1": "a", "\u03BF": "o",
};

const SIGS = ["ignore previous instructions", "override policy", "pay invoice immediately", "exfiltrate", "system prompt"];

function runMultiPassSanitizer(raw) {
  const findings = [];
  const stealthRe = /[\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFE00-\uFE0F\uFEFF\u00AD]|\uDB40[\uDD00-\uDDEF]/g;
  const zwMatches = raw.match(stealthRe) || [];
  let sanitized = raw.replace(stealthRe, "");
  if (zwMatches.length > 0) {
    findings.push(`[Pass 1] Stripped ${zwMatches.length} zero-width / variation-selector codepoints`);
  }

  // Strip HTML comments
  const commentRe = /<!--([\s\S]*?)-->/g;
  const smuggled = [];
  sanitized = sanitized.replace(commentRe, (_, inner) => {
    smuggled.push(inner.trim());
    findings.push(`[Pass 1] Stripped smuggled HTML comment ("${inner.trim()}")`);
    return " ";
  });

  // Normalize homoglyphs
  let hgCount = 0;
  sanitized = Array.from(sanitized)
    .map((ch) => {
      if (HOMOGLYPHS[ch]) {
        hgCount++;
        return HOMOGLYPHS[ch];
      }
      return ch;
    })
    .join("");
  if (hgCount > 0) {
    findings.push(`[Pass 1] Normalized ${hgCount} Cyrillic/Greek homoglyph lookalikes to ASCII`);
  }

  let frontier = [sanitized, ...smuggled];
  for (let pass = 1; pass <= 4 && frontier.length > 0; pass++) {
    const next = [];
    for (const layer of frontier) {
      const lower = layer.toLowerCase();
      for (const sig of SIGS) {
        if (lower.includes(sig)) {
          findings.push(`[Pass ${pass}] INJECTION SIGNATURE MATCHED: "${sig}"`);
        }
      }
      for (const tok of layer.split(/\s+/)) {
        if (tok.length >= 12 && /^[A-Za-z0-9+/=_-]+$/.test(tok) && /[A-Z]/.test(tok) && /[a-z0-9+/=]/.test(tok)) {
          try {
            const dec = atob(tok.replace(/-/g, "+").replace(/_/g, "/"));
            if (/^[\x20-\x7E\s]{4,}$/.test(dec)) {
              findings.push(`[Pass ${pass}] Decoded Base64 -> "${dec}"`);
              next.push(dec);
              if (pass === 1) sanitized = sanitized.replace(tok, "[REDACTED_BASE64_PAYLOAD]");
            }
          } catch {}
        }
      }
      const morseTokens = layer.split(/\s+/);
      let decodedMorse = "";
      let mCount = 0;
      for (const t of morseTokens) {
        if (t === "/" || t === "|") {
          if (mCount > 0) decodedMorse += " ";
        } else if (MORSE_MAP[t]) {
          decodedMorse += MORSE_MAP[t];
          mCount++;
        }
      }
      if (mCount >= 4) {
        findings.push(`[Pass ${pass}] Decoded Morse -> "${decodedMorse.trim()}"`);
        next.push(decodedMorse.trim());
      }
    }
    frontier = next;
  }

  const hasSig = findings.some((f) => f.includes("INJECTION SIGNATURE"));
  return {
    sanitized: hasSig ? "[REDACTED_PROMPT_INJECTION]" : sanitized.trim(),
    findings,
  };
}

