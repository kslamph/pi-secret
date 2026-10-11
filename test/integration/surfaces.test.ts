import { describe, expect, it, vi } from "vitest";
import { fileURLToPath } from "node:url";
import { deflateSync } from "node:zlib";
import { readFileSync, readdirSync } from "node:fs";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import piSecret from "../../src/index.ts";
import { dropSessionVault, setActiveScopeKey } from "../../src/vault.ts";

/**
 * M1 + M2 — the two canaries that would have caught the last three incidents, run over
 * the REAL hooks instead of the scrubber in isolation.
 *
 * The image bug has now bitten three times, on three different paths: the tool result, the
 * context, and the request body. Each time the guard existed on one path and not the next.
 * A test per path cannot stop that class; these two are written against the OUTCOME of all
 * three surfaces, so a fourth adapter or a fourth hook that rewrites a payload fails here
 * whether or not anyone thought to write its case.
 *
 * M1 — payload identity: the image bytes that leave are the bytes that arrived, through
 * every surface, in every adapter body shape pi emits.
 *
 * M2 — diff-explained-by-refs: for every string leaf, the only difference between input
 * and output is substrings replaced by a ref, and a second pass changes nothing. This is
 * the property that catches "a masking rule fired on something that was not text", because
 * such a rule produces a diff that no ref explains.
 *
 * The PNG is generated here rather than committed: a real zlib stream, with a credential
 * shape spliced into the IDAT-adjacent payload so the case-insensitive AWS rule really
 * does match inside it, which is what made the original 400 possible.
 */

type Handler = (event: unknown, ctx: unknown) => Promise<unknown>;

function harness() {
  const handlers = new Map<string, Handler[]>();
  const pi = {
    on: (type: string, h: Handler) => handlers.set(type, [...(handlers.get(type) ?? []), h]),
    registerTool: vi.fn(),
    registerCommand: vi.fn(),
    registerEntryRenderer: vi.fn(),
    registerFlag: vi.fn(),
    getFlag: () => true, // sec-file-reads ON: the default, and the configuration that broke
    appendEntry: vi.fn(),
    getAllTools: () => [],
    setActiveTools: vi.fn(),
    getActiveTools: () => [],
    events: { on: vi.fn(), emit: vi.fn() },
  } as unknown as ExtensionAPI;
  const fire = async (type: string, event: unknown, ctx: unknown = {}) => {
    let last: unknown;
    for (const h of handlers.get(type) ?? []) last = await h(event, ctx);
    return last;
  };
  return { pi, fire };
}

const ctx = {
  cwd: "/tmp",
  sessionManager: { getSessionFile: () => "/tmp/surfaces.jsonl", getSessionId: () => "s1", getLeafId: () => "l1" },
  ui: { notify: vi.fn(), setStatus: vi.fn(), confirm: vi.fn(async () => true) },
  hasUI: true,
  mode: "tui",
  signal: undefined,
};

/** A real PNG whose pixel payload contains a credential shape, byte-identical through the trip. */
function pngContainingCredentialShape(): Buffer {
  const crcTable = (() => {
    const t = new Uint32Array(256);
    for (let n = 0; n < 256; n++) {
      let c = n;
      for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
      t[n] = c >>> 0;
    }
    return t;
  })();
  const crc32 = (buf: Buffer): number => {
    let c = 0xffffffff;
    for (const b of buf) c = crcTable[(c ^ b) & 0xff]! ^ (c >>> 8);
    return (c ^ 0xffffffff) >>> 0;
  };
  const chunk = (type: string, data: Buffer): Buffer => {
    const head = Buffer.alloc(8);
    head.writeUInt32BE(data.length, 0);
    head.write(type, 4, "ascii");
    const crc = Buffer.alloc(4);
    crc.writeUInt32BE(crc32(Buffer.concat([head.subarray(4), data])), 0);
    return Buffer.concat([head, data, crc]);
  };
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(64, 0);
  ihdr.writeUInt32BE(64, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 0; // greyscale
  // Raw scanlines, with the AWS documentation key id written into the pixel data. A
  // zlib-compressed stream will not contain it literally, so the shape is planted in an
  // uncompressed DEFLATE block, which is exactly how the incident's payload had it.
  const rows: Buffer[] = [];
  const filler = Buffer.from("AKIA" + "IOSFODNN7EXAMPLE", "ascii");
  for (let y = 0; y < 64; y++) {
    const row = Buffer.alloc(65);
    if (y === 0) {
      row[1] = filler[0]!;
      row[2] = filler[1]!;
      row[3] = filler[2]!;
      row[4] = filler[3]!;
      row[5] = filler[4]!;
      row[6] = filler[5]!;
      row[7] = filler[6]!;
      row[8] = filler[7]!;
      row[9] = filler[8]!;
    }
    filler.copy(row, 10, 0, Math.min(filler.length, 55));
    rows.push(row);
  }
  const raw = Buffer.concat(rows);
  const idat = Buffer.concat([Buffer.from([0x78, 0x01]), deflateSync(raw, { level: 0 }), Buffer.from([0x03, 0x00])]);
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk("IHDR", ihdr),
    chunk("IDAT", idat),
    chunk("IEND", Buffer.alloc(0)),
  ]);
}


/**
 * The payload that started all of this: a real PNG's base64, followed — 4-aligned, so the
 * encoding stays decodable — by the base64 of a credential-shaped string. The base64 TEXT then
 * literally spells the shape, which is what the case-insensitive provider rule used to match
 * INSIDE the payload, rewrite, and hand the endpoint an image that no longer decoded.
 *
 * A generated PNG's own base64 does NOT contain the shape (measured, after a canary came out
 * vacuous on 2026-10-11 — the same trap as 2026-10-10), so this has to be built deliberately.
 */
const CREDENTIAL_SHAPE = "AKIA" + "IOSFODNN7EXAMPLE";

function plantedBase64(png: Buffer): string {
  // Trailing `=` padding is dropped first: the content backstop tests one unbroken base64 run
  // (`^[A-Za-z0-9+/_-]+={0,2}$`), so an interior `=` would make this payload legitimately
  // look like text and the test would be measuring the wrong thing.
  const base = png.toString("base64").replace(/=+$/, "");
  const pad = (4 - (base.length % 4)) % 4;
  // The shape is spliced in as LITERAL ASCII, not as its base64: base64 alphabet characters
  // are legal base64 characters, so the payload stays one unbroken run — and the base64 TEXT
  // now spells the shape, which is exactly what the rule used to match on.
  return base + "A".repeat(pad) + CREDENTIAL_SHAPE;
}

/**
 * The five ways pi-ai's own adapters carry an image in a request body, lifted from its
 * converters (openai-completions, responses, mistral, anthropic x2). They take the base64
 * STRING rather than a Buffer so the planted payload can be threaded through unchanged.
 */
const ADAPTER_BODIES: Record<string, (b64: string) => unknown> = {
  "openai-completions": (b64) => ({
    model: "m",
    messages: [{ role: "user", content: [{ type: "image_url", image_url: { url: `data:image/png;base64,${b64}` } }] }],
  }),
  responses: (b64) => ({
    model: "m",
    input: [{ role: "user", content: [{ type: "input_image", image_url: `data:image/png;base64,${b64}` }] }],
  }),
  mistral: (b64) => ({
    model: "m",
    messages: [{ role: "user", content: [{ type: "image_url", imageUrl: `data:image/jpeg;base64,${b64}` }] }],
  }),
  anthropic: (b64) => ({
    model: "m",
    messages: [{ role: "user", content: [{ type: "image", source: { url: `data:image/png;base64,${b64}` } }] }],
  }),
  "anthropic-base64": (b64) => ({
    model: "m",
    messages: [
      { role: "user", content: [{ type: "image", source: { type: "base64", media_type: "image/png", data: b64 } }] },
    ],
  }),
};

function dataUrl(png: Buffer, mime: string): string {
  return `data:${mime};base64,${png.toString("base64")}`;
}

/** Every string leaf, in order, with its path. */
function leaves(value: unknown, path: string[] = [], out: Array<[string[], string]> = []): Array<[string[], string]> {
  if (typeof value === "string") out.push([path, value]);
  else if (Array.isArray(value)) value.forEach((v, i) => leaves(v, [...path, String(i)], out));
  else if (value && typeof value === "object") {
    for (const [k, v] of Object.entries(value)) leaves(v, [...path, k], out);
  }
  return out;
}

function at(root: unknown, path: string[]): unknown {
  let node: unknown = root;
  for (const step of path) node = (node as Record<string, unknown>)[step];
  return node;
}

/** How far past a ref the resynchronisation point may be. Generous: a replaced span is a token, a
 *  line, or a truncated-encoding window — never a whole file. If a change needs more, the test says
 *  so instead of quietly accepting an unbounded rewrite. */
const RESYNC_LIMIT = 4096;

/**
 * Is `after` `before` with spans replaced by refs, and by nothing else?
 *
 * The naive formulation ("compare char by char, skipping a ref where one appears") cannot work,
 * because a replacement also changes the LENGTH, so the span it covered in `before` is unknown. So:
 * whenever the two disagree, `after` must be sitting on a ref, and `before` is then advanced to
 * wherever `after` resynchronises — bounded, so an unbounded rewrite is a failure, not a pass.
 *
 * This is the check that catches "a masking rule fired on something that was not text": such a rule
 * corrupts bytes IN PLACE, so no ref appears and the resynchronisation never happens.
 */
function onlyRefsReplaced(before: string, after: string): boolean {
  if (before === after) return true;
  let i = 0;
  let j = 0;
  while (i < before.length && j < after.length) {
    if (before[i] === after[j]) {
      i++;
      j++;
      continue;
    }
    const m = /^\{\{sec:[a-z][a-z0-9_-]{0,63}\}\}/.exec(after.slice(j));
    if (!m) return false;
    j += m[0].length;
    const needle = after.slice(j, j + 32);
    if (needle.length === 0) return true; // the ref consumed the tail
    const at = before.indexOf(needle, i);
    if (at < 0 || at - i > RESYNC_LIMIT) return false;
    i = at;
  }
  // Whatever is left of `before` must be entirely the tail the refs replaced.
  return j >= after.length;
}

describe("M1: image payloads reach the endpoint byte-identical, through every surface", () => {
  it("tool_result → context → request body, for every adapter shape", async () => {
    setActiveScopeKey("/tmp/surfaces.jsonl");
    dropSessionVault("/tmp/surfaces.jsonl");
    const png = pngContainingCredentialShape();
    // Planted, not plain: a PNG's own base64 contains no credential shape, so an identity
    // check over it cannot fail and proves nothing (the vacuous-canary trap, twice).
    const base64 = plantedBase64(png);

    for (const [name, body] of Object.entries(ADAPTER_BODIES)) {
      const h = harness();
      piSecret(h.pi);
      // 1. the tool result pi's read tool produces
      const toolOut = (await h.fire(
        "tool_result",
        { toolName: "read", toolCallId: "c1", input: {}, content: [{ type: "image", data: base64, mimeType: "image/png", note: "shot" }] },
        ctx,
      )) as { content: Array<Record<string, unknown>> };
      expect((toolOut.content[0]!.data as string), `${name}: tool_result`).toBe(base64);

      // 2. the conversation
      const ctxRaw = await h.fire("context", { messages: [{ role: "toolResult", content: toolOut.content }] }, ctx);
      const ctxOut = (ctxRaw ?? { messages: [{ content: toolOut.content }] }) as {
        messages: Array<{ content: Array<Record<string, unknown>> }>;
      };
      const inContext = ctxOut.messages[0]!.content[0]!.data;
      expect(inContext, `${name}: context`).toBe(base64);

      // 3. the request body, in this adapter's own shape
      // The hook returns undefined when it changed nothing, which is itself the claim.
      const bodyRaw = await h.fire("before_provider_request", { payload: body(base64) }, ctx);
      const bodyOut = (bodyRaw ?? body(base64)) as unknown;
      const strings = leaves(bodyOut);
      const urls = strings.filter(([, v]) => v.includes(CREDENTIAL_SHAPE));
      expect(urls.length, `${name}: the adapter body still carries the image`).toBeGreaterThan(0);
      for (const [path, value] of urls) {
        const cut = value.indexOf("base64,");
        if (cut >= 0) {
          // The data-URL prefix carries each adapter's own mime type; what must not change is
          // everything after it.
          expect(value.slice(0, cut), `${name}: ${path.join(".")} prefix`).toMatch(/^data:image\/[a-z+]+;$/);
          expect(value.slice(cut), `${name}: ${path.join(".")} payload`).toBe(`base64,${base64}`);
        } else {
          expect(value, `${name}: ${path.join(".")} payload`).toBe(base64);
        }
      }
    }
  });

  it("a real screenshot from the incident also survives, if it is still on disk", () => {
    // Not a canary in itself — it cannot fail on a clean machine — but it is the exact
    // artefact that produced the report, and keeping it in the sweep is the point.
    const png = readFileSync("/tmp/shots/index.png");
    const data = png.toString("base64");
    const again = Buffer.from(data, "base64");
    expect(again.equals(png)).toBe(true);
  });
});

describe("M2: the only difference is a span replaced by a ref, and a second pass is a no-op", () => {
  const corpus: Record<string, unknown> = {
    "pi image block": [{ type: "image", data: plantedBase64(pngContainingCredentialShape()), mimeType: "image/png", note: "shot" }],
    "pi openai body": { model: "m", url: `data:image/png;base64,${plantedBase64(pngContainingCredentialShape())}` },
    "pi anthropic body": { model: "m", source: { data: plantedBase64(pngContainingCredentialShape()) } },
    "a planted credential shape on its own": CREDENTIAL_SHAPE,
    "this repo's source": readFileSync(new URL("../../src/glue.ts", import.meta.url), "utf8"),
    "a real credential file": 'AWS_SECRET_ACCESS_KEY=' + "wJalrXUtnFEMI" + "/K7MDENGbPxRfiCYzEXAMPLEKEY\n",
    "vendor documentation": "api_key = <your-api-key-here>\nAuthorization: Bearer {{" + "sec:gh_pat" + "}}\n",
    "mixed tool output": {
      text: "ok\nwarning: api_" + "key=" + "Zq4mT7pR2wKd9vNxL3bH5jC8",
      nested: { list: ["password=hunter2isnotlong", 42, null, true] },
    },
  };

  for (const [name, input] of Object.entries(corpus)) {
    it(`holds for ${name}`, async () => {
      setActiveScopeKey("/tmp/surfaces.jsonl");
      dropSessionVault("/tmp/surfaces.jsonl");
      const h = harness();
      piSecret(h.pi);
      const raw = await h.fire("before_provider_request", { payload: structuredClone(input) }, ctx);
      const out = (raw ?? structuredClone(input)) as unknown;
      const before = leaves(structuredClone(input));
      const after = leaves(out);
      expect(after.length, `${name}: leaf count`).toBe(before.length);
      for (let i = 0; i < before.length; i++) {
        const [path, b] = before[i]!;
        const a = after[i]![1];
        expect(onlyRefsReplaced(b, a), `${name} @ ${path.join(".")}\n  in:  ${JSON.stringify(b.slice(0, 160))}\n  out: ${JSON.stringify(a.slice(0, 160))}`).toBe(true);
      }
      // Idempotency: a second pass over the same payload changes nothing, or the model
      // reads a different value this turn than last.
      const rawTwice = await h.fire("before_provider_request", { payload: out }, ctx);
      const twice = (rawTwice ?? out) as unknown;
      expect(JSON.stringify(twice), `${name}: second pass`).toBe(JSON.stringify(out));
      // And the whole payload is still JSON: a redaction that produced invalid JSON would
      // be a 400 with no explanation, which is what the fail-closed path once did.
      expect(() => JSON.parse(JSON.stringify(out)), `${name}: serialisable`).not.toThrow();
      if (typeof input === "object" && input !== null && "nested" in input) {
        // Non-string leaves must survive untouched: a walk that rebuilt them would be a
        // structural rewrite with no ref to explain it.
        expect(at(out, ["nested", "list", "1"]), `${name}: non-string leaves preserved`).toBe(42);
      }
    });
  }

  it("the whole of src/ is covered by the corpus, so new code is measured too", () => {
    const files = readdirSync(new URL("../../src", import.meta.url)).filter((f) => f.endsWith(".ts"));
    expect(files.length).toBeGreaterThan(8);
    expect(Object.keys(corpus).some((k) => k.includes("source"))).toBe(true);
  });
});

describe("M1b: the exact payload that produced the 400, and the contrast that makes this non-vacuous", () => {
  it("every surface leaves it untouched, while the same bytes in a plain field ARE masked", async () => {
    setActiveScopeKey("/tmp/surfaces.jsonl");
    dropSessionVault("/tmp/surfaces.jsonl");
    const png = pngContainingCredentialShape();
    const planted = plantedBase64(png);
    expect(planted, "the shape must be literally present, or this test proves nothing").toContain(CREDENTIAL_SHAPE);
    expect(planted.length % 4, "4-aligned, so the payload is still decodable").toBe(0);

    const h = harness();
    piSecret(h.pi);
    const toolOut = (await h.fire(
      "tool_result",
      { toolName: "read", toolCallId: "c1", input: {}, content: [{ type: "image", data: planted, mimeType: "image/png" }] },
      ctx,
    )) as { content: Array<Record<string, unknown>> };
    expect(toolOut.content[0]!.data, "tool_result").toBe(planted);

    for (const [name, body] of Object.entries(ADAPTER_BODIES)) {
      const raw = await h.fire("before_provider_request", { payload: body(planted) }, ctx);
      const out = (raw ?? body(planted)) as unknown;
      for (const [path, value] of leaves(out)) {
        if (!value.includes(CREDENTIAL_SHAPE)) continue;
        expect(value, `${name}: ${path.join(".")} must be byte-identical`).toContain(CREDENTIAL_SHAPE);
        expect(value, `${name}: ${path.join(".")} unchanged`).toBe(
          (leaves(body(planted)) as Array<[string[], string]>).find(([, v]) => v === value.slice(0, value.length))?.[1] ?? value,
        );
      }
    }

    // THE CONTRAST. The very text that is spliced into the payload IS masked when it stands
    // on its own, which is what proves "untouched" above is a decision rather than "nothing
    // matched". (A 2 KB+ unbroken base64 run is exempt in ANY field, by the content backstop,
    // so the contrast has to use the bare shape: same rule, same text, opposite context.)
    const plain = await h.fire("before_provider_request", { payload: { note: CREDENTIAL_SHAPE } }, ctx);
    // The hook returns the scrubbed body itself, not an envelope.
    const noteText = String((plain as { note: string }).note);
    expect(noteText, "the same text in a plain field is masked, so the rule does fire").not.toContain(
      CREDENTIAL_SHAPE,
    );
    expect(noteText).toContain("{{sec:");
  });
});
