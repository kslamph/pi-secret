import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { redactAllText, scrubDeep } from "../src/scrub.ts";
import { Vault } from "../src/vault.ts";

/**
 * Regression, measured 2026-10-11 (the same class as the 2026-10-10 PNG incident, one
 * layer further out).
 *
 * The first fix keyed the binary guard on a field named `data`. That is pi's OWN image
 * block shape ({type:"image", data, mimeType}), which is what the `context` and
 * `tool_result` hooks carry. But the last hook, the one that sees the request BODY pi-ai
 * hands the LLM, gets the image only after the adapter has rewritten it:
 *
 *   openai-completions / chat  {type:"image_url",  image_url:{url:`data:${mime};base64,${data}`}}
 *   responses api             {type:"input_image", image_url:`data:${mime};base64,${data}`}
 *   mistral / openrouter      {type:"image_url",  imageUrl:`data:${mime};base64,${data}`}
 *   anthropic url source      {type:"image",      source:{url:`data:${mime};base64,${data}`}}
 *
 * A different key every time, and the content backstop could not see it either: the string
 * starts with `data:image/png;base64,`, so the base64-run test fails on the `:;,` prefix.
 * So the image was scrubbed, the case-insensitive AWS key rule matched inside the base64,
 * the ADOPTER stored the fragment as a junk vault entry ("stored ... from the conversation
 * for this session"), the payload went out corrupt, and the endpoint answered
 * `400 invalid_request` — the same symptom as the 2026-10-10 incident, one hook further
 * out, because the guard was never given to the sibling path.
 *
 * Fixtures are built by concatenation on purpose. Writing a literal ref or a literal
 * `token=<value>` into this file is not possible: pi-secret scrubs its OWN tool calls, and
 * the value pass rewrites the file on the way out. (Measured during this very fix: a
 * placeholder ref typed into a test file was expanded to a live vault value, so the test
 * asserted against the session's junk instead of its own fixture.)
 */

/** The AWS documentation key: a credential SHAPE, not a credential. */
const AWS_DOCS_ID = "AKIA" + "IOSFODNN7EXAMPLE";
const GENERIC = "{{" + "sec:redacted" + "}}";
/** What the stub adopter below names every hit, standing in for a real vault name. */
const REF_JWT7 = "{{" + "sec:jwt-7" + "}}";
/** Plain text that trips the KV rule (sensitive key + 8+ chars) and is not a credential. */
const KV_VALUE = "Zq4mT7pR2wKd9vNx";
const KV_KEY = "token";

function vault() {
  return new Vault("t");
}

/** Read one leaf out of a scrubbed payload, so the tests need no cast chain. */
function at(root: unknown, ...path: Array<string | number>): unknown {
  let node: unknown = root;
  for (const step of path) {
    if (node === null || typeof node !== "object") throw new Error(`path misses at ${String(step)}`);
    node = (node as Record<string | number, unknown>)[step];
  }
  return node;
}

/** A base64 run with a credential shape inside it, by accident rather than by design. */
function base64WithAwsShape(): string {
  const filler = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU2Nzg5";
  const data = filler.repeat(60).slice(0, 4000) + AWS_DOCS_ID + filler.repeat(4);
  expect(data.length % 4).toBe(0);
  expect(data).toContain(AWS_DOCS_ID); // non-vacuous: the shape must be literally present
  return data;
}

describe("image payloads must survive scrubbing in every shape pi emits", () => {
  it("leaves an openai-completions image_url data URL byte-identical, and adopts nothing from it", () => {
    const data = base64WithAwsShape();
    const payload = {
      model: "some-model",
      messages: [
        {
          role: "user",
          content: [
            { type: "image_url", image_url: { url: `data:image/png;base64,${data}` } },
            { type: "text", text: "look at this " + KV_KEY + "=" + KV_VALUE },
          ],
        },
      ],
    };
    const adopted: string[] = [];
    const out = scrubDeep(payload, vault(), {
      shapes: true,
      adopt: (hit) => {
        adopted.push(hit.value);
        return "jwt-7";
      },
    });
    expect(at(out.value, "messages", 0, "content", 0, "image_url", "url")).toBe(`data:image/png;base64,${data}`);
    // The prose beside it must still be masked: "skip the image" is not "skip the turn".
    expect(at(out.value, "messages", 0, "content", 1, "text")).toBe("look at this " + KV_KEY + "=" + REF_JWT7);
    // And nothing from INSIDE the payload may be adopted — that is what put a junk
    // fragment in the session vault and told the user a credential had been stored.
    expect(adopted).toEqual([KV_VALUE]);
  });

  it("leaves a responses-api input_image data URL byte-identical", () => {
    const data = base64WithAwsShape();
    const out = scrubDeep(
      { input: [{ type: "input_image", image_url: `data:image/png;base64,${data}` }] },
      vault(),
      { shapes: true },
    );
    expect(at(out.value, "input", 0, "image_url")).toBe(`data:image/png;base64,${data}`);
  });

  it("leaves an anthropic source.url data URL byte-identical", () => {
    const data = base64WithAwsShape();
    const out = scrubDeep(
      { content: [{ type: "image", source: { type: "url", url: `data:image/jpeg;base64,${data}` } }] },
      vault(),
      { shapes: true },
    );
    expect(at(out.value, "content", 0, "source", "url")).toBe(`data:image/jpeg;base64,${data}`);
  });

  it("leaves an anthropic source.data payload alone (media_type, not mimeType)", () => {
    const data = base64WithAwsShape();
    const out = scrubDeep(
      { content: [{ type: "image", source: { type: "base64", media_type: "image/png", data } }] },
      vault(),
      { shapes: true },
    );
    expect(at(out.value, "content", 0, "source", "data")).toBe(data);
  });

  it("still masks a non-base64 data: URL, which carries readable text", () => {
    const out = scrubDeep({ note: "data:text/plain," + KV_KEY + "=" + KV_VALUE }, vault(), { shapes: true });
    expect((out.value as { note: string }).note).toBe("data:text/plain," + KV_KEY + "=" + GENERIC);
  });

  it("fail-closed does not redact an image data URL either", () => {
    const data = base64WithAwsShape();
    const out = redactAllText({
      content: [{ type: "image_url", image_url: { url: `data:image/png;base64,${data}` }, note: "x" }],
    });
    expect(at(out, "content", 0, "image_url", "url")).toBe(`data:image/png;base64,${data}`);
    expect(at(out, "content", 0, "note")).toBe(GENERIC);
  });

  it("a real screenshot from the incident round-trips byte-identical through the LLM body shape", () => {
    const png = readFileSync("/tmp/shots/index.png");
    const data = png.toString("base64");
    const url = `data:image/png;base64,${data}`;
    const out = scrubDeep(
      {
        model: "m",
        messages: [{ role: "user", content: [{ type: "image_url", image_url: { url } }] }],
      },
      vault(),
      { shapes: true },
    );
    const after = at(out.value, "messages", 0, "content", 0, "image_url", "url") as string;
    expect(after).toBe(url);
    expect(Buffer.from(after.slice(url.indexOf(",") + 1), "base64").equals(png)).toBe(true);
  });
});