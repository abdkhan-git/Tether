import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { controlPort, localAddress, MAX_LABEL_BYTES, MIN_PORT, parsePort, trimLabel, type TheirPortView } from "./ports";

describe("a port as typed", () => {
  it("takes whole numbers from 1024 to 65535", () => {
    expect(parsePort("3000")).toEqual({ port: 3000 });
    expect(parsePort(" 5173 ")).toEqual({ port: 5173 });
    expect(parsePort(String(MIN_PORT))).toEqual({ port: MIN_PORT });
    expect(parsePort("65535")).toEqual({ port: 65535 });
  });

  it("refuses everything else, with a reason", () => {
    for (const bad of ["", "  ", "80", "1023", "65536", "99999", "3000.5", "-3000", "3e3", "0x0bb8", "3000;rm", "localhost:3000"]) {
      expect(parsePort(bad), bad).toHaveProperty("error");
    }
  });
});

describe("ports that give control of the machine", () => {
  it("match the core's list, every port from 0 to 65535", () => {
    // crates/tether-core/src/bridge.rs, `control_port`: its match arms.
    const rust = readFileSync(new URL("../../../crates/tether-core/src/bridge.rs", import.meta.url), "utf8");
    const body = rust.slice(rust.indexOf("pub fn control_port"), rust.indexOf("_ => None", rust.indexOf("pub fn control_port")));
    const listed = new Set<number>();
    for (const [, pattern] of body.matchAll(/^\s*([\d.=| ]+?)\s*=>/gm)) {
      for (const part of pattern.split("|").map((p) => p.trim())) {
        const range = part.split("..=").map(Number);
        for (let p = range[0]; p <= (range[1] ?? range[0]); p++) listed.add(p);
      }
    }
    expect(listed.size).toBeGreaterThan(8);
    for (let p = 0; p <= 65_535; p++) expect(controlPort(p) !== null, `port ${p}`).toBe(listed.has(p));
  });
});

describe("names and addresses", () => {
  it("cuts a name to its byte limit at a character boundary", () => {
    expect(trimLabel("  Vite dev  ")).toBe("Vite dev");
    const long = trimLabel("é".repeat(100));
    expect(new TextEncoder().encode(long).length).toBeLessThanOrEqual(MAX_LABEL_BYTES);
    expect([...long].every((c) => c === "é")).toBe(true);
  });

  it("gives the local address only while it listens", () => {
    const t: TheirPortView = { on: "x", port: 3000, label: null, enabled: true, localPort: 52114, open: 0, note: null };
    expect(localAddress(t)).toBe("localhost:52114");
    expect(localAddress({ ...t, localPort: null })).toBeNull();
  });
});
