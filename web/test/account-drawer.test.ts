import { describe, expect, it } from "vitest";
import {
  AccountDrawer,
  accountDrawerSubtitle,
  accountDrawerTitle,
  formatErrorMessage,
  isAbortError,
  unauthenticatedSession,
} from "../src/components/AccountDrawer.tsx";
import type { AuthSessionState } from "../src/types/auth.ts";

function makeSession(overrides: Record<string, unknown> = {}): AuthSessionState {
  return {
    authenticated: true,
    user: {
      username: "ops",
      display_name: "Ops Lead",
      email: "ops@example.com",
    },
    ...overrides,
  } as unknown as AuthSessionState;
}

function makeUser(overrides: Record<string, unknown> = {}): NonNullable<AuthSessionState["user"]> {
  return {
    username: "ops",
    display_name: "Ops Lead",
    email: "ops@example.com",
    ...overrides,
  } as unknown as NonNullable<AuthSessionState["user"]>;
}

describe("AccountDrawer exports", () => {
  it("exports AccountDrawer and all pure helpers", () => {
    expect(typeof AccountDrawer).toBe("function");
    expect(typeof isAbortError).toBe("function");
    expect(typeof formatErrorMessage).toBe("function");
    expect(typeof unauthenticatedSession).toBe("function");
    expect(typeof accountDrawerTitle).toBe("function");
    expect(typeof accountDrawerSubtitle).toBe("function");
  });
});

describe("isAbortError", () => {
  it("returns true for Error instances named AbortError", () => {
    const err = new Error("Aborted");
    err.name = "AbortError";
    expect(isAbortError(err)).toBe(true);
  });

  it("returns false for other Error instances and non-Error values", () => {
    expect(isAbortError(new Error("boom"))).toBe(false);
    expect(isAbortError(new TypeError("bad type"))).toBe(false);
    expect(isAbortError({ name: "AbortError" })).toBe(false);
    expect(isAbortError("AbortError")).toBe(false);
    expect(isAbortError(null)).toBe(false);
    expect(isAbortError(undefined)).toBe(false);
  });
});

describe("formatErrorMessage", () => {
  it("returns err.message for non-empty Error messages", () => {
    expect(formatErrorMessage(new Error("Session expired"), "Fallback")).toBe("Session expired");
  });

  it("falls back when Error.message is empty or whitespace-only", () => {
    expect(formatErrorMessage(new Error(""), "Fallback")).toBe("Fallback");
    expect(formatErrorMessage(new Error("   \t\n "), "Fallback")).toBe("Fallback");
  });

  it("falls back for non-Error values including null and undefined", () => {
    expect(formatErrorMessage("raw string", "Fallback")).toBe("Fallback");
    expect(formatErrorMessage({ message: "plain object" }, "Fallback")).toBe("Fallback");
    expect(formatErrorMessage(500, "Fallback")).toBe("Fallback");
    expect(formatErrorMessage(null, "Fallback")).toBe("Fallback");
    expect(formatErrorMessage(undefined, "Fallback")).toBe("Fallback");
  });
});

describe("unauthenticatedSession", () => {
  it("clears authenticated and user while preserving extra fields without mutating input", () => {
    const original = makeSession({
      auth_required: true,
      mode: "local",
      csrf_token: "tok-123",
    });
    const next = unauthenticatedSession(original);

    expect(next).not.toBe(original);
    expect(next.authenticated).toBe(false);
    expect(next.user).toBeNull();
    expect((next as unknown as Record<string, unknown>).auth_required).toBe(true);
    expect((next as unknown as Record<string, unknown>).mode).toBe("local");
    expect((next as unknown as Record<string, unknown>).csrf_token).toBe("tok-123");
    expect(original.authenticated).toBe(true);
    expect(original.user).not.toBeNull();
  });
});

describe("accountDrawerTitle", () => {
  it("prefers display_name when non-empty", () => {
    expect(accountDrawerTitle(makeUser({ display_name: "Ada Lovelace", username: "ada" }))).toBe(
      "Ada Lovelace",
    );
  });

  it("falls back to username when display_name is empty or whitespace-only", () => {
    expect(accountDrawerTitle(makeUser({ display_name: "", username: "ada" }))).toBe("ada");
    expect(accountDrawerTitle(makeUser({ display_name: "   ", username: "ada" }))).toBe("ada");
    expect(accountDrawerTitle(makeUser({ display_name: null, username: "ada" }))).toBe("ada");
  });

  it("returns default title when user is null", () => {
    expect(accountDrawerTitle(null)).toBe("Operator account");
  });
});

describe("accountDrawerSubtitle", () => {
  it("includes username and email when email is present", () => {
    expect(accountDrawerSubtitle(makeUser({ username: "ada", email: "ada@example.com" }))).toBe(
      "@ada · ada@example.com",
    );
  });

  it("formats username only when email is empty or missing", () => {
    expect(accountDrawerSubtitle(makeUser({ username: "ada", email: "" }))).toBe("@ada");
    expect(accountDrawerSubtitle(makeUser({ username: "ada", email: null }))).toBe("@ada");
    expect(accountDrawerSubtitle(makeUser({ username: "ada", email: undefined }))).toBe("@ada");
  });

  it("returns undefined when user is null", () => {
    expect(accountDrawerSubtitle(null)).toBeUndefined();
  });
});
