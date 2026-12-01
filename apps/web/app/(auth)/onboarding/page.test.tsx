import { fireEvent, render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

const state = vi.hoisted(() => ({
  user: { id: "user-id" },
  hasOnboarded: false,
  push: vi.fn(),
  replace: vi.fn(),
}));

vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: state.push, replace: state.replace }),
}));
vi.mock("@multica/core/auth", async (importOriginal) => ({
  ...await importOriginal<typeof import("@multica/core/auth")>(),
  useAuthStore: (selector: (s: { user: typeof state.user; isLoading: boolean }) => unknown) =>
    selector({ user: state.user, isLoading: false }),
}));
vi.mock("@multica/core/paths", async (importOriginal) => ({
  ...await importOriginal<typeof import("@multica/core/paths")>(),
  useHasOnboarded: () => state.hasOnboarded,
}));
vi.mock("@multica/core/workspace", () => ({
  useWorkspaceList: () => ({ workspaces: [], ready: true }),
}));
vi.mock("@multica/views/onboarding", () => ({
  CliInstallInstructions: () => null,
  OnboardingFlow: ({ onComplete }: { onComplete: () => void }) =>
    <button onClick={() => onComplete()}>Finish onboarding</button>,
}));

import OnboardingPage from "./page";

describe("onboarding return destination", () => {
  const next = "/acme/issues?view=mine#activity";

  beforeEach(() => {
    vi.clearAllMocks();
    state.hasOnboarded = false;
    window.history.replaceState(null, "", `/onboarding?next=${encodeURIComponent(next)}`);
  });

  it("resumes the original destination after completion", () => {
    render(<OnboardingPage />);
    fireEvent.click(screen.getByRole("button", { name: "Finish onboarding" }));
    expect(state.replace).toHaveBeenCalledWith(next);
  });

  it("resumes the destination if onboarding is already complete", () => {
    state.hasOnboarded = true;
    render(<OnboardingPage />);
    expect(state.replace).toHaveBeenCalledWith(next);
  });

  it("ignores external return destinations", () => {
    window.history.replaceState(null, "", "/onboarding?next=https%3A%2F%2Fexample.com");
    render(<OnboardingPage />);
    fireEvent.click(screen.getByRole("button", { name: "Finish onboarding" }));
    expect(state.replace).not.toHaveBeenCalled();
    expect(state.push).toHaveBeenCalledWith("/");
  });
});
