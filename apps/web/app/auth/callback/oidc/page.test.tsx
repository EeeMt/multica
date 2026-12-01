import { StrictMode, type ReactNode } from "react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { I18nProvider } from "@multica/core/i18n/react";
import enAuth from "@multica/views/locales/en/auth.json";

const state = vi.hoisted(() => ({
  loginWithOIDC: vi.fn(),
  listMyInvitations: vi.fn(),
  replace: vi.fn(),
  isLoading: false,
}));

vi.mock("next/navigation", () => ({ useRouter: () => ({ replace: state.replace }) }));
vi.mock("@multica/core/auth", async (importOriginal) => ({
  ...await importOriginal<typeof import("@multica/core/auth")>(),
  useAuthStore: (selector: (value: typeof state) => unknown) => selector(state),
}));
vi.mock("@multica/core/api", async (importOriginal) => ({
  ...await importOriginal<typeof import("@multica/core/api")>(),
  api: {
    listMyInvitations: state.listMyInvitations,
    listWorkspaces: async () => [],
  },
}));

import Page from "./page";

function renderCallback(search: string) {
  window.history.replaceState({}, "", "/auth/callback/oidc" + search);
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const wrapper = ({ children }: { children: ReactNode }) => (
    <StrictMode>
      <I18nProvider locale="en" resources={{ en: { auth: enAuth } }}>
        <QueryClientProvider client={client}>{children}</QueryClientProvider>
      </I18nProvider>
    </StrictMode>
  );
  return render(<Page />, { wrapper });
}

describe("OIDC Web callback", () => {
  beforeEach(() => {
    vi.resetAllMocks();
    state.isLoading = false;
    state.loginWithOIDC.mockResolvedValue({ user: { onboarded_at: null } });
    state.listMyInvitations.mockResolvedValue([]);
  });

  it.each(["/acme/issues?filter=assigned#activity", "/invite/abc123"])(
    "scrubs provider parameters and completes once before restoring %s",
    async (next) => {
      state.loginWithOIDC.mockImplementation(async () => {
        expect(window.location.search).toBe("");
        return { user: { onboarded_at: null }, next };
      });
      renderCallback("?code=auth-code&state=state-value");
      await waitFor(() => expect(state.replace).toHaveBeenCalledWith(next));
      expect(state.loginWithOIDC).toHaveBeenCalledExactlyOnceWith("auth-code", "state-value");
    },
  );

  it.each(["?error=access_denied&error_description=private", "?code=one&code=two&state=value", "?state=value"])(
    "provides a retry for invalid or cancelled responses (%s)",
    async (query) => {
      renderCallback(query);
      expect(await screen.findByRole("alert")).toBeInTheDocument();
      expect(screen.getByRole("link")).toHaveAttribute("href", "/login");
      expect(screen.queryByText("private")).not.toBeInTheDocument();
      expect(window.location.search).toBe("");
      expect(state.loginWithOIDC).not.toHaveBeenCalled();
    },
  );

  it.each([[[], "/onboarding"], [[{ id: "invite-id" }], "/invitations"]] as const)(
    "routes a first-time user to the appropriate destination (%j)",
    async (invitations, destination) => {
      state.listMyInvitations.mockResolvedValue(invitations);
      renderCallback("?code=valid&state=value");
      await waitFor(() => expect(state.replace).toHaveBeenCalledWith(destination));
    },
  );

  it("offers a retry after the completion request fails", async () => {
    state.loginWithOIDC.mockRejectedValueOnce(new Error("private upstream error"));
    renderCallback("?code=code&state=value");
    expect(await screen.findByRole("alert")).toBeInTheDocument();
    expect(screen.getByRole("link")).toHaveAttribute("href", "/login");
    expect(screen.queryByText("private upstream error")).not.toBeInTheDocument();
  });
});
