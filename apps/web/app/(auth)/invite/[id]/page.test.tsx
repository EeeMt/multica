import { beforeEach, describe, it, expect, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import InviteAcceptPage from "./page";

const state = vi.hoisted(() => ({
  user: { id: "u-1" } as { id: string } | null,
  replace: vi.fn(),
}));

vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: vi.fn(), replace: state.replace }),
  useParams: () => ({ id: "inv-1" }),
}));

vi.mock("@multica/core/auth", () => ({
  useAuthStore: (selector: (s: { user: typeof state.user; isLoading: boolean }) => unknown) =>
    selector({ user: state.user, isLoading: false }),
}));

vi.mock("@multica/core/api", () => ({
  api: { listWorkspaces: vi.fn().mockResolvedValue([]) },
}));

vi.mock("@multica/views/invitations", () => ({
  InvitationsPage: ({ invitationId }: { invitationId: string }) => (
    <div data-testid="invitations-page">{invitationId}</div>
  ),
}));

describe("InviteAcceptPage", () => {
  beforeEach(() => {
    state.user = { id: "u-1" };
    state.replace.mockClear();
  });

  // The root layout sets `body { overflow: hidden }`, so a long invitation
  // list is only reachable if the route owns its scroll container.
  it("renders the invitations inside a page-owned scroll container", () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={qc}>
        <InviteAcceptPage />
      </QueryClientProvider>,
    );

    const scroller = screen.getByTestId("invitations-page").parentElement!;
    expect(scroller).toHaveClass("h-full", "overflow-y-auto");
  });

  it("retains the specific invitation before login and presents it to the signed-in invitee", () => {
    state.user = null;
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const tree = () => (
      <QueryClientProvider client={client}>
        <InviteAcceptPage />
      </QueryClientProvider>
    );

    const { rerender } = render(tree());
    expect(state.replace).toHaveBeenCalledExactlyOnceWith("/login?next=%2Finvite%2Finv-1");
    expect(screen.queryByTestId("invitations-page")).not.toBeInTheDocument();

    state.user = { id: "new-user" };
    rerender(tree());
    expect(screen.getByTestId("invitations-page")).toHaveTextContent("inv-1");
  });
});
