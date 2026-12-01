"use client";

import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { useRouter } from "next/navigation";
import { useQueryClient } from "@tanstack/react-query";
import { errorCode } from "@multica/core/api";
import { useAuthStore } from "@multica/core/auth";
import { paths } from "@multica/core/paths";
import { workspaceListOptions } from "@multica/core/workspace/queries";
import { Card, CardHeader, CardTitle, CardContent } from "@multica/ui/components/ui/card";
import { useT } from "@multica/views/i18n";
import { resolveLoggedInDestination } from "@/features/auth/logged-in-destination";
import { safeReturnTo } from "@/features/auth/return-to";

export function OIDCCallback() {
  const router = useRouter();
  const qc = useQueryClient();
  const { t } = useT("auth");
  const login = useAuthStore((s) => s.loginWithOIDC);
  const isLoading = useAuthStore((s) => s.isLoading);
  const [error, setError] = useState<string>();
  const response = useRef<{ code: string; state: string } | null>(null);
  const read = useRef(false);
  const started = useRef(false);

  useLayoutEffect(() => {
    if (read.current) return;
    read.current = true;
    const params = new URLSearchParams(window.location.search);
    window.history.replaceState(window.history.state, "", window.location.pathname);
    const [code] = params.getAll("code");
    const [state] = params.getAll("state");
    if (params.has("error") || !code || !state ||
        params.getAll("code").length !== 1 || params.getAll("state").length !== 1) {
      setError("oidc_invalid_attempt");
      return;
    }
    response.current = { code, state };
  }, []);

  useEffect(() => {
    if (isLoading || !response.current || started.current) return;
    started.current = true;
    const { code, state } = response.current;
    response.current = null;

    void login(code, state).then(async ({ user, next }) => {
      const destination = safeReturnTo(next ?? null);
      if (destination) {
        router.replace(destination);
        return;
      }
      const workspaces = await qc.ensureQueryData(workspaceListOptions()).catch(() => []);
      router.replace(await resolveLoggedInDestination(qc, user.onboarded_at != null, workspaces));
    }).catch((err: unknown) => {
      setError(errorCode(err) ?? "oidc_verification_failed");
    });
  }, [isLoading, login, qc, router]);

  const errorText = error === "oidc_email_unverified"
    ? t(($) => $.web.oidc.email_unverified)
    : error === "account_disabled"
    ? t(($) => $.web.callback.account_disabled)
    : error === "signup_prohibited"
    ? t(($) => $.web.callback.signup_prohibited)
    : error === "access_not_allowed"
    ? t(($) => $.errors.access_not_allowed)
    : error === "email_not_allowed"
    ? t(($) => $.web.callback.email_not_allowed)
    : t(($) => $.web.callback.login_failed);

  return (
    <div className="flex min-h-screen items-center justify-center">
      <Card className="w-full max-w-sm" aria-busy={!error}>
        <CardHeader className="text-center">
          <CardTitle className="text-display-sm">
            {error ? t(($) => $.web.callback.failed_title) : t(($) => $.web.callback.signing_in)}
          </CardTitle>
        </CardHeader>
        {error && (
          <CardContent className="flex flex-col items-center gap-4 text-center">
            <p role="alert" className="text-body-sm text-muted-foreground">{errorText}</p>
            <a href={paths.login()} className="text-primary underline-offset-4 hover:underline">
              {t(($) => $.web.callback.back_to_login)}
            </a>
          </CardContent>
        )}
      </Card>
    </div>
  );
}
