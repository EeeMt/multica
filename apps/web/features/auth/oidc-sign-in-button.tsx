"use client";

import { useState } from "react";
import { api } from "@multica/core/api";
import { Button } from "@multica/ui/components/ui/button";
import { Loader2 } from "@multica/ui/icons";
import { useT } from "@multica/views/i18n";

export function OIDCSignInButton({ provider, next }: { provider: string; next: string | null }) {
  const { t } = useT("auth");
  const [pending, setPending] = useState(false);
  const [failed, setFailed] = useState(false);
  const failureMessage = t(($) => $.web.oidc.start_failed);

  async function startSignIn() {
    setPending(true);
    setFailed(false);
    try {
      window.location.assign(await api.startOIDC(next ?? undefined));
    } catch {
      setFailed(true);
      setPending(false);
    }
  }

  return (
    <>
      <Button
        type="button"
        className="w-full"
        variant="outline"
        size="lg"
        disabled={pending}
        aria-busy={pending}
        onClick={startSignIn}
      >
        {pending && <Loader2 aria-hidden="true" className="motion-safe:animate-spin" />}
        <span className="min-w-0 truncate">
          {pending
            ? t(($) => $.web.oidc.opening)
            : t(($) => $.web.oidc.sign_in, { provider })}
        </span>
      </Button>
      {/* Reserve the wrapped message's height so the centered card stays put. */}
      <p className="grid w-full text-center text-caption text-destructive">
        <span aria-hidden="true" className="invisible col-start-1 row-start-1">
          {failureMessage}
        </span>
        <span role="alert" className="col-start-1 row-start-1">
          {failed ? failureMessage : null}
        </span>
      </p>
    </>
  );
}
