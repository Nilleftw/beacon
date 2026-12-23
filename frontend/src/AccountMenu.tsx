import ShellIconButton from "./ShellIconButton";
import Icon from "./Icon";
import { useEffect, useRef, useState } from "react";

export default function AccountMenu({ username, onSignOut }: {
  username: string | null; onSignOut: () => Promise<void>;
}) {
  const [open, setOpen] = useState(false);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState(false);
  const wrapper = useRef<HTMLDivElement>(null);
  const trigger = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (!open) return;
    function dismiss(event: PointerEvent) {
      if (event.target instanceof Node && !wrapper.current?.contains(event.target)) setOpen(false);
    }
    function escape(event: KeyboardEvent) {
      if (event.key === "Escape") {
        setOpen(false);
        trigger.current?.focus();
      }
    }
    document.addEventListener("pointerdown", dismiss);
    document.addEventListener("keydown", escape);
    return () => {
      document.removeEventListener("pointerdown", dismiss);
      document.removeEventListener("keydown", escape);
    };
  }, [open]);

  async function signOut() {
    setPending(true);
    setError(false);
    try {
      await onSignOut();
    } catch {
      setError(true);
      setPending(false);
    }
  }

  return <div ref={wrapper} className="account-menu">
    <ShellIconButton ref={trigger} className="account-toggle" label="User menu"
      aria-expanded={open} aria-controls="account-panel"
      onClick={() => setOpen((value) => !value)}>
      <Icon name="account" size={20} />
    </ShellIconButton>
    <div id="account-panel" className="account-panel" hidden={!open}>
      <div className="account-identity">
        <span>Signed in as</span>
        <strong>{username ?? "Username unavailable"}</strong>
      </div>
      <button type="button" className="account-sign-out" disabled={pending}
        onClick={() => { void signOut(); }}>
        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor"
          strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" focusable="false">
          <path d="M16 17l5-5-5-5m5 5H9m2-9H5a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h6" />
        </svg>
        <span>{pending ? "Signing out…" : "Sign out"}</span>
      </button>
      {error && <p role="alert" className="account-error">Sign out failed. Try again.</p>}
    </div>
  </div>;
}
