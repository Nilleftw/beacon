import { useRef, useState } from "react";

export function usePendingAction() {
  const active = useRef(false);
  const [pending, setPending] = useState(false);

  async function run(action: () => Promise<void>) {
    if (active.current) return;
    active.current = true;
    setPending(true);
    try {
      await action();
    } finally {
      active.current = false;
      setPending(false);
    }
  }

  return { pending, run };
}
