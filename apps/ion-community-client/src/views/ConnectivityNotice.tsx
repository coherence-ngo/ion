import { useEffect, useState } from "preact/hooks";
import { Notice } from "../components/Notice";

/*
 * Passive connectivity display only. No load, retry, submission or any other
 * network behaviour is triggered or changed here. The browser connection claim
 * is shown only in its negative form: an online report is never treated as
 * evidence of reachability, and offline copy never changes what is held,
 * signed or delivered locally.
 */

export function useConnectivity(): boolean {
  const [online, setOnline] = useState(() => navigator.onLine);
  useEffect(() => {
    const goOffline = () => setOnline(false);
    const goOnline = () => setOnline(true);
    window.addEventListener("offline", goOffline);
    window.addEventListener("online", goOnline);
    return () => {
      window.removeEventListener("offline", goOffline);
      window.removeEventListener("online", goOnline);
    };
  }, []);
  return online;
}

export function ConnectivityNotice({ surface }: { surface: "feed" | "publish" }) {
  const online = useConnectivity();
  if (online) return null;
  return (
    <Notice title="No network connection" tone="warning">
      {surface === "feed"
        ? "This device reports no network connection. Remote sources stay unreachable until connectivity returns, and nothing is requested automatically."
        : "This device reports no network connection. Signed posts stay held on this device; armed offline synchronisation retries within its bounded budget when the network returns."}
    </Notice>
  );
}
