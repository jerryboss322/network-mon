import { useState, type FormEvent } from "react";
import { Navigate } from "react-router-dom";
import { Radio } from "lucide-react";
import { useAuth } from "@/lib/auth";
import { ApiError } from "@/lib/api";
import { Button } from "@/components/ui/Button";
import { Input } from "@/components/ui/Input";

/** Operator sign-in screen. */
export default function Login() {
  const { isAuthenticated, login } = useAuth();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);

  if (isAuthenticated) return <Navigate to="/dashboard" replace />;

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setPending(true);
    try {
      await login(email, password);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Sign-in failed.");
    } finally {
      setPending(false);
    }
  }

  return (
    <div className="flex min-h-[100dvh] items-center justify-center p-6">
      <div className="np-panel w-full max-w-sm p-6">
        <div className="mb-6 flex items-center gap-2">
          <Radio className="h-6 w-6 text-accent" />
          <span className="text-lg font-semibold tracking-tight">NetPulse</span>
        </div>
        <h2 className="mb-1 text-lg font-semibold">Sign in to the console</h2>
        <p className="mb-5 text-xs text-muted">
          Network observability for NOC engineers and SREs.
        </p>
        <form onSubmit={onSubmit} className="space-y-4" noValidate>
          <div className="space-y-1.5">
            <label htmlFor="email" className="np-label">
              Email
            </label>
            <Input
              id="email"
              type="email"
              autoComplete="username"
              inputMode="email"
              placeholder="operator@netpulse.io"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              invalid={Boolean(error)}
              required
            />
          </div>
          <div className="space-y-1.5">
            <label htmlFor="password" className="np-label">
              Password
            </label>
            <Input
              id="password"
              type="password"
              autoComplete="current-password"
              placeholder="••••••••"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              invalid={Boolean(error)}
              required
            />
          </div>
          {error && (
            <p role="alert" className="text-xs text-crit">
              {error}
            </p>
          )}
          <Button type="submit" variant="primary" loading={pending} className="w-full">
            Sign in
          </Button>
        </form>
      </div>
    </div>
  );
}