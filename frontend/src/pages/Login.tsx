import { useState, type FormEvent } from "react";
import { Navigate } from "react-router-dom";
import { Radio, Eye, EyeOff, Mail, Lock, AlertCircle } from "lucide-react";
import { useAuth } from "@/lib/auth";
import { ApiError } from "@/lib/api";
import { Button } from "@/components/ui/Button";
import { Input } from "@/components/ui/Input";

/** Operator sign-in screen with password visibility toggle, remember me, and password reset. */
export default function Login() {
  const { isAuthenticated, login } = useAuth();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [rememberMe, setRememberMe] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);

  if (isAuthenticated) return <Navigate to="/dashboard" replace />;

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setPending(true);
    try {
      await login(email, password);
      if (rememberMe) {
        localStorage.setItem("netpulse.remember_email", email);
      } else {
        localStorage.removeItem("netpulse.remember_email");
      }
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
        <form onSubmit={onSubmit} className="space-y-5" noValidate>
          <div className="space-y-1.5">
            <div className="flex items-center gap-2">
              <label htmlFor="email" className="np-label">
                Email
              </label>
              <Mail className="h-4 w-4 text-muted" />
            </div>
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
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <label htmlFor="password" className="np-label">
                  Password
                </label>
                <Lock className="h-4 w-4 text-muted" />
              </div>
              <button
                type="button"
                onClick={() => setShowPassword((s) => !s)}
                className="inline-flex items-center justify-center p-1 text-xs text-muted hover:text-text"
                aria-label="Toggle password visibility"
              >
                {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
              </button>
            </div>
            <Input
              id="password"
              type={showPassword ? "text" : "password"}
              autoComplete="current-password"
              placeholder="••••••••"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              invalid={Boolean(error)}
              required
            />
          </div>
          <div className="flex items-center gap-2 text-xs">
            <input
              id="remember"
              type="checkbox"
              className="rounded-control border border-line bg-bg text-accent focus:ring-accent focus:ring-1"
              checked={rememberMe}
              onChange={(e) => setRememberMe(e.target.checked)}
            />
            <label htmlFor="remember" className="text-muted cursor-pointer select-none">
              Remember me
            </label>
          </div>
          <div className="flex items-center justify-between text-xs">
            <a href="/forgot-password" className="text-accent hover:text-accent/80 underline-offset-4">
              Forgot password?
            </a>
          </div>
          {error && (
            <div className="flex items-center gap-2 p-2 rounded-control border border-crit/40 bg-crit/10">
              <AlertCircle className="h-4 w-4 text-crit" />
              <p className="text-xs text-crit">{error}</p>
            </div>
          )}
          <Button type="submit" variant="primary" loading={pending} className="w-full">
            {pending ? "Signing in…" : "Sign in"}
          </Button>
        </form>
      </div>
    </div>
  );
}
