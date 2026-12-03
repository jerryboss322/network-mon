import type { ReactNode } from "react";
import { Navigate, Route, Routes } from "react-router-dom";
import { useAuth } from "@/lib/auth";
import { AppShell } from "@/components/layout/AppShell";
import Login from "@/pages/Login";
import Dashboard from "@/pages/Dashboard";
import Topology from "@/pages/Topology";
import Telemetry from "@/pages/Telemetry";
import Alerting from "@/pages/Alerting";
import AlertSilences from "@/pages/AlertSilences";
import Automation from "@/pages/Automation";
import Changes from "@/pages/Changes";
import Governance from "@/pages/Governance";
import Platform from "@/pages/Platform";
import Capacity from "@/pages/Capacity";
import Reports from "@/pages/Reports";
import ReportBuilder from "@/pages/ReportBuilder";
import Inventory from "@/pages/Inventory";
import Ipam from "@/pages/Ipam";
import Administration from "@/pages/Administration";
import Settings from "@/pages/Settings";

function Protected({ children }: { children: ReactNode }) {
  const { isAuthenticated } = useAuth();
  return isAuthenticated ? <>{children}</> : <Navigate to="/login" replace />;
}

/** Route table for the NetPulse console. */
export default function App() {
  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route
        element={
          <Protected>
            <AppShell />
          </Protected>
        }
      >
        <Route path="/dashboard" element={<Dashboard />} />
        <Route path="/topology" element={<Topology />} />
        <Route path="/telemetry" element={<Telemetry />} />
        <Route path="/alerting" element={<Alerting />} />
        <Route path="/alerting/silences" element={<AlertSilences />} />
        <Route path="/automation" element={<Automation />} />
        <Route path="/changes" element={<Changes />} />
        <Route path="/governance" element={<Governance />} />
        <Route path="/platform" element={<Platform />} />
        <Route path="/capacity" element={<Capacity />} />
        <Route path="/reports" element={<Reports />} />
        <Route path="/reports/builder" element={<ReportBuilder />} />
        <Route path="/inventory" element={<Inventory />} />
        <Route path="/ipam" element={<Ipam />} />
        <Route path="/administration" element={<Administration />} />
        <Route path="/settings" element={<Settings />} />
      </Route>
      <Route path="*" element={<Navigate to="/dashboard" replace />} />
    </Routes>
  );
}