import type { LucideIcon } from "lucide-react";
import {
  Activity,
  AlertTriangle,
  BellOff,
  Boxes,
  Cable,
  FileBarChart2,
  LayoutDashboard,
  Network,
  Settings,
  ShieldCheck,
  Waypoints,
} from "lucide-react";

export interface NavItem {
  to: string;
  label: string;
  icon: LucideIcon;
  section: "Monitor" | "Manage";
}

/** Primary navigation model shared by the sidebar and mobile menu. */
export const NAV_ITEMS: NavItem[] = [
  { to: "/dashboard", label: "Dashboard", icon: LayoutDashboard, section: "Monitor" },
  { to: "/topology", label: "Topology", icon: Waypoints, section: "Monitor" },
  { to: "/telemetry", label: "Telemetry", icon: Activity, section: "Monitor" },
  { to: "/alerting", label: "Alerting", icon: AlertTriangle, section: "Monitor" },
  { to: "/alerting/silences", label: "Silences", icon: BellOff, section: "Monitor" },
  { to: "/automation", label: "Automation", icon: Boxes, section: "Manage" },
  { to: "/changes", label: "Changes", icon: Cable, section: "Manage" },
  { to: "/reports", label: "Reports", icon: FileBarChart2, section: "Manage" },
  { to: "/reports/builder", label: "Report builder", icon: FileBarChart2, section: "Manage" },
  { to: "/inventory", label: "Inventory", icon: Network, section: "Manage" },
  { to: "/ipam", label: "IPAM", icon: Cable, section: "Manage" },
  { to: "/governance", label: "Governance", icon: ShieldCheck, section: "Manage" },
  { to: "/platform", label: "Platform", icon: Boxes, section: "Manage" },
  { to: "/capacity", label: "Capacity", icon: Activity, section: "Monitor" },
  { to: "/administration", label: "Administration", icon: ShieldCheck, section: "Manage" },
  { to: "/settings", label: "Settings", icon: Settings, section: "Manage" },
];