import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { ServerSecurity } from "../lib/api";
import { describeUser } from "../pages/Events";
import { CheckBadge } from "./Badges";
import { SecurityFindings } from "./SecurityFindings";

const base = { collected_at: "2026-12-20T12:00:00Z", received_at: "2026-12-20T12:00:01Z", check_version: 1 };
const data: ServerSecurity = {
  server_id: "s1",
  assessed_at: "2026-12-20T12:00:00Z",
  stale: true,
  stale_after_seconds: 2700,
  service_allowlist: null,
  results: [
    { ...base, check_id: "firewall", title: "Host firewall", status: "failed", reason: null,
      summary: "The ufw firewall is inactive.", evidence: { active: false }, stale: true },
    { ...base, check_id: "ssh_root_login", title: "SSH root login", status: "unknown",
      reason: "permission_denied", summary: "Could not read sshd config", evidence: {}, stale: true },
    { ...base, check_id: "listening_services", title: "Exposed listening services", status: "warning",
      reason: "no_policy", summary: "No service allowlist configured.", stale: true,
      evidence: { sockets: [{ proto: "tcp", port: 22, address: "0.0.0.0", scope: "public" }] } },
  ],
};

describe("security UI", () => {
  it("labels every check status in text", () => {
    render(<CheckBadge status="unknown" />);
    expect(screen.getByTestId("check-unknown")).toHaveTextContent("Unknown");
  });

  it("marks stale results", () => {
    render(<CheckBadge status="passed" stale />);
    expect(screen.getByTestId("check-passed")).toHaveTextContent("(stale)");
  });

  it("explains unknown reasons and shows the stale tag", () => {
    render(<SecurityFindings serverId="s1" data={data} isAdmin={false} onChange={() => {}} />);
    expect(screen.getByText("Stale")).toBeInTheDocument();
    expect(screen.getByText(/lacks the permission/)).toBeInTheDocument();
    expect(screen.getByText("The ufw firewall is inactive.")).toBeInTheDocument();
    expect(screen.queryByLabelText(/allowlist/i)).not.toBeInTheDocument(); // viewer: no editor
  });

  it("offers the allowlist editor to admins, pre-filled from exposed services", () => {
    render(<SecurityFindings serverId="s1" data={data} isAdmin onChange={() => {}} />);
    expect(screen.getByLabelText(/allowlist/i)).toBeInTheDocument();
    expect(screen.getByText("Use currently exposed")).toBeInTheDocument();
  });

  it("never shows a name for non-existent accounts", () => {
    expect(describeUser({ kind: "ssh_failed", username: null, user_valid: false, target_user: null }))
      .toBe("invalid user (name withheld)");
    expect(describeUser({ kind: "sudo_command", username: "alice", user_valid: null, target_user: "root" }))
      .toBe("alice → root");
  });
});
