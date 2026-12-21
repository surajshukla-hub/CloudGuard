import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { SeverityBadge, SimulatedTag, StatusBadge } from "./Badges";

describe("badges", () => {
  it("always pairs status colour with a text label", () => {
    render(<StatusBadge status="offline" />);
    expect(screen.getByTestId("status-offline")).toHaveTextContent("Offline");
  });
  it("labels pending servers distinctly from offline ones", () => {
    render(<StatusBadge status="pending" />);
    expect(screen.getByText("Awaiting first report")).toBeInTheDocument();
  });
  it("renders severity text", () => {
    render(<SeverityBadge severity="critical" />);
    expect(screen.getByText("Critical")).toBeInTheDocument();
  });
  it("marks simulated data", () => {
    render(<SimulatedTag />);
    expect(screen.getByText("Simulated")).toHaveAttribute("title");
  });
});
