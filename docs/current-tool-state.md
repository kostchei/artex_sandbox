# ARTEX Wire tool state — 23 November 2026

Wire is a static browser application. Start it with `start.bat` on Windows or `start.sh` on macOS and Linux. The browser and the Node verification suite use the same Schema v4 causal model. [README](../README.md)

## Infrastructure and discovery

- **New Infra** creates a seeded, vendor-coherent enterprise stack (`VENDOR_PROFILES`: single WAF, IdP, SIEM, data platform, and source repo per estate, with 1–2 edge gateway appliances rather than sprawling multi-vendor perimeters). Focused archetypes yield compact ~13–23 asset estates; **Full enterprise** composes employee systems, public applications, cloud workloads and software delivery inside four architectural trust-zone containers with an inline **Edge WAF** gate.
- **Authored walkthrough** instantiates and validates the route required by its template, including any required scoped credential and dataset access. **Exploratory** uses the generated conditions and may end without a sensitive read.
- Switching the attacker or defenses keeps the estate. **Replay** repeats the run, **Results** advances the current trace, normalized **30s / 60s** transport playback supports **Pause/Play (Space)** and milestone scrubbing, and resizing only changes layout.
- Passive **Defender overlay** previews are off by default so threat playback stays visually uncluttered until enabled in **Controls & Manifest**.

## Playback, scorecard, and SOC profiles

`simulateWireRun`, `evaluateComparisonRun` and `evaluateComparisonMatrix` use `simulateScenario` for decisions and `projectRun` for display. The graph, **Range Operations** side rail (`Attack Feed` with optional failed-probe toggle, `SOC Tickets`, and auto-focused `Inspector`), **4-Defense Comparison Scorecard**, and single-line HUD verdict derive from the same causal trace. [Timing and data volumes](wire-timing-and-volume.md)

- **Virtual patching** follows route coverage and matching rules. **Canaries** supply evidence after an eligible interaction. SOC requires observable evidence, response authority and confirmation for the affected scope.
- **SOC policy profiles (`POLICY_PROFILES`)**: Under the default **Calibrated SOC** setting (`assumption-soc-human-led-profile` / `assumption-soc-agentic-profile` in `assets/calibration.json`), `human_led` models serial triage (`maxConcurrentInvestigations: 1`, `triageDelaySec: 900`) while `agentic` models parallel SOAR triage (`maxConcurrentInvestigations: 4`, `triageDelaySec: 25`), queuing excess concurrent alerts on multi-branch ARTEX runs when capacity saturates. Switching **SOC profile** to **Matched baseline (F31)** omits `policyProfile` so both policies run with identical rules and produce identical outcomes.
- Intervention contracts govern whether confirmation affects a dependent action. Reads completed before confirmation remain in the trace.

## Manifests and verification

Wire playback exports include the estate, attacker profile, defense settings (including `policyProfile` when active), run configuration, causal trace and projected events. Replay verifies the recorded trace. Wire playback manifests exported by engine 4.0.0 use the archived timed runner. [Timing assumptions and replay](timing-assumptions.md)

- `npm test` runs all headless and browser suites (`scripts/test-*.cjs`), including `test-estate-coherence.cjs` (450 coherent estates validated across archetypes + calibrated `human_led`/`agentic` profile checks), `test-wire-model.cjs` (F01–F35 + W4 causal profile fixtures), `test-browser-remediation.cjs` (scorecard drawer, policy profile toggle, dark rail tabs, 1440px viewport bounds), and `test-discovery-comparisons.cjs`.
