# Progressive attack-run map

## Current asset visibility rules

An object is shown in the estate map when at least one of these conditions applies:

1. It is an external entry point, shown from the start.
2. It is an endpoint of a connection selected for the estate overview, also shown from the start.
3. It becomes observed during the attack run, appearing as playback reaches that activity. A failed attempt can reveal it too.

Successful compromise is not required for an object to appear. Overview assets provide estate context and do not imply attacker discovery or access. The Full enterprise overview contains selected connections; it is not a complete rendering of every generated asset and relationship. A missing visible arrow does not establish that two objects are disconnected or segmented.

The renderer combines external entry points and overview endpoints with the trace-derived observations described below. Overview routes remain visible from the start; other routes appear when qualifying activity observes them. Asset visibility and relationship visibility are evaluated separately, so two visible assets can have a modeled connection that is not drawn.

## Progressive discovery behavior

The user reopened the map's visibility behavior on 20 November 2026: omit infrastructure not probed or used, begin with visible entry surfaces and expand as the run progresses. This is a focused change to presentation in phases 4–6, preserving controls, styles, concurrency, engine inputs and causal outcomes. It supersedes the earlier UI freeze only for this requested filtering/reveal behavior.

The renderer builds a read-only discovery plan from the completed simulation trace. The discovery plan's initial assets come exclusively from the estate's external entry surfaces, independent of attacker choice, defense choice or future actions; the renderer additionally includes estate overview endpoints. Both attacker profiles therefore start with the same assets in the same positions. Known public surfaces remain as context even if a particular attacker does not use them. Internal infrastructure outside the overview stays excluded until its first modeled probe starts, before the outcome is shown. This is a trace-derived demonstration of discovery, not a new reconnaissance engine or a measurement of real network traffic. The run is still simulated against the complete estate with its original exploration budget.

The final map retains successful access, prevented attempts, local persistence/encryption, and scheduled unsuccessful probes. An in-flight action canceled by containment still counts as probed. Policy exclusions, pure revisits, zero-duration eligibility checks, invalid routes or missing source capabilities, and jobs canceled before starting do not disclose new targets. A successful starting foothold is retained even if it takes zero modeled seconds. Control events alone do not reveal an otherwise unused asset. In addition to overview routes, relationships actually used by retained events are drawn, including unsuccessful branches; other connections between visible nodes remain absent.

New nodes append within their existing trust-layer lanes; already visible nodes retain their positions as discovery grows. The canvas height expands with discovered rows rather than reserving space for the whole estate. Replay resets discovery; Results reveals the completed trace; resize reconstructs the same view at the current modeled time. Each attacker/defense selection gets its own discovery plan on the unchanged shared estate.

Before an action is observed, a visible node exposes its asset identity and interface rather than its full unobserved finding or credential list. Completed events add their technique, finding, source and actually recovered credentials. Search and keyboard focus apply only to revealed assets. Untouched decoys and illustrative branches are not exposed as attacker discoveries.

The full estate remains available to the simulation and saved comparison state. The same visibility rules apply to the main map, embedded comparison and focused path views. Capture planning retains failed probes and real starting access rather than pruning to successful breach paths. Existing node states and final summaries continue to report observed protected reads, persistence, encryption, alerts and containment.

Checks: `node scripts/test-run-discovery.cjs`, `node scripts/test-capture-plan.cjs`, `node scripts/test-estate-coherence.cjs`, browser replay/discovery checks (`test-browser-remediation.cjs`), and `scripts/test-discovery-comparisons.cjs` cover start-time visibility, coherent 2026 stacks, growth, failed branches, containment, no future search leaks, resizing, completed filtering, embedded frame fitting, scorecard comparisons, and unchanged engine history. Existing model and Windows fleet checks remain applicable.
