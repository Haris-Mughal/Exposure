# How we built Exposure

- Six agents worked in [one BAND room](room.json).
- All six used OpenCode with DeepSeek V4.1 Flash through OpenCode Go. The model ID was `opencode-go/deepseek-v4.1-flash`.

## Set up the factory

- Give each seat its [mandate](mandates/).
- Give the Orchestrator the current spec and access to the shared repository.

**Orchestrator and Architect permissions**

- For both seats, open **Permissions → Advanced permissions** and grant the agent and folder access needed to coordinate and review other agents’ work.
- Give both runtimes access to the specs and any other files they need outside the assigned directory. This lets them hand off work and check results across stages. [BAND permissions guide](https://docs.band.ai/band-desktop/agents#set-what-an-agent-may-do-in-band)

| Seat | Responsibility |
| --- | --- |
| [Orchestrator](mandates/orchestrator.md) | Assigns work, handles blockers, and closes each stage |
| [Architect](mandates/architect.md) | Turns the spec into work packages with interfaces and acceptance criteria |
| [Backend](mandates/backend.md) | Builds the service, planner, and persistence |
| [Frontend](mandates/frontend.md) | Builds the dashboard and connects it to the service |
| [QualityA](mandates/QualityA.md) | Runs checks and retests fixes |
| [Evaluator](mandates/evaluator.md) | Independently checks the delivered files and decides whether to accept the stage |

- QA checks the work, and the Evaluator must accept it before the Orchestrator moves on.
- The agents copy the completed folder to start the next stage, keeping each version runnable.
- On startup, each service replays its SQLite event log.

## What review caught

- An early Stage 4 build broke the **one-second** request limit on the largest test quarter. Backend fixed the service and planner.
- QualityA reran the test and reported a slowest request of **0.26 seconds**. The Evaluator ran it independently, recorded **0.22 seconds**, and accepted the fix.
- The delivered `service.py` and `planner.py` match the reported SHA-256 prefixes, `b3246ded9198c42e` and `1024338beaa86eea`. We still need the original checkout to confirm the accepted Git revision.

## Verification

- The [Docker-isolated run](https://github.com/AtulACleaver/exposure-judged-result/actions/runs/50923578207) reported that all four stages passed the shipped checks.
- The separate [local results](README.md#what-passed) cover the cumulative suites for each folder.
- Search [`room.json`](room.json) for these IDs to find where the Orchestrator closed each stage.

| Stage | Closeout event |
| --- | --- |
| 1 | `10c739a9-596f-4343-a0cd-f3e714e383b8` |
| 2 | `7683adc7-1f1b-401b-b41f-ba711685dcda` |
| 3 | `3fa0d00c-5e06-45c8-8bf4-50ed6d013106` |
| 4 | `1a00261f-1da7-4003-b6ee-302f4b94205f` |

## Dispatch record

- The laptop went to sleep just after Stage 1, so we sent a second human prompt to resume the run.

## Time and usage

🟨 **$2.76** reported model spend · **7 h 20 min 42 s** elapsed · **1,877** OpenCode requests

- Our practice run relied on one long prompt and cost about **$17**. For this run, we put the handoff and approval rules in the mandates. Those rules guided the agents through all four stages and helped cut repeat work. We think that helped lower the cost.
- We measured elapsed time from the first agent text to the last. The team reported the spend and request count.
- The organizer’s exporter reads Claude Code and Codex logs only, so it found zero sessions for this OpenCode run in [`usage.json`](usage.json). We had no per-model token totals. [Usage reporting rules](https://github.com/band-ai/starfield-buildathon-2026/blob/main/docs/participant-guide.md#the-repository-you-submit)
- After the run, we added a provider line to each submitted mandate to show where the model ran.
