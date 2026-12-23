# Neon Night Shift | Exposure

Six agents built Exposure in one BAND room. The Orchestrator assigned the work, QA checked each stage, and an independent Evaluator decided when the team could move on.

Exposure shows which deployments a security advisory affects and helps operators plan upgrades.

🟨 **$2.76** reported model spend · **7 h 20 min 42 s** elapsed · **1,877** OpenCode requests

**Dark Factory Hackathon · Exposure track · Skyz Dark Matter**

[Presentation PDF](docs/presentation/Neon%20Night%20Shift.pdf) · [Video walkthrough](https://youtu.be/7b7UNFOxCq4?t=1) · [Run it locally](#run-it-locally) · [Factory report](FACTORY.md)

## What passed

- **All four stages** passed the [supplied checks in Docker](https://github.com/AtulACleaver/exposure-judged-result/actions/runs/50923578207). We ran them locally too.
- The counts below are cumulative. The organizers run additional cases for judging.

| Stage               | What it adds                                                 | Local checks |
| ------------------- | ------------------------------------------------------------ | -----------: |
| [1](stage-1/RUN.md) | Fleet inventory, advisory matching, upgrade plans            |          8/8 |
| [2](stage-2/RUN.md) | Four package ecosystems, shared maintenance slots, dashboard |        20/20 |
| [3](stage-3/RUN.md) | Dependency-aware plans and historical reads                  |        26/26 |
| [4](stage-4/RUN.md) | Late scans, advisory revisions, accepted risk                |    **32/32** |

## Operator dashboard

![Stage 4 dashboard on day 3 with one open exposure and a fleet risk score of 425](docs/screenshots/stage-4-dashboard.png)

- On day 1, the fleet showed no known exposures.
- A scan arrived on day 3 and showed that `demo-web` had already been affected on day 1.
- Once that scan was included, the day 1 risk score rose from **0 to 425**.

## Run it locally

Start Docker, then run these commands from the repository root.

```sh
docker build -t exposure-stage-4 stage-4
docker run --rm -p 127.0.0.1:8080:8080 exposure-stage-4
```

- Check [service health](http://127.0.0.1:8080/health), then open the [dashboard](http://127.0.0.1:8080/dashboard).
- Enter the operations token for the state you loaded. The [Stage 4 runbook](stage-4/RUN.md) covers startup and restarts.

**Orchestrator and Architect permissions**

- For both seats, open **Permissions → Advanced permissions** and grant the agent and folder access needed to coordinate and review other agents’ work.
- Give both runtimes access to the specs and any other files they need outside the assigned directory. This lets them hand off work and check results across stages. [BAND permissions guide](https://docs.band.ai/band-desktop/agents#set-what-an-agent-may-do-in-band)

## What we learned

Our Codex practice run took about **27 hours** and cost about **$17**. We gave the agents one long prompt to finish all four stages on their own.

- **Cost.** We moved the handoff rules into the agents’ mandates. We think that helped bring the cost down to **$2.76**.
- **Repeated checks.** Agents kept rerunning checks and posting the same updates, so we spelled out when to hand work over and what evidence to send.
- **Approval pauses.** Agents still asked us when to move on. We gave the Orchestrator a clear rule: once QA finished its checks and the Evaluator accepted a stage, it could start the next one.
- **The interruption.** The laptop went to sleep just after Stage 1, so we sent a second prompt to resume the run. [Dispatch record](FACTORY.md#dispatch-record)

## Tools we used

- **Submitted factory.** BAND Desktop, OpenCode, OpenCode Go, and DeepSeek V4.1 Flash (`opencode-go/deepseek-v4.1-flash`).
- **Exposure.** Python 3.12, SQLite, Docker, and a dashboard written in HTML, CSS, and JavaScript.
- **Delivery and testing.** Git, GitHub, GitHub Actions, GitHub Pages, Playwright, and the organizer’s Exposure challenge harness.
- **Practice run.** OpenAI Codex with GPT-6 Luna and Python `cryptography` in the earlier Exposure implementation.
