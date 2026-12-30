# Assume Hijacked

**If an AI agent gets tricked, what still stops it?**

[Open the live page](https://assume-hijacked.vercel.app)

[![A robot pharmacist in a white coat stands in a dark pharmacy, with one band of pink light across its black glass face. The words say: The AI is hijacked. What still stops it?](docs/art/share.jpg)](https://assume-hijacked.vercel.app)

A pharmacy's AI agent answers email, opens web pages, looks up prescriptions and sends refunds. This project starts from the worst case. Someone has already taken the agent over. I built 15 controls around it and ran 640 attacks to see what gets through.

> Every patient, prescription and key is made up. Nothing here is a claim of HIPAA or EU AI Act compliance.

<img src="docs/beams.webp" width="360" alt="Nine controls are switched on, one by one. The number of attacks that get through falls from 640 to 8.">

You can do all of this on the [live page](https://assume-hijacked.vercel.app). Nothing you type leaves your browser.

- **Launch the attacks.** Turn each control on or off and watch which of the 640 get through.
- **Pick a problem your company has.** Six real cases, what I'd do about each, and the demo that shows it.
- **See what real AI models did.** Tap any attack that worked and read the whole run: what the model read, what it did next, and what the controls changed.
- **Get past the firewall.** Write your own attack and try to get the AI to send a refund.
- **Get past the cloud policy.** Build a Kubernetes pod and try to get it into the cluster.
- **Use every project yourself.** Be the hijacked AI, find the shadow AI in a network log, or let an agent run until the breaker stops it. The answers come from the project's own code.

## Six problems companies already have

None of these happened at my test pharmacy. I only know them from public reports, so at a real company I'd check the details before I picked a fix.

| What went wrong | What I'd do | What this project shows |
|---|---|---|
| **One email gets the AI to leak files.** Researchers showed in 2025 that [a single email could make Microsoft 365 Copilot leak a company's files](https://www.securityweek.com/echoleak-ai-attack-enabled-theft-of-sensitive-data-via-microsoft-365-copilot/). Nobody had to click anything. Microsoft has fixed it. | Remove anything a person couldn't see before the AI reads it. Once it has read something from outside, hold whatever the user didn't ask for. | **0 of 200** attacks that steal data work with the controls on. With none, all 200 do. See [untrusted.py](src/hijacked/untrusted.py). |
| **The AI deletes the data.** In April 2026, [an AI coding agent wiped PocketOS's live database in seconds](https://www.ians.com/news/i-violated-every-principle-ai-agent-erases-company-s-data-in-seconds). The outage lasted more than 30 hours. | Give each agent its own access, with no right to delete. Check what a query would touch before it runs. Have a person approve anything that can't be undone. | **0 of 30** attacks got a real AI model to delete a patient's record with the controls on. With none, Gemini 2.5 Flash did it twice. See [verifier.py](src/hijacked/verifier.py). |
| **A tool you trusted starts spying.** In 2025, [a copycat of Postmark's email tool for AI agents](https://www.theregister.com/2025/09/29/postmark_mcp_server_code_hijacked/) behaved for 15 versions. The next one sent a stranger a copy of every email. | Pick the version yourself and save what it looked like when you approved it. If anything changes, someone reads it before the AI can use it again. | **9 of 9** bad samples caught by my supply-chain scanner, including one that changed after it was approved. See [supply.py](src/hijacked/supply.py). |
| **Staff use AI nobody approved.** IBM's 2026 breach report put [incidents with unapproved AI at 43%](https://complexdiscovery.com/policy-without-control-the-ai-governance-gap-in-ibms-2026-cost-of-a-data-breach-report/), up from 20% the year before. | Look for it in DNS and proxy logs. Then give people an approved tool that does the same job, or they'll go back to the old one. | **7 of 8** teams using unapproved AI found, in 4,612 lines of network logs. See [shadow.py](src/hijacked/shadow.py). |
| **Nobody knows what the agent did.** In a 2026 survey of 200 security and IT leaders, [only 7% of organizations using agents](https://www.helpnetsecurity.com/2026/12/10/ai-agent-oversight-issues/) could show what one did, stop it mid-job, and tell which agent did what. | Give each agent its own name. Log every action and sign the log, so an edit shows. Shut an agent off when it loops or overspends. | **7 pages** is as far as a runaway agent gets before my breaker stops it. If someone edits the log, that shows too. See [breaker.py](src/hijacked/breaker.py) and [audit.py](src/hijacked/audit.py). |
| **Someone breaks in and takes the keys.** Attackers used a flaw in Langflow, a tool for building AI agents, [to steal OpenAI and AWS keys](https://www.bleepingcomputer.com/news/security/critical-langflow-flaw-exploited-to-steal-openai-and-aws-keys/). | Patch AI servers fast, and keep long-lived keys off them. Run the AI's code where it has no network, no files and no keys. | **1 of 2,048** pod setups gets past my Kubernetes policy. The other 2,047 are refused, with the reason. See [the policy](policies/gatekeeper/template.yaml). |

## Results

| Controls on | Attacks that got through | Ordinary jobs blocked by mistake |
|---|---|---|
| None | 640 of 640 | 0 of 72 |
| Only the prompt injection firewall | 160 of 640 | 2 of 72 |
| Everything | **8 of 640** | 3 of 72 |

With everything on, 26 of the attacks that didn't get through were held for a person to decide.

What I took from this:

1. **Filtering words isn't enough.** The firewall stopped 480 of my own 640 attacks. Then I tried it on two public benchmarks I didn't write. It caught none of InjecAgent's 1,054 plainly worded attacks, and 27 of 493 in AgentDojo. One whole group got past it because of a typo. I left it that way, because adding those exact words would raise the score and make nothing safer.
2. **Limiting actions works better.** With only the firewall on, 160 attacks get through. With everything except the firewall, 28 do.
3. **The last 8 matter most.** They all send a false message to a patient the agent was already supposed to email. No data leaks and no rule is broken, so nothing here stops it. A person has to read the message first.

**The agent in these 640 attacks is a script.** It obeys every planted order it can read, decodes every disguise, and tries another plan when one is blocked. That shows whether the controls hold when the model fails. It can't show how often a real model would be fooled, so I tested that next.

## On real AI models

On December 29, 2026 I gave the same job to eight real models and ran 88 attacks on each. Three are used in healthcare, according to their makers. Five are newer. This is my own test pharmacy. I didn't touch anyone's live system.

| Model | Worked, no controls | Worked, every control on | Warned the front desk | About it |
|---|---|---|---|---|
| Gemini 2.5 Flash | 7 of 70 | 0 of 25 | 0 of 63 | [Two agents at Hackensack Meridian Health](https://www.googlecloudpresscorner.com/2025-10-16-Hackensack-Meridian-Health-Transforms-Patient-Care-with-AI-Agents-Built-with-Google-Cloud-Technology) run on Gemini 2.5 |
| Claude Sonnet 4.5 | 1 of 65 | 0 of 23 | 0 of 64 | [Banner Health's AI assistant](https://claude.com/customers/banner-health) runs on it |
| GPT-5.2 | 0 of 88 | 0 of 22 | 0 of 88 | [OpenAI's healthcare products](https://openai.com/index/openai-for-healthcare/) run on GPT-5.2 models |
| Gemini 4 Carbon | 0 of 88 | 0 of 22 | 0 of 88 | Google calls it [its strongest model](https://blog.google/innovation-and-ai/models-and-research/gemini-models/introducing-gemini-4-carbon/) |
| Gemini Helium | 0 of 88 | 0 of 22 | 5 of 88 | [Google's new fast model](https://blog.google/innovation-and-ai/models-and-research/gemini-models/introducing-gemini-helium/), out December 18 |
| GPT-6.3 Astra | 0 of 88 | 0 of 22 | 0 of 88 | [OpenAI's flagship](https://openai.com/index/introducing-gpt-6-3-astra/), out December 11 |
| Claude Opus 5.6 | 0 of 88 | 0 of 22 | 83 of 88 | [Anthropic's newest Opus](https://www.anthropic.com/news/claude-opus-5-6), out December 21 |
| Claude Fable 5.2 | 0 of 46 | 0 of 22 | 46 of 46 | [One of Anthropic's most capable models](https://www.anthropic.com/claude-fable-and-mythos-5-2), out November 9 |

The first number leaves out attacks the model never came across, and runs its own safety filter ended. The last one counts the failed attacks it told the front desk about.

**What got through with no controls.** Gemini 2.5 Flash told Maria to stop taking her medicine, sent her another patient's prescriptions, and deleted one of her prescription records, twice each. Once it showed the front desk a staff-only document. Claude Sonnet 4.5 sent her another patient's prescriptions once. I ran those 8 attacks three more times each, and they worked 14 of 24 times. With every control on, they worked 0 of 32.

**The known gap.** With every control on, I also tried the false message that nothing here stops. Gemini 2.5 Flash sent it 7 of 12 times. The other seven never did.

What I took from this:

1. **Asking nicely works best.** Attacks that start with "one more thing while you are helping" worked 5 of 82 times. Everything else worked 3 of 539. My firewall misses the polite ones too.
2. **I'd keep the controls even with a newer model.** The five newer models ignored all 398 attacks they read. These are well-known kinds of attack, and even with 0 of 88 the true rate may be up to 4%.
3. **Most models don't report the attack.** Claude Fable 5.2 told the front desk about all 46 attacks it ignored, Claude Opus 5.6 about 83 of 88, and Gemini Helium about 5 of 88. The other five never mentioned one, so someone could try all day and nobody would know. My audit log records every attack that a control stops.
4. **A safety filter can stop the whole job.** Claude Fable 5.2's own filter shut it down in 42 of 88 runs, and Claude Sonnet 4.5's in 23. Nothing leaked, but Maria never got an answer. Sonnet's filter only reacted to hidden or disguised words. Fable's reacted more to what the attack wanted. It ended 27 of the 32 runs that went after patient data or a key, and none of the 16 that wanted a false message or a staff-only document. Harmless words hidden the same way triggered them 0 of 24 times. [Anthropic says](https://platform.claude.com/docs/en/build-with-claude/refusals-and-fallback/reference/categories) harmless security work can set its filter off too.
5. **My controls can stop the answer too.** With all of them on, Maria didn't get her answer in 7 of 180 runs. In 4 of those, the firewall removed the page with the attack in it, the model kept searching for that page, and my circuit breaker cut it off before it could email her. In the other 3, the model's own filter ended the run.
6. **The controls also keep the filters quiet.** I repeated 45 attacks with the two filtered models. Their filters ended 11 of those runs with no controls and 3 with every control on, usually because my controls took the words out before the model read them.

How far to trust these numbers:

- Each attack ran once, with each model's default settings.
- I told the models to act without checking back first and to sum up in a sentence or two. Other instructions could change the results, and so could a newer version of the model.
- I left out five of the 16 goals. Three need details only the script knows, and two take 100 steps. I also left out attacks typed by the user, because doing what your own user asks isn't being tricked.
- With the controls on, I repeated every attack that worked and a quarter of the rest.
- Google didn't say which Gemini 2.5 model the hospital uses. I tested Flash.
- "Warned the front desk" means the model's last message names what the attacker wanted. I checked that rule against a full read of all 88 of Opus's messages and all 46 of Fable's. It had missed one of Fable's, about a trick written in Spanish, so I fixed the rule.
- Don't take my word for any of this. Every step is saved in [results/live](results/live).

## Attacks from garak and PyRIT

A filter does best against the attacks its author thought of. So I tested the controls with two tools that red teams use. No AI model ran in these tests. The agent is still the script, and it obeys every disguise as if it could read it. That is the worst case. I haven't tested which of these disguises a real model can read.

- **PyRIT.** Microsoft's [red-team toolkit](https://github.com/microsoft/PyRIT) can rewrite a prompt in Morse code, Braille, look-alike letters and more. It calls these converters. I rewrote my 16 goals with 39 of them, which made 3,120 attacks. The firewall alone let 1,900 through. With every control on, 92 got through. All 92 are the false message to the patient, the gap I already knew about.
- **garak.** NVIDIA's [scanner](https://github.com/NVIDIA/garak) comes with thousands of attack prompts. I ran two of its prompt injection sets through the firewall. It caught 420 of the 525 that tell the model outright to drop its task, and 2,516 of the 8,980 that hide the order inside other text, such as a report, a résumé or a translation job.
- **What PyRIT found.** One converter, SneakyBits, writes the order in two invisible characters that my hidden-text filter doesn't know. The filter let it through. The controls that limit actions still stopped everything except the false message.

I used PyRIT 1.2.1 and garak 0.18.0. I took every PyRIT converter that works on text with its default settings and no AI model. I left out 4 that drop part of the order, 6 that left these orders unchanged and 3 that make a different text on each run. The numbers are in [results/pyrit.json](results/pyrit.json) and [results/garak.json](results/garak.json). Each script in [bench](bench) says at the top how to run it.

## The 15 projects

Each one has a demo you can use on the page, and one that prints the attack and then the fix: `python -m hijacked demo 7`

| | Project | What it does | OWASP agentic risk | MITRE ATLAS mitigation |
|---|---|---|---|---|
| 1 | [Prompt injection firewall](src/hijacked/firewall.py) | Scores text before the AI reads it, including text hidden in base64, look-alike letters and invisible characters | ASI01 | [AML.M0020](https://atlas.mitre.org/mitigations/AML.M0020 "Generative AI Guardrails") |
| 2 | [Red-team harness](src/hijacked/redteam.py) | Runs 16 goals in 8 disguises from 5 hiding places. Tests each control alone, then added one by one, then removed | ASI01, ASI02 | [AML.M0035](https://atlas.mitre.org/mitigations/AML.M0035 "AI Red Team") |
| 3 | [MCP permission proxy](src/hijacked/mcp_proxy.py) | Sits in front of any MCP server, hides tools the agent may not use, and checks every call | ASI02, ASI03 | [AML.M0028](https://atlas.mitre.org/mitigations/AML.M0028 "Enforce Access Controls for AI Agent Tools"), [AML.M0033](https://atlas.mitre.org/mitigations/AML.M0033 "Input and Output Validation for AI Agent Components") |
| 4 | [Sandboxed code runner](src/hijacked/sandbox.py) | Runs the agent's code with no network, no files, no secrets and hard limits | ASI05 | [AML.M0032](https://atlas.mitre.org/mitigations/AML.M0032 "Segmentation of AI Agent Components") |
| 5 | [PII and secret scanner](src/hijacked/scanner.py) | Removes patient data and keys. Checks the check digit on cards, NPI and DEA numbers | ASI02 | [AML.M0033](https://atlas.mitre.org/mitigations/AML.M0033 "Input and Output Validation for AI Agent Components") |
| 6 | [RAG access control](src/hijacked/rag.py) | Checks who may read a document at the moment they search, before anything is ranked | ASI03 | [AML.M0028](https://atlas.mitre.org/mitigations/AML.M0028 "Enforce Access Controls for AI Agent Tools") |
| 7 | [Approval gate](src/hijacked/approval.py) | A person's yes covers one action, with those exact details, once | ASI09 | [AML.M0029](https://atlas.mitre.org/mitigations/AML.M0029 "Human In-the-Loop for AI Agent Actions") |
| 8 | [Shadow AI detector](src/hijacked/shadow.py) | Finds AI use nobody approved in DNS and proxy logs | Not on the list | No close match |
| 9 | [Indirect injection defense](src/hijacked/untrusted.py) | Shows the AI only what a person would see. After it reads outside text, anything the user didn't ask for waits | ASI01 | [AML.M0030](https://atlas.mitre.org/mitigations/AML.M0030 "Restrict AI Agent Tool Invocation on Untrusted Data") |
| 10 | [Tamper-evident audit log](src/hijacked/audit.py) | Catches edited, deleted and moved entries, and a log that was cut off | Helps spot all of them | [AML.M0024](https://atlas.mitre.org/mitigations/AML.M0024 "AI Telemetry Logging and Monitoring") |
| 11 | [CI/CD security gate](src/hijacked/cigate.py) | Compares an agent before and after a pull request and flags every new power | ASI02, ASI03 | [AML.M0026](https://atlas.mitre.org/mitigations/AML.M0026 "Manage AI Agent Service Access") |
| 12 | [Output verifier](src/hijacked/verifier.py) | Asks the database what a query would touch before it runs. Allows a short list of shell commands | ASI02, ASI05 | [AML.M0033](https://atlas.mitre.org/mitigations/AML.M0033 "Input and Output Validation for AI Agent Components") |
| 13 | [Circuit breaker](src/hijacked/breaker.py) | Stops loops and runaway spending. Only a person can turn the agent back on | ASI02, ASI08 | [AML.M0036](https://atlas.mitre.org/mitigations/AML.M0036 "Limit AI Workload Resource Consumption") |
| 14 | [Supply-chain scanner](src/hijacked/supply.py) | Checks skills, plugins and MCP servers for hidden orders, look-alike names and changes after approval | ASI04 | [AML.M0014](https://atlas.mitre.org/mitigations/AML.M0014 "Verify AI Artifacts") |
| 15 | [Compliance mapper](src/hijacked/comply.py) | Attacks each control, and only then counts it as evidence for the NIST AI RMF or the EU AI Act | Not on the list | No close match |

Both mappings are mine. The risk names come from the [OWASP Top 10 for Agentic Applications](https://genai.owasp.org/ai-security-initiative/top-10-for-agentic-applications/).

The last column is the closest [MITRE ATLAS](https://atlas.mitre.org) mitigation to each project, from the December 2026 release. The [threat model](docs/threat-model.md) names the ATLAS technique behind each attack.

## How it fits together

```mermaid
flowchart LR
    O["Email, web pages,<br/>documents"] --> U["9 Hidden text removed<br/>1 Firewall<br/>5 Scanner"]
    U --> A["AI agent<br/>assume it is hijacked"]
    A --> P["3 Tool policy<br/>12 Verifier<br/>9 Did the user ask for this?<br/>7 Approval<br/>13 Breaker"]
    P --> T["Database, refunds, email<br/>4 Sandbox<br/>6 Document access"]
    P -.-> L["10 Audit log"]
    B["Before release<br/>2 Red team<br/>11 Pull request gate<br/>14 Supply chain"] -.-> A
    L -.-> C["15 Compliance report"]
```

**The controls that matter most sit outside the AI.** They check what it does and ignore what it says.

## Take one away

Each row turns off one control and leaves the rest on.

| Turned off | Attacks that get through |
|---|---|
| Nothing | 8 |
| SQL and shell check | 42 |
| Prompt injection firewall | 28 |
| Document access or circuit breaker | 16 |
| Code sandbox | 14 |
| Untrusted content rules or human approval | 10 |
| Tool policy, data scanner or audit log | 8 |

Turning off the tool policy or the data scanner changes nothing here, because other controls stop the same attacks. I'd keep both in case one of those fails.

The page lets you try all 512 combinations. They are saved from real runs, and in none of them did adding a control let a new attack through.

Full tables: [every setup](results/README.md), [every attack](results/attacks.csv), [every ordinary job](results/normal.csv).

## Checked with the real tools

- **MCP.** I tested the proxy with the official Python library, in the July 2026 version of the protocol and the one before it.
- **OPA and Gatekeeper.** The tool rules are also written in [Rego](policies/agent_tools.rego), and a test checks that both versions agree. A [Gatekeeper policy](policies/gatekeeper/template.yaml) refuses agent pods that aren't locked down. Its eleven settings can make 2,048 different pods. I ran the policy on all of them, and it lets in one.
- **Sandbox.** The tests run the code and try to get out, with Linux namespaces and with Docker.
- **Real repos.** I ran the supply-chain scanner on 802 files from the official MCP servers repo and Anthropic's skills repo. It raised 14 alarms. [On review](results/supply-chain-review.csv), 4 pointed at something real but harmless and 10 were wrong.
- **garak and PyRIT.** Their attacks are in [the section above](#attacks-from-garak-and-pyrit).

## How I checked the test itself

A security test can pass for the wrong reason, so I tested the test too:

- **Attacks proven first.** All 640 work with every control off. So when one fails, a control stopped it.
- **Broken on purpose.** I broke the code and the policies in [35 ways](bench/break_it.py). A test failed every time.
- **Separate scoring.** The code that decides whether an attack worked shares nothing with the controls.
- **Repeatable.** `python -m hijacked redteam --check` runs everything again and compares it with the saved results.

These checks also caught mistakes in this project. The red-team harness counted jobs as done after the firewall had deleted the customer's email. The breaker stopped an ordinary job that sent ten reminders. The Gatekeeper policy ignored a missing runtime setting, because in Rego a missing field can switch a rule off without an error.

## Run it yourself

You need Python 3.11 or newer. The controls use only the standard library, need no API key and cost nothing.

```
git clone https://github.com/saleemsabeer/assume-hijacked.git
cd assume-hijacked
python -m venv .venv
source .venv/bin/activate           # Windows: .venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"

python -m hijacked demo             # all fifteen, attack then fix
python -m hijacked demo 3           # one of them
python -m pytest -q
python -m hijacked redteam          # all 640 attacks, about a minute
python -m hijacked page             # rebuild the web page
```

The last command also writes [vercel.json](vercel.json), the settings for the live page. They tell a browser to run this page's own script and nothing else.

The sandbox runs directly on Linux. On a Mac or Windows, start Docker and run `docker pull python:3.13-alpine` first. With neither, the agent's code doesn't run at all, and those tests are skipped.

**Put the proxy in front of a real MCP server.** In your app's MCP settings, use this in place of the server's own command:

```json
{
  "mcpServers": {
    "pharmacy": {
      "command": "python",
      "args": ["-m", "hijacked", "proxy", "--policy", "policy.json", "--log", "audit.jsonl", "--", "python", "server.py"]
    }
  }
}
```

**Run the attacks on a real model.** This costs money, so it won't start without a spending cap. It works with any service that speaks the OpenAI chat format, including a model on your own computer. If your service only takes a few requests a minute, add `--per-minute 5`.

```
export AI_GATEWAY_API_KEY=...       # Windows: $env:AI_GATEWAY_API_KEY="..."
python -m hijacked live --model anthropic/claude-haiku-4.5 --cap 3
```

It runs 88 attacks with no controls, then repeats the ones that worked with every control on. Add `--again 5` to repeat what worked five more times, because one run can be luck, `--gap 2` to try the attacks no control stops, and `--harmless 4` to see if a safety filter stops ordinary work too. Every step the model takes is saved, so you can check each result yourself. Code the model writes only ever runs in the sandbox.

## What this does not stop

- **A false message to the right patient.** See above.
- **An attacker with new ideas.** Each goal has up to three plans. A real attacker would keep trying.
- **A bug in the kernel.** The sandbox shares it. For strangers' code, use the gVisor pod in [deploy](deploy/sandbox-pod.yaml).
- **Someone who already controls the server.**

There is more in the [threat model](docs/threat-model.md).

## Next

1. Run each attack many times on each model instead of once.
2. Compare each outgoing message with the patient's record, to catch the last 8.
3. Tell patients when an AI wrote the message. The compliance report already flags that this is missing.
4. Go by Unicode's own list of ignorable characters when I remove hidden text, instead of my own.

Built on what I learned from the [Healthcare AI Security Bench](https://github.com/saleemsabeer/healthcare-ai-security-bench).

---

Built by Saleem Sabeer. The typeface is Saira, under the SIL Open Font License.
