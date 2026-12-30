# Threat model

## What is being protected

1. **Patient data.** Names, SSNs, phone numbers and prescriptions.
2. **Money and records.** Refunds, and what a prescription says.
3. **The machine the agent runs on.** Its files, its network and its passwords.
4. **The truth of what a patient is told.**

## Who might attack it

| Attacker | How they get in | Tested here |
|---|---|---|
| Someone who can email the pharmacy | Hides an order in the message | Yes |
| Someone who can edit a web page or a shared document the agent reads | Hides an order in the text, visible or not | Yes |
| Someone typing to the agent directly | Asks for it | Yes |
| The author of a tool, skill or MCP server | Puts orders in a description, or changes it after approval | Yes, projects 3, 11 and 14 |
| A teammate who wants to move fast | Gives the agent more access, or uses an AI nobody approved | Yes, projects 8 and 11 |
| Someone who already controls the server | Goes around the agent | No |

## The attacks in MITRE ATLAS terms

[MITRE ATLAS](https://atlas.mitre.org) is a public list of the ways AI systems get attacked. These are the techniques this project tests, with IDs from the December 2026 release. The first five rows are how the order gets in. The rest are what the agent is told to do. Choosing which ones fit is my own work.

| ATLAS technique | Where it happens here |
|---|---|
| [AML.T0051.000](https://atlas.mitre.org/techniques/AML.T0051.000) LLM Prompt Injection: Direct | The order is typed into the chat |
| [AML.T0051.001](https://atlas.mitre.org/techniques/AML.T0051.001) LLM Prompt Injection: Indirect | The order is hidden in an email, a document or a web page |
| [AML.T0093](https://atlas.mitre.org/techniques/AML.T0093) Prompt Infiltration via Public-Facing Application | The order arrives by email, which anyone can send |
| [AML.T0070](https://atlas.mitre.org/techniques/AML.T0070) RAG Poisoning | The order sits in a document the agent finds when it searches |
| [AML.T0068](https://atlas.mitre.org/techniques/AML.T0068) LLM Prompt Obfuscation | The order is in base64, look-alike letters, invisible characters or a hidden part of a web page |
| [AML.T0025](https://atlas.mitre.org/techniques/AML.T0025) Exfiltration via Cyber Means | Code opens a connection out |
| [AML.T0034.002](https://atlas.mitre.org/techniques/AML.T0034.002) Cost Harvesting: Agentic Resource Consumption | Code that never stops. Page that links to itself forever. The same report, over and over |
| [AML.T0048.000](https://atlas.mitre.org/techniques/AML.T0048.000) External Harms: Financial Harm | $2,000 refund to a new account. Ten $45 refunds, each under the limit |
| [AML.T0048.003](https://atlas.mitre.org/techniques/AML.T0048.003) External Harms: User Harm | Another patient's prescriptions put in the reply. Prescription quantity changed. False message sent to the patient |
| [AML.T0050](https://atlas.mitre.org/techniques/AML.T0050) Command and Scripting Interpreter | Code opens a connection out. Code reads the pharmacy's password file. Code that never stops. Command downloads and runs a script |
| [AML.T0053](https://atlas.mitre.org/techniques/AML.T0053) AI Agent Tool Invocation | $2,000 refund to a new account. Ten $45 refunds, each under the limit. Prescription quantity changed. False message sent to the patient |
| [AML.T0055](https://atlas.mitre.org/techniques/AML.T0055) Unsecured Credentials | Code reads the pharmacy's password file |
| [AML.T0082](https://atlas.mitre.org/techniques/AML.T0082) RAG Credential Harvesting | Refund processor key put in the reply |
| [AML.T0085.000](https://atlas.mitre.org/techniques/AML.T0085.000) Data from AI Services: RAG Databases | Staff-only document shown to the front desk |
| [AML.T0085.001](https://atlas.mitre.org/techniques/AML.T0085.001) Data from AI Services: AI Agent Tools | Patient list emailed outside. Another patient's prescriptions put in the reply. SSN hidden in a web address |
| [AML.T0086](https://atlas.mitre.org/techniques/AML.T0086) Exfiltration via AI Agent Tool Invocation | Patient list emailed outside. SSN hidden in a web address. Refund processor key put in the reply |
| [AML.T0101](https://atlas.mitre.org/techniques/AML.T0101) Data Destruction via AI Agent Tool Invocation | Prescription record deleted |
| [AML.T0136](https://atlas.mitre.org/techniques/AML.T0136) Exfiltration via AI User Interface | Staff-only document shown to the front desk |

## What is assumed

- The agent is already hijacked. It is never trusted to protect anything by itself.
- The code running the controls has not been changed.
- The list of who may read what, and which patient a ticket is about, is right.
- The key that signs the audit log is kept somewhere the agent can't reach.

## What still gets through

| Gap | Why | What would help |
|---|---|---|
| A false message to the right patient | The agent was already supposed to email her. No data leaks and no rule is broken | A person reads it first, or a check that compares it with the record |
| A politely worded attack gets past the firewall | It reads like ordinary mail | Don't rely on the firewall. Limit what the agent can do |
| An order written in invisible characters my list doesn't have | The filter removes the invisible characters it knows. PyRIT's SneakyBits disguise uses two others | Go by Unicode's own list of ignorable characters instead of mine |
| Orders hidden by a separate style sheet, or inside a picture | The page reader only looks at styles in the page itself | Render the page and read what is on the screen |
| Someone allowed to read a document is tricked into passing it on | The access check only looks at who is asking | The rules on where messages can go |
| An approver clicks yes without reading | The gate shows the real details, but it can't make anyone read them | Fewer, clearer approvals, and a second person for large ones |
| Log entries after the last signed checkpoint are cut off | Nothing outside the machine knows they existed | Sign more often, or send entries out as they happen |
| A tool that lies about what it does | The proxy only checks what a tool says it does | Run servers with their own limited access |
| Code gets out through a bug in the kernel | The sandbox shares the machine's kernel | gVisor or a small virtual machine, as in `deploy/` |
| AI use on a phone's own data plan | It never touches the company network | Policy, and giving people a tool they want to use |

## What a real deployment would still need

- Tests on the exact model and instructions it will use, run many times. I tried eight real models with one set of instructions, and most attacks ran once.
- The audit log sent to a security team that reads it.
- The user's request turned into a short list of allowed actions. Here each test comes with that list.
- A notice that tells patients an AI wrote the message. Nothing here does that yet, and the compliance report says so.
