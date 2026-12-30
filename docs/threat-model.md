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
