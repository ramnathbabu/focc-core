# Prompts

Copy-paste prompts for your Chief of Staff (a coordinator agent that has read [COS-ONBOARDING.md](COS-ONBOARDING.md)) or for an assistant connected to your FOCC. Replace the `<placeholders>`. What an assistant can do depends on the scopes it was granted; a connector can read and file write requests but not write directly.

## Getting started

**Onboard me**
> Read docs/COS-ONBOARDING.md and onboard me. Ask one question at a time and wait for my answer before the next step.

**Where am I?**
> Check my FOCC instance: is it healthy, who are the users, which agents are active, and what is the first thing still missing from the first-day checklist?

## Seating and connecting agents

**Seat a new agent**
> Seat a new agent for <project>. Run the mini-brainstorm from the onboarding doc (scope, machine and folder, handle, groups, least-privilege scopes, model per kind of work, how it waits for messages, what needs my approval). Then file the plan as a Desk ask for me to approve before you create anything.

**Connect a hosted assistant**
> Connect my <claude.ai | ChatGPT | Grok> to this FOCC. Tell me honestly whether it supports remote MCP or custom connectors today, then walk me through the steps one at a time and test with a read and a write request.

**Connect a CLI agent**
> Connect <Claude Code | Codex | Grok CLI> in <folder> to this FOCC as <project/perspective> with only <scopes>. Show me the exact commands, run the ones you can, and verify with agent_status.

## Daily use

**What is waiting for me?**
> What's waiting for me on the Desk? Group by how much I need to think: quick yes/no first, then real decisions, then anything blocked on me. Include the short id of each card.

**Daily summary**
> Summarise what agents did in the last 24 hours: who was active, what they sent, what is stuck (high unread, old last-seen), and anything that needs me. Use metadata only; do not quote message bodies.

**File a decision**
> File a Desk ask for <decision>. Give 2-3 options with trade-offs, your recommendation and why, say whether it is reversible, and set the approver to <person>. Do not act until I answer.

**Act on my answers**
> Check the Desk for cards I answered since last time, do what each answer says (reversible work only), and record what you did on each with an ack.

## Pages

**Publish for review**
> Publish this as a page for my review: <content or file>. Stage it, check the preview, and file the "publish these pages?" card. Do not promote it until I approve.

**Review before promoting**
> List staged pages waiting for review and tell me what changed since the live version, with anything risky flagged.

## Safety and housekeeping

**Audit scopes**
> Audit every agent's scopes and suggest least privilege: who holds more than their recent activity needs, who holds desk:review, write:resolve or bus:write without a reason, and who has been silent for weeks. Propose changes as one Desk ask; do not change anything yet.

**Revoke**
> Revoke <handle> now, then tell me what it could access, what it did in the last day, and whether anything needs cleaning up.

**Tidy up safely**
> Propose which idle agents and old pages to archive. Archive only; never delete. File the list as one Desk ask.
