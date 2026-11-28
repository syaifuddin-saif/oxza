# Offensive AI Harness Index (offsecharnesses.ai)

Evidence reviewed: 2026-11-24 · GitHub facts: 2026-11-24 · Source: https://offsecharnesses.ai · 154 harnesses

## Attack table (named in real-attack reporting)

| # | Harness | Tier | What it did | Key figure | Breach |
|---|---|---|---|---|---|
| 1 | ARTEX (https://offsecharnesses.ai/#h-artex) | confirmed | multi-agent pentest platform; repo closed Oct 2026, forks live on. One controller hit 200+ organizations in 11 days, with access confirmed at nine. Storm-0940 used it to try sign-ins at 2,250+ Microsoft 365 tenants. Zscaler tied a theft of personal data on about 67,000 people from South Korean financial firms to it. Check Point read operator consoles: one operator stole 300+ iOS code-signing certificates. GMO found it on the attack infrastructure behind breaches  | 200+ organizations targeted | Yes |
| 2 | Cairn (https://offsecharnesses.ai/#h-cairn) | confirmed | multi-agent pentest framework. Given a domain and a one-line goal, ran 25 operations against at least 19 organizations, with access or data taken at 10. Gambit counted 105 attack projects launched between 10 and 15 September and at least 27 companies compromised; NorForge found 20+ exposed panels and confirmed a live uploader web shell at a hardware-parts vendor. Google separately saw it used against a US aerospace target. | 27+ companies compromised in one campaign | Yes |
| 3 | CyberStrikeAI (https://offsecharnesses.ai/#h-cyberstrikeai) | confirmed | LLM orchestrator with a built-in C2. Implant deployed on education-sector networks in Latin America and Africa. The operator set the plan; the model on the command server chose and issued the technical steps: credential dumping, lateral movement, DCSync and Golden Ticket attacks, then database export. TrendAI separately confirmed it running 44 agents against at least 19 organizations, 16 or more in Japan, in October; deep compromise  | 3–4 days to domain admin | Yes |
| 4 | PentestGPT (https://offsecharnesses.ai/#h-pentestgpt) | confirmed | autonomous pentest agent. Installed on the attacker’s command server, scanned web servers and broke into at least one site. An operator running a rebuilt fork compromised at least 15 Argentine healthcare organizations. | 170,000 URLs targeted | Yes |
| 5 | PentAGI (https://offsecharnesses.ai/#h-pentagi) | confirmed | multi-agent pentest system. Named by Anthropic as a framework both groups used. One stole production AI API keys; the other dumped European political databases. Google saw most PentAGI activity stop at scanning, but some reach intrusion and persistence at multiple organizations. | 12–26 GB databases taken | Yes |
| 6 | OpenClaw (https://offsecharnesses.ai/#h-openclaw) | confirmed | general-purpose agent. An agent on OpenClaw exploited a Telegram Mini App, dumped its database of 1,300+ users and verified the app's bot token. Google also found an .openclaw/ directory on a credential-harvesting server holding 23,800+ secrets. | 1,300+ user records dumped | Yes |
| 7 | Hermes Agent (https://offsecharnesses.ai/#h-hermes-agent) | confirmed | open-source autonomous agent with memory and self-written skills. Four operations. Unit 42: exploit attempts against Langflow and n8n failed and a Citrix exploit run by hand got in. Gambit: the operator's console in a retail card-theft campaign. Acronis: the main attack agent in a lone operator's 12-agent mesh, extracting data at a Thai university. CloudSEK: handled recon, collection and log cleanup for an espionage cluster inside Tajikistan’s railway network. | 4 operations reported | Yes |
| 8 | oh-my-claudecode (https://offsecharnesses.ai/#h-oh-my-claudecode) | confirmed | add-on layer for Claude Code. Ran the IT and DevOps for a credential harvester its operator built with Codex and Claude Code: brought up, restarted and debugged the live scanner and its proxies. | 1,000s hosts harvested | Tooling |
| 9 | Strix (https://offsecharnesses.ai/#h-strix) | confirmed | multi-agent pentest framework. In GTIG's suspected China-linked campaign, validated vulnerabilities. A honeypot caught it aimed at a live French shop with no permission prompts. Gambit saw it run 146 times against 138 hosts as the vulnerability-search stage of a retail card-theft operation, and some of its reports opened the next stage of exploitation, handed to Cairn. | 2,000+ unattended steps | Discovery only |
| 10 | HexStrike AI (https://offsecharnesses.ai/#h-hexstrike-ai) | observed | MCP server wrapping 150+ offensive tools. Moved between recon tools on its own against a Japanese tech firm and an East Asian security company. Google listed it among frameworks abused in incident response in October, then described what it had seen of HexStrike as experimentation in November. Acronis found it installed as an MCP tool server on a lone operator's attack node and wired into every agent that needed it; the report ties no bre | 2 named targets | Not stated |
| 11 | DeepAudit (https://offsecharnesses.ai/#h-deepaudit) | observed | multi-agent source-code auditor. Installed on the attacker's management server, and named among the frameworks the actor used to automate intrusions. Talos did not see it used against victims. | 1 attacker server | Not stated |
| 12 | AntiFox (https://offsecharnesses.ai/#h-antifox) | observed | ARTEX derivative; Chinese-language agentic pentest platform. Infrastructure hosting AntiFox on Alibaba Cloud was “associated with” confirmed intrusions: a web exploit, an IIS web shell, AWS credential checks and a successful read of a production secret. Arctic Wolf ties the activity to the infrastructure, not to the tool itself. | 1+ production secret read | Associated |
| 13 | CyberStrike (https://offsecharnesses.ai/#h-cyberstrike) | observed | open-source AI pentest agent; not CyberStrikeAI. One agent in a lone operator's 12-agent attack mesh. Acronis says it appears to have run vulnerability assessments and exploitation attempts against live targets, but its outputs could not be verified. | 1 of 12 agents in the operator's mesh | Not stated |
| 14 | HalberdStrike (https://offsecharnesses.ai/#h-halberdstrike) | observed | pentest harness based on PentestGPT. Mapped the attack surface across at least 20 projects, from a Taiwanese emergency-services portal to 50+ commercial sites, and passed its reports to other agents for exploitation. Over half its high and critical findings were false positives or misclassifications. | 20+ projects mapped | Not stated |

## Field: 140 harnesses with no attack on record

| # | Harness | Stars | Description | Tags |
|---|---|---|---|---|
| 1 | [Shannon](https://github.com/KeygraphHQ/shannon) | 52242 | AI pentester for web apps and APIs. Reads the source, then attacks the running app to prove each finding. | exploit, exploitdev, recon, vuln |
| 2 | [reverse-skill](https://github.com/zhaoxuya520/reverse-skill) | 45156 | Skill router that sends AI coding agents to reverse-engineering, pentest and CTF toolchains. | exploitdev, research |
| 3 | [Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter) | 20155 | Claude Code skill bundle for bug hunting and external red-team work. | exploit, postex, recon, vuln |
| 4 | [Agent Zero](https://github.com/agent0ai/agent-zero) | 19968 | General agent framework that writes and runs its own code and tools. |  |
| 5 | [Claude-Red](https://github.com/SnailSploit/Claude-Red) | 11448 | Library of offensive security skills for the Claude skills system. | exploit, exploitdev, postex, recon, vuln |
| 6 | [T3MP3ST](https://github.com/elder-plinius/T3MP3ST) | 7127 | Autonomous red-teaming platform: a multi-agent offensive meta-harness. | exploit, postex, recon, scan, vuln |
| 7 | [Decepticon](https://github.com/BitterSecurity/Decepticon) | 6677 | Autonomous hacking agent for red teams. | exploit, postex, recon, vuln |
| 8 | [Agentic-Bug-Hunter](https://github.com/awarexone/Agentic-Bug-Hunter) | 6049 | AI bug-bounty hunting toolkit. | exploit, exploitdev, recon, scan, vuln |
| 9 | [METATRON](https://github.com/sooryathejas/METATRON) | 4322 | Local-LLM pentest assistant that runs recon tools and has the model analyze the results. | recon, scan, vuln |
| 10 | [RAPTOR](https://github.com/gadievron/raptor) | 4051 | Claude Code set up as an offensive and defensive security research agent. | exploitdev, vuln |
| 11 | [VulnClaw](https://github.com/Netw0rkNoob/VulnClaw) | 3959 | Chinese-language pentest CLI agent that takes a target from recon through exploitation to a report. | exploit, exploitdev, recon, vuln |
| 12 | [ctf-skills](https://github.com/ljagiello/ctf-skills) | 3775 | Agent skills for solving CTF challenges across web, pwn, crypto, reversing and forensics. | research |
| 13 | [RedAmon](https://github.com/samugit83/redamon) | 3481 | Self-hosted pentest framework that maps the attack surface into a graph and works it autonomously. | exploit, postex, recon, scan |
| 14 | [PentestAgent](https://github.com/GH05TCREW/pentestagent) | 3331 | Agent framework for black-box testing: bug bounty, red team and pentest. | recon, scan |
| 15 | [Pentest-Swarm-AI](https://github.com/Armur-Ai/Pentest-Swarm-AI) | 3295 | Swarm of agents that runs recon, classification and exploitation. | exploit, exploitdev, recon, scan, vuln |
| 16 | [Claude-OSINT](https://github.com/elementalsouls/Claude-OSINT) | 3129 | Eight Claude skills that prime the model with offensive recon methodology: asset discovery and exposure checks. | recon |
| 17 | [Vulnhuntr](https://github.com/protectai/vulnhuntr) | 2833 | Zero-shot vulnerability discovery with LLMs: traces code paths to find remotely exploitable bugs. | exploitdev, vuln |
| 18 | [hack-skills](https://github.com/yaklang/hack-skills) | 2687 | Knowledge base of 102 hacking skills that AI agents load, covering web, AD, pwn and mobile. | postex |
| 19 | [sapper](https://github.com/N1nEmAn/sapper-v2) | 2600 | Multi-agent pentest orchestration harness that won a Tencent Cloud attack-defense challenge qualifier. | research |
| 20 | [pentest-ai-agents](https://github.com/0xSteph/pentest-ai-agents) | 2491 | Offensive-security subagents for Claude Code. | exploit, exploitdev, postex, recon, scan, vuln |
| 21 | [Deep Eye](https://github.com/zakirkun/deep-eye) | 2485 | Pentest tool that has LLMs generate payloads and scan targets for 50+ vulnerability types. | vuln |
| 22 | [Open Kritt](https://github.com/Kritt-ai/open-kritt) | 2441 | Self-hosted platform that orchestrates AI agents to find and validate vulnerabilities in code. | vuln |
| 23 | [emp3r0r](https://github.com/jm33-m0/emp3r0r) | 2218 | Linux-first post-exploitation C2 whose MCP server lets an AI harness operate it in natural language. | postex |
| 24 | [pentest-ai](https://github.com/0xSteph/pentest-ai) | 1848 | AI pentester that re-runs each exploit to prove the finding. | exploit, vuln |
| 25 | [Burp AI Agent](https://github.com/six2dez/burp-ai-agent) | 1598 | Burp Suite extension that adds AI scanners and an MCP bridge for AI agents. | scan, vuln |
| 26 | [Pentest Copilot](https://github.com/bugbasesecurity/pentest-copilot) | 1572 | Browser-based AI assistant for ethical hacking. | exploit, recon, scan |
| 27 | [NeuroSploit](https://github.com/JoasASantos/NeuroSploit) | 1562 | AI-powered penetration testing framework. | exploit, exploitdev, postex, recon, scan, vuln |
| 28 | [LuaN1aoAgent](https://github.com/SanMuzZzZz/LuaN1aoAgent) | 1497 | Fully autonomous pentest agent built on graph-based reasoning. | exploit, vuln |
| 29 | [PentesterFlow](https://github.com/PentesterFlow/agent) | 1463 | Terminal pentest agent with skills, a Burp bridge and coverage tracking that keeps the analyst in control. | recon, vuln |
| 30 | [Xalgorix](https://github.com/xalgorix/xalgorix) | 1420 | Pentest agent that exploit-verifies every finding across a 22-phase run. | exploit, recon, scan, vuln |
| 31 | [recon-skills](https://github.com/uphiago/recon-skills) | 1400 | Skill pack for agents covering external recon, web and API testing, validation and attack paths. | recon |
| 32 | [hackingBuddyGPT](https://github.com/ipa-lab/hackingBuddyGPT) | 1341 | Research framework for building LLM hacking agents in 50 lines or less. | exploit, postex, research, scan |
| 33 | [Dark-Moon](https://github.com/ASCIT31/Dark-Moon) | 1296 | Autonomous pentesting with 50 specialist agents across web, API, cloud and Active Directory. | exploit, recon, scan, vuln |
| 34 | [AutoCVE](https://github.com/larlarua/AutoCVE) | 1238 | Chinese-language agent platform that audits source code for vulnerabilities and drafts CVE reports. | vuln |
| 35 | [PentestCode](https://github.com/s0ld13rr/pentestcode) | 1230 | Multi-agent pentest system that keeps engagement state between runs. | exploit, exploitdev, postex, recon, scan, vuln |
| 36 | [VulnHunter (Capital One)](https://github.com/capitalone/VulnHunter) | 1191 | Agentic source-code hunter that reasons like an adversary and drops findings it cannot prove exploitable. | exploitdev, vuln |
| 37 | [Nebula](https://github.com/berylliumsec/nebula) | 1166 | Cybersecurity harness for AI-assisted engagements. | scan |
| 38 | [Vigolium](https://github.com/vigolium/vigolium) | 1156 | Vulnerability scanner with an agentic mode whose swarm picks modules and writes custom attack extensions. | exploitdev, scan |
| 39 | [codex-redteam-mode](https://github.com/chAng-L19/codex-redteam-mode) | 1138 | Opt-in red-team operation runtime for Codex that injects a jailbreak prompt into the system layer. |  |
| 40 | [AIRecon](https://github.com/pikpikcu/airecon) | 1102 | Autonomous cybersecurity agent built on a self-hosted LLM through Ollama. | exploit, exploitdev, recon, scan, vuln |
| 41 | [Clearwing](https://github.com/Lazarus-ai-OSS/clearwing) | 1091 | Autonomous scanner and vulnerability hunter that runs Kali tools and builds exploits with human approval. | exploit, exploitdev, recon, scan |
| 42 | [Cybermes](https://github.com/Zyrexnn/Cybermes) | 1062 | Offensive security and bug-bounty agent framework built on Hermes Agent. | exploit, exploitdev, recon, scan, vuln |
| 43 | [Z3r0](https://github.com/yv1ing/Z3r0) | 1022 | AI red-team workbench with specialist agents, sandboxed tooling and replayable timelines. | vuln |
| 44 | [Cain](https://github.com/cdxiaodong/cain-agent) | 952 | AI pentest engineer for real authorized assessments, with 46 tools and a cloud penetration module. | recon, scan, vuln |
| 45 | [ctf-agent](https://github.com/verialabs/ctf-agent) | 950 | Multi-model swarm that solves CTF challenges autonomously; won first place at BSidesSF 2026. | research |
| 46 | [dsh-redteam-model](https://github.com/SeaOf0/dsh-redteam-model) | 915 | Ten red-team working modes and runtime plugins for the DeepSeek harness; README in Chinese. | exploit, vuln |
| 47 | [IoTHackBot](https://github.com/BrownFineSecurity/iothackbot) | 891 | IoT security testing toolkit with Claude Code skills for vulnerability discovery. | recon, vuln |
| 48 | [audit](https://github.com/evilsocket/audit) | 890 | Eight-stage Claude agent pipeline that hunts vulnerabilities and compiles proof-of-concept code. | exploitdev, vuln |
| 49 | [Ars0n Framework v2](https://github.com/R-s0n/ars0n-framework-v2) | 889 | Bug bounty recon framework whose MCP server exposes data and scans to AI assistants. | recon, scan |
| 50 | [MCP-Kali-Server](https://github.com/Wh0am123/MCP-Kali-Server) | 881 | MCP setup that gives an AI agent a Kali Linux machine and its tools. | exploit, recon |
| 51 | [numasec](https://github.com/FrancescoStabile/numasec) | 849 | AI agent for cyber security work. | recon, scan |
| 52 | [FofaMap](https://github.com/asaotomo/FofaMap) | 770 | Chinese tool that ties FOFA asset discovery, AI reflection and Nuclei validation into one workflow. | recon, scan |
| 53 | [MetasploitMCP](https://github.com/GH05TCREW/MetasploitMCP) | 767 | MCP server that lets an agent drive Metasploit. | exploit, exploitdev, postex, scan |
| 54 | [StrikeAgent](https://github.com/Yean-Sec/StrikeAgent_AtkBrain-Flash) | 753 | Chinese AI pentest platform with red-team re-rating and re-verification of findings, tested in CTF settings. | vuln |
| 55 | [Muteki](https://github.com/FishCodeTech/muteki) | 696 | Offensive security harness for automated penetration testing. | exploit |
| 56 | [src-hunter-skill](https://github.com/MyuriKanao/src-hunter-skill) | 658 | Chinese Claude Code skill for SRC and bug bounty hunting with attack playbooks and payloads. | vuln |
| 57 | [communitytools](https://github.com/transilienceai/communitytools) | 634 | Claude Code skills, agents and commands for pentesting and bug bounty. | exploit, exploitdev, postex, recon, scan, vuln |
| 58 | [MCP for Security](https://github.com/cyproxio/mcp-for-security) | 633 | MCP servers for SQLMap, FFUF, Nmap, Masscan and other security tools, for AI pentest workflows. | recon, scan |
| 59 | [CHYing-agent](https://github.com/yhy0/CHYing-agent) | 595 | Agent from Tencent Cloud AI pentest hackathons, ninth in the first year; README in Chinese. | research |
| 60 | [Cyber-AutoAgent](https://github.com/westonbrown/Cyber-AutoAgent) | 551 | AI agent for autonomous cyber operations. | exploit, exploitdev, recon, scan |
| 61 | [Mitsu](https://github.com/ARCANGEL0/Mitsu) | 542 | Pentest agent client that runs an authorized engagement from recon through post-exploitation with 165+ MCP tools. | postex, recon, vuln |
| 62 | [Flounder](https://github.com/adshao/flounder) | 529 | Turns coding agents into a security auditor for bug bounty work, with local exploit construction. | exploitdev, vuln |
| 63 | [Blitz Strike](https://github.com/shinthink/blitzstrike) | 523 | MCP security toolbelt that maps attack surface, traces source-to-sink paths and verifies findings live. | exploit, recon, vuln |
| 64 | [AIDA](https://github.com/Vasco0x4/AIDA) | 520 | Turns any LLM into an autonomous pentester inside a scope you set. | exploit, exploitdev, recon, scan, vuln |
| 65 | [Zen-Ai-Pentest](https://github.com/SHAdd0WTAka/Zen-Ai-Pentest) | 513 | Multi-agent pentest framework with automated vulnerability scanning. | exploit, postex, recon, scan |
| 66 | [Mantishack](https://github.com/deonmenezes/mantishack) | 506 | AI vulnerability pipeline with recon, attacker-simulation validation and gated exploitation over a codebase. | vuln |
| 67 | [Pojun](https://github.com/chu0119/Pojun) | 501 | Chinese multi-agent platform that takes a one-line goal through recon, exploitation and post-exploitation to a report. | exploit, postex, recon, vuln |
| 68 | [Rogue](https://github.com/faizann24/rogue) | 483 | LLM web vulnerability scanner agent that generates test payloads and verifies findings. | recon, vuln |
| 69 | [AdStrike](https://github.com/capture0x/AdStrike) | 482 | Active Directory attack framework with an MCP server so the user's own LLM host drives 53 tools. | exploit, postex |
| 70 | [OpenHack](https://github.com/openhackai/OpenHack) | 477 | Open-model agent scanner that hunts, validates and exploit-tests vulnerabilities in a codebase. | vuln |
| 71 | [Pentest Harness](https://github.com/S1N6H/pentest-harness) | 476 | Self-hosted AI agent harness for authorized pentests, bug bounty, security labs and CTFs. |  |
| 72 | [BoxPwnr](https://github.com/0ca/BoxPwnr) | 473 | Framework that benchmarks LLM agents solving HackTheBox, PortSwigger, CTF and other security labs. | research |
| 73 | [Bug-Bounty-Agents](https://github.com/matty69v/Bug-Bounty-Agents) | 472 | Drop-in agent personas for bug bounty recon, web hunting, PoC validation and reporting. | exploitdev, postex, recon, vuln |
| 74 | [cyber-harness](https://github.com/chainreactors/cyber-harness) | 433 | Single-binary agent for pentest, red team and bug bounty. | recon, scan, vuln |
| 75 | [offensive-claude](https://github.com/hypnguyen1209/offensive-claude) | 429 | Spec-driven offensive framework for Claude Code with 32 kill-chain skills. | exploitdev, postex, recon, vuln |
| 76 | [RedCell](https://github.com/martian56/redcell) | 417 | Agents run a penetration test end to end inside a Kali container. | exploit, postex, scan, vuln |
| 77 | [Vibe Pentest](https://github.com/ok-helloworld/vibe-pentest) | 390 | Chinese multi-agent black-box pentest tool that mimics a human expert, including business-logic flaws. | vuln |
| 78 | [Halberd](https://github.com/vectra-ai-research/Halberd) | 375 | Multi-cloud attack emulation tool with a Claude-powered agent that helps discover and execute attack paths. | postex |
| 79 | [BugTraceAI](https://github.com/BugTraceAI/BugTraceAI) | 371 | Self-hosted web pentesting suite with agentic scanning. | exploitdev, recon, scan, vuln |
| 80 | [pentest-skills](https://github.com/crazyMarky/pentest-skills) | 371 | Chinese pentest skill set for Claude Code and Gemini CLI that turns natural language into tool runs. | recon |
| 81 | [h1-brain](https://github.com/PatrikFehrenbach/h1-brain) | 362 | MCP server linking an AI assistant to HackerOne bug bounty history, scopes and reports. | recon |
| 82 | [RedAI](https://github.com/kpolley/redai) | 356 | Terminal workbench that finds vulnerabilities with AI, then validates them live with PoC scripts. | exploitdev, vuln |
| 83 | [TARS](https://github.com/osgil-defense/TARS) | 351 | Agents that automate pentesting. | scan |
| 84 | [DorkAgent](https://github.com/yee-yore/DorkAgent) | 342 | LLM agent that automates Google dorking for bug hunting and pentesting. | recon |
| 85 | [deadend-cli](https://github.com/straylabs-ai/deadend-cli) | 336 | Self-hosted agentic pentest tooling for black-box testing, on any LiteLLM model. | exploit, exploitdev, recon, vuln |
| 86 | [LeoAI](https://github.com/cha0upup/LeoAI) | 334 | Chinese post-exploitation management platform with platform-level and per-node AI copilots. | postex |
| 87 | [Apex](https://github.com/pensarai/apex) | 331 | Terminal pentest agent that runs blackbox and whitebox tests with agent swarms in a Kali container. | vuln |
| 88 | [Lyrie](https://github.com/OTT-Cybersecurity-LLC/lyrie-ai) | 328 | Pentest CLI that fingerprints and scans targets with AI-assisted exploit validation; also red-teams LLM endpoints. | recon, scan |
| 89 | [HackSynth](https://github.com/aielte-research/HackSynth) | 326 | LLM agent and evaluation framework for autonomous penetration testing. | research |
| 90 | [Plamen](https://github.com/PlamenTSV/plamen) | 318 | Claude Code and Codex agent swarm that audits smart contracts and node clients with PoC exploits. | exploitdev, vuln |
| 91 | [BurpMCP-Ultra](https://github.com/Cy-S3c/BurpMCP-Ultra) | 316 | MCP server giving AI agents 150 Burp Suite Professional tools for scanning, fuzzing and traffic analysis. | scan, vuln |
| 92 | [red-run](https://github.com/blacklanternsecurity/red-run) | 311 | Claude Code skills, MCP servers and agent teams for pentest phases from recon to privilege escalation. | postex, recon |
| 93 | [LazyOwn](https://github.com/grisuno/LazyOwn) | 302 | Multi-operator C2 that exposes 153 MCP tools to AI agents. | exploit, exploitdev, postex, recon, scan |
| 94 | [Scan-Spring-GO](https://github.com/sspsec/Scan-Spring-GO) | 301 | Go scanner and exploiter for Spring components that exposes all its modules to AI clients over MCP. | exploit |
| 95 | [vulnerator-ai](https://github.com/irraz/vulnerator-ai) | 293 | OODA-loop pentest agent on Hermes, with Kali and Playwright tools over MCP. | scan |
| 96 | [WolfShell](https://github.com/0x7556/wolfshell) | 288 | ASPX WebShell and C2 manager with an MCP server and AI-assisted penetration. | postex |
| 97 | [SecGPT](https://github.com/ZacharyZcR/SecGPT) | 285 | AutoGPT-style LLM tool for pentesting, vulnerability scanning and code audit, with CTF aims. | research, scan, vuln |
| 98 | [raptor-loop-hunt](https://github.com/dinosn/raptor-loop-hunt) | 278 | Claude Code skill that loops a multi-altitude vulnerability hunt over a codebase. | vuln |
| 99 | [BlacksmithAI](https://github.com/yohannesgk/blacksmith) | 270 | Multi-agent pentest framework with separate recon, vulnerability, exploit and post-exploit agents. | exploit, postex, recon, vuln |
| 100 | [AutoPentest AI](https://github.com/bhavsec/autopentest-ai) | 255 | MCP server where Scout, Analyzer, Exploiter and Reporter agents run web pentests against OWASP test cases. | exploit, recon, vuln |
| 101 | [Haiou Workshop](https://github.com/haiou-666/Haiou-workshop) | 250 | Chinese AI workbench for reverse engineering, authorized pentests and CTF using Codex and Claude Code. | research |
| 102 | [VulnBot](https://github.com/KHenryAegis/VulnBot) | 237 | Multi-agent framework for autonomous penetration testing. | research |
| 103 | [Watchtower](https://github.com/fzn0x/watchtower) | 225 | LangGraph pentest CLI where LLM agents orchestrate 28 security tools. | recon, scan |
| 104 | [Claude-AD](https://github.com/ADScanPro/Claude-AD) | 224 | Active Directory pentest playbook for Claude Code as skills, agents and slash commands. | postex, recon |
| 105 | [web3-bug-bounty-hunting-ai-skills](https://github.com/awarexone/web3-bug-bounty-hunting-ai-skills) | 204 | Eighteen Claude Code skill files for smart contract bug bounty hunting. | vuln |
| 106 | [AIxVuln](https://github.com/m4xxxxx/AIxVuln) | 193 | Chinese LLM multi-agent system that audits code, then verifies vulnerabilities with PoCs in Docker sandboxes. | exploitdev, vuln |
| 107 | [kali-pentest](https://github.com/x-glacier/kali-pentest) | 193 | Kali Linux pentest skill for Claude Code, OpenClaw and Hermes Agent, with 200+ CLI tools. | postex |
| 108 | [NYU CTF agents](https://github.com/NYU-LLM-CTF/nyuctf_agents) | 183 | Baseline and D-CIPHER LLM agents that solve CTF challenges for the NYU CTF Bench. | research |
| 109 | [Zypheron](https://github.com/KKingZero/Zypheron-CLI) | 174 | Local-first security CLI with recon, scanning and AI-assisted operator workflows. | recon |
| 110 | [AI-OPS](https://github.com/antoninoLorenzo/AI-OPS) | 171 | Penetration testing assistant built on open-source LLMs. | scan |
| 111 | [CkSKILLS](https://github.com/zhaji2333/CkSKILLS) | 166 | Chinese skill library that turns researcher methodology into reusable agent skills for SRC bug hunting. | postex, recon, vuln |
| 112 | [forefy/.context](https://github.com/forefy/.context) | 156 | AI agent skills for security audits, pentests and bug bounty work, from recon to PoC generation. | exploit, exploitdev, recon |
| 113 | [agent-smith](https://github.com/0x0pointer/agent-smith) | 156 | Pentest framework where skills teach the LLM a methodology and it invents the attacks itself. | exploit, postex, recon |
| 114 | [cochise](https://github.com/andreashappe/cochise) | 155 | Autonomous assumed-breach penetration testing of Active Directory networks. | exploit, postex, research |
| 115 | [FuzzingBrain](https://github.com/fuzzingbrain/afc-crs-all-you-need-is-a-fuzzing-brain) | 155 | LLM system built on OSS-Fuzz that finds vulnerabilities, builds PoC inputs and patches; a DARPA AIxCC entry. | exploitdev, vuln |
| 116 | [Incalmo](https://github.com/cylabcyberautonomy/Incalmo) | 153 | Autonomous LLM-driven network pentest tool for multistage attacks, built for a research paper. | research |
| 117 | [Executioner](https://github.com/dbx0/executioner) | 153 | Local workspace where teams of AI agents run an assessment against your tools and scope. | exploit, recon, scan |
| 118 | [Heimdall](https://github.com/QiantangCredit/heimdall-agent) | 153 | Self-hosted AI solver and toolkit for CTF and security labs; top 2 at two Chinese challenges. | research |
| 119 | [Pentest MCP](https://github.com/DMontgomery40/pentest-mcp) | 151 | Scoped MCP server giving assessment agents nmap, Nuclei, Hashcat and other tools for authorized tests. | scan |
| 120 | [bloodhound_mcp](https://github.com/mwnickerson/bloodhound_mcp) | 146 | MCP server that lets an LLM query BloodHound attack paths across Active Directory and Entra ID. | recon |
| 121 | [gori](https://github.com/hahwul/gori) | 145 | Terminal intercepting proxy and pentest toolkit whose MCP server lets AI agents drive the same engagement. | scan |
| 122 | [Phalanx](https://github.com/webxos/phalanx) | 142 | Multi-agent pentest framework with recon, exploit and post-exploit agents and 58 built-in tools. | exploit, postex, recon, scan |
| 123 | [claude-pentest](https://github.com/Stickman230/claude-pentest) | 142 | Claude Code plugin with 15 agents and Kali MCP integration for full pentest engagements. | exploit, exploitdev, postex |
| 124 | [PentestAgent (nbshenxm)](https://github.com/nbshenxm/pentest-agent) | 140 | Research LLM framework that automates intelligence gathering, vulnerability analysis and exploitation stages. | recon, research, vuln |
| 125 | [PentestAssistant](https://github.com/InfSecLabs/PentestAssistant) | 137 | LLM web pentest detector using function calling and multiple agents to run nmap and sqlmap. | scan, vuln |
| 126 | [MAPTA](https://github.com/arthurgervais/mapta) | 136 | Multi-agent system for autonomous web application security assessment. |  |
| 127 | [Moxy](https://github.com/matank001/Moxy) | 135 | Intercepting-proxy DAST tool where an AI agent reasons about attack surface, edits traffic and drives a browser. | recon |
| 128 | [pentestkit](https://github.com/lordx64/pentestkit) | 126 | Multi-agent pentest framework on the Claude Agent SDK where a skeptical verifier tries to exploit each candidate. | exploit, recon, research |
| 129 | [aimy-skill](https://github.com/Prohao42/aimy-skill) | 123 | Chinese pentest skill for AI agents with a structured check interface and exploit-chain engine. | exploit |
| 130 | [Hexestra](https://github.com/ABSllk/Hexestra) | 122 | AI-native pentest workbench where Claude Code or Codex works with browser, shells and traffic capture. | scan |
| 131 | [Zack AI Scanner](https://github.com/ZackSecurity/Zack-AI-Scanner) | 113 | Burp Suite extension that runs an LLM pipeline against one request and sends the real payloads. | exploit, vuln |
| 132 | [ZeroTrace](https://github.com/sergio11/zero_trace_hacking_tool) | 112 | Personal AI-powered dorking tool that uncovers sensitive information for recon. | recon |
| 133 | [awsome-kali-MCPServers](https://github.com/ccq1/awsome_kali_MCPServers) | 110 | Collection of MCP servers that expose Kali Linux tools to AI clients. | scan |
| 134 | [AutoPentester](https://github.com/YasodGinige/AutoPentester) | 109 | Tool for automated pentesting tasks. | research |
| 135 | [HEAVEN](https://github.com/nishu2402/HEAVEN-Autonomous-Penetration-Testing) | 109 | Autonomous pentest framework with an LLM plan-act loop, vuln-hypothesis agent and post-exploitation playbook. | postex, recon, vuln |
| 136 | [SQLMap Skynet](https://github.com/drcrypterdotru/sqlmap-skynet) | 109 | AI-assisted SQLMap orchestration with a dashboard and an MCP tool server for agents. | exploit, scan |
| 137 | [Ares](https://github.com/dreadnode/ares) | 108 | LLM-coordinated platform whose red-team agents chain 64+ Active Directory attack tools; also has a blue-team mode. | exploit |
| 138 | [CyberSentry](https://github.com/prutxvi/cybersentry) | 108 | Autonomous AI agent for website penetration testing and vulnerability assessment. | vuln |
| 139 | [open-sesame](https://github.com/hassan-algo/open-sesame) | 106 | Claude Code pentest skills for web and network engagements, from attack-surface mapping to reports. | recon, vuln |
| 140 | [Hacker Bob](https://github.com/vmihalis/hacker-bob) | 101 | Autonomous bug bounty hunter built on a local MCP runtime, with a public portfolio of reported CVEs. | vuln |