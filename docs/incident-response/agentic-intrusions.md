# Agentic intrusions

How to respond when an attacker uses AI agents to plan and run an intrusion across web, mobile,
cloud and other platforms. The tools are called **agentic offensive frameworks** (AOFs): the agents
run ordinary hacking tools, read the results and choose the next step with little human help. ARTEX,
AntiFox, HexStrike AI and CAIRN are the examples covered here.

The attacks themselves are not new. These frameworks use leaked secrets, weak or default passwords,
missing authentication, known vulnerabilities and excess permissions, as people do. What changes is the tempo: many paths tried at once, around the
clock, with a failed attempt corrected in seconds. Microsoft's incident responders have seen
several cases that went from first targeting to privileged access in under three hours. A response
that waits for a meeting will lose that race.

This playbook works alongside the [response lifecycle](lifecycle.md). Its containment and recovery
sequence builds on Microsoft's [guidance for agentic intrusions][dart], which covers Entra ID, Azure and
Microsoft 365. The extension to web and mobile applications, other clouds and other platforms is
this project's own work, drawing on the [sources](#sources) below. Microsoft has not reviewed it.

> **Containment here causes outages.** Disabling an application identity or blocking sign-in stops
> real users too. Agree who may do it, and for which systems, before you need to. Have people who
> know the platform carry it out.

## The frameworks

All four were published as open-source tools for security testing, and are also used lawfully. Rule
out your own testers first, but confirm with the person who commissioned the test: attackers put
words such as "authorized" in their traffic.

| Framework | What it is | Reported misuse |
|-----------|------------|-----------------|
| **ARTEX** | A planner agent directs worker agents through a shared map of what they have found. Released in July 2026; the original repository is gone, but copies and variants remain. | State-backed and criminal groups, against web applications, code repositories and cloud identities ([Microsoft][artex], [Google][gtig]) |
| **AntiFox** | A variant that its maintainers say was developed from ARTEX. | Compromised IIS web applications, and stolen AWS credentials used to read production secrets ([Cloud Security Alliance][antifox]) |
| **HexStrike AI** | A server that lets general-purpose AI models drive more than 150 security tools. | Discussed by attackers for new Citrix NetScaler flaws within hours of its release in 2025 ([Check Point][hexstrike]); since seen in real intrusions ([Google][gtig]) |
| **CAIRN** | Workers that reason towards a goal and share findings on a common board. | One campaign, probably by one person or a small team, ran 25 operations against at least 19 organisations in August and September 2026. Access or data theft was confirmed at 10. Unit 42 links it to China-nexus intelligence collection with moderate confidence ([Unit 42][cairn]) |

New ones appear often, so **respond to the behaviour, not the name**. You rarely need to know which
framework it is to contain it.

## Recognising one

No single sign is proof. Look for several together:

- **Bursts and pauses.** Dozens of varied actions within seconds, then silence, then another burst.
- **Fast self-correction.** The same request retried with small changes after each error, or a run of
  short-lived web shells with similar, numbered names.
- **Compressed stages.** Reconnaissance, credential use and privilege changes minutes apart.
- **Credentials used the moment they are found**, often against many services at once.
- **Permission sweeps.** Hundreds of list, describe or dry-run calls to a cloud API, mostly denied.
- **Several paths at once**, and new attempts by a different route soon after you block one.

Tool fingerprints help when present, such as `artex` in user agents, file names or new account
names. Attackers change them easily, so their absence means nothing.

**Do not dismiss a burst because most of it failed.** Search it for the few calls that succeeded: one
successful read of a secret matters more than hundreds of denials.

## First 15 minutes

- Declare at least **SEV2**. Make it **SEV1** if the attacker holds any privileged role, a secrets
  store or a deployment pipeline (see [severity](classification.md#severity-levels)).
- **Contain on reasonable suspicion.** Use the actions you approved in advance, and do not wait for
  attribution or full scope.
- **Start evidence exports, but do not wait for them.** Note the identifiers of any credential, role or
  application before you change it. Disable rather than delete.
- **Cut every known path together.** Blocking one address or host just moves the agents to the next
  path. Split the work: one person each on identity, applications, hosts and network.
- Assume there is more than one foothold, and that every secret readable from a compromised system
  has been read.

## First hours: cut off identity

Application and service identities are the main prize: they hold broad permissions, have no
multi-factor authentication, and nobody notices when they sign in.

**Rotating a secret does not end access.** Most platforms issue short-lived access tokens that keep
working after the secret is changed or the application is disabled. Contain in this order:

1. **Stop new tokens.** Disable the identity and block sign-in to the application.
2. **Kill or outlast the tokens already issued.** Use the platform's revocation or deny mechanism. If
   there is none, keep the identity disabled for longer than the longest token lifetime.
3. **Replace every credential** on that identity while it is disabled. Remove any you do not
   recognise, along with unknown owners. Prefer certificates, federation or managed identities to
   shared secrets.
4. **Reduce its permissions** to what the application needs.
5. **Check the secrets store.** If the attacker can still read the vault, they can read the new secret.
6. **Restore and watch.** Expect failed sign-ins with the old credential. A *successful* one from an
   unknown source means they have the new secret: return to step 1 and find out how.

How that works on each platform:

| Platform | Stop new access | Tokens already issued |
|----------|-----------------|-----------------------|
| **Microsoft Entra ID, Azure** | Turn off user sign-in on the enterprise application, then deactivate the app registration, then replace its secrets | Usually valid for 60 minutes, even after the secret changes. Microsoft advises keeping the application off for **90 minutes** |
| **AWS** | Deactivate the user's access keys. For a role, fix whatever lets the attacker assume it | Attach a deny-all policy to the user, or use [**Revoke active sessions**][aws] on the role. Handle Identity Center sessions there; service-linked roles cannot be revoked |
| **Google Cloud** | [Disable the service account][gcp]; disabling only its key is not enough | Service account tokens cannot be revoked and last up to 60 minutes by default, or 12 hours if extended. Disable the account or apply an IAM deny policy, and wait that long before re-enabling |
| **Kubernetes** | Remove the service account's role bindings; delete any long-lived token secrets | Tokens [cannot be revoked one by one][k8s]. Delete the pod to end the tokens bound to it, then check for cloud roles the workload could use |
| **Okta, Google Workspace and other identity providers** | Suspend the user or deactivate the application; remove API tokens | Clear sessions **and** revoke OAuth grants. Applications may keep their own sessions, so end those too |
| **Any other cloud or service** | Disable the user, key or service account | Ask the provider: how long do issued tokens last, can they be revoked, and does disabling the account stop them? |

**People and administrators**

- Confirm that your break-glass accounts work, and exclude them from every blocking rule you are about
  to add. Otherwise you can lock yourself out.
- Revoke all sessions, starting with administrators. Reset administrator passwords only after
  confirming each person's identity by a trusted route.
- Require phishing-resistant MFA for administrators. Block legacy authentication, device-code sign-in
  where it is not needed, and high-risk sign-ins. Allow new MFA methods only from known locations.
- Review recent changes to roles, application consents, federation settings, trusted domains and
  access policies.

For a tenant-wide takeover, Microsoft describes a last resort: block all users, applications and
workload identities except a few named responders and break-glass accounts, then reopen in stages.
Note that Entra Conditional Access for workload identities [covers only single-tenant applications
registered in your tenant][entra-wi]. Multi-tenant SaaS applications and managed identities need
separate treatment.

## By platform

Do the identity steps above first, then work through each platform the attacker touched or could
have reached.

### Web applications and APIs

Agents try every page, parameter and endpoint they can find. They look for missing authentication or
authorisation, default passwords, injection and file-upload flaws, known vulnerabilities, and
secrets or API routes left in JavaScript. Forgotten sites and partner portals are frequent targets.

**Contain**

- Take the application offline or behind authenticated access. If it must stay up, put the web
  application firewall in blocking mode, and limit requests by account, token and behaviour as well
  as by address, because agents rotate through proxies.
- Slow down account creation, or agents will sign up faster than you can block them. Enforce any bot
  challenge in the API as well as the browser, since agents call the API directly.
- Isolate the server without shutting it down. Restrict its outbound traffic to known destinations.
- Disable the vulnerable feature: uploads, an admin panel, an old API version, a debug endpoint.
- End all user and administrator sessions, and revoke API keys and refresh tokens.

**Investigate and eradicate**

- Look for web server processes that started a shell, new script files in web or upload folders, and
  database settings changed to write logs into the web root.
- Search access logs for one client reading many records in sequence. Broken object-level
  authorisation looks like normal use, one record at a time.
- Rotate everything the application could read: connection strings, environment variables, cloud
  credentials, and **signing and encryption keys** (session, JWT, ASP.NET machine keys). A stolen
  signing key lets an attacker forge valid sessions after you patch.
- Check for misuse of real features: new admin accounts, changed records, mass notifications.

**Recover:** redeploy from a clean build instead of cleaning in place. Make the web root read-only,
block script execution in upload folders, enforce authorisation on the server, and stop returning
detailed errors, which agents use to correct themselves.

### Mobile applications

The attack usually lands on the **backend** the app talks to, so start with the web and API steps.
Anything shipped inside an app can be extracted: treat embedded keys and hidden endpoints as public.

**Contain**

- Act from the server, because users update slowly: revoke refresh tokens, disable the abused
  endpoint with a server-side switch, and require a minimum app version if a release is unsafe.
- Revoke or restrict keys embedded in the app (maps, push, analytics, storage, AI services). If that
  breaks older versions, limit the key by scope and quota while you ship a replacement.
- Require app attestation on sensitive calls ([App Attest][app-attest] on iOS,
  [Play Integrity][play] on Android), checked on your server. It raises the cost of automated abuse but
  does not replace authorisation.

**Investigate and eradicate**

- Compare API traffic with what the real app sends: missing attestation, impossible request rates,
  calls to endpoints that no current version uses.
- Check the release chain: app store accounts, signing keys, build servers and push credentials. If a
  signing key may be stolen, contact the store at once and follow its key-replacement process.
- Check the storage and servers that distribute builds or downloads. The FBI reports attackers changing
  an iOS app's distribution infrastructure with exposed cloud credentials.
- Check **mobile device management**. An attacker who controls it can push software to, or wipe, every
  managed device. Review its administrators, recent policies, scripts and newly enrolled devices.

**Recover:** ship a fixed version without embedded secrets, retire old API versions, and tell users
plainly if they need to update or sign in again.

### Cloud infrastructure

These checks apply to any provider: Azure, AWS, Google Cloud, Oracle, Alibaba, IBM or a smaller host.

**Contain**

- Quarantine affected workloads with network rules, and snapshot them before rebuilding.
- Remove unknown access at the **top of the hierarchy first**: tenant root, management account,
  organisation, billing. Rights granted there reach everything below.
- Close remote management paths the attacker could use: bastions, serial consoles, run-command
  features, deployment consoles, and agents that link on-premises servers to the cloud.
- Block access to the instance metadata service from applications that do not need it, and require its
  hardened mode where the provider offers one.

**Investigate and eradicate**

- Export control-plane logs for **every region and account**, including ones you do not use.
- List everything created or changed in the period: virtual machines, functions, automation jobs, SSH
  keys, public addresses, snapshots, storage keys, roles, trust policies and logging settings.
- Check data access separately: reads of secrets, bulk object reads, shared or copied snapshots, and
  database exports. Many providers do not log these by default, so record any gap.

**Recover:** rebuild from reviewed infrastructure code. Replace static keys with short-lived
credentials, and lock backups so that production administrators cannot delete them.

### Containers and Kubernetes

- Isolate the workload with a network policy. Cordon its node, and capture evidence before deleting
  the pod.
- Treat a compromised node as exposing the credentials of every pod on it.
- Review cluster-admin bindings, new service accounts, admission webhooks, scheduled jobs, privileged
  pods and changes to the image registry.
- Redeploy from verified images. If the control plane was reached, rebuild the cluster.

### Source code, build pipelines and secrets

Agents search public code for secrets and use them within minutes.

- **Revoke a leaked secret first**, then clean the repository. Deleting the commit does not help, as
  copies remain.
- Pause deployments. Revoke personal access tokens, deploy keys, runner registrations and
  third-party integrations you cannot vouch for.
- Review recent commits, workflow changes, new maintainers and published packages. If you may have
  shipped something malicious, use the
  [supply-chain playbook](playbooks.md#supply-chain-compromise) and warn your customers.
- Rebuild runners from clean images. Turn on secret scanning that blocks a push.

### Suppliers and partners

Attackers also arrive through access you gave someone else: a supplier's application, a federated
partner tenant, or a role that another cloud account can assume.

- Suspend the affected supplier's access. Search every tenant and account where its application is **or
  ever was** installed, by application ID, because display names can be changed.
- Keep it disconnected until the supplier formally confirms that it is safe to restore.
- Review its sign-ins, failed ones included, from before the supplier's disclosure. Do not limit the
  search to the addresses it published.
- Follow the [supply-chain playbook](playbooks.md#supply-chain-compromise), and tell partners who could
  be reached through you.

### SaaS, email and collaboration

- Disconnect suspicious third-party applications, but record their permissions and settings first.
- Remove mailbox forwarding, inbox rules and delegated access. Check for new mail connectors.
- Turn off anonymous sharing links and restrict chat with unknown outside tenants.
- Export audit logs early. Retention may be short, and depends on your licence.

### On-premises and hybrid

- Isolate domain controllers, certificate services, federation and identity-sync servers from the rest
  of the network, and manage them only from clean machines.
- **Break the link between on-premises and cloud** if either side is compromised: stop identity sync
  and federation, and use cloud-only administrator accounts until both are clean.
- Hunt for service-ticket harvesting (Kerberoasting), directory replication from a machine that is not
  a domain controller, and unusual certificate enrolment.
- Look for forged or unsigned SAML sign-ins, and replace any VPN configuration or shared VPN secret
  that may have been stolen.
- Hunt for remote-access tools and tunnels. The FBI names WISP, vshell, AdaptixC2, Chisel and SoftEther.
- Find machines without endpoint protection: attackers look for them. Rotate local administrator
  passwords too, as attackers have read them from the directory (LAPS).
- If the directory was compromised, reset privileged and service accounts, and the KRBTGT account
  twice. Rebuild sync and federation servers instead of repairing them.

### AI services and your own agents

- Treat AI service keys like cloud keys: revoke, reissue, and set spending limits. Attackers use
  stolen ones to run their own agents at your expense, so check billing for spikes.
- Pause internal agents that can act on systems the attacker may have reached, and revoke their tokens.
- Attackers can plant instructions in logs, tickets, web pages and file names. If you use AI to
  triage the incident, give it read-only access, and have a person approve each action it proposes.

### Anything else

For operational technology, network appliances, data platforms or a system not listed here, answer
five questions:

1. Which identities can act on it, and how do I disable them?
2. How long do sessions and tokens last once an identity is disabled?
3. What secrets does it hold, and what else do they open?
4. How can I isolate it safely, and what stops working if I do?
5. Which log shows what the attacker did, and when does that log expire?

For operational technology, safety comes first: involve the plant operators before isolating anything.

## Evidence to keep

Follow [evidence handling](evidence.md), and collect these early:

- sign-in logs for **application and service identities**, which are often separate from user logs;
- identity audit logs: new credentials, consents, owners, roles and policy changes;
- cloud control-plane and data-access logs, including denied and dry-run calls;
- web, API, firewall and proxy logs with full request paths, user agents and exact times;
- web shells, probe files and scripts, with their hashes and timestamps;
- outbound connections, especially to webhook, file-sharing and AI model services.

Keep sub-second timestamps where you have them: the rhythm of the activity is evidence in itself.
Look back at least 90 days, since quiet spells can separate related bursts.

## Recover

Do not reopen until all of these are true:

- [ ] The way in is found and closed everywhere it exists, or the exposed system stays offline.
- [ ] Every credential the attacker could have read is replaced, and old tokens have expired.
- [ ] No unknown accounts, keys, applications, roles, devices or resources remain.
- [ ] Rebuilt systems come from clean sources and send logs to a place the attacker could not reach.
- [ ] Alerts exist for the behaviour seen, and someone is watching them out of hours.

Reopen in stages, most important services first. Expect the agents to come back and retry
everything they tried before. Keep heightened monitoring for at least 30 days, and tell legal early if
data may have been read ([notification obligations](communications.md#notification-obligations)).

## Prepare now

- [ ] **Pre-approve containment.** Name the actions that on-call staff, or automation, may take without
      asking: disable an identity, revoke sessions, isolate a host, take an application offline.
- [ ] **Know your tokens.** Record the lifetime and revocation method for each platform you run.
- [ ] **Map application identities:** owner, permissions, where the secret is stored, and what breaks if
      it is disabled for 90 minutes. Remove unused ones.
- [ ] **Shrink what is exposed.** Take forgotten sites, admin consoles and old API versions off the
      internet, and patch what remains quickly.
- [ ] **Detect tempo.** Alert on bursts of denied calls, rapid error-and-retry loops, and a new
      credential used within minutes of being created.
- [ ] **Plant decoys.** Fake credentials and admin pages that no one should touch give an early,
      reliable warning and waste the agents' time.
- [ ] **Rehearse at speed.** Run a tabletop in which the attacker reaches an administrator role within
      three hours, starting at night or on a weekend.

**In the ledger**, these incidents show the same weaknesses exploited at human speed:
[Capital One](https://cyber-incident-ledger.harshagv.me/incidents/2019-07-capital-one-cloud-data-breach/)
(cloud credentials reached through a web application),
[ProxyLogon](https://cyber-incident-ledger.harshagv.me/incidents/2021-03-proxylogon-exchange-hafnium/)
(web shells that outlived the patch) and
[Snowflake customers](https://cyber-incident-ledger.harshagv.me/incidents/2024-06-snowflake-customer-data-theft-unc5537/)
(stolen credentials without MFA).

## Sources

**Primary source for containment and recovery**

- Microsoft Detection and Response Team (DART), Ron Arestia and Carly Sherrod,
  [*Containment and Recovery Operation Guidance in the Fight Against Agentic Intrusions*][dart],
  14 December 2026. Use it directly for step-by-step Entra ID, Azure and Microsoft 365 instructions.

**The frameworks and their use**

- Microsoft Threat Intelligence, [*What defenders need to know about ARTEX*][artex], 25 November 2026.
- Google Threat Intelligence Group and Mandiant,
  [*ARTEX and Friends: Enter Agentic Offensive Frameworks*][gtig], 31 October 2026.
- Palo Alto Networks Unit 42, [report on attacks using CAIRN][cairn], and
  [*Tactical Defense Against Agentic Offensive Frameworks*][unit42-defense], December 2026.
- Cloud Security Alliance, [*AntiFox in the Wild*][antifox], 12 November 2026, summarising Arctic Wolf's
  findings; and Arctic Wolf, [*Agentic Intrusions in the Wild*][arctic], 2 December 2026.
- Check Point, [report on HexStrike AI][hexstrike], 2025.

**Government advice**

- CISA, [*Defending Against Malicious Use of Agentic Offensive Frameworks*][cisa], November 2026.
- FBI, [public service announcement on AI-enabled attacks][fbi-psa], December 2026, and
  [FLASH: ARTEX threat overview][fbi-flash] (PDF), 13 November 2026.
- UK NCSC, [*Familiar weaknesses, exploited faster*][ncsc], 24 November 2026.

**Platform documentation**

- AWS, [revoking IAM role sessions][aws] and
  [disabling permissions for temporary credentials][aws-temp].
- Google Cloud, [responding to compromised credentials][gcp].
- Microsoft, [Conditional Access for workload identities][entra-wi].
- Kubernetes, [managing service accounts][k8s].
- Apple, [validating apps that connect to your server][app-attest]; Google,
  [Play Integrity API][play].
- OWASP, [API Security Top 10][owasp-api] and
  [Mobile Application Security Verification Standard][masvs].

This is a fast-moving subject. Sources were last checked on 22 December 2026.

[dart]: https://techcommunity.microsoft.com/blog/microsoft-defender-experts/containment-and-recovery-operation-guidance-in-the-fight-against-agentic-intrusi/4582026
[artex]: https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/
[gtig]: https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks
[cairn]: https://unit42.paloaltonetworks.com/cairn-framework-ai-autonomous-attacks/
[unit42-defense]: https://unit42.paloaltonetworks.com/defense-against-agentic-offensive-frameworks/
[antifox]: https://labs.cloudsecurityalliance.org/research/csa-research-note-antifox-agentic-cloud-intrusions-20261112/
[arctic]: https://arcticwolf.com/resources/blog/agentic-intrusions-in-the-wild/
[hexstrike]: https://blog.checkpoint.com/executive-insights/hexstrike-ai-when-llms-meet-zero-day-exploitation/
[cisa]: https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks
[fbi-psa]: https://www.ic3.gov/PSA/2026/PSA261205
[fbi-flash]: https://www.ic3.gov/CSA/2026/261113.pdf
[ncsc]: https://www.ncsc.gov.uk/blogs/familiar-weaknesses-exploited-faster-defending-against-agentic-cyber-attacks
[aws]: https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_revoke-sessions.html
[aws-temp]: https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_control-access_disable-perms.html
[gcp]: https://docs.cloud.google.com/docs/security/compromised-credentials
[entra-wi]: https://learn.microsoft.com/en-us/entra/identity/conditional-access/workload-identity
[k8s]: https://kubernetes.io/docs/reference/access-authn-authz/service-accounts-admin/
[app-attest]: https://developer.apple.com/documentation/devicecheck/validating-apps-that-connect-to-your-server
[play]: https://developer.android.com/google/play/integrity/overview
[owasp-api]: https://owasp.org/API-Security/editions/2023/en/0x11-t10/
[masvs]: https://mas.owasp.org/MASVS/
