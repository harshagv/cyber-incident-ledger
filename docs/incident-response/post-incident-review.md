# Post-incident review and metrics

The review is where an incident turns into improvement. Hold one for every SEV1 and SEV2, for any
incident that broke a notification deadline or a process, and for near misses that could easily
have been worse.

## Blameless by design

People make reasonable decisions with the information and pressure they have at the time. A
review that hunts for someone to blame teaches everyone to hide problems; a blameless review
finds out why the system made the mistake easy, and fixes that. Say so at the start of every
review, and moderate firmly if it drifts.

Blameless does not mean consequence-free for deliberate misconduct, which is an HR matter handled
separately, outside the review.

## Running the review

**When:** within two weeks of closing a SEV1 and three weeks for a SEV2, while memories are fresh.

**Who:** the incident commander (usually as facilitator, or a neutral facilitator for large
incidents), the technical lead, the scribe, the main responders and system owners, and anyone
whose decisions shaped the response. Keep it small enough for candour.

**Before:** the commander circulates the [post-incident review](templates/post-incident-review.md)
template with the timeline pre-filled from the incident record, and asks participants to add
their observations.

**During (60–90 minutes):**

1. Restate the goal and the blameless ground rule.
2. Walk the timeline: what happened, what we knew at each point, what we decided and why.
3. Find the contributing factors: technical (the vulnerability, the missing control), detection
   (why we did not see it sooner), and response (what slowed us down). Keep asking "why" until you
   reach something you can change.
4. Agree what went well and should be kept.
5. Agree actions.

**After:** publish the review to the people who need it, file each action in the tracker, and
link everything from the incident record.

## Good actions

Each action has one owner, a due date, a priority, and a definition of done. Prefer actions that
change systems (a control, an alert, an automated check) over actions that ask people to try
harder. Track them to completion and report overdue actions to the executive sponsor; an
unfinished action is a known weakness.

## Metrics

Measure the programme to see whether it is improving and where to invest. Report quarterly, with
trends, and read every metric alongside the incidents behind it: a rise in reported incidents may
mean better detection, not more attacks.

| Metric | How to measure | What it tells you |
|--------|----------------|-------------------|
| **Incidents by severity and category** | Count of closed incidents per quarter | Where the risk is, and whether serious incidents are becoming rarer |
| **Time to detect** | Earliest evidence of compromise → detection | How long attackers go unseen; the most important measure of monitoring |
| **Time to acknowledge** | Report or alert → responder acknowledges | Whether on-call coverage works |
| **Time to contain** | Detection → containment confirmed | How quickly harm is stopped |
| **Time to recover** | Detection → normal service restored | Business impact and resilience |
| **Detection source** | Share of incidents found by our own monitoring, by staff, by third parties, or by the attacker | Lower outside discovery means better detection |
| **Notifications on time** | Share of required notifications made by their deadline | Compliance and readiness |
| **Review actions closed on time** | Share of review actions done by their due date | Whether lessons are actually learned |
| **Repeat incidents** | Incidents with the same root cause as an earlier one | Whether fixes work |

Use medians rather than means for times; one long incident distorts an average.
