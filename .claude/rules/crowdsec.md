---
paths:
  - "internal/alert/**"
  - "internal/crowdsecprofile/**"
  - ".github/workflows/crowdsec-it.yml"
---

# CrowdSec integration

## CrowdSec integration facts (verified against v1.8.1)

The profile semantics below (class filter, `on_success: break`, escalation formula and cap, allowlist, `duration_expr` float pitfall) are now backed by the integration test; the facts about database flush and the notification broker are still manual.

- LAPI profiles are skipped for alerts that already carry decisions. `ran` 0.3.x embedded a ban decision, so profile based escalation never ran for `custom/ran-*`. From 0.4.0 `ran` pushes alerts without decisions (`remediation: true`, `source.value` and `source.ip` set, class meta on the event) so profiles decide. The default profile then creates the decision with origin `crowdsec`.
- Profiles read the class with `Alert.Events[0].GetMeta("class")`. `Alert.GetMeta` reads only alert level meta.
- LAPI allowlists apply only to alerts without embedded decisions; an embedded decision stays ban-listed.
- `GetDecisionsCount` counts decision rows of alerts still stored in the database, including expired rows and rows removed with `cscli decisions delete`. The database flush at `db_config.flush.max_items` deletes alerts without an active decision, and those rows then drop out of the count, which lowers the escalation level. Size `max_items` and `max_age` so the history covers the longest escalation step.
- A profile `duration_expr` must produce a float for `Sprintf('%.0fh', ...)`. `min(168, 3 ^ n)` returns the int literal at the cap and `%.0f` then fails silently, falling back to the base duration. Use `min(168.0, ...)`. Capital `Min` does not compile and CrowdSec exits at startup. `crowdsec -t` only compiles the expression and does not catch the formatting issue.
- Alerts flagged `simulated: true` create a decision that the bouncer stream does not enforce and are not shared to the community blocklist; any other alert is shared, even without decisions.
- The plugin channel of the CrowdSec notification broker is unbuffered; bursts can drop notifications. This is not a `ran` problem.
