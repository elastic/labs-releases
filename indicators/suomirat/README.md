# SUOMIRAT indicators

This directory contains domain indicators associated with SUOMIRAT, a Rust backdoor distributed through ClickFix lures via KongTuke.

The indicators support the Elastic Security Labs research article [SUOMIRAT: Meet the Rust backdoor distributed via KongTuke with worm capabilities](https://www.elastic.co/security-labs/threat-command/suomirat-rust-backdoor-clickfix-kongtuke).

## Files

| File | Description |
| --- | --- |
| [`dga_domains.csv`](dga_domains.csv) | Defanged domain indicators associated with SUOMIRAT's DGA. |

## Domain research

These domains were generated using the embedded DGA algorithm from sample ([c8bd6be6e00ad33f3e8247e3464aafdbd5dd7797ec79bfa2d7c44f71648cefed](https://www.virustotal.com/gui/file/c8bd6be6e00ad33f3e8247e3464aafdbd5dd7797ec79bfa2d7c44f71648cefed)). 

These indicators represent a point-in-time research snapshot. Infrastructure may change, and indicators should be evaluated alongside additional context before use. 
- The `sample_time_utc` field in `dga_domains.csv` identifies the UTC reference time used to generate the candidate list
- The field `candidate_order` records each domain's position in the candidate list (1-6)
- The field `window_role` indicates whether the domain belongs to the current, previous, or next 48-hour generation window relative to that reference time
- Domains are defanged using `[.]` to prevent accidental navigation.
