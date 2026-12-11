# HostHunt Sigma-Subset Specification

HostHunt implements a focused, auditable subset of the Sigma rule specification (`hosthunt/detect/sigma.py`). It is intentionally **not** a full Sigma compiler/transpiler.

## Supported Features

- **Rule Metadata**:
  - `id`, `title`, `status`, `level` (`low`, `medium`, `high`, `critical`), `description`
  - `tags`: ATT&CK technique extraction from `attack.tXXXX` and `attack.tXXXX.XXX` tags
  - `falsepositives`: list of analyst false-positive guidance notes
- **Field Matching & Modifiers**:
  - Default (no modifier): case-insensitive exact match (numeric equality for integer fields such as `EventID` and `DestinationPort`)
  - `|contains`: case-insensitive substring match
  - `|startswith`: case-insensitive prefix match
  - `|endswith`: case-insensitive suffix match
  - `|re`: Python `re.search` with `re.IGNORECASE`
  - `|all`: combined with any modifier (or default) to require all values in a list to match instead of OR
- **Selection Structures**:
  - Dictionary of field expressions (logical `AND` across fields)
  - List of dictionaries (logical `OR` across dictionaries)
  - Lists of values under a field (logical `OR` by default, or `AND` with `|all`)
  - `null` matching for empty/missing fields
- **Condition Grammar**:
  - Selection references (`selection`, `filter_private`, etc.)
  - Boolean operators: `and`, `or`, `not`
  - Parentheses: `( ... )`
  - Quantifiers: `1 of <glob_pattern>`, `all of <glob_pattern>`, `1 of them`, `all of them`
- **Field Aliases**:
  - Supports both normalized snake_case fields (`event_id`, `image`, `command_line`, `target_object`, `dest_ip`, etc.) and Sysmon PascalCase names (`EventID`, `Image`, `ParentImage`, `CommandLine`, `TargetImage`, `GrantedAccess`, `TargetObject`, `TargetFilename`, `Details`, `DestinationIp`, `DestinationPort`, `DestinationHostname`, `Hashes`, `MD5`, `SHA1`, `SHA256`, `User`).

## Unsupported Sigma Features (Out of Scope)

- Near / temporal aggregation conditions (`| near`, `timeframe`, `count() > N`) — handled instead by `hosthunt/triage/correlator.py`
- Pipe-chained transformations (`|base64`, `|base64offset`, `|utf16le`, `|windash`) — PowerShell UTF-16LE Base64 decoding is handled natively by `hosthunt/detect/decoder.py`
- CIDR modifier (`|cidr`) — IP range exclusions in YAML use `|startswith` and `|re`, while `hosthunt/enrich/extractor.py` uses Python's `ipaddress` module
- Sigma `logsource` product/service routing and backend field-mapping pipelines
