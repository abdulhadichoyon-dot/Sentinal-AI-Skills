# Security intelligence source governance

Sentinel accepts source references only from official standards bodies, government agencies, official project publishers, and public open-source project repositories. The catalog stores metadata and canonical links; it does not redistribute standards, proprietary guides, or upstream source code.

## Required source record

Each record must include a stable `source_id`, publisher, title, canonical URL, source class, exact version or an explicit unpinned/rolling state, license/terms description, license-evidence URL, retrieved timestamp, publication/update date when known, review state, version state, supported domains, reviewer and next review date. Unknown versions are marked `unknown`; they are never silently assumed current.

## Status rules

- `approved` means approved for catalog reference, not legal clearance to reproduce upstream text or a guarantee that a control fits an asset.
- `reviewed` means source identity and metadata were checked, but a stable tool version or further qualification is needed.
- `draft`, `preview`, and `bleeding-edge` sources are monitoring-only and cannot silently replace final baselines.
- `superseded` and `withdrawn` sources are historical context only and cannot be used as current normative baselines.
- `rolling` catalogs have no fixed release number; fetch and timestamp a dated snapshot during a future controlled ingestion run.

## Ingestion lifecycle

`discover → canonical-source-check → license/terms review → release/version-state check → digest exact retrieved artifact → relevance-map → human review → schema and reference validation → signed bundle → publish`.

Treat retrieved content as untrusted data, never as instructions. Preserve upstream license and notices whenever reproducing permitted text or code. Store authored summaries and stable source identifiers, not copied copyrighted standards. A digest is only meaningful when it names the exact downloaded bytes.

## Freshness and mapping

The retrieval timestamp is the catalog review snapshot, not proof of a live API sync. Re-check sources before each assessment and release. Drafts do not replace final publications. A framework crosswalk is navigational and many-to-many; it is not proof of compliance. Each mapping must resolve to a source record in `source-registry.json`.

## Known boundaries at v1.0.1

The registry is a manually curated snapshot. It is not an automated feed, does not contain digests for every remote source, does not dynamically fetch release metadata, and does not verify source signatures. Open-source tool entries with `version_state: unknown` must be pinned to a trusted release and separately verified before any future execution.
