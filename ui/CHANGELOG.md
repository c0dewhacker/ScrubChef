# Changelog

## [1.0.11](https://github.com/c0dewhacker/ScrubChef/compare/v1.0.10...v1.0.11) (2026-12-27)


### Bug Fixes

* **deps:** bump ctutils to 0.4.4 for RUSTSEC-2026-0385 ([6e231b7](https://github.com/c0dewhacker/ScrubChef/commit/6e231b76db186a04c31c9e64c2369041dc22520e))
* **deps:** bump ctutils to 0.4.4 for RUSTSEC-2026-0385 ([b1ddd5b](https://github.com/c0dewhacker/ScrubChef/commit/b1ddd5b5b14b8e42d2ab501f5176151197731080))
* **engine:** redact values that detectors missed or only partly covered ([bd99bde](https://github.com/c0dewhacker/ScrubChef/commit/bd99bdeed86bc0114b9a1c3265d8d9ee77c6d5f2))
* stop sensitive data getting through redaction and export ([a1d6065](https://github.com/c0dewhacker/ScrubChef/commit/a1d60650ee0913b27865f90f6fce9b59171d68dd))
* **ui:** block unsafe exports and show steps that did not run ([2a7da2b](https://github.com/c0dewhacker/ScrubChef/commit/2a7da2b8a85b1902255099b586cee2411e4a4874))

## [1.0.10](https://github.com/c0dewhacker/ScrubChef/compare/v1.0.9...v1.0.10) (2026-10-03)


### Bug Fixes

* engine correctness defects, add CI and Dependabot, update dependencies ([#13](https://github.com/c0dewhacker/ScrubChef/issues/13)) ([5cbfb01](https://github.com/c0dewhacker/ScrubChef/commit/5cbfb01976362162c684bd7227b9bbcc2576aeed))

## [1.0.9](https://github.com/c0dewhacker/ScrubChef/compare/v1.0.8...v1.0.9) (2026-04-29)


### Bug Fixes

* **ci:** switch to googleapis/release-please-action + add ui meta description ([a333305](https://github.com/c0dewhacker/ScrubChef/commit/a333305d287f8fae6133c41bcd0fbe9fd759fc83))
* **ui:** add meta description tag to index.html ([60c4607](https://github.com/c0dewhacker/ScrubChef/commit/60c46076f749ea8c4903de62ef5072bee8e06d98))

## [1.0.8](https://github.com/c0dewhacker/ScrubChef/compare/v1.0.7...v1.0.8) (2026-04-29)


### Bug Fixes

* **ui:** move logo.svg to src so Vite can import it ([78660c6](https://github.com/c0dewhacker/ScrubChef/commit/78660c6a24a438e2749d3e6a8f3320c3e7bb2e6a))
* **ui:** prevent XSS in sidecar HTML generator ([1b6339d](https://github.com/c0dewhacker/ScrubChef/commit/1b6339d38683205fe329e66a6fe9842d9d3f6001))
* **ui:** replace Google Fonts with self-hosted, tighten CSP ([bf63147](https://github.com/c0dewhacker/ScrubChef/commit/bf63147cabea4d54139beff29e079c6afbd129a2))
* **ui:** stale closure, error boundary, and quality fixes ([b747fa0](https://github.com/c0dewhacker/ScrubChef/commit/b747fa07d2f70ed9d54283a53f4f472fa83812c8))

## [1.0.7](https://github.com/c0dewhacker/ScrubChef/compare/ui-v1.0.6...ui-v1.0.7) (2026-04-29)


### Bug Fixes

* **ui:** move logo.svg to src so Vite can import it ([78660c6](https://github.com/c0dewhacker/ScrubChef/commit/78660c6a24a438e2749d3e6a8f3320c3e7bb2e6a))
* **ui:** prevent XSS in sidecar HTML generator ([1b6339d](https://github.com/c0dewhacker/ScrubChef/commit/1b6339d38683205fe329e66a6fe9842d9d3f6001))
* **ui:** replace Google Fonts with self-hosted, tighten CSP ([bf63147](https://github.com/c0dewhacker/ScrubChef/commit/bf63147cabea4d54139beff29e079c6afbd129a2))
* **ui:** stale closure, error boundary, and quality fixes ([b747fa0](https://github.com/c0dewhacker/ScrubChef/commit/b747fa07d2f70ed9d54283a53f4f472fa83812c8))
