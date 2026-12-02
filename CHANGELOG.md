# Changelog

## [2.36.0](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.35.0...v2.36.0) (2026-12-02)


### Features

* **validators:** enhance URL validation to support IPv6 ([c11ace6](https://github.com/HC-ONLINE/CiberWebScan/commit/c11ace6e7c374bd86dde1305be769dbc3ed1f94e))
* **validators:** enhance URL validation to support IPv6 and improve IP address checks ([02ff1ab](https://github.com/HC-ONLINE/CiberWebScan/commit/02ff1ab68a08a48cb39c9adc597038bbc8f1c83b))

## [2.35.0](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.34.0...v2.35.0) (2026-11-06)


### Features

* **api:** add scan admission control, deadlines and dedicated scan threadpool ([9c1b9d0](https://github.com/HC-ONLINE/CiberWebScan/commit/9c1b9d07075d21cb3dc5268e4108aff9285774c4))


### Bug Fixes

* **api:** keep download and cleanup scheduler work off the event loop ([efd45c7](https://github.com/HC-ONLINE/CiberWebScan/commit/efd45c71595320eca659d6e7993a1cb7ef5e8624))
* **api:** run scan routes through admission control instead of the shared threadpool ([8095fb8](https://github.com/HC-ONLINE/CiberWebScan/commit/8095fb8b3d6fdf962c633ab4c6bab8df432f01cb))
* **api:** stop blocking the event loop and bound scan concurrency (BUG-013) ([fb17699](https://github.com/HC-ONLINE/CiberWebScan/commit/fb17699432c45431f2290857e4a8044006afec01))


### Performance Improvements

* **client:** cache the shared SSL context to avoid repeated TLS setup ([f53e34b](https://github.com/HC-ONLINE/CiberWebScan/commit/f53e34ba291d86ed56c29ad085614e715bc898b0))


### Documentation

* **api:** document scan concurrency limits, 429/504 semantics and config fields ([01ee55f](https://github.com/HC-ONLINE/CiberWebScan/commit/01ee55ffe570dcc1af4883b888d04c5916f1011b))

## [2.34.0](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.33.0...v2.34.0) (2026-11-02)


### Features

* drop Python 3.10 support and bump filelock to 4.2.7 ([73988e4](https://github.com/HC-ONLINE/CiberWebScan/commit/73988e4c440e19d6c651d477da6f6bb26c6ec9e5))
* drop Python 3.10 support and bump filelock to 4.2.7 ([070f6e8](https://github.com/HC-ONLINE/CiberWebScan/commit/070f6e8ec342603e766daa9b322749eb9133832f))

## [2.33.0](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.32.3...v2.33.0) (2026-10-30)


### Features

* **cli:** display extracted forms ([8f29bbb](https://github.com/HC-ONLINE/CiberWebScan/commit/8f29bbb44eb8cb8c1dee7601a00f12a813e86ac6))
* **scraping:** enrich form extraction metadata ([01e3fd9](https://github.com/HC-ONLINE/CiberWebScan/commit/01e3fd9ee2ef1aeac686030a2cf854d6166b9c67))
* **scraping:** enrich form extraction metadata and display forms in CLI ([4a41ac7](https://github.com/HC-ONLINE/CiberWebScan/commit/4a41ac7e27447319ef9c6a396b2cff4405bbef3c))

## [2.32.3](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.32.2...v2.32.3) (2026-10-27)


### Documentation

* remove obsolete manual API test reference ([1a14c75](https://github.com/HC-ONLINE/CiberWebScan/commit/1a14c7595c6fe76c90c069ed89abe5d84a339954))

## [2.32.2](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.32.1...v2.32.2) (2026-10-24)


### Bug Fixes

* **scrape:** implement content policy to strip raw_html from results ([086f515](https://github.com/HC-ONLINE/CiberWebScan/commit/086f515e66886702d43d43c4034757ad5970038b))

## [2.32.1](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.32.0...v2.32.1) (2026-10-22)


### Bug Fixes

* **deps:** bump certifi, packaging and virtualenv to resolve Dependabot CVEs ([c29b611](https://github.com/HC-ONLINE/CiberWebScan/commit/c29b61130c7738273a24a8687db7512c6e5c24f5))
* **deps:** bump certifi, packaging and virtualenv to resolve Dependabot CVEs ([4fa4090](https://github.com/HC-ONLINE/CiberWebScan/commit/4fa4090867b64ec56ed625dc9aeb649ceb119f88))

## [2.32.0](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.31.5...v2.32.0) (2026-10-22)


### Features

* **client:** support SOCKS5 proxies via httpx[socks] ([4b89dae](https://github.com/HC-ONLINE/CiberWebScan/commit/4b89daeb639d6c1387376c0277078bf512e1e2d1))


### Bug Fixes

* **api:** block remote updates of protected config keys ([4b1e5e8](https://github.com/HC-ONLINE/CiberWebScan/commit/4b1e5e8ac390d69ca9c3de63911178acce97b2ee))
* **client:** enforce proxy policy at client and config boundaries ([0fe33e8](https://github.com/HC-ONLINE/CiberWebScan/commit/0fe33e8b439ba4f78640fc56dbc42e34e81de840))
* **scraping:** validate Chromium proxy and guard WebSocket routes ([525e209](https://github.com/HC-ONLINE/CiberWebScan/commit/525e209e8cd7aff121d9cc8f629a455855ef3534))
* **services:** report proxy SSRF blocks as validation errors ([a8b5ff6](https://github.com/HC-ONLINE/CiberWebScan/commit/a8b5ff6d557ed642df153dca583fc65a71ed3039))
* **ssrf:** block proxy-based SSRF bypass at every network boundary ([9b6d32d](https://github.com/HC-ONLINE/CiberWebScan/commit/9b6d32da7c37a0d23fd45f6b0adfa752a867438c))
* **ssrf:** classify proxy endpoints in the SSRF policy ([2f2026c](https://github.com/HC-ONLINE/CiberWebScan/commit/2f2026cb7f8b0f58d629e74b1ba663a4fd4901b3))


### Documentation

* document proxy SSRF policy and operator-only config ([1bc13eb](https://github.com/HC-ONLINE/CiberWebScan/commit/1bc13eb8096f09cc9931c7805491bc563047eb23))

## [2.31.5](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.31.4...v2.31.5) (2026-10-17)


### Bug Fixes

* **export:** neutralize formula-like cells in CSV output ([fa68d4d](https://github.com/HC-ONLINE/CiberWebScan/commit/fa68d4d9a5567a09dfbb910f6ee620f8fdbb8e18))
* **export:** neutralize formula-like cells in CSV output ([0ea1408](https://github.com/HC-ONLINE/CiberWebScan/commit/0ea140836a33f9673af69a3c16fa227debef2d05))

## [2.31.4](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.31.3...v2.31.4) (2026-10-17)


### Bug Fixes

* **download:** bound in-memory download registry and gate tokens when disabled ([370961c](https://github.com/HC-ONLINE/CiberWebScan/commit/370961cd2fdef9a022202497072efb655f038f44))
* **download:** bound in-memory download registry and gate tokens when disabled ([c113d28](https://github.com/HC-ONLINE/CiberWebScan/commit/c113d28dd8e4ae266e04c549edcf0540b172fcb7))

## [2.31.3](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.31.2...v2.31.3) (2026-10-16)


### Bug Fixes

* **api:** generate download filenames from the exported format ([07b203a](https://github.com/HC-ONLINE/CiberWebScan/commit/07b203a42b09d125de50c18eb74d0ff75e61dec4))
* **api:** generate download filenames from the exported format ([4b35c76](https://github.com/HC-ONLINE/CiberWebScan/commit/4b35c768cb869d781ec07e7f8758b59a71d19161))

## [2.31.2](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.31.1...v2.31.2) (2026-10-16)


### Bug Fixes

* **scrape:** improve error handling and response propagation for scraping failures ([378d377](https://github.com/HC-ONLINE/CiberWebScan/commit/378d37788ae18535319ec9c565c16138d7c2713b))
* **scrape:** improve error handling and response propagation for scraping failures ([3bfedc0](https://github.com/HC-ONLINE/CiberWebScan/commit/3bfedc0d83d82897e48c4ea37d3b032151276cfc))

## [2.31.1](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.31.0...v2.31.1) (2026-10-16)


### Bug Fixes

* **export:** ensure raw_html is excluded from JSON exports when include_raw is False ([dd869b3](https://github.com/HC-ONLINE/CiberWebScan/commit/dd869b3ccafc0f9f5dd31f987e76ad9cc10d616d))
* **export:** exclude raw_html from JSON exports when include_raw_html is false ([545d249](https://github.com/HC-ONLINE/CiberWebScan/commit/545d2498f2f32346efc59f041158289fb100ddd7))

## [2.31.0](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.30.1...v2.31.0) (2026-10-15)


### Features

* **api:** Add trusted_proxies setting for client identification ([005b03e](https://github.com/HC-ONLINE/CiberWebScan/commit/005b03ef929aad6564cc80c20563c6749834432e))


### Bug Fixes

* **api:** Resolve client identity only from trusted proxies ([cc7d054](https://github.com/HC-ONLINE/CiberWebScan/commit/cc7d054424dbfaa5236a0cde570eaa6ca3fc61ac))


### Documentation

* **api:** Document the trusted-proxy client identification policy ([69ba1f6](https://github.com/HC-ONLINE/CiberWebScan/commit/69ba1f658124ff8c1bc96793b7fe66854af81abe))

## [2.30.1](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.30.0...v2.30.1) (2026-10-15)


### Bug Fixes

* **download:** return reserved attempt on server failure ([bba3196](https://github.com/HC-ONLINE/CiberWebScan/commit/bba319633adf70d7b8c2d0aa48ace539e3ea5e45))
* **download:** return reserved attempt on server failure ([97fd1bd](https://github.com/HC-ONLINE/CiberWebScan/commit/97fd1bd10051dba34b2e7d1f011a30afe8fcedfc))

## [2.30.0](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.29.0...v2.30.0) (2026-10-14)


### Features

* add Python 3.14 support ([4e73068](https://github.com/HC-ONLINE/CiberWebScan/commit/4e73068e651910b5fb1b7615bd395325847f4d0b))
* add Python 3.14 support ([6171ca5](https://github.com/HC-ONLINE/CiberWebScan/commit/6171ca51576507e640e013a46d43498d0fca9733))
* implement network isolation for unit tests and add header analysis ([1cf4bc4](https://github.com/HC-ONLINE/CiberWebScan/commit/1cf4bc4d90c6945e9dc0243762693524cf7cac03))
* update CI workflow for Python 3.14 support and upgrade dependencies ([cb551af](https://github.com/HC-ONLINE/CiberWebScan/commit/cb551af5ccb4fa7db007249110fa3c02fe674bc3))

## [2.29.0](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.28.0...v2.29.0) (2026-10-13)


### Features

* **config:** add allow_local option for scraping and analysis configurations ([7c81ea8](https://github.com/HC-ONLINE/CiberWebScan/commit/7c81ea8a7e84fded149783de7a5819fd6e11ad04))
* **ssrf:** add comprehensive tests for SSRF request guard functionality ([8128fca](https://github.com/HC-ONLINE/CiberWebScan/commit/8128fcaf6ca1014a9ed8db85f2d45b81b5d8b689))
* **ssrf:** add SSRF guard and allow_local option to HTTP client ([fb4b7ee](https://github.com/HC-ONLINE/CiberWebScan/commit/fb4b7ee6ddf88729322dd532eb5f277a7f1b393c))
* **ssrf:** add SSRF guard tests for route handling and validation ([53e32fe](https://github.com/HC-ONLINE/CiberWebScan/commit/53e32fe310604ee115435e80542b7129bf21c4b7))
* **ssrf:** enforce shared SSRF validation policy across CLI and API paths ([c5b0489](https://github.com/HC-ONLINE/CiberWebScan/commit/c5b0489304e10166891cfdfac781fb45faa8bcb5))
* **ssrf:** enhance URL safety checks and improve robots.txt validation ([17ca7fc](https://github.com/HC-ONLINE/CiberWebScan/commit/17ca7fc81645860ec91da174952bcca9d9fea29d))
* **ssrf:** implement fake DNS resolver for unit tests to enhance SSRF validation ([db89cce](https://github.com/HC-ONLINE/CiberWebScan/commit/db89cce249ea823abcd2d2ec7c5ba2629cfc680e))
* **ssrf:** implement SSRF policy enforcement across services with allow_local option ([7be9c1d](https://github.com/HC-ONLINE/CiberWebScan/commit/7be9c1d853843e7a5653f7ae2f00028514f6a229))
* **ssrf:** implement SSRF protection policy with URL validation and DNS resolution ([e912e4c](https://github.com/HC-ONLINE/CiberWebScan/commit/e912e4ca0fc6cadd10f7b29956cb6089ed0b057b))
* **ssrf:** integrate allow_local option into Dynamic and Static Scraper for SSRF validation ([0d35ec7](https://github.com/HC-ONLINE/CiberWebScan/commit/0d35ec79aa5c15978e80501e382391b647321c03))


### Documentation

* **config:** document allow_local options for analysis and scraping ([9729d13](https://github.com/HC-ONLINE/CiberWebScan/commit/9729d137b3f62951e86cb79bf606d7fe5f3d570d))

## [2.28.0](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.27.0...v2.28.0) (2026-10-07)


### Features

* **logging:** enhance log identifier masking with HMAC-SHA256 and server secret management ([90a9bcd](https://github.com/HC-ONLINE/CiberWebScan/commit/90a9bcd058b05e6216b11a9df79143a2a286534b))


### Bug Fixes

* **api-auth:** clarify server_secret description for HMAC log obfuscation ([4affb4c](https://github.com/HC-ONLINE/CiberWebScan/commit/4affb4c41d9598b17b6306251ad0113a6f9fb48e))
* **auth:** improve server secret handling and update logging identifiers ([a5bfaff](https://github.com/HC-ONLINE/CiberWebScan/commit/a5bfaff3c234040f32ca854cfdc4c86d448d3024))
* **auth:** stable API key identity fixes permanent 401 on downloads ([4660f88](https://github.com/HC-ONLINE/CiberWebScan/commit/4660f88619ab49abaaab6f27c3d57d92af0adb8c))
* **config:** add API auth and download settings to environment and documentation ([bf4cf81](https://github.com/HC-ONLINE/CiberWebScan/commit/bf4cf812a216bdb4ffa44b23bc289b65cd9b2fc2))
* **download:** mask user identifiers in logs for enhanced security ([4eb715e](https://github.com/HC-ONLINE/CiberWebScan/commit/4eb715e305c52a38a683c1402363df1d6a744941))

## [2.27.0](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.26.0...v2.27.0) (2026-10-05)


### Features

* add Python 3.13 support ([5b21419](https://github.com/HC-ONLINE/CiberWebScan/commit/5b21419328cacd3d356dae054d32532b076e9915))
* add Python 3.13 support in classifiers ([c7e8811](https://github.com/HC-ONLINE/CiberWebScan/commit/c7e8811cd52be2b681ce8b5303ea1f247589a6f0))
* add Python 3.13 to CI workflow matrix ([bd40fe6](https://github.com/HC-ONLINE/CiberWebScan/commit/bd40fe64697a988fb41198f07ad7e14ecb374aae))
* update Dockerfile to use Python 3.13 for builder and runtime stages ([ba10f4a](https://github.com/HC-ONLINE/CiberWebScan/commit/ba10f4a38cec7c29ee4a7b0c3fe5f65ab0caf2de))
* update Python support to include version 3.13 in documentation and CI workflow ([3bfe8cc](https://github.com/HC-ONLINE/CiberWebScan/commit/3bfe8cca3291dc68821392d9cc68df1f310e2b93))

## [2.26.0](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.25.0...v2.26.0) (2026-10-05)


### Features

* **config:** enhance config service with path policy and normalization ([098d2a6](https://github.com/HC-ONLINE/CiberWebScan/commit/098d2a610848cf8837b83b868d75d32c6f07ee8e))
* **config:** update ConfigService initialization to use PathPolicy.LOCAL for consistent path handling ([0e0542f](https://github.com/HC-ONLINE/CiberWebScan/commit/0e0542fa51b087f587f9a77ca62eb2f1f8821f68))
* **tests:** add unit tests for config path resolution in CLI and API ([0b97faf](https://github.com/HC-ONLINE/CiberWebScan/commit/0b97faf8eb4cecb6dd44fe5f4f336aa1b7847a6e))
* **validators:** enhance file path validation with normalization and improved error reporting ([1f44053](https://github.com/HC-ONLINE/CiberWebScan/commit/1f44053cbb48f16cf50b29d9bb8f012d2a2618b8))


### Bug Fixes

* **config:** resolve config paths from CWD in CLI and sandbox them in the API ([dbc3fd2](https://github.com/HC-ONLINE/CiberWebScan/commit/dbc3fd256293726f45df533710eafc88015712ac))


### Documentation

* update API and CLI documentation for consistent path resolution rules ([68fbf73](https://github.com/HC-ONLINE/CiberWebScan/commit/68fbf73beeaa9d1bdd946cbd8d291bb191d877eb))

## [2.25.0](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.24.1...v2.25.0) (2026-10-02)


### Features

* **config:** add baseline_config method and enhance config service functionality ([6feca32](https://github.com/HC-ONLINE/CiberWebScan/commit/6feca323ac3af0debea0b530f7207046b7acc1c7))
* **config:** document runtime vs startup configuration changes in API and Configuration guides ([c14e24b](https://github.com/HC-ONLINE/CiberWebScan/commit/c14e24b647470b27a32eb26f35a146eba65e19e6))
* **config:** implement global config synchronization tests for ConfigService ([128df43](https://github.com/HC-ONLINE/CiberWebScan/commit/128df43679b0eb0027aed9d7521c875e861fd672))


### Bug Fixes

* **config:** synchronize API updates with the global runtime config ([df70445](https://github.com/HC-ONLINE/CiberWebScan/commit/df70445b22f3bcf9ebecb09b079e6ae81431d221))

## [2.24.1](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.24.0...v2.24.1) (2026-10-01)


### Bug Fixes

* **codeql:** add barrier model for validate_export_path_only ([ea3a76f](https://github.com/HC-ONLINE/CiberWebScan/commit/ea3a76fb5af3007e361da5311f5f519947689ac4))
* **codeql:** add barrier model for validate_export_path_only ([dc7f4fb](https://github.com/HC-ONLINE/CiberWebScan/commit/dc7f4fb1340b044e7a4850dd28a4912d1ab52709))

## [2.24.0](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.23.0...v2.24.0) (2026-10-01)


### Features

* **release:** add release configuration and manifest for versioning with uv.lock ([e607e33](https://github.com/HC-ONLINE/CiberWebScan/commit/e607e333b1e776cbe1603a3ee310f8f4455183d4))


### Bug Fixes

* **ci:** sync uv.lock and let release-please update it on every release ([23e664c](https://github.com/HC-ONLINE/CiberWebScan/commit/23e664c7254ad8095bce57516868980205db78d5))

## [2.23.0](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.22.0...v2.23.0) (2026-09-30)


### Features

* **codeql:** add custom CodeQL model and configuration for path security analysis ([6d547a1](https://github.com/HC-ONLINE/CiberWebScan/commit/6d547a15d4dbfa86286afa11b287dc6cabfe4b47))


### Bug Fixes

* **config:** remove print_warning and handle warnings as errors in config_load ([696ac72](https://github.com/HC-ONLINE/CiberWebScan/commit/696ac72e84a7c551ff8ee3330120f1faa0a5c77c))
* **pre-commit:** update pyright entry to use 'uv run' for execution ([c7370cb](https://github.com/HC-ONLINE/CiberWebScan/commit/c7370cb579db2f5ae9cbf06d907964f7e25cf453))
* **pre-commit:** update pytest entry to use 'uv run' for execution ([97ed90e](https://github.com/HC-ONLINE/CiberWebScan/commit/97ed90e1f001b3033be568e1c72c45680de9d558))

## [2.22.0](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.21.1...v2.22.0) (2026-09-17)


### Features

* **config:** add warnings handling to API response and CLI config load ([ea5005e](https://github.com/HC-ONLINE/CiberWebScan/commit/ea5005e8b0d78a33e91e1152592e1aceeed7805d))


### Bug Fixes

* **config:** handle validation errors in ConfigLoader and report warnings in ConfigService ([e3a3422](https://github.com/HC-ONLINE/CiberWebScan/commit/e3a34226b7cf5661ec330ef53011b4b3ccc40360))

## [2.21.1](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.21.0...v2.21.1) (2026-09-16)


### Bug Fixes

* **download:** replace asyncio lock with thread lock ([489a468](https://github.com/HC-ONLINE/CiberWebScan/commit/489a468271eeb8f518434d685bc2f0e554629415))
* **download:** replace asyncio lock with thread lock ([5410abf](https://github.com/HC-ONLINE/CiberWebScan/commit/5410abfd9e53ab79056eb5e7042681869a6ef156))

## [2.21.0](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.20.2...v2.21.0) (2026-09-14)


### Features

* **attacks:** add allow_local option for internal penetration testing ([a29ea21](https://github.com/HC-ONLINE/CiberWebScan/commit/a29ea21cb35737d316052fcf4afee9144ab33678))
* **config:** add allow_local option for attack profiles in configuration files ([b8c2a30](https://github.com/HC-ONLINE/CiberWebScan/commit/b8c2a30b9b0ec4377625f49e2b83cccd52fa7e49))
* **ssrf:** implement SSRF protection for local and private addresses ([6bc99b9](https://github.com/HC-ONLINE/CiberWebScan/commit/6bc99b92a43cdd6e89da50478f7f93d9e0da0807))
* **tests:** enable local attack configuration in CLI test environment ([ea26699](https://github.com/HC-ONLINE/CiberWebScan/commit/ea26699ed69516619a986b6497f54b9b1042d8d3))

## [2.20.2](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.20.1...v2.20.2) (2026-09-13)


### Bug Fixes

* **ssl:** enforce minimum TLS version to 1.2 for secure connections ([43644fe](https://github.com/HC-ONLINE/CiberWebScan/commit/43644fe6353f243767395c61cfb2c8b741e81a29))
* **ssl:** enforce minimum TLS version to 1.2 for secure connections ([f278f63](https://github.com/HC-ONLINE/CiberWebScan/commit/f278f63ca9fe68d61e9d8dafa0542d00aa7e604b))

## [2.20.1](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.20.0...v2.20.1) (2026-09-13)


### Bug Fixes

* **ssl:** resolve CodeQL [#12](https://github.com/HC-ONLINE/CiberWebScan/issues/12) insecure protocol alert ([e6ff95a](https://github.com/HC-ONLINE/CiberWebScan/commit/e6ff95a4f297cae7718b3bc6aa8cd5636155166e))
* **ssl:** resolve CodeQL [#12](https://github.com/HC-ONLINE/CiberWebScan/issues/12) insecure protocol alert ([fbeda97](https://github.com/HC-ONLINE/CiberWebScan/commit/fbeda9702049cde2ed69e04ade65c1cd9a89023f))

## [2.20.0](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.19.2...v2.20.0) (2026-09-13)


### Features

* **auth:** add server secret for HMAC key masking and auto-generate if missing ([71d93fe](https://github.com/HC-ONLINE/CiberWebScan/commit/71d93fe8ac71c2ca35b354bbaa933393b6dcc74e))
* **auth:** add server secret for HMAC log obfuscation ([9a87eb1](https://github.com/HC-ONLINE/CiberWebScan/commit/9a87eb11e305a2caed292fa0a84025b434fe92db))
* **auth:** enhance logging key masking with HMAC-SHA256 and add security note ([4c74cbc](https://github.com/HC-ONLINE/CiberWebScan/commit/4c74cbcefd31861a8ac8ad6fa4d0b508e8ddc16e))
* **auth:** mask API keys in logs to enhance security ([5017224](https://github.com/HC-ONLINE/CiberWebScan/commit/50172242eb7d9c3a77efd50822720182a620da30))
* **auth:** mask API keys in logs to enhance security ([75553c9](https://github.com/HC-ONLINE/CiberWebScan/commit/75553c90bfbe3ada6aa433be09527fad94dde45a))


### Bug Fixes

* **auth:** update comment for HMAC-SHA256 to use CodeQL annotation ([e025165](https://github.com/HC-ONLINE/CiberWebScan/commit/e02516573a595c061b79faa0a9c151af7c25b947))
* **auth:** update comment for HMAC-SHA256 to use CodeQL annotation ([13eaa5e](https://github.com/HC-ONLINE/CiberWebScan/commit/13eaa5e7a0c7a90ded058c9766c6569b76c03d1e))

## [2.19.2](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.19.1...v2.19.2) (2026-09-13)


### Documentation

* enhance AGENTS.md with additional test markers and usage guidelines ([9c76cf2](https://github.com/HC-ONLINE/CiberWebScan/commit/9c76cf26ff41c90482cfff57947337688906da3a))
* simplify class definitions in integration tests for clarity ([4015007](https://github.com/HC-ONLINE/CiberWebScan/commit/4015007e3de0c621868688fabbe0acf216c42b83))

## [2.19.1](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.19.0...v2.19.1) (2026-09-13)


### Bug Fixes

* **deps:** bump pyopenssl to 26.4.0 for cryptography 50 compatibility ([f5e889f](https://github.com/HC-ONLINE/CiberWebScan/commit/f5e889fbf277ec89993eb9417d5d6bf6596185f7))

## [2.19.0](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.18.2...v2.19.0) (2026-09-13)


### Features

* **api:** add export parameter to analyze request for optional output file path ([c25f77e](https://github.com/HC-ONLINE/CiberWebScan/commit/c25f77ee6adee55545e99b729b168295bed5cedc))
* **api:** add export path to QuickScanRequest and update quick scan endpoint ([7830b60](https://github.com/HC-ONLINE/CiberWebScan/commit/7830b60661123f9a873aceab17deead10407d1bd))

## [2.18.2](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.18.1...v2.18.2) (2026-09-12)


### Bug Fixes

* **api:** prevent event loop blocking in sync routes ([6abfc65](https://github.com/HC-ONLINE/CiberWebScan/commit/6abfc65530b3c3fbd582c9cb141b90e672d5b570))
* **api:** prevent event loop blocking in sync routes ([cdfd5e9](https://github.com/HC-ONLINE/CiberWebScan/commit/cdfd5e9387df78fbb8de839ee86e20e21043b755))

## [2.18.1](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.18.0...v2.18.1) (2026-09-10)


### Bug Fixes

* HTTPClient resource lifecycle management ([3c92fde](https://github.com/HC-ONLINE/CiberWebScan/commit/3c92fdeee2dd3a16b83ff1e9e40dbca32eb0fa4a))

## [2.18.0](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.17.0...v2.18.0) (2026-09-08)


### Features

* add path security utilities to prevent path traversal attacks ([4591056](https://github.com/HC-ONLINE/CiberWebScan/commit/459105621353cc842a1331a137d12ed8a4f276ac))
* add path validation mocks in unit tests to prevent path traversal attacks ([37b73db](https://github.com/HC-ONLINE/CiberWebScan/commit/37b73dbd32f88d7306e90873b1e151087709508c))
* enhance path validation to prevent path traversal attacks in services ([30237de](https://github.com/HC-ONLINE/CiberWebScan/commit/30237de7af6fff515d627e5e5be18ff41e8e6fa2))
* implement path validation to prevent path traversal attacks in payload loading ([514088c](https://github.com/HC-ONLINE/CiberWebScan/commit/514088c069b7edbfa3b9ecf7650dac8cd28b17c3))

## [2.17.0](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.16.0...v2.17.0) (2026-09-06)


### Features

* implement sensitive field masking in configuration management ([585a93e](https://github.com/HC-ONLINE/CiberWebScan/commit/585a93e3754fd31d89c4e50bb0461bc17ac83d67))
* implement sensitive field masking in configuration management ([d7150fd](https://github.com/HC-ONLINE/CiberWebScan/commit/d7150fd2538a0a0c3c3c34b3d9ee3389fbf7293b))


### Documentation

* add sensitive data masking section to configuration guide ([a72988a](https://github.com/HC-ONLINE/CiberWebScan/commit/a72988a5d21e5d89cb61728231de9b93339a397f))

## [2.16.0](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.15.2...v2.16.0) (2026-09-06)


### Features

* add configurable CORS settings to APIConfig ([0494e7e](https://github.com/HC-ONLINE/CiberWebScan/commit/0494e7ea2e5d96ad8672d8562a5c03f7586c680e))
* enhance CORS configuration with customizable options ([2313848](https://github.com/HC-ONLINE/CiberWebScan/commit/2313848cd24bdd30e40771afe8a21d8cac5b39b3))
* enhance CORS configuration with detailed setup instructions and examples ([521da13](https://github.com/HC-ONLINE/CiberWebScan/commit/521da13ac7e5a00292555e6098dfa0fa73610d73))

## [2.15.2](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.15.1...v2.15.2) (2026-09-04)


### Bug Fixes

* prevent potential UnboundLocalError in _export_attack_result ([caebd97](https://github.com/HC-ONLINE/CiberWebScan/commit/caebd97f2049d9fa5ccfe131682b545a586b7230))

## [2.15.1](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.15.0...v2.15.1) (2026-09-03)


### Bug Fixes

* add http_request parameter to enrich_response_with_token in analyze, attack, and scrape endpoints ([fed166f](https://github.com/HC-ONLINE/CiberWebScan/commit/fed166f5c4a64d55fe20af706b5d21b3b82fb4bf))
* correct download URL generation to use actual registered route ([edc5a3a](https://github.com/HC-ONLINE/CiberWebScan/commit/edc5a3af4f77fe11218d7f26bfce4c97037a100b))
* remove incorrect download_url field from DownloadTokenResponse model ([91f0f5a](https://github.com/HC-ONLINE/CiberWebScan/commit/91f0f5a34916fabce2139cfb0aa9da0386ade261))
* update DownloadTokenResponse to remove download_url and clarify expiration ([a0e2a38](https://github.com/HC-ONLINE/CiberWebScan/commit/a0e2a38306fc1f5a523b1d7a95cfabdcd9c1567e))
* update enrich_response_with_token to include download_url generation ([48a8e60](https://github.com/HC-ONLINE/CiberWebScan/commit/48a8e6002774057dc2281776f64ffc84e8694cc7))

## [2.15.0](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.14.0...v2.15.0) (2026-08-31)


### Features

* add click dependency for improved CLI functionality ([b2b745d](https://github.com/HC-ONLINE/CiberWebScan/commit/b2b745d331b0c7cef9bd773466bce6753204843a))
* add PowerShell support for shell completion ([4c97cb8](https://github.com/HC-ONLINE/CiberWebScan/commit/4c97cb8ddcec0fe35b0917f2a8bfca5a4bb6ec99))
* update documentation to include PowerShell support for shell completion ([ef29f29](https://github.com/HC-ONLINE/CiberWebScan/commit/ef29f29d105dc6393d268b186a1321f638d2ba23))


### Bug Fixes

* add validation for supported shells in completion script generation ([1a3fad7](https://github.com/HC-ONLINE/CiberWebScan/commit/1a3fad7a4bc4613acf1f4214c0bb360d72f8f263))

## [2.14.0](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.13.3...v2.14.0) (2026-08-31)


### Features

* add async runner utility for bridging sync and async contexts ([aa25bb3](https://github.com/HC-ONLINE/CiberWebScan/commit/aa25bb30373fbae83a0b0fd6e64aec91289fbe48))


### Bug Fixes

* replace direct asyncio calls with run_async utility in ScrapeService ([10104ec](https://github.com/HC-ONLINE/CiberWebScan/commit/10104ec6e459d12ed2a096251578c729a808fb4a))

## [2.13.3](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.13.2...v2.13.3) (2026-08-14)


### Bug Fixes

* change attack_target to synchronous and add app config usage ([2dc041b](https://github.com/HC-ONLINE/CiberWebScan/commit/2dc041bd1911e99ecd5fcbc9bff5675c02fe6dae))

## [2.13.2](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.13.1...v2.13.2) (2026-08-11)


### Bug Fixes

* resolve env var overrides against the config schema ([20c1660](https://github.com/HC-ONLINE/CiberWebScan/commit/20c16606bc4db37f58252de2b3677b3d223b79da))
* unwrap PEP 604 unions and reject whole-section env keys ([9d9856f](https://github.com/HC-ONLINE/CiberWebScan/commit/9d9856ff70fe78a171eb1ce7d865e800be233803))


### Documentation

* document env var mapping, unmappable vars and validation errors ([90959a0](https://github.com/HC-ONLINE/CiberWebScan/commit/90959a0e9a7e0200731cdc51db1e0f09105fcd29))

## [2.13.1](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.13.0...v2.13.1) (2026-08-11)


### Bug Fixes

* add cookies support to ScrapeService and AnalyzeService ([4a489ef](https://github.com/HC-ONLINE/CiberWebScan/commit/4a489ef10b6507b647b8269c1f66bd6c6eaaa93d))

## [2.13.0](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.12.0...v2.13.0) (2026-08-11)


### Features

* add command injection option to CLI and API attack commands ([0c8c407](https://github.com/HC-ONLINE/CiberWebScan/commit/0c8c407eab7181ec2842b307ead4c82b97df4b0c))
* add command injection payloads to attack models ([8d33942](https://github.com/HC-ONLINE/CiberWebScan/commit/8d33942547a9de5699fa8acb3b84375720b689d7))
* add command injection support to attack models and reports ([b09e19f](https://github.com/HC-ONLINE/CiberWebScan/commit/b09e19f85d97dfc33db847172addc301c9d73141))
* add command injection support to attack options and execution ([650a6e9](https://github.com/HC-ONLINE/CiberWebScan/commit/650a6e92e28124230d18c71f545b22afabc7cf9e))
* implement OS command injection detection and testing framework ([35e07e1](https://github.com/HC-ONLINE/CiberWebScan/commit/35e07e1986b2100a681215aaeb93662ee3384c19))


### Bug Fixes

* enhance command injection testing by preserving query parameters and building form data ([a766e27](https://github.com/HC-ONLINE/CiberWebScan/commit/a766e27a596ab4f34a85b833c273aac3f7f9c61a))
* enhance SQLi detection by adding MySQL error patterns and preserving query parameters ([b2c9566](https://github.com/HC-ONLINE/CiberWebScan/commit/b2c95668dff7dbcfc44bb8df0c0743b81fed7939))
* ensure URL-parameter requests carry original static params with one mutated parameter ([380e6e2](https://github.com/HC-ONLINE/CiberWebScan/commit/380e6e26981ec2ab6f8cac7727d7159319da2ae2))
* remove unnecessary default value for params in HTTP requests ([d6fdee6](https://github.com/HC-ONLINE/CiberWebScan/commit/d6fdee628f17303f8781d9eb6b0053413f969d90))


### Documentation

* docs: update documentation with OS command injection detection details ([c1bcafd](https://github.com/HC-ONLINE/CiberWebScan/commit/c1bcafd12fbdde6b85b602ec6f32e0d11a07d680))

## [2.12.0](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.11.2...v2.12.0) (2026-08-05)


### Features

* **tests:** add auth headers to analyze, attack, and scrape endpoint tests ([ad346e7](https://github.com/HC-ONLINE/CiberWebScan/commit/ad346e71f72fb59179670549c950f727b6e44059))
* **tests:** add integration tests for analyze, attack, export, and scrape endpoints ([05e4a76](https://github.com/HC-ONLINE/CiberWebScan/commit/05e4a765696e523b493dad8ed1215da77d401dcf))
* **tests:** add integration tests for API health and robustness ([9a02607](https://github.com/HC-ONLINE/CiberWebScan/commit/9a026073236ae9a0aa58886c57c20d0cd7ae342e))
* **tests:** add integration tests for auth and config endpoints, remove download endpoint tests ([14903a5](https://github.com/HC-ONLINE/CiberWebScan/commit/14903a50d8afbce58de1c8e99dafbc45f6434de9))

## [2.11.2](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.11.1...v2.11.2) (2026-08-04)


### Bug Fixes

* export missing api and quick commands from cli/commands/__init__.py ([edd6036](https://github.com/HC-ONLINE/CiberWebScan/commit/edd60367014059924946887d90b6ab945f931432))
* export missing api and quick commands from cli/commands/__init__.py ([6884590](https://github.com/HC-ONLINE/CiberWebScan/commit/6884590003134c35631e540fac74c5cd31be4298))

## [2.11.1](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.11.0...v2.11.1) (2026-08-04)


### Bug Fixes

* add missing rom __future__ import annotations to all __init__.p… ([298c347](https://github.com/HC-ONLINE/CiberWebScan/commit/298c347d0db9ca549f465610953af93f4fb2f3de))
* add missing rom __future__ import annotations to all __init__.py, http_client.py, and conftest files ([209890a](https://github.com/HC-ONLINE/CiberWebScan/commit/209890ace878fa593caaa51f213ca8a776f2d0fa))

## [2.11.0](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.10.0...v2.11.0) (2026-08-04)


### Features

* **forms:** enhance form extraction with additional attributes and n… ([0a2e830](https://github.com/HC-ONLINE/CiberWebScan/commit/0a2e83087904c6c371fa87a5454fd032bc31736e))
* **forms:** enhance form extraction with additional attributes and normalization ([4ceb660](https://github.com/HC-ONLINE/CiberWebScan/commit/4ceb660c9a1ba4f1538e5d328b27646d33bc3397))

## [2.10.0](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.9.0...v2.10.0) (2026-08-04)


### Features

* **scraping:** add option to extract HTML forms and their fields ([3f595f9](https://github.com/HC-ONLINE/CiberWebScan/commit/3f595f96b8cce29e579d725b4f038b524f7b3bc3))
* **scraping:** add option to extract HTML forms and their fields ([2ca65b3](https://github.com/HC-ONLINE/CiberWebScan/commit/2ca65b367a3b4f60771e0c4d351896538349572c))

## [2.9.0](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.8.0...v2.9.0) (2026-08-04)


### Features

* **analyzer:** add CDN/PaaS detection to HTML content analysis ([0b6215a](https://github.com/HC-ONLINE/CiberWebScan/commit/0b6215a01194c65b67f7806770004b324a957f7d))
* **analyzer:** add CDN/PaaS signatures handling in technology fingerprinting ([b03d376](https://github.com/HC-ONLINE/CiberWebScan/commit/b03d376d3d9b4fb7cf4eb00022f0f4945b356040))
* **analyzer:** detect backend languages from HTTP headers ([87faa1d](https://github.com/HC-ONLINE/CiberWebScan/commit/87faa1d545cc13340a4be90a5127717874e9464a))
* **analyzer:** load CDN/PaaS signatures from technology signatures file ([215fe8c](https://github.com/HC-ONLINE/CiberWebScan/commit/215fe8c598f443c640bbfea6387c8130dd0c2abe))

## [2.8.0](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.7.5...v2.8.0) (2026-08-04)


### Features

* add subdomain enumeration support to attack service and quick service ([f074a71](https://github.com/HC-ONLINE/CiberWebScan/commit/f074a71b80d9913fa34e00aca9017faf1423db48))
* add subdomain enumeration support to configuration, CLI, API, and documentation ([60c1972](https://github.com/HC-ONLINE/CiberWebScan/commit/60c1972c234402ffe63e1b200de2553a8c47abe9))
* add subdomain findings to CSV and HTML export reports ([c6def40](https://github.com/HC-ONLINE/CiberWebScan/commit/c6def4016f5f9d7243a25e3e7c6b94975f1d3832))
* add subdomain option to attack command and API endpoint ([311bc4f](https://github.com/HC-ONLINE/CiberWebScan/commit/311bc4fd01fc89c97d9b518b710c263a53927326))
* add subdomain options to AttackRequest and AttackConfig models ([9f4d9bd](https://github.com/HC-ONLINE/CiberWebScan/commit/9f4d9bdbe076050faf33a7c212d20325abb7b220))
* add subdomain payloads for enumeration tests ([2b2dc89](https://github.com/HC-ONLINE/CiberWebScan/commit/2b2dc8920f05c63baa743ae15d9a7e0b7f10b35d))
* add subdomain payloads to attack configurations ([5fdf9db](https://github.com/HC-ONLINE/CiberWebScan/commit/5fdf9dbf4c64aeae4455f0085f0b7134681e2acb))
* implement subdomain enumeration engine with DNS brute force ([d7b3d62](https://github.com/HC-ONLINE/CiberWebScan/commit/d7b3d62354c20899f8026b9d9c24fe35540e4945))


### Bug Fixes

* validate at least one attack type is specified before applying config defaults ([913696e](https://github.com/HC-ONLINE/CiberWebScan/commit/913696ebad59fe6299b892e71d502569d5668eb5))

## [2.7.5](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.7.4...v2.7.5) (2026-07-31)


### Bug Fixes

* improve CDN URL normalization and version extraction ([3ad02bb](https://github.com/HC-ONLINE/CiberWebScan/commit/3ad02bb8ec4dd1f583e7e9ca6246f4aeb47d0a19))
* improve CDN URL normalization and version extraction ([7d02e0d](https://github.com/HC-ONLINE/CiberWebScan/commit/7d02e0d51ab264431e73e576797dde1cd3a46e0c))

## [2.7.4](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.7.3...v2.7.4) (2026-07-31)


### Bug Fixes

* use detected version for CVE lookup filtering ([81505b8](https://github.com/HC-ONLINE/CiberWebScan/commit/81505b826c6d4b69fcbbbedd71ea24cfd4e5cdfd))
* use detected version for CVE lookup filtering ([1b6756f](https://github.com/HC-ONLINE/CiberWebScan/commit/1b6756fbc23b7042dc4d5f960ad786b849c46ed2))

## [2.7.3](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.7.2...v2.7.3) (2026-07-30)


### Bug Fixes

* add network options to scrape command and service ([0a0ea27](https://github.com/HC-ONLINE/CiberWebScan/commit/0a0ea27eee0411ded8319c0a714d4f5d0031225d))

## [2.7.2](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.7.1...v2.7.2) (2026-07-29)


### Bug Fixes

* exclude integration tests from pytest run in CI workflow ([703c1c0](https://github.com/HC-ONLINE/CiberWebScan/commit/703c1c0ace2dd993ac63209948fcbd8b16e890aa))

## [2.7.1](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.7.0...v2.7.1) (2026-07-29)


### Bug Fixes

* enhance mock result in dynamic scraping tests to include title, links, images, forms, and scripts ([9f0deec](https://github.com/HC-ONLINE/CiberWebScan/commit/9f0deec02574887be2461300a3822409e8d04e05))

## [2.7.0](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.6.3...v2.7.0) (2026-07-29)


### Features

* add form and script extraction functions to the scraper ([b0f0632](https://github.com/HC-ONLINE/CiberWebScan/commit/b0f0632e2e190021c1b5e18d769b9c4682162825))


### Bug Fixes

* add extraction of metadata, links, images, forms, and scripts in dynamic and static scrapers ([8a27596](https://github.com/HC-ONLINE/CiberWebScan/commit/8a27596bb4e6f0c015aefcaa55fa50fadbf7fa2d))
* enhance ScrapeResult to include detailed extraction of links, images, forms, and scripts ([1d217a8](https://github.com/HC-ONLINE/CiberWebScan/commit/1d217a831abbf239b24ed9ba3281d8fc1ac6274f))
* update changelog link in README ([2de61c0](https://github.com/HC-ONLINE/CiberWebScan/commit/2de61c07f671670a342fe88d8ec20a149843dc4c))

## [2.6.3](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.6.2...v2.6.3) (2026-07-29)


### Bug Fixes

* add missing attack fields to CSV and HTML exports ([85125e3](https://github.com/HC-ONLINE/CiberWebScan/commit/85125e3c515d5cca1bf1a6625e6789caa2486989))
* add missing attack fields to CSV and HTML exports ([47c9ef8](https://github.com/HC-ONLINE/CiberWebScan/commit/47c9ef8ba95b58ba385a457ee8293be64ae53367))

## [2.6.2](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.6.1...v2.6.2) (2026-07-29)


### Bug Fixes

* update severity indicators in attack results for better clarity ([80d2fd9](https://github.com/HC-ONLINE/CiberWebScan/commit/80d2fd9e4965cf4e27a104adaac8b9f02fe76e26))
* update severity indicators in attack results for better clarity ([ac53c70](https://github.com/HC-ONLINE/CiberWebScan/commit/ac53c70cd3806fc2b8b08ea4907e91c7c0eddc59))

## [2.6.1](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.6.0...v2.6.1) (2026-07-29)


### Bug Fixes

* ensure URL compatibility with urlparse in attack modules and tests ([5ce7fd2](https://github.com/HC-ONLINE/CiberWebScan/commit/5ce7fd219505643b0d9a569351c9a8f2f925d5b5))
* ensure URL compatibility with urlparse in attack modules and tests ([2f18447](https://github.com/HC-ONLINE/CiberWebScan/commit/2f18447532d085b8e1aa533685264e1ecbafecf5))

## [2.6.0](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.5.0...v2.6.0) (2026-07-28)


### Features

* add CSRF attack payloads for low, medium, and high severity levels ([982c55d](https://github.com/HC-ONLINE/CiberWebScan/commit/982c55dbf6005371bc083a09555c5b40cd5b4766))
* add CSRF detection configuration and model support ([1d949ca](https://github.com/HC-ONLINE/CiberWebScan/commit/1d949cac57e66bd3aaa87487606e41f8ac83be84))
* add CSRF detection module to core attack simulation ([aa479fb](https://github.com/HC-ONLINE/CiberWebScan/commit/aa479fbfa9d6c7b8fb9be02a6ef2b589a88081b6))
* add CSRF detection support to API, CLI, and configuration files ([ffaff77](https://github.com/HC-ONLINE/CiberWebScan/commit/ffaff77941a224833c34c9a6c613a43a93a851b6))
* add CSRF option to attack command and update attack target logic ([d19b8b5](https://github.com/HC-ONLINE/CiberWebScan/commit/d19b8b583db51ed0547321ae6cb37bc6892203d5))
* add tokenless CSRF detection support to attack service ([bf7a569](https://github.com/HC-ONLINE/CiberWebScan/commit/bf7a569ddb254736dc58962e68222a369590f169))
* disable CSRF attack option in CLI command environment variables ([1d46e4b](https://github.com/HC-ONLINE/CiberWebScan/commit/1d46e4b25ac97b04a40e172d587fc291e44ca5e1))
* implement CSRF vulnerability detection and testing framework ([303c9b7](https://github.com/HC-ONLINE/CiberWebScan/commit/303c9b7dd14988605ccea46ea83e8da3c4ca2f52))

## [2.5.0](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.4.1...v2.5.0) (2026-07-27)

### Features

- add adaptive AIMD rate control parameters to RateLimitConfig ([9b1fdc0](https://github.com/HC-ONLINE/CiberWebScan/commit/9b1fdc0e6588d629e7ce4d843354252caed90f18))
- add adaptive AIMD rate limiting configuration to profiles and documentation ([bcea793](https://github.com/HC-ONLINE/CiberWebScan/commit/bcea79370611f80f6283f0542d0bf6da9cd03824))
- add unit tests for adaptive rate limiting in RateLimiter class ([f61b6f5](https://github.com/HC-ONLINE/CiberWebScan/commit/f61b6f59efa7a0cd7c616f61f0bcd500158f8838))
- allow backoff_factor to be zero in RetryConfig and update related tests ([e597330](https://github.com/HC-ONLINE/CiberWebScan/commit/e597330ade57b025dfa922e2e41d977b3de071e1))
- implement AIMD adaptive rate limiting in RateLimiter class ([4874828](https://github.com/HC-ONLINE/CiberWebScan/commit/4874828520e704607947f284039319d57ba51697))

### Bug Fixes

- enforce minimum backoff factor of 0.1 in HTTPClient ([2dde9e0](https://github.com/HC-ONLINE/CiberWebScan/commit/2dde9e07e98ac6e0e8095cf2a1a6a7ef00f934cf))

## [2.4.1](https://github.com/HC-ONLINE/CiberWebScan/compare/v2.4.0...v2.4.1) (2026-07-26)

### features

- Shell completion command (`ciberwebscan completion`) for bash, zsh, and fish
  - `completion install` - Install completion scripts with auto-detected or explicit shell
  - `completion show` - Display generated completion script for manual inspection
  - `completion uninstall` - Remove installed completion scripts
- Uses Click's internal `shell_completion` module for dynamic script generation (stays synced with Click/Typer updates)
- Portable `~` paths in post-install instructions for dotfiles compatibility
- 31 unit tests for completion module

### Bug Fixes

- update CLI completion tests to use Typer's CliRunner ([6ffa074](https://github.com/HC-ONLINE/CiberWebScan/commit/6ffa074ce71499fae1e910aece0772913338e293))
- update CLI completion tests to use Typer's CliRunner ([8afebab](https://github.com/HC-ONLINE/CiberWebScan/commit/8afebab5e2adf97a00424ed2104dc29f7854ab8a))

## 2.4.0 - 2026-07-25

### Added

- Configuration profiles system with pre-configured YAML files for different use cases
- 4 built-in profiles in `examples/profiles/`:
  - `bugbounty.yaml` - Optimized for bug bounty programs (CVE enabled, moderate rate limit, XSS/SQLi attacks)
  - `pentest.yaml` - Full penetration testing configuration (all attacks, dynamic scraping, DEBUG logging)
  - `recon.yaml` - Passive reconnaissance only (SSL + fingerprint + headers, no CVE or attacks)
  - `stealth.yaml` - Low-profile scanning (0.5 req/s, static user-agent, minimal fingerprinting)
- Documentation for configuration profiles in `CONFIGURATION.md`
- Guide for creating custom profiles

## 2.3.0 - 2026-07-25

### Added

- HTML export format for visual security reports with embedded CSS (dark theme)
- `HTMLExporter` class with professional report layout:
  - Risk score cards with color-coded severity
  - SSL/TLS analysis section with grade badge
  - Technology fingerprint grid
  - Security headers table with score
  - CVE findings table with CVSS scores
  - Attack simulation results with evidence and remediation
  - Scraping results (links, forms, scripts)
- CLI support: `--format html` on all export-capable commands
- API support: `export_format: "html"` on analyze, scrape, attack, and quick endpoints
- Auto-detection of `.html` extension in export path
- `export_to_html()` convenience function
- 49 unit tests for HTML exporter

## 2.2.0 - 2026-07-23

### Added

- Quick scan service (`QuickService`) for combined analysis + attacks + scraping
- Preset-based scanning with three levels:
  - `low` - SSL, fingerprint, headers (no attacks, no CVEs)
  - `medium` - Analysis + moderate attacks (XSS, SQLi) - requires consent
  - `high` - Full analysis + all attacks + CVEs - requires consent
- CLI command `ciberwebscan quick scan <URL>` with preset support
- API endpoint `POST /api/quick/scan` for combined scans via REST
- API endpoint `GET /api/quick/presets` to list available presets
- Scraping integration in quick scan via `--selector` / `--dynamic` options

## 2.1.0 - 2026-04-29

### Added

- Complete REST API implementation with FastAPI framework (now in Beta)
- Authentication module with API key-based security and management endpoints
- Full API endpoint suite:
  - `/api/analyze` - Security analysis with detailed options
  - `/api/attack` - URL attack testing with configurable payloads
  - `/api/scrape` - Single and batch URL scraping endpoints
  - `/api/download` - Token-based file download system with automatic cleanup
  - `/api/config` - Configuration management endpoints
  - `/health` and `/health/ready` - Health check endpoints
- Request logging and rate limiting middleware
- Download token generation and validation system with configurable expiration
- Enhanced request/response models with export options and validation
- DownloadCleanupScheduler for managing expired download tokens
- Comprehensive API endpoint unit tests and integration tests
- API command in CLI for server management
- Enhanced documentation with API usage guides and beta status indicators
- FastAPI and python-multipart dependencies for API functionality
- Improved CI/CD workflow for full test coverage with both dev and api dependencies

### Changed

- Updated APIResponse model with download token and URL fields
- Improved error handling across API endpoints
- Enhanced request models with new validation fields
- Updated health check endpoints to use HealthCheckResponse model
- Refactored configuration system to support API settings
- Optimized pre-commit configuration to include FastAPI checks

### Fixed

- Fixed timestamp field to use timezone-aware datetime in API responses
- Improved async/sync context handling in services
- Better input validation across API endpoints

### Known Issues

- REST API is in Beta - expect potential breaking changes
- Some advanced API features may still be under development
- Download tokens are stored in memory (production should use persistent storage)

## 2.0.0 - 2026-02-12

### Added

- Complete refactor of the codebase for improved architecture
- Enhanced CLI with comprehensive commands for analysis, scraping, and attacks
- Core security analysis modules (SSL, fingerprinting, headers, CVE lookup)
- Web scraping capabilities (static and dynamic)
- Ethical penetration testing framework (XSS, SQLi, path traversal, enumeration)
- Flexible export system (JSON, CSV, JSONL)
- Centralized configuration management
- REST API foundation (health endpoints, analysis, scraping) in development
- Comprehensive test suite
- Professional documentation structure

### Changed

- Major version bump from 0.5 to 2.0.0 due to complete rewrite
- Improved error handling and logging
- Enhanced user experience with better CLI output
- Updated dependencies to latest versions

### Fixed

- Resolved numerous issues from previous version
- Improved stability and performance
- Better input validation and security

### Known Issues

- REST API is in development and not publicly available
- Some advanced features are still under development
- Beta status: expect some instability

## 0.5.0 - 2025-09-20 previus version

Initial release with basic functionality. This version had significant issues that led to the complete rewrite in v2.0.0.
