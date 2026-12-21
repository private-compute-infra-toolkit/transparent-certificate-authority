# Changelog

All notable changes to this project will be documented in this file. See [commit-and-tag-version](https://github.com/absolute-version/commit-and-tag-version) for commit guidelines.

## 0.17.0 (2026-12-21)


### Features

* **auth:** add server-side AWS STS GetCallerIdentity authenticator
* **aws:** enforce AwsReferenceValues in verifier and service
* **cose:** parse digest, timestamp, user_data and add Nitro test
* **policy:** add AwsReferenceValues and sole-policy lookup
* **server:** add multi-scheme strategy dispatch to AuthInterceptor


### Dependencies

* **deps:** Replace cose-java with Jackson CBOR

## 0.16.0 (2026-12-08)


### Dependencies

* **deps:** Bump Oak for RFC 3161 TSA verification
* **deps:** Upgrade BC, Logback, AWS SDK, Tink


### Features

* Validate SPIFFE URI segments in SAN modifier


### Bug Fixes

* Omit empty excluded NameConstraints subtrees
* Use SecureRandom for X.509 serial numbers


### Documentation

* Update GEMINI.md with code-style decsions on nullability

## 0.15.0 (2026-11-25)


### Bug Fixes

* Backdate certificate notBefore for clock skew

## 0.14.0 (2026-11-09)


### Features

* cap active certificate MultiGauge tag cardinality
* update MBS submodule to 0.14.0 and support new MBS metrics

## 0.13.0 (2026-10-30)


### Features

* attach cross-signed certificates to issued chain


### Bug Fixes

* **adapters:** omit issuer DN and serial from AuthorityKeyIdentifier

## 0.12.0 (2026-10-08)


### Features

* bump Oak for multi-signature PublicEndorsement support


### Bug Fixes

* (server) set Armeria idle timeout to 65s to prevent ALB 502s

## 0.11.0 (2026-10-01)


### Features

* Update submodule MBS to 0.10.0

## 0.10.0 (2026-09-15)


### Features

* Adapt TCA to new MBS certificate reloader and domain ports
* Integrate MBS 0.9.0 and validate root certificate in healthcheck

## 0.9.0 (2026-09-07)


### Dependencies

* **deps:** Update api to release-0.6.0
* **deps:** Update container-tools to release-0.8.0
* **deps:** Update DevKit to release-3.11.0
* **deps:** Update Oak to 6125602 for new PES endorsement format


### Features

* add OIDC authentication latency timer
* Remove support for policy v1


### Bug Fixes

* **kokoro:** add retry logic to AMI building in build_ami.sh

## 0.8.0 (2026-07-24)


### Features

* Bypass global request aggregation decorator for /healthz route
* **metrics:** add OIDC and issuance sub-operation timing metrics
* **metrics:** add standard JVM, thread, and processor metrics
* Update root certificate validity to expire on 2027-02-02


### Documentation

* Rework README.md to a compehesive project overwiev

## 0.7.0 (2026-07-17)


### Features

* Update root certificate validity to expire on 2027-02-01

## 0.6.0 (2026-07-10)


### Dependencies

* **deps:** Update DevKit to release-3.10.0


### Features

* Change MBS metrics from counter to gauge
* Expose main certificate validity metric
* Remove support for legacy claim types
* Rename main certificate to root certificate in metrics
* Update root cert validity to 180 days
* use regex Oak verifier

## 0.5.0 (2026-06-30)


### Features

* Add custom metrics - certificate issuance by clientId
* Add metrics for failure cases
* Add missing processing status to metrics
* Add support for Policy v2 textproto parsing
* Add timeout for OidcDiscoveryFetcher.fetchJwksUri
* Copy policy/v1 related files as policy/v2 without modification
* Delegate processing from Event Loop to Blocking Pool
* Integrate MBS metrics
* Rename AuthorizationCounter to AuthenticationCounter
* represent name constraints polymorphically in domain model
* Update container-tools to fix enclave watcher resets
* Use TCA's trust domain to construct client's SPIFFE ID


### Bug Fixes

* Fix metric cloudwatch filter name
* **kokoro:** manually tag copied AMIs to bypass launch permission errors
* return 403 Forbidden on OIDC audience validation failure

## 0.4.0 (2026-06-25)


### Dependencies

* **deps:** Update DevKit to release-3.9.0


### Features

* Add metrics-exporter configuration
* Cache policy files fetched from s3 for 5 minutes
* Disable prometheus relabeling
* Propagate GOB commit and RAPID pipeline URLs to AMI tags
* Update container-tools
* Update MBS. Set SKI in root cert. Set cache-control on backup
* Use issuer cert's SKI as issued cert's AKI


### Bug Fixes

* map IncorrectEndorsementFormatException to INVALID_ARGUMENT

## 0.3.0 (2026-06-03)


### Features

* Dynamic OIDC audience binding validation
* feat: Add support for new claims .md location

## 0.2.0 (2026-05-29)


### Dependencies

* **deps:** Update DevKit to release-3.6.0
* **deps:** Update DevKit to release-3.7.0
* **deps:** Update DevKit to release-3.8.0


### Features

* add ServiceRegion annotation and bindings
* add TrustDomain annotation and provider
* Align SPIFFE ID publisher format for TCA client workloads
* Bump api, use certificate subject from policy
* enclave log forwarding to CloudWatch with FluentBit
* Introduce metrics module and endpoint
* Introduce Metrics module to support custom metrics
* issueCertificate returns complete cert chain
* Set spiffe ID in TCA root cert
* Update operator/ part of TCA's root cert spiffe_id
* Update publisher/ part of TCA's root cert spiffe_id


### Bug Fixes

* Bump submodule mbs to store root_cert as PEM format


### Documentation

* Update GEMINI.md according to jetski suggestions

## 0.1.0 (2026-05-13)


### Features

* Initial release
