# Changelog

All notable changes to this project will be documented in this file. See [commit-and-tag-version](https://github.com/absolute-version/commit-and-tag-version) for commit guidelines.

## 0.14.0 (2026-12-10)


### Features

* **tca:** Add AwsAttestationUserData proto
* **tca:** Add AwsReferenceValues to policy v2

## 0.13.0 (2026-12-07)


### Features

* **krs:** Add SecretStoreService API to pcit/api


### Documentation

* **krs:** Document AAD and expiration validation

## 0.12.0 (2026-12-03)


### Features

* **krs:** Add expiration_time to ReleasePolicy

## 0.11.0 (2026-10-26)


### Features

* **krs:** add Key Recovery Service v1 proto API

## 0.10.0 (2026-10-07)


### Features

* **mbs:** add CertificatesConfig schema for root cert rotations

## 0.9.0 (2026-10-07)


### Features

* **pes:** make time_stamp_token repeated in endorsement.proto

## 0.8.0 (2026-09-29)

## 0.7.0 (2026-09-03)


### Features

* **pes:** Add TimestampToken to Signature in endorsement.proto

## 0.6.0 (2026-08-10)


### Dependencies

* **deps:** Update DevKit to release-3.10.0
* **deps:** Update DevKit to release-3.11.0


### Features

* Remove definition of TCA policy v1

## 0.5.0 (2026-06-26)


### Dependencies

* **deps:** Update DevKit to release-3.9.0

## 0.4.0 (2026-06-16)


### Dependencies

* **deps:** Update DevKit to release-3.8.0


### Features

* Create tca/policy/v2/ by copying tca/policy/v1/
* Rework tca/policy/v2/ NameConstraints to support DNS names
* Rework trust_domain, operator to operator_domain, operator_role

## 0.3.0 (2026-05-27)


### Dependencies

* **deps:** Update DevKit to release-3.6.0
* **deps:** Update DevKit to release-3.7.0


### Features

* Add certificate subject field to the policy

## 0.2.0 (2026-04-28)


### Dependencies

* **deps:** Update DevKit to release-3.4.0
* **deps:** Update DevKit to release-3.5.0


### Features

* Add issuer and subject as a part of publisher policy
* Enable devkit/gitlinks check during pre-commit


### Documentation

* fix readme typo

## 0.1.0 (2026-03-10)


### Features

* Initial release
