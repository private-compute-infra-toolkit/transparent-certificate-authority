# Changelog

All notable changes to this project will be documented in this file. See [commit-and-tag-version](https://github.com/absolute-version/commit-and-tag-version) for commit guidelines.

## 1.0.0 (2026-12-16)


### Dependencies

* **deps:** Upgrade Bazel to 9.3.3


### Bug Fixes

* **proxy:** Add Rust loopback DNS forwarder
* **proxy:** Harden resolv.conf and curl test
* **proxy:** Route loopback DNS TCP in preload
* **proxy:** Synchronize Freelist and fix BasicBuffer bugs
* **proxy:** Wire DNS forwarder into proxify

## 0.9.0 (2026-09-14)


### Dependencies

* **deps:** Update DevKit to release-3.11.0

## 0.8.0 (2026-08-07)


### Dependencies

* **deps:** Update DevKit to release-3.10.0


### Features

* enable crowdstrike falcon on PCIT services


### Bug Fixes

* prevent transient failures during AMI cleanup

## 0.7.0 (2026-06-22)


### Features

* Removing not needed comment


### Bug Fixes

* **enclave:** resolve 10-minute systemd startup timeout in debug mode

## 0.6.0 (2026-06-18)


### Features

* Support dynamic extra tags in AMI build packer template

## 0.5.0 (2026-06-17)


### Dependencies

* **deps:** Update DevKit to release-3.9.0


### Features

* Tag AMIs with dynamic Git source repo URLs

## 0.4.0 (2026-06-11)


### Features

* Defer CloudWatch Agent configuration to boot time

## 0.3.0 (2026-06-10)


### Dependencies

* **deps:** Update DevKit to release-3.8.0


### Features

* Add metrics-exporter service
* enable logback shutdown hook

## 0.2.0 (2026-05-25)


### Dependencies

* **deps:** Update DevKit to release-3.6.0
* **deps:** Update DevKit to release-3.7.0


### Features

* add enclave bootstrap common script and config templates
* Fix issue with transferring big data packages

## 0.1.0 (2026-05-07)


### Features

* Initial release
