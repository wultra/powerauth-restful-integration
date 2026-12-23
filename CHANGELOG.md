# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).


## [Unreleased]

### Changed

- Updated Spring Boot to 4.2.x


## [2.3.0] - 2026-12-23

### Changed

- Allow empty `identityAttributes` in v4 `DIRECT`/`CUSTOM` activation; attribute validation is delegated to `CustomActivationProvider` [(#750)](https://github.com/wultra/powerauth-restful-integration/issues/750)


### Fixed

- Propagate OIDC token claims as activation additional data in v4 activation service [(#758)](https://github.com/wultra/powerauth-restful-integration/issues/758)
- Inaccurate temporary key and vault unlock descriptions in REST API documentation [(#745)](https://github.com/wultra/powerauth-restful-integration/issues/745)
- Missing request encryption annotation for activation rename endpoint [(#735)](https://github.com/wultra/powerauth-restful-integration/issues/735)
- Reject blank activation name in activation rename [(#739)](https://github.com/wultra/powerauth-restful-integration/issues/739)


## [2.2.0] - 2026-07-20

### Added

- Document error codes for mobile SDK [(#712)](https://github.com/wultra/powerauth-restful-integration/issues/712)
- Return unblock timestamp for activations [(#715)](https://github.com/wultra/powerauth-restful-integration/issues/715)
- Added secure configuration endpoints for the mobile SDK [(#714)](https://github.com/wultra/powerauth-restful-integration/issues/714)


### Changed

- Allow 1FA activation remove in v3 endpoint [(#684)](https://github.com/wultra/powerauth-restful-integration/issues/684)
- Migrate to Spring Boot 4 and Jackson 3 [(#705)](https://github.com/wultra/powerauth-restful-integration/issues/705)
- Update Spring Boot version [(#720)](https://github.com/wultra/powerauth-restful-integration/issues/720)


### Fixed

- Authentication token status should match authentication context [(#707)](https://github.com/wultra/powerauth-restful-integration/issues/707)
- Register Lombok annotation processor [(#709)](https://github.com/wultra/powerauth-restful-integration/issues/709)

[unreleased]: https://github.com/wultra/powerauth-restful-integration/compare/2.3.0...HEAD
[2.3.0]: https://github.com/wultra/powerauth-restful-integration/compare/2.2.0...2.3.0
[2.2.0]: https://github.com/wultra/powerauth-restful-integration/compare/2.1.1...2.2.0
