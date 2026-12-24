# Changelog

## [0.35.1](https://github.com/fclairamb/ftpserverlib/compare/v0.35.0...v0.35.1) (2026-12-24)


### Bug Fixes

* **auth:** a new `USER` after a successful login now ends that login: commands that need one get `530` until the next `PASS` succeeds, instead of running with the previous user's driver, and the restart offset, pending rename and current directory no longer carry over, contributed and reported by [@emuskardin](https://github.com/emuskardin) ([#750](https://github.com/fclairamb/ftpserverlib/issues/750)) ([3742706](https://github.com/fclairamb/ftpserverlib/commit/37427063a67930fa6bfefd2a9cbe2adc087251dd))
* **server:** replies sent while a transfer is running (`ABOR`, `STAT`, …) can no longer interleave with the transfer's own replies or crash the server, contributed by [@lumpenop](https://github.com/lumpenop), reported by [@Aranyalma2](https://github.com/Aranyalma2) ([#744](https://github.com/fclairamb/ftpserverlib/issues/744)) ([1bfa67d](https://github.com/fclairamb/ftpserverlib/commit/1bfa67d1a396950de45bd4224472bd11e54fa82b))

## [0.35.0](https://github.com/fclairamb/ftpserverlib/compare/v0.34.0...v0.35.0) (2026-12-10)


### Features

* **transfer:** the new `TLSSessionReuse` setting (off by default) can require every TLS data connection to resume the TLS session of the client's control connection (RFC 4217, section 10.2, like vsftpd's `require_ssl_reuse`): a safer alternative to `IPMatchDisabled` for clients whose data connections come from another address. A data connection that doesn't resume gets `522`, contributed and requested by [@albince-mi](https://github.com/albince-mi) ([#731](https://github.com/fclairamb/ftpserverlib/issues/731)) ([ccb2371](https://github.com/fclairamb/ftpserverlib/commit/ccb2371c2fa52c9519acfe6222fac5f42add88e3))


### Bug Fixes

* **server:** `..` segments written with backslashes (`..\x`) are now cleaned from client paths, so a driver whose file system splits on `\` (Windows, `afero.NewBasePathFs`) can no longer be led outside its root ([#729](https://github.com/fclairamb/ftpserverlib/issues/729)) ([dbd2e9d](https://github.com/fclairamb/ftpserverlib/commit/dbd2e9d6e83ed2d6e80dc0e1c97f77feda86b8c4))
* **transfer:** a failed `PASV`/`EPSV` releases its passive port before sending the `421` reply, so a client that retries right away no longer finds the port still bound ([#738](https://github.com/fclairamb/ftpserverlib/issues/738)) ([657ec3f](https://github.com/fclairamb/ftpserverlib/commit/657ec3fa3fc5cb6b894ec3aecdb200ab0ce26760))
* **deps:** update `github.com/spf13/afero` to v1.16.1 and `golang.org/x/sys` to v0.51.0 ([#725](https://github.com/fclairamb/ftpserverlib/issues/725), [#727](https://github.com/fclairamb/ftpserverlib/issues/727), [#735](https://github.com/fclairamb/ftpserverlib/issues/735)) ([d364464](https://github.com/fclairamb/ftpserverlib/commit/d36446431cea2de6b048fe320248475a0b5ef204), [35e7082](https://github.com/fclairamb/ftpserverlib/commit/35e7082bf108ca6f57b161a2d06e952d7166e297), [9d457fc](https://github.com/fclairamb/ftpserverlib/commit/9d457fc5b9ca99e2c9a5bfe32eafe77e92f2874a))

## [0.34.0](https://github.com/fclairamb/ftpserverlib/compare/v0.33.3...v0.34.0) (2026-11-30)


### Features

* **server:** `MDTM <timestamp> <path>` (the legacy form some clients send instead of `MFMT`) sets a file's modification time when the new `EnableMDTMWrite` setting is on (off by default), contributed and reported by [@wpichler](https://github.com/wpichler) ([#723](https://github.com/fclairamb/ftpserverlib/issues/723)) ([fee7178](https://github.com/fclairamb/ftpserverlib/commit/fee717813a044ebe75e7aee040afd7d4ccad2d82))


### Bug Fixes

* **transfer:** a failed transfer now replies with the driver's own error instead of the library's `network error: error transferring data: …` wrapping, contributed by [@rndb8418](https://github.com/rndb8418) ([#713](https://github.com/fclairamb/ftpserverlib/issues/713)) ([d76426c](https://github.com/fclairamb/ftpserverlib/commit/d76426c0bb0ed45e6e330fdd7c1ab669d8687cfa))
* **transfer:** a pending passive data connection is aborted when the client disconnects or the server closes the session, instead of waiting for its timeout, contributed by [@rndb8418](https://github.com/rndb8418) ([#714](https://github.com/fclairamb/ftpserverlib/issues/714)) ([eaa314a](https://github.com/fclairamb/ftpserverlib/commit/eaa314a611e35e06425e24ff28f6a7d5c880bd2b))
* **server:** stopping the server releases its passive ports ([#716](https://github.com/fclairamb/ftpserverlib/issues/716)) ([16db9d3](https://github.com/fclairamb/ftpserverlib/commit/16db9d3344402261f007e5a6538767cb2ffeaecf))
* **tls:** a driver whose `GetTLSConfig` returns a nil config is treated as having no TLS: `AUTH` refuses with `550` and stays in clear text, and `PASV`/`PORT` answer `421` under `PROT P` ([5b286f3](https://github.com/fclairamb/ftpserverlib/commit/5b286f30de069276d5c63c62d0e65301454933a8))

## [0.33.3](https://github.com/fclairamb/ftpserverlib/compare/v0.33.2...v0.33.3) (2026-11-19)


### Bug Fixes

* **auth:** a refused login no longer keeps the driver `AuthUser` returned with its error, and commands pipelined after a refused `PASS`, a TLS refusal or `QUIT` are dropped instead of run, whatever the idle timeout ([#708](https://github.com/fclairamb/ftpserverlib/issues/708)) ([f8c18d6](https://github.com/fclairamb/ftpserverlib/commit/f8c18d617897dc73fb9eefadd3dab8f4fa31a6a9))
* **server:** `STAT <directory>` lines no longer start with a literal `%s` ([#711](https://github.com/fclairamb/ftpserverlib/issues/711)) ([c25e434](https://github.com/fclairamb/ftpserverlib/commit/c25e434d23804581fe2e1af7958fba1f3525e257))

## [0.33.2](https://github.com/fclairamb/ftpserverlib/compare/v0.33.1...v0.33.2) (2026-11-15)


### Bug Fixes

* **server:** `ClientContext.Close`, `RemoteAddr` and `LocalAddr` are now safe to call from another goroutine (data race with `QUIT`, refused logins and `AUTH TLS`) ([#706](https://github.com/fclairamb/ftpserverlib/issues/706)) ([c8e9016](https://github.com/fclairamb/ftpserverlib/commit/c8e9016d757d727a9a786e5e1eda29501c04443a))
* **transfer:** RETR, STOR, APPE, LIST, NLST and MLSD release the passive port when they fail before opening the data connection, so the next PASV/EPSV no longer gets `421` on a small port range; a second PASV in the same session now replaces the pending one ([#704](https://github.com/fclairamb/ftpserverlib/issues/704)) ([dd97893](https://github.com/fclairamb/ftpserverlib/commit/dd978936cd17093809582034eee15d9f0d9c3005))

## [0.33.1](https://github.com/fclairamb/ftpserverlib/compare/v0.33.0...v0.33.1) (2026-11-13)


### Bug Fixes

* **server:** multiplexed passive ports keep serving after a wrapper accept error ([#699](https://github.com/fclairamb/ftpserverlib/issues/699)) ([fa7185c](https://github.com/fclairamb/ftpserverlib/commit/fa7185c60458b46c0940928a50381f02c38da35e))
* **deps:** bump golang.org/x/sys to v0.50.0 ([#700](https://github.com/fclairamb/ftpserverlib/issues/700)) ([de6ea54](https://github.com/fclairamb/ftpserverlib/commit/de6ea54e405651fbf98ebe04ebd27ba9552951fb))

## [0.33.0](https://github.com/fclairamb/ftpserverlib/compare/v0.32.7...v0.33.0) (2026-11-05)


### Features

* **transfer:** support PROXY protocol and IPMatchDisabled with passive port multiplexing ([#694](https://github.com/fclairamb/ftpserverlib/issues/694)) ([aa330d0](https://github.com/fclairamb/ftpserverlib/commit/aa330d0ece6f1df06d3eb8ed1fc4a0ec088d9319))


### Bug Fixes

* **auth:** COMB self-append and PASS without USER ([#695](https://github.com/fclairamb/ftpserverlib/issues/695)) ([1637033](https://github.com/fclairamb/ftpserverlib/commit/16370336850c39fc92918f20f44ae0e72b0183ec))

## [0.32.7](https://github.com/fclairamb/ftpserverlib/compare/v0.32.6...v0.32.7) (2026-11-01)


### Bug Fixes

* **transfer:** fix passive port multiplexing races ([#692](https://github.com/fclairamb/ftpserverlib/issues/692)) ([e6c70f9](https://github.com/fclairamb/ftpserverlib/commit/e6c70f9a845631d11e9c9318435518f9c19c4112))

## [0.32.6](https://github.com/fclairamb/ftpserverlib/compare/v0.32.5...v0.32.6) (2026-10-30)


### Bug Fixes

* **server:** close passive data-connection hijack and leak paths, redact PASS, harden path and SITE CHMOD ([#686](https://github.com/fclairamb/ftpserverlib/issues/686)) ([e6cf483](https://github.com/fclairamb/ftpserverlib/commit/e6cf483f24f7bbd8a9f661082e5f371ef676ca22))

## [0.32.5](https://github.com/fclairamb/ftpserverlib/compare/v0.32.4...v0.32.5) (2026-10-30)


### Bug Fixes

* check the protection of the data connection in TransferOpen ([#685](https://github.com/fclairamb/ftpserverlib/issues/685)) ([c7715c4](https://github.com/fclairamb/ftpserverlib/commit/c7715c43fa86f89eafaff414b36fed66ad436960))
* **deps:** update module golang.org/x/sys to v0.49.0 ([#682](https://github.com/fclairamb/ftpserverlib/issues/682)) ([1a86b65](https://github.com/fclairamb/ftpserverlib/commit/1a86b65cac18cc1671583071fe1e99e62d7c0512))
* update golang.org/x/sys to v0.48.0 and bump CI Go matrix to 1.26/1.27 ([#675](https://github.com/fclairamb/ftpserverlib/issues/675)) ([33fed17](https://github.com/fclairamb/ftpserverlib/commit/33fed17dcbe9cb93b929411847e166d510d8ee26))

## [0.32.4](https://github.com/fclairamb/ftpserverlib/compare/v0.32.3...v0.32.4) (2026-09-01)


### Bug Fixes

* **deps:** update module github.com/stretchr/testify to v1.12.0 ([#664](https://github.com/fclairamb/ftpserverlib/issues/664)) ([2adac1d](https://github.com/fclairamb/ftpserverlib/commit/2adac1dc69d677cd4a31a3a9bf901f81823d14bc))
* **deps:** update module github.com/stretchr/testify to v1.12.1 ([#667](https://github.com/fclairamb/ftpserverlib/issues/667)) ([56a4bb3](https://github.com/fclairamb/ftpserverlib/commit/56a4bb38dd1dd1c9591dc47a60df33201ab412cd))

## [0.32.3](https://github.com/fclairamb/ftpserverlib/compare/v0.32.2...v0.32.3) (2026-08-09)


### Bug Fixes

* allow REST in ASCII mode when ASCII conversion is disabled ([#660](https://github.com/fclairamb/ftpserverlib/issues/660)) ([06ee380](https://github.com/fclairamb/ftpserverlib/commit/06ee380ace7853f3da7f0b82e3dd99a25215a4a1))

## [0.32.2](https://github.com/fclairamb/ftpserverlib/compare/v0.32.1...v0.32.2) (2026-08-09)


### Bug Fixes

* **deps:** update module golang.org/x/sys to v0.47.0 ([#654](https://github.com/fclairamb/ftpserverlib/issues/654)) ([b4c3694](https://github.com/fclairamb/ftpserverlib/commit/b4c3694ee73399d8a55293d568e5100c25e4d2d4))

## [0.32.1](https://github.com/fclairamb/ftpserverlib/compare/v0.32.0...v0.32.1) (2026-07-05)


### Bug Fixes

* **deps:** update module golang.org/x/sys to v0.46.0 ([#646](https://github.com/fclairamb/ftpserverlib/issues/646)) ([707b5c3](https://github.com/fclairamb/ftpserverlib/commit/707b5c369f16e4a5c791d1b301d93509841d9f15))
* guard the listener field against concurrent access ([#652](https://github.com/fclairamb/ftpserverlib/issues/652)) ([a47b4a4](https://github.com/fclairamb/ftpserverlib/commit/a47b4a460f7f2b19a06126beb006bc6fa6d78c54))

## [0.32.0](https://github.com/fclairamb/ftpserverlib/compare/v0.31.0...v0.32.0) (2026-05-25)


### Features

* **settings:** add DisableASCIIConversion to skip CRLF/LF rewriting ([#636](https://github.com/fclairamb/ftpserverlib/issues/636)) ([5d53235](https://github.com/fclairamb/ftpserverlib/commit/5d5323575e1ebb478a3abb0cf8210f9a243b3d12)), closes [#615](https://github.com/fclairamb/ftpserverlib/issues/615)


### Bug Fixes

* **deps:** update module golang.org/x/sys to v0.45.0 ([#639](https://github.com/fclairamb/ftpserverlib/issues/639)) ([4b8e1bd](https://github.com/fclairamb/ftpserverlib/commit/4b8e1bdaade3b9f32cb77b6c8409c1eed4b113f9))

## [0.31.0](https://github.com/fclairamb/ftpserverlib/compare/v0.30.0...v0.31.0) (2026-05-16)


### Features

* **transfer:** add passive port multiplexing by client IP ([#623](https://github.com/fclairamb/ftpserverlib/issues/623)) ([feb3821](https://github.com/fclairamb/ftpserverlib/commit/feb38214dec56b42977515dc32491bcc39a5238a))


### Bug Fixes

* **deps:** update module golang.org/x/sys to v0.41.0 ([#611](https://github.com/fclairamb/ftpserverlib/issues/611)) ([5388ad1](https://github.com/fclairamb/ftpserverlib/commit/5388ad151705160cca3750ab1b4153c0046517fb))
* **deps:** update module golang.org/x/sys to v0.44.0 ([#620](https://github.com/fclairamb/ftpserverlib/issues/620)) ([c73a72e](https://github.com/fclairamb/ftpserverlib/commit/c73a72e78737007330a8a531d6a15d6a629802bd))

## [0.30.0](https://github.com/fclairamb/ftpserverlib/compare/v0.29.0...v0.30.0) (2026-01-24)


### Features

* make MODE Z configurable, disabled by default ([#604](https://github.com/fclairamb/ftpserverlib/issues/604)) ([23fbe72](https://github.com/fclairamb/ftpserverlib/commit/23fbe72645ceb8b6343a67761f8242aa221d5b29))


### Bug Fixes

* handle closed connection errors gracefully ([#602](https://github.com/fclairamb/ftpserverlib/issues/602)) ([21f789a](https://github.com/fclairamb/ftpserverlib/commit/21f789ac54d5c8119ea9cabc22159fba6b94a19a))

## [0.29.0](https://github.com/fclairamb/ftpserverlib/compare/v0.28.0...v0.29.0) (2026-01-11)


### Features

* **deflate:** Adding support for transfer compression ([#461](https://github.com/fclairamb/ftpserverlib/issues/461)) ([f90c6ac](https://github.com/fclairamb/ftpserverlib/commit/f90c6ac9ee1de783afc8a9cc5a935c5fba943f29))


### Bug Fixes

* **ci:** add release-please config files ([#600](https://github.com/fclairamb/ftpserverlib/issues/600)) ([cc8189b](https://github.com/fclairamb/ftpserverlib/commit/cc8189bcb6ff1a649dd794623ac4d2a11f89cae6))
* **deps:** update module golang.org/x/sys to v0.40.0 ([#597](https://github.com/fclairamb/ftpserverlib/issues/597)) ([3960a3a](https://github.com/fclairamb/ftpserverlib/commit/3960a3ad10e1c2a4a4a3a1126d6c654335302bcc))
