# Changelog

## 0.1.0 (2026-12-31)


### ⚠ BREAKING CHANGES

* remove the API key client, webhooks and generated code

### Features

* **auth:** add IsAvailable and fix the version at a release ([ed17663](https://github.com/centarisone/centarisone-go/commit/ed1766345423a5e0c1a8e72d84c272886a49a859))
* **auth:** add ServiceClient for a service account without a redirect address ([ab189d3](https://github.com/centarisone/centarisone-go/commit/ab189d357483e0c040ebac063510869fd138c923))
* **auth:** add sign-in, token checks and the permission check ([f3cd639](https://github.com/centarisone/centarisone-go/commit/f3cd639894c43eb6993bfbe33d63c5acf103d740))
* initialize the CentarisOne Go SDK ([6a5c5a6](https://github.com/centarisone/centarisone-go/commit/6a5c5a65daf40d69d6f39d147ee672c58b0b3c68))
* remove the API key client, webhooks and generated code ([93a5793](https://github.com/centarisone/centarisone-go/commit/93a5793659536c89c3912482d0ebb589803bf5d2))


### Bug Fixes

* **auth:** check tokens without waiting for discovery ([8c62bc9](https://github.com/centarisone/centarisone-go/commit/8c62bc9845650939d8db0ea81ed7386103ddf237))
* **auth:** do not let a hanging key endpoint hold token checks ([61bde53](https://github.com/centarisone/centarisone-go/commit/61bde533a8f56a50170651b106a558633f6008d2))
* **auth:** follow auth contract 0.4.0 after the first reviews ([3bb1d3f](https://github.com/centarisone/centarisone-go/commit/3bb1d3f424da5b161ed2bfba79bcc81ce765b479))
* **auth:** follow the session the API serves ([e39c2f0](https://github.com/centarisone/centarisone-go/commit/e39c2f05d0f3d7b656e84497bf5490d25d1f2cf6))
* **auth:** keep hanging or failing keys from blocking or refusing good tokens ([f48879b](https://github.com/centarisone/centarisone-go/commit/f48879be17d4de49d0b94b77d17f425f3fa90c1c))
* **auth:** let a lookup wait for the key fetch that is running ([ddb5ad2](https://github.com/centarisone/centarisone-go/commit/ddb5ad20a435b703f8402e25704c25a3e1d15d26))
* **auth:** report unreadable discovery as unavailable in a token check ([2f6315f](https://github.com/centarisone/centarisone-go/commit/2f6315f070f4b7e5ffb6a9fa4fe8db20c36ea577))
* **ci:** start at 0.1.0 ([1080852](https://github.com/centarisone/centarisone-go/commit/1080852b067ce176ce575f71a7c598f8d8daf462))
* **ci:** start at 0.1.0 ([affeca1](https://github.com/centarisone/centarisone-go/commit/affeca1b09855a2144156ccc0180a8c5ebcf2f8b))
