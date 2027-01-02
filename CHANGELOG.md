# Changelog

## [4.4.1](https://github.com/7K-Inari/inari-server/compare/v4.4.0...v4.4.1) (2027-01-02)


### Bug Fixes

* **adoption:** enforce scale timeouts and phase budgets ([051b080](https://github.com/7K-Inari/inari-server/commit/051b0800bfb14a23bcb2df5f4a625d60665be2e7))
* **adoption:** harden scale harness SQL and diagnostics ([7c1979e](https://github.com/7K-Inari/inari-server/commit/7c1979e6bb7a46e4d81c6de7af277bb113c49877))
* **adoption:** recompute historical feature repair rows ([3cad68f](https://github.com/7K-Inari/inari-server/commit/3cad68f9c260f5298b28e589543ad51902e3df79))
* **adoption:** stabilize scale checkpoint and retention fixtures ([da93278](https://github.com/7K-Inari/inari-server/commit/da9327842fd7dbe9b386146ae7d168d1e2a8805b))
* **rice:** return explicit success status for proposals ([86053fb](https://github.com/7K-Inari/inari-server/commit/86053fb7cc91823d6007e9c6cd198fa886e519ed))

## [4.4.0](https://github.com/7K-Inari/inari-server/compare/v4.3.0...v4.4.0) (2027-01-01)


### Features

* **adoption:** add analytics and RICE APIs ([9d2ac8d](https://github.com/7K-Inari/inari-server/commit/9d2ac8dee81e7b8b6bb49027efc009d36302acbd))
* **adoption:** add analytics and RICE APIs ([d66a2fd](https://github.com/7K-Inari/inari-server/commit/d66a2fd4464e5ac938fe82a9da2c9e15ff3d78e1))
* **adoption:** add analytics read model and RICE persistence ([4ec7bd9](https://github.com/7K-Inari/inari-server/commit/4ec7bd980db9fa5ec40532cd1207f170c7bf886d))
* **adoption:** add analytics read model and RICE persistence ([13147a2](https://github.com/7K-Inari/inari-server/commit/13147a2fc112a92464e1d66e63a5bd8fbbdc5cff))


### Bug Fixes

* **adoption:** address read-model review findings ([891a2d4](https://github.com/7K-Inari/inari-server/commit/891a2d4c88929541beea79bb1c0a99fadccc430d))
* **adoption:** complete source registry and state boundaries ([b2ee4d0](https://github.com/7K-Inari/inari-server/commit/b2ee4d022b5d378d32c9ef6c144dc343083a81ab))
* **adoption:** harden API ownership and validation ([0aa4009](https://github.com/7K-Inari/inari-server/commit/0aa4009d72b4aebd5bb2d176edb482a96601a25e))
* **adoption:** make verification retention and lifecycle aware ([ce40fd0](https://github.com/7K-Inari/inari-server/commit/ce40fd0d04bf90f46957ad420404ecbd0b6b1618))
* **adoption:** preserve replay and cursor contracts ([0aa933f](https://github.com/7K-Inari/inari-server/commit/0aa933f859a0417e5574e9f06e9f6e9ad7a081ea))
* **adoption:** publish complete and consistent refresh state ([4b9ee35](https://github.com/7K-Inari/inari-server/commit/4b9ee35ccf87fe36490357fa1dd341233b08cf06))
* **adoption:** reconstruct daily history after backfill ([0d01c35](https://github.com/7K-Inari/inari-server/commit/0d01c3551adc960b1a5cf98b49d1c34755446dd6))
* **adoption:** resume live and reconciliation cursors ([4ec321b](https://github.com/7K-Inari/inari-server/commit/4ec321b6834cffd49a5af5bd9967796a2e914cdf))
* **adoption:** retain consistent bucket and detail cutoffs ([7912057](https://github.com/7K-Inari/inari-server/commit/79120573bbf616d06cc4152e3298aac82472b22e))
* **adoption:** separate historical and incremental cursors ([c777085](https://github.com/7K-Inari/inari-server/commit/c777085d3c5b08a406d4ecc1907b1f67bc9b1866))
* **adoption:** synchronize repair publication and scoped history ([cca047f](https://github.com/7K-Inari/inari-server/commit/cca047f74254bfe206186bfd6f03c1d8cb772270))
* **iam:** derive default seed document count ([20597f2](https://github.com/7K-Inari/inari-server/commit/20597f29ac69a839809052e1288b3021147f2cd4))
* **rice:** protect finalized proposals from deletion ([3ee1ad5](https://github.com/7K-Inari/inari-server/commit/3ee1ad54edb441bfe98012090687eb909e4174aa))
* **rice:** require exact proposal ownership ([ce764d1](https://github.com/7K-Inari/inari-server/commit/ce764d15431b91b2f01ef83dd0820c3aaf74ea55))
* **rice:** round decimal scores exactly half up ([c381068](https://github.com/7K-Inari/inari-server/commit/c3810688a70ced73203a52b905c7e6dff33ad8f3))

## [4.3.0](https://github.com/7K-Inari/inari-server/compare/v4.2.0...v4.3.0) (2026-12-31)


### Features

* add optional four-eyes approval for IAM apply ([4e2a67e](https://github.com/7K-Inari/inari-server/commit/4e2a67efa644c521ef0658396511d177b3ebf79c))
* add optional four-eyes approval for IAM apply ([69957d6](https://github.com/7K-Inari/inari-server/commit/69957d68986333ebdeb0bec170740c71207141d2))
* add semantic utility consumer handlers ([40a15d7](https://github.com/7K-Inari/inari-server/commit/40a15d7f1f59f5d965f6ba7e9513bdf96210fb03))
* add unregistered semantic consumer handlers ([7a046b0](https://github.com/7K-Inari/inari-server/commit/7a046b0d29c48f606fa551edbb683ab78f2f494c))
* **addons:** add semantic addon consumers ([0c2f8be](https://github.com/7K-Inari/inari-server/commit/0c2f8befaed694db11fe2aab4fce049945fe60b3))
* **approvals:** add semantic request consumers ([802cc5e](https://github.com/7K-Inari/inari-server/commit/802cc5e06dfa28a51a40b29a46b01e2cfbbf5d5d))
* **auditapi:** add semantic audit consumers ([50f0ade](https://github.com/7K-Inari/inari-server/commit/50f0ade9211848d7587848d63d0390e216432ecc))
* **authz:** add bounded BatchCheck foundation ([52a3218](https://github.com/7K-Inari/inari-server/commit/52a32185a48ab0f805e223a56b81874ce11f7226))
* **authz:** add canonical W1 action registry ([bf9dd8e](https://github.com/7K-Inari/inari-server/commit/bf9dd8e06694c13d5990abad0d40a42aad7cbfdf))
* **authz:** add release-aware V2 semantic integration ([58cc01d](https://github.com/7K-Inari/inari-server/commit/58cc01de4cbc463d5c10f997013b6519c28f826c))
* **authz:** add semantic checks and org-scoped cache ([33a1d05](https://github.com/7K-Inari/inari-server/commit/33a1d05bffda85447f82702cd549efc38662c55f))
* **authz:** add verification suite actions ([f27ca1f](https://github.com/7K-Inari/inari-server/commit/f27ca1f25c05a9e1b30506fe3c319be0bbbf289c))
* **authz:** allow approved organization collection checks ([2d18656](https://github.com/7K-Inari/inari-server/commit/2d186567af0bd197b6a80d79cc18c12fe171e3c6))
* **authz:** allow organization target administration checks ([fd46d09](https://github.com/7K-Inari/inari-server/commit/fd46d0924667fb05c27b37128b78557c00efb3a0))
* **authz:** cover approved domain resources ([3abc1b3](https://github.com/7K-Inari/inari-server/commit/3abc1b34e2a5f7dbd3f0ec80b60da256159ead10))
* **authz:** generate content-pinned V2 model ([17f4a7c](https://github.com/7K-Inari/inari-server/commit/17f4a7cea250917ee8538fe7120f8fccb9ae7b33))
* **authz:** route sensitive checks through registry metadata ([be288dd](https://github.com/7K-Inari/inari-server/commit/be288dd18d7809b5e5d06e15626527a47fa3863d))
* **capabilities:** attest live semantic candidates ([6a3e84b](https://github.com/7K-Inari/inari-server/commit/6a3e84b348c90f22233de431f6141de3f1892153))
* **catalog:** attest stored semantic candidates ([9567a86](https://github.com/7K-Inari/inari-server/commit/9567a868c714b0287a13000ad1fda01dbf5adfa8))
* **catalog:** authorize semantic item candidates ([81df138](https://github.com/7K-Inari/inari-server/commit/81df138bcfe3eb79b23e7c638c4a607e575d6176))
* **catalog:** read final publication parents ([3cc55c9](https://github.com/7K-Inari/inari-server/commit/3cc55c9fa170ae341f180fabd49099f5f85fd547))
* **cloudaccounts:** add semantic account consumers ([f196b6e](https://github.com/7K-Inari/inari-server/commit/f196b6ee1f698b4c1fa2d6a574c0e9a6424d4893))
* **clusterregistry:** add semantic control plane and grants ([035971f](https://github.com/7K-Inari/inari-server/commit/035971fa01a730f452e725e7728afd0d13994bf0))
* **db:** add versioned IAM foundation schema ([72cc4d6](https://github.com/7K-Inari/inari-server/commit/72cc4d6769e87e82cb4c3bc37146b83ceed979a1))
* **deploymentplan:** add semantic HTTP adapter ([b4ccad4](https://github.com/7K-Inari/inari-server/commit/b4ccad4206163688f1b08013e6eecdd4a0c98faf))
* **deploymentplan:** authorize exact semantic targets ([08e263d](https://github.com/7K-Inari/inari-server/commit/08e263d6fd64e09ef1070cf3431d9e052974a963))
* **extensionhost:** add semantic extension consumers ([4bb6c98](https://github.com/7K-Inari/inari-server/commit/4bb6c984182723d7c10e4618c850fad0467a80f0))
* **fleetmanager:** add semantic fleet consumers ([781d5db](https://github.com/7K-Inari/inari-server/commit/781d5db69c5d4eb652898e635dc87e4e63448c4d))
* **gitrepos:** add semantic repository consumers ([3d6be13](https://github.com/7K-Inari/inari-server/commit/3d6be13b1f93d97e16723f4f209a3a032191d4a4))
* **iam:** add access explanation primitives ([c6f7c61](https://github.com/7K-Inari/inari-server/commit/c6f7c6181788f6c6ed313e36739374a7cd574c0c))
* **iam:** add canonical typed selection primitives ([f626c86](https://github.com/7K-Inari/inari-server/commit/f626c861b353f64f8a73b6499d07d7714c8368e4))
* **iam:** add membership lifecycle guardrails ([8d88770](https://github.com/7K-Inari/inari-server/commit/8d887702be44d22a7cc8633a1625bfc48e677200))
* **iam:** add org-fenced projection recovery ([bea3cdc](https://github.com/7K-Inari/inari-server/commit/bea3cdcf5bdf20759aa142dbac024ee2d13fdfc5))
* **iam:** add resource compiler and membership lifecycle ([40405ed](https://github.com/7K-Inari/inari-server/commit/40405ed9df1af63bfe226c56968d230a7ca0e621))
* **iam:** add resource-oriented IAM and authorization foundation ([1eeb051](https://github.com/7K-Inari/inari-server/commit/1eeb0512278a9b3e459cdcaf2e29bddef4b1a542))
* **iam:** add resource-oriented IAM and semantic consumers ([b158dfb](https://github.com/7K-Inari/inari-server/commit/b158dfbb1a90dbc3262967aae49487a5873e53cd))
* **iam:** add snapshot projection and grant fencing ([831ae2c](https://github.com/7K-Inari/inari-server/commit/831ae2c9fd8d08b191d1f2d4664d9516752efabb))
* **iam:** add strict document and IRN validation ([c9a8ee2](https://github.com/7K-Inari/inari-server/commit/c9a8ee26268da09a37bcff6f4f20c7aaf40205c8))
* **iam:** align structural resource resolution ([a598b01](https://github.com/7K-Inari/inari-server/commit/a598b012c6055162a4ccff3274e1ec894066fa74))
* **iam:** apply reviewed plans atomically ([f6b77e0](https://github.com/7K-Inari/inari-server/commit/f6b77e07a73e6a5385677a268656ddf5c71d4e1d))
* **iam:** compile resolved identity relationships ([2c9ab77](https://github.com/7K-Inari/inari-server/commit/2c9ab7799125d03e4efce550257b17f2e0bd5976))
* **iam:** compile seeded defaults with concrete resolver ([402636d](https://github.com/7K-Inari/inari-server/commit/402636dfba354d449ddd3f86fae6adb27679c2b1))
* **iam:** compose native cluster grant lifecycle ([2d4cb28](https://github.com/7K-Inari/inari-server/commit/2d4cb28135e1ad712f389cc3ceba5d623a3f9c26))
* **iam:** cut over runtime to resource-oriented authorization ([6718853](https://github.com/7K-Inari/inari-server/commit/671885384b7f4ec8198d767f3aecb422c182ec2b))
* **iam:** cut over runtime to resource-oriented authorization ([c89786c](https://github.com/7K-Inari/inari-server/commit/c89786c3221b2b1493149ceea866461cc5b4c8b5))
* **iam:** evaluate layered resource publication ([37b2b7d](https://github.com/7K-Inari/inari-server/commit/37b2b7dece79e68a22532954aeb38222a8905526))
* **iam:** explain simulated and effective access ([296c01c](https://github.com/7K-Inari/inari-server/commit/296c01c91c173accf82409c61939368804b108c0))
* **iam:** expose test-only Huma application routes ([236b231](https://github.com/7K-Inari/inari-server/commit/236b2317030c74a1f0ac45b6efc2e807d77241db))
* **iam:** fingerprint dependency-aware plans ([9f67067](https://github.com/7K-Inari/inari-server/commit/9f670673e69a9702fa02ae39361d7c6fed795206))
* **iam:** observe remaining resource lifecycle events ([77dbbaf](https://github.com/7K-Inari/inari-server/commit/77dbbaf12f6aa3371ad322911f4ebb2ffa37cf87))
* **iam:** persist immutable catalog item ownership ([6c65624](https://github.com/7K-Inari/inari-server/commit/6c6562418970bf25ba2eaa30046e7651c97c080c))
* **iam:** persist immutable documents and defaults ([300d116](https://github.com/7K-Inari/inari-server/commit/300d116e36ec06fa2bbadea9462a8f29ea363f36))
* **iam:** preview immutable document versions ([7a29929](https://github.com/7K-Inari/inari-server/commit/7a29929c3f2c324ef64352d851a73f62ca94674a))
* **iam:** read clone and delete documents ([3d606ca](https://github.com/7K-Inari/inari-server/commit/3d606caaaee9fd055fff68e8eb4efb1eb8e1dc43))
* **iam:** resolve catalog resources with ownership attestation ([a9eb397](https://github.com/7K-Inari/inari-server/commit/a9eb397d5e492dfa7983fc9b336c231e4b4215ed))
* **iam:** resolve live discovery and active subjects ([62a67a9](https://github.com/7K-Inari/inari-server/commit/62a67a9d7e980500380a20a03e533a0c24644bff))
* **iam:** resolve typed inventory selectors ([9b2235c](https://github.com/7K-Inari/inari-server/commit/9b2235c13edf70731344d66e4dd32ebc30430199))
* **iam:** separate delegated publication authority ([d4222b9](https://github.com/7K-Inari/inari-server/commit/d4222b987abf62a0917f55df04e60af331cfb06f))
* **iam:** validate coordinated plan deletes ([4cbe94c](https://github.com/7K-Inari/inari-server/commit/4cbe94c0e4dc2194d718aa29b8735d3ac0e6e58f))
* **inventory:** add semantic instance consumers ([fd58290](https://github.com/7K-Inari/inari-server/commit/fd582909af9c1a94feaa16b47e9985dfd37dfbfd))
* **kubeproxy:** add fresh semantic kubectl checks ([3f2e071](https://github.com/7K-Inari/inari-server/commit/3f2e071da759f08fae4375ac11e6118f4f5ad27b))
* **metrics:** add bounded HTTP RED instrumentation ([714ff71](https://github.com/7K-Inari/inari-server/commit/714ff71d895777635151f9bb393d15e5cd78f59a))
* **metrics:** add canonical kubeproxy observations ([ace26d9](https://github.com/7K-Inari/inari-server/commit/ace26d934438b2ec7b25f4b61cb188dea76dc65e))
* **metrics:** add kubeproxy telemetry and private scrape ([b7a7d47](https://github.com/7K-Inari/inari-server/commit/b7a7d4749c279647e8692db2bbce2637a307b259))
* **metrics:** add private service-owned telemetry provider ([841b133](https://github.com/7K-Inari/inari-server/commit/841b1336e6929eb63b467d6b40345507734429b6))
* **metrics:** add W3 command roundtrip observations ([78c9df2](https://github.com/7K-Inari/inari-server/commit/78c9df2d8f8b997b46458e51bd07133e84452d95))
* **metrics:** add W3 DB session and ownership observations ([5f01caa](https://github.com/7K-Inari/inari-server/commit/5f01caa82dbf045f668ff25bc349e9c3409aa6fd))
* **metrics:** add W3 server runtime and telemetry foundation ([c866914](https://github.com/7K-Inari/inari-server/commit/c866914c23ab3379371d443fdbdf9e54eb6f4b24))
* **metrics:** add W3 terminal-bounded gateway sync timing ([9f2f789](https://github.com/7K-Inari/inari-server/commit/9f2f789aab04c3bfe412ef8347169eabbcbaf490))
* **metrics:** implement server telemetry vertical slice ([30db6ab](https://github.com/7K-Inari/inari-server/commit/30db6ab3c149c387493a7170ccaf256c08c70bb1))
* **metrics:** make kubeproxy listener private ([acafdaa](https://github.com/7K-Inari/inari-server/commit/acafdaa5c8c861458ace777e63ddd965ed916d25))
* **metrics:** observe agent registration and stream setup ([af5f425](https://github.com/7K-Inari/inari-server/commit/af5f425ac1b93b8be704eb94edc507eda99ba96c))
* **notifications:** add semantic endpoint consumers ([6058887](https://github.com/7K-Inari/inari-server/commit/6058887c7d7e1339aa9f30b62a9ab9353b49131c))
* **orchestrator:** add unregistered semantic HTTP adapter ([4ab0c9a](https://github.com/7K-Inari/inari-server/commit/4ab0c9a49755ecd36473a85478b5f07907addb93))
* **orchestrator:** authorize exact semantic resume operations ([20cfa4d](https://github.com/7K-Inari/inari-server/commit/20cfa4df1bae2fcc6ded218b8d448099f274342a))
* **orgauth:** add typed semantic organization resolver ([d706ac3](https://github.com/7K-Inari/inari-server/commit/d706ac3395f5cd7d1c0dac72725176677382ca15))
* **platformresources:** add dedicated curator provider ([1c19c28](https://github.com/7K-Inari/inari-server/commit/1c19c2885aca95b7e4383ea45a57f2a8ec552aca))
* **policyservice:** add semantic policy consumers ([7b8c27c](https://github.com/7K-Inari/inari-server/commit/7b8c27c5a2df2bef4841de5e6d897b1cba13994f))
* **rbacmaterialize:** render native cluster access grants ([781f73d](https://github.com/7K-Inari/inari-server/commit/781f73d7bb6c58aad0df94f35b12da362926cc14))
* **resourcetargets:** add bounded semantic target consumers ([739f61a](https://github.com/7K-Inari/inari-server/commit/739f61a51ddf276de4644b5dbb44a8ba15fee876))
* **scaffold:** authorize semantic templates and runs ([219e60c](https://github.com/7K-Inari/inari-server/commit/219e60c054887df0ab65bb46f475f33ae899d08b))
* **secretstores:** add semantic store consumers ([d247ad7](https://github.com/7K-Inari/inari-server/commit/d247ad73a024d8284fa635edc8fa59c6aa7b3b94))
* **tenancy:** add unregistered semantic consumer adapters ([e5cd71c](https://github.com/7K-Inari/inari-server/commit/e5cd71c63e5373baae7933a230e0e0071eadde08))
* **tenancy:** guard organization member removal ([4896cd8](https://github.com/7K-Inari/inari-server/commit/4896cd800fddf8db9c11b5ba2188e3368cf5dac2))
* **tenancy:** persist invitations as pure memberships ([3af0e25](https://github.com/7K-Inari/inari-server/commit/3af0e25995708df2b35610e88164387c6deef732))
* **tenancy:** project team members without legacy roles ([87a3d6c](https://github.com/7K-Inari/inari-server/commit/87a3d6c70b83f9e06bde529e60b69b045e025112))
* **tenancy:** replace role assignment with pure invitation ([541bd03](https://github.com/7K-Inari/inari-server/commit/541bd03d1b4e4832c04bac1b76d3d27c4758dd64))
* **tenancy:** retire teams without erasing IAM history ([bd311c9](https://github.com/7K-Inari/inari-server/commit/bd311c9f029f5ea865fe81c16b1bc4831e013337))
* **tenancy:** seed IAM defaults during organization bootstrap ([405a85a](https://github.com/7K-Inari/inari-server/commit/405a85a40fb5b9da1eae7e54a035b210e1373bec))
* **tenantzonefactory:** add semantic zone consumers ([f0c164d](https://github.com/7K-Inari/inari-server/commit/f0c164d0c8be33b0866653d043b81c1ff2eb1816))
* **verification:** add semantic verification consumers ([cfcd8b7](https://github.com/7K-Inari/inari-server/commit/cfcd8b74a00f0476532915dc945241ccd4fed401))


### Bug Fixes

* **audit:** preserve batch renewal schedule ([fac6cd4](https://github.com/7K-Inari/inari-server/commit/fac6cd472d05c67c16a28566a8301c9d3cb479ae))
* **audit:** preserve batch renewal schedule ([0043cbf](https://github.com/7K-Inari/inari-server/commit/0043cbf4fad407fbddc6b50e49f53afc9cc6c044))
* **authz:** align canonical cluster actions ([87c6995](https://github.com/7K-Inari/inari-server/commit/87c699597d2db69775bef5002d3533fcd91e93c6))
* **authz:** fence team membership reactivation ([43c9486](https://github.com/7K-Inari/inari-server/commit/43c9486535824190bc755c263df3dbdddd30eae0))
* **authz:** harden semantic composition and release checks ([1840424](https://github.com/7K-Inari/inari-server/commit/1840424ae0a5db109d2768e7ba756cf6f333365b))
* **authzrebuild:** exclude retired teams from V1 projection ([7b33abc](https://github.com/7K-Inari/inari-server/commit/7b33abcc305f78412976caa70ad3fc296cc50000))
* **authz:** reject generated relation collisions ([d03440e](https://github.com/7K-Inari/inari-server/commit/d03440ebfff9462358706e3ea51ed1a1f4da5268))
* **authz:** reject malformed semantic generations ([c93de94](https://github.com/7K-Inari/inari-server/commit/c93de94385de01d8394ebaf1fbbd5d248b9c9d2a))
* **authz:** require pinned V2 for BatchCheck ([450c9df](https://github.com/7K-Inari/inari-server/commit/450c9df091702bb31f699d84a2d470879f5cc9b5))
* **authz:** rotate opaque semantic cache generations ([66e038a](https://github.com/7K-Inari/inari-server/commit/66e038ae8a2de45f9284fb7f900cc557232e69c2))
* **capabilities:** filter discovered candidates before limits ([9ef9189](https://github.com/7K-Inari/inari-server/commit/9ef9189785d8b148f849de2dc27eeac87034733b))
* **catalog:** bound semantic continuation offsets ([9d58d39](https://github.com/7K-Inari/inari-server/commit/9d58d392be848098c52f5c9262a813b78ab28eb6))
* **catalog:** preserve pin backend error semantics ([937b883](https://github.com/7K-Inari/inari-server/commit/937b883c0912e1b572f990e5ba666fc48dc0410a))
* close semantic lifecycle and repo fallbacks ([6f1e26b](https://github.com/7K-Inari/inari-server/commit/6f1e26bf48bc27c1715c06bd2aa4ab055901d6b2))
* drop unused legacy authorization helper ([b60a3d3](https://github.com/7K-Inari/inari-server/commit/b60a3d3560d4167bfde1788f96862e07acd493df))
* **iam:** authorize replaced ResourcePolicy domains ([deb7e9b](https://github.com/7K-Inari/inari-server/commit/deb7e9b14d369bb85cd30f18dd22e53e2772ede3))
* **iam:** bind hashes to canonical content and identity ([d34675f](https://github.com/7K-Inari/inari-server/commit/d34675f6b05a7e9398f9038eeb93fd548f680d60))
* **iam:** canonicalize bundle document order ([4d83b50](https://github.com/7K-Inari/inari-server/commit/4d83b5084384f54dbc758f6ed37d1421aa93dcda))
* **iam:** close compiler review gaps ([b4f6c8f](https://github.com/7K-Inari/inari-server/commit/b4f6c8f5e866c32b1bc89c83b5bd3fe67587a838))
* **iam:** declare document path parameters ([f4f0b6e](https://github.com/7K-Inari/inari-server/commit/f4f0b6eef7cbcfd619d5c55c0c6e5a888b3a3aa2))
* **iam:** enforce storage invariants ([b1347e2](https://github.com/7K-Inari/inari-server/commit/b1347e22634b06985171e87fd1309a3f81acd7fd))
* **iam:** fence stale source generations ([6e1ba21](https://github.com/7K-Inari/inari-server/commit/6e1ba214a932e6aecfe748ac5359b503f0aad7d2))
* **iam:** resolve canonical scaffold run IDs ([64152ab](https://github.com/7K-Inari/inari-server/commit/64152abe3970e94d2c96ad4ba84372a80b827f0a))
* **iam:** revalidate post-write resource resolution ([8b2dcb9](https://github.com/7K-Inari/inari-server/commit/8b2dcb9e6fd3261cf1d926246b599c02ee86439f))
* **iam:** serialize lifecycle mutations with team retirement ([ce36f4f](https://github.com/7K-Inari/inari-server/commit/ce36f4fa14f8a6288c5a0623574a6aa69bf1e4fb))
* **iam:** validate canonical compiler attestations ([af9c4f1](https://github.com/7K-Inari/inari-server/commit/af9c4f1cb26e5a5c82ed7b0e2153c6ae1bc8eb2d))
* **metrics:** harden W3 snapshot and freshness concurrency ([95489a7](https://github.com/7K-Inari/inari-server/commit/95489a72e4e93983734da96960f27f3ebe312ada))
* **metrics:** make DB pool cumulative values counters ([d8f396c](https://github.com/7K-Inari/inari-server/commit/d8f396c29d1946f16f3c682575c52f4a19aa23e3))
* **metrics:** synchronize instrument provider replacement ([4f589ec](https://github.com/7K-Inari/inari-server/commit/4f589ec1201eb3f693cb9574fb9603d143511e0d))
* **platformresources:** reject curator group aliases ([cce2b30](https://github.com/7K-Inari/inari-server/commit/cce2b3020222f94321940f0d9e3b621ab031507a))
* reject cross-org semantic service subjects ([e20e641](https://github.com/7K-Inari/inari-server/commit/e20e6417f3c95fa9038403f19d99c38a81405f87))
* **resourcetargets:** read pure membership grant fence ([9f1f3fd](https://github.com/7K-Inari/inari-server/commit/9f1f3fd7b7425645efe8617bbfa07ccedcf31567))
* share semantic authorization with background consumers ([01d277b](https://github.com/7K-Inari/inari-server/commit/01d277bcf039dd4dc9b4f9e1f3dac27426ad021a))
* share semantic authorization with background consumers ([f27f0fb](https://github.com/7K-Inari/inari-server/commit/f27f0fb51b7c9097d064ab6f27e02855014f8e66))
* **tenancy:** close retired-team lifecycle races ([cd39dfc](https://github.com/7K-Inari/inari-server/commit/cd39dfc23c0732ddea4e34b9f7e80694d31e6855))
* **tenancy:** preserve V1 reads over pure membership ([5e03dd8](https://github.com/7K-Inari/inari-server/commit/5e03dd8bd4bf87dea47744d1f6571ac75bac10a8))
* **testutil:** reacquire shared Redis after outage ([dc1f699](https://github.com/7K-Inari/inari-server/commit/dc1f69946a82dec02e5df0fd925c6ea4fecf0895))
* **testutil:** reacquire shared Redis after outage ([bebe0d8](https://github.com/7K-Inari/inari-server/commit/bebe0d8ea8e6fecc2c7bca9d2eebcd4fd68cbc1b))


### Performance Improvements

* **authz:** avoid registry copies on semantic hot paths ([a175e11](https://github.com/7K-Inari/inari-server/commit/a175e11f5a5c940e0e416464f2b64ef4ee155b2c))


### Code Refactoring

* derive ClusterDex access from native grants ([1dd8aad](https://github.com/7K-Inari/inari-server/commit/1dd8aad7185389e9aae51244433f63bbb65aeb9e))
* derive ClusterDex access from native grants ([a8db496](https://github.com/7K-Inari/inari-server/commit/a8db49609b9048e9da01a1132f2b1d52a5262af5))
* make ModelV2 the only authorization model ([5cb8f4b](https://github.com/7K-Inari/inari-server/commit/5cb8f4bc999644f1bc214f57b34b137b041ffea8))
* make ModelV2 the only authorization model ([258cbdf](https://github.com/7K-Inari/inari-server/commit/258cbdf9cf34a72769a82b0b7100a98fd99f35ef))
* propose native access from scaffold runs ([c87f4f7](https://github.com/7K-Inari/inari-server/commit/c87f4f75e5539b5798e089024675db4465d0b66f))
* propose native access from scaffold runs ([022bdc0](https://github.com/7K-Inari/inari-server/commit/022bdc01bbc5f0eb51cc3604adb3d3d6826834a2))
* remove legacy authorization REST surfaces ([e605f6f](https://github.com/7K-Inari/inari-server/commit/e605f6f7b1068d9dfcce9f83334892527ac17f5a))
* remove legacy authorization REST surfaces ([8d97683](https://github.com/7K-Inari/inari-server/commit/8d97683cddcb1aea2c89a01b8f885b034f286028))
* remove legacy OpenFGA writers ([ac0ba86](https://github.com/7K-Inari/inari-server/commit/ac0ba86b4c0c7a322794ae282c24d4b5064f2920))
* remove legacy OpenFGA writers ([6f8db81](https://github.com/7K-Inari/inari-server/commit/6f8db8173a0102e1255666b3ee9bbbf808e9e2fe))
* remove legacy RBAC materialization ([3c69158](https://github.com/7K-Inari/inari-server/commit/3c69158a4b20ebfdd0f6dfb7c97a6360470840dd))
* remove legacy RBAC materialization ([99ac386](https://github.com/7K-Inari/inari-server/commit/99ac38600f97c3d12e7576bb7167b3f60d0fbbbd))
* remove legacy role management APIs ([97bb53d](https://github.com/7K-Inari/inari-server/commit/97bb53dd2873d3a0d2c88aae3085ecf9915ae922))
* remove legacy role management APIs ([c6e3783](https://github.com/7K-Inari/inari-server/commit/c6e37836192239e703e5f1cfe355f6ae12dc4443))
* require semantic approval authorization ([a6fbf31](https://github.com/7K-Inari/inari-server/commit/a6fbf310ed2d36183b947f62e24925df2cda6883))
* require semantic approval authorization ([8d38286](https://github.com/7K-Inari/inari-server/commit/8d38286ae07f3e6a3f2cf4b103f784606203c1dc))
* retire V1 authorization rebuild tooling ([6ac3c5b](https://github.com/7K-Inari/inari-server/commit/6ac3c5b55567ba88be8239895187f61fe0434eba))
* retire V1 authorization rebuild tooling ([fe0e908](https://github.com/7K-Inari/inari-server/commit/fe0e908b64bd2ac53cc42512e2e0f4e59ed1e12a))
* use semantic projection for tenant deletion ([ba40043](https://github.com/7K-Inari/inari-server/commit/ba40043450892717ce12b470d8c22a42149d0c62))
* use semantic projection for tenant deletion ([3e2ac11](https://github.com/7K-Inari/inari-server/commit/3e2ac1153c349fdfff63f906be3c4e2cf3094d59))

## [4.2.0](https://github.com/7K-Inari/inari-server/compare/v4.1.7...v4.2.0) (2026-12-23)


### Features

* **audit:** add canonical event filters and keyset pagination ([#266](https://github.com/7K-Inari/inari-server/issues/266)) ([dd20bee](https://github.com/7K-Inari/inari-server/commit/dd20bee55dd5eda4cbc83d1240cc1697d01547a7))
* **audit:** replace NATS with PostgreSQL event workers ([#262](https://github.com/7K-Inari/inari-server/issues/262)) ([395d04e](https://github.com/7K-Inari/inari-server/commit/395d04ebd0934529fabc7fe50b76f74b662da0e9))
* **authz:** rebuild authorization recovery and readiness ([#265](https://github.com/7K-Inari/inari-server/issues/265)) ([4b60b0e](https://github.com/7K-Inari/inari-server/commit/4b60b0e81ffcff52519ad70d566e1e3531f8ec1d))
* compose NATS-free control-plane runtime ([#269](https://github.com/7K-Inari/inari-server/issues/269)) ([d2f91fc](https://github.com/7K-Inari/inari-server/commit/d2f91fc022949ef03f7f3337a016655d5790f28d))
* **extensionhost:** require extension contract declarations ([#270](https://github.com/7K-Inari/inari-server/issues/270)) ([ae448cb](https://github.com/7K-Inari/inari-server/commit/ae448cbfa02863fb234440ac0e2f16a424194c1e))
* harden PostgreSQL, Keycloak, and secret recovery ([#268](https://github.com/7K-Inari/inari-server/issues/268)) ([df33bec](https://github.com/7K-Inari/inari-server/commit/df33becce9b7ea24d16bee38bc0cb78fb5fe009b))


### Bug Fixes

* **deps:** adopt inari-api v0.9.0 validation ([#272](https://github.com/7K-Inari/inari-server/issues/272)) ([14c0de3](https://github.com/7K-Inari/inari-server/commit/14c0de3fc2bad645ce1104fdc6dee427b779537b))


### Performance Improvements

* **agentgateway:** replace command polling with wakeups ([#261](https://github.com/7K-Inari/inari-server/issues/261)) ([0d3998a](https://github.com/7K-Inari/inari-server/commit/0d3998a1f6b6c14e31322c5ad9479aa751857295))


### Code Refactoring

* **api:** remove legacy REST compatibility surfaces ([#267](https://github.com/7K-Inari/inari-server/issues/267)) ([cf47596](https://github.com/7K-Inari/inari-server/commit/cf475961046f98a9df57d1d4f48556574e5469b0))
* **server:** deduplicate internal helpers and rendering ([#254](https://github.com/7K-Inari/inari-server/issues/254)) ([e4c019a](https://github.com/7K-Inari/inari-server/commit/e4c019a1a359792795dfa2ff52f394da36aee3a9))

## [4.1.7](https://github.com/7K-Inari/inari-server/compare/v4.1.6...v4.1.7) (2026-12-16)


### Bug Fixes

* drain HTTP traffic before shutdown ([59d2387](https://github.com/7K-Inari/inari-server/commit/59d2387ed8037a3513ba268406065967b849531c))
* drain HTTP traffic before shutdown ([28a9c20](https://github.com/7K-Inari/inari-server/commit/28a9c20e894a941260e5f1b47fbddffafb0435fb))
* drain HTTP traffic before shutdown ([#250](https://github.com/7K-Inari/inari-server/issues/250)) ([59d2387](https://github.com/7K-Inari/inari-server/commit/59d2387ed8037a3513ba268406065967b849531c))

## [4.1.6](https://github.com/7K-Inari/inari-server/compare/v4.1.5...v4.1.6) (2026-12-15)


### Bug Fixes

* reject malformed API inputs without server errors ([9504173](https://github.com/7K-Inari/inari-server/commit/95041737cac0363d52a1d5dd7c661c4621ad3aeb))
* reject malformed text without server errors ([5390fab](https://github.com/7K-Inari/inari-server/commit/5390fab0372133f63de65aa5be88bd00a7de9a49))
* validate cluster labels and avoid seat lock starvation ([8250d2a](https://github.com/7K-Inari/inari-server/commit/8250d2a8816d9f6f00e4e0eaa2a5d273bce205ad))
* validate fuzz filters and encode audit JSON ([0f12d6e](https://github.com/7K-Inari/inari-server/commit/0f12d6ebb18a91e061947a99cc66106009f4ce00))
* validate redirect URIs and map git config conflicts ([e062e03](https://github.com/7K-Inari/inari-server/commit/e062e03cebf4cfa5933386f801ded3fe42109504))

## [4.1.5](https://github.com/7K-Inari/inari-server/compare/v4.1.4...v4.1.5) (2026-12-10)


### Bug Fixes

* align IdP compat empty response schema ([65a0295](https://github.com/7K-Inari/inari-server/commit/65a0295b88c6c9d9ac242ae663b2b86a4dc46313))
* align IdP compat empty response schema ([#217](https://github.com/7K-Inari/inari-server/issues/217)) ([2a74e6c](https://github.com/7K-Inari/inari-server/commit/2a74e6c86ed4d14086cb61b2bef6f3688fe98983))
* map duplicate tenant and cluster-set creation to 409 ([#243](https://github.com/7K-Inari/inari-server/issues/243)) ([3c04d57](https://github.com/7K-Inari/inari-server/commit/3c04d57c052bfcf8c785ca88a95fd245dd92f3da))
* normalize valid UUID and timestamp inputs ([c0045e8](https://github.com/7K-Inari/inari-server/commit/c0045e877652ff1bb93845862df443ee3677b8f8))
* reject control characters in identity inputs ([c3ad6b8](https://github.com/7K-Inari/inari-server/commit/c3ad6b8024ca5c273b5cd9c5778164a2171ccde0))
* return 400/404 for malformed semantic input ([#219](https://github.com/7K-Inari/inari-server/issues/219)) ([d08a22a](https://github.com/7K-Inari/inari-server/commit/d08a22a76fd39a5afac473427032e8814969b820))
* return 404 for missing catalog visibility items ([c5da149](https://github.com/7K-Inari/inari-server/commit/c5da1498c697f0a4da41e85a7d970149a470459f))
* tighten semantic validation boundaries ([75cc857](https://github.com/7K-Inari/inari-server/commit/75cc857b908ef0c414d4b05944f3f861df2a8674))
* validate approval ids before lookup ([9b9d354](https://github.com/7K-Inari/inari-server/commit/9b9d3549bb4934409387db04e81ef0f01eca03cb))
* validate audit timestamp filters ([6c0f7a5](https://github.com/7K-Inari/inari-server/commit/6c0f7a50a939f7aa032433b5bca372c4f6606a54))
* validate identity provider issuer URLs ([bbc5c5a](https://github.com/7K-Inari/inari-server/commit/bbc5c5a1cf007e78c5886a0801e5a45654716e92))

## [4.1.4](https://github.com/7K-Inari/inari-server/compare/v4.1.3...v4.1.4) (2026-12-09)


### Bug Fixes

* **scaffold:** resolve source IDs in later steps ([b3a5dbb](https://github.com/7K-Inari/inari-server/commit/b3a5dbbcc3df62c37959b51ee6799271d8a06c3f))
* **scaffold:** resolve source IDs in later steps ([59e9182](https://github.com/7K-Inari/inari-server/commit/59e91828fa5d4de230785a9d4452d0e8e4ab3b88))

## [4.1.3](https://github.com/7K-Inari/inari-server/compare/v4.1.2...v4.1.3) (2026-12-09)


### Bug Fixes

* **scaffold:** preserve phases in manifest comparison ([bee415b](https://github.com/7K-Inari/inari-server/commit/bee415baa1e6117012674f7cdf343cfd83825b45))
* **scaffold:** preserve phases in manifest comparison ([a02c7d1](https://github.com/7K-Inari/inari-server/commit/a02c7d1d33759d2d02b7e8740df045c9d07a2ff7))

## [4.1.2](https://github.com/7K-Inari/inari-server/compare/v4.1.1...v4.1.2) (2026-12-09)


### Bug Fixes

* **scaffold:** compare JSONB manifests semantically ([66058cf](https://github.com/7K-Inari/inari-server/commit/66058cfef2fd2551e9c106a25a93139bfc92d4e1))
* **scaffold:** compare JSONB manifests semantically ([49202c4](https://github.com/7K-Inari/inari-server/commit/49202c4a85cd578d7093f352aab9bddd582bcb61))

## [4.1.1](https://github.com/7K-Inari/inari-server/compare/v4.1.0...v4.1.1) (2026-12-01)


### Bug Fixes

* qualify resource target list columns ([9bc67a8](https://github.com/7K-Inari/inari-server/commit/9bc67a8c8287bf3abcb7f5a340d167b1cb6ef8bc))
* qualify resource target list columns ([b31f9b8](https://github.com/7K-Inari/inari-server/commit/b31f9b84d670da1dd3623a0d17efecf73e9da8de))

## [4.1.0](https://github.com/7K-Inari/inari-server/compare/v4.0.0...v4.1.0) (2026-11-29)


### Features

* accept trusted KRO Grafana target evidence ([3803789](https://github.com/7K-Inari/inari-server/commit/3803789ec64e33b4f7838b590508964b38d20484))
* add deployment and Grafana target providers ([ab3c0f0](https://github.com/7K-Inari/inari-server/commit/ab3c0f0b5c4f462cb6c55ea5231a9eb266d129d9))
* add deployment plan service and Helm execution ([a3894ca](https://github.com/7K-Inari/inari-server/commit/a3894caada21094a0324437d6deff48754d62063))
* add deployment-time observability plans ([2506833](https://github.com/7K-Inari/inari-server/commit/2506833141aef980522d065fc4e2f96b2bd76933))
* add generic external audit ingestion ([f488850](https://github.com/7K-Inari/inari-server/commit/f488850e76c831dc8c4197b272424674ad974328))
* add generic org resource-target resolver ([e40fd2d](https://github.com/7K-Inari/inari-server/commit/e40fd2de85f3d6b6e11f69523c5ec667a0c6ca8f))
* add generic plan limits and service tenant provisioning ([50312db](https://github.com/7K-Inari/inari-server/commit/50312db2e322b1b9f3f9f4b2a14bee408edeb852))
* add generic plan limits and service tenant provisioning ([6a03aaf](https://github.com/7K-Inari/inari-server/commit/6a03aafa44c05f053e2bb38f6908f826d82cc31f))
* add observability render and link primitives ([fd1c1dd](https://github.com/7K-Inari/inari-server/commit/fd1c1dd78db68dc858890255e9eba2781431d276))
* add RBAC-enforced resource target resolver ([7d1a2bc](https://github.com/7K-Inari/inari-server/commit/7d1a2bc3da5218a472ac4cb213c50d02225f7d3c))
* add resource target migration and deployment backfill ([04c68dc](https://github.com/7K-Inari/inari-server/commit/04c68dc12807139c5db526072e45f0d0b2f36bd1))
* add resource target store and revocation fence ([a98ecb7](https://github.com/7K-Inari/inari-server/commit/a98ecb76023c8cfee77d382730019d83d9714bac))
* add self-service environment verification ([5dd5a5b](https://github.com/7K-Inari/inari-server/commit/5dd5a5b2597f8c546efed1ea59b16db051e15a10))
* authorize generic audit service ingestion ([73ec7f4](https://github.com/7K-Inari/inari-server/commit/73ec7f4af157100345e0eb5999dfb205d10ba245))
* **catalog:** admit exact signed smoke suites ([1272ab2](https://github.com/7K-Inari/inari-server/commit/1272ab29023c2a9d35f08e1497002e9c73aa9a95))
* complete deployment plan authorization and execution ([c0d0e58](https://github.com/7K-Inari/inari-server/commit/c0d0e58f925654800ac8e411a9c00e285d911f9b))
* consume observability readiness evidence ([81ebec8](https://github.com/7K-Inari/inari-server/commit/81ebec882febd60ac150ce9feb8731224b510e57))
* enforce deployment target grants in orchestrator ([99194a6](https://github.com/7K-Inari/inari-server/commit/99194a6a765a228f3d4c1d7e750ff9a7cea71a4a))
* enforce feature gates and zone vending limits ([accf54a](https://github.com/7K-Inari/inari-server/commit/accf54a633b86eca904d3148fcc4dbeed0300af8))
* enforce generic cluster and seat limits ([31765b1](https://github.com/7K-Inari/inari-server/commit/31765b1e75130bacdd6a9c87ddae05d26f1ad4df))
* enforce plan limits and zone vending gates ([cfb763c](https://github.com/7K-Inari/inari-server/commit/cfb763c4b12fb42560964157c951549bd2bd1bc6))
* expose admitted digest in deploy results ([345e4c5](https://github.com/7K-Inari/inari-server/commit/345e4c57554d5106fae44b2c74a7584198809b55))
* expose deployment plan REST surface ([3f780b2](https://github.com/7K-Inari/inari-server/commit/3f780b258bea24839e284e87a0a21eeba56b7cd9))
* expose org resource targets through REST ([9cbff45](https://github.com/7K-Inari/inari-server/commit/9cbff45c5009b2d3ad10ac052ba4855f0cc07d6c))
* **extensions:** add server contract policy ([dc58dfe](https://github.com/7K-Inari/inari-server/commit/dc58dfe8eff9be9c761e9d8ccc2d35cd9f09e455))
* **extensions:** advertise supported contracts ([42794de](https://github.com/7K-Inari/inari-server/commit/42794de5f3aec84e451561648906bd05032e8821))
* **extensions:** enforce plugin contract compatibility ([d5f929d](https://github.com/7K-Inari/inari-server/commit/d5f929d6fa82b0a42df5a10594a0c987c2f870bd))
* **extensions:** type degraded contract state ([610ea31](https://github.com/7K-Inari/inari-server/commit/610ea3161b4e21914503bcee88a1d0fcc4974777))
* **extensions:** validate and persist contracts ([e482c7d](https://github.com/7K-Inari/inari-server/commit/e482c7dd877f74723709b7ea26f765c2a498d984))
* load strict trusted source configuration ([638b596](https://github.com/7K-Inari/inari-server/commit/638b5969666c17e5fbcefbdc6fd5f7f3b42443ea))
* model resource target grants in OpenFGA ([ebbbf3d](https://github.com/7K-Inari/inari-server/commit/ebbbf3d2af79163dbdcf9a4530b579af9fb3083f))
* normalize signed observability capabilities ([4c18f3e](https://github.com/7K-Inari/inari-server/commit/4c18f3e761ae8c21d1f1d68c7e47bc83611ebbd6))
* **notifications:** deliver deduped verification status events ([d0f6795](https://github.com/7K-Inari/inari-server/commit/d0f6795100e688fbac9ad7d91440e151cf486fef))
* persist deployment observability plans ([54d4390](https://github.com/7K-Inari/inari-server/commit/54d4390556e97b431b87a98b2ef13bc35aea4117))
* persist idempotent external audit events ([0164088](https://github.com/7K-Inari/inari-server/commit/016408841d3480e8850b235eb73ecee7b3095aa8))
* sync trusted sources and admit deploys ([b205053](https://github.com/7K-Inari/inari-server/commit/b205053e260fa7440c409ebe609ec4b078a34c21))
* sync trusted sources and admit deploys ([09211d6](https://github.com/7K-Inari/inari-server/commit/09211d6f056b249a578a5100e610b6480e387ba2))
* synchronize target grants through lifecycle changes ([0a039ba](https://github.com/7K-Inari/inari-server/commit/0a039ba2ebfe2cd9c6b1361c49e2e88ea140de46))
* **verification:** add admitted policy lifecycle and closed gate ([0d79e8c](https://github.com/7K-Inari/inari-server/commit/0d79e8c5b75c962b7fea722e04944159a3663f8c))
* **verification:** add persistence schema and run planning ([68c13a0](https://github.com/7K-Inari/inari-server/commit/68c13a0f3739cb1300df48cf470e460163614948))
* **verification:** add team and platform policy validation ([e29a865](https://github.com/7K-Inari/inari-server/commit/e29a8659c373fde0c98ce1e35f61fbf8cfa3f470))
* **verification:** enforce explicit promotion evidence gates ([655e822](https://github.com/7K-Inari/inari-server/commit/655e82269a747bf01ef6d2b5b96b8b92f6f07bdf))
* **verification:** expose policy and preview REST APIs ([4612265](https://github.com/7K-Inari/inari-server/commit/46122651b7019e896766d9cfec89b0199d657fe7))
* **verification:** gate run log and artifact links ([3b21eed](https://github.com/7K-Inari/inari-server/commit/3b21eed5af71bdfd0c48c8770295ff08ae0fe62a))
* **verification:** ingest authenticated agent run reports ([592ad4c](https://github.com/7K-Inari/inari-server/commit/592ad4c29961489a9056787f8f0e5f626097495a))
* **verification:** persist runs with deterministic dedupe ([843e359](https://github.com/7K-Inari/inari-server/commit/843e3593918a1d2fe7c55401bd345a0a0d88075e))
* **verification:** validate signed suites and workflow safety ([d7867f6](https://github.com/7K-Inari/inari-server/commit/d7867f6986f7dd6d8a95865c7686fbfc702d9c5e))
* verify trusted OCI artifacts and evidence ([458e19e](https://github.com/7K-Inari/inari-server/commit/458e19e33d1095d2dd17797c37188111213ebaed))


### Bug Fixes

* **admission:** enforce fresh UI compatibility ([8f74c4f](https://github.com/7K-Inari/inari-server/commit/8f74c4f3ad8da46213df7570d8d3e6c3b1b0de6d))
* admit artifacts before approval gates ([5752307](https://github.com/7K-Inari/inari-server/commit/5752307b23dcc0a4dd7f806a822d4eab5f505708))
* admit artifacts before fleet rerender ([9d886b1](https://github.com/7K-Inari/inari-server/commit/9d886b1502b38407b76e39cf303569f63c299f58))
* admit seats before creating role anchors ([6c7aa77](https://github.com/7K-Inari/inari-server/commit/6c7aa77c4e5e64424e781998a31c88bd6b7d0d35))
* align evidence application identity ([87e5457](https://github.com/7K-Inari/inari-server/commit/87e5457e74afbc8f762a67f76eb52a40c7fd927e))
* align resource target selection and descriptors ([212ede7](https://github.com/7K-Inari/inari-server/commit/212ede76a67cb46b364ca72bd069656799378503))
* allow disabling stale resource targets ([bf66f56](https://github.com/7K-Inari/inari-server/commit/bf66f5696ef6813b8f880899aa42e27d589ca941))
* allow fresh plans after external gate blocks ([0ec6b03](https://github.com/7K-Inari/inari-server/commit/0ec6b0318775ef5aadd3c14d663d50799fa09331))
* bind observability readiness to existing verification stream ([7e73477](https://github.com/7K-Inari/inari-server/commit/7e734770d297fdf7ea15f055b96cfc8378d9ff2f))
* bind packages to signed index metadata ([8dc6bee](https://github.com/7K-Inari/inari-server/commit/8dc6bee4050746515708c1467c8063c9397c9e22))
* bind readiness evidence to approved selection ([5bb0f6d](https://github.com/7K-Inari/inari-server/commit/5bb0f6d91a1a56fba52a9af337f8fdb24ae9af34))
* cache sigstore trusted material ([3b56cf4](https://github.com/7K-Inari/inari-server/commit/3b56cf4ab542aa65beec510175c0d3a3be2c406f))
* **ci:** map verification integration and lint suites ([d4e2247](https://github.com/7K-Inari/inari-server/commit/d4e224741125fdfa831c28cc8c7531d313cf1b52))
* decode verified attestation predicates ([6059f92](https://github.com/7K-Inari/inari-server/commit/6059f92c43fa57a9df4a6779e9a1c8af26c4e71c))
* enforce deployment environment certificates ([f441fe9](https://github.com/7K-Inari/inari-server/commit/f441fe99fcfb4c7a52b71b4b589f864c40a4a1a9))
* enforce hub environment during source verification ([01fc34c](https://github.com/7K-Inari/inari-server/commit/01fc34cc57bf961fd687474c14e30940405b6b99))
* enforce reviewed application pins through resume ([de3d31e](https://github.com/7K-Inari/inari-server/commit/de3d31e9c1967a2de7bec150072456c1811753d4))
* enforce reviewed plans through readiness and resume ([2a8d350](https://github.com/7K-Inari/inari-server/commit/2a8d3502b55b92a5278ca8726e2ef073d55dd429))
* enforce scaffold identity and retry admission ([d456e32](https://github.com/7K-Inari/inari-server/commit/d456e32c7aa1a471f2b84738ca05436fbfc2839e))
* expose complete trusted source health ([18660df](https://github.com/7K-Inari/inari-server/commit/18660df734d4f6e014784eb1c5cbec9bb935d2dd))
* expose template package versions ([7f8e583](https://github.com/7K-Inari/inari-server/commit/7f8e583433ed35a8197e661db7c00997148696ab))
* **extensions:** close meta response body ([8f2009e](https://github.com/7K-Inari/inari-server/commit/8f2009ec0b03357a7525e8e1e98ef80cb490d661))
* finalize trusted source REST wiring ([dab7c1c](https://github.com/7K-Inari/inari-server/commit/dab7c1c3b65d5f0a83e279d7674472960854906f))
* harden cosign backend verification ([9815fdb](https://github.com/7K-Inari/inari-server/commit/9815fdbf48cda2600804fcb9b4708778c7673412))
* harden observability report consumption ([5feabbd](https://github.com/7K-Inari/inari-server/commit/5feabbd042f8b11356f9016a5e592e0ca008dd6e))
* keep target decoration on transaction connection ([cc48fe1](https://github.com/7K-Inari/inari-server/commit/cc48fe1cf0fe230b1785d5fac0aceb87d3283692))
* make concurrent plan submission idempotent ([38228a2](https://github.com/7K-Inari/inari-server/commit/38228a2594e317806de227f5a73d135beff974c0))
* make resume admission denials terminal ([a7a2a0a](https://github.com/7K-Inari/inari-server/commit/a7a2a0af8405d36094da42d0b18bfebbd9ae2951))
* make trusted source migration irreversible ([2a71cde](https://github.com/7K-Inari/inari-server/commit/2a71cde21ea470e179a8b69b99fde34d0f82187d))
* make verification ingestion atomic and ordered ([1db3591](https://github.com/7K-Inari/inari-server/commit/1db3591cc4d608f06d77f0e83b95b209409dc61e))
* persist trusted template manifests as JSON ([6409b48](https://github.com/7K-Inari/inari-server/commit/6409b4838ae42ab33a7ff1f70010973d72e028f0))
* preserve direct chart digest through approval ([4c63e32](https://github.com/7K-Inari/inari-server/commit/4c63e32a573ed469bedb14bf58fb95f04bfb9175))
* preserve migration and resume integration contracts ([79a3abb](https://github.com/7K-Inari/inari-server/commit/79a3abb6c9675542c7054bdc78b0e87892b82c7d))
* preserve trust gates after resource target rebase ([78be833](https://github.com/7K-Inari/inari-server/commit/78be833cdea662821f87cc424a885fdcd8183353))
* propagate merged Helm registration errors ([c9ff671](https://github.com/7K-Inari/inari-server/commit/c9ff6715a7b20d97267c84c528f6ec4a0d3d0d9c))
* reauthorize org deployments on approval resume ([da266d5](https://github.com/7K-Inari/inari-server/commit/da266d5ae332b1a060782ba8a5b243dbcb4650b2))
* reject blank external audit payloads ([30076f0](https://github.com/7K-Inari/inari-server/commit/30076f0b1a6d27aaf965b3dcfcceb10672c7ed60))
* reject contradictory verified evidence ([5ff5c1d](https://github.com/7K-Inari/inari-server/commit/5ff5c1dcfd002f3eeb0a619a393e2da6418aa7da))
* reject duplicate snapshot versions ([9113a2b](https://github.com/7K-Inari/inari-server/commit/9113a2b763628728b963347693a04d0560d7cea1))
* remove legacy catalog sync remnants ([4003c86](https://github.com/7K-Inari/inari-server/commit/4003c863e7d46c26b5c64e1f31f409ba0f8b66f8))
* retain existing addon route parameters ([c74890c](https://github.com/7K-Inari/inari-server/commit/c74890c8965244014038788d974ec0753e8b077b))
* revalidate selected observability packs ([08680e7](https://github.com/7K-Inari/inari-server/commit/08680e7f07909c564f0bf7e5f978cf8c5d390fe7))
* roll back additive migrations in observability test ([3ea8cb2](https://github.com/7K-Inari/inari-server/commit/3ea8cb2e7890711c6b20c728558445321a94a568))
* scope instance companions to current plan ([2555056](https://github.com/7K-Inari/inari-server/commit/25550562a40a1b524259a9e7621a6b9a7928e311))
* serialize trusted source sync attempts ([0fd9247](https://github.com/7K-Inari/inari-server/commit/0fd9247e059985e068cc96d275ddc1ff18be7d48))
* support observability status without plans ([af8deaf](https://github.com/7K-Inari/inari-server/commit/af8deafa6d2b5cc283a84153493508d96b2b39f8))
* **verification:** harden QA admission, grant, and promotion findings ([1417031](https://github.com/7K-Inari/inari-server/commit/141703188fc754dbcb1b7a1c8a33e44f19b0121a))
* verify cached template manifest identity ([3906b70](https://github.com/7K-Inari/inari-server/commit/3906b705ed6067898d0dfb02db135b556875b55b))
* verify template cache against synced bytes ([13c087e](https://github.com/7K-Inari/inari-server/commit/13c087eafba70790d6e3b72037411b24eaf66158))


### Performance Improvements

* batch resource target list resolution ([d617641](https://github.com/7K-Inari/inari-server/commit/d6176418d873031429037a1a78a6cde34bc6ecc1))

## [4.0.0](https://github.com/7K-Inari/inari-server/compare/v3.0.0...v4.0.0) (2026-11-14)


### ⚠ BREAKING CHANGES

* **platformresources:** agents reporting legacy <Kind>.platform.inari.io kinds no longer fold into platform_resources rows; the CRDs themselves are removed from the hub in the release-bundle Phase 4 change.
* migrate to connect-go v2 ([#198](https://github.com/7K-Inari/inari-server/issues/198))

### Features

* **agent:** consume platform agent compat (range skew check, cluster API, install pinning) ([#108](https://github.com/7K-Inari/inari-server/issues/108)) ([40e9437](https://github.com/7K-Inari/inari-server/commit/40e943716ad5f340f355ee4fe52b8567a15854af))
* **agentgateway:** consume canonical extension contract ([#220](https://github.com/7K-Inari/inari-server/issues/220)) ([af0f258](https://github.com/7K-Inari/inari-server/commit/af0f258838e17a481fcd96475c7ea9d6e92f36c3))
* **agentgateway:** W3 envelope-encrypted user credential vault and redemption RPC ([#98](https://github.com/7K-Inari/inari-server/issues/98)) ([72e214d](https://github.com/7K-Inari/inari-server/commit/72e214d20354641610c96a19865c26893dd8e395))
* **authz:** project Keycloak team-group membership into the DB via OrgTeamSync ([#111](https://github.com/7K-Inari/inari-server/issues/111)) ([a56bb85](https://github.com/7K-Inari/inari-server/commit/a56bb85cf02b994e545ee7bd21278794bdd26f69))
* cache layer with optional Redis backend (PEP + tenant resolution) ([#87](https://github.com/7K-Inari/inari-server/issues/87)) ([ee3dd61](https://github.com/7K-Inari/inari-server/commit/ee3dd613fce072498ed6d5553f57b4c8afd1359a))
* **catalog:** server-side filtering, sorting, and pagination for browse API ([#85](https://github.com/7K-Inari/inari-server/issues/85)) ([3d59fcc](https://github.com/7K-Inari/inari-server/commit/3d59fcc49a2bbc35d9e429be7e0058829961c882))
* **chart:** add opt-in HA knobs (probes, PDB, anti-affinity, strategy, resources) ([#88](https://github.com/7K-Inari/inari-server/issues/88)) ([addc1d2](https://github.com/7K-Inari/inari-server/commit/addc1d289c1287f973b46165e44b586baee405c0))
* **clusterdex:** server-rendered Dex fan-out and provider-keycloak cutover (operator sunset Phases 2-3) ([#209](https://github.com/7K-Inari/inari-server/issues/209)) ([a99af41](https://github.com/7K-Inari/inari-server/commit/a99af418c11a836ace5963059b41516b742fe7f3))
* **clusterdex:** server-rendered Dex fan-out replacing the ClusterDex controller (M5W3) ([#208](https://github.com/7K-Inari/inari-server/issues/208)) ([1375b5d](https://github.com/7K-Inari/inari-server/commit/1375b5dbd0ea7505f67a24e5a391f7348ca724a8))
* **config:** INARI_ESO_SECRET_NAMESPACE for the agent handshake delivery ref ([#212](https://github.com/7K-Inari/inari-server/issues/212)) ([fc36dbf](https://github.com/7K-Inari/inari-server/commit/fc36dbf234c0e51f4969713a9639513d530dd559))
* **e2e:** run NATS JetStream as a 3-node cluster in the golden path ([#91](https://github.com/7K-Inari/inari-server/issues/91)) ([bce083d](https://github.com/7K-Inari/inari-server/commit/bce083d6ada1428a1dfd1d4904fc87703d910638))
* **featureflags:** optional external OpenFeature provider via OFREP (ADR-0016) ([#167](https://github.com/7K-Inari/inari-server/issues/167)) ([3ec017d](https://github.com/7K-Inari/inari-server/commit/3ec017df7178a5344be94114a66d674574cea9c5))
* **featureflags:** runtime kubectl-access kill switch (OpenFeature + DB provider) ([#165](https://github.com/7K-Inari/inari-server/issues/165)) ([3be7a3d](https://github.com/7K-Inari/inari-server/commit/3be7a3d20e3bf134572fa44095aa0e99dc9a3f52))
* **gitprovider:** W5 per-user git resolver model C (user OAuth attribution) ([#100](https://github.com/7K-Inari/inari-server/issues/100)) ([c7920d4](https://github.com/7K-Inari/inari-server/commit/c7920d4d5b644a1ab859a99f50e985488309144e))
* **kubeproxy:** kubectl gateway data plane + control-plane integrations ([#143](https://github.com/7K-Inari/inari-server/issues/143)) ([23d7a0c](https://github.com/7K-Inari/inari-server/commit/23d7a0c304ce72df67fc4a6b97a821f4e0d0fedf))
* **kubeproxy:** migrate to inari.tunnel.v2 multi-valued headers ([77ae303](https://github.com/7K-Inari/inari-server/commit/77ae303c1afbdcbef3de715221aa93c613dbb4d5))
* migrate to connect-go v2 ([#198](https://github.com/7K-Inari/inari-server/issues/198)) ([32d39a4](https://github.com/7K-Inari/inari-server/commit/32d39a459c2aa0012482136592346030eb41018a))
* multi-replica safety — DB leader leases for singleton loops, agent-gateway session fencing ([#90](https://github.com/7K-Inari/inari-server/issues/90)) ([da5f78e](https://github.com/7K-Inari/inari-server/commit/da5f78e9960bebf42a321bade52a53ce1f095fb7))
* multi-repo GitOps — repo registry, gitops-repo templates, first-class addons, git webhook ingress (Features A+B+C, M4) ([#200](https://github.com/7K-Inari/inari-server/issues/200)) ([7d55402](https://github.com/7K-Inari/inari-server/commit/7d55402fe3dd5d9924f012eb8c470c39a30e6518))
* NATS JetStream event bus — outbox relay + per-handler consumer groups (ADR-0014) ([#103](https://github.com/7K-Inari/inari-server/issues/103)) ([98c9618](https://github.com/7K-Inari/inari-server/commit/98c96187e8617f591b02aa2eb2a970e63a6df639))
* operator-sunset Phase 1 — source-descriptor render cutover, catalog addons, agent stream limit (M5W2) ([#207](https://github.com/7K-Inari/inari-server/issues/207)) ([c59e4de](https://github.com/7K-Inari/inari-server/commit/c59e4de5843e1b5d48549c46ba1bcdad0e07a980))
* **orchestrator:** instance update-spec, rollback, and undeploy endpoints ([#109](https://github.com/7K-Inari/inari-server/issues/109)) ([b55a2c2](https://github.com/7K-Inari/inari-server/commit/b55a2c27c81e4bd86fc15a1d5444c4d0f47f0abd))
* **platformresources:** render source descriptors instead of platform.inari.io CRs (Phase 1 cutover) ([#206](https://github.com/7K-Inari/inari-server/issues/206)) ([0b21c68](https://github.com/7K-Inari/inari-server/commit/0b21c68d26b05b373a1845d64c31b25bfcec3c5a))
* **release:** move the inari-server chart to inari-release-bundle; semver edge releases ([#105](https://github.com/7K-Inari/inari-server/issues/105)) ([82ed278](https://github.com/7K-Inari/inari-server/commit/82ed278ca9a2d3499ba37461e24cbec5bd201fae))
* **renderer:** source-agnostic render pipeline emitting ArgoCD Applications/ApplicationSets ([#201](https://github.com/7K-Inari/inari-server/issues/201)) ([8c53c82](https://github.com/7K-Inari/inari-server/commit/8c53c82d4590171fb01e0768d9f6a9f4b6777edf))
* **scaffold:** W6 template scope classification, user-git routing, fallback policy ([#101](https://github.com/7K-Inari/inari-server/issues/101)) ([88b6aab](https://github.com/7K-Inari/inari-server/commit/88b6aabb9caa0d799c6238e419e82098b989db5c))
* **tenancy:** RBAC Phase A server APIs — platform admins, capability projection, member search ([#110](https://github.com/7K-Inari/inari-server/issues/110)) ([726e9a7](https://github.com/7K-Inari/inari-server/commit/726e9a7c35162bbf02551b5711cf79cc8d8b3d3a))
* **tenancy:** role engine — customizable roles, FGA permission-relation swap (ADR-0013) ([#112](https://github.com/7K-Inari/inari-server/issues/112)) ([436ce1b](https://github.com/7K-Inari/inari-server/commit/436ce1b93fcfd069e83bee350842b9bcdab1332c))
* **usergit:** advertise only configured providers via Configured() API ([#102](https://github.com/7K-Inari/inari-server/issues/102)) ([3966223](https://github.com/7K-Inari/inari-server/commit/3966223641aa6c6d7efc27474e82392359e7a1d3))
* **usergit:** W4 per-user git connection core ([#99](https://github.com/7K-Inari/inari-server/issues/99)) ([d953148](https://github.com/7K-Inari/inari-server/commit/d953148684ee3f89bc8796bcc27d08113b0f71b4))
* Wave 2 extension auth model (OIDC pass-through & per-user credential refs) ([#97](https://github.com/7K-Inari/inari-server/issues/97)) ([7479297](https://github.com/7K-Inari/inari-server/commit/74792978d276ea3ccaebadf21def8b0d08b49d03))


### Bug Fixes

* **agentgateway:** merge Vault kv-v2 writes instead of replacing the document ([#171](https://github.com/7K-Inari/inari-server/issues/171)) ([e4c96f9](https://github.com/7K-Inari/inari-server/commit/e4c96f988be7fe071d0b6c1b842099691688ab7a))
* **ci:** pin server image builds to explicit server target and gate entrypoints ([#157](https://github.com/7K-Inari/inari-server/issues/157)) ([0af5125](https://github.com/7K-Inari/inari-server/commit/0af51251f0fb588d182a8af42fcdb7ad385a596e))
* **db:** serialize goose migrations across replicas with Postgres advisory lock ([#89](https://github.com/7K-Inari/inari-server/issues/89)) ([9c5974e](https://github.com/7K-Inari/inari-server/commit/9c5974ee61f0a61aab5cf860fc50e637c7098b8a))
* **kubeproxy:** dedupe Connection/Upgrade in spliced 101 head (qa) ([05d77e7](https://github.com/7K-Inari/inari-server/commit/05d77e78940dc7cf83f2738edb3103dfeeb48497))
* **kubeproxy:** drain hijacked bufio reader in upgrade splice (port-forward data loss) ([#162](https://github.com/7K-Inari/inari-server/issues/162)) ([f25926c](https://github.com/7K-Inari/inari-server/commit/f25926ce80db60ba06ae995194263e3c3fdc7e54))
* **kubeproxy:** keep heartbeat row on clean disconnect (stop access-info flapping) ([#152](https://github.com/7K-Inari/inari-server/issues/152)) ([bf74bea](https://github.com/7K-Inari/inari-server/commit/bf74bea30ce11acb6faef2c886ddc1a4ed7ba772))
* migrate cosign imports to v3 module path ([#176](https://github.com/7K-Inari/inari-server/issues/176)) ([ca83955](https://github.com/7K-Inari/inari-server/commit/ca83955705fdff2a904b471aa7905fc59a516771))
* **rbacmaterialize:** owner-qualify fallback tenant state repo ([#93](https://github.com/7K-Inari/inari-server/issues/93)) ([bdbb1c3](https://github.com/7K-Inari/inari-server/commit/bdbb1c3a9766f037fc2621beb0fc993e141918ca))
* **tenancy:** converge membership projection after team role change (B8) ([#125](https://github.com/7K-Inari/inari-server/issues/125)) ([48287f0](https://github.com/7K-Inari/inari-server/commit/48287f09b3827ae9366057cc58308ab1d955a9d2))
* **tenancy:** gate tenant deletion resume on the approval decision ([ecd73d0](https://github.com/7K-Inari/inari-server/commit/ecd73d0dd258e042763b56e036488b22364ff14a))
* **tenancy:** gate tenant deletion resume on the approval decision ([e2f38f9](https://github.com/7K-Inari/inari-server/commit/e2f38f97662eb1a7982f4e0646a68d3938bd3bc2))
* **tenancy:** list KC org members without team/role in ListOrgMembers ([#191](https://github.com/7K-Inari/inari-server/issues/191)) ([1103f1d](https://github.com/7K-Inari/inari-server/commit/1103f1da4aff5fb9c3f269994fd2940b1a814446))
* **tenancy:** resolve member subject by email when UUID lookup misses ([#104](https://github.com/7K-Inari/inari-server/issues/104)) ([06bf40a](https://github.com/7K-Inari/inari-server/commit/06bf40a63f140374b35857dbe17f23b32a2808da))
* **usergit:** drop bearer requirement on the OAuth callback ([#106](https://github.com/7K-Inari/inari-server/issues/106)) ([acb5ae7](https://github.com/7K-Inari/inari-server/commit/acb5ae7cb84aa42c0836a8e0f89e686125f3cab9))
* **usergit:** tenant-prefixed callback return URL + requested-scopes fallback ([#107](https://github.com/7K-Inari/inari-server/issues/107)) ([903cd7a](https://github.com/7K-Inari/inari-server/commit/903cd7aa101fc880127af7d9a2557a1f41acf509))


### Performance Improvements

* **e2e:** overlap NATS/OpenFGA/Vault/ESO installs with the Keycloak rollout wait ([#114](https://github.com/7K-Inari/inari-server/issues/114)) ([f096e85](https://github.com/7K-Inari/inari-server/commit/f096e85be8dba30d7d74571d52b030ef261e9758))


### Code Refactoring

* **platformresources:** remove the legacy platform.inari.io render path (operator sunset Phase 4) ([#210](https://github.com/7K-Inari/inari-server/issues/210)) ([282b7a5](https://github.com/7K-Inari/inari-server/commit/282b7a5c59effc73a1d92d5f5c7586c8f32d4149))

## [3.0.0](https://github.com/7K-Inari/inari-server/compare/v2.0.0...v3.0.0) (2026-09-24)


### ⚠ BREAKING CHANGES

* **extensionhost:** INARI_EXTENSION_GATEWAY_TOKEN and the x-inari-extension-token header are removed; extension backends must fetch a client_credentials token for their ext-<name> client and present it as a Bearer JWT.

### Features

* **extensionhost:** per-extension Keycloak identity for the extension-gateway tunnel ([#75](https://github.com/7K-Inari/inari-server/issues/75)) ([#79](https://github.com/7K-Inari/inari-server/issues/79)) ([c311686](https://github.com/7K-Inari/inari-server/commit/c311686eff26897625a0a3fe854252322ac98105))
* **extensionhost:** serve UI remote sibling assets (webpack chunks) ([#73](https://github.com/7K-Inari/inari-server/issues/73)) ([0f3e933](https://github.com/7K-Inari/inari-server/commit/0f3e93335c229c9f3edcd199a25b0807cffa4578))
* **extensionhost:** UI extension registry, remoteEntry serving, extension-gateway tunnel ([#71](https://github.com/7K-Inari/inari-server/issues/71)) ([101214a](https://github.com/7K-Inari/inari-server/commit/101214aac396cfe478a7081db6580d0ab98e7870))


### Bug Fixes

* **approvals:** authorize lifecycle decide/cancel after tenant-freeze FGA sweep ([#74](https://github.com/7K-Inari/inari-server/issues/74)) ([#78](https://github.com/7K-Inari/inari-server/issues/78)) ([5aeeb7d](https://github.com/7K-Inari/inari-server/commit/5aeeb7d8b403a6b2fd0d12a05d58bfaf972129c2))
* **export-openapi:** close REST surface drift via shared restsurface registry ([#83](https://github.com/7K-Inari/inari-server/issues/83)) ([02c1d00](https://github.com/7K-Inari/inari-server/commit/02c1d00a3107b453dfda7a5903a6595b0eedc510))
* **server:** platform resources reconciliation, deploy error surfacing, extension OCI assets, templates in image ([#81](https://github.com/7K-Inari/inari-server/issues/81)) ([40df092](https://github.com/7K-Inari/inari-server/commit/40df092fde06b696f353a70e599f167cb6c193a5))

## [2.0.0](https://github.com/7K-Inari/inari-server/compare/v1.8.0...v2.0.0) (2026-09-19)


### ⚠ BREAKING CHANGES

* **clusterregistry:** remove install-manifest endpoint; TZF installs agent via ArgoCD Application from OCI chart ([#69](https://github.com/7K-Inari/inari-server/issues/69))

### Features

* **clusterregistry:** remove install-manifest endpoint; TZF installs agent via ArgoCD Application from OCI chart ([#69](https://github.com/7K-Inari/inari-server/issues/69)) ([d0b67d3](https://github.com/7K-Inari/inari-server/commit/d0b67d33ba8bc7fd9386fe882f1e8f1859a40dd6))
* **secrets:** Vault Kubernetes auth for the registration exchange ([#70](https://github.com/7K-Inari/inari-server/issues/70)) ([5f5183f](https://github.com/7K-Inari/inari-server/commit/5f5183f94c6926a5edd8467ae72cca15ad937960))


### Bug Fixes

* catalog schema from RGD, org roles in /me/permissions, singular IdP compat routes ([#67](https://github.com/7K-Inari/inari-server/issues/67)) ([82ec1e2](https://github.com/7K-Inari/inari-server/commit/82ec1e2478517e53a822c9c212f39f66cbc6e6e8))

## [1.8.0](https://github.com/7K-Inari/inari-server/compare/v1.7.0...v1.8.0) (2026-09-14)


### Features

* bootstrap per-tenant platform resources (M7.W2) ([#51](https://github.com/7K-Inari/inari-server/issues/51)) ([91b5ca1](https://github.com/7K-Inari/inari-server/commit/91b5ca1a056a1652045eb52f2b7f437bba15fb55))
* **orchestrator:** hybrid multi-tenant GitHub App model (ADR-0010) ([#61](https://github.com/7K-Inari/inari-server/issues/61)) ([efe9f0a](https://github.com/7K-Inari/inari-server/commit/efe9f0a6b67184f717e957da456acab1be2f9aff))
* platform resources server skeleton (M7) ([#49](https://github.com/7K-Inari/inari-server/issues/49)) ([c744b87](https://github.com/7K-Inari/inari-server/commit/c744b87b317839c5110f850b49092dcd14c11534))
* **platformresources:** ops reconcile endpoint + tzf platform-manifest teardown (M7.W4) ([#54](https://github.com/7K-Inari/inari-server/issues/54)) ([3fe3011](https://github.com/7K-Inari/inari-server/commit/3fe3011e59b4eca27af68868424e1feb190d0fde))
* **platformresources:** route agent platform CRD status updates to platform_resources (M7.W3) ([#53](https://github.com/7K-Inari/inari-server/issues/53)) ([f466ffc](https://github.com/7K-Inari/inari-server/commit/f466ffc7a439ed46ba5e5fe631f62d5d9df90b9f))
* RBAC mapping materialization (Keycloak groups → tenant ClusterRoles), ESO SecretStore delivery, policy update + team rename ([#64](https://github.com/7K-Inari/inari-server/issues/64)) ([c488b3f](https://github.com/7K-Inari/inari-server/commit/c488b3fbc3b5db40b5a54f69594d44ee7b4caa4f))
* **scaffold:** M8 software templates — engine, OCI sources, approval gates, and hardening ([#56](https://github.com/7K-Inari/inari-server/issues/56)) ([f46856b](https://github.com/7K-Inari/inari-server/commit/f46856b6ccb8201e6009f49923b08cdbcb54b966))
* **scaffold:** M8 wave 1 foundation — scaffold run schema, types, and config knobs ([#55](https://github.com/7K-Inari/inari-server/issues/55)) ([1fa6f21](https://github.com/7K-Inari/inari-server/commit/1fa6f21196e53262723da2217cf1de08ed51ab27))
* **secretstores:** deliver stores to agents as typed contract commands ([#65](https://github.com/7K-Inari/inari-server/issues/65)) ([24ba96b](https://github.com/7K-Inari/inari-server/commit/24ba96bccccf247aea07395c7f5affea304ede7a))
* seed reserved platform pseudo-org for platform cluster registration ([#52](https://github.com/7K-Inari/inari-server/issues/52)) ([db767ec](https://github.com/7K-Inari/inari-server/commit/db767ec460935941e4fcb3c1f8451880d72ec7b0))
* **tenancy:** approval-gated tenant deletion/decommission (ADR-0006) ([#58](https://github.com/7K-Inari/inari-server/issues/58)) ([de4fc4f](https://github.com/7K-Inari/inari-server/commit/de4fc4f09384765f0104d8a2d2cf72b04e046c11))


### Bug Fixes

* **catalog:** accept ui-hints.yaml from pulled packages ([da12472](https://github.com/7K-Inari/inari-server/commit/da12472dfe682c3449c8d820c6db4bdb6783f1f2))
* **catalog:** accept ui-hints.yaml from pulled packages ([86475bd](https://github.com/7K-Inari/inari-server/commit/86475bd7ed260a37589c8b3727086b05187b4c94))
* **orchestrator:** GET git-config 422 — handler declared a missing path param ([#59](https://github.com/7K-Inari/inari-server/issues/59)) ([661570d](https://github.com/7K-Inari/inari-server/commit/661570d2f49c5067e1793f586ea9ca24849aaf1b))
* **policyservice:** parse rendered manifests as YAML in RenderCheck ([#66](https://github.com/7K-Inari/inari-server/issues/66)) ([f83052c](https://github.com/7K-Inari/inari-server/commit/f83052ca5b9efa6b901122f8ea1321139ead598c))
* valid OpenFGA object strings, outbox dead-lettering, idempotent tuple writes, audit log API ([#57](https://github.com/7K-Inari/inari-server/issues/57)) ([b4e1f82](https://github.com/7K-Inari/inari-server/commit/b4e1f8290c1bc626d77953f42e5f3088b046079a))

## [1.7.0](https://github.com/7K-Inari/inari-server/compare/v1.6.0...v1.7.0) (2026-09-11)


### Features

* **approvals:** add per-org approval policy config routes ([#44](https://github.com/7K-Inari/inari-server/issues/44)) ([858b0d8](https://github.com/7K-Inari/inari-server/commit/858b0d8dc32ac890f2c1832d831cdf0db2fe4c3f))
* **authz:** reconcile org team groups for IdP-brokered members ([#48](https://github.com/7K-Inari/inari-server/issues/48)) ([278fcaf](https://github.com/7K-Inari/inari-server/commit/278fcafe640e620f5b2126f4a66684b2909af138))
* **catalog:** tenant-scoped catalog visibility overlay routes ([#42](https://github.com/7K-Inari/inari-server/issues/42)) ([872bfb8](https://github.com/7K-Inari/inari-server/commit/872bfb80580e955e9fa1d96ecdb226ae3d96fbc5))
* **secretstores:** add ESO SecretStore registry ([#46](https://github.com/7K-Inari/inari-server/issues/46)) ([9e0c0f4](https://github.com/7K-Inari/inari-server/commit/9e0c0f436f91c7f96551c0fd5f5bb83a700ce66f))
* **tenancy:** add OIDC client/scope management and declarative RBAC mappings ([#45](https://github.com/7K-Inari/inari-server/issues/45)) ([1127b6b](https://github.com/7K-Inari/inari-server/commit/1127b6b944257ba2b0e8d7c2afdac7ff5db1bacd))
* **tenancy:** add OIDC IdP brokering for tenant organizations ([#47](https://github.com/7K-Inari/inari-server/issues/47)) ([baccd43](https://github.com/7K-Inari/inari-server/commit/baccd43766484b65a89d4a329c2cba6fbbda1f82))
* **tenancy:** tenant-scoped org profile, teams, members, and token management routes ([#43](https://github.com/7K-Inari/inari-server/issues/43)) ([5f3b45d](https://github.com/7K-Inari/inari-server/commit/5f3b45d00f1801c336181375082866266852fbee))


### Bug Fixes

* **ci:** make release.yml the sole release-please detector on push to main ([#40](https://github.com/7K-Inari/inari-server/issues/40)) ([137af3f](https://github.com/7K-Inari/inari-server/commit/137af3f7ebe3cf27ff2d33348d7d634bafe049b0))

## [1.6.0](https://github.com/7K-Inari/inari-server/compare/v1.5.0...v1.6.0) (2026-09-10)


### Features

* add caller-scoped GET /api/v1/approvals/inbox ([#39](https://github.com/7K-Inari/inari-server/issues/39)) ([45c3b7c](https://github.com/7K-Inari/inari-server/commit/45c3b7cdf9074b1b678e2c372e2c5e7d970b5e73))
* **agentgateway:** deliver per-cluster OIDC client secret via Vault + ESO ([#35](https://github.com/7K-Inari/inari-server/issues/35)) ([bc80ac2](https://github.com/7K-Inari/inari-server/commit/bc80ac28504e3b3bf503f833a0f4504a2f9f0322))
* **clusterregistry:** add DELETE cluster endpoint to cancel pending registrations ([#37](https://github.com/7K-Inari/inari-server/issues/37)) ([d5c7a79](https://github.com/7K-Inari/inari-server/commit/d5c7a79702b4eb6a1deebb3687be180c318574e7))


### Bug Fixes

* **catalog:** sync real package versions for platform apps from OCI registry ([#36](https://github.com/7K-Inari/inari-server/issues/36)) ([3a49832](https://github.com/7K-Inari/inari-server/commit/3a49832a75549b301bf4d3e9a4e6be2780f18cea))

## [1.5.0](https://github.com/7K-Inari/inari-server/compare/v1.4.1...v1.5.0) (2026-09-07)


### Features

* **charts:** dedicated agent-gateway hostname via route.agentHostnames ([#33](https://github.com/7K-Inari/inari-server/issues/33)) ([ffc9d13](https://github.com/7K-Inari/inari-server/commit/ffc9d134b5f82aa77a2f29dd8977cf8bbd045040))

## [1.4.1](https://github.com/7K-Inari/inari-server/compare/v1.4.0...v1.4.1) (2026-09-07)


### Bug Fixes

* agent install manifest drift + route ConnectRPC paths on the gateway chart ([#30](https://github.com/7K-Inari/inari-server/issues/30)) ([7cc505a](https://github.com/7K-Inari/inari-server/commit/7cc505a24d07c8887fd5c8e87d34b2d9b078ac37))

## [1.4.0](https://github.com/7K-Inari/inari-server/compare/v1.3.1...v1.4.0) (2026-09-03)


### Features

* **authz:** add platform-global type to OpenFGA model ([#25](https://github.com/7K-Inari/inari-server/issues/25)) ([830ab8b](https://github.com/7K-Inari/inari-server/commit/830ab8bfcdeb97a48c83d99fdd21781e37bd87f9))
* **authz:** platform permission surface, org_creator enforcement and group sync (M1.W2) ([#27](https://github.com/7K-Inari/inari-server/issues/27)) ([48c6c2a](https://github.com/7K-Inari/inari-server/commit/48c6c2a94eabf166f1709a9c74b0340d0dbce97f))

## [1.3.1](https://github.com/7K-Inari/inari-server/compare/v1.3.0...v1.3.1) (2026-08-30)


### Bug Fixes

* **ci:** publish chart to repo-scoped GHCR path and make package public ([#23](https://github.com/7K-Inari/inari-server/issues/23)) ([92ad228](https://github.com/7K-Inari/inari-server/commit/92ad2281f5062c00dca3ad9ff702c3465e7060e7))

## [1.3.0](https://github.com/7K-Inari/inari-server/compare/v1.2.0...v1.3.0) (2026-08-28)


### Features

* add inari-server helm chart ([#20](https://github.com/7K-Inari/inari-server/issues/20)) ([721d593](https://github.com/7K-Inari/inari-server/commit/721d59340945a6a0f068f78fc4e61be4f3352cbf))

## [1.2.0](https://github.com/7K-Inari/inari-server/compare/v1.1.0...v1.2.0) (2026-08-27)


### Features

* authenticate to Keycloak Admin REST via service account ([#18](https://github.com/7K-Inari/inari-server/issues/18)) ([b88f627](https://github.com/7K-Inari/inari-server/commit/b88f6276ab04b1ae57a478e9ee70e1172577d9e3))

## [1.1.0](https://github.com/7K-Inari/inari-server/compare/v1.0.0...v1.1.0) (2026-08-21)


### Features

* **ci:** golden-path e2e gate on kind ([3bc64ea](https://github.com/7K-Inari/inari-server/commit/3bc64ea91572e6a8272a42f3614a4ea016e0f9e9))
* cluster lifecycle states + Tenant Zone Factory (M3-W2) ([#10](https://github.com/7K-Inari/inari-server/issues/10)) ([dea4c00](https://github.com/7K-Inari/inari-server/commit/dea4c00d77b573fe25001450614e13e892b72032))
* **m3:** cloud accounts, approvals, notifications, policy service, impersonation ([#9](https://github.com/7K-Inari/inari-server/issues/9)) ([a6e0093](https://github.com/7K-Inari/inari-server/commit/a6e0093d8e537a37f0d65423c9cd1ff4c665a691))
* **m4:** extension host + fleet manager (WAVE 2) ([#12](https://github.com/7K-Inari/inari-server/issues/12)) ([81d36ea](https://github.com/7K-Inari/inari-server/commit/81d36ea54e974c837f51ff2ebbc05330373ae6e9))
* offline OpenAPI export of the full REST surface ([#11](https://github.com/7K-Inari/inari-server/issues/11)) ([10e644e](https://github.com/7K-Inari/inari-server/commit/10e644ef72214aee8925f80c112871aa11f3b8b7))
* **tenancy:** creator auto-membership and team membership API ([5e32fed](https://github.com/7K-Inari/inari-server/commit/5e32fedf36da86f9b8cfa9e336be0f7531a7d4b2))
* **tenancy:** creator auto-membership and team membership API ([5727368](https://github.com/7K-Inari/inari-server/commit/5727368f9d3cad23067c98aea2ca28aa7ef7b9b6))


### Bug Fixes

* agent client audience mapper + install-manifest alignment (M2.1) ([5968481](https://github.com/7K-Inari/inari-server/commit/5968481d7b94efd1012d5ea633aee7fb8809da44))
* **ci:** fetch helm chart dependencies before the golden-path e2e run ([522c3ce](https://github.com/7K-Inari/inari-server/commit/522c3ce46a6ffff26785bc279f07ae8848f400fa))
* **ci:** resolve agent Dockerfile path in e2e build; correct stale tuple-object assertion in tenancy integration test ([a22cbbf](https://github.com/7K-Inari/inari-server/commit/a22cbbf51ede3ec014c6206dfae0dca2b96564d3))
* **clusterregistry:** align rendered agent manifest with agent env contract and RBAC ([b544c9e](https://github.com/7K-Inari/inari-server/commit/b544c9e6673fed365b7856b7eefbaebd47bb68ea))
* **clusterregistry:** update NewHandler call in integration test for capabilities dependency ([f122b8c](https://github.com/7K-Inari/inari-server/commit/f122b8ce7ae2e7b58ee182db4c852db4623f50b4))
* golden-path runtime blockers + kind e2e gate ([179340c](https://github.com/7K-Inari/inari-server/commit/179340c80b41a4f49303f9861d723191759eda2b))
* **tenancy:** add inari-server audience mapper to cluster OIDC clients ([52b2533](https://github.com/7K-Inari/inari-server/commit/52b253310a6eaef77762da40c95ce1eba497474a))
* **tenancy:** make membership add/remove idempotent ([dca05bc](https://github.com/7K-Inari/inari-server/commit/dca05bc78304c9ae67177b3aab9a580bc76424e0))
* **tenancy:** serialize concurrent membership add/remove on the unique PK ([7eed6a7](https://github.com/7K-Inari/inari-server/commit/7eed6a7258fe5a215283fa1768954731d4e49614))
* unblock the golden path end-to-end ([8b0ea7d](https://github.com/7K-Inari/inari-server/commit/8b0ea7d2b06ce8db3a1a1627254bb8d92880f464))

## 1.0.0 (2026-08-15)


### Features

* **agentgateway,capabilities,authz:** Connect-RPC agent gateway, capability ingestion, cluster tuples ([7a6a7e4](https://github.com/7K-Inari/inari-server/commit/7a6a7e4b8d66f70c6a103dbc513176394ea9892b))
* **approvals:** per-item approval gating (auto/peer/platform-admin) with REST API; tenancy RoleOf ([02f263d](https://github.com/7K-Inari/inari-server/commit/02f263dfbfaaeb3c61366c7bb8b24087f59a9590))
* **audit:** append-only audit store and transactional outbox dispatcher ([147d1d8](https://github.com/7K-Inari/inari-server/commit/147d1d8cb31607d44a3ea1964a90a6aec8ebf636))
* **authn:** OIDC JWT validation middleware and coarse org-claim PEP ([39214d9](https://github.com/7K-Inari/inari-server/commit/39214d9cf5ee1a4036a6de0ca4a0f2cbbdd20d5d))
* **authz:** Authorizer interface, OpenFGA v1 model, outbox tuple writer ([4928ddc](https://github.com/7K-Inari/inari-server/commit/4928ddc7554d979f032b3c46bad3667457089053))
* **catalog,orchestrator,inventory,approvals:** M2 catalog service, deploy pipeline, resources inventory, approvals, upgrade flow ([bf60df2](https://github.com/7K-Inari/inari-server/commit/bf60df2d7f855a1156b1ca88ad295fe50724a8d1))
* **catalog:** CatalogItem model, OCI fixture sync, visibility, version pins, REST API ([4d905c6](https://github.com/7K-Inari/inari-server/commit/4d905c6e03b99d9626803d5e5e2d7084dadd8ac2))
* cluster registry, agent gateway, and release pipeline (M1 W2) ([1b91714](https://github.com/7K-Inari/inari-server/commit/1b91714ededf2f0442e9c631b9e7e1e0b4770ae0))
* **clusterregistry:** cluster records, one-time TTL'd tokens, approval and revocation ([eb3e90b](https://github.com/7K-Inari/inari-server/commit/eb3e90bb6e809a8f68934a8be5ef3bc83a503a36))
* **cmd:** wire cluster registry, capabilities, and agent gateway ([d9b0f02](https://github.com/7K-Inari/inari-server/commit/d9b0f020fa6110ff34f1be68517b84ba9d0e5361))
* **config,db:** cluster registry schema and agent gateway configuration ([d91205c](https://github.com/7K-Inari/inari-server/commit/d91205c424d706a0c91f4e5980d2833c01b7e919))
* **db,authz,types:** catalog/orchestrator schema, catalog+instance FGA types, M2 domain types ([6262baa](https://github.com/7K-Inari/inari-server/commit/6262baae9f3a9978dac03d8259f97125659f83ed))
* **db:** pgx pool, transactor, goose migrations for core schema (organizations, teams, users, memberships, audit_events, outbox) ([4dc8508](https://github.com/7K-Inari/inari-server/commit/4dc85081e913f54fb066a7743470d5961473742e))
* M0 control-plane foundations (tenancy, authn/authz, audit outbox) ([fc82725](https://github.com/7K-Inari/inari-server/commit/fc8272590b5d279be8accf2d40f76335122dac4d))
* **orchestrator,inventory:** deploy pipeline (git provider abstraction, render, argocd registration), resources inventory + gateway status-update hook ([2633e7d](https://github.com/7K-Inari/inari-server/commit/2633e7d25401ae656ac6cc40ec1a88bf9f4a0484))
* service skeleton with huma/chi, layered config, slog, health probes ([0189ae1](https://github.com/7K-Inari/inari-server/commit/0189ae1f02b31dd4166bb441493354857a3b4044))
* **tenancy:** Keycloak Organizations identity provider and tenant/team API ([14a101f](https://github.com/7K-Inari/inari-server/commit/14a101f8879fcd298b0b7946d5477e90c4bb0e75))
* **tenancy:** per-cluster Keycloak client provisioning and revocation ([dab8ade](https://github.com/7K-Inari/inari-server/commit/dab8adeae1abdd58ecf30951bbb69092a467e9e7))


### Bug Fixes

* **agentgateway,cmd:** apply incremental capability updates with advancing checksums; replace deprecated h2c with http.Protocols ([c577ff0](https://github.com/7K-Inari/inari-server/commit/c577ff032ae41d82eae6c838df80c75bf384355d))
* **approvals,orchestrator:** scope approval decisions to caller's org; guard decide race; enforce catalog visibility on deploy ([3ee5ae4](https://github.com/7K-Inari/inari-server/commit/3ee5ae4931fd31eb394ee18f9999c4b1560a2fd4))
* **ci:** detect release merge via manifest change only ([31728f7](https://github.com/7K-Inari/inari-server/commit/31728f72cae6a0f32532e67f962becc849b781a5))
* **ci:** errcheck on response bodies; self-approval check normalizes actor prefix; correct upgrade-flow schema assertion ([60ec559](https://github.com/7K-Inari/inari-server/commit/60ec5597a85b569f7591e489c8721eca3df087db))
* **ci:** goose statement markers for plpgsql function, latest golangci-lint for Go 1.26 ([641ce67](https://github.com/7K-Inari/inari-server/commit/641ce67db4f0e6150c049078e4742e8a33249bc2))
* **httpserver:** init nil SecuritySchemes map and enforce Bearer scheme ([690667f](https://github.com/7K-Inari/inari-server/commit/690667f511b766a6f431d3ebe34dbae63ab6d6a7))
* **orchestrator,catalog,inventory:** typed duplicate-instance and cluster errors, visibility replace semantics, batched badge/list queries, PR head name panic fix + github provider tests ([2e7445e](https://github.com/7K-Inari/inari-server/commit/2e7445e3155a03959b42778da8f729f7557affd2))
